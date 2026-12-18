//! Hybrid CPU Core Topology (`6P + 8E` on Intel i5-14600KF) & Native NT I/O Priority Scheduler.
//!
//! Dynamically queries exact P-core vs E-core logical bitmasks via Win32
//! `GetLogicalProcessorInformationEx(RelationProcessorCore)` (`EfficiencyClass`) and enforces:
//! - **P-Core Shield (`p_core_mask`, `IoPriority = Normal`)** for active compute/3D/games/shell
//! - **E-Core + `Low` I/O Quarantine (`e_core_mask`, `IoPriority = Low`)** for unfocused desktop
//!   background hogs & noisy Windows maintenance/indexer processes
//! - Full clean restore (`full_mask`, `IoPriority = Normal`) on focus return or daemon shutdown.

use std::ffi::c_void;
use std::ptr::null_mut;

const RELATION_PROCESSOR_CORE: u32 = 0;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const PROCESS_SET_INFORMATION: u32 = 0x0200;
const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
const PROCESS_IO_PRIORITY_CLASS: u32 = 33;

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IoPriority {
    #[allow(dead_code)]
    VeryLow = 0,
    Low = 1,
    Normal = 2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HybridTopology {
    pub is_hybrid: bool,
    pub p_core_mask: usize,
    pub e_core_mask: usize,
    pub full_mask: usize,
    pub p_threads: u32,
    pub e_threads: u32,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetLogicalProcessorInformationEx(
        relationshipType: u32,
        buffer: *mut u8,
        returnedLength: *mut u32,
    ) -> i32;
    fn GetLastError() -> u32;
    fn CloseHandle(hObject: isize) -> i32;
    fn SetProcessAffinityMask(hProcess: isize, dwProcessAffinityMask: usize) -> i32;
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtSetInformationProcess(
        processHandle: isize,
        processInformationClass: u32,
        processInformation: *const c_void,
        processInformationLength: u32,
    ) -> i32;
}

/// Detects hybrid P-Core vs E-Core logical masks on Intel 12th/13th/14th-gen CPUs (e.g. i5-14600KF).
///
/// `SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX` (x64) layout for `RelationProcessorCore`:
/// - `0..4`:   `Relationship` (`u32 == 0`)
/// - `4..8`:   `Size` (`u32`)
/// - `8`:      `Processor.Flags` (`u8`)
/// - `9`:      `Processor.EfficiencyClass` (`u8` — higher = Performance core, `0` = Efficiency core)
/// - `10..30`: `Processor.Reserved[20]`
/// - `30..32`: `Processor.GroupCount` (`u16`)
/// - `32..48`: `Processor.GroupMask[0]` (`Mask: usize` @ offset 32, `Group: u16` @ offset 40)
pub fn detect_hybrid_topology() -> HybridTopology {
    let mut len = 0u32;
    unsafe {
        let _ = GetLogicalProcessorInformationEx(RELATION_PROCESSOR_CORE, null_mut(), &mut len);
        if GetLastError() != ERROR_INSUFFICIENT_BUFFER || !(48..=256 * 1024).contains(&len) {
            return fallback_topology();
        }
        // 8-byte aligned backing storage for SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX (x64 KAFFINITY)
        let mut words = vec![0u64; (len as usize).div_ceil(8)];
        let buf_ptr = words.as_mut_ptr().cast::<u8>();
        if GetLogicalProcessorInformationEx(RELATION_PROCESSOR_CORE, buf_ptr, &mut len) == 0 {
            return fallback_topology();
        }
        let valid_len = (len as usize).min(words.len() * 8);
        let buf = std::slice::from_raw_parts(words.as_ptr().cast::<u8>(), valid_len);
        let mut cores: Vec<(u8, usize)> = Vec::new();
        let mut has_multi_group = false;
        let mut off = 0usize;
        while off + 48 <= valid_len {
            let rel = u32::from_ne_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]);
            let sz = u32::from_ne_bytes([buf[off + 4], buf[off + 5], buf[off + 6], buf[off + 7]]) as usize;
            if sz < 48 || off + sz > valid_len {
                break;
            }
            if rel == RELATION_PROCESSOR_CORE {
                let eff = buf[off + 9];
                let group_cnt = u16::from_ne_bytes([buf[off + 30], buf[off + 31]]);
                if group_cnt > 1 {
                    has_multi_group = true;
                }
                if group_cnt >= 1 {
                    let group = u16::from_ne_bytes([buf[off + 40], buf[off + 41]]);
                    if group > 0 {
                        has_multi_group = true;
                    } else {
                        let mask = usize::from_ne_bytes([
                            buf[off + 32],
                            buf[off + 33],
                            buf[off + 34],
                            buf[off + 35],
                            buf[off + 36],
                            buf[off + 37],
                            buf[off + 38],
                            buf[off + 39],
                        ]);
                        if mask != 0 {
                            cores.push((eff, mask));
                        }
                    }
                }
            }
            off += sz;
        }
        // On >64-thread multi-group CPUs (Threadripper/EPYC), disable legacy single-group
        // SetProcessAffinityMask so we never clamp processes to Group 0 (<50% of cores).
        if has_multi_group {
            return fallback_topology();
        }
        classify_cores(&cores)
    }
}

fn classify_cores(cores: &[(u8, usize)]) -> HybridTopology {
    if cores.is_empty() {
        return fallback_topology();
    }
    let max_eff = cores.iter().map(|(e, _)| *e).max().unwrap_or(0);
    let min_eff = cores.iter().map(|(e, _)| *e).min().unwrap_or(0);
    let mut full = 0usize;
    let mut p_mask = 0usize;
    let mut e_mask = 0usize;
    for &(eff, mask) in cores {
        full |= mask;
        if eff == max_eff {
            p_mask |= mask;
        } else {
            e_mask |= mask;
        }
    }
    let is_hybrid = max_eff > min_eff && p_mask != 0 && e_mask != 0;
    if !is_hybrid {
        return HybridTopology {
            is_hybrid: false,
            p_core_mask: full,
            e_core_mask: full,
            full_mask: full,
            p_threads: full.count_ones(),
            e_threads: 0,
        };
    }
    HybridTopology {
        is_hybrid: true,
        p_core_mask: p_mask,
        e_core_mask: e_mask,
        full_mask: full,
        p_threads: p_mask.count_ones(),
        e_threads: e_mask.count_ones(),
    }
}

fn fallback_topology() -> HybridTopology {
    let n = std::thread::available_parallelism()
        .map_or(1, |v| v.get())
        .min(usize::BITS as usize);
    let full = if n >= usize::BITS as usize {
        usize::MAX
    } else {
        (1usize << n) - 1
    };
    HybridTopology {
        is_hybrid: false,
        p_core_mask: full,
        e_core_mask: full,
        full_mask: full,
        p_threads: full.count_ones(),
        e_threads: 0,
    }
}

/// Applies CPU core affinity bitmask safely (refuses System/Idle PIDs <= 4 or zero mask).
pub fn set_process_affinity(pid: u32, mask: usize) -> bool {
    if pid <= 4 || mask == 0 {
        return false;
    }
    let h = rustwin_vram::gpu_prio::audited_open_process(
        PROCESS_SET_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION,
        pid,
        None,
    );
    if h == 0 {
        return false;
    }
    unsafe {
        let ok = SetProcessAffinityMask(h, mask) != 0;
        let _ = CloseHandle(h);
        ok
    }
}

/// Sets native NT I/O priority (`VeryLow`, `Low`, `Normal`) via `NtSetInformationProcess`.
pub fn set_process_io_priority(pid: u32, prio: IoPriority) -> bool {
    if pid <= 4 {
        return false;
    }
    let h = rustwin_vram::gpu_prio::audited_open_process(
        PROCESS_SET_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION,
        pid,
        None,
    );
    if h == 0 {
        return false;
    }
    unsafe {
        let val = prio as u32;
        let status = NtSetInformationProcess(
            h,
            PROCESS_IO_PRIORITY_CLASS,
            (&raw const val).cast(),
            std::mem::size_of::<u32>() as u32,
        );
        let _ = CloseHandle(h);
        status >= 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_i5_14600kf_hybrid_6p_8e_masks_accurately() {
        let mut cores = Vec::new();
        for p in 0..6usize {
            cores.push((1u8, 0b11usize << (p * 2)));
        }
        for e in 0..8usize {
            cores.push((0u8, 1usize << (12 + e)));
        }
        let topo = classify_cores(&cores);
        assert!(topo.is_hybrid);
        assert_eq!(topo.p_core_mask, 0x0000_0FFF);
        assert_eq!(topo.e_core_mask, 0x000F_F000);
        assert_eq!(topo.full_mask, 0x000F_FFFF);
        assert_eq!(topo.p_threads, 12);
        assert_eq!(topo.e_threads, 8);
    }

    #[test]
    fn detects_live_cpu_topology_and_io_priority_on_self() {
        let topo = detect_hybrid_topology();
        assert!(topo.full_mask != 0);
        assert!(topo.p_threads >= 1);
        assert!(!set_process_affinity(0, topo.full_mask));
        assert!(!set_process_io_priority(4, IoPriority::Low));
        assert!(set_process_io_priority(std::process::id(), IoPriority::Normal));
    }
}
