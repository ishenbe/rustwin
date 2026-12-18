//! Native Win32 Task Manager backend (`rustwin taskmgr` + Control Center `/api/tasks*`).
//! Uses pure Win32 FFI (`CreateToolhelp32Snapshot`, `K32GetProcessMemoryInfo`, `GetProcessTimes`,
//! `SetPriorityClass`, `SetProcessInformation(ProcessPowerThrottling)`, `TerminateProcess`)
//! plus native PDH/DXGI per-PID GPU VRAM via `rustwin_vram`.

use std::collections::HashMap;
use std::ffi::c_void;
use std::mem::size_of;
use std::sync::Mutex;
use std::time::Instant;

const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
const PROCESS_SET_INFORMATION: u32 = 0x0200;
const PROCESS_TERMINATE: u32 = 0x0001;
const NORMAL_PRIORITY_CLASS: u32 = 0x0000_0020;
const BELOW_NORMAL_PRIORITY_CLASS: u32 = 0x0000_4000;
const ABOVE_NORMAL_PRIORITY_CLASS: u32 = 0x0000_8000;
const HIGH_PRIORITY_CLASS: u32 = 0x0000_0080;
const PROCESS_POWER_THROTTLING_INFO_CLASS: u32 = 4;
const PROCESS_POWER_THROTTLING_CURRENT_VERSION: u32 = 1;
const PROCESS_POWER_THROTTLING_EXECUTION_SPEED: u32 = 0x1;
const INVALID_HANDLE_VALUE: isize = -1;

/// Critical OS/Shell processes that `rustwin` refuses to kill from the UI/CLI.
const KILL_PROTECTED: &[&str] = &[
    "system",
    "idle",
    "registry",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "winlogon.exe",
    "dwm.exe",
    "audiodg.exe",
    "rustyfiles.exe",
    "rustyfiles-shellguard.exe",
    "rustwin.exe",
    "rustwind.exe",
    "shellappruntime.exe",
];

#[repr(C)]
struct ProcessEntry32W {
    dw_size: u32,
    cnt_usage: u32,
    th32_process_id: u32,
    th32_default_heap_id: usize,
    th32_module_id: u32,
    cnt_threads: u32,
    th32_parent_process_id: u32,
    pc_pri_class_base: i32,
    dw_flags: u32,
    sz_exe_file: [u16; 260],
}

#[repr(C)]
#[derive(Default)]
struct ProcessMemoryCounters {
    cb: u32,
    page_fault_count: u32,
    peak_working_set_size: usize,
    working_set_size: usize,
    quota_peak_paged_pool_usage: usize,
    quota_paged_pool_usage: usize,
    quota_peak_non_paged_pool_usage: usize,
    quota_non_paged_pool_usage: usize,
    pagefile_usage: usize,
    peak_pagefile_usage: usize,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct FileTime {
    low: u32,
    high: u32,
}

impl FileTime {
    fn to_u64(self) -> u64 {
        (u64::from(self.high) << 32) | u64::from(self.low)
    }
}

#[repr(C)]
struct ProcessPowerThrottlingState {
    version: u32,
    control_mask: u32,
    state_mask: u32,
}

#[repr(C)]
struct MemoryStatusEx {
    dw_length: u32,
    dw_memory_load: u32,
    ull_total_phys: u64,
    ull_avail_phys: u64,
    ull_total_page_file: u64,
    ull_avail_page_file: u64,
    ull_total_virtual: u64,
    ull_avail_virtual: u64,
    ull_avail_extended_virtual: u64,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateToolhelp32Snapshot(dwFlags: u32, th32ProcessID: u32) -> isize;
    fn Process32FirstW(hSnapshot: isize, lppe: *mut ProcessEntry32W) -> i32;
    fn Process32NextW(hSnapshot: isize, lppe: *mut ProcessEntry32W) -> i32;
    fn OpenProcess(dwDesiredAccess: u32, bInheritHandle: i32, dwProcessId: u32) -> isize;
    fn CloseHandle(hObject: isize) -> i32;
    fn K32GetProcessMemoryInfo(hProcess: isize, ppsmemCounters: *mut ProcessMemoryCounters, cb: u32) -> i32;
    fn GetProcessTimes(
        hProcess: isize,
        lpCreationTime: *mut FileTime,
        lpExitTime: *mut FileTime,
        lpKernelTime: *mut FileTime,
        lpUserTime: *mut FileTime,
    ) -> i32;
    fn GetPriorityClass(hProcess: isize) -> u32;
    fn SetPriorityClass(hProcess: isize, dwPriorityClass: u32) -> i32;
    fn SetProcessInformation(
        hProcess: isize,
        processInformationClass: u32,
        processInformation: *const c_void,
        processInformationSize: u32,
    ) -> i32;
    fn TerminateProcess(hProcess: isize, uExitCode: u32) -> i32;
    fn GlobalMemoryStatusEx(lpBuffer: *mut MemoryStatusEx) -> i32;
}

#[derive(Debug, Clone)]
pub struct ProcRow {
    pub pid: u32,
    pub name: String,
    pub threads: u32,
    pub cpu_pct: f64,
    pub ram_mb: f64,
    pub vram_mib: u64,
    pub priority: &'static str,
    pub protected: bool,
}

#[derive(Debug, Clone)]
pub struct TaskSnapshot {
    pub total_ram_gb: f64,
    pub used_ram_gb: f64,
    pub ram_load_pct: u32,
    pub total_cpu_pct: f64,
    pub proc_count: usize,
    pub procs: Vec<ProcRow>,
}

struct CpuTracker {
    last_time: Instant,
    prev_ticks: HashMap<u32, u64>,
}

static CPU_STATE: Mutex<Option<CpuTracker>> = Mutex::new(None);

fn is_protected_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    KILL_PROTECTED.iter().any(|p| *p == lower)
}

fn priority_label(code: u32) -> &'static str {
    match code {
        0x0000_0040 => "Idle",
        BELOW_NORMAL_PRIORITY_CLASS => "Eco/Low",
        NORMAL_PRIORITY_CLASS => "Normal",
        ABOVE_NORMAL_PRIORITY_CLASS => "Above",
        HIGH_PRIORITY_CLASS => "High",
        0x0000_0100 => "Realtime",
        _ => "-",
    }
}

/// Native per-PID GPU local VRAM via `rustwin_vram` (PDH + DXGI, zero `nvidia-smi` spawns).
/// Covers BOTH desktop apps (Brave, DWM, Explorer, Electron) and CUDA/UE5 compute workloads.
fn query_gpu_pid_vram() -> HashMap<u32, u64> {
    let mut map = HashMap::new();
    let snap = rustwin_vram::telemetry::collect_vram_snapshot();
    for p in snap.processes {
        let mib = p.local_bytes / (1024 * 1024);
        if mib > 0 {
            *map.entry(p.pid).or_insert(0) += mib;
        }
    }
    map
}

fn query_system_memory() -> (f64, f64, u32) {
    let mut ms = MemoryStatusEx {
        dw_length: size_of::<MemoryStatusEx>() as u32,
        dw_memory_load: 0,
        ull_total_phys: 0,
        ull_avail_phys: 0,
        ull_total_page_file: 0,
        ull_avail_page_file: 0,
        ull_total_virtual: 0,
        ull_avail_virtual: 0,
        ull_avail_extended_virtual: 0,
    };
    // SAFETY: `dw_length` is initialized to exact struct size.
    let ok = unsafe { GlobalMemoryStatusEx(&raw mut ms) };
    if ok == 0 {
        return (0.0, 0.0, 0);
    }
    let gb = 1024.0 * 1024.0 * 1024.0;
    let total = ms.ull_total_phys as f64 / gb;
    let used = ms.ull_total_phys.saturating_sub(ms.ull_avail_phys) as f64 / gb;
    (total, used, ms.dw_memory_load)
}

pub fn capture_snapshot() -> TaskSnapshot {
    let (total_ram_gb, used_ram_gb, ram_load_pct) = query_system_memory();
    let vram_map = query_gpu_pid_vram();
    let cores = std::thread::available_parallelism().map_or(1, |n| n.get()) as f64;

    let mut raw_entries: Vec<(u32, String, u32)> = Vec::new();
    // SAFETY: Standard Toolhelp32 enumeration with CloseHandle.
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap != INVALID_HANDLE_VALUE && snap != 0 {
            let mut entry = ProcessEntry32W {
                dw_size: size_of::<ProcessEntry32W>() as u32,
                cnt_usage: 0,
                th32_process_id: 0,
                th32_default_heap_id: 0,
                th32_module_id: 0,
                cnt_threads: 0,
                th32_parent_process_id: 0,
                pc_pri_class_base: 0,
                dw_flags: 0,
                sz_exe_file: [0u16; 260],
            };
            if Process32FirstW(snap, &raw mut entry) != 0 {
                loop {
                    let len = entry
                        .sz_exe_file
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(entry.sz_exe_file.len());
                    let name = String::from_utf16_lossy(&entry.sz_exe_file[..len]);
                    raw_entries.push((entry.th32_process_id, name, entry.cnt_threads));
                    if Process32NextW(snap, &raw mut entry) == 0 {
                        break;
                    }
                }
            }
            CloseHandle(snap);
        }
    }

    let now = Instant::now();
    let mut guard = CPU_STATE.lock().unwrap_or_else(|e| e.into_inner());
    let dt_100ns = guard
        .as_ref()
        .map_or(0.0, |st| now.duration_since(st.last_time).as_secs_f64() * 10_000_000.0);

    let mut next_ticks = HashMap::with_capacity(raw_entries.len());
    let mut procs = Vec::with_capacity(raw_entries.len());
    let mut total_cpu = 0.0f64;

    for (pid, name, threads) in raw_entries {
        if pid == 0 {
            continue;
        }
        let mut ram_mb = 0.0f64;
        let mut prio_str = "-";
        let mut cpu_pct = 0.0f64;

        // SAFETY: Read-only query handle closed immediately.
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h != 0 && h != INVALID_HANDLE_VALUE {
                let mut mc = ProcessMemoryCounters {
                    cb: size_of::<ProcessMemoryCounters>() as u32,
                    ..Default::default()
                };
                if K32GetProcessMemoryInfo(h, &raw mut mc, mc.cb) != 0 {
                    ram_mb = mc.working_set_size as f64 / (1024.0 * 1024.0);
                }
                prio_str = priority_label(GetPriorityClass(h));
                let (mut ct, mut et, mut kt, mut ut) = (
                    FileTime::default(),
                    FileTime::default(),
                    FileTime::default(),
                    FileTime::default(),
                );
                if GetProcessTimes(h, &raw mut ct, &raw mut et, &raw mut kt, &raw mut ut) != 0 {
                    let ticks = kt.to_u64().saturating_add(ut.to_u64());
                    if dt_100ns > 100_000.0
                        && let Some(prev) = guard.as_ref().and_then(|st| st.prev_ticks.get(&pid))
                    {
                        let delta = ticks.saturating_sub(*prev) as f64;
                        cpu_pct = ((delta / dt_100ns) / cores * 100.0).clamp(0.0, 100.0);
                    }
                    next_ticks.insert(pid, ticks);
                }
                CloseHandle(h);
            }
        }
        total_cpu += cpu_pct;
        let vram_mib = vram_map.get(&pid).copied().unwrap_or(0);
        let protected = is_protected_name(&name) || pid <= 4;
        procs.push(ProcRow {
            pid,
            name,
            threads,
            cpu_pct,
            ram_mb,
            vram_mib,
            priority: prio_str,
            protected,
        });
    }

    *guard = Some(CpuTracker { last_time: now, prev_ticks: next_ticks });
    drop(guard);

    let proc_count = procs.len();
    procs.sort_by(|a, b| {
        b.vram_mib
            .cmp(&a.vram_mib)
            .then_with(|| b.ram_mb.total_cmp(&a.ram_mb))
    });

    TaskSnapshot {
        total_ram_gb,
        used_ram_gb,
        ram_load_pct,
        total_cpu_pct: total_cpu.clamp(0.0, 100.0),
        proc_count,
        procs,
    }
}

/// Native `<0.05 ms` working-set RAM query for a single PID via `K32GetProcessMemoryInfo`.
pub fn query_pid_working_set_mb(pid: u32) -> f64 {
    if pid <= 4 {
        return 0.0;
    }
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h == 0 || h == INVALID_HANDLE_VALUE {
            return 0.0;
        }
        let mut pmc = std::mem::zeroed::<ProcessMemoryCounters>();
        pmc.cb = size_of::<ProcessMemoryCounters>() as u32;
        let mb = if K32GetProcessMemoryInfo(h, &raw mut pmc, pmc.cb) != 0 {
            pmc.working_set_size as f64 / (1024.0 * 1024.0)
        } else {
            0.0
        };
        let _ = CloseHandle(h);
        mb
    }
}

/// Single-pass Toolhelp32 PID -> executable name map (<0.4 ms, zero GPU/CPU delta side effects).
pub fn process_name_map() -> HashMap<u32, String> {
    let mut map = HashMap::with_capacity(256);
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE || snap == 0 {
            return map;
        }
        let mut entry = ProcessEntry32W {
            dw_size: size_of::<ProcessEntry32W>() as u32,
            cnt_usage: 0,
            th32_process_id: 0,
            th32_default_heap_id: 0,
            th32_module_id: 0,
            cnt_threads: 0,
            th32_parent_process_id: 0,
            pc_pri_class_base: 0,
            dw_flags: 0,
            sz_exe_file: [0u16; 260],
        };
        if Process32FirstW(snap, &raw mut entry) != 0 {
            loop {
                let len = entry
                    .sz_exe_file
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.sz_exe_file.len());
                map.insert(
                    entry.th32_process_id,
                    String::from_utf16_lossy(&entry.sz_exe_file[..len]),
                );
                if Process32NextW(snap, &raw mut entry) == 0 {
                    break;
                }
            }
        }
        let _ = CloseHandle(snap);
    }
    map
}

/// Direct Toolhelp32 PID->name lookup without disturbing `CPU_STATE` or querying GPU VRAM.
pub fn find_proc_name(target_pid: u32) -> Option<String> {
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE || snap == 0 {
            return None;
        }
        let mut entry = ProcessEntry32W {
            dw_size: size_of::<ProcessEntry32W>() as u32,
            cnt_usage: 0,
            th32_process_id: 0,
            th32_default_heap_id: 0,
            th32_module_id: 0,
            cnt_threads: 0,
            th32_parent_process_id: 0,
            pc_pri_class_base: 0,
            dw_flags: 0,
            sz_exe_file: [0u16; 260],
        };
        let mut found = None;
        if Process32FirstW(snap, &raw mut entry) != 0 {
            loop {
                if entry.th32_process_id == target_pid {
                    let len = entry
                        .sz_exe_file
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(entry.sz_exe_file.len());
                    found = Some(String::from_utf16_lossy(&entry.sz_exe_file[..len]));
                    break;
                }
                if Process32NextW(snap, &raw mut entry) == 0 {
                    break;
                }
            }
        }
        let _ = CloseHandle(snap);
        found
    }
}

pub fn set_pid_mode(pid: u32, mode: &str) -> Result<String, String> {
    if pid <= 4 {
        return Err("Refusing to modify System PID".into());
    }
    let Some(name) = find_proc_name(pid) else {
        return Err(format!("PID {pid} not found"));
    };
    let (prio, eco) = match mode {
        "eco" => {
            if is_protected_name(&name) {
                return Err(format!("Refusing to throttle protected process {name}"));
            }
            (BELOW_NORMAL_PRIORITY_CLASS, true)
        }
        "normal" => (NORMAL_PRIORITY_CLASS, false),
        "boost" => (HIGH_PRIORITY_CLASS, false),
        _ => return Err(format!("Unknown mode: {mode}")),
    };
    // SAFETY: Standard Win32 priority & EcoQoS update with immediate CloseHandle.
    unsafe {
        let h = OpenProcess(PROCESS_SET_INFORMATION, 0, pid);
        if h == 0 || h == INVALID_HANDLE_VALUE {
            return Err(format!("Access denied opening PID {pid} ({name})"));
        }
        let p_ok = SetPriorityClass(h, prio) != 0;
        let state = ProcessPowerThrottlingState {
            version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
            control_mask: PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
            state_mask: if eco { PROCESS_POWER_THROTTLING_EXECUTION_SPEED } else { 0 },
        };
        let _ = SetProcessInformation(
            h,
            PROCESS_POWER_THROTTLING_INFO_CLASS,
            (&raw const state).cast::<c_void>(),
            size_of::<ProcessPowerThrottlingState>() as u32,
        );
        CloseHandle(h);
        if !p_ok {
            return Err(format!("SetPriorityClass failed for PID {pid} ({name})"));
        }
    }
    Ok(format!("PID {pid} ({name}) -> {mode}"))
}

pub fn kill_pid(pid: u32) -> Result<String, String> {
    if pid <= 4 || pid == std::process::id() {
        return Err("Refusing to terminate System or self PID".into());
    }
    let Some(name) = find_proc_name(pid) else {
        return Err(format!("PID {pid} not found"));
    };
    if is_protected_name(&name) {
        return Err(format!("Refusing to terminate protected OS/Shell process: {name}"));
    }
    // SAFETY: Terminates only user-selected non-protected process and closes handle.
    unsafe {
        let h = OpenProcess(PROCESS_TERMINATE, 0, pid);
        if h == 0 || h == INVALID_HANDLE_VALUE {
            return Err(format!("Access denied terminating PID {pid} ({name})"));
        }
        let ok = TerminateProcess(h, 1) != 0;
        CloseHandle(h);
        if !ok {
            return Err(format!("TerminateProcess failed for PID {pid} ({name})"));
        }
    }
    Ok(format!("Terminated PID {pid} ({name})"))
}

pub fn print_cli_top(limit: usize) {
    // Prime CPU tracker then sample over 250ms for live CPU%
    let _ = capture_snapshot();
    std::thread::sleep(std::time::Duration::from_millis(250));
    let snap = capture_snapshot();
    println!(
        "=== RustWin Live Task Manager | RAM {:.1}/{:.1} GB ({}%) | CPU {:.1}% | {} procs ===",
        snap.used_ram_gb, snap.total_ram_gb, snap.ram_load_pct, snap.total_cpu_pct, snap.proc_count
    );
    println!(
        "{:>7}  {:<28}  {:>6}  {:>9}  {:>8}  {:>4}  PRIORITY",
        "PID", "PROCESS", "CPU%", "RAM (MB)", "VRAM", "THR"
    );
    println!("{}", "-".repeat(78));
    for p in snap.procs.into_iter().take(limit) {
        let short: String = p.name.chars().take(28).collect();
        let vram = if p.vram_mib > 0 { format!("{}M", p.vram_mib) } else { "-".into() };
        let prot = if p.protected { " [PROT]" } else { "" };
        println!(
            "{:>7}  {short:<28}  {:>5.1}%  {:>9.1}  {:>8}  {:>4}  {}{prot}",
            p.pid, p.cpu_pct, p.ram_mb, vram, p.threads, p.priority
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protects_critical_os_and_rustwin_shell_processes() {
        assert!(is_protected_name("dwm.exe"));
        assert!(is_protected_name("rustyfiles-shellguard.exe"));
        assert!(is_protected_name("RUSTYFILES.EXE"));
        assert!(is_protected_name("audiodg.exe"));
        assert!(!is_protected_name("brave.exe"));
        assert!(!is_protected_name("notepad.exe"));
    }

    #[test]
    fn refuses_to_kill_system_or_self_pid() {
        assert!(kill_pid(0).is_err());
        assert!(kill_pid(4).is_err());
        assert!(kill_pid(std::process::id()).is_err());
    }
}
