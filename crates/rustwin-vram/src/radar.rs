//! Read-Only User-Mode Anomaly Radar + `<500ms` Hung Window & Zombie Process Detector.
//!
//! Pure-Rust (`std`-only, 0 external crates, `Apache-2.0`) Windows 11 telemetry module:
//! 1. **System-Wide Process Snapshot (`snapshot_processes_nt`)**:
//!    Queries `ntdll.dll!NtQuerySystemInformation(SystemProcessInformation = 5)` using an
//!    8-byte aligned `Vec<u64>` buffer. Requires zero per-process handles and `<0.5%` CPU.
//! 2. **Stateful EWMA Anomaly Radar (`AnomalyRadar`)**:
//!    Tracks PID-reuse-safe `(pid, create_time_100ns)` EWMA baselines for RAM MiB, handle count,
//!    and CPU deltas with warm-up gating (`>= 3` samples) and automatic dead-entry pruning.
//! 3. **Hung Window Detector (`scan_hung_windows`, `request_graceful_close`)**:
//!    Enumerates visible, non-cloaked top-level windows via `EnumWindows`, probes via
//!    `IsHungAppWindow` + `SendMessageTimeoutW(WM_NULL, SMTO_ABORTIFHUNG | SMTO_BLOCK)`,
//!    enriches with NT process metadata, and protects critical Windows system processes.

use std::collections::HashMap;
use std::ffi::c_void;
use std::mem::size_of;
use std::ptr::null_mut;
use std::sync::OnceLock;

// ---------------------------------------------------------------------------
// Win32 / NT constants & dynamic System32 DLL loader
// ---------------------------------------------------------------------------

const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;

const SYSTEM_PROCESS_INFORMATION_CLASS: u32 = 5;
const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004u32 as i32;

const WM_NULL: u32 = 0x0000;
const WM_CLOSE: u32 = 0x0010;
const HWND_BROADCAST: usize = 0xFFFF;
const SMTO_BLOCK: u32 = 0x0001;
const SMTO_ABORTIFHUNG: u32 = 0x0002;
const DWMWA_CLOAKED: u32 = 14;
const ERROR_TIMEOUT: u32 = 1460;

const BYTES_PER_MIB: f64 = 1024.0 * 1024.0;

/// Critical Windows system processes that must NEVER be targeted for termination.
pub const CRITICAL_SYSTEM_PROCESSES: &[&str] = &[
    "csrss.exe",
    "lsass.exe",
    "dwm.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "smss.exe",
];

/// Returns `true` if `name` (basename or full path) matches a critical Windows system process.
pub fn is_critical_system_process(name: &str) -> bool {
    let base = name
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(name)
        .trim();
    CRITICAL_SYSTEM_PROCESSES
        .iter()
        .any(|crit| base.eq_ignore_ascii_case(crit))
}

#[link(name = "kernel32")]
unsafe extern "system" {
    #[link_name = "LoadLibraryExW"]
    fn radar_load_library_ex_w(
        lp_lib_file_name: *const u16,
        h_file: isize,
        dw_flags: u32,
    ) -> isize;
    #[link_name = "GetProcAddress"]
    fn radar_get_proc_address(h_module: isize, lp_proc_name: *const u8) -> *const c_void;
    fn GetLastError() -> u32;
}

fn load_system32_dll(name: &str) -> *mut c_void {
    let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe { radar_load_library_ex_w(wide.as_ptr(), 0, LOAD_LIBRARY_SEARCH_SYSTEM32) as *mut c_void }
}

unsafe fn load_proc(module: *mut c_void, symbol_nul: &[u8]) -> *mut c_void {
    if module.is_null() {
        return null_mut();
    }
    unsafe { radar_get_proc_address(module as isize, symbol_nul.as_ptr()) as *mut c_void }
}

type FnNtQuerySystemInformation = unsafe extern "system" fn(
    system_information_class: u32,
    system_information: *mut c_void,
    system_information_length: u32,
    return_length: *mut u32,
) -> i32;

type EnumWindowsProc = unsafe extern "system" fn(hwnd: *mut c_void, lparam: isize) -> i32;

type FnEnumWindows =
    unsafe extern "system" fn(lp_enum_func: EnumWindowsProc, lparam: isize) -> i32;
type FnIsWindow = unsafe extern "system" fn(hwnd: *mut c_void) -> i32;
type FnIsWindowVisible = unsafe extern "system" fn(hwnd: *mut c_void) -> i32;
type FnIsHungAppWindow = unsafe extern "system" fn(hwnd: *mut c_void) -> i32;
type FnSendMessageTimeoutW = unsafe extern "system" fn(
    hwnd: *mut c_void,
    msg: u32,
    wparam: usize,
    lparam: isize,
    fu_flags: u32,
    u_timeout: u32,
    lpdw_result: *mut usize,
) -> isize;
type FnGetWindowThreadProcessId =
    unsafe extern "system" fn(hwnd: *mut c_void, lpdw_process_id: *mut u32) -> u32;
type FnGetWindowTextW =
    unsafe extern "system" fn(hwnd: *mut c_void, lp_string: *mut u16, n_max_count: i32) -> i32;
type FnPostMessageW = unsafe extern "system" fn(
    hwnd: *mut c_void,
    msg: u32,
    wparam: usize,
    lparam: isize,
) -> i32;
type FnDwmGetWindowAttribute = unsafe extern "system" fn(
    hwnd: *mut c_void,
    dw_attribute: u32,
    pv_attribute: *mut c_void,
    cb_attribute: u32,
) -> i32;

struct NtApi {
    nt_query_system_information: Option<FnNtQuerySystemInformation>,
}

struct User32Api {
    enum_windows: Option<FnEnumWindows>,
    is_window: Option<FnIsWindow>,
    is_window_visible: Option<FnIsWindowVisible>,
    is_hung_app_window: Option<FnIsHungAppWindow>,
    send_message_timeout_w: Option<FnSendMessageTimeoutW>,
    get_window_thread_process_id: Option<FnGetWindowThreadProcessId>,
    get_window_text_w: Option<FnGetWindowTextW>,
    post_message_w: Option<FnPostMessageW>,
    dwm_get_window_attribute: Option<FnDwmGetWindowAttribute>,
}

fn nt_api() -> &'static NtApi {
    static API: OnceLock<NtApi> = OnceLock::new();
    API.get_or_init(|| unsafe {
        let ntdll = load_system32_dll("ntdll.dll");
        let p = load_proc(ntdll, b"NtQuerySystemInformation\0");
        NtApi {
            nt_query_system_information: if p.is_null() {
                None
            } else {
                Some(std::mem::transmute::<*mut c_void, FnNtQuerySystemInformation>(p))
            },
        }
    })
}

fn user32_api() -> &'static User32Api {
    static API: OnceLock<User32Api> = OnceLock::new();
    API.get_or_init(|| unsafe {
        let user32 = load_system32_dll("user32.dll");
        let dwmapi = load_system32_dll("dwmapi.dll");

        macro_rules! resolve {
            ($mod:expr, $name:literal, $ty:ty) => {{
                let p = load_proc($mod, concat!($name, "\0").as_bytes());
                if p.is_null() {
                    None
                } else {
                    Some(std::mem::transmute::<*mut c_void, $ty>(p))
                }
            }};
        }

        User32Api {
            enum_windows: resolve!(user32, "EnumWindows", FnEnumWindows),
            is_window: resolve!(user32, "IsWindow", FnIsWindow),
            is_window_visible: resolve!(user32, "IsWindowVisible", FnIsWindowVisible),
            is_hung_app_window: resolve!(user32, "IsHungAppWindow", FnIsHungAppWindow),
            send_message_timeout_w: resolve!(user32, "SendMessageTimeoutW", FnSendMessageTimeoutW),
            get_window_thread_process_id: resolve!(
                user32,
                "GetWindowThreadProcessId",
                FnGetWindowThreadProcessId
            ),
            get_window_text_w: resolve!(user32, "GetWindowTextW", FnGetWindowTextW),
            post_message_w: resolve!(user32, "PostMessageW", FnPostMessageW),
            dwm_get_window_attribute: resolve!(
                dwmapi,
                "DwmGetWindowAttribute",
                FnDwmGetWindowAttribute
            ),
        }
    })
}

// ---------------------------------------------------------------------------
// 1. System-Wide Process Snapshot (NtQuerySystemInformation(5), 8-byte aligned)
// ---------------------------------------------------------------------------

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *const u16,
}

/// Exact Windows 10/11 `SYSTEM_PROCESS_INFORMATION` layout (256 bytes on x64).
#[repr(C)]
struct SystemProcessInformation {
    next_entry_offset: u32,
    number_of_threads: u32,
    working_set_private_size: i64,
    hard_fault_count: u32,
    number_of_threads_high_watermark: u32,
    cycle_time: u64,
    create_time: i64,
    user_time: i64,
    kernel_time: i64,
    image_name: UnicodeString,
    base_priority: i32,
    unique_process_id: usize,
    inherited_from_unique_process_id: usize,
    handle_count: u32,
    session_id: u32,
    unique_process_key: usize,
    peak_virtual_size: usize,
    virtual_size: usize,
    page_fault_count: u32,
    peak_working_set_size: usize,
    working_set_size: usize,
    quota_peak_paged_pool_usage: usize,
    quota_paged_pool_usage: usize,
    quota_peak_non_paged_pool_usage: usize,
    quota_non_paged_pool_usage: usize,
    pagefile_usage: usize,
    peak_pagefile_usage: usize,
    private_page_count: usize,
    read_operation_count: i64,
    write_operation_count: i64,
    other_operation_count: i64,
    read_transfer_count: i64,
    write_transfer_count: i64,
    other_transfer_count: i64,
}

/// Snapshot telemetry for a single Windows process from `NtQuerySystemInformation(5)`.
#[derive(Debug, Clone, PartialEq)]
pub struct ProcTelemetry {
    pub pid: u32,
    pub parent_pid: u32,
    pub name: String,
    pub create_time_100ns: i64,
    pub cpu_time_100ns: i64,
    pub working_set_mib: f64,
    pub private_mib: f64,
    pub handle_count: u32,
    pub thread_count: u32,
}

impl ProcTelemetry {
    pub fn to_json(&self) -> String {
        format!(
            concat!(
                "{{\"pid\":{},\"parent_pid\":{},\"name\":\"{}\",",
                "\"create_time_100ns\":{},\"cpu_time_100ns\":{},",
                "\"working_set_mib\":{:.2},\"private_mib\":{:.2},",
                "\"handle_count\":{},\"thread_count\":{}}}"
            ),
            self.pid,
            self.parent_pid,
            escape_json(&self.name),
            self.create_time_100ns,
            self.cpu_time_100ns,
            sanitize_f64(self.working_set_mib),
            sanitize_f64(self.private_mib),
            self.handle_count,
            self.thread_count
        )
    }
}

/// Queries all running processes via `ntdll.dll!NtQuerySystemInformation(5)` into an
/// 8-byte aligned `Vec<u64>` buffer. Zero per-process handles required.
pub fn snapshot_processes_nt() -> Result<Vec<ProcTelemetry>, String> {
    let query_fn = nt_api()
        .nt_query_system_information
        .ok_or_else(|| "ntdll.dll!NtQuerySystemInformation unavailable".to_string())?;

    // Start at 512 KiB (65,536 u64s = 8-byte aligned), cap at 128 MiB across retries.
    let mut cap_bytes: usize = 512 * 1024;
    const MAX_CAP_BYTES: usize = 128 * 1024 * 1024;
    let mut buf: Vec<u64> = Vec::new();
    let mut valid_bytes: usize = 0;

    for attempt in 0..12 {
        let words = cap_bytes.div_ceil(size_of::<u64>());
        buf.resize(words, 0u64);
        let buf_byte_len = (buf.len() * size_of::<u64>()) as u32;
        let mut ret_len: u32 = 0;

        let status = unsafe {
            query_fn(
                SYSTEM_PROCESS_INFORMATION_CLASS,
                buf.as_mut_ptr().cast::<c_void>(),
                buf_byte_len,
                &mut ret_len,
            )
        };

        if status >= 0 {
            valid_bytes = if ret_len > 0 {
                (ret_len as usize).min(buf.len() * size_of::<u64>())
            } else {
                buf.len() * size_of::<u64>()
            };
            break;
        }

        if status == STATUS_INFO_LENGTH_MISMATCH {
            // Grow generously to absorb newly spawned processes between retries.
            let needed = (ret_len as usize).saturating_add(128 * 1024);
            let next = needed.max(cap_bytes.saturating_mul(2));
            if next > MAX_CAP_BYTES || attempt == 11 {
                return Err(format!(
                    "NtQuerySystemInformation(5) buffer exceeded limit ({next} bytes)"
                ));
            }
            cap_bytes = next;
            continue;
        }

        return Err(format!(
            "NtQuerySystemInformation(5) failed with NTSTATUS 0x{:08X}",
            status as u32
        ));
    }

    if valid_bytes < size_of::<SystemProcessInformation>() {
        return Ok(Vec::new());
    }

    let base_ptr = buf.as_ptr().cast::<u8>();
    let buf_start = base_ptr as usize;
    let buf_end = buf_start.saturating_add(valid_bytes);

    let mut out = Vec::with_capacity(256);
    let mut offset: usize = 0;

    loop {
        if offset
            .checked_add(size_of::<SystemProcessInformation>())
            .is_none_or(|end| end > valid_bytes)
        {
            break;
        }

        // SAFETY: `buf` is 8-byte aligned and NT aligns each entry on 8-byte boundaries;
        // `read_unaligned` further guards against any unexpected offset alignment.
        let entry = unsafe {
            base_ptr
                .add(offset)
                .cast::<SystemProcessInformation>()
                .read_unaligned()
        };

        let pid = entry.unique_process_id as u32;
        let parent_pid = entry.inherited_from_unique_process_id as u32;

        let name = decode_unicode_string_bounded(&entry.image_name, buf_start, buf_end, pid);
        let cpu_time_100ns = entry.user_time.saturating_add(entry.kernel_time);
        let working_set_mib = (entry.working_set_size as f64) / BYTES_PER_MIB;
        let private_bytes = if entry.private_page_count > 0 {
            entry.private_page_count
        } else {
            entry.pagefile_usage
        };
        let private_mib = (private_bytes as f64) / BYTES_PER_MIB;

        out.push(ProcTelemetry {
            pid,
            parent_pid,
            name,
            create_time_100ns: entry.create_time,
            cpu_time_100ns,
            working_set_mib,
            private_mib,
            handle_count: entry.handle_count,
            thread_count: entry.number_of_threads,
        });

        if entry.next_entry_offset == 0 {
            break;
        }
        let step = entry.next_entry_offset as usize;
        match offset.checked_add(step) {
            Some(next) if next > offset && next < valid_bytes => offset = next,
            _ => break,
        }
    }

    Ok(out)
}

fn decode_unicode_string_bounded(
    us: &UnicodeString,
    buf_start: usize,
    buf_end: usize,
    pid: u32,
) -> String {
    let byte_len = us.length as usize;
    if !us.buffer.is_null() && byte_len >= 2 && byte_len.is_multiple_of(2) {
        let ptr_addr = us.buffer as usize;
        if ptr_addr >= buf_start
            && ptr_addr.checked_add(byte_len).is_some_and(|e| e <= buf_end)
            && ptr_addr.is_multiple_of(2)
        {
            let slice = unsafe { std::slice::from_raw_parts(us.buffer, byte_len / 2) };
            let decoded = String::from_utf16_lossy(slice);
            let trimmed = decoded.trim_end_matches('\0');
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }

    match pid {
        0 => "System Idle Process".to_string(),
        4 => "System".to_string(),
        _ => format!("pid-{pid}"),
    }
}

// ---------------------------------------------------------------------------
// 2. Stateful EWMA Anomaly Radar (PID-reuse safe)
// ---------------------------------------------------------------------------

/// Classification of a detected process anomaly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnomalyKind {
    RamSpike,
    HandleLeak,
    CpuRunaway,
    ZombieOrphan,
}

impl AnomalyKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RamSpike => "ram_spike",
            Self::HandleLeak => "handle_leak",
            Self::CpuRunaway => "cpu_runaway",
            Self::ZombieOrphan => "zombie_orphan",
        }
    }
}

/// Structured anomaly alert emitted by [`AnomalyRadar::ingest`].
#[derive(Debug, Clone, PartialEq)]
pub struct ProcessAnomaly {
    pub pid: u32,
    pub create_time_100ns: i64,
    pub name: String,
    pub kind: AnomalyKind,
    pub severity: &'static str,
    pub detail: String,
    pub current_val: f64,
    pub baseline_val: f64,
}

impl ProcessAnomaly {
    pub fn to_json(&self) -> String {
        format!(
            concat!(
                "{{\"pid\":{},\"create_time_100ns\":{},\"name\":\"{}\",",
                "\"kind\":\"{}\",\"severity\":\"{}\",\"detail\":\"{}\",",
                "\"current_val\":{:.2},\"baseline_val\":{:.2}}}"
            ),
            self.pid,
            self.create_time_100ns,
            escape_json(&self.name),
            self.kind.as_str(),
            escape_json(self.severity),
            escape_json(&self.detail),
            sanitize_f64(self.current_val),
            sanitize_f64(self.baseline_val)
        )
    }
}

#[derive(Debug, Clone)]
struct ProcBaseline {
    samples: u32,
    ewma_ram_mib: f64,
    ewma_handles: f64,
    last_cpu_100ns: i64,
    ewma_cpu_delta_100ns: f64,
    cpu_delta_samples: u32,
    consecutive_high_cpu: u32,
    seen_generation: u64,
}

/// Stateful EWMA anomaly detector keyed by `(pid, create_time_100ns)` to prevent
/// false positives on Windows PID reuse and keep memory bounded via dead-entry pruning.
#[derive(Debug, Default)]
pub struct AnomalyRadar {
    entries: HashMap<(u32, i64), ProcBaseline>,
    generation: u64,
}

impl AnomalyRadar {
    const EWMA_ALPHA: f64 = 0.25;
    const WARMUP_SAMPLES: u32 = 3;

    // RAM spike: +250 MiB absolute jump AND >= 2.5x EWMA baseline.
    const RAM_SPIKE_MIN_DELTA_MIB: f64 = 250.0;
    const RAM_SPIKE_MIN_RATIO: f64 = 2.5;
    const RAM_SPIKE_CRITICAL_DELTA_MIB: f64 = 1024.0;

    // Handle leak: >= 3000 handles AND +500 above EWMA baseline.
    const HANDLE_LEAK_MIN_TOTAL: f64 = 3000.0;
    const HANDLE_LEAK_MIN_DELTA: f64 = 500.0;
    const HANDLE_LEAK_CRITICAL_TOTAL: f64 = 10_000.0;

    // CPU runaway: >= 2.0 CPU-seconds (20,000,000 * 100ns) per ingest AND >= 4.0x EWMA delta,
    // OR >= 4.0 CPU-seconds sustained for 3 consecutive ticks.
    const CPU_SPIKE_MIN_DELTA_100NS: f64 = 20_000_000.0;
    const CPU_SPIKE_MIN_RATIO: f64 = 4.0;
    const CPU_SUSTAINED_DELTA_100NS: f64 = 40_000_000.0;
    const CPU_SUSTAINED_TICKS: u32 = 3;

    pub fn new() -> Self {
        Self::default()
    }

    /// Number of currently tracked live `(pid, create_time_100ns)` baselines.
    pub fn tracked_count(&self) -> usize {
        self.entries.len()
    }

    /// Ingests a fresh process snapshot, evaluates EWMA anomaly rules, updates baselines,
    /// and prunes any exited `(pid, create_time_100ns)` entries.
    pub fn ingest(&mut self, procs: &[ProcTelemetry]) -> Vec<ProcessAnomaly> {
        self.generation = self.generation.wrapping_add(1);
        let cur_gen = self.generation;
        let mut anomalies = Vec::new();

        for p in procs {
            // Skip System Idle Process (PID 0) from EWMA anomaly checks.
            if p.pid == 0 {
                continue;
            }

            // 1. Zombie / Orphan check: 0 threads on a non-kernel user process (pid > 4).
            if p.pid > 4 && p.thread_count == 0 {
                anomalies.push(ProcessAnomaly {
                    pid: p.pid,
                    create_time_100ns: p.create_time_100ns,
                    name: p.name.clone(),
                    kind: AnomalyKind::ZombieOrphan,
                    severity: "high",
                    detail: format!(
                        "process '{}' (pid {}) has 0 active threads (zombie/orphan handle holder)",
                        p.name, p.pid
                    ),
                    current_val: 0.0,
                    baseline_val: 1.0,
                });
            }

            let ram_mib = p.working_set_mib.max(p.private_mib).max(0.0);
            let handles = p.handle_count as f64;
            let key = (p.pid, p.create_time_100ns);

            match self.entries.get_mut(&key) {
                None => {
                    self.entries.insert(
                        key,
                        ProcBaseline {
                            samples: 1,
                            ewma_ram_mib: ram_mib,
                            ewma_handles: handles,
                            last_cpu_100ns: p.cpu_time_100ns,
                            ewma_cpu_delta_100ns: 0.0,
                            cpu_delta_samples: 0,
                            consecutive_high_cpu: 0,
                            seen_generation: cur_gen,
                        },
                    );
                }
                Some(state) => {
                    state.seen_generation = cur_gen;

                    let cpu_delta = p
                        .cpu_time_100ns
                        .saturating_sub(state.last_cpu_100ns)
                        .max(0) as f64;
                    state.last_cpu_100ns = p.cpu_time_100ns;

                    if cpu_delta >= Self::CPU_SUSTAINED_DELTA_100NS {
                        state.consecutive_high_cpu = state.consecutive_high_cpu.saturating_add(1);
                    } else {
                        state.consecutive_high_cpu = 0;
                    }

                    // Evaluate EWMA rules only after warm-up (>= 3 samples).
                    if state.samples >= Self::WARMUP_SAMPLES {
                        // 2. RAM Spike
                        let ram_delta = ram_mib - state.ewma_ram_mib;
                        let ram_ratio = ram_mib / state.ewma_ram_mib.max(1.0);
                        if ram_delta >= Self::RAM_SPIKE_MIN_DELTA_MIB
                            && ram_ratio >= Self::RAM_SPIKE_MIN_RATIO
                        {
                            let severity = if ram_delta >= Self::RAM_SPIKE_CRITICAL_DELTA_MIB {
                                "critical"
                            } else {
                                "high"
                            };
                            anomalies.push(ProcessAnomaly {
                                pid: p.pid,
                                create_time_100ns: p.create_time_100ns,
                                name: p.name.clone(),
                                kind: AnomalyKind::RamSpike,
                                severity,
                                detail: format!(
                                    "RAM jumped to {:.1} MiB (+{:.1} MiB, {:.2}x EWMA {:.1} MiB)",
                                    ram_mib, ram_delta, ram_ratio, state.ewma_ram_mib
                                ),
                                current_val: ram_mib,
                                baseline_val: state.ewma_ram_mib,
                            });
                        }

                        // 3. Handle Leak
                        let handle_delta = handles - state.ewma_handles;
                        if handles >= Self::HANDLE_LEAK_MIN_TOTAL
                            && handle_delta >= Self::HANDLE_LEAK_MIN_DELTA
                        {
                            let severity = if handles >= Self::HANDLE_LEAK_CRITICAL_TOTAL {
                                "critical"
                            } else {
                                "high"
                            };
                            anomalies.push(ProcessAnomaly {
                                pid: p.pid,
                                create_time_100ns: p.create_time_100ns,
                                name: p.name.clone(),
                                kind: AnomalyKind::HandleLeak,
                                severity,
                                detail: format!(
                                    "handles reached {:.0} (+{:.0} above EWMA {:.0})",
                                    handles, handle_delta, state.ewma_handles
                                ),
                                current_val: handles,
                                baseline_val: state.ewma_handles,
                            });
                        }

                        // 4. CPU Runaway (requires >= 3 prior delta samples)
                        if state.cpu_delta_samples >= Self::WARMUP_SAMPLES {
                            let baseline_floor = state.ewma_cpu_delta_100ns.max(1_000_000.0);
                            let spike = cpu_delta >= Self::CPU_SPIKE_MIN_DELTA_100NS
                                && cpu_delta >= baseline_floor * Self::CPU_SPIKE_MIN_RATIO;
                            let sustained = state.consecutive_high_cpu >= Self::CPU_SUSTAINED_TICKS;

                            if spike || sustained {
                                let cur_ms = cpu_delta / 10_000.0;
                                let base_ms = state.ewma_cpu_delta_100ns / 10_000.0;
                                let severity = if sustained { "critical" } else { "high" };
                                anomalies.push(ProcessAnomaly {
                                    pid: p.pid,
                                    create_time_100ns: p.create_time_100ns,
                                    name: p.name.clone(),
                                    kind: AnomalyKind::CpuRunaway,
                                    severity,
                                    detail: format!(
                                        "CPU delta {:.1} ms vs EWMA {:.1} ms{}",
                                        cur_ms,
                                        base_ms,
                                        if sustained { " (sustained)" } else { "" }
                                    ),
                                    current_val: cur_ms,
                                    baseline_val: base_ms,
                                });
                            }
                        }
                    }

                    // Update EWMA baselines after evaluation.
                    state.ewma_ram_mib = Self::EWMA_ALPHA * ram_mib
                        + (1.0 - Self::EWMA_ALPHA) * state.ewma_ram_mib;
                    state.ewma_handles = Self::EWMA_ALPHA * handles
                        + (1.0 - Self::EWMA_ALPHA) * state.ewma_handles;

                    if state.cpu_delta_samples == 0 {
                        state.ewma_cpu_delta_100ns = cpu_delta;
                    } else {
                        state.ewma_cpu_delta_100ns = Self::EWMA_ALPHA * cpu_delta
                            + (1.0 - Self::EWMA_ALPHA) * state.ewma_cpu_delta_100ns;
                    }
                    state.cpu_delta_samples = state.cpu_delta_samples.saturating_add(1);
                    state.samples = state.samples.saturating_add(1);
                }
            }
        }

        // Prune dead (pid, create_time_100ns) entries to keep memory strictly bounded.
        self.entries.retain(|_, v| v.seen_generation == cur_gen);

        anomalies
    }
}

// ---------------------------------------------------------------------------
// 3. Hung Window Detector (<500ms, zero per-process handles)
// ---------------------------------------------------------------------------

/// Metadata for an unresponsive visible top-level window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HungWindowInfo {
    pub hwnd: usize,
    pub pid: u32,
    pub create_time_100ns: Option<i64>,
    pub title: String,
    pub process_name: String,
    pub is_critical_system: bool,
}

impl HungWindowInfo {
    pub fn to_json(&self) -> String {
        let create_time_json = match self.create_time_100ns {
            Some(t) => t.to_string(),
            None => "null".to_string(),
        };
        format!(
            concat!(
                "{{\"hwnd\":{},\"pid\":{},\"create_time_100ns\":{},",
                "\"title\":\"{}\",\"process_name\":\"{}\",\"is_critical_system\":{}}}"
            ),
            self.hwnd,
            self.pid,
            create_time_json,
            escape_json(&self.title),
            escape_json(&self.process_name),
            self.is_critical_system
        )
    }
}

struct EnumScanCtx {
    api: &'static User32Api,
    timeout_ms: u32,
    hits: Vec<(usize, u32, String)>,
}

unsafe extern "system" fn enum_hung_windows_cb(hwnd: *mut c_void, lparam: isize) -> i32 {
    if hwnd.is_null() || lparam == 0 {
        return 1;
    }
    let ctx = unsafe { &mut *(lparam as *mut EnumScanCtx) };

    // 1. Visible top-level window only.
    let Some(is_visible) = ctx.api.is_window_visible else {
        return 0;
    };
    if unsafe { is_visible(hwnd) } == 0 {
        return 1;
    }

    // 2. Skip DWM-cloaked windows (suspended UWP / other virtual desktops).
    if let Some(dwm_attr) = ctx.api.dwm_get_window_attribute {
        let mut cloaked: u32 = 0;
        let hr = unsafe {
            dwm_attr(
                hwnd,
                DWMWA_CLOAKED,
                (&mut cloaked as *mut u32).cast::<c_void>(),
                size_of::<u32>() as u32,
            )
        };
        if hr == 0 && cloaked != 0 {
            return 1;
        }
    }

    // 3. Fast O(1) IsHungAppWindow check, followed by bounded SendMessageTimeoutW(WM_NULL).
    let mut is_hung = false;
    if let Some(is_hung_fn) = ctx.api.is_hung_app_window
        && unsafe { is_hung_fn(hwnd) } != 0
    {
        is_hung = true;
    }

    if !is_hung
        && let Some(send_timeout) = ctx.api.send_message_timeout_w
    {
        let mut result: usize = 0;
        let ok = unsafe {
            send_timeout(
                hwnd,
                WM_NULL,
                0,
                0,
                SMTO_ABORTIFHUNG | SMTO_BLOCK,
                ctx.timeout_ms,
                &mut result,
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            // Distinguish genuine timeout/hang from UIPI ERROR_ACCESS_DENIED (5) or
            // transient ERROR_INVALID_WINDOW_HANDLE (1400).
            if err == ERROR_TIMEOUT || err == 0 {
                is_hung = true;
            }
        }
    }

    if !is_hung {
        return 1;
    }

    // 4. Resolve owning PID and window title.
    let mut pid: u32 = 0;
    if let Some(get_pid) = ctx.api.get_window_thread_process_id {
        unsafe {
            get_pid(hwnd, &mut pid);
        }
    }

    let title = read_window_title(ctx.api, hwnd);
    ctx.hits.push((hwnd as usize, pid, title));
    1
}

fn read_window_title(api: &User32Api, hwnd: *mut c_void) -> String {
    let Some(get_text) = api.get_window_text_w else {
        return String::new();
    };
    let mut buf = [0u16; 256];
    let len = unsafe { get_text(hwnd, buf.as_mut_ptr(), buf.len() as i32) };
    if len <= 0 {
        return String::new();
    }
    let slice = &buf[..(len as usize).min(buf.len())];
    String::from_utf16_lossy(slice)
}

/// Scans visible, non-cloaked top-level windows for unresponsive UI threads.
///
/// `timeout_ms` is clamped to `50..=500` ms. Enriches detected windows with
/// `create_time_100ns` and `process_name` from [`snapshot_processes_nt`], and flags
/// critical Windows system processes with `is_critical_system = true`.
pub fn scan_hung_windows(timeout_ms: u32) -> Vec<HungWindowInfo> {
    let api = user32_api();
    let Some(enum_windows) = api.enum_windows else {
        return Vec::new();
    };

    let mut ctx = EnumScanCtx {
        api,
        timeout_ms: timeout_ms.clamp(50, 500),
        hits: Vec::new(),
    };

    unsafe {
        enum_windows(enum_hung_windows_cb, (&mut ctx as *mut EnumScanCtx) as isize);
    }

    if ctx.hits.is_empty() {
        return Vec::new();
    }

    // Enrich lazily via a single read-only NT process snapshot.
    let proc_map: HashMap<u32, (i64, String)> = snapshot_processes_nt()
        .unwrap_or_default()
        .into_iter()
        .map(|p| (p.pid, (p.create_time_100ns, p.name)))
        .collect();

    ctx.hits
        .into_iter()
        .map(|(hwnd, pid, title)| {
            let (create_time_100ns, process_name) = match proc_map.get(&pid) {
                Some((ct, name)) => (Some(*ct), name.clone()),
                None => (None, format!("pid-{pid}")),
            };
            let is_critical_system = is_critical_system_process(&process_name);
            HungWindowInfo {
                hwnd,
                pid,
                create_time_100ns,
                title,
                process_name,
                is_critical_system,
            }
        })
        .collect()
}

/// Posts `WM_CLOSE` asynchronously to `hwnd` (`PostMessageW(hwnd, WM_CLOSE, 0, 0)`).
///
/// Fail-closed safety guards (zero per-process handles):
/// 1. Rejects `hwnd == 0` and `hwnd == 0xFFFF` (`HWND_BROADCAST`).
/// 2. Verifies `IsWindow(hwnd) != 0`.
/// 3. Resolves owner PID via `GetWindowThreadProcessId`; rejects `pid <= 4`.
/// 4. Looks up `pid` in `snapshot_processes_nt()`; rejects if not found or if
///    `is_critical_system_process(&proc.name)` is `true`.
pub fn request_graceful_close(hwnd: usize) -> bool {
    if hwnd == 0 || hwnd == HWND_BROADCAST {
        return false;
    }

    let api = user32_api();
    let (Some(is_window), Some(get_pid), Some(post_msg)) = (
        api.is_window,
        api.get_window_thread_process_id,
        api.post_message_w,
    ) else {
        return false;
    };

    let hwnd_ptr = hwnd as *mut c_void;
    if unsafe { is_window(hwnd_ptr) } == 0 {
        return false;
    }

    let mut pid: u32 = 0;
    unsafe {
        get_pid(hwnd_ptr, &mut pid);
    }
    if pid <= 4 {
        return false;
    }

    let Ok(procs) = snapshot_processes_nt() else {
        return false;
    };
    let Some(owner) = procs.iter().find(|p| p.pid == pid) else {
        return false;
    };
    if is_critical_system_process(&owner.name) {
        return false;
    }

    unsafe { post_msg(hwnd_ptr, WM_CLOSE, 0, 0) != 0 }
}

// ---------------------------------------------------------------------------
// 4. Hand-Written JSON Helpers (RFC 8259 compliant, 0 external crates)
// ---------------------------------------------------------------------------

/// Serializes a slice of [`ProcessAnomaly`] to a JSON array string.
pub fn anomalies_to_json(items: &[ProcessAnomaly]) -> String {
    let mut out = String::with_capacity(items.len() * 160 + 2);
    out.push('[');
    for (i, item) in items.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&item.to_json());
    }
    out.push(']');
    out
}

/// Serializes a slice of [`HungWindowInfo`] to a JSON array string.
pub fn hung_windows_to_json(items: &[HungWindowInfo]) -> String {
    let mut out = String::with_capacity(items.len() * 160 + 2);
    out.push('[');
    for (i, item) in items.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&item.to_json());
    }
    out.push(']');
    out
}

fn sanitize_f64(v: f64) -> f64 {
    if v.is_finite() { v } else { 0.0 }
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

// ---------------------------------------------------------------------------
// 5. Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_proc(
        pid: u32,
        create_time_100ns: i64,
        name: &str,
        ws_mib: f64,
        handles: u32,
        threads: u32,
        cpu_100ns: i64,
    ) -> ProcTelemetry {
        ProcTelemetry {
            pid,
            parent_pid: 4,
            name: name.to_string(),
            create_time_100ns,
            cpu_time_100ns: cpu_100ns,
            working_set_mib: ws_mib,
            private_mib: ws_mib * 0.9,
            handle_count: handles,
            thread_count: threads,
        }
    }

    #[test]
    fn test_system_process_information_x64_size() {
        #[cfg(target_pointer_width = "64")]
        assert_eq!(size_of::<SystemProcessInformation>(), 256);
    }

    #[test]
    fn test_anomaly_radar_warmup_zero_false_positives() {
        let mut radar = AnomalyRadar::new();
        for tick in 0..8 {
            let procs = vec![
                mk_proc(1000, 111_111, "steady.exe", 120.0, 400, 8, tick * 1_000_000),
                mk_proc(2000, 222_222, "editor.exe", 450.0, 1200, 16, tick * 2_000_000),
            ];
            let alerts = radar.ingest(&procs);
            assert!(
                alerts.is_empty(),
                "steady processes must produce 0 alerts on tick {tick}, got: {alerts:?}"
            );
        }
        assert_eq!(radar.tracked_count(), 2);
    }

    #[test]
    fn test_anomaly_radar_ram_spike() {
        let mut radar = AnomalyRadar::new();
        // 3 warm-up samples at 100 MiB
        for tick in 0..3 {
            let alerts = radar.ingest(&[mk_proc(
                4200,
                999_001,
                "leaker.exe",
                100.0,
                300,
                4,
                tick * 500_000,
            )]);
            assert!(alerts.is_empty());
        }
        // Sudden jump to 420 MiB (+320 MiB > +250 MiB, 4.2x > 2.5x EWMA)
        let alerts = radar.ingest(&[mk_proc(
            4200,
            999_001,
            "leaker.exe",
            420.0,
            300,
            4,
            2_000_000,
        )]);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].kind, AnomalyKind::RamSpike);
        assert_eq!(alerts[0].pid, 4200);
        assert_eq!(alerts[0].severity, "high");
        assert!(alerts[0].current_val >= 420.0);
        assert!((alerts[0].baseline_val - 100.0).abs() < 1.0);
    }

    #[test]
    fn test_anomaly_radar_handle_leak() {
        let mut radar = AnomalyRadar::new();
        // 3 warm-up samples at 2400 handles
        for tick in 0..3 {
            let alerts = radar.ingest(&[mk_proc(
                5100,
                888_001,
                "handles.exe",
                80.0,
                2400,
                6,
                tick * 100_000,
            )]);
            assert!(alerts.is_empty());
        }
        // Jump to 3200 handles (>= 3000 AND +800 >= +500 above baseline)
        let alerts = radar.ingest(&[mk_proc(
            5100,
            888_001,
            "handles.exe",
            80.0,
            3200,
            6,
            400_000,
        )]);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].kind, AnomalyKind::HandleLeak);
        assert_eq!(alerts[0].pid, 5100);
        assert_eq!(alerts[0].severity, "high");
    }

    #[test]
    fn test_anomaly_radar_cpu_runaway() {
        let mut radar = AnomalyRadar::new();
        // 4 warm-up ticks with low CPU delta (100ms = 1_000_000 * 100ns each)
        for tick in 0..4 {
            let alerts = radar.ingest(&[mk_proc(
                6100,
                777_001,
                "spinner.exe",
                90.0,
                200,
                4,
                tick * 1_000_000,
            )]);
            assert!(alerts.is_empty());
        }
        // Sudden 3.0 CPU-second burst (30_000_000 * 100ns)
        let alerts = radar.ingest(&[mk_proc(
            6100,
            777_001,
            "spinner.exe",
            90.0,
            200,
            4,
            33_000_000,
        )]);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].kind, AnomalyKind::CpuRunaway);
        assert_eq!(alerts[0].pid, 6100);
    }

    #[test]
    fn test_anomaly_radar_zombie_orphan() {
        let mut radar = AnomalyRadar::new();
        let alerts = radar.ingest(&[mk_proc(7777, 12345, "zombie.exe", 5.0, 12, 0, 0)]);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].kind, AnomalyKind::ZombieOrphan);
        assert_eq!(alerts[0].pid, 7777);
    }

    #[test]
    fn test_anomaly_radar_pid_reuse_isolation_and_pruning() {
        let mut radar = AnomalyRadar::new();
        // Process A with PID 9000 warms up at 50 MiB
        for tick in 0..4 {
            let alerts = radar.ingest(&[mk_proc(
                9000,
                100_000_001,
                "tiny.exe",
                50.0,
                100,
                2,
                tick * 100_000,
            )]);
            assert!(alerts.is_empty());
        }
        assert_eq!(radar.tracked_count(), 1);

        // Process A exits, Windows reuses PID 9000 for Process B with a new create_time_100ns
        // and immediately uses 600 MiB. Must NOT trigger a false RamSpike against Process A!
        let alerts = radar.ingest(&[mk_proc(
            9000,
            200_000_002,
            "heavy.exe",
            600.0,
            3500,
            12,
            50_000_000,
        )]);
        assert!(
            alerts.is_empty(),
            "PID reuse with new create_time_100ns must reset baseline, got: {alerts:?}"
        );
        // Old (9000, 100_000_001) must have been pruned; only the new entry remains.
        assert_eq!(radar.tracked_count(), 1);

        // When Process B also exits, tracked_count drops to 0.
        let alerts = radar.ingest(&[]);
        assert!(alerts.is_empty());
        assert_eq!(radar.tracked_count(), 0);
    }

    #[test]
    fn test_critical_system_process_protection() {
        for &proc_name in CRITICAL_SYSTEM_PROCESSES {
            assert!(is_critical_system_process(proc_name));
            assert!(is_critical_system_process(&proc_name.to_uppercase()));
            assert!(is_critical_system_process(&format!(
                "C:\\Windows\\System32\\{proc_name}"
            )));
        }
        assert!(!is_critical_system_process("notepad.exe"));
        assert!(!is_critical_system_process("chrome.exe"));
        assert!(!is_critical_system_process(""));
    }

    #[test]
    fn test_json_serialization() {
        let anomaly = ProcessAnomaly {
            pid: 1234,
            create_time_100ns: 133_000_000_000_000_000,
            name: "test\"app\\1.exe".to_string(),
            kind: AnomalyKind::RamSpike,
            severity: "high",
            detail: "line1\nline2".to_string(),
            current_val: 512.5,
            baseline_val: 100.25,
        };
        let j = anomaly.to_json();
        assert!(j.contains("\"pid\":1234"));
        assert!(j.contains("\"kind\":\"ram_spike\""));
        assert!(j.contains("\"name\":\"test\\\"app\\\\1.exe\""));
        assert!(j.contains("\"detail\":\"line1\\nline2\""));

        let hung = HungWindowInfo {
            hwnd: 0x1234,
            pid: 5678,
            create_time_100ns: None,
            title: "Frozen \"App\"".to_string(),
            process_name: "dwm.exe".to_string(),
            is_critical_system: true,
        };
        let hj = hung.to_json();
        assert!(hj.contains("\"create_time_100ns\":null"));
        assert!(hj.contains("\"title\":\"Frozen \\\"App\\\"\""));
        assert!(hj.contains("\"is_critical_system\":true"));

        assert!(anomalies_to_json(&[anomaly]).starts_with('['));
        assert!(hung_windows_to_json(&[hung]).ends_with(']'));
    }

    #[test]
    fn test_live_snapshot_processes_nt_smoke() {
        let procs = snapshot_processes_nt().expect("NtQuerySystemInformation(5) must succeed");
        assert!(
            procs.len() >= 10,
            "expected at least 10 live Windows processes, got {}",
            procs.len()
        );

        let my_pid = std::process::id();
        let me = procs
            .iter()
            .find(|p| p.pid == my_pid)
            .expect("current test process must appear in NT snapshot");
        assert!(!me.name.is_empty());
        assert!(me.working_set_mib > 0.0, "working_set_mib={}", me.working_set_mib);
        assert!(me.thread_count >= 1, "thread_count={}", me.thread_count);
        assert!(me.handle_count > 0, "handle_count={}", me.handle_count);
        assert!(me.create_time_100ns > 0, "create_time={}", me.create_time_100ns);
    }

    #[test]
    fn test_request_graceful_close_rejects_null_and_broadcast() {
        assert!(!request_graceful_close(0));
        assert!(!request_graceful_close(0xFFFF));
    }

    #[test]
    fn test_live_scan_hung_windows_smoke() {
        let _hung = scan_hung_windows(100);
        // Zero-hwnd and HWND_BROADCAST graceful close must safely return false.
        assert!(!request_graceful_close(0));
        assert!(!request_graceful_close(0xFFFF));
    }
}
