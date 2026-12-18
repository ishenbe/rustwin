//! `rustwind` — Always-On Native Rust OS Daemon & Live Desktop VRAM / EcoQoS Governor.
//!
//! Combines proven macOS + Linux resource governance in pure Win32/WDDM/DXGI/PDH Rust:
//! - Foreground-aware CPU EcoQoS + WDDM GPU scheduling priority (`D3DKMTSetProcessSchedulingPriorityClass`):
//!   demotes unfocused desktop hogs to CPU EcoQoS + GPU `IDLE`, restores `NORMAL` instantly on focus,
//!   and boosts active AI/3D compute workloads (`llama-server`, `python`, `UnrealEditor`) holding >=128 MiB
//!   to GPU `HIGH`. Process tracking is keyed by `(pid, creation_time)` to defeat PID reuse races.
//! - macOS App Nap / Wayland exact 2D Z-order window occlusion engine:
//!   minimizes >=99.5%-occluded idle background hog windows (`SW_SHOWMINNOACTIVE`, zero focus steal)
//!   under `compute` mode, active GPU lease, or VRAM >= threshold, triggering Chromium Viz
//!   `IDXGIDevice3::Trim()` & DWM 4K buffer release + gentle CPU working-set trim (`K32EmptyWorkingSet`).
//! - Zero-subprocess native `pdh.dll` (`Local Usage` / `Shared Usage`) + `dxgi.dll` telemetry
//!   writing atomic JSON for `rustwin status`, `rustwin vram`, and Control Center HUD.
//! - `--once` mode is strictly read-only: prints one live JSON snapshot to stdout without mutating
//!   any running processes, `rustwind.pid`, or `rustwind-telemetry.json`.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod clip_watch;
mod cpu_sched;
mod fg_hook;
mod hotkey;
mod kbd_hook;
mod nvml;
mod tiler;
mod tray_icon;

use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);
static BAR_STOP_REQUESTED: AtomicBool = AtomicBool::new(false);
/// `0 = auto` (opt-in via `high_res_timer = true`, off on battery), `1 = force high (off on battery)`, `2 = force stock`.
static TIMER_OVERRIDE: AtomicU8 = AtomicU8::new(0);
static TIMER_ACTIVE: AtomicBool = AtomicBool::new(false);
static STANDBY_PURGES_TOTAL: AtomicU64 = AtomicU64::new(0);
static STANDBY_FREED_MIB_TOTAL: AtomicU64 = AtomicU64::new(0);
static LAST_IPC_STANDBY_PURGE_SECS: AtomicU64 = AtomicU64::new(0);
static BAR_RESTARTS_TOTAL: AtomicU64 = AtomicU64::new(0);
static PAGE_THROTTLED_LIVE: AtomicU64 = AtomicU64::new(0);
/// Shared coalescing guard ensuring at most ONE local AI runtime yield pass runs at a time
/// across `gpu.lease.acquire`, `gpu.lease.yield`, and foreground-game auto-yield (Fable P0-1).
static LEASE_YIELD_BUSY: AtomicBool = AtomicBool::new(false);
static ANTICHEAT_ACTIVE_FLAG: AtomicBool = AtomicBool::new(false);

struct AtomicFlagClearGuard(&'static AtomicBool);
impl Drop for AtomicFlagClearGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}
#[cfg(feature = "ai-ecosystem")]
static MEI_AUTO_YIELDS_TOTAL: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "ai-ecosystem")]
static MEI_AUTO_RESTORES_TOTAL: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "ai-ecosystem")]
static MEI_GOVERNOR_YIELDED: AtomicBool = AtomicBool::new(false);
#[cfg(feature = "ai-ecosystem")]
static MEI_MANUAL_OVERRIDE_PENDING: AtomicBool = AtomicBool::new(false);
#[cfg(feature = "ai-ecosystem")]
static MEI_SUPERVISE_RESTARTS: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "ai-ecosystem")]
static UNIVERSE_SUPERVISE_RESTARTS: AtomicU64 = AtomicU64::new(0);

const WM_QUERYENDSESSION: u32 = 0x0011;
const WM_ENDSESSION: u32 = 0x0016;
const WM_DESTROY: u32 = 0x0002;
const WS_OVERLAPPED: u32 = 0x0000_0000;

#[repr(C)]
struct ShutdownWndClassW {
    cb_size: u32,
    style: u32,
    lpfn_wnd_proc: unsafe extern "system" fn(isize, u32, usize, isize) -> isize,
    cb_cls_extra: i32,
    cb_wnd_extra: i32,
    h_instance: isize,
    h_icon: isize,
    h_cursor: isize,
    hbr_background: isize,
    lpsz_menu_name: *const u16,
    lpsz_class_name: *const u16,
    h_icon_sm: isize,
}

#[link(name = "user32")]
unsafe extern "system" {
    fn RegisterClassExW(lpwcx: *const ShutdownWndClassW) -> u16;
    fn CreateWindowExW(
        dwExStyle: u32,
        lpClassName: *const u16,
        lpWindowName: *const u16,
        dwStyle: u32,
        x: i32,
        y: i32,
        nWidth: i32,
        nHeight: i32,
        hWndParent: isize,
        hMenu: isize,
        hInstance: isize,
        lpParam: *const std::ffi::c_void,
    ) -> isize;
    fn DefWindowProcW(hWnd: isize, msg: u32, wParam: usize, lParam: isize) -> isize;
    fn GetMessageW(lpMsg: *mut hotkey::Msg, hWnd: isize, wMsgFilterMin: u32, wMsgFilterMax: u32) -> i32;
    fn TranslateMessage(lpMsg: *const hotkey::Msg) -> i32;
    fn DispatchMessageW(lpMsg: *const hotkey::Msg) -> isize;
    fn PostQuitMessage(nExitCode: i32);
    fn DestroyWindow(hWnd: isize) -> i32;
}

#[repr(C)]
struct SystemPowerStatus {
    ac_line_status: u8,
    battery_flag: u8,
    battery_life_percent: u8,
    system_status_flag: u8,
    battery_life_time: u32,
    battery_full_life_time: u32,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetModuleHandleW(lpModuleName: *const u16) -> isize;
    fn GetSystemPowerStatus(lpSystemPowerStatus: *mut SystemPowerStatus) -> i32;
    fn SetConsoleCtrlHandler(
        handler: Option<unsafe extern "system" fn(u32) -> i32>,
        add: i32,
    ) -> i32;
}

/// Returns `true` when running on DC battery power (`ACLineStatus == 0`) so laptops automatically
/// preserve CPU C-states and Optimus dGPU `D3cold` sleep instead of draining battery.
fn is_on_battery() -> bool {
    let mut st: SystemPowerStatus = unsafe { std::mem::zeroed() };
    unsafe { GetSystemPowerStatus(&mut st) != 0 && st.ac_line_status == 0 }
}

fn is_anticheat_process_name(base_lower: &str) -> bool {
    rustwin_vram::gpu_prio::is_anticheat_exe_name(base_lower)
}

unsafe extern "system" fn console_ctrl_handler(_ctrl_type: u32) -> i32 {
    SHUTDOWN_REQUESTED.store(true, Ordering::Release);
    let _ = vdesk::restore_all_desktop_windows();
    1
}

unsafe extern "system" fn shutdown_wnd_proc(
    hwnd: isize,
    msg: u32,
    wparam: usize,
    lparam: isize,
) -> isize {
    match msg {
        WM_QUERYENDSESSION => {
            // Restore every hidden virtual-desktop window BEFORE Windows closes user apps!
            let _ = vdesk::restore_all_desktop_windows();
            1
        }
        WM_ENDSESSION => {
            if wparam != 0 {
                SHUTDOWN_REQUESTED.store(true, Ordering::Release);
                let _ = vdesk::restore_all_desktop_windows();
            }
            0
        }
        WM_CLOSE => unsafe {
            let _ = DestroyWindow(hwnd);
            0
        },
        WM_DESTROY => unsafe {
            PostQuitMessage(0);
            0
        },
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

/// Spawns a dedicated hidden top-level Win32 message loop so Windows delivers `WM_QUERYENDSESSION`
/// and `WM_ENDSESSION` on logoff/reboot/shutdown, guaranteeing 0 hidden windows are ever lost.
fn spawn_session_shutdown_watcher() {
    let _ = std::thread::Builder::new()
        .name("rustwind-endsession".into())
        .spawn(|| unsafe {
            let cls: Vec<u16> = OsStr::new("RustWinShutdownWatcher")
                .encode_wide()
                .chain(Some(0))
                .collect();
            let title: Vec<u16> = OsStr::new("RustWin Session Guard")
                .encode_wide()
                .chain(Some(0))
                .collect();
            let hinst = GetModuleHandleW(std::ptr::null());
            let wc = ShutdownWndClassW {
                cb_size: std::mem::size_of::<ShutdownWndClassW>() as u32,
                style: 0,
                lpfn_wnd_proc: shutdown_wnd_proc,
                cb_cls_extra: 0,
                cb_wnd_extra: 0,
                h_instance: hinst,
                h_icon: 0,
                h_cursor: 0,
                hbr_background: 0,
                lpsz_menu_name: std::ptr::null(),
                lpsz_class_name: cls.as_ptr(),
                h_icon_sm: 0,
            };
            let _ = RegisterClassExW(&wc);
            let hwnd = CreateWindowExW(
                0,
                cls.as_ptr(),
                title.as_ptr(),
                WS_OVERLAPPED,
                0,
                0,
                0,
                0,
                0,
                0,
                hinst,
                std::ptr::null(),
            );
            if hwnd == 0 {
                return;
            }
            let mut msg: hotkey::Msg = std::mem::zeroed();
            while GetMessageW(&mut msg, 0, 0, 0) > 0 {
                let _ = TranslateMessage(&msg);
                let _ = DispatchMessageW(&msg);
            }
        });
}

use cpu_sched::{
    HybridTopology, IoPriority, detect_hybrid_topology, set_process_affinity,
    set_process_io_priority,
};
use rustwin_vram::gpu_prio::{
    GpuSchedulingPriority, process_creation_time, set_gpu_priority, set_process_eco_qos,
    trim_process_working_set,
};
use rustwin_vram::nt_basis::{self, HighResTimerGuard, PagePriority, set_process_page_priority};
use rustwin_vram::occlusion::{foreground_pid, minimize_window_noactivate, scan_window_occlusion};
use rustwin_vram::policy::read_active_vram_profile;
use rustwin_vram::telemetry::{VramSnapshot, collect_vram_snapshot, list_processes_with_parent};
use rustwin_vram::vdesk;
use rustwin_vram::{
    data_dir, exe_basename_lower, is_compute_app, json_escape, should_govern_when_background,
};

const OCCLUDED_MINIMIZE_SECS: u64 = 90;
const WORKING_SET_TRIM_COOLDOWN_SECS: u64 = 120;
const COMPUTE_BOOST_MIN_BYTES: u64 = 128 * 1024 * 1024;
const PRESSURE_VRAM_PCT: u32 = 80;
const INVALID_HANDLE_VALUE: isize = -1;
const ERROR_ALREADY_EXISTS: u32 = 183;
const PROCESS_TERMINATE: u32 = 0x0001;
const PROCESS_SET_INFORMATION: u32 = 0x0200;
const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
const REAP_XAML_COOLDOWN_SECS: u64 = 30;
const PROCESS_POWER_THROTTLING: i32 = 4;
const PROCESS_POWER_THROTTLING_CURRENT_VERSION: u32 = 1;
const PROCESS_POWER_THROTTLING_EXECUTION_SPEED: u32 = 0x1;

#[repr(C)]
struct ProcessPowerThrottlingState {
    version: u32,
    control_mask: u32,
    state_mask: u32,
}

/// Explicitly opts a process OUT of Windows 11 EcoQoS (`HighQoS`: `control_mask = EXECUTION_SPEED`,
/// `state_mask = 0`) WITHOUT modifying its `PriorityClass`, so `HIGH_PRIORITY_CLASS` or boosted
/// foreground games/editors are never silently demoted to `NORMAL_PRIORITY_CLASS`.
fn opt_out_eco_qos(pid: u32) -> bool {
    let h = rustwin_vram::gpu_prio::audited_open_process(PROCESS_SET_INFORMATION, pid, None);
    if h == 0 {
        return false;
    }
    let state = ProcessPowerThrottlingState {
        version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
        control_mask: PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
        state_mask: 0,
    };
    unsafe {
        let ok = SetProcessInformation(
            h,
            PROCESS_POWER_THROTTLING,
            (&raw const state).cast(),
            std::mem::size_of::<ProcessPowerThrottlingState>() as u32,
        ) != 0;
        let _ = CloseHandle(h);
        ok
    }
}

#[link(name = "user32")]
unsafe extern "system" {
    fn SetProcessDpiAwarenessContext(value: isize) -> i32;
    fn FindWindowW(lpClassName: *const u16, lpWindowName: *const u16) -> isize;
    fn PostMessageW(hWnd: isize, msg: u32, wParam: usize, lParam: isize) -> i32;
}

const WM_CLOSE: u32 = 0x0010;

/// Exponential crash-backoff supervisor state for a critical RustWin OS child component.
#[derive(Default)]
struct ChildBackoff {
    consecutive_spawns: u32,
    last_spawn: Option<Instant>,
    seen_healthy: bool,
}

impl ChildBackoff {
    fn next_delay_secs(consecutive: u32) -> u64 {
        match consecutive {
            0 => 0,
            1 => 2,
            2 => 5,
            3 => 15,
            _ => 60,
        }
    }

    fn note_healthy(&mut self) {
        self.seen_healthy = true;
        if self.last_spawn.is_some_and(|t| t.elapsed() >= Duration::from_secs(60)) {
            self.consecutive_spawns = 0;
        }
    }

    fn may_spawn_now(&mut self) -> bool {
        let wait = Duration::from_secs(Self::next_delay_secs(self.consecutive_spawns));
        if self.last_spawn.is_some_and(|t| t.elapsed() < wait) {
            return false;
        }
        self.last_spawn = Some(Instant::now());
        self.consecutive_spawns = self.consecutive_spawns.saturating_add(1);
        true
    }
}

/// Supervises the zero-VRAM Stage B unified bottom taskbar wings (`rustwin-bar.exe`) with crash-backoff.
fn supervise_top_bar(enabled: bool, backoff: &mut ChildBackoff) {
    let class_w: Vec<u16> = OsStr::new("RustWinBarRightClass")
        .encode_wide()
        .chain(Some(0))
        .collect();
    let existing = unsafe { FindWindowW(class_w.as_ptr(), std::ptr::null()) };
    if !enabled || BAR_STOP_REQUESTED.load(Ordering::Acquire) {
        if existing != 0 {
            unsafe {
                let _ = PostMessageW(existing, WM_CLOSE, 0, 0);
            }
        }
        return;
    }
    if existing != 0 {
        backoff.note_healthy();
        return;
    }
    if !backoff.may_spawn_now() {
        return;
    }
    let exe = rustwin_vram::paths::sibling_exe("rustwin-bar.exe");
    if nt_basis::spawn_medium_integrity(&exe, &[], false) && backoff.seen_healthy {
        BAR_RESTARTS_TOTAL.fetch_add(1, Ordering::Relaxed);
    }
}

/// Phase 4 opt-in supervisor for 0-VRAM Mei Core WebUI (`127.0.0.1:28770`, Medium Integrity).
#[cfg(feature = "ai-ecosystem")]
fn supervise_mei_core(enabled: bool, backoff: &mut ChildBackoff) -> bool {
    if !enabled {
        return false;
    }
    if rustwin_vram::mei_bridge::is_port_listening(rustwin_vram::mei_bridge::MEI_CORE_PORT) {
        backoff.note_healthy();
        return true;
    }
    if !backoff.may_spawn_now() {
        return false;
    }
    let exe = rustwin_vram::paths::sibling_exe("rustwin.exe");
    if nt_basis::spawn_medium_integrity(&exe, &["ai", "launch", "mei", "webui"], true)
        && backoff.seen_healthy
    {
        MEI_SUPERVISE_RESTARTS.fetch_add(1, Ordering::Relaxed);
    }
    false
}

/// Phase 4 opt-in supervisor for AI Universe (`127.0.0.1:8780`, Medium Integrity).
#[cfg(feature = "ai-ecosystem")]
fn supervise_ai_universe(enabled: bool, backoff: &mut ChildBackoff) -> bool {
    if !enabled {
        return false;
    }
    if rustwin_vram::mei_bridge::is_port_listening(rustwin_vram::mei_bridge::AI_UNIVERSE_PORT) {
        backoff.note_healthy();
        return true;
    }
    if !backoff.may_spawn_now() {
        return false;
    }
    let exe = rustwin_vram::paths::sibling_exe("rustwin.exe");
    if nt_basis::spawn_medium_integrity(&exe, &["ai", "launch", "universe"], true)
        && backoff.seen_healthy
    {
        UNIVERSE_SUPERVISE_RESTARTS.fetch_add(1, Ordering::Relaxed);
    }
    false
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateMutexW(
        lpMutexAttributes: *const std::ffi::c_void,
        bInitialOwner: i32,
        lpName: *const u16,
    ) -> isize;
    fn ReleaseMutex(hMutex: isize) -> i32;
    fn GetLastError() -> u32;
    fn CloseHandle(hObject: isize) -> i32;
    fn TerminateProcess(hProcess: isize, uExitCode: u32) -> i32;
    fn QueryFullProcessImageNameW(
        hProcess: isize,
        dwFlags: u32,
        lpExeName: *mut u16,
        lpdwSize: *mut u32,
    ) -> i32;
    fn SetProcessInformation(
        hProcess: isize,
        processInformationClass: i32,
        processInformation: *const std::ffi::c_void,
        processInformationSize: u32,
    ) -> i32;
    fn GetDiskFreeSpaceExW(
        lpDirectoryName: *const u16,
        lpFreeBytesAvailableToCaller: *mut u64,
        lpTotalNumberOfBytes: *mut u64,
        lpTotalNumberOfFreeBytes: *mut u64,
    ) -> i32;
}

struct SingleInstanceMutex(isize);
impl Drop for SingleInstanceMutex {
    fn drop(&mut self) {
        if self.0 != 0 && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: Valid owned mutex handle created by CreateMutexW(bInitialOwner=1).
            unsafe {
                let _ = ReleaseMutex(self.0);
                let _ = CloseHandle(self.0);
            }
        }
    }
}

fn acquire_single_instance_mutex() -> Option<SingleInstanceMutex> {
    let elevated = nt_basis::is_process_elevated();
    // Anti-squatting (P0-3): when running elevated as the OS Core Supervisor, claim an
    // Admin/SYSTEM-only `Global\` mutex so an unprivileged Medium-IL process can never squat
    // `Local\RustWinDaemonSingleInstance` to DoS the daemon on boot.
    let mutex_name = if elevated {
        "Global\\RustWinDaemonElevatedInstance"
    } else {
        "Local\\RustWinDaemonSingleInstance"
    };
    let name: Vec<u16> = OsStr::new(mutex_name)
        .encode_wide()
        .chain(Some(0))
        .collect();
    let sd = if elevated {
        rustwin_vram::ipc::build_elevated_only_mutex_sd()
    } else {
        None
    };
    let sa = sd
        .as_ref()
        .map(rustwin_vram::ipc::OwnedSecurityDescriptor::as_security_attributes);
    let sa_ptr = sa.as_ref().map_or(std::ptr::null(), |s| {
        (s as *const rustwin_vram::ipc::SecurityAttributes).cast()
    });
    // SAFETY: Valid null-terminated UTF-16 mutex name; released via RAII Drop on exit.
    unsafe {
        let h = CreateMutexW(sa_ptr, 1, name.as_ptr());
        if h == 0 || h == INVALID_HANDLE_VALUE {
            return None;
        }
        if GetLastError() == ERROR_ALREADY_EXISTS {
            let _ = CloseHandle(h);
            return None;
        }
        Some(SingleInstanceMutex(h))
    }
}

fn query_c_free_gb() -> f64 {
    let sys_root = format!("{}:\\", rustwin_vram::paths::system_drive_letter());
    let wide: Vec<u16> = OsStr::new(&sys_root).encode_wide().chain(Some(0)).collect();
    let mut avail = 0u64;
    let mut total = 0u64;
    let mut free = 0u64;
    // SAFETY: Null-terminated UTF-16 path and valid stack pointers.
    let ok = unsafe { GetDiskFreeSpaceExW(wide.as_ptr(), &mut avail, &mut total, &mut free) };
    if ok == 0 {
        return 0.0;
    }
    avail as f64 / (1024.0 * 1024.0 * 1024.0)
}

#[derive(Debug, Clone)]
struct ManifestConfig {
    mode: String,
    vram_threshold_pct: u32,
    auto_minimize_occluded: bool,
    top_bar: bool,
    reap_legacy_xaml: bool,
    intercept_alt_tab: bool,
    intercept_win_key: bool,
    clipboard_history: bool,
    wpn_toast_monitor: bool,
    high_res_timer: bool,
    auto_standby_purge: bool,
    auto_clean: bool,
    gpu_lease_auto_yield: bool,
    #[allow(dead_code)]
    auto_restore_mei_full: bool,
    #[allow(dead_code)]
    supervise_mei_webui: bool,
    #[allow(dead_code)]
    supervise_ai_universe: bool,
    #[allow(dead_code)]
    ai_ecosystem: bool,
    extra_hogs: Vec<String>,
    extra_compute: Vec<String>,
    extra_protected: Vec<String>,
}

fn parse_exe_csv(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in raw.split(',') {
        let low = part.trim().trim_matches('"').to_ascii_lowercase();
        if low.ends_with(".exe")
            && low.len() <= 64
            && !low.chars().any(|c| c.is_control() || matches!(c, '\\' | '/' | ':'))
            && !out.iter().any(|x| x == &low)
        {
            out.push(low);
            if out.len() >= 32 {
                break;
            }
        }
    }
    out
}

impl Default for ManifestConfig {
    fn default() -> Self {
        Self {
            mode: "workstation".into(),
            vram_threshold_pct: PRESSURE_VRAM_PCT,
            auto_minimize_occluded: false,
            top_bar: true,
            reap_legacy_xaml: true,
            intercept_alt_tab: false,
            intercept_win_key: false,
            clipboard_history: false,
            wpn_toast_monitor: false,
            high_res_timer: false,
            auto_standby_purge: false,
            auto_clean: false,
            gpu_lease_auto_yield: false,
            auto_restore_mei_full: false,
            supervise_mei_webui: false,
            supervise_ai_universe: false,
            ai_ecosystem: rustwin_vram::paths::is_ai_ecosystem_enabled(),
            extra_hogs: Vec::new(),
            extra_compute: Vec::new(),
            extra_protected: Vec::new(),
        }
    }
}

fn parse_manifest_str(text: &str) -> ManifestConfig {
    let mut cfg = ManifestConfig::default();
    let mut in_section = false;
    for raw_line in text.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_section = true;
            continue;
        }
        if in_section {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim().trim_matches('"');
        match key {
            "mode" if !val.is_empty() => cfg.mode = val.to_string(),
            "vram_threshold_pct" => {
                if let Ok(n) = val.parse::<u32>() {
                    cfg.vram_threshold_pct = n.clamp(40, 98);
                }
            }
            "auto_minimize_occluded" => {
                cfg.auto_minimize_occluded = val.eq_ignore_ascii_case("true");
            }
            "top_bar" => {
                cfg.top_bar = !val.eq_ignore_ascii_case("false");
            }
            "reap_legacy_xaml" => {
                cfg.reap_legacy_xaml = !val.eq_ignore_ascii_case("false");
            }
            "intercept_alt_tab" => {
                cfg.intercept_alt_tab = val.eq_ignore_ascii_case("true");
            }
            "intercept_win_key" => {
                cfg.intercept_win_key = val.eq_ignore_ascii_case("true");
            }
            "clipboard_history" => {
                cfg.clipboard_history = val.eq_ignore_ascii_case("true");
            }
            "wpn_toast_monitor" => {
                cfg.wpn_toast_monitor = val.eq_ignore_ascii_case("true");
            }
            "high_res_timer" => {
                cfg.high_res_timer = val.eq_ignore_ascii_case("true");
            }
            "auto_standby_purge" => {
                cfg.auto_standby_purge = val.eq_ignore_ascii_case("true");
            }
            "auto_clean" => {
                cfg.auto_clean = val.eq_ignore_ascii_case("true");
            }
            "gpu_lease_auto_yield" => {
                cfg.gpu_lease_auto_yield = val.eq_ignore_ascii_case("true");
            }
            "auto_restore_mei_full" => {
                cfg.auto_restore_mei_full = val.eq_ignore_ascii_case("true");
            }
            "supervise_mei_webui" => {
                cfg.supervise_mei_webui = val.eq_ignore_ascii_case("true");
            }
            "supervise_ai_universe" => {
                cfg.supervise_ai_universe = val.eq_ignore_ascii_case("true");
            }
            "ai_ecosystem" => {
                cfg.ai_ecosystem = val.eq_ignore_ascii_case("true");
            }
            "extra_hogs" => {
                cfg.extra_hogs = parse_exe_csv(val);
            }
            "extra_compute" => {
                cfg.extra_compute = parse_exe_csv(val);
            }
            "extra_protected" => {
                cfg.extra_protected = parse_exe_csv(val);
            }
            _ => {}
        }
    }
    cfg
}

fn read_manifest_config(dir: &Path) -> ManifestConfig {
    let Ok(text) = fs::read_to_string(dir.join("rustwin-os.toml")) else {
        return ManifestConfig::default();
    };
    parse_manifest_str(&text)
}

#[derive(Default)]
struct ManifestCache {
    mtime: Option<SystemTime>,
    len: u64,
    loaded: bool,
    cfg: ManifestConfig,
}

impl ManifestCache {
    fn read(&mut self, dir: &Path) -> ManifestConfig {
        let path = dir.join("rustwin-os.toml");
        if let Ok(meta) = fs::metadata(&path) {
            let mt = meta.modified().ok();
            let ln = meta.len();
            if self.loaded && self.mtime == mt && self.len == ln {
                return self.cfg.clone();
            }
            self.cfg = read_manifest_config(dir);
            self.mtime = mt;
            self.len = ln;
            self.loaded = true;
            return self.cfg.clone();
        }
        if self.loaded && self.mtime.is_none() {
            return self.cfg.clone();
        }
        self.cfg = ManifestConfig::default();
        self.mtime = None;
        self.len = 0;
        self.loaded = true;
        self.cfg.clone()
    }
}

const FG_GPU_GAME_MIN_BYTES: u64 = 256 * 1024 * 1024; // 256 MiB local VRAM = active 3D game

/// Decides whether an active compute process (`python`, `llama-*`, `UnrealEditor`, `blender`)
/// should receive WDDM `GpuSchedulingPriority::High`.
///
/// - When a foreground 3D game (e.g. `dota2.exe`, `>= 256 MiB` local VRAM) is focused OR in
///   `gaming` mode, background compute drops from `GPU High` to `GPU Normal` (never `Idle`) so
///   the GPU runs at 100% combined utilization without starving the game's display queue.
/// - When no foreground 3D game competes (or the compute app itself is focused), compute receives
///   `GPU High` for 100% uninterrupted AI/3D throughput.
fn should_boost_compute_gpu_high(
    mode: &str,
    pid: u32,
    fg_pid: u32,
    holding_vram: bool,
    fg_is_gpu_game: bool,
) -> bool {
    if !holding_vram {
        return false;
    }
    if pid == fg_pid {
        return true;
    }
    if mode.eq_ignore_ascii_case("gaming") || fg_is_gpu_game {
        return false;
    }
    true
}

/// Checks if the active foreground process is a non-compute 3D game holding `>= 256 MiB` VRAM.
fn is_foreground_gpu_game(fg_pid: u32, fg_exe: Option<&str>, fg_vram_bytes: u64) -> bool {
    if fg_pid <= 4 || fg_vram_bytes < FG_GPU_GAME_MIN_BYTES {
        return false;
    }
    let Some(fg) = fg_exe else {
        return false;
    };
    !is_compute_app(fg)
        && !matches!(
            fg,
            "dwm.exe"
                | "explorer.exe"
                | "rustyfiles.exe"
                | "csrss.exe"
                | "brave.exe"
                | "chrome.exe"
                | "msedge.exe"
                | "firefox.exe"
        )
}

/// Process identity keyed by `(pid, creation_time_100ns)` so PID reuse can never cause
/// restore/throttle operations to touch an unrelated or protected process.
type ProcKey = (u32, u64);

#[derive(Default)]
struct GovernorState {
    eco_throttled: HashSet<ProcKey>,
    gpu_demoted: HashSet<ProcKey>,
    gpu_boosted: HashSet<ProcKey>,
    pcore_shielded: HashSet<ProcKey>,
    pcore_affinity_pinned: HashSet<ProcKey>,
    ecore_quarantined: HashSet<ProcKey>,
    io_throttled: HashSet<ProcKey>,
    page_throttled: HashSet<ProcKey>,
    occluded_since: HashMap<isize, Instant>,
    last_ws_trim: HashMap<ProcKey, Instant>,
    last_fg_pid: u32,
    occluded_minimized_total: u64,
    last_xaml_reap: Option<Instant>,
    reaped_xaml_total: u64,
    was_stock: bool,
}

impl GovernorState {
    fn has_quarantined_pid(&self, pid: u32) -> bool {
        self.eco_throttled.iter().any(|&(p, _)| p == pid)
            || self.ecore_quarantined.iter().any(|&(p, _)| p == pid)
            || self.io_throttled.iter().any(|&(p, _)| p == pid)
            || self.page_throttled.iter().any(|&(p, _)| p == pid)
    }

    fn restore_all(&mut self, topo: &HybridTopology) {
        for (pid, ctime) in self.eco_throttled.drain() {
            if process_creation_time(pid) == Some(ctime) {
                let _ = set_process_eco_qos(pid, false);
            }
        }
        for (pid, ctime) in self.gpu_demoted.drain() {
            if process_creation_time(pid) == Some(ctime) {
                let _ = set_gpu_priority(pid, GpuSchedulingPriority::Normal);
            }
        }
        for (pid, ctime) in self.gpu_boosted.drain() {
            if process_creation_time(pid) == Some(ctime) {
                let _ = set_gpu_priority(pid, GpuSchedulingPriority::Normal);
            }
        }
        for (pid, ctime) in self.pcore_affinity_pinned.drain() {
            if process_creation_time(pid) == Some(ctime) {
                let _ = set_process_affinity(pid, topo.full_mask);
            }
        }
        for (pid, ctime) in self.ecore_quarantined.drain() {
            if process_creation_time(pid) == Some(ctime) {
                let _ = set_process_affinity(pid, topo.full_mask);
            }
        }
        for (pid, ctime) in self.io_throttled.drain() {
            if process_creation_time(pid) == Some(ctime) {
                let _ = set_process_io_priority(pid, IoPriority::Normal);
            }
        }
        for (pid, ctime) in self.page_throttled.drain() {
            if process_creation_time(pid) == Some(ctime) {
                let _ = set_process_page_priority(pid, PagePriority::Normal);
            }
        }
        PAGE_THROTTLED_LIVE.store(0, Ordering::Relaxed);
        self.pcore_shielded.clear();
        self.occluded_since.clear();
        self.last_ws_trim.clear();
        self.last_fg_pid = 0;
    }
}

fn should_minimize_occluded_now(cfg: &ManifestConfig, _vram: &VramSnapshot) -> bool {
    // Doctrine v6.0 Law 5: window auto-minimization is strictly opt-in via `auto_minimize_occluded = true`
    // and never silently triggered by `mode = compute`, VRAM pressure, or active leases.
    cfg.mode != "stock" && cfg.auto_minimize_occluded
}

fn run_governor_pass(
    state: &mut GovernorState,
    cfg: &ManifestConfig,
    vram: &VramSnapshot,
    topo: &HybridTopology,
) -> (u32, Option<String>, bool, bool) {
    let fg_pid = foreground_pid();
    let procs = list_processes_with_parent();
    let anticheat_active = procs
        .iter()
        .any(|(_, _, n)| is_anticheat_process_name(&exe_basename_lower(n)));
    let fg_exe = procs
        .iter()
        .find(|(pid, _, _)| *pid == fg_pid)
        .map(|(_, _, name)| exe_basename_lower(name));

    if anticheat_active {
        rustwin_vram::gpu_prio::record_anticheat_pause();
    }
    if cfg.mode == "stock" {
        state.restore_all(topo);
        if !state.was_stock {
            let _ = vdesk::restore_all_desktop_windows();
            state.was_stock = true;
        }
        return (fg_pid, fg_exe, anticheat_active, false);
    }
    state.was_stock = false;

    let fg_changed = state.last_fg_pid != fg_pid;
    state.last_fg_pid = fg_pid;

    let vram_by_pid: HashMap<u32, u64> = vram
        .processes
        .iter()
        .map(|p| (p.pid, p.local_bytes))
        .collect();
    let fg_vram_bytes = vram_by_pid.get(&fg_pid).copied().unwrap_or(0);
    let fg_is_gpu_game = is_foreground_gpu_game(fg_pid, fg_exe.as_deref(), fg_vram_bytes);

    let mut live_keys: HashSet<ProcKey> = HashSet::with_capacity(procs.len());
    let now = Instant::now();
    // During active 3D gaming OR compute mode, aggressively quarantine background desktop hogs
    // (browsers/Electron/chat) so 100% of GPU & P-cores belong to the active game & compute.
    let aggressive = !vram.is_integrated_uma()
        && (cfg.mode == "compute"
            || cfg.mode == "gaming"
            || fg_is_gpu_game
            || vram.vram_pct() >= cfg.vram_threshold_pct);
    // Gate background working-set trim strictly on genuine RAM pressure (>= 88%) and pause under anti-cheat.
    let ram_under_pressure = !anticheat_active && nt_basis::query_memory_lists().memory_load_pct >= 88;

    // 0. Anti-Cheat-Safe Foreground Restoration: NEVER call `OpenProcess(PROCESS_SET_INFORMATION)`
    // blindly on arbitrary foreground apps (prevents kernel ObRegisterCallbacks flags in Vanguard /
    // EAC / BattlEye / FACEIT). Only restore EcoQoS, affinity, I/O, or page priority for exact
    // `(pid, ctime)` pairs that rustwind itself previously quarantined.
    if fg_changed && fg_pid > 4 && state.has_quarantined_pid(fg_pid)
        && let Some(ctime) = process_creation_time(fg_pid)
    {
        let key: ProcKey = (fg_pid, ctime);
        if state.eco_throttled.remove(&key) {
            let _ = opt_out_eco_qos(fg_pid);
        }
        if state.ecore_quarantined.remove(&key) && topo.is_hybrid {
            let _ = set_process_affinity(fg_pid, topo.full_mask);
        }
        if state.io_throttled.remove(&key) {
            let _ = set_process_io_priority(fg_pid, IoPriority::Normal);
        }
        if state.page_throttled.remove(&key) {
            let _ = set_process_page_priority(fg_pid, PagePriority::Normal);
        }
    }

    for (pid, _, name) in &procs {
        let base = exe_basename_lower(name);
        if *pid > 4 && matches!(base.as_str(), "rustyfiles.exe" | "rustwin-bar.exe") {
            if let Some(ctime) = process_creation_time(*pid) {
                let key: ProcKey = (*pid, ctime);
                live_keys.insert(key);
                if !state.pcore_shielded.contains(&key) {
                    // Shield shell UI out of EcoQoS + Normal I/O WITHOUT clamping process affinity to
                    // P-cores: Windows `CreateProcess` inherits parent affinity onto every terminal,
                    // `cargo`, `UnrealEditor`, `python`, or game launched from the shell (would strip
                    // all 8 E-cores / 40% CPU threads from child apps!).
                    let qos_ok = opt_out_eco_qos(*pid);
                    let _ = set_process_io_priority(*pid, IoPriority::Normal);
                    if qos_ok {
                        state.pcore_shielded.insert(key);
                    }
                }
            }
            continue;
        }
        let is_compute = is_compute_app(name) || cfg.extra_compute.iter().any(|e| e == &base);
        let is_protected = rustwin_vram::is_protected_app(name)
            || cfg.extra_protected.iter().any(|e| e == &base);
        let is_hog = !is_compute
            && !is_protected
            && (should_govern_when_background(name) || cfg.extra_hogs.iter().any(|e| e == &base));
        if !is_compute && !is_hog {
            continue;
        }
        let Some(ctime) = process_creation_time(*pid) else {
            continue;
        };
        let key: ProcKey = (*pid, ctime);
        live_keys.insert(key);

        // 1. Shield & boost active Compute / AI / 3D workloads (HighQoS P-core priority without
        // capping all-core 20-thread compute + Normal I/O + WDDM HIGH GPU priority >= 128 MiB).
        if is_compute {
            if !state.pcore_shielded.contains(&key) && opt_out_eco_qos(*pid) {
                let _ = set_process_io_priority(*pid, IoPriority::Normal);
                state.pcore_shielded.insert(key);
            }
            let holding_vram = vram_by_pid
                .get(pid)
                .is_some_and(|&b| b >= COMPUTE_BOOST_MIN_BYTES);
            let want_gpu_high =
                should_boost_compute_gpu_high(&cfg.mode, *pid, fg_pid, holding_vram, fg_is_gpu_game);
            if want_gpu_high {
                if !state.gpu_boosted.contains(&key)
                    && set_gpu_priority(*pid, GpuSchedulingPriority::High)
                {
                    state.gpu_boosted.insert(key);
                }
            } else if state.gpu_boosted.remove(&key) {
                let _ = set_gpu_priority(*pid, GpuSchedulingPriority::Normal);
            }
            continue;
        }

        // 2. Govern unfocused background desktop hogs (CPU EcoQoS + E-Core quarantine + Low NT I/O + WDDM IDLE)
        // Re-check live foreground PID right before demoting to avoid mid-pass focus race (P1-2).
        let live_fg = foreground_pid();
        let is_focused_family = *pid == live_fg || fg_exe.as_deref().is_some_and(|fg| fg == base);

        if is_focused_family {
            // Clear EcoQoS/IDLE/E-Core/Low-IO whenever tracked OR once on focus transition
            let was_eco = state.eco_throttled.remove(&key);
            let was_gpu = state.gpu_demoted.remove(&key);
            let was_ecore = state.ecore_quarantined.remove(&key);
            let was_io = state.io_throttled.remove(&key);
            let was_page = state.page_throttled.remove(&key);
            if was_eco || fg_changed {
                let _ = set_process_eco_qos(*pid, false);
            }
            if was_gpu || fg_changed {
                let _ = set_gpu_priority(*pid, GpuSchedulingPriority::Normal);
            }
            if topo.is_hybrid && (was_ecore || fg_changed) {
                let _ = set_process_affinity(*pid, topo.full_mask);
            }
            if was_io || fg_changed {
                let _ = set_process_io_priority(*pid, IoPriority::Normal);
            }
            if was_page || fg_changed {
                let _ = set_process_page_priority(*pid, PagePriority::Normal);
            }
        } else {
            if !state.eco_throttled.contains(&key) && set_process_eco_qos(*pid, true) {
                state.eco_throttled.insert(key);
            }
            if topo.is_hybrid
                && !state.ecore_quarantined.contains(&key)
                && set_process_affinity(*pid, topo.e_core_mask)
            {
                state.ecore_quarantined.insert(key);
            }
            if !state.io_throttled.contains(&key)
                && set_process_io_priority(*pid, IoPriority::Low)
            {
                state.io_throttled.insert(key);
            }
            if !state.page_throttled.contains(&key)
                && set_process_page_priority(*pid, PagePriority::VeryLow)
            {
                state.page_throttled.insert(key);
            }
            let holds_gpu = vram_by_pid.contains_key(pid) || aggressive;
            if holds_gpu
                && !state.gpu_demoted.contains(&key)
                && set_gpu_priority(*pid, GpuSchedulingPriority::Idle)
            {
                state.gpu_demoted.insert(key);
            }
            if aggressive && ram_under_pressure {
                let due = state.last_ws_trim.get(&key).is_none_or(|t| {
                    now.duration_since(*t).as_secs() >= WORKING_SET_TRIM_COOLDOWN_SECS
                });
                if due && trim_process_working_set(*pid) {
                    state.last_ws_trim.insert(key, now);
                }
            }
        }
    }

    // 3. macOS App Nap / Wayland 2D Occlusion Eviction (paused automatically under anti-cheat):
    if !anticheat_active && should_minimize_occluded_now(cfg, vram) {
        let wins = scan_window_occlusion();
        let mut active_occluded: HashSet<isize> = HashSet::new();
        for w in wins {
            if w.fully_occluded && w.eligible_hog && !w.is_iconic && !w.is_foreground {
                active_occluded.insert(w.hwnd);
                let first_seen = *state.occluded_since.entry(w.hwnd).or_insert(now);
                if now.duration_since(first_seen).as_secs() >= OCCLUDED_MINIMIZE_SECS
                    && minimize_window_noactivate(w.hwnd)
                {
                    state.occluded_minimized_total += 1;
                    state.occluded_since.remove(&w.hwnd);
                    if let Some(ct) = process_creation_time(w.pid) {
                        let _ = trim_process_working_set(w.pid);
                        state.last_ws_trim.insert((w.pid, ct), now);
                    }
                }
            }
        }
        state.occluded_since.retain(|h, _| active_occluded.contains(h));
    } else {
        state.occluded_since.clear();
    }

    // 4. Stage-B Legacy XAML Host Reaper: when explorer.exe = 0 and RustWin owns the shell,
    // gently reap idle superseded stock Win11 XAML hosts (StartMenu, SearchHost, ShellExperienceHost)
    // that Windows background brokers respawn silently. Never touches dwm, TextInputHost, or user apps.
    let explorer_running = procs
        .iter()
        .any(|(_, _, n)| exe_basename_lower(n) == "explorer.exe");
    if cfg.reap_legacy_xaml
        && !explorer_running
        && state
            .last_xaml_reap
            .is_none_or(|t| now.duration_since(t).as_secs() >= REAP_XAML_COOLDOWN_SECS)
    {
        state.last_xaml_reap = Some(now);
        for (pid, _, name) in &procs {
            if *pid <= 4 || *pid == fg_pid {
                continue;
            }
            let base = exe_basename_lower(name);
            if matches!(
                base.as_str(),
                "startmenuexperiencehost.exe" | "searchhost.exe" | "shellexperiencehost.exe"
            ) {
                // Security (Fable P1-3): open TERMINATE | QUERY_LIMITED on a single handle and
                // verify the live image basename on THAT SAME HANDLE before TerminateProcess
                // (eliminates snapshot-to-open PID-reuse TOCTOU wrong-process kills).
                let h = rustwin_vram::gpu_prio::audited_open_process(
                    PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION,
                    *pid,
                    None,
                );
                if h != 0 {
                    unsafe {
                        let mut buf = [0u16; 260];
                        let mut len = buf.len() as u32;
                        let same_xaml = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len) != 0
                            && len > 0
                            && {
                                let full = String::from_utf16_lossy(&buf[..(len as usize).min(buf.len())]);
                                let live_base = exe_basename_lower(&full);
                                matches!(
                                    live_base.as_str(),
                                    "startmenuexperiencehost.exe"
                                        | "searchhost.exe"
                                        | "shellexperiencehost.exe"
                                )
                            };
                        if same_xaml && TerminateProcess(h, 0) != 0 {
                            state.reaped_xaml_total += 1;
                        }
                        let _ = CloseHandle(h);
                    }
                }
            }
        }
    }

    state.eco_throttled.retain(|k| live_keys.contains(k));
    state.gpu_demoted.retain(|k| live_keys.contains(k));
    state.gpu_boosted.retain(|k| live_keys.contains(k));
    state.pcore_shielded.retain(|k| live_keys.contains(k));
    state.pcore_affinity_pinned.retain(|k| live_keys.contains(k));
    state.ecore_quarantined.retain(|k| live_keys.contains(k));
    state.io_throttled.retain(|k| live_keys.contains(k));
    state.page_throttled.retain(|k| live_keys.contains(k));
    state.last_ws_trim.retain(|k, _| live_keys.contains(k));
    PAGE_THROTTLED_LIVE.store(state.page_throttled.len() as u64, Ordering::Relaxed);

    (fg_pid, fg_exe, anticheat_active, fg_is_gpu_game)
}

#[allow(clippy::too_many_arguments)]
fn format_telemetry_json(
    uptime_secs: u64,
    mode: &str,
    fg_pid: u32,
    state: &GovernorState,
    topo: &HybridTopology,
    c_free_gb: f64,
    vram: &VramSnapshot,
    thermals: nvml::GpuThermals,
) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let adapter_name = vram
        .adapter
        .as_ref()
        .map_or("Unknown GPU", |a| a.name.as_str());
    let budget_mib = vram.adapter.as_ref().map_or(0, |a| a.wddm_budget_mib);
    let profile = read_active_vram_profile().as_str();
    let active_desk = vdesk::read_active_desktop();
    let leases_json: Vec<String> = vram
        .active_leases
        .iter()
        .chain(vram.gpu_owners.iter())
        .map(|s| format!("\"{}\"", json_escape(s)))
        .collect();
    let gpu_temp_json = thermals
        .temp_c
        .map_or_else(|| "null".into(), |t| t.to_string());
    let gpu_util_json = thermals
        .util_pct
        .map_or_else(|| "null".into(), |u| u.to_string());

    format!(
        "{{\n  \"pid\": {},\n  \"timestamp_unix\": {now},\n  \"uptime_secs\": {uptime_secs},\n  \"mode\": \"{}\",\n  \"vram_profile\": \"{profile}\",\n  \"active_desktop\": {active_desk},\n  \"foreground_pid\": {fg_pid},\n  \"hybrid_cpu\": {},\n  \"p_threads\": {},\n  \"e_threads\": {},\n  \"pcore_shielded_procs\": {},\n  \"ecore_quarantined_procs\": {},\n  \"io_throttled_procs\": {},\n  \"eco_throttled_procs\": {},\n  \"gpu_demoted_procs\": {},\n  \"gpu_boosted_procs\": {},\n  \"occluded_minimized_total\": {},\n  \"reaped_xaml_total\": {},\n  \"c_free_gb\": {c_free_gb:.2},\n  \"gpu_temp_c\": {gpu_temp_json},\n  \"gpu_util_pct\": {gpu_util_json},\n  \"vram_adapter\": \"{}\",\n  \"vram_used_mib\": {},\n  \"vram_total_mib\": {},\n  \"vram_budget_mib\": {budget_mib},\n  \"vram_pct\": {},\n  \"desktop_vram_mib\": {:.1},\n  \"compositor_vram_mib\": {:.1},\n  \"shell_vram_mib\": {:.1},\n  \"compute_vram_mib\": {:.1},\n  \"active_leases\": [{}],\n  \"top_vram_procs\": {}\n}}\n",
        std::process::id(),
        json_escape(mode),
        topo.is_hybrid,
        topo.p_threads,
        topo.e_threads,
        state.pcore_shielded.len(),
        state.ecore_quarantined.len(),
        state.io_throttled.len(),
        state.eco_throttled.len(),
        state.gpu_demoted.len(),
        state.gpu_boosted.len(),
        state.occluded_minimized_total,
        state.reaped_xaml_total,
        json_escape(adapter_name),
        vram.used_mib(),
        vram.total_mib(),
        vram.vram_pct(),
        vram.desktop_total_mib(),
        vram.compositor_local_bytes as f64 / (1024.0 * 1024.0),
        vram.shell_local_bytes as f64 / (1024.0 * 1024.0),
        vram.compute_total_mib(),
        leases_json.join(","),
        vram.top_procs_json(10),
    )
}

fn write_telemetry_atomic(dir: &Path, json: &str) {
    let target = dir.join("rustwind-telemetry.json");
    let tmp = dir.join(format!("rustwind-telemetry.{}.json.tmp", std::process::id()));
    if !rustwin_vram::paths::has_no_reparse_in_chain(&target)
        || !rustwin_vram::paths::has_no_reparse_in_chain(&tmp)
    {
        return;
    }
    let _ = fs::create_dir_all(dir);
    if fs::write(&tmp, json).is_ok() && fs::rename(&tmp, &target).is_err() {
        let _ = fs::remove_file(&tmp);
    }
}

fn recover_all_orphaned_governed_pids(topo: &HybridTopology) {
    for (pid, ct, flags) in rustwin_vram::journal::load_governed_pids() {
        // Fail-closed anti-PID-reuse check: never touch a reused or unknown-ctime PID.
        if ct == 0 || process_creation_time(pid) != Some(ct) {
            continue;
        }
        if (flags & rustwin_vram::journal::GOV_ECORE_AFF) != 0 && topo.is_hybrid {
            let _ = set_process_affinity(pid, topo.full_mask);
        }
        if (flags & rustwin_vram::journal::GOV_LOW_IO) != 0 {
            let _ = set_process_io_priority(pid, IoPriority::Normal);
        }
    }
    let _ = rustwin_vram::journal::recover_orphaned_governed_pids();
}

fn main() {
    // Enable Per-Monitor DPI Awareness v2 (-4) immediately so GetMonitorInfoW, GetWindowRect,
    // DWMWA_EXTENDED_FRAME_BOUNDS, SetWindowPos, and occlusion scans share identical physical pixels.
    unsafe {
        let _ = SetProcessDpiAwarenessContext(-4isize);
    }

    let args: Vec<String> = std::env::args().skip(1).collect();
    // Zero-console GUI subsystem IFEO dispatcher (`rustwind.exe --ifeo taskmgr|notepad [args...]`).
    // Preserves caller CWD and synchronous wait for `notepad` (so `git commit`, `-Wait`, relative
    // paths, unquoted paths with spaces, and elevated `hosts` edits work cleanly).
    if args.first().map(String::as_str) == Some("--ifeo") {
        let target = args.get(1).map(String::as_str).unwrap_or("");
        let tail = if args.len() > 2 { &args[2..] } else { &[] };
        let forwarded = nt_basis::strip_ifeo_target_exe(target, tail);
        match target.trim().to_ascii_lowercase().as_str() {
            "taskmgr" | "taskmgr.exe" => {
                let hub = rustwin_vram::paths::sibling_exe("rustwin-hub.exe");
                if hub.is_file() {
                    let _ = nt_basis::spawn_medium_integrity(&hub, &["--tab", "processes"], false);
                } else {
                    let cli = rustwin_vram::paths::sibling_exe("rustwin.exe");
                    let _ = nt_basis::spawn_medium_integrity(&cli, &["taskmgr"], true);
                }
            }
            "notepad" | "notepad.exe" => {
                if nt_basis::notepad_args_request_print(&forwarded) {
                    return;
                }
                let pad = rustwin_vram::paths::sibling_exe("rustwin-pad.exe");
                if pad.is_file() {
                    let file_arg = nt_basis::extract_notepad_file_arg(&forwarded);
                    // Preserve caller's elevation & CWD when explicitly launched elevated (e.g.
                    // editing `C:\Windows\System32\drivers\etc\hosts`), and wait for exit so
                    // `git commit` / `Start-Process notepad -Wait` behave identically to Notepad.
                    let mut cmd = std::process::Command::new(&pad);
                    if let Some(ref f) = file_arg {
                        cmd.arg(f);
                    }
                    if let Ok(mut child) = cmd.spawn() {
                        let _ = child.wait();
                    }
                }
            }
            _ => {}
        }
        return;
    }
    if let Some(pos) = args.iter().position(|a| a == "--tile") {
        let dir_arg = args.get(pos + 1).map(String::as_str).unwrap_or("center");
        let target = match dir_arg.to_ascii_lowercase().as_str() {
            "left" | "l" => tiler::TileTarget::Left,
            "right" | "r" => tiler::TileTarget::Right,
            "max" | "maximize" | "up" => tiler::TileTarget::MaxToggle,
            "tl" | "top-left" | "1" => tiler::TileTarget::TopLeft,
            "tr" | "top-right" | "2" => tiler::TileTarget::TopRight,
            "bl" | "bottom-left" | "3" => tiler::TileTarget::BottomLeft,
            "br" | "bottom-right" | "4" => tiler::TileTarget::BottomRight,
            _ => tiler::TileTarget::Center,
        };
        let _ = tiler::tile_foreground(target);
        return;
    }

    let once = args.iter().any(|a| a == "--once");
    let dir: PathBuf = data_dir();
    let topo = detect_hybrid_topology();

    // `--once` is strictly read-only: collects one live telemetry snapshot and prints to stdout
    // without touching any running process priorities, `rustwind.pid`, or `rustwind-telemetry.json`.
    if once {
        let cfg = read_manifest_config(&dir);
        let state = GovernorState::default();
        let json = format_telemetry_json(
            0,
            &cfg.mode,
            foreground_pid(),
            &state,
            &topo,
            query_c_free_gb(),
            &collect_vram_snapshot(),
            nvml::query_gpu_thermals(),
        );
        print!("{json}");
        return;
    }

    let Some(_instance_mutex) = acquire_single_instance_mutex() else {
        return;
    };
    let _ = fs::create_dir_all(&dir);
    rustwin_vram::crash_guard::install("rustwind");

    // Crash/kill/logoff safety:
    // 1. Recover any orphaned hidden virtual-desktop windows AND throttled processes left by a prior crash.
    // 2. Ensure zero stale top workarea margin across all monitors.
    // 3. Register panic hook + SetConsoleCtrlHandler + hidden WM_QUERYENDSESSION/WM_ENDSESSION window.
    let _ = rustwin_vram::os_native::release_top_workarea_all_monitors();
    nt_basis::notify_top_level_workarea_refresh();
    let _ = vdesk::recover_orphaned_windows_on_startup();
    recover_all_orphaned_governed_pids(&topo);
    let panic_topo = topo;
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = vdesk::restore_all_desktop_windows();
        recover_all_orphaned_governed_pids(&panic_topo);
        default_hook(info);
    }));
    unsafe {
        let _ = SetConsoleCtrlHandler(Some(console_ctrl_handler), 1);
    }
    spawn_session_shutdown_watcher();

    // Start real local-only Win32 Named-Pipe OS Control Bus (`\\.\pipe\rustwin-os`),
    // real-time Windows 11 WPN Toast Interceptor (read-only System32 winsqlite3 + WAL watcher),
    // and zero-collision Cooperative Stage-B System Tray Host (`Shell_TrayWnd` bridge).
    let bg_stop = Arc::new(AtomicBool::new(false));
    let osd_queue = Arc::new(rustwin_vram::ipc::OsdRingQueue::default());
    let toast_stats = Arc::new(rustwin_vram::wpn_toast::ToastInterceptorStats::default());
    let kbd_ctrl = kbd_hook::KbdHookController::spawn(Arc::clone(&bg_stop));
    let tray_state = rustwin_vram::tray_host::start_cooperative_tray_host(
        Arc::clone(&osd_queue),
        Arc::clone(&bg_stop),
    );
    let startup_cfg = read_manifest_config(&dir);
    if startup_cfg.wpn_toast_monitor {
        rustwin_vram::wpn_toast::spawn_wpn_toast_watcher(
            Arc::clone(&osd_queue),
            Arc::clone(&toast_stats),
            Arc::clone(&bg_stop),
        );
    }

    let _tray_icon = tray_icon::TrayIconGuard::spawn(&SHUTDOWN_REQUESTED);
    let fg_hook = fg_hook::FgHookGuard::spawn(topo.is_hybrid, topo.full_mask);
    let hotkey_guard = hotkey::HotkeyGuard::spawn(Arc::clone(&osd_queue));
    let lease_broker = Arc::new(rustwin_vram::gpu_lease::SharedLeaseBroker::new());
    let ipc_fg = Arc::clone(&fg_hook.shared);
    let ipc_osd = Arc::clone(&osd_queue);
    let ipc_toast_stats = Arc::clone(&toast_stats);
    let ipc_tray = Arc::clone(&tray_state);
    let ipc_kbd = Arc::clone(&kbd_ctrl);
    let ipc_hotkey = Arc::clone(&hotkey_guard);
    let ipc_leases = Arc::clone(&lease_broker);
    let daemon_is_elevated = nt_basis::is_process_elevated();
    rustwin_vram::ipc::spawn_ipc_server_with_caller(move |req, caller| {
        let cmd = rustwin_vram::ipc::ipc_get_str(req, "cmd").unwrap_or_default();
        match cmd.as_str() {
            "ping" => format!(
                "{{\"ok\":true,\"pong\":true,\"pid\":{},\"version\":\"{}\"}}",
                std::process::id(),
                env!("CARGO_PKG_VERSION")
            ),
            "desk.switch" => {
                let d = rustwin_vram::ipc::ipc_get_u32(req, "desk").unwrap_or(1) as u8;
                match vdesk::switch_desktop(d) {
                    Ok((active, shown, hidden)) => {
                        ipc_osd.push(rustwin_vram::ipc::OsdEvent {
                            title: format!("СТОЛ {active}"),
                            value: vdesk::desktop_name(active).into(),
                            pct: (active as u32 * 100) / 6,
                            tone: "cyan".into(),
                        });
                        format!("{{\"ok\":true,\"active\":{active},\"shown\":{shown},\"hidden\":{hidden}}}")
                    }
                    Err(e) => format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(&e)),
                }
            }
            "desk.move" => {
                let d = rustwin_vram::ipc::ipc_get_u32(req, "desk").unwrap_or(1) as u8;
                match vdesk::move_foreground_to_desktop(d) {
                    Ok(moved) => format!("{{\"ok\":true,\"moved\":{moved}}}"),
                    Err(e) => format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(&e)),
                }
            }
            "desk.pin" => match vdesk::toggle_pin_foreground() {
                Ok(pinned) => format!("{{\"ok\":true,\"pinned\":{pinned}}}"),
                Err(e) => format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(&e)),
            },
            "desk.show_all" => {
                let restored = vdesk::restore_all_desktop_windows();
                format!("{{\"ok\":true,\"restored\":{restored}}}")
            }
            "osd.push" => {
                let title = rustwin_vram::ipc::ipc_get_str(req, "title").unwrap_or_default();
                let value = rustwin_vram::ipc::ipc_get_str(req, "value").unwrap_or_default();
                let pct = rustwin_vram::ipc::ipc_get_u32(req, "pct").unwrap_or(0).min(100);
                let tone = rustwin_vram::ipc::ipc_get_str(req, "tone").unwrap_or_else(|| "cyan".into());
                if !title.is_empty() {
                    ipc_osd.push(rustwin_vram::ipc::OsdEvent { title, value, pct, tone });
                }
                "{\"ok\":true}".into()
            }
            "osd.drain" => ipc_osd.format_drain_json(),
            "toast.status" => ipc_toast_stats.to_json(),
            "toast.sync" => {
                if !read_manifest_config(&data_dir()).wpn_toast_monitor {
                    "{\"ok\":false,\"error\":\"wpn_toast_monitor is disabled (opt-in OFF by default)\"}".into()
                } else {
                    match rustwin_vram::wpn_toast::sync_wpn_toasts_once(
                        Some(&ipc_osd),
                        Some(&ipc_toast_stats),
                        true,
                    ) {
                        Ok((new_n, sup_n, last_id)) => format!(
                            "{{\"ok\":true,\"new\":{new_n},\"suppressed\":{sup_n},\"last_wpn_id\":{last_id}}}"
                        ),
                        Err(e) => format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(&e)),
                    }
                }
            }
            "tray.status" | "tray.list" => ipc_tray.snapshot_json(),
            "tray.refresh" => {
                let ok = rustwin_vram::tray_host::broadcast_taskbar_created();
                format!("{{\"ok\":{ok}}}")
            }
            "tray.click" => {
                let id = rustwin_vram::ipc::ipc_get_u32(req, "id").unwrap_or(0);
                let right = rustwin_vram::ipc::ipc_get_str(req, "button")
                    .is_some_and(|b| b.eq_ignore_ascii_case("right"));
                match ipc_tray.click_icon(id, right) {
                    Ok(msg) => format!("{{\"ok\":true,\"msg\":\"{}\"}}", json_escape(&msg)),
                    Err(e) => format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(&e)),
                }
            }
            "kbd.status" => ipc_kbd.status_json(),
            "kbd.reload" => {
                let c = read_manifest_config(&data_dir());
                ipc_kbd.sync_config(c.intercept_alt_tab, c.intercept_win_key, c.mode == "stock");
                ipc_kbd.status_json()
            }
            "hotkey.status" => ipc_hotkey.status_json(),
            "hotkey.reload" => {
                ipc_hotkey.reload();
                ipc_hotkey.status_json()
            }
            "basis.status" => {
                let tr = nt_basis::query_timer_resolution().unwrap_or_default();
                let mem = nt_basis::query_memory_lists();
                let ov = match TIMER_OVERRIDE.load(Ordering::Acquire) {
                    1 => "high",
                    2 => "stock",
                    _ => "auto",
                };
                format!(
                    "{{\"ok\":true,\"elevated\":{},\"timer_active\":{},\"timer_override\":\"{ov}\",\"timer_current_ms\":{:.3},\"timer_min_ms\":{:.3},\"timer_max_ms\":{:.3},\"fg_switches\":{},\"fg_instant_promotions\":{},\"last_promote_us\":{},\"page_throttled_procs\":{},\"standby_purges\":{},\"standby_freed_mib\":{},\"bar_restarts\":{},\"hud_restarts\":{},\"mem_total_mib\":{},\"mem_avail_mib\":{},\"mem_free_mib\":{},\"mem_standby_mib\":{},\"mem_modified_mib\":{},\"mem_lists_ok\":{}}}",
                    nt_basis::is_process_elevated(),
                    TIMER_ACTIVE.load(Ordering::Acquire),
                    tr.current_ms(),
                    tr.min_ms(),
                    tr.max_ms(),
                    ipc_fg.switches_total.load(Ordering::Relaxed),
                    ipc_fg.instant_promotions.load(Ordering::Relaxed),
                    ipc_fg.last_promote_us.load(Ordering::Relaxed),
                    PAGE_THROTTLED_LIVE.load(Ordering::Relaxed),
                    STANDBY_PURGES_TOTAL.load(Ordering::Relaxed),
                    STANDBY_FREED_MIB_TOTAL.load(Ordering::Relaxed),
                    BAR_RESTARTS_TOTAL.load(Ordering::Relaxed),
                    0u64,
                    mem.total_phys_mib,
                    mem.avail_phys_mib,
                    mem.free_plus_zero_mib(),
                    mem.standby_mib,
                    mem.modified_mib,
                    mem.lists_available,
                )
            }
            "basis.purge_standby" => {
                let now_s = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs());
                let prev_s = LAST_IPC_STANDBY_PURGE_SECS.load(Ordering::Acquire);
                if prev_s > 0 && now_s.saturating_sub(prev_s) < 60 {
                    let wait = 60 - now_s.saturating_sub(prev_s);
                    return format!(
                        "{{\"ok\":false,\"error\":\"standby purge rate-limited ({wait}s cooldown)\"}}"
                    );
                }
                LAST_IPC_STANDBY_PURGE_SECS.store(now_s, Ordering::Release);
                // Safe default: low-priority standby list (`5`) avoids evicting hot DLL/code pages;
                // full purge (`4`) requires an elevated caller passing `"full":true`.
                let want_full = caller.elevated
                    && rustwin_vram::ipc::ipc_get_bool(req, "full") == Some(true);
                match nt_basis::purge_standby_list(!want_full) {
                    Ok(res) => {
                        STANDBY_PURGES_TOTAL.fetch_add(1, Ordering::Relaxed);
                        STANDBY_FREED_MIB_TOTAL.fetch_add(res.freed_mib, Ordering::Relaxed);
                        ipc_osd.push(rustwin_vram::ipc::OsdEvent {
                            title: "ОЧИСТКА STANDBY RAM".into(),
                            value: format!(
                                "Освобождено {} MiB (Standby {} → {} MiB)",
                                res.freed_mib, res.before_standby_mib, res.after_standby_mib
                            ),
                            pct: 100,
                            tone: "green".into(),
                        });
                        format!(
                            "{{\"ok\":true,\"freed_mib\":{},\"before_standby_mib\":{},\"after_standby_mib\":{},\"after_free_mib\":{}}}",
                            res.freed_mib, res.before_standby_mib, res.after_standby_mib, res.after_free_mib
                        )
                    }
                    Err(e) => format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(&e)),
                }
            }
            "basis.timer" => {
                let m = rustwin_vram::ipc::ipc_get_str(req, "mode").unwrap_or_else(|| "auto".into());
                let code = match m.to_ascii_lowercase().as_str() {
                    "high" | "0.5" | "on" => 1,
                    "stock" | "off" => 2,
                    _ => 0,
                };
                TIMER_OVERRIDE.store(code, Ordering::Release);
                format!("{{\"ok\":true,\"override\":\"{}\"}}", match code { 1 => "high", 2 => "stock", _ => "auto" })
            }
            "bar.stop" => {
                BAR_STOP_REQUESTED.store(true, Ordering::Release);
                "{\"ok\":true}".into()
            }
            "bar.start" => {
                BAR_STOP_REQUESTED.store(false, Ordering::Release);
                "{\"ok\":true}".into()
            }
            "bar.should_stop" => {
                let stop = BAR_STOP_REQUESTED.load(Ordering::Acquire);
                format!("{{\"ok\":true,\"stop\":{stop}}}")
            }
            "audit.handles" => {
                let h = rustwin_vram::gpu_prio::handle_ledger_snapshot();
                format!(
                    "{{\"ok\":true,\"open_set_info\":{},\"open_query_only\":{},\"open_terminate\":{},\"gpu_prio_writes\":{},\"eco_qos_writes\":{},\"working_set_trims\":{},\"blocked_system_pids\":{},\"anticheat_pauses\":{},\"anticheat_handles_opened\":{},\"anticheat_handles_blocked\":{},\"injection_apis_linked\":false,\"kernel_driver_loaded\":false}}",
                    h.open_set_info,
                    h.open_query_only,
                    h.open_terminate,
                    h.gpu_prio_writes,
                    h.eco_qos_writes,
                    h.working_set_trims,
                    h.blocked_system_pids,
                    h.anticheat_pauses,
                    h.anticheat_handles_opened,
                    h.anticheat_handles_blocked,
                )
            }
            "gpu.status" | "ai.telemetry" => {
                let snap = rustwin_vram::telemetry::collect_vram_snapshot();
                let gpu_owner_locked = !snap.gpu_owners.is_empty();
                let (gpu_name, total_vram_mib, used_vram_mib) = match snap.adapter {
                    Some(ref a) => (a.name.as_str(), snap.total_mib(), snap.used_mib()),
                    None => ("No DXGI GPU", 0, 0),
                };
                let free_vram_mib = total_vram_mib.saturating_sub(used_vram_mib);
                format!(
                    "{{\"ok\":true,\"online\":true,\"transport\":\"named_pipe\",\"protocol\":\"gpu-lease/1\",\"gpu_name\":\"{}\",\"used_vram_mib\":{used_vram_mib},\"total_vram_mib\":{total_vram_mib},\"free_vram_mib\":{free_vram_mib},\"gpu_owner_locked\":{gpu_owner_locked}}}",
                    json_escape(gpu_name)
                )
            }
            "gpu.lease.status" => {
                let snap = rustwin_vram::telemetry::collect_vram_snapshot();
                let gpu_name = snap
                    .adapter
                    .as_ref()
                    .map_or("No DXGI GPU", |a| a.name.as_str());
                let non_local_mib: u64 = snap
                    .processes
                    .iter()
                    .map(|p| p.shared_bytes)
                    .sum::<u64>()
                    / (1024 * 1024);
                let now = rustwin_vram::gpu_lease::LeaseBroker::now_mono();
                match ipc_leases.0.lock() {
                    Ok(mut b) => b.status_json(now, gpu_name, snap.used_mib(), snap.total_mib(), non_local_mib),
                    Err(_) => "{\"ok\":false,\"error\":\"lease broker lock poisoned\"}".into(),
                }
            }
            "gpu.lease.acquire" => {
                let holder = rustwin_vram::ipc::ipc_get_str(req, "holder").unwrap_or_else(|| "client".into());
                let prio_s = rustwin_vram::ipc::ipc_get_str(req, "priority").unwrap_or_else(|| "compute".into());
                let prio = rustwin_vram::gpu_lease::LeasePriority::parse(&prio_s);
                let req_mib = rustwin_vram::ipc::ipc_get_u64(req, "requested_mib").unwrap_or(0);
                let ttl = rustwin_vram::ipc::ipc_get_u64(req, "ttl_secs").unwrap_or(60);
                let want_yield = rustwin_vram::ipc::ipc_get_bool(req, "yield_ai") == Some(true);
                let is_manual = rustwin_vram::ipc::ipc_get_bool(req, "manual") == Some(true);
                // Security (Fable P1): never trust arbitrary spoofed PIDs from untrusted JSON.
                // Manual CLI leases (`manual:true`) use TTL-only `owner_pid=0` (strictly capped at 8 global manual leases);
                // process-bound leases fail closed if `GetNamedPipeClientProcessId` returned 0.
                let (owner_pid, pid) = if is_manual {
                    (0u32, 0u32)
                } else {
                    if caller.pid == 0 {
                        return "{\"ok\":false,\"error\":\"unverified_caller_pid\"}".into();
                    }
                    (caller.pid, caller.pid)
                };
                let ctime = (!ANTICHEAT_ACTIVE_FLAG.load(Ordering::Acquire) && pid > 4)
                    .then(|| process_creation_time(pid))
                    .flatten();
                let now = rustwin_vram::gpu_lease::LeaseBroker::now_mono();
                let res = match ipc_leases.0.lock() {
                    Ok(mut b) => b.acquire(owner_pid, &holder, pid, ctime, prio, req_mib, ttl, now),
                    Err(_) => Err("lease broker lock poisoned".into()),
                };
                match res {
                    Ok(acq) => {
                        let yield_allowed = want_yield
                            && acq.granted
                            && read_manifest_config(&data_dir()).mode != "stock"
                            && !ANTICHEAT_ACTIVE_FLAG.load(Ordering::Acquire);
                        if yield_allowed
                            && LEASE_YIELD_BUSY
                                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                                .is_ok()
                        {
                            let spawned = std::thread::Builder::new()
                                .name("rustwind-lease-yield".into())
                                .spawn(|| {
                                    let _guard = AtomicFlagClearGuard(&LEASE_YIELD_BUSY);
                                    let _ = rustwin_vram::ai_adapters::yield_local_ai_runtimes(false);
                                });
                            if spawned.is_err() {
                                LEASE_YIELD_BUSY.store(false, Ordering::Release);
                            }
                        }
                        format!(
                            "{{\"ok\":true,\"protocol\":\"gpu-lease/1\",\"lease_id\":{},\"granted\":{},\"yield_requested\":{},\"yield_reason\":\"{}\",\"preempted_count\":{},\"expires_at\":{}}}",
                            acq.lease_id,
                            acq.granted,
                            acq.yield_requested,
                            json_escape(&acq.yield_reason),
                            acq.preempted_ids.len(),
                            acq.expires_at_unix,
                        )
                    }
                    Err(e) => format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(&e)),
                }
            }
            "gpu.lease.renew" => {
                let lid = rustwin_vram::ipc::ipc_get_u64(req, "lease_id").unwrap_or(0);
                let ttl = rustwin_vram::ipc::ipc_get_u64(req, "ttl_secs");
                let caller_ctime = (!ANTICHEAT_ACTIVE_FLAG.load(Ordering::Acquire) && caller.pid > 4)
                    .then(|| process_creation_time(caller.pid))
                    .flatten();
                let now = rustwin_vram::gpu_lease::LeaseBroker::now_mono();
                match ipc_leases.0.lock() {
                    Ok(mut b) => {
                        let r = b.renew(lid, caller.pid, caller_ctime, caller.elevated, ttl, now);
                        format!(
                            "{{\"ok\":{},\"found\":{},\"yield_requested\":{},\"yield_reason\":\"{}\",\"expires_at\":{}}}",
                            r.found,
                            r.found,
                            r.yield_requested,
                            json_escape(&r.yield_reason),
                            r.expires_at_unix,
                        )
                    }
                    Err(_) => "{\"ok\":false,\"error\":\"lease broker lock poisoned\"}".into(),
                }
            }
            "gpu.lease.release" => {
                let lid = rustwin_vram::ipc::ipc_get_u64(req, "lease_id").unwrap_or(0);
                let caller_ctime = (!ANTICHEAT_ACTIVE_FLAG.load(Ordering::Acquire) && caller.pid > 4)
                    .then(|| process_creation_time(caller.pid))
                    .flatten();
                let now = rustwin_vram::gpu_lease::LeaseBroker::now_mono();
                match ipc_leases.0.lock() {
                    Ok(mut b) => {
                        let released = b.release(lid, caller.pid, caller_ctime, caller.elevated, now);
                        format!("{{\"ok\":true,\"released\":{released}}}")
                    }
                    Err(_) => "{\"ok\":false,\"error\":\"lease broker lock poisoned\"}".into(),
                }
            }
            "gpu.lease.yield" => {
                let dry_run = rustwin_vram::ipc::ipc_get_bool(req, "dry_run") == Some(true);
                if !dry_run {
                    let c = read_manifest_config(&data_dir());
                    if c.mode == "stock" {
                        return "{\"ok\":false,\"error\":\"yield blocked in stock mode\"}".into();
                    }
                    if ANTICHEAT_ACTIVE_FLAG.load(Ordering::Acquire) {
                        return "{\"ok\":false,\"error\":\"yield paused while anti-cheat is active\"}".into();
                    }
                }
                if LEASE_YIELD_BUSY
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                    .is_err()
                {
                    return format!(
                        "{{\"ok\":true,\"protocol\":\"gpu-lease/1\",\"coalesced\":true,\"dry_run\":{dry_run},\"actions\":[]}}"
                    );
                }
                let _guard = AtomicFlagClearGuard(&LEASE_YIELD_BUSY);
                let actions = rustwin_vram::ai_adapters::yield_local_ai_runtimes(dry_run);
                let arr: Vec<String> = actions
                    .iter()
                    .map(rustwin_vram::ai_adapters::RuntimeYieldAction::to_json)
                    .collect();
                format!(
                    "{{\"ok\":true,\"protocol\":\"gpu-lease/1\",\"dry_run\":{dry_run},\"actions\":[{}]}}",
                    arr.join(",")
                )
            }
            #[cfg(feature = "ai-ecosystem")]
            "ecosystem.status" => {
                let c = read_manifest_config(&data_dir());
                let mei_pipe = rustwin_vram::mei_bridge::is_mei_pipe_online();
                let mei_up = mei_pipe
                    || rustwin_vram::mei_bridge::is_port_listening(
                        rustwin_vram::mei_bridge::MEI_CORE_PORT,
                    );
                let uni_up = rustwin_vram::mei_bridge::is_port_listening(
                    rustwin_vram::mei_bridge::AI_UNIVERSE_PORT,
                );
                let hud_up = false;
                format!(
                    "{{\"ok\":true,\"mei_online\":{mei_up},\"mei_pipe\":{mei_pipe},\"ai_universe_online\":{uni_up},\"hud_online\":{hud_up},\"auto_yielded_by_governor\":{},\"yields_total\":{},\"restores_total\":{},\"mei_restarts\":{},\"universe_restarts\":{},\"auto_restore_mei_full\":{},\"supervise_mei_webui\":{},\"supervise_ai_universe\":{}}}",
                    MEI_GOVERNOR_YIELDED.load(Ordering::Acquire),
                    MEI_AUTO_YIELDS_TOTAL.load(Ordering::Relaxed),
                    MEI_AUTO_RESTORES_TOTAL.load(Ordering::Relaxed),
                    MEI_SUPERVISE_RESTARTS.load(Ordering::Relaxed),
                    UNIVERSE_SUPERVISE_RESTARTS.load(Ordering::Relaxed),
                    c.auto_restore_mei_full,
                    c.supervise_mei_webui,
                    c.supervise_ai_universe,
                )
            }
            #[cfg(feature = "ai-ecosystem")]
            "ecosystem.manual_override" => {
                MEI_GOVERNOR_YIELDED.store(false, Ordering::Release);
                MEI_MANUAL_OVERRIDE_PENDING.store(true, Ordering::Release);
                "{\"ok\":true}".into()
            }
            #[cfg(feature = "ai-ecosystem")]
            "ecosystem.mei_lite" => {
                MEI_GOVERNOR_YIELDED.store(false, Ordering::Release);
                MEI_MANUAL_OVERRIDE_PENDING.store(true, Ordering::Release);
                static MEI_LITE_BUSY: AtomicBool = AtomicBool::new(false);
                if MEI_LITE_BUSY.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_err() {
                    return "{\"ok\":true,\"dispatched\":\"mei_lite\",\"coalesced\":true}".into();
                }
                let osd_ref = Arc::clone(&ipc_osd);
                let spawned = std::thread::Builder::new()
                    .name("rustwind-ipc-mei-lite".into())
                    .spawn(move || {
                        struct ClearGuard(&'static AtomicBool);
                        impl Drop for ClearGuard {
                            fn drop(&mut self) { self.0.store(false, Ordering::Release); }
                        }
                        let _g = ClearGuard(&MEI_LITE_BUSY);
                        if let Ok(true) = rustwin_vram::mei_bridge::auto_yield_to_mei_lite() {
                            osd_ref.push(rustwin_vram::ipc::OsdEvent {
                                title: "MEI → LITE (0 VRAM)".into(),
                                value: "Ручное переключение".into(),
                                pct: 0,
                                tone: "amber".into(),
                            });
                        }
                    });
                if spawned.is_err() {
                    MEI_LITE_BUSY.store(false, Ordering::Release);
                }
                "{\"ok\":true,\"dispatched\":\"mei_lite\"}".into()
            }
            #[cfg(feature = "ai-ecosystem")]
            "ecosystem.mei_full" => {
                MEI_GOVERNOR_YIELDED.store(false, Ordering::Release);
                MEI_MANUAL_OVERRIDE_PENDING.store(true, Ordering::Release);
                static MEI_FULL_BUSY: AtomicBool = AtomicBool::new(false);
                if MEI_FULL_BUSY.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_err() {
                    return "{\"ok\":true,\"dispatched\":\"mei_full\",\"coalesced\":true}".into();
                }
                let osd_ref = Arc::clone(&ipc_osd);
                let spawned = std::thread::Builder::new()
                    .name("rustwind-ipc-mei-full".into())
                    .spawn(move || {
                        struct ClearGuard(&'static AtomicBool);
                        impl Drop for ClearGuard {
                            fn drop(&mut self) { self.0.store(false, Ordering::Release); }
                        }
                        let _g = ClearGuard(&MEI_FULL_BUSY);
                        if let Ok(true) = rustwin_vram::mei_bridge::auto_restore_to_mei_full() {
                            osd_ref.push(rustwin_vram::ipc::OsdEvent {
                                title: "MEI → FULL".into(),
                                value: "Ручное переключение".into(),
                                pct: 100,
                                tone: "green".into(),
                            });
                        }
                    });
                if spawned.is_err() {
                    MEI_FULL_BUSY.store(false, Ordering::Release);
                }
                "{\"ok\":true,\"dispatched\":\"mei_full\"}".into()
            }
            #[cfg(feature = "ai-ecosystem")]
            "ecosystem.launch_mei" => {
                let exe = rustwin_vram::paths::sibling_exe("rustwin.exe");
                let ok = nt_basis::spawn_medium_integrity(&exe, &["ai", "launch", "mei", "pipe"], true);
                format!("{{\"ok\":{ok},\"target\":\"mei_pipe\"}}")
            }
            #[cfg(feature = "ai-ecosystem")]
            "ecosystem.launch_universe" => {
                let exe = rustwin_vram::paths::sibling_exe("rustwin.exe");
                let ok = nt_basis::spawn_medium_integrity(&exe, &["ai", "launch", "universe"], true);
                format!("{{\"ok\":{ok},\"target\":\"ai_universe\"}}")
            }
            #[cfg(not(feature = "ai-ecosystem"))]
            "ecosystem.status"
            | "ecosystem.manual_override"
            | "ecosystem.mei_lite"
            | "ecosystem.mei_full"
            | "ecosystem.launch_mei"
            | "ecosystem.launch_universe" => {
                "{\"ok\":false,\"error\":\"ai-ecosystem feature not enabled in clean Core\"}".into()
            }
            "daemon.stop" => {
                // Security (P0-3): an unprivileged Medium-IL process must NOT be able to stop
                // the elevated OS Core Supervisor.
                if daemon_is_elevated && !caller.elevated {
                    "{\"ok\":false,\"error\":\"elevated_required\"}".into()
                } else {
                    SHUTDOWN_REQUESTED.store(true, Ordering::Release);
                    "{\"ok\":true}".into()
                }
            }
            _ => "{\"ok\":false,\"error\":\"unknown ipc cmd\"}".into(),
        }
    });

    // Admin-only elevated state directory (`%ProgramData%\RustWin\elevated`) when High IL,
    // or user `data_dir()` when Medium IL — eliminates Medium->High IL junction/symlink LPE.
    let state_dir = rustwin_vram::paths::daemon_state_dir();
    if rustwin_vram::paths::has_no_reparse_in_chain(&state_dir) {
        let _ = fs::create_dir_all(&state_dir);
    }
    let pid_file = state_dir.join("rustwind.pid");
    let stop_file = state_dir.join("rustwind.stop");
    let _ = fs::remove_file(&stop_file);
    // Clean up orphan telemetry `.tmp` files left by unexpected power loss / NVMe BSOD
    if let Ok(rd) = fs::read_dir(&state_dir) {
        for entry in rd.flatten() {
            let name = entry.file_name();
            let s = name.to_string_lossy();
            if s.starts_with("rustwind-telemetry.") && s.ends_with(".json.tmp") {
                let _ = fs::remove_file(entry.path());
            }
        }
    }
    if rustwin_vram::paths::has_no_reparse_in_chain(&pid_file) {
        let _ = fs::write(&pid_file, std::process::id().to_string());
    }
    // Unconditionally migrate any legacy plaintext clipboard TSV files into user-SID DPAPI
    // and remove plaintext copies (Medium-IL user-scope only; no-op when elevated).
    rustwin_vram::dpapi::migrate_legacy_plaintext_clipboard_files(&dir);

    // Opt rustwind itself OUT of EcoQoS (`HighQoS`) WITHOUT clamping affinity to P-cores so
    // any child processes spawned by rustwind/hotkeys inherit full 20-thread CPU access.
    let _ = opt_out_eco_qos(std::process::id());
    let _keep_hotkeys = hotkey_guard;

    let started = Instant::now();
    let mut state = GovernorState::default();
    let mut timer_guard = HighResTimerGuard::default();
    let mut bar_backoff = ChildBackoff::default();
    #[cfg(feature = "ai-ecosystem")]
    let mut mei_backoff = ChildBackoff::default();
    #[cfg(feature = "ai-ecosystem")]
    let mut universe_backoff = ChildBackoff::default();
    let mut max_refit_attempts: nt_basis::RefitAttemptMap = HashMap::new();
    let mut last_auto_standby_purge: Option<Instant> = None;
    let mut last_auto_disk_clean: Option<Instant> = None;
    let mut clip = clip_watch::ClipWatcher::new();
    let cli_exe = rustwin_vram::paths::sibling_exe("rustwin.exe");
    let mut tick: u64 = 0;
    let mut cached_c = query_c_free_gb();
    let mut cached_vram = collect_vram_snapshot();
    let mut last_saved_governed: Vec<(u32, u64, u32)> = Vec::new();
    #[cfg(feature = "ai-ecosystem")]
    let mut mei_arbiter = rustwin_vram::mei_bridge::MeiLifecycleArbiter::default();

    let mut last_anticheat = false;
    let mut manifest_cache = ManifestCache::default();
    loop {
        let cfg = manifest_cache.read(&dir);
        let on_battery = is_on_battery();
        kbd_ctrl.sync_config(
            cfg.intercept_alt_tab && !last_anticheat,
            cfg.intercept_win_key && !last_anticheat,
            cfg.mode == "stock" || last_anticheat,
        );
        fg_hook.set_active(cfg.mode != "stock" && !last_anticheat);

        // Opt-in NT 0.500 ms kernel timer resolution (OFF by default — Wave 4A P0-4):
        // enabled ONLY when explicitly requested via `high_res_timer = true` or `basis.timer high`
        // and auto-disabled on laptop DC battery to preserve C8/C10 & S0ix battery life.
        let want_high_timer = match TIMER_OVERRIDE.load(Ordering::Acquire) {
            1 => !on_battery,
            2 => false,
            _ => cfg.high_res_timer && cfg.mode != "stock" && !on_battery,
        };
        let _ = timer_guard.sync(want_high_timer);
        TIMER_ACTIVE.store(timer_guard.is_active(), Ordering::Release);

        // Opt-in emergency-only low-priority Standby List relief (OFF by default, paused under anti-cheat):
        if cfg.auto_standby_purge
            && cfg.mode != "stock"
            && !last_anticheat
            && tick > 0
            && tick.is_multiple_of(12)
            && nt_basis::is_process_elevated()
            && last_auto_standby_purge
                .is_none_or(|t| t.elapsed() >= Duration::from_secs(600))
        {
            let mem = nt_basis::query_memory_lists();
            if mem.lists_available && mem.free_plus_zero_mib() < 512 && mem.standby_mib >= 4096
                && let Ok(res) = nt_basis::purge_standby_list(true)
            {
                last_auto_standby_purge = Some(Instant::now());
                STANDBY_PURGES_TOTAL.fetch_add(1, Ordering::Relaxed);
                STANDBY_FREED_MIB_TOTAL.fetch_add(res.freed_mib, Ordering::Relaxed);
            }
        }

        // Skip periodic DXGI/NVML polling on laptop battery so Optimus dGPUs stay asleep in D3cold
        if !on_battery && tick > 0 && tick.is_multiple_of(3) {
            cached_vram = collect_vram_snapshot();
        }
        // Phase 4 Bidirectional Mei Ecosystem Arbiter (`M-10` + anti-flap recovery — opt-in feature only):
        #[cfg(feature = "ai-ecosystem")]
        {
            if MEI_MANUAL_OVERRIDE_PENDING.swap(false, Ordering::AcqRel) {
                mei_arbiter.clear_governor_yield_flag();
            }
            if cfg.ai_ecosystem && cfg.mode != "stock" && !on_battery && !last_anticheat {
                let gpu_owner_locked = !cached_vram.gpu_owners.is_empty();
                match mei_arbiter.decide(
                    Instant::now(),
                    gpu_owner_locked,
                    cached_vram.vram_pct(),
                    cfg.vram_threshold_pct,
                    cfg.auto_restore_mei_full,
                ) {
                    rustwin_vram::mei_bridge::MeiArbiterAction::YieldToLite { reason } => {
                        mei_arbiter.note_yield_succeeded();
                        MEI_GOVERNOR_YIELDED.store(true, Ordering::Release);
                        let osd_ref = Arc::clone(&osd_queue);
                        let _ = std::thread::Builder::new()
                            .name("rustwind-mei-yield".into())
                            .spawn(move || {
                                if let Ok(true) = rustwin_vram::mei_bridge::auto_yield_to_mei_lite() {
                                    MEI_AUTO_YIELDS_TOTAL.fetch_add(1, Ordering::Relaxed);
                                    osd_ref.push(rustwin_vram::ipc::OsdEvent {
                                        title: "MEI → LITE (0 VRAM)".into(),
                                        value: reason.into(),
                                        pct: 0,
                                        tone: "amber".into(),
                                    });
                                } else {
                                    MEI_GOVERNOR_YIELDED.store(false, Ordering::Release);
                                    MEI_MANUAL_OVERRIDE_PENDING.store(true, Ordering::Release);
                                }
                            });
                    }
                    rustwin_vram::mei_bridge::MeiArbiterAction::RestoreToFull => {
                        mei_arbiter.note_restore_succeeded();
                        MEI_GOVERNOR_YIELDED.store(false, Ordering::Release);
                        let osd_ref = Arc::clone(&osd_queue);
                        let _ = std::thread::Builder::new()
                            .name("rustwind-mei-restore".into())
                            .spawn(move || {
                                if let Ok(true) = rustwin_vram::mei_bridge::auto_restore_to_mei_full() {
                                    MEI_AUTO_RESTORES_TOTAL.fetch_add(1, Ordering::Relaxed);
                                    osd_ref.push(rustwin_vram::ipc::OsdEvent {
                                        title: "MEI → FULL".into(),
                                        value: "GPU свободен (20 с)".into(),
                                        pct: 100,
                                        tone: "green".into(),
                                    });
                                }
                            });
                    }
                    rustwin_vram::mei_bridge::MeiArbiterAction::None => {}
                }
            }
        }
        if tick > 0 && tick.is_multiple_of(6) {
            cached_c = query_c_free_gb();
        }

        // Opt-in scheduled background safe cache hygiene (OFF by default — `auto_clean = true`):
        // Never auto-deletes user temp/cache files unless explicitly enabled in `rustwin-os.toml`.
        if cfg.auto_clean && cfg.mode != "stock" && tick > 0 && tick.is_multiple_of(60) && cli_exe.is_file() {
            let interval_secs = if cached_c > 0.1 && cached_c < 25.0 { 3600 } else { 21600 };
            let due = match last_auto_disk_clean {
                None => started.elapsed() >= Duration::from_secs(300),
                Some(t) => t.elapsed() >= Duration::from_secs(interval_secs),
            };
            if due {
                last_auto_disk_clean = Some(Instant::now());
                let _ = nt_basis::spawn_medium_integrity(
                    &cli_exe,
                    &["clean", "--apply", "--quiet"],
                    true,
                );
            }
        }

        // Synchronize `< 1 ms` fg_hook instant promotions back into GovernorState BEFORE pass
        for key in fg_hook.shared.drain_promoted() {
            state.eco_throttled.remove(&key);
            state.ecore_quarantined.remove(&key);
            state.io_throttled.remove(&key);
            state.gpu_demoted.remove(&key);
            state.page_throttled.remove(&key);
        }

        let (fg_pid, fg_exe, anticheat_active, fg_is_gpu_game) =
            run_governor_pass(&mut state, &cfg, &cached_vram, &topo);
        last_anticheat = anticheat_active;
        ANTICHEAT_ACTIVE_FLAG.store(anticheat_active, Ordering::Release);

        // Sync live foreground 3D game state into the open `gpu-lease/1` broker; trigger loopback
        // Ollama/ComfyUI cooperative VRAM yield ONLY when opt-in `gpu_lease_auto_yield = true`.
        {
            let game_name = if fg_is_gpu_game { fg_exe.as_deref() } else { None };
            let now_u = rustwin_vram::gpu_lease::LeaseBroker::now_mono();
            let rising_yield = lease_broker
                .0
                .lock()
                .is_ok_and(|mut b| b.sync_foreground_game(game_name, now_u, !last_anticheat));
            if rising_yield
                && cfg.gpu_lease_auto_yield
                && cfg.mode != "stock"
                && !on_battery
                && !last_anticheat
                && LEASE_YIELD_BUSY
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
            {
                let osd_ref = Arc::clone(&osd_queue);
                let g_label = game_name.unwrap_or("3D Game").to_string();
                let spawned = std::thread::Builder::new()
                    .name("rustwind-gpu-lease-yield".into())
                    .spawn(move || {
                        let _guard = AtomicFlagClearGuard(&LEASE_YIELD_BUSY);
                        let actions = rustwin_vram::ai_adapters::yield_local_ai_runtimes(false);
                        let unloaded = actions.iter().filter(|a| a.ok && a.detail.contains("unloaded")).count();
                        if unloaded > 0 {
                            osd_ref.push(rustwin_vram::ipc::OsdEvent {
                                title: "GPU LEASE -> YIELD".into(),
                                value: format!("{unloaded} AI runtime(s) yielded for {g_label}"),
                                pct: 100,
                                tone: "amber".into(),
                            });
                        }
                    });
                if spawned.is_err() {
                    LEASE_YIELD_BUSY.store(false, Ordering::Release);
                }
            }
        }
        // Drain any promotions that fired mid-pass BEFORE re-syncing quarantined set to fg_hook (P1-2)
        for key in fg_hook.shared.drain_promoted() {
            state.eco_throttled.remove(&key);
            state.ecore_quarantined.remove(&key);
            state.io_throttled.remove(&key);
            state.gpu_demoted.remove(&key);
            state.page_throttled.remove(&key);
        }
        // Sync quarantined `(pid, ctime) -> GOV_* flags` to `< 1 ms` WinEvent foreground hook + persist journal.
        {
            let mut merged: HashMap<(u32, u64), u32> = HashMap::new();
            for &k in &state.eco_throttled {
                *merged.entry(k).or_insert(0) |= rustwin_vram::journal::GOV_ECO_QOS;
            }
            for &k in &state.ecore_quarantined {
                *merged.entry(k).or_insert(0) |= rustwin_vram::journal::GOV_ECORE_AFF;
            }
            for &k in &state.io_throttled {
                *merged.entry(k).or_insert(0) |= rustwin_vram::journal::GOV_LOW_IO;
            }
            for &k in &state.gpu_demoted {
                *merged.entry(k).or_insert(0) |= rustwin_vram::journal::GOV_GPU_IDLE;
            }
            for &k in &state.page_throttled {
                *merged.entry(k).or_insert(0) |= rustwin_vram::journal::GOV_LOW_PAGE_PRIO;
            }
            fg_hook.shared.sync_quarantined(merged.iter().map(|(&k, &f)| (k, f)));
            let mut list: Vec<(u32, u64, u32)> = merged.into_iter().map(|((p, c), f)| (p, c, f)).collect();
            list.sort_unstable();
            if list != last_saved_governed {
                rustwin_vram::journal::save_governed_pids(&list);
                last_saved_governed = list;
            }
        }
        if cfg.mode != "stock" {
            supervise_top_bar(cfg.top_bar, &mut bar_backoff);
            #[cfg(feature = "ai-ecosystem")]
            if cfg.ai_ecosystem && tick.is_multiple_of(3) {
                let _ = supervise_mei_core(cfg.supervise_mei_webui, &mut mei_backoff);
                let _ = supervise_ai_universe(cfg.supervise_ai_universe, &mut universe_backoff);
            }
            if cfg.clipboard_history {
                clip.poll(&dir);
            } else {
                clip.sync_sequence_without_capture();
            }
        } else {
            clip.sync_sequence_without_capture();
            supervise_top_bar(false, &mut bar_backoff);
        }

        // Write telemetry every 15s (skip NVML thermal poll on battery to keep Optimus dGPU in D3cold)
        if tick == 0 || tick.is_multiple_of(3) {
            let gpu_therm = if on_battery {
                nvml::GpuThermals::default()
            } else {
                nvml::query_gpu_thermals()
            };
            let json = format_telemetry_json(
                started.elapsed().as_secs(),
                &cfg.mode,
                fg_pid,
                &state,
                &topo,
                cached_c,
                &cached_vram,
                gpu_therm,
            );
            write_telemetry_atomic(&state_dir, &json);
        }

        if cfg.mode != "stock" {
            let _ = nt_basis::enforce_maximized_workarea_bounds(&mut max_refit_attempts);
        }

        // Sleep 5s in 1s slices so stop/shutdown & basis.timer IPC respond in <= 1s and clipboard polls every 1s
        let mut stop = false;
        for _ in 0..5 {
            // Security: when elevated, ignore untrusted user-writable `data\rustwind.stop` file;
            // elevated callers stop cleanly via authorized IPC (`daemon.stop`) or `WM_ENDSESSION`.
            let file_stop = !daemon_is_elevated && stop_file.exists();
            if file_stop || SHUTDOWN_REQUESTED.load(Ordering::Acquire) {
                stop = true;
                break;
            }
            let want_hi = match TIMER_OVERRIDE.load(Ordering::Acquire) {
                1 => !is_on_battery(),
                2 => false,
                _ => cfg.high_res_timer && cfg.mode != "stock" && !is_on_battery(),
            };
            if want_hi != timer_guard.is_active() {
                let _ = timer_guard.sync(want_hi);
                TIMER_ACTIVE.store(timer_guard.is_active(), Ordering::Release);
            }
            std::thread::sleep(Duration::from_secs(1));
            if cfg.mode != "stock" && cfg.clipboard_history {
                clip.poll(&dir);
            } else {
                clip.sync_sequence_without_capture();
            }
        }
        if stop {
            bg_stop.store(true, Ordering::Release);
            fg_hook.set_active(false);
            let _ = timer_guard.sync(false);
            TIMER_ACTIVE.store(false, Ordering::Release);
            state.restore_all(&topo);
            rustwin_vram::journal::save_governed_pids(&[]);
            let _ = vdesk::restore_all_desktop_windows();
            break;
        }
        tick += 1;
    }

    let _ = fs::remove_file(&stop_file);
    let _ = fs::remove_file(&pid_file);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn governor_protects_critical_and_compute_apps() {
        assert!(should_govern_when_background("brave.exe"));
        assert!(should_govern_when_background("Discord.exe"));
        assert!(should_govern_when_background("Docker Desktop.exe"));
        assert!(!should_govern_when_background("audiodg.exe"));
        assert!(!should_govern_when_background("UnrealEditor.exe"));
        assert!(!should_govern_when_background("python.exe"));
        assert!(!should_govern_when_background("llama-server.exe"));
        assert!(!should_govern_when_background("rustyfiles.exe"));
        assert!(!should_govern_when_background("dwm.exe"));
        assert!(is_compute_app("llama-server.exe"));
        assert!(is_compute_app("UnrealEditor.exe"));
        assert!(!is_compute_app("brave.exe"));
    }

    #[test]
    fn compute_gpu_boost_yields_to_foreground_3d_game_and_gaming_mode() {
        let game_vram = 1024 * 1024 * 1024;
        assert!(is_foreground_gpu_game(4308, Some("dota2.exe"), game_vram));
        assert!(!is_foreground_gpu_game(13480, Some("python.exe"), game_vram));
        assert!(!is_foreground_gpu_game(1740, Some("dwm.exe"), game_vram));
        assert!(!is_foreground_gpu_game(1000, Some("brave.exe"), game_vram));
        assert!(!is_foreground_gpu_game(4308, Some("dota2.exe"), 64 * 1024 * 1024));

        // Background compute gets GPU High when no 3D game is focused
        assert!(should_boost_compute_gpu_high("compute", 13480, 9664, true, false));
        assert!(should_boost_compute_gpu_high("workstation", 13480, 9664, true, false));
        // Background compute yields GPU High -> Normal when a 3D game is focused or in gaming mode
        assert!(!should_boost_compute_gpu_high("compute", 13480, 4308, true, true));
        assert!(!should_boost_compute_gpu_high("gaming", 13480, 9664, true, false));
        // Foreground compute app (e.g. UnrealEditor / Blender in focus) always keeps GPU High
        assert!(should_boost_compute_gpu_high("gaming", 13480, 13480, true, false));
        assert!(!should_boost_compute_gpu_high("compute", 13480, 9664, false, false));
    }

    #[test]
    fn manifest_parser_strips_inline_comments_and_ignores_sections() {
        let toml = "\
# comment
mode = \"compute\" # inline comment
vram_threshold_pct = 85 # percent
auto_minimize_occluded = true

[other_section]
mode = \"stock\"
vram_threshold_pct = 50
";
        let cfg = parse_manifest_str(toml);
        assert_eq!(cfg.mode, "compute");
        assert_eq!(cfg.vram_threshold_pct, 85);
        assert!(cfg.auto_minimize_occluded);
    }

    #[test]
    fn occlusion_auto_minimize_gated_by_mode_and_pressure() {
        let mut snap = collect_vram_snapshot();
        snap.active_leases.clear();
        snap.gpu_owners.clear();

        let stock_cfg = ManifestConfig {
            mode: "stock".into(),
            vram_threshold_pct: 80,
            auto_minimize_occluded: true,
            top_bar: false,
            reap_legacy_xaml: false,
            intercept_alt_tab: false,
            intercept_win_key: false,
            ..ManifestConfig::default()
        };
        assert!(!should_minimize_occluded_now(&stock_cfg, &snap));

        let compute_cfg = ManifestConfig {
            mode: "compute".into(),
            vram_threshold_pct: 80,
            auto_minimize_occluded: false,
            top_bar: true,
            reap_legacy_xaml: true,
            intercept_alt_tab: false,
            intercept_win_key: false,
            ..ManifestConfig::default()
        };
        // Doctrine v6.0 Law 5: `mode = compute` alone must NOT silently minimize windows when opt-in flag is off & VRAM is low.
        assert!(!should_minimize_occluded_now(&compute_cfg, &snap));

        let opt_in_cfg = ManifestConfig {
            auto_minimize_occluded: true,
            ..compute_cfg
        };
        assert!(should_minimize_occluded_now(&opt_in_cfg, &snap));
    }

    #[test]
    fn parse_manifest_reads_phase4_ecosystem_flags() {
        let def = parse_manifest_str("mode = \"workstation\"\n");
        assert!(!def.auto_restore_mei_full);
        assert!(!def.supervise_mei_webui);
        assert!(!def.supervise_ai_universe);

        let custom = parse_manifest_str(
            "mode = \"workstation\"\nauto_restore_mei_full = true\nsupervise_mei_webui = true\nsupervise_ai_universe = true\n",
        );
        assert!(custom.auto_restore_mei_full);
        assert!(custom.supervise_mei_webui);
        assert!(custom.supervise_ai_universe);
    }

    #[test]
    fn parse_manifest_reads_reap_legacy_xaml_flag() {
        let default_cfg = parse_manifest_str("mode = \"workstation\"\n");
        assert!(default_cfg.reap_legacy_xaml);
        let disabled_cfg = parse_manifest_str("mode = \"workstation\"\nreap_legacy_xaml = false\n");
        assert!(!disabled_cfg.reap_legacy_xaml);
    }

    #[test]
    fn opt_out_eco_qos_abi_and_self_succeeds() {
        assert_eq!(std::mem::size_of::<ProcessPowerThrottlingState>(), 12);
        assert!(!opt_out_eco_qos(0));
        assert!(!opt_out_eco_qos(4));
        assert!(opt_out_eco_qos(std::process::id()));
    }

    #[test]
    fn privacy_and_folklore_controls_default_to_opt_in_off() {
        let def = parse_manifest_str("mode = \"workstation\"\n");
        assert!(!def.clipboard_history, "clipboard history must be opt-in OFF by default");
        assert!(!def.wpn_toast_monitor, "WPN database reader must be opt-in OFF by default");
        assert!(!def.high_res_timer, "0.5 ms kernel timer must be opt-in OFF by default");
        assert!(!def.auto_standby_purge, "auto Standby purge must be opt-in OFF by default");
        assert!(!def.auto_clean, "scheduled file cleanup must be opt-in OFF by default");
        assert!(!def.gpu_lease_auto_yield, "auto Ollama/ComfyUI unload must be opt-in OFF by default");
        assert!(!def.auto_minimize_occluded, "window auto-minimize must be opt-in OFF by default");

        let opt_in = parse_manifest_str(
            "mode = \"workstation\"\nclipboard_history = true\nwpn_toast_monitor = true\nhigh_res_timer = true\nauto_standby_purge = true\nauto_clean = true\n",
        );
        assert!(opt_in.clipboard_history);
        assert!(opt_in.wpn_toast_monitor);
        assert!(opt_in.high_res_timer);
        assert!(opt_in.auto_standby_purge);
        assert!(opt_in.auto_clean);

        let custom_lists = parse_manifest_str(
            "mode = \"compute\"\nextra_hogs = \"Notion.exe, Obsidian.exe, bad/path.exe\"\nextra_compute = \"MyTrainer.exe\"\nextra_protected = \"Antigravity.exe\"\n",
        );
        assert_eq!(custom_lists.extra_hogs, vec!["notion.exe", "obsidian.exe"]);
        assert_eq!(custom_lists.extra_compute, vec!["mytrainer.exe"]);
        assert_eq!(custom_lists.extra_protected, vec!["antigravity.exe"]);
    }
}
