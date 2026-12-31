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
mod dock_watchdog;
mod fg_hook;
mod hotkey;
mod kbd_hook;
mod nvml;
mod storage_guard;
mod tiler;
mod tray_icon;
mod win_ops;

use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);
static SHUTDOWN_WAKE: OnceLock<(Mutex<()>, Condvar)> = OnceLock::new();

pub(crate) fn notify_shutdown_wake() {
    let (mu, cv) = SHUTDOWN_WAKE.get_or_init(|| (Mutex::new(()), Condvar::new()));
    let _guard = mu.lock();
    cv.notify_all();
}

fn request_shutdown() {
    SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
    notify_shutdown_wake();
    kbd_hook::notify_shutdown();
    tray_icon::close_active_tray_window();
}

fn wait_for_shutdown_or_timeout(timeout: Duration) -> bool {
    if SHUTDOWN_REQUESTED.load(Ordering::SeqCst) {
        return true;
    }
    let deadline = Instant::now() + timeout;
    let (mu, cv) = SHUTDOWN_WAKE.get_or_init(|| (Mutex::new(()), Condvar::new()));
    let Ok(mut guard) = mu.lock() else {
        std::thread::sleep(timeout);
        return SHUTDOWN_REQUESTED.load(Ordering::SeqCst);
    };
    loop {
        if SHUTDOWN_REQUESTED.load(Ordering::SeqCst) {
            return true;
        }
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return false;
        };
        if remaining.is_zero() {
            return false;
        }
        let Ok((g, res)) = cv.wait_timeout(guard, remaining) else {
            return SHUTDOWN_REQUESTED.load(Ordering::SeqCst);
        };
        guard = g;
        if res.timed_out() {
            return SHUTDOWN_REQUESTED.load(Ordering::SeqCst);
        }
    }
}
static BAR_STOP_REQUESTED: AtomicBool = AtomicBool::new(false);
static MANIFEST_RELOAD_REQUESTED: AtomicBool = AtomicBool::new(false);
/// `0 = auto` (opt-in via `high_res_timer = true`, off on battery), `1 = force high (off on battery)`, `2 = force stock`.
static TIMER_OVERRIDE: AtomicU8 = AtomicU8::new(0);
static TIMER_ACTIVE: AtomicBool = AtomicBool::new(false);
static STANDBY_PURGES_TOTAL: AtomicU64 = AtomicU64::new(0);
static STANDBY_FREED_MIB_TOTAL: AtomicU64 = AtomicU64::new(0);
static LAST_IPC_STANDBY_PURGE_SECS: AtomicU64 = AtomicU64::new(0);
static OOM_GUARD_ACTIVE: AtomicBool = AtomicBool::new(false);
static OOM_RESCUES_TOTAL: AtomicU64 = AtomicU64::new(0);
static STORAGE_GUARD_ACTIVE: AtomicBool = AtomicBool::new(false);
static DISK_STALL_MS_LIVE: AtomicU64 = AtomicU64::new(0);
static DISK_IO_CLAMPED_LIVE: AtomicU64 = AtomicU64::new(0);
static STORAGE_PAUSES_TOTAL: AtomicU64 = AtomicU64::new(0);
static OOM_RESCUE_BUSY: AtomicBool = AtomicBool::new(false);
static LAST_MANUAL_OOM_RESCUE_MONO: AtomicU64 = AtomicU64::new(0);
static TRAY_RAM_RESCUE_BUSY: AtomicBool = AtomicBool::new(false);
const MANUAL_OOM_RESCUE_COOLDOWN_SECS: u64 = 60;
static GLOBAL_LEASE_BROKER: OnceLock<Arc<rustwin_vram::gpu_lease::SharedLeaseBroker>> =
    OnceLock::new();
static GLOBAL_OSD_QUEUE: OnceLock<Arc<rustwin_vram::ipc::OsdRingQueue>> = OnceLock::new();

pub(crate) fn push_tray_warning_osd(title: &str, value: &str) {
    if let Some(osd) = GLOBAL_OSD_QUEUE.get() {
        osd.push(rustwin_vram::ipc::OsdEvent {
            title: title.into(),
            value: value.into(),
            pct: 100,
            tone: "amber".into(),
        });
    }
}
static BAR_RESTARTS_TOTAL: AtomicU64 = AtomicU64::new(0);
static PAGE_THROTTLED_LIVE: AtomicU64 = AtomicU64::new(0);
/// Shared coalescing guard ensuring at most ONE local AI runtime yield pass runs at a time
/// across `gpu.lease.acquire`, `gpu.lease.yield`, and foreground-game auto-yield (Fable P0-1).
static LEASE_YIELD_BUSY: AtomicBool = AtomicBool::new(false);
static AUTOPILOT_YIELDS_TOTAL: AtomicU64 = AtomicU64::new(0);
static AUTOPILOT_NEXT_ELIGIBLE_MONO: AtomicU64 = AtomicU64::new(0);
static AUTOPILOT_ACTIVE_RUNTIMES: AtomicU64 = AtomicU64::new(0);
static AUTOPILOT_LAST_PROBE_MONO: AtomicU64 = AtomicU64::new(0);
static AUTOPILOT_PROBE_BUSY: AtomicBool = AtomicBool::new(false);
static AUTOPILOT_LAST_GAME: OnceLock<Mutex<String>> = OnceLock::new();
const AUTOPILOT_COOLDOWN_SECS: u64 = 20;
const AUTOPILOT_EMPTY_BACKOFF_SECS: u64 = 60;
const AUTOPILOT_PROBE_TTL_SECS: u64 = 15;
static ANTICHEAT_ACTIVE_FLAG: AtomicBool = AtomicBool::new(false);
static ANTICHEAT_PAUSED_BY: OnceLock<Mutex<Option<String>>> = OnceLock::new();
static GLOBAL_WIN_OPS: OnceLock<Arc<win_ops::WinOpsState>> = OnceLock::new();

fn current_anticheat_paused_by() -> Option<String> {
    ANTICHEAT_PAUSED_BY
        .get_or_init(|| Mutex::new(None))
        .lock()
        .ok()
        .and_then(|g| g.clone())
}

fn set_anticheat_paused_by(name: Option<&str>) {
    if let Ok(mut g) = ANTICHEAT_PAUSED_BY
        .get_or_init(|| Mutex::new(None))
        .lock()
    {
        *g = name.filter(|s| !s.is_empty()).map(ToString::to_string);
    }
}

fn autopilot_last_game() -> String {
    AUTOPILOT_LAST_GAME
        .get_or_init(|| Mutex::new(String::new()))
        .lock()
        .map_or_else(|_| String::new(), |g| g.clone())
}

fn set_autopilot_last_game(game: &str) {
    if let Ok(mut g) = AUTOPILOT_LAST_GAME
        .get_or_init(|| Mutex::new(String::new()))
        .lock()
    {
        *g = game.to_string();
    }
}

/// Refreshes `AUTOPILOT_ACTIVE_RUNTIMES` asynchronously without ever blocking IPC handlers.
fn refresh_autopilot_active_runtimes_async() {
    let now_u = rustwin_vram::gpu_lease::LeaseBroker::now_mono();
    let prev = AUTOPILOT_LAST_PROBE_MONO.load(Ordering::Acquire);
    if prev != 0 && now_u.saturating_sub(prev) < AUTOPILOT_PROBE_TTL_SECS {
        return;
    }
    if AUTOPILOT_PROBE_BUSY
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    AUTOPILOT_LAST_PROBE_MONO.store(now_u, Ordering::Release);
    let spawned = std::thread::Builder::new()
        .name("rustwind-ai-probe".into())
        .spawn(|| {
            let _guard = AtomicFlagClearGuard(&AUTOPILOT_PROBE_BUSY);
            let n = rustwin_vram::ai_adapters::discover_local_ai_runtimes()
                .into_iter()
                .filter(|r| r.online)
                .count() as u64;
            AUTOPILOT_ACTIVE_RUNTIMES.store(n, Ordering::Release);
            AUTOPILOT_LAST_PROBE_MONO.store(
                rustwin_vram::gpu_lease::LeaseBroker::now_mono(),
                Ordering::Release,
            );
        });
    if spawned.is_err() {
        AUTOPILOT_PROBE_BUSY.store(false, Ordering::Release);
    }
}

fn format_autopilot_status_json(enabled: bool) -> String {
    refresh_autopilot_active_runtimes_async();
    let active_runtimes = AUTOPILOT_ACTIVE_RUNTIMES.load(Ordering::Acquire);
    let yields_total = AUTOPILOT_YIELDS_TOTAL.load(Ordering::Relaxed);
    let last_game = autopilot_last_game();
    format!(
        "{{\"ok\":true,\"enabled\":{enabled},\"yields_total\":{yields_total},\"last_game\":\"{}\",\"active_runtimes\":{active_runtimes}}}",
        json_escape(&last_game),
    )
}

fn unpin_all_global() {
    if let Some(ops) = GLOBAL_WIN_OPS.get() {
        let _ = ops.unpin_all();
    }
}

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

#[link(name = "shell32")]
unsafe extern "system" {
    fn SHQueryUserNotificationState(pquns: *mut i32) -> i32;
}

const QUNS_RUNNING_D3D_FULL_SCREEN: i32 = 3;

/// Returns `true` when Windows reports exclusive Direct3D full-screen mode
/// (`QUNS_RUNNING_D3D_FULL_SCREEN == 3`, Win Vista+/Win10 22H2+ compatible).
fn is_d3d_fullscreen_notification_state() -> bool {
    let mut state: i32 = 0;
    // SAFETY: Standard Win32 `SHQueryUserNotificationState` writing to stack `i32`.
    unsafe { SHQueryUserNotificationState(&mut state) == 0 && state == QUNS_RUNNING_D3D_FULL_SCREEN }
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
    request_shutdown();
    storage_guard::emergency_resume_all();
    unpin_all_global();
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
            // Do NOT mutate virtual desktops or pins during WM_QUERYENDSESSION: if the user cancels
            // shutdown (WM_ENDSESSION with wparam == 0), desktops and pinned windows stay intact.
            1
        }
        WM_ENDSESSION => {
            if wparam != 0 {
                request_shutdown();
                storage_guard::emergency_resume_all();
                unpin_all_global();
                let _ = vdesk::restore_all_desktop_windows();
            }
            0
        }
        WM_CLOSE => unsafe {
            request_shutdown();
            storage_guard::emergency_resume_all();
            if DestroyWindow(hwnd) == 0 {
                PostQuitMessage(0);
            }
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
    data_dir, exe_basename_lower, is_compute_app, json_escape,
    should_govern_when_background_for_pressure,
};
#[cfg(test)]
use rustwin_vram::should_govern_when_background;

const OCCLUDED_MINIMIZE_SECS: u64 = 90;
const WORKING_SET_TRIM_COOLDOWN_SECS: u64 = 600;
const FAILED_GOVERN_BACKOFF_SECS: u64 = 300;
const OOM_PRESSURE_LOAD_PCT: u32 = 94;
const OOM_PRESSURE_AVAIL_MIB: u64 = 1536;
const STANDBY_PURGE_MIN_STANDBY_MIB: u64 = 512;
const COMPUTE_BOOST_MIN_BYTES: u64 = 128 * 1024 * 1024;
const PRESSURE_VRAM_PCT: u32 = 80;
const INVALID_HANDLE_VALUE: isize = -1;
const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_ALREADY_EXISTS: u32 = 183;
const SYNCHRONIZE: u32 = 0x0010_0000;
const SDDL_REVISION_1: u32 = 1;
const HWND_MESSAGE: isize = -3;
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
    fn FindWindowExW(
        hwndParent: isize,
        hwndChildAfter: isize,
        lpszClass: *const u16,
        lpszWindow: *const u16,
    ) -> isize;
    fn GetWindowThreadProcessId(hWnd: isize, lpdwProcessId: *mut u32) -> u32;
    fn PostMessageW(hWnd: isize, msg: u32, wParam: usize, lParam: isize) -> i32;
}

const WM_CLOSE: u32 = 0x0010;
const WM_BORDER_HIDE: u32 = 0x8003; // WM_APP + 3 (RustWinActiveBorderClass)
const WM_RELOAD_LOOK: u32 = 0x8005; // WM_APP + 5 (RustWinBarRightClass)
const PANIC_CLASSIC_TOAST: &str = "ПРИВЫЧНЫЙ WINDOWS ВОССТАНОВЛЕН (Ctrl+Win+Esc)";
const AUTO_SCENE_BUILD_MIN_TICKS: u32 = 2;
const AUTO_SCENE_CALL_POLL_SECS: u64 = 10;
const BUILD_SCENE_EXES: &[&str] = &[
    "cl.exe",
    "rustc.exe",
    "cargo.exe",
    "msbuild.exe",
    "ninja.exe",
    "cmake.exe",
    "lld-link.exe",
    "unrealbuildtool.exe",
];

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
    fn GetTickCount64() -> u64;
    fn CreateMutexW(
        lpMutexAttributes: *const std::ffi::c_void,
        bInitialOwner: i32,
        lpName: *const u16,
    ) -> isize;
    fn OpenMutexW(dwDesiredAccess: u32, bInheritHandle: i32, lpName: *const u16) -> isize;
    fn ReleaseMutex(hMutex: isize) -> i32;
    fn GetLastError() -> u32;
    fn CloseHandle(hObject: isize) -> i32;
    fn LocalFree(hMem: *mut std::ffi::c_void) -> *mut std::ffi::c_void;
    fn ProcessIdToSessionId(dwProcessId: u32, pSessionId: *mut u32) -> i32;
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
    fn GetSystemDirectoryW(lpBuffer: *mut u16, uSize: u32) -> u32;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        string_security_descriptor: *const u16,
        string_sd_revision: u32,
        security_descriptor: *mut *mut std::ffi::c_void,
        security_descriptor_size: *mut u32,
    ) -> i32;
}

const ELEVATED_GLOBAL_INSTANCE_MUTEX: &str = "Global\\RustWinDaemonElevatedInstance";
const ELEVATED_SESSION_MARKER_MUTEX: &str = "Local\\RustWinDaemonElevatedSession";
const MEDIUM_SESSION_INSTANCE_MUTEX: &str = "Local\\RustWinDaemonSingleInstance";
/// Protected DACL allowing ONLY SYSTEM (`SY`) and Builtin Administrators (`BA`) to open the
/// per-session elevated marker mutex (Medium-IL callers deterministically receive `ERROR_ACCESS_DENIED`).
const ELEVATED_SESSION_MARKER_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)";
const TAKEOVER_WINDOW_CLASSES: &[&str] = &[
    "RustWinShutdownWatcher",
    "RustWinTrayIconHost",
    "RustWinDaemonShutdownWnd",
    "RustWinTrayWnd",
];
const TAKEOVER_WAIT_MAX_MS: u64 = 3000;
const TAKEOVER_POLL_MS: u64 = 50;

struct LocalSecurityDescriptor(*mut std::ffi::c_void);
impl LocalSecurityDescriptor {
    fn as_security_attributes(&self) -> rustwin_vram::ipc::SecurityAttributes {
        rustwin_vram::ipc::SecurityAttributes {
            n_length: std::mem::size_of::<rustwin_vram::ipc::SecurityAttributes>() as u32,
            lp_security_descriptor: self.0,
            b_inherit_handle: 0,
        }
    }
}
impl Drop for LocalSecurityDescriptor {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: Allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW (`LocalAlloc`).
            unsafe {
                let _ = LocalFree(self.0);
            }
            self.0 = std::ptr::null_mut();
        }
    }
}

fn build_elevated_session_marker_sd() -> Option<LocalSecurityDescriptor> {
    let w: Vec<u16> = OsStr::new(ELEVATED_SESSION_MARKER_SDDL)
        .encode_wide()
        .chain(Some(0))
        .collect();
    let mut sd: *mut std::ffi::c_void = std::ptr::null_mut();
    // SAFETY: Valid NUL-terminated UTF-16 SDDL; freed unconditionally via `LocalFree` on Drop.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            w.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        )
    };
    if ok != 0 && !sd.is_null() {
        Some(LocalSecurityDescriptor(sd))
    } else {
        None
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ElevatedMarkerProbe {
    NotFound,
    OpenedHandle,
    AccessDenied,
    OtherError(u32),
}

fn should_medium_yield_to_elevated(probe: ElevatedMarkerProbe) -> bool {
    matches!(
        probe,
        ElevatedMarkerProbe::OpenedHandle | ElevatedMarkerProbe::AccessDenied
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SingleInstanceAction {
    RunElevatedWithTakeover,
    RunMedium,
    YieldExitZero,
}

fn decide_single_instance_action(
    elevated: bool,
    elevated_marker_probe: ElevatedMarkerProbe,
    acquired_own_lock: bool,
) -> SingleInstanceAction {
    if elevated {
        if acquired_own_lock {
            SingleInstanceAction::RunElevatedWithTakeover
        } else {
            SingleInstanceAction::YieldExitZero
        }
    } else if should_medium_yield_to_elevated(elevated_marker_probe) || !acquired_own_lock {
        SingleInstanceAction::YieldExitZero
    } else {
        SingleInstanceAction::RunMedium
    }
}

fn probe_named_mutex(mutex_name: &str) -> ElevatedMarkerProbe {
    let name: Vec<u16> = OsStr::new(mutex_name)
        .encode_wide()
        .chain(Some(0))
        .collect();
    // SAFETY: Null-terminated UTF-16 mutex name; handle closed immediately if opened.
    unsafe {
        let h = OpenMutexW(SYNCHRONIZE, 0, name.as_ptr());
        if h != 0 && h != INVALID_HANDLE_VALUE {
            let _ = CloseHandle(h);
            return ElevatedMarkerProbe::OpenedHandle;
        }
        match GetLastError() {
            ERROR_ACCESS_DENIED => ElevatedMarkerProbe::AccessDenied,
            ERROR_FILE_NOT_FOUND => ElevatedMarkerProbe::NotFound,
            other => ElevatedMarkerProbe::OtherError(other),
        }
    }
}

fn is_medium_instance_mutex_present() -> bool {
    matches!(
        probe_named_mutex(MEDIUM_SESSION_INSTANCE_MUTEX),
        ElevatedMarkerProbe::OpenedHandle | ElevatedMarkerProbe::AccessDenied
    )
}

struct OwnedMutexHandle {
    handle: isize,
    owns_lock: bool,
}

impl Drop for OwnedMutexHandle {
    fn drop(&mut self) {
        if self.handle != 0 && self.handle != INVALID_HANDLE_VALUE {
            // SAFETY: Valid mutex handle returned by CreateMutexW.
            unsafe {
                if self.owns_lock {
                    let _ = ReleaseMutex(self.handle);
                }
                let _ = CloseHandle(self.handle);
            }
        }
    }
}

struct SingleInstanceMutex {
    _handles: Vec<OwnedMutexHandle>,
    elevated: bool,
}

fn acquire_single_instance_mutex() -> Option<SingleInstanceMutex> {
    let elevated = nt_basis::is_process_elevated();
    if elevated {
        // Rule A (Opus N1 + anti-squatting): claim Admin/SYSTEM-only `Global\` instance mutex
        // AND hold per-session `Local\RustWinDaemonElevatedSession` with protected DACL
        // `"D:P(A;;GA;;;SY)(A;;GA;;;BA)"` for the entire daemon lifetime.
        let global_sd = rustwin_vram::ipc::build_elevated_only_mutex_sd()?;
        let global_sa = global_sd.as_security_attributes();
        let global_name: Vec<u16> = OsStr::new(ELEVATED_GLOBAL_INSTANCE_MUTEX)
            .encode_wide()
            .chain(Some(0))
            .collect();
        let global_guard = unsafe {
            let h = CreateMutexW(
                (&raw const global_sa).cast(),
                1,
                global_name.as_ptr(),
            );
            if h == 0 || h == INVALID_HANDLE_VALUE {
                return None;
            }
            if GetLastError() == ERROR_ALREADY_EXISTS {
                let _ = CloseHandle(h);
                return None;
            }
            OwnedMutexHandle {
                handle: h,
                owns_lock: true,
            }
        };

        let local_sd = build_elevated_session_marker_sd()?;
        let local_sa = local_sd.as_security_attributes();
        let local_name: Vec<u16> = OsStr::new(ELEVATED_SESSION_MARKER_MUTEX)
            .encode_wide()
            .chain(Some(0))
            .collect();
        let local_guard = unsafe {
            let h = CreateMutexW(
                (&raw const local_sa).cast(),
                1,
                local_name.as_ptr(),
            );
            if h == 0 || h == INVALID_HANDLE_VALUE {
                return None;
            }
            let already = GetLastError() == ERROR_ALREADY_EXISTS;
            OwnedMutexHandle {
                handle: h,
                owns_lock: !already,
            }
        };

        let action = decide_single_instance_action(true, ElevatedMarkerProbe::NotFound, true);
        debug_assert_eq!(action, SingleInstanceAction::RunElevatedWithTakeover);
        return Some(SingleInstanceMutex {
            _handles: vec![local_guard, global_guard],
            elevated: true,
        });
    }

    // Rule B (Opus N1): Medium-IL checks `Local\RustWinDaemonElevatedSession` BEFORE creating
    // any window, tray icon, pipe, or hotkeys; OpenedHandle or ERROR_ACCESS_DENIED (5) yields immediately.
    let marker_probe = probe_named_mutex(ELEVATED_SESSION_MARKER_MUTEX);
    if should_medium_yield_to_elevated(marker_probe) {
        return None;
    }

    let name: Vec<u16> = OsStr::new(MEDIUM_SESSION_INSTANCE_MUTEX)
        .encode_wide()
        .chain(Some(0))
        .collect();
    // SAFETY: Valid null-terminated UTF-16 mutex name; released via RAII Drop on exit.
    let guard = unsafe {
        let h = CreateMutexW(std::ptr::null(), 1, name.as_ptr());
        if h == 0 || h == INVALID_HANDLE_VALUE {
            return None;
        }
        if GetLastError() == ERROR_ALREADY_EXISTS {
            let _ = CloseHandle(h);
            return None;
        }
        OwnedMutexHandle {
            handle: h,
            owns_lock: true,
        }
    };
    // Re-probe the elevated session marker AFTER acquiring the Medium mutex to close any
    // startup race where an elevated daemon initialized between the initial probe and CreateMutexW.
    let post_probe = probe_named_mutex(ELEVATED_SESSION_MARKER_MUTEX);
    let action = decide_single_instance_action(false, post_probe, true);
    if action != SingleInstanceAction::RunMedium {
        return None;
    }
    Some(SingleInstanceMutex {
        _handles: vec![guard],
        elevated: false,
    })
}

fn query_process_session_id(pid: u32) -> Option<u32> {
    if pid == 0 {
        return None;
    }
    let mut sid = 0u32;
    // SAFETY: Kernel32 `ProcessIdToSessionId` requires no `OpenProcess` handle.
    let ok = unsafe { ProcessIdToSessionId(pid, &mut sid) };
    (ok != 0).then_some(sid)
}

fn find_other_daemon_windows(self_pid: u32) -> Vec<(isize, u32)> {
    let mut out = Vec::new();
    let mut seen_hwnds = HashSet::new();
    for &cls in TAKEOVER_WINDOW_CLASSES {
        let cls_w: Vec<u16> = OsStr::new(cls).encode_wide().chain(Some(0)).collect();
        for parent in [0isize, HWND_MESSAGE] {
            let mut after: isize = 0;
            for _ in 0..64 {
                // SAFETY: Valid NUL-terminated UTF-16 class name; zero `OpenProcess`.
                let hwnd = unsafe {
                    FindWindowExW(parent, after, cls_w.as_ptr(), std::ptr::null())
                };
                if hwnd == 0 {
                    break;
                }
                after = hwnd;
                if !seen_hwnds.insert(hwnd) {
                    continue;
                }
                let mut pid = 0u32;
                unsafe {
                    let _ = GetWindowThreadProcessId(hwnd, &mut pid);
                }
                if pid != 0 && pid != self_pid {
                    out.push((hwnd, pid));
                }
            }
        }
    }
    out
}

/// Rule C (Opus N1): When `rustwind` starts elevated, gracefully close any pre-existing
/// Medium-IL `rustwind` in the same session (via `FindWindowExW` + `PostMessageW(WM_CLOSE)`,
/// ZERO `OpenProcess`) and wait up to `3000 ms` (50 ms poll) for it to release its tray icon,
/// IPC pipe, and hotkeys before binding ours.
fn takeover_preexisting_medium_daemon() {
    let self_pid = std::process::id();
    let self_session = query_process_session_id(self_pid);
    let initial_windows = find_other_daemon_windows(self_pid);
    let initial_mutex = is_medium_instance_mutex_present();
    if initial_windows.is_empty() && !initial_mutex {
        return;
    }

    let started = Instant::now();
    let deadline = started + Duration::from_millis(TAKEOVER_WAIT_MAX_MS);
    let mut target_pids: HashSet<u32> = HashSet::new();
    let mut posted_hwnds: HashSet<isize> = HashSet::new();
    let mut ipc_stop_tried = false;

    loop {
        let windows = find_other_daemon_windows(self_pid);
        for &(hwnd, pid) in &windows {
            target_pids.insert(pid);
            if posted_hwnds.insert(hwnd) {
                // SAFETY: Elevated High-IL posting `WM_CLOSE` to pre-existing Medium-IL daemon window.
                unsafe {
                    let _ = PostMessageW(hwnd, WM_CLOSE, 0, 0);
                }
            }
        }

        let mutex_alive = is_medium_instance_mutex_present();
        let any_target_pid_alive = if target_pids.is_empty() {
            false
        } else {
            list_processes_with_parent().into_iter().any(|(pid, _, name)| {
                pid != self_pid
                    && target_pids.contains(&pid)
                    && exe_basename_lower(&name) == "rustwind.exe"
                    && match (self_session, query_process_session_id(pid)) {
                        (Some(my_s), Some(p_s)) => my_s == p_s,
                        _ => true,
                    }
            })
        };

        if windows.is_empty() && !mutex_alive && !any_target_pid_alive {
            return;
        }

        if !ipc_stop_tried
            && mutex_alive
            && (windows.is_empty() || started.elapsed() >= Duration::from_millis(250))
        {
            ipc_stop_tried = true;
            if rustwin_vram::ipc::is_pipe_available(rustwin_vram::ipc::OS_PIPE_NAME, 25) {
                let _ = rustwin_vram::ipc::stop_daemon_via_ipc();
            }
        }

        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return;
        };
        if remaining.is_zero() {
            return;
        }
        std::thread::sleep(remaining.min(Duration::from_millis(TAKEOVER_POLL_MS)));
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

fn query_fixed_storage_used_pct() -> f64 {
    nt_basis::query_system_physical_disk_headroom().map_or(0.0, |h| h.used_pct)
}

const MAX_USER_MANIFEST_BYTES: u64 = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ManifestConfig {
    pub mode: String,
    pub look_mode: Option<String>,
    pub stage_a_floating_wings: bool,
    pub active_border: bool,
    pub hotkeys_profile: String,
    pub snip_annotate: bool,
    pub snip_ctrl_shift_s: bool,
    pub palette_hotkeys: bool,
    #[allow(dead_code)]
    pub renderer_policy: String,
    pub vram_threshold_pct: u32,
    pub auto_minimize_occluded: bool,
    pub auto_ws_trim: bool,
    pub top_bar: bool,
    pub reap_legacy_xaml: bool,
    pub intercept_alt_tab: bool,
    pub intercept_win_key: bool,
    pub clipboard_history: bool,
    pub wpn_toast_monitor: bool,
    pub high_res_timer: bool,
    pub auto_standby_purge: bool,
    pub auto_clean: bool,
    pub gpu_lease_auto_yield: bool,
    #[allow(dead_code)]
    pub auto_restore_mei_full: bool,
    #[allow(dead_code)]
    pub supervise_mei_webui: bool,
    #[allow(dead_code)]
    pub supervise_ai_universe: bool,
    pub ai_ecosystem: bool,
    pub extra_hogs: Vec<String>,
    pub extra_compute: Vec<String>,
    pub extra_protected: Vec<String>,
}

fn parse_strict_bool(val: &str) -> Option<bool> {
    if val.eq_ignore_ascii_case("true") {
        Some(true)
    } else if val.eq_ignore_ascii_case("false") {
        Some(false)
    } else {
        None
    }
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
            look_mode: None,
            stage_a_floating_wings: false,
            active_border: true,
            hotkeys_profile: "auto".into(),
            snip_annotate: true,
            snip_ctrl_shift_s: false,
            palette_hotkeys: true,
            renderer_policy: "auto".into(),
            vram_threshold_pct: PRESSURE_VRAM_PCT,
            auto_minimize_occluded: false,
            auto_ws_trim: false,
            top_bar: true,
            reap_legacy_xaml: false,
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
    let mut explicit_wings: Option<bool> = None;
    let mut explicit_border: Option<bool> = None;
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
        let val = v.trim().trim_matches('"').trim_matches('\'').trim();
        match key {
            "mode" if !val.is_empty() => cfg.mode = val.to_ascii_lowercase(),
            "look_mode" => {
                let low = val.to_ascii_lowercase();
                if matches!(low.as_str(), "classic" | "hybrid" | "full") {
                    cfg.look_mode = Some(low);
                }
            }
            "stage_a_floating_wings" => {
                if let Some(b) = parse_strict_bool(val) {
                    explicit_wings = Some(b);
                }
            }
            "active_border" => {
                if let Some(b) = parse_strict_bool(val) {
                    explicit_border = Some(b);
                }
            }
            "hotkeys_profile" => {
                let low = val.to_ascii_lowercase();
                if matches!(low.as_str(), "auto" | "safe" | "classic" | "off") {
                    cfg.hotkeys_profile = low;
                }
            }
            "snip_annotate" => {
                if let Some(b) = parse_strict_bool(val) {
                    cfg.snip_annotate = b;
                }
            }
            "snip_ctrl_shift_s" => {
                // Retired: Ctrl+Shift+S is permanently reserved for Save As across all apps.
                cfg.snip_ctrl_shift_s = false;
            }
            "palette_hotkeys" => {
                if let Some(b) = parse_strict_bool(val) {
                    cfg.palette_hotkeys = b;
                }
            }
            "renderer_policy" if !val.is_empty() => {
                cfg.renderer_policy = val.to_ascii_lowercase();
            }
            "vram_threshold_pct" => {
                if let Ok(n) = val.parse::<u32>() {
                    cfg.vram_threshold_pct = n.clamp(40, 98);
                }
            }
            "auto_minimize_occluded" => {
                cfg.auto_minimize_occluded = val.eq_ignore_ascii_case("true");
            }
            "auto_ws_trim" => {
                cfg.auto_ws_trim = val.eq_ignore_ascii_case("true");
            }
            "top_bar" => {
                cfg.top_bar = !val.eq_ignore_ascii_case("false");
            }
            "reap_legacy_xaml" => {
                cfg.reap_legacy_xaml = val.eq_ignore_ascii_case("true");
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
    match cfg.look_mode.as_deref() {
        Some("classic") => {
            cfg.stage_a_floating_wings = false;
            cfg.active_border = false;
        }
        Some("hybrid" | "full") => {
            cfg.stage_a_floating_wings = explicit_wings.unwrap_or(true);
            cfg.active_border = explicit_border.unwrap_or(true);
        }
        _ => {
            cfg.stage_a_floating_wings = explicit_wings.unwrap_or(false);
            cfg.active_border = explicit_border.unwrap_or(true);
        }
    }
    cfg
}

/// Opus N2 Safe Per-User Allowlist Overlay: overlays ONLY non-privileged user preference
/// booleans/enums from `<per_user_data_dir>\rustwin-os.toml` on top of the machine baseline.
/// NEVER reads executable paths, AI bridges, process lists, or privileged flags (`reap_legacy_xaml`,
/// `auto_standby_purge`, `auto_clean`, `intercept_*`, `ai_ecosystem`, `[sections]`).
fn overlay_user_manifest_str(base: &mut ManifestConfig, user_text: &str) {
    let mut user_look_mode: Option<String> = None;
    let mut user_explicit_wings: Option<bool> = None;
    let mut user_explicit_border: Option<bool> = None;
    let mut in_section = false;
    for raw_line in user_text.lines() {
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
        let val = v.trim().trim_matches('"').trim_matches('\'').trim();
        match key {
            "mode" => {
                let low = val.to_ascii_lowercase();
                if matches!(low.as_str(), "workstation" | "compute" | "gaming" | "stock") {
                    base.mode = low;
                }
            }
            "look_mode" => {
                let low = val.to_ascii_lowercase();
                if matches!(low.as_str(), "classic" | "hybrid" | "full") {
                    user_look_mode = Some(low);
                }
            }
            "active_border" => {
                if let Some(b) = parse_strict_bool(val) {
                    user_explicit_border = Some(b);
                }
            }
            "stage_a_floating_wings" => {
                if let Some(b) = parse_strict_bool(val) {
                    user_explicit_wings = Some(b);
                }
            }
            "top_bar" => {
                if let Some(b) = parse_strict_bool(val) {
                    base.top_bar = b;
                }
            }
            "hotkeys_profile" => {
                let low = val.to_ascii_lowercase();
                if matches!(low.as_str(), "auto" | "safe" | "classic" | "off") {
                    base.hotkeys_profile = low;
                }
            }
            "gpu_lease_auto_yield" => {
                if let Some(b) = parse_strict_bool(val) {
                    base.gpu_lease_auto_yield = b;
                }
            }
            "clipboard_history" => {
                if let Some(b) = parse_strict_bool(val) {
                    base.clipboard_history = b;
                }
            }
            "snip_annotate" => {
                if let Some(b) = parse_strict_bool(val) {
                    base.snip_annotate = b;
                }
            }
            "snip_ctrl_shift_s" => {
                // Retired: Ctrl+Shift+S is permanently reserved for Save As across all apps.
                base.snip_ctrl_shift_s = false;
            }
            "palette_hotkeys" => {
                if let Some(b) = parse_strict_bool(val) {
                    base.palette_hotkeys = b;
                }
            }
            "wpn_toast_monitor" => {
                if let Some(b) = parse_strict_bool(val) {
                    base.wpn_toast_monitor = b;
                }
            }
            "high_res_timer" => {
                if let Some(b) = parse_strict_bool(val) {
                    base.high_res_timer = b;
                }
            }
            "auto_ws_trim" => {
                if let Some(b) = parse_strict_bool(val) {
                    base.auto_ws_trim = b;
                }
            }
            "ai_ecosystem" => {
                // Strictly monotonic disable: a per-user manifest can always turn OFF AI hotkeys
                // and supervisors without ever being able to elevate/enable them.
                if parse_strict_bool(val) == Some(false) {
                    base.ai_ecosystem = false;
                    base.supervise_mei_webui = false;
                    base.supervise_ai_universe = false;
                    base.auto_restore_mei_full = false;
                }
            }
            _ => {}
        }
    }
    match user_look_mode.as_deref() {
        Some("classic") => {
            base.look_mode = Some("classic".into());
            base.stage_a_floating_wings = false;
            base.active_border = false;
        }
        Some(mode @ ("hybrid" | "full")) => {
            base.look_mode = Some(mode.into());
            base.stage_a_floating_wings = user_explicit_wings.unwrap_or(true);
            base.active_border = user_explicit_border.unwrap_or(true);
        }
        _ => {
            if let Some(w) = user_explicit_wings {
                base.stage_a_floating_wings = w;
            }
            if let Some(b) = user_explicit_border {
                base.active_border = b;
            }
        }
    }
}

fn same_path_ci(a: &Path, b: &Path) -> bool {
    a.to_string_lossy().eq_ignore_ascii_case(&b.to_string_lossy())
}

fn read_safe_user_manifest_text(path: &Path) -> Option<String> {
    use std::io::Read;
    if !rustwin_vram::paths::has_no_reparse_in_chain(path) {
        return None;
    }
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.file_type().is_symlink() || meta.len() > MAX_USER_MANIFEST_BYTES {
        return None;
    }
    let file = fs::File::open(path).ok()?;
    let mut buf = Vec::with_capacity((meta.len() as usize).min(MAX_USER_MANIFEST_BYTES as usize));
    file.take(MAX_USER_MANIFEST_BYTES + 1)
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() as u64 > MAX_USER_MANIFEST_BYTES {
        return None;
    }
    String::from_utf8(buf).ok()
}

fn read_manifest_config(dir: &Path) -> ManifestConfig {
    let path = dir.join("rustwin-os.toml");
    if !rustwin_vram::paths::has_no_reparse_in_chain(&path) {
        return ManifestConfig::default();
    }
    let Ok(text) = fs::read_to_string(&path) else {
        return ManifestConfig::default();
    };
    parse_manifest_str(&text)
}

fn read_effective_manifest_from_dirs(
    base_dir: &Path,
    per_user_dir: Option<&Path>,
) -> ManifestConfig {
    let mut cfg = read_manifest_config(base_dir);
    if let Some(user_dir) = per_user_dir
        && !same_path_ci(user_dir, base_dir)
    {
        let user_path = user_dir.join("rustwin-os.toml");
        if let Some(user_text) = read_safe_user_manifest_text(&user_path) {
            overlay_user_manifest_str(&mut cfg, &user_text);
        }
    }
    cfg
}

pub(crate) fn read_effective_manifest_config(base_dir: &Path) -> ManifestConfig {
    let per_user = rustwin_vram::paths::per_user_data_dir();
    read_effective_manifest_from_dirs(base_dir, per_user.as_deref())
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    exists: bool,
    mtime: Option<SystemTime>,
    len: u64,
}

impl FileStamp {
    fn probe(path: &Path) -> Self {
        if !rustwin_vram::paths::has_no_reparse_in_chain(path) {
            return Self::default();
        }
        Self::probe_fast(path)
    }

    /// Lightweight metadata-only stamp check used on periodic 1s change polls; full ancestor
    /// reparse-chain validation runs unconditionally whenever a change triggers an actual read.
    fn probe_fast(path: &Path) -> Self {
        match fs::symlink_metadata(path) {
            Ok(meta) if meta.is_file() && !meta.file_type().is_symlink() => Self {
                exists: true,
                mtime: meta.modified().ok(),
                len: meta.len(),
            },
            _ => Self::default(),
        }
    }
}

#[derive(Default)]
struct ManifestCache {
    sys_stamp: FileStamp,
    user_stamp: FileStamp,
    cached_per_user_dir: Option<Option<PathBuf>>,
    cached_sys_path: Option<PathBuf>,
    cached_user_path: Option<Option<PathBuf>>,
    loaded: bool,
    cfg: ManifestConfig,
}

impl ManifestCache {
    /// Constructs a `ManifestCache` with system and per-user manifest paths resolved once on
    /// startup so 1s poll slices avoid repeated `per_user_data_dir()` & reparse-chain lookups.
    fn with_base_dir(base_dir: &Path) -> Self {
        let mut cache = Self::default();
        cache.refresh_cached_paths(base_dir);
        cache
    }

    fn refresh_cached_paths(&mut self, base_dir: &Path) {
        let per_user = rustwin_vram::paths::per_user_data_dir();
        let user_path = per_user
            .as_deref()
            .filter(|u| !same_path_ci(u, base_dir))
            .map(|u| u.join("rustwin-os.toml"));
        self.cached_per_user_dir = Some(per_user);
        self.cached_sys_path = Some(base_dir.join("rustwin-os.toml"));
        self.cached_user_path = Some(user_path);
    }

    fn invalidate(&mut self) {
        self.loaded = false;
        self.sys_stamp = FileStamp::default();
        self.user_stamp = FileStamp::default();
        // Force fresh per_user_data_dir() resolution on the next reload only.
        self.cached_per_user_dir = None;
        self.cached_sys_path = None;
        self.cached_user_path = None;
    }

    fn probe_stamps(base_dir: &Path, per_user_dir: Option<&Path>) -> (FileStamp, FileStamp) {
        let sys_stamp = FileStamp::probe(&base_dir.join("rustwin-os.toml"));
        let user_stamp = match per_user_dir {
            Some(u) if !same_path_ci(u, base_dir) => FileStamp::probe(&u.join("rustwin-os.toml")),
            _ => FileStamp::default(),
        };
        (sys_stamp, user_stamp)
    }

    fn has_changed_in(&self, base_dir: &Path, per_user_dir: Option<&Path>) -> bool {
        if !self.loaded {
            return true;
        }
        let (s, u) = Self::probe_stamps(base_dir, per_user_dir);
        s != self.sys_stamp || u != self.user_stamp
    }

    fn has_changed(&self, base_dir: &Path) -> bool {
        if !self.loaded {
            return true;
        }
        if let (Some(sys_path), Some(user_path)) =
            (self.cached_sys_path.as_deref(), self.cached_user_path.as_ref())
        {
            let s = FileStamp::probe_fast(sys_path);
            let u = user_path
                .as_deref()
                .map_or_else(FileStamp::default, FileStamp::probe_fast);
            return s != self.sys_stamp || u != self.user_stamp;
        }
        let per_user = rustwin_vram::paths::per_user_data_dir();
        self.has_changed_in(base_dir, per_user.as_deref())
    }

    fn read_from_dirs(
        &mut self,
        base_dir: &Path,
        per_user_dir: Option<&Path>,
    ) -> (ManifestConfig, bool) {
        let (sys_stamp, user_stamp) = Self::probe_stamps(base_dir, per_user_dir);
        if self.loaded && self.sys_stamp == sys_stamp && self.user_stamp == user_stamp {
            return (self.cfg.clone(), false);
        }
        self.cfg = read_effective_manifest_from_dirs(base_dir, per_user_dir);
        self.sys_stamp = sys_stamp;
        self.user_stamp = user_stamp;
        self.loaded = true;
        (self.cfg.clone(), true)
    }

    fn read(&mut self, base_dir: &Path) -> (ManifestConfig, bool) {
        if self.cached_per_user_dir.is_none()
            || self
                .cached_sys_path
                .as_deref()
                .and_then(Path::parent)
                .is_none_or(|p| !same_path_ci(p, base_dir))
        {
            self.refresh_cached_paths(base_dir);
        }
        let per_user = self
            .cached_per_user_dir
            .as_ref()
            .and_then(|opt| opt.as_deref())
            .map(Path::to_path_buf);
        self.read_from_dirs(base_dir, per_user.as_deref())
    }
}

fn format_daemon_modules_json(cfg: &ManifestConfig, bar_stopped: bool) -> String {
    let hotkeys_on = !cfg.hotkeys_profile.eq_ignore_ascii_case("off");
    let not_stock = !cfg.mode.eq_ignore_ascii_case("stock");
    let snip_annotate = cfg.snip_annotate && hotkeys_on;
    let palette_hotkeys = cfg.palette_hotkeys && hotkeys_on;
    let clipboard_history = cfg.clipboard_history && not_stock;
    let floating_bar = cfg.top_bar && not_stock && !bar_stopped;
    let active_border = cfg.active_border && not_stock;
    let gpu_autopilot = cfg.gpu_lease_auto_yield && not_stock;
    let wpn_toast = cfg.wpn_toast_monitor && not_stock;
    format!(
        "{{\"snip_annotate\":{snip_annotate},\"palette_hotkeys\":{palette_hotkeys},\"clipboard_history\":{clipboard_history},\"floating_bar\":{floating_bar},\"active_border\":{active_border},\"gpu_autopilot\":{gpu_autopilot},\"wpn_toast\":{wpn_toast}}}"
    )
}

fn format_daemon_status_json(
    cfg: &ManifestConfig,
    pid: u32,
    version: &str,
    elevated: bool,
    bar_stopped: bool,
    anti_cheat_paused_by: Option<&str>,
    include_pong: bool,
) -> String {
    let modules = format_daemon_modules_json(cfg, bar_stopped);
    let look = cfg.look_mode.as_deref().unwrap_or(
        if cfg.active_border && cfg.stage_a_floating_wings {
            "full"
        } else {
            "classic"
        },
    );
    let ac_paused_json = anti_cheat_paused_by
        .filter(|s| !s.is_empty())
        .map_or_else(|| "null".to_string(), |s| format!("\"{}\"", json_escape(s)));
    if include_pong {
        format!(
            "{{\"ok\":true,\"pong\":true,\"pid\":{pid},\"version\":\"{}\",\"elevated\":{elevated},\"mode\":\"{}\",\"look_mode\":\"{}\",\"hotkeys_profile\":\"{}\",\"anti_cheat_paused_by\":{ac_paused_json},\"modules\":{modules}}}",
            json_escape(version),
            json_escape(&cfg.mode),
            json_escape(look),
            json_escape(&cfg.hotkeys_profile),
        )
    } else {
        format!(
            "{{\"ok\":true,\"pid\":{pid},\"version\":\"{}\",\"elevated\":{elevated},\"mode\":\"{}\",\"look_mode\":\"{}\",\"hotkeys_profile\":\"{}\",\"anti_cheat_paused_by\":{ac_paused_json},\"modules\":{modules}}}",
            json_escape(version),
            json_escape(&cfg.mode),
            json_escape(look),
            json_escape(&cfg.hotkeys_profile),
        )
    }
}

/// Cleanly rewrites root-level Dual-Look keys in `rustwin-os.toml` to `"classic"` while
/// preserving all other root keys, comments, and `[section]` blocks verbatim.
fn rewrite_manifest_for_classic_look(existing: &str) -> String {
    let base = if existing.trim().is_empty() {
        "# RustWin OS Declarative State Manifest\nmode = \"workstation\"\n"
    } else {
        existing
    };
    let mut out: Vec<String> = Vec::new();
    let mut in_section = false;
    let mut found_look = false;
    let mut found_border = false;
    let mut found_wings = false;

    let push_missing = |dst: &mut Vec<String>, f_look: bool, f_border: bool, f_wings: bool| {
        if !f_look {
            dst.push("look_mode = \"classic\"".into());
        }
        if !f_border {
            dst.push("active_border = false".into());
        }
        if !f_wings {
            dst.push("stage_a_floating_wings = false".into());
        }
    };

    for raw_line in base.lines() {
        let stripped = raw_line.split('#').next().unwrap_or("").trim();
        if !in_section && stripped.starts_with('[') && stripped.ends_with(']') {
            push_missing(&mut out, found_look, found_border, found_wings);
            found_look = true;
            found_border = true;
            found_wings = true;
            in_section = true;
            out.push(raw_line.to_string());
            continue;
        }
        if !in_section
            && let Some((k, _)) = stripped.split_once('=')
        {
            match k.trim() {
                "look_mode" => {
                    if !found_look {
                        out.push("look_mode = \"classic\"".into());
                        found_look = true;
                    }
                    continue;
                }
                "active_border" => {
                    if !found_border {
                        out.push("active_border = false".into());
                        found_border = true;
                    }
                    continue;
                }
                "stage_a_floating_wings" => {
                    if !found_wings {
                        out.push("stage_a_floating_wings = false".into());
                        found_wings = true;
                    }
                    continue;
                }
                _ => {}
            }
        }
        out.push(raw_line.to_string());
    }
    if !in_section {
        push_missing(&mut out, found_look, found_border, found_wings);
    }
    let mut body = out.join("\n");
    body.push('\n');
    body
}

fn apply_classic_look_to_manifest(dir: &Path) -> Result<(), String> {
    let path = dir.join("rustwin-os.toml");
    let tmp = dir.join(format!("rustwin-os.{}.classic.tmp", std::process::id()));
    if !rustwin_vram::paths::has_no_reparse_in_chain(&path)
        || !rustwin_vram::paths::has_no_reparse_in_chain(&tmp)
    {
        return Err("refusing to write manifest through reparse point".into());
    }
    let _ = fs::create_dir_all(dir);
    let existing = fs::read_to_string(&path).unwrap_or_default();
    let body = rewrite_manifest_for_classic_look(&existing);
    fs::write(&tmp, body).map_err(|e| format!("write classic manifest tmp: {e}"))?;
    if let Err(e) = fs::rename(&tmp, &path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("replace classic manifest: {e}"));
    }
    Ok(())
}

fn os_theme_snapshot_present(dir: &Path) -> bool {
    let snap = dir.join("rustwin-theme-snapshot.tsv");
    rustwin_vram::paths::has_no_reparse_in_chain(&snap) && snap.is_file()
}

fn notify_bar_reload_look_now() {
    for (cls, msg) in [
        ("RustWinBarRightClass", WM_RELOAD_LOOK),
        ("RustWinActiveBorderClass", WM_BORDER_HIDE),
    ] {
        let class_w: Vec<u16> = OsStr::new(cls).encode_wide().chain(Some(0)).collect();
        unsafe {
            let hwnd = FindWindowW(class_w.as_ptr(), std::ptr::null());
            if hwnd != 0 {
                let _ = PostMessageW(hwnd, msg, 0, 0);
            }
        }
    }
}

fn notify_bar_look_changed(cfg: &ManifestConfig) {
    let bar_cls: Vec<u16> = OsStr::new("RustWinBarRightClass")
        .encode_wide()
        .chain(Some(0))
        .collect();
    unsafe {
        let hwnd = FindWindowW(bar_cls.as_ptr(), std::ptr::null());
        if hwnd != 0 {
            let _ = PostMessageW(hwnd, WM_RELOAD_LOOK, 0, 0);
        }
    }
    if !cfg.active_border || cfg.mode == "stock" {
        let brd_cls: Vec<u16> = OsStr::new("RustWinActiveBorderClass")
            .encode_wide()
            .chain(Some(0))
            .collect();
        unsafe {
            let hwnd = FindWindowW(brd_cls.as_ptr(), std::ptr::null());
            if hwnd != 0 {
                let _ = PostMessageW(hwnd, WM_BORDER_HIDE, 0, 0);
            }
        }
    }
}

/// Panic Rescue (`Ctrl+Win+Esc`): restores stock Windows 11 look cleanly in one chord.
fn trigger_panic_classic_rescue(osd_queue: &rustwin_vram::ipc::OsdRingQueue) {
    let dir = data_dir();
    let _ = apply_classic_look_to_manifest(&dir);
    MANIFEST_RELOAD_REQUESTED.store(true, Ordering::Release);
    let cli_exe = rustwin_vram::paths::sibling_exe("rustwin.exe");
    if cli_exe.is_file() {
        // Also persist `look_mode = "classic"` into the user's `%LOCALAPPDATA%` manifest via
        // Medium-IL `rustwin look classic --no-theme` so per-user overlay never reverts Panic Rescue.
        let _ = nt_basis::spawn_medium_integrity(
            &cli_exe,
            &["look", "classic", "--no-theme"],
            true,
        );
        if os_theme_snapshot_present(&dir) {
            let _ = nt_basis::spawn_medium_integrity(&cli_exe, &["theme", "--rollback"], true);
        }
    }
    notify_bar_reload_look_now();
    osd_queue.push(rustwin_vram::ipc::OsdEvent {
        title: "RUSTWIN CLASSIC".into(),
        value: PANIC_CLASSIC_TOAST.into(),
        pct: 100,
        tone: "banner:green".into(),
    });
}

/// Pure Auto-Scene v0 compiler/build detector (0 syscalls, 0 `OpenProcess`).
fn detect_build_scene_from_names<I, S>(names: I) -> bool
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    names.into_iter().any(|raw| {
        let base = exe_basename_lower(raw.as_ref());
        BUILD_SCENE_EXES.contains(&base.as_str())
    })
}

/// Pure Auto-Scene v0 active-call detector over a read-only `PrivacySnapshot`.
fn has_active_mic_call(snap: &rustwin_vram::privacy_ports::PrivacySnapshot) -> bool {
    snap.entries.iter().any(|e| {
        e.device == rustwin_vram::privacy_ports::PrivacyDevice::Microphone
            && e.active_now
            && !e.stale_active_hint
    })
}

fn resolve_active_scene(build_active: bool, call_active: bool) -> &'static str {
    if build_active {
        "build"
    } else if call_active {
        "call"
    } else {
        "idle"
    }
}

struct AutoSceneState {
    active_scene: &'static str,
    build_consecutive_ticks: u32,
    build_awake_guard: Option<rustwin_vram::power_tools::AwakeGuard>,
}

impl Default for AutoSceneState {
    fn default() -> Self {
        Self {
            active_scene: "idle",
            build_consecutive_ticks: 0,
            build_awake_guard: None,
        }
    }
}

impl AutoSceneState {
    fn step(&mut self, mode: &str, build_process_seen: bool, call_active: bool) -> &'static str {
        if mode.eq_ignore_ascii_case("stock") {
            self.reset();
            return self.active_scene;
        }
        if build_process_seen {
            self.build_consecutive_ticks = self.build_consecutive_ticks.saturating_add(1);
        } else {
            self.build_consecutive_ticks = 0;
        }
        let build_active = self.build_consecutive_ticks >= AUTO_SCENE_BUILD_MIN_TICKS;
        if build_active {
            if self.build_awake_guard.is_none()
                && let Ok(guard) = rustwin_vram::power_tools::acquire_awake(
                    false,
                    "RustWin Auto-Scene: Active Build",
                )
            {
                self.build_awake_guard = Some(guard);
            }
        } else if self.build_awake_guard.is_some() {
            self.build_awake_guard = None;
        }
        self.active_scene = resolve_active_scene(build_active, call_active);
        self.active_scene
    }

    fn reset(&mut self) {
        self.build_consecutive_ticks = 0;
        self.build_awake_guard = None;
        self.active_scene = "idle";
    }
}

/// Spawns one lightweight non-blocking background watcher that scans HKCU microphone
/// ConsentStore every 10 seconds via `privacy_ports::scan_privacy_access()` (read-only, 0 OpenProcess).
fn spawn_call_scene_watcher(stop: Arc<AtomicBool>) -> Arc<AtomicBool> {
    let active = Arc::new(AtomicBool::new(false));
    let active_bg = Arc::clone(&active);
    let _ = std::thread::Builder::new()
        .name("rustwind-call-scene".into())
        .spawn(move || {
            while !stop.load(Ordering::Acquire) {
                let snap = rustwin_vram::privacy_ports::scan_privacy_access();
                active_bg.store(has_active_mic_call(&snap), Ordering::Release);
                for _ in 0..AUTO_SCENE_CALL_POLL_SECS {
                    if stop.load(Ordering::Acquire) {
                        return;
                    }
                    std::thread::sleep(Duration::from_secs(1));
                }
            }
        });
    active
}

const FG_GPU_GAME_MIN_BYTES: u64 = 256 * 1024 * 1024; // 256 MiB local VRAM = active 3D game
const VRAM_STARVATION_ENTER_PCT: u32 = 90;
const VRAM_STARVATION_EXIT_PCT: u32 = 82;
const FG_GPU_DESCENDANT_MAX_DEPTH: usize = 3;

/// Computes the next discrete-GPU VRAM starvation state strictly from adapter-level VRAM usage
/// percentage with hysteresis (enter at `>= 90%`, stay active until `<= 82%`).
///
/// Explicitly ignores per-process `DXGI_QUERY_VIDEO_MEMORY_INFO.Budget` (`wddm_budget_mib`),
/// which reflects only the daemon's own process budget rather than total GPU capacity, and
/// always resets to `false` on battery (where VRAM sampling is paused) or on integrated UMA.
fn next_vram_starvation_state(
    currently_active: bool,
    vram: &VramSnapshot,
    on_battery: bool,
) -> bool {
    if on_battery || vram.is_integrated_uma() {
        return false;
    }
    let total = vram.total_mib();
    if total == 0 {
        return false;
    }
    let adapter_vram_pct = vram.vram_pct();
    if currently_active {
        adapter_vram_pct > VRAM_STARVATION_EXIT_PCT
    } else {
        adapter_vram_pct >= VRAM_STARVATION_ENTER_PCT
    }
}

/// Resolves the actual process holding GPU VRAM for the foreground window.
///
/// - If `fg_pid` itself holds `> 0` bytes of VRAM, returns `Some(fg_pid)`.
/// - Otherwise walks `fg_pid`'s children/descendants in `parent_pid_map` up to 3 hops
///   (cycle-safe via `visited`) and picks the descendant holding the largest VRAM `> 0`
///   (e.g. Chromium/Electron `--type=gpu-process` or WebView2 GPU child). Ties break by
///   shallower depth, then lower PID for deterministic selection.
/// - Returns `None` if `fg_pid <= 4` or neither `fg_pid` nor any bounded descendant holds VRAM.
fn resolve_foreground_gpu_pid(
    fg_pid: u32,
    proc_vram_map: &HashMap<u32, u64>,
    parent_pid_map: &HashMap<u32, u32>,
) -> Option<u32> {
    if fg_pid <= 4 {
        return None;
    }
    if proc_vram_map.get(&fg_pid).copied().unwrap_or(0) > 0 {
        return Some(fg_pid);
    }

    let mut children_by_parent: HashMap<u32, Vec<u32>> = HashMap::new();
    for (&pid, &ppid) in parent_pid_map {
        if pid > 4 && ppid != 0 && pid != ppid {
            children_by_parent.entry(ppid).or_default().push(pid);
        }
    }

    let mut visited: HashSet<u32> = HashSet::new();
    visited.insert(fg_pid);
    let mut frontier: Vec<u32> = vec![fg_pid];
    let mut best: Option<(u64, usize, u32)> = None;

    for depth in 1..=FG_GPU_DESCENDANT_MAX_DEPTH {
        let mut next_frontier = Vec::new();
        for parent in frontier {
            if let Some(children) = children_by_parent.get(&parent) {
                for &child in children {
                    if !visited.insert(child) {
                        continue;
                    }
                    let vram = proc_vram_map.get(&child).copied().unwrap_or(0);
                    if vram > 0 {
                        let is_better = match best {
                            None => true,
                            Some((best_vram, best_depth, best_pid)) => {
                                vram > best_vram
                                    || (vram == best_vram && depth < best_depth)
                                    || (vram == best_vram && depth == best_depth && child < best_pid)
                            }
                        };
                        if is_better {
                            best = Some((vram, depth, child));
                        }
                    }
                    next_frontier.push(child);
                }
            }
        }
        if next_frontier.is_empty() {
            break;
        }
        frontier = next_frontier;
    }

    best.map(|(_, _, pid)| pid)
}

/// Emits the Anti-Stutter `"UI -> GPU HIGH"` OSD banner ONLY when a real target PID actually
/// received `GpuSchedulingPriority::High` in `workstation` mode (never when no UI GPU PID was boosted).
fn should_emit_starvation_ui_boost_osd(
    vram_starvation: bool,
    fg_ui_boosted_pid: Option<u32>,
    mode: &str,
    anticheat_active: bool,
    active_scene: &str,
) -> bool {
    vram_starvation
        && fg_ui_boosted_pid.is_some()
        && mode.eq_ignore_ascii_case("workstation")
        && !anticheat_active
        && active_scene != "call"
}

/// Decides whether an active compute process (`python`, `llama-*`, `UnrealEditor`, `blender`)
/// should receive WDDM `GpuSchedulingPriority::High`.
///
/// - When a foreground 3D game (e.g. `dota2.exe`, `>= 256 MiB` local VRAM) is focused OR in
///   `gaming` mode, background compute drops from `GPU High` so the game's display queue stays smooth.
/// - In `workstation` mode under adapter VRAM starvation (`>= 90%` enter, `<= 82%` exit), background
///   compute NEVER holds `GPU High` — it yields to `BelowNormal` so the user's interactive desktop stays fluid.
/// - When the compute app itself is focused, or in dedicated `compute` mode without a competing game,
///   compute receives `GPU High` for uninterrupted AI/3D throughput.
fn should_boost_compute_gpu_high(
    mode: &str,
    pid: u32,
    fg_pid: u32,
    holding_vram: bool,
    fg_is_gpu_game: bool,
    vram_starvation: bool,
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
    if vram_starvation && !mode.eq_ignore_ascii_case("compute") {
        return false;
    }
    true
}

/// Returns `true` when a background compute process holding VRAM in `workstation` mode should
/// yield to WDDM `BelowNormal` (never `Idle`, avoiding CUDA/driver watchdogs) so the user's
/// monitor compositor and foreground window stay responsive under VRAM saturation / spillover.
fn should_demote_bg_compute_for_ui(
    mode: &str,
    pid: u32,
    fg_pid: u32,
    holding_vram: bool,
    vram_starvation: bool,
) -> bool {
    holding_vram
        && pid != fg_pid
        && vram_starvation
        && mode.eq_ignore_ascii_case("workstation")
}

/// Returns `true` when the active foreground desktop UI app (e.g. IDE, browser, editor) should
/// temporarily receive WDDM `GpuSchedulingPriority::High` while VRAM is saturated in `workstation`
/// mode so WDDM preempts background compute batches for interactive UI frames.
fn should_boost_fg_ui_under_starvation(
    mode: &str,
    fg_pid: u32,
    fg_exe: Option<&str>,
    fg_vram_bytes: u64,
    vram_starvation: bool,
    anticheat_active: bool,
    fg_is_gpu_game: bool,
) -> bool {
    if !vram_starvation
        || !mode.eq_ignore_ascii_case("workstation")
        || anticheat_active
        || fg_is_gpu_game
        || fg_pid <= 4
        || fg_vram_bytes == 0
    {
        return false;
    }
    let Some(fg) = fg_exe else {
        return false;
    };
    !is_compute_app(fg)
        && !is_anticheat_process_name(fg)
        && !matches!(fg, "dwm.exe" | "csrss.exe" | "system" | "registry")
}

/// Returns `true` for non-game productivity, chat, browser, IDE, streaming, media, 3D-editor,
/// launcher, and shell apps that commonly hold `>= 256 MiB` VRAM and MUST NEVER be mistaken for a
/// 3D game (preventing false VRAM Autopilot AI model unloads on Discord/VS Code/OBS/Chrome/etc.).
fn is_non_game_app(fg_lower: &str) -> bool {
    matches!(
        fg_lower,
        "dwm.exe"
            | "explorer.exe"
            | "rustyfiles.exe"
            | "rustyfiles-shellguard.exe"
            | "csrss.exe"
            | "rustwind.exe"
            | "rustwin-hub.exe"
            | "rustwin-bar.exe"
            | "rustwin-palette.exe"
            | "rustwin-pad.exe"
            | "windowsterminal.exe"
            | "applicationframehost.exe"
            // Browsers
            | "brave.exe"
            | "chrome.exe"
            | "msedge.exe"
            | "firefox.exe"
            | "opera.exe"
            | "vivaldi.exe"
            | "arc.exe"
            | "waterfox.exe"
            | "zen.exe"
            | "browser.exe"
            // Chat / comm / music
            | "discord.exe"
            | "ayugram.exe"
            | "telegram.exe"
            | "slack.exe"
            | "teams.exe"
            | "ms-teams.exe"
            | "spotify.exe"
            | "zoom.exe"
            | "whatsapp.exe"
            | "signal.exe"
            // IDEs / editors / AI coding clients / notes
            | "code.exe"
            | "codium.exe"
            | "vscodium.exe"
            | "antigravity.exe"
            | "claude.exe"
            | "codex.exe"
            | "cursor.exe"
            | "zed.exe"
            | "devenv.exe"
            | "idea64.exe"
            | "rider64.exe"
            | "clion64.exe"
            | "pycharm64.exe"
            | "webstorm64.exe"
            | "goland64.exe"
            | "windsurf.exe"
            | "sublime_text.exe"
            | "notepad++.exe"
            | "obsidian.exe"
            | "notion.exe"
            // Streaming / media / 3D / creative
            | "obs64.exe"
            | "obs32.exe"
            | "vlc.exe"
            | "mpv.exe"
            | "potplayermini64.exe"
            | "mpc-hc64.exe"
            | "blender.exe"
            | "unrealeditor.exe"
            | "unity.exe"
            | "photoshop.exe"
            | "afterfx.exe"
            | "premiere pro.exe"
            | "davinci resolve.exe"
            | "resolve.exe"
            | "gimp-3.exe"
            | "krita.exe"
            | "figma.exe"
            // Game launchers themselves (not active games)
            | "steam.exe"
            | "steamwebhelper.exe"
            | "epicgameslauncher.exe"
            | "battle.net.exe"
            | "riotclientux.exe"
            | "riotclientuxrender.exe"
            | "riotclientservices.exe"
            | "eaapp.exe"
            | "eadesktop.exe"
            | "upc.exe"
            | "galaxyclient.exe"
    )
}

/// Returns `true` when `fg_lower` (or its launching parent) provides a positive game indicator so
/// windowed/borderless games are recognized while unknown windowed productivity apps are ignored.
fn is_known_game_indicator(fg_lower: &str, parent_exe_lower: Option<&str>) -> bool {
    if rustwin_vram::gpu_prio::is_anticheat_protected_game_exe(fg_lower) {
        return true;
    }
    if fg_lower.ends_with("-win64-shipping.exe")
        || fg_lower.ends_with("-win64-shipping-eos.exe")
        || fg_lower.ends_with("_shipping.exe")
    {
        return true;
    }
    if matches!(
        fg_lower,
        "dota2.exe"
            | "csgo.exe"
            | "hl2.exe"
            | "tf_win64.exe"
            | "cyberpunk2077.exe"
            | "witcher3.exe"
            | "gta5.exe"
            | "gta5_enhanced.exe"
            | "rdr2.exe"
            | "bg3.exe"
            | "bg3_dx11.exe"
            | "starfield.exe"
            | "skyrimse.exe"
            | "fallout4.exe"
            | "overwatch.exe"
            | "wow.exe"
            | "wowclassic.exe"
            | "diablo iv.exe"
            | "pathofexile.exe"
            | "pathofexile_x64.exe"
            | "pathofexilesteam.exe"
            | "warframe.x64.exe"
            | "ffxiv_dx11.exe"
            | "monsterhunterworld.exe"
            | "monsterhunterwilds.exe"
            | "hades.exe"
            | "hades2.exe"
            | "hollow_knight.exe"
            | "stardew valley.exe"
            | "factorio.exe"
            | "satisfactory.exe"
            | "palworld-win64-shipping.exe"
            | "wukong-win64-shipping.exe"
    ) {
        return true;
    }
    parent_exe_lower.is_some_and(|p| {
        matches!(
            p,
            "steam.exe"
                | "epicgameslauncher.exe"
                | "battle.net.exe"
                | "eadesktop.exe"
                | "upc.exe"
                | "galaxyclient.exe"
                | "riotclientservices.exe"
                | "playnite.desktopapp.exe"
                | "playnite.fullscreenapp.exe"
        )
    })
}

/// Checks if the active foreground process is a genuine 3D game holding `>= 256 MiB` VRAM.
///
/// Explicitly excludes productivity/chat/browser/IDE/streaming/media/3D-editor apps, and for any
/// unknown executable requires EITHER active fullscreen / `QUNS_RUNNING_D3D_FULL_SCREEN` OR a
/// positive known-game indicator (known game exe, UE shipping binary, or game launcher parent).
fn is_foreground_gpu_game(
    fg_pid: u32,
    fg_exe: Option<&str>,
    fg_vram_bytes: u64,
    is_fullscreen_or_d3d: bool,
    parent_exe: Option<&str>,
) -> bool {
    if fg_pid <= 4 || fg_vram_bytes < FG_GPU_GAME_MIN_BYTES {
        return false;
    }
    let Some(fg) = fg_exe else {
        return false;
    };
    if is_compute_app(fg) || is_non_game_app(fg) {
        return false;
    }
    is_fullscreen_or_d3d || is_known_game_indicator(fg, parent_exe)
}

/// Returns `true` ONLY for headless non-launcher updater/widget daemons where hard E-core CPU
/// affinity pinning (`SetProcessAffinityMask`) cannot leak onto user-spawned child apps.
///
/// Interactive background hogs (Telegram, AyuGram, Discord, browsers, Slack, Teams, Spotify, and
/// user `extra_hogs`) use Win32 EcoQoS (`ProcessPowerThrottling`) + `BELOW_NORMAL_PRIORITY_CLASS`
/// WITHOUT hard affinity mask pinning, because Windows `CreateProcess` permanently inherits
/// parent affinity masks onto child processes (e.g. a browser opened from a Telegram link).
fn allow_hard_ecore_affinity_pin(base_lower: &str) -> bool {
    matches!(
        base_lower,
        "braveupdate.exe"
            | "googleupdate.exe"
            | "googleupdater.exe"
            | "widgets.exe"
            | "widgetservice.exe"
    )
}

fn is_extreme_oom_pressure(load_pct: u32, avail_mib: u64) -> bool {
    load_pct >= OOM_PRESSURE_LOAD_PCT && avail_mib < OOM_PRESSURE_AVAIL_MIB
}

fn should_purge_standby_now(
    load_pct: u32,
    avail_mib: u64,
    mem: &nt_basis::MemoryListSnapshot,
) -> bool {
    is_extreme_oom_pressure(load_pct, avail_mib)
        && mem.lists_available
        && mem.standby_mib >= STANDBY_PURGE_MIN_STANDBY_MIB
}

const OOM_STAGE1_COOLDOWN_SECS: u64 = 45;
const OOM_STAGE2_COOLDOWN_SECS: u64 = 15;
const OOM_MAX_TRIM_PROCS_PER_PASS: usize = 96;

/// 2-stage Automatic Emergency OOM & Commit Survival Guard preventing `dwm.exe 0xc00001ad`
/// (`STATUS_COMMITMENT_LIMIT`) crashes when Windows commit charge approaches exhaustion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OomGuardStage {
    Healthy,
    Stage1Relief,
    Stage2Survival,
}

/// Pure, zero-syscall classifier evaluating physical RAM + commit charge pressure.
/// - Stage 2 (Survival): `avail_commit < 1024 MiB`, `avail_phys < 512 MiB`, or critical `commit >= 95%` with `< 2048 MiB` commit free.
/// - Stage 1 (Relief): requires BOTH percentage pressure (`commit >= 90% || ram >= 92%`) AND absolute floor
///   (`avail_commit < 2048 MiB || avail_phys < 2048 MiB`) so 64 GB machines with 5 GB free never false-trigger!
fn evaluate_oom_guard_stage(st: &nt_basis::CommitMemoryStatus) -> OomGuardStage {
    let has_valid_commit = st.total_commit_mib >= 4096;
    let has_valid_phys = st.total_phys_mib >= 4096;
    if (has_valid_commit && st.avail_commit_mib < 1024)
        || (has_valid_phys && st.avail_phys_mib < 512)
        || (has_valid_commit && st.commit_load_pct >= 95 && st.avail_commit_mib < 2048)
    {
        return OomGuardStage::Stage2Survival;
    }
    if (has_valid_commit || has_valid_phys)
        && (st.commit_load_pct >= 90 || st.ram_load_pct >= 92)
        && (st.avail_commit_mib < 2048 || st.avail_phys_mib < 2048)
    {
        return OomGuardStage::Stage1Relief;
    }
    OomGuardStage::Healthy
}

fn should_trigger_oom_guard(
    stage: OomGuardStage,
    last_stage1: Option<Instant>,
    last_stage2: Option<Instant>,
    now: Instant,
) -> bool {
    match stage {
        OomGuardStage::Healthy => false,
        OomGuardStage::Stage1Relief => last_stage1
            .is_none_or(|t| now.saturating_duration_since(t) >= Duration::from_secs(OOM_STAGE1_COOLDOWN_SECS)),
        OomGuardStage::Stage2Survival => last_stage2
            .is_none_or(|t| now.saturating_duration_since(t) >= Duration::from_secs(OOM_STAGE2_COOLDOWN_SECS)),
    }
}

/// Strict working-set trim allowlist for Emergency OOM Rescue.
/// NEVER matches core OS processes (`dwm`, `csrss`, `explorer`, `rustyfiles`, `rustwind`),
/// active games, or anti-cheat processes.
fn is_oom_trim_allowlisted(base_lower: &str, aggressive: bool) -> bool {
    if is_anticheat_process_name(base_lower)
        || is_known_game_indicator(base_lower, None)
        || matches!(
            base_lower,
            "dwm.exe"
                | "csrss.exe"
                | "explorer.exe"
                | "rustyfiles.exe"
                | "rustyfiles-shellguard.exe"
                | "rustwind.exe"
                | "rustwin.exe"
                | "rustwin-hub.exe"
                | "rustwin-bar.exe"
                | "rustwin-pad.exe"
                | "rustwin-palette.exe"
                | "audiodg.exe"
                | "winlogon.exe"
                | "lsass.exe"
                | "services.exe"
                | "smss.exe"
                | "wininit.exe"
                | "textinputhost.exe"
                | "ctfmon.exe"
        )
    {
        return false;
    }
    let stage1_ok = matches!(
        base_lower,
        "chrome.exe"
            | "brave.exe"
            | "msedge.exe"
            | "msedgewebview2.exe"
            | "firefox.exe"
            | "opera.exe"
            | "vivaldi.exe"
            | "arc.exe"
            | "waterfox.exe"
            | "zen.exe"
            | "browser.exe"
            | "discord.exe"
            | "slack.exe"
            | "teams.exe"
            | "ms-teams.exe"
            | "spotify.exe"
            | "telegram.exe"
            | "ayugram.exe"
            | "whatsapp.exe"
            | "notion.exe"
            | "obsidian.exe"
            | "figma.exe"
            | "widgets.exe"
            | "widgetservice.exe"
            | "steamwebhelper.exe"
            | "riotclientuxrender.exe"
    );
    if stage1_ok {
        return true;
    }
    if !aggressive {
        return false;
    }
    matches!(
        base_lower,
        "code.exe"
            | "codium.exe"
            | "vscodium.exe"
            | "cursor.exe"
            | "windsurf.exe"
            | "antigravity.exe"
            | "electron.exe"
            | "node.exe"
            | "deno.exe"
            | "bun.exe"
            | "rust-analyzer.exe"
            | "clangd.exe"
            | "pyright-langserver.exe"
            | "tsserver.exe"
            | "java.exe"
            | "javaw.exe"
            | "dotnet.exe"
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct OomRescuePolicy {
    allow_standby_purge: bool,
    allow_ai_yield: bool,
}

fn oom_policy_for_auto_stage(stage: OomGuardStage, cfg: &ManifestConfig) -> OomRescuePolicy {
    match stage {
        OomGuardStage::Stage1Relief => OomRescuePolicy {
            allow_standby_purge: cfg.auto_standby_purge,
            allow_ai_yield: cfg.gpu_lease_auto_yield,
        },
        OomGuardStage::Stage2Survival => OomRescuePolicy {
            allow_standby_purge: true,
            allow_ai_yield: true,
        },
        OomGuardStage::Healthy => OomRescuePolicy {
            allow_standby_purge: false,
            allow_ai_yield: false,
        },
    }
}

fn choose_manual_oom_stage(caller_elevated: bool, live: &nt_basis::CommitMemoryStatus) -> OomGuardStage {
    if caller_elevated || evaluate_oom_guard_stage(live) == OomGuardStage::Stage2Survival {
        OomGuardStage::Stage2Survival
    } else {
        OomGuardStage::Stage1Relief
    }
}

fn check_manual_oom_cooldown(caller_elevated: bool, now_mono: u64, last_mono: u64) -> Result<(), u64> {
    if caller_elevated || last_mono == 0 {
        return Ok(());
    }
    let next_ok = last_mono.saturating_add(MANUAL_OOM_RESCUE_COOLDOWN_SECS);
    if now_mono < next_ok {
        Err(next_ok.saturating_sub(now_mono))
    } else {
        Ok(())
    }
}

fn compute_honest_ram_rescue_gains(
    before: &nt_basis::CommitMemoryStatus,
    after: &nt_basis::CommitMemoryStatus,
    standby_purged_mib: u64,
) -> (u64, u64, u64, u64) {
    let phys_gain_mib = after.avail_phys_mib.saturating_sub(before.avail_phys_mib);
    let commit_gain_mib = after.avail_commit_mib.saturating_sub(before.avail_commit_mib);
    // Honest gain: standby-to-free conversion does NOT create new commit or available RAM headroom.
    let freed_mib = commit_gain_mib.max(phys_gain_mib);
    (freed_mib, standby_purged_mib, phys_gain_mib, commit_gain_mib)
}

struct EmergencyRamRescueResult {
    freed_mib: u64,
    standby_purged_mib: u64,
    phys_gain_mib: u64,
    commit_gain_mib: u64,
    ram_pct: u32,
    commit_pct: u32,
    avail_commit_mib: u64,
    trimmed_procs: usize,
}

fn signal_oom_ai_yield(lease_broker: &Arc<rustwin_vram::gpu_lease::SharedLeaseBroker>) {
    let self_pid = std::process::id();
    let now_u = rustwin_vram::gpu_lease::LeaseBroker::now_mono();
    if let Ok(mut b) = lease_broker.0.lock()
        && let Ok(acq) = b.acquire(
            self_pid,
            "oom-guard",
            self_pid,
            None,
            rustwin_vram::gpu_lease::LeasePriority::Game,
            0,
            20,
            now_u,
        )
    {
        // Releasing immediately keeps `yield_requested = true` on preempted AI leases and
        // activates the 20s anti-flap cooldown without occupying a permanent lease slot.
        let _ = b.release(acq.lease_id, self_pid, None, true, now_u);
    }
    if !ANTICHEAT_ACTIVE_FLAG.load(Ordering::Acquire)
        && LEASE_YIELD_BUSY
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    {
        let spawned = std::thread::Builder::new()
            .name("rustwind-oom-yield".into())
            .spawn(|| {
                let _guard = AtomicFlagClearGuard(&LEASE_YIELD_BUSY);
                let _ = rustwin_vram::ai_adapters::yield_local_ai_runtimes(false);
            });
        if spawned.is_err() {
            LEASE_YIELD_BUSY.store(false, Ordering::Release);
        }
    }
}

fn run_emergency_ram_rescue(
    stage: OomGuardStage,
    policy: OomRescuePolicy,
    lease_broker: &Arc<rustwin_vram::gpu_lease::SharedLeaseBroker>,
    osd_queue: &Arc<rustwin_vram::ipc::OsdRingQueue>,
    emit_osd: bool,
) -> EmergencyRamRescueResult {
    let before = nt_basis::query_commit_memory_status();
    let aggressive = stage == OomGuardStage::Stage2Survival;
    let mut standby_purged_mib = 0u64;

    if policy.allow_standby_purge
        && nt_basis::is_process_elevated()
        && let Ok(res) = nt_basis::purge_standby_list(!aggressive)
    {
        standby_purged_mib = res.freed_mib;
        STANDBY_PURGES_TOTAL.fetch_add(1, Ordering::Relaxed);
        STANDBY_FREED_MIB_TOTAL.fetch_add(res.freed_mib, Ordering::Relaxed);
    }

    if policy.allow_ai_yield {
        signal_oom_ai_yield(lease_broker);
    }

    let mut trimmed_procs = 0usize;
    if !ANTICHEAT_ACTIVE_FLAG.load(Ordering::Acquire) {
        let fg_pid = foreground_pid();
        let self_pid = std::process::id();
        let procs = list_processes_with_parent();
        let fg_exe = procs
            .iter()
            .find(|(pid, _, _)| *pid == fg_pid)
            .map(|(_, _, name)| exe_basename_lower(name));

        for (pid, _, name) in &procs {
            if trimmed_procs >= OOM_MAX_TRIM_PROCS_PER_PASS {
                break;
            }
            if *pid <= 4 || *pid == self_pid || *pid == fg_pid {
                continue;
            }
            let base = exe_basename_lower(name);
            if !aggressive && fg_exe.as_deref() == Some(base.as_str()) {
                continue;
            }
            if !is_oom_trim_allowlisted(&base, aggressive) {
                continue;
            }
            if *pid == foreground_pid() {
                continue;
            }
            if trim_process_working_set(*pid) {
                trimmed_procs += 1;
            }
        }
    }

    let after = nt_basis::query_commit_memory_status();
    let (freed_mib, standby_purged_mib, phys_gain_mib, commit_gain_mib) =
        compute_honest_ram_rescue_gains(&before, &after, standby_purged_mib);
    OOM_RESCUES_TOTAL.fetch_add(1, Ordering::Relaxed);

    if emit_osd {
        let ru = rustwin_vram::paths::is_ui_russian();
        osd_queue.push(rustwin_vram::ipc::OsdEvent {
            title: if ru {
                "АВАРИЙНЫЙ РЕЖИМ RAM".into()
            } else {
                "EMERGENCY RAM RESCUE".into()
            },
            value: if ru {
                format!(
                    "RAM +{phys_gain_mib} МБ · Commit +{commit_gain_mib} МБ · Standby {standby_purged_mib} МБ (Commit {}%)",
                    after.commit_load_pct
                )
            } else {
                format!(
                    "RAM +{phys_gain_mib} MiB · Commit +{commit_gain_mib} MiB · Standby {standby_purged_mib} MiB (Commit {}%)",
                    after.commit_load_pct
                )
            },
            pct: after.commit_load_pct.min(100),
            tone: "amber".into(),
        });
    }

    EmergencyRamRescueResult {
        freed_mib,
        standby_purged_mib,
        phys_gain_mib,
        commit_gain_mib,
        ram_pct: after.ram_load_pct,
        commit_pct: after.commit_load_pct,
        avail_commit_mib: after.avail_commit_mib,
        trimmed_procs,
    }
}

fn step_automatic_oom_guard(
    cfg: &ManifestConfig,
    anticheat_active: bool,
    last_stage1: &mut Option<Instant>,
    last_stage2: &mut Option<Instant>,
    lease_broker: &Arc<rustwin_vram::gpu_lease::SharedLeaseBroker>,
    osd_queue: &Arc<rustwin_vram::ipc::OsdRingQueue>,
) {
    if cfg.mode.eq_ignore_ascii_case("stock") || anticheat_active {
        OOM_GUARD_ACTIVE.store(false, Ordering::Release);
        return;
    }
    let mem = nt_basis::query_commit_memory_status();
    let stage = evaluate_oom_guard_stage(&mem);
    OOM_GUARD_ACTIVE.store(stage != OomGuardStage::Healthy, Ordering::Release);
    let now = Instant::now();
    if !should_trigger_oom_guard(stage, *last_stage1, *last_stage2, now) {
        return;
    }
    if OOM_RESCUE_BUSY
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    let _busy_guard = AtomicFlagClearGuard(&OOM_RESCUE_BUSY);
    let policy = oom_policy_for_auto_stage(stage, cfg);
    match stage {
        OomGuardStage::Healthy => {}
        OomGuardStage::Stage1Relief => {
            *last_stage1 = Some(now);
            let _ = run_emergency_ram_rescue(stage, policy, lease_broker, osd_queue, false);
        }
        OomGuardStage::Stage2Survival => {
            *last_stage2 = Some(now);
            *last_stage1 = Some(now);
            let _ = run_emergency_ram_rescue(stage, policy, lease_broker, osd_queue, true);
        }
    }
}

/// Invoked from the tray icon menu (`CMD_RAM_RESCUE`) to trigger an immediate in-process
/// Stage 2 Emergency RAM Rescue without blocking the tray Win32 message loop.
pub(crate) fn trigger_tray_ram_rescue() {
    if TRAY_RAM_RESCUE_BUSY
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    let spawned = std::thread::Builder::new()
        .name("rustwind-tray-ram-rescue".into())
        .spawn(|| {
            let _guard = AtomicFlagClearGuard(&TRAY_RAM_RESCUE_BUSY);
            if let (Some(leases), Some(osd)) = (GLOBAL_LEASE_BROKER.get(), GLOBAL_OSD_QUEUE.get()) {
                if OOM_RESCUE_BUSY
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    let _busy = AtomicFlagClearGuard(&OOM_RESCUE_BUSY);
                    let policy = OomRescuePolicy {
                        allow_standby_purge: true,
                        allow_ai_yield: true,
                    };
                    let _ = run_emergency_ram_rescue(
                        OomGuardStage::Stage2Survival,
                        policy,
                        leases,
                        osd,
                        true,
                    );
                }
            } else {
                let _ = rustwin_vram::ipc::send_request("{\"cmd\":\"ram.emergency_rescue\"}", 6000);
            }
        });
    if spawned.is_err() {
        TRAY_RAM_RESCUE_BUSY.store(false, Ordering::Release);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IpcDnsPreset {
    Dhcp,
    Cloudflare,
    Google,
    Quad9,
}

impl IpcDnsPreset {
    fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "dhcp" => Some(Self::Dhcp),
            "cloudflare" => Some(Self::Cloudflare),
            "google" => Some(Self::Google),
            "quad9" => Some(Self::Quad9),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Dhcp => "dhcp",
            Self::Cloudflare => "cloudflare",
            Self::Google => "google",
            Self::Quad9 => "quad9",
        }
    }

    fn static_ips(self) -> Option<(&'static str, &'static str)> {
        match self {
            Self::Dhcp => None,
            Self::Cloudflare => Some(("1.1.1.1", "1.0.0.1")),
            Self::Google => Some(("8.8.8.8", "8.8.4.4")),
            Self::Quad9 => Some(("9.9.9.9", "149.112.112.112")),
        }
    }
}

fn validate_dns_adapter_name(raw: &str) -> Result<&str, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 || trimmed.chars().count() > 128 {
        return Err("invalid adapter name (must be 1..=128 chars)");
    }
    if trimmed.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '"' | '\'' | '&' | '|' | ';' | '<' | '>' | '`' | '$' | '%' | '=' | '^' | '\\' | '/' | '!'
            )
    }) {
        return Err("unsafe characters in adapter name");
    }
    Ok(trimmed)
}

fn system32_netsh_path() -> PathBuf {
    let mut buf = [0u16; 512];
    let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    let sys32 = if len > 0 && len < buf.len() {
        PathBuf::from(String::from_utf16_lossy(&buf[..len]))
    } else {
        PathBuf::from(format!(
            "{}:\\Windows\\System32",
            rustwin_vram::paths::system_drive_letter()
        ))
    };
    sys32.join("netsh.exe")
}

fn is_ipv4_literal(tok: &str) -> bool {
    let mut parts = tok.split('.');
    let mut count = 0usize;
    for part in parts.by_ref() {
        if part.is_empty() || part.len() > 3 || part.parse::<u8>().is_err() {
            return false;
        }
        count += 1;
    }
    count == 4
}

fn parse_netsh_dns_servers(output: &str) -> String {
    let mut ips: Vec<String> = Vec::new();
    let mut is_dhcp = false;
    for line in output.lines() {
        let low = line.to_ascii_lowercase();
        if low.contains("dhcp") {
            is_dhcp = true;
        }
        for raw_tok in line.split_whitespace() {
            let tok = raw_tok.trim_matches(|c: char| !c.is_ascii_digit() && c != '.');
            if is_ipv4_literal(tok) && !ips.iter().any(|existing| existing == tok) {
                ips.push(tok.to_string());
            }
        }
    }
    match (is_dhcp, ips.is_empty()) {
        (true, true) => "dhcp".into(),
        (true, false) => format!("dhcp:{}", ips.join(",")),
        (false, false) => format!("static:{}", ips.join(",")),
        (false, true) => "none".into(),
    }
}

fn query_previous_dns_servers(netsh: &Path, name_arg: &str) -> String {
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    match Command::new(netsh)
        .args(["interface", "ipv4", "show", "dnsservers", name_arg])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        Ok(o) if o.status.success() => parse_netsh_dns_servers(&String::from_utf8_lossy(&o.stdout)),
        _ => "unknown".into(),
    }
}

fn normalize_win_exe_path(raw: &str) -> String {
    let s = raw.trim().trim_matches('"').replace('/', "\\");
    s.strip_prefix(r"\\?\")
        .unwrap_or(&s)
        .to_ascii_lowercase()
}

const TRUSTED_SIBLING_IPC_EXES: &[&str] = &[
    "rustwin-hub.exe",
    "rustwin-bar.exe",
    "rustwin-palette.exe",
    "rustwin.exe",
];

fn is_trusted_privileged_ipc_path_match(
    caller_path: &str,
    self_dir: Option<&Path>,
) -> bool {
    let norm_caller = normalize_win_exe_path(caller_path);
    if norm_caller.is_empty() {
        return false;
    }
    if let Some(dir) = self_dir {
        for bin in TRUSTED_SIBLING_IPC_EXES {
            let expected = normalize_win_exe_path(&dir.join(bin).to_string_lossy());
            if norm_caller == expected {
                return true;
            }
        }
    }
    false
}

/// Authorizes privileged IPC commands (`doctor.repair`, `sys.set_dns`, `ram.emergency_rescue`,
/// `sys.power_reboot`) when `rustwind` runs elevated:
/// - Always allows when daemon is non-elevated OR caller is elevated.
/// - Otherwise allows ONLY verified local non-reparse sibling RustWin binaries in `current_exe().parent()`
///   (`rustwin-hub.exe`, `rustwin-bar.exe`, `rustwin-palette.exe`, `rustwin.exe`) which live in the
///   admin-protected installation directory. Never trusts user-writable `HKCU\...\Winlogon\Shell`.
fn is_authorized_privileged_ipc_caller(
    caller: &rustwin_vram::ipc::IpcCaller,
    daemon_is_elevated: bool,
) -> bool {
    if !daemon_is_elevated || caller.elevated {
        return true;
    }
    if caller.pid <= 4 {
        return false;
    }
    let Some(caller_path) = nt_basis::query_pid_full_path(caller.pid) else {
        return false;
    };
    if !rustwin_vram::paths::is_safe_local_path(Path::new(&caller_path), false) {
        return false;
    }
    let self_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(PathBuf::from));
    is_trusted_privileged_ipc_path_match(&caller_path, self_dir.as_deref())
}

fn handle_sys_set_dns_ipc(req: &str, daemon_is_elevated: bool) -> String {
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    if !daemon_is_elevated {
        return "{\"ok\":false,\"error\":\"Administrator privileges required to change DNS\"}"
            .into();
    }
    let raw_adapter = rustwin_vram::ipc::ipc_get_str(req, "adapter").unwrap_or_default();
    let adapter = match validate_dns_adapter_name(&raw_adapter) {
        Ok(a) => a,
        Err(e) => return format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(e)),
    };
    let raw_preset = rustwin_vram::ipc::ipc_get_str(req, "preset").unwrap_or_default();
    let Some(preset) = IpcDnsPreset::parse(&raw_preset) else {
        return format!(
            "{{\"ok\":false,\"error\":\"invalid dns preset (allowed: dhcp|cloudflare|google|quad9): {}\"}}",
            json_escape(&raw_preset)
        );
    };

    let netsh = system32_netsh_path();
    let name_arg = format!("name={adapter}");
    let prev_dns = query_previous_dns_servers(&netsh, &name_arg);

    if let Err(e) = rustwin_vram::journal::record_before_mutation(
        "network",
        "set_dns",
        adapter,
        "DNS",
        &prev_dns,
        preset.as_str(),
    ) {
        return format!(
            "{{\"ok\":false,\"error\":\"{}\"}}",
            json_escape(&format!("journal write failed (aborted fail-closed): {e}"))
        );
    }

    let first_err_line = |o: &std::process::Output| -> String {
        let err_txt = String::from_utf8_lossy(&o.stderr);
        let out_txt = String::from_utf8_lossy(&o.stdout);
        err_txt
            .lines()
            .chain(out_txt.lines())
            .map(str::trim)
            .find(|l| !l.is_empty())
            .unwrap_or("netsh failed")
            .to_string()
    };

    match preset.static_ips() {
        None => match Command::new(&netsh)
            .args(["interface", "ip", "set", "dns", &name_arg, "source=dhcp"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        {
            Ok(o) if o.status.success() => format!(
                "{{\"ok\":true,\"adapter\":\"{}\",\"preset\":\"{}\",\"previous\":\"{}\",\"message\":\"DNS ({}) -> {}\"}}",
                json_escape(adapter),
                preset.as_str(),
                json_escape(&prev_dns),
                json_escape(adapter),
                preset.as_str(),
            ),
            Ok(o) => format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(&first_err_line(&o))),
            Err(e) => format!(
                "{{\"ok\":false,\"error\":\"{}\"}}",
                json_escape(&format!("netsh spawn failed: {e}"))
            ),
        },
        Some((primary, secondary)) => {
            let primary_out = match Command::new(&netsh)
                .args([
                    "interface",
                    "ip",
                    "set",
                    "dns",
                    &name_arg,
                    "static",
                    primary,
                    "primary",
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .creation_flags(CREATE_NO_WINDOW)
                .output()
            {
                Ok(o) => o,
                Err(e) => {
                    return format!(
                        "{{\"ok\":false,\"error\":\"{}\"}}",
                        json_escape(&format!("netsh primary DNS spawn failed: {e}"))
                    );
                }
            };
            if !primary_out.status.success() {
                return format!(
                    "{{\"ok\":false,\"error\":\"{}\"}}",
                    json_escape(&first_err_line(&primary_out))
                );
            }
            let secondary_out = match Command::new(&netsh)
                .args(["interface", "ip", "add", "dns", &name_arg, secondary, "index=2"])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .creation_flags(CREATE_NO_WINDOW)
                .output()
            {
                Ok(o) => o,
                Err(e) => {
                    return format!(
                        "{{\"ok\":false,\"error\":\"{}\"}}",
                        json_escape(&format!("netsh secondary DNS spawn failed: {e}"))
                    );
                }
            };
            if !secondary_out.status.success() {
                return format!(
                    "{{\"ok\":false,\"error\":\"{}\"}}",
                    json_escape(&format!(
                        "primary DNS set ({primary}), but secondary DNS ({secondary}) failed: {}",
                        first_err_line(&secondary_out)
                    ))
                );
            }
            format!(
                "{{\"ok\":true,\"adapter\":\"{}\",\"preset\":\"{}\",\"previous\":\"{}\",\"message\":\"DNS ({}) -> {}\"}}",
                json_escape(adapter),
                preset.as_str(),
                json_escape(&prev_dns),
                json_escape(adapter),
                preset.as_str(),
            )
        }
    }
}

/// Process identity keyed by `(pid, creation_time_100ns)` so PID reuse can never cause
/// restore/throttle operations to touch an unrelated or protected process.
type ProcKey = (u32, u64);

#[derive(Default)]
struct GovernorState {
    eco_throttled: HashSet<ProcKey>,
    gpu_demoted: HashSet<ProcKey>,
    gpu_boosted: HashSet<ProcKey>,
    starvation_gpu_boosted: HashSet<ProcKey>,
    starvation_gpu_demoted: HashSet<ProcKey>,
    vram_starvation_active: bool,
    pcore_shielded: HashSet<ProcKey>,
    pcore_affinity_pinned: HashSet<ProcKey>,
    ecore_quarantined: HashSet<ProcKey>,
    io_throttled: HashSet<ProcKey>,
    page_throttled: HashSet<ProcKey>,
    failed_govern: HashMap<ProcKey, Instant>,
    pid_ctime: HashMap<u32, (u64, String)>,
    pid_ctime_denied: HashMap<u32, (Instant, String)>,
    occluded_since: HashMap<isize, Instant>,
    last_ws_trim: HashMap<ProcKey, Instant>,
    last_fg_pid: u32,
    occluded_minimized_total: u64,
    last_xaml_reap: Option<Instant>,
    reaped_xaml_total: u64,
    was_stock: bool,
}

impl GovernorState {
    fn has_governed_pid(&self, pid: u32) -> bool {
        self.eco_throttled.iter().any(|&(p, _)| p == pid)
            || self.gpu_demoted.iter().any(|&(p, _)| p == pid)
            || self.ecore_quarantined.iter().any(|&(p, _)| p == pid)
            || self.io_throttled.iter().any(|&(p, _)| p == pid)
            || self.page_throttled.iter().any(|&(p, _)| p == pid)
    }

    fn is_governed_key(&self, key: &ProcKey) -> bool {
        self.eco_throttled.contains(key)
            || self.gpu_demoted.contains(key)
            || self.ecore_quarantined.contains(key)
            || self.io_throttled.contains(key)
            || self.page_throttled.contains(key)
    }

    fn is_failed_backoff(&self, key: &ProcKey, now: Instant) -> bool {
        self.failed_govern
            .get(key)
            .is_some_and(|t| now.duration_since(*t).as_secs() < FAILED_GOVERN_BACKOFF_SECS)
    }

    fn prune_stale_key(&mut self, stale: ProcKey) {
        self.eco_throttled.remove(&stale);
        self.gpu_demoted.remove(&stale);
        self.gpu_boosted.remove(&stale);
        self.starvation_gpu_boosted.remove(&stale);
        self.starvation_gpu_demoted.remove(&stale);
        self.pcore_shielded.remove(&stale);
        self.pcore_affinity_pinned.remove(&stale);
        self.ecore_quarantined.remove(&stale);
        self.io_throttled.remove(&stale);
        self.page_throttled.remove(&stale);
        self.failed_govern.remove(&stale);
        self.last_ws_trim.remove(&stale);
    }

    fn cached_creation_time_with<F>(
        &mut self,
        pid: u32,
        base_exe: &str,
        now: Instant,
        query_fn: F,
    ) -> Option<u64>
    where
        F: FnOnce(u32) -> Option<u64>,
    {
        if let Some((ct, cached_exe)) = self.pid_ctime.get(&pid)
            && cached_exe == base_exe
        {
            return Some(*ct);
        }
        if let Some((t, denied_exe)) = self.pid_ctime_denied.get(&pid) {
            if denied_exe == base_exe
                && now.duration_since(*t).as_secs() < FAILED_GOVERN_BACKOFF_SECS
            {
                return None;
            }
            self.pid_ctime_denied.remove(&pid);
        }
        match query_fn(pid) {
            Some(ct) => {
                self.pid_ctime_denied.remove(&pid);
                if let Some((old_ct, _)) = self.pid_ctime.insert(pid, (ct, base_exe.to_string()))
                    && old_ct != ct
                {
                    self.prune_stale_key((pid, old_ct));
                }
                Some(ct)
            }
            None => {
                if let Some((old_ct, _)) = self.pid_ctime.remove(&pid) {
                    self.prune_stale_key((pid, old_ct));
                }
                self.pid_ctime_denied
                    .insert(pid, (now, base_exe.to_string()));
                None
            }
        }
    }

    fn cached_creation_time(&mut self, pid: u32, base_exe: &str, now: Instant) -> Option<u64> {
        self.cached_creation_time_with(pid, base_exe, now, process_creation_time)
    }

    /// Verifies and refreshes `pid`'s real creation time immediately before a first mutation or
    /// restore, eliminating same-exe PID-reuse TOCTOU across 5s ticks. If the live creation time
    /// differs from `cached_ctime`, updates `pid_ctime` and prunes stale `(pid, old_ctime)` entries.
    fn verify_fresh_key_with<F>(
        &mut self,
        pid: u32,
        base_exe: &str,
        cached_ctime: u64,
        now: Instant,
        query_fn: F,
    ) -> Option<ProcKey>
    where
        F: FnOnce(u32) -> Option<u64>,
    {
        match query_fn(pid) {
            Some(fresh_ct) => {
                self.pid_ctime_denied.remove(&pid);
                if fresh_ct != cached_ctime {
                    self.prune_stale_key((pid, cached_ctime));
                }
                if let Some((prev_ct, _)) =
                    self.pid_ctime.insert(pid, (fresh_ct, base_exe.to_string()))
                    && prev_ct != fresh_ct
                {
                    self.prune_stale_key((pid, prev_ct));
                }
                Some((pid, fresh_ct))
            }
            None => {
                self.prune_stale_key((pid, cached_ctime));
                if let Some((prev_ct, _)) = self.pid_ctime.remove(&pid) {
                    self.prune_stale_key((pid, prev_ct));
                }
                self.pid_ctime_denied
                    .insert(pid, (now, base_exe.to_string()));
                None
            }
        }
    }

    fn verify_fresh_key(
        &mut self,
        pid: u32,
        base_exe: &str,
        cached_ctime: u64,
        now: Instant,
    ) -> Option<ProcKey> {
        self.verify_fresh_key_with(pid, base_exe, cached_ctime, now, process_creation_time)
    }

    fn restore_governed_key(&mut self, key: ProcKey, topo: &HybridTopology) {
        if !self.is_governed_key(&key) {
            return;
        }
        let (pid, ctime) = key;
        let fresh_ct = process_creation_time(pid);
        if fresh_ct != Some(ctime) {
            self.prune_stale_key(key);
            if let Some(new_ct) = fresh_ct {
                if let Some((_, exe)) = self.pid_ctime.get(&pid).cloned() {
                    self.pid_ctime.insert(pid, (new_ct, exe));
                }
            } else {
                self.pid_ctime.remove(&pid);
            }
            return;
        }
        if self.eco_throttled.remove(&key) {
            let _ = set_process_eco_qos(pid, false);
        }
        if self.gpu_demoted.remove(&key) {
            self.starvation_gpu_demoted.remove(&key);
            let _ = set_gpu_priority(pid, GpuSchedulingPriority::Normal);
        }
        if self.ecore_quarantined.remove(&key) && topo.is_hybrid {
            let _ = set_process_affinity(pid, topo.full_mask);
        }
        if self.io_throttled.remove(&key) {
            let _ = set_process_io_priority(pid, IoPriority::Normal);
        }
        if self.page_throttled.remove(&key) {
            let _ = set_process_page_priority(pid, PagePriority::Normal);
        }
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
        self.vram_starvation_active = false;
        self.starvation_gpu_boosted.clear();
        self.starvation_gpu_demoted.clear();
        self.pcore_shielded.clear();
        self.failed_govern.clear();
        self.pid_ctime.clear();
        self.pid_ctime_denied.clear();
        self.occluded_since.clear();
        self.last_ws_trim.clear();
        self.last_fg_pid = 0;
    }

    /// Restores to `NORMAL` and clears every entry in `self.gpu_boosted` that is no longer
    /// desired in this governor pass (including hog-listed apps boosted during starvation when
    /// starvation clears or focus changes).
    fn reconcile_gpu_boosted_with<Q, S>(
        &mut self,
        desired_gpu_boosted: &HashSet<ProcKey>,
        live_pids: &HashSet<u32>,
        mut query_ctime: Q,
        mut set_prio: S,
    ) -> usize
    where
        Q: FnMut(u32) -> Option<u64>,
        S: FnMut(u32, GpuSchedulingPriority) -> bool,
    {
        let stale: Vec<ProcKey> = self
            .gpu_boosted
            .iter()
            .copied()
            .filter(|k| !desired_gpu_boosted.contains(k))
            .collect();
        let mut restored = 0usize;
        for key in stale {
            self.gpu_boosted.remove(&key);
            self.starvation_gpu_boosted.remove(&key);
            if live_pids.contains(&key.0)
                && !self.gpu_demoted.contains(&key)
                && query_ctime(key.0) == Some(key.1)
                && set_prio(key.0, GpuSchedulingPriority::Normal)
            {
                restored += 1;
            }
        }
        restored
    }

    fn reconcile_gpu_boosted(
        &mut self,
        desired_gpu_boosted: &HashSet<ProcKey>,
        live_pids: &HashSet<u32>,
    ) {
        let _ = self.reconcile_gpu_boosted_with(
            desired_gpu_boosted,
            live_pids,
            process_creation_time,
            set_gpu_priority,
        );
    }

    /// Clears active VRAM starvation state (e.g. on battery transition when DXGI/PDH sampling is
    /// paused) and restores any starvation-adjusted GPU priorities back to `NORMAL`.
    fn reset_starvation_state_with<Q, S>(&mut self, mut query_ctime: Q, mut set_prio: S)
    where
        Q: FnMut(u32) -> Option<u64>,
        S: FnMut(u32, GpuSchedulingPriority) -> bool,
    {
        self.vram_starvation_active = false;
        let boosted: Vec<ProcKey> = self.starvation_gpu_boosted.drain().collect();
        for key in boosted {
            if self.gpu_boosted.remove(&key)
                && !self.gpu_demoted.contains(&key)
                && query_ctime(key.0) == Some(key.1)
            {
                let _ = set_prio(key.0, GpuSchedulingPriority::Normal);
            }
        }
        let demoted: Vec<ProcKey> = self.starvation_gpu_demoted.drain().collect();
        for key in demoted {
            if self.gpu_demoted.remove(&key) && query_ctime(key.0) == Some(key.1) {
                let _ = set_prio(key.0, GpuSchedulingPriority::Normal);
            }
        }
    }

    fn reset_starvation_state(&mut self) {
        self.reset_starvation_state_with(process_creation_time, set_gpu_priority);
    }
}

fn should_minimize_occluded_now(cfg: &ManifestConfig, _vram: &VramSnapshot) -> bool {
    // Doctrine v6.0 Law 5: window auto-minimization is strictly opt-in via `auto_minimize_occluded = true`
    // and never silently triggered by `mode = compute`, VRAM pressure, or active leases.
    cfg.mode != "stock" && cfg.auto_minimize_occluded
}

struct GovernorPassOutcome {
    fg_pid: u32,
    fg_exe: Option<String>,
    anticheat_active: bool,
    anticheat_paused_by: Option<String>,
    fg_is_gpu_game: bool,
    stage_b_rustyfiles_active: bool,
    build_process_seen: bool,
    vram_starvation: bool,
    fg_ui_boosted_pid: Option<u32>,
}

fn run_governor_pass(
    state: &mut GovernorState,
    cfg: &ManifestConfig,
    vram: &VramSnapshot,
    topo: &HybridTopology,
    on_battery: bool,
) -> GovernorPassOutcome {
    let fg_pid = foreground_pid();
    let procs = list_processes_with_parent();
    let build_process_seen =
        detect_build_scene_from_names(procs.iter().map(|(_, _, n)| n.as_str()));
    let proc_base_by_pid: HashMap<u32, String> = procs
        .iter()
        .map(|(pid, _, name)| (*pid, exe_basename_lower(name)))
        .collect();
    let parent_pid_map: HashMap<u32, u32> = procs
        .iter()
        .map(|&(pid, ppid, _)| (pid, ppid))
        .collect();
    let fg_exe = proc_base_by_pid.get(&fg_pid).cloned();
    let fg_parent_exe = parent_pid_map
        .get(&fg_pid)
        .and_then(|ppid| proc_base_by_pid.get(ppid))
        .map(String::as_str);
    let vram_by_pid: HashMap<u32, u64> = vram
        .processes
        .iter()
        .map(|p| (p.pid, p.local_bytes))
        .collect();
    let fg_vram_bytes = vram_by_pid.get(&fg_pid).copied().unwrap_or(0);
    let fg_fullscreen = if fg_vram_bytes >= FG_GPU_GAME_MIN_BYTES {
        win_ops::is_foreground_fullscreen() || is_d3d_fullscreen_notification_state()
    } else {
        false
    };
    let fg_is_gpu_game = is_foreground_gpu_game(
        fg_pid,
        fg_exe.as_deref(),
        fg_vram_bytes,
        fg_fullscreen,
        fg_parent_exe,
    );
    let anticheat_paused_by = rustwin_vram::gpu_prio::detect_active_anticheat_session(
        procs.iter().map(|(_, _, n)| n.as_str()),
        fg_is_gpu_game,
    );
    let anticheat_active = anticheat_paused_by.is_some();
    let stage_b_rustyfiles_active = match rustwin_vram::tray_host::shell_tray_window_pid() {
        Some((_, tray_pid)) => procs
            .iter()
            .any(|(p, _, n)| *p == tray_pid && exe_basename_lower(n) == "rustyfiles.exe"),
        None => nt_basis::is_stage_b_shell_configured(),
    };

    if anticheat_active {
        rustwin_vram::gpu_prio::record_anticheat_pause();
    }
    if cfg.mode == "stock" {
        state.restore_all(topo);
        if !state.was_stock {
            let _ = vdesk::restore_all_desktop_windows();
            state.was_stock = true;
        }
        return GovernorPassOutcome {
            fg_pid,
            fg_exe,
            anticheat_active,
            anticheat_paused_by,
            fg_is_gpu_game: false,
            stage_b_rustyfiles_active,
            build_process_seen,
            vram_starvation: false,
            fg_ui_boosted_pid: None,
        };
    }
    state.was_stock = false;

    let fg_changed = state.last_fg_pid != fg_pid;
    state.last_fg_pid = fg_pid;

    let live_pids: HashSet<u32> = procs.iter().map(|(pid, _, _)| *pid).collect();
    state.pid_ctime.retain(|pid, _| live_pids.contains(pid));
    state.pid_ctime_denied.retain(|pid, _| live_pids.contains(pid));
    if on_battery
        && (state.vram_starvation_active
            || !state.starvation_gpu_boosted.is_empty()
            || !state.starvation_gpu_demoted.is_empty())
    {
        state.reset_starvation_state();
    }
    let vram_starvation =
        next_vram_starvation_state(state.vram_starvation_active, vram, on_battery);
    state.vram_starvation_active = vram_starvation;

    let mut live_keys: HashSet<ProcKey> = HashSet::with_capacity(procs.len());
    let mut desired_gpu_boosted: HashSet<ProcKey> = HashSet::new();
    let mut fg_ui_boosted_pid: Option<u32> = None;
    let now = Instant::now();
    // Anti-Stutter Desktop UI Shield: when adapter VRAM enters starvation (`>= 90%`, exit `<= 82%`)
    // in `workstation` mode (not on battery, zero anti-cheats active), temporarily promote the
    // active foreground UI's real GPU process (resolving Chromium/Electron/WebView2 GPU child PIDs
    // when the window PID holds 0 MiB VRAM) to WDDM `HIGH` so UI frames preempt background compute.
    let fg_ui_eligible = fg_exe.as_deref().is_some_and(|fg| {
        !is_compute_app(fg)
            && !cfg.extra_compute.iter().any(|e| e == fg)
            && !is_anticheat_process_name(fg)
            && !matches!(fg, "dwm.exe" | "csrss.exe" | "system" | "registry")
    });
    let fg_gpu_pid = if vram_starvation && fg_ui_eligible {
        // Exclude compute/anti-cheat/core OS descendants so an IDE's integrated terminal running
        // `python.exe` or `llama-server.exe` is never mistaken for the IDE's own GPU process.
        let ui_vram_by_pid: HashMap<u32, u64> = vram_by_pid
            .iter()
            .filter(|&(pid, &bytes)| {
                bytes > 0
                    && proc_base_by_pid.get(pid).is_some_and(|base| {
                        !is_compute_app(base)
                            && !cfg.extra_compute.iter().any(|e| e == base)
                            && !is_anticheat_process_name(base)
                            && !matches!(base.as_str(), "dwm.exe" | "csrss.exe" | "system" | "registry")
                    })
            })
            .map(|(&pid, &bytes)| (pid, bytes))
            .collect();
        resolve_foreground_gpu_pid(fg_pid, &ui_vram_by_pid, &parent_pid_map)
    } else {
        None
    };
    if let Some(target_pid) = fg_gpu_pid {
        let target_exe = proc_base_by_pid.get(&target_pid).map(String::as_str);
        let target_vram_bytes = vram_by_pid.get(&target_pid).copied().unwrap_or(0);
        if should_boost_fg_ui_under_starvation(
            &cfg.mode,
            target_pid,
            target_exe,
            target_vram_bytes,
            vram_starvation,
            anticheat_active,
            fg_is_gpu_game,
        ) && let Some(target_name) = target_exe
            && let Some(ctime) = state.cached_creation_time(target_pid, target_name, now)
        {
            let mut fg_key: ProcKey = (target_pid, ctime);
            live_keys.insert(fg_key);
            if state.gpu_boosted.contains(&fg_key) {
                desired_gpu_boosted.insert(fg_key);
                state.starvation_gpu_boosted.insert(fg_key);
                fg_ui_boosted_pid = Some(target_pid);
            } else if !state.is_failed_backoff(&fg_key, now)
                && let Some(fresh_key) =
                    state.verify_fresh_key(target_pid, target_name, ctime, now)
            {
                fg_key = fresh_key;
                live_keys.insert(fg_key);
                if state.gpu_boosted.contains(&fg_key) {
                    desired_gpu_boosted.insert(fg_key);
                    state.starvation_gpu_boosted.insert(fg_key);
                    fg_ui_boosted_pid = Some(target_pid);
                } else if !state.is_failed_backoff(&fg_key, now) {
                    if set_gpu_priority(target_pid, GpuSchedulingPriority::High) {
                        state.gpu_demoted.remove(&fg_key);
                        state.starvation_gpu_demoted.remove(&fg_key);
                        state.gpu_boosted.insert(fg_key);
                        state.starvation_gpu_boosted.insert(fg_key);
                        desired_gpu_boosted.insert(fg_key);
                        fg_ui_boosted_pid = Some(target_pid);
                    } else {
                        state.failed_govern.insert(fg_key, now);
                    }
                }
            }
        }
    }
    // During active 3D gaming OR compute mode OR VRAM pressure, aggressively quarantine background
    // desktop hogs (including communication/media apps) so 100% of GPU & P-cores belong to the
    // active game or compute workload. In normal `workstation` mode, active communication & media
    // apps (Discord, Telegram/AyuGram, Spotify, Teams) stay unthrottled for zero audio/call stutter.
    let heavy_pressure = cfg.mode == "compute"
        || cfg.mode == "gaming"
        || fg_is_gpu_game
        || vram.vram_pct() >= cfg.vram_threshold_pct;
    let aggressive = !vram.is_integrated_uma() && heavy_pressure;
    // Opt-in working-set trim (`auto_ws_trim = true` ONLY) gated on true extreme OOM pressure
    // via lightweight `GlobalMemoryStatusEx` (zero privilege escalation, zero QLC NVMe thrashing).
    let (mem_load_pct, mem_avail_mib, _) = nt_basis::query_global_memory_status();
    let ram_under_pressure = !anticheat_active
        && cfg.auto_ws_trim
        && is_extreme_oom_pressure(mem_load_pct, mem_avail_mib);

    // 0. Anti-Cheat-Safe Foreground Restoration: NEVER call `OpenProcess(PROCESS_SET_INFORMATION)`
    // blindly on arbitrary foreground apps (prevents kernel ObRegisterCallbacks flags in Vanguard /
    // EAC / BattlEye / FACEIT). Only restore EcoQoS, affinity, I/O, GPU, or page priority for exact
    // live-verified `(pid, ctime)` pairs that rustwind itself previously quarantined.
    if fg_changed && fg_pid > 4 && state.has_governed_pid(fg_pid)
        && let Some(fresh_ct) = process_creation_time(fg_pid)
    {
        if let Some(ref exe) = fg_exe
            && let Some((old_ct, _)) = state.pid_ctime.insert(fg_pid, (fresh_ct, exe.clone()))
            && old_ct != fresh_ct
        {
            state.prune_stale_key((fg_pid, old_ct));
        }
        let key: ProcKey = (fg_pid, fresh_ct);
        if state.eco_throttled.remove(&key) {
            // Restore BOTH ProcessPowerThrottling AND NORMAL_PRIORITY_CLASS so foreground hogs
            // are never left stranded at BELOW_NORMAL_PRIORITY_CLASS.
            let _ = set_process_eco_qos(fg_pid, false);
        }
        if state.gpu_demoted.remove(&key) {
            state.starvation_gpu_demoted.remove(&key);
            let _ = set_gpu_priority(fg_pid, GpuSchedulingPriority::Normal);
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
        if *pid > 4
            && matches!(
                base.as_str(),
                "rustyfiles.exe" | "rustyfiles-shellguard.exe" | "rustwin-bar.exe"
            )
        {
            if let Some(ctime) = state.cached_creation_time(*pid, &base, now) {
                let mut key: ProcKey = (*pid, ctime);
                live_keys.insert(key);
                if state.is_governed_key(&key) {
                    state.restore_governed_key(key, topo);
                }
                if !state.pcore_shielded.contains(&key) && !state.is_failed_backoff(&key, now) {
                    let Some(fresh_key) = state.verify_fresh_key(*pid, &base, ctime, now) else {
                        continue;
                    };
                    key = fresh_key;
                    live_keys.insert(key);
                    if !state.pcore_shielded.contains(&key) && !state.is_failed_backoff(&key, now) {
                        // Shield shell UI out of EcoQoS + Normal I/O WITHOUT clamping process affinity to
                        // P-cores: Windows `CreateProcess` inherits parent affinity onto every terminal,
                        // `cargo`, `UnrealEditor`, `python`, or game launched from the shell (would strip
                        // all 8 E-cores / 40% CPU threads from child apps!).
                        let qos_ok = opt_out_eco_qos(*pid);
                        let _ = set_process_io_priority(*pid, IoPriority::Normal);
                        if qos_ok {
                            state.pcore_shielded.insert(key);
                        } else {
                            state.failed_govern.insert(key, now);
                        }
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
            && (should_govern_when_background_for_pressure(name, heavy_pressure)
                || cfg.extra_hogs.iter().any(|e| e == &base));
        if !is_compute && !is_hog {
            // Immediately restore any previously governed process that just became protected
            // (e.g. added to `extra_protected`) or was removed from `extra_hogs` so it is NEVER
            // stranded throttled.
            if state.has_governed_pid(*pid)
                && let Some(ctime) = state.cached_creation_time(*pid, &base, now)
                && let Some(fresh_key) = state.verify_fresh_key(*pid, &base, ctime, now)
            {
                state.restore_governed_key(fresh_key, topo);
                state.failed_govern.remove(&fresh_key);
            }
            continue;
        }
        let Some(ctime) = state.cached_creation_time(*pid, &base, now) else {
            continue;
        };
        let mut key: ProcKey = (*pid, ctime);
        live_keys.insert(key);

        // 1. Shield & govern active Compute / AI / 3D workloads:
        //    - Normally: HighQoS P-core priority + Normal I/O + WDDM HIGH GPU priority (>= 128 MiB).
        //    - Under `workstation` adapter VRAM starvation (>= 90% enter, <= 82% exit) while in background:
        //      yield to WDDM `BELOW_NORMAL` (never `IDLE`) so the user's display & foreground UI
        //      never turn into a slideshow; restore instantly when VRAM clears or window is focused.
        if is_compute {
            let holding_vram = vram_by_pid
                .get(pid)
                .is_some_and(|&b| b >= COMPUTE_BOOST_MIN_BYTES);
            let want_gpu_high = should_boost_compute_gpu_high(
                &cfg.mode,
                *pid,
                fg_pid,
                holding_vram,
                fg_is_gpu_game,
                vram_starvation,
            );
            let want_bg_yield = !anticheat_active
                && should_demote_bg_compute_for_ui(
                    &cfg.mode,
                    *pid,
                    fg_pid,
                    holding_vram,
                    vram_starvation,
                );
            // If previously governed as a hog (eco/ecore/io/page), restore non-GPU throttles immediately;
            // restore GPU demotion too unless we intentionally hold `BelowNormal` for anti-stutter.
            if state.eco_throttled.contains(&key)
                || state.ecore_quarantined.contains(&key)
                || state.io_throttled.contains(&key)
                || state.page_throttled.contains(&key)
                || (!want_bg_yield && state.gpu_demoted.contains(&key))
            {
                state.restore_governed_key(key, topo);
                state.failed_govern.remove(&key);
            }
            let need_shield =
                !state.pcore_shielded.contains(&key) && !state.is_failed_backoff(&key, now);
            let need_boost = want_gpu_high
                && !state.gpu_boosted.contains(&key)
                && !state.is_failed_backoff(&key, now);
            let need_bg_yield = want_bg_yield
                && !state.gpu_demoted.contains(&key)
                && !state.is_failed_backoff(&key, now);
            if need_shield || need_boost || need_bg_yield {
                let Some(fresh_key) = state.verify_fresh_key(*pid, &base, ctime, now) else {
                    continue;
                };
                key = fresh_key;
                live_keys.insert(key);
                if !state.pcore_shielded.contains(&key) && !state.is_failed_backoff(&key, now) {
                    if opt_out_eco_qos(*pid) {
                        let _ = set_process_io_priority(*pid, IoPriority::Normal);
                        state.pcore_shielded.insert(key);
                    } else {
                        state.failed_govern.insert(key, now);
                    }
                }
                if want_bg_yield && !state.gpu_demoted.contains(&key) && !state.is_failed_backoff(&key, now) {
                    if set_gpu_priority(*pid, GpuSchedulingPriority::BelowNormal) {
                        state.gpu_boosted.remove(&key);
                        state.starvation_gpu_boosted.remove(&key);
                        state.gpu_demoted.insert(key);
                        state.starvation_gpu_demoted.insert(key);
                    } else {
                        state.failed_govern.insert(key, now);
                    }
                } else if want_gpu_high
                    && !state.gpu_boosted.contains(&key)
                    && !state.is_failed_backoff(&key, now)
                {
                    if set_gpu_priority(*pid, GpuSchedulingPriority::High) {
                        state.gpu_boosted.insert(key);
                        state.starvation_gpu_boosted.remove(&key);
                    } else {
                        state.failed_govern.insert(key, now);
                    }
                }
            } else if !want_gpu_high
                && !want_bg_yield
                && state.gpu_boosted.contains(&key)
                && let Some(fresh_key) = state.verify_fresh_key(*pid, &base, ctime, now)
            {
                live_keys.insert(fresh_key);
                if state.gpu_boosted.remove(&fresh_key) {
                    state.starvation_gpu_boosted.remove(&fresh_key);
                    let _ = set_gpu_priority(*pid, GpuSchedulingPriority::Normal);
                }
            }
            if want_gpu_high && state.gpu_boosted.contains(&key) {
                desired_gpu_boosted.insert(key);
            }
            continue;
        }

        // 2. Govern unfocused background desktop hogs (CPU EcoQoS + Low NT I/O + WDDM IDLE;
        //    no hard SetProcessAffinityMask on interactive apps so child processes never inherit pins)
        let is_focused_family = *pid == fg_pid
            || fg_gpu_pid == Some(*pid)
            || fg_exe.as_deref().is_some_and(|fg| fg == base);

        if is_focused_family {
            // Restore ONLY attributes that rustwind actually tracked as mutated (no `|| fg_changed` storm).
            state.restore_governed_key(key, topo);
        } else if !state.is_failed_backoff(&key, now) {
            let holds_gpu = vram_by_pid.contains_key(pid) || aggressive;
            let allow_ecore_pin = topo.is_hybrid && allow_hard_ecore_affinity_pin(&base);
            let need_any = !state.eco_throttled.contains(&key)
                || (allow_ecore_pin && !state.ecore_quarantined.contains(&key))
                || !state.io_throttled.contains(&key)
                || !state.page_throttled.contains(&key)
                || (holds_gpu && !state.gpu_demoted.contains(&key))
                || (ram_under_pressure
                    && state.last_ws_trim.get(&key).is_none_or(|t| {
                        now.duration_since(*t).as_secs() >= WORKING_SET_TRIM_COOLDOWN_SECS
                    }));

            if need_any {
                // Verify real live creation time immediately before mutating so PID reuse within
                // 5s can never insert a stale `(pid, old_ctime)` into tracking sets.
                let Some(fresh_key) = state.verify_fresh_key(*pid, &base, ctime, now) else {
                    continue;
                };
                key = fresh_key;
                live_keys.insert(key);
                if state.is_failed_backoff(&key, now) {
                    continue;
                }
                let need_eco = !state.eco_throttled.contains(&key);
                let need_ecore = allow_ecore_pin && !state.ecore_quarantined.contains(&key);
                let need_io = !state.io_throttled.contains(&key);
                let need_page = !state.page_throttled.contains(&key);
                let need_gpu = holds_gpu && !state.gpu_demoted.contains(&key);
                let need_ws = ram_under_pressure
                    && state.last_ws_trim.get(&key).is_none_or(|t| {
                        now.duration_since(*t).as_secs() >= WORKING_SET_TRIM_COOLDOWN_SECS
                    });
                if !(need_eco || need_ecore || need_io || need_page || need_gpu || need_ws) {
                    continue;
                }
                // Re-check live foreground PID right before mutating a hog to prevent mid-pass focus race (P1-2).
                if *pid == foreground_pid() {
                    state.restore_governed_key(key, topo);
                    continue;
                }
                let mut any_failed = false;
                if need_eco {
                    if set_process_eco_qos(*pid, true) {
                        state.eco_throttled.insert(key);
                    } else {
                        any_failed = true;
                    }
                }
                if !any_failed && need_ecore {
                    if set_process_affinity(*pid, topo.e_core_mask) {
                        state.ecore_quarantined.insert(key);
                    } else {
                        any_failed = true;
                    }
                }
                if !any_failed && need_io {
                    if set_process_io_priority(*pid, IoPriority::Low) {
                        state.io_throttled.insert(key);
                    } else {
                        any_failed = true;
                    }
                }
                if !any_failed && need_page {
                    if set_process_page_priority(*pid, PagePriority::VeryLow) {
                        state.page_throttled.insert(key);
                    } else {
                        any_failed = true;
                    }
                }
                if !any_failed && need_gpu {
                    if set_gpu_priority(*pid, GpuSchedulingPriority::Idle) {
                        state.gpu_boosted.remove(&key);
                        state.starvation_gpu_boosted.remove(&key);
                        state.gpu_demoted.insert(key);
                    } else {
                        any_failed = true;
                    }
                }
                if !any_failed && need_ws && trim_process_working_set(*pid) {
                    state.last_ws_trim.insert(key, now);
                }
                if any_failed {
                    state.failed_govern.insert(key, now);
                }
            }
        }
    }

    // 3. macOS App Nap / Wayland 2D Occlusion Eviction (paused automatically under anti-cheat):
    //    NEVER calls unconditional K32EmptyWorkingSet on minimize (prevents QLC NVMe pagefile thrashing).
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
                }
            }
        }
        state.occluded_since.retain(|h, _| active_occluded.contains(h));
    } else {
        state.occluded_since.clear();
    }

    // 4. Stage-B Legacy XAML Host Reaper (opt-in OFF by default, paused under anti-cheat):
    //    when explorer.exe = 0 and RustWin owns the shell, gently reap idle superseded stock Win11
    //    XAML hosts (StartMenu, SearchHost, ShellExperienceHost). Never touches dwm, TextInputHost, or user apps.
    let explorer_running = procs
        .iter()
        .any(|(_, _, n)| exe_basename_lower(n) == "explorer.exe");
    if cfg.reap_legacy_xaml
        && !anticheat_active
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
                "startmenuexperiencehost.exe"
                    | "searchhost.exe"
                    | "searchapp.exe"
                    | "shellexperiencehost.exe"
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
                                        | "searchapp.exe"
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

    // Restore to `NORMAL` and clear any `gpu_boosted` entry no longer desired in this pass
    // (covers starvation exit, focus change, hog-listed apps, removed `extra_compute`, and exited PIDs).
    state.reconcile_gpu_boosted(&desired_gpu_boosted, &live_pids);

    state.eco_throttled.retain(|k| live_keys.contains(k));
    state.gpu_demoted.retain(|k| live_keys.contains(k));
    state.starvation_gpu_demoted.retain(|k| state.gpu_demoted.contains(k));
    state.gpu_boosted.retain(|k| live_keys.contains(k));
    state.starvation_gpu_boosted.retain(|k| state.gpu_boosted.contains(k));
    state.pcore_shielded.retain(|k| live_keys.contains(k));
    state.pcore_affinity_pinned.retain(|k| live_keys.contains(k));
    state.ecore_quarantined.retain(|k| live_keys.contains(k));
    state.io_throttled.retain(|k| live_keys.contains(k));
    state.page_throttled.retain(|k| live_keys.contains(k));
    state.last_ws_trim.retain(|k, _| live_keys.contains(k));
    state.failed_govern.retain(|k, t| {
        live_keys.contains(k) && now.duration_since(*t).as_secs() < FAILED_GOVERN_BACKOFF_SECS
    });
    PAGE_THROTTLED_LIVE.store(state.page_throttled.len() as u64, Ordering::Relaxed);

    GovernorPassOutcome {
        fg_pid,
        fg_exe,
        anticheat_active,
        anticheat_paused_by,
        fg_is_gpu_game,
        stage_b_rustyfiles_active,
        build_process_seen,
        vram_starvation,
        fg_ui_boosted_pid,
    }
}

#[allow(clippy::too_many_arguments)]
fn format_telemetry_json(
    uptime_secs: u64,
    mode: &str,
    active_scene: &str,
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
    let gpu_power_json = thermals
        .power_w
        .map_or_else(|| "null".into(), |w| format!("{w:.1}"));
    let gpu_power_limit_json = thermals
        .power_limit_w
        .map_or_else(|| "null".into(), |w| format!("{w:.1}"));
    let gpu_gfx_mhz_json = thermals
        .gfx_mhz
        .map_or_else(|| "null".into(), |m| m.to_string());
    let gpu_mem_mhz_json = thermals
        .mem_mhz
        .map_or_else(|| "null".into(), |m| m.to_string());
    let gpu_pstate_json = thermals
        .pstate_label()
        .map_or_else(|| "null".into(), |p| format!("\"{p}\""));
    let commit_mem = nt_basis::query_commit_memory_status();
    let oom_guard_active = OOM_GUARD_ACTIVE.load(Ordering::Acquire);
    let oom_rescues_total = OOM_RESCUES_TOTAL.load(Ordering::Relaxed);
    let storage_guard_active = STORAGE_GUARD_ACTIVE.load(Ordering::Acquire);
    let disk_stall_ms = DISK_STALL_MS_LIVE.load(Ordering::Relaxed);
    let disk_io_clamped = DISK_IO_CLAMPED_LIVE.load(Ordering::Relaxed);
    let storage_pauses = STORAGE_PAUSES_TOTAL.load(Ordering::Relaxed);
    let dock_watchdog_restarts =
        dock_watchdog::DOCK_WATCHDOG_RESTARTS_TOTAL.load(Ordering::Relaxed);
    let dock_watchdog_rescues =
        dock_watchdog::DOCK_WATCHDOG_RESCUES_TOTAL.load(Ordering::Relaxed);

    format!(
        "{{\n  \"pid\": {},\n  \"timestamp_unix\": {now},\n  \"uptime_secs\": {uptime_secs},\n  \"mode\": \"{}\",\n  \"active_scene\": \"{active_scene}\",\n  \"vram_profile\": \"{profile}\",\n  \"active_desktop\": {active_desk},\n  \"foreground_pid\": {fg_pid},\n  \"hybrid_cpu\": {},\n  \"p_threads\": {},\n  \"e_threads\": {},\n  \"pcore_shielded_procs\": {},\n  \"ecore_quarantined_procs\": {},\n  \"io_throttled_procs\": {},\n  \"eco_throttled_procs\": {},\n  \"gpu_demoted_procs\": {},\n  \"gpu_boosted_procs\": {},\n  \"occluded_minimized_total\": {},\n  \"reaped_xaml_total\": {},\n  \"c_free_gb\": {c_free_gb:.2},\n  \"commit_pct\": {},\n  \"avail_commit_mib\": {},\n  \"oom_guard_active\": {oom_guard_active},\n  \"oom_rescues_total\": {oom_rescues_total},\n  \"disk_stall_ms\": {disk_stall_ms},\n  \"storage_guard_active\": {storage_guard_active},\n  \"disk_io_clamped_procs\": {disk_io_clamped},\n  \"storage_pauses_total\": {storage_pauses},\n  \"dock_watchdog_restarts_total\": {dock_watchdog_restarts},\n  \"dock_watchdog_rescues_total\": {dock_watchdog_rescues},\n  \"gpu_temp_c\": {gpu_temp_json},\n  \"gpu_util_pct\": {gpu_util_json},\n  \"gpu_power_w\": {gpu_power_json},\n  \"gpu_power_limit_w\": {gpu_power_limit_json},\n  \"gpu_gfx_mhz\": {gpu_gfx_mhz_json},\n  \"gpu_mem_mhz\": {gpu_mem_mhz_json},\n  \"gpu_pstate\": {gpu_pstate_json},\n  \"vram_adapter\": \"{}\",\n  \"vram_used_mib\": {},\n  \"vram_total_mib\": {},\n  \"vram_budget_mib\": {budget_mib},\n  \"vram_pct\": {},\n  \"desktop_vram_mib\": {:.1},\n  \"compositor_vram_mib\": {:.1},\n  \"shell_vram_mib\": {:.1},\n  \"compute_vram_mib\": {:.1},\n  \"active_leases\": [{}],\n  \"top_vram_procs\": {}\n}}\n",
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
        commit_mem.commit_load_pct,
        commit_mem.avail_commit_mib,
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

/// Decides whether the 5s daemon tick should refresh lightweight DXGI/PDH VRAM telemetry
/// and whether it should poll NVML thermals (never polling NVML on battery so Optimus dGPUs stay
/// asleep in `D3cold`, while still refreshing VRAM telemetry every 5s on battery).
fn should_sample_telemetry_on_tick(
    tick: u64,
    on_battery: bool,
    was_on_battery: bool,
) -> (bool, bool) {
    if on_battery {
        // Refresh lightweight DXGI/PDH VRAM snapshot every 5s tick on battery (skip NVML)
        (tick > 0 || !was_on_battery, false)
    } else if was_on_battery || (tick > 0 && tick.is_multiple_of(3)) {
        (true, true)
    } else {
        (false, false)
    }
}

fn generate_boot_epoch() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0u128, |d| d.as_nanos());
    let tick = unsafe { GetTickCount64() };
    let pid = u64::from(std::process::id());
    let mut z = (nanos as u64)
        ^ ((nanos >> 64) as u64).rotate_left(17)
        ^ tick.rotate_left(29)
        ^ pid.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    // SplitMix64 finalizer for uniform 64-bit boot epoch hex string
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^= z >> 31;
    format!("{z:016x}")
}

/// Cached daemon state served over `rustwin-os/1` `"os.snapshot"` in `<0.3 ms`
/// without EVER waking a sleeping laptop dGPU (`D3cold`) or running synchronous DXGI/NVML/PDH calls.
#[derive(Debug, Clone)]
struct CachedShellSnapshot {
    epoch: String,
    rev: u64,
    mode: String,
    gpu_used_mib: u64,
    gpu_total_mib: u64,
    gpu_free_mib: u64,
    gpu_temp_c: Option<i32>,
    gpu_power_w: Option<f32>,
    gpu_power_limit_w: Option<f32>,
    gpu_gfx_mhz: Option<u32>,
    gpu_mem_mhz: Option<u32>,
    gpu_pstate: Option<String>,
    sample_age_ms: u64,
    sampled_at: Instant,
    gpu_available: bool,
    leases_active: u32,
    yield_requested: bool,
    anti_cheat: bool,
    anti_cheat_paused_by: Option<String>,
    fullscreen: bool,
    battery: bool,
    pins_count: u32,
    active_scene: &'static str,
}

impl CachedShellSnapshot {
    fn new(epoch: String, mode: String, battery: bool) -> Self {
        Self {
            epoch,
            rev: 0,
            mode,
            gpu_used_mib: 0,
            gpu_total_mib: 0,
            gpu_free_mib: 0,
            gpu_temp_c: None,
            gpu_power_w: None,
            gpu_power_limit_w: None,
            gpu_gfx_mhz: None,
            gpu_mem_mhz: None,
            gpu_pstate: None,
            sample_age_ms: 0,
            sampled_at: Instant::now(),
            gpu_available: false,
            leases_active: 0,
            yield_requested: false,
            anti_cheat: false,
            anti_cheat_paused_by: None,
            fullscreen: false,
            battery,
            pins_count: 0,
            active_scene: "idle",
        }
    }

    fn to_json(&self) -> String {
        let age_ms = self
            .sampled_at
            .elapsed()
            .as_millis()
            .min(u64::MAX as u128) as u64;
        let reported_age = age_ms.max(self.sample_age_ms);
        let temp_json = self
            .gpu_temp_c
            .map_or_else(|| "null".to_string(), |t| t.to_string());
        let power_json = self
            .gpu_power_w
            .map_or_else(|| "null".to_string(), |w| format!("{w:.1}"));
        let limit_json = self
            .gpu_power_limit_w
            .map_or_else(|| "null".to_string(), |w| format!("{w:.1}"));
        let gfx_json = self
            .gpu_gfx_mhz
            .map_or_else(|| "null".to_string(), |m| m.to_string());
        let mem_json = self
            .gpu_mem_mhz
            .map_or_else(|| "null".to_string(), |m| m.to_string());
        let pstate_json = self
            .gpu_pstate
            .as_deref()
            .map_or_else(|| "null".to_string(), |p| format!("\"{}\"", json_escape(p)));
        let ac_paused_json = self
            .anti_cheat_paused_by
            .as_deref()
            .filter(|s| !s.is_empty())
            .map_or_else(|| "null".to_string(), |s| format!("\"{}\"", json_escape(s)));
        format!(
            "{{\"ok\":true,\"v\":1,\"protocol\":\"{}\",\"epoch\":\"{}\",\"rev\":{},\"mode\":\"{}\",\"gpu_used_mib\":{},\"gpu_total_mib\":{},\"gpu_free_mib\":{},\"gpu_temp_c\":{temp_json},\"gpu_power_w\":{power_json},\"gpu_power_limit_w\":{limit_json},\"gpu_gfx_mhz\":{gfx_json},\"gpu_mem_mhz\":{mem_json},\"gpu_pstate\":{pstate_json},\"sample_age_ms\":{reported_age},\"gpu_available\":{},\"leases_active\":{},\"yield_requested\":{},\"anti_cheat\":{},\"anti_cheat_paused_by\":{ac_paused_json},\"fullscreen\":{},\"battery\":{},\"pins_count\":{},\"active_scene\":\"{}\"}}",
            rustwin_vram::ipc::OS_PROTOCOL,
            json_escape(&self.epoch),
            self.rev,
            json_escape(&self.mode),
            self.gpu_used_mib,
            self.gpu_total_mib,
            self.gpu_free_mib,
            self.gpu_available,
            self.leases_active,
            self.yield_requested,
            self.anti_cheat,
            self.fullscreen,
            self.battery,
            self.pins_count,
            self.active_scene,
        )
    }
}

fn format_os_hello_json(epoch: &str) -> String {
    format!(
        "{{\"ok\":true,\"v\":1,\"protocol\":\"{}\",\"epoch\":\"{}\",\"caps\":[\"os.snapshot\",\"intent.resolve\",\"win.unpin_all\",\"gpu.lease.yield\",\"palette.snip\",\"hotkey.status\",\"night.status\",\"night.toggle\",\"drift.status\",\"drift.save_baseline\",\"autopilot.status\",\"autopilot.set\",\"profile.status\",\"profile.apply\",\"doctor.repair\",\"ram.emergency_rescue\",\"sys.set_dns\",\"sys.power_reboot\"],\"max_frame\":{}}}",
        rustwin_vram::ipc::OS_PROTOCOL,
        json_escape(epoch),
        rustwin_vram::ipc::MAX_IPC_MSG_BYTES,
    )
}

fn parse_comfort_night_toml(raw: &str) -> (bool, u32, u32) {
    let mut enabled = false;
    let mut strength = 45u32;
    for line in raw.lines() {
        let t = line.split('#').next().unwrap_or("").trim();
        if let Some((k, v)) = t.split_once('=') {
            let key = k.trim();
            let val = v.trim().trim_matches('"');
            match key {
                "night_enabled" => enabled = val.eq_ignore_ascii_case("true"),
                "night_strength" => {
                    if let Ok(n) = val.parse::<u32>() {
                        strength = n.min(100);
                    }
                }
                _ => {}
            }
        }
    }
    let kelvin = if enabled {
        rustwin_vram::paths::night_strength_to_kelvin(strength)
    } else {
        6500
    };
    (enabled, strength, kelvin)
}

pub(crate) fn read_comfort_night_state() -> (bool, u32, u32) {
    let mut best: Option<(Option<SystemTime>, String)> = None;
    for p in rustwin_vram::paths::comfort_config_candidates() {
        if !rustwin_vram::paths::has_no_reparse_in_chain(&p) {
            continue;
        }
        if let Ok(raw) = fs::read_to_string(&p) {
            let mt = fs::metadata(&p).and_then(|m| m.modified()).ok();
            let take = match &best {
                None => true,
                Some((prev_mt, _)) => match (prev_mt, mt) {
                    (Some(a), Some(b)) => b > *a,
                    (None, Some(_)) => true,
                    _ => false,
                },
            };
            if take {
                best = Some((mt, raw));
            }
        }
    }
    match best {
        Some((_, raw)) => parse_comfort_night_toml(&raw),
        None => (false, 45, 6500),
    }
}

fn format_night_status_json(enabled: bool, strength: u32, kelvin: u32, hdr_active: bool) -> String {
    format!(
        "{{\"ok\":true,\"enabled\":{enabled},\"strength\":{strength},\"kelvin\":{kelvin},\"hdr_active\":{hdr_active}}}"
    )
}

/// Returns an explicit JSON error when Windows HDR or ACM is active so the daemon Night Light
/// fallback NEVER calls `SetDeviceGammaRamp` and clobbers HDR displays.
fn night_light_hdr_block_json(
    hdr_active: bool,
    before_enabled: bool,
    before_strength: u32,
) -> Option<String> {
    if !hdr_active {
        return None;
    }
    let kelvin = if before_enabled {
        rustwin_vram::paths::night_strength_to_kelvin(before_strength)
    } else {
        6500
    };
    let err = "Night Light gamma LUT blocked by active Windows HDR or Auto Color Management (ACM)";
    Some(format!(
        "{{\"ok\":false,\"error\":\"{}\",\"enabled\":{before_enabled},\"strength\":{before_strength},\"kelvin\":{kelvin},\"hdr_active\":true}}",
        json_escape(err),
    ))
}

fn handle_night_toggle_ipc(osd_queue: &rustwin_vram::ipc::OsdRingQueue) -> String {
    let (before_enabled, before_strength, _) = read_comfort_night_state();
    let cli_exe = rustwin_vram::paths::sibling_exe("rustwin.exe");
    let hdr_active = rustwin_vram::os_native::is_hdr_or_acm_active();

    if cli_exe.is_file() {
        let launched = nt_basis::spawn_medium_integrity_wait_timeout(
            &cli_exe,
            &["night", "toggle"],
            true,
            10_000,
        );
        let (after_enabled, after_strength, after_kelvin) = read_comfort_night_state();
        if launched && after_enabled != before_enabled {
            let ru = rustwin_vram::paths::is_ui_russian();
            osd_queue.push(rustwin_vram::ipc::OsdEvent {
                title: if ru { "НОЧНОЙ СВЕТ".into() } else { "NIGHT LIGHT".into() },
                value: if after_enabled {
                    format!("{}% · {}K", after_strength, after_kelvin)
                } else if ru {
                    "ВЫКЛ · 6500K".into()
                } else {
                    "OFF · 6500K".into()
                },
                pct: if after_enabled { after_strength } else { 0 },
                tone: if after_enabled { "amber".into() } else { "cyan".into() },
            });
            return format_night_status_json(after_enabled, after_strength, after_kelvin, hdr_active);
        }
        let err = if hdr_active {
            "Night Light gamma LUT blocked by active Windows HDR or Auto Color Management (ACM)"
        } else if !launched {
            "Failed to launch rustwin.exe night toggle helper"
        } else {
            "Display driver rejected Night Light gamma ramp (check Windows HDR/ACM settings)"
        };
        return format!(
            "{{\"ok\":false,\"error\":\"{}\",\"enabled\":{after_enabled},\"strength\":{after_strength},\"kelvin\":{after_kelvin},\"hdr_active\":{hdr_active}}}",
            json_escape(err)
        );
    }

    // Fallback when rustwin.exe is unavailable: NEVER clobber active HDR/ACM monitors with SetDeviceGammaRamp!
    if let Some(blocked_json) = night_light_hdr_block_json(hdr_active, before_enabled, before_strength)
    {
        return blocked_json;
    }
    let next_enabled = !before_enabled;
    let next_strength = if before_strength == 0 { 45 } else { before_strength };
    let (applied, _) =
        rustwin_vram::os_native::apply_night_light_all_monitors(next_enabled, next_strength);
    if applied > 0 {
        let kelvin = if next_enabled {
            rustwin_vram::paths::night_strength_to_kelvin(next_strength)
        } else {
            6500
        };
        format_night_status_json(next_enabled, next_strength, kelvin, hdr_active)
    } else {
        let err = if hdr_active {
            "Night Light gamma LUT blocked by active Windows HDR or Auto Color Management (ACM)"
        } else {
            "SetDeviceGammaRamp rejected by display driver"
        };
        format!("{{\"ok\":false,\"error\":\"{}\",\"hdr_active\":{hdr_active}}}", json_escape(err))
    }
}

/// Panic-free UTF-8 char-boundary truncation capped strictly to `<= max_bytes`.
fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = 0usize;
    for (idx, ch) in s.char_indices() {
        let next = idx + ch.len_utf8();
        if next > max_bytes {
            break;
        }
        end = next;
    }
    s.get(..end).unwrap_or("")
}

fn intent_target_to_string(target: &rustwin_vram::intent::IntentTarget) -> String {
    use rustwin_vram::intent::{HardwareOp, IntentTarget};
    match target {
        IntentTarget::Uri(u) => u.clone(),
        IntentTarget::ControlPanel(c) => c.clone(),
        IntentTarget::Folder(p) => p.to_string_lossy().into_owned(),
        IntentTarget::RustwinCmd(args) => format!("rustwin:{}", args.join(" ")),
        IntentTarget::Hardware(op) => match op {
            HardwareOp::Volume => "hw:volume".into(),
            HardwareOp::Brightness => "hw:brightness".into(),
            HardwareOp::NightLight => "hw:night_light".into(),
            HardwareOp::MicMute => "hw:mic".into(),
            HardwareOp::Dnd => "hw:dnd".into(),
            HardwareOp::DesktopSwitch => "hw:desktop".into(),
            HardwareOp::LockWorkstation => "hw:lock".into(),
        },
    }
}

/// Deterministic T0-only intent resolution for `rustwin-os/1` `"intent.resolve"`:
/// caps query `<= 512` UTF-8 bytes and `max <= 6`, ZERO HTTP, ZERO execution.
fn format_intent_resolve_json(
    query: &str,
    max_items: usize,
    catalog: &[rustwin_vram::intent::IntentItem],
) -> String {
    let capped_q = truncate_utf8_bytes(query, 512).trim();
    let capped_max = max_items.min(6);
    let hits = if capped_q.is_empty() || capped_max == 0 {
        Vec::new()
    } else {
        rustwin_vram::intent::resolve_t0(capped_q, catalog, capped_max)
    };
    let items: Vec<String> = hits
        .into_iter()
        .map(|h| {
            let target = intent_target_to_string(&h.item.target);
            format!(
                "{{\"id\":\"{}\",\"label\":\"{}\",\"kind\":\"{}\",\"target\":\"{}\",\"score\":{}}}",
                json_escape(&h.item.id),
                json_escape(&h.item.title),
                json_escape(h.item.kind.as_str()),
                json_escape(&target),
                h.score,
            )
        })
        .collect();
    format!(
        "{{\"ok\":true,\"v\":1,\"protocol\":\"{}\",\"items\":[{}]}}",
        rustwin_vram::ipc::OS_PROTOCOL,
        items.join(","),
    )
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
        let cfg = read_effective_manifest_config(&dir);
        let state = GovernorState::default();
        let json = format_telemetry_json(
            0,
            &cfg.mode,
            "idle",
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
    if _instance_mutex.elevated {
        takeover_preexisting_medium_daemon();
    }
    let _ = fs::create_dir_all(&dir);
    rustwin_vram::crash_guard::install("rustwind");

    // Crash/kill/logoff safety:
    // 1. Recover any orphaned hidden virtual-desktop windows AND throttled processes left by a prior crash.
    // 2. Ensure zero stale top workarea margin across all monitors.
    // 3. Register panic hook + SetConsoleCtrlHandler + hidden WM_QUERYENDSESSION/WM_ENDSESSION window.
    let _ = rustwin_vram::os_native::release_top_workarea_all_monitors();
    nt_basis::notify_top_level_workarea_refresh();
    let _ = vdesk::recover_orphaned_windows_on_startup();
    storage_guard::recover_orphaned_paused_on_startup();
    recover_all_orphaned_governed_pids(&topo);
    let panic_topo = topo;
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        storage_guard::emergency_resume_all();
        unpin_all_global();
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
    let startup_cfg = read_effective_manifest_config(&dir);
    let mut wpn_stop: Option<Arc<AtomicBool>> = None;
    if startup_cfg.wpn_toast_monitor && startup_cfg.mode != "stock" {
        let s = Arc::new(AtomicBool::new(false));
        rustwin_vram::wpn_toast::spawn_wpn_toast_watcher(
            Arc::clone(&osd_queue),
            Arc::clone(&toast_stats),
            Arc::clone(&s),
        );
        wpn_stop = Some(s);
    }

    let mut tray_icon = Some(tray_icon::TrayIconGuard::spawn(&SHUTDOWN_REQUESTED));
    let fg_hook = fg_hook::FgHookGuard::spawn(topo.is_hybrid, topo.full_mask);
    let boot_epoch = generate_boot_epoch();
    let startup_battery = is_on_battery();
    let shell_snapshot = Arc::new(Mutex::new(CachedShellSnapshot::new(
        boot_epoch.clone(),
        startup_cfg.mode.clone(),
        startup_battery,
    )));
    let win_ops_state = Arc::new(win_ops::WinOpsState::default());
    let _ = GLOBAL_WIN_OPS.set(Arc::clone(&win_ops_state));
    let intent_catalog = Arc::new(rustwin_vram::intent::build_catalog());
    let pin_snap_ref = Arc::clone(&shell_snapshot);
    let on_pins_changed: Arc<dyn Fn(u32) + Send + Sync> = Arc::new(move |pins| {
        if let Ok(mut s) = pin_snap_ref.lock()
            && s.pins_count != pins
        {
            s.pins_count = pins;
            s.rev = s.rev.saturating_add(1);
        }
    });
    let panic_osd_ref = Arc::clone(&osd_queue);
    let on_panic_classic: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
        trigger_panic_classic_rescue(&panic_osd_ref);
    });
    let hotkey_guard = hotkey::HotkeyGuard::spawn(
        Arc::clone(&osd_queue),
        Arc::clone(&win_ops_state),
        &ANTICHEAT_ACTIVE_FLAG,
        on_pins_changed,
        on_panic_classic,
    );
    let lease_broker = Arc::new(rustwin_vram::gpu_lease::SharedLeaseBroker::new());
    let _ = GLOBAL_OSD_QUEUE.set(Arc::clone(&osd_queue));
    let _ = GLOBAL_LEASE_BROKER.set(Arc::clone(&lease_broker));
    let ipc_fg = Arc::clone(&fg_hook.shared);
    let ipc_osd = Arc::clone(&osd_queue);
    let ipc_toast_stats = Arc::clone(&toast_stats);
    let ipc_tray = Arc::clone(&tray_state);
    let ipc_kbd = Arc::clone(&kbd_ctrl);
    let ipc_hotkey = Arc::clone(&hotkey_guard);
    let ipc_leases = Arc::clone(&lease_broker);
    let ipc_epoch = boot_epoch.clone();
    let ipc_snapshot = Arc::clone(&shell_snapshot);
    let ipc_win_ops = Arc::clone(&win_ops_state);
    let ipc_intent_catalog = Arc::clone(&intent_catalog);
    let daemon_is_elevated = nt_basis::is_process_elevated();
    let ipc_manifest_dir = dir.clone();
    let ipc_manifest_cache = Mutex::new(ManifestCache::with_base_dir(&dir));
    rustwin_vram::ipc::spawn_ipc_server_with_caller(move |req, caller| {
        let read_ipc_cfg = || -> ManifestConfig {
            if let Ok(mut cache) = ipc_manifest_cache.lock() {
                let (cfg, changed) = cache.read(&ipc_manifest_dir);
                if changed {
                    MANIFEST_RELOAD_REQUESTED.store(true, Ordering::Release);
                }
                cfg
            } else {
                read_effective_manifest_config(&ipc_manifest_dir)
            }
        };
        let cmd = rustwin_vram::ipc::ipc_get_str(req, "cmd").unwrap_or_default();
        match cmd.as_str() {
            "ping" => {
                let cfg = read_ipc_cfg();
                let paused_by = current_anticheat_paused_by();
                format_daemon_status_json(
                    &cfg,
                    std::process::id(),
                    env!("CARGO_PKG_VERSION"),
                    daemon_is_elevated,
                    BAR_STOP_REQUESTED.load(Ordering::Acquire),
                    paused_by.as_deref(),
                    true,
                )
            }
            "status" | "daemon.status" => {
                let cfg = read_ipc_cfg();
                let paused_by = current_anticheat_paused_by();
                format_daemon_status_json(
                    &cfg,
                    std::process::id(),
                    env!("CARGO_PKG_VERSION"),
                    daemon_is_elevated,
                    BAR_STOP_REQUESTED.load(Ordering::Acquire),
                    paused_by.as_deref(),
                    false,
                )
            }
            "os.hello" => format_os_hello_json(&ipc_epoch),
            "os.snapshot" => match ipc_snapshot.lock() {
                Ok(mut snap) => {
                    snap.pins_count = ipc_win_ops.pinned_count();
                    snap.to_json()
                }
                Err(_) => "{\"ok\":false,\"error\":\"snapshot lock poisoned\"}".into(),
            },
            "intent.resolve" => {
                let query = rustwin_vram::ipc::ipc_get_str(req, "query").unwrap_or_default();
                let max_items = rustwin_vram::ipc::ipc_get_u32(req, "max")
                    .map_or(6usize, |m| (m as usize).min(6));
                format_intent_resolve_json(&query, max_items, &ipc_intent_catalog)
            }
            "palette.snip" => {
                let exe = rustwin_vram::paths::sibling_exe("rustwin-palette.exe");
                let ok = nt_basis::spawn_medium_integrity(&exe, &["--snip"], false);
                format!("{{\"ok\":{ok}}}")
            }
            "win.unpin_all" => {
                let unpinned = ipc_win_ops.unpin_all();
                if let Ok(mut snap) = ipc_snapshot.lock() {
                    snap.pins_count = ipc_win_ops.pinned_count();
                    snap.rev = snap.rev.saturating_add(1);
                }
                format!("{{\"ok\":true,\"unpinned\":{unpinned}}}")
            }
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
                if !read_ipc_cfg().wpn_toast_monitor {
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
            "kbd.bridge_close" => {
                let allowed = caller.elevated || kbd_hook::process_is_rustyfiles_dock(caller.pid);
                if !allowed {
                    "{\"ok\":false,\"error\":\"unauthorized\"}".to_string()
                } else {
                    let bridge_id = rustwin_vram::ipc::ipc_get_u32(req, "bridge_id").unwrap_or(0);
                    let closed = ipc_kbd.close_bridge_for_id(bridge_id);
                    format!("{{\"ok\":true,\"closed\":{closed}}}")
                }
            }
            "kbd.reload" => {
                let ac = ANTICHEAT_ACTIVE_FLAG.load(Ordering::Acquire);
                let c = read_ipc_cfg();
                let rf_pipe = if daemon_is_elevated && c.mode != "stock" && !ac && !c.intercept_alt_tab {
                    kbd_hook::cached_rf_switcher_bridge_pipe()
                } else {
                    None
                };
                ipc_kbd.sync_config_with_bridge(
                    c.intercept_alt_tab && !ac,
                    c.intercept_win_key && !ac,
                    rf_pipe,
                    c.mode == "stock" || ac,
                );
                ipc_kbd.status_json()
            }
            "hotkey.status" => ipc_hotkey.status_json(),
            "hotkey.reload" => {
                ipc_hotkey.reload();
                ipc_hotkey.status_json()
            }
            "night.status" => {
                let (en, st, k) = read_comfort_night_state();
                let hdr = rustwin_vram::os_native::is_hdr_or_acm_active();
                format_night_status_json(en, st, k, hdr)
            }
            "night.toggle" => handle_night_toggle_ipc(&ipc_osd),
            "drift.status" => rustwin_vram::drift::scan_drift().to_json(),
            "drift.save_baseline" => match rustwin_vram::drift::save_persistence_baseline() {
                Ok(n) => format!(
                    "{{\"ok\":true,\"saved_entries\":{n},\"path\":\"{}\"}}",
                    json_escape(
                        &rustwin_vram::drift::persistence_baseline_path()
                            .display()
                            .to_string()
                    )
                ),
                Err(e) => format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(&e)),
            },
            "autopilot.status" => {
                let enabled = read_ipc_cfg().gpu_lease_auto_yield;
                format_autopilot_status_json(enabled)
            }
            "autopilot.set" | "autopilot.on" | "autopilot.off" => {
                let target = match cmd.as_str() {
                    "autopilot.on" => Some(true),
                    "autopilot.off" => Some(false),
                    _ => rustwin_vram::ipc::ipc_get_bool(req, "enabled").or_else(|| {
                        rustwin_vram::ipc::ipc_get_str(req, "state").and_then(|s| {
                            match s.trim().to_ascii_lowercase().as_str() {
                                "on" | "true" | "1" => Some(true),
                                "off" | "false" | "0" => Some(false),
                                _ => None,
                            }
                        })
                    }),
                };
                let Some(enabled) = target else {
                    return "{\"ok\":false,\"error\":\"missing enabled bool (true|false)\"}".into();
                };
                if let Err(e) = rustwin_vram::policy::set_vram_autopilot_enabled(enabled) {
                    return format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(&e));
                }
                MANIFEST_RELOAD_REQUESTED.store(true, Ordering::Release);
                ipc_osd.push(rustwin_vram::ipc::OsdEvent {
                    title: "VRAM AUTOPILOT".into(),
                    value: if enabled {
                        "ON (auto-yield AI runtimes for games)".into()
                    } else {
                        "OFF".into()
                    },
                    pct: if enabled { 100 } else { 0 },
                    tone: if enabled { "green".into() } else { "amber".into() },
                });
                format_autopilot_status_json(enabled)
            }
            "profile.status" => {
                let id = rustwin_vram::profiles::read_active_workspace_profile();
                id.spec().to_json()
            }
            c if c == "profile.apply" || c.starts_with("profile.apply:") => {
                let name_opt = c
                    .strip_prefix("profile.apply:")
                    .map(str::to_string)
                    .or_else(|| rustwin_vram::ipc::ipc_get_str(req, "profile"))
                    .or_else(|| rustwin_vram::ipc::ipc_get_str(req, "name"))
                    .or_else(|| rustwin_vram::ipc::ipc_get_str(req, "id"));
                let Some(name) = name_opt else {
                    return "{\"ok\":false,\"error\":\"missing profile name (workstation|gaming|local-ai|focus)\"}".into();
                };
                let Some(id) = rustwin_vram::profiles::WorkspaceProfileId::parse(&name) else {
                    return format!(
                        "{{\"ok\":false,\"error\":\"unknown workspace profile: {}\"}}",
                        json_escape(&name)
                    );
                };
                match rustwin_vram::profiles::apply_workspace_profile(id) {
                    Ok(detail) => {
                        MANIFEST_RELOAD_REQUESTED.store(true, Ordering::Release);
                        let spec = id.spec();
                        ipc_osd.push(rustwin_vram::ipc::OsdEvent {
                            title: "WORKSPACE PROFILE".into(),
                            value: id.display_name(false).into(),
                            pct: 100,
                            tone: if spec.dnd { "amber".into() } else { "cyan".into() },
                        });
                        format!(
                            "{{\"ok\":true,\"profile\":\"{}\",\"os_mode\":\"{}\",\"power_plan\":\"{}\",\"dnd\":{},\"vram_autopilot\":{},\"protect_comm_media\":{},\"detail\":\"{}\"}}",
                            spec.id.as_str(),
                            spec.os_mode,
                            spec.power_plan,
                            spec.dnd,
                            spec.vram_autopilot,
                            spec.protect_comm_media,
                            json_escape(&detail),
                        )
                    }
                    Err(e) => format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(&e)),
                }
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
                            && read_ipc_cfg().mode != "stock"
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
                    let c = read_ipc_cfg();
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
                let c = read_ipc_cfg();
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
            "doctor.repair" => {
                if !is_authorized_privileged_ipc_caller(&caller, daemon_is_elevated) {
                    return "{\"ok\":false,\"error\":\"unauthorized_caller\"}".into();
                }
                let card = rustwin_vram::ipc::ipc_get_str(req, "card").unwrap_or_default();
                let Some(id) = rustwin_vram::doctor::DoctorCardId::parse(&card) else {
                    return format!(
                        "{{\"ok\":false,\"error\":\"unknown doctor card: {}\"}}",
                        json_escape(&card)
                    );
                };
                // A request cut off before `dry_run` must not turn a preview into a live repair.
                if !req.trim_end().ends_with('}') {
                    return "{\"ok\":false,\"error\":\"incomplete_request\"}".into();
                }
                let dry_run = match rustwin_vram::ipc::ipc_get_optional_bool(req, "dry_run") {
                    Ok(v) => v.unwrap_or(false),
                    Err(_) => {
                        return "{\"ok\":false,\"error\":\"malformed_dry_run (expected boolean)\"}"
                            .into();
                    }
                };
                if daemon_is_elevated
                    && !caller.elevated
                    && matches!(
                        id,
                        rustwin_vram::doctor::DoctorCardId::WslVmmem
                            | rustwin_vram::doctor::DoctorCardId::GamingFocus
                    )
                {
                    return "{\"ok\":false,\"error\":\"run_in_caller\",\"message\":\"Run this non-admin card in caller context\"}".into();
                }
                rustwin_vram::doctor::repair_card(id, dry_run).to_json()
            }
            "ram.emergency_rescue" => {
                if !is_authorized_privileged_ipc_caller(&caller, daemon_is_elevated) {
                    return "{\"ok\":false,\"error\":\"unauthorized_caller\"}".into();
                }
                let cfg = read_ipc_cfg();
                if cfg.mode.eq_ignore_ascii_case("stock") {
                    return "{\"ok\":false,\"error\":\"disabled_in_stock_mode\"}".into();
                }
                let now_u = rustwin_vram::gpu_lease::LeaseBroker::now_mono();
                let last_u = LAST_MANUAL_OOM_RESCUE_MONO.load(Ordering::Acquire);
                if let Err(retry_after) = check_manual_oom_cooldown(caller.elevated, now_u, last_u) {
                    return format!(
                        "{{\"ok\":false,\"error\":\"cooldown_active\",\"retry_after_secs\":{retry_after}}}"
                    );
                }
                if OOM_RESCUE_BUSY
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                    .is_err()
                {
                    return "{\"ok\":false,\"error\":\"rescue_in_progress\"}".into();
                }
                let _busy_guard = AtomicFlagClearGuard(&OOM_RESCUE_BUSY);
                if !caller.elevated {
                    LAST_MANUAL_OOM_RESCUE_MONO.store(now_u, Ordering::Release);
                }
                let live_mem = nt_basis::query_commit_memory_status();
                let stage = choose_manual_oom_stage(caller.elevated, &live_mem);
                let policy = OomRescuePolicy {
                    allow_standby_purge: true,
                    allow_ai_yield: true,
                };
                let res = run_emergency_ram_rescue(stage, policy, &ipc_leases, &ipc_osd, true);
                let stage_label = match stage {
                    OomGuardStage::Stage2Survival => "stage2",
                    OomGuardStage::Stage1Relief => "stage1",
                    OomGuardStage::Healthy => "healthy",
                };
                format!(
                    "{{\"ok\":true,\"stage\":\"{stage_label}\",\"freed_mib\":{},\"standby_purged_mib\":{},\"phys_gain_mib\":{},\"commit_gain_mib\":{},\"ram_pct\":{},\"commit_pct\":{},\"avail_commit_mib\":{},\"trimmed_procs\":{}}}",
                    res.freed_mib,
                    res.standby_purged_mib,
                    res.phys_gain_mib,
                    res.commit_gain_mib,
                    res.ram_pct,
                    res.commit_pct,
                    res.avail_commit_mib,
                    res.trimmed_procs,
                )
            }
            "sys.set_dns" => {
                if !is_authorized_privileged_ipc_caller(&caller, daemon_is_elevated) {
                    return "{\"ok\":false,\"error\":\"unauthorized_caller\"}".into();
                }
                handle_sys_set_dns_ipc(req, daemon_is_elevated)
            }
            "sys.power_reboot" => {
                if !is_authorized_privileged_ipc_caller(&caller, daemon_is_elevated) {
                    return "{\"ok\":false,\"error\":\"unauthorized_caller\"}".into();
                }
                if rustwin_vram::ipc::ipc_get_bool(req, "confirm") != Some(true) {
                    return "{\"ok\":false,\"error\":\"confirm:true required for sys.power_reboot\"}"
                        .into();
                }
                match rustwin_vram::os_native::execute_power_action(
                    rustwin_vram::os_native::PowerAction::Reboot,
                ) {
                    Ok(msg) => format!("{{\"ok\":true,\"message\":\"{}\"}}", json_escape(&msg)),
                    Err(e) => format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(&e)),
                }
            }
            "daemon.stop" => {
                // Security (P0-3): an unprivileged Medium-IL process must NOT be able to stop
                // the elevated OS Core Supervisor.
                if daemon_is_elevated && !caller.elevated {
                    "{\"ok\":false,\"error\":\"elevated_required\"}".into()
                } else {
                    request_shutdown();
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
    let mut last_oom_stage1: Option<Instant> = None;
    let mut last_oom_stage2: Option<Instant> = None;
    let mut last_auto_disk_clean: Option<Instant> = None;
    let mut last_starvation_osd: Option<Instant> = None;
    let mut clip = clip_watch::ClipWatcher::new();
    let cli_exe = rustwin_vram::paths::sibling_exe("rustwin.exe");
    let mut tick: u64 = 0;
    let mut cached_c = query_c_free_gb();
    let mut cached_fixed_used_pct = query_fixed_storage_used_pct();
    let mut cached_vram = collect_vram_snapshot();
    let mut last_vram_sampled_at = Instant::now();
    let mut cached_gpu_therm = if startup_battery {
        nvml::GpuThermals::default()
    } else {
        nvml::query_gpu_thermals()
    };
    let mut last_saved_governed: Vec<(u32, u64, u32)> = Vec::new();
    #[cfg(feature = "ai-ecosystem")]
    let mut mei_arbiter = rustwin_vram::mei_bridge::MeiLifecycleArbiter::default();

    let mut last_anticheat = false;
    let mut was_on_battery = startup_battery;
    let mut manifest_cache = ManifestCache::with_base_dir(&dir);
    let mut last_hotkey_sig = (
        startup_cfg.hotkeys_profile.clone(),
        startup_cfg.snip_annotate,
        startup_cfg.snip_ctrl_shift_s,
        startup_cfg.palette_hotkeys,
        startup_cfg.ai_ecosystem,
    );
    let mut last_look_sig = (
        startup_cfg.look_mode.clone(),
        startup_cfg.active_border,
        startup_cfg.stage_a_floating_wings,
    );
    let call_scene_active = spawn_call_scene_watcher(Arc::clone(&bg_stop));
    let mut auto_scenes = AutoSceneState::default();
    let mut telem_writer = storage_guard::AsyncTelemetryWriter::spawn();
    let mut storage_guard = storage_guard::StorageStallGuard::new();
    let mut dock_watchdog = dock_watchdog::StageADockWatchdog::new();
    loop {
        if MANIFEST_RELOAD_REQUESTED.swap(false, Ordering::AcqRel) {
            manifest_cache.invalidate();
        }
        let (cfg, _cfg_reloaded) = manifest_cache.read(&dir);
        let hotkey_sig = (
            cfg.hotkeys_profile.clone(),
            cfg.snip_annotate,
            cfg.snip_ctrl_shift_s,
            cfg.palette_hotkeys,
            cfg.ai_ecosystem,
        );
        if hotkey_sig != last_hotkey_sig {
            last_hotkey_sig = hotkey_sig;
            _keep_hotkeys.reload();
        }
        let look_sig = (
            cfg.look_mode.clone(),
            cfg.active_border,
            cfg.stage_a_floating_wings,
        );
        if look_sig != last_look_sig {
            last_look_sig = look_sig;
            notify_bar_look_changed(&cfg);
        }
        let want_wpn = cfg.wpn_toast_monitor && cfg.mode != "stock";
        if want_wpn && wpn_stop.is_none() {
            let s = Arc::new(AtomicBool::new(false));
            rustwin_vram::wpn_toast::spawn_wpn_toast_watcher(
                Arc::clone(&osd_queue),
                Arc::clone(&toast_stats),
                Arc::clone(&s),
            );
            wpn_stop = Some(s);
        } else if !want_wpn
            && let Some(s) = wpn_stop.take()
        {
            s.store(true, Ordering::Release);
        }
        let on_battery = is_on_battery();
        let _ = kbd_hook::refresh_explorer_shell_present();
        let rf_bridge_pipe = if daemon_is_elevated
            && cfg.mode != "stock"
            && !last_anticheat
            && !cfg.intercept_alt_tab
        {
            kbd_hook::poll_rf_switcher_bridge_1s()
        } else {
            None
        };
        kbd_ctrl.sync_config_with_bridge(
            cfg.intercept_alt_tab && !last_anticheat,
            cfg.intercept_win_key && !last_anticheat,
            rf_bridge_pipe,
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
        // Check lightweight `GlobalMemoryStatusEx` FIRST; only purge under true extreme OOM pressure
        // (`load_pct >= 94 && avail_mib < 1536 && mem.lists_available && mem.standby_mib >= 512`).
        if cfg.auto_standby_purge
            && cfg.mode != "stock"
            && !last_anticheat
            && tick > 0
            && tick.is_multiple_of(12)
            && nt_basis::is_process_elevated()
            && last_auto_standby_purge
                .is_none_or(|t| t.elapsed() >= Duration::from_secs(600))
        {
            let (load_pct, avail_mib, _) = nt_basis::query_global_memory_status();
            if is_extreme_oom_pressure(load_pct, avail_mib) {
                let mem = nt_basis::query_memory_lists();
                if should_purge_standby_now(load_pct, avail_mib, &mem)
                    && let Ok(res) = nt_basis::purge_standby_list(true)
                {
                    last_auto_standby_purge = Some(Instant::now());
                    STANDBY_PURGES_TOTAL.fetch_add(1, Ordering::Relaxed);
                    STANDBY_FREED_MIB_TOTAL.fetch_add(res.freed_mib, Ordering::Relaxed);
                }
            }
        }

        // Automatic 2-Stage Emergency OOM / Commit Survival Guard (prevents dwm.exe 0xc00001ad).
        // Zero OpenProcess calls while Healthy; also polled every ~2s inside the 1s sleep slices.
        step_automatic_oom_guard(
            &cfg,
            last_anticheat,
            &mut last_oom_stage1,
            &mut last_oom_stage2,
            &lease_broker,
            &osd_queue,
        );

        // On battery: skip NVML thermal polling so Optimus dGPUs stay asleep in D3cold AND reset
        // any active GPU-Starvation shield cleanly, while keeping lightweight DXGI/PDH VRAM
        // telemetry refreshed every 5s (instead of wiping the snapshot to empty/zero).
        if on_battery && (!was_on_battery || state.vram_starvation_active) {
            cached_gpu_therm = nvml::GpuThermals::default();
            state.reset_starvation_state();
        }
        let (sample_vram, sample_nvml) =
            should_sample_telemetry_on_tick(tick, on_battery, was_on_battery);
        if sample_vram {
            cached_vram = collect_vram_snapshot();
            last_vram_sampled_at = Instant::now();
        }
        if sample_nvml {
            cached_gpu_therm = nvml::query_gpu_thermals();
        }
        was_on_battery = on_battery;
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
            cached_fixed_used_pct = query_fixed_storage_used_pct();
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
            state.starvation_gpu_demoted.remove(&key);
            state.page_throttled.remove(&key);
        }

        let GovernorPassOutcome {
            fg_pid,
            fg_exe,
            anticheat_active,
            anticheat_paused_by,
            fg_is_gpu_game,
            stage_b_rustyfiles_active,
            build_process_seen,
            vram_starvation,
            fg_ui_boosted_pid,
        } = run_governor_pass(&mut state, &cfg, &cached_vram, &topo, on_battery);
        let active_scene = auto_scenes.step(
            &cfg.mode,
            build_process_seen,
            call_scene_active.load(Ordering::Acquire),
        );
        if should_emit_starvation_ui_boost_osd(
            vram_starvation,
            fg_ui_boosted_pid,
            &cfg.mode,
            anticheat_active,
            active_scene,
        ) && last_starvation_osd.is_none_or(|t| t.elapsed() >= Duration::from_secs(180))
        {
            last_starvation_osd = Some(Instant::now());
            osd_queue.push(rustwin_vram::ipc::OsdEvent {
                title: "GPU VRAM 90%+ · ANTI-STUTTER".into(),
                value: "UI -> GPU HIGH · фон -> BELOW_NORMAL".into(),
                pct: cached_vram.vram_pct().min(100),
                tone: "amber".into(),
            });
        }
        last_anticheat = anticheat_active;
        ANTICHEAT_ACTIVE_FLAG.store(anticheat_active, Ordering::Release);
        set_anticheat_paused_by(anticheat_paused_by.as_deref());

        // Sync live foreground 3D game state into the open `gpu-lease/1` broker; trigger loopback
        // Ollama/ComfyUI cooperative VRAM yield ONLY when opt-in `gpu_lease_auto_yield = true`.
        {
            if !on_battery && cfg.mode != "stock" && tick.is_multiple_of(12) {
                refresh_autopilot_active_runtimes_async();
            }
            let game_name = if fg_is_gpu_game { fg_exe.as_deref() } else { None };
            let now_u = rustwin_vram::gpu_lease::LeaseBroker::now_mono();
            let rising_yield = lease_broker
                .0
                .lock()
                .is_ok_and(|mut b| b.sync_foreground_game(game_name, now_u, !last_anticheat));
            let elevated_vram_for_game =
                fg_is_gpu_game && cached_vram.vram_pct() >= cfg.vram_threshold_pct;
            let cooldown_ok = now_u >= AUTOPILOT_NEXT_ELIGIBLE_MONO.load(Ordering::Acquire);
            if (rising_yield || elevated_vram_for_game)
                && cooldown_ok
                && cfg.gpu_lease_auto_yield
                && cfg.mode != "stock"
                && !on_battery
                && !last_anticheat
                && LEASE_YIELD_BUSY
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
            {
                AUTOPILOT_NEXT_ELIGIBLE_MONO
                    .store(now_u.saturating_add(AUTOPILOT_COOLDOWN_SECS), Ordering::Release);
                let osd_ref = Arc::clone(&osd_queue);
                let g_label = game_name.unwrap_or("3D Game").to_string();
                let spawned = std::thread::Builder::new()
                    .name("rustwind-gpu-lease-yield".into())
                    .spawn(move || {
                        let _guard = AtomicFlagClearGuard(&LEASE_YIELD_BUSY);
                        let actions = rustwin_vram::ai_adapters::yield_local_ai_runtimes(false);
                        let unloaded = actions.iter().filter(|a| a.ok && a.detail.contains("unloaded")).count();
                        let done_mono = rustwin_vram::gpu_lease::LeaseBroker::now_mono();
                        if unloaded > 0 {
                            AUTOPILOT_NEXT_ELIGIBLE_MONO.store(
                                done_mono.saturating_add(AUTOPILOT_COOLDOWN_SECS),
                                Ordering::Release,
                            );
                            AUTOPILOT_YIELDS_TOTAL.fetch_add(1, Ordering::Relaxed);
                            set_autopilot_last_game(&g_label);
                            osd_ref.push(rustwin_vram::ipc::OsdEvent {
                                title: "VRAM AUTOPILOT".into(),
                                value: format!("VRAM Autopilot: yielded AI runtimes for {g_label}"),
                                pct: 100,
                                tone: "amber".into(),
                            });
                        } else {
                            // No AI runtimes held VRAM -> back off to 60s to avoid pointless in-game retries.
                            AUTOPILOT_NEXT_ELIGIBLE_MONO.store(
                                done_mono.saturating_add(AUTOPILOT_EMPTY_BACKOFF_SECS),
                                Ordering::Release,
                            );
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
            state.starvation_gpu_demoted.remove(&key);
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
            if win_ops_state.pinned_count() > 0 {
                let _ = win_ops_state.unpin_all();
            }
            clip.sync_sequence_without_capture();
            supervise_top_bar(false, &mut bar_backoff);
        }

        // Update cached `rustwin-os/1` shell snapshot inside governor loop (ZERO DXGI/NVML wake in IPC!)
        {
            let (leases_active, yield_requested) = lease_broker
                .0
                .lock()
                .map(|b| {
                    let active = b.active_leases().len().min(u32::MAX as usize) as u32;
                    let y = fg_is_gpu_game || b.active_leases().iter().any(|l| l.yield_requested);
                    (active, y)
                })
                .unwrap_or((0, fg_is_gpu_game));
            let live_pins = win_ops_state.prune_dead_pins();
            let fullscreen = win_ops::is_foreground_fullscreen();
            let used_mib = cached_vram.used_mib();
            let total_mib = cached_vram.total_mib();
            let free_mib = total_mib.saturating_sub(used_mib);
            let temp_c = if on_battery {
                None
            } else {
                cached_gpu_therm.temp_c.and_then(|t| i32::try_from(t).ok())
            };
            let power_w = if on_battery { None } else { cached_gpu_therm.power_w };
            let power_limit_w = if on_battery { None } else { cached_gpu_therm.power_limit_w };
            let gfx_mhz = if on_battery { None } else { cached_gpu_therm.gfx_mhz };
            let mem_mhz = if on_battery { None } else { cached_gpu_therm.mem_mhz };
            let pstate = if on_battery { None } else { cached_gpu_therm.pstate_label() };
            let age_ms = last_vram_sampled_at
                .elapsed()
                .as_millis()
                .min(u64::MAX as u128) as u64;
            if let Ok(mut snap) = shell_snapshot.lock() {
                snap.rev = snap.rev.saturating_add(1);
                snap.mode = cfg.mode.clone();
                snap.gpu_used_mib = used_mib;
                snap.gpu_total_mib = total_mib;
                snap.gpu_free_mib = free_mib;
                snap.gpu_temp_c = temp_c;
                snap.gpu_power_w = power_w;
                snap.gpu_power_limit_w = power_limit_w;
                snap.gpu_gfx_mhz = gfx_mhz;
                snap.gpu_mem_mhz = mem_mhz;
                snap.gpu_pstate = pstate;
                snap.sample_age_ms = age_ms;
                snap.sampled_at = last_vram_sampled_at;
                snap.gpu_available = cached_vram.adapter.is_some();
                snap.leases_active = leases_active;
                snap.yield_requested = yield_requested;
                snap.anti_cheat = anticheat_active;
                snap.anti_cheat_paused_by = anticheat_paused_by;
                snap.fullscreen = fullscreen;
                snap.battery = on_battery;
                snap.pins_count = live_pins;
                snap.active_scene = active_scene;
            }
        }

        // Write telemetry every 15s (skip NVML thermal poll on battery to keep Optimus dGPU in D3cold)
        if tick == 0 || tick.is_multiple_of(3) {
            let gpu_therm = if on_battery {
                nvml::GpuThermals::default()
            } else {
                cached_gpu_therm
            };
            let json = format_telemetry_json(
                started.elapsed().as_secs(),
                &cfg.mode,
                active_scene,
                fg_pid,
                &state,
                &topo,
                cached_c,
                &cached_vram,
                gpu_therm,
            );
            telem_writer.submit(state_dir.clone(), json);
        }
        let last_disk_pressure = cached_c < 45.0 || cached_fixed_used_pct >= 85.0;

        // Single workarea authority: NEVER run workarea refit while Stage B `rustyfiles` shell is active.
        if cfg.mode != "stock" && !stage_b_rustyfiles_active {
            let _ = nt_basis::enforce_maximized_workarea_bounds(&mut max_refit_attempts);
        }

        // Sleep 5s in 1s slices (waking in < 1ms on WM_CLOSE / daemon.stop / WM_ENDSESSION via Condvar)
        // so graceful shutdown completes well inside rustwin-setup's 2.5s window while clipboard polls every 1s.
        let mut stop = false;
        for slice_idx in 0..5 {
            // Security: when elevated, ignore untrusted user-writable `data\rustwind.stop` file;
            // elevated callers stop cleanly via authorized IPC (`daemon.stop`), `WM_CLOSE`, or `WM_ENDSESSION`.
            let file_stop = !daemon_is_elevated && stop_file.exists();
            if file_stop || SHUTDOWN_REQUESTED.load(Ordering::SeqCst) {
                stop = true;
                break;
            }
            if MANIFEST_RELOAD_REQUESTED.load(Ordering::Acquire) {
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
            if wait_for_shutdown_or_timeout(Duration::from_secs(1)) {
                stop = true;
                break;
            }
            if daemon_is_elevated
                && cfg.mode != "stock"
                && !last_anticheat
                && !ANTICHEAT_ACTIVE_FLAG.load(Ordering::Acquire)
                && !MANIFEST_RELOAD_REQUESTED.load(Ordering::Acquire)
                && !cfg.intercept_alt_tab
            {
                let rf_pipe = kbd_hook::poll_rf_switcher_bridge_1s();
                kbd_ctrl.sync_config_with_bridge(
                    false,
                    cfg.intercept_win_key && !last_anticheat,
                    rf_pipe,
                    false,
                );
            }
            let cur_fg = foreground_pid();
            storage_guard.tick_resume_due(cur_fg);
            if slice_idx == 0 || slice_idx == 2 || slice_idx == 4 {
                let stall_ms = telem_writer.current_disk_stall_ms();
                let live_p = rustwin_vram::telemetry::list_processes_with_parent();
                let srep = storage_guard.step(&storage_guard::StorageStepInput {
                    enabled: cfg.mode != "stock" && !last_anticheat,
                    disk_stall_ms: stall_ms,
                    disk_high_pressure: last_disk_pressure,
                    fg_pid: cur_fg,
                    extra_protected: &cfg.extra_protected,
                    already_governed_io: &state.io_throttled,
                    procs: &live_p,
                });
                DISK_STALL_MS_LIVE.store(srep.disk_stall_ms, Ordering::Relaxed);
                STORAGE_GUARD_ACTIVE.store(srep.active, Ordering::Release);
                DISK_IO_CLAMPED_LIVE.store(srep.clamped_count as u64, Ordering::Relaxed);
                STORAGE_PAUSES_TOTAL.store(storage_guard.pauses_total, Ordering::Relaxed);
                if let Some((proc_name, stall)) = srep.paused_notice {
                    osd_queue.push(rustwin_vram::ipc::OsdEvent {
                        title: "NVME ANTI-FREEZE".into(),
                        value: format!(
                            "Paused {proc_name} 4s (disk stall {:.1}s)",
                            stall as f64 / 1000.0
                        ),
                        pct: 100,
                        tone: "amber".into(),
                    });
                }
                if slice_idx == 4 {
                    dock_watchdog.tick(
                        cfg.mode != "stock",
                        SHUTDOWN_REQUESTED.load(Ordering::Acquire),
                        started.elapsed().as_secs(),
                        &live_p,
                        &osd_queue,
                    );
                }
            }
            if slice_idx == 1 || slice_idx == 3 {
                step_automatic_oom_guard(
                    &cfg,
                    last_anticheat,
                    &mut last_oom_stage1,
                    &mut last_oom_stage2,
                    &lease_broker,
                    &osd_queue,
                );
            }
            if MANIFEST_RELOAD_REQUESTED.load(Ordering::Acquire) || manifest_cache.has_changed(&dir) {
                break;
            }
            if cfg.mode != "stock" && cfg.clipboard_history {
                clip.poll(&dir);
            } else {
                clip.sync_sequence_without_capture();
            }
        }
        if stop {
            storage_guard.release_all();
            telem_writer.shutdown();
            drop(tray_icon.take());
            if let Some(s) = wpn_stop.take() {
                s.store(true, Ordering::Release);
            }
            auto_scenes.reset();
            bg_stop.store(true, Ordering::Release);
            kbd_ctrl.shutdown();
            fg_hook.set_active(false);
            let _ = timer_guard.sync(false);
            TIMER_ACTIVE.store(false, Ordering::Release);
            let _ = win_ops_state.unpin_all();
            state.restore_all(&topo);
            rustwin_vram::journal::save_governed_pids(&[]);
            let _ = vdesk::restore_all_desktop_windows();
            if rustwin_vram::os_native::release_top_workarea_all_monitors() > 0 {
                nt_basis::notify_top_level_workarea_refresh();
            }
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
        assert!(!should_govern_when_background("Docker Desktop.exe"));
        assert!(!should_govern_when_background("com.docker.backend.exe"));
        assert!(!should_govern_when_background("wsl.exe"));
        assert!(!should_govern_when_background("audiodg.exe"));
        assert!(!should_govern_when_background("UnrealEditor.exe"));
        assert!(!should_govern_when_background("python.exe"));
        assert!(!should_govern_when_background("llama-server.exe"));
        assert!(!should_govern_when_background("rustyfiles.exe"));
        assert!(!should_govern_when_background("rustyfiles-shellguard.exe"));
        assert!(!should_govern_when_background("dwm.exe"));
        assert!(is_compute_app("llama-server.exe"));
        assert!(is_compute_app("UnrealEditor.exe"));
        assert!(!is_compute_app("brave.exe"));
    }

    #[test]
    fn compute_gpu_boost_yields_to_foreground_3d_game_and_gaming_mode() {
        let game_vram = 1024 * 1024 * 1024;
        assert!(is_foreground_gpu_game(4308, Some("dota2.exe"), game_vram, false, None));
        assert!(!is_foreground_gpu_game(13480, Some("python.exe"), game_vram, true, None));
        assert!(!is_foreground_gpu_game(1740, Some("dwm.exe"), game_vram, true, None));
        assert!(!is_foreground_gpu_game(1000, Some("brave.exe"), game_vram, true, None));
        assert!(!is_foreground_gpu_game(4308, Some("dota2.exe"), 64 * 1024 * 1024, true, None));

        // Non-game productivity/chat/browser/IDE/streaming/media/3D apps holding >= 256 MiB VRAM
        // MUST NEVER be classified as games (even fullscreen!) so VRAM Autopilot never falsely
        // unloads local AI models.
        for non_game in [
            "discord.exe",
            "code.exe",
            "codium.exe",
            "obs64.exe",
            "opera.exe",
            "chrome.exe",
            "msedge.exe",
            "brave.exe",
            "firefox.exe",
            "antigravity.exe",
            "vlc.exe",
            "mpv.exe",
            "blender.exe",
            "unrealeditor.exe",
            "ayugram.exe",
            "telegram.exe",
            "slack.exe",
            "teams.exe",
            "spotify.exe",
            "cursor.exe",
            "zed.exe",
            "devenv.exe",
        ] {
            assert!(
                !is_foreground_gpu_game(5000, Some(non_game), game_vram, true, None),
                "{non_game} holding 1 GiB VRAM must NEVER be classified as a game"
            );
        }

        // Unknown windowed app >= 256 MiB is NOT a game; unknown fullscreen or Steam-launched game IS
        assert!(!is_foreground_gpu_game(
            5001,
            Some("custom_cad_viewer.exe"),
            game_vram,
            false,
            Some("explorer.exe")
        ));
        assert!(is_foreground_gpu_game(
            5002,
            Some("my_indie_game.exe"),
            game_vram,
            true,
            Some("explorer.exe")
        ));
        assert!(is_foreground_gpu_game(
            5003,
            Some("my_indie_game.exe"),
            game_vram,
            false,
            Some("steam.exe")
        ));

        // Background compute gets GPU High when no 3D game is focused and VRAM is NOT starving
        assert!(should_boost_compute_gpu_high("compute", 13480, 9664, true, false, false));
        assert!(should_boost_compute_gpu_high("workstation", 13480, 9664, true, false, false));
        // Background compute yields GPU High -> Normal when a 3D game is focused or in gaming mode
        assert!(!should_boost_compute_gpu_high("compute", 13480, 4308, true, true, false));
        assert!(!should_boost_compute_gpu_high("gaming", 13480, 9664, true, false, false));
        // Anti-Stutter GPU-Starvation Shield: in `workstation` mode under adapter VRAM >= 90%
        // (hysteresis exit <= 82%), background compute NEVER holds GPU High and yields to BelowNormal
        // while foreground UI gets High!
        assert!(!should_boost_compute_gpu_high("workstation", 13480, 9664, true, false, true));
        assert!(should_demote_bg_compute_for_ui("workstation", 13480, 9664, true, true));
        assert!(!should_demote_bg_compute_for_ui("workstation", 13480, 13480, true, true));
        assert!(!should_demote_bg_compute_for_ui("compute", 13480, 9664, true, true));
        assert!(should_boost_compute_gpu_high("compute", 13480, 9664, true, false, true));
        assert!(should_boost_fg_ui_under_starvation(
            "workstation",
            8772,
            Some("antigravity.exe"),
            512 * 1024 * 1024,
            true,
            false,
            false
        ));
        assert!(!should_boost_fg_ui_under_starvation(
            "workstation",
            8772,
            Some("antigravity.exe"),
            512 * 1024 * 1024,
            true,
            true, // anti-cheat active -> never touch
            false
        ));
        assert!(!should_boost_fg_ui_under_starvation(
            "workstation",
            5664,
            Some("python.exe"),
            1024 * 1024 * 1024,
            true,
            false,
            false
        ));
        // Foreground compute app (e.g. UnrealEditor / Blender in focus) always keeps GPU High
        assert!(should_boost_compute_gpu_high("gaming", 13480, 13480, true, false, true));
        assert!(!should_boost_compute_gpu_high("compute", 13480, 9664, false, false, false));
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
        assert!(!default_cfg.reap_legacy_xaml, "reap_legacy_xaml must default to false");
        let enabled_cfg = parse_manifest_str("mode = \"workstation\"\nreap_legacy_xaml = true\n");
        assert!(enabled_cfg.reap_legacy_xaml);
        let disabled_cfg = parse_manifest_str("mode = \"workstation\"\nreap_legacy_xaml = false\n");
        assert!(!disabled_cfg.reap_legacy_xaml);
    }

    #[test]
    fn should_purge_standby_only_under_true_oom() {
        let healthy_with_big_standby = nt_basis::MemoryListSnapshot {
            total_phys_mib: 32768,
            avail_phys_mib: 18432,
            memory_load_pct: 44,
            lists_available: true,
            zero_mib: 128,
            free_mib: 256,
            standby_mib: 17920,
            modified_mib: 512,
        };
        // Never purge when 15-22 GB is available in Standby!
        assert!(!should_purge_standby_now(44, 18432, &healthy_with_big_standby));
        // Below 94% load -> never purge
        assert!(!should_purge_standby_now(93, 1024, &healthy_with_big_standby));
        // >= 1536 MiB available -> never purge
        assert!(!should_purge_standby_now(95, 1536, &healthy_with_big_standby));

        let low_standby = nt_basis::MemoryListSnapshot {
            lists_available: true,
            standby_mib: 256,
            ..nt_basis::MemoryListSnapshot::default()
        };
        assert!(!should_purge_standby_now(96, 1024, &low_standby));

        let no_lists = nt_basis::MemoryListSnapshot {
            lists_available: false,
            standby_mib: 2048,
            ..nt_basis::MemoryListSnapshot::default()
        };
        assert!(!should_purge_standby_now(96, 1024, &no_lists));

        let true_oom = nt_basis::MemoryListSnapshot {
            total_phys_mib: 32768,
            avail_phys_mib: 1024,
            memory_load_pct: 95,
            lists_available: true,
            zero_mib: 32,
            free_mib: 64,
            standby_mib: 1024,
            modified_mib: 256,
        };
        assert!(should_purge_standby_now(94, 1535, &true_oom));
        assert!(should_purge_standby_now(96, 512, &true_oom));
    }

    #[test]
    fn restore_governed_key_clears_all_tracked_sets_and_backoff_expires() {
        let mut st = GovernorState::default();
        let topo = HybridTopology {
            is_hybrid: false,
            p_threads: 8,
            e_threads: 0,
            p_core_mask: 0xFF,
            e_core_mask: 0xFF,
            full_mask: 0xFF,
        };
        // Use PID 0 (rejected safely by audited_open_process) to verify state cleanup without mutating live PIDs
        let key: ProcKey = (0, 12345);
        st.eco_throttled.insert(key);
        st.gpu_demoted.insert(key);
        st.ecore_quarantined.insert(key);
        st.io_throttled.insert(key);
        st.page_throttled.insert(key);
        assert!(st.has_governed_pid(0));
        assert!(st.is_governed_key(&key));

        st.restore_governed_key(key, &topo);
        assert!(!st.has_governed_pid(0));
        assert!(!st.is_governed_key(&key));

        let now = Instant::now();
        st.failed_govern.insert(key, now);
        assert!(st.is_failed_backoff(&key, now));
        const { assert!(WORKING_SET_TRIM_COOLDOWN_SECS >= 600); }
    }

    #[test]
    fn pid_ctime_denied_resets_on_exe_change_and_verify_refreshes_pid_reuse() {
        let mut st = GovernorState::default();
        let now = Instant::now();

        // 1. Access-denied PID is cached for the same exe within backoff TTL
        assert_eq!(st.cached_creation_time_with(4242, "ppl_app.exe", now, |_| None), None);
        let mut called_same_exe = false;
        assert_eq!(
            st.cached_creation_time_with(4242, "ppl_app.exe", now, |_| {
                called_same_exe = true;
                Some(999)
            }),
            None,
            "same exe must remain backed off within 300s TTL"
        );
        assert!(!called_same_exe);

        // 2. When the same PID is reused by a DIFFERENT exe, `pid_ctime_denied` MUST reset immediately
        assert_eq!(
            st.cached_creation_time_with(4242, "brave.exe", now, |_| Some(1001)),
            Some(1001)
        );
        assert!(!st.pid_ctime_denied.contains_key(&4242));

        // 3. Same-exe PID reuse within 5s: cached_creation_time returns old 1001, then
        //    verify_fresh_key_with detects new ctime 2002, refreshes cache, and prunes stale tracking.
        let stale_key: ProcKey = (4242, 1001);
        st.eco_throttled.insert(stale_key);
        st.gpu_demoted.insert(stale_key);
        st.ecore_quarantined.insert(stale_key);
        st.io_throttled.insert(stale_key);
        st.page_throttled.insert(stale_key);
        assert_eq!(
            st.cached_creation_time_with(4242, "brave.exe", now, |_| unreachable!()),
            Some(1001)
        );

        let fresh = st.verify_fresh_key_with(4242, "brave.exe", 1001, now, |_| Some(2002));
        assert_eq!(fresh, Some((4242, 2002)));
        assert!(!st.is_governed_key(&stale_key), "stale (pid, old_ctime) must be pruned on PID reuse");
        assert_eq!(
            st.cached_creation_time_with(4242, "brave.exe", now, |_| unreachable!()),
            Some(2002),
            "pid_ctime cache must now hold the fresh creation time"
        );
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
        assert!(!def.auto_ws_trim, "working-set trim must be opt-in OFF by default");
        assert!(!def.reap_legacy_xaml, "XAML host reaper must be opt-in OFF by default");
        assert_eq!(def.renderer_policy, "auto");

        let opt_in = parse_manifest_str(
            "mode = \"workstation\"\nrenderer_policy = \"Gpu\"\nclipboard_history = true\nwpn_toast_monitor = true\nhigh_res_timer = true\nauto_standby_purge = true\nauto_ws_trim = true\nauto_clean = true\n",
        );
        assert_eq!(opt_in.renderer_policy, "gpu");
        assert!(opt_in.clipboard_history);
        assert!(opt_in.wpn_toast_monitor);
        assert!(opt_in.high_res_timer);
        assert!(opt_in.auto_standby_purge);
        assert!(opt_in.auto_ws_trim);
        assert!(opt_in.auto_clean);

        let custom_lists = parse_manifest_str(
            "mode = \"compute\"\nextra_hogs = \"Notion.exe, Obsidian.exe, bad/path.exe\"\nextra_compute = \"MyTrainer.exe\"\nextra_protected = \"Antigravity.exe\"\n",
        );
        assert_eq!(custom_lists.extra_hogs, vec!["notion.exe", "obsidian.exe"]);
        assert_eq!(custom_lists.extra_compute, vec!["mytrainer.exe"]);
        assert_eq!(custom_lists.extra_protected, vec!["antigravity.exe"]);
    }

    #[test]
    fn rustwin_os_v1_hello_and_snapshot_json_match_contract() {
        let epoch = generate_boot_epoch();
        assert_eq!(epoch.len(), 16);
        assert!(epoch.bytes().all(|b| b.is_ascii_hexdigit()));

        let hello = format_os_hello_json(&epoch);
        assert_eq!(rustwin_vram::ipc::ipc_get_bool(&hello, "ok"), Some(true));
        assert_eq!(rustwin_vram::ipc::ipc_get_u32(&hello, "v"), Some(1));
        assert_eq!(
            rustwin_vram::ipc::ipc_get_str(&hello, "protocol").as_deref(),
            Some("rustwin-os/1")
        );
        assert_eq!(
            rustwin_vram::ipc::ipc_get_str(&hello, "epoch").as_deref(),
            Some(epoch.as_str())
        );
        assert_eq!(rustwin_vram::ipc::ipc_get_u32(&hello, "max_frame"), Some(16384));
        assert!(hello.contains("\"os.snapshot\""));
        assert!(hello.contains("\"intent.resolve\""));
        assert!(hello.contains("\"win.unpin_all\""));
        assert!(hello.contains("\"gpu.lease.yield\""));

        let mut snap = CachedShellSnapshot::new(epoch.clone(), "workstation".into(), false);
        snap.rev = 7;
        snap.gpu_used_mib = 2048;
        snap.gpu_total_mib = 16384;
        snap.gpu_free_mib = 14336;
        snap.gpu_temp_c = Some(54);
        snap.gpu_power_w = Some(42.5);
        snap.gpu_power_limit_w = Some(180.0);
        snap.gpu_gfx_mhz = Some(2520);
        snap.gpu_mem_mhz = Some(14001);
        snap.gpu_pstate = Some("P0".into());
        snap.gpu_available = true;
        snap.leases_active = 2;
        snap.yield_requested = true;
        snap.anti_cheat = false;
        snap.fullscreen = false;
        snap.pins_count = 3;
        let json = snap.to_json();
        assert_eq!(rustwin_vram::ipc::ipc_get_bool(&json, "ok"), Some(true));
        assert_eq!(rustwin_vram::ipc::ipc_get_u32(&json, "v"), Some(1));
        assert_eq!(
            rustwin_vram::ipc::ipc_get_str(&json, "protocol").as_deref(),
            Some("rustwin-os/1")
        );
        assert_eq!(rustwin_vram::ipc::ipc_get_u64(&json, "rev"), Some(7));
        assert_eq!(rustwin_vram::ipc::ipc_get_u64(&json, "gpu_used_mib"), Some(2048));
        assert_eq!(rustwin_vram::ipc::ipc_get_u64(&json, "gpu_total_mib"), Some(16384));
        assert_eq!(rustwin_vram::ipc::ipc_get_u64(&json, "gpu_free_mib"), Some(14336));
        assert_eq!(rustwin_vram::ipc::ipc_get_u32(&json, "gpu_temp_c"), Some(54));
        assert!(json.contains("\"gpu_power_w\":42.5"));
        assert!(json.contains("\"gpu_power_limit_w\":180.0"));
        assert_eq!(rustwin_vram::ipc::ipc_get_u32(&json, "gpu_gfx_mhz"), Some(2520));
        assert_eq!(rustwin_vram::ipc::ipc_get_u32(&json, "gpu_mem_mhz"), Some(14001));
        assert_eq!(
            rustwin_vram::ipc::ipc_get_str(&json, "gpu_pstate").as_deref(),
            Some("P0")
        );
        assert_eq!(rustwin_vram::ipc::ipc_get_bool(&json, "gpu_available"), Some(true));
        assert_eq!(rustwin_vram::ipc::ipc_get_u32(&json, "leases_active"), Some(2));
        assert_eq!(rustwin_vram::ipc::ipc_get_bool(&json, "yield_requested"), Some(true));
        assert_eq!(rustwin_vram::ipc::ipc_get_bool(&json, "anti_cheat"), Some(false));
        assert_eq!(rustwin_vram::ipc::ipc_get_bool(&json, "fullscreen"), Some(false));
        assert_eq!(rustwin_vram::ipc::ipc_get_bool(&json, "battery"), Some(false));
        assert_eq!(rustwin_vram::ipc::ipc_get_u32(&json, "pins_count"), Some(3));
        assert_eq!(
            rustwin_vram::ipc::ipc_get_str(&json, "active_scene").as_deref(),
            Some("idle")
        );

        // Null gpu_temp_c on battery / no NVML and active_scene propagation
        snap.gpu_temp_c = None;
        snap.battery = true;
        snap.active_scene = "build";
        let build_json = snap.to_json();
        assert!(build_json.contains("\"gpu_temp_c\":null"));
        assert_eq!(
            rustwin_vram::ipc::ipc_get_str(&build_json, "active_scene").as_deref(),
            Some("build")
        );
    }

    #[test]
    fn intent_resolve_t0_is_panic_free_and_respects_caps() {
        // Multi-byte UTF-8 boundary truncation must never panic
        let cyr = "громкость ".repeat(80); // > 512 bytes of 2-byte UTF-8
        let truncated = truncate_utf8_bytes(&cyr, 512);
        assert!(truncated.len() <= 512);
        assert!(std::str::from_utf8(truncated.as_bytes()).is_ok());

        let catalog = rustwin_vram::intent::build_catalog();
        let resp = format_intent_resolve_json("volume", 99, &catalog);
        assert_eq!(rustwin_vram::ipc::ipc_get_bool(&resp, "ok"), Some(true));
        assert_eq!(rustwin_vram::ipc::ipc_get_u32(&resp, "v"), Some(1));
        assert_eq!(
            rustwin_vram::ipc::ipc_get_str(&resp, "protocol").as_deref(),
            Some("rustwin-os/1")
        );
        assert!(resp.contains("\"id\":\"hw.volume\""));
        assert!(resp.contains("\"target\":\"hw:volume\""));
        // Even with max=99, strictly capped at <= 6 items
        assert!(resp.matches("\"score\":").count() <= 6);

        // Empty query returns empty items cleanly
        let empty = format_intent_resolve_json("   ", 6, &catalog);
        assert!(empty.contains("\"items\":[]"));
    }

    #[test]
    fn comfort_night_parser_and_workstation_comm_media_exemption() {
        let (en, st, k) = parse_comfort_night_toml("night_enabled = true\nnight_strength = 60\n");
        assert!(en);
        assert_eq!(st, 60);
        assert_eq!(k, 4400);

        let (off, st2, k2) = parse_comfort_night_toml("night_enabled = false\nnight_strength = 60\n");
        assert!(!off);
        assert_eq!(st2, 60);
        assert_eq!(k2, 6500);

        let j = format_night_status_json(true, 60, 4400, false);
        let parsed = rustwin_vram::ipc::parse_night_status_response(&j).expect("parse night json");
        assert!(parsed.enabled && parsed.strength == 60 && parsed.kelvin == 4400 && !parsed.hdr_active);

        // Normal workstation mode does NOT throttle Discord/Telegram/Spotify/Teams
        assert!(!should_govern_when_background_for_pressure("discord.exe", false));
        assert!(!should_govern_when_background_for_pressure("telegram.exe", false));
        assert!(!should_govern_when_background_for_pressure("ayugram.exe", false));
        assert!(!should_govern_when_background_for_pressure("spotify.exe", false));
        assert!(!should_govern_when_background_for_pressure("teams.exe", false));
        assert!(!should_govern_when_background_for_pressure("ms-teams.exe", false));
        // Heavy pressure (gaming / compute / VRAM pressure) governs them normally
        assert!(should_govern_when_background_for_pressure("discord.exe", true));
        assert!(should_govern_when_background_for_pressure("spotify.exe", true));
    }

    #[test]
    fn manifest_look_mode_classic_forces_off_and_full_enables_wings_and_border() {
        // Default (unset look_mode) preserves existing behavior
        let def = parse_manifest_str("mode = \"workstation\"\n");
        assert_eq!(def.look_mode, None);
        assert!(!def.stage_a_floating_wings);
        assert!(def.active_border);

        // Classic FORCES floating wings & active border OFF even when explicitly true
        let classic = parse_manifest_str(
            "mode = \"workstation\"\nlook_mode = \"classic\"\nstage_a_floating_wings = true\nactive_border = true\n",
        );
        assert_eq!(classic.look_mode.as_deref(), Some("classic"));
        assert!(!classic.stage_a_floating_wings);
        assert!(!classic.active_border);

        // Full turns floating wings & active border ON by default
        let full = parse_manifest_str("mode = \"workstation\"\nlook_mode = \"full\"\n");
        assert_eq!(full.look_mode.as_deref(), Some("full"));
        assert!(full.stage_a_floating_wings);
        assert!(full.active_border);

        // Full respects explicit false overrides
        let full_override = parse_manifest_str(
            "look_mode = \"full\"\nstage_a_floating_wings = false\nactive_border = false\n",
        );
        assert_eq!(full_override.look_mode.as_deref(), Some("full"));
        assert!(!full_override.stage_a_floating_wings);
        assert!(!full_override.active_border);
    }

    #[test]
    fn hybrid_look_mode_enables_wings_and_border_propagates_overlay_and_ping_json() {
        let hybrid = parse_manifest_str("mode = \"workstation\"\nlook_mode = \"hybrid\"\n");
        assert_eq!(hybrid.look_mode.as_deref(), Some("hybrid"));
        assert!(hybrid.stage_a_floating_wings);
        assert!(hybrid.active_border);

        // Explicit false overrides remain respected in hybrid mode
        let hybrid_override = parse_manifest_str(
            "look_mode = \"hybrid\"\nstage_a_floating_wings = false\nactive_border = false\n",
        );
        assert_eq!(hybrid_override.look_mode.as_deref(), Some("hybrid"));
        assert!(!hybrid_override.stage_a_floating_wings);
        assert!(!hybrid_override.active_border);

        // Overlay from classic machine baseline -> per-user hybrid enables wings & border
        let mut overlaid = parse_manifest_str("mode = \"workstation\"\nlook_mode = \"classic\"\n");
        assert!(!overlaid.stage_a_floating_wings);
        assert!(!overlaid.active_border);
        overlay_user_manifest_str(&mut overlaid, "look_mode = \"hybrid\"\n");
        assert_eq!(overlaid.look_mode.as_deref(), Some("hybrid"));
        assert!(overlaid.stage_a_floating_wings);
        assert!(overlaid.active_border);

        // Ping JSON surfaces `"look_mode":"hybrid"` and `"active_border":true`
        let ping = format_daemon_status_json(
            &overlaid,
            1337,
            env!("CARGO_PKG_VERSION"),
            false,
            false,
            None,
            true,
        );
        assert_eq!(
            rustwin_vram::ipc::ipc_get_str(&ping, "look_mode").as_deref(),
            Some("hybrid")
        );
        assert!(ping.contains("\"active_border\":true"));

        // Panic rescue cleanly reverts hybrid back to classic
        let rescued = rewrite_manifest_for_classic_look("mode = \"workstation\"\nlook_mode = \"hybrid\"\n");
        let parsed_rescued = parse_manifest_str(&rescued);
        assert_eq!(parsed_rescued.look_mode.as_deref(), Some("classic"));
        assert!(!parsed_rescued.stage_a_floating_wings);
        assert!(!parsed_rescued.active_border);
    }

    #[test]
    fn panic_classic_rewrite_sets_classic_keys_before_sections_and_preserves_other_keys() {
        let original = "\
# RustWin OS Declarative State Manifest
mode = \"compute\"
look_mode = \"full\"
top_bar = true
hotkeys_profile = \"safe\"

[ai]
endpoint = \"http://127.0.0.1:8780\"
";
        let rewritten = rewrite_manifest_for_classic_look(original);
        let parsed = parse_manifest_str(&rewritten);
        assert_eq!(parsed.mode, "compute");
        assert!(parsed.top_bar);
        assert_eq!(parsed.look_mode.as_deref(), Some("classic"));
        assert!(!parsed.stage_a_floating_wings);
        assert!(!parsed.active_border);
        assert!(rewritten.contains("hotkeys_profile = \"safe\""));
        assert!(rewritten.contains("[ai]\nendpoint = \"http://127.0.0.1:8780\""));
        let ai_pos = rewritten.find("[ai]").expect("[ai] preserved");
        let look_pos = rewritten
            .find("look_mode = \"classic\"")
            .expect("look_mode present");
        let border_pos = rewritten
            .find("active_border = false")
            .expect("active_border present");
        let wings_pos = rewritten
            .find("stage_a_floating_wings = false")
            .expect("stage_a_floating_wings present");
        assert!(look_pos < ai_pos && border_pos < ai_pos && wings_pos < ai_pos);
        assert_eq!(
            PANIC_CLASSIC_TOAST,
            "ПРИВЫЧНЫЙ WINDOWS ВОССТАНОВЛЕН (Ctrl+Win+Esc)"
        );
    }

    #[test]
    fn detect_build_scene_from_names_matches_compilers_and_ignores_unrelated() {
        assert!(detect_build_scene_from_names(["explorer.exe", "cl.exe"]));
        assert!(detect_build_scene_from_names([r"C:\Program Files\MSVC\CL.EXE"]));
        assert!(detect_build_scene_from_names(["rustc.exe"]));
        assert!(detect_build_scene_from_names(["cargo.exe"]));
        assert!(detect_build_scene_from_names(["MSBuild.exe"]));
        assert!(detect_build_scene_from_names(["ninja.exe"]));
        assert!(detect_build_scene_from_names(["cmake.exe"]));
        assert!(detect_build_scene_from_names(["lld-link.exe"]));
        assert!(detect_build_scene_from_names(["UnrealBuildTool.exe"]));

        // Idle & unrelated processes (including substring lookalikes like claude.exe) must NOT trigger
        assert!(!detect_build_scene_from_names::<[&str; 0], &str>([]));
        assert!(!detect_build_scene_from_names([
            "explorer.exe",
            "code.exe",
            "claude.exe",
            "brave.exe",
            "rustwind.exe",
            "rustwin-bar.exe",
            "notepad.exe",
        ]));
    }

    #[test]
    fn auto_scene_priority_and_mic_call_detection_respect_stale_hints() {
        use rustwin_vram::privacy_ports::{PrivacyAccessEntry, PrivacyDevice, PrivacySnapshot};

        assert_eq!(resolve_active_scene(true, true), "build");
        assert_eq!(resolve_active_scene(true, false), "build");
        assert_eq!(resolve_active_scene(false, true), "call");
        assert_eq!(resolve_active_scene(false, false), "idle");

        // Stale mic hint or webcam-only entry must NOT activate call scene
        let stale_and_cam = PrivacySnapshot {
            mic_global_allowed: Some(true),
            cam_global_allowed: Some(true),
            entries: vec![
                PrivacyAccessEntry {
                    device: PrivacyDevice::Microphone,
                    app_key: "NonPackaged\\discord.exe".into(),
                    display_name: "discord.exe".into(),
                    full_path_or_id: "discord.exe".into(),
                    non_packaged: true,
                    allowed: Some(true),
                    active_now: true,
                    stale_active_hint: true,
                    last_used_unix_secs: Some(1_000_000),
                },
                PrivacyAccessEntry {
                    device: PrivacyDevice::Webcam,
                    app_key: "NonPackaged\\obs64.exe".into(),
                    display_name: "obs64.exe".into(),
                    full_path_or_id: "obs64.exe".into(),
                    non_packaged: true,
                    allowed: Some(true),
                    active_now: true,
                    stale_active_hint: false,
                    last_used_unix_secs: Some(1_700_000_000),
                },
            ],
        };
        assert!(!has_active_mic_call(&stale_and_cam));

        let live_mic = PrivacySnapshot {
            mic_global_allowed: Some(true),
            cam_global_allowed: Some(true),
            entries: vec![PrivacyAccessEntry {
                device: PrivacyDevice::Microphone,
                app_key: "NonPackaged\\teams.exe".into(),
                display_name: "teams.exe".into(),
                full_path_or_id: "teams.exe".into(),
                non_packaged: true,
                allowed: Some(true),
                active_now: true,
                stale_active_hint: false,
                last_used_unix_secs: Some(1_700_000_000),
            }],
        };
        assert!(has_active_mic_call(&live_mic));

        // Verify AutoSceneState debounce (>= 2 build ticks), AwakeGuard lifecycle, and stock reset
        let mut scenes = AutoSceneState::default();
        assert_eq!(scenes.active_scene, "idle");
        // Tick 1: single transient build process does not trigger yet (< 2 ticks)
        assert_eq!(scenes.step("workstation", true, false), "idle");
        assert!(scenes.build_awake_guard.is_none());
        // Tick 2: sustained build activates "build" scene and acquires keep_display=false AwakeGuard
        assert_eq!(scenes.step("workstation", true, false), "build");
        let guard = scenes
            .build_awake_guard
            .as_ref()
            .expect("build scene should acquire AwakeGuard on tick 2");
        assert!(!guard.keep_display());
        // Tick 3: build takes precedence over active mic call
        assert_eq!(scenes.step("workstation", true, true), "build");
        assert!(scenes.build_awake_guard.is_some());
        // Tick 4: build ends -> drops AwakeGuard cleanly and falls back to active mic "call"
        assert_eq!(scenes.step("workstation", false, true), "call");
        assert!(scenes.build_awake_guard.is_none());
        // Tick 5: stock mode resets to idle with no AwakeGuard
        assert_eq!(scenes.step("stock", true, true), "idle");
        assert!(scenes.build_awake_guard.is_none());
    }

    fn make_discrete_vram_snapshot(used_mib: u64, total_mib: u64, budget_mib: u64) -> VramSnapshot {
        VramSnapshot {
            adapter: Some(rustwin_vram::telemetry::AdapterSummary {
                name: "Test Discrete GPU 16GB".into(),
                luid_high: 0,
                luid_low: 1,
                dedicated_total_mib: total_mib,
                wddm_budget_mib: budget_mib,
                available_for_reservation_mib: budget_mib / 2,
                has_warp_adapter: false,
                hardware_adapter_count: 1,
            }),
            adapter_dedicated_bytes: used_mib * 1024 * 1024,
            desktop_local_bytes: 0,
            compositor_local_bytes: 0,
            shell_local_bytes: 0,
            compute_local_bytes: 0,
            other_local_bytes: 0,
            processes: Vec::new(),
            active_leases: Vec::new(),
            gpu_owners: Vec::new(),
        }
    }

    #[test]
    fn resolve_foreground_gpu_pid_selects_chromium_gpu_child_over_zero_mib_window_pid() {
        let fg_window_pid = 8772;
        let gpu_child_pid = 9100;
        let renderer_child_pid = 9104;
        let unrelated_pid = 12000;

        let mut proc_vram: HashMap<u32, u64> = HashMap::new();
        proc_vram.insert(fg_window_pid, 0);
        proc_vram.insert(gpu_child_pid, 759 * 1024 * 1024);
        proc_vram.insert(renderer_child_pid, 64 * 1024 * 1024);
        proc_vram.insert(unrelated_pid, 4096 * 1024 * 1024);

        let mut parent_map: HashMap<u32, u32> = HashMap::new();
        parent_map.insert(fg_window_pid, 5000); // explorer.exe
        parent_map.insert(gpu_child_pid, fg_window_pid);
        parent_map.insert(renderer_child_pid, fg_window_pid);
        parent_map.insert(unrelated_pid, 5000); // sibling under explorer.exe — must NEVER be picked!

        assert_eq!(
            resolve_foreground_gpu_pid(fg_window_pid, &proc_vram, &parent_map),
            Some(gpu_child_pid),
            "0-MiB Electron/Chromium window PID must resolve to its 759 MiB GPU child PID"
        );

        // If fg_pid itself holds VRAM > 0, return fg_pid directly
        proc_vram.insert(fg_window_pid, 128 * 1024 * 1024);
        assert_eq!(
            resolve_foreground_gpu_pid(fg_window_pid, &proc_vram, &parent_map),
            Some(fg_window_pid)
        );

        // Bounded depth (<= 3 hops for WebView2) and > 3 hops cutoff + cycle safety
        let mut deep_vram: HashMap<u32, u64> = HashMap::new();
        deep_vram.insert(200, 0);
        deep_vram.insert(201, 0);
        deep_vram.insert(202, 0);
        deep_vram.insert(203, 250 * 1024 * 1024); // depth 3 -> reachable
        deep_vram.insert(204, 999 * 1024 * 1024); // depth 4 -> beyond 3-hop bound
        let mut deep_parents: HashMap<u32, u32> = HashMap::new();
        deep_parents.insert(201, 200);
        deep_parents.insert(202, 201);
        deep_parents.insert(203, 202);
        deep_parents.insert(204, 203);
        deep_parents.insert(200, 202); // deliberate PID-reuse cycle
        assert_eq!(resolve_foreground_gpu_pid(200, &deep_vram, &deep_parents), Some(203));

        // Zero VRAM on fg_pid and all descendants -> None (and OSD must NOT emit "UI -> GPU HIGH")
        let empty_vram: HashMap<u32, u64> = HashMap::new();
        assert_eq!(resolve_foreground_gpu_pid(fg_window_pid, &empty_vram, &parent_map), None);
        assert!(!should_emit_starvation_ui_boost_osd(true, None, "workstation", false, "idle"));
        assert!(should_emit_starvation_ui_boost_osd(
            true,
            Some(gpu_child_pid),
            "workstation",
            false,
            "idle"
        ));
    }

    #[test]
    fn vram_starvation_hysteresis_ignores_per_process_wddm_budget_and_prevents_flapping() {
        // 14,177 / 16,050 MiB = 88%, even though used > per-process wddm_budget (13,443 MiB):
        // MUST NOT trigger starvation!
        let snap_88 = make_discrete_vram_snapshot(14_177, 16_050, 13_443);
        assert_eq!(snap_88.vram_pct(), 88);
        assert!(
            !next_vram_starvation_state(false, &snap_88, false),
            "88% adapter VRAM must NOT trigger starvation despite exceeding per-process wddm_budget"
        );

        // 90%+ enters starvation (14,445 / 16,050 = 90%)
        let snap_90 = make_discrete_vram_snapshot(14_445, 16_050, 13_443);
        assert_eq!(snap_90.vram_pct(), 90);
        let active = next_vram_starvation_state(false, &snap_90, false);
        assert!(active, "90% adapter VRAM must enter starvation");

        // 85% stays active due to hysteresis (13,643 / 16,050 = 85%)
        let snap_85 = make_discrete_vram_snapshot(13_643, 16_050, 13_443);
        assert_eq!(snap_85.vram_pct(), 85);
        assert!(
            next_vram_starvation_state(active, &snap_85, false),
            "85% adapter VRAM must remain in starvation while hysteresis is active"
        );
        assert!(
            !next_vram_starvation_state(false, &snap_85, false),
            "85% adapter VRAM must NOT enter starvation from inactive state"
        );

        // 82% exits starvation (13,161 / 16,050 = 82%)
        let snap_82 = make_discrete_vram_snapshot(13_161, 16_050, 13_443);
        assert_eq!(snap_82.vram_pct(), 82);
        assert!(
            !next_vram_starvation_state(active, &snap_82, false),
            "82% adapter VRAM must exit starvation"
        );
    }

    #[test]
    fn boosted_hog_listed_app_is_restored_to_normal_and_cleared_from_gpu_boosted_on_starvation_exit() {
        let mut st = GovernorState::default();
        let ayugram_key: ProcKey = (7070, 555_123);
        assert!(should_govern_when_background_for_pressure("ayugram.exe", true));

        // During starvation, foreground hog-listed app (e.g. AyuGram) received GPU HIGH boost
        st.vram_starvation_active = true;
        st.gpu_boosted.insert(ayugram_key);
        st.starvation_gpu_boosted.insert(ayugram_key);

        // Starvation clears: AyuGram is still live & tracked as a hog, so it is NOT in desired_gpu_boosted
        let desired_gpu_boosted: HashSet<ProcKey> = HashSet::new();
        let live_pids: HashSet<u32> = [ayugram_key.0].into_iter().collect();
        let mut restored_calls: Vec<(u32, GpuSchedulingPriority)> = Vec::new();

        let restored = st.reconcile_gpu_boosted_with(
            &desired_gpu_boosted,
            &live_pids,
            |pid| (pid == ayugram_key.0).then_some(ayugram_key.1),
            |pid, prio| {
                restored_calls.push((pid, prio));
                true
            },
        );

        assert_eq!(restored, 1);
        assert_eq!(
            restored_calls,
            vec![(ayugram_key.0, GpuSchedulingPriority::Normal)],
            "boosted hog-listed app must be restored to GPU NORMAL when starvation clears"
        );
        assert!(
            !st.gpu_boosted.contains(&ayugram_key),
            "hog-listed app must NOT leak in gpu_boosted after restoration"
        );
        assert!(!st.starvation_gpu_boosted.contains(&ayugram_key));
    }

    #[test]
    fn battery_transition_resets_active_starvation_state_and_restores_gpu_priorities() {
        let snap_93 = make_discrete_vram_snapshot(14_927, 16_050, 13_443);
        assert_eq!(snap_93.vram_pct(), 93);
        assert!(next_vram_starvation_state(false, &snap_93, false));

        // Transitioning to battery MUST reset starvation to false even with a stale 93% snapshot
        assert!(
            !next_vram_starvation_state(true, &snap_93, true),
            "battery mode must reset active starvation state to false"
        );

        let mut st = GovernorState::default();
        let ui_key: ProcKey = (9100, 1001);
        let compute_key: ProcKey = (13480, 2002);
        let unrelated_hog_key: ProcKey = (4444, 3003);

        st.vram_starvation_active = true;
        st.gpu_boosted.insert(ui_key);
        st.starvation_gpu_boosted.insert(ui_key);
        st.gpu_demoted.insert(compute_key);
        st.starvation_gpu_demoted.insert(compute_key);
        st.gpu_demoted.insert(unrelated_hog_key);

        let mut restored_calls: Vec<(u32, GpuSchedulingPriority)> = Vec::new();
        st.reset_starvation_state_with(
            |pid| match pid {
                9100 => Some(1001),
                13480 => Some(2002),
                4444 => Some(3003),
                _ => None,
            },
            |pid, prio| {
                restored_calls.push((pid, prio));
                true
            },
        );

        assert!(!st.vram_starvation_active);
        assert!(st.gpu_boosted.is_empty());
        assert!(st.starvation_gpu_boosted.is_empty());
        assert!(st.starvation_gpu_demoted.is_empty());
        assert!(!st.gpu_demoted.contains(&compute_key));
        assert!(
            st.gpu_demoted.contains(&unrelated_hog_key),
            "non-starvation background hog tracking should remain intact"
        );
        assert!(restored_calls.contains(&(ui_key.0, GpuSchedulingPriority::Normal)));
        assert!(restored_calls.contains(&(compute_key.0, GpuSchedulingPriority::Normal)));
        assert_eq!(restored_calls.len(), 2);
    }

    #[test]
    fn shutdown_wnd_proc_wm_close_sets_shutdown_requested_and_quits_watcher_loop() {
        SHUTDOWN_REQUESTED.store(false, Ordering::SeqCst);

        let handle = std::thread::spawn(|| unsafe {
            let cls: Vec<u16> = OsStr::new("RustWinShutdownWmCloseTest")
                .encode_wide()
                .chain(Some(0))
                .collect();
            let title: Vec<u16> = OsStr::new("RustWin Shutdown Test")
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
            assert_ne!(hwnd, 0);
            assert_ne!(PostMessageW(hwnd, WM_CLOSE, 0, 0), 0);

            let mut msg: hotkey::Msg = std::mem::zeroed();
            while GetMessageW(&mut msg, 0, 0, 0) > 0 {
                let _ = TranslateMessage(&msg);
                let _ = DispatchMessageW(&msg);
            }
        });

        // Wait on the condvar helper — WM_CLOSE must wake it almost immediately (well under 1s).
        let started = Instant::now();
        let woke = wait_for_shutdown_or_timeout(Duration::from_secs(2));
        handle
            .join()
            .expect("shutdown watcher test thread should exit cleanly after WM_CLOSE");
        assert!(woke, "WM_CLOSE must wake the daemon shutdown wait");
        assert!(
            SHUTDOWN_REQUESTED.load(Ordering::SeqCst),
            "WM_CLOSE on shutdown_wnd_proc must set SHUTDOWN_REQUESTED"
        );
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "WM_CLOSE wakeup must be immediate, not blocked on full sleep"
        );
        SHUTDOWN_REQUESTED.store(false, Ordering::SeqCst);
    }

    #[test]
    fn elevated_session_marker_sddl_and_single_instance_takeover_policy() {
        assert_eq!(ELEVATED_SESSION_MARKER_SDDL, "D:P(A;;GA;;;SY)(A;;GA;;;BA)");
        let sd = build_elevated_session_marker_sd()
            .expect("protected SY/BA DACL SDDL must compile cleanly on Win10+");
        let sa = sd.as_security_attributes();
        assert!(!sa.lp_security_descriptor.is_null());
        assert_eq!(sa.b_inherit_handle, 0);

        assert!(should_medium_yield_to_elevated(ElevatedMarkerProbe::OpenedHandle));
        assert!(should_medium_yield_to_elevated(ElevatedMarkerProbe::AccessDenied));
        assert!(!should_medium_yield_to_elevated(ElevatedMarkerProbe::NotFound));
        assert!(!should_medium_yield_to_elevated(ElevatedMarkerProbe::OtherError(6)));

        assert_eq!(
            decide_single_instance_action(true, ElevatedMarkerProbe::NotFound, true),
            SingleInstanceAction::RunElevatedWithTakeover
        );
        assert_eq!(
            decide_single_instance_action(true, ElevatedMarkerProbe::NotFound, false),
            SingleInstanceAction::YieldExitZero
        );
        assert_eq!(
            decide_single_instance_action(false, ElevatedMarkerProbe::AccessDenied, true),
            SingleInstanceAction::YieldExitZero
        );
        assert_eq!(
            decide_single_instance_action(false, ElevatedMarkerProbe::OpenedHandle, true),
            SingleInstanceAction::YieldExitZero
        );
        assert_eq!(
            decide_single_instance_action(false, ElevatedMarkerProbe::NotFound, true),
            SingleInstanceAction::RunMedium
        );
        assert_eq!(
            decide_single_instance_action(false, ElevatedMarkerProbe::NotFound, false),
            SingleInstanceAction::YieldExitZero
        );

        assert!(TAKEOVER_WINDOW_CLASSES.contains(&"RustWinShutdownWatcher"));
        assert!(TAKEOVER_WINDOW_CLASSES.contains(&"RustWinTrayIconHost"));
        assert!(TAKEOVER_WINDOW_CLASSES.contains(&"RustWinDaemonShutdownWnd"));
        assert!(TAKEOVER_WINDOW_CLASSES.contains(&"RustWinTrayWnd"));
    }

    #[test]
    fn per_user_allowlist_overlay_merges_safe_prefs_and_blocks_privileged_keys() {
        let def = ManifestConfig::default();
        assert!(def.snip_annotate, "snip_annotate must default to true");
        assert!(def.palette_hotkeys, "palette_hotkeys must default to true");
        assert_eq!(def.hotkeys_profile, "auto");

        let mut cfg = parse_manifest_str(
            "mode = \"workstation\"\nlook_mode = \"classic\"\ntop_bar = true\nhotkeys_profile = \"safe\"\n",
        );
        assert!(!cfg.active_border);
        assert!(!cfg.stage_a_floating_wings);

        let user_toml = "\
# Safe allowlisted user preferences
mode = \"gaming\"
look_mode = \"full\"
active_border = true
stage_a_floating_wings = true
top_bar = false
hotkeys_profile = \"classic\"
gpu_lease_auto_yield = true
clipboard_history = true
snip_annotate = false
palette_hotkeys = false
wpn_toast_monitor = true
high_res_timer = true
auto_ws_trim = true

# Privileged / non-allowlisted keys MUST be strictly ignored!
reap_legacy_xaml = true
auto_standby_purge = true
auto_clean = true
intercept_alt_tab = true
intercept_win_key = true
ai_ecosystem = true
supervise_mei_webui = true
supervise_ai_universe = true
auto_restore_mei_full = true
auto_minimize_occluded = true
vram_threshold_pct = 40
renderer_policy = \"cpu\"
extra_hogs = \"evil.exe\"
extra_compute = \"evil.exe\"
extra_protected = \"evil.exe\"
mei_exe = \"C:\\\\Temp\\\\evil.exe\"

[paths]
mode = \"stock\"
top_bar = true
";
        overlay_user_manifest_str(&mut cfg, user_toml);

        // Allowlisted keys applied cleanly
        assert_eq!(cfg.mode, "gaming");
        assert_eq!(cfg.look_mode.as_deref(), Some("full"));
        assert!(cfg.active_border);
        assert!(cfg.stage_a_floating_wings);
        assert!(!cfg.top_bar);
        assert_eq!(cfg.hotkeys_profile, "classic");
        assert!(cfg.gpu_lease_auto_yield);
        assert!(cfg.clipboard_history);
        assert!(!cfg.snip_annotate);
        assert!(!cfg.palette_hotkeys);
        assert!(cfg.wpn_toast_monitor);
        assert!(cfg.high_res_timer);
        assert!(cfg.auto_ws_trim);

        // Privileged keys remained completely untouched
        assert!(!cfg.reap_legacy_xaml);
        assert!(!cfg.auto_standby_purge);
        assert!(!cfg.auto_clean);
        assert!(!cfg.intercept_alt_tab);
        assert!(!cfg.intercept_win_key);
        assert!(!cfg.supervise_mei_webui);
        assert!(!cfg.supervise_ai_universe);
        assert!(!cfg.auto_restore_mei_full);
        assert!(!cfg.auto_minimize_occluded);
        assert_eq!(cfg.vram_threshold_pct, PRESSURE_VRAM_PCT);
        assert_eq!(cfg.renderer_policy, "auto");
        assert!(cfg.extra_hogs.is_empty());
        assert!(cfg.extra_compute.is_empty());
        assert!(cfg.extra_protected.is_empty());

        // Invalid enum values must be rejected without clobbering valid values
        overlay_user_manifest_str(
            &mut cfg,
            "mode = \"rootkit\"\nlook_mode = \"broken\"\nhotkeys_profile = \"evil\"\nsnip_annotate = maybe\n",
        );
        assert_eq!(cfg.mode, "gaming");
        assert_eq!(cfg.look_mode.as_deref(), Some("full"));
        assert_eq!(cfg.hotkeys_profile, "classic");
        assert!(!cfg.snip_annotate);

        // Disk-backed ManifestCache watches BOTH system & per-user files and enforces 64 KiB cap
        let root = std::env::temp_dir().join(format!(
            "rustwind-manifest-bridge-test-{}",
            std::process::id()
        ));
        let sys_dir = root.join("sys");
        let usr_dir = root.join("usr");
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&sys_dir).expect("create sys dir");
        fs::create_dir_all(&usr_dir).expect("create usr dir");

        fs::write(
            sys_dir.join("rustwin-os.toml"),
            "mode = \"workstation\"\nsnip_annotate = true\n",
        )
        .expect("write sys manifest");

        let mut cache = ManifestCache::default();
        let (c1, changed1) = cache.read_from_dirs(&sys_dir, Some(&usr_dir));
        assert!(changed1);
        assert_eq!(c1.mode, "workstation");
        assert!(c1.snip_annotate);
        assert!(!cache.has_changed_in(&sys_dir, Some(&usr_dir)));

        // Editing per-user file triggers cache invalidation & overlays immediately
        fs::write(
            usr_dir.join("rustwin-os.toml"),
            "mode = \"compute\"\nsnip_annotate = false\nreap_legacy_xaml = true\n",
        )
        .expect("write user manifest");
        assert!(cache.has_changed_in(&sys_dir, Some(&usr_dir)));
        let (c2, changed2) = cache.read_from_dirs(&sys_dir, Some(&usr_dir));
        assert!(changed2);
        assert_eq!(c2.mode, "compute");
        assert!(!c2.snip_annotate);
        assert!(!c2.reap_legacy_xaml);

        // Oversized (> 64 KiB) per-user file is rejected fail-closed
        let oversized = format!("mode = \"gaming\"\n# {}\n", "a".repeat(70 * 1024));
        fs::write(usr_dir.join("rustwin-os.toml"), oversized).expect("write oversized");
        let (c3, changed3) = cache.read_from_dirs(&sys_dir, Some(&usr_dir));
        assert!(changed3);
        assert_eq!(c3.mode, "workstation");
        assert!(c3.snip_annotate);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn daemon_ping_and_status_json_expose_version_pid_and_live_modules() {
        let cfg = parse_manifest_str(
            "mode = \"workstation\"\nlook_mode = \"full\"\ntop_bar = true\nactive_border = true\nsnip_annotate = true\npalette_hotkeys = false\nclipboard_history = true\ngpu_lease_auto_yield = true\nwpn_toast_monitor = true\n",
        );
        let ping = format_daemon_status_json(
            &cfg,
            4242,
            env!("CARGO_PKG_VERSION"),
            true,
            false,
            None,
            true,
        );
        assert_eq!(rustwin_vram::ipc::ipc_get_bool(&ping, "ok"), Some(true));
        assert_eq!(rustwin_vram::ipc::ipc_get_bool(&ping, "pong"), Some(true));
        assert_eq!(rustwin_vram::ipc::ipc_get_u32(&ping, "pid"), Some(4242));
        assert_eq!(
            rustwin_vram::ipc::ipc_get_str(&ping, "version").as_deref(),
            Some(env!("CARGO_PKG_VERSION"))
        );
        assert_eq!(rustwin_vram::ipc::ipc_get_bool(&ping, "elevated"), Some(true));
        assert!(ping.contains("\"anti_cheat_paused_by\":null"));
        assert_eq!(
            rustwin_vram::ipc::ipc_get_str(&ping, "anti_cheat_paused_by"),
            None
        );
        assert!(ping.contains("\"modules\":{\"snip_annotate\":true,\"palette_hotkeys\":false,\"clipboard_history\":true,\"floating_bar\":true,\"active_border\":true,\"gpu_autopilot\":true,\"wpn_toast\":true}"));

        let status = format_daemon_status_json(
            &cfg,
            4242,
            env!("CARGO_PKG_VERSION"),
            false,
            true,
            Some("valorant-win64-shipping.exe"),
            false,
        );
        assert_eq!(rustwin_vram::ipc::ipc_get_bool(&status, "ok"), Some(true));
        assert_eq!(rustwin_vram::ipc::ipc_get_bool(&status, "pong"), None);
        assert_eq!(rustwin_vram::ipc::ipc_get_u32(&status, "pid"), Some(4242));
        assert_eq!(
            rustwin_vram::ipc::ipc_get_str(&status, "anti_cheat_paused_by").as_deref(),
            Some("valorant-win64-shipping.exe")
        );
        assert!(status.contains("\"floating_bar\":false"));

        // `hotkeys_profile = "off"` disables live snip_annotate & palette_hotkeys reporting;
        // `mode = "stock"` disables runtime governor/bar/clipboard/wpn modules.
        let stock_off = parse_manifest_str(
            "mode = \"stock\"\nhotkeys_profile = \"off\"\nsnip_annotate = true\npalette_hotkeys = true\nclipboard_history = true\ntop_bar = true\nactive_border = true\ngpu_lease_auto_yield = true\nwpn_toast_monitor = true\n",
        );
        let stock_json = format_daemon_status_json(
            &stock_off,
            99,
            env!("CARGO_PKG_VERSION"),
            false,
            false,
            None,
            false,
        );
        assert!(stock_json.contains("\"modules\":{\"snip_annotate\":false,\"palette_hotkeys\":false,\"clipboard_history\":false,\"floating_bar\":false,\"active_border\":false,\"gpu_autopilot\":false,\"wpn_toast\":false}"));
    }

    #[test]
    fn eco_qos_no_affinity_leak_hdr_guard_battery_refresh_and_snip_opt_out() {
        // 1. Interactive hogs must NEVER receive hard CPU affinity masks that leak onto child apps
        for interactive_hog in [
            "telegram.exe",
            "ayugram.exe",
            "discord.exe",
            "brave.exe",
            "chrome.exe",
            "msedge.exe",
            "slack.exe",
            "teams.exe",
            "spotify.exe",
            "custom_chat.exe",
        ] {
            assert!(
                !allow_hard_ecore_affinity_pin(interactive_hog),
                "{interactive_hog} must use EcoQoS without hard SetProcessAffinityMask"
            );
        }
        assert!(allow_hard_ecore_affinity_pin("braveupdate.exe"));
        assert!(allow_hard_ecore_affinity_pin("googleupdater.exe"));

        // 2. Night Light fallback refuses SetDeviceGammaRamp whenever HDR/ACM is active
        assert!(night_light_hdr_block_json(false, false, 45).is_none());
        let blocked = night_light_hdr_block_json(true, false, 45)
            .expect("HDR active must block Night Light gamma ramp fallback");
        assert_eq!(rustwin_vram::ipc::ipc_get_bool(&blocked, "ok"), Some(false));
        assert_eq!(rustwin_vram::ipc::ipc_get_bool(&blocked, "hdr_active"), Some(true));

        // 3. Battery ticks keep refreshing lightweight VRAM every 5s while skipping NVML polling
        assert_eq!(should_sample_telemetry_on_tick(1, true, true), (true, false));
        assert_eq!(should_sample_telemetry_on_tick(2, true, true), (true, false));
        assert_eq!(should_sample_telemetry_on_tick(0, true, false), (true, false));
        assert_eq!(should_sample_telemetry_on_tick(3, false, false), (true, true));
        assert_eq!(should_sample_telemetry_on_tick(1, false, false), (false, false));

        // 4. snip_ctrl_shift_s is permanently disabled (keeps Ctrl+Shift+S Save As free even with legacy manifests)
        let mut cfg = ManifestConfig::default();
        assert!(!cfg.snip_ctrl_shift_s);
        overlay_user_manifest_str(&mut cfg, "snip_ctrl_shift_s = true\n");
        assert!(!cfg.snip_ctrl_shift_s);
        overlay_user_manifest_str(&mut cfg, "snip_ctrl_shift_s = false\n");
        assert!(!cfg.snip_ctrl_shift_s);
    }

    #[test]
    fn oom_guard_stage_catches_dwm_commit_exhaustion_and_respects_boundaries() {
        use nt_basis::CommitMemoryStatus;

        // Failed/zero GlobalMemoryStatusEx must NEVER false-trigger!
        assert_eq!(
            evaluate_oom_guard_stage(&CommitMemoryStatus::default()),
            OomGuardStage::Healthy
        );

        // Normal healthy desktop
        let healthy = CommitMemoryStatus {
            ram_load_pct: 70,
            avail_phys_mib: 9800,
            total_phys_mib: 32768,
            commit_load_pct: 78,
            avail_commit_mib: 10000,
            total_commit_mib: 48000,
        };
        assert_eq!(evaluate_oom_guard_stage(&healthy), OomGuardStage::Healthy);

        // Exact boundary right below Stage 1
        let below_s1 = CommitMemoryStatus {
            ram_load_pct: 91,
            avail_phys_mib: 2949,
            total_phys_mib: 32768,
            commit_load_pct: 89,
            avail_commit_mib: 2048,
            total_commit_mib: 32768,
        };
        assert_eq!(evaluate_oom_guard_stage(&below_s1), OomGuardStage::Healthy);

        // 64 GB workstation with 5 GiB free at 92% RAM/commit MUST remain Healthy (requires BOTH % AND < 2048 MiB floor!)
        let big_ram_5gb_free = CommitMemoryStatus {
            ram_load_pct: 92,
            avail_phys_mib: 5120,
            total_phys_mib: 65536,
            commit_load_pct: 92,
            avail_commit_mib: 5120,
            total_commit_mib: 65536,
        };
        assert_eq!(evaluate_oom_guard_stage(&big_ram_5gb_free), OomGuardStage::Healthy);

        // High floor alone (< 2048 MiB) without >= 90% commit / >= 92% RAM stays Healthy (unless < 1024 MiB Stage 2)
        assert_eq!(
            evaluate_oom_guard_stage(&CommitMemoryStatus {
                avail_commit_mib: 1800,
                ..below_s1
            }),
            OomGuardStage::Healthy
        );

        // Stage 1 triggers ONLY when BOTH percentage AND < 2048 MiB floor hold
        assert_eq!(
            evaluate_oom_guard_stage(&CommitMemoryStatus {
                commit_load_pct: 90,
                avail_commit_mib: 1800,
                ..below_s1
            }),
            OomGuardStage::Stage1Relief
        );
        assert_eq!(
            evaluate_oom_guard_stage(&CommitMemoryStatus {
                ram_load_pct: 92,
                avail_phys_mib: 1900,
                ..below_s1
            }),
            OomGuardStage::Stage1Relief
        );

        // Exact dwm.exe 0xc00001ad counterexample: physical RAM only 75%, commit 96% (1966 MiB free) -> Stage2Survival!
        let dwm_oom = CommitMemoryStatus {
            ram_load_pct: 75,
            avail_phys_mib: 8192,
            total_phys_mib: 32768,
            commit_load_pct: 96,
            avail_commit_mib: 1966,
            total_commit_mib: 49152,
        };
        assert_eq!(
            evaluate_oom_guard_stage(&dwm_oom),
            OomGuardStage::Stage2Survival
        );

        // Stage 2 triggers on avail_commit < 1024 or avail_phys < 512
        assert_eq!(
            evaluate_oom_guard_stage(&CommitMemoryStatus {
                avail_commit_mib: 1023,
                ..healthy
            }),
            OomGuardStage::Stage2Survival
        );
        assert_eq!(
            evaluate_oom_guard_stage(&CommitMemoryStatus {
                avail_phys_mib: 511,
                ..healthy
            }),
            OomGuardStage::Stage2Survival
        );
        assert_eq!(
            evaluate_oom_guard_stage(&CommitMemoryStatus {
                avail_phys_mib: 600,
                ..healthy
            }),
            OomGuardStage::Healthy
        );

        // Stage 1 automatic policy obeys cfg.auto_standby_purge & cfg.gpu_lease_auto_yield; Stage 2 always enables survival
        let cfg_off = ManifestConfig {
            auto_standby_purge: false,
            gpu_lease_auto_yield: false,
            ..ManifestConfig::default()
        };
        assert_eq!(
            oom_policy_for_auto_stage(OomGuardStage::Stage1Relief, &cfg_off),
            OomRescuePolicy {
                allow_standby_purge: false,
                allow_ai_yield: false,
            }
        );
        assert_eq!(
            oom_policy_for_auto_stage(OomGuardStage::Stage2Survival, &cfg_off),
            OomRescuePolicy {
                allow_standby_purge: true,
                allow_ai_yield: true,
            }
        );

        // Honest RAM rescue accounting: standby purge alone must NOT inflate freed_mib when phys/commit didn't grow
        let (freed, standby, phys_g, commit_g) =
            compute_honest_ram_rescue_gains(&healthy, &healthy, 4096);
        assert_eq!((freed, standby, phys_g, commit_g), (0, 4096, 0, 0));
        let improved = CommitMemoryStatus {
            avail_phys_mib: healthy.avail_phys_mib + 300,
            avail_commit_mib: healthy.avail_commit_mib + 512,
            ..healthy
        };
        assert_eq!(
            compute_honest_ram_rescue_gains(&healthy, &improved, 4096),
            (512, 4096, 300, 512)
        );

        // Manual OOM rescue cooldown (60s non-elevated, bypassed for elevated) & stage selection
        assert_eq!(check_manual_oom_cooldown(false, 100, 0), Ok(()));
        assert_eq!(check_manual_oom_cooldown(false, 130, 100), Err(30));
        assert_eq!(check_manual_oom_cooldown(false, 160, 100), Ok(()));
        assert_eq!(check_manual_oom_cooldown(true, 105, 100), Ok(()));
        assert_eq!(choose_manual_oom_stage(false, &healthy), OomGuardStage::Stage1Relief);
        assert_eq!(choose_manual_oom_stage(false, &dwm_oom), OomGuardStage::Stage2Survival);
        assert_eq!(choose_manual_oom_stage(true, &healthy), OomGuardStage::Stage2Survival);

        // Cooldown enforcement (45s Stage 1, 15s Stage 2)
        let now = Instant::now();
        assert!(!should_trigger_oom_guard(OomGuardStage::Healthy, None, None, now));
        assert!(should_trigger_oom_guard(OomGuardStage::Stage1Relief, None, None, now));
        assert!(!should_trigger_oom_guard(
            OomGuardStage::Stage1Relief,
            Some(now),
            None,
            now + Duration::from_secs(44)
        ));
        assert!(should_trigger_oom_guard(
            OomGuardStage::Stage1Relief,
            Some(now),
            None,
            now + Duration::from_secs(45)
        ));
        assert!(!should_trigger_oom_guard(
            OomGuardStage::Stage2Survival,
            Some(now),
            Some(now),
            now + Duration::from_secs(14)
        ));
        assert!(should_trigger_oom_guard(
            OomGuardStage::Stage2Survival,
            Some(now),
            Some(now),
            now + Duration::from_secs(15)
        ));
    }

    #[test]
    fn oom_trim_allowlist_and_sys_dns_validation_are_strict_and_safe() {
        // Browsers / WebView2 / Electron hogs allowed in both Stage 1 & Stage 2
        for bg in ["brave.exe", "chrome.exe", "msedgewebview2.exe", "discord.exe"] {
            assert!(is_oom_trim_allowlisted(bg, false));
            assert!(is_oom_trim_allowlisted(bg, true));
        }
        // IDE helpers ONLY allowed in Stage 2 survival
        for ide in ["code.exe", "rust-analyzer.exe", "node.exe"] {
            assert!(!is_oom_trim_allowlisted(ide, false));
            assert!(is_oom_trim_allowlisted(ide, true));
        }
        // Core OS, shell, RustWin, games, and anti-cheat NEVER trimmed even in Stage 2!
        for protected in [
            "dwm.exe",
            "csrss.exe",
            "explorer.exe",
            "rustyfiles.exe",
            "rustwind.exe",
            "dota2.exe",
            "valorant-win64-shipping.exe",
            "vgc.exe",
            "beservice.exe",
            "ctfmon.exe",
            "textinputhost.exe",
        ] {
            assert!(!is_oom_trim_allowlisted(protected, false));
            assert!(!is_oom_trim_allowlisted(protected, true));
        }

        // Strict DNS preset allowlist
        assert_eq!(IpcDnsPreset::parse("dhcp"), Some(IpcDnsPreset::Dhcp));
        assert_eq!(IpcDnsPreset::parse("Cloudflare"), Some(IpcDnsPreset::Cloudflare));
        assert_eq!(IpcDnsPreset::parse("google"), Some(IpcDnsPreset::Google));
        assert_eq!(IpcDnsPreset::parse("quad9"), Some(IpcDnsPreset::Quad9));
        assert_eq!(IpcDnsPreset::parse("1.1.1.1"), None);
        assert_eq!(IpcDnsPreset::parse("dhcp & calc"), None);
        assert_eq!(IpcDnsPreset::parse(""), None);

        // Adapter name validation accepts real names (EN/RU) and rejects metacharacters/overflow
        assert_eq!(validate_dns_adapter_name("Wi-Fi"), Ok("Wi-Fi"));
        assert_eq!(validate_dns_adapter_name("Ethernet 2"), Ok("Ethernet 2"));
        assert_eq!(
            validate_dns_adapter_name("Беспроводная сеть"),
            Ok("Беспроводная сеть")
        );
        assert!(validate_dns_adapter_name("").is_err());
        assert!(validate_dns_adapter_name("   ").is_err());
        assert!(validate_dns_adapter_name(&"a".repeat(129)).is_err());
        for evil in [
            "Wi-Fi & calc.exe",
            "Wi-Fi | whoami",
            "Wi-Fi;dir",
            "Wi-Fi\" source=static",
            "Wi-Fi=evil",
            "Wi-Fi%COMSPEC%",
            "Wi-Fi\0nul",
            "Wi-Fi\nnewline",
        ] {
            assert!(
                validate_dns_adapter_name(evil).is_err(),
                "must reject unsafe adapter name: {evil:?}"
            );
        }

        // Telemetry JSON exposes commit_pct, avail_commit_mib, oom_guard_active, oom_rescues_total
        let topo = HybridTopology {
            is_hybrid: false,
            p_threads: 8,
            e_threads: 0,
            p_core_mask: 0xFF,
            e_core_mask: 0xFF,
            full_mask: 0xFF,
        };
        let snap = make_discrete_vram_snapshot(4096, 16384, 14000);
        let j = format_telemetry_json(
            10,
            "workstation",
            "idle",
            0,
            &GovernorState::default(),
            &topo,
            50.0,
            &snap,
            nvml::GpuThermals::default(),
        );
        assert!(j.contains("\"commit_pct\":"));
        assert!(j.contains("\"avail_commit_mib\":"));
        assert!(j.contains("\"oom_guard_active\":"));
        assert!(j.contains("\"oom_rescues_total\":"));

        // Privileged IPC caller authorization path matching (admin-protected sibling RustWin bins ONLY;
        // user-writable HKCU Winlogon\Shell paths MUST NOT authorize privileged daemon mutations)
        let self_dir = Path::new(r"C:\Program Files\RustWin");
        assert!(is_trusted_privileged_ipc_path_match(
            r"C:\Program Files\RustWin\rustwin-hub.exe",
            Some(self_dir)
        ));
        assert!(is_trusted_privileged_ipc_path_match(
            r"\\?\c:\program files\rustwin\rustwin-bar.exe",
            Some(self_dir)
        ));
        // Arbitrary third-party / user-writable shell paths MUST be denied
        assert!(!is_trusted_privileged_ipc_path_match(
            r"D:\Shell\rustyfiles.exe",
            Some(self_dir)
        ));
        // Untrusted binaries (even with a spoofed basename in another directory!) MUST be denied
        assert!(!is_trusted_privileged_ipc_path_match(
            r"C:\Temp\rustwin-hub.exe",
            Some(self_dir)
        ));
        assert!(!is_trusted_privileged_ipc_path_match(
            r"C:\Windows\System32\powershell.exe",
            Some(self_dir)
        ));
        assert!(is_authorized_privileged_ipc_caller(
            &rustwin_vram::ipc::IpcCaller { pid: 9999, elevated: true },
            true
        ));
        assert!(is_authorized_privileged_ipc_caller(
            &rustwin_vram::ipc::IpcCaller { pid: 9999, elevated: false },
            false
        ));
        assert!(!is_authorized_privileged_ipc_caller(
            &rustwin_vram::ipc::IpcCaller { pid: 0, elevated: false },
            true
        ));

        // Real previous DNS parsing from `netsh interface ipv4 show dnsservers` output (EN & RU)
        assert_eq!(
            parse_netsh_dns_servers(
                "Configuration for interface \"Wi-Fi\"\n    DNS servers configured through DHCP:  192.168.1.1\n"
            ),
            "dhcp:192.168.1.1"
        );
        assert_eq!(
            parse_netsh_dns_servers(
                "Configuration for interface \"Ethernet\"\n    Statically Configured DNS Servers:    1.1.1.1\n                                          1.0.0.1\n"
            ),
            "static:1.1.1.1,1.0.0.1"
        );
        assert_eq!(
            parse_netsh_dns_servers("DNS-серверы, настроенные через DHCP:  Нет\n"),
            "dhcp"
        );

        // Per-user manifest can strictly disable ai_ecosystem (monotonic off), never enable it
        let mut enabled_base = ManifestConfig {
            ai_ecosystem: true,
            supervise_mei_webui: true,
            supervise_ai_universe: true,
            auto_restore_mei_full: true,
            ..ManifestConfig::default()
        };
        overlay_user_manifest_str(&mut enabled_base, "ai_ecosystem = false\n");
        assert!(!enabled_base.ai_ecosystem);
        assert!(!enabled_base.supervise_mei_webui);
        assert!(!enabled_base.supervise_ai_universe);
        assert!(!enabled_base.auto_restore_mei_full);

        let mut disabled_base = ManifestConfig {
            ai_ecosystem: false,
            ..ManifestConfig::default()
        };
        overlay_user_manifest_str(&mut disabled_base, "ai_ecosystem = true\n");
        assert!(!disabled_base.ai_ecosystem);
    }
}
