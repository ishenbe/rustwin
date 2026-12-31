//! Stage-A Dock Survival Watchdog & Stuck-AutoHide Explorer Taskbar Rescue (`dock_watchdog.rs`).
//!
//! Solves a real Windows 11 workstation failure mode observed during heavy UE5 / Blender OOM storms:
//! 1. When `rustyfiles.exe --dock` is killed by memory pressure (or crashes in Stage A beside Explorer),
//!    `rustyfiles-shellguard --beside-guard` restores `Shell_TrayWnd` visibility (`SWP_SHOWWINDOW`)
//!    but intentionally never touches Explorer's `ABM_SETSTATE` (`ABS_AUTOHIDE`) flag.
//! 2. If Explorer's taskbar was left in `ABS_AUTOHIDE = true` (off-screen at `y = screen_h - 1`)
//!    and nothing restarts the dock, the user loses EVERY taskbar on screen.
//!
//! Design invariants (strictly non-blocking, fail-closed, anti-race, High-IL safe):
//! - **Stage A detection:** gated by `!nt_basis::is_stage_b_shell_configured()` AND presence of a
//!   live `Shell_TrayWnd` owned by `explorer.exe` (enumerated via `FindWindowExW`, never fooled by
//!   `rustyfiles.exe`'s own Stage-A `Shell_TrayWnd` sitting above Explorer in Z-order).
//! - **Fullscreen-safe dock liveness:** detects `rustyfiles.exe --dock` via its permanent hidden
//!   `RustyfilesDockSystem` window (never destroyed in fullscreen, `Off`, `MergeBar`, or `Blur`).
//! - **Correct relaunch target:** when `--dock` dies while `--background` or a File Manager window
//!   is still alive, launches `rustyfiles.exe --dock` (which owns mutex `rustyfiles-dock`); when
//!   no `rustyfiles.exe` process exists, launches `rustyfiles.exe --background`. Always spawned via
//!   `nt_basis::spawn_medium_integrity` (fail-closed Medium-IL, zero privilege escalation).
//! - **Zero main-loop or worker deadlock:** `ABM_GETSTATE` / `ABM_SETSTATE` are sent directly to
//!   Explorer's verified `Shell_TrayWnd` via `SendMessageTimeoutW(..., WM_COPYDATA, SMTO_ABORTIFHUNG, 400ms)`
//!   using the exact 64-byte `APPBARMSGDATAV3` wire block (never blocks on synchronous `SHAppBarMessage`),
//!   and all Explorer secondary taskbars (`Shell_SecondaryTrayWnd`) are enumerated via `FindWindowExW`.
//! - **High-IL filesystem safety:** resolves known folders via `SHGetKnownFolderPath` (never untrusted
//!   env vars or hardcoded workstation paths), opens user files handle-based with
//!   `FILE_FLAG_OPEN_REPARSE_POINT` + `GetFileInformationByHandle` + `Read::take`, and NEVER deletes
//!   files in user-writable directories under High-IL.
//! - **Deploy & shutdown safety:** honors `SHUTDOWN_REQUESTED`, `rustwin-setup.exe`, `msiexec.exe`,
//!   and Admin-ACL `%ProgramData%\RustWin\elevated\deploy.lock` (`deploy-rustwin-v4-uiux.ps1` `[7/8]`).

use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::SystemTime;

use rustwin_vram::nt_basis;
use rustwin_vram::paths;

/// Continuous dock uptime required before arming automatic dock restart.
pub const MIN_ALIVE_TO_ARM_SECS: u64 = 15;

/// Grace window after the dock disappears before rescuing Explorer's taskbar or restarting the dock.
pub const RESTART_GRACE_SECS: u64 = 10;

/// Rolling crash-loop window (10 minutes).
pub const RESTART_WINDOW_SECS: u64 = 600;

/// Maximum automatic restarts allowed within `RESTART_WINDOW_SECS`.
pub const MAX_RESTARTS_PER_WINDOW: usize = 3;

/// Escalating delays between restart attempts (also gives GPU/D3D11 pre-warm >=15s under heavy VRAM load).
pub const RESTART_BACKOFFS_SECS: [u64; 3] = [15, 30, 60];

/// Continuous healthy uptime that clears prior restart history.
pub const STABLE_RESET_SECS: u64 = 120;

/// Cooldown between repeated Explorer taskbar rescue passes when no dock restart is scheduled.
pub const TASKBAR_RESCUE_COOLDOWN_SECS: u64 = 60;

/// Maximum age for an active `%ProgramData%\RustWin\elevated\deploy.lock` before treating it as stale.
const DEPLOY_LOCK_MAX_AGE_SECS: u64 = 180;

/// Maximum `settings.toml` size read by the watchdog (prevents pathological disk reads).
const MAX_SETTINGS_BYTES: u64 = 512 * 1024;

/// Maximum time to wait for Explorer `Shell_TrayWnd` on `WM_COPYDATA` `ABM_GETSTATE` / `ABM_SETSTATE`.
const EXPLORER_APPBAR_TIMEOUT_MS: u32 = 400;

const WM_COPYDATA: u32 = 0x004A;
const SMTO_BLOCK: u32 = 0x0001;
const SMTO_ABORTIFHUNG: u32 = 0x0002;
const SWP_NOSIZE: u32 = 0x0001;
const SWP_NOMOVE: u32 = 0x0002;
const SWP_NOZORDER: u32 = 0x0004;
const SWP_NOACTIVATE: u32 = 0x0010;
const SWP_SHOWWINDOW: u32 = 0x0040;
const SWP_ASYNCWINDOWPOS: u32 = 0x4000;

const ABM_GETSTATE: u32 = 0x0000_0004;
const ABM_SETSTATE: u32 = 0x0000_000A;
const ABS_AUTOHIDE: usize = 0x0000_0001;
const ABS_ALWAYSONTOP: i64 = 0x0000_0002;

const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

static DOCK_WATCHDOG_BUSY: AtomicBool = AtomicBool::new(false);
static DOCK_DISABLED_BY_SETTINGS: AtomicBool = AtomicBool::new(false);
pub static DOCK_WATCHDOG_RESTARTS_TOTAL: AtomicU64 = AtomicU64::new(0);
pub static DOCK_WATCHDOG_RESCUES_TOTAL: AtomicU64 = AtomicU64::new(0);

#[repr(C)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

// FOLDERID_ProgramFiles {905E63B6-C1BF-494E-B29C-65B732D3D21A}
const FOLDERID_PROGRAM_FILES: Guid = Guid {
    data1: 0x905E_63B6,
    data2: 0xC1BF,
    data3: 0x494E,
    data4: [0xB2, 0x9C, 0x65, 0xB7, 0x32, 0xD3, 0xD2, 0x1A],
};

// FOLDERID_LocalAppData {F1B32785-6FBA-4FCF-9D55-7B8E7F157091}
const FOLDERID_LOCAL_APP_DATA: Guid = Guid {
    data1: 0xF1B3_2785,
    data2: 0x6FBA,
    data3: 0x4FCF,
    data4: [0x9D, 0x55, 0x7B, 0x8E, 0x7F, 0x15, 0x70, 0x91],
};

// FOLDERID_RoamingAppData {3EB685DB-65F9-4CF6-A03A-E3EF65729F3D}
const FOLDERID_ROAMING_APP_DATA: Guid = Guid {
    data1: 0x3EB6_85DB,
    data2: 0x65F9,
    data3: 0x4CF6,
    data4: [0xA0, 0x3A, 0xE3, 0xEF, 0x65, 0x72, 0x9F, 0x3D],
};

#[repr(C)]
struct CopyDataStruct {
    dw_data: usize,
    cb_data: u32,
    lp_data: *const u8,
}

#[repr(C)]
struct FileTime {
    dw_low_date_time: u32,
    dw_high_date_time: u32,
}

#[repr(C)]
struct ByHandleFileInformation {
    dw_file_attributes: u32,
    ft_creation_time: FileTime,
    ft_last_access_time: FileTime,
    ft_last_write_time: FileTime,
    dw_volume_serial_number: u32,
    n_file_size_high: u32,
    n_file_size_low: u32,
    n_number_of_links: u32,
    n_file_index_high: u32,
    n_file_index_low: u32,
}

#[link(name = "user32")]
unsafe extern "system" {
    fn FindWindowExW(
        hWndParent: isize,
        hWndChildAfter: isize,
        lpszClass: *const u16,
        lpszWindow: *const u16,
    ) -> isize;
    fn IsWindowVisible(hWnd: isize) -> i32;
    fn GetWindowThreadProcessId(hWnd: isize, lpdwProcessId: *mut u32) -> u32;
    fn SendMessageTimeoutW(
        hWnd: isize,
        msg: u32,
        wParam: usize,
        lParam: isize,
        fuFlags: u32,
        uTimeout: u32,
        lpdwResult: *mut usize,
    ) -> isize;
    fn SetWindowPos(
        hWnd: isize,
        hWndInsertAfter: isize,
        x: i32,
        y: i32,
        cx: i32,
        cy: i32,
        uFlags: u32,
    ) -> i32;
}

#[link(name = "shell32")]
unsafe extern "system" {
    fn SHGetKnownFolderPath(
        rfid: *const Guid,
        dwFlags: u32,
        hToken: isize,
        ppszPath: *mut *mut u16,
    ) -> i32;
}

#[link(name = "ole32")]
unsafe extern "system" {
    fn CoTaskMemFree(pv: *mut std::ffi::c_void);
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn QueryFullProcessImageNameW(
        hProcess: isize,
        dwFlags: u32,
        lpExeName: *mut u16,
        lpdwSize: *mut u32,
    ) -> i32;
    fn GetFileInformationByHandle(
        hFile: isize,
        lpFileInformation: *mut ByHandleFileInformation,
    ) -> i32;
    fn CloseHandle(hObject: isize) -> i32;
}

struct BusyClearGuard(&'static AtomicBool);
impl Drop for BusyClearGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn known_folder_path(id: &Guid) -> Option<PathBuf> {
    let mut ptr: *mut u16 = std::ptr::null_mut();
    // SAFETY: `SHGetKnownFolderPath` allocates a NUL-terminated UTF-16 string freed via `CoTaskMemFree`.
    let hr = unsafe { SHGetKnownFolderPath(id, 0, 0, &raw mut ptr) };
    if ptr.is_null() {
        return None;
    }
    let out = if hr >= 0 {
        let mut len = 0usize;
        unsafe {
            while len < 32_768 && *ptr.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(ptr, len);
            Some(PathBuf::from(String::from_utf16_lossy(slice)))
        }
    } else {
        None
    };
    unsafe { CoTaskMemFree(ptr.cast()) };
    out
}

/// Top-level boolean flags parsed from `rustyfiles`'s `settings.toml`.
/// Defaults match `rf-app/src/settings.rs` (`shell_hide_taskbar` defaults to `true`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RustyFilesDockSettings {
    pub dock_enabled: bool,
    pub shell_hide_taskbar: bool,
    pub shell_taskbar_fully_hidden: bool,
}

impl Default for RustyFilesDockSettings {
    fn default() -> Self {
        Self {
            dock_enabled: false,
            shell_hide_taskbar: true,
            shell_taskbar_fully_hidden: false,
        }
    }
}

/// Scans a TOML line outside strings/comments to update multiline-string state and bracket nesting depth.
fn update_toml_nesting(line: &str, bracket_depth: &mut usize, multiline_delim: &mut Option<&'static str>) {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    while i < bytes.len() {
        if let Some(delim) = *multiline_delim {
            let d = delim.as_bytes();
            if bytes[i..].starts_with(d) {
                *multiline_delim = None;
                i += d.len();
                continue;
            }
            if delim == "\"\"\"" && bytes[i] == b'\\' {
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if in_single {
            if bytes[i] == b'\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            if bytes[i] == b'\\' {
                i += 2;
                continue;
            }
            if bytes[i] == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        if bytes[i] == b'#' {
            break;
        }
        if bytes[i..].starts_with(b"\"\"\"") {
            *multiline_delim = Some("\"\"\"");
            i += 3;
            continue;
        }
        if bytes[i..].starts_with(b"'''") {
            *multiline_delim = Some("'''");
            i += 3;
            continue;
        }
        match bytes[i] {
            b'"' => in_double = true,
            b'\'' => in_single = true,
            b'[' => *bracket_depth = bracket_depth.saturating_add(1),
            b']' => *bracket_depth = bracket_depth.saturating_sub(1),
            _ => {}
        }
        i += 1;
    }
}

/// Pure, bracket- and multiline-string-aware parser for top-level keys in `rustyfiles`'s `settings.toml`.
/// - Strips UTF-8 BOM (`\u{FEFF}`) if present.
/// - Handles nested multiline arrays (e.g. `window_display = [ ..., [ ... ] ]` where a line starts with `[`).
/// - Stops parsing only on a true top-level `[table]` header (`bracket_depth == 0` and not inside a multiline string).
/// - On duplicate top-level keys, last value wins.
pub fn parse_rustyfiles_settings(raw: &str) -> RustyFilesDockSettings {
    let mut out = RustyFilesDockSettings::default();
    let trimmed_bom = raw.strip_prefix('\u{FEFF}').unwrap_or(raw);
    let mut bracket_depth = 0usize;
    let mut multiline_delim: Option<&'static str> = None;

    for line in trimmed_bom.lines() {
        let at_top_level = bracket_depth == 0 && multiline_delim.is_none();
        let s = line.trim();
        if at_top_level {
            if s.is_empty() || s.starts_with('#') {
                continue;
            }
            if s.starts_with('[') {
                // True TOML table header at bracket_depth == 0 (e.g. `[dialog_last_folders]`).
                break;
            }
            if let Some((k, v_raw)) = s.split_once('=') {
                let key = k.trim();
                let val = v_raw.split('#').next().unwrap_or("").trim();
                if let Some(parsed) = match val {
                    "true" => Some(true),
                    "false" => Some(false),
                    _ => None,
                } {
                    match key {
                        "dock_enabled" => out.dock_enabled = parsed,
                        "shell_hide_taskbar" => out.shell_hide_taskbar = parsed,
                        "shell_taskbar_fully_hidden" => out.shell_taskbar_fully_hidden = parsed,
                        _ => {}
                    }
                }
            }
        }
        update_toml_nesting(line, &mut bracket_depth, &mut multiline_delim);
    }
    out
}

/// Decides whether clearing Explorer's `ABS_AUTOHIDE` flag is strictly justified.
///
/// Never overrides a user's own voluntary Windows auto-hide setting:
/// - `Some(false)` from `taskbar-autohide-before` -> `true` (user explicitly had AutoHide OFF).
/// - `Some(true)` from `taskbar-autohide-before` -> `false` (user explicitly had AutoHide ON).
/// - `None` (no note file) -> `true` ONLY when an armed dock just crashed (`was_armed_dock_crash`)
///   AND `settings.toml` has `dock_enabled && shell_hide_taskbar && shell_taskbar_fully_hidden`.
pub fn should_clear_stuck_autohide(
    autohide_before_note: Option<bool>,
    settings: Option<RustyFilesDockSettings>,
    was_armed_dock_crash: bool,
) -> bool {
    match autohide_before_note {
        Some(false) => true,
        Some(true) => false,
        None => {
            was_armed_dock_crash
                && settings.is_some_and(|s| {
                    s.dock_enabled && s.shell_hide_taskbar && s.shell_taskbar_fully_hidden
                })
        }
    }
}

/// Encodes the exact 64-byte (`0x40`) Windows 10/11 `APPBARMSGDATAV3` payload for `WM_COPYDATA`
/// (`dwData = 0`) sent directly to Explorer's `Shell_TrayWnd` via `SendMessageTimeoutW`.
/// Used exclusively for `ABM_GETSTATE (4)` and `ABM_SETSTATE (10)`, which require no shared memory.
pub fn encode_appbar_v3_state_msg(
    tray_hwnd: isize,
    explorer_pid: u32,
    abm_message: u32,
    lparam: i64,
) -> [u8; 0x40] {
    let mut buf = [0u8; 0x40];
    // 0x00: cbSize = 0x28 (`APPBARDATAV2`)
    buf[0x00..0x04].copy_from_slice(&0x28u32.to_le_bytes());
    // 0x04: hWnd (low 32 bits)
    buf[0x04..0x08].copy_from_slice(&(tray_hwnd as u32).to_le_bytes());
    // 0x20: lParam (i64)
    buf[0x20..0x28].copy_from_slice(&lparam.to_le_bytes());
    // 0x28: dwMessage (`ABM_GETSTATE` or `ABM_SETSTATE`)
    buf[0x28..0x2C].copy_from_slice(&abm_message.to_le_bytes());
    // 0x38: dwSourceProcessId (owner PID of the tray window)
    buf[0x38..0x3C].copy_from_slice(&explorer_pid.to_le_bytes());
    buf
}

/// Pure observation fed into `DockWatchdogState::step_state`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DockObservation {
    pub enabled: bool,
    pub maintenance_active: bool,
    pub dock_alive: bool,
    pub any_rustyfiles_alive: bool,
    pub known_exe_present: bool,
    pub taskbar_hidden: bool,
    pub now_secs: u64,
}

/// Relaunch mode chosen when Stage-A dock disappears.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestartMode {
    /// No `rustyfiles.exe` process is running -> launch `--background` (which spawns `--dock`).
    Background,
    /// `--background` or a File Manager window is still alive -> launch `--dock` directly
    /// (guarded by single-instance mutex `rustyfiles-dock`; `--background` would exit early).
    DockOnly,
}

/// Action decided by the pure state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DockAction {
    None,
    RescueExplorerTaskbar { was_armed_crash: bool },
    RestartDock { mode: RestartMode },
    FallbackToExplorerWithNotice,
}

/// Pure, unit-testable state machine for Stage-A dock survival and Explorer taskbar rescue.
#[derive(Debug, Default)]
pub struct DockWatchdogState {
    pub armed: bool,
    seen_alive_since: Option<u64>,
    missing_since: Option<u64>,
    next_restart_at: u64,
    last_rescue_at: Option<u64>,
    autohide_checked_this_outage: bool,
    restart_times: Vec<u64>,
    fallback_notified: bool,
}

impl DockWatchdogState {
    /// Disarms auto-restart (e.g. when `settings.toml` reports `dock_enabled = false`).
    pub fn disarm(&mut self) {
        self.armed = false;
        self.seen_alive_since = None;
        self.missing_since = None;
        self.next_restart_at = 0;
        self.restart_times.clear();
        self.fallback_notified = false;
    }

    pub fn step_state(&mut self, obs: DockObservation) -> DockAction {
        if !obs.enabled || obs.maintenance_active {
            self.missing_since = None;
            return DockAction::None;
        }

        if obs.dock_alive {
            let since = *self.seen_alive_since.get_or_insert(obs.now_secs);
            let alive_dur = obs.now_secs.saturating_sub(since);
            if alive_dur >= MIN_ALIVE_TO_ARM_SECS {
                self.armed = true;
            }
            if alive_dur >= STABLE_RESET_SECS {
                self.restart_times.clear();
                self.fallback_notified = false;
                self.next_restart_at = 0;
            }
            self.missing_since = None;
            self.autohide_checked_this_outage = false;
            return DockAction::None;
        }

        // Dock is currently absent.
        self.seen_alive_since = None;
        let missing_since = *self.missing_since.get_or_insert(obs.now_secs);
        let missing_dur = obs.now_secs.saturating_sub(missing_since);
        if missing_dur < RESTART_GRACE_SECS {
            return DockAction::None;
        }

        // Prune restart timestamps older than the rolling window.
        self.restart_times
            .retain(|&t| obs.now_secs.saturating_sub(t) <= RESTART_WINDOW_SECS);

        // Once fallback_notified is set, NEVER auto-restart again until the dock comes back healthy
        // for `STABLE_RESET_SECS` (prevents 10-minute infinite restart loops after rolling-window expiry).
        if self.armed && obs.known_exe_present && !self.fallback_notified {
            if self.restart_times.len() >= MAX_RESTARTS_PER_WINDOW {
                if obs.now_secs >= self.next_restart_at {
                    self.fallback_notified = true;
                    self.autohide_checked_this_outage = true;
                    self.last_rescue_at = Some(obs.now_secs);
                    return DockAction::FallbackToExplorerWithNotice;
                }
            } else if obs.now_secs >= self.next_restart_at {
                let attempt_idx = self.restart_times.len();
                self.restart_times.push(obs.now_secs);
                let next_backoff =
                    RESTART_BACKOFFS_SECS[attempt_idx.min(RESTART_BACKOFFS_SECS.len() - 1)];
                self.next_restart_at = obs.now_secs.saturating_add(next_backoff);
                self.autohide_checked_this_outage = true;
                self.last_rescue_at = Some(obs.now_secs);
                let mode = if obs.any_rustyfiles_alive {
                    RestartMode::DockOnly
                } else {
                    RestartMode::Background
                };
                return DockAction::RestartDock { mode };
            }
        }

        // Explorer taskbar rescue:
        // - Always triggers (with 60s cooldown) if an Explorer taskbar window is actually hidden.
        // - Runs ONCE per outage if a RustyFiles install exists, to clear a stuck `taskbar-autohide-before = 0`
        //   left behind by a crash that happened before `rustwind` started or after fallback.
        let one_shot_outage_check = !self.autohide_checked_this_outage && obs.known_exe_present;
        if obs.taskbar_hidden || one_shot_outage_check {
            let cooldown_ok = self.last_rescue_at.is_none_or(|t| {
                obs.now_secs.saturating_sub(t) >= TASKBAR_RESCUE_COOLDOWN_SECS
            });
            if cooldown_ok {
                self.autohide_checked_this_outage = true;
                self.last_rescue_at = Some(obs.now_secs);
                return DockAction::RescueExplorerTaskbar {
                    was_armed_crash: self.armed,
                };
            }
        }

        DockAction::None
    }
}

/// Live Stage-A dock watchdog owned by `rustwind`'s daemon loop.
pub struct StageADockWatchdog {
    state: DockWatchdogState,
    known_exe: Option<PathBuf>,
    cached_dock_pid: u32,
}

impl StageADockWatchdog {
    pub fn new() -> Self {
        Self {
            state: DockWatchdogState::default(),
            known_exe: discover_fallback_rustyfiles_exe(),
            cached_dock_pid: 0,
        }
    }

    /// Lightweight non-blocking tick executed in `rustwind`'s daemon loop.
    pub fn tick(
        &mut self,
        mode_active: bool,
        shutdown_requested: bool,
        now_secs: u64,
        live_procs: &[(u32, u32, String)],
        osd_queue: &Arc<rustwin_vram::ipc::OsdRingQueue>,
    ) {
        if DOCK_DISABLED_BY_SETTINGS.swap(false, Ordering::AcqRel) {
            self.state.disarm();
        }
        // Never mutate state machine or consume retry budget during shutdown or while worker is busy.
        if shutdown_requested || DOCK_WATCHDOG_BUSY.load(Ordering::Acquire) {
            return;
        }

        // True Stage-A check: `Winlogon\Shell` is NOT Stage B AND Explorer owns a real `Shell_TrayWnd`
        // (iterating ALL `Shell_TrayWnd` via `FindWindowExW`, never fooled by RustyFiles's Stage-A tray host).
        let trays = find_explorer_taskbar_hwnds(live_procs);
        let stage_a_enabled =
            mode_active && !nt_basis::is_stage_b_shell_configured() && trays.primary.is_some();

        let maintenance_active = is_deploy_lock_active()
            || live_procs.iter().any(|(_, _, n)| {
                let lower = exe_basename_lower(n);
                matches!(lower.as_str(), "rustwin-setup.exe" | "msiexec.exe")
            });

        let any_rustyfiles_alive = live_procs
            .iter()
            .any(|(_, _, n)| exe_basename_lower(n) == "rustyfiles.exe");

        let dock_pid = find_live_rustyfiles_dock_pid();
        let dock_alive = if dock_pid == 0 {
            self.cached_dock_pid = 0;
            false
        } else if dock_pid == self.cached_dock_pid {
            true
        } else if let Some(p) = resolve_verified_rustyfiles_exe(dock_pid) {
            self.known_exe = Some(p);
            self.cached_dock_pid = dock_pid;
            true
        } else {
            self.cached_dock_pid = 0;
            false
        };

        // Zero-OpenProcess check using already-matched Explorer taskbar HWNDs.
        let taskbar_hidden = !dock_alive
            && trays
                .all
                .iter()
                .any(|&(h, _)| unsafe { IsWindowVisible(h) == 0 });

        let action = self.state.step_state(DockObservation {
            enabled: stage_a_enabled,
            maintenance_active,
            dock_alive,
            any_rustyfiles_alive,
            known_exe_present: self.known_exe.is_some(),
            taskbar_hidden,
            now_secs,
        });

        if action == DockAction::None {
            return;
        }

        if DOCK_WATCHDOG_BUSY
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }

        let exe_opt = self.known_exe.clone();
        let osd = Arc::clone(osd_queue);
        let spawned = std::thread::Builder::new()
            .name("rustwind-dock-watchdog".into())
            .spawn(move || {
                let _busy = BusyClearGuard(&DOCK_WATCHDOG_BUSY);
                execute_watchdog_action(action, exe_opt.as_deref(), &osd);
            });
        if spawned.is_err() {
            DOCK_WATCHDOG_BUSY.store(false, Ordering::Release);
        }
    }
}

fn exe_basename_lower(raw: &str) -> String {
    raw.rsplit(['\\', '/'])
        .next()
        .unwrap_or(raw)
        .to_ascii_lowercase()
}

/// Checks Admin-ACL `%ProgramData%\RustWin\elevated\deploy.lock` created by `deploy-rustwin-v4-uiux.ps1` `[7/8]`.
fn is_deploy_lock_active() -> bool {
    let lock = paths::program_data_elevated_dir().join("deploy.lock");
    let Ok(meta) = fs::symlink_metadata(&lock) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    meta.modified()
        .ok()
        .and_then(|mt| SystemTime::now().duration_since(mt).ok())
        .is_some_and(|age| age.as_secs() <= DEPLOY_LOCK_MAX_AGE_SECS)
}

/// Checks RustyFiles's permanent hidden Stage-A dock control window (`RustyfilesDockSystem`).
/// Unlike `DockCorner` or `DockBackdropLayered`, this window lives for the entire lifetime of
/// `rustyfiles.exe --dock` (including fullscreen games/video, `Off`, `MergeBar`, `Blur`, and `autohide`).
pub(crate) fn find_live_rustyfiles_dock_pid() -> u32 {
    let w = to_wide_nul("RustyfilesDockSystem");
    let mut prev = 0isize;
    for _ in 0..16 {
        let hwnd = unsafe { FindWindowExW(0, prev, w.as_ptr(), std::ptr::null()) };
        if hwnd == 0 {
            break;
        }
        let mut pid = 0u32;
        unsafe {
            let _ = GetWindowThreadProcessId(hwnd, &mut pid);
        }
        if pid > 4 {
            return pid;
        }
        prev = hwnd;
    }
    // Fallback check on HWND_MESSAGE if a future RustyFiles build hosts it as a message-only window.
    let hwnd_msg = unsafe { FindWindowExW(-3, 0, w.as_ptr(), std::ptr::null()) };
    if hwnd_msg != 0 {
        let mut pid = 0u32;
        unsafe {
            let _ = GetWindowThreadProcessId(hwnd_msg, &mut pid);
        }
        if pid > 4 {
            return pid;
        }
    }
    0
}

fn query_process_image_path(pid: u32) -> Option<PathBuf> {
    if pid <= 4 {
        return None;
    }
    let h = rustwin_vram::gpu_prio::audited_open_process(
        PROCESS_QUERY_LIMITED_INFORMATION,
        pid,
        None,
    );
    if h == 0 {
        return None;
    }
    let mut buf = vec![0u16; 1024];
    let mut len = buf.len() as u32;
    let ok = unsafe { QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len) != 0 };
    unsafe {
        let _ = CloseHandle(h);
    }
    if !ok || len == 0 {
        return None;
    }
    buf.truncate(len as usize);
    Some(PathBuf::from(String::from_utf16_lossy(&buf)))
}

fn is_valid_rustyfiles_exe_path(p: &Path) -> bool {
    p.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("rustyfiles.exe"))
        && paths::is_safe_local_path(p, false)
        && paths::has_no_reparse_in_chain(p)
}

fn resolve_verified_rustyfiles_exe(pid: u32) -> Option<PathBuf> {
    let p = query_process_image_path(pid)?;
    is_valid_rustyfiles_exe_path(&p).then_some(p)
}

/// Discovers a fallback `rustyfiles.exe` strictly via `sibling_exe` and `SHGetKnownFolderPath`
/// (never untrusted env vars, never hardcoded personal workstation paths).
/// Live dock detection via `RustyfilesDockSystem` dynamically captures any portable install path.
fn discover_fallback_rustyfiles_exe() -> Option<PathBuf> {
    let mut candidates = Vec::new();
    candidates.push(paths::sibling_exe("rustyfiles.exe"));
    if let Some(pf) = known_folder_path(&FOLDERID_PROGRAM_FILES) {
        candidates.push(pf.join("RustyFiles").join("rustyfiles.exe"));
        candidates.push(pf.join("RustyFiles").join("current").join("rustyfiles.exe"));
    }
    if let Some(local) = known_folder_path(&FOLDERID_LOCAL_APP_DATA) {
        candidates.push(local.join("RustyFiles").join("rustyfiles.exe"));
        candidates.push(
            local
                .join("RustyFiles")
                .join("current")
                .join("rustyfiles.exe"),
        );
    }
    candidates
        .into_iter()
        .find(|c| is_valid_rustyfiles_exe_path(c))
}

/// Returns candidate RustyFiles data directories in priority order (portable sibling `data/`,
/// Velopack parent `../data/`, then `SHGetKnownFolderPath(FOLDERID_RoamingAppData)\rustyfiles`).
fn candidate_data_dirs(exe: Option<&Path>) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(p) = exe
        && let Some(parent) = p.parent()
    {
        dirs.push(parent.join("data"));
        // Velopack portable layout: `<root>\current\rustyfiles.exe` -> `<root>\data`.
        if parent
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("current"))
            && let Some(grandparent) = parent.parent()
        {
            dirs.push(grandparent.join("data"));
        }
    }
    if let Some(roaming) = known_folder_path(&FOLDERID_ROAMING_APP_DATA) {
        dirs.push(roaming.join("rustyfiles"));
    }
    dirs
}

/// Handle-based, reparse-safe bounded file read suitable for High-IL callers reading user files:
/// 1. Verifies parent chain contains no reparse points (`has_no_reparse_in_chain`).
/// 2. Opens leaf with `FILE_FLAG_OPEN_REPARSE_POINT` (never follows leaf symlinks).
/// 3. Checks `GetFileInformationByHandle` on the opened HANDLE (`!REPARSE_POINT && !DIRECTORY`).
/// 4. Reads at most `MAX_SETTINGS_BYTES + 1` bytes via `Read::take` (zero metadata-vs-read TOCTOU).
fn read_bounded_utf8_lossy_no_reparse(path: &Path) -> Option<String> {
    if !paths::has_no_reparse_in_chain(path) {
        return None;
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .ok()?;
    let mut info = std::mem::MaybeUninit::<ByHandleFileInformation>::zeroed();
    // SAFETY: `file.as_raw_handle()` is a valid open file handle for the duration of this call.
    let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle() as isize, info.as_mut_ptr()) };
    if ok == 0 {
        return None;
    }
    let info = unsafe { info.assume_init() };
    if (info.dw_file_attributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0 {
        return None;
    }
    let mut buf = Vec::new();
    file.take(MAX_SETTINGS_BYTES + 1)
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() as u64 > MAX_SETTINGS_BYTES {
        return None;
    }
    Some(String::from_utf8_lossy(&buf).into_owned())
}

/// Loads `settings.toml` and `taskbar-autohide-before` from ONE authoritative data directory
/// (prevents split-brain between portable and `%APPDATA%` installs).
fn load_rustyfiles_state(exe: Option<&Path>) -> (Option<RustyFilesDockSettings>, Option<bool>) {
    let dirs = candidate_data_dirs(exe);
    let mut authoritative_dir: Option<PathBuf> = None;
    let mut settings = None;

    for dir in &dirs {
        let sp = dir.join("settings.toml");
        if let Some(txt) = read_bounded_utf8_lossy_no_reparse(&sp) {
            settings = Some(parse_rustyfiles_settings(&txt));
            authoritative_dir = Some(dir.clone());
            break;
        }
    }

    let note_dir = authoritative_dir.or_else(|| {
        dirs.into_iter()
            .find(|d| d.join("taskbar-autohide-before").is_file())
    });
    let note_val = note_dir.and_then(|d| {
        let txt = read_bounded_utf8_lossy_no_reparse(&d.join("taskbar-autohide-before"))?;
        match txt.trim() {
            "0" => Some(false),
            "1" => Some(true),
            _ => None,
        }
    });

    (settings, note_val)
}

struct ExplorerTrays {
    primary: Option<(isize, u32)>,
    all: Vec<(isize, u32)>,
}

/// Enumerates ALL `Shell_TrayWnd` and `Shell_SecondaryTrayWnd` windows owned by `explorer.exe`
/// (matched against already-collected `live_procs`, zero `OpenProcess` calls on the hot path).
fn find_explorer_taskbar_hwnds(live_procs: &[(u32, u32, String)]) -> ExplorerTrays {
    let mut primary = None;
    let mut all = Vec::new();
    for (is_primary_cls, cls) in [(true, "Shell_TrayWnd"), (false, "Shell_SecondaryTrayWnd")] {
        let w = to_wide_nul(cls);
        let mut prev = 0isize;
        for _ in 0..32 {
            let hwnd = unsafe { FindWindowExW(0, prev, w.as_ptr(), std::ptr::null()) };
            if hwnd == 0 {
                break;
            }
            let mut pid = 0u32;
            unsafe {
                let _ = GetWindowThreadProcessId(hwnd, &mut pid);
            }
            let is_explorer = pid > 4
                && live_procs
                    .iter()
                    .any(|(p, _, n)| *p == pid && exe_basename_lower(n) == "explorer.exe");
            if is_explorer {
                if is_primary_cls && primary.is_none() {
                    primary = Some((hwnd, pid));
                }
                all.push((hwnd, pid));
            }
            prev = hwnd;
        }
    }
    ExplorerTrays { primary, all }
}

/// Sends `ABM_GETSTATE` or `ABM_SETSTATE` directly to Explorer's `Shell_TrayWnd` via `WM_COPYDATA`
/// with a strict 400ms `SendMessageTimeoutW` ceiling (never deadlocks even if Explorer hangs).
fn send_explorer_appbar_state(
    tray_hwnd: isize,
    explorer_pid: u32,
    abm_message: u32,
    lparam: i64,
) -> Option<usize> {
    let block = encode_appbar_v3_state_msg(tray_hwnd, explorer_pid, abm_message, lparam);
    let cds = CopyDataStruct {
        dw_data: 0, // DW_APPBAR
        cb_data: block.len() as u32,
        lp_data: block.as_ptr(),
    };
    let mut answer: usize = 0;
    // SAFETY: `cds` and `block` live until `SendMessageTimeoutW` returns; Windows marshals WM_COPYDATA synchronously.
    let ok = unsafe {
        SendMessageTimeoutW(
            tray_hwnd,
            WM_COPYDATA,
            tray_hwnd as usize,
            (&raw const cds) as isize,
            SMTO_ABORTIFHUNG | SMTO_BLOCK,
            EXPLORER_APPBAR_TIMEOUT_MS,
            &mut answer,
        )
    };
    if ok != 0 { Some(answer) } else { None }
}

/// Restores visibility of all Explorer taskbar windows (primary + all secondary monitors) via
/// non-blocking `SetWindowPos(..., SWP_SHOWWINDOW | SWP_ASYNCWINDOWPOS)` and clears stuck
/// `ABS_AUTOHIDE` directly on Explorer's `Shell_TrayWnd` via 400ms-bounded `WM_COPYDATA`.
/// NEVER deletes files in user-writable directories under High-IL.
fn rescue_explorer_taskbar(
    live_procs: &[(u32, u32, String)],
    settings: Option<RustyFilesDockSettings>,
    autohide_note: Option<bool>,
    was_armed_crash: bool,
) -> bool {
    let trays = find_explorer_taskbar_hwnds(live_procs);
    if trays.all.is_empty() {
        return false;
    }
    let mut changed = false;

    for &(h, _) in &trays.all {
        if unsafe { IsWindowVisible(h) == 0 } {
            unsafe {
                let _ = SetWindowPos(
                    h,
                    0,
                    0,
                    0,
                    0,
                    0,
                    SWP_NOMOVE
                        | SWP_NOSIZE
                        | SWP_NOZORDER
                        | SWP_NOACTIVATE
                        | SWP_SHOWWINDOW
                        | SWP_ASYNCWINDOWPOS,
                );
            }
            changed = true;
        }
    }

    // Target Explorer's primary `Shell_TrayWnd` strictly (never a secondary monitor tray window).
    if let Some((primary_hwnd, explorer_pid)) = trays.primary
        && should_clear_stuck_autohide(autohide_note, settings, was_armed_crash)
        && let Some(state) =
            send_explorer_appbar_state(primary_hwnd, explorer_pid, ABM_GETSTATE, 0)
        && (state & ABS_AUTOHIDE) != 0
        && send_explorer_appbar_state(primary_hwnd, explorer_pid, ABM_SETSTATE, ABS_ALWAYSONTOP)
            .is_some()
        && let Some(after) =
            send_explorer_appbar_state(primary_hwnd, explorer_pid, ABM_GETSTATE, 0)
        && (after & ABS_AUTOHIDE) == 0
    {
        changed = true;
    }

    if changed {
        DOCK_WATCHDOG_RESCUES_TOTAL.fetch_add(1, Ordering::Relaxed);
    }
    changed
}

fn execute_watchdog_action(
    action: DockAction,
    exe_opt: Option<&Path>,
    osd_queue: &Arc<rustwin_vram::ipc::OsdRingQueue>,
) {
    if crate::SHUTDOWN_REQUESTED.load(Ordering::Acquire) {
        return;
    }
    let (settings, autohide_note) = load_rustyfiles_state(exe_opt);
    let live = rustwin_vram::telemetry::list_processes_with_parent();
    let ru = paths::is_ui_russian();

    match action {
        DockAction::None => {}
        DockAction::RescueExplorerTaskbar { was_armed_crash } => {
            if settings.is_some_and(|s| !s.dock_enabled) {
                DOCK_DISABLED_BY_SETTINGS.store(true, Ordering::Release);
            }
            let _ = rescue_explorer_taskbar(&live, settings, autohide_note, was_armed_crash);
        }
        DockAction::FallbackToExplorerWithNotice => {
            if settings.is_some_and(|s| !s.dock_enabled) {
                DOCK_DISABLED_BY_SETTINGS.store(true, Ordering::Release);
                return;
            }
            let _ = rescue_explorer_taskbar(&live, settings, autohide_note, true);
            osd_queue.push(rustwin_vram::ipc::OsdEvent {
                title: if ru {
                    "ПАНЕЛЬ WINDOWS ВОССТАНОВЛЕНА".into()
                } else {
                    "WINDOWS TASKBAR RESTORED".into()
                },
                value: if ru {
                    "Док вылетел повторно — показана штатная панель".into()
                } else {
                    "Dock crashed repeatedly — Explorer taskbar restored".into()
                },
                pct: 100,
                tone: "amber".into(),
            });
        }
        DockAction::RestartDock { mode } => {
            // Re-verify maintenance / shutdown / dock liveness BEFORE touching Explorer or spawning.
            let installer_active = live.iter().any(|(_, _, n)| {
                let b = exe_basename_lower(n);
                matches!(b.as_str(), "rustwin-setup.exe" | "msiexec.exe")
            });
            if crate::SHUTDOWN_REQUESTED.load(Ordering::Acquire)
                || is_deploy_lock_active()
                || installer_active
                || find_live_rustyfiles_dock_pid() != 0
            {
                return;
            }

            // Respect user disabling dock in `settings.toml` BEFORE touching Explorer or restarting.
            if settings.is_some_and(|s| !s.dock_enabled) {
                DOCK_DISABLED_BY_SETTINGS.store(true, Ordering::Release);
                return;
            }

            // Always rescue Explorer's taskbar first so the user is never left without a taskbar
            // even if relaunch fails under heavy memory pressure.
            let _ = rescue_explorer_taskbar(&live, settings, autohide_note, true);

            let Some(exe) = exe_opt else { return };
            if !is_valid_rustyfiles_exe_path(exe) {
                return;
            }

            let any_rf_now = live
                .iter()
                .any(|(_, _, n)| exe_basename_lower(n) == "rustyfiles.exe");
            let arg = match (mode, any_rf_now) {
                (_, true) => "--dock",
                (RestartMode::DockOnly, false) | (RestartMode::Background, false) => "--background",
            };

            if nt_basis::spawn_medium_integrity(exe, &[arg], false) {
                DOCK_WATCHDOG_RESTARTS_TOTAL.fetch_add(1, Ordering::Relaxed);
                osd_queue.push(rustwin_vram::ipc::OsdEvent {
                    title: if ru {
                        "ПАНЕЛЬ ЗАДАЧ ВОССТАНОВЛЕНА".into()
                    } else {
                        "DOCK AUTO-RESTORED".into()
                    },
                    value: if ru {
                        "RustyFiles Dock перезапущен после сбоя".into()
                    } else {
                        "RustyFiles Dock restarted after crash".into()
                    },
                    pct: 100,
                    tone: "cyan".into(),
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn obs(now_secs: u64, dock_alive: bool) -> DockObservation {
        DockObservation {
            enabled: true,
            maintenance_active: false,
            dock_alive,
            any_rustyfiles_alive: dock_alive,
            known_exe_present: true,
            taskbar_hidden: !dock_alive,
            now_secs,
        }
    }

    #[test]
    fn parse_settings_handles_bom_nested_arrays_multiline_strings_and_tables() {
        // Real-world RustyFiles `settings.toml` places nested multiline array `window_display`
        // (with a line starting with `    [`) BEFORE top-level keys or table headers!
        let raw = "\u{FEFF}# comment\r\n\
                   window_display = [\r\n\
                       \"78692035-3a04-52f3-a2bf-1133155ae828\",\r\n\
                       [\r\n\
                       895.0,\r\n\
                       146.0,\r\n\
                   ],\r\n\
                   ]\r\n\
                   note = \"\"\"\r\n\
                   [not_a_table]\r\n\
                   dock_enabled = false\r\n\
                   \"\"\"\r\n\
                   dock_enabled = false # first\r\n\
                   dock_enabled = true # last top-level wins\r\n\
                   shell_hide_taskbar = true\r\n\
                   shell_taskbar_fully_hidden = true\r\n\
                   [dialog_last_folders]\r\n\
                   dock_enabled = false\r\n\
                   shell_hide_taskbar = false\r\n";
        let s = parse_rustyfiles_settings(raw);
        assert!(s.dock_enabled);
        assert!(s.shell_hide_taskbar);
        assert!(s.shell_taskbar_fully_hidden);
    }

    #[test]
    fn parse_settings_empty_uses_rustyfiles_defaults() {
        let s = parse_rustyfiles_settings("");
        assert!(!s.dock_enabled);
        assert!(s.shell_hide_taskbar); // matches rf-app default_true
        assert!(!s.shell_taskbar_fully_hidden);
    }

    #[test]
    fn autohide_clear_respects_user_preference_and_requires_armed_crash_when_no_note() {
        // Explicit user-had-autohide-OFF note -> clear even on boot check.
        assert!(should_clear_stuck_autohide(Some(false), None, false));
        // Explicit user-had-autohide-ON note -> never override user.
        assert!(!should_clear_stuck_autohide(
            Some(true),
            Some(RustyFilesDockSettings {
                dock_enabled: true,
                shell_hide_taskbar: true,
                shell_taskbar_fully_hidden: true,
            }),
            true,
        ));
        // Incident case: note absent, armed dock crashed, dock_enabled && hide && fully_hidden -> clear.
        assert!(should_clear_stuck_autohide(
            None,
            Some(RustyFilesDockSettings {
                dock_enabled: true,
                shell_hide_taskbar: true,
                shell_taskbar_fully_hidden: true,
            }),
            true,
        ));
        // Voluntary AutoHide on boot (not an armed dock crash, no note) -> NEVER clobber user!
        assert!(!should_clear_stuck_autohide(
            None,
            Some(RustyFilesDockSettings {
                dock_enabled: true,
                shell_hide_taskbar: true,
                shell_taskbar_fully_hidden: true,
            }),
            false,
        ));
        // Dock disabled in settings -> NEVER clobber user AutoHide!
        assert!(!should_clear_stuck_autohide(
            None,
            Some(RustyFilesDockSettings {
                dock_enabled: false,
                shell_hide_taskbar: true,
                shell_taskbar_fully_hidden: true,
            }),
            true,
        ));
    }

    #[test]
    fn appbar_v3_wire_encoding_matches_windows_abi() {
        let buf = encode_appbar_v3_state_msg(0x0002_002E, 5468, ABM_SETSTATE, ABS_ALWAYSONTOP);
        assert_eq!(buf.len(), 0x40);
        assert_eq!(u32::from_le_bytes(buf[0x00..0x04].try_into().unwrap()), 0x28);
        assert_eq!(
            u32::from_le_bytes(buf[0x04..0x08].try_into().unwrap()),
            0x0002_002E
        );
        assert_eq!(
            i64::from_le_bytes(buf[0x20..0x28].try_into().unwrap()),
            ABS_ALWAYSONTOP
        );
        assert_eq!(
            u32::from_le_bytes(buf[0x28..0x2C].try_into().unwrap()),
            ABM_SETSTATE
        );
        assert_eq!(
            u32::from_le_bytes(buf[0x38..0x3C].try_into().unwrap()),
            5468
        );
    }

    #[test]
    fn deploy_race_prevented_when_dock_not_yet_armed() {
        let mut wd = DockWatchdogState::default();
        assert_eq!(wd.step_state(obs(100, true)), DockAction::None);
        assert_eq!(wd.step_state(obs(105, true)), DockAction::None);
        assert!(!wd.armed);
        assert_eq!(wd.step_state(obs(106, false)), DockAction::None);
        assert_eq!(wd.step_state(obs(115, false)), DockAction::None);
        assert_eq!(
            wd.step_state(obs(116, false)),
            DockAction::RescueExplorerTaskbar {
                was_armed_crash: false
            }
        );
        assert_eq!(wd.step_state(obs(125, false)), DockAction::None);
    }

    #[test]
    fn armed_dock_restarts_then_stays_in_fallback_even_past_rolling_window() {
        let mut wd = DockWatchdogState::default();
        assert_eq!(wd.step_state(obs(0, true)), DockAction::None);
        assert_eq!(wd.step_state(obs(15, true)), DockAction::None);
        assert!(wd.armed);

        // Crash 1 at t=20 -> t=30 RestartDock(Background), next=45.
        assert_eq!(wd.step_state(obs(20, false)), DockAction::None);
        assert_eq!(wd.step_state(obs(29, false)), DockAction::None);
        assert_eq!(
            wd.step_state(obs(30, false)),
            DockAction::RestartDock {
                mode: RestartMode::Background
            }
        );
        // Crash 2 at t=45, next=75.
        assert_eq!(wd.step_state(obs(44, false)), DockAction::None);
        assert_eq!(
            wd.step_state(obs(45, false)),
            DockAction::RestartDock {
                mode: RestartMode::Background
            }
        );
        // Crash 3 at t=75, next=135.
        assert_eq!(wd.step_state(obs(74, false)), DockAction::None);
        assert_eq!(
            wd.step_state(obs(75, false)),
            DockAction::RestartDock {
                mode: RestartMode::Background
            }
        );
        // Must wait until t=135 (full final startup window) before fallback.
        assert_eq!(wd.step_state(obs(134, false)), DockAction::None);
        assert_eq!(
            wd.step_state(obs(135, false)),
            DockAction::FallbackToExplorerWithNotice
        );

        // Regression test: even AFTER 600s rolling window expires (t=900), MUST NOT restart again!
        let mut still_down = obs(900, false);
        still_down.taskbar_hidden = false;
        assert_eq!(wd.step_state(still_down), DockAction::None);
    }

    #[test]
    fn dock_crash_with_live_background_process_launches_dock_only() {
        let mut wd = DockWatchdogState::default();
        wd.step_state(obs(0, true));
        wd.step_state(obs(20, true));
        assert!(wd.armed);

        // Main OOM scenario: `--dock` died, `--background` / File Manager is still alive.
        let mut bg_alive = obs(30, false);
        bg_alive.any_rustyfiles_alive = true;
        assert_eq!(wd.step_state(bg_alive), DockAction::None);
        bg_alive.now_secs = 40;
        assert_eq!(
            wd.step_state(bg_alive),
            DockAction::RestartDock {
                mode: RestartMode::DockOnly
            }
        );
    }

    #[test]
    fn stable_uptime_resets_crash_budget_and_outage_flag() {
        let mut wd = DockWatchdogState::default();
        wd.step_state(obs(0, true));
        wd.step_state(obs(20, true));
        wd.step_state(obs(30, false));
        assert_eq!(
            wd.step_state(obs(40, false)),
            DockAction::RestartDock {
                mode: RestartMode::Background
            }
        );
        assert_eq!(wd.restart_times.len(), 1);

        // Dock recovers and stays alive 120s -> budget resets.
        wd.step_state(obs(50, true));
        wd.step_state(obs(170, true));
        assert!(wd.restart_times.is_empty());
        assert!(!wd.fallback_notified);
        assert!(!wd.autohide_checked_this_outage);
    }

    #[test]
    fn disarm_stops_restarts_after_user_disables_dock() {
        let mut wd = DockWatchdogState::default();
        wd.step_state(obs(0, true));
        wd.step_state(obs(20, true));
        assert!(wd.armed);
        wd.disarm();
        assert!(!wd.armed);
        let mut o = obs(30, false);
        o.taskbar_hidden = false;
        assert_eq!(wd.step_state(o), DockAction::None);
        o.now_secs = 50;
        // One-shot outage check runs once, never RestartDock or FallbackToExplorerWithNotice.
        assert_eq!(
            wd.step_state(o),
            DockAction::RescueExplorerTaskbar {
                was_armed_crash: false
            }
        );
        o.now_secs = 200;
        assert_eq!(wd.step_state(o), DockAction::None);
    }

    #[test]
    fn stock_mode_and_maintenance_suspend_watchdog_completely() {
        let mut wd = DockWatchdogState::default();
        wd.step_state(obs(0, true));
        wd.step_state(obs(20, true));
        assert!(wd.armed);

        let mut maint = obs(30, false);
        maint.maintenance_active = true;
        assert_eq!(wd.step_state(maint), DockAction::None);

        let mut stock = obs(50, false);
        stock.enabled = false;
        assert_eq!(wd.step_state(stock), DockAction::None);
    }
}
