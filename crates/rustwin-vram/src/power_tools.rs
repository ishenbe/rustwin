//! Pure-Rust Win32 Power, Display-Off, UEFI/WinRE Reboot & Servicing Diagnostics (`power_tools.rs`).
//!
//! Apache-2.0, zero external crates (`std`-only), Windows-only native implementation:
//! 1. **Awake / Keep-Alive (`AwakeGuard`, `acquire_awake`, `run_awake_blocking`):**
//!    Combines kernel power requests (`PowerCreateRequest` / `PowerSetRequest`) with
//!    `SetThreadExecutionState` and RAII `Drop` cleanup so system/display sleep is always restored.
//!    Process-bound keep-alive (`--until-pid`) polls `crate::radar::snapshot_processes_nt()`
//!    (`NtQuerySystemInformation(5)`) with PID-reuse protection and zero per-process handles.
//! 2. **1-Click Display-Off (`turn_monitors_off`):**
//!    Posts `WM_SYSCOMMAND(SC_MONITORPOWER, 2)` via a temporary hidden `STATIC` window
//!    (pumping its queue before destruction, with foreground/broadcast fallback).
//! 3. **Safe Reboot to UEFI Firmware & WinRE (`is_uefi_firmware`, `reboot_to_uefi_bios`, `reboot_to_winre`):**
//!    Validates explicit confirmation, UEFI firmware type (for `/fw`), elevation, and fail-closed
//!    journaling (`crate::journal::record_before_mutation`) before invoking
//!    `%SystemRoot%\System32\shutdown.exe` resolved via `GetSystemDirectoryW`.
//! 4. **Read-Only Pending Reboot & `CBS.log` Fault Inspector:**
//!    Checks all standard CBS / Windows Update / Session Manager / ComputerName / `WinSxS\pending.xml`
//!    reboot triggers non-elevated, scans the tail of `%SystemRoot%\Logs\CBS\CBS.log`, and decodes
//!    common Windows Update / SFC / DISM HRESULT codes in Russian and English.

#![cfg(windows)]

use std::collections::HashSet;
use std::ffi::{OsStr, c_void};
use std::fs::{self, File};
use std::io::{ErrorKind, Read, Seek, SeekFrom};
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;
use std::ptr::null_mut;
use std::thread;
use std::time::{Duration, Instant};

use crate::journal::record_before_mutation;
use crate::nt_basis::is_process_elevated;
use crate::paths::system_drive_letter;
use crate::radar::snapshot_processes_nt;

// ============================================================================
// Win32 constants, ABI structs & FFI declarations
// ============================================================================

const INVALID_HANDLE_VALUE: isize = -1;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

const POWER_REQUEST_CONTEXT_VERSION: u32 = 0;
const POWER_REQUEST_CONTEXT_SIMPLE_STRING: u32 = 0x0000_0001;
const POWER_REQUEST_DISPLAY_REQUIRED: u32 = 0;
const POWER_REQUEST_SYSTEM_REQUIRED: u32 = 1;
const POWER_REQUEST_EXECUTION_REQUIRED: u32 = 3;

const ES_SYSTEM_REQUIRED: u32 = 0x0000_0001;
const ES_DISPLAY_REQUIRED: u32 = 0x0000_0002;
const ES_CONTINUOUS: u32 = 0x8000_0000;

const FIRMWARE_TYPE_UEFI: u32 = 2;

const WM_SYSCOMMAND: u32 = 0x0112;
const SC_MONITORPOWER: usize = 0xF170;
const MONITOR_POWER_OFF: isize = 2;
const HWND_BROADCAST: isize = 0xFFFF;
const WS_POPUP: u32 = 0x8000_0000;
const PM_REMOVE: u32 = 0x0001;

const HKEY_LOCAL_MACHINE: isize = -2147483646isize;
const KEY_READ: u32 = 0x0002_0019;
const KEY_WOW64_64KEY: u32 = 0x0100;
const REG_SZ: u32 = 1;
const REG_EXPAND_SZ: u32 = 2;
const REG_MULTI_SZ: u32 = 7;
const ERROR_SUCCESS: u32 = 0;
const ERROR_MORE_DATA: u32 = 234;

const MAX_MONITOR_OFF_DELAY_MS: u32 = 2000;
const MAX_CBS_TAIL_BYTES: usize = 512 * 1024;
const DEFAULT_MAX_CBS_FAULTS: usize = 64;

#[repr(C)]
#[derive(Clone, Copy)]
#[allow(dead_code)]
struct ReasonContextDetailed {
    localized_reason_module: isize,
    localized_reason_id: u32,
    reason_string_count: u32,
    reason_strings: *mut *mut u16,
}

#[repr(C)]
#[allow(dead_code)]
union ReasonContextReason {
    detailed: ReasonContextDetailed,
    simple_reason_string: *mut u16,
}

/// Exact Win32 `REASON_CONTEXT` ABI (32 bytes on x64, 24 bytes on x86).
#[repr(C)]
struct ReasonContext {
    version: u32,
    flags: u32,
    reason: ReasonContextReason,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Point {
    x: i32,
    y: i32,
}

#[repr(C)]
struct Msg {
    hwnd: isize,
    message: u32,
    wparam: usize,
    lparam: isize,
    time: u32,
    pt: Point,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn PowerCreateRequest(context: *const ReasonContext) -> isize;
    fn PowerSetRequest(power_request: isize, request_type: u32) -> i32;
    fn PowerClearRequest(power_request: isize, request_type: u32) -> i32;
    fn SetThreadExecutionState(es_flags: u32) -> u32;
    fn CloseHandle(h_object: isize) -> i32;
    fn GetFirmwareType(firmware_type: *mut u32) -> i32;
    fn GetSystemDirectoryW(lp_buffer: *mut u16, u_size: u32) -> u32;
    fn GetSystemWindowsDirectoryW(lp_buffer: *mut u16, u_size: u32) -> u32;
    fn GetLastError() -> u32;
}

#[link(name = "user32")]
unsafe extern "system" {
    fn CreateWindowExW(
        dw_ex_style: u32,
        lp_class_name: *const u16,
        lp_window_name: *const u16,
        dw_style: u32,
        x: i32,
        y: i32,
        n_width: i32,
        n_height: i32,
        h_wnd_parent: isize,
        h_menu: isize,
        h_instance: isize,
        lp_param: *const c_void,
    ) -> isize;
    fn DestroyWindow(h_wnd: isize) -> i32;
    fn GetForegroundWindow() -> isize;
    fn PostMessageW(h_wnd: isize, msg: u32, w_param: usize, l_param: isize) -> i32;
    fn PeekMessageW(
        lp_msg: *mut Msg,
        h_wnd: isize,
        w_msg_filter_min: u32,
        w_msg_filter_max: u32,
        w_remove_msg: u32,
    ) -> i32;
    fn DispatchMessageW(lp_msg: *const Msg) -> isize;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn RegOpenKeyExW(
        h_key: isize,
        lp_sub_key: *const u16,
        ul_options: u32,
        sam_desired: u32,
        phk_result: *mut isize,
    ) -> u32;
    fn RegQueryValueExW(
        h_key: isize,
        lp_value_name: *const u16,
        lp_reserved: *mut u32,
        lp_type: *mut u32,
        lp_data: *mut u8,
        lpcb_data: *mut u32,
    ) -> u32;
    fn RegCloseKey(h_key: isize) -> u32;
}

// ============================================================================
// Internal RAII & path/registry helpers
// ============================================================================

struct RegKeyGuard(isize);

impl Drop for RegKeyGuard {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe {
                let _ = RegCloseKey(self.0);
            }
            self.0 = 0;
        }
    }
}

struct HwndGuard(isize);

impl Drop for HwndGuard {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe {
                let _ = DestroyWindow(self.0);
            }
            self.0 = 0;
        }
    }
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

fn system32_dir() -> PathBuf {
    let mut buf = [0u16; 512];
    let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if len > 0 && len < buf.len() {
        PathBuf::from(String::from_utf16_lossy(&buf[..len]))
    } else {
        PathBuf::from(format!("{}:\\Windows\\System32", system_drive_letter()))
    }
}

fn windows_dir() -> PathBuf {
    let mut buf = [0u16; 512];
    let len = unsafe { GetSystemWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if len > 0 && len < buf.len() {
        PathBuf::from(String::from_utf16_lossy(&buf[..len]))
    } else {
        PathBuf::from(format!("{}:\\Windows", system_drive_letter()))
    }
}

fn system32_exe(exe_name: &str) -> PathBuf {
    system32_dir().join(exe_name)
}

fn reg_key_exists(root: isize, subkey: &str) -> bool {
    let sk = to_wide_nul(subkey);
    let mut hkey: isize = 0;
    let rc = unsafe { RegOpenKeyExW(root, sk.as_ptr(), 0, KEY_READ | KEY_WOW64_64KEY, &mut hkey) };
    if rc == ERROR_SUCCESS {
        let _guard = RegKeyGuard(hkey);
        true
    } else {
        false
    }
}

fn read_reg_string(root: isize, subkey: &str, value_name: &str) -> Option<String> {
    let sk = to_wide_nul(subkey);
    let vn = to_wide_nul(value_name);
    let mut hkey: isize = 0;
    if unsafe { RegOpenKeyExW(root, sk.as_ptr(), 0, KEY_READ | KEY_WOW64_64KEY, &mut hkey) }
        != ERROR_SUCCESS
    {
        return None;
    }
    let _guard = RegKeyGuard(hkey);

    let mut ty: u32 = 0;
    let mut bytes: u32 = 0;
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            vn.as_ptr(),
            null_mut(),
            &mut ty,
            null_mut(),
            &mut bytes,
        )
    };
    if rc != ERROR_SUCCESS || (ty != REG_SZ && ty != REG_EXPAND_SZ) {
        return None;
    }
    if bytes == 0 {
        return Some(String::new());
    }

    let mut words = vec![0u16; (bytes as usize).div_ceil(size_of::<u16>())];
    let mut cap = (words.len() * size_of::<u16>()) as u32;
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            vn.as_ptr(),
            null_mut(),
            &mut ty,
            words.as_mut_ptr().cast::<u8>(),
            &mut cap,
        )
    };
    if rc != ERROR_SUCCESS || (ty != REG_SZ && ty != REG_EXPAND_SZ) {
        return None;
    }

    let valid_u16 = (cap as usize / size_of::<u16>()).min(words.len());
    let slice = &words[..valid_u16];
    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    Some(String::from_utf16_lossy(&slice[..end]))
}

fn read_reg_multi_sz_raw(root: isize, subkey: &str, value_name: &str) -> Option<Vec<u16>> {
    let sk = to_wide_nul(subkey);
    let vn = to_wide_nul(value_name);
    let mut hkey: isize = 0;
    if unsafe { RegOpenKeyExW(root, sk.as_ptr(), 0, KEY_READ | KEY_WOW64_64KEY, &mut hkey) }
        != ERROR_SUCCESS
    {
        return None;
    }
    let _guard = RegKeyGuard(hkey);

    let mut bytes: u32 = 0;
    for _ in 0..4 {
        let mut ty: u32 = 0;
        let rc = unsafe {
            RegQueryValueExW(
                hkey,
                vn.as_ptr(),
                null_mut(),
                &mut ty,
                null_mut(),
                &mut bytes,
            )
        };
        if rc != ERROR_SUCCESS || ty != REG_MULTI_SZ {
            return None;
        }
        if bytes == 0 {
            return Some(Vec::new());
        }

        let mut words = vec![0u16; (bytes as usize).div_ceil(size_of::<u16>())];
        let mut cap = (words.len() * size_of::<u16>()) as u32;
        let rc = unsafe {
            RegQueryValueExW(
                hkey,
                vn.as_ptr(),
                null_mut(),
                &mut ty,
                words.as_mut_ptr().cast::<u8>(),
                &mut cap,
            )
        };
        if rc == ERROR_MORE_DATA {
            bytes = cap;
            continue;
        }
        if rc != ERROR_SUCCESS || ty != REG_MULTI_SZ {
            return None;
        }
        let valid_u16 = (cap as usize / size_of::<u16>()).min(words.len());
        words.truncate(valid_u16);
        return Some(words);
    }
    None
}

// ============================================================================
// 1. Awake / Keep-Alive (PowerCreateRequest + SetThreadExecutionState)
// ============================================================================

/// RAII keep-awake guard backed by a Win32 kernel Power Request handle and
/// `SetThreadExecutionState`. Dropping the guard always clears all active
/// power requests, closes the kernel handle, and restores normal sleep policy.
#[derive(Debug)]
pub struct AwakeGuard {
    request_handle: isize,
    keep_display: bool,
    execution_required: bool,
}

impl AwakeGuard {
    /// Returns `true` if this guard also prevents the display from turning off.
    pub fn keep_display(&self) -> bool {
        self.keep_display
    }

    /// Returns `true` if `PowerRequestExecutionRequired` was acquired to prevent Modern Standby
    /// (S0ix) process suspension after display-off.
    pub fn execution_required(&self) -> bool {
        self.execution_required
    }
}

impl Drop for AwakeGuard {
    fn drop(&mut self) {
        unsafe {
            if self.request_handle != 0 && self.request_handle != INVALID_HANDLE_VALUE {
                if self.execution_required {
                    let _ =
                        PowerClearRequest(self.request_handle, POWER_REQUEST_EXECUTION_REQUIRED);
                }
                if self.keep_display {
                    let _ = PowerClearRequest(self.request_handle, POWER_REQUEST_DISPLAY_REQUIRED);
                }
                let _ = PowerClearRequest(self.request_handle, POWER_REQUEST_SYSTEM_REQUIRED);
                let _ = CloseHandle(self.request_handle);
                self.request_handle = INVALID_HANDLE_VALUE;
            }
            let _ = SetThreadExecutionState(ES_CONTINUOUS);
        }
    }
}

/// Acquires a system keep-awake guard (`PowerRequestSystemRequired` +
/// `PowerRequestExecutionRequired` for Modern Standby S0ix laptops, plus
/// `PowerRequestDisplayRequired` when `keep_display` is `true`) paired with
/// `SetThreadExecutionState`.
pub fn acquire_awake(keep_display: bool, reason: &str) -> Result<AwakeGuard, String> {
    let trimmed = reason.trim();
    let effective_reason = if trimmed.is_empty() {
        "RustWin Awake"
    } else {
        trimmed
    };
    let mut reason_wide = to_wide_nul(effective_reason);

    let mut ctx: ReasonContext = unsafe { zeroed() };
    ctx.version = POWER_REQUEST_CONTEXT_VERSION;
    ctx.flags = POWER_REQUEST_CONTEXT_SIMPLE_STRING;
    ctx.reason = ReasonContextReason {
        simple_reason_string: reason_wide.as_mut_ptr(),
    };

    let handle = unsafe { PowerCreateRequest(&ctx) };
    if handle == 0 || handle == INVALID_HANDLE_VALUE {
        return Err(format!(
            "PowerCreateRequest failed: error {}",
            unsafe { GetLastError() }
        ));
    }

    if unsafe { PowerSetRequest(handle, POWER_REQUEST_SYSTEM_REQUIRED) } == 0 {
        let err = unsafe { GetLastError() };
        unsafe {
            let _ = CloseHandle(handle);
        }
        return Err(format!(
            "PowerSetRequest(SystemRequired) failed: error {err}"
        ));
    }

    // Acquire PowerRequestExecutionRequired (Win8+ / Win10 22H2+ / Win11 Modern Standby S0ix) so
    // overnight jobs are NOT suspended by Modern Standby 5 minutes after display-off.
    let execution_required =
        unsafe { PowerSetRequest(handle, POWER_REQUEST_EXECUTION_REQUIRED) } != 0;

    if keep_display && unsafe { PowerSetRequest(handle, POWER_REQUEST_DISPLAY_REQUIRED) } == 0 {
        let err = unsafe { GetLastError() };
        unsafe {
            if execution_required {
                let _ = PowerClearRequest(handle, POWER_REQUEST_EXECUTION_REQUIRED);
            }
            let _ = PowerClearRequest(handle, POWER_REQUEST_SYSTEM_REQUIRED);
            let _ = CloseHandle(handle);
        }
        return Err(format!(
            "PowerSetRequest(DisplayRequired) failed: error {err}"
        ));
    }

    let mut es_flags = ES_CONTINUOUS | ES_SYSTEM_REQUIRED;
    if keep_display {
        es_flags |= ES_DISPLAY_REQUIRED;
    }
    if unsafe { SetThreadExecutionState(es_flags) } == 0 {
        let err = unsafe { GetLastError() };
        unsafe {
            if execution_required {
                let _ = PowerClearRequest(handle, POWER_REQUEST_EXECUTION_REQUIRED);
            }
            if keep_display {
                let _ = PowerClearRequest(handle, POWER_REQUEST_DISPLAY_REQUIRED);
            }
            let _ = PowerClearRequest(handle, POWER_REQUEST_SYSTEM_REQUIRED);
            let _ = CloseHandle(handle);
        }
        return Err(format!("SetThreadExecutionState failed: error {err}"));
    }

    Ok(AwakeGuard {
        request_handle: handle,
        keep_display,
        execution_required,
    })
}

/// Blocks while holding an [`AwakeGuard`] until the optional timer (`minutes`) expires
/// or the optional target process (`until_pid`) exits.
///
/// Target PID monitoring uses `crate::radar::snapshot_processes_nt()`
/// (`NtQuerySystemInformation(5)`) with `(pid, create_time_100ns)` PID-reuse protection
/// and zero per-process handles.
pub fn run_awake_blocking(
    minutes: Option<u32>,
    until_pid: Option<u32>,
    keep_display: bool,
) -> Result<String, String> {
    let tracked_target = if let Some(pid) = until_pid {
        if pid == 0 {
            return Err("Invalid target PID 0 for until_pid.".into());
        }
        let procs = snapshot_processes_nt()?;
        match procs.into_iter().find(|p| p.pid == pid) {
            Some(proc_info) => Some((proc_info.pid, proc_info.create_time_100ns, proc_info.name)),
            None => {
                return Ok(format!(
                    "Target PID {pid} is not running; awake finished immediately."
                ));
            }
        }
    } else {
        None
    };

    let reason = match (minutes, until_pid) {
        (Some(m), Some(pid)) => format!("RustWin Awake ({m}m or until PID {pid})"),
        (Some(m), None) => format!("RustWin Awake ({m}m)"),
        (None, Some(pid)) => format!("RustWin Awake (until PID {pid})"),
        (None, None) => "RustWin Awake (indefinite)".to_string(),
    };
    let _guard = acquire_awake(keep_display, &reason)?;

    let start = Instant::now();
    let deadline = minutes.map(|m| start + Duration::from_secs(u64::from(m).saturating_mul(60)));
    let mut snapshot_failures: u32 = 0;

    loop {
        if let Some(dl) = deadline
            && Instant::now() >= dl
        {
            let elapsed_s = start.elapsed().as_secs();
            return Ok(format!(
                "Awake completed: timer expired after {} min ({elapsed_s}s).",
                minutes.unwrap_or(0)
            ));
        }

        if let Some((target_pid, create_time, ref name)) = tracked_target {
            match snapshot_processes_nt() {
                Ok(procs) => {
                    snapshot_failures = 0;
                    let still_running = procs
                        .iter()
                        .any(|p| p.pid == target_pid && p.create_time_100ns == create_time);
                    if !still_running {
                        let elapsed_s = start.elapsed().as_secs();
                        return Ok(format!(
                            "Awake completed: target PID {target_pid} ({name}) exited after {elapsed_s}s."
                        ));
                    }
                }
                Err(err) => {
                    snapshot_failures += 1;
                    if snapshot_failures >= 5 {
                        return Err(format!(
                            "Awake aborted: repeated NT process snapshot failures: {err}"
                        ));
                    }
                }
            }
        }

        let sleep_dur = match deadline {
            Some(dl) => dl
                .saturating_duration_since(Instant::now())
                .min(Duration::from_millis(500)),
            None => Duration::from_millis(500),
        };
        if !sleep_dur.is_zero() {
            thread::sleep(sleep_dur);
        }
    }
}

// ============================================================================
// 2. 1-Click Display-Off
// ============================================================================

/// Powers off attached monitors after a clamped grace delay (`delay_ms.min(2000)`)
/// so mouse/key release events do not immediately re-wake the display.
pub fn turn_monitors_off(delay_ms: u32) -> Result<(), String> {
    let clamped = delay_ms.min(MAX_MONITOR_OFF_DELAY_MS);
    if clamped > 0 {
        thread::sleep(Duration::from_millis(u64::from(clamped)));
    }

    let class_name = to_wide_nul("STATIC");
    let window_title = to_wide_nul("");
    let temp_hwnd = unsafe {
        CreateWindowExW(
            0,
            class_name.as_ptr(),
            window_title.as_ptr(),
            WS_POPUP,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            std::ptr::null(),
        )
    };

    if temp_hwnd != 0 {
        let _guard = HwndGuard(temp_hwnd);
        if unsafe { PostMessageW(temp_hwnd, WM_SYSCOMMAND, SC_MONITORPOWER, MONITOR_POWER_OFF) }
            == 0
        {
            return Err(format!(
                "PostMessageW(SC_MONITORPOWER) failed: error {}",
                unsafe { GetLastError() }
            ));
        }

        // Dispatch the queued WM_SYSCOMMAND on our temporary window before destroying it
        // so DefWindowProcW delivers SC_MONITORPOWER to the display driver.
        let mut msg: Msg = unsafe { zeroed() };
        for _ in 0..32 {
            if unsafe { PeekMessageW(&mut msg, temp_hwnd, 0, 0, PM_REMOVE) } == 0 {
                break;
            }
            let is_target = msg.message == WM_SYSCOMMAND;
            unsafe {
                let _ = DispatchMessageW(&msg);
            }
            if is_target {
                break;
            }
        }
        return Ok(());
    }

    let fg = unsafe { GetForegroundWindow() };
    let target = if fg != 0 { fg } else { HWND_BROADCAST };
    if unsafe { PostMessageW(target, WM_SYSCOMMAND, SC_MONITORPOWER, MONITOR_POWER_OFF) } == 0 {
        return Err(format!(
            "PostMessageW(SC_MONITORPOWER) fallback failed: error {}",
            unsafe { GetLastError() }
        ));
    }
    Ok(())
}

// ============================================================================
// 3. Reboot to UEFI Firmware & WinRE
// ============================================================================

/// Returns `true` when the system booted under UEFI firmware (`FirmwareTypeUefi == 2`).
pub fn is_uefi_firmware() -> bool {
    let mut firmware_type: u32 = 0;
    let ok = unsafe { GetFirmwareType(&mut firmware_type) };
    ok != 0 && firmware_type == FIRMWARE_TYPE_UEFI
}

fn run_shutdown_exe(args: &[&str]) -> Result<(), String> {
    let exe = system32_exe("shutdown.exe");
    let output = Command::new(&exe)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("spawn {}: {e}", exe.display()))?;

    if output.status.success() {
        return Ok(());
    }

    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let detail = if !stderr.is_empty() {
        stderr
    } else if !stdout.is_empty() {
        stdout
    } else {
        format!("exit code {:?}", output.status.code())
    };
    Err(format!(
        "{} {} failed: {detail}",
        exe.display(),
        args.join(" ")
    ))
}

/// Reboots the system directly into UEFI firmware setup (`shutdown.exe /r /fw /t 0`).
///
/// Refuses fail-closed unless `confirmed == true`, system firmware is UEFI, the
/// current process is elevated, and the pre-mutation journal entry succeeds.
pub fn reboot_to_uefi_bios(confirmed: bool) -> Result<String, String> {
    if !confirmed {
        return Err("Refusing UEFI firmware reboot without explicit confirmation (confirmed=true).".into());
    }
    if !is_uefi_firmware() {
        return Err(
            "System firmware is not UEFI (Legacy BIOS or unknown); cannot reboot into UEFI settings."
                .into(),
        );
    }
    if !is_process_elevated() {
        return Err(
            "Rebooting into UEFI firmware settings requires Administrator privileges.".into(),
        );
    }

    record_before_mutation(
        "power",
        "reboot_uefi",
        "firmware",
        "SHUTDOWN_R_FW",
        "RUNNING",
        "UEFI_FW",
    )?;
    run_shutdown_exe(&["/r", "/fw", "/t", "0"])?;
    Ok("Initiated reboot into UEFI firmware settings (shutdown.exe /r /fw /t 0).".into())
}

/// Reboots the system into Windows Recovery Environment (`shutdown.exe /r /o /t 0`).
///
/// Refuses fail-closed unless `confirmed == true`, the current process is elevated,
/// and the pre-mutation journal entry succeeds.
pub fn reboot_to_winre(confirmed: bool) -> Result<String, String> {
    if !confirmed {
        return Err(
            "Refusing Windows Recovery Environment (WinRE) reboot without explicit confirmation (confirmed=true)."
                .into(),
        );
    }
    if !is_process_elevated() {
        return Err(
            "Rebooting into Windows Recovery Environment (WinRE) requires Administrator privileges."
                .into(),
        );
    }

    record_before_mutation(
        "power",
        "reboot_winre",
        "recovery",
        "SHUTDOWN_R_O",
        "RUNNING",
        "WINRE",
    )?;
    run_shutdown_exe(&["/r", "/o", "/t", "0"])?;
    Ok(
        "Initiated reboot into Windows Recovery Environment (shutdown.exe /r /o /t 0).".into(),
    )
}

// ============================================================================
// 4. Read-Only Pending Reboot & CBS.log Fault Inspector
// ============================================================================

/// Read-only diagnostic summary of Windows pending-reboot indicators.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingRebootReport {
    pub reboot_required: bool,
    pub cbs_reboot_pending: bool,
    pub cbs_packages_pending: bool,
    pub wu_reboot_required: bool,
    pub pending_file_renames_count: usize,
    pub computer_name_changed: bool,
    pub winsxs_pending_xml: bool,
    pub reasons: Vec<String>,
}

/// Counts queued `(source, destination)` operations in a `PendingFileRenameOperations`
/// `REG_MULTI_SZ` UTF-16 buffer, handling empty destinations (delete-on-reboot) accurately.
fn count_pending_file_renames_utf16(words: &[u16]) -> usize {
    let mut idx = 0;
    let mut ops = 0;
    while idx < words.len() {
        let src_start = idx;
        while idx < words.len() && words[idx] != 0 {
            idx += 1;
        }
        let src_len = idx - src_start;
        if idx < words.len() {
            idx += 1; // skip NUL terminator after source path
        }
        if src_len == 0 {
            if words[idx..].iter().all(|&c| c == 0) {
                break;
            }
            continue;
        }
        ops += 1;
        // Consume paired destination string (empty for delete-on-reboot) and its NUL.
        while idx < words.len() && words[idx] != 0 {
            idx += 1;
        }
        if idx < words.len() {
            idx += 1;
        }
    }
    ops
}

/// Inspects standard Windows pending-reboot indicators (100% read-only, works non-elevated).
pub fn inspect_pending_reboot() -> PendingRebootReport {
    let cbs_reboot_pending = reg_key_exists(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending",
    );
    let cbs_packages_pending = reg_key_exists(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\PackagesPending",
    );
    let wu_reboot_required = reg_key_exists(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired",
    );

    let pending_file_renames_count = read_reg_multi_sz_raw(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Control\Session Manager",
        "PendingFileRenameOperations",
    )
    .map_or(0, |words| count_pending_file_renames_utf16(&words));

    let active_computer_name = read_reg_string(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Control\ComputerName\ActiveComputerName",
        "ComputerName",
    );
    let pending_computer_name = read_reg_string(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName",
        "ComputerName",
    );
    let computer_name_changed = match (active_computer_name, pending_computer_name) {
        (Some(active), Some(pending)) => !active.trim().eq_ignore_ascii_case(pending.trim()),
        _ => false,
    };

    let winsxs_pending_xml = windows_dir().join("WinSxS").join("pending.xml").exists();

    let mut reasons = Vec::new();
    if cbs_reboot_pending {
        reasons.push("CBS RebootPending registry key is present".to_string());
    }
    if cbs_packages_pending {
        reasons.push("CBS PackagesPending registry key is present".to_string());
    }
    if wu_reboot_required {
        reasons.push("Windows Update RebootRequired registry key is present".to_string());
    }
    if pending_file_renames_count > 0 {
        reasons.push(format!(
            "Session Manager PendingFileRenameOperations has {pending_file_renames_count} queued operation(s)"
        ));
    }
    if computer_name_changed {
        reasons.push(
            "Pending computer name change (ActiveComputerName != ComputerName)".to_string(),
        );
    }
    if winsxs_pending_xml {
        reasons.push("WinSxS pending.xml servicing transaction file exists".to_string());
    }

    PendingRebootReport {
        reboot_required: !reasons.is_empty(),
        cbs_reboot_pending,
        cbs_packages_pending,
        wu_reboot_required,
        pending_file_renames_count,
        computer_name_changed,
        winsxs_pending_xml,
        reasons,
    }
}

/// Single deduplicated fault line extracted from `CBS.log`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CbsFaultEntry {
    pub line: String,
    pub code: Option<String>,
    pub explanation_ru: &'static str,
    pub explanation_en: &'static str,
}

/// Summary returned by [`inspect_cbs_log_faults`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CbsFaultSummary {
    pub log_exists: bool,
    pub scanned_bytes: usize,
    pub faults: Vec<CbsFaultEntry>,
}

/// Pure lookup table decoding common Windows Update / SFC / DISM servicing HRESULT codes.
/// Returns `Some((explanation_ru, explanation_en))` when recognized.
pub fn decode_servicing_hresult(code_lower: &str) -> Option<(&'static str, &'static str)> {
    let trimmed = code_lower.trim();
    let normalized = if trimmed.starts_with("0x") || trimmed.starts_with("0X") {
        trimmed.to_ascii_lowercase()
    } else {
        format!("0x{}", trimmed.to_ascii_lowercase())
    };

    match normalized.as_str() {
        "0x800f081f" => Some((
            "Отсутствуют исходные файлы компонента (CBS_E_SOURCE_MISSING) — выполните DISM /RestoreHealth с источником образа",
            "Source files could not be found (CBS_E_SOURCE_MISSING) — run DISM /RestoreHealth with a valid source",
        )),
        "0x800f0906" => Some((
            "Не удалось загрузить исходные файлы с Windows Update (CBS_E_DOWNLOAD_FAILURE) — проверьте сеть, DNS или прокси",
            "Failed to download source files from Windows Update (CBS_E_DOWNLOAD_FAILURE) — check network, DNS, or proxy",
        )),
        "0x800f0988" => Some((
            "Повреждена цепочка дельт хранилища WinSxS (PSFX_E_INVALID_DELTA_COMBINATION) — требуется DISM /RestoreHealth или In-Place Repair",
            "Invalid component store delta combination (PSFX_E_INVALID_DELTA_COMBINATION) — run DISM /RestoreHealth or In-Place Repair",
        )),
        "0x80070002" => Some((
            "Файл обновления или компонента не найден (ERROR_FILE_NOT_FOUND) — сбросьте кэш SoftwareDistribution и повторите",
            "Update or component file not found (ERROR_FILE_NOT_FOUND) — reset SoftwareDistribution cache and retry",
        )),
        "0x80070005" => Some((
            "Отказано в доступе (E_ACCESSDENIED) — проверьте права администратора, ACL файлов/реестра или вмешательство антивируса",
            "Access denied (E_ACCESSDENIED) — verify Administrator privileges, file/registry ACLs, or antivirus interference",
        )),
        "0x80070020" => Some((
            "Конфликт совместного доступа к файлу (ERROR_SHARING_VIOLATION) — файл занят другим процессом или антивирусом",
            "File sharing violation (ERROR_SHARING_VIOLATION) — file is locked by another process or antivirus",
        )),
        "0x80070070" => Some((
            "Недостаточно свободного места на диске (ERROR_DISK_FULL) — освободите место на системном томе",
            "Insufficient disk space on system volume (ERROR_DISK_FULL) — free up space before retrying",
        )),
        "0x800705b4" => Some((
            "Превышено время ожидания операции обслуживания (ERROR_TIMEOUT) — перезапустите службы wuauserv и TrustedInstaller",
            "Servicing operation timed out (ERROR_TIMEOUT) — restart wuauserv and TrustedInstaller services",
        )),
        "0x80073701" => Some((
            "Отсутствует системная сборка WinSxS (ERROR_SXS_ASSEMBLY_MISSING) — выполните DISM /RestoreHealth и sfc /scannow",
            "Referenced WinSxS assembly is missing (ERROR_SXS_ASSEMBLY_MISSING) — run DISM /RestoreHealth and sfc /scannow",
        )),
        "0x80073712" => Some((
            "Хранилище компонентов WinSxS повреждено (ERROR_SXS_COMPONENT_STORE_CORRUPT) — выполните DISM /RestoreHealth",
            "WinSxS component store is corrupt (ERROR_SXS_COMPONENT_STORE_CORRUPT) — run DISM /RestoreHealth",
        )),
        "0x800b0109" => Some((
            "Корневой сертификат подписи не является доверенным (CERT_E_UNTRUSTEDROOT) — проверьте системное время и корневые сертификаты",
            "Untrusted root certificate chain (CERT_E_UNTRUSTEDROOT) — verify system clock and trusted root certificates",
        )),
        "0x80240034" => Some((
            "Сбой загрузки обновления Windows Update (WU_E_DOWNLOAD_FAILED) — проверьте сеть и очистите SoftwareDistribution",
            "Windows Update download failed (WU_E_DOWNLOAD_FAILED) — check connectivity and reset SoftwareDistribution",
        )),
        "0x8024402f" => Some((
            "Прерван сетевой обмен с сервером Windows Update (WU_E_PT_ECP_SUCCEEDED_WITH_ERRORS) — проверьте соединение, VPN или прокси",
            "Windows Update server connection interrupted (WU_E_PT_ECP_SUCCEEDED_WITH_ERRORS) — check network, VPN, or proxy",
        )),
        "0x8024a105" => Some((
            "Служба автоматического обновления недоступна (WU_E_AU_NOSERVICE) — проверьте запуск службы wuauserv",
            "Windows Update Automatic Updates service unavailable (WU_E_AU_NOSERVICE) — verify wuauserv service status",
        )),
        "0xc1900101" => Some((
            "Сбой драйвера при обновлении Windows (MOSETUP_E_DRIVER_FAILURE) — обновите драйверы и отключите лишние USB-устройства",
            "Driver compatibility failure during Windows upgrade (MOSETUP_E_DRIVER_FAILURE) — update drivers and disconnect non-essential peripherals",
        )),
        _ => None,
    }
}

fn find_failure_hresult_in_slice(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut first_match: Option<String> = None;
    let mut i = 0;

    while i + 10 <= bytes.len() {
        if bytes[i] == b'0' && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X') {
            let prev_ok = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            let next_ok = i + 10 == bytes.len() || !bytes[i + 10].is_ascii_hexdigit();
            if prev_ok && next_ok && bytes[i + 2..i + 10].iter().all(u8::is_ascii_hexdigit) {
                let first_nibble = bytes[i + 2].to_ascii_lowercase();
                if matches!(first_nibble, b'8'..=b'9' | b'a'..=b'f') {
                    let candidate = format!("0x{}", s[i + 2..i + 10].to_ascii_lowercase());
                    if decode_servicing_hresult(&candidate).is_some() {
                        return Some(candidate);
                    }
                    if first_match.is_none() {
                        first_match = Some(candidate);
                    }
                }
                i += 10;
                continue;
            }
        }
        i += 1;
    }

    first_match
}

fn extract_failure_hresult(line: &str, lower: &str) -> Option<String> {
    if let Some(pos) = lower.find("hresult =")
        && let Some(code) = find_failure_hresult_in_slice(&line[pos..])
    {
        return Some(code);
    }
    find_failure_hresult_in_slice(line)
}

fn dedup_key_for_cbs_line(line: &str) -> &str {
    let b = line.as_bytes();
    if b.len() >= 21
        && b[0..4].iter().all(u8::is_ascii_digit)
        && b[4] == b'-'
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[7] == b'-'
        && b[8..10].iter().all(u8::is_ascii_digit)
        && b[10] == b' '
        && b[11..13].iter().all(u8::is_ascii_digit)
        && b[13] == b':'
        && b[14..16].iter().all(u8::is_ascii_digit)
        && b[16] == b':'
        && b[17..19].iter().all(u8::is_ascii_digit)
        && b[19] == b','
    {
        line[20..].trim()
    } else {
        line.trim()
    }
}

/// Pure, testable parser extracting CBS/CSI/SFC/HRESULT fault lines from a `CBS.log` tail.
/// Deduplicates identical faults (normalizing leading CBS timestamps) and returns results newest-first.
pub fn parse_cbs_log_tail(text: &str, max_entries: usize) -> Vec<CbsFaultEntry> {
    if max_entries == 0 {
        return Vec::new();
    }

    let mut seen: HashSet<String> = HashSet::new();
    let mut faults = Vec::new();

    for raw_line in text.lines().rev() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }

        let lower = line.to_ascii_lowercase();
        let code = extract_failure_hresult(line, &lower);

        let is_sr_cannot_repair = lower.contains("[sr] cannot repair");
        let has_known_prefix = lower.contains("0x800f")
            || lower.contains("0x8007")
            || lower.contains("0x8024")
            || lower.contains("0x800b")
            || lower.contains("0xc190");
        let is_hresult_fault = lower.contains("hresult =") && code.is_some();
        let is_csi_fault = lower.contains("csi")
            && (lower.contains(", error")
                || lower.contains(" error ")
                || lower.contains("error:")
                || lower.contains("corrupt")
                || lower.contains("cannot repair")
                || lower.contains("failed")
                || lower.contains("(f) "));

        if !(is_sr_cannot_repair || has_known_prefix || is_hresult_fault || is_csi_fault) {
            continue;
        }

        let dedup_key = dedup_key_for_cbs_line(line).to_string();
        if !seen.insert(dedup_key) {
            continue;
        }

        let (explanation_ru, explanation_en) = if let Some(ref c) = code
            && let Some(decoded) = decode_servicing_hresult(c)
        {
            decoded
        } else if is_sr_cannot_repair {
            (
                "SFC не смог восстановить повреждённый системный файл — выполните DISM /RestoreHealth, затем sfc /scannow",
                "SFC could not repair a corrupted system file — run DISM /RestoreHealth then sfc /scannow",
            )
        } else if code.is_some() {
            (
                "Ошибка обслуживания Windows (CBS/CSI) — проверьте код HRESULT и выполните DISM /RestoreHealth",
                "Windows servicing fault (CBS/CSI) — inspect HRESULT code and run DISM /RestoreHealth",
            )
        } else {
            (
                "Обнаружена ошибка компонентного хранилища CBS/CSI — проверьте журнал CBS.log",
                "CBS/CSI component servicing error detected — review CBS.log",
            )
        };

        faults.push(CbsFaultEntry {
            line: line.to_string(),
            code,
            explanation_ru,
            explanation_en,
        });

        if faults.len() >= max_entries {
            break;
        }
    }

    faults
}

/// Scans the last `max_tail_bytes.min(512 * 1024)` bytes of `%SystemRoot%\Logs\CBS\CBS.log`
/// (UTF-8 lossy) and returns decoded servicing faults newest-first.
pub fn inspect_cbs_log_faults(max_tail_bytes: usize) -> CbsFaultSummary {
    let path = windows_dir().join("Logs").join("CBS").join("CBS.log");
    let mut file = match File::open(&path) {
        Ok(f) => f,
        Err(err) => {
            let log_exists = err.kind() != ErrorKind::NotFound && fs::symlink_metadata(&path).is_ok();
            return CbsFaultSummary {
                log_exists,
                scanned_bytes: 0,
                faults: Vec::new(),
            };
        }
    };

    let cap = max_tail_bytes.min(MAX_CBS_TAIL_BYTES);
    if cap == 0 {
        return CbsFaultSummary {
            log_exists: true,
            scanned_bytes: 0,
            faults: Vec::new(),
        };
    }

    let file_len = file.metadata().map_or(0, |m| m.len());
    let to_read = file_len.min(cap as u64);
    let seeked = file_len > to_read;
    if seeked && file.seek(SeekFrom::Start(file_len - to_read)).is_err() {
        return CbsFaultSummary {
            log_exists: true,
            scanned_bytes: 0,
            faults: Vec::new(),
        };
    }

    let mut buf = Vec::with_capacity(to_read as usize);
    if file.take(to_read).read_to_end(&mut buf).is_err() {
        return CbsFaultSummary {
            log_exists: true,
            scanned_bytes: 0,
            faults: Vec::new(),
        };
    }

    let scanned_bytes = buf.len();
    let slice = if seeked {
        match buf.iter().position(|&b| b == b'\n') {
            Some(pos) => &buf[pos + 1..],
            None => &buf[..],
        }
    } else {
        &buf[..]
    };

    let text = String::from_utf8_lossy(slice);
    let faults = parse_cbs_log_tail(&text, DEFAULT_MAX_CBS_FAULTS);

    CbsFaultSummary {
        log_exists: true,
        scanned_bytes,
        faults,
    }
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_cbs_log_tail_extracts_sr_and_hresult_faults() {
        let sample = "\
2026-12-20 10:00:00, Info                  CBS    Starting TrustedInstaller initialization.
2026-12-20 10:00:01, Info                  CSI    00000001 Beginning NT transaction commit
2026-12-20 10:00:02, Info                  CBS    Session: 31100001_1 finalized [HRESULT = 0x00000000 - S_OK]
2026-12-20 10:00:03, Info                  CSI    00000002 [SR] Cannot repair member file [l:10]'foo.dll' of Microsoft-Windows-Core
2026-12-20 10:00:04, Error                 CBS    Failed to resolve package [HRESULT = 0x800f081f - CBS_E_SOURCE_MISSING]
2026-12-20 10:00:05, Error                 CBS    Failed to resolve package [HRESULT = 0x800f081f - CBS_E_SOURCE_MISSING]
2026-12-20 10:00:06, Error                 CSI    00000003@2026/12/20:10:00:06.100 (F) STATUS_SXS_CORRUPTION corrupt manifest
2026-12-20 10:00:07, Error                 CBS    Exec: Processing complete [HRESULT = 0x80073712 - ERROR_SXS_COMPONENT_STORE_CORRUPT]
";
        let faults = parse_cbs_log_tail(sample, 10);
        assert_eq!(faults.len(), 4, "expected 4 deduped fault lines, got: {faults:?}");

        // Newest-first ordering
        assert_eq!(faults[0].code.as_deref(), Some("0x80073712"));
        assert!(faults[0].explanation_en.contains("ERROR_SXS_COMPONENT_STORE_CORRUPT"));
        assert!(faults[0].explanation_ru.contains("ERROR_SXS_COMPONENT_STORE_CORRUPT"));

        assert_eq!(faults[1].code, None);
        assert!(faults[1].line.contains("corrupt manifest"));

        // Timestamp-normalized deduplication keeps the newest occurrence (10:00:05)
        assert_eq!(faults[2].code.as_deref(), Some("0x800f081f"));
        assert!(faults[2].line.starts_with("2026-12-20 10:00:05"));
        assert!(faults[2].explanation_en.contains("CBS_E_SOURCE_MISSING"));

        assert_eq!(faults[3].code, None);
        assert!(faults[3].line.contains("[SR] Cannot repair"));
        assert!(faults[3].explanation_en.contains("SFC could not repair"));

        // max_entries limit respected
        let capped = parse_cbs_log_tail(sample, 2);
        assert_eq!(capped.len(), 2);
        assert_eq!(capped[0].code.as_deref(), Some("0x80073712"));
    }

    #[test]
    fn decode_servicing_hresult_covers_common_wu_dism_codes() {
        let codes = [
            "0x800f081f",
            "0x800f0906",
            "0x800f0988",
            "0x80070002",
            "0x80070005",
            "0x80070020",
            "0x80070070",
            "0x800705b4",
            "0x80073701",
            "0x80073712",
            "0x800b0109",
            "0x80240034",
            "0x8024402f",
            "0x8024a105",
            "0xc1900101",
        ];
        for code in codes {
            let decoded = decode_servicing_hresult(code);
            assert!(decoded.is_some(), "expected decoding for {code}");
            let (ru, en) = decoded.expect("checked Some");
            assert!(!ru.is_empty(), "empty RU explanation for {code}");
            assert!(!en.is_empty(), "empty EN explanation for {code}");
        }

        // Case-insensitive and optional 0x prefix handling
        assert_eq!(
            decode_servicing_hresult("0x800F081F"),
            decode_servicing_hresult("0x800f081f")
        );
        assert_eq!(
            decode_servicing_hresult("80073712"),
            decode_servicing_hresult("0x80073712")
        );

        // Non-error / unknown codes return None
        assert!(decode_servicing_hresult("0x00000000").is_none());
        assert!(decode_servicing_hresult("0xdeadbeef").is_none());
    }

    #[test]
    fn reboot_to_uefi_requires_explicit_confirm() {
        let uefi_err = reboot_to_uefi_bios(false).expect_err("must refuse without confirmation");
        assert!(
            uefi_err.to_ascii_lowercase().contains("confirmation"),
            "unexpected error: {uefi_err}"
        );

        let winre_err = reboot_to_winre(false).expect_err("must refuse without confirmation");
        assert!(
            winre_err.to_ascii_lowercase().contains("confirmation"),
            "unexpected error: {winre_err}"
        );
    }

    #[test]
    fn live_inspect_pending_reboot_and_firmware_smoke() {
        // Verify ABI struct layout on x64
        #[cfg(target_pointer_width = "64")]
        assert_eq!(size_of::<ReasonContext>(), 32);

        // Verify PendingFileRenameOperations UTF-16 pair parser (deletes + renames)
        let multi: Vec<u16> = "src1\0\0src2\0dst2\0\0".encode_utf16().collect();
        assert_eq!(count_pending_file_renames_utf16(&multi), 2);
        assert_eq!(count_pending_file_renames_utf16(&[0, 0]), 0);

        // Live read-only pending reboot & firmware smoke check
        let report = inspect_pending_reboot();
        assert_eq!(report.reboot_required, !report.reasons.is_empty());
        let _uefi = is_uefi_firmware();

        // Live read-only CBS.log tail scan smoke check
        let cbs = inspect_cbs_log_faults(64 * 1024);
        assert!(cbs.scanned_bytes <= 64 * 1024);

        // Live acquire + immediate drop of AwakeGuard (verifies kernel PowerCreateRequest +
        // PowerRequestExecutionRequired + cleanup)
        let guard = acquire_awake(false, "RustWin power_tools unit smoke")
            .expect("acquire_awake should succeed on Windows");
        assert!(!guard.keep_display());
        assert!(
            guard.execution_required(),
            "PowerSetRequest(PowerRequestExecutionRequired) must succeed on Windows 10/11"
        );
        drop(guard);
    }
}
