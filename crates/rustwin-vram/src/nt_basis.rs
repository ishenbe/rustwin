//! Native Windows NT Kernel Basis Engine (`ntdll.dll` + `advapi32.dll` + `kernel32.dll`).
//!
//! Operates directly on real Windows NT kernel interfaces (zero external crates, zero subprocesses):
//! 1. **NT Kernel Timer Resolution (`NtQueryTimerResolution` / `NtSetTimerResolution`):**
//!    Queries live kernel tick bounds (`15.625 ms .. 0.500 ms`) and holds deterministic `0.500 ms`
//!    timer resolution while active (RAII release on Drop or `stock` mode).
//! 2. **NT Physical Memory & Standby List Engine (`GlobalMemoryStatusEx` + `NtQuerySystemInformation`
//!    / `NtSetSystemInformation(SystemMemoryListInformation = 80)`):**
//!    Reads live Zeroed/Free/Standby/Modified RAM pages and purges stale NT Standby List under
//!    memory pressure (requires `SeProfileSingleProcessPrivilege` when elevated).
//! 3. **NT Process Page Priority (`NtSetInformationProcess(ProcessPagePriority = 39)`):**
//!    Marks background desktop hogs `MEMORY_PRIORITY_VERY_LOW (1)` so Windows NT reclaims their
//!    pages first under pressure, and restores `MEMORY_PRIORITY_NORMAL (5)` on focus return.
//! 4. **Zero-Subprocess NT Basis Audit (`audit_nt_basis`):**
//!    Inspects all 9 HKLM/HKCU Windows NT basis invariants (IFEO kernel loader redirects for
//!    `taskmgr.exe` and `notepad.exe`, `GlobalTimerResolutionRequests`, `DisablePagingExecutive`,
//!    `NtfsMemoryUsage`, `MMCSS`, `TCP/IP`, elevated AtLogOn core supervisor task, Stage B Shell).

use std::collections::HashMap;
use std::ffi::{OsStr, c_void};
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::ptr::{null, null_mut};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::json_escape;

const SYSTEM_MEMORY_LIST_INFORMATION: u32 = 80;
const PROCESS_PAGE_PRIORITY_CLASS: u32 = 39;
const PROCESS_SET_INFORMATION: u32 = 0x0200;
const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
const TOKEN_QUERY: u32 = 0x0008;
const TOKEN_DUPLICATE: u32 = 0x0002;
const TOKEN_ASSIGN_PRIMARY: u32 = 0x0001;
const TOKEN_ADJUST_DEFAULT: u32 = 0x0080;
const TOKEN_USER_CLASS: u32 = 1;
const TOKEN_OWNER_CLASS: u32 = 4;
const TOKEN_DEFAULT_DACL_CLASS: u32 = 6;
const TOKEN_LINKED_TOKEN_CLASS: u32 = 19;
const TOKEN_ELEVATION_CLASS: u32 = 20;
const TOKEN_INTEGRITY_LEVEL_CLASS: u32 = 25;
const TOKEN_LOGON_SID_CLASS: u32 = 28;
const ACL_REVISION: u32 = 2;
const ACL_SIZE_INFORMATION_CLASS: u32 = 2;
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const GENERIC_ALL: u32 = 0x1000_0000;
const GENERIC_READ_EXECUTE: u32 = 0xA000_0000;
const STANDARD_ALL_ACCESS_MASK: u32 = 0x001F_0000;
const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
const SECURITY_IMPERSONATION: u32 = 2;
const TOKEN_PRIMARY: u32 = 1;
const LUA_TOKEN: u32 = 0x0000_0004;
const SE_GROUP_INTEGRITY: u32 = 0x0000_0020;
const LOGON_WITH_PROFILE: u32 = 0x0000_0001;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const WAIT_OBJECT_0: u32 = 0;
const ERROR_SERVICE_DISABLED: u32 = 1058;

const HKEY_CURRENT_USER: isize = -2147483647; // 0x80000001
const HKEY_LOCAL_MACHINE: isize = -2147483646; // 0x80000002
const KEY_READ: u32 = 0x0002_0019;
const KEY_WOW64_64KEY: u32 = 0x0100;
const REG_SZ: u32 = 1;
const REG_EXPAND_SZ: u32 = 2;
const REG_DWORD: u32 = 4;

const MEMORY_FLUSH_MODIFIED_LIST: u32 = 3;
const MEMORY_PURGE_STANDBY_LIST: u32 = 4;
const MEMORY_PURGE_LOW_PRIORITY_STANDBY_LIST: u32 = 5;

const INPUT_KEYBOARD: u32 = 1;
const KEYEVENTF_EXTENDEDKEY: u32 = 0x0001;
const KEYEVENTF_KEYUP: u32 = 0x0002;
const VK_LWIN: u16 = 0x5B;
const VK_RWIN: u16 = 0x5C;
const VK_LSHIFT: u16 = 0xA0;
const VK_RSHIFT: u16 = 0xA1;
const VK_LCONTROL: u16 = 0xA2;
const VK_RCONTROL: u16 = 0xA3;
const VK_LMENU: u16 = 0xA4;
const VK_RMENU: u16 = 0xA5;

const SPI_GETFOREGROUNDLOCKTIMEOUT: u32 = 0x2000;
const SPI_SETFOREGROUNDLOCKTIMEOUT: u32 = 0x2001;
const SPIF_UPDATEINIFILE: u32 = 0x0001;
const SPIF_SENDCHANGE: u32 = 0x0002;

const GWL_STYLE: i32 = -16;
const GWL_EXSTYLE: i32 = -20;
const WS_CAPTION: u32 = 0x00C0_0000;
const WS_THICKFRAME: u32 = 0x0004_0000;
const WS_EX_TOOLWINDOW: u32 = 0x0000_0080;
const MONITOR_DEFAULTTONEAREST: u32 = 2;
const DWMWA_EXTENDED_FRAME_BOUNDS: u32 = 9;
const DWMWA_CLOAKED: u32 = 14;
const WM_SETTINGCHANGE: u32 = 0x001A;
const WM_DISPLAYCHANGE: u32 = 0x007E;
const WM_SYSCOMMAND: u32 = 0x0112;
const SPI_SETWORKAREA: usize = 0x002F;
const SC_RESTORE: usize = 0xF120;
const SC_MAXIMIZE: usize = 0xF030;
const SMTO_ABORTIFHUNG: u32 = 0x0002;

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PagePriority {
    VeryLow = 1,
    Low = 2,
    Medium = 3,
    BelowNormal = 4,
    Normal = 5,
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

/// Exact Win64 SDK `PERFORMANCE_INFORMATION` (104 bytes) returned by `K32GetPerformanceInfo`
/// for true system-wide commit charge unaffected by per-Job commit limits.
#[repr(C)]
struct PerformanceInformation {
    cb: u32,
    commit_total: usize,
    commit_limit: usize,
    commit_peak: usize,
    physical_total: usize,
    physical_available: usize,
    system_cache: usize,
    kernel_total: usize,
    kernel_paged: usize,
    kernel_nonpaged: usize,
    page_size: usize,
    handle_count: u32,
    process_count: u32,
    thread_count: u32,
}

#[repr(C)]
struct SystemInfo {
    w_processor_architecture: u16,
    w_reserved: u16,
    dw_page_size: u32,
    lp_min_app_addr: *mut c_void,
    lp_max_app_addr: *mut c_void,
    dw_active_processor_mask: usize,
    dw_number_of_processors: u32,
    dw_processor_type: u32,
    dw_allocation_granularity: u32,
    w_processor_level: u16,
    w_processor_revision: u16,
}

/// Exact Win10/11 x64 `SYSTEM_MEMORY_LIST_INFORMATION` (176 bytes).
#[repr(C)]
struct SystemMemoryListInformation {
    zero_page_count: usize,
    free_page_count: usize,
    modified_page_count: usize,
    modified_no_write_page_count: usize,
    bad_page_count: usize,
    page_count_by_priority: [usize; 8],
    repurposed_pages_by_priority: [usize; 8],
    modified_page_count_page_file: usize,
}

#[repr(C)]
struct MemoryPriorityInformation {
    memory_priority: u32,
}

#[repr(C)]
struct TokenElevation {
    token_is_elevated: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WinRect {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

#[repr(C)]
struct MonitorInfoWin {
    cb_size: u32,
    rc_monitor: WinRect,
    rc_work: WinRect,
    dw_flags: u32,
}

#[repr(C)]
struct SidAndAttributes {
    sid: *mut c_void,
    attributes: u32,
}

#[repr(C)]
struct TokenMandatoryLabel {
    label: SidAndAttributes,
}

#[repr(C)]
struct TokenOwner {
    owner: *mut c_void,
}

#[repr(C)]
struct TokenDefaultDacl {
    default_dacl: *mut c_void,
}

#[repr(C)]
struct TokenGroups {
    group_count: u32,
    groups: [SidAndAttributes; 1],
}

#[repr(C)]
struct AclHeader {
    acl_revision: u8,
    sbz1: u8,
    acl_size: u16,
    ace_count: u16,
    sbz2: u16,
}

#[repr(C)]
struct AceHeader {
    ace_type: u8,
    ace_flags: u8,
    ace_size: u16,
}

#[repr(C)]
struct AccessAllowedAceHeader {
    header: AceHeader,
    mask: u32,
    sid_start: u32,
}

#[repr(C)]
struct AclSizeInformation {
    ace_count: u32,
    acl_bytes_in_use: u32,
    acl_bytes_free: u32,
}

#[repr(C)]
struct StartupInfoW {
    cb: u32,
    lp_reserved: *mut u16,
    lp_desktop: *mut u16,
    lp_title: *mut u16,
    dw_x: u32,
    dw_y: u32,
    dw_x_size: u32,
    dw_y_size: u32,
    dw_x_count_chars: u32,
    dw_y_count_chars: u32,
    dw_fill_attribute: u32,
    dw_flags: u32,
    w_show_window: u16,
    cb_reserved2: u16,
    lp_reserved2: *mut u8,
    h_std_input: isize,
    h_std_output: isize,
    h_std_error: isize,
}

#[repr(C)]
struct ProcessInformation {
    h_process: isize,
    h_thread: isize,
    dw_process_id: u32,
    dw_thread_id: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct KeybdInput {
    w_vk: u16,
    w_scan: u16,
    dw_flags: u32,
    time: u32,
    dw_extra_info: usize,
}

#[repr(C)]
union InputUnion {
    ki: KeybdInput,
    _pad: [u8; 32],
}

#[repr(C)]
struct WinInput {
    r#type: u32,
    u: InputUnion,
}

#[repr(C)]
struct RtlOsVersionInfoW {
    dw_os_version_info_size: u32,
    dw_major_version: u32,
    dw_minor_version: u32,
    dw_build_number: u32,
    dw_platform_id: u32,
    sz_csd_version: [u16; 128],
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn RtlGetVersion(lp_version_information: *mut RtlOsVersionInfoW) -> i32;
    fn NtQueryTimerResolution(
        minimum_resolution: *mut u32,
        maximum_resolution: *mut u32,
        current_resolution: *mut u32,
    ) -> i32;
    fn NtSetTimerResolution(
        desired_resolution: u32,
        set_resolution: u8,
        current_resolution: *mut u32,
    ) -> i32;
    fn NtQuerySystemInformation(
        system_information_class: u32,
        system_information: *mut c_void,
        system_information_length: u32,
        return_length: *mut u32,
    ) -> i32;
    fn NtSetSystemInformation(
        system_information_class: u32,
        system_information: *const c_void,
        system_information_length: u32,
    ) -> i32;
    fn NtSetInformationProcess(
        process_handle: isize,
        process_information_class: u32,
        process_information: *const c_void,
        process_information_length: u32,
    ) -> i32;
}

const INFINITE: u32 = 0xFFFF_FFFF;

/// Returns the true unshimmed Windows NT build number via `ntdll.dll!RtlGetVersion`
/// (e.g., `19045` on Windows 10 22H2, `20348` on Windows Server 2022, `22000+` on Windows 11,
/// `26100+` on Windows 11 24H2), cached once per process.
pub fn windows_build_number() -> u32 {
    static BUILD: OnceLock<u32> = OnceLock::new();
    *BUILD.get_or_init(|| {
        // SAFETY: `RtlOsVersionInfoW` is a plain C POD struct with `dw_os_version_info_size` initialized.
        let mut info: RtlOsVersionInfoW = unsafe { zeroed() };
        info.dw_os_version_info_size = size_of::<RtlOsVersionInfoW>() as u32;
        let status = unsafe { RtlGetVersion(&raw mut info) };
        if status == 0 && info.dw_build_number > 0 {
            info.dw_build_number
        } else {
            // Conservative fallback to Windows 10 22H2 if query unexpectedly fails
            19045
        }
    })
}

/// Returns `true` strictly on Windows 11 (NT build `>= 22000`).
pub fn is_windows_11() -> bool {
    windows_build_number() >= 22_000
}

/// Returns `true` strictly on Windows 11 24H2+ (NT build `>= 26100`).
pub fn is_windows_11_24h2_or_newer() -> bool {
    windows_build_number() >= 26_100
}

/// OS-appropriate system UI font fallback (`Segoe UI Variable Text` on Win11, `Segoe UI` on Win10).
pub fn ui_font_fallback() -> &'static str {
    if is_windows_11() {
        "Segoe UI Variable Text"
    } else {
        "Segoe UI"
    }
}

/// OS-appropriate monospace font fallback (`Cascadia Mono` on Win11, `Consolas` on Win10).
pub fn mono_font_fallback() -> &'static str {
    if is_windows_11() {
        "Cascadia Mono"
    } else {
        "Consolas"
    }
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentProcess() -> isize;
    fn GetCurrentProcessId() -> u32;
    fn GetLastError() -> u32;
    fn ProcessIdToSessionId(dw_process_id: u32, p_session_id: *mut u32) -> i32;
    fn QueryFullProcessImageNameW(
        h_process: isize,
        dw_flags: u32,
        lp_exe_name: *mut u16,
        lpdw_size: *mut u32,
    ) -> i32;
    fn WaitForSingleObject(h_handle: isize, dw_milliseconds: u32) -> u32;
    fn GetExitCodeProcess(h_process: isize, lp_exit_code: *mut u32) -> i32;
    fn CloseHandle(h_object: isize) -> i32;
    fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    fn GlobalMemoryStatusEx(lp_buffer: *mut MemoryStatusEx) -> i32;
    fn K32GetPerformanceInfo(
        p_performance_information: *mut PerformanceInformation,
        cb: u32,
    ) -> i32;
    fn GetSystemInfo(lp_system_info: *mut SystemInfo);
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn OpenProcessToken(
        process_handle: isize,
        desired_access: u32,
        token_handle: *mut isize,
    ) -> i32;
    fn GetTokenInformation(
        token_handle: isize,
        token_information_class: u32,
        token_information: *mut c_void,
        token_information_length: u32,
        return_length: *mut u32,
    ) -> i32;
    fn SetTokenInformation(
        token_handle: isize,
        token_information_class: u32,
        token_information: *const c_void,
        token_information_length: u32,
    ) -> i32;
    fn DuplicateTokenEx(
        h_existing_token: isize,
        dw_desired_access: u32,
        lp_token_attributes: *const c_void,
        impersonation_level: u32,
        token_type: u32,
        ph_new_token: *mut isize,
    ) -> i32;
    fn CreateRestrictedToken(
        existing_token_handle: isize,
        flags: u32,
        disable_sid_count: u32,
        sids_to_disable: *const c_void,
        delete_privilege_count: u32,
        privileges_to_delete: *const c_void,
        restricted_sid_count: u32,
        sids_to_restrict: *const c_void,
        new_token_handle: *mut isize,
    ) -> i32;
    fn ConvertStringSidToSidW(string_sid: *const u16, sid: *mut *mut c_void) -> i32;
    fn GetLengthSid(p_sid: *const c_void) -> u32;
    fn EqualSid(p_sid1: *const c_void, p_sid2: *const c_void) -> i32;
    fn IsValidSid(p_sid: *const c_void) -> i32;
    fn InitializeAcl(p_acl: *mut c_void, n_acl_length: u32, dw_acl_revision: u32) -> i32;
    fn AddAccessAllowedAce(
        p_acl: *mut c_void,
        dw_ace_revision: u32,
        access_mask: u32,
        p_sid: *const c_void,
    ) -> i32;
    fn GetAce(p_acl: *const c_void, dw_ace_index: u32, p_ace: *mut *mut c_void) -> i32;
    fn GetAclInformation(
        p_acl: *const c_void,
        p_acl_information: *mut c_void,
        n_acl_information_length: u32,
        dw_acl_information_class: u32,
    ) -> i32;
    fn CreateProcessWithTokenW(
        h_token: isize,
        dw_logon_flags: u32,
        lp_application_name: *const u16,
        lp_command_line: *mut u16,
        dw_creation_flags: u32,
        lp_environment: *const c_void,
        lp_current_directory: *const u16,
        lp_startup_info: *const StartupInfoW,
        lp_process_information: *mut ProcessInformation,
    ) -> i32;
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

#[link(name = "user32")]
unsafe extern "system" {
    fn GetShellWindow() -> isize;
    fn GetWindowThreadProcessId(hwnd: isize, lpdw_process_id: *mut u32) -> u32;
    fn EnumWindows(
        lp_enum_func: unsafe extern "system" fn(isize, isize) -> i32,
        l_param: isize,
    ) -> i32;
    fn IsWindow(hwnd: isize) -> i32;
    fn IsWindowVisible(hwnd: isize) -> i32;
    fn IsZoomed(hwnd: isize) -> i32;
    fn IsIconic(hwnd: isize) -> i32;
    fn GetWindowLongPtrW(hwnd: isize, n_index: i32) -> isize;
    fn GetClassNameW(hwnd: isize, lp_class_name: *mut u16, n_max_count: i32) -> i32;
    fn GetWindowRect(hwnd: isize, lp_rect: *mut WinRect) -> i32;
    fn MonitorFromWindow(hwnd: isize, dw_flags: u32) -> isize;
    fn GetMonitorInfoW(h_monitor: isize, lpmi: *mut MonitorInfoWin) -> i32;
    fn GetAsyncKeyState(v_key: i32) -> i16;
    fn SendInput(c_inputs: u32, p_inputs: *const WinInput, cb_size: i32) -> u32;
    fn PostMessageW(hwnd: isize, msg: u32, w_param: usize, l_param: isize) -> i32;
    fn AllowSetForegroundWindow(dw_process_id: u32) -> i32;
    fn LockSetForegroundWindow(u_lock_code: u32) -> i32;
    fn SystemParametersInfoW(
        ui_action: u32,
        ui_param: u32,
        pv_param: *mut c_void,
        f_win_ini: u32,
    ) -> i32;
    fn SendMessageTimeoutW(
        hwnd: isize,
        msg: u32,
        w_param: usize,
        l_param: isize,
        fu_flags: u32,
        u_timeout: u32,
        lpdw_result: *mut usize,
    ) -> isize;
}

#[link(name = "dwmapi")]
unsafe extern "system" {
    fn DwmGetWindowAttribute(
        hwnd: isize,
        dw_attribute: u32,
        pv_attribute: *mut c_void,
        cb_attribute: u32,
    ) -> i32;
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

/// Live NT kernel timer resolution in 100-nanosecond units (`5000 = 0.500 ms`, `156250 = 15.625 ms`).
#[derive(Debug, Clone, Copy, Default)]
pub struct TimerResolution {
    pub min_100ns: u32,
    pub max_100ns: u32,
    pub current_100ns: u32,
}

impl TimerResolution {
    pub fn min_ms(self) -> f64 {
        self.min_100ns as f64 / 10_000.0
    }
    pub fn max_ms(self) -> f64 {
        self.max_100ns as f64 / 10_000.0
    }
    pub fn current_ms(self) -> f64 {
        self.current_100ns as f64 / 10_000.0
    }
}

pub fn query_timer_resolution() -> Option<TimerResolution> {
    let mut min_r = 0u32;
    let mut max_r = 0u32;
    let mut cur_r = 0u32;
    // SAFETY: valid out-pointers to stack u32 values.
    let st = unsafe { NtQueryTimerResolution(&mut min_r, &mut max_r, &mut cur_r) };
    if st >= 0 {
        Some(TimerResolution {
            min_100ns: min_r,
            max_100ns: max_r,
            current_100ns: cur_r,
        })
    } else {
        None
    }
}

/// Requests or releases a specific NT kernel timer resolution (in 100ns units; `5000 = 0.500 ms`).
pub fn set_timer_resolution(desired_100ns: u32, enable: bool) -> Option<u32> {
    let mut cur = 0u32;
    // SAFETY: valid pointer to stack u32; `ntdll` validates bounds internally.
    let st = unsafe { NtSetTimerResolution(desired_100ns, u8::from(enable), &mut cur) };
    if st >= 0 { Some(cur) } else { None }
}

/// RAII guard holding high-resolution NT kernel timer (`0.500 ms`) with guaranteed cleanup on Drop.
#[derive(Debug, Default)]
pub struct HighResTimerGuard {
    active: bool,
    requested_100ns: u32,
}

impl HighResTimerGuard {
    pub fn sync(&mut self, enable_high_res: bool) -> Option<u32> {
        if enable_high_res && !self.active {
            let target = query_timer_resolution()
                .map(|t| t.max_100ns.clamp(5000, 10000))
                .unwrap_or(5000);
            if let Some(cur) = set_timer_resolution(target, true) {
                self.active = true;
                self.requested_100ns = target;
                return Some(cur);
            }
            None
        } else if !enable_high_res && self.active {
            let res = set_timer_resolution(self.requested_100ns, false);
            self.active = false;
            self.requested_100ns = 0;
            res
        } else {
            query_timer_resolution().map(|t| t.current_100ns)
        }
    }

    pub fn is_active(&self) -> bool {
        self.active
    }
}

impl Drop for HighResTimerGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = set_timer_resolution(self.requested_100ns, false);
            self.active = false;
        }
    }
}

/// Queries the current process token elevation state:
/// - `Some(true)`  -> elevated (Administrator / High IL)
/// - `Some(false)` -> confirmed standard user (Medium IL)
/// - `None`        -> token query failed (callers MUST fail closed in both directions!)
pub fn process_token_elevation() -> Option<bool> {
    static ELEVATED: OnceLock<Option<bool>> = OnceLock::new();
    *ELEVATED.get_or_init(|| unsafe {
        let mut tok: isize = 0;
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) == 0 || tok == 0 {
            return None;
        }
        let mut elev = TokenElevation { token_is_elevated: 0 };
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            tok,
            TOKEN_ELEVATION_CLASS,
            (&raw mut elev).cast(),
            size_of::<TokenElevation>() as u32,
            &mut ret_len,
        ) != 0;
        let _ = CloseHandle(tok);
        ok.then_some(elev.token_is_elevated != 0)
    })
}

/// Returns `true` ONLY when the process token is confirmed elevated (fail-closed for admin ops).
pub fn is_process_elevated() -> bool {
    process_token_elevation() == Some(true)
}

/// Returns `true` ONLY when the process token is confirmed non-elevated (fail-closed before
/// reading user-controlled environment variables or config overrides).
pub fn is_confirmed_unprivileged() -> bool {
    process_token_elevation() == Some(false)
}

fn ensure_profile_single_process_privilege() -> bool {
    static PRIV_OK: OnceLock<bool> = OnceLock::new();
    *PRIV_OK.get_or_init(|| {
        crate::os_native::enable_process_privilege("SeProfileSingleProcessPrivilege").is_ok()
    })
}

/// Lightweight physical RAM + Windows commit-charge snapshot (in MiB) from `GlobalMemoryStatusEx`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CommitMemoryStatus {
    pub ram_load_pct: u32,
    pub avail_phys_mib: u64,
    pub total_phys_mib: u64,
    pub commit_load_pct: u32,
    pub avail_commit_mib: u64,
    pub total_commit_mib: u64,
}

impl CommitMemoryStatus {
    /// Overflow-safe conversion from raw `MEMORYSTATUSEX` byte counters into MiB & percentages.
    pub fn from_raw_bytes(
        dw_memory_load: u32,
        avail_phys_bytes: u64,
        total_phys_bytes: u64,
        avail_page_file_bytes: u64,
        total_page_file_bytes: u64,
    ) -> Self {
        const MIB: u64 = 1024 * 1024;
        let commit_load_pct = if total_page_file_bytes == 0 {
            0
        } else {
            let used = total_page_file_bytes.saturating_sub(avail_page_file_bytes);
            ((u128::from(used) * 100) / u128::from(total_page_file_bytes)).min(100) as u32
        };
        Self {
            ram_load_pct: dw_memory_load.min(100),
            avail_phys_mib: avail_phys_bytes / MIB,
            total_phys_mib: total_phys_bytes / MIB,
            commit_load_pct,
            avail_commit_mib: avail_page_file_bytes / MIB,
            total_commit_mib: total_page_file_bytes / MIB,
        }
    }
    /// Overflow-safe conversion from true system-wide `K32GetPerformanceInfo` page counters.
    pub fn from_performance_info(
        commit_total: u64,
        commit_limit: u64,
        physical_total: u64,
        physical_available: u64,
        page_size: u64,
    ) -> Self {
        const MIB: u128 = 1024 * 1024;
        let ps = u128::from(page_size);
        let total_phys_bytes = u128::from(physical_total).saturating_mul(ps);
        let avail_phys_bytes = u128::from(physical_available).saturating_mul(ps);
        let total_commit_bytes = u128::from(commit_limit).saturating_mul(ps);
        let used_commit_bytes = u128::from(commit_total).saturating_mul(ps);
        let avail_commit_bytes = total_commit_bytes.saturating_sub(used_commit_bytes);

        let ram_load_pct = if physical_total == 0 {
            0
        } else {
            let used_phys = physical_total.saturating_sub(physical_available);
            ((u128::from(used_phys) * 100) / u128::from(physical_total)).min(100) as u32
        };
        let commit_load_pct = if commit_limit == 0 {
            0
        } else {
            ((u128::from(commit_total) * 100) / u128::from(commit_limit)).min(100) as u32
        };

        Self {
            ram_load_pct,
            avail_phys_mib: (avail_phys_bytes / MIB).min(u128::from(u64::MAX)) as u64,
            total_phys_mib: (total_phys_bytes / MIB).min(u128::from(u64::MAX)) as u64,
            commit_load_pct,
            avail_commit_mib: (avail_commit_bytes / MIB).min(u128::from(u64::MAX)) as u64,
            total_commit_mib: (total_commit_bytes / MIB).min(u128::from(u64::MAX)) as u64,
        }
    }
}

/// System-wide physical RAM + Windows commit-charge query via `K32GetPerformanceInfo`
/// (unaffected by Job Object commit limits), falling back to `GlobalMemoryStatusEx` only if needed.
pub fn query_commit_memory_status() -> CommitMemoryStatus {
    unsafe {
        let mut pi: PerformanceInformation = zeroed();
        pi.cb = size_of::<PerformanceInformation>() as u32;
        if K32GetPerformanceInfo(&mut pi, pi.cb) != 0
            && pi.page_size > 0
            && pi.physical_total > 0
            && pi.commit_limit > 0
        {
            return CommitMemoryStatus::from_performance_info(
                pi.commit_total as u64,
                pi.commit_limit as u64,
                pi.physical_total as u64,
                pi.physical_available as u64,
                pi.page_size as u64,
            );
        }
        let mut ms: MemoryStatusEx = zeroed();
        ms.dw_length = size_of::<MemoryStatusEx>() as u32;
        if GlobalMemoryStatusEx(&mut ms) != 0 {
            CommitMemoryStatus::from_raw_bytes(
                ms.dw_memory_load,
                ms.ull_avail_phys,
                ms.ull_total_phys,
                ms.ull_avail_page_file,
                ms.ull_total_page_file,
            )
        } else {
            CommitMemoryStatus::default()
        }
    }
}

/// Queries live Windows `SPI_GETFOREGROUNDLOCKTIMEOUT` in milliseconds (`0`..`200_000` normal;
/// values like `2147483647` indicate broken foreground focus lockout).
pub fn query_foreground_lock_timeout_ms() -> Option<u32> {
    let mut ms: u32 = 0;
    // SAFETY: `ms` is a valid aligned `u32` out-pointer for `SPI_GETFOREGROUNDLOCKTIMEOUT`.
    let ok = unsafe {
        SystemParametersInfoW(
            SPI_GETFOREGROUNDLOCKTIMEOUT,
            0,
            (&raw mut ms).cast(),
            0,
        )
    };
    (ok != 0).then_some(ms)
}

/// Resets Windows `SPI_SETFOREGROUNDLOCKTIMEOUT` to `ms` milliseconds (`0` recommended for rescue),
/// updating both live session and user profile (`SPIF_UPDATEINIFILE | SPIF_SENDCHANGE`), and
/// verifies live read-back via `SPI_GETFOREGROUNDLOCKTIMEOUT` so background callers that Windows
/// silently ignores never report a false-positive fix.
pub fn reset_foreground_lock_timeout_ms(ms: u32) -> bool {
    const ASFW_ANY: u32 = 0xFFFF_FFFF;
    const LSFW_UNLOCK: u32 = 2;
    // SAFETY: Per Win32 SDK, `SPI_SETFOREGROUNDLOCKTIMEOUT` passes the timeout integer directly
    // in `pvParam` (cast to `PVOID`), NOT a pointer to a `u32`.
    let set_ok = unsafe {
        let _ = AllowSetForegroundWindow(ASFW_ANY);
        let _ = LockSetForegroundWindow(LSFW_UNLOCK);
        SystemParametersInfoW(
            SPI_SETFOREGROUNDLOCKTIMEOUT,
            0,
            ms as usize as *mut c_void,
            SPIF_UPDATEINIFILE | SPIF_SENDCHANGE,
        ) != 0
    };
    if !set_ok {
        return false;
    }
    // Verify Win32k actually updated the live session timeout strictly to `ms` (background or
    // non-foreground callers may observe `TRUE` while leaving `200_000` or `2147483647` untouched).
    // Fail closed (`false`) if read-back fails.
    match query_foreground_lock_timeout_ms() {
        Some(after) => after == ms,
        None => false,
    }
}

/// Physical-disk storage headroom for the system drive's underlying SSD/NVMe (deduplicated by
/// volume GUID and grouped by physical `DiskNumber` via `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS`).
/// Virtual `DRIVE_FIXED` volumes (e.g. cloud VFS mounts) and `subst` aliases are excluded so
/// multi-partition QLC NVMe pSLC cache collapse (`>= 85%` used) is never masked.
#[derive(Debug, Clone, PartialEq)]
pub struct PhysicalDiskHeadroom {
    pub disk_number: Option<u32>,
    pub letters: Vec<String>,
    pub free_bytes: u64,
    pub total_bytes: u64,
    pub used_pct: f64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct DiskExtentWin {
    disk_number: u32,
    _pad: u32,
    starting_offset: i64,
    extent_length: i64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VolumeDiskExtentsWin {
    number_of_disk_extents: u32,
    _pad: u32,
    extents: [DiskExtentWin; 1],
}

fn query_volume_primary_disk_number(letter: char) -> Option<u32> {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateFileW(
            lpFileName: *const u16,
            dwDesiredAccess: u32,
            dwShareMode: u32,
            lpSecurityAttributes: *const c_void,
            dwCreationDisposition: u32,
            dwFlagsAndAttributes: u32,
            hTemplateFile: isize,
        ) -> isize;
        fn DeviceIoControl(
            hDevice: isize,
            dwIoControlCode: u32,
            lpInBuffer: *const c_void,
            nInBufferSize: u32,
            lpOutBuffer: *mut c_void,
            nOutBufferSize: u32,
            lpBytesReturned: *mut u32,
            lpOverlapped: *mut c_void,
        ) -> i32;
    }
    const FILE_SHARE_READ: u32 = 0x1;
    const FILE_SHARE_WRITE: u32 = 0x2;
    const OPEN_EXISTING: u32 = 3;
    const IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS: u32 = 0x0056_0000;

    let dev: [u16; 7] = [
        b'\\' as u16,
        b'\\' as u16,
        b'.' as u16,
        b'\\' as u16,
        letter as u16,
        b':' as u16,
        0,
    ];
    let h = unsafe {
        CreateFileW(
            dev.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null(),
            OPEN_EXISTING,
            0,
            0,
        )
    };
    if h == 0 || h == -1 {
        return None;
    }
    let mut out = [0u64; 32]; // 256 bytes, 8-byte aligned
    let mut ret = 0u32;
    let ok = unsafe {
        let r = DeviceIoControl(
            h,
            IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
            std::ptr::null(),
            0,
            out.as_mut_ptr().cast(),
            std::mem::size_of_val(&out) as u32,
            &raw mut ret,
            std::ptr::null_mut(),
        ) != 0;
        let _ = CloseHandle(h);
        r
    };
    if !ok || (ret as usize) < size_of::<VolumeDiskExtentsWin>() {
        return None;
    }
    // SAFETY: `out` is 8-byte aligned and at least `size_of::<VolumeDiskExtentsWin>()` bytes were written.
    let vde = unsafe { &*(out.as_ptr().cast::<VolumeDiskExtentsWin>()) };
    (vde.number_of_disk_extents > 0).then_some(vde.extents[0].disk_number)
}

/// Queries aggregate headroom across all unique physical partitions sharing the system drive's
/// physical disk (`Disk0` in typical setups), excluding virtual cloud mounts and `subst` aliases.
pub fn query_system_physical_disk_headroom() -> Option<PhysicalDiskHeadroom> {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetLogicalDrives() -> u32;
        fn GetDriveTypeW(lpRootPathName: *const u16) -> u32;
        fn GetDiskFreeSpaceExW(
            lpDirectoryName: *const u16,
            lpFreeBytesAvailableToCaller: *mut u64,
            lpTotalNumberOfBytes: *mut u64,
            lpTotalNumberOfFreeBytes: *mut u64,
        ) -> i32;
        fn GetVolumeNameForVolumeMountPointW(
            lpszVolumeMountPoint: *const u16,
            lpszVolumeName: *mut u16,
            cchBufferLength: u32,
        ) -> i32;
    }
    const DRIVE_FIXED: u32 = 3;

    let sys_letter = crate::paths::system_drive_letter().to_ascii_uppercase();
    let target_disk = query_volume_primary_disk_number(sys_letter);
    let mask = unsafe { GetLogicalDrives() };
    let mut seen_guids: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut letters = Vec::new();
    let mut free_bytes = 0u64;
    let mut total_bytes = 0u64;

    for bit in 0u8..26 {
        if (mask & (1u32 << bit)) == 0 {
            continue;
        }
        let letter = (b'A' + bit) as char;
        let root: [u16; 4] = [letter as u16, b':' as u16, b'\\' as u16, 0];
        if unsafe { GetDriveTypeW(root.as_ptr()) } != DRIVE_FIXED {
            continue;
        }
        match target_disk {
            Some(sys_disk) => {
                if query_volume_primary_disk_number(letter) != Some(sys_disk) {
                    continue;
                }
            }
            None => {
                if letter != sys_letter {
                    continue;
                }
            }
        }
        // Deduplicate `subst` / duplicate mount points pointing to the exact same NTFS volume GUID.
        let mut guid_buf = [0u16; 64];
        if unsafe {
            GetVolumeNameForVolumeMountPointW(
                root.as_ptr(),
                guid_buf.as_mut_ptr(),
                guid_buf.len() as u32,
            )
        } != 0
        {
            let nul = guid_buf.iter().position(|&c| c == 0).unwrap_or(guid_buf.len());
            let guid = String::from_utf16_lossy(&guid_buf[..nul]).to_ascii_lowercase();
            if !guid.is_empty() && !seen_guids.insert(guid) {
                continue;
            }
        } else if letter != sys_letter {
            continue;
        }
        let mut avail = 0u64;
        let mut total = 0u64;
        let mut free = 0u64;
        if unsafe { GetDiskFreeSpaceExW(root.as_ptr(), &mut avail, &mut total, &mut free) } != 0
            && total > 0
        {
            free_bytes = free_bytes.saturating_add(avail);
            total_bytes = total_bytes.saturating_add(total);
            letters.push(format!("{letter}:"));
        }
    }

    if total_bytes == 0 {
        return None;
    }
    let used_pct = (100.0 * (1.0 - (free_bytes as f64 / total_bytes as f64))).clamp(0.0, 100.0);
    Some(PhysicalDiskHeadroom {
        disk_number: target_disk,
        letters,
        free_bytes,
        total_bytes,
        used_pct,
    })
}

fn build_modifier_keyup_input(vk: u16) -> WinInput {
    let extended = matches!(vk, VK_RCONTROL | VK_RMENU | VK_LWIN | VK_RWIN);
    let flags = if extended {
        KEYEVENTF_EXTENDEDKEY | KEYEVENTF_KEYUP
    } else {
        KEYEVENTF_KEYUP
    };
    WinInput {
        r#type: INPUT_KEYBOARD,
        u: InputUnion {
            ki: KeybdInput {
                w_vk: vk,
                w_scan: 0,
                dw_flags: flags,
                time: 0,
                dw_extra_info: 0,
            },
        },
    }
}

const SIDE_SPECIFIC_MODIFIER_VKS: [u16; 8] = [
    VK_LSHIFT,
    VK_RSHIFT,
    VK_LCONTROL,
    VK_RCONTROL,
    VK_LMENU,
    VK_RMENU,
    VK_LWIN,
    VK_RWIN,
];

fn collect_pressed_modifier_keyups<F: Fn(u16) -> bool>(is_vk_down: F) -> Vec<WinInput> {
    let mut inputs: Vec<WinInput> = Vec::with_capacity(SIDE_SPECIFIC_MODIFIER_VKS.len());
    for &vk in &SIDE_SPECIFIC_MODIFIER_VKS {
        if is_vk_down(vk) {
            inputs.push(build_modifier_keyup_input(vk));
        }
    }
    inputs
}

/// Releases any currently stuck modifier keys (`Shift`, `Ctrl`, `Alt`, `Win` left/right) by
/// checking each side-specific virtual key individually and synthesizing `KEYEVENTF_KEYUP`
/// via `user32::SendInput` (zero admin required).
/// Returns the number of keyup events successfully injected.
pub fn release_stuck_modifier_keys() -> u32 {
    // SAFETY: Pure read-only Win32 key state query per side-specific VK.
    let inputs = collect_pressed_modifier_keyups(|vk| unsafe { GetAsyncKeyState(i32::from(vk)) < 0 });
    if inputs.is_empty() {
        return 0;
    }
    // SAFETY: `inputs` is a contiguous initialized array of `WinInput` with exact `size_of::<WinInput>()` stride.
    unsafe {
        SendInput(
            inputs.len() as u32,
            inputs.as_ptr(),
            size_of::<WinInput>() as i32,
        )
    }
}

/// Lightweight physical RAM status via `GlobalMemoryStatusEx` only (zero privilege escalation,
/// zero `NtQuerySystemInformation` calls). Returns `(load_pct, avail_mib, total_mib)`.
pub fn query_global_memory_status() -> (u32, u64, u64) {
    let st = query_commit_memory_status();
    (st.ram_load_pct, st.avail_phys_mib, st.total_phys_mib)
}

/// Live physical RAM + NT kernel memory lists snapshot (in MiB).
#[derive(Debug, Clone, Copy, Default)]
pub struct MemoryListSnapshot {
    pub total_phys_mib: u64,
    pub avail_phys_mib: u64,
    pub memory_load_pct: u32,
    pub lists_available: bool,
    pub zero_mib: u64,
    pub free_mib: u64,
    pub standby_mib: u64,
    pub modified_mib: u64,
}

impl MemoryListSnapshot {
    pub fn free_plus_zero_mib(self) -> u64 {
        self.free_mib.saturating_add(self.zero_mib)
    }
}

fn system_page_size() -> u64 {
    unsafe {
        let mut si: SystemInfo = zeroed();
        GetSystemInfo(&mut si);
        if si.dw_page_size >= 4096 {
            u64::from(si.dw_page_size)
        } else {
            4096
        }
    }
}

pub fn query_memory_lists() -> MemoryListSnapshot {
    let (load_pct, avail_mib, total_mib) = query_global_memory_status();
    let mut out = MemoryListSnapshot {
        total_phys_mib: total_mib,
        avail_phys_mib: avail_mib,
        memory_load_pct: load_pct,
        ..MemoryListSnapshot::default()
    };
    unsafe {
        // SystemMemoryListInformation requires SeProfileSingleProcessPrivilege when elevated;
        // cached once via OnceLock so repeated queries do not churn OpenProcessToken/AdjustTokenPrivileges.
        let _ = ensure_profile_single_process_privilege();
        let mut info: SystemMemoryListInformation = zeroed();
        let mut ret_len = 0u32;
        let st = NtQuerySystemInformation(
            SYSTEM_MEMORY_LIST_INFORMATION,
            (&raw mut info).cast(),
            size_of::<SystemMemoryListInformation>() as u32,
            &mut ret_len,
        );
        if st >= 0 {
            let ps = system_page_size();
            let to_mib = |pages: usize| ((pages as u64).saturating_mul(ps)) / (1024 * 1024);
            let standby_pages: usize = info
                .page_count_by_priority
                .iter()
                .copied()
                .fold(0usize, |acc, v| acc.saturating_add(v));
            out.lists_available = true;
            out.zero_mib = to_mib(info.zero_page_count);
            out.free_mib = to_mib(info.free_page_count);
            out.standby_mib = to_mib(standby_pages);
            out.modified_mib = to_mib(
                info.modified_page_count
                    .saturating_add(info.modified_no_write_page_count),
            );
        }
    }
    out
}

#[derive(Debug, Clone, Copy)]
pub struct StandbyPurgeResult {
    pub before_standby_mib: u64,
    pub after_standby_mib: u64,
    pub freed_mib: u64,
    pub before_free_mib: u64,
    pub after_free_mib: u64,
}

/// Purges Windows NT Standby List via `NtSetSystemInformation(SystemMemoryListInformation)`.
/// Requires Administrator token with `SeProfileSingleProcessPrivilege`.
pub fn purge_standby_list(low_priority_only: bool) -> Result<StandbyPurgeResult, String> {
    if !is_process_elevated() {
        return Err("Requires Administrator / Elevated rustwind (run apply-os-basis.ps1)".into());
    }
    if !ensure_profile_single_process_privilege() {
        return Err("Failed to acquire SeProfileSingleProcessPrivilege".into());
    }
    let before = query_memory_lists();
    if !low_priority_only {
        // Best-effort Modified Page List flush before full Standby purge so dirty pages can be reclaimed.
        let flush_cmd = MEMORY_FLUSH_MODIFIED_LIST;
        let _ = unsafe {
            NtSetSystemInformation(
                SYSTEM_MEMORY_LIST_INFORMATION,
                (&raw const flush_cmd).cast(),
                size_of::<u32>() as u32,
            )
        };
    }
    let cmd: u32 = if low_priority_only {
        MEMORY_PURGE_LOW_PRIORITY_STANDBY_LIST
    } else {
        MEMORY_PURGE_STANDBY_LIST
    };
    let st = unsafe {
        NtSetSystemInformation(
            SYSTEM_MEMORY_LIST_INFORMATION,
            (&raw const cmd).cast(),
            size_of::<u32>() as u32,
        )
    };
    if st < 0 {
        return Err(format!("NtSetSystemInformation failed: NTSTATUS 0x{:08X}", st as u32));
    }
    let after = query_memory_lists();
    let standby_drop = before.standby_mib.saturating_sub(after.standby_mib);
    let free_gain = after
        .free_plus_zero_mib()
        .saturating_sub(before.free_plus_zero_mib());
    let freed = standby_drop.max(free_gain);
    Ok(StandbyPurgeResult {
        before_standby_mib: before.standby_mib,
        after_standby_mib: after.standby_mib,
        freed_mib: freed,
        before_free_mib: before.free_plus_zero_mib(),
        after_free_mib: after.free_plus_zero_mib(),
    })
}

/// Sets native Windows NT Process Page Priority (`MEMORY_PRIORITY_*` 1..=5) via `NtSetInformationProcess`.
/// Refuses System/Idle PIDs (`<= 4`).
pub fn set_process_page_priority(pid: u32, prio: PagePriority) -> bool {
    let h = crate::gpu_prio::audited_open_process(
        PROCESS_SET_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION,
        pid,
        None,
    );
    if h == 0 {
        return false;
    }
    unsafe {
        let info = MemoryPriorityInformation {
            memory_priority: prio as u32,
        };
        let st = NtSetInformationProcess(
            h,
            PROCESS_PAGE_PRIORITY_CLASS,
            (&raw const info).cast(),
            size_of::<MemoryPriorityInformation>() as u32,
        );
        let _ = CloseHandle(h);
        st >= 0
    }
}

// ---------------- Zero-Subprocess Native HKLM/HKCU Registry Readers ----------------

const ERROR_ACCESS_DENIED: u32 = 5;

fn reg_key_open_rc(root: isize, subkey: &str) -> u32 {
    let wsub = to_wide_nul(subkey);
    let mut hkey: isize = 0;
    let rc = unsafe { RegOpenKeyExW(root, wsub.as_ptr(), 0, KEY_READ | KEY_WOW64_64KEY, &mut hkey) };
    if rc == 0 && hkey != 0 {
        unsafe {
            let _ = RegCloseKey(hkey);
        }
    }
    rc
}

/// Detects a Windows Scheduled Task cleanly under both Admin and Medium-IL callers (0 subprocesses).
/// Under non-elevated tokens, `TaskCache\Tree\<name>` returns `ERROR_ACCESS_DENIED (5)` when the
/// key exists and `ERROR_FILE_NOT_FOUND (2)` when absent; cross-checking `%SystemRoot%\System32\Tasks\<name>`
/// prevents false positives if a machine locks down the parent `TaskCache\Tree` ACL.
fn scheduled_task_exists(task_name: &str) -> bool {
    let subkey = format!(
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\{task_name}"
    );
    let rc = reg_key_open_rc(HKEY_LOCAL_MACHINE, &subkey);
    if rc == 0 {
        return true;
    }
    if rc == ERROR_ACCESS_DENIED {
        let sysroot = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        let task_file = std::path::Path::new(&sysroot)
            .join(r"System32\Tasks")
            .join(task_name);
        return task_file.is_file();
    }
    false
}

fn reg_read_dword(root: isize, subkey: &str, name: &str) -> Option<u32> {
    let wsub = to_wide_nul(subkey);
    let wval = to_wide_nul(name);
    let mut hkey: isize = 0;
    let rc = unsafe { RegOpenKeyExW(root, wsub.as_ptr(), 0, KEY_READ | KEY_WOW64_64KEY, &mut hkey) };
    if rc != 0 || hkey == 0 {
        return None;
    }
    let mut ty = 0u32;
    let mut val = 0u32;
    let mut cb = size_of::<u32>() as u32;
    let q = unsafe {
        RegQueryValueExW(
            hkey,
            wval.as_ptr(),
            null_mut(),
            &mut ty,
            (&raw mut val).cast(),
            &mut cb,
        )
    };
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    if q == 0 && ty == REG_DWORD && cb == 4 {
        Some(val)
    } else {
        None
    }
}

fn reg_read_string(root: isize, subkey: &str, name: &str) -> Option<String> {
    let wsub = to_wide_nul(subkey);
    let wval = to_wide_nul(name);
    let mut hkey: isize = 0;
    let rc = unsafe { RegOpenKeyExW(root, wsub.as_ptr(), 0, KEY_READ | KEY_WOW64_64KEY, &mut hkey) };
    if rc != 0 || hkey == 0 {
        return None;
    }
    let mut ty = 0u32;
    let mut cb = 0u32;
    let q0 = unsafe {
        RegQueryValueExW(hkey, wval.as_ptr(), null_mut(), &mut ty, null_mut(), &mut cb)
    };
    if q0 != 0 || (ty != REG_SZ && ty != REG_EXPAND_SZ) || cb == 0 || cb > 65536 {
        unsafe {
            let _ = RegCloseKey(hkey);
        }
        return None;
    }
    let mut buf = vec![0u16; (cb as usize).div_ceil(2)];
    let mut cb2 = (buf.len() * 2) as u32;
    let q1 = unsafe {
        RegQueryValueExW(
            hkey,
            wval.as_ptr(),
            null_mut(),
            &mut ty,
            buf.as_mut_ptr().cast(),
            &mut cb2,
        )
    };
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    if q1 != 0 {
        return None;
    }
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Some(String::from_utf16_lossy(&buf[..len]))
}

#[derive(Debug, Clone)]
pub struct BasisCheck {
    pub id: &'static str,
    pub title: &'static str,
    pub layer: &'static str,
    pub applied: bool,
    pub current: String,
    pub target: &'static str,
    pub impact: &'static str,
}

#[derive(Debug, Clone)]
pub struct NtBasisAudit {
    pub checks: Vec<BasisCheck>,
    pub applied_count: usize,
    pub total_count: usize,
    pub timer: TimerResolution,
    pub memory: MemoryListSnapshot,
    pub elevated: bool,
}

/// Returns `true` when Stage B (`rustyfiles-shellguard` / `rustyfiles`) is configured in `HKCU\Winlogon\Shell`.
pub fn is_stage_b_shell_configured() -> bool {
    reg_read_string(
        HKEY_CURRENT_USER,
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
        "Shell",
    )
    .as_deref()
    .is_some_and(|s| {
        let low = s.to_ascii_lowercase();
        low.contains("rustyfiles-shellguard") || low.contains("rustyfiles.exe")
    })
}

/// Honest read of a Windows service's `Start` `REG_DWORD` under
/// `HKLM\SYSTEM\CurrentControlSet\Services\<service_name>`.
/// Returns `None` when the key/value is missing, unreadable, or not a `REG_DWORD`.
pub fn read_service_start(service_name: &str) -> Option<u32> {
    if service_name.is_empty()
        || service_name.contains('\\')
        || service_name.contains('/')
        || service_name.contains('\0')
    {
        return None;
    }
    let subkey = format!(r"SYSTEM\CurrentControlSet\Services\{service_name}");
    reg_read_dword(HKEY_LOCAL_MACHINE, &subkey, "Start")
}

fn wpn_services_state_from_values(wpn: Option<u32>, wpn_user: Option<u32>) -> Option<bool> {
    if wpn == Some(4) || wpn_user == Some(4) {
        Some(false)
    } else if wpn.is_some() && wpn_user.is_some() {
        Some(true)
    } else {
        None
    }
}

/// Honest tri-state check for `WpnService` and `WpnUserService`:
/// - `Some(false)` when either service explicitly has `Start == 4` (Disabled).
/// - `Some(true)` only when both `Start` DWORDs are readable and neither is `4`.
/// - `None` (`UNKNOWN`) when either `Start` DWORD is missing or unreadable.
pub fn wpn_services_state() -> Option<bool> {
    let wpn = read_service_start("WpnService");
    let wpn_user = read_service_start("WpnUserService");
    wpn_services_state_from_values(wpn, wpn_user)
}

/// Returns `true` ONLY when `WpnService` and `WpnUserService` `Start` DWORDs are both
/// readable and NOT disabled (`Start != 4`). Fails closed (`false`) if either is unreadable.
pub fn wpn_services_enabled() -> bool {
    matches!(wpn_services_state(), Some(true))
}

fn extract_cmdline_exe(cmd: &str) -> Option<&str> {
    let t = cmd.trim_start();
    if let Some(rest) = t.strip_prefix('"') {
        rest.split_once('"')
            .map(|(exe, _)| exe)
            .filter(|s| !s.is_empty())
    } else {
        t.split_whitespace().next().filter(|s| !s.is_empty())
    }
}

const ASSOCF_NOTRUNCATE: u32 = 0x0000_0020;
const ASSOCSTR_EXECUTABLE: u32 = 2;
const ASSOCSTR_PROGID: u32 = 20;

#[link(name = "shlwapi")]
unsafe extern "system" {
    fn AssocQueryStringW(
        flags: u32,
        str_kind: u32,
        psz_assoc: *const u16,
        psz_extra: *const u16,
        psz_out: *mut u16,
        pcch_out: *mut u32,
    ) -> i32;
}

fn assoc_query_string(assoc: &str, str_kind: u32) -> Option<String> {
    let assoc_w: Vec<u16> = assoc.encode_utf16().chain(Some(0)).collect();
    let mut len: u32 = 0;
    // SAFETY: Standard 2-pass `AssocQueryStringW` size probe followed by buffer fill.
    let hr0 = unsafe {
        AssocQueryStringW(
            ASSOCF_NOTRUNCATE,
            str_kind,
            assoc_w.as_ptr(),
            std::ptr::null(),
            std::ptr::null_mut(),
            &mut len,
        )
    };
    if len == 0 || (hr0 < 0 && hr0 != 0x8007_007Au32 as i32 && hr0 != 1) {
        return None;
    }
    let cap = (len as usize).min(4096);
    let mut buf = vec![0u16; cap];
    let mut out_len = cap as u32;
    let hr1 = unsafe {
        AssocQueryStringW(
            ASSOCF_NOTRUNCATE,
            str_kind,
            assoc_w.as_ptr(),
            std::ptr::null(),
            buf.as_mut_ptr(),
            &mut out_len,
        )
    };
    if hr1 < 0 {
        return None;
    }
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    let s = String::from_utf16_lossy(&buf[..end]).trim().to_string();
    (!s.is_empty()).then_some(s)
}

/// Queries the real effective Windows Shell handler executable for a file extension (`.txt`, `.log`)
/// or URI scheme (`ms-screenclip`) using `Shlwapi.dll::AssocQueryStringW(ASSOCSTR_EXECUTABLE)`.
pub fn query_assoc_executable(assoc: &str) -> Option<String> {
    assoc_query_string(assoc, ASSOCSTR_EXECUTABLE)
}

/// Queries the real effective Windows Shell ProgID for a file extension or URI scheme using
/// `Shlwapi.dll::AssocQueryStringW(ASSOCSTR_PROGID)`.
pub fn query_assoc_progid(assoc: &str) -> Option<String> {
    assoc_query_string(assoc, ASSOCSTR_PROGID)
}

/// Returns `true` when `exe` represents a broken / fallback `OpenWith.exe` handler or a missing file.
pub fn is_broken_assoc_executable(exe: Option<&str>) -> bool {
    let Some(raw) = exe.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    let low = raw.to_ascii_lowercase();
    if low.ends_with("\\openwith.exe") || low == "openwith.exe" {
        return true;
    }
    !Path::new(raw).is_file()
}

/// Returns `true` when an `AppX*` ProgID exists as an installed UWP/MSIX class registration
/// under `HKCU\Software\Classes\<prog_id>` or `HKLM\SOFTWARE\Classes\<prog_id>` (either via
/// `Application\AppUserModelID`, `Shell\open\command`, or `Shell\open\DelegateExecute`).
///
/// NOTE: `AssocQueryStringW(ASSOCSTR_EXECUTABLE)` returns `0x80070483` (`None`) even for healthy
/// UWP/MSIX handlers (e.g. `ms-windows-store`, Photos, Snipping Tool) because UWP apps activate
/// via `DelegateExecute`/`AppUserModelID`, not a Win32 `.exe` path. Always verify class existence
/// before treating an `AppX*` UserChoice as dead!
pub fn is_appx_progid_alive(prog_id: &str) -> bool {
    let pid = prog_id.trim();
    if pid.is_empty() || pid.contains('\\') || pid.contains('/') || pid.contains('\0') {
        return false;
    }
    for (root, prefix) in [
        (HKEY_CURRENT_USER, r"Software\Classes"),
        (HKEY_LOCAL_MACHINE, r"SOFTWARE\Classes"),
    ] {
        if reg_read_string(root, &format!(r"{prefix}\{pid}\Application"), "AppUserModelID")
            .is_some_and(|s| !s.trim().is_empty())
        {
            return true;
        }
        if reg_read_string(root, &format!(r"{prefix}\{pid}\Shell\open\command"), "")
            .is_some_and(|s| !s.trim().is_empty())
        {
            return true;
        }
        if reg_read_string(root, &format!(r"{prefix}\{pid}\Shell\open\command"), "DelegateExecute")
            .is_some_and(|s| !s.trim().is_empty())
        {
            return true;
        }
        if reg_read_string(root, &format!(r"{prefix}\{pid}\Shell\open"), "DelegateExecute")
            .is_some_and(|s| !s.trim().is_empty())
        {
            return true;
        }
    }
    false
}

/// Reads the effective per-user `UserChoice` ProgID for a file extension, checking Windows 11 24H2's
/// higher-precedence `UserChoiceLatest\ProgId` FIRST, then legacy `UserChoice`.
pub fn active_file_userchoice_progid(ext: &str) -> Option<String> {
    reg_read_string(
        HKEY_CURRENT_USER,
        &format!(
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts\{ext}\UserChoiceLatest\ProgId"
        ),
        "ProgId",
    )
    .filter(|s| !s.trim().is_empty())
    .or_else(|| {
        reg_read_string(
            HKEY_CURRENT_USER,
            &format!(r"Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts\{ext}\UserChoice"),
            "ProgId",
        )
        .filter(|s| !s.trim().is_empty())
    })
}

/// Reads the effective per-user `UserChoice` ProgID for a URI scheme (`ms-screenclip`), checking
/// Windows 11 24H2's `UserChoiceLatest\ProgId` FIRST, then legacy `UserChoice`.
pub fn active_url_userchoice_progid(scheme: &str) -> Option<String> {
    reg_read_string(
        HKEY_CURRENT_USER,
        &format!(
            r"Software\Microsoft\Windows\Shell\Associations\UrlAssociations\{scheme}\UserChoiceLatest\ProgId"
        ),
        "ProgId",
    )
    .filter(|s| !s.trim().is_empty())
    .or_else(|| {
        reg_read_string(
            HKEY_CURRENT_USER,
            &format!(
                r"Software\Microsoft\Windows\Shell\Associations\UrlAssociations\{scheme}\UserChoice"
            ),
            "ProgId",
        )
        .filter(|s| !s.trim().is_empty())
    })
}

/// Checks if a file extension has a stale `AppX*` `UserChoiceLatest` / `UserChoice` whose class
/// registration no longer exists in `Classes`. Returns `Some(prog_id)` ONLY when genuinely dead
/// (never flags a healthy installed UWP app!).
pub fn dead_appx_file_userchoice(ext: &str) -> Option<String> {
    let uc = active_file_userchoice_progid(ext)?;
    if !uc.starts_with("AppX") {
        return None;
    }
    (!is_appx_progid_alive(&uc)).then_some(uc)
}

/// Checks if a URI scheme (e.g. `ms-screenclip`) has a stale `AppX*` `UserChoiceLatest` /
/// `UserChoice` whose class registration no longer exists in `Classes`.
pub fn dead_appx_url_userchoice(scheme: &str) -> Option<String> {
    let uc = active_url_userchoice_progid(scheme)?;
    if !uc.starts_with("AppX") {
        return None;
    }
    (!is_appx_progid_alive(&uc)).then_some(uc)
}

fn is_ifeo_notepad_hijack_values(dbg: Option<&str>, use_filter: Option<u32>) -> bool {
    let has_dbg = dbg.is_some_and(|s| !s.trim().is_empty());
    has_dbg && use_filter.unwrap_or(0) == 0
}

fn is_valid_pad_file_command(cmd: &str) -> bool {
    extract_cmdline_exe(cmd).is_some_and(|exe| {
        exe.to_ascii_lowercase().ends_with("rustwin-pad.exe") && Path::new(exe).is_file()
    })
}

/// Returns `true` if `HKLM\...\IFEO\notepad.exe` has a non-empty `Debugger` with `UseFilter == 0`
/// (global takeover that conflicts with Windows 11 Store/UWP Notepad).
pub fn has_ifeo_notepad_hijack() -> bool {
    let np_dbg = reg_read_string(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\notepad.exe",
        "Debugger",
    );
    let np_filter = reg_read_dword(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\notepad.exe",
        "UseFilter",
    );
    is_ifeo_notepad_hijack_values(np_dbg.as_deref(), np_filter)
}

fn evaluate_global_timer_check(
    build: u32,
    gtr: Option<u32>,
    live_ms: f64,
) -> (bool, String, &'static str) {
    if build < 22_000 {
        (true, "N/A (Win10 < 22000)".to_string(), "Win11 22000+ only")
    } else {
        (
            gtr == Some(1),
            format!(
                "GlobalTimerResolutionRequests={} | live {:.3} мс",
                gtr.map_or_else(|| "unset".into(), |v| v.to_string()),
                live_ms
            ),
            "1 (Global 0.500 ms tick)",
        )
    }
}

/// Audits all 9 Windows NT OS-Basis invariants purely via Win32/NT APIs (0 subprocesses).
/// Every check reflects verified safety & real kernel/binary state (zero registry theater).
pub fn audit_nt_basis() -> NtBasisAudit {
    let timer = query_timer_resolution().unwrap_or_default();
    let memory = query_memory_lists();
    let elevated = is_process_elevated();

    // 1. Safe Emergency Task Manager: `HKLM\...\IFEO\taskmgr.exe\Debugger` MUST NOT hijack native TaskMgr
    // so Ctrl+Alt+Del / Ctrl+Shift+Esc / Safe Mode always have a guaranteed recovery path.
    let tm_dbg = reg_read_string(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\taskmgr.exe",
        "Debugger",
    )
    .filter(|s| !s.trim().is_empty());
    let tm_safe_ok = tm_dbg.is_none();

    // 2. Clean Notepad / RustWin Pad handler:
    //    - PASS when IFEO\notepad.exe has NO global `Debugger` (`UseFilter=0` hijack), whether
    //      using HKCU `RustWinPad.File` association or clean stock Windows Notepad.
    //    - WARN/not-clean when `IFEO\notepad.exe` has a `Debugger` with `UseFilter=0` (UWP conflict).
    let np_dbg = reg_read_string(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\notepad.exe",
        "Debugger",
    )
    .filter(|s| !s.trim().is_empty());
    let np_filter = reg_read_dword(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\notepad.exe",
        "UseFilter",
    );
    let np_ifeo_hijack = is_ifeo_notepad_hijack_values(np_dbg.as_deref(), np_filter);
    let pad_file_hkcu = reg_read_string(
        HKEY_CURRENT_USER,
        r"Software\Classes\RustWinPad.File\shell\open\command",
        "",
    )
    .is_some_and(|s| is_valid_pad_file_command(&s));
    let mut broken_pad_exts: Vec<&'static str> = Vec::new();
    if pad_file_hkcu {
        for ext in [".txt", ".log", ".ini", ".cfg", ".toml"] {
            if dead_appx_file_userchoice(ext).is_some() {
                broken_pad_exts.push(ext);
            } else {
                // Skip Win32 exe check when an installed live UWP AppX handler owns UserChoice
                // (UWP handlers return 0x80070483 for ASSOCSTR_EXECUTABLE by design).
                let has_live_appx = active_file_userchoice_progid(ext)
                    .is_some_and(|p| p.starts_with("AppX") && is_appx_progid_alive(&p));
                if !has_live_appx
                    && is_broken_assoc_executable(query_assoc_executable(ext).as_deref())
                {
                    broken_pad_exts.push(ext);
                }
            }
        }
    }
    let np_ok = !np_ifeo_hijack && broken_pad_exts.is_empty();

    // 3. GlobalTimerResolutionRequests = 1 (Windows 11 22000+ system-wide 0.5ms timer; N/A on Win10)
    let gtr = if is_windows_11() {
        reg_read_dword(
            HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\Session Manager\kernel",
            "GlobalTimerResolutionRequests",
        )
    } else {
        None
    };
    let (gtr_ok, gtr_current, gtr_target) =
        evaluate_global_timer_check(windows_build_number(), gtr, timer.current_ms());

    // 4. MMCSS Scheduler (MS-documented min 10% background reserve; 0 is clamped by mmcss.sys)
    let mm_resp = reg_read_dword(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile",
        "SystemResponsiveness",
    );
    let games_prio = reg_read_dword(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games",
        "Priority",
    );
    let mm_ok = mm_resp.is_some_and(|v| v <= 10) && games_prio.unwrap_or(0) >= 6;

    // 5. Safe NT Kernel TCP/IP Parameters (TcpTimedWaitDelay <= 30 & no legacy MaxUserPort=65534
    //    shifting dynamic ports down into :8777)
    let twd = reg_read_dword(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters",
        "TcpTimedWaitDelay",
    );
    let mup = reg_read_dword(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters",
        "MaxUserPort",
    );
    let tcp_ok = twd.is_some_and(|v| v <= 30) && mup.is_none();

    // 6. Windows Push Notification Services Alive (WpnService & WpnUserService != Disabled)
    let wpn_svc = reg_read_dword(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Services\WpnService",
        "Start",
    );
    let wpn_usr = reg_read_dword(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Services\WpnUserService",
        "Start",
    );
    let wpn_ok = wpn_services_state_from_values(wpn_svc, wpn_usr) == Some(true);

    // 7. NVMe HMB / Timeout Guard (honest registry state; monitor System Event 129!)
    let hmb_stor = reg_read_dword(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Control\StorPort",
        "HmbAllocationPolicy",
    );
    let io_to = reg_read_dword(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Services\stornvme\Parameters",
        "IoTimeoutValue",
    );
    let nvme_ok = matches!(hmb_stor, Some(0 | 2)) && io_to.unwrap_or(10) >= 30;

    // 8. Elevated AtLogOn Core Supervisor Scheduled Task + binary present on disk
    let rustwind_exe = crate::paths::sibling_exe("rustwind.exe");
    let task_ok =
        scheduled_task_exists("RustWin OS Core Supervisor") && rustwind_exe.is_file();

    // 9. Stage B Primary Winlogon Shell (0 explorer.exe at boot) + guard binary verified on disk
    //    Checks the actual executable path referenced by HKCU\...\Winlogon\Shell (supports decoupled
    //    hardened installs where RustWin lives in Program Files and RustyFiles lives in its own folder).
    let shell_val = reg_read_string(
        HKEY_CURRENT_USER,
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
        "Shell",
    );
    let shell_ok = shell_val.as_deref().is_some_and(|s| {
        extract_cmdline_exe(s).is_some_and(|exe| {
            exe.to_ascii_lowercase().ends_with("rustyfiles-shellguard.exe")
                && Path::new(exe).is_file()
        })
    });

    let checks = vec![
        BasisCheck {
            id: "safe_emergency_taskmgr",
            title: "Аварийный TaskMgr (без IFEO-блокировки)",
            layer: "Recovery / IFEO",
            applied: tm_safe_ok,
            current: tm_dbg
                .map(|d| format!("ОПАСНО: IFEO перехват ({d})"))
                .unwrap_or_else(|| "Нативный TaskMgr свободен (RustWin на Ctrl+Alt+End)".into()),
            target: "Нативный Ctrl+Alt+Del + RustWin Ctrl+Alt+End",
            impact: "Сохраняет независимый аварийный TaskMgr с «Run new task» в Safe Mode и при сбое shell",
        },
        BasisCheck {
            id: "notepad_fast_handler",
            title: "Быстрый блокнот RustWin Pad (без IFEO-конфликта)",
            layer: "Loader / Assoc",
            applied: np_ok,
            current: if np_ifeo_hijack {
                format!(
                    "WARN: IFEO notepad.exe UseFilter=0 ({}) — конфликт с UWP Notepad",
                    np_dbg.as_deref().unwrap_or("Debugger")
                )
            } else if !broken_pad_exts.is_empty() {
                format!(
                    "BROKEN: {} -> OpenWith/мертвый AppX UserChoice (выполните `rustwin pad --register --heal-dead-appx`)",
                    broken_pad_exts.join(", ")
                )
            } else if pad_file_hkcu {
                "HKCU RustWinPad.File → rustwin-pad.exe (AssocQueryStringW подтверждён)".into()
            } else if np_filter == Some(1) {
                "Stock Windows UWP Notepad (чистый UseFilter=1)".into()
            } else {
                "Stock Windows notepad.exe (чистый, без IFEO)".into()
            },
            target: "HKCU RustWinPad.File или чистый stock Notepad (без IFEO UseFilter=0)",
            impact: "Безопасная ассоциация текстовых файлов без поломки UWP Notepad через IFEO",
        },
        BasisCheck {
            id: "global_timer_res",
            title: "Глобальный таймер ядра NT 0.5 мс",
            layer: "NT Kernel",
            applied: gtr_ok,
            current: gtr_current,
            target: gtr_target,
            impact: "Снимает лимит Win11 на точность таймера (на Win10 < 22000 не требуется)",
        },
        BasisCheck {
            id: "mmcss_responsiveness",
            title: "Планировщик MMCSS (мин. резерв 10%)",
            layer: "NT Scheduler",
            applied: mm_ok,
            current: format!(
                "SystemResponsiveness={} · Games.Prio={}",
                mm_resp.map_or_else(|| "20%".into(), |v| format!("{v}%")),
                games_prio.map_or_else(|| "2".into(), |v| v.to_string())
            ),
            target: "<=10% reserve · Games.Prio=6",
            impact: "Снижает фоновый резерв MMCSS с 20% до документированного минимума 10%",
        },
        BasisCheck {
            id: "tcp_stack_basis",
            title: "Сетевой стек TCP/IP (TimedWait=30s, чистый диапазон портов)",
            layer: "NT tcpip.sys",
            applied: tcp_ok,
            current: format!(
                "TimedWait={}s · MaxUserPort={}",
                twd.map_or_else(|| "120".into(), |v| v.to_string()),
                mup.map_or_else(|| "RFC6056 stock".into(), |v| format!("{v} (legacy override!)"))
            ),
            target: "TimedWait=30s · RFC6056 dynamic ports (49152+)",
            impact: "Ускоряет освобождение TIME_WAIT сокетов без сдвига динамических портов на :8777",
        },
        BasisCheck {
            id: "wpn_notifications_alive",
            title: "Службы уведомлений Windows (WpnService)",
            layer: "Notifications",
            applied: wpn_ok,
            current: format!(
                "WpnService={} · WpnUserService={}",
                wpn_svc.map_or_else(|| "?".into(), |v| v.to_string()),
                wpn_usr.map_or_else(|| "?".into(), |v| v.to_string())
            ),
            target: "Start != 4 (readable, active after reboot)",
            impact: "Гарантирует доставку toast-уведомлений Telegram/Discord/Brave после перезагрузки",
        },
        BasisCheck {
            id: "nvme_timeout_guard",
            title: "NVMe HMB & IoTimeout (мониторинг Event 129)",
            layer: "NVMe / I/O",
            applied: nvme_ok,
            current: format!(
                "HmbPolicy={} · IoTimeout={}s",
                hmb_stor.map_or_else(|| "stock".into(), |v| v.to_string()),
                io_to.unwrap_or(10)
            ),
            target: "HmbPolicy=0|2 · IoTimeout>=30s",
            impact: "Увеличивает таймаут stornvme для QLC GC-пауз (проверять Event 129 в журнале System)",
        },
        BasisCheck {
            id: "elevated_boot_supervisor",
            title: "Elevated Core Supervisor при входе",
            layer: "Boot / Init",
            applied: task_ok,
            current: if task_ok {
                "Task Scheduler (AtLogOn · Highest · exe verified)".into()
            } else {
                "Задача отсутствует или rustwind.exe не найден".into()
            },
            target: "RustWin OS Core Supervisor (Admin AtLogOn)",
            impact: "Запуск rustwind с правами для 0.5 мс таймера, FG-планировщика и защищённой IPC-шины",
        },
        BasisCheck {
            id: "primary_shell_stage_b",
            title: "Первичная оболочка Stage B (0 Explorer)",
            layer: "Winlogon",
            applied: shell_ok,
            current: if shell_ok {
                "rustyfiles-shellguard.exe (Stage B · exe verified)".into()
            } else {
                "explorer.exe (stock) или guard отсутствует".into()
            },
            target: "rustyfiles-shellguard.exe",
            impact: "Вход напрямую в RustWin OS без запуска explorer.exe",
        },
    ];

    let applied_count = checks.iter().filter(|c| c.applied).count();
    let total_count = checks.len();
    NtBasisAudit {
        checks,
        applied_count,
        total_count,
        timer,
        memory,
        elevated,
    }
}

impl NtBasisAudit {
    pub fn to_json(&self) -> String {
        let mut items = Vec::with_capacity(self.checks.len());
        for c in &self.checks {
            items.push(format!(
                "{{\"id\":\"{}\",\"title\":\"{}\",\"layer\":\"{}\",\"applied\":{},\"current\":\"{}\",\"target\":\"{}\",\"impact\":\"{}\"}}",
                json_escape(c.id),
                json_escape(c.title),
                json_escape(c.layer),
                c.applied,
                json_escape(&c.current),
                json_escape(c.target),
                json_escape(c.impact),
            ));
        }
        format!(
            "{{\"applied\":{},\"total\":{},\"elevated\":{},\"timer\":{{\"min_ms\":{:.3},\"max_ms\":{:.3},\"current_ms\":{:.3}}},\"memory\":{{\"total_phys_mib\":{},\"avail_phys_mib\":{},\"load_pct\":{},\"lists_available\":{},\"zero_mib\":{},\"free_mib\":{},\"standby_mib\":{},\"modified_mib\":{}}},\"checks\":[{}]}}",
            self.applied_count,
            self.total_count,
            self.elevated,
            self.timer.min_ms(),
            self.timer.max_ms(),
            self.timer.current_ms(),
            self.memory.total_phys_mib,
            self.memory.avail_phys_mib,
            self.memory.memory_load_pct,
            self.memory.lists_available,
            self.memory.zero_mib,
            self.memory.free_mib,
            self.memory.standby_mib,
            self.memory.modified_mib,
            items.join(","),
        )
    }
}

/// Escapes a single argument according to Windows `CommandLineToArgvW` quoting rules.
pub fn quote_win32_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.chars().any(|c| c == ' ' || c == '\t' || c == '"') {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push(ch);
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

/// Strips the leading target executable path prepended by Windows NT IFEO (`Debugger`).
pub fn strip_ifeo_target_exe(target: &str, args: &[String]) -> Vec<String> {
    let expected_exe = format!("{}.exe", target.trim().to_ascii_lowercase());
    let mut iter = args.iter();
    if let Some(first) = iter.next() {
        let base = first
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or(first)
            .trim_matches('"')
            .to_ascii_lowercase();
        if base == expected_exe || base == target.trim().to_ascii_lowercase() {
            return iter.cloned().collect();
        }
        let mut out = Vec::with_capacity(args.len());
        out.push(first.clone());
        out.extend(iter.cloned());
        out
    } else {
        Vec::new()
    }
}

/// Returns `true` if Windows Notepad command-line arguments request printing (`/p` or `/pt`).
pub fn notepad_args_request_print(args: &[String]) -> bool {
    args.iter().any(|a| {
        let low = a.trim().to_ascii_lowercase();
        matches!(low.as_str(), "/p" | "/pt" | "-p" | "-pt")
    })
}

/// Filters Windows Notepad command-line flags (`/A`, `/W`, `/P`, `/PT`) while preserving file paths,
/// including legacy unquoted paths with spaces (`HKCR\txtfile\shell\open\command = NOTEPAD.EXE %1`).
pub fn extract_notepad_file_arg(args: &[String]) -> Option<String> {
    let mut parts: Vec<&str> = Vec::new();
    for arg in args {
        let trimmed = arg.trim();
        if trimmed.is_empty() {
            continue;
        }
        let low = trimmed.to_ascii_lowercase();
        if matches!(
            low.as_str(),
            "/a" | "/w" | "/p" | "/pt" | "-a" | "-w" | "-p" | "-pt"
        ) {
            continue;
        }
        parts.push(trimmed);
    }
    if parts.is_empty() {
        None
    } else if parts.len() == 1 {
        Some(parts[0].to_string())
    } else {
        // Rejoin unquoted space-split path tokens (`D:\My`, `Docs\notes.txt` -> `D:\My Docs\notes.txt`)
        let joined = parts.join(" ");
        if Path::new(&joined).exists() || !Path::new(parts[0]).exists() {
            Some(joined)
        } else {
            Some(parts[0].to_string())
        }
    }
}

/// Returns `true` if the target PID is running with an elevated (Administrator) token.
pub fn is_pid_elevated(pid: u32) -> bool {
    let hproc = crate::gpu_prio::audited_open_process(PROCESS_QUERY_LIMITED_INFORMATION, pid, None);
    if hproc == 0 {
        return false;
    }
    unsafe {
        let mut tok: isize = 0;
        let ok = OpenProcessToken(hproc, TOKEN_QUERY, &mut tok) != 0;
        let _ = CloseHandle(hproc);
        if !ok || tok == 0 {
            return false;
        }
        let elev = token_is_elevated(tok);
        let _ = CloseHandle(tok);
        elev
    }
}

unsafe fn token_is_elevated(tok: isize) -> bool {
    unsafe {
        let mut elev = TokenElevation { token_is_elevated: 0 };
        let mut ret = 0u32;
        GetTokenInformation(
            tok,
            TOKEN_ELEVATION_CLASS,
            (&raw mut elev).cast(),
            size_of::<TokenElevation>() as u32,
            &mut ret,
        ) != 0
            && elev.token_is_elevated != 0
    }
}

fn current_session_id() -> Option<u32> {
    let mut sid = 0u32;
    let ok = unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut sid) };
    (ok != 0).then_some(sid)
}

/// Token elevation, owner, and DefaultDACL audit snapshot for a running process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessTokenAudit {
    pub pid: u32,
    pub name: String,
    pub elevated: bool,
    pub owner_is_user: bool,
    pub user_in_default_dacl: bool,
}

struct LocalMemGuard(*mut c_void);
impl Drop for LocalMemGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: Memory allocated by `ConvertStringSidToSidW` (`LocalAlloc`).
            unsafe {
                let _ = LocalFree(self.0);
            }
            self.0 = null_mut();
        }
    }
}

unsafe fn query_token_info_aligned(tok: isize, class: u32, min_bytes: usize) -> Option<Vec<u64>> {
    let mut needed = 0u32;
    let _ = unsafe { GetTokenInformation(tok, class, null_mut(), 0, &mut needed) };
    if (needed as usize) < min_bytes || needed > 65_536 {
        return None;
    }
    let mut buf = vec![0u64; (needed as usize).div_ceil(8)];
    let ok = unsafe {
        GetTokenInformation(
            tok,
            class,
            buf.as_mut_ptr().cast(),
            (buf.len() * 8) as u32,
            &mut needed,
        )
    };
    if ok != 0 { Some(buf) } else { None }
}

/// Repairs `TokenOwner` (to `TokenUser`) and `TokenDefaultDacl` (`TokenUser: GENERIC_ALL`,
/// `SYSTEM: GENERIC_ALL`, and `TokenLogonSid: GENERIC_READ | GENERIC_EXECUTE` if present)
/// on a primary token before spawning a Medium-IL child.
///
/// Fails closed (`false`) if EITHER `TokenOwner` OR `TokenDefaultDacl` cannot be updated,
/// ensuring neither Tier 3 restricted tokens nor a poisoned Tier 2 donor can leak an
/// Administrators-owned or user-inaccessible DefaultDACL onto UI children.
unsafe fn repair_token_defaults(primary: isize) -> bool {
    let Some(user_buf) =
        (unsafe { query_token_info_aligned(primary, TOKEN_USER_CLASS, size_of::<SidAndAttributes>()) })
    else {
        return false;
    };
    let user_sid = unsafe { (*(user_buf.as_ptr().cast::<SidAndAttributes>())).sid };
    if user_sid.is_null() || unsafe { IsValidSid(user_sid) } == 0 {
        return false;
    }
    let user_sid_len = unsafe { GetLengthSid(user_sid) } as usize;
    if !(8..=256).contains(&user_sid_len) {
        return false;
    }

    // Optional TokenLogonSid (class 28 returns TOKEN_GROUPS with the session logon SID).
    let logon_buf =
        unsafe { query_token_info_aligned(primary, TOKEN_LOGON_SID_CLASS, size_of::<TokenGroups>()) };
    let logon_sid: Option<(*mut c_void, usize)> = logon_buf.as_ref().and_then(|buf| {
        let tg = unsafe { &*(buf.as_ptr().cast::<TokenGroups>()) };
        if tg.group_count == 0 {
            return None;
        }
        let sid = tg.groups[0].sid;
        if sid.is_null() || unsafe { IsValidSid(sid) } == 0 {
            return None;
        }
        if unsafe { EqualSid(sid, user_sid) } != 0 {
            return None;
        }
        let len = unsafe { GetLengthSid(sid) } as usize;
        (8..=256).contains(&len).then_some((sid, len))
    });

    // Built-in LocalSystem SID (`S-1-5-18`)
    let sys_w = to_wide_nul("S-1-5-18");
    let mut sys_sid_raw: *mut c_void = null_mut();
    if unsafe { ConvertStringSidToSidW(sys_w.as_ptr(), &mut sys_sid_raw) } == 0
        || sys_sid_raw.is_null()
    {
        return false;
    }
    let _sys_guard = LocalMemGuard(sys_sid_raw);
    let sys_sid_len = unsafe { GetLengthSid(sys_sid_raw) } as usize;
    if !(8..=256).contains(&sys_sid_len) {
        return false;
    }

    let ace_fixed = size_of::<AccessAllowedAceHeader>() - size_of::<u32>();
    let mut acl_bytes = size_of::<AclHeader>()
        + (ace_fixed + user_sid_len)
        + (ace_fixed + sys_sid_len);
    if let Some((_, logon_len)) = logon_sid {
        acl_bytes += ace_fixed + logon_len;
    }
    let acl_bytes = (acl_bytes + 7) & !7;
    if acl_bytes > u16::MAX as usize {
        return false;
    }
    let mut acl_buf = vec![0u64; acl_bytes / 8];
    let acl_ptr = acl_buf.as_mut_ptr().cast::<c_void>();
    if unsafe { InitializeAcl(acl_ptr, acl_bytes as u32, ACL_REVISION) } == 0 {
        return false;
    }
    if unsafe { AddAccessAllowedAce(acl_ptr, ACL_REVISION, GENERIC_ALL, user_sid) } == 0 {
        return false;
    }
    if unsafe { AddAccessAllowedAce(acl_ptr, ACL_REVISION, GENERIC_ALL, sys_sid_raw) } == 0 {
        return false;
    }
    if let Some((lsid, _)) = logon_sid
        && unsafe { AddAccessAllowedAce(acl_ptr, ACL_REVISION, GENERIC_READ_EXECUTE, lsid) } == 0
    {
        return false;
    }

    let owner = TokenOwner { owner: user_sid };
    let owner_ok = unsafe {
        SetTokenInformation(
            primary,
            TOKEN_OWNER_CLASS,
            (&raw const owner).cast(),
            size_of::<TokenOwner>() as u32,
        ) != 0
    };
    if !owner_ok {
        return false;
    }

    let default_dacl = TokenDefaultDacl {
        default_dacl: acl_ptr,
    };
    unsafe {
        SetTokenInformation(
            primary,
            TOKEN_DEFAULT_DACL_CLASS,
            (&raw const default_dacl).cast(),
            size_of::<TokenDefaultDacl>() as u32,
        ) != 0
    }
}

unsafe fn inspect_token_owner_and_dacl(tok: isize, require_exact_generic_all: bool) -> Option<(bool, bool, bool)> {
    let elevated = unsafe { token_is_elevated(tok) };
    let user_buf =
        unsafe { query_token_info_aligned(tok, TOKEN_USER_CLASS, size_of::<SidAndAttributes>()) }?;
    let user_sid = unsafe { (*(user_buf.as_ptr().cast::<SidAndAttributes>())).sid };
    if user_sid.is_null() || unsafe { IsValidSid(user_sid) } == 0 {
        return None;
    }

    let owner_buf =
        unsafe { query_token_info_aligned(tok, TOKEN_OWNER_CLASS, size_of::<TokenOwner>()) }?;
    let owner_sid = unsafe { (*(owner_buf.as_ptr().cast::<TokenOwner>())).owner };
    let owner_is_user = !owner_sid.is_null()
        && unsafe { IsValidSid(owner_sid) != 0 && EqualSid(owner_sid, user_sid) != 0 };

    let dacl_buf = unsafe {
        query_token_info_aligned(tok, TOKEN_DEFAULT_DACL_CLASS, size_of::<TokenDefaultDacl>())
    }?;
    let dacl_ptr = unsafe { (*(dacl_buf.as_ptr().cast::<TokenDefaultDacl>())).default_dacl };
    let mut user_in_default_dacl = false;
    if !dacl_ptr.is_null() {
        let mut acl_info = AclSizeInformation {
            ace_count: 0,
            acl_bytes_in_use: 0,
            acl_bytes_free: 0,
        };
        if unsafe {
            GetAclInformation(
                dacl_ptr,
                (&raw mut acl_info).cast(),
                size_of::<AclSizeInformation>() as u32,
                ACL_SIZE_INFORMATION_CLASS,
            ) != 0
        } {
            for idx in 0..acl_info.ace_count {
                let mut ace_ptr: *mut c_void = null_mut();
                if unsafe { GetAce(dacl_ptr, idx, &mut ace_ptr) } == 0 || ace_ptr.is_null() {
                    continue;
                }
                let hdr = unsafe { &*(ace_ptr.cast::<AceHeader>()) };
                if hdr.ace_type != ACCESS_ALLOWED_ACE_TYPE
                    || (hdr.ace_size as usize) < size_of::<AccessAllowedAceHeader>()
                {
                    continue;
                }
                let ace = unsafe { &*(ace_ptr.cast::<AccessAllowedAceHeader>()) };
                let ace_sid = (&raw const ace.sid_start).cast::<c_void>();
                if unsafe { IsValidSid(ace_sid) != 0 && EqualSid(ace_sid, user_sid) != 0 } {
                    let mask_ok = if require_exact_generic_all {
                        (ace.mask & GENERIC_ALL) == GENERIC_ALL
                    } else {
                        (ace.mask & GENERIC_ALL) != 0
                            || (ace.mask & STANDARD_ALL_ACCESS_MASK) == STANDARD_ALL_ACCESS_MASK
                    };
                    if mask_ok {
                        user_in_default_dacl = true;
                        break;
                    }
                }
            }
        }
    }

    Some((elevated, owner_is_user, user_in_default_dacl))
}

/// Audits a running process's token elevation, `TokenOwner == TokenUser`, and whether `TokenUser`
/// holds full access in `TokenDefaultDacl`, using `audited_open_process` (`PROCESS_QUERY_LIMITED_INFORMATION`).
pub fn audit_process_token_dacl(pid: u32, name: &str) -> Option<ProcessTokenAudit> {
    if pid <= 4 {
        return None;
    }
    let hproc = crate::gpu_prio::audited_open_process(PROCESS_QUERY_LIMITED_INFORMATION, pid, None);
    if hproc == 0 {
        return None;
    }
    unsafe {
        let mut tok: isize = 0;
        let ok = OpenProcessToken(hproc, TOKEN_QUERY, &mut tok) != 0;
        let _ = CloseHandle(hproc);
        if !ok || tok == 0 {
            return None;
        }
        let inspected = inspect_token_owner_and_dacl(tok, false);
        let _ = CloseHandle(tok);
        inspected.map(|(elevated, owner_is_user, user_in_default_dacl)| ProcessTokenAudit {
            pid,
            name: name.to_string(),
            elevated,
            owner_is_user,
            user_in_default_dacl,
        })
    }
}

/// Queries the full Win32 executable path of `pid` via `audited_open_process` + `QueryFullProcessImageNameW`.
pub fn query_pid_full_path(pid: u32) -> Option<String> {
    let h = crate::gpu_prio::audited_open_process(PROCESS_QUERY_LIMITED_INFORMATION, pid, None);
    if h == 0 {
        return None;
    }
    unsafe {
        let mut buf = [0u16; 512];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len);
        let _ = CloseHandle(h);
        if ok != 0 && len > 0 {
            Some(String::from_utf16_lossy(&buf[..len as usize]))
        } else {
            None
        }
    }
}

fn split_win32_cmdline_tokens(cmd: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut has_token = false;
    for ch in cmd.chars() {
        match ch {
            '"' => {
                in_quotes = !in_quotes;
                has_token = true;
            }
            c if c.is_whitespace() && !in_quotes => {
                if has_token {
                    out.push(std::mem::take(&mut cur));
                    has_token = false;
                }
            }
            c => {
                cur.push(c);
                has_token = true;
            }
        }
    }
    if has_token {
        out.push(cur);
    }
    out
}

fn push_candidate_exe_path(out: &mut Vec<String>, raw: &str) {
    let trimmed = raw.trim().trim_matches('"');
    if trimmed.is_empty() {
        return;
    }
    let p = Path::new(trimmed);
    if !p.is_absolute() || !trimmed.to_ascii_lowercase().ends_with(".exe") {
        return;
    }
    let norm = trimmed.replace('/', "\\");
    if !out.iter().any(|e| e.eq_ignore_ascii_case(&norm)) {
        out.push(norm);
    }
}

/// Parses Stage B shell executable paths (`--host <path>`, `--host=<path>`, and the shell exe itself)
/// from a `HKCU\Software\Microsoft\Windows NT\CurrentVersion\Winlogon\Shell` command string.
pub fn parse_stage_b_shell_donor_paths(shell_cmd: &str) -> Vec<String> {
    let tokens = split_win32_cmdline_tokens(shell_cmd);
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < tokens.len() {
        let tok = tokens[i].trim();
        if tok.eq_ignore_ascii_case("--host") {
            if let Some(next) = tokens.get(i + 1) {
                push_candidate_exe_path(&mut out, next);
                i += 2;
                continue;
            }
        } else if let Some(val) = tok
            .strip_prefix("--host=")
            .or_else(|| tok.strip_prefix("--HOST="))
        {
            push_candidate_exe_path(&mut out, val);
        }
        i += 1;
    }
    if let Some(first) = tokens.first() {
        push_candidate_exe_path(&mut out, first);
    }
    out
}

/// Reads `HKCU\Software\Microsoft\Windows NT\CurrentVersion\Winlogon\Shell` and returns any
/// validated Stage B shell host / guard executable paths (zero hardcoded paths).
pub fn parse_stage_b_shell_donor_paths_from_registry() -> Vec<String> {
    let Some(shell) = reg_read_string(
        HKEY_CURRENT_USER,
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
        "Shell",
    ) else {
        return Vec::new();
    };
    parse_stage_b_shell_donor_paths(&shell)
}

#[derive(Debug, Clone)]
struct SpawnFailureRecord {
    exe: String,
    tier: &'static str,
    win32_err: u32,
}

static LAST_SPAWN_FAILURE: OnceLock<Mutex<Option<SpawnFailureRecord>>> = OnceLock::new();

fn record_spawn_failure(exe: &Path, tier: &'static str, win32_err: u32) {
    let exe_name = exe
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("unknown.exe")
        .to_string();
    if let Ok(mut guard) = LAST_SPAWN_FAILURE.get_or_init(|| Mutex::new(None)).lock() {
        *guard = Some(SpawnFailureRecord {
            exe: exe_name,
            tier,
            win32_err,
        });
    }
}

/// Returns the most recent Medium-IL spawn failure summary (exe basename, tier, Win32 error code)
/// so UI/tray/Doctor callers can surface errors such as disabled `seclogon` (1058) instead of failing silently.
pub fn last_spawn_failure() -> Option<String> {
    let guard = LAST_SPAWN_FAILURE
        .get_or_init(|| Mutex::new(None))
        .lock()
        .ok()?;
    let rec = guard.as_ref()?;
    let hint = if rec.win32_err == ERROR_SERVICE_DISABLED {
        " (seclogon service disabled)"
    } else {
        ""
    };
    Some(format!(
        "{} failed at {} (win32 error {}){hint}",
        rec.exe, rec.tier, rec.win32_err
    ))
}

unsafe fn duplicate_medium_primary_from_pid(pid: u32, expected_session: Option<u32>) -> Option<isize> {
    if pid <= 4 {
        return None;
    }
    if let Some(want_sess) = expected_session {
        let mut proc_sess = 0u32;
        if unsafe { ProcessIdToSessionId(pid, &mut proc_sess) } == 0 || proc_sess != want_sess {
            return None;
        }
    }
    let hproc = crate::gpu_prio::audited_open_process(PROCESS_QUERY_LIMITED_INFORMATION, pid, None);
    unsafe {
        if hproc == 0 {
            return None;
        }
        let mut tok: isize = 0;
        let opened = OpenProcessToken(hproc, TOKEN_DUPLICATE | TOKEN_QUERY, &mut tok) != 0;
        let _ = CloseHandle(hproc);
        if !opened || tok == 0 {
            return None;
        }
        let elev = token_is_elevated(tok);
        if elev {
            let _ = CloseHandle(tok);
            return None;
        }
        let mut primary: isize = 0;
        let dup = DuplicateTokenEx(
            tok,
            MAXIMUM_ALLOWED,
            null(),
            SECURITY_IMPERSONATION,
            TOKEN_PRIMARY,
            &mut primary,
        );
        let _ = CloseHandle(tok);
        if dup != 0 && primary != 0 {
            Some(primary)
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct SpawnOutcome {
    spawned: bool,
    exit_code: Option<u32>,
}

unsafe fn try_spawn_with_primary_token(
    primary: isize,
    exe: &Path,
    args: &[&str],
    hide_window: bool,
    inherit_cwd: bool,
    wait_timeout_ms: Option<u32>,
    logon_flags: u32,
) -> Result<Option<u32>, u32> {
    // P0-1: Always repair TokenOwner + TokenDefaultDacl BEFORE spawning across ALL tiers
    // so neither Tier 3 restricted tokens nor a poisoned Tier 2 donor can propagate a bad DACL.
    if !unsafe { repair_token_defaults(primary) } {
        let err = unsafe { GetLastError() };
        return Err(if err != 0 { err } else { ERROR_ACCESS_DENIED });
    }
    let mut cmdline = quote_win32_arg(&exe.to_string_lossy());
    for a in args {
        cmdline.push(' ');
        cmdline.push_str(&quote_win32_arg(a));
    }
    let mut cmd_w = to_wide_nul(&cmdline);
    let dir_w = if inherit_cwd {
        None
    } else {
        exe.parent().map(|d| to_wide_nul(&d.to_string_lossy()))
    };
    let dir_ptr = dir_w.as_ref().map_or(null(), |v| v.as_ptr());
    let mut si: StartupInfoW = unsafe { zeroed() };
    si.cb = size_of::<StartupInfoW>() as u32;
    let mut pi: ProcessInformation = unsafe { zeroed() };
    let flags = if hide_window { CREATE_NO_WINDOW } else { 0 };
    let ok = unsafe {
        CreateProcessWithTokenW(
            primary,
            logon_flags,
            null(),
            cmd_w.as_mut_ptr(),
            flags,
            null(),
            dir_ptr,
            &si,
            &mut pi,
        ) != 0
    };
    if !ok {
        let err = unsafe { GetLastError() };
        unsafe {
            if pi.h_process != 0 {
                let _ = CloseHandle(pi.h_process);
            }
            if pi.h_thread != 0 {
                let _ = CloseHandle(pi.h_thread);
            }
        }
        return Err(err);
    }
    let mut exit_code = None;
    if pi.h_process != 0
        && let Some(timeout_ms) = wait_timeout_ms
    {
        unsafe {
            if WaitForSingleObject(pi.h_process, timeout_ms) == WAIT_OBJECT_0 {
                let mut code = 0u32;
                if GetExitCodeProcess(pi.h_process, &mut code) != 0 {
                    exit_code = Some(code);
                }
            }
        }
    }
    unsafe {
        if pi.h_process != 0 {
            let _ = CloseHandle(pi.h_process);
        }
        if pi.h_thread != 0 {
            let _ = CloseHandle(pi.h_thread);
        }
    }
    Ok(exit_code)
}

/// Spawns a child GUI/HUD/browser process guaranteed NOT to escalate to Administrator when the
/// caller (`rustwind` or `--ifeo`) is elevated. Fail-closed on elevated callers (never falls back
/// to `Command::spawn` with inherited High-IL token!).
pub fn spawn_medium_integrity(exe: &Path, args: &[&str], hide_window: bool) -> bool {
    spawn_medium_integrity_opts(exe, args, hide_window, false, false)
}

/// Full-featured Medium-IL launcher supporting caller CWD preservation and synchronous wait
/// (required for `--ifeo notepad` relative paths and `git commit` / `Start-Process -Wait`).
pub fn spawn_medium_integrity_opts(
    exe: &Path,
    args: &[&str],
    hide_window: bool,
    inherit_cwd: bool,
    wait_exit: bool,
) -> bool {
    spawn_medium_integrity_inner(
        exe,
        args,
        hide_window,
        inherit_cwd,
        wait_exit.then_some(INFINITE),
    )
    .spawned
}

/// Medium-IL launcher with a bounded wait timeout (prevents IPC handlers from hanging indefinitely).
pub fn spawn_medium_integrity_wait_timeout(
    exe: &Path,
    args: &[&str],
    hide_window: bool,
    timeout_ms: u32,
) -> bool {
    spawn_medium_integrity_inner(exe, args, hide_window, false, Some(timeout_ms)).spawned
}

/// Medium-IL launcher that waits up to `timeout_ms` and returns `Some(exit_code)` ONLY when the
/// child spawned AND terminated within `timeout_ms` (`WAIT_OBJECT_0` + `GetExitCodeProcess`).
pub fn spawn_medium_integrity_wait_exit(
    exe: &Path,
    args: &[&str],
    hide_window: bool,
    timeout_ms: u32,
) -> Option<u32> {
    let out = spawn_medium_integrity_inner(exe, args, hide_window, false, Some(timeout_ms));
    if out.spawned { out.exit_code } else { None }
}

fn spawn_medium_integrity_inner(
    exe: &Path,
    args: &[&str],
    hide_window: bool,
    inherit_cwd: bool,
    wait_timeout_ms: Option<u32>,
) -> SpawnOutcome {
    if !exe.is_file() {
        record_spawn_failure(exe, "preflight_missing_exe", 2);
        return SpawnOutcome {
            spawned: false,
            exit_code: None,
        };
    }
    if !is_confirmed_unprivileged() {
        let mut prior_err: Option<(&'static str, u32)> = None;
        unsafe {
            let mut self_tok: isize = 0;
            if OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT,
                &mut self_tok,
            ) == 0
                || self_tok == 0
            {
                record_spawn_failure(exe, "open_self_token", GetLastError());
                return SpawnOutcome {
                    spawned: false,
                    exit_code: None,
                };
            }

            // Tier 1: UAC split-token `TokenLinkedToken`. Note: if `CreateProcessWithTokenW` fails
            // (e.g. `ERROR_BAD_IMPERSONATION_LEVEL 1346` on non-SYSTEM callers), we cleanly continue
            // to Tier 2 & Tier 3 instead of short-circuiting!
            let mut linked: isize = 0;
            let mut ret = 0u32;
            if GetTokenInformation(
                self_tok,
                TOKEN_LINKED_TOKEN_CLASS,
                (&raw mut linked).cast(),
                size_of::<isize>() as u32,
                &mut ret,
            ) != 0
                && linked != 0
            {
                let mut primary: isize = 0;
                let dup = DuplicateTokenEx(
                    linked,
                    MAXIMUM_ALLOWED,
                    null(),
                    SECURITY_IMPERSONATION,
                    TOKEN_PRIMARY,
                    &mut primary,
                );
                let _ = CloseHandle(linked);
                if dup != 0 && primary != 0 {
                    let res = if token_is_elevated(primary) {
                        Err(ERROR_ACCESS_DENIED)
                    } else {
                        try_spawn_with_primary_token(
                            primary,
                            exe,
                            args,
                            hide_window,
                            inherit_cwd,
                            wait_timeout_ms,
                            LOGON_WITH_PROFILE,
                        )
                    };
                    let _ = CloseHandle(primary);
                    match res {
                        Ok(exit_code) => {
                            let _ = CloseHandle(self_tok);
                            return SpawnOutcome {
                                spawned: true,
                                exit_code,
                            };
                        }
                        Err(e) => {
                            prior_err = Some(("tier1_linked_token", e));
                        }
                    }
                }
            }

            // Tier 2: Verified same-session desktop shell window OR dynamic Stage B shell host / sibling `rustyfiles.exe`
            let my_sess = current_session_id();
            let shell_hwnd = GetShellWindow();
            if shell_hwnd != 0 {
                let mut shell_pid = 0u32;
                let _ = GetWindowThreadProcessId(shell_hwnd, &mut shell_pid);
                if let Some(p) = duplicate_medium_primary_from_pid(shell_pid, my_sess) {
                    let res = try_spawn_with_primary_token(
                        p,
                        exe,
                        args,
                        hide_window,
                        inherit_cwd,
                        wait_timeout_ms,
                        LOGON_WITH_PROFILE,
                    );
                    let _ = CloseHandle(p);
                    match res {
                        Ok(exit_code) => {
                            let _ = CloseHandle(self_tok);
                            return SpawnOutcome {
                                spawned: true,
                                exit_code,
                            };
                        }
                        Err(e) => {
                            prior_err = Some(("tier2_shell_window", e));
                        }
                    }
                }
            }

            let mut trusted_donors: Vec<String> = Vec::new();
            let sibling_rf = crate::paths::sibling_exe("rustyfiles.exe");
            if crate::paths::is_safe_local_path(&sibling_rf, false) {
                trusted_donors.push(
                    sibling_rf
                        .to_string_lossy()
                        .replace('/', "\\")
                        .to_ascii_lowercase(),
                );
            }
            for cand in parse_stage_b_shell_donor_paths_from_registry() {
                if crate::paths::is_safe_local_path(Path::new(&cand), false) {
                    let norm = cand.replace('/', "\\").to_ascii_lowercase();
                    if !trusted_donors.iter().any(|e| e == &norm) {
                        trusted_donors.push(norm);
                    }
                }
            }

            if !trusted_donors.is_empty() {
                let donor_basenames: Vec<String> = trusted_donors
                    .iter()
                    .map(|p| crate::exe_basename_lower(p))
                    .collect();
                for (pid, _, name) in crate::telemetry::list_processes_with_parent() {
                    let base = crate::exe_basename_lower(&name);
                    if !donor_basenames.iter().any(|b| b == &base) {
                        continue;
                    }
                    let path_matches = query_pid_full_path(pid).is_some_and(|p| {
                        let norm = p.replace('/', "\\").to_ascii_lowercase();
                        trusted_donors.iter().any(|d| d == &norm)
                    });
                    if path_matches && let Some(p) = duplicate_medium_primary_from_pid(pid, my_sess) {
                        let res = try_spawn_with_primary_token(
                            p,
                            exe,
                            args,
                            hide_window,
                            inherit_cwd,
                            wait_timeout_ms,
                            LOGON_WITH_PROFILE,
                        );
                        let _ = CloseHandle(p);
                        match res {
                            Ok(exit_code) => {
                                let _ = CloseHandle(self_tok);
                                return SpawnOutcome {
                                    spawned: true,
                                    exit_code,
                                };
                            }
                            Err(e) => {
                                prior_err = Some(("tier2_stage_b_shell", e));
                            }
                        }
                    }
                }
            }

            // Tier 3: Universal kernel self-downgrade (`CreateRestrictedToken(LUA_TOKEN)` + Medium IL `S-1-16-8192`
            // + mandatory `repair_token_defaults` inside `try_spawn_with_primary_token`)
            let mut restricted: isize = 0;
            if CreateRestrictedToken(
                self_tok,
                LUA_TOKEN,
                0,
                null(),
                0,
                null(),
                0,
                null(),
                &mut restricted,
            ) != 0
                && restricted != 0
            {
                let mut primary: isize = 0;
                let dup = DuplicateTokenEx(
                    restricted,
                    MAXIMUM_ALLOWED,
                    null(),
                    SECURITY_IMPERSONATION,
                    TOKEN_PRIMARY,
                    &mut primary,
                );
                let _ = CloseHandle(restricted);
                if dup != 0 && primary != 0 {
                    let med_w = to_wide_nul("S-1-16-8192");
                    let mut med_sid: *mut c_void = null_mut();
                    let mut lowered_ok = false;
                    if ConvertStringSidToSidW(med_w.as_ptr(), &mut med_sid) != 0 && !med_sid.is_null() {
                        let sid_len = GetLengthSid(med_sid) as usize;
                        if (8..=256).contains(&sid_len) {
                            let hdr_len = size_of::<TokenMandatoryLabel>();
                            let total = hdr_len + sid_len;
                            let mut buf = vec![0u64; total.div_ceil(8)];
                            let base_ptr = buf.as_mut_ptr().cast::<u8>();
                            let sid_dst = base_ptr.add(hdr_len);
                            std::ptr::copy_nonoverlapping(med_sid.cast::<u8>(), sid_dst, sid_len);
                            let tml = TokenMandatoryLabel {
                                label: SidAndAttributes {
                                    sid: sid_dst.cast::<c_void>(),
                                    attributes: SE_GROUP_INTEGRITY,
                                },
                            };
                            std::ptr::write(base_ptr.cast::<TokenMandatoryLabel>(), tml);
                            lowered_ok = SetTokenInformation(
                                primary,
                                TOKEN_INTEGRITY_LEVEL_CLASS,
                                base_ptr.cast::<c_void>(),
                                total as u32,
                            ) != 0;
                        }
                        let _ = LocalFree(med_sid);
                    }
                    let res = if !lowered_ok {
                        Err(GetLastError())
                    } else {
                        try_spawn_with_primary_token(
                            primary,
                            exe,
                            args,
                            hide_window,
                            inherit_cwd,
                            wait_timeout_ms,
                            0,
                        )
                    };
                    let _ = CloseHandle(primary);
                    let _ = CloseHandle(self_tok);
                    match res {
                        Ok(exit_code) => {
                            return SpawnOutcome {
                                spawned: true,
                                exit_code,
                            };
                        }
                        Err(e) => {
                            let (tier, code) = if e != 0 {
                                ("tier3_restricted_token", e)
                            } else {
                                prior_err.unwrap_or(("tier3_restricted_token", 0))
                            };
                            record_spawn_failure(exe, tier, code);
                            return SpawnOutcome {
                                spawned: false,
                                exit_code: None,
                            };
                        }
                    }
                } else {
                    let e = GetLastError();
                    if e != 0 {
                        prior_err = Some(("tier3_duplicate_token", e));
                    }
                }
            } else {
                let e = GetLastError();
                if e != 0 {
                    prior_err = Some(("tier3_create_restricted_token", e));
                }
            }
            let _ = CloseHandle(self_tok);
        }
        let (tier, err) = prior_err.unwrap_or(("all_tiers_exhausted", 0));
        record_spawn_failure(exe, tier, err);
        // FAIL-CLOSED (P0-2): never fall back to `Command::spawn` while elevated!
        return SpawnOutcome {
            spawned: false,
            exit_code: None,
        };
    }

    let mut cmd = Command::new(exe);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if !inherit_cwd && let Some(parent) = exe.parent() {
        cmd.current_dir(parent);
    }
    if hide_window {
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    match cmd.spawn() {
        Ok(mut child) => {
            let mut exit_code = None;
            if let Some(timeout_ms) = wait_timeout_ms {
                if timeout_ms == INFINITE {
                    if let Ok(st) = child.wait() {
                        exit_code = st.code().map(|c| c as u32);
                    }
                } else {
                    let deadline = std::time::Instant::now()
                        + std::time::Duration::from_millis(u64::from(timeout_ms));
                    loop {
                        match child.try_wait() {
                            Ok(Some(st)) => {
                                exit_code = st.code().map(|c| c as u32);
                                break;
                            }
                            Err(_) => break,
                            Ok(None) if std::time::Instant::now() >= deadline => break,
                            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(15)),
                        }
                    }
                }
            }
            SpawnOutcome {
                spawned: true,
                exit_code,
            }
        }
        Err(e) => {
            record_spawn_failure(exe, "unprivileged_spawn", e.raw_os_error().unwrap_or(0) as u32);
            SpawnOutcome {
                spawned: false,
                exit_code: None,
            }
        }
    }
}

/// Pure geometry predicate determining whether a maximized (`IsZoomed`) framed window is stuck
/// outside the current WorkArea (e.g. Qt5/AyuGram caching a legacy `top=56` bar and overflowing
/// behind the bottom taskbar) while NEVER interrupting true edge-to-edge fullscreen apps/videos
/// or character-cell-snapped terminal windows.
pub fn maximized_window_needs_workarea_refit(ext: WinRect, mon: WinRect, work: WinRect) -> bool {
    // True edge-to-edge fullscreen (e.g. Brave F11 video or game covering exact monitor bounds):
    // NEVER touch it!
    let covers_exact_monitor = (ext.left - mon.left).abs() <= 2
        && (ext.top - mon.top).abs() <= 2
        && (ext.right - mon.right).abs() <= 2
        && (ext.bottom - mon.bottom).abs() <= 2;
    if covers_exact_monitor {
        return false;
    }
    ext.top > work.top + 4 || ext.bottom > work.bottom + 6
}

fn window_class_name(hwnd: isize) -> String {
    unsafe {
        let mut cls = [0u16; 64];
        let n = GetClassNameW(hwnd, cls.as_mut_ptr(), cls.len() as i32);
        if n > 0 {
            String::from_utf16_lossy(&cls[..n as usize])
        } else {
            String::new()
        }
    }
}

fn is_shell_or_overlay_class_name(cname: &str) -> bool {
    matches!(
        cname,
        "Progman" | "WorkerW" | "Shell_TrayWnd" | "Shell_SecondaryTrayWnd" | "Zed::Window"
    ) || cname.starts_with("RustWin")
        || cname.starts_with("rustyfiles.")
}

/// Notifies visible top-level non-shell apps of current `SPI_SETWORKAREA` (hang-safe `120 ms`)
/// so Qt5/Telegram/Electron windows flush stale cached `QScreen::availableGeometry` even when unmaximized.
pub fn notify_top_level_workarea_refresh() {
    unsafe extern "system" fn cb(hwnd: isize, _lp: isize) -> i32 {
        unsafe {
            if IsWindowVisible(hwnd) == 0 {
                return 1;
            }
            let cname = window_class_name(hwnd);
            if is_shell_or_overlay_class_name(&cname) {
                return 1;
            }
            let ex = GetWindowLongPtrW(hwnd, GWL_EXSTYLE) as u32;
            if (ex & WS_EX_TOOLWINDOW) != 0 {
                return 1;
            }
            let mut res = 0usize;
            let _ = SendMessageTimeoutW(
                hwnd,
                WM_SETTINGCHANGE,
                SPI_SETWORKAREA,
                0,
                SMTO_ABORTIFHUNG,
                120,
                &mut res,
            );
        }
        1
    }
    unsafe {
        let _ = EnumWindows(cb, 0);
    }
}

/// Per-HWND attempt tracker: `(work_rect, attempts_for_this_work_rect, last_attempt)`.
pub type RefitAttemptMap = HashMap<isize, (WinRect, u8, Instant)>;

/// Continuously repairs maximized framed windows whose DWM extended bounds violate `rcWork`
/// (e.g. legacy top gap `y=56` or bottom overflow behind the taskbar), capped at max 2 attempts
/// per `(hwnd, work_rect)` so no window can ever flicker, with zero swapchain resets on GPU apps.
pub fn enforce_maximized_workarea_bounds(attempts: &mut RefitAttemptMap) -> usize {
    struct Ctx<'a> {
        attempts: &'a mut RefitAttemptMap,
        now: Instant,
        fixed: usize,
    }
    unsafe extern "system" fn cb(hwnd: isize, lp: isize) -> i32 {
        unsafe {
            if IsWindowVisible(hwnd) == 0 || IsZoomed(hwnd) == 0 || IsIconic(hwnd) != 0 {
                return 1;
            }
            let mut cloaked: u32 = 0;
            if DwmGetWindowAttribute(
                hwnd,
                DWMWA_CLOAKED,
                (&raw mut cloaked).cast(),
                size_of::<u32>() as u32,
            ) == 0
                && cloaked != 0
            {
                return 1;
            }
            let ex_style = GetWindowLongPtrW(hwnd, GWL_EXSTYLE) as u32;
            let style = GetWindowLongPtrW(hwnd, GWL_STYLE) as u32;
            if (ex_style & WS_EX_TOOLWINDOW) != 0 || (style & (WS_CAPTION | WS_THICKFRAME)) == 0 {
                return 1;
            }
            let cname = window_class_name(hwnd);
            if is_shell_or_overlay_class_name(&cname) {
                return 1;
            }
            let hmon = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
            if hmon == 0 {
                return 1;
            }
            let mut mi: MonitorInfoWin = zeroed();
            mi.cb_size = size_of::<MonitorInfoWin>() as u32;
            if GetMonitorInfoW(hmon, &mut mi) == 0 {
                return 1;
            }
            let mut ext: WinRect = zeroed();
            let got = DwmGetWindowAttribute(
                hwnd,
                DWMWA_EXTENDED_FRAME_BOUNDS,
                (&raw mut ext).cast(),
                size_of::<WinRect>() as u32,
            ) == 0
                || GetWindowRect(hwnd, &mut ext) != 0;
            if !got || !maximized_window_needs_workarea_refit(ext, mi.rc_monitor, mi.rc_work) {
                return 1;
            }
            let ctx = &mut *(lp as *mut Ctx<'_>);
            let prev_count = match ctx.attempts.get(&hwnd).copied() {
                Some((prev_work, count, last_t)) if prev_work == mi.rc_work => {
                    if count >= 2 || ctx.now.duration_since(last_t) < Duration::from_secs(15) {
                        return 1;
                    }
                    count
                }
                _ => 0,
            };
            ctx.attempts.insert(hwnd, (mi.rc_work, prev_count + 1, ctx.now));

            let mut res = 0usize;
            let _ = SendMessageTimeoutW(
                hwnd,
                WM_SETTINGCHANGE,
                SPI_SETWORKAREA,
                0,
                SMTO_ABORTIFHUNG,
                150,
                &mut res,
            );
            // Qt5 custom-titlebar apps (e.g. Telegram/AyuGram) only flush cached QScreen::availableGeometry
            // on WM_DISPLAYCHANGE when stuck with a stale top inset; NEVER send to GPU/DXGI/Chromium apps.
            if cname.starts_with("Qt5") && ext.top > mi.rc_work.top + 4 {
                let mon_w = (mi.rc_monitor.right - mi.rc_monitor.left).max(1) as u32;
                let mon_h = (mi.rc_monitor.bottom - mi.rc_monitor.top).max(1) as u32;
                let disp_lp = (((mon_h & 0xFFFF) << 16) | (mon_w & 0xFFFF)) as isize;
                let _ = SendMessageTimeoutW(
                    hwnd,
                    WM_DISPLAYCHANGE,
                    32,
                    disp_lp,
                    SMTO_ABORTIFHUNG,
                    150,
                    &mut res,
                );
            }
            let restored = SendMessageTimeoutW(
                hwnd,
                WM_SYSCOMMAND,
                SC_RESTORE,
                0,
                SMTO_ABORTIFHUNG,
                250,
                &mut res,
            );
            // P2-8: Always follow SC_RESTORE with SC_MAXIMIZE even if SC_RESTORE timed out so
            // slow Electron/Chromium apps are never stranded in an un-maximized restored state.
            let max_sent = SendMessageTimeoutW(
                hwnd,
                WM_SYSCOMMAND,
                SC_MAXIMIZE,
                0,
                SMTO_ABORTIFHUNG,
                250,
                &mut res,
            );
            let max_posted = if max_sent == 0 {
                PostMessageW(hwnd, WM_SYSCOMMAND, SC_MAXIMIZE, 0)
            } else {
                0
            };
            if restored != 0 || max_sent != 0 || max_posted != 0 {
                ctx.fixed += 1;
            }
        }
        1
    }

    let now = Instant::now();
    // Prune ONLY closed/destroyed HWNDs so live windows keep their permanent 2-attempt cap
    // instead of getting re-resized every 5 minutes.
    if attempts.len() > 64 {
        attempts.retain(|&h, _| unsafe { IsWindow(h) != 0 });
    }
    let mut ctx = Ctx {
        attempts,
        now,
        fixed: 0,
    };
    unsafe {
        let _ = EnumWindows(cb, (&raw mut ctx) as isize);
    }
    ctx.fixed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn win64_nt_basis_structs_match_exact_sdk_abi() {
        assert_eq!(size_of::<MemoryStatusEx>(), 64);
        assert_eq!(size_of::<PerformanceInformation>(), 104);
        assert_eq!(size_of::<SystemMemoryListInformation>(), 176);
        assert_eq!(size_of::<MemoryPriorityInformation>(), 4);
        assert_eq!(size_of::<TokenElevation>(), 4);
        assert_eq!(size_of::<MonitorInfoWin>(), 40);
        assert_eq!(size_of::<TokenMandatoryLabel>(), 16);
        assert_eq!(size_of::<TokenOwner>(), 8);
        assert_eq!(size_of::<TokenDefaultDacl>(), 8);
        assert_eq!(size_of::<TokenGroups>(), 24);
        assert_eq!(size_of::<AclHeader>(), 8);
        assert_eq!(size_of::<AceHeader>(), 4);
        assert_eq!(size_of::<AccessAllowedAceHeader>(), 12);
        assert_eq!(size_of::<AclSizeInformation>(), 12);
        assert_eq!(size_of::<StartupInfoW>(), 104);
        assert_eq!(size_of::<ProcessInformation>(), 24);
        assert_eq!(size_of::<WinInput>(), 40);
    }

    #[test]
    fn restricted_token_repair_sets_token_owner_medium_il_and_user_generic_all_dacl() {
        unsafe {
            let mut self_tok: isize = 0;
            assert_ne!(
                OpenProcessToken(
                    GetCurrentProcess(),
                    TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT,
                    &mut self_tok,
                ),
                0,
                "OpenProcessToken(self) must succeed"
            );
            assert_ne!(self_tok, 0);

            let mut restricted: isize = 0;
            let ok_r = CreateRestrictedToken(
                self_tok,
                LUA_TOKEN,
                0,
                null(),
                0,
                null(),
                0,
                null(),
                &mut restricted,
            );
            let _ = CloseHandle(self_tok);
            assert_ne!(ok_r, 0, "CreateRestrictedToken(LUA_TOKEN) must succeed");
            assert_ne!(restricted, 0);

            let mut primary: isize = 0;
            let ok_d = DuplicateTokenEx(
                restricted,
                MAXIMUM_ALLOWED,
                null(),
                SECURITY_IMPERSONATION,
                TOKEN_PRIMARY,
                &mut primary,
            );
            let _ = CloseHandle(restricted);
            assert_ne!(ok_d, 0, "DuplicateTokenEx(TOKEN_PRIMARY) must succeed");
            assert_ne!(primary, 0);

            // Set Medium Integrity Level S-1-16-8192
            let med_w = to_wide_nul("S-1-16-8192");
            let mut med_sid: *mut c_void = null_mut();
            assert_ne!(ConvertStringSidToSidW(med_w.as_ptr(), &mut med_sid), 0);
            assert!(!med_sid.is_null());
            let _med_guard = LocalMemGuard(med_sid);
            let sid_len = GetLengthSid(med_sid) as usize;
            let hdr_len = size_of::<TokenMandatoryLabel>();
            let total = hdr_len + sid_len;
            let mut buf = vec![0u64; total.div_ceil(8)];
            let base_ptr = buf.as_mut_ptr().cast::<u8>();
            let sid_dst = base_ptr.add(hdr_len);
            std::ptr::copy_nonoverlapping(med_sid.cast::<u8>(), sid_dst, sid_len);
            std::ptr::write(
                base_ptr.cast::<TokenMandatoryLabel>(),
                TokenMandatoryLabel {
                    label: SidAndAttributes {
                        sid: sid_dst.cast::<c_void>(),
                        attributes: SE_GROUP_INTEGRITY,
                    },
                },
            );
            assert_ne!(
                SetTokenInformation(
                    primary,
                    TOKEN_INTEGRITY_LEVEL_CLASS,
                    base_ptr.cast::<c_void>(),
                    total as u32,
                ),
                0,
                "SetTokenInformation(TokenIntegrityLevel = Medium) must succeed"
            );

            // Repair TokenOwner + TokenDefaultDacl
            assert!(
                repair_token_defaults(primary),
                "repair_token_defaults(primary) must succeed"
            );

            // Read back TokenIntegrityLevel and verify Medium IL (S-1-16-8192)
            let il_buf = query_token_info_aligned(
                primary,
                TOKEN_INTEGRITY_LEVEL_CLASS,
                size_of::<TokenMandatoryLabel>(),
            )
            .expect("TokenIntegrityLevel readback must succeed");
            let il_sid = (*(il_buf.as_ptr().cast::<TokenMandatoryLabel>())).label.sid;
            assert_ne!(
                EqualSid(il_sid, med_sid),
                0,
                "TokenIntegrityLevel must equal S-1-16-8192"
            );

            // Read back TokenOwner & TokenDefaultDacl and assert owner == TokenUser AND
            // TokenUser has an ACCESS_ALLOWED_ACE with exact GENERIC_ALL (0x10000000).
            let (elevated, owner_is_user, user_has_generic_all) =
                inspect_token_owner_and_dacl(primary, true)
                    .expect("inspect_token_owner_and_dacl must succeed");
            let _ = CloseHandle(primary);

            assert!(!elevated, "repaired LUA token must not be elevated");
            assert!(owner_is_user, "repaired TokenOwner must equal TokenUser");
            assert!(
                user_has_generic_all,
                "repaired TokenDefaultDacl must grant TokenUser GENERIC_ALL (0x10000000)"
            );
        }

        // Public process audit helper on current test process
        let self_audit = audit_process_token_dacl(std::process::id(), "self-test.exe")
            .expect("audit_process_token_dacl(self) must succeed");
        assert_eq!(self_audit.pid, std::process::id());
        assert_eq!(self_audit.name, "self-test.exe");
        // An elevated token (CI runners) defaults to Administrators + SYSTEM only, so the user ACE is
        // only guaranteed for a normal process. The repaired token above is checked in both cases.
        assert!(self_audit.elevated || self_audit.user_in_default_dacl);
        assert!(audit_process_token_dacl(0, "idle").is_none());
        assert!(audit_process_token_dacl(4, "system").is_none());
    }

    #[test]
    fn performance_info_modifiers_stage_b_donors_and_foreground_lock_work() {
        // K32GetPerformanceInfo page-to-MiB conversion (4 KiB pages)
        // 32 GiB RAM (8M pages), 8 GiB free (2M pages); 48 GiB commit limit (12M pages), 46 GiB used (11.5M pages)
        let st = CommitMemoryStatus::from_performance_info(
            11_500_000,
            12_000_000,
            8_388_608,
            2_097_152,
            4096,
        );
        assert_eq!(st.total_phys_mib, 32_768);
        assert_eq!(st.avail_phys_mib, 8_192);
        assert_eq!(st.ram_load_pct, 75);
        assert_eq!(st.commit_load_pct, 95);
        assert!(st.avail_commit_mib > 1900 && st.avail_commit_mib < 2000);

        // Zero / inverted page counts never panic or underflow
        let z = CommitMemoryStatus::from_performance_info(0, 0, 0, 0, 4096);
        assert_eq!(z, CommitMemoryStatus::default());
        let over = CommitMemoryStatus::from_performance_info(200, 100, 100, 200, 4096);
        assert_eq!(over.ram_load_pct, 0);
        assert_eq!(over.commit_load_pct, 100);
        assert_eq!(over.avail_commit_mib, 0);

        // Side-specific modifier release: holding ONLY VK_LSHIFT must NOT emit VK_RSHIFT!
        let only_lshift = collect_pressed_modifier_keyups(|vk| vk == VK_LSHIFT);
        assert_eq!(only_lshift.len(), 1);
        unsafe {
            assert_eq!(only_lshift[0].u.ki.w_vk, VK_LSHIFT);
            assert_eq!(only_lshift[0].u.ki.dw_flags, KEYEVENTF_KEYUP);
        }
        let rctrl_lwin = collect_pressed_modifier_keyups(|vk| vk == VK_RCONTROL || vk == VK_LWIN);
        assert_eq!(rctrl_lwin.len(), 2);
        unsafe {
            assert_eq!(rctrl_lwin[0].u.ki.w_vk, VK_RCONTROL);
            assert_eq!(rctrl_lwin[0].u.ki.dw_flags, KEYEVENTF_EXTENDEDKEY | KEYEVENTF_KEYUP);
            assert_eq!(rctrl_lwin[1].u.ki.w_vk, VK_LWIN);
            assert_eq!(rctrl_lwin[1].u.ki.dw_flags, KEYEVENTF_EXTENDEDKEY | KEYEVENTF_KEYUP);
        }
        assert!(collect_pressed_modifier_keyups(|_| false).is_empty());

        // Dynamic Stage B shell donor parsing (ZERO hardcoded workstation paths)
        let quoted = r#""C:\Program Files\CustomShell\rustyfiles-shellguard.exe" --host "D:\AltDir\rustyfiles.exe" --state-dir "C:\Temp""#;
        assert_eq!(
            parse_stage_b_shell_donor_paths(quoted),
            vec![
                r"D:\AltDir\rustyfiles.exe".to_string(),
                r"C:\Program Files\CustomShell\rustyfiles-shellguard.exe".to_string(),
            ]
        );
        let eq_form = r"C:\Shell\guard.exe --host=C:\Shell\host.exe";
        assert_eq!(
            parse_stage_b_shell_donor_paths(eq_form),
            vec![
                r"C:\Shell\host.exe".to_string(),
                r"C:\Shell\guard.exe".to_string(),
            ]
        );
        // Relative or non-exe tokens must be rejected
        assert!(parse_stage_b_shell_donor_paths("relative.exe --host nope.txt").is_empty());

        // Live SPI_GETFOREGROUNDLOCKTIMEOUT read-only query succeeds on Windows
        assert!(query_foreground_lock_timeout_ms().is_some());

        // Missing exe records failure cleanly and returns None from wait_exit
        let missing = Path::new(r"C:\__nonexistent_rustwin_test_dir__\missing.exe");
        assert_eq!(spawn_medium_integrity_wait_exit(missing, &[], true, 100), None);
        let err_msg = last_spawn_failure().expect("missing exe must record spawn failure");
        assert!(err_msg.contains("missing.exe"), "got: {err_msg}");
    }

    #[test]
    fn commit_memory_status_pct_and_overflow_safety() {
        const GIB: u64 = 1024 * 1024 * 1024;
        // Exact 0xc00001ad commit exhaustion scenario: 75% physical RAM, 96% commit used.
        let st = CommitMemoryStatus::from_raw_bytes(
            75,
            8 * GIB,
            32 * GIB,
            2 * GIB,
            50 * GIB,
        );
        assert_eq!(st.ram_load_pct, 75);
        assert_eq!(st.avail_phys_mib, 8 * 1024);
        assert_eq!(st.total_phys_mib, 32 * 1024);
        assert_eq!(st.commit_load_pct, 96);
        assert_eq!(st.avail_commit_mib, 2 * 1024);
        assert_eq!(st.total_commit_mib, 50 * 1024);

        // Zero total page file must never divide by zero.
        let zero = CommitMemoryStatus::from_raw_bytes(0, 0, 0, 0, 0);
        assert_eq!(zero.commit_load_pct, 0);
        assert_eq!(zero.ram_load_pct, 0);

        // avail > total must saturate cleanly to 0% without underflow.
        let inverted = CommitMemoryStatus::from_raw_bytes(150, 20 * GIB, 16 * GIB, 64 * GIB, 32 * GIB);
        assert_eq!(inverted.ram_load_pct, 100);
        assert_eq!(inverted.commit_load_pct, 0);

        // u64::MAX byte counters must not overflow intermediate multiplication.
        let max_full = CommitMemoryStatus::from_raw_bytes(99, 0, u64::MAX, 0, u64::MAX);
        assert_eq!(max_full.commit_load_pct, 100);
        let max_half = CommitMemoryStatus::from_raw_bytes(50, u64::MAX / 2, u64::MAX, u64::MAX / 2, u64::MAX);
        assert_eq!(max_half.commit_load_pct, 50);

        // Live query sanity on Windows
        let live = query_commit_memory_status();
        assert!(live.total_phys_mib >= 1024);
        assert!(live.total_commit_mib >= live.total_phys_mib);
        assert!(live.ram_load_pct <= 100);
        assert!(live.commit_load_pct <= 100);

        // Win64 VOLUME_DISK_EXTENTS ABI & live system physical disk headroom query
        assert_eq!(size_of::<DiskExtentWin>(), 24);
        assert_eq!(size_of::<VolumeDiskExtentsWin>(), 32);
        let hd = query_system_physical_disk_headroom()
            .expect("system physical disk headroom query must succeed on Windows");
        assert!(hd.total_bytes > 0);
        assert!((0.0..=100.0).contains(&hd.used_pct));
        assert!(hd.letters.iter().any(|l| l.eq_ignore_ascii_case("C:")));

        // Verify modifier keyup INPUT flags for normal vs extended virtual keys
        let lshift = build_modifier_keyup_input(VK_LSHIFT);
        assert_eq!(lshift.r#type, INPUT_KEYBOARD);
        unsafe {
            assert_eq!(lshift.u.ki.w_vk, VK_LSHIFT);
            assert_eq!(lshift.u.ki.dw_flags, KEYEVENTF_KEYUP);
        }
        let lwin = build_modifier_keyup_input(VK_LWIN);
        unsafe {
            assert_eq!(lwin.u.ki.w_vk, VK_LWIN);
            assert_eq!(lwin.u.ki.dw_flags, KEYEVENTF_EXTENDEDKEY | KEYEVENTF_KEYUP);
        }
    }

    #[test]
    fn quote_win32_arg_handles_spaces_quotes_and_trailing_backslashes() {
        assert_eq!(quote_win32_arg("plain.txt"), "plain.txt");
        assert_eq!(quote_win32_arg(r"D:\my docs\a b.txt"), r#""D:\my docs\a b.txt""#);
        assert_eq!(quote_win32_arg(r#"say "hi""#), r#""say \"hi\"""#);
        assert_eq!(quote_win32_arg(r"C:\Program Files\"), r#""C:\Program Files\\""#);
    }

    #[test]
    fn workarea_refit_predicate_fixes_ayugram_bug_and_preserves_fullscreen_and_terminals() {
        let mon = WinRect { left: 0, top: 0, right: 3840, bottom: 2160 };
        let work = WinRect { left: 0, top: 0, right: 3840, bottom: 2077 };
        // Clean maximized Brave/Antigravity -> untouched
        assert!(!maximized_window_needs_workarea_refit(work, mon, work));
        // True fullscreen Brave F11 video -> NEVER touched!
        assert!(!maximized_window_needs_workarea_refit(mon, mon, work));
        // Character-cell-snapped terminal slightly shorter than work.bottom -> NEVER flickered!
        let term = WinRect { left: 0, top: 0, right: 3840, bottom: 2050 };
        assert!(!maximized_window_needs_workarea_refit(term, mon, work));
        // AyuGram broken maximized (56px top gap + 143px below taskbar) -> MUST refit!
        let ayu_broken = WinRect { left: 0, top: 56, right: 3844, bottom: 2220 };
        assert!(maximized_window_needs_workarea_refit(ayu_broken, mon, work));
        // Maximized window overflowing bottom behind taskbar without fullscreen -> MUST refit!
        let overflow = WinRect { left: 0, top: 0, right: 3840, bottom: 2130 };
        assert!(maximized_window_needs_workarea_refit(overflow, mon, work));
    }

    #[test]
    fn live_nt_timer_memory_page_priority_and_audit_work() {
        let tr = query_timer_resolution().expect("NtQueryTimerResolution must succeed on Windows");
        assert!(tr.max_100ns > 0 && tr.max_100ns <= tr.min_100ns);
        assert!(tr.current_100ns >= tr.max_100ns && tr.current_100ns <= tr.min_100ns);

        let mem = query_memory_lists();
        assert!(mem.total_phys_mib >= 1024);
        let (load_pct, avail_mib, total_mib) = query_global_memory_status();
        assert!(total_mib >= 1024);
        assert!(avail_mib <= total_mib);
        assert!(load_pct <= 100);

        assert!(!set_process_page_priority(0, PagePriority::VeryLow));
        assert!(!set_process_page_priority(4, PagePriority::VeryLow));
        assert!(set_process_page_priority(std::process::id(), PagePriority::Normal));

        let audit = audit_nt_basis();
        assert_eq!(audit.total_count, 9);
        assert!(audit.to_json().contains("\"safe_emergency_taskmgr\""));
        assert!(audit.to_json().contains("\"wpn_notifications_alive\""));
        assert!(!scheduled_task_exists("__RustWin_NonExistent_Task_Test_XYZ__"));
        assert_eq!(
            extract_notepad_file_arg(&["D:\\My".into(), "Docs\\a.txt".into()]).as_deref(),
            Some("D:\\My Docs\\a.txt")
        );
        assert!(notepad_args_request_print(&["/p".into(), "doc.txt".into()]));
        assert!(!notepad_args_request_print(&["doc.txt".into()]));
        assert_eq!(
            extract_cmdline_exe(r#""C:\Program Files\RustWin\rustwind.exe" --ifeo notepad"#),
            Some(r"C:\Program Files\RustWin\rustwind.exe")
        );
        assert_eq!(
            extract_cmdline_exe(r"C:\Tools\shell\shellguard.exe --state-dir x"),
            Some(r"C:\Tools\shell\shellguard.exe")
        );
        assert_eq!(extract_cmdline_exe(r#""C:\Tools\unclosed.exe"#), None);
    }

    #[test]
    fn ifeo_notepad_hijack_and_pad_file_progid_predicates() {
        assert!(!is_ifeo_notepad_hijack_values(None, None));
        assert!(!is_ifeo_notepad_hijack_values(None, Some(1)));
        assert!(!is_ifeo_notepad_hijack_values(Some("   "), Some(0)));
        assert!(!is_ifeo_notepad_hijack_values(
            Some(r#""C:\Program Files\RustWin\rustwind.exe" --ifeo notepad"#),
            Some(1)
        ));
        assert!(is_ifeo_notepad_hijack_values(
            Some(r#""C:\Program Files\RustWin\rustwind.exe" --ifeo notepad"#),
            Some(0)
        ));
        assert!(is_ifeo_notepad_hijack_values(
            Some(r#""C:\Program Files\RustWin\rustwind.exe" --ifeo notepad"#),
            None
        ));

        // Non-existent rustwin-pad.exe path must fail is_file() validation
        assert!(!is_valid_pad_file_command(
            r#""C:\__nonexistent_rustwin_test__\rustwin-pad.exe" "%1""#
        ));
        // Wrong exe name must fail even if file exists
        assert!(!is_valid_pad_file_command(
            r#""C:\Windows\System32\notepad.exe" "%1""#
        ));
    }

    #[test]
    fn wpn_services_state_is_honest_on_unreadable_values() {
        assert_eq!(wpn_services_state_from_values(None, None), None);
        assert_eq!(wpn_services_state_from_values(Some(2), None), None);
        assert_eq!(wpn_services_state_from_values(None, Some(3)), None);
        assert_eq!(wpn_services_state_from_values(Some(4), None), Some(false));
        assert_eq!(wpn_services_state_from_values(None, Some(4)), Some(false));
        assert_eq!(wpn_services_state_from_values(Some(4), Some(2)), Some(false));
        assert_eq!(wpn_services_state_from_values(Some(2), Some(4)), Some(false));
        assert_eq!(wpn_services_state_from_values(Some(4), Some(4)), Some(false));
        assert_eq!(wpn_services_state_from_values(Some(2), Some(2)), Some(true));
        assert_eq!(wpn_services_state_from_values(Some(2), Some(3)), Some(true));
        assert_eq!(read_service_start(""), None);
        assert_eq!(read_service_start(r"foo\bar"), None);
    }

    #[test]
    fn windows_build_number_fonts_and_win10_global_timer_audit() {
        let build = windows_build_number();
        assert!(
            build >= 19041,
            "expected supported Windows 10/11 build >= 19041, got {build}"
        );
        if is_windows_11() {
            assert_eq!(ui_font_fallback(), "Segoe UI Variable Text");
            assert_eq!(mono_font_fallback(), "Cascadia Mono");
        } else {
            assert_eq!(ui_font_fallback(), "Segoe UI");
            assert_eq!(mono_font_fallback(), "Consolas");
        }

        // Win10 (< 22000) must treat GlobalTimerResolutionRequests as N/A / applied (no false red)
        let (ok10, cur10, tgt10) = evaluate_global_timer_check(19045, None, 0.500);
        assert!(ok10);
        assert_eq!(cur10, "N/A (Win10 < 22000)");
        assert_eq!(tgt10, "Win11 22000+ only");

        // Win11 (>= 22000) checks registry key == 1
        let (ok11_unset, cur11_unset, tgt11) = evaluate_global_timer_check(26100, None, 15.625);
        assert!(!ok11_unset);
        assert!(cur11_unset.contains("unset"));
        assert_eq!(tgt11, "1 (Global 0.500 ms tick)");

        let (ok11_set, cur11_set, _) = evaluate_global_timer_check(26100, Some(1), 0.500);
        assert!(ok11_set);
        assert!(cur11_set.contains("GlobalTimerResolutionRequests=1"));
    }

    #[test]
    fn assoc_query_and_broken_executable_detector_work_on_live_windows() {
        assert!(is_broken_assoc_executable(None));
        assert!(is_broken_assoc_executable(Some("")));
        assert!(is_broken_assoc_executable(Some("   ")));
        assert!(is_broken_assoc_executable(Some(r"C:\Windows\system32\OpenWith.exe")));
        assert!(is_broken_assoc_executable(Some("OpenWith.exe")));
        assert!(is_broken_assoc_executable(Some(r"C:\__nonexistent_rustwin_test__\missing.exe")));

        let sys_cmd = std::path::PathBuf::from(
            std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string()),
        )
        .join("System32")
        .join("cmd.exe");
        assert!(!is_broken_assoc_executable(Some(&sys_cmd.to_string_lossy())));

        // Live Shlwapi.dll::AssocQueryStringW sanity on a guaranteed Windows extension (`.bat`)
        let bat_exe = query_assoc_executable(".bat");
        assert!(bat_exe.is_some(), "AssocQueryStringW(.bat) must resolve on Windows");

        // Non-existent / hostile AppX ProgIDs must never report alive
        assert!(!is_appx_progid_alive(""));
        assert!(!is_appx_progid_alive(r"AppX\..\evil"));
        assert!(!is_appx_progid_alive("AppX__nonexistent_rustwin_test_dead_99999"));
        // If Windows Store is installed on this host, its AppX UserChoice must NOT be flagged dead!
        if let Some(store_uc) = active_url_userchoice_progid("ms-windows-store")
            && store_uc.starts_with("AppX")
            && is_appx_progid_alive(&store_uc)
        {
            assert_eq!(dead_appx_url_userchoice("ms-windows-store"), None);
        }
    }
}
