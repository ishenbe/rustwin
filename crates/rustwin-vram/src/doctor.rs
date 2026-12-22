//! Windows 11 Self-Healing Doctor, Win7 Sovereignty Preset, Safe Live `PATH` Editor,
//! `cfgmgr32.dll` Problem Devices Scanner, and Hardware Circuit-Breaker Telemetry.
//!
//! Strict invariants:
//! - Zero external crates, zero `OpenProcess` calls (satisfies Gate G1).
//! - Dynamic DLL loading via `LoadLibraryExW(..., 0, LOAD_LIBRARY_SEARCH_SYSTEM32)`.
//! - System executables resolved exclusively via `GetSystemDirectoryW`.
//! - 8-byte aligned `Vec<u64>` buffers for variable-length Win32 FFI structures.
//! - `has_no_reparse_in_chain` verified before every file write/rename/delete.
//! - Triage functions are strictly read-only; repairs are safe and reversible.

use std::collections::HashSet;
use std::ffi::{CStr, OsStr, c_void};
use std::fs;
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::MetadataExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr::{null, null_mut};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::journal::record_before_mutation;
use crate::json_escape;
use crate::nt_basis::{
    is_process_elevated, is_windows_11, purge_standby_list, query_commit_memory_status,
    query_global_memory_status, release_stuck_modifier_keys, spawn_medium_integrity,
};
use crate::paths::{
    has_no_reparse_in_chain, local_appdata_root, program_data_recovery_dir, system_drive_letter,
    user_profile_dir,
};
use crate::telemetry::{collect_vram_snapshot, list_processes_with_parent};

const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

const HKEY_CURRENT_USER: isize = -2147483647isize;
const HKEY_LOCAL_MACHINE: isize = -2147483646isize;
const KEY_READ: u32 = 0x0002_0019;
const KEY_SET_VALUE: u32 = 0x0000_0002;
const REG_SZ: u32 = 1;
const REG_EXPAND_SZ: u32 = 2;
const REG_DWORD: u32 = 4;
const ERROR_SUCCESS: u32 = 0;
const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

const SC_MANAGER_CONNECT: u32 = 0x0001;
const SERVICE_QUERY_CONFIG: u32 = 0x0001;
const SERVICE_QUERY_STATUS: u32 = 0x0004;
const SERVICE_DISABLED: u32 = 4;
const SERVICE_RUNNING: u32 = 4;

const HWND_BROADCAST: isize = 0xFFFF;
const WM_SETTINGCHANGE: u32 = 0x001A;
const SMTO_ABORTIFHUNG: u32 = 0x0002;
const SPI_GETFILTERKEYS: u32 = 0x0032;
const SPI_SETFILTERKEYS: u32 = 0x0033;
const SPI_GETSTICKYKEYS: u32 = 0x003A;
const SPI_SETSTICKYKEYS: u32 = 0x003B;
const SPIF_UPDATEINIFILE: u32 = 0x0001;
const SPIF_SENDCHANGE: u32 = 0x0002;

#[repr(C)]
#[derive(Default)]
struct StickyKeysWin {
    cb_size: u32,
    dw_flags: u32,
}

#[repr(C)]
#[derive(Default)]
struct FilterKeysWin {
    cb_size: u32,
    dw_flags: u32,
    i_wait_msec: u32,
    i_delay_msec: u32,
    i_repeat_msec: u32,
    i_bounce_msec: u32,
}

const CR_SUCCESS: u32 = 0;
const CM_GETIDLIST_FILTER_PRESENT: u32 = 0x0000_0100;
const CM_LOCATE_DEVNODE_NORMAL: u32 = 0x0000_0000;
const DN_HAS_PROBLEM: u32 = 0x0000_0400;

#[repr(C)]
#[derive(Default)]
struct ServiceStatus {
    dw_service_type: u32,
    dw_current_state: u32,
    dw_controls_accepted: u32,
    dw_win32_exit_code: u32,
    dw_service_specific_exit_code: u32,
    dw_check_point: u32,
    dw_wait_hint: u32,
}

#[repr(C)]
struct QueryServiceConfigW {
    dw_service_type: u32,
    dw_start_type: u32,
    dw_error_control: u32,
    lp_binary_path_name: *mut u16,
    lp_load_order_group: *mut u16,
    dw_tag_id: u32,
    lp_dependencies: *mut u16,
    lp_service_start_name: *mut u16,
    lp_display_name: *mut u16,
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
    fn LoadLibraryExW(lpLibFileName: *const u16, hFile: isize, dwFlags: u32) -> isize;
    fn FreeLibrary(hLibModule: isize) -> i32;
    fn GetProcAddress(hModule: isize, lpProcName: *const u8) -> *const c_void;
    fn GetSystemDirectoryW(lpBuffer: *mut u16, uSize: u32) -> u32;
    fn GetSystemWindowsDirectoryW(lpBuffer: *mut u16, uSize: u32) -> u32;
    fn ExpandEnvironmentStringsW(lpSrc: *const u16, lpDst: *mut u16, nSize: u32) -> u32;
    fn GlobalMemoryStatusEx(lpBuffer: *mut MemoryStatusEx) -> i32;
    fn GetDiskFreeSpaceExW(
        lpDirectoryName: *const u16,
        lpFreeBytesAvailableToCaller: *mut u64,
        lpTotalNumberOfBytes: *mut u64,
        lpTotalNumberOfFreeBytes: *mut u64,
    ) -> i32;
    fn GetLastError() -> u32;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn OpenSCManagerW(
        lpMachineName: *const u16,
        lpDatabaseName: *const u16,
        dwDesiredAccess: u32,
    ) -> isize;
    fn OpenServiceW(hSCManager: isize, lpServiceName: *const u16, dwDesiredAccess: u32) -> isize;
    fn QueryServiceStatus(hService: isize, lpServiceStatus: *mut ServiceStatus) -> i32;
    fn QueryServiceConfigW(
        hService: isize,
        lpServiceConfig: *mut QueryServiceConfigW,
        cbBufSize: u32,
        pcbBytesNeeded: *mut u32,
    ) -> i32;
    fn CloseServiceHandle(hSCObject: isize) -> i32;

    fn RegOpenKeyExW(
        hKey: isize,
        lpSubKey: *const u16,
        ulOptions: u32,
        samDesired: u32,
        phkResult: *mut isize,
    ) -> u32;
    fn RegCreateKeyExW(
        hKey: isize,
        lpSubKey: *const u16,
        reserved: u32,
        lpClass: *const u16,
        dwOptions: u32,
        samDesired: u32,
        lpSecurityAttributes: *const c_void,
        phkResult: *mut isize,
        lpdwDisposition: *mut u32,
    ) -> u32;
    fn RegQueryValueExW(
        hKey: isize,
        lpValueName: *const u16,
        lpReserved: *mut u32,
        lpType: *mut u32,
        lpData: *mut u8,
        lpcbData: *mut u32,
    ) -> u32;
    fn RegSetValueExW(
        hKey: isize,
        lpValueName: *const u16,
        reserved: u32,
        dwType: u32,
        lpData: *const u8,
        cbData: u32,
    ) -> u32;
    fn RegDeleteValueW(hKey: isize, lpValueName: *const u16) -> u32;
    fn RegCloseKey(hKey: isize) -> u32;
}

#[link(name = "user32")]
unsafe extern "system" {
    fn SystemParametersInfoW(
        uiAction: u32,
        uiParam: u32,
        pvParam: *mut c_void,
        fWinIni: u32,
    ) -> i32;
    fn SendMessageTimeoutW(
        hWnd: isize,
        Msg: u32,
        wParam: usize,
        lParam: isize,
        fuFlags: u32,
        uTimeout: u32,
        lpdwResult: *mut usize,
    ) -> isize;
}

type CmGetDeviceIdListSizeWFn = unsafe extern "system" fn(*mut u32, *const u16, u32) -> u32;
type CmGetDeviceIdListWFn = unsafe extern "system" fn(*const u16, *mut u16, u32, u32) -> u32;
type CmLocateDevNodeWFn = unsafe extern "system" fn(*mut u32, *const u16, u32) -> u32;
type CmGetDevNodeStatusFn = unsafe extern "system" fn(*mut u32, *mut u32, u32, u32) -> u32;

struct ModuleGuard(isize);
impl Drop for ModuleGuard {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe {
                FreeLibrary(self.0);
            }
        }
    }
}

struct ScHandleGuard(isize);
impl Drop for ScHandleGuard {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe {
                CloseServiceHandle(self.0);
            }
        }
    }
}

struct RegKeyGuard(isize);
impl Drop for RegKeyGuard {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe {
                RegCloseKey(self.0);
            }
        }
    }
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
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

fn backups_dir() -> PathBuf {
    local_appdata_root().join("backups")
}

fn d3d_cache_dir() -> PathBuf {
    local_appdata_root()
        .parent()
        .map(|p| p.join("D3DSCache"))
        .unwrap_or_else(|| {
            user_profile_dir()
                .join("AppData")
                .join("Local")
                .join("D3DSCache")
        })
}

fn json_str_array(items: &[String]) -> String {
    let inner: Vec<String> = items
        .iter()
        .map(|s| format!("\"{}\"", json_escape(s)))
        .collect();
    format!("[{}]", inner.join(","))
}

fn broadcast_setting_change(section: &str) {
    let wide = to_wide_nul(section);
    let mut res: usize = 0;
    unsafe {
        SendMessageTimeoutW(
            HWND_BROADCAST,
            WM_SETTINGCHANGE,
            0,
            wide.as_ptr() as isize,
            SMTO_ABORTIFHUNG,
            1000,
            &mut res,
        );
    }
}

// ============================================================================
// Registry helpers (pure Win32 advapi32, zero subprocesses)
// ============================================================================

fn read_reg_dword(root: isize, subkey: &str, name: &str) -> Option<u32> {
    let sk = to_wide_nul(subkey);
    let vn = to_wide_nul(name);
    let mut hkey: isize = 0;
    if unsafe { RegOpenKeyExW(root, sk.as_ptr(), 0, KEY_READ, &mut hkey) } != ERROR_SUCCESS {
        return None;
    }
    let _g = RegKeyGuard(hkey);
    let mut ty: u32 = 0;
    let mut val: u32 = 0;
    let mut sz: u32 = size_of::<u32>() as u32;
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            vn.as_ptr(),
            null_mut(),
            &mut ty,
            (&raw mut val).cast::<u8>(),
            &mut sz,
        )
    };
    if rc == ERROR_SUCCESS && ty == REG_DWORD {
        Some(val)
    } else {
        None
    }
}

fn read_reg_string_checked(
    root: isize,
    subkey: &str,
    name: &str,
) -> Result<Option<(String, u32)>, String> {
    let sk = to_wide_nul(subkey);
    let vn = to_wide_nul(name);
    let mut hkey: isize = 0;
    let open_rc = unsafe { RegOpenKeyExW(root, sk.as_ptr(), 0, KEY_READ, &mut hkey) };
    if open_rc == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if open_rc != ERROR_SUCCESS {
        return Err(format!("RegOpenKeyExW({subkey}) failed: error {open_rc}"));
    }
    let _g = RegKeyGuard(hkey);
    let mut ty: u32 = 0;
    let mut bytes: u32 = 0;
    let rc = unsafe {
        RegQueryValueExW(hkey, vn.as_ptr(), null_mut(), &mut ty, null_mut(), &mut bytes)
    };
    if rc == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if rc != ERROR_SUCCESS {
        return Err(format!("RegQueryValueExW({name}) size probe failed: error {rc}"));
    }
    if ty != REG_SZ && ty != REG_EXPAND_SZ {
        return Err(format!("unexpected registry type {ty} for {name}"));
    }
    if bytes == 0 {
        return Ok(Some((String::new(), ty)));
    }
    let u16_len = (bytes as usize).div_ceil(2);
    let mut buf = vec![0u16; u16_len];
    let mut cap = (buf.len() * 2) as u32;
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            vn.as_ptr(),
            null_mut(),
            &mut ty,
            buf.as_mut_ptr().cast::<u8>(),
            &mut cap,
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(format!("RegQueryValueExW({name}) read failed: error {rc}"));
    }
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Ok(Some((String::from_utf16_lossy(&buf[..end]), ty)))
}

fn read_reg_string(root: isize, subkey: &str, name: &str) -> Option<(String, u32)> {
    read_reg_string_checked(root, subkey, name).ok().flatten()
}

fn write_reg_dword(root: isize, subkey: &str, name: &str, value: u32) -> Result<(), String> {
    let sk = to_wide_nul(subkey);
    let vn = to_wide_nul(name);
    let mut hkey: isize = 0;
    let rc = unsafe {
        RegCreateKeyExW(
            root,
            sk.as_ptr(),
            0,
            null(),
            0,
            KEY_SET_VALUE,
            null(),
            &mut hkey,
            null_mut(),
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(format!("RegCreateKeyExW({subkey}) failed: error {rc}"));
    }
    let _g = RegKeyGuard(hkey);
    let rc = unsafe {
        RegSetValueExW(
            hkey,
            vn.as_ptr(),
            0,
            REG_DWORD,
            (&raw const value).cast::<u8>(),
            size_of::<u32>() as u32,
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(format!("RegSetValueExW({name}) failed: error {rc}"));
    }
    Ok(())
}

fn write_reg_string(
    root: isize,
    subkey: &str,
    name: &str,
    value: &str,
    reg_type: u32,
) -> Result<(), String> {
    let sk = to_wide_nul(subkey);
    let vn = to_wide_nul(name);
    let mut hkey: isize = 0;
    let rc = unsafe {
        RegCreateKeyExW(
            root,
            sk.as_ptr(),
            0,
            null(),
            0,
            KEY_SET_VALUE,
            null(),
            &mut hkey,
            null_mut(),
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(format!("RegCreateKeyExW({subkey}) failed: error {rc}"));
    }
    let _g = RegKeyGuard(hkey);
    let wide = to_wide_nul(value);
    let byte_len = (wide.len() * 2) as u32;
    let rc = unsafe {
        RegSetValueExW(
            hkey,
            vn.as_ptr(),
            0,
            reg_type,
            wide.as_ptr().cast::<u8>(),
            byte_len,
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(format!("RegSetValueExW({name}) failed: error {rc}"));
    }
    Ok(())
}

fn delete_reg_value(root: isize, subkey: &str, name: &str) -> Result<bool, String> {
    let sk = to_wide_nul(subkey);
    let vn = to_wide_nul(name);
    let mut hkey: isize = 0;
    let open_rc = unsafe { RegOpenKeyExW(root, sk.as_ptr(), 0, KEY_SET_VALUE, &mut hkey) };
    if open_rc == ERROR_FILE_NOT_FOUND {
        return Ok(false);
    }
    if open_rc != ERROR_SUCCESS {
        return Err(format!("RegOpenKeyExW({subkey}) failed: error {open_rc}"));
    }
    let _g = RegKeyGuard(hkey);
    let rc = unsafe { RegDeleteValueW(hkey, vn.as_ptr()) };
    if rc == ERROR_FILE_NOT_FOUND {
        return Ok(false);
    }
    if rc != ERROR_SUCCESS {
        return Err(format!("RegDeleteValueW({name}) failed: error {rc}"));
    }
    Ok(true)
}

fn parse_accessibility_flags_str(raw: &str) -> Option<u32> {
    raw.trim().parse::<u32>().ok()
}

fn read_accessibility_flags(subkey: &str) -> Option<u32> {
    if let Some((s, _)) = read_reg_string(HKEY_CURRENT_USER, subkey, "Flags")
        && let Some(v) = parse_accessibility_flags_str(&s)
    {
        return Some(v);
    }
    read_reg_dword(HKEY_CURRENT_USER, subkey, "Flags")
}

/// Removes `--use-angle=warp` (case-insensitive) from `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS`
/// while preserving any other user-specified browser arguments.
fn strip_warp_browser_arg(raw: &str) -> (String, bool) {
    let mut removed = false;
    let kept: Vec<&str> = raw
        .split_whitespace()
        .filter(|tok| {
            if tok.eq_ignore_ascii_case("--use-angle=warp") {
                removed = true;
                false
            } else {
                true
            }
        })
        .collect();
    (kept.join(" "), removed)
}

// ============================================================================
// SCM Service Inspector (strictly read-only)
// ============================================================================

#[derive(Debug, Clone)]
struct ServiceInfo {
    name: &'static str,
    exists: bool,
    start_type: u32,
    running: bool,
}

impl ServiceInfo {
    fn start_label(&self) -> &'static str {
        match self.start_type {
            0 => "boot",
            1 => "system",
            2 => "auto",
            3 => "manual",
            4 => "disabled",
            _ => "unknown",
        }
    }

    fn is_disabled(&self) -> bool {
        self.exists && self.start_type == SERVICE_DISABLED
    }
}

fn query_service_info(scm: isize, name: &'static str) -> ServiceInfo {
    let wide = to_wide_nul(name);
    let hsvc = unsafe {
        OpenServiceW(scm, wide.as_ptr(), SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS)
    };
    if hsvc == 0 {
        return ServiceInfo {
            name,
            exists: false,
            start_type: u32::MAX,
            running: false,
        };
    }
    let _svc_guard = ScHandleGuard(hsvc);

    let mut status = ServiceStatus::default();
    let running = unsafe { QueryServiceStatus(hsvc, &mut status) != 0 }
        && status.dw_current_state == SERVICE_RUNNING;

    let mut needed: u32 = 0;
    let _ = unsafe { QueryServiceConfigW(hsvc, null_mut(), 0, &mut needed) };
    let mut start_type = u32::MAX;
    if needed as usize >= size_of::<QueryServiceConfigW>() {
        let words = (needed as usize).div_ceil(size_of::<u64>());
        let mut aligned = vec![0u64; words];
        let cap = (aligned.len() * size_of::<u64>()) as u32;
        let mut bytes_out: u32 = 0;
        let ok = unsafe {
            QueryServiceConfigW(
                hsvc,
                aligned.as_mut_ptr().cast::<QueryServiceConfigW>(),
                cap,
                &mut bytes_out,
            ) != 0
        };
        if ok {
            let cfg = unsafe { &*aligned.as_ptr().cast::<QueryServiceConfigW>() };
            start_type = cfg.dw_start_type;
        }
    } else if unsafe { GetLastError() } == ERROR_INSUFFICIENT_BUFFER && needed > 0 {
        start_type = u32::MAX;
    }

    ServiceInfo {
        name,
        exists: true,
        start_type,
        running,
    }
}

fn query_services(names: &[&'static str]) -> Vec<ServiceInfo> {
    let scm = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) };
    if scm == 0 {
        return names
            .iter()
            .map(|&name| ServiceInfo {
                name,
                exists: false,
                start_type: u32::MAX,
                running: false,
            })
            .collect();
    }
    let _scm_guard = ScHandleGuard(scm);
    names.iter().map(|&n| query_service_info(scm, n)).collect()
}

fn is_non_reparse_meta(meta: &fs::Metadata) -> bool {
    !meta.file_type().is_symlink() && (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) == 0
}

fn dir_size_bounded(root: &Path, max_entries: usize) -> (u64, usize) {
    let Ok(root_meta) = fs::symlink_metadata(root) else {
        return (0, 0);
    };
    if !root_meta.is_dir() || !is_non_reparse_meta(&root_meta) {
        return (0, 0);
    }

    let mut total_bytes = 0u64;
    let mut files = 0usize;
    let mut stack = vec![root.to_path_buf()];
    let mut visited = 0usize;

    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            visited += 1;
            if visited > max_entries {
                return (total_bytes, files);
            }
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if !is_non_reparse_meta(&meta) {
                continue;
            }
            if meta.is_file() {
                total_bytes = total_bytes.saturating_add(meta.len());
                files += 1;
            } else if meta.is_dir() {
                stack.push(p);
            }
        }
    }
    (total_bytes, files)
}

// ============================================================================
// 1. Windows 11 Self-Healing Doctor (Triage & Safe Repair)
// ============================================================================

/// Diagnostic & repair card identifiers for Windows 11 Self-Healing Doctor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DoctorCardId {
    KeyboardInput,
    GpuWarpRam,
    StoreWinGet,
    WindowsUpdate,
    AudioBtSpooler,
    NetworkDnsSmb,
    WslVmmem,
    GamingFocus,
}

impl DoctorCardId {
    pub const ALL: &'static [Self] = &[
        Self::KeyboardInput,
        Self::GpuWarpRam,
        Self::StoreWinGet,
        Self::WindowsUpdate,
        Self::AudioBtSpooler,
        Self::NetworkDnsSmb,
        Self::WslVmmem,
        Self::GamingFocus,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::KeyboardInput => "input",
            Self::GpuWarpRam => "gpu_ram",
            Self::StoreWinGet => "store_winget",
            Self::WindowsUpdate => "windows_update",
            Self::AudioBtSpooler => "audio_bt_spooler",
            Self::NetworkDnsSmb => "network_dns_smb",
            Self::WslVmmem => "wsl_vmmem",
            Self::GamingFocus => "gaming_focus",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_lowercase().as_str() {
            "input" | "keyboard" | "kbd" | "клавиатура" => Some(Self::KeyboardInput),
            "gpu_ram" | "gpu" | "warp" | "ram" | "oom" => Some(Self::GpuWarpRam),
            "store_winget" | "store" | "winget" => Some(Self::StoreWinGet),
            "windows_update" | "wu" | "update" => Some(Self::WindowsUpdate),
            "audio_bt_spooler" | "audio" | "spooler" => Some(Self::AudioBtSpooler),
            "network_dns_smb" | "network" | "dns" | "smb" => Some(Self::NetworkDnsSmb),
            "wsl_vmmem" | "wsl" | "vmmem" => Some(Self::WslVmmem),
            "gaming_focus" | "gaming" | "d3d" => Some(Self::GamingFocus),
            _ => None,
        }
    }

    pub fn all() -> &'static [Self] {
        Self::ALL
    }
}

/// Strictly read-only triage report for a single Doctor card.
#[derive(Debug, Clone)]
pub struct DoctorTriage {
    pub id: DoctorCardId,
    pub title_ru: String,
    pub title_en: String,
    pub status: String,
    pub summary: String,
    pub details: Vec<String>,
    pub dry_run_plan: Vec<String>,
    pub requires_admin: bool,
}

impl DoctorTriage {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"id\":\"{}\",\"title_ru\":\"{}\",\"title_en\":\"{}\",\"status\":\"{}\",\"summary\":\"{}\",\"details\":{},\"dry_run_plan\":{},\"requires_admin\":{}}}",
            self.id.as_str(),
            json_escape(&self.title_ru),
            json_escape(&self.title_en),
            json_escape(&self.status),
            json_escape(&self.summary),
            json_str_array(&self.details),
            json_str_array(&self.dry_run_plan),
            self.requires_admin,
        )
    }
}

/// Formats a slice of `DoctorTriage` cards as a JSON array string.
pub fn triage_list_to_json(cards: &[DoctorTriage]) -> String {
    let items: Vec<String> = cards.iter().map(DoctorTriage::to_json).collect();
    format!("[{}]", items.join(","))
}

/// Result of executing (or dry-running) a Doctor repair card.
#[derive(Debug, Clone)]
pub struct DoctorRepairResult {
    pub ok: bool,
    pub card_id: String,
    pub dry_run: bool,
    pub actions_taken: Vec<String>,
    pub backup_paths: Vec<String>,
    pub message: String,
}

impl DoctorRepairResult {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"ok\":{},\"card_id\":\"{}\",\"dry_run\":{},\"actions_taken\":{},\"backup_paths\":{},\"message\":\"{}\"}}",
            self.ok,
            json_escape(&self.card_id),
            self.dry_run,
            json_str_array(&self.actions_taken),
            json_str_array(&self.backup_paths),
            json_escape(&self.message),
        )
    }
}

/// Runs strictly read-only triage across all 8 Doctor cards.
pub fn triage_all() -> Vec<DoctorTriage> {
    DoctorCardId::all()
        .iter()
        .map(|&id| triage_card(id))
        .collect()
}

/// Runs strictly read-only triage for a single Doctor card.
pub fn triage_card(id: DoctorCardId) -> DoctorTriage {
    match id {
        DoctorCardId::KeyboardInput => triage_keyboard_input(),
        DoctorCardId::GpuWarpRam => triage_gpu_warp_ram(),
        DoctorCardId::StoreWinGet => triage_store_winget(),
        DoctorCardId::WindowsUpdate => triage_windows_update(),
        DoctorCardId::AudioBtSpooler => triage_audio_bt_spooler(),
        DoctorCardId::NetworkDnsSmb => triage_network_dns_smb(),
        DoctorCardId::WslVmmem => triage_wsl_vmmem(),
        DoctorCardId::GamingFocus => triage_gaming_focus(),
    }
}

fn triage_keyboard_input() -> DoctorTriage {
    let procs = list_processes_with_parent();
    let text_input_host_running = procs
        .iter()
        .any(|(_, _, n)| n.eq_ignore_ascii_case("TextInputHost.exe"));
    let ctfmon_running = procs
        .iter()
        .any(|(_, _, n)| n.eq_ignore_ascii_case("ctfmon.exe"));
    let svcs = query_services(&["TextInputManagementService"]);
    let tims = svcs.first();
    let alt_tab = read_reg_dword(
        HKEY_CURRENT_USER,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer",
        "AltTabSettings",
    );
    let filter_flags = read_accessibility_flags(r"Control Panel\Accessibility\Keyboard Response");
    let sticky_flags = read_accessibility_flags(r"Control Panel\Accessibility\StickyKeys");
    let filter_on = filter_flags.is_some_and(|f| (f & 0x1) != 0);
    let sticky_on = sticky_flags.is_some_and(|f| (f & 0x1) != 0);
    let classic_alttab = alt_tab == Some(1);

    let mut details = vec![
        format!("TextInputHost.exe running: {text_input_host_running}"),
        format!("ctfmon.exe running: {ctfmon_running}"),
        match tims {
            Some(s) if s.exists => format!(
                "TextInputManagementService: start={}, state={}",
                s.start_label(),
                if s.running { "running" } else { "stopped" }
            ),
            _ => "TextInputManagementService: not present".into(),
        },
        format!(
            "AltTabSettings: {}",
            alt_tab.map_or_else(|| "default (modern)".into(), |v| v.to_string())
        ),
        format!(
            "FilterKeys (bit 0x1): {} (Flags={})",
            if filter_on { "ON" } else { "off" },
            filter_flags.map_or_else(|| "unset".into(), |v| v.to_string())
        ),
        format!(
            "StickyKeys (bit 0x1): {} (Flags={})",
            if sticky_on { "ON" } else { "off" },
            sticky_flags.map_or_else(|| "unset".into(), |v| v.to_string())
        ),
    ];

    let mut plan = vec![
        "Release any stuck Shift/Ctrl/Alt/Win modifier keys via SendInput(KEYEVENTF_KEYUP)".into(),
    ];
    let mut issues = 0usize;
    let mut severe = false;

    if filter_on {
        issues += 1;
        severe = true;
        plan.push("Disable latched FilterKeys (clear bit 0x1 in HKCU Keyboard Response\\Flags)".into());
    }
    if sticky_on {
        issues += 1;
        plan.push("Disable latched StickyKeys (clear bit 0x1 in HKCU StickyKeys\\Flags)".into());
    }
    if classic_alttab {
        issues += 1;
        plan.push("Clear forced classic Explorer\\AltTabSettings=1".into());
    }
    if !ctfmon_running {
        issues += 1;
        plan.push("Start System32\\ctfmon.exe (detached, CREATE_NO_WINDOW)".into());
    }
    if let Some(s) = tims
        && s.exists
        && (!s.running || s.is_disabled())
    {
        issues += 1;
        if s.is_disabled() {
            severe = true;
        }
        plan.push("Start TextInputManagementService (when elevated)".into());
    }
    if !text_input_host_running {
        details.push("Hint: TextInputHost.exe starts on demand when IME/touch/emoji input opens".into());
    }
    plan.push("Reload rustwind global hotkeys & keyboard hook via local IPC".into());

    let (status, summary) = if severe {
        (
            "error",
            "FilterKeys latched or TextInputManagementService disabled — input rescue recommended".into(),
        )
    } else if issues > 0 {
        (
            "warn",
            format!("{issues} keyboard/input issue(s) detected (1-click zero-admin rescue ready)"),
        )
    } else {
        (
            "ok",
            "Keyboard input, ctfmon, FilterKeys/StickyKeys, and Alt+Tab nominal".into(),
        )
    };

    DoctorTriage {
        id: DoctorCardId::KeyboardInput,
        title_ru: "Клавиатура, ввод и фокус (Экстренно)".into(),
        title_en: "Keyboard, Input & Focus Rescue".into(),
        status: status.into(),
        summary,
        details,
        dry_run_plan: plan,
        requires_admin: false,
    }
}

fn triage_gpu_warp_ram() -> DoctorTriage {
    let mem = query_commit_memory_status();
    let wv2_raw = read_reg_string(
        HKEY_CURRENT_USER,
        "Environment",
        "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS",
    )
    .map(|(v, _)| v);
    let warp_stuck = wv2_raw
        .as_deref()
        .is_some_and(|v| strip_warp_browser_arg(v).1);

    let details = vec![
        format!(
            "RAM: {}% ({} MiB free / {} MiB total)",
            mem.ram_load_pct, mem.avail_phys_mib, mem.total_phys_mib
        ),
        format!(
            "Commit: {}% ({} MiB free / {} MiB total)",
            mem.commit_load_pct, mem.avail_commit_mib, mem.total_commit_mib
        ),
        format!(
            "HKCU WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS: {}",
            wv2_raw
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("unset (clean)")
        ),
    ];

    let mut plan = Vec::new();
    if warp_stuck {
        plan.push(
            "Remove --use-angle=warp from HKCU\\Environment\\WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS"
                .into(),
        );
    }
    plan.push(
        "Trigger Emergency RAM Rescue via rustwind IPC (ram.emergency_rescue: Standby purge + AI yield + background trim)"
            .into(),
    );

    let (status, summary) = if mem.commit_load_pct >= 95
        || (mem.total_commit_mib >= 4096 && mem.avail_commit_mib < 1024)
    {
        (
            "error",
            format!(
                "CRITICAL Commit {}% ({} MiB free) — imminent dwm.exe 0xc00001ad risk!",
                mem.commit_load_pct, mem.avail_commit_mib
            ),
        )
    } else if mem.commit_load_pct >= 85 || mem.ram_load_pct >= 88 || warp_stuck {
        let mut reasons = Vec::new();
        if warp_stuck {
            reasons.push("--use-angle=warp stuck in HKCU Environment".to_string());
        }
        if mem.commit_load_pct >= 85 {
            reasons.push(format!("Commit {}%", mem.commit_load_pct));
        }
        if mem.ram_load_pct >= 88 {
            reasons.push(format!("RAM {}%", mem.ram_load_pct));
        }
        ("warn", reasons.join("; "))
    } else {
        (
            "ok",
            format!(
                "RAM {}%, Commit {}% ({} MiB free), no stuck WARP override",
                mem.ram_load_pct, mem.commit_load_pct, mem.avail_commit_mib
            ),
        )
    };

    DoctorTriage {
        id: DoctorCardId::GpuWarpRam,
        title_ru: "GPU, WARP и аварийная RAM".into(),
        title_en: "GPU / WARP & Emergency RAM".into(),
        status: status.into(),
        summary,
        details,
        dry_run_plan: plan,
        requires_admin: false,
    }
}

fn triage_store_winget() -> DoctorTriage {
    let svcs = query_services(&[
        "wuauserv",
        "BITS",
        "InstallService",
        "AppXSvc",
        "DoSvc",
        "cryptsvc",
    ]);
    let mut details = Vec::new();
    let mut plan = Vec::new();
    let mut disabled_count = 0usize;
    let mut stopped_count = 0usize;

    for s in &svcs {
        let state = if s.running { "running" } else { "stopped" };
        details.push(format!("{}: start={}, state={state}", s.name, s.start_label()));
        if s.is_disabled() {
            disabled_count += 1;
            if s.name != "AppXSvc" {
                plan.push(format!("Restore service '{}' StartType to Demand (manual)", s.name));
            }
        } else if s.exists && !s.running && matches!(s.name, "BITS" | "cryptsvc") {
            stopped_count += 1;
            plan.push(format!("Start stopped service '{}'", s.name));
        }
    }

    let (status, summary) = if disabled_count > 0 {
        (
            "error",
            format!("{disabled_count} Store/WinGet dependency service(s) disabled"),
        )
    } else if stopped_count > 0 {
        (
            "warn",
            format!("{stopped_count} background transfer/crypto service(s) stopped"),
        )
    } else {
        ("ok", "Store & WinGet core services configured normally".into())
    };

    if plan.is_empty() {
        plan.push("No service repair needed".into());
    }

    DoctorTriage {
        id: DoctorCardId::StoreWinGet,
        title_ru: "Microsoft Store и WinGet".into(),
        title_en: "Microsoft Store & WinGet".into(),
        status: status.into(),
        summary,
        details,
        dry_run_plan: plan,
        requires_admin: true,
    }
}

fn triage_windows_update() -> DoctorTriage {
    let procs = list_processes_with_parent();
    let tiworker_running = procs
        .iter()
        .any(|(_, _, name)| name.eq_ignore_ascii_case("TiWorker.exe"));
    let pending_xml = windows_dir().join("WinSxS").join("pending.xml");
    let pending_exists = pending_xml.exists();
    let svcs = query_services(&["wuauserv", "BITS", "cryptsvc"]);

    let mut details = vec![
        format!("TiWorker.exe running: {tiworker_running}"),
        format!("WinSxS\\pending.xml present: {pending_exists}"),
    ];
    let mut plan = Vec::new();
    let mut disabled = 0usize;

    for s in &svcs {
        details.push(format!(
            "{}: start={}, state={}",
            s.name,
            s.start_label(),
            if s.running { "running" } else { "stopped" }
        ));
        if s.is_disabled() {
            disabled += 1;
            plan.push(format!("Restore '{}' StartType from Disabled to Demand", s.name));
        }
    }

    let (status, summary) = if tiworker_running || pending_exists {
        plan.clear();
        plan.push(
            "Safe hold: TiWorker.exe or pending.xml is active (will NEVER kill TiWorker or delete pending.xml)".into(),
        );
        (
            "warn",
            "Servicing transaction active (TiWorker / pending.xml) — repair deferred for safety"
                .into(),
        )
    } else if disabled > 0 {
        (
            "error",
            format!("{disabled} Windows Update service(s) disabled"),
        )
    } else {
        let dl_dir = windows_dir().join("SoftwareDistribution").join("Download");
        let (bytes, files) = dir_size_bounded(&dl_dir, 2000);
        let mib = bytes as f64 / (1024.0 * 1024.0);
        details.push(format!("SoftwareDistribution\\Download: {files} files ({mib:.1} MiB)"));
        if mib > 512.0 {
            plan.push("Rename SoftwareDistribution\\Download to Download.bak.<ts> (reversible)".into());
            ("warn", format!("Update download cache is {mib:.0} MiB"))
        } else {
            plan.push("Windows Update services & cache look healthy".into());
            ("ok", "Windows Update services nominal".into())
        }
    };

    DoctorTriage {
        id: DoctorCardId::WindowsUpdate,
        title_ru: "Центр обновления Windows".into(),
        title_en: "Windows Update".into(),
        status: status.into(),
        summary,
        details,
        dry_run_plan: plan,
        requires_admin: true,
    }
}

fn triage_audio_bt_spooler() -> DoctorTriage {
    let svcs = query_services(&[
        "Audiosrv",
        "AudioEndpointBuilder",
        "bthserv",
        "BTAGService",
        "Spooler",
    ]);
    let spool_dir = system32_dir().join("spool").join("PRINTERS");
    let spool_files = fs::read_dir(&spool_dir)
        .map(|rd| rd.flatten().filter(|e| e.path().is_file()).count())
        .unwrap_or(0);

    let mut details = Vec::new();
    let mut plan = Vec::new();
    let mut audio_down = false;
    let mut warn = false;

    for s in &svcs {
        details.push(format!(
            "{}: start={}, state={}",
            s.name,
            s.start_label(),
            if s.running { "running" } else { "stopped" }
        ));
        if matches!(s.name, "Audiosrv" | "AudioEndpointBuilder") && (!s.running || s.is_disabled()) {
            audio_down = true;
            plan.push(format!("Ensure '{}' is enabled and started", s.name));
        } else if s.name == "Spooler" && !s.running && !s.is_disabled() {
            warn = true;
            plan.push("Start Print Spooler service".into());
        }
    }
    details.push(format!("Spooler queue files in PRINTERS: {spool_files}"));
    if spool_files > 0 {
        warn = true;
        plan.push(format!(
            "Move {spool_files} stuck print job file(s) from spool\\PRINTERS to backup folder"
        ));
    }
    if plan.is_empty() {
        plan.push("Audio, Bluetooth (BTAGService untouched), and Spooler are healthy".into());
    }

    let (status, summary) = if audio_down {
        ("error", "Core Windows Audio service is stopped or disabled".into())
    } else if warn {
        (
            "warn",
            format!("Spooler attention needed ({spool_files} queued file(s))"),
        )
    } else {
        ("ok", "Audio, Bluetooth, and Print Spooler nominal".into())
    };

    DoctorTriage {
        id: DoctorCardId::AudioBtSpooler,
        title_ru: "Аудио, Bluetooth и очередь печати".into(),
        title_en: "Audio, Bluetooth & Spooler".into(),
        status: status.into(),
        summary,
        details,
        dry_run_plan: plan,
        requires_admin: true,
    }
}

fn triage_network_dns_smb() -> DoctorTriage {
    let svcs = query_services(&["Dnscache", "WinHttpAutoProxySvc"]);
    let smb_sign = read_reg_dword(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters",
        "RequireSecuritySignature",
    );

    let mut details = Vec::new();
    let mut plan = Vec::new();
    let mut dns_down = false;
    let mut proxy_disabled = false;

    for s in &svcs {
        details.push(format!(
            "{}: start={}, state={}",
            s.name,
            s.start_label(),
            if s.running { "running" } else { "stopped" }
        ));
        if s.name == "Dnscache" && (!s.running || s.is_disabled()) {
            dns_down = true;
        }
        if s.name == "WinHttpAutoProxySvc" && s.is_disabled() {
            proxy_disabled = true;
        }
    }
    details.push(format!(
        "SMB Client RequireSecuritySignature: {}",
        smb_sign.map_or_else(|| "default (unset)".into(), |v| v.to_string())
    ));
    plan.push("Flush DNS resolver cache via System32\\ipconfig.exe /flushdns".into());

    let (status, summary) = if dns_down {
        ("error", "DNS Client (Dnscache) is not running".into())
    } else if proxy_disabled {
        ("warn", "WinHttpAutoProxySvc is disabled".into())
    } else {
        ("ok", "DNS, WinHTTP AutoProxy, and SMB settings readable & nominal".into())
    };

    DoctorTriage {
        id: DoctorCardId::NetworkDnsSmb,
        title_ru: "Сеть, DNS и SMB".into(),
        title_en: "Network, DNS & SMB".into(),
        status: status.into(),
        summary,
        details,
        dry_run_plan: plan,
        requires_admin: false,
    }
}

fn recommended_wsl_memory_gb_from_total_gb(total_gb: u64) -> u64 {
    (total_gb.saturating_mul(35) / 100).clamp(2, 16)
}

fn recommended_wsl_memory_gb() -> u64 {
    let (_, _, total_mib) = query_global_memory_status();
    let total_gb = total_mib.saturating_add(512) / 1024;
    recommended_wsl_memory_gb_from_total_gb(total_gb)
}

fn parse_wslconfig_flags(raw: &str) -> (bool, bool) {
    let mut section = String::new();
    let mut has_memory = false;
    let mut has_reclaim = false;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        let header_candidate = trimmed.split(['#', ';']).next().map_or("", str::trim);
        if header_candidate.starts_with('[')
            && header_candidate.ends_with(']')
            && header_candidate.len() >= 2
        {
            section = header_candidate[1..header_candidate.len() - 1]
                .trim()
                .to_ascii_lowercase();
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.split(['#', ';']).next().map_or("", str::trim);
            if val.is_empty() {
                continue;
            }
            if section == "wsl2" && key == "memory" {
                has_memory = true;
            } else if section == "experimental" && key == "automemoryreclaim" {
                has_reclaim = true;
            }
        }
    }
    (has_memory, has_reclaim)
}

const WIN10_WSL_RECLAIM_NOTE: &str = "Windows 10 note: [experimental] autoMemoryReclaim=gradual requires Store WSL >= 2.0.0 (run `wsl --update`).";

fn format_mpo_status(disable_overlays: Option<u32>, overlay_test_mode: Option<u32>) -> String {
    match (disable_overlays, overlay_test_mode) {
        (Some(1), Some(5)) => {
            "MPO disabled (DisableOverlays=1, Dwm\\OverlayTestMode=5)".to_string()
        }
        (Some(1), _) => "1 (MPO disabled via DisableOverlays=1)".to_string(),
        (Some(v), Some(5)) => {
            format!("MPO disabled via Win10 Dwm\\OverlayTestMode=5 (DisableOverlays={v})")
        }
        (None, Some(5)) => "MPO disabled via Win10 Dwm\\OverlayTestMode=5".to_string(),
        (ov, Some(otm)) => format!(
            "{} (MPO active; Dwm\\OverlayTestMode={otm})",
            ov.unwrap_or(0)
        ),
        (ov, None) => format!("{} (MPO active)", ov.unwrap_or(0)),
    }
}

fn triage_wsl_vmmem() -> DoctorTriage {
    let cfg_path = user_profile_dir().join(".wslconfig");
    let rec_gb = recommended_wsl_memory_gb();
    let mut details = Vec::new();
    let mut plan = Vec::new();

    let (status, summary) = if let Ok(raw) = fs::read_to_string(&cfg_path) {
        let (has_mem, has_reclaim) = parse_wslconfig_flags(&raw);
        details.push(format!(
            ".wslconfig found: [wsl2].memory={has_mem}, [experimental].autoMemoryReclaim={has_reclaim} (recommended cap: {rec_gb}GB)"
        ));
        if has_mem && has_reclaim {
            plan.push("WSL2 memory cap & [experimental] autoMemoryReclaim already configured".into());
            ("ok", "WSL2 .wslconfig memory guardrails configured".into())
        } else {
            plan.push("Back up existing .wslconfig to backups\\wslconfig.bak.<ts>".into());
            if !has_mem {
                plan.push(format!("Add memory={rec_gb}GB under [wsl2]"));
            }
            if !has_reclaim {
                plan.push("Add autoMemoryReclaim=gradual under [experimental]".into());
            }
            (
                "warn",
                "WSL2 .wslconfig missing [wsl2] memory or [experimental] autoMemoryReclaim".into(),
            )
        }
    } else {
        details.push(format!(
            ".wslconfig not present in user profile (recommended cap: {rec_gb}GB)"
        ));
        plan.push(format!(
            "Create %USERPROFILE%\\.wslconfig with [wsl2] memory={rec_gb}GB & [experimental] autoMemoryReclaim=gradual"
        ));
        ("warn", "No .wslconfig found (vmmem may consume up to 50% RAM)".into())
    };
    if !is_windows_11() {
        details.push(WIN10_WSL_RECLAIM_NOTE.into());
    }

    DoctorTriage {
        id: DoctorCardId::WslVmmem,
        title_ru: "WSL2 и память vmmem".into(),
        title_en: "WSL2 & vmmem Memory".into(),
        status: status.into(),
        summary,
        details,
        dry_run_plan: plan,
        requires_admin: false,
    }
}

fn triage_gaming_focus() -> DoctorTriage {
    let app_capture = read_reg_dword(
        HKEY_CURRENT_USER,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\GameDVR",
        "AppCaptureEnabled",
    );
    let mpo_disable = read_reg_dword(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Control\GraphicsDrivers",
        "DisableOverlays",
    );
    let mpo_overlay_test = read_reg_dword(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows\Dwm",
        "OverlayTestMode",
    );
    let d3d_cache = d3d_cache_dir();
    let (bytes, files) = dir_size_bounded(&d3d_cache, 4000);
    let mib = bytes as f64 / (1024.0 * 1024.0);

    let mut details = vec![
        format!(
            "HKCU AppCaptureEnabled (Game DVR recording): {}",
            app_capture.map_or_else(|| "unset".into(), |v| v.to_string())
        ),
        format!(
            "HKLM MPO (GraphicsDrivers\\DisableOverlays / Dwm\\OverlayTestMode): {}",
            format_mpo_status(mpo_disable, mpo_overlay_test)
        ),
        format!("D3DSCache: {files} files ({mib:.1} MiB)"),
    ];
    let mut plan = Vec::new();
    let mut warn = false;

    if app_capture == Some(1) {
        warn = true;
        plan.push(
            "Set HKCU AppCaptureEnabled=0 (keeps Game Bar intact for AMD X3D scheduling; never touches VBS/HAGS)"
                .into(),
        );
    }
    if mib > 512.0 {
        warn = true;
        plan.push(format!(
            "Rename D3DSCache ({mib:.0} MiB) to D3DSCache.bak.<ts> for clean shader rebuild"
        ));
    }
    if plan.is_empty() {
        plan.push("Gaming focus settings & D3DSCache are clean (VBS/HAGS/Game Bar untouched)".into());
    }
    details.push("Policy: Game Bar preserved for AMD X3D; VBS/HAGS never toggled".into());

    let (status, summary) = if warn {
        ("warn", "Background capture enabled or large D3DSCache detected".into())
    } else {
        ("ok", "Gaming focus & D3D shader cache nominal".into())
    };

    DoctorTriage {
        id: DoctorCardId::GamingFocus,
        title_ru: "Игровой режим и кэш D3D".into(),
        title_en: "Gaming Focus & D3D Cache".into(),
        status: status.into(),
        summary,
        details,
        dry_run_plan: plan,
        requires_admin: false,
    }
}

fn run_system_exe(exe_name: &str, args: &[&str]) -> Result<String, String> {
    let exe = system32_exe(exe_name);
    let out = Command::new(&exe)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("spawn {}: {e}", exe.display()))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        Err(format!(
            "{} exited with {:?}: {} {}",
            exe.display(),
            out.status.code(),
            stdout,
            stderr
        ))
    }
}

/// Executes a safe, reversible repair for the given Doctor card (or returns the exact plan
/// when `dry_run == true`).
pub fn repair_card(id: DoctorCardId, dry_run: bool) -> DoctorRepairResult {
    let triage = triage_card(id);
    if dry_run {
        return DoctorRepairResult {
            ok: true,
            card_id: id.as_str().into(),
            dry_run: true,
            actions_taken: triage.dry_run_plan,
            backup_paths: Vec::new(),
            message: "Dry-run plan generated (no system state modified)".into(),
        };
    }

    match id {
        DoctorCardId::KeyboardInput => repair_keyboard_input(),
        DoctorCardId::GpuWarpRam => repair_gpu_warp_ram(),
        DoctorCardId::StoreWinGet => repair_store_winget(),
        DoctorCardId::WindowsUpdate => repair_windows_update(),
        DoctorCardId::AudioBtSpooler => repair_audio_bt_spooler(),
        DoctorCardId::NetworkDnsSmb => repair_network_dns_smb(),
        DoctorCardId::WslVmmem => repair_wsl_vmmem(),
        DoctorCardId::GamingFocus => repair_gaming_focus(),
    }
}

fn repair_keyboard_input() -> DoctorRepairResult {
    let mut actions = Vec::new();

    // 1. Release any stuck modifier keys (Shift/Ctrl/Alt/Win) via SendInput(KEYEVENTF_KEYUP)
    let released = release_stuck_modifier_keys();
    if released > 0 {
        actions.push(format!(
            "Released {released} stuck modifier key(s) / Сброшено залипших модификаторов: {released}"
        ));
    } else {
        actions.push(
            "Checked modifier keys: none stuck / Залипших клавиш Shift/Ctrl/Alt/Win не обнаружено"
                .into(),
        );
    }

    // 2. Disable accidentally latched FilterKeys / StickyKeys in HKCU + live session SPI
    let fk_subkey = r"Control Panel\Accessibility\Keyboard Response";
    if let Some(flags) = read_accessibility_flags(fk_subkey)
        && (flags & 0x1) != 0
    {
        let new_flags = flags & !0x1;
        let _ = record_before_mutation(
            "doctor_input",
            "reg_sz",
            r"HKCU\Control Panel\Accessibility\Keyboard Response\Flags",
            "REG_SZ",
            &flags.to_string(),
            &new_flags.to_string(),
        );
        if write_reg_string(
            HKEY_CURRENT_USER,
            fk_subkey,
            "Flags",
            &new_flags.to_string(),
            REG_SZ,
        )
        .is_ok()
        {
            let mut fk = FilterKeysWin {
                cb_size: size_of::<FilterKeysWin>() as u32,
                ..FilterKeysWin::default()
            };
            unsafe {
                if SystemParametersInfoW(
                    SPI_GETFILTERKEYS,
                    size_of::<FilterKeysWin>() as u32,
                    (&raw mut fk).cast(),
                    0,
                ) != 0
                {
                    fk.dw_flags &= !0x1;
                    let _ = SystemParametersInfoW(
                        SPI_SETFILTERKEYS,
                        size_of::<FilterKeysWin>() as u32,
                        (&raw mut fk).cast(),
                        SPIF_UPDATEINIFILE | SPIF_SENDCHANGE,
                    );
                }
            }
            actions.push(format!(
                "Disabled FilterKeys (Flags {flags} -> {new_flags}) / Фильтрация ввода отключена"
            ));
        }
    }

    let sk_subkey = r"Control Panel\Accessibility\StickyKeys";
    if let Some(flags) = read_accessibility_flags(sk_subkey)
        && (flags & 0x1) != 0
    {
        let new_flags = flags & !0x1;
        let _ = record_before_mutation(
            "doctor_input",
            "reg_sz",
            r"HKCU\Control Panel\Accessibility\StickyKeys\Flags",
            "REG_SZ",
            &flags.to_string(),
            &new_flags.to_string(),
        );
        if write_reg_string(
            HKEY_CURRENT_USER,
            sk_subkey,
            "Flags",
            &new_flags.to_string(),
            REG_SZ,
        )
        .is_ok()
        {
            let mut sk = StickyKeysWin {
                cb_size: size_of::<StickyKeysWin>() as u32,
                ..StickyKeysWin::default()
            };
            unsafe {
                if SystemParametersInfoW(
                    SPI_GETSTICKYKEYS,
                    size_of::<StickyKeysWin>() as u32,
                    (&raw mut sk).cast(),
                    0,
                ) != 0
                {
                    sk.dw_flags &= !0x1;
                    let _ = SystemParametersInfoW(
                        SPI_SETSTICKYKEYS,
                        size_of::<StickyKeysWin>() as u32,
                        (&raw mut sk).cast(),
                        SPIF_UPDATEINIFILE | SPIF_SENDCHANGE,
                    );
                }
            }
            actions.push(format!(
                "Disabled StickyKeys (Flags {flags} -> {new_flags}) / Залипание клавиш отключено"
            ));
        }
    }

    // 3. Clear forced classic AltTabSettings=1 if present
    let exp_subkey = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer";
    if read_reg_dword(HKEY_CURRENT_USER, exp_subkey, "AltTabSettings") == Some(1) {
        let _ = record_before_mutation(
            "doctor_input",
            "reg_dword",
            r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\AltTabSettings",
            "REG_DWORD",
            "1",
            "absent",
        );
        let cleared = delete_reg_value(HKEY_CURRENT_USER, exp_subkey, "AltTabSettings")
            .unwrap_or(false)
            || write_reg_dword(HKEY_CURRENT_USER, exp_subkey, "AltTabSettings", 0).is_ok();
        if cleared {
            broadcast_setting_change("Explorer");
            actions.push(
                "Cleared classic AltTabSettings=1 / Сброшен принудительный классический Alt+Tab"
                    .into(),
            );
        }
    }

    // 4. Start System32\ctfmon.exe (detached, CREATE_NO_WINDOW) if not running
    let procs = list_processes_with_parent();
    let ctfmon_running = procs
        .iter()
        .any(|(_, _, n)| n.eq_ignore_ascii_case("ctfmon.exe"));
    if !ctfmon_running {
        let ctfmon = system32_exe("ctfmon.exe");
        if ctfmon.is_file() && spawn_medium_integrity(&ctfmon, &[], true) {
            actions.push("Started System32\\ctfmon.exe / Запущен ctfmon.exe (ввод текста)".into());
        }
    }

    // 5. If elevated, ensure TextInputManagementService is enabled & running
    if is_process_elevated()
        && let Some(tims) = query_services(&["TextInputManagementService"]).first()
        && tims.exists
    {
        if tims.is_disabled()
            && run_system_exe("sc.exe", &["config", tims.name, "start=", "demand"]).is_ok()
        {
            actions.push("Restored TextInputManagementService start=demand".into());
        }
        if !tims.running && run_system_exe("sc.exe", &["start", tims.name]).is_ok() {
            actions.push(
                "Started TextInputManagementService / Запущена служба TextInputManagementService"
                    .into(),
            );
        }
    }

    // 6. Signal rustwind via local IPC to reload hotkeys and keyboard hooks
    if crate::ipc::send_request("{\"cmd\":\"hotkey.reload\"}", 1000)
        .is_ok_and(|r| r.contains("\"ok\":true"))
    {
        actions.push("Reloaded rustwind hotkeys (hotkey.reload)".into());
    }
    if crate::ipc::send_request("{\"cmd\":\"kbd.reload\"}", 1000)
        .is_ok_and(|r| r.contains("\"ok\":true"))
    {
        actions.push("Reloaded rustwind keyboard hook (kbd.reload)".into());
    }

    DoctorRepairResult {
        ok: true,
        card_id: DoctorCardId::KeyboardInput.as_str().into(),
        dry_run: false,
        actions_taken: actions,
        backup_paths: Vec::new(),
        message: "Клавиатура, ввод и фокус проверены и восстановлены / Keyboard & input rescue completed"
            .into(),
    }
}

fn repair_gpu_warp_ram() -> DoctorRepairResult {
    let mut actions = Vec::new();
    let before = query_commit_memory_status();

    // 1. Clear stuck --use-angle=warp from HKCU\Environment\WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS
    if let Some((raw, reg_ty)) = read_reg_string(
        HKEY_CURRENT_USER,
        "Environment",
        "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS",
    ) {
        let (cleaned, removed) = strip_warp_browser_arg(&raw);
        if removed {
            let _ = record_before_mutation(
                "doctor_gpu_ram",
                "reg_sz",
                r"HKCU\Environment\WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS",
                if reg_ty == REG_EXPAND_SZ {
                    "REG_EXPAND_SZ"
                } else {
                    "REG_SZ"
                },
                &raw,
                if cleaned.is_empty() {
                    "absent"
                } else {
                    &cleaned
                },
            );
            let ok = if cleaned.is_empty() {
                delete_reg_value(
                    HKEY_CURRENT_USER,
                    "Environment",
                    "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS",
                )
                .unwrap_or(false)
            } else {
                write_reg_string(
                    HKEY_CURRENT_USER,
                    "Environment",
                    "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS",
                    &cleaned,
                    reg_ty,
                )
                .is_ok()
            };
            if ok {
                broadcast_setting_change("Environment");
                actions.push(
                    "Cleared --use-angle=warp from HKCU WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS / Снят залипший WARP"
                        .into(),
                );
            }
        }
    }

    // 2. Trigger Emergency RAM Rescue via rustwind IPC (or direct elevated Standby purge fallback)
    let mut reported_freed_mib: u64 = 0;
    match crate::ipc::send_request("{\"cmd\":\"ram.emergency_rescue\"}", 6000) {
        Ok(resp) if crate::ipc::ipc_get_bool(&resp, "ok") == Some(true) => {
            let freed = crate::ipc::ipc_get_u64(&resp, "freed_mib").unwrap_or(0);
            let trimmed = crate::ipc::ipc_get_u64(&resp, "trimmed_procs").unwrap_or(0);
            reported_freed_mib = freed;
            actions.push(format!(
                "Emergency RAM Rescue via rustwind: freed {freed} MiB, trimmed {trimmed} background proc(s)"
            ));
        }
        _ if is_process_elevated() => match purge_standby_list(false) {
            Ok(res) => {
                reported_freed_mib = res.freed_mib;
                actions.push(format!(
                    "Direct Standby+Modified purge: freed {} MiB (Standby {} -> {} MiB)",
                    res.freed_mib, res.before_standby_mib, res.after_standby_mib
                ));
            }
            Err(e) => {
                actions.push(format!("Standby purge skipped: {e}"));
            }
        },
        _ => {
            actions.push(
                "rustwind IPC offline (start elevated rustwind for full Standby RAM purge)".into(),
            );
        }
    }

    let after = query_commit_memory_status();
    let observed_gain = after
        .avail_phys_mib
        .saturating_sub(before.avail_phys_mib)
        .max(after.avail_commit_mib.saturating_sub(before.avail_commit_mib));
    let freed_mib = reported_freed_mib.max(observed_gain);
    actions.push(format!(
        "Now: RAM {}% ({} MiB free), Commit {}% ({} MiB free)",
        after.ram_load_pct, after.avail_phys_mib, after.commit_load_pct, after.avail_commit_mib
    ));

    DoctorRepairResult {
        ok: true,
        card_id: DoctorCardId::GpuWarpRam.as_str().into(),
        dry_run: false,
        actions_taken: actions,
        backup_paths: Vec::new(),
        message: format!(
            "Освобождено {freed_mib} МБ · RAM {}% · Commit {}% (свободно {} МБ) / Freed {freed_mib} MiB",
            after.ram_load_pct, after.commit_load_pct, after.avail_commit_mib
        ),
    }
}

fn repair_store_winget() -> DoctorRepairResult {
    if !is_process_elevated() {
        return DoctorRepairResult {
            ok: false,
            card_id: DoctorCardId::StoreWinGet.as_str().into(),
            dry_run: false,
            actions_taken: Vec::new(),
            backup_paths: Vec::new(),
            message: "Administrator privileges required to repair Store/WinGet services".into(),
        };
    }
    let svcs = query_services(&["wuauserv", "BITS", "InstallService", "DoSvc", "cryptsvc"]);
    let mut actions = Vec::new();
    for s in &svcs {
        if s.is_disabled() {
            match run_system_exe("sc.exe", &["config", s.name, "start=", "demand"]) {
                Ok(_) => actions.push(format!("Set {} start=demand", s.name)),
                Err(e) => actions.push(format!("Failed setting {} demand: {e}", s.name)),
            }
        }
        if s.exists && !s.running && matches!(s.name, "BITS" | "cryptsvc") {
            match run_system_exe("sc.exe", &["start", s.name]) {
                Ok(_) => actions.push(format!("Started {}", s.name)),
                Err(e) => actions.push(format!("Could not start {}: {e}", s.name)),
            }
        }
    }
    DoctorRepairResult {
        ok: true,
        card_id: DoctorCardId::StoreWinGet.as_str().into(),
        dry_run: false,
        actions_taken: actions,
        backup_paths: Vec::new(),
        message: "Store & WinGet service repair completed".into(),
    }
}

fn repair_windows_update() -> DoctorRepairResult {
    let procs = list_processes_with_parent();
    let tiworker_running = procs
        .iter()
        .any(|(_, _, name)| name.eq_ignore_ascii_case("TiWorker.exe"));
    let pending_xml = windows_dir().join("WinSxS").join("pending.xml");
    if tiworker_running || pending_xml.exists() {
        return DoctorRepairResult {
            ok: false,
            card_id: DoctorCardId::WindowsUpdate.as_str().into(),
            dry_run: false,
            actions_taken: Vec::new(),
            backup_paths: Vec::new(),
            message: "Refused for safety: TiWorker.exe or WinSxS\\pending.xml is active (never killed/deleted)".into(),
        };
    }
    if !is_process_elevated() {
        return DoctorRepairResult {
            ok: false,
            card_id: DoctorCardId::WindowsUpdate.as_str().into(),
            dry_run: false,
            actions_taken: Vec::new(),
            backup_paths: Vec::new(),
            message: "Administrator privileges required for Windows Update repair".into(),
        };
    }

    let mut actions = Vec::new();
    let mut backups = Vec::new();
    for s in &query_services(&["wuauserv", "BITS", "cryptsvc"]) {
        if s.is_disabled()
            && run_system_exe("sc.exe", &["config", s.name, "start=", "demand"]).is_ok()
        {
            actions.push(format!("Restored {} to demand start", s.name));
        }
    }

    let dl_dir = windows_dir().join("SoftwareDistribution").join("Download");
    if dl_dir.exists() && has_no_reparse_in_chain(&dl_dir) {
        let bak = windows_dir()
            .join("SoftwareDistribution")
            .join(format!("Download.bak.{}", unix_now()));
        if has_no_reparse_in_chain(&bak) && fs::rename(&dl_dir, &bak).is_ok() {
            let _ = fs::create_dir_all(&dl_dir);
            actions.push("Renamed SoftwareDistribution\\Download to reversible backup".into());
            backups.push(bak.to_string_lossy().to_string());
        }
    }

    DoctorRepairResult {
        ok: true,
        card_id: DoctorCardId::WindowsUpdate.as_str().into(),
        dry_run: false,
        actions_taken: actions,
        backup_paths: backups,
        message: "Windows Update safe repair completed".into(),
    }
}

fn repair_audio_bt_spooler() -> DoctorRepairResult {
    if !is_process_elevated() {
        return DoctorRepairResult {
            ok: false,
            card_id: DoctorCardId::AudioBtSpooler.as_str().into(),
            dry_run: false,
            actions_taken: Vec::new(),
            backup_paths: Vec::new(),
            message: "Administrator privileges required to repair Audio/Spooler services".into(),
        };
    }
    let mut actions = Vec::new();
    let mut backups = Vec::new();

    // Never disable BTAGService; start stopped audio services first.
    for s in &query_services(&["AudioEndpointBuilder", "Audiosrv"]) {
        if !s.running && !s.is_disabled() && run_system_exe("sc.exe", &["start", s.name]).is_ok() {
            actions.push(format!("Started {}", s.name));
        }
    }

    let spool_dir = system32_dir().join("spool").join("PRINTERS");
    let has_spool_files = spool_dir.exists()
        && has_no_reparse_in_chain(&spool_dir)
        && fs::read_dir(&spool_dir)
            .map(|rd| rd.flatten().any(|e| e.path().is_file()))
            .unwrap_or(false);

    if has_spool_files {
        // Stop Spooler and wait until confirmed stopped BEFORE touching spool\PRINTERS.
        let was_running = query_services(&["Spooler"])
            .first()
            .is_some_and(|s| s.running);
        if was_running {
            let _ = run_system_exe("sc.exe", &["stop", "Spooler"]);
            let mut stopped = false;
            for _ in 0..20 {
                std::thread::sleep(Duration::from_millis(250));
                if query_services(&["Spooler"])
                    .first()
                    .is_some_and(|s| !s.running)
                {
                    stopped = true;
                    break;
                }
            }
            if !stopped {
                return DoctorRepairResult {
                    ok: false,
                    card_id: DoctorCardId::AudioBtSpooler.as_str().into(),
                    dry_run: false,
                    actions_taken: actions,
                    backup_paths: backups,
                    message: "Spooler did not stop in time; aborted queue cleanup safely".into(),
                };
            }
            actions.push("Stopped Spooler before cleaning queue".into());
        }

        // Elevated Admin backup goes to %ProgramData%\RustWin\recovery (never user %LOCALAPPDATA%).
        let bak_dir = program_data_recovery_dir().join(format!("spool-bak-{}", unix_now()));
        if has_no_reparse_in_chain(&bak_dir)
            && let Ok(rd) = fs::read_dir(&spool_dir)
        {
            let mut moved = 0usize;
            for entry in rd.flatten() {
                let src = entry.path();
                if src.is_file() && has_no_reparse_in_chain(&src) {
                    let _ = fs::create_dir_all(&bak_dir);
                    if let Some(name) = src.file_name() {
                        let dst = bak_dir.join(name);
                        if has_no_reparse_in_chain(&dst) && fs::rename(&src, &dst).is_ok() {
                            moved += 1;
                        }
                    }
                }
            }
            if moved > 0 {
                actions.push(format!("Moved {moved} stuck spool file(s) to recovery backup"));
                backups.push(bak_dir.to_string_lossy().to_string());
            }
        }
    }

    // Start Spooler after queue cleanup (or if it was previously stopped and not disabled).
    if let Some(sp) = query_services(&["Spooler"]).first()
        && !sp.running
        && !sp.is_disabled()
        && run_system_exe("sc.exe", &["start", "Spooler"]).is_ok()
    {
        actions.push("Started Spooler".into());
    }

    DoctorRepairResult {
        ok: true,
        card_id: DoctorCardId::AudioBtSpooler.as_str().into(),
        dry_run: false,
        actions_taken: actions,
        backup_paths: backups,
        message: "Audio & Spooler repair completed (BTAGService preserved)".into(),
    }
}

fn repair_network_dns_smb() -> DoctorRepairResult {
    match run_system_exe("ipconfig.exe", &["/flushdns"]) {
        Ok(_) => DoctorRepairResult {
            ok: true,
            card_id: DoctorCardId::NetworkDnsSmb.as_str().into(),
            dry_run: false,
            actions_taken: vec!["Executed System32\\ipconfig.exe /flushdns".into()],
            backup_paths: Vec::new(),
            message: "DNS resolver cache flushed successfully".into(),
        },
        Err(e) => DoctorRepairResult {
            ok: false,
            card_id: DoctorCardId::NetworkDnsSmb.as_str().into(),
            dry_run: false,
            actions_taken: Vec::new(),
            backup_paths: Vec::new(),
            message: format!("DNS flush failed: {e}"),
        },
    }
}

fn insert_ini_entry(lines: &mut Vec<String>, section_name: &str, entry: &str) {
    let target_header = format!("[{section_name}]");
    let sec_idx = lines.iter().position(|l| {
        let cand = l.trim().split(['#', ';']).next().map_or("", str::trim);
        cand.starts_with('[')
            && cand.ends_with(']')
            && cand.len() >= 2
            && cand[1..cand.len() - 1].trim().eq_ignore_ascii_case(section_name)
    });

    if let Some(start_idx) = sec_idx {
        let mut end_idx = lines.len();
        for (idx, line) in lines.iter().enumerate().skip(start_idx + 1) {
            let cand = line.trim().split(['#', ';']).next().map_or("", str::trim);
            if cand.starts_with('[') && cand.ends_with(']') && cand.len() >= 2 {
                end_idx = idx;
                break;
            }
        }
        let mut insert_at = end_idx;
        while insert_at > start_idx + 1 && lines[insert_at - 1].trim().is_empty() {
            insert_at -= 1;
        }
        lines.insert(insert_at, entry.to_string());
    } else {
        if !lines.is_empty() && !lines.last().is_some_and(|l| l.trim().is_empty()) {
            lines.push(String::new());
        }
        lines.push(target_header);
        lines.push(entry.to_string());
    }
}

fn insert_wsl2_guardrails(
    existing: &str,
    add_mem: bool,
    add_reclaim: bool,
    memory_gb: u64,
) -> String {
    if !add_mem && !add_reclaim {
        return existing.to_string();
    }

    let mut lines: Vec<String> = existing.lines().map(ToString::to_string).collect();

    // Remove misplaced autoMemoryReclaim under [wsl2] when migrating it to [experimental].
    if add_reclaim {
        let mut current_sec = String::new();
        lines.retain(|line| {
            let trimmed = line.trim();
            let cand = trimmed.split(['#', ';']).next().map_or("", str::trim);
            if cand.starts_with('[') && cand.ends_with(']') && cand.len() >= 2 {
                current_sec = cand[1..cand.len() - 1].trim().to_ascii_lowercase();
                return true;
            }
            if current_sec == "wsl2"
                && !trimmed.starts_with('#')
                && !trimmed.starts_with(';')
                && let Some((k, _)) = trimmed.split_once('=')
                && k.trim().eq_ignore_ascii_case("automemoryreclaim")
            {
                return false;
            }
            true
        });
    }

    if add_mem {
        let mem_entry = format!("memory={memory_gb}GB");
        insert_ini_entry(&mut lines, "wsl2", &mem_entry);
    }
    if add_reclaim {
        insert_ini_entry(&mut lines, "experimental", "autoMemoryReclaim=gradual");
    }

    let mut out = lines.join("\n");
    out.push('\n');
    out
}

fn repair_wsl_vmmem() -> DoctorRepairResult {
    let cfg_path = user_profile_dir().join(".wslconfig");
    if !has_no_reparse_in_chain(&cfg_path) {
        return DoctorRepairResult {
            ok: false,
            card_id: DoctorCardId::WslVmmem.as_str().into(),
            dry_run: false,
            actions_taken: Vec::new(),
            backup_paths: Vec::new(),
            message: "Refusing to write .wslconfig through reparse point".into(),
        };
    }

    let mut backups = Vec::new();
    let existing = fs::read_to_string(&cfg_path).unwrap_or_default();
    if cfg_path.exists() {
        let bak_dir = backups_dir();
        let bak_path = bak_dir.join(format!("wslconfig.bak.{}", unix_now()));
        if has_no_reparse_in_chain(&bak_path) {
            let _ = fs::create_dir_all(&bak_dir);
            if fs::copy(&cfg_path, &bak_path).is_ok() {
                backups.push(bak_path.to_string_lossy().to_string());
            }
        }
    }

    let (has_mem, has_reclaim) = parse_wslconfig_flags(&existing);
    let rec_gb = recommended_wsl_memory_gb();
    let mut actions = Vec::new();
    if !has_mem || !has_reclaim {
        let updated = insert_wsl2_guardrails(&existing, !has_mem, !has_reclaim, rec_gb);
        if !has_mem {
            actions.push(format!("Added memory={rec_gb}GB under [wsl2]"));
        }
        if !has_reclaim {
            actions.push("Added autoMemoryReclaim=gradual under [experimental]".into());
            if !is_windows_11() {
                actions.push(WIN10_WSL_RECLAIM_NOTE.into());
            }
        }
        let tmp_path = cfg_path.with_file_name(format!(".wslconfig.{}.tmp", std::process::id()));
        if !has_no_reparse_in_chain(&tmp_path) {
            return DoctorRepairResult {
                ok: false,
                card_id: DoctorCardId::WslVmmem.as_str().into(),
                dry_run: false,
                actions_taken: Vec::new(),
                backup_paths: backups,
                message: "Refusing to write temp .wslconfig through reparse point".into(),
            };
        }
        if let Err(e) = fs::write(&tmp_path, updated.as_bytes()) {
            return DoctorRepairResult {
                ok: false,
                card_id: DoctorCardId::WslVmmem.as_str().into(),
                dry_run: false,
                actions_taken: Vec::new(),
                backup_paths: backups,
                message: format!("Failed to write temp .wslconfig: {e}"),
            };
        }
        if let Err(e) = fs::rename(&tmp_path, &cfg_path) {
            let _ = fs::remove_file(&tmp_path);
            return DoctorRepairResult {
                ok: false,
                card_id: DoctorCardId::WslVmmem.as_str().into(),
                dry_run: false,
                actions_taken: Vec::new(),
                backup_paths: backups,
                message: format!("Failed to atomically commit .wslconfig: {e}"),
            };
        }
    }

    let message = if is_windows_11() {
        "WSL2 .wslconfig guardrails applied".into()
    } else {
        format!("WSL2 .wslconfig guardrails applied ({WIN10_WSL_RECLAIM_NOTE})")
    };

    DoctorRepairResult {
        ok: true,
        card_id: DoctorCardId::WslVmmem.as_str().into(),
        dry_run: false,
        actions_taken: actions,
        backup_paths: backups,
        message,
    }
}

fn repair_gaming_focus() -> DoctorRepairResult {
    let mut actions = Vec::new();
    let mut backups = Vec::new();

    let key = r"SOFTWARE\Microsoft\Windows\CurrentVersion\GameDVR";
    let prev = read_reg_dword(HKEY_CURRENT_USER, key, "AppCaptureEnabled");
    if prev != Some(0) {
        if let Err(e) = record_before_mutation(
            "doctor_gaming",
            "reg_dword",
            r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\GameDVR\AppCaptureEnabled",
            "REG_DWORD",
            &prev.map_or_else(|| "absent".into(), |v| v.to_string()),
            "0",
        ) {
            return DoctorRepairResult {
                ok: false,
                card_id: DoctorCardId::GamingFocus.as_str().into(),
                dry_run: false,
                actions_taken: actions,
                backup_paths: backups,
                message: format!("Aborted fail-closed: could not write journal ({e})"),
            };
        }
        if write_reg_dword(HKEY_CURRENT_USER, key, "AppCaptureEnabled", 0).is_ok() {
            actions.push("Set HKCU AppCaptureEnabled=0 (Game Bar preserved for AMD X3D)".into());
        }
    }

    let d3d_cache = d3d_cache_dir();
    let (bytes, _) = dir_size_bounded(&d3d_cache, 4000);
    if bytes > 512 * 1024 * 1024 && has_no_reparse_in_chain(&d3d_cache) {
        let bak = d3d_cache.with_file_name(format!("D3DSCache.bak.{}", unix_now()));
        if has_no_reparse_in_chain(&bak) && fs::rename(&d3d_cache, &bak).is_ok() {
            actions.push("Renamed oversized D3DSCache to reversible backup".into());
            backups.push(bak.to_string_lossy().to_string());
        }
    }

    DoctorRepairResult {
        ok: true,
        card_id: DoctorCardId::GamingFocus.as_str().into(),
        dry_run: false,
        actions_taken: actions,
        backup_paths: backups,
        message: "Gaming focus repair completed (VBS/HAGS/Game Bar untouched)".into(),
    }
}

// ============================================================================
// 2. Win7 Sovereignty & Clarity Preset
// ============================================================================

/// Current Win7 Sovereignty & Clarity policy/UI state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SovereigntyStatus {
    pub wu_drivers_blocked: bool,
    pub onedrive_kfm_blocked: bool,
    pub always_show_scrollbars: bool,
    pub instant_animations: bool,
    pub accent_titlebars: bool,
}

impl SovereigntyStatus {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"wu_drivers_blocked\":{},\"onedrive_kfm_blocked\":{},\"always_show_scrollbars\":{},\"instant_animations\":{},\"accent_titlebars\":{}}}",
            self.wu_drivers_blocked,
            self.onedrive_kfm_blocked,
            self.always_show_scrollbars,
            self.instant_animations,
            self.accent_titlebars,
        )
    }
}

/// Reads current Win7 Sovereignty & Clarity flags (strictly read-only).
pub fn read_sovereignty_status() -> SovereigntyStatus {
    let wu_drivers_blocked = read_reg_dword(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate",
        "ExcludeWUDriversInQualityUpdate",
    ) == Some(1);

    let onedrive_kfm_blocked = read_reg_dword(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Policies\Microsoft\OneDrive",
        "KFMBlockOptIn",
    ) == Some(1);

    let always_show_scrollbars = read_reg_dword(
        HKEY_CURRENT_USER,
        r"Control Panel\Accessibility",
        "DynamicScrollbars",
    ) == Some(0);

    let instant_animations = read_reg_string(
        HKEY_CURRENT_USER,
        r"Control Panel\Desktop\WindowMetrics",
        "MinAnimate",
    )
    .is_some_and(|(v, _)| v.trim() == "0");

    let accent_titlebars = read_reg_dword(
        HKEY_CURRENT_USER,
        r"SOFTWARE\Microsoft\Windows\DWM",
        "ColorPrevalence",
    ) == Some(1);

    SovereigntyStatus {
        wu_drivers_blocked,
        onedrive_kfm_blocked,
        always_show_scrollbars,
        instant_animations,
        accent_titlebars,
    }
}

fn sovereignty_dwm_color_prevalence(enable: bool, dwm_accent_abgr: Option<u32>) -> u32 {
    if enable && !dwm_accent_abgr.is_some_and(crate::win_visual::is_rustwin_amber_accent_abgr) {
        1
    } else {
        0
    }
}

/// Applies or reverts the HKCU Win7 Clarity preset (`DynamicScrollbars`, `MinAnimate`, `ColorPrevalence`).
pub fn apply_sovereignty_hkcu(enable: bool) -> Result<Vec<String>, String> {
    let mut actions = Vec::new();

    let dyn_scroll = if enable { 0u32 } else { 1u32 };
    let prev_scroll = read_reg_dword(
        HKEY_CURRENT_USER,
        r"Control Panel\Accessibility",
        "DynamicScrollbars",
    );
    record_before_mutation(
        "sovereignty",
        "reg_dword",
        r"HKCU\Control Panel\Accessibility\DynamicScrollbars",
        "REG_DWORD",
        &prev_scroll.map_or_else(|| "absent".into(), |v| v.to_string()),
        &dyn_scroll.to_string(),
    )?;
    write_reg_dword(
        HKEY_CURRENT_USER,
        r"Control Panel\Accessibility",
        "DynamicScrollbars",
        dyn_scroll,
    )?;
    actions.push(format!("DynamicScrollbars={dyn_scroll}"));

    let min_anim = if enable { "0" } else { "1" };
    let prev_anim = read_reg_string(
        HKEY_CURRENT_USER,
        r"Control Panel\Desktop\WindowMetrics",
        "MinAnimate",
    )
    .map(|(v, _)| v);
    record_before_mutation(
        "sovereignty",
        "reg_sz",
        r"HKCU\Control Panel\Desktop\WindowMetrics\MinAnimate",
        "REG_SZ",
        prev_anim.as_deref().unwrap_or("absent"),
        min_anim,
    )?;
    write_reg_string(
        HKEY_CURRENT_USER,
        r"Control Panel\Desktop\WindowMetrics",
        "MinAnimate",
        min_anim,
        REG_SZ,
    )?;
    actions.push(format!("MinAnimate={min_anim}"));

    let dwm_accent_abgr = read_reg_dword(
        HKEY_CURRENT_USER,
        r"SOFTWARE\Microsoft\Windows\DWM",
        "AccentColor",
    );
    let amber_guarded =
        enable && dwm_accent_abgr.is_some_and(crate::win_visual::is_rustwin_amber_accent_abgr);
    let accent = sovereignty_dwm_color_prevalence(enable, dwm_accent_abgr);
    let prev_accent = read_reg_dword(
        HKEY_CURRENT_USER,
        r"SOFTWARE\Microsoft\Windows\DWM",
        "ColorPrevalence",
    );
    record_before_mutation(
        "sovereignty",
        "reg_dword",
        r"HKCU\SOFTWARE\Microsoft\Windows\DWM\ColorPrevalence",
        "REG_DWORD",
        &prev_accent.map_or_else(|| "absent".into(), |v| v.to_string()),
        &accent.to_string(),
    )?;
    write_reg_dword(
        HKEY_CURRENT_USER,
        r"SOFTWARE\Microsoft\Windows\DWM",
        "ColorPrevalence",
        accent,
    )?;
    if amber_guarded {
        actions.push("ColorPrevalence=0 (amber accent guard)".into());
    } else {
        actions.push(format!("ColorPrevalence={accent}"));
    }

    broadcast_setting_change("ImmersiveColorSet");
    Ok(actions)
}

/// Applies documented Admin-gated HKLM Sovereignty Policies (`ExcludeWUDriversInQualityUpdate`, `KFMBlockOptIn`).
pub fn apply_sovereignty_hklm(wu_no_drivers: bool, block_kfm: bool) -> Result<Vec<String>, String> {
    if !is_process_elevated() {
        return Err("Administrator privileges required for HKLM Sovereignty policies".into());
    }
    let mut actions = Vec::new();

    let wu_val = u32::from(wu_no_drivers);
    let prev_wu = read_reg_dword(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate",
        "ExcludeWUDriversInQualityUpdate",
    );
    record_before_mutation(
        "sovereignty_hklm",
        "reg_dword",
        r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\ExcludeWUDriversInQualityUpdate",
        "REG_DWORD",
        &prev_wu.map_or_else(|| "absent".into(), |v| v.to_string()),
        &wu_val.to_string(),
    )?;
    write_reg_dword(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate",
        "ExcludeWUDriversInQualityUpdate",
        wu_val,
    )?;
    actions.push(format!("ExcludeWUDriversInQualityUpdate={wu_val}"));

    let kfm_val = u32::from(block_kfm);
    let prev_kfm = read_reg_dword(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Policies\Microsoft\OneDrive",
        "KFMBlockOptIn",
    );
    record_before_mutation(
        "sovereignty_hklm",
        "reg_dword",
        r"HKLM\SOFTWARE\Policies\Microsoft\OneDrive\KFMBlockOptIn",
        "REG_DWORD",
        &prev_kfm.map_or_else(|| "absent".into(), |v| v.to_string()),
        &kfm_val.to_string(),
    )?;
    write_reg_dword(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Policies\Microsoft\OneDrive",
        "KFMBlockOptIn",
        kfm_val,
    )?;
    actions.push(format!("KFMBlockOptIn={kfm_val}"));

    Ok(actions)
}

// ============================================================================
// 3. Safe Live `PATH` Editor
// ============================================================================

/// Audit report for `HKCU\Environment\Path`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathAudit {
    pub raw_len: usize,
    pub expanded_len: usize,
    pub entries: Vec<String>,
    pub dead_entries: Vec<String>,
    pub duplicate_entries: Vec<String>,
    pub over_2047_warn: bool,
    pub over_4095_danger: bool,
}

impl PathAudit {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"raw_len\":{},\"expanded_len\":{},\"entries\":{},\"dead_entries\":{},\"duplicate_entries\":{},\"over_2047_warn\":{},\"over_4095_danger\":{}}}",
            self.raw_len,
            self.expanded_len,
            json_str_array(&self.entries),
            json_str_array(&self.dead_entries),
            json_str_array(&self.duplicate_entries),
            self.over_2047_warn,
            self.over_4095_danger,
        )
    }
}

fn expand_env_string(raw: &str) -> String {
    if raw.is_empty() {
        return String::new();
    }
    let wide = to_wide_nul(raw);
    let needed = unsafe { ExpandEnvironmentStringsW(wide.as_ptr(), null_mut(), 0) };
    if needed == 0 {
        return raw.to_string();
    }
    let mut out = vec![0u16; needed as usize];
    let written = unsafe { ExpandEnvironmentStringsW(wide.as_ptr(), out.as_mut_ptr(), needed) };
    if written == 0 {
        return raw.to_string();
    }
    let len = out.iter().position(|&c| c == 0).unwrap_or(out.len());
    String::from_utf16_lossy(&out[..len])
}

fn normalize_path_key(entry: &str) -> String {
    entry
        .trim()
        .trim_matches('"')
        .trim_end_matches(['\\', '/'])
        .to_ascii_lowercase()
}

fn analyze_path_raw(raw: &str, check_fs: bool) -> (PathAudit, Vec<String>) {
    let expanded_full = expand_env_string(raw);
    let mut entries = Vec::new();
    let mut dead_entries = Vec::new();
    let mut duplicate_entries = Vec::new();
    let mut cleaned = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    for piece in raw.split(';') {
        let trimmed = piece.trim();
        if trimmed.is_empty() {
            continue;
        }
        entries.push(trimmed.to_string());
        let key = normalize_path_key(trimmed);
        let is_dup = !seen.insert(key);
        if is_dup {
            duplicate_entries.push(trimmed.to_string());
            continue;
        }
        let unquoted = trimmed.trim_matches('"');
        let expanded_item = expand_env_string(unquoted);
        let is_dead = if !check_fs || expanded_item.contains('%') {
            // Preserve unexpanded %VAR% entries conservatively.
            false
        } else {
            !Path::new(&expanded_item).is_dir()
        };
        if is_dead {
            dead_entries.push(trimmed.to_string());
        } else {
            cleaned.push(trimmed.to_string());
        }
    }

    let raw_len = raw.chars().count();
    let expanded_len = expanded_full.chars().count();
    let audit = PathAudit {
        raw_len,
        expanded_len,
        entries,
        dead_entries,
        duplicate_entries,
        over_2047_warn: raw_len > 2047 || expanded_len > 2047,
        over_4095_danger: raw_len > 4095 || expanded_len > 4095,
    };
    (audit, cleaned)
}

/// Audits `HKCU\Environment\Path` preserving `REG_EXPAND_SZ` awareness, computing expanded length,
/// and detecting dead directories and case-insensitive duplicates.
pub fn audit_user_path() -> PathAudit {
    let raw = read_reg_string(HKEY_CURRENT_USER, "Environment", "Path")
        .map(|(s, _)| s)
        .unwrap_or_default();
    let (audit, _) = analyze_path_raw(&raw, true);
    audit
}

/// Cleans dead and duplicate entries from `HKCU\Environment\Path`.
///
/// - When `dry_run == true`: returns the projected post-clean `PathAudit` and `None` backup path.
/// - When `dry_run == false`: writes a JSON backup in `%LOCALAPPDATA%\RustWin\backups\`, updates
///   `HKCU\Environment\Path` as `REG_EXPAND_SZ`, and broadcasts `WM_SETTINGCHANGE("Environment")`.
pub fn clean_user_path(dry_run: bool) -> Result<(PathAudit, Option<String>), String> {
    let raw = match read_reg_string_checked(HKEY_CURRENT_USER, "Environment", "Path")? {
        Some((s, _)) => s,
        None => String::new(),
    };
    let (_, cleaned) = analyze_path_raw(&raw, true);
    let new_raw = cleaned.join(";");
    let (new_audit, _) = analyze_path_raw(&new_raw, true);

    if dry_run {
        return Ok((new_audit, None));
    }

    if new_audit.over_4095_danger {
        return Err("Cleaned PATH still exceeds 4095-char Windows limit".into());
    }

    let bak_dir = backups_dir();
    let bak_path = bak_dir.join(format!("user-path.{}.bak.json", unix_now()));
    if !has_no_reparse_in_chain(&bak_path) {
        return Err("refusing to write PATH backup through reparse point".into());
    }
    fs::create_dir_all(&bak_dir).map_err(|e| format!("create backups dir: {e}"))?;
    let bak_json = format!(
        "{{\"ts\":{},\"raw_path\":\"{}\"}}",
        unix_now(),
        json_escape(&raw)
    );
    fs::write(&bak_path, bak_json.as_bytes()).map_err(|e| format!("write PATH backup: {e}"))?;

    record_before_mutation(
        "path_editor",
        "reg_expand_sz",
        r"HKCU\Environment\Path",
        "REG_EXPAND_SZ",
        &raw,
        &new_raw,
    )?;

    write_reg_string(
        HKEY_CURRENT_USER,
        "Environment",
        "Path",
        &new_raw,
        REG_EXPAND_SZ,
    )?;
    broadcast_setting_change("Environment");

    Ok((new_audit, Some(bak_path.to_string_lossy().to_string())))
}

// ============================================================================
// 4. `cfgmgr32.dll` Problem Devices Scanner
// ============================================================================

/// A present PnP device node reporting `DN_HAS_PROBLEM` via `cfgmgr32.dll`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProblemDevice {
    pub instance_id: String,
    pub problem_code: u32,
}

impl ProblemDevice {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"instance_id\":\"{}\",\"problem_code\":{}}}",
            json_escape(&self.instance_id),
            self.problem_code,
        )
    }
}

/// Formats a slice of `ProblemDevice` entries as a JSON array string.
pub fn problem_devices_to_json(devs: &[ProblemDevice]) -> String {
    let items: Vec<String> = devs.iter().map(ProblemDevice::to_json).collect();
    format!("[{}]", items.join(","))
}

/// Enumerates present PnP device nodes via `cfgmgr32.dll` (`LOAD_LIBRARY_SEARCH_SYSTEM32`)
/// and returns all devices with `DN_HAS_PROBLEM (0x00000400)`.
pub fn scan_problem_devices() -> Vec<ProblemDevice> {
    let dll_name = to_wide_nul("cfgmgr32.dll");
    let hmod = unsafe { LoadLibraryExW(dll_name.as_ptr(), 0, LOAD_LIBRARY_SEARCH_SYSTEM32) };
    if hmod == 0 {
        return Vec::new();
    }
    let _guard = ModuleGuard(hmod);

    let load = |name: &CStr| -> Option<*const c_void> {
        let p = unsafe { GetProcAddress(hmod, name.as_ptr().cast::<u8>()) };
        if p.is_null() { None } else { Some(p) }
    };

    let (Some(p_size), Some(p_list), Some(p_loc), Some(p_stat)) = (
        load(c"CM_Get_Device_ID_List_SizeW"),
        load(c"CM_Get_Device_ID_ListW"),
        load(c"CM_Locate_DevNodeW"),
        load(c"CM_Get_DevNode_Status"),
    ) else {
        return Vec::new();
    };

    let cm_size = unsafe { std::mem::transmute::<*const c_void, CmGetDeviceIdListSizeWFn>(p_size) };
    let cm_list = unsafe { std::mem::transmute::<*const c_void, CmGetDeviceIdListWFn>(p_list) };
    let cm_locate = unsafe { std::mem::transmute::<*const c_void, CmLocateDevNodeWFn>(p_loc) };
    let cm_status = unsafe { std::mem::transmute::<*const c_void, CmGetDevNodeStatusFn>(p_stat) };

    let mut list_len: u32 = 0;
    if unsafe { cm_size(&mut list_len, null(), CM_GETIDLIST_FILTER_PRESENT) } != CR_SUCCESS
        || list_len == 0
    {
        return Vec::new();
    }

    let mut buf = vec![0u16; list_len as usize + 2];
    if unsafe {
        cm_list(
            null(),
            buf.as_mut_ptr(),
            buf.len() as u32,
            CM_GETIDLIST_FILTER_PRESENT,
        )
    } != CR_SUCCESS
    {
        return Vec::new();
    }

    let mut out = Vec::new();
    for slice in buf.split(|&c| c == 0) {
        if slice.is_empty() {
            continue;
        }
        let mut wide_id = Vec::with_capacity(slice.len() + 1);
        wide_id.extend_from_slice(slice);
        wide_id.push(0);

        let mut devinst: u32 = 0;
        if unsafe { cm_locate(&mut devinst, wide_id.as_ptr(), CM_LOCATE_DEVNODE_NORMAL) }
            != CR_SUCCESS
        {
            continue;
        }
        let mut status: u32 = 0;
        let mut problem: u32 = 0;
        if unsafe { cm_status(&mut status, &mut problem, devinst, 0) } == CR_SUCCESS
            && (status & DN_HAS_PROBLEM) != 0
        {
            out.push(ProblemDevice {
                instance_id: String::from_utf16_lossy(slice),
                problem_code: problem,
            });
        }
    }
    out
}

// ============================================================================
// 5. Hardware Circuit-Breaker Telemetry
// ============================================================================

/// Hardware guardrail telemetry (VRAM %, shared VRAM spillover, Commit %, System Drive GB).
#[derive(Debug, Clone)]
pub struct CircuitBreakerSnapshot {
    pub vram_pct: f32,
    pub shared_vram_mib: f64,
    pub commit_pct: f32,
    pub system_drive_free_gb: f64,
    pub vram_tripped: bool,
    pub commit_tripped: bool,
    pub disk_tripped: bool,
    pub recommendation: String,
}

impl CircuitBreakerSnapshot {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"vram_pct\":{:.1},\"shared_vram_mib\":{:.1},\"commit_pct\":{:.1},\"system_drive_free_gb\":{:.2},\"vram_tripped\":{},\"commit_tripped\":{},\"disk_tripped\":{},\"recommendation\":\"{}\"}}",
            self.vram_pct,
            self.shared_vram_mib,
            self.commit_pct,
            self.system_drive_free_gb,
            self.vram_tripped,
            self.commit_tripped,
            self.disk_tripped,
            json_escape(&self.recommendation),
        )
    }
}

fn read_commit_pct() -> f32 {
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
    if unsafe { GlobalMemoryStatusEx(&mut ms) } == 0 || ms.ull_total_page_file == 0 {
        return 0.0;
    }
    let used = ms.ull_total_page_file.saturating_sub(ms.ull_avail_page_file);
    ((used as f64 / ms.ull_total_page_file as f64) * 100.0).clamp(0.0, 100.0) as f32
}

fn read_system_drive_free_gb() -> f64 {
    let root = format!("{}:\\", system_drive_letter());
    let wide = to_wide_nul(&root);
    let mut avail: u64 = 0;
    let mut total: u64 = 0;
    let mut free: u64 = 0;
    if unsafe { GetDiskFreeSpaceExW(wide.as_ptr(), &mut avail, &mut total, &mut free) } == 0 {
        return 0.0;
    }
    avail as f64 / (1024.0 * 1024.0 * 1024.0)
}

fn build_breaker_recommendation(vram: bool, commit: bool, disk: bool) -> String {
    let mut parts = Vec::new();
    if vram {
        parts.push("VRAM >85%: switch to Lean/Compute VRAM profile or close background GPU apps");
    }
    if commit {
        parts.push("Commit >85%: trim idle browser tabs or cap WSL2 vmmem via .wslconfig");
    }
    if disk {
        parts.push("System drive <20 GB free: run space cleanup or archive large caches");
    }
    if parts.is_empty() {
        "All hardware circuit breakers nominal.".into()
    } else {
        parts.join("; ")
    }
}

/// Reads live VRAM %, shared VRAM MiB, system Commit %, and system drive free GB.
/// Thresholds: VRAM > 85%, Commit > 85%, System Drive < 20 GB.
pub fn read_circuit_breakers() -> CircuitBreakerSnapshot {
    let vram_snap = collect_vram_snapshot();
    let total_mib = vram_snap.total_mib();
    let vram_pct = if total_mib > 0 {
        ((vram_snap.used_mib() as f64 / total_mib as f64) * 100.0).clamp(0.0, 100.0) as f32
    } else {
        0.0
    };
    let shared_bytes: u64 = vram_snap.processes.iter().map(|p| p.shared_bytes).sum();
    let shared_vram_mib = shared_bytes as f64 / (1024.0 * 1024.0);
    let commit_pct = read_commit_pct();
    let system_drive_free_gb = read_system_drive_free_gb();

    let vram_tripped = vram_pct > 85.0;
    let commit_tripped = commit_pct > 85.0;
    let disk_tripped = system_drive_free_gb < 20.0;

    CircuitBreakerSnapshot {
        vram_pct,
        shared_vram_mib,
        commit_pct,
        system_drive_free_gb,
        vram_tripped,
        commit_tripped,
        disk_tripped,
        recommendation: build_breaker_recommendation(vram_tripped, commit_tripped, disk_tripped),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doctor_card_id_parse_and_roundtrip() {
        assert_eq!(DoctorCardId::ALL.len(), 8);
        assert_eq!(DoctorCardId::ALL[0], DoctorCardId::KeyboardInput);
        assert_eq!(DoctorCardId::ALL[1], DoctorCardId::GpuWarpRam);
        for &id in DoctorCardId::all() {
            assert_eq!(DoctorCardId::parse(id.as_str()), Some(id));
        }
        assert_eq!(DoctorCardId::parse("input"), Some(DoctorCardId::KeyboardInput));
        assert_eq!(DoctorCardId::parse("keyboard"), Some(DoctorCardId::KeyboardInput));
        assert_eq!(DoctorCardId::parse("kbd"), Some(DoctorCardId::KeyboardInput));
        assert_eq!(DoctorCardId::parse("клавиатура"), Some(DoctorCardId::KeyboardInput));
        assert_eq!(DoctorCardId::parse("Клавиатура"), Some(DoctorCardId::KeyboardInput));
        assert_eq!(DoctorCardId::parse("gpu_ram"), Some(DoctorCardId::GpuWarpRam));
        assert_eq!(DoctorCardId::parse("gpu"), Some(DoctorCardId::GpuWarpRam));
        assert_eq!(DoctorCardId::parse("warp"), Some(DoctorCardId::GpuWarpRam));
        assert_eq!(DoctorCardId::parse("ram"), Some(DoctorCardId::GpuWarpRam));
        assert_eq!(DoctorCardId::parse("oom"), Some(DoctorCardId::GpuWarpRam));
        assert_eq!(DoctorCardId::parse("unknown_card"), None);
    }

    #[test]
    fn triage_all_returns_eight_cards_and_valid_json() {
        let cards = triage_all();
        assert_eq!(cards.len(), 8);
        assert_eq!(cards[0].id, DoctorCardId::KeyboardInput);
        assert!(!cards[0].requires_admin);
        assert_eq!(cards[1].id, DoctorCardId::GpuWarpRam);
        assert!(!cards[1].requires_admin);
        for c in &cards {
            assert!(matches!(c.status.as_str(), "ok" | "warn" | "error"));
            assert!(!c.title_en.is_empty());
            assert!(!c.title_ru.is_empty());
            let j = c.to_json();
            assert!(j.starts_with('{') && j.ends_with('}'));
        }
        let arr = triage_list_to_json(&cards);
        assert!(arr.starts_with('[') && arr.ends_with(']'));
    }

    #[test]
    fn warp_arg_strip_and_accessibility_structs_match_win64_abi() {
        assert_eq!(size_of::<StickyKeysWin>(), 8);
        assert_eq!(size_of::<FilterKeysWin>(), 24);
        assert_eq!(strip_warp_browser_arg("--use-angle=warp"), ("".into(), true));
        assert_eq!(
            strip_warp_browser_arg(" --foo=1 --USE-ANGLE=WARP  --bar=2 "),
            ("--foo=1 --bar=2".into(), true)
        );
        assert_eq!(
            strip_warp_browser_arg("--disable-gpu --foo=1"),
            ("--disable-gpu --foo=1".into(), false)
        );
        assert_eq!(strip_warp_browser_arg(""), ("".into(), false));
        assert_eq!(parse_accessibility_flags_str("127"), Some(127));
        assert_eq!(parse_accessibility_flags_str(" 126 "), Some(126));
        assert_eq!(parse_accessibility_flags_str("bad"), None);
    }

    #[test]
    fn repair_card_dry_run_never_fails_and_marks_dry_run() {
        for &id in DoctorCardId::all() {
            let res = repair_card(id, true);
            assert!(res.ok);
            assert!(res.dry_run);
            assert!(res.backup_paths.is_empty());
            assert_eq!(res.card_id, id.as_str());
            assert!(res.to_json().contains("\"dry_run\":true"));
        }
    }

    #[test]
    fn path_analysis_detects_duplicates_and_length_thresholds() {
        let raw = r"C:\Windows\System32;c:\windows\system32\;C:\Windows\System32";
        let (audit, cleaned) = analyze_path_raw(raw, false);
        assert_eq!(audit.entries.len(), 3);
        assert_eq!(audit.duplicate_entries.len(), 2);
        assert_eq!(cleaned.len(), 1);
        assert!(!audit.over_2047_warn);
        assert!(!audit.over_4095_danger);

        let long_raw = "A".repeat(2100);
        let (long_audit, _) = analyze_path_raw(&long_raw, false);
        assert!(long_audit.over_2047_warn);
        assert!(!long_audit.over_4095_danger);

        let huge_raw = "B".repeat(4200);
        let (huge_audit, _) = analyze_path_raw(&huge_raw, false);
        assert!(huge_audit.over_2047_warn);
        assert!(huge_audit.over_4095_danger);
    }

    #[test]
    fn wslconfig_parser_is_section_aware_for_wsl2_and_experimental() {
        assert_eq!(parse_wslconfig_flags(""), (false, false));
        assert_eq!(
            parse_wslconfig_flags("# memory=4GB\n[wsl2]\nmemory = 8GB\n"),
            (true, false)
        );
        // autoMemoryReclaim under [wsl2] is ignored by WSL2 — must NOT count as configured!
        assert_eq!(
            parse_wslconfig_flags("[wsl2]\nmemory=8GB\nautoMemoryReclaim=gradual\n"),
            (true, false)
        );
        // memory under [experimental] must NOT count as [wsl2].memory!
        assert_eq!(
            parse_wslconfig_flags("[experimental]\nmemory=8GB\nautoMemoryReclaim=gradual\n"),
            (false, true)
        );
        // Properly separated [wsl2] and [experimental] sections
        assert_eq!(
            parse_wslconfig_flags("[wsl2]\nmemory=11GB\n\n[experimental]\nautoMemoryReclaim=gradual\n"),
            (true, true)
        );
    }

    #[test]
    fn wslconfig_dynamic_memory_recommendation_scales_and_clamps() {
        assert_eq!(recommended_wsl_memory_gb_from_total_gb(0), 2);
        assert_eq!(recommended_wsl_memory_gb_from_total_gb(4), 2);
        assert_eq!(recommended_wsl_memory_gb_from_total_gb(8), 2);
        assert_eq!(recommended_wsl_memory_gb_from_total_gb(16), 5);
        assert_eq!(recommended_wsl_memory_gb_from_total_gb(32), 11);
        assert_eq!(recommended_wsl_memory_gb_from_total_gb(48), 16);
        assert_eq!(recommended_wsl_memory_gb_from_total_gb(64), 16);
        assert_eq!(recommended_wsl_memory_gb_from_total_gb(128), 16);
        let live = recommended_wsl_memory_gb();
        assert!((2..=16).contains(&live));
    }

    #[test]
    fn sovereignty_path_cfgmgr32_and_circuit_breakers_read_cleanly() {
        assert_eq!(sovereignty_dwm_color_prevalence(true, Some(0xFFD4_7800)), 1);
        assert_eq!(sovereignty_dwm_color_prevalence(true, None), 1);
        assert_eq!(sovereignty_dwm_color_prevalence(true, Some(0xFF28_9AD9)), 0);
        assert_eq!(sovereignty_dwm_color_prevalence(true, Some(0xFF23_A6F5)), 0);
        assert_eq!(sovereignty_dwm_color_prevalence(false, Some(0xFFD4_7800)), 0);
        assert_eq!(sovereignty_dwm_color_prevalence(false, Some(0xFF28_9AD9)), 0);

        let sov = read_sovereignty_status();
        assert!(sov.to_json().contains("always_show_scrollbars"));

        let path_audit = audit_user_path();
        assert!(path_audit.to_json().contains("\"expanded_len\":"));
        let (dry_audit, bak) = clean_user_path(true).expect("clean_user_path dry_run");
        assert!(bak.is_none());
        assert!(dry_audit.duplicate_entries.is_empty());

        let devs = scan_problem_devices();
        let dj = problem_devices_to_json(&devs);
        assert!(dj.starts_with('[') && dj.ends_with(']'));

        let cb = read_circuit_breakers();
        assert!(cb.commit_pct >= 0.0 && cb.commit_pct <= 100.0);
        assert!(cb.system_drive_free_gb >= 0.0);
        assert!(cb.to_json().contains("\"vram_tripped\":"));
    }

    #[test]
    fn backup_and_d3d_cache_paths_never_double_rustwin() {
        let bak = backups_dir().to_string_lossy().to_ascii_lowercase();
        assert!(
            !bak.contains(r"\rustwin\rustwin\"),
            "backups_dir must not double-append RustWin: {bak}"
        );
        assert!(bak.ends_with(r"\rustwin\backups"));

        let d3d = d3d_cache_dir().to_string_lossy().to_ascii_lowercase();
        assert!(
            !d3d.contains(r"\rustwin\d3dscache"),
            "d3d_cache_dir must point to %LOCALAPPDATA%\\D3DSCache, not under RustWin: {d3d}"
        );
        assert!(d3d.ends_with(r"\d3dscache"));
    }

    #[test]
    fn path_analysis_preserves_unexpanded_env_vars_and_quoted_existing_dirs() {
        let win_dir = windows_dir();
        let quoted_win = format!("\"{}\"", win_dir.display());
        let raw = format!(
            "{quoted_win};%NONEXISTENT_CUSTOM_VAR_XYZ%\\bin;C:\\definitely_missing_dir_987654"
        );
        let (audit, cleaned) = analyze_path_raw(&raw, true);
        assert_eq!(audit.dead_entries.len(), 1);
        assert_eq!(audit.dead_entries[0], r"C:\definitely_missing_dir_987654");
        assert!(cleaned.iter().any(|e| e == &quoted_win));
        assert!(
            cleaned
                .iter()
                .any(|e| e == r"%NONEXISTENT_CUSTOM_VAR_XYZ%\bin")
        );
    }

    #[test]
    fn wslconfig_places_memory_under_wsl2_and_reclaim_under_experimental() {
        let input = "[wsl2]\nprocessors=4\n\n[experimental]\nsparseVhd=true\n";
        let out = insert_wsl2_guardrails(input, true, true, 11);
        let wsl2_pos = out.find("[wsl2]").unwrap();
        let mem_pos = out.find("memory=11GB").unwrap();
        let exp_pos = out.find("[experimental]").unwrap();
        let reclaim_pos = out.find("autoMemoryReclaim=gradual").unwrap();
        assert!(wsl2_pos < mem_pos && mem_pos < exp_pos);
        assert!(exp_pos < reclaim_pos);
        assert_eq!(parse_wslconfig_flags(&out), (true, true));

        // Legacy file with misplaced autoMemoryReclaim inside [wsl2] migrates cleanly to [experimental]
        let legacy = "[wsl2]\nmemory=8GB\nautoMemoryReclaim=gradual\n";
        assert_eq!(parse_wslconfig_flags(legacy), (true, false));
        let migrated = insert_wsl2_guardrails(legacy, false, true, 11);
        let m_exp = migrated.find("[experimental]").unwrap();
        let m_reclaim = migrated.find("autoMemoryReclaim=gradual").unwrap();
        assert!(m_exp < m_reclaim);
        assert_eq!(migrated.matches("autoMemoryReclaim").count(), 1);
        assert_eq!(parse_wslconfig_flags(&migrated), (true, true));

        // Fresh empty file creates both [wsl2] and [experimental] with dynamic RAM cap
        let fresh = insert_wsl2_guardrails("", true, true, 5);
        assert!(fresh.contains("[wsl2]\nmemory=5GB\n"));
        assert!(fresh.contains("[experimental]\nautoMemoryReclaim=gradual\n"));
        assert_eq!(parse_wslconfig_flags(&fresh), (true, true));
    }

    #[test]
    fn mpo_status_recognizes_both_disable_overlays_and_win10_overlay_test_mode() {
        assert!(format_mpo_status(None, None).contains("MPO active"));
        assert!(format_mpo_status(Some(0), None).contains("MPO active"));
        assert!(format_mpo_status(Some(1), None).contains("MPO disabled"));
        let win10_off = format_mpo_status(None, Some(5));
        assert!(win10_off.contains("MPO disabled"));
        assert!(win10_off.contains("OverlayTestMode=5"));
        let win10_off_with_zero = format_mpo_status(Some(0), Some(5));
        assert!(win10_off_with_zero.contains("MPO disabled"));
        assert!(!win10_off_with_zero.contains("MPO active"));
        let both_off = format_mpo_status(Some(1), Some(5));
        assert!(both_off.contains("DisableOverlays=1"));
        assert!(both_off.contains("OverlayTestMode=5"));
    }
}
