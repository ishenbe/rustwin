//! Low-level Windows system probes: disk free space (GetDiskFreeSpaceExW),
//! GPU/VRAM (`nvidia-smi`), HKCU registry checks, and silent subprocess execution.

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::process::Command;

pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;

const HKEY_CLASSES_ROOT: isize = -2147483648;
const HKEY_CURRENT_USER: isize = -2147483647;
const HKEY_LOCAL_MACHINE: isize = -2147483646;
const HKEY_USERS: isize = -2147483645;
const KEY_READ: u32 = 0x0002_0019;
const REG_SZ: u32 = 1;
const REG_EXPAND_SZ: u32 = 2;
const REG_BINARY: u32 = 3;
const REG_DWORD: u32 = 4;
const ERROR_SUCCESS: i32 = 0;
const ERROR_NO_MORE_ITEMS: i32 = 259;

const SC_MANAGER_ENUMERATE_SERVICE: u32 = 0x0004;
const SC_MANAGER_CONNECT: u32 = 0x0001;
const SERVICE_QUERY_CONFIG: u32 = 0x0001;
const SERVICE_QUERY_STATUS: u32 = 0x0004;
const SERVICE_WIN32: u32 = 0x0000_0030;
const SERVICE_STATE_ALL: u32 = 0x0000_0003;
const SC_ENUM_PROCESS_INFO: u32 = 0;
const SC_STATUS_PROCESS_INFO: u32 = 0;

#[repr(C)]
struct ServiceStatusProcess {
    service_type: u32,
    current_state: u32,
    controls_accepted: u32,
    win32_exit_code: u32,
    service_specific_exit_code: u32,
    check_point: u32,
    wait_hint: u32,
    process_id: u32,
    service_flags: u32,
}

#[repr(C)]
struct EnumServiceStatusProcessW {
    service_name: *const u16,
    display_name: *const u16,
    status: ServiceStatusProcess,
}

#[repr(C)]
struct QueryServiceConfigWStruct {
    service_type: u32,
    start_type: u32,
    error_control: u32,
    binary_path_name: *const u16,
    load_order_group: *const u16,
    tag_id: u32,
    dependencies: *const u16,
    service_start_name: *const u16,
    display_name: *const u16,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetDiskFreeSpaceExW(
        lpDirectoryName: *const u16,
        lpFreeBytesAvailableToCaller: *mut u64,
        lpTotalNumberOfBytes: *mut u64,
        lpTotalNumberOfFreeBytes: *mut u64,
    ) -> i32;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn RegOpenKeyExW(
        hKey: isize,
        lpSubKey: *const u16,
        ulOptions: u32,
        samDesired: u32,
        phkResult: *mut isize,
    ) -> i32;
    fn RegQueryValueExW(
        hKey: isize,
        lpValueName: *const u16,
        lpReserved: *mut u32,
        lpType: *mut u32,
        lpData: *mut u8,
        lpcbData: *mut u32,
    ) -> i32;
    fn RegEnumValueW(
        hKey: isize,
        dwIndex: u32,
        lpValueName: *mut u16,
        lpcchValueName: *mut u32,
        lpReserved: *mut u32,
        lpType: *mut u32,
        lpData: *mut u8,
        lpcbData: *mut u32,
    ) -> i32;
    fn RegCloseKey(hKey: isize) -> i32;

    fn OpenSCManagerW(
        lpMachineName: *const u16,
        lpDatabaseName: *const u16,
        dwDesiredAccess: u32,
    ) -> isize;
    fn OpenServiceW(hSCManager: isize, lpServiceName: *const u16, dwDesiredAccess: u32) -> isize;
    fn CloseServiceHandle(hSCObject: isize) -> i32;
    fn EnumServicesStatusExW(
        hSCManager: isize,
        infoLevel: u32,
        dwServiceType: u32,
        dwServiceState: u32,
        lpServices: *mut u8,
        cbBufSize: u32,
        pcbBytesNeeded: *mut u32,
        lpServicesReturned: *mut u32,
        lpResumeHandle: *mut u32,
        pszGroupName: *const u16,
    ) -> i32;
    fn QueryServiceStatusEx(
        hService: isize,
        infoLevel: u32,
        lpBuffer: *mut u8,
        cbBufSize: u32,
        pcbBytesNeeded: *mut u32,
    ) -> i32;
    fn QueryServiceConfigW(
        hService: isize,
        lpServiceConfig: *mut u8,
        cbBufSize: u32,
        pcbBytesNeeded: *mut u32,
    ) -> i32;
}

#[derive(Debug, Clone, Copy)]
pub struct DiskInfo {
    pub letter: char,
    pub free_bytes: u64,
    pub total_bytes: u64,
}

impl DiskInfo {
    pub fn free_gb(self) -> f64 {
        self.free_bytes as f64 / (1024.0 * 1024.0 * 1024.0)
    }
    pub fn total_gb(self) -> f64 {
        self.total_bytes as f64 / (1024.0 * 1024.0 * 1024.0)
    }
    pub fn used_pct(self) -> f64 {
        if self.total_bytes == 0 {
            return 0.0;
        }
        let used = self.total_bytes.saturating_sub(self.free_bytes);
        (used as f64 / self.total_bytes as f64) * 100.0
    }
}

pub fn query_disks() -> Vec<DiskInfo> {
    let mut out = Vec::new();
    for letter in 'C'..='Z' {
        let root = format!("{letter}:\\");
        let wide: Vec<u16> = OsStr::new(&root).encode_wide().chain(Some(0)).collect();
        let mut avail = 0u64;
        let mut total = 0u64;
        let mut free = 0u64;
        // SAFETY: `wide` is null-terminated UTF-16 and output pointers are valid stack locals.
        let ok = unsafe { GetDiskFreeSpaceExW(wide.as_ptr(), &mut avail, &mut total, &mut free) };
        if ok != 0 && total > 0 {
            out.push(DiskInfo { letter, free_bytes: avail, total_bytes: total });
        }
    }
    out
}

#[derive(Debug, Clone)]
pub struct GpuInfo {
    pub name: String,
    pub used_mib: u64,
    pub total_mib: u64,
    pub util_pct: u32,
}

impl GpuInfo {
    pub fn vram_pct(&self) -> u32 {
        self.used_mib
            .saturating_mul(100)
            .checked_div(self.total_mib)
            .unwrap_or(0) as u32
    }
}

pub fn query_gpu() -> Option<GpuInfo> {
    let out = run_silent(
        "nvidia-smi",
        &[
            "--query-gpu=name,memory.used,memory.total,utilization.gpu",
            "--format=csv,noheader,nounits",
        ],
    )?;
    let line = out.lines().next()?;
    let parts: Vec<&str> = line.split(',').map(str::trim).collect();
    if parts.len() < 4 {
        return None;
    }
    Some(GpuInfo {
        name: parts[0].to_string(),
        used_mib: parts[1].parse().ok()?,
        total_mib: parts[2].parse().ok()?,
        util_pct: parts[3].parse().unwrap_or(0),
    })
}

pub fn run_silent(program: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(program)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

pub fn run_silent_result(program: &str, args: &[&str]) -> Result<String, String> {
    let out = Command::new(program)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("failed to spawn {program}: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let code = out.status.code().unwrap_or(-1);
        return Err(format!("{program} exited {code}: {stderr}"));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Parses a single `reg.exe query` value line without stripping empty `REG_SZ` payloads.
#[cfg(test)]
pub fn parse_reg_query_line(line: &str) -> Option<String> {
    for marker in ["    REG_SZ    ", "    REG_EXPAND_SZ    ", "    REG_DWORD    "] {
        if let Some(pos) = line.find(marker) {
            let val = &line[pos + marker.len()..];
            return Some(val.trim_end_matches(['\r', '\n']).to_string());
        }
    }
    // Handle empty REG_SZ where reg.exe outputs `    (Default)    REG_SZ    ` (trailing spaces)
    let trimmed = line.trim();
    if trimmed.ends_with("REG_SZ") || trimmed.ends_with("REG_EXPAND_SZ") {
        return Some(String::new());
    }
    None
}

fn to_wide_nul(s: &str) -> Option<Vec<u16>> {
    if s.contains('\0') {
        return None;
    }
    Some(OsStr::new(s).encode_wide().chain(Some(0)).collect())
}

struct KeyGuard(isize);
impl Drop for KeyGuard {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }
}

struct ScmGuard(isize);
impl Drop for ScmGuard {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe {
                let _ = CloseServiceHandle(self.0);
            }
        }
    }
}

fn split_reg_hive(key: &str) -> Option<(isize, &str)> {
    let (hive_str, sub) = key.split_once('\\').unwrap_or((key, ""));
    let hive = match hive_str.to_ascii_uppercase().as_str() {
        "HKCU" | "HKEY_CURRENT_USER" => HKEY_CURRENT_USER,
        "HKLM" | "HKEY_LOCAL_MACHINE" => HKEY_LOCAL_MACHINE,
        "HKCR" | "HKEY_CLASSES_ROOT" => HKEY_CLASSES_ROOT,
        "HKU" | "HKEY_USERS" => HKEY_USERS,
        _ => return None,
    };
    Some((hive, sub))
}

fn decode_utf16_bytes(raw: &[u8]) -> String {
    let units: Vec<u16> = raw
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_le_bytes(c))
        .collect();
    let end = units.iter().position(|&u| u == 0).unwrap_or(units.len());
    String::from_utf16_lossy(&units[..end])
}

/// Returns `true` if the specified registry key exists and is readable.
pub fn reg_key_exists(key: &str) -> bool {
    let Some((hive, sub)) = split_reg_hive(key) else {
        return false;
    };
    let Some(sub_w) = to_wide_nul(sub) else {
        return false;
    };
    let mut hkey: isize = 0;
    // SAFETY: Valid NUL-terminated UTF-16 subkey and handle output pointer.
    let rc = unsafe { RegOpenKeyExW(hive, sub_w.as_ptr(), 0, KEY_READ, &raw mut hkey) };
    if rc == ERROR_SUCCESS && hkey != 0 {
        let _guard = KeyGuard(hkey);
        true
    } else {
        false
    }
}

/// Native Win32 `advapi32::RegQueryValueExW` reader (~0.02 ms vs ~17 ms `reg.exe` spawn).
/// Returns `"0x{:x}"` for `REG_DWORD` (matching legacy `reg.exe` format) and UTF-8 text for `REG_SZ`/`REG_EXPAND_SZ`.
pub fn reg_query_value(key: &str, value_name: Option<&str>) -> Option<String> {
    let (hive, sub) = split_reg_hive(key)?;
    let sub_w = to_wide_nul(sub)?;
    let mut hkey: isize = 0;
    // SAFETY: Valid NUL-terminated UTF-16 subkey and handle output pointer.
    let rc = unsafe { RegOpenKeyExW(hive, sub_w.as_ptr(), 0, KEY_READ, &raw mut hkey) };
    if rc != ERROR_SUCCESS || hkey == 0 {
        return None;
    }
    let _guard = KeyGuard(hkey);

    let val_w = match value_name {
        Some(v) => Some(to_wide_nul(v)?),
        None => None,
    };
    let val_ptr = val_w.as_ref().map_or(std::ptr::null(), |v| v.as_ptr());
    let mut rtype = 0u32;
    let mut cb = 0u32;
    let rc1 = unsafe {
        RegQueryValueExW(
            hkey,
            val_ptr,
            std::ptr::null_mut(),
            &raw mut rtype,
            std::ptr::null_mut(),
            &raw mut cb,
        )
    };
    if rc1 != ERROR_SUCCESS {
        return None;
    }
    if cb == 0 {
        return matches!(rtype, REG_SZ | REG_EXPAND_SZ).then(String::new);
    }
    let mut buf = vec![0u8; (cb as usize).min(65_536)];
    let mut cb2 = buf.len() as u32;
    let rc2 = unsafe {
        RegQueryValueExW(
            hkey,
            val_ptr,
            std::ptr::null_mut(),
            &raw mut rtype,
            buf.as_mut_ptr(),
            &raw mut cb2,
        )
    };
    if rc2 != ERROR_SUCCESS {
        return None;
    }
    let data = &buf[..(cb2 as usize).min(buf.len())];
    match rtype {
        REG_SZ | REG_EXPAND_SZ => Some(decode_utf16_bytes(data)),
        REG_DWORD if data.len() >= 4 => {
            let v = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
            Some(format!("0x{v:x}"))
        }
        _ => None,
    }
}

#[derive(Debug, Clone)]
pub enum RegValue {
    Sz(String),
    Binary(Vec<u8>),
}

/// Native Win32 `RegEnumValueW` enumerator (sub-millisecond replacement for `reg.exe query`).
pub fn reg_enum_values(key: &str) -> Vec<(String, RegValue)> {
    let Some((hive, sub)) = split_reg_hive(key) else {
        return Vec::new();
    };
    let Some(sub_w) = to_wide_nul(sub) else {
        return Vec::new();
    };
    let mut hkey: isize = 0;
    let rc = unsafe { RegOpenKeyExW(hive, sub_w.as_ptr(), 0, KEY_READ, &raw mut hkey) };
    if rc != ERROR_SUCCESS || hkey == 0 {
        return Vec::new();
    }
    let _guard = KeyGuard(hkey);
    let mut out = Vec::new();
    let mut idx = 0u32;
    let mut name_buf = vec![0u16; 512];
    let mut data_buf = vec![0u8; 8192];
    loop {
        let mut name_len = name_buf.len() as u32;
        let mut data_len = data_buf.len() as u32;
        let mut rtype = 0u32;
        let status = unsafe {
            RegEnumValueW(
                hkey,
                idx,
                name_buf.as_mut_ptr(),
                &raw mut name_len,
                std::ptr::null_mut(),
                &raw mut rtype,
                data_buf.as_mut_ptr(),
                &raw mut data_len,
            )
        };
        if status == ERROR_NO_MORE_ITEMS {
            break;
        }
        idx += 1;
        if status != ERROR_SUCCESS {
            if idx > 4096 {
                break;
            }
            continue;
        }
        let name = String::from_utf16_lossy(&name_buf[..(name_len as usize).min(name_buf.len())]);
        let slice = &data_buf[..(data_len as usize).min(data_buf.len())];
        let val = match rtype {
            REG_SZ | REG_EXPAND_SZ => RegValue::Sz(decode_utf16_bytes(slice)),
            REG_BINARY => RegValue::Binary(slice.to_vec()),
            _ => continue,
        };
        out.push((name, val));
    }
    out
}

#[derive(Debug, Clone)]
pub struct Win32ServiceInfo {
    pub name: String,
    pub display_name: String,
    pub state: &'static str,
    pub start_mode: &'static str,
    pub pid: u32,
}

fn decode_service_state(code: u32) -> &'static str {
    match code {
        1 => "Stopped",
        2 => "StartPending",
        3 => "StopPending",
        4 => "Running",
        5 => "ContinuePending",
        6 => "PausePending",
        7 => "Paused",
        _ => "Unknown",
    }
}

fn decode_start_type(code: u32) -> &'static str {
    match code {
        0 => "Boot",
        1 => "System",
        2 => "Auto",
        3 => "Manual",
        4 => "Disabled",
        _ => "Unknown",
    }
}

/// Safely decodes a NUL-terminated UTF-16 pointer strictly bounded inside `[buf_start, buf_end)`.
fn wide_ptr_in_buf(ptr: *const u16, buf_start: usize, buf_end: usize) -> String {
    if ptr.is_null() || !ptr.is_aligned() {
        return String::new();
    }
    let addr = ptr as usize;
    if addr < buf_start || addr >= buf_end {
        return String::new();
    }
    let max_units = ((buf_end - addr) / std::mem::size_of::<u16>()).min(1024);
    let mut len = 0usize;
    while len < max_units {
        // SAFETY: `ptr` is 2-byte aligned and `addr + len*2 < buf_end` within the live buffer.
        if unsafe { *ptr.add(len) } == 0 {
            break;
        }
        len += 1;
    }
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    String::from_utf16_lossy(slice)
}

fn query_service_start_mode(scm: isize, name: &str) -> &'static str {
    let Some(name_w) = to_wide_nul(name) else {
        return "Unknown";
    };
    let min_bytes = std::mem::size_of::<QueryServiceConfigWStruct>();
    unsafe {
        let svc = OpenServiceW(scm, name_w.as_ptr(), SERVICE_QUERY_CONFIG);
        if svc == 0 {
            return "Unknown";
        }
        let _svc_guard = ScmGuard(svc);
        let mut needed = 0u32;
        let _ = QueryServiceConfigW(svc, std::ptr::null_mut(), 0, &raw mut needed);
        let needed_sz = needed as usize;
        if needed_sz < min_bytes || needed_sz > 65_536 {
            return "Unknown";
        }
        // 8-byte aligned backing storage matching `align_of::<QueryServiceConfigWStruct>() == 8`.
        let mut aligned_buf = vec![0u64; needed_sz.div_ceil(std::mem::size_of::<u64>())];
        let buf_bytes = aligned_buf.len() * std::mem::size_of::<u64>();
        let mut needed2 = 0u32;
        if QueryServiceConfigW(
            svc,
            aligned_buf.as_mut_ptr().cast::<u8>(),
            buf_bytes as u32,
            &raw mut needed2,
        ) != 0
        {
            let cfg = &*(aligned_buf.as_ptr().cast::<QueryServiceConfigWStruct>());
            decode_start_type(cfg.start_type)
        } else {
            "Unknown"
        }
    }
}

/// Native Win32 SCM service enumerator (~4 ms vs ~460 ms PowerShell `Get-CimInstance Win32_Service`).
/// Uses 8-byte aligned buffers, RAII handle guards, and strict pointer bounds checks.
pub fn query_win32_services<F: Fn(&str) -> bool>(filter: F) -> Vec<Win32ServiceInfo> {
    let item_size = std::mem::size_of::<EnumServiceStatusProcessW>();
    unsafe {
        let scm = OpenSCManagerW(
            std::ptr::null(),
            std::ptr::null(),
            SC_MANAGER_ENUMERATE_SERVICE | SC_MANAGER_CONNECT,
        );
        if scm == 0 {
            return Vec::new();
        }
        let _scm_guard = ScmGuard(scm);
        let mut needed = 0u32;
        let mut returned = 0u32;
        let mut resume = 0u32;
        let _ = EnumServicesStatusExW(
            scm,
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32,
            SERVICE_STATE_ALL,
            std::ptr::null_mut(),
            0,
            &raw mut needed,
            &raw mut returned,
            &raw mut resume,
            std::ptr::null(),
        );
        if needed == 0 || needed > 4 * 1024 * 1024 {
            return Vec::new();
        }
        let alloc_bytes = (needed as usize).saturating_add(8192);
        let mut aligned_buf = vec![0u64; alloc_bytes.div_ceil(std::mem::size_of::<u64>())];
        let buf_bytes = aligned_buf.len() * std::mem::size_of::<u64>();
        resume = 0;
        let ok = EnumServicesStatusExW(
            scm,
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32,
            SERVICE_STATE_ALL,
            aligned_buf.as_mut_ptr().cast::<u8>(),
            buf_bytes as u32,
            &raw mut needed,
            &raw mut returned,
            &raw mut resume,
            std::ptr::null(),
        );
        if ok == 0 {
            return Vec::new();
        }
        let buf_start = aligned_buf.as_ptr() as usize;
        let buf_end = buf_start + buf_bytes;
        let count = (returned as usize).min(buf_bytes / item_size);
        let items = std::slice::from_raw_parts(
            aligned_buf.as_ptr().cast::<EnumServiceStatusProcessW>(),
            count,
        );
        let mut out = Vec::new();
        for item in items {
            let name = wide_ptr_in_buf(item.service_name, buf_start, buf_end);
            if name.is_empty() || !filter(&name) {
                continue;
            }
            let display_name = wide_ptr_in_buf(item.display_name, buf_start, buf_end);
            let start_mode = query_service_start_mode(scm, &name);
            out.push(Win32ServiceInfo {
                name,
                display_name,
                state: decode_service_state(item.status.current_state),
                start_mode,
                pid: item.status.process_id,
            });
        }
        out
    }
}

/// Fast `<0.3 ms` native Win32 probe for a single Windows service: returns `None` if absent (1060),
/// or `Some((is_running, pid))` if installed.
pub fn query_single_service_status(service_name: &str) -> Option<(bool, u32)> {
    let w = to_wide_nul(service_name)?;
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm == 0 {
            return None;
        }
        let _scm_guard = ScmGuard(scm);
        let svc = OpenServiceW(scm, w.as_ptr(), SERVICE_QUERY_STATUS);
        if svc == 0 {
            return None;
        }
        let _svc_guard = ScmGuard(svc);
        let mut st = std::mem::zeroed::<ServiceStatusProcess>();
        let mut needed = 0u32;
        let ok = QueryServiceStatusEx(
            svc,
            SC_STATUS_PROCESS_INFO,
            (&raw mut st).cast::<u8>(),
            std::mem::size_of::<ServiceStatusProcess>() as u32,
            &raw mut needed,
        );
        if ok == 0 {
            return None;
        }
        Some((st.current_state == 4, st.process_id))
    }
}

pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {}
            c => out.push(c),
        }
    }
    out
}

pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_empty_default_reg_sz_distinct_from_non_empty() {
        assert_eq!(parse_reg_query_line("    (Default)    REG_SZ    "), Some(String::new()));
        assert_eq!(
            parse_reg_query_line(r"    (Default)    REG_SZ    C:\evil.dll"),
            Some(r"C:\evil.dll".to_string())
        );
        assert_eq!(parse_reg_query_line("    ShowRecent    REG_DWORD    0x0"), Some("0x0".to_string()));
        assert_eq!(parse_reg_query_line("HKEY_CURRENT_USER\\Software"), None);
    }

    #[test]
    fn native_win32_registry_and_scm_queries_work() {
        assert_eq!(std::mem::size_of::<ServiceStatusProcess>(), 36);
        assert_eq!(std::mem::align_of::<ServiceStatusProcess>(), 4);
        assert_eq!(std::mem::size_of::<EnumServiceStatusProcessW>(), 56);
        assert_eq!(std::mem::align_of::<EnumServiceStatusProcessW>(), 8);
        assert_eq!(std::mem::size_of::<QueryServiceConfigWStruct>(), 64);
        assert_eq!(std::mem::align_of::<QueryServiceConfigWStruct>(), 8);

        let ver = reg_query_value(
            r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion",
            Some("CurrentBuild"),
        );
        assert!(ver.is_some_and(|v| !v.is_empty()));
        assert!(query_single_service_status("EventLog").is_some());
        assert!(query_single_service_status("NonExistentRustWinSvc_999").is_none());
        assert!(to_wide_nul("abc\0def").is_none());
    }
}
