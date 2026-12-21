// SPDX-License-Identifier: Apache-2.0
#![cfg(windows)]
//! Deep 7-Surface Windows Autoruns Auditor, User/System Environment Variable Manager,
//! and Zero-VRAM Screen Color Picker / Pixel Ruler Core.
//!
//! Pure-Rust (`std`-only, 0 external crates, `Apache-2.0`) Windows 11 Win32 module:
//! 1. **Deep 7-Surface Windows Autoruns Auditor (Read-Only)**:
//!    Scans `HKCU\Run`, `HKCU\RunOnce`, `HKLM\Run`, `HKLM\RunOnce`, `HKLM\WOW6432\Run`,
//!    `IFEO\Debugger`, `Winlogon` (`Shell` / `Userinit`), `AppInit_DLLs` (`LoadAppInit_DLLs`),
//!    and User/Common Startup folders (`%APPDATA%` / `%ProgramData%`, skipping `desktop.ini`).
//!    Checks local `X:\...` targets top-down without following reparse chains and never probes
//!    UNC (`\\server\...`), device (`\\.\...`), or remote mapped drives (zero SMB/NTLM leak).
//! 2. **User & System Environment Variable Manager (`HKCU\Environment` & `HKLM\...\Environment`)**:
//!    Enumerates raw `REG_SZ` and `REG_EXPAND_SZ` entries dynamically (handling `ERROR_MORE_DATA`
//!    for long `PATH` strings), validates variable names, refuses `PATH` deletion, journals every
//!    HKCU mutation via `crate::journal::record_before_mutation`, and broadcasts
//!    `WM_SETTINGCHANGE("Environment")` via `SendMessageTimeoutW`.
//! 3. **Zero-VRAM Screen Color Picker / Eyedropper & Pixel Ruler Core**:
//!    Samples live screen pixels via `GetDC(0)` + `GetPixel` (strictly RAII-guarded via
//!    `ReleaseDC(0, dc)`), formats HEX / CSS RGB / CSS HSL / Win32 `COLORREF`, computes
//!    WCAG 2.1 sRGB relative luminance & contrast ratio (`1.0..=21.0`), and measures 2D pixel
//!    deltas and Euclidean distances.

use std::ffi::{OsStr, c_void};
use std::fmt::Write as _;
use std::fs;
use std::io::ErrorKind;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::MetadataExt;
use std::path::PathBuf;
use std::ptr::{null, null_mut};

use crate::journal::{VALUE_ABSENT, record_before_mutation};
use crate::json_escape;

// ---------------------------------------------------------------------------
// Win32 constants & FFI declarations (strictly matched to crate-wide ABIs)
// ---------------------------------------------------------------------------

// Win64 sign-extended predefined registry root handles:
// HKEY_CURRENT_USER  = (HKEY)(ULONG_PTR)((LONG)0x80000001)
// HKEY_LOCAL_MACHINE = (HKEY)(ULONG_PTR)((LONG)0x80000002)
const HKEY_CURRENT_USER: isize = -2147483647i32 as isize;
const HKEY_LOCAL_MACHINE: isize = -2147483646i32 as isize;

const KEY_READ: u32 = 0x0002_0019;
const KEY_WRITE: u32 = 0x0002_0006;
const KEY_WOW64_64KEY: u32 = 0x0100;
const KEY_WOW64_32KEY: u32 = 0x0200;

const REG_SZ: u32 = 1;
const REG_EXPAND_SZ: u32 = 2;
const REG_DWORD: u32 = 4;

const ERROR_SUCCESS: u32 = 0;
const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_MORE_DATA: u32 = 234;
const ERROR_NO_MORE_ITEMS: u32 = 259;

const HWND_BROADCAST: isize = 0xFFFF;
const WM_SETTINGCHANGE: u32 = 0x001A;
const SMTO_ABORTIFHUNG: u32 = 0x0002;
const SETTING_CHANGE_TIMEOUT_MS: u32 = 500;

const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0010;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

const DRIVE_NO_ROOT_DIR: u32 = 1;
const DRIVE_REMOVABLE: u32 = 2;
const DRIVE_FIXED: u32 = 3;
const DRIVE_RAMDISK: u32 = 6;

const CLR_INVALID: u32 = 0xFFFF_FFFF;

const MAX_REG_ENUM_ENTRIES: u32 = 16_384;
const MAX_REG_VALUE_BYTES: usize = 1024 * 1024;
const MAX_REG_NAME_CHARS: usize = 16_384;
const MAX_ENV_EXPAND_CHARS: u32 = 32_768;
const MAX_ENV_VALUE_UTF16_UNITS: usize = 32_767;

const RUN_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const RUN_ONCE_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\RunOnce";
const IFEO_SUBKEY: &str =
    r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
const WINLOGON_SUBKEY: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
const WINDOWS_NT_SUBKEY: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows";
const HKCU_ENV_SUBKEY: &str = "Environment";
const HKLM_ENV_SUBKEY: &str = r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment";
const USER_STARTUP_ENV_TEMPLATE: &str = r"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup";
const COMMON_STARTUP_ENV_TEMPLATE: &str =
    r"%ProgramData%\Microsoft\Windows\Start Menu\Programs\Startup";

const RUSTWIN_ALLOWED_IFEO_DEBUGGERS: &[&str] = &[
    "rustwind.exe",
    "rustwin.exe",
    "rustwin-pad.exe",
    "rustwin-hub.exe",
    "rustwin-bar.exe",
    "rustwin-palette.exe",
    "rustyfiles.exe",
    "rustyfiles-shellguard.exe",
];

const WINLOGON_SHELL_ALLOWED: &[&str] = &[
    "explorer.exe",
    "rustwind.exe",
    "rustyfiles.exe",
    "rustyfiles-shellguard.exe",
];

const WINLOGON_USERINIT_ALLOWED: &[&str] = &[
    "userinit.exe",
    "rustwind.exe",
    "rustyfiles.exe",
    "rustyfiles-shellguard.exe",
];

const IFEO_HIGH_RISK_TARGETS: &[&str] = &[
    "sethc.exe",
    "utilman.exe",
    "osk.exe",
    "narrator.exe",
    "magnify.exe",
    "displayswitch.exe",
    "atbroker.exe",
    "taskmgr.exe",
    "msmpeng.exe",
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "regedit.exe",
    "explorer.exe",
    "winlogon.exe",
];

const IFEO_SUSPICIOUS_DEBUGGER_EXES: &[&str] = &[
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
];

const EXECUTABLE_EXTENSIONS: &[&str] = &[
    ".exe", ".com", ".bat", ".cmd", ".scr", ".msc", ".dll", ".ps1", ".vbs", ".js", ".wsf", ".lnk",
    ".cpl",
];

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Point {
    x: i32,
    y: i32,
}

#[link(name = "advapi32")]
unsafe extern "system" {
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
    fn RegEnumKeyExW(
        hKey: isize,
        dwIndex: u32,
        lpName: *mut u16,
        lpcchName: *mut u32,
        lpReserved: *mut u32,
        lpClass: *mut u16,
        lpcchClass: *mut u32,
        lpftLastWriteTime: *mut u64,
    ) -> u32;
    fn RegEnumValueW(
        hKey: isize,
        dwIndex: u32,
        lpValueName: *mut u16,
        lpcchValueName: *mut u32,
        lpReserved: *mut u32,
        lpType: *mut u32,
        lpData: *mut u8,
        lpcbData: *mut u32,
    ) -> u32;
    fn RegCloseKey(hKey: isize) -> u32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn ExpandEnvironmentStringsW(lpSrc: *const u16, lpDst: *mut u16, nSize: u32) -> u32;
    fn GetDriveTypeW(lpRootPathName: *const u16) -> u32;
}

#[link(name = "user32")]
unsafe extern "system" {
    fn SendMessageTimeoutW(
        hWnd: isize,
        msg: u32,
        wParam: usize,
        lParam: isize,
        fuFlags: u32,
        uTimeout: u32,
        lpdwResult: *mut usize,
    ) -> isize;
    fn GetDC(hwnd: isize) -> isize;
    fn ReleaseDC(hwnd: isize, hdc: isize) -> i32;
    fn GetCursorPos(lpPoint: *mut Point) -> i32;
}

#[link(name = "gdi32")]
unsafe extern "system" {
    fn GetPixel(hdc: isize, x: i32, y: i32) -> u32;
}

// ---------------------------------------------------------------------------
// RAII Win32 resource guards
// ---------------------------------------------------------------------------

struct HKeyGuard(isize);

impl Drop for HKeyGuard {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: Valid HKEY handle opened or created by advapi32.
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }
}

struct ScreenDcGuard(isize);

impl Drop for ScreenDcGuard {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: Valid screen HDC acquired from GetDC(0).
            unsafe {
                let _ = ReleaseDC(0, self.0);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Shared Win32 helpers
// ---------------------------------------------------------------------------

fn to_wide_checked(s: &str) -> Result<Vec<u16>, String> {
    if s.contains('\0') {
        return Err("string contains embedded NUL character".into());
    }
    Ok(OsStr::new(s).encode_wide().chain(Some(0)).collect())
}

fn open_reg_key(root: isize, subkey: &str, access: u32) -> Option<HKeyGuard> {
    let wsub = to_wide_checked(subkey).ok()?;
    let mut hkey: isize = 0;
    // SAFETY: NUL-terminated UTF-16 subkey on valid predefined root HKEY; wrapped in HKeyGuard.
    let rc = unsafe { RegOpenKeyExW(root, wsub.as_ptr(), 0, access, &mut hkey) };
    (rc == ERROR_SUCCESS && hkey != 0).then_some(HKeyGuard(hkey))
}

fn query_reg_string(hkey: isize, value_name: &str) -> Option<(String, bool)> {
    let wname = to_wide_checked(value_name).ok()?;
    let mut kind = 0u32;
    let mut size = 0u32;
    // SAFETY: Size probe on valid HKEY with NUL-terminated UTF-16 value name.
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            wname.as_ptr(),
            null_mut(),
            &mut kind,
            null_mut(),
            &mut size,
        )
    };
    if rc != ERROR_SUCCESS
        || (kind != REG_SZ && kind != REG_EXPAND_SZ)
        || size as usize > MAX_REG_VALUE_BYTES
    {
        return None;
    }
    if size == 0 {
        return Some((String::new(), kind == REG_EXPAND_SZ));
    }
    let u16_len = (size as usize).div_ceil(2).max(1);
    let mut buf = vec![0u16; u16_len];
    let mut kind2 = 0u32;
    let mut sz = (buf.len() * 2) as u32;
    // SAFETY: Valid HKEY and appropriately sized aligned UTF-16 buffer.
    let rc2 = unsafe {
        RegQueryValueExW(
            hkey,
            wname.as_ptr(),
            null_mut(),
            &mut kind2,
            buf.as_mut_ptr().cast::<u8>(),
            &mut sz,
        )
    };
    if rc2 != ERROR_SUCCESS || (kind2 != REG_SZ && kind2 != REG_EXPAND_SZ) {
        return None;
    }
    let chars = (sz as usize / 2).min(buf.len());
    let end = buf[..chars].iter().position(|&c| c == 0).unwrap_or(chars);
    Some((
        String::from_utf16_lossy(&buf[..end]),
        kind2 == REG_EXPAND_SZ,
    ))
}

fn query_reg_dword(hkey: isize, value_name: &str) -> Option<u32> {
    let wname = to_wide_checked(value_name).ok()?;
    let mut kind = 0u32;
    let mut val = 0u32;
    let mut sz = 4u32;
    // SAFETY: Valid HKEY and 4-byte stack output buffer.
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            wname.as_ptr(),
            null_mut(),
            &mut kind,
            (&raw mut val).cast::<u8>(),
            &mut sz,
        )
    };
    (rc == ERROR_SUCCESS && kind == REG_DWORD && sz == 4).then_some(val)
}

/// Enumerates all `REG_SZ` and `REG_EXPAND_SZ` values in an opened key, growing buffers
/// dynamically on `ERROR_MORE_DATA` so long values such as `PATH` are never truncated or dropped.
fn enum_reg_string_values(hkey: isize) -> Vec<(String, String, bool)> {
    let mut out = Vec::new();
    let mut name_buf = vec![0u16; 512];
    let mut data_buf = vec![0u16; 4096];

    for idx in 0..MAX_REG_ENUM_ENTRIES {
        let mut retries = 0u8;
        loop {
            let mut name_len = name_buf.len() as u32;
            let mut data_bytes = (data_buf.len() * 2) as u32;
            let mut kind = 0u32;
            // SAFETY: Valid HKEY and writable UTF-16 buffers with accurate capacities.
            let rc = unsafe {
                RegEnumValueW(
                    hkey,
                    idx,
                    name_buf.as_mut_ptr(),
                    &mut name_len,
                    null_mut(),
                    &mut kind,
                    data_buf.as_mut_ptr().cast::<u8>(),
                    &mut data_bytes,
                )
            };
            if rc == ERROR_NO_MORE_ITEMS {
                return out;
            }
            if rc == ERROR_MORE_DATA && retries < 4 {
                retries += 1;
                let cur_data_bytes = data_buf.len() * 2;
                let need_data = data_bytes as usize;
                let mut grew = false;
                if need_data > cur_data_bytes && need_data <= MAX_REG_VALUE_BYTES {
                    data_buf.resize(need_data.div_ceil(2).saturating_add(1), 0);
                    grew = true;
                }
                if (!grew || name_len as usize >= name_buf.len().saturating_sub(1))
                    && name_buf.len() < MAX_REG_NAME_CHARS
                {
                    let next_name = (name_buf.len() * 2).min(MAX_REG_NAME_CHARS);
                    name_buf.resize(next_name, 0);
                    grew = true;
                }
                if grew {
                    continue;
                }
                break;
            }
            if rc != ERROR_SUCCESS {
                break;
            }
            if kind == REG_SZ || kind == REG_EXPAND_SZ {
                let n_chars = (name_len as usize).min(name_buf.len());
                let n_end = name_buf[..n_chars]
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(n_chars);
                let name = String::from_utf16_lossy(&name_buf[..n_end]);

                let d_chars = (data_bytes as usize / 2).min(data_buf.len());
                let d_end = data_buf[..d_chars]
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(d_chars);
                let value = String::from_utf16_lossy(&data_buf[..d_end]);

                out.push((name, value, kind == REG_EXPAND_SZ));
            }
            break;
        }
    }
    out
}

fn enum_reg_subkey_names(hkey: isize) -> Vec<String> {
    let mut out = Vec::new();
    let mut name_buf = [0u16; 512];
    for idx in 0..MAX_REG_ENUM_ENTRIES {
        let mut name_len = name_buf.len() as u32;
        // SAFETY: Valid HKEY and 512-char UTF-16 buffer (registry subkey max is 255 chars).
        let rc = unsafe {
            RegEnumKeyExW(
                hkey,
                idx,
                name_buf.as_mut_ptr(),
                &mut name_len,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
            )
        };
        if rc == ERROR_NO_MORE_ITEMS {
            break;
        }
        if rc != ERROR_SUCCESS {
            continue;
        }
        let n_chars = (name_len as usize).min(name_buf.len());
        let n_end = name_buf[..n_chars]
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(n_chars);
        let name = String::from_utf16_lossy(&name_buf[..n_end]);
        if !name.is_empty() {
            out.push(name);
        }
    }
    out
}

fn expand_env_string(raw: &str) -> String {
    if raw.is_empty() || !raw.contains('%') {
        return raw.to_string();
    }
    let Ok(wide) = to_wide_checked(raw) else {
        return raw.to_string();
    };
    // SAFETY: NUL-terminated UTF-16 source buffer, size query with null destination.
    let needed = unsafe { ExpandEnvironmentStringsW(wide.as_ptr(), null_mut(), 0) };
    if needed == 0 || needed > MAX_ENV_EXPAND_CHARS {
        return raw.to_string();
    }
    let mut out = vec![0u16; needed as usize];
    // SAFETY: Destination buffer sized to `needed` UTF-16 code units.
    let written = unsafe { ExpandEnvironmentStringsW(wide.as_ptr(), out.as_mut_ptr(), needed) };
    if written == 0 || written > needed {
        return raw.to_string();
    }
    let end = out.iter().position(|&c| c == 0).unwrap_or(out.len());
    String::from_utf16_lossy(&out[..end])
}

fn broadcast_environment_change() {
    let Ok(wenv) = to_wide_checked("Environment") else {
        return;
    };
    let mut result: usize = 0;
    // SAFETY: NUL-terminated UTF-16 "Environment" string stays alive for the duration of the call.
    unsafe {
        let _ = SendMessageTimeoutW(
            HWND_BROADCAST,
            WM_SETTINGCHANGE,
            0,
            wenv.as_ptr() as isize,
            SMTO_ABORTIFHUNG,
            SETTING_CHANGE_TIMEOUT_MS,
            &mut result,
        );
    }
}

// ---------------------------------------------------------------------------
// Part 1: Deep 7-Surface Windows Autoruns Auditor (Read-Only)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutorunRisk {
    Clean,
    Warning,
    Suspicious,
}

impl AutorunRisk {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Clean => "clean",
            Self::Warning => "warning",
            Self::Suspicious => "suspicious",
        }
    }

    fn severity_rank(self) -> u8 {
        match self {
            Self::Suspicious => 0,
            Self::Warning => 1,
            Self::Clean => 2,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeepAutorunEntry {
    pub surface: String,
    pub name: String,
    pub command: String,
    pub extracted_exe: String,
    pub target_exists: Option<bool>,
    pub risk: AutorunRisk,
    pub risk_reason: String,
}

impl DeepAutorunEntry {
    pub fn to_json(&self) -> String {
        let target_exists_json = match self.target_exists {
            Some(true) => "true",
            Some(false) => "false",
            None => "null",
        };
        format!(
            "{{\"surface\":\"{}\",\"name\":\"{}\",\"command\":\"{}\",\"extracted_exe\":\"{}\",\"target_exists\":{},\"risk\":\"{}\",\"risk_reason\":\"{}\"}}",
            json_escape(&self.surface),
            json_escape(&self.name),
            json_escape(&self.command),
            json_escape(&self.extracted_exe),
            target_exists_json,
            json_escape(self.risk.as_str()),
            json_escape(&self.risk_reason),
        )
    }
}

fn has_executable_extension(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    EXECUTABLE_EXTENSIONS.iter().any(|ext| lower.ends_with(ext))
}

fn find_first_executable_boundary(s: &str) -> Option<usize> {
    let lower = s.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut best: Option<usize> = None;

    for ext in EXECUTABLE_EXTENSIONS {
        let mut search_from = 0usize;
        while let Some(rel) = lower[search_from..].find(ext) {
            let end = search_from + rel + ext.len();
            let boundary_ok = if end == bytes.len() {
                true
            } else {
                let next = bytes[end];
                next.is_ascii_whitespace() || next == b',' || next == b';'
            };
            if boundary_ok {
                best = Some(match best {
                    Some(cur) => cur.min(end),
                    None => end,
                });
                break;
            }
            search_from += rel + 1;
        }
    }
    best
}

/// Extracts the primary executable or script path from a Windows autorun command line.
///
/// Handles:
/// - Quoted paths with spaces and arguments (`"C:\Program Files\foo.exe" --arg`)
/// - Unquoted paths with arguments (`C:\Windows\System32\foo.exe /s`)
/// - Unquoted paths containing spaces prior to a known executable extension
/// - `%EnvVar%` expansion via Win32 `ExpandEnvironmentStringsW`
pub fn extract_command_executable(cmd: &str) -> String {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return String::new();
    }

    // 1. Quoted executable path: `"path with spaces\app.exe" --arg`
    if let Some(after_open) = trimmed.strip_prefix('"') {
        if let Some(end_quote) = after_open.find('"') {
            let inner = after_open[..end_quote].trim();
            if inner.is_empty() {
                return String::new();
            }
            return expand_env_string(inner).trim_matches('"').trim().to_string();
        }
        // Unclosed leading quote: treat the remainder as unquoted.
        return extract_command_executable(after_open);
    }

    // 2. Inspect first whitespace-delimited token; if it already ends with an executable extension
    //    (including after %EnvVar% expansion, e.g. `%ComSpec% /c ...`), return it directly.
    let first_tok = trimmed
        .split_whitespace()
        .next()
        .unwrap_or(trimmed)
        .trim_end_matches([',', ';']);
    if !first_tok.is_empty() {
        let expanded_tok = expand_env_string(first_tok);
        let cleaned_tok = expanded_tok.trim().trim_matches('"').trim();
        if has_executable_extension(cleaned_tok) {
            return cleaned_tok.to_string();
        }
    }

    // 3. Unquoted path possibly containing spaces prior to `.exe`/`.dll`/`.cmd`/etc.
    if let Some(end) = find_first_executable_boundary(trimmed) {
        let raw_exe = trimmed[..end].trim();
        let expanded = expand_env_string(raw_exe);
        return expanded.trim().trim_matches('"').trim().to_string();
    }

    // 4. Fallback: expand the first whitespace-delimited token (e.g. extensionless command).
    expand_env_string(first_tok)
        .trim()
        .trim_matches('"')
        .trim()
        .to_string()
}

fn local_drive_letter(path_str: &str) -> Option<char> {
    let b = path_str.as_bytes();
    if b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/')
    {
        Some((b[0] as char).to_ascii_uppercase())
    } else {
        None
    }
}

fn is_unc_or_device_path(path_str: &str) -> bool {
    let t = path_str.trim();
    t.starts_with(r"\\") || t.starts_with("//") || t.starts_with(r"\??\")
}

/// Checks whether a strictly local `X:\...` file exists on disk without following reparse chains.
///
/// Security invariants:
/// - Never probes UNC (`\\server\...`), verbatim (`\\?\...`), device (`\\.\...`), relative paths,
///   unexpanded `%VAR%` strings, or mapped network drives (`DRIVE_REMOTE`) — zero SMB/NTLM leak.
/// - Walks components top-down with `fs::symlink_metadata` and stops immediately (`None`) if any
///   ancestor or leaf carries `FILE_ATTRIBUTE_REPARSE_POINT` or is a symlink.
fn check_local_target_exists(path_str: &str) -> Option<bool> {
    let trimmed = path_str.trim();
    if trimmed.is_empty()
        || trimmed.contains('\0')
        || trimmed.contains('%')
        || is_unc_or_device_path(trimmed)
    {
        return None;
    }

    let drive = local_drive_letter(trimmed)?;
    let root_str = format!("{drive}:\\");
    let root_wide = to_wide_checked(&root_str).ok()?;
    // SAFETY: NUL-terminated local drive root `X:\`.
    let dtype = unsafe { GetDriveTypeW(root_wide.as_ptr()) };
    match dtype {
        DRIVE_FIXED | DRIVE_REMOVABLE | DRIVE_RAMDISK => {}
        DRIVE_NO_ROOT_DIR => return Some(false),
        // DRIVE_REMOTE, DRIVE_UNKNOWN, DRIVE_CDROM -> never probe network or optical drives.
        _ => return None,
    }

    let remainder = &trimmed[3..];
    let mut parts: Vec<&str> = Vec::new();
    for seg in remainder.split(['\\', '/']) {
        if seg.is_empty() {
            continue;
        }
        if seg == "." || seg == ".." || seg.contains(':') {
            return None;
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        return Some(false);
    }

    let mut cur = PathBuf::from(root_str);
    let last_idx = parts.len() - 1;
    for (idx, part) in parts.iter().enumerate() {
        cur.push(part);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                let attrs = meta.file_attributes();
                let is_reparse = meta.file_type().is_symlink()
                    || (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
                if is_reparse {
                    return None;
                }
                let is_dir = (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
                if idx < last_idx {
                    if !is_dir {
                        return Some(false);
                    }
                } else {
                    return Some(!is_dir);
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => return Some(false),
            Err(_) => return None,
        }
    }
    None
}

/// Verifies a strictly local directory exists without traversing any reparse points.
fn is_safe_local_dir_no_reparse(path_str: &str) -> Option<PathBuf> {
    let trimmed = path_str.trim();
    if trimmed.is_empty()
        || trimmed.contains('\0')
        || trimmed.contains('%')
        || is_unc_or_device_path(trimmed)
    {
        return None;
    }
    let drive = local_drive_letter(trimmed)?;
    let root_str = format!("{drive}:\\");
    let root_wide = to_wide_checked(&root_str).ok()?;
    // SAFETY: NUL-terminated local drive root `X:\`.
    let dtype = unsafe { GetDriveTypeW(root_wide.as_ptr()) };
    if !matches!(dtype, DRIVE_FIXED | DRIVE_REMOVABLE | DRIVE_RAMDISK) {
        return None;
    }

    let mut cur = PathBuf::from(root_str);
    for seg in trimmed[3..].split(['\\', '/']) {
        if seg.is_empty() {
            continue;
        }
        if seg == "." || seg == ".." || seg.contains(':') {
            return None;
        }
        cur.push(seg);
        let meta = fs::symlink_metadata(&cur).ok()?;
        let attrs = meta.file_attributes();
        if meta.file_type().is_symlink()
            || (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            || (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0
        {
            return None;
        }
    }
    Some(cur)
}

fn is_temp_dir_exec(extracted_exe: &str, raw_command: &str) -> bool {
    let norm_exe = extracted_exe.replace('/', "\\").to_ascii_lowercase();
    if norm_exe.contains(r"\appdata\local\temp\")
        || norm_exe.contains(r"\temp\")
        || norm_exe.ends_with(r"\temp")
    {
        return true;
    }
    let raw_lower = raw_command.replace('/', "\\").to_ascii_lowercase();
    raw_lower.contains("%temp%")
        || raw_lower.contains("%tmp%")
        || raw_lower.contains(r"\appdata\local\temp\")
}

fn exe_basename_lower(path_or_name: &str) -> String {
    let t = path_or_name.trim().trim_matches('"');
    t.rsplit(['\\', '/'])
        .next()
        .unwrap_or(t)
        .to_ascii_lowercase()
}

fn escalate_risk(current: &mut AutorunRisk, reasons: &mut Vec<String>, risk: AutorunRisk, why: &str) {
    if risk.severity_rank() < current.severity_rank() {
        *current = risk;
    }
    if !why.is_empty() && !reasons.iter().any(|r| r == why) {
        reasons.push(why.to_string());
    }
}

fn evaluate_standard_autorun(surface: &str, name: String, command: String) -> DeepAutorunEntry {
    let extracted_exe = extract_command_executable(&command);
    let target_exists = check_local_target_exists(&extracted_exe);
    let mut risk = AutorunRisk::Clean;
    let mut reasons = Vec::new();

    if is_temp_dir_exec(&extracted_exe, &command) {
        escalate_risk(&mut risk, &mut reasons, AutorunRisk::Suspicious, "temp_dir_exec");
    }
    if extracted_exe.starts_with(r"\\") || extracted_exe.starts_with("//") {
        escalate_risk(
            &mut risk,
            &mut reasons,
            AutorunRisk::Suspicious,
            "unc_remote_exec",
        );
    }
    if target_exists == Some(false) {
        escalate_risk(&mut risk, &mut reasons, AutorunRisk::Warning, "missing_binary");
    }

    DeepAutorunEntry {
        surface: surface.to_string(),
        name,
        command,
        extracted_exe,
        target_exists,
        risk,
        risk_reason: reasons.join("; "),
    }
}

fn scan_run_surface(
    entries: &mut Vec<DeepAutorunEntry>,
    root: isize,
    subkey: &str,
    access: u32,
    surface: &str,
) {
    let Some(hkey) = open_reg_key(root, subkey, access) else {
        return;
    };
    for (name, command, _) in enum_reg_string_values(hkey.0) {
        if command.trim().is_empty() {
            continue;
        }
        entries.push(evaluate_standard_autorun(surface, name, command));
    }
}

fn scan_ifeo_surface(entries: &mut Vec<DeepAutorunEntry>) {
    let Some(root_key) = open_reg_key(HKEY_LOCAL_MACHINE, IFEO_SUBKEY, KEY_READ | KEY_WOW64_64KEY)
    else {
        return;
    };
    for target_exe in enum_reg_subkey_names(root_key.0) {
        let sub_path = format!("{IFEO_SUBKEY}\\{target_exe}");
        let Some(sub_key) = open_reg_key(HKEY_LOCAL_MACHINE, &sub_path, KEY_READ | KEY_WOW64_64KEY)
        else {
            continue;
        };
        let Some((debugger_cmd, _)) = query_reg_string(sub_key.0, "Debugger") else {
            continue;
        };
        if debugger_cmd.trim().is_empty() {
            continue;
        }
        let extracted_exe = extract_command_executable(&debugger_cmd);
        let target_exists = check_local_target_exists(&extracted_exe);
        let dbg_base = exe_basename_lower(&extracted_exe);
        let tgt_base = exe_basename_lower(&target_exe);
        let is_rustwin = RUSTWIN_ALLOWED_IFEO_DEBUGGERS
            .iter()
            .any(|&allowed| allowed == dbg_base);

        let mut risk = AutorunRisk::Clean;
        let mut reasons = Vec::new();

        if is_temp_dir_exec(&extracted_exe, &debugger_cmd) {
            escalate_risk(&mut risk, &mut reasons, AutorunRisk::Suspicious, "temp_dir_exec");
        }
        if extracted_exe.starts_with(r"\\") || extracted_exe.starts_with("//") {
            escalate_risk(
                &mut risk,
                &mut reasons,
                AutorunRisk::Suspicious,
                "unc_remote_exec",
            );
        }
        if !is_rustwin {
            let high_risk_target = IFEO_HIGH_RISK_TARGETS.iter().any(|&t| t == tgt_base);
            let suspicious_dbg = IFEO_SUSPICIOUS_DEBUGGER_EXES
                .iter()
                .any(|&d| d == dbg_base);
            if high_risk_target || suspicious_dbg {
                escalate_risk(
                    &mut risk,
                    &mut reasons,
                    AutorunRisk::Suspicious,
                    "ifeo_debugger_hijack",
                );
            } else {
                escalate_risk(
                    &mut risk,
                    &mut reasons,
                    AutorunRisk::Warning,
                    "ifeo_non_rustwin_debugger",
                );
            }
        }
        if target_exists == Some(false) {
            escalate_risk(&mut risk, &mut reasons, AutorunRisk::Warning, "missing_binary");
        }

        entries.push(DeepAutorunEntry {
            surface: "IFEO\\Debugger".to_string(),
            name: target_exe,
            command: debugger_cmd,
            extracted_exe,
            target_exists,
            risk,
            risk_reason: reasons.join("; "),
        });
    }
}

fn evaluate_winlogon_value(name: &str, command: String, allowed_basenames: &[&str]) -> DeepAutorunEntry {
    let segments: Vec<&str> = command
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();

    let mut risk = AutorunRisk::Clean;
    let mut reasons = Vec::new();

    if segments.is_empty() {
        escalate_risk(
            &mut risk,
            &mut reasons,
            AutorunRisk::Warning,
            "winlogon_value_empty",
        );
        return DeepAutorunEntry {
            surface: "Winlogon".to_string(),
            name: name.to_string(),
            command,
            extracted_exe: String::new(),
            target_exists: None,
            risk,
            risk_reason: reasons.join("; "),
        };
    }

    let mut primary_exe = String::new();
    let mut primary_exists = None;
    let mut unexpected_exe: Option<(String, Option<bool>)> = None;

    for (idx, seg) in segments.iter().enumerate() {
        let exe = extract_command_executable(seg);
        let exists = check_local_target_exists(&exe);
        let base = exe_basename_lower(&exe);
        if idx == 0 {
            primary_exe = exe.clone();
            primary_exists = exists;
        }
        if is_temp_dir_exec(&exe, seg) {
            escalate_risk(&mut risk, &mut reasons, AutorunRisk::Suspicious, "temp_dir_exec");
        }
        if exe.starts_with(r"\\") || exe.starts_with("//") {
            escalate_risk(
                &mut risk,
                &mut reasons,
                AutorunRisk::Suspicious,
                "unc_remote_exec",
            );
        }
        if !allowed_basenames.iter().any(|&a| a == base) {
            let reason = if name.eq_ignore_ascii_case("Shell") {
                "winlogon_shell_hijack"
            } else {
                "winlogon_userinit_hijack"
            };
            escalate_risk(&mut risk, &mut reasons, AutorunRisk::Suspicious, reason);
            if unexpected_exe.is_none() {
                unexpected_exe = Some((exe.clone(), exists));
            }
        }
        if exists == Some(false) {
            escalate_risk(&mut risk, &mut reasons, AutorunRisk::Warning, "missing_binary");
        }
    }

    if segments.len() > 1 {
        let reason = if name.eq_ignore_ascii_case("Shell") {
            "winlogon_shell_hijack"
        } else {
            "winlogon_userinit_hijack"
        };
        escalate_risk(&mut risk, &mut reasons, AutorunRisk::Suspicious, reason);
    }

    let (extracted_exe, target_exists) = match unexpected_exe {
        Some((exe, exists)) => (exe, exists),
        None => (primary_exe, primary_exists),
    };

    DeepAutorunEntry {
        surface: "Winlogon".to_string(),
        name: name.to_string(),
        command,
        extracted_exe,
        target_exists,
        risk,
        risk_reason: reasons.join("; "),
    }
}

fn scan_winlogon_surface(entries: &mut Vec<DeepAutorunEntry>) {
    let Some(hkey) = open_reg_key(
        HKEY_LOCAL_MACHINE,
        WINLOGON_SUBKEY,
        KEY_READ | KEY_WOW64_64KEY,
    ) else {
        return;
    };
    if let Some((shell_val, _)) = query_reg_string(hkey.0, "Shell") {
        entries.push(evaluate_winlogon_value(
            "Shell",
            shell_val,
            WINLOGON_SHELL_ALLOWED,
        ));
    }
    if let Some((userinit_val, _)) = query_reg_string(hkey.0, "Userinit") {
        entries.push(evaluate_winlogon_value(
            "Userinit",
            userinit_val,
            WINLOGON_USERINIT_ALLOWED,
        ));
    }
}

fn scan_appinit_surface_view(entries: &mut Vec<DeepAutorunEntry>, access: u32, label: &str) {
    let Some(hkey) = open_reg_key(HKEY_LOCAL_MACHINE, WINDOWS_NT_SUBKEY, access) else {
        return;
    };
    let Some((dlls, _)) = query_reg_string(hkey.0, "AppInit_DLLs") else {
        return;
    };
    let trimmed = dlls.trim();
    if trimmed.is_empty() {
        return;
    }
    let load_flag = query_reg_dword(hkey.0, "LoadAppInit_DLLs").unwrap_or(0);
    let first_dll = trimmed
        .split([',', ' ', '\t'])
        .find(|s| !s.is_empty())
        .unwrap_or(trimmed);
    let extracted_exe = extract_command_executable(first_dll);
    let target_exists = check_local_target_exists(&extracted_exe);

    let mut risk = AutorunRisk::Suspicious;
    let mut reasons = vec![if load_flag != 0 {
        "appinit_dlls_active (LoadAppInit_DLLs=1)".to_string()
    } else {
        "appinit_dlls_configured (LoadAppInit_DLLs=0)".to_string()
    }];

    if is_temp_dir_exec(&extracted_exe, trimmed) {
        escalate_risk(&mut risk, &mut reasons, AutorunRisk::Suspicious, "temp_dir_exec");
    }
    if extracted_exe.starts_with(r"\\") || extracted_exe.starts_with("//") {
        escalate_risk(
            &mut risk,
            &mut reasons,
            AutorunRisk::Suspicious,
            "unc_remote_exec",
        );
    }
    if target_exists == Some(false) {
        escalate_risk(&mut risk, &mut reasons, AutorunRisk::Warning, "missing_binary");
    }

    entries.push(DeepAutorunEntry {
        surface: "AppInit_DLLs".to_string(),
        name: label.to_string(),
        command: dlls,
        extracted_exe,
        target_exists,
        risk,
        risk_reason: reasons.join("; "),
    });
}

fn scan_startup_folder(entries: &mut Vec<DeepAutorunEntry>, env_template: &str) {
    let expanded = expand_env_string(env_template);
    let Some(dir) = is_safe_local_dir_no_reparse(&expanded) else {
        return;
    };
    let Ok(rd) = fs::read_dir(&dir) else {
        return;
    };
    for item in rd.flatten() {
        let fname = item.file_name().to_string_lossy().to_string();
        if fname.eq_ignore_ascii_case("desktop.ini") {
            continue;
        }
        let Ok(ft) = item.file_type() else {
            continue;
        };
        if ft.is_dir() {
            continue;
        }
        let full_path = item.path();
        let full_str = full_path.to_string_lossy().to_string();
        let target_exists = check_local_target_exists(&full_str);
        let mut risk = AutorunRisk::Clean;
        let mut reasons = Vec::new();
        if is_temp_dir_exec(&full_str, &full_str) {
            escalate_risk(&mut risk, &mut reasons, AutorunRisk::Suspicious, "temp_dir_exec");
        }
        if target_exists == Some(false) {
            escalate_risk(&mut risk, &mut reasons, AutorunRisk::Warning, "missing_binary");
        }
        entries.push(DeepAutorunEntry {
            surface: "StartupFolder".to_string(),
            name: fname,
            command: full_str.clone(),
            extracted_exe: full_str,
            target_exists,
            risk,
            risk_reason: reasons.join("; "),
        });
    }
}

/// Scans all 7 Windows autorun persistence surfaces strictly read-only and returns findings
/// sorted with `Suspicious` first, then `Warning`, then `Clean` (alphabetically by surface & name).
pub fn scan_deep_autoruns() -> Vec<DeepAutorunEntry> {
    let mut entries = Vec::new();

    // 1. HKCU Run & RunOnce
    scan_run_surface(
        &mut entries,
        HKEY_CURRENT_USER,
        RUN_SUBKEY,
        KEY_READ | KEY_WOW64_64KEY,
        "HKCU\\Run",
    );
    scan_run_surface(
        &mut entries,
        HKEY_CURRENT_USER,
        RUN_ONCE_SUBKEY,
        KEY_READ | KEY_WOW64_64KEY,
        "HKCU\\RunOnce",
    );

    // 2. HKLM Run, RunOnce, and WOW6432Node Run
    scan_run_surface(
        &mut entries,
        HKEY_LOCAL_MACHINE,
        RUN_SUBKEY,
        KEY_READ | KEY_WOW64_64KEY,
        "HKLM\\Run",
    );
    scan_run_surface(
        &mut entries,
        HKEY_LOCAL_MACHINE,
        RUN_ONCE_SUBKEY,
        KEY_READ | KEY_WOW64_64KEY,
        "HKLM\\RunOnce",
    );
    scan_run_surface(
        &mut entries,
        HKEY_LOCAL_MACHINE,
        RUN_SUBKEY,
        KEY_READ | KEY_WOW64_32KEY,
        "HKLM\\WOW6432\\Run",
    );

    // 3. Image File Execution Options (IFEO\*\Debugger)
    scan_ifeo_surface(&mut entries);

    // 4. Winlogon (Shell & Userinit)
    scan_winlogon_surface(&mut entries);

    // 5. AppInit_DLLs & LoadAppInit_DLLs (64-bit & WOW6432 views)
    scan_appinit_surface_view(&mut entries, KEY_READ | KEY_WOW64_64KEY, "AppInit_DLLs");
    scan_appinit_surface_view(
        &mut entries,
        KEY_READ | KEY_WOW64_32KEY,
        "WOW6432\\AppInit_DLLs",
    );

    // 6 & 7. User & Common Startup folders
    scan_startup_folder(&mut entries, USER_STARTUP_ENV_TEMPLATE);
    scan_startup_folder(&mut entries, COMMON_STARTUP_ENV_TEMPLATE);

    entries.sort_by(|a, b| {
        a.risk
            .severity_rank()
            .cmp(&b.risk.severity_rank())
            .then_with(|| {
                a.surface
                    .to_ascii_lowercase()
                    .cmp(&b.surface.to_ascii_lowercase())
            })
            .then_with(|| {
                a.name
                    .to_ascii_lowercase()
                    .cmp(&b.name.to_ascii_lowercase())
            })
            .then_with(|| a.command.cmp(&b.command))
    });
    entries
}

// ---------------------------------------------------------------------------
// Part 2: User & System Environment Variables + PATH Safety Manager
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvScope {
    User,
    System,
}

impl EnvScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::System => "system",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvVarEntry {
    pub name: String,
    pub value: String,
    pub expand_sz: bool,
    pub scope: EnvScope,
}

impl EnvVarEntry {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"name\":\"{}\",\"value\":\"{}\",\"expand_sz\":{},\"scope\":\"{}\"}}",
            json_escape(&self.name),
            json_escape(&self.value),
            self.expand_sz,
            json_escape(self.scope.as_str()),
        )
    }
}

/// Enumerates User (`HKCU\Environment`) or System
/// (`HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment`) environment variables,
/// preserving raw `REG_SZ` vs `REG_EXPAND_SZ` and sorting case-insensitively by name.
pub fn list_env_vars(scope: EnvScope) -> Vec<EnvVarEntry> {
    let (root, subkey) = match scope {
        EnvScope::User => (HKEY_CURRENT_USER, HKCU_ENV_SUBKEY),
        EnvScope::System => (HKEY_LOCAL_MACHINE, HKLM_ENV_SUBKEY),
    };
    let Some(hkey) = open_reg_key(root, subkey, KEY_READ | KEY_WOW64_64KEY) else {
        return Vec::new();
    };
    let mut entries: Vec<EnvVarEntry> = enum_reg_string_values(hkey.0)
        .into_iter()
        .filter(|(name, _, _)| !name.is_empty())
        .map(|(name, value, expand_sz)| EnvVarEntry {
            name,
            value,
            expand_sz,
            scope,
        })
        .collect();

    entries.sort_by(|a, b| {
        a.name
            .to_ascii_lowercase()
            .cmp(&b.name.to_ascii_lowercase())
            .then_with(|| a.name.cmp(&b.name))
    });
    entries
}

/// Validates and trims a Windows environment variable name.
///
/// Requires 1..=255 characters after trimming and rejects `=`, `\0`, control characters,
/// and empty / whitespace-only inputs.
pub fn validate_env_var_name(name: &str) -> Result<String, String> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err("environment variable name cannot be empty or whitespace-only".into());
    }
    let char_count = trimmed.chars().count();
    let utf16_len = trimmed.encode_utf16().count();
    if char_count > 255 || utf16_len > 255 {
        return Err("environment variable name exceeds 255 characters".into());
    }
    for ch in trimmed.chars() {
        if ch == '=' || ch == '\0' || ch.is_control() {
            return Err(format!(
                "environment variable name contains invalid character U+{:04X}",
                ch as u32
            ));
        }
    }
    Ok(trimmed.to_string())
}

/// Sets a User environment variable in `HKCU\Environment` as `REG_SZ` or `REG_EXPAND_SZ`.
///
/// Validates inputs, journals the prior value fail-closed before mutating the registry, and
/// broadcasts `WM_SETTINGCHANGE("Environment")` so newly launched apps inherit the change.
pub fn set_user_env_var(name: &str, value: &str, expand_sz: bool) -> Result<String, String> {
    let clean_name = validate_env_var_name(name)?;
    if value.contains('\0') {
        return Err("environment variable value cannot contain embedded NUL".into());
    }
    if value.encode_utf16().count() > MAX_ENV_VALUE_UTF16_UNITS {
        return Err("environment variable value exceeds 32767 UTF-16 code units".into());
    }

    let wsub = to_wide_checked(HKCU_ENV_SUBKEY)?;
    let wname = to_wide_checked(&clean_name)?;
    let wval = to_wide_checked(value)?;

    let mut hkey: isize = 0;
    let mut disp = 0u32;
    // SAFETY: Strictly HKCU\Environment open/create wrapped immediately in HKeyGuard.
    let rc = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            wsub.as_ptr(),
            0,
            null(),
            0,
            KEY_READ | KEY_WRITE | KEY_WOW64_64KEY,
            null(),
            &mut hkey,
            &mut disp,
        )
    };
    if rc != ERROR_SUCCESS || hkey == 0 {
        return Err(format!(
            "RegCreateKeyExW(HKCU\\{HKCU_ENV_SUBKEY}) failed: error {rc}"
        ));
    }
    let guard = HKeyGuard(hkey);

    let prev = query_reg_string(guard.0, &clean_name)
        .map_or_else(|| VALUE_ABSENT.to_string(), |(v, _)| v);

    record_before_mutation(
        "env",
        "set_user_env",
        &clean_name,
        "HKCU_ENVIRONMENT",
        &prev,
        value,
    )?;

    let reg_type = if expand_sz { REG_EXPAND_SZ } else { REG_SZ };
    let cb_data = (wval.len() * 2) as u32;
    // SAFETY: Valid HKCU HKEY and NUL-terminated UTF-16 value buffer with exact byte count.
    let set_rc = unsafe {
        RegSetValueExW(
            guard.0,
            wname.as_ptr(),
            0,
            reg_type,
            wval.as_ptr().cast::<u8>(),
            cb_data,
        )
    };
    if set_rc != ERROR_SUCCESS {
        return Err(format!(
            "RegSetValueExW(HKCU\\{HKCU_ENV_SUBKEY}\\{clean_name}) failed: error {set_rc}"
        ));
    }

    drop(guard);
    broadcast_environment_change();

    let kind_label = if expand_sz { "REG_EXPAND_SZ" } else { "REG_SZ" };
    Ok(format!(
        "Set HKCU\\{HKCU_ENV_SUBKEY}\\{clean_name} ({kind_label})"
    ))
}

/// Deletes a User environment variable from `HKCU\Environment` with fail-closed journaling.
///
/// Refuses deleting `Path`/`PATH` (case-insensitive) to prevent accidental `PATH` destruction.
pub fn delete_user_env_var(name: &str) -> Result<String, String> {
    let clean_name = validate_env_var_name(name)?;
    if clean_name.eq_ignore_ascii_case("PATH") {
        return Err(
            "refusing to delete user PATH variable; edit or clean PATH entries instead".into(),
        );
    }

    let Some(guard) = open_reg_key(
        HKEY_CURRENT_USER,
        HKCU_ENV_SUBKEY,
        KEY_READ | KEY_WRITE | KEY_WOW64_64KEY,
    ) else {
        return Err(format!(
            "RegOpenKeyExW(HKCU\\{HKCU_ENV_SUBKEY}) failed or key does not exist"
        ));
    };

    let Some((prev, _)) = query_reg_string(guard.0, &clean_name) else {
        return Err(format!(
            "user environment variable '{clean_name}' does not exist"
        ));
    };

    record_before_mutation(
        "env",
        "delete_user_env",
        &clean_name,
        "HKCU_ENVIRONMENT",
        &prev,
        VALUE_ABSENT,
    )?;

    let wname = to_wide_checked(&clean_name)?;
    // SAFETY: Valid HKCU\Environment HKEY and NUL-terminated UTF-16 value name.
    let del_rc = unsafe { RegDeleteValueW(guard.0, wname.as_ptr()) };
    if del_rc == ERROR_FILE_NOT_FOUND {
        return Err(format!(
            "user environment variable '{clean_name}' does not exist"
        ));
    }
    if del_rc != ERROR_SUCCESS {
        return Err(format!(
            "RegDeleteValueW(HKCU\\{HKCU_ENV_SUBKEY}\\{clean_name}) failed: error {del_rc}"
        ));
    }

    drop(guard);
    broadcast_environment_change();

    Ok(format!("Deleted HKCU\\{HKCU_ENV_SUBKEY}\\{clean_name}"))
}

// ---------------------------------------------------------------------------
// Part 3: Zero-VRAM Screen Color Picker / Eyedropper & Pixel Ruler Core
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SampledColor {
    pub x: i32,
    pub y: i32,
    pub r: u8,
    pub g: u8,
    pub b: u8,
}

impl SampledColor {
    /// Uppercase `#RRGGBB` hex string.
    pub fn hex(&self) -> String {
        format!("#{:02X}{:02X}{:02X}", self.r, self.g, self.b)
    }

    /// CSS `rgb(R, G, B)` string.
    pub fn rgb_css(&self) -> String {
        format!("rgb({}, {}, {})", self.r, self.g, self.b)
    }

    /// CSS `hsl(H, S%, L%)` string.
    pub fn hsl_css(&self) -> String {
        let r = f64::from(self.r) / 255.0;
        let g = f64::from(self.g) / 255.0;
        let b = f64::from(self.b) / 255.0;

        let max = r.max(g).max(b);
        let min = r.min(g).min(b);
        let delta = max - min;
        let l = (max + min) * 0.5;

        let (h, s) = if self.r == self.g && self.g == self.b {
            (0.0, 0.0)
        } else {
            let sat = if l > 0.5 {
                delta / (2.0 - max - min)
            } else {
                delta / (max + min)
            };
            let h_raw = if self.r >= self.g && self.r >= self.b {
                ((g - b) / delta) + if g < b { 6.0 } else { 0.0 }
            } else if self.g >= self.r && self.g >= self.b {
                ((b - r) / delta) + 2.0
            } else {
                ((r - g) / delta) + 4.0
            };
            (h_raw * 60.0, sat)
        };

        let h_deg = (h.round() as i32).rem_euclid(360);
        let s_pct = (s * 100.0).round().clamp(0.0, 100.0) as u32;
        let l_pct = (l * 100.0).round().clamp(0.0, 100.0) as u32;
        format!("hsl({h_deg}, {s_pct}%, {l_pct}%)")
    }

    /// Win32 `COLORREF` (`0x00BBGGRR`) uppercase hex literal.
    pub fn colorref_hex(&self) -> String {
        format!("0x00{:02X}{:02X}{:02X}", self.b, self.g, self.r)
    }

    /// WCAG 2.1 relative luminance (`0.0..=1.0`) via sRGB linearization.
    pub fn relative_luminance(&self) -> f64 {
        fn linearize(channel: u8) -> f64 {
            let s = f64::from(channel) / 255.0;
            if s <= 0.04045 {
                s / 12.92
            } else {
                ((s + 0.055) / 1.055).powf(2.4)
            }
        }
        0.2126 * linearize(self.r) + 0.7152 * linearize(self.g) + 0.0722 * linearize(self.b)
    }

    /// WCAG 2.1 contrast ratio (`1.0..=21.0`) between `self` and `other`.
    pub fn contrast_ratio(&self, other: SampledColor) -> f64 {
        let l1 = self.relative_luminance();
        let l2 = other.relative_luminance();
        let (lighter, darker) = if l1 >= l2 { (l1, l2) } else { (l2, l1) };
        (lighter + 0.05) / (darker + 0.05)
    }

    pub fn to_json(&self) -> String {
        sampled_color_to_json(self)
    }
}

/// Samples a single desktop screen pixel at virtual screen coordinates `(x, y)` using
/// zero-VRAM GDI (`GetDC(0)` + `GetPixel`) with RAII `ReleaseDC(0, hdc)` cleanup.
pub fn sample_screen_pixel(x: i32, y: i32) -> Result<SampledColor, String> {
    // SAFETY: GetDC(0) acquires the entire virtual desktop DC; released via ScreenDcGuard.
    let hdc = unsafe { GetDC(0) };
    if hdc == 0 {
        return Err("GetDC(0) failed to acquire screen device context".into());
    }
    let dc_guard = ScreenDcGuard(hdc);
    // SAFETY: Valid screen HDC acquired above.
    let cref = unsafe { GetPixel(dc_guard.0, x, y) };
    if cref == CLR_INVALID {
        return Err(format!(
            "GetPixel({x}, {y}) returned CLR_INVALID (outside desktop bounds or protected surface)"
        ));
    }
    let r = (cref & 0xFF) as u8;
    let g = ((cref >> 8) & 0xFF) as u8;
    let b = ((cref >> 16) & 0xFF) as u8;
    Ok(SampledColor { x, y, r, g, b })
}

/// Samples the live pixel color directly beneath the current Win32 mouse cursor (`GetCursorPos`).
pub fn sample_cursor_color() -> Result<SampledColor, String> {
    let mut pt = Point::default();
    // SAFETY: Writable stack `POINT` struct.
    let ok = unsafe { GetCursorPos(&mut pt) };
    if ok == 0 {
        return Err("GetCursorPos failed".into());
    }
    sample_screen_pixel(pt.x, pt.y)
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PixelMeasurement {
    pub dx: i32,
    pub dy: i32,
    pub distance_px: f64,
    pub width_px: u32,
    pub height_px: u32,
}

impl PixelMeasurement {
    pub fn to_json(&self) -> String {
        let dist = if self.distance_px.is_finite() {
            self.distance_px
        } else {
            0.0
        };
        format!(
            "{{\"dx\":{},\"dy\":{},\"distance_px\":{dist:.4},\"width_px\":{},\"height_px\":{}}}",
            self.dx, self.dy, self.width_px, self.height_px
        )
    }
}

/// Computes signed pixel deltas, bounding box dimensions, and Euclidean distance between two points.
pub fn measure_pixel_distance(p1: (i32, i32), p2: (i32, i32)) -> PixelMeasurement {
    let dx64 = i64::from(p2.0) - i64::from(p1.0);
    let dy64 = i64::from(p2.1) - i64::from(p1.1);
    let dx = dx64.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32;
    let dy = dy64.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32;
    let width_px = dx64.unsigned_abs().min(u64::from(u32::MAX)) as u32;
    let height_px = dy64.unsigned_abs().min(u64::from(u32::MAX)) as u32;
    let distance_px = (dx64 as f64).hypot(dy64 as f64);
    PixelMeasurement {
        dx,
        dy,
        distance_px,
        width_px,
        height_px,
    }
}

// ---------------------------------------------------------------------------
// Hand-Written JSON Formatters (RFC 8259 compliant, 0 external crates)
// ---------------------------------------------------------------------------

/// Serializes a slice of [`DeepAutorunEntry`] items into a JSON array string.
pub fn autoruns_to_json(entries: &[DeepAutorunEntry]) -> String {
    let mut out = String::with_capacity(entries.len() * 192 + 2);
    out.push('[');
    for (idx, entry) in entries.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&entry.to_json());
    }
    out.push(']');
    out
}

/// Serializes a slice of [`EnvVarEntry`] items into a JSON array string.
pub fn env_vars_to_json(entries: &[EnvVarEntry]) -> String {
    let mut out = String::with_capacity(entries.len() * 128 + 2);
    out.push('[');
    for (idx, entry) in entries.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&entry.to_json());
    }
    out.push(']');
    out
}

/// Serializes a [`SampledColor`] into a JSON object including HEX, RGB, HSL, `COLORREF`,
/// WCAG 2.1 relative luminance, and contrast ratios against black and white.
pub fn sampled_color_to_json(color: &SampledColor) -> String {
    let black = SampledColor {
        x: 0,
        y: 0,
        r: 0,
        g: 0,
        b: 0,
    };
    let white = SampledColor {
        x: 0,
        y: 0,
        r: 255,
        g: 255,
        b: 255,
    };
    let lum = color.relative_luminance();
    let lum_safe = if lum.is_finite() { lum } else { 0.0 };
    let c_black = color.contrast_ratio(black);
    let c_white = color.contrast_ratio(white);
    let cb_safe = if c_black.is_finite() { c_black } else { 1.0 };
    let cw_safe = if c_white.is_finite() { c_white } else { 1.0 };

    let mut out = String::with_capacity(224);
    let _ = write!(
        out,
        "{{\"x\":{},\"y\":{},\"r\":{},\"g\":{},\"b\":{},\"hex\":\"{}\",\"rgb\":\"{}\",\"hsl\":\"{}\",\"colorref\":\"{}\",\"relative_luminance\":{lum_safe:.6},\"contrast_vs_black\":{cb_safe:.2},\"contrast_vs_white\":{cw_safe:.2}}}",
        color.x,
        color.y,
        color.r,
        color.g,
        color.b,
        json_escape(&color.hex()),
        json_escape(&color.rgb_css()),
        json_escape(&color.hsl_css()),
        json_escape(&color.colorref_hex()),
    );
    out
}

// ---------------------------------------------------------------------------
// Unit & Live Smoke Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_command_executable_handles_quotes_args_spaces_and_env() {
        assert_eq!(
            extract_command_executable(r#""C:\Program Files\Acme App\helper.exe" --minimized /s"#),
            r"C:\Program Files\Acme App\helper.exe"
        );
        assert_eq!(
            extract_command_executable(r"C:\Windows\System32\foo.exe /s -q"),
            r"C:\Windows\System32\foo.exe"
        );
        assert_eq!(
            extract_command_executable(r"C:\Program Files\Vendor Suite\my tool.exe --tray"),
            r"C:\Program Files\Vendor Suite\my tool.exe"
        );
        assert_eq!(
            extract_command_executable(r"C:\Windows\System32\cmd.exe /c C:\Other\bar.exe"),
            r"C:\Windows\System32\cmd.exe"
        );
        assert_eq!(
            extract_command_executable(r"C:\Windows\system32\userinit.exe,"),
            r"C:\Windows\system32\userinit.exe"
        );
        assert_eq!(extract_command_executable("explorer.exe"), "explorer.exe");
        assert_eq!(extract_command_executable("   "), "");

        // Live Win32 ExpandEnvironmentStringsW expansion on %SystemRoot%.
        let expanded = extract_command_executable(r"%SystemRoot%\System32\cmd.exe /k");
        assert!(
            !expanded.contains('%') && expanded.to_ascii_lowercase().ends_with(r"\system32\cmd.exe"),
            "expected expanded SystemRoot cmd.exe path, got: {expanded}"
        );
        assert_eq!(check_local_target_exists(&expanded), Some(true));

        // Never probe UNC, device, or relative paths (zero SMB/NTLM leak).
        assert_eq!(check_local_target_exists(r"\\fileserver\share\app.exe"), None);
        assert_eq!(check_local_target_exists(r"\\.\PhysicalDrive0"), None);
        assert_eq!(check_local_target_exists(r"\??\C:\Windows\System32\cmd.exe"), None);
        assert_eq!(check_local_target_exists("explorer.exe"), None);
        assert_eq!(
            check_local_target_exists(r"%SystemRoot%\System32\cmd.exe"),
            None
        );

        // Missing binary & Temp-dir execution heuristics.
        let temp_entry = evaluate_standard_autorun(
            "HKCU\\Run",
            "SuspiciousTemp".into(),
            r"C:\Users\Example\AppData\Local\Temp\dropper_nonexistent_9f8a.exe --silent".into(),
        );
        assert_eq!(temp_entry.risk, AutorunRisk::Suspicious);
        assert!(temp_entry.risk_reason.contains("temp_dir_exec"));

        let hijack = evaluate_winlogon_value(
            "Shell",
            "explorer.exe, C:\\Temp\\evil_nonexistent.exe".into(),
            WINLOGON_SHELL_ALLOWED,
        );
        assert_eq!(hijack.risk, AutorunRisk::Suspicious);
        assert!(hijack.risk_reason.contains("winlogon_shell_hijack"));
        assert!(hijack.risk_reason.contains("temp_dir_exec"));

        let clean_shell =
            evaluate_winlogon_value("Shell", "explorer.exe".into(), WINLOGON_SHELL_ALLOWED);
        assert_eq!(clean_shell.risk, AutorunRisk::Clean);
    }

    #[test]
    fn sampled_color_formats_wcag_contrast_and_pixel_ruler() {
        let black = SampledColor {
            x: 0,
            y: 0,
            r: 0,
            g: 0,
            b: 0,
        };
        let white = SampledColor {
            x: 10,
            y: 20,
            r: 255,
            g: 255,
            b: 255,
        };
        let accent = SampledColor {
            x: 42,
            y: 99,
            r: 0x12,
            g: 0x34,
            b: 0x56,
        };
        let pure_red = SampledColor {
            x: 1,
            y: 2,
            r: 255,
            g: 0,
            b: 0,
        };
        let pure_green = SampledColor {
            x: 1,
            y: 2,
            r: 0,
            g: 255,
            b: 0,
        };
        let pure_blue = SampledColor {
            x: 1,
            y: 2,
            r: 0,
            g: 0,
            b: 255,
        };

        assert_eq!(black.hex(), "#000000");
        assert_eq!(white.hex(), "#FFFFFF");
        assert_eq!(accent.hex(), "#123456");
        assert_eq!(accent.rgb_css(), "rgb(18, 52, 86)");
        assert_eq!(accent.colorref_hex(), "0x00563412");

        assert_eq!(black.hsl_css(), "hsl(0, 0%, 0%)");
        assert_eq!(white.hsl_css(), "hsl(0, 0%, 100%)");
        assert_eq!(pure_red.hsl_css(), "hsl(0, 100%, 50%)");
        assert_eq!(pure_green.hsl_css(), "hsl(120, 100%, 50%)");
        assert_eq!(pure_blue.hsl_css(), "hsl(240, 100%, 50%)");

        assert!((black.relative_luminance() - 0.0).abs() < 1e-12);
        assert!((white.relative_luminance() - 1.0).abs() < 1e-12);
        assert!((black.contrast_ratio(white) - 21.0).abs() < 1e-9);
        assert!((white.contrast_ratio(black) - 21.0).abs() < 1e-9);
        assert!((accent.contrast_ratio(accent) - 1.0).abs() < 1e-12);

        let m = measure_pixel_distance((0, 0), (3, 4));
        assert_eq!(m.dx, 3);
        assert_eq!(m.dy, 4);
        assert_eq!(m.width_px, 3);
        assert_eq!(m.height_px, 4);
        assert!((m.distance_px - 5.0).abs() < 1e-12);

        let m_rev = measure_pixel_distance((10, 20), (7, 16));
        assert_eq!(m_rev.dx, -3);
        assert_eq!(m_rev.dy, -4);
        assert_eq!(m_rev.width_px, 3);
        assert_eq!(m_rev.height_px, 4);
        assert!((m_rev.distance_px - 5.0).abs() < 1e-12);

        let color_json = sampled_color_to_json(&accent);
        assert!(color_json.contains("\"hex\":\"#123456\""));
        assert!(color_json.contains("\"colorref\":\"0x00563412\""));
    }

    #[test]
    fn env_var_validation_and_path_delete_guard() {
        assert_eq!(validate_env_var_name("  MY_VAR_1  ").unwrap(), "MY_VAR_1");
        assert_eq!(
            validate_env_var_name("ProgramFiles(x86)").unwrap(),
            "ProgramFiles(x86)"
        );
        assert!(validate_env_var_name("").is_err());
        assert!(validate_env_var_name("   \t ").is_err());
        assert!(validate_env_var_name("BAD=NAME").is_err());
        assert!(validate_env_var_name("BAD\0NAME").is_err());
        assert!(validate_env_var_name("BAD\nNAME").is_err());
        assert!(validate_env_var_name(&"A".repeat(256)).is_err());
        assert!(validate_env_var_name(&"A".repeat(255)).is_ok());

        // Safety guard: deleting PATH/Path must ALWAYS be refused before touching registry/journal.
        assert!(delete_user_env_var("PATH").is_err());
        assert!(delete_user_env_var("Path").is_err());
        assert!(delete_user_env_var("  path  ").is_err());

        // Invalid names / NUL values must fail before touching registry/journal.
        assert!(set_user_env_var("BAD=NAME", "ok", false).is_err());
        assert!(set_user_env_var("VALID_NAME", "bad\0value", false).is_err());
    }

    #[test]
    fn live_smoke_autoruns_env_vars_and_cursor_color() {
        // 1. Live deep 7-surface autoruns scan + sorting invariant + JSON formatting.
        let autoruns = scan_deep_autoruns();
        assert!(
            !autoruns.is_empty(),
            "expected at least Winlogon/Run autoruns entries on Windows"
        );
        assert!(
            autoruns.iter().any(|e| e.surface == "Winlogon"),
            "expected Winlogon surface in deep autoruns scan"
        );
        for pair in autoruns.windows(2) {
            let lhs = (
                pair[0].risk.severity_rank(),
                pair[0].surface.to_ascii_lowercase(),
                pair[0].name.to_ascii_lowercase(),
            );
            let rhs = (
                pair[1].risk.severity_rank(),
                pair[1].surface.to_ascii_lowercase(),
                pair[1].name.to_ascii_lowercase(),
            );
            assert!(
                lhs <= rhs,
                "autoruns not sorted properly: {:?} before {:?}",
                pair[0],
                pair[1]
            );
        }
        let autoruns_json = autoruns_to_json(&autoruns);
        assert!(autoruns_json.starts_with('[') && autoruns_json.ends_with(']'));

        // 2. Live User & System environment variable listings + case-insensitive sort invariant.
        let user_vars = list_env_vars(EnvScope::User);
        let sys_vars = list_env_vars(EnvScope::System);
        assert!(
            !sys_vars.is_empty(),
            "expected non-empty HKLM system environment variables"
        );
        assert!(
            sys_vars
                .iter()
                .any(|v| v.name.eq_ignore_ascii_case("Path") || v.name.eq_ignore_ascii_case("ComSpec")),
            "expected Path or ComSpec in HKLM system env vars"
        );
        for list in [&user_vars, &sys_vars] {
            for pair in list.windows(2) {
                assert!(
                    pair[0].name.to_ascii_lowercase() <= pair[1].name.to_ascii_lowercase(),
                    "env vars not sorted case-insensitively: {} > {}",
                    pair[0].name,
                    pair[1].name
                );
            }
        }
        let env_json = env_vars_to_json(&sys_vars);
        assert!(env_json.starts_with('[') && env_json.ends_with(']'));

        // 3. Live zero-VRAM cursor color sample.
        let color = sample_cursor_color().expect("sample_cursor_color should succeed on desktop");
        assert_eq!(color.hex().len(), 7);
        assert!(color.hex().starts_with('#'));
        assert!(color.rgb_css().starts_with("rgb("));
        assert!(color.hsl_css().starts_with("hsl("));
        assert_eq!(color.colorref_hex().len(), 10);
        let c_json = sampled_color_to_json(&color);
        assert!(c_json.starts_with('{') && c_json.ends_with('}'));
    }
}
