//! Reversible HKCU VRAM Policy Engine:
//! 1. Per-App DXGI/D3D11 `ForceWARP=1` Offload (`HKCU\Software\Microsoft\Direct3D\ApplicationN`),
//!    tagged `RustWinManaged = 1` FIRST before writing `Name`/`D3DBehaviors` so non-RustWin
//!    entries are strictly preserved across case-insensitive keys and partial failures.
//! 2. DWM Compositor Diet (`EnableTransparency=0`, `AlwaysHibernateThumbnails=0`, `EnableAeroPeek=0`,
//!    `DisablePreviewDesktop=1`, `MinAnimate="0"`).
//! 3. Chromium / Brave / Chrome / Edge official HKCU Group Policies (`HighEfficiencyModeEnabled=1`,
//!    `BackgroundModeEnabled=0`, and `HardwareAccelerationModeEnabled=0` strictly in `compute` mode).
//! 4. `HKCU\Environment` software offload vars (`WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS`, `RUSTYFILES_RENDERER`),
//!    preserving `REG_EXPAND_SZ` type losslessly in snapshots.
//! 5. Fail-closed immutable pre-apply snapshot (`rustwin-vram-snapshot.tsv`) & lossless atomic rollback.
//!
//! Pure Win32 `advapi32.dll` registry FFI (zero `reg.exe` subprocesses, strictly HKCU-only).

use std::collections::{HashMap, HashSet};
use std::ffi::{OsStr, c_void};
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use crate::{
    COMPUTE_WARP_EXTRA_APPS, VramProfile, active_lean_warp_shell_apps, data_dir,
    exe_basename_lower, is_warp_forbidden,
};
#[cfg(test)]
use crate::{LEAN_WARP_SHELL_APPS, LEAN_WARP_SHELL_APPS_WIN10};

// Win64 sign-extended HKEY_CURRENT_USER = (HKEY)(ULONG_PTR)((LONG)0x80000001)
const HKEY_CURRENT_USER: isize = -2147483647i32 as isize;
const KEY_READ: u32 = 0x0002_0019;
const KEY_WRITE: u32 = 0x0002_0006;
const REG_SZ: u32 = 1;
const REG_EXPAND_SZ: u32 = 2;
const REG_DWORD: u32 = 4;
const ERROR_SUCCESS: u32 = 0;
const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_NO_MORE_ITEMS: u32 = 259;

const HWND_BROADCAST: isize = 0xFFFF;
const WM_SETTINGCHANGE: u32 = 0x001A;
const SMTO_ABORTIFHUNG: u32 = 0x0002;

const DIRECT3D_SUBKEY: &str = r"Software\Microsoft\Direct3D";
const RUSTWIN_MANAGED_VAL: &str = "RustWinManaged";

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
    fn RegDeleteKeyW(hKey: isize, lpSubKey: *const u16) -> u32;
    fn RegDeleteTreeW(hKey: isize, lpSubKey: *const u16) -> u32;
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
    fn RegQueryInfoKeyW(
        hKey: isize,
        lpClass: *mut u16,
        lpcchClass: *mut u32,
        lpReserved: *mut u32,
        lpcSubKeys: *mut u32,
        lpcbMaxSubKeyLen: *mut u32,
        lpcbMaxClassLen: *mut u32,
        lpcValues: *mut u32,
        lpcbMaxValueNameLen: *mut u32,
        lpcbMaxValueLen: *mut u32,
        lpcbSecurityDescriptor: *mut u32,
        lpftLastWriteTime: *mut u64,
    ) -> u32;
    fn RegCloseKey(hKey: isize) -> u32;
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
}

struct HKeyGuard(isize);
impl Drop for HKeyGuard {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: Valid HKEY handle opened/created by RegOpenKeyExW / RegCreateKeyExW.
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }
}

/// Converts UTF-8 string to null-terminated UTF-16, rejecting embedded NUL (`\0`) bytes.
fn to_wide_checked(s: &str) -> Result<Vec<u16>, String> {
    if s.contains('\0') {
        return Err("registry string contains embedded NUL byte".into());
    }
    Ok(OsStr::new(s).encode_wide().chain(Some(0)).collect())
}

fn open_hkcu(subkey: &str, access: u32) -> Option<HKeyGuard> {
    let w = to_wide_checked(subkey).ok()?;
    let mut h: isize = 0;
    // SAFETY: Strictly restricted to HKEY_CURRENT_USER; wrapped immediately in HKeyGuard.
    let rc = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, w.as_ptr(), 0, access, &mut h) };
    (rc == ERROR_SUCCESS && h != 0).then_some(HKeyGuard(h))
}

fn create_hkcu(subkey: &str) -> Result<HKeyGuard, String> {
    if subkey.is_empty() {
        return Err("refused empty HKCU subkey".into());
    }
    let w = to_wide_checked(subkey)?;
    let mut h: isize = 0;
    let mut disp = 0u32;
    // SAFETY: Strictly restricted to HKEY_CURRENT_USER; wrapped immediately in HKeyGuard.
    let rc = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            w.as_ptr(),
            0,
            std::ptr::null(),
            0,
            KEY_WRITE | KEY_READ,
            std::ptr::null(),
            &mut h,
            &mut disp,
        )
    };
    if rc == ERROR_SUCCESS && h != 0 {
        Ok(HKeyGuard(h))
    } else {
        Err(format!("RegCreateKeyExW(HKCU\\{subkey}) failed with code {rc}"))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegVal {
    Dword(u32),
    Sz(String),
    ExpandSz(String),
}

#[derive(Debug, Clone, Copy)]
enum ConstRegVal {
    Dword(u32),
    Sz(&'static str),
}

impl ConstRegVal {
    fn to_owned(self) -> RegVal {
        match self {
            Self::Dword(v) => RegVal::Dword(v),
            Self::Sz(s) => RegVal::Sz(s.to_string()),
        }
    }
}

pub fn hkcu_query(subkey: &str, value_name: &str) -> Option<RegVal> {
    let h = open_hkcu(subkey, KEY_READ)?;
    let wname = to_wide_checked(value_name).ok()?;
    let mut kind = 0u32;
    let mut size = 0u32;
    // SAFETY: Size query with null data buffer on valid HKCU handle.
    let rc = unsafe {
        RegQueryValueExW(
            h.0,
            wname.as_ptr(),
            std::ptr::null_mut(),
            &mut kind,
            std::ptr::null_mut(),
            &mut size,
        )
    };
    if rc != ERROR_SUCCESS || size > 64 * 1024 {
        return None;
    }
    if kind == REG_DWORD && size == 4 {
        let mut val = 0u32;
        let mut kind2 = 0u32;
        let mut sz = 4u32;
        // SAFETY: Valid handle, 4-byte stack output buffer, and type/size re-verified after call.
        let rc2 = unsafe {
            RegQueryValueExW(
                h.0,
                wname.as_ptr(),
                std::ptr::null_mut(),
                &mut kind2,
                (&raw mut val).cast::<u8>(),
                &mut sz,
            )
        };
        return (rc2 == ERROR_SUCCESS && kind2 == REG_DWORD && sz == 4).then_some(RegVal::Dword(val));
    }
    if kind == REG_SZ || kind == REG_EXPAND_SZ {
        let u16_len = (size as usize).div_ceil(2);
        let mut buf = vec![0u16; u16_len.max(1)];
        let mut kind2 = 0u32;
        let mut sz = (buf.len() * 2) as u32;
        // SAFETY: Valid handle, properly aligned UTF-16 buffer, and type/size re-verified after call.
        let rc2 = unsafe {
            RegQueryValueExW(
                h.0,
                wname.as_ptr(),
                std::ptr::null_mut(),
                &mut kind2,
                buf.as_mut_ptr().cast::<u8>(),
                &mut sz,
            )
        };
        if rc2 != ERROR_SUCCESS || (kind2 != REG_SZ && kind2 != REG_EXPAND_SZ) {
            return None;
        }
        let chars = (sz as usize / 2).min(buf.len());
        let nul = buf[..chars].iter().position(|&c| c == 0).unwrap_or(chars);
        let text = String::from_utf16_lossy(&buf[..nul]);
        return Some(if kind2 == REG_EXPAND_SZ {
            RegVal::ExpandSz(text)
        } else {
            RegVal::Sz(text)
        });
    }
    None
}

fn hkcu_set(subkey: &str, value_name: &str, val: &RegVal) -> Result<(), String> {
    let h = create_hkcu(subkey)?;
    let wname = to_wide_checked(value_name)?;
    let rc = match val {
        RegVal::Dword(v) => {
            // SAFETY: Valid HKCU handle and 4-byte u32 payload.
            unsafe {
                RegSetValueExW(h.0, wname.as_ptr(), 0, REG_DWORD, (&raw const *v).cast::<u8>(), 4)
            }
        }
        RegVal::Sz(s) => {
            let wide = to_wide_checked(s)?;
            // SAFETY: Valid HKCU handle and null-terminated UTF-16 payload.
            unsafe {
                RegSetValueExW(
                    h.0,
                    wname.as_ptr(),
                    0,
                    REG_SZ,
                    wide.as_ptr().cast::<u8>(),
                    (wide.len() * 2) as u32,
                )
            }
        }
        RegVal::ExpandSz(s) => {
            let wide = to_wide_checked(s)?;
            // SAFETY: Valid HKCU handle and null-terminated UTF-16 REG_EXPAND_SZ payload.
            unsafe {
                RegSetValueExW(
                    h.0,
                    wname.as_ptr(),
                    0,
                    REG_EXPAND_SZ,
                    wide.as_ptr().cast::<u8>(),
                    (wide.len() * 2) as u32,
                )
            }
        }
    };
    if rc == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(format!("RegSetValueExW(HKCU\\{subkey}\\{value_name}) failed: {rc}"))
    }
}

fn hkcu_delete_value(subkey: &str, value_name: &str) -> Result<(), String> {
    let Some(h) = open_hkcu(subkey, KEY_WRITE) else {
        return Ok(());
    };
    let wname = to_wide_checked(value_name)?;
    // SAFETY: Valid HKCU handle and null-terminated UTF-16 value name.
    let rc = unsafe { RegDeleteValueW(h.0, wname.as_ptr()) };
    if rc == ERROR_SUCCESS || rc == ERROR_FILE_NOT_FOUND {
        Ok(())
    } else {
        Err(format!("RegDeleteValueW(HKCU\\{subkey}\\{value_name}) failed: {rc}"))
    }
}

/// Strictly guarded subtree deletion: ONLY permitted for Direct3D child subkeys (`Software\Microsoft\Direct3D\*`),
/// never empty string or root HKCU keys.
fn hkcu_delete_direct3d_child_tree(subkey: &str) -> Result<(), String> {
    let prefix = format!(r"{DIRECT3D_SUBKEY}\");
    if !subkey.starts_with(&prefix) || subkey.len() <= prefix.len() {
        return Err(format!("refused unsafe RegDeleteTreeW target: '{subkey}'"));
    }
    let w = to_wide_checked(subkey)?;
    // SAFETY: Verified non-empty child strictly under HKCU\Software\Microsoft\Direct3D\.
    let rc = unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, w.as_ptr()) };
    if rc == ERROR_SUCCESS || rc == ERROR_FILE_NOT_FOUND {
        Ok(())
    } else {
        Err(format!("RegDeleteTreeW(HKCU\\{subkey}) failed: {rc}"))
    }
}

/// Removes `HKCU\Software\Microsoft\Direct3D` ONLY if it has zero subkeys AND zero values
/// (so user-owned values directly under `Direct3D` are never destroyed).
fn remove_direct3d_parent_if_completely_empty() {
    let Some(h) = open_hkcu(DIRECT3D_SUBKEY, KEY_READ) else {
        return;
    };
    let mut subkeys = 1u32;
    let mut values = 1u32;
    // SAFETY: Valid HKCU handle and stack output pointers for counts.
    let rc = unsafe {
        RegQueryInfoKeyW(
            h.0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut subkeys,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut values,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    drop(h);
    if rc == ERROR_SUCCESS && subkeys == 0 && values == 0
        && let Ok(w) = to_wide_checked(DIRECT3D_SUBKEY)
    {
        // SAFETY: Non-recursive RegDeleteKeyW on verified empty Direct3D key.
        unsafe {
            let _ = RegDeleteKeyW(HKEY_CURRENT_USER, w.as_ptr());
        }
    }
}

fn hkcu_enum_subkeys(subkey: &str) -> Vec<String> {
    let Some(h) = open_hkcu(subkey, KEY_READ) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for idx in 0u32..512 {
        let mut name_buf = [0u16; 256];
        let mut name_len = name_buf.len() as u32;
        // SAFETY: Valid HKEY and writable UTF-16 buffer.
        let rc = unsafe {
            RegEnumKeyExW(
                h.0,
                idx,
                name_buf.as_mut_ptr(),
                &mut name_len,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if rc == ERROR_NO_MORE_ITEMS {
            break;
        }
        if rc == ERROR_SUCCESS {
            let clamped = (name_len as usize).min(name_buf.len());
            out.push(String::from_utf16_lossy(&name_buf[..clamped]));
        }
    }
    out
}

fn broadcast_setting_change(section: &str) {
    let Ok(w) = to_wide_checked(section) else {
        return;
    };
    let mut res = 0usize;
    // SAFETY: Standard Win32 broadcast with 400ms abort-if-hung timeout so it can never deadlock.
    unsafe {
        let _ = SendMessageTimeoutW(
            HWND_BROADCAST,
            WM_SETTINGCHANGE,
            0,
            w.as_ptr() as isize,
            SMTO_ABORTIFHUNG,
            400,
            &mut res,
        );
    }
}

fn parse_application_index_ci(subkey_name: &str) -> Option<usize> {
    let lower = subkey_name.to_ascii_lowercase();
    let num = lower.strip_prefix("application")?;
    num.parse::<usize>().ok()
}

/// Entry stored under `HKCU\Software\Microsoft\Direct3D\ApplicationN`.
#[derive(Debug, Clone)]
pub struct WarpAppEntry {
    pub subkey: String,
    pub exe: String,
    pub behaviors: String,
    pub rustwin_managed: bool,
}

/// Lists all `ApplicationN` ForceWARP entries currently registered under `HKCU\Software\Microsoft\Direct3D`.
pub fn list_warp_apps() -> Vec<WarpAppEntry> {
    let mut subkeys = hkcu_enum_subkeys(DIRECT3D_SUBKEY);
    subkeys.sort_by_key(|s| parse_application_index_ci(s).unwrap_or(usize::MAX));
    let mut entries = Vec::new();
    for sub in subkeys {
        if parse_application_index_ci(&sub).is_none() {
            continue;
        }
        let full = format!(r"{DIRECT3D_SUBKEY}\{sub}");
        let exe = match hkcu_query(&full, "Name") {
            Some(RegVal::Sz(s)) => s,
            _ => continue,
        };
        let behaviors = match hkcu_query(&full, "D3DBehaviors") {
            Some(RegVal::Sz(s)) => s,
            _ => String::new(),
        };
        let rustwin_managed = matches!(
            hkcu_query(&full, RUSTWIN_MANAGED_VAL),
            Some(RegVal::Dword(1))
        );
        entries.push(WarpAppEntry {
            subkey: sub,
            exe,
            behaviors,
            rustwin_managed,
        });
    }
    entries
}

/// Replaces all RustWin-managed `Direct3D\ApplicationN` entries with `apps`, strictly preserving
/// EVERY non-RustWin subkey (case-insensitively, even if lacking `"Name"`) and writing
/// `RustWinManaged=1` FIRST so partial failures remain cleanly roll-backable.
pub fn sync_managed_warp_apps(apps: &[&str]) -> Result<usize, String> {
    let mut cleaned: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for &raw in apps {
        if is_warp_forbidden(raw) {
            return Err(format!(
                "refused ForceWARP for protected/forbidden executable: '{raw}'"
            ));
        }
        let trimmed = raw.trim();
        let lower = exe_basename_lower(trimmed);
        if seen.insert(lower) {
            cleaned.push(trimmed.to_string());
        }
    }

    // Walk ALL raw subkeys under Direct3D (even ones missing "Name" or mixed-case "application0")
    let raw_subkeys = hkcu_enum_subkeys(DIRECT3D_SUBKEY);
    let mut occupied_indices: HashSet<usize> = HashSet::new();
    let mut user_exes: HashSet<String> = HashSet::new();

    for sub in raw_subkeys {
        let full = format!(r"{DIRECT3D_SUBKEY}\{sub}");
        let is_managed = matches!(
            hkcu_query(&full, RUSTWIN_MANAGED_VAL),
            Some(RegVal::Dword(1))
        );
        if is_managed {
            hkcu_delete_direct3d_child_tree(&full)?;
        } else {
            if let Some(n) = parse_application_index_ci(&sub) {
                occupied_indices.insert(n);
            }
            if let Some(RegVal::Sz(name)) = hkcu_query(&full, "Name") {
                user_exes.insert(exe_basename_lower(&name));
            }
        }
    }

    let mut written = 0usize;
    let mut next_idx = 0usize;
    for app in &cleaned {
        if user_exes.contains(&exe_basename_lower(app)) {
            continue;
        }
        while occupied_indices.contains(&next_idx) {
            next_idx += 1;
        }
        let full = format!(r"{DIRECT3D_SUBKEY}\Application{next_idx}");
        // Tag RustWinManaged=1 FIRST so partial errors are still owned and cleaned up on rollback
        hkcu_set(&full, RUSTWIN_MANAGED_VAL, &RegVal::Dword(1))?;
        hkcu_set(&full, "Name", &RegVal::Sz(app.clone()))?;
        hkcu_set(&full, "D3DBehaviors", &RegVal::Sz("ForceWARP=1".into()))?;
        occupied_indices.insert(next_idx);
        next_idx += 1;
        written += 1;
    }

    if written == 0 {
        remove_direct3d_parent_if_completely_empty();
    }
    Ok(written)
}

/// Adds a single custom `.exe` to the RustWin-managed ForceWARP offload list.
pub fn add_managed_warp_app(exe: &str) -> Result<usize, String> {
    if is_warp_forbidden(exe) {
        return Err(format!(
            "refused ForceWARP for protected/forbidden executable: '{exe}'"
        ));
    }
    let mut current: Vec<String> = list_warp_apps()
        .into_iter()
        .filter(|e| e.rustwin_managed)
        .map(|e| e.exe)
        .collect();
    current.push(exe.trim().to_string());
    let refs: Vec<&str> = current.iter().map(String::as_str).collect();
    sync_managed_warp_apps(&refs)
}

/// Removes a single `.exe` from the RustWin-managed ForceWARP offload list.
pub fn remove_managed_warp_app(exe: &str) -> Result<usize, String> {
    let target = exe_basename_lower(exe);
    let remaining: Vec<String> = list_warp_apps()
        .into_iter()
        .filter(|e| e.rustwin_managed && exe_basename_lower(&e.exe) != target)
        .map(|e| e.exe)
        .collect();
    let refs: Vec<&str> = remaining.iter().map(String::as_str).collect();
    sync_managed_warp_apps(&refs)
}

#[derive(Debug, Clone, Copy)]
struct ManagedRegEntry {
    subkey: &'static str,
    name: &'static str,
}

const DWM_DIET_KEYS: &[(&str, &str, ConstRegVal)] = &[
    // Kill Mica/Acrylic blur offscreen render targets
    (
        r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
        "EnableTransparency",
        ConstRegVal::Dword(0),
    ),
    // Stop DWM from retaining full-res live thumbnails of minimized windows in VRAM
    (r"Software\Microsoft\Windows\DWM", "AlwaysHibernateThumbnails", ConstRegVal::Dword(0)),
    // Stop DWM Aero Peek live desktop preview buffers
    (r"Software\Microsoft\Windows\DWM", "EnableAeroPeek", ConstRegVal::Dword(0)),
    // Stop taskbar hover live-thumbnail composition
    (
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
        "DisablePreviewDesktop",
        ConstRegVal::Dword(1),
    ),
    // Eliminate window minimize/restore animation surfaces (instant SW_SHOWMINNOACTIVE)
    (r"Control Panel\Desktop\WindowMetrics", "MinAnimate", ConstRegVal::Sz("0")),
];

const BROWSER_POLICY_KEYS: &[&str] = &[
    r"Software\Policies\BraveSoftware\Brave",
    r"Software\Policies\Google\Chrome",
    r"Software\Policies\Microsoft\Edge",
];

fn all_snapshotted_entries() -> Vec<ManagedRegEntry> {
    let mut entries = vec![
        ManagedRegEntry {
            subkey: r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
            name: "EnableTransparency",
        },
        ManagedRegEntry {
            subkey: r"Software\Microsoft\Windows\DWM",
            name: "AlwaysHibernateThumbnails",
        },
        ManagedRegEntry {
            subkey: r"Software\Microsoft\Windows\DWM",
            name: "EnableAeroPeek",
        },
        ManagedRegEntry {
            subkey: r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
            name: "DisablePreviewDesktop",
        },
        ManagedRegEntry {
            subkey: r"Control Panel\Desktop\WindowMetrics",
            name: "MinAnimate",
        },
        ManagedRegEntry {
            subkey: r"Environment",
            name: "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS",
        },
        ManagedRegEntry {
            subkey: r"Environment",
            name: "RUSTYFILES_RENDERER",
        },
    ];
    for &bkey in BROWSER_POLICY_KEYS {
        for val_name in [
            "HighEfficiencyModeEnabled",
            "BackgroundModeEnabled",
            "HardwareAccelerationModeEnabled",
        ] {
            entries.push(ManagedRegEntry {
                subkey: bkey,
                name: val_name,
            });
        }
    }
    entries
}

fn snapshot_path() -> PathBuf {
    data_dir().join("rustwin-vram-snapshot.tsv")
}

fn escape_tsv(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c => out.push(c),
        }
    }
    out
}

fn unescape_tsv(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('t') => out.push('\t'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

const WEBVIEW2_WARP_ARG_SENTINEL: &str = "--use-angle=warp";
const RUSTYFILES_CPU_SENTINEL: &str = "cpu";

fn is_exact_reg_str(val: &RegVal, expected: &str) -> bool {
    matches!(val, RegVal::Sz(s) | RegVal::ExpandSz(s) if s == expected)
}

fn is_leaked_managed_env_sentinel(subkey: &str, name: &str, val: &RegVal) -> bool {
    if !subkey.eq_ignore_ascii_case("Environment") {
        return false;
    }
    (name.eq_ignore_ascii_case("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS")
        && is_exact_reg_str(val, WEBVIEW2_WARP_ARG_SENTINEL))
        || (name.eq_ignore_ascii_case("RUSTYFILES_RENDERER")
            && is_exact_reg_str(val, RUSTYFILES_CPU_SENTINEL))
}

fn encode_snapshot_line(subkey: &str, name: &str, val: Option<&RegVal>) -> String {
    let key = format!("{subkey}|{name}");
    let encoded = match val {
        Some(RegVal::Dword(v)) => format!("DWORD\t{v}"),
        Some(RegVal::Sz(s)) => format!("SZ\t{}", escape_tsv(s)),
        Some(RegVal::ExpandSz(s)) => format!("EXPAND_SZ\t{}", escape_tsv(s)),
        None => "ABSENT\t".to_string(),
    };
    format!("{key}\t{encoded}")
}

fn ensure_vram_snapshot_saved_at<F>(path: &Path, query_fn: F) -> Result<usize, String>
where
    F: Fn(&str, &str) -> Option<RegVal>,
{
    let existed = path.exists();
    let mut lines: Vec<String> = Vec::new();
    let mut existing_keys: HashSet<String> = HashSet::new();

    if existed {
        let text = fs::read_to_string(path)
            .map_err(|e| format!("read existing VRAM snapshot {}: {e}", path.display()))?;
        for line in text.lines() {
            if line.is_empty() {
                continue;
            }
            if let Some((k, _)) = line.split_once('\t') {
                existing_keys.insert(k.to_string());
            }
            lines.push(line.to_string());
        }
    }

    let mut added = 0usize;
    for entry in all_snapshotted_entries() {
        let key = format!("{}|{}", entry.subkey, entry.name);
        if existing_keys.contains(&key) {
            continue;
        }
        let queried = query_fn(entry.subkey, entry.name);
        // When appending newly-added keys to an existing pre-upgrade snapshot, avoid locking in
        // RustWin's own previously-leaked sentinel values as the user's "original" state.
        let effective = match queried {
            Some(ref v) if existed && is_leaked_managed_env_sentinel(entry.subkey, entry.name, v) => {
                None
            }
            other => other,
        };
        lines.push(encode_snapshot_line(entry.subkey, entry.name, effective.as_ref()));
        added += 1;
    }

    if existed && added == 0 {
        return Ok(0);
    }

    if let Some(p) = path.parent() {
        fs::create_dir_all(p).map_err(|e| format!("create snapshot dir {}: {e}", p.display()))?;
    }
    let tmp = path.with_extension(format!("tsv.{}.tmp", std::process::id()));
    fs::write(&tmp, lines.join("\n"))
        .map_err(|e| format!("write VRAM snapshot tmp {}: {e}", tmp.display()))?;
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("commit VRAM snapshot {}: {e}", path.display()));
    }
    Ok(added)
}

/// Fail-closed pre-apply snapshot: saves exact prior HKCU values (including `REG_EXPAND_SZ`)
/// before mutation. If the snapshot file already exists, preserves all previously recorded
/// entries verbatim and appends any newly introduced keys from `all_snapshotted_entries()`.
pub fn ensure_vram_snapshot_saved() -> Result<(), String> {
    let _ = ensure_vram_snapshot_saved_at(&snapshot_path(), hkcu_query)?;
    Ok(())
}

fn parse_vram_snapshot_str(text: &str) -> HashMap<String, Option<RegVal>> {
    let mut map = HashMap::new();
    for line in text.lines() {
        let mut parts = line.splitn(3, '\t');
        let (Some(k), Some(kind), val) = (parts.next(), parts.next(), parts.next()) else {
            continue;
        };
        match kind {
            "ABSENT" => {
                map.insert(k.to_string(), None);
            }
            "DWORD" => {
                if let Some(n) = val.and_then(|v| v.trim().parse::<u32>().ok()) {
                    map.insert(k.to_string(), Some(RegVal::Dword(n)));
                }
            }
            "SZ" => {
                map.insert(k.to_string(), Some(RegVal::Sz(unescape_tsv(val.unwrap_or("")))));
            }
            "EXPAND_SZ" => {
                map.insert(
                    k.to_string(),
                    Some(RegVal::ExpandSz(unescape_tsv(val.unwrap_or("")))),
                );
            }
            _ => {}
        }
    }
    map
}

fn load_vram_snapshot() -> Option<HashMap<String, Option<RegVal>>> {
    let text = fs::read_to_string(snapshot_path()).ok()?;
    Some(parse_vram_snapshot_str(&text))
}

fn restore_env_or_remove_sentinel_with<Q, S, D>(
    snap: &HashMap<String, Option<RegVal>>,
    name: &str,
    sentinel: &str,
    query_fn: Q,
    set_fn: S,
    delete_fn: D,
) -> Result<bool, String>
where
    Q: Fn(&str, &str) -> Option<RegVal>,
    S: Fn(&str, &str, &RegVal) -> Result<(), String>,
    D: Fn(&str, &str) -> Result<(), String>,
{
    let key = format!("Environment|{name}");
    match snap.get(&key) {
        Some(Some(orig)) => {
            set_fn("Environment", name, orig)?;
            Ok(true)
        }
        Some(None) => {
            let existed = query_fn("Environment", name).is_some();
            delete_fn("Environment", name)?;
            Ok(existed)
        }
        None => {
            if query_fn("Environment", name)
                .as_ref()
                .is_some_and(|v| is_exact_reg_str(v, sentinel))
            {
                delete_fn("Environment", name)?;
                Ok(true)
            } else {
                Ok(false)
            }
        }
    }
}

fn restore_env_or_remove_sentinel(
    snap: &HashMap<String, Option<RegVal>>,
    name: &str,
    sentinel: &str,
) -> Result<bool, String> {
    restore_env_or_remove_sentinel_with(
        snap,
        name,
        sentinel,
        hkcu_query,
        hkcu_set,
        hkcu_delete_value,
    )
}

fn restore_single_from_snapshot(
    snap: &HashMap<String, Option<RegVal>>,
    subkey: &str,
    name: &str,
) -> Result<bool, String> {
    let key = format!("{subkey}|{name}");
    match snap.get(&key) {
        Some(Some(orig)) => {
            hkcu_set(subkey, name, orig)?;
            Ok(true)
        }
        Some(None) => {
            hkcu_delete_value(subkey, name)?;
            Ok(true)
        }
        None => Ok(false), // Never touch unsnapshotted user registry values
    }
}

/// Applies the 5-key DWM Compositor Diet (reversible HKCU keys).
pub fn apply_dwm_diet() -> Result<usize, String> {
    ensure_vram_snapshot_saved()?;
    let mut count = 0usize;
    for &(subkey, name, val) in DWM_DIET_KEYS {
        hkcu_set(subkey, name, &val.to_owned())?;
        count += 1;
    }
    broadcast_setting_change("WindowsThemeElement");
    Ok(count)
}

/// Rolls back ONLY the 5 DWM Compositor Diet keys from snapshot without touching ForceWARP
/// or browser policies (for `rustwin vram diet --rollback`).
pub fn rollback_dwm_diet() -> Result<usize, String> {
    let Some(snap) = load_vram_snapshot() else {
        return Ok(0);
    };
    let mut restored = 0usize;
    for &(subkey, name, _) in DWM_DIET_KEYS {
        if restore_single_from_snapshot(&snap, subkey, name)? {
            restored += 1;
        }
    }
    broadcast_setting_change("WindowsThemeElement");
    Ok(restored)
}

/// Summary returned after applying or rolling back a VRAM profile.
#[derive(Debug, Clone)]
pub struct PolicyApplyReport {
    pub profile: VramProfile,
    pub warp_apps_configured: usize,
    pub dwm_keys_set: usize,
    pub browser_policies_set: usize,
    pub env_vars_updated: usize,
}

/// Computes the Direct3D `ForceWARP` target app list for `profile`, suppressing all software
/// WARP offload on UMA-only systems (where WARP burns CPU for 0 VRAM gain because the iGPU
/// already shares system RAM).
pub fn warp_targets_for_hardware(profile: VramProfile, uma_only: bool) -> Vec<&'static str> {
    if uma_only {
        return Vec::new();
    }
    let lean_apps = active_lean_warp_shell_apps();
    match profile {
        VramProfile::Lean => lean_apps.to_vec(),
        VramProfile::Compute => lean_apps
            .iter()
            .chain(COMPUTE_WARP_EXTRA_APPS.iter())
            .copied()
            .collect(),
        VramProfile::Stock => Vec::new(),
    }
}

/// Returns `true` only when `Compute` profile should disable browser GPU acceleration and route
/// WebView2 to WARP software rendering (strictly disabled on UMA-only systems).
pub fn should_force_browser_software_warp(profile: VramProfile, uma_only: bool) -> bool {
    profile == VramProfile::Compute && !uma_only
}

/// Applies a complete declarative VRAM containment profile (`Lean`, `Compute`, or `Stock` rollback).
pub fn apply_vram_profile(profile: VramProfile) -> Result<PolicyApplyReport, String> {
    if profile == VramProfile::Stock {
        return rollback_vram_policy();
    }
    ensure_vram_snapshot_saved()?;
    let snap = load_vram_snapshot().unwrap_or_default();
    let uma_only = crate::telemetry::is_uma_only_system();

    // 1. Direct3D ForceWARP offload list (Linux Mesa llvmpipe equivalent, OS-version-aware,
    //    strictly gated off on UMA-only systems where WARP burns CPU for 0 VRAM gain).
    let warp_targets = warp_targets_for_hardware(profile, uma_only);
    let warp_apps_configured = sync_managed_warp_apps(&warp_targets)?;

    // 2. DWM Compositor Diet
    let dwm_keys_set = apply_dwm_diet()?;

    // 3. Chromium / Brave / Edge official HKCU policies
    let force_browser_warp = should_force_browser_software_warp(profile, uma_only);
    let mut browser_policies_set = 0usize;
    for &bkey in BROWSER_POLICY_KEYS {
        hkcu_set(bkey, "HighEfficiencyModeEnabled", &RegVal::Dword(1))?;
        hkcu_set(bkey, "BackgroundModeEnabled", &RegVal::Dword(0))?;
        browser_policies_set += 2;
        if force_browser_warp {
            hkcu_set(bkey, "HardwareAccelerationModeEnabled", &RegVal::Dword(0))?;
            browser_policies_set += 1;
        } else {
            // Lean or UMA-only restores exact pre-apply HardwareAccelerationModeEnabled from snapshot
            let _ = restore_single_from_snapshot(&snap, bkey, "HardwareAccelerationModeEnabled")?;
        }
    }

    // 4. HKCU Environment software-offload hints:
    // - Lean and UMA-only keep WebView2/IDE apps GPU-accelerated (restores or removes `--use-angle=warp`).
    // - Neither Lean nor Compute forces `RUSTYFILES_RENDERER=cpu` (preserves user's GPU shell).
    let mut env_vars_updated = 0usize;
    if force_browser_warp {
        hkcu_set(
            "Environment",
            "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS",
            &RegVal::Sz(WEBVIEW2_WARP_ARG_SENTINEL.into()),
        )?;
        env_vars_updated += 1;
    } else if restore_env_or_remove_sentinel(
        &snap,
        "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS",
        WEBVIEW2_WARP_ARG_SENTINEL,
    )? {
        env_vars_updated += 1;
    }
    if restore_env_or_remove_sentinel(&snap, "RUSTYFILES_RENDERER", RUSTYFILES_CPU_SENTINEL)? {
        env_vars_updated += 1;
    }
    broadcast_setting_change("Environment");

    // Persist active VRAM profile in data dir using PID-qualified atomic temp file
    let prof_file = data_dir().join("rustwin-vram-profile.txt");
    if let Some(p) = prof_file.parent() {
        let _ = fs::create_dir_all(p);
    }
    let tmp = prof_file.with_extension(format!("txt.{}.tmp", std::process::id()));
    if fs::write(&tmp, profile.as_str()).is_ok() {
        let _ = fs::rename(&tmp, &prof_file);
    }

    Ok(PolicyApplyReport {
        profile,
        warp_apps_configured,
        dwm_keys_set,
        browser_policies_set,
        env_vars_updated,
    })
}

/// Atomically rolls back RustWin-managed VRAM HKCU settings:
/// - Always removes `RustWinManaged=1` `Direct3D\ApplicationN` entries (preserving user entries).
/// - If `rustwin-vram-snapshot.tsv` exists, restores every snapshotted key losslessly (`Some(val)` -> set,
///   `Some(None)` -> delete) and removes the consumed snapshot so future applies capture fresh state.
/// - Even if the snapshot is missing or lacked a key, safely removes exact RustWin-managed env sentinels
///   (`WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS == "--use-angle=warp"` and `RUSTYFILES_RENDERER == "cpu"`)
///   without ever touching custom user-defined values.
pub fn rollback_vram_policy() -> Result<PolicyApplyReport, String> {
    let _ = sync_managed_warp_apps(&[])?;
    let mut dwm_restored = 0usize;
    let mut browser_restored = 0usize;
    let mut env_restored = 0usize;
    let snap = load_vram_snapshot();
    if let Some(ref s) = snap {
        for entry in all_snapshotted_entries() {
            if entry.subkey == "Environment" {
                continue;
            }
            if restore_single_from_snapshot(s, entry.subkey, entry.name)? {
                if BROWSER_POLICY_KEYS.contains(&entry.subkey) {
                    browser_restored += 1;
                } else {
                    dwm_restored += 1;
                }
            }
        }
    }
    let empty_snap = HashMap::new();
    let env_snap = snap.as_ref().unwrap_or(&empty_snap);
    if restore_env_or_remove_sentinel(
        env_snap,
        "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS",
        WEBVIEW2_WARP_ARG_SENTINEL,
    )? {
        env_restored += 1;
    }
    if restore_env_or_remove_sentinel(env_snap, "RUSTYFILES_RENDERER", RUSTYFILES_CPU_SENTINEL)? {
        env_restored += 1;
    }
    if snap.is_some() {
        let _ = fs::remove_file(snapshot_path());
    }
    let _ = fs::remove_file(data_dir().join("rustwin-vram-profile.txt"));
    broadcast_setting_change("Environment");
    broadcast_setting_change("WindowsThemeElement");

    Ok(PolicyApplyReport {
        profile: VramProfile::Stock,
        warp_apps_configured: 0,
        dwm_keys_set: dwm_restored,
        browser_policies_set: browser_restored,
        env_vars_updated: env_restored,
    })
}

/// Reads the currently active RustWin VRAM policy profile (defaults to `Stock` if none applied).
pub fn read_active_vram_profile() -> VramProfile {
    if let Ok(raw) = fs::read_to_string(data_dir().join("rustwin-vram-profile.txt"))
        && let Some(p) = VramProfile::parse(&raw)
    {
        return p;
    }
    let managed_warp = list_warp_apps().iter().filter(|e| e.rustwin_managed).count();
    if managed_warp >= active_lean_warp_shell_apps().len() + 3 {
        VramProfile::Compute
    } else if managed_warp > 0 {
        VramProfile::Lean
    } else {
        VramProfile::Stock
    }
}

/// Audits live HKCU VRAM diet, ForceWARP, and Chromium policy state.
#[derive(Debug, Clone)]
pub struct VramPolicyAudit {
    pub active_profile: VramProfile,
    pub managed_warp_apps: Vec<String>,
    pub user_warp_apps: Vec<String>,
    pub transparency_off: bool,
    pub hibernate_thumbs_off: bool,
    pub aero_peek_off: bool,
    pub preview_desktop_off: bool,
    pub min_animate_off: bool,
    pub brave_memory_saver: bool,
    pub brave_hw_accel_off: bool,
    pub webview2_warp_env: bool,
}

impl VramPolicyAudit {
    pub fn full_dwm_diet_active(&self) -> bool {
        self.transparency_off
            && self.hibernate_thumbs_off
            && self.aero_peek_off
            && self.preview_desktop_off
            && self.min_animate_off
    }
}

pub fn audit_vram_policy() -> VramPolicyAudit {
    let entries = list_warp_apps();
    let managed_warp_apps = entries
        .iter()
        .filter(|e| e.rustwin_managed)
        .map(|e| e.exe.clone())
        .collect();
    let user_warp_apps = entries
        .iter()
        .filter(|e| !e.rustwin_managed)
        .map(|e| e.exe.clone())
        .collect();

    let transparency_off = matches!(
        hkcu_query(
            r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
            "EnableTransparency"
        ),
        Some(RegVal::Dword(0))
    );
    let hibernate_thumbs_off = matches!(
        hkcu_query(r"Software\Microsoft\Windows\DWM", "AlwaysHibernateThumbnails"),
        Some(RegVal::Dword(0))
    );
    let aero_peek_off = matches!(
        hkcu_query(r"Software\Microsoft\Windows\DWM", "EnableAeroPeek"),
        Some(RegVal::Dword(0))
    );
    let preview_desktop_off = matches!(
        hkcu_query(
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
            "DisablePreviewDesktop"
        ),
        Some(RegVal::Dword(1))
    );
    let min_animate_off = matches!(
        hkcu_query(r"Control Panel\Desktop\WindowMetrics", "MinAnimate"),
        Some(RegVal::Sz(ref s)) if s.trim() == "0"
    );
    let brave_memory_saver = matches!(
        hkcu_query(r"Software\Policies\BraveSoftware\Brave", "HighEfficiencyModeEnabled"),
        Some(RegVal::Dword(1))
    );
    let brave_hw_accel_off = matches!(
        hkcu_query(
            r"Software\Policies\BraveSoftware\Brave",
            "HardwareAccelerationModeEnabled"
        ),
        Some(RegVal::Dword(0))
    );
    let webview2_warp_env = matches!(
        hkcu_query("Environment", "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS"),
        Some(RegVal::Sz(ref s) | RegVal::ExpandSz(ref s)) if s.contains("warp")
    );

    VramPolicyAudit {
        active_profile: read_active_vram_profile(),
        managed_warp_apps,
        user_warp_apps,
        transparency_off,
        hibernate_thumbs_off,
        aero_peek_off,
        preview_desktop_off,
        min_animate_off,
        brave_memory_saver,
        brave_hw_accel_off,
        webview2_warp_env,
    }
}

/// Inserts or updates a root-level boolean key (`key = true|false`) in a TOML document,
/// preserving comments, formatting, and any `[section]` blocks cleanly.
fn upsert_toml_bool_key(raw: &str, key: &str, value: bool) -> String {
    let val_str = if value { "true" } else { "false" };
    let mut lines: Vec<String> = raw.lines().map(ToString::to_string).collect();
    let mut first_section_idx: Option<usize> = None;
    let mut replaced = false;

    for (idx, line) in lines.iter_mut().enumerate() {
        let code = line.split('#').next().unwrap_or("").trim();
        if code.starts_with('[') && code.ends_with(']') {
            first_section_idx = Some(idx);
            break;
        }
        if let Some((k, _)) = code.split_once('=')
            && k.trim() == key
        {
            *line = format!("{key} = {val_str}");
            replaced = true;
            break;
        }
    }

    if !replaced {
        let new_line = format!("{key} = {val_str}");
        if let Some(sec_idx) = first_section_idx {
            lines.insert(sec_idx, new_line);
        } else {
            lines.push(new_line);
        }
    }

    let mut out = lines.join("\n");
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

/// Inserts or updates a root-level string key (`key = "value"`) in a TOML document,
/// preserving comments, formatting, and any `[section]` blocks cleanly.
fn upsert_toml_str_key(raw: &str, key: &str, value: &str) -> String {
    let mut lines: Vec<String> = raw.lines().map(ToString::to_string).collect();
    let mut first_section_idx: Option<usize> = None;
    let mut replaced = false;

    for (idx, line) in lines.iter_mut().enumerate() {
        let code = line.split('#').next().unwrap_or("").trim();
        if code.starts_with('[') && code.ends_with(']') {
            first_section_idx = Some(idx);
            break;
        }
        if let Some((k, _)) = code.split_once('=')
            && k.trim() == key
        {
            *line = format!("{key} = \"{value}\"");
            replaced = true;
            break;
        }
    }

    if !replaced {
        let new_line = format!("{key} = \"{value}\"");
        if let Some(sec_idx) = first_section_idx {
            lines.insert(sec_idx, new_line);
        } else {
            lines.push(new_line);
        }
    }

    let mut out = lines.join("\n");
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

/// Reads the root-level `mode` string from `data_dir()/rustwin-os.toml` (defaults to `"workstation"`).
pub fn read_os_mode() -> String {
    let path = data_dir().join("rustwin-os.toml");
    let Ok(raw) = fs::read_to_string(path) else {
        return "workstation".into();
    };
    for line in raw.lines() {
        let code = line.split('#').next().unwrap_or("").trim();
        if code.starts_with('[') && code.ends_with(']') {
            break;
        }
        if let Some((k, v)) = code.split_once('=')
            && k.trim() == "mode"
        {
            let cleaned = v.trim().trim_matches('"').trim_matches('\'').to_ascii_lowercase();
            if matches!(cleaned.as_str(), "workstation" | "gaming" | "compute" | "stock") {
                return cleaned;
            }
        }
    }
    "workstation".into()
}

/// Persists root-level `mode = "<mode>"` atomically to `data_dir()/rustwin-os.toml`,
/// preserving comments/sections and recording the prior value in `rustwin-journal.jsonl`.
/// Validates `mode` is one of `"workstation" | "gaming" | "compute" | "stock"`.
pub fn set_os_mode(mode: &str) -> Result<(), String> {
    let norm = mode.trim().to_ascii_lowercase();
    if !matches!(norm.as_str(), "workstation" | "gaming" | "compute" | "stock") {
        return Err(format!(
            "invalid OS mode '{mode}' (expected workstation|gaming|compute|stock)"
        ));
    }
    let path = data_dir().join("rustwin-os.toml");
    if !crate::paths::has_no_reparse_in_chain(&path) {
        return Err("refusing to write rustwin-os.toml through reparse point".into());
    }
    let prev = read_os_mode();
    crate::journal::record_before_mutation(
        "mode",
        "set_toml_str",
        "rustwin-os.toml:mode",
        "STR",
        &prev,
        &norm,
    )?;
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).map_err(|e| format!("create config dir {}: {e}", dir.display()))?;
    }
    let existing = fs::read_to_string(&path).unwrap_or_default();
    let updated = upsert_toml_str_key(&existing, "mode", &norm);
    let tmp = path.with_extension(format!("toml.mode.{}.tmp", std::process::id()));
    if !crate::paths::has_no_reparse_in_chain(&tmp) {
        return Err("refusing to write rustwin-os.toml tmp through reparse point".into());
    }
    fs::write(&tmp, updated).map_err(|e| format!("write rustwin-os.toml tmp: {e}"))?;
    if let Err(e) = fs::rename(&tmp, &path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("commit rustwin-os.toml: {e}"));
    }
    Ok(())
}

/// Reads whether Zero-Config VRAM Autopilot (`gpu_lease_auto_yield`) is enabled in `rustwin-os.toml`.
pub fn read_vram_autopilot_enabled() -> bool {
    let path = data_dir().join("rustwin-os.toml");
    let Ok(raw) = fs::read_to_string(path) else {
        return false;
    };
    for line in raw.lines() {
        let code = line.split('#').next().unwrap_or("").trim();
        if code.starts_with('[') && code.ends_with(']') {
            break;
        }
        if let Some((k, v)) = code.split_once('=')
            && k.trim() == "gpu_lease_auto_yield"
        {
            return v.trim().trim_matches('"').eq_ignore_ascii_case("true");
        }
    }
    false
}

/// Persists `gpu_lease_auto_yield = true|false` atomically to `data_dir()/rustwin-os.toml`,
/// recording the prior value in `rustwin-journal.jsonl` before mutating.
pub fn set_vram_autopilot_enabled(enabled: bool) -> Result<(), String> {
    let path = data_dir().join("rustwin-os.toml");
    if !crate::paths::has_no_reparse_in_chain(&path) {
        return Err("refusing to write rustwin-os.toml through reparse point".into());
    }
    let prev = read_vram_autopilot_enabled();
    crate::journal::record_before_mutation(
        "autopilot",
        "set_toml_bool",
        "rustwin-os.toml:gpu_lease_auto_yield",
        "BOOL",
        if prev { "true" } else { "false" },
        if enabled { "true" } else { "false" },
    )?;
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).map_err(|e| format!("create config dir {}: {e}", dir.display()))?;
    }
    let existing = fs::read_to_string(&path).unwrap_or_default();
    let updated = upsert_toml_bool_key(&existing, "gpu_lease_auto_yield", enabled);
    let tmp = path.with_extension(format!("toml.{}.tmp", std::process::id()));
    if !crate::paths::has_no_reparse_in_chain(&tmp) {
        return Err("refusing to write rustwin-os.toml tmp through reparse point".into());
    }
    fs::write(&tmp, updated).map_err(|e| format!("write rustwin-os.toml tmp: {e}"))?;
    if let Err(e) = fs::rename(&tmp, &path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("commit rustwin-os.toml: {e}"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn advapi32_hkcu_query_reads_real_desktop_key() {
        let val = hkcu_query(
            r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
            "AppsUseLightTheme",
        );
        assert!(matches!(val, Some(RegVal::Dword(_))));
    }

    #[test]
    fn sync_warp_rejects_forbidden_and_nul_bypass_without_writing() {
        assert!(sync_managed_warp_apps(&["dwm.exe"]).is_err());
        assert!(sync_managed_warp_apps(&["dwm.exe\0x.exe"]).is_err());
        assert!(sync_managed_warp_apps(&["llama-server.exe"]).is_err());
        assert!(sync_managed_warp_apps(&["ollama.exe"]).is_err());
        assert!(sync_managed_warp_apps(&["explorer.exe"]).is_err());
        assert!(add_managed_warp_app("UnrealEditor.exe").is_err());
        assert!(add_managed_warp_app("obs64.exe").is_err());
    }

    #[test]
    fn direct3d_delete_tree_guard_blocks_root_and_empty_paths() {
        assert!(hkcu_delete_direct3d_child_tree("").is_err());
        assert!(hkcu_delete_direct3d_child_tree(DIRECT3D_SUBKEY).is_err());
        assert!(hkcu_delete_direct3d_child_tree(r"Software\Microsoft").is_err());
        assert!(hkcu_delete_direct3d_child_tree("Software\\Microsoft\\Direct3D\\App0\0bad").is_err());
    }

    #[test]
    fn tsv_escaping_roundtrips_tabs_newlines_and_backslashes() {
        let orig = "C:\\Path\\With\\Backslash\t--flag=1\r\nline2";
        assert_eq!(unescape_tsv(&escape_tsv(orig)), orig);
    }

    #[test]
    fn case_insensitive_application_index_parsing() {
        assert_eq!(parse_application_index_ci("Application0"), Some(0));
        assert_eq!(parse_application_index_ci("application12"), Some(12));
        assert_eq!(parse_application_index_ci("APPLICATION3"), Some(3));
        assert_eq!(parse_application_index_ci("OtherKey"), None);
    }

    #[test]
    fn snapshot_appends_missing_keys_without_overwriting_existing_entries() {
        let dir = std::env::temp_dir().join(format!(
            "rustwin_snap_test_{}",
            std::process::id()
        ));
        let _ = fs::create_dir_all(&dir);
        let snap_file = dir.join("rustwin-vram-snapshot.tsv");
        // Seed a partial legacy snapshot missing WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS and RUSTYFILES_RENDERER
        fs::write(
            &snap_file,
            "Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize|EnableTransparency\tDWORD\t1\n",
        )
        .expect("write partial snapshot");

        let added = ensure_vram_snapshot_saved_at(&snap_file, |subkey, name| {
            if subkey == r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"
                && name == "EnableTransparency"
            {
                // Even if live registry now says 0, existing snapshot entry (1) MUST be preserved!
                return Some(RegVal::Dword(0));
            }
            if subkey == "Environment" && name == "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS" {
                // Previously leaked sentinel during upgrade must be recorded as ABSENT
                return Some(RegVal::Sz("--use-angle=warp".into()));
            }
            if subkey == "Environment" && name == "RUSTYFILES_RENDERER" {
                return Some(RegVal::Sz("dx12".into()));
            }
            None
        })
        .expect("append missing keys");
        assert!(added > 0);

        let text = fs::read_to_string(&snap_file).expect("read updated snapshot");
        let parsed = parse_vram_snapshot_str(&text);
        assert_eq!(
            parsed.get(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize|EnableTransparency"),
            Some(&Some(RegVal::Dword(1))),
            "existing snapshot value must never be overwritten"
        );
        assert_eq!(
            parsed.get("Environment|WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS"),
            Some(&None),
            "missing key must be appended (and leaked sentinel treated as ABSENT)"
        );
        assert_eq!(
            parsed.get("Environment|RUSTYFILES_RENDERER"),
            Some(&Some(RegVal::Sz("dx12".into()))),
            "user custom env value must be snapshotted faithfully"
        );

        // Second call must be a no-op (0 missing keys)
        let added2 = ensure_vram_snapshot_saved_at(&snap_file, |_, _| None).expect("second call");
        assert_eq!(added2, 0);

        let _ = fs::remove_file(&snap_file);
        let _ = fs::remove_dir(&dir);
    }

    #[test]
    fn env_fallback_cleanup_removes_only_exact_sentinels_and_preserves_user_values() {
        use std::cell::RefCell;

        let reg: RefCell<HashMap<String, RegVal>> = RefCell::new(HashMap::new());
        reg.borrow_mut().insert(
            "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS".into(),
            RegVal::Sz("--use-angle=warp".into()),
        );
        reg.borrow_mut().insert(
            "RUSTYFILES_RENDERER".into(),
            RegVal::Sz("cpu".into()),
        );

        let empty_snap = HashMap::new();
        let q = |_: &str, n: &str| reg.borrow().get(n).cloned();
        let s = |_: &str, n: &str, v: &RegVal| {
            reg.borrow_mut().insert(n.to_string(), v.clone());
            Ok(())
        };
        let d = |_: &str, n: &str| {
            reg.borrow_mut().remove(n);
            Ok(())
        };

        assert!(
            restore_env_or_remove_sentinel_with(
                &empty_snap,
                "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS",
                WEBVIEW2_WARP_ARG_SENTINEL,
                q,
                s,
                d,
            )
            .expect("cleanup webview2")
        );
        assert!(
            restore_env_or_remove_sentinel_with(
                &empty_snap,
                "RUSTYFILES_RENDERER",
                RUSTYFILES_CPU_SENTINEL,
                q,
                s,
                d,
            )
            .expect("cleanup rustyfiles")
        );
        assert!(reg.borrow().is_empty(), "both exact sentinels must be removed");

        // Custom user values must NEVER be deleted when unsnapshotted
        reg.borrow_mut().insert(
            "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS".into(),
            RegVal::Sz("--remote-debugging-port=9222".into()),
        );
        reg.borrow_mut().insert(
            "RUSTYFILES_RENDERER".into(),
            RegVal::Sz("vulkan".into()),
        );
        assert!(
            !restore_env_or_remove_sentinel_with(
                &empty_snap,
                "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS",
                WEBVIEW2_WARP_ARG_SENTINEL,
                q,
                s,
                d,
            )
            .expect("preserve custom webview2")
        );
        assert!(
            !restore_env_or_remove_sentinel_with(
                &empty_snap,
                "RUSTYFILES_RENDERER",
                RUSTYFILES_CPU_SENTINEL,
                q,
                s,
                d,
            )
            .expect("preserve custom rustyfiles")
        );
        assert_eq!(reg.borrow().len(), 2);
    }

    #[test]
    fn rustyfiles_is_never_in_warp_lists_and_sync_rejects_it() {
        assert!(
            !LEAN_WARP_SHELL_APPS
                .iter()
                .chain(LEAN_WARP_SHELL_APPS_WIN10.iter())
                .chain(COMPUTE_WARP_EXTRA_APPS.iter())
                .any(|app| app.eq_ignore_ascii_case("rustyfiles.exe"))
        );
        assert!(sync_managed_warp_apps(&["rustyfiles.exe"]).is_err());
        assert!(add_managed_warp_app("rustyfiles.exe").is_err());
    }

    #[test]
    fn autopilot_toml_upsert_preserves_sections_and_comments() {
        let base = "# RustWin OS config\nmode = \"workstation\"\n\n[comfort]\nnight_strength = 45\n";
        let added = upsert_toml_bool_key(base, "gpu_lease_auto_yield", true);
        let pos_key = added.find("gpu_lease_auto_yield = true").expect("key inserted");
        let pos_sec = added.find("[comfort]").expect("section preserved");
        assert!(pos_key < pos_sec, "root key must be inserted before [section]");
        assert!(added.contains("night_strength = 45"));

        let toggled = upsert_toml_bool_key(&added, "gpu_lease_auto_yield", false);
        assert!(toggled.contains("gpu_lease_auto_yield = false"));
        assert!(!toggled.contains("gpu_lease_auto_yield = true"));
        assert!(toggled.contains("# RustWin OS config"));

        let switched = upsert_toml_str_key(&toggled, "mode", "gaming");
        assert!(switched.contains("mode = \"gaming\""));
        assert!(!switched.contains("mode = \"workstation\""));
        assert!(switched.contains("[comfort]"));
        assert!(switched.contains("night_strength = 45"));

        // Invalid OS modes must be rejected before touching disk
        assert!(set_os_mode("invalid_mode").is_err());
    }

    #[test]
    fn compute_profile_never_forces_software_warp_on_uma_only_systems() {
        // Discrete GPU: Lean gets shell WARP, Compute gets shell + browser WARP
        assert!(!warp_targets_for_hardware(VramProfile::Lean, false).is_empty());
        assert!(
            warp_targets_for_hardware(VramProfile::Compute, false)
                .iter()
                .any(|a| a.eq_ignore_ascii_case("brave.exe"))
        );
        assert!(should_force_browser_software_warp(VramProfile::Compute, false));
        assert!(!should_force_browser_software_warp(VramProfile::Lean, false));

        // UMA-only system: NEVER forces software WARP rendering or disables browser HW accel
        assert!(warp_targets_for_hardware(VramProfile::Lean, true).is_empty());
        assert!(warp_targets_for_hardware(VramProfile::Compute, true).is_empty());
        assert!(!should_force_browser_software_warp(VramProfile::Compute, true));
        assert!(!should_force_browser_software_warp(VramProfile::Lean, true));
    }
}
