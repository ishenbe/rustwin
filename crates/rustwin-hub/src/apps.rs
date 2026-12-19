//! Fast Native Win32 «Программы и компоненты» (`InstalledApp` Registry Enumerator & Safe Uninstaller).
//!
//! Pure Win32 `advapi32` + `shell32` — zero external crates, zero PowerShell, zero `cmd.exe /C`.

use std::collections::HashMap;
use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::path::Path;
use std::ptr::{null, null_mut};

use crate::data::{expand_env_strings, to_wide_nul};

const HKEY_CURRENT_USER: isize = -2147483647isize;
const HKEY_LOCAL_MACHINE: isize = -2147483646isize;
const KEY_READ: u32 = 0x20019;
const KEY_WOW64_64KEY: u32 = 0x0100;
const REG_SZ: u32 = 1;
const REG_EXPAND_SZ: u32 = 2;
const REG_DWORD: u32 = 4;
const ERROR_MORE_DATA: u32 = 234;
const SW_SHOWNORMAL: i32 = 1;

#[repr(C)]
struct FileTime {
    low: u32,
    high: u32,
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn RegOpenKeyExW(
        h_key: isize,
        sub_key: *const u16,
        opts: u32,
        sam: u32,
        result: *mut isize,
    ) -> u32;
    fn RegEnumKeyExW(
        h_key: isize,
        index: u32,
        name: *mut u16,
        cch_name: *mut u32,
        reserved: *mut u32,
        class: *mut u16,
        cch_class: *mut u32,
        last_write: *mut FileTime,
    ) -> u32;
    fn RegQueryValueExW(
        h_key: isize,
        value_name: *const u16,
        reserved: *mut u32,
        val_type: *mut u32,
        data: *mut u8,
        cb_data: *mut u32,
    ) -> u32;
    fn RegCloseKey(h_key: isize) -> u32;
}

#[link(name = "shell32")]
unsafe extern "system" {
    fn ShellExecuteW(
        hwnd: isize,
        verb: *const u16,
        file: *const u16,
        params: *const u16,
        dir: *const u16,
        show: i32,
    ) -> isize;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetSystemDirectoryW(buf: *mut u16, size: u32) -> u32;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledApp {
    pub key_name: String,
    pub display_name: String,
    pub publisher: String,
    pub version: String,
    pub install_date: String,
    pub estimated_size_kb: u64,
    pub install_location: String,
    pub uninstall_string: String,
    pub quiet_uninstall_string: String,
    pub is_user_scope: bool,
}

impl InstalledApp {
    /// Stable cross-refresh identity string so async refreshes never shift selection onto another app.
    pub fn stable_id(&self) -> String {
        format!(
            "{}|{}|{}|{}",
            if self.is_user_scope { "u" } else { "m" },
            self.key_name.to_ascii_lowercase(),
            self.display_name.to_ascii_lowercase(),
            self.version.to_ascii_lowercase()
        )
    }
}

/// Formats Windows registry `InstallDate` (`YYYYMMDD`) into ISO `YYYY-MM-DD`.
pub fn format_install_date(raw: &str) -> String {
    let t = raw.trim();
    if t.is_empty() {
        return String::new();
    }
    let b = t.as_bytes();
    if b.len() == 8 && b.iter().all(u8::is_ascii_digit) {
        let year: u32 = t[0..4].parse().unwrap_or(0);
        let month: u32 = t[4..6].parse().unwrap_or(0);
        let day: u32 = t[6..8].parse().unwrap_or(0);
        if (1980..=2199).contains(&year) && (1..=12).contains(&month) && (1..=31).contains(&day) {
            return format!("{year:04}-{month:02}-{day:02}");
        }
        return String::new();
    }
    if b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b[0..4].iter().all(u8::is_ascii_digit)
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[8..10].iter().all(u8::is_ascii_digit)
    {
        let month: u32 = t[5..7].parse().unwrap_or(0);
        let day: u32 = t[8..10].parse().unwrap_or(0);
        if (1..=12).contains(&month) && (1..=31).contains(&day) {
            return t.to_string();
        }
        return String::new();
    }
    String::new()
}

fn reg_read_dword(hkey: isize, value_name: &str) -> Option<u32> {
    let wname = to_wide_nul(value_name);
    let mut ty = 0u32;
    let mut val = 0u32;
    let mut cb = 4u32;
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            wname.as_ptr(),
            null_mut(),
            &mut ty,
            (&raw mut val).cast(),
            &mut cb,
        )
    };
    (rc == 0 && ty == REG_DWORD && cb == 4).then_some(val)
}

fn decode_utf16_bytes(buf: &[u8]) -> String {
    let u16s: Vec<u16> = buf
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .take_while(|&w| w != 0)
        .collect();
    String::from_utf16_lossy(&u16s).trim().to_string()
}

fn reg_read_string(hkey: isize, value_name: &str) -> String {
    let wname = to_wide_nul(value_name);
    let mut ty = 0u32;
    let mut stack_buf = [0u8; 512];
    let mut cb = stack_buf.len() as u32;
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            wname.as_ptr(),
            null_mut(),
            &mut ty,
            stack_buf.as_mut_ptr(),
            &mut cb,
        )
    };
    if rc == 0 && (ty == REG_SZ || ty == REG_EXPAND_SZ) {
        let decoded = decode_utf16_bytes(&stack_buf[..(cb as usize).min(stack_buf.len())]);
        return if ty == REG_EXPAND_SZ {
            expand_env_strings(&decoded).trim().to_string()
        } else {
            decoded
        };
    }
    if rc == ERROR_MORE_DATA && cb > 0 && cb <= 65_536 {
        let mut heap = vec![0u8; cb as usize];
        let mut cb2 = cb;
        let rc2 = unsafe {
            RegQueryValueExW(
                hkey,
                wname.as_ptr(),
                null_mut(),
                &mut ty,
                heap.as_mut_ptr(),
                &mut cb2,
            )
        };
        if rc2 == 0 && (ty == REG_SZ || ty == REG_EXPAND_SZ) {
            let decoded = decode_utf16_bytes(&heap[..(cb2 as usize).min(heap.len())]);
            return if ty == REG_EXPAND_SZ {
                expand_env_strings(&decoded).trim().to_string()
            } else {
                decoded
            };
        }
    }
    String::new()
}

fn enumerate_uninstall_root(
    root: isize,
    subkey: &str,
    is_user_scope: bool,
    dedup: &mut HashMap<(String, String, bool), InstalledApp>,
) {
    let wsub = to_wide_nul(subkey);
    let mut hroot: isize = 0;
    if unsafe { RegOpenKeyExW(root, wsub.as_ptr(), 0, KEY_READ | KEY_WOW64_64KEY, &mut hroot) } != 0
        || hroot == 0
    {
        return;
    }

    let mut idx = 0u32;
    loop {
        let mut name_buf = [0u16; 260];
        let mut name_len = name_buf.len() as u32;
        let rc = unsafe {
            RegEnumKeyExW(
                hroot,
                idx,
                name_buf.as_mut_ptr(),
                &mut name_len,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
            )
        };
        if rc != 0 {
            break;
        }
        idx += 1;

        let key_name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
        let wkey = to_wide_nul(&key_name);
        let mut happ: isize = 0;
        if unsafe { RegOpenKeyExW(hroot, wkey.as_ptr(), 0, KEY_READ | KEY_WOW64_64KEY, &mut happ) }
            != 0
            || happ == 0
        {
            continue;
        }

        let sys_comp = reg_read_dword(happ, "SystemComponent").unwrap_or(0);
        let parent_key = reg_read_string(happ, "ParentKeyName");
        let display_name = reg_read_string(happ, "DisplayName");
        if sys_comp != 1 && parent_key.is_empty() && !display_name.is_empty() {
            let publisher = reg_read_string(happ, "Publisher");
            let version = reg_read_string(happ, "DisplayVersion");
            let install_date = format_install_date(&reg_read_string(happ, "InstallDate"));
            let estimated_size_kb = u64::from(reg_read_dword(happ, "EstimatedSize").unwrap_or(0));
            let install_location = reg_read_string(happ, "InstallLocation");
            let uninstall_string = reg_read_string(happ, "UninstallString");
            let quiet_uninstall_string = reg_read_string(happ, "QuietUninstallString");

            let row = InstalledApp {
                key_name,
                display_name,
                publisher,
                version,
                install_date,
                estimated_size_kb,
                install_location,
                uninstall_string,
                quiet_uninstall_string,
                is_user_scope,
            };

            let dedup_key = (
                row.display_name.to_lowercase(),
                row.version.to_lowercase(),
                row.is_user_scope,
            );
            let replace = match dedup.get(&dedup_key) {
                None => true,
                Some(prev) => {
                    let prev_score = usize::from(!prev.uninstall_string.is_empty()) * 4
                        + usize::from(!prev.install_location.is_empty()) * 2
                        + usize::from(prev.estimated_size_kb > 0);
                    let cur_score = usize::from(!row.uninstall_string.is_empty()) * 4
                        + usize::from(!row.install_location.is_empty()) * 2
                        + usize::from(row.estimated_size_kb > 0);
                    cur_score > prev_score
                        || (cur_score == prev_score && row.estimated_size_kb > prev.estimated_size_kb)
                }
            };
            if replace {
                dedup.insert(dedup_key, row);
            }
        }

        unsafe {
            let _ = RegCloseKey(happ);
        }
    }

    unsafe {
        let _ = RegCloseKey(hroot);
    }
}

/// Enumerates all non-system installed applications across HKLM 64-bit, HKLM WOW6432Node, and HKCU.
pub fn collect_installed_apps() -> Vec<InstalledApp> {
    let mut dedup: HashMap<(String, String, bool), InstalledApp> = HashMap::with_capacity(256);
    enumerate_uninstall_root(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        false,
        &mut dedup,
    );
    enumerate_uninstall_root(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
        false,
        &mut dedup,
    );
    enumerate_uninstall_root(
        HKEY_CURRENT_USER,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        true,
        &mut dedup,
    );
    let mut out: Vec<InstalledApp> = dedup.into_values().collect();
    out.sort_by(|a, b| {
        a.display_name
            .to_lowercase()
            .cmp(&b.display_name.to_lowercase())
            .then_with(|| a.version.cmp(&b.version))
    });
    out
}

/// Returns the best available uninstall command for an installed app.
pub fn best_uninstall_cmd(app: &InstalledApp) -> Option<&str> {
    if !app.uninstall_string.trim().is_empty() {
        Some(app.uninstall_string.trim())
    } else if !app.quiet_uninstall_string.trim().is_empty() {
        Some(app.quiet_uninstall_string.trim())
    } else {
        None
    }
}

/// Splits an argument tail respecting double quotes into clean argument tokens.
fn split_windows_args(rest: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut has_token = false;
    for ch in rest.chars() {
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

fn is_msiexec(exe: &str) -> bool {
    let base = exe.rsplit(['\\', '/']).next().unwrap_or(exe);
    base.eq_ignore_ascii_case("msiexec.exe") || base.eq_ignore_ascii_case("msiexec")
}

/// Safely parses a Windows `UninstallString` into `(executable, args)` without any shell invocation.
///
/// Handles:
/// - Quoted executables with spaces + arguments: `"C:\Program Files\App\unins000.exe" /SILENT`
/// - Unquoted executables with spaces verified via `Path::is_file()` or `.exe` boundary
/// - `MsiExec.exe /I{GUID}` -> automatically rewrites `/I` / `-I` to `/X` (uninstall!)
pub fn parse_uninstall_command(cmd: &str) -> Result<(String, Vec<String>), String> {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return Err("Empty uninstall command".into());
    }
    if trimmed.chars().any(|c| c == '\0' || (c.is_control() && c != '\t')) {
        return Err("Uninstall command contains invalid control characters".into());
    }

    let (exe_raw, rest) = if let Some(after_q) = trimmed.strip_prefix('"') {
        let Some((inside, tail)) = after_q.split_once('"') else {
            return Err("Unclosed quote in uninstall command".into());
        };
        (inside.trim(), tail.trim())
    } else {
        // Scan case-insensitive `.exe` boundaries; prefer an existing file on disk first.
        let lower = trimmed.to_ascii_lowercase();
        let mut search_from = 0usize;
        let mut first_exe_split: Option<(&str, &str)> = None;
        let mut verified_split: Option<(&str, &str)> = None;
        while let Some(rel) = lower[search_from..].find(".exe") {
            let end = search_from + rel + 4;
            let boundary_ok = end == trimmed.len()
                || trimmed[end..].starts_with(char::is_whitespace);
            if boundary_ok {
                let cand_exe = trimmed[..end].trim();
                let cand_rest = trimmed[end..].trim();
                if first_exe_split.is_none() {
                    first_exe_split = Some((cand_exe, cand_rest));
                }
                if Path::new(cand_exe).is_file() {
                    verified_split = Some((cand_exe, cand_rest));
                    break;
                }
            }
            search_from = end;
        }
        if let Some(pair) = verified_split.or(first_exe_split) {
            pair
        } else if let Some((head, tail)) = trimmed.split_once(char::is_whitespace) {
            (head.trim(), tail.trim())
        } else {
            (trimmed, "")
        }
    };

    if exe_raw.is_empty() {
        return Err("Missing executable path in uninstall command".into());
    }

    let mut args = split_windows_args(rest);

    // Rewrite MSI install flag `/I` / `-I` -> `/X` so clicking Uninstall truly uninstalls.
    if is_msiexec(exe_raw) {
        for arg in &mut args {
            if arg.eq_ignore_ascii_case("/I") || arg.eq_ignore_ascii_case("-I") {
                *arg = "/X".into();
            } else if arg.len() > 2
                && (arg.starts_with("/I")
                    || arg.starts_with("/i")
                    || arg.starts_with("-I")
                    || arg.starts_with("-i"))
            {
                let suffix = &arg[2..];
                *arg = format!("/X{suffix}");
            }
        }
    }

    Ok((exe_raw.to_string(), args))
}

fn quote_win_arg(arg: &str) -> String {
    if arg.is_empty() {
        return "\"\"".into();
    }
    if !arg.chars().any(|c| c.is_whitespace() || c == '"') {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 4);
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

fn system32_msiexec() -> String {
    let mut buf = [0u16; 260];
    let n = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if n > 0 && n < buf.len() {
        let dir = OsString::from_wide(&buf[..n]);
        let p = Path::new(&dir).join("msiexec.exe");
        if p.is_file() {
            return p.to_string_lossy().into_owned();
        }
    }
    "msiexec.exe".into()
}

fn validate_uninstaller_exe(exe: &str) -> Result<(), String> {
    let trimmed = exe.trim();
    let lower = trimmed.to_ascii_lowercase();
    if trimmed.is_empty()
        || trimmed.starts_with(r"\\")
        || trimmed.starts_with("//")
        || lower.contains("://")
        || lower.starts_with("ms-msdt:")
        || lower.starts_with("ms-settings:")
        || trimmed.chars().any(|c| c.is_control())
    {
        return Err(format!("Blocked unsafe uninstaller target `{trimmed}`"));
    }
    if !(lower.ends_with(".exe") || lower.ends_with(".msi")) {
        return Err(format!("Uninstaller must be a local .exe or .msi binary (`{trimmed}`)"));
    }
    Ok(())
}

/// Safely launches an uninstaller via `ShellExecuteW("open", exe, params)` (never `cmd.exe /C`).
///
/// Using `ShellExecuteW` directly on the parsed executable allows Windows UAC elevation manifests
/// on MSI / Inno / NSIS uninstallers to prompt cleanly instead of failing with `ERROR_ELEVATION_REQUIRED`.
pub fn launch_uninstaller(cmd: &str) -> Result<(), String> {
    let (exe_parsed, args) = parse_uninstall_command(cmd)?;
    let exe = if is_msiexec(&exe_parsed) && !Path::new(&exe_parsed).is_file() {
        system32_msiexec()
    } else {
        exe_parsed
    };
    validate_uninstaller_exe(&exe)?;

    let params_str: String = args
        .iter()
        .map(|a| quote_win_arg(a))
        .collect::<Vec<_>>()
        .join(" ");

    let verb_w = to_wide_nul("open");
    let exe_w = to_wide_nul(&exe);
    let params_w = to_wide_nul(&params_str);
    let rc = unsafe {
        ShellExecuteW(
            0,
            verb_w.as_ptr(),
            exe_w.as_ptr(),
            if params_str.is_empty() {
                null()
            } else {
                params_w.as_ptr()
            },
            null(),
            SW_SHOWNORMAL,
        )
    };
    if rc > 32 {
        Ok(())
    } else {
        Err(format!("Failed to launch uninstaller `{exe}` (ShellExecute code {rc})"))
    }
}

/// Resolves an openable install directory for an app (`InstallLocation` or uninstaller parent dir).
pub fn resolve_install_folder(app: &InstalledApp) -> Option<String> {
    let loc = app.install_location.trim().trim_matches('"');
    if !loc.is_empty() && Path::new(loc).is_dir() {
        return Some(loc.to_string());
    }
    if let Some(cmd) = best_uninstall_cmd(app)
        && let Ok((exe, _)) = parse_uninstall_command(cmd)
        && !is_msiexec(&exe)
    {
        let p = Path::new(&exe);
        if p.is_file()
            && let Some(parent) = p.parent()
            && parent.is_dir()
        {
            let low = parent.to_string_lossy().to_ascii_lowercase();
            if !low.ends_with(r"\windows\system32") && !low.ends_with(r"\windows\syswow64") {
                return Some(parent.to_string_lossy().into_owned());
            }
        }
    }
    None
}

/// Serializes installed apps diagnostic summary (`--dump-apps-json`) with zero external crates.
pub fn apps_to_dump_json(apps: &[InstalledApp], elapsed_ms: u64) -> String {
    let total_kb: u64 = apps.iter().map(|a| a.estimated_size_kb).sum();
    let top: Vec<String> = apps
        .iter()
        .take(10)
        .map(|a| {
            format!(
                "{{\"name\":\"{}\",\"publisher\":\"{}\",\"version\":\"{}\",\"install_date\":\"{}\",\"size_kb\":{},\"user_scope\":{},\"has_uninstall\":{}}}",
                rustwin_vram::json_escape(&a.display_name),
                rustwin_vram::json_escape(&a.publisher),
                rustwin_vram::json_escape(&a.version),
                rustwin_vram::json_escape(&a.install_date),
                a.estimated_size_kb,
                a.is_user_scope,
                best_uninstall_cmd(a).is_some()
            )
        })
        .collect();
    format!(
        "{{\"ok\":true,\"count\":{},\"total_size_kb\":{},\"elapsed_ms\":{},\"top_items\":[{}]}}",
        apps.len(),
        total_kb,
        elapsed_ms,
        top.join(",")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_registry_install_dates_safely() {
        assert_eq!(format_install_date("20250314"), "2025-03-14");
        assert_eq!(format_install_date(" 20241201 "), "2024-12-01");
        assert_eq!(format_install_date("2025-07-19"), "2025-07-19");
        assert_eq!(format_install_date("20259999"), "");
        assert_eq!(format_install_date("invalid"), "");
        assert_eq!(format_install_date(""), "");
    }

    #[test]
    fn parses_quoted_unquoted_and_msiexec_uninstall_commands() {
        let (exe1, args1) =
            parse_uninstall_command(r#""C:\Program Files\Vendor App\unins000.exe" /SILENT "--dir=C:\Temp Dir""#)
                .unwrap();
        assert_eq!(exe1, r"C:\Program Files\Vendor App\unins000.exe");
        assert_eq!(args1, vec!["/SILENT", "--dir=C:\\Temp Dir"]);

        let (exe2, args2) =
            parse_uninstall_command(r"C:\Program Files\Sample Suite\uninstall.exe /S /norestart")
                .unwrap();
        assert_eq!(exe2, r"C:\Program Files\Sample Suite\uninstall.exe");
        assert_eq!(args2, vec!["/S", "/norestart"]);

        let (exe3, args3) =
            parse_uninstall_command("MsiExec.exe /I{12345678-1234-1234-1234-1234567890AB}")
                .unwrap();
        assert_eq!(exe3, "MsiExec.exe");
        assert_eq!(args3, vec!["/X{12345678-1234-1234-1234-1234567890AB}"]);

        let (exe4, args4) =
            parse_uninstall_command("msiexec.exe /i {AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE} /qn")
                .unwrap();
        assert_eq!(exe4, "msiexec.exe");
        assert_eq!(args4, vec!["/X", "{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}", "/qn"]);

        assert!(parse_uninstall_command("").is_err());
        assert!(parse_uninstall_command("app.exe\0/bad").is_err());
        assert!(parse_uninstall_command("\"C:\\unclosed.exe").is_err());
    }

    #[test]
    fn live_registry_app_enumeration_runs_without_panic() {
        let apps = collect_installed_apps();
        let json = apps_to_dump_json(&apps, 12);
        assert!(json.starts_with("{\"ok\":true,\"count\":"));
    }

    #[test]
    fn installed_app_stable_id_distinguishes_scope_and_persists_across_reorder() {
        let user_app = InstalledApp {
            key_name: "SampleApp_is1".into(),
            display_name: "Sample App".into(),
            publisher: "Sample Co".into(),
            version: "2.1.0".into(),
            install_date: "2026-01-15".into(),
            estimated_size_kb: 12_000,
            install_location: r"C:\Apps\Sample".into(),
            uninstall_string: r"C:\Apps\Sample\unins000.exe".into(),
            quiet_uninstall_string: String::new(),
            is_user_scope: true,
        };
        let machine_app = InstalledApp {
            is_user_scope: false,
            ..user_app.clone()
        };
        assert_ne!(user_app.stable_id(), machine_app.stable_id());
        let mut updated_size = user_app.clone();
        updated_size.estimated_size_kb = 24_000;
        assert_eq!(user_app.stable_id(), updated_size.stable_id());
    }
}
