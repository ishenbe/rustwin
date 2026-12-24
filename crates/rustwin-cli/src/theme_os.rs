//! OS-wide visual unification (`rustwin theme --apply | --rollback`):
//! - Applies `<install_dir>\themes\cosmic-carbon\hero.jpg` as Windows 11 Desktop Wallpaper via Win32 `SystemParametersInfoW`
//! - Enforces Windows DWM Dark Mode (`AppsUseLightTheme=0`, `SystemUsesLightTheme=0`) with neutral dark titlebars (`ColorPrevalence=0`)
//! - Injects the `RustWin Cosmic Carbon` color scheme into Windows Terminal `settings.json` (with atomic `.bak` backup)
//! - Snapshots all prior HKCU values before first mutation for clean 1-click rollback.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

use crate::sys::{reg_query_value, run_silent_result};

const SPI_SETDESKWALLPAPER: u32 = 0x0014;
const SPIF_UPDATEINIFILE: u32 = 0x01;
const SPIF_SENDCHANGE: u32 = 0x02;
const HWND_BROADCAST: isize = 0xFFFF;
const WM_SETTINGCHANGE: u32 = 0x001A;
const SMTO_ABORTIFHUNG: u32 = 0x0002;

/// Authentic Windows 10/11 Blue (`#0078D4`) DWM & Explorer accent defaults.
const WIN_BLUE_ACCENT_ABGR_DEC: &str = "4292114432"; // 0xFFD47800 (#0078D4)
const WIN_BLUE_COLORIZATION_ARGB_DEC: &str = "3288365268"; // 0xC40078D4
const WIN_BLUE_START_ABGR_DEC: &str = "4289617664"; // 0xFFAE5F00

fn system32_reg_exe() -> String {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetSystemDirectoryW(lpBuffer: *mut u16, uSize: u32) -> u32;
    }
    let mut buf = [0u16; 260];
    // SAFETY: `buf` is valid writable UTF-16 storage of length `buf.len()`.
    let n = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    let dir = if n > 0 && n < buf.len() {
        let p = PathBuf::from(OsString::from_wide(&buf[..n]));
        if p.is_absolute() {
            p
        } else {
            PathBuf::from(format!(
                "{}:\\Windows\\System32",
                rustwin_vram::paths::system_drive_letter()
            ))
        }
    } else {
        PathBuf::from(format!(
            "{}:\\Windows\\System32",
            rustwin_vram::paths::system_drive_letter()
        ))
    };
    dir.join("reg.exe").to_string_lossy().into_owned()
}

fn hero_wallpaper_path() -> PathBuf {
    let data = rustwin_vram::paths::data_dir();
    let installed = data.join(r"themes\cosmic-carbon\hero.jpg");
    if installed.is_file() && rustwin_vram::paths::has_no_reparse_in_chain(&installed) {
        return installed;
    }
    let sibling = rustwin_vram::paths::install_dir().join(r"themes\cosmic-carbon\hero.jpg");
    if sibling.is_file() && rustwin_vram::paths::has_no_reparse_in_chain(&sibling) {
        return sibling;
    }
    installed
}

/// Returns `true` when `themes\cosmic-carbon\hero.jpg` exists as a safe non-reparse file.
pub fn has_hero_wallpaper() -> bool {
    let p = hero_wallpaper_path();
    p.is_file() && rustwin_vram::paths::has_no_reparse_in_chain(&p)
}

#[link(name = "user32")]
unsafe extern "system" {
    fn SystemParametersInfoW(
        uiAction: u32,
        uiParam: u32,
        pvParam: *mut std::ffi::c_void,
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

/// Broadcasts `WM_SETTINGCHANGE` (`ImmersiveColorSet` + `WindowsThemeElement`) so Explorer,
/// Windows dialogs, and live desktop apps refresh colors immediately without waiting for re-login.
pub fn broadcast_windows_theme_change() {
    for section in ["ImmersiveColorSet", "WindowsThemeElement"] {
        let wide: Vec<u16> = OsStr::new(section).encode_wide().chain(Some(0)).collect();
        let mut result: usize = 0;
        // SAFETY: `wide` is null-terminated UTF-16 valid for the duration of SendMessageTimeoutW.
        unsafe {
            let _ = SendMessageTimeoutW(
                HWND_BROADCAST,
                WM_SETTINGCHANGE,
                0,
                wide.as_ptr() as isize,
                SMTO_ABORTIFHUNG,
                500,
                &raw mut result,
            );
        }
    }
}

const ABSENT_MARKER: &str = "__ABSENT__";

fn set_desktop_wallpaper_raw(raw: &str) -> Result<(), String> {
    let mut wide: Vec<u16> = OsStr::new(raw).encode_wide().chain(Some(0)).collect();
    // SAFETY: `wide` is null-terminated UTF-16 valid for the duration of the Win32 call.
    let ok = unsafe {
        SystemParametersInfoW(
            SPI_SETDESKWALLPAPER,
            0,
            wide.as_mut_ptr().cast(),
            SPIF_UPDATEINIFILE | SPIF_SENDCHANGE,
        )
    };
    if ok == 0 {
        return Err("SystemParametersInfoW(SPI_SETDESKWALLPAPER) failed".into());
    }
    Ok(())
}

fn set_desktop_wallpaper(path: &Path) -> Result<(), String> {
    if !path.is_file() {
        return Err(format!("wallpaper file not found: {}", path.display()));
    }
    set_desktop_wallpaper_raw(&path.to_string_lossy())
}

fn snapshot_file() -> PathBuf {
    rustwin_vram::paths::data_dir().join("rustwin-theme-snapshot.tsv")
}

/// Resolves the theme rollback snapshot safely.
/// Checks `data_dir()` first, then falls back to per-user `%LOCALAPPDATA%\RustWin\data`
/// during elevated Machine-scope uninstall so user-applied themes still roll back without
/// ever writing or deleting inside user-writable `%LOCALAPPDATA%` from High IL.
fn resolve_rollback_snapshot() -> Option<(PathBuf, bool)> {
    let primary = snapshot_file();
    if primary.is_file() && rustwin_vram::paths::is_safe_local_path(&primary, false) {
        return Some((primary, true));
    }
    let user_fallback = rustwin_vram::paths::local_appdata_root()
        .join("data")
        .join("rustwin-theme-snapshot.tsv");
    if user_fallback != primary
        && user_fallback.is_file()
        && rustwin_vram::paths::is_safe_local_path(&user_fallback, false)
    {
        let can_delete = rustwin_vram::paths::is_confirmed_unprivileged();
        return Some((user_fallback, can_delete));
    }
    None
}

fn save_theme_snapshot_once() -> Result<(), String> {
    let path = snapshot_file();
    if !rustwin_vram::paths::has_no_reparse_in_chain(&path) {
        return Err(format!(
            "refusing to write theme snapshot through reparse point: {}",
            path.display()
        ));
    }
    if path.exists() {
        return Ok(());
    }
    let q = |key: &str, name: &str| {
        reg_query_value(key, Some(name)).unwrap_or_else(|| ABSENT_MARKER.to_string())
    };
    let wall = q(r"HKCU\Control Panel\Desktop", "WallPaper");
    let wall_style = q(r"HKCU\Control Panel\Desktop", "WallpaperStyle");
    let tile_wall = q(r"HKCU\Control Panel\Desktop", "TileWallpaper");
    let pers = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize";
    let apps_light = q(pers, "AppsUseLightTheme");
    let sys_light = q(pers, "SystemUsesLightTheme");
    let pers_prev = q(pers, "ColorPrevalence");
    let dwm = r"HKCU\Software\Microsoft\Windows\DWM";
    let accent = q(dwm, "AccentColor");
    let dwm_prev = q(dwm, "ColorPrevalence");

    let body = format!(
        "wallpaper\t{wall}\nwall_style\t{wall_style}\ntile_wall\t{tile_wall}\napps_light\t{apps_light}\nsys_light\t{sys_light}\npers_prev\t{pers_prev}\naccent\t{accent}\ndwm_prev\t{dwm_prev}\n"
    );
    if let Some(p) = path.parent() {
        fs::create_dir_all(p).map_err(|e| format!("create snapshot dir: {e}"))?;
    }
    let tmp = path.with_extension(format!("tsv.{}.tmp", std::process::id()));
    if !rustwin_vram::paths::has_no_reparse_in_chain(&tmp) {
        return Err(format!(
            "refusing to write temp theme snapshot through reparse point: {}",
            tmp.display()
        ));
    }
    fs::write(&tmp, body).map_err(|e| format!("write theme snapshot: {e}"))?;
    if let Err(e) = fs::rename(&tmp, &path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("commit theme snapshot: {e}"));
    }
    Ok(())
}

fn find_windows_terminal_settings() -> Option<PathBuf> {
    // Security (Machine-scope High-IL): never trust %LOCALAPPDATA% or mutate user-writable
    // Windows Terminal Packages files from an elevated Admin process.
    if !rustwin_vram::paths::is_confirmed_unprivileged() {
        return None;
    }
    let local = std::env::var("LOCALAPPDATA").ok()?;
    let pkg_root = PathBuf::from(local).join("Packages");
    if !rustwin_vram::paths::has_no_reparse_in_chain(&pkg_root) {
        return None;
    }
    let rd = fs::read_dir(pkg_root).ok()?;
    for entry in rd.flatten() {
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if name.starts_with("microsoft.windowsterminal_") {
            let candidate = entry.path().join(r"LocalState\settings.json");
            if candidate.is_file() && rustwin_vram::paths::has_no_reparse_in_chain(&candidate) {
                return Some(candidate);
            }
        }
    }
    None
}

const TERMINAL_SCHEME_JSON: &str = r##"{
            "name": "RustWin Cosmic Carbon",
            "background": "#060504",
            "foreground": "#F5F5F7",
            "cursorColor": "#00F0FF",
            "selectionBackground": "#35281E",
            "black": "#171411",
            "red": "#EE6E45",
            "green": "#8DD17E",
            "yellow": "#D99A28",
            "blue": "#6CA6FF",
            "purple": "#C89EFF",
            "cyan": "#00F0FF",
            "white": "#CDB99D",
            "brightBlack": "#705018",
            "brightRed": "#FF8866",
            "brightGreen": "#B4F0A7",
            "brightYellow": "#F3CE7D",
            "brightBlue": "#C9DDFF",
            "brightPurple": "#E0C4FF",
            "brightCyan": "#7AF6FF",
            "brightWhite": "#FFE2D4"
        }"##;

/// Finds a JSON property key outside `//` line comments and `/* */` block comments, returning
/// the byte index of the opening `"` of the key.
fn find_json_key(src: &str, key_quoted: &str) -> Option<usize> {
    let bytes = src.as_bytes();
    let kb = key_quoted.as_bytes();
    let mut i = 0usize;
    let mut in_str = false;
    while i < bytes.len() {
        if !in_str && bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if !in_str && bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        if !in_str && bytes[i] == b'"' {
            if bytes.get(i..i + kb.len()) == Some(kb) {
                let mut after = i + kb.len();
                while after < bytes.len() && bytes[after].is_ascii_whitespace() {
                    after += 1;
                }
                if bytes.get(after) == Some(&b':') {
                    return Some(i);
                }
            }
            in_str = true;
            i += 1;
            continue;
        }
        if in_str {
            if bytes[i] == b'\\' {
                i += 2;
                continue;
            }
            if bytes[i] == b'"' {
                in_str = false;
            }
        }
        i += 1;
    }
    None
}

/// Returns `(open_brace_idx, close_brace_idx)` for the JSON object starting at `open_brace_idx`.
fn matching_brace_span(src: &str, open_idx: usize) -> Option<(usize, usize)> {
    let bytes = src.as_bytes();
    if bytes.get(open_idx) != Some(&b'{') {
        return None;
    }
    let mut depth = 0usize;
    let mut in_str = false;
    let mut i = open_idx;
    while i < bytes.len() {
        if !in_str && bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if in_str {
            if bytes[i] == b'\\' {
                i += 2;
                continue;
            }
            if bytes[i] == b'"' {
                in_str = false;
            }
        } else {
            match bytes[i] {
                b'"' => in_str = true,
                b'{' => depth += 1,
                b'}' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return Some((open_idx, i));
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    None
}

/// Cleanly injects `RustWin Cosmic Carbon` into Windows Terminal `settings.json` `"schemes": [...]`
/// AND activates it under `profiles.defaults.colorScheme` without duplicating keys or corrupting comments.
pub fn inject_terminal_scheme_str(json: &str) -> Result<(String, bool), String> {
    let mut out = json.to_string();
    let mut changed = false;

    if !out.contains("\"name\": \"RustWin Cosmic Carbon\"") {
        let Some(schemes_pos) = find_json_key(&out, "\"schemes\"") else {
            return Err("Windows Terminal settings.json has no \"schemes\" array".into());
        };
        let after = &out[schemes_pos..];
        let Some(bracket_rel) = after.find('[') else {
            return Err("Malformed \"schemes\" section in settings.json".into());
        };
        let insert_at = schemes_pos + bracket_rel + 1;
        let rest_trimmed = out[insert_at..].trim_start();
        let sep = if rest_trimmed.starts_with(']') { "" } else { "," };
        let mut next = String::with_capacity(out.len() + TERMINAL_SCHEME_JSON.len() + 32);
        next.push_str(&out[..insert_at]);
        next.push('\n');
        next.push_str("        ");
        next.push_str(TERMINAL_SCHEME_JSON);
        next.push_str(sep);
        next.push_str(&out[insert_at..]);
        out = next;
        changed = true;
    }

    // Activate scheme inside `profiles.defaults` without inserting a duplicate `"colorScheme"` key
    if let Some(def_pos) = find_json_key(&out, "\"defaults\"")
        && let Some(brace_rel) = out[def_pos..].find('{')
        && let Some((open_idx, close_idx)) = matching_brace_span(&out, def_pos + brace_rel)
    {
        let block = &out[open_idx..=close_idx];
        if let Some(cs_rel) = find_json_key(block, "\"colorScheme\"") {
            let abs_cs = open_idx + cs_rel;
            if let Some(colon_rel) = out[abs_cs..close_idx].find(':') {
                let after_colon = abs_cs + colon_rel + 1;
                // Only update string-valued colorScheme (preserve object-typed {"dark":..,"light":..} untouched)
                if out[after_colon..close_idx].trim_start().starts_with('"')
                    && let Some(q1_rel) = out[after_colon..close_idx].find('"')
                {
                    let v_start = after_colon + q1_rel + 1;
                    if let Some(q2_rel) = out[v_start..close_idx].find('"') {
                        let v_end = v_start + q2_rel;
                        if &out[v_start..v_end] != "RustWin Cosmic Carbon" {
                            let mut next = String::with_capacity(out.len() + 32);
                            next.push_str(&out[..v_start]);
                            next.push_str("RustWin Cosmic Carbon");
                            next.push_str(&out[v_end..]);
                            out = next;
                            changed = true;
                        }
                    }
                }
            }
        } else {
            let body_inner = out[open_idx + 1..close_idx].trim();
            let mut next = String::with_capacity(out.len() + 64);
            next.push_str(&out[..open_idx + 1]);
            if body_inner.is_empty() {
                next.push_str("\n            \"colorScheme\": \"RustWin Cosmic Carbon\"\n        ");
            } else {
                next.push_str("\n            \"colorScheme\": \"RustWin Cosmic Carbon\",");
            }
            next.push_str(&out[open_idx + 1..]);
            out = next;
            changed = true;
        }
    }

    Ok((out, changed))
}

/// Extracts the current string-valued `profiles.defaults.colorScheme` from Windows Terminal JSONC.
fn extract_defaults_color_scheme(src: &str) -> Option<String> {
    let def_pos = find_json_key(src, "\"defaults\"")?;
    let brace_rel = src[def_pos..].find('{')?;
    let (open_idx, close_idx) = matching_brace_span(src, def_pos + brace_rel)?;
    let block = &src[open_idx..=close_idx];
    let cs_rel = find_json_key(block, "\"colorScheme\"")?;
    let abs_cs = open_idx + cs_rel;
    let colon_rel = src[abs_cs..close_idx].find(':')?;
    let after_colon = abs_cs + colon_rel + 1;
    let trimmed = src[after_colon..close_idx].trim_start();
    if !trimmed.starts_with('"') {
        return None;
    }
    let q1_rel = src[after_colon..close_idx].find('"')?;
    let v_start = after_colon + q1_rel + 1;
    let q2_rel = src[v_start..close_idx].find('"')?;
    let val = &src[v_start..v_start + q2_rel];
    (!val.is_empty()).then(|| val.to_string())
}

/// Returns `(open_bracket_idx, close_bracket_idx)` for the JSON array starting at `open_idx`.
fn matching_bracket_span(src: &str, open_idx: usize) -> Option<(usize, usize)> {
    let bytes = src.as_bytes();
    if bytes.get(open_idx) != Some(&b'[') {
        return None;
    }
    let mut depth = 0usize;
    let mut in_str = false;
    let mut i = open_idx;
    while i < bytes.len() {
        if !in_str && bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if !in_str && bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        if in_str {
            if bytes[i] == b'\\' {
                i += 2;
                continue;
            }
            if bytes[i] == b'"' {
                in_str = false;
            }
        } else {
            match bytes[i] {
                b'"' => in_str = true,
                b'[' => depth += 1,
                b']' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return Some((open_idx, i));
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    None
}

/// Surgically removes ONLY the injected `RustWin Cosmic Carbon` scheme entry and restores or removes
/// `profiles.defaults.colorScheme` when it points to `RustWin Cosmic Carbon`, preserving all newer
/// user profiles, fonts, keybindings, and other color schemes untouched.
pub fn remove_terminal_scheme_str(
    json: &str,
    previous_color_scheme: Option<&str>,
) -> (String, bool) {
    if !json.contains("RustWin Cosmic Carbon") {
        return (json.to_string(), false);
    }
    let mut out = json.to_string();
    let mut changed = false;

    // 1. Restore or remove `profiles.defaults.colorScheme` ONLY if it currently references our scheme
    if let Some(def_pos) = find_json_key(&out, "\"defaults\"")
        && let Some(brace_rel) = out[def_pos..].find('{')
        && let Some((open_idx, close_idx)) = matching_brace_span(&out, def_pos + brace_rel)
    {
        let block = &out[open_idx..=close_idx];
        if let Some(cs_rel) = find_json_key(block, "\"colorScheme\"") {
            let abs_cs = open_idx + cs_rel;
            if let Some(colon_rel) = out[abs_cs..close_idx].find(':') {
                let after_colon = abs_cs + colon_rel + 1;
                if out[after_colon..close_idx].trim_start().starts_with('"')
                    && let Some(q1_rel) = out[after_colon..close_idx].find('"')
                {
                    let v_start = after_colon + q1_rel + 1;
                    if let Some(q2_rel) = out[v_start..close_idx].find('"') {
                        let v_end = v_start + q2_rel;
                        if &out[v_start..v_end] == "RustWin Cosmic Carbon" {
                            let safe_prev = previous_color_scheme
                                .map(str::trim)
                                .filter(|s| !s.is_empty() && *s != "RustWin Cosmic Carbon" && !s.contains('"'));
                            if let Some(prev) = safe_prev {
                                let mut next = String::with_capacity(out.len() + prev.len());
                                next.push_str(&out[..v_start]);
                                next.push_str(prev);
                                next.push_str(&out[v_end..]);
                                out = next;
                                changed = true;
                            } else {
                                // Remove `"colorScheme": "RustWin Cosmic Carbon"` cleanly along with adjacent comma
                                let prop_end_quote = v_end + 1;
                                let bytes = out.as_bytes();
                                let mut after = prop_end_quote;
                                while after < close_idx && bytes[after].is_ascii_whitespace() {
                                    after += 1;
                                }
                                let (rm_start, rm_end) = if after < close_idx && bytes[after] == b',' {
                                    let mut end = after + 1;
                                    while end < close_idx && matches!(bytes[end], b' ' | b'\t') {
                                        end += 1;
                                    }
                                    if end < close_idx && bytes[end] == b'\r' {
                                        end += 1;
                                    }
                                    if end < close_idx && bytes[end] == b'\n' {
                                        end += 1;
                                    }
                                    let mut start = abs_cs;
                                    while start > open_idx + 1 && matches!(bytes[start - 1], b' ' | b'\t') {
                                        start -= 1;
                                    }
                                    (start, end)
                                } else {
                                    // Last property in defaults: strip preceding comma if one exists
                                    let mut start = abs_cs;
                                    while start > open_idx + 1 && bytes[start - 1].is_ascii_whitespace() {
                                        start -= 1;
                                    }
                                    if start > open_idx + 1 && bytes[start - 1] == b',' {
                                        start -= 1;
                                    }
                                    (start, prop_end_quote)
                                };
                                let mut next = String::with_capacity(out.len());
                                next.push_str(&out[..rm_start]);
                                next.push_str(&out[rm_end..]);
                                out = next;
                                changed = true;
                            }
                        }
                    }
                }
            }
        }
    }

    // 2. Surgically remove ONLY the `RustWin Cosmic Carbon` object from `"schemes": [...]`
    if let Some(schemes_pos) = find_json_key(&out, "\"schemes\"")
        && let Some(bracket_rel) = out[schemes_pos..].find('[')
        && let Some((arr_open, arr_close)) = matching_bracket_span(&out, schemes_pos + bracket_rel)
    {
        let bytes = out.as_bytes();
        let mut cursor = arr_open + 1;
        let mut target_span: Option<(usize, usize)> = None;
        while cursor < arr_close {
            if bytes[cursor] == b'{'
                && let Some((obj_start, obj_end)) = matching_brace_span(&out, cursor)
            {
                let obj = &out[obj_start..=obj_end];
                if obj.contains("\"RustWin Cosmic Carbon\"")
                    && find_json_key(obj, "\"name\"").is_some()
                {
                    target_span = Some((obj_start, obj_end));
                    break;
                }
                cursor = obj_end + 1;
                continue;
            }
            cursor += 1;
        }
        if let Some((obj_start, obj_end)) = target_span {
            let mut after = obj_end + 1;
            while after < arr_close && bytes[after].is_ascii_whitespace() {
                after += 1;
            }
            let (rm_start, rm_end) = if after < arr_close && bytes[after] == b',' {
                let mut end = after + 1;
                while end < arr_close && matches!(bytes[end], b' ' | b'\t') {
                    end += 1;
                }
                if end < arr_close && bytes[end] == b'\r' {
                    end += 1;
                }
                if end < arr_close && bytes[end] == b'\n' {
                    end += 1;
                }
                let mut start = obj_start;
                while start > arr_open + 1 && matches!(bytes[start - 1], b' ' | b'\t') {
                    start -= 1;
                }
                if start > arr_open + 1 && bytes[start - 1] == b'\n' {
                    start -= 1;
                    if start > arr_open + 1 && bytes[start - 1] == b'\r' {
                        start -= 1;
                    }
                }
                (start, end)
            } else {
                // Sole or last element in schemes array
                let mut start = obj_start;
                while start > arr_open + 1 && bytes[start - 1].is_ascii_whitespace() {
                    start -= 1;
                }
                if start > arr_open + 1 && bytes[start - 1] == b',' {
                    start -= 1;
                }
                let mut end = obj_end + 1;
                while end < arr_close && matches!(bytes[end], b' ' | b'\t') {
                    end += 1;
                }
                (start, end)
            };
            let mut next = String::with_capacity(out.len());
            next.push_str(&out[..rm_start]);
            next.push_str(&out[rm_end..]);
            out = next;
            changed = true;
        }
    }

    (out, changed)
}

fn apply_windows_terminal_theme() -> Result<String, String> {
    let Some(path) = find_windows_terminal_settings() else {
        if !rustwin_vram::paths::is_confirmed_unprivileged() {
            return Ok("elevated context: skipped user-writable Windows Terminal settings.json".into());
        }
        return Ok("Windows Terminal not installed (skipped)".into());
    };
    let bak = path.with_extension("json.rustwin.bak");
    if !rustwin_vram::paths::has_no_reparse_in_chain(&path)
        || !rustwin_vram::paths::has_no_reparse_in_chain(&bak)
    {
        return Err("refusing to touch Windows Terminal settings through reparse point".into());
    }
    let raw = fs::read_to_string(&path).map_err(|e| format!("read terminal settings: {e}"))?;
    let (updated, changed) = inject_terminal_scheme_str(&raw)?;
    if !changed {
        return Ok(format!("already present in {}", path.display()));
    }
    if !bak.exists() {
        let _ = fs::copy(&path, &bak);
    }
    let tmp = path.with_extension(format!("json.{}.tmp", std::process::id()));
    if !rustwin_vram::paths::has_no_reparse_in_chain(&tmp) {
        return Err("refusing to write temp Windows Terminal settings through reparse point".into());
    }
    fs::write(&tmp, updated).map_err(|e| format!("write temp settings: {e}"))?;
    if let Err(e) = fs::rename(&tmp, &path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("replace settings.json: {e}"));
    }
    Ok(format!("injected RustWin Cosmic Carbon into {}", path.display()))
}

fn reg_sz(key: &str, name: &str, val: &str) -> Result<(), String> {
    let reg = system32_reg_exe();
    run_silent_result(&reg, &["add", key, "/v", name, "/t", "REG_SZ", "/d", val, "/f"]).map(|_| ())
}

fn reg_dword(key: &str, name: &str, val: &str) -> Result<(), String> {
    let reg = system32_reg_exe();
    run_silent_result(&reg, &["add", key, "/v", name, "/t", "REG_DWORD", "/d", val, "/f"]).map(|_| ())
}

fn is_safe_small_numeric_sz(raw: &str) -> bool {
    let t = raw.trim();
    !t.is_empty() && t.len() <= 8 && t.bytes().all(|b| b.is_ascii_digit())
}

fn parse_reg_dword_u32(raw: &str) -> Option<u32> {
    let t = raw.trim();
    if t.is_empty() {
        return None;
    }
    t.strip_prefix("0x")
        .or_else(|| t.strip_prefix("0X"))
        .and_then(|h| u32::from_str_radix(h, 16).ok())
        .or_else(|| t.parse::<u32>().ok())
}

fn parse_reg_dword_dec(raw: &str) -> Option<String> {
    parse_reg_dword_u32(raw).map(|n| n.to_string())
}

fn is_cosmic_carbon_wallpaper(raw: &str) -> bool {
    let norm = raw
        .trim()
        .trim_matches('"')
        .replace('/', "\\")
        .to_ascii_lowercase();
    norm == r"cosmic-carbon\hero.jpg" || norm.ends_with(r"\cosmic-carbon\hero.jpg")
}

fn stock_windows_wallpaper_candidates(apps_dark: bool, sys_drive: char) -> Vec<PathBuf> {
    let root = format!("{sys_drive}:\\Windows\\Web\\Wallpaper");
    if apps_dark {
        vec![
            PathBuf::from(format!(r"{root}\Windows\img19.jpg")),
            PathBuf::from(format!(r"{root}\Windows\img0.jpg")),
            PathBuf::from(format!(r"{root}\ThemeA\img20.jpg")),
        ]
    } else {
        vec![
            PathBuf::from(format!(r"{root}\Windows\img0.jpg")),
            PathBuf::from(format!(r"{root}\ThemeA\img20.jpg")),
        ]
    }
}

fn find_stock_windows_wallpaper(apps_dark: bool) -> Option<PathBuf> {
    let drive = rustwin_vram::paths::system_drive_letter();
    stock_windows_wallpaper_candidates(apps_dark, drive)
        .into_iter()
        .find(|p| p.is_file() && rustwin_vram::paths::is_safe_local_path(p, false))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BaselineResetDecision {
    reset_accent_to_blue: bool,
    reset_wallpaper_to_stock: bool,
}

fn decide_windows_baseline_reset(
    accent_raw: Option<&str>,
    wallpaper_raw: Option<&str>,
) -> BaselineResetDecision {
    let accent_is_amber = accent_raw
        .and_then(parse_reg_dword_u32)
        .is_some_and(rustwin_vram::win_visual::is_rustwin_amber_accent_abgr);
    let wall_is_cosmic = wallpaper_raw.is_some_and(is_cosmic_carbon_wallpaper);
    // P2-9: Keep accent and wallpaper rollback strictly independent so restoring a missing
    // wallpaper NEVER overwrites a user's custom non-RustWin Windows accent color.
    BaselineResetDecision {
        reset_accent_to_blue: accent_is_amber,
        reset_wallpaper_to_stock: wall_is_cosmic,
    }
}

fn apply_clean_windows_baseline(reset_accent: bool, reset_wall: bool, quiet: bool) -> usize {
    let mut errs = 0usize;
    let dwm = r"HKCU\Software\Microsoft\Windows\DWM";
    let pers = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize";
    let explorer_accent = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Accent";

    if reset_accent {
        for (key, name, val) in [
            (dwm, "AccentColor", WIN_BLUE_ACCENT_ABGR_DEC),
            (dwm, "ColorizationColor", WIN_BLUE_COLORIZATION_ARGB_DEC),
            (dwm, "ColorPrevalence", "0"),
            (pers, "ColorPrevalence", "0"),
            (explorer_accent, "AccentColorMenu", WIN_BLUE_ACCENT_ABGR_DEC),
            (explorer_accent, "StartColorMenu", WIN_BLUE_START_ABGR_DEC),
        ] {
            if let Err(e) = reg_dword(key, name, val) {
                eprintln!("  [ERR] Clean Windows baseline {key}\\{name}: {e}");
                errs += 1;
            }
        }
        if errs == 0 && !quiet {
            println!(
                "  [OK] Windows accent reset to authentic Windows Blue (#0078D4, ColorPrevalence=0)"
            );
        }
    }

    if reset_wall {
        let apps_dark = reg_query_value(pers, Some("AppsUseLightTheme"))
            .as_deref()
            .and_then(parse_reg_dword_u32)
            == Some(0);
        if let Some(best) = find_stock_windows_wallpaper(apps_dark) {
            match set_desktop_wallpaper(&best) {
                Ok(()) => {
                    if !quiet {
                        println!("  [OK] Stock Windows wallpaper restored -> {}", best.display());
                    }
                }
                Err(e) => {
                    eprintln!("  [ERR] Stock Windows wallpaper restore: {e}");
                    errs += 1;
                }
            }
        } else if !quiet {
            println!("  [SKIP] No standard stock Windows wallpaper found (skipped gracefully)");
        }
    }
    errs
}

fn reg_delete_val(key: &str, name: &str) -> Result<(), String> {
    let reg = system32_reg_exe();
    let _ = run_silent_result(&reg, &["delete", key, "/v", name, "/f"]);
    Ok(())
}

fn restore_reg_numeric_sz(key: &str, name: &str, raw: Option<&String>) -> Result<(), String> {
    match raw.map(String::as_str) {
        Some(ABSENT_MARKER) => reg_delete_val(key, name),
        Some(v) if is_safe_small_numeric_sz(v) => reg_sz(key, name, v.trim()),
        _ => Ok(()),
    }
}

fn restore_reg_dword(key: &str, name: &str, raw: Option<&String>) -> Result<(), String> {
    match raw.map(String::as_str) {
        Some(ABSENT_MARKER) => reg_delete_val(key, name),
        Some(v) => match parse_reg_dword_dec(v) {
            Some(dec) => reg_dword(key, name, &dec),
            None => Ok(()),
        },
        None => Ok(()),
    }
}

pub fn apply_os_theme() -> i32 {
    apply_os_theme_inner(false)
}

pub fn apply_os_theme_quiet() -> i32 {
    apply_os_theme_inner(true)
}

fn apply_os_theme_inner(quiet: bool) -> i32 {
    if !quiet {
        println!("=== Applying OS-Wide RustWin Cosmic Carbon + Solar Neon Theme ===");
    }
    if let Err(e) = save_theme_snapshot_once() {
        eprintln!("  [ERR] Aborted (fail-closed): cannot save pre-mutation theme snapshot: {e}");
        return 1;
    }
    let mut errs = 0;

    let _ = rustwin_vram::journal::record_before_mutation(
        "theme",
        "apply_os_theme",
        "rustwin-theme-snapshot.tsv",
        "SNAPSHOT",
        "saved",
        "cosmic-carbon",
    );
    let _ = reg_sz(r"HKCU\Control Panel\Desktop", "WallpaperStyle", "10");
    let _ = reg_sz(r"HKCU\Control Panel\Desktop", "TileWallpaper", "0");
    let hero = hero_wallpaper_path();
    match set_desktop_wallpaper(&hero) {
        Ok(()) => {
            if !quiet {
                println!("  [OK] Desktop Wallpaper -> {} (Fill)", hero.display());
            }
        }
        Err(e) => {
            eprintln!("  [ERR] Wallpaper: {e}");
            errs += 1;
        }
    }

    let pers = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize";
    if let Err(e) = reg_dword(pers, "AppsUseLightTheme", "0")
        .and_then(|()| reg_dword(pers, "SystemUsesLightTheme", "0"))
        .and_then(|()| reg_dword(pers, "ColorPrevalence", "0"))
    {
        eprintln!("  [ERR] Dark mode: {e}");
        errs += 1;
    } else if !quiet {
        println!("  [OK] Windows 11 System & App Dark Mode enabled (neutral dark chrome)");
    }

    let dwm = r"HKCU\Software\Microsoft\Windows\DWM";
    if let Err(e) = reg_dword(dwm, "ColorPrevalence", "0") {
        eprintln!("  [ERR] DWM Titlebar ColorPrevalence: {e}");
        errs += 1;
    } else if !quiet {
        println!("  [OK] DWM Titlebars set to neutral dark graphite (ColorPrevalence=0; no harsh amber bars)");
    }

    // Sync theme.toml into active RustWin data/themes folder from install_dir if present
    let src_toml = rustwin_vram::paths::install_dir().join(r"themes\cosmic-carbon\theme.toml");
    let dst_toml = rustwin_vram::paths::data_dir().join(r"themes\cosmic-carbon\theme.toml");
    if src_toml.is_file()
        && src_toml != dst_toml
        && rustwin_vram::paths::has_no_reparse_in_chain(&src_toml)
        && rustwin_vram::paths::has_no_reparse_in_chain(&dst_toml)
    {
        if let Some(p) = dst_toml.parent() {
            let _ = fs::create_dir_all(p);
        }
        let _ = fs::copy(src_toml, dst_toml);
    }

    match apply_windows_terminal_theme() {
        Ok(msg) => {
            if !quiet {
                println!("  [OK] Windows Terminal: {msg}");
            }
        }
        Err(e) => {
            eprintln!("  [WARN] Windows Terminal: {e}");
        }
    }

    broadcast_windows_theme_change();
    i32::from(errs > 0)
}

pub fn rollback_os_theme() -> i32 {
    rollback_os_theme_inner(false)
}

pub fn rollback_os_theme_quiet() -> i32 {
    rollback_os_theme_inner(true)
}

fn rollback_os_theme_inner(quiet: bool) -> i32 {
    if !quiet {
        println!("=== Rolling Back OS Theme from Snapshot ===");
    }
    let desk = r"HKCU\Control Panel\Desktop";
    let pers = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize";
    let dwm = r"HKCU\Software\Microsoft\Windows\DWM";

    let mut errs = 0usize;
    let mut had_snapshot = false;
    let mut snap_to_delete: Option<PathBuf> = None;
    let mut snapshot_accent_was_amber = false;
    let mut snapshot_wall_was_cosmic = false;

    if let Some((snap_path, can_delete_snap)) = resolve_rollback_snapshot()
        && let Ok(text) = fs::read_to_string(&snap_path)
    {
        had_snapshot = true;
        let mut vals: std::collections::HashMap<String, String> = std::collections::HashMap::new();
        for line in text.lines() {
            if let Some((k, v)) = line.split_once('\t') {
                vals.insert(k.to_string(), v.to_string());
            }
        }
        if let Err(e) = restore_reg_numeric_sz(desk, "WallpaperStyle", vals.get("wall_style")) {
            eprintln!("  [ERR] WallpaperStyle restore: {e}");
            errs += 1;
        }
        if let Err(e) = restore_reg_numeric_sz(desk, "TileWallpaper", vals.get("tile_wall")) {
            eprintln!("  [ERR] TileWallpaper restore: {e}");
            errs += 1;
        }
        match vals.get("wallpaper").map(String::as_str) {
            Some(ABSENT_MARKER) | Some("") => {
                if let Err(e) = set_desktop_wallpaper_raw("") {
                    eprintln!("  [ERR] Solid-color wallpaper restore: {e}");
                    errs += 1;
                } else if !quiet {
                    println!("  [OK] Desktop wallpaper cleared to solid-color baseline");
                }
            }
            Some(wall) if is_cosmic_carbon_wallpaper(wall) => {
                snapshot_wall_was_cosmic = true;
            }
            Some(wall)
                if Path::new(wall).is_file()
                    && rustwin_vram::paths::is_safe_local_path(Path::new(wall), false) =>
            {
                match set_desktop_wallpaper(Path::new(wall)) {
                    Ok(()) => {
                        if !quiet {
                            println!("  [OK] Wallpaper restored -> {wall}");
                        }
                    }
                    Err(e) => {
                        eprintln!("  [ERR] Wallpaper restore: {e}");
                        errs += 1;
                    }
                }
            }
            _ => {}
        }
        for (snap_k, reg_k) in [
            ("apps_light", "AppsUseLightTheme"),
            ("sys_light", "SystemUsesLightTheme"),
            ("pers_prev", "ColorPrevalence"),
        ] {
            if let Err(e) = restore_reg_dword(pers, reg_k, vals.get(snap_k)) {
                eprintln!("  [ERR] Personalize\\{reg_k} restore: {e}");
                errs += 1;
            }
        }
        for (snap_k, reg_k) in [("accent", "AccentColor"), ("dwm_prev", "ColorPrevalence")] {
            if let Err(e) = restore_reg_dword(dwm, reg_k, vals.get(snap_k)) {
                eprintln!("  [ERR] DWM\\{reg_k} restore: {e}");
                errs += 1;
            }
        }
        snapshot_accent_was_amber = vals
            .get("accent")
            .and_then(|v| parse_reg_dword_u32(v))
            .is_some_and(rustwin_vram::win_visual::is_rustwin_amber_accent_abgr);
        if can_delete_snap {
            snap_to_delete = Some(snap_path);
        }
    } else if !quiet {
        println!(
            "  No theme snapshot found; checking live DWM accent & wallpaper for residual RustWin theme..."
        );
    }

    // Always inspect live HKCU state (handles both missing snapshots and snapshots captured over amber/cosmic-carbon)
    let live_accent = reg_query_value(dwm, Some("AccentColor"));
    let live_dwm_prev = reg_query_value(dwm, Some("ColorPrevalence"));
    let live_wall = reg_query_value(desk, Some("WallPaper"));
    let mut decision = decide_windows_baseline_reset(
        live_accent.as_deref(),
        live_wall.as_deref(),
    );
    if snapshot_accent_was_amber {
        decision.reset_accent_to_blue = true;
    }
    if snapshot_wall_was_cosmic {
        decision.reset_wallpaper_to_stock = true;
    }

    if decision.reset_accent_to_blue || decision.reset_wallpaper_to_stock {
        if !quiet {
            let prev_str = live_dwm_prev.as_deref().unwrap_or("(unset)");
            println!(
                "  [INFO] Residual RustWin theme detected (accent={}, wallpaper={}, DWM ColorPrevalence={prev_str}); restoring clean Windows baseline...",
                decision.reset_accent_to_blue, decision.reset_wallpaper_to_stock
            );
        }
        errs += apply_clean_windows_baseline(
            decision.reset_accent_to_blue,
            decision.reset_wallpaper_to_stock,
            quiet,
        );
    } else if !had_snapshot && !quiet {
        println!("  Live Windows theme is already clean (nothing to restore).");
    }

    if errs == 0 && had_snapshot {
        if !quiet {
            println!("  [OK] DWM Accent, ColorPrevalence, and Light/Dark theme state restored");
        }
        if let Some(snap_path) = snap_to_delete
            && rustwin_vram::paths::has_no_reparse_in_chain(&snap_path)
        {
            let _ = fs::remove_file(&snap_path);
        }
    }
    // Surgical Windows Terminal rollback: NEVER blindly overwrite settings.json with a stale backup
    // (which would destroy newer user profiles/keybindings). Only touch settings.json when it still
    // references our injected theme, surgically removing only our scheme & restoring prior colorScheme.
    if let Some(term_path) = find_windows_terminal_settings()
        && rustwin_vram::paths::has_no_reparse_in_chain(&term_path)
        && let Ok(current_raw) = fs::read_to_string(&term_path)
        && current_raw.contains("RustWin Cosmic Carbon")
    {
        let bak = term_path.with_extension("json.rustwin.bak");
        let prev_scheme = if bak.is_file() && rustwin_vram::paths::has_no_reparse_in_chain(&bak) {
            fs::read_to_string(&bak)
                .ok()
                .and_then(|s| extract_defaults_color_scheme(&s))
        } else {
            None
        };
        let (updated, changed) =
            remove_terminal_scheme_str(&current_raw, prev_scheme.as_deref());
        if changed {
            let tmp = term_path.with_extension(format!("json.{}.tmp", std::process::id()));
            if !rustwin_vram::paths::has_no_reparse_in_chain(&tmp) {
                eprintln!("  [ERR] Refusing to write Windows Terminal temp file through reparse point");
                errs += 1;
            } else if let Err(e) = fs::write(&tmp, updated) {
                eprintln!("  [ERR] Windows Terminal temp write: {e}");
                errs += 1;
            } else if let Err(e) = fs::rename(&tmp, &term_path) {
                let _ = fs::remove_file(&tmp);
                eprintln!("  [ERR] Windows Terminal restore commit: {e}");
                errs += 1;
            } else {
                if had_snapshot && bak.is_file() && rustwin_vram::paths::has_no_reparse_in_chain(&bak) {
                    let _ = fs::remove_file(&bak);
                }
                if !quiet {
                    println!(
                        "  [OK] Windows Terminal: surgically removed RustWin Cosmic Carbon (user profiles preserved)"
                    );
                }
            }
        }
    }
    broadcast_windows_theme_change();
    i32::from(errs > 0)
}

pub fn print_theme_status() {
    println!("=== RustWin OS Visual Theme Status ===");
    let wall = reg_query_value(r"HKCU\Control Panel\Desktop", Some("WallPaper"))
        .unwrap_or_else(|| "(none)".into());
    let apps_dark = reg_query_value(
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
        Some("AppsUseLightTheme"),
    )
    .unwrap_or_else(|| "(unset)".into());
    let accent = reg_query_value(r"HKCU\Software\Microsoft\Windows\DWM", Some("AccentColor"))
        .unwrap_or_else(|| "(unset)".into());
    let term_status: &str = match find_windows_terminal_settings() {
        Some(p) => match fs::read_to_string(&p) {
            Ok(s) if s.contains("\"RustWin Cosmic Carbon\"") => "installed (RustWin Cosmic Carbon)",
            Ok(_) => "not installed",
            Err(_) => "unreadable",
        },
        None => "Windows Terminal absent",
    };
    println!("  Desktop Wallpaper: {wall}");
    println!("  AppsUseLightTheme: {apps_dark} (0x0 = Dark)");
    println!("  DWM AccentColor:   {accent} (0xff289ad9 = Solar Amber #D99A28)");
    println!("  Windows Terminal:  {term_status}");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn injects_terminal_scheme_idempotently() {
        let sample = "{\n  \"schemes\": [\n    {\"name\": \"Campbell\"}\n  ]\n}\n";
        let (out, changed) = inject_terminal_scheme_str(sample).unwrap();
        assert!(changed);
        assert!(out.contains("\"RustWin Cosmic Carbon\""));
        assert!(out.contains("\"Campbell\""));

        let (out2, changed2) = inject_terminal_scheme_str(&out).unwrap();
        assert!(!changed2);
        assert_eq!(out, out2);
    }

    #[test]
    fn injects_into_empty_schemes_array() {
        let sample = "{\"schemes\": []}";
        let (out, changed) = inject_terminal_scheme_str(sample).unwrap();
        assert!(changed);
        assert!(out.contains("\"RustWin Cosmic Carbon\""));
        assert!(!out.contains("},]"));
    }

    #[test]
    fn updates_non_first_color_scheme_in_defaults_without_duplicating_or_touching_comments() {
        let sample = r#"{
  // "defaults": { "commented": true },
  "profiles": {
    "defaults": {
      "font": { "face": "Cascadia Mono" },
      "colorScheme": "Campbell"
    }
  },
  "schemes": []
}"#;
        let (out, changed) = inject_terminal_scheme_str(sample).unwrap();
        assert!(changed);
        assert_eq!(out.matches("\"colorScheme\"").count(), 1);
        assert!(out.contains("\"colorScheme\": \"RustWin Cosmic Carbon\""));
        assert!(out.contains("// \"defaults\": { \"commented\": true }"));
        let (out2, changed2) = inject_terminal_scheme_str(&out).unwrap();
        assert!(!changed2);
        assert_eq!(out, out2);
    }

    #[test]
    fn hardens_numeric_sz_and_system32_reg_path() {
        assert!(is_safe_small_numeric_sz("0"));
        assert!(is_safe_small_numeric_sz("10"));
        assert!(is_safe_small_numeric_sz(" 22 "));
        assert!(!is_safe_small_numeric_sz(""));
        assert!(!is_safe_small_numeric_sz("-1"));
        assert!(!is_safe_small_numeric_sz("/f"));
        assert!(!is_safe_small_numeric_sz("10 & calc"));

        let reg = system32_reg_exe();
        assert!(Path::new(&reg).is_absolute());
        assert!(reg.to_ascii_lowercase().ends_with(r"\reg.exe"));
    }

    #[test]
    fn windows_blue_baseline_constants_and_rollback_decisions_match_spec() {
        assert_eq!(0xFFD4_7800u32.to_string(), WIN_BLUE_ACCENT_ABGR_DEC);
        assert_eq!(0xC400_78D4u32.to_string(), WIN_BLUE_COLORIZATION_ARGB_DEC);
        assert_eq!(0xFFAE_5F00u32.to_string(), WIN_BLUE_START_ABGR_DEC);

        assert!(is_cosmic_carbon_wallpaper(
            r"C:\Program Files\RustWin\themes\cosmic-carbon\hero.jpg"
        ));
        assert!(is_cosmic_carbon_wallpaper(
            "C:/ProgramData/RustWin/themes/COSMIC-CARBON/HERO.JPG"
        ));
        assert!(!is_cosmic_carbon_wallpaper(
            r"C:\Windows\Web\Wallpaper\Windows\img19.jpg"
        ));
        assert!(!is_cosmic_carbon_wallpaper(r"C:\not-cosmic-carbon\hero.jpg"));
        assert!(!is_cosmic_carbon_wallpaper(""));

        // Amber accent + cosmic-carbon wallpaper -> reset both
        assert_eq!(
            decide_windows_baseline_reset(
                Some("0xff289ad9"),
                Some(r"C:\Program Files\RustWin\themes\cosmic-carbon\hero.jpg")
            ),
            BaselineResetDecision {
                reset_accent_to_blue: true,
                reset_wallpaper_to_stock: true,
            }
        );
        // Amber accent + custom user wallpaper -> reset accent only, keep user wallpaper
        assert_eq!(
            decide_windows_baseline_reset(
                Some("4280851161"),
                Some(r"C:\Photos\landscape.jpg")
            ),
            BaselineResetDecision {
                reset_accent_to_blue: true,
                reset_wallpaper_to_stock: false,
            }
        );
        // Custom/Windows Blue accent + cosmic-carbon wallpaper -> reset wallpaper ONLY (preserve user accent!)
        assert_eq!(
            decide_windows_baseline_reset(
                Some("0xffd47800"),
                Some(r"C:\ProgramData\RustWin\themes\cosmic-carbon\hero.jpg")
            ),
            BaselineResetDecision {
                reset_accent_to_blue: false,
                reset_wallpaper_to_stock: true,
            }
        );
        assert_eq!(
            decide_windows_baseline_reset(
                Some("0xff33aa44"),
                Some(r"C:\Program Files\RustWin\themes\cosmic-carbon\hero.jpg")
            ),
            BaselineResetDecision {
                reset_accent_to_blue: false,
                reset_wallpaper_to_stock: true,
            }
        );
        // Clean Windows Blue + stock wallpaper -> leave untouched
        assert_eq!(
            decide_windows_baseline_reset(
                Some("0xffd47800"),
                Some(r"C:\Windows\Web\Wallpaper\Windows\img19.jpg")
            ),
            BaselineResetDecision {
                reset_accent_to_blue: false,
                reset_wallpaper_to_stock: false,
            }
        );
        // Absent values -> leave untouched
        assert_eq!(
            decide_windows_baseline_reset(None, None),
            BaselineResetDecision {
                reset_accent_to_blue: false,
                reset_wallpaper_to_stock: false,
            }
        );
        // Overflow > u32::MAX must not parse as valid REG_DWORD
        assert_eq!(parse_reg_dword_u32("0x100000000"), None);
        assert_eq!(parse_reg_dword_u32("99999999999"), None);

        // Dark vs Light stock wallpaper preference order
        let dark = stock_windows_wallpaper_candidates(true, 'C');
        assert_eq!(
            dark,
            vec![
                PathBuf::from(r"C:\Windows\Web\Wallpaper\Windows\img19.jpg"),
                PathBuf::from(r"C:\Windows\Web\Wallpaper\Windows\img0.jpg"),
                PathBuf::from(r"C:\Windows\Web\Wallpaper\ThemeA\img20.jpg"),
            ]
        );
        let light = stock_windows_wallpaper_candidates(false, 'C');
        assert_eq!(
            light,
            vec![
                PathBuf::from(r"C:\Windows\Web\Wallpaper\Windows\img0.jpg"),
                PathBuf::from(r"C:\Windows\Web\Wallpaper\ThemeA\img20.jpg"),
            ]
        );
    }

    #[test]
    fn surgical_terminal_scheme_removal_preserves_newer_user_profiles() {
        let initial = r#"{
  "profiles": {
    "defaults": {
      "font": { "face": "Cascadia Mono" },
      "colorScheme": "Campbell"
    },
    "list": [
      { "name": "PowerShell" }
    ]
  },
  "schemes": [
    { "name": "Campbell" }
  ]
}"#;
        assert_eq!(extract_defaults_color_scheme(initial).as_deref(), Some("Campbell"));
        let (injected, changed) = inject_terminal_scheme_str(initial).expect("inject");
        assert!(changed);
        assert!(injected.contains("\"RustWin Cosmic Carbon\""));

        // User adds a brand-new WSL profile AFTER RustWin applied its theme
        let with_new_profile = injected.replace(
            "{ \"name\": \"PowerShell\" }",
            "{ \"name\": \"PowerShell\" }, { \"name\": \"Ubuntu-24.04\" }",
        );

        let (restored, removed) = remove_terminal_scheme_str(&with_new_profile, Some("Campbell"));
        assert!(removed);
        assert!(!restored.contains("RustWin Cosmic Carbon"));
        assert!(restored.contains("\"colorScheme\": \"Campbell\""));
        assert!(restored.contains("\"Ubuntu-24.04\""), "newer user profile must be preserved");
        assert!(restored.contains("\"Campbell\""));

        // Removing again is a clean no-op
        let (again, changed2) = remove_terminal_scheme_str(&restored, Some("Campbell"));
        assert!(!changed2);
        assert_eq!(again, restored);

        // When no prior colorScheme existed, removes colorScheme key cleanly and leaves empty schemes valid
        let minimal = "{\"profiles\": {\"defaults\": {}}, \"schemes\": []}";
        let (min_in, _) = inject_terminal_scheme_str(minimal).expect("inject minimal");
        let (min_out, min_rem) = remove_terminal_scheme_str(&min_in, None);
        assert!(min_rem);
        assert!(!min_out.contains("RustWin Cosmic Carbon"));
        assert!(!min_out.contains("\"colorScheme\""));
        assert!(!min_out.contains(",]"));
        assert!(!min_out.contains(",}"));
    }
}
