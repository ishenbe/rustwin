//! `dialog_jump` — Zero-Injection `#32770` Open/Save File Dialog Quick-Jump Companion (0 crates).
//!
//! Follows the Listary / QuickSwitch zero-injection pattern:
//! - Detects classic & modern Win32 `#32770` Open/Save file dialogs (`IFileOpenDialog`,
//!   `IFileSaveDialog` via `DUIViewWndClassName -> DirectUIHWND -> FloatNotifySink -> ComboBox -> Edit`,
//!   and legacy `GetOpenFileNameW`/`GetSaveFileNameW`, including 32-bit x86, CAD, Photoshop,
//!   and Notepad++ at matching integrity level without any DLL injection or anti-cheat footprint;
//!   elevated High-IL dialogs remain isolated by Windows UIPI when invoked from Medium IL).
//! - Collects recent RustyFiles folders (`folder_history.json`), standard user folders
//!   (Desktop, Downloads, Documents, Pictures, Fonts, Profile), and local mounted drives.
//! - Jumps any matching-IL `#32770` dialog directly to a chosen folder via bounded
//!   `SendMessageTimeoutW` (`WM_SETTEXT` on the filename edit control + `WM_COMMAND(IDOK)`),
//!   preserving any bare filename the user had typed in a Save dialog.

use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::ptr::null;

const WM_SETTEXT: u32 = 0x000C;
const WM_GETTEXT: u32 = 0x000D;
const WM_COMMAND: u32 = 0x0111;
const IDOK: usize = 1;
const IDC_FILE_COMBO_EX: i32 = 0x047C; // cmb13 (modern Vista/Win11 IFileDialog #32770)
const IDC_FILE_EDIT_LEGACY: i32 = 0x0480; // edt1 (legacy GetOpenFileNameW #32770)
const SMTO_ABORTIFHUNG: u32 = 0x0002;
const MSG_TIMEOUT_MS: u32 = 1500;
const DRIVE_REMOVABLE: u32 = 2;
const DRIVE_FIXED: u32 = 3;
const DRIVE_RAMDISK: u32 = 6;

#[link(name = "user32")]
unsafe extern "system" {
    fn IsWindow(hWnd: isize) -> i32;
    fn GetClassNameW(hWnd: isize, lpClassName: *mut u16, nMaxCount: i32) -> i32;
    fn GetDlgItem(hDlg: isize, nIDDlgItem: i32) -> isize;
    fn FindWindowExW(
        hWndParent: isize,
        hWndChildAfter: isize,
        lpszClass: *const u16,
        lpszWindow: *const u16,
    ) -> isize;
    fn SendMessageTimeoutW(
        hWnd: isize,
        Msg: u32,
        wParam: usize,
        lParam: isize,
        fuFlags: u32,
        uTimeout: u32,
        lpdwResult: *mut usize,
    ) -> isize;
    fn SetForegroundWindow(hWnd: isize) -> i32;
    fn GetForegroundWindow() -> isize;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetLogicalDrives() -> u32;
    fn GetDriveTypeW(lpRootPathName: *const u16) -> u32;
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

fn window_class(hwnd: isize) -> String {
    if hwnd == 0 {
        return String::new();
    }
    let mut buf = [0u16; 128];
    let n = unsafe { GetClassNameW(hwnd, buf.as_mut_ptr(), buf.len() as i32) };
    if n <= 0 {
        return String::new();
    }
    String::from_utf16_lossy(&buf[..n as usize])
}

fn find_child_class_after(parent: isize, after: isize, class_name: &str) -> isize {
    if parent == 0 {
        return 0;
    }
    let cls = to_wide_nul(class_name);
    unsafe { FindWindowExW(parent, after, cls.as_ptr(), null()) }
}

fn find_child_class(parent: isize, class_name: &str) -> isize {
    find_child_class_after(parent, 0, class_name)
}

/// Returns the current foreground window handle (`HWND`).
pub fn foreground_window_hwnd() -> isize {
    unsafe { GetForegroundWindow() }
}

/// Locates the filename `Edit` control inside a Win32 `#32770` Open/Save file dialog:
/// 1. Direct child `0x047C` (`ComboBoxEx32 -> ComboBox -> Edit` or `Edit`, modern `IFileOpenDialog`)
/// 2. Nested Win10/11 `IFileSaveDialog` (`DUIViewWndClassName -> DirectUIHWND -> FloatNotifySink -> ComboBox -> Edit`)
/// 3. Legacy `GetOpenFileNameW` / `GetSaveFileNameW` (`edt1 = 0x0480`)
pub fn find_file_dialog_edit_hwnd(dlg_hwnd: isize) -> Option<isize> {
    if dlg_hwnd == 0 || unsafe { IsWindow(dlg_hwnd) } == 0 {
        return None;
    }
    // 1. Modern IFileOpenDialog (`#32770` -> `ComboBoxEx32 (0x47C)` -> `ComboBox` -> `Edit`)
    let ctl = unsafe { GetDlgItem(dlg_hwnd, IDC_FILE_COMBO_EX) };
    if ctl != 0 {
        let cls = window_class(ctl);
        if cls.eq_ignore_ascii_case("Edit") {
            return Some(ctl);
        }
        let cb = find_child_class(ctl, "ComboBox");
        if cb != 0 {
            let ed = find_child_class(cb, "Edit");
            if ed != 0 {
                return Some(ed);
            }
        }
        let ed = find_child_class(ctl, "Edit");
        if ed != 0 {
            return Some(ed);
        }
    }
    // 2. Modern Win10/11 IFileSaveDialog ("Save As"):
    // `DUIViewWndClassName -> DirectUIHWND -> FloatNotifySink* -> ComboBox -> Edit`
    let dui_view = find_child_class(dlg_hwnd, "DUIViewWndClassName");
    if dui_view != 0 {
        let dui_hwnd = find_child_class(dui_view, "DirectUIHWND");
        if dui_hwnd != 0 {
            let mut sink = find_child_class_after(dui_hwnd, 0, "FloatNotifySink");
            let mut hops = 0usize;
            while sink != 0 && hops < 32 {
                hops += 1;
                let cb = find_child_class(sink, "ComboBox");
                if cb != 0 {
                    let ed = find_child_class(cb, "Edit");
                    if ed != 0 {
                        return Some(ed);
                    }
                }
                let direct_ed = find_child_class(sink, "Edit");
                if direct_ed != 0 {
                    return Some(direct_ed);
                }
                sink = find_child_class_after(dui_hwnd, sink, "FloatNotifySink");
            }
        }
    }
    // 3. Classic `GetOpenFileNameW` / `GetSaveFileNameW` (`edt1 = 0x0480`)
    let legacy = unsafe { GetDlgItem(dlg_hwnd, IDC_FILE_EDIT_LEGACY) };
    if legacy != 0 && window_class(legacy).eq_ignore_ascii_case("Edit") {
        return Some(legacy);
    }
    None
}

/// Returns `true` if `hwnd` is a live Win32 `#32770` Open/Save file dialog (contains both a
/// file-dialog filename edit box and a file list view such as `DUIViewWndClassName`,
/// `SHELLDLL_DefView`, or `SysListView32`).
pub fn is_classic_file_dialog(hwnd: isize) -> bool {
    if hwnd == 0 || unsafe { IsWindow(hwnd) } == 0 {
        return false;
    }
    if window_class(hwnd) != "#32770" {
        return false;
    }
    if find_file_dialog_edit_hwnd(hwnd).is_none() {
        return false;
    }
    find_child_class(hwnd, "DUIViewWndClassName") != 0
        || find_child_class(hwnd, "SHELLDLL_DefView") != 0
        || find_child_class(hwnd, "SysListView32") != 0
}

/// Validates a target directory before sending it to a `#32770` file dialog.
/// Rejects control characters, relative paths, `..` traversal, non-existent directories,
/// and reparse-point chains.
pub fn validate_jump_dir(dir: &Path) -> Result<String, String> {
    let raw = dir.to_string_lossy();
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("target directory is empty".into());
    }
    if trimmed.chars().any(|c| c == '\0' || c == '\r' || c == '\n' || c.is_control()) {
        return Err("target directory contains control characters".into());
    }
    if !dir.is_absolute() {
        return Err(format!("target directory must be absolute: {trimmed}"));
    }
    if dir.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(format!("refusing parent traversal in target directory: {trimmed}"));
    }
    if !crate::paths::is_safe_local_path(dir, true) {
        return Err(format!("refusing unsafe non-local directory: {trimmed}"));
    }
    if !crate::paths::has_no_reparse_in_chain(dir) {
        return Err(format!("refusing directory through reparse/symlink: {trimmed}"));
    }
    let meta = fs::metadata(dir)
        .map_err(|e| format!("target directory is not accessible ({trimmed}): {e}"))?;
    if !meta.is_dir() {
        return Err(format!("target path is not a directory: {trimmed}"));
    }
    Ok(trimmed.to_string())
}

fn read_edit_text(edit_hwnd: isize) -> String {
    let mut buf = [0u16; 512];
    let mut len: usize = 0;
    let ok = unsafe {
        SendMessageTimeoutW(
            edit_hwnd,
            WM_GETTEXT,
            buf.len(),
            buf.as_mut_ptr() as isize,
            SMTO_ABORTIFHUNG,
            MSG_TIMEOUT_MS,
            &raw mut len,
        )
    };
    if ok == 0 || len == 0 {
        return String::new();
    }
    let n = len.min(buf.len().saturating_sub(1));
    String::from_utf16_lossy(&buf[..n])
}

/// Returns `true` if `s` looks like a bare filename (e.g. `report.pdf`) worth restoring into the
/// Save dialog box after jumping to a new folder.
pub fn is_preservable_bare_filename(s: &str) -> bool {
    let t = s.trim();
    !t.is_empty()
        && t.len() <= 240
        && !t.contains(['\\', '/', ':', '\0', '\r', '\n'])
        && t != "."
        && t != ".."
}

/// Jumps a live matching-IL `#32770` Open/Save file dialog directly into `dir` using
/// zero-injection Win32 messages (`WM_SETTEXT` + `WM_COMMAND(IDOK)`). Works across modern
/// Win10/11 `IFileOpenDialog`/`IFileSaveDialog`, 32-bit x86, and legacy `GetOpenFileNameW` dialogs
/// at matching integrity level (Windows UIPI blocks Medium-IL sends into High-IL windows).
pub fn jump_dialog_to_dir(dlg_hwnd: isize, dir: &Path) -> Result<(), String> {
    let valid_dir = validate_jump_dir(dir)?;
    if !is_classic_file_dialog(dlg_hwnd) {
        return Err("target window is not an active #32770 file dialog".into());
    }
    let edit_hwnd = find_file_dialog_edit_hwnd(dlg_hwnd)
        .ok_or_else(|| "file dialog edit control not found".to_string())?;
    let prev_text = read_edit_text(edit_hwnd);
    let keep_filename = is_preservable_bare_filename(&prev_text);

    let wide_dir = to_wide_nul(&valid_dir);
    let mut res: usize = 0;
    let set_ok = unsafe {
        SendMessageTimeoutW(
            edit_hwnd,
            WM_SETTEXT,
            0,
            wide_dir.as_ptr() as isize,
            SMTO_ABORTIFHUNG,
            MSG_TIMEOUT_MS,
            &raw mut res,
        )
    };
    if set_ok == 0 {
        return Err("failed setting folder path in file dialog (possibly higher integrity level)".into());
    }
    let cmd_ok = unsafe {
        SendMessageTimeoutW(
            dlg_hwnd,
            WM_COMMAND,
            IDOK,
            0,
            SMTO_ABORTIFHUNG,
            MSG_TIMEOUT_MS,
            &raw mut res,
        )
    };
    if cmd_ok == 0 {
        return Err("failed submitting folder navigation to file dialog".into());
    }
    if keep_filename {
        std::thread::sleep(std::time::Duration::from_millis(90));
        if unsafe { IsWindow(edit_hwnd) } != 0 {
            let now_text = read_edit_text(edit_hwnd);
            if now_text.trim().is_empty() || now_text.eq_ignore_ascii_case(&valid_dir) {
                let w_name = to_wide_nul(prev_text.trim());
                let _ = unsafe {
                    SendMessageTimeoutW(
                        edit_hwnd,
                        WM_SETTEXT,
                        0,
                        w_name.as_ptr() as isize,
                        SMTO_ABORTIFHUNG,
                        500,
                        &raw mut res,
                    )
                };
            }
        }
    }
    unsafe {
        let _ = SetForegroundWindow(dlg_hwnd);
    }
    Ok(())
}

/// Candidate folder for the `#32770` Quick-Jump picker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JumpFolder {
    pub name: String,
    pub path: PathBuf,
    pub source: &'static str,
}

fn decode_u16_hex(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) -> Option<u16> {
    let mut val: u16 = 0;
    for _ in 0..4 {
        let c = chars.next()?;
        let d = c.to_digit(16)? as u16;
        val = (val << 4) | d;
    }
    Some(val)
}

/// Extracts path strings from RustyFiles' `folder_history.json` (0 external crates).
/// Iterates strictly on Unicode `char` boundaries and decodes `\uXXXX` escapes (including UTF-16
/// surrogate pairs) so hostile or non-ASCII escaped inputs can never panic.
pub fn parse_folder_history_json(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '"' {
            continue;
        }
        let mut s = String::new();
        while let Some(c) = chars.next() {
            if c == '"' {
                break;
            }
            if c == '\\' {
                match chars.next() {
                    Some('\\') => s.push('\\'),
                    Some('"') => s.push('"'),
                    Some('/') => s.push('/'),
                    Some('n') => s.push('\n'),
                    Some('r') => s.push('\r'),
                    Some('t') => s.push('\t'),
                    Some('b') => s.push('\u{0008}'),
                    Some('f') => s.push('\u{000C}'),
                    Some('u') => {
                        if let Some(code) = decode_u16_hex(&mut chars) {
                            if (0xD800..=0xDBFF).contains(&code) {
                                // Try matching low surrogate (`\uDC00..\uDFFF`)
                                let mut look = chars.clone();
                                if look.next() == Some('\\')
                                    && look.next() == Some('u')
                                    && let Some(low) = decode_u16_hex(&mut look)
                                    && (0xDC00..=0xDFFF).contains(&low)
                                {
                                    chars = look;
                                    let combined = 0x10000
                                        + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                                    if let Some(decoded) = char::from_u32(combined) {
                                        s.push(decoded);
                                    }
                                }
                            } else if let Some(decoded) = char::from_u32(code as u32) {
                                s.push(decoded);
                            }
                        }
                    }
                    Some(other) => s.push(other),
                    None => break,
                }
            } else {
                s.push(c);
            }
        }
        let trimmed = s.trim();
        let tb = trimmed.as_bytes();
        if tb.len() >= 3
            && tb[0].is_ascii_alphabetic()
            && tb[1] == b':'
            && (tb[2] == b'\\' || tb[2] == b'/')
            && !trimmed.chars().any(|c| c.is_control())
        {
            out.push(trimmed.replace('/', "\\"));
        }
    }
    out
}

/// Collects quick-jump destination folders: recent RustyFiles history + user standard folders
/// + system/user Fonts + local drives, deduplicated and verified existing on disk.
pub fn collect_quick_jump_folders() -> Vec<JumpFolder> {
    let mut out = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut push_dir = |path: PathBuf, label_override: Option<&str>, source: &'static str| {
        if !path.is_dir() || !crate::paths::is_safe_local_path(&path, true) {
            return;
        }
        let key = path.to_string_lossy().trim_end_matches('\\').to_ascii_lowercase();
        if key.is_empty() || !seen.insert(key) {
            return;
        }
        let name = label_override
            .map(ToString::to_string)
            .or_else(|| {
                path.file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or_else(|| path.display().to_string());
        out.push(JumpFolder { name, path, source });
    };

    // 1. Recent folders from RustyFiles (`folder_history.json`)
    for data_dir in crate::paths::discover_rustyfiles_data_dirs() {
        let hist = data_dir.join("folder_history.json");
        if let Ok(raw) = fs::read_to_string(&hist) {
            for p in parse_folder_history_json(&raw).into_iter().take(24) {
                push_dir(PathBuf::from(p), None, "recent");
            }
        }
    }

    // 2. Standard user folders + Fonts
    if let Some(profile) = std::env::var_os("USERPROFILE").map(PathBuf::from) {
        push_dir(profile.join("Desktop"), Some("Desktop / Рабочий стол"), "quick");
        push_dir(profile.join("Downloads"), Some("Downloads / Загрузки"), "quick");
        push_dir(profile.join("Documents"), Some("Documents / Документы"), "quick");
        push_dir(profile.join("Pictures"), Some("Pictures / Изображения"), "quick");
        push_dir(profile, Some("User Profile / Профиль"), "quick");
    }
    push_dir(crate::fonts_core::system_fonts_dir(), Some("Fonts (System) / Шрифты"), "quick");
    if let Some(uf) = crate::fonts_core::user_fonts_dir() {
        push_dir(uf, Some("Fonts (User) / Шрифты пользователя"), "quick");
    }

    // 3. Mounted local drives
    let mask = unsafe { GetLogicalDrives() };
    for i in 0..26u32 {
        if (mask & (1 << i)) == 0 {
            continue;
        }
        let letter = (b'A' + i as u8) as char;
        let root = format!("{letter}:\\");
        let w = to_wide_nul(&root);
        let kind = unsafe { GetDriveTypeW(w.as_ptr()) };
        if matches!(kind, DRIVE_FIXED | DRIVE_REMOVABLE | DRIVE_RAMDISK) {
            let lbl = format!("Drive {letter}:\\");
            push_dir(PathBuf::from(&root), Some(&lbl), "drive");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_jump_dir_and_rejects_hostile_inputs() {
        let tmp = std::env::temp_dir();
        assert!(validate_jump_dir(&tmp).is_ok());

        // Hostile / invalid inputs
        assert!(validate_jump_dir(Path::new("")).is_err());
        assert!(validate_jump_dir(Path::new("relative\\dir")).is_err());
        assert!(validate_jump_dir(Path::new(r"C:\Windows\..\System32")).is_err());
        assert!(validate_jump_dir(Path::new("C:\\Windows\0bad")).is_err());
        assert!(validate_jump_dir(Path::new("C:\\Windows\r\n")).is_err());
        assert!(validate_jump_dir(Path::new(r"\\server\share")).is_err());
        assert!(validate_jump_dir(Path::new(r"C:\NonExistent_RustWin_Dir_987654")).is_err());

        // File (not directory) must be rejected
        let f = tmp.join(format!("rustwin-jump-file-{}.txt", std::process::id()));
        fs::write(&f, b"x").unwrap();
        assert!(validate_jump_dir(&f).is_err());
        let _ = fs::remove_file(&f);
    }

    #[test]
    fn parses_folder_history_json_with_unicode_and_escaped_paths() {
        let raw = r#"[
            {"path": "D:\\Projects\\Sample\\crates", "count": 5},
            {"path": "C:\\Users\\Тест\\\u0414\u043E\u043A\u0443\u043C\u0435\u043D\u0442\u044B", "count": 2},
            {"path": "not-a-path"},
            {"path": "E:/Projects/App"}
        ]"#;
        let parsed = parse_folder_history_json(raw);
        assert_eq!(
            parsed,
            vec![
                r"D:\Projects\Sample\crates".to_string(),
                r"C:\Users\Тест\Документы".to_string(),
                r"E:\Projects\App".to_string(),
            ]
        );
        // Hostile regression: backslash before multibyte UTF-8 char must NEVER panic!
        assert!(parse_folder_history_json("\"\\я\"").is_empty());
        // Truncated/corrupt JSON never panics
        assert!(parse_folder_history_json("{\"broken\": \"C:\\").is_empty());
    }

    #[test]
    fn preservable_bare_filename_and_null_hwnd_guards() {
        assert!(is_preservable_bare_filename("report.pdf"));
        assert!(is_preservable_bare_filename("Документ 2026.docx"));
        assert!(!is_preservable_bare_filename(""));
        assert!(!is_preservable_bare_filename(".."));
        assert!(!is_preservable_bare_filename(r"C:\Users\a.txt"));
        assert!(!is_preservable_bare_filename("dir/file.txt"));
        assert!(!is_preservable_bare_filename("bad\0name.txt"));
        assert!(!is_classic_file_dialog(0));
        assert!(jump_dialog_to_dir(0, &std::env::temp_dir()).is_err());
        let dirs = collect_quick_jump_folders();
        assert!(!dirs.is_empty(), "expected at least System Fonts / local drives");
    }
}
