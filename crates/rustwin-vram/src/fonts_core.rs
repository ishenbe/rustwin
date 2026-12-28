//! `fonts_core` — Pure-Rust Win32 Fonts folder & per-user font manager (0 external crates).
//!
//! Shared between `rustwin-cli` (`rustwin fonts`) and `rustwin-hub` (`Tools -> Network, Env & Fonts`):
//! - Lists installed system (`%WINDIR%\Fonts`) and per-user (`%LOCALAPPDATA%\Microsoft\Windows\Fonts`) fonts
//! - Opens either Fonts folder cleanly via `ShellExecuteW` (reparse-point guarded)
//! - Installs `.ttf`/`.otf`/`.ttc`/`.otc`/`.fon` fonts for the current user without UAC
//!   (magic-byte validated, atomic temp+rename, HKCU Fonts registry + `AddFontResourceW` + `WM_FONTCHANGE`)
//! - Safely uninstalls per-user fonts without touching protected system fonts

use std::ffi::{OsStr, c_void};
use std::fs;
use std::io::Read;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};

const MAX_FONT_BYTES: u64 = 64 * 1024 * 1024;
const HKEY_CURRENT_USER: isize = -2147483647; // 0x80000001
const KEY_SET_VALUE: u32 = 0x0002;
const KEY_QUERY_VALUE: u32 = 0x0001;
const REG_SZ: u32 = 1;
const HWND_BROADCAST: isize = 0xFFFF;
const WM_FONTCHANGE: u32 = 0x001D;
const SMTO_ABORTIFHUNG: u32 = 0x0002;
const SW_SHOWNORMAL: i32 = 1;

#[link(name = "gdi32")]
unsafe extern "system" {
    fn AddFontResourceW(name: *const u16) -> i32;
    fn RemoveFontResourceW(name: *const u16) -> i32;
}

#[link(name = "user32")]
unsafe extern "system" {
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

#[link(name = "shell32")]
unsafe extern "system" {
    fn ShellExecuteW(
        hwnd: isize,
        lpOperation: *const u16,
        lpFile: *const u16,
        lpParameters: *const u16,
        lpDirectory: *const u16,
        nShowCmd: i32,
    ) -> isize;
}

#[link(name = "advapi32")]
unsafe extern "system" {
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
    fn RegOpenKeyExW(
        hKey: isize,
        lpSubKey: *const u16,
        ulOptions: u32,
        samDesired: u32,
        phkResult: *mut isize,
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

fn to_wide_nul(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

pub fn system_fonts_dir() -> PathBuf {
    if let Some(w) = std::env::var_os("WINDIR").or_else(|| std::env::var_os("SystemRoot")) {
        let p = PathBuf::from(w).join("Fonts");
        if p.is_dir() {
            return p;
        }
    }
    PathBuf::from(r"C:\Windows\Fonts")
}

pub fn user_fonts_dir() -> Option<PathBuf> {
    let local = crate::paths::user_local_appdata_dir();
    let p = local.join("Microsoft").join("Windows").join("Fonts");
    crate::paths::is_local_drive_path(&p).then_some(p)
}

pub fn is_valid_font_extension(path: &Path) -> bool {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase());
    matches!(ext.as_deref(), Some("ttf" | "otf" | "ttc" | "otc" | "fon"))
}

pub fn has_valid_font_magic(head: &[u8], ext_lower: &str) -> bool {
    match ext_lower {
        "ttf" => {
            head.len() >= 4
                && (&head[..4] == b"\x00\x01\x00\x00"
                    || &head[..4] == b"true"
                    || &head[..4] == b"typ1")
        }
        "otf" => {
            head.len() >= 4 && (&head[..4] == b"OTTO" || &head[..4] == b"\x00\x01\x00\x00")
        }
        "ttc" | "otc" => head.len() >= 4 && &head[..4] == b"ttcf",
        "fon" => head.len() >= 2 && &head[..2] == b"MZ",
        _ => false,
    }
}

pub fn is_safe_single_filename(name: &str) -> bool {
    let t = name.trim();
    !t.is_empty()
        && t != "."
        && t != ".."
        && !t.contains(['\\', '/', ':', '\0', '*', '?', '"', '<', '>', '|'])
        && !t.contains("..")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FontEntry {
    pub name: String,
    pub scope: &'static str,
    pub path: PathBuf,
    pub bytes: u64,
}

fn scan_fonts_dir(dir: &Path, scope: &'static str, out: &mut Vec<FontEntry>) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let path = entry.path();
        if !is_valid_font_extension(&path) {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        out.push(FontEntry {
            name,
            scope,
            path,
            bytes: meta.len(),
        });
    }
}

pub fn list_fonts(user_only: bool) -> Vec<FontEntry> {
    let mut out = Vec::new();
    if !user_only {
        scan_fonts_dir(&system_fonts_dir(), "system", &mut out);
    }
    if let Some(udir) = user_fonts_dir() {
        scan_fonts_dir(&udir, "user", &mut out);
    }
    out.sort_by(|a, b| {
        a.name
            .to_ascii_lowercase()
            .cmp(&b.name.to_ascii_lowercase())
            .then_with(|| a.scope.cmp(b.scope))
    });
    out
}

pub fn open_fonts_folder(user: bool) -> Result<PathBuf, String> {
    let dir = if user {
        let d = user_fonts_dir().ok_or_else(|| "LOCALAPPDATA is not set".to_string())?;
        if !crate::paths::has_no_reparse_in_chain(&d) {
            return Err(format!("refusing to create/open reparse font dir: {}", d.display()));
        }
        fs::create_dir_all(&d)
            .map_err(|e| format!("failed creating user fonts dir {}: {e}", d.display()))?;
        d
    } else {
        system_fonts_dir()
    };
    if !dir.is_dir() {
        return Err(format!("fonts folder does not exist: {}", dir.display()));
    }
    if !crate::paths::has_no_reparse_in_chain(&dir) {
        return Err(format!("refusing to open reparse font dir: {}", dir.display()));
    }
    // When running elevated, de-elevate folder launch to Medium IL so we never spawn an elevated
    // file manager window or trigger an elevation-mismatch dialog in RustyFiles.
    if !crate::paths::is_confirmed_unprivileged() {
        let dir_s = dir.to_string_lossy().into_owned();
        if let Some(rf) = crate::paths::discover_rustyfiles_exe_readonly()
            && crate::paths::is_safe_local_path(&rf, false)
            && crate::nt_basis::spawn_medium_integrity(&rf, &[&dir_s], false)
        {
            return Ok(dir);
        }
        let explorer = PathBuf::from(format!("{}:\\Windows\\explorer.exe", crate::paths::system_drive_letter()));
        if explorer.is_file()
            && crate::nt_basis::spawn_medium_integrity(&explorer, &[&dir_s], false)
        {
            return Ok(dir);
        }
    }
    let op = to_wide_nul(OsStr::new("open"));
    let target = to_wide_nul(dir.as_os_str());
    let rc = unsafe {
        ShellExecuteW(
            0,
            op.as_ptr(),
            target.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    if rc <= 32 {
        return Err(format!("ShellExecuteW(open, {}) failed (code {rc})", dir.display()));
    }
    Ok(dir)
}

fn validate_font_source(src: &Path) -> Result<(String, String), String> {
    if !is_valid_font_extension(src) {
        return Err(format!(
            "unsupported font extension (expected .ttf/.otf/.ttc/.otc/.fon): {}",
            src.display()
        ));
    }
    if !crate::paths::has_no_reparse_in_chain(src) {
        return Err(format!("refusing to read font through reparse/symlink: {}", src.display()));
    }
    let meta = fs::symlink_metadata(src)
        .map_err(|e| format!("cannot stat font file {}: {e}", src.display()))?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Err(format!("not a regular font file: {}", src.display()));
    }
    if meta.len() == 0 || meta.len() > MAX_FONT_BYTES {
        return Err(format!(
            "font file size {} bytes out of allowed range (1..={MAX_FONT_BYTES})",
            meta.len()
        ));
    }
    let ext = src
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let mut f = fs::File::open(src)
        .map_err(|e| format!("cannot open font file {}: {e}", src.display()))?;
    let mut head = [0u8; 8];
    let n = f
        .read(&mut head)
        .map_err(|e| format!("cannot read font header {}: {e}", src.display()))?;
    if !has_valid_font_magic(&head[..n], &ext) {
        return Err(format!(
            "invalid font binary signature for .{ext}: {}",
            src.display()
        ));
    }
    let fname = src
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "invalid UTF-8 font filename".to_string())?;
    if !is_safe_single_filename(fname) {
        return Err(format!("unsafe font filename: {fname}"));
    }
    Ok((fname.to_string(), ext))
}

fn font_registry_value_name(filename: &str, ext_lower: &str) -> String {
    let stem = Path::new(filename)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(filename);
    let kind = match ext_lower {
        "otf" | "otc" => "(OpenType)",
        "fon" => "(All res)",
        _ => "(TrueType)",
    };
    format!("{stem} {kind}")
}

fn same_path_ci(a: &Path, b: &Path) -> bool {
    let norm = |p: &Path| {
        let s = p.to_string_lossy();
        s.strip_prefix(r"\\?\")
            .unwrap_or(&s)
            .replace('/', "\\")
            .to_ascii_lowercase()
    };
    norm(a) == norm(b)
}

pub fn stage_font_copy(src: &Path, dest_dir: &Path) -> Result<(PathBuf, String), String> {
    use std::io::Write;
    let (fname, ext) = validate_font_source(src)?;
    if !crate::paths::has_no_reparse_in_chain(dest_dir) {
        return Err(format!("refusing reparse destination dir: {}", dest_dir.display()));
    }
    fs::create_dir_all(dest_dir)
        .map_err(|e| format!("failed creating destination {}: {e}", dest_dir.display()))?;
    let dest = dest_dir.join(&fname);
    if !crate::paths::has_no_reparse_in_chain(&dest) {
        return Err(format!("refusing reparse destination file: {}", dest.display()));
    }
    let already_same = dest.exists() && same_path_ci(src, &dest);
    if !already_same {
        if dest.exists() {
            // Unload previously active GDI font resource so Windows releases the file handle cleanly.
            let w_old = to_wide_nul(dest.as_os_str());
            unsafe {
                let _ = RemoveFontResourceW(w_old.as_ptr());
            }
        }
        let bytes = fs::read(src)
            .map_err(|e| format!("failed reading font {}: {e}", src.display()))?;
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp = dest_dir.join(format!("{fname}.rw.{}.{nonce:x}.tmp", std::process::id()));
        if !crate::paths::has_no_reparse_in_chain(&tmp) {
            return Err(format!("refusing reparse temp path: {}", tmp.display()));
        }
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|e| format!("failed creating temp font {}: {e}", tmp.display()))?;
        if let Err(e) = f.write_all(&bytes) {
            drop(f);
            let _ = fs::remove_file(&tmp);
            return Err(format!("failed writing temp font {}: {e}", tmp.display()));
        }
        drop(f);
        if let Err(e) = fs::rename(&tmp, &dest) {
            let _ = fs::remove_file(&tmp);
            return Err(format!("failed installing font to {}: {e}", dest.display()));
        }
    }
    let reg_name = font_registry_value_name(&fname, &ext);
    Ok((dest, reg_name))
}

fn register_hkcu_font(value_name: &str, dest: &Path) -> Result<(), String> {
    let subkey = to_wide_nul(OsStr::new(r"Software\Microsoft\Windows NT\CurrentVersion\Fonts"));
    let mut hkey: isize = 0;
    let rc = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            subkey.as_ptr(),
            0,
            std::ptr::null(),
            0,
            KEY_SET_VALUE,
            std::ptr::null(),
            &raw mut hkey,
            std::ptr::null_mut(),
        )
    };
    if rc != 0 {
        return Err(format!("RegCreateKeyExW(HKCU Fonts) failed: error {rc}"));
    }
    let vname = to_wide_nul(OsStr::new(value_name));
    let vdata = to_wide_nul(dest.as_os_str());
    let set_rc = unsafe {
        RegSetValueExW(
            hkey,
            vname.as_ptr(),
            0,
            REG_SZ,
            vdata.as_ptr().cast::<u8>(),
            (vdata.len() * 2) as u32,
        )
    };
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    if set_rc != 0 {
        return Err(format!("RegSetValueExW(HKCU Fonts) failed: error {set_rc}"));
    }
    Ok(())
}

fn unregister_hkcu_font_by_path(dest: &Path) {
    let subkey = to_wide_nul(OsStr::new(r"Software\Microsoft\Windows NT\CurrentVersion\Fonts"));
    let mut hkey: isize = 0;
    let rc = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            subkey.as_ptr(),
            0,
            KEY_QUERY_VALUE | KEY_SET_VALUE,
            &raw mut hkey,
        )
    };
    if rc != 0 {
        return;
    }
    let target_low = dest.to_string_lossy().to_ascii_lowercase();
    let fname_low = dest
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let mut to_delete: Vec<Vec<u16>> = Vec::new();
    let mut idx = 0u32;
    loop {
        let mut name_buf = [0u16; 260];
        let mut name_len = name_buf.len() as u32;
        let mut val_type = 0u32;
        let mut data_buf = [0u8; 1024];
        let mut data_len = data_buf.len() as u32;
        let er = unsafe {
            RegEnumValueW(
                hkey,
                idx,
                name_buf.as_mut_ptr(),
                &raw mut name_len,
                std::ptr::null_mut(),
                &raw mut val_type,
                data_buf.as_mut_ptr(),
                &raw mut data_len,
            )
        };
        if er != 0 {
            break;
        }
        if val_type == REG_SZ && data_len >= 2 {
            let u16s: Vec<u16> = data_buf[..(data_len as usize) & !1]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .take_while(|&w| w != 0)
                .collect();
            let val_s = String::from_utf16_lossy(&u16s).to_ascii_lowercase();
            if val_s == target_low || (!fname_low.is_empty() && val_s == fname_low) {
                let mut vn = name_buf[..name_len as usize].to_vec();
                vn.push(0);
                to_delete.push(vn);
            }
        }
        idx += 1;
    }
    for vn in to_delete {
        unsafe {
            let _ = RegDeleteValueW(hkey, vn.as_ptr());
        }
    }
    unsafe {
        let _ = RegCloseKey(hkey);
    }
}

fn broadcast_font_change() {
    let mut res = 0usize;
    unsafe {
        let _ = SendMessageTimeoutW(
            HWND_BROADCAST,
            WM_FONTCHANGE,
            0,
            0,
            SMTO_ABORTIFHUNG,
            1000,
            &raw mut res,
        );
    }
}

pub fn install_user_font(src: &Path) -> Result<PathBuf, String> {
    let udir = user_fonts_dir().ok_or_else(|| "cannot resolve user Fonts directory".to_string())?;
    let existed_before = src
        .file_name()
        .is_some_and(|n| udir.join(n).exists());
    let (dest, reg_name) = stage_font_copy(src, &udir)?;
    let w = to_wide_nul(dest.as_os_str());
    // Verify Windows GDI accepts the font BEFORE registering it in HKCU\...\Fonts.
    let added = unsafe { AddFontResourceW(w.as_ptr()) };
    if added <= 0 {
        if !existed_before {
            let _ = fs::remove_file(&dest);
        }
        return Err(format!(
            "Windows GDI rejected font file (corrupt or unsupported): {}",
            dest.display()
        ));
    }
    if let Err(e) = register_hkcu_font(&reg_name, &dest) {
        unsafe {
            let _ = RemoveFontResourceW(w.as_ptr());
        }
        if !existed_before {
            let _ = fs::remove_file(&dest);
        }
        return Err(e);
    }
    broadcast_font_change();
    Ok(dest)
}

pub fn uninstall_user_font(filename: &str) -> Result<PathBuf, String> {
    if !is_safe_single_filename(filename) {
        return Err(format!(
            "refusing unsafe font filename (pass bare filename inside user Fonts folder): {filename}"
        ));
    }
    let udir = user_fonts_dir().ok_or_else(|| "LOCALAPPDATA is not set".to_string())?;
    if !crate::paths::has_no_reparse_in_chain(&udir) {
        return Err(format!("refusing reparse user fonts dir: {}", udir.display()));
    }
    let target = udir.join(filename.trim());
    if !is_valid_font_extension(&target) {
        return Err(format!("not a font filename: {filename}"));
    }
    if !crate::paths::has_no_reparse_in_chain(&target) {
        return Err(format!("refusing to remove reparse font file: {}", target.display()));
    }
    if !target.is_file() {
        return Err(format!(
            "user font not found in {} (system fonts in C:\\Windows\\Fonts are protected)",
            udir.display()
        ));
    }
    let w = to_wide_nul(target.as_os_str());
    unsafe {
        let _ = RemoveFontResourceW(w.as_ptr());
    }
    unregister_hkcu_font_by_path(&target);
    fs::remove_file(&target)
        .map_err(|e| format!("failed deleting {}: {e}", target.display()))?;
    broadcast_font_change();
    Ok(target)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_font_magic_extensions_and_rejects_spoofed_or_traversal_inputs() {
        assert!(is_valid_font_extension(Path::new("Inter.TTF")));
        assert!(is_valid_font_extension(Path::new("JetBrains.otf")));
        assert!(is_valid_font_extension(Path::new("cambria.ttc")));
        assert!(is_valid_font_extension(Path::new("NotoSansCJK.otc")));
        assert!(!is_valid_font_extension(Path::new("evil.exe")));
        assert!(!is_valid_font_extension(Path::new("desktop.ini")));

        assert!(has_valid_font_magic(b"\x00\x01\x00\x00rest", "ttf"));
        assert!(has_valid_font_magic(b"OTTOrest", "otf"));
        assert!(has_valid_font_magic(b"ttcf\x00\x01", "ttc"));
        assert!(has_valid_font_magic(b"ttcf\x00\x01", "otc"));
        assert!(has_valid_font_magic(b"MZ\x90\x00", "fon"));
        assert!(!has_valid_font_magic(b"#!/bin/sh", "ttf"));
        assert!(!has_valid_font_magic(b"", "otf"));
        assert!(!has_valid_font_magic(b"PK\x03\x04", "ttf"));

        assert!(is_safe_single_filename("MyFont-Regular.ttf"));
        assert!(!is_safe_single_filename(""));
        assert!(!is_safe_single_filename(".."));
        assert!(!is_safe_single_filename(r"..\segoeui.ttf"));
        assert!(!is_safe_single_filename(r"C:\Windows\Fonts\segoeui.ttf"));
        assert!(!is_safe_single_filename("sub/font.ttf"));
        assert!(!is_safe_single_filename("bad\0name.ttf"));
    }

    #[test]
    fn stage_font_copy_accepts_valid_ttf_and_rejects_spoofed_text_file() {
        let root = std::env::temp_dir().join(format!("rustwin-fonts-core-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let src_dir = root.join("src");
        let dst_dir = root.join("dst");
        fs::create_dir_all(&src_dir).unwrap();

        let fake = src_dir.join("fake.ttf");
        fs::write(&fake, b"not a real truetype font").unwrap();
        assert!(stage_font_copy(&fake, &dst_dir).is_err());

        let good = src_dir.join("SampleFont.ttf");
        fs::write(&good, b"\x00\x01\x00\x00\x00\x0c\x00\x80").unwrap();
        let (installed, reg_name) = stage_font_copy(&good, &dst_dir).expect("valid ttf installs");
        assert!(installed.is_file());
        assert_eq!(reg_name, "SampleFont (TrueType)");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn lists_live_system_fonts_without_panicking() {
        let sys = system_fonts_dir();
        assert!(sys.is_dir(), "system Fonts dir must exist: {}", sys.display());
        let all = list_fonts(false);
        assert!(!all.is_empty(), "expected at least one installed Windows font");
        assert!(all.iter().all(|e| is_valid_font_extension(&e.path)));
    }
}
