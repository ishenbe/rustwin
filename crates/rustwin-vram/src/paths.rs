//! Single-source-of-truth portable path & asset discovery for RustWin OS.
//!
//! Resolves installed binaries, data directories, themes, fonts, and optional ecosystem runtimes
//! cleanly on any Windows 11 installation with zero hardcoded personal drive or username literals.

use std::ffi::OsStr;
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::MetadataExt;
use std::path::{Component, Path, PathBuf, Prefix};
use std::sync::OnceLock;

const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

/// Rejects relative paths, UNC network shares, and reparse points (symlinks/junctions/mount points)
/// on both the target AND every existing non-root ancestor directory.
fn is_safe_local_path(p: &Path, expect_dir: bool) -> bool {
    if !p.is_absolute() {
        return false;
    }
    let Some(Component::Prefix(pref)) = p.components().next() else {
        return false;
    };
    if matches!(
        pref.kind(),
        Prefix::UNC(_, _) | Prefix::VerbatimUNC(_, _) | Prefix::DeviceNS(_)
    ) {
        return false;
    }
    let Ok(meta) = fs::symlink_metadata(p) else {
        return false;
    };
    if meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return false;
    }
    let kind_ok = if expect_dir { meta.is_dir() } else { meta.is_file() };
    if !kind_ok {
        return false;
    }
    // Check parent directories up to (excluding) volume root for junctions/symlinks.
    let mut cur = p.parent();
    while let Some(dir) = cur {
        if dir.parent().is_none() {
            break;
        }
        let Ok(m) = fs::symlink_metadata(dir) else {
            return false;
        };
        if m.file_type().is_symlink() || (m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return false;
        }
        cur = dir.parent();
    }
    true
}

const DRIVE_FIXED: u32 = 3;
const HKEY_LOCAL_MACHINE: isize = -2147483646isize;
const KEY_READ: u32 = 0x20019;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetLogicalDrives() -> u32;
    fn GetDriveTypeW(lpRootPathName: *const u16) -> u32;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn RegOpenKeyExW(hKey: isize, lpSubKey: *const u16, ulOptions: u32, samDesired: u32, phkResult: *mut isize) -> u32;
    fn RegQueryValueExW(
        hKey: isize,
        lpValueName: *const u16,
        lpReserved: *mut u32,
        lpType: *mut u32,
        lpData: *mut u8,
        lpcbData: *mut u32,
    ) -> u32;
    fn RegCloseKey(hKey: isize) -> u32;
}

/// Returns the Windows system drive letter from `%SystemDrive%` (defaults to `'C'`).
pub fn system_drive_letter() -> char {
    std::env::var("SystemDrive")
        .ok()
        .and_then(|s| s.chars().next())
        .filter(|c| c.is_ascii_alphabetic())
        .map_or('C', |c| c.to_ascii_uppercase())
}

/// Returns `%ProgramData%\RustWin\recovery` via `SHGetKnownFolderPath(FOLDERID_ProgramData)`
/// (never trusts the `%ProgramData%` process environment variable in High-IL contexts).
pub fn program_data_recovery_dir() -> PathBuf {
    crate::crash_guard::known_program_data()
        .unwrap_or_else(|| PathBuf::from(format!("{}:\\ProgramData", system_drive_letter())))
        .join("RustWin")
        .join("recovery")
}

/// Returns `%ProgramData%\RustWin\elevated` via `SHGetKnownFolderPath(FOLDERID_ProgramData)` —
/// the Admin-only state directory used whenever `rustwind.exe` runs elevated (High IL),
/// eliminating Medium->High IL env-override and junction/symlink LPE.
pub fn program_data_elevated_dir() -> PathBuf {
    crate::crash_guard::known_program_data()
        .unwrap_or_else(|| PathBuf::from(format!("{}:\\ProgramData", system_drive_letter())))
        .join("RustWin")
        .join("elevated")
}

/// Writable runtime state directory for `rustwind` (`rustwind.pid`, `rustwind-telemetry.json`,
/// `governed-pids.tsv`, `rustwin-journal.jsonl`).
/// - When elevated (High IL): Admin-only `%ProgramData%\RustWin\elevated` (never writes into user-writable `data\`).
/// - When non-elevated (Medium IL): standard per-user `data_dir()`.
pub fn daemon_state_dir() -> PathBuf {
    if crate::nt_basis::is_process_elevated() {
        program_data_elevated_dir()
    } else {
        data_dir()
    }
}

/// Reads a daemon runtime file (`rustwind-telemetry.json`, `rustwind.pid`) from either
/// `data_dir()` or Admin-only `%ProgramData%\RustWin\elevated`, picking whichever is newer.
pub fn read_daemon_state_file(filename: &str) -> Option<String> {
    let p_user = data_dir().join(filename);
    let p_elev = program_data_elevated_dir().join(filename);
    let m_user = fs::metadata(&p_user).and_then(|m| m.modified()).ok();
    let m_elev = fs::metadata(&p_elev).and_then(|m| m.modified()).ok();
    let order = match (m_user, m_elev) {
        (Some(tu), Some(te)) if te >= tu => [&p_elev, &p_user],
        (None, Some(_)) => [&p_elev, &p_user],
        _ => [&p_user, &p_elev],
    };
    for p in order {
        if let Ok(s) = fs::read_to_string(p) {
            return Some(s);
        }
    }
    None
}

/// Verifies `p` (if it exists) and all of its existing non-root ancestors contain zero NTFS
/// reparse points (symlinks/junctions/mount points) — used fail-closed before privileged writes.
pub fn has_no_reparse_in_chain(p: &Path) -> bool {
    let mut cur = Some(p);
    while let Some(node) = cur {
        if node.parent().is_none() {
            break;
        }
        if let Ok(m) = fs::symlink_metadata(node)
            && (m.file_type().is_symlink() || (m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
        {
            return false;
        }
        cur = node.parent();
    }
    true
}

/// Strict allowlist guard (Fable P0-A): validates that `dir` is safe to register in High-IL
/// Scheduled Tasks or HKLM IFEO.
/// Requires an existing local directory with ZERO reparse points in its chain AND whose canonical
/// path sits strictly inside Admin-ACL `FOLDERID_ProgramFiles` (`SHGetKnownFolderPath`).
pub fn is_safe_elevated_install_dir(dir: &Path) -> bool {
    if !is_safe_local_path(dir, true) {
        return false;
    }
    let Some(pf) = crate::crash_guard::known_program_files() else {
        return false;
    };
    let canon_dir = match fs::canonicalize(dir) {
        Ok(c) => PathBuf::from(c.to_string_lossy().trim_start_matches(r"\\?\").to_string()),
        Err(_) => return false,
    };
    let canon_pf = fs::canonicalize(&pf)
        .map(|c| PathBuf::from(c.to_string_lossy().trim_start_matches(r"\\?\").to_string()))
        .unwrap_or(pf);
    // Must be a dedicated subdirectory UNDER Program Files (never Program Files root itself).
    !canon_dir
        .to_string_lossy()
        .eq_ignore_ascii_case(&canon_pf.to_string_lossy())
        && crate::crash_guard::is_under_trusted_root(&canon_dir, &canon_pf)
}

/// Enumerates all mounted local fixed drives (`DRIVE_FIXED`) via `GetLogicalDrives()` + `GetDriveTypeW`.
/// Never touches disconnected SMB/network drives or optical/removable slots that can stall for 10-30s.
pub fn local_fixed_drives() -> Vec<char> {
    let mask = unsafe { GetLogicalDrives() };
    let mut out = Vec::new();
    for bit in 0..26u32 {
        if (mask & (1u32 << bit)) == 0 {
            continue;
        }
        let letter = (b'A' + bit as u8) as char;
        let root: Vec<u16> = OsStr::new(&format!("{letter}:\\"))
            .encode_wide()
            .chain(Some(0))
            .collect();
        let dtype = unsafe { GetDriveTypeW(root.as_ptr()) };
        if dtype == DRIVE_FIXED {
            out.push(letter);
        }
    }
    if out.is_empty() {
        out.push(system_drive_letter());
    }
    out
}

/// Reads the live CPU marketing brand string from Windows Registry (`ProcessorNameString`),
/// trimmed & cached once per process so UI never hardcodes any specific CPU model.
pub fn cpu_brand_name() -> &'static str {
    static CPU_NAME: OnceLock<String> = OnceLock::new();
    CPU_NAME.get_or_init(|| {
        let sub: Vec<u16> = OsStr::new(r"HARDWARE\DESCRIPTION\System\CentralProcessor\0")
            .encode_wide()
            .chain(Some(0))
            .collect();
        let val: Vec<u16> = OsStr::new("ProcessorNameString")
            .encode_wide()
            .chain(Some(0))
            .collect();
        let mut hkey: isize = 0;
        let rc = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub.as_ptr(), 0, KEY_READ, &mut hkey) };
        if rc == 0 && hkey != 0 {
            let mut buf = [0u8; 256];
            let mut len = buf.len() as u32;
            let mut ty = 0u32;
            let qrc = unsafe {
                RegQueryValueExW(
                    hkey,
                    val.as_ptr(),
                    std::ptr::null_mut(),
                    &mut ty,
                    buf.as_mut_ptr(),
                    &mut len,
                )
            };
            unsafe {
                let _ = RegCloseKey(hkey);
            }
            if qrc == 0 && len >= 2 {
                let u16s: Vec<u16> = buf[..len as usize]
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_le_bytes(*c))
                    .take_while(|&w| w != 0)
                    .collect();
                let raw = String::from_utf16_lossy(&u16s);
                let cleaned = raw
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ")
                    .replace("(R)", "")
                    .replace("(TM)", "")
                    .replace("Intel Core ", "Core ")
                    .replace("AMD ", "");
                let trimmed = cleaned.trim().to_string();
                if !trimmed.is_empty() {
                    return trimmed;
                }
            }
        }
        format!(
            "{}-Thread CPU",
            std::thread::available_parallelism().map_or(4, |n| n.get())
        )
    })
}

/// Returns the user profile directory (`%USERPROFILE%`) with a safe fallback.
pub fn user_profile_dir() -> PathBuf {
    std::env::var("USERPROFILE")
        .map(PathBuf::from)
        .or_else(|_| std::env::var("HOME").map(PathBuf::from))
        .unwrap_or_else(|_| PathBuf::from("."))
}

/// Returns `%LOCALAPPDATA%\RustWin` as the portable per-user installation root.
pub fn local_appdata_root() -> PathBuf {
    std::env::var("LOCALAPPDATA")
        .map(|v| PathBuf::from(v).join("RustWin"))
        .unwrap_or_else(|_| user_profile_dir().join("AppData").join("Local").join("RustWin"))
}

fn is_cargo_build_dir(p: &Path) -> bool {
    let s = p.to_string_lossy().to_ascii_lowercase();
    s.contains("\\target\\debug") || s.contains("\\target\\release") || s.contains("\\deps")
}

/// Resolves the active RustWin OS installation directory:
/// 1. `RUSTWIN_HOME` env var (non-elevated, if set & directory exists)
/// 2. Parent of `RUSTYFILES_CONFIG_DIR` (non-elevated, if named `data`)
/// 3. Directory containing the current executable (unless running from Cargo `target/`)
/// 4. Default per-user install root `%LOCALAPPDATA%\RustWin`
pub fn install_dir() -> PathBuf {
    // Security hardening (P0-1): ONLY trust user environment variables when token is
    // CONFIRMED unprivileged (fail-closed if elevated OR if OpenProcessToken fails).
    if crate::nt_basis::is_confirmed_unprivileged() {
        if let Ok(home) = std::env::var("RUSTWIN_HOME") {
            let p = PathBuf::from(home);
            if is_safe_local_path(&p, true) {
                return p;
            }
        }
        if let Ok(cfg) = std::env::var("RUSTYFILES_CONFIG_DIR") {
            let p = PathBuf::from(cfg);
            if p.file_name()
                .is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case("data"))
                && let Some(parent) = p.parent()
                && is_safe_local_path(parent, true)
            {
                return parent.to_path_buf();
            }
        }
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
        && !is_cargo_build_dir(dir)
    {
        return dir.to_path_buf();
    }
    local_appdata_root()
}

/// Single source of truth for RustWin persistent data directory (`data/`).
/// Priority (non-elevated): `RUSTYFILES_CONFIG_DIR` -> `RUSTWIN_DATA_DIR` -> `<install_dir>/data`.
/// When elevated, always resolves deterministically to `<install_dir>/data`.
pub fn data_dir() -> PathBuf {
    if crate::nt_basis::is_confirmed_unprivileged() {
        for var in ["RUSTYFILES_CONFIG_DIR", "RUSTWIN_DATA_DIR"] {
            if let Ok(v) = std::env::var(var)
                && !v.trim().is_empty()
            {
                return PathBuf::from(v.trim());
            }
        }
        // Machine-scope fallback (Fable P1): when installed under read-only `%ProgramFiles%`,
        // unprivileged Medium-IL UI apps persist per-user settings/themes/clipboard under `%LOCALAPPDATA%\RustWin\data`.
        let inst = install_dir();
        if let Some(pf) = crate::crash_guard::known_program_files()
            && crate::crash_guard::is_under_trusted_root(&inst, &pf)
        {
            return local_appdata_root().join("data");
        }
        return inst.join("data");
    }
    install_dir().join("data")
}

/// Temporary directory for scratch/archive operations (kept off `C:` when installed on another volume).
pub fn tmp_dir() -> PathBuf {
    let local = install_dir().join("tmp");
    if local.parent().is_some_and(Path::is_dir) {
        return local;
    }
    std::env::temp_dir().join("rustwin")
}

/// Resolves a sibling executable (`rustwin.exe`, `rustwind.exe`, `rustwin-bar.exe`,
/// `rustwin-palette.exe`, `rustwin-pad.exe`, `rustyfiles.exe`, `rustyfiles-shellguard.exe`).
pub fn sibling_exe(name: &str) -> PathBuf {
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let cand = dir.join(name);
        if cand.is_file() {
            return cand;
        }
    }
    let inst = install_dir().join(name);
    if inst.is_file() {
        return inst;
    }
    inst
}

/// Returns candidate directories where RustWin themes & private fonts may reside.
pub fn theme_font_dirs() -> Vec<PathBuf> {
    vec![
        data_dir().join("themes").join("cosmic-carbon").join("fonts"),
        install_dir().join("themes").join("cosmic-carbon").join("fonts"),
    ]
}

/// Returns candidate directories for RustWin visual assets (`assets/`, icons, wallpapers).
pub fn asset_search_dirs() -> Vec<PathBuf> {
    vec![data_dir().join("assets"), install_dir().join("assets")]
}

/// Reads an optional string key from `data_dir()/rustwin-os.toml` (supports both root keys and
/// `[paths]` / `[ai]` / `[voice]` sections cleanly).
pub fn read_os_config_value(key: &str) -> Option<String> {
    let raw = fs::read_to_string(data_dir().join("rustwin-os.toml")).ok()?;
    for line in raw.lines() {
        let trimmed = line.split('#').next().unwrap_or("").trim();
        if trimmed.is_empty() || trimmed.starts_with('[') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=')
            && k.trim().eq_ignore_ascii_case(key)
        {
            let val = v.trim().trim_matches('"').trim_matches('\'').trim();
            if !val.is_empty() {
                return Some(val.to_string());
            }
        }
    }
    None
}

/// Resolves a configurable file/directory asset using:
/// 1. `rustwin-os.toml` key (ignored when elevated — prevents Medium->High IL hijacking; rejects symlinks)
/// 2. Environment variable (ignored when elevated; rejects symlinks)
/// 3. Relative path inside `<install_dir>`
///
/// Security (Wave 4A P0-1): never scans world-writable fixed-drive roots (`X:\Tools`, `X:\RustWin`).
pub fn resolve_asset_path(
    config_key: &str,
    env_var: &str,
    rel_in_install: &[&str],
    _legacy_unused: &[&str],
    expect_dir: bool,
) -> Option<PathBuf> {
    if crate::nt_basis::is_confirmed_unprivileged() {
        if let Some(val) = read_os_config_value(config_key) {
            let p = PathBuf::from(val);
            if is_safe_local_path(&p, expect_dir) {
                return Some(p);
            }
        }
        if let Ok(val) = std::env::var(env_var) {
            let p = PathBuf::from(val.trim());
            if is_safe_local_path(&p, expect_dir) {
                return Some(p);
            }
        }
    }
    let inst = install_dir();
    for rel in rel_in_install {
        let p = inst.join(rel);
        if is_safe_local_path(&p, expect_dir) {
            return Some(p);
        }
    }
    None
}

/// Returns `true` ONLY when the optional personal/ecosystem AI bridge is explicitly enabled via
/// `RUSTWIN_AI_ECOSYSTEM=1` (non-elevated) or `ai_ecosystem = true` in `rustwin-os.toml`.
/// Strictly defaults to `false` (never implicitly enabled by companion binaries).
pub fn is_ai_ecosystem_enabled() -> bool {
    if crate::nt_basis::is_confirmed_unprivileged()
        && let Ok(v) = std::env::var("RUSTWIN_AI_ECOSYSTEM")
    {
        let t = v.trim();
        if t == "1" || t.eq_ignore_ascii_case("true") {
            return true;
        }
        if t == "0" || t.eq_ignore_ascii_case("false") {
            return false;
        }
    }
    read_os_config_value("ai_ecosystem")
        .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1")
}

/// Legacy browser Control Center (`:8777`) was permanently removed in Doctrine v6.0 CUT Wave.
/// Kept as a zero-overhead constant helper (`false`) so callers remain 100% native 0-VRAM.
pub fn is_web_dashboard_enabled() -> bool {
    false
}

/// Resolves the optional local Mei native assistant binary without hardcoding a drive letter.
#[cfg(feature = "ai-ecosystem")]
pub fn resolve_mei_exe() -> Option<PathBuf> {
    if crate::nt_basis::is_confirmed_unprivileged() {
        if let Ok(env_p) = std::env::var("RUSTWIN_MEI_EXE") {
            let p = PathBuf::from(env_p.trim());
            if is_safe_local_path(&p, false) {
                return Some(p);
            }
        }
        if let Some(cfg_p) = read_os_config_value("mei_exe") {
            let p = PathBuf::from(cfg_p.trim());
            if is_safe_local_path(&p, false) {
                return Some(p);
            }
        }
    }
    if !is_ai_ecosystem_enabled() {
        return None;
    }
    let local_mei = local_appdata_root()
        .parent()
        .map(|p| p.join("Mei").join("Mei.exe"));
    local_mei.filter(|p| is_safe_local_path(p, false))
}

/// Unified single-source Night Light Kelvin mapping (`0% -> 6500K`, `100% -> 3000K`)
/// shared across `rustwin-hub`, `rustwin-bar`, and `rustwin-cli`.
pub const fn night_strength_to_kelvin(strength_pct: u32) -> u32 {
    let clamped = if strength_pct > 100 { 100 } else { strength_pct };
    6500 - clamped * 35
}

/// Shared RU/EN UI locale lookup synchronized across `rustwin-hub`, `rustwin-bar`,
/// `rustwin-palette`, and `rustwind` tray menu via `<data_dir>/hub-lang.txt`.
pub fn is_ui_russian() -> bool {
    if let Ok(raw) = fs::read_to_string(data_dir().join("hub-lang.txt")) {
        let low = raw.trim().to_ascii_lowercase();
        if low == "en" || low == "en-us" {
            return false;
        }
        if low == "ru" || low == "ru-ru" {
            return true;
        }
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetUserDefaultUILanguage() -> u16;
    }
    let lid = unsafe { GetUserDefaultUILanguage() } & 0x03FF;
    matches!(lid, 0x19 | 0x22 | 0x23 | 0x3F | 0x40)
}

pub fn resolve_llama_server() -> Option<PathBuf> {
    resolve_asset_path(
        "llama_server",
        "RUSTWIN_LLAMA_SERVER",
        &["runtime\\llama-server.exe", "bin\\llama-server.exe"],
        &[],
        false,
    )
}

pub fn resolve_llm_model() -> Option<(PathBuf, String)> {
    if crate::nt_basis::is_confirmed_unprivileged()
        && let Some(custom) = read_os_config_value("llm_model")
            .or_else(|| std::env::var("RUSTWIN_LLM_MODEL").ok())
    {
        let p = PathBuf::from(custom.trim());
        if is_safe_local_path(&p, false) {
            let lbl = p
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "Custom GGUF".into());
            return Some((p, lbl));
        }
    }
    let inst_models = install_dir().join("models");
    if let Ok(rd) = fs::read_dir(&inst_models) {
        for e in rd.flatten() {
            let p = e.path();
            if p.extension().is_some_and(|x| x.eq_ignore_ascii_case("gguf"))
                && !p.to_string_lossy().to_ascii_lowercase().contains("embed")
            {
                let lbl = p
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "Local GGUF".into());
                return Some((p, lbl));
            }
        }
    }
    None
}

pub fn resolve_embed_model() -> Option<PathBuf> {
    resolve_asset_path(
        "embed_model",
        "RUSTWIN_EMBED_MODEL",
        &["models\\embedding.gguf"],
        &[],
        false,
    )
}

pub fn resolve_voice_python() -> Option<PathBuf> {
    resolve_asset_path(
        "voice_python",
        "RUSTWIN_VOICE_PYTHON",
        &["voice-venv\\Scripts\\python.exe"],
        &[],
        false,
    )
}

pub fn resolve_gigaam_dir() -> Option<PathBuf> {
    resolve_asset_path(
        "gigaam_dir",
        "RUSTWIN_GIGAAM_DIR",
        &["models\\onnx\\asr"],
        &[],
        true,
    )
}

pub fn resolve_silero_vad() -> Option<PathBuf> {
    resolve_asset_path(
        "silero_vad",
        "RUSTWIN_SILERO_VAD",
        &["models\\onnx\\silero-vad\\silero_vad.onnx"],
        &[],
        false,
    )
}

/// Locates a Chromium-family browser executable (`brave`, `chrome`, `msedge`) via env/config/ProgramFiles.
pub fn resolve_chromium_browser() -> Option<PathBuf> {
    if crate::nt_basis::is_confirmed_unprivileged()
        && let Some(custom) = read_os_config_value("browser_exe")
    {
        let p = PathBuf::from(custom);
        if is_safe_local_path(&p, false) {
            return Some(p);
        }
    }
    let pf = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into());
    let pf86 = std::env::var("ProgramFiles(x86)").unwrap_or_else(|_| r"C:\Program Files (x86)".into());
    let local = std::env::var("LOCALAPPDATA").unwrap_or_default();
    let rels = [
        (pf.as_str(), r"BraveSoftware\Brave-Browser\Application\brave.exe"),
        (local.as_str(), r"BraveSoftware\Brave-Browser\Application\brave.exe"),
        (pf.as_str(), r"Google\Chrome\Application\chrome.exe"),
        (pf86.as_str(), r"Microsoft\Edge\Application\msedge.exe"),
        (pf.as_str(), r"Microsoft\Edge\Application\msedge.exe"),
    ];
    for (root, rel) in rels {
        if root.is_empty() {
            continue;
        }
        let p = PathBuf::from(root).join(rel);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

/// Resolves an explicitly configured non-elevated `tools_root` from `rustwin-os.toml` only.
/// Security (Wave 4A P0-1): never scans world-writable fixed-drive roots (`X:\Tools`) and never
/// trusts user config when running elevated (High IL).
pub fn resolve_tools_root() -> Option<PathBuf> {
    if !crate::nt_basis::is_confirmed_unprivileged() {
        return None;
    }
    let custom = read_os_config_value("tools_root")?;
    let p = PathBuf::from(custom);
    is_safe_local_path(&p, true).then_some(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn install_and_data_dir_resolve_without_panic() {
        let inst = install_dir();
        let data = data_dir();
        assert!(!inst.as_os_str().is_empty());
        assert!(!data.as_os_str().is_empty());
        assert!(sibling_exe("rustwin.exe").ends_with("rustwin.exe"));
    }

    #[test]
    fn cargo_build_dir_detector_works() {
        assert!(is_cargo_build_dir(Path::new(r"C:\src\rustwin\target\release")));
        assert!(is_cargo_build_dir(Path::new(r"C:\src\target\debug\deps")));
        assert!(!is_cargo_build_dir(Path::new(r"C:\Users\User\AppData\Local\RustWin")));
    }

    #[test]
    fn tools_root_and_asset_resolver_never_scan_unconfigured_fixed_drives() {
        // Security regression (Wave 4A P0-1): unconfigured lookup must return None instead of
        // scanning arbitrary world-writable fixed-drive roots (e.g., X:\Tools).
        assert!(resolve_asset_path(
            "__nonexistent_test_key__",
            "__RUSTWIN_NONEXISTENT_TEST_ENV__",
            &[],
            &["Windows"],
            true,
        ).is_none());
    }

    #[test]
    fn elevated_install_dir_guard_enforces_program_files_allowlist() {
        assert!(!is_safe_elevated_install_dir(&local_appdata_root()));
        assert!(!is_safe_elevated_install_dir(Path::new(r"\\attacker\share\RustWin")));
        assert!(!is_safe_elevated_install_dir(Path::new(r"relative\RustWin")));
        // Non-ProgramFiles local directory (e.g. portable ZIP in C:\Windows\Temp or D:\Tools) MUST fail closed!
        assert!(!is_safe_elevated_install_dir(&std::env::temp_dir()));
    }
}
