//! Single-source-of-truth portable path & asset discovery for RustWin OS.
//!
//! Resolves installed binaries, data directories, themes, fonts, and optional ecosystem runtimes
//! cleanly on any Windows 11 installation with zero hardcoded personal drive or username literals.

use std::ffi::{OsStr, OsString, c_void};
use std::fs;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::MetadataExt;
use std::path::{Component, Path, PathBuf, Prefix};
use std::ptr::null_mut;
use std::sync::OnceLock;

const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

/// Rejects relative paths, UNC network shares, device namespaces, and reparse points
/// (symlinks/junctions/mount points) on both the target AND every existing non-root ancestor directory.
pub fn is_safe_local_path(p: &Path, expect_dir: bool) -> bool {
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

pub use crate::nt_basis::is_confirmed_unprivileged;

/// Verifies `p` (if it exists) and all of its existing non-root ancestors contain zero NTFS
/// reparse points (symlinks/junctions/mount points) — fails CLOSED on any I/O / permission error.
pub fn has_no_reparse_in_chain(p: &Path) -> bool {
    let mut cur = Some(p);
    while let Some(node) = cur {
        if node.parent().is_none() {
            break;
        }
        match fs::symlink_metadata(node) {
            Ok(m) => {
                if m.file_type().is_symlink()
                    || (m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                {
                    return false;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return false,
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

/// Returns `true` when the active RustWin `install_dir()` resides under `%ProgramFiles%`
/// (Machine-scope install whose baseline `data\rustwin-os.toml` is Admin-protected).
pub fn is_machine_program_files_install() -> bool {
    let inst = install_dir();
    crate::crash_guard::known_program_files()
        .is_some_and(|pf| crate::crash_guard::is_under_trusted_root(&inst, &pf))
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

#[repr(C)]
#[derive(Clone, Copy)]
struct KnownFolderGuid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

/// `{F1B32785-6FBA-4FCF-9D55-7B8E7F157091}` — `FOLDERID_LocalAppData`.
const FOLDERID_LOCAL_APP_DATA: KnownFolderGuid = KnownFolderGuid {
    data1: 0xF1B3_2785,
    data2: 0x6FBA,
    data3: 0x4FCF,
    data4: [0x9D, 0x55, 0x7B, 0x8E, 0x7F, 0x15, 0x70, 0x91],
};

#[link(name = "shell32")]
unsafe extern "system" {
    fn SHGetKnownFolderPath(
        rfid: *const KnownFolderGuid,
        flags: u32,
        token: isize,
        out: *mut *mut u16,
    ) -> i32;
}

#[link(name = "ole32")]
unsafe extern "system" {
    fn CoTaskMemFree(pv: *mut c_void);
}

fn known_local_app_data() -> Option<PathBuf> {
    let mut ptr: *mut u16 = null_mut();
    // SAFETY: `SHGetKnownFolderPath` allocates a NUL-terminated UTF-16 string freed via `CoTaskMemFree`.
    let hr = unsafe { SHGetKnownFolderPath(&FOLDERID_LOCAL_APP_DATA, 0, 0, &raw mut ptr) };
    if ptr.is_null() {
        return None;
    }
    let path = if hr >= 0 {
        // SAFETY: `ptr` is non-null and NUL-terminated per Win32 KnownFolders contract.
        unsafe {
            let mut len = 0usize;
            while *ptr.add(len) != 0 && len < 32_768 {
                len += 1;
            }
            let p = PathBuf::from(OsString::from_wide(std::slice::from_raw_parts(ptr, len)));
            CoTaskMemFree(ptr.cast());
            Some(p)
        }
    } else {
        // SAFETY: `ptr` was allocated by the COM task allocator even on error.
        unsafe {
            CoTaskMemFree(ptr.cast());
        }
        None
    };
    path.filter(|p| is_local_drive_path(p))
}

pub(crate) fn is_local_drive_path(p: &Path) -> bool {
    if !p.is_absolute() {
        return false;
    }
    let Some(Component::Prefix(pref)) = p.components().next() else {
        return false;
    };
    !matches!(
        pref.kind(),
        Prefix::UNC(_, _) | Prefix::VerbatimUNC(_, _) | Prefix::DeviceNS(_)
    )
}

/// Returns `%LOCALAPPDATA%\RustWin` as the portable per-user installation root.
/// Prefers `SHGetKnownFolderPath(FOLDERID_LocalAppData)` so untrusted env-var overrides
/// cannot redirect per-user roots; falls back to env only if the Known Folder API fails.
/// Returns the current user's verified `LocalAppData` directory via `SHGetKnownFolderPath`
/// (never trusting spoofed `LOCALAPPDATA` env vars under elevated execution).
pub fn user_local_appdata_dir() -> PathBuf {
    if let Some(local) = known_local_app_data() {
        return local;
    }
    if crate::nt_basis::is_confirmed_unprivileged()
        && let Ok(v) = std::env::var("LOCALAPPDATA")
    {
        let p = PathBuf::from(v.trim());
        if is_local_drive_path(&p) {
            return p;
        }
    }
    user_profile_dir().join("AppData").join("Local")
}

pub fn local_appdata_root() -> PathBuf {
    user_local_appdata_dir().join("RustWin")
}

fn is_cargo_build_dir(p: &Path) -> bool {
    let s = p.to_string_lossy().to_ascii_lowercase();
    s.contains("\\target\\debug") || s.contains("\\target\\release") || s.contains("\\deps")
}

/// Resolves the active RustWin OS installation directory:
/// 1. `RUSTWIN_HOME` env var (non-elevated, if set & directory exists)
/// 2. Directory containing the current executable (unless running from Cargo `target/`)
/// 3. Default per-user install root `%LOCALAPPDATA%\RustWin`
///
/// NOTE: `RUSTYFILES_CONFIG_DIR` is intentionally NOT consulted here so decoupled RustyFiles
/// data paths never hijack RustWin binary resolution.
pub fn install_dir() -> PathBuf {
    // Security hardening (P0-1): ONLY trust user environment variables when token is
    // CONFIRMED unprivileged (fail-closed if elevated OR if OpenProcessToken fails).
    if crate::nt_basis::is_confirmed_unprivileged()
        && let Ok(home) = std::env::var("RUSTWIN_HOME")
    {
        let p = PathBuf::from(home);
        if is_safe_local_path(&p, true) {
            return p;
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
/// Priority (non-elevated): `RUSTWIN_DATA_DIR` -> `%LOCALAPPDATA%\RustWin\data` (when installed under
/// read-only `%ProgramFiles%`) -> `<install_dir>\data`.
/// When elevated, always resolves deterministically to `<install_dir>\data`.
///
/// NOTE: `RUSTYFILES_CONFIG_DIR` is intentionally NOT consulted so RustyFiles shell config paths
/// never split-brain or hijack RustWin's own `data/` directory.
fn resolve_data_dir_inner(
    unprivileged: bool,
    rustwin_data_env: Option<&str>,
    inst: &Path,
    program_files: Option<&Path>,
    local_root: &Path,
) -> PathBuf {
    if unprivileged {
        if let Some(v) = rustwin_data_env.map(str::trim).filter(|s| !s.is_empty()) {
            return PathBuf::from(v);
        }
        // Machine-scope fallback (Fable P1): when installed under read-only `%ProgramFiles%`,
        // unprivileged Medium-IL UI apps persist per-user settings/themes/clipboard under `%LOCALAPPDATA%\RustWin\data`.
        if let Some(pf) = program_files
            && crate::crash_guard::is_under_trusted_root(inst, pf)
        {
            return local_root.join("data");
        }
    }
    inst.join("data")
}

pub fn data_dir() -> PathBuf {
    let unpriv = crate::nt_basis::is_confirmed_unprivileged();
    let env_val = if unpriv {
        std::env::var("RUSTWIN_DATA_DIR").ok()
    } else {
        None
    };
    let inst = install_dir();
    let pf = crate::crash_guard::known_program_files();
    let local = local_appdata_root();
    resolve_data_dir_inner(unpriv, env_val.as_deref(), &inst, pf.as_deref(), &local)
}

/// Returns `%LOCALAPPDATA%\RustWin\data` resolved strictly via `local_appdata_root()`
/// (never trusting `RUSTWIN_DATA_DIR` or `%LOCALAPPDATA%` env vars) and validated against
/// NTFS reparse points / junctions across the full existing ancestor chain.
pub fn per_user_data_dir() -> Option<PathBuf> {
    let dir = local_appdata_root().join("data");
    if is_local_drive_path(&dir) && has_no_reparse_in_chain(&dir) {
        Some(dir)
    } else {
        None
    }
}

fn push_unique_clean_candidate(out: &mut Vec<PathBuf>, cand: PathBuf) {
    if !is_local_drive_path(&cand) || !has_no_reparse_in_chain(&cand) {
        return;
    }
    let cand_str = cand.to_string_lossy();
    if !out
        .iter()
        .any(|existing| existing.to_string_lossy().eq_ignore_ascii_case(&cand_str))
    {
        out.push(cand);
    }
}

fn build_user_pref_candidates(
    primary_dir: &Path,
    per_user_dir: Option<&Path>,
    filename: &str,
    prefer_per_user: bool,
) -> Vec<PathBuf> {
    let mut out = Vec::with_capacity(2);
    if prefer_per_user {
        if let Some(user_dir) = per_user_dir {
            push_unique_clean_candidate(&mut out, user_dir.join(filename));
        }
        push_unique_clean_candidate(&mut out, primary_dir.join(filename));
    } else {
        push_unique_clean_candidate(&mut out, primary_dir.join(filename));
        if let Some(user_dir) = per_user_dir {
            push_unique_clean_candidate(&mut out, user_dir.join(filename));
        }
    }
    out
}

/// Returns deduplicated, non-reparse-validated candidate paths for `rustwin-os.toml`:
/// `[data_dir()/rustwin-os.toml, per_user_data_dir()/rustwin-os.toml]`.
///
/// Allows elevated `rustwind` on Machine-scope installs to read machine baseline settings first
/// and then overlay allowlisted per-user preferences written by Medium-IL Hub/CLI.
pub fn user_manifest_candidates() -> Vec<PathBuf> {
    let primary = data_dir();
    let per_user = per_user_data_dir();
    build_user_pref_candidates(&primary, per_user.as_deref(), "rustwin-os.toml", false)
}

/// Returns deduplicated, non-reparse-validated candidate paths for `hub-lang.txt`:
/// `[per_user_data_dir()/hub-lang.txt, data_dir()/hub-lang.txt]` (preferring per-user first).
pub fn user_lang_candidates() -> Vec<PathBuf> {
    let primary = data_dir();
    let per_user = per_user_data_dir();
    build_user_pref_candidates(&primary, per_user.as_deref(), "hub-lang.txt", true)
}

/// Returns candidate paths for `display-comfort.toml` so even an elevated `rustwind` daemon can
/// locate the per-user comfort file written by non-elevated UI/CLI tools under `%LOCALAPPDATA%\RustWin\data`.
pub fn comfort_config_candidates() -> Vec<PathBuf> {
    let mut out = Vec::with_capacity(2);
    let inst = install_dir();
    if let Some(pf) = crate::crash_guard::known_program_files()
        && crate::crash_guard::is_under_trusted_root(&inst, &pf)
    {
        out.push(local_appdata_root().join("data").join("display-comfort.toml"));
    }
    let primary = data_dir().join("display-comfort.toml");
    if !out.iter().any(|p| p == &primary) {
        out.push(primary);
    }
    out
}

/// Overwrites a legacy plaintext file in place with zeros, flushes it to disk, and deletes it.
/// Fails closed if any NTFS reparse point / junction exists in the path chain.
fn shred_and_remove_file(path: &Path) -> bool {
    use std::io::{Seek, SeekFrom, Write};
    if !has_no_reparse_in_chain(path) {
        return false;
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if !meta.is_file() {
            return false;
        }
        let len = meta.len() as usize;
        if len > 0
            && let Ok(mut f) = fs::OpenOptions::new().write(true).open(path)
        {
            let _ = f.seek(SeekFrom::Start(0));
            let zeros = [0u8; 4096];
            let mut rem = len;
            while rem > 0 {
                let n = rem.min(zeros.len());
                if f.write_all(&zeros[..n]).is_err() {
                    break;
                }
                rem -= n;
            }
            let _ = f.sync_all();
        }
    }
    fs::remove_file(path).is_ok()
}

/// Migrates any legacy plaintext `clipboard-history.tsv` / `clipboard-pins.tsv` from `legacy_dir`
/// into user-SID DPAPI storage under `target_dir` and shreds + deletes the plaintext `.tsv` copies.
pub fn migrate_legacy_clipboard_from_dir(legacy_dir: &Path, target_dir: &Path) -> usize {
    if !crate::nt_basis::is_confirmed_unprivileged() {
        return 0;
    }
    if !has_no_reparse_in_chain(legacy_dir) || !has_no_reparse_in_chain(target_dir) {
        return 0;
    }
    let mut migrated = 0usize;
    let pairs = [
        (
            crate::dpapi::clip_legacy_tsv_path(legacy_dir),
            crate::dpapi::clip_dpapi_path(target_dir),
            false,
        ),
        (
            crate::dpapi::clip_pins_legacy_tsv_path(legacy_dir),
            crate::dpapi::clip_pins_dpapi_path(target_dir),
            true,
        ),
    ];
    for (legacy_src, enc_dst, is_pins) in pairs {
        if !legacy_src.is_file() || !has_no_reparse_in_chain(&legacy_src) {
            continue;
        }
        let ready = if enc_dst.is_file() {
            true
        } else if let Ok(raw) = fs::read_to_string(&legacy_src) {
            if is_pins {
                crate::dpapi::write_clip_pins_atomic(target_dir, &raw).is_ok()
            } else {
                crate::dpapi::write_clip_history_atomic(target_dir, &raw).is_ok()
            }
        } else {
            false
        };
        if ready && shred_and_remove_file(&legacy_src) {
            migrated += 1;
        }
    }
    migrated
}

/// One-time per-process helper called by non-elevated `rustwin-palette` and `rustwin` CLI:
/// checks both `data_dir()` and any legacy `RUSTYFILES_CONFIG_DIR` for leftover plaintext
/// `clipboard-history.tsv` / `clipboard-pins.tsv`, migrates them to DPAPI in `data_dir()`,
/// and shreds + deletes the plaintext files.
pub fn migrate_legacy_rustyfiles_clipboard_if_present() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        if !crate::nt_basis::is_confirmed_unprivileged() {
            return;
        }
        let target = data_dir();
        crate::dpapi::migrate_legacy_plaintext_clipboard_files(&target);
        if let Ok(legacy_env) = std::env::var("RUSTYFILES_CONFIG_DIR") {
            let trimmed = legacy_env.trim();
            if !trimmed.is_empty() {
                let legacy_dir = PathBuf::from(trimmed);
                if legacy_dir != target && legacy_dir.is_dir() {
                    let _ = migrate_legacy_clipboard_from_dir(&legacy_dir, &target);
                }
            }
        }
    });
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

fn split_cmdline_tokens(cmd: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut had_token = false;
    for ch in cmd.chars() {
        if ch == '"' {
            in_quotes = !in_quotes;
            had_token = true;
        } else if ch.is_whitespace() && !in_quotes {
            if had_token {
                tokens.push(std::mem::take(&mut cur));
                had_token = false;
            }
        } else {
            cur.push(ch);
            had_token = true;
        }
    }
    if had_token {
        tokens.push(cur);
    }
    tokens
}

fn parse_shell_exe_from_cmdline(cmd: &str) -> Option<PathBuf> {
    let tokens = split_cmdline_tokens(cmd);
    if tokens.is_empty() {
        return None;
    }
    for (idx, tok) in tokens.iter().enumerate() {
        if tok.eq_ignore_ascii_case("--host") {
            return tokens
                .get(idx + 1)
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(PathBuf::from);
        }
        if tok.get(..7).is_some_and(|p| p.eq_ignore_ascii_case("--host=")) {
            let val = tok[7..].trim().trim_matches('"');
            if !val.is_empty() {
                return Some(PathBuf::from(val));
            }
        }
    }
    let first = tokens[0].trim();
    (!first.is_empty()).then(|| PathBuf::from(first))
}

/// Discovers the active desktop shell executable by reading
/// `HKCU\Software\Microsoft\Windows NT\CurrentVersion\Winlogon\Shell`, extracting `--host "..."`
/// (or the primary executable path), validating `Path::is_file()`, and falling back to
/// `sibling_exe("rustyfiles.exe")` if present on disk.
pub fn discover_shell_exe() -> Option<PathBuf> {
    if let Some(crate::policy::RegVal::Sz(shell_cmd) | crate::policy::RegVal::ExpandSz(shell_cmd)) =
        crate::policy::hkcu_query(
            r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon",
            "Shell",
        )
        && let Some(cand) = parse_shell_exe_from_cmdline(&shell_cmd)
        && cand.is_file()
    {
        return Some(cand);
    }
    let fallback = sibling_exe("rustyfiles.exe");
    fallback.is_file().then_some(fallback)
}

/// Extracts an absolute local `rustyfiles.exe` path from a Windows shell `command` string.
/// Rejects UNC shares (`\\server\...`), relative paths, unexpanded `%ENV%` literals, and any
/// executable whose basename is not `rustyfiles.exe`.
pub fn parse_registered_rustyfiles_exe(cmd: &str) -> Option<PathBuf> {
    let val = cmd.trim();
    if val.is_empty() {
        return None;
    }
    let exe_str = if let Some(rest) = val.strip_prefix('"') {
        rest.split_once('"')?.0.trim()
    } else {
        let low = val.to_ascii_lowercase();
        if let Some(idx) = low.find("rustyfiles.exe") {
            let end = idx + "rustyfiles.exe".len();
            if end == val.len() || val.as_bytes()[end].is_ascii_whitespace() {
                val[..end].trim()
            } else {
                val.split_whitespace().next().unwrap_or("")
            }
        } else {
            val.split_whitespace().next().unwrap_or("")
        }
    };
    if exe_str.is_empty()
        || exe_str.contains('%')
        || exe_str.starts_with(r"\\")
        || exe_str.starts_with("//")
    {
        return None;
    }
    let path = PathBuf::from(exe_str);
    if !path.is_absolute() {
        return None;
    }
    let is_rf = path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("rustyfiles.exe"));
    is_rf.then_some(path)
}

fn is_safe_named_exe(path: &Path, expected_name: &str) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case(expected_name))
        && is_safe_local_path(path, false)
}

fn hkcu_registered_rustyfiles_exe() -> Option<PathBuf> {
    for key in [
        r"Software\Classes\Directory\shell\open\command",
        r"Software\Classes\Folder\shell\open\command",
        r"Software\Classes\rustyfiles.Archive\shell\open\command",
    ] {
        if let Some(crate::policy::RegVal::Sz(cmd)) = crate::policy::hkcu_query(key, "")
            && let Some(p) = parse_registered_rustyfiles_exe(&cmd)
            && is_safe_named_exe(&p, "rustyfiles.exe")
        {
            return Some(p);
        }
    }
    None
}

/// Discovers an installed local `rustyfiles.exe` for read-only metadata/status inspection
/// (supports decoupled installs where RustWin lives under `Program Files\RustWin` and
/// RustyFiles lives in its own folder or `%LOCALAPPDATA%\rustyfiles\current`).
/// Never consults user-writable sources for elevated execution — use [`resolve_rustyfiles_exe`]
/// whenever spawning `rustyfiles.exe`.
pub fn discover_rustyfiles_exe_readonly() -> Option<PathBuf> {
    let sib = sibling_exe("rustyfiles.exe");
    if is_safe_named_exe(&sib, "rustyfiles.exe") {
        return Some(sib);
    }
    if let Some(shell_exe) = discover_shell_exe()
        && is_safe_named_exe(&shell_exe, "rustyfiles.exe")
    {
        return Some(shell_exe);
    }
    if let Some(reg) = hkcu_registered_rustyfiles_exe() {
        return Some(reg);
    }
    if let Some(local) = crate::replace_windows::file_manager_exe()
        && is_safe_named_exe(&local, "rustyfiles.exe")
    {
        return Some(local);
    }
    None
}

/// Single-source-of-truth resolver for executing `rustyfiles.exe`:
/// 1. Sibling `rustyfiles.exe` in `install_dir()` (trusted even when elevated).
/// 2. Fail-closed LPE guard: ONLY when `is_confirmed_unprivileged()` checks:
///    - `RUSTYFILES_EXE` env override (safe local `rustyfiles.exe` only)
///    - `HKCU\...\Winlogon\Shell --host "..."`
///    - `HKCU\Software\Classes\{Directory,Folder,rustyfiles.Archive}\shell\open\command`
///    - `%LOCALAPPDATA%\rustyfiles\current\rustyfiles.exe`
pub fn resolve_rustyfiles_exe() -> Option<PathBuf> {
    let sib = sibling_exe("rustyfiles.exe");
    if is_safe_named_exe(&sib, "rustyfiles.exe") {
        return Some(sib);
    }
    if !crate::nt_basis::is_confirmed_unprivileged() {
        return None;
    }
    if let Ok(env_p) = std::env::var("RUSTYFILES_EXE") {
        let p = PathBuf::from(env_p.trim());
        if is_safe_named_exe(&p, "rustyfiles.exe") {
            return Some(p);
        }
    }
    discover_rustyfiles_exe_readonly()
}

/// Resolves `rustyfiles-shellguard.exe` next to `install_dir()` or next to [`resolve_rustyfiles_exe`].
pub fn resolve_shellguard_exe() -> Option<PathBuf> {
    let sib = sibling_exe("rustyfiles-shellguard.exe");
    if is_safe_named_exe(&sib, "rustyfiles-shellguard.exe") {
        return Some(sib);
    }
    let rf = resolve_rustyfiles_exe()?;
    let guard = rf.parent()?.join("rustyfiles-shellguard.exe");
    is_safe_named_exe(&guard, "rustyfiles-shellguard.exe").then_some(guard)
}

/// Read-only resolver for `rustyfiles-shellguard.exe` (status display & Stage B validation).
pub fn discover_shellguard_exe_readonly() -> Option<PathBuf> {
    let sib = sibling_exe("rustyfiles-shellguard.exe");
    if is_safe_named_exe(&sib, "rustyfiles-shellguard.exe") {
        return Some(sib);
    }
    let rf = discover_rustyfiles_exe_readonly()?;
    let guard = rf.parent()?.join("rustyfiles-shellguard.exe");
    is_safe_named_exe(&guard, "rustyfiles-shellguard.exe").then_some(guard)
}

/// Returns deduplicated, non-reparse-validated directories where RustyFiles / RustWin metadata
/// files (`settings-catalogue.tsv`, `folder_history.json`) may reside.
pub fn discover_rustyfiles_data_dirs() -> Vec<PathBuf> {
    let mut out = Vec::with_capacity(5);
    push_unique_clean_candidate(&mut out, data_dir());
    if let Some(u) = per_user_data_dir() {
        push_unique_clean_candidate(&mut out, u);
    }
    if let Some(rf) = discover_rustyfiles_exe_readonly()
        && let Some(dir) = rf.parent()
    {
        push_unique_clean_candidate(&mut out, dir.join("data"));
    }
    if let Ok(roaming) = std::env::var("APPDATA") {
        push_unique_clean_candidate(&mut out, PathBuf::from(roaming.trim()).join("rustyfiles"));
    }
    if let Some(local) = known_local_app_data() {
        push_unique_clean_candidate(&mut out, local.join("rustyfiles"));
    }
    out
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
/// `rustwin-palette`, and `rustwind` tray menu via `hub-lang.txt` (preferring per-user).
pub fn is_ui_russian() -> bool {
    for p in user_lang_candidates() {
        if has_no_reparse_in_chain(&p)
            && let Ok(raw) = fs::read_to_string(&p)
        {
            let low = raw.trim().to_ascii_lowercase();
            if low == "en" || low == "en-us" {
                return false;
            }
            if low == "ru" || low == "ru-ru" {
                return true;
            }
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

    #[test]
    fn has_no_reparse_in_chain_fails_closed_on_io_errors() {
        // Non-existent clean path under temp_dir returns true (NotFound is allowed for to-be-created paths)
        let missing = std::env::temp_dir().join("rustwin_nonexistent_reparse_probe_98765");
        assert!(has_no_reparse_in_chain(&missing));
        // Invalid Windows path triggers an OS error != NotFound -> MUST fail closed (false)!
        assert!(!has_no_reparse_in_chain(Path::new(r"C:\bad?invalid*name\child")));
    }

    #[test]
    fn parse_shell_exe_extracts_host_flag_and_direct_paths() {
        assert_eq!(
            parse_shell_exe_from_cmdline(
                r#""C:\Program Files\RustyFiles\rustyfiles-shellguard.exe" --host "C:\Program Files\RustyFiles\rustyfiles.exe" --state-dir "C:\Data""#
            ),
            Some(PathBuf::from(r"C:\Program Files\RustyFiles\rustyfiles.exe"))
        );
        assert_eq!(
            parse_shell_exe_from_cmdline(
                r#"C:\Shell\rustyfiles-shellguard.exe --host="C:\Shell\rustyfiles.exe""#
            ),
            Some(PathBuf::from(r"C:\Shell\rustyfiles.exe"))
        );
        assert_eq!(
            parse_shell_exe_from_cmdline(r#""C:\Shell\rustyfiles.exe" --shell"#),
            Some(PathBuf::from(r"C:\Shell\rustyfiles.exe"))
        );
        assert_eq!(
            parse_shell_exe_from_cmdline(r"C:\Shell\rustyfiles.exe"),
            Some(PathBuf::from(r"C:\Shell\rustyfiles.exe"))
        );
        assert_eq!(parse_shell_exe_from_cmdline("   "), None);
        // UTF-8 safety check for `--host=` prefix check
        assert_eq!(
            parse_shell_exe_from_cmdline("кириллица.exe --flag"),
            Some(PathBuf::from("кириллица.exe"))
        );
    }

    #[test]
    fn data_dir_uses_rustwin_env_or_localappdata_not_rustyfiles_config_dir() {
        let pf = Path::new(r"C:\Program Files");
        let inst_pf = Path::new(r"C:\Program Files\RustWin");
        let inst_port = Path::new(r"D:\Portable\RustWin");
        let local = Path::new(r"C:\Users\User\AppData\Local\RustWin");

        // Explicit RUSTWIN_DATA_DIR wins for unprivileged callers
        assert_eq!(
            resolve_data_dir_inner(true, Some(r"D:\CustomRustWinData"), inst_pf, Some(pf), local),
            PathBuf::from(r"D:\CustomRustWinData")
        );
        // Program Files install redirects unprivileged data to %LOCALAPPDATA%\RustWin\data
        assert_eq!(
            resolve_data_dir_inner(true, None, inst_pf, Some(pf), local),
            PathBuf::from(r"C:\Users\User\AppData\Local\RustWin\data")
        );
        // Portable install keeps sibling data/
        assert_eq!(
            resolve_data_dir_inner(true, None, inst_port, Some(pf), local),
            PathBuf::from(r"D:\Portable\RustWin\data")
        );
        // Elevated callers ignore user env overrides deterministically
        assert_eq!(
            resolve_data_dir_inner(false, Some(r"D:\Untrusted"), inst_pf, Some(pf), local),
            PathBuf::from(r"C:\Program Files\RustWin\data")
        );
    }

    #[test]
    fn legacy_clipboard_migration_encrypts_to_dpapi_and_shreds_plaintext() {
        if !crate::nt_basis::is_confirmed_unprivileged() {
            return;
        }
        let base = std::env::temp_dir().join(format!(
            "rustwin-clip-mig-test-{}",
            std::process::id()
        ));
        let legacy_dir = base.join("legacy_shell_cfg");
        let target_dir = base.join("rustwin_data");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&legacy_dir).expect("create legacy dir");
        fs::create_dir_all(&target_dir).expect("create target dir");

        let legacy_tsv = crate::dpapi::clip_legacy_tsv_path(&legacy_dir);
        let sample = "1700000001\tnotepad.exe\tMigrated RustWin Clipboard Item\n";
        fs::write(&legacy_tsv, sample).expect("write legacy tsv");

        let count = migrate_legacy_clipboard_from_dir(&legacy_dir, &target_dir);
        assert_eq!(count, 1);
        assert!(!legacy_tsv.exists(), "legacy plaintext TSV must be shredded and removed");
        assert!(crate::dpapi::clip_dpapi_path(&target_dir).is_file());
        let decrypted = crate::dpapi::read_clip_history_raw(&target_dir).expect("read DPAPI");
        assert_eq!(decrypted, sample);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn per_user_data_dir_and_preference_candidates_dedup_and_order_cleanly() {
        let per_user = per_user_data_dir().expect("per_user_data_dir should resolve cleanly");
        assert!(per_user.ends_with(Path::new("RustWin").join("data")));
        assert!(has_no_reparse_in_chain(&per_user));

        let manifests = user_manifest_candidates();
        assert!(!manifests.is_empty());
        assert!(manifests.iter().all(|p| p.ends_with("rustwin-os.toml")));
        assert!(manifests.iter().all(|p| has_no_reparse_in_chain(p)));

        let langs = user_lang_candidates();
        assert!(!langs.is_empty());
        assert!(langs.iter().all(|p| p.ends_with("hub-lang.txt")));
        assert_eq!(langs[0], per_user.join("hub-lang.txt"));

        // Distinct Machine vs User directories keep explicit precedence order:
        // manifest -> [primary, per_user]; lang -> [per_user, primary].
        let base = std::env::temp_dir().join(format!("rustwin-pref-cand-{}", std::process::id()));
        let mach = base.join("machine_data");
        let usr = base.join("user_data");
        let m_cands = build_user_pref_candidates(&mach, Some(&usr), "rustwin-os.toml", false);
        assert_eq!(m_cands, vec![mach.join("rustwin-os.toml"), usr.join("rustwin-os.toml")]);

        let l_cands = build_user_pref_candidates(&mach, Some(&usr), "hub-lang.txt", true);
        assert_eq!(l_cands, vec![usr.join("hub-lang.txt"), mach.join("hub-lang.txt")]);

        // Case-insensitive deduplication when primary and per-user point to the same directory.
        let usr_upper = PathBuf::from(usr.to_string_lossy().to_ascii_uppercase());
        let deduped = build_user_pref_candidates(&usr, Some(&usr_upper), "rustwin-os.toml", false);
        assert_eq!(deduped.len(), 1);

        // UNC network paths are rejected fail-closed.
        let unc_cands = build_user_pref_candidates(
            Path::new(r"\\evil\share\data"),
            Some(&usr),
            "rustwin-os.toml",
            false,
        );
        assert_eq!(unc_cands, vec![usr.join("rustwin-os.toml")]);
    }

    #[test]
    fn registered_rustyfiles_exe_parser_accepts_local_and_rejects_hostile_commands() {
        assert_eq!(
            parse_registered_rustyfiles_exe(r#""C:\Apps\Rusty Files\rustyfiles.exe" "%1""#),
            Some(PathBuf::from(r"C:\Apps\Rusty Files\rustyfiles.exe"))
        );
        assert_eq!(
            parse_registered_rustyfiles_exe(
                r#"C:\Users\Alice\AppData\Local\rustyfiles\current\rustyfiles.exe %1"#
            ),
            Some(PathBuf::from(
                r"C:\Users\Alice\AppData\Local\rustyfiles\current\rustyfiles.exe"
            ))
        );
        // Hostile / non-RustyFiles inputs must all fail closed.
        for bad in [
            "",
            "   ",
            r#""C:\Windows\explorer.exe" "%1""#,
            r#""\\evil\share\rustyfiles.exe" "%1""#,
            r"rustyfiles.exe %1",
            r#""%LOCALAPPDATA%\rustyfiles\rustyfiles.exe" "%1""#,
            r#""C:\Apps\rustyfiles.exe.bat" "%1""#,
        ] {
            assert_eq!(
                parse_registered_rustyfiles_exe(bad),
                None,
                "must reject hostile/invalid command: {bad}"
            );
        }
    }
}
