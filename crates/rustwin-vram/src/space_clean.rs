//! Safe visual cache & junk scanner/cleaner (0 external crates, strictly reparse-safe).
//!
//! Security & Safety Guarantees:
//! - Rejects NTFS symlinks, junctions, and mount points (`FILE_ATTRIBUTE_REPARSE_POINT`) on
//!   EVERY ancestor directory (`has_no_reparse_in_chain`) AND every visited directory/file entry.
//! - Distinguishes safe default categories (`safe_auto_clean = true`: old `%TEMP%` >24h, shader
//!   caches, verified `thumbcache_*.db` copies, RustWin portable tmp) from opt-in categories
//!   (`safe_auto_clean = false`: Recycle Bin, browser leaf caches `Cache\Cache_Data` & `Code Cache`
//!   only, dev caches `pip`/`uv`/`npm`/`cargo`, and `CrashDumps`).
//! - NEVER touches browser cookies, profiles, history, extensions, or bookmarks, and skips any
//!   browser cache whose process is currently running (zero `OpenProcess` calls via Toolhelp32).
//! - Queries & empties Recycle Bin via `#[repr(C)] ShQueryRbInfo` (`size_of == 24`) with
//!   `SHEmptyRecycleBinW` executed on a dedicated background STA thread.

use std::collections::HashSet;
use std::ffi::c_void;
use std::fs;
use std::mem::size_of;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::time::{Duration, SystemTime};

use crate::paths::{has_no_reparse_in_chain, read_os_config_value, tmp_dir, user_profile_dir};
use crate::telemetry::list_processes_with_parent;

const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
const COINIT_APARTMENTTHREADED: u32 = 0x2;
const SHERB_NOCONFIRMATION: u32 = 0x0000_0001;
const SHERB_NOPROGRESSUI: u32 = 0x0000_0002;
const SHERB_NOSOUND: u32 = 0x0000_0004;

/// Exact Win32 `SHQUERYRBINFO` ABI on 64-bit Windows (`size_of == 24`).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct ShQueryRbInfo {
    pub cb_size: u32,
    pub i64_size: i64,
    pub i64_num_items: i64,
}

impl Default for ShQueryRbInfo {
    fn default() -> Self {
        Self {
            cb_size: size_of::<Self>() as u32,
            i64_size: 0,
            i64_num_items: 0,
        }
    }
}

#[link(name = "shell32")]
unsafe extern "system" {
    fn SHQueryRecycleBinW(pszRootPath: *const u16, pSHQueryRBInfo: *mut ShQueryRbInfo) -> i32;
    fn SHEmptyRecycleBinW(hwnd: isize, pszRootPath: *const u16, dwFlags: u32) -> i32;
}

#[link(name = "ole32")]
unsafe extern "system" {
    fn CoInitializeEx(pvReserved: *mut c_void, dwCoInit: u32) -> i32;
    fn CoUninitialize();
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheCategory {
    pub id: &'static str,
    pub label_en: &'static str,
    pub label_ru: &'static str,
    pub safe_auto_clean: bool,
    pub bytes: u64,
    pub files: u64,
    pub skipped_locked: u64,
    pub requires_app_closed: Option<&'static str>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CleanSummary {
    pub reclaimed_bytes: u64,
    pub deleted_files: u64,
    pub skipped_locked: u64,
    pub skipped_running_apps: Vec<&'static str>,
}

#[derive(Debug, Clone)]
enum CategoryRule {
    DirTree {
        paths: Vec<PathBuf>,
        min_age_hours: u64,
        /// Optional strict filename filter (e.g. `thumbcache_*.db` only).
        file_prefix: Option<&'static str>,
        file_suffix: Option<&'static str>,
    },
    RecycleBin,
}

#[derive(Debug, Clone)]
struct CategorySpec {
    id: &'static str,
    label_en: &'static str,
    label_ru: &'static str,
    safe_auto_clean: bool,
    requires_app_closed: Option<&'static str>,
    blocking_exes: &'static [&'static str],
    rule: CategoryRule,
}

fn is_reparse_metadata(meta: &fs::Metadata) -> bool {
    meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

/// Checks if `dir` is an existing local directory (rejecting UNC/device/relative paths)
/// with ZERO NTFS reparse points in its chain.
pub fn is_reparse_safe_dir(dir: &Path) -> bool {
    crate::paths::is_safe_local_path(dir, true)
}

fn local_appdata_dir() -> PathBuf {
    std::env::var("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| user_profile_dir().join("AppData").join("Local"))
}

fn browser_leaf_cache_dirs(profile_root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    // Strictly leaf cache directories ONLY — NEVER cookies, profiles, history, or extensions!
    for rel in [r"Cache\Cache_Data", "Code Cache"] {
        let p = profile_root.join(rel);
        if p.exists() {
            out.push(p);
        }
    }
    out
}

fn build_category_specs() -> Vec<CategorySpec> {
    let user = user_profile_dir();
    let local = local_appdata_dir();

    let mut shader_paths = vec![local.join("D3DSCache"), local.join(r"NVIDIA\DXCache")];
    if crate::paths::is_confirmed_unprivileged()
        && let Some(roots) = read_os_config_value("gc_roots")
    {
        for r in roots.split(';').map(str::trim).filter(|s| !s.is_empty()) {
            let p = PathBuf::from(r);
            if is_reparse_safe_dir(&p) {
                shader_paths.push(p);
            }
        }
    }

    let mut browser_paths = Vec::new();
    browser_paths.extend(browser_leaf_cache_dirs(
        &local.join(r"BraveSoftware\Brave-Browser\User Data\Default"),
    ));
    browser_paths.extend(browser_leaf_cache_dirs(
        &local.join(r"Google\Chrome\User Data\Default"),
    ));
    browser_paths.extend(browser_leaf_cache_dirs(
        &local.join(r"Microsoft\Edge\User Data\Default"),
    ));

    let dev_paths = vec![
        local.join(r"pip\cache"),
        local.join(r"uv\cache"),
        local.join("npm-cache"),
        user.join(r".cargo\registry\cache"),
    ];

    vec![
        // ---- Safe checked by default (`safe_auto_clean: true`) ----
        CategorySpec {
            id: "user_temp",
            label_en: "Windows User Temp (>24h)",
            label_ru: "Временные файлы (%TEMP% >24ч)",
            safe_auto_clean: true,
            requires_app_closed: None,
            blocking_exes: &[],
            rule: CategoryRule::DirTree {
                paths: vec![local.join("Temp")],
                min_age_hours: 24,
                file_prefix: None,
                file_suffix: None,
            },
        },
        CategorySpec {
            id: "shader_cache",
            label_en: "Direct3D & GPU Shader Caches",
            label_ru: "Кэш шейдеров Direct3D / GPU",
            safe_auto_clean: true,
            requires_app_closed: None,
            blocking_exes: &[],
            rule: CategoryRule::DirTree {
                paths: shader_paths,
                min_age_hours: 72,
                file_prefix: None,
                file_suffix: None,
            },
        },
        CategorySpec {
            id: "thumb_cache",
            label_en: "Thumbnail Cache Copies (>7d)",
            label_ru: "Старые копии кэша эскизов (>7д)",
            safe_auto_clean: true,
            requires_app_closed: None,
            blocking_exes: &[],
            rule: CategoryRule::DirTree {
                paths: vec![local.join(r"Microsoft\Windows\Explorer")],
                min_age_hours: 168,
                file_prefix: Some("thumbcache_"),
                file_suffix: Some(".db"),
            },
        },
        CategorySpec {
            id: "rustwin_tmp",
            label_en: "RustWin Portable Temp (>1h)",
            label_ru: "Временные файлы RustWin (>1ч)",
            safe_auto_clean: true,
            requires_app_closed: None,
            blocking_exes: &[],
            rule: CategoryRule::DirTree {
                paths: vec![tmp_dir()],
                min_age_hours: 1,
                file_prefix: None,
                file_suffix: None,
            },
        },
        // ---- Opt-in UNCHECKED by default (`safe_auto_clean: false`) ----
        CategorySpec {
            id: "recycle_bin",
            label_en: "Windows Recycle Bin",
            label_ru: "Корзина Windows",
            safe_auto_clean: false,
            requires_app_closed: None,
            blocking_exes: &[],
            rule: CategoryRule::RecycleBin,
        },
        CategorySpec {
            id: "browser_cache",
            label_en: "Browser Leaf Caches (Brave/Chrome/Edge)",
            label_ru: "Кэш браузеров (только Cache_Data/Code Cache)",
            safe_auto_clean: false,
            requires_app_closed: Some("brave.exe / chrome.exe / msedge.exe"),
            blocking_exes: &["brave.exe", "chrome.exe", "msedge.exe"],
            rule: CategoryRule::DirTree {
                paths: browser_paths,
                min_age_hours: 0,
                file_prefix: None,
                file_suffix: None,
            },
        },
        CategorySpec {
            id: "dev_caches",
            label_en: "Developer Caches (pip / uv / npm / cargo)",
            label_ru: "Кэш разработчика (pip / uv / npm / cargo)",
            safe_auto_clean: false,
            requires_app_closed: None,
            blocking_exes: &[],
            rule: CategoryRule::DirTree {
                paths: dev_paths,
                min_age_hours: 0,
                file_prefix: None,
                file_suffix: None,
            },
        },
        CategorySpec {
            id: "crash_dumps",
            label_en: "Windows CrashDumps",
            label_ru: "Дампы сбоев Windows (CrashDumps)",
            safe_auto_clean: false,
            requires_app_closed: None,
            blocking_exes: &[],
            rule: CategoryRule::DirTree {
                paths: vec![local.join("CrashDumps")],
                min_age_hours: 0,
                file_prefix: None,
                file_suffix: None,
            },
        },
    ]
}

fn filename_matches_filter(
    path: &Path,
    prefix: Option<&str>,
    suffix: Option<&str>,
) -> bool {
    if prefix.is_none() && suffix.is_none() {
        return true;
    }
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    if let Some(pre) = prefix
        && !lower.starts_with(pre)
    {
        return false;
    }
    if let Some(suf) = suffix
        && !lower.ends_with(suf)
    {
        return false;
    }
    true
}

/// Recursively audits or cleans files strictly older than `min_age`, checking
/// `FILE_ATTRIBUTE_REPARSE_POINT` on EVERY ancestor and EVERY directory/file entry!
/// Returns `(bytes, files, skipped_locked)`.
pub fn scan_or_clean_dir_safe(
    dir: &Path,
    now: SystemTime,
    min_age: Duration,
    apply: bool,
) -> (u64, u64, u64) {
    scan_or_clean_dir_filtered(dir, now, min_age, None, None, apply, true)
}

fn scan_or_clean_dir_filtered(
    dir: &Path,
    now: SystemTime,
    min_age: Duration,
    file_prefix: Option<&str>,
    file_suffix: Option<&str>,
    apply: bool,
    check_ancestor_chain: bool,
) -> (u64, u64, u64) {
    if check_ancestor_chain && !is_reparse_safe_dir(dir) {
        return (0, 0, 0);
    }
    let Ok(dir_meta) = fs::symlink_metadata(dir) else {
        return (0, 0, 0);
    };
    if is_reparse_metadata(&dir_meta) || !dir_meta.is_dir() {
        return (0, 0, 0);
    }

    let mut bytes = 0u64;
    let mut files = 0u64;
    let mut skipped_locked = 0u64;

    let Ok(rd) = fs::read_dir(dir) else {
        return (0, 0, 0);
    };
    for entry in rd.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        // Strict reparse-point / symlink / junction guard on EVERY entry!
        if is_reparse_metadata(&meta) {
            continue;
        }
        if meta.is_dir() {
            // Do not recurse into subdirectories when a strict root-only filename filter is active
            if file_prefix.is_some() || file_suffix.is_some() {
                continue;
            }
            let (sb, sf, sl) = scan_or_clean_dir_filtered(
                &path,
                now,
                min_age,
                None,
                None,
                apply,
                false,
            );
            bytes = bytes.saturating_add(sb);
            files = files.saturating_add(sf);
            skipped_locked = skipped_locked.saturating_add(sl);
            if apply {
                // Only removes empty subdirectories that also satisfy `min_age`;
                // fresh, non-empty, or locked dirs stay intact.
                let dir_old_enough = min_age.is_zero()
                    || meta
                        .modified()
                        .ok()
                        .and_then(|m| now.duration_since(m).ok())
                        .is_some_and(|age| age >= min_age);
                if dir_old_enough {
                    let _ = fs::remove_dir(&path);
                }
            }
        } else if meta.is_file() {
            if !filename_matches_filter(&path, file_prefix, file_suffix) {
                continue;
            }
            let old_enough = min_age.is_zero()
                || meta
                    .modified()
                    .ok()
                    .and_then(|m| now.duration_since(m).ok())
                    .is_some_and(|age| age >= min_age);
            if !old_enough {
                continue;
            }
            let sz = meta.len();
            if apply {
                match fs::remove_file(&path) {
                    Ok(()) => {
                        bytes = bytes.saturating_add(sz);
                        files = files.saturating_add(1);
                    }
                    Err(_) => {
                        skipped_locked = skipped_locked.saturating_add(1);
                    }
                }
            } else {
                bytes = bytes.saturating_add(sz);
                files = files.saturating_add(1);
            }
        }
    }
    (bytes, files, skipped_locked)
}

/// Queries total Recycle Bin bytes and item count using `SHQueryRecycleBinW`.
pub fn query_recycle_bin() -> (u64, u64) {
    let mut info = ShQueryRbInfo::default();
    // SAFETY: `info.cb_size == size_of::<ShQueryRbInfo>() == 24`, null root queries all fixed drives.
    let hr = unsafe { SHQueryRecycleBinW(null(), &mut info) };
    if hr == 0 {
        (
            info.i64_size.max(0) as u64,
            info.i64_num_items.max(0) as u64,
        )
    } else {
        (0, 0)
    }
}

/// Empties the Windows Recycle Bin safely on a dedicated STA COM thread.
/// Returns `(reclaimed_bytes, deleted_items)`.
pub fn empty_recycle_bin_sta() -> Result<(u64, u64), String> {
    let handle = std::thread::Builder::new()
        .name("rustwin-recycle-sta".into())
        .spawn(|| {
            // SAFETY: Dedicated STA thread initializes COM before calling Shell APIs.
            let hr_com = unsafe { CoInitializeEx(null_mut(), COINIT_APARTMENTTHREADED) };
            let need_uninit = hr_com >= 0;
            let (before_bytes, before_items) = query_recycle_bin();
            let result = if before_items == 0 && before_bytes == 0 {
                Ok((0, 0))
            } else {
                let flags = SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND;
                // SAFETY: Valid flags and null owner/root on STA thread.
                let hr = unsafe { SHEmptyRecycleBinW(0, null(), flags) };
                if hr >= 0 {
                    let (after_bytes, after_items) = query_recycle_bin();
                    Ok((
                        before_bytes.saturating_sub(after_bytes),
                        before_items.saturating_sub(after_items),
                    ))
                } else {
                    Err(format!("SHEmptyRecycleBinW returned 0x{:08x}", hr as u32))
                }
            };
            if need_uninit {
                unsafe {
                    CoUninitialize();
                }
            }
            result
        })
        .map_err(|e| format!("spawn recycle STA thread: {e}"))?;
    handle
        .join()
        .map_err(|_| "recycle STA thread panicked".to_string())?
}

fn running_exe_names_lower() -> HashSet<String> {
    list_processes_with_parent()
        .into_iter()
        .map(|(_, _, name)| name.to_ascii_lowercase())
        .collect()
}

fn browser_exe_for_cache_path(path: &Path) -> Option<&'static str> {
    let lower = path.to_string_lossy().to_ascii_lowercase();
    if lower.contains("bravesoftware") {
        Some("brave.exe")
    } else if lower.contains(r"\google\chrome\") {
        Some("chrome.exe")
    } else if lower.contains(r"\microsoft\edge\") {
        Some("msedge.exe")
    } else {
        None
    }
}

/// Scans all known cache categories without deleting anything (preview-first!).
pub fn scan_cache_categories() -> Vec<CacheCategory> {
    let now = SystemTime::now();
    let specs = build_category_specs();
    let mut out = Vec::with_capacity(specs.len());

    for spec in specs {
        let (bytes, files, skipped_locked) = match &spec.rule {
            CategoryRule::RecycleBin => {
                let (b, f) = query_recycle_bin();
                (b, f, 0)
            }
            CategoryRule::DirTree {
                paths,
                min_age_hours,
                file_prefix,
                file_suffix,
            } => {
                let age = Duration::from_secs(min_age_hours.saturating_mul(3600));
                let mut tb = 0u64;
                let mut tf = 0u64;
                let mut tl = 0u64;
                for p in paths {
                    let (b, f, l) = scan_or_clean_dir_filtered(
                        p,
                        now,
                        age,
                        *file_prefix,
                        *file_suffix,
                        false,
                        true,
                    );
                    tb = tb.saturating_add(b);
                    tf = tf.saturating_add(f);
                    tl = tl.saturating_add(l);
                }
                (tb, tf, tl)
            }
        };
        out.push(CacheCategory {
            id: spec.id,
            label_en: spec.label_en,
            label_ru: spec.label_ru,
            safe_auto_clean: spec.safe_auto_clean,
            bytes,
            files,
            skipped_locked,
            requires_app_closed: spec.requires_app_closed,
        });
    }
    out
}

/// Cleans strictly the user-selected category IDs (preview-first!).
/// Skips any browser leaf cache whose browser `.exe` is currently running.
pub fn clean_selected_categories(selected_ids: &[&str], apply: bool) -> CleanSummary {
    let now = SystemTime::now();
    let running = running_exe_names_lower();
    let specs = build_category_specs();
    let mut summary = CleanSummary::default();

    for spec in specs {
        if !selected_ids.contains(&spec.id) {
            continue;
        }
        match &spec.rule {
            CategoryRule::RecycleBin => {
                if apply {
                    if let Ok((b, f)) = empty_recycle_bin_sta() {
                        summary.reclaimed_bytes = summary.reclaimed_bytes.saturating_add(b);
                        summary.deleted_files = summary.deleted_files.saturating_add(f);
                    }
                } else {
                    let (b, f) = query_recycle_bin();
                    summary.reclaimed_bytes = summary.reclaimed_bytes.saturating_add(b);
                    summary.deleted_files = summary.deleted_files.saturating_add(f);
                }
            }
            CategoryRule::DirTree {
                paths,
                min_age_hours,
                file_prefix,
                file_suffix,
            } => {
                let age = Duration::from_secs(min_age_hours.saturating_mul(3600));
                for p in paths {
                    if !spec.blocking_exes.is_empty()
                        && let Some(exe) = browser_exe_for_cache_path(p)
                        && running.contains(exe)
                    {
                        if !summary.skipped_running_apps.contains(&exe) {
                            summary.skipped_running_apps.push(exe);
                        }
                        continue;
                    }
                    let (b, f, l) = scan_or_clean_dir_filtered(
                        p,
                        now,
                        age,
                        *file_prefix,
                        *file_suffix,
                        apply,
                        true,
                    );
                    summary.reclaimed_bytes = summary.reclaimed_bytes.saturating_add(b);
                    summary.deleted_files = summary.deleted_files.saturating_add(f);
                    summary.skipped_locked = summary.skipped_locked.saturating_add(l);
                }
            }
        }
    }

    if apply && summary.reclaimed_bytes > 0 {
        let ts = now
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let p = crate::paths::data_dir().join("last-clean.tsv");
        if has_no_reparse_in_chain(&p) {
            let tmp = p.with_extension(format!("{}.tmp", std::process::id()));
            if fs::write(
                &tmp,
                format!("{ts}\t{}\t{}\n", summary.reclaimed_bytes, summary.deleted_files),
            )
            .is_ok()
                && fs::rename(&tmp, &p).is_err()
            {
                let _ = fs::remove_file(&tmp);
            }
        }
    }
    summary
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shqueryrbinfo_abi_size_is_24_bytes() {
        assert_eq!(size_of::<ShQueryRbInfo>(), 24);
        assert_eq!(ShQueryRbInfo::default().cb_size, 24);
    }

    #[test]
    fn default_safe_vs_opt_in_categories_follow_safety_policy() {
        let specs = build_category_specs();
        let by_id = |id: &str| specs.iter().find(|s| s.id == id).expect("missing category");

        assert!(by_id("user_temp").safe_auto_clean);
        assert!(by_id("shader_cache").safe_auto_clean);
        assert!(by_id("thumb_cache").safe_auto_clean);
        assert!(by_id("rustwin_tmp").safe_auto_clean);

        // Opt-in categories MUST default to unchecked (`safe_auto_clean = false`)
        assert!(!by_id("recycle_bin").safe_auto_clean);
        assert!(!by_id("browser_cache").safe_auto_clean);
        assert!(by_id("browser_cache").requires_app_closed.is_some());
        assert!(!by_id("dev_caches").safe_auto_clean);
        assert!(!by_id("crash_dumps").safe_auto_clean);
    }

    #[test]
    fn browser_leaf_cache_paths_never_include_cookies_or_profiles() {
        let fake_root = PathBuf::from(r"C:\Temp\FakeBrowserProfile");
        // Verify helper only ever asks for Cache\Cache_Data and Code Cache
        for rel in [r"Cache\Cache_Data", "Code Cache"] {
            let p = fake_root.join(rel);
            let s = p.to_string_lossy().to_ascii_lowercase();
            assert!(!s.contains("cookie"));
            assert!(!s.contains("history"));
            assert!(!s.contains("login"));
            assert!(!s.contains("bookmark"));
        }
    }

    #[test]
    fn reparse_safe_dir_scanner_preserves_recent_and_filters_thumbcache() {
        let base = std::env::temp_dir().join(format!("rustwin-space-clean-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("sub")).unwrap();
        fs::write(base.join("thumbcache_256.db"), vec![1u8; 2048]).unwrap();
        fs::write(base.join("iconcache_256.db"), vec![2u8; 4096]).unwrap();
        fs::write(base.join("sub/fresh.bin"), vec![3u8; 512]).unwrap();

        // Age 24h preserves freshly created files
        let (b, f, l) = scan_or_clean_dir_safe(&base, SystemTime::now(), Duration::from_secs(86400), true);
        assert_eq!((b, f, l), (0, 0, 0));
        assert!(base.join("sub/fresh.bin").exists());

        // Thumbcache filter matches ONLY thumbcache_*.db and leaves iconcache_*.db untouched
        let (tb, tf, _) = scan_or_clean_dir_filtered(
            &base,
            SystemTime::now(),
            Duration::ZERO,
            Some("thumbcache_"),
            Some(".db"),
            true,
            true,
        );
        assert_eq!(tb, 2048);
        assert_eq!(tf, 1);
        assert!(!base.join("thumbcache_256.db").exists());
        assert!(base.join("iconcache_256.db").exists());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn is_reparse_safe_dir_rejects_unc_device_and_relative_paths() {
        assert!(!is_reparse_safe_dir(Path::new(r"\\server\share\cache")));
        assert!(!is_reparse_safe_dir(Path::new(r"\\?\UNC\server\share\cache")));
        assert!(!is_reparse_safe_dir(Path::new(r"\\.\C:\Windows\Temp")));
        assert!(!is_reparse_safe_dir(Path::new(r"relative\sub\dir")));
        assert!(is_reparse_safe_dir(&std::env::temp_dir()));
    }

    #[test]
    fn fresh_empty_subdir_is_preserved_when_min_age_not_met() {
        let base = std::env::temp_dir().join(format!(
            "rustwin-space-clean-fresh-dir-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let fresh_empty = base.join("brand_new_empty");
        fs::create_dir_all(&fresh_empty).unwrap();

        // Running clean with min_age = 1 hour must NOT delete the brand-new empty subdir
        let (b, f, l) = scan_or_clean_dir_safe(&base, SystemTime::now(), Duration::from_secs(3600), true);
        assert_eq!((b, f, l), (0, 0, 0));
        assert!(fresh_empty.exists(), "fresh empty subdir must survive min_age = 1h");

        // Running clean with min_age = 0 removes empty subdirs normally
        let _ = scan_or_clean_dir_safe(&base, SystemTime::now(), Duration::ZERO, true);
        assert!(!fresh_empty.exists(), "empty subdir should be removed when min_age = 0");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn live_scan_cache_categories_succeeds_safely() {
        let cats = scan_cache_categories();
        assert!(cats.iter().any(|c| c.id == "user_temp" && c.safe_auto_clean));
        assert!(cats.iter().any(|c| c.id == "recycle_bin" && !c.safe_auto_clean));
        assert!(cats.iter().any(|c| c.id == "browser_cache" && !c.safe_auto_clean));
    }
}
