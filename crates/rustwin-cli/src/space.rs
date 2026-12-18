//! Parallel multithreaded disk space analyzer and safe reversible user-cache cleaner.
//! Never traverses symlinks/junctions and checks each file's own mtime recursively before deleting.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use crate::sys::format_bytes;

#[derive(Debug, Clone)]
pub struct DirEntrySize {
    pub path: PathBuf,
    pub bytes: u64,
    pub files: u64,
}

fn walk_dir_sync(root: &Path, bytes: &AtomicU64, files: &AtomicU64) {
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for entry in rd.flatten() {
            let Ok(ft) = entry.file_type() else { continue };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                stack.push(entry.path());
            } else if ft.is_file()
                && let Ok(meta) = entry.metadata()
            {
                bytes.fetch_add(meta.len(), Ordering::Relaxed);
                files.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

/// Scans immediate children of `root` in parallel across CPU cores and returns sorted sizes.
pub fn scan_top_children(root: &Path) -> (Vec<DirEntrySize>, u64, u64) {
    let Ok(rd) = fs::read_dir(root) else {
        return (Vec::new(), 0, 0);
    };
    let mut direct_files = Vec::new();
    let mut subdirs = Vec::new();
    for entry in rd.flatten() {
        let Ok(ft) = entry.file_type() else { continue };
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            subdirs.push(entry.path());
        } else if ft.is_file()
            && let Ok(meta) = entry.metadata()
        {
            direct_files.push(DirEntrySize {
                path: entry.path(),
                bytes: meta.len(),
                files: 1,
            });
        }
    }

    let queue = Arc::new(Mutex::new(subdirs));
    let results = Arc::new(Mutex::new(direct_files));
    let workers = std::thread::available_parallelism().map_or(4, |n| n.get()).clamp(2, 16);

    std::thread::scope(|s| {
        for _ in 0..workers {
            let q = Arc::clone(&queue);
            let res = Arc::clone(&results);
            s.spawn(move || loop {
                let next = {
                    let mut guard = q.lock().unwrap();
                    guard.pop()
                };
                let Some(dir) = next else { break };
                let b = AtomicU64::new(0);
                let f = AtomicU64::new(0);
                walk_dir_sync(&dir, &b, &f);
                res.lock().unwrap().push(DirEntrySize {
                    path: dir,
                    bytes: b.load(Ordering::Relaxed),
                    files: f.load(Ordering::Relaxed),
                });
            });
        }
    });

    let mut items = Arc::try_unwrap(results).unwrap().into_inner().unwrap();
    items.sort_by_key(|a| std::cmp::Reverse(a.bytes));
    let total_bytes: u64 = items.iter().map(|i| i.bytes).sum();
    let total_files: u64 = items.iter().map(|i| i.files).sum();
    (items, total_bytes, total_files)
}

pub fn print_space_report(root: &Path, top_n: usize) {
    let t0 = Instant::now();
    let (items, total_bytes, total_files) = scan_top_children(root);
    let ms = t0.elapsed().as_millis();
    println!(
        "=== RustWin Space Analyzer: {} ({} in {} files, scanned in {} ms) ===",
        root.display(),
        format_bytes(total_bytes),
        total_files,
        ms
    );
    for item in items.into_iter().take(top_n) {
        let name = item.path.file_name().map_or_else(
            || item.path.display().to_string(),
            |n| n.to_string_lossy().into_owned(),
        );
        println!("{:>10}  {:>8} files  {name}", format_bytes(item.bytes), item.files);
    }
}

#[derive(Debug, Clone)]
pub struct CacheTarget {
    pub label: &'static str,
    pub path: PathBuf,
    pub min_age_hours: u64,
    pub safe_auto_clean: bool,
}

pub fn known_c_caches() -> Vec<CacheTarget> {
    let user = rustwin_vram::paths::user_profile_dir().to_string_lossy().into_owned();
    let local = std::env::var("LOCALAPPDATA").unwrap_or_else(|_| format!(r"{user}\AppData\Local"));
    let mut list = vec![
        CacheTarget {
            label: "User %TEMP% (>24h)",
            path: PathBuf::from(format!(r"{local}\Temp")),
            min_age_hours: 24,
            safe_auto_clean: true,
        },
        CacheTarget {
            label: "Windows CrashDumps",
            path: PathBuf::from(format!(r"{local}\CrashDumps")),
            min_age_hours: 0,
            safe_auto_clean: true,
        },
        CacheTarget {
            label: "Direct3D Shader Cache (D3DSCache)",
            path: PathBuf::from(format!(r"{local}\D3DSCache")),
            min_age_hours: 72,
            safe_auto_clean: true,
        },
        CacheTarget {
            label: "NVIDIA DXCache (>7d)",
            path: PathBuf::from(format!(r"{local}\NVIDIA\DXCache")),
            min_age_hours: 168,
            safe_auto_clean: true,
        },
        CacheTarget {
            label: "pip cache",
            path: PathBuf::from(format!(r"{local}\pip\cache")),
            min_age_hours: 0,
            safe_auto_clean: true,
        },
        CacheTarget {
            label: "uv cache",
            path: PathBuf::from(format!(r"{local}\uv\cache")),
            min_age_hours: 0,
            safe_auto_clean: false,
        },
        CacheTarget {
            label: "npm-cache",
            path: PathBuf::from(format!(r"{local}\npm-cache")),
            min_age_hours: 0,
            safe_auto_clean: true,
        },
        CacheTarget {
            label: "Cargo registry cache",
            path: PathBuf::from(format!(r"{user}\.cargo\registry\cache")),
            min_age_hours: 0,
            safe_auto_clean: false,
        },
        CacheTarget {
            label: "RustWin portable tmp (>1h)",
            path: rustwin_vram::paths::tmp_dir(),
            min_age_hours: 1,
            safe_auto_clean: true,
        },
    ];
    // Optional user-configured project `.gc\tmp` roots via `rustwin-os.toml` (`gc_roots = "path1;path2"`)
    if let Some(roots) = rustwin_vram::paths::read_os_config_value("gc_roots") {
        for r in roots.split(';').map(str::trim).filter(|s| !s.is_empty()) {
            let p = PathBuf::from(r);
            if p.is_dir() {
                list.push(CacheTarget {
                    label: "Configured .gc/tmp (>72h)",
                    path: p,
                    min_age_hours: 72,
                    safe_auto_clean: true,
                });
            }
        }
    }
    list.retain(|c| c.path.exists());
    list
}

/// Recursively audits or cleans files strictly older than `min_age`, never traversing
/// symlinks/junctions and only removing subdirectories once they are completely empty.
fn clean_dir_recursive(dir: &Path, now: SystemTime, min_age: Duration, apply: bool, is_root: bool) -> (u64, u64) {
    let Ok(root_meta) = fs::symlink_metadata(dir) else { return (0, 0) };
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return (0, 0);
    }

    let mut bytes = 0u64;
    let mut files = 0u64;
    let Ok(rd) = fs::read_dir(dir) else { return (0, 0) };
    for entry in rd.flatten() {
        let Ok(ft) = entry.file_type() else { continue };
        // Never follow symlinks or NTFS junctions!
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        if ft.is_dir() {
            let (sb, sf) = clean_dir_recursive(&path, now, min_age, apply, false);
            bytes += sb;
            files += sf;
            if apply {
                // Only succeeds if `path` is now completely empty (zero active nested files lost)
                let _ = fs::remove_dir(&path);
            }
        } else if ft.is_file() {
            let Ok(meta) = entry.metadata() else { continue };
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
                if fs::remove_file(&path).is_ok() {
                    bytes += sz;
                    files += 1;
                }
            } else {
                bytes += sz;
                files += 1;
            }
        }
    }
    let _ = is_root;
    (bytes, files)
}

pub fn run_clean_with_opts(apply: bool, quiet: bool) -> (u64, u64) {
    let mode = if apply { "APPLY" } else { "DRY-RUN (pass --apply to clean safe caches)" };
    if !quiet {
        println!("=== RustWin Safe Cache Audit [{mode}] ===");
    }
    let now = SystemTime::now();
    let targets = known_c_caches();
    let mut total_safe_bytes = 0u64;
    let mut total_safe_files = 0u64;
    let mut total_info_bytes = 0u64;
    for t in &targets {
        let age = Duration::from_secs(t.min_age_hours.saturating_mul(3600));
        let do_apply = apply && t.safe_auto_clean;
        let (bytes, files) = clean_dir_recursive(&t.path, now, age, do_apply, true);
        let tag = if t.safe_auto_clean {
            total_safe_bytes += bytes;
            total_safe_files += files;
            if apply { "CLEANED" } else { "SAFE   " }
        } else {
            total_info_bytes += bytes;
            "INFO   "
        };
        if !quiet {
            println!(
                "[{tag}] {:>10} ({:>6} files)  {:<36}  {}",
                format_bytes(bytes),
                files,
                t.label,
                t.path.display()
            );
        }
    }
    if apply {
        let ts = now
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let p = rustwin_vram::paths::data_dir().join("last-clean.tsv");
        let tmp = p.with_extension(format!("{}.tmp", std::process::id()));
        if fs::write(&tmp, format!("{ts}\t{total_safe_bytes}\t{total_safe_files}\n")).is_ok()
            && fs::rename(&tmp, &p).is_err()
        {
            let _ = fs::remove_file(&tmp);
        }
    }
    if !quiet {
        println!(
            "\nSummary: {} {} ({total_safe_files} files) | {} informational (kept untouched)",
            if apply { "Freed" } else { "Reclaimable (safe)" },
            format_bytes(total_safe_bytes),
            format_bytes(total_info_bytes)
        );
    }
    (total_safe_bytes, total_safe_files)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scans_temp_directory_accurately() {
        let base = std::env::temp_dir().join(format!("rustwin-space-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("a")).unwrap();
        fs::create_dir_all(base.join("b")).unwrap();
        fs::write(base.join("a/one.bin"), vec![1u8; 4096]).unwrap();
        fs::write(base.join("b/two.bin"), vec![2u8; 1024]).unwrap();

        let (items, total_b, total_f) = scan_top_children(&base);
        assert_eq!(total_b, 5120);
        assert_eq!(total_f, 2);
        assert_eq!(items[0].bytes, 4096);
        assert_eq!(items[1].bytes, 1024);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn recursive_cleaner_preserves_recent_nested_files() {
        let base = std::env::temp_dir().join(format!("rustwin-clean-age-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("app/sub")).unwrap();
        fs::write(base.join("app/sub/active.db"), b"fresh").unwrap();

        // Require age >= 24h: freshly created nested file must NOT be removed
        let (bytes, files) = clean_dir_recursive(&base, SystemTime::now(), Duration::from_secs(86400), true, true);
        assert_eq!(bytes, 0);
        assert_eq!(files, 0);
        assert!(base.join("app/sub/active.db").exists());

        let _ = fs::remove_dir_all(&base);
    }
}
