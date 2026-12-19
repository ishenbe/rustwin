//! Parallel multithreaded disk space analyzer and safe reversible user-cache cleaner.
//! Never traverses symlinks/junctions and checks each file's own mtime recursively before deleting.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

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

pub fn run_clean_with_opts(apply: bool, quiet: bool) -> (u64, u64) {
    let mode = if apply {
        "APPLY"
    } else {
        "DRY-RUN (pass --apply to clean safe caches)"
    };
    if !quiet {
        println!("=== RustWin Safe Cache Audit [{mode}] ===");
    }
    let categories = rustwin_vram::space_clean::scan_cache_categories();
    let safe_ids: Vec<&'static str> = categories
        .iter()
        .filter(|c| c.safe_auto_clean)
        .map(|c| c.id)
        .collect();
    let mut total_safe_bytes = 0u64;
    let mut total_safe_files = 0u64;
    let mut total_info_bytes = 0u64;

    if apply {
        let summary = rustwin_vram::space_clean::clean_selected_categories(&safe_ids, true);
        total_safe_bytes = summary.reclaimed_bytes;
        total_safe_files = summary.deleted_files;
        for c in &categories {
            if !c.safe_auto_clean {
                total_info_bytes = total_info_bytes.saturating_add(c.bytes);
            }
            if !quiet {
                let tag = if c.safe_auto_clean { "CLEANED" } else { "OPT-IN " };
                println!(
                    "[{tag}] {:>10} ({:>6} files)  {:<42}  id={}",
                    format_bytes(c.bytes),
                    c.files,
                    c.label_en,
                    c.id
                );
            }
        }
        if !quiet {
            println!(
                "\nSummary: Freed {} ({total_safe_files} files, {} locked skipped) | {} opt-in (kept untouched)",
                format_bytes(total_safe_bytes),
                summary.skipped_locked,
                format_bytes(total_info_bytes)
            );
        }
    } else {
        for c in &categories {
            let tag = if c.safe_auto_clean {
                total_safe_bytes = total_safe_bytes.saturating_add(c.bytes);
                total_safe_files = total_safe_files.saturating_add(c.files);
                "SAFE   "
            } else {
                total_info_bytes = total_info_bytes.saturating_add(c.bytes);
                "OPT-IN "
            };
            if !quiet {
                println!(
                    "[{tag}] {:>10} ({:>6} files)  {:<42}  id={}",
                    format_bytes(c.bytes),
                    c.files,
                    c.label_en,
                    c.id
                );
            }
        }
        if !quiet {
            println!(
                "\nSummary: Reclaimable (safe) {} ({total_safe_files} files) | {} opt-in (kept untouched)",
                format_bytes(total_safe_bytes),
                format_bytes(total_info_bytes)
            );
        }
    }
    (total_safe_bytes, total_safe_files)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, SystemTime};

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
        let (bytes, files, _locked) = rustwin_vram::space_clean::scan_or_clean_dir_safe(
            &base,
            SystemTime::now(),
            Duration::from_secs(86400),
            true,
        );
        assert_eq!(bytes, 0);
        assert_eq!(files, 0);
        assert!(base.join("app/sub/active.db").exists());

        let _ = fs::remove_dir_all(&base);
    }
}
