//! One-file export and import of the portable RustWin settings.
//!
//! Only the allowlisted preference files travel. Journals, rollback snapshots and DPAPI data are
//! tied to one machine and are never included.

use std::fs;
use std::path::{Path, PathBuf};

/// Import order matters: `hub-theme.txt` is written after `display-comfort.toml`.
pub const PORTABLE_FILES: [&str; 5] = [
    "rustwin-os.toml",
    "display-comfort.toml",
    "hub-theme.txt",
    "hub-lang.txt",
    "notify-policy.tsv",
];

const HEADER: &str = "# rustwin-settings/1\n";
const MAX_FILE: usize = 64 * 1024;
const MAX_BUNDLE: usize = 512 * 1024;

pub fn encode(files: &[(&str, String)]) -> String {
    let mut out = String::from(HEADER);
    for (name, body) in files {
        out.push_str(&format!("[file {name} {}]\n{body}\n", body.len()));
    }
    out
}

/// Parses a bundle, rejecting anything outside the allowlist, duplicates and truncation.
pub fn decode(raw: &str) -> Result<Vec<(&'static str, String)>, String> {
    if raw.len() > MAX_BUNDLE {
        return Err("settings file is too large".into());
    }
    // An editor or mail client may have added a BOM or CRLF; bodies are exported with LF.
    let normalized = raw.trim_start_matches('\u{feff}').replace("\r\n", "\n");
    let mut rest = normalized
        .strip_prefix(HEADER)
        .ok_or("not a RustWin settings file")?;
    let mut out: Vec<(&'static str, String)> = Vec::new();
    while !rest.is_empty() {
        let (head, tail) = rest.split_once('\n').ok_or("truncated settings file")?;
        let (name, len) = head
            .strip_prefix("[file ")
            .and_then(|h| h.strip_suffix(']'))
            .and_then(|h| h.split_once(' '))
            .ok_or("damaged settings file")?;
        let name = PORTABLE_FILES
            .iter()
            .find(|known| **known == name)
            .ok_or_else(|| format!("unknown entry '{name}'"))?;
        if out.iter().any(|(seen, _)| seen == name) {
            return Err(format!("duplicate entry '{name}'"));
        }
        let len: usize = len.parse().map_err(|_| "damaged settings file")?;
        if len > MAX_FILE {
            return Err(format!("entry '{name}' is too large"));
        }
        let body = tail.get(..len).ok_or("truncated settings file")?;
        rest = tail[len..]
            .strip_prefix('\n')
            .ok_or("truncated settings file")?;
        out.push((name, body.to_string()));
    }
    if out.is_empty() {
        return Err("settings file has no entries".into());
    }
    Ok(out)
}

/// Writes `file` with every portable setting found, taking the first directory that has it.
/// Returns the number of files exported.
pub fn export_from(dirs: &[PathBuf], file: &Path) -> Result<usize, String> {
    let mut found: Vec<(&str, String)> = Vec::new();
    for name in PORTABLE_FILES {
        // The first copy is the live one; never silently fall back to an older one.
        let Some(path) = dirs.iter().map(|d| d.join(name)).find(|p| p.is_file()) else {
            continue;
        };
        let body = fs::read_to_string(&path)
            .map_err(|e| format!("read {}: {e}", path.display()))?
            .replace("\r\n", "\n");
        if body.len() > MAX_FILE {
            return Err(format!("{} is too large to export", path.display()));
        }
        found.push((name, body));
    }
    if found.is_empty() {
        return Err("no settings to export yet".into());
    }
    fs::write(file, encode(&found)).map_err(|e| format!("write {}: {e}", file.display()))?;
    Ok(found.len())
}

/// Replaces the settings in `dir` with those from `file`. Nothing is written unless the whole
/// file parses.
pub fn import_into(dir: &Path, file: &Path) -> Result<usize, String> {
    let len = fs::metadata(file)
        .map_err(|e| format!("open {}: {e}", file.display()))?
        .len();
    if len > MAX_BUNDLE as u64 {
        return Err("settings file is too large".into());
    }
    let raw = fs::read_to_string(file).map_err(|e| format!("read {}: {e}", file.display()))?;
    let entries = decode(&raw)?;
    fs::create_dir_all(dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
    let tmp = |name: &str| dir.join(format!("{name}.{}.tmp", std::process::id()));
    let cleanup = || {
        for (name, _) in &entries {
            let _ = fs::remove_file(tmp(name));
        }
    };
    // Stage everything first, so a full disk cannot leave half of the settings replaced.
    for (name, body) in &entries {
        if let Err(e) = fs::write(tmp(name), body) {
            cleanup();
            return Err(format!("write {name}: {e}"));
        }
    }
    // Kept in memory so a locked file part-way through can be rolled back.
    let mut previous: Vec<Option<Vec<u8>>> = Vec::with_capacity(entries.len());
    for (name, _) in &entries {
        match fs::read(dir.join(name)) {
            Ok(bytes) => previous.push(Some(bytes)),
            // A folder of that name holds nothing to lose; replacing it fails below.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound || dir.join(name).is_dir() => {
                previous.push(None);
            }
            // Without a copy there is no way back, so change nothing.
            Err(e) => {
                cleanup();
                return Err(format!("read {name}: {e}"));
            }
        }
    }
    for (done, (name, _)) in entries.iter().enumerate() {
        if let Err(e) = fs::rename(tmp(name), dir.join(name)) {
            let mut lost = Vec::new();
            for ((name, _), old) in entries.iter().zip(&previous).take(done) {
                let restored = match old {
                    Some(bytes) => fs::write(dir.join(name), bytes),
                    None => fs::remove_file(dir.join(name)),
                };
                if restored.is_err() {
                    lost.push(*name);
                }
            }
            cleanup();
            return Err(if lost.is_empty() {
                format!("replace {name}: {e}")
            } else {
                format!("replace {name}: {e}; not restored: {}", lost.join(", "))
            });
        }
    }
    Ok(entries.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_between_directories() {
        let root = std::env::temp_dir().join(format!("rw-settings-{}", std::process::id()));
        let (from, to) = (root.join("a"), root.join("b"));
        fs::create_dir_all(&from).unwrap();
        fs::write(from.join("hub-theme.txt"), "solar-forge").unwrap();
        fs::write(from.join("rustwin-os.toml"), "look_mode = \"full\"\n# ночь\n").unwrap();
        fs::write(from.join("rustwin-journal.jsonl"), "private").unwrap();
        let file = root.join("s.txt");
        assert_eq!(export_from(std::slice::from_ref(&from), &file), Ok(2));
        assert_eq!(import_into(&to, &file), Ok(2));
        for name in ["hub-theme.txt", "rustwin-os.toml"] {
            assert_eq!(fs::read(from.join(name)).unwrap(), fs::read(to.join(name)).unwrap());
        }
        assert!(!to.join("rustwin-journal.jsonl").exists());
        let edited = format!("\u{feff}{}", fs::read_to_string(&file).unwrap().replace('\n', "\r\n"));
        assert_eq!(decode(&edited).map(|e| e.len()), Ok(2));
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn failed_replace_restores_the_previous_settings() {
        let root = std::env::temp_dir().join(format!("rw-settings-rb-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        // A directory in the way makes the second replacement fail.
        fs::create_dir_all(root.join("hub-lang.txt")).unwrap();
        fs::write(root.join("hub-theme.txt"), "old").unwrap();
        let file = root.join("s.txt");
        fs::write(
            &file,
            encode(&[("hub-theme.txt", "new".into()), ("hub-lang.txt", "ru".into())]),
        )
        .unwrap();
        assert!(import_into(&root, &file).is_err());
        assert_eq!(fs::read_to_string(root.join("hub-theme.txt")).unwrap(), "old");
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn rejects_hostile_or_damaged_bundles() {
        for bad in [
            "",
            "hello",
            "# rustwin-settings/1\n",
            "# rustwin-settings/1\n[file ..\\evil.exe 1]\nx\n",
            "# rustwin-settings/1\n[file rustwin-journal.jsonl 1]\nx\n",
            "# rustwin-settings/1\n[file hub-lang.txt 99]\nru\n",
            "# rustwin-settings/1\n[file hub-lang.txt 2]\nru",
            "# rustwin-settings/1\n[file hub-lang.txt 2]\nru\n[file hub-lang.txt 2]\nen\n",
            "# rustwin-settings/1\n[file hub-lang.txt 70000]\n",
            // Length that splits a multi-byte character.
            "# rustwin-settings/1\n[file hub-lang.txt 1]\nя\n",
        ] {
            assert!(decode(bad).is_err(), "accepted {bad:?}");
        }
    }
}
