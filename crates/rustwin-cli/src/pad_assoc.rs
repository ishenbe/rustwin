//! `rustwin pad [file] | --register | --unregister` — Launches native `rustwin-pad.exe` and
//! manages reversible HKCU file associations for `.txt`, `.log`, `.ini`, `.cfg`, `.toml`, `.md`, `.json`.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use crate::sys::{reg_query_value, run_silent_result};

const PROG_ID: &str = "RustWinPad.File";
const EXTENSIONS: &[&str] = &[".txt", ".log", ".ini", ".cfg", ".toml", ".md", ".json"];

fn pad_exe() -> PathBuf {
    rustwin_vram::paths::sibling_exe("rustwin-pad.exe")
}

fn snapshot_path() -> PathBuf {
    rustwin_vram::paths::data_dir().join("rustwin-pad-assoc-snapshot.tsv")
}

fn ensure_snapshot() -> Result<(), String> {
    let p = snapshot_path();
    if p.exists() {
        return Ok(());
    }
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create snapshot dir: {e}"))?;
    }
    let mut lines = Vec::new();
    for ext in EXTENSIONS {
        let key = format!(r"HKCU\Software\Classes\{ext}");
        let cur = reg_query_value(&key, None).unwrap_or_else(|| "__ABSENT__".into());
        lines.push(format!("{ext}\t{cur}"));
    }
    let tmp = p.with_extension(format!("tsv.{}.tmp", std::process::id()));
    fs::write(&tmp, lines.join("\n") + "\n").map_err(|e| format!("write snapshot: {e}"))?;
    fs::rename(&tmp, &p).map_err(|e| format!("rename snapshot: {e}"))?;
    Ok(())
}

pub fn register_associations() -> i32 {
    let exe = pad_exe();
    let exe_s = exe.to_string_lossy().into_owned();
    if !exe.exists() {
        eprintln!("ERROR: {exe_s} not found. Build and deploy rustwin-pad.exe first.");
        return 1;
    }
    if let Err(e) = ensure_snapshot() {
        eprintln!("ERROR: cannot save pre-apply association snapshot: {e}");
        return 1;
    }

    let prog_key = format!(r"HKCU\Software\Classes\{PROG_ID}");
    let cmd_key = format!(r"HKCU\Software\Classes\{PROG_ID}\shell\open\command");
    let icon_key = format!(r"HKCU\Software\Classes\{PROG_ID}\DefaultIcon");
    let open_cmd = format!("\"{exe_s}\" \"%1\"");

    if let Err(e) = run_silent_result("reg.exe", &["add", &prog_key, "/ve", "/t", "REG_SZ", "/d", "RustWin Pad Document", "/f"]) {
        eprintln!("ERROR: {e}");
        return 1;
    }
    if let Err(e) = run_silent_result("reg.exe", &["add", &cmd_key, "/ve", "/t", "REG_SZ", "/d", &open_cmd, "/f"]) {
        eprintln!("ERROR: {e}");
        return 1;
    }
    let _ = run_silent_result("reg.exe", &["add", &icon_key, "/ve", "/t", "REG_SZ", "/d", &format!("{exe_s},0"), "/f"]);

    // Also register under HKCU\Software\Classes\Applications\rustwin-pad.exe for Open With menu
    let app_cmd = r"HKCU\Software\Classes\Applications\rustwin-pad.exe\shell\open\command";
    let _ = run_silent_result("reg.exe", &["add", app_cmd, "/ve", "/t", "REG_SZ", "/d", &open_cmd, "/f"]);

    let mut ok = 0usize;
    for ext in EXTENSIONS {
        let ext_key = format!(r"HKCU\Software\Classes\{ext}");
        let owp = format!(r"HKCU\Software\Classes\{ext}\OpenWithProgids");
        if run_silent_result("reg.exe", &["add", &ext_key, "/ve", "/t", "REG_SZ", "/d", PROG_ID, "/f"]).is_ok() {
            let _ = run_silent_result("reg.exe", &["add", &owp, "/v", PROG_ID, "/t", "REG_NONE", "/f"]);
            ok += 1;
        }
    }
    println!("  [OK] Registered RustWin Pad as HKCU handler for {ok}/{} text/code extensions ({})", EXTENSIONS.len(), EXTENSIONS.join(", "));
    println!("  [OK] Snapshot saved -> {}", snapshot_path().display());
    0
}

pub fn unregister_associations() -> i32 {
    let p = snapshot_path();
    if let Ok(text) = fs::read_to_string(&p) {
        for line in text.lines() {
            let Some((ext, prev)) = line.split_once('\t') else {
                continue;
            };
            let ext_key = format!(r"HKCU\Software\Classes\{ext}");
            if prev == "__ABSENT__" {
                let _ = run_silent_result("reg.exe", &["delete", &ext_key, "/ve", "/f"]);
            } else {
                let _ = run_silent_result("reg.exe", &["add", &ext_key, "/ve", "/t", "REG_SZ", "/d", prev, "/f"]);
            }
        }
    } else {
        for ext in EXTENSIONS {
            let ext_key = format!(r"HKCU\Software\Classes\{ext}");
            if reg_query_value(&ext_key, None).as_deref() == Some(PROG_ID) {
                let _ = run_silent_result("reg.exe", &["delete", &ext_key, "/ve", "/f"]);
            }
        }
    }
    for ext in EXTENSIONS {
        let owp = format!(r"HKCU\Software\Classes\{ext}\OpenWithProgids");
        let _ = run_silent_result("reg.exe", &["delete", &owp, "/v", PROG_ID, "/f"]);
    }
    let _ = run_silent_result("reg.exe", &["delete", &format!(r"HKCU\Software\Classes\{PROG_ID}"), "/f"]);
    let _ = run_silent_result("reg.exe", &["delete", r"HKCU\Software\Classes\Applications\rustwin-pad.exe", "/f"]);
    println!("  [OK] Restored pre-RustWin Pad HKCU file associations");
    0
}

pub fn run_pad_cmd(args: &[String]) -> i32 {
    if args.iter().any(|a| a == "--register") {
        return register_associations();
    }
    if args.iter().any(|a| a == "--unregister") {
        return unregister_associations();
    }
    let exe = pad_exe();
    if !exe.exists() {
        eprintln!("ERROR: {} not found.", exe.display());
        return 1;
    }
    match Command::new(exe).args(args).spawn() {
        Ok(_) => 0,
        Err(e) => {
            eprintln!("ERROR: failed to launch rustwin-pad: {e}");
            1
        }
    }
}
