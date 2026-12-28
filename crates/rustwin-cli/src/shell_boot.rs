//! Stage B Primary OS Shell integration (`HKCU\Software\Microsoft\Windows NT\CurrentVersion\Winlogon\Shell`).
//! Points per-user Winlogon strictly at `rustyfiles-shellguard.exe`, which supervises `rustyfiles.exe --shell`
//! with automatic crash-loop fallback, Safe Mode bypass, Shift-at-login bypass, and `Ctrl+Alt+Shift+E` escape.

use std::fs;
use std::path::PathBuf;

use rustwin_vram::data_dir;

use crate::sys::{reg_query_value, run_silent_result};

const WINLOGON_HKCU: &str = r"HKCU\Software\Microsoft\Windows NT\CurrentVersion\Winlogon";

fn exec_shellguard_exe() -> Option<PathBuf> {
    rustwin_vram::paths::resolve_shellguard_exe()
}

fn exec_host_exe() -> Option<PathBuf> {
    rustwin_vram::paths::resolve_rustyfiles_exe()
}

fn display_shellguard_exe() -> PathBuf {
    rustwin_vram::paths::resolve_shellguard_exe()
        .or_else(rustwin_vram::paths::discover_shellguard_exe_readonly)
        .unwrap_or_else(|| rustwin_vram::paths::sibling_exe("rustyfiles-shellguard.exe"))
}

fn display_host_exe() -> PathBuf {
    rustwin_vram::paths::resolve_rustyfiles_exe()
        .or_else(rustwin_vram::paths::discover_rustyfiles_exe_readonly)
        .unwrap_or_else(|| rustwin_vram::paths::sibling_exe("rustyfiles.exe"))
}

fn shell_state_dir(host: &std::path::Path) -> PathBuf {
    let inst = rustwin_vram::paths::install_dir();
    if let Some(parent) = host.parent()
        && !parent
            .to_string_lossy()
            .eq_ignore_ascii_case(&inst.to_string_lossy())
    {
        return parent.join("data");
    }
    data_dir()
}

fn shell_backup_path() -> PathBuf {
    data_dir().join("winlogon-shell-backup.txt")
}

fn format_shell_command(sg: &std::path::Path, state: &std::path::Path, host: &std::path::Path) -> String {
    format!(
        "\"{}\" --state-dir \"{}\" --host \"{}\"",
        sg.display(),
        state.display(),
        host.display()
    )
}

#[cfg(test)]
pub fn expected_shell_command() -> String {
    let host = display_host_exe();
    let state = shell_state_dir(&host);
    format_shell_command(&display_shellguard_exe(), &state, &host)
}

pub fn current_user_shell() -> Option<String> {
    reg_query_value(WINLOGON_HKCU, Some("Shell"))
}

pub fn enable_primary_shell() -> i32 {
    println!("=== RustWin Stage B: Enabling Primary OS Shell (HKCU Winlogon\\Shell) ===");
    let (Some(sg), Some(host)) = (exec_shellguard_exe(), exec_host_exe()) else {
        if !rustwin_vram::paths::is_confirmed_unprivileged() {
            eprintln!(
                "  [ERR] Refusing to execute user-writable rustyfiles-shellguard.exe from an elevated (Administrator) process (LPE guard).\n\
                 HKCU Winlogon\\Shell is per-user — re-run `rustwin shell --enable-primary` from a normal (non-elevated) terminal."
            );
        } else {
            eprintln!(
                "  [ERR] Required RustyFiles binaries missing (checked {} and {}).",
                display_shellguard_exe().display(),
                display_host_exe().display()
            );
        }
        return 1;
    };
    let state = shell_state_dir(&host);
    let sg_s = sg.to_string_lossy().into_owned();
    let host_s = host.to_string_lossy().into_owned();
    let state_s = state.to_string_lossy().into_owned();
    for p in [&sg, &host] {
        if !p.is_file() {
            eprintln!("  [ERR] Required binary missing: {}", p.display());
            return 1;
        }
    }

    // Preflight self-test of shellguard before touching Winlogon
    match run_silent_result(&sg_s, &["--check", "--state-dir", &state_s]) {
        Ok(out) => println!("  [OK] Preflight: {}", out.trim()),
        Err(e) => {
            eprintln!("  [ERR] shellguard --check failed: {e}");
            return 1;
        }
    }

    // Preserve any existing non-RustWin HKCU Winlogon\Shell value atomically (fail-closed!)
    let prev_now = current_user_shell().unwrap_or_default();
    let backup = shell_backup_path();
    if !backup.exists() && !prev_now.to_ascii_lowercase().contains("rustyfiles-shellguard") {
        if let Some(dir) = backup.parent()
            && let Err(e) = fs::create_dir_all(dir)
        {
            eprintln!("  [ERR] Cannot create backup dir for Winlogon\\Shell: {e}");
            return 1;
        }
        let tmp = backup.with_extension(format!("{}.tmp", std::process::id()));
        if let Err(e) = fs::write(&tmp, &prev_now).and_then(|()| fs::rename(&tmp, &backup)) {
            let _ = fs::remove_file(&tmp);
            eprintln!("  [ERR] Refusing to mutate Winlogon\\Shell without saving backup: {e}");
            return 1;
        }
    }

    let cmd = format_shell_command(&sg, &state, &host);
    let before_val = if prev_now.is_empty() {
        rustwin_vram::journal::VALUE_ABSENT
    } else {
        prev_now.as_str()
    };
    if let Err(e) = rustwin_vram::journal::record_before_mutation(
        "shell_boot",
        "reg_set_sz",
        r"HKCU\Software\Microsoft\Windows NT\CurrentVersion\Winlogon\Shell",
        "REG_SZ",
        before_val,
        &cmd,
    ) {
        eprintln!("  [ERR] Journal write failed (fail-closed abort): {e}");
        return 1;
    }

    if let Err(e) = run_silent_result(
        "reg.exe",
        &["add", WINLOGON_HKCU, "/v", "Shell", "/t", "REG_SZ", "/d", &cmd, "/f"],
    ) {
        eprintln!("  [ERR] Failed to write HKCU Winlogon\\Shell: {e}");
        return 1;
    }
    println!("  [OK] HKCU Winlogon\\Shell -> {cmd}");

    // Post-write verification via shellguard --dry-run
    match run_silent_result(&sg_s, &["--dry-run", "--state-dir", &state_s, "--host", &host_s]) {
        Ok(out) => {
            for line in out.lines() {
                if line.contains("Winlogon Shell value")
                    || line.contains("Shell host program")
                    || line.contains("Would the host be started")
                {
                    println!("  [VERIFY] {}", line.trim());
                }
            }
        }
        Err(e) => eprintln!("  [WARN] dry-run verification error: {e}"),
    }

    println!("\n  Fail-safe recovery guarantees:");
    println!("    * Live escape anytime:  Ctrl + Alt + Shift + E  (restores Windows Explorer instantly)");
    println!("    * One-time stock boot:  Hold Shift while signing in");
    println!("    * CLI rollback:         rustwin shell --disable-primary  (or rustwin restore)");
    println!("    * Auto watchdog:        10s hang / crash-loop automatically restores Explorer");
    println!("\n  Sign out and sign back in (or reboot) to boot directly into RustWin OS without explorer.exe.");
    0
}

pub fn disable_primary_shell() -> i32 {
    let backup = shell_backup_path();
    let saved_prev = fs::read_to_string(&backup)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && !s.to_ascii_lowercase().contains("rustyfiles-shellguard"));

    if let Some(prev_shell) = saved_prev {
        let rc = match run_silent_result(
            "reg.exe",
            &["add", WINLOGON_HKCU, "/v", "Shell", "/t", "REG_SZ", "/d", &prev_shell, "/f"],
        ) {
            Ok(_) => {
                let _ = fs::remove_file(&backup);
                println!("  [OK] Restored previous HKCU Winlogon\\Shell -> {prev_shell}");
                0
            }
            Err(e) => {
                eprintln!("  [ERR] Failed to restore previous HKCU Winlogon\\Shell: {e}");
                1
            }
        };
        return rc;
    }

    let _ = fs::remove_file(&backup);
    let Some(current) = current_user_shell() else {
        println!("  [OK] HKCU Winlogon\\Shell already unset (stock explorer.exe active at sign-in).");
        return 0;
    };
    let lower = current.to_ascii_lowercase();
    if !lower.contains("rustwin") && !lower.contains("rustyfiles-shellguard") {
        println!("  [OK] HKCU Winlogon\\Shell was not set by RustWin; left as is.");
        return 0;
    }
    match run_silent_result("reg.exe", &["delete", WINLOGON_HKCU, "/v", "Shell", "/f"]) {
        Ok(_) => {
            println!("  [OK] Removed HKCU Winlogon\\Shell -> Windows will boot stock explorer.exe.");
            0
        }
        Err(e) => {
            eprintln!("  [ERR] Failed to remove HKCU Winlogon\\Shell: {e}");
            1
        }
    }
}

pub fn print_shell_status() {
    println!("=== RustWin Primary Shell Status (Stage B) ===");
    match current_user_shell() {
        Some(v) => println!("  HKCU Winlogon\\Shell: {v}"),
        None => println!("  HKCU Winlogon\\Shell: (unset -> stock explorer.exe)"),
    }
    let sg = display_shellguard_exe();
    let host = display_host_exe();
    println!("  Shellguard binary:   {} ({})", sg.display(), if sg.is_file() { "present" } else { "MISSING" });
    println!("  Host binary:         {} ({})", host.display(), if host.is_file() { "present" } else { "MISSING" });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_command_quotes_guard_state_and_host() {
        let cmd = expected_shell_command();
        assert!(cmd.starts_with('"'));
        assert!(cmd.contains("rustyfiles-shellguard.exe"));
        assert!(cmd.contains("--state-dir"));
        assert!(cmd.contains("--host"));
    }
}
