//! Comprehensive Startup Auditor & Reversible HKCU Startup Manager
//! (inspects HKCU Run, HKLM Run, WOW6432Node Run, User Startup Folder, Scheduled Tasks AtLogon,
//! and Windows `StartupApproved` enabled/disabled flags — exposing hidden auto-starters that
//! stock Windows Task Manager omits).

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::sys::{RegValue, reg_enum_values, run_silent};

static LOGON_TASKS_CACHE: Mutex<Option<(Instant, Vec<StartupEntry>)>> = Mutex::new(None);

const HKCU_RUN: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
const HKCU_APPROVED_RUN: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";
const HKCU_APPROVED_FOLDER: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder";
const HKLM_RUN: &str = r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run";
const HKLM_APPROVED_RUN: &str = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";
const HKLM_WOW_RUN: &str = r"HKLM\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run";
const HKLM_APPROVED_WOW: &str = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32";

#[derive(Debug, Clone)]
pub struct StartupEntry {
    pub scope: &'static str, // "hkcu_run" | "startup_folder" | "hklm_run" | "hklm_wow" | "task"
    pub name: String,
    pub command: String,
    pub enabled: bool,
    pub toggleable: bool,
}

#[cfg(test)]
fn parse_reg_run_entries(output: &str) -> Vec<(String, String)> {
    let mut rows = Vec::new();
    for line in output.lines() {
        let t = line.trim();
        if t.contains("REG_SZ") || t.contains("REG_EXPAND_SZ") {
            let parts: Vec<&str> = t.split("    ").filter(|s| !s.is_empty()).collect();
            if parts.len() >= 3 {
                rows.push((parts[0].trim().to_string(), parts[2..].join(" ").trim().to_string()));
            }
        }
    }
    rows
}

/// Parses `reg query ...\StartupApproved\...` REG_BINARY values.
/// Per Windows StartupApproved ABI, first byte `02` / `06` = enabled, `03` / `07` = disabled.
#[cfg(test)]
fn parse_startup_approved(output: &str) -> HashMap<String, bool> {
    let mut map = HashMap::new();
    for line in output.lines() {
        let t = line.trim();
        if !t.contains("REG_BINARY") {
            continue;
        }
        let parts: Vec<&str> = t.split("    ").filter(|s| !s.is_empty()).collect();
        if parts.len() >= 3 {
            let name = parts[0].trim().to_ascii_lowercase();
            let hex = parts[2].trim();
            if let Some(prefix) = hex.get(..2)
                && let Ok(first_byte) = u8::from_str_radix(prefix, 16)
            {
                // Odd bit 0 (0x03, 0x01, 0x05, 0x07) => disabled; even (0x02, 0x06) => enabled
                map.insert(name, (first_byte & 1) == 0);
            }
        }
    }
    map
}

fn query_approved(key: &str) -> HashMap<String, bool> {
    let mut map = HashMap::new();
    for (name, val) in reg_enum_values(key) {
        if let RegValue::Binary(bytes) = val
            && let Some(&first_byte) = bytes.first()
        {
            map.insert(name.to_ascii_lowercase(), (first_byte & 1) == 0);
        }
    }
    map
}

fn query_run_key(key: &str) -> Vec<(String, String)> {
    reg_enum_values(key)
        .into_iter()
        .filter_map(|(name, val)| match val {
            RegValue::Sz(cmd) if !name.is_empty() => Some((name, cmd)),
            _ => None,
        })
        .collect()
}

fn query_logon_tasks_cached() -> Vec<StartupEntry> {
    if let Ok(guard) = LOGON_TASKS_CACHE.lock()
        && let Some((ts, ref cached)) = *guard
        && ts.elapsed() < Duration::from_secs(60)
    {
        return cached.clone();
    }
    let fresh = query_logon_tasks();
    if let Ok(mut guard) = LOGON_TASKS_CACHE.lock() {
        *guard = Some((Instant::now(), fresh.clone()));
    }
    fresh
}

fn query_logon_tasks() -> Vec<StartupEntry> {
    let ps = r#"
$ErrorActionPreference='SilentlyContinue'
Get-ScheduledTask | Where-Object { $_.State -ne 'Disabled' -and $_.TaskPath -notlike '\Microsoft\*' } | ForEach-Object {
  $tr = ($_.Triggers | ForEach-Object { $_.CimClass.CimClassName }) -join ','
  if ($tr -match 'Logon|Boot') {
    $act = ($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)".Trim() }) -join ' ; '
    Write-Output "$($_.TaskName)`t$act"
  }
}
"#;
    let Some(out) = run_silent("powershell.exe", &["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps]) else {
        return Vec::new();
    };
    let mut rows = Vec::new();
    for line in out.lines() {
        if let Some((name, cmd)) = line.split_once('\t') {
            let n = name.trim();
            if !n.is_empty() {
                rows.push(StartupEntry {
                    scope: "task",
                    name: n.to_string(),
                    command: cmd.trim().to_string(),
                    enabled: true,
                    toggleable: false,
                });
            }
        }
    }
    rows
}

pub fn collect_startup_entries() -> Vec<StartupEntry> {
    let (reg_and_folder, tasks) = std::thread::scope(|s| {
        let h_tasks = s.spawn(query_logon_tasks_cached);
        let mut entries = Vec::new();
        let app_run = query_approved(HKCU_APPROVED_RUN);
        let app_dir = query_approved(HKCU_APPROVED_FOLDER);
        let app_hklm = query_approved(HKLM_APPROVED_RUN);
        let app_wow = query_approved(HKLM_APPROVED_WOW);

        for (name, cmd) in query_run_key(HKCU_RUN) {
            let enabled = *app_run.get(&name.to_ascii_lowercase()).unwrap_or(&true);
            entries.push(StartupEntry {
                scope: "hkcu_run",
                name,
                command: cmd,
                enabled,
                toggleable: true,
            });
        }

        if let Ok(appdata) = std::env::var("APPDATA") {
            let dir = PathBuf::from(appdata).join(r"Microsoft\Windows\Start Menu\Programs\Startup");
            if let Ok(rd) = fs::read_dir(&dir) {
                for entry in rd.flatten() {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if name.eq_ignore_ascii_case("desktop.ini") {
                        continue;
                    }
                    let enabled = *app_dir.get(&name.to_ascii_lowercase()).unwrap_or(&true);
                    entries.push(StartupEntry {
                        scope: "startup_folder",
                        name,
                        command: entry.path().display().to_string(),
                        enabled,
                        toggleable: true,
                    });
                }
            }
        }

        for (name, cmd) in query_run_key(HKLM_RUN) {
            let enabled = *app_hklm.get(&name.to_ascii_lowercase()).unwrap_or(&true);
            entries.push(StartupEntry {
                scope: "hklm_run",
                name,
                command: cmd,
                enabled,
                toggleable: false,
            });
        }

        for (name, cmd) in query_run_key(HKLM_WOW_RUN) {
            let enabled = *app_wow.get(&name.to_ascii_lowercase()).unwrap_or(&true);
            entries.push(StartupEntry {
                scope: "hklm_wow",
                name,
                command: cmd,
                enabled,
                toggleable: false,
            });
        }
        (entries, h_tasks.join().unwrap_or_default())
    });

    let mut entries = reg_and_folder;
    entries.extend(tasks);
    entries
}

pub fn print_startup_report() {
    let entries = collect_startup_entries();
    let active = entries.iter().filter(|e| e.enabled).count();
    println!("=== RustWin Complete Startup Audit ({active} active / {} total) ===", entries.len());
    println!("{:<8} {:<15} {:<28}  COMMAND", "STATE", "SCOPE", "NAME");
    println!("{}", "-".repeat(108));
    for e in &entries {
        let st = if e.enabled { "ACTIVE" } else { "OFF" };
        let rw = if e.toggleable { "RW" } else { "RO" };
        let short_cmd: String = e.command.chars().take(50).collect();
        println!("[{st:<6}] {rw} {:<15} {:<28}  {short_cmd}", e.scope, e.name);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_reg_run_and_startup_approved_flags() {
        let sample = "\r\nHKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\r\n    Discord    REG_SZ    \"C:\\Users\\Admin\\Discord.exe\" --start\r\n";
        let rows = parse_reg_run_entries(sample);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].0, "Discord");
        assert!(rows[0].1.contains("Discord.exe"));

        let approved = "\r\n    RustWinDaemon    REG_BINARY    020000000000000000000000\r\n    Discord    REG_BINARY    03000000C188240100000000\r\n";
        let map = parse_startup_approved(approved);
        assert_eq!(map.get("rustwindaemon"), Some(&true));
        assert_eq!(map.get("discord"), Some(&false));
    }
}
