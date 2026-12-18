//! Persistent Zero-VRAM OS Notification & Event Log (`notifications.tsv`).
//!
//! Doctrine v6.0 Law 1: pure atomic event source & DND policy store (no duplicate UI panel).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn unique_tmp(path: &Path) -> PathBuf {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    path.with_extension(format!("{}.{seq}.tmp", std::process::id()))
}

use crate::hardware;
use crate::sys::json_escape;

const MAX_NOTIFICATIONS: usize = 100;

#[derive(Debug, Clone)]
pub struct OsNotification {
    pub id: u64,
    pub ts_epoch: u64,
    pub severity: String, // "info" | "ok" | "warn" | "err"
    pub source: String,
    pub title: String,
    pub detail: String,
}

pub fn notifications_path() -> PathBuf {
    rustwin_vram::paths::data_dir().join("notifications.tsv")
}

fn tsv_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => {}
            _ => out.push(ch),
        }
    }
    out
}

fn tsv_unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('t') => out.push('\t'),
                Some('n') => out.push('\n'),
                Some('\\') => out.push('\\'),
                Some(o) => {
                    out.push('\\');
                    out.push(o);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn parse_notifications(raw: &str) -> Vec<OsNotification> {
    let mut out = Vec::new();
    for line in raw.lines() {
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.splitn(6, '\t').collect();
        if parts.len() < 6 {
            continue;
        }
        let Ok(id) = parts[0].parse::<u64>() else { continue };
        let Ok(ts_epoch) = parts[1].parse::<u64>() else { continue };
        let severity = match parts[2] {
            "ok" | "warn" | "err" | "info" => parts[2].to_string(),
            _ => "info".to_string(),
        };
        out.push(OsNotification {
            id,
            ts_epoch,
            severity,
            source: tsv_unescape(parts[3]),
            title: tsv_unescape(parts[4]),
            detail: tsv_unescape(parts[5]),
        });
    }
    out
}

pub fn list_notifications(limit: usize) -> Vec<OsNotification> {
    let raw = fs::read_to_string(notifications_path()).unwrap_or_default();
    let mut items = parse_notifications(&raw);
    items.reverse(); // newest first
    items.truncate(limit.clamp(1, MAX_NOTIFICATIONS));
    items
}

pub fn push_notification(severity: &str, source: &str, title: &str, detail: &str) -> Result<OsNotification, String> {
    let _lock = rustwin_vram::wpn_toast::lock_notifications_tsv();
    let path = notifications_path();
    if let Some(dir) = path.parent() {
        let _ = fs::create_dir_all(dir);
    }
    let raw = fs::read_to_string(&path).unwrap_or_default();
    let mut items = parse_notifications(&raw);
    let next_id = items.last().map_or(1, |n| n.id.saturating_add(1));
    let ts_epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let sev = match severity {
        "ok" | "warn" | "err" | "info" => severity,
        _ => "info",
    };
    let entry = OsNotification {
        id: next_id,
        ts_epoch,
        severity: sev.to_string(),
        source: source.chars().take(32).collect(),
        title: title.chars().take(96).collect(),
        detail: detail.chars().take(240).collect(),
    };
    items.push(entry.clone());
    if items.len() > MAX_NOTIFICATIONS {
        let drop_n = items.len() - MAX_NOTIFICATIONS;
        items.drain(0..drop_n);
    }
    let mut body = String::from("# id\tts_epoch\tseverity\tsource\ttitle\tdetail\n");
    for n in &items {
        body.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\t{}\n",
            n.id,
            n.ts_epoch,
            n.severity,
            tsv_escape(&n.source),
            tsv_escape(&n.title),
            tsv_escape(&n.detail)
        ));
    }
    let tmp = unique_tmp(&path);
    fs::write(&tmp, body).map_err(|e| format!("write notifications tmp: {e}"))?;
    if let Err(e) = fs::rename(&tmp, &path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("replace notifications: {e}"));
    }
    Ok(entry)
}

pub fn clear_notifications() -> Result<(), String> {
    let _lock = rustwin_vram::wpn_toast::lock_notifications_tsv();
    let path = notifications_path();
    if let Some(dir) = path.parent() {
        let _ = fs::create_dir_all(dir);
    }
    let tmp = unique_tmp(&path);
    fs::write(&tmp, "# id\tts_epoch\tseverity\tsource\ttitle\tdetail\n")
        .map_err(|e| format!("write empty notifications: {e}"))?;
    if let Err(e) = fs::rename(&tmp, &path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("clear notifications: {e}"));
    }
    Ok(())
}

pub fn policy_path() -> PathBuf {
    rustwin_vram::paths::data_dir().join("notify-policy.tsv")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourcePolicy {
    pub muted: bool,
    pub volume_pct: u8,
    pub detail_level: String, // "compact" | "normal" | "expanded"
}

impl Default for SourcePolicy {
    fn default() -> Self {
        Self {
            muted: false,
            volume_pct: 100,
            detail_level: "normal".into(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct NotifyPolicyConfig {
    pub dnd: bool,
    pub sources: BTreeMap<String, SourcePolicy>,
}

fn normalize_detail(s: &str) -> String {
    match s.trim().to_ascii_lowercase().as_str() {
        "compact" | "min" | "short" => "compact".into(),
        "expanded" | "full" | "max" => "expanded".into(),
        _ => "normal".into(),
    }
}

fn parse_policy(raw: &str) -> NotifyPolicyConfig {
    let mut cfg = NotifyPolicyConfig::default();
    for line in raw.lines() {
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.split('\t').collect();
        if parts.len() >= 2 && parts[0] == "dnd" {
            cfg.dnd = parts[1].eq_ignore_ascii_case("true") || parts[1] == "1";
        } else if parts.len() >= 5 && parts[0] == "source" {
            let key = tsv_unescape(parts[1]).trim().to_string();
            if key.is_empty() {
                continue;
            }
            let muted = parts[2].eq_ignore_ascii_case("true") || parts[2] == "1";
            let volume_pct = parts[3].parse::<u8>().unwrap_or(100).min(100);
            let detail_level = normalize_detail(parts[4]);
            cfg.sources.insert(
                key,
                SourcePolicy { muted, volume_pct, detail_level },
            );
        }
    }
    cfg
}

pub fn load_policy() -> NotifyPolicyConfig {
    let raw = fs::read_to_string(policy_path()).unwrap_or_default();
    parse_policy(&raw)
}

fn save_policy(cfg: &NotifyPolicyConfig) -> Result<(), String> {
    let path = policy_path();
    if let Some(dir) = path.parent() {
        let _ = fs::create_dir_all(dir);
    }
    let mut out = String::from("# RustWin OS Per-App Notification & Mute Policy\n");
    out.push_str(&format!("dnd\t{}\n", cfg.dnd));
    for (k, p) in &cfg.sources {
        out.push_str(&format!(
            "source\t{}\t{}\t{}\t{}\n",
            tsv_escape(k),
            p.muted,
            p.volume_pct.min(100),
            normalize_detail(&p.detail_level)
        ));
    }
    let tmp = unique_tmp(&path);
    fs::write(&tmp, out).map_err(|e| format!("write notify policy: {e}"))?;
    if let Err(e) = fs::rename(&tmp, &path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("replace notify policy: {e}"));
    }
    Ok(())
}

pub fn set_dnd(enabled: bool) -> Result<bool, String> {
    let mut cfg = load_policy();
    cfg.dnd = enabled;
    save_policy(&cfg)?;
    hardware::write_osd_trigger(
        "НЕ БЕСПОКОИТЬ",
        if enabled { "ВКЛЮЧЁН (ТИХО)" } else { "ВЫКЛЮЧЕН" },
        if enabled { 100 } else { 0 },
        if enabled { "warm" } else { "cyan" },
    );
    Ok(enabled)
}

pub fn toggle_dnd() -> Result<bool, String> {
    let cur = load_policy().dnd;
    set_dnd(!cur)
}

pub fn toast_interceptor_status_json() -> String {
    if let Ok(resp) = rustwin_vram::ipc::send_request("{\"cmd\":\"toast.status\"}", 120) {
        let t = resp.trim();
        if t.starts_with('{') && t.ends_with('}') && t.contains("\"ok\":true") {
            return t.to_string();
        }
    }
    let db_found = rustwin_vram::wpn_toast::wpn_db_path().is_some_and(|p| p.is_file());
    let last_id = rustwin_vram::wpn_toast::read_wpn_cursor().unwrap_or(0);
    format!(
        "{{\"ok\":true,\"active\":false,\"db_found\":{db_found},\"engine\":\"winsqlite3-wpn-wal\",\"last_wpn_id\":{last_id},\"intercepted_total\":0,\"suppressed_total\":0,\"last_app\":\"\"}}"
    )
}

pub fn sync_windows_toasts_json() -> String {
    let opt_in = rustwin_vram::paths::read_os_config_value("wpn_toast_monitor")
        .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1");
    if !opt_in {
        return "{\"ok\":false,\"error\":\"wpn_toast_monitor is disabled (opt-in OFF by default; enable in rustwin-os.toml)\"}".into();
    }
    if let Ok(resp) = rustwin_vram::ipc::send_request("{\"cmd\":\"toast.sync\"}", 800) {
        let t = resp.trim();
        if t.starts_with('{') && t.ends_with('}') && t.contains("\"ok\":") {
            return t.to_string();
        }
    }
    match rustwin_vram::wpn_toast::sync_wpn_toasts_once(None, None, false) {
        Ok((new_n, sup_n, last_id)) => format!(
            "{{\"ok\":true,\"new\":{new_n},\"suppressed\":{sup_n},\"last_wpn_id\":{last_id}}}"
        ),
        Err(e) => format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(&e)),
    }
}

pub fn tray_status_json() -> String {
    if let Ok(resp) = rustwin_vram::ipc::send_request("{\"cmd\":\"tray.status\"}", 120) {
        let t = resp.trim();
        if t.starts_with('{') && t.ends_with('}') && t.contains("\"ok\":true") {
            return t.to_string();
        }
    }
    match rustwin_vram::tray_host::probe_shell_tray_owner() {
        Some(owner) => format!(
            "{{\"ok\":true,\"mode\":\"delegated\",\"owner_exe\":\"{}\",\"owner_pid\":{},\"owner_hwnd\":{},\"balloons_intercepted\":0,\"icons\":[]}}",
            json_escape(&owner.exe),
            owner.pid,
            owner.hwnd
        ),
        None => "{\"ok\":true,\"mode\":\"offline\",\"owner_exe\":\"\",\"owner_pid\":0,\"owner_hwnd\":0,\"balloons_intercepted\":0,\"icons\":[]}".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tsv_roundtrip_and_parser_handle_escapes_and_bad_lines() {
        let raw = "# header\n1\t1700000001\twarn\tGPU\tRTX\\tHot\tLine1\\nLine2\\\\end\nbadline\n2\t1700000002\tok\tNVMe\tS70Q\t0 resets\n";
        let items = parse_notifications(raw);
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].title, "RTX\tHot");
        assert_eq!(items[0].detail, "Line1\nLine2\\end");
        assert_eq!(items[1].severity, "ok");
    }

    #[test]
    fn notification_policy_parser_handles_dnd_mute_volume_and_detail_levels() {
        let raw = "# policy\ndnd\ttrue\nsource\tdiscord.exe\ttrue\t35\tcompact\nsource\tRustWin OS\tfalse\t180\texpanded\n";
        let cfg = parse_policy(raw);
        assert!(cfg.dnd);
        let disc = cfg.sources.get("discord.exe").expect("discord policy");
        assert!(disc.muted);
        assert_eq!(disc.volume_pct, 35);
        assert_eq!(disc.detail_level, "compact");
        let os = cfg.sources.get("RustWin OS").expect("os policy");
        assert!(!os.muted);
        assert_eq!(os.volume_pct, 100);
        assert_eq!(os.detail_level, "expanded");
    }
}
