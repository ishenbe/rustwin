//! `rustwin security` — Read-Only Windows Security, Defender & WFP Firewall Posture Audit.
//!
//! Honest Windows 11 24H2 security architecture:
//! - Read-only audit: never disables or modifies Windows Defender policies, SpyNet keys, or Windows Update.
//! - Reports live `WinDefend` / `mpssvc` service state, `MsMpEng.exe` working-set RAM, Defender
//!   policy flags (`MAPSReporting`, `SubmitSamplesConsent`, `IsTamperProtected`), and optional
//!   Simplewall WFP firewall presence.

use std::path::PathBuf;

use crate::sys::{json_escape, query_single_service_status, reg_query_value};
use crate::taskmgr;
use rustwin_vram::paths;

/// Dynamically locates the portable zero-telemetry WFP firewall (`simplewall.exe`) across
/// configured `RUSTWIN_SIMPLEWALL_EXE` / `RUSTWIN_TOOLS_DIR` / sibling `Tools\Simplewall`.
pub fn simplewall_exe_path() -> Option<PathBuf> {
    if !rustwin_vram::nt_basis::is_process_elevated()
        && let Ok(env_p) = std::env::var("RUSTWIN_SIMPLEWALL_EXE")
    {
        let p = PathBuf::from(env_p.trim());
        if p.is_file() {
            return Some(p);
        }
    }
    if let Some(tools) = paths::resolve_tools_root() {
        for cand in [
            tools.join("Simplewall").join("64").join("simplewall.exe"),
            tools.join("Simplewall").join("simplewall.exe"),
        ] {
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    let local = paths::install_dir().join("simplewall.exe");
    if local.is_file() {
        return Some(local);
    }
    if let Ok(pf) = std::env::var("ProgramFiles") {
        let official = PathBuf::from(pf).join("simplewall").join("simplewall.exe");
        if official.is_file() {
            return Some(official);
        }
    }
    None
}

#[derive(Debug, Clone)]
pub struct SecurityAudit {
    pub defender_installed: bool,
    pub defender_service_running: bool,
    pub wfp_firewall_running: bool,
    pub msmpeng_ram_mb: f64,
    pub maps_reporting: String,
    pub submit_samples: String,
    pub block_at_first_seen_disabled: Option<bool>,
    pub cpu_max_load_pct: Option<u32>,
    pub tamper_protected: Option<bool>,
    pub telemetry_silenced: bool,
    pub simplewall_installed: bool,
}

fn parse_reg_u32(raw: Option<String>) -> Option<u32> {
    let s = raw?;
    let t = s.trim();
    t.strip_prefix("0x")
        .or_else(|| t.strip_prefix("0X"))
        .and_then(|h| u32::from_str_radix(h, 16).ok())
        .or_else(|| t.parse::<u32>().ok())
}

/// Pure native Win32 SCM + Registry security posture check (~1 ms vs ~150 ms PowerShell spawn).
pub fn collect_security_audit() -> SecurityAudit {
    let def_stat = query_single_service_status("WinDefend");
    let defender_installed = def_stat.is_some();
    let (defender_service_running, msmpeng_ram_mb) = match def_stat {
        Some((true, pid)) => (true, (taskmgr::query_pid_working_set_mb(pid) * 10.0).round() / 10.0),
        _ => (false, 0.0),
    };
    let wfp_firewall_running = query_single_service_status("mpssvc").is_some_and(|(run, _)| run);

    let (maps_reporting, submit_samples, block_at_first_seen_disabled, cpu_max_load_pct, tamper_protected) =
        if defender_installed {
            let pol_spy = r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Spynet";
            let def_spy = r"HKLM\SOFTWARE\Microsoft\Windows Defender\Spynet";
            let def_scan = r"HKLM\SOFTWARE\Microsoft\Windows Defender\Scan";
            let def_feat = r"HKLM\SOFTWARE\Microsoft\Windows Defender\Features";
            let maps = parse_reg_u32(reg_query_value(pol_spy, Some("SpynetReporting")))
                .or_else(|| parse_reg_u32(reg_query_value(def_spy, Some("SpynetReporting"))))
                .map_or_else(|| "unknown".into(), |v| decode_maps(&v.to_string()));
            let sub = parse_reg_u32(reg_query_value(pol_spy, Some("SubmitSamplesConsent")))
                .or_else(|| parse_reg_u32(reg_query_value(def_spy, Some("SubmitSamplesConsent"))))
                .map_or_else(|| "unknown".into(), |v| decode_submit(&v.to_string()));
            let bafs = parse_reg_u32(reg_query_value(pol_spy, Some("DisableBlockAtFirstSeen")))
                .or_else(|| parse_reg_u32(reg_query_value(def_spy, Some("DisableBlockAtFirstSeen"))))
                .map(|v| v != 0);
            let cpu = parse_reg_u32(reg_query_value(def_scan, Some("AvgCPULoadFactor")));
            let tamp = parse_reg_u32(reg_query_value(def_feat, Some("TamperProtection")))
                .map(|v| (v & 1) != 0);
            (maps, sub, bafs, cpu, tamp)
        } else {
            ("n/a (WinDefend absent)".into(), "n/a".into(), None, None, None)
        };

    let telemetry_silenced = !defender_installed
        || (maps_reporting.starts_with("Disabled") && submit_samples.starts_with("NeverSend"));

    SecurityAudit {
        defender_installed,
        defender_service_running,
        wfp_firewall_running,
        msmpeng_ram_mb,
        maps_reporting,
        submit_samples,
        block_at_first_seen_disabled,
        cpu_max_load_pct,
        tamper_protected,
        telemetry_silenced,
        simplewall_installed: simplewall_exe_path().is_some(),
    }
}

fn decode_maps(raw: &str) -> String {
    match raw {
        "0" | "Disabled" => "Disabled (0 - Zero Cloud Telemetry)".into(),
        "1" | "Basic" => "Basic (1 - Telemetry Active)".into(),
        "2" | "Advanced" => "Advanced (2 - Full Cloud Telemetry)".into(),
        other => other.to_string(),
    }
}

fn decode_submit(raw: &str) -> String {
    match raw {
        "0" | "AlwaysPrompt" => "AlwaysPrompt (0)".into(),
        "1" | "SendSafeSamples" => "SendSafeSamples (1 - Uploads Active)".into(),
        "2" | "NeverSend" => "NeverSend (2 - Zero Uploads)".into(),
        "3" | "SendAllSamples" => "SendAllSamples (3 - Full Uploads)".into(),
        other => other.to_string(),
    }
}

pub fn security_json() -> String {
    let a = collect_security_audit();
    let sw_path = simplewall_exe_path().map_or_else(String::new, |p| p.display().to_string());
    format!(
        "{{\"defender_installed\":{},\"defender_running\":{},\"wfp_firewall_running\":{},\"msmpeng_ram_mb\":{:.1},\"maps_reporting\":\"{}\",\"submit_samples\":\"{}\",\"block_at_first_seen_disabled\":{},\"cpu_max_load_pct\":{},\"tamper_protected\":{},\"telemetry_silenced\":{},\"simplewall_installed\":{},\"simplewall_path\":\"{}\"}}",
        a.defender_installed,
        a.defender_service_running,
        a.wfp_firewall_running,
        a.msmpeng_ram_mb,
        json_escape(&a.maps_reporting),
        json_escape(&a.submit_samples),
        a.block_at_first_seen_disabled
            .map_or_else(|| "null".into(), |v| v.to_string()),
        a.cpu_max_load_pct.map_or_else(|| "null".into(), |v| v.to_string()),
        a.tamper_protected.map_or_else(|| "null".into(), |v| v.to_string()),
        a.telemetry_silenced,
        a.simplewall_installed,
        json_escape(&sw_path),
    )
}

pub fn run_security_cmd(args: &[String]) -> i32 {
    if args.iter().any(|a| a == "--json") {
        println!("{}", security_json());
        return 0;
    }
    if args.iter().any(|a| a == "--export-script") {
        eprintln!("rustwin security: Defender policy modification scripts were removed from Core (Doctrine v6.0 — read-only security audit only).");
        return 2;
    }
    let a = collect_security_audit();
    println!("=== RustWin Read-Only Security Posture Audit ===");
    println!(
        "  WinDefend Kernel AV: {}",
        if !a.defender_installed {
            "NOT INSTALLED (absent on this OS build)"
        } else if a.defender_service_running {
            "ACTIVE (WdFilter/ELAM/AMSI)"
        } else {
            "STOPPED"
        }
    );
    println!(
        "  WFP Kernel Firewall: {}",
        if a.wfp_firewall_running { "RUNNING (mpssvc)" } else { "STOPPED" }
    );
    println!("  MsMpEng.exe RAM:     {:.1} MB", a.msmpeng_ram_mb);
    println!("  MAPS Cloud Telemetry:{}", a.maps_reporting);
    println!("  Sample Upload:       {}", a.submit_samples);
    println!(
        "  Scan CPU Cap:        {}",
        a.cpu_max_load_pct.map_or_else(|| "unknown".into(), |v| format!("{v}%"))
    );
    println!(
        "  Tamper Protection:   {}",
        a.tamper_protected
            .map_or("unknown", |v| if v { "ON" } else { "OFF" })
    );
    println!(
        "  Simplewall WFP FW:   {}",
        match simplewall_exe_path() {
            Some(p) => format!("READY ({})", p.display()),
            None => "Not installed".into(),
        }
    );
    println!("\nNote: RustWin never modifies Windows Defender or Windows Update policies.");
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_defender_telemetry_enums() {
        assert!(decode_maps("0").contains("Disabled"));
        assert!(decode_maps("2").contains("Advanced"));
        assert!(decode_submit("2").contains("NeverSend"));
        assert!(decode_submit("1").contains("SendSafeSamples"));
    }
}
