//! Windows Update Drift Guard (`rustwin drift [--heal]` + `/api/drift`).
//!
//! Continuously audits 12 critical OS invariants that Windows Update routinely reverts
//! silently (Stage-B Shell, NVMe HMB=0, IoTimeout>=30, Fast Startup OFF, Xbox GameDVR=0,
//! WSearch/DiagTrack/Xbox services, Per-User HKLM Templates, HKCU tweaks, C: headroom).
//! Pure Win32 Registry + SCM + Disk APIs (<15 ms, zero subprocesses, zero UAC bypass).

use crate::sys::{json_escape, reg_query_value};
use crate::{fixes, notify, services, sys};

#[derive(Debug, Clone)]
pub struct DriftCheck {
    pub id: &'static str,
    pub label: &'static str,
    pub scope: &'static str, // "hkcu" | "hklm" | "disk"
    pub ok: bool,
    pub current: String,
    pub expected: &'static str,
    pub remediation: &'static str,
}

#[derive(Debug, Clone)]
pub struct DriftReport {
    pub total: usize,
    pub passed: usize,
    pub drifted_hkcu: usize,
    pub drifted_hklm: usize,
    pub checks: Vec<DriftCheck>,
}

fn parse_reg_dword(raw: Option<String>) -> Option<u32> {
    let s = raw?;
    let t = s.trim();
    t.strip_prefix("0x")
        .or_else(|| t.strip_prefix("0X"))
        .and_then(|h| u32::from_str_radix(h, 16).ok())
        .or_else(|| t.parse::<u32>().ok())
}

pub fn audit_drift() -> DriftReport {
    let mut checks = Vec::with_capacity(12);

    // 1. Shell Stage (Stage A Explorer = valid public default; Stage B = rustyfiles-shellguard)
    let shell_val = reg_query_value(
        r"HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
        Some("Shell"),
    )
    .unwrap_or_default();
    let stage_b_ok = shell_val.to_ascii_lowercase().contains("rustyfiles-shellguard.exe");
    let stage_a_clean = shell_val.is_empty() || shell_val.to_ascii_lowercase().contains("explorer.exe");
    checks.push(DriftCheck {
        id: "stage_b_shell",
        label: "Оболочка Windows (Stage A / Stage B)",
        scope: "hkcu",
        ok: stage_b_ok || stage_a_clean,
        current: if stage_b_ok {
            "Stage B (rustyfiles-shellguard)".into()
        } else if stage_a_clean {
            "Stage A (Explorer + RustWin Core)".into()
        } else {
            shell_val.chars().take(48).collect()
        },
        expected: "Stage A (Explorer) | Stage B",
        remediation: "rustwin shell --status",
    });

    // 2-4. NVMe HMB / IoTimeout invariants: HMB 200 MB bug is strictly Win11 24H2+ (Build >= 26100);
    //      generic InnoGrit IG5236 firmware/IoTimeout advisories remain OS-independent.
    let is_win11_24h2 = rustwin_vram::nt_basis::is_windows_11_24h2_or_newer();
    let has_nvme_risk_drive = crate::health::query_storage_health()
        .0
        .iter()
        .any(|d| d.risk_flag.is_some());
    let has_hmb_risk_drive = is_win11_24h2 && has_nvme_risk_drive;

    // 2. NVMe HMB Policy (StorPort) — Win11 24H2+ HMB 200 MB guard
    let hmb_sp = parse_reg_dword(reg_query_value(
        r"HKLM\SYSTEM\CurrentControlSet\Control\StorPort",
        Some("HmbAllocationPolicy"),
    ));
    checks.push(DriftCheck {
        id: "nvme_hmb_storport",
        label: "NVMe HMB StorPort (защита от 0x154 BSOD)",
        scope: "hklm",
        ok: !has_hmb_risk_drive || matches!(hmb_sp, Some(0 | 2)),
        current: if !is_win11_24h2 && hmb_sp.is_none() {
            "N/A (Win11 24H2+)".into()
        } else if !has_hmb_risk_drive && hmb_sp.is_none() {
            "N/A (не затронутый SSD)".into()
        } else {
            hmb_sp.map_or_else(|| "Не задан (риск 24H2)".into(), |v| v.to_string())
        },
        expected: if has_hmb_risk_drive { "2 (64MB cap) | 0" } else { "N/A | 2 | 0" },
        remediation: "rustwin health --fix-script (Admin)",
    });

    // 3. NVMe HMB Policy (stornvme) — Win11 24H2+ HMB 200 MB guard
    let hmb_nv = parse_reg_dword(reg_query_value(
        r"HKLM\SYSTEM\CurrentControlSet\Services\stornvme\Parameters\Device",
        Some("HmbAllocationPolicy"),
    ));
    checks.push(DriftCheck {
        id: "nvme_hmb_stornvme",
        label: "NVMe HMB stornvme\\Device",
        scope: "hklm",
        ok: !has_hmb_risk_drive || matches!(hmb_nv, Some(0 | 2)),
        current: if !is_win11_24h2 && hmb_nv.is_none() {
            "N/A (Win11 24H2+)".into()
        } else if !has_hmb_risk_drive && hmb_nv.is_none() {
            "N/A (не затронутый SSD)".into()
        } else {
            hmb_nv.map_or_else(|| "Не задан".into(), |v| v.to_string())
        },
        expected: if has_hmb_risk_drive { "2 (64MB cap) | 0" } else { "N/A | 2 | 0" },
        remediation: "rustwin health --fix-script (Admin)",
    });

    // 4. NVMe IoTimeout >= 30s (required on flagged NVMe controllers)
    let io_to = parse_reg_dword(reg_query_value(
        r"HKLM\SYSTEM\CurrentControlSet\Services\stornvme\Parameters",
        Some("IoTimeoutValue"),
    ));
    checks.push(DriftCheck {
        id: "nvme_io_timeout",
        label: "NVMe stornvme IoTimeoutValue",
        scope: "hklm",
        ok: !has_nvme_risk_drive || io_to.is_some_and(|v| v >= 30),
        current: if !has_nvme_risk_drive && io_to.is_none() {
            "N/A (10s сток)".into()
        } else {
            io_to.map_or_else(|| "10s (сток)".into(), |v| format!("{v}s"))
        },
        expected: if has_nvme_risk_drive { ">= 30s" } else { "N/A | >= 30s" },
        remediation: "rustwin health --fix-script (Admin)",
    });

    // Detect whether optional RustWin service migration / HKCU fix baselines were ever opted into
    // on this machine so clean stock Windows 10/11 foreign PCs never get false red DRIFT warnings.
    let ddir = rustwin_vram::paths::data_dir();
    let rec_dir = rustwin_vram::paths::program_data_recovery_dir();
    let services_migrated = ddir.join("services-backup.json").is_file()
        || ddir.join("services-backup-v2.json").is_file()
        || rec_dir.join("services-backup.json").is_file()
        || rec_dir.join("services-backup-v2.json").is_file();

    // 5. Fast Startup OFF (required only on flagged NVMe drives; N/A on clean stock PCs)
    let hiber = parse_reg_dword(reg_query_value(
        r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power",
        Some("HiberbootEnabled"),
    ));
    checks.push(DriftCheck {
        id: "fast_startup_off",
        label: "Быстрый запуск Windows (Fast Startup)",
        scope: "hklm",
        ok: !has_nvme_risk_drive || hiber == Some(0),
        current: match hiber {
            Some(0) => "Выключен (0)".into(),
            Some(v) if !has_nvme_risk_drive => format!("N/A (сток: {v})"),
            Some(v) => format!("Включён ({v})"),
            None if !has_nvme_risk_drive => "N/A (сток)".into(),
            None => "Не задан".into(),
        },
        expected: if has_nvme_risk_drive { "0 (OFF)" } else { "N/A | 0 (OFF)" },
        remediation: "rustwin health --fix-script (Admin)",
    });

    // 6. Xbox GameDVR HKCU capture hook (only flagged as drift when user opted into writable HKCU fixes;
    //    excludes audit-only HKLM rows such as NtfsDisableLastAccessUpdate / LongPathsEnabled — Fable P1-5)
    let fix_rows = fixes::audit_all();
    let hkcu_rows: Vec<_> = fix_rows
        .iter()
        .filter(|r| r.scope == fixes::FixScope::Hkcu)
        .collect();
    let fix_total = hkcu_rows.len();
    let fix_ok_n = hkcu_rows.iter().filter(|r| r.applied).count();
    let hkcu_tweaks_opted_in = fix_ok_n > 0;

    let dvr_hkcu = parse_reg_dword(reg_query_value(
        r"HKCU\System\GameConfigStore",
        Some("GameDVR_Enabled"),
    ));
    let dvr_ok = dvr_hkcu == Some(0);
    checks.push(DriftCheck {
        id: "xbox_gamedvr_off",
        label: "Xbox GameDVR (HKCU захват фона)",
        scope: "hkcu",
        ok: !hkcu_tweaks_opted_in || dvr_ok,
        current: if dvr_ok {
            "Отключён (0)".into()
        } else if !hkcu_tweaks_opted_in {
            "Сток Windows (опционально)".into()
        } else {
            "Активен".into()
        },
        expected: if hkcu_tweaks_opted_in { "HKCU GameDVR_Enabled = 0" } else { "Опционально (rustwin fix --apply)" },
        remediation: "rustwin fix --apply",
    });

    // 7-9. Audited services snapshot (single SCM walk, aligned 1:1 with SERVICE_CATALOG)
    let svcs = services::collect_audited_services();
    let svc_disabled = |name: &str| {
        svcs.iter()
            .find(|s| s.name.eq_ignore_ascii_case(name))
            .is_some_and(|s| s.start_mode.eq_ignore_ascii_case("Disabled"))
    };
    let svc_not_auto = |name: &str| {
        svcs.iter()
            .find(|s| s.name.eq_ignore_ascii_case(name))
            .is_none_or(|s| !s.start_mode.eq_ignore_ascii_case("Auto"))
    };

    // Tier B DemandStart: WSearch is moved Auto -> Manual (only checked if service migration opted in)
    let ws_mode = svcs
        .iter()
        .find(|s| s.name.eq_ignore_ascii_case("WSearch"))
        .map_or("Absent", |s| s.start_mode.as_str());
    let ws_ok = svc_not_auto("WSearch");
    checks.push(DriftCheck {
        id: "svc_wsearch",
        label: "Служба WSearch (Tier B: Manual/Disabled)",
        scope: "hklm",
        ok: !services_migrated || ws_ok,
        current: if !services_migrated && !ws_ok {
            format!("{ws_mode} (сток, опционально)")
        } else {
            ws_mode.into()
        },
        expected: if services_migrated { "Manual | Disabled" } else { "Опционально" },
        remediation: "migrate-windows-services.ps1 (Admin)",
    });

    let dt_ok = svc_disabled("DiagTrack");
    checks.push(DriftCheck {
        id: "svc_diagtrack",
        label: "Служба телеметрии DiagTrack",
        scope: "hklm",
        ok: !services_migrated || dt_ok,
        current: if dt_ok {
            "Disabled".into()
        } else if !services_migrated {
            "Сток Windows (опционально)".into()
        } else {
            "Включена".into()
        },
        expected: if services_migrated { "Disabled" } else { "Опционально" },
        remediation: "migrate-windows-services.ps1 (Admin)",
    });

    // Tier B Xbox services: Manual (Demand-Start) or Disabled both pass so Game Pass & AMD X3D stay intact
    let xbox_auto: Vec<&str> = ["XblAuthManager", "XblGameSave", "XboxGipSvc", "XboxNetApiSvc"]
        .into_iter()
        .filter(|s| !svc_not_auto(s))
        .collect();
    checks.push(DriftCheck {
        id: "svc_xbox_strip",
        label: "Службы Xbox (Tier B: Manual/Disabled)",
        scope: "hklm",
        ok: !services_migrated || xbox_auto.is_empty(),
        current: if xbox_auto.is_empty() {
            "Все 4 в Manual/Disabled".into()
        } else if !services_migrated {
            format!("Сток Windows (Auto: {}, опционально)", xbox_auto.len())
        } else {
            format!("Auto-запуск: {}", xbox_auto.len())
        },
        expected: if services_migrated { "Manual | Disabled" } else { "Опционально" },
        remediation: "migrate-windows-services.ps1 (Admin)",
    });

    // 10. Per-User HKLM Templates (WpnUserService MUST ALWAYS stay alive; templates checked if migrated)
    let templates = ["cbdhsvc", "CDPUserSvc", "OneSyncSvc"];
    let auto_templates = templates
        .iter()
        .filter(|t| {
            let key = format!(r"HKLM\SYSTEM\CurrentControlSet\Services\{t}");
            !matches!(parse_reg_dword(reg_query_value(&key, Some("Start"))), Some(3 | 4))
        })
        .count();
    let wpn_alive = rustwin_vram::nt_basis::wpn_services_enabled();
    checks.push(DriftCheck {
        id: "per_user_templates",
        label: "Шаблоны per-user служб (WpnUserService сохранён)",
        scope: "hklm",
        ok: wpn_alive && (!services_migrated || auto_templates == 0),
        current: format!(
            "{}/{} Manual/Disabled | WPN {}",
            templates.len() - auto_templates,
            templates.len(),
            if wpn_alive { "активен" } else { "ОТКЛЮЧЁН!" }
        ),
        expected: if services_migrated { "3/3 Manual/Disabled + WPN alive" } else { "WPN alive (шаблоны опционально)" },
        remediation: "migrate-windows-services.ps1 (Admin)",
    });

    // 11. HKCU Fixes & Zero-Ads UI Tweaks (only checked against full baseline once user opted in)
    checks.push(DriftCheck {
        id: "hkcu_tweaks",
        label: "HKCU анти-реклама и быстрый отклик UI",
        scope: "hkcu",
        ok: !hkcu_tweaks_opted_in || fix_ok_n == fix_total,
        current: if !hkcu_tweaks_opted_in {
            format!("0/{fix_total} (сток, опционально)")
        } else {
            format!("{fix_ok_n}/{fix_total} активно")
        },
        expected: if hkcu_tweaks_opted_in { "Все применены" } else { "Опционально (rustwin fix --apply)" },
        remediation: "Нажмите «Авто-починка HKCU»",
    });

    // 12. System Drive Free Headroom (%SystemDrive%)
    let sys_drv = rustwin_vram::paths::system_drive_letter();
    let c_free = sys::query_disks()
        .into_iter()
        .find(|d| d.letter == sys_drv)
        .map_or(0.0, |d| d.free_gb());
    checks.push(DriftCheck {
        id: "c_drive_headroom",
        label: "Запас места на системном диске",
        scope: "disk",
        ok: c_free >= 15.0,
        current: format!("{sys_drv}: {c_free:.1} ГБ свободно"),
        expected: ">= 15.0 ГБ",
        remediation: "rustwin clean --apply",
    });

    let total = checks.len();
    let passed = checks.iter().filter(|c| c.ok).count();
    let drifted_hkcu = checks.iter().filter(|c| !c.ok && c.scope == "hkcu").count();
    let drifted_hklm = checks.iter().filter(|c| !c.ok && c.scope == "hklm").count();

    DriftReport {
        total,
        passed,
        drifted_hkcu,
        drifted_hklm,
        checks,
    }
}

/// Immediately repairs all user-level (HKCU) drift without needing UAC, and re-exports the
/// elevated script if HKLM drift remains.
pub fn heal_hkcu_drift() -> Result<(usize, usize), String> {
    let (applied, _failed) = fixes::apply_all();
    let rep = audit_drift();
    if rep.drifted_hklm > 0 {
        let _ = services::export_migration_scripts();
    }
    let _ = notify::push_notification(
        if rep.drifted_hklm == 0 { "ok" } else { "info" },
        "RustWin OS",
        "Drift Guard: HKCU-профиль синхронизирован",
        &format!("Инварианты: {}/{} OK · HKLM требует Admin: {}", rep.passed, rep.total, rep.drifted_hklm),
    );
    Ok((applied, rep.drifted_hklm))
}

pub fn drift_json() -> String {
    let rep = audit_drift();
    let rows: Vec<String> = rep
        .checks
        .iter()
        .map(|c| {
            format!(
                "{{\"id\":\"{}\",\"label\":\"{}\",\"scope\":\"{}\",\"ok\":{},\"current\":\"{}\",\"expected\":\"{}\",\"remediation\":\"{}\"}}",
                c.id,
                json_escape(c.label),
                c.scope,
                c.ok,
                json_escape(&c.current),
                json_escape(c.expected),
                json_escape(c.remediation)
            )
        })
        .collect();
    format!(
        "{{\"total\":{},\"passed\":{},\"drifted_hkcu\":{},\"drifted_hklm\":{},\"checks\":[{}]}}",
        rep.total,
        rep.passed,
        rep.drifted_hkcu,
        rep.drifted_hklm,
        rows.join(",")
    )
}

pub fn run_drift_cmd(args: &[String]) -> i32 {
    if args.iter().any(|a| a == "--json") {
        println!("{}", drift_json());
        return 0;
    }
    if args.iter().any(|a| a == "--heal") {
        match heal_hkcu_drift() {
            Ok((applied, hklm_left)) => {
                println!("OK: Repaired {applied} HKCU invariant(s); remaining HKLM (Admin) drift: {hklm_left}");
            }
            Err(e) => {
                eprintln!("ERROR: {e}");
                return 1;
            }
        }
    }
    let rep = audit_drift();
    println!(
        "=== RustWin Windows Update Drift Guard ({}/{} OK | HKCU drift={} | HKLM drift={}) ===",
        rep.passed, rep.total, rep.drifted_hkcu, rep.drifted_hklm
    );
    for c in &rep.checks {
        let tag = if c.ok { "PASS " } else { "DRIFT" };
        println!("  [{tag}] {:<44} {:<24} (want: {})", c.label, c.current, c.expected);
    }
    if rep.drifted_hklm > 0 {
        let script = rustwin_vram::paths::install_dir().join("migrate-windows-services.ps1");
        println!("\nTip: Run Admin script {} to lock HKLM invariants.", script.display());
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dword_parser_handles_hex_and_decimal() {
        assert_eq!(parse_reg_dword(Some("0x0".into())), Some(0));
        assert_eq!(parse_reg_dword(Some("0x1e".into())), Some(30));
        assert_eq!(parse_reg_dword(Some("4".into())), Some(4));
        assert_eq!(parse_reg_dword(None), None);
    }

    #[test]
    fn live_drift_audit_returns_all_twelve_invariants() {
        let rep = audit_drift();
        assert_eq!(rep.total, 12);
        assert_eq!(rep.checks.len(), 12);
    }
}
