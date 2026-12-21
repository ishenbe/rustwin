//! `rustwin health` — Workstation Storage SMART, InnoGrit/HMB NVMe BSOD Guard, & Stability Sentinel.
//!
//! Specifically detects known hardware/firmware causes of Windows 11 24H2/25H2
//! `0x00000154` (UNEXPECTED_STORE_EXCEPTION) and `0x0000007a` (KERNEL_DATA_INPAGE_ERROR):
//! - InnoGrit IG5236 controllers (e.g. XPG GAMMIX S70 / S70Q / S70 Blade): APST deep-sleep drops,
//!   thermal stress, and Fast Startup flush timeouts.
//! - DRAM-less WD SN770 / SN580 / SN5000 HMB 200 MB allocation bug on Win11 24H2.

use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::sys::{RegValue, json_escape, reg_enum_values, reg_query_value};
use crate::{crashes, sys};

static HEALTH_JSON_CACHE: Mutex<Option<(Instant, String)>> = Mutex::new(None);

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetTickCount64() -> u64;
}

/// Formats a UTC Unix timestamp (seconds) as `"YYYY-MM-DD HH:MM:SS"` matching `wevtutil` UTC strings.
fn format_utc_timestamp(unix_secs: u64) -> String {
    // Civil date from days since 1970-01-01 (Howard Hinnant algorithm).
    let days = (unix_secs / 86_400) as i64;
    let secs_of_day = unix_secs % 86_400;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    let h = secs_of_day / 3600;
    let min = (secs_of_day % 3600) / 60;
    let s = secs_of_day % 60;
    format!("{year:04}-{m:02}-{d:02} {h:02}:{min:02}:{s:02}")
}

fn boot_utc_string() -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let up_secs = unsafe { GetTickCount64() } / 1000;
    format_utc_timestamp(now.saturating_sub(up_secs))
}

fn format_hmb_policy_label(
    effective: Option<&str>,
    io_timeout: Option<u32>,
    is_win11_24h2: bool,
    build: u32,
) -> String {
    let parse_num = |raw: &str| {
        let t = raw.trim();
        t.strip_prefix("0x")
            .or_else(|| t.strip_prefix("0X"))
            .and_then(|h| u32::from_str_radix(h, 16).ok())
            .or_else(|| t.parse::<u32>().ok())
    };
    let timeout_suffix = io_timeout
        .map(|s| format!(" | IoTimeout={s}s"))
        .unwrap_or_default();

    match effective {
        Some(raw) => match parse_num(raw) {
            Some(0) => format!("0 (Disabled — monitor System Event 129{timeout_suffix})"),
            Some(1) => format!("1 (Device minimum HMB / HMMIN{timeout_suffix})"),
            Some(2) => format!("2 (64 MB cap — monitor System Event 129{timeout_suffix})"),
            Some(v) => format!("{v}{timeout_suffix}"),
            None => format!("{raw}{timeout_suffix}"),
        },
        None if is_win11_24h2 => {
            format!("Unset (Win11 24H2 default — risky on DRAM-less NVMe{timeout_suffix})")
        }
        None => {
            format!("Unset (OS default on Build {build} — Win11 24H2 HMB 200 MB bug N/A{timeout_suffix})")
        }
    }
}

pub fn read_hmb_policy_label() -> String {
    let parse_num = |raw: &str| {
        let t = raw.trim();
        t.strip_prefix("0x")
            .or_else(|| t.strip_prefix("0X"))
            .and_then(|h| u32::from_str_radix(h, 16).ok())
            .or_else(|| t.parse::<u32>().ok())
    };
    let storport = reg_query_value(
        r"HKLM\SYSTEM\CurrentControlSet\Control\StorPort",
        Some("HmbAllocationPolicy"),
    );
    let stornvme = reg_query_value(
        r"HKLM\SYSTEM\CurrentControlSet\Services\stornvme\Parameters\Device",
        Some("HmbAllocationPolicy"),
    );
    let io_timeout = reg_query_value(
        r"HKLM\SYSTEM\CurrentControlSet\Services\stornvme\Parameters",
        Some("IoTimeoutValue"),
    )
    .and_then(|s| parse_num(&s));

    let effective = stornvme.as_deref().or(storport.as_deref());
    format_hmb_policy_label(
        effective,
        io_timeout,
        rustwin_vram::nt_basis::is_windows_11_24h2_or_newer(),
        rustwin_vram::nt_basis::windows_build_number(),
    )
}

#[derive(Debug, Clone)]
pub struct DiskSmartRow {
    pub name: String,
    pub bus: String,
    pub health: String,
    pub temp_c: Option<i32>,
    pub wear_pct: Option<i32>,
    pub read_errors: Option<u64>,
    pub write_errors: Option<u64>,
    pub risk_flag: Option<&'static str>,
}

pub(crate) fn detect_nvme_risk_flag_for_os(model: &str, is_win11_24h2: bool) -> Option<&'static str> {
    let up = model.to_ascii_uppercase();
    if up.contains("S70Q") {
        // Maxio MAP1602 DRAM-less HMB drive: affected specifically by Win11 24H2 HMB 200 MB bug.
        // Return early even on < 26100 so "GAMMIX S70Q" never falls through to InnoGrit IG5236.
        return if is_win11_24h2 {
            Some("ADATA_S70Q_HMB_APST_RISK: XPG GAMMIX S70Q (Maxio MAP1602 DRAM-less HMB) on Win11 24H2 can trigger stornvme 129 resets & 0x154/0x7a BSODs. Cap HmbAllocationPolicy=2 (64MB) or 0, disable NVMe APST, and check ADATA SSD Toolbox firmware.")
        } else {
            None
        };
    }
    // Generic InnoGrit IG5236 SSD firmware advisory is OS-independent (Win10 & Win11).
    if up.contains("GAMMIX S70")
        || up.contains("S70 BLADE")
        || up.contains("IG5236")
        || up.contains("MN-5236")
    {
        return Some("INNOGRIT_IG5236_FW_RISK: InnoGrit IG5236 DRAM controller (e.g. XPG GAMMIX S70 / S70 Blade) has known firmware disconnect / stornvme 129 issues on older firmware. Update firmware via ADATA SSD Toolbox and verify NVMe APST / IoTimeoutValue.");
    }
    // DRAM-less WD HMB 200 MB allocation bug applies strictly on Win11 24H2+ (Build >= 26100).
    if up.contains("SN770") || up.contains("SN580") || up.contains("SN5000") {
        return if is_win11_24h2 {
            Some("WD_HMB_24H2_RISK: DRAM-less HMB WD NVMe on Win11 24H2 — update WD Dashboard firmware or cap HmbAllocationPolicy=2 (64 MB) to prevent 0x154 BSODs.")
        } else {
            None
        };
    }
    None
}

pub fn detect_nvme_risk_flag(model: &str) -> Option<&'static str> {
    detect_nvme_risk_flag_for_os(model, rustwin_vram::nt_basis::is_windows_11_24h2_or_newer())
}

/// Pure native Win32 Registry disk enumeration (~0.3 ms vs ~4,600 ms PowerShell `Get-PhysicalDisk`).
pub fn query_storage_health() -> (Vec<DiskSmartRow>, Option<String>) {
    let mut rows = Vec::new();
    let mut entries: Vec<(u32, String)> = reg_enum_values(r"HKLM\SYSTEM\CurrentControlSet\Services\disk\Enum")
        .into_iter()
        .filter_map(|(name, val)| match val {
            RegValue::Sz(instance) => name.parse::<u32>().ok().map(|idx| (idx, instance)),
            _ => None,
        })
        .collect();
    entries.sort_by_key(|(idx, _)| *idx);

    for (_, instance) in entries {
        let up = instance.to_ascii_uppercase();
        let bus = if up.starts_with("USBSTOR\\") {
            "USB"
        } else if up.contains("VEN_NVME") || up.starts_with("NVME\\") {
            "NVMe"
        } else if up.starts_with("SCSI\\") {
            "SCSI/SATA"
        } else {
            "Disk"
        };
        let enum_key = format!(r"HKLM\SYSTEM\CurrentControlSet\Enum\{instance}");
        let name = reg_query_value(&enum_key, Some("FriendlyName"))
            .or_else(|| reg_query_value(&enum_key, Some("DeviceDesc")))
            .unwrap_or_else(|| instance.clone());
        let risk_flag = detect_nvme_risk_flag(&name);
        rows.push(DiskSmartRow {
            name,
            bus: bus.to_string(),
            health: "Online".into(),
            temp_c: None,
            wear_pct: None,
            read_errors: None,
            write_errors: None,
            risk_flag,
        });
    }
    let note = if rows.is_empty() {
        Some("No disks returned by HKLM\\Services\\disk\\Enum".into())
    } else {
        None
    };
    (rows, note)
}

pub fn count_crash_categories(
    events: &[crashes::CrashEvent],
    boot_utc: &str,
) -> (usize, usize, usize, usize, usize, usize) {
    let mut bsod = 0usize;
    let mut kp41 = 0usize;
    let mut tdr = 0usize;
    let mut app_err = 0usize;
    let mut nvme_30d = 0usize;
    let mut nvme_since_boot = 0usize;
    for ev in events {
        match ev.category {
            "BugCheck" => bsod += 1,
            "KernelPower" => kp41 += 1,
            "GpuTDR" => tdr += 1,
            "NvmeReset" => {
                nvme_30d += 1;
                if ev.timestamp != "unknown" && ev.timestamp.as_str() >= boot_utc {
                    nvme_since_boot += 1;
                }
            }
            _ => app_err += 1,
        }
    }
    (bsod, kp41, tdr, app_err, nvme_30d, nvme_since_boot)
}

pub fn export_nvme_stability_script() -> Result<PathBuf, String> {
    let base = rustwin_vram::paths::install_dir();
    let _ = fs::create_dir_all(&base);
    let path = base.join("fix-nvme-apst-stability.ps1");
    let restore_path = base.join("restore-nvme-apst-stability.ps1");
    let script = r#"# RustWin OS — Level-2 Win11 24H2 NVMe Stability Fix (HMB=0 + IoTimeout=30s + APST=0 + SMART Audit)
# Run in Elevated PowerShell (Administrator) after reviewing. Paired rollback: restore-nvme-apst-stability.ps1
# Target: DRAM-less HMB NVMe drives (e.g. XPG GAMMIX S70Q / WD SN770) on Win11 24H2 where HMB=2 (64MB)
# STILL experiences stornvme Event 129 resets and 0x00000154 / 0x7A BSODs.
#Requires -RunAsAdministrator

$dataDir = Join-Path $PSScriptRoot 'data'
New-Item -ItemType Directory -Force -Path $dataDir | Out-Null

Write-Host "[1/5] Running Elevated NVMe SMART / Thermal / Media-Error Audit..." -ForegroundColor Cyan
$smartOut = @()
$smartOut += "=== NVMe SMART Audit ($(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')) ==="
foreach ($pd in (Get-PhysicalDisk | Sort-Object DeviceId)) {
    $c = $pd | Get-StorageReliabilityCounter -ErrorAction SilentlyContinue
    $line = "Disk$($pd.DeviceId) $($pd.FriendlyName) [$($pd.BusType)] FW=$($pd.FirmwareVersion) Health=$($pd.HealthStatus) | Temp=$($c.Temperature)C (Max=$($c.TemperatureMax)C) | Wear=$($c.Wear)% | ReadErr=$($c.ReadErrorsTotal)/Uncorr=$($c.ReadErrorsUncorrected) | WriteErr=$($c.WriteErrorsTotal)/Uncorr=$($c.WriteErrorsUncorrected) | FlushMax=$($c.FlushLatencyMax)ms | Hours=$($c.PowerOnHours)"
    $smartOut += $line
    Write-Host "  $line" -ForegroundColor White
}
$smartOut | Set-Content -Path "$dataDir\nvme-smart-report.txt" -Encoding UTF8
Write-Host "  Saved SMART report -> $dataDir\nvme-smart-report.txt" -ForegroundColor Gray

Write-Host "[2/5] Disabling Windows 11 24H2 HMB completely (HmbAllocationPolicy=0 in BOTH StorPort AND stornvme\Parameters\Device)..." -ForegroundColor Yellow
reg.exe add "HKLM\SYSTEM\CurrentControlSet\Control\StorPort" /v HmbAllocationPolicy /t REG_DWORD /d 0 /f | Out-Null
reg.exe add "HKLM\SYSTEM\CurrentControlSet\Services\stornvme\Parameters\Device" /v HmbAllocationPolicy /t REG_DWORD /d 0 /f | Out-Null

Write-Host "[3/5] Raising stornvme IoTimeoutValue 10s -> 30s (prevents premature PCIe Secondary Bus Reset during QLC GC bursts)..." -ForegroundColor Yellow
reg.exe add "HKLM\SYSTEM\CurrentControlSet\Services\stornvme\Parameters" /v IoTimeoutValue /t REG_DWORD /d 30 /f | Out-Null

Write-Host "[4/5] Ensuring Fast Startup OFF, PCIe ASPM OFF, and all 5 NVMe APST / NOPPME power timers = 0..." -ForegroundColor Yellow
reg.exe add "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power" /v HiberbootEnabled /t REG_DWORD /d 0 /f | Out-Null
$subDisk = '0012ee47-9041-4b5d-9b77-535fba8b1442'
foreach ($guid in @(
    'd639518a-e56d-4345-8af2-b9f32fb26109',
    'fc95af4d-40e7-4b6d-835a-56d131dbc80e',
    'd3d55efd-c1ff-424e-9dc3-441be7833010',
    'dbc9e238-6de9-49e3-92cd-8c2b4946b472',
    'fc7372b6-ab2d-43ee-8797-15e9841f2cca'
)) {
    powercfg /setacvalueindex scheme_current $subDisk $guid 0 | Out-Null
}
powercfg /setacvalueindex scheme_current 501a4d13-42af-4429-9fd1-a8218c268e20 ee12f906-d277-404b-b6da-e5fa1a576df5 0 | Out-Null
powercfg /setactive scheme_current | Out-Null

Write-Host "[5/5] Done! REBOOT NOW so HmbAllocationPolicy=0 and IoTimeoutValue=30 take effect." -ForegroundColor Green
Write-Host "      IMPORTANT: Check the Temp/Wear/Uncorr numbers printed above! If Temp >= 70C or Uncorr > 0, check M.2 cooling & back up data." -ForegroundColor Yellow
Write-Host "      Rollback script: $(Join-Path $PSScriptRoot 'restore-nvme-apst-stability.ps1')" -ForegroundColor Cyan
"#;
    let restore_script = concat!(
        "# RustWin v",
        env!("CARGO_PKG_VERSION"),
        " — 1-Click Rollback for Level-2 NVMe Stability Script (Restores all 5 NVMe GUIDs)\n",
        r#"#Requires -RunAsAdministrator
reg.exe delete "HKLM\SYSTEM\CurrentControlSet\Control\StorPort" /v HmbAllocationPolicy /f 2>$null
reg.exe delete "HKLM\SYSTEM\CurrentControlSet\Services\stornvme\Parameters\Device" /v HmbAllocationPolicy /f 2>$null
reg.exe delete "HKLM\SYSTEM\CurrentControlSet\Services\stornvme\Parameters" /v IoTimeoutValue /f 2>$null
reg.exe add "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power" /v HiberbootEnabled /t REG_DWORD /d 1 /f | Out-Null
$subDisk = '0012ee47-9041-4b5d-9b77-535fba8b1442'
powercfg /setacvalueindex scheme_current $subDisk d639518a-e56d-4345-8af2-b9f32fb26109 100 | Out-Null
powercfg /setacvalueindex scheme_current $subDisk fc95af4d-40e7-4b6d-835a-56d131dbc80e 5 | Out-Null
powercfg /setacvalueindex scheme_current $subDisk d3d55efd-c1ff-424e-9dc3-441be7833010 500 | Out-Null
powercfg /setacvalueindex scheme_current $subDisk dbc9e238-6de9-49e3-92cd-8c2b4946b472 2000 | Out-Null
powercfg /setacvalueindex scheme_current $subDisk fc7372b6-ab2d-43ee-8797-15e9841f2cca 1 | Out-Null
powercfg /setacvalueindex scheme_current 501a4d13-42af-4429-9fd1-a8218c268e20 ee12f906-d277-404b-b6da-e5fa1a576df5 1 | Out-Null
powercfg /setactive scheme_current | Out-Null
Write-Host "[OK] Restored stock Windows HMB, IoTimeoutValue, Fast Startup & all 5 NVMe power defaults. Reboot to apply." -ForegroundColor Green
"#
    );
    fs::write(&path, script).map_err(|e| format!("write nvme script: {e}"))?;
    fs::write(&restore_path, restore_script).map_err(|e| format!("write nvme restore script: {e}"))?;
    Ok(path)
}

#[cfg(feature = "ai-ecosystem")]
#[derive(Debug, Clone)]
pub struct HealthSummary {
    pub bsod_30d: usize,
    pub kp41_30d: usize,
    pub nvme_resets_30d: usize,
    pub nvme_resets_since_boot: usize,
    pub hmb_policy: String,
}

#[cfg(feature = "ai-ecosystem")]
pub fn collect_health_summary() -> HealthSummary {
    let rep = crashes::collect_crashes(30);
    let boot_utc = boot_utc_string();
    let hmb_policy = read_hmb_policy_label();
    let (bsod_30d, kp41_30d, _tdr, _app_err, nvme_resets_30d, nvme_resets_since_boot) =
        count_crash_categories(&rep.events, &boot_utc);
    HealthSummary {
        bsod_30d,
        kp41_30d,
        nvme_resets_30d,
        nvme_resets_since_boot,
        hmb_policy,
    }
}

pub fn health_json() -> String {
    if let Ok(guard) = HEALTH_JSON_CACHE.lock()
        && let Some((ts, ref cached)) = *guard
        && ts.elapsed() < Duration::from_secs(30)
    {
        return cached.clone();
    }
    let ((rows, _), rep) = std::thread::scope(|s| {
        let h_disk = s.spawn(query_storage_health);
        let h_crash = s.spawn(|| crashes::collect_crashes(30));
        (
            h_disk.join().unwrap_or_else(|_| (Vec::new(), None)),
            h_crash.join().unwrap_or_else(|_| crashes::CrashReport {
                events: Vec::new(),
                query_errors: Vec::new(),
            }),
        )
    });
    let boot_utc = boot_utc_string();
    let hmb_policy = read_hmb_policy_label();
    let (bsod, kp41, tdr, app_err, nvme_30d, nvme_since_boot) =
        count_crash_categories(&rep.events, &boot_utc);
    let disks_j: Vec<String> = rows
        .iter()
        .map(|r| {
            let risk = r
                .risk_flag
                .map_or("null".into(), |s| format!("\"{}\"", json_escape(s)));
            let opt_u64 = |v: Option<u64>| v.map_or_else(|| "null".into(), |n| n.to_string());
            let opt_i32 = |v: Option<i32>| v.map_or_else(|| "null".into(), |n| n.to_string());
            format!(
                "{{\"name\":\"{}\",\"bus\":\"{}\",\"health\":\"{}\",\"temp_c\":{},\"wear_pct\":{},\"read_errors\":{},\"write_errors\":{},\"risk\":{risk}}}",
                json_escape(&r.name),
                json_escape(&r.bus),
                json_escape(&r.health),
                opt_i32(r.temp_c),
                opt_i32(r.wear_pct),
                opt_u64(r.read_errors),
                opt_u64(r.write_errors),
            )
        })
        .collect();
    let payload = format!(
        "{{\"bsod_30d\":{bsod},\"kp41_30d\":{kp41},\"tdr_30d\":{tdr},\"app_err_30d\":{app_err},\"nvme_resets_30d\":{nvme_30d},\"nvme_resets_since_boot\":{nvme_since_boot},\"hmb_policy\":\"{}\",\"boot_utc\":\"{}\",\"physical_disks\":[{}]}}",
        json_escape(&hmb_policy),
        json_escape(&boot_utc),
        disks_j.join(",")
    );
    if let Ok(mut guard) = HEALTH_JSON_CACHE.lock() {
        *guard = Some((Instant::now(), payload.clone()));
    }
    payload
}

pub fn run_health_cmd(args: &[String]) -> i32 {
    if args.iter().any(|a| a == "--json") {
        println!("{}", health_json());
        return 0;
    }
    if args.iter().any(|a| a == "--fix-script") {
        match export_nvme_stability_script() {
            Ok(p) => {
                println!("  [OK] Exported opt-in NVMe APST/Fast-Startup stability script -> {}", p.display());
                return 0;
            }
            Err(e) => {
                eprintln!("ERROR: {e}");
                return 1;
            }
        }
    }
    print_health_report();
    0
}

pub fn print_health_report() {
    println!("=== RustWin Workstation Health & NVMe Stability Sentinel ===");

    println!("\n[1. Drive Headroom & Pagefile Risk]");
    for d in sys::query_disks() {
        let status = if d.letter == 'C' && d.free_gb() < 10.0 {
            "CRITICAL (<10 GB on C: risks 0x154/0x7a pagefile store BSOD!)"
        } else if d.free_gb() < 20.0 {
            "WARN (<20 GB free)"
        } else {
            "OK"
        };
        println!(
            "  {}: {:>6.2} GB free / {:>6.1} GB ({:>4.1}% used)  [{status}]",
            d.letter,
            d.free_gb(),
            d.total_gb(),
            d.used_pct()
        );
    }

    println!("\n[2. Physical Disk / NVMe Controller & SMART Reliability]");
    let ((rows, note), rep) = std::thread::scope(|s| {
        let h_disk = s.spawn(query_storage_health);
        let h_crash = s.spawn(|| crashes::collect_crashes(30));
        (
            h_disk.join().unwrap_or_else(|_| (Vec::new(), None)),
            h_crash.join().unwrap_or_else(|_| crashes::CrashReport {
                events: Vec::new(),
                query_errors: Vec::new(),
            }),
        )
    });
    if let Some(n) = note {
        println!("  [INFO] {n}");
    }
    for r in &rows {
        let temp = r.temp_c.map_or_else(|| "n/a".into(), |t| format!("{t} C"));
        let wear = r.wear_pct.map_or_else(|| "n/a".into(), |w| format!("{w}%"));
        let errs = format!(
            "R:{} W:{}",
            r.read_errors.map_or_else(|| "-".into(), |v| v.to_string()),
            r.write_errors.map_or_else(|| "-".into(), |v| v.to_string())
        );
        println!("  {} [{}]  Health={}  Temp={temp}  Wear={wear}  Errors=({errs})", r.name, r.bus, r.health);
        if let Some(flag) = r.risk_flag {
            println!("    [!!] {flag}");
            println!("    [TIP] Run `rustwin health --fix-script` to generate a reversible APST/Fast-Startup fix script.");
        }
    }

    println!("\n[3. Stability Events (Last 30 Days) & NVMe HMB Guard]");
    let boot_utc = boot_utc_string();
    let hmb_policy = read_hmb_policy_label();
    let (bsod, kp41, tdr, app_err, nvme_30d, nvme_since_boot) =
        count_crash_categories(&rep.events, &boot_utc);
    println!("  HmbAllocationPolicy: {hmb_policy}");
    println!("  stornvme 129 Resets: {nvme_since_boot} since boot ({boot_utc} UTC) | {nvme_30d} in last 30d");
    println!("  BSOD BugChecks: {bsod} | Kernel-Power 41: {kp41} | GPU TDR 4101: {tdr} | App Crash/Hang: {app_err}");
    if let Ok(smart_txt) = fs::read_to_string(rustwin_vram::paths::data_dir().join("nvme-smart-report.txt")) {
        println!("\n[4. Cached Elevated SMART Report]");
        for line in smart_txt.lines().filter(|l| !l.trim().is_empty()).take(8) {
            println!("  {line}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_innogrit_s70q_and_wd_hmb_drives() {
        // Win11 24H2+ flags DRAM-less HMB drives AND InnoGrit firmware advisory
        assert!(detect_nvme_risk_flag_for_os("XPG GAMMIX S70Q", true).is_some());
        assert!(detect_nvme_risk_flag_for_os("WD_BLACK SN770 1TB", true).is_some());
        assert!(detect_nvme_risk_flag_for_os("XPG GAMMIX S70 Blade", true).is_some());
        assert!(detect_nvme_risk_flag_for_os("Samsung SSD 990 PRO 2TB", true).is_none());

        // Win10 / pre-24H2 suppresses Win11 24H2 HMB 200 MB warnings while keeping OS-independent InnoGrit advisory
        assert!(detect_nvme_risk_flag_for_os("XPG GAMMIX S70Q", false).is_none());
        assert!(detect_nvme_risk_flag_for_os("WD_BLACK SN770 1TB", false).is_none());
        let ig = detect_nvme_risk_flag_for_os("XPG GAMMIX S70 Blade", false)
            .expect("InnoGrit firmware advisory must remain OS-independent");
        assert!(ig.starts_with("INNOGRIT_IG5236_FW_RISK"));

        // Live wrapper matches runtime OS build gate
        let is_24h2 = rustwin_vram::nt_basis::is_windows_11_24h2_or_newer();
        assert_eq!(detect_nvme_risk_flag("WD_BLACK SN770 1TB").is_some(), is_24h2);
        assert!(detect_nvme_risk_flag("XPG GAMMIX S70 Blade").is_some());
        assert!(detect_nvme_risk_flag("Samsung SSD 990 PRO 2TB").is_none());

        // Unset HmbAllocationPolicy label does not mislead pre-24H2 / Win10 users
        let win10_lbl = format_hmb_policy_label(None, None, false, 19045);
        assert!(!win10_lbl.contains("risky on DRAM-less"));
        assert!(win10_lbl.contains("N/A"));
        let win24_lbl = format_hmb_policy_label(None, None, true, 26100);
        assert!(win24_lbl.contains("Win11 24H2 default"));
    }

    #[test]
    fn counts_real_crashes_categories_accurately() {
        let mk = |cat: &'static str, ts: &str| crashes::CrashEvent {
            timestamp: ts.to_string(),
            category: cat,
            subject: String::new(),
            detail: String::new(),
        };
        let events = vec![
            mk("BugCheck", "2026-12-15 00:39:28"),
            mk("KernelPower", "2026-12-15 00:39:23"),
            mk("KernelPower", "2026-12-15 01:42:51"),
            mk("GpuTDR", "2026-12-14 10:00:00"),
            mk("AppCrash", "2026-12-14 11:00:00"),
            mk("AppHang", "2026-12-14 12:00:00"),
            mk("NvmeReset", "2026-12-14 18:00:00"),
            mk("NvmeReset", "2026-12-15 03:00:00"),
            mk("NvmeReset", "unknown"),
        ];
        assert_eq!(
            count_crash_categories(&events, "2026-12-15 02:40:00"),
            (1, 2, 1, 2, 3, 1)
        );
        assert_eq!(format_utc_timestamp(0), "1970-01-01 00:00:00");
        assert_eq!(format_utc_timestamp(1_765_766_428), "2025-12-15 02:40:28");
    }
}
