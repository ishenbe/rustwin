//! `rustwin services` — 3-Tier Windows 11 Legacy Services & Scheduled Tasks Migration Engine.
//!
//! Audits live Windows Services and telemetry Scheduled Tasks against the verified Doctrine v6.0
//! 3-tier safety matrix:
//! - Tier A (Replaceable): Legacy bloat/telemetry/indexers superseded by native RustWin modules
//! - Tier B (Demand-Start): Conditional services safe to set `Manual` (never blindly disabled)
//! - Tier C (Protected NT Kernel): Critical OS/Security/Update/Audio/CUDA/WSL services (NEVER touched)
//!
//! Strictly honors the no-UAC-bypass rule: `rustwin` never mutates `HKLM` silently; instead it
//! exports a human-readable, backed-up `migrate-windows-services.ps1` plus a 1-click paired
//! `restore-windows-services.ps1` script for explicit elevated review & execution.

use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::sys::{json_escape, query_win32_services};

static SERVICES_JSON_CACHE: Mutex<Option<(Instant, String)>> = Mutex::new(None);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceTier {
    Replaceable,
    DemandStart,
    Protected,
}

impl ServiceTier {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Replaceable => "tier_a",
            Self::DemandStart => "tier_b",
            Self::Protected => "tier_c",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ServiceRule {
    pub prefix: &'static str, // Exact match or per-user `<prefix>_<LUID>` prefix
    pub tier: ServiceTier,
    pub target_start: &'static str, // "Disabled" | "Manual" | "Protected"
    pub rustwin_replacement: &'static str,
    pub caveat: &'static str,
}

pub const SERVICE_CATALOG: &[ServiceRule] = &[
    // --- Tier A: Superseded by RustWin or pure telemetry/bloat ---
    ServiceRule {
        prefix: "WSearch",
        tier: ServiceTier::DemandStart,
        target_start: "Manual",
        rustwin_replacement: "Demand-start (rustyfiles MFT search handles fast lookup; keeps Win11 Settings search intact)",
        caveat: "Kept Manual so Windows Settings internal search bar keeps working.",
    },
    ServiceRule {
        prefix: "cbdhsvc",
        tier: ServiceTier::DemandStart,
        target_start: "Manual",
        rustwin_replacement: "Demand-start (RustWin Clip provides secret-safe history without breaking Win+V)",
        caveat: "Kept Manual so native Win+V stays available alongside RustWin Clip.",
    },
    ServiceRule {
        prefix: "OneSyncSvc",
        tier: ServiceTier::Replaceable,
        target_start: "Disabled",
        rustwin_replacement: "Not needed (no stock Mail/Calendar)",
        caveat: "Per-user template disabled; only affects built-in Mail/People/Calendar sync.",
    },
    ServiceRule {
        prefix: "CDPSvc",
        tier: ServiceTier::Replaceable,
        target_start: "Disabled",
        rustwin_replacement: "Not needed (local workstation)",
        caveat: "Only affects Windows Nearby Sharing / cross-device timeline.",
    },
    ServiceRule {
        prefix: "CDPUserSvc",
        tier: ServiceTier::Replaceable,
        target_start: "Disabled",
        rustwin_replacement: "Not needed (local workstation)",
        caveat: "Per-user Connected Devices template disabled permanently across reboots.",
    },
    // NOTE: WpnService / WpnUserService are intentionally preserved because Win11 24H2 unpackaged
    // Win32 cannot use WinRT UserNotificationListener and `wpn_toast.rs` reads `wpndatabase.db`
    // read-only — disabling them would blind Telegram/Brave/Discord toasts.
    ServiceRule {
        prefix: "XblAuthManager",
        tier: ServiceTier::DemandStart,
        target_start: "Manual",
        rustwin_replacement: "Kept on-demand (required by Game Pass & AMD X3D V-Cache)",
        caveat: "Demand-start only: preserves Xbox Game Pass, Forza, Minecraft & AMD 3D V-Cache parking.",
    },
    ServiceRule {
        prefix: "XblGameSave",
        tier: ServiceTier::DemandStart,
        target_start: "Manual",
        rustwin_replacement: "Kept on-demand (Xbox cloud saves)",
        caveat: "Demand-start only: zero idle footprint unless a Game Pass title runs.",
    },
    ServiceRule {
        prefix: "XboxGipSvc",
        tier: ServiceTier::DemandStart,
        target_start: "Manual",
        rustwin_replacement: "Kept on-demand (Xbox wireless controllers)",
        caveat: "Demand-start only: preserves Xbox controller dongles & Bluetooth gamepads.",
    },
    ServiceRule {
        prefix: "XboxNetApiSvc",
        tier: ServiceTier::DemandStart,
        target_start: "Manual",
        rustwin_replacement: "Kept on-demand (Xbox Live networking)",
        caveat: "Demand-start only: preserves Game Pass multiplayer.",
    },
    ServiceRule {
        prefix: "BcastDVRUserService",
        tier: ServiceTier::Replaceable,
        target_start: "Disabled",
        rustwin_replacement: "RustWin Snip Editor (rustwin-palette --snip, 0-VRAM)",
        caveat: "Eliminates GameDVR / Xbox Broadcast FPS-stutter hooks permanently.",
    },
    ServiceRule {
        prefix: "UdkUserSvc",
        tier: ServiceTier::Replaceable,
        target_start: "Disabled",
        rustwin_replacement: "RustWin Stage B Shell (explorer.exe = 0)",
        caveat: "Stock UWP Desktop Kit helper unused under RustWin Shell.",
    },
    ServiceRule {
        prefix: "NPSMSvc",
        tier: ServiceTier::Replaceable,
        target_start: "Disabled",
        rustwin_replacement: "RustWin WASAPI Audio Mixer & Top Bar",
        caveat: "Stock Windows Now-Playing flyout helper.",
    },
    ServiceRule {
        prefix: "PimIndexMaintenanceSvc",
        tier: ServiceTier::Replaceable,
        target_start: "Disabled",
        rustwin_replacement: "Not needed (stock People/Contacts DB unused)",
        caveat: "Per-user template disabled permanently.",
    },
    ServiceRule {
        prefix: "UnistoreSvc",
        tier: ServiceTier::Replaceable,
        target_start: "Disabled",
        rustwin_replacement: "Not needed (stock Mail/People store unused)",
        caveat: "Per-user template disabled permanently.",
    },
    ServiceRule {
        prefix: "UserDataSvc",
        tier: ServiceTier::Replaceable,
        target_start: "Disabled",
        rustwin_replacement: "Not needed (stock Mail/Calendar store unused)",
        caveat: "Per-user template disabled permanently.",
    },
    ServiceRule {
        prefix: "SysMain",
        tier: ServiceTier::DemandStart,
        target_start: "Manual",
        rustwin_replacement: "Demand-start (opt-in disable for QLC NVMe write-spike debugging)",
        caveat: "Kept on-demand by default per Microsoft guidance; opt-in disable only for QLC NVMe GC debugging.",
    },
    ServiceRule {
        prefix: "SSDPSRV",
        tier: ServiceTier::Replaceable,
        target_start: "Disabled",
        rustwin_replacement: "Hardening (stops UPnP/SSDP broadcast chatter)",
        caveat: "Only needed for UPnP smart-TV auto-discovery.",
    },
    ServiceRule {
        prefix: "lmhosts",
        tier: ServiceTier::Replaceable,
        target_start: "Disabled",
        rustwin_replacement: "Modern DNS (removes legacy NetBIOS over TCP/IP)",
        caveat: "Only needed for legacy SMBv1/WINS corporate networks.",
    },
    ServiceRule {
        prefix: "WbioSrvc",
        tier: ServiceTier::DemandStart,
        target_start: "Manual",
        rustwin_replacement: "Kept on-demand (preserves Windows Hello fingerprint & IR)",
        caveat: "Never disabled by default: required by laptop fingerprint readers & Windows Hello IR cameras.",
    },
    ServiceRule {
        prefix: "whesvc",
        tier: ServiceTier::Replaceable,
        target_start: "Disabled",
        rustwin_replacement: "rustwin health (local-only sentinel)",
        caveat: "Microsoft Windows Health & Optimized Experiences telemetry.",
    },
    ServiceRule {
        prefix: "WSAIFabricSvc",
        tier: ServiceTier::Replaceable,
        target_start: "Disabled",
        rustwin_replacement: "Local CUDA / 0-VRAM ONNX stack",
        caveat: "Windows AI Fabric / Recall / Copilot background service.",
    },
    ServiceRule {
        prefix: "DiagTrack",
        tier: ServiceTier::Replaceable,
        target_start: "Disabled",
        rustwin_replacement: "rustwind local telemetry (0 upload)",
        caveat: "Stops Microsoft telemetry uploads.",
    },
    ServiceRule {
        prefix: "WerSvc",
        tier: ServiceTier::Replaceable,
        target_start: "Disabled",
        rustwin_replacement: "rustwin crashes (EventLog + BSOD audit)",
        caveat: "Kernel BSOD dumps still work via Pagefile.",
    },
    ServiceRule {
        prefix: "MapsBroker",
        tier: ServiceTier::Replaceable,
        target_start: "Disabled",
        rustwin_replacement: "Not needed (offline Maps unused)",
        caveat: "Only breaks offline Windows Maps downloads.",
    },
    ServiceRule {
        prefix: "RemoteRegistry",
        tier: ServiceTier::Replaceable,
        target_start: "Disabled",
        rustwin_replacement: "Hardening (blocks remote registry reads)",
        caveat: "Improves workstation security.",
    },
    ServiceRule {
        prefix: "Fax",
        tier: ServiceTier::Replaceable,
        target_start: "Disabled",
        rustwin_replacement: "Legacy analog fax unused",
        caveat: "None unless analog fax modem attached.",
    },
    ServiceRule {
        prefix: "RetailDemo",
        tier: ServiceTier::Replaceable,
        target_start: "Disabled",
        rustwin_replacement: "Kiosk demo mode unused",
        caveat: "None on non-kiosk PCs.",
    },
    // --- Tier B: Demand-Start Manual Floor ---
    ServiceRule {
        prefix: "Spooler",
        tier: ServiceTier::DemandStart,
        target_start: "Manual",
        rustwin_replacement: "Demand-start (keeps Print-to-PDF working)",
        caveat: "Set Manual rather than Disabled if using Print to PDF.",
    },
    ServiceRule {
        prefix: "StiSvc",
        tier: ServiceTier::DemandStart,
        target_start: "Manual",
        rustwin_replacement: "Demand-start (scanner WIA only on demand)",
        caveat: "Starts automatically if a scanner is plugged in.",
    },
    ServiceRule {
        prefix: "InstallService",
        tier: ServiceTier::DemandStart,
        target_start: "Manual",
        rustwin_replacement: "Demand-start (MS Store only when opened)",
        caveat: "Stops idle Store polling; starts automatically if Store is launched.",
    },
    // --- Tier C: Strictly Protected NT Kernel / Dev / GPU ---
    ServiceRule {
        prefix: "WinDefend",
        tier: ServiceTier::Protected,
        target_start: "Protected",
        rustwin_replacement: "CORE SECURITY — NEVER DISABLE",
        caveat: "Real-time AV protection.",
    },
    ServiceRule {
        prefix: "wuauserv",
        tier: ServiceTier::Protected,
        target_start: "Protected",
        rustwin_replacement: "CORE SERVICING — NEVER DISABLE",
        caveat: "Windows Update & Store dependencies.",
    },
    ServiceRule {
        prefix: "EventLog",
        tier: ServiceTier::Protected,
        target_start: "Protected",
        rustwin_replacement: "CORE DIAGNOSTICS — NEVER DISABLE",
        caveat: "Required by rustwin crashes & Windows networking.",
    },
    ServiceRule {
        prefix: "AudioSrv",
        tier: ServiceTier::Protected,
        target_start: "Protected",
        rustwin_replacement: "CORE AUDIO — NEVER DISABLE",
        caveat: "Required by WASAPI and real-time audio apps.",
    },
    ServiceRule {
        prefix: "NVDisplay.ContainerLocalSystem",
        tier: ServiceTier::Protected,
        target_start: "Protected",
        rustwin_replacement: "GPU DISPLAY/G-SYNC — NEVER DISABLE",
        caveat: "Required by NVIDIA Control Panel & 3D profiles.",
    },
    ServiceRule {
        prefix: "WSLService",
        tier: ServiceTier::Protected,
        target_start: "Protected",
        rustwin_replacement: "WSL2 / DOCKER — NEVER DISABLE",
        caveat: "Required by WSL2 & containers.",
    },
    ServiceRule {
        prefix: "LxssManager",
        tier: ServiceTier::Protected,
        target_start: "Protected",
        rustwin_replacement: "WSL1 / WSL2 (WIN10 INBOX) — NEVER DISABLE",
        caveat: "Required by Windows 10 inbox WSL1/WSL2 & containers.",
    },
    ServiceRule {
        prefix: "AppXSvc",
        tier: ServiceTier::Protected,
        target_start: "Protected",
        rustwin_replacement: "MSIX / TERMINAL RUNTIME — NEVER DISABLE",
        caveat: "Required by Windows Terminal, Store, codecs.",
    },
];

#[derive(Debug, Clone)]
pub struct LiveServiceRow {
    pub name: String,
    pub display_name: String,
    pub state: String,
    pub start_mode: String,
    pub pid: u32,
    pub tier: ServiceTier,
    pub target_start: &'static str,
    pub replacement: &'static str,
    pub caveat: &'static str,
    pub action_needed: bool,
}

fn match_rule(service_name: &str) -> Option<&'static ServiceRule> {
    let bytes = service_name.as_bytes();
    SERVICE_CATALOG.iter().find(|r| {
        let pb = r.prefix.as_bytes();
        bytes.eq_ignore_ascii_case(pb)
            || (bytes.len() > pb.len() + 1
                && bytes.get(..pb.len()).is_some_and(|p| p.eq_ignore_ascii_case(pb))
                && bytes.get(pb.len()) == Some(&b'_'))
    })
}

pub fn collect_audited_services() -> Vec<LiveServiceRow> {
    let live = query_win32_services(|name| match_rule(name).is_some());
    let mut rows = Vec::with_capacity(live.len());
    for svc in live {
        let Some(rule) = match_rule(&svc.name) else {
            continue;
        };
        let action_needed = match rule.tier {
            ServiceTier::Replaceable => {
                (rule.target_start == "Disabled" && !svc.start_mode.eq_ignore_ascii_case("Disabled"))
                    || (rule.target_start == "Manual" && svc.start_mode.eq_ignore_ascii_case("Auto"))
            }
            ServiceTier::DemandStart => {
                rule.target_start == "Manual" && svc.start_mode.eq_ignore_ascii_case("Auto")
            }
            ServiceTier::Protected => false,
        };
        rows.push(LiveServiceRow {
            name: svc.name,
            display_name: svc.display_name,
            state: svc.state.to_string(),
            start_mode: svc.start_mode.to_string(),
            pid: svc.pid,
            tier: rule.tier,
            target_start: rule.target_start,
            replacement: rule.rustwin_replacement,
            caveat: rule.caveat,
            action_needed,
        });
    }

    rows.sort_by(|a, b| {
        let ord_tier = |t: ServiceTier| match t {
            ServiceTier::Replaceable => 0u8,
            ServiceTier::DemandStart => 1u8,
            ServiceTier::Protected => 2u8,
        };
        ord_tier(a.tier)
            .cmp(&ord_tier(b.tier))
            .then_with(|| b.action_needed.cmp(&a.action_needed))
            .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
    });
    rows
}

fn is_per_user_service(prefix: &str) -> bool {
    matches!(
        prefix,
        "cbdhsvc"
            | "OneSyncSvc"
            | "CDPUserSvc"
            | "BcastDVRUserService"
            | "UdkUserSvc"
            | "NPSMSvc"
            | "PimIndexMaintenanceSvc"
            | "UnistoreSvc"
            | "UserDataSvc"
    )
}

/// Renders the PowerShell `$plan = @(...)` table strictly from `SERVICE_CATALOG` (single source of truth!).
/// Guarantees `Protected` services are excluded and `DemandStart` (`WbioSrvc`, `SysMain`, `Xbl*`, `WSearch`, `cbdhsvc`)
/// are NEVER set to `Disabled`.
pub(crate) fn build_migration_plan_ps() -> String {
    let mut lines = Vec::new();
    for rule in SERVICE_CATALOG {
        if rule.tier == ServiceTier::Protected {
            continue;
        }
        let target = match rule.tier {
            ServiceTier::DemandStart => "Manual",
            ServiceTier::Replaceable => rule.target_start,
            ServiceTier::Protected => continue,
        };
        let per_user = if is_per_user_service(rule.prefix) { "$true" } else { "$false" };
        let note = rule.rustwin_replacement.replace('\'', "''");
        lines.push(format!(
            "  @{{ Prefix='{}'; Target='{}'; PerUser={}; Note='{}' }}",
            rule.prefix, target, per_user, note
        ));
    }
    lines.join(",\n")
}

pub fn export_migration_scripts() -> Result<(PathBuf, PathBuf), String> {
    let base = rustwin_vram::paths::install_dir();
    let data = rustwin_vram::paths::data_dir();
    let _ = fs::create_dir_all(&base);
    let _ = fs::create_dir_all(&data);
    let migrate_path = base.join("migrate-windows-services.ps1");
    let restore_path = base.join("restore-windows-services.ps1");

    let plan_entries = build_migration_plan_ps();
    let migrate_ps = format!(
        r#"# RustWin OS — Audited Windows Services & Scheduled Tasks Migration (Single Source of Truth)
# Run in an Elevated PowerShell (Administrator) ONLY after reviewing the list below.
# Snapshots ALL targeted services, per-user HKLM template keys, & scheduled tasks BEFORE making any mutation
# (fail-closed) to <install>\data\services-backup-v2.json so restore-windows-services.ps1 reverts them 100%.
# NEVER touches Tier C services (Defender, Update, EventLog, Audio/MMCSS, NVIDIA, WSL2, AppX).
# NEVER disables Windows Hello (WbioSrvc), SysMain, Xbox Live/GamePass (Xbl*), WSearch, or cbdhsvc.

#Requires -RunAsAdministrator
$ErrorActionPreference = 'Continue'
$backupPath = Join-Path $PSScriptRoot 'data\services-backup-v2.json'
New-Item -ItemType Directory -Force -Path (Split-Path $backupPath -Parent) | Out-Null

$plan = @(
{plan_entries}
)

$tasks = @(
  '\Microsoft\Windows\Application Experience\Microsoft Compatibility Appraiser',
  '\Microsoft\Windows\Application Experience\ProgramDataUpdater',
  '\Microsoft\Windows\Application Experience\SdbinstMergeDbTask',
  '\Microsoft\Windows\Customer Experience Improvement Program\Consolidator',
  '\Microsoft\Windows\Customer Experience Improvement Program\UsbCeip',
  '\Microsoft\Windows\DiskDiagnostic\Microsoft-Windows-DiskDiagnosticDataCollector',
  '\Microsoft\Windows\Shell\IndexerAutomaticMaintenance',
  '\Microsoft\Windows\Shell\CreateObjectTask',
  '\Microsoft\Windows\CloudExperienceHost\CreateObjectTask'
)"#
    ) + r#"

# 1. Fail-closed pre-mutation backup (live services + per-user HKLM templates + scheduled tasks)
if (-not (Test-Path $backupPath)) {
  $svcSnap = @()
  $tplSnap = @()
  foreach ($item in $plan) {
    $regPath = "HKLM:\SYSTEM\CurrentControlSet\Services\$($item.Prefix)"
    if ($item.PerUser -and (Test-Path $regPath)) {
      $curStart = (Get-ItemProperty -Path $regPath -Name Start -ErrorAction SilentlyContinue).Start
      if ($null -ne $curStart) {
        $tplSnap += [PSCustomObject]@{ Template=$item.Prefix; PriorStart=[int]$curStart }
      }
    }
    $svcs = Get-Service | Where-Object { $_.Name -ieq $item.Prefix -or $_.Name -ilike "$($item.Prefix)_*" }
    foreach ($s in $svcs) {
      $cim = Get-CimInstance Win32_Service -Filter "Name='$($s.Name)'" -ErrorAction SilentlyContinue
      if ($null -eq $cim) { continue }
      $svcSnap += [PSCustomObject]@{
        Name           = $s.Name
        Prefix         = $item.Prefix
        PerUser        = $item.PerUser
        PriorStartMode = $cim.StartMode
        PriorState     = $cim.State
      }
    }
  }
  $taskSnap = @()
  foreach ($t in $tasks) {
    $split = $t.LastIndexOf('\')
    $tp = $t.Substring(0, $split + 1)
    $tn = $t.Substring($split + 1)
    $st = Get-ScheduledTask -TaskPath $tp -TaskName $tn -ErrorAction SilentlyContinue
    if ($null -ne $st) {
      $taskSnap += [PSCustomObject]@{ TaskPath=$tp; TaskName=$tn; PriorState="$($st.State)" }
    }
  }
  $payload = [PSCustomObject]@{ Services=$svcSnap; Templates=$tplSnap; Tasks=$taskSnap }
  try {
    $tmp = "$backupPath.tmp"
    $payload | ConvertTo-Json -Depth 4 | Set-Content -Path $tmp -Encoding UTF8 -ErrorAction Stop
    Move-Item -Path $tmp -Destination $backupPath -Force -ErrorAction Stop
    Write-Host "[OK] Saved full pre-mutation backup -> $backupPath" -ForegroundColor Cyan
  } catch {
    Write-Error "ABORTED: Failed to save backup snapshot before modifying services: $_"
    exit 1
  }
}

# 2. Update per-user template keys (prevents respawn under new _LUID after reboot) + migrate live services
foreach ($item in $plan) {
  $startVal = switch ($item.Target) { 'Disabled' { 4 } 'Manual' { 3 } default { 3 } }
  if ($item.PerUser) {
    $regPath = "HKLM:\SYSTEM\CurrentControlSet\Services\$($item.Prefix)"
    if (Test-Path $regPath) {
      $curStart = (Get-ItemProperty -Path $regPath -Name Start -ErrorAction SilentlyContinue).Start
      if ($item.Target -eq 'Manual' -and $curStart -ne 2) {
        # Match UI audit rule: DemandStart templates move Auto(2) -> Manual(3) only; never re-enable Disabled(4).
      } else {
        Write-Host "[TEMPLATE] $($item.Prefix) Start=$startVal ($($item.Target))  | $($item.Note)" -ForegroundColor Magenta
        Set-ItemProperty -Path $regPath -Name Start -Type DWord -Value $startVal -ErrorAction SilentlyContinue
      }
    }
  }
  $svcs = Get-Service | Where-Object { $_.Name -ieq $item.Prefix -or $_.Name -ilike "$($item.Prefix)_*" }
  foreach ($s in $svcs) {
    if ($item.Target -eq 'Manual') {
      # Match UI audit rule: only move DemandStart services from Auto -> Manual; never re-enable Disabled ones.
      $cimNow = Get-CimInstance Win32_Service -Filter "Name='$($s.Name)'" -ErrorAction SilentlyContinue
      if ($null -eq $cimNow -or $cimNow.StartMode -ne 'Auto') { continue }
    }
    Write-Host "[MIGRATE]  $($s.Name) -> $($item.Target)  | $($item.Note)" -ForegroundColor Yellow
    Set-Service -Name $s.Name -StartupType $item.Target -ErrorAction SilentlyContinue
    if ($item.Target -eq 'Disabled') {
      $liveReg = "HKLM:\SYSTEM\CurrentControlSet\Services\$($s.Name)"
      if (Test-Path $liveReg) {
        Set-ItemProperty -Path $liveReg -Name Start -Type DWord -Value 4 -ErrorAction SilentlyContinue
      }
      if ($s.Status -eq 'Running') {
        Stop-Service -Name $s.Name -Force -ErrorAction SilentlyContinue
      }
    }
  }
}

# 3. Disable residual telemetry scheduled tasks (100% reversible via restore-windows-services.ps1; zero Appx deletion!)
foreach ($t in $tasks) {
  $split = $t.LastIndexOf('\')
  $tp = $t.Substring(0, $split + 1)
  $tn = $t.Substring($split + 1)
  Disable-ScheduledTask -TaskPath $tp -TaskName $tn -ErrorAction SilentlyContinue | Out-Null
}

Write-Host "`n[DONE] RustWin OS audited service migration complete! Zero Appx packages removed." -ForegroundColor Green
Write-Host "       Rollback anytime: $(Join-Path $PSScriptRoot 'restore-windows-services.ps1')" -ForegroundColor Cyan
"#;

    let restore_ps = r#"# RustWin OS — 1-Click Rollback for Services, Per-User Templates & Scheduled Tasks
#Requires -RunAsAdministrator
$v2Backup = Join-Path $PSScriptRoot 'data\services-backup-v2.json'
$backupPath = if (Test-Path $v2Backup) {
  $v2Backup
} else {
  Join-Path $PSScriptRoot 'data\services-backup.json'
}
if (-not (Test-Path $backupPath)) {
  Write-Error "Backup not found: $backupPath"
  exit 1
}
$snap = Get-Content $backupPath -Raw | ConvertFrom-Json
if ($null -ne $snap.Templates) {
  foreach ($tpl in $snap.Templates) {
    $rp = "HKLM:\SYSTEM\CurrentControlSet\Services\$($tpl.Template)"
    if (Test-Path $rp) {
      Write-Host "[RESTORE TEMPLATE] $($tpl.Template) Start=$($tpl.PriorStart)" -ForegroundColor Magenta
      Set-ItemProperty -Path $rp -Name Start -Type DWord -Value ([int]$tpl.PriorStart) -ErrorAction SilentlyContinue
    }
  }
}
$svcRows = if ($null -ne $snap.Services) { $snap.Services } else { $snap }
foreach ($r in $svcRows) {
  $mode = switch ($r.PriorStartMode) {
    'Auto'     { 'Automatic' }
    'Manual'   { 'Manual' }
    'Disabled' { 'Disabled' }
    default    { 'Manual' }
  }
  $targets = @()
  $exact = Get-Service -Name $r.Name -ErrorAction SilentlyContinue
  if ($null -ne $exact) { $targets += $exact }
  elseif ($r.PerUser -and $r.Prefix) {
    $targets += Get-Service | Where-Object { $_.Name -ieq $r.Prefix -or $_.Name -ilike "$($r.Prefix)_*" }
  }
  foreach ($t in $targets) {
    Write-Host "[RESTORE] $($t.Name) -> $mode" -ForegroundColor Cyan
    Set-Service -Name $t.Name -StartupType $mode -ErrorAction SilentlyContinue
    if ($r.PriorState -eq 'Running') {
      Start-Service -Name $t.Name -ErrorAction SilentlyContinue
    }
  }
}
if ($null -ne $snap.Tasks) {
  foreach ($tk in $snap.Tasks) {
    if ($tk.PriorState -ne 'Disabled') {
      Write-Host "[RESTORE TASK] $($tk.TaskPath)$($tk.TaskName) -> Enabled" -ForegroundColor Cyan
      Enable-ScheduledTask -TaskPath $tk.TaskPath -TaskName $tk.TaskName -ErrorAction SilentlyContinue | Out-Null
    }
  }
}
Write-Host "[OK] Restored all Windows services, per-user templates, and scheduled tasks from backup." -ForegroundColor Green
"#;

    fs::write(&migrate_path, migrate_ps).map_err(|e| format!("write migrate script: {e}"))?;
    fs::write(&restore_path, restore_ps).map_err(|e| format!("write restore script: {e}"))?;
    Ok((migrate_path, restore_path))
}

pub fn services_json() -> String {
    if let Ok(guard) = SERVICES_JSON_CACHE.lock()
        && let Some((ts, ref cached)) = *guard
        && ts.elapsed() < Duration::from_secs(15)
    {
        return cached.clone();
    }
    let rows = collect_audited_services();
    let tier_a_active = rows
        .iter()
        .filter(|r| r.tier == ServiceTier::Replaceable && r.action_needed)
        .count();
    let tier_b_active = rows
        .iter()
        .filter(|r| r.tier == ServiceTier::DemandStart && r.action_needed)
        .count();
    let json_rows: Vec<String> = rows
        .iter()
        .map(|r| {
            format!(
                "{{\"name\":\"{}\",\"display\":\"{}\",\"state\":\"{}\",\"start_mode\":\"{}\",\"pid\":{},\"tier\":\"{}\",\"target\":\"{}\",\"replacement\":\"{}\",\"caveat\":\"{}\",\"action_needed\":{}}}",
                json_escape(&r.name),
                json_escape(&r.display_name),
                json_escape(&r.state),
                json_escape(&r.start_mode),
                r.pid,
                r.tier.as_str(),
                r.target_start,
                json_escape(r.replacement),
                json_escape(r.caveat),
                r.action_needed
            )
        })
        .collect();
    let out = format!(
        "{{\"total\":{},\"tier_a_actionable\":{},\"tier_b_actionable\":{},\"services\":[{}]}}",
        rows.len(),
        tier_a_active,
        tier_b_active,
        json_rows.join(",")
    );
    if let Ok(mut guard) = SERVICES_JSON_CACHE.lock() {
        *guard = Some((Instant::now(), out.clone()));
    }
    out
}

pub fn run_services_cmd(args: &[String]) -> i32 {
    if args.iter().any(|a| a == "--json") {
        println!("{}", services_json());
        return 0;
    }
    if args.iter().any(|a| a == "--export-script") {
        match export_migration_scripts() {
            Ok((mig, res)) => {
                println!("  [OK] Exported audited migration script -> {}", mig.display());
                println!("  [OK] Exported paired rollback script  -> {}", res.display());
                println!("  Run in elevated PowerShell after reviewing: powershell -ExecutionPolicy Bypass -File \"{}\"", mig.display());
                0
            }
            Err(e) => {
                eprintln!("ERROR: {e}");
                1
            }
        }
    } else {
        let rows = collect_audited_services();
        println!("=== RustWin Windows Service Migration Audit ({} tracked) ===", rows.len());
        println!("{:<7} {:<26} {:<8} {:<8} {:<10} REPLACEMENT", "TIER", "SERVICE", "STATE", "START", "TARGET");
        println!("{}", "-".repeat(112));
        for r in &rows {
            let tag = match r.tier {
                ServiceTier::Replaceable => "TIER-A",
                ServiceTier::DemandStart => "TIER-B",
                ServiceTier::Protected => "SAFE-C",
            };
            let mark = if r.action_needed { "*" } else { " " };
            println!(
                "{mark}{tag:<6} {:<26} {:<8} {:<8} {:<10} {}",
                r.name, r.state, r.start_mode, r.target_start, r.replacement
            );
        }
        println!("\nTip: run `rustwin services --export-script` to generate reversible Admin migration + rollback scripts.");
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_per_user_luid_services_and_protects_tier_c() {
        assert_eq!(match_rule("cbdhsvc_7ba77").map(|r| r.tier), Some(ServiceTier::DemandStart));
        assert_eq!(match_rule("OneSyncSvc_1a2b3").map(|r| r.tier), Some(ServiceTier::Replaceable));
        assert_eq!(match_rule("WinDefend").map(|r| r.tier), Some(ServiceTier::Protected));
        assert_eq!(match_rule("LxssManager").map(|r| r.tier), Some(ServiceTier::Protected));
        assert_eq!(match_rule("NVDisplay.ContainerLocalSystem").map(|r| r.tier), Some(ServiceTier::Protected));
        assert!(match_rule("RandomUnknownSvc").is_none());
        // Regression: non-ASCII / Cyrillic service names must never panic on UTF-8 slice boundaries
        assert!(match_rule("Служба1").is_none());
        assert!(match_rule("Факс_12345").is_none());
    }

    #[test]
    fn exported_plan_matches_catalog_and_never_disables_demand_or_protected_services() {
        let plan = build_migration_plan_ps();
        for protected in ["WinDefend", "wuauserv", "EventLog", "AudioSrv", "AppXSvc", "WSLService", "LxssManager"] {
            let entry = format!("Prefix='{protected}'");
            assert!(!plan.contains(&entry), "Protected service {protected} leaked into plan!");
        }
        for demand in ["WbioSrvc", "SysMain", "XblAuthManager", "XblGameSave", "XboxGipSvc", "XboxNetApiSvc", "WSearch", "cbdhsvc"] {
            let expected = format!("Prefix='{demand}'; Target='Manual'");
            assert!(plan.contains(&expected), "DemandStart service {demand} must be Manual in exported script!");
            let forbidden = format!("Prefix='{demand}'; Target='Disabled'");
            assert!(!plan.contains(&forbidden), "DemandStart service {demand} must NEVER be Disabled!");
        }
        assert!(!plan.contains("XPG S70Q"), "Single-PC hardware string must not exist in exported script");
    }
}
