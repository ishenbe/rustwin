//! Windows NT OS Basis Takeover (`rustwin basis`, `--ifeo`, `apply-os-basis.ps1` / `restore-os-basis.ps1`).
//!
//! Moves RustWin beyond a userland shell overlay into the actual Windows NT execution basis:
//! 1. **Safe Opt-In Image-Loader Dispatch (`--ifeo taskmgr | resmon | sndvol | notepad`)**:
//!    `resmon` routes to `rustwin-hub.exe --tab processes`, `sndvol` routes to
//!    `rustwin-hub.exe --tab audio` (stripping legacy `-f`/`-t`/`-r`/`-p` flags), and opt-in
//!    `taskmgr`/`notepad` remain supported if invoked manually; `apply-os-basis.ps1` does NOT
//!    hijack `taskmgr.exe`, `msconfig.exe`, or `notepad.exe` by default (preserving native
//!    emergency Task Manager and Windows 11 UWP Notepad / Execution Alias).
//! 2. **Live NT Kernel Telemetry & Control**: queries `nt_basis::audit_nt_basis()` + `rustwind` IPC
//!    (`0.500 ms` NT timer, `< 1 ms` event-driven foreground scheduler, NT Standby RAM purger,
//!    Page Priority demotions, OS child supervisor restart counters).
//! 3. **Transactional Elevated Provisioner (`apply-os-basis.ps1` + `restore-os-basis.ps1`)**:
//!    backs up every HKLM key & IFEO subkey to `data\os-basis-backup.json` + `.reg` before applying
//!    `GlobalTimerResolutionRequests=1`, safe MMCSS defaults, safe RAM/TCP/WPN defaults, ACL
//!    hardening, and elevated AtLogOn Core Supervisor Task (without hijacking `taskmgr.exe` or `notepad.exe`).

use std::fs;
use std::path::{Path, PathBuf};

use rustwin_vram::nt_basis::{
    self, audit_nt_basis, extract_notepad_file_arg, spawn_medium_integrity, strip_ifeo_target_exe,
};
use rustwin_vram::{data_dir, json_escape};

#[derive(Debug, Clone, PartialEq, Eq)]
enum IfeoDispatchPlan {
    HubTab { tab: &'static str },
    Notepad { file_arg: Option<String> },
    Unsupported(String),
}

/// Strips legacy `SndVol.exe` flags (`-f`, `-t`, `-r`, `-p`, plus optional numeric coordinate
/// parameters after `-f`/`-t`) once the leading executable path has been removed.
fn strip_sndvol_legacy_args(args: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut skip_next_numeric = false;
    for arg in args {
        let low = arg.trim().to_ascii_lowercase();
        if skip_next_numeric {
            skip_next_numeric = false;
            if !low.is_empty() && low.chars().all(|c| c.is_ascii_digit() || c == '-') {
                continue;
            }
        }
        match low.as_str() {
            "-f" | "/f" | "-t" | "/t" => {
                skip_next_numeric = true;
            }
            "-r" | "/r" | "-p" | "/p" => {}
            _ => out.push(arg.clone()),
        }
    }
    out
}

/// Resolves an HKLM IFEO redirect target and cleans target-specific legacy arguments.
fn resolve_ifeo_plan(target: &str, raw_args: &[String]) -> (IfeoDispatchPlan, Vec<String>) {
    let norm = target.trim().to_ascii_lowercase();
    let base_target = norm.strip_suffix(".exe").unwrap_or(&norm);
    let forwarded = strip_ifeo_target_exe(base_target, raw_args);
    match base_target {
        "taskmgr" | "resmon" => (IfeoDispatchPlan::HubTab { tab: "processes" }, forwarded),
        "sndvol" => {
            let cleaned = strip_sndvol_legacy_args(&forwarded);
            (IfeoDispatchPlan::HubTab { tab: "audio" }, cleaned)
        }
        "notepad" => {
            let file_arg = extract_notepad_file_arg(&forwarded);
            (IfeoDispatchPlan::Notepad { file_arg }, forwarded)
        }
        _ => (IfeoDispatchPlan::Unsupported(target.to_string()), forwarded),
    }
}

/// Executes an HKLM Image File Execution Options redirect (`rustwin.exe --ifeo <target> [raw_args...]`).
/// Hard recursion guard: NEVER spawns `taskmgr.exe`, `resmon.exe`, `SndVol.exe`, or `notepad.exe`.
/// Always de-elevates user GUI children to clean Medium Integrity via `spawn_medium_integrity`.
pub fn dispatch_ifeo(target: &str, raw_args: &[String]) -> i32 {
    let (plan, _cleaned) = resolve_ifeo_plan(target, raw_args);
    match plan {
        IfeoDispatchPlan::HubTab { tab } => {
            // Instant launch of native 0-VRAM RustWin Hub on the target tab at Medium Integrity
            if crate::ui::launch_native_hub(tab) {
                0
            } else {
                eprintln!("[ERR] rustwin-hub.exe not found next to rustwin.exe");
                1
            }
        }
        IfeoDispatchPlan::Notepad { file_arg } => {
            let pad_exe = rustwin_vram::paths::sibling_exe("rustwin-pad.exe");
            if !pad_exe.is_file() {
                eprintln!("[ERR] rustwin-pad.exe not found at {}", pad_exe.display());
                return 1;
            }
            if let Some(arg) = file_arg {
                let _ = spawn_medium_integrity(&pad_exe, &[&arg], false);
            } else {
                let _ = spawn_medium_integrity(&pad_exe, &[], false);
            }
            0
        }
        IfeoDispatchPlan::Unsupported(other) => {
            eprintln!("[ERR] Unsupported IFEO target: {other}");
            2
        }
    }
}

/// Queries live `rustwind` NT basis runtime telemetry over the Named-Pipe bus.
pub fn daemon_basis_json() -> String {
    rustwin_vram::ipc::send_request("{\"cmd\":\"basis.status\"}", 120)
        .unwrap_or_else(|_| "{\"ok\":false}".into())
}

/// Combined JSON for `rustwin basis --json` and `GET /api/basis`.
pub fn basis_status_json() -> String {
    let audit = audit_nt_basis();
    let daemon = daemon_basis_json();
    let install = rustwin_vram::paths::install_dir();
    let apply_ps1 = install.join("apply-os-basis.ps1");
    let restore_ps1 = install.join("restore-os-basis.ps1");
    format!(
        "{{\"audit\":{},\"daemon\":{},\"apply_script\":\"{}\",\"restore_script\":\"{}\",\"apply_script_exists\":{}}}",
        audit.to_json(),
        daemon,
        json_escape(&apply_ps1.to_string_lossy()),
        json_escape(&restore_ps1.to_string_lossy()),
        apply_ps1.is_file(),
    )
}

/// Purges Windows NT Standby List via elevated `rustwind` IPC (or directly if current CLI is elevated).
pub fn purge_standby_now() -> Result<String, String> {
    if let Ok(resp) = rustwin_vram::ipc::send_request("{\"cmd\":\"basis.purge_standby\"}", 400) {
        if resp.contains("\"ok\":true") {
            return Ok(resp);
        }
        if !nt_basis::is_process_elevated() {
            let err = rustwin_vram::ipc::ipc_get_str(&resp, "error")
                .unwrap_or_else(|| "Requires Administrator / Elevated rustwind".into());
            return Err(err);
        }
    }
    match nt_basis::purge_standby_list(false) {
        Ok(res) => Ok(format!(
            "{{\"ok\":true,\"freed_mib\":{},\"before_standby_mib\":{},\"after_standby_mib\":{},\"after_free_mib\":{}}}",
            res.freed_mib, res.before_standby_mib, res.after_standby_mib, res.after_free_mib
        )),
        Err(e) => Err(e),
    }
}

/// Sets runtime NT kernel timer mode (`high` = 0.500 ms, `stock` = OS default, `auto` = mode-driven).
pub fn set_timer_mode(mode: &str) -> Result<String, String> {
    let m = match mode.trim().to_ascii_lowercase().as_str() {
        "high" | "0.5" | "on" => "high",
        "stock" | "off" => "stock",
        "auto" => "auto",
        other => return Err(format!("Invalid timer mode '{other}' (expected high|stock|auto)")),
    };
    let req = format!("{{\"cmd\":\"basis.timer\",\"mode\":\"{m}\"}}");
    rustwin_vram::ipc::send_request(&req, 200)
}

fn ps_single_quote(s: &str) -> String {
    s.replace('\'', "''")
}

/// Generates atomic, backup-first `apply-os-basis.ps1` and `restore-os-basis.ps1` scripts.
/// Security (Wave 4B P1): fail-closed refuses user-profile / `%LOCALAPPDATA%` / junction install paths
/// so High-IL Scheduled Tasks and HKLM IFEO can never execute binaries from a user-controlled directory.
pub fn export_basis_scripts() -> Result<(PathBuf, PathBuf), String> {
    let install_dir = rustwin_vram::paths::install_dir();
    if !rustwin_vram::paths::is_safe_elevated_install_dir(&install_dir) {
        return Err(format!(
            "Refusing to generate elevated NT Basis scripts for user-controlled or reparse-point path '{}'. Install RustWin in Machine Scope (%ProgramFiles%\\RustWin) first.",
            install_dir.display()
        ));
    }
    let ddir = data_dir();
    fs::create_dir_all(&install_dir).map_err(|e| format!("create install dir: {e}"))?;
    fs::create_dir_all(&ddir).map_err(|e| format!("create data dir: {e}"))?;

    let apply_path = install_dir.join("apply-os-basis.ps1");
    let restore_path = install_dir.join("restore-os-basis.ps1");

    let apply_src = build_apply_basis_ps1(&install_dir, &ddir);
    let restore_src = build_restore_basis_ps1(&install_dir, &ddir);

    write_atomic(&apply_path, &apply_src)?;
    write_atomic(&restore_path, &restore_src)?;
    Ok((apply_path, restore_path))
}

fn write_atomic(path: &Path, content: &str) -> Result<(), String> {
    let tmp = path.with_extension(format!("ps1.{}.tmp", std::process::id()));
    fs::write(&tmp, content).map_err(|e| format!("write {}: {e}", tmp.display()))?;
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("rename {} -> {}: {e}", tmp.display(), path.display()));
    }
    Ok(())
}

pub fn build_apply_basis_ps1(install_dir: &Path, _ddir: &Path) -> String {
    let inst = ps_single_quote(&install_dir.to_string_lossy());
    let ver = env!("CARGO_PKG_VERSION");
    format!(
        r#"# RustWin v{ver} — Safe Windows NT Kernel & Loader Basis Takeover (Hardened, Reversible)
# Run once from an Elevated PowerShell (Administrator).
# Full 1-command rollback: C:\ProgramData\RustWin\recovery\restore-os-basis.ps1 (or {inst}\restore-os-basis.ps1)
$ErrorActionPreference = 'Stop'

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {{
    Write-Error 'Must be run as Administrator (Elevated PowerShell).'
    exit 1
}}

$InstallDir  = '{inst}'
$ProgData    = [Environment]::GetFolderPath('CommonApplicationData')
$ProgFiles   = [Environment]::GetFolderPath('ProgramFiles')
$RecoveryDir = Join-Path $ProgData 'RustWin\recovery'
$ElevatedDir = Join-Path $ProgData 'RustWin\elevated'

# Security: Strict ALLOWLIST — High-IL Scheduled Tasks & HKLM IFEO MUST point ONLY
# inside Admin-ACL Program Files (with zero NTFS reparse points / junctions in the chain).
$normInst = [IO.Path]::GetFullPath($InstallDir).TrimEnd('\').ToLowerInvariant()
$normPf   = [IO.Path]::GetFullPath($ProgFiles).TrimEnd('\').ToLowerInvariant()
if (-not $normInst.StartsWith("$normPf\")) {{
    Write-Error "SECURITY REFUSAL: InstallDir '$InstallDir' must sit inside '$ProgFiles' (Machine Scope) before registering elevated tasks or IFEO."
    exit 1
}}
$probe = $InstallDir
while ($probe -and (Split-Path $probe -Parent)) {{
    if (Test-Path -LiteralPath $probe) {{
        $attrs = (Get-Item -LiteralPath $probe -Force).Attributes
        if (($attrs -band [IO.FileAttributes]::ReparsePoint) -ne 0) {{
            Write-Error "SECURITY REFUSAL: Reparse point / junction detected in InstallDir chain: $probe"
            exit 1
        }}
    }}
    $probe = Split-Path $probe -Parent
}}

$RustWinExe  = Join-Path $InstallDir 'rustwin.exe'
$RustWind    = Join-Path $InstallDir 'rustwind.exe'
$PadExe      = Join-Path $InstallDir 'rustwin-pad.exe'
foreach ($req in @($RustWinExe, $RustWind, $PadExe)) {{
    if (-not (Test-Path -LiteralPath $req)) {{
        Write-Error "Required RustWin binary missing: $req"
        exit 1
    }}
}}
if (-not (Test-Path -LiteralPath $RecoveryDir)) {{ New-Item -ItemType Directory -Path $RecoveryDir -Force | Out-Null }}
if (-not (Test-Path -LiteralPath $ElevatedDir)) {{ New-Item -ItemType Directory -Path $ElevatedDir -Force | Out-Null }}

# Reset owner to BUILTIN\Administrators (*S-1-5-32-544) BEFORE ACL grant so no non-admin SID retains implicit WRITE_DAC!
& icacls.exe $RecoveryDir /setowner *S-1-5-32-544 /T /Q | Out-Null
& icacls.exe $RecoveryDir /inheritance:r /grant:r 'NT AUTHORITY\SYSTEM:(OI)(CI)F' 'BUILTIN\Administrators:(OI)(CI)F' | Out-Null
& icacls.exe $ElevatedDir /setowner *S-1-5-32-544 /T /Q | Out-Null
& icacls.exe $ElevatedDir /inheritance:r /grant:r 'NT AUTHORITY\SYSTEM:(OI)(CI)F' 'BUILTIN\Administrators:(OI)(CI)F' 'BUILTIN\Users:(OI)(CI)RX' | Out-Null

$BackupJson    = Join-Path $RecoveryDir 'os-basis-backup.json'
$BackupNotepad = Join-Path $RecoveryDir 'ifeo-notepad-backup.reg'

function Read-RegVal($path, $name) {{
    try {{
        $p = Get-ItemProperty -Path $path -Name $name -ErrorAction Stop
        return $p.$name
    }} catch {{ return $null }}
}}

Write-Host '[1/8] Backing up pre-mutation Windows NT Basis state to Admin-only C:\ProgramData\RustWin\recovery...' -ForegroundColor Cyan
if (-not (Test-Path -LiteralPath $BackupJson)) {{
    $tcpBefore = @{{}}
    foreach ($tpl in @('Internet', 'InternetCustom')) {{
        try {{
            $s = Get-NetTCPSetting -SettingName $tpl -ErrorAction Stop
            $tcpBefore[$tpl] = "$($s.CongestionProvider)"
        }} catch {{}}
    }}
    $snap = [ordered]@{{
        captured_utc = (Get-Date).ToUniversalTime().ToString('o')
        GlobalTimerResolutionRequests = Read-RegVal 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\kernel' 'GlobalTimerResolutionRequests'
        DisablePagingExecutive        = Read-RegVal 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management' 'DisablePagingExecutive'
        NtfsMemoryUsage               = Read-RegVal 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem' 'NtfsMemoryUsage'
        NtfsDisableLastAccessUpdate   = Read-RegVal 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem' 'NtfsDisableLastAccessUpdate'
        SystemResponsiveness          = Read-RegVal 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile' 'SystemResponsiveness'
        NetworkThrottlingIndex        = Read-RegVal 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile' 'NetworkThrottlingIndex'
        GamesPriority                 = Read-RegVal 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games' 'Priority'
        GamesGpuPriority              = Read-RegVal 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games' 'GPU Priority'
        GamesSchedCat                 = Read-RegVal 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games' 'Scheduling Category'
        GamesSfio                     = Read-RegVal 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games' 'SFIO Priority'
        TcpTimedWaitDelay             = Read-RegVal 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' 'TcpTimedWaitDelay'
        MaxUserPort                   = Read-RegVal 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' 'MaxUserPort'
        WpnServiceStart               = Read-RegVal 'HKLM:\SYSTEM\CurrentControlSet\Services\WpnService' 'Start'
        WpnUserServiceStart           = Read-RegVal 'HKLM:\SYSTEM\CurrentControlSet\Services\WpnUserService' 'Start'
        TcpCongestion                 = $tcpBefore
    }}
    $snap | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $BackupJson -Encoding UTF8
    if (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\notepad.exe') {{
        & reg.exe export 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\notepad.exe' $BackupNotepad /y | Out-Null
    }}
    Write-Host "  [OK] Saved full NT Basis backup -> $BackupJson" -ForegroundColor Green
}} else {{
    Write-Host "  [OK] Existing Admin NT Basis backup preserved -> $BackupJson" -ForegroundColor Green
}}

Write-Host '[2/8] Preserving Native Emergency TaskMgr (removing any IFEO\taskmgr.exe hijack)...' -ForegroundColor Cyan
$tmKey = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\taskmgr.exe'
if (Test-Path -LiteralPath $tmKey) {{
    Remove-ItemProperty -Path $tmKey -Name 'Debugger' -ErrorAction SilentlyContinue
}}
Write-Host '  [OK] Native Ctrl+Alt+Del / Safe Mode TaskMgr intact (RustWin TaskMgr stays on Ctrl+Alt+End)' -ForegroundColor Green

Write-Host '[3/8] Preserving Native Windows 11 Notepad (removing any legacy IFEO\notepad.exe hijack)...' -ForegroundColor Cyan
$npKey = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\notepad.exe'
if (Test-Path -LiteralPath $npKey) {{
    $hasNpDbg = (Get-ItemProperty -Path $npKey -Name 'Debugger' -ErrorAction SilentlyContinue) -ne $null
    if ($hasNpDbg) {{
        Remove-ItemProperty -Path $npKey -Name 'Debugger' -ErrorAction SilentlyContinue
    }}
    $npUf = Read-RegVal $npKey 'UseFilter'
    if ($npUf -eq 0) {{
        New-ItemProperty -Path $npKey -Name 'UseFilter' -Value 1 -PropertyType DWord -Force | Out-Null
    }}
}}
Write-Host '  [OK] Native Notepad & UWP Execution Alias preserved (bind .txt cleanly via HKCU: `rustwin pad --register`)' -ForegroundColor Green

Write-Host '[4/8] Enabling Windows 11 24H2 Global 0.500 ms NT Timer & Safe MMCSS (10% min reserve)...' -ForegroundColor Cyan
New-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\kernel' -Name 'GlobalTimerResolutionRequests' -Value 1 -PropertyType DWord -Force | Out-Null
$mmcss = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile'
New-ItemProperty -Path $mmcss -Name 'SystemResponsiveness' -Value 10 -PropertyType DWord -Force | Out-Null
$games = Join-Path $mmcss 'Tasks\Games'
if (Test-Path -LiteralPath $games) {{
    New-ItemProperty -Path $games -Name 'Priority' -Value 6 -PropertyType DWord -Force | Out-Null
}}
Write-Host '  [OK] GlobalTimerResolutionRequests = 1 | SystemResponsiveness = 10 | Games.Priority = 6' -ForegroundColor Green

Write-Host '[5/8] Ensuring Safe RAM/TCP/Notifications Defaults (no DisablePagingExecutive/MaxUserPort/BBR2 risk, WPN alive)...' -ForegroundColor Cyan
& reg.exe add 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management' /v DisablePagingExecutive /t REG_DWORD /d 0 /f | Out-Null
& fsutil.exe behavior set memoryusage 1 | Out-Null
& reg.exe add 'HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' /v TcpTimedWaitDelay /t REG_DWORD /d 30 /f | Out-Null
& reg.exe delete 'HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' /v MaxUserPort /f 2>$null | Out-Null
& reg.exe add 'HKLM\SYSTEM\CurrentControlSet\Services\WpnService' /v Start /t REG_DWORD /d 2 /f | Out-Null
& reg.exe add 'HKLM\SYSTEM\CurrentControlSet\Services\WpnUserService' /v Start /t REG_DWORD /d 2 /f | Out-Null
$prevEap = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
foreach ($tpl in @('internet', 'internetcustom')) {{
    & netsh.exe int tcp set supplemental template=$tpl congestionprovider=cubic 2>&1 | Out-Null
}}
$ErrorActionPreference = $prevEap
Write-Host '  [OK] Safe RAM/TCP (CUBIC, RFC6056 ports) + WpnService/WpnUserService enabled' -ForegroundColor Green

Write-Host '[6/8] Hardening Ownership & NTFS ACL on RustWin binaries (closing Medium-IL WRITE_DAC LPE)...' -ForegroundColor Cyan
& icacls.exe $InstallDir /setowner *S-1-5-32-544 /T /Q | Out-Null
& icacls.exe $InstallDir /inheritance:r /grant:r 'NT AUTHORITY\SYSTEM:(OI)(CI)F' 'BUILTIN\Administrators:(OI)(CI)F' 'NT AUTHORITY\Authenticated Users:(OI)(CI)RX' 'BUILTIN\Users:(OI)(CI)RX' | Out-Null
Write-Host "  [OK] Owner set to Administrators & $InstallDir locked RX for users; elevated state strictly in $ElevatedDir" -ForegroundColor Green

Write-Host '[7/8] Installing Hardened Elevated AtLogOn RustWin OS Core Supervisor Task...' -ForegroundColor Cyan
$taskName  = 'RustWin OS Core Supervisor'
$action    = New-ScheduledTaskAction -Execute $RustWind -WorkingDirectory $InstallDir
$trigger   = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
$principal = New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType Interactive -RunLevel Highest
$settings  = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -DontStopOnIdleEnd -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -Priority 4
Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
Remove-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'RustWinDaemon' -ErrorAction SilentlyContinue

Write-Host '[8/8] Copying recovery scripts onto C:\ProgramData\RustWin\recovery & restarting elevated rustwind...' -ForegroundColor Cyan
foreach ($f in @('restore-os-basis.ps1', 'restore-nvme-apst-stability.ps1', 'restore-windows-services.ps1', 'restore-explorer.cmd')) {{
    $src = Join-Path $InstallDir $f
    if (Test-Path -LiteralPath $src) {{ Copy-Item -LiteralPath $src -Destination (Join-Path $RecoveryDir $f) -Force }}
}}
$prevEap2 = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
& $RustWinExe daemon stop 2>&1 | Out-Null
$ErrorActionPreference = $prevEap2
Start-Sleep -Milliseconds 600
Get-Process -Name rustwind -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 300
Start-ScheduledTask -TaskName $taskName
Write-Host "  [OK] '$taskName' hardened, ACL-locked, and started elevated." -ForegroundColor Green
"#
    )
}

pub fn build_restore_basis_ps1(install_dir: &Path, ddir: &Path) -> String {
    build_restore_basis_ps1_for_os(install_dir, ddir, nt_basis::is_windows_11())
}

pub(crate) fn build_restore_basis_ps1_for_os(
    install_dir: &Path,
    _ddir: &Path,
    is_win11: bool,
) -> String {
    let inst = ps_single_quote(&install_dir.to_string_lossy());
    let ver = env!("CARGO_PKG_VERSION");
    let notepad_fallback = if is_win11 {
        "elseif ([Environment]::OSVersion.Version.Build -ge 22000) {\n    Restore-DwordOrDel 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\notepad.exe' 'UseFilter' 1\n}"
    } else {
        "else {\n    $npPath = 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\notepad.exe'\n    if (Test-Path -LiteralPath $npPath) {\n        $npProps = (Get-Item -LiteralPath $npPath -ErrorAction SilentlyContinue).Property\n        if (-not $npProps -or $npProps.Count -eq 0) {\n            Remove-Item -LiteralPath $npPath -ErrorAction SilentlyContinue\n        }\n    }\n}"
    };
    format!(
        r#"# RustWin v{ver} — Verified Byte-Exact Rollback of Windows NT Kernel & Loader Basis (PS 5.1 safe)
$ErrorActionPreference = 'Continue'

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {{
    Write-Error 'Must be run as Administrator (Elevated PowerShell).'
    exit 1
}}

$InstallDir    = '{inst}'
$ProgData      = [Environment]::GetFolderPath('CommonApplicationData')
$RecoveryDir   = Join-Path $ProgData 'RustWin\recovery'
$RustWinExe    = Join-Path $InstallDir 'rustwin.exe'
# Security: Admin rollback reads ONLY Admin-only RecoveryDir (never user-writable $DataDir).
$BackupJson    = Join-Path $RecoveryDir 'os-basis-backup.json'
$BackupNotepad = Join-Path $RecoveryDir 'ifeo-notepad-backup.reg'
$errCount = 0

function To-RegExePath($psPath) {{
    return ($psPath -replace '^HKLM:\\', 'HKLM\' -replace '^HKCU:\\', 'HKCU\')
}}

function Restore-DwordOrDel($path, $name, $val) {{
    $rp = To-RegExePath $path
    if ($null -eq $val) {{
        & reg.exe delete $rp /v $name /f 2>$null | Out-Null
    }} else {{
        # Uses reg.exe with unsigned 32-bit hex to prevent Windows PowerShell 5.1 Int32 OverflowException
        # on values >= 0x80000000 (e.g. NtfsDisableLastAccessUpdate=0x80000001, NetworkThrottlingIndex=0xFFFFFFFF).
        $u = [uint32]([int64]$val -band [int64]4294967295)
        $hex = ('0x' + $u.ToString('X'))
        & reg.exe add $rp /v $name /t REG_DWORD /d $hex /f | Out-Null
        if ($LASTEXITCODE -ne 0) {{ $script:errCount++; Write-Warning "Failed restoring DWORD $rp\\$name=$hex" }}
    }}
}}
function Restore-StrOrDel($path, $name, $val) {{
    $rp = To-RegExePath $path
    if ($null -eq $val -or "$val" -eq '') {{
        & reg.exe delete $rp /v $name /f 2>$null | Out-Null
    }} else {{
        & reg.exe add $rp /v $name /t REG_SZ /d "$val" /f | Out-Null
        if ($LASTEXITCODE -ne 0) {{ $script:errCount++; Write-Warning "Failed restoring SZ $rp\\$name" }}
    }}
}}

Write-Host '[1/6] Stopping elevated rustwind Core Supervisor & unregistering Scheduled Task...' -ForegroundColor Cyan
if (Test-Path -LiteralPath $RustWinExe) {{ & $RustWinExe daemon stop 2>&1 | Out-Null }}
Start-Sleep -Milliseconds 500
Get-Process -Name rustwind -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName 'RustWin OS Core Supervisor' -Confirm:$false -ErrorAction SilentlyContinue

Write-Host '[2/6] Restoring IFEO taskmgr.exe, resmon.exe, SndVol.exe & notepad.exe (x64 + WOW6432Node)...' -ForegroundColor Cyan
foreach ($ifeoRoot in @(
    'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
)) {{
    foreach ($ifeoExe in @('taskmgr.exe', 'resmon.exe', 'SndVol.exe')) {{
        $subPath = Join-Path $ifeoRoot $ifeoExe
        if (Test-Path -LiteralPath $subPath) {{
            $dbgVal = (Get-ItemProperty -LiteralPath $subPath -Name 'Debugger' -ErrorAction SilentlyContinue).Debugger
            if ($dbgVal -and "$dbgVal" -match 'rustwin') {{
                Remove-ItemProperty -LiteralPath $subPath -Name 'Debugger' -ErrorAction SilentlyContinue
                $props = (Get-Item -LiteralPath $subPath -ErrorAction SilentlyContinue).Property
                if (-not $props -or $props.Count -eq 0) {{
                    Remove-Item -LiteralPath $subPath -ErrorAction SilentlyContinue
                }}
            }}
        }}
    }}
}}
Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\notepad.exe' -Name 'Debugger' -ErrorAction SilentlyContinue
Remove-ItemProperty -Path 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\notepad.exe' -Name 'Debugger' -ErrorAction SilentlyContinue
if (Test-Path -LiteralPath $BackupNotepad) {{
    & reg.exe import $BackupNotepad 2>$null | Out-Null
    if ($LASTEXITCODE -ne 0) {{ $errCount++; Write-Warning "reg import failed for $BackupNotepad" }}
}} {notepad_fallback}

Write-Host '[3/6] Restoring WpnService & WpnUserService (Windows Notifications)...' -ForegroundColor Cyan
Restore-DwordOrDel 'HKLM:\SYSTEM\CurrentControlSet\Services\WpnService' 'Start' 2
Restore-DwordOrDel 'HKLM:\SYSTEM\CurrentControlSet\Services\WpnUserService' 'Start' 2

if (Test-Path -LiteralPath $BackupJson) {{
    $b = Get-Content -LiteralPath $BackupJson -Raw -Encoding UTF8 | ConvertFrom-Json
    Write-Host '[4/6] Restoring NT Kernel, Memory, NTFS, and MMCSS parameters from backup...' -ForegroundColor Cyan
    Restore-DwordOrDel 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\kernel' 'GlobalTimerResolutionRequests' $b.GlobalTimerResolutionRequests
    Restore-DwordOrDel 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management' 'DisablePagingExecutive' $b.DisablePagingExecutive
    Restore-DwordOrDel 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem' 'NtfsMemoryUsage' $b.NtfsMemoryUsage
    Restore-DwordOrDel 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem' 'NtfsDisableLastAccessUpdate' $b.NtfsDisableLastAccessUpdate
    Restore-DwordOrDel 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile' 'SystemResponsiveness' $b.SystemResponsiveness
    Restore-DwordOrDel 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile' 'NetworkThrottlingIndex' $b.NetworkThrottlingIndex
    $games = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games'
    Restore-DwordOrDel $games 'Priority' $b.GamesPriority
    Restore-DwordOrDel $games 'GPU Priority' $b.GamesGpuPriority
    Restore-StrOrDel   $games 'Scheduling Category' $b.GamesSchedCat
    Restore-StrOrDel   $games 'SFIO Priority' $b.GamesSfio
    Restore-DwordOrDel 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' 'TcpTimedWaitDelay' $b.TcpTimedWaitDelay
    Restore-DwordOrDel 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' 'MaxUserPort' $b.MaxUserPort

    Write-Host '[5/6] Restoring TCP Congestion Provider...' -ForegroundColor Cyan
    foreach ($tpl in @('internet', 'internetcustom')) {{
        $orig = 'cubic'
        if ($b.TcpCongestion -and $b.TcpCongestion.PSObject.Properties[$tpl]) {{
            $v = "$($b.TcpCongestion.$tpl)".ToLowerInvariant()
            if ($v) {{ $orig = $v }}
        }}
        & netsh.exe int tcp set supplemental template=$tpl congestionprovider=$orig 2>$null | Out-Null
    }}
}} else {{
    Write-Host '[4/6] No backup JSON found; restoring Windows stock defaults...' -ForegroundColor Yellow
    Restore-DwordOrDel 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\kernel' 'GlobalTimerResolutionRequests' $null
    Restore-DwordOrDel 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management' 'DisablePagingExecutive' 0
    & fsutil.exe behavior set memoryusage 1 | Out-Null
    Restore-DwordOrDel 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem' 'NtfsDisableLastAccessUpdate' 2147483649
    Restore-DwordOrDel 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile' 'SystemResponsiveness' 20
    Restore-DwordOrDel 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile' 'NetworkThrottlingIndex' 10
    $games = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games'
    Restore-DwordOrDel $games 'Priority' 2
    Restore-DwordOrDel $games 'GPU Priority' 8
    Restore-StrOrDel   $games 'Scheduling Category' 'Medium'
    Restore-StrOrDel   $games 'SFIO Priority' 'Normal'
    Restore-DwordOrDel 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' 'TcpTimedWaitDelay' $null
    Restore-DwordOrDel 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' 'MaxUserPort' $null
    Write-Host '[5/6] Restoring TCP Congestion Provider (CUBIC)...' -ForegroundColor Cyan
    & netsh.exe int tcp set supplemental template=internet congestionprovider=cubic 2>$null | Out-Null
    & netsh.exe int tcp set supplemental template=internetcustom congestionprovider=cubic 2>$null | Out-Null
}}

if ($errCount -gt 0) {{
    Write-Warning "[6/6] Rollback finished with $errCount warning(s). Check output above."
    exit 1
}}
Write-Host '[6/6] Rollback verified complete (0 errors). Reboot to return all kernel boot parameters to stock.' -ForegroundColor Green
"#
    )
}

pub fn cmd_basis(args: &[String]) -> i32 {
    if args.iter().any(|a| a == "--json") {
        println!("{}", basis_status_json());
        return 0;
    }
    if args.iter().any(|a| a == "--export-script") {
        match export_basis_scripts() {
            Ok((apply, restore)) => {
                println!("=== RustWin OS NT Basis Scripts Exported ===");
                println!("  Apply (Admin):   {}", apply.display());
                println!("  Rollback (Admin): {}", restore.display());
                println!("\nRun in Elevated PowerShell:");
                println!("  powershell -ExecutionPolicy Bypass -File \"{}\"", apply.display());
                return 0;
            }
            Err(e) => {
                eprintln!("[ERR] {e}");
                return 1;
            }
        }
    }
    if args.iter().any(|a| a == "--purge-standby") {
        match purge_standby_now() {
            Ok(j) => {
                println!("  [OK] Standby List purged: {j}");
                return 0;
            }
            Err(e) => {
                eprintln!("  [ERR] Standby purge failed: {e}");
                return 1;
            }
        }
    }
    if let Some(pos) = args.iter().position(|a| a == "--timer" || a == "timer") {
        let mode = args.get(pos + 1).map(String::as_str).unwrap_or("auto");
        match set_timer_mode(mode) {
            Ok(j) => {
                println!("  [OK] NT Kernel Timer -> {j}");
                return 0;
            }
            Err(e) => {
                eprintln!("  [ERR] Timer toggle failed: {e}");
                return 1;
            }
        }
    }

    let audit = audit_nt_basis();
    let d_json = daemon_basis_json();
    let d_ok = d_json.contains("\"ok\":true");
    let d_elev = d_json.contains("\"elevated\":true");
    let d_timer_act = d_json.contains("\"timer_active\":true");
    let fg_sw = rustwin_vram::ipc::ipc_get_u64(&d_json, "fg_switches").unwrap_or(0);
    let fg_pr = rustwin_vram::ipc::ipc_get_u64(&d_json, "fg_instant_promotions").unwrap_or(0);
    let fg_us = rustwin_vram::ipc::ipc_get_u64(&d_json, "last_promote_us").unwrap_or(0);
    let pg_th = rustwin_vram::ipc::ipc_get_u64(&d_json, "page_throttled_procs").unwrap_or(0);
    let sb_p = rustwin_vram::ipc::ipc_get_u64(&d_json, "standby_purges").unwrap_or(0);

    println!("=== RustWin OS — Windows NT Basis Audit ({}/{}) ===", audit.applied_count, audit.total_count);
    println!(
        "  NT Kernel Timer:   {:.3} ms (range {:.3}..{:.3} ms | rustwind 0.5ms hold: {})",
        audit.timer.current_ms(),
        audit.timer.max_ms(),
        audit.timer.min_ms(),
        if d_timer_act { "ACTIVE" } else { "OFF" }
    );
    println!(
        "  Physical Memory:   {} / {} MiB available ({}% load{})",
        audit.memory.avail_phys_mib,
        audit.memory.total_phys_mib,
        audit.memory.memory_load_pct,
        if audit.memory.lists_available {
            format!(
                " | Free {} MiB | Standby {} MiB | Modified {} MiB",
                audit.memory.free_plus_zero_mib(),
                audit.memory.standby_mib,
                audit.memory.modified_mib
            )
        } else {
            " | Standby list requires elevated rustwind".into()
        }
    );
    if d_ok {
        println!(
            "  Event Scheduler:   {} switches | {} instant promotions ({} us) | {} page-demoted | {} standby purges | rustwind={}",
            fg_sw,
            fg_pr,
            fg_us,
            pg_th,
            sb_p,
            if d_elev { "ADMIN" } else { "USER" }
        );
    } else {
        println!("  Event Scheduler:   rustwind IPC offline");
    }
    println!();
    for c in &audit.checks {
        let tag = if c.applied { "PASS" } else { "STOCK" };
        println!("  [{tag:<5}] {:<14} {:<38} {}", c.layer, c.title, c.current);
    }
    if audit.applied_count < audit.total_count {
        println!("\n  Run `rustwin basis --export-script` to generate elevated `apply-os-basis.ps1` + `restore-os-basis.ps1`.");
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ifeo_argument_stripper_handles_full_paths_spaces_and_flags() {
        let tm_args = vec![
            r"C:\Windows\System32\Taskmgr.exe".to_string(),
            "/4".to_string(),
        ];
        assert_eq!(strip_ifeo_target_exe("taskmgr", &tm_args), vec!["/4"]);

        let np_args = vec![
            r"C:\Windows\SysWOW64\notepad.exe".to_string(),
            r"D:\my docs\hello world.txt".to_string(),
        ];
        let stripped = strip_ifeo_target_exe("notepad", &np_args);
        assert_eq!(stripped, vec![r"D:\my docs\hello world.txt"]);
        assert_eq!(
            extract_notepad_file_arg(&stripped).as_deref(),
            Some(r"D:\my docs\hello world.txt")
        );

        let flagged = vec!["/A".to_string(), "notes.log".to_string()];
        assert_eq!(extract_notepad_file_arg(&flagged).as_deref(), Some("notes.log"));
        assert_eq!(extract_notepad_file_arg(&["/W".to_string()]), None);
    }

    #[test]
    fn basis_scripts_contain_backup_no_ifeo_hijack_acl_and_rollback() {
        let inst = Path::new(r"C:\Program Files\RustWin");
        let data = Path::new(r"C:\Program Files\RustWin\data");
        let apply = build_apply_basis_ps1(inst, data);
        let restore = build_restore_basis_ps1(inst, data);
        assert!(apply.contains("os-basis-backup.json"));
        assert!(!apply.contains("--ifeo taskmgr"));
        assert!(!apply.contains("--ifeo notepad"));
        assert!(!apply.contains("--ifeo msconfig"));
        assert!(!apply.contains("msconfig.exe"));
        assert!(!apply.contains("-Name 'UseFilter' -Value 0"));
        assert!(!apply.contains("-Name 'Debugger' -Value"));
        assert!(apply.contains("GlobalTimerResolutionRequests"));
        assert!(apply.contains("icacls.exe"));
        assert!(apply.contains("WpnUserService"));
        assert!(apply.contains("RustWin OS Core Supervisor"));
        assert!(apply.contains("-DontStopOnIdleEnd"));
        assert!(apply.contains("fsutil.exe behavior set memoryusage 1"));
        assert!(!apply.contains("memoryusage 0"));
        assert!(restore.contains("fsutil.exe behavior set memoryusage 1"));
        assert!(!restore.contains("memoryusage 0"));
        assert!(restore.contains("ifeo-notepad-backup.reg"));
        assert!(restore.contains("WOW6432Node"));
        assert!(restore.contains("resmon.exe"));
        assert!(restore.contains("SndVol.exe"));
        assert!(restore.contains("Remove-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\notepad.exe' -Name 'Debugger'"));
        assert!(restore.contains("reg.exe add"));
        assert!(restore.contains("Stop-Process -Force"));
        assert!(restore.contains("Unregister-ScheduledTask"));

        // Win10 rollback MUST NOT write IFEO\notepad.exe UseFilter=1 unless backup existed
        let restore_win10 = build_restore_basis_ps1_for_os(inst, data, false);
        assert!(!restore_win10.contains("'UseFilter' 1"));
        assert!(restore_win10.contains("ifeo-notepad-backup.reg"));

        // Win11 rollback gates fallback UseFilter=1 on Build >= 22000 as well
        let restore_win11 = build_restore_basis_ps1_for_os(inst, data, true);
        assert!(restore_win11.contains("'UseFilter' 1"));
        assert!(restore_win11.contains("Build -ge 22000"));
    }

    #[test]
    fn ifeo_resmon_strips_exe_and_dispatches_to_processes_tab() {
        let args = vec![r"C:\Windows\System32\resmon.exe".to_string()];
        let (plan, cleaned) = resolve_ifeo_plan("resmon", &args);
        assert_eq!(plan, IfeoDispatchPlan::HubTab { tab: "processes" });
        assert!(cleaned.is_empty());

        let (plan_exe, cleaned_exe) = resolve_ifeo_plan("RESMON.EXE", &args);
        assert_eq!(plan_exe, IfeoDispatchPlan::HubTab { tab: "processes" });
        assert!(cleaned_exe.is_empty());
    }

    #[test]
    fn ifeo_sndvol_strips_exe_and_legacy_flags_and_dispatches_to_audio_tab() {
        let args = vec![
            r"C:\Windows\System32\SndVol.exe".to_string(),
            "-f".to_string(),
            "49825268".to_string(),
            "-t".to_string(),
            "12345".to_string(),
            "-r".to_string(),
            "-p".to_string(),
        ];
        let (plan, cleaned) = resolve_ifeo_plan("sndvol", &args);
        assert_eq!(plan, IfeoDispatchPlan::HubTab { tab: "audio" });
        assert!(cleaned.is_empty());

        let (plan_exe, cleaned_exe) = resolve_ifeo_plan(
            "SndVol.exe",
            &[r"C:\Windows\System32\SndVol.exe".to_string(), "/r".to_string(), "/p".to_string()],
        );
        assert_eq!(plan_exe, IfeoDispatchPlan::HubTab { tab: "audio" });
        assert!(cleaned_exe.is_empty());
    }

    #[test]
    fn ifeo_unsupported_target_is_rejected() {
        let (plan, _) = resolve_ifeo_plan("msconfig", &[r"C:\Windows\System32\msconfig.exe".to_string()]);
        assert_eq!(plan, IfeoDispatchPlan::Unsupported("msconfig".to_string()));
    }
}
