//! Installer steps that need their real outcome checked: user-level CLI calls and the elevated
//! supervisor task.

use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};

use crate::{CREATE_NO_WINDOW, InstallScope, SUPERVISOR_TASK_NAME, system32_dir};

/// Runs `rustwin.exe <args>` as the interactive user and returns its exit code
/// (`None` when it could not be started or did not finish in time). A machine-scope
/// setup is elevated, so it drops to Medium integrity first.
pub(crate) fn run_user_cli(
    scope: InstallScope,
    cli: &Path,
    target: &Path,
    args: &[&str],
    timeout_ms: u32,
) -> Option<u32> {
    if scope == InstallScope::Machine {
        return rustwin_vram::nt_basis::spawn_medium_integrity_wait_exit(cli, args, true, timeout_ms);
    }
    Command::new(cli)
        .args(args)
        .env("RUSTWIN_HOME", target)
        .env("RUSTWIN_DATA_DIR", target.join("data"))
        .env_remove("RUSTYFILES_CONFIG_DIR")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .ok()
        .and_then(|s| s.code())
        .map(i32::cast_unsigned)
}

fn supervisor_task_script(daemon: &str, dir: &str) -> String {
    let quote = |s: &str| format!("'{}'", s.replace('\'', "''"));
    format!(
        "$ErrorActionPreference='Stop';\
$me=[Security.Principal.WindowsIdentity]::GetCurrent().Name;\
if((Get-CimInstance Win32_ComputerSystem).UserName -ne $me){{exit 3}};\
$a=New-ScheduledTaskAction -Execute {daemon} -WorkingDirectory {dir};\
$t=New-ScheduledTaskTrigger -AtLogOn -User $me;\
$p=New-ScheduledTaskPrincipal -UserId $me -LogonType Interactive -RunLevel Highest;\
$s=New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -DontStopOnIdleEnd -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -Priority 4;\
Register-ScheduledTask -TaskName {name} -Action $a -Trigger $t -Principal $p -Settings $s -Force|Out-Null",
        daemon = quote(daemon),
        dir = quote(dir),
        name = quote(SUPERVISOR_TASK_NAME),
    )
}

/// Registers the at-logon task that starts `rustwind.exe` with highest privileges. Only valid for
/// a machine-scope install (binaries in admin-only `%ProgramFiles%`). Returns `false` when the
/// elevated account is not the signed-in user or registration failed.
pub(crate) fn register_supervisor_task(target: &Path) -> bool {
    let script = supervisor_task_script(
        &target.join("rustwind.exe").to_string_lossy(),
        &target.to_string_lossy(),
    );
    Command::new(system32_dir().join(r"WindowsPowerShell\v1.0\powershell.exe"))
        .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", &script])
        .env_remove("PSModulePath")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .is_ok_and(|s| s.success())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn task_script_quotes_paths_and_requests_highest_run_level() {
        let s = supervisor_task_script(r"C:\Program Files\R'W\rustwind.exe", r"C:\Program Files\R'W");
        assert!(s.contains(r"'C:\Program Files\R''W\rustwind.exe'"));
        assert!(s.contains("-RunLevel Highest"));
        assert!(!s.contains('"'));
    }
}
