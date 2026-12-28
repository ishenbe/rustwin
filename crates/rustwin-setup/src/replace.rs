//! Installer steps that need their real outcome checked: user-level CLI calls and the elevated
//! supervisor task.

use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::{
    CREATE_NO_WINDOW, InstallScope, SUPERVISOR_TASK_NAME, is_safe_non_reparse_path,
    program_data_rustwin_dir, system32_dir,
};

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
    let mut cmd = Command::new(cli);
    cmd.args(args)
        .env("RUSTWIN_HOME", target)
        .env("RUSTWIN_DATA_DIR", target.join("data"))
        .env_remove("RUSTYFILES_CONFIG_DIR")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW);
    wait_with_timeout(cmd, timeout_ms)
}

/// Runs a prepared command, killing it when it outlives `timeout_ms`.
fn wait_with_timeout(mut cmd: Command, timeout_ms: u32) -> Option<u32> {
    let mut child = cmd.spawn().ok()?;
    let deadline = Instant::now() + Duration::from_millis(u64::from(timeout_ms));
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.code().map(i32::cast_unsigned),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(50)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
}

/// Reverts the machine-wide changes recorded by elevated RustWin runs. Must run elevated, and only
/// with a CLI from the admin-only machine install directory.
pub(crate) fn restore_machine_policies(cli: &Path) -> bool {
    let mut cmd = Command::new(cli);
    cmd.arg("restore-machine")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW);
    wait_with_timeout(cmd, 60_000) == Some(0)
}

/// `powershell.exe` with a module path the user cannot write to (the default one lists the user's
/// Documents folder first, which would let a planted module run elevated).
fn system_powershell(script: &str) -> Command {
    let home = system32_dir().join(r"WindowsPowerShell\v1.0");
    let mut cmd = Command::new(home.join("powershell.exe"));
    cmd.args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script])
        .env("PSModulePath", home.join("Modules"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW);
    cmd
}

const OTHER_USER_SCRIPT: &str = "$ErrorActionPreference='Stop';\
if((Get-CimInstance Win32_ComputerSystem).UserName -ne [Security.Principal.WindowsIdentity]::GetCurrent().Name){exit 3}";

/// True when the elevation prompt was answered with a different account than the signed-in one, so
/// "user-level" steps would act on the wrong profile. An unanswered check counts as another account.
pub(crate) fn elevated_as_another_user() -> bool {
    wait_with_timeout(system_powershell(OTHER_USER_SCRIPT), 30_000) != Some(0)
}

/// Makes the elevated daemon's state folders admin-writable only, before anything elevated uses them.
fn lock_down_state_dirs(pd_root: &Path) -> bool {
    let icacls = system32_dir().join("icacls.exe");
    let run = |dir: &Path, args: &[&str]| {
        let mut cmd = Command::new(&icacls);
        cmd.arg(dir)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW);
        wait_with_timeout(cmd, 60_000) == Some(0)
    };
    ["elevated", "recovery"].iter().all(|name| {
        let dir = pd_root.join(name);
        if !is_safe_non_reparse_path(&dir) || std::fs::create_dir_all(&dir).is_err() {
            return false;
        }
        let mut grant = vec![
            "/inheritance:r",
            "/grant:r",
            "*S-1-5-18:(OI)(CI)F",
            "*S-1-5-32-544:(OI)(CI)F",
        ];
        if *name == "elevated" {
            grant.push("*S-1-5-32-545:(OI)(CI)RX");
        }
        run(&dir, &["/setowner", "*S-1-5-32-544", "/T", "/Q"]) && run(&dir, &grant)
    })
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
    lock_down_state_dirs(&program_data_rustwin_dir())
        && wait_with_timeout(system_powershell(&script), 60_000) == Some(0)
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
