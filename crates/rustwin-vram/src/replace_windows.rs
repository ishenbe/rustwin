//! Opt-in replacement of stock Windows pieces: per-user removal of Microsoft inbox apps and
//! installation of the upstream RustyFiles file manager (MIT, gelenmedya/rustyfiles).
//!
//! Both steps run for the current user only and are reversible: removed packages are journaled
//! before removal, and the file manager is uninstalled on restore only if RustWin installed it.
//! The journal lives outside the RustWin install directory so it survives an uninstall.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread::sleep;
use std::time::Duration;

/// Inbox apps that are safe to remove. Store, App Installer (winget), WebView2, Defender UI,
/// Notepad, Calculator, Photos, Paint, Terminal, Snipping Tool, codecs, frameworks and Xbox
/// components are deliberately absent.
pub const INBOX_APPS: &[&str] = &[
    "Clipchamp.Clipchamp",
    "Microsoft.549981C3F5F10",
    "Microsoft.BingNews",
    "Microsoft.BingSearch",
    "Microsoft.BingWeather",
    "Microsoft.Copilot",
    "Microsoft.GetHelp",
    "Microsoft.Getstarted",
    "Microsoft.Microsoft3DViewer",
    "Microsoft.MicrosoftOfficeHub",
    "Microsoft.MicrosoftSolitaireCollection",
    "Microsoft.MixedReality.Portal",
    "Microsoft.OutlookForWindows",
    "Microsoft.People",
    "Microsoft.PowerAutomateDesktop",
    "Microsoft.SkypeApp",
    "Microsoft.Todos",
    "Microsoft.Windows.DevHome",
    "Microsoft.WindowsFeedbackHub",
    "Microsoft.WindowsMaps",
    "Microsoft.YourPhone",
    "Microsoft.ZuneVideo",
    "MicrosoftCorporationII.MicrosoftFamily",
    "MicrosoftTeams",
    "MSTeams",
];

pub const FILE_MANAGER_VERSION: &str = "1.3.4";
pub const FILE_MANAGER_URL: &str = "https://github.com/gelenmedya/rustyfiles/releases/download/v1.3.4/rustyfiles-win-Setup.exe";
pub const FILE_MANAGER_SHA256: &str =
    "7b60e9d93cbb65c26e411093ea98f3334214f4dd8e1dba09cc8efd677b7600e9";

/// One installed or journaled Appx package.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppPackage {
    pub name: String,
    pub family: String,
}

/// Result of a bulk app operation.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct AppReport {
    pub done: Vec<String>,
    pub failed: Vec<String>,
}

fn is_safe_identity(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 256
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

/// Parses `name<TAB>family` lines, dropping anything that could not be an Appx identity
/// (journal content ends up inside a PowerShell script).
pub fn parse_packages(text: &str) -> Vec<AppPackage> {
    let mut out: Vec<AppPackage> = Vec::new();
    for line in text.lines() {
        let Some((name, family)) = line.trim().split_once('\t') else {
            continue;
        };
        if is_safe_identity(name)
            && is_safe_identity(family)
            && !out.iter().any(|p| p.family.eq_ignore_ascii_case(family))
        {
            out.push(AppPackage {
                name: name.to_string(),
                family: family.to_string(),
            });
        }
    }
    out
}

fn format_packages(packages: &[AppPackage]) -> String {
    packages
        .iter()
        .map(|p| format!("{}\t{}\n", p.name, p.family))
        .collect()
}

fn ps_list(items: impl Iterator<Item = String>) -> String {
    items
        .map(|i| format!("'{i}'"))
        .collect::<Vec<_>>()
        .join(",")
}

fn query_script() -> String {
    format!(
        "$ErrorActionPreference='Stop';foreach($n in @({})){{foreach($p in @(Get-AppxPackage -Name $n)){{if(-not $p.NonRemovable){{$p.Name+[char]9+$p.PackageFamilyName}}}}}}",
        ps_list(INBOX_APPS.iter().map(|s| (*s).to_string()))
    )
}

/// Emits `name<TAB>family` for every package that was removed.
fn remove_script(packages: &[AppPackage]) -> String {
    format!(
        "foreach($n in @({})){{foreach($p in @(Get-AppxPackage -Name $n)){{try{{Remove-AppxPackage -Package $p.PackageFullName -ErrorAction Stop;$p.Name+[char]9+$p.PackageFamilyName}}catch{{}}}}}}",
        ps_list(packages.iter().map(|p| p.name.clone()))
    )
}

/// Emits `name<TAB>family` for every package that is registered again afterwards.
fn restore_script(packages: &[AppPackage]) -> String {
    format!(
        "foreach($e in @({})){{$n,$f=$e.Split('|');if(-not (Get-AppxPackage -Name $n)){{try{{Add-AppxPackage -RegisterByFamilyName -MainPackage $f -ErrorAction Stop}}catch{{}}}};if(Get-AppxPackage -Name $n){{$n+[char]9+$f}}}}",
        ps_list(packages.iter().map(|p| format!("{}|{}", p.name, p.family)))
    )
}

fn system32(exe: &str) -> PathBuf {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
    Path::new(&root).join("System32").join(exe)
}

fn powershell(script: &str) -> Result<String, String> {
    let out = Command::new(system32(r"WindowsPowerShell\v1.0\powershell.exe"))
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            script,
        ])
        // A PowerShell 7 parent leaks its module path and breaks the 5.1 Appx module.
        .env("PSModulePath", system32(r"WindowsPowerShell\v1.0\Modules"))
        .output()
        .map_err(|e| format!("powershell.exe failed to start: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "powershell.exe failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn local_app_data() -> Result<PathBuf, String> {
    std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .ok_or_else(|| "LOCALAPPDATA is not set".to_string())
}

fn state_dir() -> Result<PathBuf, String> {
    let dir = local_app_data()?.join("RustWin-restore");
    fs::create_dir_all(&dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
    Ok(dir)
}

/// An unreadable journal is an error: treating it as empty would let the next write destroy it.
fn read_journal(dir: &Path) -> Result<Vec<AppPackage>, String> {
    match fs::read_to_string(dir.join("removed-apps.tsv")) {
        Ok(raw) => Ok(parse_packages(&raw)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(format!("read removal journal: {e}")),
    }
}

fn write_journal(dir: &Path, packages: &[AppPackage]) -> Result<(), String> {
    let path = dir.join("removed-apps.tsv");
    let tmp = dir.join("removed-apps.tsv.tmp");
    fs::write(&tmp, format_packages(packages)).map_err(|e| format!("write journal: {e}"))?;
    fs::rename(&tmp, &path).map_err(|e| format!("commit journal: {e}"))
}

/// Removable inbox apps currently installed for this user (read-only).
pub fn installed_inbox_apps() -> Result<Vec<AppPackage>, String> {
    powershell(&query_script()).map(|out| parse_packages(&out))
}

fn split_report(wanted: &[AppPackage], succeeded: &[AppPackage]) -> AppReport {
    let mut report = AppReport::default();
    for p in wanted {
        if succeeded.iter().any(|s| s.family.eq_ignore_ascii_case(&p.family)) {
            report.done.push(p.name.clone());
        } else {
            report.failed.push(p.name.clone());
        }
    }
    report
}

/// Removes the installed inbox apps for the current user. The journal is written first.
pub fn remove_inbox_apps() -> Result<AppReport, String> {
    let installed = installed_inbox_apps()?;
    if installed.is_empty() {
        return Ok(AppReport::default());
    }
    let dir = state_dir()?;
    let mut journal = read_journal(&dir)?;
    for p in &installed {
        if !journal.iter().any(|j| j.family.eq_ignore_ascii_case(&p.family)) {
            journal.push(p.clone());
        }
    }
    write_journal(&dir, &journal)?;
    let removed = parse_packages(&powershell(&remove_script(&installed))?);
    Ok(split_report(&installed, &removed))
}

/// Re-registers every journaled app. Apps that cannot be restored stay in the journal.
pub fn restore_inbox_apps() -> Result<AppReport, String> {
    let dir = state_dir()?;
    let journal = read_journal(&dir)?;
    if journal.is_empty() {
        return Ok(AppReport::default());
    }
    let restored = parse_packages(&powershell(&restore_script(&journal))?);
    let report = split_report(&journal, &restored);
    let left: Vec<AppPackage> = journal
        .into_iter()
        .filter(|p| report.failed.contains(&p.name))
        .collect();
    write_journal(&dir, &left)?;
    Ok(report)
}

fn file_manager_root() -> Result<PathBuf, String> {
    Ok(local_app_data()?.join("rustyfiles"))
}

pub fn file_manager_exe() -> Option<PathBuf> {
    let exe = file_manager_root().ok()?.join("current").join("rustyfiles.exe");
    exe.is_file().then_some(exe)
}

/// True when the current user's folder-open command points at RustyFiles.
pub fn file_manager_is_default() -> bool {
    [
        r"HKCU\Software\Classes\Directory\shell\open\command",
        r"HKCU\Software\Classes\Folder\shell\open\command",
    ]
    .iter()
    .any(|key| {
        Command::new(system32("reg.exe"))
            .args(["query", key, "/ve"])
            .output()
            .is_ok_and(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .to_ascii_lowercase()
                    .contains("rustyfiles.exe")
            })
    })
}

fn download_file_manager(dir: &Path) -> Result<PathBuf, String> {
    let setup = dir.join(format!("rustyfiles-{FILE_MANAGER_VERSION}-Setup.exe"));
    let status = Command::new(system32("curl.exe"))
        .args([
            "--fail",
            "--location",
            "--silent",
            "--show-error",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--max-time",
            "600",
            "--max-filesize",
            "200000000",
            "--output",
        ])
        .arg(&setup)
        .arg(FILE_MANAGER_URL)
        .status()
        .map_err(|e| format!("curl.exe failed to start: {e}"))?;
    if !status.success() {
        let _ = fs::remove_file(&setup);
        return Err("Download of the file manager failed (check the network)".into());
    }
    let (actual, _) = crate::native_tools::sha256_file_streaming(&setup)?;
    if !actual.eq_ignore_ascii_case(FILE_MANAGER_SHA256) {
        let _ = fs::remove_file(&setup);
        return Err(format!("SHA-256 mismatch, installer discarded (got {actual})"));
    }
    Ok(setup)
}

/// Installs RustyFiles for the current user and waits for it to take over folder opening.
/// Returns `true` when it became the default handler; `false` when it is installed but another
/// handler stays in charge (the app offers to switch on its Home screen).
pub fn install_file_manager() -> Result<bool, String> {
    if file_manager_exe().is_none() {
        let dir = state_dir()?;
        let setup = download_file_manager(&dir)?;
        let status = Command::new(&setup)
            .arg("--silent")
            .status()
            .map_err(|e| format!("file manager installer failed to start: {e}"))?;
        let _ = fs::remove_file(&setup);
        if !status.success() {
            return Err(format!("file manager installer exited with {status}"));
        }
        fs::write(dir.join("filemanager-installed"), FILE_MANAGER_VERSION)
            .map_err(|e| format!("write marker: {e}"))?;
    }
    let exe = file_manager_exe().ok_or("file manager is missing after installation")?;
    if !file_manager_is_default() {
        Command::new(exe)
            .spawn()
            .map_err(|e| format!("file manager failed to start: {e}"))?;
        for _ in 0..30 {
            if file_manager_is_default() {
                return Ok(true);
            }
            sleep(Duration::from_secs(1));
        }
    }
    Ok(file_manager_is_default())
}

/// Uninstalls RustyFiles if RustWin installed it (its uninstaller hands folders back to
/// Explorer). Returns `false` when there was nothing of ours to remove.
pub fn restore_file_manager() -> Result<bool, String> {
    let marker = state_dir()?.join("filemanager-installed");
    if !marker.is_file() {
        return Ok(false);
    }
    let update = file_manager_root()?.join("Update.exe");
    if update.is_file() {
        let status = Command::new(update)
            .args(["--uninstall", "--silent"])
            .status()
            .map_err(|e| format!("file manager uninstaller failed to start: {e}"))?;
        if !status.success() {
            return Err(format!("file manager uninstaller exited with {status}"));
        }
    }
    if file_manager_is_default() {
        return Err("folders still open with RustyFiles after its uninstaller ran".into());
    }
    fs::remove_file(&marker).map_err(|e| format!("remove marker: {e}"))?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pkg(name: &str) -> AppPackage {
        AppPackage {
            name: name.into(),
            family: format!("{name}_8wekyb3d8bbwe"),
        }
    }

    #[test]
    fn journal_round_trips_and_dedupes() {
        let list = vec![pkg("Microsoft.BingNews"), pkg("MSTeams")];
        let text = format_packages(&list) + &format_packages(&list);
        assert_eq!(parse_packages(&text), list);
    }

    #[test]
    fn journal_rejects_script_injection_and_garbage() {
        let hostile = "a'); Remove-Item C:\\ -Recurse #\tb\nok\tx$(calc)\nnotab\n\tfam\nname\t\n\0\t\0\n";
        assert!(parse_packages(hostile).is_empty());
    }

    #[test]
    fn inbox_list_never_touches_protected_packages() {
        let protected = [
            "store", "windowsappruntime", "desktopappinstaller", "webview", "sechealth",
            "notepad", "calculator", "photos", "paint", "terminal", "screensketch", "vclibs",
            "xbox", "extension", "framework", "windowscamera",
        ];
        for app in INBOX_APPS {
            assert!(is_safe_identity(app), "{app}");
            let low = app.to_ascii_lowercase();
            assert!(!protected.iter().any(|p| low.contains(p)), "{app}");
        }
    }

    #[test]
    fn report_separates_failures() {
        let wanted = [pkg("A"), pkg("B")];
        let report = split_report(&wanted, &wanted[..1]);
        assert_eq!(report.done, ["A"]);
        assert_eq!(report.failed, ["B"]);
    }

    #[test]
    fn download_is_pinned_to_an_https_release_asset() {
        assert!(FILE_MANAGER_URL.starts_with("https://github.com/gelenmedya/rustyfiles/releases/download/"));
        assert!(FILE_MANAGER_URL.contains(FILE_MANAGER_VERSION));
        assert_eq!(FILE_MANAGER_SHA256.len(), 64);
    }
}
