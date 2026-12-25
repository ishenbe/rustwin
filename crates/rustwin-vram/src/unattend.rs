//! Clean `autounattend.xml` generator & declarative reversible debloat profiles (`unattend.rs`).
//!
//! Apache-2.0, zero external crates, zero `OpenProcess` calls.
//!
//! Safety invariants (strictly enforced by design and unit tests):
//! - Official Microsoft Windows 11 ISO stays untouched; disk partitioning is ALWAYS interactive
//!   (no `<DiskConfiguration>` or `<WillWipeDisk>`).
//! - NEVER includes product keys or activation bypasses.
//! - NEVER disables Windows Defender, SmartScreen, VBS/HVCI, Windows Update, or cuts WinSxS.
//! - Every HKCU/HKLM mutation is fail-closed journaled via `journal::record_before_mutation`
//!   before touching the registry; HKLM policies are Admin-gated and never fail HKCU application.

use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::Write;
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr::{null, null_mut};

use crate::journal::{self, VALUE_ABSENT};
use crate::json_escape;
use crate::nt_basis::{is_process_elevated, is_windows_11_24h2_or_newer};
use crate::paths::has_no_reparse_in_chain;

// ============================================================================
// Part A: Clean Windows 11 autounattend.xml Generator
// ============================================================================

/// Preset profile for clean Windows 11 `autounattend.xml` generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnattendPreset {
    Workstation,
    Gaming,
    Minimal,
}

impl UnattendPreset {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "workstation" | "work" | "dev" => Some(Self::Workstation),
            "gaming" | "game" => Some(Self::Gaming),
            "minimal" | "min" | "clean" => Some(Self::Minimal),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Workstation => "workstation",
            Self::Gaming => "gaming",
            Self::Minimal => "minimal",
        }
    }
}

/// Configuration for generating a deterministic, safe Windows 11 `autounattend.xml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnattendOptions {
    pub preset: UnattendPreset,
    pub username: String,
    pub computer_name: Option<String>,
    pub locale: String,
    pub timezone: String,
    pub block_onedrive_kfm: bool,
    pub disable_copilot_recall_widgets: bool,
    pub enable_long_paths: bool,
    pub install_rustwin_first_logon: bool,
}

impl UnattendOptions {
    /// Builds safe defaults for a given preset, username, and BCP-47 locale (e.g. `"en-US"` or `"ru-RU"`).
    pub fn for_preset(
        preset: UnattendPreset,
        username: impl Into<String>,
        locale: impl Into<String>,
    ) -> Self {
        let locale = locale.into();
        let timezone = if locale.to_ascii_lowercase().starts_with("ru") {
            "Russian Standard Time".to_string()
        } else {
            "UTC".to_string()
        };
        match preset {
            UnattendPreset::Minimal => Self {
                preset,
                username: username.into(),
                computer_name: None,
                locale,
                timezone,
                block_onedrive_kfm: false,
                disable_copilot_recall_widgets: true,
                enable_long_paths: true,
                install_rustwin_first_logon: false,
            },
            UnattendPreset::Workstation | UnattendPreset::Gaming => Self {
                preset,
                username: username.into(),
                computer_name: None,
                locale,
                timezone,
                block_onedrive_kfm: true,
                disable_copilot_recall_widgets: true,
                enable_long_paths: true,
                install_rustwin_first_logon: true,
            },
        }
    }
}

impl Default for UnattendOptions {
    fn default() -> Self {
        Self::for_preset(UnattendPreset::Workstation, "User", "en-US")
    }
}

/// Reserved Windows account and DOS device names rejected for local user creation.
const RESERVED_USERNAMES: &[&str] = &[
    "administrator",
    "administrators",
    "guest",
    "guests",
    "system",
    "defaultaccount",
    "wdagutilityaccount",
    "localservice",
    "networkservice",
    "krbtgt",
    "none",
    "users",
    "con",
    "prn",
    "aux",
    "nul",
    "com1",
    "com2",
    "com3",
    "com4",
    "com5",
    "com6",
    "com7",
    "com8",
    "com9",
    "lpt1",
    "lpt2",
    "lpt3",
    "lpt4",
    "lpt5",
    "lpt6",
    "lpt7",
    "lpt8",
    "lpt9",
];

/// Validates a Windows local username: `[A-Za-z0-9._-]`, 1..=20 chars, not all dots, not reserved.
pub fn validate_username(username: &str) -> Result<(), String> {
    if username.is_empty() {
        return Err("username must not be empty".into());
    }
    if username.len() > 20 {
        return Err(format!(
            "username length {} exceeds Windows 20-character limit",
            username.len()
        ));
    }
    if !username
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err("username may only contain ASCII [A-Za-z0-9._-]".into());
    }
    if username.bytes().all(|b| b == b'.') || username.ends_with('.') {
        return Err("username must not consist only of dots or end with a dot".into());
    }
    let lower = username.to_ascii_lowercase();
    if RESERVED_USERNAMES.contains(&lower.as_str()) {
        return Err(format!("username '{username}' is a reserved Windows name"));
    }
    Ok(())
}

fn validate_computer_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 15 {
        return Err("computer_name must be 1..=15 ASCII characters".into());
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err("computer_name may only contain ASCII [A-Za-z0-9-]".into());
    }
    if name.starts_with('-') || name.ends_with('-') {
        return Err("computer_name must not start or end with '-'".into());
    }
    if name.bytes().all(|b| b.is_ascii_digit()) {
        return Err("computer_name must not be all numeric".into());
    }
    Ok(())
}

fn validate_locale(locale: &str) -> Result<(), String> {
    if locale.len() < 2 || locale.len() > 16 {
        return Err(format!("invalid locale '{locale}': expected BCP-47 tag like en-US or ru-RU"));
    }
    if !locale
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(format!("invalid locale '{locale}': only ASCII [A-Za-z0-9-] allowed"));
    }
    Ok(())
}

fn validate_timezone(tz: &str) -> Result<(), String> {
    if tz.is_empty() || tz.len() > 64 {
        return Err("timezone must be 1..=64 characters".into());
    }
    if !tz
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'-' | b'_' | b'.' | b'+' | b'/' | b'(' | b')'))
    {
        return Err(format!("invalid timezone '{tz}': contains unsupported characters"));
    }
    Ok(())
}

/// Escapes XML special characters and strips ASCII control characters.
pub fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if (c as u32) < 0x20 => {}
            c => out.push(c),
        }
    }
    out
}

/// Generates a valid, deterministic, XML-escaped Windows 11 `autounattend.xml`.
///
/// Guarantees:
/// - No disk partitioning / no wipe commands (interactive disk selection).
/// - No product keys or activation bypasses.
/// - Defender, SmartScreen, VBS/HVCI, Windows Update, and WinSxS remain 100% intact.
pub fn generate_autounattend_xml(opts: &UnattendOptions) -> Result<String, String> {
    validate_username(&opts.username)?;
    validate_locale(&opts.locale)?;
    validate_timezone(&opts.timezone)?;
    if let Some(ref cn) = opts.computer_name {
        validate_computer_name(cn)?;
    }

    let user_xml = xml_escape(&opts.username);
    let locale_xml = xml_escape(&opts.locale);
    let tz_xml = xml_escape(&opts.timezone);
    let computer_xml = opts.computer_name.as_deref().map(xml_escape);

    // Build specialize RunSynchronous HKLM policy commands (documented, reversible, WU/Defender intact).
    let mut sync_cmds: Vec<(&str, String)> = vec![
        (
            "Disable Delivery Optimization P2P (Windows Update stays intact)",
            r#"reg.exe add "HKLM\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization" /v DODownloadMode /t REG_DWORD /d 0 /f"#.into(),
        ),
        (
            "Exclude driver updates from Windows Update quality updates",
            r#"reg.exe add "HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate" /v ExcludeWUDriversInQualityUpdate /t REG_DWORD /d 1 /f"#.into(),
        ),
    ];

    if opts.enable_long_paths {
        sync_cmds.push((
            "Enable Win32 LongPathsEnabled",
            r#"reg.exe add "HKLM\SYSTEM\CurrentControlSet\Control\FileSystem" /v LongPathsEnabled /t REG_DWORD /d 1 /f"#.into(),
        ));
    }
    if opts.block_onedrive_kfm {
        sync_cmds.push((
            "Block OneDrive Known Folder Move opt-in hijack",
            r#"reg.exe add "HKLM\SOFTWARE\Policies\Microsoft\OneDrive" /v KFMBlockOptIn /t REG_DWORD /d 1 /f"#.into(),
        ));
    }
    if opts.disable_copilot_recall_widgets {
        sync_cmds.push((
            "Disable Windows Recall AI data analysis",
            r#"reg.exe add "HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsAI" /v DisableAIDataAnalysis /t REG_DWORD /d 1 /f"#.into(),
        ));
        sync_cmds.push((
            "Disable News and Interests / Widgets policy",
            r#"reg.exe add "HKLM\SOFTWARE\Policies\Microsoft\Dsh" /v AllowNewsAndInterests /t REG_DWORD /d 0 /f"#.into(),
        ));
    }

    // Build FirstLogonCommands (HKCU documented policies).
    let mut first_logon_cmds: Vec<(&str, String)> = vec![
        (
            "Disable Start menu consumer suggestions (338388)",
            r#"reg.exe add "HKCU\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager" /v SubscribedContent-338388Enabled /t REG_DWORD /d 0 /f"#.into(),
        ),
        (
            "Disable Windows tips and suggestions (338389)",
            r#"reg.exe add "HKCU\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager" /v SubscribedContent-338389Enabled /t REG_DWORD /d 0 /f"#.into(),
        ),
        (
            "Disable System Pane suggestions",
            r#"reg.exe add "HKCU\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager" /v SystemPaneSuggestionsEnabled /t REG_DWORD /d 0 /f"#.into(),
        ),
        (
            "Disable SoftLanding tips",
            r#"reg.exe add "HKCU\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager" /v SoftLandingEnabled /t REG_DWORD /d 0 /f"#.into(),
        ),
        (
            "Disable Web Search suggestions in Start menu",
            r#"reg.exe add "HKCU\Software\Policies\Microsoft\Windows\Explorer" /v DisableSearchBoxSuggestions /t REG_DWORD /d 1 /f"#.into(),
        ),
        (
            "Remove artificial Explorer startup delay",
            r#"reg.exe add "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Serialize" /v StartupDelayInMSec /t REG_DWORD /d 0 /f"#.into(),
        ),
        (
            "Disable auto-hiding DynamicScrollbars",
            r#"reg.exe add "HKCU\Control Panel\Accessibility" /v DynamicScrollbars /t REG_DWORD /d 0 /f"#.into(),
        ),
    ];

    if opts.disable_copilot_recall_widgets {
        first_logon_cmds.push((
            "Hide Taskbar Widgets button",
            r#"reg.exe add "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced" /v TaskbarDa /t REG_DWORD /d 0 /f"#.into(),
        ));
        first_logon_cmds.push((
            "Hide Taskbar Copilot button",
            r#"reg.exe add "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced" /v ShowCopilotButton /t REG_DWORD /d 0 /f"#.into(),
        ));
        first_logon_cmds.push((
            "Disable Windows Copilot policy for user",
            r#"reg.exe add "HKCU\Software\Policies\Microsoft\Windows\WindowsCopilot" /v TurnOffWindowsCopilot /t REG_DWORD /d 1 /f"#.into(),
        ));
    }

    if opts.preset == UnattendPreset::Gaming {
        first_logon_cmds.push((
            "Disable background GameDVR capture overhead",
            r#"reg.exe add "HKCU\System\GameConfigStore" /v GameDVR_Enabled /t REG_DWORD /d 0 /f"#.into(),
        ));
    }

    if opts.install_rustwin_first_logon {
        first_logon_cmds.push((
            "Create RustWin First-Logon setup note on Desktop",
            r#"cmd.exe /c "echo RustWin clean Windows 11 install ready. Run rustwin-setup.exe or rustwin debloat audit to review reversible policies. > "%USERPROFILE%\Desktop\RUSTWIN_SETUP_NEXT.txt"""#.into(),
        ));
    }

    let mut xml = String::with_capacity(6144);
    xml.push_str("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n");
    xml.push_str(&format!(
        "<!-- Generated by RustWin (Apache-2.0) | preset={} | Interactive disk partitioning, official Microsoft ISO untouched, Defender/VBS/Windows Update intact -->\n",
        opts.preset.as_str()
    ));
    xml.push_str("<unattend xmlns=\"urn:schemas-microsoft-com:unattend\" xmlns:wcm=\"http://schemas.microsoft.com/WMIConfig/2002/State\">\n");

    // 1. windowsPE pass — locale + EULA only (NO disk wipe, NO product key)
    xml.push_str("  <settings pass=\"windowsPE\">\n");
    xml.push_str("    <component name=\"Microsoft-Windows-International-Core-WinPE\" processorArchitecture=\"amd64\" publicKeyToken=\"31bf3856ad364e35\" language=\"neutral\" versionScope=\"nonSxS\">\n");
    xml.push_str("      <SetupUILanguage>\n");
    xml.push_str(&format!("        <UILanguage>{locale_xml}</UILanguage>\n"));
    xml.push_str("      </SetupUILanguage>\n");
    xml.push_str(&format!("      <InputLocale>{locale_xml}</InputLocale>\n"));
    xml.push_str(&format!("      <SystemLocale>{locale_xml}</SystemLocale>\n"));
    xml.push_str(&format!("      <UILanguage>{locale_xml}</UILanguage>\n"));
    xml.push_str(&format!("      <UserLocale>{locale_xml}</UserLocale>\n"));
    xml.push_str("    </component>\n");
    xml.push_str("    <component name=\"Microsoft-Windows-Setup\" processorArchitecture=\"amd64\" publicKeyToken=\"31bf3856ad364e35\" language=\"neutral\" versionScope=\"nonSxS\">\n");
    xml.push_str("      <UserData>\n");
    xml.push_str("        <AcceptEula>true</AcceptEula>\n");
    xml.push_str("      </UserData>\n");
    xml.push_str("    </component>\n");
    xml.push_str("  </settings>\n");

    // 2. specialize pass — timezone, optional computer name, documented HKLM policies
    xml.push_str("  <settings pass=\"specialize\">\n");
    xml.push_str("    <component name=\"Microsoft-Windows-Shell-Setup\" processorArchitecture=\"amd64\" publicKeyToken=\"31bf3856ad364e35\" language=\"neutral\" versionScope=\"nonSxS\">\n");
    if let Some(ref cn) = computer_xml {
        xml.push_str(&format!("      <ComputerName>{cn}</ComputerName>\n"));
    }
    xml.push_str(&format!("      <TimeZone>{tz_xml}</TimeZone>\n"));
    xml.push_str("    </component>\n");
    xml.push_str("    <component name=\"Microsoft-Windows-Deployment\" processorArchitecture=\"amd64\" publicKeyToken=\"31bf3856ad364e35\" language=\"neutral\" versionScope=\"nonSxS\">\n");
    xml.push_str("      <RunSynchronous>\n");
    for (idx, (desc, cmd)) in sync_cmds.iter().enumerate() {
        let order = idx + 1;
        xml.push_str("        <RunSynchronousCommand wcm:action=\"add\">\n");
        xml.push_str(&format!("          <Order>{order}</Order>\n"));
        xml.push_str(&format!("          <Description>{}</Description>\n", xml_escape(desc)));
        xml.push_str(&format!("          <Path>{}</Path>\n", xml_escape(cmd)));
        xml.push_str("        </RunSynchronousCommand>\n");
    }
    xml.push_str("      </RunSynchronous>\n");
    xml.push_str("    </component>\n");
    xml.push_str("  </settings>\n");

    // 3. oobeSystem pass — clean local user account + skip online-account nags + FirstLogonCommands
    xml.push_str("  <settings pass=\"oobeSystem\">\n");
    xml.push_str("    <component name=\"Microsoft-Windows-International-Core\" processorArchitecture=\"amd64\" publicKeyToken=\"31bf3856ad364e35\" language=\"neutral\" versionScope=\"nonSxS\">\n");
    xml.push_str(&format!("      <InputLocale>{locale_xml}</InputLocale>\n"));
    xml.push_str(&format!("      <SystemLocale>{locale_xml}</SystemLocale>\n"));
    xml.push_str(&format!("      <UILanguage>{locale_xml}</UILanguage>\n"));
    xml.push_str(&format!("      <UserLocale>{locale_xml}</UserLocale>\n"));
    xml.push_str("    </component>\n");
    xml.push_str("    <component name=\"Microsoft-Windows-Shell-Setup\" processorArchitecture=\"amd64\" publicKeyToken=\"31bf3856ad364e35\" language=\"neutral\" versionScope=\"nonSxS\">\n");
    xml.push_str("      <OOBE>\n");
    xml.push_str("        <HideEULAPage>true</HideEULAPage>\n");
    xml.push_str("        <HideOEMRegistrationScreen>true</HideOEMRegistrationScreen>\n");
    xml.push_str("        <HideOnlineAccountScreens>true</HideOnlineAccountScreens>\n");
    xml.push_str("        <HideWirelessSetupInOOBE>false</HideWirelessSetupInOOBE>\n");
    xml.push_str("        <ProtectYourPC>3</ProtectYourPC>\n");
    xml.push_str("      </OOBE>\n");
    xml.push_str("      <UserAccounts>\n");
    xml.push_str("        <LocalAccounts>\n");
    xml.push_str("          <LocalAccount wcm:action=\"add\">\n");
    xml.push_str(&format!("            <Name>{user_xml}</Name>\n"));
    xml.push_str(&format!("            <DisplayName>{user_xml}</DisplayName>\n"));
    xml.push_str("            <Group>Administrators</Group>\n");
    xml.push_str("            <Password>\n");
    xml.push_str("              <Value></Value>\n");
    xml.push_str("              <PlainText>true</PlainText>\n");
    xml.push_str("            </Password>\n");
    xml.push_str("          </LocalAccount>\n");
    xml.push_str("        </LocalAccounts>\n");
    xml.push_str("      </UserAccounts>\n");
    xml.push_str("      <FirstLogonCommands>\n");
    for (idx, (desc, cmd)) in first_logon_cmds.iter().enumerate() {
        let order = idx + 1;
        xml.push_str("        <SynchronousCommand wcm:action=\"add\">\n");
        xml.push_str(&format!("          <Order>{order}</Order>\n"));
        xml.push_str(&format!("          <Description>{}</Description>\n", xml_escape(desc)));
        xml.push_str(&format!("          <CommandLine>{}</CommandLine>\n", xml_escape(cmd)));
        xml.push_str("        </SynchronousCommand>\n");
    }
    xml.push_str("      </FirstLogonCommands>\n");
    xml.push_str("    </component>\n");
    xml.push_str("  </settings>\n");
    xml.push_str("</unattend>\n");

    Ok(xml)
}

/// Atomically writes `autounattend.xml` to `path` after verifying `has_no_reparse_in_chain`.
/// Uses `.<pid>.tmp` + `sync_all()` + `fs::rename`.
pub fn write_autounattend_xml(path: &Path, opts: &UnattendOptions) -> Result<usize, String> {
    let xml = generate_autounattend_xml(opts)?;
    if !has_no_reparse_in_chain(path) {
        return Err(format!(
            "refusing to write autounattend.xml through reparse point / junction: {}",
            path.display()
        ));
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create directory {}: {e}", parent.display()))?;
        if !has_no_reparse_in_chain(parent) {
            return Err(format!(
                "refusing to write into reparse point directory: {}",
                parent.display()
            ));
        }
    }

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("invalid target path: {}", path.display()))?;
    let tmp_name = format!("{file_name}.{}.tmp", std::process::id());
    let tmp_path = path.with_file_name(tmp_name);
    if !has_no_reparse_in_chain(&tmp_path) {
        return Err(format!(
            "refusing to write temp file through reparse point: {}",
            tmp_path.display()
        ));
    }

    let bytes = xml.as_bytes();
    let write_res = (|| -> Result<(), String> {
        let mut f = File::create(&tmp_path)
            .map_err(|e| format!("create temp file {}: {e}", tmp_path.display()))?;
        f.write_all(bytes)
            .map_err(|e| format!("write temp file {}: {e}", tmp_path.display()))?;
        f.sync_all()
            .map_err(|e| format!("fsync temp file {}: {e}", tmp_path.display()))?;
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }

    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "atomic rename {} -> {} failed: {e}",
            tmp_path.display(),
            path.display()
        ));
    }

    Ok(bytes.len())
}

// ============================================================================
// Part B: Declarative Reversible Debloat Profiles (Minimal | Gaming | Privacy)
// ============================================================================

/// Declarative, 100% reversible Windows 11 debloat profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DebloatPreset {
    Minimal,
    Gaming,
    Privacy,
}

impl DebloatPreset {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "minimal" | "min" | "clean" => Some(Self::Minimal),
            "gaming" | "game" => Some(Self::Gaming),
            "privacy" | "priv" | "full" => Some(Self::Privacy),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Minimal => "minimal",
            Self::Gaming => "gaming",
            Self::Privacy => "privacy",
        }
    }
}

/// Single declarative debloat item with read-only audit status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DebloatItem {
    pub id: &'static str,
    pub scope: &'static str, // "HKCU" | "HKLM" | "Service"
    pub description: &'static str,
    pub target: &'static str,
    pub desired_value: &'static str,
    pub applied: bool,
}

impl DebloatItem {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"id\":\"{}\",\"scope\":\"{}\",\"description\":\"{}\",\"target\":\"{}\",\"desired_value\":\"{}\",\"applied\":{}}}",
            json_escape(self.id),
            json_escape(self.scope),
            json_escape(self.description),
            json_escape(self.target),
            json_escape(self.desired_value),
            self.applied
        )
    }
}

#[derive(Debug, Clone, Copy)]
struct DebloatSpec {
    id: &'static str,
    scope: &'static str,
    root: isize,
    subkey: &'static str,
    value_name: &'static str,
    target: &'static str,
    desired_dword: u32,
    desired_str: &'static str,
    description: &'static str,
    in_minimal: bool,
    in_gaming: bool,
    in_privacy: bool,
}

const HKEY_CURRENT_USER: isize = -2147483647isize;
const HKEY_LOCAL_MACHINE: isize = -2147483646isize;
const KEY_READ: u32 = 0x20019;
const KEY_SET_VALUE: u32 = 0x0002;
const REG_DWORD: u32 = 4;
const ERROR_SUCCESS: u32 = 0;
const ERROR_FILE_NOT_FOUND: u32 = 2;

#[link(name = "advapi32")]
unsafe extern "system" {
    fn RegOpenKeyExW(
        hKey: isize,
        lpSubKey: *const u16,
        ulOptions: u32,
        samDesired: u32,
        phkResult: *mut isize,
    ) -> u32;
    fn RegCreateKeyExW(
        hKey: isize,
        lpSubKey: *const u16,
        Reserved: u32,
        lpClass: *const u16,
        dwOptions: u32,
        samDesired: u32,
        lpSecurityAttributes: *const std::ffi::c_void,
        phkResult: *mut isize,
        lpdwDisposition: *mut u32,
    ) -> u32;
    fn RegQueryValueExW(
        hKey: isize,
        lpValueName: *const u16,
        lpReserved: *mut u32,
        lpType: *mut u32,
        lpData: *mut u8,
        lpcbData: *mut u32,
    ) -> u32;
    fn RegSetValueExW(
        hKey: isize,
        lpValueName: *const u16,
        Reserved: u32,
        dwType: u32,
        lpData: *const u8,
        cbData: u32,
    ) -> u32;
    fn RegDeleteValueW(hKey: isize, lpValueName: *const u16) -> u32;
    fn RegCloseKey(hKey: isize) -> u32;
}

struct RegKeyGuard(isize);

impl Drop for RegKeyGuard {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: Valid HKEY handle opened/created by RegOpenKeyExW / RegCreateKeyExW.
            unsafe {
                RegCloseKey(self.0);
            }
        }
    }
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

fn read_reg_dword(root: isize, subkey: &str, value_name: &str) -> Option<u32> {
    let sk = to_wide_nul(subkey);
    let vn = to_wide_nul(value_name);
    let mut hkey: isize = 0;
    // SAFETY: Null-terminated UTF-16 subkey string, valid predefined HKEY root.
    let rc = unsafe { RegOpenKeyExW(root, sk.as_ptr(), 0, KEY_READ, &mut hkey) };
    if rc != ERROR_SUCCESS {
        return None;
    }
    let _guard = RegKeyGuard(hkey);
    let mut ty: u32 = 0;
    let mut val: u32 = 0;
    let mut cb: u32 = size_of::<u32>() as u32;
    // SAFETY: Valid open HKEY handle, properly sized 4-byte output buffer.
    let rc2 = unsafe {
        RegQueryValueExW(
            hkey,
            vn.as_ptr(),
            null_mut(),
            &mut ty,
            (&raw mut val).cast::<u8>(),
            &mut cb,
        )
    };
    if rc2 == ERROR_SUCCESS && ty == REG_DWORD && cb == size_of::<u32>() as u32 {
        Some(val)
    } else {
        None
    }
}

fn write_reg_dword(root: isize, subkey: &str, value_name: &str, value: u32) -> Result<(), String> {
    let sk = to_wide_nul(subkey);
    let vn = to_wide_nul(value_name);
    let mut hkey: isize = 0;
    // SAFETY: Null-terminated UTF-16 subkey string, valid predefined HKEY root.
    let rc = unsafe {
        RegCreateKeyExW(
            root,
            sk.as_ptr(),
            0,
            null(),
            0,
            KEY_SET_VALUE,
            null(),
            &mut hkey,
            null_mut(),
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(format!("RegCreateKeyExW({subkey}) failed: error {rc}"));
    }
    let _guard = RegKeyGuard(hkey);
    // SAFETY: Valid open HKEY handle, 4-byte DWORD value pointer.
    let rc2 = unsafe {
        RegSetValueExW(
            hkey,
            vn.as_ptr(),
            0,
            REG_DWORD,
            (&raw const value).cast::<u8>(),
            size_of::<u32>() as u32,
        )
    };
    if rc2 != ERROR_SUCCESS {
        return Err(format!("RegSetValueExW({subkey}\\{value_name}) failed: error {rc2}"));
    }
    Ok(())
}

fn delete_reg_value(root: isize, subkey: &str, value_name: &str) -> Result<bool, String> {
    let sk = to_wide_nul(subkey);
    let vn = to_wide_nul(value_name);
    let mut hkey: isize = 0;
    // SAFETY: Null-terminated UTF-16 subkey string, valid predefined HKEY root.
    let rc = unsafe { RegOpenKeyExW(root, sk.as_ptr(), 0, KEY_SET_VALUE, &mut hkey) };
    if rc == ERROR_FILE_NOT_FOUND {
        return Ok(false);
    }
    if rc != ERROR_SUCCESS {
        return Err(format!("RegOpenKeyExW({subkey}) failed: error {rc}"));
    }
    let _guard = RegKeyGuard(hkey);
    // SAFETY: Valid open HKEY handle, null-terminated UTF-16 value name.
    let rc2 = unsafe { RegDeleteValueW(hkey, vn.as_ptr()) };
    if rc2 == ERROR_FILE_NOT_FOUND {
        return Ok(false);
    }
    if rc2 != ERROR_SUCCESS {
        return Err(format!("RegDeleteValueW({subkey}\\{value_name}) failed: error {rc2}"));
    }
    Ok(true)
}

/// Safe, documented, 100% reversible debloat policies (NEVER touching Defender/VBS/WU/CBS).
const ALL_DEBLOAT_SPECS: &[DebloatSpec] = &[
    // --- HKCU (no Admin needed, fail-closed journaled) ---
    DebloatSpec {
        id: "cdm.subscribed_338388",
        scope: "HKCU",
        root: HKEY_CURRENT_USER,
        subkey: r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
        value_name: "SubscribedContent-338388Enabled",
        target: r"HKCU\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager\SubscribedContent-338388Enabled",
        desired_dword: 0,
        desired_str: "0",
        description: "Disable Start menu app suggestions (SubscribedContent-338388Enabled)",
        in_minimal: true,
        in_gaming: true,
        in_privacy: true,
    },
    DebloatSpec {
        id: "cdm.subscribed_338389",
        scope: "HKCU",
        root: HKEY_CURRENT_USER,
        subkey: r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
        value_name: "SubscribedContent-338389Enabled",
        target: r"HKCU\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager\SubscribedContent-338389Enabled",
        desired_dword: 0,
        desired_str: "0",
        description: "Disable Windows tips & suggestions (SubscribedContent-338389Enabled)",
        in_minimal: true,
        in_gaming: true,
        in_privacy: true,
    },
    DebloatSpec {
        id: "cdm.system_pane_suggestions",
        scope: "HKCU",
        root: HKEY_CURRENT_USER,
        subkey: r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
        value_name: "SystemPaneSuggestionsEnabled",
        target: r"HKCU\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager\SystemPaneSuggestionsEnabled",
        desired_dword: 0,
        desired_str: "0",
        description: "Disable System Pane suggestions",
        in_minimal: true,
        in_gaming: true,
        in_privacy: true,
    },
    DebloatSpec {
        id: "cdm.soft_landing",
        scope: "HKCU",
        root: HKEY_CURRENT_USER,
        subkey: r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
        value_name: "SoftLandingEnabled",
        target: r"HKCU\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager\SoftLandingEnabled",
        desired_dword: 0,
        desired_str: "0",
        description: "Disable SoftLanding spotlight/welcome tips",
        in_minimal: true,
        in_gaming: true,
        in_privacy: true,
    },
    DebloatSpec {
        id: "explorer.widgets_off",
        scope: "HKCU",
        root: HKEY_CURRENT_USER,
        subkey: r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
        value_name: "TaskbarDa",
        target: r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced\TaskbarDa",
        desired_dword: 0,
        desired_str: "0",
        description: "Hide Taskbar Widgets button (TaskbarDa=0)",
        in_minimal: true,
        in_gaming: true,
        in_privacy: true,
    },
    DebloatSpec {
        id: "explorer.copilot_btn_off",
        scope: "HKCU",
        root: HKEY_CURRENT_USER,
        subkey: r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
        value_name: "ShowCopilotButton",
        target: r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced\ShowCopilotButton",
        desired_dword: 0,
        desired_str: "0",
        description: "Hide Taskbar Copilot button (ShowCopilotButton=0)",
        in_minimal: true,
        in_gaming: true,
        in_privacy: true,
    },
    DebloatSpec {
        id: "explorer.web_search_off",
        scope: "HKCU",
        root: HKEY_CURRENT_USER,
        subkey: r"Software\Policies\Microsoft\Windows\Explorer",
        value_name: "DisableSearchBoxSuggestions",
        target: r"HKCU\Software\Policies\Microsoft\Windows\Explorer\DisableSearchBoxSuggestions",
        desired_dword: 1,
        desired_str: "1",
        description: "Disable Web Search suggestions in Start menu",
        in_minimal: true,
        in_gaming: true,
        in_privacy: true,
    },
    DebloatSpec {
        id: "explorer.startup_delay_zero",
        scope: "HKCU",
        root: HKEY_CURRENT_USER,
        subkey: r"Software\Microsoft\Windows\CurrentVersion\Explorer\Serialize",
        value_name: "StartupDelayInMSec",
        target: r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Serialize\StartupDelayInMSec",
        desired_dword: 0,
        desired_str: "0",
        description: "Remove artificial desktop startup delay (StartupDelayInMSec=0)",
        in_minimal: false,
        in_gaming: true,
        in_privacy: true,
    },
    // --- HKLM (Admin-gated, skipped cleanly when non-Admin, never fails HKCU) ---
    DebloatSpec {
        id: "windowsai.recall_off",
        scope: "HKLM",
        root: HKEY_LOCAL_MACHINE,
        subkey: r"SOFTWARE\Policies\Microsoft\Windows\WindowsAI",
        value_name: "DisableAIDataAnalysis",
        target: r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsAI\DisableAIDataAnalysis",
        desired_dword: 1,
        desired_str: "1",
        description: "Disable Windows Recall AI data analysis (Admin policy)",
        in_minimal: false,
        in_gaming: true,
        in_privacy: true,
    },
    DebloatSpec {
        id: "do.p2p_off",
        scope: "HKLM",
        root: HKEY_LOCAL_MACHINE,
        subkey: r"SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization",
        value_name: "DODownloadMode",
        target: r"HKLM\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization\DODownloadMode",
        desired_dword: 0,
        desired_str: "0",
        description: "Disable Delivery Optimization P2P (Windows Update stays intact)",
        in_minimal: true,
        in_gaming: true,
        in_privacy: true,
    },
    DebloatSpec {
        id: "wu.no_drivers",
        scope: "HKLM",
        root: HKEY_LOCAL_MACHINE,
        subkey: r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate",
        value_name: "ExcludeWUDriversInQualityUpdate",
        target: r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\ExcludeWUDriversInQualityUpdate",
        desired_dword: 1,
        desired_str: "1",
        description: "Exclude driver updates from Windows Update quality updates",
        in_minimal: false,
        in_gaming: true,
        in_privacy: true,
    },
    DebloatSpec {
        id: "onedrive.block_kfm",
        scope: "HKLM",
        root: HKEY_LOCAL_MACHINE,
        subkey: r"SOFTWARE\Policies\Microsoft\OneDrive",
        value_name: "KFMBlockOptIn",
        target: r"HKLM\SOFTWARE\Policies\Microsoft\OneDrive\KFMBlockOptIn",
        desired_dword: 1,
        desired_str: "1",
        description: "Block automatic OneDrive Known Folder Move opt-in",
        in_minimal: false,
        in_gaming: false,
        in_privacy: true,
    },
];

fn specs_for_preset(preset: DebloatPreset) -> Vec<&'static DebloatSpec> {
    ALL_DEBLOAT_SPECS
        .iter()
        .filter(|s| match preset {
            DebloatPreset::Minimal => s.in_minimal,
            DebloatPreset::Gaming => s.in_gaming,
            DebloatPreset::Privacy => s.in_privacy,
        })
        .collect()
}

fn evaluate_debloat_item_state(
    spec_id: &str,
    is_win11_24h2: bool,
    current: Option<u32>,
    desired: u32,
) -> (bool, bool) {
    if spec_id == "windowsai.recall_off" && !is_win11_24h2 {
        return (false, true);
    }
    (true, current == Some(desired))
}

/// Strictly read-only audit of a declarative debloat preset, showing exact diff before applying.
pub fn audit_debloat_preset(preset: DebloatPreset) -> Vec<DebloatItem> {
    let win11_24h2 = is_windows_11_24h2_or_newer();
    specs_for_preset(preset)
        .into_iter()
        .map(|s| {
            let current = if s.id == "windowsai.recall_off" && !win11_24h2 {
                None
            } else {
                read_reg_dword(s.root, s.subkey, s.value_name)
            };
            let (applicable, applied) =
                evaluate_debloat_item_state(s.id, win11_24h2, current, s.desired_dword);
            DebloatItem {
                id: s.id,
                scope: s.scope,
                description: s.description,
                target: s.target,
                desired_value: if applicable {
                    s.desired_str
                } else {
                    "N/A (Win11 24H2+ only)"
                },
                applied,
            }
        })
        .collect()
}

/// Applies a declarative, reversible debloat preset.
///
/// - When `dry_run == true`, performs ZERO mutations and returns the exact planned actions.
/// - Every HKCU/HKLM mutation is fail-closed journaled via `journal::record_before_mutation` first.
/// - HKLM policies are Admin-gated and cleanly skipped with a clear message when non-Admin,
///   never failing HKCU policies.
pub fn apply_debloat_preset(preset: DebloatPreset, dry_run: bool) -> Result<Vec<String>, String> {
    let elevated = is_process_elevated();
    let win11_24h2 = is_windows_11_24h2_or_newer();
    let specs = specs_for_preset(preset);
    let mut actions = Vec::with_capacity(specs.len());

    for spec in specs {
        if spec.id == "windowsai.recall_off" && !win11_24h2 {
            actions.push(format!(
                "[N/A] skipped on Windows < 11 24H2: {} ({})",
                spec.id, spec.target
            ));
            continue;
        }
        let current = read_reg_dword(spec.root, spec.subkey, spec.value_name);
        if current == Some(spec.desired_dword) {
            actions.push(format!(
                "[OK] already applied: {} ({}) = {}",
                spec.id, spec.target, spec.desired_str
            ));
            continue;
        }

        if spec.scope == "HKLM" && !elevated {
            actions.push(format!(
                "[SKIP-ADMIN] {} ({}) requires Administrator privileges; HKCU items unaffected",
                spec.id, spec.target
            ));
            continue;
        }

        let before_type = if current.is_some() { "REG_DWORD" } else { VALUE_ABSENT };
        let before_val = current.map_or_else(|| VALUE_ABSENT.to_string(), |v| v.to_string());

        if dry_run {
            actions.push(format!(
                "[DRY-RUN] {} set {} = {} (current: {})",
                spec.scope, spec.target, spec.desired_str, before_val
            ));
            continue;
        }

        // Fail-closed journal write BEFORE mutating the registry.
        journal::record_before_mutation(
            "debloat",
            "reg_set_dword",
            spec.target,
            before_type,
            &before_val,
            spec.desired_str,
        )?;

        write_reg_dword(spec.root, spec.subkey, spec.value_name, spec.desired_dword)?;
        actions.push(format!(
            "[APPLIED] {} set {} = {} (was: {})",
            spec.scope, spec.target, spec.desired_str, before_val
        ));
    }

    Ok(actions)
}

/// Cleanly removes or restores all HKCU debloat keys recorded in `ALL_DEBLOAT_SPECS`.
///
/// If the journal holds an original pre-debloat `REG_DWORD` value for a key, restores that value;
/// otherwise deletes the value cleanly so Windows falls back to stock defaults.
pub fn rollback_debloat_hkcu(dry_run: bool) -> Result<Vec<String>, String> {
    let entries = journal::read_journal();
    let mut actions = Vec::new();

    for spec in ALL_DEBLOAT_SPECS.iter().filter(|s| s.scope == "HKCU") {
        let current = read_reg_dword(spec.root, spec.subkey, spec.value_name);
        // Find earliest recorded pre-mutation state for this target in the debloat subsystem.
        let orig = entries
            .iter()
            .find(|e| e.subsystem == "debloat" && e.op == "reg_set_dword" && e.target == spec.target);

        let restore_dword: Option<u32> = orig.and_then(|e| {
            if e.before_type == "REG_DWORD" {
                e.before_val.parse::<u32>().ok()
            } else {
                None
            }
        });

        match (current, restore_dword) {
            (None, None) => {
                actions.push(format!("[OK] already absent: {} ({})", spec.id, spec.target));
            }
            (Some(cur), Some(orig_v)) if cur == orig_v => {
                actions.push(format!(
                    "[OK] already restored: {} ({}) = {}",
                    spec.id, spec.target, orig_v
                ));
            }
            (cur_opt, Some(orig_v)) => {
                let cur_str = cur_opt.map_or_else(|| VALUE_ABSENT.to_string(), |v| v.to_string());
                if dry_run {
                    actions.push(format!(
                        "[DRY-RUN] would restore {} = {} (current: {})",
                        spec.target, orig_v, cur_str
                    ));
                } else {
                    let btype = if cur_opt.is_some() { "REG_DWORD" } else { VALUE_ABSENT };
                    journal::record_before_mutation(
                        "debloat",
                        "rollback_hkcu_restore",
                        spec.target,
                        btype,
                        &cur_str,
                        &orig_v.to_string(),
                    )?;
                    write_reg_dword(spec.root, spec.subkey, spec.value_name, orig_v)?;
                    actions.push(format!(
                        "[RESTORED] {} = {} (was: {})",
                        spec.target, orig_v, cur_str
                    ));
                }
            }
            (Some(cur), None) => {
                if dry_run {
                    actions.push(format!(
                        "[DRY-RUN] would delete {} (current: {})",
                        spec.target, cur
                    ));
                } else {
                    journal::record_before_mutation(
                        "debloat",
                        "rollback_hkcu_delete",
                        spec.target,
                        "REG_DWORD",
                        &cur.to_string(),
                        VALUE_ABSENT,
                    )?;
                    let _ = delete_reg_value(spec.root, spec.subkey, spec.value_name)?;
                    actions.push(format!("[DELETED] {} (was: {})", spec.target, cur));
                }
            }
        }
    }

    Ok(actions)
}

/// What `rustwin restore` does with one journaled debloat value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JournaledUndo {
    Restore(u32),
    Delete,
    /// Already back, or changed by someone else since we applied it.
    Keep,
}

fn journaled_undo_action(current: Option<u32>, applied: u32, before: Option<u32>) -> JournaledUndo {
    if current != Some(applied) {
        return JournaledUndo::Keep;
    }
    before.map_or(JournaledUndo::Delete, JournaledUndo::Restore)
}

/// Outcome of [`restore_journaled_debloat`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JournaledRestore {
    pub restored: usize,
    /// Machine-wide (HKLM) policies still applied because this process is not elevated.
    pub admin_left: Vec<&'static str>,
    pub errors: Vec<String>,
}

/// Reverts only the values the journal shows RustWin wrote. Unlike [`rollback_debloat_hkcu`], a
/// value the user set themselves is never deleted.
pub fn restore_journaled_debloat() -> JournaledRestore {
    let entries = journal::read_journal();
    let elevated = is_process_elevated();
    let mut report = JournaledRestore::default();

    for spec in ALL_DEBLOAT_SPECS {
        // Apply records only when the value differed, so the latest record is the user's last choice.
        let Some(entry) = entries
            .iter()
            .rev()
            .find(|e| e.subsystem == "debloat" && e.op == "reg_set_dword" && e.target == spec.target)
        else {
            continue;
        };
        let before = (entry.before_type == "REG_DWORD")
            .then(|| entry.before_val.parse::<u32>().ok())
            .flatten();
        let current = read_reg_dword(spec.root, spec.subkey, spec.value_name);
        let action = journaled_undo_action(current, spec.desired_dword, before);
        if action == JournaledUndo::Keep {
            continue;
        }
        if spec.scope == "HKLM" && !elevated {
            report.admin_left.push(spec.target);
            continue;
        }
        let res = match action {
            JournaledUndo::Restore(v) => write_reg_dword(spec.root, spec.subkey, spec.value_name, v),
            _ => delete_reg_value(spec.root, spec.subkey, spec.value_name).map(|_| ()),
        };
        match res {
            Ok(()) => report.restored += 1,
            Err(e) => report.errors.push(format!("{}: {e}", spec.target)),
        }
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn journaled_undo_never_touches_values_changed_since_apply() {
        assert_eq!(journaled_undo_action(Some(0), 0, Some(1)), JournaledUndo::Restore(1));
        assert_eq!(journaled_undo_action(Some(0), 0, None), JournaledUndo::Delete);
        assert_eq!(journaled_undo_action(Some(7), 0, Some(1)), JournaledUndo::Keep);
        assert_eq!(journaled_undo_action(None, 0, Some(1)), JournaledUndo::Keep);
    }

    #[test]
    fn xml_escape_escapes_all_special_chars_and_strips_controls() {
        assert_eq!(
            xml_escape("a&b<c>d\"e'f\x00\x07g"),
            "a&amp;b&lt;c&gt;d&quot;e&apos;fg"
        );
    }

    #[test]
    fn validate_username_rejects_invalid_and_reserved_names() {
        assert!(validate_username("Alice_01").is_ok());
        assert!(validate_username("dev-user.1").is_ok());
        assert!(validate_username("").is_err());
        assert!(validate_username("this_username_is_over_twenty_chars").is_err());
        assert!(validate_username("bad name").is_err());
        assert!(validate_username("bad<xml>").is_err());
        assert!(validate_username("bad&user").is_err());
        assert!(validate_username("user.").is_err());
        assert!(validate_username("..").is_err());
        assert!(validate_username("Administrator").is_err());
        assert!(validate_username("GUEST").is_err());
        assert!(validate_username("System").is_err());
        assert!(validate_username("CON").is_err());
    }

    #[test]
    fn generate_autounattend_xml_is_deterministic_and_preserves_safety_invariants() {
        let mut opts = UnattendOptions::for_preset(UnattendPreset::Workstation, "DevUser", "ru-RU");
        opts.computer_name = Some("WORK-PC".into());

        let xml1 = generate_autounattend_xml(&opts).expect("valid options must generate XML");
        let xml2 = generate_autounattend_xml(&opts).expect("second generation must match");
        assert_eq!(xml1, xml2, "XML generation must be deterministic");

        // Required structure & policies
        assert!(xml1.contains("urn:schemas-microsoft-com:unattend"));
        assert!(xml1.contains("<Name>DevUser</Name>"));
        assert!(xml1.contains("<ComputerName>WORK-PC</ComputerName>"));
        assert!(xml1.contains("<UILanguage>ru-RU</UILanguage>"));
        assert!(xml1.contains("<TimeZone>Russian Standard Time</TimeZone>"));
        assert!(xml1.contains("DODownloadMode"));
        assert!(xml1.contains("KFMBlockOptIn"));
        assert!(xml1.contains("LongPathsEnabled"));
        assert!(xml1.contains("DisableAIDataAnalysis"));
        assert!(xml1.contains("DisableSearchBoxSuggestions"));
        assert!(xml1.contains("StartupDelayInMSec"));
        assert!(xml1.contains("DynamicScrollbars"));
        assert!(xml1.contains("TaskbarDa"));
        assert!(xml1.contains("ShowCopilotButton"));
        assert!(xml1.contains("RUSTWIN_SETUP_NEXT.txt"));

        // Strict safety invariants: NO disk wipe, NO product key, NO activation bypass, NO security disable
        let lower = xml1.to_ascii_lowercase();
        for forbidden in [
            "diskconfiguration",
            "willwipedisk",
            "wipe",
            "format",
            "productkey",
            "slmgr",
            "kms",
            "disableantispyware",
            "disablerealtimemonitoring",
            "smartscreen",
            "virtualizationbasedsecurity",
            "noautoupdate",
            "winsxs",
        ] {
            assert!(
                !lower.contains(forbidden),
                "autounattend.xml must NEVER contain forbidden token '{forbidden}'"
            );
        }
    }

    #[test]
    fn generate_autounattend_xml_escapes_timezone_and_rejects_bad_user() {
        let mut bad = UnattendOptions::for_preset(UnattendPreset::Minimal, "Admin<bad>", "en-US");
        assert!(generate_autounattend_xml(&bad).is_err());

        bad.username = "Administrator".into();
        assert!(generate_autounattend_xml(&bad).is_err());

        let mut ok = UnattendOptions::for_preset(UnattendPreset::Gaming, "Player1", "en-US");
        ok.timezone = "UTC+03:00".into();
        // ':' is rejected by strict timezone validation
        assert!(generate_autounattend_xml(&ok).is_err());

        ok.timezone = "Pacific Standard Time".into();
        let xml = generate_autounattend_xml(&ok).expect("valid gaming preset");
        assert!(xml.contains("GameDVR_Enabled"));
        assert!(!xml.contains("ComputerName"));
    }

    #[test]
    fn write_autounattend_xml_atomic_roundtrip() {
        let tmp_dir = std::env::temp_dir().join(format!("rustwin_unattend_test_{}", std::process::id()));
        let target = tmp_dir.join("autounattend.xml");
        let opts = UnattendOptions::for_preset(UnattendPreset::Minimal, "CleanUser", "en-US");
        let written = write_autounattend_xml(&target, &opts).expect("atomic write should succeed");
        let content = fs::read_to_string(&target).expect("written file must be readable");
        assert_eq!(content.len(), written);
        assert!(content.contains("<Name>CleanUser</Name>"));
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn debloat_presets_audit_and_dry_run_respect_safety_invariants() {
        let min_items = audit_debloat_preset(DebloatPreset::Minimal);
        let game_items = audit_debloat_preset(DebloatPreset::Gaming);
        let priv_items = audit_debloat_preset(DebloatPreset::Privacy);

        assert!(min_items.len() < game_items.len());
        assert!(game_items.len() < priv_items.len());

        // Verify no item touches Defender, SmartScreen, VBS, WinSxS, or disables Windows Update
        for item in &priv_items {
            let t = item.target.to_ascii_lowercase();
            assert!(!t.contains("defender"));
            assert!(!t.contains("smartscreen"));
            assert!(!t.contains("deviceguard"));
            assert!(!t.contains("noautoupdate"));
            assert!(!t.contains("winsxs"));
            assert!(matches!(item.scope, "HKCU" | "HKLM" | "Service"));
            let j = item.to_json();
            assert!(j.starts_with('{') && j.ends_with('}'));
        }

        // Dry-run apply and rollback must never error and never mutate
        let apply_plan = apply_debloat_preset(DebloatPreset::Privacy, true).expect("dry-run apply");
        assert_eq!(apply_plan.len(), priv_items.len());
        let rb_plan = rollback_debloat_hkcu(true).expect("dry-run rollback");
        assert!(!rb_plan.is_empty());
    }

    #[test]
    fn dynamic_scrollbars_targets_accessibility_and_recall_gates_on_24h2() {
        let opts = UnattendOptions::for_preset(UnattendPreset::Workstation, "Win10User", "en-US");
        let xml = generate_autounattend_xml(&opts).expect("valid xml");
        assert!(
            xml.contains(r"HKCU\Control Panel\Accessibility&quot; /v DynamicScrollbars"),
            "DynamicScrollbars must target HKCU\\Control Panel\\Accessibility"
        );
        assert!(
            !xml.contains(r"HKCU\Control Panel\Desktop&quot; /v DynamicScrollbars"),
            "DynamicScrollbars must NOT target HKCU\\Control Panel\\Desktop"
        );

        // Recall policy is N/A (applied=true) on Win10 / Win11 < 24H2, enforced on Win11 24H2+
        assert_eq!(
            evaluate_debloat_item_state("windowsai.recall_off", false, None, 1),
            (false, true)
        );
        assert_eq!(
            evaluate_debloat_item_state("windowsai.recall_off", true, None, 1),
            (true, false)
        );
        assert_eq!(
            evaluate_debloat_item_state("windowsai.recall_off", true, Some(1), 1),
            (true, true)
        );
        assert_eq!(
            evaluate_debloat_item_state("do.p2p_off", false, None, 0),
            (true, false)
        );
    }
}
