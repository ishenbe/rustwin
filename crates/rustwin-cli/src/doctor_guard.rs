//! Honest 5-state Sacred Guardrails for `rustwin doctor` and `rustwin doctor --audit`.
//!
//! Shares `crate::trim::SACRED_DENYLIST` as the single source of truth so doctor checks and
//! `rustwin trim` safety boundaries can never drift apart. Unreadable or missing service keys
//! report `UNKNOWN` instead of silently passing.

use std::fs;
use std::path::{Path, PathBuf};

use rustwin_vram::nt_basis::read_service_start;
use rustwin_vram::paths::cpu_brand_name;

use crate::sys::reg_query_value;
use crate::trim::{RegReadState, SACRED_DENYLIST, read_hkcu_dword_state};

const WEBVIEW2_GUID: &str = "{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardStatus {
    Pass,
    Warn,
    Fail,
    Unknown,
    /// Reserved in the 5-state guardrail contract for platform-scoped checks.
    #[allow(dead_code)]
    NotApplicable,
}

impl GuardStatus {
    pub fn tag(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Warn => "WARN",
            Self::Fail => "FAIL",
            Self::Unknown => "UNKNOWN",
            Self::NotApplicable => "N/A",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardCheck {
    pub id: &'static str,
    pub label: &'static str,
    pub status: GuardStatus,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GuardSummary {
    pub warns: u32,
    pub fails: u32,
    pub unknowns: u32,
}

pub fn sacred_denylist_count() -> usize {
    SACRED_DENYLIST.len()
}

/// 1. Clipboard History (`Win+V`) — `cbdhsvc\Start`.
pub fn evaluate_clipboard_guard(cbdhsvc_start: Option<u32>) -> GuardCheck {
    let (status, detail) = match cbdhsvc_start {
        Some(4) => (
            GuardStatus::Fail,
            "cbdhsvc Disabled (Start=4) — Win+V Clipboard History will not work".into(),
        ),
        Some(s) => (
            GuardStatus::Pass,
            format!("cbdhsvc Start={s} (Win+V Clipboard History preserved)"),
        ),
        None => (
            GuardStatus::Unknown,
            "cbdhsvc\\Start unreadable or absent — cannot verify Win+V Clipboard History".into(),
        ),
    };
    GuardCheck {
        id: "sacred_clipboard_winv",
        label: "Clipboard History (Win+V)",
        status,
        detail,
    }
}

/// 2. AppX & Store Licensing Runtimes — `AppXSvc`, `ClipSVC`, and `WebView2`.
pub fn evaluate_appx_store_guard(
    appx_start: Option<u32>,
    clip_start: Option<u32>,
    webview2_version: Option<&str>,
) -> GuardCheck {
    let fmt_start = |v: Option<u32>| v.map_or_else(|| "UNKNOWN".into(), |n| n.to_string());
    let wv2_label = webview2_version.unwrap_or("NOT_FOUND");
    let status = if appx_start == Some(4) || clip_start == Some(4) {
        GuardStatus::Fail
    } else if appx_start.is_none() || clip_start.is_none() {
        GuardStatus::Unknown
    } else if webview2_version.is_none() {
        GuardStatus::Warn
    } else {
        GuardStatus::Pass
    };
    let detail = match status {
        GuardStatus::Fail => format!(
            "AppXSvc={} ClipSVC={} (Disabled Start=4 breaks AppX/Store licensing!) | WebView2={wv2_label}",
            fmt_start(appx_start),
            fmt_start(clip_start),
        ),
        GuardStatus::Unknown => format!(
            "AppXSvc={} ClipSVC={} (unreadable — cannot verify licensing services) | WebView2={wv2_label}",
            fmt_start(appx_start),
            fmt_start(clip_start),
        ),
        GuardStatus::Warn => format!(
            "AppXSvc={} ClipSVC={} healthy | WebView2 runtime not detected",
            fmt_start(appx_start),
            fmt_start(clip_start),
        ),
        GuardStatus::Pass | GuardStatus::NotApplicable => format!(
            "AppXSvc={} ClipSVC={} | WebView2={wv2_label}",
            fmt_start(appx_start),
            fmt_start(clip_start),
        ),
    };
    GuardCheck {
        id: "sacred_appx_store_wv2",
        label: "AppX / Store / WebView2",
        status,
        detail,
    }
}

/// 3. Input / IME / Snipping Infrastructure — `TextInputHost.exe` + `WpnService`/`WpnUserService`.
pub fn evaluate_input_ime_guard(
    text_input_host: Option<bool>,
    text_input_path: Option<&str>,
    wpn_start: Option<u32>,
    wpn_user_start: Option<u32>,
) -> GuardCheck {
    let fmt_start = |v: Option<u32>| v.map_or_else(|| "UNKNOWN".into(), |n| n.to_string());
    let host_desc = match (text_input_host, text_input_path) {
        (Some(true), Some(p)) => format!("TextInputHost=OK ({p})"),
        (Some(true), None) => "TextInputHost=OK".into(),
        (Some(false), _) => "TextInputHost=MISSING".into(),
        (None, _) => "TextInputHost=UNKNOWN".into(),
    };
    let status = if wpn_start == Some(4)
        || wpn_user_start == Some(4)
        || text_input_host == Some(false)
    {
        GuardStatus::Fail
    } else if text_input_host.is_none() || wpn_start.is_none() || wpn_user_start.is_none() {
        GuardStatus::Unknown
    } else {
        GuardStatus::Pass
    };
    let detail = format!(
        "{host_desc} | WpnService={} WpnUserService={}",
        fmt_start(wpn_start),
        fmt_start(wpn_user_start),
    );
    GuardCheck {
        id: "sacred_input_ime_wpn",
        label: "Input / IME / WPN Guard",
        status,
        detail,
    }
}

/// Expands Windows `%VAR%` environment placeholders case-insensitively without FFI.
pub fn expand_env_vars<F>(raw: &str, lookup: F) -> String
where
    F: Fn(&str) -> Option<String>,
{
    let mut out = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && let Some(rel_end) = raw[i + 1..].find('%')
        {
            let name = &raw[i + 1..i + 1 + rel_end];
            if !name.is_empty()
                && let Some(val) = lookup(name)
            {
                out.push_str(&val);
                i += rel_end + 2;
                continue;
            }
        }
        let ch = raw[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

pub fn is_onedrive_kfm_path(expanded_desktop: &str, onedrive_roots: &[String]) -> bool {
    let norm = expanded_desktop
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase();
    for root in onedrive_roots {
        let r = root
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_ascii_lowercase();
        if !r.is_empty() && (norm == r || norm.starts_with(&format!("{r}\\"))) {
            return true;
        }
    }
    norm.split('\\')
        .any(|seg| seg == "onedrive" || seg.starts_with("onedrive - "))
}

/// 4. Desktop Real Known Folder + OneDrive KFM Check.
pub fn evaluate_desktop_kfm_guard(
    raw_desktop: Option<&str>,
    expanded_desktop: Option<&str>,
    dir_exists: bool,
    onedrive_kfm: bool,
) -> GuardCheck {
    let Some(raw) = raw_desktop.map(str::trim).filter(|s| !s.is_empty()) else {
        return GuardCheck {
            id: "sacred_desktop_kfm",
            label: "Desktop / OneDrive KFM",
            status: GuardStatus::Unknown,
            detail: "User Shell Folders\\Desktop unreadable or unset".into(),
        };
    };
    let path_disp = expanded_desktop.unwrap_or(raw);
    let kfm_note = if onedrive_kfm {
        "OneDrive KFM: ACTIVE (trim keeps Desktop/OneDrive untouched)"
    } else {
        "OneDrive KFM: inactive (local Desktop)"
    };
    if dir_exists {
        GuardCheck {
            id: "sacred_desktop_kfm",
            label: "Desktop / OneDrive KFM",
            status: GuardStatus::Pass,
            detail: format!("{path_disp} | {kfm_note}"),
        }
    } else {
        GuardCheck {
            id: "sacred_desktop_kfm",
            label: "Desktop / OneDrive KFM",
            status: GuardStatus::Warn,
            detail: format!("Desktop directory missing: {path_disp} | {kfm_note}"),
        }
    }
}

/// 5. Hardware Safety Check (AMD X3D & WPF/Display Hardware Acceleration).
pub fn evaluate_hw_safety_guard(cpu_brand: &str, disable_hw_accel: &RegReadState) -> GuardCheck {
    let is_x3d = cpu_brand.to_ascii_uppercase().contains("X3D");
    let cpu_note = if is_x3d {
        format!("CPU={cpu_brand} (X3D detected — keep Xbox Game Bar/core parking intact)")
    } else {
        format!("CPU={cpu_brand} (non-X3D)")
    };
    let (status, hw_note) = match disable_hw_accel {
        RegReadState::Dword(1) => (
            GuardStatus::Warn,
            "DisableHWAcceleration=1 (software rendering forced)".into(),
        ),
        RegReadState::Dword(v) => (
            GuardStatus::Pass,
            format!("DisableHWAcceleration={v} (HW accel enabled)"),
        ),
        RegReadState::Absent => (
            GuardStatus::Pass,
            "DisableHWAcceleration=absent (default HW accel enabled)".into(),
        ),
        RegReadState::OtherType(ty) => (
            GuardStatus::Warn,
            format!("DisableHWAcceleration has unexpected registry type {ty}"),
        ),
        RegReadState::Unreadable(err) => (
            GuardStatus::Unknown,
            format!("DisableHWAcceleration unreadable (Win32 err={err})"),
        ),
    };
    GuardCheck {
        id: "sacred_hw_safety",
        label: "Hardware Safety (X3D/HW)",
        status,
        detail: format!("{hw_note} | {cpu_note}"),
    }
}

fn find_webview2_version() -> Option<String> {
    let keys = [
        format!(r"HKLM\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{WEBVIEW2_GUID}"),
        format!(r"HKLM\SOFTWARE\Microsoft\EdgeUpdate\Clients\{WEBVIEW2_GUID}"),
        format!(r"HKCU\Software\Microsoft\EdgeUpdate\Clients\{WEBVIEW2_GUID}"),
    ];
    for key in keys {
        if let Some(pv) = reg_query_value(&key, Some("pv")) {
            let trimmed = pv.trim();
            if !trimmed.is_empty() && trimmed != "0.0.0.0" {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn locate_text_input_host_in(sysroot: &Path) -> (Option<bool>, Option<String>) {
    let sysapps = sysroot.join("SystemApps");
    let mut dir_read_ok = false;

    if let Ok(entries) = fs::read_dir(&sysapps) {
        dir_read_ok = true;
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name
                .to_ascii_lowercase()
                .starts_with("microsoftwindows.client.cbs_")
            {
                let base = entry.path();
                // Win11: <Client.CBS>\TextInputHost.exe
                // Win10 2004-22H2 (Builds 19041-19045): <Client.CBS>\InputApp\TextInputHost.exe
                for candidate in [
                    base.join("TextInputHost.exe"),
                    base.join("InputApp").join("TextInputHost.exe"),
                ] {
                    if candidate.is_file() {
                        return (Some(true), Some(candidate.display().to_string()));
                    }
                }
            }
        }
    }

    let fallback = sysroot.join(r"System32\TextInputHost.exe");
    if fallback.is_file() {
        return (Some(true), Some(fallback.display().to_string()));
    }
    if dir_read_ok {
        (Some(false), None)
    } else {
        (None, None)
    }
}

fn locate_text_input_host() -> (Option<bool>, Option<String>) {
    let sysroot = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    locate_text_input_host_in(Path::new(&sysroot))
}

fn lookup_env_ci(name: &str) -> Option<String> {
    std::env::var(name).ok().or_else(|| {
        std::env::vars()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v)
    })
}

pub fn collect_sacred_guards() -> Vec<GuardCheck> {
    let cbdhsvc_start = read_service_start("cbdhsvc");
    let appx_start = read_service_start("AppXSvc");
    let clip_start = read_service_start("ClipSVC");
    let wv2_ver = find_webview2_version();

    let (tih_found, tih_path) = locate_text_input_host();
    let wpn_start = read_service_start("WpnService");
    let wpn_user_start = read_service_start("WpnUserService");

    let raw_desktop = reg_query_value(
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
        Some("Desktop"),
    );
    let expanded_desktop = raw_desktop
        .as_deref()
        .map(|s| expand_env_vars(s.trim(), lookup_env_ci));
    let desktop_exists = expanded_desktop
        .as_deref()
        .is_some_and(|p| PathBuf::from(p).is_dir());
    let onedrive_roots: Vec<String> = ["OneDrive", "OneDriveConsumer", "OneDriveCommercial"]
        .into_iter()
        .filter_map(lookup_env_ci)
        .collect();
    let kfm_active = expanded_desktop
        .as_deref()
        .is_some_and(|p| is_onedrive_kfm_path(p, &onedrive_roots));

    let disable_hw_accel = read_hkcu_dword_state(
        r"HKCU\Software\Microsoft\Avalon.Graphics",
        "DisableHWAcceleration",
    );

    vec![
        evaluate_clipboard_guard(cbdhsvc_start),
        evaluate_appx_store_guard(appx_start, clip_start, wv2_ver.as_deref()),
        evaluate_input_ime_guard(tih_found, tih_path.as_deref(), wpn_start, wpn_user_start),
        evaluate_desktop_kfm_guard(
            raw_desktop.as_deref(),
            expanded_desktop.as_deref(),
            desktop_exists,
            kfm_active,
        ),
        evaluate_hw_safety_guard(cpu_brand_name(), &disable_hw_accel),
    ]
}

pub fn print_sacred_guards(checks: &[GuardCheck]) -> GuardSummary {
    println!(
        "\n[Sacred Guardrails — {} protected denylist rules]",
        sacred_denylist_count()
    );
    let mut sum = GuardSummary::default();
    for c in checks {
        match c.status {
            GuardStatus::Pass | GuardStatus::NotApplicable => {}
            GuardStatus::Warn => sum.warns += 1,
            GuardStatus::Fail => sum.fails += 1,
            GuardStatus::Unknown => sum.unknowns += 1,
        }
        println!("  [{:<7}] {:<24} {}", c.status.tag(), c.label, c.detail);
    }
    sum
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guard_status_tags_cover_all_five_states() {
        assert_eq!(GuardStatus::Pass.tag(), "PASS");
        assert_eq!(GuardStatus::Warn.tag(), "WARN");
        assert_eq!(GuardStatus::Fail.tag(), "FAIL");
        assert_eq!(GuardStatus::Unknown.tag(), "UNKNOWN");
        assert_eq!(GuardStatus::NotApplicable.tag(), "N/A");
        assert!(sacred_denylist_count() >= 30);
    }

    #[test]
    fn clipboard_guard_is_honest_on_disabled_and_unreadable() {
        assert_eq!(evaluate_clipboard_guard(Some(3)).status, GuardStatus::Pass);
        assert_eq!(evaluate_clipboard_guard(Some(2)).status, GuardStatus::Pass);
        assert_eq!(evaluate_clipboard_guard(Some(4)).status, GuardStatus::Fail);
        assert_eq!(evaluate_clipboard_guard(None).status, GuardStatus::Unknown);
    }

    #[test]
    fn appx_store_guard_distinguishes_fail_unknown_warn_and_pass() {
        assert_eq!(
            evaluate_appx_store_guard(Some(3), Some(3), Some("130.0.0.1")).status,
            GuardStatus::Pass
        );
        assert_eq!(
            evaluate_appx_store_guard(Some(3), Some(3), None).status,
            GuardStatus::Warn
        );
        assert_eq!(
            evaluate_appx_store_guard(None, Some(3), Some("130.0.0.1")).status,
            GuardStatus::Unknown
        );
        assert_eq!(
            evaluate_appx_store_guard(Some(4), Some(3), Some("130.0.0.1")).status,
            GuardStatus::Fail
        );
        assert_eq!(
            evaluate_appx_store_guard(Some(3), Some(4), None).status,
            GuardStatus::Fail
        );
    }

    #[test]
    fn input_ime_guard_never_passes_when_wpn_or_host_unreadable() {
        assert_eq!(
            evaluate_input_ime_guard(Some(true), Some("TextInputHost.exe"), Some(2), Some(2)).status,
            GuardStatus::Pass
        );
        assert_eq!(
            evaluate_input_ime_guard(Some(true), None, None, Some(2)).status,
            GuardStatus::Unknown
        );
        assert_eq!(
            evaluate_input_ime_guard(None, None, Some(2), Some(2)).status,
            GuardStatus::Unknown
        );
        assert_eq!(
            evaluate_input_ime_guard(Some(false), None, Some(2), Some(2)).status,
            GuardStatus::Fail
        );
        assert_eq!(
            evaluate_input_ime_guard(Some(true), None, Some(4), Some(2)).status,
            GuardStatus::Fail
        );
    }

    #[test]
    fn desktop_kfm_guard_expands_env_and_detects_onedrive() {
        let expanded = expand_env_vars(r"%USERPROFILE%\Desktop", |k| {
            k.eq_ignore_ascii_case("USERPROFILE")
                .then(|| r"C:\Users\SampleUser".to_string())
        });
        assert_eq!(expanded, r"C:\Users\SampleUser\Desktop");
        assert!(!is_onedrive_kfm_path(&expanded, &[]));
        assert!(is_onedrive_kfm_path(
            r"C:\Users\SampleUser\OneDrive\Desktop",
            &[]
        ));
        assert!(is_onedrive_kfm_path(
            r"C:\Users\SampleUser\OneDrive - Contoso\Desktop",
            &[]
        ));
        assert!(is_onedrive_kfm_path(
            r"C:\Synced\Desktop",
            &[r"C:\Synced".to_string()]
        ));

        assert_eq!(
            evaluate_desktop_kfm_guard(None, None, false, false).status,
            GuardStatus::Unknown
        );
        assert_eq!(
            evaluate_desktop_kfm_guard(Some(r"%USERPROFILE%\Desktop"), Some(&expanded), false, false).status,
            GuardStatus::Warn
        );
        let pass = evaluate_desktop_kfm_guard(
            Some(r"%USERPROFILE%\OneDrive\Desktop"),
            Some(r"C:\Users\SampleUser\OneDrive\Desktop"),
            true,
            true,
        );
        assert_eq!(pass.status, GuardStatus::Pass);
        assert!(pass.detail.contains("OneDrive KFM: ACTIVE"));
    }

    #[test]
    fn hw_safety_guard_flags_x3d_and_software_rendering() {
        let x3d = evaluate_hw_safety_guard("Ryzen 7 9800X3D", &RegReadState::Absent);
        assert_eq!(x3d.status, GuardStatus::Pass);
        assert!(x3d.detail.contains("X3D detected"));

        let warn = evaluate_hw_safety_guard("Core i7-13700K", &RegReadState::Dword(1));
        assert_eq!(warn.status, GuardStatus::Warn);
        assert!(warn.detail.contains("DisableHWAcceleration=1"));

        let unk = evaluate_hw_safety_guard("Core i7-13700K", &RegReadState::Unreadable(5));
        assert_eq!(unk.status, GuardStatus::Unknown);

        let other = evaluate_hw_safety_guard("Core i7-13700K", &RegReadState::OtherType(1));
        assert_eq!(other.status, GuardStatus::Warn);
    }

    #[test]
    fn locate_text_input_host_supports_win10_inputapp_and_win11_paths() {
        let base = std::env::temp_dir().join(format!(
            "rustwin-tih-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);

        // 1. Windows 10 2004-22H2 layout: SystemApps\MicrosoftWindows.Client.CBS_*\InputApp\TextInputHost.exe
        let win10_root = base.join("win10");
        let win10_dir = win10_root
            .join("SystemApps")
            .join("MicrosoftWindows.Client.CBS_cw5n1h2txyewy")
            .join("InputApp");
        fs::create_dir_all(&win10_dir).unwrap();
        let win10_exe = win10_dir.join("TextInputHost.exe");
        fs::write(&win10_exe, b"MZ").unwrap();
        let (found10, path10) = locate_text_input_host_in(&win10_root);
        assert_eq!(found10, Some(true));
        assert_eq!(path10.as_deref(), Some(win10_exe.to_string_lossy().as_ref()));

        // 2. Windows 11 layout: SystemApps\MicrosoftWindows.Client.CBS_*\TextInputHost.exe
        let win11_root = base.join("win11");
        let win11_dir = win11_root
            .join("SystemApps")
            .join("MicrosoftWindows.Client.CBS_cw5n1h2txyewy");
        fs::create_dir_all(&win11_dir).unwrap();
        let win11_exe = win11_dir.join("TextInputHost.exe");
        fs::write(&win11_exe, b"MZ").unwrap();
        let (found11, path11) = locate_text_input_host_in(&win11_root);
        assert_eq!(found11, Some(true));
        assert_eq!(path11.as_deref(), Some(win11_exe.to_string_lossy().as_ref()));

        // 3. Present SystemApps without binary -> Some(false)
        let empty_root = base.join("empty");
        fs::create_dir_all(empty_root.join("SystemApps")).unwrap();
        assert_eq!(locate_text_input_host_in(&empty_root), (Some(false), None));

        let _ = fs::remove_dir_all(&base);
    }
}
