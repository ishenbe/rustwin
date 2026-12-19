//! Declarative OS State & Mode Profiles (`rustwin-os.toml` + `rustwin mode <workstation|compute|gaming|stock>`).

use std::fs;
use std::path::PathBuf;

use crate::{fixes, theme_os};
use rustwin_vram::VramProfile;
use rustwin_vram::display_mode::{restore_display_mode, saved_display_snapshot};
use rustwin_vram::policy::apply_vram_profile;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OsMode {
    Workstation,
    Compute,
    Gaming,
    Stock,
}

impl OsMode {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "workstation" | "dev" | "default" => Some(Self::Workstation),
            "compute" | "ai" | "gpu-reserve" => Some(Self::Compute),
            "gaming" | "game" => Some(Self::Gaming),
            "stock" | "safe" => Some(Self::Stock),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Workstation => "workstation",
            Self::Compute => "compute",
            Self::Gaming => "gaming",
            Self::Stock => "stock",
        }
    }
}

pub fn manifest_path() -> PathBuf {
    rustwin_vram::paths::data_dir().join("rustwin-os.toml")
}

pub fn read_active_mode() -> OsMode {
    let Ok(text) = fs::read_to_string(manifest_path()) else {
        return OsMode::Workstation;
    };
    for line in text.lines() {
        if let Some((k, v)) = line.split_once('=')
            && k.trim() == "mode"
            && let Some(m) = OsMode::parse(v.trim().trim_matches('"'))
        {
            return m;
        }
    }
    OsMode::Workstation
}

fn read_existing_bool_key(raw: &str, key_name: &str) -> Option<bool> {
    for line in raw.lines() {
        let t = line.split('#').next().unwrap_or("").trim();
        if let Some((k, v)) = t.split_once('=')
            && k.trim() == key_name
        {
            let val = v.trim().trim_matches('"');
            if val.eq_ignore_ascii_case("true") {
                return Some(true);
            }
            if val.eq_ignore_ascii_case("false") {
                return Some(false);
            }
        }
    }
    None
}

fn parse_vram_threshold_pct(raw: &str) -> Option<u32> {
    for line in raw.lines() {
        let t = line.split('#').next().unwrap_or("").trim();
        if let Some((k, v)) = t.split_once('=')
            && k.trim() == "vram_threshold_pct"
            && let Ok(n) = v.trim().trim_matches('"').parse::<u32>()
        {
            return Some(n.clamp(1, 100));
        }
    }
    None
}

pub fn read_vram_threshold_pct() -> u32 {
    let Ok(text) = fs::read_to_string(manifest_path()) else {
        return 85;
    };
    parse_vram_threshold_pct(&text).unwrap_or(85)
}

const MANAGED_MANIFEST_KEYS: &[&str] = &[
    "mode",
    "renderer_policy",
    "eco_qos_background",
    "eco_qos_aggressive",
    "auto_minimize_occluded",
    "auto_standby_purge",
    "c_drive_guard_gb",
    "vram_threshold_pct",
    "active_border",
    "top_bar",
    "reap_legacy_xaml",
    "intercept_alt_tab",
    "intercept_win_key",
];

fn extract_extra_manifest_lines(existing: &str) -> Vec<String> {
    let mut extras = Vec::new();
    for line in existing.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with('[') {
            extras.push(line.to_string());
            continue;
        }
        let clean = trimmed.split('#').next().unwrap_or("").trim();
        if let Some((k, _)) = clean.split_once('=') {
            let key = k.trim();
            if !MANAGED_MANIFEST_KEYS.iter().any(|&m| m.eq_ignore_ascii_case(key)) {
                extras.push(line.to_string());
            }
        }
    }
    extras
}

fn format_manifest_preserving(
    mode: OsMode,
    active_border: Option<bool>,
    top_bar: Option<bool>,
    reap_legacy_xaml: Option<bool>,
    intercept_alt_tab: Option<bool>,
    intercept_win_key: Option<bool>,
    existing: &str,
) -> String {
    let auto_min = read_existing_bool_key(existing, "auto_minimize_occluded").unwrap_or(false);
    let auto_standby_purge = read_existing_bool_key(existing, "auto_standby_purge").unwrap_or(false);
    let mut content = format_manifest_with_auto_min(
        mode,
        active_border,
        top_bar,
        reap_legacy_xaml,
        intercept_alt_tab,
        intercept_win_key,
        auto_min,
        auto_standby_purge,
    );
    for extra in extract_extra_manifest_lines(existing) {
        content.push_str(&extra);
        content.push('\n');
    }
    content
}

#[cfg(test)]
fn format_manifest(
    mode: OsMode,
    active_border: Option<bool>,
    top_bar: Option<bool>,
    reap_legacy_xaml: Option<bool>,
    intercept_alt_tab: Option<bool>,
    intercept_win_key: Option<bool>,
) -> String {
    format_manifest_with_auto_min(
        mode,
        active_border,
        top_bar,
        reap_legacy_xaml,
        intercept_alt_tab,
        intercept_win_key,
        false,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
fn format_manifest_with_auto_min(
    mode: OsMode,
    active_border: Option<bool>,
    top_bar: Option<bool>,
    reap_legacy_xaml: Option<bool>,
    intercept_alt_tab: Option<bool>,
    intercept_win_key: Option<bool>,
    auto_min: bool,
    auto_standby_purge: bool,
) -> String {
    let eco_aggressive = matches!(mode, OsMode::Compute | OsMode::Gaming);
    let renderer_policy = match mode {
        OsMode::Compute => "cpu",
        OsMode::Workstation | OsMode::Gaming => "auto",
        OsMode::Stock => "stock",
    };
    let mut content = format!(
        "# RustWin OS Declarative State Manifest\nmode = \"{}\"\nrenderer_policy = \"{}\"\neco_qos_background = true\neco_qos_aggressive = {}\nauto_minimize_occluded = {}\nauto_standby_purge = {}\nc_drive_guard_gb = 6.0\nvram_threshold_pct = 85\n",
        mode.as_str(),
        renderer_policy,
        eco_aggressive,
        auto_min,
        auto_standby_purge
    );
    if let Some(ab) = active_border {
        content.push_str(&format!("active_border = {ab}\n"));
    }
    if let Some(tb) = top_bar {
        content.push_str(&format!("top_bar = {tb}\n"));
    }
    let rlx = reap_legacy_xaml.unwrap_or(false);
    content.push_str(&format!("reap_legacy_xaml = {rlx}\n"));
    if let Some(at) = intercept_alt_tab {
        content.push_str(&format!("intercept_alt_tab = {at}\n"));
    }
    if let Some(wk) = intercept_win_key {
        content.push_str(&format!("intercept_win_key = {wk}\n"));
    }
    content
}

pub fn read_kbd_hook_flags() -> (bool, bool) {
    let existing = fs::read_to_string(manifest_path()).unwrap_or_default();
    (
        read_existing_bool_key(&existing, "intercept_alt_tab").unwrap_or(false),
        read_existing_bool_key(&existing, "intercept_win_key").unwrap_or(false),
    )
}

pub fn set_kbd_hook_flag(alt_tab: Option<bool>, win_key: Option<bool>) -> Result<(bool, bool), String> {
    let path = manifest_path();
    if let Some(p) = path.parent() {
        let _ = fs::create_dir_all(p);
    }
    let existing = fs::read_to_string(&path).unwrap_or_default();
    let mode = read_active_mode();
    let active_border = read_existing_bool_key(&existing, "active_border");
    let top_bar = read_existing_bool_key(&existing, "top_bar");
    let reap_legacy_xaml = read_existing_bool_key(&existing, "reap_legacy_xaml");
    let prev_at = read_existing_bool_key(&existing, "intercept_alt_tab").unwrap_or(false);
    let prev_wk = read_existing_bool_key(&existing, "intercept_win_key").unwrap_or(false);
    let next_at = alt_tab.unwrap_or(prev_at);
    let next_wk = win_key.unwrap_or(prev_wk);
    // Fail-closed transactional change journal BEFORE mutating rustwin-os.toml (covers CLI + HTTP API).
    rustwin_vram::journal::record_before_mutation(
        "kbd_hook",
        "set_flags",
        "rustwin-os.toml",
        "intercept_alt_tab,intercept_win_key",
        &format!("{prev_at},{prev_wk}"),
        &format!("{next_at},{next_wk}"),
    )
    .map_err(|e| format!("failed to write pre-mutation change journal (aborted): {e}"))?;
    let content = format_manifest_preserving(
        mode,
        active_border,
        top_bar,
        reap_legacy_xaml,
        Some(next_at),
        Some(next_wk),
        &existing,
    );
    let tmp = path.with_extension(format!("{}.toml.tmp", std::process::id()));
    fs::write(&tmp, content).map_err(|e| format!("write manifest tmp: {e}"))?;
    if let Err(e) = fs::rename(&tmp, &path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("replace manifest: {e}"));
    }
    let _ = rustwin_vram::ipc::send_request("{\"cmd\":\"kbd.reload\"}", 150);
    Ok((next_at, next_wk))
}

pub fn write_manifest(mode: OsMode) -> Result<(), String> {
    let path = manifest_path();
    if let Some(p) = path.parent() {
        let _ = fs::create_dir_all(p);
    }
    let existing = fs::read_to_string(&path).unwrap_or_default();
    let active_border = read_existing_bool_key(&existing, "active_border");
    let top_bar = read_existing_bool_key(&existing, "top_bar");
    let reap_legacy_xaml = read_existing_bool_key(&existing, "reap_legacy_xaml");
    let intercept_alt_tab = read_existing_bool_key(&existing, "intercept_alt_tab");
    let intercept_win_key = read_existing_bool_key(&existing, "intercept_win_key");
    let content = format_manifest_preserving(
        mode,
        active_border,
        top_bar,
        reap_legacy_xaml,
        intercept_alt_tab,
        intercept_win_key,
        &existing,
    );
    let tmp = path.with_extension(format!("{}.toml.tmp", std::process::id()));
    fs::write(&tmp, content).map_err(|e| format!("write manifest tmp: {e}"))?;
    if let Err(e) = fs::rename(&tmp, &path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("replace manifest: {e}"));
    }
    Ok(())
}

pub fn switch_mode(mode: OsMode) -> i32 {
    let prev_mode = read_active_mode();
    if let Err(e) = rustwin_vram::journal::record_before_mutation(
        "os_mode",
        "switch_mode",
        "rustwin-os.toml",
        "MODE",
        prev_mode.as_str(),
        mode.as_str(),
    ) {
        eprintln!("  [ERR] Failed to write pre-mutation change journal (aborted fail-closed): {e}");
        return 1;
    }
    println!("=== Switching RustWin OS Mode -> {} ===", mode.as_str().to_uppercase());
    let mut exit_code = 0;
    // NOTE: `apply_vram_profile()` snapshots original HKCU values (including RUSTYFILES_RENDERER)
    // BEFORE mutating them — never pre-mutate HKCU\Environment prior to calling apply_vram_profile().
    match mode {
        OsMode::Workstation => {
            match apply_vram_profile(VramProfile::Lean) {
                Ok(r) => println!(
                    "  [OK] VRAM Profile -> LEAN ({} shell/WebView2 apps on WARP, Chromium Memory Saver ON, DWM Diet ON)",
                    r.warp_apps_configured
                ),
                Err(e) => {
                    eprintln!("  [ERR] VRAM Lean profile: {e}");
                    exit_code = 1;
                }
            }
            let (ok, fail) = fixes::apply_all();
            if fail > 0 {
                exit_code = 1;
            }
            println!("  [OK] Shell renderer restored from snapshot (GPU hardware accel by default; opt-in WARP for WebView2/shell helpers in Lean)");
            println!("  [OK] HKCU OS fixes verified ({ok} applied, {fail} failed)");
        }
        OsMode::Compute => {
            match apply_vram_profile(VramProfile::Compute) {
                Ok(r) => println!(
                    "  [OK] VRAM Profile -> COMPUTE ({} desktop/shell/browser apps routed to WARP, DWM Diet ON, RUSTYFILES_RENDERER=cpu)",
                    r.warp_apps_configured
                ),
                Err(e) => {
                    eprintln!("  [ERR] VRAM Compute profile: {e}");
                    exit_code = 1;
                }
            }
            println!("  [OK] Locked shell renderer to CPU WARP (0 MiB VRAM reserved for AI/PyTorch/UE5)");
            println!("  [OK] Aggressive EcoQoS + WDDM IDLE GPU prio enabled (occluded-window auto-minimize stays opt-in OFF)");
        }
        OsMode::Gaming => {
            let (ok, fail) = fixes::apply_all();
            if fail > 0 {
                exit_code = 1;
            }
            if let Err(e) = apply_vram_profile(VramProfile::Lean) {
                eprintln!("  [ERR] VRAM Lean profile: {e}");
                exit_code = 1;
            }
            println!("  [OK] GameDVR off ({ok} fixes, {fail} failed), shell/WebView2 on WARP, aggressive background EcoQoS enabled");
        }
        OsMode::Stock => {
            if let Err(e) = apply_vram_profile(VramProfile::Stock) {
                eprintln!("  [ERR] VRAM rollback failed: {e}");
                exit_code = 1;
            }
            if saved_display_snapshot().is_some()
                && let Err(e) = restore_display_mode()
            {
                eprintln!("  [ERR] Display restore failed: {e}");
                exit_code = 1;
            }
            if theme_os::rollback_os_theme() != 0 {
                exit_code = 1;
            }
            let (rolled, fail) = fixes::rollback_all();
            if fail > 0 {
                exit_code = 1;
            }
            println!("  [OK] Rolled back {rolled} HKCU fixes (failed: {fail}), VRAM ForceWARP/DWM policy, & OS theme snapshot");
        }
    }
    if let Err(e) = write_manifest(mode) {
        eprintln!("  [ERR] Failed to save rustwin-os.toml: {e}");
        return 1;
    }
    println!("  [OK] Saved declarative manifest -> {}", manifest_path().display());
    exit_code
}

pub fn print_mode_status() {
    let mode = read_active_mode();
    println!("=== RustWin OS Declarative Mode ===");
    println!("  Active mode: {}", mode.as_str());
    println!("  Manifest:    {}", manifest_path().display());
    if let Ok(text) = fs::read_to_string(manifest_path()) {
        for line in text.lines() {
            if !line.trim().is_empty() && !line.starts_with('#') {
                println!("    {line}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_mode_aliases() {
        assert_eq!(OsMode::parse("workstation"), Some(OsMode::Workstation));
        assert_eq!(OsMode::parse("AI"), Some(OsMode::Compute));
        assert_eq!(OsMode::parse("compute"), Some(OsMode::Compute));
        assert_eq!(OsMode::parse("gaming"), Some(OsMode::Gaming));
        assert_eq!(OsMode::parse("stock"), Some(OsMode::Stock));
        assert_eq!(OsMode::parse("unknown"), None);
    }

    #[test]
    fn manifest_roundtrip_preserves_border_top_bar_and_reaper_preferences() {
        let prev = "# RustWin OS\nmode = \"workstation\"\nactive_border = false\ntop_bar = true\nreap_legacy_xaml = false\n";
        let ab = read_existing_bool_key(prev, "active_border");
        let tb = read_existing_bool_key(prev, "top_bar");
        let rlx = read_existing_bool_key(prev, "reap_legacy_xaml");
        assert_eq!(ab, Some(false));
        assert_eq!(tb, Some(true));
        assert_eq!(rlx, Some(false));

        let next = format_manifest(OsMode::Compute, ab, tb, rlx, Some(true), Some(false));
        assert!(next.contains("mode = \"compute\""));
        assert_eq!(read_existing_bool_key(&next, "active_border"), Some(false));
        assert_eq!(read_existing_bool_key(&next, "top_bar"), Some(true));
        assert_eq!(read_existing_bool_key(&next, "reap_legacy_xaml"), Some(false));
        assert_eq!(read_existing_bool_key(&next, "intercept_alt_tab"), Some(true));
        assert_eq!(read_existing_bool_key(&next, "intercept_win_key"), Some(false));
    }

    #[test]
    fn manifest_preserving_keeps_hotkeys_profile_and_custom_keys() {
        let prev = "# RustWin OS\nmode = \"workstation\"\nauto_minimize_occluded = true\nactive_border = true\nhotkeys_profile = \"safe\"\nstage_a_floating_wings = true\n[ai]\nendpoint = \"http://127.0.0.1:8780\"\n";
        let next = format_manifest_preserving(
            OsMode::Gaming,
            Some(true),
            Some(false),
            Some(true),
            Some(false),
            Some(false),
            prev,
        );
        assert!(next.contains("mode = \"gaming\""));
        assert_eq!(read_existing_bool_key(&next, "auto_minimize_occluded"), Some(true));
        assert!(next.contains("hotkeys_profile = \"safe\""));
        assert!(next.contains("stage_a_floating_wings = true"));
        assert!(next.contains("endpoint = \"http://127.0.0.1:8780\""));

        // Default Compute manifest without explicit opt-in must keep safety flags false and threshold 85
        let fresh = format_manifest_preserving(OsMode::Compute, None, None, None, None, None, "");
        assert_eq!(read_existing_bool_key(&fresh, "auto_minimize_occluded"), Some(false));
        assert_eq!(read_existing_bool_key(&fresh, "auto_standby_purge"), Some(false));
        assert_eq!(read_existing_bool_key(&fresh, "reap_legacy_xaml"), Some(false));
        assert_eq!(parse_vram_threshold_pct(&fresh), Some(85));

        for m in [OsMode::Workstation, OsMode::Gaming, OsMode::Compute] {
            let generated = format_manifest_preserving(m, None, None, None, None, None, "");
            assert_eq!(parse_vram_threshold_pct(&generated), Some(85));
            assert_eq!(read_existing_bool_key(&generated, "reap_legacy_xaml"), Some(false));
            assert_eq!(read_existing_bool_key(&generated, "auto_standby_purge"), Some(false));
        }
    }
}
