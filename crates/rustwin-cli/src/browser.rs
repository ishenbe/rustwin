//! `rustwin browser` — RustWin OS Bridge for Ishenbe Browser & Zero-Telemetry Daily Browsing.
//!
//! Connects two complementary layers cleanly:
//! 1. `ishenbe-browser` — Pure-Rust CDP headless MCP/CLI browser engine (~2 MB, zero Node/Playwright),
//!    aligned with RustWin VRAM (`--gpu-mode auto|warp|hw`) and portable temp-profile hygiene.
//! 2. Interactive Zero-Telemetry Daily Mode (`rustwin browser [url]` / `ishenbe-browser open`):
//!    launches Brave (built-in Rust `adblock-rust` Shields) or Chrome/Edge fallback with zero-telemetry
//!    flags, persistent isolated profile beside the RustWin data/tools directory, Cosmic Carbon dark
//!    theme, memory saver, and automatic 0-VRAM WARP offload when RustWin is in `compute` GPU mode.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use crate::os_mode::{self, OsMode};
use crate::sys::json_escape;
use rustwin_vram::VramProfile;
use rustwin_vram::paths;
use rustwin_vram::policy::read_active_vram_profile;

pub fn ishenbe_profile_dir() -> PathBuf {
    if let Ok(v) = std::env::var("RUSTWIN_BROWSER_PROFILE_DIR") {
        let p = PathBuf::from(v.trim());
        if !v.trim().is_empty() {
            return p;
        }
    }
    if let Some(tools) = paths::resolve_tools_root() {
        return tools.join("IshenbeBrowser-Profile");
    }
    paths::data_dir().join("ishenbe-browser-profile")
}

pub fn ishenbe_tmp_dir() -> PathBuf {
    paths::data_dir().join("ishenbe-tmp")
}

pub fn find_ishenbe_exe() -> Option<PathBuf> {
    if let Ok(v) = std::env::var("RUSTWIN_ISHENBE_BROWSER_EXE") {
        let p = PathBuf::from(v.trim());
        if p.is_file() {
            return Some(p);
        }
    }
    let sib = paths::sibling_exe("ishenbe-browser.exe");
    if sib.is_file() {
        return Some(sib);
    }
    None
}

pub fn find_engine_exe(preferred: &str) -> Option<(&'static str, PathBuf)> {
    let pf = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into());
    let pf86 = std::env::var("ProgramFiles(x86)").unwrap_or_else(|_| r"C:\Program Files (x86)".into());
    let local = std::env::var("LOCALAPPDATA").unwrap_or_default();
    let brave_paths = [
        PathBuf::from(&pf).join(r"BraveSoftware\Brave-Browser\Application\brave.exe"),
        PathBuf::from(&pf86).join(r"BraveSoftware\Brave-Browser\Application\brave.exe"),
        PathBuf::from(&local).join(r"BraveSoftware\Brave-Browser\Application\brave.exe"),
    ];
    let chrome_paths = [
        PathBuf::from(&pf).join(r"Google\Chrome\Application\chrome.exe"),
        PathBuf::from(&pf86).join(r"Google\Chrome\Application\chrome.exe"),
        PathBuf::from(&local).join(r"Google\Chrome\Application\chrome.exe"),
    ];
    let find_in = |list: &[PathBuf]| list.iter().find(|p| p.is_file()).cloned();
    if preferred.eq_ignore_ascii_case("chrome") {
        find_in(&chrome_paths)
            .map(|p| ("chrome", p))
            .or_else(|| find_in(&brave_paths).map(|p| ("brave", p)))
            .or_else(|| paths::resolve_chromium_browser().map(|p| ("chromium", p)))
    } else {
        find_in(&brave_paths)
            .map(|p| ("brave", p))
            .or_else(|| find_in(&chrome_paths).map(|p| ("chrome", p)))
            .or_else(|| paths::resolve_chromium_browser().map(|p| ("chromium", p)))
    }
}

pub fn should_use_zero_vram(gpu_override: Option<&str>) -> bool {
    match gpu_override {
        Some("warp") | Some("cpu") | Some("off") => true,
        Some("hw") | Some("gpu") => false,
        _ => {
            matches!(os_mode::read_active_mode(), OsMode::Compute)
                || matches!(read_active_vram_profile(), VramProfile::Compute)
        }
    }
}

pub fn launch_browser(url: Option<&str>, engine_pref: &str, gpu_override: Option<&str>) -> Result<String, String> {
    let profile_dir = ishenbe_profile_dir();
    let tmp_dir = ishenbe_tmp_dir();
    let _ = fs::create_dir_all(&profile_dir);
    let _ = fs::create_dir_all(&tmp_dir);

    // Direct hardened zero-telemetry launch of Brave (built-in Rust adblock-rust Shields)
    // or Chrome/Edge fallback on isolated profile — preserves ishenbe-browser's read-only MCP role.
    let (engine_name, exe) = find_engine_exe(engine_pref)
        .ok_or_else(|| "Neither Brave, Chrome, nor Edge found on this workstation".to_string())?;
    let zero_vram = should_use_zero_vram(gpu_override);
    let mut cmd = Command::new(&exe);
    cmd.args([
        &format!("--user-data-dir={}", profile_dir.display()),
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-background-networking",
        "--disable-component-update",
        "--disable-domain-reliability",
        "--disable-sync",
        "--no-pings",
        "--force-dark-mode",
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
        "--disable-features=MediaRouter,OptimizationHints,Prerender2,Translate",
    ])
    .env("TEMP", &tmp_dir)
    .env("TMP", &tmp_dir);
    if zero_vram {
        cmd.args(["--disable-gpu", "--disable-gpu-compositing"]);
    }
    if let Some(u) = url {
        let trimmed = u.trim();
        if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
            cmd.arg("--").arg(trimmed);
        } else {
            return Err("URL must start with http:// or https://".into());
        }
    }
    cmd.spawn().map_err(|e| format!("spawn {engine_name}: {e}"))?;
    Ok(format!(
        "Launched {engine_name} zero-telemetry profile ({}, zero_vram={zero_vram})",
        profile_dir.display()
    ))
}

pub fn browser_json() -> String {
    let ishenbe = find_ishenbe_exe();
    let engine = find_engine_exe("brave");
    let zero_vram = should_use_zero_vram(None);
    let prof_s = ishenbe_profile_dir().display().to_string();
    let tmp_s = ishenbe_tmp_dir().display().to_string();
    format!(
        "{{\"ishenbe_exe\":\"{}\",\"ishenbe_ready\":{},\"engine\":\"{}\",\"engine_path\":\"{}\",\"profile_dir\":\"{}\",\"tmp_dir\":\"{}\",\"zero_vram_auto\":{}}}",
        json_escape(&ishenbe.as_ref().map_or_else(String::new, |p| p.display().to_string())),
        ishenbe.is_some(),
        engine.as_ref().map_or("none", |e| e.0),
        json_escape(&engine.as_ref().map_or_else(String::new, |e| e.1.display().to_string())),
        json_escape(&prof_s),
        json_escape(&tmp_s),
        zero_vram
    )
}

pub fn run_browser_cmd(args: &[String]) -> i32 {
    if args.iter().any(|a| a == "--json") {
        println!("{}", browser_json());
        return 0;
    }
    if args.iter().any(|a| a == "--status") {
        println!("=== RustWin x Ishenbe Browser Bridge ===");
        println!(
            "  ishenbe-browser.exe: {}",
            find_ishenbe_exe().map_or_else(|| "NOT FOUND".into(), |p| p.display().to_string())
        );
        match find_engine_exe("brave") {
            Some((name, path)) => println!("  Active Engine:       {name} ({})", path.display()),
            None => println!("  Active Engine:       NOT FOUND"),
        }
        println!("  Profile dir:         {}", ishenbe_profile_dir().display());
        println!("  Temp dir:            {}", ishenbe_tmp_dir().display());
        println!(
            "  Auto 0-VRAM WARP:    {}",
            if should_use_zero_vram(None) { "YES (compute mode)" } else { "NO (hardware GPU)" }
        );
        return 0;
    }

    let mut engine = "brave";
    let mut gpu: Option<&str> = None;
    let mut url: Option<&str> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--engine" | "--browser" => {
                if let Some(v) = args.get(i + 1) {
                    engine = v.as_str();
                }
                i += 2;
            }
            "--gpu" | "--gpu-mode" => {
                if let Some(v) = args.get(i + 1) {
                    gpu = Some(v.as_str());
                }
                i += 2;
            }
            other if !other.starts_with('-') && url.is_none() => {
                url = Some(other);
                i += 1;
            }
            _ => i += 1,
        }
    }

    match launch_browser(url, engine, gpu) {
        Ok(msg) => {
            println!("  [OK] {msg}");
            0
        }
        Err(e) => {
            eprintln!("ERROR: {e}");
            1
        }
    }
}
