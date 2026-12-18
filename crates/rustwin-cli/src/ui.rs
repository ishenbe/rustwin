//! Native zero-VRAM Win32 window launchers for `rustwin-cli`.
//!
//! Doctrine v6.0 Law 1 & Law 6: the legacy `:8777` HTTP Control Center (`dashboard.html`) and
//! Chromium `--app` launcher have been permanently retired. Every GUI entrypoint launches the
//! native zero-VRAM `rustwin-hub.exe` (or native `AI Universe.exe` / `Mei.exe` when configured)
//! de-elevated to Medium Integrity.

use std::path::Path;

fn is_safe_native_file(p: &Path) -> bool {
    std::fs::symlink_metadata(p)
        .map(|m| !m.file_type().is_symlink() && m.is_file())
        .unwrap_or(false)
}

/// Launches the native zero-VRAM Win32 `rustwin-hub.exe` window on the requested tab
/// (`processes`, `audio`, `settings`, `startup`, `system`, `about`), de-elevated to Medium Integrity.
pub fn launch_native_hub(tab: &str) -> bool {
    let hub = rustwin_vram::paths::sibling_exe("rustwin-hub.exe");
    if !is_safe_native_file(&hub) {
        return false;
    }
    rustwin_vram::nt_basis::spawn_medium_integrity(&hub, &["--tab", tab], false)
}

fn launch_hub_or_err(tab: &str) -> i32 {
    if launch_native_hub(tab) {
        0
    } else {
        eprintln!(
            "ERROR: native rustwin-hub.exe not found next to rustwin.exe (legacy :8777 web UI retired in Doctrine v6.0)."
        );
        1
    }
}

/// Legacy `rustwin ui` entrypoint: opens native `rustwin-hub.exe` instead of binding an HTTP server.
pub fn serve(_port: u16, open_window: bool) -> i32 {
    if !open_window {
        eprintln!(
            "rustwin ui: legacy :8777 HTTP server has been retired (Doctrine v6.0 Law 6). Use `rustwin hub` or `rustwin-hub.exe`."
        );
        return 1;
    }
    launch_hub_or_err("processes")
}

/// Opens the native zero-VRAM Win32 RustWin Task Manager (`rustwin-hub.exe --tab processes`).
pub fn launch_taskmgr_window(_port: u16) -> i32 {
    launch_hub_or_err("processes")
}

/// Opens native Win32 Settings (`rustwin-hub.exe --tab settings`).
pub fn launch_desktop_studio_window(_port: u16) -> i32 {
    launch_hub_or_err("settings")
}

/// Opens native Win32 Settings (`rustwin-hub.exe --tab settings`).
pub fn launch_settings_window(_port: u16) -> i32 {
    launch_hub_or_err("settings")
}

/// Opens native Win32 Startup Manager (`rustwin-hub.exe --tab startup`).
pub fn launch_startup_window(_port: u16) -> i32 {
    launch_hub_or_err("startup")
}

/// Opens native `AI Universe.exe` or `Mei.exe` when configured (zero Chromium `:8777/ai`).
#[cfg(feature = "ai-ecosystem")]
pub fn launch_ai_hub_window(_port: u16) -> i32 {
    if let Some(uni) = crate::ai_bridge::resolve_ai_universe_exe()
        && is_safe_native_file(&uni)
        && rustwin_vram::nt_basis::spawn_medium_integrity(&uni, &[], false)
    {
        return 0;
    }
    if let Some(mei) = rustwin_vram::paths::resolve_mei_exe()
        && is_safe_native_file(&mei)
        && rustwin_vram::nt_basis::spawn_medium_integrity(&mei, &["--tab", "brain"], false)
    {
        return 0;
    }
    eprintln!("rustwin ai-ui: AI Universe / Mei executable not configured or not found.");
    1
}

/// Opens native zero-VRAM `Mei.exe --quick --autostart-core` when installed (zero browser fallback).
#[cfg(feature = "ai-ecosystem")]
pub fn launch_ask_mei_window(_port: u16) -> i32 {
    if let Some(mei) = rustwin_vram::paths::resolve_mei_exe()
        && is_safe_native_file(&mei)
        && rustwin_vram::nt_basis::spawn_medium_integrity(&mei, &["--quick", "--autostart-core"], false)
    {
        return 0;
    }
    eprintln!("rustwin ask-mei: Mei.exe not configured or not found.");
    1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_existent_native_file_is_rejected_and_headless_ui_refuses_http_server() {
        assert!(!is_safe_native_file(Path::new(r"C:\__rustwin_nonexistent_test_file__.exe")));
        assert_eq!(serve(8777, false), 1);
    }
}
