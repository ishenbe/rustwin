//! `rustwin-vram` — Zero-dependency pure-Rust Desktop VRAM Containment & Arbitration Engine
//! for Windows 11 (WDDM / DXGI / PDH / D3DKMT / DWM / HKCU Direct3D ForceWARP).
//!
//! Brings proven macOS (App Nap occlusion eviction, surface purge, backdrop diet) and Linux
//! (Mesa llvmpipe software offload, DRM priority scheduling, drm-fdinfo resident telemetry)
//! mechanisms to Windows 11 using strictly reversible user-space Win32/HKCU APIs.

pub mod ai_adapters;
pub mod atlas;
pub mod builder;
pub mod clipboard_io;
pub mod conversion;
pub mod crash_guard;
pub mod dialog_jump;
pub mod display;
pub mod display_mode;
pub mod doctor;
pub mod dpapi;
pub mod drift;
pub mod env_autoruns;
pub mod file_dialog;
pub mod fonts_core;
pub mod fs_privacy;
pub mod gguf;
pub mod gpu_lease;
pub mod gpu_prio;
pub mod intent;
pub mod ipc;
pub mod job_runner;
pub mod journal;
pub mod lease;
pub mod locksmith;
pub mod mcp_setup;
#[cfg(feature = "ai-ecosystem")]
pub mod mei_bridge;
pub mod minidump_ram;
pub mod native_tools;
pub mod net_diag;
pub mod nt_basis;
pub mod occlusion;
pub mod os_native;
pub mod paths;
pub mod pkg_xar;
pub mod plugins;
pub mod policy;
pub mod power_tools;
pub mod privacy_ports;
pub mod profiles;
pub mod radar;
pub mod replace_windows;
pub mod sandbox;
pub mod space_clean;
pub mod storage_smart;
pub mod suite_catalog;
pub mod telemetry;
pub mod tray_host;
pub mod unattend;
pub mod settings_bundle;
pub mod undo;
pub mod updater;
pub mod vdesk;
pub mod win_visual;
pub mod window_identity;
pub mod winrt_ocr;
pub mod wpn_toast;

pub use paths::data_dir;

/// Declarative VRAM containment profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VramProfile {
    /// Safe daily workstation diet: background Win11 XAML/WebView2 shell hosts routed to WARP
    /// (0 MiB RTX VRAM), Chromium Memory Saver ON, DWM compositor diet ON, browsers keep HW accel.
    Lean,
    /// Maximum VRAM containment for AI / LLM / PyTorch / UE5: everything in Lean plus browsers
    /// and chat/Electron/Qt apps routed to WARP / CPU software rendering (shell stays GPU-accelerated).
    Compute,
    /// 1-click atomic rollback to exact pre-apply HKCU snapshot & stock Windows behavior.
    Stock,
}

impl VramProfile {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "lean" | "workstation" | "auto" | "diet" => Some(Self::Lean),
            "compute" | "max" | "ai" | "strict" => Some(Self::Compute),
            "stock" | "off" | "restore" | "rollback" => Some(Self::Stock),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Lean => "lean",
            Self::Compute => "compute",
            Self::Stock => "stock",
        }
    }
}

/// Process classification for VRAM accounting and governance decisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcCategory {
    Compute,
    Compositor,
    ShellHost,
    DesktopHog,
    Protected,
    Other,
}

impl ProcCategory {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Compute => "compute",
            Self::Compositor => "compositor",
            Self::ShellHost => "shell",
            Self::DesktopHog => "desktop",
            Self::Protected => "protected",
            Self::Other => "other",
        }
    }
}

/// Compile-time invariant: processes that MUST NEVER be added to Direct3D ForceWARP.
pub const WARP_FORBIDDEN_LIST: &[&str] = &[
    "dwm.exe",
    "csrss.exe",
    "winlogon.exe",
    "wininit.exe",
    "smss.exe",
    "services.exe",
    "lsass.exe",
    "explorer.exe",
    "audiodg.exe",
    "llama-server.exe",
    "llama-cli.exe",
    "python.exe",
    "pythonw.exe",
    "unrealeditor.exe",
    "unrealpak.exe",
    "shadercompileworker.exe",
    "blender.exe",
    "ollama.exe",
    "ollama_llama_server.exe",
    "obs64.exe",
    "cargo.exe",
    "rustc.exe",
    "steam.exe",
    "steamwebhelper.exe",
    "nvidia-smi.exe",
    "nvcontainer.exe",
    "rustwind.exe",
    "rustwin.exe",
    "rustyfiles.exe",
    "rustyfiles-shellguard.exe",
    // Verified IDEs, compilers, build toolchains, terminals, and creative suites.
    "devenv.exe",
    "msbuild.exe",
    "cl.exe",
    "link.exe",
    "lld-link.exe",
    "clang.exe",
    "clang-cl.exe",
    "cmake.exe",
    "ninja.exe",
    "sccache.exe",
    "code.exe",
    "vscodium.exe",
    "cursor.exe",
    "zed.exe",
    "claude.exe",
    "antigravity.exe",
    "codex.exe",
    "idea64.exe",
    "rider64.exe",
    "clion64.exe",
    "pycharm64.exe",
    "rust-analyzer.exe",
    "clangd.exe",
    "dotnet.exe",
    "node.exe",
    "windowsterminal.exe",
    "unrealbuildtool.exe",
    "resolve.exe",
    "tenacity.exe",
    "audacity.exe",
    "ffmpeg.exe",
    "handbrake.exe",
    "handbrakecli.exe",
    "kdenlive.exe",
    "shotcut.exe",
    "gimp-3.exe",
    "krita.exe",
    "photocraft.exe",
    "darktable.exe",
    "godot.exe",
];

/// Processes that MUST NEVER be CPU/GPU throttled or auto-minimized.
pub const PROTECTED_NEVER_THROTTLE: &[&str] = &[
    "audiodg.exe",
    "dwm.exe",
    "csrss.exe",
    "explorer.exe",
    "rustyfiles.exe",
    "rustyfiles-shellguard.exe",
    "rustwin.exe",
    "rustwind.exe",
    "docker desktop.exe",
    "com.docker.backend.exe",
    "wsl.exe",
    "unrealeditor.exe",
    "python.exe",
    "pythonw.exe",
    "llama-server.exe",
    "llama-cli.exe",
    "blender.exe",
    "ollama.exe",
    "ollama_llama_server.exe",
    "cargo.exe",
    "rustc.exe",
    "obs64.exe",
    // Verified IDEs, compilers, build toolchains, terminals, and creative suites.
    "devenv.exe",
    "msbuild.exe",
    "cl.exe",
    "link.exe",
    "lld-link.exe",
    "clang.exe",
    "clang-cl.exe",
    "cmake.exe",
    "ninja.exe",
    "sccache.exe",
    "code.exe",
    "vscodium.exe",
    "cursor.exe",
    "zed.exe",
    "claude.exe",
    "antigravity.exe",
    "codex.exe",
    "idea64.exe",
    "rider64.exe",
    "clion64.exe",
    "pycharm64.exe",
    "rust-analyzer.exe",
    "clangd.exe",
    "dotnet.exe",
    "node.exe",
    "windowsterminal.exe",
    "unrealbuildtool.exe",
    "resolve.exe",
    "tenacity.exe",
    "audacity.exe",
    "ffmpeg.exe",
    "handbrake.exe",
    "handbrakecli.exe",
    "kdenlive.exe",
    "shotcut.exe",
    "gimp-3.exe",
    "krita.exe",
    "photocraft.exe",
    "darktable.exe",
    "godot.exe",
];

/// Compute / AI / 3D / GPU video engines eligible for WDDM HIGH GPU scheduling priority when holding VRAM.
pub const COMPUTE_PRIORITY_APPS: &[&str] = &[
    "llama-server.exe",
    "llama-cli.exe",
    "python.exe",
    "pythonw.exe",
    "unrealeditor.exe",
    "shadercompileworker.exe",
    "blender.exe",
    "ollama.exe",
    "ollama_llama_server.exe",
    "comfyui.exe",
    "resolve.exe",
    "kdenlive.exe",
    "handbrake.exe",
    "ffmpeg.exe",
    "photocraft.exe",
    "darktable.exe",
    "godot.exe",
];

/// Active communication & media apps whose audio/call/playback threads must NOT be
/// unconditionally throttled to E-cores / VeryLow page priority / GPU Idle during
/// normal `workstation` mode (only governed under `gaming`/`compute` or VRAM pressure).
pub const INTERACTIVE_COMM_MEDIA_APPS: &[&str] = &[
    "discord.exe",
    "telegram.exe",
    "ayugram.exe",
    "spotify.exe",
    "teams.exe",
    "ms-teams.exe",
];

/// Background desktop hogs eligible for EcoQoS + D3DKMT IDLE GPU priority + occluded minimize.
pub const GOVERNED_DESKTOP_HOGS: &[&str] = &[
    "brave.exe",
    "chrome.exe",
    "msedge.exe",
    "discord.exe",
    "ayugram.exe",
    "telegram.exe",
    "spotify.exe",
    "slack.exe",
    "teams.exe",
    "ms-teams.exe",
    "braveupdate.exe",
    "googleupdate.exe",
    "googleupdater.exe",
    "onedrive.exe",
    "widgets.exe",
    "widgetservice.exe",
    "systemsettings.exe",
    "searchapp.exe",
];

/// Tier 1 (`lean`) WARP offload targets: Windows 11 background XAML shell hosts.
/// Empirically verified on Windows 11 24H2 build 26100 to route DXGI/D3D11 to Microsoft Basic Render Driver (0 MiB RTX VRAM).
pub const LEAN_WARP_SHELL_APPS: &[&str] = &[
    "SearchHost.exe",
    "StartMenuExperienceHost.exe",
    "ShellExperienceHost.exe",
    "ShellHost.exe",
    "ShellAppRuntime.exe",
    "TextInputHost.exe",
    "ApplicationFrameHost.exe",
    "SystemSettings.exe",
    "Widgets.exe",
    "WidgetService.exe",
    "PhoneExperienceHost.exe",
    "LockApp.exe",
];

/// Tier 1 (`lean`) WARP offload targets for Windows 10 (`< 22000`): omits dead Win11-only
/// `SearchHost`/`ShellHost`/`Widgets` entries and targets Windows 10's `SearchApp.exe`.
pub const LEAN_WARP_SHELL_APPS_WIN10: &[&str] = &[
    "StartMenuExperienceHost.exe",
    "SearchApp.exe",
    "ShellExperienceHost.exe",
    "TextInputHost.exe",
    "ApplicationFrameHost.exe",
    "SystemSettings.exe",
    "LockApp.exe",
];

/// Returns the OS-appropriate Tier 1 (`lean`) WARP offload shell app list for the running Windows
/// version (`LEAN_WARP_SHELL_APPS` on Win11 `>= 22000`, `LEAN_WARP_SHELL_APPS_WIN10` on Win10).
pub fn active_lean_warp_shell_apps() -> &'static [&'static str] {
    if crate::nt_basis::is_windows_11() {
        LEAN_WARP_SHELL_APPS
    } else {
        LEAN_WARP_SHELL_APPS_WIN10
    }
}

/// Tier 2 (`compute`) additional WARP offload targets: browsers and chat helpers.
pub const COMPUTE_WARP_EXTRA_APPS: &[&str] = &[
    "brave.exe",
    "chrome.exe",
    "msedge.exe",
    "Discord.exe",
    "AyuGram.exe",
    "Telegram.exe",
    "Spotify.exe",
    "directlook.exe",
];

/// Extracts lowercase executable basename from either a bare exe name or full path.
pub fn exe_basename_lower(name_or_path: &str) -> String {
    let trimmed = name_or_path.trim().trim_matches('"');
    let base = trimmed
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(trimmed);
    base.to_ascii_lowercase()
}

/// Returns true if an executable is strictly forbidden from ForceWARP routing.
/// Also rejects embedded NUL bytes (`\0`), control chars, and invalid Win32 filename characters
/// so C-string truncation (`"dwm.exe\0x.exe"`) can never bypass the forbidden list.
pub fn is_warp_forbidden(name_or_path: &str) -> bool {
    if name_or_path.chars().any(|c| (c as u32) < 0x20 || matches!(c, '*' | '?' | '"' | '<' | '>' | '|')) {
        return true;
    }
    let base = exe_basename_lower(name_or_path);
    if base.is_empty() || !base.ends_with(".exe") || base.contains(':') {
        return true;
    }
    WARP_FORBIDDEN_LIST.iter().any(|&f| f == base)
        || COMPUTE_PRIORITY_APPS.iter().any(|&c| c == base)
}

/// Returns true if a process is an interactive communication or media app
/// (Discord, Telegram/AyuGram, Spotify, Teams) that should stay unthrottled during
/// normal `workstation` mode unless under `gaming`/`compute` or VRAM pressure.
pub fn is_interactive_comm_media_app(exe_name: &str) -> bool {
    let base = exe_basename_lower(exe_name);
    INTERACTIVE_COMM_MEDIA_APPS.iter().any(|&a| a == base)
}

/// Returns true if a process is eligible for background CPU EcoQoS + GPU IDLE demotion when unfocused.
pub fn should_govern_when_background(exe_name: &str) -> bool {
    let base = exe_basename_lower(exe_name);
    if PROTECTED_NEVER_THROTTLE.iter().any(|&p| p == base)
        || COMPUTE_PRIORITY_APPS.iter().any(|&c| c == base)
    {
        return false;
    }
    GOVERNED_DESKTOP_HOGS.iter().any(|&h| h == base)
}

/// Mode/pressure-aware governor eligibility:
/// - In normal `workstation` mode (`heavy_pressure == false`), active communication & media apps
///   (`discord.exe`, `telegram.exe`, `ayugram.exe`, `spotify.exe`, `teams.exe`, `ms-teams.exe`)
///   are NOT throttled so calls, audio playback, and instant messaging remain stutter-free.
/// - Under `gaming`, `compute`, active foreground 3D game, or VRAM pressure (`heavy_pressure == true`),
///   they are governed normally alongside other background desktop hogs.
pub fn should_govern_when_background_for_pressure(exe_name: &str, heavy_pressure: bool) -> bool {
    if !should_govern_when_background(exe_name) {
        return false;
    }
    if !heavy_pressure && is_interactive_comm_media_app(exe_name) {
        return false;
    }
    true
}

/// Returns true if a process is strictly protected and must never be throttled or E-core quarantined.
pub fn is_protected_app(exe_name: &str) -> bool {
    let base = exe_basename_lower(exe_name);
    PROTECTED_NEVER_THROTTLE.iter().any(|&p| p == base)
        || WARP_FORBIDDEN_LIST.iter().any(|&w| w == base)
}

/// Returns true if a process is a compute/AI/3D workload eligible for WDDM HIGH GPU scheduling priority.
pub fn is_compute_app(exe_name: &str) -> bool {
    let base = exe_basename_lower(exe_name);
    COMPUTE_PRIORITY_APPS.iter().any(|&c| c == base)
}

/// Classifies a process into Desktop / Shell / Compositor / Compute / Protected / Other.
pub fn classify_process(exe_name: &str) -> ProcCategory {
    let base = exe_basename_lower(exe_name);
    if COMPUTE_PRIORITY_APPS.iter().any(|&c| c == base) {
        return ProcCategory::Compute;
    }
    if matches!(base.as_str(), "dwm.exe" | "csrss.exe") {
        return ProcCategory::Compositor;
    }
    if LEAN_WARP_SHELL_APPS
        .iter()
        .chain(LEAN_WARP_SHELL_APPS_WIN10.iter())
        .any(|s| s.eq_ignore_ascii_case(&base))
        || matches!(
            base.as_str(),
            "explorer.exe" | "rustyfiles.exe" | "rustyfiles-shellguard.exe"
        )
    {
        return ProcCategory::ShellHost;
    }
    if GOVERNED_DESKTOP_HOGS.iter().any(|&h| h == base)
        || matches!(base.as_str(), "ayugram.exe" | "telegram.exe" | "directlook.exe")
    {
        return ProcCategory::DesktopHog;
    }
    if PROTECTED_NEVER_THROTTLE.iter().any(|&p| p == base) {
        return ProcCategory::Protected;
    }
    ProcCategory::Other
}

/// Escapes a string for safe JSON embedding (zero external serde dependency).
pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {}
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn warp_forbidden_blocks_critical_compute_and_nul_bypass() {
        assert!(is_warp_forbidden("dwm.exe"));
        assert!(is_warp_forbidden("dwm.exe\0x.exe"));
        assert!(is_warp_forbidden("explorer.exe\0fake.exe"));
        assert!(is_warp_forbidden("bad\napp.exe"));
        assert!(is_warp_forbidden(r"C:\Windows\System32\DWM.EXE"));
        assert!(is_warp_forbidden("explorer.exe"));
        assert!(is_warp_forbidden("llama-server.exe"));
        assert!(is_warp_forbidden("ollama.exe"));
        assert!(is_warp_forbidden("blender.exe"));
        assert!(is_warp_forbidden("UnrealEditor.exe"));
        assert!(is_warp_forbidden("obs64.exe"));
        assert!(is_warp_forbidden("python.exe"));
        assert!(is_warp_forbidden("not_an_exe"));
        assert!(is_warp_forbidden(""));
        assert!(!is_warp_forbidden("SearchHost.exe"));
        assert!(!is_warp_forbidden("msedgewebview2.exe"));
        assert!(!is_warp_forbidden("brave.exe"));
    }

    #[test]
    fn all_compute_apps_are_forbidden_and_protected() {
        for app in COMPUTE_PRIORITY_APPS {
            assert!(is_warp_forbidden(app), "compute app {app} must be WARP-forbidden");
            assert!(
                !should_govern_when_background(app),
                "compute app {app} must never be background-throttled"
            );
        }
    }

    #[test]
    fn no_lean_or_compute_warp_app_is_forbidden() {
        for app in LEAN_WARP_SHELL_APPS
            .iter()
            .chain(LEAN_WARP_SHELL_APPS_WIN10.iter())
            .chain(COMPUTE_WARP_EXTRA_APPS.iter())
        {
            assert!(!is_warp_forbidden(app), "profile app {app} is in WARP_FORBIDDEN_LIST");
        }
        assert!(should_govern_when_background("SearchApp.exe"));
        assert_eq!(classify_process("SearchApp.exe"), ProcCategory::ShellHost);
        // Win10 lean list must contain SearchApp.exe and zero dead Win11-only keys
        assert!(LEAN_WARP_SHELL_APPS_WIN10.contains(&"SearchApp.exe"));
        assert!(!LEAN_WARP_SHELL_APPS_WIN10.contains(&"SearchHost.exe"));
        assert!(!LEAN_WARP_SHELL_APPS_WIN10.contains(&"ShellHost.exe"));
        assert!(!LEAN_WARP_SHELL_APPS_WIN10.contains(&"Widgets.exe"));
        if crate::nt_basis::is_windows_11() {
            assert_eq!(active_lean_warp_shell_apps(), LEAN_WARP_SHELL_APPS);
        } else {
            assert_eq!(active_lean_warp_shell_apps(), LEAN_WARP_SHELL_APPS_WIN10);
        }
    }

    #[test]
    fn background_governor_respects_protected_allowlist() {
        assert!(should_govern_when_background("brave.exe"));
        assert!(should_govern_when_background("Discord.exe"));
        assert!(!should_govern_when_background("audiodg.exe"));
        assert!(!should_govern_when_background("dwm.exe"));
        assert!(!should_govern_when_background("llama-server.exe"));
        assert!(!should_govern_when_background("obs64.exe"));
        assert!(!should_govern_when_background("blender.exe"));
        assert!(!should_govern_when_background("Docker Desktop.exe"));
        assert!(!should_govern_when_background("com.docker.backend.exe"));
        assert!(!should_govern_when_background("wsl.exe"));
        assert!(!should_govern_when_background("rustyfiles.exe"));
        assert!(!should_govern_when_background("rustyfiles-shellguard.exe"));
    }

    #[test]
    fn rustyfiles_and_docker_classification_and_warp_invariants() {
        assert_eq!(classify_process("rustyfiles.exe"), ProcCategory::ShellHost);
        assert_eq!(classify_process("rustyfiles-shellguard.exe"), ProcCategory::ShellHost);
        assert_eq!(classify_process("Docker Desktop.exe"), ProcCategory::Protected);
        assert_eq!(classify_process("com.docker.backend.exe"), ProcCategory::Protected);
        assert_eq!(classify_process("wsl.exe"), ProcCategory::Protected);
        assert!(is_warp_forbidden("rustyfiles.exe"));
        assert!(is_warp_forbidden("rustyfiles-shellguard.exe"));
        assert!(
            !COMPUTE_WARP_EXTRA_APPS
                .iter()
                .any(|a| a.eq_ignore_ascii_case("rustyfiles.exe"))
        );
        assert!(
            !GOVERNED_DESKTOP_HOGS
                .iter()
                .any(|a| a.eq_ignore_ascii_case("docker desktop.exe")
                    || a.eq_ignore_ascii_case("rustyfiles.exe"))
        );
    }

    #[test]
    fn workstation_mode_does_not_throttle_comm_and_media_apps_until_pressure() {
        for app in [
            "discord.exe",
            "Discord.exe",
            "telegram.exe",
            "ayugram.exe",
            "spotify.exe",
            "teams.exe",
            "ms-teams.exe",
        ] {
            assert!(is_interactive_comm_media_app(app));
            assert!(
                !should_govern_when_background_for_pressure(app, false),
                "{app} must NOT be throttled in normal workstation mode"
            );
            assert!(
                should_govern_when_background_for_pressure(app, true),
                "{app} should still be governed under gaming/compute/VRAM pressure"
            );
        }
        // Background browsers / updaters remain governable in normal workstation mode
        assert!(should_govern_when_background_for_pressure("brave.exe", false));
        assert!(should_govern_when_background_for_pressure("braveupdate.exe", false));
        // Protected & compute apps remain never-throttled even under pressure
        assert!(!should_govern_when_background_for_pressure("audiodg.exe", true));
        assert!(!should_govern_when_background_for_pressure("llama-server.exe", true));
    }

    #[test]
    fn ide_compiler_creative_protection_and_webview2_non_aggression() {
        // Shared WebView2 runtime must not be aggressively throttled or ForceWARP-routed by default
        assert!(
            !GOVERNED_DESKTOP_HOGS
                .iter()
                .any(|a| a.eq_ignore_ascii_case("msedgewebview2.exe"))
        );
        assert!(
            !LEAN_WARP_SHELL_APPS
                .iter()
                .any(|a| a.eq_ignore_ascii_case("msedgewebview2.exe"))
        );
        assert!(!should_govern_when_background("msedgewebview2.exe"));

        // IDEs, compilers, and language servers are protected & WARP-forbidden, NEVER GPU compute priority
        for dev_app in [
            "devenv.exe",
            "msbuild.exe",
            "cl.exe",
            "link.exe",
            "lld-link.exe",
            "clang.exe",
            "clang-cl.exe",
            "cmake.exe",
            "ninja.exe",
            "sccache.exe",
            "code.exe",
            "vscodium.exe",
            "cursor.exe",
            "zed.exe",
            "claude.exe",
            "antigravity.exe",
            "codex.exe",
            "idea64.exe",
            "rider64.exe",
            "clion64.exe",
            "pycharm64.exe",
            "rust-analyzer.exe",
            "clangd.exe",
            "dotnet.exe",
            "node.exe",
            "windowsterminal.exe",
            "unrealbuildtool.exe",
            "tenacity.exe",
            "audacity.exe",
            "handbrakecli.exe",
            "shotcut.exe",
            "gimp-3.exe",
            "krita.exe",
        ] {
            assert!(is_protected_app(dev_app), "{dev_app} must be protected");
            assert!(is_warp_forbidden(dev_app), "{dev_app} must be WARP-forbidden");
            assert!(
                !should_govern_when_background(dev_app),
                "{dev_app} must never be background-throttled"
            );
            assert!(
                !is_compute_app(dev_app),
                "{dev_app} must NOT be in COMPUTE_PRIORITY_APPS"
            );
        }

        // True GPU-compute / 3D / video engines ARE in COMPUTE_PRIORITY_APPS, protected & WARP-forbidden
        for gpu_engine in [
            "resolve.exe",
            "kdenlive.exe",
            "handbrake.exe",
            "ffmpeg.exe",
            "photocraft.exe",
            "darktable.exe",
            "godot.exe",
        ] {
            assert!(is_compute_app(gpu_engine), "{gpu_engine} must be in COMPUTE_PRIORITY_APPS");
            assert!(is_protected_app(gpu_engine), "{gpu_engine} must be protected");
            assert!(is_warp_forbidden(gpu_engine), "{gpu_engine} must be WARP-forbidden");
            assert!(!should_govern_when_background(gpu_engine));
        }

        // Telemetry helper vctip.exe must NEVER be protected
        assert!(!is_protected_app("vctip.exe"));
        assert!(!is_warp_forbidden("vctip.exe"));
        assert!(!is_compute_app("vctip.exe"));
    }
}
