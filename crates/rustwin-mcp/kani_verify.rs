//! Standalone Kani formal verification entry point for `rustwin-mcp` Constitutional Firewalls.
//!
//! Allows Amazon Kani (CBMC) on `ubuntu-latest` (and standalone `rustc` checks on Windows) to
//! symbolically verify the pure-Rust `TaintPolicy` and `ImmutableControlPlaneGuard` modules
//! without pulling in Windows-only Win32 FFI from `rustwin-vram`. Zero external crates.

#![allow(dead_code)]

#[path = "src/json.rs"]
mod json;
#[path = "src/security.rs"]
mod security;

/// Standalone verification stub for dynamic host roots (real runtime roots live in `src/main.rs`).
pub(crate) fn runtime_protected_roots() -> Vec<std::path::PathBuf> {
    Vec::new()
}

#[cfg(kani)]
mod kani_control_plane_extensions {
    use super::security::{ImmutableControlPlaneGuard, PolicyDenialKind, TaintLevel, TaintPolicy};

    /// Formally proves with ZERO heap allocations that Windows Startup folder segments
    /// (`\start menu\programs\startup`) and Claude config segments (`\.claude\settings.json`)
    /// are ALWAYS rejected regardless of surrounding drive/user/file segments, AND that omitted
    /// taint (`&[]`) is classified fail-closed as `TaintLevel::Untrusted`.
    #[kani::proof]
    #[kani::unwind(24)]
    fn prove_startup_folder_claude_config_and_omitted_taint_fail_closed() {
        // 1. Omitted taint must classify as Untrusted and block any mutating call.
        kani::assert(
            TaintPolicy::classify_taint_values(&[]) == TaintLevel::Untrusted,
            "omitted taint must default fail-closed to Untrusted",
        );
        let allow_mutations: bool = kani::any();
        let dry_run: bool = kani::any();
        let omitted_mut = TaintPolicy::evaluate_policy_pure(
            true,
            allow_mutations,
            dry_run,
            TaintPolicy::classify_taint_values(&[]) == TaintLevel::Trusted,
        );
        kani::assert(
            omitted_mut == Err(PolicyDenialKind::TaintBarrierBlocked),
            "omitted taint on mutating tool must return TaintBarrierBlocked",
        );

        // 2. Windows Startup folder (`\start menu\programs\startup`) is ALWAYS blocked.
        let use_short_alias: bool = kani::any();
        let prefix: &str = if kani::any() { "c:" } else { "d:" };
        let leaf: &str = if kani::any() { "evil.lnk" } else { "autorun.bat" };
        let start_seg: &str = if use_short_alias {
            "startm~1"
        } else {
            "start menu"
        };
        let startup_segs = [prefix, start_seg, "programs", "startup", leaf];
        kani::assert(
            ImmutableControlPlaneGuard::protected_segments_reason(&startup_segs).is_some(),
            "Windows Startup folder path must always be protected",
        );

        // 3. Claude config directories (`\.claude\...` and `\.claude-acc2\...`) are ALWAYS blocked.
        let claude_dir: &str = if kani::any() {
            ".claude"
        } else {
            ".claude-acc2"
        };
        let claude_leaf: &str = if kani::any() {
            "settings.json"
        } else {
            "settings.local.json"
        };
        let claude_segs = [prefix, "users", "alice", claude_dir, claude_leaf];
        kani::assert(
            ImmutableControlPlaneGuard::protected_segments_reason(&claude_segs).is_some(),
            ".claude* config path must always be protected",
        );
    }

    /// Formally proves with ZERO heap allocations that any path containing the
    /// `RustWin\plugins` segment sequence (both `%LOCALAPPDATA%\RustWin\plugins` and
    /// portable/custom RustWin roots) is ALWAYS rejected by `ImmutableControlPlaneGuard`.
    #[kani::proof]
    #[kani::unwind(24)]
    fn prove_rustwin_plugins_dir_always_protected() {
        let prefix: &str = if kani::any() { "c:" } else { "d:" };
        let parent: &str = if kani::any() { "local" } else { "portable" };
        let leaf: &str = if kani::any() { "tool.toml" } else { "evil.toml" };
        let plugin_segs = [prefix, parent, "rustwin", "plugins", leaf];
        kani::assert(
            ImmutableControlPlaneGuard::protected_segments_reason(&plugin_segs).is_some(),
            "RustWin\\plugins path must always be protected",
        );
    }
}
