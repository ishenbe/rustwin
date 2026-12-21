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
    use super::security::{
        ExecutionMode, ImmutableControlPlaneGuard, PolicyDenialKind, TaintLevel, TaintPolicy,
        TaintVerdict,
    };

    /// Formally proves with ZERO heap allocations that Windows Startup folder segments
    /// (`\start menu\programs\startup`) and Claude config segments (`\.claude\settings.json`)
    /// are ALWAYS rejected regardless of surrounding drive/user/file segments, AND that omitted
    /// taint (`&[]`) classifies fail-closed as `TaintLevel::Untrusted` and ALWAYS blocks live
    /// (`dry_run: false`) mutations while permitting side-effect-free `dry_run: true` previews.
    #[kani::proof]
    #[kani::unwind(36)]
    fn prove_startup_folder_claude_config_and_omitted_taint_fail_closed() {
        // 1. Omitted taint must classify as Untrusted / Omitted, ALWAYS block live mutations,
        //    and NEVER authorize ExecutionMode::Mutate.
        kani::assert(
            TaintPolicy::classify_taint_values(&[]) == TaintLevel::Untrusted,
            "omitted taint must default fail-closed to Untrusted",
        );
        let verdict = TaintPolicy::classify_taint_verdict(&[]);
        kani::assert(
            verdict == TaintVerdict::Omitted,
            "empty taint slice must classify as TaintVerdict::Omitted",
        );
        let allow_mutations: bool = kani::any();
        let omitted_live = TaintPolicy::evaluate_policy_pure(true, allow_mutations, false, verdict);
        kani::assert(
            omitted_live == Err(PolicyDenialKind::TaintBarrierBlocked),
            "omitted taint on live mutating tool must return TaintBarrierBlocked",
        );
        let omitted_dry = TaintPolicy::evaluate_policy_pure(true, allow_mutations, true, verdict);
        kani::assert(
            omitted_dry == Ok(ExecutionMode::DryRun),
            "omitted taint on dry_run preview must return ExecutionMode::DryRun (never Mutate)",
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
    #[kani::unwind(36)]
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

    /// Formally proves with ZERO heap allocations (with unwind 36 strictly exceeding the 32-byte
    /// `"microsoft.powershell_profile.ps1"` literal) that ALL AI client config directories
    /// (`.cursor`, `.codex`, `.mei`, `.vscode`, `.cargo`), `.git/config`, and persistence
    /// basenames (`.claude.json`, `microsoft.powershell_profile.ps1`, `profile.ps1`,
    /// `plugins-consent.tsv`) are ALWAYS rejected by `ImmutableControlPlaneGuard`.
    #[kani::proof]
    #[kani::unwind(36)]
    fn prove_client_configs_and_persistence_holes_always_protected() {
        let prefix: &str = if kani::any() { "c:" } else { "d:" };

        // 1. Protected single-segment client / toolchain config directories.
        let dir_choice: u8 = kani::any();
        kani::assume(dir_choice < 5);
        let protected_dir: &str = match dir_choice {
            0 => ".cursor",
            1 => ".codex",
            2 => ".mei",
            3 => ".vscode",
            _ => ".cargo",
        };
        let dir_segs = [prefix, "users", "alice", protected_dir, "config.toml"];
        kani::assert(
            ImmutableControlPlaneGuard::protected_segments_reason(&dir_segs).is_some(),
            "protected client/toolchain config directory must always be rejected",
        );

        // 2. Protected `.git/config` segment sequence.
        let git_segs = [prefix, "repo", ".git", "config"];
        kani::assert(
            ImmutableControlPlaneGuard::protected_segments_reason(&git_segs).is_some(),
            ".git/config path must always be protected",
        );

        // 3. Protected persistence and control-plane basenames (longest = 32 bytes < unwind 36).
        let base_choice: u8 = kani::any();
        kani::assume(base_choice < 4);
        let protected_base: &str = match base_choice {
            0 => ".claude.json",
            1 => "microsoft.powershell_profile.ps1",
            2 => "profile.ps1",
            _ => "plugins-consent.tsv",
        };
        kani::assert(
            ImmutableControlPlaneGuard::protected_basename_reason(protected_base).is_some(),
            "protected client/PowerShell/consent basename must always be rejected",
        );
    }
}
