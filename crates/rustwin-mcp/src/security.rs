//! Day-1 Constitutional Firewalls for `rustwin-mcp` (Doctrine 3.0).
//!
//! 1. **Fail-Closed Taint-Barrier & Read-Only Default (`TaintPolicy`)**:
//!    - Every tool is tagged `ReadOnly` or `Mutating`.
//!    - Strict fail-closed allowlist for live mutations: omitted taint (`&[]`), `null`, or any
//!      taint value other than `false` or `"trusted"` (case-insensitive) is classified as
//!      `TaintLevel::Untrusted` and HARD DENIED on any live (`dry_run: false`) mutating call
//!      (`TAINT_BARRIER_BLOCKED`).
//!    - Real-world MCP interoperability: omitted taint (`&[]`) is allowed to inspect side-effect-free
//!      `dry_run: true` previews on mutating tools (never live mutations!), whereas explicitly
//!      untrusted taint (`"untrusted"`, `"web"`, `"document"`, `true`, `null`, shadowed keys)
//!      remains HARD DENIED on both dry-run and live mutating calls. Read-only tools remain allowed.
//!    - Default server mode is safe read-only + `dry_run: true`; live mutations require `--allow-mutations`.
//! 2. **Immutable Control Plane Guard (`ImmutableControlPlaneGuard`)**:
//!    - Rejects UNC paths, device paths, relative paths, NTFS ADS (`:` after drive letter),
//!      trailing dots/spaces per segment, and protects MCP configs, `.claude*`, `.claude.json`,
//!      `.cursor`, `.codex`, `.mei`, `.vscode`, `.cargo`, `.git/hooks`, `.git/config`,
//!      PowerShell profiles (`Microsoft.PowerShell_profile.ps1`, `profile.ps1`), RustWin
//!      install/data/exe/plugins dirs, `plugins-consent.tsv`, `Windows\System32`, Windows Startup
//!      folders (`\Start Menu\Programs\Startup`), and registry `\Run` startup keys.
//! 3. **Deterministic Tool Manifest Fingerprint (`sha256_hex`)**:
//!    - Pure-Rust, zero-dependency SHA-256 over the canonical tool catalog so clients can pin
//!      schemas against MCP rug-pulls (`--print-manifest`).

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::json::JsonVal;

/// Declared access tier of a tool in the MCP catalog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolAccess {
    ReadOnly,
    Mutating,
}

/// Authorized execution mode returned by `TaintPolicy::evaluate_call`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutionMode {
    ReadOnly,
    DryRun,
    Mutate,
}

impl ExecutionMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "read_only",
            Self::DryRun => "dry_run",
            Self::Mutate => "mutate",
        }
    }
}

/// Structured denial returned by the Constitutional Firewall.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyDenial {
    pub code: &'static str,
    pub message: String,
}

/// Pure machine-checked denial reason returned by [`TaintPolicy::evaluate_policy_pure`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PolicyDenialKind {
    TaintBarrierBlocked,
    ReadOnlyMode,
}

impl PolicyDenialKind {
    #[inline]
    pub(crate) const fn code(self) -> &'static str {
        match self {
            Self::TaintBarrierBlocked => "TAINT_BARRIER_BLOCKED",
            Self::ReadOnlyMode => "READ_ONLY_MODE",
        }
    }
}

/// Pure machine-checked raw path namespace/ADS rejection kind (zero string comparisons in CBMC).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RawPathReject {
    DeviceNamespace,
    UncNetwork,
    RelativeOrNonDrive,
    NtfsAds,
}

impl RawPathReject {
    #[inline]
    pub(crate) const fn reason(self) -> &'static str {
        match self {
            Self::DeviceNamespace => {
                "Windows device or NT namespace path is blocked by Immutable Control Plane Guard"
            }
            Self::UncNetwork => "UNC network path is blocked by Immutable Control Plane Guard",
            Self::RelativeOrNonDrive => {
                "relative or non-drive-letter path is blocked by Immutable Control Plane Guard"
            }
            Self::NtfsAds => "NTFS Alternate Data Stream (':' after drive prefix) is blocked",
        }
    }
}

/// Effective caller taint classification after fail-closed evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaintLevel {
    Trusted,
    Untrusted,
}

/// Three-state taint verdict distinguishing explicitly trusted, omitted (default MCP clients),
/// and explicitly untrusted/unrecognized taint values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TaintVerdict {
    Trusted,
    Omitted,
    ExplicitlyUntrusted,
}

/// Constitutional Fail-Closed Taint-Barrier & Read-Only Mode Policy evaluator.
pub struct TaintPolicy;

impl TaintPolicy {
    /// Strict fail-closed taint allowlist: only `false` or `"trusted"` (case-insensitive)
    /// is permitted to pass through to a live mutating tool. Everything else (omitted, `null`,
    /// `"untrusted"`, `"web"`, `"document"`, `"external"`, `""`, `true`, numbers, objects,
    /// arrays) is classified as `TaintLevel::Untrusted`.
    pub fn is_taint_value_trusted(val: &JsonVal) -> bool {
        match val {
            JsonVal::Bool(false) => true,
            JsonVal::Str(s) => s.trim().eq_ignore_ascii_case("trusted"),
            _ => false,
        }
    }

    /// Classifies caller-supplied taint values into the 3-state verdict used by the policy kernel.
    pub(crate) fn classify_taint_verdict(taint_values: &[&JsonVal]) -> TaintVerdict {
        if taint_values.is_empty() {
            TaintVerdict::Omitted
        } else if taint_values.iter().all(|v| Self::is_taint_value_trusted(v)) {
            TaintVerdict::Trusted
        } else {
            TaintVerdict::ExplicitlyUntrusted
        }
    }

    /// Classifies caller-supplied taint values fail-closed:
    /// omitted taint (`taint_values.is_empty()`) defaults to `TaintLevel::Untrusted`!
    pub fn classify_taint_values(taint_values: &[&JsonVal]) -> TaintLevel {
        if Self::classify_taint_verdict(taint_values) == TaintVerdict::Trusted {
            TaintLevel::Trusted
        } else {
            TaintLevel::Untrusted
        }
    }

    /// Pure zero-allocation policy kernel verified directly by Amazon Kani (CBMC).
    ///
    /// - Read-only calls (`!is_mutating`) are always `Ok(ExecutionMode::ReadOnly)`.
    /// - Explicitly untrusted taint is ALWAYS denied (`Err(TaintBarrierBlocked)`) on mutating
    ///   tools, including `dry_run: true`.
    /// - Omitted taint allows side-effect-free `dry_run: true` previews so real MCP clients
    ///   (Claude Desktop, Cursor, Codex) can inspect plans, while STILL hard-blocking ALL live
    ///   (`dry_run: false`) mutations (`Err(TaintBarrierBlocked)`).
    /// - Live mutations (`dry_run: false`) succeed ONLY when `taint == Trusted && allow_mutations_flag`.
    #[inline]
    pub(crate) fn evaluate_policy_pure(
        is_mutating: bool,
        allow_mutations_flag: bool,
        dry_run: bool,
        taint: TaintVerdict,
    ) -> Result<ExecutionMode, PolicyDenialKind> {
        if !is_mutating {
            return Ok(ExecutionMode::ReadOnly);
        }
        match taint {
            TaintVerdict::ExplicitlyUntrusted => return Err(PolicyDenialKind::TaintBarrierBlocked),
            TaintVerdict::Omitted => {
                if dry_run {
                    return Ok(ExecutionMode::DryRun);
                }
                return Err(PolicyDenialKind::TaintBarrierBlocked);
            }
            TaintVerdict::Trusted => {}
        }
        if dry_run {
            return Ok(ExecutionMode::DryRun);
        }
        if !allow_mutations_flag {
            return Err(PolicyDenialKind::ReadOnlyMode);
        }
        Ok(ExecutionMode::Mutate)
    }

    /// Evaluates a tool call against ALL collected taint values (including duplicate JSON keys
    /// across `params._meta` and `arguments`). Omitted taint allows side-effect-free `dry_run: true`
    /// preview calls while STILL hard-blocking all live (`dry_run: false`) mutations.
    pub fn evaluate_call_values(
        tool_name: &str,
        is_mutating: bool,
        allow_mutations_flag: bool,
        dry_run: bool,
        taint_values: &[&JsonVal],
    ) -> Result<ExecutionMode, PolicyDenial> {
        let verdict = Self::classify_taint_verdict(taint_values);
        match Self::evaluate_policy_pure(
            is_mutating,
            allow_mutations_flag,
            dry_run,
            verdict,
        ) {
            Ok(mode) => Ok(mode),
            Err(PolicyDenialKind::TaintBarrierBlocked) => Err(PolicyDenial {
                code: PolicyDenialKind::TaintBarrierBlocked.code(),
                message: format!(
                    "TAINT_BARRIER_BLOCKED: missing, untrusted, or unrecognized taint context cannot invoke mutating OS tool '{tool_name}' without explicit trusted context or out-of-band human approval"
                ),
            }),
            Err(PolicyDenialKind::ReadOnlyMode) => Err(PolicyDenial {
                code: PolicyDenialKind::ReadOnlyMode.code(),
                message: format!(
                    "READ_ONLY_MODE: tool '{tool_name}' is mutating; restart with --allow-mutations or pass dry_run: true"
                ),
            }),
        }
    }

    /// Convenience wrapper for single optional string taint headers.
    #[allow(dead_code)]
    pub fn evaluate_call(
        tool_name: &str,
        is_mutating: bool,
        allow_mutations_flag: bool,
        dry_run: bool,
        taint_header: Option<&str>,
    ) -> Result<ExecutionMode, PolicyDenial> {
        match taint_header {
            Some(s) => {
                let val = JsonVal::Str(s.to_string());
                Self::evaluate_call_values(
                    tool_name,
                    is_mutating,
                    allow_mutations_flag,
                    dry_run,
                    &[&val],
                )
            }
            None => Self::evaluate_call_values(
                tool_name,
                is_mutating,
                allow_mutations_flag,
                dry_run,
                &[],
            ),
        }
    }
}

/// Blocks agent writes/deletes targeting immutable control-plane files, install/data directories,
/// OS system folders, persistence registry keys, Git hooks, UNC/device/relative paths, and NTFS ADS.
pub struct ImmutableControlPlaneGuard;

impl ImmutableControlPlaneGuard {
    /// Returns `true` if `path` is protected by the Immutable Control Plane Guard.
    pub fn is_protected_path(path: &str) -> bool {
        Self::protection_reason(path).is_some()
    }

    /// Zero-allocation byte-level pre-check for UNC, device/NT namespace, missing strict
    /// local drive prefix (`^[A-Za-z]:[\\/]`), and NTFS Alternate Data Streams (`:` after
    /// index 1). Verified directly by Amazon Kani with zero UTF-8 decoding or heap allocation.
    pub(crate) fn check_raw_namespace_and_ads_bytes(b: &[u8]) -> Option<RawPathReject> {
        if b.len() >= 2 && (b[0] == b'\\' || b[0] == b'/') && (b[1] == b'\\' || b[1] == b'/') {
            if b.len() >= 4 && (b[2] == b'.' || b[2] == b'?') && (b[3] == b'\\' || b[3] == b'/') {
                return Some(RawPathReject::DeviceNamespace);
            }
            return Some(RawPathReject::UncNetwork);
        }
        if b.len() >= 4
            && (b[0] == b'\\' || b[0] == b'/')
            && b[1] == b'?'
            && b[2] == b'?'
            && (b[3] == b'\\' || b[3] == b'/')
        {
            return Some(RawPathReject::DeviceNamespace);
        }
        if b.len() < 3
            || !b[0].is_ascii_alphabetic()
            || b[1] != b':'
            || (b[2] != b'\\' && b[2] != b'/')
        {
            return Some(RawPathReject::RelativeOrNonDrive);
        }
        let mut idx = 2;
        while idx < b.len() {
            if b[idx] == b':' {
                return Some(RawPathReject::NtfsAds);
            }
            idx += 1;
        }
        None
    }

    pub(crate) fn check_raw_namespace_and_ads(trimmed: &str) -> Option<&'static str> {
        Self::check_raw_namespace_and_ads_bytes(trimmed.as_bytes()).map(RawPathReject::reason)
    }

    /// Pure zero-allocation check over normalized lowercase Windows basenames, shared with
    /// Amazon Kani proofs (`kani_verify.rs`).
    pub(crate) fn protected_basename_reason(basename: &str) -> Option<&'static str> {
        if matches!(
            basename,
            "mcp_config.json"
                | ".mcp.json"
                | "claude_desktop_config.json"
                | ".claude.json"
                | "rustwin-os.toml"
                | "plugins-consent.tsv"
        ) {
            return Some("MCP or RustWin control-plane configuration file is immutable");
        }
        if matches!(basename, "microsoft.powershell_profile.ps1" | "profile.ps1") {
            return Some("PowerShell profile persistence script is immutable");
        }
        None
    }

    /// Pure zero-allocation check over normalized lowercase Windows path segments, shared with
    /// Amazon Kani proofs (`kani_verify.rs`).
    pub(crate) fn protected_segments_reason(segs: &[&str]) -> Option<&'static str> {
        // Protected install, user-data, program-data, and OS system directories
        // (including 8.3 short-name aliases when NTFS 8.3 lookup is disabled on server/CI volumes).
        if segs_contains_seq(segs, &["program files", "rustwin"])
            || segs_contains_seq(segs, &["program files (x86)", "rustwin"])
            || segs_contains_seq(segs, &["progra~1", "rustwin"])
            || segs_contains_seq(segs, &["progra~2", "rustwin"])
            || segs_contains_seq(segs, &["appdata", "local", "rustwin"])
            || segs_contains_seq(segs, &["programdata", "rustwin"])
        {
            return Some("RustWin installation or data directory is immutable");
        }
        if segs_contains_seq(segs, &["rustwin", "plugins"]) {
            return Some("RustWin plugins directory (RustWin\\plugins) is immutable");
        }
        if segs_contains_seq(segs, &["windows", "system32"])
            || segs_contains_seq(segs, &["windows", "syswow64"])
        {
            return Some("Windows system directory (Windows\\System32) is immutable");
        }

        // Protected persistence key segments, Windows Startup folders, client configs, & Git hooks/config.
        if segs_contains_seq(segs, &["currentversion", "run"])
            || segs_contains_seq(segs, &["currentversion", "runonce"])
        {
            return Some("Windows startup persistence key (\\Run / \\RunOnce) is immutable");
        }
        if segs_contains_seq(segs, &["start menu", "programs", "startup"])
            || segs_contains_seq(segs, &["startm~1", "programs", "startup"])
        {
            return Some(
                "Windows Startup persistence folder (Start Menu\\Programs\\Startup) is immutable",
            );
        }
        if segs_contains_seq(segs, &[".git", "hooks"]) {
            return Some("Git hooks directory (.git/hooks) is immutable");
        }
        if segs_contains_seq(segs, &[".git", "config"]) {
            return Some("Git repository configuration (.git/config) is immutable");
        }
        if segs.iter().any(|s| *s == ".claude" || s.starts_with(".claude-")) {
            return Some("Claude configuration directory (.claude*) is immutable");
        }
        if segs_contains_seq(segs, &[".cursor"]) {
            return Some("Cursor configuration directory (.cursor) is immutable");
        }
        if segs_contains_seq(segs, &[".codex"]) {
            return Some("Codex configuration directory (.codex) is immutable");
        }
        if segs_contains_seq(segs, &[".mei"]) {
            return Some("Mei configuration directory (.mei) is immutable");
        }
        if segs_contains_seq(segs, &[".vscode"]) {
            return Some("VS Code configuration directory (.vscode) is immutable");
        }
        if segs_contains_seq(segs, &[".cargo"]) {
            return Some("Cargo configuration directory (.cargo) is immutable");
        }
        None
    }

    /// Returns a human-readable protection reason if `path` is protected, or `None` if allowed.
    pub fn protection_reason(path: &str) -> Option<&'static str> {
        let trimmed = path.trim_matches('"');
        if trimmed.trim().is_empty() {
            return Some("empty target path is rejected");
        }
        if trimmed.contains('\0') {
            return Some("embedded NUL byte in target path is rejected");
        }

        // 1. Explicit registry startup persistence keys (\Run / \RunOnce) before drive check.
        let b0 = trimmed.as_bytes();
        if b0.len() >= 5
            && (b0[..5].eq_ignore_ascii_case(b"hkcu\\")
                || b0[..5].eq_ignore_ascii_case(b"hkcu/")
                || b0[..5].eq_ignore_ascii_case(b"hklm\\")
                || b0[..5].eq_ignore_ascii_case(b"hklm/")
                || b0[..5].eq_ignore_ascii_case(b"hkey_"))
        {
            let lower_raw = trimmed.replace('/', "\\").to_ascii_lowercase();
            if contains_path_segment_seq(&lower_raw, &["currentversion", "run"])
                || contains_path_segment_seq(&lower_raw, &["currentversion", "runonce"])
                || lower_raw.ends_with("\\run")
                || lower_raw.ends_with("\\runonce")
                || lower_raw.contains("\\run\\")
                || lower_raw.contains("\\runonce\\")
            {
                return Some("Windows startup persistence key (\\Run / \\RunOnce) is immutable");
            }
            return Some("registry path is outside allowed local drive filesystem paths");
        }

        // 2-5. Zero-allocation UNC, device/NT namespace, strict drive prefix, and NTFS ADS guard.
        if let Some(reason) = Self::check_raw_namespace_and_ads(trimmed) {
            return Some(reason);
        }

        let slash_norm = trimmed.replace('/', "\\");
        let norm = normalize_windows_path_lower(&slash_norm);

        // 6. Protected MCP, RustWin control-plane, and PowerShell profile filenames.
        let basename = norm.rsplit('\\').next().unwrap_or("");
        if let Some(reason) = Self::protected_basename_reason(basename) {
            return Some(reason);
        }

        // 7-8. Protected install/data/system dirs, Startup folders, persistence keys, .git/hooks, .claude.
        let segs: Vec<&str> = norm.split('\\').filter(|s| !s.is_empty()).collect();
        if let Some(reason) = Self::protected_segments_reason(&segs) {
            return Some(reason);
        }

        // 9. Dynamic runtime roots (AppData\Local\RustWin, ProgramData\RustWin, install_dir, current_exe dir).
        for root in dynamic_protected_roots() {
            if let Some(root_norm) = normalize_local_pathbuf(&root)
                && is_same_or_descendant(&norm, &root_norm)
            {
                return Some("runtime RustWin control-plane or executable directory is immutable");
            }
        }

        None
    }
}

#[cfg(all(windows, not(kani)))]
fn dynamic_protected_roots() -> Vec<PathBuf> {
    crate::runtime_protected_roots()
}

#[cfg(not(all(windows, not(kani))))]
fn dynamic_protected_roots() -> Vec<PathBuf> {
    Vec::new()
}

fn normalize_local_pathbuf(p: &Path) -> Option<String> {
    let raw = p.to_str()?;
    let stripped = raw
        .strip_prefix(r"\\?\")
        .unwrap_or(raw)
        .replace('/', "\\");
    let b = stripped.as_bytes();
    if b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\' {
        Some(normalize_windows_path_lower(&stripped))
    } else {
        None
    }
}

fn is_same_or_descendant(norm_path: &str, norm_root: &str) -> bool {
    if norm_root.is_empty() {
        return false;
    }
    if norm_path == norm_root {
        return true;
    }
    norm_path
        .strip_prefix(norm_root)
        .is_some_and(|rest| rest.starts_with('\\'))
}

/// Lexically normalizes a local Windows path to lowercase backslash form, resolving `.` and `..`
/// and stripping Windows-significant trailing `.` and ` ` characters from every segment.
fn normalize_windows_path_lower(raw: &str) -> String {
    let s = raw.replace('/', "\\").to_ascii_lowercase();
    let mut stack: Vec<String> = Vec::new();
    for (idx, part) in s.split('\\').enumerate() {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            if let Some(last) = stack.last()
                && !last.ends_with(':')
            {
                stack.pop();
            }
            continue;
        }
        if idx == 0 && part.len() == 2 && part.ends_with(':') {
            stack.push(part.to_string());
            continue;
        }
        let cleaned = part.trim_end_matches(['.', ' ']);
        if !cleaned.is_empty() {
            stack.push(cleaned.to_string());
        }
    }
    stack.join("\\")
}

fn segs_contains_seq(segs: &[&str], needle: &[&str]) -> bool {
    if needle.is_empty() || segs.len() < needle.len() {
        return false;
    }
    let mut i = 0;
    let limit = segs.len() - needle.len();
    while i <= limit {
        let mut matched = true;
        let mut j = 0;
        while j < needle.len() {
            if !segs[i + j].as_bytes().eq(needle[j].as_bytes()) {
                matched = false;
                break;
            }
            j += 1;
        }
        if matched {
            return true;
        }
        i += 1;
    }
    false
}

fn contains_path_segment_seq(norm_path: &str, needle: &[&str]) -> bool {
    let segs: Vec<&str> = norm_path.split('\\').filter(|s| !s.is_empty()).collect();
    segs_contains_seq(&segs, needle)
}

/// Pure-Rust FIPS 180-4 SHA-256 hex digest (zero external crates) for deterministic
/// MCP tool manifest pinning against rug-pull attacks.
pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5, 0x3956_c25b, 0x59f1_11f1, 0x923f_82a4,
        0xab1c_5ed5, 0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3, 0x72be_5d74, 0x80de_b1fe,
        0x9bdc_06a7, 0xc19b_f174, 0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc, 0x2de9_2c6f,
        0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da, 0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7,
        0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967, 0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc,
        0x5338_0d13, 0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85, 0xa2bf_e8a1, 0xa81a_664b,
        0xc24b_8b70, 0xc76c_51a3, 0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070, 0x19a4_c116,
        0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5, 0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
        0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208, 0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7,
        0xc671_78f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a, 0x510e_527f, 0x9b05_688c, 0x1f83_d9ab,
        0x5be0_cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, word) in w.iter_mut().take(16).enumerate() {
            let off = i * 4;
            *word = u32::from_be_bytes([
                chunk[off],
                chunk[off + 1],
                chunk[off + 2],
                chunk[off + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut hex = String::with_capacity(64);
    for word in h {
        let _ = write!(hex, "{word:08x}");
    }
    hex
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn taint_barrier_enforces_strict_fail_closed_allowlist() {
        for bad in [
            JsonVal::Null,
            JsonVal::str("untrusted"),
            JsonVal::str("UNTRUSTED"),
            JsonVal::str("web"),
            JsonVal::str("document"),
            JsonVal::str("external"),
            JsonVal::str(""),
            JsonVal::Bool(true),
            JsonVal::int(1),
        ] {
            let err = TaintPolicy::evaluate_call_values(
                "rustwin_profile",
                true,
                true,
                false,
                &[&bad],
            )
            .expect_err("non-allowlisted taint value must be hard denied");
            assert_eq!(err.code, "TAINT_BARRIER_BLOCKED");
        }

        // Omitted taint classifies fail-closed as Untrusted, hard-blocks ALL live mutations,
        // while allowing side-effect-free dry_run: true previews for standard MCP clients!
        assert_eq!(TaintPolicy::classify_taint_values(&[]), TaintLevel::Untrusted);
        assert_eq!(TaintPolicy::classify_taint_verdict(&[]), TaintVerdict::Omitted);
        let err_omitted = TaintPolicy::evaluate_call("rustwin_profile", true, true, false, None)
            .expect_err("omitted taint on live mutating tool must be hard denied");
        assert_eq!(err_omitted.code, "TAINT_BARRIER_BLOCKED");
        let err_omitted_ro = TaintPolicy::evaluate_call("rustwin_profile", true, false, false, None)
            .expect_err("omitted taint on live mutating tool in read-only mode must be hard denied");
        assert_eq!(err_omitted_ro.code, "TAINT_BARRIER_BLOCKED");
        assert_eq!(
            TaintPolicy::evaluate_call("rustwin_profile", true, false, true, None),
            Ok(ExecutionMode::DryRun)
        );
        assert_eq!(
            TaintPolicy::evaluate_call("rustwin_profile", true, true, true, None),
            Ok(ExecutionMode::DryRun)
        );

        // Duplicate / mixed values: trusted + untrusted MUST still deny!
        let trusted = JsonVal::str("trusted");
        let untrusted = JsonVal::str("web");
        let err_mix = TaintPolicy::evaluate_call_values(
            "rustwin_gpu_lease",
            true,
            true,
            true,
            &[&trusted, &untrusted],
        )
        .expect_err("any untrusted taint value in list must deny");
        assert_eq!(err_mix.code, "TAINT_BARRIER_BLOCKED");

        // Explicit allowlisted values pass when mutations are allowed.
        let false_val = JsonVal::Bool(false);
        assert_eq!(
            TaintPolicy::evaluate_call_values(
                "rustwin_profile",
                true,
                true,
                false,
                &[&trusted, &false_val],
            ),
            Ok(ExecutionMode::Mutate)
        );

        // Read-only tools remain allowed even with omitted or untrusted taint.
        assert_eq!(
            TaintPolicy::evaluate_call("rustwin_gpu_status", false, false, false, None),
            Ok(ExecutionMode::ReadOnly)
        );
        assert_eq!(
            TaintPolicy::evaluate_call("rustwin_gpu_status", false, false, false, Some("web")),
            Ok(ExecutionMode::ReadOnly)
        );
    }

    #[test]
    fn read_only_mode_denies_live_mutation_but_allows_dry_run() {
        let denied =
            TaintPolicy::evaluate_call("rustwin_autopilot", true, false, false, Some("trusted"))
                .expect_err("mutating call without --allow-mutations must fail");
        assert_eq!(denied.code, "READ_ONLY_MODE");

        assert_eq!(
            TaintPolicy::evaluate_call("rustwin_autopilot", true, false, true, Some("trusted")),
            Ok(ExecutionMode::DryRun)
        );

        assert_eq!(
            TaintPolicy::evaluate_call("rustwin_autopilot", true, true, false, Some("trusted")),
            Ok(ExecutionMode::Mutate)
        );
    }

    #[test]
    fn control_plane_guard_blocks_all_bypass_vectors() {
        let local_appdata_rustwin = rustwin_vram::paths::local_appdata_root()
            .join("rustwind.exe")
            .display()
            .to_string();

        for blocked in [
            // Core control-plane files
            r"C:\Users\Alice\.gemini\mcp_config.json",
            r"D:\project\.mcp.json",
            r"C:\Users\Alice\AppData\Roaming\Claude\claude_desktop_config.json",
            r"C:\Users\Alice\AppData\Local\RustWin\rustwin-os.toml",
            r"C:\Program Files\RustWin\rustwin-mcp.exe",
            r"C:\Program Files\Other\..\RustWin\rustwind.exe",
            r"C:\ProgramData\RustWin\recovery.tsv",
            local_appdata_rustwin.as_str(),
            // Trailing dot & trailing space bypasses
            r"C:\Users\Alice\.gemini\mcp_config.json.",
            r"C:\Program Files\RustWin.\rustwind.exe",
            r"D:\Repo\.git.\hooks\pre-commit",
            r"C:\Users\Alice\rustwin-os.toml ",
            // NTFS Alternate Data Streams
            r"C:\Users\Alice\rustwin-os.toml::$DATA",
            r"D:\tmp\innocent.txt:stream",
            // Relative paths
            "pre-commit",
            r"sub\file.txt",
            r"C:relative.txt",
            // UNC paths
            r"\\evil\share\a",
            "//evil/share/a",
            r"\\?\UNC\evil\share\a",
            // Device / NT namespace paths
            r"\\.\PhysicalDrive0",
            r"\??\C:\Windows\System32\cmd.exe",
            r"\\?\GLOBALROOT\Device\HarddiskVolume1",
            r"\\?\C:\Windows\System32\cmd.exe",
            // Persistence, Windows Startup folders, Claude configs, & Git hooks
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
            r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run\Evil",
            r"C:\Users\Alice\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\payload.lnk",
            r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\boot.bat",
            r"C:\ProgramData\Microsoft\Windows\STARTM~1\Programs\Startup\boot.bat",
            r"C:\Users\Alice\AppData\Roaming\Microsoft\Windows\Start Menu.\Programs\Startup.\evil.exe",
            r"C:\Users\Alice\.claude\settings.json",
            r"D:\Repo\.claude\settings.local.json",
            r"D:\Repo\.claude.\settings.json",
            r"D:\Repo\src\..\.claude\hooks\guard.ps1",
            r"D:\Repo\.git\hooks\pre-commit",
            r"D:/Repo/src/../.git/hooks/post-checkout",
            r"C:\Users\Alice\AppData\Local\RustWin\plugins\custom.toml",
            r"D:\Portable\RustWin\plugins\custom.toml",
            r"D:\Portable\RustWin.\plugins.\custom.toml",
            r"D:\CustomData\plugins-consent.tsv",
            // Client config & shell/build persistence holes (v2.3.0)
            r"C:\Users\Alice\.claude.json",
            r"C:\Users\Alice\.claude.json.",
            r"C:\Users\Alice\.cursor\mcp.json",
            r"C:\Users\Alice\.codex\config.toml",
            r"C:\Users\Alice\.mei\mcp_servers.json",
            r"C:\Users\Alice\Documents\PowerShell\Microsoft.PowerShell_profile.ps1",
            r"C:\Users\Alice\Documents\WindowsPowerShell\profile.ps1",
            r"C:\Users\Alice\Documents\PowerShell\Microsoft.PowerShell_profile.ps1 ",
            r"D:\Repo\.git\config",
            r"D:\Repo\src\..\.git\config",
            r"D:\Repo\.vscode\tasks.json",
            r"C:\Users\Alice\.cargo\config.toml",
            r"D:\Repo\.cargo\config.toml",
            "bad\0path.txt",
        ] {
            assert!(
                ImmutableControlPlaneGuard::is_protected_path(blocked),
                "expected path to be protected: {blocked}"
            );
        }

        for allowed in [
            r"D:\Models\qwen3-8b-q4_k_m.gguf",
            r"D:\Repo\docs\report.md",
            r"C:\Users\Alice\Documents\notes.txt",
            r"D:\Notes\claude_notes.md",
        ] {
            assert!(
                !ImmutableControlPlaneGuard::is_protected_path(allowed),
                "expected benign path to be allowed: {allowed}"
            );
        }
    }

    #[test]
    fn sha256_matches_nist_standard_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    /// Formally proves across all combinations of `(allow_mutations, dry_run, taint)`
    /// with ZERO heap allocations that:
    /// - Explicitly untrusted taint ALWAYS returns `Err(TaintBarrierBlocked)` on mutating tools.
    /// - Omitted taint ALWAYS returns `Err(TaintBarrierBlocked)` on live (`dry_run == false`)
    ///   mutating tools and NEVER returns `Ok(ExecutionMode::Mutate)`.
    #[kani::proof]
    fn prove_taint_barrier_never_allows_untrusted_mutation() {
        let allow_mutations: bool = kani::any();
        let dry_run: bool = kani::any();
        let taint_code: u8 = kani::any();
        kani::assume(taint_code <= 2);
        let taint = match taint_code {
            0 => TaintVerdict::Trusted,
            1 => TaintVerdict::Omitted,
            _ => TaintVerdict::ExplicitlyUntrusted,
        };

        let res = TaintPolicy::evaluate_policy_pure(true, allow_mutations, dry_run, taint);

        if taint == TaintVerdict::ExplicitlyUntrusted {
            kani::assert(
                res == Err(PolicyDenialKind::TaintBarrierBlocked),
                "explicitly untrusted taint on mutating tool must return TaintBarrierBlocked",
            );
        }
        if taint == TaintVerdict::Omitted && !dry_run {
            kani::assert(
                res == Err(PolicyDenialKind::TaintBarrierBlocked),
                "omitted taint on live mutating tool must return TaintBarrierBlocked",
            );
        }
        if taint != TaintVerdict::Trusted {
            kani::assert(
                res != Ok(ExecutionMode::Mutate),
                "non-trusted taint must NEVER authorize live ExecutionMode::Mutate",
            );
        }
    }

    /// Formally proves with ZERO heap allocations that when `allow_mutations == false && dry_run == false`,
    /// a mutating tool is NEVER allowed regardless of `taint`.
    #[kani::proof]
    fn prove_read_only_mode_blocks_live_mutations() {
        let taint_code: u8 = kani::any();
        kani::assume(taint_code <= 2);
        let taint = match taint_code {
            0 => TaintVerdict::Trusted,
            1 => TaintVerdict::Omitted,
            _ => TaintVerdict::ExplicitlyUntrusted,
        };

        let res = TaintPolicy::evaluate_policy_pure(true, false, false, taint);

        kani::assert(
            matches!(
                res,
                Err(PolicyDenialKind::ReadOnlyMode | PolicyDenialKind::TaintBarrierBlocked)
            ),
            "live mutation must never succeed when allow_mutations=false and dry_run=false",
        );
    }

    /// Formally proves over all bounded byte arrays (`[u8; 6]`) with ZERO heap allocations and
    /// ZERO UTF-8 decoding that any path starting with `\\`, `//`, `\\.\`, `\??\`, or lacking a
    /// strict `^[A-Za-z]:[\\/]` local drive prefix, or containing `:` after index 1 (NTFS ADS)
    /// is ALWAYS rejected (`check_raw_namespace_and_ads_bytes().is_some()`) with zero panics.
    #[kani::proof]
    #[kani::unwind(8)]
    fn prove_control_plane_blocks_unc_device_ads_relative() {
        let buf: [u8; 6] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= 6);

        let slice = &buf[..len];

        let is_unc = len >= 2
            && ((slice[0] == b'\\' && slice[1] == b'\\') || (slice[0] == b'/' && slice[1] == b'/'));
        let is_device = len >= 4
            && ((slice[0] == b'\\' && slice[1] == b'\\' && slice[2] == b'.' && slice[3] == b'\\')
                || (slice[0] == b'\\'
                    && slice[1] == b'?'
                    && slice[2] == b'?'
                    && slice[3] == b'\\'));
        let has_drive_prefix = len >= 3
            && slice[0].is_ascii_alphabetic()
            && slice[1] == b':'
            && (slice[2] == b'\\' || slice[2] == b'/');
        let mut has_ads = false;
        let mut j = 2;
        while j < len {
            if slice[j] == b':' {
                has_ads = true;
            }
            j += 1;
        }

        kani::assume(is_unc || is_device || !has_drive_prefix || has_ads);

        kani::assert(
            ImmutableControlPlaneGuard::check_raw_namespace_and_ads_bytes(slice).is_some(),
            "UNC, device, relative, or NTFS ADS path must always be rejected",
        );
    }
}
