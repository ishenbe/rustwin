//! Frozen wire protocol `atlas/1` — Native Zero-Crate Cross-Vendor & Formal Verification Atlas
//! for RustWin OS (Doctrine Ishen 3.0 / aimathatlas.org methodology).
//!
//! Architectural guarantees (RustWin Clean Core Laws 1–7):
//! - **0 external crates** (100% pure Rust `std` + Win32 `kernel32` FFI on Windows).
//! - **Standalone Amazon Kani compatible** (`rustc --edition=2024 --crate-type=lib --cfg kani`):
//!   symbolic proofs verify `author_family != critic_family`, mechanical oracle + SHA-256 +
//!   cheat-zero gating, and family separation.
//! - **Strict RFC 8259 JSON parser** (zero-crate, bounded depth, UTF-16 surrogate pairs,
//!   duplicate-key rejection on `.atlas/entries.jsonl`, last-object extraction for critic JSON).
//! - **0 SSRF / 0 shell injection / 0 pipe deadlock / 0 orphan process trees:**
//!   loopback `TcpStream` hardcodes `Ipv4Addr::LOCALHOST` with full HTTP/1.1 `Content-Length`
//!   and `Transfer-Encoding: chunked` framing; child processes run inside Win32 Job Objects
//!   (`KILL_ON_JOB_CLOSE`) with async stdin/stdout/stderr threads and minimal clean env.
//! - **Tamper-evident length-prefixed SHA-256 chain** across ALL entry fields in
//!   `.atlas/entries.jsonl` (locked with `.atlas/.lock`, fail-closed on corruption) +
//!   atomic Win32 `MoveFileExW` export to `docs/VERIFICATION_ATLAS.md`.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fmt::{self, Write as _};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[cfg(all(windows, not(kani)))]
use std::os::windows::ffi::OsStrExt;
#[cfg(all(windows, not(kani)))]
use std::os::windows::fs::MetadataExt;
#[cfg(all(windows, not(kani)))]
use std::os::windows::io::AsRawHandle;
#[cfg(all(windows, not(kani)))]
use std::os::windows::process::CommandExt;

/// Frozen Verification Atlas wire protocol version.
pub const ATLAS_PROTOCOL: &str = "atlas/1";

#[cfg(all(windows, not(kani)))]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
#[cfg(all(windows, not(kani)))]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

const MAX_ORACLE_CAPTURE_BYTES: usize = 256 * 1024;
const MAX_LOCAL_OPENAI_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_ATLAS_JSONL_BYTES: u64 = 16 * 1024 * 1024;
const MAX_LEAN_FILE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_LEAN_SCAN_FILES: usize = 1024;
const MAX_LEAN_SCAN_DEPTH: usize = 16;
const MAX_ARTIFACT_READ_BYTES: u64 = 120_000;
const MAX_JSON_DEPTH: usize = 32;
const DEFAULT_ORACLE_TIMEOUT_SECS: u64 = 180;
const DEFAULT_AUDIT_TIMEOUT_SECS: u64 = 240;

static UNIQUE_SEQ: AtomicU64 = AtomicU64::new(1);

fn next_unique_id() -> u64 {
    UNIQUE_SEQ.fetch_add(1, Ordering::Relaxed)
}

/// Strict vendor-family identity (never conflated with subscription/account labels).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ModelFamily {
    Anthropic,
    OpenAI,
    Google,
    LocalOpenAI,
}

impl ModelFamily {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Anthropic => "anthropic",
            Self::OpenAI => "openai",
            Self::Google => "google",
            Self::LocalOpenAI => "local_openai",
        }
    }

    /// Ambiguity-rejecting, idempotent vendor-family parser.
    ///
    /// Evaluates all four vendor families independently. If a string matches MORE than one
    /// family (e.g. `"local-claude-opus"` or `"opus-gpt"`), returns `None` instead of guessing.
    pub fn parse(raw: &str) -> Option<Self> {
        let low = raw.trim().to_ascii_lowercase();
        if low.is_empty() {
            return None;
        }
        // Strip explicit compound `local_openai` / `localopenai` first so its embedded `openai`
        // substring does not falsely trigger OpenAI alongside LocalOpenAI.
        let mut is_local = false;
        let mut scrubbed = low.clone();
        if scrubbed.contains("local_openai") {
            is_local = true;
            scrubbed = scrubbed.replace("local_openai", " ");
        }
        if scrubbed.contains("localopenai") {
            is_local = true;
            scrubbed = scrubbed.replace("localopenai", " ");
        }

        let mut is_anthropic = false;
        let mut is_openai = false;
        let mut is_google = false;

        for tok in scrubbed
            .split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|t| !t.is_empty())
        {
            if matches!(
                tok,
                "local"
                    | "ollama"
                    | "qwen"
                    | "deepseek"
                    | "llama"
                    | "vllm"
                    | "mistral"
                    | "mixtral"
                    | "gemma"
                    | "phi"
                    | "lmstudio"
            ) || tok.starts_with("qwen")
                || tok.starts_with("deepseek")
                || tok.starts_with("llama")
                || tok.starts_with("mistral")
                || tok.starts_with("ollama")
            {
                is_local = true;
            }
            if matches!(tok, "anthropic" | "claude" | "opus" | "sonnet" | "haiku")
                || tok.starts_with("claude")
            {
                is_anthropic = true;
            }
            if matches!(tok, "openai" | "codex" | "gpt" | "chatgpt" | "o1" | "o3" | "o4")
                || tok.starts_with("gpt")
                || tok.starts_with("codex")
            {
                is_openai = true;
            }
            if matches!(tok, "google" | "gemini") || tok.starts_with("gemini") {
                is_google = true;
            }
        }

        let hits =
            u8::from(is_anthropic) + u8::from(is_openai) + u8::from(is_google) + u8::from(is_local);
        if hits != 1 {
            return None;
        }
        if is_local {
            Some(Self::LocalOpenAI)
        } else if is_anthropic {
            Some(Self::Anthropic)
        } else if is_openai {
            Some(Self::OpenAI)
        } else {
            Some(Self::Google)
        }
    }
}

/// Canonical 7-state Verification Atlas status taxonomy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AtlasStatus {
    Open,
    Conjectured,
    SingleFamily,
    CrossFamilyAudited,
    MechanicallyVerified,
    Refuted,
    DeadEnd,
}

impl AtlasStatus {
    pub const ALL: [Self; 7] = [
        Self::Open,
        Self::Conjectured,
        Self::SingleFamily,
        Self::CrossFamilyAudited,
        Self::MechanicallyVerified,
        Self::Refuted,
        Self::DeadEnd,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "OPEN",
            Self::Conjectured => "CONJECTURED",
            Self::SingleFamily => "SINGLE_FAMILY",
            Self::CrossFamilyAudited => "CROSS_FAMILY_AUDITED",
            Self::MechanicallyVerified => "MECHANICALLY_VERIFIED",
            Self::Refuted => "REFUTED",
            Self::DeadEnd => "DEAD_END",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "OPEN" => Some(Self::Open),
            "CONJECTURED" => Some(Self::Conjectured),
            "SINGLE_FAMILY" => Some(Self::SingleFamily),
            "CROSS_FAMILY_AUDITED" => Some(Self::CrossFamilyAudited),
            "MECHANICALLY_VERIFIED" => Some(Self::MechanicallyVerified),
            "REFUTED" => Some(Self::Refuted),
            "DEAD_END" => Some(Self::DeadEnd),
            _ => None,
        }
    }
}

/// Strict allowlisted deterministic mechanical oracle types (no arbitrary shell execution).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OracleKind {
    None,
    Lean4,
    Z3,
    PythonScript,
    Pytest,
    RustCheck,
    RustTest,
}

impl OracleKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Lean4 => "lean4",
            Self::Z3 => "z3",
            Self::PythonScript => "python-script",
            Self::Pytest => "pytest",
            Self::RustCheck => "rust-check",
            Self::RustTest => "rust-test",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "none" => Some(Self::None),
            "lean" | "lean4" => Some(Self::Lean4),
            "z3" | "sympy" => Some(Self::Z3),
            "python" | "python-script" => Some(Self::PythonScript),
            "pytest" | "hypothesis" => Some(Self::Pytest),
            "rust" | "rust-check" | "cargo-check" => Some(Self::RustCheck),
            "rust-test" | "cargo-test" => Some(Self::RustTest),
            _ => None,
        }
    }
}

/// Validates that a hex SHA-256 digest (16..=64 ASCII hex chars) is syntactically well-formed.
#[inline]
pub const fn is_valid_oracle_digest(bytes: &[u8]) -> bool {
    if bytes.len() < 16 || bytes.len() > 64 {
        return false;
    }
    let mut i = 0;
    while i < bytes.len() {
        if !bytes[i].is_ascii_hexdigit() {
            return false;
        }
        i += 1;
    }
    true
}

/// Fail-closed validation & runtime error codes for `atlas/1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AtlasError {
    InvalidInput(String),
    InvalidStatus(String),
    FamilyMismatch(String),
    AuthorFamilyRequired,
    CriticFamilyRequired,
    SameVendorForbidden { family: ModelFamily },
    MechanicalOracleRequired,
    CheatDetected(usize),
    ProtectedPath(String),
    SymlinkBlocked(String),
    Io(String),
}

impl AtlasError {
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidInput(_) => "INVALID_INPUT",
            Self::InvalidStatus(_) => "INVALID_STATUS",
            Self::FamilyMismatch(_) => "FAMILY_MISMATCH",
            Self::AuthorFamilyRequired => "AUTHOR_FAMILY_REQUIRED",
            Self::CriticFamilyRequired => "CROSS_FAMILY_REQUIRED",
            Self::SameVendorForbidden { .. } => "SAME_VENDOR_FORBIDDEN",
            Self::MechanicalOracleRequired => "MECHANICAL_ORACLE_REQUIRED",
            Self::CheatDetected(_) => "CHEAT_DETECTED",
            Self::ProtectedPath(_) => "PROTECTED_PATH",
            Self::SymlinkBlocked(_) => "SYMLINK_BLOCKED",
            Self::Io(_) => "IO_ERROR",
        }
    }
}

impl fmt::Display for AtlasError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(m) => write!(f, "INVALID_INPUT: {m}"),
            Self::InvalidStatus(s) => write!(f, "INVALID_STATUS: unsupported status '{s}'"),
            Self::FamilyMismatch(m) => write!(f, "FAMILY_MISMATCH: {m}"),
            Self::AuthorFamilyRequired => {
                write!(f, "AUTHOR_FAMILY_REQUIRED: audited status requires known author family")
            }
            Self::CriticFamilyRequired => {
                write!(f, "CROSS_FAMILY_REQUIRED: audited status requires known critic family")
            }
            Self::SameVendorForbidden { family } => write!(
                f,
                "SAME_VENDOR_FORBIDDEN: family '{}' cannot audit or judge itself",
                family.as_str()
            ),
            Self::MechanicalOracleRequired => write!(
                f,
                "MECHANICAL_ORACLE_REQUIRED: MECHANICALLY_VERIFIED requires concrete oracle_kind != none, oracle_passed=true, and valid oracle_sha256"
            ),
            Self::CheatDetected(n) => {
                write!(f, "CHEAT_DETECTED: {n} proof/oracle shortcut flag(s) detected")
            }
            Self::ProtectedPath(p) => write!(f, "PROTECTED_PATH: operation denied for '{p}'"),
            Self::SymlinkBlocked(p) => write!(f, "SYMLINK_BLOCKED: reparse point/symlink denied at '{p}'"),
            Self::Io(m) => write!(f, "IO_ERROR: {m}"),
        }
    }
}

/// Core constitutional state-machine validator verified symbolically by Amazon Kani.
///
/// Invariants:
/// 1. `CrossFamilyAudited` and `MechanicallyVerified` REQUIRE known `author_family` AND
///    known `critic_family` AND `author_family != critic_family`.
/// 2. `MechanicallyVerified` ADDITIONALLY REQUIRES `oracle_kind != OracleKind::None`,
///    `oracle_passed == Some(true)`, `oracle_sha256_valid == true`, and `cheat_count == 0`.
#[inline]
pub const fn validate_transition(
    status: AtlasStatus,
    author_family: Option<ModelFamily>,
    critic_family: Option<ModelFamily>,
    oracle_kind: OracleKind,
    oracle_passed: Option<bool>,
    oracle_sha256_valid: bool,
    cheat_count: usize,
) -> Result<(), AtlasError> {
    if matches!(
        status,
        AtlasStatus::CrossFamilyAudited | AtlasStatus::MechanicallyVerified
    ) {
        let Some(af) = author_family else {
            return Err(AtlasError::AuthorFamilyRequired);
        };
        let Some(cf) = critic_family else {
            return Err(AtlasError::CriticFamilyRequired);
        };
        if matches!(
            (af, cf),
            (ModelFamily::Anthropic, ModelFamily::Anthropic)
                | (ModelFamily::OpenAI, ModelFamily::OpenAI)
                | (ModelFamily::Google, ModelFamily::Google)
                | (ModelFamily::LocalOpenAI, ModelFamily::LocalOpenAI)
        ) {
            return Err(AtlasError::SameVendorForbidden { family: af });
        }
    }
    if matches!(status, AtlasStatus::MechanicallyVerified) {
        if cheat_count > 0 {
            return Err(AtlasError::CheatDetected(cheat_count));
        }
        if matches!(oracle_kind, OracleKind::None)
            || !matches!(oracle_passed, Some(true))
            || !oracle_sha256_valid
        {
            return Err(AtlasError::MechanicalOracleRequired);
        }
    }
    Ok(())
}

/// Configured lane metadata for cross-vendor CLI & loopback orchestration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaneInfo {
    pub id: String,
    pub family: ModelFamily,
    pub provider: String, // "claude" | "codex" | "agy" | "local_openai"
    pub model: String,
    pub effort: String,
    pub config_dir: Option<PathBuf>,
}

struct BuiltinLane {
    id: &'static str,
    family: ModelFamily,
    provider: &'static str,
    model: &'static str,
    effort: &'static str,
}

/// Clean Core public built-in lanes (zero personal account aliases or internal codenames).
/// Users can extend lanes locally via `%LOCALAPPDATA%\RustWin\atlas_lanes.toml` or `RUSTWIN_ATLAS_LANES`.
const BUILTIN_LANES: &[BuiltinLane] = &[
    BuiltinLane { id: "claude-opus", family: ModelFamily::Anthropic, provider: "claude", model: "claude-opus-4-1", effort: "high" },
    BuiltinLane { id: "claude-sonnet", family: ModelFamily::Anthropic, provider: "claude", model: "claude-sonnet-4-5", effort: "medium" },
    BuiltinLane { id: "claude-haiku", family: ModelFamily::Anthropic, provider: "claude", model: "claude-haiku-4-5", effort: "medium" },
    BuiltinLane { id: "codex", family: ModelFamily::OpenAI, provider: "codex", model: "gpt-5", effort: "high" },
    BuiltinLane { id: "gpt-5", family: ModelFamily::OpenAI, provider: "codex", model: "gpt-5", effort: "high" },
    BuiltinLane { id: "o3", family: ModelFamily::OpenAI, provider: "codex", model: "o3", effort: "high" },
    BuiltinLane { id: "gemini-pro", family: ModelFamily::Google, provider: "agy", model: "gemini-2.5-pro", effort: "high" },
    BuiltinLane { id: "gemini-flash", family: ModelFamily::Google, provider: "agy", model: "gemini-2.5-flash", effort: "medium" },
    BuiltinLane { id: "local-qwen", family: ModelFamily::LocalOpenAI, provider: "local_openai", model: "qwen2.5-coder:32b", effort: "high" },
    BuiltinLane { id: "qwen", family: ModelFamily::LocalOpenAI, provider: "local_openai", model: "qwen2.5-coder:32b", effort: "high" },
    BuiltinLane { id: "local-deepseek", family: ModelFamily::LocalOpenAI, provider: "local_openai", model: "deepseek-r1:14b", effort: "high" },
    BuiltinLane { id: "deepseek", family: ModelFamily::LocalOpenAI, provider: "local_openai", model: "deepseek-r1:14b", effort: "high" },
];

fn user_lanes_config_path() -> Option<PathBuf> {
    if let Ok(explicit) = env::var("RUSTWIN_ATLAS_LANES") {
        let t = explicit.trim();
        if !t.is_empty() {
            return Some(PathBuf::from(t));
        }
    }
    if let Ok(la) = env::var("LOCALAPPDATA") {
        let p = PathBuf::from(la).join("RustWin").join("atlas_lanes.toml");
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

fn load_user_lanes() -> Vec<LaneInfo> {
    let Some(path) = user_lanes_config_path() else {
        return Vec::new();
    };
    let Ok(meta) = fs::symlink_metadata(&path) else {
        return Vec::new();
    };
    if has_reparse_attribute(&meta) || !meta.is_file() || meta.len() > 64 * 1024 {
        return Vec::new();
    }
    let Ok(raw) = fs::read_to_string(&path) else {
        return Vec::new();
    };
    parse_user_lanes_toml(&raw)
}

fn parse_user_lanes_toml(raw: &str) -> Vec<LaneInfo> {
    let mut lanes = Vec::new();
    let mut cur_id = String::new();
    let mut cur_family = String::new();
    let mut cur_provider = String::new();
    let mut cur_model = String::new();
    let mut cur_effort = String::from("high");
    let mut cur_config_dir = String::new();
    let mut in_block = false;

    let flush = |lanes: &mut Vec<LaneInfo>,
                 in_block: bool,
                 id: &mut String,
                 fam: &mut String,
                 prov: &mut String,
                 model: &mut String,
                 effort: &mut String,
                 cfg_dir: &mut String| {
        if !in_block {
            return;
        }
        let id_clean = id.trim().to_ascii_lowercase();
        let prov_clean = prov.trim().to_ascii_lowercase();
        if !id_clean.is_empty()
            && !model.trim().is_empty()
            && matches!(prov_clean.as_str(), "claude" | "codex" | "agy" | "local_openai")
            && let Some(family) = ModelFamily::parse(fam)
        {
            let config_dir = if cfg_dir.trim().is_empty() {
                None
            } else {
                Some(PathBuf::from(cfg_dir.trim()))
            };
            lanes.push(LaneInfo {
                id: id_clean,
                family,
                provider: prov_clean,
                model: model.trim().to_string(),
                effort: if effort.trim().is_empty() {
                    "high".to_string()
                } else {
                    effort.trim().to_string()
                },
                config_dir,
            });
        }
        id.clear();
        fam.clear();
        prov.clear();
        model.clear();
        *effort = String::from("high");
        cfg_dir.clear();
    };

    for line in raw.lines() {
        let stripped = strip_toml_comment(line).trim();
        if stripped.is_empty() {
            continue;
        }
        if stripped == "[[lane]]" {
            flush(
                &mut lanes,
                in_block,
                &mut cur_id,
                &mut cur_family,
                &mut cur_provider,
                &mut cur_model,
                &mut cur_effort,
                &mut cur_config_dir,
            );
            in_block = true;
            continue;
        }
        if !in_block {
            continue;
        }
        if let Some((k, v)) = stripped.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().trim_matches('"').trim_matches('\'').trim();
            match key.as_str() {
                "id" => cur_id = val.to_string(),
                "family" => cur_family = val.to_string(),
                "provider" => cur_provider = val.to_string(),
                "model" => cur_model = val.to_string(),
                "effort" => cur_effort = val.to_string(),
                "config_dir" => cur_config_dir = val.to_string(),
                _ => {}
            }
        }
    }
    flush(
        &mut lanes,
        in_block,
        &mut cur_id,
        &mut cur_family,
        &mut cur_provider,
        &mut cur_model,
        &mut cur_effort,
        &mut cur_config_dir,
    );
    lanes
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_dq = false;
    let mut in_sq = false;
    let mut esc = false;
    for (idx, ch) in line.char_indices() {
        if in_dq {
            if esc {
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                in_dq = false;
            }
        } else if in_sq {
            if ch == '\'' {
                in_sq = false;
            }
        } else {
            match ch {
                '"' => in_dq = true,
                '\'' => in_sq = true,
                '#' => return &line[..idx],
                _ => {}
            }
        }
    }
    line
}

pub fn find_lane_info(raw: &str) -> Option<LaneInfo> {
    let key = raw.trim().to_ascii_lowercase();
    if key.is_empty() {
        return None;
    }
    // User-configured workstation lanes take precedence over built-ins.
    for lane in load_user_lanes() {
        if lane.id == key {
            return Some(lane);
        }
    }
    BUILTIN_LANES.iter().find(|l| l.id == key).map(|b| LaneInfo {
        id: b.id.to_string(),
        family: b.family,
        provider: b.provider.to_string(),
        model: b.model.to_string(),
        effort: b.effort.to_string(),
        config_dir: None,
    })
}

/// Authoritatively resolves vendor family from lane identity + optional explicit family.
///
/// Fail-closed rules:
/// - Never trusts a bare `explicit_family` when `lane_id` is empty or unrecognized.
/// - Rejects ambiguous lane strings (e.g. `"local-claude-opus"`).
/// - Rejects any explicit family contradicting the authoritative lane family (`FAMILY_MISMATCH`).
pub fn resolve_family_checked(
    explicit_family: &str,
    lane_id: &str,
) -> Result<Option<ModelFamily>, AtlasError> {
    let trimmed_lane = lane_id.trim();
    let trimmed_exp = explicit_family.trim();
    let explicit_parsed = if trimmed_exp.is_empty() {
        None
    } else {
        match ModelFamily::parse(trimmed_exp) {
            Some(f) => Some(f),
            None => {
                return Err(AtlasError::FamilyMismatch(format!(
                    "unknown or ambiguous explicit family '{trimmed_exp}' (expected anthropic|openai|google|local_openai)"
                )));
            }
        }
    };

    if trimmed_lane.is_empty() {
        if explicit_parsed.is_some() {
            return Err(AtlasError::FamilyMismatch(
                "lane_id is required when explicit_family is provided (cannot self-declare family without lane identity)".into(),
            ));
        }
        return Ok(None);
    }

    let resolved = if let Some(info) = find_lane_info(trimmed_lane) {
        info.family
    } else if let Some(parsed) = ModelFamily::parse(trimmed_lane) {
        parsed
    } else {
        return Err(AtlasError::FamilyMismatch(format!(
            "unrecognized or ambiguous lane '{trimmed_lane}' (register in atlas_lanes.toml or use canonical vendor lane)"
        )));
    };

    if let Some(ef) = explicit_parsed
        && ef != resolved
    {
        return Err(AtlasError::FamilyMismatch(format!(
            "lane '{trimmed_lane}' belongs to '{}', cannot spoof '{}'",
            resolved.as_str(),
            ef.as_str()
        )));
    }
    Ok(Some(resolved))
}

/// Checks whether two model/lane strings belong to strictly distinct vendor families.
pub fn check_cross_family_lanes(
    author_lane: &str,
    critic_lane: &str,
) -> Result<(ModelFamily, ModelFamily), AtlasError> {
    let af = resolve_family_checked("", author_lane)?.ok_or(AtlasError::AuthorFamilyRequired)?;
    let cf = resolve_family_checked("", critic_lane)?.ok_or(AtlasError::CriticFamilyRequired)?;
    validate_transition(
        AtlasStatus::CrossFamilyAudited,
        Some(af),
        Some(cf),
        OracleKind::None,
        None,
        false,
        0,
    )?;
    Ok((af, cf))
}

// =========================================================================
// Self-Contained FIPS 180-4 SHA-256 (0 external crates, Kani-standalone)
// =========================================================================

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub fn sha256_hex_local(data: &[u8]) -> String {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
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
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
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
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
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
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for word in h {
        for byte in word.to_be_bytes() {
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        }
    }
    out
}

fn json_esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

// =========================================================================
// Strict Zero-Crate RFC 8259 JSON Parser (Kani-standalone, duplicate-key safe)
// =========================================================================

#[derive(Debug, Clone, PartialEq)]
enum MiniJson {
    Null,
    Bool(bool),
    Uint(u64),
    Int(i64),
    Float(f64),
    Str(String),
    Arr(Vec<MiniJson>),
    Obj(Vec<(String, MiniJson)>),
}

impl MiniJson {
    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Uint(n) => Some(*n),
            Self::Int(n) if *n >= 0 => Some(*n as u64),
            _ => None,
        }
    }

    fn as_arr(&self) -> Option<&[MiniJson]> {
        match self {
            Self::Arr(a) => Some(a.as_slice()),
            _ => None,
        }
    }

    fn get(&self, key: &str) -> Option<&MiniJson> {
        match self {
            Self::Obj(pairs) => pairs.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    reject_dup_keys: bool,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str, reject_dup_keys: bool) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
            reject_dup_keys,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_root(&mut self) -> Result<MiniJson, String> {
        self.skip_ws();
        let val = self.parse_value(0)?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(format!("trailing bytes at offset {}", self.pos));
        }
        Ok(val)
    }

    fn parse_value(&mut self, depth: usize) -> Result<MiniJson, String> {
        if depth > MAX_JSON_DEPTH {
            return Err("JSON nesting depth exceeded".into());
        }
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(depth + 1),
            Some(b'[') => self.parse_array(depth + 1),
            Some(b'"') => self.parse_string().map(MiniJson::Str),
            Some(b't') => self.parse_literal(b"true", MiniJson::Bool(true)),
            Some(b'f') => self.parse_literal(b"false", MiniJson::Bool(false)),
            Some(b'n') => self.parse_literal(b"null", MiniJson::Null),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            Some(c) => Err(format!("unexpected byte 0x{c:02x} at offset {}", self.pos)),
            None => Err("unexpected EOF".into()),
        }
    }

    fn parse_literal(&mut self, lit: &[u8], val: MiniJson) -> Result<MiniJson, String> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(format!("invalid literal at offset {}", self.pos))
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        if self.pos + 4 > self.bytes.len() {
            return Err("truncated \\uXXXX escape".into());
        }
        let s = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| "invalid UTF-8 in \\uXXXX".to_string())?;
        let val = u16::from_str_radix(s, 16)
            .map_err(|_| format!("invalid hex escape '\\u{s}'"))?;
        self.pos += 4;
        Ok(val)
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err(format!("expected '\"' at offset {}", self.pos));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b < 0x20 {
                return Err(format!("unescaped control byte 0x{b:02x}"));
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = *self
                    .bytes
                    .get(self.pos)
                    .ok_or_else(|| "truncated escape".to_string())?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let u1 = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&u1) {
                            if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                return Err("unpaired high UTF-16 surrogate".into());
                            }
                            self.pos += 2;
                            let u2 = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&u2) {
                                return Err("invalid low UTF-16 surrogate".into());
                            }
                            let cp = 0x10000
                                + ((u32::from(u1 - 0xD800)) << 10)
                                + u32::from(u2 - 0xDC00);
                            let ch = char::from_u32(cp)
                                .ok_or_else(|| "invalid Unicode scalar".to_string())?;
                            out.push(ch);
                        } else if (0xDC00..=0xDFFF).contains(&u1) {
                            return Err("unexpected low UTF-16 surrogate".into());
                        } else {
                            let ch = char::from_u32(u32::from(u1))
                                .ok_or_else(|| "invalid Unicode scalar".to_string())?;
                            out.push(ch);
                        }
                    }
                    other => return Err(format!("invalid escape '\\{}'", other as char)),
                }
            } else {
                let rest = std::str::from_utf8(&self.bytes[self.pos..])
                    .map_err(|_| "invalid UTF-8 in string".to_string())?;
                let ch = rest.chars().next().ok_or_else(|| "EOF in string".to_string())?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err("unterminated string".into())
    }

    fn parse_number(&mut self) -> Result<MiniJson, String> {
        let start = self.pos;
        let neg = if self.peek() == Some(b'-') {
            self.pos += 1;
            true
        } else {
            false
        };
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(format!("invalid number at offset {start}")),
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(format!("invalid fraction at offset {}", self.pos));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(format!("invalid exponent at offset {}", self.pos));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid UTF-8 number".to_string())?;
        if is_float {
            let f = s.parse::<f64>().map_err(|_| format!("bad float '{s}'"))?;
            Ok(MiniJson::Float(f))
        } else if !neg {
            if let Ok(u) = s.parse::<u64>() {
                Ok(MiniJson::Uint(u))
            } else {
                let f = s.parse::<f64>().map_err(|_| format!("bad number '{s}'"))?;
                Ok(MiniJson::Float(f))
            }
        } else if let Ok(i) = s.parse::<i64>() {
            Ok(MiniJson::Int(i))
        } else {
            let f = s.parse::<f64>().map_err(|_| format!("bad number '{s}'"))?;
            Ok(MiniJson::Float(f))
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<MiniJson, String> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(MiniJson::Arr(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(MiniJson::Arr(items));
                }
                _ => return Err(format!("expected ',' or ']' at offset {}", self.pos)),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<MiniJson, String> {
        self.pos += 1; // '{'
        let mut pairs: Vec<(String, MiniJson)> = Vec::new();
        let mut seen: BTreeSet<String> = BTreeSet::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(MiniJson::Obj(pairs));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            if self.reject_dup_keys && !seen.insert(key.clone()) {
                return Err(format!("duplicate JSON key '{key}'"));
            }
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!("expected ':' after key '{key}'"));
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            pairs.push((key, val));
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(MiniJson::Obj(pairs));
                }
                _ => return Err(format!("expected ',' or '}}' at offset {}", self.pos)),
            }
        }
    }
}

fn parse_json_strict(input: &str, reject_dup_keys: bool) -> Result<MiniJson, String> {
    JsonParser::new(input, reject_dup_keys).parse_root()
}

/// Extracts the LAST valid top-level JSON object containing `"verdict"` from critic text,
/// preventing quoted author snippets earlier in prose from flipping the critic's verdict.
fn extract_critic_verdict_json(raw: &str) -> Option<MiniJson> {
    if let Ok(v) = parse_json_strict(raw.trim(), false)
        && matches!(v, MiniJson::Obj(_))
    {
        return Some(v);
    }
    let bytes = raw.as_bytes();
    let mut candidates: Vec<&str> = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'{' {
            let start = i;
            let mut depth = 0usize;
            let mut in_str = false;
            let mut esc = false;
            let mut closed = false;
            while i < bytes.len() {
                let b = bytes[i];
                if in_str {
                    if esc {
                        esc = false;
                    } else if b == b'\\' {
                        esc = true;
                    } else if b == b'"' {
                        in_str = false;
                    }
                } else {
                    match b {
                        b'"' => in_str = true,
                        b'{' => depth += 1,
                        b'}' => {
                            depth = depth.saturating_sub(1);
                            if depth == 0 {
                                candidates.push(&raw[start..=i]);
                                i += 1;
                                closed = true;
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                i += 1;
            }
            if !closed {
                i = start + 1;
            }
        } else {
            i += 1;
        }
    }

    let mut last_obj: Option<MiniJson> = None;
    for cand in candidates.into_iter().rev() {
        if let Ok(v) = parse_json_strict(cand, false)
            && matches!(v, MiniJson::Obj(_))
        {
            if v.get("verdict").is_some() {
                return Some(v);
            }
            if last_obj.is_none() {
                last_obj = Some(v);
            }
        }
    }
    last_obj
}

// =========================================================================
// Lean 4 Comment/String-Aware Stripper & Fail-Closed Anti-Cheat Scanner
// =========================================================================

/// Strips Lean 4 line comments (`-- ...`) and arbitrarily nested block comments (`/- /- ... -/ -/`)
/// while properly tracking standard strings (`"..."`), raw strings (`r#*"..."#*`), interpolated
/// strings (`s!"...{code}..."` / `m!"...{code}..."`, preserving code inside `{...}` for cheat
/// scanning), and character literals so no string literal can blind the scanner.
/// Returns `(stripped_code, had_unclosed_delimiter)`.
pub fn strip_lean_comments(raw: &str) -> (String, bool) {
    let bytes = raw.as_bytes();
    let n = bytes.len();
    let mut out = Vec::with_capacity(n);
    let mut i = 0usize;
    let mut depth = 0usize;
    let mut in_string = false;
    let mut interp_string = false;
    let mut interp_brace_depth: usize = 0;

    while i < n {
        if in_string && interp_brace_depth == 0 {
            if bytes[i] == b'\\' && i + 1 < n {
                if bytes[i + 1] == b'\n' {
                    out.push(b'\n');
                } else {
                    out.push(b' ');
                }
                i += 2;
                continue;
            }
            if interp_string && bytes[i] == b'{' {
                interp_brace_depth = 1;
                out.push(b'{');
                i += 1;
                continue;
            }
            if bytes[i] == b'"' {
                in_string = false;
                interp_string = false;
                out.push(b'"');
                i += 1;
                continue;
            }
            if bytes[i] == b'\n' {
                out.push(b'\n');
            } else {
                out.push(b' ');
            }
            i += 1;
            continue;
        }

        // Inside `{ ... }` of an interpolated string (`s!"..."` / `m!"..."`):
        // preserve Lean code verbatim while tracking nested braces so we return to the string at `}`.
        if in_string && interp_brace_depth > 0 {
            if depth == 0 && bytes[i] == b'{' {
                interp_brace_depth += 1;
                out.push(b'{');
                i += 1;
                continue;
            }
            if depth == 0 && bytes[i] == b'}' {
                interp_brace_depth -= 1;
                out.push(b'}');
                i += 1;
                continue;
            }
        }

        // Lean 4 raw string literal: `r#*"..."#*` (not preceded by identifier character).
        if depth == 0 && bytes[i] == b'r' {
            let prev_is_ident = i > 0
                && (bytes[i - 1].is_ascii_alphanumeric()
                    || bytes[i - 1] == b'_'
                    || bytes[i - 1] == b'\'');
            if !prev_is_ident {
                let mut j = i + 1;
                while j < n && bytes[j] == b'#' {
                    j += 1;
                }
                if j > i + 1 && j < n && bytes[j] == b'"' {
                    let hashes = j - (i + 1);
                    out.push(b'"');
                    i = j + 1;
                    let mut closed = false;
                    while i < n {
                        if bytes[i] == b'"'
                            && i + hashes < n
                            && bytes[i + 1..=i + hashes].iter().all(|&b| b == b'#')
                        {
                            out.push(b'"');
                            i += 1 + hashes;
                            closed = true;
                            break;
                        }
                        if bytes[i] == b'\n' {
                            out.push(b'\n');
                        } else {
                            out.push(b' ');
                        }
                        i += 1;
                    }
                    if !closed {
                        return (String::from_utf8_lossy(&out).into_owned(), true);
                    }
                    continue;
                }
            }
        }

        if depth == 0 && bytes[i] == b'"' && (!in_string || interp_brace_depth > 0) {
            if !in_string {
                // Detect Lean interpolated string prefix (`s!"`, `m!"`) before `"`.
                let is_interp = i >= 2
                    && bytes[i - 1] == b'!'
                    && matches!(bytes[i - 2], b's' | b'm')
                    && (i == 2
                        || !(bytes[i - 3].is_ascii_alphanumeric() || bytes[i - 3] == b'_'));
                in_string = true;
                interp_string = is_interp;
                out.push(b'"');
                i += 1;
                continue;
            }
            // Nested plain string literal inside `{ ... }` interpolation: skip safely.
            out.push(b'"');
            i += 1;
            while i < n {
                if bytes[i] == b'\\' && i + 1 < n {
                    if bytes[i + 1] == b'\n' {
                        out.push(b'\n');
                    } else {
                        out.push(b' ');
                    }
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    out.push(b'"');
                    i += 1;
                    break;
                }
                if bytes[i] == b'\n' {
                    out.push(b'\n');
                } else {
                    out.push(b' ');
                }
                i += 1;
            }
            continue;
        }

        // Handle Lean char literals ('x' or '\n') without misparsing identifier primes like `h'`.
        if depth == 0 && bytes[i] == b'\'' {
            let prev_is_ident = i > 0
                && (bytes[i - 1].is_ascii_alphanumeric()
                    || bytes[i - 1] == b'_'
                    || bytes[i - 1] == b'\'');
            if !prev_is_ident {
                if i + 3 < n && bytes[i + 1] == b'\\' && bytes[i + 3] == b'\'' {
                    out.extend_from_slice(b"    ");
                    i += 4;
                    continue;
                }
                if i + 2 < n && bytes[i + 1] != b'\n' && bytes[i + 1] != b'\\' && bytes[i + 2] == b'\'' {
                    out.extend_from_slice(b"   ");
                    i += 3;
                    continue;
                }
            }
        }

        if depth == 0 && i + 1 < n && bytes[i] == b'-' && bytes[i + 1] == b'-' {
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'-' {
            depth += 1;
            i += 2;
            continue;
        }
        if depth > 0 && i + 1 < n && bytes[i] == b'-' && bytes[i + 1] == b'/' {
            depth -= 1;
            i += 2;
            continue;
        }

        if depth == 0 {
            out.push(bytes[i]);
        } else if bytes[i] == b'\n' {
            out.push(b'\n');
        }
        i += 1;
    }
    (String::from_utf8_lossy(&out).into_owned(), depth > 0 || in_string)
}

/// Scans Lean 4 source text for formal-proof shortcuts (`sorry`, `admit`, `sorryAx`,
/// custom `axiom`/`axiomDecl`/`addDecl`, `native_decide`/`ofReduceBool`/`ofReduceNat`/
/// `trustCompiler`, `unsafe`, `implemented_by`, `extern`, `lcProof`, `csimp`).
pub fn scan_lean_cheats_str(file_label: &str, raw: &str) -> Vec<String> {
    let (stripped, unclosed) = strip_lean_comments(raw);
    let mut findings = Vec::new();
    if unclosed {
        findings.push(format!("LEAN_UNCLOSED_COMMENT:{file_label}"));
    }
    for (idx, line) in stripped.lines().enumerate() {
        let line_no = idx + 1;
        for tok in line
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .filter(|w| !w.is_empty())
        {
            match tok {
                "sorry" | "admit" | "sorryAx" => {
                    findings.push(format!("LEAN_SORRY:{file_label}:{line_no}:{tok}"));
                }
                "axiom" | "axiomDecl" | "addDecl" => {
                    findings.push(format!("LEAN_CUSTOM_AXIOM:{file_label}:{line_no}:{tok}"));
                }
                "implemented_by"
                | "unsafe"
                | "extern"
                | "native_decide"
                | "ofReduceBool"
                | "ofReduceNat"
                | "trustCompiler"
                | "lcProof"
                | "csimp" => {
                    findings.push(format!("LEAN_BYPASS:{file_label}:{line_no}:{tok}"));
                }
                _ => {}
            }
        }
    }
    findings
}

fn collect_lean_files_rec(
    dir: &Path,
    out: &mut Vec<PathBuf>,
    flags: &mut Vec<String>,
    depth: usize,
) {
    if depth > MAX_LEAN_SCAN_DEPTH {
        flags.push(format!("LEAN_SCAN_TRUNCATED:depth>{MAX_LEAN_SCAN_DEPTH}"));
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        flags.push(format!("LEAN_UNREADABLE_DIR:{}", dir.display()));
        return;
    };
    let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    entries.sort();
    for p in entries {
        if out.len() >= MAX_LEAN_SCAN_FILES {
            flags.push(format!("LEAN_SCAN_TRUNCATED:files>{MAX_LEAN_SCAN_FILES}"));
            return;
        }
        let Ok(meta) = fs::symlink_metadata(&p) else {
            flags.push(format!("LEAN_UNREADABLE_PATH:{}", p.display()));
            continue;
        };
        if has_reparse_attribute(&meta) {
            flags.push(format!("LEAN_SYMLINK_BLOCKED:{}", p.display()));
            continue;
        }
        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if meta.is_dir() {
            if matches!(name, ".lake" | "lake-packages" | ".git" | "target" | "node_modules") {
                continue;
            }
            collect_lean_files_rec(&p, out, flags, depth + 1);
        } else if meta.is_file()
            && p.extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("lean"))
        {
            out.push(p);
        }
    }
}

fn resolve_local_lean_imports(
    file_path: &Path,
    stripped_src: &str,
    search_roots: &[PathBuf],
    queue: &mut Vec<PathBuf>,
    visited: &mut BTreeSet<PathBuf>,
    flags: &mut Vec<String>,
) {
    for line in stripped_src.lines() {
        let mut words = line.split_whitespace();
        let Some(first) = words.next() else {
            continue;
        };
        let rest_iter: Vec<&str> = match first {
            "import" => words.collect(),
            "public" | "private" => {
                if words.next() == Some("import") {
                    words.collect()
                } else {
                    continue;
                }
            }
            _ => continue,
        };
        for mod_name in rest_iter {
            if mod_name.is_empty()
                || !mod_name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.'))
            {
                continue;
            }
            let rel_parts: Vec<&str> = mod_name.split('.').collect();
            let mut roots: Vec<PathBuf> = search_roots.to_vec();
            if let Some(parent) = file_path.parent() {
                roots.push(parent.to_path_buf());
            }
            for root in roots {
                let mut cur = root;
                let mut symlink_hit = false;
                let mut missing = false;
                for (idx, seg) in rel_parts.iter().enumerate() {
                    if idx + 1 == rel_parts.len() {
                        cur.push(format!("{seg}.lean"));
                    } else {
                        cur.push(seg);
                    }
                    match fs::symlink_metadata(&cur) {
                        Ok(m) if has_reparse_attribute(&m) => {
                            flags.push(format!("LEAN_SYMLINK_BLOCKED:{}", cur.display()));
                            symlink_hit = true;
                            break;
                        }
                        Ok(_) => {}
                        Err(_) => {
                            missing = true;
                            break;
                        }
                    }
                }
                if !symlink_hit && !missing && cur.is_file() && visited.insert(cur.clone()) {
                    queue.push(cur);
                }
            }
        }
    }
}

/// Fail-closed scan of a Lean file (including recursively resolved local `import` modules)
/// or Lake project root (`lakefile.toml`/`lakefile.lean` -> scans parent directory).
pub fn scan_lean_cheats_path(path: &Path) -> Vec<String> {
    scan_lean_cheats_with_root(path, path.parent())
}

pub fn scan_lean_cheats_with_root(path: &Path, project_root: Option<&Path>) -> Vec<String> {
    let mut out = Vec::new();
    let Ok(meta) = fs::symlink_metadata(path) else {
        out.push(format!("LEAN_UNREADABLE_PATH:{}", path.display()));
        return out;
    };
    if has_reparse_attribute(&meta) {
        out.push(format!("LEAN_SYMLINK_BLOCKED:{}", path.display()));
        return out;
    }

    let is_lakefile = meta.is_file()
        && path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("lakefile.toml") || n.eq_ignore_ascii_case("lakefile.lean"));

    let mut queue = Vec::new();
    let mut visited = BTreeSet::new();
    if is_lakefile {
        let dir = path.parent().unwrap_or(path);
        collect_lean_files_rec(dir, &mut queue, &mut out, 0);
        for p in &queue {
            visited.insert(p.clone());
        }
    } else if meta.is_dir() {
        collect_lean_files_rec(path, &mut queue, &mut out, 0);
        for p in &queue {
            visited.insert(p.clone());
        }
    } else if meta.is_file() {
        visited.insert(path.to_path_buf());
        queue.push(path.to_path_buf());
    }

    let mut search_roots = Vec::new();
    if let Some(r) = project_root {
        search_roots.push(r.to_path_buf());
    }
    if let Some(p) = path.parent() {
        search_roots.push(p.to_path_buf());
    }

    let mut idx = 0usize;
    while idx < queue.len() {
        if idx >= MAX_LEAN_SCAN_FILES {
            out.push(format!("LEAN_SCAN_TRUNCATED:imports>{MAX_LEAN_SCAN_FILES}"));
            break;
        }
        let f = queue[idx].clone();
        idx += 1;
        let Ok(fmeta) = fs::symlink_metadata(&f) else {
            out.push(format!("LEAN_UNREADABLE_FILE:{}", f.display()));
            continue;
        };
        if has_reparse_attribute(&fmeta) {
            out.push(format!("LEAN_SYMLINK_BLOCKED:{}", f.display()));
            continue;
        }
        if fmeta.len() > MAX_LEAN_FILE_BYTES {
            out.push(format!("LEAN_FILE_TOO_LARGE:{}", f.display()));
            continue;
        }
        match fs::read_to_string(&f) {
            Ok(text) => {
                let label = f
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("proof.lean");
                let (stripped, _) = strip_lean_comments(&text);
                resolve_local_lean_imports(
                    &f,
                    &stripped,
                    &search_roots,
                    &mut queue,
                    &mut visited,
                    &mut out,
                );
                out.extend(scan_lean_cheats_str(label, &text));
            }
            Err(_) => {
                out.push(format!("LEAN_UNREADABLE_FILE:{}", f.display()));
            }
        }
    }
    out
}

// =========================================================================
// Path, Reparse-Point, and Protected Control-Plane Validation
// =========================================================================

fn has_reparse_attribute(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(all(windows, not(kani)))]
    {
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    false
}

pub fn is_protected_control_plane_root(path: &Path) -> bool {
    let raw = path.to_string_lossy().replace('/', "\\");
    let stripped = raw
        .strip_prefix(r"\\?\")
        .or_else(|| raw.strip_prefix(r"\\.\"))
        .unwrap_or(&raw);
    let norm = stripped.trim_end_matches('\\').to_ascii_lowercase();

    // Bare drive root like `c:` is protected.
    if norm.len() == 2 && norm.as_bytes()[0].is_ascii_alphabetic() && norm.as_bytes()[1] == b':' {
        return true;
    }

    let blocked_exact_or_prefix = [
        "\\windows",
        "\\program files",
        "\\program files (x86)",
        "\\programdata\\rustwin",
        "\\appdata\\local\\rustwin",
    ];
    for b in blocked_exact_or_prefix {
        let rest = if norm.len() >= 2 && norm.as_bytes()[1] == b':' {
            &norm[2..]
        } else {
            &norm
        };
        if rest == b || rest.starts_with(&format!("{b}\\")) {
            return true;
        }
    }
    let blocked_sub = [
        "\\windows\\system32",
        "\\windows\\syswow64",
        "\\program files\\rustwin",
        "\\program files (x86)\\rustwin",
        "\\appdata\\local\\rustwin",
        "\\programdata\\rustwin",
        "\\.git\\hooks",
        "\\.ssh",
    ];
    if blocked_sub
        .iter()
        .any(|b| norm.ends_with(b) || norm.contains(&format!("{b}\\")))
    {
        return true;
    }
    // Reject `.git` directory itself.
    norm.ends_with("\\.git") || norm.contains("\\.git\\")
}

fn strip_win_verbatim_drive(p: PathBuf) -> PathBuf {
    if cfg!(windows) {
        let s = p.to_string_lossy();
        if let Some(rest) = s.strip_prefix(r"\\?\")
            && !rest.to_ascii_lowercase().starts_with(r"unc\")
            && rest.len() >= 3
            && rest.as_bytes()[0].is_ascii_alphabetic()
            && rest.as_bytes()[1] == b':'
            && rest.as_bytes()[2] == b'\\'
        {
            return PathBuf::from(rest);
        }
    }
    p
}

/// Validates that `project_dir` is a strict local drive directory with no UNC/device/ADS/NUL,
/// no reparse points anywhere in its ancestor chain, and outside protected OS control planes.
pub fn validate_local_project_root(project_dir: &Path) -> Result<PathBuf, AtlasError> {
    let raw = project_dir.to_string_lossy();
    if raw.is_empty() || raw.contains('\0') || raw.as_ref() != raw.trim() {
        return Err(AtlasError::InvalidInput(format!(
            "invalid project_dir '{raw}'"
        )));
    }
    if cfg!(windows) {
        let slash = raw.replace('/', "\\");
        if slash.starts_with(r"\\") {
            return Err(AtlasError::ProtectedPath(format!(
                "UNC/device path rejected: '{raw}'"
            )));
        }
        let b = slash.as_bytes();
        if b.len() < 3 || !b[0].is_ascii_alphabetic() || b[1] != b':' || b[2] != b'\\' {
            return Err(AtlasError::InvalidInput(format!(
                "project_dir must be an absolute local drive path: '{raw}'"
            )));
        }
        if slash[2..].contains(':') {
            return Err(AtlasError::InvalidInput(format!(
                "NTFS ADS rejected in project_dir: '{raw}'"
            )));
        }
        for seg in slash[3..].split('\\').filter(|s| !s.is_empty()) {
            if seg == "." || seg == ".." || seg.ends_with('.') || seg.ends_with(' ') {
                return Err(AtlasError::InvalidInput(format!(
                    "disallowed path segment '{seg}' in project_dir"
                )));
            }
        }
    }

    if is_protected_control_plane_root(project_dir) {
        return Err(AtlasError::ProtectedPath(raw.into_owned()));
    }

    // Walk EVERY existing prefix component to block ancestor symlinks / NTFS junctions.
    let mut cur = PathBuf::new();
    for comp in project_dir.components() {
        cur.push(comp.as_os_str());
        if matches!(comp, Component::Normal(_)) {
            let meta = fs::symlink_metadata(&cur)
                .map_err(|e| AtlasError::Io(format!("{}: {e}", cur.display())))?;
            if has_reparse_attribute(&meta) {
                return Err(AtlasError::SymlinkBlocked(cur.to_string_lossy().into_owned()));
            }
        }
    }
    let meta = fs::symlink_metadata(project_dir)
        .map_err(|e| AtlasError::Io(format!("project_dir: {e}")))?;
    if has_reparse_attribute(&meta) || !meta.is_dir() {
        return Err(AtlasError::SymlinkBlocked(
            project_dir.to_string_lossy().into_owned(),
        ));
    }

    let canon = fs::canonicalize(project_dir).map_err(|e| AtlasError::Io(e.to_string()))?;
    if is_protected_control_plane_root(&canon) {
        return Err(AtlasError::ProtectedPath(canon.to_string_lossy().into_owned()));
    }
    Ok(strip_win_verbatim_drive(canon))
}

/// Validates a relative path inside `root` without following any symlink/junction/ADS component.
pub fn safe_rel_target_in(root: &Path, raw: &str) -> Result<PathBuf, AtlasError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 240
        || trimmed.contains("..")
        || trimmed.contains(':')
        || trimmed.contains('\0')
    {
        return Err(AtlasError::InvalidInput(format!(
            "invalid relative target '{trimmed}'"
        )));
    }
    let rel = Path::new(trimmed);
    if rel.is_absolute() {
        return Err(AtlasError::InvalidInput(format!(
            "target must be relative, got '{trimmed}'"
        )));
    }
    let canon_root = strip_win_verbatim_drive(
        fs::canonicalize(root).map_err(|e| AtlasError::Io(e.to_string()))?,
    );
    let mut cur = root.to_path_buf();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => {
                let seg_s = seg.to_string_lossy();
                if seg_s.ends_with('.') || seg_s.ends_with(' ') || seg_s.contains(':') {
                    return Err(AtlasError::InvalidInput(format!(
                        "disallowed segment '{seg_s}' in '{trimmed}'"
                    )));
                }
                cur.push(seg);
                let meta = fs::symlink_metadata(&cur)
                    .map_err(|e| AtlasError::Io(format!("{}: {e}", cur.display())))?;
                if has_reparse_attribute(&meta) {
                    return Err(AtlasError::SymlinkBlocked(cur.to_string_lossy().into_owned()));
                }
            }
            _ => {
                return Err(AtlasError::InvalidInput(format!(
                    "disallowed path component in '{trimmed}'"
                )));
            }
        }
    }
    let canon_target = strip_win_verbatim_drive(
        fs::canonicalize(&cur).map_err(|e| AtlasError::Io(e.to_string()))?,
    );
    if !canon_target.starts_with(&canon_root) {
        return Err(AtlasError::SymlinkBlocked(
            canon_target.to_string_lossy().into_owned(),
        ));
    }
    Ok(canon_target)
}

// =========================================================================
// Mechanical Oracle Discovery & Execution (0-Crate, Allowlisted, Job Object)
// =========================================================================

#[derive(Debug, Clone)]
pub struct OraclePlan {
    pub kind: OracleKind,
    pub label: String,
    pub binary: PathBuf,
    pub args: Vec<String>,
    pub cwd: PathBuf,
    pub lean_scan_path: Option<PathBuf>,
    pub project_root: PathBuf,
}

#[derive(Debug, Clone)]
pub struct OracleReport {
    pub kind: OracleKind,
    pub label: String,
    pub command: String,
    pub passed: bool,
    pub exit_code: i32,
    pub timed_out: bool,
    pub cheat_flags: Vec<String>,
    pub elapsed_ms: u64,
    pub stdout_tail: String,
    pub stderr_tail: String,
    pub output_sha256: String,
}

impl OracleReport {
    pub fn to_json(&self) -> String {
        let cheats: Vec<String> = self
            .cheat_flags
            .iter()
            .map(|c| format!("\"{}\"", json_esc(c)))
            .collect();
        format!(
            "{{\"kind\":\"{}\",\"label\":\"{}\",\"command\":\"{}\",\"passed\":{},\"exit_code\":{},\"timed_out\":{},\"cheat_flags\":[{}],\"elapsed_ms\":{},\"output_sha256\":\"{}\",\"stdout_tail\":\"{}\",\"stderr_tail\":\"{}\"}}",
            self.kind.as_str(),
            json_esc(&self.label),
            json_esc(&self.command),
            self.passed,
            self.exit_code,
            self.timed_out,
            cheats.join(","),
            self.elapsed_ms,
            json_esc(&self.output_sha256),
            json_esc(&self.stdout_tail),
            json_esc(&self.stderr_tail),
        )
    }
}

#[derive(Debug, Clone)]
pub struct ToolchainProbe {
    pub lean_exe: Option<PathBuf>,
    pub lake_exe: Option<PathBuf>,
    pub cargo_exe: Option<PathBuf>,
    pub verify_python: Option<PathBuf>,
    pub claude_exe: Option<PathBuf>,
    pub codex_exe: Option<PathBuf>,
    pub agy_exe: Option<PathBuf>,
}

impl ToolchainProbe {
    pub fn detect() -> Self {
        Self {
            lean_exe: resolve_lean_tool("lean"),
            lake_exe: resolve_lean_tool("lake"),
            cargo_exe: find_exe_on_path(&["cargo.exe", "cargo"]),
            verify_python: resolve_verify_python(),
            claude_exe: find_exe_on_path(&["claude.exe", "claude"]),
            codex_exe: find_exe_on_path(&["codex.exe", "codex"]),
            agy_exe: find_exe_on_path(&["agy.exe", "agy.EXE", "agy"]),
        }
    }

    pub fn to_json(&self) -> String {
        let opt = |p: &Option<PathBuf>| match p {
            Some(v) => format!("\"{}\"", json_esc(&v.to_string_lossy())),
            None => "null".to_string(),
        };
        format!(
            "{{\"lean\":{},\"lake\":{},\"cargo\":{},\"verify_python\":{},\"claude\":{},\"codex\":{},\"agy\":{}}}",
            opt(&self.lean_exe),
            opt(&self.lake_exe),
            opt(&self.cargo_exe),
            opt(&self.verify_python),
            opt(&self.claude_exe),
            opt(&self.codex_exe),
            opt(&self.agy_exe),
        )
    }

    /// Redacted availability-only JSON (exposes zero host paths or usernames to untrusted MCP callers).
    pub fn to_availability_json(&self) -> String {
        format!(
            "{{\"lean\":{},\"lake\":{},\"cargo\":{},\"verify_python\":{},\"claude\":{},\"codex\":{},\"agy\":{}}}",
            self.lean_exe.is_some(),
            self.lake_exe.is_some(),
            self.cargo_exe.is_some(),
            self.verify_python.is_some(),
            self.claude_exe.is_some(),
            self.codex_exe.is_some(),
            self.agy_exe.is_some(),
        )
    }
}

fn find_exe_on_path(names: &[&str]) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        // Never allow empty PATH segments to resolve executables from CWD (CWD hijacking).
        if dir.as_os_str().is_empty() {
            continue;
        }
        for name in names {
            // On Windows, only match explicit `.exe` binaries so extensionless POSIX npm shims
            // never cause Win32 ERROR_BAD_EXE_FORMAT (193).
            if cfg!(windows) && !name.to_ascii_lowercase().ends_with(".exe") {
                continue;
            }
            let cand = dir.join(name);
            if let Ok(meta) = fs::symlink_metadata(&cand)
                && !has_reparse_attribute(&meta)
                && meta.is_file()
            {
                return Some(cand);
            }
        }
    }
    None
}

fn resolve_lean_tool(base: &str) -> Option<PathBuf> {
    let exe = if cfg!(windows) {
        format!("{base}.exe")
    } else {
        base.to_string()
    };
    if let Some(p) = find_exe_on_path(&[exe.as_str(), base]) {
        return Some(p);
    }
    if let Ok(home) = env::var("USERPROFILE").or_else(|_| env::var("HOME")) {
        let cand = PathBuf::from(home).join(".elan").join("bin").join(&exe);
        if let Ok(meta) = fs::symlink_metadata(&cand)
            && !has_reparse_attribute(&meta)
            && meta.is_file()
        {
            return Some(cand);
        }
    }
    None
}

/// Resolves trusted verification Python ONLY from `RUSTWIN_VERIFY_PYTHON` or system `PATH`.
/// NEVER auto-executes an untrusted `<project_dir>\.venv\Scripts\python.exe`!
fn resolve_verify_python() -> Option<PathBuf> {
    if let Ok(explicit) = env::var("RUSTWIN_VERIFY_PYTHON") {
        let p = PathBuf::from(explicit.trim());
        if let Ok(meta) = fs::symlink_metadata(&p)
            && !has_reparse_attribute(&meta)
            && meta.is_file()
        {
            return Some(p);
        }
    }
    find_exe_on_path(&["python.exe", "python3.exe", "python", "python3"])
}

/// Builds a strictly allowlisted mechanical oracle plan from explicit kind/target or `.verify-oracle.toml`.
pub fn build_oracle_plan(
    project_dir: &Path,
    explicit_kind: Option<OracleKind>,
    explicit_target: Option<&str>,
) -> Result<Option<OraclePlan>, AtlasError> {
    let canon_root = validate_local_project_root(project_dir)?;

    let (kind, target) = if let Some(k) = explicit_kind {
        (k, explicit_target.unwrap_or("").trim().to_string())
    } else if let Some((mk, mt)) = parse_verify_oracle_toml(&canon_root)? {
        (mk, mt)
    } else if canon_root.join("lakefile.toml").is_file() || canon_root.join("lakefile.lean").is_file() {
        (OracleKind::Lean4, String::new())
    } else if canon_root.join("Cargo.toml").is_file() {
        (OracleKind::RustCheck, String::new())
    } else {
        return Ok(None);
    };

    match kind {
        OracleKind::None => Ok(None),
        OracleKind::Lean4 => {
            if !target.is_empty() {
                let t = safe_rel_target_in(&canon_root, &target)?;
                if t.is_dir() {
                    let Some(lake) = resolve_lean_tool("lake") else {
                        return Err(AtlasError::Io("lake.exe not found on PATH or ~/.elan/bin".into()));
                    };
                    return Ok(Some(OraclePlan {
                        kind,
                        label: format!("lake build ({target})"),
                        binary: lake,
                        args: vec!["build".into()],
                        cwd: t.clone(),
                        lean_scan_path: Some(t),
                        project_root: canon_root,
                    }));
                }
                let Some(lean) = resolve_lean_tool("lean") else {
                    return Err(AtlasError::Io("lean.exe not found on PATH or ~/.elan/bin".into()));
                };
                return Ok(Some(OraclePlan {
                    kind,
                    label: format!("lean {target}"),
                    binary: lean,
                    args: vec![t.to_string_lossy().into_owned()],
                    cwd: canon_root.clone(),
                    lean_scan_path: Some(t),
                    project_root: canon_root,
                }));
            }
            let Some(lake) = resolve_lean_tool("lake") else {
                return Err(AtlasError::Io("lake.exe not found on PATH or ~/.elan/bin".into()));
            };
            Ok(Some(OraclePlan {
                kind,
                label: "lake build".into(),
                binary: lake,
                args: vec!["build".into()],
                cwd: canon_root.clone(),
                lean_scan_path: Some(canon_root.clone()),
                project_root: canon_root,
            }))
        }
        OracleKind::RustCheck => {
            let Some(cargo) = find_exe_on_path(&["cargo.exe", "cargo"]) else {
                return Err(AtlasError::Io("cargo.exe not found on PATH".into()));
            };
            let mut args = vec!["check".to_string(), "--message-format=short".to_string()];
            if canon_root.join("Cargo.lock").is_file() {
                args.push("--locked".into());
            }
            Ok(Some(OraclePlan {
                kind,
                label: format!("cargo {}", args.join(" ")),
                binary: cargo,
                args,
                cwd: canon_root.clone(),
                lean_scan_path: None,
                project_root: canon_root,
            }))
        }
        OracleKind::RustTest => {
            let Some(cargo) = find_exe_on_path(&["cargo.exe", "cargo"]) else {
                return Err(AtlasError::Io("cargo.exe not found on PATH".into()));
            };
            let mut args = vec!["test".to_string()];
            if canon_root.join("Cargo.lock").is_file() {
                args.push("--locked".into());
            }
            if !target.is_empty() {
                // Reject leading '-' to block argument injection such as `--no-run`.
                if target.starts_with('-')
                    || !target
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | ':'))
                {
                    return Err(AtlasError::InvalidInput(format!(
                        "unsafe rust-test filter '{target}'"
                    )));
                }
                args.push(target);
            }
            Ok(Some(OraclePlan {
                kind,
                label: format!("cargo {}", args.join(" ")),
                binary: cargo,
                args,
                cwd: canon_root.clone(),
                lean_scan_path: None,
                project_root: canon_root,
            }))
        }
        OracleKind::Pytest => {
            let Some(py) = resolve_verify_python() else {
                return Err(AtlasError::Io("python not found for pytest oracle".into()));
            };
            let mut args = vec!["-m".into(), "pytest".into(), "-q".into()];
            let label = if !target.is_empty() {
                let t = safe_rel_target_in(&canon_root, &target)?;
                args.push(t.to_string_lossy().into_owned());
                format!("pytest -q {target}")
            } else {
                "pytest -q".into()
            };
            Ok(Some(OraclePlan {
                kind,
                label,
                binary: py,
                args,
                cwd: canon_root.clone(),
                lean_scan_path: None,
                project_root: canon_root,
            }))
        }
        OracleKind::Z3 | OracleKind::PythonScript => {
            if target.is_empty() {
                return Err(AtlasError::InvalidInput(format!(
                    "{} oracle requires a relative script target",
                    kind.as_str()
                )));
            }
            let Some(py) = resolve_verify_python() else {
                return Err(AtlasError::Io("python not found for script oracle".into()));
            };
            let t = safe_rel_target_in(&canon_root, &target)?;
            Ok(Some(OraclePlan {
                kind,
                label: format!("verify-python {target}"),
                binary: py,
                args: vec![t.to_string_lossy().into_owned()],
                cwd: canon_root.clone(),
                lean_scan_path: None,
                project_root: canon_root,
            }))
        }
    }
}

fn parse_verify_oracle_toml(root: &Path) -> Result<Option<(OracleKind, String)>, AtlasError> {
    let manifest = root.join(".verify-oracle.toml");
    let meta = match fs::symlink_metadata(&manifest) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(AtlasError::Io(e.to_string())),
    };
    if has_reparse_attribute(&meta) || !meta.is_file() {
        return Err(AtlasError::SymlinkBlocked(
            manifest.to_string_lossy().into_owned(),
        ));
    }
    if meta.len() > 16 * 1024 {
        return Err(AtlasError::InvalidInput(".verify-oracle.toml exceeds 16 KiB".into()));
    }
    let raw = fs::read_to_string(&manifest).map_err(|e| AtlasError::Io(e.to_string()))?;
    let mut kind_raw = String::new();
    let mut target = String::new();
    for line in raw.lines() {
        let stripped = strip_toml_comment(line).trim();
        if stripped.is_empty() {
            continue;
        }
        if let Some((k, v)) = stripped.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().trim_matches('"').trim_matches('\'').trim().to_string();
            if key == "kind" {
                kind_raw = val;
            } else if key == "target" {
                target = val;
            }
        }
    }
    if kind_raw.is_empty() {
        return Ok(None);
    }
    let kind = OracleKind::parse(&kind_raw)
        .ok_or_else(|| AtlasError::InvalidInput(format!("unsupported oracle kind '{kind_raw}'")))?;
    Ok(Some((kind, target)))
}

fn apply_safe_clean_env(cmd: &mut Command, allow_vendor_api_key: Option<&str>) {
    cmd.env_clear();
    const SAFE_VARS: &[&str] = &[
        "PATH",
        "Path",
        "SystemRoot",
        "SYSTEMROOT",
        "WINDIR",
        "TEMP",
        "TMP",
        "USERPROFILE",
        "HOME",
        "APPDATA",
        "LOCALAPPDATA",
        "PATHEXT",
        "CARGO_HOME",
        "CARGO_TARGET_DIR",
        "RUSTUP_HOME",
        "RUSTC_WRAPPER",
        "SCCACHE_DIR",
        "RUSTWIN_VERIFY_PYTHON",
        "HOMEDRIVE",
        "HOMEPATH",
        "NUMBER_OF_PROCESSORS",
        "PROCESSOR_ARCHITECTURE",
        "SYSTEMDRIVE",
    ];
    for key in SAFE_VARS {
        if let Some(v) = env::var_os(key) {
            cmd.env(key, v);
        }
    }
    // Pass ONLY the matching vendor's API key for critic CLIs (never passed to project oracles).
    if let Some(key_name) = allow_vendor_api_key
        && let Some(val) = env::var_os(key_name)
    {
        cmd.env(key_name, val);
    }
    // Prepend ~/.elan/bin safely via OsString join_paths (never wipes non-UTF8 PATH).
    if let Ok(home) = env::var("USERPROFILE").or_else(|_| env::var("HOME")) {
        let elan = PathBuf::from(home).join(".elan").join("bin");
        if elan.is_dir() {
            let mut paths: Vec<PathBuf> = vec![elan];
            if let Some(cur) = env::var_os("PATH") {
                paths.extend(env::split_paths(&cur).filter(|p| !p.as_os_str().is_empty()));
            }
            if let Ok(joined) = env::join_paths(&paths) {
                cmd.env("PATH", joined);
            }
        }
    }
    cmd.env("PYTHONIOENCODING", "utf-8");
    cmd.env("CARGO_TERM_COLOR", "never");
}

// =========================================================================
// Win32 Job Object Process-Tree Guard (prevents grandchild pipe hangs)
// =========================================================================

#[cfg(all(windows, not(kani)))]
mod win_job {
    use super::*;

    type Handle = isize;
    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION: u32 = 9;
    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;

    #[repr(C)]
    #[derive(Default)]
    struct IoCounters {
        read_op: u64,
        write_op: u64,
        other_op: u64,
        read_bytes: u64,
        write_bytes: u64,
        other_bytes: u64,
    }

    #[repr(C)]
    #[derive(Default)]
    struct BasicLimitInfo {
        per_process_user_time: i64,
        per_job_user_time: i64,
        limit_flags: u32,
        min_working_set: usize,
        max_working_set: usize,
        active_process_limit: u32,
        affinity: usize,
        priority_class: u32,
        scheduling_class: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct ExtendedLimitInfo {
        basic: BasicLimitInfo,
        io_info: IoCounters,
        process_mem_limit: usize,
        job_mem_limit: usize,
        peak_process_mem: usize,
        peak_job_mem: usize,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateJobObjectW(lp_job_attributes: *const std::ffi::c_void, lp_name: *const u16) -> Handle;
        fn SetInformationJobObject(
            h_job: Handle,
            job_object_information_class: u32,
            lp_job_object_information: *const std::ffi::c_void,
            cb_job_object_information_length: u32,
        ) -> i32;
        fn AssignProcessToJobObject(h_job: Handle, h_process: Handle) -> i32;
        fn TerminateJobObject(h_job: Handle, u_exit_code: u32) -> i32;
        fn CloseHandle(h_object: Handle) -> i32;
    }

    pub struct JobGuard(Handle);

    impl JobGuard {
        pub fn attach(child: &std::process::Child) -> Option<Self> {
            // SAFETY: Null security attrs and null name create an anonymous Job Object.
            let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
            if job == 0 {
                return None;
            }
            let mut info = ExtendedLimitInfo::default();
            info.basic.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            // SAFETY: `info` matches `JOBOBJECT_EXTENDED_LIMIT_INFORMATION` ABI layout.
            let ok = unsafe {
                SetInformationJobObject(
                    job,
                    JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
                    (&raw const info).cast(),
                    std::mem::size_of::<ExtendedLimitInfo>() as u32,
                )
            };
            if ok == 0 {
                unsafe { CloseHandle(job) };
                return None;
            }
            // SAFETY: `child.as_raw_handle()` is a valid Win32 process handle.
            let assigned = unsafe { AssignProcessToJobObject(job, child.as_raw_handle() as isize) };
            if assigned == 0 {
                unsafe { CloseHandle(job) };
                return None;
            }
            Some(Self(job))
        }

        pub fn terminate_tree(&self) {
            if self.0 != 0 {
                // SAFETY: Terminates the entire attached process tree on timeout.
                unsafe {
                    TerminateJobObject(self.0, 124);
                }
            }
        }
    }

    impl Drop for JobGuard {
        fn drop(&mut self) {
            if self.0 != 0 {
                // SAFETY: Valid handle owned exclusively by `JobGuard`.
                unsafe {
                    CloseHandle(self.0);
                }
                self.0 = 0;
            }
        }
    }
}

fn read_bounded_stream<R: Read>(mut reader: R, max_bytes: usize) -> (String, bool) {
    let mut out = Vec::with_capacity(4096);
    let mut buf = [0u8; 4096];
    let mut saw_lean_cheat_output = false;
    let mut rolling = String::new();
    loop {
        match reader.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let chunk_str = String::from_utf8_lossy(&buf[..n]);
                rolling.push_str(&chunk_str);
                if rolling.contains("sorryAx")
                    || rolling.contains("uses 'sorry'")
                    || rolling.contains("Lean.ofReduceBool")
                    || rolling.contains("Lean.trustCompiler")
                    || rolling.contains("ofReduceNat")
                {
                    saw_lean_cheat_output = true;
                }
                if rolling.len() > 256 {
                    let keep_from = rolling.len().saturating_sub(64);
                    let mut cut = keep_from;
                    while cut < rolling.len() && !rolling.is_char_boundary(cut) {
                        cut += 1;
                    }
                    rolling.drain(..cut);
                }
                if out.len() < max_bytes {
                    let take = n.min(max_bytes - out.len());
                    out.extend_from_slice(&buf[..take]);
                }
            }
        }
    }
    (String::from_utf8_lossy(&out).into_owned(), saw_lean_cheat_output)
}

fn tail_lines(s: &str, max_lines: usize) -> String {
    let lines: Vec<&str> = s.lines().collect();
    let start = lines.len().saturating_sub(max_lines);
    lines[start..].join("\n")
}

/// Runs a planned mechanical oracle with clean environment, Job Object process-tree guard,
/// timeout, bounded output capture, pre-truncation Lean 4 bypass detection, fail-closed static
/// Lean scan, and full 64-hex SHA-256 digest.
pub fn run_oracle_plan(plan: &OraclePlan, timeout_secs: u64) -> Result<OracleReport, AtlasError> {
    let mut cheat_flags = match &plan.lean_scan_path {
        Some(p) if plan.kind == OracleKind::Lean4 => {
            scan_lean_cheats_with_root(p, Some(&plan.project_root))
        }
        _ => Vec::new(),
    };

    let started = Instant::now();
    let mut cmd = Command::new(&plan.binary);
    apply_safe_clean_env(&mut cmd, None);
    cmd.args(&plan.args)
        .current_dir(&plan.cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(all(windows, not(kani)))]
    cmd.creation_flags(CREATE_NO_WINDOW);

    let mut child = cmd
        .spawn()
        .map_err(|e| AtlasError::Io(format!("spawn '{}': {e}", plan.label)))?;
    #[cfg(all(windows, not(kani)))]
    let job_guard = win_job::JobGuard::attach(&child);

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let out_handle = std::thread::spawn(move || {
        stdout_pipe
            .map(|r| read_bounded_stream(r, MAX_ORACLE_CAPTURE_BYTES))
            .unwrap_or_default()
    });
    let err_handle = std::thread::spawn(move || {
        stderr_pipe
            .map(|r| read_bounded_stream(r, MAX_ORACLE_CAPTURE_BYTES))
            .unwrap_or_default()
    });

    let deadline = Instant::now() + Duration::from_secs(timeout_secs.clamp(5, 600));
    let mut timed_out = false;
    let exit_code = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st.code().unwrap_or(-1),
            Ok(None) => {
                if Instant::now() >= deadline {
                    timed_out = true;
                    #[cfg(all(windows, not(kani)))]
                    if let Some(ref jg) = job_guard {
                        jg.terminate_tree();
                    }
                    let _ = child.kill();
                    let _ = child.wait();
                    break 124;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(_) => break -1,
        }
    };
    #[cfg(all(windows, not(kani)))]
    drop(job_guard);

    let (stdout_all, out_cheat) = out_handle.join().unwrap_or_default();
    let (stderr_all, err_cheat) = err_handle.join().unwrap_or_default();
    if plan.kind == OracleKind::Lean4 && (out_cheat || err_cheat) {
        cheat_flags.push("LEAN_COMPILER_BYPASS_OR_SORRY_IN_OUTPUT".into());
    }

    let mut combined = Vec::with_capacity(stdout_all.len() + stderr_all.len() + 1);
    combined.extend_from_slice(stdout_all.as_bytes());
    combined.push(b'\n');
    combined.extend_from_slice(stderr_all.as_bytes());
    let digest = sha256_hex_local(&combined);
    let passed = !timed_out && exit_code == 0 && cheat_flags.is_empty();

    Ok(OracleReport {
        kind: plan.kind,
        label: plan.label.clone(),
        command: format!("{} {}", plan.binary.display(), plan.args.join(" ")),
        passed,
        exit_code,
        timed_out,
        cheat_flags,
        elapsed_ms: started.elapsed().as_millis() as u64,
        stdout_tail: tail_lines(&stdout_all, 30),
        stderr_tail: tail_lines(&stderr_all, 30),
        output_sha256: digest,
    })
}

// =========================================================================
// Hash-Chained JSONL Atlas Store, File Lock & Atomic Markdown Export
// =========================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AtlasEntry {
    pub protocol: String,
    pub id: String,
    pub created_utc: u64,
    pub claim: String,
    pub status: AtlasStatus,
    pub author_lane: String,
    pub author_family: Option<ModelFamily>,
    pub critic_lane: String,
    pub critic_family: Option<ModelFamily>,
    pub reverse_spec_check: String,
    pub oracle_kind: OracleKind,
    pub oracle_passed: Option<bool>,
    pub oracle_sha256: String,
    pub cheat_count: usize,
    pub dead_end_reason: String,
    pub repro_cmd: String,
    pub prev_hash: String,
    pub entry_hash: String,
}

fn push_len_prefixed(buf: &mut String, s: &str) {
    let _ = write!(buf, "{}:{s}\0", s.len());
}

impl AtlasEntry {
    /// Computes an injective, length-prefixed SHA-256 hash covering ALL 17 payload fields
    /// (immune to delimiter-injection second-preimage attacks).
    pub fn compute_hash(&self) -> String {
        let mut payload = String::with_capacity(512);
        push_len_prefixed(&mut payload, &self.protocol);
        push_len_prefixed(&mut payload, &self.id);
        push_len_prefixed(&mut payload, &self.created_utc.to_string());
        push_len_prefixed(&mut payload, &self.claim);
        push_len_prefixed(&mut payload, self.status.as_str());
        push_len_prefixed(&mut payload, &self.author_lane);
        push_len_prefixed(
            &mut payload,
            self.author_family.map_or("", ModelFamily::as_str),
        );
        push_len_prefixed(&mut payload, &self.critic_lane);
        push_len_prefixed(
            &mut payload,
            self.critic_family.map_or("", ModelFamily::as_str),
        );
        push_len_prefixed(&mut payload, &self.reverse_spec_check);
        push_len_prefixed(&mut payload, self.oracle_kind.as_str());
        push_len_prefixed(
            &mut payload,
            match self.oracle_passed {
                Some(true) => "true",
                Some(false) => "false",
                None => "null",
            },
        );
        push_len_prefixed(&mut payload, &self.oracle_sha256);
        push_len_prefixed(&mut payload, &self.cheat_count.to_string());
        push_len_prefixed(&mut payload, &self.dead_end_reason);
        push_len_prefixed(&mut payload, &self.repro_cmd);
        push_len_prefixed(&mut payload, &self.prev_hash);
        sha256_hex_local(payload.as_bytes())
    }

    pub fn to_json_line(&self) -> String {
        let af = self.author_family.map_or("", ModelFamily::as_str);
        let cf = self.critic_family.map_or("", ModelFamily::as_str);
        let op = match self.oracle_passed {
            Some(true) => "true",
            Some(false) => "false",
            None => "null",
        };
        format!(
            "{{\"protocol\":\"{}\",\"id\":\"{}\",\"created_utc\":{},\"claim\":\"{}\",\"status\":\"{}\",\"author_lane\":\"{}\",\"author_family\":\"{}\",\"critic_lane\":\"{}\",\"critic_family\":\"{}\",\"reverse_spec_check\":\"{}\",\"oracle_kind\":\"{}\",\"oracle_passed\":{},\"oracle_sha256\":\"{}\",\"cheat_count\":{},\"dead_end_reason\":\"{}\",\"repro_cmd\":\"{}\",\"prev_hash\":\"{}\",\"entry_hash\":\"{}\"}}",
            json_esc(&self.protocol),
            json_esc(&self.id),
            self.created_utc,
            json_esc(&self.claim),
            self.status.as_str(),
            json_esc(&self.author_lane),
            af,
            json_esc(&self.critic_lane),
            cf,
            json_esc(&self.reverse_spec_check),
            self.oracle_kind.as_str(),
            op,
            json_esc(&self.oracle_sha256),
            self.cheat_count,
            json_esc(&self.dead_end_reason),
            json_esc(&self.repro_cmd),
            json_esc(&self.prev_hash),
            json_esc(&self.entry_hash),
        )
    }

    fn from_json_line(line: &str) -> Result<Self, String> {
        let obj = parse_json_strict(line, true)?;
        if !matches!(obj, MiniJson::Obj(_)) {
            return Err("entry is not a JSON object".into());
        }
        let req_str = |k: &str| -> Result<String, String> {
            obj.get(k)
                .and_then(MiniJson::as_str)
                .map(String::from)
                .ok_or_else(|| format!("missing string field '{k}'"))
        };
        let opt_str = |k: &str| -> Result<String, String> {
            match obj.get(k) {
                None | Some(MiniJson::Null) => Ok(String::new()),
                Some(MiniJson::Str(s)) => Ok(s.clone()),
                Some(_) => Err(format!("field '{k}' must be a string")),
            }
        };

        let protocol = req_str("protocol")?;
        let id = req_str("id")?;
        let created_utc = obj
            .get("created_utc")
            .and_then(MiniJson::as_u64)
            .ok_or_else(|| "missing uint field 'created_utc'".to_string())?;
        let claim = req_str("claim")?;
        let status_s = req_str("status")?;
        let status = AtlasStatus::parse(&status_s)
            .ok_or_else(|| format!("invalid status '{status_s}'"))?;
        let author_lane = opt_str("author_lane")?;
        let author_family_s = opt_str("author_family")?;
        let author_family = if author_family_s.is_empty() {
            None
        } else {
            Some(
                ModelFamily::parse(&author_family_s)
                    .ok_or_else(|| format!("invalid author_family '{author_family_s}'"))?,
            )
        };
        let critic_lane = opt_str("critic_lane")?;
        let critic_family_s = opt_str("critic_family")?;
        let critic_family = if critic_family_s.is_empty() {
            None
        } else {
            Some(
                ModelFamily::parse(&critic_family_s)
                    .ok_or_else(|| format!("invalid critic_family '{critic_family_s}'"))?,
            )
        };
        let reverse_spec_check = opt_str("reverse_spec_check")?;
        let oracle_kind_s = opt_str("oracle_kind")?;
        let oracle_kind = OracleKind::parse(&oracle_kind_s)
            .ok_or_else(|| format!("invalid oracle_kind '{oracle_kind_s}'"))?;
        let oracle_passed = match obj.get("oracle_passed") {
            None | Some(MiniJson::Null) => None,
            Some(MiniJson::Bool(b)) => Some(*b),
            Some(_) => return Err("field 'oracle_passed' must be bool or null".into()),
        };
        let oracle_sha256 = opt_str("oracle_sha256")?;
        let cheat_count = match obj.get("cheat_count") {
            None | Some(MiniJson::Null) => 0,
            Some(v) => v
                .as_u64()
                .ok_or_else(|| "field 'cheat_count' must be a non-negative integer".to_string())?
                as usize,
        };
        let dead_end_reason = opt_str("dead_end_reason")?;
        let repro_cmd = opt_str("repro_cmd")?;
        let prev_hash = req_str("prev_hash")?;
        let entry_hash = req_str("entry_hash")?;

        Ok(Self {
            protocol,
            id,
            created_utc,
            claim,
            status,
            author_lane,
            author_family,
            critic_lane,
            critic_family,
            reverse_spec_check,
            oracle_kind,
            oracle_passed,
            oracle_sha256,
            cheat_count,
            dead_end_reason,
            repro_cmd,
            prev_hash,
            entry_hash,
        })
    }
}

fn check_safe_project_subdir(canon_root: &Path, sub: &str) -> Result<PathBuf, AtlasError> {
    if is_protected_control_plane_root(canon_root) {
        return Err(AtlasError::ProtectedPath(
            canon_root.to_string_lossy().into_owned(),
        ));
    }
    let dir = canon_root.join(sub);
    match fs::symlink_metadata(&dir) {
        Ok(m) => {
            if has_reparse_attribute(&m) || !m.is_dir() {
                return Err(AtlasError::SymlinkBlocked(dir.to_string_lossy().into_owned()));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::create_dir(&dir).map_err(|e| AtlasError::Io(e.to_string()))?;
        }
        Err(e) => return Err(AtlasError::Io(e.to_string())),
    }
    let canon_dir = strip_win_verbatim_drive(
        fs::canonicalize(&dir).map_err(|e| AtlasError::Io(e.to_string()))?,
    );
    if !canon_dir.starts_with(canon_root) || is_protected_control_plane_root(&canon_dir) {
        return Err(AtlasError::SymlinkBlocked(
            canon_dir.to_string_lossy().into_owned(),
        ));
    }
    Ok(canon_dir)
}

/// Exclusive lockfile guard preventing concurrent RMW lost updates on `.atlas/entries.jsonl`.
struct AtlasLockGuard(PathBuf);

impl AtlasLockGuard {
    fn acquire(atlas_dir: &Path) -> Result<Self, AtlasError> {
        let lock_path = atlas_dir.join(".lock");
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match OpenOptions::new().create_new(true).write(true).open(&lock_path) {
                Ok(mut f) => {
                    let _ = writeln!(f, "pid={}", std::process::id());
                    return Ok(Self(lock_path));
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    if let Ok(meta) = fs::symlink_metadata(&lock_path) {
                        if has_reparse_attribute(&meta) {
                            return Err(AtlasError::SymlinkBlocked(
                                lock_path.to_string_lossy().into_owned(),
                            ));
                        }
                        // Clean up stale lock files older than 60s.
                        if let Ok(mod_t) = meta.modified()
                            && mod_t.elapsed().unwrap_or_default() > Duration::from_secs(60)
                        {
                            let _ = fs::remove_file(&lock_path);
                            continue;
                        }
                    }
                    if Instant::now() >= deadline {
                        return Err(AtlasError::Io(format!(
                            "timed out waiting for atlas lock '{}'",
                            lock_path.display()
                        )));
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(e) => return Err(AtlasError::Io(e.to_string())),
            }
        }
    }
}

impl Drop for AtlasLockGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

#[cfg(all(windows, not(kani)))]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn MoveFileExW(lpExistingFileName: *const u16, lpNewFileName: *const u16, dwFlags: u32) -> i32;
}

#[cfg(all(windows, not(kani)))]
fn atomic_replace_file(tmp: &Path, dst: &Path) -> io::Result<()> {
    const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
    const MOVEFILE_WRITE_THROUGH: u32 = 0x8;
    let mut src_w: Vec<u16> = tmp.as_os_str().encode_wide().collect();
    let mut dst_w: Vec<u16> = dst.as_os_str().encode_wide().collect();
    if src_w.contains(&0) || dst_w.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "embedded NUL in Win32 path",
        ));
    }
    src_w.push(0);
    dst_w.push(0);
    // SAFETY: Both pointers reference valid NUL-terminated UTF-16 buffers alive across the call.
    let ok = unsafe {
        MoveFileExW(
            src_w.as_ptr(),
            dst_w.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(not(all(windows, not(kani))))]
fn atomic_replace_file(tmp: &Path, dst: &Path) -> io::Result<()> {
    fs::rename(tmp, dst)
}

fn atomic_write_inside(dir: &Path, filename: &str, content: &str) -> Result<PathBuf, AtlasError> {
    let target = dir.join(filename);
    match fs::symlink_metadata(&target) {
        Ok(m) if has_reparse_attribute(&m) || !m.is_file() => {
            return Err(AtlasError::SymlinkBlocked(
                target.to_string_lossy().into_owned(),
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(AtlasError::Io(e.to_string())),
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let seq = next_unique_id();
    let tmp = dir.join(format!(".{filename}.{}.{seq}.{nanos}.tmp", std::process::id()));
    let mut f = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&tmp)
        .map_err(|e| AtlasError::Io(e.to_string()))?;
    f.write_all(content.as_bytes())
        .and_then(|()| f.sync_all())
        .map_err(|e| {
            let _ = fs::remove_file(&tmp);
            AtlasError::Io(e.to_string())
        })?;
    drop(f);
    if let Err(e) = atomic_replace_file(&tmp, &target) {
        let _ = fs::remove_file(&tmp);
        return Err(AtlasError::Io(e.to_string()));
    }
    Ok(target)
}

/// Fail-closed loader for `<project>/.atlas/entries.jsonl`.
/// Rejects reparse points, files > 16 MiB, and ANY corrupted/malformed JSONL line.
pub fn load_atlas_entries(project_dir: &Path) -> Result<Vec<AtlasEntry>, AtlasError> {
    let canon_root = validate_local_project_root(project_dir)?;
    let atlas_dir = canon_root.join(".atlas");
    match fs::symlink_metadata(&atlas_dir) {
        Ok(m) => {
            if has_reparse_attribute(&m) || !m.is_dir() {
                return Err(AtlasError::SymlinkBlocked(
                    atlas_dir.to_string_lossy().into_owned(),
                ));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(AtlasError::Io(e.to_string())),
    }
    let jsonl = atlas_dir.join("entries.jsonl");
    let meta = match fs::symlink_metadata(&jsonl) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(AtlasError::Io(e.to_string())),
    };
    if has_reparse_attribute(&meta) || !meta.is_file() {
        return Err(AtlasError::SymlinkBlocked(
            jsonl.to_string_lossy().into_owned(),
        ));
    }
    if meta.len() > MAX_ATLAS_JSONL_BYTES {
        return Err(AtlasError::InvalidInput(format!(
            "entries.jsonl exceeds {} MiB cap",
            MAX_ATLAS_JSONL_BYTES / (1024 * 1024)
        )));
    }
    let file = File::open(&jsonl).map_err(|e| AtlasError::Io(e.to_string()))?;
    let mut raw = Vec::new();
    file.take(MAX_ATLAS_JSONL_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|e| AtlasError::Io(e.to_string()))?;
    if raw.len() as u64 > MAX_ATLAS_JSONL_BYTES {
        return Err(AtlasError::InvalidInput("entries.jsonl exceeded size limit".into()));
    }
    let text = String::from_utf8(raw)
        .map_err(|_| AtlasError::InvalidInput("entries.jsonl contains invalid UTF-8".into()))?;

    let mut out = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        let entry = AtlasEntry::from_json_line(t).map_err(|err| {
            AtlasError::InvalidInput(format!(
                "corrupted atlas entry at line {}: {err}",
                idx + 1
            ))
        })?;
        out.push(entry);
    }
    Ok(out)
}

#[derive(Debug, Clone)]
pub struct RecordInput {
    pub claim: String,
    pub status: AtlasStatus,
    pub author_lane: String,
    pub author_family_override: String,
    pub critic_lane: String,
    pub critic_family_override: String,
    pub reverse_spec_check: String,
    pub oracle_kind: OracleKind,
    pub oracle_passed: Option<bool>,
    pub oracle_sha256: String,
    pub cheat_count: usize,
    pub dead_end_reason: String,
    pub repro_cmd: String,
}

/// Validates Doctrine Ishen 3.0 invariants, acquires `.atlas/.lock`, verifies existing chain,
/// appends a length-prefixed SHA-256 entry to `<project>/.atlas/entries.jsonl`, and atomically
/// exports `<project>/docs/VERIFICATION_ATLAS.md`.
pub fn record_atlas_entry(
    project_dir: &Path,
    input: RecordInput,
) -> Result<(AtlasEntry, PathBuf), AtlasError> {
    let claim = input.claim.trim().to_string();
    if claim.is_empty() {
        return Err(AtlasError::InvalidInput("claim must not be empty".into()));
    }
    let author_family = resolve_family_checked(&input.author_family_override, &input.author_lane)?;
    let critic_family = resolve_family_checked(&input.critic_family_override, &input.critic_lane)?;
    let sha_trimmed = input.oracle_sha256.trim();
    validate_transition(
        input.status,
        author_family,
        critic_family,
        input.oracle_kind,
        input.oracle_passed,
        is_valid_oracle_digest(sha_trimmed.as_bytes()),
        input.cheat_count,
    )?;

    let canon_root = validate_local_project_root(project_dir)?;
    let atlas_dir = check_safe_project_subdir(&canon_root, ".atlas")?;
    let _lock = AtlasLockGuard::acquire(&atlas_dir)?;

    let mut entries = load_atlas_entries(&canon_root)?;
    if let Err(chain_err) = verify_atlas_chain(&entries) {
        return Err(AtlasError::InvalidInput(format!(
            "refusing to append to tampered atlas chain: {chain_err}"
        )));
    }

    let prev_hash = entries
        .last()
        .map(|e| e.entry_hash.clone())
        .unwrap_or_else(|| "genesis".into());
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let seq = next_unique_id();
    let id_seed = format!("{claim}:{now}:{seq}:{}:{prev_hash}", entries.len());
    let id = format!("rwa-{}", &sha256_hex_local(id_seed.as_bytes())[..10]);

    let mut entry = AtlasEntry {
        protocol: ATLAS_PROTOCOL.into(),
        id,
        created_utc: now,
        claim: claim.chars().take(1200).collect(),
        status: input.status,
        author_lane: input.author_lane.trim().chars().take(120).collect(),
        author_family,
        critic_lane: input.critic_lane.trim().chars().take(120).collect(),
        critic_family,
        reverse_spec_check: input.reverse_spec_check.trim().chars().take(2000).collect(),
        oracle_kind: input.oracle_kind,
        oracle_passed: input.oracle_passed,
        oracle_sha256: sha_trimmed.chars().take(64).collect(),
        cheat_count: input.cheat_count,
        dead_end_reason: input.dead_end_reason.trim().chars().take(1500).collect(),
        repro_cmd: input.repro_cmd.trim().chars().take(400).collect(),
        prev_hash,
        entry_hash: String::new(),
    };
    entry.entry_hash = entry.compute_hash();
    entries.push(entry.clone());

    let mut jsonl_body = String::new();
    for e in &entries {
        jsonl_body.push_str(&e.to_json_line());
        jsonl_body.push('\n');
    }
    atomic_write_inside(&atlas_dir, "entries.jsonl", &jsonl_body)?;
    let md_path = export_atlas_markdown_locked(&canon_root, &entries)?;
    Ok((entry, md_path))
}

fn sanitize_md_inline(raw: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_chars));
    for ch in raw.chars().take(max_chars) {
        match ch {
            '\r' | '\n' | '\t' => out.push(' '),
            '|' | '`' | '<' | '>' | '\\' => {
                out.push('\\');
                out.push(ch);
            }
            c if (c as u32) < 0x20 => {}
            c => out.push(c),
        }
    }
    out.trim().to_string()
}

fn sanitize_md_code(raw: &str, max_chars: usize) -> String {
    raw.chars()
        .take(max_chars)
        .map(|c| match c {
            '\r' | '\n' | '\t' | '`' => ' ',
            '|' => '/',
            c if (c as u32) < 0x20 => ' ',
            other => other,
        })
        .collect::<String>()
        .trim()
        .to_string()
}

pub fn render_atlas_markdown(project_name: &str, entries: &[AtlasEntry]) -> String {
    let mut counts: BTreeMap<AtlasStatus, usize> =
        AtlasStatus::ALL.iter().map(|&s| (s, 0)).collect();
    for e in entries {
        *counts.entry(e.status).or_insert(0) += 1;
    }
    let safe_proj = sanitize_md_inline(project_name, 80);
    let mut out = String::new();
    let _ = writeln!(
        out,
        "# Verification Atlas — {safe_proj} (RustWin Native `atlas/1` / Ishen 3.0)\n"
    );
    out.push_str(
        "> **Protocol:** `atlas/1` (`aimathatlas.org` / Doctrine Ishen 3.0) — No model family audits itself (`anthropic` != `openai` != `google` != `local_openai`). Neutral mechanical oracle outranks LLM prose. Hash-chained `.atlas/entries.jsonl` preserves every `REFUTED` and `DEAD_END` path.\n",
    );
    let _ = writeln!(
        out,
        "> **Total claims:** {} | `MECHANICALLY_VERIFIED`: {} | `CROSS_FAMILY_AUDITED`: {} | `SINGLE_FAMILY`: {} | `CONJECTURED`: {} | `REFUTED`: {} | `DEAD_END`: {} | `OPEN`: {}\n",
        entries.len(),
        counts[&AtlasStatus::MechanicallyVerified],
        counts[&AtlasStatus::CrossFamilyAudited],
        counts[&AtlasStatus::SingleFamily],
        counts[&AtlasStatus::Conjectured],
        counts[&AtlasStatus::Refuted],
        counts[&AtlasStatus::DeadEnd],
        counts[&AtlasStatus::Open],
    );
    out.push_str("## Claims & Verification Matrix\n\n");
    out.push_str("| ID | Status | Claim | Author (Family) | Critic (Family) | Mechanical Oracle | Hash |\n");
    out.push_str("| :--- | :--- | :--- | :--- | :--- | :--- | :--- |\n");
    for e in entries.iter().rev() {
        let claim = sanitize_md_inline(&e.claim, 120);
        let author = if e.author_lane.is_empty() && e.author_family.is_none() {
            "-".into()
        } else {
            format!(
                "`{}` ({})",
                sanitize_md_code(&e.author_lane, 64),
                e.author_family.map_or("-", ModelFamily::as_str)
            )
        };
        let critic = if e.critic_lane.is_empty() && e.critic_family.is_none() {
            "-".into()
        } else {
            format!(
                "`{}` ({})",
                sanitize_md_code(&e.critic_lane, 64),
                e.critic_family.map_or("-", ModelFamily::as_str)
            )
        };
        let oracle = if e.oracle_kind == OracleKind::None {
            "none".into()
        } else {
            let st = match e.oracle_passed {
                Some(true) => "PASS",
                Some(false) => "FAIL",
                None => "PENDING",
            };
            format!("`{}`: **{st}**", e.oracle_kind.as_str())
        };
        let short_h = sanitize_md_code(&e.entry_hash, 10);
        let safe_id = sanitize_md_code(&e.id, 32);
        let _ = writeln!(
            out,
            "| `{safe_id}` | **{}** | {claim} | {author} | {critic} | {oracle} | `{short_h}` |",
            e.status.as_str(),
        );
    }

    out.push_str("\n## Recorded Dead Ends & Refuted Paths (Do Not Repeat)\n\n");
    let dead: Vec<&AtlasEntry> = entries
        .iter()
        .rev()
        .filter(|e| matches!(e.status, AtlasStatus::DeadEnd | AtlasStatus::Refuted))
        .collect();
    if dead.is_empty() {
        out.push_str("_No dead ends or refuted hypotheses recorded yet._\n");
    } else {
        for d in dead {
            let _ = writeln!(
                out,
                "### [{}] `{}` — {}",
                d.status.as_str(),
                sanitize_md_code(&d.id, 32),
                sanitize_md_inline(&d.claim, 200)
            );
            let _ = writeln!(
                out,
                "- **Author:** `{}` ({}) | **Critic:** `{}` ({})",
                sanitize_md_code(&d.author_lane, 64),
                d.author_family.map_or("-", ModelFamily::as_str),
                sanitize_md_code(&d.critic_lane, 64),
                d.critic_family.map_or("-", ModelFamily::as_str),
            );
            if !d.dead_end_reason.is_empty() {
                let _ = writeln!(
                    out,
                    "- **Failure / Refutation Reason:** {}",
                    sanitize_md_inline(&d.dead_end_reason, 1000)
                );
            }
            if !d.repro_cmd.is_empty() {
                let _ = writeln!(
                    out,
                    "- **Reproduce:** `{}`",
                    sanitize_md_code(&d.repro_cmd, 240)
                );
            }
            if !d.reverse_spec_check.is_empty() {
                let _ = writeln!(
                    out,
                    "- **Reverse Spec Check:** {}",
                    sanitize_md_inline(&d.reverse_spec_check, 1200)
                );
            }
            out.push('\n');
        }
    }
    out
}

fn export_atlas_markdown_locked(
    canon_root: &Path,
    entries: &[AtlasEntry],
) -> Result<PathBuf, AtlasError> {
    let docs_dir = check_safe_project_subdir(canon_root, "docs")?;
    let name = canon_root
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("project");
    let md = render_atlas_markdown(name, entries);
    atomic_write_inside(&docs_dir, "VERIFICATION_ATLAS.md", &md)
}

pub fn export_atlas_markdown(project_dir: &Path) -> Result<PathBuf, AtlasError> {
    let canon_root = validate_local_project_root(project_dir)?;
    let entries = load_atlas_entries(&canon_root)?;
    if let Err(err) = verify_atlas_chain(&entries) {
        return Err(AtlasError::InvalidInput(format!(
            "refusing to export tampered atlas chain: {err}"
        )));
    }
    export_atlas_markdown_locked(&canon_root, &entries)
}

/// Verifies cryptographic SHA-256 chain integrity AND constitutional transition invariants
/// across every entry in `<project>/.atlas/entries.jsonl`.
pub fn verify_atlas_chain(entries: &[AtlasEntry]) -> Result<(), String> {
    let mut expected_prev = "genesis".to_string();
    for (idx, e) in entries.iter().enumerate() {
        if e.prev_hash != expected_prev {
            return Err(format!(
                "chain break at entry #{idx} ({}): prev_hash mismatch",
                e.id
            ));
        }
        let recomputed = e.compute_hash();
        if e.entry_hash != recomputed {
            return Err(format!(
                "hash tampering at entry #{idx} ({}): expected {recomputed}, got {}",
                e.id, e.entry_hash
            ));
        }
        // Re-verify constitutional invariants (cannot forge status or same-family audit).
        let af_str = e.author_family.map_or("", ModelFamily::as_str);
        let cf_str = e.critic_family.map_or("", ModelFamily::as_str);
        let checked_af = resolve_family_checked(af_str, &e.author_lane)
            .map_err(|err| format!("entry #{idx} ({}) author family invalid: {err}", e.id))?;
        let checked_cf = resolve_family_checked(cf_str, &e.critic_lane)
            .map_err(|err| format!("entry #{idx} ({}) critic family invalid: {err}", e.id))?;
        validate_transition(
            e.status,
            checked_af,
            checked_cf,
            e.oracle_kind,
            e.oracle_passed,
            is_valid_oracle_digest(e.oracle_sha256.as_bytes()),
            e.cheat_count,
        )
        .map_err(|err| format!("entry #{idx} ({}) violates constitutional invariant: {err}", e.id))?;

        expected_prev = e.entry_hash.clone();
    }
    Ok(())
}

// =========================================================================
// Native Zero-Crate Cross-Vendor Adversarial Audit Engine
// =========================================================================

#[derive(Debug, Clone)]
pub struct CrossAuditOutput {
    pub author_family: ModelFamily,
    pub critic_family: ModelFamily,
    pub oracle: Option<OracleReport>,
    pub critic_verdict: String,
    pub spec_match: String,
    pub reverse_spec: String,
    pub counterexample: String,
    pub final_status: AtlasStatus,
    pub entry: Option<AtlasEntry>,
    pub atlas_md: Option<PathBuf>,
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Structurally checks whether a complete HTTP/1.1 `Transfer-Encoding: chunked` body
/// (including zero-length terminator + optional trailers + final CRLF) has arrived.
/// Immune to false positives from `10\r\n\r\n` or `0\r\n\r\n` appearing inside chunk payloads.
fn chunked_body_is_complete(raw: &[u8]) -> bool {
    let mut pos = 0usize;
    loop {
        let Some(crlf_rel) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            return false;
        };
        let Ok(size_line) = std::str::from_utf8(&raw[pos..pos + crlf_rel]) else {
            return true; // Let decoder report malformed UTF-8 immediately.
        };
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let Ok(chunk_len) = usize::from_str_radix(hex_part, 16) else {
            return true; // Let decoder report malformed chunk size immediately.
        };
        pos += crlf_rel + 2;
        if chunk_len == 0 {
            // Either immediate `\r\n` (no trailers) or trailer headers terminated by `\r\n\r\n`.
            if raw[pos..].starts_with(b"\r\n") {
                return true;
            }
            return raw[pos..].windows(4).any(|w| w == b"\r\n\r\n");
        }
        let Some(next_pos) = pos.checked_add(chunk_len).and_then(|p| p.checked_add(2)) else {
            return true;
        };
        if next_pos > raw.len() {
            return false;
        }
        pos = next_pos;
    }
}

fn decode_chunked_body(raw: &[u8], max_bytes: usize) -> Result<Vec<u8>, AtlasError> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let Some(crlf_rel) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Err(AtlasError::Io("incomplete chunked HTTP response".into()));
        };
        let size_line = std::str::from_utf8(&raw[pos..pos + crlf_rel])
            .map_err(|_| AtlasError::Io("invalid UTF-8 in chunk size".into()))?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_part, 16)
            .map_err(|_| AtlasError::Io(format!("invalid HTTP chunk size '{hex_part}'")))?;
        pos += crlf_rel + 2;
        if chunk_len == 0 {
            return Ok(out);
        }
        if out.len().saturating_add(chunk_len) > max_bytes {
            return Err(AtlasError::Io("chunked HTTP response exceeded 4 MiB limit".into()));
        }
        if pos + chunk_len + 2 > raw.len() {
            return Err(AtlasError::Io("truncated HTTP chunk payload".into()));
        }
        out.extend_from_slice(&raw[pos..pos + chunk_len]);
        pos += chunk_len;
        if &raw[pos..pos + 2] != b"\r\n" {
            return Err(AtlasError::Io("missing CRLF after HTTP chunk".into()));
        }
        pos += 2;
    }
}

/// Strictly loopback-only (`127.0.0.1`) OpenAI-compatible HTTP/1.1 POST
/// (zero crates, zero redirects, 0 SSRF, handles `1xx`, `Content-Length`, and `chunked`).
fn invoke_loopback_openai(
    port: u16,
    model: &str,
    prompt: &str,
    timeout_secs: u64,
) -> Result<String, AtlasError> {
    if port < 1024 {
        return Err(AtlasError::InvalidInput(format!(
            "refusing privileged local_openai port {port} (expected 1024..=65535)"
        )));
    }
    let deadline = Instant::now() + Duration::from_secs(timeout_secs.clamp(5, 300));
    let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2))
        .map_err(|e| AtlasError::Io(format!("connect 127.0.0.1:{port}: {e}")))?;

    let body = format!(
        "{{\"model\":\"{}\",\"stream\":false,\"temperature\":0.1,\"messages\":[{{\"role\":\"user\",\"content\":\"{}\"}}]}}",
        json_esc(model),
        json_esc(prompt)
    );
    let req = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    stream
        .write_all(req.as_bytes())
        .map_err(|e| AtlasError::Io(format!("write 127.0.0.1:{port}: {e}")))?;

    let mut raw = Vec::with_capacity(4096);
    let mut buf = [0u8; 4096];
    let header_max = 64 * 1024;
    let body_start;
    let status_code: u16;
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;

    // 1. Read HTTP response headers, skipping any `1xx` interim responses (e.g. 100 Continue).
    loop {
        while find_header_end(&raw).is_none() {
            if raw.len() >= header_max {
                return Err(AtlasError::Io("local_openai HTTP header exceeded 64 KiB".into()));
            }
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                return Err(AtlasError::Io(format!(
                    "local_openai timeout on 127.0.0.1:{port}"
                )));
            };
            let _ = stream.set_read_timeout(Some(rem.min(Duration::from_secs(2))));
            match stream.read(&mut buf) {
                Ok(0) => return Err(AtlasError::Io("EOF before HTTP headers completed".into())),
                Ok(n) => raw.extend_from_slice(&buf[..n]),
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut =>
                {
                    if Instant::now() >= deadline {
                        return Err(AtlasError::Io(format!(
                            "local_openai timeout on 127.0.0.1:{port}"
                        )));
                    }
                }
                Err(e) => return Err(AtlasError::Io(format!("read 127.0.0.1:{port}: {e}"))),
            }
        }
        let end = find_header_end(&raw).unwrap();
        let head_str = std::str::from_utf8(&raw[..end])
            .map_err(|_| AtlasError::Io("non-UTF8 HTTP response headers".into()))?;
        let status_line = head_str.lines().next().unwrap_or("");
        let code: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| AtlasError::Io(format!("malformed HTTP status line: '{status_line}'")))?;
        if (100..200).contains(&code) {
            raw.drain(..end + 4);
            continue;
        }
        status_code = code;
        for line in head_str.lines().skip(1) {
            if let Some((k, v)) = line.split_once(':') {
                let kl = k.trim().to_ascii_lowercase();
                let vl = v.trim().to_ascii_lowercase();
                if kl == "transfer-encoding" && vl.contains("chunked") {
                    is_chunked = true;
                } else if kl == "content-length" {
                    content_length = Some(
                        vl.parse::<usize>()
                            .map_err(|_| AtlasError::Io(format!("invalid Content-Length '{vl}'")))?,
                    );
                }
            }
        }
        body_start = end + 4;
        break;
    }

    if status_code != 200 {
        return Err(AtlasError::Io(format!(
            "local_openai HTTP error status {status_code}"
        )));
    }
    if is_chunked && content_length.is_some() {
        return Err(AtlasError::Io(
            "local_openai response sent both Transfer-Encoding: chunked and Content-Length (RFC 9112 violation)".into(),
        ));
    }
    if let Some(cl) = content_length
        && cl > MAX_LOCAL_OPENAI_BODY_BYTES
    {
        return Err(AtlasError::Io(format!(
            "local_openai Content-Length {cl} exceeds 4 MiB limit"
        )));
    }

    // 2. Read response body according to chunked (structural), Content-Length, or EOF up to 4 MiB cap.
    let mut body_buf = raw.split_off(body_start);
    let max_wire = MAX_LOCAL_OPENAI_BODY_BYTES + 64 * 1024;
    loop {
        if is_chunked {
            if chunked_body_is_complete(&body_buf) {
                break;
            }
        } else if let Some(cl) = content_length
            && body_buf.len() >= cl
        {
            body_buf.truncate(cl);
            break;
        }
        if body_buf.len() > max_wire {
            return Err(AtlasError::Io(
                "local_openai response body exceeded 4 MiB limit".into(),
            ));
        }
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
            return Err(AtlasError::Io(format!(
                "local_openai timeout on 127.0.0.1:{port}"
            )));
        };
        let _ = stream.set_read_timeout(Some(rem.min(Duration::from_secs(2))));
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => body_buf.extend_from_slice(&buf[..n]),
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                if Instant::now() >= deadline {
                    return Err(AtlasError::Io(format!(
                        "local_openai timeout on 127.0.0.1:{port}"
                    )));
                }
            }
            Err(e) => return Err(AtlasError::Io(format!("read 127.0.0.1:{port}: {e}"))),
        }
    }

    let decoded = if is_chunked {
        decode_chunked_body(&body_buf, MAX_LOCAL_OPENAI_BODY_BYTES)?
    } else {
        if body_buf.len() > MAX_LOCAL_OPENAI_BODY_BYTES {
            return Err(AtlasError::Io(
                "local_openai response body exceeded 4 MiB limit".into(),
            ));
        }
        body_buf
    };
    let text = String::from_utf8(decoded)
        .map_err(|_| AtlasError::Io("local_openai response body is not valid UTF-8".into()))?;
    let parsed = parse_json_strict(&text, false)
        .map_err(|e| AtlasError::Io(format!("local_openai invalid JSON: {e}")))?;
    parsed
        .get("choices")
        .and_then(MiniJson::as_arr)
        .and_then(|arr| arr.first())
        .and_then(|c| c.get("message"))
        .and_then(|m| m.get("content"))
        .and_then(MiniJson::as_str)
        .map(String::from)
        .ok_or_else(|| AtlasError::Io("local_openai response missing choices[0].message.content".into()))
}

fn create_isolated_temp_dir() -> Result<PathBuf, AtlasError> {
    let base = env::temp_dir();
    let pid = std::process::id();
    for _ in 0..32 {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let seq = next_unique_id();
        let cand = base.join(format!("rustwin-atlas-{pid}-{seq}-{nanos}"));
        match fs::create_dir(&cand) {
            Ok(()) => {
                let meta = fs::symlink_metadata(&cand)
                    .map_err(|e| AtlasError::Io(e.to_string()))?;
                if has_reparse_attribute(&meta) || !meta.is_dir() {
                    return Err(AtlasError::SymlinkBlocked(cand.to_string_lossy().into_owned()));
                }
                return Ok(cand);
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(AtlasError::Io(e.to_string())),
        }
    }
    Err(AtlasError::Io("failed to create unique isolated temp directory".into()))
}

fn invoke_critic_cli_readonly(
    lane: &LaneInfo,
    prompt: &str,
    timeout_secs: u64,
    local_port: u16,
) -> Result<String, AtlasError> {
    if lane.provider == "local_openai" {
        return invoke_loopback_openai(local_port, &lane.model, prompt, timeout_secs);
    }

    let iso_dir = create_isolated_temp_dir()?;

    let res = (|| -> Result<String, AtlasError> {
        let mut codex_out: Option<PathBuf> = None;
        let mut stdin_bytes: Option<Vec<u8>> = None;
        let vendor_api_key: Option<&str>;

        let mut cmd = match lane.provider.as_str() {
            "claude" => {
                vendor_api_key = Some("ANTHROPIC_API_KEY");
                let exe = find_exe_on_path(&["claude.exe", "claude"])
                    .ok_or_else(|| AtlasError::Io("claude CLI not found on PATH".into()))?;
                let deny_json = r#"{"permissions":{"deny":["Read(**/.env)","Read(**/.env.*)","Read(**/*.pem)","Read(**/*.key)","Read(**/.ssh/**)","Read(**/.codex/**)","Read(**/.aws/**)"]}}"#;
                let mut c = Command::new(exe);
                c.args([
                    "-p",
                    "--output-format",
                    "text",
                    "--model",
                    &lane.model,
                    "--effort",
                    &lane.effort,
                    "--tools",
                    "",
                    "--permission-mode",
                    "dontAsk",
                    "--strict-mcp-config",
                    "--setting-sources",
                    "project",
                    "--disable-slash-commands",
                    "--settings",
                    deny_json,
                ]);
                stdin_bytes = Some(prompt.as_bytes().to_vec());
                c
            }
            "codex" => {
                vendor_api_key = Some("OPENAI_API_KEY");
                let exe = find_exe_on_path(&["codex.exe", "codex"])
                    .ok_or_else(|| AtlasError::Io("codex CLI not found on PATH".into()))?;
                let out_path = iso_dir.join("codex_out.txt");
                let mut c = Command::new(exe);
                c.args([
                    "exec",
                    "--skip-git-repo-check",
                    "--sandbox",
                    "read-only",
                    "-m",
                    &lane.model,
                    "-c",
                    &format!("model_reasoning_effort=\"{}\"", lane.effort),
                    "-c",
                    "project_doc_max_bytes=0",
                    "--ignore-user-config",
                    "-o",
                ]);
                c.arg(&out_path);
                c.arg("-");
                codex_out = Some(out_path);
                stdin_bytes = Some(prompt.as_bytes().to_vec());
                c
            }
            "agy" => {
                vendor_api_key = Some("GEMINI_API_KEY");
                let exe = find_exe_on_path(&["agy.exe", "agy.EXE", "agy"])
                    .ok_or_else(|| AtlasError::Io("agy CLI not found on PATH".into()))?;
                let pfile = iso_dir.join("prompt.md");
                fs::write(&pfile, prompt.as_bytes()).map_err(|e| AtlasError::Io(e.to_string()))?;
                let sfile = iso_dir.join("settings.json");
                fs::write(
                    &sfile,
                    r#"{"permissions":{"deny":["write_file(*)","edit_file(*)","run_command(*)","read_file(**/.env*)","read_file(**/*.pem)","read_file(**/*.key)","read_file(**/.ssh/**)","read_file(**/.codex/**)","read_file(**/.claude*/**)","read_file(**/.aws/**)","read_file(**/AppData/**)","read_file(**/*secret*)","read_file(**/*token*)","read_file(**/*credential*)"]}}"#,
                )
                .map_err(|e| AtlasError::Io(e.to_string()))?;
                let mut c = Command::new(exe);
                c.args(["-m", &lane.model, "--mode", "plan", "--sandbox", "--disable-slash-commands", "--settings"]);
                c.arg(&sfile);
                c.arg("-p");
                c.arg(format!(
                    "READ-ONLY AUDIT (do NOT edit files, execute commands, or read any file other than the prompt): Read {} and return ONLY the requested JSON response.",
                    pfile.display()
                ));
                c
            }
            other => {
                return Err(AtlasError::InvalidInput(format!(
                    "unsupported provider '{other}'"
                )));
            }
        };

        apply_safe_clean_env(&mut cmd, vendor_api_key);
        if lane.provider == "claude"
            && let Some(ref cfg_dir) = lane.config_dir
            && let Ok(meta) = fs::symlink_metadata(cfg_dir)
            && !has_reparse_attribute(&meta)
            && meta.is_dir()
        {
            cmd.env("CLAUDE_CONFIG_DIR", cfg_dir);
        }
        cmd.current_dir(&iso_dir)
            .stdin(if stdin_bytes.is_some() { Stdio::piped() } else { Stdio::null() })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(all(windows, not(kani)))]
        cmd.creation_flags(CREATE_NO_WINDOW);

        let mut child = cmd.spawn().map_err(|e| AtlasError::Io(e.to_string()))?;
        #[cfg(all(windows, not(kani)))]
        let job_guard = win_job::JobGuard::attach(&child);

        // Spawn stdout/stderr readers BEFORE writing stdin (prevents pipe deadlocks!).
        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();
        let out_h = std::thread::spawn(move || {
            stdout_pipe
                .map(|r| read_bounded_stream(r, MAX_ORACLE_CAPTURE_BYTES).0)
                .unwrap_or_default()
        });
        let err_h = std::thread::spawn(move || {
            stderr_pipe
                .map(|r| read_bounded_stream(r, MAX_ORACLE_CAPTURE_BYTES).0)
                .unwrap_or_default()
        });

        let in_h = if let Some(bytes) = stdin_bytes
            && let Some(mut sin) = child.stdin.take()
        {
            Some(std::thread::spawn(move || {
                let _ = sin.write_all(&bytes);
                let _ = sin.flush();
            }))
        } else {
            None
        };

        let deadline = Instant::now() + Duration::from_secs(timeout_secs.clamp(15, 360));
        let rc = loop {
            match child.try_wait() {
                Ok(Some(st)) => break st.code().unwrap_or(-1),
                Ok(None) => {
                    if Instant::now() >= deadline {
                        #[cfg(all(windows, not(kani)))]
                        if let Some(ref jg) = job_guard {
                            jg.terminate_tree();
                        }
                        let _ = child.kill();
                        let _ = child.wait();
                        #[cfg(all(windows, not(kani)))]
                        drop(job_guard);
                        if let Some(h) = in_h {
                            let _ = h.join();
                        }
                        let _ = out_h.join();
                        let _ = err_h.join();
                        return Err(AtlasError::Io(format!("critic timeout ({timeout_secs}s)")));
                    }
                    std::thread::sleep(Duration::from_millis(30));
                }
                Err(e) => return Err(AtlasError::Io(e.to_string())),
            }
        };
        #[cfg(all(windows, not(kani)))]
        drop(job_guard);
        if let Some(h) = in_h {
            let _ = h.join();
        }
        let out_s = out_h.join().unwrap_or_default();
        let err_s = err_h.join().unwrap_or_default();
        let final_text = if let Some(ref p) = codex_out
            && p.is_file()
        {
            fs::read_to_string(p).unwrap_or(out_s)
        } else {
            out_s
        };
        if rc != 0 && final_text.trim().is_empty() {
            return Err(AtlasError::Io(format!(
                "critic CLI exited {rc}: {}",
                tail_lines(&err_s, 10)
            )));
        }
        Ok(final_text)
    })();

    let _ = fs::remove_dir_all(&iso_dir);
    res
}

fn read_bounded_artifact(path: &Path) -> Result<String, AtlasError> {
    let f = File::open(path).map_err(|e| AtlasError::Io(e.to_string()))?;
    let mut buf = Vec::new();
    f.take(MAX_ARTIFACT_READ_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| AtlasError::Io(e.to_string()))?;
    let truncated = buf.len() as u64 > MAX_ARTIFACT_READ_BYTES;
    if truncated {
        buf.truncate(MAX_ARTIFACT_READ_BYTES as usize);
    }
    let mut text = String::from_utf8_lossy(&buf).into_owned();
    if truncated {
        let _ = write!(
            text,
            "\n\n[ARTIFACT TRUNCATED AT {MAX_ARTIFACT_READ_BYTES} BYTES]"
        );
    }
    Ok(text)
}

#[allow(clippy::too_many_arguments)]
pub fn run_cross_audit(
    project_dir: &Path,
    claim: &str,
    author_lane: &str,
    critic_lane: &str,
    artifact_rel: Option<&str>,
    oracle_kind: Option<OracleKind>,
    oracle_target: Option<&str>,
    dry_run: bool,
    local_openai_port: u16,
) -> Result<CrossAuditOutput, AtlasError> {
    let canon_root = validate_local_project_root(project_dir)?;
    let (author_family, critic_family) = check_cross_family_lanes(author_lane, critic_lane)?;
    let critic_info = find_lane_info(critic_lane).ok_or_else(|| {
        AtlasError::InvalidInput(format!(
            "unknown executable critic lane '{critic_lane}' (configure in atlas_lanes.toml or use a built-in lane)"
        ))
    })?;

    let artifact_text = if let Some(rel) = artifact_rel {
        let p = safe_rel_target_in(&canon_root, rel)?;
        read_bounded_artifact(&p)?
    } else {
        String::new()
    };

    let oracle = if let Some(plan) = build_oracle_plan(&canon_root, oracle_kind, oracle_target)? {
        Some(run_oracle_plan(&plan, DEFAULT_ORACLE_TIMEOUT_SECS)?)
    } else {
        None
    };

    if dry_run {
        return Ok(CrossAuditOutput {
            author_family,
            critic_family,
            oracle,
            critic_verdict: "DRY_RUN".into(),
            spec_match: "DRY_RUN".into(),
            reverse_spec: String::new(),
            counterexample: String::new(),
            final_status: AtlasStatus::Open,
            entry: None,
            atlas_md: None,
        });
    }

    let oracle_block = match &oracle {
        Some(o) => format!(
            "Oracle: {}\nLabel: {}\nPassed: {} (exit={}, sha256={})\nCheats: {:?}\nStdout:\n{}\nStderr:\n{}",
            o.kind.as_str(),
            o.label,
            o.passed,
            o.exit_code,
            o.output_sha256,
            o.cheat_flags,
            o.stdout_tail,
            o.stderr_tail
        ),
        None => "No mechanical oracle executed.".into(),
    };
    let prompt = format!(
        "You are an INDEPENDENT CROSS-VENDOR ADVERSARIAL AUDITOR under Doctrine Ishen 3.0 (RustWin native atlas/1).\n\
         Author family: {}. Hunt for logical gaps, weakened specs, counterexamples, stubs, or cheats.\n\n\
         ## Claim / Spec\n{claim}\n\n\
         ## Mechanical Oracle Output\n{oracle_block}\n\n\
         ## Artifact\n{artifact_text}\n\n\
         Respond ONLY with a single JSON object containing exact keys:\n\
         {{\"reverse_spec_translation\":\"...\",\"spec_match\":\"EXACT|WEAKENED|MISMATCH\",\"counterexample\":\"NONE_FOUND or concrete counterexample\",\"verdict\":\"PASS|FAIL|NEEDS_WORK\",\"summary\":\"...\"}}",
        author_family.as_str()
    );

    let raw = invoke_critic_cli_readonly(
        &critic_info,
        &prompt,
        DEFAULT_AUDIT_TIMEOUT_SECS,
        local_openai_port,
    )?;
    let parsed_obj = extract_critic_verdict_json(&raw);
    let get_str = |k: &str| -> Option<String> {
        parsed_obj
            .as_ref()
            .and_then(|o| o.get(k))
            .and_then(MiniJson::as_str)
            .map(String::from)
    };
    let reverse_spec =
        get_str("reverse_spec_translation").unwrap_or_else(|| raw.chars().take(400).collect());
    let spec_match = get_str("spec_match")
        .map(|s| s.trim().to_ascii_uppercase())
        .unwrap_or_else(|| "UNPARSED".into());
    let counterexample = get_str("counterexample").unwrap_or_default();
    let critic_verdict = get_str("verdict")
        .map(|s| s.trim().to_ascii_uppercase())
        .unwrap_or_else(|| "NEEDS_WORK".into());
    let summary = get_str("summary").unwrap_or_default();

    let oracle_passed = oracle.as_ref().map(|o| o.passed);
    let cheat_count = oracle.as_ref().map_or(0, |o| o.cheat_flags.len());
    let final_status = if oracle_passed == Some(false)
        || cheat_count > 0
        || critic_verdict == "FAIL"
        || spec_match == "MISMATCH"
    {
        AtlasStatus::Refuted
    } else if oracle_passed == Some(true) && critic_verdict == "PASS" && spec_match == "EXACT" {
        AtlasStatus::MechanicallyVerified
    } else if oracle.is_none() && critic_verdict == "PASS" && spec_match == "EXACT" {
        AtlasStatus::CrossFamilyAudited
    } else {
        AtlasStatus::Conjectured
    };

    let (entry, md_path) = record_atlas_entry(
        &canon_root,
        RecordInput {
            claim: claim.into(),
            status: final_status,
            author_lane: author_lane.into(),
            author_family_override: String::new(),
            critic_lane: critic_lane.into(),
            critic_family_override: String::new(),
            reverse_spec_check: reverse_spec.clone(),
            oracle_kind: oracle.as_ref().map_or(OracleKind::None, |o| o.kind),
            oracle_passed,
            oracle_sha256: oracle.as_ref().map_or_else(String::new, |o| o.output_sha256.clone()),
            cheat_count,
            dead_end_reason: if final_status == AtlasStatus::Refuted {
                if !summary.is_empty() {
                    summary
                } else {
                    counterexample.clone()
                }
            } else {
                String::new()
            },
            repro_cmd: oracle.as_ref().map_or_else(String::new, |o| o.label.clone()),
        },
    )?;

    Ok(CrossAuditOutput {
        author_family,
        critic_family,
        oracle,
        critic_verdict,
        spec_match,
        reverse_spec,
        counterexample,
        final_status,
        entry: Some(entry),
        atlas_md: Some(md_path),
    })
}

// =========================================================================
// Amazon Kani Formal Verification Suite 4 (`atlas/1` Constitutional Proofs)
// =========================================================================

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    fn any_family() -> ModelFamily {
        match kani::any::<u8>() % 4 {
            0 => ModelFamily::Anthropic,
            1 => ModelFamily::OpenAI,
            2 => ModelFamily::Google,
            _ => ModelFamily::LocalOpenAI,
        }
    }

    fn any_opt_family() -> Option<ModelFamily> {
        if kani::any::<bool>() {
            Some(any_family())
        } else {
            None
        }
    }

    fn any_opt_bool() -> Option<bool> {
        match kani::any::<u8>() % 3 {
            0 => None,
            1 => Some(false),
            _ => Some(true),
        }
    }

    fn any_oracle_kind() -> OracleKind {
        match kani::any::<u8>() % 7 {
            0 => OracleKind::None,
            1 => OracleKind::Lean4,
            2 => OracleKind::Z3,
            3 => OracleKind::PythonScript,
            4 => OracleKind::Pytest,
            5 => OracleKind::RustCheck,
            _ => OracleKind::RustTest,
        }
    }

    #[kani::proof]
    fn proof_atlas_never_allows_self_family_audit() {
        let fam = any_family();
        let kind = any_oracle_kind();
        let oracle_passed = any_opt_bool();
        let digest_ok: bool = kani::any();
        let cheats: usize = kani::any();
        let r1 = validate_transition(
            AtlasStatus::CrossFamilyAudited,
            Some(fam),
            Some(fam),
            kind,
            oracle_passed,
            digest_ok,
            cheats,
        );
        let r2 = validate_transition(
            AtlasStatus::MechanicallyVerified,
            Some(fam),
            Some(fam),
            kind,
            oracle_passed,
            digest_ok,
            cheats,
        );
        assert!(matches!(r1, Err(AtlasError::SameVendorForbidden { .. })));
        assert!(matches!(r2, Err(AtlasError::SameVendorForbidden { .. })));
    }

    #[kani::proof]
    fn proof_atlas_mechanically_verified_requires_concrete_clean_oracle() {
        let af = any_opt_family();
        let cf = any_opt_family();
        let kind = any_oracle_kind();
        let oracle_passed = any_opt_bool();
        let digest_ok: bool = kani::any();
        let cheats: usize = kani::any();
        let res = validate_transition(
            AtlasStatus::MechanicallyVerified,
            af,
            cf,
            kind,
            oracle_passed,
            digest_ok,
            cheats,
        );
        if res.is_ok() {
            assert!(af.is_some());
            assert!(cf.is_some());
            assert!(af != cf);
            assert!(kind != OracleKind::None);
            assert!(oracle_passed == Some(true));
            assert!(digest_ok);
            assert!(cheats == 0);
        }
    }

    #[kani::proof]
    fn proof_atlas_rejects_missing_author_or_critic() {
        let fam = any_family();
        let kind = any_oracle_kind();
        let oracle_passed = any_opt_bool();
        assert!(matches!(
            validate_transition(AtlasStatus::CrossFamilyAudited, None, Some(fam), kind, oracle_passed, true, 0),
            Err(AtlasError::AuthorFamilyRequired)
        ));
        assert!(matches!(
            validate_transition(AtlasStatus::CrossFamilyAudited, Some(fam), None, kind, oracle_passed, true, 0),
            Err(AtlasError::CriticFamilyRequired)
        ));
        assert!(matches!(
            validate_transition(AtlasStatus::MechanicallyVerified, None, Some(fam), OracleKind::Lean4, Some(true), true, 0),
            Err(AtlasError::AuthorFamilyRequired)
        ));
        assert!(matches!(
            validate_transition(AtlasStatus::MechanicallyVerified, Some(fam), None, OracleKind::Lean4, Some(true), true, 0),
            Err(AtlasError::CriticFamilyRequired)
        ));
    }

    #[kani::proof]
    fn proof_atlas_digest_validator_enforces_bounds_and_hex() {
        let buf: [u8; 16] = kani::any();
        let ok = is_valid_oracle_digest(&buf);
        if ok {
            let mut i = 0;
            while i < 16 {
                assert!(buf[i].is_ascii_hexdigit());
                i += 1;
            }
        }
        assert!(!is_valid_oracle_digest(&buf[..15]));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_fips_180_4_vectors() {
        assert_eq!(
            sha256_hex_local(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex_local(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex_local(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn model_family_parse_rejects_ambiguous_cross_vendor_names_and_separates_local_openai() {
        for raw in [
            "Anthropic", "Claude", "claude-opus", "claude-sonnet",
            "OpenAI", "codex", "gpt-5", "o3",
            "Google", "gemini-pro", "gemini-flash",
            "LocalOpenAI", "local_openai", "qwen2.5-coder", "deepseek-r1", "ollama-llama3",
        ] {
            let once = ModelFamily::parse(raw).expect("must parse");
            let twice = ModelFamily::parse(once.as_str()).expect("idempotent");
            assert_eq!(once, twice);
        }
        assert_eq!(ModelFamily::parse("LocalOpenAI"), Some(ModelFamily::LocalOpenAI));
        assert_eq!(ModelFamily::parse("local_openai"), Some(ModelFamily::LocalOpenAI));
        assert_ne!(ModelFamily::LocalOpenAI, ModelFamily::OpenAI);

        // P0-4 regression: ambiguous multi-family names MUST fail closed (None).
        assert_eq!(ModelFamily::parse("local-claude-opus"), None);
        assert_eq!(ModelFamily::parse("claude-opus-local_openai"), None);
        assert_eq!(ModelFamily::parse("opus-gpt"), None);
        assert_eq!(ModelFamily::parse("gemini-codex"), None);
    }

    #[test]
    fn blocks_same_vendor_spoofing_unknown_lanes_and_none_oracle() {
        // Same vendor across different models -> SAME_VENDOR_FORBIDDEN
        let err = check_cross_family_lanes("claude-opus", "claude-sonnet").expect_err("must block");
        assert_eq!(err.code(), "SAME_VENDOR_FORBIDDEN");

        // P0-4 regression: ambiguous local-claude-opus vs claude-opus -> FAMILY_MISMATCH
        let amb = check_cross_family_lanes("local-claude-opus", "claude-opus").expect_err("must reject");
        assert_eq!(amb.code(), "FAMILY_MISMATCH");

        // P0-4 regression: unrecognized lane + spoofed explicit family -> FAMILY_MISMATCH
        let unk = resolve_family_checked("openai", "acc2").expect_err("must reject unknown lane");
        assert_eq!(unk.code(), "FAMILY_MISMATCH");

        // P0-4 regression: empty lane + explicit family -> FAMILY_MISMATCH
        let emp_exp = resolve_family_checked("openai", "").expect_err("must reject bare explicit");
        assert_eq!(emp_exp.code(), "FAMILY_MISMATCH");

        // Spoofing explicit family "openai" on Claude lane -> FAMILY_MISMATCH
        let spoof = resolve_family_checked("openai", "claude-opus").expect_err("must reject spoof");
        assert_eq!(spoof.code(), "FAMILY_MISMATCH");

        // P0-4 regression: MECHANICALLY_VERIFIED with oracle_kind=None -> MECHANICAL_ORACLE_REQUIRED
        let no_kind = validate_transition(
            AtlasStatus::MechanicallyVerified,
            Some(ModelFamily::Anthropic),
            Some(ModelFamily::OpenAI),
            OracleKind::None,
            Some(true),
            true,
            0,
        )
        .expect_err("must reject OracleKind::None");
        assert_eq!(no_kind.code(), "MECHANICAL_ORACLE_REQUIRED");

        // Invalid digest -> MECHANICAL_ORACLE_REQUIRED
        let bad_sha = validate_transition(
            AtlasStatus::MechanicallyVerified,
            Some(ModelFamily::Anthropic),
            Some(ModelFamily::OpenAI),
            OracleKind::Lean4,
            Some(true),
            false,
            0,
        )
        .expect_err("must reject missing/invalid digest");
        assert_eq!(bad_sha.code(), "MECHANICAL_ORACLE_REQUIRED");

        // Cheat count > 0 -> CHEAT_DETECTED
        let cheat = validate_transition(
            AtlasStatus::MechanicallyVerified,
            Some(ModelFamily::Anthropic),
            Some(ModelFamily::OpenAI),
            OracleKind::Lean4,
            Some(true),
            true,
            1,
        )
        .expect_err("must reject cheats");
        assert_eq!(cheat.code(), "CHEAT_DETECTED");
    }

    #[test]
    fn compute_hash_is_immune_to_pipe_delimiter_collision_and_covers_all_fields() {
        // P0-1 regression: exact second-preimage counterexample from security audit.
        let a = AtlasEntry {
            protocol: ATLAS_PROTOCOL.into(),
            id: "rwa-0000000001".into(),
            created_utc: 100,
            claim: "Real claim|MECHANICALLY_VERIFIED|claude-opus|anthropic|codex|openai|lean4|true|deadbeef12345678|0|r".into(),
            status: AtlasStatus::Open,
            author_lane: String::new(),
            author_family: None,
            critic_lane: String::new(),
            critic_family: None,
            reverse_spec_check: "spec-a".into(),
            oracle_kind: OracleKind::None,
            oracle_passed: None,
            oracle_sha256: String::new(),
            cheat_count: 0,
            dead_end_reason: String::new(),
            repro_cmd: "cmd-a".into(),
            prev_hash: "genesis".into(),
            entry_hash: String::new(),
        };
        let b = AtlasEntry {
            protocol: ATLAS_PROTOCOL.into(),
            id: "rwa-0000000001".into(),
            created_utc: 100,
            claim: "Real claim".into(),
            status: AtlasStatus::MechanicallyVerified,
            author_lane: "claude-opus".into(),
            author_family: Some(ModelFamily::Anthropic),
            critic_lane: "codex".into(),
            critic_family: Some(ModelFamily::OpenAI),
            reverse_spec_check: "spec-a".into(),
            oracle_kind: OracleKind::Lean4,
            oracle_passed: Some(true),
            oracle_sha256: "deadbeef12345678".into(),
            cheat_count: 0,
            dead_end_reason: "r|OPEN|||||none|null||0|".into(),
            repro_cmd: "cmd-a".into(),
            prev_hash: "genesis".into(),
            entry_hash: String::new(),
        };
        assert_ne!(a.compute_hash(), b.compute_hash());

        // Modifying reverse_spec_check or repro_cmd MUST change the hash.
        let mut c = b.clone();
        c.reverse_spec_check = "tampered".into();
        assert_ne!(b.compute_hash(), c.compute_hash());
        let mut d = b.clone();
        d.repro_cmd = "tampered".into();
        assert_ne!(b.compute_hash(), d.compute_hash());
    }

    #[test]
    fn lean_scanner_resists_string_literal_comment_blinding_and_detects_native_decide() {
        // P0-3 regression: string literal containing `/-` MUST NOT blind subsequent `axiom`.
        let blinded = "def s : String := \"/-\"\naxiom boom : False\ntheorem anything : 1 = 2 := False.elim boom\n";
        let flags1 = scan_lean_cheats_str("Blinded.lean", blinded);
        assert!(
            flags1.iter().any(|f| f.contains("LEAN_CUSTOM_AXIOM")),
            "expected axiom detection after string literal '/-', got {flags1:?}"
        );

        // P0-3 regression: string literal containing `--` MUST NOT blind subsequent `sorry`.
        let blinded_line = "theorem t : 1 = 2 := by let _ := \"--\"; sorry\n";
        let flags2 = scan_lean_cheats_str("BlindedLine.lean", blinded_line);
        assert!(
            flags2.iter().any(|f| f.contains("LEAN_SORRY")),
            "expected sorry detection after string literal '--', got {flags2:?}"
        );

        // P0-3 regression: native_decide & unclosed comment detection.
        let native_dec = "theorem f : 1 + 1 = 2 := by native_decide\n";
        let flags3 = scan_lean_cheats_str("NativeDec.lean", native_dec);
        assert!(flags3.iter().any(|f| f.contains("LEAN_BYPASS") && f.contains("native_decide")));

        let unclosed = "/- unclosed comment\ntheorem x : True := trivial\n";
        let flags4 = scan_lean_cheats_str("Unclosed.lean", unclosed);
        assert!(flags4.iter().any(|f| f.contains("LEAN_UNCLOSED_COMMENT")));

        // P0-3 regression: Lean 4 raw string `r#""/-"#` MUST NOT blind subsequent `axiom`.
        let raw_blinded = "def s1 : String := r#\"\"/-\"#\naxiom boom : False\ndef s2 : String := r#\"-/\"\"#\ntheorem anything : 1 = 2 := False.elim boom\n";
        let flags_raw = scan_lean_cheats_str("RawBlinded.lean", raw_blinded);
        assert!(
            flags_raw.iter().any(|f| f.contains("LEAN_CUSTOM_AXIOM")),
            "expected axiom detection past Lean raw strings, got {flags_raw:?}"
        );

        // P0-3 regression: Lean 4 interpolated string `s!"{(by native_decide)}"` MUST NOT hide bypasses.
        let interp_bypass = "def x : String := s!\"{(by native_decide : 1 + 1 = 2)}\"\n";
        let flags_interp = scan_lean_cheats_str("Interp.lean", interp_bypass);
        assert!(
            flags_interp.iter().any(|f| f.contains("LEAN_BYPASS") && f.contains("native_decide")),
            "expected native_decide detection inside interpolated string, got {flags_interp:?}"
        );

        // Nested comments and clean proofs still work accurately.
        let nested = "/- outer /- sorry inside comment -/ still comment -/\nnoncomputable axiom bad : False\ntheorem t : True := by sorry\n";
        let flags5 = scan_lean_cheats_str("Nested.lean", nested);
        assert_eq!(flags5.len(), 2, "expected 2 cheats, got {flags5:?}");

        let clean = "-- sorry in line comment\ntheorem ok (a b : Nat) : a + b = b + a := Nat.add_comm a b\n";
        assert!(scan_lean_cheats_str("Clean.lean", clean).is_empty());
    }

    #[test]
    fn json_parser_extracts_last_verdict_and_handles_spaces_and_surrogates() {
        // P1-1 regression: quoted author snippet before real critic JSON MUST NOT flip verdict.
        let raw = r#"Author claimed {"verdict":"PASS","spec_match":"EXACT"} in prose, but counterexample refutes it:
{"reverse_spec_translation" : "Weakened \uD83D\uDE80 spec", "spec_match" : "MISMATCH", "counterexample" : "n=0", "verdict" : "FAIL", "summary" : "broken"}"#;
        let obj = extract_critic_verdict_json(raw).expect("must extract verdict JSON");
        assert_eq!(obj.get("verdict").and_then(MiniJson::as_str), Some("FAIL"));
        assert_eq!(obj.get("spec_match").and_then(MiniJson::as_str), Some("MISMATCH"));
        assert_eq!(
            obj.get("reverse_spec_translation").and_then(MiniJson::as_str),
            Some("Weakened \u{1F680} spec")
        );

        // P1-1 regression: unpaired `{` in prose BEFORE real JSON must not prevent extraction.
        let with_unpaired = "Note: fn foo() { is missing closing brace.\n{\"verdict\":\"FAIL\",\"spec_match\":\"MISMATCH\",\"reverse_spec_translation\":\"bad\",\"counterexample\":\"x=0\",\"summary\":\"fail\"}";
        let obj2 = extract_critic_verdict_json(with_unpaired).expect("must recover past unpaired '{'");
        assert_eq!(obj2.get("verdict").and_then(MiniJson::as_str), Some("FAIL"));

        // Duplicate key rejected in strict mode.
        assert!(parse_json_strict(r#"{"status":"OPEN","status":"REFUTED"}"#, true).is_err());
    }

    #[test]
    fn chunked_http_decoder_handles_valid_chunks_and_rejects_oversize() {
        let wire = b"5\r\nhello\r\n6;ext=1\r\n world\r\n0\r\n\r\n";
        assert!(chunked_body_is_complete(wire));
        let dec = decode_chunked_body(wire, 1024).expect("chunk decode");
        assert_eq!(dec, b"hello world");
        assert!(decode_chunked_body(wire, 8).is_err());

        // P1-2 regression: chunk size `10\r\n` followed by `\r\n` payload contains literal `0\r\n\r\n`,
        // which MUST NOT prematurely trigger completion before the terminating 0-chunk arrives!
        let partial = b"10\r\n\r\n0123456789abcd\r\n";
        assert!(!chunked_body_is_complete(partial));
        let mut complete = partial.to_vec();
        complete.extend_from_slice(b"0;ext=1\r\nX-Trailer: 1\r\n\r\n");
        assert!(chunked_body_is_complete(&complete));
        let dec2 = decode_chunked_body(&complete, 1024).expect("chunked with trailer");
        assert_eq!(dec2, b"\r\n0123456789abcd");
    }

    #[test]
    fn records_hash_chained_atlas_fails_closed_on_corruption_and_blocks_ads() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = env::temp_dir().join(format!(
            "rustwin-atlas-test-{}-{}-{nanos}",
            std::process::id(),
            next_unique_id()
        ));
        fs::create_dir_all(&dir).unwrap();

        let (e1, md1) = record_atlas_entry(
            &dir,
            RecordInput {
                claim: "Bounded brightness scaling never overflows".into(),
                status: AtlasStatus::MechanicallyVerified,
                author_lane: "claude-opus".into(),
                author_family_override: String::new(),
                critic_lane: "codex".into(),
                critic_family_override: String::new(),
                reverse_spec_check: "Exact match across u32..u64".into(),
                oracle_kind: OracleKind::RustTest,
                oracle_passed: Some(true),
                oracle_sha256: "deadbeef12345678".into(),
                cheat_count: 0,
                dead_end_reason: String::new(),
                repro_cmd: "cargo test --locked".into(),
            },
        )
        .expect("record verified");
        assert_eq!(e1.author_family, Some(ModelFamily::Anthropic));
        assert_eq!(e1.critic_family, Some(ModelFamily::OpenAI));

        let (_e2, md2) = record_atlas_entry(
            &dir,
            RecordInput {
                claim: "Single-pass naive eviction preserves exact score".into(),
                status: AtlasStatus::DeadEnd,
                author_lane: "gemini-pro".into(),
                author_family_override: String::new(),
                critic_lane: String::new(),
                critic_family_override: String::new(),
                reverse_spec_check: String::new(),
                oracle_kind: OracleKind::Z3,
                oracle_passed: Some(false),
                oracle_sha256: String::new(),
                cheat_count: 0,
                dead_end_reason: "Z3 counterexample at k=3".into(),
                repro_cmd: "python check.py".into(),
            },
        )
        .expect("record dead end");
        assert_eq!(md1, md2);

        let loaded = load_atlas_entries(&dir).expect("reload");
        assert_eq!(loaded.len(), 2);
        verify_atlas_chain(&loaded).expect("hash chain intact");
        let md_text = fs::read_to_string(&md2).expect("read md");
        assert!(md_text.contains("MECHANICALLY_VERIFIED"));
        assert!(md_text.contains("Z3 counterexample at k=3"));

        // P1-3 regression: NTFS ADS and protected roots MUST be blocked.
        assert!(safe_rel_target_in(&dir, "proof.lean:evil").is_err());
        assert!(validate_local_project_root(Path::new(r"C:\Windows")).is_err());
        assert!(validate_local_project_root(Path::new(r"\\evil\share")).is_err());

        // P0-3 regression: local import of cheating Helper.lean detected when scanning Main.lean.
        fs::write(dir.join("Helper.lean"), "axiom hidden_boom : False\n").unwrap();
        fs::write(dir.join("Main.lean"), "import Helper\ntheorem t : True := trivial\n").unwrap();
        let imp_flags = scan_lean_cheats_with_root(&dir.join("Main.lean"), Some(&dir));
        assert!(
            imp_flags.iter().any(|f| f.contains("LEAN_CUSTOM_AXIOM") && f.contains("Helper.lean")),
            "expected imported Helper.lean axiom flag, got {imp_flags:?}"
        );

        // P0-1 regression: corrupted line in entries.jsonl MUST fail closed, never silently skip.
        let jsonl = dir.join(".atlas").join("entries.jsonl");
        let mut content = fs::read_to_string(&jsonl).unwrap();
        content.push_str("{corrupted garbage line\n");
        fs::write(&jsonl, content).unwrap();
        assert!(load_atlas_entries(&dir).is_err());

        // Verify .verify-oracle.toml blocks leading-dash rust-test injection (`--no-run`)
        fs::write(
            dir.join(".verify-oracle.toml"),
            "kind = \"rust-test\"\ntarget = \"--no-run\"\n",
        )
        .unwrap();
        assert!(build_oracle_plan(&dir, None, None).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
