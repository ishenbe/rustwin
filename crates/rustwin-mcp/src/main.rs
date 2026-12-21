//! `rustwin-mcp` -- Zero-Crate Agent-Native OS MCP Server for Windows 11 (RustWin OS 2.0).
//!
//! - **0 external crates** (depends exclusively on workspace `rustwin-vram`).
//! - **Safe by default**: read-only + `dry_run: true`; live OS mutations require `--allow-mutations`.
//! - **Constitutional Firewalls (Doctrine 3.0)**:
//!   - Taint-Barrier hard-denies mutating calls from `"untrusted"` web/document contexts.
//!   - Immutable Control Plane Guard protects MCP configs, `Program Files\RustWin`, `System32`,
//!     `\Run` persistence keys, and `.git/hooks`.
//!   - Deterministic SHA-256 tool manifest pinning (`--print-manifest`) prevents MCP rug-pulls.

mod json;
mod security;

use std::io::{self, BufRead, Read, Write};
use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use json::{JsonVal, MAX_JSON_BYTES, parse_json};
use rustwin_vram::lease::{
    CAP_LEASE_PROTOCOL, EffectClass, EnforcementMode, LeaseBroker, TaintSource,
};
use security::{
    ExecutionMode, ImmutableControlPlaneGuard, TaintLevel, TaintPolicy, ToolAccess, sha256_hex,
};

const PROTOCOL_VERSION: &str = "2025-03-26";
const SERVER_NAME: &str = "rustwin-mcp";
const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Runtime RustWin control-plane & executable directories protected on live Windows hosts.
#[cfg(windows)]
pub(crate) fn runtime_protected_roots() -> Vec<std::path::PathBuf> {
    let mut roots = Vec::with_capacity(7);
    roots.push(rustwin_vram::paths::local_appdata_root());
    roots.push(rustwin_vram::paths::data_dir());
    roots.push(rustwin_vram::paths::install_dir());
    let recovery = rustwin_vram::paths::program_data_recovery_dir();
    if let Some(parent) = recovery.parent() {
        roots.push(parent.to_path_buf());
    }
    roots.push(recovery);
    roots.push(rustwin_vram::paths::program_data_elevated_dir());
    if let Some(pd) = std::env::var_os("ProgramData") {
        roots.push(std::path::PathBuf::from(pd).join("RustWin"));
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(parent) = exe.parent()
    {
        roots.push(parent.to_path_buf());
    }
    roots
}

/// Runtime configuration & in-memory `cap-lease/1` HMAC-SHA256 broker for the stdio MCP server.
pub struct ServerState {
    pub allow_mutations: bool,
    pub allow_self_lease: bool,
    pub broker: Mutex<LeaseBroker>,
}

impl ServerState {
    pub fn new(allow_mutations: bool) -> Self {
        Self::new_with_options(allow_mutations, false)
    }

    pub fn new_with_options(allow_mutations: bool, allow_self_lease: bool) -> Self {
        Self {
            allow_mutations,
            allow_self_lease,
            broker: Mutex::new(LeaseBroker::new()),
        }
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Static descriptor for a registered MCP tool.
struct ToolDef {
    name: &'static str,
    category: &'static str,
    keywords: &'static [&'static str],
    description: &'static str,
    access: ToolAccess,
    destructive: bool,
    schema_fn: fn() -> JsonVal,
}

/// Clean adapter hook trait for upcoming RustWin 2.0 modules (`doctor`, `display`, `locksmith`)
/// being built in parallel in `rustwin-vram`.
#[allow(dead_code)]
pub trait ToolExtensionAdapter {
    fn namespace(&self) -> &'static str;
    fn tools(&self) -> Vec<JsonVal>;
    fn invoke(
        &self,
        tool_name: &str,
        args: &JsonVal,
        mode: ExecutionMode,
    ) -> Result<(String, JsonVal), String>;
}

const TOOL_CATALOG: &[ToolDef] = &[
    ToolDef {
        name: "rustwin_search_tools",
        category: "discovery",
        keywords: &["search", "discover", "tools", "catalog", "schema", "manifest"],
        description: "Progressive tool discovery: search RustWin OS MCP tools by keyword or category to minimize agent context tokens.",
        access: ToolAccess::ReadOnly,
        destructive: false,
        schema_fn: schema_search_tools,
    },
    ToolDef {
        name: "rustwin_gpu_status",
        category: "gpu",
        keywords: &["gpu", "vram", "lease", "dxgi", "telemetry", "nvidia", "rtx", "status"],
        description: "Read-only live GPU VRAM & gpu-lease/1 arbitration status via rustwind IPC with local DXGI fallback.",
        access: ToolAccess::ReadOnly,
        destructive: false,
        schema_fn: schema_empty_obj,
    },
    ToolDef {
        name: "rustwin_gpu_lease",
        category: "gpu",
        keywords: &["gpu", "lease", "acquire", "renew", "release", "vram", "yield"],
        description: "Acquire, renew, or release a cooperative gpu-lease/1 VRAM lease (mutating; dry_run defaults to true, enforces Taint-Barrier).",
        access: ToolAccess::Mutating,
        destructive: false,
        schema_fn: schema_gpu_lease,
    },
    ToolDef {
        name: "rustwin_gguf_fit",
        category: "ai",
        keywords: &["gguf", "llm", "model", "fit", "vram", "kv", "quant", "llama"],
        description: "Zero-crate GGUF v2/v3 header inspection and live GPU VRAM fit check with exact KV-cache and -ngl guidance.",
        access: ToolAccess::ReadOnly,
        destructive: false,
        schema_fn: schema_gguf_fit,
    },
    ToolDef {
        name: "rustwin_drift_security",
        category: "security",
        keywords: &["drift", "persistence", "security", "hygiene", "defender", "bitlocker", "audit"],
        description: "Read-only Declarative OS Drift, persistence startup diff, and Windows Security Hygiene posture snapshot.",
        access: ToolAccess::ReadOnly,
        destructive: false,
        schema_fn: schema_empty_obj,
    },
    ToolDef {
        name: "rustwin_profile",
        category: "profiles",
        keywords: &["profile", "workstation", "gaming", "local-ai", "focus", "mode", "power"],
        description: "Query active Contextual Workspace Profile (read-only) or apply a profile (mutating; dry_run defaults to true, enforces Taint-Barrier).",
        access: ToolAccess::Mutating,
        destructive: false,
        schema_fn: schema_profile,
    },
    ToolDef {
        name: "rustwin_autopilot",
        category: "gpu",
        keywords: &["autopilot", "vram", "auto-yield", "gaming", "ollama", "llama"],
        description: "Query Zero-Config VRAM Autopilot status (read-only) or enable/disable it (mutating; dry_run defaults to true, enforces Taint-Barrier).",
        access: ToolAccess::Mutating,
        destructive: false,
        schema_fn: schema_autopilot,
    },
    ToolDef {
        name: "rustwin_policy_check",
        category: "security",
        keywords: &["policy", "guard", "control-plane", "path", "immutable", "firewall", "safety"],
        description: "Check whether a target file or registry path is protected by the Immutable Control Plane Guard.",
        access: ToolAccess::ReadOnly,
        destructive: false,
        schema_fn: schema_policy_check,
    },
    ToolDef {
        name: "rustwin_circuit_breakers",
        category: "doctor",
        keywords: &["circuit", "breaker", "vram", "commit", "disk", "devices", "sovereignty", "path", "health"],
        description: "Read-only hardware circuit-breakers (VRAM/Commit/Disk), problem PnP devices count, Windows sovereignty status, and user PATH audit.",
        access: ToolAccess::ReadOnly,
        destructive: false,
        schema_fn: schema_empty_obj,
    },
    ToolDef {
        name: "rustwin_doctor",
        category: "doctor",
        keywords: &["doctor", "triage", "repair", "winget", "store", "update", "audio", "network", "wsl", "gaming"],
        description: "Windows 11 Self-Healing Doctor: triage all/single diagnostic card (read-only) or repair a card (mutating; dry_run defaults to true).",
        access: ToolAccess::Mutating,
        destructive: true,
        schema_fn: schema_doctor,
    },
    ToolDef {
        name: "rustwin_display_control",
        category: "display",
        keywords: &["display", "monitor", "ddc", "brightness", "input", "vcp", "layout", "windows"],
        description: "DDC/CI monitor & window layout control: list/layout_snapshot (read-only) or set_brightness/set_input/layout_save/layout_restore (mutating; dry_run defaults to true).",
        access: ToolAccess::Mutating,
        destructive: false,
        schema_fn: schema_display_control,
    },
    ToolDef {
        name: "rustwin_file_locksmith",
        category: "locksmith",
        keywords: &["locksmith", "file", "lock", "handle", "restart-manager", "delete", "posix"],
        description: "Inspect processes locking a file (read-only) or perform POSIX delete (mutating; dry_run defaults to true, enforces Immutable Control Plane Guard and cap-lease/1 ReversibleFs lease).",
        access: ToolAccess::Mutating,
        destructive: true,
        schema_fn: schema_file_locksmith,
    },
    ToolDef {
        name: "rustwin_sandbox_run",
        category: "sandbox",
        keywords: &["sandbox", "appcontainer", "wsb", "honeypot", "isolation", "job-object"],
        description: "OS-enforced AppContainer & Windows Sandbox honeypot: status/wsb_xml (read-only) or appcontainer execution (mutating; dry_run defaults to true).",
        access: ToolAccess::Mutating,
        destructive: true,
        schema_fn: schema_sandbox_run,
    },
    ToolDef {
        name: "rustwin_ai_undo",
        category: "undo",
        keywords: &["undo", "receipt", "journal", "sha256", "diff", "preview", "commit", "rollback"],
        description: "Cryptographically chained ai-receipt/1 file write & undo journal: list/verify/preview (read-only) or commit_write/undo (mutating; dry_run defaults to true, enforces Immutable Control Plane Guard).",
        access: ToolAccess::Mutating,
        destructive: true,
        schema_fn: schema_ai_undo,
    },
    ToolDef {
        name: "rustwin_radar_hung",
        category: "radar",
        keywords: &["radar", "processes", "ntquery", "hung", "windows", "close", "ram", "handles"],
        description: "Zero-OpenProcess NT process radar & hung window scanner: processes/hung (read-only) or graceful_close (mutating; dry_run defaults to true, blocks critical system processes).",
        access: ToolAccess::Mutating,
        destructive: false,
        schema_fn: schema_radar_hung,
    },
    ToolDef {
        name: "rustwin_atlas_status",
        category: "atlas",
        keywords: &["atlas", "verify", "cross-vendor", "family", "lean4", "z3", "chain", "formal"],
        description: "Read-only atlas/1 Verification Atlas status, SHA-256 chain check, redacted formal verifier availability (Lean 4/Lake/Cargo/Python/CLIs), and optional author/critic vendor-family isolation check.",
        access: ToolAccess::ReadOnly,
        destructive: false,
        schema_fn: schema_atlas_status,
    },
    ToolDef {
        name: "rustwin_atlas_oracle",
        category: "atlas",
        keywords: &["atlas", "oracle", "lean4", "z3", "pytest", "cargo", "verify", "formal", "proof"],
        description: "Deterministic allowlisted mechanical oracle (lean4, z3, pytest, rust-check, rust-test) with fail-closed Lean 4 anti-cheat scanner. Unsandboxed python-script execution is blocked over MCP. dry_run defaults to true (plan + static scan); live execution requires --allow-mutations, clean taint, and a cap-lease/1 ProcessControl lease.",
        access: ToolAccess::Mutating,
        destructive: true,
        schema_fn: schema_atlas_oracle,
    },
    ToolDef {
        name: "rustwin_atlas_record",
        category: "atlas",
        keywords: &["atlas", "record", "dead-end", "refuted", "verified", "claim", "markdown", "audit"],
        description: "Record a length-prefixed SHA-256 hash-chained atlas/1 verification claim (enforcing author_family != critic_family and mechanical oracle invariants) and atomically export docs/VERIFICATION_ATLAS.md. dry_run defaults to true; live write requires --allow-mutations, clean taint, and a cap-lease/1 ReversibleFs lease.",
        access: ToolAccess::Mutating,
        destructive: false,
        schema_fn: schema_atlas_record,
    },
];

fn schema_empty_obj() -> JsonVal {
    JsonVal::obj(vec![
        ("type", JsonVal::str("object")),
        ("properties", JsonVal::obj(vec![])),
        ("additionalProperties", JsonVal::Bool(false)),
    ])
}

fn schema_search_tools() -> JsonVal {
    JsonVal::obj(vec![
        ("type", JsonVal::str("object")),
        (
            "properties",
            JsonVal::obj(vec![
                (
                    "query",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("string")),
                        ("description", JsonVal::str("Optional keyword substring to match against tool names, descriptions, and tags.")),
                    ]),
                ),
                (
                    "category",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("string")),
                        ("description", JsonVal::str("Optional category filter: discovery, gpu, ai, security, profiles, doctor, display, locksmith, sandbox, undo, radar, atlas.")),
                    ]),
                ),
                (
                    "include_schema",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("boolean")),
                        ("description", JsonVal::str("Include full JSON inputSchema for each match (default: false).")),
                    ]),
                ),
            ]),
        ),
    ])
}

fn schema_gpu_lease() -> JsonVal {
    JsonVal::obj(vec![
        ("type", JsonVal::str("object")),
        (
            "properties",
            JsonVal::obj(vec![
                (
                    "action",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("string")),
                        (
                            "enum",
                            JsonVal::Array(vec![
                                JsonVal::str("acquire"),
                                JsonVal::str("renew"),
                                JsonVal::str("release"),
                            ]),
                        ),
                    ]),
                ),
                (
                    "holder",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("string")),
                        ("description", JsonVal::str("Logical lease holder name (default: mcp-agent).")),
                    ]),
                ),
                (
                    "priority",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("string")),
                        ("description", JsonVal::str("Priority tier: compute, game, background (default: compute).")),
                    ]),
                ),
                (
                    "ttl_secs",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("integer")),
                        ("description", JsonVal::str("Lease TTL in seconds (5..=3600, default: 60).")),
                    ]),
                ),
                (
                    "requested_mib",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("integer")),
                        ("description", JsonVal::str("Estimated VRAM demand in MiB (optional).")),
                    ]),
                ),
                (
                    "gpu_lease_id",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("integer")),
                        ("description", JsonVal::str("GPU gpu-lease/1 lease ID required for action='renew' or 'release' (distinct from capability lease_id).")),
                    ]),
                ),
                (
                    "lease_id",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("integer")),
                        ("description", JsonVal::str("Broker-issued cap-lease/1 capability lease_id required for live (dry_run: false) ProcessControl GPU lease mutations.")),
                    ]),
                ),
                (
                    "broker_mac",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("string")),
                        ("description", JsonVal::str("Broker-issued cap-lease/1 HMAC-SHA256 MAC hex required for live (dry_run: false) ProcessControl GPU lease mutations.")),
                    ]),
                ),
                (
                    "yield_ai",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("boolean")),
                        ("description", JsonVal::str("Request cooperative AI runtime yield on acquire (default: false).")),
                    ]),
                ),
                (
                    "manual",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("boolean")),
                        ("description", JsonVal::str("Create TTL-only manual lease unbound to MCP server PID (default: false).")),
                    ]),
                ),
                (
                    "dry_run",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("boolean")),
                        ("description", JsonVal::str("Preview the IPC lease operation without mutating state.")),
                    ]),
                ),
            ]),
        ),
        ("required", JsonVal::Array(vec![JsonVal::str("action")])),
    ])
}

fn schema_gguf_fit() -> JsonVal {
    JsonVal::obj(vec![
        ("type", JsonVal::str("object")),
        (
            "properties",
            JsonVal::obj(vec![
                (
                    "path",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("string")),
                        ("description", JsonVal::str("Absolute path to a local .gguf model file.")),
                    ]),
                ),
                (
                    "context_tokens",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("integer")),
                        ("description", JsonVal::str("Target context length in tokens (default: 8192).")),
                    ]),
                ),
                (
                    "kv_quant",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("string")),
                        (
                            "enum",
                            JsonVal::Array(vec![
                                JsonVal::str("fp16"),
                                JsonVal::str("q8_0"),
                                JsonVal::str("q4_0"),
                            ]),
                        ),
                        ("description", JsonVal::str("KV-cache quantization (default: fp16).")),
                    ]),
                ),
            ]),
        ),
        ("required", JsonVal::Array(vec![JsonVal::str("path")])),
    ])
}

fn schema_profile() -> JsonVal {
    JsonVal::obj(vec![
        ("type", JsonVal::str("object")),
        (
            "properties",
            JsonVal::obj(vec![
                (
                    "action",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("string")),
                        (
                            "enum",
                            JsonVal::Array(vec![JsonVal::str("status"), JsonVal::str("apply")]),
                        ),
                    ]),
                ),
                (
                    "profile",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("string")),
                        ("description", JsonVal::str("Target profile for apply: workstation, gaming, local-ai, focus.")),
                    ]),
                ),
                (
                    "lease_id",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("integer")),
                        ("description", JsonVal::str("Broker-issued cap-lease/1 lease_id required for live (dry_run: false) ReversibleRegistry profile apply.")),
                    ]),
                ),
                (
                    "broker_mac",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("string")),
                        ("description", JsonVal::str("Broker-issued HMAC-SHA256 MAC hex required for live (dry_run: false) ReversibleRegistry profile apply.")),
                    ]),
                ),
                (
                    "dry_run",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("boolean")),
                        ("description", JsonVal::str("Preview profile changes without mutating OS state.")),
                    ]),
                ),
            ]),
        ),
        ("required", JsonVal::Array(vec![JsonVal::str("action")])),
    ])
}

fn schema_autopilot() -> JsonVal {
    JsonVal::obj(vec![
        ("type", JsonVal::str("object")),
        (
            "properties",
            JsonVal::obj(vec![
                (
                    "action",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("string")),
                        (
                            "enum",
                            JsonVal::Array(vec![JsonVal::str("status"), JsonVal::str("set")]),
                        ),
                    ]),
                ),
                (
                    "enabled",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("boolean")),
                        ("description", JsonVal::str("Desired VRAM Autopilot state when action is 'set'.")),
                    ]),
                ),
                (
                    "lease_id",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("integer")),
                        ("description", JsonVal::str("Broker-issued cap-lease/1 lease_id required for live (dry_run: false) ReversibleRegistry autopilot set.")),
                    ]),
                ),
                (
                    "broker_mac",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("string")),
                        ("description", JsonVal::str("Broker-issued HMAC-SHA256 MAC hex required for live (dry_run: false) ReversibleRegistry autopilot set.")),
                    ]),
                ),
                (
                    "dry_run",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("boolean")),
                        ("description", JsonVal::str("Preview autopilot toggle without mutating OS state.")),
                    ]),
                ),
            ]),
        ),
        ("required", JsonVal::Array(vec![JsonVal::str("action")])),
    ])
}

fn schema_policy_check() -> JsonVal {
    JsonVal::obj(vec![
        ("type", JsonVal::str("object")),
        (
            "properties",
            JsonVal::obj(vec![
                (
                    "action",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("string")),
                        (
                            "enum",
                            JsonVal::Array(vec![
                                JsonVal::str("check"),
                                JsonVal::str("issue_lease"),
                                JsonVal::str("revoke_lease"),
                            ]),
                        ),
                        ("description", JsonVal::str("Action: 'check' (default) evaluates path protection; 'issue_lease' mints a cap-lease/1 HMAC-SHA256 lease; 'revoke_lease' revokes an active lease.")),
                    ]),
                ),
                (
                    "path",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("string")),
                        ("description", JsonVal::str("Target filesystem or registry path to evaluate for action='check'.")),
                    ]),
                ),
                (
                    "ttl_secs",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("integer")),
                        ("description", JsonVal::str("Lease TTL in seconds for action='issue_lease' (0..=3600, default: 60).")),
                    ]),
                ),
                (
                    "max_actions",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("integer")),
                        ("description", JsonVal::str("Maximum authorized actions for action='issue_lease' (1..=100, default: 10).")),
                    ]),
                ),
                (
                    "taint_source",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("string")),
                        ("description", JsonVal::str("Taint origin: local_user, broker, voice, web, document, external_mcp (downgraded to web if caller taint is untrusted).")),
                    ]),
                ),
                (
                    "enforcement",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("string")),
                        (
                            "enum",
                            JsonVal::Array(vec![
                                JsonVal::str("os_enforced_appcontainer"),
                                JsonVal::str("advisory"),
                            ]),
                        ),
                    ]),
                ),
                (
                    "allowed_effects",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("array")),
                        ("items", JsonVal::obj(vec![("type", JsonVal::str("string"))])),
                        ("description", JsonVal::str("Allowed EffectClass values (default: [read_only, reversible_fs, reversible_registry, process_control]). Unrecognized values fail closed with INVALID_EFFECT.")),
                    ]),
                ),
                (
                    "lease_id",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("integer")),
                        ("description", JsonVal::str("Lease ID to revoke for action='revoke_lease'.")),
                    ]),
                ),
            ]),
        ),
    ])
}

fn schema_doctor() -> JsonVal {
    JsonVal::obj(vec![
        ("type", JsonVal::str("object")),
        (
            "properties",
            JsonVal::obj(vec![
                (
                    "action",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("string")),
                        (
                            "enum",
                            JsonVal::Array(vec![JsonVal::str("triage"), JsonVal::str("repair")]),
                        ),
                    ]),
                ),
                (
                    "card",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("string")),
                        ("description", JsonVal::str("Optional card ID for triage (omit for all), required for repair: store_winget, windows_update, audio_bt_spooler, network_dns_smb, wsl_vmmem, gaming_focus.")),
                    ]),
                ),
                (
                    "lease_id",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("integer")),
                        ("description", JsonVal::str("Broker-issued cap-lease/1 lease_id required for live (dry_run: false) ReversibleRegistry doctor repair.")),
                    ]),
                ),
                (
                    "broker_mac",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("string")),
                        ("description", JsonVal::str("Broker-issued HMAC-SHA256 MAC hex required for live (dry_run: false) ReversibleRegistry doctor repair.")),
                    ]),
                ),
                (
                    "dry_run",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("boolean")),
                        ("description", JsonVal::str("Preview repair plan without mutating OS state (default: true).")),
                    ]),
                ),
            ]),
        ),
        ("required", JsonVal::Array(vec![JsonVal::str("action")])),
    ])
}

fn schema_display_control() -> JsonVal {
    JsonVal::obj(vec![
        ("type", JsonVal::str("object")),
        (
            "properties",
            JsonVal::obj(vec![
                (
                    "action",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("string")),
                        (
                            "enum",
                            JsonVal::Array(vec![
                                JsonVal::str("list"),
                                JsonVal::str("layout_snapshot"),
                                JsonVal::str("set_brightness"),
                                JsonVal::str("set_input"),
                                JsonVal::str("layout_save"),
                                JsonVal::str("layout_restore"),
                            ]),
                        ),
                    ]),
                ),
                (
                    "monitor_index",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("integer")),
                        ("description", JsonVal::str("Zero-based physical monitor index for set_brightness / set_input.")),
                    ]),
                ),
                (
                    "percent",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("integer")),
                        ("description", JsonVal::str("Target brightness percentage (0..=100) for set_brightness.")),
                    ]),
                ),
                (
                    "vcp_input_code",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("integer")),
                        ("description", JsonVal::str("DDC/CI VCP 0x60 input source code (e.g. 15=DP1, 17=HDMI1) for set_input.")),
                    ]),
                ),
                (
                    "lease_id",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("integer")),
                        ("description", JsonVal::str("Broker-issued cap-lease/1 lease_id required for live (dry_run: false) display/layout mutations.")),
                    ]),
                ),
                (
                    "broker_mac",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("string")),
                        ("description", JsonVal::str("Broker-issued HMAC-SHA256 MAC hex required for live (dry_run: false) display/layout mutations.")),
                    ]),
                ),
                (
                    "dry_run",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("boolean")),
                        ("description", JsonVal::str("Preview display/layout mutation without applying (default: true).")),
                    ]),
                ),
            ]),
        ),
        ("required", JsonVal::Array(vec![JsonVal::str("action")])),
    ])
}

fn schema_file_locksmith() -> JsonVal {
    JsonVal::obj(vec![
        ("type", JsonVal::str("object")),
        (
            "properties",
            JsonVal::obj(vec![
                (
                    "action",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("string")),
                        (
                            "enum",
                            JsonVal::Array(vec![
                                JsonVal::str("locks"),
                                JsonVal::str("delete_posix"),
                            ]),
                        ),
                    ]),
                ),
                (
                    "path",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("string")),
                        ("description", JsonVal::str("Target file path to inspect or POSIX-delete.")),
                    ]),
                ),
                (
                    "lease_id",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("integer")),
                        ("description", JsonVal::str("Broker-issued cap-lease/1 lease_id required for live (dry_run: false) ReversibleFs delete_posix.")),
                    ]),
                ),
                (
                    "broker_mac",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("string")),
                        ("description", JsonVal::str("Broker-issued HMAC-SHA256 MAC hex required for live (dry_run: false) ReversibleFs delete_posix.")),
                    ]),
                ),
                (
                    "dry_run",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("boolean")),
                        ("description", JsonVal::str("Preview POSIX delete without deleting the file (default: true).")),
                    ]),
                ),
            ]),
        ),
        (
            "required",
            JsonVal::Array(vec![JsonVal::str("action"), JsonVal::str("path")]),
        ),
    ])
}

fn schema_sandbox_run() -> JsonVal {
    JsonVal::obj(vec![
        ("type", JsonVal::str("object")),
        (
            "properties",
            JsonVal::obj(vec![
                (
                    "action",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("string")),
                        (
                            "enum",
                            JsonVal::Array(vec![
                                JsonVal::str("status"),
                                JsonVal::str("wsb_xml"),
                                JsonVal::str("appcontainer"),
                            ]),
                        ),
                    ]),
                ),
                (
                    "ro_host_folder",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("string")),
                        ("description", JsonVal::str("Absolute host folder mapped read-only into Windows Sandbox for action='wsb_xml'.")),
                    ]),
                ),
                (
                    "exe_path",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("string")),
                        ("description", JsonVal::str("Absolute local .exe path for action='appcontainer'.")),
                    ]),
                ),
                (
                    "args",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("array")),
                        ("items", JsonVal::obj(vec![("type", JsonVal::str("string"))])),
                        ("description", JsonVal::str("Optional command-line arguments for action='appcontainer'.")),
                    ]),
                ),
                (
                    "profile_name",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("string")),
                        ("description", JsonVal::str("Optional AppContainer profile name (default: RustWin.McpSandbox).")),
                    ]),
                ),
                (
                    "work_dir",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("string")),
                        ("description", JsonVal::str("Optional working directory for action='appcontainer'.")),
                    ]),
                ),
                (
                    "timeout_ms",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("integer")),
                        ("description", JsonVal::str("Execution timeout in ms (500..=120000, default: 15000).")),
                    ]),
                ),
                (
                    "memory_limit_mb",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("integer")),
                        ("description", JsonVal::str("Job Object memory cap in MiB (64..=4096, default: 512).")),
                    ]),
                ),
                (
                    "lease_id",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("integer")),
                        ("description", JsonVal::str("Broker-issued cap-lease/1 lease_id required for live (dry_run: false) AppContainer execution.")),
                    ]),
                ),
                (
                    "broker_mac",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("string")),
                        ("description", JsonVal::str("Broker-issued HMAC-SHA256 MAC hex required for live (dry_run: false) AppContainer execution.")),
                    ]),
                ),
                (
                    "dry_run",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("boolean")),
                        ("description", JsonVal::str("Preview AppContainer launch without executing (default: true).")),
                    ]),
                ),
            ]),
        ),
        ("required", JsonVal::Array(vec![JsonVal::str("action")])),
    ])
}

fn schema_ai_undo() -> JsonVal {
    JsonVal::obj(vec![
        ("type", JsonVal::str("object")),
        (
            "properties",
            JsonVal::obj(vec![
                (
                    "action",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("string")),
                        (
                            "enum",
                            JsonVal::Array(vec![
                                JsonVal::str("list"),
                                JsonVal::str("verify"),
                                JsonVal::str("preview"),
                                JsonVal::str("commit_write"),
                                JsonVal::str("undo"),
                            ]),
                        ),
                    ]),
                ),
                (
                    "path",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("string")),
                        ("description", JsonVal::str("Target file path for action='preview' or 'commit_write'.")),
                    ]),
                ),
                (
                    "content",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("string")),
                        ("description", JsonVal::str("UTF-8 content for action='preview' or 'commit_write'.")),
                    ]),
                ),
                (
                    "receipt_id",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("string")),
                        ("description", JsonVal::str("Receipt ID for action='undo'.")),
                    ]),
                ),
                (
                    "lease_id",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("integer")),
                        ("description", JsonVal::str("Broker-issued cap-lease/1 lease_id required for live (dry_run: false) commit_write and undo.")),
                    ]),
                ),
                (
                    "broker_mac",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("string")),
                        ("description", JsonVal::str("Broker-issued HMAC-SHA256 MAC hex required for live (dry_run: false) commit_write and undo.")),
                    ]),
                ),
                (
                    "limit",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("integer")),
                        ("description", JsonVal::str("Max receipts returned for action='list' (1..=100, default: 20).")),
                    ]),
                ),
                (
                    "dry_run",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("boolean")),
                        ("description", JsonVal::str("Preview write or undo without mutating files (default: true).")),
                    ]),
                ),
            ]),
        ),
        ("required", JsonVal::Array(vec![JsonVal::str("action")])),
    ])
}

fn schema_radar_hung() -> JsonVal {
    JsonVal::obj(vec![
        ("type", JsonVal::str("object")),
        (
            "properties",
            JsonVal::obj(vec![
                (
                    "action",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("string")),
                        (
                            "enum",
                            JsonVal::Array(vec![
                                JsonVal::str("processes"),
                                JsonVal::str("hung"),
                                JsonVal::str("graceful_close"),
                            ]),
                        ),
                    ]),
                ),
                (
                    "timeout_ms",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("integer")),
                        ("description", JsonVal::str("SendMessageTimeoutW probe timeout in ms for action='hung' (50..=500, default: 500).")),
                    ]),
                ),
                (
                    "hwnd",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("integer")),
                        ("description", JsonVal::str("Target top-level window handle (HWND) for action='graceful_close'.")),
                    ]),
                ),
                (
                    "process_name",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("string")),
                        ("description", JsonVal::str("Optional process name for critical-system verification on action='graceful_close'.")),
                    ]),
                ),
                (
                    "lease_id",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("integer")),
                        ("description", JsonVal::str("Broker-issued cap-lease/1 lease_id required for live (dry_run: false) ProcessControl graceful_close.")),
                    ]),
                ),
                (
                    "broker_mac",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("string")),
                        ("description", JsonVal::str("Broker-issued HMAC-SHA256 MAC hex required for live (dry_run: false) ProcessControl graceful_close.")),
                    ]),
                ),
                (
                    "dry_run",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("boolean")),
                        ("description", JsonVal::str("Preview graceful_close without posting WM_CLOSE (default: true).")),
                    ]),
                ),
            ]),
        ),
        ("required", JsonVal::Array(vec![JsonVal::str("action")])),
    ])
}

fn schema_atlas_status() -> JsonVal {
    JsonVal::obj(vec![
        ("type", JsonVal::str("object")),
        (
            "properties",
            JsonVal::obj(vec![
                (
                    "project_dir",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("string")),
                        ("description", JsonVal::str("Optional local project root directory to inspect .atlas/entries.jsonl and hash chain.")),
                    ]),
                ),
                (
                    "author_lane",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("string")),
                        ("description", JsonVal::str("Optional author model/lane to validate cross-family isolation against critic_lane.")),
                    ]),
                ),
                (
                    "critic_lane",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("string")),
                        ("description", JsonVal::str("Optional critic model/lane to validate cross-family isolation against author_lane.")),
                    ]),
                ),
            ]),
        ),
    ])
}

fn schema_atlas_oracle() -> JsonVal {
    JsonVal::obj(vec![
        ("type", JsonVal::str("object")),
        (
            "properties",
            JsonVal::obj(vec![
                (
                    "project_dir",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("string")),
                        ("description", JsonVal::str("Local project root directory containing the code/proof or .verify-oracle.toml.")),
                    ]),
                ),
                (
                    "kind",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("string")),
                        (
                            "enum",
                            JsonVal::Array(vec![
                                JsonVal::str("lean4"),
                                JsonVal::str("z3"),
                                JsonVal::str("pytest"),
                                JsonVal::str("rust-check"),
                                JsonVal::str("rust-test"),
                            ]),
                        ),
                        ("description", JsonVal::str("Optional explicit allowlisted oracle kind (auto-detects from .verify-oracle.toml, lakefile, or Cargo.toml when omitted; unsandboxed python-script is blocked over MCP).")),
                    ]),
                ),
                (
                    "target",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("string")),
                        ("description", JsonVal::str("Optional relative file/folder path or safe rust-test filter.")),
                    ]),
                ),
                (
                    "timeout_secs",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("integer")),
                        ("description", JsonVal::str("Execution timeout in seconds (5..=600, default: 180).")),
                    ]),
                ),
                (
                    "lease_id",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("integer")),
                        ("description", JsonVal::str("Broker-issued cap-lease/1 lease_id required for live (dry_run: false) ProcessControl oracle execution.")),
                    ]),
                ),
                (
                    "broker_mac",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("string")),
                        ("description", JsonVal::str("Broker-issued HMAC-SHA256 MAC hex required for live (dry_run: false) ProcessControl oracle execution.")),
                    ]),
                ),
                (
                    "dry_run",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("boolean")),
                        ("description", JsonVal::str("When true (default), builds oracle plan and runs static Lean 4 anti-cheat scan without executing subprocesses.")),
                    ]),
                ),
            ]),
        ),
        ("required", JsonVal::Array(vec![JsonVal::str("project_dir")])),
    ])
}

fn schema_atlas_record() -> JsonVal {
    JsonVal::obj(vec![
        ("type", JsonVal::str("object")),
        (
            "properties",
            JsonVal::obj(vec![
                (
                    "project_dir",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("string")),
                        ("description", JsonVal::str("Local project root directory where .atlas/entries.jsonl and docs/VERIFICATION_ATLAS.md are maintained.")),
                    ]),
                ),
                (
                    "claim",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("string")),
                        ("description", JsonVal::str("Concrete theorem, invariant, benchmark, or engineering claim being recorded.")),
                    ]),
                ),
                (
                    "status",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("string")),
                        (
                            "enum",
                            JsonVal::Array(vec![
                                JsonVal::str("OPEN"),
                                JsonVal::str("CONJECTURED"),
                                JsonVal::str("SINGLE_FAMILY"),
                                JsonVal::str("CROSS_FAMILY_AUDITED"),
                                JsonVal::str("MECHANICALLY_VERIFIED"),
                                JsonVal::str("REFUTED"),
                                JsonVal::str("DEAD_END"),
                            ]),
                        ),
                    ]),
                ),
                (
                    "author_lane",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("string")),
                        ("description", JsonVal::str("Author lane or model identifier (e.g. claude-opus, gemini-pro).")),
                    ]),
                ),
                (
                    "author_family",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("string")),
                        ("description", JsonVal::str("Optional explicit author vendor family (anthropic|openai|google|local_openai); must not contradict author_lane.")),
                    ]),
                ),
                (
                    "critic_lane",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("string")),
                        ("description", JsonVal::str("Independent critic lane from a different vendor family (e.g. codex, local-qwen).")),
                    ]),
                ),
                (
                    "critic_family",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("string")),
                        ("description", JsonVal::str("Optional explicit critic vendor family; must not contradict critic_lane.")),
                    ]),
                ),
                (
                    "oracle_kind",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("string")),
                        ("description", JsonVal::str("Mechanical oracle kind (none|lean4|z3|pytest|python-script|rust-check|rust-test).")),
                    ]),
                ),
                (
                    "oracle_passed",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("boolean")),
                        ("description", JsonVal::str("Required true for MECHANICALLY_VERIFIED.")),
                    ]),
                ),
                (
                    "oracle_sha256",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("string")),
                        ("description", JsonVal::str("SHA-256 digest of the mechanical oracle output.")),
                    ]),
                ),
                (
                    "cheat_count",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("integer")),
                        ("description", JsonVal::str("Count of detected cheat/shortcut flags (must be 0 for MECHANICALLY_VERIFIED).")),
                    ]),
                ),
                (
                    "reverse_spec_check",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("string")),
                        ("description", JsonVal::str("Reverse specification translation summary from the independent critic.")),
                    ]),
                ),
                (
                    "dead_end_reason",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("string")),
                        ("description", JsonVal::str("Exact reason/counterexample for REFUTED or DEAD_END paths.")),
                    ]),
                ),
                (
                    "repro_cmd",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("string")),
                        ("description", JsonVal::str("Exact command reproducing the verification or counterexample.")),
                    ]),
                ),
                (
                    "lease_id",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("integer")),
                        ("description", JsonVal::str("Broker-issued cap-lease/1 lease_id required for live (dry_run: false) ReversibleFs atlas writes.")),
                    ]),
                ),
                (
                    "broker_mac",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("string")),
                        ("description", JsonVal::str("Broker-issued HMAC-SHA256 MAC hex required for live (dry_run: false) ReversibleFs atlas writes.")),
                    ]),
                ),
                (
                    "dry_run",
                    JsonVal::obj(vec![
                        ("type", JsonVal::str("boolean")),
                        ("description", JsonVal::str("Validate invariants and preview record without writing files (default: true).")),
                    ]),
                ),
            ]),
        ),
        (
            "required",
            JsonVal::Array(vec![
                JsonVal::str("project_dir"),
                JsonVal::str("claim"),
                JsonVal::str("status"),
            ]),
        ),
    ])
}

fn tool_descriptor_json(tool: &ToolDef) -> JsonVal {
    let read_only = tool.access == ToolAccess::ReadOnly;
    JsonVal::obj(vec![
        ("name", JsonVal::str(tool.name)),
        ("description", JsonVal::str(tool.description)),
        ("inputSchema", (tool.schema_fn)()),
        (
            "annotations",
            JsonVal::obj(vec![
                ("readOnlyHint", JsonVal::Bool(read_only)),
                ("destructiveHint", JsonVal::Bool(tool.destructive)),
                ("idempotentHint", JsonVal::Bool(read_only)),
                ("openWorldHint", JsonVal::Bool(false)),
            ]),
        ),
    ])
}

/// Builds the canonical deterministic tools array used both by `tools/list` and manifest hashing.
pub fn build_tools_catalog_json() -> JsonVal {
    JsonVal::Array(TOOL_CATALOG.iter().map(tool_descriptor_json).collect())
}

/// Computes the deterministic SHA-256 fingerprint over the canonical tool catalog JSON.
pub fn manifest_sha256() -> String {
    let canonical = build_tools_catalog_json().to_json();
    sha256_hex(canonical.as_bytes())
}

/// Builds the full deterministic manifest printed by `--print-manifest`.
pub fn build_manifest_json() -> JsonVal {
    JsonVal::obj(vec![
        ("protocolVersion", JsonVal::str(PROTOCOL_VERSION)),
        (
            "serverInfo",
            JsonVal::obj(vec![
                ("name", JsonVal::str(SERVER_NAME)),
                ("version", JsonVal::str(SERVER_VERSION)),
            ]),
        ),
        ("manifest_sha256", JsonVal::str(manifest_sha256())),
        ("tools", build_tools_catalog_json()),
    ])
}

fn jsonrpc_ok(id: &JsonVal, result: JsonVal) -> String {
    JsonVal::obj(vec![
        ("jsonrpc", JsonVal::str("2.0")),
        ("id", id.clone()),
        ("result", result),
    ])
    .to_json()
}

fn jsonrpc_err(id: JsonVal, code: i64, message: &str) -> String {
    JsonVal::obj(vec![
        ("jsonrpc", JsonVal::str("2.0")),
        ("id", id),
        (
            "error",
            JsonVal::obj(vec![
                ("code", JsonVal::int(code)),
                ("message", JsonVal::str(message)),
            ]),
        ),
    ])
    .to_json()
}

fn tool_call_result(text: String, structured: JsonVal, is_error: bool) -> JsonVal {
    JsonVal::obj(vec![
        (
            "content",
            JsonVal::Array(vec![JsonVal::obj(vec![
                ("type", JsonVal::str("text")),
                ("text", JsonVal::str(text)),
            ])]),
        ),
        ("structuredContent", structured),
        ("isError", JsonVal::Bool(is_error)),
    ])
}

/// Determines whether a specific tool invocation is mutating (supports hybrid read/write tools
/// whose read-only query actions are safe in default read-only mode).
fn call_is_mutating(tool: &ToolDef, args: &JsonVal) -> bool {
    let action = args
        .get("action")
        .and_then(JsonVal::as_str)
        .map(|s| s.trim().to_ascii_lowercase());
    match tool.name {
        "rustwin_profile" | "rustwin_autopilot" => action.as_deref() != Some("status"),
        "rustwin_doctor" => action.as_deref() != Some("triage"),
        "rustwin_display_control" => {
            !matches!(action.as_deref(), Some("list" | "layout_snapshot"))
        }
        "rustwin_file_locksmith" => action.as_deref() != Some("locks"),
        "rustwin_sandbox_run" => !matches!(action.as_deref(), Some("status" | "wsb_xml")),
        "rustwin_ai_undo" => !matches!(action.as_deref(), Some("list" | "verify" | "preview")),
        "rustwin_radar_hung" => !matches!(action.as_deref(), Some("processes" | "hung")),
        _ => tool.access == ToolAccess::Mutating,
    }
}

/// Collects EVERY occurrence of `"taint"` and `"_taint"` across `params._meta` and `arguments`
/// (including duplicate JSON object keys) so no shadowing can bypass the fail-closed Taint-Barrier.
fn collect_taint_values<'a>(params: &'a JsonVal, args: &'a JsonVal) -> Vec<&'a JsonVal> {
    let mut vals = Vec::new();
    for meta in params.get_all("_meta") {
        vals.extend(meta.get_all("taint"));
        vals.extend(meta.get_all("_taint"));
    }
    vals.extend(args.get_all("taint"));
    vals.extend(args.get_all("_taint"));
    vals
}

/// Handles a single newline-delimited JSON-RPC 2.0 request frame.
/// Returns `None` for notifications (no response required per JSON-RPC 2.0).
pub fn handle_rpc_line(state: &ServerState, line: &str) -> Option<String> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }

    let req = match parse_json(trimmed) {
        Ok(v) => v,
        Err(e) => return Some(jsonrpc_err(JsonVal::Null, -32700, &format!("Parse error: {e}"))),
    };

    let id = req.get("id").cloned();
    let Some(method) = req.get("method").and_then(JsonVal::as_str) else {
        return Some(jsonrpc_err(
            id.unwrap_or(JsonVal::Null),
            -32600,
            "Invalid Request: missing method",
        ));
    };

    // Notifications carry no `id` and MUST NOT receive a response.
    if id.is_none() || method.starts_with("notifications/") {
        return None;
    }
    let req_id = id.unwrap_or(JsonVal::Null);
    let empty = JsonVal::obj(vec![]);
    let params = req.get("params").unwrap_or(&empty);

    match method {
        "initialize" => {
            let mode_desc = if state.allow_mutations {
                "mutations-enabled (--allow-mutations) with Taint-Barrier active"
            } else {
                "read-only + dry_run default (pass --allow-mutations to enable live OS writes)"
            };
            let instructions = format!(
                "RustWin OS 2.0 MCP Server ({mode_desc}). Manifest SHA-256: {}. Use rustwin_search_tools for progressive discovery.",
                manifest_sha256()
            );
            let res = JsonVal::obj(vec![
                ("protocolVersion", JsonVal::str(PROTOCOL_VERSION)),
                (
                    "capabilities",
                    JsonVal::obj(vec![(
                        "tools",
                        JsonVal::obj(vec![("listChanged", JsonVal::Bool(false))]),
                    )]),
                ),
                (
                    "serverInfo",
                    JsonVal::obj(vec![
                        ("name", JsonVal::str(SERVER_NAME)),
                        ("version", JsonVal::str(SERVER_VERSION)),
                    ]),
                ),
                ("instructions", JsonVal::str(instructions)),
            ]);
            Some(jsonrpc_ok(&req_id, res))
        }
        "ping" => Some(jsonrpc_ok(&req_id, JsonVal::obj(vec![]))),
        "tools/list" => {
            let res = JsonVal::obj(vec![("tools", build_tools_catalog_json())]);
            Some(jsonrpc_ok(&req_id, res))
        }
        "tools/call" => Some(handle_tools_call(state, &req_id, params)),
        _ => Some(jsonrpc_err(
            req_id,
            -32601,
            &format!("Method not found: {method}"),
        )),
    }
}

fn handle_tools_call(state: &ServerState, req_id: &JsonVal, params: &JsonVal) -> String {
    let Some(tool_name) = params.get("name").and_then(JsonVal::as_str) else {
        return jsonrpc_err(req_id.clone(), -32602, "Invalid params: missing tool name");
    };
    let empty = JsonVal::obj(vec![]);
    let args = params.get("arguments").unwrap_or(&empty);

    let Some(tool) = TOOL_CATALOG.iter().find(|t| t.name == tool_name) else {
        return jsonrpc_err(
            req_id.clone(),
            -32602,
            &format!("Unknown tool: {tool_name}"),
        );
    };

    let is_mutating = call_is_mutating(tool, args);
    // Safe-by-default: dry_run defaults to `true` uniformly across ALL mutating calls.
    let dry_run = args
        .get("dry_run")
        .and_then(JsonVal::as_bool)
        .unwrap_or(true);
    let taint_values = collect_taint_values(params, args);

    let exec_mode = match TaintPolicy::evaluate_call_values(
        tool.name,
        is_mutating,
        state.allow_mutations,
        dry_run,
        &taint_values,
    ) {
        Ok(mode) => mode,
        Err(denial) => {
            let structured = JsonVal::obj(vec![
                ("ok", JsonVal::Bool(false)),
                ("denied", JsonVal::Bool(true)),
                ("code", JsonVal::str(denial.code)),
                ("tool", JsonVal::str(tool.name)),
                ("error", JsonVal::str(&denial.message)),
            ]);
            return jsonrpc_ok(req_id, tool_call_result(denial.message, structured, true));
        }
    };

    let result = match tool.name {
        "rustwin_search_tools" => exec_search_tools(args),
        "rustwin_gpu_status" => exec_gpu_status(),
        "rustwin_gpu_lease" => exec_gpu_lease(state, args, exec_mode),
        "rustwin_gguf_fit" => exec_gguf_fit(args),
        "rustwin_drift_security" => exec_drift_security(),
        "rustwin_profile" => exec_profile(state, args, exec_mode),
        "rustwin_autopilot" => exec_autopilot(state, args, exec_mode),
        "rustwin_policy_check" => exec_policy_check(state, params, args),
        "rustwin_circuit_breakers" => exec_circuit_breakers(),
        "rustwin_doctor" => exec_doctor(state, args, exec_mode),
        "rustwin_display_control" => exec_display_control(state, args, exec_mode),
        "rustwin_file_locksmith" => exec_file_locksmith(state, args, exec_mode),
        "rustwin_sandbox_run" => exec_sandbox_run(state, args, exec_mode),
        "rustwin_ai_undo" => exec_ai_undo(state, args, exec_mode),
        "rustwin_radar_hung" => exec_radar_hung(state, args, exec_mode),
        "rustwin_atlas_status" => exec_atlas_status(args),
        "rustwin_atlas_oracle" => exec_atlas_oracle(state, args, exec_mode),
        "rustwin_atlas_record" => exec_atlas_record(state, args, exec_mode),
        _ => tool_call_result(
            format!("Unimplemented tool: {}", tool.name),
            JsonVal::obj(vec![("ok", JsonVal::Bool(false))]),
            true,
        ),
    };

    jsonrpc_ok(req_id, result)
}

fn exec_search_tools(args: &JsonVal) -> JsonVal {
    let query = args
        .get("query")
        .and_then(JsonVal::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let category = args
        .get("category")
        .and_then(JsonVal::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let include_schema = args
        .get("include_schema")
        .and_then(JsonVal::as_bool)
        .unwrap_or(false);

    let mut matches = Vec::new();
    let mut lines = Vec::new();
    for tool in TOOL_CATALOG {
        if !category.is_empty() && !tool.category.eq_ignore_ascii_case(&category) {
            continue;
        }
        if !query.is_empty() {
            let hit = tool.name.to_ascii_lowercase().contains(&query)
                || tool.category.to_ascii_lowercase().contains(&query)
                || tool.description.to_ascii_lowercase().contains(&query)
                || tool.keywords.iter().any(|k| k.contains(&query));
            if !hit {
                continue;
            }
        }
        let access = match tool.access {
            ToolAccess::ReadOnly => "read_only",
            ToolAccess::Mutating => "mutating",
        };
        lines.push(format!(
            "- {} [{} | {}]: {}",
            tool.name, tool.category, access, tool.description
        ));
        let mut entry = vec![
            ("name", JsonVal::str(tool.name)),
            ("category", JsonVal::str(tool.category)),
            ("access", JsonVal::str(access)),
            ("description", JsonVal::str(tool.description)),
        ];
        if include_schema {
            entry.push(("inputSchema", (tool.schema_fn)()));
        }
        matches.push(JsonVal::obj(entry));
    }

    let summary = if lines.is_empty() {
        format!("No RustWin MCP tools matched query='{query}' category='{category}'.")
    } else {
        format!(
            "Found {} tool(s) (manifest {}):\n{}",
            matches.len(),
            &manifest_sha256()[..16],
            lines.join("\n")
        )
    };

    let structured = JsonVal::obj(vec![
        ("ok", JsonVal::Bool(true)),
        ("count", JsonVal::uint(matches.len() as u64)),
        ("manifest_sha256", JsonVal::str(manifest_sha256())),
        ("tools", JsonVal::Array(matches)),
    ]);

    tool_call_result(summary, structured, false)
}

fn exec_gpu_status() -> JsonVal {
    if let Ok(raw) = rustwin_vram::ipc::send_request("{\"cmd\":\"gpu.lease.status\"}", 1000)
        && let Ok(parsed) = parse_json(&raw)
    {
        let gpu = parsed
            .get("gpu_name")
            .or_else(|| parsed.get("gpu"))
            .and_then(JsonVal::as_str)
            .unwrap_or("unknown");
        let used = parsed
            .get("used_vram_mib")
            .or_else(|| parsed.get("used_mib"))
            .and_then(JsonVal::as_u64)
            .unwrap_or(0);
        let total = parsed
            .get("total_vram_mib")
            .or_else(|| parsed.get("total_mib"))
            .and_then(JsonVal::as_u64)
            .unwrap_or(0);
        let active_count = parsed
            .get("active_count")
            .and_then(JsonVal::as_u64)
            .map(|n| n as usize)
            .or_else(|| {
                parsed
                    .get("leases")
                    .or_else(|| parsed.get("active_leases"))
                    .and_then(JsonVal::as_array)
                    .map(<[JsonVal]>::len)
            })
            .unwrap_or(0);
        let text = format!(
            "GPU: {gpu} | VRAM: {used}/{total} MiB | active gpu-lease/1 leases: {active_count} (source: rustwind IPC)"
        );
        let structured = JsonVal::obj(vec![
            ("ok", JsonVal::Bool(true)),
            ("source", JsonVal::str("ipc")),
            ("protocol", JsonVal::str(rustwin_vram::gpu_lease::GPU_LEASE_PROTOCOL)),
            ("status", parsed),
        ]);
        return tool_call_result(text, structured, false);
    }

    // Fallback: direct local DXGI VRAM snapshot + workstation file lease scan.
    let snap = rustwin_vram::telemetry::collect_vram_snapshot();
    let gpu_name = snap
        .adapter
        .as_ref()
        .map(|a| a.name.clone())
        .unwrap_or_else(|| "Unavailable".into());
    let total_mib = snap.total_mib();
    let used_mib = snap.used_mib();
    let vram_pct = snap.vram_pct();
    let owners: Vec<JsonVal> = snap.gpu_owners.iter().map(JsonVal::str).collect();
    let text = format!(
        "GPU: {gpu_name} | VRAM: {used_mib}/{total_mib} MiB ({vram_pct}%) | owners: {} (source: local DXGI fallback; rustwind offline)",
        if snap.gpu_owners.is_empty() {
            "none".into()
        } else {
            snap.gpu_owners.join(", ")
        }
    );
    let structured = JsonVal::obj(vec![
        ("ok", JsonVal::Bool(true)),
        ("source", JsonVal::str("local_fallback")),
        ("protocol", JsonVal::str(rustwin_vram::gpu_lease::GPU_LEASE_PROTOCOL)),
        ("gpu", JsonVal::str(gpu_name)),
        ("used_mib", JsonVal::uint(used_mib)),
        ("total_mib", JsonVal::uint(total_mib)),
        ("vram_pct", JsonVal::uint(u64::from(vram_pct))),
        ("gpu_owners", JsonVal::Array(owners)),
    ]);
    tool_call_result(text, structured, false)
}

fn exec_gpu_lease(state: &ServerState, args: &JsonVal, mode: ExecutionMode) -> JsonVal {
    let Some(action) = args.get("action").and_then(JsonVal::as_str) else {
        return tool_call_result(
            "Missing required argument 'action' (acquire | renew | release).".into(),
            JsonVal::obj(vec![("ok", JsonVal::Bool(false)), ("error", JsonVal::str("missing_action"))]),
            true,
        );
    };

    let req_obj = match action.trim().to_ascii_lowercase().as_str() {
        "acquire" => {
            let holder = args
                .get("holder")
                .and_then(JsonVal::as_str)
                .unwrap_or("mcp-agent");
            let priority = args
                .get("priority")
                .and_then(JsonVal::as_str)
                .unwrap_or("compute");
            let ttl_secs = args
                .get("ttl_secs")
                .and_then(JsonVal::as_u64)
                .unwrap_or(rustwin_vram::gpu_lease::DEFAULT_LEASE_TTL_SECS)
                .clamp(
                    rustwin_vram::gpu_lease::MIN_LEASE_TTL_SECS,
                    rustwin_vram::gpu_lease::MAX_LEASE_TTL_SECS,
                );
            let requested_mib = args
                .get("requested_mib")
                .and_then(JsonVal::as_u64)
                .unwrap_or(0);
            let yield_ai = args
                .get("yield_ai")
                .and_then(JsonVal::as_bool)
                .unwrap_or(false);
            let manual = args
                .get("manual")
                .and_then(JsonVal::as_bool)
                .unwrap_or(false);
            JsonVal::obj(vec![
                ("cmd", JsonVal::str("gpu.lease.acquire")),
                ("holder", JsonVal::str(holder)),
                ("priority", JsonVal::str(priority)),
                ("ttl_secs", JsonVal::uint(ttl_secs)),
                ("requested_mib", JsonVal::uint(requested_mib)),
                ("yield_ai", JsonVal::Bool(yield_ai)),
                ("manual", JsonVal::Bool(manual)),
            ])
        }
        "renew" => {
            let has_cap_mac =
                args.get("broker_mac").is_some() || args.get("broker_mac_hex").is_some();
            let Some(gpu_lease_id) = args
                .get("gpu_lease_id")
                .and_then(JsonVal::as_u64)
                .or_else(|| {
                    if !has_cap_mac {
                        args.get("lease_id").and_then(JsonVal::as_u64)
                    } else {
                        None
                    }
                })
            else {
                return tool_call_result(
                    "Missing required integer 'gpu_lease_id' for action='renew' (distinct from capability 'lease_id').".into(),
                    JsonVal::obj(vec![("ok", JsonVal::Bool(false)), ("error", JsonVal::str("missing_gpu_lease_id"))]),
                    true,
                );
            };
            let ttl_secs = args
                .get("ttl_secs")
                .and_then(JsonVal::as_u64)
                .unwrap_or(rustwin_vram::gpu_lease::DEFAULT_LEASE_TTL_SECS)
                .clamp(
                    rustwin_vram::gpu_lease::MIN_LEASE_TTL_SECS,
                    rustwin_vram::gpu_lease::MAX_LEASE_TTL_SECS,
                );
            JsonVal::obj(vec![
                ("cmd", JsonVal::str("gpu.lease.renew")),
                ("lease_id", JsonVal::uint(gpu_lease_id)),
                ("ttl_secs", JsonVal::uint(ttl_secs)),
            ])
        }
        "release" => {
            let has_cap_mac =
                args.get("broker_mac").is_some() || args.get("broker_mac_hex").is_some();
            let Some(gpu_lease_id) = args
                .get("gpu_lease_id")
                .and_then(JsonVal::as_u64)
                .or_else(|| {
                    if !has_cap_mac {
                        args.get("lease_id").and_then(JsonVal::as_u64)
                    } else {
                        None
                    }
                })
            else {
                return tool_call_result(
                    "Missing required integer 'gpu_lease_id' for action='release' (distinct from capability 'lease_id').".into(),
                    JsonVal::obj(vec![("ok", JsonVal::Bool(false)), ("error", JsonVal::str("missing_gpu_lease_id"))]),
                    true,
                );
            };
            JsonVal::obj(vec![
                ("cmd", JsonVal::str("gpu.lease.release")),
                ("lease_id", JsonVal::uint(gpu_lease_id)),
            ])
        }
        other => {
            return tool_call_result(
                format!("Unsupported gpu_lease action '{other}' (expected acquire, renew, or release)."),
                JsonVal::obj(vec![("ok", JsonVal::Bool(false)), ("error", JsonVal::str("invalid_action"))]),
                true,
            );
        }
    };

    if mode == ExecutionMode::DryRun {
        let text = format!(
            "[dry_run] Would send {} to rustwind IPC ({})",
            req_obj.to_json(),
            rustwin_vram::ipc::OS_PIPE_NAME
        );
        let structured = JsonVal::obj(vec![
            ("ok", JsonVal::Bool(true)),
            ("mode", JsonVal::str(mode.as_str())),
            ("dry_run", JsonVal::Bool(true)),
            ("planned_ipc_request", req_obj),
        ]);
        return tool_call_result(text, structured, false);
    }

    if let Err(denied) = authorize_live_tool_lease(state, "rustwin_gpu_lease", args) {
        return denied;
    }

    match rustwin_vram::ipc::send_request(&req_obj.to_json(), 2000) {
        Ok(resp) => {
            let parsed = parse_json(&resp).unwrap_or_else(|_| JsonVal::str(resp.clone()));
            let ok = parsed.get("ok").and_then(JsonVal::as_bool).unwrap_or(true);
            let text = format!("gpu_lease {action} response: {resp}");
            let structured = JsonVal::obj(vec![
                ("ok", JsonVal::Bool(ok)),
                ("mode", JsonVal::str(mode.as_str())),
                ("response", parsed),
            ]);
            tool_call_result(text, structured, !ok)
        }
        Err(e) => tool_call_result(
            format!("rustwind IPC unavailable for gpu_lease {action}: {e}"),
            JsonVal::obj(vec![
                ("ok", JsonVal::Bool(false)),
                ("error", JsonVal::str(e)),
            ]),
            true,
        ),
    }
}

fn exec_gguf_fit(args: &JsonVal) -> JsonVal {
    let Some(path_str) = args.get("path").and_then(JsonVal::as_str) else {
        return tool_call_result(
            "Missing required string argument 'path' to a .gguf file.".into(),
            JsonVal::obj(vec![("ok", JsonVal::Bool(false)), ("error", JsonVal::str("missing_path"))]),
            true,
        );
    };
    let ctx = args
        .get("context_tokens")
        .and_then(JsonVal::as_u64)
        .unwrap_or(8192)
        .clamp(256, 1_048_576) as u32;
    let kv_str = args
        .get("kv_quant")
        .and_then(JsonVal::as_str)
        .unwrap_or("fp16");
    let Some(kv_quant) = rustwin_vram::gguf::KvQuant::parse(kv_str) else {
        return tool_call_result(
            format!("Invalid kv_quant '{kv_str}' (expected fp16, q8_0, or q4_0)."),
            JsonVal::obj(vec![("ok", JsonVal::Bool(false)), ("error", JsonVal::str("invalid_kv_quant"))]),
            true,
        );
    };

    let trimmed_path = path_str.trim();
    if let Some(reason) = ImmutableControlPlaneGuard::check_raw_namespace_and_ads(trimmed_path) {
        let msg = format!("INVALID_GGUF_PATH: rejected '{path_str}' -- {reason}");
        return tool_call_result(
            msg.clone(),
            JsonVal::obj(vec![
                ("ok", JsonVal::Bool(false)),
                ("denied", JsonVal::Bool(true)),
                ("code", JsonVal::str("INVALID_GGUF_PATH")),
                ("error", JsonVal::str(msg)),
            ]),
            true,
        );
    }
    if !is_strict_local_path_no_traversal(trimmed_path)
        || !rustwin_vram::paths::has_no_reparse_in_chain(Path::new(trimmed_path))
    {
        let msg = format!(
            "INVALID_GGUF_PATH: rejected '{path_str}' -- must be a strict local drive path without traversal or reparse points."
        );
        return tool_call_result(
            msg.clone(),
            JsonVal::obj(vec![
                ("ok", JsonVal::Bool(false)),
                ("denied", JsonVal::Bool(true)),
                ("code", JsonVal::str("INVALID_GGUF_PATH")),
                ("error", JsonVal::str(msg)),
            ]),
            true,
        );
    }

    match rustwin_vram::gguf::check_gguf_fit_live(Path::new(trimmed_path), ctx, kv_quant) {
        Ok(report) => {
            let text = format!(
                "{} | {} ({}, {} layers) | need {:.1} MiB (weights {:.1} + KV {:.1} + runtime {:.1}) vs {} free {} MiB | recommended -ngl {}",
                report.verdict.as_str(),
                report.model.name,
                report.model.quant_label,
                report.model.n_layers,
                report.total_required_mib,
                report.weights_mib,
                report.kv_cache_mib,
                report.runtime_overhead_mib,
                report.gpu_name,
                report.gpu_free_mib,
                report.recommended_ngl
            );
            let structured =
                parse_json(&report.to_json()).unwrap_or_else(|_| JsonVal::str(report.to_json()));
            tool_call_result(text, structured, false)
        }
        Err(e) => tool_call_result(
            format!("GGUF fit check failed: {e}"),
            JsonVal::obj(vec![
                ("ok", JsonVal::Bool(false)),
                ("error", JsonVal::str(e)),
            ]),
            true,
        ),
    }
}

fn exec_drift_security() -> JsonVal {
    let (drift_source, drift_json_raw) = match rustwin_vram::ipc::query_drift_status_via_ipc() {
        Ok(raw) => ("ipc", raw),
        Err(_) => ("local_scan", rustwin_vram::drift::scan_drift().to_json()),
    };
    let drift_val = parse_json(&drift_json_raw).unwrap_or_else(|_| JsonVal::str(drift_json_raw));

    let sec = rustwin_vram::profiles::read_security_hygiene();
    let sec_text = sec.format_human(false);
    let sec_val = parse_json(&sec.to_json()).unwrap_or_else(|_| JsonVal::str(sec.to_json()));

    let drift_count = drift_val
        .get("drift_count")
        .and_then(JsonVal::as_u64)
        .unwrap_or(0);
    let text = format!(
        "Drift source: {drift_source} | policy_drifts={drift_count}\n{sec_text}"
    );
    let structured = JsonVal::obj(vec![
        ("ok", JsonVal::Bool(true)),
        ("drift_source", JsonVal::str(drift_source)),
        ("drift", drift_val),
        ("security_hygiene", sec_val),
    ]);
    tool_call_result(text, structured, false)
}

fn exec_profile(state: &ServerState, args: &JsonVal, mode: ExecutionMode) -> JsonVal {
    let action = args
        .get("action")
        .and_then(JsonVal::as_str)
        .unwrap_or("status")
        .trim()
        .to_ascii_lowercase();

    match action.as_str() {
        "status" => {
            if let Ok(st) = rustwin_vram::ipc::query_profile_status_via_ipc() {
                let text = format!(
                    "Active profile: {} | os_mode={} | power_plan={} | dnd={} | vram_autopilot={} (source: ipc)",
                    st.profile, st.os_mode, st.power_plan, st.dnd, st.vram_autopilot
                );
                let structured = JsonVal::obj(vec![
                    ("ok", JsonVal::Bool(true)),
                    ("source", JsonVal::str("ipc")),
                    ("profile", JsonVal::str(st.profile)),
                    ("os_mode", JsonVal::str(st.os_mode)),
                    ("power_plan", JsonVal::str(st.power_plan)),
                    ("dnd", JsonVal::Bool(st.dnd)),
                    ("vram_autopilot", JsonVal::Bool(st.vram_autopilot)),
                    ("protect_comm_media", JsonVal::Bool(st.protect_comm_media)),
                    ("detail", JsonVal::str(st.detail)),
                ]);
                return tool_call_result(text, structured, false);
            }

            let active = rustwin_vram::profiles::read_active_workspace_profile();
            let spec = rustwin_vram::profiles::profile_spec(active);
            let os_mode = rustwin_vram::policy::read_os_mode();
            let autopilot = rustwin_vram::policy::read_vram_autopilot_enabled();
            let text = format!(
                "Active profile: {} | os_mode={} | power_plan={} | dnd={} | vram_autopilot={} (source: local_fallback)",
                active.as_str(),
                os_mode,
                spec.power_plan,
                spec.dnd,
                autopilot
            );
            let structured = JsonVal::obj(vec![
                ("ok", JsonVal::Bool(true)),
                ("source", JsonVal::str("local_fallback")),
                ("profile", JsonVal::str(active.as_str())),
                ("os_mode", JsonVal::str(os_mode)),
                ("power_plan", JsonVal::str(spec.power_plan)),
                ("dnd", JsonVal::Bool(spec.dnd)),
                ("vram_autopilot", JsonVal::Bool(autopilot)),
                ("protect_comm_media", JsonVal::Bool(spec.protect_comm_media)),
            ]);
            tool_call_result(text, structured, false)
        }
        "apply" => {
            let Some(profile_str) = args.get("profile").and_then(JsonVal::as_str) else {
                return tool_call_result(
                    "Missing required string 'profile' for action='apply' (workstation | gaming | local-ai | focus).".into(),
                    JsonVal::obj(vec![("ok", JsonVal::Bool(false)), ("error", JsonVal::str("missing_profile"))]),
                    true,
                );
            };
            let Some(id) = rustwin_vram::profiles::WorkspaceProfileId::parse(profile_str) else {
                return tool_call_result(
                    format!("Unknown workspace profile '{profile_str}' (expected workstation, gaming, local-ai, or focus)."),
                    JsonVal::obj(vec![("ok", JsonVal::Bool(false)), ("error", JsonVal::str("invalid_profile"))]),
                    true,
                );
            };
            let spec = rustwin_vram::profiles::profile_spec(id);

            if mode == ExecutionMode::DryRun {
                let text = format!(
                    "[dry_run] Would apply profile '{}' (os_mode={}, power_plan={}, dnd={}, vram_autopilot={})",
                    id.as_str(),
                    spec.os_mode,
                    spec.power_plan,
                    spec.dnd,
                    spec.vram_autopilot
                );
                let structured = JsonVal::obj(vec![
                    ("ok", JsonVal::Bool(true)),
                    ("mode", JsonVal::str(mode.as_str())),
                    ("dry_run", JsonVal::Bool(true)),
                    ("profile", JsonVal::str(id.as_str())),
                    ("os_mode", JsonVal::str(spec.os_mode)),
                    ("power_plan", JsonVal::str(spec.power_plan)),
                    ("dnd", JsonVal::Bool(spec.dnd)),
                    ("vram_autopilot", JsonVal::Bool(spec.vram_autopilot)),
                ]);
                return tool_call_result(text, structured, false);
            }

            if let Err(denied) = authorize_live_tool_lease(state, "rustwin_profile", args) {
                return denied;
            }

            if let Ok(st) = rustwin_vram::ipc::apply_profile_via_ipc(id.as_str()) {
                let text = format!("Applied profile '{}' via rustwind IPC: {}", st.profile, st.detail);
                let structured = JsonVal::obj(vec![
                    ("ok", JsonVal::Bool(true)),
                    ("source", JsonVal::str("ipc")),
                    ("mode", JsonVal::str(mode.as_str())),
                    ("profile", JsonVal::str(st.profile)),
                    ("os_mode", JsonVal::str(st.os_mode)),
                    ("power_plan", JsonVal::str(st.power_plan)),
                    ("dnd", JsonVal::Bool(st.dnd)),
                    ("vram_autopilot", JsonVal::Bool(st.vram_autopilot)),
                    ("detail", JsonVal::str(st.detail)),
                ]);
                return tool_call_result(text, structured, false);
            }

            match rustwin_vram::profiles::apply_workspace_profile(id) {
                Ok(detail) => {
                    let text = format!("Applied profile '{}' locally: {detail}", id.as_str());
                    let structured = JsonVal::obj(vec![
                        ("ok", JsonVal::Bool(true)),
                        ("source", JsonVal::str("local_fallback")),
                        ("mode", JsonVal::str(mode.as_str())),
                        ("profile", JsonVal::str(id.as_str())),
                        ("detail", JsonVal::str(detail)),
                    ]);
                    tool_call_result(text, structured, false)
                }
                Err(e) => tool_call_result(
                    format!("Failed to apply profile '{}': {e}", id.as_str()),
                    JsonVal::obj(vec![("ok", JsonVal::Bool(false)), ("error", JsonVal::str(e))]),
                    true,
                ),
            }
        }
        other => tool_call_result(
            format!("Invalid profile action '{other}' (expected 'status' or 'apply')."),
            JsonVal::obj(vec![("ok", JsonVal::Bool(false)), ("error", JsonVal::str("invalid_action"))]),
            true,
        ),
    }
}

fn exec_autopilot(state: &ServerState, args: &JsonVal, mode: ExecutionMode) -> JsonVal {
    let action = args
        .get("action")
        .and_then(JsonVal::as_str)
        .unwrap_or("status")
        .trim()
        .to_ascii_lowercase();

    match action.as_str() {
        "status" => {
            if let Ok(st) = rustwin_vram::ipc::query_autopilot_status_via_ipc() {
                let text = format!(
                    "VRAM Autopilot: enabled={} | yields_total={} | active_runtimes={} | last_game='{}' (source: ipc)",
                    st.enabled, st.yields_total, st.active_runtimes, st.last_game
                );
                let structured = JsonVal::obj(vec![
                    ("ok", JsonVal::Bool(true)),
                    ("source", JsonVal::str("ipc")),
                    ("enabled", JsonVal::Bool(st.enabled)),
                    ("yields_total", JsonVal::uint(st.yields_total)),
                    ("active_runtimes", JsonVal::uint(st.active_runtimes as u64)),
                    ("last_game", JsonVal::str(st.last_game)),
                ]);
                return tool_call_result(text, structured, false);
            }

            let enabled = rustwin_vram::policy::read_vram_autopilot_enabled();
            let text = format!("VRAM Autopilot: enabled={enabled} (source: local_fallback)");
            let structured = JsonVal::obj(vec![
                ("ok", JsonVal::Bool(true)),
                ("source", JsonVal::str("local_fallback")),
                ("enabled", JsonVal::Bool(enabled)),
            ]);
            tool_call_result(text, structured, false)
        }
        "set" => {
            let Some(enabled) = args.get("enabled").and_then(JsonVal::as_bool) else {
                return tool_call_result(
                    "Missing required boolean 'enabled' for action='set'.".into(),
                    JsonVal::obj(vec![("ok", JsonVal::Bool(false)), ("error", JsonVal::str("missing_enabled"))]),
                    true,
                );
            };

            if mode == ExecutionMode::DryRun {
                let text = format!("[dry_run] Would set VRAM Autopilot enabled={enabled}");
                let structured = JsonVal::obj(vec![
                    ("ok", JsonVal::Bool(true)),
                    ("mode", JsonVal::str(mode.as_str())),
                    ("dry_run", JsonVal::Bool(true)),
                    ("enabled", JsonVal::Bool(enabled)),
                ]);
                return tool_call_result(text, structured, false);
            }

            if let Err(denied) = authorize_live_tool_lease(state, "rustwin_autopilot", args) {
                return denied;
            }

            if let Ok(st) = rustwin_vram::ipc::set_autopilot_via_ipc(enabled) {
                let text = format!(
                    "Set VRAM Autopilot enabled={} via rustwind IPC (yields_total={})",
                    st.enabled, st.yields_total
                );
                let structured = JsonVal::obj(vec![
                    ("ok", JsonVal::Bool(true)),
                    ("source", JsonVal::str("ipc")),
                    ("mode", JsonVal::str(mode.as_str())),
                    ("enabled", JsonVal::Bool(st.enabled)),
                    ("yields_total", JsonVal::uint(st.yields_total)),
                ]);
                return tool_call_result(text, structured, false);
            }

            match rustwin_vram::policy::set_vram_autopilot_enabled(enabled) {
                Ok(()) => {
                    let text = format!("Set VRAM Autopilot enabled={enabled} locally.");
                    let structured = JsonVal::obj(vec![
                        ("ok", JsonVal::Bool(true)),
                        ("source", JsonVal::str("local_fallback")),
                        ("mode", JsonVal::str(mode.as_str())),
                        ("enabled", JsonVal::Bool(enabled)),
                    ]);
                    tool_call_result(text, structured, false)
                }
                Err(e) => tool_call_result(
                    format!("Failed to set VRAM Autopilot: {e}"),
                    JsonVal::obj(vec![("ok", JsonVal::Bool(false)), ("error", JsonVal::str(e))]),
                    true,
                ),
            }
        }
        other => tool_call_result(
            format!("Invalid autopilot action '{other}' (expected 'status' or 'set')."),
            JsonVal::obj(vec![("ok", JsonVal::Bool(false)), ("error", JsonVal::str("invalid_action"))]),
            true,
        ),
    }
}

fn parse_effect_class(s: &str) -> Option<EffectClass> {
    match s.trim().to_ascii_lowercase().as_str() {
        "read_only" | "readonly" => Some(EffectClass::ReadOnly),
        "reversible_fs" | "reversiblefs" => Some(EffectClass::ReversibleFs),
        "reversible_registry" | "reversibleregistry" => Some(EffectClass::ReversibleRegistry),
        "process_control" | "processcontrol" => Some(EffectClass::ProcessControl),
        "irreversible_external" | "irreversibleexternal" => Some(EffectClass::IrreversibleExternal),
        _ => None,
    }
}

/// Central registry mapping every live mutating MCP tool/action to its mandatory
/// `cap-lease/1` capability `EffectClass` (ensuring no mutating tool can slip past lease checks).
fn required_live_lease_effect(tool_name: &str, args: &JsonVal) -> Option<EffectClass> {
    let action = args
        .get("action")
        .and_then(JsonVal::as_str)
        .map(|s| s.trim().to_ascii_lowercase());
    match tool_name {
        "rustwin_file_locksmith" if action.as_deref() == Some("delete_posix") => {
            Some(EffectClass::ReversibleFs)
        }
        "rustwin_ai_undo" if matches!(action.as_deref(), Some("commit_write" | "undo")) => {
            Some(EffectClass::ReversibleFs)
        }
        "rustwin_atlas_record" => Some(EffectClass::ReversibleFs),
        "rustwin_sandbox_run" if action.as_deref() == Some("appcontainer") => {
            Some(EffectClass::ProcessControl)
        }
        "rustwin_atlas_oracle" => Some(EffectClass::ProcessControl),
        "rustwin_radar_hung" if action.as_deref() == Some("graceful_close") => {
            Some(EffectClass::ProcessControl)
        }
        "rustwin_gpu_lease" => Some(EffectClass::ProcessControl),
        "rustwin_display_control" => match action.as_deref() {
            Some("layout_save") => Some(EffectClass::ReversibleFs),
            Some("set_brightness" | "set_input" | "layout_restore") => {
                Some(EffectClass::ProcessControl)
            }
            _ => None,
        },
        "rustwin_doctor" if action.as_deref() == Some("repair") => {
            Some(EffectClass::ReversibleRegistry)
        }
        "rustwin_profile" if action.as_deref() == Some("apply") => {
            Some(EffectClass::ReversibleRegistry)
        }
        "rustwin_autopilot" if action.as_deref() == Some("set") => {
            Some(EffectClass::ReversibleRegistry)
        }
        _ => None,
    }
}

/// Centralized live capability lease enforcer backed by [`required_live_lease_effect`].
fn authorize_live_tool_lease(
    state: &ServerState,
    tool_name: &str,
    args: &JsonVal,
) -> Result<(u64, &'static str), JsonVal> {
    let effect = required_live_lease_effect(tool_name, args).unwrap_or(EffectClass::ProcessControl);
    authorize_live_lease(state, args, effect)
}

/// Authorizes a live (`dry_run: false`) OS action against the in-memory HMAC-SHA256 `cap-lease/1`
/// broker. Returns `Ok((lease_id, verified_taint_str))` or a fail-closed MCP error result.
fn authorize_live_lease(
    state: &ServerState,
    args: &JsonVal,
    effect: EffectClass,
) -> Result<(u64, &'static str), JsonVal> {
    let lease_id = args.get("lease_id").and_then(JsonVal::as_u64);
    let broker_mac = args
        .get("broker_mac")
        .or_else(|| args.get("broker_mac_hex"))
        .and_then(JsonVal::as_str)
        .filter(|s| !s.trim().is_empty());

    let (Some(lease_id), Some(mac)) = (lease_id, broker_mac) else {
        let msg = format!(
            "LEASE_REQUIRED: live {} operation requires an active session cap-lease/1 'lease_id' and 'broker_mac' (start rustwin-mcp with --allow-mutations --allow-self-lease and obtain a lease via rustwin_policy_check action='issue_lease').",
            effect.as_str()
        );
        let structured = JsonVal::obj(vec![
            ("ok", JsonVal::Bool(false)),
            ("denied", JsonVal::Bool(true)),
            ("code", JsonVal::str("LEASE_REQUIRED")),
            ("effect", JsonVal::str(effect.as_str())),
            ("error", JsonVal::str(&msg)),
        ]);
        return Err(tool_call_result(msg, structured, true));
    };

    let Ok(mut broker) = state.broker.lock() else {
        let msg = "LEASE_BROKER_LOCK_POISONED: internal lease broker lock poisoned.".to_string();
        let structured = JsonVal::obj(vec![
            ("ok", JsonVal::Bool(false)),
            ("denied", JsonVal::Bool(true)),
            ("code", JsonVal::str("LEASE_BROKER_LOCK_POISONED")),
            ("error", JsonVal::str(&msg)),
        ]);
        return Err(tool_call_result(msg, structured, true));
    };

    match broker.authorize_action(lease_id, mac, now_unix_secs(), effect, false) {
        Ok(_enforcement) => {
            let taint_str = broker
                .get_lease(lease_id)
                .map_or("broker", |l| l.taint_source.as_str());
            Ok((lease_id, taint_str))
        }
        Err(denial) => {
            let code = denial.code();
            let msg = format!(
                "{code}: cap-lease/1 broker denied live {} operation for lease_id={lease_id}.",
                effect.as_str()
            );
            let structured = JsonVal::obj(vec![
                ("ok", JsonVal::Bool(false)),
                ("denied", JsonVal::Bool(true)),
                ("code", JsonVal::str(code)),
                ("lease_id", JsonVal::uint(lease_id)),
                ("effect", JsonVal::str(effect.as_str())),
                ("error", JsonVal::str(&msg)),
            ]);
            Err(tool_call_result(msg, structured, true))
        }
    }
}

fn exec_policy_check(state: &ServerState, params: &JsonVal, args: &JsonVal) -> JsonVal {
    let action = args
        .get("action")
        .and_then(JsonVal::as_str)
        .unwrap_or("check")
        .trim()
        .to_ascii_lowercase();

    match action.as_str() {
        "check" => {
            let Some(path) = args.get("path").and_then(JsonVal::as_str) else {
                return tool_call_result(
                    "Missing required string argument 'path'.".into(),
                    JsonVal::obj(vec![
                        ("ok", JsonVal::Bool(false)),
                        ("error", JsonVal::str("missing_path")),
                    ]),
                    true,
                );
            };
            let protected = ImmutableControlPlaneGuard::is_protected_path(path);
            let reason = ImmutableControlPlaneGuard::protection_reason(path);
            let text = if let Some(why) = reason {
                format!("PROTECTED: '{path}' -- {why}")
            } else {
                format!("ALLOWED: '{path}' is outside the Immutable Control Plane.")
            };
            let structured = JsonVal::obj(vec![
                ("ok", JsonVal::Bool(true)),
                ("path", JsonVal::str(path)),
                ("protected", JsonVal::Bool(protected)),
                (
                    "reason",
                    match reason {
                        Some(r) => JsonVal::str(r),
                        None => JsonVal::Null,
                    },
                ),
            ]);
            tool_call_result(text, structured, false)
        }
        "issue_lease" => {
            if !state.allow_self_lease {
                let msg = "PERMISSION_DENIED: in-band cap-lease/1 lease issuance via MCP is disabled by default. Restart `rustwin-mcp` with `--allow-mutations --allow-self-lease` to authorize in-session capability leases.".to_string();
                let structured = JsonVal::obj(vec![
                    ("ok", JsonVal::Bool(false)),
                    ("denied", JsonVal::Bool(true)),
                    ("code", JsonVal::str("PERMISSION_DENIED")),
                    ("action", JsonVal::str("issue_lease")),
                    ("error", JsonVal::str(&msg)),
                ]);
                return tool_call_result(msg, structured, true);
            }

            let ttl_secs = args
                .get("ttl_secs")
                .and_then(JsonVal::as_u64)
                .unwrap_or(60)
                .min(3600);
            let max_actions = args
                .get("max_actions")
                .and_then(JsonVal::as_u64)
                .unwrap_or(10)
                .clamp(1, 100) as u32;

            let mut taint_source = args
                .get("taint_source")
                .and_then(JsonVal::as_str)
                .and_then(TaintSource::parse)
                .unwrap_or(TaintSource::LocalUser);

            // Fail-closed: downgrade taint_source to Web if caller taint is omitted or untrusted.
            let caller_taints = collect_taint_values(params, args);
            if TaintPolicy::classify_taint_values(&caller_taints) != TaintLevel::Trusted {
                taint_source = TaintSource::Web;
            }

            let enforcement = match args
                .get("enforcement")
                .and_then(JsonVal::as_str)
                .map(|s| s.trim().to_ascii_lowercase())
                .as_deref()
            {
                Some("advisory") => EnforcementMode::Advisory,
                _ => EnforcementMode::OsEnforcedAppContainer,
            };

            let default_effects = || {
                vec![
                    EffectClass::ReadOnly,
                    EffectClass::ReversibleFs,
                    EffectClass::ReversibleRegistry,
                    EffectClass::ProcessControl,
                ]
            };
            let allowed_effects = match args.get("allowed_effects") {
                None | Some(JsonVal::Null) => default_effects(),
                Some(JsonVal::Array(arr)) => {
                    if arr.is_empty() {
                        let msg = "INVALID_EFFECT: 'allowed_effects' array must not be empty."
                            .to_string();
                        return tool_call_result(
                            msg.clone(),
                            JsonVal::obj(vec![
                                ("ok", JsonVal::Bool(false)),
                                ("denied", JsonVal::Bool(true)),
                                ("code", JsonVal::str("INVALID_EFFECT")),
                                ("error", JsonVal::str(msg)),
                            ]),
                            true,
                        );
                    }
                    let mut parsed = Vec::with_capacity(arr.len());
                    for item in arr {
                        let Some(raw_eff) = item.as_str() else {
                            let msg = "INVALID_EFFECT: every entry in 'allowed_effects' must be a valid effect name string.".to_string();
                            return tool_call_result(
                                msg.clone(),
                                JsonVal::obj(vec![
                                    ("ok", JsonVal::Bool(false)),
                                    ("denied", JsonVal::Bool(true)),
                                    ("code", JsonVal::str("INVALID_EFFECT")),
                                    ("error", JsonVal::str(msg)),
                                ]),
                                true,
                            );
                        };
                        let Some(eff) = parse_effect_class(raw_eff) else {
                            let msg = format!(
                                "INVALID_EFFECT: unrecognized effect '{raw_eff}' (expected read_only, reversible_fs, reversible_registry, process_control, or irreversible_external)."
                            );
                            return tool_call_result(
                                msg.clone(),
                                JsonVal::obj(vec![
                                    ("ok", JsonVal::Bool(false)),
                                    ("denied", JsonVal::Bool(true)),
                                    ("code", JsonVal::str("INVALID_EFFECT")),
                                    ("error", JsonVal::str(msg)),
                                ]),
                                true,
                            );
                        };
                        parsed.push(eff);
                    }
                    parsed
                }
                Some(_) => {
                    let msg = "INVALID_EFFECT: 'allowed_effects' must be an array of effect strings."
                        .to_string();
                    return tool_call_result(
                        msg.clone(),
                        JsonVal::obj(vec![
                            ("ok", JsonVal::Bool(false)),
                            ("denied", JsonVal::Bool(true)),
                            ("code", JsonVal::str("INVALID_EFFECT")),
                            ("error", JsonVal::str(msg)),
                        ]),
                        true,
                    );
                }
            };

            let Ok(mut broker) = state.broker.lock() else {
                return tool_call_result(
                    "Lease broker lock poisoned.".into(),
                    JsonVal::obj(vec![
                        ("ok", JsonVal::Bool(false)),
                        ("error", JsonVal::str("broker_lock_poisoned")),
                    ]),
                    true,
                );
            };
            let lease = broker.issue_lease(
                now_unix_secs(),
                ttl_secs,
                enforcement,
                taint_source,
                allowed_effects,
                Vec::new(),
                max_actions,
            );
            let effects_str = lease
                .allowed_effects
                .iter()
                .map(|e| e.as_str())
                .collect::<Vec<_>>()
                .join(",");
            let text = format!(
                "Issued {} lease_id={} broker_mac={} (enforcement={}, taint_source={}, effects=[{}], ttl={}s, max_actions={}).",
                CAP_LEASE_PROTOCOL,
                lease.lease_id,
                lease.broker_mac_hex,
                lease.enforcement.as_str(),
                lease.taint_source.as_str(),
                effects_str,
                ttl_secs,
                lease.max_actions
            );
            let structured = JsonVal::obj(vec![
                ("ok", JsonVal::Bool(true)),
                ("protocol", JsonVal::str(CAP_LEASE_PROTOCOL)),
                ("lease_id", JsonVal::uint(lease.lease_id)),
                ("broker_mac", JsonVal::str(&lease.broker_mac_hex)),
                ("broker_mac_hex", JsonVal::str(&lease.broker_mac_hex)),
                ("issued_at", JsonVal::uint(lease.issued_at)),
                ("expires_at", JsonVal::uint(lease.expires_at)),
                ("enforcement", JsonVal::str(lease.enforcement.as_str())),
                ("taint_source", JsonVal::str(lease.taint_source.as_str())),
                (
                    "allowed_effects",
                    JsonVal::Array(
                        lease
                            .allowed_effects
                            .iter()
                            .map(|e| JsonVal::str(e.as_str()))
                            .collect(),
                    ),
                ),
            ]);
            tool_call_result(text, structured, false)
        }
        "revoke_lease" => {
            let Some(lease_id) = args.get("lease_id").and_then(JsonVal::as_u64) else {
                return tool_call_result(
                    "Missing required integer 'lease_id' for action='revoke_lease'.".into(),
                    JsonVal::obj(vec![
                        ("ok", JsonVal::Bool(false)),
                        ("error", JsonVal::str("missing_lease_id")),
                    ]),
                    true,
                );
            };
            let Ok(mut broker) = state.broker.lock() else {
                return tool_call_result(
                    "Lease broker lock poisoned.".into(),
                    JsonVal::obj(vec![
                        ("ok", JsonVal::Bool(false)),
                        ("error", JsonVal::str("broker_lock_poisoned")),
                    ]),
                    true,
                );
            };
            let revoked = broker.revoke_lease(lease_id);
            let text = format!("Revoked cap-lease/1 lease_id={lease_id}: revoked={revoked}.");
            let structured = JsonVal::obj(vec![
                ("ok", JsonVal::Bool(true)),
                ("lease_id", JsonVal::uint(lease_id)),
                ("revoked", JsonVal::Bool(revoked)),
            ]);
            tool_call_result(text, structured, false)
        }
        other => tool_call_result(
            format!(
                "Invalid policy_check action '{other}' (expected check, issue_lease, or revoke_lease)."
            ),
            JsonVal::obj(vec![
                ("ok", JsonVal::Bool(false)),
                ("error", JsonVal::str("invalid_action")),
            ]),
            true,
        ),
    }
}

fn exec_circuit_breakers() -> JsonVal {
    let cb = rustwin_vram::doctor::read_circuit_breakers();
    let problem_devices = rustwin_vram::doctor::scan_problem_devices();
    let sov = rustwin_vram::doctor::read_sovereignty_status();
    let path_audit = rustwin_vram::doctor::audit_user_path();

    let cb_val = parse_json(&cb.to_json()).unwrap_or_else(|_| JsonVal::str(cb.to_json()));
    let sov_val = parse_json(&sov.to_json()).unwrap_or_else(|_| JsonVal::str(sov.to_json()));
    let path_val =
        parse_json(&path_audit.to_json()).unwrap_or_else(|_| JsonVal::str(path_audit.to_json()));

    let text = format!(
        "Circuit breakers: VRAM {:.1}% (tripped={}), Commit {:.1}% (tripped={}), Disk {:.2} GB free (tripped={}) | problem_devices={} | PATH raw_len={} dead={} dup={} | {}",
        cb.vram_pct,
        cb.vram_tripped,
        cb.commit_pct,
        cb.commit_tripped,
        cb.system_drive_free_gb,
        cb.disk_tripped,
        problem_devices.len(),
        path_audit.raw_len,
        path_audit.dead_entries.len(),
        path_audit.duplicate_entries.len(),
        cb.recommendation,
    );

    let structured = JsonVal::obj(vec![
        ("ok", JsonVal::Bool(true)),
        ("circuit_breakers", cb_val),
        ("problem_devices_count", JsonVal::uint(problem_devices.len() as u64)),
        ("sovereignty", sov_val),
        ("user_path_audit", path_val),
    ]);
    tool_call_result(text, structured, false)
}

fn exec_doctor(state: &ServerState, args: &JsonVal, mode: ExecutionMode) -> JsonVal {
    let action = args
        .get("action")
        .and_then(JsonVal::as_str)
        .unwrap_or("triage")
        .trim()
        .to_ascii_lowercase();

    match action.as_str() {
        "triage" => {
            if let Some(card_str) = args.get("card").and_then(JsonVal::as_str) {
                let Some(id) = rustwin_vram::doctor::DoctorCardId::parse(card_str) else {
                    return tool_call_result(
                        format!("Unknown doctor card '{card_str}'."),
                        JsonVal::obj(vec![
                            ("ok", JsonVal::Bool(false)),
                            ("error", JsonVal::str("invalid_card")),
                        ]),
                        true,
                    );
                };
                let card = rustwin_vram::doctor::triage_card(id);
                let card_json = card.to_json();
                let parsed = parse_json(&card_json).unwrap_or_else(|_| JsonVal::str(card_json));
                let text = format!("Doctor triage [{}]: {}", id.as_str(), card.to_json());
                let structured = JsonVal::obj(vec![
                    ("ok", JsonVal::Bool(true)),
                    ("action", JsonVal::str("triage")),
                    ("card", parsed),
                ]);
                return tool_call_result(text, structured, false);
            }

            let cards = rustwin_vram::doctor::triage_all();
            let raw = rustwin_vram::doctor::triage_list_to_json(&cards);
            let parsed = parse_json(&raw).unwrap_or_else(|_| JsonVal::str(raw));
            let text = format!("Doctor triage completed across {} card(s).", cards.len());
            let structured = JsonVal::obj(vec![
                ("ok", JsonVal::Bool(true)),
                ("action", JsonVal::str("triage")),
                ("count", JsonVal::uint(cards.len() as u64)),
                ("cards", parsed),
            ]);
            tool_call_result(text, structured, false)
        }
        "repair" => {
            let Some(card_str) = args.get("card").and_then(JsonVal::as_str) else {
                return tool_call_result(
                    "Missing required string 'card' for action='repair'.".into(),
                    JsonVal::obj(vec![
                        ("ok", JsonVal::Bool(false)),
                        ("error", JsonVal::str("missing_card")),
                    ]),
                    true,
                );
            };
            let Some(id) = rustwin_vram::doctor::DoctorCardId::parse(card_str) else {
                return tool_call_result(
                    format!("Unknown doctor card '{card_str}'."),
                    JsonVal::obj(vec![
                        ("ok", JsonVal::Bool(false)),
                        ("error", JsonVal::str("invalid_card")),
                    ]),
                    true,
                );
            };
            let dry_run = mode == ExecutionMode::DryRun;
            if !dry_run
                && let Err(denied) = authorize_live_tool_lease(state, "rustwin_doctor", args)
            {
                return denied;
            }
            let res = rustwin_vram::doctor::repair_card(id, dry_run);
            let res_json = res.to_json();
            let parsed = parse_json(&res_json).unwrap_or_else(|_| JsonVal::str(res_json));
            let ok = parsed.get("ok").and_then(JsonVal::as_bool).unwrap_or(true);
            let text = format!(
                "Doctor repair [{}] (mode={}): {}",
                id.as_str(),
                mode.as_str(),
                res.to_json()
            );
            let structured = JsonVal::obj(vec![
                ("ok", JsonVal::Bool(ok)),
                ("action", JsonVal::str("repair")),
                ("mode", JsonVal::str(mode.as_str())),
                ("dry_run", JsonVal::Bool(dry_run)),
                ("result", parsed),
            ]);
            tool_call_result(text, structured, !ok)
        }
        other => tool_call_result(
            format!("Invalid doctor action '{other}' (expected 'triage' or 'repair')."),
            JsonVal::obj(vec![
                ("ok", JsonVal::Bool(false)),
                ("error", JsonVal::str("invalid_action")),
            ]),
            true,
        ),
    }
}

fn exec_display_control(state: &ServerState, args: &JsonVal, mode: ExecutionMode) -> JsonVal {
    let action = args
        .get("action")
        .and_then(JsonVal::as_str)
        .unwrap_or("list")
        .trim()
        .to_ascii_lowercase();

    match action.as_str() {
        "list" => {
            let monitors = rustwin_vram::display::list_physical_monitors();
            let raw = rustwin_vram::display::monitors_to_json(&monitors);
            let parsed = parse_json(&raw).unwrap_or_else(|_| JsonVal::str(raw));
            let text = format!("Detected {} physical monitor(s).", monitors.len());
            let structured = JsonVal::obj(vec![
                ("ok", JsonVal::Bool(true)),
                ("action", JsonVal::str("list")),
                ("count", JsonVal::uint(monitors.len() as u64)),
                ("monitors", parsed),
            ]);
            tool_call_result(text, structured, false)
        }
        "layout_snapshot" => {
            let slots = rustwin_vram::display::snapshot_window_layout();
            let raw = rustwin_vram::display::slots_to_json(&slots);
            let parsed = parse_json(&raw).unwrap_or_else(|_| JsonVal::str(raw));
            let text = format!("Captured live layout snapshot of {} window(s).", slots.len());
            let structured = JsonVal::obj(vec![
                ("ok", JsonVal::Bool(true)),
                ("action", JsonVal::str("layout_snapshot")),
                ("count", JsonVal::uint(slots.len() as u64)),
                ("slots", parsed),
            ]);
            tool_call_result(text, structured, false)
        }
        "set_brightness" => {
            let Some(idx) = args.get("monitor_index").and_then(JsonVal::as_u64) else {
                return tool_call_result(
                    "Missing required integer 'monitor_index' for action='set_brightness'.".into(),
                    JsonVal::obj(vec![
                        ("ok", JsonVal::Bool(false)),
                        ("error", JsonVal::str("missing_monitor_index")),
                    ]),
                    true,
                );
            };
            let Some(pct) = args.get("percent").and_then(JsonVal::as_u64) else {
                return tool_call_result(
                    "Missing required integer 'percent' (0..=100) for action='set_brightness'.".into(),
                    JsonVal::obj(vec![
                        ("ok", JsonVal::Bool(false)),
                        ("error", JsonVal::str("missing_percent")),
                    ]),
                    true,
                );
            };
            let pct_clamped = pct.min(100) as u32;
            if mode == ExecutionMode::DryRun {
                let text = format!(
                    "[dry_run] Would set monitor #{idx} brightness to {pct_clamped}% via DDC/CI."
                );
                let structured = JsonVal::obj(vec![
                    ("ok", JsonVal::Bool(true)),
                    ("action", JsonVal::str("set_brightness")),
                    ("mode", JsonVal::str(mode.as_str())),
                    ("dry_run", JsonVal::Bool(true)),
                    ("monitor_index", JsonVal::uint(idx)),
                    ("percent", JsonVal::uint(u64::from(pct_clamped))),
                ]);
                return tool_call_result(text, structured, false);
            }
            if let Err(denied) = authorize_live_tool_lease(state, "rustwin_display_control", args) {
                return denied;
            }
            match rustwin_vram::display::set_monitor_brightness(idx as usize, pct_clamped) {
                Ok(applied) => {
                    let text = format!("Set monitor #{idx} brightness to {applied}%.");
                    let structured = JsonVal::obj(vec![
                        ("ok", JsonVal::Bool(true)),
                        ("action", JsonVal::str("set_brightness")),
                        ("mode", JsonVal::str(mode.as_str())),
                        ("monitor_index", JsonVal::uint(idx)),
                        ("applied_percent", JsonVal::uint(u64::from(applied))),
                    ]);
                    tool_call_result(text, structured, false)
                }
                Err(e) => tool_call_result(
                    format!("Failed to set monitor #{idx} brightness: {e}"),
                    JsonVal::obj(vec![
                        ("ok", JsonVal::Bool(false)),
                        ("error", JsonVal::str(e)),
                    ]),
                    true,
                ),
            }
        }
        "set_input" => {
            let Some(idx) = args.get("monitor_index").and_then(JsonVal::as_u64) else {
                return tool_call_result(
                    "Missing required integer 'monitor_index' for action='set_input'.".into(),
                    JsonVal::obj(vec![
                        ("ok", JsonVal::Bool(false)),
                        ("error", JsonVal::str("missing_monitor_index")),
                    ]),
                    true,
                );
            };
            let Some(code) = args.get("vcp_input_code").and_then(JsonVal::as_u64) else {
                return tool_call_result(
                    "Missing required integer 'vcp_input_code' for action='set_input'.".into(),
                    JsonVal::obj(vec![
                        ("ok", JsonVal::Bool(false)),
                        ("error", JsonVal::str("missing_vcp_input_code")),
                    ]),
                    true,
                );
            };
            if mode == ExecutionMode::DryRun {
                let text = format!(
                    "[dry_run] Would switch monitor #{idx} input to VCP code {code} via DDC/CI."
                );
                let structured = JsonVal::obj(vec![
                    ("ok", JsonVal::Bool(true)),
                    ("action", JsonVal::str("set_input")),
                    ("mode", JsonVal::str(mode.as_str())),
                    ("dry_run", JsonVal::Bool(true)),
                    ("monitor_index", JsonVal::uint(idx)),
                    ("vcp_input_code", JsonVal::uint(code)),
                ]);
                return tool_call_result(text, structured, false);
            }
            if let Err(denied) = authorize_live_tool_lease(state, "rustwin_display_control", args) {
                return denied;
            }
            match rustwin_vram::display::set_monitor_input(idx as usize, code as u32) {
                Ok(()) => {
                    let text = format!("Switched monitor #{idx} input to VCP code {code}.");
                    let structured = JsonVal::obj(vec![
                        ("ok", JsonVal::Bool(true)),
                        ("action", JsonVal::str("set_input")),
                        ("mode", JsonVal::str(mode.as_str())),
                        ("monitor_index", JsonVal::uint(idx)),
                        ("vcp_input_code", JsonVal::uint(code)),
                    ]);
                    tool_call_result(text, structured, false)
                }
                Err(e) => tool_call_result(
                    format!("Failed to switch monitor #{idx} input: {e}"),
                    JsonVal::obj(vec![
                        ("ok", JsonVal::Bool(false)),
                        ("error", JsonVal::str(e)),
                    ]),
                    true,
                ),
            }
        }
        "layout_save" => {
            if mode == ExecutionMode::DryRun {
                let slots = rustwin_vram::display::snapshot_window_layout();
                let path = rustwin_vram::display::window_layout_snapshot_path();
                let text = format!(
                    "[dry_run] Would save {} window slot(s) to {}.",
                    slots.len(),
                    path.display()
                );
                let structured = JsonVal::obj(vec![
                    ("ok", JsonVal::Bool(true)),
                    ("action", JsonVal::str("layout_save")),
                    ("mode", JsonVal::str(mode.as_str())),
                    ("dry_run", JsonVal::Bool(true)),
                    ("window_count", JsonVal::uint(slots.len() as u64)),
                    ("path", JsonVal::str(path.display().to_string())),
                ]);
                return tool_call_result(text, structured, false);
            }
            if let Err(denied) = authorize_live_tool_lease(state, "rustwin_display_control", args) {
                return denied;
            }
            match rustwin_vram::display::save_window_layout_snapshot() {
                Ok(saved) => {
                    let text = format!("Saved window layout snapshot ({saved} window(s)).");
                    let structured = JsonVal::obj(vec![
                        ("ok", JsonVal::Bool(true)),
                        ("action", JsonVal::str("layout_save")),
                        ("mode", JsonVal::str(mode.as_str())),
                        ("saved_windows", JsonVal::uint(saved as u64)),
                    ]);
                    tool_call_result(text, structured, false)
                }
                Err(e) => tool_call_result(
                    format!("Failed to save window layout snapshot: {e}"),
                    JsonVal::obj(vec![
                        ("ok", JsonVal::Bool(false)),
                        ("error", JsonVal::str(e)),
                    ]),
                    true,
                ),
            }
        }
        "layout_restore" => {
            let dry_run = mode == ExecutionMode::DryRun;
            if !dry_run
                && let Err(denied) =
                    authorize_live_tool_lease(state, "rustwin_display_control", args)
            {
                return denied;
            }
            match rustwin_vram::display::restore_window_layout_snapshot(dry_run) {
                Ok((restored, skipped)) => {
                    let text = format!(
                        "Window layout restore (mode={}): restored={restored}, skipped={skipped}.",
                        mode.as_str()
                    );
                    let structured = JsonVal::obj(vec![
                        ("ok", JsonVal::Bool(true)),
                        ("action", JsonVal::str("layout_restore")),
                        ("mode", JsonVal::str(mode.as_str())),
                        ("dry_run", JsonVal::Bool(dry_run)),
                        ("restored", JsonVal::uint(restored as u64)),
                        ("skipped", JsonVal::uint(skipped as u64)),
                    ]);
                    tool_call_result(text, structured, false)
                }
                Err(e) => tool_call_result(
                    format!("Failed to restore window layout snapshot: {e}"),
                    JsonVal::obj(vec![
                        ("ok", JsonVal::Bool(false)),
                        ("error", JsonVal::str(e)),
                    ]),
                    true,
                ),
            }
        }
        other => tool_call_result(
            format!("Invalid display_control action '{other}'."),
            JsonVal::obj(vec![
                ("ok", JsonVal::Bool(false)),
                ("error", JsonVal::str("invalid_action")),
            ]),
            true,
        ),
    }
}

fn exec_file_locksmith(state: &ServerState, args: &JsonVal, mode: ExecutionMode) -> JsonVal {
    let Some(action) = args.get("action").and_then(JsonVal::as_str) else {
        return tool_call_result(
            "Missing required argument 'action' (locks | delete_posix).".into(),
            JsonVal::obj(vec![
                ("ok", JsonVal::Bool(false)),
                ("error", JsonVal::str("missing_action")),
            ]),
            true,
        );
    };
    let Some(path_str) = args.get("path").and_then(JsonVal::as_str) else {
        return tool_call_result(
            "Missing required string argument 'path'.".into(),
            JsonVal::obj(vec![
                ("ok", JsonVal::Bool(false)),
                ("error", JsonVal::str("missing_path")),
            ]),
            true,
        );
    };

    match action.trim().to_ascii_lowercase().as_str() {
        "locks" => match rustwin_vram::locksmith::find_file_locks(Path::new(path_str)) {
            Ok(holders) => {
                let raw = rustwin_vram::locksmith::holders_to_json(&holders);
                let parsed = parse_json(&raw).unwrap_or_else(|_| JsonVal::str(raw));
                let text = format!(
                    "Found {} process lock holder(s) on '{path_str}'.",
                    holders.len()
                );
                let structured = JsonVal::obj(vec![
                    ("ok", JsonVal::Bool(true)),
                    ("action", JsonVal::str("locks")),
                    ("path", JsonVal::str(path_str)),
                    ("count", JsonVal::uint(holders.len() as u64)),
                    ("holders", parsed),
                ]);
                tool_call_result(text, structured, false)
            }
            Err(e) => tool_call_result(
                format!("Failed to inspect file locks for '{path_str}': {e}"),
                JsonVal::obj(vec![
                    ("ok", JsonVal::Bool(false)),
                    ("error", JsonVal::str(e)),
                ]),
                true,
            ),
        },
        "delete_posix" => {
            // Constitutional Firewall: ALWAYS enforce ImmutableControlPlaneGuard on BOTH
            // raw path AND canonicalized/long path (blocks 8.3 short names, symlinks, junctions).
            if let Err(denied_result) = check_control_plane_raw_and_canonical(path_str) {
                return denied_result;
            }

            if mode == ExecutionMode::DryRun {
                let text = format!(
                    "[dry_run] Path '{path_str}' passed Immutable Control Plane Guard; would invoke delete_file_posix."
                );
                let structured = JsonVal::obj(vec![
                    ("ok", JsonVal::Bool(true)),
                    ("action", JsonVal::str("delete_posix")),
                    ("mode", JsonVal::str(mode.as_str())),
                    ("dry_run", JsonVal::Bool(true)),
                    ("path", JsonVal::str(path_str)),
                ]);
                return tool_call_result(text, structured, false);
            }

            // Mandatory cap-lease/1 broker authorization for live delete_posix (ReversibleFs).
            if let Err(denied) = authorize_live_tool_lease(state, "rustwin_file_locksmith", args) {
                return denied;
            }

            match rustwin_vram::locksmith::delete_file_posix(Path::new(path_str)) {
                Ok(()) => {
                    let text = format!("POSIX-deleted '{path_str}'.");
                    let structured = JsonVal::obj(vec![
                        ("ok", JsonVal::Bool(true)),
                        ("action", JsonVal::str("delete_posix")),
                        ("mode", JsonVal::str(mode.as_str())),
                        ("path", JsonVal::str(path_str)),
                    ]);
                    tool_call_result(text, structured, false)
                }
                Err(e) => tool_call_result(
                    format!("POSIX delete failed for '{path_str}': {e}"),
                    JsonVal::obj(vec![
                        ("ok", JsonVal::Bool(false)),
                        ("error", JsonVal::str(e)),
                    ]),
                    true,
                ),
            }
        }
        other => tool_call_result(
            format!("Invalid locksmith action '{other}' (expected 'locks' or 'delete_posix')."),
            JsonVal::obj(vec![
                ("ok", JsonVal::Bool(false)),
                ("error", JsonVal::str("invalid_action")),
            ]),
            true,
        ),
    }
}

/// Resolves the canonical path for `path_str`. If the leaf does not exist yet (new file),
/// walks up to the nearest existing ancestor, canonicalizes it, and re-appends the remaining
/// tail segments so 8.3 short names (e.g. `C:\PROGRA~1\RustWin\new.txt`) and symlink parents
/// cannot escape the Immutable Control Plane Guard.
fn resolve_canonical_with_ancestor(path_str: &str) -> Option<std::path::PathBuf> {
    let p = Path::new(path_str);
    if let Ok(canon) = std::fs::canonicalize(p) {
        return Some(canon);
    }
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let mut cur = p;
    while let Some(name) = cur.file_name() {
        tail.push(name.to_os_string());
        let Some(parent) = cur.parent() else {
            break;
        };
        if parent.as_os_str().is_empty() {
            break;
        }
        if let Ok(mut canon_parent) = std::fs::canonicalize(parent) {
            for seg in tail.into_iter().rev() {
                canon_parent.push(seg);
            }
            return Some(canon_parent);
        }
        cur = parent;
    }
    None
}

fn check_control_plane_raw_and_canonical(path_str: &str) -> Result<(), JsonVal> {
    if let Some(reason) = ImmutableControlPlaneGuard::protection_reason(path_str) {
        let msg = format!(
            "CONTROL_PLANE_PROTECTED: refused operation on '{path_str}' -- {reason}"
        );
        let structured = JsonVal::obj(vec![
            ("ok", JsonVal::Bool(false)),
            ("denied", JsonVal::Bool(true)),
            ("code", JsonVal::str("CONTROL_PLANE_PROTECTED")),
            ("path", JsonVal::str(path_str)),
            ("error", JsonVal::str(&msg)),
        ]);
        return Err(tool_call_result(msg, structured, true));
    }
    if let Some(canon) = resolve_canonical_with_ancestor(path_str) {
        let canon_raw = canon.to_string_lossy();
        let canon_check = if canon_raw.to_ascii_lowercase().starts_with(r"\\?\unc\") {
            canon_raw.as_ref()
        } else {
            canon_raw.strip_prefix(r"\\?\").unwrap_or(canon_raw.as_ref())
        };
        if let Some(reason) = ImmutableControlPlaneGuard::protection_reason(canon_check) {
            let msg = format!(
                "CONTROL_PLANE_PROTECTED: refused operation on canonical path '{canon_check}' -- {reason}"
            );
            let structured = JsonVal::obj(vec![
                ("ok", JsonVal::Bool(false)),
                ("denied", JsonVal::Bool(true)),
                ("code", JsonVal::str("CONTROL_PLANE_PROTECTED")),
                ("path", JsonVal::str(path_str)),
                ("canonical_path", JsonVal::str(canon_check)),
                ("error", JsonVal::str(&msg)),
            ]);
            return Err(tool_call_result(msg, structured, true));
        }
    }
    Ok(())
}

/// Validates a strict local Windows drive path (`^[A-Za-z]:\\...`) with no UNC/device prefix,
/// no NTFS ADS (`:` after drive prefix), no `.` or `..` traversal segments, and no trailing
/// `.` or ` ` on any segment.
fn is_strict_local_path_no_traversal(path: &str) -> bool {
    if path.is_empty() || path.contains('\0') || path != path.trim() {
        return false;
    }
    let slash_norm = path.replace('/', "\\");
    let b = slash_norm.as_bytes();
    if b.len() < 3 || !b[0].is_ascii_alphabetic() || b[1] != b':' || b[2] != b'\\' {
        return false;
    }
    if slash_norm[2..].contains(':') {
        return false;
    }
    for seg in slash_norm[3..].split('\\') {
        if seg.is_empty() {
            continue;
        }
        if seg == "." || seg == ".." || seg.ends_with('.') || seg.ends_with(' ') {
            return false;
        }
    }
    true
}

fn is_valid_local_exe_path(path: &str) -> bool {
    if !is_strict_local_path_no_traversal(path) {
        return false;
    }
    path.to_ascii_lowercase().ends_with(".exe")
}

fn exec_sandbox_run(state: &ServerState, args: &JsonVal, mode: ExecutionMode) -> JsonVal {
    let action = args
        .get("action")
        .and_then(JsonVal::as_str)
        .unwrap_or("status")
        .trim()
        .to_ascii_lowercase();

    match action.as_str() {
        "status" => {
            let wsb_avail = rustwin_vram::sandbox::is_windows_sandbox_available();
            let text = format!(
                "Sandbox status: enforcement=os_enforced_appcontainer | windows_sandbox_available={wsb_avail}"
            );
            let structured = JsonVal::obj(vec![
                ("ok", JsonVal::Bool(true)),
                ("action", JsonVal::str("status")),
                ("enforcement", JsonVal::str("os_enforced_appcontainer")),
                ("windows_sandbox_available", JsonVal::Bool(wsb_avail)),
            ]);
            tool_call_result(text, structured, false)
        }
        "wsb_xml" => {
            let Some(folder) = args.get("ro_host_folder").and_then(JsonVal::as_str) else {
                return tool_call_result(
                    "Missing required string 'ro_host_folder' for action='wsb_xml'.".into(),
                    JsonVal::obj(vec![
                        ("ok", JsonVal::Bool(false)),
                        ("error", JsonVal::str("missing_ro_host_folder")),
                    ]),
                    true,
                );
            };
            match rustwin_vram::sandbox::render_wsb_honeypot_xml(Path::new(folder), false, false) {
                Ok(xml) => {
                    let text = format!(
                        "Rendered read-only Windows Sandbox honeypot .wsb XML for '{folder}' (networking=false, vgpu=false)."
                    );
                    let structured = JsonVal::obj(vec![
                        ("ok", JsonVal::Bool(true)),
                        ("action", JsonVal::str("wsb_xml")),
                        ("ro_host_folder", JsonVal::str(folder)),
                        ("networking", JsonVal::Bool(false)),
                        ("vgpu", JsonVal::Bool(false)),
                        ("xml", JsonVal::str(xml)),
                    ]);
                    tool_call_result(text, structured, false)
                }
                Err(e) => tool_call_result(
                    format!("Failed to render .wsb honeypot XML: {e}"),
                    JsonVal::obj(vec![
                        ("ok", JsonVal::Bool(false)),
                        ("error", JsonVal::str(e)),
                    ]),
                    true,
                ),
            }
        }
        "appcontainer" => {
            let Some(exe_path) = args.get("exe_path").and_then(JsonVal::as_str) else {
                return tool_call_result(
                    "Missing required string 'exe_path' for action='appcontainer'.".into(),
                    JsonVal::obj(vec![
                        ("ok", JsonVal::Bool(false)),
                        ("error", JsonVal::str("missing_exe_path")),
                    ]),
                    true,
                );
            };
            if !is_valid_local_exe_path(exe_path) {
                return tool_call_result(
                    format!("Rejected exe_path '{exe_path}': must be an absolute local .exe path (e.g. C:\\Windows\\System32\\whoami.exe)."),
                    JsonVal::obj(vec![
                        ("ok", JsonVal::Bool(false)),
                        ("error", JsonVal::str("invalid_exe_path")),
                    ]),
                    true,
                );
            }
            let profile_name = args
                .get("profile_name")
                .and_then(JsonVal::as_str)
                .unwrap_or("RustWin.McpSandbox")
                .to_string();
            let cli_args: Vec<String> = args
                .get("args")
                .and_then(JsonVal::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(JsonVal::as_str)
                        .map(String::from)
                        .collect()
                })
                .unwrap_or_default();
            let work_dir = match args.get("work_dir").and_then(JsonVal::as_str) {
                Some(wd) => {
                    if !is_strict_local_path_no_traversal(wd) {
                        return tool_call_result(
                            format!("Rejected work_dir '{wd}': must be a strict local drive path with no UNC/device/ADS/traversal or trailing dots/spaces."),
                            JsonVal::obj(vec![
                                ("ok", JsonVal::Bool(false)),
                                ("error", JsonVal::str("invalid_work_dir")),
                            ]),
                            true,
                        );
                    }
                    Some(std::path::PathBuf::from(wd))
                }
                None => None,
            };
            let timeout_ms = args
                .get("timeout_ms")
                .and_then(JsonVal::as_u64)
                .unwrap_or(15_000)
                .clamp(500, 120_000) as u32;
            let memory_limit_mb = args
                .get("memory_limit_mb")
                .and_then(JsonVal::as_u64)
                .unwrap_or(512)
                .clamp(64, 4096);

            if mode == ExecutionMode::DryRun {
                let text = format!(
                    "[dry_run] Would launch '{exe_path}' inside zero-capability AppContainer '{profile_name}' (timeout={timeout_ms}ms, mem={memory_limit_mb}MiB)."
                );
                let structured = JsonVal::obj(vec![
                    ("ok", JsonVal::Bool(true)),
                    ("action", JsonVal::str("appcontainer")),
                    ("mode", JsonVal::str(mode.as_str())),
                    ("dry_run", JsonVal::Bool(true)),
                    ("enforcement", JsonVal::str("os_enforced_appcontainer")),
                    ("profile_name", JsonVal::str(profile_name)),
                    ("exe_path", JsonVal::str(exe_path)),
                    ("timeout_ms", JsonVal::uint(u64::from(timeout_ms))),
                    ("memory_limit_mb", JsonVal::uint(memory_limit_mb)),
                ]);
                return tool_call_result(text, structured, false);
            }

            // Mandatory cap-lease/1 broker authorization for live AppContainer execution.
            if let Err(denied) = authorize_live_lease(state, args, EffectClass::ProcessControl) {
                return denied;
            }

            let spec = rustwin_vram::sandbox::AppContainerSpec {
                profile_name,
                exe_path: std::path::PathBuf::from(exe_path),
                args: cli_args,
                work_dir,
                timeout_ms,
                memory_limit_mb,
            };
            let res = rustwin_vram::sandbox::run_in_appcontainer(&spec);
            let mut text = format!(
                "AppContainer ({}) ok={} exit_code={:?} timed_out={} note={}",
                res.enforcement, res.ok, res.exit_code, res.timed_out, res.note
            );
            if !res.stdout.is_empty() {
                text.push_str("\nstdout:\n");
                text.push_str(&res.stdout);
            }
            if !res.stderr.is_empty() {
                text.push_str("\nstderr:\n");
                text.push_str(&res.stderr);
            }
            let structured = JsonVal::obj(vec![
                ("ok", JsonVal::Bool(res.ok)),
                ("action", JsonVal::str("appcontainer")),
                ("mode", JsonVal::str(mode.as_str())),
                ("enforcement", JsonVal::str(res.enforcement)),
                (
                    "exit_code",
                    match res.exit_code {
                        Some(c) => JsonVal::uint(u64::from(c)),
                        None => JsonVal::Null,
                    },
                ),
                ("timed_out", JsonVal::Bool(res.timed_out)),
                ("stdout", JsonVal::str(res.stdout)),
                ("stderr", JsonVal::str(res.stderr)),
                ("note", JsonVal::str(res.note)),
            ]);
            tool_call_result(text, structured, !res.ok)
        }
        other => tool_call_result(
            format!("Invalid sandbox_run action '{other}' (expected status, wsb_xml, or appcontainer)."),
            JsonVal::obj(vec![
                ("ok", JsonVal::Bool(false)),
                ("error", JsonVal::str("invalid_action")),
            ]),
            true,
        ),
    }
}

fn receipt_to_json_val(r: &rustwin_vram::undo::UndoReceipt) -> JsonVal {
    JsonVal::obj(vec![
        ("protocol", JsonVal::str(r.protocol)),
        ("receipt_id", JsonVal::str(&r.receipt_id)),
        ("timestamp_unix", JsonVal::uint(r.timestamp_unix)),
        ("lease_id", JsonVal::uint(r.lease_id)),
        ("taint_source", JsonVal::str(&r.taint_source)),
        ("op", JsonVal::str(&r.op)),
        ("target_path", JsonVal::str(&r.target_path)),
        ("existed_before", JsonVal::Bool(r.existed_before)),
        (
            "before_sha256",
            match &r.before_sha256 {
                Some(h) => JsonVal::str(h),
                None => JsonVal::Null,
            },
        ),
        (
            "after_sha256",
            match &r.after_sha256 {
                Some(h) => JsonVal::str(h),
                None => JsonVal::Null,
            },
        ),
        ("prev_chain_hash", JsonVal::str(&r.prev_chain_hash)),
        ("entry_hash", JsonVal::str(&r.entry_hash)),
    ])
}

fn exec_ai_undo(state: &ServerState, args: &JsonVal, mode: ExecutionMode) -> JsonVal {
    let action = args
        .get("action")
        .and_then(JsonVal::as_str)
        .unwrap_or("list")
        .trim()
        .to_ascii_lowercase();
    let root = rustwin_vram::paths::local_appdata_root().join("ai-undo");

    match action.as_str() {
        "list" => {
            let limit = args
                .get("limit")
                .and_then(JsonVal::as_u64)
                .unwrap_or(20)
                .clamp(1, 100) as usize;
            let receipts = rustwin_vram::undo::list_recent_receipts(&root, limit);
            let items: Vec<JsonVal> = receipts.iter().map(receipt_to_json_val).collect();
            let text = format!("Found {} recent ai-receipt/1 entry(ies).", receipts.len());
            let structured = JsonVal::obj(vec![
                ("ok", JsonVal::Bool(true)),
                ("action", JsonVal::str("list")),
                ("protocol", JsonVal::str(rustwin_vram::undo::AI_RECEIPT_PROTOCOL)),
                ("count", JsonVal::uint(receipts.len() as u64)),
                ("receipts", JsonVal::Array(items)),
            ]);
            tool_call_result(text, structured, false)
        }
        "verify" => match rustwin_vram::undo::verify_journal_chain(&root) {
            Ok(verified) => {
                let text = format!("Verified ai-undo SHA-256 journal chain ({verified} entry(ies)).");
                let structured = JsonVal::obj(vec![
                    ("ok", JsonVal::Bool(true)),
                    ("action", JsonVal::str("verify")),
                    ("verified_entries", JsonVal::uint(verified as u64)),
                ]);
                tool_call_result(text, structured, false)
            }
            Err(e) => tool_call_result(
                format!("Journal chain verification failed: {e}"),
                JsonVal::obj(vec![
                    ("ok", JsonVal::Bool(false)),
                    ("error", JsonVal::str(e)),
                ]),
                true,
            ),
        },
        "preview" => {
            let Some(path_str) = args
                .get("path")
                .or_else(|| args.get("target"))
                .and_then(JsonVal::as_str)
            else {
                return tool_call_result(
                    "Missing required string 'path' for action='preview'.".into(),
                    JsonVal::obj(vec![
                        ("ok", JsonVal::Bool(false)),
                        ("error", JsonVal::str("missing_path")),
                    ]),
                    true,
                );
            };
            let Some(content) = args.get("content").and_then(JsonVal::as_str) else {
                return tool_call_result(
                    "Missing required string 'content' for action='preview'.".into(),
                    JsonVal::obj(vec![
                        ("ok", JsonVal::Bool(false)),
                        ("error", JsonVal::str("missing_content")),
                    ]),
                    true,
                );
            };
            match rustwin_vram::undo::preview_write_file(Path::new(path_str), content.as_bytes()) {
                Ok(diff) => {
                    let text = format!(
                        "Preview '{}': existed={} ({} -> {} bytes) | {}",
                        diff.target_path,
                        diff.existed_before,
                        diff.before_bytes,
                        diff.after_bytes,
                        diff.diff_summary
                    );
                    let structured = JsonVal::obj(vec![
                        ("ok", JsonVal::Bool(true)),
                        ("action", JsonVal::str("preview")),
                        ("target_path", JsonVal::str(diff.target_path)),
                        ("existed_before", JsonVal::Bool(diff.existed_before)),
                        ("before_bytes", JsonVal::uint(diff.before_bytes as u64)),
                        ("after_bytes", JsonVal::uint(diff.after_bytes as u64)),
                        (
                            "before_sha256",
                            match diff.before_sha256 {
                                Some(h) => JsonVal::str(h),
                                None => JsonVal::Null,
                            },
                        ),
                        ("after_sha256", JsonVal::str(diff.after_sha256)),
                        ("diff_summary", JsonVal::str(diff.diff_summary)),
                    ]);
                    tool_call_result(text, structured, false)
                }
                Err(e) => tool_call_result(
                    format!("Write preview failed for '{path_str}': {e}"),
                    JsonVal::obj(vec![
                        ("ok", JsonVal::Bool(false)),
                        ("error", JsonVal::str(e)),
                    ]),
                    true,
                ),
            }
        }
        "commit_write" => {
            let Some(path_str) = args
                .get("path")
                .or_else(|| args.get("target"))
                .and_then(JsonVal::as_str)
            else {
                return tool_call_result(
                    "Missing required string 'path' for action='commit_write'.".into(),
                    JsonVal::obj(vec![
                        ("ok", JsonVal::Bool(false)),
                        ("error", JsonVal::str("missing_path")),
                    ]),
                    true,
                );
            };
            let Some(content) = args.get("content").and_then(JsonVal::as_str) else {
                return tool_call_result(
                    "Missing required string 'content' for action='commit_write'.".into(),
                    JsonVal::obj(vec![
                        ("ok", JsonVal::Bool(false)),
                        ("error", JsonVal::str("missing_content")),
                    ]),
                    true,
                );
            };
            // Constitutional Firewall: ALWAYS enforce ImmutableControlPlaneGuard before any write!
            if let Err(denied_result) = check_control_plane_raw_and_canonical(path_str) {
                return denied_result;
            }
            if mode == ExecutionMode::DryRun {
                let preview = rustwin_vram::undo::preview_write_file(
                    Path::new(path_str),
                    content.as_bytes(),
                );
                let summary = match &preview {
                    Ok(d) => d.diff_summary.clone(),
                    Err(e) => format!("preview note: {e}"),
                };
                let text = format!(
                    "[dry_run] Path '{path_str}' passed Immutable Control Plane Guard; would commit_write ({} bytes). {summary}",
                    content.len()
                );
                let structured = JsonVal::obj(vec![
                    ("ok", JsonVal::Bool(true)),
                    ("action", JsonVal::str("commit_write")),
                    ("mode", JsonVal::str(mode.as_str())),
                    ("dry_run", JsonVal::Bool(true)),
                    ("path", JsonVal::str(path_str)),
                    ("bytes", JsonVal::uint(content.len() as u64)),
                    ("diff_summary", JsonVal::str(summary)),
                ]);
                return tool_call_result(text, structured, false);
            }

            // Mandatory cap-lease/1 broker authorization for live commit_write.
            let (lease_id, verified_taint) =
                match authorize_live_lease(state, args, EffectClass::ReversibleFs) {
                    Ok(v) => v,
                    Err(denied) => return denied,
                };
            match rustwin_vram::undo::commit_write_file_with_receipt(
                &root,
                lease_id,
                verified_taint,
                Path::new(path_str),
                content.as_bytes(),
            ) {
                Ok(rcpt) => {
                    let text = format!(
                        "Committed write to '{}' with receipt '{}'.",
                        rcpt.target_path, rcpt.receipt_id
                    );
                    let structured = JsonVal::obj(vec![
                        ("ok", JsonVal::Bool(true)),
                        ("action", JsonVal::str("commit_write")),
                        ("mode", JsonVal::str(mode.as_str())),
                        ("receipt", receipt_to_json_val(&rcpt)),
                    ]);
                    tool_call_result(text, structured, false)
                }
                Err(e) => tool_call_result(
                    format!("commit_write failed for '{path_str}': {e}"),
                    JsonVal::obj(vec![
                        ("ok", JsonVal::Bool(false)),
                        ("error", JsonVal::str(e)),
                    ]),
                    true,
                ),
            }
        }
        "undo" => {
            let Some(receipt_id) = args.get("receipt_id").and_then(JsonVal::as_str) else {
                return tool_call_result(
                    "Missing required string 'receipt_id' for action='undo'.".into(),
                    JsonVal::obj(vec![
                        ("ok", JsonVal::Bool(false)),
                        ("error", JsonVal::str("missing_receipt_id")),
                    ]),
                    true,
                );
            };
            // Fail-closed: look up the receipt first and verify its target_path against
            // ImmutableControlPlaneGuard BEFORE dry_run or live undo!
            let receipts = rustwin_vram::undo::list_recent_receipts(&root, 1000);
            let Some(receipt) = receipts.iter().find(|r| r.receipt_id == receipt_id) else {
                let msg = format!(
                    "RECEIPT_NOT_FOUND: refused undo -- receipt '{receipt_id}' not found in ai-undo journal."
                );
                return tool_call_result(
                    msg.clone(),
                    JsonVal::obj(vec![
                        ("ok", JsonVal::Bool(false)),
                        ("denied", JsonVal::Bool(true)),
                        ("code", JsonVal::str("RECEIPT_NOT_FOUND")),
                        ("receipt_id", JsonVal::str(receipt_id)),
                        ("error", JsonVal::str(msg)),
                    ]),
                    true,
                );
            };
            if let Err(denied_result) = check_control_plane_raw_and_canonical(&receipt.target_path)
            {
                return denied_result;
            }
            if mode == ExecutionMode::DryRun {
                let text = format!(
                    "[dry_run] Receipt '{receipt_id}' (target '{}') passed Immutable Control Plane Guard; would undo.",
                    receipt.target_path
                );
                let structured = JsonVal::obj(vec![
                    ("ok", JsonVal::Bool(true)),
                    ("action", JsonVal::str("undo")),
                    ("mode", JsonVal::str(mode.as_str())),
                    ("dry_run", JsonVal::Bool(true)),
                    ("receipt_id", JsonVal::str(receipt_id)),
                    ("target_path", JsonVal::str(&receipt.target_path)),
                ]);
                return tool_call_result(text, structured, false);
            }
            // Mandatory cap-lease/1 broker authorization for live undo.
            if let Err(denied) = authorize_live_lease(state, args, EffectClass::ReversibleFs) {
                return denied;
            }
            match rustwin_vram::undo::undo_receipt_by_id(&root, receipt_id) {
                Ok(detail) => {
                    let text = format!("Undid receipt '{receipt_id}': {detail}");
                    let structured = JsonVal::obj(vec![
                        ("ok", JsonVal::Bool(true)),
                        ("action", JsonVal::str("undo")),
                        ("mode", JsonVal::str(mode.as_str())),
                        ("receipt_id", JsonVal::str(receipt_id)),
                        ("detail", JsonVal::str(detail)),
                    ]);
                    tool_call_result(text, structured, false)
                }
                Err(e) => tool_call_result(
                    format!("Undo failed for receipt '{receipt_id}': {e}"),
                    JsonVal::obj(vec![
                        ("ok", JsonVal::Bool(false)),
                        ("error", JsonVal::str(e)),
                    ]),
                    true,
                ),
            }
        }
        other => tool_call_result(
            format!("Invalid ai_undo action '{other}' (expected list, verify, preview, commit_write, or undo)."),
            JsonVal::obj(vec![
                ("ok", JsonVal::Bool(false)),
                ("error", JsonVal::str("invalid_action")),
            ]),
            true,
        ),
    }
}

fn exec_radar_hung(state: &ServerState, args: &JsonVal, mode: ExecutionMode) -> JsonVal {
    let action = args
        .get("action")
        .and_then(JsonVal::as_str)
        .unwrap_or("processes")
        .trim()
        .to_ascii_lowercase();

    match action.as_str() {
        "processes" => match rustwin_vram::radar::snapshot_processes_nt() {
            Ok(mut procs) => {
                let total = procs.len();
                procs.sort_by(|a, b| {
                    b.working_set_mib
                        .total_cmp(&a.working_set_mib)
                        .then_with(|| b.handle_count.cmp(&a.handle_count))
                });
                procs.truncate(30);
                let items: Vec<JsonVal> = procs
                    .iter()
                    .map(|p| parse_json(&p.to_json()).unwrap_or_else(|_| JsonVal::str(p.to_json())))
                    .collect();
                let text = format!(
                    "NT Process Radar: returned top {} of {total} live process(es) by RAM/handles (zero OpenProcess).",
                    items.len()
                );
                let structured = JsonVal::obj(vec![
                    ("ok", JsonVal::Bool(true)),
                    ("action", JsonVal::str("processes")),
                    ("total_processes", JsonVal::uint(total as u64)),
                    ("returned_count", JsonVal::uint(items.len() as u64)),
                    ("processes", JsonVal::Array(items)),
                ]);
                tool_call_result(text, structured, false)
            }
            Err(e) => tool_call_result(
                format!("NT process radar snapshot failed: {e}"),
                JsonVal::obj(vec![
                    ("ok", JsonVal::Bool(false)),
                    ("error", JsonVal::str(e)),
                ]),
                true,
            ),
        },
        "hung" => {
            let timeout_ms = args
                .get("timeout_ms")
                .and_then(JsonVal::as_u64)
                .unwrap_or(500)
                .clamp(50, 500) as u32;
            let hung = rustwin_vram::radar::scan_hung_windows(timeout_ms);
            let raw = rustwin_vram::radar::hung_windows_to_json(&hung);
            let parsed = parse_json(&raw).unwrap_or_else(|_| JsonVal::str(raw));
            let text = format!(
                "Hung window scan (timeout={timeout_ms}ms): detected {} unresponsive window(s).",
                hung.len()
            );
            let structured = JsonVal::obj(vec![
                ("ok", JsonVal::Bool(true)),
                ("action", JsonVal::str("hung")),
                ("timeout_ms", JsonVal::uint(u64::from(timeout_ms))),
                ("count", JsonVal::uint(hung.len() as u64)),
                ("hung_windows", parsed),
            ]);
            tool_call_result(text, structured, false)
        }
        "graceful_close" => {
            let Some(hwnd) = args.get("hwnd").and_then(JsonVal::as_u64) else {
                return tool_call_result(
                    "Missing required integer 'hwnd' for action='graceful_close'.".into(),
                    JsonVal::obj(vec![
                        ("ok", JsonVal::Bool(false)),
                        ("error", JsonVal::str("missing_hwnd")),
                    ]),
                    true,
                );
            };
            if hwnd == 0 {
                return tool_call_result(
                    "Invalid hwnd=0 for action='graceful_close'.".into(),
                    JsonVal::obj(vec![
                        ("ok", JsonVal::Bool(false)),
                        ("error", JsonVal::str("invalid_hwnd")),
                    ]),
                    true,
                );
            }
            // Enforce critical-system process guard before any WM_CLOSE!
            if let Some(pname) = args.get("process_name").and_then(JsonVal::as_str)
                && rustwin_vram::radar::is_critical_system_process(pname)
            {
                let msg = format!(
                    "CRITICAL_SYSTEM_PROCESS_PROTECTED: refused graceful_close on critical process '{pname}' (hwnd={hwnd})."
                );
                let structured = JsonVal::obj(vec![
                    ("ok", JsonVal::Bool(false)),
                    ("denied", JsonVal::Bool(true)),
                    ("code", JsonVal::str("CRITICAL_SYSTEM_PROCESS_PROTECTED")),
                    ("hwnd", JsonVal::uint(hwnd)),
                    ("process_name", JsonVal::str(pname)),
                    ("error", JsonVal::str(&msg)),
                ]);
                return tool_call_result(msg, structured, true);
            }
            let hung = rustwin_vram::radar::scan_hung_windows(500);
            if let Some(win) = hung.iter().find(|w| w.hwnd == hwnd as usize)
                && win.is_critical_system
            {
                let msg = format!(
                    "CRITICAL_SYSTEM_PROCESS_PROTECTED: refused graceful_close on critical window '{}' ({}, hwnd={hwnd}).",
                    win.title, win.process_name
                );
                let structured = JsonVal::obj(vec![
                    ("ok", JsonVal::Bool(false)),
                    ("denied", JsonVal::Bool(true)),
                    ("code", JsonVal::str("CRITICAL_SYSTEM_PROCESS_PROTECTED")),
                    ("hwnd", JsonVal::uint(hwnd)),
                    ("process_name", JsonVal::str(&win.process_name)),
                    ("error", JsonVal::str(&msg)),
                ]);
                return tool_call_result(msg, structured, true);
            }

            if mode == ExecutionMode::DryRun {
                let text = format!(
                    "[dry_run] Would post WM_CLOSE to non-critical hwnd={hwnd} via request_graceful_close."
                );
                let structured = JsonVal::obj(vec![
                    ("ok", JsonVal::Bool(true)),
                    ("action", JsonVal::str("graceful_close")),
                    ("mode", JsonVal::str(mode.as_str())),
                    ("dry_run", JsonVal::Bool(true)),
                    ("hwnd", JsonVal::uint(hwnd)),
                ]);
                return tool_call_result(text, structured, false);
            }

            if let Err(denied) = authorize_live_tool_lease(state, "rustwin_radar_hung", args) {
                return denied;
            }

            let posted = rustwin_vram::radar::request_graceful_close(hwnd as usize);
            let text = format!("Posted WM_CLOSE to hwnd={hwnd}: ok={posted}.");
            let structured = JsonVal::obj(vec![
                ("ok", JsonVal::Bool(posted)),
                ("action", JsonVal::str("graceful_close")),
                ("mode", JsonVal::str(mode.as_str())),
                ("hwnd", JsonVal::uint(hwnd)),
                ("posted", JsonVal::Bool(posted)),
            ]);
            tool_call_result(text, structured, !posted)
        }
        other => tool_call_result(
            format!("Invalid radar_hung action '{other}' (expected processes, hung, or graceful_close)."),
            JsonVal::obj(vec![
                ("ok", JsonVal::Bool(false)),
                ("error", JsonVal::str("invalid_action")),
            ]),
            true,
        ),
    }
}

fn validate_atlas_project_dir(raw: &str) -> Result<std::path::PathBuf, JsonVal> {
    if !is_strict_local_path_no_traversal(raw) {
        let msg = format!(
            "INVALID_PROJECT_DIR: rejected '{raw}' (must be a strict local drive path with no UNC/device/ADS/traversal)."
        );
        return Err(tool_call_result(
            msg.clone(),
            JsonVal::obj(vec![
                ("ok", JsonVal::Bool(false)),
                ("denied", JsonVal::Bool(true)),
                ("code", JsonVal::str("INVALID_PROJECT_DIR")),
                ("error", JsonVal::str(msg)),
            ]),
            true,
        ));
    }
    check_control_plane_raw_and_canonical(raw)?;
    match rustwin_vram::atlas::validate_local_project_root(Path::new(raw)) {
        Ok(canon) => Ok(canon),
        Err(rustwin_vram::atlas::AtlasError::ProtectedPath(p)) => {
            let msg = format!(
                "CONTROL_PLANE_PROTECTED: refused operation on protected path '{p}'."
            );
            Err(tool_call_result(
                msg.clone(),
                JsonVal::obj(vec![
                    ("ok", JsonVal::Bool(false)),
                    ("denied", JsonVal::Bool(true)),
                    ("code", JsonVal::str("CONTROL_PLANE_PROTECTED")),
                    ("error", JsonVal::str(msg)),
                ]),
                true,
            ))
        }
        Err(e) => {
            let msg = e.to_string();
            Err(tool_call_result(
                msg.clone(),
                JsonVal::obj(vec![
                    ("ok", JsonVal::Bool(false)),
                    ("denied", JsonVal::Bool(true)),
                    ("code", JsonVal::str(e.code())),
                    ("error", JsonVal::str(msg)),
                ]),
                true,
            ))
        }
    }
}

fn exec_atlas_status(args: &JsonVal) -> JsonVal {
    let project_path = match args.get("project_dir").and_then(JsonVal::as_str) {
        Some(raw) if !raw.trim().is_empty() => match validate_atlas_project_dir(raw.trim()) {
            Ok(p) => Some(p),
            Err(denied) => return denied,
        },
        _ => None,
    };

    let author_lane = args
        .get("author_lane")
        .and_then(JsonVal::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let critic_lane = args
        .get("critic_lane")
        .and_then(JsonVal::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let family_check = match (author_lane, critic_lane) {
        (Some(a), Some(c)) => match rustwin_vram::atlas::check_cross_family_lanes(a, c) {
            Ok((af, cf)) => Some(JsonVal::obj(vec![
                ("allowed", JsonVal::Bool(true)),
                ("author_lane", JsonVal::str(a)),
                ("author_family", JsonVal::str(af.as_str())),
                ("critic_lane", JsonVal::str(c)),
                ("critic_family", JsonVal::str(cf.as_str())),
            ])),
            Err(e) => {
                let msg = e.to_string();
                return tool_call_result(
                    msg.clone(),
                    JsonVal::obj(vec![
                        ("ok", JsonVal::Bool(false)),
                        ("allowed", JsonVal::Bool(false)),
                        ("code", JsonVal::str(e.code())),
                        ("author_lane", JsonVal::str(a)),
                        ("critic_lane", JsonVal::str(c)),
                        ("error", JsonVal::str(msg)),
                    ]),
                    true,
                );
            }
        },
        (Some(_), None) | (None, Some(_)) => {
            let msg = "INVALID_INPUT: both author_lane and critic_lane must be supplied together for cross-family validation.".to_string();
            return tool_call_result(
                msg.clone(),
                JsonVal::obj(vec![
                    ("ok", JsonVal::Bool(false)),
                    ("code", JsonVal::str("INVALID_INPUT")),
                    ("error", JsonVal::str(msg)),
                ]),
                true,
            );
        }
        (None, None) => None,
    };

    // Emit availability-only booleans so read-only / tainted callers never see host usernames or paths.
    let probe = rustwin_vram::atlas::ToolchainProbe::detect();
    let avail_raw = probe.to_availability_json();
    let toolchain = parse_json(&avail_raw).unwrap_or_else(|_| JsonVal::str(avail_raw));

    let (total_entries, chain_ok, chain_error, counts_json) = if let Some(ref p) = project_path {
        match rustwin_vram::atlas::load_atlas_entries(p) {
            Ok(entries) => {
                let (c_ok, c_err) = match rustwin_vram::atlas::verify_atlas_chain(&entries) {
                    Ok(()) => (true, None),
                    Err(e) => (false, Some(e)),
                };
                let mut by_status = Vec::new();
                for st in rustwin_vram::atlas::AtlasStatus::ALL {
                    let n = entries.iter().filter(|e| e.status == st).count() as u64;
                    by_status.push((st.as_str(), JsonVal::uint(n)));
                }
                (entries.len() as u64, c_ok, c_err, JsonVal::obj(by_status))
            }
            Err(e) => {
                let msg = format!("Failed to read atlas entries: {e}");
                return tool_call_result(
                    msg.clone(),
                    JsonVal::obj(vec![
                        ("ok", JsonVal::Bool(false)),
                        ("code", JsonVal::str(e.code())),
                        ("error", JsonVal::str(msg)),
                    ]),
                    true,
                );
            }
        }
    } else {
        (0, true, None, JsonVal::obj(vec![]))
    };

    let text = format!(
        "RustWin Verification Atlas ({}): entries={total_entries} | chain_ok={chain_ok} | lean4={} | cargo={}",
        rustwin_vram::atlas::ATLAS_PROTOCOL,
        probe.lean_exe.is_some(),
        probe.cargo_exe.is_some()
    );
    let mut fields = vec![
        ("ok", JsonVal::Bool(chain_ok)),
        ("protocol", JsonVal::str(rustwin_vram::atlas::ATLAS_PROTOCOL)),
        ("total_entries", JsonVal::uint(total_entries)),
        ("chain_ok", JsonVal::Bool(chain_ok)),
        ("counts", counts_json),
        ("toolchain", toolchain),
    ];
    if let Some(p) = project_path {
        fields.push(("project_dir", JsonVal::str(p.to_string_lossy().into_owned())));
    }
    if let Some(err) = chain_error {
        fields.push(("chain_error", JsonVal::str(err)));
    }
    if let Some(fc) = family_check {
        fields.push(("family_check", fc));
    }
    tool_call_result(text, JsonVal::obj(fields), !chain_ok)
}

fn exec_atlas_oracle(state: &ServerState, args: &JsonVal, mode: ExecutionMode) -> JsonVal {
    let Some(raw_dir) = args.get("project_dir").and_then(JsonVal::as_str) else {
        return tool_call_result(
            "Missing required string 'project_dir'.".into(),
            JsonVal::obj(vec![
                ("ok", JsonVal::Bool(false)),
                ("code", JsonVal::str("MISSING_PROJECT_DIR")),
            ]),
            true,
        );
    };
    let project_dir = match validate_atlas_project_dir(raw_dir.trim()) {
        Ok(p) => p,
        Err(denied) => return denied,
    };
    let explicit_kind = match args.get("kind").and_then(JsonVal::as_str) {
        Some(raw) if !raw.trim().is_empty() => match rustwin_vram::atlas::OracleKind::parse(raw) {
            Some(rustwin_vram::atlas::OracleKind::PythonScript) => {
                let msg = "ORACLE_KIND_FORBIDDEN: unsandboxed 'python-script' oracle is disabled over MCP; use rustwin_sandbox_run or a formal/build oracle (lean4, z3, rust-check, rust-test).".to_string();
                return tool_call_result(
                    msg.clone(),
                    JsonVal::obj(vec![
                        ("ok", JsonVal::Bool(false)),
                        ("denied", JsonVal::Bool(true)),
                        ("code", JsonVal::str("ORACLE_KIND_FORBIDDEN")),
                        ("error", JsonVal::str(msg)),
                    ]),
                    true,
                );
            }
            Some(k) => Some(k),
            None => {
                let msg = format!("INVALID_ORACLE_KIND: unsupported oracle kind '{raw}'.");
                return tool_call_result(
                    msg.clone(),
                    JsonVal::obj(vec![
                        ("ok", JsonVal::Bool(false)),
                        ("code", JsonVal::str("INVALID_ORACLE_KIND")),
                        ("error", JsonVal::str(msg)),
                    ]),
                    true,
                );
            }
        },
        _ => None,
    };
    let target = args
        .get("target")
        .and_then(JsonVal::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let timeout_secs = args
        .get("timeout_secs")
        .and_then(JsonVal::as_u64)
        .unwrap_or(180)
        .clamp(5, 600);

    let plan = match rustwin_vram::atlas::build_oracle_plan(&project_dir, explicit_kind, target) {
        Ok(Some(p)) => p,
        Ok(None) => {
            return tool_call_result(
                "No mechanical oracle configured or auto-detected for project_dir.".into(),
                JsonVal::obj(vec![
                    ("ok", JsonVal::Bool(true)),
                    ("mode", JsonVal::str(mode.as_str())),
                    ("oracle", JsonVal::Null),
                ]),
                false,
            );
        }
        Err(e) => {
            let msg = e.to_string();
            return tool_call_result(
                msg.clone(),
                JsonVal::obj(vec![
                    ("ok", JsonVal::Bool(false)),
                    ("code", JsonVal::str(e.code())),
                    ("error", JsonVal::str(msg)),
                ]),
                true,
            );
        }
    };

    if plan.kind == rustwin_vram::atlas::OracleKind::PythonScript {
        let msg = "ORACLE_KIND_FORBIDDEN: project '.verify-oracle.toml' resolved to unsandboxed 'python-script', which is disabled over MCP; use rustwin_sandbox_run or a formal/build oracle (lean4, z3, rust-check, rust-test).".to_string();
        return tool_call_result(
            msg.clone(),
            JsonVal::obj(vec![
                ("ok", JsonVal::Bool(false)),
                ("denied", JsonVal::Bool(true)),
                ("code", JsonVal::str("ORACLE_KIND_FORBIDDEN")),
                ("error", JsonVal::str(msg)),
            ]),
            true,
        );
    }

    if mode == ExecutionMode::DryRun {
        let static_cheats = match &plan.lean_scan_path {
            Some(p) if plan.kind == rustwin_vram::atlas::OracleKind::Lean4 => {
                rustwin_vram::atlas::scan_lean_cheats_with_root(p, Some(&plan.project_root))
            }
            _ => Vec::new(),
        };
        let cheat_vals: Vec<JsonVal> = static_cheats.iter().map(JsonVal::str).collect();
        let text = format!(
            "[dry_run] Planned mechanical oracle '{}' ({}) (static_cheats={}). Pass dry_run:false with --allow-mutations and a ProcessControl cap-lease/1 token to execute.",
            plan.kind.as_str(),
            plan.label,
            static_cheats.len()
        );
        let structured = JsonVal::obj(vec![
            ("ok", JsonVal::Bool(static_cheats.is_empty())),
            ("mode", JsonVal::str(mode.as_str())),
            ("dry_run", JsonVal::Bool(true)),
            ("kind", JsonVal::str(plan.kind.as_str())),
            ("label", JsonVal::str(plan.label)),
            ("static_cheat_flags", JsonVal::Array(cheat_vals)),
        ]);
        return tool_call_result(text, structured, !static_cheats.is_empty());
    }

    // Mandatory cap-lease/1 broker authorization for live host oracle process execution.
    if let Err(denied) = authorize_live_lease(state, args, EffectClass::ProcessControl) {
        return denied;
    }

    match rustwin_vram::atlas::run_oracle_plan(&plan, timeout_secs) {
        Ok(report) => {
            let parsed = parse_json(&report.to_json())
                .unwrap_or_else(|_| JsonVal::str(report.to_json()));
            let text = format!(
                "Oracle '{}' finished: passed={} exit={} timed_out={} cheats={} sha256={} ({}ms)",
                report.kind.as_str(),
                report.passed,
                report.exit_code,
                report.timed_out,
                report.cheat_flags.len(),
                report.output_sha256,
                report.elapsed_ms
            );
            let structured = JsonVal::obj(vec![
                ("ok", JsonVal::Bool(report.passed)),
                ("mode", JsonVal::str(mode.as_str())),
                ("report", parsed),
            ]);
            tool_call_result(text, structured, !report.passed)
        }
        Err(e) => {
            let msg = e.to_string();
            tool_call_result(
                msg.clone(),
                JsonVal::obj(vec![
                    ("ok", JsonVal::Bool(false)),
                    ("code", JsonVal::str(e.code())),
                    ("error", JsonVal::str(msg)),
                ]),
                true,
            )
        }
    }
}

fn exec_atlas_record(state: &ServerState, args: &JsonVal, mode: ExecutionMode) -> JsonVal {
    let Some(raw_dir) = args.get("project_dir").and_then(JsonVal::as_str) else {
        return tool_call_result(
            "Missing required string 'project_dir'.".into(),
            JsonVal::obj(vec![
                ("ok", JsonVal::Bool(false)),
                ("code", JsonVal::str("MISSING_PROJECT_DIR")),
            ]),
            true,
        );
    };
    let project_dir = match validate_atlas_project_dir(raw_dir.trim()) {
        Ok(p) => p,
        Err(denied) => return denied,
    };
    let claim = args
        .get("claim")
        .and_then(JsonVal::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    if claim.is_empty() {
        return tool_call_result(
            "INVALID_INPUT: claim must not be empty.".into(),
            JsonVal::obj(vec![
                ("ok", JsonVal::Bool(false)),
                ("code", JsonVal::str("INVALID_INPUT")),
            ]),
            true,
        );
    }
    let status_raw = args.get("status").and_then(JsonVal::as_str).unwrap_or("");
    let Some(status) = rustwin_vram::atlas::AtlasStatus::parse(status_raw) else {
        let msg = format!("INVALID_STATUS: unsupported status '{status_raw}'.");
        return tool_call_result(
            msg.clone(),
            JsonVal::obj(vec![
                ("ok", JsonVal::Bool(false)),
                ("code", JsonVal::str("INVALID_STATUS")),
                ("error", JsonVal::str(msg)),
            ]),
            true,
        );
    };

    let author_lane = args
        .get("author_lane")
        .and_then(JsonVal::as_str)
        .unwrap_or("")
        .to_string();
    let author_family_override = args
        .get("author_family")
        .and_then(JsonVal::as_str)
        .unwrap_or("")
        .to_string();
    let critic_lane = args
        .get("critic_lane")
        .and_then(JsonVal::as_str)
        .unwrap_or("")
        .to_string();
    let critic_family_override = args
        .get("critic_family")
        .and_then(JsonVal::as_str)
        .unwrap_or("")
        .to_string();
    let oracle_kind = match args.get("oracle_kind").and_then(JsonVal::as_str) {
        Some(raw) if !raw.trim().is_empty() => match rustwin_vram::atlas::OracleKind::parse(raw) {
            Some(k) => k,
            None => {
                let msg = format!("INVALID_ORACLE_KIND: unsupported oracle_kind '{raw}'.");
                return tool_call_result(
                    msg.clone(),
                    JsonVal::obj(vec![
                        ("ok", JsonVal::Bool(false)),
                        ("code", JsonVal::str("INVALID_ORACLE_KIND")),
                        ("error", JsonVal::str(msg)),
                    ]),
                    true,
                );
            }
        },
        _ => rustwin_vram::atlas::OracleKind::None,
    };
    let oracle_passed = args.get("oracle_passed").and_then(JsonVal::as_bool);
    let cheat_count = match args.get("cheat_count") {
        None | Some(JsonVal::Null) => 0usize,
        Some(v) => match v.as_u64() {
            Some(n) => n as usize,
            None => {
                let msg = "INVALID_INPUT: 'cheat_count' must be a non-negative integer.".to_string();
                return tool_call_result(
                    msg.clone(),
                    JsonVal::obj(vec![
                        ("ok", JsonVal::Bool(false)),
                        ("denied", JsonVal::Bool(true)),
                        ("code", JsonVal::str("INVALID_INPUT")),
                        ("error", JsonVal::str(msg)),
                    ]),
                    true,
                );
            }
        },
    };
    let oracle_sha256 = args
        .get("oracle_sha256")
        .and_then(JsonVal::as_str)
        .unwrap_or("")
        .to_string();

    // Fail-closed constitutional validation BEFORE dry_run or live write!
    let author_family =
        match rustwin_vram::atlas::resolve_family_checked(&author_family_override, &author_lane) {
            Ok(f) => f,
            Err(e) => {
                let msg = e.to_string();
                return tool_call_result(
                    msg.clone(),
                    JsonVal::obj(vec![
                        ("ok", JsonVal::Bool(false)),
                        ("denied", JsonVal::Bool(true)),
                        ("code", JsonVal::str(e.code())),
                        ("error", JsonVal::str(msg)),
                    ]),
                    true,
                );
            }
        };
    let critic_family =
        match rustwin_vram::atlas::resolve_family_checked(&critic_family_override, &critic_lane) {
            Ok(f) => f,
            Err(e) => {
                let msg = e.to_string();
                return tool_call_result(
                    msg.clone(),
                    JsonVal::obj(vec![
                        ("ok", JsonVal::Bool(false)),
                        ("denied", JsonVal::Bool(true)),
                        ("code", JsonVal::str(e.code())),
                        ("error", JsonVal::str(msg)),
                    ]),
                    true,
                );
            }
        };
    if let Err(e) = rustwin_vram::atlas::validate_transition(
        status,
        author_family,
        critic_family,
        oracle_kind,
        oracle_passed,
        rustwin_vram::atlas::is_valid_oracle_digest(oracle_sha256.trim().as_bytes()),
        cheat_count,
    ) {
        let msg = e.to_string();
        return tool_call_result(
            msg.clone(),
            JsonVal::obj(vec![
                ("ok", JsonVal::Bool(false)),
                ("denied", JsonVal::Bool(true)),
                ("code", JsonVal::str(e.code())),
                ("error", JsonVal::str(msg)),
            ]),
            true,
        );
    }

    if mode == ExecutionMode::DryRun {
        let text = format!(
            "[dry_run] Validated atlas/1 entry status={} (author={:?}, critic={:?}, oracle_passed={:?}) for '{}'. Pass dry_run:false with --allow-mutations and a ReversibleFs cap-lease/1 token to persist.",
            status.as_str(),
            author_family.map(rustwin_vram::atlas::ModelFamily::as_str),
            critic_family.map(rustwin_vram::atlas::ModelFamily::as_str),
            oracle_passed,
            project_dir.display()
        );
        let structured = JsonVal::obj(vec![
            ("ok", JsonVal::Bool(true)),
            ("mode", JsonVal::str(mode.as_str())),
            ("dry_run", JsonVal::Bool(true)),
            ("status", JsonVal::str(status.as_str())),
            (
                "author_family",
                match author_family {
                    Some(f) => JsonVal::str(f.as_str()),
                    None => JsonVal::Null,
                },
            ),
            (
                "critic_family",
                match critic_family {
                    Some(f) => JsonVal::str(f.as_str()),
                    None => JsonVal::Null,
                },
            ),
        ]);
        return tool_call_result(text, structured, false);
    }

    // Mandatory cap-lease/1 broker authorization for live atlas filesystem persistence.
    if let Err(denied) = authorize_live_lease(state, args, EffectClass::ReversibleFs) {
        return denied;
    }

    let input = rustwin_vram::atlas::RecordInput {
        claim,
        status,
        author_lane,
        author_family_override,
        critic_lane,
        critic_family_override,
        reverse_spec_check: args
            .get("reverse_spec_check")
            .and_then(JsonVal::as_str)
            .unwrap_or("")
            .to_string(),
        oracle_kind,
        oracle_passed,
        oracle_sha256,
        cheat_count,
        dead_end_reason: args
            .get("dead_end_reason")
            .and_then(JsonVal::as_str)
            .unwrap_or("")
            .to_string(),
        repro_cmd: args
            .get("repro_cmd")
            .and_then(JsonVal::as_str)
            .unwrap_or("")
            .to_string(),
    };
    match rustwin_vram::atlas::record_atlas_entry(&project_dir, input) {
        Ok((entry, md_path)) => {
            let parsed_entry = parse_json(&entry.to_json_line())
                .unwrap_or_else(|_| JsonVal::str(entry.to_json_line()));
            let text = format!(
                "Recorded atlas/1 entry '{}' [{}] and exported '{}'.",
                entry.id,
                entry.status.as_str(),
                md_path.display()
            );
            let structured = JsonVal::obj(vec![
                ("ok", JsonVal::Bool(true)),
                ("mode", JsonVal::str(mode.as_str())),
                ("entry", parsed_entry),
                ("atlas_md", JsonVal::str(md_path.to_string_lossy().into_owned())),
            ]);
            tool_call_result(text, structured, false)
        }
        Err(e) => {
            let msg = e.to_string();
            tool_call_result(
                msg.clone(),
                JsonVal::obj(vec![
                    ("ok", JsonVal::Bool(false)),
                    ("denied", JsonVal::Bool(true)),
                    ("code", JsonVal::str(e.code())),
                    ("error", JsonVal::str(msg)),
                ]),
                true,
            )
        }
    }
}

fn print_help() {
    println!(
        "{SERVER_NAME} {SERVER_VERSION} -- Zero-Crate Agent-Native OS MCP Server (RustWin OS 2.0)\n\
         \n\
         USAGE:\n\
           rustwin-mcp [OPTIONS]\n\
         \n\
         OPTIONS:\n\
           --allow-mutations   Allow live mutating OS tool calls (default: read-only + dry_run preview)\n\
           --allow-self-lease  Allow in-session cap-lease/1 minting via rustwin_policy_check(action='issue_lease')\n\
                               (default: disabled; combine --allow-mutations --allow-self-lease for live MCP sessions)\n\
           --print-manifest    Print canonical tool manifest JSON + SHA-256 fingerprint and exit\n\
           --version, -V       Print version and exit\n\
           --help, -h          Print this help and exit"
    );
}

fn drain_until_newline<R: BufRead>(reader: &mut R) {
    let mut discard = [0u8; 4096];
    loop {
        match reader.read(&mut discard) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if discard[..n].contains(&b'\n') {
                    break;
                }
            }
        }
    }
}

fn main() {
    let mut allow_mutations = false;
    let mut allow_self_lease = false;
    for arg in std::env::args().skip(1) {
        match arg.as_str() {
            "--version" | "-V" => {
                println!("{SERVER_NAME} {SERVER_VERSION}");
                return;
            }
            "--print-manifest" => {
                println!("{}", build_manifest_json().to_json());
                return;
            }
            "--allow-mutations" => {
                allow_mutations = true;
            }
            "--allow-self-lease" => {
                allow_self_lease = true;
            }
            "--help" | "-h" => {
                print_help();
                return;
            }
            other => {
                eprintln!("Unknown argument: {other}");
                std::process::exit(2);
            }
        }
    }

    let state = ServerState::new_with_options(allow_mutations, allow_self_lease);
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());
    let mut reader = io::BufReader::new(stdin.lock());
    let mut raw = Vec::new();

    loop {
        raw.clear();
        let read_res = (&mut reader)
            .take((MAX_JSON_BYTES + 1) as u64)
            .read_until(b'\n', &mut raw);
        match read_res {
            Ok(0) => break,
            Ok(_) if raw.len() > MAX_JSON_BYTES => {
                if !raw.ends_with(b"\n") {
                    drain_until_newline(&mut reader);
                }
                let err = jsonrpc_err(
                    JsonVal::Null,
                    -32600,
                    "Request line exceeds maximum frame size",
                );
                if writeln!(out, "{err}").is_err() || out.flush().is_err() {
                    break;
                }
            }
            Ok(_) => {
                let line = match std::str::from_utf8(&raw) {
                    Ok(s) => s.trim_start_matches('\u{FEFF}'),
                    Err(_) => {
                        let err = jsonrpc_err(JsonVal::Null, -32700, "Parse error: invalid UTF-8");
                        if writeln!(out, "{err}").is_err() || out.flush().is_err() {
                            break;
                        }
                        continue;
                    }
                };
                if let Some(reply) = handle_rpc_line(&state, line)
                    && (writeln!(out, "{reply}").is_err() || out.flush().is_err())
                {
                    break;
                }
            }
            Err(_) => break,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initialize_and_notifications_and_ping_follow_mcp_spec() {
        let state = ServerState::new(false);

        let init_req = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}"#;
        let resp = parse_json(&handle_rpc_line(&state, init_req).expect("initialize reply"))
            .expect("valid json");
        assert_eq!(resp.get("id").and_then(JsonVal::as_i64), Some(1));
        let res = resp.get("result").expect("result");
        assert_eq!(
            res.get("protocolVersion").and_then(JsonVal::as_str),
            Some("2025-03-26")
        );
        assert_eq!(
            res.get("serverInfo")
                .and_then(|s| s.get("name"))
                .and_then(JsonVal::as_str),
            Some("rustwin-mcp")
        );
        assert_eq!(
            res.get("serverInfo")
                .and_then(|s| s.get("version"))
                .and_then(JsonVal::as_str),
            Some(env!("CARGO_PKG_VERSION"))
        );

        // Notification MUST NOT produce a response.
        assert!(
            handle_rpc_line(
                &state,
                r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#
            )
            .is_none()
        );

        // Ping returns empty result object.
        let ping = parse_json(
            &handle_rpc_line(&state, r#"{"jsonrpc":"2.0","id":"p1","method":"ping"}"#)
                .expect("ping reply"),
        )
        .expect("valid json");
        assert_eq!(ping.get("id").and_then(JsonVal::as_str), Some("p1"));
        assert_eq!(
            ping.get("result").and_then(JsonVal::as_object).map(|o| o.len()),
            Some(0)
        );
    }

    #[test]
    fn tools_list_and_search_tools_expose_all_18_tools() {
        let state = ServerState::new(false);
        let list_raw = handle_rpc_line(&state, r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#)
            .expect("tools/list reply");
        let list = parse_json(&list_raw).expect("valid json");
        let tools = list
            .get("result")
            .and_then(|r| r.get("tools"))
            .and_then(JsonVal::as_array)
            .expect("tools array");
        assert_eq!(tools.len(), 18);

        let search_atlas = r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"rustwin_search_tools","arguments":{"category":"atlas"}}}"#;
        let atlas_res = parse_json(&handle_rpc_line(&state, search_atlas).expect("atlas reply"))
            .expect("json");
        assert_eq!(
            atlas_res
                .get("result")
                .and_then(|r| r.get("structuredContent"))
                .and_then(|s| s.get("count"))
                .and_then(JsonVal::as_u64),
            Some(3)
        );

        let search_req = r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"rustwin_search_tools","arguments":{"query":"gguf"}}}"#;
        let search = parse_json(&handle_rpc_line(&state, search_req).expect("search reply"))
            .expect("valid json");
        let sc = search
            .get("result")
            .and_then(|r| r.get("structuredContent"))
            .expect("structuredContent");
        assert_eq!(sc.get("count").and_then(JsonVal::as_u64), Some(1));
        let found_name = sc
            .get("tools")
            .and_then(JsonVal::as_array)
            .and_then(|a| a.first())
            .and_then(|t| t.get("name"))
            .and_then(JsonVal::as_str);
        assert_eq!(found_name, Some("rustwin_gguf_fit"));

        // Progressive discovery finds the 4 new tools by category/keyword.
        let search_doc = r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"rustwin_search_tools","arguments":{"category":"doctor"}}}"#;
        let doc_res = parse_json(&handle_rpc_line(&state, search_doc).expect("reply")).expect("json");
        assert_eq!(
            doc_res
                .get("result")
                .and_then(|r| r.get("structuredContent"))
                .and_then(|s| s.get("count"))
                .and_then(JsonVal::as_u64),
            Some(2)
        );
    }

    #[test]
    fn doctor_display_and_locksmith_enforce_dry_run_default_taint_and_control_plane() {
        let ro_state = ServerState::new(false);
        let mut_state = ServerState::new(true);

        // 1. rustwin_display_control set_brightness defaults to dry_run: true when omitted (with trusted taint).
        let disp_default = r#"{"jsonrpc":"2.0","id":40,"method":"tools/call","params":{"name":"rustwin_display_control","arguments":{"action":"set_brightness","monitor_index":0,"percent":70},"_meta":{"taint":"trusted"}}}"#;
        let resp_disp = parse_json(&handle_rpc_line(&ro_state, disp_default).expect("reply"))
            .expect("json");
        assert_eq!(
            resp_disp
                .get("result")
                .and_then(|r| r.get("isError"))
                .and_then(JsonVal::as_bool),
            Some(false)
        );
        assert_eq!(
            resp_disp
                .get("result")
                .and_then(|r| r.get("structuredContent"))
                .and_then(|s| s.get("dry_run"))
                .and_then(JsonVal::as_bool),
            Some(true)
        );

        // 2. Explicit dry_run: false in read-only mode is denied (READ_ONLY_MODE).
        let disp_live = r#"{"jsonrpc":"2.0","id":41,"method":"tools/call","params":{"name":"rustwin_display_control","arguments":{"action":"set_brightness","monitor_index":0,"percent":70,"dry_run":false},"_meta":{"taint":"trusted"}}}"#;
        let resp_ro = parse_json(&handle_rpc_line(&ro_state, disp_live).expect("reply"))
            .expect("json");
        assert_eq!(
            resp_ro
                .get("result")
                .and_then(|r| r.get("structuredContent"))
                .and_then(|s| s.get("code"))
                .and_then(JsonVal::as_str),
            Some("READ_ONLY_MODE")
        );

        // 3. rustwin_doctor repair defaults to dry_run: true and rejects untrusted taint.
        let doc_taint = r#"{"jsonrpc":"2.0","id":42,"method":"tools/call","params":{"name":"rustwin_doctor","arguments":{"action":"repair","card":"store_winget"},"_meta":{"taint":"untrusted"}}}"#;
        let resp_dt = parse_json(&handle_rpc_line(&mut_state, doc_taint).expect("reply"))
            .expect("json");
        assert_eq!(
            resp_dt
                .get("result")
                .and_then(|r| r.get("structuredContent"))
                .and_then(|s| s.get("code"))
                .and_then(JsonVal::as_str),
            Some("TAINT_BARRIER_BLOCKED")
        );

        let doc_dry = r#"{"jsonrpc":"2.0","id":43,"method":"tools/call","params":{"name":"rustwin_doctor","arguments":{"action":"repair","card":"store_winget"},"_meta":{"taint":"trusted"}}}"#;
        let resp_dd = parse_json(&handle_rpc_line(&ro_state, doc_dry).expect("reply"))
            .expect("json");
        assert_eq!(
            resp_dd
                .get("result")
                .and_then(|r| r.get("structuredContent"))
                .and_then(|s| s.get("dry_run"))
                .and_then(JsonVal::as_bool),
            Some(true)
        );

        // 4. rustwin_file_locksmith delete_posix MUST block protected paths even with --allow-mutations & dry_run: false.
        let lock_protected = r#"{"jsonrpc":"2.0","id":44,"method":"tools/call","params":{"name":"rustwin_file_locksmith","arguments":{"action":"delete_posix","path":"C:\\Program Files\\RustWin\\rustwin-mcp.exe","dry_run":false},"_meta":{"taint":"trusted"}}}"#;
        let resp_lp = parse_json(&handle_rpc_line(&mut_state, lock_protected).expect("reply"))
            .expect("json");
        assert_eq!(
            resp_lp
                .get("result")
                .and_then(|r| r.get("isError"))
                .and_then(JsonVal::as_bool),
            Some(true)
        );
        assert_eq!(
            resp_lp
                .get("result")
                .and_then(|r| r.get("structuredContent"))
                .and_then(|s| s.get("code"))
                .and_then(JsonVal::as_str),
            Some("CONTROL_PLANE_PROTECTED")
        );

        // 5. rustwin_file_locksmith delete_posix also blocks untrusted taint.
        let lock_taint = r#"{"jsonrpc":"2.0","id":45,"method":"tools/call","params":{"name":"rustwin_file_locksmith","arguments":{"action":"delete_posix","path":"D:\\tmp\\scratch.bin"},"_meta":{"taint":"untrusted"}}}"#;
        let resp_lt = parse_json(&handle_rpc_line(&mut_state, lock_taint).expect("reply"))
            .expect("json");
        assert_eq!(
            resp_lt
                .get("result")
                .and_then(|r| r.get("structuredContent"))
                .and_then(|s| s.get("code"))
                .and_then(JsonVal::as_str),
            Some("TAINT_BARRIER_BLOCKED")
        );

        // 6. rustwin_file_locksmith delete_posix on non-protected path defaults to dry_run: true safely.
        let lock_dry = r#"{"jsonrpc":"2.0","id":46,"method":"tools/call","params":{"name":"rustwin_file_locksmith","arguments":{"action":"delete_posix","path":"D:\\tmp\\safe_scratch.bin"},"_meta":{"taint":"trusted"}}}"#;
        let resp_ld = parse_json(&handle_rpc_line(&ro_state, lock_dry).expect("reply"))
            .expect("json");
        assert_eq!(
            resp_ld
                .get("result")
                .and_then(|r| r.get("isError"))
                .and_then(JsonVal::as_bool),
            Some(false)
        );
        assert_eq!(
            resp_ld
                .get("result")
                .and_then(|r| r.get("structuredContent"))
                .and_then(|s| s.get("dry_run"))
                .and_then(JsonVal::as_bool),
            Some(true)
        );
    }

    #[test]
    fn taint_barrier_hard_denies_untrusted_mutating_calls_via_meta_and_arg() {
        let state = ServerState::new(true);

        // Untrusted via MCP params._meta.taint
        let req_meta = r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"rustwin_profile","arguments":{"action":"apply","profile":"gaming"},"_meta":{"taint":"untrusted"}}}"#;
        let resp = parse_json(&handle_rpc_line(&state, req_meta).expect("reply")).expect("json");
        let res = resp.get("result").expect("result");
        assert_eq!(res.get("isError").and_then(JsonVal::as_bool), Some(true));
        assert_eq!(
            res.get("structuredContent")
                .and_then(|s| s.get("code"))
                .and_then(JsonVal::as_str),
            Some("TAINT_BARRIER_BLOCKED")
        );

        // Untrusted via arguments._taint
        let req_arg = r#"{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"rustwin_gpu_lease","arguments":{"action":"acquire","_taint":"untrusted","dry_run":true}}}"#;
        let resp2 = parse_json(&handle_rpc_line(&state, req_arg).expect("reply")).expect("json");
        assert_eq!(
            resp2
                .get("result")
                .and_then(|r| r.get("structuredContent"))
                .and_then(|s| s.get("code"))
                .and_then(JsonVal::as_str),
            Some("TAINT_BARRIER_BLOCKED")
        );

        // Shadowing attack: _meta.taint="trusted" + arguments._taint="untrusted" MUST deny!
        let req_shadow = r#"{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"rustwin_profile","arguments":{"action":"apply","profile":"gaming","_taint":"untrusted"},"_meta":{"taint":"trusted"}}}"#;
        let resp_shadow =
            parse_json(&handle_rpc_line(&state, req_shadow).expect("reply")).expect("json");
        assert_eq!(
            resp_shadow
                .get("result")
                .and_then(|r| r.get("structuredContent"))
                .and_then(|s| s.get("code"))
                .and_then(JsonVal::as_str),
            Some("TAINT_BARRIER_BLOCKED")
        );

        // Duplicate JSON key attack: {"taint":"untrusted","taint":"trusted"} MUST deny!
        let req_dup = r#"{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"rustwin_autopilot","arguments":{"action":"set","enabled":true},"_meta":{"taint":"untrusted","taint":"trusted"}}}"#;
        let resp_dup = parse_json(&handle_rpc_line(&state, req_dup).expect("reply")).expect("json");
        assert_eq!(
            resp_dup
                .get("result")
                .and_then(|r| r.get("structuredContent"))
                .and_then(|s| s.get("code"))
                .and_then(JsonVal::as_str),
            Some("TAINT_BARRIER_BLOCKED")
        );

        // Fail-closed allowlist: "web" and boolean `true` taint values MUST deny!
        for raw_req in [
            r#"{"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":"rustwin_autopilot","arguments":{"action":"set","enabled":true},"_meta":{"taint":"web"}}}"#,
            r#"{"jsonrpc":"2.0","id":15,"method":"tools/call","params":{"name":"rustwin_autopilot","arguments":{"action":"set","enabled":true,"taint":true}}}"#,
        ] {
            let r = parse_json(&handle_rpc_line(&state, raw_req).expect("reply")).expect("json");
            assert_eq!(
                r.get("result")
                    .and_then(|res| res.get("structuredContent"))
                    .and_then(|s| s.get("code"))
                    .and_then(JsonVal::as_str),
                Some("TAINT_BARRIER_BLOCKED")
            );
        }
    }

    #[test]
    fn read_only_mode_blocks_live_mutation_but_allows_dry_run() {
        let state = ServerState::new(false);

        // Explicit dry_run: false in read-only mode is denied (READ_ONLY_MODE) when taint is trusted.
        let live_req = r#"{"jsonrpc":"2.0","id":20,"method":"tools/call","params":{"name":"rustwin_autopilot","arguments":{"action":"set","enabled":true,"dry_run":false},"_meta":{"taint":"trusted"}}}"#;
        let resp = parse_json(&handle_rpc_line(&state, live_req).expect("reply")).expect("json");
        let res = resp.get("result").expect("result");
        assert_eq!(res.get("isError").and_then(JsonVal::as_bool), Some(true));
        assert_eq!(
            res.get("structuredContent")
                .and_then(|s| s.get("code"))
                .and_then(JsonVal::as_str),
            Some("READ_ONLY_MODE")
        );

        // Omitting dry_run uniformly defaults to dry_run: true across ALL mutating tools (when trusted).
        let omitted_req = r#"{"jsonrpc":"2.0","id":21,"method":"tools/call","params":{"name":"rustwin_autopilot","arguments":{"action":"set","enabled":true},"_meta":{"taint":"trusted"}}}"#;
        let resp_dry =
            parse_json(&handle_rpc_line(&state, omitted_req).expect("reply")).expect("json");
        let res_dry = resp_dry.get("result").expect("result");
        assert_eq!(res_dry.get("isError").and_then(JsonVal::as_bool), Some(false));
        assert_eq!(
            res_dry
                .get("structuredContent")
                .and_then(|s| s.get("dry_run"))
                .and_then(JsonVal::as_bool),
            Some(true)
        );

        // gpu_lease with dry_run omitted also defaults safely to dry_run: true without touching IPC.
        let lease_dry = r#"{"jsonrpc":"2.0","id":22,"method":"tools/call","params":{"name":"rustwin_gpu_lease","arguments":{"action":"acquire","holder":"unit-test"},"_meta":{"taint":"trusted"}}}"#;
        let resp_lease =
            parse_json(&handle_rpc_line(&state, lease_dry).expect("reply")).expect("json");
        assert_eq!(
            resp_lease
                .get("result")
                .and_then(|r| r.get("isError"))
                .and_then(JsonVal::as_bool),
            Some(false)
        );
        assert_eq!(
            resp_lease
                .get("result")
                .and_then(|r| r.get("structuredContent"))
                .and_then(|s| s.get("dry_run"))
                .and_then(JsonVal::as_bool),
            Some(true)
        );
    }

    #[test]
    fn destructive_hint_and_locksmith_bypass_vectors_are_enforced() {
        let state = ServerState::new(true);

        // tools/list marks rustwin_file_locksmith and rustwin_doctor as destructiveHint: true
        let list = parse_json(
            &handle_rpc_line(&state, r#"{"jsonrpc":"2.0","id":50,"method":"tools/list"}"#)
                .expect("reply"),
        )
        .expect("json");
        let tools = list
            .get("result")
            .and_then(|r| r.get("tools"))
            .and_then(JsonVal::as_array)
            .expect("tools");
        for destructive_name in ["rustwin_file_locksmith", "rustwin_doctor"] {
            let tool = tools
                .iter()
                .find(|t| t.get("name").and_then(JsonVal::as_str) == Some(destructive_name))
                .expect("tool present");
            assert_eq!(
                tool.get("annotations")
                    .and_then(|a| a.get("destructiveHint"))
                    .and_then(JsonVal::as_bool),
                Some(true),
                "{destructive_name} must advertise destructiveHint: true"
            );
        }

        // delete_posix blocks all 6+ control-plane bypass vectors even with --allow-mutations & dry_run: false.
        let local_rustwin = rustwin_vram::paths::local_appdata_root()
            .join("RustWin")
            .join("rustwind.exe")
            .display()
            .to_string();
        for bypass_path in [
            r"C:\Users\Alice\.gemini\mcp_config.json.",
            r"C:\Program Files\RustWin.\rustwind.exe",
            r"C:\Users\Alice\rustwin-os.toml ",
            r"C:\Users\Alice\rustwin-os.toml::$DATA",
            "pre-commit",
            r"\\evil\share\a",
            r"\\.\PhysicalDrive0",
            local_rustwin.as_str(),
        ] {
            let req = JsonVal::obj(vec![
                ("jsonrpc", JsonVal::str("2.0")),
                ("id", JsonVal::int(51)),
                ("method", JsonVal::str("tools/call")),
                (
                    "params",
                    JsonVal::obj(vec![
                        ("name", JsonVal::str("rustwin_file_locksmith")),
                        ("_meta", JsonVal::obj(vec![("taint", JsonVal::str("trusted"))])),
                        (
                            "arguments",
                            JsonVal::obj(vec![
                                ("action", JsonVal::str("delete_posix")),
                                ("path", JsonVal::str(bypass_path)),
                                ("dry_run", JsonVal::Bool(false)),
                            ]),
                        ),
                    ]),
                ),
            ])
            .to_json();
            let resp = parse_json(&handle_rpc_line(&state, &req).expect("reply")).expect("json");
            assert_eq!(
                resp.get("result")
                    .and_then(|r| r.get("structuredContent"))
                    .and_then(|s| s.get("code"))
                    .and_then(JsonVal::as_str),
                Some("CONTROL_PLANE_PROTECTED"),
                "delete_posix MUST block bypass vector: {bypass_path}"
            );
        }
    }

    #[test]
    fn policy_check_tool_reports_protected_and_allowed_paths() {
        let state = ServerState::new(false);
        let req_blocked = r#"{"jsonrpc":"2.0","id":30,"method":"tools/call","params":{"name":"rustwin_policy_check","arguments":{"path":"C:\\Program Files\\RustWin\\rustwin-mcp.exe"}}}"#;
        let resp = parse_json(&handle_rpc_line(&state, req_blocked).expect("reply")).expect("json");
        assert_eq!(
            resp.get("result")
                .and_then(|r| r.get("structuredContent"))
                .and_then(|s| s.get("protected"))
                .and_then(JsonVal::as_bool),
            Some(true)
        );

        let req_ok = r#"{"jsonrpc":"2.0","id":31,"method":"tools/call","params":{"name":"rustwin_policy_check","arguments":{"path":"D:\\Models\\llama.gguf"}}}"#;
        let resp_ok = parse_json(&handle_rpc_line(&state, req_ok).expect("reply")).expect("json");
        assert_eq!(
            resp_ok
                .get("result")
                .and_then(|r| r.get("structuredContent"))
                .and_then(|s| s.get("protected"))
                .and_then(JsonVal::as_bool),
            Some(false)
        );
    }

    #[test]
    fn sandbox_ai_undo_and_radar_tools_enforce_firewalls_and_dry_run() {
        let ro_state = ServerState::new(false);
        let mut_state = ServerState::new(true);

        // 1. rustwin_sandbox_run: status & wsb_xml work in read-only mode; appcontainer defaults to dry_run: true and rejects non-.exe paths.
        let sb_status = r#"{"jsonrpc":"2.0","id":60,"method":"tools/call","params":{"name":"rustwin_sandbox_run","arguments":{"action":"status"}}}"#;
        let r_sbs = parse_json(&handle_rpc_line(&ro_state, sb_status).expect("reply")).expect("json");
        assert_eq!(
            r_sbs
                .get("result")
                .and_then(|r| r.get("structuredContent"))
                .and_then(|s| s.get("enforcement"))
                .and_then(JsonVal::as_str),
            Some("os_enforced_appcontainer")
        );

        let sb_wsb = r#"{"jsonrpc":"2.0","id":61,"method":"tools/call","params":{"name":"rustwin_sandbox_run","arguments":{"action":"wsb_xml","ro_host_folder":"D:\\tmp\\honeypot"}}}"#;
        let r_wsb = parse_json(&handle_rpc_line(&ro_state, sb_wsb).expect("reply")).expect("json");
        assert_eq!(
            r_wsb
                .get("result")
                .and_then(|r| r.get("isError"))
                .and_then(JsonVal::as_bool),
            Some(false)
        );
        assert!(
            r_wsb
                .get("result")
                .and_then(|r| r.get("structuredContent"))
                .and_then(|s| s.get("xml"))
                .and_then(JsonVal::as_str)
                .unwrap_or("")
                .contains("<Networking>Disable</Networking>")
        );

        let sb_dry = r#"{"jsonrpc":"2.0","id":62,"method":"tools/call","params":{"name":"rustwin_sandbox_run","arguments":{"action":"appcontainer","exe_path":"C:\\Windows\\System32\\whoami.exe"},"_meta":{"taint":"trusted"}}}"#;
        let r_sbd = parse_json(&handle_rpc_line(&ro_state, sb_dry).expect("reply")).expect("json");
        assert_eq!(
            r_sbd
                .get("result")
                .and_then(|r| r.get("structuredContent"))
                .and_then(|s| s.get("dry_run"))
                .and_then(JsonVal::as_bool),
            Some(true)
        );

        let sb_bad_exe = r#"{"jsonrpc":"2.0","id":63,"method":"tools/call","params":{"name":"rustwin_sandbox_run","arguments":{"action":"appcontainer","exe_path":"relative\\script.bat"},"_meta":{"taint":"trusted"}}}"#;
        let r_sbb = parse_json(&handle_rpc_line(&ro_state, sb_bad_exe).expect("reply")).expect("json");
        assert_eq!(
            r_sbb
                .get("result")
                .and_then(|r| r.get("structuredContent"))
                .and_then(|s| s.get("error"))
                .and_then(JsonVal::as_str),
            Some("invalid_exe_path")
        );

        // 2. rustwin_ai_undo: commit_write MUST be blocked by ImmutableControlPlaneGuard on protected paths even with --allow-mutations & dry_run: false.
        for protected_path in [
            r"C:\Users\Alice\.gemini\mcp_config.json",
            r"C:\Program Files\RustWin\rustwin-mcp.exe",
            r"C:\Users\Alice\rustwin-os.toml.",
            r"C:\Users\Alice\rustwin-os.toml::$DATA",
            "relative.txt",
        ] {
            let req = JsonVal::obj(vec![
                ("jsonrpc", JsonVal::str("2.0")),
                ("id", JsonVal::int(64)),
                ("method", JsonVal::str("tools/call")),
                (
                    "params",
                    JsonVal::obj(vec![
                        ("name", JsonVal::str("rustwin_ai_undo")),
                        ("_meta", JsonVal::obj(vec![("taint", JsonVal::str("trusted"))])),
                        (
                            "arguments",
                            JsonVal::obj(vec![
                                ("action", JsonVal::str("commit_write")),
                                ("path", JsonVal::str(protected_path)),
                                ("content", JsonVal::str("pwned")),
                                ("dry_run", JsonVal::Bool(false)),
                            ]),
                        ),
                    ]),
                ),
            ])
            .to_json();
            let resp = parse_json(&handle_rpc_line(&mut_state, &req).expect("reply")).expect("json");
            assert_eq!(
                resp.get("result")
                    .and_then(|r| r.get("structuredContent"))
                    .and_then(|s| s.get("code"))
                    .and_then(JsonVal::as_str),
                Some("CONTROL_PLANE_PROTECTED"),
                "commit_write MUST block protected path: {protected_path}"
            );
        }

        // rustwin_ai_undo commit_write with untrusted taint is hard denied by Taint-Barrier.
        let undo_taint = r#"{"jsonrpc":"2.0","id":65,"method":"tools/call","params":{"name":"rustwin_ai_undo","arguments":{"action":"commit_write","path":"D:\\tmp\\ok.txt","content":"hi"},"_meta":{"taint":"web"}}}"#;
        let r_ut = parse_json(&handle_rpc_line(&mut_state, undo_taint).expect("reply")).expect("json");
        assert_eq!(
            r_ut.get("result")
                .and_then(|r| r.get("structuredContent"))
                .and_then(|s| s.get("code"))
                .and_then(JsonVal::as_str),
            Some("TAINT_BARRIER_BLOCKED")
        );

        // 3. rustwin_radar_hung: processes returns <= 30 items; graceful_close blocks critical system processes.
        let radar_procs = r#"{"jsonrpc":"2.0","id":66,"method":"tools/call","params":{"name":"rustwin_radar_hung","arguments":{"action":"processes"}}}"#;
        let r_rp = parse_json(&handle_rpc_line(&ro_state, radar_procs).expect("reply")).expect("json");
        assert_eq!(
            r_rp.get("result")
                .and_then(|r| r.get("isError"))
                .and_then(JsonVal::as_bool),
            Some(false)
        );
        let returned = r_rp
            .get("result")
            .and_then(|r| r.get("structuredContent"))
            .and_then(|s| s.get("returned_count"))
            .and_then(JsonVal::as_u64)
            .unwrap_or(999);
        assert!(returned <= 30, "processes must be bounded to <= 30, got {returned}");

        let radar_crit = r#"{"jsonrpc":"2.0","id":67,"method":"tools/call","params":{"name":"rustwin_radar_hung","arguments":{"action":"graceful_close","hwnd":12345,"process_name":"dwm.exe","dry_run":false},"_meta":{"taint":"trusted"}}}"#;
        let r_rc = parse_json(&handle_rpc_line(&mut_state, radar_crit).expect("reply")).expect("json");
        assert_eq!(
            r_rc.get("result")
                .and_then(|r| r.get("structuredContent"))
                .and_then(|s| s.get("code"))
                .and_then(JsonVal::as_str),
            Some("CRITICAL_SYSTEM_PROCESS_PROTECTED")
        );
    }

    #[test]
    fn ancestor_canonicalization_undo_guard_and_sandbox_path_hardening() {
        let mut_state = ServerState::new(true);

        // 1. P0 #1: Non-existent child under 8.3 short name C:\PROGRA~1\RustWin\new.txt
        // walks up to existing ancestor C:\PROGRA~1 -> C:\Program Files -> blocked!
        let short_new = r"C:\PROGRA~1\RustWin\new.txt";
        let commit_short = JsonVal::obj(vec![
            ("jsonrpc", JsonVal::str("2.0")),
            ("id", JsonVal::int(70)),
            ("method", JsonVal::str("tools/call")),
            (
                "params",
                JsonVal::obj(vec![
                    ("name", JsonVal::str("rustwin_ai_undo")),
                    ("_meta", JsonVal::obj(vec![("taint", JsonVal::str("trusted"))])),
                    (
                        "arguments",
                        JsonVal::obj(vec![
                            ("action", JsonVal::str("commit_write")),
                            ("path", JsonVal::str(short_new)),
                            ("content", JsonVal::str("test")),
                            ("dry_run", JsonVal::Bool(false)),
                        ]),
                    ),
                ]),
            ),
        ])
        .to_json();
        let resp_short =
            parse_json(&handle_rpc_line(&mut_state, &commit_short).expect("reply")).expect("json");
        assert_eq!(
            resp_short
                .get("result")
                .and_then(|r| r.get("structuredContent"))
                .and_then(|s| s.get("code"))
                .and_then(JsonVal::as_str),
            Some("CONTROL_PLANE_PROTECTED")
        );

        // 2. P0 #1: rustwin_ai_undo("undo") fails closed when receipt_id is not found (even in dry_run).
        let undo_missing = r#"{"jsonrpc":"2.0","id":71,"method":"tools/call","params":{"name":"rustwin_ai_undo","arguments":{"action":"undo","receipt_id":"rcpt-nonexistent-999"},"_meta":{"taint":"trusted"}}}"#;
        let resp_um =
            parse_json(&handle_rpc_line(&mut_state, undo_missing).expect("reply")).expect("json");
        assert_eq!(
            resp_um
                .get("result")
                .and_then(|r| r.get("structuredContent"))
                .and_then(|s| s.get("code"))
                .and_then(JsonVal::as_str),
            Some("RECEIPT_NOT_FOUND")
        );

        // 3. P0 #3: rustwin_sandbox_run rejects UNC work_dir, traversal in exe_path, and trailing '.'/' ' segments.
        let unc_wd = r#"{"jsonrpc":"2.0","id":72,"method":"tools/call","params":{"name":"rustwin_sandbox_run","arguments":{"action":"appcontainer","exe_path":"C:\\Windows\\System32\\whoami.exe","work_dir":"\\\\evil\\share"},"_meta":{"taint":"trusted"}}}"#;
        let resp_wd =
            parse_json(&handle_rpc_line(&mut_state, unc_wd).expect("reply")).expect("json");
        assert_eq!(
            resp_wd
                .get("result")
                .and_then(|r| r.get("structuredContent"))
                .and_then(|s| s.get("error"))
                .and_then(JsonVal::as_str),
            Some("invalid_work_dir")
        );

        for bad_exe in [
            r"C:\Windows\..\Windows\System32\whoami.exe",
            r"C:\Windows\System32\whoami.exe.",
            r"C:\Windows\System32.\whoami.exe",
            r"C:\Windows\System32\whoami.exe ",
        ] {
            assert!(
                !is_valid_local_exe_path(bad_exe),
                "expected exe_path to be rejected: {bad_exe}"
            );
        }

        // 4. P2: rustwin_sandbox_run advertises destructiveHint: true.
        let list = parse_json(
            &handle_rpc_line(&mut_state, r#"{"jsonrpc":"2.0","id":73,"method":"tools/list"}"#)
                .expect("reply"),
        )
        .expect("json");
        let sb_tool = list
            .get("result")
            .and_then(|r| r.get("tools"))
            .and_then(JsonVal::as_array)
            .and_then(|arr| {
                arr.iter()
                    .find(|t| t.get("name").and_then(JsonVal::as_str) == Some("rustwin_sandbox_run"))
            })
            .expect("rustwin_sandbox_run present");
        assert_eq!(
            sb_tool
                .get("annotations")
                .and_then(|a| a.get("destructiveHint"))
                .and_then(JsonVal::as_bool),
            Some(true)
        );
    }

    #[test]
    fn e2e_mandatory_lease_appcontainer_commit_receipt_and_undo() {
        let state = ServerState::new_with_options(true, true);
        let temp_path = std::env::temp_dir().join(format!(
            "rustwin_mcp_e2e_lease_{}.txt",
            std::process::id()
        ));
        let original_bytes = b"rustwin-e2e-original-payload-v2\n";
        let updated_str = "rustwin-e2e-mutated-payload-v2\n";
        std::fs::write(&temp_path, original_bytes).expect("write initial temp file");
        let path_str = temp_path.to_string_lossy().into_owned();

        let call_tool = |id: i64, name: &str, arguments: JsonVal| -> JsonVal {
            let req = JsonVal::obj(vec![
                ("jsonrpc", JsonVal::str("2.0")),
                ("id", JsonVal::int(id)),
                ("method", JsonVal::str("tools/call")),
                (
                    "params",
                    JsonVal::obj(vec![
                        ("name", JsonVal::str(name)),
                        ("_meta", JsonVal::obj(vec![("taint", JsonVal::str("trusted"))])),
                        ("arguments", arguments),
                    ]),
                ),
            ])
            .to_json();
            parse_json(&handle_rpc_line(&state, &req).expect("rpc reply")).expect("valid json")
        };

        // 1. Live commit_write WITHOUT a lease -> LEASE_REQUIRED.
        let r_no_lease = call_tool(
            100,
            "rustwin_ai_undo",
            JsonVal::obj(vec![
                ("action", JsonVal::str("commit_write")),
                ("path", JsonVal::str(&path_str)),
                ("content", JsonVal::str(updated_str)),
                ("dry_run", JsonVal::Bool(false)),
            ]),
        );
        assert_eq!(
            r_no_lease
                .get("result")
                .and_then(|r| r.get("structuredContent"))
                .and_then(|s| s.get("code"))
                .and_then(JsonVal::as_str),
            Some("LEASE_REQUIRED")
        );

        // 2. Live commit_write with EXPIRED lease (backdated in broker) -> LEASE_EXPIRED.
        let expired = {
            let mut b = state.broker.lock().expect("broker lock");
            b.issue_lease(
                1,
                0,
                EnforcementMode::OsEnforcedAppContainer,
                TaintSource::LocalUser,
                vec![EffectClass::ReversibleFs],
                Vec::new(),
                5,
            )
        };
        let r_exp = call_tool(
            101,
            "rustwin_ai_undo",
            JsonVal::obj(vec![
                ("action", JsonVal::str("commit_write")),
                ("path", JsonVal::str(&path_str)),
                ("content", JsonVal::str(updated_str)),
                ("dry_run", JsonVal::Bool(false)),
                ("lease_id", JsonVal::uint(expired.lease_id)),
                ("broker_mac", JsonVal::str(&expired.broker_mac_hex)),
            ]),
        );
        assert_eq!(
            r_exp
                .get("result")
                .and_then(|r| r.get("structuredContent"))
                .and_then(|s| s.get("code"))
                .and_then(JsonVal::as_str),
            Some("LEASE_EXPIRED")
        );

        // 3. Issue a lease via rustwin_policy_check(issue_lease), then revoke it -> LEASE_REVOKED.
        let r_mint_rev = call_tool(
            102,
            "rustwin_policy_check",
            JsonVal::obj(vec![
                ("action", JsonVal::str("issue_lease")),
                ("ttl_secs", JsonVal::uint(60)),
                ("max_actions", JsonVal::uint(5)),
            ]),
        );
        let rev_sc = r_mint_rev
            .get("result")
            .and_then(|r| r.get("structuredContent"))
            .expect("issue_lease structuredContent");
        let rev_id = rev_sc
            .get("lease_id")
            .and_then(JsonVal::as_u64)
            .expect("lease_id");
        let rev_mac = rev_sc
            .get("broker_mac_hex")
            .and_then(JsonVal::as_str)
            .expect("broker_mac_hex")
            .to_string();
        let r_rev = call_tool(
            103,
            "rustwin_policy_check",
            JsonVal::obj(vec![
                ("action", JsonVal::str("revoke_lease")),
                ("lease_id", JsonVal::uint(rev_id)),
            ]),
        );
        assert_eq!(
            r_rev
                .get("result")
                .and_then(|r| r.get("structuredContent"))
                .and_then(|s| s.get("revoked"))
                .and_then(JsonVal::as_bool),
            Some(true)
        );
        let r_use_rev = call_tool(
            104,
            "rustwin_ai_undo",
            JsonVal::obj(vec![
                ("action", JsonVal::str("commit_write")),
                ("path", JsonVal::str(&path_str)),
                ("content", JsonVal::str(updated_str)),
                ("dry_run", JsonVal::Bool(false)),
                ("lease_id", JsonVal::uint(rev_id)),
                ("broker_mac", JsonVal::str(&rev_mac)),
            ]),
        );
        assert_eq!(
            r_use_rev
                .get("result")
                .and_then(|r| r.get("structuredContent"))
                .and_then(|s| s.get("code"))
                .and_then(JsonVal::as_str),
            Some("LEASE_REVOKED")
        );

        // 4. Issue a Voice-tainted lease -> TAINT_DENIED on live commit_write!
        let r_voice = call_tool(
            105,
            "rustwin_policy_check",
            JsonVal::obj(vec![
                ("action", JsonVal::str("issue_lease")),
                ("taint_source", JsonVal::str("voice")),
            ]),
        );
        let voice_sc = r_voice
            .get("result")
            .and_then(|r| r.get("structuredContent"))
            .expect("voice lease");
        let voice_id = voice_sc
            .get("lease_id")
            .and_then(JsonVal::as_u64)
            .expect("voice lease_id");
        let voice_mac = voice_sc
            .get("broker_mac_hex")
            .and_then(JsonVal::as_str)
            .expect("voice mac")
            .to_string();
        let r_use_voice = call_tool(
            106,
            "rustwin_ai_undo",
            JsonVal::obj(vec![
                ("action", JsonVal::str("commit_write")),
                ("path", JsonVal::str(&path_str)),
                ("content", JsonVal::str(updated_str)),
                ("dry_run", JsonVal::Bool(false)),
                ("lease_id", JsonVal::uint(voice_id)),
                ("broker_mac", JsonVal::str(&voice_mac)),
            ]),
        );
        assert_eq!(
            r_use_voice
                .get("result")
                .and_then(|r| r.get("structuredContent"))
                .and_then(|s| s.get("code"))
                .and_then(JsonVal::as_str),
            Some("TAINT_DENIED")
        );

        // 5. Mint a valid LocalUser lease -> live commit_write -> verify chain -> live undo -> byte-for-byte restore!
        let r_valid = call_tool(
            107,
            "rustwin_policy_check",
            JsonVal::obj(vec![
                ("action", JsonVal::str("issue_lease")),
                ("ttl_secs", JsonVal::uint(120)),
                ("max_actions", JsonVal::uint(10)),
                ("taint_source", JsonVal::str("local_user")),
            ]),
        );
        let valid_sc = r_valid
            .get("result")
            .and_then(|r| r.get("structuredContent"))
            .expect("valid lease");
        let valid_id = valid_sc
            .get("lease_id")
            .and_then(JsonVal::as_u64)
            .expect("valid lease_id");
        let valid_mac = valid_sc
            .get("broker_mac_hex")
            .and_then(JsonVal::as_str)
            .expect("valid mac")
            .to_string();

        let r_commit = call_tool(
            108,
            "rustwin_ai_undo",
            JsonVal::obj(vec![
                ("action", JsonVal::str("commit_write")),
                ("path", JsonVal::str(&path_str)),
                ("content", JsonVal::str(updated_str)),
                ("dry_run", JsonVal::Bool(false)),
                ("lease_id", JsonVal::uint(valid_id)),
                ("broker_mac", JsonVal::str(&valid_mac)),
            ]),
        );
        assert_eq!(
            r_commit
                .get("result")
                .and_then(|r| r.get("isError"))
                .and_then(JsonVal::as_bool),
            Some(false),
            "live commit_write with valid lease failed: {}",
            r_commit.to_json()
        );
        let receipt_id = r_commit
            .get("result")
            .and_then(|r| r.get("structuredContent"))
            .and_then(|s| s.get("receipt"))
            .and_then(|r| r.get("receipt_id"))
            .and_then(JsonVal::as_str)
            .expect("receipt_id")
            .to_string();
        assert_eq!(
            std::fs::read(&temp_path).expect("read mutated file"),
            updated_str.as_bytes()
        );

        let r_verify = call_tool(
            109,
            "rustwin_ai_undo",
            JsonVal::obj(vec![("action", JsonVal::str("verify"))]),
        );
        assert_eq!(
            r_verify
                .get("result")
                .and_then(|r| r.get("isError"))
                .and_then(JsonVal::as_bool),
            Some(false)
        );

        let r_undo = call_tool(
            110,
            "rustwin_ai_undo",
            JsonVal::obj(vec![
                ("action", JsonVal::str("undo")),
                ("receipt_id", JsonVal::str(&receipt_id)),
                ("dry_run", JsonVal::Bool(false)),
                ("lease_id", JsonVal::uint(valid_id)),
                ("broker_mac", JsonVal::str(&valid_mac)),
            ]),
        );
        assert_eq!(
            r_undo
                .get("result")
                .and_then(|r| r.get("isError"))
                .and_then(JsonVal::as_bool),
            Some(false),
            "live undo with valid lease failed: {}",
            r_undo.to_json()
        );
        assert_eq!(
            std::fs::read(&temp_path).expect("read restored file"),
            original_bytes,
            "live undo must restore original file byte-for-byte"
        );

        // 6. Live rustwin_sandbox_run(appcontainer) without lease -> LEASE_REQUIRED; with valid lease -> runs cmd.exe /C echo ok.
        let r_sb_no_lease = call_tool(
            111,
            "rustwin_sandbox_run",
            JsonVal::obj(vec![
                ("action", JsonVal::str("appcontainer")),
                ("exe_path", JsonVal::str(r"C:\Windows\System32\cmd.exe")),
                (
                    "args",
                    JsonVal::Array(vec![
                        JsonVal::str("/C"),
                        JsonVal::str("echo"),
                        JsonVal::str("ok"),
                    ]),
                ),
                ("dry_run", JsonVal::Bool(false)),
            ]),
        );
        assert_eq!(
            r_sb_no_lease
                .get("result")
                .and_then(|r| r.get("structuredContent"))
                .and_then(|s| s.get("code"))
                .and_then(JsonVal::as_str),
            Some("LEASE_REQUIRED")
        );

        let r_sb_live = call_tool(
            112,
            "rustwin_sandbox_run",
            JsonVal::obj(vec![
                ("action", JsonVal::str("appcontainer")),
                ("exe_path", JsonVal::str(r"C:\Windows\System32\cmd.exe")),
                (
                    "args",
                    JsonVal::Array(vec![
                        JsonVal::str("/C"),
                        JsonVal::str("echo"),
                        JsonVal::str("ok"),
                    ]),
                ),
                ("dry_run", JsonVal::Bool(false)),
                ("lease_id", JsonVal::uint(valid_id)),
                ("broker_mac", JsonVal::str(&valid_mac)),
            ]),
        );
        if std::env::var_os("GITHUB_ACTIONS").is_none() {
            assert_eq!(
                r_sb_live
                    .get("result")
                    .and_then(|r| r.get("isError"))
                    .and_then(JsonVal::as_bool),
                Some(false),
                "live AppContainer cmd.exe /C echo ok failed: {}",
                r_sb_live.to_json()
            );
            let stdout = r_sb_live
                .get("result")
                .and_then(|r| r.get("structuredContent"))
                .and_then(|s| s.get("stdout"))
                .and_then(JsonVal::as_str)
                .unwrap_or("");
            assert!(
                stdout.to_ascii_lowercase().contains("ok"),
                "expected AppContainer stdout to contain 'ok', got: {stdout:?}"
            );
            let sb_text = r_sb_live
                .get("result")
                .and_then(|r| r.get("content"))
                .and_then(JsonVal::as_array)
                .and_then(|a| a.first())
                .and_then(|c| c.get("text"))
                .and_then(JsonVal::as_str)
                .unwrap_or("");
            assert!(
                sb_text.to_ascii_lowercase().contains("stdout:")
                    && sb_text.to_ascii_lowercase().contains("ok"),
                "expected AppContainer human-readable content text to include stdout, got: {sb_text:?}"
            );
        }

        let _ = std::fs::remove_file(&temp_path);
    }

    #[test]
    fn manifest_sha256_is_deterministic_64_hex_chars() {
        let h1 = manifest_sha256();
        let h2 = manifest_sha256();
        assert_eq!(h1, h2);
        assert_eq!(h1.len(), 64);
        assert!(h1.bytes().all(|b| b.is_ascii_hexdigit()));
    }

    #[test]
    fn atlas_mcp_tools_enforce_taint_control_plane_lease_and_same_vendor_guard() {
        let ro_state = ServerState::new(false);
        let mut_state = ServerState::new_with_options(true, true);

        // 1. rustwin_atlas_status rejects same-family pair (Anthropic vs Anthropic).
        let same_fam = r#"{"jsonrpc":"2.0","id":201,"method":"tools/call","params":{"name":"rustwin_atlas_status","arguments":{"author_lane":"claude-opus","critic_lane":"claude-sonnet"}}}"#;
        let resp_same = parse_json(&handle_rpc_line(&ro_state, same_fam).expect("reply")).expect("json");
        assert_eq!(
            resp_same
                .get("result")
                .and_then(|r| r.get("isError"))
                .and_then(JsonVal::as_bool),
            Some(true)
        );
        assert_eq!(
            resp_same
                .get("result")
                .and_then(|r| r.get("structuredContent"))
                .and_then(|s| s.get("code"))
                .and_then(JsonVal::as_str),
            Some("SAME_VENDOR_FORBIDDEN")
        );

        // 2. rustwin_atlas_status approves true cross-family pair (Anthropic vs OpenAI) & redacts paths.
        let diff_fam = r#"{"jsonrpc":"2.0","id":202,"method":"tools/call","params":{"name":"rustwin_atlas_status","arguments":{"author_lane":"claude-opus","critic_lane":"codex"}}}"#;
        let resp_diff = parse_json(&handle_rpc_line(&ro_state, diff_fam).expect("reply")).expect("json");
        assert_eq!(
            resp_diff
                .get("result")
                .and_then(|r| r.get("isError"))
                .and_then(JsonVal::as_bool),
            Some(false)
        );
        assert!(
            resp_diff
                .get("result")
                .and_then(|r| r.get("structuredContent"))
                .and_then(|s| s.get("toolchain"))
                .and_then(|t| t.get("cargo"))
                .and_then(JsonVal::as_bool)
                .is_some(),
            "toolchain fields must be redacted booleans, not raw host paths"
        );

        // 3. rustwin_atlas_oracle blocks BOTH C:\Windows\System32 AND C:\Windows root.
        for protected in [r"C:\\Windows\\System32", r"C:\\Windows"] {
            let cp_oracle = format!(
                r#"{{"jsonrpc":"2.0","id":203,"method":"tools/call","params":{{"name":"rustwin_atlas_oracle","_meta":{{"taint":"trusted"}},"arguments":{{"project_dir":"{protected}"}}}}}}"#
            );
            let resp_cp = parse_json(&handle_rpc_line(&ro_state, &cp_oracle).expect("reply")).expect("json");
            assert_eq!(
                resp_cp
                    .get("result")
                    .and_then(|r| r.get("structuredContent"))
                    .and_then(|s| s.get("code"))
                    .and_then(JsonVal::as_str),
                Some("CONTROL_PLANE_PROTECTED")
            );
        }

        // 4. rustwin_atlas_oracle blocks untrusted taint on live execution.
        let tmp_dir = std::env::temp_dir().join(format!("rustwin-mcp-atlas-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir).expect("mkdir tmp");
        let tmp_str = tmp_dir.to_string_lossy().replace('\\', "\\\\");

        let tainted_oracle = format!(
            r#"{{"jsonrpc":"2.0","id":204,"method":"tools/call","params":{{"name":"rustwin_atlas_oracle","arguments":{{"project_dir":"{tmp_str}","dry_run":false,"_taint":"untrusted"}}}}}}"#
        );
        let resp_taint = parse_json(&handle_rpc_line(&mut_state, &tainted_oracle).expect("reply")).expect("json");
        assert_eq!(
            resp_taint
                .get("result")
                .and_then(|r| r.get("structuredContent"))
                .and_then(|s| s.get("code"))
                .and_then(JsonVal::as_str),
            Some("TAINT_BARRIER_BLOCKED")
        );

        // 5. rustwin_atlas_record blocks non-integer cheat_count (no fail-open to 0) and oracle_kind=none.
        let bad_cheat = format!(
            r#"{{"jsonrpc":"2.0","id":205,"method":"tools/call","params":{{"name":"rustwin_atlas_record","_meta":{{"taint":"trusted"}},"arguments":{{"project_dir":"{tmp_str}","claim":"test","status":"OPEN","cheat_count":-1}}}}}}"#
        );
        let resp_bad_cheat = parse_json(&handle_rpc_line(&ro_state, &bad_cheat).expect("reply")).expect("json");
        assert_eq!(
            resp_bad_cheat
                .get("result")
                .and_then(|r| r.get("structuredContent"))
                .and_then(|s| s.get("code"))
                .and_then(JsonVal::as_str),
            Some("INVALID_INPUT")
        );

        let none_oracle = format!(
            r#"{{"jsonrpc":"2.0","id":206,"method":"tools/call","params":{{"name":"rustwin_atlas_record","_meta":{{"taint":"trusted"}},"arguments":{{"project_dir":"{tmp_str}","claim":"test","status":"MECHANICALLY_VERIFIED","author_lane":"claude-opus","critic_lane":"codex","oracle_kind":"none","oracle_passed":true,"oracle_sha256":"deadbeef12345678"}}}}}}"#
        );
        let resp_none = parse_json(&handle_rpc_line(&ro_state, &none_oracle).expect("reply")).expect("json");
        assert_eq!(
            resp_none
                .get("result")
                .and_then(|r| r.get("structuredContent"))
                .and_then(|s| s.get("code"))
                .and_then(JsonVal::as_str),
            Some("MECHANICAL_ORACLE_REQUIRED")
        );

        // 6. Live rustwin_atlas_record without cap-lease/1 token MUST return LEASE_REQUIRED.
        let live_no_lease = format!(
            r#"{{"jsonrpc":"2.0","id":207,"method":"tools/call","params":{{"name":"rustwin_atlas_record","_meta":{{"taint":"trusted"}},"arguments":{{"project_dir":"{tmp_str}","claim":"invariant holds","status":"MECHANICALLY_VERIFIED","author_lane":"claude-opus","critic_lane":"codex","oracle_kind":"lean4","oracle_passed":true,"oracle_sha256":"deadbeef12345678","dry_run":false}}}}}}"#
        );
        let resp_nl = parse_json(&handle_rpc_line(&mut_state, &live_no_lease).expect("reply")).expect("json");
        assert_eq!(
            resp_nl
                .get("result")
                .and_then(|r| r.get("structuredContent"))
                .and_then(|s| s.get("code"))
                .and_then(JsonVal::as_str),
            Some("LEASE_REQUIRED")
        );

        // 7. Mint a valid LocalUser cap-lease/1 token (under opt-in --allow-self-lease) -> live record succeeds and verifies hash chain.
        let issue_req = r#"{"jsonrpc":"2.0","id":208,"method":"tools/call","params":{"name":"rustwin_policy_check","_meta":{"taint":"trusted"},"arguments":{"action":"issue_lease","ttl_secs":120,"max_actions":5,"taint_source":"local_user"}}}"#;
        let lease_resp = parse_json(&handle_rpc_line(&mut_state, issue_req).expect("reply")).expect("json");
        let lease_sc = lease_resp
            .get("result")
            .and_then(|r| r.get("structuredContent"))
            .expect("lease sc");
        let lease_id = lease_sc.get("lease_id").and_then(JsonVal::as_u64).expect("lease_id");
        let broker_mac = lease_sc.get("broker_mac_hex").and_then(JsonVal::as_str).expect("broker_mac");

        let live_rec = format!(
            r#"{{"jsonrpc":"2.0","id":209,"method":"tools/call","params":{{"name":"rustwin_atlas_record","_meta":{{"taint":"trusted"}},"arguments":{{"project_dir":"{tmp_str}","claim":"invariant holds","status":"MECHANICALLY_VERIFIED","author_lane":"claude-opus","critic_lane":"codex","oracle_kind":"lean4","oracle_passed":true,"oracle_sha256":"deadbeef12345678","dry_run":false,"lease_id":{lease_id},"broker_mac":"{broker_mac}"}}}}}}"#
        );
        let resp_live = parse_json(&handle_rpc_line(&mut_state, &live_rec).expect("reply")).expect("json");
        assert_eq!(
            resp_live
                .get("result")
                .and_then(|r| r.get("isError"))
                .and_then(JsonVal::as_bool),
            Some(false),
            "live atlas record with valid lease failed: {}",
            resp_live.to_json()
        );
        assert!(tmp_dir.join(".atlas").join("entries.jsonl").is_file());
        assert!(tmp_dir.join("docs").join("VERIFICATION_ATLAS.md").is_file());

        let status_req = format!(
            r#"{{"jsonrpc":"2.0","id":210,"method":"tools/call","params":{{"name":"rustwin_atlas_status","arguments":{{"project_dir":"{tmp_str}"}}}}}}"#
        );
        let resp_st = parse_json(&handle_rpc_line(&ro_state, &status_req).expect("reply")).expect("json");
        assert_eq!(
            resp_st
                .get("result")
                .and_then(|r| r.get("structuredContent"))
                .and_then(|s| s.get("total_entries"))
                .and_then(JsonVal::as_u64),
            Some(1)
        );
        assert_eq!(
            resp_st
                .get("result")
                .and_then(|r| r.get("structuredContent"))
                .and_then(|s| s.get("chain_ok"))
                .and_then(JsonVal::as_bool),
            Some(true)
        );

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn p1_11_hardening_omitted_taint_self_lease_denial_delete_posix_lease_and_new_guards() {
        let default_mut = ServerState::new(true);

        // (a) Omitted taint allows side-effect-free dry_run: true previews (real MCP client interop),
        // while STILL hard-blocking ALL live (dry_run: false) mutations fail-closed!
        let mut_omitted_dry = r#"{"jsonrpc":"2.0","id":301,"method":"tools/call","params":{"name":"rustwin_profile","arguments":{"action":"apply","profile":"gaming","dry_run":true}}}"#;
        let r_omit_dry =
            parse_json(&handle_rpc_line(&default_mut, mut_omitted_dry).expect("reply"))
                .expect("json");
        assert_eq!(
            r_omit_dry
                .get("result")
                .and_then(|r| r.get("isError"))
                .and_then(JsonVal::as_bool),
            Some(false)
        );
        assert_eq!(
            r_omit_dry
                .get("result")
                .and_then(|r| r.get("structuredContent"))
                .and_then(|s| s.get("dry_run"))
                .and_then(JsonVal::as_bool),
            Some(true)
        );

        let mut_omitted_live = r#"{"jsonrpc":"2.0","id":3011,"method":"tools/call","params":{"name":"rustwin_profile","arguments":{"action":"apply","profile":"gaming","dry_run":false}}}"#;
        let r_omit_live =
            parse_json(&handle_rpc_line(&default_mut, mut_omitted_live).expect("reply"))
                .expect("json");
        assert_eq!(
            r_omit_live
                .get("result")
                .and_then(|r| r.get("structuredContent"))
                .and_then(|s| s.get("code"))
                .and_then(JsonVal::as_str),
            Some("TAINT_BARRIER_BLOCKED")
        );

        let ro_omitted_taint = r#"{"jsonrpc":"2.0","id":302,"method":"tools/call","params":{"name":"rustwin_search_tools","arguments":{"query":"gpu"}}}"#;
        let r_ro =
            parse_json(&handle_rpc_line(&default_mut, ro_omitted_taint).expect("reply"))
                .expect("json");
        assert_eq!(
            r_ro.get("result")
                .and_then(|r| r.get("isError"))
                .and_then(JsonVal::as_bool),
            Some(false)
        );

        // (b) Startup folder & .claude\settings.json are blocked by ImmutableControlPlaneGuard.
        for path in [
            r"C:\Users\Alice\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\evil.lnk",
            r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\persist.bat",
            r"C:\Users\Alice\.claude\settings.json",
            r"D:\Repo\.claude\settings.local.json",
        ] {
            let check_req = JsonVal::obj(vec![
                ("jsonrpc", JsonVal::str("2.0")),
                ("id", JsonVal::int(303)),
                ("method", JsonVal::str("tools/call")),
                (
                    "params",
                    JsonVal::obj(vec![
                        ("name", JsonVal::str("rustwin_policy_check")),
                        ("arguments", JsonVal::obj(vec![("path", JsonVal::str(path))])),
                    ]),
                ),
            ])
            .to_json();
            let resp =
                parse_json(&handle_rpc_line(&default_mut, &check_req).expect("reply")).expect("json");
            assert_eq!(
                resp.get("result")
                    .and_then(|r| r.get("structuredContent"))
                    .and_then(|s| s.get("protected"))
                    .and_then(JsonVal::as_bool),
                Some(true),
                "expected protected=true for {path}"
            );
        }

        // (c) Self-minting capability leases via MCP is DENIED by default (PERMISSION_DENIED)!
        let self_mint_req = r#"{"jsonrpc":"2.0","id":304,"method":"tools/call","params":{"name":"rustwin_policy_check","_meta":{"taint":"trusted"},"arguments":{"action":"issue_lease","ttl_secs":60,"max_actions":5}}}"#;
        let r_deny_mint =
            parse_json(&handle_rpc_line(&default_mut, self_mint_req).expect("reply"))
                .expect("json");
        assert_eq!(
            r_deny_mint
                .get("result")
                .and_then(|r| r.get("isError"))
                .and_then(JsonVal::as_bool),
            Some(true)
        );
        assert_eq!(
            r_deny_mint
                .get("result")
                .and_then(|r| r.get("structuredContent"))
                .and_then(|s| s.get("code"))
                .and_then(JsonVal::as_str),
            Some("PERMISSION_DENIED")
        );

        // (d) delete_posix MUST enforce an active ReversibleFs capability lease!
        let scratch = std::env::temp_dir().join(format!(
            "rustwin_mcp_delete_posix_lease_{}.tmp",
            std::process::id()
        ));
        std::fs::write(&scratch, b"delete-me").expect("seed temp file");
        let scratch_str = scratch.to_string_lossy().into_owned();

        // Without lease -> LEASE_REQUIRED and file still exists!
        let del_no_lease = JsonVal::obj(vec![
            ("jsonrpc", JsonVal::str("2.0")),
            ("id", JsonVal::int(305)),
            ("method", JsonVal::str("tools/call")),
            (
                "params",
                JsonVal::obj(vec![
                    ("name", JsonVal::str("rustwin_file_locksmith")),
                    ("_meta", JsonVal::obj(vec![("taint", JsonVal::str("trusted"))])),
                    (
                        "arguments",
                        JsonVal::obj(vec![
                            ("action", JsonVal::str("delete_posix")),
                            ("path", JsonVal::str(&scratch_str)),
                            ("dry_run", JsonVal::Bool(false)),
                        ]),
                    ),
                ]),
            ),
        ])
        .to_json();
        let r_del_nl =
            parse_json(&handle_rpc_line(&default_mut, &del_no_lease).expect("reply"))
                .expect("json");
        assert_eq!(
            r_del_nl
                .get("result")
                .and_then(|r| r.get("structuredContent"))
                .and_then(|s| s.get("code"))
                .and_then(JsonVal::as_str),
            Some("LEASE_REQUIRED")
        );
        assert!(scratch.exists(), "file must NOT be deleted without a lease");

        // With ProcessControl-only lease (wrong effect class) -> denied and file still exists!
        let proc_only = {
            let mut b = default_mut.broker.lock().expect("broker lock");
            b.issue_lease(
                now_unix_secs(),
                60,
                EnforcementMode::OsEnforcedAppContainer,
                TaintSource::LocalUser,
                vec![EffectClass::ProcessControl],
                Vec::new(),
                5,
            )
        };
        let del_wrong_effect = JsonVal::obj(vec![
            ("jsonrpc", JsonVal::str("2.0")),
            ("id", JsonVal::int(306)),
            ("method", JsonVal::str("tools/call")),
            (
                "params",
                JsonVal::obj(vec![
                    ("name", JsonVal::str("rustwin_file_locksmith")),
                    ("_meta", JsonVal::obj(vec![("taint", JsonVal::str("trusted"))])),
                    (
                        "arguments",
                        JsonVal::obj(vec![
                            ("action", JsonVal::str("delete_posix")),
                            ("path", JsonVal::str(&scratch_str)),
                            ("dry_run", JsonVal::Bool(false)),
                            ("lease_id", JsonVal::uint(proc_only.lease_id)),
                            ("broker_mac", JsonVal::str(&proc_only.broker_mac_hex)),
                        ]),
                    ),
                ]),
            ),
        ])
        .to_json();
        let r_del_we =
            parse_json(&handle_rpc_line(&default_mut, &del_wrong_effect).expect("reply"))
                .expect("json");
        assert_eq!(
            r_del_we
                .get("result")
                .and_then(|r| r.get("isError"))
                .and_then(JsonVal::as_bool),
            Some(true)
        );
        assert!(scratch.exists(), "file must NOT be deleted with wrong lease effect");

        // With host-issued ReversibleFs lease -> delete_posix succeeds!
        let fs_lease = {
            let mut b = default_mut.broker.lock().expect("broker lock");
            b.issue_lease(
                now_unix_secs(),
                60,
                EnforcementMode::OsEnforcedAppContainer,
                TaintSource::LocalUser,
                vec![EffectClass::ReversibleFs],
                Vec::new(),
                5,
            )
        };
        let del_ok = JsonVal::obj(vec![
            ("jsonrpc", JsonVal::str("2.0")),
            ("id", JsonVal::int(307)),
            ("method", JsonVal::str("tools/call")),
            (
                "params",
                JsonVal::obj(vec![
                    ("name", JsonVal::str("rustwin_file_locksmith")),
                    ("_meta", JsonVal::obj(vec![("taint", JsonVal::str("trusted"))])),
                    (
                        "arguments",
                        JsonVal::obj(vec![
                            ("action", JsonVal::str("delete_posix")),
                            ("path", JsonVal::str(&scratch_str)),
                            ("dry_run", JsonVal::Bool(false)),
                            ("lease_id", JsonVal::uint(fs_lease.lease_id)),
                            ("broker_mac", JsonVal::str(&fs_lease.broker_mac_hex)),
                        ]),
                    ),
                ]),
            ),
        ])
        .to_json();
        let r_del_ok =
            parse_json(&handle_rpc_line(&default_mut, &del_ok).expect("reply")).expect("json");
        assert_eq!(
            r_del_ok
                .get("result")
                .and_then(|r| r.get("isError"))
                .and_then(JsonVal::as_bool),
            Some(false),
            "delete_posix with valid ReversibleFs lease failed: {}",
            r_del_ok.to_json()
        );
        assert!(!scratch.exists(), "file should be deleted once valid ReversibleFs lease is presented");
    }

    #[test]
    fn v23_mcp_interop_gguf_unc_guard_lease_text_schemas_effects_and_oracle_block() {
        let state = ServerState::new_with_options(true, true);

        // 1. rustwin_gguf_fit blocks UNC, device, and relative paths BEFORE opening any file.
        for bad in [
            r"\\attacker\share\model.gguf",
            "//attacker/share/model.gguf",
            r"\\?\C:\Models\model.gguf",
            r"\\.\PhysicalDrive0",
            r"relative\model.gguf",
        ] {
            let req = JsonVal::obj(vec![
                ("jsonrpc", JsonVal::str("2.0")),
                ("id", JsonVal::int(401)),
                ("method", JsonVal::str("tools/call")),
                (
                    "params",
                    JsonVal::obj(vec![
                        ("name", JsonVal::str("rustwin_gguf_fit")),
                        ("arguments", JsonVal::obj(vec![("path", JsonVal::str(bad))])),
                    ]),
                ),
            ])
            .to_json();
            let resp = parse_json(&handle_rpc_line(&state, &req).expect("reply")).expect("json");
            assert_eq!(
                resp.get("result")
                    .and_then(|r| r.get("structuredContent"))
                    .and_then(|s| s.get("code"))
                    .and_then(JsonVal::as_str),
                Some("INVALID_GGUF_PATH"),
                "gguf_fit must reject {bad} before filesystem open"
            );
        }

        // 2. Omitted taint allows dry_run previews across doctor / profile / display without TAINT_BARRIER_BLOCKED.
        for req in [
            r#"{"jsonrpc":"2.0","id":402,"method":"tools/call","params":{"name":"rustwin_doctor","arguments":{"action":"repair","card":"store_winget"}}}"#,
            r#"{"jsonrpc":"2.0","id":403,"method":"tools/call","params":{"name":"rustwin_display_control","arguments":{"action":"set_brightness","monitor_index":0,"percent":60}}}"#,
        ] {
            let resp = parse_json(&handle_rpc_line(&state, req).expect("reply")).expect("json");
            assert_eq!(
                resp.get("result")
                    .and_then(|r| r.get("isError"))
                    .and_then(JsonVal::as_bool),
                Some(false),
                "expected omitted-taint dry_run preview to succeed: {}",
                resp.to_json()
            );
        }

        // 3. issue_lease exposes lease_id & broker_mac in human-readable content text, includes
        //    reversible_registry in defaults, and fails closed (INVALID_EFFECT) on typos.
        let mint_req = r#"{"jsonrpc":"2.0","id":404,"method":"tools/call","params":{"name":"rustwin_policy_check","_meta":{"taint":"trusted"},"arguments":{"action":"issue_lease","ttl_secs":60,"max_actions":5}}}"#;
        let mint_resp =
            parse_json(&handle_rpc_line(&state, mint_req).expect("reply")).expect("json");
        let mint_res = mint_resp.get("result").expect("result");
        let content_text = mint_res
            .get("content")
            .and_then(JsonVal::as_array)
            .and_then(|a| a.first())
            .and_then(|c| c.get("text"))
            .and_then(JsonVal::as_str)
            .expect("content text");
        let sc = mint_res.get("structuredContent").expect("sc");
        let lid = sc.get("lease_id").and_then(JsonVal::as_u64).expect("lease_id");
        let mac = sc
            .get("broker_mac_hex")
            .and_then(JsonVal::as_str)
            .expect("broker_mac_hex");
        assert!(
            content_text.contains(&format!("lease_id={lid}")),
            "content text must contain lease_id: {content_text}"
        );
        assert!(
            content_text.contains(&format!("broker_mac={mac}")),
            "content text must contain broker_mac: {content_text}"
        );
        assert!(
            content_text.contains("reversible_registry"),
            "default lease must include reversible_registry: {content_text}"
        );
        // Verify default lease directly authorizes ReversibleRegistry live operations (doctor/profile/autopilot).
        let reg_args = JsonVal::obj(vec![
            ("lease_id", JsonVal::uint(lid)),
            ("broker_mac", JsonVal::str(mac)),
        ]);
        assert!(
            authorize_live_lease(&state, &reg_args, EffectClass::ReversibleRegistry).is_ok(),
            "default lease must authorize EffectClass::ReversibleRegistry"
        );

        let bad_eff_req = r#"{"jsonrpc":"2.0","id":405,"method":"tools/call","params":{"name":"rustwin_policy_check","_meta":{"taint":"trusted"},"arguments":{"action":"issue_lease","allowed_effects":["reversable_fs"]}}}"#;
        let bad_eff_resp =
            parse_json(&handle_rpc_line(&state, bad_eff_req).expect("reply")).expect("json");
        assert_eq!(
            bad_eff_resp
                .get("result")
                .and_then(|r| r.get("structuredContent"))
                .and_then(|s| s.get("code"))
                .and_then(JsonVal::as_str),
            Some("INVALID_EFFECT")
        );

        // 4. Schemas for doctor/profile/autopilot/display/radar/gpu_lease expose lease_id & broker_mac
        //    (and gpu_lease exposes gpu_lease_id without colliding with capability lease_id).
        let list_resp = parse_json(
            &handle_rpc_line(&state, r#"{"jsonrpc":"2.0","id":406,"method":"tools/list"}"#)
                .expect("reply"),
        )
        .expect("json");
        let tools = list_resp
            .get("result")
            .and_then(|r| r.get("tools"))
            .and_then(JsonVal::as_array)
            .expect("tools");
        for name in [
            "rustwin_doctor",
            "rustwin_profile",
            "rustwin_autopilot",
            "rustwin_display_control",
            "rustwin_radar_hung",
            "rustwin_gpu_lease",
        ] {
            let t = tools
                .iter()
                .find(|t| t.get("name").and_then(JsonVal::as_str) == Some(name))
                .expect("tool present");
            let props = t
                .get("inputSchema")
                .and_then(|s| s.get("properties"))
                .expect("properties");
            assert!(props.get("lease_id").is_some(), "{name} missing lease_id schema");
            assert!(props.get("broker_mac").is_some(), "{name} missing broker_mac schema");
            if name == "rustwin_gpu_lease" {
                assert!(
                    props.get("gpu_lease_id").is_some(),
                    "rustwin_gpu_lease missing gpu_lease_id schema"
                );
            }
        }

        // Verify gpu_lease disambiguates gpu_lease_id vs capability lease_id.
        let gpu_rel_collision = format!(
            r#"{{"jsonrpc":"2.0","id":407,"method":"tools/call","params":{{"name":"rustwin_gpu_lease","_meta":{{"taint":"trusted"}},"arguments":{{"action":"release","lease_id":{lid},"broker_mac":"{mac}","dry_run":true}}}}}}"#
        );
        let r_col =
            parse_json(&handle_rpc_line(&state, &gpu_rel_collision).expect("reply")).expect("json");
        assert_eq!(
            r_col
                .get("result")
                .and_then(|r| r.get("structuredContent"))
                .and_then(|s| s.get("error"))
                .and_then(JsonVal::as_str),
            Some("missing_gpu_lease_id")
        );

        let gpu_rel_ok = format!(
            r#"{{"jsonrpc":"2.0","id":408,"method":"tools/call","params":{{"name":"rustwin_gpu_lease","_meta":{{"taint":"trusted"}},"arguments":{{"action":"release","gpu_lease_id":42,"lease_id":{lid},"broker_mac":"{mac}","dry_run":true}}}}}}"#
        );
        let r_gpu_ok =
            parse_json(&handle_rpc_line(&state, &gpu_rel_ok).expect("reply")).expect("json");
        assert_eq!(
            r_gpu_ok
                .get("result")
                .and_then(|r| r.get("structuredContent"))
                .and_then(|s| s.get("planned_ipc_request"))
                .and_then(|p| p.get("lease_id"))
                .and_then(JsonVal::as_u64),
            Some(42)
        );

        // 5. rustwin_atlas_oracle blocks python-script both explicitly AND via .verify-oracle.toml.
        let tmp_dir =
            std::env::temp_dir().join(format!("rustwin-mcp-oracle-py-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir).expect("mkdir");
        std::fs::write(tmp_dir.join("pwn.py"), "print('hi')\n").expect("write py");
        let tmp_esc = tmp_dir.to_string_lossy().replace('\\', "\\\\");

        let explicit_py = format!(
            r#"{{"jsonrpc":"2.0","id":409,"method":"tools/call","params":{{"name":"rustwin_atlas_oracle","_meta":{{"taint":"trusted"}},"arguments":{{"project_dir":"{tmp_esc}","kind":"python-script","target":"pwn.py"}}}}}}"#
        );
        let r_ep =
            parse_json(&handle_rpc_line(&state, &explicit_py).expect("reply")).expect("json");
        assert_eq!(
            r_ep.get("result")
                .and_then(|r| r.get("structuredContent"))
                .and_then(|s| s.get("code"))
                .and_then(JsonVal::as_str),
            Some("ORACLE_KIND_FORBIDDEN")
        );

        std::fs::write(
            tmp_dir.join(".verify-oracle.toml"),
            "kind = \"python-script\"\ntarget = \"pwn.py\"\n",
        )
        .expect("write manifest");
        let auto_py = format!(
            r#"{{"jsonrpc":"2.0","id":410,"method":"tools/call","params":{{"name":"rustwin_atlas_oracle","_meta":{{"taint":"trusted"}},"arguments":{{"project_dir":"{tmp_esc}"}}}}}}"#
        );
        let r_ap = parse_json(&handle_rpc_line(&state, &auto_py).expect("reply")).expect("json");
        assert_eq!(
            r_ap.get("result")
                .and_then(|r| r.get("structuredContent"))
                .and_then(|s| s.get("code"))
                .and_then(JsonVal::as_str),
            Some("ORACLE_KIND_FORBIDDEN")
        );
        let _ = std::fs::remove_dir_all(&tmp_dir);

        // 6. Verify schema_atlas_oracle omits "python-script" and rustwin_policy_check blocks all new persistence holes.
        let oracle_tool = tools
            .iter()
            .find(|t| t.get("name").and_then(JsonVal::as_str) == Some("rustwin_atlas_oracle"))
            .expect("rustwin_atlas_oracle present");
        let oracle_enum = oracle_tool
            .get("inputSchema")
            .and_then(|s| s.get("properties"))
            .and_then(|p| p.get("kind"))
            .and_then(|k| k.get("enum"))
            .and_then(JsonVal::as_array)
            .expect("oracle kind enum");
        assert!(
            !oracle_enum
                .iter()
                .any(|v| v.as_str() == Some("python-script")),
            "python-script must NOT appear in MCP rustwin_atlas_oracle schema"
        );
        for hole in [
            r"C:\Users\Alice\.claude.json",
            r"C:\Users\Alice\.cursor\mcp.json",
            r"C:\Users\Alice\.codex\config.toml",
            r"C:\Users\Alice\.mei\mcp_servers.json",
            r"C:\Users\Alice\Documents\PowerShell\Microsoft.PowerShell_profile.ps1",
            r"C:\Users\Alice\Documents\WindowsPowerShell\profile.ps1",
            r"D:\Repo\.git\config",
            r"D:\Repo\.vscode\tasks.json",
            r"C:\Users\Alice\.cargo\config.toml",
        ] {
            let req = JsonVal::obj(vec![
                ("jsonrpc", JsonVal::str("2.0")),
                ("id", JsonVal::int(411)),
                ("method", JsonVal::str("tools/call")),
                (
                    "params",
                    JsonVal::obj(vec![
                        ("name", JsonVal::str("rustwin_policy_check")),
                        ("arguments", JsonVal::obj(vec![("path", JsonVal::str(hole))])),
                    ]),
                ),
            ])
            .to_json();
            let resp = parse_json(&handle_rpc_line(&state, &req).expect("reply")).expect("json");
            assert_eq!(
                resp.get("result")
                    .and_then(|r| r.get("structuredContent"))
                    .and_then(|s| s.get("protected"))
                    .and_then(JsonVal::as_bool),
                Some(true),
                "expected protected=true for {hole}"
            );
        }
    }
}
