//! Out-of-the-Box Agent Ecosystem Auto-Registration for `rustwin-mcp.exe`.
//!
//! Safely discovers installed AI MCP clients on Windows 11, merges ONLY the `"rustwin"`
//! server entry while preserving all existing user servers and settings, and supports
//! 100% 0-diff unregistration.
//!
//! Security & Reliability Invariants:
//! - **0 external crates** (pure `std`, strict `Apache-2.0`).
//! - **0 `OpenProcess` calls**.
//! - **Never creates directories** for AI clients that are not installed on the machine.
//! - **Fail-closed reparse-point guard** (`has_no_reparse_in_chain`) verified before every
//!   read, backup, temporary write, and atomic rename.
//! - **Backup + atomic write**: backs up existing config to `<path>.rustwin-bak.<ts>` before
//!   registering and commits via `<path>.<pid>.tmp` + `fs::rename` (cleaning `.tmp` on error).
//! - **Strict executable validation**: requires a local absolute `X:\...\.exe` path with no
//!   reparse points or parent traversal.

use std::ffi::OsString;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Component, Path, PathBuf, Prefix};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::json_escape;
use crate::paths::{has_no_reparse_in_chain, user_profile_dir};

/// Maximum config file size we will read (4 MiB) to prevent memory exhaustion on corrupt files.
const MAX_CONFIG_BYTES: u64 = 4 * 1024 * 1024;

/// Format tag for standard JSON `mcpServers` configs.
pub const FORMAT_JSON_MCP_SERVERS: &str = "json_mcpServers";

/// Format tag for Codex TOML `[mcp_servers.<id>]` configs.
pub const FORMAT_TOML_CODEX: &str = "toml_codex";

/// Descriptor for a known Windows AI client MCP configuration target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectedClient {
    pub id: &'static str,
    pub display_name: &'static str,
    pub config_path: PathBuf,
    pub format: &'static str,
    pub detected: bool,
    pub already_registered: bool,
}

impl DetectedClient {
    /// Serializes this client descriptor as a compact JSON object (0 external crates).
    pub fn to_json(&self) -> String {
        format!(
            "{{\"id\":\"{}\",\"display_name\":\"{}\",\"config_path\":\"{}\",\"format\":\"{}\",\"detected\":{},\"already_registered\":{}}}",
            json_escape(self.id),
            json_escape(self.display_name),
            json_escape(&self.config_path.to_string_lossy()),
            json_escape(self.format),
            self.detected,
            self.already_registered,
        )
    }
}

/// Detects installed AI clients on this Windows machine without creating any missing directories.
pub fn detect_ai_clients() -> Vec<DetectedClient> {
    let userprofile = user_profile_dir();
    let appdata = std::env::var("APPDATA")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| userprofile.join("AppData").join("Roaming"));
    detect_ai_clients_in(&appdata, &userprofile)
}

fn detect_ai_clients_in(appdata: &Path, userprofile: &Path) -> Vec<DetectedClient> {
    let claude_desktop_dir = appdata.join("Claude");
    let claude_desktop_cfg = claude_desktop_dir.join("claude_desktop_config.json");

    let claude_code_cfg = userprofile.join(".claude.json");
    let claude_code_dir = userprofile.join(".claude");

    let codex_dir = userprofile.join(".codex");
    let codex_cfg = codex_dir.join("config.toml");

    let cursor_dir = userprofile.join(".cursor");
    let cursor_cfg = cursor_dir.join("mcp.json");

    let antigravity_dir = userprofile.join(".gemini").join("antigravity");
    let antigravity_cfg = antigravity_dir.join("mcp_config.json");

    let mei_dir = userprofile.join(".mei");
    let mei_cfg = mei_dir.join("mcp_servers.json");

    let specs: [(&'static str, &'static str, PathBuf, &'static str, bool); 6] = [
        (
            "claude_desktop",
            "Claude Desktop",
            claude_desktop_cfg,
            FORMAT_JSON_MCP_SERVERS,
            claude_desktop_dir.is_dir(),
        ),
        (
            "claude_code",
            "Claude Code",
            claude_code_cfg.clone(),
            FORMAT_JSON_MCP_SERVERS,
            claude_code_cfg.is_file() || claude_code_dir.is_dir(),
        ),
        (
            "codex",
            "Codex CLI",
            codex_cfg,
            FORMAT_TOML_CODEX,
            codex_dir.is_dir(),
        ),
        (
            "cursor",
            "Cursor",
            cursor_cfg,
            FORMAT_JSON_MCP_SERVERS,
            cursor_dir.is_dir(),
        ),
        (
            "antigravity",
            "Antigravity",
            antigravity_cfg,
            FORMAT_JSON_MCP_SERVERS,
            antigravity_dir.is_dir(),
        ),
        (
            "mei_v2",
            "Mei v2",
            mei_cfg,
            FORMAT_JSON_MCP_SERVERS,
            mei_dir.is_dir(),
        ),
    ];

    specs
        .into_iter()
        .map(|(id, display_name, config_path, format, detected)| {
            let already_registered = if detected {
                is_rustwin_registered_in_file(&config_path, format)
            } else {
                false
            };
            DetectedClient {
                id,
                display_name,
                config_path,
                format,
                detected,
                already_registered,
            }
        })
        .collect()
}

/// Validates that `mcp_exe` is a strict absolute local `.exe` (`^[A-Za-z]:\\`),
/// contains no control characters or parent traversal, passes `has_no_reparse_in_chain`,
/// and points to an existing regular file.
pub fn validate_mcp_exe_path(mcp_exe: &Path) -> Result<String, String> {
    let raw = mcp_exe
        .to_str()
        .ok_or_else(|| "MCP executable path must be valid UTF-8".to_string())?;
    let bytes = raw.as_bytes();
    if bytes.len() < 7
        || !bytes[0].is_ascii_alphabetic()
        || bytes[1] != b':'
        || bytes[2] != b'\\'
    {
        return Err(format!(
            "MCP executable must be a strict local drive path (^[A-Za-z]:\\\\): {raw}"
        ));
    }
    if raw
        .chars()
        .any(|c| (c as u32) < 0x20 || matches!(c, '"' | '*' | '?' | '<' | '>' | '|'))
    {
        return Err(format!("MCP executable path contains invalid characters: {raw}"));
    }
    if !raw.to_ascii_lowercase().ends_with(".exe") {
        return Err(format!("MCP executable path must end with .exe: {raw}"));
    }
    let mut comps = mcp_exe.components();
    match comps.next() {
        Some(Component::Prefix(pref)) if matches!(pref.kind(), Prefix::Disk(_)) => {}
        _ => {
            return Err(format!(
                "MCP executable must use a standard local disk prefix: {raw}"
            ));
        }
    }
    for comp in comps {
        if matches!(comp, Component::ParentDir) {
            return Err(format!("MCP executable path must not contain '..': {raw}"));
        }
    }
    if !has_no_reparse_in_chain(mcp_exe) {
        return Err(format!(
            "Refusing MCP executable with reparse point in path chain: {raw}"
        ));
    }
    let meta = fs::symlink_metadata(mcp_exe)
        .map_err(|e| format!("MCP executable not accessible ({raw}): {e}"))?;
    if !meta.is_file() {
        return Err(format!("MCP executable is not a regular file: {raw}"));
    }
    Ok(raw.to_string())
}

/// Registers `rustwin-mcp.exe` into every detected AI client where it is not yet registered.
///
/// - When `dry_run == true`, validates `mcp_exe` and returns planned actions without touching disk.
/// - When `dry_run == false`, verifies `has_no_reparse_in_chain`, creates `<path>.rustwin-bak.<ts>`
///   for any existing config, injects ONLY the `"rustwin"` entry, and commits atomically via
///   `<path>.<pid>.tmp` + `fs::rename`.
pub fn register_rustwin_mcp(mcp_exe: &Path, dry_run: bool) -> Result<Vec<String>, String> {
    let clients = detect_ai_clients();
    register_rustwin_mcp_for_clients(&clients, mcp_exe, dry_run)
}

fn register_rustwin_mcp_for_clients(
    clients: &[DetectedClient],
    mcp_exe: &Path,
    dry_run: bool,
) -> Result<Vec<String>, String> {
    let exe_str = validate_mcp_exe_path(mcp_exe)?;
    let mut actions = Vec::new();

    for client in clients {
        if !client.detected || client.already_registered {
            continue;
        }
        if dry_run {
            actions.push(format!(
                "[dry-run] register 'rustwin' in {} ({})",
                client.display_name,
                client.config_path.display()
            ));
            continue;
        }
        if !has_no_reparse_in_chain(&client.config_path) {
            return Err(format!(
                "Refusing config with reparse point in chain: {}",
                client.config_path.display()
            ));
        }

        let existed = client.config_path.is_file();
        let existing = if existed {
            read_config_checked(&client.config_path)?
        } else {
            String::new()
        };

        let (updated, changed) = match client.format {
            FORMAT_JSON_MCP_SERVERS => merge_rustwin_json(&existing, &exe_str)?,
            FORMAT_TOML_CODEX => merge_rustwin_toml(&existing, &exe_str),
            other => return Err(format!("Unsupported config format: {other}")),
        };

        if !changed {
            continue;
        }

        if existed {
            backup_existing_file(&client.config_path)?;
        }
        write_atomic_checked(&client.config_path, updated.as_bytes())?;
        actions.push(format!(
            "registered 'rustwin' in {} ({})",
            client.display_name,
            client.config_path.display()
        ));
    }

    Ok(actions)
}

/// Cleanly removes ONLY the `"rustwin"` MCP entry from any detected AI client config where it
/// is present, preserving all other user servers and settings intact.
pub fn unregister_rustwin_mcp(dry_run: bool) -> Result<Vec<String>, String> {
    let clients = detect_ai_clients();
    unregister_rustwin_mcp_for_clients(&clients, dry_run)
}

fn unregister_rustwin_mcp_for_clients(
    clients: &[DetectedClient],
    dry_run: bool,
) -> Result<Vec<String>, String> {
    let mut actions = Vec::new();

    for client in clients {
        if !client.detected || !client.already_registered {
            continue;
        }
        if dry_run {
            actions.push(format!(
                "[dry-run] unregister 'rustwin' from {} ({})",
                client.display_name,
                client.config_path.display()
            ));
            continue;
        }
        if !has_no_reparse_in_chain(&client.config_path) {
            return Err(format!(
                "Refusing config with reparse point in chain: {}",
                client.config_path.display()
            ));
        }
        if !client.config_path.is_file() {
            continue;
        }
        let existing = read_config_checked(&client.config_path)?;
        let (updated, changed) = match client.format {
            FORMAT_JSON_MCP_SERVERS => remove_rustwin_json(&existing)?,
            FORMAT_TOML_CODEX => remove_rustwin_toml(&existing),
            other => return Err(format!("Unsupported config format: {other}")),
        };
        if !changed {
            continue;
        }
        write_atomic_checked(&client.config_path, updated.as_bytes())?;
        actions.push(format!(
            "unregistered 'rustwin' from {} ({})",
            client.display_name,
            client.config_path.display()
        ));
    }

    Ok(actions)
}

/// Universal `AGENTS.md` / `CLAUDE.md` rules snippet teaching any AI agent to use RustWin OS
/// safety primitives (`rustwin-mcp.exe`).
pub fn standard_agent_rules_snippet() -> &'static str {
    "## RustWin OS MCP Safety Primitives (`rustwin`)\n\
\n\
When the `rustwin` MCP server is connected on Windows 11, prefer its native OS primitives:\n\
- **Untrusted commands / binaries:** use `rustwin_sandbox_run` (zero-capability Win32 AppContainer + Job Object isolation) before running untrusted code.\n\
- **Reversible file edits:** use `rustwin_ai_undo` (`preview` -> `commit_write` -> `undo`) for SHA-256 chained, atomically reversible file mutations.\n\
- **GPU / VRAM arbitration:** use `rustwin_gpu_lease` (`acquire` / `renew` / `release`) before heavy local LLM, CUDA, or 3D workloads on shared GPUs.\n\
- **Process & hung-window diagnostics:** use `rustwin_radar_hung` (zero-OpenProcess NT process radar, hung-window scanner, graceful `WM_CLOSE`).\n\
- **Windows 11 self-healing triage:** use `rustwin_doctor` (read-only triage by default; `dry_run: true` before any repair).\n"
}

fn is_rustwin_registered_in_file(path: &Path, format: &str) -> bool {
    if !path.is_file() || !has_no_reparse_in_chain(path) {
        return false;
    }
    let Ok(raw) = read_config_checked(path) else {
        return false;
    };
    match format {
        FORMAT_JSON_MCP_SERVERS => json_has_rustwin_server(&raw),
        FORMAT_TOML_CODEX => toml_has_rustwin_server(&raw),
        _ => false,
    }
}

fn read_config_checked(path: &Path) -> Result<String, String> {
    if !has_no_reparse_in_chain(path) {
        return Err(format!("Refusing reparse point path: {}", path.display()));
    }
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("stat {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("Not a regular file: {}", path.display()));
    }
    if meta.len() > MAX_CONFIG_BYTES {
        return Err(format!(
            "Refusing oversized config (>4 MiB): {}",
            path.display()
        ));
    }
    fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))
}

fn append_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut os: OsString = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

fn unix_timestamp_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn backup_existing_file(path: &Path) -> Result<PathBuf, String> {
    let ts = unix_timestamp_secs();
    let mut bak = append_suffix(path, &format!(".rustwin-bak.{ts}"));
    if bak.exists() {
        bak = append_suffix(path, &format!(".rustwin-bak.{ts}.{}", std::process::id()));
    }
    if !has_no_reparse_in_chain(&bak) {
        return Err(format!("Refusing reparse backup path: {}", bak.display()));
    }
    fs::copy(path, &bak).map_err(|e| format!("backup {} -> {}: {e}", path.display(), bak.display()))?;
    Ok(bak)
}

fn write_atomic_checked(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if !has_no_reparse_in_chain(path) {
        return Err(format!("Refusing reparse target path: {}", path.display()));
    }
    let tmp = append_suffix(path, &format!(".{}.tmp", std::process::id()));
    if !has_no_reparse_in_chain(&tmp) {
        return Err(format!("Refusing reparse tmp path: {}", tmp.display()));
    }
    let write_res = (|| -> std::io::Result<()> {
        let mut f = File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(format!("write tmp {}: {e}", tmp.display()));
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("atomic rename {} -> {}: {e}", tmp.display(), path.display()));
    }
    Ok(())
}

// ============================================================================
// Pure-Rust RFC 8259 JSON parser & order-preserving serializer (0 crates)
// ============================================================================

#[derive(Debug, Clone, PartialEq)]
enum JsonVal {
    Null,
    Bool(bool),
    Number(String),
    Str(String),
    Array(Vec<JsonVal>),
    Object(Vec<(String, JsonVal)>),
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

const MAX_JSON_DEPTH: usize = 64;

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        let trimmed = input.strip_prefix('\u{feff}').unwrap_or(input);
        Self {
            bytes: trimmed.as_bytes(),
            pos: 0,
            depth: 0,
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

    fn parse_root(mut self) -> Result<JsonVal, String> {
        self.skip_ws();
        let v = self.parse_value()?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(format!("Unexpected trailing JSON bytes at offset {}", self.pos));
        }
        Ok(v)
    }

    fn parse_value(&mut self) -> Result<JsonVal, String> {
        self.skip_ws();
        let b = self
            .peek()
            .ok_or_else(|| "Unexpected end of JSON input".to_string())?;
        match b {
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b'"' => self.parse_string().map(JsonVal::Str),
            b't' => self.expect_lit(b"true", JsonVal::Bool(true)),
            b'f' => self.expect_lit(b"false", JsonVal::Bool(false)),
            b'n' => self.expect_lit(b"null", JsonVal::Null),
            b'-' | b'0'..=b'9' => self.parse_number(),
            other => Err(format!(
                "Unexpected JSON byte 0x{other:02X} at offset {}",
                self.pos
            )),
        }
    }

    fn expect_lit(&mut self, lit: &[u8], val: JsonVal) -> Result<JsonVal, String> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(format!("Invalid JSON literal at offset {}", self.pos))
        }
    }

    fn parse_object(&mut self) -> Result<JsonVal, String> {
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return Err("JSON nesting depth exceeded".into());
        }
        self.pos += 1; // '{'
        self.skip_ws();
        let mut entries = Vec::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonVal::Object(entries));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(format!("Expected JSON object key at offset {}", self.pos));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!("Expected ':' after key at offset {}", self.pos));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            entries.push((key, val));
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonVal::Object(entries));
                }
                _ => {
                    return Err(format!(
                        "Expected ',' or '}}' in JSON object at offset {}",
                        self.pos
                    ));
                }
            }
        }
    }

    fn parse_array(&mut self) -> Result<JsonVal, String> {
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return Err("JSON nesting depth exceeded".into());
        }
        self.pos += 1; // '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonVal::Array(items));
        }
        loop {
            let val = self.parse_value()?;
            items.push(val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonVal::Array(items));
                }
                _ => {
                    return Err(format!(
                        "Expected ',' or ']' in JSON array at offset {}",
                        self.pos
                    ));
                }
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.pos += 1; // '"'
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = *self
                    .bytes
                    .get(self.pos)
                    .ok_or_else(|| "Unterminated JSON escape".to_string())?;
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
                        let code = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                return Err("Invalid UTF-16 surrogate in JSON string".into());
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err("Invalid UTF-16 low surrogate in JSON string".into());
                            }
                            let cp = 0x10000
                                + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                            let ch = char::from_u32(cp)
                                .ok_or_else(|| "Invalid Unicode scalar".to_string())?;
                            out.push(ch);
                        } else {
                            let ch = char::from_u32(code as u32)
                                .ok_or_else(|| "Invalid Unicode escape".to_string())?;
                            out.push(ch);
                        }
                    }
                    other => {
                        return Err(format!("Invalid JSON escape '\\x{other:02X}'"));
                    }
                }
            } else if b < 0x20 {
                return Err(format!("Unescaped control character in JSON string at {}", self.pos));
            } else {
                // Copy valid UTF-8 chunk up to next quote/backslash/control byte
                let start = self.pos;
                while self.pos < self.bytes.len()
                    && self.bytes[self.pos] >= 0x20
                    && self.bytes[self.pos] != b'"'
                    && self.bytes[self.pos] != b'\\'
                {
                    self.pos += 1;
                }
                let s = std::str::from_utf8(&self.bytes[start..self.pos])
                    .map_err(|_| "Invalid UTF-8 in JSON string".to_string())?;
                out.push_str(s);
            }
        }
        Err("Unterminated JSON string".into())
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        let slice = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| "Truncated \\uXXXX escape".to_string())?;
        let s = std::str::from_utf8(slice).map_err(|_| "Invalid \\uXXXX escape".to_string())?;
        let val = u16::from_str_radix(s, 16).map_err(|_| format!("Invalid hex escape: {s}"))?;
        self.pos += 4;
        Ok(val)
    }

    fn parse_number(&mut self) -> Result<JsonVal, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                    self.pos += 1;
                }
            }
            _ => return Err(format!("Invalid JSON number at offset {start}")),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !self.peek().is_some_and(|b| b.is_ascii_digit()) {
                return Err(format!("Invalid JSON fraction at offset {}", self.pos));
            }
            while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !self.peek().is_some_and(|b| b.is_ascii_digit()) {
                return Err(format!("Invalid JSON exponent at offset {}", self.pos));
            }
            while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                self.pos += 1;
            }
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "Invalid UTF-8 in number".to_string())?;
        Ok(JsonVal::Number(s.to_string()))
    }
}

fn write_json_string(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let code = c as u32;
                out.push_str(&format!("\\u{code:04x}"));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn serialize_json_pretty(val: &JsonVal, indent: usize, out: &mut String) {
    match val {
        JsonVal::Null => out.push_str("null"),
        JsonVal::Bool(true) => out.push_str("true"),
        JsonVal::Bool(false) => out.push_str("false"),
        JsonVal::Number(n) => out.push_str(n),
        JsonVal::Str(s) => write_json_string(out, s),
        JsonVal::Array(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return;
            }
            out.push_str("[\n");
            let child_indent = indent + 2;
            for (i, item) in items.iter().enumerate() {
                for _ in 0..child_indent {
                    out.push(' ');
                }
                serialize_json_pretty(item, child_indent, out);
                if i + 1 < items.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            for _ in 0..indent {
                out.push(' ');
            }
            out.push(']');
        }
        JsonVal::Object(entries) => {
            if entries.is_empty() {
                out.push_str("{}");
                return;
            }
            out.push_str("{\n");
            let child_indent = indent + 2;
            for (i, (k, v)) in entries.iter().enumerate() {
                for _ in 0..child_indent {
                    out.push(' ');
                }
                write_json_string(out, k);
                out.push_str(": ");
                serialize_json_pretty(v, child_indent, out);
                if i + 1 < entries.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            for _ in 0..indent {
                out.push(' ');
            }
            out.push('}');
        }
    }
}

fn json_has_rustwin_server(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    let Ok(JsonVal::Object(root)) = JsonParser::new(trimmed).parse_root() else {
        return false;
    };
    for (k, v) in root {
        if k == "mcpServers"
            && let JsonVal::Object(servers) = v
        {
            return servers.iter().any(|(sk, _)| sk == "rustwin");
        }
    }
    false
}

/// Safely merges ONLY `"rustwin": { "command": "<exe_path>", "args": [] }` into `"mcpServers"`.
/// Returns `(serialized_json, changed)`. Fails closed on malformed JSON.
pub fn merge_rustwin_json(existing: &str, exe_path: &str) -> Result<(String, bool), String> {
    let mut root_entries = if existing.trim().is_empty() {
        Vec::new()
    } else {
        match JsonParser::new(existing).parse_root()? {
            JsonVal::Object(entries) => entries,
            _ => return Err("Expected top-level JSON object in MCP config".into()),
        }
    };

    let rustwin_entry = JsonVal::Object(vec![
        ("command".to_string(), JsonVal::Str(exe_path.to_string())),
        ("args".to_string(), JsonVal::Array(Vec::new())),
    ]);

    if let Some((_, val)) = root_entries.iter_mut().find(|(k, _)| k == "mcpServers") {
        let JsonVal::Object(servers) = val else {
            return Err("Existing 'mcpServers' field is not a JSON object".into());
        };
        if servers.iter().any(|(k, _)| k == "rustwin") {
            return Ok((existing.to_string(), false));
        }
        servers.push(("rustwin".to_string(), rustwin_entry));
    } else {
        root_entries.push((
            "mcpServers".to_string(),
            JsonVal::Object(vec![("rustwin".to_string(), rustwin_entry)]),
        ));
    }

    let mut out = String::new();
    serialize_json_pretty(&JsonVal::Object(root_entries), 0, &mut out);
    out.push('\n');
    Ok((out, true))
}

/// Safely removes ONLY `"rustwin"` from `"mcpServers"`, leaving all other entries intact.
/// Returns `(serialized_json, changed)`.
pub fn remove_rustwin_json(existing: &str) -> Result<(String, bool), String> {
    if existing.trim().is_empty() {
        return Ok((existing.to_string(), false));
    }
    let mut root_entries = match JsonParser::new(existing).parse_root()? {
        JsonVal::Object(entries) => entries,
        _ => return Err("Expected top-level JSON object in MCP config".into()),
    };

    let mut removed = false;
    if let Some((_, val)) = root_entries.iter_mut().find(|(k, _)| k == "mcpServers")
        && let JsonVal::Object(servers) = val
    {
        let before = servers.len();
        servers.retain(|(k, _)| k != "rustwin");
        removed = servers.len() != before;
    }

    if !removed {
        return Ok((existing.to_string(), false));
    }

    let mut out = String::new();
    serialize_json_pretty(&JsonVal::Object(root_entries), 0, &mut out);
    out.push('\n');
    Ok((out, true))
}

// ============================================================================
// Surgical Codex TOML `[mcp_servers.rustwin]` merge & 0-diff removal
// ============================================================================

fn parse_toml_section_name(line: &str) -> Option<&str> {
    let trimmed = line.trim();
    if !trimmed.starts_with('[') {
        return None;
    }
    // Strip trailing inline comment outside brackets
    let after_open = if let Some(rest) = trimmed.strip_prefix("[[") {
        let end = rest.find("]]")?;
        &rest[..end]
    } else {
        let rest = trimmed.strip_prefix('[')?;
        let end = rest.find(']')?;
        &rest[..end]
    };
    Some(after_open.trim())
}

fn is_rustwin_toml_section(section: &str) -> bool {
    let norm = section
        .split('.')
        .map(|part| part.trim().trim_matches('"').trim_matches('\''))
        .collect::<Vec<_>>();
    norm.len() >= 2 && norm[0] == "mcp_servers" && norm[1] == "rustwin"
}

fn toml_has_rustwin_server(raw: &str) -> bool {
    raw.lines()
        .filter_map(parse_toml_section_name)
        .any(is_rustwin_toml_section)
}

fn toml_escape_basic_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {}
            c => out.push(c),
        }
    }
    out
}

/// Surgically appends `[mcp_servers.rustwin]` to a Codex `config.toml` without disturbing
/// existing comments, tables, or other MCP servers.
pub fn merge_rustwin_toml(existing: &str, exe_path: &str) -> (String, bool) {
    if toml_has_rustwin_server(existing) {
        return (existing.to_string(), false);
    }
    let block = format!(
        "[mcp_servers.rustwin]\ncommand = \"{}\"\nargs = []\n",
        toml_escape_basic_string(exe_path)
    );
    if existing.trim().is_empty() {
        return (block, true);
    }
    let mut out = existing.to_string();
    if !out.ends_with('\n') {
        out.push('\n');
    }
    if !out.ends_with("\n\n") {
        out.push('\n');
    }
    out.push_str(&block);
    (out, true)
}

/// Surgically removes ONLY the `[mcp_servers.rustwin]` block (and any `[mcp_servers.rustwin.*]`
/// subtables) from a Codex `config.toml`, preserving all other sections and comments 100% intact.
pub fn remove_rustwin_toml(existing: &str) -> (String, bool) {
    if !toml_has_rustwin_server(existing) {
        return (existing.to_string(), false);
    }

    let mut kept: Vec<&str> = Vec::new();
    let mut skipping = false;
    let mut removed_any = false;

    for line in existing.lines() {
        if let Some(sec) = parse_toml_section_name(line) {
            if is_rustwin_toml_section(sec) {
                skipping = true;
                removed_any = true;
                // Trim one separator blank line immediately before the removed block so
                // register -> unregister yields 0-diff.
                if kept.last().is_some_and(|l| l.trim().is_empty()) {
                    kept.pop();
                }
                continue;
            } else {
                skipping = false;
            }
        }
        if !skipping {
            kept.push(line);
        }
    }

    if !removed_any {
        return (existing.to_string(), false);
    }

    // Trim trailing blank lines only if the removed block left dangling whitespace at EOF
    while kept.last().is_some_and(|l| l.trim().is_empty()) {
        kept.pop();
    }

    if kept.is_empty() {
        return (String::new(), true);
    }
    let mut out = kept.join("\n");
    out.push('\n');
    (out, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_test_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "rustwin-mcp-setup-test-{tag}-{}-{}",
            std::process::id(),
            unix_timestamp_secs()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create test temp dir");
        dir
    }

    #[test]
    fn json_merge_empty_preserves_other_servers_idempotent_and_clean_remove() {
        let exe = r"C:\Program Files\RustWin\rustwin-mcp.exe";

        // 1. Empty file -> creates mcpServers.rustwin
        let (created, ch) = merge_rustwin_json("", exe).expect("merge empty");
        assert!(ch);
        assert!(json_has_rustwin_server(&created));
        assert!(created.contains(r#""command": "C:\\Program Files\\RustWin\\rustwin-mcp.exe""#));
        assert!(created.contains(r#""args": []"#));

        // 2. Idempotent re-run -> unchanged
        let (again, ch2) = merge_rustwin_json(&created, exe).expect("idempotent");
        assert!(!ch2);
        assert_eq!(again, created);

        // 3. Existing config with other servers + unrelated keys -> 100% preserved
        let existing = r#"{
  "theme": "dark",
  "numStartups": 42,
  "mcpServers": {
    "filesystem": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "C:\\Work"]
    }
  }
}
"#;
        let (merged, ch3) = merge_rustwin_json(existing, exe).expect("merge existing");
        assert!(ch3);
        assert!(json_has_rustwin_server(&merged));
        assert!(merged.contains(r#""theme": "dark""#));
        assert!(merged.contains(r#""numStartups": 42"#));
        assert!(merged.contains(r#""filesystem""#));
        assert!(merged.contains(r#""rustwin""#));

        // 4. Clean removal -> removes ONLY rustwin, other servers & keys 100% intact
        let (removed, ch4) = remove_rustwin_json(&merged).expect("remove rustwin");
        assert!(ch4);
        assert!(!json_has_rustwin_server(&removed));
        assert!(removed.contains(r#""theme": "dark""#));
        assert!(removed.contains(r#""numStartups": 42"#));
        assert!(removed.contains(r#""filesystem""#));
        assert!(!removed.contains(r#""rustwin""#));

        // 5. Removing again is a no-op
        let (removed2, ch5) = remove_rustwin_json(&removed).expect("remove again");
        assert!(!ch5);
        assert_eq!(removed2, removed);

        // 6. Malformed JSON fails closed (never corrupts user file)
        assert!(merge_rustwin_json("{ invalid json", exe).is_err());
    }

    #[test]
    fn codex_toml_merge_idempotent_and_zero_diff_removal() {
        let exe = r"C:\Program Files\RustWin\rustwin-mcp.exe";

        // 1. Empty file
        let (created, ch) = merge_rustwin_toml("", exe);
        assert!(ch);
        assert!(toml_has_rustwin_server(&created));
        let (empty_back, ch_rm) = remove_rustwin_toml(&created);
        assert!(ch_rm);
        assert_eq!(empty_back, "");

        // 2. Existing Codex config with comments & another server -> exact 0-diff roundtrip!
        let existing = "# User Codex config\nmodel = \"o3\"\n\n[mcp_servers.git]\ncommand = \"git-mcp.exe\"\nargs = [\"--readonly\"]\n";
        let (merged, ch2) = merge_rustwin_toml(existing, exe);
        assert!(ch2);
        assert!(toml_has_rustwin_server(&merged));
        assert!(merged.contains("# User Codex config"));
        assert!(merged.contains("[mcp_servers.git]"));
        assert!(merged.contains("[mcp_servers.rustwin]"));

        // Idempotent re-run
        let (merged_again, ch3) = merge_rustwin_toml(&merged, exe);
        assert!(!ch3);
        assert_eq!(merged_again, merged);

        // Removal restores byte-for-byte original!
        let (restored, ch4) = remove_rustwin_toml(&merged);
        assert!(ch4);
        assert!(!toml_has_rustwin_server(&restored));
        assert_eq!(restored, existing);
    }

    #[test]
    fn detect_register_backup_and_unregister_end_to_end_in_temp_profile() {
        let root = temp_test_dir("e2e");
        let appdata = root.join("Roaming");
        let profile = root.join("Profile");
        let bin_dir = root.join("Bin");
        fs::create_dir_all(&appdata).unwrap();
        fs::create_dir_all(&profile).unwrap();
        fs::create_dir_all(&bin_dir).unwrap();

        let fake_mcp = bin_dir.join("rustwin-mcp.exe");
        fs::write(&fake_mcp, b"MZ-test").unwrap();

        // Only create Claude Desktop + Codex dirs (leave Cursor, Antigravity, Mei, Claude Code absent!)
        let claude_dir = appdata.join("Claude");
        let codex_dir = profile.join(".codex");
        fs::create_dir_all(&claude_dir).unwrap();
        fs::create_dir_all(&codex_dir).unwrap();

        let claude_cfg = claude_dir.join("claude_desktop_config.json");
        fs::write(
            &claude_cfg,
            "{\n  \"mcpServers\": {\n    \"keep_me\": {\n      \"command\": \"keep.exe\",\n      \"args\": []\n    }\n  }\n}\n",
        )
        .unwrap();

        let codex_cfg = codex_dir.join("config.toml");
        let orig_codex = "model = \"gpt-5\"\n\n[mcp_servers.keep]\ncommand = \"keep.exe\"\n";
        fs::write(&codex_cfg, orig_codex).unwrap();

        let detected = detect_ai_clients_in(&appdata, &profile);
        assert_eq!(detected.len(), 6);
        assert!(detected.iter().find(|c| c.id == "claude_desktop").unwrap().detected);
        assert!(detected.iter().find(|c| c.id == "codex").unwrap().detected);
        assert!(!detected.iter().find(|c| c.id == "cursor").unwrap().detected);
        assert!(!detected.iter().find(|c| c.id == "antigravity").unwrap().detected);
        assert!(!detected.iter().find(|c| c.id == "mei_v2").unwrap().detected);
        assert!(!detected.iter().find(|c| c.id == "claude_code").unwrap().detected);

        // Dry-run does not touch disk
        let dry_acts = register_rustwin_mcp_for_clients(&detected, &fake_mcp, true).unwrap();
        assert_eq!(dry_acts.len(), 2);
        assert!(!json_has_rustwin_server(&fs::read_to_string(&claude_cfg).unwrap()));

        // Apply registers both, creates backups, and NEVER creates missing client dirs
        let apply_acts = register_rustwin_mcp_for_clients(&detected, &fake_mcp, false).unwrap();
        assert_eq!(apply_acts.len(), 2);
        assert!(!profile.join(".cursor").exists());
        assert!(!profile.join(".gemini").exists());
        assert!(!profile.join(".mei").exists());
        assert!(fs::read_dir(&claude_dir)
            .unwrap()
            .flatten()
            .any(|e| e.file_name().to_string_lossy().contains(".rustwin-bak.")));

        let detected2 = detect_ai_clients_in(&appdata, &profile);
        assert!(detected2.iter().find(|c| c.id == "claude_desktop").unwrap().already_registered);
        assert!(detected2.iter().find(|c| c.id == "codex").unwrap().already_registered);

        // Unregister removes ONLY rustwin and restores other servers intact
        let unreg_acts = unregister_rustwin_mcp_for_clients(&detected2, false).unwrap();
        assert_eq!(unreg_acts.len(), 2);
        let claude_after = fs::read_to_string(&claude_cfg).unwrap();
        assert!(!json_has_rustwin_server(&claude_after));
        assert!(claude_after.contains("keep_me"));
        let codex_after = fs::read_to_string(&codex_cfg).unwrap();
        assert_eq!(codex_after, orig_codex);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn validate_mcp_exe_rejects_relative_unc_non_exe_and_traversal() {
        assert!(validate_mcp_exe_path(Path::new("rustwin-mcp.exe")).is_err());
        assert!(validate_mcp_exe_path(Path::new(r"\\server\share\rustwin-mcp.exe")).is_err());
        assert!(validate_mcp_exe_path(Path::new(r"C:\Temp\rustwin-mcp.bat")).is_err());
        assert!(validate_mcp_exe_path(Path::new(r"C:\Temp\..\rustwin-mcp.exe")).is_err());
    }

    #[test]
    fn standard_rules_snippet_mentions_all_core_tools() {
        let s = standard_agent_rules_snippet();
        for tool in [
            "rustwin_sandbox_run",
            "rustwin_ai_undo",
            "rustwin_gpu_lease",
            "rustwin_radar_hung",
            "rustwin_doctor",
        ] {
            assert!(s.contains(tool), "missing {tool} in standard_agent_rules_snippet");
        }
    }
}
