// SPDX-License-Identifier: Apache-2.0
#![cfg(windows)]
//! Secure Zero-Crate Local Plugin System (`%LOCALAPPDATA%\RustWin\plugins`).
//!
//! Security & Containment Invariants (Opus #10):
//! - **Medium-IL ONLY:** refuses loading, approving, or launching whenever the process is NOT
//!   confirmed unprivileged (`!crate::nt_basis::is_confirmed_unprivileged()`).
//! - **Non-Reparse Storage:** resolves `%LOCALAPPDATA%\RustWin\plugins` strictly via
//!   `crate::paths::local_appdata_root()` (never env var overrides) and enforces
//!   `has_no_reparse_in_chain` / `is_safe_local_path` on the directory, every `.toml` manifest,
//!   the consent ledger, and every target `.exe`.
//! - **Strict Declarative Schema (`schema = "rustwin-plugin/1"`):**
//!   - ONLY static metadata (`id`, `name`, `version`, `category`, `description`) and `[launch]`
//!     (`exe` + optional `args`).
//!   - **NO** scripts, **NO** DLLs, **NO** URLs, **NO** autorun, **NO** hotkeys, **NO** shells or
//!     script/LOLBin interpreters (`cmd.exe`, `powershell.exe`, `pwsh.exe`, `python.exe`, `node.exe`,
//!     `msbuild.exe`, `dotnet.exe`, `wt.exe`, `certutil.exe`, `schtasks.exe`, `explorer.exe`,
//!     `git.exe`, `bitsadmin.exe`, `wscript.exe`, `cscript.exe`, `mshta.exe`, `rundll32.exe`, etc.),
//!     verified after Win32 `GetLongPathNameW` resolution (blocking 8.3 short-name bypasses).
//!   - Hard bounds: max `64` `.toml` files, max `32 KiB` per manifest, max `256 MiB` target `.exe`,
//!     max `16` arguments.
//! - **Explicit Consent & Dual-Hash Tamper-Reset:** every custom plugin defaults to `approved = false`
//!   until explicitly approved in `%LOCALAPPDATA%\RustWin\data\plugins-consent.tsv` as
//!   `<id>\t<toml_sha256>\t<exe_sha256>\t1`. Modifying EITHER the `.toml` manifest OR the target
//!   `.exe` binary changes its SHA-256 and automatically revokes approval until re-reviewed and
//!   re-approved by the user. Older 3-column rows are treated as unapproved.
//! - **TOCTOU-Hardened Launch:** re-reads and re-hashes BOTH the on-disk `.toml` manifest AND the
//!   target `.exe` binary (streaming, bounded `<= 256 MiB`), verifies containment inside
//!   `plugins_dir()`, re-parses `exe`/`args`, verifies dual-hash consent match, re-checks
//!   non-reparse long-path `.exe` & denylist, records a fail-closed journal entry, and spawns
//!   directly via `Command::new(&exe).args(&args)` with zero shell invocation.

use std::collections::{BTreeMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::journal::{self, VALUE_ABSENT};
use crate::lease::{bytes_to_hex, sha256_hex};
use crate::paths::{has_no_reparse_in_chain, is_safe_local_path, local_appdata_root, per_user_data_dir};

pub const PLUGIN_SCHEMA_V1: &str = "rustwin-plugin/1";
pub const MAX_PLUGIN_FILES: usize = 64;
pub const MAX_PLUGIN_FILE_BYTES: usize = 32 * 1024;
pub const MAX_PLUGIN_EXE_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_PLUGIN_ARGS: usize = 16;

const MAX_PLUGIN_ID_LEN: usize = 48;
const MAX_PLUGIN_NAME_LEN: usize = 96;
const MAX_PLUGIN_VERSION_LEN: usize = 32;
const MAX_PLUGIN_DESC_LEN: usize = 256;
const MAX_PLUGIN_ARG_LEN: usize = 512;
const MAX_CONSENT_FILE_BYTES: usize = 256 * 1024;
const CONSENT_FILENAME: &str = "plugins-consent.tsv";

const ALLOWED_CATEGORIES: &[&str] = &["system", "dev", "creative", "productivity", "tools"];

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetLongPathNameW(
        lpszShortPath: *const u16,
        lpszLongPath: *mut u16,
        cchBuffer: u32,
    ) -> u32;
}

/// Shells, script hosts, runtimes, DLL proxies, and LOLBins strictly forbidden as plugin `[launch].exe`.
const FORBIDDEN_SHELL_EXES: &[&str] = &[
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "powershell_ise.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "conhost.exe",
    "wsl.exe",
    "bash.exe",
    "sh.exe",
    "msiexec.exe",
    "installutil.exe",
    "cmstp.exe",
    "odbcconf.exe",
    "pcalua.exe",
    "forfiles.exe",
    "python.exe",
    "pythonw.exe",
    "python3.exe",
    "node.exe",
    "msbuild.exe",
    "dotnet.exe",
    "wt.exe",
    "certutil.exe",
    "schtasks.exe",
    "explorer.exe",
    "git.exe",
    "bitsadmin.exe",
];

/// Parsed representation of a local plugin manifest in `%LOCALAPPDATA%\RustWin\plugins`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalPlugin {
    pub id: String,
    pub name: String,
    pub version: String,
    pub category: String,
    pub description: String,
    pub exe: PathBuf,
    pub args: Vec<String>,
    pub toml_path: PathBuf,
    pub sha256: String,
    pub exe_sha256: String,
    pub approved: bool,
    pub invalid_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ConsentPin {
    toml_sha256: String,
    exe_sha256: String,
}

/// Result of loading the local plugin catalog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PluginCatalogResult {
    /// Plugins are strictly disabled when running elevated (High IL) or when token privilege
    /// status cannot be confirmed unprivileged.
    DisabledElevated,
    /// Medium-IL catalog ready for inspection and opt-in user approval.
    Ready {
        plugins_dir: PathBuf,
        plugins: Vec<LocalPlugin>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedPluginManifest {
    id: String,
    name: String,
    version: String,
    category: String,
    description: String,
    exe: PathBuf,
    args: Vec<String>,
}

fn require_medium_il() -> Result<(), String> {
    if !crate::nt_basis::is_confirmed_unprivileged() {
        return Err("plugins disabled when elevated".into());
    }
    Ok(())
}

/// Resolves `%LOCALAPPDATA%\RustWin\plugins` strictly via `local_appdata_root()`, creating the
/// directory safely if missing and verifying zero NTFS reparse points / junctions in the chain.
/// Refuses when elevated (High IL).
pub fn plugins_dir() -> Result<PathBuf, String> {
    require_medium_il()?;
    let dir = local_appdata_root().join("plugins");
    if !dir.is_absolute() || !has_no_reparse_in_chain(&dir) {
        return Err(format!(
            "refusing unsafe or reparse plugins directory: {}",
            dir.display()
        ));
    }
    if !dir.exists() {
        fs::create_dir_all(&dir)
            .map_err(|e| format!("create plugins directory {}: {e}", dir.display()))?;
    }
    if !is_safe_local_path(&dir, true) {
        return Err(format!(
            "plugins directory failed non-reparse verification: {}",
            dir.display()
        ));
    }
    Ok(dir)
}

fn consent_file_path() -> Result<PathBuf, String> {
    let data_dir = per_user_data_dir()
        .ok_or_else(|| "per-user RustWin data directory unavailable or unsafe".to_string())?;
    let path = data_dir.join(CONSENT_FILENAME);
    if !has_no_reparse_in_chain(&path) {
        return Err(format!(
            "refusing plugins consent file through reparse point: {}",
            path.display()
        ));
    }
    Ok(path)
}

/// Loads all local `.toml` plugin manifests from `%LOCALAPPDATA%\RustWin\plugins`.
/// Returns `Ok(PluginCatalogResult::DisabledElevated)` whenever elevated (High IL).
pub fn load_local_plugins() -> Result<PluginCatalogResult, String> {
    if !crate::nt_basis::is_confirmed_unprivileged() {
        return Ok(PluginCatalogResult::DisabledElevated);
    }
    let dir = plugins_dir()?;
    let consent_path = consent_file_path()?;
    let plugins = load_local_plugins_from(&dir, &consent_path)?;
    Ok(PluginCatalogResult::Ready {
        plugins_dir: dir,
        plugins,
    })
}

/// Persists explicit user approval (`approved = true`) or revocation (`approved = false`) for
/// `plugin` in `%LOCALAPPDATA%\RustWin\data\plugins-consent.tsv` pinned to its exact `.toml` SHA-256.
pub fn set_plugin_approval(plugin: &LocalPlugin, approved: bool) -> Result<(), String> {
    require_medium_il()?;
    let dir = plugins_dir()?;
    let consent_path = consent_file_path()?;
    set_plugin_approval_at(&dir, &consent_path, plugin, approved, true)
}

/// Launches an approved local plugin after re-verifying Medium-IL, directory containment,
/// live `.toml` SHA-256 AND live `.exe` SHA-256 against `plugins-consent.tsv`, schema validity,
/// non-reparse long-path `.exe`, and shell/interpreter denylist, recording a fail-closed journal
/// entry before spawning.
pub fn launch_local_plugin(plugin: &LocalPlugin) -> Result<(), String> {
    require_medium_il()?;
    let dir = plugins_dir()?;
    let consent_path = consent_file_path()?;
    let (manifest, long_exe, live_toml_sha256, live_exe_sha256) =
        verify_plugin_ready_for_launch(&dir, &consent_path, plugin)?;

    let combined_pin = format!("{live_toml_sha256}:{live_exe_sha256}");
    journal::record_before_mutation(
        "plugins",
        "launch",
        &manifest.id,
        "LOCAL_PLUGIN",
        &combined_pin,
        &long_exe.display().to_string(),
    )
    .map_err(|e| format!("journal pre-commit failed: {e}"))?;

    Command::new(&long_exe)
        .args(&manifest.args)
        .spawn()
        .map_err(|e| format!("failed to launch plugin '{}': {e}", manifest.id))?;
    Ok(())
}

/// Creates a safe, disabled/unapproved example plugin manifest (`example_calc.toml`) inside
/// `%LOCALAPPDATA%\RustWin\plugins` pointing to `C:\Windows\System32\calc.exe`.
/// Strictly Medium-IL only (refuses when elevated). Does not overwrite an existing file.
pub fn create_example_plugin() -> Result<PathBuf, String> {
    require_medium_il()?;
    let dir = plugins_dir()?;
    create_example_plugin_in(&dir)
}

fn create_example_plugin_in(dir: &Path) -> Result<PathBuf, String> {
    if !is_safe_local_path(dir, true) {
        return Err(format!(
            "plugins directory failed non-reparse verification: {}",
            dir.display()
        ));
    }
    let target = dir.join("example_calc.toml");
    if !has_no_reparse_in_chain(&target) {
        return Err(format!(
            "refusing example plugin path through reparse point: {}",
            target.display()
        ));
    }
    if target.exists() {
        if !is_safe_local_path(&target, false) {
            return Err(format!(
                "existing example_calc.toml failed non-reparse file check: {}",
                target.display()
            ));
        }
        return Ok(target);
    }

    const EXAMPLE_TOML: &str = "\
# RustWin OS Local Plugin Example (disabled/unapproved by default).
# Review and explicitly approve this plugin in RustWin Hub before launching.
schema = \"rustwin-plugin/1\"
id = \"example_calc\"
name = \"Calculator Example\"
version = \"1.0.0\"
category = \"tools\"
description = \"Example local plugin launching Windows Calculator (explicit consent required).\"

[launch]
exe = \"C:\\\\Windows\\\\System32\\\\calc.exe\"
args = []
";

    let tmp_path = dir.join(format!("example_calc.toml.{}.tmp", std::process::id()));
    if !has_no_reparse_in_chain(&tmp_path) {
        return Err(format!(
            "refusing temp example plugin path through reparse point: {}",
            tmp_path.display()
        ));
    }
    let write_res = (|| -> Result<(), String> {
        let mut f = File::create(&tmp_path)
            .map_err(|e| format!("create temp example plugin {}: {e}", tmp_path.display()))?;
        f.write_all(EXAMPLE_TOML.as_bytes())
            .map_err(|e| format!("write temp example plugin {}: {e}", tmp_path.display()))?;
        f.sync_all()
            .map_err(|e| format!("fsync temp example plugin {}: {e}", tmp_path.display()))?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    if let Err(e) = fs::rename(&tmp_path, &target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "atomic rename {} -> {} failed: {e}",
            tmp_path.display(),
            target.display()
        ));
    }
    Ok(target)
}

// ---------------------------------------------------------------------------
// Core Implementation (Isolated Helpers for Full Unit Testability)
// ---------------------------------------------------------------------------

fn is_valid_plugin_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_PLUGIN_ID_LEN
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn has_ascii_control_or_nul(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7F)
}

fn validate_text_field(field: &str, value: &str, max_len: usize) -> Result<String, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(format!("missing or empty '{field}'"));
    }
    if trimmed.len() > max_len {
        return Err(format!("'{field}' exceeds {max_len} bytes"));
    }
    if has_ascii_control_or_nul(trimmed) {
        return Err(format!("'{field}' contains disallowed control characters"));
    }
    Ok(trimmed.to_string())
}

fn validate_plugin_exe_syntax(raw: &str) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("missing '[launch].exe'".into());
    }
    if has_ascii_control_or_nul(trimmed) || trimmed.contains('"') {
        return Err("'[launch].exe' contains disallowed control characters or quotes".into());
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 2
        && (bytes[0] == b'\\' || bytes[0] == b'/')
        && (bytes[1] == b'\\' || bytes[1] == b'/')
    {
        return Err("UNC and device namespace paths are forbidden in '[launch].exe'".into());
    }
    if bytes.len() < 4
        || !bytes[0].is_ascii_alphabetic()
        || bytes[1] != b':'
        || (bytes[2] != b'\\' && bytes[2] != b'/')
    {
        return Err("'[launch].exe' must be an absolute local drive path (e.g. C:\\...)".into());
    }
    if bytes[2..].contains(&b':') {
        return Err("NTFS Alternate Data Streams or URLs are forbidden in '[launch].exe'".into());
    }

    let norm = trimmed.replace('/', "\\");
    let rest = &norm[3..];
    if rest.is_empty() {
        return Err("'[launch].exe' must point to an executable file".into());
    }
    let mut last_seg = "";
    for seg in rest.split('\\') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err("'[launch].exe' must not contain empty, '.', or '..' path segments".into());
        }
        if seg.ends_with('.') || seg.ends_with(' ') {
            return Err(
                "'[launch].exe' contains trailing dot or space bypass characters".into(),
            );
        }
        last_seg = seg;
    }

    let lower_name = last_seg.to_ascii_lowercase();
    if !lower_name.ends_with(".exe") || lower_name.len() <= 4 {
        return Err("'[launch].exe' must target a '.exe' binary (scripts and DLLs forbidden)".into());
    }
    if FORBIDDEN_SHELL_EXES.contains(&lower_name.as_str()) {
        return Err(format!(
            "shell or script interpreter '{last_seg}' is forbidden in '[launch].exe'"
        ));
    }

    Ok(PathBuf::from(norm))
}

// ---------------------------------------------------------------------------
// Streaming Bounded FIPS 180-4 SHA-256 + Win32 Long-Path Denylist Enforcement
// ---------------------------------------------------------------------------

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

struct Sha256Stream {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bytes: u64,
}

impl Sha256Stream {
    fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_bytes: 0,
        }
    }

    fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (i, slot) in w.iter_mut().enumerate().take(16) {
            let j = i * 4;
            *slot = u32::from_be_bytes([block[j], block[j + 1], block[j + 2], block[j + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_bytes = self.total_bytes.saturating_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                Self::compress(&mut self.state, &block);
                self.buf_len = 0;
            }
        }
        let (blocks, rem) = data.as_chunks::<64>();
        for block in blocks {
            Self::compress(&mut self.state, block);
        }
        if !rem.is_empty() {
            self.buf[..rem.len()].copy_from_slice(rem);
            self.buf_len = rem.len();
        }
    }

    fn finalize_hex(mut self) -> String {
        let bit_len = self.total_bytes.wrapping_mul(8);
        let mut pad = [0u8; 64];
        pad[..self.buf_len].copy_from_slice(&self.buf[..self.buf_len]);
        pad[self.buf_len] = 0x80;
        if self.buf_len >= 56 {
            Self::compress(&mut self.state, &pad);
            pad = [0u8; 64];
        }
        pad[56..64].copy_from_slice(&bit_len.to_be_bytes());
        Self::compress(&mut self.state, &pad);

        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        bytes_to_hex(&out)
    }
}

fn resolve_long_path_w(path: &Path) -> Option<PathBuf> {
    let wide: Vec<u16> = OsStr::new(path)
        .encode_wide()
        .chain(Some(0))
        .collect();
    let mut buf = vec![0u16; 512];
    // SAFETY: `wide` is NUL-terminated UTF-16 and `buf` has valid writable capacity `buf.len()`.
    let len = unsafe { GetLongPathNameW(wide.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
    if len == 0 {
        return None;
    }
    let final_len = if (len as usize) >= buf.len() {
        buf.resize((len as usize) + 1, 0);
        // SAFETY: resized buffer holds at least `len + 1` UTF-16 code units.
        let len2 = unsafe { GetLongPathNameW(wide.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
        if len2 == 0 || (len2 as usize) >= buf.len() {
            return None;
        }
        len2 as usize
    } else {
        len as usize
    };
    Some(PathBuf::from(OsString::from_wide(&buf[..final_len])))
}

fn check_exe_basename_allowed(path: &Path) -> Result<(), String> {
    let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
        return Err("target executable path has missing or invalid filename".into());
    };
    let lower = fname.to_ascii_lowercase();
    if !lower.ends_with(".exe") || lower.len() <= 4 {
        return Err(format!(
            "resolved target '{fname}' is not a '.exe' binary"
        ));
    }
    if FORBIDDEN_SHELL_EXES.contains(&lower.as_str()) {
        return Err(format!(
            "shell, runtime, or LOLBin interpreter '{fname}' is forbidden in '[launch].exe'"
        ));
    }
    Ok(())
}

/// Validates a live target `.exe` on disk:
/// 1. Zero NTFS reparse points / junctions across the path chain.
/// 2. Existing regular file on a local drive (`is_safe_local_path`).
/// 3. Resolves Win32 `GetLongPathNameW` (and canonical path) BEFORE checking `FORBIDDEN_SHELL_EXES`
///    so 8.3 short-name aliases (`POWERS~1.EXE`, `CERTUT~1.EXE`) cannot bypass the denylist.
fn validate_live_exe_against_denylist(exe: &Path) -> Result<PathBuf, String> {
    if !has_no_reparse_in_chain(exe) {
        return Err("'[launch].exe' path contains an NTFS reparse point / junction".into());
    }
    if !is_safe_local_path(exe, false) {
        return Err(format!(
            "target executable not found or unsafe: {}",
            exe.display()
        ));
    }
    let long_path = resolve_long_path_w(exe).ok_or_else(|| {
        format!(
            "failed to resolve Win32 long path for executable: {}",
            exe.display()
        )
    })?;
    if !has_no_reparse_in_chain(&long_path) || !is_safe_local_path(&long_path, false) {
        return Err(format!(
            "resolved executable path failed non-reparse verification: {}",
            long_path.display()
        ));
    }
    check_exe_basename_allowed(&long_path)?;
    if let Ok(canon) = fs::canonicalize(&long_path) {
        let stripped = PathBuf::from(
            canon
                .to_string_lossy()
                .trim_start_matches(r"\\?\")
                .to_string(),
        );
        check_exe_basename_allowed(&stripped)?;
    }
    Ok(long_path)
}

/// Computes a streaming, bounded (`<= max_bytes`) SHA-256 hex digest of a verified local file.
fn hash_bounded_file_sha256(path: &Path, max_bytes: u64) -> Result<String, String> {
    if !is_safe_local_path(path, false) {
        return Err(format!(
            "refusing unsafe or reparse file for SHA-256 hashing: {}",
            path.display()
        ));
    }
    let mut f = File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let meta = f
        .metadata()
        .map_err(|e| format!("stat {}: {e}", path.display()))?;
    if meta.len() > max_bytes {
        return Err(format!(
            "target executable exceeds maximum hashable size ({} > {max_bytes} bytes): {}",
            meta.len(),
            path.display()
        ));
    }
    let mut hasher = Sha256Stream::new();
    let mut chunk = vec![0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = f
            .read(&mut chunk)
            .map_err(|e| format!("read {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > max_bytes {
            return Err(format!(
                "target executable grew past maximum hashable size ({max_bytes} bytes): {}",
                path.display()
            ));
        }
        hasher.update(&chunk[..n]);
    }
    Ok(hasher.finalize_hex())
}

fn read_bounded_file(path: &Path, max_bytes: usize) -> Result<Vec<u8>, String> {
    if !is_safe_local_path(path, false) {
        return Err(format!(
            "refusing unsafe or reparse file: {}",
            path.display()
        ));
    }
    let f = File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    f.take((max_bytes as u64) + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    if buf.len() > max_bytes {
        return Err(format!(
            "file exceeds maximum size of {max_bytes} bytes: {}",
            path.display()
        ));
    }
    Ok(buf)
}

fn canonical_dir_contains_file(dir: &Path, file: &Path) -> bool {
    if !is_safe_local_path(dir, true) || !is_safe_local_path(file, false) {
        return false;
    }
    let Ok(canon_dir) = fs::canonicalize(dir) else {
        return false;
    };
    let Ok(canon_file) = fs::canonicalize(file) else {
        return false;
    };
    let Some(parent) = canon_file.parent() else {
        return false;
    };
    let d_str = canon_dir.to_string_lossy().trim_start_matches(r"\\?\").to_string();
    let p_str = parent.to_string_lossy().trim_start_matches(r"\\?\").to_string();
    d_str.eq_ignore_ascii_case(&p_str)
}

fn read_consent_map(consent_path: &Path) -> Result<BTreeMap<String, ConsentPin>, String> {
    if !has_no_reparse_in_chain(consent_path) {
        return Err(format!(
            "refusing consent ledger through reparse point: {}",
            consent_path.display()
        ));
    }
    if !consent_path.exists() {
        return Ok(BTreeMap::new());
    }
    let bytes = read_bounded_file(consent_path, MAX_CONSENT_FILE_BYTES)?;
    let raw = String::from_utf8(bytes)
        .map_err(|_| "plugins consent file contains invalid UTF-8".to_string())?;
    let mut map = BTreeMap::new();
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        // Strictly require 4-column dual-pinned format: `<id>\t<toml_sha256>\t<exe_sha256>\t1`.
        // Older 3-column rows (`<id>\t<toml_sha256>\t1`) are intentionally ignored so users
        // re-approve plugins with cryptographic EXE hash pinning.
        let mut parts = t.split('\t');
        let (Some(id), Some(toml_hash), Some(exe_hash), Some(flag), None) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            continue;
        };
        if flag == "1"
            && is_valid_plugin_id(id)
            && is_valid_sha256_hex(toml_hash)
            && is_valid_sha256_hex(exe_hash)
        {
            map.insert(
                id.to_string(),
                ConsentPin {
                    toml_sha256: toml_hash.to_string(),
                    exe_sha256: exe_hash.to_string(),
                },
            );
        }
    }
    Ok(map)
}

fn write_consent_map_atomic(
    consent_path: &Path,
    map: &BTreeMap<String, ConsentPin>,
) -> Result<(), String> {
    if !has_no_reparse_in_chain(consent_path) {
        return Err(format!(
            "refusing to write consent ledger through reparse point: {}",
            consent_path.display()
        ));
    }
    if let Some(parent) = consent_path.parent()
        && !parent.as_os_str().is_empty()
    {
        if !has_no_reparse_in_chain(parent) {
            return Err(format!(
                "refusing to create consent directory through reparse point: {}",
                parent.display()
            ));
        }
        fs::create_dir_all(parent)
            .map_err(|e| format!("create consent dir {}: {e}", parent.display()))?;
        if !is_safe_local_path(parent, true) {
            return Err(format!(
                "consent parent dir failed non-reparse check: {}",
                parent.display()
            ));
        }
    }

    let file_name = consent_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("invalid consent path: {}", consent_path.display()))?;
    let tmp_path = consent_path.with_file_name(format!("{file_name}.{}.tmp", std::process::id()));
    if !has_no_reparse_in_chain(&tmp_path) {
        return Err(format!(
            "refusing to write temp consent file through reparse point: {}",
            tmp_path.display()
        ));
    }

    let mut body = String::with_capacity(map.len() * 160 + 64);
    body.push_str("# id\ttoml_sha256\texe_sha256\tapproved\n");
    for (id, pin) in map {
        if is_valid_plugin_id(id)
            && is_valid_sha256_hex(&pin.toml_sha256)
            && is_valid_sha256_hex(&pin.exe_sha256)
        {
            body.push_str(id);
            body.push('\t');
            body.push_str(&pin.toml_sha256);
            body.push('\t');
            body.push_str(&pin.exe_sha256);
            body.push_str("\t1\n");
        }
    }

    let write_res = (|| -> Result<(), String> {
        let mut f = File::create(&tmp_path)
            .map_err(|e| format!("create temp consent file {}: {e}", tmp_path.display()))?;
        f.write_all(body.as_bytes())
            .map_err(|e| format!("write temp consent file {}: {e}", tmp_path.display()))?;
        f.sync_all()
            .map_err(|e| format!("fsync temp consent file {}: {e}", tmp_path.display()))?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }

    if let Err(e) = fs::rename(&tmp_path, consent_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "atomic rename {} -> {} failed: {e}",
            tmp_path.display(),
            consent_path.display()
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Strict Zero-Crate TOML Manifest Parser (`rustwin-plugin/1`)
// ---------------------------------------------------------------------------

struct TomlCursor<'a> {
    src: &'a str,
    pos: usize,
}

impl<'a> TomlCursor<'a> {
    fn new(src: &'a str) -> Self {
        let trimmed = src.strip_prefix('\u{FEFF}').unwrap_or(src);
        Self {
            src: trimmed,
            pos: 0,
        }
    }

    fn rest(&self) -> &'a str {
        &self.src[self.pos..]
    }

    fn peek(&self) -> Option<u8> {
        self.src.as_bytes().get(self.pos).copied()
    }

    fn skip_inline_ws(&mut self) {
        while let Some(b) = self.peek() {
            if b == b' ' || b == b'\t' {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn skip_ws_and_comments(&mut self) {
        loop {
            while let Some(b) = self.peek() {
                if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            if self.peek() == Some(b'#') {
                while let Some(b) = self.peek() {
                    self.pos += 1;
                    if b == b'\n' {
                        break;
                    }
                }
            } else {
                break;
            }
        }
    }

    fn consume_rest_of_line(&mut self) -> Result<(), String> {
        self.skip_inline_ws();
        match self.peek() {
            None => Ok(()),
            Some(b'\r') => {
                self.pos += 1;
                if self.peek() == Some(b'\n') {
                    self.pos += 1;
                }
                Ok(())
            }
            Some(b'\n') => {
                self.pos += 1;
                Ok(())
            }
            Some(b'#') => {
                while let Some(b) = self.peek() {
                    self.pos += 1;
                    if b == b'\n' {
                        break;
                    }
                }
                Ok(())
            }
            Some(_) => Err("unexpected trailing tokens on TOML line".into()),
        }
    }

    fn parse_bare_key(&mut self) -> Result<&'a str, String> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'_' || b == b'-' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err("expected TOML key identifier".into());
        }
        Ok(&self.src[start..self.pos])
    }

    fn parse_string(&mut self) -> Result<String, String> {
        match self.peek() {
            Some(b'"') => self.parse_basic_string(),
            Some(b'\'') => self.parse_literal_string(),
            _ => Err("expected quoted TOML string".into()),
        }
    }

    fn parse_basic_string(&mut self) -> Result<String, String> {
        if self.rest().starts_with("\"\"\"") {
            return Err("multiline TOML basic strings are not permitted".into());
        }
        self.pos += 1; // opening '"'
        let mut out = String::new();
        let mut chars = self.rest().char_indices();
        while let Some((idx, ch)) = chars.next() {
            match ch {
                '"' => {
                    self.pos += idx + 1;
                    return Ok(out);
                }
                '\r' | '\n' => return Err("unterminated TOML basic string".into()),
                '\\' => {
                    let Some((_, esc)) = chars.next() else {
                        return Err("incomplete escape sequence in TOML string".into());
                    };
                    match esc {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        't' => out.push('\t'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        _ => return Err(format!("unsupported TOML escape '\\{esc}'")),
                    }
                }
                c if (c as u32) < 0x20 || c == '\x7F' => {
                    return Err("unescaped control character in TOML string".into());
                }
                c => out.push(c),
            }
        }
        Err("unterminated TOML basic string".into())
    }

    fn parse_literal_string(&mut self) -> Result<String, String> {
        if self.rest().starts_with("'''") {
            return Err("multiline TOML literal strings are not permitted".into());
        }
        self.pos += 1; // opening '\''
        for (idx, ch) in self.rest().char_indices() {
            if ch == '\'' {
                let s = self.rest()[..idx].to_string();
                self.pos += idx + 1;
                return Ok(s);
            }
            if matches!(ch, '\r' | '\n') || (ch as u32) < 0x20 || ch == '\x7F' {
                return Err("disallowed control character in TOML literal string".into());
            }
        }
        Err("unterminated TOML literal string".into())
    }

    fn parse_string_array(&mut self) -> Result<Vec<String>, String> {
        if self.peek() != Some(b'[') {
            return Err("expected '[' to start TOML string array".into());
        }
        self.pos += 1;
        let mut out = Vec::new();
        loop {
            self.skip_ws_and_comments();
            if self.peek() == Some(b']') {
                self.pos += 1;
                return Ok(out);
            }
            if out.len() >= MAX_PLUGIN_ARGS {
                return Err(format!(
                    "'[launch].args' exceeds maximum of {MAX_PLUGIN_ARGS} arguments"
                ));
            }
            let item = self.parse_string()?;
            if item.len() > MAX_PLUGIN_ARG_LEN {
                return Err(format!(
                    "'[launch].args' entry exceeds {MAX_PLUGIN_ARG_LEN} bytes"
                ));
            }
            if has_ascii_control_or_nul(&item) {
                return Err("'[launch].args' contains disallowed control character or NUL".into());
            }
            out.push(item);

            self.skip_ws_and_comments();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(out);
                }
                _ => return Err("expected ',' or ']' in '[launch].args' array".into()),
            }
        }
    }
}

fn parse_plugin_toml(expected_stem: &str, raw: &str) -> Result<ParsedPluginManifest, String> {
    let mut cur = TomlCursor::new(raw);
    let mut in_launch = false;
    let mut seen_launch_section = false;
    let mut seen_keys: HashSet<String> = HashSet::new();

    let mut schema: Option<String> = None;
    let mut id: Option<String> = None;
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;
    let mut category: Option<String> = None;
    let mut description: Option<String> = None;
    let mut exe_raw: Option<String> = None;
    let mut args: Option<Vec<String>> = None;

    loop {
        cur.skip_ws_and_comments();
        let Some(b) = cur.peek() else {
            break;
        };
        if b == b'[' {
            cur.pos += 1;
            cur.skip_inline_ws();
            let sec = cur.parse_bare_key()?;
            cur.skip_inline_ws();
            if cur.peek() != Some(b']') {
                return Err("malformed TOML section header".into());
            }
            cur.pos += 1;
            cur.consume_rest_of_line()?;
            if sec != "launch" {
                return Err(format!(
                    "disallowed TOML section '[{sec}]' (only '[launch]' is permitted)"
                ));
            }
            if seen_launch_section {
                return Err("duplicate '[launch]' section".into());
            }
            seen_launch_section = true;
            in_launch = true;
            continue;
        }

        let key = cur.parse_bare_key()?;
        cur.skip_inline_ws();
        if cur.peek() != Some(b'=') {
            return Err(format!("expected '=' after key '{key}'"));
        }
        cur.pos += 1;
        cur.skip_inline_ws();

        let scoped_key = if in_launch {
            format!("launch.{key}")
        } else {
            key.to_string()
        };
        if !seen_keys.insert(scoped_key) {
            return Err(format!("duplicate TOML key '{key}'"));
        }

        if !in_launch {
            match key {
                "schema" => schema = Some(cur.parse_string()?),
                "id" => id = Some(cur.parse_string()?),
                "name" => name = Some(cur.parse_string()?),
                "version" => version = Some(cur.parse_string()?),
                "category" => category = Some(cur.parse_string()?),
                "description" => description = Some(cur.parse_string()?),
                other => {
                    return Err(format!(
                        "disallowed root key '{other}' in plugin manifest"
                    ));
                }
            }
        } else {
            match key {
                "exe" => exe_raw = Some(cur.parse_string()?),
                "args" => args = Some(cur.parse_string_array()?),
                other => {
                    return Err(format!(
                        "disallowed '[launch]' key '{other}' (only 'exe' and 'args' permitted)"
                    ));
                }
            }
        }
        cur.consume_rest_of_line()?;
    }

    let schema_val = schema.ok_or_else(|| "missing required 'schema' field".to_string())?;
    if schema_val != PLUGIN_SCHEMA_V1 {
        return Err(format!(
            "unsupported plugin schema '{schema_val}' (expected '{PLUGIN_SCHEMA_V1}')"
        ));
    }

    let id_val = id.ok_or_else(|| "missing required 'id' field".to_string())?;
    if !is_valid_plugin_id(&id_val) {
        return Err("invalid 'id' (must match [a-z0-9_-]{1,48})".into());
    }
    if !expected_stem.eq_ignore_ascii_case(&id_val) {
        return Err(format!(
            "plugin id '{id_val}' must match filename '{expected_stem}.toml'"
        ));
    }

    let name_val = validate_text_field(
        "name",
        name.as_deref().unwrap_or(""),
        MAX_PLUGIN_NAME_LEN,
    )?;
    let version_val = validate_text_field(
        "version",
        version.as_deref().unwrap_or(""),
        MAX_PLUGIN_VERSION_LEN,
    )?;
    let cat_raw = category
        .ok_or_else(|| "missing required 'category' field".to_string())?
        .trim()
        .to_ascii_lowercase();
    if !ALLOWED_CATEGORIES.contains(&cat_raw.as_str()) {
        return Err(format!(
            "invalid category '{cat_raw}' (allowed: system, dev, creative, productivity, tools)"
        ));
    }
    let desc_val = validate_text_field(
        "description",
        description.as_deref().unwrap_or(""),
        MAX_PLUGIN_DESC_LEN,
    )?;

    if !seen_launch_section {
        return Err("missing required '[launch]' section".into());
    }
    let exe_path = validate_plugin_exe_syntax(exe_raw.as_deref().unwrap_or(""))?;
    let launch_args = args.unwrap_or_default();

    Ok(ParsedPluginManifest {
        id: id_val,
        name: name_val,
        version: version_val,
        category: cat_raw,
        description: desc_val,
        exe: exe_path,
        args: launch_args,
    })
}

fn load_single_plugin_file(
    toml_path: &Path,
    consent_map: &BTreeMap<String, ConsentPin>,
) -> LocalPlugin {
    let stem = toml_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("invalid")
        .to_string();

    let make_invalid = |sha256: String, reason: String| LocalPlugin {
        id: stem.clone(),
        name: stem.clone(),
        version: String::new(),
        category: "tools".into(),
        description: String::new(),
        exe: PathBuf::new(),
        args: Vec::new(),
        toml_path: toml_path.to_path_buf(),
        sha256,
        exe_sha256: String::new(),
        approved: false,
        invalid_reason: Some(reason),
    };

    let bytes = match read_bounded_file(toml_path, MAX_PLUGIN_FILE_BYTES) {
        Ok(b) => b,
        Err(e) => return make_invalid(String::new(), e),
    };
    let digest = sha256_hex(&bytes);

    let raw = match String::from_utf8(bytes) {
        Ok(s) => s,
        Err(_) => return make_invalid(digest, "manifest is not valid UTF-8".into()),
    };

    let parsed = match parse_plugin_toml(&stem, &raw) {
        Ok(p) => p,
        Err(e) => return make_invalid(digest, e),
    };

    let (exe_sha256, exe_err) = match validate_live_exe_against_denylist(&parsed.exe) {
        Ok(long_exe) => match hash_bounded_file_sha256(&long_exe, MAX_PLUGIN_EXE_BYTES) {
            Ok(h) => (h, None),
            Err(e) => (String::new(), Some(e)),
        },
        Err(e) => (String::new(), Some(e)),
    };

    let approved = exe_err.is_none()
        && is_valid_sha256_hex(&exe_sha256)
        && consent_map.get(&parsed.id).is_some_and(|pin| {
            pin.toml_sha256 == digest && pin.exe_sha256 == exe_sha256
        });

    LocalPlugin {
        id: parsed.id,
        name: parsed.name,
        version: parsed.version,
        category: parsed.category,
        description: parsed.description,
        exe: parsed.exe,
        args: parsed.args,
        toml_path: toml_path.to_path_buf(),
        sha256: digest,
        exe_sha256,
        approved,
        invalid_reason: exe_err,
    }
}

fn load_local_plugins_from(
    dir: &Path,
    consent_path: &Path,
) -> Result<Vec<LocalPlugin>, String> {
    if !is_safe_local_path(dir, true) {
        return Err(format!(
            "plugins directory failed non-reparse verification: {}",
            dir.display()
        ));
    }
    let consent_map = read_consent_map(consent_path)?;

    let mut toml_files: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|e| format!("read plugins dir {}: {e}", dir.display()))?
        .flatten()
        .map(|entry| entry.path())
        .filter(|p| {
            p.extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("toml"))
        })
        .collect();

    toml_files.sort_by(|a, b| {
        a.file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_ascii_lowercase()
            .cmp(
                &b.file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .to_ascii_lowercase(),
            )
    });
    toml_files.truncate(MAX_PLUGIN_FILES);

    let plugins = toml_files
        .iter()
        .map(|p| load_single_plugin_file(p, &consent_map))
        .collect();
    Ok(plugins)
}

fn set_plugin_approval_at(
    dir: &Path,
    consent_path: &Path,
    plugin: &LocalPlugin,
    approved: bool,
    record_journal: bool,
) -> Result<(), String> {
    if !is_valid_plugin_id(&plugin.id) {
        return Err("invalid plugin id".into());
    }
    let mut consent = read_consent_map(consent_path)?;
    if approved {
        if let Some(reason) = &plugin.invalid_reason {
            return Err(format!("cannot approve invalid plugin: {reason}"));
        }
        if !canonical_dir_contains_file(dir, &plugin.toml_path) {
            return Err("plugin manifest is outside trusted plugins directory".into());
        }
        let bytes = read_bounded_file(&plugin.toml_path, MAX_PLUGIN_FILE_BYTES)?;
        let live_hash = sha256_hex(&bytes);
        if live_hash != plugin.sha256 {
            return Err(
                "plugin manifest changed on disk before approval (reload and re-review)".into(),
            );
        }
        let raw = String::from_utf8(bytes)
            .map_err(|_| "plugin manifest is not valid UTF-8".to_string())?;
        let stem = plugin
            .toml_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        let parsed = parse_plugin_toml(stem, &raw)?;
        if parsed.id != plugin.id {
            return Err("plugin manifest failed live validation before approval".into());
        }
        let long_exe = validate_live_exe_against_denylist(&parsed.exe)?;
        let live_exe_hash = hash_bounded_file_sha256(&long_exe, MAX_PLUGIN_EXE_BYTES)?;
        if live_exe_hash != plugin.exe_sha256 {
            return Err(
                "plugin executable changed on disk before approval (reload and re-review)".into(),
            );
        }
        let prev_val = consent
            .get(&parsed.id)
            .map(|p| format!("{}:{}", p.toml_sha256, p.exe_sha256));
        let next_val = format!("{live_hash}:{live_exe_hash}");
        if record_journal {
            journal::record_before_mutation(
                "plugins",
                "approve",
                &parsed.id,
                "PLUGIN_CONSENT",
                prev_val.as_deref().unwrap_or(VALUE_ABSENT),
                &next_val,
            )
            .map_err(|e| format!("journal pre-commit failed: {e}"))?;
        }
        consent.insert(
            parsed.id,
            ConsentPin {
                toml_sha256: live_hash,
                exe_sha256: live_exe_hash,
            },
        );
    } else {
        let prev_val = consent
            .get(&plugin.id)
            .map(|p| format!("{}:{}", p.toml_sha256, p.exe_sha256));
        if record_journal {
            journal::record_before_mutation(
                "plugins",
                "revoke",
                &plugin.id,
                "PLUGIN_CONSENT",
                prev_val.as_deref().unwrap_or(VALUE_ABSENT),
                VALUE_ABSENT,
            )
            .map_err(|e| format!("journal pre-commit failed: {e}"))?;
        }
        consent.remove(&plugin.id);
    }
    write_consent_map_atomic(consent_path, &consent)
}

fn verify_plugin_ready_for_launch(
    dir: &Path,
    consent_path: &Path,
    plugin: &LocalPlugin,
) -> Result<(ParsedPluginManifest, PathBuf, String, String), String> {
    if let Some(reason) = &plugin.invalid_reason {
        return Err(format!("refusing to launch invalid plugin: {reason}"));
    }
    if !plugin.approved {
        return Err(format!(
            "plugin '{}' is not approved (enable explicit consent in Hub first)",
            plugin.id
        ));
    }
    if !canonical_dir_contains_file(dir, &plugin.toml_path) {
        return Err("plugin manifest is outside trusted plugins directory".into());
    }
    let bytes = read_bounded_file(&plugin.toml_path, MAX_PLUGIN_FILE_BYTES)?;
    let live_hash = sha256_hex(&bytes);
    if live_hash != plugin.sha256 {
        return Err(
            "plugin manifest changed on disk (SHA-256 mismatch; re-approval required)".into(),
        );
    }
    let raw =
        String::from_utf8(bytes).map_err(|_| "plugin manifest is not valid UTF-8".to_string())?;
    let stem = plugin
        .toml_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let parsed = parse_plugin_toml(stem, &raw)?;
    if parsed.id != plugin.id || parsed.exe != plugin.exe || parsed.args != plugin.args {
        return Err("in-memory plugin command does not match on-disk manifest".into());
    }

    let long_exe = validate_live_exe_against_denylist(&parsed.exe)?;
    let live_exe_hash = hash_bounded_file_sha256(&long_exe, MAX_PLUGIN_EXE_BYTES)?;
    if live_exe_hash != plugin.exe_sha256 {
        return Err(
            "plugin executable binary changed on disk (EXE SHA-256 mismatch; re-approval required)"
                .into(),
        );
    }

    let consent = read_consent_map(consent_path)?;
    match consent.get(&parsed.id) {
        Some(pin) if pin.toml_sha256 == live_hash && pin.exe_sha256 == live_exe_hash => {}
        _ => {
            return Err(format!(
                "plugin '{}' consent missing or stale after manifest/binary edit (re-approval required)",
                parsed.id
            ));
        }
    }

    Ok((parsed, long_exe, live_hash, live_exe_hash))
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    fn temp_test_root(tag: &str) -> PathBuf {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "rustwin-plugins-{tag}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp plugin test root");
        dir
    }

    fn sample_manifest(id: &str, exe: &str, args_line: &str) -> String {
        format!(
            "schema = \"rustwin-plugin/1\"\n\
             id = \"{id}\"\n\
             name = \"Example Tool\"\n\
             version = \"1.0.0\"\n\
             category = \"tools\"\n\
             description = \"Safe local utility plugin\"\n\
             \n\
             [launch]\n\
             exe = '{exe}'\n\
             {args_line}\n"
        )
    }

    #[test]
    fn valid_manifest_parses_strictly_with_neutral_path() {
        let raw = sample_manifest(
            "example_tool",
            r"C:\Program Files\Example\tool.exe",
            r#"args = ["--status", "--json"]"#,
        );
        let parsed = parse_plugin_toml("example_tool", &raw).expect("valid plugin manifest");
        assert_eq!(parsed.id, "example_tool");
        assert_eq!(parsed.name, "Example Tool");
        assert_eq!(parsed.version, "1.0.0");
        assert_eq!(parsed.category, "tools");
        assert_eq!(parsed.exe, PathBuf::from(r"C:\Program Files\Example\tool.exe"));
        assert_eq!(parsed.args, vec!["--status", "--json"]);
    }

    #[test]
    fn rejects_shells_interpreters_scripts_dlls_urls_and_unc() {
        let forbidden = [
            r"C:\Windows\System32\cmd.exe",
            r"C:\Windows\System32\CMD.EXE",
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            r"C:\Program Files\PowerShell\7\pwsh.exe",
            r"C:\Windows\System32\wscript.exe",
            r"C:\Windows\System32\cscript.exe",
            r"C:\Windows\System32\mshta.exe",
            r"C:\Windows\System32\rundll32.exe",
            r"C:\Windows\System32\regsvr32.exe",
            r"C:\Windows\System32\conhost.exe",
            r"C:\Windows\System32\wsl.exe",
            r"C:\Python313\python.exe",
            r"C:\Python313\pythonw.exe",
            r"C:\Python313\python3.exe",
            r"C:\Program Files\nodejs\node.exe",
            r"C:\Program Files\BuildTools\msbuild.exe",
            r"C:\Program Files\dotnet\dotnet.exe",
            r"C:\Program Files\WindowsApps\wt.exe",
            r"C:\Windows\System32\certutil.exe",
            r"C:\Windows\System32\schtasks.exe",
            r"C:\Windows\explorer.exe",
            r"C:\Program Files\Git\cmd\git.exe",
            r"C:\Windows\System32\bash.exe",
            r"C:\Program Files\Git\usr\bin\sh.exe",
            r"C:\Windows\System32\bitsadmin.exe",
            r"C:\Windows\System32\msiexec.exe",
            r"C:\Program Files\Example\cmd.exe.",
            r"C:\Program Files\Example\run.bat",
            r"C:\Program Files\Example\run.ps1",
            r"C:\Program Files\Example\mod.dll",
            r"\\attacker\share\tool.exe",
            r"//attacker/share/tool.exe",
            r"\\?\C:\Program Files\Example\tool.exe",
            r"https://example.com/tool.exe",
            r"relative\tool.exe",
            r"C:\Program Files\Example\..\tool.exe",
            r"C:\Program Files\Example\tool.exe:ads",
        ];
        for exe in forbidden {
            let raw = sample_manifest("bad_plugin", exe, "");
            assert!(
                parse_plugin_toml("bad_plugin", &raw).is_err(),
                "expected manifest with exe='{exe}' to be rejected"
            );
        }
    }

    #[test]
    fn rejects_disallowed_sections_keys_id_mismatch_and_arg_bounds() {
        // ID mismatch with filename stem
        let mismatch = sample_manifest("other_id", r"C:\Program Files\Example\tool.exe", "");
        assert!(parse_plugin_toml("expected_id", &mismatch).is_err());

        // Unsupported schema
        let bad_schema = sample_manifest("tool", r"C:\Program Files\Example\tool.exe", "")
            .replace("rustwin-plugin/1", "rustwin-plugin/2");
        assert!(parse_plugin_toml("tool", &bad_schema).is_err());

        // Disallowed autorun / hotkey keys or sections
        let with_autorun = format!(
            "{}autorun = true\n",
            sample_manifest("tool", r"C:\Program Files\Example\tool.exe", "")
        );
        assert!(parse_plugin_toml("tool", &with_autorun).is_err());

        let with_hotkeys = format!(
            "{}\n[hotkeys]\nbind = \"Win+Shift+P\"\n",
            sample_manifest("tool", r"C:\Program Files\Example\tool.exe", "")
        );
        assert!(parse_plugin_toml("tool", &with_hotkeys).is_err());

        // Invalid category
        let bad_cat = sample_manifest("tool", r"C:\Program Files\Example\tool.exe", "")
            .replace("category = \"tools\"", "category = \"kernel\"");
        assert!(parse_plugin_toml("tool", &bad_cat).is_err());

        // > 16 args rejected
        let seventeen = (0..17).map(|i| format!("\"--a{i}\"")).collect::<Vec<_>>().join(", ");
        let too_many_args = sample_manifest(
            "tool",
            r"C:\Program Files\Example\tool.exe",
            &format!("args = [{seventeen}]"),
        );
        assert!(parse_plugin_toml("tool", &too_many_args).is_err());

        // Control character in args rejected
        let ctrl_arg = sample_manifest(
            "tool",
            r"C:\Program Files\Example\tool.exe",
            r#"args = ["ok", "bad\nline"]"#,
        );
        assert!(parse_plugin_toml("tool", &ctrl_arg).is_err());
    }

    #[test]
    fn consent_defaults_off_and_resets_automatically_on_toml_tamper() {
        let root = temp_test_root("consent");
        let pdir = root.join("plugins");
        let consent = root.join("data").join(CONSENT_FILENAME);
        let dummy_exe = root.join("example_tool.exe");
        fs::create_dir_all(&pdir).expect("create plugins dir");
        fs::write(&dummy_exe, b"MZ").expect("create dummy exe");

        let toml_path = pdir.join("example_tool.toml");
        let manifest_v1 = sample_manifest(
            "example_tool",
            &dummy_exe.to_string_lossy(),
            r#"args = ["--safe"]"#,
        );
        fs::write(&toml_path, &manifest_v1).expect("write v1 manifest");

        // 1. Default state is OFF (approved == false) and launch verification fails closed.
        let list = load_local_plugins_from(&pdir, &consent).expect("load v1");
        assert_eq!(list.len(), 1);
        let p = &list[0];
        assert!(p.invalid_reason.is_none(), "unexpected invalid: {:?}", p.invalid_reason);
        assert!(!p.approved);
        assert!(verify_plugin_ready_for_launch(&pdir, &consent, p).is_err());

        // 2. Explicit user approval persists SHA-256 consent and enables launch verification.
        set_plugin_approval_at(&pdir, &consent, p, true, false).expect("approve plugin");
        let list2 = load_local_plugins_from(&pdir, &consent).expect("reload approved");
        assert!(list2[0].approved);
        assert!(verify_plugin_ready_for_launch(&pdir, &consent, &list2[0]).is_ok());

        // 3. Modifying the .toml on disk MUST flip approved back to false & block launch!
        let manifest_v2 = sample_manifest(
            "example_tool",
            &dummy_exe.to_string_lossy(),
            r#"args = ["--tampered"]"#,
        );
        fs::write(&toml_path, &manifest_v2).expect("tamper manifest");

        // Old cached approved struct fails live SHA-256 verification!
        assert!(verify_plugin_ready_for_launch(&pdir, &consent, &list2[0]).is_err());

        // Reloaded catalog automatically resets approved to false!
        let list3 = load_local_plugins_from(&pdir, &consent).expect("reload after tamper");
        assert!(!list3[0].approved);
        assert_ne!(list3[0].sha256, list2[0].sha256);

        // 4. Oversized (> 32 KiB) manifest is marked invalid and unapprovable.
        let big_path = pdir.join("oversized.toml");
        fs::write(&big_path, vec![b'#'; MAX_PLUGIN_FILE_BYTES + 16]).expect("write oversized");
        let list4 = load_local_plugins_from(&pdir, &consent).expect("load with oversized");
        let big = list4.iter().find(|x| x.id == "oversized").expect("oversized entry");
        assert!(big.invalid_reason.is_some());
        assert!(!big.approved);
        assert!(set_plugin_approval_at(&pdir, &consent, big, true, false).is_err());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn enforces_max_64_plugin_files_bound() {
        let root = temp_test_root("max64");
        let pdir = root.join("plugins");
        let consent = root.join("data").join(CONSENT_FILENAME);
        fs::create_dir_all(&pdir).expect("create plugins dir");

        for i in 0..70 {
            let id = format!("plug_{i:02}");
            let raw = sample_manifest(&id, r"C:\Program Files\Example\tool.exe", "");
            fs::write(pdir.join(format!("{id}.toml")), raw).expect("write plugin");
        }

        let loaded = load_local_plugins_from(&pdir, &consent).expect("load capped plugins");
        assert_eq!(loaded.len(), MAX_PLUGIN_FILES);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn streaming_sha256_matches_nist_vectors_and_one_shot_hasher() {
        for payload in [
            b"".as_slice(),
            b"abc".as_slice(),
            &[b'A'; 55],
            &[b'B'; 56],
            &[b'C'; 64],
            &[b'D'; 131_077],
        ] {
            let mut st = Sha256Stream::new();
            for piece in payload.chunks(37) {
                st.update(piece);
            }
            assert_eq!(st.finalize_hex(), sha256_hex(payload));
        }
    }

    #[test]
    fn exe_swap_tamper_revokes_consent_and_rejects_legacy_three_column_rows() {
        let root = temp_test_root("exe-pin");
        let pdir = root.join("plugins");
        let consent = root.join("data").join(CONSENT_FILENAME);
        let target_exe = root.join("safe_tool.exe");
        fs::create_dir_all(&pdir).expect("create plugins dir");
        fs::write(&target_exe, b"MZ-original-safe-binary-v1").expect("write v1 exe");

        let toml_path = pdir.join("safe_tool.toml");
        let manifest = sample_manifest("safe_tool", &target_exe.to_string_lossy(), "");
        fs::write(&toml_path, &manifest).expect("write manifest");

        // 1. Load & approve -> pins BOTH toml_sha256 and exe_sha256 in 4-column TSV.
        let list1 = load_local_plugins_from(&pdir, &consent).expect("load v1");
        let p1 = &list1[0];
        assert!(p1.invalid_reason.is_none(), "unexpected invalid: {:?}", p1.invalid_reason);
        assert!(is_valid_sha256_hex(&p1.exe_sha256));
        assert!(!p1.approved);

        set_plugin_approval_at(&pdir, &consent, p1, true, false).expect("approve v1");
        let consent_raw = fs::read_to_string(&consent).expect("read consent tsv");
        assert!(
            consent_raw.contains(&format!("safe_tool\t{}\t{}\t1", p1.sha256, p1.exe_sha256)),
            "expected 4-column dual-pinned consent row, got: {consent_raw}"
        );

        let list2 = load_local_plugins_from(&pdir, &consent).expect("reload approved");
        assert!(list2[0].approved);
        assert!(verify_plugin_ready_for_launch(&pdir, &consent, &list2[0]).is_ok());

        // 2. Swap the target .exe binary on disk WITHOUT modifying the .toml!
        fs::write(&target_exe, b"MZ-swapped-malicious-binary-v2").expect("swap exe");

        // Cached approved LocalPlugin MUST be blocked before spawn!
        assert!(verify_plugin_ready_for_launch(&pdir, &consent, &list2[0]).is_err());

        // Reloaded catalog MUST flip approved back to false and report the new exe_sha256!
        let list3 = load_local_plugins_from(&pdir, &consent).expect("reload after exe swap");
        assert!(!list3[0].approved);
        assert_eq!(list3[0].sha256, list2[0].sha256);
        assert_ne!(list3[0].exe_sha256, list2[0].exe_sha256);

        // 3. Older 3-column consent row (`<id>\t<toml_sha256>\t1`) MUST be treated as unapproved!
        fs::write(&consent, format!("safe_tool\t{}\t1\n", list3[0].sha256))
            .expect("write legacy 3-col consent");
        let list4 = load_local_plugins_from(&pdir, &consent).expect("reload with 3-col row");
        assert!(!list4[0].approved);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn create_example_plugin_generates_valid_unapproved_calc_manifest() {
        let root = temp_test_root("example-calc");
        let pdir = root.join("plugins");
        let consent = root.join("data").join(CONSENT_FILENAME);
        fs::create_dir_all(&pdir).expect("create plugins dir");

        let created = create_example_plugin_in(&pdir).expect("create example_calc.toml");
        assert_eq!(created, pdir.join("example_calc.toml"));
        assert!(created.is_file());

        // Idempotent second call returns the same path without error.
        let again = create_example_plugin_in(&pdir).expect("idempotent example_calc.toml");
        assert_eq!(again, created);

        let loaded = load_local_plugins_from(&pdir, &consent).expect("load example plugin");
        assert_eq!(loaded.len(), 1);
        let p = &loaded[0];
        assert_eq!(p.id, "example_calc");
        assert_eq!(p.name, "Calculator Example");
        assert_eq!(p.exe, PathBuf::from(r"C:\Windows\System32\calc.exe"));
        assert!(p.args.is_empty());
        assert!(!p.approved, "example plugin must be disabled/unapproved by default");
        assert!(
            p.invalid_reason.is_none(),
            "example_calc.toml should validate cleanly against C:\\Windows\\System32\\calc.exe, got: {:?}",
            p.invalid_reason
        );
        assert!(is_valid_sha256_hex(&p.exe_sha256));

        if !crate::nt_basis::is_confirmed_unprivileged() {
            assert!(
                create_example_plugin().is_err(),
                "create_example_plugin must refuse when elevated"
            );
        }

        let _ = fs::remove_dir_all(&root);
    }
}
