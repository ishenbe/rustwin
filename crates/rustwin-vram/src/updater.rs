// SPDX-License-Identifier: Apache-2.0
#![cfg(windows)]

//! Opt-In 1-Click Fast Updater Engine for RustWin OS (`winhttp.dll`, 0 external crates).
//!
//! Security & Compatibility Invariants:
//! - **100% Opt-In:** ZERO background threads and ZERO automatic network calls on init.
//!   Network I/O occurs strictly when the caller invokes [`check_latest_release`] or
//!   [`download_and_verify_update`].
//! - **Win10 19041–19045 & Win11 Compatible:** uses Vista+ WinHTTP APIs only, attempting
//!   `WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY` with automatic fallback to
//!   `WINHTTP_ACCESS_TYPE_DEFAULT_PROXY`, and TLS 1.2+ (`TLS1_2 | TLS1_3` with fallback to
//!   `TLS1_2` on Win10 builds where Schannel TLS 1.3 is disabled).
//! - **Strict Fail-Closed HTTPS Allowlist:** every initial URL and every manually followed
//!   HTTP redirect (max 5 hops, WinHTTP auto-redirects explicitly disabled) is validated by
//!   [`validate_allowed_update_url`] against exact GitHub hosts & repository paths.
//! - **Mandatory FIPS 180-4 SHA-256 Verification:** downloads `SHA256SUMS.txt` (64 KiB cap),
//!   streams the installer (48 MiB cap) into a unique non-reparse `%TEMP%` staging directory
//!   validated by `crate::paths::has_no_reparse_in_chain`, compares expected vs. actual digest
//!   in constant time, and immediately deletes the staged file on any mismatch or error.
//! - **Safe Scope-Aware Launch:** [`launch_verified_installer`] re-validates the staged binary
//!   against NTFS reparse points before launching Medium-IL (`Command::new`) for User scope or
//!   elevated (`ShellExecuteW("runas")`) for Machine scope.

use std::collections::BTreeMap;
use std::ffi::{OsStr, c_void};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicU64, Ordering};

/// Canonical GitHub Releases API endpoint for the latest stable RustWin OS release.
pub const GITHUB_LATEST_RELEASE_URL: &str =
    "https://api.github.com/repos/ishenbe/rustwin/releases/latest";

const USER_AGENT: &str = "RustWin-Updater/2.1 (+https://github.com/ishenbe/rustwin)";
const API_REQUEST_HEADERS: &str =
    "Accept: application/vnd.github+json\r\nX-GitHub-Api-Version: 2022-11-28\r\n";

const MAX_URL_BYTES: usize = 4096;
const MAX_REDIRECT_HOPS: usize = 5;
const MAX_LOCATION_HEADER_BYTES: usize = 16 * 1024;
const MAX_JSON_DEPTH: usize = 32;
const MAX_NOTES_CHARS: usize = 600;

const MAX_RELEASE_JSON_BYTES: u64 = 256 * 1024;
const MAX_CHECKSUMS_BYTES: u64 = 64 * 1024;
const MAX_INSTALLER_BYTES: u64 = 48 * 1024 * 1024;

const RESOLVE_TIMEOUT_MS: i32 = 8_000;
const CONNECT_TIMEOUT_MS: i32 = 8_000;
const SEND_TIMEOUT_MS: i32 = 15_000;
const RECEIVE_TIMEOUT_MS: i32 = 30_000;

const INTERNET_DEFAULT_HTTPS_PORT: u16 = 443;
const WINHTTP_ACCESS_TYPE_DEFAULT_PROXY: u32 = 0;
const WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY: u32 = 4;
const WINHTTP_FLAG_SECURE: u32 = 0x0080_0000;
const WINHTTP_OPTION_DISABLE_FEATURE: u32 = 63;
const WINHTTP_DISABLE_REDIRECTS: u32 = 0x0000_0002;
const WINHTTP_OPTION_SECURE_PROTOCOLS: u32 = 84;
const WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2: u32 = 0x0000_0800;
const WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3: u32 = 0x0000_2000;
const WINHTTP_ADDREQ_FLAG_ADD: u32 = 0x2000_0000;
const WINHTTP_ADDREQ_FLAG_REPLACE: u32 = 0x8000_0000;
const WINHTTP_QUERY_CONTENT_LENGTH: u32 = 5;
const WINHTTP_QUERY_STATUS_CODE: u32 = 19;
const WINHTTP_QUERY_LOCATION: u32 = 33;
const WINHTTP_QUERY_FLAG_NUMBER: u32 = 0x2000_0000;

const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const SW_SHOWNORMAL: i32 = 1;

static STAGE_SEQ: AtomicU64 = AtomicU64::new(1);

#[link(name = "winhttp")]
unsafe extern "system" {
    fn WinHttpOpen(
        psz_agent_w: *const u16,
        dw_access_type: u32,
        psz_proxy_w: *const u16,
        psz_proxy_bypass_w: *const u16,
        dw_flags: u32,
    ) -> *mut c_void;
    fn WinHttpCloseHandle(h_internet: *mut c_void) -> i32;
    fn WinHttpSetTimeouts(
        h_internet: *mut c_void,
        n_resolve_timeout: i32,
        n_connect_timeout: i32,
        n_send_timeout: i32,
        n_receive_timeout: i32,
    ) -> i32;
    fn WinHttpSetOption(
        h_internet: *mut c_void,
        dw_option: u32,
        lp_buffer: *mut c_void,
        dw_buffer_length: u32,
    ) -> i32;
    fn WinHttpConnect(
        h_session: *mut c_void,
        pswz_server_name: *const u16,
        n_server_port: u16,
        dw_reserved: u32,
    ) -> *mut c_void;
    fn WinHttpOpenRequest(
        h_connect: *mut c_void,
        pwsz_verb: *const u16,
        pwsz_object_name: *const u16,
        pwsz_version: *const u16,
        pwsz_referrer: *const u16,
        ppwsz_accept_types: *const *const u16,
        dw_flags: u32,
    ) -> *mut c_void;
    fn WinHttpAddRequestHeaders(
        h_request: *mut c_void,
        lpsz_headers: *const u16,
        dw_headers_length: u32,
        dw_modifiers: u32,
    ) -> i32;
    fn WinHttpSendRequest(
        h_request: *mut c_void,
        lpsz_headers: *const u16,
        dw_headers_length: u32,
        lp_optional: *mut c_void,
        dw_optional_length: u32,
        dw_total_length: u32,
        dw_context: usize,
    ) -> i32;
    fn WinHttpReceiveResponse(h_request: *mut c_void, lp_reserved: *mut c_void) -> i32;
    fn WinHttpQueryHeaders(
        h_request: *mut c_void,
        dw_info_level: u32,
        pwsz_name: *const u16,
        lp_buffer: *mut c_void,
        lpdw_buffer_length: *mut u32,
        lpdw_index: *mut u32,
    ) -> i32;
    fn WinHttpReadData(
        h_request: *mut c_void,
        lp_buffer: *mut c_void,
        dw_number_of_bytes_to_read: u32,
        lpdw_number_of_bytes_read: *mut u32,
    ) -> i32;
}

#[link(name = "shell32")]
unsafe extern "system" {
    fn ShellExecuteW(
        hwnd: isize,
        lp_operation: *const u16,
        lp_file: *const u16,
        lp_parameters: *const u16,
        lp_directory: *const u16,
        n_show_cmd: i32,
    ) -> isize;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetLastError() -> u32;
}

// =========================================================================
// Public Data Types
// =========================================================================

/// Semantic version (`major.minor.patch`) with lexicographical ordering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct SemVer {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
}

impl fmt::Display for SemVer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// Active RustWin OS installation scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateScope {
    User,
    Machine,
}

impl UpdateScope {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Machine => "machine",
        }
    }
}

/// Validated metadata for the latest stable GitHub release.
#[derive(Debug, Clone)]
pub struct ReleaseInfo {
    pub current_version: String,
    pub latest_tag: String,
    pub latest_version: String,
    pub update_available: bool,
    pub html_url: String,
    pub setup_asset_name: String,
    pub setup_asset_url: String,
    pub setup_asset_size: u64,
    pub checksums_asset_url: String,
    pub notes_summary: String,
}

/// Downloaded and FIPS 180-4 SHA-256 verified installer binary staged in a non-reparse `%TEMP%` dir.
#[derive(Debug, Clone)]
pub struct VerifiedUpdateArtifact {
    pub tag: String,
    pub setup_exe: PathBuf,
    pub expected_sha256: String,
    pub actual_sha256: String,
    pub bytes: u64,
}

// =========================================================================
// SemVer & Scope Detection
// =========================================================================

/// Parses `MAJOR.MINOR.PATCH` with optional single leading `v`/`V` and optional `-pre`/`+build` suffix.
pub fn parse_semver(raw: &str) -> Option<SemVer> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    if stripped.is_empty() {
        return None;
    }
    let core = match stripped.find(['-', '+']) {
        Some(idx) => {
            let suffix = &stripped[idx + 1..];
            if suffix.is_empty()
                || !suffix
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+'))
            {
                return None;
            }
            &stripped[..idx]
        }
        None => stripped,
    };
    let mut parts = core.split('.');
    let major_s = parts.next()?;
    let minor_s = parts.next()?;
    let patch_s = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let parse_part = |s: &str| -> Option<u32> {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        s.parse::<u32>().ok()
    };
    Some(SemVer {
        major: parse_part(major_s)?,
        minor: parse_part(minor_s)?,
        patch: parse_part(patch_s)?,
    })
}

fn strip_verbatim_prefix(p: &Path) -> PathBuf {
    let s = p.to_string_lossy();
    if let Some(stripped) = s.strip_prefix(r"\\?\") {
        PathBuf::from(stripped)
    } else {
        p.to_path_buf()
    }
}

fn normalize_path_for_scope(p: &Path) -> PathBuf {
    fs::canonicalize(p)
        .map(|c| strip_verbatim_prefix(&c))
        .unwrap_or_else(|_| strip_verbatim_prefix(p))
}

fn detect_scope_for_paths(
    exe_dir: Option<&Path>,
    install_dir: &Path,
    program_files_roots: &[PathBuf],
) -> UpdateScope {
    for root in program_files_roots {
        if let Some(dir) = exe_dir
            && crate::crash_guard::is_under_trusted_root(dir, root)
        {
            return UpdateScope::Machine;
        }
        if crate::crash_guard::is_under_trusted_root(install_dir, root) {
            return UpdateScope::Machine;
        }
    }
    UpdateScope::User
}

/// Detects whether the current RustWin OS installation is per-user (`%LOCALAPPDATA%\RustWin`)
/// or machine-wide (`%ProgramFiles%\RustWin`).
pub fn detect_current_install_scope() -> UpdateScope {
    let mut roots = Vec::with_capacity(2);
    let primary_pf = crate::crash_guard::known_program_files()
        .or_else(|| std::env::var_os("ProgramFiles").map(PathBuf::from))
        .unwrap_or_else(|| {
            PathBuf::from(format!(
                "{}:\\Program Files",
                crate::paths::system_drive_letter()
            ))
        });
    roots.push(normalize_path_for_scope(&primary_pf));
    if let Some(pf_x86) = std::env::var_os("ProgramFiles(x86)").map(PathBuf::from) {
        roots.push(normalize_path_for_scope(&pf_x86));
    }

    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(normalize_path_for_scope));
    let inst_dir = normalize_path_for_scope(&crate::paths::install_dir());
    detect_scope_for_paths(exe_dir.as_deref(), &inst_dir, &roots)
}

// =========================================================================
// Strict Fail-Closed URL Allowlist
// =========================================================================

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_strict(s: &str) -> Result<Vec<u8>, String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("malformed percent-encoding in URL path".into());
            }
            let hi = hex_nibble(bytes[i + 1])
                .ok_or_else(|| "invalid percent-encoding hex in URL path".to_string())?;
            let lo = hex_nibble(bytes[i + 2])
                .ok_or_else(|| "invalid percent-encoding hex in URL path".to_string())?;
            let decoded = (hi << 4) | lo;
            if decoded < 0x20 || decoded == 0x7F {
                return Err("control character in percent-encoded URL path".into());
            }
            out.push(decoded);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    Ok(out)
}

fn has_ascii_prefix_ignore_case(s: &str, prefix_lower: &str) -> bool {
    s.get(..prefix_lower.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix_lower))
}

/// Strictly validates that `url` is an HTTPS URL targeting an exact allowlisted RustWin GitHub
/// host and repository path, returning `(normalized_host, path_and_query)`.
///
/// Rejects HTTP, userinfo (`@`), non-443 ports, fragments (`#`), control/whitespace/non-ASCII
/// characters, backslashes, path traversal (`..` raw or percent-encoded), and any non-allowlisted
/// host or repository path.
pub fn validate_allowed_update_url(url: &str) -> Result<(String, String), String> {
    if url.is_empty() || url.len() > MAX_URL_BYTES {
        return Err("update URL is empty or exceeds maximum allowed length".into());
    }
    if !url.is_ascii() {
        return Err("update URL must be pure ASCII".into());
    }
    for b in url.bytes() {
        if b <= 0x20 || b == 0x7F || matches!(b, b'#' | b'\\' | b'"' | b'<' | b'>') {
            return Err("update URL contains forbidden control, whitespace, fragment, or unsafe character".into());
        }
    }
    let Some(rest) = url.strip_prefix("https://") else {
        return Err("update URL must use https:// scheme".into());
    };
    let Some(slash_idx) = rest.find('/') else {
        return Err("update URL is missing a path component".into());
    };
    let authority = &rest[..slash_idx];
    let path_and_query = &rest[slash_idx..];

    if authority.is_empty() {
        return Err("update URL has an empty host".into());
    }
    if authority.contains('@') {
        return Err("update URL must not contain user credentials".into());
    }
    if authority.contains('?') || authority.contains('%') {
        return Err("update URL authority contains illegal characters".into());
    }

    let host_raw = if let Some((h, port)) = authority.split_once(':') {
        if port != "443" {
            return Err(format!("update URL uses forbidden non-443 port '{port}'"));
        }
        h
    } else {
        authority
    };

    if host_raw.is_empty()
        || host_raw.ends_with('.')
        || host_raw.starts_with('.')
        || host_raw.contains("..")
        || !host_raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    {
        return Err("update URL contains an invalid hostname".into());
    }

    let host = host_raw.to_ascii_lowercase();

    let (path, query_opt) = match path_and_query.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (path_and_query, None),
    };

    if !path.starts_with('/') || path.starts_with("//") {
        return Err("update URL path must start with a single '/'".into());
    }
    if path.contains("..") {
        return Err("update URL path contains traversal sequence '..'".into());
    }
    for seg in path.split('/') {
        if seg == "." || seg == ".." {
            return Err("update URL path contains dot-segment traversal".into());
        }
    }

    let decoded_path = percent_decode_strict(path)?;
    if decoded_path.windows(2).any(|w| w == b"..")
        || decoded_path.contains(&b'\\')
        || decoded_path.contains(&0)
    {
        return Err("decoded update URL path contains traversal or backslash".into());
    }
    // Reject percent-encoded slash or dot in path to prevent reverse-proxy/server normalization differentials.
    let path_lower = path.to_ascii_lowercase();
    if path_lower.contains("%2e") || path_lower.contains("%2f") || path_lower.contains("%5c") {
        return Err("update URL path contains encoded path separator or dot".into());
    }

    if let Some(q) = query_opt {
        let q_lower = q.to_ascii_lowercase();
        if q_lower.contains("%00") {
            return Err("update URL query contains encoded NUL byte".into());
        }
    }

    let allowed = match host.as_str() {
        "api.github.com" => has_ascii_prefix_ignore_case(path, "/repos/ishenbe/rustwin/"),
        "github.com" => has_ascii_prefix_ignore_case(path, "/ishenbe/rustwin/releases/"),
        "objects.githubusercontent.com" | "release-assets.githubusercontent.com" => path.len() > 1,
        _ => false,
    };

    if !allowed {
        return Err(format!(
            "update URL host/path is not in the strict RustWin allowlist: https://{host}{path}"
        ));
    }

    Ok((host, path_and_query.to_string()))
}

fn resolve_redirect_url(current_host: &str, location: &str) -> Result<String, String> {
    let loc = location.trim();
    if loc.is_empty() {
        return Err("redirect response contained an empty Location header".into());
    }
    if loc.starts_with("https://") {
        Ok(loc.to_string())
    } else if loc.starts_with('/') && !loc.starts_with("//") {
        Ok(format!("https://{current_host}{loc}"))
    } else {
        Err(format!(
            "redirect Location uses unsupported or insecure target: {loc}"
        ))
    }
}

// =========================================================================
// Pure-Rust FIPS 180-4 SHA-256 + Constant-Time Digest Comparison
// =========================================================================

const SHA256_K: [u32; 64] = [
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

struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bytes: u64,
}

impl Sha256 {
    const fn new() -> Self {
        Self {
            state: [
                0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a, 0x510e_527f, 0x9b05_688c,
                0x1f83_d9ab, 0x5be0_cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_bytes: 0,
        }
    }

    fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*chunk);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *state;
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
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(hh);
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_bytes = self.total_bytes.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            if data.len() < need {
                self.buf[self.buf_len..self.buf_len + data.len()].copy_from_slice(data);
                self.buf_len += data.len();
                return;
            }
            self.buf[self.buf_len..64].copy_from_slice(&data[..need]);
            let block = self.buf;
            Self::compress(&mut self.state, &block);
            self.buf_len = 0;
            data = &data[need..];
        }
        let (chunks, rem) = data.as_chunks::<64>();
        for chunk in chunks {
            Self::compress(&mut self.state, chunk);
        }
        if !rem.is_empty() {
            self.buf[..rem.len()].copy_from_slice(rem);
            self.buf_len = rem.len();
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_bytes.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            let block = self.buf;
            Self::compress(&mut self.state, &block);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        Self::compress(&mut self.state, &block);

        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

/// Computes the FIPS 180-4 SHA-256 digest of `data` in pure Rust.
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize()
}

fn encode_hex_lower(digest: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in digest {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

/// Computes the lowercase 64-character hex FIPS 180-4 SHA-256 digest of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    encode_hex_lower(&sha256_bytes(data))
}

fn decode_hex_32(hex: &str) -> Option<[u8; 32]> {
    let b = hex.as_bytes();
    if b.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, pair) in b.as_chunks::<2>().0.iter().enumerate() {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    std::hint::black_box(diff) == 0
}

// =========================================================================
// SHA256SUMS.txt Parser
// =========================================================================

/// Parses a `SHA256SUMS.txt` file (`<64-hex>  [*]<filename>`) for `asset_name`, returning the
/// lowercase 64-character SHA-256 hex digest if an unambiguous valid entry exists.
pub fn parse_sha256sums_for_asset(sums_text: &str, asset_name: &str) -> Option<String> {
    if asset_name.is_empty()
        || asset_name.contains(['/', '\\', '\0'])
        || asset_name.contains("..")
    {
        return None;
    }
    let text = sums_text.strip_prefix('\u{FEFF}').unwrap_or(sums_text);
    let mut matched_hash: Option<String> = None;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some(ws_idx) = line.find([' ', '\t']) else {
            continue;
        };
        let hash_part = &line[..ws_idx];
        if hash_part.len() != 64 || !hash_part.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let rest = line[ws_idx..].trim_start_matches([' ', '\t']);
        let name_part = rest.strip_prefix('*').unwrap_or(rest).trim();
        let name_part = name_part
            .strip_prefix("./")
            .or_else(|| name_part.strip_prefix(r".\"))
            .unwrap_or(name_part);
        if name_part == asset_name {
            let lower = hash_part.to_ascii_lowercase();
            if let Some(prev) = &matched_hash {
                if prev != &lower {
                    // Conflicting duplicate hashes for the same asset: fail closed.
                    return None;
                }
            } else {
                matched_hash = Some(lower);
            }
        }
    }

    matched_hash
}

// =========================================================================
// Zero-Crate RFC 8259 JSON Parser (for GitHub Releases API)
// =========================================================================

#[derive(Debug, Clone)]
enum JsonVal {
    Null,
    Bool(bool),
    Num(f64),
    U64(u64),
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(BTreeMap<String, JsonVal>),
}

impl JsonVal {
    fn as_obj(&self) -> Option<&BTreeMap<String, JsonVal>> {
        match self {
            Self::Obj(m) => Some(m),
            _ => None,
        }
    }

    fn as_arr(&self) -> Option<&[JsonVal]> {
        match self {
            Self::Arr(v) => Some(v),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s),
            _ => None,
        }
    }

    fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    fn as_u64(&self) -> Option<u64> {
        match self {
            Self::U64(n) => Some(*n),
            Self::Num(f) if f.is_finite() && *f >= 0.0 && f.fract() == 0.0 => Some(*f as u64),
            _ => None,
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            bytes: src.as_bytes(),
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
        let val = self.parse_value()?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err("trailing characters after JSON root value".into());
        }
        Ok(val)
    }

    fn parse_value(&mut self) -> Result<JsonVal, String> {
        self.skip_ws();
        if self.depth >= MAX_JSON_DEPTH {
            return Err("JSON nesting depth exceeded limit".into());
        }
        match self.peek() {
            Some(b'{') => self.parse_object(),
            Some(b'[') => self.parse_array(),
            Some(b'"') => self.parse_string().map(JsonVal::Str),
            Some(b't') => self.expect_literal(b"true", JsonVal::Bool(true)),
            Some(b'f') => self.expect_literal(b"false", JsonVal::Bool(false)),
            Some(b'n') => self.expect_literal(b"null", JsonVal::Null),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            Some(b) => Err(format!("unexpected JSON token byte 0x{b:02x}")),
            None => Err("unexpected end of JSON input".into()),
        }
    }

    fn expect_literal(&mut self, lit: &[u8], val: JsonVal) -> Result<JsonVal, String> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err("invalid JSON literal".into())
        }
    }

    fn parse_object(&mut self) -> Result<JsonVal, String> {
        self.pos += 1; // '{'
        self.depth += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonVal::Obj(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err("expected string key in JSON object".into());
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err("expected ':' after JSON object key".into());
            }
            self.pos += 1;
            let val = self.parse_value()?;
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonVal::Obj(map));
                }
                _ => return Err("expected ',' or '}' in JSON object".into()),
            }
        }
    }

    fn parse_array(&mut self) -> Result<JsonVal, String> {
        self.pos += 1; // '['
        self.depth += 1;
        let mut arr = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonVal::Arr(arr));
        }
        loop {
            let val = self.parse_value()?;
            arr.push(val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonVal::Arr(arr));
                }
                _ => return Err("expected ',' or ']' in JSON array".into()),
            }
        }
    }

    fn parse_u16_hex(&mut self) -> Result<u16, String> {
        if self.pos + 4 > self.bytes.len() {
            return Err("truncated \\uXXXX escape in JSON string".into());
        }
        let mut val = 0u16;
        for i in 0..4 {
            let n = hex_nibble(self.bytes[self.pos + i])
                .ok_or_else(|| "invalid hex digit in \\uXXXX escape".to_string())?;
            val = (val << 4) | u16::from(n);
        }
        self.pos += 4;
        Ok(val)
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.pos += 1; // opening '"'
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let esc = self
                        .bytes
                        .get(self.pos)
                        .copied()
                        .ok_or_else(|| "unterminated escape in JSON string".to_string())?;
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
                            let code = self.parse_u16_hex()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                // UTF-16 high surrogate: consume paired low surrogate if present.
                                if self.bytes[self.pos..].starts_with(b"\\u") {
                                    self.pos += 2;
                                    let low = self.parse_u16_hex()?;
                                    if (0xDC00..=0xDFFF).contains(&low) {
                                        let cp = 0x10000
                                            + ((u32::from(code - 0xD800) << 10)
                                                | u32::from(low - 0xDC00));
                                        out.push(char::from_u32(cp).unwrap_or('\u{FFFD}'));
                                    } else {
                                        out.push('\u{FFFD}');
                                    }
                                } else {
                                    out.push('\u{FFFD}');
                                }
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                out.push('\u{FFFD}');
                            } else {
                                out.push(char::from_u32(u32::from(code)).unwrap_or('\u{FFFD}'));
                            }
                        }
                        _ => return Err("unknown JSON escape sequence".into()),
                    }
                }
                0x00..=0x1F => return Err("unescaped control character in JSON string".into()),
                _ => {
                    // Valid UTF-8 because source is &str; decode one UTF-8 char starting at self.pos.
                    let rest = std::str::from_utf8(&self.bytes[self.pos..])
                        .map_err(|_| "invalid UTF-8 slice in JSON string".to_string())?;
                    let ch = rest
                        .chars()
                        .next()
                        .ok_or_else(|| "unexpected EOF in JSON string".to_string())?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err("unterminated JSON string".into())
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
            _ => return Err("invalid JSON number".into()),
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            if !self.peek().is_some_and(|b| b.is_ascii_digit()) {
                return Err("missing fractional digits in JSON number".into());
            }
            while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !self.peek().is_some_and(|b| b.is_ascii_digit()) {
                return Err("missing exponent digits in JSON number".into());
            }
            while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                self.pos += 1;
            }
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "non-UTF-8 JSON number".to_string())?;
        if !is_float
            && !slice.starts_with('-')
            && let Ok(u) = slice.parse::<u64>()
        {
            return Ok(JsonVal::U64(u));
        }
        let f = slice
            .parse::<f64>()
            .map_err(|_| "failed to parse JSON float".to_string())?;
        Ok(JsonVal::Num(f))
    }
}

// =========================================================================
// GitHub Release JSON Parsing
// =========================================================================

fn is_valid_setup_asset_name(name: &str) -> bool {
    if name.is_empty()
        || name.len() > 128
        || name.contains(['/', '\\', '\0', ':'])
        || name.contains("..")
        || name.bytes().any(|b| b < 0x20 || b == 0x7F)
    {
        return false;
    }
    let lower = name.to_ascii_lowercase();
    lower.starts_with("rustwin-setup-") && lower.ends_with(".exe")
}

fn sanitize_notes_summary(raw: &str) -> String {
    let mut cleaned = String::with_capacity(raw.len().min(MAX_NOTES_CHARS + 16));
    let mut consecutive_newlines = 0usize;
    for ch in raw.chars() {
        match ch {
            '\r' => {}
            '\n' => {
                consecutive_newlines += 1;
                if consecutive_newlines <= 2 {
                    cleaned.push('\n');
                }
            }
            '\t' => {
                consecutive_newlines = 0;
                cleaned.push(' ');
            }
            c if (c as u32) < 0x20 || c == '\u{007F}' => {}
            c => {
                consecutive_newlines = 0;
                cleaned.push(c);
            }
        }
    }
    let trimmed = cleaned.trim();
    if trimmed.chars().count() <= MAX_NOTES_CHARS {
        return trimmed.to_string();
    }
    let mut out: String = trimmed.chars().take(MAX_NOTES_CHARS - 3).collect();
    let end = out.trim_end().len();
    out.truncate(end);
    out.push_str("...");
    out
}

/// Parses a GitHub `releases/latest` JSON payload and compares it against `current_version`.
///
/// Fails closed if the release is a draft/prerelease, has an invalid semver tag, lacks a valid
/// `RustWin-Setup-*.exe` or `SHA256SUMS.txt` asset, or references any URL outside the strict
/// RustWin GitHub allowlist.
pub fn parse_github_release_json(json: &str, current_version: &str) -> Result<ReleaseInfo, String> {
    let root = JsonParser::new(json).parse_root()?;
    let obj = root
        .as_obj()
        .ok_or_else(|| "GitHub release JSON root is not an object".to_string())?;

    if obj.get("draft").and_then(JsonVal::as_bool) == Some(true) {
        return Err("latest GitHub release is marked as draft".into());
    }
    if obj.get("prerelease").and_then(JsonVal::as_bool) == Some(true) {
        return Err("latest GitHub release is marked as prerelease".into());
    }

    let latest_tag = obj
        .get("tag_name")
        .and_then(JsonVal::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "GitHub release JSON missing tag_name".to_string())?
        .to_string();

    let latest_sv = parse_semver(&latest_tag)
        .ok_or_else(|| format!("GitHub release tag_name '{latest_tag}' is not valid semver"))?;
    let latest_version = latest_sv.to_string();

    let update_available = parse_semver(current_version).is_some_and(|cur| latest_sv > cur);

    let html_url = obj
        .get("html_url")
        .and_then(JsonVal::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "GitHub release JSON missing html_url".to_string())?
        .to_string();
    validate_allowed_update_url(&html_url)
        .map_err(|e| format!("release html_url rejected by allowlist: {e}"))?;

    let assets = obj
        .get("assets")
        .and_then(JsonVal::as_arr)
        .ok_or_else(|| "GitHub release JSON missing assets array".to_string())?;

    let mut setup_candidate: Option<(String, String, u64, bool)> = None;
    let mut checksums_url: Option<String> = None;

    for item in assets {
        let Some(a) = item.as_obj() else {
            continue;
        };
        let Some(name) = a.get("name").and_then(JsonVal::as_str).map(str::trim) else {
            continue;
        };
        let Some(dl_url) = a
            .get("browser_download_url")
            .and_then(JsonVal::as_str)
            .map(str::trim)
        else {
            continue;
        };

        if name.eq_ignore_ascii_case("SHA256SUMS.txt") {
            validate_allowed_update_url(dl_url)
                .map_err(|e| format!("SHA256SUMS.txt URL rejected by allowlist: {e}"))?;
            checksums_url = Some(dl_url.to_string());
        } else if is_valid_setup_asset_name(name) {
            let size = a
                .get("size")
                .and_then(JsonVal::as_u64)
                .ok_or_else(|| format!("setup asset '{name}' missing integer size"))?;
            if size == 0 || size > MAX_INSTALLER_BYTES {
                return Err(format!(
                    "setup asset '{name}' size ({size} bytes) is outside allowed bounds (1..={MAX_INSTALLER_BYTES})"
                ));
            }
            validate_allowed_update_url(dl_url)
                .map_err(|e| format!("setup asset URL rejected by allowlist: {e}"))?;
            let is_win64 = name.to_ascii_lowercase().contains("win64");
            let replace = match &setup_candidate {
                None => true,
                Some((_, _, _, prev_win64)) => !*prev_win64 && is_win64,
            };
            if replace {
                setup_candidate = Some((name.to_string(), dl_url.to_string(), size, is_win64));
            }
        }
    }

    let (setup_asset_name, setup_asset_url, setup_asset_size, _) = setup_candidate
        .ok_or_else(|| "GitHub release does not contain a RustWin-Setup-*.exe asset".to_string())?;
    let checksums_asset_url = checksums_url
        .ok_or_else(|| "GitHub release does not contain a SHA256SUMS.txt asset".to_string())?;

    let notes_summary = obj
        .get("body")
        .and_then(JsonVal::as_str)
        .map(sanitize_notes_summary)
        .unwrap_or_default();

    Ok(ReleaseInfo {
        current_version: current_version.trim().to_string(),
        latest_tag,
        latest_version,
        update_available,
        html_url,
        setup_asset_name,
        setup_asset_url,
        setup_asset_size,
        checksums_asset_url,
        notes_summary,
    })
}

// =========================================================================
// WinHTTP Transport (Strict HTTPS + Manual Allowlisted Redirects)
// =========================================================================

fn to_wide_nul(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(Some(0)).collect()
}

fn str_to_wide_nul(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

struct WinHttpHandle(*mut c_void);

impl WinHttpHandle {
    fn from_raw(raw: *mut c_void) -> Option<Self> {
        if raw.is_null() {
            None
        } else {
            Some(Self(raw))
        }
    }

    fn as_ptr(&self) -> *mut c_void {
        self.0
    }
}

impl Drop for WinHttpHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: handle was returned by WinHttpOpen / WinHttpConnect / WinHttpOpenRequest.
            unsafe {
                let _ = WinHttpCloseHandle(self.0);
            }
            self.0 = null_mut();
        }
    }
}

fn open_winhttp_session() -> Result<WinHttpHandle, String> {
    let ua = str_to_wide_nul(USER_AGENT);
    // Win10 19041+ & Win11: try AUTOMATIC_PROXY first, fallback to DEFAULT_PROXY.
    let raw = unsafe {
        let h = WinHttpOpen(
            ua.as_ptr(),
            WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
            null(),
            null(),
            0,
        );
        if !h.is_null() {
            h
        } else {
            WinHttpOpen(
                ua.as_ptr(),
                WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                null(),
                null(),
                0,
            )
        }
    };
    let session = WinHttpHandle::from_raw(raw)
        .ok_or_else(|| format!("WinHttpOpen failed (err {})", unsafe { GetLastError() }))?;

    // Strict bounded network timeouts.
    let ok_to = unsafe {
        WinHttpSetTimeouts(
            session.as_ptr(),
            RESOLVE_TIMEOUT_MS,
            CONNECT_TIMEOUT_MS,
            SEND_TIMEOUT_MS,
            RECEIVE_TIMEOUT_MS,
        )
    };
    if ok_to == 0 {
        return Err(format!("WinHttpSetTimeouts failed (err {})", unsafe {
            GetLastError()
        }));
    }

    // Enforce TLS 1.2+ (try TLS 1.2 | TLS 1.3 first; fall back to TLS 1.2 on Win10 builds without TLS 1.3).
    let mut tls_12_13: u32 = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;
    let ok_tls = unsafe {
        WinHttpSetOption(
            session.as_ptr(),
            WINHTTP_OPTION_SECURE_PROTOCOLS,
            (&mut tls_12_13 as *mut u32).cast::<c_void>(),
            size_of::<u32>() as u32,
        )
    };
    if ok_tls == 0 {
        let mut tls_12: u32 = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;
        let ok_tls12 = unsafe {
            WinHttpSetOption(
                session.as_ptr(),
                WINHTTP_OPTION_SECURE_PROTOCOLS,
                (&mut tls_12 as *mut u32).cast::<c_void>(),
                size_of::<u32>() as u32,
            )
        };
        if ok_tls12 == 0 {
            return Err(format!(
                "WinHttpSetOption(SECURE_PROTOCOLS TLS 1.2) failed (err {})",
                unsafe { GetLastError() }
            ));
        }
    }

    Ok(session)
}

fn query_http_status_code(h_req: &WinHttpHandle) -> Result<u32, String> {
    let mut status: u32 = 0;
    let mut len: u32 = size_of::<u32>() as u32;
    let ok = unsafe {
        WinHttpQueryHeaders(
            h_req.as_ptr(),
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            null(),
            (&mut status as *mut u32).cast::<c_void>(),
            &mut len,
            null_mut(),
        )
    };
    if ok == 0 {
        return Err(format!(
            "WinHttpQueryHeaders(STATUS_CODE) failed (err {})",
            unsafe { GetLastError() }
        ));
    }
    Ok(status)
}

fn query_header_string(h_req: &WinHttpHandle, query_level: u32) -> Result<Option<String>, String> {
    let mut byte_len: u32 = 0;
    let first = unsafe {
        WinHttpQueryHeaders(
            h_req.as_ptr(),
            query_level,
            null(),
            null_mut(),
            &mut byte_len,
            null_mut(),
        )
    };
    if first != 0 {
        return Ok(Some(String::new()));
    }
    let err = unsafe { GetLastError() };
    if err != ERROR_INSUFFICIENT_BUFFER {
        return Ok(None);
    }
    if byte_len == 0 || byte_len as usize > MAX_LOCATION_HEADER_BYTES {
        return Err(format!("HTTP header size ({byte_len} bytes) out of bounds"));
    }
    let mut buf = vec![0u16; (byte_len as usize).div_ceil(2) + 1];
    let mut actual_bytes = (buf.len() * 2) as u32;
    let ok = unsafe {
        WinHttpQueryHeaders(
            h_req.as_ptr(),
            query_level,
            null(),
            buf.as_mut_ptr().cast::<c_void>(),
            &mut actual_bytes,
            null_mut(),
        )
    };
    if ok == 0 {
        return Err(format!("WinHttpQueryHeaders failed (err {})", unsafe {
            GetLastError()
        }));
    }
    let units = (actual_bytes as usize) / 2;
    let slice = &buf[..units.min(buf.len())];
    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    String::from_utf16(&slice[..end])
        .map(Some)
        .map_err(|_| "HTTP header contained invalid UTF-16".to_string())
}

fn winhttp_get_stream<F>(
    initial_url: &str,
    max_bytes: u64,
    mut on_chunk: F,
) -> Result<(u64, Option<u64>), String>
where
    F: FnMut(&[u8], u64, Option<u64>) -> Result<(), String>,
{
    let session = open_winhttp_session()?;
    let mut current_url = initial_url.to_string();

    for hop in 0..=MAX_REDIRECT_HOPS {
        let (host, path_and_query) = validate_allowed_update_url(&current_url)?;
        let host_w = str_to_wide_nul(&host);
        let conn_raw = unsafe {
            WinHttpConnect(
                session.as_ptr(),
                host_w.as_ptr(),
                INTERNET_DEFAULT_HTTPS_PORT,
                0,
            )
        };
        let conn = WinHttpHandle::from_raw(conn_raw)
            .ok_or_else(|| format!("WinHttpConnect('{host}') failed (err {})", unsafe { GetLastError() }))?;

        let verb_w = str_to_wide_nul("GET");
        let path_w = str_to_wide_nul(&path_and_query);
        let req_raw = unsafe {
            WinHttpOpenRequest(
                conn.as_ptr(),
                verb_w.as_ptr(),
                path_w.as_ptr(),
                null(),
                null(),
                null(),
                WINHTTP_FLAG_SECURE,
            )
        };
        let req = WinHttpHandle::from_raw(req_raw)
            .ok_or_else(|| format!("WinHttpOpenRequest failed (err {})", unsafe { GetLastError() }))?;

        // Fail-closed: disable automatic WinHTTP redirects so EVERY hop passes our host/path allowlist.
        let mut disable_flags: u32 = WINHTTP_DISABLE_REDIRECTS;
        let ok_no_redir = unsafe {
            WinHttpSetOption(
                req.as_ptr(),
                WINHTTP_OPTION_DISABLE_FEATURE,
                (&mut disable_flags as *mut u32).cast::<c_void>(),
                size_of::<u32>() as u32,
            )
        };
        if ok_no_redir == 0 {
            return Err(format!(
                "WinHttpSetOption(DISABLE_REDIRECTS) failed (err {})",
                unsafe { GetLastError() }
            ));
        }

        if host == "api.github.com" {
            let hdrs = str_to_wide_nul(API_REQUEST_HEADERS);
            let ok_hdr = unsafe {
                WinHttpAddRequestHeaders(
                    req.as_ptr(),
                    hdrs.as_ptr(),
                    u32::MAX,
                    WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE,
                )
            };
            if ok_hdr == 0 {
                return Err(format!(
                    "WinHttpAddRequestHeaders failed (err {})",
                    unsafe { GetLastError() }
                ));
            }
        }

        let ok_send = unsafe {
            WinHttpSendRequest(req.as_ptr(), null(), 0, null_mut(), 0, 0, 0)
        };
        if ok_send == 0 {
            return Err(format!("WinHttpSendRequest failed (err {})", unsafe {
                GetLastError()
            }));
        }

        let ok_recv = unsafe { WinHttpReceiveResponse(req.as_ptr(), null_mut()) };
        if ok_recv == 0 {
            return Err(format!("WinHttpReceiveResponse failed (err {})", unsafe {
                GetLastError()
            }));
        }

        let status = query_http_status_code(&req)?;
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            if hop >= MAX_REDIRECT_HOPS {
                return Err(format!("update download exceeded maximum {MAX_REDIRECT_HOPS} redirects"));
            }
            let loc = query_header_string(&req, WINHTTP_QUERY_LOCATION)?
                .ok_or_else(|| format!("HTTP {status} redirect missing Location header"))?;
            current_url = resolve_redirect_url(&host, &loc)?;
            // Explicitly validate before looping.
            let _ = validate_allowed_update_url(&current_url)?;
            continue;
        }

        if status != 200 {
            return Err(format!("unexpected HTTP status {status} from https://{host}"));
        }

        let content_length = query_header_string(&req, WINHTTP_QUERY_CONTENT_LENGTH)?
            .and_then(|s| s.trim().parse::<u64>().ok());
        if let Some(cl) = content_length
            && cl > max_bytes
        {
            return Err(format!(
                "response Content-Length ({cl} bytes) exceeds hard limit ({max_bytes} bytes)"
            ));
        }

        let mut buf = vec![0u8; 32 * 1024];
        let mut total_read = 0u64;
        loop {
            let mut bytes_read: u32 = 0;
            let ok_read = unsafe {
                WinHttpReadData(
                    req.as_ptr(),
                    buf.as_mut_ptr().cast::<c_void>(),
                    buf.len() as u32,
                    &mut bytes_read,
                )
            };
            if ok_read == 0 {
                return Err(format!("WinHttpReadData failed (err {})", unsafe {
                    GetLastError()
                }));
            }
            if bytes_read == 0 {
                break;
            }
            let n = bytes_read as usize;
            let next_total = total_read
                .checked_add(n as u64)
                .ok_or_else(|| "response byte count overflow".to_string())?;
            if next_total > max_bytes {
                return Err(format!(
                    "response body exceeded hard limit of {max_bytes} bytes"
                ));
            }
            total_read = next_total;
            on_chunk(&buf[..n], total_read, content_length)?;
        }

        if let Some(cl) = content_length
            && total_read != cl
        {
            return Err(format!(
                "truncated HTTP response: expected {cl} bytes from Content-Length, got {total_read} bytes"
            ));
        }

        return Ok((total_read, content_length));
    }

    Err(format!(
        "update download exceeded maximum {MAX_REDIRECT_HOPS} redirects"
    ))
}

fn winhttp_get_bytes(url: &str, max_bytes: u64) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    winhttp_get_stream(url, max_bytes, |chunk, _, content_len| {
        if out.is_empty()
            && let Some(cl) = content_len
        {
            let cap = cl.min(max_bytes).min(256 * 1024) as usize;
            out.reserve(cap);
        }
        out.extend_from_slice(chunk);
        Ok(())
    })?;
    Ok(out)
}

// =========================================================================
// Public Opt-In Update Operations
// =========================================================================

/// Explicitly checks `https://api.github.com/repos/ishenbe/rustwin/releases/latest` over
/// WinHTTP (TLS 1.2+, 256 KiB cap) and parses release metadata against `current_version`.
///
/// Strictly opt-in: performs network I/O only when called.
pub fn check_latest_release(current_version: &str) -> Result<ReleaseInfo, String> {
    let body = winhttp_get_bytes(GITHUB_LATEST_RELEASE_URL, MAX_RELEASE_JSON_BYTES)?;
    let text = String::from_utf8(body)
        .map_err(|_| "GitHub releases API response was not valid UTF-8".to_string())?;
    parse_github_release_json(&text, current_version)
}

fn create_safe_staging_dir() -> Result<PathBuf, String> {
    let temp_root = std::env::temp_dir();
    if !crate::paths::has_no_reparse_in_chain(&temp_root)
        || !crate::paths::is_safe_local_path(&temp_root, true)
    {
        return Err("system %TEMP% directory failed non-reparse safety validation".into());
    }
    let pid = std::process::id();
    for _ in 0..64 {
        let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = temp_root.join(format!("rustwin-update-{pid}-{seq}"));
        if !crate::paths::has_no_reparse_in_chain(&candidate) {
            return Err("update staging path contains a reparse point".into());
        }
        match fs::create_dir(&candidate) {
            Ok(()) => {
                if !crate::paths::has_no_reparse_in_chain(&candidate)
                    || !crate::paths::is_safe_local_path(&candidate, true)
                {
                    let _ = fs::remove_dir(&candidate);
                    return Err("created update staging directory failed reparse validation".into());
                }
                return Ok(candidate);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(format!(
                    "failed to create update staging directory '{}': {e}",
                    candidate.display()
                ));
            }
        }
    }
    Err("could not allocate a unique update staging directory".into())
}

fn cleanup_staging(setup_path: &Path, stage_dir: &Path) {
    let _ = fs::remove_file(setup_path);
    let _ = fs::remove_dir(stage_dir);
}

/// Downloads `SHA256SUMS.txt` and the verified `RustWin-Setup-*.exe` installer from GitHub,
/// validates the FIPS 180-4 SHA-256 digest in constant time, and returns the staged artifact.
///
/// Fails closed and immediately deletes any partially downloaded or mismatched file on error.
pub fn download_and_verify_update<F>(
    info: &ReleaseInfo,
    mut on_progress: F,
) -> Result<VerifiedUpdateArtifact, String>
where
    F: FnMut(u64, u64, &str),
{
    if !is_valid_setup_asset_name(&info.setup_asset_name) {
        return Err(format!(
            "invalid setup asset filename '{}'",
            info.setup_asset_name
        ));
    }
    if info.setup_asset_size > MAX_INSTALLER_BYTES {
        return Err(format!(
            "installer size ({} bytes) exceeds 48 MiB limit",
            info.setup_asset_size
        ));
    }
    let _ = validate_allowed_update_url(&info.checksums_asset_url)?;
    let _ = validate_allowed_update_url(&info.setup_asset_url)?;

    on_progress(0, info.setup_asset_size, "Downloading SHA256SUMS.txt...");
    let sums_bytes = winhttp_get_bytes(&info.checksums_asset_url, MAX_CHECKSUMS_BYTES)?;
    let sums_text = String::from_utf8(sums_bytes)
        .map_err(|_| "SHA256SUMS.txt is not valid UTF-8".to_string())?;
    let expected_sha256 = parse_sha256sums_for_asset(&sums_text, &info.setup_asset_name)
        .ok_or_else(|| {
            format!(
                "SHA256SUMS.txt does not contain an unambiguous SHA-256 entry for '{}'",
                info.setup_asset_name
            )
        })?;
    let expected_digest = decode_hex_32(&expected_sha256)
        .ok_or_else(|| "expected SHA-256 hex digest is invalid".to_string())?;

    let stage_dir = create_safe_staging_dir()?;
    let setup_path = stage_dir.join(&info.setup_asset_name);
    if !crate::paths::has_no_reparse_in_chain(&setup_path) {
        cleanup_staging(&setup_path, &stage_dir);
        return Err("target update file path failed non-reparse check".into());
    }

    let mut file: File = OpenOptions::new()
        .write(true)
        .create_new(true)
        .share_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&setup_path)
        .map_err(|e| {
            cleanup_staging(&setup_path, &stage_dir);
            format!(
                "failed to create staged installer '{}': {e}",
                setup_path.display()
            )
        })?;

    on_progress(0, info.setup_asset_size, "Downloading installer...");
    let mut hasher = Sha256::new();
    let dl_res = winhttp_get_stream(
        &info.setup_asset_url,
        MAX_INSTALLER_BYTES,
        |chunk, done, content_len| {
            file.write_all(chunk)
                .map_err(|e| format!("failed writing staged installer: {e}"))?;
            hasher.update(chunk);
            let total = content_len.unwrap_or(info.setup_asset_size).max(done);
            on_progress(done, total, "Downloading installer...");
            Ok(())
        },
    );

    let downloaded_bytes = match dl_res {
        Ok((n, _)) => n,
        Err(e) => {
            drop(file);
            cleanup_staging(&setup_path, &stage_dir);
            return Err(e);
        }
    };

    if let Err(e) = file.sync_all() {
        drop(file);
        cleanup_staging(&setup_path, &stage_dir);
        return Err(format!("failed to flush staged installer: {e}"));
    }
    drop(file);

    if downloaded_bytes == 0 {
        cleanup_staging(&setup_path, &stage_dir);
        return Err("downloaded installer is empty (0 bytes)".into());
    }

    on_progress(downloaded_bytes, downloaded_bytes, "Verifying SHA-256...");
    let actual_digest = hasher.finalize();
    let actual_sha256 = encode_hex_lower(&actual_digest);

    if !ct_eq_32(&expected_digest, &actual_digest) {
        cleanup_staging(&setup_path, &stage_dir);
        return Err(format!(
            "SHA-256 verification failed for '{}': expected {expected_sha256}, got {actual_sha256}",
            info.setup_asset_name
        ));
    }

    if !crate::paths::has_no_reparse_in_chain(&setup_path)
        || !crate::paths::is_safe_local_path(&setup_path, false)
    {
        cleanup_staging(&setup_path, &stage_dir);
        return Err("staged installer failed post-download non-reparse validation".into());
    }

    on_progress(downloaded_bytes, downloaded_bytes, "Verified");

    Ok(VerifiedUpdateArtifact {
        tag: info.latest_tag.clone(),
        setup_exe: setup_path,
        expected_sha256,
        actual_sha256,
        bytes: downloaded_bytes,
    })
}

fn validate_installer_for_launch(setup_exe: &Path) -> Result<(), String> {
    if !crate::paths::has_no_reparse_in_chain(setup_exe)
        || !crate::paths::is_safe_local_path(setup_exe, false)
    {
        return Err(format!(
            "refusing to launch installer '{}': failed local non-reparse path validation",
            setup_exe.display()
        ));
    }
    let Some(name) = setup_exe.file_name().and_then(|n| n.to_str()) else {
        return Err("installer path has no valid UTF-8 filename".into());
    };
    if !name.to_ascii_lowercase().ends_with(".exe")
        || name.bytes().any(|b| b < 0x20 || b == 0x7F)
    {
        return Err(format!("installer filename '{name}' is not a valid .exe"));
    }
    // Verify PE "MZ" header before invoking the OS loader (never follow reparse points).
    let mut magic = [0u8; 2];
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(setup_exe)
        .map_err(|e| format!("cannot read verified installer '{}': {e}", setup_exe.display()))?;
    std::io::Read::read_exact(&mut f, &mut magic)
        .map_err(|e| format!("installer '{}' is truncated: {e}", setup_exe.display()))?;
    if &magic != b"MZ" {
        return Err(format!(
            "installer '{}' is not a valid Windows PE executable",
            setup_exe.display()
        ));
    }
    Ok(())
}

/// Launches a SHA-256 verified RustWin Setup executable for in-place upgrade.
///
/// - `UpdateScope::User`: spawns directly at Medium-IL via `Command::new` (zero UAC prompt).
/// - `UpdateScope::Machine`: requests elevation via `ShellExecuteW("runas")` for `%ProgramFiles%`.
/// - `one_click == true`: passes `--install --scope <user|machine>` (updates binaries and relaunches
///   `rustwind` & `rustwin-hub` cleanly in Medium-IL).
/// - `one_click == false`: passes `--scope <user|machine>` to open the visual Setup Wizard.
pub fn launch_verified_installer(
    setup_exe: &Path,
    scope: UpdateScope,
    one_click: bool,
) -> Result<(), String> {
    validate_installer_for_launch(setup_exe)?;

    let scope_str = scope.as_str();
    match scope {
        UpdateScope::User => {
            let mut cmd = Command::new(setup_exe);
            if one_click {
                cmd.args(["--install", "--scope", scope_str]);
            } else {
                cmd.args(["--scope", scope_str]);
            }
            if let Some(parent) = setup_exe.parent() {
                cmd.current_dir(parent);
            }
            cmd.spawn().map_err(|e| {
                format!(
                    "failed to launch user-scope installer '{}': {e}",
                    setup_exe.display()
                )
            })?;
            Ok(())
        }
        UpdateScope::Machine => {
            let verb_w = str_to_wide_nul("runas");
            let file_w = to_wide_nul(setup_exe.as_os_str());
            let params = if one_click {
                format!("--install --scope {scope_str}")
            } else {
                format!("--scope {scope_str}")
            };
            let params_w = str_to_wide_nul(&params);
            let dir_w = setup_exe.parent().map(|p| to_wide_nul(p.as_os_str()));
            let dir_ptr = dir_w.as_ref().map_or(null(), |v| v.as_ptr());

            let rc = unsafe {
                ShellExecuteW(
                    0,
                    verb_w.as_ptr(),
                    file_w.as_ptr(),
                    params_w.as_ptr(),
                    dir_ptr,
                    SW_SHOWNORMAL,
                )
            };
            if rc <= 32 {
                return Err(format!(
                    "ShellExecuteW(runas) failed for '{}' (code {rc})",
                    setup_exe.display()
                ));
            }
            Ok(())
        }
    }
}

// =========================================================================
// Unit Tests
// =========================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_parsing_and_ordering() {
        let v210 = parse_semver("2.1.0").expect("2.1.0");
        let v210_v = parse_semver("v2.1.0").expect("v2.1.0");
        let v210_upper = parse_semver("V2.1.0").expect("V2.1.0");
        let v211 = parse_semver("2.1.1").expect("2.1.1");
        let v220 = parse_semver("v2.2.0-rc1").expect("v2.2.0-rc1");
        let v300 = parse_semver("3.0.0+build.42").expect("3.0.0+build.42");

        assert_eq!(v210, v210_v);
        assert_eq!(v210, v210_upper);
        assert_eq!(v210.to_string(), "2.1.0");
        assert!(v210 < v211);
        assert!(v211 < v220);
        assert!(v220 < v300);

        for bogus in [
            "",
            "v",
            "vv2.1.0",
            "2.1",
            "2.1.0.4",
            "2.1.x",
            "-1.0.0",
            "+1.0.0",
            "2.1.0-",
            "2.1.0 beta",
            "latest",
        ] {
            assert!(
                parse_semver(bogus).is_none(),
                "expected parse_semver({bogus:?}) to be None"
            );
        }
    }

    #[test]
    fn allowlist_accepts_valid_and_rejects_malicious_urls() {
        let valid = [
            (
                "https://api.github.com/repos/ishenbe/rustwin/releases/latest",
                "api.github.com",
                "/repos/ishenbe/rustwin/releases/latest",
            ),
            (
                "https://api.github.com:443/repos/ishenbe/rustwin/releases/latest",
                "api.github.com",
                "/repos/ishenbe/rustwin/releases/latest",
            ),
            (
                "https://github.com/ishenbe/rustwin/releases/tag/v2.1.0",
                "github.com",
                "/ishenbe/rustwin/releases/tag/v2.1.0",
            ),
            (
                "https://github.com/ishenbe/rustwin/releases/download/v2.1.0/RustWin-Setup-v2.1.0-win64.exe",
                "github.com",
                "/ishenbe/rustwin/releases/download/v2.1.0/RustWin-Setup-v2.1.0-win64.exe",
            ),
            (
                "https://objects.githubusercontent.com/github-production-release-asset-2e65be/123/456?X-Amz-Signature=abc%3D",
                "objects.githubusercontent.com",
                "/github-production-release-asset-2e65be/123/456?X-Amz-Signature=abc%3D",
            ),
            (
                "https://release-assets.githubusercontent.com/github-production-release-asset-2e65be/789/012?sig=xyz",
                "release-assets.githubusercontent.com",
                "/github-production-release-asset-2e65be/789/012?sig=xyz",
            ),
        ];
        for (url, exp_host, exp_pq) in valid {
            let (h, pq) = validate_allowed_update_url(url)
                .unwrap_or_else(|e| panic!("expected valid URL {url}, got err: {e}"));
            assert_eq!(h, exp_host);
            assert_eq!(pq, exp_pq);
        }

        let rejected = [
            "http://api.github.com/repos/ishenbe/rustwin/releases/latest",
            "http://github.com/ishenbe/rustwin/releases/download/v2.1.0/RustWin-Setup-v2.1.0-win64.exe",
            "https://evil.com/repos/ishenbe/rustwin/releases/latest",
            "https://github.com.evil.com/ishenbe/rustwin/releases/tag/v2.1.0",
            "https://api.github.com.evil.com/repos/ishenbe/rustwin/releases/latest",
            "https://user@github.com/ishenbe/rustwin/releases/tag/v2.1.0",
            "https://user:pass@api.github.com/repos/ishenbe/rustwin/releases/latest",
            "https://api.github.com:8443/repos/ishenbe/rustwin/releases/latest",
            "https://api.github.com:80/repos/ishenbe/rustwin/releases/latest",
            "https://api.github.com:0443/repos/ishenbe/rustwin/releases/latest",
            "https://api.github.com/repos/ishenbe/rustwin/../other/releases/latest",
            "https://api.github.com/repos/ishenbe/rustwin/%2e%2e/other/releases/latest",
            "https://github.com/ishenbe/rustwin/releases/download/v2.1.0/../../evil.exe",
            "https://api.github.com/repos/other/rustwin/releases/latest",
            "https://api.github.com/repos/ishenbe/rustwin-fake/releases/latest",
            "https://github.com/ishenbe/rustwin/archive/refs/heads/main.zip",
            "https://github.com/ishenbe/rustwin/releases/tag/v2.1.0#frag",
            "https://github.com/ishenbe/rustwin/releases/tag/v2.1.0\r\nX-Injected: 1",
            "https://github.com\\@evil.com/ishenbe/rustwin/releases/tag/v2.1.0",
            "https://objects.githubusercontent.com/",
            "https://objects.githubusercontent.com",
            "https://github.com//ishenbe/rustwin/releases/tag/v2.1.0",
        ];
        for url in rejected {
            assert!(
                validate_allowed_update_url(url).is_err(),
                "expected malicious URL to be rejected: {url}"
            );
        }
    }

    #[test]
    fn parse_realistic_github_release_json() {
        let payload = r####"{
          "url": "https://api.github.com/repos/ishenbe/rustwin/releases/123456",
          "html_url": "https://github.com/ishenbe/rustwin/releases/tag/v2.1.1",
          "tag_name": "v2.1.1",
          "name": "RustWin OS v2.1.1",
          "draft": false,
          "prerelease": false,
          "author": { "login": "ishenbe", "id": 1 },
          "body": "### Highlights\r\n- Fast \"1-click\" updater \uD83D\uDE80\r\n- Zero external crates\r\n\r\n\r\n- Win10 & Win11 ready",
          "assets": [
            {
              "name": "RustWin-Portable-v2.1.1-win64.zip",
              "size": 9000000,
              "uploader": { "name": "RustWin-Setup-fake.exe" },
              "browser_download_url": "https://github.com/ishenbe/rustwin/releases/download/v2.1.1/RustWin-Portable-v2.1.1-win64.zip"
            },
            {
              "name": "RustWin-Setup-v2.1.1-win64.exe",
              "size": 8450123,
              "browser_download_url": "https://github.com/ishenbe/rustwin/releases/download/v2.1.1/RustWin-Setup-v2.1.1-win64.exe"
            },
            {
              "name": "SHA256SUMS.txt",
              "size": 256,
              "browser_download_url": "https://github.com/ishenbe/rustwin/releases/download/v2.1.1/SHA256SUMS.txt"
            }
          ]
        }"####;

        let info = parse_github_release_json(payload, "2.1.0").expect("valid release JSON");
        assert_eq!(info.current_version, "2.1.0");
        assert_eq!(info.latest_tag, "v2.1.1");
        assert_eq!(info.latest_version, "2.1.1");
        assert!(info.update_available);
        assert_eq!(
            info.html_url,
            "https://github.com/ishenbe/rustwin/releases/tag/v2.1.1"
        );
        assert_eq!(info.setup_asset_name, "RustWin-Setup-v2.1.1-win64.exe");
        assert_eq!(info.setup_asset_size, 8_450_123);
        assert_eq!(
            info.setup_asset_url,
            "https://github.com/ishenbe/rustwin/releases/download/v2.1.1/RustWin-Setup-v2.1.1-win64.exe"
        );
        assert_eq!(
            info.checksums_asset_url,
            "https://github.com/ishenbe/rustwin/releases/download/v2.1.1/SHA256SUMS.txt"
        );
        assert!(info.notes_summary.contains("\"1-click\""));
        assert!(info.notes_summary.contains('\u{1F680}'));
        assert!(!info.notes_summary.contains('\r'));

        let up_to_date = parse_github_release_json(payload, "2.1.1").expect("same version");
        assert!(!up_to_date.update_available);

        let newer_local = parse_github_release_json(payload, "2.2.0").expect("newer local");
        assert!(!newer_local.update_available);
    }

    #[test]
    fn parse_github_release_json_fails_closed_on_unsafe_payloads() {
        let make = |draft: bool, pre: bool, url: &str, size: u64, with_sums: bool| {
            let sums_asset = if with_sums {
                r#",{"name":"SHA256SUMS.txt","size":128,"browser_download_url":"https://github.com/ishenbe/rustwin/releases/download/v2.1.1/SHA256SUMS.txt"}"#
            } else {
                ""
            };
            format!(
                r#"{{"tag_name":"v2.1.1","html_url":"https://github.com/ishenbe/rustwin/releases/tag/v2.1.1","draft":{draft},"prerelease":{pre},"assets":[{{"name":"RustWin-Setup-v2.1.1-win64.exe","size":{size},"browser_download_url":"{url}"}}{sums_asset}]}}"#
            )
        };

        let ok_url =
            "https://github.com/ishenbe/rustwin/releases/download/v2.1.1/RustWin-Setup-v2.1.1-win64.exe";
        assert!(parse_github_release_json(&make(true, false, ok_url, 1024, true), "2.1.0").is_err());
        assert!(parse_github_release_json(&make(false, true, ok_url, 1024, true), "2.1.0").is_err());
        assert!(parse_github_release_json(&make(false, false, ok_url, 1024, false), "2.1.0").is_err());
        assert!(parse_github_release_json(&make(false, false, ok_url, MAX_INSTALLER_BYTES + 1, true), "2.1.0").is_err());
        assert!(parse_github_release_json(&make(false, false, "https://evil.com/RustWin-Setup-v2.1.1-win64.exe", 1024, true), "2.1.0").is_err());
    }

    #[test]
    fn redirect_resolution_and_notes_truncation() {
        assert_eq!(
            resolve_redirect_url("github.com", "/ishenbe/rustwin/releases/tag/v2.1.0").unwrap(),
            "https://github.com/ishenbe/rustwin/releases/tag/v2.1.0"
        );
        assert!(resolve_redirect_url("github.com", "http://evil.com/x").is_err());
        assert!(resolve_redirect_url("github.com", "//evil.com/x").is_err());
        assert!(resolve_redirect_url("github.com", "relative/path").is_err());

        let long_ru = "Обновление ядра 🚀 ".repeat(60);
        let summary = sanitize_notes_summary(&long_ru);
        assert!(summary.ends_with("..."));
        assert!(summary.chars().count() <= MAX_NOTES_CHARS);
    }

    #[test]
    fn validate_installer_rejects_non_pe_and_relative_paths() {
        assert!(validate_installer_for_launch(Path::new("RustWin-Setup.exe")).is_err());
        let dir = create_safe_staging_dir().expect("staging dir");
        let bad_txt = dir.join("not_an_exe.txt");
        let bad_pe = dir.join("fake-setup.exe");
        fs::write(&bad_txt, b"MZfake").expect("write txt");
        fs::write(&bad_pe, b"NOT_A_PE").expect("write fake exe");
        assert!(validate_installer_for_launch(&bad_txt).is_err());
        assert!(validate_installer_for_launch(&bad_pe).is_err());
        let _ = fs::remove_file(&bad_txt);
        let _ = fs::remove_file(&bad_pe);
        let _ = fs::remove_dir(&dir);
    }

    #[test]
    fn parse_sha256sums_formats_and_rejects_malformed() {
        let h1 = "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855";
        let h2 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

        let lf = format!("{h1}  RustWin-Setup-v2.1.0-win64.exe\n{h2} *other.zip\n");
        assert_eq!(
            parse_sha256sums_for_asset(&lf, "RustWin-Setup-v2.1.0-win64.exe").as_deref(),
            Some("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        );

        let crlf_star = format!("\u{FEFF}{h2} *RustWin-Setup-v2.1.1-win64.exe\r\n");
        assert_eq!(
            parse_sha256sums_for_asset(&crlf_star, "RustWin-Setup-v2.1.1-win64.exe").as_deref(),
            Some(h2)
        );

        let single_space = format!("{h2} RustWin-Setup-v2.1.1-win64.exe\n");
        assert_eq!(
            parse_sha256sums_for_asset(&single_space, "RustWin-Setup-v2.1.1-win64.exe").as_deref(),
            Some(h2)
        );

        // Short / non-hex / conflicting duplicate hashes must be rejected.
        assert!(parse_sha256sums_for_asset("deadbeef  RustWin-Setup-v2.1.0-win64.exe\n", "RustWin-Setup-v2.1.0-win64.exe").is_none());
        let non_hex = format!("{}g  RustWin-Setup-v2.1.0-win64.exe\n", "a".repeat(63));
        assert!(parse_sha256sums_for_asset(&non_hex, "RustWin-Setup-v2.1.0-win64.exe").is_none());
        let conflicting = format!(
            "{h1}  RustWin-Setup-v2.1.0-win64.exe\n{h2}  RustWin-Setup-v2.1.0-win64.exe\n"
        );
        assert!(parse_sha256sums_for_asset(&conflicting, "RustWin-Setup-v2.1.0-win64.exe").is_none());
    }

    #[test]
    fn sha256_nist_fips_180_4_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // 56-byte & 64-byte block boundary vectors.
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        let sixty_four = [b'a'; 64];
        assert_eq!(
            sha256_hex(&sixty_four),
            "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb"
        );
        // Verify streaming matches one-shot across odd chunk boundaries.
        let mut streaming = Sha256::new();
        streaming.update(&sixty_four[..13]);
        streaming.update(&sixty_four[13..57]);
        streaming.update(&sixty_four[57..]);
        assert!(ct_eq_32(&streaming.finalize(), &sha256_bytes(&sixty_four)));
        assert!(!ct_eq_32(&sha256_bytes(b"abc"), &sha256_bytes(b"abd")));
    }

    #[test]
    fn detect_scope_distinguishes_user_and_machine() {
        let pf = vec![PathBuf::from(r"C:\Program Files")];
        assert_eq!(
            detect_scope_for_paths(
                Some(Path::new(r"C:\Program Files\RustWin")),
                Path::new(r"C:\Users\Alice\AppData\Local\RustWin"),
                &pf
            ),
            UpdateScope::Machine
        );
        assert_eq!(
            detect_scope_for_paths(
                Some(Path::new(r"C:\Users\Alice\AppData\Local\RustWin")),
                Path::new(r"C:\Users\Alice\AppData\Local\RustWin"),
                &pf
            ),
            UpdateScope::User
        );
    }

    #[test]
    #[ignore = "live read-only network smoke test against api.github.com; run with -- --ignored"]
    fn live_github_release_check_smoke() {
        let info = check_latest_release("2.0.0")
            .expect("live GitHub releases/latest check over WinHTTP should succeed");
        assert!(
            info.update_available,
            "expected update_available=true when current=2.0.0, latest={}",
            info.latest_version
        );
        assert!(
            parse_semver(&info.latest_tag).is_some_and(|v| v >= SemVer {
                major: 2,
                minor: 1,
                patch: 0
            }),
            "expected latest_tag >= v2.1.0, got {}",
            info.latest_tag
        );
        assert!(
            info.setup_asset_name.starts_with("RustWin-Setup-")
                && info.setup_asset_name.ends_with(".exe"),
            "unexpected setup asset name: {}",
            info.setup_asset_name
        );
        assert!(info.setup_asset_size > 0 && info.setup_asset_size <= MAX_INSTALLER_BYTES);
        assert!(!info.checksums_asset_url.is_empty());
        assert!(validate_allowed_update_url(&info.setup_asset_url).is_ok());
        assert!(validate_allowed_update_url(&info.checksums_asset_url).is_ok());
        // Verify SHA256SUMS.txt itself is downloadable across GitHub -> objects/release-assets redirect
        // and parses cleanly for the live setup asset (read-only, never executes anything!).
        let sums = winhttp_get_bytes(&info.checksums_asset_url, MAX_CHECKSUMS_BYTES)
            .expect("live SHA256SUMS.txt download via validated redirect should succeed");
        let sums_str = String::from_utf8(sums).expect("SHA256SUMS.txt UTF-8");
        let expected_hash = parse_sha256sums_for_asset(&sums_str, &info.setup_asset_name)
            .expect("live SHA256SUMS.txt must contain setup asset hash");
        assert_eq!(expected_hash.len(), 64);
        println!(
            "LIVE_SMOKE_OK tag={} version={} update_available={} asset={} size={} sums_url={} sha256={}",
            info.latest_tag,
            info.latest_version,
            info.update_available,
            info.setup_asset_name,
            info.setup_asset_size,
            info.checksums_asset_url,
            expected_hash
        );
    }
}
