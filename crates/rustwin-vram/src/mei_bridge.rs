//! Zero-dependency loopback bridge from RustWin (`:8777` / `rustwind`) to Mei Core (`127.0.0.1:28770`).
//!
//! Strictly pure `std` (`std::net::TcpStream`), loopback-only (`127.0.0.1`), short timeouts so an
//! offline Mei Core never stalls RustWin Control Center or the `rustwind` governor loop.
//! Preserves Mei Core's per-boot `X-Mei-Local-Token` CSRF barrier by lazily parsing
//! `<meta name="mei-local-token" content="...">` from `GET /` with automatic single-retry refresh on 403.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::json_escape;

/// Canonical Mei Core local-only Win32 Named Pipe (`< 1 ms` zero-HTTP IPC).
pub const MEI_PIPE_NAME: &str = r"\\.\pipe\mei-core";
/// Canonical Mei Core loopback HTTP fallback port (`127.0.0.1:28770`).
pub const MEI_CORE_PORT: u16 = 28770;
/// Canonical AI Universe (`hub-rs`) loopback HTTP port.
pub const AI_UNIVERSE_PORT: u16 = 8780;
/// Canonical RustWin Control Center loopback HTTP port.
pub const RUSTWIN_HUD_PORT: u16 = 8777;
const PROBE_TIMEOUT: Duration = Duration::from_millis(85);
const CONNECT_TIMEOUT: Duration = Duration::from_millis(220);
const FAST_READ_TIMEOUT: Duration = Duration::from_millis(850);
const CHAT_READ_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_RESPONSE_BYTES: usize = 256 * 1024;
const MAX_CHAT_PROMPT_BYTES: usize = 4096;
const AUTO_YIELD_COOLDOWN: Duration = Duration::from_secs(45);
const AUTO_RESTORE_CALM_DWELL: Duration = Duration::from_secs(20);
const AUTO_RESTORE_HYSTERESIS_PCT: u32 = 15;

static CACHED_TOKEN: OnceLock<Mutex<String>> = OnceLock::new();

fn token_cache() -> &'static Mutex<String> {
    CACHED_TOKEN.get_or_init(|| Mutex::new(String::new()))
}

/// Fast `< 1 ms` check whether Mei Core's Win32 Named Pipe (`\\.\pipe\mei-core`) is active.
pub fn is_mei_pipe_online() -> bool {
    crate::ipc::is_pipe_available(MEI_PIPE_NAME, 15)
}

/// Fast non-intrusive liveness probe against Mei Core (Named Pipe first, HTTP `:28770` fallback).
pub fn is_mei_online() -> bool {
    is_mei_pipe_online() || is_port_open(MEI_CORE_PORT, PROBE_TIMEOUT)
}

/// Fast non-intrusive TCP liveness probe against any loopback port (`127.0.0.1:<port>`, <= 85 ms).
pub fn is_port_listening(port: u16) -> bool {
    is_port_open(port, PROBE_TIMEOUT)
}

fn is_port_open(port: u16, timeout: Duration) -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    TcpStream::connect_timeout(&addr, timeout).is_ok()
}

/// Fetches Mei Core ecosystem status over Named Pipe `\\.\pipe\mei-core` FIRST (`< 1 ms`, 0 HTTP),
/// falling back to `GET http://127.0.0.1:28770/api/ecosystem/status` only when the pipe is absent.
pub fn fetch_status_json() -> String {
    if let Ok(resp) = crate::ipc::send_request_to(MEI_PIPE_NAME, r#"{"op":"ecosystem.status"}"#, 120) {
        let trimmed = resp.trim();
        if trimmed.starts_with('{') && trimmed.contains("\"online\":true") {
            return trimmed.to_string();
        }
    }
    fetch_status_json_on(MEI_CORE_PORT)
}

pub fn fetch_status_json_on(port: u16) -> String {
    match http_request(port, "GET", "/api/ecosystem/status", None, &[], FAST_READ_TIMEOUT) {
        Ok((200, body)) => {
            let trimmed = body.trim();
            if trimmed.starts_with('{') && trimmed.ends_with('}') {
                format!("{{\"online\":true,\"port\":{port},\"ecosystem\":{trimmed}}}")
            } else {
                format!(
                    "{{\"online\":false,\"port\":{port},\"error\":\"invalid mei status payload\",\"ecosystem\":{{\"tier\":\"offline\",\"lite_zero_vram\":false,\"binding_level\":\"observer\",\"active_project_id\":\"\"}}}}"
                )
            }
        }
        Ok((code, _)) => format!(
            "{{\"online\":false,\"port\":{port},\"http_status\":{code},\"ecosystem\":{{\"tier\":\"offline\",\"lite_zero_vram\":false,\"binding_level\":\"observer\",\"active_project_id\":\"\"}}}}"
        ),
        Err(_) => format!(
            "{{\"online\":false,\"port\":{port},\"ecosystem\":{{\"tier\":\"offline\",\"lite_zero_vram\":false,\"binding_level\":\"observer\",\"active_project_id\":\"\"}}}}"
        ),
    }
}

/// Switches Mei Core's ecosystem tier live over `\\.\pipe\mei-core` FIRST (zero HTTP / zero CSRF),
/// falling back to `POST http://127.0.0.1:28770/api/ecosystem/tier` ONLY when the pipe is offline.
pub fn set_tier(tier: &str, lite_zero_vram: bool, apply_now: bool) -> Result<String, String> {
    let norm = tier.trim().to_ascii_lowercase();
    if !matches!(norm.as_str(), "mei_lite" | "mei_full" | "auto") {
        return Err(format!("invalid tier '{norm}' (expected mei_lite, mei_full, or auto)"));
    }
    let pipe_req = format!(
        "{{\"op\":\"ecosystem.tier\",\"tier\":\"{norm}\",\"lite_zero_vram\":{lite_zero_vram},\"apply_now\":{apply_now}}}"
    );
    match crate::ipc::send_request_to_checked(MEI_PIPE_NAME, &pipe_req, 80, 5000) {
        Ok(resp) => {
            let trimmed = resp.trim();
            if trimmed.starts_with('{') && trimmed.contains("\"ok\":true") {
                return Ok(trimmed.to_string());
            }
            return Err(format!("Mei Core pipe error: {trimmed}"));
        }
        Err(crate::ipc::PipeClientError::AfterWrite(e)) => return Err(e),
        Err(crate::ipc::PipeClientError::Offline(_)) => {}
    }
    set_tier_on(MEI_CORE_PORT, &norm, lite_zero_vram, apply_now)
}

pub fn set_tier_on(
    port: u16,
    tier: &str,
    lite_zero_vram: bool,
    apply_now: bool,
) -> Result<String, String> {
    let norm = tier.trim().to_ascii_lowercase();
    if !matches!(norm.as_str(), "mei_lite" | "mei_full" | "auto") {
        return Err(format!("invalid tier '{norm}' (expected mei_lite, mei_full, or auto)"));
    }
    let body = format!(
        "{{\"tier\":\"{norm}\",\"lite_zero_vram\":{lite_zero_vram},\"apply_now\":{apply_now}}}"
    );
    post_authed(port, "/api/ecosystem/tier", &body, FAST_READ_TIMEOUT)
}

/// Sends a quick prompt to Mei Core over `\\.\pipe\mei-core` FIRST (`speak: false`),
/// falling back to `POST http://127.0.0.1:28770/api/chat` ONLY when the pipe is offline.
pub fn chat(text: &str) -> Result<String, String> {
    let clean = text.trim();
    if clean.is_empty() {
        return Err("empty prompt".into());
    }
    if clean.len() > MAX_CHAT_PROMPT_BYTES {
        return Err("prompt exceeds 4096 bytes".into());
    }
    let pipe_req = format!("{{\"op\":\"chat\",\"text\":\"{}\",\"speak\":false}}", json_escape(clean));
    match crate::ipc::send_request_to_checked(MEI_PIPE_NAME, &pipe_req, 80, 30_000) {
        Ok(resp) => {
            let trimmed = resp.trim();
            if trimmed.starts_with('{') {
                return Ok(trimmed.to_string());
            }
            return Err("invalid response from Mei Core pipe".into());
        }
        Err(crate::ipc::PipeClientError::AfterWrite(e)) => return Err(e),
        Err(crate::ipc::PipeClientError::Offline(_)) => {}
    }
    chat_on(MEI_CORE_PORT, clean)
}

pub fn chat_on(port: u16, text: &str) -> Result<String, String> {
    let clean = text.trim();
    if clean.is_empty() {
        return Err("empty prompt".into());
    }
    if clean.len() > MAX_CHAT_PROMPT_BYTES {
        return Err("prompt exceeds 4096 bytes".into());
    }
    let body = format!("{{\"text\":\"{}\",\"speak\":false}}", json_escape(clean));
    post_authed(port, "/api/chat", &body, CHAT_READ_TIMEOUT)
}

/// Best-effort VRAM / GPU-owner yield trigger for `rustwind` (Named Pipe first, HTTP fallback).
pub fn auto_yield_to_mei_lite() -> Result<bool, String> {
    if is_mei_pipe_online() {
        let resp = set_tier("mei_lite", true, true)?;
        return Ok(resp.contains("\"ok\":true") || resp.contains("\"ok\": true") || resp.contains("mei_lite"));
    }
    auto_yield_to_mei_lite_on(MEI_CORE_PORT)
}

pub fn auto_yield_to_mei_lite_on(port: u16) -> Result<bool, String> {
    if !is_port_open(port, PROBE_TIMEOUT) {
        return Ok(false);
    }
    let resp = set_tier_on(port, "mei_lite", true, true)?;
    Ok(resp.contains("\"ok\":true") || resp.contains("\"ok\": true") || resp.contains("mei_lite"))
}

/// Phase 4 bidirectional recovery: Named Pipe first, HTTP fallback.
pub fn auto_restore_to_mei_full() -> Result<bool, String> {
    if is_mei_pipe_online() {
        let status = fetch_status_json();
        let currently_lite =
            status.contains("\"tier\":\"mei_lite\"") || status.contains("\"tier\": \"mei_lite\"");
        if !currently_lite {
            return Ok(false);
        }
        let resp = set_tier("mei_full", false, true)?;
        return Ok(resp.contains("\"ok\":true") || resp.contains("\"ok\": true") || resp.contains("mei_full"));
    }
    auto_restore_to_mei_full_on(MEI_CORE_PORT)
}

pub fn auto_restore_to_mei_full_on(port: u16) -> Result<bool, String> {
    if !is_port_open(port, PROBE_TIMEOUT) {
        return Ok(false);
    }
    let status = fetch_status_json_on(port);
    let currently_lite =
        status.contains("\"tier\":\"mei_lite\"") || status.contains("\"tier\": \"mei_lite\"");
    if !currently_lite {
        return Ok(false);
    }
    let resp = set_tier_on(port, "mei_full", false, true)?;
    Ok(resp.contains("\"ok\":true") || resp.contains("\"ok\": true") || resp.contains("mei_full"))
}

/// Action emitted by [`MeiLifecycleArbiter::decide`] on each `rustwind` governor tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MeiArbiterAction {
    None,
    YieldToLite { reason: &'static str },
    RestoreToFull,
}

/// Deterministic anti-flap state machine governing bidirectional `Mei-Full ↔ Mei-Lite` switching
/// inside `rustwind`.
///
/// Safety invariants:
/// - Never overrides a manual user `Mei-Lite` toggle (`auto_yielded_by_governor` is set ONLY when
///   `rustwind` itself yielded Mei, and cleared immediately on manual override).
/// - Requires continuous GPU calm (`!gpu_owner_locked && vram_pct <= threshold - 15`) for `>= 20 s`
///   before emitting [`MeiArbiterAction::RestoreToFull`].
#[derive(Debug, Default)]
pub struct MeiLifecycleArbiter {
    prev_pressure_active: bool,
    auto_yielded_by_governor: bool,
    last_yield_at: Option<Instant>,
    calm_since: Option<Instant>,
    yields_total: u64,
    restores_total: u64,
}

impl MeiLifecycleArbiter {
    pub fn decide(
        &mut self,
        now: Instant,
        gpu_owner_locked: bool,
        vram_pct: u32,
        vram_threshold_pct: u32,
        auto_restore_enabled: bool,
    ) -> MeiArbiterAction {
        let vram_pressured = vram_pct >= vram_threshold_pct;
        let need_yield = gpu_owner_locked || vram_pressured;
        if need_yield {
            self.calm_since = None;
            let rising_edge = !self.prev_pressure_active;
            self.prev_pressure_active = true;
            let cooldown_ok = self
                .last_yield_at
                .is_none_or(|t| now.saturating_duration_since(t) >= AUTO_YIELD_COOLDOWN);
            if rising_edge || cooldown_ok {
                self.last_yield_at = Some(now);
                let reason = if gpu_owner_locked {
                    "GPU Owner Lock"
                } else {
                    "VRAM Pressure"
                };
                return MeiArbiterAction::YieldToLite { reason };
            }
            return MeiArbiterAction::None;
        }

        self.prev_pressure_active = false;
        let restore_ceiling = vram_threshold_pct
            .saturating_sub(AUTO_RESTORE_HYSTERESIS_PCT)
            .max(40);
        if auto_restore_enabled && self.auto_yielded_by_governor && vram_pct <= restore_ceiling {
            let since = *self.calm_since.get_or_insert(now);
            if now.saturating_duration_since(since) >= AUTO_RESTORE_CALM_DWELL {
                self.calm_since = None;
                return MeiArbiterAction::RestoreToFull;
            }
        } else {
            self.calm_since = None;
        }
        MeiArbiterAction::None
    }

    pub fn note_yield_succeeded(&mut self) {
        self.auto_yielded_by_governor = true;
        self.yields_total = self.yields_total.saturating_add(1);
    }

    pub fn note_restore_succeeded(&mut self) {
        self.auto_yielded_by_governor = false;
        self.calm_since = None;
        self.restores_total = self.restores_total.saturating_add(1);
    }

    pub fn clear_governor_yield_flag(&mut self) {
        self.auto_yielded_by_governor = false;
        self.calm_since = None;
    }

    pub fn is_governor_yielded(&self) -> bool {
        self.auto_yielded_by_governor
    }

    pub fn yields_total(&self) -> u64 {
        self.yields_total
    }

    pub fn restores_total(&self) -> u64 {
        self.restores_total
    }
}

fn post_authed(
    port: u16,
    path: &str,
    json_body: &str,
    read_timeout: Duration,
) -> Result<String, String> {
    let use_global_cache = port == MEI_CORE_PORT;
    let mut tok = if use_global_cache {
        token_cache().lock().unwrap_or_else(|e| e.into_inner()).clone()
    } else {
        String::new()
    };

    if tok.is_empty() {
        tok = fetch_local_token(port)?;
        if use_global_cache {
            *token_cache().lock().unwrap_or_else(|e| e.into_inner()) = tok.clone();
        }
    }

    let (status, body) = http_request(
        port,
        "POST",
        path,
        Some(json_body),
        &[("X-Mei-Local-Token", tok.as_str())],
        read_timeout,
    )?;

    if status == 403 {
        // Always clear stale token BEFORE refreshing so a failed refresh never re-sends it.
        if use_global_cache {
            token_cache().lock().unwrap_or_else(|e| e.into_inner()).clear();
        }
        let fresh = fetch_local_token(port)?;
        if use_global_cache {
            *token_cache().lock().unwrap_or_else(|e| e.into_inner()) = fresh.clone();
        }
        let (retry_status, retry_body) = http_request(
            port,
            "POST",
            path,
            Some(json_body),
            &[("X-Mei-Local-Token", fresh.as_str())],
            read_timeout,
        )?;
        return interpret_response(retry_status, retry_body);
    }

    interpret_response(status, body)
}

fn interpret_response(status: u16, body: String) -> Result<String, String> {
    if (200..300).contains(&status) {
        let trimmed = body.trim();
        if trimmed.starts_with('{') {
            Ok(trimmed.to_string())
        } else {
            Ok(format!("{{\"ok\":true,\"raw\":\"{}\"}}", json_escape(trimmed)))
        }
    } else {
        let trimmed = body.trim();
        if trimmed.is_empty() {
            Err(format!("Mei Core HTTP {status}"))
        } else {
            Err(format!("Mei Core HTTP {status}: {trimmed}"))
        }
    }
}

fn fetch_local_token(port: u16) -> Result<String, String> {
    let (status, html) = http_request(port, "GET", "/", None, &[], FAST_READ_TIMEOUT)?;
    if status != 200 {
        return Err(format!("Mei Core bootstrap GET / returned HTTP {status}"));
    }
    extract_meta_token(&html).ok_or_else(|| "mei-local-token meta tag not found".into())
}

/// Parses `<meta name="mei-local-token" content="...">` without external HTML/regex crates.
pub fn extract_meta_token(html: &str) -> Option<String> {
    let needle = "name=\"mei-local-token\"";
    let alt_needle = "name='mei-local-token'";
    let pos = html.find(needle).or_else(|| html.find(alt_needle))?;
    let tail = &html[pos..];
    let tag_end = tail.find('>')?;
    let tag = &tail[..tag_end];
    let content_key = "content=";
    let cpos = tag.find(content_key)? + content_key.len();
    let rest = tag[cpos..].trim_start();
    let quote = rest.as_bytes().first().copied()?;
    if quote != b'"' && quote != b'\'' {
        return None;
    }
    let inner = &rest[1..];
    let end = inner.find(quote as char)?;
    let tok = inner[..end].trim();
    if tok.is_empty() || tok.len() > 256 || tok.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    Some(tok.to_string())
}

fn http_request(
    port: u16,
    method: &str,
    path: &str,
    body: Option<&str>,
    extra_headers: &[(&str, &str)],
    read_timeout: Duration,
) -> Result<(u16, String), String> {
    if !path.starts_with('/') || path.contains('\r') || path.contains('\n') || path.contains(' ') {
        return Err("invalid loopback HTTP path".into());
    }
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT)
        .map_err(|e| format!("Mei Core (: {port}) unreachable: {e}"))?;
    let _ = stream.set_read_timeout(Some(read_timeout));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(600)));

    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAccept: application/json, text/html\r\nConnection: close\r\n"
    );
    for (k, v) in extra_headers {
        if k.contains('\r') || k.contains('\n') || v.contains('\r') || v.contains('\n') {
            return Err("invalid HTTP header".into());
        }
        req.push_str(k);
        req.push_str(": ");
        req.push_str(v);
        req.push_str("\r\n");
    }
    if let Some(b) = body {
        req.push_str("Content-Type: application/json; charset=utf-8\r\n");
        req.push_str(&format!("Content-Length: {}\r\n\r\n", b.len()));
        req.push_str(b);
    } else {
        req.push_str("\r\n");
    }

    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("Mei Core write failed: {e}"))?;
    let _ = stream.flush();

    let mut raw = Vec::with_capacity(4096);
    let mut buf = [0u8; 4096];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let remaining = MAX_RESPONSE_BYTES.saturating_sub(raw.len());
                if remaining == 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..n.min(remaining)]);
            }
            Err(ref e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                if raw.is_empty() {
                    return Err("Mei Core response timed out".into());
                }
                break;
            }
            Err(e) => {
                if raw.is_empty() {
                    return Err(format!("Mei Core read failed: {e}"));
                }
                break;
            }
        }
    }

    parse_http_response(&raw)
}

fn parse_http_response(raw: &[u8]) -> Result<(u16, String), String> {
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response from Mei Core".to_string())?;
    let header_str = String::from_utf8_lossy(&raw[..header_end]);
    let status_line = header_str.lines().next().unwrap_or("");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("invalid HTTP status line: {status_line}"))?;

    let is_chunked = header_str.lines().any(|line| {
        let low = line.to_ascii_lowercase();
        low.starts_with("transfer-encoding:") && low.contains("chunked")
    });

    let body_bytes = &raw[header_end + 4..];
    let decoded = if is_chunked {
        decode_chunked(body_bytes)?
    } else {
        body_bytes.to_vec()
    };
    Ok((status, String::from_utf8_lossy(&decoded).into_owned()))
}

fn decode_chunked(mut input: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    while let Some(crlf) = input.windows(2).position(|w| w == b"\r\n") {
        let size_line = std::str::from_utf8(&input[..crlf])
            .map_err(|_| "invalid chunked size".to_string())?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_line, 16)
            .map_err(|_| format!("invalid hex chunk size '{size_line}'"))?;
        input = &input[crlf + 2..];
        if size == 0 {
            break;
        }
        if input.len() < size {
            out.extend_from_slice(input);
            break;
        }
        out.extend_from_slice(&input[..size]);
        input = &input[size..];
        if input.starts_with(b"\r\n") {
            input = &input[2..];
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn extract_meta_token_parses_standard_and_rejects_bad() {
        let html = r#"<!doctype html><html><head><meta name="mei-local-token" content="abc123def456" /></head></html>"#;
        assert_eq!(extract_meta_token(html).as_deref(), Some("abc123def456"));
        assert_eq!(extract_meta_token("<html><head></head></html>"), None);
        assert_eq!(
            extract_meta_token(r#"<meta name="mei-local-token" content="bad token with space" />"#),
            None
        );
    }

    #[test]
    fn decode_chunked_reassembles_json() {
        let raw = b"7\r\n{\"ok\":t\r\n4\r\nrue}\r\n0\r\n\r\n";
        let decoded = decode_chunked(raw).unwrap();
        assert_eq!(String::from_utf8(decoded).unwrap(), "{\"ok\":true}");
    }

    #[test]
    fn offline_status_returns_graceful_json() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let dead_port = listener.local_addr().unwrap().port();
        drop(listener);
        let status = fetch_status_json_on(dead_port);
        assert!(status.contains("\"online\":false"));
        assert!(status.contains("\"tier\":\"offline\""));
        assert!(!auto_yield_to_mei_lite_on(dead_port).unwrap());
    }

    #[test]
    fn live_mock_server_handles_status_tier_and_chat_with_token() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen_posts = Arc::new(AtomicUsize::new(0));
        let seen_clone = Arc::clone(&seen_posts);

        let server = std::thread::spawn(move || {
            // Exact request count: GET /api/ecosystem/status + (GET / + POST tier) + (GET / + POST chat) = 5.
            for stream in listener.incoming().flatten().take(5) {
                let mut stream = stream;
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                let first = req.lines().next().unwrap_or("");
                let has_tok = req
                    .lines()
                    .any(|l| l.eq_ignore_ascii_case("x-mei-local-token: tok-secret-99"));

                let (code, ctype, body) = if first.starts_with("GET / HTTP") {
                    (
                        "200 OK",
                        "text/html; charset=utf-8",
                        "<html><head><meta name=\"mei-local-token\" content=\"tok-secret-99\" /></head></html>",
                    )
                } else if first.starts_with("GET /api/ecosystem/status ") {
                    (
                        "200 OK",
                        "application/json",
                        r#"{"tier":"mei_full","lite_zero_vram":false,"binding_level":"partner","active_project_id":"sample-workspace"}"#,
                    )
                } else if first.starts_with("POST /api/ecosystem/tier ") && has_tok {
                    seen_clone.fetch_add(1, Ordering::SeqCst);
                    (
                        "200 OK",
                        "application/json",
                        r#"{"ok":true,"gpu_yielded":true,"ecosystem":{"tier":"mei_lite","lite_zero_vram":true}}"#,
                    )
                } else if first.starts_with("POST /api/chat ") && has_tok {
                    seen_clone.fetch_add(1, Ordering::SeqCst);
                    (
                        "200 OK",
                        "application/json",
                        r#"{"answer":"Hello from Mei","steps":1}"#,
                    )
                } else {
                    ("403 Forbidden", "application/json", r#"{"error":"forbidden"}"#)
                };

                let resp = format!(
                    "HTTP/1.1 {code}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });

        let st = fetch_status_json_on(port);
        assert!(st.contains("\"online\":true"));
        assert!(st.contains("\"tier\":\"mei_full\""));

        let tier_resp = set_tier_on(port, "mei_lite", true, true).unwrap();
        assert!(tier_resp.contains("\"gpu_yielded\":true"));

        let chat_resp = chat_on(port, "status check").unwrap();
        assert!(chat_resp.contains("Hello from Mei"));

        let _ = server.join();
        assert_eq!(seen_posts.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn set_tier_rejects_invalid_value() {
        assert!(set_tier_on(MEI_CORE_PORT, "bogus", false, false).is_err());
    }

    #[test]
    fn arbiter_yields_on_gpu_owner_lock_and_restores_after_calm_dwell_with_flap_protection() {
        let t0 = Instant::now();
        let mut arb = MeiLifecycleArbiter::default();

        // Calm initially -> no-op
        assert_eq!(arb.decide(t0, false, 30, 80, true), MeiArbiterAction::None);

        // Rising edge on GPU owner lock -> immediate YieldToLite
        assert_eq!(
            arb.decide(t0 + Duration::from_secs(1), true, 35, 80, true),
            MeiArbiterAction::YieldToLite { reason: "GPU Owner Lock" }
        );
        arb.note_yield_succeeded();
        assert!(arb.is_governor_yielded());
        assert_eq!(arb.yields_total(), 1);

        // Sustained lock within 45s cooldown -> no spam
        assert_eq!(
            arb.decide(t0 + Duration::from_secs(10), true, 40, 80, true),
            MeiArbiterAction::None
        );

        // GPU owner lock released & GPU calm (<= 65%) -> must wait full 20s dwell
        assert_eq!(
            arb.decide(t0 + Duration::from_secs(20), false, 50, 80, true),
            MeiArbiterAction::None
        );
        // Brief spike to 72% (above 65% hysteresis ceiling) resets calm timer!
        assert_eq!(
            arb.decide(t0 + Duration::from_secs(32), false, 72, 80, true),
            MeiArbiterAction::None
        );
        // Calm resumes at t=35s -> still waiting at t=50s (15s < 20s)
        assert_eq!(
            arb.decide(t0 + Duration::from_secs(35), false, 45, 80, true),
            MeiArbiterAction::None
        );
        assert_eq!(
            arb.decide(t0 + Duration::from_secs(50), false, 45, 80, true),
            MeiArbiterAction::None
        );
        // At t=56s (21s >= 20s continuous calm) -> RestoreToFull!
        assert_eq!(
            arb.decide(t0 + Duration::from_secs(56), false, 45, 80, true),
            MeiArbiterAction::RestoreToFull
        );
        arb.note_restore_succeeded();
        assert!(!arb.is_governor_yielded());
        assert_eq!(arb.restores_total(), 1);
    }

    #[test]
    fn arbiter_never_overrides_manual_mei_lite_choice() {
        let t0 = Instant::now();
        let mut arb = MeiLifecycleArbiter::default();
        // Governor never auto-yielded -> even after 60s of calm GPU, never emits RestoreToFull
        assert_eq!(arb.decide(t0, false, 20, 80, true), MeiArbiterAction::None);
        assert_eq!(
            arb.decide(t0 + Duration::from_secs(60), false, 20, 80, true),
            MeiArbiterAction::None
        );

        // Even after an auto-yield, clearing the flag on manual owner click suppresses auto-restore
        assert_eq!(
            arb.decide(t0 + Duration::from_secs(65), true, 85, 80, true),
            MeiArbiterAction::YieldToLite { reason: "GPU Owner Lock" }
        );
        arb.note_yield_succeeded();
        arb.clear_governor_yield_flag();
        assert_eq!(
            arb.decide(t0 + Duration::from_secs(100), false, 20, 80, true),
            MeiArbiterAction::None
        );
        assert_eq!(
            arb.decide(t0 + Duration::from_secs(130), false, 20, 80, true),
            MeiArbiterAction::None
        );
    }

    #[test]
    fn live_mock_auto_restore_only_triggers_when_currently_lite() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let tier_posts = Arc::new(AtomicUsize::new(0));
        let posts_clone = Arc::clone(&tier_posts);

        let server = std::thread::spawn(move || {
            // 1: TCP probe, 2: GET /api/ecosystem/status (lite), 3: GET /, 4: POST /api/ecosystem/tier
            for stream in listener.incoming().flatten().take(4) {
                let mut stream = stream;
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                let first = req.lines().next().unwrap_or("");
                let (code, ctype, body) = if first.starts_with("GET /api/ecosystem/status ") {
                    ("200 OK", "application/json", r#"{"tier":"mei_lite","lite_zero_vram":true}"#)
                } else if first.starts_with("GET / HTTP") {
                    (
                        "200 OK",
                        "text/html",
                        r#"<meta name="mei-local-token" content="tok-restore" />"#,
                    )
                } else if first.starts_with("POST /api/ecosystem/tier ")
                    && req.lines().any(|l| l.eq_ignore_ascii_case("x-mei-local-token: tok-restore"))
                {
                    posts_clone.fetch_add(1, Ordering::SeqCst);
                    ("200 OK", "application/json", r#"{"ok":true,"ecosystem":{"tier":"mei_full"}}"#)
                } else {
                    ("403 Forbidden", "application/json", r#"{"error":"denied"}"#)
                };
                let resp = format!(
                    "HTTP/1.1 {code}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });

        assert!(auto_restore_to_mei_full_on(port).unwrap());
        let _ = server.join();
        assert_eq!(tier_posts.load(Ordering::SeqCst), 1);
    }
}
