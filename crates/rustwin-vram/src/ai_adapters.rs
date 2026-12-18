//! Strictly loopback-only (`127.0.0.1`) zero-crate cooperative VRAM yield adapters for local AI runtimes.
//!
//! Security invariants:
//! - Hardcoded `Ipv4Addr::LOCALHOST` (`127.0.0.1`) ONLY — structurally impossible to send packets
//!   to any non-loopback host (0 SSRF surface, 0 external network calls).
//! - Tight 200 ms connect / 2 s per-request / 5 s total yield wall-clock deadlines + 512 KiB response cap.
//! - Cooperative HTTP APIs ONLY (`Ollama /api/generate keep_alive:0`, `ComfyUI /free`,
//!   `LM Studio /v1/models`, `llama-server /health`) — never kills user AI servers!

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream};
use std::time::{Duration, Instant};

use crate::json_escape;

pub const OLLAMA_PORT: u16 = 11434;
pub const COMFYUI_PORT: u16 = 8188;
pub const LM_STUDIO_PORT: u16 = 1234;
pub const LLAMA_SERVER_PORT: u16 = 8080;

const CONNECT_TIMEOUT: Duration = Duration::from_millis(200);
const PER_REQUEST_DEADLINE: Duration = Duration::from_secs(2);
const TOTAL_YIELD_DEADLINE: Duration = Duration::from_secs(5);
const MAX_HTTP_RESPONSE_BYTES: usize = 512 * 1024;
const MAX_PARSED_MODELS: usize = 16;
const MAX_MODEL_NAME_BYTES: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalAiRuntimeStatus {
    pub runtime: &'static str,
    pub port: u16,
    pub online: bool,
    pub loaded_models: Vec<String>,
    pub reported_vram_mib: u64,
    pub supports_http_unload: bool,
}

impl LocalAiRuntimeStatus {
    pub fn to_json(&self) -> String {
        let models: Vec<String> = self
            .loaded_models
            .iter()
            .map(|m| format!("\"{}\"", json_escape(m)))
            .collect();
        format!(
            "{{\"runtime\":\"{}\",\"port\":{},\"online\":{},\"loaded_models\":[{}],\"reported_vram_mib\":{},\"supports_http_unload\":{}}}",
            self.runtime,
            self.port,
            self.online,
            models.join(","),
            self.reported_vram_mib,
            self.supports_http_unload,
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeYieldAction {
    pub runtime: &'static str,
    pub target: String,
    pub ok: bool,
    pub detail: String,
}

impl RuntimeYieldAction {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"runtime\":\"{}\",\"target\":\"{}\",\"ok\":{},\"detail\":\"{}\"}}",
            self.runtime,
            json_escape(&self.target),
            self.ok,
            json_escape(&self.detail),
        )
    }
}

fn loopback_http_request_until(
    port: u16,
    method: &str,
    path: &str,
    json_body: Option<&str>,
    outer_deadline: Option<Instant>,
) -> Result<(u16, String), String> {
    let now = Instant::now();
    let mut deadline = now + PER_REQUEST_DEADLINE;
    if let Some(outer) = outer_deadline
        && outer < deadline
    {
        deadline = outer;
    }
    let Some(connect_rem) = deadline.checked_duration_since(now) else {
        return Err(format!("HTTP wall-clock deadline exceeded on 127.0.0.1:{port}"));
    };
    if connect_rem.is_zero() {
        return Err(format!("HTTP wall-clock deadline exceeded on 127.0.0.1:{port}"));
    }
    let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
    let mut stream = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT.min(connect_rem))
        .map_err(|e| format!("connect 127.0.0.1:{port}: {e}"))?;

    let req = match json_body {
        Some(body) => format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ),
        None => format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
        ),
    };
    // Hard wall-clock deadline across writes too (defeats slow-draining loopback receivers).
    let req_bytes = req.as_bytes();
    let mut written = 0usize;
    while written < req_bytes.len() {
        let rem = deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| format!("HTTP write deadline exceeded on 127.0.0.1:{port}"))?;
        let slice_timeout = rem.clamp(Duration::from_millis(1), Duration::from_millis(400));
        stream
            .set_write_timeout(Some(slice_timeout))
            .map_err(|e| format!("set_write_timeout 127.0.0.1:{port}: {e}"))?;
        match stream.write(&req_bytes[written..]) {
            Ok(0) => return Err(format!("write EOF on 127.0.0.1:{port}")),
            Ok(n) => written += n,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock || e.kind() == std::io::ErrorKind::TimedOut => {
                if Instant::now() >= deadline {
                    return Err(format!("HTTP write timeout on 127.0.0.1:{port}"));
                }
            }
            Err(e) => return Err(format!("write 127.0.0.1:{port}: {e}")),
        }
    }

    // Hard wall-clock deadline across all reads defeats slow-loris / trickling local listeners (Fable P0-1).
    let mut raw = Vec::with_capacity(4096);
    let mut buf = [0u8; 4096];
    while raw.len() < MAX_HTTP_RESPONSE_BYTES {
        let rem = deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| format!("HTTP wall-clock deadline exceeded on 127.0.0.1:{port}"))?;
        let slice_timeout = rem.clamp(Duration::from_millis(1), Duration::from_millis(400));
        stream
            .set_read_timeout(Some(slice_timeout))
            .map_err(|e| format!("set_read_timeout 127.0.0.1:{port}: {e}"))?;
        let cap = buf.len().min(MAX_HTTP_RESPONSE_BYTES - raw.len());
        match stream.read(&mut buf[..cap]) {
            Ok(0) => break,
            Ok(n) => raw.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock || e.kind() == std::io::ErrorKind::TimedOut => {
                if Instant::now() >= deadline {
                    return Err(format!("HTTP read timeout on 127.0.0.1:{port}"));
                }
            }
            Err(_) => break,
        }
    }
    parse_http_response(&raw)
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Decodes RFC 9112 chunked transfer encoding strictly on raw `&[u8]` BEFORE UTF-8 decoding
/// so split multibyte UTF-8 characters or invalid bytes can NEVER panic on char boundaries.
fn decode_chunked_bytes(raw_body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw_body.len().min(MAX_HTTP_RESPONSE_BYTES));
    let mut rest = raw_body;
    while let Some(crlf_pos) = find_bytes(rest, b"\r\n") {
        let sz_line = &rest[..crlf_pos];
        let after = &rest[crlf_pos + 2..];
        let hex_bytes = sz_line.split(|&b| b == b';').next().unwrap_or(&[]);
        let Ok(hex_str) = std::str::from_utf8(hex_bytes) else {
            return raw_body.to_vec();
        };
        let Ok(n) = usize::from_str_radix(hex_str.trim(), 16) else {
            return raw_body.to_vec();
        };
        if n == 0 {
            break;
        }
        if after.len() < n || out.len().saturating_add(n) > MAX_HTTP_RESPONSE_BYTES {
            break;
        }
        out.extend_from_slice(&after[..n]);
        let tail = &after[n..];
        rest = tail.strip_prefix(b"\r\n").unwrap_or(tail);
    }
    out
}

fn parse_http_response(raw: &[u8]) -> Result<(u16, String), String> {
    let (hdr_bytes, body_bytes) = if let Some(pos) = find_bytes(raw, b"\r\n\r\n") {
        (&raw[..pos], &raw[pos + 4..])
    } else if let Some(pos) = find_bytes(raw, b"\n\n") {
        (&raw[..pos], &raw[pos + 2..])
    } else {
        (raw, &[][..])
    };
    let headers = String::from_utf8_lossy(hdr_bytes);
    let Some(first_line) = headers.lines().next() else {
        return Err("empty HTTP response".into());
    };
    let status = first_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or("invalid HTTP status line")?;
    let is_chunked = headers
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked");
    let body = if is_chunked {
        String::from_utf8_lossy(&decode_chunked_bytes(body_bytes)).into_owned()
    } else {
        String::from_utf8_lossy(body_bytes).into_owned()
    };
    Ok((status, body))
}

fn read_json_quoted_str(s: &str) -> Option<(String, &str)> {
    let body = s.strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = body.char_indices();
    while let Some((idx, ch)) = chars.next() {
        if ch == '"' {
            return Some((out, &body[idx + 1..]));
        }
        let next_ch = if ch == '\\' {
            let (_, esc) = chars.next()?;
            match esc {
                '"' => Some('"'),
                '\\' => Some('\\'),
                'n' => Some('\n'),
                'r' => Some('\r'),
                't' => Some('\t'),
                other => Some(other),
            }
        } else if !ch.is_control() {
            Some(ch)
        } else {
            None
        };
        if let Some(c) = next_ch
            && out.len().saturating_add(c.len_utf8()) <= MAX_MODEL_NAME_BYTES
        {
            out.push(c);
        }
    }
    None
}

/// Parses Ollama `GET /api/ps` JSON into `(model_names, total_vram_mib)` (capped at 16 models).
pub fn parse_ollama_ps_json(body: &str) -> (Vec<String>, u64) {
    let mut models = Vec::new();
    let mut total_vram_bytes = 0u64;
    let mut rest = body;
    while models.len() < MAX_PARSED_MODELS {
        let Some(pos) = rest.find("\"name\"") else {
            break;
        };
        let after_key = &rest[pos + 6..];
        if let Some(after_colon) = after_key.trim_start().strip_prefix(':')
            && let Some((name, rem)) = read_json_quoted_str(after_colon.trim_start())
        {
            if !name.is_empty() && !models.iter().any(|m| m == &name) {
                models.push(name);
            }
            rest = rem;
            continue;
        }
        rest = after_key;
    }

    let mut vrest = body;
    while let Some(pos) = vrest.find("\"size_vram\"") {
        let after_key = &vrest[pos + 11..];
        if let Some(after_colon) = after_key.trim_start().strip_prefix(':') {
            let digits: String = after_colon
                .trim_start()
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect();
            if let Ok(b) = digits.parse::<u64>() {
                total_vram_bytes = total_vram_bytes.saturating_add(b);
            }
        }
        vrest = after_key;
    }
    (models, total_vram_bytes / (1024 * 1024))
}

/// Parses OpenAI-compatible `GET /v1/models` JSON (capped at 16 models).
pub fn parse_openai_models_json(body: &str) -> Vec<String> {
    let mut ids = Vec::new();
    let mut rest = body;
    while ids.len() < MAX_PARSED_MODELS {
        let Some(pos) = rest.find("\"id\"") else {
            break;
        };
        let after_key = &rest[pos + 4..];
        if let Some(after_colon) = after_key.trim_start().strip_prefix(':')
            && let Some((id, rem)) = read_json_quoted_str(after_colon.trim_start())
        {
            if !id.is_empty() && !ids.iter().any(|m| m == &id) {
                ids.push(id);
            }
            rest = rem;
            continue;
        }
        rest = after_key;
    }
    ids
}

fn probe_ollama_until(deadline: Option<Instant>) -> LocalAiRuntimeStatus {
    match loopback_http_request_until(OLLAMA_PORT, "GET", "/api/ps", None, deadline) {
        Ok((200, body)) => {
            let (models, vram_mib) = parse_ollama_ps_json(&body);
            LocalAiRuntimeStatus {
                runtime: "ollama",
                port: OLLAMA_PORT,
                online: true,
                loaded_models: models,
                reported_vram_mib: vram_mib,
                supports_http_unload: true,
            }
        }
        _ => LocalAiRuntimeStatus {
            runtime: "ollama",
            port: OLLAMA_PORT,
            online: false,
            loaded_models: Vec::new(),
            reported_vram_mib: 0,
            supports_http_unload: true,
        },
    }
}

pub fn probe_ollama() -> LocalAiRuntimeStatus {
    probe_ollama_until(None)
}

fn probe_comfyui_until(deadline: Option<Instant>) -> LocalAiRuntimeStatus {
    // Verify ComfyUI response signature (`"comfyui_version"` / `"devices"`) so POST /free is never sent to an unrelated service on :8188.
    let online = match loopback_http_request_until(COMFYUI_PORT, "GET", "/system_stats", None, deadline) {
        Ok((200, body)) => {
            let low = body.to_ascii_lowercase();
            low.contains("comfyui") || (low.contains("\"system\"") && low.contains("\"devices\""))
        }
        _ => false,
    };
    LocalAiRuntimeStatus {
        runtime: "comfyui",
        port: COMFYUI_PORT,
        online,
        loaded_models: Vec::new(),
        reported_vram_mib: 0,
        supports_http_unload: true,
    }
}

pub fn probe_comfyui() -> LocalAiRuntimeStatus {
    probe_comfyui_until(None)
}

fn probe_lm_studio_until(deadline: Option<Instant>) -> LocalAiRuntimeStatus {
    match loopback_http_request_until(LM_STUDIO_PORT, "GET", "/v1/models", None, deadline) {
        Ok((200, body)) => LocalAiRuntimeStatus {
            runtime: "lm-studio",
            port: LM_STUDIO_PORT,
            online: true,
            loaded_models: parse_openai_models_json(&body),
            reported_vram_mib: 0,
            supports_http_unload: false,
        },
        _ => LocalAiRuntimeStatus {
            runtime: "lm-studio",
            port: LM_STUDIO_PORT,
            online: false,
            loaded_models: Vec::new(),
            reported_vram_mib: 0,
            supports_http_unload: false,
        },
    }
}

pub fn probe_lm_studio() -> LocalAiRuntimeStatus {
    probe_lm_studio_until(None)
}

fn probe_llama_server_until(port: u16, deadline: Option<Instant>) -> LocalAiRuntimeStatus {
    let online = matches!(
        loopback_http_request_until(port, "GET", "/health", None, deadline),
        Ok((200 | 503, _))
    );
    let models = if online {
        loopback_http_request_until(port, "GET", "/v1/models", None, deadline)
            .ok()
            .filter(|(s, _)| *s == 200)
            .map(|(_, b)| parse_openai_models_json(&b))
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    LocalAiRuntimeStatus {
        runtime: "llama-server",
        port,
        online,
        loaded_models: models,
        reported_vram_mib: 0,
        supports_http_unload: false,
    }
}

pub fn probe_llama_server(port: u16) -> LocalAiRuntimeStatus {
    probe_llama_server_until(port, None)
}

/// Probes all standard local AI runtimes strictly on `127.0.0.1`.
pub fn discover_local_ai_runtimes() -> Vec<LocalAiRuntimeStatus> {
    vec![
        probe_ollama(),
        probe_comfyui(),
        probe_lm_studio(),
        probe_llama_server(LLAMA_SERVER_PORT),
    ]
}

/// Cooperatively asks every running local AI runtime that supports HTTP VRAM eviction
/// (Ollama `keep_alive:0`, ComfyUI `/free`) to unload cached models cleanly from GPU VRAM.
pub fn yield_local_ai_runtimes(dry_run: bool) -> Vec<RuntimeYieldAction> {
    let deadline = Instant::now() + TOTAL_YIELD_DEADLINE;
    let mut actions = Vec::new();

    // 1. Ollama: unload every loaded model via `POST /api/generate {"model": ..., "keep_alive": 0}`
    let ollama = probe_ollama_until(Some(deadline));
    if ollama.online {
        if ollama.loaded_models.is_empty() {
            actions.push(RuntimeYieldAction {
                runtime: "ollama",
                target: "127.0.0.1:11434".into(),
                ok: true,
                detail: "online, 0 models loaded in VRAM".into(),
            });
        } else {
            for model in &ollama.loaded_models {
                if Instant::now() >= deadline {
                    actions.push(RuntimeYieldAction {
                        runtime: "ollama",
                        target: model.clone(),
                        ok: false,
                        detail: "skipped: 5s total yield deadline reached".into(),
                    });
                    break;
                }
                if dry_run {
                    actions.push(RuntimeYieldAction {
                        runtime: "ollama",
                        target: model.clone(),
                        ok: true,
                        detail: "dry-run: would POST /api/generate keep_alive=0".into(),
                    });
                    continue;
                }
                let body = format!("{{\"model\":\"{}\",\"keep_alive\":0}}", json_escape(model));
                match loopback_http_request_until(
                    OLLAMA_PORT,
                    "POST",
                    "/api/generate",
                    Some(&body),
                    Some(deadline),
                ) {
                    Ok((200, _)) => actions.push(RuntimeYieldAction {
                        runtime: "ollama",
                        target: model.clone(),
                        ok: true,
                        detail: "unloaded from VRAM (keep_alive=0)".into(),
                    }),
                    Ok((st, _)) => actions.push(RuntimeYieldAction {
                        runtime: "ollama",
                        target: model.clone(),
                        ok: false,
                        detail: format!("HTTP {st} on /api/generate"),
                    }),
                    Err(e) => actions.push(RuntimeYieldAction {
                        runtime: "ollama",
                        target: model.clone(),
                        ok: false,
                        detail: e,
                    }),
                }
            }
        }
    }

    // 2. ComfyUI: flush cached diffusion weights via `POST /free`
    if Instant::now() < deadline {
        let comfy = probe_comfyui_until(Some(deadline));
        if comfy.online {
            if dry_run {
                actions.push(RuntimeYieldAction {
                    runtime: "comfyui",
                    target: "127.0.0.1:8188".into(),
                    ok: true,
                    detail: "dry-run: would POST /free unload_models+free_memory".into(),
                });
            } else if Instant::now() >= deadline {
                actions.push(RuntimeYieldAction {
                    runtime: "comfyui",
                    target: "127.0.0.1:8188".into(),
                    ok: false,
                    detail: "skipped: 5s total yield deadline reached".into(),
                });
            } else {
                let body = "{\"unload_models\":true,\"free_memory\":true}";
                match loopback_http_request_until(
                    COMFYUI_PORT,
                    "POST",
                    "/free",
                    Some(body),
                    Some(deadline),
                ) {
                    Ok((200, _)) => actions.push(RuntimeYieldAction {
                        runtime: "comfyui",
                        target: "127.0.0.1:8188".into(),
                        ok: true,
                        detail: "unloaded models & freed VRAM via POST /free".into(),
                    }),
                    Ok((st, _)) => actions.push(RuntimeYieldAction {
                        runtime: "comfyui",
                        target: "127.0.0.1:8188".into(),
                        ok: false,
                        detail: format!("HTTP {st} on /free"),
                    }),
                    Err(e) => actions.push(RuntimeYieldAction {
                        runtime: "comfyui",
                        target: "127.0.0.1:8188".into(),
                        ok: false,
                        detail: e,
                    }),
                }
            }
        }
    }

    // 3. Report passive runtimes (LM Studio / llama-server) honestly so user sees them
    if Instant::now() < deadline {
        let lms = probe_lm_studio_until(Some(deadline));
        if lms.online {
            actions.push(RuntimeYieldAction {
                runtime: "lm-studio",
                target: format!("{} catalog model(s)", lms.loaded_models.len()),
                ok: true,
                detail: "detected on :1234 (run `lms unload --all` or use `rustwin run --lease`)".into(),
            });
        }
    }
    if Instant::now() < deadline {
        let llama = probe_llama_server_until(LLAMA_SERVER_PORT, Some(deadline));
        if llama.online {
            actions.push(RuntimeYieldAction {
                runtime: "llama-server",
                target: format!("{} model(s)", llama.loaded_models.len()),
                ok: true,
                detail: "detected on :8080 (wrap with `rustwin run --lease` for Job Object lifecycle)".into(),
            });
        }
    }

    actions
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ollama_ps_and_openai_models_json() {
        let ps = r#"{"models":[{"name":"qwen2.5:14b","model":"qwen2.5:14b","size":9800000000,"size_vram":9437184000},{"name":"nomic-embed-text:latest","size_vram":268435456}]}"#;
        let (models, vram_mib) = parse_ollama_ps_json(ps);
        assert_eq!(models, vec!["qwen2.5:14b", "nomic-embed-text:latest"]);
        assert_eq!(vram_mib, 9256);

        let oai = r#"{"object":"list","data":[{"id":"qwen2.5-coder-7b","object":"model"},{"id":"gemma-2-9b","object":"model"}]}"#;
        assert_eq!(
            parse_openai_models_json(oai),
            vec!["qwen2.5-coder-7b", "gemma-2-9b"]
        );

        // Regression test (P0): invalid UTF-8 and mid-char split chunked bodies must NEVER panic!
        let bad_utf8 = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\n\x80\r\n0\r\n\r\n";
        let (st1, body1) = parse_http_response(bad_utf8).expect("bad utf8 chunk");
        assert_eq!(st1, 200);
        assert_eq!(body1, "\u{FFFD}");

        let split_utf8 = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\n\xC3\r\n1\r\n\xA9\r\n0\r\n\r\n";
        let (st2, body2) = parse_http_response(split_utf8).expect("split utf8 chunk");
        assert_eq!(st2, 200);
        assert_eq!(body2, "é");

        // Regression test: oversized model names are capped at MAX_MODEL_NAME_BYTES (256 B).
        let huge = format!("{{\"models\":[{{\"name\":\"{}\"}}]}}", "a".repeat(2000));
        let (ms, _) = parse_ollama_ps_json(&huge);
        assert_eq!(ms.len(), 1);
        assert_eq!(ms[0].len(), MAX_MODEL_NAME_BYTES);
    }

    #[test]
    fn parses_http_status_and_body() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"status\":\"ok\"}";
        let (st, body) = parse_http_response(raw).unwrap();
        assert_eq!(st, 200);
        assert_eq!(body, "{\"status\":\"ok\"}");
    }
}
