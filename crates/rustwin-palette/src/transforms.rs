//! Deterministic, zero-dependency, `<1 ms` DevToys / Klipper clipboard transforms.
//!
//! Security & correctness invariants:
//! - Pure in-memory string transforms ONLY (zero disk I/O, zero subprocesses, zero shell eval).
//! - Token-preserving JSON prettifier & minifier: NEVER parses numbers as floats, preserving
//!   exact numeric lexemes (`1.0`, 64-bit integer precision, exponents), escapes, and key order.
//! - NEVER auto-decodes JWT secrets (`eyJ...` three-part tokens are explicitly rejected).
//! - Strict input size caps (`<= 1 MiB` JSON, `<= 256 KiB` Base64/text) prevent UI stalls.

const MAX_JSON_BYTES: usize = 1024 * 1024;
const MAX_JSON_DEPTH: usize = 128;
const MAX_BASE64_BYTES: usize = 256 * 1024;
const MAX_GENERAL_BYTES: usize = 256 * 1024;
const MAX_SUGGESTIONS: usize = 5;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransformOffer {
    pub id: &'static str,
    pub label: String,
    pub preview: String,
    pub output: String,
}

fn make_preview(s: &str) -> String {
    let flat: String = s.replace(['\r', '\n', '\t'], " ");
    let mut out: String = flat.chars().take(88).collect();
    if flat.chars().count() > 88 {
        out.push('…');
    }
    out
}

/// Returns up to 5 highest-signal deterministic transforms applicable to `input`.
/// Called ONLY on explicit user interaction (e.g. pressing `Tab` in `rustwin-palette --clip`).
pub fn suggest_transforms(input: &str, ru: bool) -> Vec<TransformOffer> {
    if input.is_empty() || input.len() > MAX_JSON_BYTES {
        return Vec::new();
    }
    let mut offers = Vec::with_capacity(MAX_SUGGESTIONS);
    let trimmed = input.trim();

    // 1. Token-preserving JSON prettify / minify
    if matches!(trimmed.as_bytes().first(), Some(b'{' | b'[')) {
        if let Some(pretty) = json_prettify(trimmed)
            && pretty != input
            && pretty != trimmed
        {
            offers.push(TransformOffer {
                id: "json-pretty",
                label: if ru { "JSON: Форматировать (Pretty)" } else { "JSON: Prettify" }.into(),
                preview: make_preview(&pretty),
                output: pretty,
            });
        }
        if let Some(mini) = json_minify(trimmed)
            && mini != input
            && mini != trimmed
        {
            offers.push(TransformOffer {
                id: "json-minify",
                label: if ru { "JSON: Минифицировать (Minify)" } else { "JSON: Minify" }.into(),
                preview: make_preview(&mini),
                output: mini,
            });
        }
    }

    // 2. URL tracking strip + percent decode/encode
    if is_single_http_url(trimmed)
        && let Some(clean) = strip_url_tracking(trimmed)
    {
        offers.push(TransformOffer {
            id: "url-strip",
            label: if ru {
                "URL: Удалить трекинг-параметры (utm/fbclid/gclid/si)"
            } else {
                "URL: Strip Tracking Params (utm/fbclid/gclid/si)"
            }
            .into(),
            preview: make_preview(&clean),
            output: clean,
        });
    }
    if trimmed.contains('%')
        && trimmed.len() <= MAX_GENERAL_BYTES
        && let Some(dec) = url_percent_decode(trimmed)
        && dec != trimmed
    {
        offers.push(TransformOffer {
            id: "url-decode",
            label: if ru { "URL: Декодировать (%XX)" } else { "URL: Percent Decode" }.into(),
            preview: make_preview(&dec),
            output: dec,
        });
    }

    // 3. Base64 UTF-8 decode (explicit user selection only; JWTs strictly rejected)
    if let Some(decoded) = base64_decode_utf8(trimmed)
        && decoded != trimmed
    {
        offers.push(TransformOffer {
            id: "b64-decode",
            label: if ru { "Base64: Декодировать UTF-8" } else { "Base64: Decode UTF-8" }.into(),
            preview: make_preview(&decoded),
            output: decoded,
        });
    }

    // 4. Path slash flip (`C:\a\b` <-> `C:/a/b`)
    if let Some((flipped, to_forward)) = flip_path_slashes(trimmed) {
        let label = match (to_forward, ru) {
            (true, true) => "Путь: Слэши \\ -> /",
            (true, false) => "Path: Flip Slashes \\ -> /",
            (false, true) => "Путь: Слэши / -> \\",
            (false, false) => "Path: Flip Slashes / -> \\",
        };
        offers.push(TransformOffer {
            id: "path-slash",
            label: label.into(),
            preview: make_preview(&flipped),
            output: flipped,
        });
    }

    // 5. Whitespace / EOL normalize
    if input.len() <= MAX_GENERAL_BYTES
        && let Some(norm) = normalize_whitespace_eol(input)
        && norm != input
    {
        offers.push(TransformOffer {
            id: "ws-norm",
            label: if ru {
                "Текст: Нормализовать пробелы и переносы (LF)"
            } else {
                "Text: Normalize Whitespace / LF"
            }
            .into(),
            preview: make_preview(&norm),
            output: norm,
        });
    }

    // 6. Case transforms for short single-line identifiers / phrases
    if offers.len() < MAX_SUGGESTIONS && is_case_transform_candidate(trimmed) {
        let candidates: [(&'static str, &str, String); 6] = [
            ("case-snake", "Case: snake_case", to_snake_case(trimmed)),
            ("case-camel", "Case: camelCase", to_camel_case(trimmed)),
            ("case-pascal", "Case: PascalCase", to_pascal_case(trimmed)),
            ("case-kebab", "Case: kebab-case", to_kebab_case(trimmed)),
            ("case-upper", "Case: UPPER", trimmed.to_uppercase()),
            ("case-lower", "Case: lower", trimmed.to_lowercase()),
        ];
        for (id, label, out) in candidates {
            if offers.len() >= MAX_SUGGESTIONS {
                break;
            }
            if !out.is_empty() && out != trimmed && !offers.iter().any(|o| o.output == out) {
                offers.push(TransformOffer {
                    id,
                    label: label.into(),
                    preview: make_preview(&out),
                    output: out,
                });
            }
        }
    }

    // 7. URL percent encode (fallback if room left and single-line text needs encoding)
    if offers.len() < MAX_SUGGESTIONS
        && !trimmed.is_empty()
        && trimmed.len() <= 2048
        && !trimmed.contains(['\r', '\n'])
        && !is_single_http_url(trimmed)
        && !matches!(trimmed.as_bytes().first(), Some(b'{' | b'['))
    {
        let enc = url_percent_encode(trimmed);
        if enc != trimmed && !offers.iter().any(|o| o.output == enc) {
            offers.push(TransformOffer {
                id: "url-encode",
                label: if ru { "URL: Кодировать (%XX)" } else { "URL: Percent Encode" }.into(),
                preview: make_preview(&enc),
                output: enc,
            });
        }
    }

    offers.truncate(MAX_SUGGESTIONS);
    offers
}

// ============================================================================
// 1. TOKEN-PRESERVING JSON PRETTIFIER & MINIFIER (ZERO FLOAT PARSING)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JsonTok<'a> {
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    Colon,
    Comma,
    StringRaw(&'a str),
    NumberRaw(&'a str),
    True,
    False,
    Null,
}

fn lex_json(input: &str) -> Option<Vec<JsonTok<'_>>> {
    if input.is_empty() || input.len() > MAX_JSON_BYTES {
        return None;
    }
    let bytes = input.as_bytes();
    let mut i = 0usize;
    let mut tokens = Vec::new();
    while i < bytes.len() {
        match bytes[i] {
            b' ' | b'\t' | b'\r' | b'\n' => i += 1,
            b'{' => {
                tokens.push(JsonTok::LBrace);
                i += 1;
            }
            b'}' => {
                tokens.push(JsonTok::RBrace);
                i += 1;
            }
            b'[' => {
                tokens.push(JsonTok::LBracket);
                i += 1;
            }
            b']' => {
                tokens.push(JsonTok::RBracket);
                i += 1;
            }
            b':' => {
                tokens.push(JsonTok::Colon);
                i += 1;
            }
            b',' => {
                tokens.push(JsonTok::Comma);
                i += 1;
            }
            b'"' => {
                let start = i;
                i += 1;
                let mut closed = false;
                while i < bytes.len() {
                    let b = bytes[i];
                    if b < 0x20 {
                        return None; // Unescaped control char invalid in RFC 8259
                    }
                    if b == b'\\' {
                        i += 1;
                        let esc = *bytes.get(i)?;
                        match esc {
                            b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => i += 1,
                            b'u' => {
                                let hex = bytes.get(i + 1..i + 5)?;
                                if !hex.iter().all(|c| c.is_ascii_hexdigit()) {
                                    return None;
                                }
                                i += 5;
                            }
                            _ => return None,
                        }
                    } else if b == b'"' {
                        i += 1;
                        closed = true;
                        break;
                    } else {
                        i += 1;
                    }
                }
                if !closed {
                    return None;
                }
                tokens.push(JsonTok::StringRaw(&input[start..i]));
            }
            b'-' | b'0'..=b'9' => {
                let start = i;
                if bytes[i] == b'-' {
                    i += 1;
                }
                match bytes.get(i) {
                    Some(b'0') => i += 1,
                    Some(b'1'..=b'9') => {
                        i += 1;
                        while i < bytes.len() && bytes[i].is_ascii_digit() {
                            i += 1;
                        }
                    }
                    _ => return None,
                }
                if bytes.get(i) == Some(&b'.') {
                    i += 1;
                    if !bytes.get(i).is_some_and(u8::is_ascii_digit) {
                        return None;
                    }
                    while i < bytes.len() && bytes[i].is_ascii_digit() {
                        i += 1;
                    }
                }
                if matches!(bytes.get(i), Some(b'e' | b'E')) {
                    i += 1;
                    if matches!(bytes.get(i), Some(b'+' | b'-')) {
                        i += 1;
                    }
                    if !bytes.get(i).is_some_and(u8::is_ascii_digit) {
                        return None;
                    }
                    while i < bytes.len() && bytes[i].is_ascii_digit() {
                        i += 1;
                    }
                }
                tokens.push(JsonTok::NumberRaw(&input[start..i]));
            }
            b't' if bytes.get(i..i + 4) == Some(b"true") => {
                tokens.push(JsonTok::True);
                i += 4;
            }
            b'f' if bytes.get(i..i + 5) == Some(b"false") => {
                tokens.push(JsonTok::False);
                i += 5;
            }
            b'n' if bytes.get(i..i + 4) == Some(b"null") => {
                tokens.push(JsonTok::Null);
                i += 4;
            }
            _ => return None,
        }
    }
    if tokens.is_empty() {
        None
    } else {
        Some(tokens)
    }
}

fn format_json_tokens(tokens: &[JsonTok<'_>], pretty: bool) -> Option<String> {
    let mut pos = 0usize;
    let mut out = String::with_capacity(tokens.len() * 6);
    emit_json_value(tokens, &mut pos, 0, pretty, &mut out)?;
    if pos == tokens.len() {
        Some(out)
    } else {
        None
    }
}

fn push_indent(out: &mut String, depth: usize) {
    for _ in 0..depth {
        out.push_str("  ");
    }
}

fn emit_json_value(
    toks: &[JsonTok<'_>],
    pos: &mut usize,
    depth: usize,
    pretty: bool,
    out: &mut String,
) -> Option<()> {
    if depth > MAX_JSON_DEPTH {
        return None;
    }
    match *toks.get(*pos)? {
        JsonTok::StringRaw(s) => {
            *pos += 1;
            out.push_str(s);
            Some(())
        }
        JsonTok::NumberRaw(n) => {
            *pos += 1;
            out.push_str(n);
            Some(())
        }
        JsonTok::True => {
            *pos += 1;
            out.push_str("true");
            Some(())
        }
        JsonTok::False => {
            *pos += 1;
            out.push_str("false");
            Some(())
        }
        JsonTok::Null => {
            *pos += 1;
            out.push_str("null");
            Some(())
        }
        JsonTok::LBrace => {
            *pos += 1;
            if toks.get(*pos) == Some(&JsonTok::RBrace) {
                *pos += 1;
                out.push_str("{}");
                return Some(());
            }
            out.push('{');
            let mut first = true;
            loop {
                if !first {
                    out.push(',');
                }
                first = false;
                if pretty {
                    out.push('\n');
                    push_indent(out, depth + 1);
                }
                let JsonTok::StringRaw(key) = *toks.get(*pos)? else {
                    return None;
                };
                *pos += 1;
                out.push_str(key);
                if toks.get(*pos) != Some(&JsonTok::Colon) {
                    return None;
                }
                *pos += 1;
                if pretty {
                    out.push_str(": ");
                } else {
                    out.push(':');
                }
                emit_json_value(toks, pos, depth + 1, pretty, out)?;
                match toks.get(*pos) {
                    Some(JsonTok::Comma) => {
                        *pos += 1;
                    }
                    Some(JsonTok::RBrace) => {
                        *pos += 1;
                        if pretty {
                            out.push('\n');
                            push_indent(out, depth);
                        }
                        out.push('}');
                        return Some(());
                    }
                    _ => return None,
                }
            }
        }
        JsonTok::LBracket => {
            *pos += 1;
            if toks.get(*pos) == Some(&JsonTok::RBracket) {
                *pos += 1;
                out.push_str("[]");
                return Some(());
            }
            out.push('[');
            let mut first = true;
            loop {
                if !first {
                    out.push(',');
                }
                first = false;
                if pretty {
                    out.push('\n');
                    push_indent(out, depth + 1);
                }
                emit_json_value(toks, pos, depth + 1, pretty, out)?;
                match toks.get(*pos) {
                    Some(JsonTok::Comma) => {
                        *pos += 1;
                    }
                    Some(JsonTok::RBracket) => {
                        *pos += 1;
                        if pretty {
                            out.push('\n');
                            push_indent(out, depth);
                        }
                        out.push(']');
                        return Some(());
                    }
                    _ => return None,
                }
            }
        }
        _ => None,
    }
}

/// Token-preserving JSON prettifier (2-space indent, exact number lexemes & key order, `<= 1 MiB`).
pub fn json_prettify(input: &str) -> Option<String> {
    let toks = lex_json(input.trim())?;
    format_json_tokens(&toks, true)
}

/// Token-preserving JSON minifier (exact number lexemes & key order, `<= 1 MiB`).
pub fn json_minify(input: &str) -> Option<String> {
    let toks = lex_json(input.trim())?;
    format_json_tokens(&toks, false)
}

// ============================================================================
// 2. URL TRACKING STRIP + PERCENT ENCODE / DECODE
// ============================================================================

fn is_single_http_url(s: &str) -> bool {
    if s.len() < 10 || s.len() > 8192 || s.contains(char::is_whitespace) {
        return false;
    }
    let low = s.to_ascii_lowercase();
    let rest = if let Some(r) = low.strip_prefix("https://") {
        r
    } else if let Some(r) = low.strip_prefix("http://") {
        r
    } else {
        return false;
    };
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    !host.is_empty() && (host.contains('.') || host.starts_with("localhost"))
}

fn is_tracking_param(key: &str) -> bool {
    let low = key.to_ascii_lowercase();
    low.starts_with("utm_")
        || matches!(
            low.as_str(),
            "fbclid" | "gclid" | "mc_cid" | "mc_eid" | "igshid" | "si"
        )
}

/// Strips known tracking query parameters (`utm_*`, `fbclid`, `gclid`, `mc_cid`, `mc_eid`,
/// `igshid`, `si`) from a valid single `http(s)://` URL. Returns `None` if not a valid URL
/// or if no tracking parameter was present.
pub fn strip_url_tracking(url: &str) -> Option<String> {
    let trimmed = url.trim();
    if !is_single_http_url(trimmed) {
        return None;
    }
    let (before_frag, frag) = match trimmed.split_once('#') {
        Some((a, b)) => (a, Some(b)),
        None => (trimmed, None),
    };
    let (base, query) = before_frag.split_once('?')?;
    let mut kept = Vec::new();
    let mut removed_any = false;
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let key = pair.split_once('=').map_or(pair, |(k, _)| k);
        if is_tracking_param(key) {
            removed_any = true;
        } else {
            kept.push(pair);
        }
    }
    if !removed_any {
        return None;
    }
    let mut out = String::with_capacity(trimmed.len());
    out.push_str(base);
    if !kept.is_empty() {
        out.push('?');
        out.push_str(&kept.join("&"));
    }
    if let Some(f) = frag {
        out.push('#');
        out.push_str(f);
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Decodes `%XX` URL percent-encoding strictly into UTF-8.
pub fn url_percent_decode(input: &str) -> Option<String> {
    if input.len() > MAX_GENERAL_BYTES {
        return None;
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    let mut saw_escape = false;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hi = hex_nibble(*bytes.get(i + 1)?)?;
            let lo = hex_nibble(*bytes.get(i + 2)?)?;
            out.push((hi << 4) | lo);
            i += 3;
            saw_escape = true;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    if !saw_escape {
        return None;
    }
    String::from_utf8(out).ok()
}

/// RFC 3986 percent-encoding (preserves unreserved `A-Za-z0-9-_.~`).
pub fn url_percent_encode(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        }
    }
    out
}

// ============================================================================
// 3. BASE64 UTF-8 DECODE (BOUNDED, EXPLICIT, STRICTLY REJECTS JWT SECRETS)
// ============================================================================

fn looks_like_jwt(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 3
        && s.len() >= 36
        && parts[0].starts_with("eyJ")
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'=')))
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' | b'-' => Some(62),
        b'/' | b'_' => Some(63),
        _ => None,
    }
}

/// Decodes standard or URL-safe Base64 into valid printable UTF-8 text.
/// Strictly rejects JWT tokens (`eyJ...`), oversized inputs (`> 256 KiB`), and non-UTF-8/binary blobs.
pub fn base64_decode_utf8(input: &str) -> Option<String> {
    let s = input.trim();
    if s.len() < 8 || s.len() > MAX_BASE64_BYTES || looks_like_jwt(s) {
        return None;
    }
    // Reject inputs containing spaces/dots/slashes-as-paths except valid base64 chars
    if !s.bytes().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_' | b'=')
    }) {
        return None;
    }
    // Avoid false positives on plain words/identifiers without padding or base64 punctuation
    let has_b64_signal = s.ends_with('=')
        || s.contains(['+', '/'])
        || (s.len() >= 12
            && s.bytes().any(|b| b.is_ascii_uppercase())
            && s.bytes().any(|b| b.is_ascii_lowercase())
            && s.bytes().any(|b| b.is_ascii_digit()));
    if !has_b64_signal {
        return None;
    }

    let stripped = s.trim_end_matches('=');
    let pad = s.len() - stripped.len();
    if pad > 2 || stripped.contains('=') {
        return None;
    }
    if pad > 0 && !s.len().is_multiple_of(4) {
        return None;
    }
    let rem = stripped.len() % 4;
    if rem == 1 {
        return None;
    }

    let mut out = Vec::with_capacity((stripped.len() * 3) / 4);
    let bytes = stripped.as_bytes();
    let mut i = 0usize;
    while i + 4 <= bytes.len() {
        let a = b64_val(bytes[i])?;
        let b = b64_val(bytes[i + 1])?;
        let c = b64_val(bytes[i + 2])?;
        let d = b64_val(bytes[i + 3])?;
        out.push((a << 2) | (b >> 4));
        out.push((b << 4) | (c >> 2));
        out.push((c << 6) | d);
        i += 4;
    }
    if rem == 2 {
        let a = b64_val(bytes[i])?;
        let b = b64_val(bytes[i + 1])?;
        out.push((a << 2) | (b >> 4));
    } else if rem == 3 {
        let a = b64_val(bytes[i])?;
        let b = b64_val(bytes[i + 1])?;
        let c = b64_val(bytes[i + 2])?;
        out.push((a << 2) | (b >> 4));
        out.push((b << 4) | (c >> 2));
    }

    let text = String::from_utf8(out).ok()?;
    if text.is_empty()
        || text
            .chars()
            .any(|c| c == '\0' || (c.is_control() && !matches!(c, '\n' | '\r' | '\t')))
    {
        return None;
    }
    Some(text)
}

// ============================================================================
// 4. PATH SLASH FLIP (`C:\a\b` <-> `C:/a/b`)
// ============================================================================

/// Flips Windows backslashes `\` <-> POSIX forward slashes `/` on path-like strings.
/// Returns `Some((flipped, to_forward))` or `None` if not a path.
pub fn flip_path_slashes(input: &str) -> Option<(String, bool)> {
    let s = input.trim();
    if s.is_empty() || s.len() > 1024 || s.contains(['\r', '\n']) || is_single_http_url(s) {
        return None;
    }
    let b = s.as_bytes();
    let is_drive_win = b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\';
    let is_drive_posix = b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'/';
    let is_unc = s.starts_with(r"\\") && s.len() > 3;
    let is_rel_win = s.starts_with(r".\") || s.starts_with(r"..\");
    let is_rel_posix = s.starts_with("./") || s.starts_with("../");
    let is_abs_posix = s.starts_with('/') && s.len() > 2 && !s.starts_with("//") && !s.contains("://");

    if is_drive_win || is_unc || is_rel_win || (s.contains('\\') && !s.contains('/')) {
        // Require a genuine path pattern if not drive/unc/rel
        if !(is_drive_win || is_unc || is_rel_win) && (s.contains('"') || s.contains('{')) {
            return None;
        }
        return Some((s.replace('\\', "/"), true));
    }
    if is_drive_posix || is_rel_posix || is_abs_posix {
        return Some((s.replace('/', "\\"), false));
    }
    None
}

// ============================================================================
// 5. CASE TRANSFORMS (`snake_case`, `camelCase`, `PascalCase`, `kebab-case`, `UPPER`, `lower`)
// ============================================================================

fn is_case_transform_candidate(s: &str) -> bool {
    if s.len() < 2 || s.len() > 256 || s.contains(['\r', '\n', '{', '}', '[', ']']) {
        return false;
    }
    if is_single_http_url(s) || flip_path_slashes(s).is_some() {
        return false;
    }
    let has_alpha = s.chars().any(|c| c.is_alphabetic());
    let valid_chars = s
        .chars()
        .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | ' ' | '.'));
    has_alpha && valid_chars
}

/// Splits an identifier or short phrase into lowercase words across `_`, `-`, spaces,
/// dots, camelCase boundaries (`fooBar`), and acronym transitions (`HTTPServer` -> `http`, `server`).
pub fn split_words(s: &str) -> Vec<String> {
    let chars: Vec<char> = s.chars().collect();
    let mut words = Vec::new();
    let mut cur = String::new();
    for (i, &ch) in chars.iter().enumerate() {
        if matches!(ch, '_' | '-' | ' ' | '.' | '\t') {
            if !cur.is_empty() {
                words.push(cur.to_lowercase());
                cur.clear();
            }
            continue;
        }
        if !cur.is_empty() && ch.is_uppercase() {
            let prev = chars[i - 1];
            let next_is_lower = chars.get(i + 1).is_some_and(|c| c.is_lowercase());
            if prev.is_lowercase() || prev.is_ascii_digit() || (prev.is_uppercase() && next_is_lower) {
                words.push(cur.to_lowercase());
                cur.clear();
            }
        }
        cur.push(ch);
    }
    if !cur.is_empty() {
        words.push(cur.to_lowercase());
    }
    words
}

fn capitalize_word(w: &str) -> String {
    let mut chars = w.chars();
    let Some(first) = chars.next() else {
        return String::new();
    };
    let mut out = String::with_capacity(w.len());
    for c in first.to_uppercase() {
        out.push(c);
    }
    out.push_str(chars.as_str());
    out
}

pub fn to_snake_case(s: &str) -> String {
    split_words(s).join("_")
}

pub fn to_kebab_case(s: &str) -> String {
    split_words(s).join("-")
}

pub fn to_pascal_case(s: &str) -> String {
    split_words(s)
        .into_iter()
        .map(|w| capitalize_word(&w))
        .collect::<Vec<_>>()
        .join("")
}

pub fn to_camel_case(s: &str) -> String {
    let words = split_words(s);
    let mut out = String::new();
    for (i, w) in words.into_iter().enumerate() {
        if i == 0 {
            out.push_str(&w);
        } else {
            out.push_str(&capitalize_word(&w));
        }
    }
    out
}

// ============================================================================
// 6. WHITESPACE / EOL NORMALIZE
// ============================================================================

/// Normalizes CRLF/CR line endings to LF, strips trailing spaces/tabs on every line,
/// collapses runs of >1 blank lines, and trims outer blank edges.
pub fn normalize_whitespace_eol(input: &str) -> Option<String> {
    if input.is_empty() || input.len() > MAX_GENERAL_BYTES {
        return None;
    }
    let lf = input.replace("\r\n", "\n").replace('\r', "\n");
    let mut out_lines: Vec<&str> = Vec::new();
    let mut prev_blank = false;
    for line in lf.split('\n') {
        let trimmed_end = line.trim_end_matches([' ', '\t']);
        if trimmed_end.is_empty() {
            if !out_lines.is_empty() && !prev_blank {
                out_lines.push("");
                prev_blank = true;
            }
        } else {
            out_lines.push(trimmed_end);
            prev_blank = false;
        }
    }
    while out_lines.last() == Some(&"") {
        out_lines.pop();
    }
    let joined = if out_lines.len() == 1 {
        out_lines[0].trim_start_matches([' ', '\t']).to_string()
    } else {
        out_lines.join("\n")
    };
    (joined != input && !joined.is_empty()).then_some(joined)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_prettify_and_minify_preserve_exact_floats_i64_and_key_order() {
        // Golden test: `1.0` MUST stay `1.0`, 64-bit int `9007199254740993` MUST NOT round to f64,
        // and key order (`z` before `a`) MUST remain untouched!
        let src = r#"{"z":1.0,"big":9007199254740993,"neg":-9223372036854775808,"exp":1.50e+10,"a":[true,false,null,{}],"empty":[]}"#;
        let pretty = json_prettify(src).expect("prettify golden json");
        assert!(pretty.contains("\"z\": 1.0"));
        assert!(pretty.contains("\"big\": 9007199254740993"));
        assert!(pretty.contains("\"neg\": -9223372036854775808"));
        assert!(pretty.contains("\"exp\": 1.50e+10"));
        assert!(pretty.find("\"z\"").unwrap() < pretty.find("\"a\"").unwrap());

        let mini = json_minify(&pretty).expect("minify golden json");
        assert_eq!(mini, src);

        // Invalid JSON rejected strictly
        assert_eq!(json_prettify(r#"{"a": 1,}"#), None);
        assert_eq!(json_prettify(r#"{a: 1}"#), None);
        assert_eq!(json_minify(r#"{"a": 01}"#), None);
    }

    #[test]
    fn url_tracking_strip_and_percent_codec() {
        let dirty = "https://example.com/post?id=42&utm_source=twitter&utm_medium=social&fbclid=abc123&gclid=xyz&si=track&lang=en#sec2";
        let clean = strip_url_tracking(dirty).expect("strip tracking");
        assert_eq!(clean, "https://example.com/post?id=42&lang=en#sec2");

        let only_tracking = "https://example.com/watch?utm_campaign=launch&igshid=999&mc_cid=1&mc_eid=2";
        assert_eq!(
            strip_url_tracking(only_tracking).as_deref(),
            Some("https://example.com/watch")
        );

        assert_eq!(strip_url_tracking("https://example.com/clean?id=7"), None);
        assert_eq!(strip_url_tracking("not a url?utm_source=x"), None);

        assert_eq!(
            url_percent_decode("hello%20world%21%20%D0%9F%D1%80%D0%B8%D0%B2%D0%B5%D1%82").as_deref(),
            Some("hello world! Привет")
        );
        assert_eq!(url_percent_encode("hello world!"), "hello%20world%21");
    }

    #[test]
    fn base64_decodes_utf8_and_strictly_rejects_jwts() {
        assert_eq!(
            base64_decode_utf8("SGVsbG8sIHdvcmxkIQ==").as_deref(),
            Some("Hello, world!")
        );
        // URL-safe base64 without padding
        assert_eq!(
            base64_decode_utf8("eyJhIjoxfQ==").as_deref(),
            Some(r#"{"a":1}"#)
        );
        // JWT tokens MUST NEVER be decoded!
        let fake_jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
        assert_eq!(base64_decode_utf8(fake_jwt), None);
        // Plain English word should not false-trigger
        assert_eq!(base64_decode_utf8("HelloWorld"), None);
    }

    #[test]
    fn path_slash_flip_and_case_and_whitespace_transforms() {
        assert_eq!(
            flip_path_slashes(r"C:\Users\dev\project\main.rs"),
            Some(("C:/Users/dev/project/main.rs".into(), true))
        );
        assert_eq!(
            flip_path_slashes("C:/Users/dev/project/main.rs"),
            Some((r"C:\Users\dev\project\main.rs".into(), false))
        );
        assert_eq!(flip_path_slashes("https://example.com/a/b"), None);

        assert_eq!(to_snake_case("HTTPServerConfig"), "http_server_config");
        assert_eq!(to_camel_case("http_server_config"), "httpServerConfig");
        assert_eq!(to_pascal_case("http-server-config"), "HttpServerConfig");
        assert_eq!(to_kebab_case("myAwesomeWidget"), "my-awesome-widget");

        assert_eq!(
            normalize_whitespace_eol("line1  \r\n\r\n\r\nline2\t\r\n"),
            Some("line1\n\nline2".into())
        );
    }

    #[test]
    fn suggest_transforms_is_bounded_to_five_and_ranks_correctly() {
        let offers = suggest_transforms("myAwesomeVariable", false);
        assert!(!offers.is_empty() && offers.len() <= 5);
        assert!(offers.iter().any(|o| o.output == "my_awesome_variable"));

        let json_offers = suggest_transforms(r#"{"a":1.0,"b":2}"#, false);
        assert_eq!(json_offers[0].id, "json-pretty");
        assert!(json_offers[0].output.contains("1.0"));
    }
}
