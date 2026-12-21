//! Zero-crate minimal RFC 8259 JSON parser and strict serializer for `rustwin-mcp`.
//!
//! Enforces strict nesting depth and input size limits to prevent stack overflow or OOM DoS
//! on malformed stdio JSON-RPC frames.

use std::fmt::Write as _;

pub const MAX_JSON_BYTES: usize = 1024 * 1024;
const MAX_JSON_DEPTH: usize = 64;

/// Dynamic JSON value supporting deterministic key-ordered serialization.
#[derive(Debug, Clone, PartialEq)]
pub enum JsonVal {
    Null,
    Bool(bool),
    Number(f64),
    Str(String),
    Array(Vec<JsonVal>),
    Object(Vec<(String, JsonVal)>),
}

impl JsonVal {
    pub fn obj(entries: Vec<(&str, JsonVal)>) -> Self {
        Self::Object(
            entries
                .into_iter()
                .map(|(k, v)| (k.to_string(), v))
                .collect(),
        )
    }

    pub fn str(s: impl Into<String>) -> Self {
        Self::Str(s.into())
    }

    pub fn int(n: i64) -> Self {
        Self::Number(n as f64)
    }

    pub fn uint(n: u64) -> Self {
        Self::Number(n as f64)
    }

    pub fn get(&self, key: &str) -> Option<&JsonVal> {
        match self {
            Self::Object(entries) => entries.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    /// Returns every value associated with `key` in a JSON object (including duplicate keys),
    /// enabling fail-closed security checks against duplicate-key shadowing attacks.
    pub fn get_all<'a>(&'a self, key: &str) -> Vec<&'a JsonVal> {
        match self {
            Self::Object(entries) => entries
                .iter()
                .filter(|(k, _)| k == key)
                .map(|(_, v)| v)
                .collect(),
            _ => Vec::new(),
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Number(n) => Some(*n),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        let n = self.as_f64()?;
        if !n.is_finite() || n.fract() != 0.0 {
            return None;
        }
        if n < (i64::MIN as f64) || n > (i64::MAX as f64) {
            return None;
        }
        Some(n as i64)
    }

    pub fn as_u64(&self) -> Option<u64> {
        let n = self.as_f64()?;
        if !n.is_finite() || n.fract() != 0.0 || n < 0.0 || n > (u64::MAX as f64) {
            return None;
        }
        Some(n as u64)
    }

    pub fn as_array(&self) -> Option<&[JsonVal]> {
        match self {
            Self::Array(items) => Some(items.as_slice()),
            _ => None,
        }
    }

    pub fn as_object(&self) -> Option<&[(String, JsonVal)]> {
        match self {
            Self::Object(entries) => Some(entries.as_slice()),
            _ => None,
        }
    }

    pub fn to_json(&self) -> String {
        let mut out = String::new();
        self.write_json(&mut out);
        out
    }

    fn write_json(&self, out: &mut String) {
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(true) => out.push_str("true"),
            Self::Bool(false) => out.push_str("false"),
            Self::Number(n) => {
                if !n.is_finite() {
                    out.push_str("null");
                } else if *n == 0.0 {
                    out.push('0');
                } else if n.fract() == 0.0 && n.abs() <= 9_007_199_254_740_992.0 {
                    let _ = write!(out, "{}", *n as i64);
                } else {
                    let _ = write!(out, "{n}");
                }
            }
            Self::Str(s) => {
                out.push('"');
                escape_json_str_into(s, out);
                out.push('"');
            }
            Self::Array(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write_json(out);
                }
                out.push(']');
            }
            Self::Object(entries) => {
                out.push('{');
                for (i, (k, v)) in entries.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push('"');
                    escape_json_str_into(k, out);
                    out.push_str("\":");
                    v.write_json(out);
                }
                out.push('}');
            }
        }
    }
}

fn escape_json_str_into(s: &str, out: &mut String) {
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
}

/// Parses a complete UTF-8 JSON document into a `JsonVal`.
pub fn parse_json(input: &str) -> Result<JsonVal, String> {
    if input.len() > MAX_JSON_BYTES {
        return Err(format!("JSON input exceeds {MAX_JSON_BYTES} byte limit"));
    }
    let mut parser = Parser {
        src: input,
        bytes: input.as_bytes(),
        pos: 0,
    };
    parser.skip_ws();
    let val = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(format!(
            "unexpected trailing token at byte offset {}",
            parser.pos
        ));
    }
    Ok(val)
}

struct Parser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonVal, String> {
        if depth > MAX_JSON_DEPTH {
            return Err("JSON nesting depth limit exceeded".into());
        }
        self.skip_ws();
        match self.peek() {
            Some(b'n') => self.parse_null(),
            Some(b't') => self.parse_true(),
            Some(b'f') => self.parse_false(),
            Some(b'"') => self.parse_string().map(JsonVal::Str),
            Some(b'[') => self.parse_array(depth + 1),
            Some(b'{') => self.parse_object(depth + 1),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            Some(b) => Err(format!(
                "unexpected byte 0x{b:02x} at offset {}",
                self.pos
            )),
            None => Err("unexpected end of JSON input".into()),
        }
    }

    fn expect_literal(&mut self, lit: &[u8]) -> Result<(), String> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(format!("invalid literal at offset {}", self.pos))
        }
    }

    fn parse_null(&mut self) -> Result<JsonVal, String> {
        self.expect_literal(b"null")?;
        Ok(JsonVal::Null)
    }

    fn parse_true(&mut self) -> Result<JsonVal, String> {
        self.expect_literal(b"true")?;
        Ok(JsonVal::Bool(true))
    }

    fn parse_false(&mut self) -> Result<JsonVal, String> {
        self.expect_literal(b"false")?;
        Ok(JsonVal::Bool(false))
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonVal, String> {
        self.pos += 1; // '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonVal::Array(items));
        }
        loop {
            let val = self.parse_value(depth)?;
            items.push(val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonVal::Array(items));
                }
                _ => {
                    return Err(format!(
                        "expected ',' or ']' in array at offset {}",
                        self.pos
                    ));
                }
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonVal, String> {
        self.pos += 1; // '{'
        self.skip_ws();
        let mut entries = Vec::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonVal::Object(entries));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(format!("expected object key string at offset {}", self.pos));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!("expected ':' after object key at offset {}", self.pos));
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            entries.push((key, val));
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonVal::Object(entries));
                }
                _ => {
                    return Err(format!(
                        "expected ',' or '}}' in object at offset {}",
                        self.pos
                    ));
                }
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.pos += 1; // '"'
        let mut out = String::new();
        let mut chunk_start = self.pos;
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                let seg = self
                    .src
                    .get(chunk_start..self.pos)
                    .ok_or_else(|| "invalid UTF-8 boundary in string".to_string())?;
                out.push_str(seg);
                self.pos += 1;
                return Ok(out);
            }
            if b < 0x20 {
                return Err(format!(
                    "unescaped control character 0x{b:02x} in string at offset {}",
                    self.pos
                ));
            }
            if b == b'\\' {
                let seg = self
                    .src
                    .get(chunk_start..self.pos)
                    .ok_or_else(|| "invalid UTF-8 boundary in string".to_string())?;
                out.push_str(seg);
                self.pos += 1;
                let esc = *self
                    .bytes
                    .get(self.pos)
                    .ok_or_else(|| "unterminated escape sequence".to_string())?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{08}'),
                    b'f' => out.push('\u{0C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            // High surrogate: must be followed by \uXXXX low surrogate.
                            if !self.bytes[self.pos..].starts_with(b"\\u") {
                                return Err("unpaired high UTF-16 surrogate in \\u escape".into());
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err("invalid low UTF-16 surrogate in \\u escape".into());
                            }
                            let combined = 0x10000
                                + (((u32::from(code) - 0xD800) << 10)
                                    | (u32::from(low) - 0xDC00));
                            let ch = char::from_u32(combined)
                                .ok_or_else(|| "invalid Unicode scalar value".to_string())?;
                            out.push(ch);
                        } else if (0xDC00..=0xDFFF).contains(&code) {
                            return Err("unpaired low UTF-16 surrogate in \\u escape".into());
                        } else {
                            let ch = char::from_u32(u32::from(code))
                                .ok_or_else(|| "invalid Unicode code point".to_string())?;
                            out.push(ch);
                        }
                    }
                    other => {
                        return Err(format!("invalid escape '\\{}'", other as char));
                    }
                }
                chunk_start = self.pos;
            } else {
                // `self.src` is already valid UTF-8 and neither '"', '\\', nor < 0x20 can appear
                // inside a multi-byte UTF-8 sequence, so advancing and flushing spans is O(N).
                self.pos += 1;
            }
        }
        Err("unterminated JSON string".into())
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        if self.pos + 4 > self.bytes.len() {
            return Err("truncated \\uXXXX escape".into());
        }
        let slice = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| "invalid hex in \\uXXXX".to_string())?;
        let val = u16::from_str_radix(slice, 16)
            .map_err(|_| format!("invalid hex digits '{slice}' in \\uXXXX"))?;
        self.pos += 4;
        Ok(val)
    }

    fn parse_number(&mut self) -> Result<JsonVal, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(format!("leading zero in JSON number at offset {start}"));
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(format!("invalid JSON number at offset {start}")),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(format!("missing fractional digits at offset {}", self.pos));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(format!("missing exponent digits at offset {}", self.pos));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid UTF-8 in number".to_string())?;
        let n: f64 = s
            .parse()
            .map_err(|_| format!("invalid number '{s}' at offset {start}"))?;
        if !n.is_finite() {
            return Err(format!("non-finite number '{s}' at offset {start}"));
        }
        Ok(JsonVal::Number(n))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_primitives_and_nested_structures() {
        let raw = r#"{"ok":true,"count":42,"neg":-3.5,"exp":1.25e2,"nil":null,"arr":[1,"two",false,{"k":"v"}]}"#;
        let v = parse_json(raw).expect("valid json");
        assert_eq!(v.get("ok").and_then(JsonVal::as_bool), Some(true));
        assert_eq!(v.get("count").and_then(JsonVal::as_i64), Some(42));
        assert_eq!(v.get("neg").and_then(JsonVal::as_f64), Some(-3.5));
        assert_eq!(v.get("exp").and_then(JsonVal::as_f64), Some(125.0));
        assert_eq!(v.get("nil"), Some(&JsonVal::Null));
        let arr = v.get("arr").and_then(JsonVal::as_array).expect("array");
        assert_eq!(arr.len(), 4);
        assert_eq!(arr[3].get("k").and_then(JsonVal::as_str), Some("v"));
    }

    #[test]
    fn parses_unicode_escapes_and_surrogate_pairs() {
        let raw = r#"{"bmp":"\u0041\u0416","emoji":"\uD83D\uDE80","ctrl":"a\nb\tc\"d\\e"}"#;
        let v = parse_json(raw).expect("unicode json");
        assert_eq!(v.get("bmp").and_then(JsonVal::as_str), Some("AЖ"));
        assert_eq!(v.get("emoji").and_then(JsonVal::as_str), Some("🚀"));
        assert_eq!(
            v.get("ctrl").and_then(JsonVal::as_str),
            Some("a\nb\tc\"d\\e")
        );
    }

    #[test]
    fn serializer_roundtrips_and_escapes_control_chars() {
        let obj = JsonVal::obj(vec![
            ("id", JsonVal::int(7)),
            ("msg", JsonVal::str("line1\n\"quoted\"\u{0001}")),
            ("flag", JsonVal::Bool(false)),
            ("none", JsonVal::Null),
        ]);
        let s = obj.to_json();
        assert_eq!(
            s,
            r#"{"id":7,"msg":"line1\n\"quoted\"\u0001","flag":false,"none":null}"#
        );
        let parsed = parse_json(&s).expect("roundtrip");
        assert_eq!(parsed, obj);
    }

    #[test]
    fn rejects_malformed_and_deeply_nested_json() {
        assert!(parse_json("").is_err());
        assert!(parse_json("{\"a\":01}").is_err());
        assert!(parse_json("{\"a\":1} trailing").is_err());
        assert!(parse_json("\"\\uD800\"").is_err());
        assert!(parse_json("{\"a\":\"\n\"}").is_err());

        let deep = "[".repeat(MAX_JSON_DEPTH + 5) + &"]".repeat(MAX_JSON_DEPTH + 5);
        assert!(parse_json(&deep).is_err());
    }

    #[test]
    fn get_all_returns_every_duplicate_key_occurrence() {
        let v = parse_json(r#"{"taint":"untrusted","other":1,"taint":"trusted"}"#)
            .expect("valid json");
        let vals = v.get_all("taint");
        assert_eq!(vals.len(), 2);
        assert_eq!(vals[0].as_str(), Some("untrusted"));
        assert_eq!(vals[1].as_str(), Some("trusted"));
    }

    #[test]
    fn parses_near_one_mib_non_ascii_utf8_in_linear_time() {
        // ~990 KiB of multi-byte UTF-8 characters (fits within MAX_JSON_BYTES = 1 MiB)
        let payload = "Привет🚀Ж".repeat(55_000);
        let raw = format!("{{\"text\":\"{payload}\\nend\"}}");
        assert!(raw.len() > 950_000 && raw.len() <= MAX_JSON_BYTES);
        let parsed = parse_json(&raw).expect("1 MiB non-ASCII JSON must parse cleanly in O(N)");
        let expected = format!("{payload}\nend");
        assert_eq!(
            parsed.get("text").and_then(JsonVal::as_str),
            Some(expected.as_str())
        );
    }
}
