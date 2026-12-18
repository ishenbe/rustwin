//! Pure-Rust text utilities for `RustWin Pad`: encoding detection (UTF-8 / UTF-16 LE / BE),
//! RichEdit 1:1 CR offset normalization, UTF-16 cursor line/column computation, and
//! case-insensitive forward/backward search.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineEnding {
    Crlf,
    Lf,
}

impl LineEnding {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Crlf => "CRLF",
            Self::Lf => "LF",
        }
    }
}

pub fn detect_line_ending(raw: &str) -> LineEnding {
    let mut crlf = 0usize;
    let mut lf_only = 0usize;
    let bytes = raw.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i] == b'\n' {
            if i > 0 && bytes[i - 1] == b'\r' {
                crlf += 1;
            } else {
                lf_only += 1;
            }
        }
    }
    if lf_only > crlf {
        LineEnding::Lf
    } else {
        LineEnding::Crlf
    }
}

/// Detected text encoding label, line ending, and decoded UTF-8 string (normalized to `\r\n` for Win32 RichEdit).
pub fn decode_file_bytes_with_eol(bytes: &[u8]) -> (String, &'static str, LineEnding) {
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        let s = String::from_utf8_lossy(&bytes[3..]).into_owned();
        let eol = detect_line_ending(&s);
        return (normalize_crlf(&s), "UTF-8 BOM", eol);
    }
    if bytes.starts_with(&[0xFF, 0xFE]) && bytes.len() >= 2 {
        let units: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        let s = String::from_utf16_lossy(&units);
        let eol = detect_line_ending(&s);
        return (normalize_crlf(&s), "UTF-16 LE", eol);
    }
    if bytes.starts_with(&[0xFE, 0xFF]) && bytes.len() >= 2 {
        let units: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_be_bytes(*c))
            .collect();
        let s = String::from_utf16_lossy(&units);
        let eol = detect_line_ending(&s);
        return (normalize_crlf(&s), "UTF-16 BE", eol);
    }
    match std::str::from_utf8(bytes) {
        Ok(s) => (normalize_crlf(s), "UTF-8", detect_line_ending(s)),
        Err(_) => {
            let s = String::from_utf8_lossy(bytes).into_owned();
            let eol = detect_line_ending(&s);
            (normalize_crlf(&s), "UTF-8 (lossy)", eol)
        }
    }
}

/// Encodes editor text back into the original encoding & line-ending format without corrupting UTF-16 or LF files.
pub fn encode_file_bytes(content: &str, encoding: &str, eol: LineEnding) -> Vec<u8> {
    let normalized: std::borrow::Cow<'_, str> = match eol {
        LineEnding::Crlf => normalize_crlf_cow(content),
        LineEnding::Lf => normalize_lf_cow(content),
    };
    match encoding {
        "UTF-8 BOM" => {
            let mut out = Vec::with_capacity(3 + normalized.len());
            out.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
            out.extend_from_slice(normalized.as_bytes());
            out
        }
        "UTF-16 LE" => {
            let mut out = Vec::with_capacity(2 + normalized.len() * 2);
            out.extend_from_slice(&[0xFF, 0xFE]);
            for u in normalized.encode_utf16() {
                out.extend_from_slice(&u.to_le_bytes());
            }
            out
        }
        "UTF-16 BE" => {
            let mut out = Vec::with_capacity(2 + normalized.len() * 2);
            out.extend_from_slice(&[0xFE, 0xFF]);
            for u in normalized.encode_utf16() {
                out.extend_from_slice(&u.to_be_bytes());
            }
            out
        }
        _ => normalized.into_owned().into_bytes(),
    }
}

/// Parses a `find => replacement` or `find -> replacement` command from the Replace bar.
pub fn parse_replace_spec(raw: &str) -> Option<(&str, &str)> {
    raw.split_once("=>")
        .or_else(|| raw.split_once("->"))
        .map(|(a, b)| (a.trim(), b.trim()))
        .filter(|(a, _)| !a.is_empty())
}

/// Linear O(N) case-insensitive replace-all preserving original non-matching text.
/// Uses a zero-overhead ASCII byte scan when `needle` is pure ASCII and a single-pass Unicode
/// lowercase span scan otherwise (replaces previous O(K*N) repeated `find_utf16` calls).
pub fn replace_all_ci(text: &str, needle: &str, replacement: &str) -> (String, usize) {
    if needle.is_empty() || text.is_empty() {
        return (text.to_string(), 0);
    }
    // Fast O(N) ASCII path (handles 95%+ of code/log edits with 0 Vec<char> allocation)
    if needle.is_ascii() {
        let tb = text.as_bytes();
        let nb = needle.as_bytes();
        let nlen = nb.len();
        if nlen > tb.len() {
            return (text.to_string(), 0);
        }
        let first_lo = nb[0].to_ascii_lowercase();
        let first_hi = nb[0].to_ascii_uppercase();
        let mut out = String::with_capacity(text.len());
        let mut last = 0usize;
        let mut i = 0usize;
        let mut count = 0usize;
        while i + nlen <= tb.len() {
            let b = tb[i];
            if (b == first_lo || b == first_hi)
                && tb[i..i + nlen].eq_ignore_ascii_case(nb)
                && text.is_char_boundary(i)
                && text.is_char_boundary(i + nlen)
            {
                out.push_str(&text[last..i]);
                out.push_str(replacement);
                count += 1;
                i += nlen;
                last = i;
            } else {
                i += 1;
            }
        }
        if count == 0 {
            return (text.to_string(), 0);
        }
        out.push_str(&text[last..]);
        return (out, count);
    }

    // Single-pass O(N) Unicode path (Cyrillic / multi-char case foldings)
    let ned_lower: Vec<char> = needle.chars().flat_map(char::to_lowercase).collect();
    if ned_lower.is_empty() {
        return (text.to_string(), 0);
    }
    let mut hay_lower: Vec<char> = Vec::with_capacity(text.len());
    let mut char_byte_span: Vec<(usize, usize)> = Vec::with_capacity(text.len());
    for (byte_off, ch) in text.char_indices() {
        let next_off = byte_off + ch.len_utf8();
        for lc in ch.to_lowercase() {
            hay_lower.push(lc);
            char_byte_span.push((byte_off, next_off));
        }
    }
    if ned_lower.len() > hay_lower.len() {
        return (text.to_string(), 0);
    }
    let mut out = String::with_capacity(text.len());
    let mut last_byte = 0usize;
    let mut idx = 0usize;
    let mut count = 0usize;
    while idx + ned_lower.len() <= hay_lower.len() {
        if hay_lower[idx..idx + ned_lower.len()] == ned_lower[..] {
            let start_b = char_byte_span[idx].0;
            let end_b = char_byte_span[idx + ned_lower.len() - 1].1;
            if start_b >= last_byte && end_b > start_b {
                out.push_str(&text[last_byte..start_b]);
                out.push_str(replacement);
                last_byte = end_b;
                count += 1;
                idx += ned_lower.len();
                continue;
            }
        }
        idx += 1;
    }
    if count == 0 {
        return (text.to_string(), 0);
    }
    out.push_str(&text[last_byte..]);
    (out, count)
}

fn normalize_crlf_cow(s: &str) -> std::borrow::Cow<'_, str> {
    let b = s.as_bytes();
    let mut needs = false;
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\r' {
            if i + 1 < b.len() && b[i + 1] == b'\n' {
                i += 2;
                continue;
            }
            needs = true;
            break;
        }
        if b[i] == b'\n' {
            needs = true;
            break;
        }
        i += 1;
    }
    if !needs {
        return std::borrow::Cow::Borrowed(s);
    }
    std::borrow::Cow::Owned(normalize_crlf(s))
}

fn normalize_lf_cow(s: &str) -> std::borrow::Cow<'_, str> {
    if !s.as_bytes().contains(&b'\r') {
        return std::borrow::Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\r' {
            if chars.peek() == Some(&'\n') {
                chars.next();
            }
            out.push('\n');
        } else {
            out.push(ch);
        }
    }
    std::borrow::Cow::Owned(out)
}

/// Detected text encoding label and decoded UTF-8 string (normalized to `\r\n` for Win32 RichEdit).
#[allow(dead_code)]
pub fn decode_file_bytes(bytes: &[u8]) -> (String, &'static str) {
    let (s, enc, _) = decode_file_bytes_with_eol(bytes);
    (s, enc)
}

/// Normalizes lone `\n` or `\r` line endings into `\r\n` for consistent Win32 editing/saving.
pub fn normalize_crlf(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + s.len() / 32);
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                out.push_str("\r\n");
            }
            '\n' => out.push_str("\r\n"),
            other => out.push(other),
        }
    }
    out
}

/// Converts a `WM_GETTEXT` UTF-16 buffer (where `RICHEDIT50W` emits `\r\n` = 2 units per line)
/// into RichEdit's internal character-index space (`\r` = 1 unit per line) so `EM_EXGETSEL` /
/// `EM_EXSETSEL`, cursor `Ln/Col`, `Find`, and `GoTo` stay 1:1 synchronized on every line.
pub fn strip_crlf_for_richedit(buf: &[u16]) -> Vec<u16> {
    let mut out = Vec::with_capacity(buf.len());
    let mut i = 0;
    while i < buf.len() {
        let ch = buf[i];
        out.push(ch);
        if ch == b'\r' as u16 && i + 1 < buf.len() && buf[i + 1] == b'\n' as u16 {
            i += 2;
        } else {
            i += 1;
        }
    }
    out
}

/// Computes 1-based `(line, column, total_lines)` from a UTF-16 code-unit buffer and caret index.
pub fn cursor_line_col_utf16(buf: &[u16], caret_utf16: usize) -> (usize, usize, usize) {
    let clamped = caret_utf16.min(buf.len());
    let mut line = 1usize;
    let mut col = 1usize;
    let mut total_lines = 1usize;
    let mut i = 0usize;
    while i < buf.len() {
        let ch = buf[i];
        let is_break = if ch == b'\r' as u16 {
            if i + 1 < buf.len() && buf[i + 1] == b'\n' as u16 {
                if i < clamped {
                    line += 1;
                    col = 1;
                }
                total_lines += 1;
                i += 2;
                continue;
            }
            true
        } else {
            ch == b'\n' as u16
        };
        if is_break {
            total_lines += 1;
            if i < clamped {
                line += 1;
                col = 1;
            }
        } else if i < clamped {
            col += 1;
        }
        i += 1;
    }
    (line, col, total_lines)
}

/// Case-insensitive search in a UTF-16 buffer returning `(start_utf16, end_utf16)` match range.
/// Wraps around the buffer automatically (including backwards from `from_pos == 0`).
pub fn find_utf16(
    haystack: &[u16],
    needle: &str,
    from_pos: usize,
    backwards: bool,
) -> Option<(usize, usize)> {
    if needle.is_empty() || haystack.is_empty() {
        return None;
    }
    let hay_str = String::from_utf16_lossy(haystack);
    let hay_lower: Vec<char> = hay_str.chars().flat_map(char::to_lowercase).collect();
    let ned_lower: Vec<char> = needle.chars().flat_map(char::to_lowercase).collect();
    if ned_lower.is_empty() || ned_lower.len() > hay_lower.len() {
        return None;
    }

    // Track exact UTF-16 span [start, end) per lowercased char so multi-char case foldings never collapse width.
    let mut char_u16_span: Vec<(usize, usize)> = Vec::with_capacity(hay_lower.len());
    let mut u16_off = 0usize;
    for ch in hay_str.chars() {
        let u16_len = ch.len_utf16();
        for _ in ch.to_lowercase() {
            char_u16_span.push((u16_off, u16_off + u16_len));
        }
        u16_off += u16_len;
    }

    let max_start = hay_lower.len() - ned_lower.len();
    let start_char_idx = char_u16_span
        .partition_point(|&(start, _)| start < from_pos)
        .min(hay_lower.len());

    let matches_at = |idx: usize| hay_lower[idx..idx + ned_lower.len()] == ned_lower[..];

    let found_idx = if backwards {
        if start_char_idx == 0 {
            (0..=max_start).rev().find(|&i| matches_at(i))
        } else {
            let limit = (start_char_idx - 1).min(max_start);
            (0..=limit)
                .rev()
                .find(|&i| matches_at(i))
                .or_else(|| (limit + 1..=max_start).rev().find(|&i| matches_at(i)))
        }
    } else {
        let begin = start_char_idx.min(max_start + 1);
        (begin..=max_start)
            .find(|&i| matches_at(i))
            .or_else(|| (0..begin.min(max_start + 1)).find(|&i| matches_at(i)))
    }?;

    let start_u16 = char_u16_span[found_idx].0;
    let end_u16 = char_u16_span[found_idx + ned_lower.len() - 1].1;
    Some((start_u16, end_u16))
}

/// Computes the UTF-16 start offset of a 1-based line number in `buf`.
pub fn line_start_utf16(buf: &[u16], target_line_1based: usize) -> usize {
    if target_line_1based <= 1 {
        return 0;
    }
    let mut cur_line = 1usize;
    let mut i = 0usize;
    while i < buf.len() {
        if cur_line == target_line_1based {
            return i;
        }
        if buf[i] == b'\r' as u16 {
            cur_line += 1;
            if i + 1 < buf.len() && buf[i + 1] == b'\n' as u16 {
                i += 2;
            } else {
                i += 1;
            }
        } else if buf[i] == b'\n' as u16 {
            cur_line += 1;
            i += 1;
        } else {
            i += 1;
        }
    }
    buf.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_utf8_bom_and_utf16_le_be() {
        let (s1, enc1) = decode_file_bytes(b"\xEF\xBB\xBFhello\nworld");
        assert_eq!(enc1, "UTF-8 BOM");
        assert_eq!(s1, "hello\r\nworld");

        let mut le = vec![0xFFu8, 0xFE];
        for u in "Hi\nOK".encode_utf16() {
            le.extend_from_slice(&u.to_le_bytes());
        }
        let (s2, enc2) = decode_file_bytes(&le);
        assert_eq!(enc2, "UTF-16 LE");
        assert_eq!(s2, "Hi\r\nOK");

        let mut be = vec![0xFEu8, 0xFF];
        for u in "Rust".encode_utf16() {
            be.extend_from_slice(&u.to_be_bytes());
        }
        let (s3, enc3) = decode_file_bytes(&be);
        assert_eq!(enc3, "UTF-16 BE");
        assert_eq!(s3, "Rust");
    }

    #[test]
    fn richedit_cr_strip_aligns_offsets_one_to_one() {
        let wm_get_text: Vec<u16> = "line1\r\nline2\r\nline3".encode_utf16().collect();
        assert_eq!(wm_get_text.len(), 19);
        let re_buf = strip_crlf_for_richedit(&wm_get_text);
        assert_eq!(re_buf.len(), 17);
        assert_eq!(line_start_utf16(&re_buf, 2), 6);
        assert_eq!(line_start_utf16(&re_buf, 3), 12);
        assert_eq!(cursor_line_col_utf16(&re_buf, 12), (3, 1, 3));
        assert_eq!(find_utf16(&re_buf, "line3", 0, false), Some((12, 17)));
    }

    #[test]
    fn finds_case_insensitive_unicode_forward_and_backward_including_wrap_from_zero() {
        let u16s: Vec<u16> = "RustWin\r\nhello rustwin!".encode_utf16().collect();
        assert_eq!(find_utf16(&u16s, "rustwin", 0, false), Some((0, 7)));
        // Backward search from offset 0 wraps to last match instead of sticking on 0
        assert_eq!(find_utf16(&u16s, "rustwin", 0, true), Some((15, 22)));
    }

    #[test]
    fn preserves_utf16_lf_and_replaces_case_insensitively() {
        let orig = b"alpha\nbeta\ngamma";
        let (dec, enc, eol) = decode_file_bytes_with_eol(orig);
        assert_eq!(enc, "UTF-8");
        assert_eq!(eol, LineEnding::Lf);
        assert_eq!(encode_file_bytes(&dec, enc, eol), orig);

        let utf16_bytes = encode_file_bytes("Привет\r\nМир", "UTF-16 LE", LineEnding::Lf);
        assert!(utf16_bytes.starts_with(&[0xFF, 0xFE]));
        let (dec2, enc2, eol2) = decode_file_bytes_with_eol(&utf16_bytes);
        assert_eq!(enc2, "UTF-16 LE");
        assert_eq!(eol2, LineEnding::Lf);
        assert_eq!(dec2, "Привет\r\nМир");

        assert_eq!(parse_replace_spec("foo => bar"), Some(("foo", "bar")));
        let (rep, n) = replace_all_ci("Foo and FOO!", "foo", "bar");
        assert_eq!(n, 2);
        assert_eq!(rep, "bar and bar!");

        // Cyrillic single-pass Unicode case-insensitive replace + 10,000-match O(N) linear speed test
        let (rep_ru, n_ru) = replace_all_ci("Привет мир, ПРИВЕТ!", "привет", "hi");
        assert_eq!(n_ru, 2);
        assert_eq!(rep_ru, "hi мир, hi!");

        let big = "error: Foo bar baz 0123456789\n".repeat(10_000);
        let t0 = std::time::Instant::now();
        let (big_rep, big_n) = replace_all_ci(&big, "FOO", "QUX");
        assert_eq!(big_n, 10_000);
        assert!(big_rep.starts_with("error: QUX bar"));
        assert!(t0.elapsed().as_millis() < 1_000, "O(N) replace_all_ci regressed!");
    }
}
