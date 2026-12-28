// SPDX-License-Identifier: Apache-2.0
//! Zero-dependency pure-Rust `.pkg` / Apple XAR v1 container inspector & extractor
//! with an embedded RFC 1950 (zlib) + RFC 1951 (DEFLATE) decoder.
//!
//! Supported formats:
//! - **Apple XAR v1 (`.pkg`)**: magic `xar!` (`78 61 72 21`), zlib-compressed XML TOC,
//!   uncompressed (`application/octet-stream`) and zlib-compressed (`application/x-gzip` /
//!   `application/zlib`) file payloads.
//! - **Diagnostic detection** for other `.pkg` container formats: ZIP (`PK\x03\x04`),
//!   PlayStation (`\x7fPKG` / `\x7fCNT`), Wallpaper Engine (`PKGV`).
//!
//! Security invariants:
//! - Strict bounds on TOC size (32 MiB), entry count (100,000), XML nesting depth (64),
//!   and total extracted bytes (2 GiB default cap) to prevent zip-bomb exhaustion.
//! - Strict relative-path sanitizer rejecting `..`, absolute roots, drive letters, NUL,
//!   Windows alternate data streams (`:`), and symlink escapes.

use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use crate::json_escape;

const XAR_MAGIC: [u8; 4] = *b"xar!";
const XAR_MIN_HEADER_SIZE: usize = 28;
const MAX_TOC_COMPRESSED: usize = 16 * 1024 * 1024;
const MAX_TOC_UNCOMPRESSED: usize = 32 * 1024 * 1024;
const MAX_XAR_ENTRIES: usize = 100_000;
const MAX_XML_DEPTH: usize = 64;
/// Maximum single extracted file ceiling (512 MiB).
pub const DEFAULT_MAX_FILE_BYTES: u64 = 512 * 1024 * 1024;
/// Maximum in-memory compressed payload buffer for a single zlib/gzip XAR entry (128 MiB).
const MAX_COMPRESSED_ENTRY_BYTES: u64 = 128 * 1024 * 1024;
/// Default ceiling for total archive extraction (2 GiB).
pub const DEFAULT_MAX_EXTRACT_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// High-level container classification for any `.pkg` file based on its header magic bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PkgContainerKind {
    AppleXar,
    ZipPackage,
    PlayStationPkg,
    PlayStationCnt,
    WallpaperEnginePkg,
    Unknown,
}

impl PkgContainerKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AppleXar => "apple_xar",
            Self::ZipPackage => "zip_package",
            Self::PlayStationPkg => "playstation_pkg",
            Self::PlayStationCnt => "playstation_cnt",
            Self::WallpaperEnginePkg => "wallpaper_engine_pkg",
            Self::Unknown => "unknown",
        }
    }

    pub const fn description(self) -> &'static str {
        match self {
            Self::AppleXar => {
                "Apple XAR / macOS installer package (cannot install on Windows; can list and extract files)"
            }
            Self::ZipPackage => "ZIP-based package archive (standard ZIP container)",
            Self::PlayStationPkg => {
                "PlayStation (PS3/PSP/Vita) encrypted PKG container (requires dedicated console PKG tool)"
            }
            Self::PlayStationCnt => {
                "PlayStation 4/5 CNT/PKG container (requires dedicated PS4/PS5 PKG extractor)"
            }
            Self::WallpaperEnginePkg => {
                "Wallpaper Engine scene PKG container (requires RePKG / Wallpaper Engine extractor)"
            }
            Self::Unknown => "Unknown or proprietary .pkg binary container",
        }
    }

    pub const fn can_extract_natively(self) -> bool {
        matches!(self, Self::AppleXar)
    }
}

/// Classifies a `.pkg` file from its leading header bytes (at least 4 bytes recommended).
pub fn detect_pkg_kind(head: &[u8]) -> PkgContainerKind {
    if head.len() >= 4 {
        if head[..4] == XAR_MAGIC {
            return PkgContainerKind::AppleXar;
        }
        if head[0] == b'P' && head[1] == b'K' && matches!((head[2], head[3]), (3, 4) | (5, 6)) {
            return PkgContainerKind::ZipPackage;
        }
        if &head[..4] == b"\x7fPKG" {
            return PkgContainerKind::PlayStationPkg;
        }
        if &head[..4] == b"\x7fCNT" {
            return PkgContainerKind::PlayStationCnt;
        }
        if &head[..4] == b"PKGV" {
            return PkgContainerKind::WallpaperEnginePkg;
        }
    }
    PkgContainerKind::Unknown
}

/// Inspection summary for any `.pkg` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PkgInspection {
    pub path: String,
    pub file_bytes: u64,
    pub kind: PkgContainerKind,
    pub magic_hex: String,
    pub entry_count: Option<usize>,
    pub total_uncompressed_bytes: Option<u64>,
}

impl PkgInspection {
    pub fn to_json(&self) -> String {
        let count_s = self
            .entry_count
            .map_or_else(|| "null".into(), |c| c.to_string());
        let total_s = self
            .total_uncompressed_bytes
            .map_or_else(|| "null".into(), |b| b.to_string());
        format!(
            "{{\"path\":\"{}\",\"file_bytes\":{},\"kind\":\"{}\",\"description\":\"{}\",\"can_extract_natively\":{},\"magic_hex\":\"{}\",\"entry_count\":{},\"total_uncompressed_bytes\":{}}}",
            json_escape(&self.path),
            self.file_bytes,
            self.kind.as_str(),
            json_escape(self.kind.description()),
            self.kind.can_extract_natively(),
            self.magic_hex,
            count_s,
            total_s
        )
    }
}

/// Encoding style declared on a XAR `<data><encoding style="..."/>` element.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XarEncoding {
    None,
    Zlib,
    Unsupported,
}

/// One entry parsed from an Apple XAR TOC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XarEntry {
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
    pub packed_length: u64,
    pub heap_offset: u64,
    pub encoding: XarEncoding,
}

impl XarEntry {
    pub fn to_json(&self) -> String {
        let enc = match self.encoding {
            XarEncoding::None => "none",
            XarEncoding::Zlib => "zlib",
            XarEncoding::Unsupported => "unsupported",
        };
        format!(
            "{{\"path\":\"{}\",\"is_dir\":{},\"size\":{},\"packed_length\":{},\"encoding\":\"{}\"}}",
            json_escape(&self.path),
            self.is_dir,
            self.size,
            self.packed_length,
            enc
        )
    }
}

/// Extraction outcome summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XarExtractReport {
    pub files_extracted: usize,
    pub dirs_created: usize,
    pub skipped_unsupported: usize,
    pub bytes_written: u64,
}

impl XarExtractReport {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"files_extracted\":{},\"dirs_created\":{},\"skipped_unsupported\":{},\"bytes_written\":{}}}",
            self.files_extracted,
            self.dirs_created,
            self.skipped_unsupported,
            self.bytes_written
        )
    }
}

#[derive(Debug, Clone, Copy)]
struct XarHeader {
    header_size: u16,
    toc_len_compressed: u64,
    toc_len_uncompressed: u64,
}

impl XarHeader {
    fn heap_start(self) -> Result<u64, String> {
        u64::from(self.header_size)
            .checked_add(self.toc_len_compressed)
            .ok_or_else(|| "XAR header + TOC length overflow".into())
    }
}

fn read_up_to<R: Read>(r: &mut R, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut got = 0usize;
    while got < buf.len() {
        match r.read(&mut buf[got..]) {
            Ok(0) => break,
            Ok(k) => got += k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(got)
}

fn read_xar_header<R: Read>(r: &mut R) -> Result<XarHeader, String> {
    let mut buf = [0u8; 28];
    let got = read_up_to(r, &mut buf).map_err(|e| format!("failed to read XAR header: {e}"))?;
    if got < 4 || buf[..4] != XAR_MAGIC {
        let kind = detect_pkg_kind(&buf[..got]);
        return Err(format!(
            "not an Apple XAR archive (detected: {} — {})",
            kind.as_str(),
            kind.description()
        ));
    }
    if got < XAR_MIN_HEADER_SIZE {
        return Err(format!(
            "truncated Apple XAR header ({got} bytes, expected at least {XAR_MIN_HEADER_SIZE})"
        ));
    }
    let header_size = u16::from_be_bytes([buf[4], buf[5]]);
    let version = u16::from_be_bytes([buf[6], buf[7]]);
    let toc_len_compressed = u64::from_be_bytes([
        buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
    ]);
    let toc_len_uncompressed = u64::from_be_bytes([
        buf[16], buf[17], buf[18], buf[19], buf[20], buf[21], buf[22], buf[23],
    ]);
    if usize::from(header_size) < XAR_MIN_HEADER_SIZE {
        return Err(format!("invalid XAR header_size {header_size} (< 28)"));
    }
    if version != 1 {
        return Err(format!("unsupported XAR version {version} (expected 1)"));
    }
    if toc_len_compressed == 0 || toc_len_compressed > MAX_TOC_COMPRESSED as u64 {
        return Err(format!(
            "XAR compressed TOC size {toc_len_compressed} out of bounds (max {MAX_TOC_COMPRESSED})"
        ));
    }
    if toc_len_uncompressed == 0 || toc_len_uncompressed > MAX_TOC_UNCOMPRESSED as u64 {
        return Err(format!(
            "XAR uncompressed TOC size {toc_len_uncompressed} out of bounds (max {MAX_TOC_UNCOMPRESSED})"
        ));
    }
    Ok(XarHeader {
        header_size,
        toc_len_compressed,
        toc_len_uncompressed,
    })
}

/// Validates a single path component inside a XAR archive.
fn is_safe_component(seg: &str) -> bool {
    if seg.is_empty() || seg == "." || seg == ".." {
        return false;
    }
    // Reject NUL, path separators, ADS colon, ASCII control bytes, and Windows forbidden filename chars.
    if seg.bytes().any(|b| {
        b < 0x20
            || matches!(
                b,
                b'/' | b'\\' | b':' | b'<' | b'>' | b'"' | b'|' | b'?' | b'*'
            )
    }) {
        return false;
    }
    // Reject Windows trailing dots/spaces (Win32 silently strips them, causing collisions/bypass)
    // and reserved DOS device names.
    let trimmed = seg.trim_end_matches(['.', ' ']);
    if trimmed.is_empty() || seg != trimmed {
        return false;
    }
    let stem = trimmed.split('.').next().unwrap_or(trimmed);
    let up = stem.to_ascii_uppercase();
    !matches!(
        up.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "CONIN$"
            | "CONOUT$"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// Validates and joins a sanitized archive relative path under `dest_dir`.
pub fn sanitize_xar_rel_path(rel: &str) -> Result<PathBuf, String> {
    if rel.is_empty() || rel.starts_with('/') || rel.starts_with('\\') {
        return Err(format!("unsafe archive path: {rel:?}"));
    }
    let mut out = PathBuf::new();
    for seg in rel.split('/') {
        if !is_safe_component(seg) {
            return Err(format!("unsafe archive path component {seg:?} in {rel:?}"));
        }
        out.push(seg);
    }
    if out.as_os_str().is_empty() {
        return Err(format!("empty archive path: {rel:?}"));
    }
    Ok(out)
}

fn xml_unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    let bytes = s.as_bytes();
    while i < bytes.len() {
        if bytes[i] == b'&'
            && let Some(semi) = s[i..].find(';')
        {
            let entity = &s[i + 1..i + semi];
            let decoded = match entity {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                    u32::from_str_radix(&entity[2..], 16)
                        .ok()
                        .and_then(char::from_u32)
                }
                _ if entity.starts_with('#') => entity[1..].parse::<u32>().ok().and_then(char::from_u32),
                _ => None,
            };
            if let Some(ch) = decoded {
                out.push(ch);
                i += semi + 1;
                continue;
            }
        }
        let ch = s[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn parse_attr<'a>(tag_body: &'a str, attr: &str) -> Option<&'a str> {
    let mut cursor = 0usize;
    while let Some(pos) = tag_body[cursor..].find(attr) {
        let start = cursor + pos;
        let prev_ok = start == 0
            || tag_body.as_bytes()[start - 1].is_ascii_whitespace();
        let after_name = start + attr.len();
        if prev_ok && let Some(rest) = tag_body.get(after_name..) {
            let trimmed = rest.trim_start();
            if let Some(after_eq) = trimmed.strip_prefix('=') {
                let val_part = after_eq.trim_start();
                if let Some(q) = val_part.as_bytes().first().copied()
                    && (q == b'"' || q == b'\'')
                    && let Some(end_q) = val_part[1..].find(q as char)
                {
                    return Some(&val_part[1..1 + end_q]);
                }
            }
        }
        cursor = after_name;
    }
    None
}

#[derive(Default)]
struct FileBuilder {
    name: String,
    kind: String,
    size: u64,
    length: u64,
    offset: u64,
    encoding: Option<XarEncoding>,
}

/// Parses an Apple XAR XML Table of Contents into flat, sanitized [`XarEntry`] items.
pub fn parse_xar_toc_xml(xml: &str) -> Result<Vec<XarEntry>, String> {
    if xml.contains("<!ENTITY") || xml.contains("<!DOCTYPE") {
        return Err("rejected XAR TOC containing DTD/ENTITY declaration".into());
    }
    let mut entries: Vec<XarEntry> = Vec::new();
    let mut file_stack: Vec<FileBuilder> = Vec::new();
    let mut tag_stack: Vec<String> = Vec::new();
    let mut text_buf = String::new();
    let mut in_toc = false;
    let mut cursor = 0usize;
    let bytes = xml.as_bytes();

    while cursor < bytes.len() {
        let Some(lt_rel) = xml[cursor..].find('<') else {
            break;
        };
        let lt = cursor + lt_rel;
        if lt > cursor && in_toc && !file_stack.is_empty() {
            text_buf.push_str(&xml[cursor..lt]);
        }

        // Skip XML comments `<!-- ... -->`, PI `<? ... ?>`, CDATA `<![CDATA[...]]>`
        if xml[lt..].starts_with("<!--") {
            let Some(end) = xml[lt + 4..].find("-->") else {
                return Err("unterminated XML comment in XAR TOC".into());
            };
            cursor = lt + 4 + end + 3;
            continue;
        }
        if xml[lt..].starts_with("<?") {
            let Some(end) = xml[lt + 2..].find("?>") else {
                return Err("unterminated XML processing instruction in XAR TOC".into());
            };
            cursor = lt + 2 + end + 2;
            continue;
        }
        if xml[lt..].starts_with("<![CDATA[") {
            let Some(end) = xml[lt + 9..].find("]]>") else {
                return Err("unterminated CDATA in XAR TOC".into());
            };
            if in_toc && !file_stack.is_empty() {
                text_buf.push_str(&xml[lt + 9..lt + 9 + end]);
            }
            cursor = lt + 9 + end + 3;
            continue;
        }
        if xml[lt..].starts_with("<!") {
            return Err("unsupported XML declaration in XAR TOC".into());
        }

        let Some(gt_rel) = xml[lt + 1..].find('>') else {
            return Err("unterminated XML tag in XAR TOC".into());
        };
        let gt = lt + 1 + gt_rel;
        let raw_tag = xml[lt + 1..gt].trim();
        cursor = gt + 1;

        if raw_tag.is_empty() {
            continue;
        }
        if let Some(close_name) = raw_tag.strip_prefix('/') {
            let name = close_name.trim();
            let parent_tag = if tag_stack.len() >= 2 && tag_stack.last().is_some_and(|t| t == name) {
                Some(tag_stack[tag_stack.len() - 2].as_str())
            } else {
                None
            };
            let grand_tag = if tag_stack.len() >= 3 && tag_stack.last().is_some_and(|t| t == name) {
                Some(tag_stack[tag_stack.len() - 3].as_str())
            } else {
                None
            };

            if in_toc && let Some(cur_file) = file_stack.last_mut() {
                let text = xml_unescape(text_buf.trim());
                match (parent_tag, name) {
                    (Some("file"), "name") if cur_file.name.is_empty() => {
                        cur_file.name = text;
                    }
                    (Some("file"), "type") if cur_file.kind.is_empty() => {
                        cur_file.kind = text.to_ascii_lowercase();
                    }
                    (Some("data"), "size") if grand_tag == Some("file") => {
                        cur_file.size = text
                            .parse::<u64>()
                            .map_err(|_| format!("invalid XAR <size> value: {text:?}"))?;
                    }
                    (Some("data"), "length") if grand_tag == Some("file") => {
                        cur_file.length = text
                            .parse::<u64>()
                            .map_err(|_| format!("invalid XAR <length> value: {text:?}"))?;
                    }
                    (Some("data"), "offset") if grand_tag == Some("file") => {
                        cur_file.offset = text
                            .parse::<u64>()
                            .map_err(|_| format!("invalid XAR <offset> value: {text:?}"))?;
                    }
                    _ => {}
                }
            }
            text_buf.clear();

            if name == "toc" {
                in_toc = false;
            } else if name == "file" && in_toc {
                let Some(done) = file_stack.pop() else {
                    continue;
                };
                if !done.name.is_empty() {
                    let mut parts: Vec<&str> = file_stack
                        .iter()
                        .map(|f| f.name.as_str())
                        .filter(|n| !n.is_empty())
                        .collect();
                    parts.push(done.name.as_str());
                    let rel = parts.join("/");
                    // Validate strictly against path traversal before returning
                    let _ = sanitize_xar_rel_path(&rel)?;
                    let is_dir = done.kind == "directory";
                    let is_file = done.kind.is_empty() || done.kind == "file";
                    if is_dir || is_file {
                        if entries.len() >= MAX_XAR_ENTRIES {
                            return Err(format!("XAR TOC exceeds {MAX_XAR_ENTRIES} entries"));
                        }
                        entries.push(XarEntry {
                            path: rel,
                            is_dir,
                            size: if is_dir { 0 } else { done.size },
                            packed_length: if is_dir { 0 } else { done.length },
                            heap_offset: done.offset,
                            encoding: done.encoding.unwrap_or(XarEncoding::None),
                        });
                    }
                }
            }
            if tag_stack.last().is_some_and(|t| t == name) {
                tag_stack.pop();
            }
            continue;
        }

        text_buf.clear();
        let self_closing = raw_tag.ends_with('/');
        let tag_body = raw_tag.trim_end_matches('/').trim();
        let tag_name = tag_body
            .split(|c: char| c.is_ascii_whitespace())
            .next()
            .unwrap_or("");
        if tag_name.is_empty() {
            continue;
        }

        if tag_name == "toc" && !self_closing {
            in_toc = true;
        } else if in_toc {
            if tag_name == "file" && !self_closing {
                if file_stack.len() >= MAX_XML_DEPTH {
                    return Err(format!("XAR directory nesting exceeds {MAX_XML_DEPTH}"));
                }
                file_stack.push(FileBuilder::default());
            } else if tag_name == "encoding"
                && tag_stack.last().map(String::as_str) == Some("data")
                && tag_stack
                    .len()
                    .checked_sub(2)
                    .and_then(|i| tag_stack.get(i))
                    .map(String::as_str)
                    == Some("file")
                && let Some(cur) = file_stack.last_mut()
            {
                let style = parse_attr(tag_body, "style").ok_or_else(|| {
                    "malformed XAR <encoding> element: missing style attribute".to_string()
                })?;
                let low = style.trim().to_ascii_lowercase();
                cur.encoding = Some(match low.as_str() {
                    "application/octet-stream" | "none" | "" => XarEncoding::None,
                    "application/x-gzip" | "application/zlib" | "application/x-deflate" => {
                        XarEncoding::Zlib
                    }
                    _ => XarEncoding::Unsupported,
                });
            }
        }

        if !self_closing {
            if tag_stack.len() >= MAX_XML_DEPTH * 2 {
                return Err("XAR XML tag depth limit exceeded".into());
            }
            tag_stack.push(tag_name.to_string());
        }
    }

    // Sort so parent directories come before children deterministically
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(entries)
}

/// Inspects only the header magic bytes of a `.pkg` file without decompressing its TOC.
pub fn inspect_pkg_header(path: &Path) -> Result<PkgInspection, String> {
    let meta = fs::metadata(path).map_err(|e| format!("cannot stat {}: {e}", path.display()))?;
    let mut f = File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let mut head = [0u8; 16];
    let n = f
        .read(&mut head)
        .map_err(|e| format!("cannot read header of {}: {e}", path.display()))?;
    let kind = detect_pkg_kind(&head[..n]);
    let mut magic_hex = String::with_capacity(n * 2);
    for b in &head[..n] {
        use std::fmt::Write as _;
        let _ = write!(magic_hex, "{b:02X}");
    }
    Ok(PkgInspection {
        path: path.display().to_string(),
        file_bytes: meta.len(),
        kind,
        magic_hex,
        entry_count: None,
        total_uncompressed_bytes: None,
    })
}

/// Inspects any `.pkg` file without writing to disk.
pub fn inspect_pkg_file(path: &Path) -> Result<PkgInspection, String> {
    let mut info = inspect_pkg_header(path)?;
    if info.kind == PkgContainerKind::AppleXar {
        let entries = list_xar_file(path)?;
        let total: u64 = entries
            .iter()
            .filter(|e| !e.is_dir)
            .fold(0u64, |acc, e| acc.saturating_add(e.size));
        info.entry_count = Some(entries.len());
        info.total_uncompressed_bytes = Some(total);
    }
    Ok(info)
}

/// Lists all entries inside an Apple XAR (`.pkg`) archive.
pub fn list_xar_file(path: &Path) -> Result<Vec<XarEntry>, String> {
    let mut f = File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let (hdr, entries) = read_xar_toc(&mut f)?;
    let _ = hdr;
    Ok(entries)
}

fn read_xar_toc<R: Read + Seek>(r: &mut R) -> Result<(XarHeader, Vec<XarEntry>), String> {
    let file_len = r
        .seek(SeekFrom::End(0))
        .map_err(|e| format!("seek end: {e}"))?;
    r.seek(SeekFrom::Start(0))
        .map_err(|e| format!("seek start: {e}"))?;
    let hdr = read_xar_header(r)?;
    let toc_end = hdr.heap_start()?;
    if toc_end > file_len {
        return Err(format!(
            "truncated XAR TOC (header+TOC ends at {toc_end}, file is {file_len} bytes)"
        ));
    }
    r.seek(SeekFrom::Start(u64::from(hdr.header_size)))
        .map_err(|e| format!("seek TOC: {e}"))?;
    let mut comp = vec![0u8; hdr.toc_len_compressed as usize];
    r.read_exact(&mut comp)
        .map_err(|e| format!("read compressed TOC: {e}"))?;
    let raw = zlib_decompress(&comp, hdr.toc_len_uncompressed as usize)?;
    if raw.len() as u64 != hdr.toc_len_uncompressed {
        return Err(format!(
            "XAR TOC size mismatch: expected {} bytes, got {}",
            hdr.toc_len_uncompressed,
            raw.len()
        ));
    }
    let xml = String::from_utf8(raw).map_err(|e| format!("XAR TOC is not valid UTF-8: {e}"))?;
    let entries = parse_xar_toc_xml(&xml)?;
    Ok((hdr, entries))
}

fn is_reparse_or_symlink(path: &Path) -> Result<Option<bool>, String> {
    match fs::symlink_metadata(path) {
        Ok(m) => {
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
                let bad = m.file_type().is_symlink()
                    || (m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
                Ok(Some(bad))
            }
            #[cfg(not(windows))]
            {
                Ok(Some(m.file_type().is_symlink()))
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("stat {}: {e}", path.display())),
    }
}

fn ensure_safe_dir_under(dest_dir: &Path, rel_dir: &Path) -> Result<(), String> {
    let mut cur = dest_dir.to_path_buf();
    for comp in rel_dir.components() {
        cur.push(comp);
        match is_reparse_or_symlink(&cur)? {
            Some(true) => {
                return Err(format!(
                    "refusing to traverse symlink/reparse point at {}",
                    cur.display()
                ));
            }
            Some(false) => {
                let meta = fs::symlink_metadata(&cur)
                    .map_err(|e| format!("stat {}: {e}", cur.display()))?;
                if !meta.is_dir() {
                    return Err(format!(
                        "destination path collision (not a directory): {}",
                        cur.display()
                    ));
                }
            }
            None => {
                fs::create_dir(&cur).map_err(|e| format!("mkdir {}: {e}", cur.display()))?;
            }
        }
    }
    Ok(())
}

/// Extracts all entries of an Apple XAR (`.pkg`) archive safely into `dest_dir`.
pub fn extract_xar_file(
    path: &Path,
    dest_dir: &Path,
    max_total_bytes: u64,
) -> Result<XarExtractReport, String> {
    use std::collections::HashSet;
    use std::io::Write as _;

    let mut f = File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let file_len = f
        .metadata()
        .map_err(|e| format!("stat {}: {e}", path.display()))?
        .len();
    let (hdr, entries) = read_xar_toc(&mut f)?;
    let heap_start = hdr.heap_start()?;

    // Pre-validate every archive path & reject case-insensitive duplicate file entries before touching disk.
    let mut seen_files: HashSet<String> = HashSet::new();
    let mut sanitized: Vec<PathBuf> = Vec::with_capacity(entries.len());
    for entry in &entries {
        let rel = sanitize_xar_rel_path(&entry.path)?;
        if !entry.is_dir {
            let key = entry.path.to_ascii_lowercase();
            if !seen_files.insert(key) {
                return Err(format!(
                    "duplicate archive file entry refused (would overwrite): {}",
                    entry.path
                ));
            }
        }
        sanitized.push(rel);
    }

    if is_reparse_or_symlink(dest_dir)? == Some(true) {
        return Err(format!(
            "refusing to extract into symlink/reparse point destination: {}",
            dest_dir.display()
        ));
    }
    fs::create_dir_all(dest_dir)
        .map_err(|e| format!("create destination {}: {e}", dest_dir.display()))?;
    if is_reparse_or_symlink(dest_dir)? != Some(false) {
        return Err(format!(
            "destination is not a safe regular directory: {}",
            dest_dir.display()
        ));
    }

    let mut report = XarExtractReport {
        files_extracted: 0,
        dirs_created: 0,
        skipped_unsupported: 0,
        bytes_written: 0,
    };

    for (entry, rel) in entries.iter().zip(sanitized.iter()) {
        if entry.is_dir {
            ensure_safe_dir_under(dest_dir, rel)?;
            report.dirs_created += 1;
            continue;
        }
        if entry.encoding == XarEncoding::Unsupported {
            report.skipped_unsupported += 1;
            continue;
        }
        let remaining = max_total_bytes.saturating_sub(report.bytes_written);
        let file_cap = remaining.min(DEFAULT_MAX_FILE_BYTES);
        if entry.size > file_cap {
            return Err(format!(
                "extraction cap exceeded at {} (entry {} bytes, cap {} bytes)",
                entry.path, entry.size, file_cap
            ));
        }
        let abs_off = heap_start
            .checked_add(entry.heap_offset)
            .ok_or_else(|| format!("offset overflow on {}", entry.path))?;
        let end_off = abs_off
            .checked_add(entry.packed_length)
            .ok_or_else(|| format!("length overflow on {}", entry.path))?;
        if end_off > file_len {
            return Err(format!(
                "truncated XAR payload for {} (ends at {end_off}, file is {file_len} bytes)",
                entry.path
            ));
        }
        if let Some(parent_rel) = rel.parent()
            && !parent_rel.as_os_str().is_empty()
        {
            ensure_safe_dir_under(dest_dir, parent_rel)?;
        }
        let target = dest_dir.join(rel);
        if is_reparse_or_symlink(&target)? == Some(true) {
            return Err(format!(
                "refusing to write through symlink/reparse point at {}",
                target.display()
            ));
        }

        f.seek(SeekFrom::Start(abs_off))
            .map_err(|e| format!("seek payload {}: {e}", entry.path))?;

        match entry.encoding {
            XarEncoding::None => {
                if entry.packed_length > file_cap {
                    return Err(format!(
                        "uncompressed payload exceeds cap at {} ({} > {} bytes)",
                        entry.path, entry.packed_length, file_cap
                    ));
                }
                let mut out_file = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&target)
                    .map_err(|e| format!("create {} (refusing overwrite): {e}", target.display()))?;
                let mut limited = (&mut f).take(entry.packed_length);
                let copied = std::io::copy(&mut limited, &mut out_file)
                    .map_err(|e| format!("write {}: {e}", target.display()))?;
                if copied != entry.packed_length {
                    let _ = fs::remove_file(&target);
                    return Err(format!(
                        "short read on uncompressed XAR entry {} ({copied} != {})",
                        entry.path, entry.packed_length
                    ));
                }
                report.bytes_written = report.bytes_written.saturating_add(copied);
                report.files_extracted += 1;
            }
            XarEncoding::Zlib => {
                // Bound compressed allocation BEFORE allocating so fake <size>0</size> cannot OOM.
                let packed_cap = MAX_COMPRESSED_ENTRY_BYTES.min(file_cap.saturating_add(4096));
                if entry.packed_length > packed_cap {
                    return Err(format!(
                        "compressed payload too large for {} ({} > {} bytes)",
                        entry.path, entry.packed_length, packed_cap
                    ));
                }
                let mut packed = vec![0u8; entry.packed_length as usize];
                f.read_exact(&mut packed)
                    .map_err(|e| format!("read payload {}: {e}", entry.path))?;
                let cap = file_cap.min(usize::MAX as u64) as usize;
                let data = zlib_or_gzip_decompress(&packed, cap)?;
                if data.len() as u64 > file_cap {
                    return Err(format!(
                        "decompressed payload exceeds extraction cap at {}",
                        entry.path
                    ));
                }
                let mut out_file = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&target)
                    .map_err(|e| format!("create {} (refusing overwrite): {e}", target.display()))?;
                out_file
                    .write_all(&data)
                    .map_err(|e| format!("write {}: {e}", target.display()))?;
                report.bytes_written = report.bytes_written.saturating_add(data.len() as u64);
                report.files_extracted += 1;
            }
            XarEncoding::Unsupported => unreachable!(),
        }
    }

    Ok(report)
}

// ============================================================================
// Pure zero-crate RFC 1950 (zlib) + RFC 1951 (DEFLATE) decompressor
// ============================================================================

fn adler32(data: &[u8]) -> u32 {
    const MOD: u32 = 65521;
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for &byte in data {
        a = (a + u32::from(byte)) % MOD;
        b = (b + a) % MOD;
    }
    (b << 16) | a
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Decompresses an RFC 1952 gzip stream with an explicit output-size ceiling.
pub fn gzip_decompress(input: &[u8], max_out: usize) -> Result<Vec<u8>, String> {
    if input.len() < 18 || input[0] != 0x1F || input[1] != 0x8B {
        return Err("invalid gzip header magic".into());
    }
    if input[2] != 8 {
        return Err(format!("unsupported gzip compression method {}", input[2]));
    }
    let flg = input[3];
    if (flg & 0xE0) != 0 {
        return Err("reserved gzip header flags set".into());
    }
    let mut pos = 10usize;
    if (flg & 0x04) != 0 {
        if pos + 2 > input.len() {
            return Err("truncated gzip FEXTRA length".into());
        }
        let xlen = u16::from_le_bytes([input[pos], input[pos + 1]]) as usize;
        pos += 2 + xlen;
    }
    if (flg & 0x08) != 0 {
        while pos < input.len() && input[pos] != 0 {
            pos += 1;
        }
        pos += 1;
    }
    if (flg & 0x10) != 0 {
        while pos < input.len() && input[pos] != 0 {
            pos += 1;
        }
        pos += 1;
    }
    if (flg & 0x02) != 0 {
        pos += 2;
    }
    if pos + 8 > input.len() {
        return Err("truncated gzip header/trailer".into());
    }
    let (out, _consumed) = deflate_decompress(&input[pos..input.len() - 8], max_out)?;
    let trailer = &input[input.len() - 8..];
    let expected_crc = u32::from_le_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]);
    let expected_isize = u32::from_le_bytes([trailer[4], trailer[5], trailer[6], trailer[7]]);
    let actual_crc = crc32_ieee(&out);
    if actual_crc != expected_crc {
        return Err(format!(
            "gzip CRC-32 mismatch (expected {expected_crc:#010x}, got {actual_crc:#010x})"
        ));
    }
    if (out.len() as u32) != expected_isize {
        return Err(format!(
            "gzip ISIZE mismatch (expected {expected_isize}, got {})",
            out.len() as u32
        ));
    }
    Ok(out)
}

/// Decompresses either an RFC 1952 gzip stream (`1F 8B`) or RFC 1950 zlib stream.
pub fn zlib_or_gzip_decompress(input: &[u8], max_out: usize) -> Result<Vec<u8>, String> {
    if input.len() >= 2 && input[0] == 0x1F && input[1] == 0x8B {
        gzip_decompress(input, max_out)
    } else {
        zlib_decompress(input, max_out)
    }
}

/// Decompresses an RFC 1950 zlib stream with an explicit output-size ceiling.
pub fn zlib_decompress(input: &[u8], max_out: usize) -> Result<Vec<u8>, String> {
    if input.len() < 6 {
        return Err("zlib stream too short (< 6 bytes)".into());
    }
    let cmf = input[0];
    let flg = input[1];
    if (cmf & 0x0F) != 8 {
        return Err(format!("unsupported zlib compression method {}", cmf & 0x0F));
    }
    if ((u16::from(cmf) << 8) | u16::from(flg)) % 31 != 0 {
        return Err("invalid zlib header checksum".into());
    }
    if (flg & 0x20) != 0 {
        return Err("preset zlib dictionaries (FDICT) are not supported".into());
    }
    let (out, consumed) = deflate_decompress(&input[2..input.len() - 4], max_out)?;
    let _ = consumed;
    let expected_adler = u32::from_be_bytes([
        input[input.len() - 4],
        input[input.len() - 3],
        input[input.len() - 2],
        input[input.len() - 1],
    ]);
    let actual_adler = adler32(&out);
    if actual_adler != expected_adler {
        return Err(format!(
            "zlib Adler-32 mismatch (expected {expected_adler:#010x}, got {actual_adler:#010x})"
        ));
    }
    Ok(out)
}

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    bit_buf: u64,
    bit_cnt: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            bit_buf: 0,
            bit_cnt: 0,
        }
    }

    fn ensure(&mut self, n: u32) -> Result<(), String> {
        while self.bit_cnt < n {
            if self.pos >= self.data.len() {
                return Err("unexpected EOF in DEFLATE stream".into());
            }
            self.bit_buf |= u64::from(self.data[self.pos]) << self.bit_cnt;
            self.pos += 1;
            self.bit_cnt += 8;
        }
        Ok(())
    }

    fn read_bits(&mut self, n: u32) -> Result<u32, String> {
        if n == 0 {
            return Ok(0);
        }
        self.ensure(n)?;
        let val = (self.bit_buf & ((1u64 << n) - 1)) as u32;
        self.bit_buf >>= n;
        self.bit_cnt -= n;
        Ok(val)
    }

    fn align_byte(&mut self) {
        let drop = self.bit_cnt & 7;
        self.bit_buf >>= drop;
        self.bit_cnt -= drop;
    }

    fn read_u16_le_aligned(&mut self) -> Result<u16, String> {
        self.align_byte();
        let lo = self.read_bits(8)? as u16;
        let hi = self.read_bits(8)? as u16;
        Ok(lo | (hi << 8))
    }

    fn read_bytes_aligned(&mut self, len: usize, out: &mut Vec<u8>, max_out: usize) -> Result<(), String> {
        self.align_byte();
        if out.len().saturating_add(len) > max_out {
            return Err(format!("DEFLATE output exceeds cap ({max_out} bytes)"));
        }
        for _ in 0..len {
            out.push(self.read_bits(8)? as u8);
        }
        Ok(())
    }
}

struct HuffTable {
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl HuffTable {
    fn build(lengths: &[u8]) -> Result<Self, String> {
        let mut counts = [0u16; 16];
        for &l in lengths {
            if l > 15 {
                return Err(format!("invalid Huffman code length {l}"));
            }
            if l > 0 {
                counts[l as usize] = counts[l as usize]
                    .checked_add(1)
                    .ok_or_else(|| "Huffman count overflow".to_string())?;
            }
        }
        // Verify code space is not oversubscribed
        let mut left: i32 = 1;
        for &c in &counts[1..] {
            left = (left << 1) - i32::from(c);
            if left < 0 {
                return Err("oversubscribed Huffman tree".into());
            }
        }
        let mut offsets = [0u16; 16];
        let mut total = 0u16;
        for len in 1..16 {
            offsets[len] = total;
            total += counts[len];
        }
        let mut symbols = vec![0u16; total as usize];
        for (sym, &l) in lengths.iter().enumerate() {
            if l > 0 {
                let idx = offsets[l as usize] as usize;
                symbols[idx] = sym as u16;
                offsets[l as usize] += 1;
            }
        }
        Ok(Self { counts, symbols })
    }

    fn decode(&self, br: &mut BitReader<'_>) -> Result<u16, String> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: usize = 0;
        for len in 1..16 {
            code |= br.read_bits(1)? as i32;
            let count = i32::from(self.counts[len]);
            if code - count < first {
                return Ok(self.symbols[index + (code - first) as usize]);
            }
            index += count as usize;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err("invalid Huffman symbol in DEFLATE stream".into())
    }
}

fn fixed_tables() -> Result<(HuffTable, HuffTable), String> {
    let mut lit_len = [0u8; 288];
    for l in &mut lit_len[0..144] {
        *l = 8;
    }
    for l in &mut lit_len[144..256] {
        *l = 9;
    }
    for l in &mut lit_len[256..280] {
        *l = 7;
    }
    for l in &mut lit_len[280..288] {
        *l = 8;
    }
    let dist = [5u8; 32];
    Ok((HuffTable::build(&lit_len)?, HuffTable::build(&dist)?))
}

fn dynamic_tables(br: &mut BitReader<'_>) -> Result<(HuffTable, HuffTable), String> {
    const ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];
    let hlit = br.read_bits(5)? as usize + 257;
    let hdist = br.read_bits(5)? as usize + 1;
    let hclen = br.read_bits(4)? as usize + 4;
    if hlit > 286 || hdist > 30 {
        return Err("invalid dynamic Huffman header counts".into());
    }
    let mut cl_lens = [0u8; 19];
    for i in 0..hclen {
        cl_lens[ORDER[i]] = br.read_bits(3)? as u8;
    }
    let cl_table = HuffTable::build(&cl_lens)?;
    let total = hlit + hdist;
    let mut all_lens = Vec::with_capacity(total);
    while all_lens.len() < total {
        let sym = cl_table.decode(br)?;
        match sym {
            0..=15 => all_lens.push(sym as u8),
            16 => {
                let Some(&prev) = all_lens.last() else {
                    return Err("DEFLATE repeat code 16 with no previous length".into());
                };
                let rep = br.read_bits(2)? as usize + 3;
                if all_lens.len() + rep > total {
                    return Err("DEFLATE code length overflow".into());
                }
                all_lens.extend(std::iter::repeat_n(prev, rep));
            }
            17 => {
                let rep = br.read_bits(3)? as usize + 3;
                if all_lens.len() + rep > total {
                    return Err("DEFLATE zero-repeat overflow".into());
                }
                all_lens.extend(std::iter::repeat_n(0u8, rep));
            }
            18 => {
                let rep = br.read_bits(7)? as usize + 11;
                if all_lens.len() + rep > total {
                    return Err("DEFLATE long zero-repeat overflow".into());
                }
                all_lens.extend(std::iter::repeat_n(0u8, rep));
            }
            _ => return Err(format!("invalid code-length symbol {sym}")),
        }
    }
    let lit = HuffTable::build(&all_lens[..hlit])?;
    let dist = HuffTable::build(&all_lens[hlit..])?;
    Ok((lit, dist))
}

fn deflate_decompress(input: &[u8], max_out: usize) -> Result<(Vec<u8>, usize), String> {
    const LEN_BASE: [usize; 29] = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
        131, 163, 195, 227, 258,
    ];
    const LEN_EXTRA: [u32; 29] = [
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
    ];
    const DIST_BASE: [usize; 30] = [
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
        2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
    ];
    const DIST_EXTRA: [u32; 30] = [
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12,
        13, 13,
    ];

    let mut br = BitReader::new(input);
    let mut out = Vec::new();
    loop {
        let bfinal = br.read_bits(1)?;
        let btype = br.read_bits(2)?;
        match btype {
            0 => {
                let len = br.read_u16_le_aligned()?;
                let nlen = br.read_u16_le_aligned()?;
                if len != !nlen {
                    return Err("corrupt stored DEFLATE block length check".into());
                }
                br.read_bytes_aligned(len as usize, &mut out, max_out)?;
            }
            1 | 2 => {
                let (lit_tbl, dist_tbl) = if btype == 1 {
                    fixed_tables()?
                } else {
                    dynamic_tables(&mut br)?
                };
                loop {
                    let sym = lit_tbl.decode(&mut br)?;
                    if sym < 256 {
                        if out.len() >= max_out {
                            return Err(format!("DEFLATE output exceeds cap ({max_out} bytes)"));
                        }
                        out.push(sym as u8);
                    } else if sym == 256 {
                        break;
                    } else {
                        let lidx = (sym as usize).checked_sub(257).ok_or("bad length sym")?;
                        if lidx >= LEN_BASE.len() {
                            return Err(format!("invalid DEFLATE length symbol {sym}"));
                        }
                        let length = LEN_BASE[lidx] + br.read_bits(LEN_EXTRA[lidx])? as usize;
                        let dsym = dist_tbl.decode(&mut br)? as usize;
                        if dsym >= DIST_BASE.len() {
                            return Err(format!("invalid DEFLATE distance symbol {dsym}"));
                        }
                        let dist = DIST_BASE[dsym] + br.read_bits(DIST_EXTRA[dsym])? as usize;
                        if dist == 0 || dist > out.len() {
                            return Err("DEFLATE back-reference before start of output".into());
                        }
                        if out.len().saturating_add(length) > max_out {
                            return Err(format!("DEFLATE output exceeds cap ({max_out} bytes)"));
                        }
                        for _ in 0..length {
                            let b = out[out.len() - dist];
                            out.push(b);
                        }
                    }
                }
            }
            _ => return Err("reserved DEFLATE block type 3".into()),
        }
        if bfinal != 0 {
            break;
        }
    }
    Ok((out, br.pos))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Encodes bytes as a valid RFC 1950 zlib stream using RFC 1951 stored blocks (0 external crates).
    fn zlib_compress_stored(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len() + 16);
        out.push(0x78); // CMF: deflate, 32K window
        out.push(0x01); // FLG: valid FCHECK ((0x7801 % 31) == 0)
        if data.is_empty() {
            out.push(0x01); // BFINAL=1, BTYPE=00
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&(!0u16).to_le_bytes());
        } else {
            let chunks: Vec<&[u8]> = data.chunks(65535).collect();
            for (idx, chunk) in chunks.iter().enumerate() {
                let bfinal = u8::from(idx + 1 == chunks.len());
                out.push(bfinal);
                let len = chunk.len() as u16;
                out.extend_from_slice(&len.to_le_bytes());
                out.extend_from_slice(&(!len).to_le_bytes());
                out.extend_from_slice(chunk);
            }
        }
        out.extend_from_slice(&adler32(data).to_be_bytes());
        out
    }

    fn build_synthetic_xar(files: &[(&str, &[u8], bool)]) -> Vec<u8> {
        let mut heap = Vec::new();
        let mut xml = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?><xar><toc>");
        for (idx, (name, raw, compress)) in files.iter().enumerate() {
            let offset = heap.len();
            let payload = if *compress {
                zlib_compress_stored(raw)
            } else {
                (*raw).to_vec()
            };
            let style = if *compress {
                "application/x-gzip"
            } else {
                "application/octet-stream"
            };
            heap.extend_from_slice(&payload);
            // Support single nested dir/file syntax for test coverage
            if let Some((dir, leaf)) = name.split_once('/') {
                xml.push_str(&format!(
                    "<file id=\"d{idx}\"><name>{dir}</name><type>directory</type>\
                     <file id=\"f{idx}\"><name>{leaf}</name><type>file</type>\
                     <data><offset>{offset}</offset><length>{}</length><size>{}</size>\
                     <encoding style=\"{style}\"/></data></file></file>",
                    payload.len(),
                    raw.len()
                ));
            } else {
                xml.push_str(&format!(
                    "<file id=\"f{idx}\"><name>{name}</name><type>file</type>\
                     <data><offset>{offset}</offset><length>{}</length><size>{}</size>\
                     <encoding style=\"{style}\"/></data></file>",
                    payload.len(),
                    raw.len()
                ));
            }
        }
        xml.push_str("</toc></xar>");
        let toc_comp = zlib_compress_stored(xml.as_bytes());
        let mut xar = Vec::new();
        xar.extend_from_slice(&XAR_MAGIC);
        xar.extend_from_slice(&28u16.to_be_bytes());
        xar.extend_from_slice(&1u16.to_be_bytes());
        xar.extend_from_slice(&(toc_comp.len() as u64).to_be_bytes());
        xar.extend_from_slice(&(xml.len() as u64).to_be_bytes());
        xar.extend_from_slice(&1u32.to_be_bytes()); // SHA-1 cksum alg id
        xar.extend_from_slice(&toc_comp);
        xar.extend_from_slice(&heap);
        xar
    }

    #[test]
    fn detects_all_known_pkg_container_magics() {
        assert_eq!(detect_pkg_kind(b"xar!\x00\x1c"), PkgContainerKind::AppleXar);
        assert_eq!(detect_pkg_kind(b"PK\x03\x04\x14\x00"), PkgContainerKind::ZipPackage);
        assert_eq!(detect_pkg_kind(b"\x7fPKG\x80\x00"), PkgContainerKind::PlayStationPkg);
        assert_eq!(detect_pkg_kind(b"\x7fCNT\x00\x00"), PkgContainerKind::PlayStationCnt);
        assert_eq!(detect_pkg_kind(b"PKGV0002"), PkgContainerKind::WallpaperEnginePkg);
        assert_eq!(detect_pkg_kind(b""), PkgContainerKind::Unknown);
        assert_eq!(detect_pkg_kind(b"ABCD1234"), PkgContainerKind::Unknown);
    }

    #[test]
    fn zlib_stored_fixed_dynamic_huffman_and_gzip_vectors() {
        // 1. Stored block (BTYPE=00) roundtrip + cap + bad Adler-32
        let sample = b"RustWin zero-crate XAR payload test 1234567890!";
        let z = zlib_compress_stored(sample);
        assert_eq!(zlib_decompress(&z, 1024).unwrap(), sample);
        assert!(zlib_decompress(&z, 4).is_err(), "zip-bomb cap must reject");
        let mut bad = z.clone();
        *bad.last_mut().unwrap() ^= 0xFF;
        assert!(zlib_decompress(&bad, 1024).is_err(), "bad adler32 must fail");

        // 2. Real RFC 1950 Fixed Huffman (BTYPE=01) vector from zlib.compress(..., 1)
        const FIXED_Z: &[u8] = &[
            120, 1, 243, 72, 205, 201, 201, 215, 81, 8, 42, 45, 46, 9, 207, 204, 83, 72, 203, 172,
            72, 77, 81, 240, 40, 77, 75, 203, 77, 204, 83, 136, 112, 12, 82, 40, 73, 45, 46, 81, 4,
            0, 6, 113, 13, 62,
        ];
        assert_eq!((FIXED_Z[2] >> 1) & 3, 1);
        assert_eq!(
            zlib_decompress(FIXED_Z, 1024).unwrap(),
            b"Hello, RustWin fixed Huffman XAR test!"
        );

        // 3. Real RFC 1950 Dynamic Huffman (BTYPE=10) vector from zlib.compress(..., 9)
        const DYN_Z: &[u8] = &[
            120, 218, 141, 210, 59, 14, 194, 48, 16, 69, 209, 158, 189, 32, 249, 205, 248, 91,
            176, 22, 203, 136, 8, 138, 4, 34, 148, 134, 221, 211, 192, 116, 99, 189, 254, 86, 87,
            103, 121, 30, 239, 207, 57, 132, 112, 217, 199, 103, 125, 141, 91, 31, 235, 254, 24,
            253, 186, 28, 163, 223, 199, 182, 141, 30, 78, 203, 47, 130, 31, 193, 34, 241, 35,
            177, 72, 253, 72, 45, 138, 126, 20, 45, 74, 126, 148, 44, 202, 126, 148, 45, 42, 126,
            84, 44, 170, 126, 84, 45, 106, 126, 212, 254, 17, 38, 199, 97, 203, 49, 91, 110, 207,
            49, 121, 14, 155, 142, 201, 116, 216, 117, 76, 174, 195, 182, 99, 178, 29, 246, 29,
            147, 239, 176, 241, 40, 132, 61, 84, 194, 30, 26, 97, 79, 2, 97, 79, 64, 216, 19, 33,
            236, 137, 18, 246, 36, 18, 246, 36, 17, 246, 36, 19, 246, 164, 48, 246, 164, 50, 246,
            164, 49, 246, 52, 48, 246, 20, 140, 61, 21, 198, 158, 42, 99, 79, 35, 97, 79, 19, 97,
            79, 51, 97, 79, 11, 97, 79, 43, 97, 79, 219, 204, 222, 23, 108, 74, 29, 248,
        ];
        assert_eq!((DYN_Z[2] >> 1) & 3, 2);
        let dyn_out = zlib_decompress(DYN_Z, 4096).unwrap();
        assert_eq!(dyn_out.len(), 1494);
        assert!(dyn_out.starts_with(b"entry-000=payload_alpha_beta_gamma_0\n"));
        assert!(dyn_out.ends_with(b"entry-039=payload_alpha_beta_gamma_5\n"));

        // 4. Real RFC 1952 gzip (1F 8B) stream
        const GZIP_V: &[u8] = &[
            31, 139, 8, 0, 0, 0, 0, 0, 2, 255, 243, 72, 205, 201, 201, 215, 81, 8, 42, 45, 46, 9,
            207, 204, 83, 72, 203, 172, 72, 77, 81, 240, 40, 77, 75, 203, 77, 204, 83, 136, 112,
            12, 82, 40, 73, 45, 46, 81, 4, 0, 58, 210, 225, 53, 38, 0, 0, 0,
        ];
        assert_eq!(
            zlib_or_gzip_decompress(GZIP_V, 1024).unwrap(),
            b"Hello, RustWin fixed Huffman XAR test!"
        );
    }

    #[test]
    fn xar_pkg_list_inspect_and_extract_roundtrip() {
        let base = std::env::temp_dir().join(format!("rustwin-xar-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let pkg_path = base.join("sample.pkg");
        let xar_bytes = build_synthetic_xar(&[
            ("Distribution", b"<installer-gui-script/>", false),
            ("Payload/readme.txt", b"Hello from macOS pkg!", true),
        ]);
        fs::write(&pkg_path, &xar_bytes).unwrap();

        let insp = inspect_pkg_file(&pkg_path).unwrap();
        assert_eq!(insp.kind, PkgContainerKind::AppleXar);
        assert_eq!(insp.entry_count, Some(3)); // Distribution, Payload (dir), Payload/readme.txt

        let out_dir = base.join("out");
        let rep = extract_xar_file(&pkg_path, &out_dir, DEFAULT_MAX_EXTRACT_BYTES).unwrap();
        assert_eq!(rep.files_extracted, 2);
        assert_eq!(rep.dirs_created, 1);
        assert_eq!(fs::read(out_dir.join("Distribution")).unwrap(), b"<installer-gui-script/>");
        assert_eq!(
            fs::read(out_dir.join("Payload").join("readme.txt")).unwrap(),
            b"Hello from macOS pkg!"
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn hostile_xar_toc_blocks_traversal_ads_dos_trailing_ea_dups_and_overwrites() {
        for evil in [
            "../escape.txt",
            "a/../../escape.txt",
            "/abs/file.txt",
            "C:/win.txt",
            "foo:stream",
            "CON.txt",
            "CONIN$",
            "CONOUT$.log",
            "foo.",
            "foo. ",
            "bar ",
            "a<b.txt",
            "a|b.txt",
            "a\x07b",
            "a\0b",
        ] {
            assert!(sanitize_xar_rel_path(evil).is_err(), "must reject {evil:?}");
        }
        let evil_xml = "<xar><toc><file id=\"1\"><name>..</name><type>directory</type>\
                        <file id=\"2\"><name>pwn.exe</name><type>file</type></file></file></toc></xar>";
        assert!(parse_xar_toc_xml(evil_xml).is_err());

        // <ea><name> before real <name> must NOT hijack the filename, and comments in <name> concatenate cleanly
        let ea_xml = "<xar><toc><file id=\"1\">\
                      <ea><name>com.apple.quarantine</name><offset>0</offset><length>9</length><size>9</size></ea>\
                      <name>real<!--split-->.txt</name><type>file</type>\
                      <data><offset>0</offset><length>5</length><size>5</size><encoding style=\"application/octet-stream\"/></data>\
                      </file></toc></xar>";
        let parsed = parse_xar_toc_xml(ea_xml).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].path, "real.txt");
        assert_eq!(parsed[0].size, 5);

        // Invalid numeric field must fail instead of silently defaulting to 0
        let bad_num = "<xar><toc><file id=\"1\"><name>a.txt</name><type>file</type>\
                       <data><offset>not_a_num</offset><length>1</length><size>1</size></data></file></toc></xar>";
        assert!(parse_xar_toc_xml(bad_num).is_err());

        // Missing style on <encoding> must fail instead of silently treating compressed data as raw
        let bad_enc = "<xar><toc><file id=\"1\"><name>a.txt</name><type>file</type>\
                       <data><offset>0</offset><length>1</length><size>1</size><encoding/></data></file></toc></xar>";
        assert!(parse_xar_toc_xml(bad_enc).is_err());

        // Duplicate entries and pre-existing user files are NEVER silently overwritten
        let base = std::env::temp_dir().join(format!("rustwin-xar-dup-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let dup_pkg = base.join("dup.pkg");
        let dup_bytes = build_synthetic_xar(&[("same.txt", b"FIRST", false), ("SAME.TXT", b"SECON", false)]);
        fs::write(&dup_pkg, &dup_bytes).unwrap();
        let out1 = base.join("out1");
        assert!(extract_xar_file(&dup_pkg, &out1, DEFAULT_MAX_EXTRACT_BYTES).is_err());
        assert!(!out1.exists(), "duplicate rejection must happen before writing");

        let single_pkg = base.join("one.pkg");
        fs::write(&single_pkg, build_synthetic_xar(&[("keep.txt", b"NEW", false)])).unwrap();
        let out2 = base.join("out2");
        fs::create_dir_all(&out2).unwrap();
        fs::write(out2.join("keep.txt"), b"ORIGINAL").unwrap();
        assert!(extract_xar_file(&single_pkg, &out2, DEFAULT_MAX_EXTRACT_BYTES).is_err());
        assert_eq!(fs::read(out2.join("keep.txt")).unwrap(), b"ORIGINAL");

        // Short (< 28 byte) PS3 .pkg gives clean container classification instead of raw EOF
        let ps_pkg = base.join("short.pkg");
        fs::write(&ps_pkg, b"\x7fPKG1234").unwrap();
        let err = list_xar_file(&ps_pkg).unwrap_err();
        assert!(err.contains("playstation_pkg"), "got: {err}");

        let _ = fs::remove_dir_all(&base);
    }
}
