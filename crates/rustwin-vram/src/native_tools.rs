// SPDX-License-Identifier: Apache-2.0
#![cfg(windows)]
//! Built-in Pure-Rust Everyday System & Developer Utilities (`native_tools.rs`).
//!
//! Zero external crates (`std` + System32 Win32 CNG `bcrypt.dll` only), zero `OpenProcess`
//! declarations, Windows 10 22H2+ & Windows 11 compatible:
//! 1. **Streaming SHA-256 (`sha256_file_streaming`, `Sha256Hasher`, `sha256_verify_hex_ct`)**:
//!    64 KiB buffered FIPS 180-4 SHA-256 + constant-time hex digest verification.
//! 2. **Bounded Disk Usage Analyzer (`disk_usage_summary`)**:
//!    Iterative breadth-first recursive folder analyzer (max depth 12, max 100k entries),
//!    skipping NTFS reparse points/junctions (`FILE_ATTRIBUTE_REPARSE_POINT`) so symlinks
//!    never loop.
//! 3. **Fast Native File & Text Search (`native_find`)**:
//!    Case-insensitive file-name and in-file UTF-8 text search skipping `.git`, `target`,
//!    `node_modules`, `.venv`, reparse points, and binary / >2 MiB files in text mode.
//! 4. **Offline Developer Utilities (`dev_tool_uuid_v4`, `dev_base64_encode`,
//!    `dev_base64_decode`, `dev_hex_encode`, `dev_json_pretty`)**:
//!    Win32 `BCryptGenRandom` UUID v4, RFC 4648 Base64, lowercase hex, and pure-Rust
//!    RFC 8259 JSON validator & 2-space pretty-printer.

use std::collections::VecDeque;
use std::ffi::{OsStr, c_void};
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::ptr::null_mut;

use crate::json_escape;

const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;
const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;

/// Buffer size for streaming file SHA-256 hashing (64 KiB).
pub const SHA256_STREAM_BUF_BYTES: usize = 64 * 1024;
/// Maximum directory recursion depth for `disk_usage_summary`.
pub const DU_MAX_DEPTH: usize = 12;
/// Maximum filesystem entries scanned by `disk_usage_summary`.
pub const DU_MAX_ENTRIES: usize = 100_000;
/// Maximum directory recursion depth for `native_find`.
pub const FIND_MAX_DEPTH: usize = 64;
/// Maximum filesystem entries inspected by `native_find`.
pub const FIND_MAX_VISITED_ENTRIES: usize = 500_000;
/// Maximum file size (2 MiB) scanned in `native_find(..., search_text = true)`.
pub const FIND_MAX_TEXT_FILE_BYTES: u64 = 2 * 1024 * 1024;
/// Maximum nesting depth permitted by the pure-Rust RFC 8259 JSON parser.
const MAX_JSON_DEPTH: usize = 128;

const FIND_SKIP_DIRS: &[&str] = &[".git", "target", "node_modules", ".venv"];

// ---------------------------------------------------------------------------
// Win32 FFI for System32 CNG CSPRNG (`bcrypt.dll!BCryptGenRandom`)
// ---------------------------------------------------------------------------

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LoadLibraryExW(lpLibFileName: *const u16, hFile: isize, dwFlags: u32) -> isize;
    fn FreeLibrary(hLibModule: isize) -> i32;
    fn GetProcAddress(hModule: isize, lpProcName: *const u8) -> *const c_void;
    fn GetLastError() -> u32;
}

type FnBCryptGenRandom = unsafe extern "system" fn(
    h_algorithm: *mut c_void,
    pb_buffer: *mut u8,
    cb_buffer: u32,
    dw_flags: u32,
) -> i32;

struct ModuleGuard(isize);

impl Drop for ModuleGuard {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: Valid HMODULE loaded via `LoadLibraryExW` and owned exclusively by this guard.
            unsafe {
                let _ = FreeLibrary(self.0);
            }
        }
    }
}

fn is_reparse_or_symlink(meta: &fs::Metadata) -> bool {
    meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

// ===========================================================================
// 1. Streaming FIPS 180-4 SHA-256 & Constant-Time Hex Verification
// ===========================================================================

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

/// Self-contained streaming pure-Rust FIPS 180-4 SHA-256 hasher.
#[derive(Debug, Clone)]
pub struct Sha256Hasher {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bytes: u64,
}

impl Default for Sha256Hasher {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256Hasher {
    /// Initializes a fresh FIPS 180-4 SHA-256 state.
    pub const fn new() -> Self {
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

    /// Feeds an arbitrary chunk of bytes into the SHA-256 stream.
    pub fn update(&mut self, mut data: &[u8]) {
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

    /// Finalizes padding and returns the 32-byte raw SHA-256 digest.
    pub fn finalize(mut self) -> [u8; 32] {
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

    /// Finalizes and encodes the digest as a 64-character lowercase hexadecimal string.
    pub fn finalize_hex(self) -> String {
        dev_hex_encode(&self.finalize())
    }
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_sha256_hex(hex: &str) -> Option<[u8; 32]> {
    let trimmed = hex.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, pair) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

/// Constant-time comparison of two 64-character hexadecimal SHA-256 digests (case-insensitive).
/// Returns `Err` if either digest is not a valid 64-character hex SHA-256 string.
pub fn sha256_verify_hex_ct(actual_hex: &str, expected_hex: &str) -> Result<bool, String> {
    let actual = decode_sha256_hex(actual_hex)
        .ok_or_else(|| "actual SHA-256 digest is not valid 64-char hex".to_string())?;
    let expected = decode_sha256_hex(expected_hex)
        .ok_or_else(|| "expected SHA-256 digest must be exactly 64 hexadecimal characters".to_string())?;
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= actual[i] ^ expected[i];
    }
    Ok(std::hint::black_box(diff) == 0)
}

/// Streams `path` in 64 KiB chunks and returns `(lowercase_sha256_hex, total_bytes_read)`.
pub fn sha256_file_streaming(path: &Path) -> Result<(String, u64), String> {
    let meta = fs::metadata(path)
        .map_err(|e| format!("cannot stat '{}': {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("'{}' is not a regular file", path.display()));
    }
    let mut file = File::open(path)
        .map_err(|e| format!("cannot open '{}': {e}", path.display()))?;
    let mut hasher = Sha256Hasher::new();
    let mut buf = vec![0u8; SHA256_STREAM_BUF_BYTES];
    let mut total_bytes = 0u64;
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                hasher.update(&buf[..n]);
                total_bytes = total_bytes.saturating_add(n as u64);
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("read error on '{}': {e}", path.display())),
        }
    }
    Ok((hasher.finalize_hex(), total_bytes))
}

/// Formats a `rustwin hash` outcome as a compact JSON object.
pub fn hash_result_to_json(
    path: &Path,
    sha256: &str,
    bytes: u64,
    expected: Option<&str>,
    verified: Option<bool>,
) -> String {
    let ok = verified.unwrap_or(true);
    let mut out = format!(
        "{{\"ok\":{ok},\"path\":\"{}\",\"sha256\":\"{sha256}\",\"bytes\":{bytes}",
        json_escape(&path.to_string_lossy()),
    );
    if let (Some(exp), Some(ver)) = (expected, verified) {
        let _ = write!(
            out,
            ",\"expected\":\"{}\",\"verified\":{ver}",
            json_escape(&exp.trim().to_ascii_lowercase())
        );
    }
    out.push('}');
    out
}

// ===========================================================================
// 2. Bounded Recursive Disk Usage Analyzer (`du`)
// ===========================================================================

/// Formats a byte count into human-readable IEC units (`B`, `KiB`, `MiB`, `GiB`, `TiB`).
pub fn format_bytes_human(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    const TIB: f64 = 1024.0 * 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= TIB {
        format!("{:.2} TiB", b / TIB)
    } else if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.2} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

/// Aggregated size entry for a single top-level child of the analyzed directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskUsageEntry {
    pub name: String,
    pub path: PathBuf,
    pub bytes: u64,
    pub file_count: u64,
    pub dir_count: u64,
    pub is_dir: bool,
}

/// Bounded recursive disk usage summary report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskUsageReport {
    pub root: PathBuf,
    pub total_bytes: u64,
    pub total_files: u64,
    pub total_dirs: u64,
    pub entries_scanned: usize,
    pub skipped_reparse: u64,
    pub skipped_errors: u64,
    pub truncated: bool,
    pub top_entries: Vec<DiskUsageEntry>,
}

impl DiskUsageReport {
    /// Renders a clean human-readable summary table of the largest entries.
    pub fn format_table(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "=== RustWin Disk Usage: {} ===", self.root.display());
        let _ = writeln!(
            out,
            "Total: {} ({} files, {} dirs, {} entries scanned{}{})",
            format_bytes_human(self.total_bytes),
            self.total_files,
            self.total_dirs,
            self.entries_scanned,
            if self.skipped_reparse > 0 {
                format!(", {} reparse skipped", self.skipped_reparse)
            } else {
                String::new()
            },
            if self.truncated {
                ", TRUNCATED at cap"
            } else {
                ""
            }
        );
        if self.top_entries.is_empty() {
            let _ = writeln!(out, "  (empty)");
            return out;
        }
        for entry in &self.top_entries {
            let pct = if self.total_bytes > 0 {
                (entry.bytes as f64 / self.total_bytes as f64) * 100.0
            } else {
                0.0
            };
            let kind = if entry.is_dir { "[DIR] " } else { "[FILE]" };
            let _ = writeln!(
                out,
                "  {:>10}  {:>5.1}%  {}  {}  ({} files)",
                format_bytes_human(entry.bytes),
                pct,
                kind,
                entry.name,
                entry.file_count
            );
        }
        out
    }

    /// Serializes the disk usage report to compact JSON (zero external crates).
    pub fn to_json(&self) -> String {
        let mut out = format!(
            "{{\"ok\":true,\"root\":\"{}\",\"total_bytes\":{},\"total_human\":\"{}\",\"total_files\":{},\"total_dirs\":{},\"entries_scanned\":{},\"skipped_reparse\":{},\"skipped_errors\":{},\"truncated\":{},\"top_entries\":[",
            json_escape(&self.root.to_string_lossy()),
            self.total_bytes,
            json_escape(&format_bytes_human(self.total_bytes)),
            self.total_files,
            self.total_dirs,
            self.entries_scanned,
            self.skipped_reparse,
            self.skipped_errors,
            self.truncated
        );
        for (idx, e) in self.top_entries.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            let _ = write!(
                out,
                "{{\"name\":\"{}\",\"path\":\"{}\",\"bytes\":{},\"human\":\"{}\",\"file_count\":{},\"dir_count\":{},\"is_dir\":{}}}",
                json_escape(&e.name),
                json_escape(&e.path.to_string_lossy()),
                e.bytes,
                json_escape(&format_bytes_human(e.bytes)),
                e.file_count,
                e.dir_count,
                e.is_dir
            );
        }
        out.push_str("]}");
        out
    }
}

/// Computes bounded recursive folder sizes under `root`, aggregating top-level children sorted
/// descending by size (capped at `DU_MAX_DEPTH = 12` and `DU_MAX_ENTRIES = 100_000`, skipping
/// all NTFS reparse points/junctions/symlinks so cycles can never occur).
pub fn disk_usage_summary(root: &Path, top_n: usize) -> Result<DiskUsageReport, String> {
    let root_meta = fs::metadata(root)
        .map_err(|e| format!("cannot access '{}': {e}", root.display()))?;

    if root_meta.is_file() {
        let bytes = root_meta.len();
        let name = root
            .file_name()
            .map_or_else(|| root.to_string_lossy().into_owned(), |n| n.to_string_lossy().into_owned());
        let mut top_entries = vec![DiskUsageEntry {
            name,
            path: root.to_path_buf(),
            bytes,
            file_count: 1,
            dir_count: 0,
            is_dir: false,
        }];
        top_entries.truncate(top_n);
        return Ok(DiskUsageReport {
            root: root.to_path_buf(),
            total_bytes: bytes,
            total_files: 1,
            total_dirs: 0,
            entries_scanned: 1,
            skipped_reparse: 0,
            skipped_errors: 0,
            truncated: false,
            top_entries,
        });
    }

    if !root_meta.is_dir() {
        return Err(format!("'{}' is neither a file nor a directory", root.display()));
    }

    let rd = fs::read_dir(root)
        .map_err(|e| format!("cannot read directory '{}': {e}", root.display()))?;

    let mut children: Vec<DiskUsageEntry> = Vec::new();
    let mut queue: VecDeque<(PathBuf, usize, usize)> = VecDeque::new();
    let mut total_bytes = 0u64;
    let mut total_files = 0u64;
    let mut total_dirs = 0u64;
    let mut entries_scanned = 0usize;
    let mut skipped_reparse = 0u64;
    let mut skipped_errors = 0u64;
    let mut truncated = false;

    for entry_res in rd {
        if entries_scanned >= DU_MAX_ENTRIES {
            truncated = true;
            break;
        }
        let Ok(entry) = entry_res else {
            skipped_errors = skipped_errors.saturating_add(1);
            continue;
        };
        entries_scanned += 1;
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            skipped_errors = skipped_errors.saturating_add(1);
            continue;
        };
        if is_reparse_or_symlink(&meta) {
            skipped_reparse = skipped_reparse.saturating_add(1);
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if meta.is_dir() {
            total_dirs = total_dirs.saturating_add(1);
            let idx = children.len();
            children.push(DiskUsageEntry {
                name,
                path: path.clone(),
                bytes: 0,
                file_count: 0,
                dir_count: 0,
                is_dir: true,
            });
            if DU_MAX_DEPTH > 1 {
                queue.push_back((path, 1, idx));
            }
        } else if meta.is_file() {
            let len = meta.len();
            total_bytes = total_bytes.saturating_add(len);
            total_files = total_files.saturating_add(1);
            children.push(DiskUsageEntry {
                name,
                path,
                bytes: len,
                file_count: 1,
                dir_count: 0,
                is_dir: false,
            });
        }
    }

    // Breadth-first expansion distributes the 100k entry budget fairly across top-level folders.
    while let Some((dir_path, depth, child_idx)) = queue.pop_front() {
        if entries_scanned >= DU_MAX_ENTRIES {
            truncated = true;
            break;
        }
        if depth >= DU_MAX_DEPTH {
            continue;
        }
        let Ok(sub_rd) = fs::read_dir(&dir_path) else {
            skipped_errors = skipped_errors.saturating_add(1);
            continue;
        };
        for entry_res in sub_rd {
            if entries_scanned >= DU_MAX_ENTRIES {
                truncated = true;
                break;
            }
            let Ok(entry) = entry_res else {
                skipped_errors = skipped_errors.saturating_add(1);
                continue;
            };
            entries_scanned += 1;
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                skipped_errors = skipped_errors.saturating_add(1);
                continue;
            };
            if is_reparse_or_symlink(&meta) {
                skipped_reparse = skipped_reparse.saturating_add(1);
                continue;
            }
            if meta.is_dir() {
                total_dirs = total_dirs.saturating_add(1);
                children[child_idx].dir_count = children[child_idx].dir_count.saturating_add(1);
                if depth + 1 < DU_MAX_DEPTH {
                    queue.push_back((p, depth + 1, child_idx));
                }
            } else if meta.is_file() {
                let len = meta.len();
                total_bytes = total_bytes.saturating_add(len);
                total_files = total_files.saturating_add(1);
                children[child_idx].bytes = children[child_idx].bytes.saturating_add(len);
                children[child_idx].file_count = children[child_idx].file_count.saturating_add(1);
            }
        }
    }

    children.sort_by(|a, b| {
        b.bytes
            .cmp(&a.bytes)
            .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
            .then_with(|| a.name.cmp(&b.name))
    });
    children.truncate(top_n);

    Ok(DiskUsageReport {
        root: root.to_path_buf(),
        total_bytes,
        total_files,
        total_dirs,
        entries_scanned,
        skipped_reparse,
        skipped_errors,
        truncated,
        top_entries: children,
    })
}

// ===========================================================================
// 3. Fast Native File-Name & In-File UTF-8 Text Search (`find`)
// ===========================================================================

/// Single match emitted by [`native_find`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindHit {
    pub path: PathBuf,
    /// 1-based line number when `search_text == true`; `None` in file-name mode.
    pub line: Option<usize>,
    /// Trimmed matching line snippet when `search_text == true`; `None` in file-name mode.
    pub preview: Option<String>,
}

impl FindHit {
    /// Serializes a single search hit as a compact JSON object.
    pub fn to_json(&self) -> String {
        let mut out = format!("{{\"path\":\"{}\"", json_escape(&self.path.to_string_lossy()));
        if let Some(line) = self.line {
            let _ = write!(out, ",\"line\":{line}");
        }
        if let Some(ref preview) = self.preview {
            let _ = write!(out, ",\"preview\":\"{}\"", json_escape(preview));
        }
        out.push('}');
        out
    }
}

/// Formats a full `native_find` result list as compact JSON.
pub fn find_hits_to_json(root: &Path, query: &str, search_text: bool, hits: &[FindHit]) -> String {
    let mut out = format!(
        "{{\"ok\":true,\"root\":\"{}\",\"query\":\"{}\",\"mode\":\"{}\",\"count\":{},\"hits\":[",
        json_escape(&root.to_string_lossy()),
        json_escape(query),
        if search_text { "text" } else { "filename" },
        hits.len()
    );
    for (idx, hit) in hits.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&hit.to_json());
    }
    out.push_str("]}");
    out
}

fn should_skip_find_dir(name: &str) -> bool {
    FIND_SKIP_DIRS
        .iter()
        .any(|skip| skip.eq_ignore_ascii_case(name))
}

fn contains_case_insensitive(haystack: &str, needle_lower: &str, needle_is_ascii: bool) -> bool {
    if needle_lower.is_empty() {
        return true;
    }
    if needle_is_ascii {
        let hb = haystack.as_bytes();
        let nb = needle_lower.as_bytes();
        if nb.len() > hb.len() {
            return false;
        }
        return hb
            .windows(nb.len())
            .any(|win| win.eq_ignore_ascii_case(nb));
    }
    haystack.to_lowercase().contains(needle_lower)
}

fn normalize_exts(exts: &[String]) -> Vec<String> {
    exts.iter()
        .flat_map(|raw| raw.split(','))
        .map(|s| s.trim().trim_start_matches('.').to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect()
}

fn matches_ext_filter(path: &Path, norm_exts: &[String]) -> bool {
    if norm_exts.is_empty() {
        return true;
    }
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| norm_exts.iter().any(|allowed| allowed.eq_ignore_ascii_case(ext)))
}

fn truncate_preview(line: &str, max_chars: usize) -> String {
    let mut chars = line.chars();
    let head: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{head}...")
    } else {
        head
    }
}

fn scan_text_file(
    path: &Path,
    size_bytes: u64,
    needle_lower: &str,
    needle_is_ascii: bool,
    max_results: usize,
    hits: &mut Vec<FindHit>,
) {
    if size_bytes == 0 || size_bytes > FIND_MAX_TEXT_FILE_BYTES || hits.len() >= max_results {
        return;
    }
    let Ok(bytes) = fs::read(path) else {
        return;
    };
    // Skip binary files (NUL bytes or invalid UTF-8).
    if bytes.contains(&0) {
        return;
    }
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return;
    };
    for (idx, line) in text.lines().enumerate() {
        if contains_case_insensitive(line, needle_lower, needle_is_ascii) {
            hits.push(FindHit {
                path: path.to_path_buf(),
                line: Some(idx + 1),
                preview: Some(truncate_preview(line.trim(), 200)),
            });
            if hits.len() >= max_results {
                break;
            }
        }
    }
}

/// Fast pure-Rust file-name & in-file UTF-8 text search.
///
/// - Case-insensitive substring matching (zero-allocation fast path for ASCII queries, full
///   UTF-8 case folding for non-ASCII queries).
/// - Automatically skips `.git`, `target`, `node_modules`, `.venv`, and NTFS reparse points.
/// - In `search_text == true` mode, skips binary files (NUL bytes / non-UTF-8) and files >2 MiB.
pub fn native_find(
    root: &Path,
    query: &str,
    search_text: bool,
    exts: &[String],
    max_results: usize,
) -> Result<Vec<FindHit>, String> {
    if query.is_empty() {
        return Err("search query must not be empty".into());
    }
    let root_meta = fs::metadata(root)
        .map_err(|e| format!("cannot access '{}': {e}", root.display()))?;
    if max_results == 0 {
        return Ok(Vec::new());
    }

    let needle_is_ascii = query.is_ascii();
    let needle_lower = if needle_is_ascii {
        query.to_ascii_lowercase()
    } else {
        query.to_lowercase()
    };
    let norm_exts = normalize_exts(exts);
    let mut hits = Vec::new();

    if root_meta.is_file() {
        if matches_ext_filter(root, &norm_exts) {
            if search_text {
                scan_text_file(
                    root,
                    root_meta.len(),
                    &needle_lower,
                    needle_is_ascii,
                    max_results,
                    &mut hits,
                );
            } else if let Some(name) = root.file_name().map(|n| n.to_string_lossy())
                && contains_case_insensitive(&name, &needle_lower, needle_is_ascii)
            {
                hits.push(FindHit {
                    path: root.to_path_buf(),
                    line: None,
                    preview: None,
                });
            }
        }
        return Ok(hits);
    }

    if !root_meta.is_dir() {
        return Err(format!("'{}' is neither a file nor a directory", root.display()));
    }

    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    let mut visited = 0usize;

    while let Some((dir, depth)) = stack.pop() {
        if hits.len() >= max_results || visited >= FIND_MAX_VISITED_ENTRIES {
            break;
        }
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        let mut entries: Vec<(String, PathBuf)> = rd
            .flatten()
            .map(|e| (e.file_name().to_string_lossy().into_owned(), e.path()))
            .collect();
        // Deterministic ordering across runs; reverse-push subdirs so stack visits ascending.
        entries.sort_by_key(|a| a.0.to_ascii_lowercase());

        let mut subdirs: Vec<(PathBuf, usize)> = Vec::new();
        for (name, path) in entries {
            if hits.len() >= max_results || visited >= FIND_MAX_VISITED_ENTRIES {
                break;
            }
            visited += 1;
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if is_reparse_or_symlink(&meta) {
                continue;
            }
            if meta.is_dir() {
                if should_skip_find_dir(&name) {
                    continue;
                }
                if !search_text
                    && norm_exts.is_empty()
                    && contains_case_insensitive(&name, &needle_lower, needle_is_ascii)
                {
                    hits.push(FindHit {
                        path: path.clone(),
                        line: None,
                        preview: None,
                    });
                    if hits.len() >= max_results {
                        break;
                    }
                }
                if depth < FIND_MAX_DEPTH {
                    subdirs.push((path, depth + 1));
                }
            } else if meta.is_file() {
                if !matches_ext_filter(&path, &norm_exts) {
                    continue;
                }
                if search_text {
                    scan_text_file(
                        &path,
                        meta.len(),
                        &needle_lower,
                        needle_is_ascii,
                        max_results,
                        &mut hits,
                    );
                } else if contains_case_insensitive(&name, &needle_lower, needle_is_ascii) {
                    hits.push(FindHit {
                        path,
                        line: None,
                        preview: None,
                    });
                }
            }
        }
        for sd in subdirs.into_iter().rev() {
            stack.push(sd);
        }
    }

    Ok(hits)
}

// ===========================================================================
// 4. Pure-Rust Offline Developer Tools (UUID v4, Base64, Hex, JSON)
// ===========================================================================

/// Fills `buf` with cryptographically secure random bytes via Win32 System32
/// `bcrypt.dll!BCryptGenRandom(NULL, buf, len, BCRYPT_USE_SYSTEM_PREFERRED_RNG)`.
pub fn fill_csprng_bytes(buf: &mut [u8]) -> Result<(), String> {
    if buf.is_empty() {
        return Ok(());
    }
    let dll_w: Vec<u16> = OsStr::new("bcrypt.dll")
        .encode_wide()
        .chain(Some(0))
        .collect();
    // SAFETY: `dll_w` is NUL-terminated UTF-16; `LOAD_LIBRARY_SEARCH_SYSTEM32` restricts
    // resolution strictly to `%SystemRoot%\System32`.
    let hmod = unsafe { LoadLibraryExW(dll_w.as_ptr(), 0, LOAD_LIBRARY_SEARCH_SYSTEM32) };
    if hmod == 0 {
        // SAFETY: `GetLastError` is thread-local and always safe to call.
        let err = unsafe { GetLastError() };
        return Err(format!("LoadLibraryExW(bcrypt.dll) failed: error {err}"));
    }
    let guard = ModuleGuard(hmod);

    // SAFETY: `guard.0` is a valid HMODULE and symbol name is a NUL-terminated C string.
    let proc_ptr = unsafe { GetProcAddress(guard.0, c"BCryptGenRandom".as_ptr().cast::<u8>()) };
    if proc_ptr.is_null() {
        return Err("GetProcAddress(BCryptGenRandom) failed".into());
    }
    // SAFETY: `BCryptGenRandom` signature matches Windows CNG `bcrypt.h` ABI.
    let gen_random: FnBCryptGenRandom =
        unsafe { std::mem::transmute::<*const c_void, FnBCryptGenRandom>(proc_ptr) };

    for chunk in buf.chunks_mut(u32::MAX as usize) {
        // SAFETY: `null_mut()` is required with `BCRYPT_USE_SYSTEM_PREFERRED_RNG`;
        // `chunk` is a valid writable byte slice of `chunk.len()` bytes.
        let status = unsafe {
            gen_random(
                null_mut(),
                chunk.as_mut_ptr(),
                chunk.len() as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status < 0 {
            return Err(format!(
                "BCryptGenRandom failed: NTSTATUS 0x{:08X}",
                status as u32
            ));
        }
    }
    Ok(())
}

/// Generates an RFC 4122 / RFC 9562 Version 4 random UUID using Win32 `BCryptGenRandom`.
pub fn dev_tool_uuid_v4() -> String {
    let mut bytes = [0u8; 16];
    if fill_csprng_bytes(&mut bytes).is_err() {
        // Non-panicking defense-in-depth fallback using OS-seeded std `RandomState`.
        use std::collections::hash_map::RandomState;
        use std::hash::{BuildHasher, Hasher};
        let s1 = RandomState::new();
        let s2 = RandomState::new();
        let mut h1 = s1.build_hasher();
        h1.write_u32(std::process::id());
        let mut h2 = s2.build_hasher();
        h2.write_u64(h1.finish());
        bytes[0..8].copy_from_slice(&h1.finish().to_le_bytes());
        bytes[8..16].copy_from_slice(&h2.finish().to_le_bytes());
    }
    // Set version 4 (0100xxxx) and RFC 4122 variant 1 (10xxxxxx).
    bytes[6] = (bytes[6] & 0x0F) | 0x40;
    bytes[8] = (bytes[8] & 0x3F) | 0x80;

    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        bytes[6],
        bytes[7],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15],
    )
}

const B64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Encodes arbitrary bytes into RFC 4648 standard Base64 with `=` padding.
pub fn dev_base64_encode(input: &[u8]) -> String {
    if input.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let (chunks, rem) = input.as_chunks::<3>();
    for &[b0, b1, b2] in chunks {
        let n = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        out.push(B64_TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(B64_TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(B64_TABLE[((n >> 6) & 0x3F) as usize] as char);
        out.push(B64_TABLE[(n & 0x3F) as usize] as char);
    }
    match rem {
        [b0] => {
            let n = u32::from(*b0) << 16;
            out.push(B64_TABLE[((n >> 18) & 0x3F) as usize] as char);
            out.push(B64_TABLE[((n >> 12) & 0x3F) as usize] as char);
            out.push('=');
            out.push('=');
        }
        [b0, b1] => {
            let n = (u32::from(*b0) << 16) | (u32::from(*b1) << 8);
            out.push(B64_TABLE[((n >> 18) & 0x3F) as usize] as char);
            out.push(B64_TABLE[((n >> 12) & 0x3F) as usize] as char);
            out.push(B64_TABLE[((n >> 6) & 0x3F) as usize] as char);
            out.push('=');
        }
        _ => {}
    }
    out
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Decodes RFC 4648 standard Base64 (ignoring ASCII whitespace, strictly validating padding
/// placement, canonical zero trailing pad bits, and alphabet characters).
pub fn dev_base64_decode(input: &str) -> Result<Vec<u8>, String> {
    let cleaned: Vec<u8> = input
        .bytes()
        .filter(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        .collect();
    if cleaned.is_empty() {
        return Ok(Vec::new());
    }
    if !cleaned.len().is_multiple_of(4) {
        return Err("invalid Base64 length (must be a multiple of 4)".into());
    }
    let total_chunks = cleaned.len() / 4;
    let mut out = Vec::with_capacity(total_chunks * 3);

    for (chunk_idx, q) in cleaned.as_chunks::<4>().0.iter().enumerate() {
        let is_last = chunk_idx + 1 == total_chunks;
        let Some(v0) = b64_val(q[0]) else {
            return Err(format!("invalid Base64 character at index {}", chunk_idx * 4));
        };
        let Some(v1) = b64_val(q[1]) else {
            return Err(format!(
                "invalid Base64 character at index {}",
                chunk_idx * 4 + 1
            ));
        };

        if q[2] == b'=' {
            if !is_last || q[3] != b'=' {
                return Err("invalid Base64 padding placement".into());
            }
            if (v1 & 0x0F) != 0 {
                return Err("non-canonical Base64 padding bits".into());
            }
            out.push((v0 << 2) | (v1 >> 4));
        } else {
            let Some(v2) = b64_val(q[2]) else {
                return Err(format!(
                    "invalid Base64 character at index {}",
                    chunk_idx * 4 + 2
                ));
            };
            if q[3] == b'=' {
                if !is_last {
                    return Err("invalid Base64 padding placement".into());
                }
                if (v2 & 0x03) != 0 {
                    return Err("non-canonical Base64 padding bits".into());
                }
                out.push((v0 << 2) | (v1 >> 4));
                out.push((v1 << 4) | (v2 >> 2));
            } else {
                let Some(v3) = b64_val(q[3]) else {
                    return Err(format!(
                        "invalid Base64 character at index {}",
                        chunk_idx * 4 + 3
                    ));
                };
                out.push((v0 << 2) | (v1 >> 4));
                out.push((v1 << 4) | (v2 >> 2));
                out.push((v2 << 6) | v3);
            }
        }
    }
    Ok(out)
}

/// Encodes arbitrary bytes into lowercase hexadecimal (`2 * input.len()` ASCII characters).
pub fn dev_hex_encode(input: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(input.len() * 2);
    for &b in input {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

// ---------------------------------------------------------------------------
// Pure-Rust RFC 8259 JSON Validator & 2-Space Pretty-Printer
// ---------------------------------------------------------------------------

enum JsonVal {
    Null,
    Bool(bool),
    Number(String),
    Str(String),
    Array(Vec<JsonVal>),
    Object(Vec<(String, JsonVal)>),
}

struct JsonParser<'a> {
    src: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            src: input.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.src.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.src.get(self.pos).copied()
    }

    fn parse_root(&mut self) -> Result<JsonVal, String> {
        self.skip_ws();
        let val = self.parse_value(0)?;
        self.skip_ws();
        if self.pos < self.src.len() {
            return Err(format!(
                "unexpected trailing data at byte offset {}",
                self.pos
            ));
        }
        Ok(val)
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonVal, String> {
        if depth > MAX_JSON_DEPTH {
            return Err(format!("JSON nesting depth exceeds limit ({MAX_JSON_DEPTH})"));
        }
        self.skip_ws();
        let Some(b) = self.peek() else {
            return Err(format!("unexpected end of JSON at byte offset {}", self.pos));
        };
        match b {
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b'"' => self.parse_string().map(JsonVal::Str),
            b't' => self.parse_literal(b"true", JsonVal::Bool(true)),
            b'f' => self.parse_literal(b"false", JsonVal::Bool(false)),
            b'n' => self.parse_literal(b"null", JsonVal::Null),
            b'-' | b'0'..=b'9' => self.parse_number().map(JsonVal::Number),
            _ => Err(format!(
                "unexpected byte 0x{b:02X} at byte offset {}",
                self.pos
            )),
        }
    }

    fn parse_literal(&mut self, lit: &[u8], out: JsonVal) -> Result<JsonVal, String> {
        if self.src.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(out)
        } else {
            Err(format!("invalid JSON literal at byte offset {}", self.pos))
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        if self.pos + 4 > self.src.len() {
            return Err(format!(
                "truncated \\u escape at byte offset {}",
                self.pos
            ));
        }
        let mut val = 0u16;
        for _ in 0..4 {
            let b = self.src[self.pos];
            let Some(n) = hex_nibble(b) else {
                return Err(format!(
                    "invalid hex digit in \\u escape at byte offset {}",
                    self.pos
                ));
            };
            val = (val << 4) | u16::from(n);
            self.pos += 1;
        }
        Ok(val)
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err(format!("expected '\"' at byte offset {}", self.pos));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b < 0x20 {
                return Err(format!(
                    "unescaped control character 0x{b:02X} in string at byte offset {}",
                    self.pos
                ));
            }
            if b == b'\\' {
                self.pos += 1;
                let Some(esc) = self.peek() else {
                    return Err("unterminated escape sequence in JSON string".into());
                };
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
                            if self.src.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                return Err(format!(
                                    "lone UTF-16 high surrogate at byte offset {}",
                                    self.pos
                                ));
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err(format!(
                                    "invalid UTF-16 low surrogate at byte offset {}",
                                    self.pos
                                ));
                            }
                            let cp = 0x10000
                                + ((u32::from(code) - 0xD800) << 10)
                                + (u32::from(low) - 0xDC00);
                            let ch = char::from_u32(cp)
                                .ok_or_else(|| "invalid Unicode scalar value".to_string())?;
                            out.push(ch);
                        } else if (0xDC00..=0xDFFF).contains(&code) {
                            return Err(format!(
                                "lone UTF-16 low surrogate at byte offset {}",
                                self.pos
                            ));
                        } else {
                            let ch = char::from_u32(u32::from(code))
                                .ok_or_else(|| "invalid Unicode scalar value".to_string())?;
                            out.push(ch);
                        }
                    }
                    _ => {
                        return Err(format!(
                            "invalid escape sequence '\\{}' at byte offset {}",
                            esc as char,
                            self.pos - 1
                        ));
                    }
                }
            } else {
                // `self.src` came from a valid Rust `&str`, so slicing at UTF-8 char boundaries is sound.
                let rest = std::str::from_utf8(&self.src[self.pos..])
                    .map_err(|_| "invalid UTF-8 in JSON string".to_string())?;
                let ch = rest.chars().next().ok_or_else(|| "unexpected EOF".to_string())?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err("unterminated JSON string".into())
    }

    fn parse_number(&mut self) -> Result<String, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => {
                return Err(format!("invalid JSON number at byte offset {start}"));
            }
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(format!(
                    "expected fractional digit after '.' at byte offset {}",
                    self.pos
                ));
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
                return Err(format!(
                    "expected exponent digit at byte offset {}",
                    self.pos
                ));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let s = std::str::from_utf8(&self.src[start..self.pos])
            .map_err(|_| "invalid UTF-8 in number".to_string())?;
        Ok(s.to_string())
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonVal, String> {
        self.pos += 1; // consume '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonVal::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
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
                        "expected ',' or ']' in array at byte offset {}",
                        self.pos
                    ));
                }
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonVal, String> {
        self.pos += 1; // consume '{'
        self.skip_ws();
        let mut entries = Vec::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonVal::Object(entries));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(format!(
                    "expected string key in object at byte offset {}",
                    self.pos
                ));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!(
                    "expected ':' after object key at byte offset {}",
                    self.pos
                ));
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
                        "expected ',' or '}}' in object at byte offset {}",
                        self.pos
                    ));
                }
            }
        }
    }
}

fn push_rfc8259_string(out: &mut String, s: &str) {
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
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn push_indent(out: &mut String, level: usize) {
    for _ in 0..level {
        out.push_str("  ");
    }
}

fn format_json_val(val: &JsonVal, level: usize, out: &mut String) {
    match val {
        JsonVal::Null => out.push_str("null"),
        JsonVal::Bool(true) => out.push_str("true"),
        JsonVal::Bool(false) => out.push_str("false"),
        JsonVal::Number(n) => out.push_str(n),
        JsonVal::Str(s) => push_rfc8259_string(out, s),
        JsonVal::Array(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return;
            }
            out.push_str("[\n");
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(",\n");
                }
                push_indent(out, level + 1);
                format_json_val(item, level + 1, out);
            }
            out.push('\n');
            push_indent(out, level);
            out.push(']');
        }
        JsonVal::Object(entries) => {
            if entries.is_empty() {
                out.push_str("{}");
                return;
            }
            out.push_str("{\n");
            for (i, (k, v)) in entries.iter().enumerate() {
                if i > 0 {
                    out.push_str(",\n");
                }
                push_indent(out, level + 1);
                push_rfc8259_string(out, k);
                out.push_str(": ");
                format_json_val(v, level + 1, out);
            }
            out.push('\n');
            push_indent(out, level);
            out.push('}');
        }
    }
}

/// Strictly validates RFC 8259 JSON (permitting an optional leading UTF-8 BOM per RFC 8259 §8.1)
/// and formats it with clean 2-space indentation, preserving object key order and exact numeric literals.
pub fn dev_json_pretty(input: &str) -> Result<String, String> {
    let trimmed = input.strip_prefix('\u{FEFF}').unwrap_or(input);
    let mut parser = JsonParser::new(trimmed);
    let root = parser.parse_root()?;
    let mut out = String::with_capacity(trimmed.len() + 32);
    format_json_val(&root, 0, &mut out);
    Ok(out)
}

// ===========================================================================
// Unit Tests
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

    fn make_temp_dir(tag: &str) -> PathBuf {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "rustwin-native-tools-{tag}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    #[test]
    fn sha256_streaming_matches_nist_vectors_and_constant_time_verify() {
        let dir = make_temp_dir("sha256");

        // NIST FIPS 180-4 Vector 1: empty file
        let f_empty = dir.join("empty.bin");
        fs::write(&f_empty, b"").unwrap();
        let (h_empty, len_empty) = sha256_file_streaming(&f_empty).unwrap();
        assert_eq!(len_empty, 0);
        assert_eq!(
            h_empty,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert!(sha256_verify_hex_ct(&h_empty, &h_empty.to_ascii_uppercase()).unwrap());

        // NIST FIPS 180-4 Vector 2: "abc"
        let f_abc = dir.join("abc.txt");
        fs::write(&f_abc, b"abc").unwrap();
        let (h_abc, len_abc) = sha256_file_streaming(&f_abc).unwrap();
        assert_eq!(len_abc, 3);
        assert_eq!(
            h_abc,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert!(sha256_verify_hex_ct(
            &h_abc,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        )
        .unwrap());
        assert!(!sha256_verify_hex_ct(&h_abc, &h_empty).unwrap());
        assert!(sha256_verify_hex_ct(&h_abc, "not_64_hex").is_err());

        // NIST Vector 3: 56-byte two-block padding boundary
        let f_56 = dir.join("vec56.txt");
        fs::write(
            &f_56,
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
        )
        .unwrap();
        let (h_56, len_56) = sha256_file_streaming(&f_56).unwrap();
        assert_eq!(len_56, 56);
        assert_eq!(
            h_56,
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );

        // Multi-chunk streaming (> 64 KiB buffer): 150_000 bytes of 'a'
        let big_data = vec![b'a'; 150_000];
        let mut h_direct = Sha256Hasher::new();
        for chunk in big_data.chunks(7) {
            h_direct.update(chunk);
        }
        let expected_big = h_direct.finalize_hex();
        let f_big = dir.join("big.bin");
        fs::write(&f_big, &big_data).unwrap();
        let (h_big, len_big) = sha256_file_streaming(&f_big).unwrap();
        assert_eq!(len_big, 150_000);
        assert_eq!(h_big, expected_big);

        // Rejects directory cleanly
        assert!(sha256_file_streaming(&dir).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn disk_usage_summary_aggregates_and_sorts_top_children() {
        let dir = make_temp_dir("du");
        fs::create_dir_all(dir.join("big_dir").join("nested")).unwrap();
        fs::create_dir_all(dir.join("small_dir")).unwrap();

        fs::write(dir.join("big_dir").join("a.bin"), vec![1u8; 4096]).unwrap();
        fs::write(dir.join("big_dir").join("nested").join("b.bin"), vec![2u8; 2048]).unwrap();
        fs::write(dir.join("small_dir").join("c.bin"), vec![3u8; 512]).unwrap();
        fs::write(dir.join("root_file.bin"), vec![4u8; 1024]).unwrap();

        let report = disk_usage_summary(&dir, 10).unwrap();
        assert_eq!(report.total_bytes, 4096 + 2048 + 512 + 1024);
        assert_eq!(report.total_files, 4);
        assert_eq!(report.total_dirs, 3);
        assert!(!report.truncated);
        assert_eq!(report.top_entries.len(), 3);
        assert_eq!(report.top_entries[0].name, "big_dir");
        assert_eq!(report.top_entries[0].bytes, 6144);
        assert_eq!(report.top_entries[0].file_count, 2);
        assert_eq!(report.top_entries[1].name, "root_file.bin");
        assert_eq!(report.top_entries[1].bytes, 1024);
        assert_eq!(report.top_entries[2].name, "small_dir");
        assert_eq!(report.top_entries[2].bytes, 512);

        let top2 = disk_usage_summary(&dir, 2).unwrap();
        assert_eq!(top2.top_entries.len(), 2);
        assert!(top2.format_table().contains("big_dir"));
        let json = top2.to_json();
        assert!(json.contains("\"total_bytes\":7680"));
        assert!(json.contains("\"name\":\"big_dir\""));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn native_find_searches_filenames_and_text_and_skips_ignored_and_binary() {
        let dir = make_temp_dir("find");
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::create_dir_all(dir.join("target")).unwrap();
        fs::create_dir_all(dir.join(".git")).unwrap();
        fs::create_dir_all(dir.join("node_modules")).unwrap();

        fs::write(
            dir.join("src").join("Engine.rs"),
            "fn alpha() {}\n// RustWin MagicNeedle here\nfn beta() {}\n",
        )
        .unwrap();
        fs::write(
            dir.join("src").join("helper.cpp"),
            "int magicneedle_cpp() { return 42; }\n",
        )
        .unwrap();
        fs::write(
            dir.join("src").join("blob.rs"),
            b"magicneedle\0binary_payload\xFF",
        )
        .unwrap();
        fs::write(
            dir.join("target").join("Engine_ignored.rs"),
            "magicneedle inside target must be skipped\n",
        )
        .unwrap();
        fs::write(
            dir.join(".git").join("Engine_git.rs"),
            "magicneedle inside .git must be skipped\n",
        )
        .unwrap();
        fs::write(
            dir.join("node_modules").join("Engine_nm.rs"),
            "magicneedle inside node_modules must be skipped\n",
        )
        .unwrap();

        // Filename search (case-insensitive, skips target/.git/node_modules)
        let name_hits = native_find(&dir, "engine", false, &[], 50).unwrap();
        assert_eq!(name_hits.len(), 1);
        assert!(name_hits[0].path.ends_with("Engine.rs"));
        assert_eq!(name_hits[0].line, None);

        // Text search across all extensions (skips binary blob.rs & ignored dirs)
        let text_hits = native_find(&dir, "magicneedle", true, &[], 50).unwrap();
        assert_eq!(text_hits.len(), 2);
        assert!(text_hits
            .iter()
            .any(|h| h.path.ends_with("Engine.rs") && h.line == Some(2)));
        assert!(text_hits
            .iter()
            .any(|h| h.path.ends_with("helper.cpp") && h.line == Some(1)));

        // Text search with extension filter
        let rs_only = native_find(&dir, "magicneedle", true, &["rs".into()], 50).unwrap();
        assert_eq!(rs_only.len(), 1);
        assert!(rs_only[0].path.ends_with("Engine.rs"));

        // Max results cap
        let capped = native_find(&dir, "magicneedle", true, &[], 1).unwrap();
        assert_eq!(capped.len(), 1);

        // Empty query rejected
        assert!(native_find(&dir, "", false, &[], 10).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn dev_tools_uuid_v4_base64_hex_and_json_work_cleanly() {
        // UUID v4 format & uniqueness via Win32 BCryptGenRandom
        let u1 = dev_tool_uuid_v4();
        let u2 = dev_tool_uuid_v4();
        assert_ne!(u1, u2);
        for u in [&u1, &u2] {
            let b = u.as_bytes();
            assert_eq!(b.len(), 36);
            assert_eq!(b[8], b'-');
            assert_eq!(b[13], b'-');
            assert_eq!(b[14], b'4', "UUID v4 version nibble must be '4': {u}");
            assert_eq!(b[18], b'-');
            assert!(
                matches!(b[19], b'8' | b'9' | b'a' | b'b'),
                "UUID v4 variant nibble must be [89ab]: {u}"
            );
            assert_eq!(b[23], b'-');
            assert!(u
                .bytes()
                .enumerate()
                .all(|(i, c)| matches!(i, 8 | 13 | 18 | 23) || c.is_ascii_hexdigit()));
        }

        // RFC 4648 Base64 vectors & roundtrip
        let vectors: &[(&[u8], &str)] = &[
            (b"", ""),
            (b"f", "Zg=="),
            (b"fo", "Zm8="),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg=="),
            (b"fooba", "Zm9vYmE="),
            (b"foobar", "Zm9vYmFy"),
            (&[0x00, 0xFF, 0x10, 0xAB, 0xCD], "AP8Qq80="),
        ];
        for &(raw, enc) in vectors {
            assert_eq!(dev_base64_encode(raw), enc);
            assert_eq!(dev_base64_decode(enc).unwrap(), raw);
        }
        assert!(dev_base64_decode("abc").is_err());
        assert!(dev_base64_decode("ab=c").is_err());
        assert!(dev_base64_decode("!!!!").is_err());
        assert!(dev_base64_decode("Zh==").is_err()); // non-zero trailing pad bit

        // Hex encode
        assert_eq!(dev_hex_encode(b""), "");
        assert_eq!(dev_hex_encode(b"RustWin"), "5275737457696e");
        assert_eq!(dev_hex_encode(&[0x00, 0x0a, 0xff]), "000aff");

        // RFC 8259 JSON pretty-print & validation
        let compact = r#"{"ok":true,"id":9007199254740993,"tags":["rust","win11"],"empty_arr":[],"empty_obj":{},"emoji":"\uD83D\uDE80","n":null}"#;
        let pretty = dev_json_pretty(compact).unwrap();
        assert_eq!(
            pretty,
            "{\n  \"ok\": true,\n  \"id\": 9007199254740993,\n  \"tags\": [\n    \"rust\",\n    \"win11\"\n  ],\n  \"empty_arr\": [],\n  \"empty_obj\": {},\n  \"emoji\": \"🚀\",\n  \"n\": null\n}"
        );
        // Re-formatting pretty output is idempotent
        assert_eq!(dev_json_pretty(&pretty).unwrap(), pretty);
        // Optional leading UTF-8 BOM (common on Windows PowerShell pipes, allowed by RFC 8259 §8.1)
        assert_eq!(
            dev_json_pretty("\u{FEFF}{\"ok\":true}").unwrap(),
            "{\n  \"ok\": true\n}"
        );

        // Invalid JSON inputs fail closed
        assert!(dev_json_pretty("").is_err());
        assert!(dev_json_pretty(r#"{"a": 1,}"#).is_err()); // trailing comma
        assert!(dev_json_pretty(r#"[1, 2,]"#).is_err()); // trailing comma
        assert!(dev_json_pretty(r#"{"a": 01}"#).is_err()); // leading zero
        assert!(dev_json_pretty(r#"{"a": "unterminated"#).is_err());
        assert!(dev_json_pretty(r#"{"a": 1} trailing"#).is_err());
        assert!(dev_json_pretty("{\"a\": \"bad\nnewline\"}").is_err());
        assert!(dev_json_pretty(r#""\uD800""#).is_err()); // lone surrogate
        // Deep nesting > MAX_JSON_DEPTH fails closed without stack overflow
        let deep = format!("{}{}", "[".repeat(150), "]".repeat(150));
        assert!(dev_json_pretty(&deep).is_err());
    }
}
