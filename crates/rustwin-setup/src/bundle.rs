//! Authenticode-safe 1-file self-extracting payload (`RWPK`) for `rustwin-setup.exe`.
//!
//! Uses native Windows `Cabinet.dll` (`COMPRESS_ALGORITHM_LZMS`) and pure-Rust FIPS 180-4 SHA-256
//! (0 external crates). When `signtool` / SignPath / Azure Trusted Signing later appends an
//! Authenticode PKCS#7 Certificate Table to the end of the PE file, `pe_payload_limit()` inspects
//! `IMAGE_DIRECTORY_ENTRY_SECURITY` (`DataDirectory[4]`) so the embedded payload stays 100% readable
//! and SHA-256 verified both before and after signing.

use std::collections::HashSet;
use std::ffi::c_void;
use std::ptr::{null, null_mut};

const COMPRESS_ALGORITHM_LZMS: u32 = 5;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const FOOTER_MAGIC: &[u8; 8] = b"RWPK0001";
const FOOTER_LEN: usize = 80;
const MAX_RAW_LEN: usize = 64 * 1024 * 1024;
const MAX_COMP_LEN: usize = MAX_RAW_LEN + 1024 * 1024;
const MAX_PATH_LEN: usize = 200;
const MAX_FILES: usize = 64;
const IMAGE_DOS_SIGNATURE: u16 = 0x5A4D; // "MZ"
const IMAGE_NT_SIGNATURE: u32 = 0x0000_4550; // "PE\0\0"
const PE32_MAGIC: u16 = 0x010B;
const PE32PLUS_MAGIC: u16 = 0x020B;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetLastError() -> u32;
}

#[link(name = "cabinet")]
unsafe extern "system" {
    fn CreateCompressor(algorithm: u32, alloc: *const c_void, handle: *mut isize) -> i32;
    fn Compress(
        handle: isize,
        uncompressed_data: *const c_void,
        uncompressed_size: usize,
        compressed_buf: *mut c_void,
        compressed_buf_size: usize,
        compressed_size: *mut usize,
    ) -> i32;
    fn CloseCompressor(handle: isize) -> i32;

    fn CreateDecompressor(algorithm: u32, alloc: *const c_void, handle: *mut isize) -> i32;
    fn Decompress(
        handle: isize,
        compressed_data: *const c_void,
        compressed_size: usize,
        uncompressed_buf: *mut c_void,
        uncompressed_buf_size: usize,
        uncompressed_size: *mut usize,
    ) -> i32;
    fn CloseDecompressor(handle: isize) -> i32;
}

struct CompressorGuard(isize);
impl Drop for CompressorGuard {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: `self.0` is a valid handle returned by `CreateCompressor`.
            unsafe {
                let _ = CloseCompressor(self.0);
            }
        }
    }
}

struct DecompressorGuard(isize);
impl Drop for DecompressorGuard {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: `self.0` is a valid handle returned by `CreateDecompressor`.
            unsafe {
                let _ = CloseDecompressor(self.0);
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct BundleFile {
    pub rel_path: String,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct EmbeddedBundle {
    pub files: Vec<BundleFile>,
    pub stub_len: usize,
    pub is_signed: bool,
}

fn sha256_compress_block(h: &mut [u32; 8], chunk: &[u8; 64]) {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut w = [0u32; 64];
    for i in 0..16 {
        w[i] = u32::from_be_bytes([chunk[i * 4], chunk[i * 4 + 1], chunk[i * 4 + 2], chunk[i * 4 + 3]]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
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
    for (slot, delta) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
        *slot = slot.wrapping_add(delta);
    }
}

/// Streaming pure-Rust FIPS 180-4 SHA-256 (0 external crates, 0 extra heap allocation).
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let (blocks, rem) = data.as_chunks::<64>();
    for blk in blocks {
        sha256_compress_block(&mut h, blk);
    }
    let mut tail = [0u8; 128];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;
    let total_tail_len = if rem.len() < 56 { 64 } else { 128 };
    let bit_len = (data.len() as u64).wrapping_mul(8);
    tail[total_tail_len - 8..total_tail_len].copy_from_slice(&bit_len.to_be_bytes());
    let (tail_blocks, _) = tail[..total_tail_len].as_chunks::<64>();
    for blk in tail_blocks {
        sha256_compress_block(&mut h, blk);
    }
    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Parses an exact 64-character ASCII hexadecimal SHA-256 digest into 32 raw bytes.
/// Fails closed on any wrong length, whitespace, prefix (`0x`), or non-hex character.
pub fn parse_sha256_hex(hex: &str) -> Result<[u8; 32], String> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return Err(format!(
            "invalid SHA-256 hex length {} (expected exactly 64 hex chars)",
            bytes.len()
        ));
    }
    let hex_val = |b: u8| -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    };
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_val(bytes[i * 2])
            .ok_or_else(|| format!("invalid hex character in SHA-256 at byte {}", i * 2))?;
        let lo = hex_val(bytes[i * 2 + 1])
            .ok_or_else(|| format!("invalid hex character in SHA-256 at byte {}", i * 2 + 1))?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

/// Formats a 32-byte SHA-256 digest as lowercase 64-char hex.
pub fn format_sha256_hex(digest: &[u8; 32]) -> String {
    let mut s = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

/// Constant-time equality comparison for two 32-byte SHA-256 digests.
pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Computes FIPS 180-4 SHA-256 over `data` and compares in constant time against `expected`.
pub fn verify_sha256_bytes(data: &[u8], expected: &[u8; 32]) -> Result<(), String> {
    let actual = sha256_bytes(data);
    if ct_eq_32(&actual, expected) {
        Ok(())
    } else {
        Err(format!(
            "Installer SHA-256 mismatch (expected {}, actual {}) — aborting fail-closed",
            format_sha256_hex(expected),
            format_sha256_hex(&actual)
        ))
    }
}

pub fn lzms_compress(raw: &[u8]) -> Result<Vec<u8>, String> {
    if raw.is_empty() || raw.len() > MAX_RAW_LEN {
        return Err(format!("Invalid uncompressed size for LZMS: {}", raw.len()));
    }
    let mut h: isize = 0;
    // SAFETY: `CreateCompressor` writes a compressor handle into `&mut h` with default allocator (`null()`).
    let created = unsafe { CreateCompressor(COMPRESS_ALGORITHM_LZMS, null(), &mut h) };
    if created == 0 || h == 0 {
        return Err("CreateCompressor(LZMS) failed".into());
    }
    let _guard = CompressorGuard(h);

    let mut needed: usize = 0;
    // SAFETY: Calling `Compress` with a null output buffer and size 0 queries the required output size.
    let q_ok = unsafe { Compress(h, raw.as_ptr().cast(), raw.len(), null_mut(), 0, &mut needed) };
    if q_ok == 0 {
        let err = unsafe { GetLastError() };
        if err != ERROR_INSUFFICIENT_BUFFER {
            return Err(format!("Compress(LZMS) size query failed with Win32 error {err}"));
        }
    }
    if needed == 0 || needed > MAX_COMP_LEN {
        return Err(format!("Compress(LZMS) returned invalid required size: {needed}"));
    }

    let mut out = vec![0u8; needed];
    let mut actual: usize = 0;
    // SAFETY: `raw` and `out` are valid slices for the duration of the FFI call.
    let ok = unsafe {
        Compress(
            h,
            raw.as_ptr().cast(),
            raw.len(),
            out.as_mut_ptr().cast(),
            out.len(),
            &mut actual,
        )
    };
    if ok == 0 || actual == 0 || actual > out.len() {
        return Err("Compress(LZMS) failed".into());
    }
    out.truncate(actual);
    Ok(out)
}

pub fn lzms_decompress(compressed: &[u8], expected_raw_len: usize) -> Result<Vec<u8>, String> {
    if expected_raw_len == 0 || expected_raw_len > MAX_RAW_LEN {
        return Err(format!("Invalid bundle raw size: {expected_raw_len}"));
    }
    if compressed.is_empty() || compressed.len() > MAX_COMP_LEN {
        return Err(format!("Invalid compressed bundle size: {}", compressed.len()));
    }
    let mut h: isize = 0;
    // SAFETY: `CreateDecompressor` writes a decompressor handle into `&mut h` with default allocator (`null()`).
    let created = unsafe { CreateDecompressor(COMPRESS_ALGORITHM_LZMS, null(), &mut h) };
    if created == 0 || h == 0 {
        return Err("CreateDecompressor(LZMS) failed".into());
    }
    let _guard = DecompressorGuard(h);

    let mut out = vec![0u8; expected_raw_len];
    let mut actual: usize = 0;
    // SAFETY: `compressed` and `out` are valid buffers for the duration of the FFI call.
    let ok = unsafe {
        Decompress(
            h,
            compressed.as_ptr().cast(),
            compressed.len(),
            out.as_mut_ptr().cast(),
            out.len(),
            &mut actual,
        )
    };
    if ok == 0 || actual != expected_raw_len {
        return Err(format!(
            "Decompress(LZMS) failed (actual={actual}, expected={expected_raw_len})"
        ));
    }
    Ok(out)
}

fn is_windows_reserved_device_name(comp: &str) -> bool {
    let stem = comp.split('.').next().unwrap_or(comp).trim_end_matches(' ');
    matches!(
        stem.to_ascii_uppercase().as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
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

/// Validates a relative path from an embedded payload:
/// blocks traversal, absolute paths, drive prefixes/ADS (`:`), NUL/control chars, invalid Win32 chars,
/// trailing dots/spaces, and Windows reserved DOS device names (`CON`, `NUL`, `COM1`..`LPT9`).
pub fn is_safe_bundle_rel_path(rel: &str) -> bool {
    if rel.is_empty()
        || rel.len() > MAX_PATH_LEN
        || rel.starts_with('\\')
        || rel.starts_with('/')
        || rel.bytes().any(|b| b < 0x20 || matches!(b, b':' | b'<' | b'>' | b'"' | b'|' | b'?' | b'*'))
    {
        return false;
    }
    for comp in rel.split(['\\', '/']) {
        if comp.is_empty()
            || comp == "."
            || comp == ".."
            || comp.ends_with('.')
            || comp.ends_with(' ')
            || is_windows_reserved_device_name(comp)
        {
            return false;
        }
    }
    true
}

fn canonical_bundle_key(rel: &str) -> String {
    rel.replace('/', "\\").to_lowercase()
}

fn serialize_entries(files: &[BundleFile]) -> Result<Vec<u8>, String> {
    if files.is_empty() || files.len() > MAX_FILES {
        return Err(format!("Invalid file count: {}", files.len()));
    }
    let mut seen = HashSet::with_capacity(files.len());
    let mut raw = Vec::new();
    raw.extend_from_slice(&(files.len() as u32).to_le_bytes());
    for f in files {
        if !is_safe_bundle_rel_path(&f.rel_path) {
            return Err(format!("Unsafe bundle relative path: {}", f.rel_path));
        }
        if !seen.insert(canonical_bundle_key(&f.rel_path)) {
            return Err(format!("Duplicate bundle relative path: {}", f.rel_path));
        }
        let pb = f.rel_path.as_bytes();
        raw.extend_from_slice(&(pb.len() as u32).to_le_bytes());
        raw.extend_from_slice(pb);
        raw.extend_from_slice(&(f.bytes.len() as u64).to_le_bytes());
        raw.extend_from_slice(&f.bytes);
    }
    if raw.len() > MAX_RAW_LEN {
        return Err("Serialized bundle exceeds 64 MiB safety limit".into());
    }
    Ok(raw)
}

fn deserialize_entries(raw: &[u8]) -> Result<Vec<BundleFile>, String> {
    if raw.len() < 4 {
        return Err("Corrupt bundle: truncated header".into());
    }
    let count = usize::try_from(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
        .map_err(|_| "Corrupt bundle: invalid file count")?;
    if count == 0 || count > MAX_FILES {
        return Err(format!("Corrupt bundle: bad file count {count}"));
    }
    let mut pos = 4usize;
    let mut out = Vec::with_capacity(count);
    let mut seen = HashSet::with_capacity(count);
    for _ in 0..count {
        let header_end = pos.checked_add(4).ok_or("Corrupt bundle: offset overflow")?;
        if header_end > raw.len() {
            return Err("Corrupt bundle: truncated path len".into());
        }
        let plen = usize::try_from(u32::from_le_bytes([
            raw[pos],
            raw[pos + 1],
            raw[pos + 2],
            raw[pos + 3],
        ]))
        .map_err(|_| "Corrupt bundle: invalid path len")?;
        pos = header_end;
        if plen == 0 || plen > MAX_PATH_LEN {
            return Err(format!("Corrupt bundle: invalid path length {plen}"));
        }
        let path_end = pos.checked_add(plen).ok_or("Corrupt bundle: path overflow")?;
        let dlen_end = path_end.checked_add(8).ok_or("Corrupt bundle: dlen overflow")?;
        if dlen_end > raw.len() {
            return Err("Corrupt bundle: truncated path".into());
        }
        let rel = std::str::from_utf8(&raw[pos..path_end])
            .map_err(|_| "Corrupt bundle: non-UTF8 path")?
            .to_string();
        if !is_safe_bundle_rel_path(&rel) {
            return Err(format!("Rejected unsafe bundle path: {rel}"));
        }
        if !seen.insert(canonical_bundle_key(&rel)) {
            return Err(format!("Rejected duplicate bundle path: {rel}"));
        }
        let dlen_u64 = u64::from_le_bytes([
            raw[path_end],
            raw[path_end + 1],
            raw[path_end + 2],
            raw[path_end + 3],
            raw[path_end + 4],
            raw[path_end + 5],
            raw[path_end + 6],
            raw[path_end + 7],
        ]);
        let dlen = usize::try_from(dlen_u64).map_err(|_| "Corrupt bundle: file length overflow")?;
        if dlen > MAX_RAW_LEN {
            return Err("Corrupt bundle: file entry exceeds safety limit".into());
        }
        pos = dlen_end;
        let body_end = pos.checked_add(dlen).ok_or("Corrupt bundle: body offset overflow")?;
        if body_end > raw.len() {
            return Err("Corrupt bundle: truncated file body".into());
        }
        out.push(BundleFile {
            rel_path: rel,
            bytes: raw[pos..body_end].to_vec(),
        });
        pos = body_end;
    }
    if pos != raw.len() {
        return Err("Corrupt bundle: trailing unexpected bytes".into());
    }
    Ok(out)
}

/// Returns the byte offset just before the PE Authenticode Certificate Table (if signed),
/// or `bytes.len()` when unsigned. Strictly validates DOS/NT/Optional Header bounds so
/// malformed PE headers can never index past headers or overflow.
pub fn pe_payload_limit(bytes: &[u8]) -> usize {
    if bytes.len() < 0x40 {
        return bytes.len();
    }
    let mz = u16::from_le_bytes([bytes[0], bytes[1]]);
    if mz != IMAGE_DOS_SIGNATURE {
        return bytes.len();
    }
    let e_lfanew_i32 = i32::from_le_bytes([bytes[0x3C], bytes[0x3D], bytes[0x3E], bytes[0x3F]]);
    if e_lfanew_i32 < 0x40 {
        return bytes.len();
    }
    let e_lfanew = e_lfanew_i32 as usize;
    let Some(opt_off) = e_lfanew.checked_add(24) else {
        return bytes.len();
    };
    if opt_off > bytes.len() {
        return bytes.len();
    }
    let pe_sig = u32::from_le_bytes([
        bytes[e_lfanew],
        bytes[e_lfanew + 1],
        bytes[e_lfanew + 2],
        bytes[e_lfanew + 3],
    ]);
    if pe_sig != IMAGE_NT_SIGNATURE {
        return bytes.len();
    }
    let size_of_opt = u16::from_le_bytes([bytes[e_lfanew + 20], bytes[e_lfanew + 21]]) as usize;
    let Some(opt_end) = opt_off.checked_add(size_of_opt) else {
        return bytes.len();
    };
    if size_of_opt < 2 || opt_end > bytes.len() {
        return bytes.len();
    }
    let opt_magic = u16::from_le_bytes([bytes[opt_off], bytes[opt_off + 1]]);
    // Security Directory (`DataDirectory[4]`):
    // PE32+ (`0x020B`): NumberOfRvaAndSizes @ +108, DataDirectory[4] @ +144 (min SizeOfOptionalHeader = 152)
    // PE32  (`0x010B`): NumberOfRvaAndSizes @ +92,  DataDirectory[4] @ +128 (min SizeOfOptionalHeader = 136)
    let (rva_cnt_rel, sec_dir_rel, min_opt_size) = match opt_magic {
        PE32PLUS_MAGIC => (108usize, 144usize, 152usize),
        PE32_MAGIC => (92usize, 128usize, 136usize),
        _ => return bytes.len(),
    };
    if size_of_opt < min_opt_size {
        return bytes.len();
    }
    let Some(rva_cnt_off) = opt_off.checked_add(rva_cnt_rel) else {
        return bytes.len();
    };
    let num_rvas = u32::from_le_bytes([
        bytes[rva_cnt_off],
        bytes[rva_cnt_off + 1],
        bytes[rva_cnt_off + 2],
        bytes[rva_cnt_off + 3],
    ]);
    if num_rvas <= 4 {
        return bytes.len();
    }
    let Some(sec_dir_off) = opt_off.checked_add(sec_dir_rel) else {
        return bytes.len();
    };
    let sec_file_off = u32::from_le_bytes([
        bytes[sec_dir_off],
        bytes[sec_dir_off + 1],
        bytes[sec_dir_off + 2],
        bytes[sec_dir_off + 3],
    ]) as usize;
    let sec_size = u32::from_le_bytes([
        bytes[sec_dir_off + 4],
        bytes[sec_dir_off + 5],
        bytes[sec_dir_off + 6],
        bytes[sec_dir_off + 7],
    ]) as usize;
    if sec_file_off >= opt_end
        && sec_size > 0
        && let Some(sec_end) = sec_file_off.checked_add(sec_size)
        && sec_end <= bytes.len()
    {
        sec_file_off
    } else {
        bytes.len()
    }
}

/// Appends an LZMS-compressed, SHA-256-authenticated `RWPK` payload onto `stub_bytes` (8-byte aligned).
/// Rejects already Authenticode-signed stubs so packing can never silently corrupt an existing signature.
pub fn append_bundle_to_stub(stub_bytes: &[u8], files: &[BundleFile]) -> Result<Vec<u8>, String> {
    if pe_payload_limit(stub_bytes) != stub_bytes.len() {
        return Err("Refusing to pack an already Authenticode-signed stub (sign AFTER packing)".into());
    }
    let raw = serialize_entries(files)?;
    let comp = lzms_compress(&raw)?;
    let digest = sha256_bytes(&comp);

    let mut out = Vec::with_capacity(stub_bytes.len() + comp.len() + FOOTER_LEN + 8);
    out.extend_from_slice(stub_bytes);
    out.extend_from_slice(&comp);

    let mut footer = [0u8; FOOTER_LEN];
    footer[0..8].copy_from_slice(FOOTER_MAGIC);
    footer[8..16].copy_from_slice(&(stub_bytes.len() as u64).to_le_bytes());
    footer[16..24].copy_from_slice(&(comp.len() as u64).to_le_bytes());
    footer[24..32].copy_from_slice(&(raw.len() as u64).to_le_bytes());
    footer[32..40].copy_from_slice(&(files.len() as u64).to_le_bytes());
    footer[48..80].copy_from_slice(&digest);
    out.extend_from_slice(&footer);
    // Align total length to 8 bytes so signtool Authenticode appends with 0 extra padding
    while !out.len().is_multiple_of(8) {
        out.push(0);
    }
    Ok(out)
}

/// Inspects an executable buffer for an embedded `RWPK` payload; returns `Ok(None)` if plain stub.
pub fn parse_embedded_bundle_bytes(exe_bytes: &[u8]) -> Result<Option<EmbeddedBundle>, String> {
    let limit = pe_payload_limit(exe_bytes);
    let is_signed = limit < exe_bytes.len();
    if limit < FOOTER_LEN {
        return Ok(None);
    }
    // Search up to 16 trailing zero-padding bytes (covers 8-byte alignment + signtool padding)
    let mut footer_start = None;
    for pad in 0..=16usize {
        if limit < FOOTER_LEN + pad {
            break;
        }
        let cand = limit - FOOTER_LEN - pad;
        if &exe_bytes[cand..cand + 8] == FOOTER_MAGIC {
            if !exe_bytes[cand + FOOTER_LEN..limit].iter().all(|&b| b == 0) {
                return Err("Corrupt embedded bundle: non-zero trailing alignment bytes".into());
            }
            footer_start = Some(cand);
            break;
        }
    }
    let Some(fpos) = footer_start else {
        return Ok(None);
    };
    let footer = &exe_bytes[fpos..fpos + FOOTER_LEN];
    let stub_len = usize::try_from(u64::from_le_bytes(footer[8..16].try_into().unwrap()))
        .map_err(|_| "Corrupt embedded bundle: stub_len overflow")?;
    let comp_len = usize::try_from(u64::from_le_bytes(footer[16..24].try_into().unwrap()))
        .map_err(|_| "Corrupt embedded bundle: comp_len overflow")?;
    let raw_len = usize::try_from(u64::from_le_bytes(footer[24..32].try_into().unwrap()))
        .map_err(|_| "Corrupt embedded bundle: raw_len overflow")?;
    let expected_count = usize::try_from(u64::from_le_bytes(footer[32..40].try_into().unwrap()))
        .map_err(|_| "Corrupt embedded bundle: file count overflow")?;
    let expected_sha: [u8; 32] = footer[48..80].try_into().unwrap();

    if stub_len == 0 || stub_len.checked_add(comp_len) != Some(fpos) {
        return Err("Corrupt embedded bundle: payload offset mismatch".into());
    }
    let comp = &exe_bytes[stub_len..fpos];
    let actual_sha = sha256_bytes(comp);
    if !ct_eq_32(&actual_sha, &expected_sha) {
        return Err("Embedded installer payload failed SHA-256 integrity verification".into());
    }
    let raw = lzms_decompress(comp, raw_len)?;
    let files = deserialize_entries(&raw)?;
    if files.len() != expected_count {
        return Err(format!(
            "Corrupt embedded bundle: footer count {expected_count} != parsed {}",
            files.len()
        ));
    }
    Ok(Some(EmbeddedBundle {
        files,
        stub_len,
        is_signed,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn sha256_matches_nist_fips_180_4_kat_and_padding_boundaries() {
        assert_eq!(
            hex(&sha256_bytes(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex(&sha256_bytes(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // 55, 56, and 64 byte block padding boundaries
        assert_eq!(
            hex(&sha256_bytes(&[b'a'; 55])),
            "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318"
        );
        assert_eq!(
            hex(&sha256_bytes(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        assert_eq!(
            hex(&sha256_bytes(&[b'a'; 64])),
            "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb"
        );
    }

    #[test]
    fn lzms_bundle_roundtrip_tamper_and_authenticode_overlay_work() {
        // Minimal valid PE32+ stub with MZ + PE\0\0 + SizeOfOptionalHeader=240 + NumberOfRvaAndSizes=16
        let mut stub = vec![0u8; 512];
        stub[0..2].copy_from_slice(&IMAGE_DOS_SIGNATURE.to_le_bytes());
        stub[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        stub[0x80..0x84].copy_from_slice(&IMAGE_NT_SIGNATURE.to_le_bytes());
        stub[0x80 + 20..0x80 + 22].copy_from_slice(&240u16.to_le_bytes()); // SizeOfOptionalHeader
        stub[0x98..0x9A].copy_from_slice(&PE32PLUS_MAGIC.to_le_bytes());
        stub[0x98 + 108..0x98 + 112].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes

        let files = vec![
            BundleFile {
                rel_path: "rustwin.exe".into(),
                bytes: b"MZ-fake-rustwin-payload-data-0123456789".repeat(32),
            },
            BundleFile {
                rel_path: r"themes\cosmic-carbon\fonts\OFL_NOTICE.txt".into(),
                bytes: b"SIL OFL 1.1".to_vec(),
            },
        ];

        let mut packed = append_bundle_to_stub(&stub, &files).expect("pack");
        assert!(packed.len().is_multiple_of(8));

        // 1. Unsigned read succeeds
        let parsed = parse_embedded_bundle_bytes(&packed)
            .expect("parse unsigned")
            .expect("must find bundle");
        assert!(!parsed.is_signed);
        assert_eq!(parsed.stub_len, stub.len());
        assert_eq!(parsed.files.len(), 2);
        assert_eq!(parsed.files[0].rel_path, "rustwin.exe");
        assert_eq!(parsed.files[0].bytes, files[0].bytes);
        assert_eq!(parsed.files[1].bytes, files[1].bytes);

        // 2. Simulate signtool appending a 1024-byte Authenticode PKCS#7 certificate table
        let cert_off = packed.len() as u32;
        let cert_len = 1024u32;
        packed[0x98 + 144..0x98 + 148].copy_from_slice(&cert_off.to_le_bytes());
        packed[0x98 + 148..0x98 + 152].copy_from_slice(&cert_len.to_le_bytes());
        packed.extend_from_slice(&vec![0xABu8; cert_len as usize]);

        // Packing an already-signed stub MUST be refused
        assert!(append_bundle_to_stub(&packed, &files).is_err());

        let parsed_signed = parse_embedded_bundle_bytes(&packed)
            .expect("parse after Authenticode append")
            .expect("must still find bundle before cert table");
        assert!(parsed_signed.is_signed);
        assert_eq!(parsed_signed.files.len(), 2);
        assert_eq!(parsed_signed.files[0].bytes, files[0].bytes);

        // 3. Flip 1 bit inside compressed payload -> SHA-256 verification MUST fail closed
        packed[stub.len() + 2] ^= 0x01;
        assert!(parse_embedded_bundle_bytes(&packed).is_err());
    }

    #[test]
    fn bundle_rejects_overflow_dos_names_duplicates_and_bad_pe() {
        // Malicious dlen = u64::MAX must never panic or wrap
        let mut crafted = Vec::new();
        crafted.extend_from_slice(&1u32.to_le_bytes());
        crafted.extend_from_slice(&5u32.to_le_bytes());
        crafted.extend_from_slice(b"a.exe");
        crafted.extend_from_slice(&u64::MAX.to_le_bytes());
        assert!(deserialize_entries(&crafted).is_err());

        // Path traversal, DOS reserved names, trailing dots/spaces, invalid Win32 chars
        assert!(!is_safe_bundle_rel_path(r"..\evil.exe"));
        assert!(!is_safe_bundle_rel_path(r"C:\Windows\evil.exe"));
        assert!(!is_safe_bundle_rel_path(r"\abs.exe"));
        assert!(!is_safe_bundle_rel_path("NUL.exe"));
        assert!(!is_safe_bundle_rel_path("sub\\COM1.txt"));
        assert!(!is_safe_bundle_rel_path("rustwin.exe."));
        assert!(!is_safe_bundle_rel_path("rustwin.exe "));
        assert!(!is_safe_bundle_rel_path("bad<name>.exe"));
        assert!(is_safe_bundle_rel_path(r"themes\cosmic-carbon\rustwin-os.ico"));

        // Case-insensitive duplicate path rejection
        let dups = vec![
            BundleFile { rel_path: "rustwin.exe".into(), bytes: vec![1] },
            BundleFile { rel_path: "RUSTWIN.EXE".into(), bytes: vec![2] },
        ];
        assert!(serialize_entries(&dups).is_err());

        // Bogus PE magic (0x0107 ROM) must return bytes.len() cleanly
        let mut bad_pe = vec![0u8; 512];
        bad_pe[0..2].copy_from_slice(&IMAGE_DOS_SIGNATURE.to_le_bytes());
        bad_pe[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        bad_pe[0x80..0x84].copy_from_slice(&IMAGE_NT_SIGNATURE.to_le_bytes());
        bad_pe[0x80 + 20..0x80 + 22].copy_from_slice(&240u16.to_le_bytes());
        bad_pe[0x98..0x9A].copy_from_slice(&0x0107u16.to_le_bytes());
        assert_eq!(pe_payload_limit(&bad_pe), bad_pe.len());
    }

    #[test]
    fn parse_and_verify_sha256_hex_enforces_exact_64_hex_and_constant_time_match() {
        let abc_hex = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let abc_upper = abc_hex.to_ascii_uppercase();
        let expected = parse_sha256_hex(abc_hex).expect("valid lowercase 64-hex");
        let expected_up = parse_sha256_hex(&abc_upper).expect("valid uppercase 64-hex");
        assert!(ct_eq_32(&expected, &expected_up));
        assert_eq!(format_sha256_hex(&expected), abc_hex);
        assert!(verify_sha256_bytes(b"abc", &expected).is_ok());
        assert!(verify_sha256_bytes(b"abd", &expected).is_err());

        // Malformed lengths, prefixes, whitespace, and non-hex chars MUST fail closed
        assert!(parse_sha256_hex("").is_err());
        assert!(parse_sha256_hex(&abc_hex[..63]).is_err());
        assert!(parse_sha256_hex(&format!("{abc_hex}0")).is_err());
        assert!(parse_sha256_hex(&format!("0x{}", &abc_hex[..62])).is_err());
        assert!(parse_sha256_hex(&format!(" {}", &abc_hex[..63])).is_err());
        assert!(parse_sha256_hex(&format!("g{}", &abc_hex[..63])).is_err());
    }
}
