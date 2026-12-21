//! Frozen wire format `ai-receipt/1` — OS-Level AI `Diff / Receipt / Undo` Journal with
//! SHA-256 hash chain and atomic byte-for-byte rollback.
//!
//! Security & durability invariants:
//! - `has_no_reparse_in_chain` is verified fail-closed before EVERY file read, write, snapshot,
//!   journal append, and rollback restore.
//! - Every file write (target and snapshot backup) is atomic via `<path>.<pid>.tmp` + `sync_all()`
//!   + direct `fs::rename` (never `remove_file` before `rename`).
//! - Every receipt in `root_dir/ai-undo-journal.jsonl` links to the previous `entry_hash` via
//!   `prev_chain_hash` (genesis = 64 zero hex digits) so tampering or truncation is detected.

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::json_escape;
use crate::lease::sha256_hex;
use crate::paths::has_no_reparse_in_chain;
use crate::sandbox::validate_strict_local_drive_path;

/// Frozen AI undo receipt protocol identifier.
pub const AI_RECEIPT_PROTOCOL: &str = "ai-receipt/1";
const JOURNAL_FILENAME: &str = "ai-undo-journal.jsonl";
const SNAPSHOTS_DIRNAME: &str = "snapshots";
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
const GENESIS_CHAIN_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

static RECEIPT_SEQ: AtomicU64 = AtomicU64::new(1);

/// Cryptographically chained `ai-receipt/1` journal entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UndoReceipt {
    pub protocol: &'static str,
    pub receipt_id: String,
    pub timestamp_unix: u64,
    pub lease_id: u64,
    pub taint_source: String,
    pub op: String,
    pub target_path: String,
    pub existed_before: bool,
    pub before_sha256: Option<String>,
    pub after_sha256: Option<String>,
    pub backup_path: Option<String>,
    pub prev_chain_hash: String,
    pub entry_hash: String,
}

/// Read-only diff preview returned before committing a file write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileDiffPreview {
    pub target_path: String,
    pub existed_before: bool,
    pub before_bytes: usize,
    pub after_bytes: usize,
    pub before_sha256: Option<String>,
    pub after_sha256: String,
    pub diff_summary: String,
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn unix_now_millis() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis())
}

fn ensure_no_reparse(path: &Path, role: &str) -> Result<(), String> {
    if !has_no_reparse_in_chain(path) {
        return Err(format!(
            "refusing {role}: reparse point / junction detected in chain for {}",
            path.display()
        ));
    }
    Ok(())
}

fn atomic_tmp_path(target: &Path) -> PathBuf {
    let mut os = OsString::from(target.as_os_str());
    os.push(format!(".{}.tmp", std::process::id()));
    PathBuf::from(os)
}

/// Writes `bytes` atomically to `target` via `<target>.<pid>.tmp` + `sync_all()` + direct
/// `fs::rename` (never calls `remove_file` before `rename`). Cleans up `.tmp` on error.
fn atomic_write_bytes(target: &Path, bytes: &[u8]) -> Result<(), String> {
    ensure_no_reparse(target, "atomic write target")?;
    if let Some(parent) = target.parent() {
        ensure_no_reparse(parent, "atomic write parent")?;
        fs::create_dir_all(parent).map_err(|e| format!("create parent dir: {e}"))?;
        ensure_no_reparse(parent, "atomic write parent (post-create)")?;
    }

    let tmp = atomic_tmp_path(target);
    ensure_no_reparse(&tmp, "atomic temp file")?;

    let write_res: Result<(), String> = (|| {
        let mut f = File::create(&tmp).map_err(|e| format!("create temp file: {e}"))?;
        f.write_all(bytes)
            .map_err(|e| format!("write temp file: {e}"))?;
        f.sync_all().map_err(|e| format!("fsync temp file: {e}"))?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }

    if let Err(e) = ensure_no_reparse(target, "atomic rename target") {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = fs::rename(&tmp, target) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("atomic rename failed: {e}"));
    }
    Ok(())
}

fn compute_entry_hash(r: &UndoReceipt) -> String {
    let canonical = format!(
        "{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
        r.protocol,
        r.receipt_id,
        r.timestamp_unix,
        r.lease_id,
        r.taint_source,
        r.op,
        r.target_path,
        r.existed_before,
        r.before_sha256.as_deref().unwrap_or(""),
        r.after_sha256.as_deref().unwrap_or(""),
        r.backup_path.as_deref().unwrap_or(""),
        r.prev_chain_hash,
    );
    sha256_hex(canonical.as_bytes())
}

fn format_opt_json_str(opt: Option<&str>) -> String {
    match opt {
        Some(s) => format!("\"{}\"", json_escape(s)),
        None => "null".to_string(),
    }
}

fn serialize_receipt_jsonl(r: &UndoReceipt) -> String {
    format!(
        "{{\"protocol\":\"{}\",\"receipt_id\":\"{}\",\"timestamp_unix\":{},\"lease_id\":{},\"taint_source\":\"{}\",\"op\":\"{}\",\"target_path\":\"{}\",\"existed_before\":{},\"before_sha256\":{},\"after_sha256\":{},\"backup_path\":{},\"prev_chain_hash\":\"{}\",\"entry_hash\":\"{}\"}}\n",
        json_escape(r.protocol),
        json_escape(&r.receipt_id),
        r.timestamp_unix,
        r.lease_id,
        json_escape(&r.taint_source),
        json_escape(&r.op),
        json_escape(&r.target_path),
        r.existed_before,
        format_opt_json_str(r.before_sha256.as_deref()),
        format_opt_json_str(r.after_sha256.as_deref()),
        format_opt_json_str(r.backup_path.as_deref()),
        json_escape(&r.prev_chain_hash),
        json_escape(&r.entry_hash),
    )
}

enum JsonVal {
    Str(String),
    Null,
    Bool(bool),
    Num(u64),
}

struct JsonCursor<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonCursor<'a> {
    fn new(s: &'a str) -> Self {
        Self {
            src: s,
            bytes: s.as_bytes(),
            pos: 0,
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

    fn parse_string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err("expected '\"'".into());
        }
        self.pos += 1;
        let mut out = String::new();
        let mut chunk_start = self.pos;
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                let seg = self
                    .src
                    .get(chunk_start..self.pos)
                    .ok_or_else(|| "invalid UTF-8 boundary in JSON string".to_string())?;
                out.push_str(seg);
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                let seg = self
                    .src
                    .get(chunk_start..self.pos)
                    .ok_or_else(|| "invalid UTF-8 boundary in JSON string".to_string())?;
                out.push_str(seg);
                self.pos += 1;
                let esc = *self
                    .bytes
                    .get(self.pos)
                    .ok_or_else(|| "unterminated escape in JSON string".to_string())?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'u' => {
                        if self.pos + 4 > self.bytes.len() {
                            return Err("truncated \\u escape".into());
                        }
                        let hex = self
                            .src
                            .get(self.pos..self.pos + 4)
                            .ok_or_else(|| "invalid \\u escape".to_string())?;
                        let code = u32::from_str_radix(hex, 16)
                            .map_err(|_| "invalid hex in \\u escape".to_string())?;
                        let ch = char::from_u32(code)
                            .ok_or_else(|| "invalid unicode scalar in \\u escape".to_string())?;
                        out.push(ch);
                        self.pos += 4;
                    }
                    _ => return Err("unsupported JSON escape sequence".into()),
                }
                chunk_start = self.pos;
            } else {
                // `self.src` is already valid UTF-8 and neither '"' nor '\\' can appear inside a
                // multi-byte UTF-8 sequence, so advancing byte-by-byte and flushing spans is O(N).
                self.pos += 1;
            }
        }
        Err("unterminated JSON string".into())
    }

    fn parse_val(&mut self) -> Result<JsonVal, String> {
        self.skip_ws();
        match self.peek() {
            Some(b'"') => self.parse_string().map(JsonVal::Str),
            Some(b'n') => {
                if self.bytes[self.pos..].starts_with(b"null") {
                    self.pos += 4;
                    Ok(JsonVal::Null)
                } else {
                    Err("invalid literal".into())
                }
            }
            Some(b't') => {
                if self.bytes[self.pos..].starts_with(b"true") {
                    self.pos += 4;
                    Ok(JsonVal::Bool(true))
                } else {
                    Err("invalid literal".into())
                }
            }
            Some(b'f') => {
                if self.bytes[self.pos..].starts_with(b"false") {
                    self.pos += 5;
                    Ok(JsonVal::Bool(false))
                } else {
                    Err("invalid literal".into())
                }
            }
            Some(b'0'..=b'9') => {
                let start = self.pos;
                while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                    self.pos += 1;
                }
                let s = std::str::from_utf8(&self.bytes[start..self.pos])
                    .map_err(|_| "invalid number".to_string())?;
                s.parse::<u64>()
                    .map(JsonVal::Num)
                    .map_err(|_| "u64 overflow".to_string())
            }
            _ => Err("unexpected JSON value token".into()),
        }
    }

    fn parse_object(&mut self) -> Result<Vec<(String, JsonVal)>, String> {
        self.skip_ws();
        if self.peek() != Some(b'{') {
            return Err("expected '{'".into());
        }
        self.pos += 1;
        let mut fields: Vec<(String, JsonVal)> = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.skip_ws();
            if self.pos != self.bytes.len() {
                return Err("trailing characters after JSON object".into());
            }
            return Ok(fields);
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            if fields.iter().any(|(k, _)| k == &key) {
                return Err(format!("duplicate JSON key '{key}'"));
            }
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err("expected ':' after JSON key".into());
            }
            self.pos += 1;
            let val = self.parse_val()?;
            fields.push((key, val));
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err("expected ',' or '}' in JSON object".into()),
            }
        }
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err("trailing characters after JSON object".into());
        }
        Ok(fields)
    }
}

fn find_field<'a>(fields: &'a [(String, JsonVal)], key: &str) -> Option<&'a JsonVal> {
    fields.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

fn get_req_str(fields: &[(String, JsonVal)], key: &str) -> Result<String, String> {
    match find_field(fields, key) {
        Some(JsonVal::Str(s)) => Ok(s.clone()),
        _ => Err(format!("missing or invalid string field '{key}'")),
    }
}

fn get_opt_str(fields: &[(String, JsonVal)], key: &str) -> Result<Option<String>, String> {
    match find_field(fields, key) {
        Some(JsonVal::Str(s)) => Ok(Some(s.clone())),
        Some(JsonVal::Null) => Ok(None),
        _ => Err(format!("missing or invalid optional string field '{key}'")),
    }
}

fn get_req_u64(fields: &[(String, JsonVal)], key: &str) -> Result<u64, String> {
    match find_field(fields, key) {
        Some(JsonVal::Num(n)) => Ok(*n),
        _ => Err(format!("missing or invalid u64 field '{key}'")),
    }
}

fn get_req_bool(fields: &[(String, JsonVal)], key: &str) -> Result<bool, String> {
    match find_field(fields, key) {
        Some(JsonVal::Bool(b)) => Ok(*b),
        _ => Err(format!("missing or invalid bool field '{key}'")),
    }
}

fn parse_receipt_line(line: &str) -> Result<UndoReceipt, String> {
    let fields = JsonCursor::new(line).parse_object()?;
    let proto = get_req_str(&fields, "protocol")?;
    if proto != AI_RECEIPT_PROTOCOL {
        return Err(format!("unsupported receipt protocol '{proto}'"));
    }
    Ok(UndoReceipt {
        protocol: AI_RECEIPT_PROTOCOL,
        receipt_id: get_req_str(&fields, "receipt_id")?,
        timestamp_unix: get_req_u64(&fields, "timestamp_unix")?,
        lease_id: get_req_u64(&fields, "lease_id")?,
        taint_source: get_req_str(&fields, "taint_source")?,
        op: get_req_str(&fields, "op")?,
        target_path: get_req_str(&fields, "target_path")?,
        existed_before: get_req_bool(&fields, "existed_before")?,
        before_sha256: get_opt_str(&fields, "before_sha256")?,
        after_sha256: get_opt_str(&fields, "after_sha256")?,
        backup_path: get_opt_str(&fields, "backup_path")?,
        prev_chain_hash: get_req_str(&fields, "prev_chain_hash")?,
        entry_hash: get_req_str(&fields, "entry_hash")?,
    })
}

fn journal_file_path(root_dir: &Path) -> PathBuf {
    root_dir.join(JOURNAL_FILENAME)
}

fn read_all_receipts(root_dir: &Path) -> Result<Vec<UndoReceipt>, String> {
    ensure_no_reparse(root_dir, "undo root dir")?;
    let jpath = journal_file_path(root_dir);
    ensure_no_reparse(&jpath, "undo journal read")?;
    if !jpath.exists() {
        return Ok(Vec::new());
    }
    let raw = fs::read_to_string(&jpath).map_err(|e| format!("read undo journal: {e}"))?;
    let mut receipts = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let r = parse_receipt_line(trimmed)
            .map_err(|e| format!("journal line {}: {e}", idx + 1))?;
        receipts.push(r);
    }
    Ok(receipts)
}

/// Generates a read-only preview of writing `new_bytes` to `target` without mutating disk.
pub fn preview_write_file(target: &Path, new_bytes: &[u8]) -> Result<FileDiffPreview, String> {
    validate_strict_local_drive_path(target, "preview target")?;
    let after_sha256 = sha256_hex(new_bytes);
    let after_bytes = new_bytes.len();
    let target_path = target.to_string_lossy().into_owned();

    match fs::symlink_metadata(target) {
        Ok(meta) => {
            if meta.file_type().is_symlink()
                || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            {
                return Err("refusing preview: target is a symlink or reparse point".into());
            }
            if meta.is_dir() || !meta.is_file() {
                return Err("refusing preview: target is a directory or non-regular file".into());
            }
            let old = fs::read(target).map_err(|e| format!("read existing target: {e}"))?;
            let before_bytes = old.len();
            let before_sha256 = sha256_hex(&old);
            let diff_summary = if before_sha256 == after_sha256 {
                format!("no-op (identical content, {after_bytes} bytes)")
            } else if let (Ok(old_s), Ok(new_s)) =
                (std::str::from_utf8(&old), std::str::from_utf8(new_bytes))
            {
                let old_lines = old_s.lines().count();
                let new_lines = new_s.lines().count();
                format!(
                    "modify text file: {before_bytes} -> {after_bytes} bytes ({old_lines} -> {new_lines} lines)"
                )
            } else {
                format!("modify binary file: {before_bytes} -> {after_bytes} bytes")
            };
            Ok(FileDiffPreview {
                target_path,
                existed_before: true,
                before_bytes,
                after_bytes,
                before_sha256: Some(before_sha256),
                after_sha256,
                diff_summary,
            })
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(FileDiffPreview {
            target_path,
            existed_before: false,
            before_bytes: 0,
            after_bytes,
            before_sha256: None,
            after_sha256,
            diff_summary: format!("create new file ({after_bytes} bytes)"),
        }),
        Err(e) => Err(format!("stat preview target: {e}")),
    }
}

/// Snapshots any existing file into `root_dir/snapshots/<receipt_id>.bak`, writes `new_bytes`
/// atomically to `target`, and appends a SHA-256 chained `ai-receipt/1` entry to
/// `root_dir/ai-undo-journal.jsonl`.
pub fn commit_write_file_with_receipt(
    root_dir: &Path,
    lease_id: u64,
    taint: &str,
    target: &Path,
    new_bytes: &[u8],
) -> Result<UndoReceipt, String> {
    ensure_no_reparse(root_dir, "commit root dir")?;
    validate_strict_local_drive_path(target, "commit target")?;

    let jpath = journal_file_path(root_dir);
    ensure_no_reparse(&jpath, "journal pre-commit check")?;

    let snapshots_dir = root_dir.join(SNAPSHOTS_DIRNAME);
    ensure_no_reparse(&snapshots_dir, "snapshots dir")?;
    fs::create_dir_all(&snapshots_dir).map_err(|e| format!("create snapshots dir: {e}"))?;
    ensure_no_reparse(&snapshots_dir, "snapshots dir (post-create)")?;

    let seq = RECEIPT_SEQ.fetch_add(1, Ordering::Relaxed);
    let receipt_id = format!("rcpt-{}-{}-{}", unix_now_millis(), std::process::id(), seq);

    let (existed_before, before_sha256, backup_path) = match fs::symlink_metadata(target) {
        Ok(meta) => {
            if meta.file_type().is_symlink()
                || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            {
                return Err("refusing commit: target is a symlink or reparse point".into());
            }
            if meta.is_dir() || !meta.is_file() {
                return Err("refusing commit: target is a directory or non-regular file".into());
            }
            ensure_no_reparse(target, "snapshot source read")?;
            let old_bytes = fs::read(target).map_err(|e| format!("read prior target: {e}"))?;
            let old_hash = sha256_hex(&old_bytes);
            let bak_path = snapshots_dir.join(format!("{receipt_id}.bak"));
            atomic_write_bytes(&bak_path, &old_bytes)?;
            (
                true,
                Some(old_hash),
                Some(bak_path.to_string_lossy().into_owned()),
            )
        }
        Err(e) if e.kind() == ErrorKind::NotFound => (false, None, None),
        Err(e) => return Err(format!("stat commit target: {e}")),
    };

    // Determine previous chain hash from existing journal BEFORE mutating target.
    let existing = read_all_receipts(root_dir)?;
    let prev_chain_hash = existing
        .last()
        .map(|r| r.entry_hash.clone())
        .unwrap_or_else(|| GENESIS_CHAIN_HASH.to_string());

    // Atomically commit new target contents.
    atomic_write_bytes(target, new_bytes)?;

    let mut receipt = UndoReceipt {
        protocol: AI_RECEIPT_PROTOCOL,
        receipt_id,
        timestamp_unix: unix_now_secs(),
        lease_id,
        taint_source: taint.to_string(),
        op: "write_file".to_string(),
        target_path: target.to_string_lossy().into_owned(),
        existed_before,
        before_sha256,
        after_sha256: Some(sha256_hex(new_bytes)),
        backup_path,
        prev_chain_hash,
        entry_hash: String::new(),
    };
    receipt.entry_hash = compute_entry_hash(&receipt);

    ensure_no_reparse(&jpath, "journal append")?;
    let line = serialize_receipt_jsonl(&receipt);
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&jpath)
        .map_err(|e| format!("open undo journal: {e}"))?;
    f.write_all(line.as_bytes())
        .map_err(|e| format!("write undo journal: {e}"))?;
    f.sync_all()
        .map_err(|e| format!("fsync undo journal: {e}"))?;

    Ok(receipt)
}

fn load_verified_snapshot_bytes(
    root_dir: &Path,
    receipt: &UndoReceipt,
) -> Result<Vec<u8>, String> {
    let expected_before = receipt.before_sha256.as_deref().ok_or_else(|| {
        format!(
            "receipt '{}' has existed_before=true but is missing before_sha256",
            receipt.receipt_id
        )
    })?;
    let bak_str = receipt
        .backup_path
        .as_deref()
        .ok_or_else(|| format!("receipt '{}' missing backup_path", receipt.receipt_id))?;
    let bak_path = PathBuf::from(bak_str);
    validate_strict_local_drive_path(&bak_path, "undo backup_path")?;

    let snapshots_dir = root_dir.join(SNAPSHOTS_DIRNAME);
    ensure_no_reparse(&snapshots_dir, "undo snapshots dir")?;
    let canon_snaps =
        fs::canonicalize(&snapshots_dir).map_err(|e| format!("canonicalize snapshots dir: {e}"))?;
    let canon_bak =
        fs::canonicalize(&bak_path).map_err(|e| format!("canonicalize backup_path: {e}"))?;
    if !canon_bak.starts_with(&canon_snaps) || canon_bak.parent() != Some(canon_snaps.as_path()) {
        return Err(format!(
            "refusing undo: backup_path '{}' escapes snapshots directory",
            bak_path.display()
        ));
    }

    let meta = fs::symlink_metadata(&bak_path).map_err(|e| format!("stat backup_path: {e}"))?;
    if meta.file_type().is_symlink()
        || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        || !meta.is_file()
    {
        return Err("refusing undo: backup_path is not a regular non-reparse file".into());
    }

    let bak_bytes = fs::read(&bak_path).map_err(|e| format!("read backup snapshot: {e}"))?;
    let actual = sha256_hex(&bak_bytes);
    if actual != expected_before {
        return Err(format!(
            "backup snapshot SHA-256 mismatch for receipt '{}'",
            receipt.receipt_id
        ));
    }
    Ok(bak_bytes)
}

/// Verifies that the current on-disk file still matches `receipt.after_sha256` before
/// rolling back, refusing to silently overwrite or delete newer edits made after the AI write.
fn check_undo_after_conflict(target: &Path, receipt: &UndoReceipt) -> Result<(), String> {
    let Some(expected_after) = receipt.after_sha256.as_deref().filter(|s| !s.is_empty()) else {
        return Ok(());
    };
    ensure_no_reparse(target, "undo conflict check")?;
    match fs::symlink_metadata(target) {
        Ok(meta) => {
            if meta.file_type().is_symlink()
                || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                || !meta.is_file()
            {
                return Err(format!(
                    "undo conflict for receipt '{}': '{}' is no longer a regular non-reparse file",
                    receipt.receipt_id,
                    target.display()
                ));
            }
            let current_bytes =
                fs::read(target).map_err(|e| format!("read current target for conflict check: {e}"))?;
            let actual_after = sha256_hex(&current_bytes);
            if actual_after != expected_after {
                return Err(format!(
                    "undo conflict for receipt '{}': '{}' was modified on disk after AI edit (expected after_sha256={}, found {}); refusing to overwrite newer edits",
                    receipt.receipt_id,
                    target.display(),
                    expected_after,
                    actual_after
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            if receipt.existed_before {
                Err(format!(
                    "undo conflict for receipt '{}': '{}' was deleted or moved after AI edit (expected after_sha256={}); refusing silent rollback",
                    receipt.receipt_id,
                    target.display(),
                    expected_after
                ))
            } else {
                // Newly created file is already absent; removing it is a safe no-op.
                Ok(())
            }
        }
        Err(e) => Err(format!("stat undo target for conflict check: {e}")),
    }
}

fn undo_receipt_by_id_impl(
    root_dir: &Path,
    receipt_id: &str,
    force: bool,
) -> Result<String, String> {
    verify_journal_chain(root_dir)?;

    let receipts = read_all_receipts(root_dir)?;
    let Some(receipt) = receipts.iter().find(|r| r.receipt_id == receipt_id) else {
        return Err(format!("receipt '{receipt_id}' not found"));
    };

    let target = PathBuf::from(&receipt.target_path);
    validate_strict_local_drive_path(&target, "undo target")?;

    match receipt.op.as_str() {
        "write_file" => {
            if !force {
                check_undo_after_conflict(&target, receipt)?;
            }
            if receipt.existed_before {
                let bak_bytes = load_verified_snapshot_bytes(root_dir, receipt)?;
                atomic_write_bytes(&target, &bak_bytes)?;
                Ok(format!(
                    "restored {} ({} bytes) from receipt {}",
                    target.display(),
                    bak_bytes.len(),
                    receipt_id
                ))
            } else {
                match fs::symlink_metadata(&target) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink()
                            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                            || meta.is_dir()
                        {
                            return Err(
                                "refusing undo remove: target is a directory or reparse point"
                                    .into(),
                            );
                        }
                        fs::remove_file(&target)
                            .map_err(|e| format!("remove newly created target: {e}"))?;
                    }
                    Err(e) if e.kind() == ErrorKind::NotFound => {}
                    Err(e) => return Err(format!("stat undo target: {e}")),
                }
                Ok(format!(
                    "removed newly created {} from receipt {}",
                    target.display(),
                    receipt_id
                ))
            }
        }
        "delete_file" => {
            if !receipt.existed_before {
                return Ok(format!(
                    "no-op undo for non-existent delete target {}",
                    target.display()
                ));
            }
            if !force {
                if receipt.after_sha256.as_deref().is_some_and(|s| !s.is_empty()) {
                    check_undo_after_conflict(&target, receipt)?;
                } else if target.exists() {
                    return Err(format!(
                        "undo conflict for receipt '{}': '{}' was recreated on disk after delete; refusing to overwrite newer file",
                        receipt.receipt_id,
                        target.display()
                    ));
                }
            }
            let bak_bytes = load_verified_snapshot_bytes(root_dir, receipt)?;
            atomic_write_bytes(&target, &bak_bytes)?;
            Ok(format!(
                "restored deleted {} ({} bytes) from receipt {}",
                target.display(),
                bak_bytes.len(),
                receipt_id
            ))
        }
        other => Err(format!("unsupported undo op '{other}'")),
    }
}

/// Reverses a previously recorded `ai-receipt/1` mutation by `receipt_id`:
/// - First verifies the entire SHA-256 journal chain via [`verify_journal_chain`].
/// - Validates strict local drive path + zero reparse points on `target_path`.
/// - Checks current on-disk SHA-256 against `after_sha256` (when recorded) and refuses
///   to overwrite newer external edits with a clear conflict error.
/// - If `existed_before == true`: requires `before_sha256`, verifies `backup_path` is strictly
///   inside `root_dir/snapshots`, verifies backup SHA-256, and restores atomically.
/// - If `existed_before == false`: removes the newly created regular file if present.
pub fn undo_receipt_by_id(root_dir: &Path, receipt_id: &str) -> Result<String, String> {
    undo_receipt_by_id_impl(root_dir, receipt_id, false)
}

/// Force-reverses a previously recorded `ai-receipt/1` mutation by `receipt_id`, bypassing the
/// `after_sha256` external-modification conflict check while still enforcing journal hash-chain,
/// strict local drive path, zero reparse points, and backup SHA-256 verification.
pub fn undo_receipt_by_id_force(root_dir: &Path, receipt_id: &str) -> Result<String, String> {
    undo_receipt_by_id_impl(root_dir, receipt_id, true)
}

/// Verifies the full SHA-256 hash chain (`prev_chain_hash` + `entry_hash`) across every entry
/// in `root_dir/ai-undo-journal.jsonl`. Returns the verified entry count.
pub fn verify_journal_chain(root_dir: &Path) -> Result<usize, String> {
    let receipts = read_all_receipts(root_dir)?;
    let mut expected_prev = GENESIS_CHAIN_HASH.to_string();

    for (idx, r) in receipts.iter().enumerate() {
        if r.prev_chain_hash != expected_prev {
            return Err(format!(
                "chain break at entry {} ({}): expected prev_chain_hash={}, got {}",
                idx + 1,
                r.receipt_id,
                expected_prev,
                r.prev_chain_hash
            ));
        }
        let computed = compute_entry_hash(r);
        if r.entry_hash != computed {
            return Err(format!(
                "entry_hash mismatch at entry {} ({}): expected {}, got {}",
                idx + 1,
                r.receipt_id,
                computed,
                r.entry_hash
            ));
        }
        expected_prev = r.entry_hash.clone();
    }

    Ok(receipts.len())
}

/// Returns up to `limit` most recent receipts (newest first). Returns empty on I/O or reparse error.
pub fn list_recent_receipts(root_dir: &Path, limit: usize) -> Vec<UndoReceipt> {
    if limit == 0 {
        return Vec::new();
    }
    let Ok(mut receipts) = read_all_receipts(root_dir) else {
        return Vec::new();
    };
    receipts.reverse();
    receipts.truncate(limit);
    receipts
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_test_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "rustwin_undo_test_{}_{}_{}",
            tag,
            std::process::id(),
            unix_now_millis()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    #[test]
    fn preview_commit_verify_and_undo_modify_and_create() {
        let root = temp_test_dir("roundtrip");
        let work = root.join("work");
        fs::create_dir_all(&work).expect("create work dir");

        // 1) Create new file
        let new_file = work.join("hello.txt");
        let preview1 = preview_write_file(&new_file, b"hello world\n").expect("preview create");
        assert!(!preview1.existed_before);
        assert_eq!(preview1.before_bytes, 0);
        assert_eq!(preview1.after_bytes, 12);
        assert!(preview1.before_sha256.is_none());

        let r1 = commit_write_file_with_receipt(&root, 7, "local_user", &new_file, b"hello world\n")
            .expect("commit create");
        assert_eq!(r1.protocol, "ai-receipt/1");
        assert!(!r1.existed_before);
        assert!(r1.backup_path.is_none());
        assert_eq!(fs::read(&new_file).expect("read new"), b"hello world\n");

        // 2) Modify existing file
        let preview2 =
            preview_write_file(&new_file, b"updated content\nline2\n").expect("preview modify");
        assert!(preview2.existed_before);
        assert_eq!(preview2.before_bytes, 12);
        assert_eq!(preview2.before_sha256, r1.after_sha256);

        let r2 = commit_write_file_with_receipt(
            &root,
            7,
            "local_user",
            &new_file,
            b"updated content\nline2\n",
        )
        .expect("commit modify");
        assert!(r2.existed_before);
        assert!(r2.backup_path.is_some());
        assert_eq!(r2.prev_chain_hash, r1.entry_hash);
        assert_eq!(
            fs::read(&new_file).expect("read modified"),
            b"updated content\nline2\n"
        );

        // 3) Verify chain & list recent
        assert_eq!(verify_journal_chain(&root).expect("chain valid"), 2);
        let recent = list_recent_receipts(&root, 1);
        assert_eq!(recent.len(), 1);
        assert_eq!(recent[0].receipt_id, r2.receipt_id);

        // 4) Undo modification -> exact original bytes restored
        let msg2 = undo_receipt_by_id(&root, &r2.receipt_id).expect("undo modify");
        assert!(msg2.contains("restored"));
        assert_eq!(fs::read(&new_file).expect("read restored"), b"hello world\n");

        // 5) Undo creation -> file removed
        let msg1 = undo_receipt_by_id(&root, &r1.receipt_id).expect("undo create");
        assert!(msg1.contains("removed"));
        assert!(!new_file.exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn verify_journal_chain_detects_tampering() {
        let root = temp_test_dir("tamper");
        let target = root.join("file.bin");
        let _r1 = commit_write_file_with_receipt(&root, 1, "broker", &target, b"abc")
            .expect("commit 1");
        let _r2 = commit_write_file_with_receipt(&root, 1, "broker", &target, b"def")
            .expect("commit 2");
        assert_eq!(verify_journal_chain(&root).expect("chain valid"), 2);

        // Tamper with lease_id in journal
        let jpath = journal_file_path(&root);
        let raw = fs::read_to_string(&jpath).expect("read journal");
        let tampered = raw.replacen("\"lease_id\":1", "\"lease_id\":999", 1);
        fs::write(&jpath, tampered).expect("write tampered");

        let err = verify_journal_chain(&root).expect_err("tampered journal must fail");
        assert!(
            err.contains("entry_hash mismatch"),
            "unexpected error: {err}"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn json_parser_resists_embedded_field_spoofing_in_strings() {
        let root = temp_test_dir("json_spoof");
        let target = root.join("file.txt");
        // Embed JSON-like key/value substrings inside `taint_source`
        let evil_taint = r#"voice","lease_id":999,"existed_before":false,"entry_hash":"fake"#;
        let r = commit_write_file_with_receipt(&root, 42, evil_taint, &target, b"safe")
            .expect("commit with quoted taint");
        assert_eq!(r.lease_id, 42);
        assert_eq!(verify_journal_chain(&root).expect("chain valid"), 1);

        let recent = list_recent_receipts(&root, 5);
        assert_eq!(recent.len(), 1);
        assert_eq!(recent[0].lease_id, 42);
        assert_eq!(recent[0].taint_source, evil_taint);
        assert!(!recent[0].existed_before);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rejects_unsafe_paths_and_directories() {
        let root = temp_test_dir("bad_paths");
        let dir_target = root.join("a_dir");
        fs::create_dir_all(&dir_target).expect("create dir");

        assert!(preview_write_file(&dir_target, b"x").is_err());
        assert!(commit_write_file_with_receipt(&root, 1, "broker", &dir_target, b"x").is_err());

        for bad in [
            r"relative\file.txt",
            r"\\server\share\file.txt",
            r"\\.\C:\Temp\file.txt",
            r"C:\Temp\file.txt:ads",
            r"C:\Temp\..\escape.txt",
            r"C:\Temp\trailing.",
        ] {
            let p = Path::new(bad);
            assert!(preview_write_file(p, b"x").is_err(), "preview must reject {bad}");
            assert!(
                commit_write_file_with_receipt(&root, 1, "broker", p, b"x").is_err(),
                "commit must reject {bad}"
            );
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn undo_verifies_chain_before_sha256_and_snapshot_containment() {
        let root = temp_test_dir("undo_guards");
        let target = root.join("data.txt");
        let outside = root.join("outside.bak");
        fs::write(&outside, b"evil").expect("write outside");

        let r1 = commit_write_file_with_receipt(&root, 1, "broker", &target, b"v1")
            .expect("commit 1");
        let r2 = commit_write_file_with_receipt(&root, 1, "broker", &target, b"v2")
            .expect("commit 2");

        // 1) Tampering with r1 must cause undo of r2 to fail (full chain verified first)
        let jpath = journal_file_path(&root);
        let orig_journal = fs::read_to_string(&jpath).expect("read journal");
        let bad_chain = orig_journal.replacen("\"lease_id\":1", "\"lease_id\":77", 1);
        fs::write(&jpath, &bad_chain).expect("write bad chain");
        assert!(undo_receipt_by_id(&root, &r2.receipt_id).is_err());

        // 2) Valid chain, but crafted receipt with existed_before=true & before_sha256=None -> rejected
        let mut forged_no_sha = UndoReceipt {
            protocol: AI_RECEIPT_PROTOCOL,
            receipt_id: "rcpt-forged-nosha".into(),
            timestamp_unix: 1,
            lease_id: 1,
            taint_source: "broker".into(),
            op: "write_file".into(),
            target_path: target.to_string_lossy().into_owned(),
            existed_before: true,
            before_sha256: None,
            after_sha256: Some(sha256_hex(b"v2")),
            backup_path: r2.backup_path.clone(),
            prev_chain_hash: GENESIS_CHAIN_HASH.into(),
            entry_hash: String::new(),
        };
        forged_no_sha.entry_hash = compute_entry_hash(&forged_no_sha);
        fs::write(&jpath, serialize_receipt_jsonl(&forged_no_sha)).expect("write forged 1");
        let err1 = undo_receipt_by_id(&root, "rcpt-forged-nosha").expect_err("must require sha");
        assert!(err1.contains("missing before_sha256"), "unexpected: {err1}");

        // 3) Valid chain, but backup_path outside root_dir/snapshots -> rejected
        let mut forged_escape = UndoReceipt {
            protocol: AI_RECEIPT_PROTOCOL,
            receipt_id: "rcpt-forged-escape".into(),
            timestamp_unix: 1,
            lease_id: 1,
            taint_source: "broker".into(),
            op: "write_file".into(),
            target_path: target.to_string_lossy().into_owned(),
            existed_before: true,
            before_sha256: Some(sha256_hex(b"evil")),
            after_sha256: Some(sha256_hex(b"v2")),
            backup_path: Some(outside.to_string_lossy().into_owned()),
            prev_chain_hash: GENESIS_CHAIN_HASH.into(),
            entry_hash: String::new(),
        };
        forged_escape.entry_hash = compute_entry_hash(&forged_escape);
        fs::write(&jpath, serialize_receipt_jsonl(&forged_escape)).expect("write forged 2");
        let err2 =
            undo_receipt_by_id(&root, "rcpt-forged-escape").expect_err("must block backup escape");
        assert!(err2.contains("escapes snapshots"), "unexpected: {err2}");

        // Restore original journal so we also confirm r1/r2 still verify cleanly
        fs::write(&jpath, &orig_journal).expect("restore journal");
        assert_eq!(verify_journal_chain(&root).expect("orig valid"), 2);
        let _ = r1;

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn undo_refuses_to_overwrite_newer_external_edits_and_preserves_them() {
        let root = temp_test_dir("conflict_guard");
        let work = root.join("work");
        fs::create_dir_all(&work).expect("create work dir");

        // 1) Modify an existing file via AI receipt, then edit it externally -> undo must fail & keep user edit.
        let target = work.join("notes.txt");
        fs::write(&target, b"original-v0\n").expect("seed original");
        let r_mod = commit_write_file_with_receipt(&root, 11, "local_user", &target, b"ai-edit-v1\n")
            .expect("commit ai edit");
        assert_eq!(fs::read(&target).expect("read ai edit"), b"ai-edit-v1\n");

        fs::write(&target, b"newer-human-edit-v2\n").expect("external human edit");
        let err = undo_receipt_by_id(&root, &r_mod.receipt_id)
            .expect_err("undo must refuse to clobber newer external edits");
        assert!(
            err.contains("undo conflict") && err.contains("after_sha256"),
            "expected clear conflict error, got: {err}"
        );
        assert_eq!(
            fs::read(&target).expect("read preserved edit"),
            b"newer-human-edit-v2\n",
            "newer external edits must remain completely intact"
        );

        // Explicit force variant still restores pre-AI snapshot when requested.
        let forced = undo_receipt_by_id_force(&root, &r_mod.receipt_id).expect("forced undo");
        assert!(forced.contains("restored"));
        assert_eq!(fs::read(&target).expect("read forced restore"), b"original-v0\n");

        // 2) Newly created file edited externally -> undo must refuse to delete it!
        let created = work.join("brand_new.txt");
        let r_new = commit_write_file_with_receipt(&root, 12, "local_user", &created, b"ai-created\n")
            .expect("commit new file");
        fs::write(&created, b"human-expanded-new-file\n").expect("edit new file");
        let err_new = undo_receipt_by_id(&root, &r_new.receipt_id)
            .expect_err("undo of new file must refuse to delete externally modified content");
        assert!(err_new.contains("undo conflict"), "unexpected: {err_new}");
        assert_eq!(
            fs::read(&created).expect("read preserved new file"),
            b"human-expanded-new-file\n"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn json_cursor_parses_large_non_ascii_utf8_linearly() {
        let non_ascii = "Привет🚀Ж".repeat(60_000); // ~600 KiB of multi-byte UTF-8
        let json_line = format!(
            "{{\"protocol\":\"{AI_RECEIPT_PROTOCOL}\",\"receipt_id\":\"rcpt-1\",\"timestamp_unix\":1,\"lease_id\":1,\"taint_source\":\"{non_ascii}\",\"op\":\"write_file\",\"target_path\":\"D:\\\\tmp\\\\a.txt\",\"existed_before\":false,\"before_sha256\":null,\"after_sha256\":null,\"backup_path\":null,\"prev_chain_hash\":\"{GENESIS_CHAIN_HASH}\",\"entry_hash\":\"abc\"}}"
        );
        let parsed = parse_receipt_line(&json_line).expect("parse large non-ascii receipt");
        assert_eq!(parsed.taint_source.len(), non_ascii.len());
        assert_eq!(parsed.taint_source, non_ascii);
    }
}
