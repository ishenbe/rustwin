//! Real Win32 Named-Pipe OS Control Bus (`\\.\pipe\rustwin-os`).
//!
//! Replaces racy single-slot file triggers (`osd-trigger.tsv`, `rustwin-bar.stop`, `rustwind.stop`)
//! and eliminates spawn-per-hotkey latency by routing commands directly to the resident `rustwind`
//! daemon over a local-only (`PIPE_REJECT_REMOTE_CLIENTS`) Win32 named pipe (<1 ms round-trip).

use std::collections::VecDeque;
use std::ffi::{OsStr, c_void};
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicIsize, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use crate::json_escape;

pub const OS_PIPE_NAME: &str = r"\\.\pipe\rustwin-os";
pub const OS_PROTOCOL: &str = "rustwin-os/1";
pub const OSD_NOTIFY_EVENT_NAME: &str = "Local\\RustWinOsdEvent";

const PIPE_ACCESS_DUPLEX: u32 = 0x0000_0003;
const FILE_FLAG_FIRST_PIPE_INSTANCE: u32 = 0x0008_0000;
const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
const PIPE_TYPE_BYTE: u32 = 0x0000_0000;
const PIPE_READMODE_BYTE: u32 = 0x0000_0000;
const PIPE_WAIT: u32 = 0x0000_0000;
const PIPE_REJECT_REMOTE_CLIENTS: u32 = 0x0000_0008;
const MAX_PIPE_INSTANCES: u32 = 16;
const MAX_IPC_WORKERS: usize = 16;
const IPC_IO_TIMEOUT_MS: u32 = 3000;
const IPC_CLIENT_MIN_TIMEOUT_MS: u32 = 25;
const IPC_CLIENT_MAX_TIMEOUT_MS: u32 = 30_000;
const IPC_CLIENT_MAX_WRITE_TIMEOUT_MS: u32 = 10_000;
const IPC_CLIENT_MAX_CONNECT_TIMEOUT_MS: u32 = 3_000;
const PIPE_DRAIN_TIMEOUT_MS: u32 = 50;
const INVALID_HANDLE_VALUE: isize = -1;
const ERROR_PIPE_BUSY: u32 = 231;
const ERROR_PIPE_CONNECTED: u32 = 535;
const ERROR_IO_PENDING: u32 = 997;
const WAIT_OBJECT_0: u32 = 0;
const PIPE_CLIENT_RW_ACCESS: u32 = 0x0010_0003; // FILE_READ_DATA | FILE_WRITE_DATA | SYNCHRONIZE
const OPEN_EXISTING: u32 = 3;
pub const MAX_IPC_MSG_BYTES: usize = 16 * 1024;
const MAX_OSD_QUEUE: usize = 32;
const TOKEN_QUERY: u32 = 0x0008;
const TOKEN_USER_CLASS: u32 = 1;
const SDDL_REVISION_1: u32 = 1;

#[repr(C)]
pub struct SecurityAttributes {
    pub n_length: u32,
    pub lp_security_descriptor: *mut c_void,
    pub b_inherit_handle: i32,
}

#[repr(C)]
struct Overlapped {
    internal: usize,
    internal_high: usize,
    offset: u32,
    offset_high: u32,
    h_event: isize,
}

/// Verified caller identity obtained from `GetNamedPipeClientProcessId` on the server handle.
#[derive(Debug, Clone, Copy, Default)]
pub struct IpcCaller {
    pub pid: u32,
    pub elevated: bool,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentProcess() -> isize;
    fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    fn CreateNamedPipeW(
        lpName: *const u16,
        dwOpenMode: u32,
        dwPipeMode: u32,
        nMaxInstances: u32,
        nOutBufferSize: u32,
        nInBufferSize: u32,
        nDefaultTimeOut: u32,
        lpSecurityAttributes: *const std::ffi::c_void,
    ) -> isize;
    fn ConnectNamedPipe(hNamedPipe: isize, lpOverlapped: *mut std::ffi::c_void) -> i32;
    fn DisconnectNamedPipe(hNamedPipe: isize) -> i32;
    fn WaitNamedPipeW(lpNamedPipeName: *const u16, nTimeOut: u32) -> i32;
    fn CreateFileW(
        lpFileName: *const u16,
        dwDesiredAccess: u32,
        dwShareMode: u32,
        lpSecurityAttributes: *const std::ffi::c_void,
        dwCreationDisposition: u32,
        dwFlagsAndAttributes: u32,
        hTemplateFile: isize,
    ) -> isize;
    fn ReadFile(
        hFile: isize,
        lpBuffer: *mut u8,
        nNumberOfBytesToRead: u32,
        lpNumberOfBytesRead: *mut u32,
        lpOverlapped: *mut std::ffi::c_void,
    ) -> i32;
    fn WriteFile(
        hFile: isize,
        lpBuffer: *const u8,
        nNumberOfBytesToWrite: u32,
        lpNumberOfBytesWritten: *mut u32,
        lpOverlapped: *mut std::ffi::c_void,
    ) -> i32;
    fn CloseHandle(hObject: isize) -> i32;
    fn GetLastError() -> u32;
    fn CreateEventW(
        lpEventAttributes: *const c_void,
        bManualReset: i32,
        bInitialState: i32,
        lpName: *const u16,
    ) -> isize;
    fn SetEvent(hEvent: isize) -> i32;
    fn WaitForSingleObject(hHandle: isize, dwMilliseconds: u32) -> u32;
    fn GetOverlappedResult(
        hFile: isize,
        lpOverlapped: *mut Overlapped,
        lpNumberOfBytesTransferred: *mut u32,
        bWait: i32,
    ) -> i32;
    fn CancelIoEx(hFile: isize, lpOverlapped: *mut Overlapped) -> i32;
    fn GetNamedPipeClientProcessId(pipe: isize, client_process_id: *mut u32) -> i32;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn OpenProcessToken(
        process_handle: isize,
        desired_access: u32,
        token_handle: *mut isize,
    ) -> i32;
    fn GetTokenInformation(
        token_handle: isize,
        token_information_class: u32,
        token_information: *mut c_void,
        token_information_length: u32,
        return_length: *mut u32,
    ) -> i32;
    fn ConvertSidToStringSidW(sid: *const c_void, string_sid: *mut *mut u16) -> i32;
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        string_security_descriptor: *const u16,
        string_sd_revision: u32,
        security_descriptor: *mut *mut c_void,
        security_descriptor_size: *mut u32,
    ) -> i32;
}

pub struct OwnedSecurityDescriptor(*mut c_void);
impl OwnedSecurityDescriptor {
    pub fn as_security_attributes(&self) -> SecurityAttributes {
        SecurityAttributes {
            n_length: size_of::<SecurityAttributes>() as u32,
            lp_security_descriptor: self.0,
            b_inherit_handle: 0,
        }
    }
}
impl Drop for OwnedSecurityDescriptor {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: Allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW (`LocalAlloc`).
            unsafe {
                let _ = LocalFree(self.0);
            }
            self.0 = null_mut();
        }
    }
}

fn sddl_to_sd(sddl: &str) -> Option<OwnedSecurityDescriptor> {
    let w = to_wide_nul(sddl);
    let mut sd: *mut c_void = null_mut();
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            w.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            null_mut(),
        )
    };
    if ok != 0 && !sd.is_null() {
        Some(OwnedSecurityDescriptor(sd))
    } else {
        None
    }
}

/// Builds a cross-IL named-object SD allowing same-user Medium-IL + High-IL (Admins) + SYSTEM
/// to synchronize on shared mutexes (`Local\RustWinVDeskLock`, `Local\RustWinNotificationsLock`)
/// without `ERROR_ACCESS_DENIED (5)` when `rustwind` runs elevated.
pub fn build_cross_il_user_mutex_sd() -> Option<OwnedSecurityDescriptor> {
    let sid = current_user_sid_string()?;
    let sddl = format!("D:P(A;;GA;;;{sid})(A;;GA;;;BA)(A;;GA;;;SY)S:(ML;;NW;;;ME)");
    sddl_to_sd(&sddl)
}

/// Builds a High-IL Admin/SYSTEM-only SD for privileged daemon single-instance locks so unprivileged
/// Medium-IL processes cannot squat the mutex name to DoS the elevated Core Supervisor.
pub fn build_elevated_only_mutex_sd() -> Option<OwnedSecurityDescriptor> {
    sddl_to_sd("D:P(A;;GA;;;BA)(A;;GA;;;SY)S:(ML;;NW;;;HI)")
}

fn current_user_sid_string() -> Option<String> {
    unsafe {
        let mut tok: isize = 0;
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) == 0 || tok == 0 {
            return None;
        }
        let mut needed = 0u32;
        let _ = GetTokenInformation(tok, TOKEN_USER_CLASS, null_mut(), 0, &mut needed);
        if needed == 0 || needed > 4096 {
            let _ = CloseHandle(tok);
            return None;
        }
        let mut buf = vec![0u64; (needed as usize).div_ceil(8)];
        let ok = GetTokenInformation(
            tok,
            TOKEN_USER_CLASS,
            buf.as_mut_ptr().cast(),
            (buf.len() * 8) as u32,
            &mut needed,
        );
        let _ = CloseHandle(tok);
        if ok == 0 {
            return None;
        }
        // TOKEN_USER starts with `SID_AND_ATTRIBUTES { Sid: PSID, Attributes: u32 }`.
        let psid = *(buf.as_ptr().cast::<*const c_void>());
        if psid.is_null() {
            return None;
        }
        let mut wide_sid: *mut u16 = null_mut();
        if ConvertSidToStringSidW(psid, &mut wide_sid) == 0 || wide_sid.is_null() {
            return None;
        }
        let mut len = 0usize;
        while len < 256 && *wide_sid.add(len) != 0 {
            len += 1;
        }
        let s = String::from_utf16_lossy(std::slice::from_raw_parts(wide_sid, len));
        let _ = LocalFree(wide_sid.cast());
        (!s.is_empty()).then_some(s)
    }
}

/// Builds an explicit per-user Medium-Integrity pipe Security Descriptor so Medium-Integrity
/// same-user clients (`rustwin`, `rustwin-bar`, `rustwin-palette`, HUD) connect cleanly even when
/// `rustwind` runs elevated (High Integrity), while blocking Low-Integrity sandboxes and other users.
fn build_pipe_security_descriptor() -> Option<OwnedSecurityDescriptor> {
    let sid = current_user_sid_string()?;
    // When rustwind runs elevated, grant the same-user Medium-IL clients strictly R/W/Sync
    // (`0x0012019B`, NO `FILE_CREATE_PIPE_INSTANCE`, NO `WRITE_DAC`, NO `WRITE_OWNER`), while
    // Administrators (`BA`) and SYSTEM (`SY`) keep `GA` for multi-instance pipe server creation.
    let user_rights = if crate::nt_basis::is_process_elevated() {
        "0x0012019B"
    } else {
        "GA"
    };
    let sddl = format!("D:P(A;;{user_rights};;;{sid})(A;;GA;;;BA)(A;;GA;;;SY)S:(ML;;NW;;;ME)");
    sddl_to_sd(&sddl)
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

static OSD_NOTIFY_EVENT_HANDLE: AtomicIsize = AtomicIsize::new(0);

/// Signals the cross-process auto-reset Win32 named event (`Local\RustWinOsdEvent`) so
/// `rustwin-bar`'s background OSD listener wakes immediately (`< 1 ms`) without idle polling.
///
/// Uses a cross-IL same-user security descriptor so Medium-IL `rustwin-bar` and High-IL
/// `rustwind` synchronize cleanly without `ERROR_ACCESS_DENIED`, and caches the event handle
/// lock-free after first creation.
pub fn signal_osd_event() {
    let mut h = OSD_NOTIFY_EVENT_HANDLE.load(Ordering::Acquire);
    if h == 0 {
        let name_w = to_wide_nul(OSD_NOTIFY_EVENT_NAME);
        let sd = build_cross_il_user_mutex_sd();
        let sa = sd
            .as_ref()
            .map(OwnedSecurityDescriptor::as_security_attributes);
        let sa_ptr = sa
            .as_ref()
            .map_or(null::<c_void>(), |s| (s as *const SecurityAttributes).cast());
        // SAFETY: Auto-reset named event (`bManualReset = 0`, `bInitialState = 0`), valid UTF-16
        // NUL-terminated name and optional lifetime-valid `SecurityAttributes`.
        let created = unsafe { CreateEventW(sa_ptr, 0, 0, name_w.as_ptr()) };
        if created == 0 || created == INVALID_HANDLE_VALUE {
            return;
        }
        match OSD_NOTIFY_EVENT_HANDLE.compare_exchange(
            0,
            created,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => h = created,
            Err(existing) => {
                // Another thread won the initialization race; close duplicate handle and use existing.
                unsafe {
                    let _ = CloseHandle(created);
                }
                h = existing;
            }
        }
    }
    if h != 0 && h != INVALID_HANDLE_VALUE {
        // SAFETY: Valid cached process-lifetime Win32 event handle.
        unsafe {
            let _ = SetEvent(h);
        }
    }
}

/// Queued OSD event (replaces single-slot `osd-trigger.tsv` overwrite races!).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OsdEvent {
    pub title: String,
    pub value: String,
    pub pct: u32,
    pub tone: String,
}

/// Thread-safe FIFO OSD queue held in memory by `rustwind` and drained by `rustwin-bar`.
#[derive(Default)]
pub struct OsdRingQueue {
    events: Mutex<VecDeque<OsdEvent>>,
}

impl OsdRingQueue {
    pub fn push(&self, ev: OsdEvent) {
        if let Ok(mut q) = self.events.lock() {
            if q.len() >= MAX_OSD_QUEUE {
                q.pop_front();
            }
            q.push_back(ev);
        }
        signal_osd_event();
    }

    pub fn drain_all(&self) -> Vec<OsdEvent> {
        if let Ok(mut q) = self.events.lock() {
            q.drain(..).collect()
        } else {
            Vec::new()
        }
    }

    pub fn format_drain_json(&self) -> String {
        let items: Vec<String> = self
            .drain_all()
            .into_iter()
            .map(|e| {
                format!(
                    "{{\"title\":\"{}\",\"value\":\"{}\",\"pct\":{},\"tone\":\"{}\"}}",
                    json_escape(&e.title),
                    json_escape(&e.value),
                    e.pct.min(100),
                    json_escape(&e.tone)
                )
            })
            .collect();
        format!("{{\"ok\":true,\"events\":[{}]}}", items.join(","))
    }
}

fn skip_ws(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

/// Parses a JSON string literal starting at `bytes[i] == b'"'`, returning `(decoded, next_idx)`.
fn parse_json_string(s: &str, start: usize) -> Option<(String, usize)> {
    let bytes = s.as_bytes();
    if bytes.get(start) != Some(&b'"') {
        return None;
    }
    let mut out = String::new();
    let mut i = start + 1;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' {
            return Some((out, i + 1));
        }
        if b == b'\\' {
            i += 1;
            let esc = *bytes.get(i)?;
            match esc {
                b'"' => {
                    out.push('"');
                    i += 1;
                }
                b'\\' => {
                    out.push('\\');
                    i += 1;
                }
                b'/' => {
                    out.push('/');
                    i += 1;
                }
                b'n' => {
                    out.push('\n');
                    i += 1;
                }
                b'r' => {
                    out.push('\r');
                    i += 1;
                }
                b't' => {
                    out.push('\t');
                    i += 1;
                }
                b'b' => {
                    out.push('\u{0008}');
                    i += 1;
                }
                b'f' => {
                    out.push('\u{000C}');
                    i += 1;
                }
                b'u' => {
                    let hex = s.get(i + 1..i + 5)?;
                    if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return None;
                    }
                    let u1 = u16::from_str_radix(hex, 16).ok()?;
                    i += 5;
                    if (0xD800..=0xDBFF).contains(&u1)
                        && bytes.get(i) == Some(&b'\\')
                        && bytes.get(i + 1) == Some(&b'u')
                        && let Some(hex2) = s.get(i + 2..i + 6)
                        && hex2.bytes().all(|b| b.is_ascii_hexdigit())
                        && let Ok(u2) = u16::from_str_radix(hex2, 16)
                        && (0xDC00..=0xDFFF).contains(&u2)
                    {
                        let cp = 0x10000 + (((u1 as u32 - 0xD800) << 10) | (u2 as u32 - 0xDC00));
                        if let Some(c) = char::from_u32(cp) {
                            out.push(c);
                        }
                        i += 6;
                    } else if let Some(c) = char::from_u32(u1 as u32) {
                        out.push(c);
                    } else {
                        out.push('\u{FFFD}');
                    }
                }
                _ => {
                    let ch = s.get(i..)?.chars().next()?;
                    out.push(ch);
                    i += ch.len_utf8();
                }
            }
        } else {
            let ch = s.get(i..)?.chars().next()?;
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    None
}

fn is_json_delim(b: Option<&u8>) -> bool {
    matches!(b, None | Some(b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n'))
}

fn skip_json_string_raw(bytes: &[u8], start: usize) -> Option<usize> {
    if bytes.get(start) != Some(&b'"') {
        return None;
    }
    let mut i = start + 1;
    let mut esc = false;
    while i < bytes.len() {
        let b = bytes[i];
        i += 1;
        if esc {
            esc = false;
        } else if b == b'\\' {
            esc = true;
        } else if b == b'"' {
            return Some(i);
        }
    }
    None
}

/// Structurally locates the byte offset of the value for top-level `"key"` in JSON, tracking `{}`/`[]`
/// nesting depth, key-vs-value position, and string literals so nested objects or string values can
/// never spoof a top-level key.
fn find_json_value_start(json: &str, key: &str) -> Option<usize> {
    let bytes = json.as_bytes();
    let mut i = skip_ws(bytes, 0);
    if bytes.get(i) != Some(&b'{') {
        return None;
    }
    let mut obj_depth = 0usize;
    let mut arr_depth = 0usize;
    let mut expect_top_key = false;
    while i < bytes.len() {
        match bytes[i] {
            b' ' | b'\t' | b'\r' | b'\n' => i += 1,
            b'{' => {
                obj_depth += 1;
                if obj_depth == 1 && arr_depth == 0 {
                    expect_top_key = true;
                }
                i += 1;
            }
            b'}' => {
                if obj_depth == 1 && arr_depth == 0 {
                    return None;
                }
                obj_depth = obj_depth.saturating_sub(1);
                i += 1;
            }
            b'[' => {
                arr_depth += 1;
                i += 1;
            }
            b']' => {
                arr_depth = arr_depth.saturating_sub(1);
                i += 1;
            }
            b',' => {
                if obj_depth == 1 && arr_depth == 0 {
                    expect_top_key = true;
                }
                i += 1;
            }
            b'"' => {
                if obj_depth == 1 && arr_depth == 0 && expect_top_key {
                    expect_top_key = false;
                    let (decoded, after_str) = parse_json_string(json, i)?;
                    let after_ws = skip_ws(bytes, after_str);
                    if bytes.get(after_ws) == Some(&b':') {
                        let vstart = skip_ws(bytes, after_ws + 1);
                        if decoded == key {
                            return Some(vstart);
                        }
                        i = vstart;
                        continue;
                    }
                    i = after_str;
                } else {
                    i = skip_json_string_raw(bytes, i)?;
                }
            }
            _ => i += 1,
        }
    }
    None
}

/// Structurally extracts a string value from JSON (safe against whitespace, escapes, `\uXXXX`, and string-value spoofing).
pub fn ipc_get_str(json: &str, key: &str) -> Option<String> {
    let vstart = find_json_value_start(json, key)?;
    parse_json_string(json, vstart).map(|(v, _)| v)
}

/// Returns `true` if top-level `"key"` is structurally present in `json` (ignoring nested objects
/// and quoted string contents). Useful to distinguish absent optional keys from malformed values.
pub fn ipc_has_key(json: &str, key: &str) -> bool {
    find_json_value_start(json, key).is_some()
}

/// Structurally extracts an optional boolean field from JSON:
/// - `Ok(None)` when `"key"` is absent at top level
/// - `Ok(Some(b))` when `"key"` is a valid JSON `true`/`false` literal
/// - `Err("malformed_boolean")` when `"key"` is present with any non-boolean token
pub fn ipc_get_optional_bool(json: &str, key: &str) -> Result<Option<bool>, &'static str> {
    if !ipc_has_key(json, key) {
        return Ok(None);
    }
    ipc_get_bool(json, key)
        .map(Some)
        .ok_or("malformed_boolean")
}

/// Structurally extracts a boolean field from JSON (requires valid JSON delimiter after literal).
pub fn ipc_get_bool(json: &str, key: &str) -> Option<bool> {
    let vstart = find_json_value_start(json, key)?;
    let rest = json.get(vstart..)?;
    if rest.starts_with("true") && is_json_delim(rest.as_bytes().get(4)) {
        Some(true)
    } else if rest.starts_with("false") && is_json_delim(rest.as_bytes().get(5)) {
        Some(false)
    } else {
        None
    }
}

/// Extracts an unsigned 32-bit integer field from JSON.
pub fn ipc_get_u32(json: &str, key: &str) -> Option<u32> {
    ipc_get_u64(json, key).and_then(|v| u32::try_from(v).ok())
}

/// Structurally extracts an unsigned 64-bit integer field from JSON (requires exact integer token).
pub fn ipc_get_u64(json: &str, key: &str) -> Option<u64> {
    let vstart = find_json_value_start(json, key)?;
    let rest = json.get(vstart..)?;
    let len = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
    if len == 0 || !is_json_delim(rest.as_bytes().get(len)) {
        return None;
    }
    rest.get(..len)?.parse::<u64>().ok()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReadLineError {
    InvalidUtf8,
    TooLarge,
    ClosedOrTimeout,
}

fn decode_ipc_frame(raw: &[u8], saw_newline: bool) -> Result<String, ReadLineError> {
    if raw.is_empty() {
        return Err(ReadLineError::ClosedOrTimeout);
    }
    if raw.len() >= MAX_IPC_MSG_BYTES && !saw_newline {
        return Err(ReadLineError::TooLarge);
    }
    let text = std::str::from_utf8(raw).map_err(|_| ReadLineError::InvalidUtf8)?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(ReadLineError::ClosedOrTimeout);
    }
    Ok(trimmed.to_string())
}

fn read_pipe_line_overlapped_checked(handle: isize, timeout_ms: u32) -> Result<String, ReadLineError> {
    let ev = unsafe { CreateEventW(null(), 1, 0, null()) };
    if ev == 0 {
        return Err(ReadLineError::ClosedOrTimeout);
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(timeout_ms as u64);
    let mut out = Vec::with_capacity(512);
    let mut buf = [0u8; 1024];
    let mut saw_newline = false;
    while out.len() < MAX_IPC_MSG_BYTES {
        let Some(rem) = deadline.checked_duration_since(std::time::Instant::now()) else {
            break;
        };
        let mut ov = Overlapped {
            internal: 0,
            internal_high: 0,
            offset: 0,
            offset_high: 0,
            h_event: ev,
        };
        let mut n = 0u32;
        let ok = unsafe {
            ReadFile(
                handle,
                buf.as_mut_ptr(),
                buf.len().min(MAX_IPC_MSG_BYTES - out.len()) as u32,
                &mut n,
                (&raw mut ov).cast(),
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            if err != ERROR_IO_PENDING {
                break;
            }
            let wait_ms = rem.as_millis().min(u32::MAX as u128) as u32;
            let wr = unsafe { WaitForSingleObject(ev, wait_ms) };
            if wr != WAIT_OBJECT_0 {
                unsafe {
                    let _ = CancelIoEx(handle, &raw mut ov);
                    let mut dummy = 0u32;
                    let _ = GetOverlappedResult(handle, &raw mut ov, &mut dummy, 1);
                }
                break;
            }
            let gor = unsafe { GetOverlappedResult(handle, &raw mut ov, &mut n, 0) };
            if gor == 0 || n == 0 {
                break;
            }
        } else if n == 0 {
            break;
        }
        let slice = &buf[..n as usize];
        if let Some(nl) = slice.iter().position(|&b| b == b'\n') {
            out.extend_from_slice(&slice[..nl]);
            saw_newline = true;
            break;
        }
        out.extend_from_slice(slice);
    }
    unsafe {
        let _ = CloseHandle(ev);
    }
    decode_ipc_frame(&out, saw_newline)
}

/// Bounded post-write completion drain before `DisconnectNamedPipe`: waits briefly (up to
/// `timeout_ms`) for the client to finish reading the response and close its pipe handle
/// (`ERROR_BROKEN_PIPE` / EOF), cancelling overlapped I/O cleanly if a client stalls.
fn drain_pipe_before_disconnect(handle: isize, timeout_ms: u32) {
    let ev = unsafe { CreateEventW(null(), 1, 0, null()) };
    if ev == 0 {
        return;
    }
    let mut byte = [0u8; 1];
    let mut n = 0u32;
    let mut ov = Overlapped {
        internal: 0,
        internal_high: 0,
        offset: 0,
        offset_high: 0,
        h_event: ev,
    };
    let ok = unsafe { ReadFile(handle, byte.as_mut_ptr(), 1, &mut n, (&raw mut ov).cast()) };
    if ok == 0 && unsafe { GetLastError() } == ERROR_IO_PENDING {
        let wr = unsafe { WaitForSingleObject(ev, timeout_ms) };
        if wr != WAIT_OBJECT_0 {
            unsafe {
                let _ = CancelIoEx(handle, &raw mut ov);
                let mut dummy = 0u32;
                let _ = GetOverlappedResult(handle, &raw mut ov, &mut dummy, 1);
            }
        } else {
            let mut dummy = 0u32;
            unsafe {
                let _ = GetOverlappedResult(handle, &raw mut ov, &mut dummy, 0);
            }
        }
    }
    unsafe {
        let _ = CloseHandle(ev);
    }
}

fn write_pipe_line_overlapped(handle: isize, msg: &str, timeout_ms: u32) -> bool {
    let ev = unsafe { CreateEventW(null(), 1, 0, null()) };
    if ev == 0 {
        return false;
    }
    let payload = if msg.ends_with('\n') {
        msg.as_bytes().to_vec()
    } else {
        let mut v = Vec::with_capacity(msg.len() + 1);
        v.extend_from_slice(msg.as_bytes());
        v.push(b'\n');
        v
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(timeout_ms as u64);
    let mut written_total = 0usize;
    let mut success = true;
    while written_total < payload.len() {
        let Some(rem) = deadline.checked_duration_since(std::time::Instant::now()) else {
            success = false;
            break;
        };
        let mut ov = Overlapped {
            internal: 0,
            internal_high: 0,
            offset: 0,
            offset_high: 0,
            h_event: ev,
        };
        let mut n = 0u32;
        let ok = unsafe {
            WriteFile(
                handle,
                payload[written_total..].as_ptr(),
                (payload.len() - written_total) as u32,
                &mut n,
                (&raw mut ov).cast(),
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            if err != ERROR_IO_PENDING {
                success = false;
                break;
            }
            let wait_ms = rem.as_millis().min(u32::MAX as u128) as u32;
            let wr = unsafe { WaitForSingleObject(ev, wait_ms) };
            if wr != WAIT_OBJECT_0 {
                unsafe {
                    let _ = CancelIoEx(handle, &raw mut ov);
                    let mut dummy = 0u32;
                    let _ = GetOverlappedResult(handle, &raw mut ov, &mut dummy, 1);
                }
                success = false;
                break;
            }
            let gor = unsafe { GetOverlappedResult(handle, &raw mut ov, &mut n, 0) };
            if gor == 0 || n == 0 {
                success = false;
                break;
            }
        } else if n == 0 {
            success = false;
            break;
        }
        written_total += n as usize;
    }
    unsafe {
        let _ = CloseHandle(ev);
    }
    success
}

fn connect_pipe_overlapped(handle: isize) -> bool {
    let ev = unsafe { CreateEventW(null(), 1, 0, null()) };
    if ev == 0 {
        return false;
    }
    let mut ov = Overlapped {
        internal: 0,
        internal_high: 0,
        offset: 0,
        offset_high: 0,
        h_event: ev,
    };
    let ok = unsafe { ConnectNamedPipe(handle, (&raw mut ov).cast()) };
    let connected = if ok != 0 {
        true
    } else {
        let err = unsafe { GetLastError() };
        if err == ERROR_PIPE_CONNECTED {
            true
        } else if err == ERROR_IO_PENDING {
            let mut transferred = 0u32;
            unsafe { GetOverlappedResult(handle, &raw mut ov, &mut transferred, 1) != 0 }
        } else {
            false
        }
    };
    unsafe {
        let _ = CloseHandle(ev);
    }
    connected
}

fn query_pipe_caller(handle: isize) -> IpcCaller {
    let mut pid = 0u32;
    let ok = unsafe { GetNamedPipeClientProcessId(handle, &mut pid) };
    if ok == 0 || pid == 0 {
        return IpcCaller::default();
    }
    IpcCaller {
        pid,
        elevated: crate::nt_basis::is_pid_elevated(pid),
    }
}

/// Spawns the background local-only Win32 Named Pipe server loop on `\\.\pipe\rustwin-os`.
/// `handler` receives each JSON line request and returns a JSON line response.
struct WorkerSlot(Arc<AtomicUsize>);
impl Drop for WorkerSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Spawns the local-only named-pipe control bus server (`\\.\pipe\rustwin-os`).
/// Bounded to `MAX_PIPE_INSTANCES` (16) instances and `MAX_IPC_WORKERS` (16) concurrent workers.
pub fn spawn_ipc_server<F>(handler: F)
where
    F: Fn(&str) -> String + Send + Sync + 'static,
{
    spawn_ipc_server_with_caller(move |req, _caller| handler(req));
}

/// Hardened named-pipe control bus server (`FILE_FLAG_FIRST_PIPE_INSTANCE` anti-squatting,
/// fail-closed elevated SDDL, overlapped 3s I/O timeout anti-deadlock, and verified `IpcCaller`).
pub fn spawn_ipc_server_with_caller<F>(handler: F)
where
    F: Fn(&str, IpcCaller) -> String + Send + Sync + 'static,
{
    let handler = Arc::new(handler);
    let active_workers = Arc::new(AtomicUsize::new(0));
    let _ = thread::Builder::new()
        .name("rustwind-ipc-pipe".into())
        .spawn(move || {
            let pipe_w = to_wide_nul(OS_PIPE_NAME);
            let elevated = crate::nt_basis::is_process_elevated();
            let pipe_sd = build_pipe_security_descriptor();
            // Fail-closed: NEVER create a NULL-DACL pipe when running elevated!
            if elevated && pipe_sd.is_none() {
                return;
            }
            let mut need_first_instance = true;
            loop {
                let sa = pipe_sd.as_ref().map(OwnedSecurityDescriptor::as_security_attributes);
                let sa_ptr = sa
                    .as_ref()
                    .map_or(null::<c_void>(), |s| (s as *const SecurityAttributes).cast());
                let open_mode = PIPE_ACCESS_DUPLEX
                    | FILE_FLAG_OVERLAPPED
                    | if need_first_instance {
                        FILE_FLAG_FIRST_PIPE_INSTANCE
                    } else {
                        0
                    };
                let h = unsafe {
                    CreateNamedPipeW(
                        pipe_w.as_ptr(),
                        open_mode,
                        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                        MAX_PIPE_INSTANCES,
                        MAX_IPC_MSG_BYTES as u32,
                        MAX_IPC_MSG_BYTES as u32,
                        500,
                        sa_ptr,
                    )
                };
                if h == INVALID_HANDLE_VALUE || h == 0 {
                    // If first-instance squatting or transient collision occurs, back off and retry
                    thread::sleep(std::time::Duration::from_millis(250));
                    continue;
                }
                need_first_instance = false;
                if !connect_pipe_overlapped(h) {
                    unsafe {
                        let _ = CloseHandle(h);
                    }
                    continue;
                }
                // Enforce strict bounded concurrency so stalled clients cannot exhaust threads/handles
                let prev = active_workers.fetch_add(1, Ordering::AcqRel);
                if prev >= MAX_IPC_WORKERS {
                    active_workers.fetch_sub(1, Ordering::AcqRel);
                    let _ = write_pipe_line_overlapped(
                        h,
                        "{\"ok\":false,\"error\":\"ipc busy\"}",
                        100,
                    );
                    drain_pipe_before_disconnect(h, PIPE_DRAIN_TIMEOUT_MS);
                    unsafe {
                        let _ = DisconnectNamedPipe(h);
                        let _ = CloseHandle(h);
                    }
                    continue;
                }
                let caller = query_pipe_caller(h);
                let slot = WorkerSlot(Arc::clone(&active_workers));
                let cb = Arc::clone(&handler);
                if thread::Builder::new()
                    .name("rustwind-ipc-req".into())
                    .spawn(move || {
                        let _slot = slot;
                        let wrote = match read_pipe_line_overlapped_checked(h, IPC_IO_TIMEOUT_MS) {
                            Ok(req) => {
                                let resp = cb(&req, caller);
                                write_pipe_line_overlapped(h, &resp, IPC_IO_TIMEOUT_MS)
                            }
                            Err(ReadLineError::InvalidUtf8) => write_pipe_line_overlapped(
                                h,
                                "{\"ok\":false,\"error\":\"invalid_utf8\"}",
                                250,
                            ),
                            Err(ReadLineError::TooLarge) => write_pipe_line_overlapped(
                                h,
                                "{\"ok\":false,\"error\":\"frame_too_large\"}",
                                250,
                            ),
                            Err(ReadLineError::ClosedOrTimeout) => false,
                        };
                        if wrote {
                            drain_pipe_before_disconnect(h, PIPE_DRAIN_TIMEOUT_MS);
                        }
                        unsafe {
                            let _ = DisconnectNamedPipe(h);
                            let _ = CloseHandle(h);
                        }
                    })
                    .is_err()
                {
                    unsafe {
                        let _ = DisconnectNamedPipe(h);
                        let _ = CloseHandle(h);
                    }
                }
            }
        });
}

/// Distinguishes pipe-not-listening (safe to fall back to HTTP/local) from I/O error after write
/// (NEVER safe to retry a mutating request).
#[derive(Debug, Clone)]
pub enum PipeClientError {
    Offline(String),
    AfterWrite(String),
}

/// Typed IPC client error alias used by callers distinguishing `Offline` from `AfterWrite`.
pub type IpcSendError = PipeClientError;

impl std::fmt::Display for PipeClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Offline(s) | Self::AfterWrite(s) => f.write_str(s),
        }
    }
}

/// Fast non-intrusive check whether a local Win32 Named Pipe is listening (`< 1 ms`, zero ghost opens).
pub fn is_pipe_available(pipe_name: &str, wait_ms: u32) -> bool {
    const ERROR_SEM_TIMEOUT: u32 = 121;
    let pipe_w = to_wide_nul(pipe_name);
    // SAFETY: `pipe_w` is NUL-terminated UTF-16; `WaitNamedPipeW` does not open a pipe instance.
    unsafe {
        if WaitNamedPipeW(pipe_w.as_ptr(), wait_ms.max(5)) != 0 {
            return true;
        }
        GetLastError() == ERROR_SEM_TIMEOUT
    }
}

/// Clamps a caller-supplied client IPC timeout into `[25, 30_000]` ms so short UI polls
/// (e.g. `40 ms` / `150 ms`) are respected while longer Doctor repairs (e.g. `20_000 ms`)
/// complete without premature client timeout.
pub(crate) const fn clamp_ipc_client_timeout_ms(wait_ms: u32) -> u32 {
    if wait_ms < IPC_CLIENT_MIN_TIMEOUT_MS {
        IPC_CLIENT_MIN_TIMEOUT_MS
    } else if wait_ms > IPC_CLIENT_MAX_TIMEOUT_MS {
        IPC_CLIENT_MAX_TIMEOUT_MS
    } else {
        wait_ms
    }
}

/// Sends a single NDJSON request over an arbitrary local Win32 Named Pipe using overlapped I/O
/// with strict bounded timeouts (`< 1 ms` typical RTT; never hangs on a stalled server).
///
/// Connects via `CreateFileW` directly first; ONLY on `ERROR_PIPE_BUSY (231)` calls
/// `WaitNamedPipeW` within the caller's bounded `connect_wait_ms` budget and retries up to 2 times.
pub fn send_request_to_checked(
    pipe_name: &str,
    json_req: &str,
    connect_wait_ms: u32,
    io_timeout_ms: u32,
) -> Result<String, PipeClientError> {
    let pipe_w = to_wide_nul(pipe_name);
    let connect_ms = clamp_ipc_client_timeout_ms(connect_wait_ms);
    let io_ms = clamp_ipc_client_timeout_ms(io_timeout_ms);
    let write_ms = io_ms.min(IPC_CLIENT_MAX_WRITE_TIMEOUT_MS);
    let connect_deadline =
        std::time::Instant::now() + std::time::Duration::from_millis(u64::from(connect_ms));
    // SAFETY: Overlapped Win32 handle opened with `FILE_FLAG_OVERLAPPED` and closed before return.
    unsafe {
        let mut h = INVALID_HANDLE_VALUE;
        for attempt in 0..3u8 {
            h = CreateFileW(
                pipe_w.as_ptr(),
                PIPE_CLIENT_RW_ACCESS,
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED,
                0,
            );
            if h != INVALID_HANDLE_VALUE && h != 0 {
                break;
            }
            let err = GetLastError();
            if err != ERROR_PIPE_BUSY || attempt == 2 {
                break;
            }
            let Some(rem) = connect_deadline.checked_duration_since(std::time::Instant::now())
            else {
                break;
            };
            let wait_slice = (rem.as_millis().min(u128::from(connect_ms)) as u32).max(1);
            let _ = WaitNamedPipeW(pipe_w.as_ptr(), wait_slice);
        }
        if h == INVALID_HANDLE_VALUE || h == 0 {
            return Err(PipeClientError::Offline(format!("IPC pipe offline: {pipe_name}")));
        }
        let ok_w = write_pipe_line_overlapped(h, json_req, write_ms);
        if !ok_w {
            let _ = CloseHandle(h);
            return Err(PipeClientError::AfterWrite(format!(
                "IPC write failed/timed out: {pipe_name}"
            )));
        }
        let resp = read_pipe_line_overlapped_checked(h, io_ms);
        let _ = CloseHandle(h);
        match resp {
            Ok(line) => Ok(line),
            Err(ReadLineError::InvalidUtf8) => Err(PipeClientError::AfterWrite(format!(
                "IPC response contained invalid UTF-8: {pipe_name}"
            ))),
            Err(ReadLineError::TooLarge) => Err(PipeClientError::AfterWrite(format!(
                "IPC response exceeded frame limit: {pipe_name}"
            ))),
            Err(ReadLineError::ClosedOrTimeout) => Err(PipeClientError::AfterWrite(format!(
                "IPC read timed out or empty: {pipe_name}"
            ))),
        }
    }
}

/// Sends a single NDJSON request over an arbitrary local Win32 Named Pipe (`< 1 ms` RTT).
/// Strictly respects the caller's `wait_ms` budget (clamped to `[25, 30_000]` ms) for
/// overlapped read I/O while bounding connect wait to at most `3_000 ms`.
pub fn send_request_to(pipe_name: &str, json_req: &str, wait_ms: u32) -> Result<String, String> {
    let clamped = clamp_ipc_client_timeout_ms(wait_ms);
    let connect_ms = clamped.min(IPC_CLIENT_MAX_CONNECT_TIMEOUT_MS);
    send_request_to_checked(pipe_name, json_req, connect_ms, clamped).map_err(|e| e.to_string())
}

/// Sends a single JSON request over `\\.\pipe\rustwin-os` returning a typed [`IpcSendError`]
/// (`Offline` vs `AfterWrite`), honoring `timeout_ms` up to `30_000 ms`.
pub fn send_request_checked(json_req: &str, timeout_ms: u32) -> Result<String, IpcSendError> {
    let io_ms = clamp_ipc_client_timeout_ms(timeout_ms);
    let connect_ms = io_ms.min(IPC_CLIENT_MAX_CONNECT_TIMEOUT_MS);
    send_request_to_checked(OS_PIPE_NAME, json_req, connect_ms, io_ms)
}

/// Sends a single JSON request over `\\.\pipe\rustwin-os` and returns the JSON response (<1 ms).
pub fn send_request(json_req: &str, wait_ms: u32) -> Result<String, String> {
    send_request_to(OS_PIPE_NAME, json_req, wait_ms)
}

/// Convenience helper: pushes an OSD notification to `rustwind`'s in-memory FIFO queue (no lost events!).
pub fn push_osd_via_ipc(title: &str, value: &str, pct: u32, tone: &str) -> bool {
    let req = format!(
        "{{\"cmd\":\"osd.push\",\"title\":\"{}\",\"value\":\"{}\",\"pct\":{},\"tone\":\"{}\"}}",
        json_escape(title),
        json_escape(value),
        pct.min(100),
        json_escape(tone)
    );
    send_request(&req, 80).is_ok_and(|r| r.contains("\"ok\":true"))
}

/// Convenience helper: switches virtual desktop directly inside `rustwind` (<4 ms, 0 child spawn).
pub fn switch_desktop_via_ipc(desk: u8) -> Result<String, String> {
    let req = format!("{{\"cmd\":\"desk.switch\",\"desk\":{desk}}}");
    send_request(&req, 150)
}

/// Finds the byte index of the matching closing `}` for a JSON object starting at `s[0] == '{'`,
/// safely ignoring braces inside quoted JSON string literals and escaped quotes.
fn find_json_object_end(s: &str) -> Option<usize> {
    let mut depth = 0usize;
    let mut in_str = false;
    let mut escape = false;
    for (idx, ch) in s.char_indices() {
        if in_str {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_str = false;
            }
        } else {
            match ch {
                '"' => in_str = true,
                '{' => depth += 1,
                '}' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return Some(idx);
                    }
                }
                _ => {}
            }
        }
    }
    None
}

/// Parses an `osd.drain` JSON response into typed `OsdEvent` records safely even when values
/// contain `}` or `\"`, honoring whitespace around `"events" : [...]` and stopping strictly at `]`.
pub fn parse_osd_drain_response(resp: &str) -> Option<Vec<OsdEvent>> {
    let mut out = Vec::new();
    let vstart = find_json_value_start(resp, "events")?;
    let bytes = resp.as_bytes();
    if bytes.get(vstart) != Some(&b'[') {
        return None;
    }
    let mut cursor = vstart + 1;
    while cursor < bytes.len() {
        cursor = skip_ws(bytes, cursor);
        match bytes.get(cursor) {
            Some(b']') => return Some(out),
            Some(b',') => cursor += 1,
            Some(b'{') => {
                let rest = resp.get(cursor..)?;
                let close_rel = find_json_object_end(rest)?;
                let obj = resp.get(cursor..=cursor + close_rel)?;
                let title = ipc_get_str(obj, "title").unwrap_or_default();
                let value = ipc_get_str(obj, "value").unwrap_or_default();
                let pct = ipc_get_u32(obj, "pct").unwrap_or(0).min(100);
                let tone = ipc_get_str(obj, "tone").unwrap_or_else(|| "cyan".into());
                if !title.is_empty() {
                    out.push(OsdEvent {
                        title,
                        value,
                        pct,
                        tone,
                    });
                }
                cursor += close_rel + 1;
            }
            _ => return None,
        }
    }
    None
}

/// Convenience helper: drains queued OSD events from `rustwind` into `rustwin-bar`.
pub fn drain_osd_via_ipc() -> Option<Vec<OsdEvent>> {
    let resp = send_request("{\"cmd\":\"osd.drain\"}", 40).ok()?;
    parse_osd_drain_response(&resp)
}

/// Signals `rustwind` to stop cleanly via named pipe (instant wakeup, <5 ms).
pub fn stop_daemon_via_ipc() -> bool {
    send_request("{\"cmd\":\"daemon.stop\"}", 120).is_ok_and(|r| r.contains("\"ok\":true"))
}

/// Signals `rustwin-bar` to exit via `rustwind` state (replaces dead `rustwin-bar.stop` channel!).
pub fn signal_bar_stop_via_ipc() -> bool {
    send_request("{\"cmd\":\"bar.stop\"}", 100).is_ok_and(|r| r.contains("\"ok\":true"))
}

/// Structurally extracts a top-level JSON array of strings (e.g. `"conflicts":["..."]`).
pub fn ipc_get_str_array(json: &str, key: &str) -> Option<Vec<String>> {
    let vstart = find_json_value_start(json, key)?;
    let bytes = json.as_bytes();
    if bytes.get(vstart) != Some(&b'[') {
        return None;
    }
    let mut out = Vec::new();
    let mut cursor = vstart + 1;
    while cursor < bytes.len() {
        cursor = skip_ws(bytes, cursor);
        match bytes.get(cursor) {
            Some(b']') => return Some(out),
            Some(b',') => cursor += 1,
            Some(b'"') => {
                let (val, next) = parse_json_string(json, cursor)?;
                out.push(val);
                cursor = next;
            }
            _ => return None,
        }
    }
    None
}

/// Live global hotkey status snapshot returned by `rustwind` over `"hotkey.status"` IPC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HotkeyStatusSummary {
    pub configured: String,
    pub effective: String,
    pub altgr_detected: bool,
    pub registered: usize,
    pub failed: usize,
    pub conflicts: Vec<String>,
}

/// Parses a `"hotkey.status"` JSON response from `rustwind`.
pub fn parse_hotkey_status_response(resp: &str) -> Option<HotkeyStatusSummary> {
    if ipc_get_bool(resp, "ok") != Some(true) {
        return None;
    }
    let configured = ipc_get_str(resp, "configured").unwrap_or_else(|| "auto".into());
    let effective = ipc_get_str(resp, "effective").unwrap_or_else(|| "safe".into());
    let altgr_detected = ipc_get_bool(resp, "altgr_detected").unwrap_or(false);
    let registered = ipc_get_u32(resp, "registered")? as usize;
    let failed = ipc_get_u32(resp, "failed").unwrap_or(0) as usize;
    let conflicts = ipc_get_str_array(resp, "conflicts").unwrap_or_default();
    Some(HotkeyStatusSummary {
        configured,
        effective,
        altgr_detected,
        registered,
        failed,
        conflicts,
    })
}

/// Queries live global hotkey status directly from the resident `rustwind` daemon over IPC.
pub fn query_hotkey_status_via_ipc() -> Option<HotkeyStatusSummary> {
    let resp = send_request("{\"cmd\":\"hotkey.status\"}", 150).ok()?;
    parse_hotkey_status_response(&resp)
}

/// Live Night Light status returned by `rustwind` over `"night.status"` / `"night.toggle"` IPC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NightLightIpcStatus {
    pub enabled: bool,
    pub strength: u32,
    pub kelvin: u32,
    pub hdr_active: bool,
}

/// Parses a `"night.status"` or `"night.toggle"` JSON response from `rustwind`.
pub fn parse_night_status_response(resp: &str) -> Result<NightLightIpcStatus, String> {
    if ipc_get_bool(resp, "ok") != Some(true) {
        let err = ipc_get_str(resp, "error").unwrap_or_else(|| "night light IPC failed".into());
        return Err(err);
    }
    let enabled = ipc_get_bool(resp, "enabled").unwrap_or(false);
    let strength = ipc_get_u32(resp, "strength").unwrap_or(45).min(100);
    let kelvin = ipc_get_u32(resp, "kelvin").unwrap_or_else(|| {
        if enabled {
            crate::paths::night_strength_to_kelvin(strength)
        } else {
            6500
        }
    });
    let hdr_active = ipc_get_bool(resp, "hdr_active").unwrap_or(false);
    Ok(NightLightIpcStatus {
        enabled,
        strength,
        kelvin,
        hdr_active,
    })
}

/// Queries Night Light status via `rustwind` IPC (`"night.status"`).
pub fn query_night_status_via_ipc() -> Result<NightLightIpcStatus, String> {
    let resp = send_request("{\"cmd\":\"night.status\"}", 250)?;
    parse_night_status_response(&resp)
}

/// Toggles Night Light cleanly via `rustwind` IPC (`"night.toggle"`).
pub fn toggle_night_via_ipc() -> Result<NightLightIpcStatus, String> {
    let resp = send_request("{\"cmd\":\"night.toggle\"}", 1500)?;
    parse_night_status_response(&resp)
}

/// Live Zero-Config VRAM Autopilot status returned by `rustwind` over `"autopilot.status"` / `"autopilot.set"`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutopilotIpcStatus {
    pub enabled: bool,
    pub yields_total: u64,
    pub last_game: String,
    pub active_runtimes: usize,
}

/// Parses an `"autopilot.status"` or `"autopilot.set"` JSON response from `rustwind`.
pub fn parse_autopilot_status_response(resp: &str) -> Result<AutopilotIpcStatus, String> {
    if ipc_get_bool(resp, "ok") != Some(true) {
        let err = ipc_get_str(resp, "error").unwrap_or_else(|| "autopilot IPC failed".into());
        return Err(err);
    }
    let enabled = ipc_get_bool(resp, "enabled").unwrap_or(false);
    let yields_total = ipc_get_u64(resp, "yields_total").unwrap_or(0);
    let last_game = ipc_get_str(resp, "last_game").unwrap_or_default();
    let active_runtimes = ipc_get_u64(resp, "active_runtimes").unwrap_or(0) as usize;
    Ok(AutopilotIpcStatus {
        enabled,
        yields_total,
        last_game,
        active_runtimes,
    })
}

/// Queries live Zero-Config VRAM Autopilot status via `rustwind` IPC (`"autopilot.status"`).
pub fn query_autopilot_status_via_ipc() -> Result<AutopilotIpcStatus, String> {
    let resp = send_request("{\"cmd\":\"autopilot.status\"}", 1500)?;
    parse_autopilot_status_response(&resp)
}

/// Toggles Zero-Config VRAM Autopilot in `rustwind` AND persists it to `rustwin-os.toml` (`"autopilot.set"`).
/// When called from an unprivileged Medium-IL client (Hub / CLI / MCP), also mirrors the new value
/// into the user's `%LOCALAPPDATA%\RustWin\data\rustwin-os.toml` so elevated `rustwind`'s per-user
/// allowlist overlay never reverts it on the next reload.
pub fn set_autopilot_via_ipc(enabled: bool) -> Result<AutopilotIpcStatus, String> {
    let req = format!("{{\"cmd\":\"autopilot.set\",\"enabled\":{enabled}}}");
    let resp = send_request(&req, 1500)?;
    let st = parse_autopilot_status_response(&resp)?;
    if crate::nt_basis::is_confirmed_unprivileged() {
        let _ = crate::policy::set_vram_autopilot_enabled(st.enabled);
    }
    Ok(st)
}

/// Queries live Declarative Drift & Persistence Guard JSON via `rustwind` IPC (`"drift.status"`).
pub fn query_drift_status_via_ipc() -> Result<String, String> {
    send_request("{\"cmd\":\"drift.status\"}", 1500)
}

/// Parses a `"drift.save_baseline"` JSON response from `rustwind`.
pub fn parse_drift_save_baseline_response(resp: &str) -> Result<(usize, String), String> {
    if ipc_get_bool(resp, "ok") != Some(true) {
        let err = ipc_get_str(resp, "error").unwrap_or_else(|| "drift.save_baseline IPC failed".into());
        return Err(err);
    }
    let saved = ipc_get_u64(resp, "saved_entries").unwrap_or(0) as usize;
    let path = ipc_get_str(resp, "path").unwrap_or_default();
    Ok((saved, path))
}

/// Atomically refreshes the persistence baseline in the resident `rustwind` daemon (`"drift.save_baseline"`).
pub fn save_drift_baseline_via_ipc() -> Result<(usize, String), String> {
    let resp = send_request("{\"cmd\":\"drift.save_baseline\"}", 1500)?;
    parse_drift_save_baseline_response(&resp)
}

/// Live Contextual Workspace Profile status returned by `rustwind` over `"profile.status"` / `"profile.apply"`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileIpcStatus {
    pub profile: String,
    pub os_mode: String,
    pub power_plan: String,
    pub dnd: bool,
    pub vram_autopilot: bool,
    pub protect_comm_media: bool,
    pub detail: String,
}

/// Parses a `"profile.status"` or `"profile.apply"` JSON response from `rustwind`.
pub fn parse_profile_status_response(resp: &str) -> Result<ProfileIpcStatus, String> {
    if ipc_get_bool(resp, "ok") != Some(true) {
        let err = ipc_get_str(resp, "error").unwrap_or_else(|| "profile IPC failed".into());
        return Err(err);
    }
    let profile = ipc_get_str(resp, "profile").unwrap_or_else(|| "workstation".into());
    let os_mode = ipc_get_str(resp, "os_mode").unwrap_or_else(|| "workstation".into());
    let power_plan = ipc_get_str(resp, "power_plan").unwrap_or_else(|| "balanced".into());
    let dnd = ipc_get_bool(resp, "dnd").unwrap_or(false);
    let vram_autopilot = ipc_get_bool(resp, "vram_autopilot").unwrap_or(false);
    let protect_comm_media = ipc_get_bool(resp, "protect_comm_media").unwrap_or(true);
    let detail = ipc_get_str(resp, "detail").unwrap_or_default();
    Ok(ProfileIpcStatus {
        profile,
        os_mode,
        power_plan,
        dnd,
        vram_autopilot,
        protect_comm_media,
        detail,
    })
}

/// Queries active Contextual Workspace Profile status via `rustwind` IPC (`"profile.status"`).
pub fn query_profile_status_via_ipc() -> Result<ProfileIpcStatus, String> {
    let resp = send_request("{\"cmd\":\"profile.status\"}", 1500)?;
    parse_profile_status_response(&resp)
}

/// Applies a Contextual Workspace Profile via `rustwind` IPC (`"profile.apply:<name>"`).
/// When called from an unprivileged Medium-IL client, mirrors `os_mode` and `vram_autopilot` into
/// the user's `%LOCALAPPDATA%\RustWin\data\rustwin-os.toml` so elevated `rustwind`'s per-user
/// allowlist overlay reflects the newly applied profile cleanly.
pub fn apply_profile_via_ipc(profile: &str) -> Result<ProfileIpcStatus, String> {
    let req = format!(
        "{{\"cmd\":\"profile.apply:{}\",\"profile\":\"{}\"}}",
        json_escape(profile),
        json_escape(profile),
    );
    let resp = send_request(&req, 3000)?;
    let st = parse_profile_status_response(&resp)?;
    if crate::nt_basis::is_confirmed_unprivileged() {
        let _ = crate::policy::set_os_mode(&st.os_mode);
        let _ = crate::policy::set_vram_autopilot_enabled(st.vram_autopilot);
    }
    Ok(st)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn osd_ring_queue_preserves_fifo_order_and_caps_size() {
        let q = OsdRingQueue::default();
        for i in 0..40u32 {
            q.push(OsdEvent {
                title: format!("T{i}"),
                value: format!("V{i}"),
                pct: i,
                tone: "cyan".into(),
            });
        }
        let drained = q.drain_all();
        assert_eq!(drained.len(), MAX_OSD_QUEUE);
        assert_eq!(drained[0].title, "T8");
        assert_eq!(drained[MAX_OSD_QUEUE - 1].title, "T39");
        assert!(q.drain_all().is_empty());
    }

    #[test]
    fn ipc_json_helpers_extract_fields_cleanly() {
        let msg = r#"{"cmd":"osd.push","title":"ЗВУК","value":"65%","pct":65,"big":5000000000,"tone":"amber"}"#;
        assert_eq!(ipc_get_str(msg, "cmd").as_deref(), Some("osd.push"));
        assert_eq!(ipc_get_str(msg, "title").as_deref(), Some("ЗВУК"));
        assert_eq!(ipc_get_u32(msg, "pct"), Some(65));
        assert_eq!(ipc_get_u64(msg, "big"), Some(5_000_000_000));
    }

    #[test]
    fn ipc_json_parser_resists_value_spoofing_spaces_and_unicode_escapes() {
        let msg = r#"{"msg" : "fake \"pct\":999 inside string", "nested":{"pct":111,"elevated":true,"pid":77}, "pct" : 42, "ok" : true, "bad_b" : true123, "bad_n" : 42abc, "bad_u" : "\u+041", "label" : "\u041F\u0440\u0438\u0432\u0435\u0442"}"#;
        assert_eq!(ipc_get_u32(msg, "pct"), Some(42));
        assert_eq!(ipc_get_bool(msg, "ok"), Some(true));
        // Nested object keys must NEVER leak to top level
        assert_eq!(ipc_get_bool(msg, "elevated"), None);
        assert_eq!(ipc_get_u32(msg, "pid"), None);
        // Malformed tokens / leading '+' in \uXXXX must fail closed
        assert_eq!(ipc_get_bool(msg, "bad_b"), None);
        assert_eq!(ipc_get_u64(msg, "bad_n"), None);
        assert_eq!(ipc_get_str(msg, "bad_u"), None);
        assert_eq!(ipc_get_str(msg, "label").as_deref(), Some("Привет"));
        // Trailing objects outside "events" array must not be captured
        let raw = r#"{"ok":true, "events" : [{"title":"A","value":"1","pct":50,"tone":"cyan"}], "extra":{"title":"SPOOF","value":"x","pct":1,"tone":"red"}}"#;
        let drained = parse_osd_drain_response(raw).expect("drain");
        assert_eq!(drained.len(), 1);
        assert_eq!(drained[0].title, "A");
    }

    #[test]
    fn pipe_sddl_security_descriptor_builds_for_current_user() {
        assert_eq!(size_of::<SecurityAttributes>(), 24);
        let sid = current_user_sid_string().expect("current user SID must resolve");
        assert!(sid.starts_with("S-1-5-"));
        let sd = build_pipe_security_descriptor().expect("SDDL pipe descriptor must build");
        assert!(!sd.0.is_null());
    }

    #[test]
    fn osd_drain_parser_handles_braces_and_escaped_quotes_inside_values() {
        let q = OsdRingQueue::default();
        q.push(OsdEvent {
            title: "JSON {test}".into(),
            value: r#"val "}" and \"ok\""#.into(),
            pct: 42,
            tone: "amber".into(),
        });
        q.push(OsdEvent {
            title: "SECOND".into(),
            value: "AFTER BRACE".into(),
            pct: 100,
            tone: "green".into(),
        });
        let raw = q.format_drain_json();
        let parsed = parse_osd_drain_response(&raw).expect("drain parse");
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].title, "JSON {test}");
        assert_eq!(parsed[0].value, r#"val "}" and \"ok\""#);
        assert_eq!(parsed[0].pct, 42);
        assert_eq!(parsed[1].title, "SECOND");
        assert_eq!(parsed[1].value, "AFTER BRACE");
    }

    #[test]
    fn ipc_frame_decoder_rejects_invalid_utf8_and_oversized_frames() {
        assert_eq!(
            decode_ipc_frame(b"{\"cmd\":\"os.hello\"}\r", true),
            Ok("{\"cmd\":\"os.hello\"}".to_string())
        );
        assert_eq!(
            decode_ipc_frame("{\"q\":\"привет\"}".as_bytes(), true),
            Ok("{\"q\":\"привет\"}".to_string())
        );
        assert_eq!(
            decode_ipc_frame(&[b'{', 0xFF, 0xFE, b'}'], true),
            Err(ReadLineError::InvalidUtf8)
        );
        assert_eq!(
            decode_ipc_frame(&[0xE2, 0x82], true),
            Err(ReadLineError::InvalidUtf8)
        );
        assert_eq!(
            decode_ipc_frame(&vec![b'a'; MAX_IPC_MSG_BYTES], false),
            Err(ReadLineError::TooLarge)
        );
        assert_eq!(decode_ipc_frame(b"", false), Err(ReadLineError::ClosedOrTimeout));
        assert_eq!(decode_ipc_frame(b"   \r", true), Err(ReadLineError::ClosedOrTimeout));
    }

    #[test]
    fn ipc_server_rejects_invalid_utf8_and_roundtrips_with_bounded_drain() {
        let pipe_name = format!(r"\\.\pipe\rustwin-ipc-test-{}", std::process::id());
        let pipe_w = to_wide_nul(&pipe_name);
        let pipe_name_srv = pipe_name.clone();
        let srv = thread::spawn(move || {
            let pw = to_wide_nul(&pipe_name_srv);
            for _ in 0..2 {
                let h = unsafe {
                    CreateNamedPipeW(
                        pw.as_ptr(),
                        PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                        4,
                        MAX_IPC_MSG_BYTES as u32,
                        MAX_IPC_MSG_BYTES as u32,
                        500,
                        null(),
                    )
                };
                if h == INVALID_HANDLE_VALUE || h == 0 {
                    return;
                }
                if connect_pipe_overlapped(h) {
                    let wrote = match read_pipe_line_overlapped_checked(h, 1500) {
                        Ok(req) => write_pipe_line_overlapped(
                            h,
                            &format!("{{\"ok\":true,\"echo\":\"{}\"}}", json_escape(&req)),
                            1500,
                        ),
                        Err(ReadLineError::InvalidUtf8) => write_pipe_line_overlapped(
                            h,
                            "{\"ok\":false,\"error\":\"invalid_utf8\"}",
                            500,
                        ),
                        Err(_) => false,
                    };
                    if wrote {
                        drain_pipe_before_disconnect(h, PIPE_DRAIN_TIMEOUT_MS);
                    }
                    unsafe {
                        let _ = DisconnectNamedPipe(h);
                    }
                }
                unsafe {
                    let _ = CloseHandle(h);
                }
            }
        });

        // Wait briefly for server to listen
        for _ in 0..20 {
            if is_pipe_available(&pipe_name, 10) {
                break;
            }
            thread::sleep(std::time::Duration::from_millis(10));
        }

        // 1. Valid UTF-8 request via hardened CreateFileW-first client
        let resp = send_request_to_checked(&pipe_name, "{\"cmd\":\"os.hello\"}", 25, 1000)
            .expect("valid roundtrip");
        assert!(resp.contains("\"ok\":true"));

        // 2. Raw invalid UTF-8 frame MUST be rejected with explicit error (not silently lossy)
        unsafe {
            let mut h = INVALID_HANDLE_VALUE;
            for _ in 0..10 {
                h = CreateFileW(
                    pipe_w.as_ptr(),
                    PIPE_CLIENT_RW_ACCESS,
                    0,
                    null(),
                    OPEN_EXISTING,
                    FILE_FLAG_OVERLAPPED,
                    0,
                );
                if h != INVALID_HANDLE_VALUE && h != 0 {
                    break;
                }
                thread::sleep(std::time::Duration::from_millis(10));
            }
            assert!(h != INVALID_HANDLE_VALUE && h != 0);
            let bad_bytes: &[u8] = &[b'{', 0xFF, 0x80, b'}', b'\n'];
            let ev = CreateEventW(null(), 1, 0, null());
            let mut ov = Overlapped {
                internal: 0,
                internal_high: 0,
                offset: 0,
                offset_high: 0,
                h_event: ev,
            };
            let mut written = 0u32;
            let ok = WriteFile(h, bad_bytes.as_ptr(), bad_bytes.len() as u32, &mut written, (&raw mut ov).cast());
            if ok == 0 && GetLastError() == ERROR_IO_PENDING {
                let _ = WaitForSingleObject(ev, 500);
                let _ = GetOverlappedResult(h, &raw mut ov, &mut written, 0);
            }
            let _ = CloseHandle(ev);
            let err_resp = read_pipe_line_overlapped_checked(h, 1000).expect("error frame");
            let _ = CloseHandle(h);
            assert!(err_resp.contains("\"error\":\"invalid_utf8\""), "got: {err_resp}");
        }

        let _ = srv.join();
    }

    #[test]
    fn hotkey_and_night_ipc_parsers_extract_structured_responses() {
        let hk_json = r#"{"ok":true,"configured":"auto","effective":"safe","altgr_detected":false,"registered":17,"failed":1,"conflicts":["Win+Alt+X (TaskMgr)"]}"#;
        let hk = parse_hotkey_status_response(hk_json).expect("parse hotkey status");
        assert_eq!(hk.configured, "auto");
        assert_eq!(hk.effective, "safe");
        assert!(!hk.altgr_detected);
        assert_eq!(hk.registered, 17);
        assert_eq!(hk.failed, 1);
        assert_eq!(hk.conflicts, vec!["Win+Alt+X (TaskMgr)"]);

        let night_ok = r#"{"ok":true,"enabled":true,"strength":50,"kelvin":4750,"hdr_active":false}"#;
        let ns = parse_night_status_response(night_ok).expect("parse night status");
        assert!(ns.enabled);
        assert_eq!(ns.strength, 50);
        assert_eq!(ns.kelvin, 4750);
        assert!(!ns.hdr_active);

        let night_err = r#"{"ok":false,"error":"HDR or ACM active"}"#;
        assert_eq!(
            parse_night_status_response(night_err),
            Err("HDR or ACM active".to_string())
        );
    }

    #[test]
    fn autopilot_ipc_parser_extracts_status_and_errors() {
        let ok = r#"{"ok":true,"enabled":true,"yields_total":3,"last_game":"dota2.exe","active_runtimes":2}"#;
        let st = parse_autopilot_status_response(ok).expect("parse autopilot status");
        assert!(st.enabled);
        assert_eq!(st.yields_total, 3);
        assert_eq!(st.last_game, "dota2.exe");
        assert_eq!(st.active_runtimes, 2);

        let err = r#"{"ok":false,"error":"persist failed"}"#;
        assert_eq!(
            parse_autopilot_status_response(err),
            Err("persist failed".to_string())
        );

        let save_ok = r#"{"ok":true,"saved_entries":12,"path":"C:\\ProgramData\\RustWin\\persistence-baseline.tsv"}"#;
        assert_eq!(
            parse_drift_save_baseline_response(save_ok),
            Ok((12, r"C:\ProgramData\RustWin\persistence-baseline.tsv".to_string()))
        );
        let save_err = r#"{"ok":false,"error":"reparse point"}"#;
        assert_eq!(
            parse_drift_save_baseline_response(save_err),
            Err("reparse point".to_string())
        );

        let prof_ok = r#"{"ok":true,"profile":"gaming","os_mode":"gaming","power_plan":"ultimate","dnd":true,"vram_autopilot":true,"protect_comm_media":false,"detail":"Applied profile 'gaming'"}"#;
        let ps = parse_profile_status_response(prof_ok).expect("parse profile status");
        assert_eq!(ps.profile, "gaming");
        assert_eq!(ps.os_mode, "gaming");
        assert_eq!(ps.power_plan, "ultimate");
        assert!(ps.dnd);
        assert!(ps.vram_autopilot);
        assert!(!ps.protect_comm_media);
        assert_eq!(ps.detail, "Applied profile 'gaming'");

        let prof_err = r#"{"ok":false,"error":"unknown profile"}"#;
        assert_eq!(
            parse_profile_status_response(prof_err),
            Err("unknown profile".to_string())
        );
    }

    #[test]
    fn client_timeout_clamping_respects_short_ui_polls_without_3s_floor() {
        assert_eq!(clamp_ipc_client_timeout_ms(0), 25);
        assert_eq!(clamp_ipc_client_timeout_ms(10), 25);
        assert_eq!(clamp_ipc_client_timeout_ms(25), 25);
        assert_eq!(clamp_ipc_client_timeout_ms(40), 40);
        assert_eq!(clamp_ipc_client_timeout_ms(150), 150);
        assert_eq!(clamp_ipc_client_timeout_ms(1200), 1200);
        assert_eq!(clamp_ipc_client_timeout_ms(3000), 3000);
        assert_eq!(clamp_ipc_client_timeout_ms(10_000), 10_000);
        assert_eq!(clamp_ipc_client_timeout_ms(20_000), 20_000);
        assert_eq!(clamp_ipc_client_timeout_ms(30_000), 30_000);
        assert_eq!(clamp_ipc_client_timeout_ms(60_000), 30_000);

        // Optional boolean parsing distinguishes absent vs valid vs malformed
        assert_eq!(ipc_get_optional_bool(r#"{"cmd":"doctor.repair"}"#, "dry_run"), Ok(None));
        assert_eq!(
            ipc_get_optional_bool(r#"{"cmd":"doctor.repair","dry_run":true}"#, "dry_run"),
            Ok(Some(true))
        );
        assert_eq!(
            ipc_get_optional_bool(r#"{"cmd":"doctor.repair","dry_run":false}"#, "dry_run"),
            Ok(Some(false))
        );
        assert!(ipc_get_optional_bool(r#"{"cmd":"doctor.repair","dry_run":"true"}"#, "dry_run").is_err());
        assert!(ipc_get_optional_bool(r#"{"cmd":"doctor.repair","dry_run":1}"#, "dry_run").is_err());
        assert!(ipc_get_optional_bool(r#"{"cmd":"doctor.repair","dry_run":null}"#, "dry_run").is_err());

        // Offline pipe yields typed IpcSendError::Offline
        let missing_pipe = format!(r"\\.\pipe\rustwin-missing-test-{}", std::process::id());
        assert!(matches!(
            send_request_to_checked(&missing_pipe, r#"{"cmd":"ping"}"#, 25, 20_000),
            Err(IpcSendError::Offline(_))
        ));

        // Live overlapped pipe stall regression: a 60 ms UI poll MUST fail promptly (< 1000 ms),
        // never stalling for the old 3000 ms floor!
        let pipe_name = format!(r"\\.\pipe\rustwin-ipc-timeout-test-{}", std::process::id());
        let pipe_srv = pipe_name.clone();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        let srv = thread::spawn(move || {
            let pw = to_wide_nul(&pipe_srv);
            let h = unsafe {
                CreateNamedPipeW(
                    pw.as_ptr(),
                    PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                    1,
                    MAX_IPC_MSG_BYTES as u32,
                    MAX_IPC_MSG_BYTES as u32,
                    500,
                    null(),
                )
            };
            if h == INVALID_HANDLE_VALUE || h == 0 {
                return;
            }
            if connect_pipe_overlapped(h) {
                let _ = read_pipe_line_overlapped_checked(h, 500);
                // Intentionally stall response until client times out (bounded by 2s safety cap).
                let _ = done_rx.recv_timeout(std::time::Duration::from_secs(2));
                unsafe {
                    let _ = DisconnectNamedPipe(h);
                }
            }
            unsafe {
                let _ = CloseHandle(h);
            }
        });

        for _ in 0..30 {
            if is_pipe_available(&pipe_name, 10) {
                break;
            }
            thread::sleep(std::time::Duration::from_millis(10));
        }

        let t0 = std::time::Instant::now();
        let res = send_request_to(&pipe_name, "{\"cmd\":\"ping\"}", 60);
        let elapsed = t0.elapsed();
        let _ = done_tx.send(());
        let _ = srv.join();

        assert!(res.is_err(), "stalled pipe must time out");
        assert!(
            elapsed < std::time::Duration::from_millis(1000),
            "short 60ms IPC poll stalled for {:?} (expected << 3000ms)",
            elapsed
        );
    }

    #[test]
    fn osd_notify_event_wakes_listener_immediately_on_push() {
        assert_eq!(OSD_NOTIFY_EVENT_NAME, "Local\\RustWinOsdEvent");
        let name_w = to_wide_nul(OSD_NOTIFY_EVENT_NAME);
        let h = unsafe { CreateEventW(null(), 0, 0, name_w.as_ptr()) };
        assert!(h != 0 && h != INVALID_HANDLE_VALUE, "CreateEventW must open/create OSD event");

        // Drain any preexisting signaled state so the wait below observes our fresh push.
        let _ = unsafe { WaitForSingleObject(h, 0) };

        let queue = OsdRingQueue::default();
        queue.push(OsdEvent {
            title: "TEST".into(),
            value: "EVENT".into(),
            pct: 50,
            tone: "cyan".into(),
        });
        let wr = unsafe { WaitForSingleObject(h, 500) };
        unsafe {
            let _ = CloseHandle(h);
        }
        assert_eq!(wr, WAIT_OBJECT_0, "OsdRingQueue::push must signal Local\\RustWinOsdEvent");
        assert_eq!(queue.drain_all().len(), 1);
    }
}
