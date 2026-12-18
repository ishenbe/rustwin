//! Secret-safe Win32 clipboard history watcher for `rustwind.exe` (opt-in OFF by default).
//!
//! Writes user-SID DPAPI-encrypted `<unix_ts>\t<source_app>\t<escaped_text>` records to
//! `<data_dir>\clipboard-history.dpapi` (matching `rustwin-cli/src/clip.rs`),
//! enforcing:
//! - Live check of BOTH `GetForegroundWindow()` and `GetClipboardOwner()` against `EXCLUDED_SOURCE_APPS`
//! - Windows `ExcludeClipboardContentFromMonitorProcessing`, `"Clipboard Viewer Ignore"` (KeePass),
//!   and fail-closed `CanIncludeInClipboardHistory` checks
//! - RAII `ClipboardGuard` + `GlobalLockGuard` (zero lock leaks, alignment-independent byte decoding)
//! - Secret-token prefix & private-key filtering + PID-qualified atomic writes.

use std::ffi::{OsStr, c_void};
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use rustwin_vram::occlusion::foreground_pid;

const CF_UNICODETEXT: u32 = 13;
const MAX_HISTORY_ENTRIES: usize = 100;
const MAX_CLIP_CHARS: usize = 32 * 1024;
const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
const INVALID_HANDLE_VALUE: isize = -1;

const EXCLUDED_SOURCE_APPS: &[&str] = &[
    "keepass.exe",
    "keepassxc.exe",
    "1password.exe",
    "bitwarden.exe",
    "enpass.exe",
    "dashlane.exe",
    "lastpass.exe",
    "credentialuibroker.exe",
];

#[link(name = "user32")]
unsafe extern "system" {
    fn GetClipboardSequenceNumber() -> u32;
    fn GetClipboardOwner() -> isize;
    fn GetWindowThreadProcessId(hWnd: isize, lpdwProcessId: *mut u32) -> u32;
    fn OpenClipboard(hWndNewOwner: isize) -> i32;
    fn CloseClipboard() -> i32;
    fn IsClipboardFormatAvailable(format: u32) -> i32;
    fn GetClipboardData(uFormat: u32) -> isize;
    fn RegisterClipboardFormatW(lpszFormat: *const u16) -> u32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GlobalLock(hMem: isize) -> *const c_void;
    fn GlobalUnlock(hMem: isize) -> i32;
    fn GlobalSize(hMem: isize) -> usize;
    fn CloseHandle(hObject: isize) -> i32;
    fn QueryFullProcessImageNameW(
        hProcess: isize,
        dwFlags: u32,
        lpExeName: *mut u16,
        lpdwSize: *mut u32,
    ) -> i32;
}

struct ClipboardGuard;
impl Drop for ClipboardGuard {
    fn drop(&mut self) {
        // SAFETY: Always balances a successful OpenClipboard(0).
        unsafe {
            let _ = CloseClipboard();
        }
    }
}

struct GlobalLockGuard {
    h: isize,
    ptr: *const c_void,
}
impl GlobalLockGuard {
    fn lock(h: isize) -> Option<Self> {
        if h == 0 {
            return None;
        }
        // SAFETY: Valid clipboard HGLOBAL handle; unlocked unconditionally on Drop.
        let ptr = unsafe { GlobalLock(h) };
        (!ptr.is_null()).then_some(Self { h, ptr })
    }
}
impl Drop for GlobalLockGuard {
    fn drop(&mut self) {
        // SAFETY: Balances the successful GlobalLock(self.h).
        unsafe {
            let _ = GlobalUnlock(self.h);
        }
    }
}

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

fn exe_basename_for_pid(pid: u32) -> Option<String> {
    let h = rustwin_vram::gpu_prio::audited_open_process(PROCESS_QUERY_LIMITED_INFORMATION, pid, None);
    if h == 0 || h == INVALID_HANDLE_VALUE {
        return None;
    }
    // SAFETY: Valid audited Win32 process handle with guaranteed CloseHandle.
    unsafe {
        let mut buf = [0u16; 260];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len);
        let _ = CloseHandle(h);
        if ok == 0 {
            return None;
        }
        let clamped = (len as usize).min(buf.len());
        let full = String::from_utf16_lossy(&buf[..clamped]);
        Some(
            full.rsplit(['\\', '/'])
                .next()
                .unwrap_or("unknown")
                .to_ascii_lowercase(),
        )
    }
}

fn clipboard_owner_exe() -> Option<String> {
    // SAFETY: Read-only Win32 clipboard owner HWND + PID lookup.
    let pid = unsafe {
        let hwnd = GetClipboardOwner();
        if hwnd == 0 {
            return None;
        }
        let mut p = 0u32;
        GetWindowThreadProcessId(hwnd, &mut p);
        p
    };
    exe_basename_for_pid(pid)
}

fn is_excluded_app(name: &str) -> bool {
    EXCLUDED_SOURCE_APPS
        .iter()
        .any(|&ex| ex.eq_ignore_ascii_case(name))
}

pub fn looks_like_secret(text: &str) -> bool {
    let t = text.trim();
    if t.is_empty() || t.chars().count() > MAX_CLIP_CHARS {
        return true;
    }
    let lower = t.to_ascii_lowercase();
    if lower.contains("-----begin ") && lower.contains("private key-----") {
        return true;
    }
    for token in lower.split(|c: char| {
        c.is_whitespace() || matches!(c, '"' | '\'' | '=' | ':' | ',' | ';' | '{' | '}' | '(' | ')')
    }) {
        if token.is_empty() {
            continue;
        }
        for pattern in [
            "sk-",
            "ghp_",
            "gho_",
            "github_pat_",
            "aiza",
            "akia",
            "xoxb-",
            "xoxp-",
        ] {
            if token.starts_with(pattern) && token.len() >= pattern.len() + 8 {
                return true;
            }
        }
        // JWT detection (`eyJ<header>.eyJ<payload>.<sig>`)
        if token.starts_with("eyj") && token.split('.').count() == 3 && token.len() >= 36 {
            return true;
        }
    }
    lower.contains("bearer ")
}

fn escape_tsv(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

pub struct ClipWatcher {
    last_seq: u32,
    last_text: String,
    fmt_exclude_monitor: u32,
    fmt_can_include: u32,
    fmt_viewer_ignore: u32,
}

impl ClipWatcher {
    pub fn new() -> Self {
        let w1 = to_wide("ExcludeClipboardContentFromMonitorProcessing");
        let w2 = to_wide("CanIncludeInClipboardHistory");
        let w3 = to_wide("Clipboard Viewer Ignore");
        // SAFETY: Standard Win32 RegisterClipboardFormatW & GetClipboardSequenceNumber.
        unsafe {
            Self {
                last_seq: GetClipboardSequenceNumber(),
                last_text: String::new(),
                fmt_exclude_monitor: RegisterClipboardFormatW(w1.as_ptr()),
                fmt_can_include: RegisterClipboardFormatW(w2.as_ptr()),
                fmt_viewer_ignore: RegisterClipboardFormatW(w3.as_ptr()),
            }
        }
    }

    /// Advances `last_seq` while `clipboard_history = false` so enabling the flag later never
    /// retroactively captures text copied while history monitoring was turned off.
    pub fn sync_sequence_without_capture(&mut self) {
        // SAFETY: Lock-free sequence number query.
        self.last_seq = unsafe { GetClipboardSequenceNumber() };
    }

    pub fn poll(&mut self, dir: &Path) {
        // SAFETY: Lock-free sequence number query.
        let seq = unsafe { GetClipboardSequenceNumber() };
        if seq == self.last_seq {
            return;
        }

        // Check BOTH live foreground app AND actual clipboard owner exe at copy time.
        let fg = exe_basename_for_pid(foreground_pid());
        let owner = clipboard_owner_exe();
        if fg.as_deref().is_some_and(is_excluded_app)
            || owner.as_deref().is_some_and(is_excluded_app)
        {
            self.last_seq = seq;
            return;
        }

        // Only advance last_seq once OpenClipboard succeeds so brief contention doesn't lose an entry.
        let Some(opt_text) = self.read_clipboard_text_if_allowed() else {
            return;
        };
        self.last_seq = seq;
        let Some(text) = opt_text else {
            return;
        };
        if looks_like_secret(&text) || text == self.last_text {
            return;
        }
        self.last_text = text.clone();
        let source = owner.or(fg).unwrap_or_else(|| "unknown".into());
        append_history_atomic(dir, &source, &text);
    }

    /// Returns `None` if clipboard could not be opened (transient lock), `Some(None)` if blocked/empty,
    /// `Some(Some(text))` when safe text was extracted.
    fn read_clipboard_text_if_allowed(&self) -> Option<Option<String>> {
        // SAFETY: RAII ClipboardGuard + GlobalLockGuard guarantee release on every return/unwind.
        unsafe {
            if OpenClipboard(0) == 0 {
                return None;
            }
            let _clip_guard = ClipboardGuard;
            if (self.fmt_exclude_monitor != 0
                && IsClipboardFormatAvailable(self.fmt_exclude_monitor) != 0)
                || (self.fmt_viewer_ignore != 0
                    && IsClipboardFormatAvailable(self.fmt_viewer_ignore) != 0)
            {
                return Some(None);
            }
            // Fail-closed: if CanIncludeInClipboardHistory is present, allow ONLY if explicitly non-zero.
            if self.fmt_can_include != 0 && IsClipboardFormatAvailable(self.fmt_can_include) != 0 {
                let h = GetClipboardData(self.fmt_can_include);
                if h == 0 || GlobalSize(h) < 4 {
                    return Some(None);
                }
                let Some(lock) = GlobalLockGuard::lock(h) else {
                    return Some(None);
                };
                let allowed = std::ptr::read_unaligned(lock.ptr.cast::<u32>());
                if allowed == 0 {
                    return Some(None);
                }
            }
            if IsClipboardFormatAvailable(CF_UNICODETEXT) == 0 {
                return Some(None);
            }
            let h = GetClipboardData(CF_UNICODETEXT);
            if h == 0 {
                return Some(None);
            }
            let bytes = GlobalSize(h);
            if !(2..=(MAX_CLIP_CHARS + 1) * 2).contains(&bytes) {
                return Some(None);
            }
            let Some(lock) = GlobalLockGuard::lock(h) else {
                return Some(None);
            };
            // Decode UTF-16LE via byte slice to avoid any pointer-alignment assumption.
            let raw_bytes = std::slice::from_raw_parts(lock.ptr.cast::<u8>(), bytes);
            let mut units = Vec::with_capacity(bytes / 2);
            let (pairs, _) = raw_bytes.as_chunks::<2>();
            for &pair in pairs {
                let u = u16::from_le_bytes(pair);
                if u == 0 {
                    break;
                }
                units.push(u);
            }
            let s = String::from_utf16_lossy(&units);
            Some((!s.trim().is_empty()).then_some(s))
        }
    }
}

fn append_history_atomic(dir: &Path, source: &str, text: &str) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let clean_src = source.replace(['\t', '\r', '\n'], " ");
    let new_line = format!("{now}\t{clean_src}\t{}", escape_tsv(text));

    let mut lines: Vec<String> = Vec::with_capacity(MAX_HISTORY_ENTRIES);
    lines.push(new_line);
    if let Some(existing) = rustwin_vram::dpapi::read_clip_history_raw(dir) {
        for line in existing.lines() {
            if !line.trim().is_empty() && lines.len() < MAX_HISTORY_ENTRIES {
                lines.push(line.to_string());
            }
        }
    }
    let _ = rustwin_vram::dpapi::write_clip_history_atomic(dir, &lines.join("\n"));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_filter_blocks_tokens_and_private_keys() {
        assert!(looks_like_secret("sk-1234567890abcdef"));
        assert!(looks_like_secret("ghp_abcdef123456"));
        assert!(looks_like_secret("-----BEGIN RSA PRIVATE KEY-----\nabc"));
        assert!(looks_like_secret("   "));
        assert!(!looks_like_secret("cargo test --workspace"));
    }
}
