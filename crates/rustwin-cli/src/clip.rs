//! `rustwin clip` — Searchable Native Rust Clipboard History (opt-in OFF by default).
//!
//! Reads the user-SID DPAPI-encrypted history maintained atomically by `rustwind.exe`
//! (`<data_dir>\clipboard-history.dpapi`) and supports instant search,
//! 1-click Win32 clipboard restore (`CF_UNICODETEXT`), and full history wipe.

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;

use crate::sys::json_escape;

const CF_UNICODETEXT: u32 = 13;
const GMEM_MOVEABLE: u32 = 0x0002;

#[link(name = "user32")]
unsafe extern "system" {
    fn OpenClipboard(hWndNewOwner: isize) -> i32;
    fn CloseClipboard() -> i32;
    fn EmptyClipboard() -> i32;
    fn SetClipboardData(uFormat: u32, hMem: isize) -> isize;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GlobalAlloc(uFlags: u32, dwBytes: usize) -> isize;
    fn GlobalLock(hMem: isize) -> *mut u8;
    fn GlobalUnlock(hMem: isize) -> i32;
    fn GlobalFree(hMem: isize) -> isize;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClipEntry {
    pub ts: u64,
    pub source: String,
    pub text: String,
}

/// Decodes a single TSV record: `<unix_ts>\t<source_app>\t<escaped_text>` where `\n`, `\r`, `\t`, `\\` are escaped.
pub fn unescape_tsv(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

pub fn load_history() -> Vec<ClipEntry> {
    let Some(raw) = rustwin_vram::dpapi::read_clip_history_raw(&rustwin_vram::paths::data_dir()) else {
        return Vec::new();
    };
    let mut items = Vec::new();
    for line in raw.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let mut parts = line.splitn(3, '\t');
        let ts = parts.next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
        let source = parts.next().unwrap_or("unknown").to_string();
        let text = unescape_tsv(parts.next().unwrap_or(""));
        if !text.is_empty() {
            items.push(ClipEntry { ts, source, text });
        }
    }
    items
}

pub fn clear_history() -> Result<(), String> {
    rustwin_vram::dpapi::clear_clip_history(&rustwin_vram::paths::data_dir())
}

pub fn set_clipboard_text(text: &str) -> Result<(), String> {
    let wide: Vec<u16> = OsStr::new(text).encode_wide().chain(Some(0)).collect();
    let bytes = wide.len() * 2;
    // SAFETY: Standard Win32 clipboard ownership transfer with GMEM_MOVEABLE buffer.
    unsafe {
        if OpenClipboard(0) == 0 {
            return Err("OpenClipboard failed (clipboard busy)".into());
        }
        if EmptyClipboard() == 0 {
            let _ = CloseClipboard();
            return Err("EmptyClipboard failed".into());
        }
        let hmem = GlobalAlloc(GMEM_MOVEABLE, bytes);
        if hmem == 0 {
            let _ = CloseClipboard();
            return Err("GlobalAlloc failed".into());
        }
        let ptr = GlobalLock(hmem);
        if ptr.is_null() {
            let _ = GlobalFree(hmem);
            let _ = CloseClipboard();
            return Err("GlobalLock failed".into());
        }
        std::ptr::copy_nonoverlapping(wide.as_ptr().cast::<u8>(), ptr, bytes);
        let _ = GlobalUnlock(hmem);
        if SetClipboardData(CF_UNICODETEXT, hmem) == 0 {
            let _ = GlobalFree(hmem);
            let _ = CloseClipboard();
            return Err("SetClipboardData failed".into());
        }
        let _ = CloseClipboard();
    }
    Ok(())
}

pub fn history_json(query: Option<&str>, limit: usize) -> String {
    let q = query.map(|s| s.trim().to_lowercase()).filter(|s| !s.is_empty());
    let items = load_history();
    let mut rows = Vec::new();
    for (idx, item) in items.iter().enumerate() {
        if let Some(ref pat) = q
            && !item.text.to_lowercase().contains(pat)
            && !item.source.to_lowercase().contains(pat)
        {
            continue;
        }
        let preview: String = item.text.chars().take(240).collect();
        rows.push(format!(
            "{{\"idx\":{idx},\"ts\":{},\"source\":\"{}\",\"chars\":{},\"preview\":\"{}\"}}",
            item.ts,
            json_escape(&item.source),
            item.text.chars().count(),
            json_escape(&preview)
        ));
        if rows.len() >= limit {
            break;
        }
    }
    format!("{{\"total\":{},\"items\":[{}]}}", items.len(), rows.join(","))
}

pub fn copy_by_index(idx: usize) -> Result<String, String> {
    let items = load_history();
    let Some(item) = items.get(idx) else {
        return Err(format!("clip index {idx} out of range (have {})", items.len()));
    };
    set_clipboard_text(&item.text)?;
    Ok(format!("copied entry #{idx} ({} chars from {})", item.text.chars().count(), item.source))
}

pub fn run_clip_cmd(args: &[String]) -> i32 {
    if args.iter().any(|a| a == "--json") {
        println!("{}", history_json(None, 50));
        return 0;
    }
    match args.first().map(String::as_str) {
        Some("clear") => match clear_history() {
            Ok(()) => {
                println!("OK: cleared RustWin clipboard history");
                0
            }
            Err(e) => {
                eprintln!("ERROR: {e}");
                1
            }
        },
        Some("copy") => match args.get(1).and_then(|s| s.parse::<usize>().ok()) {
            Some(idx) => match copy_by_index(idx) {
                Ok(msg) => {
                    println!("OK: {msg}");
                    0
                }
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    1
                }
            },
            None => {
                eprintln!("Usage: rustwin clip copy <index>");
                2
            }
        },
        Some("search") => {
            let pat = args[1..].join(" ");
            print_clip_list(Some(&pat), 30);
            0
        }
        Some("list") | None => {
            print_clip_list(None, 20);
            0
        }
        Some(other) => {
            eprintln!("Usage: rustwin clip [list | search <query> | copy <idx> | clear] (got '{other}')");
            2
        }
    }
}

fn print_clip_list(query: Option<&str>, limit: usize) {
    let q = query.map(|s| s.trim().to_lowercase()).filter(|s| !s.is_empty());
    let items = load_history();
    println!("=== RustWin Clipboard History ({} entries, password apps auto-excluded) ===", items.len());
    let mut shown = 0usize;
    for (idx, item) in items.iter().enumerate() {
        if let Some(ref pat) = q
            && !item.text.to_lowercase().contains(pat)
            && !item.source.to_lowercase().contains(pat)
        {
            continue;
        }
        let one_line: String = item
            .text
            .replace('\r', "")
            .replace('\n', " ↵ ")
            .chars()
            .take(96)
            .collect();
        println!("  [{idx:>2}] ({:<18}) {one_line}", item.source);
        shown += 1;
        if shown >= limit {
            break;
        }
    }
    if shown == 0 {
        println!("  (no entries matched; make sure `rustwind` daemon is running)");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tsv_unescape_preserves_multiline_tabs_and_backslashes() {
        assert_eq!(unescape_tsv(r"line1\nline2\tval\\end"), "line1\nline2\tval\\end");
    }
}
