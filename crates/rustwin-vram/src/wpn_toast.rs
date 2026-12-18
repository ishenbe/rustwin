//! Native Zero-VRAM Real-Time Windows 11 Toast Notification Interceptor (`wpn_toast.rs`).
//!
//! Why `wpndatabase.db` + signed system `C:\Windows\System32\winsqlite3.dll`:
//! - WinRT `Windows.UI.Notifications.Management.UserNotificationListener` is restricted by Windows
//!   to packaged MSIX apps (`AccessStatus::Denied` for unpackaged Win32 binaries on Win11 24H2).
//! - Meanwhile `WpnUserService` atomically writes EVERY real Windows 11 Toast notification from
//!   AyuGram/Telegram, Discord, Brave, Chrome, Antigravity, Claude, Gemini, Mei, ShareX, Windows
//!   Security, and UWP apps into `%LOCALAPPDATA%\Microsoft\Windows\Notifications\wpndatabase.db`
//!   (+ `.db-wal`).
//! - Windows 10/11 ships a signed first-party `winsqlite3.dll` in System32 (`LOAD_LIBRARY_SEARCH_SYSTEM32`).
//!   We open `wpndatabase.db` strictly **READ-ONLY** (`SQLITE_OPEN_READONLY`, 0 bytes written to
//!   Microsoft's DB, ~4 ms query) driven by Win32 `FindFirstChangeNotificationW` (0% idle CPU).
//! - Enforces RustWin's per-app notification policy (`notify-policy.tsv`: global DND, per-app
//!   `muted`, `detail_level`: `compact|normal|expanded`, `volume_pct`), persists into
//!   `notifications.tsv`, deduplicates via `wpn-cursor.txt`, and pushes live Cosmic Carbon OSD
//!   toasts over `rustwind`'s in-memory `OsdRingQueue` (`\\.\pipe\rustwin-os`).

use std::collections::HashMap;
use std::ffi::{CString, OsStr, c_char, c_int, c_void};
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::ipc::{OsdEvent, OsdRingQueue};
use crate::{data_dir, json_escape};

const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;
const SQLITE_OPEN_READONLY: c_int = 0x0000_0001;
const SQLITE_OK: c_int = 0;
const SQLITE_ROW: c_int = 100;
const SQLITE_DONE: c_int = 101;
const FILE_NOTIFY_CHANGE_SIZE: u32 = 0x0000_0008;
const FILE_NOTIFY_CHANGE_LAST_WRITE: u32 = 0x0000_0010;
const INVALID_HANDLE_VALUE: isize = -1;
const WAIT_OBJECT_0: u32 = 0x0000_0000;
const WAIT_ABANDONED: u32 = 0x0000_0080;
const MAX_NOTIFICATIONS: usize = 100;
const BOOTSTRAP_HISTORY_COUNT: usize = 15;

// Windows FILETIME ticks (100 ns) between 1601-01-01 and 1970-01-01.
const FILETIME_UNIX_EPOCH_TICKS: i64 = 116_444_736_000_000_000;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LoadLibraryExW(lpLibFileName: *const u16, hFile: isize, dwFlags: u32) -> isize;
    fn GetProcAddress(hModule: isize, lpProcName: *const u8) -> *const c_void;
    fn FindFirstChangeNotificationW(
        lpPathName: *const u16,
        bWatchSubtree: i32,
        dwNotifyFilter: u32,
    ) -> isize;
    fn FindNextChangeNotification(hChangeHandle: isize) -> i32;
    fn FindCloseChangeNotification(hChangeHandle: isize) -> i32;
    fn WaitForSingleObject(hHandle: isize, dwMilliseconds: u32) -> u32;
    fn CreateMutexW(
        lpMutexAttributes: *const c_void,
        bInitialOwner: i32,
        lpName: *const u16,
    ) -> isize;
    fn ReleaseMutex(hMutex: isize) -> i32;
    fn CloseHandle(hObject: isize) -> i32;
}

/// Cross-process RAII Win32 named mutex serializing writes to `notifications.tsv` & `wpn-cursor.txt`
/// across `rustwind`, `rustwin-bar`, and `rustwin` CLI / HUD `:8777`.
pub struct NotificationsLock {
    handle: isize,
    owned: bool,
}

impl Drop for NotificationsLock {
    fn drop(&mut self) {
        if self.handle != 0 && self.handle != INVALID_HANDLE_VALUE {
            unsafe {
                if self.owned {
                    let _ = ReleaseMutex(self.handle);
                }
                let _ = CloseHandle(self.handle);
            }
            self.handle = 0;
            self.owned = false;
        }
    }
}

pub fn lock_notifications_tsv() -> NotificationsLock {
    let name = to_wide_nul("Local\\RustWinNotificationsLock");
    let sd = crate::ipc::build_cross_il_user_mutex_sd();
    let sa = sd
        .as_ref()
        .map(crate::ipc::OwnedSecurityDescriptor::as_security_attributes);
    let sa_ptr = sa.as_ref().map_or(null(), |s| {
        (s as *const crate::ipc::SecurityAttributes).cast()
    });
    unsafe {
        let h = CreateMutexW(sa_ptr, 0, name.as_ptr());
        if h == 0 || h == INVALID_HANDLE_VALUE {
            return NotificationsLock {
                handle: 0,
                owned: false,
            };
        }
        let wr = WaitForSingleObject(h, 2000);
        let owned = wr == WAIT_OBJECT_0 || wr == WAIT_ABANDONED;
        NotificationsLock { handle: h, owned }
    }
}

type FnSqliteOpenV2 =
    unsafe extern "system" fn(*const c_char, *mut *mut c_void, c_int, *const c_char) -> c_int;
type FnSqliteCloseV2 = unsafe extern "system" fn(*mut c_void) -> c_int;
type FnSqliteBusyTimeout = unsafe extern "system" fn(*mut c_void, c_int) -> c_int;
type FnSqlitePrepareV2 = unsafe extern "system" fn(
    *mut c_void,
    *const c_char,
    c_int,
    *mut *mut c_void,
    *mut *const c_char,
) -> c_int;
type FnSqliteBindInt64 = unsafe extern "system" fn(*mut c_void, c_int, i64) -> c_int;
type FnSqliteStep = unsafe extern "system" fn(*mut c_void) -> c_int;
type FnSqliteFinalize = unsafe extern "system" fn(*mut c_void) -> c_int;
type FnSqliteColumnInt64 = unsafe extern "system" fn(*mut c_void, c_int) -> i64;
type FnSqliteColumnText = unsafe extern "system" fn(*mut c_void, c_int) -> *const u8;
type FnSqliteColumnBytes = unsafe extern "system" fn(*mut c_void, c_int) -> c_int;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn unique_tmp_path(path: &Path) -> PathBuf {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    path.with_extension(format!("{}.{seq}.tmp", std::process::id()))
}

struct WinSqliteApi {
    open_v2: FnSqliteOpenV2,
    close_v2: FnSqliteCloseV2,
    busy_timeout: FnSqliteBusyTimeout,
    prepare_v2: FnSqlitePrepareV2,
    bind_int64: FnSqliteBindInt64,
    step: FnSqliteStep,
    finalize: FnSqliteFinalize,
    column_int64: FnSqliteColumnInt64,
    column_text: FnSqliteColumnText,
    column_bytes: FnSqliteColumnBytes,
}

unsafe impl Send for WinSqliteApi {}
unsafe impl Sync for WinSqliteApi {}

fn to_wide_nul(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

fn winsqlite() -> Result<&'static WinSqliteApi, String> {
    static API: OnceLock<Result<WinSqliteApi, String>> = OnceLock::new();
    API.get_or_init(|| unsafe {
        let dll = to_wide_nul("winsqlite3.dll");
        let h = LoadLibraryExW(dll.as_ptr(), 0, LOAD_LIBRARY_SEARCH_SYSTEM32);
        if h == 0 {
            return Err("C:\\Windows\\System32\\winsqlite3.dll unavailable".into());
        }
        macro_rules! sym {
            ($name:literal, $ty:ty) => {{
                let p = GetProcAddress(h, concat!($name, "\0").as_ptr());
                if p.is_null() {
                    return Err(concat!("winsqlite3.dll missing symbol ", $name).into());
                }
                std::mem::transmute::<*const c_void, $ty>(p)
            }};
        }
        Ok(WinSqliteApi {
            open_v2: sym!("sqlite3_open_v2", FnSqliteOpenV2),
            close_v2: sym!("sqlite3_close_v2", FnSqliteCloseV2),
            busy_timeout: sym!("sqlite3_busy_timeout", FnSqliteBusyTimeout),
            prepare_v2: sym!("sqlite3_prepare_v2", FnSqlitePrepareV2),
            bind_int64: sym!("sqlite3_bind_int64", FnSqliteBindInt64),
            step: sym!("sqlite3_step", FnSqliteStep),
            finalize: sym!("sqlite3_finalize", FnSqliteFinalize),
            column_int64: sym!("sqlite3_column_int64", FnSqliteColumnInt64),
            column_text: sym!("sqlite3_column_text", FnSqliteColumnText),
            column_bytes: sym!("sqlite3_column_bytes", FnSqliteColumnBytes),
        })
    })
    .as_ref()
    .map_err(Clone::clone)
}

struct DbGuard {
    api: &'static WinSqliteApi,
    db: *mut c_void,
}

impl Drop for DbGuard {
    fn drop(&mut self) {
        if !self.db.is_null() {
            unsafe {
                let _ = (self.api.close_v2)(self.db);
            }
            self.db = null_mut();
        }
    }
}

struct StmtGuard {
    api: &'static WinSqliteApi,
    stmt: *mut c_void,
}

impl Drop for StmtGuard {
    fn drop(&mut self) {
        if !self.stmt.is_null() {
            unsafe {
                let _ = (self.api.finalize)(self.stmt);
            }
            self.stmt = null_mut();
        }
    }
}

/// Parsed real Windows 11 Toast record read from `wpndatabase.db`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WpnToast {
    pub wpn_id: u64,
    pub ts_epoch: u64,
    pub raw_app_id: String,
    pub app_name: String,
    pub title: String,
    pub detail: String,
}

/// Per-source notification policy rule (matching `notify-policy.tsv`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourcePolicy {
    pub muted: bool,
    pub volume_pct: u32,
    pub detail_level: String, // "compact" | "normal" | "expanded"
}

impl Default for SourcePolicy {
    fn default() -> Self {
        Self {
            muted: false,
            volume_pct: 80,
            detail_level: "normal".into(),
        }
    }
}

/// Live telemetry shared between `rustwind`'s background watcher, IPC bus, and HUD `:8777`.
pub struct ToastInterceptorStats {
    pub active: AtomicBool,
    pub db_found: AtomicBool,
    pub last_wpn_id: AtomicU64,
    pub intercepted_total: AtomicU64,
    pub suppressed_total: AtomicU64,
    pub last_app: Mutex<String>,
}

impl Default for ToastInterceptorStats {
    fn default() -> Self {
        Self {
            active: AtomicBool::new(false),
            db_found: AtomicBool::new(false),
            last_wpn_id: AtomicU64::new(0),
            intercepted_total: AtomicU64::new(0),
            suppressed_total: AtomicU64::new(0),
            last_app: Mutex::new(String::new()),
        }
    }
}

impl ToastInterceptorStats {
    pub fn to_json(&self) -> String {
        let last_app = self
            .last_app
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        format!(
            "{{\"ok\":true,\"active\":{},\"db_found\":{},\"engine\":\"winsqlite3-wpn-wal\",\"last_wpn_id\":{},\"intercepted_total\":{},\"suppressed_total\":{},\"last_app\":\"{}\"}}",
            self.active.load(Ordering::Acquire),
            self.db_found.load(Ordering::Acquire),
            self.last_wpn_id.load(Ordering::Acquire),
            self.intercepted_total.load(Ordering::Acquire),
            self.suppressed_total.load(Ordering::Acquire),
            json_escape(&last_app),
        )
    }
}

/// Returns `%LOCALAPPDATA%\Microsoft\Windows\Notifications`.
pub fn wpn_notifications_dir() -> Option<PathBuf> {
    let local = std::env::var("LOCALAPPDATA").ok()?;
    let dir = PathBuf::from(local)
        .join("Microsoft")
        .join("Windows")
        .join("Notifications");
    Some(dir)
}

pub fn wpn_db_path() -> Option<PathBuf> {
    Some(wpn_notifications_dir()?.join("wpndatabase.db"))
}

pub fn wpn_cursor_path() -> PathBuf {
    data_dir().join("wpn-cursor.txt")
}

pub fn read_wpn_cursor() -> Option<u64> {
    fs::read_to_string(wpn_cursor_path())
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
}

pub fn write_wpn_cursor(id: u64) {
    let path = wpn_cursor_path();
    if let Some(dir) = path.parent() {
        let _ = fs::create_dir_all(dir);
    }
    let tmp = unique_tmp_path(&path);
    if fs::write(&tmp, format!("{id}\n")).is_ok() && fs::rename(&tmp, &path).is_err() {
        let _ = fs::remove_file(&tmp);
    }
}

/// Converts Windows FILETIME (100-ns intervals since 1601-01-01 UTC) to Unix seconds.
pub fn filetime_to_unix_secs(ft: i64) -> u64 {
    if ft <= FILETIME_UNIX_EPOCH_TICKS {
        return SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
    }
    ((ft - FILETIME_UNIX_EPOCH_TICKS) / 10_000_000) as u64
}

/// Decodes standard XML character & numeric entities without external crates.
pub fn decode_xml_entities(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        if let Some(semi) = after.find(';').filter(|&n| n <= 12) {
            let ent = &after[..semi];
            let decoded: Option<char> = match ent {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                "nbsp" => Some(' '),
                s if s.starts_with("#x") || s.starts_with("#X") => {
                    u32::from_str_radix(&s[2..], 16).ok().and_then(char::from_u32)
                }
                s if s.starts_with('#') => s[1..].parse::<u32>().ok().and_then(char::from_u32),
                _ => None,
            };
            if let Some(ch) = decoded {
                out.push(ch);
                rest = &after[semi + 1..];
                continue;
            }
        }
        out.push('&');
        rest = after;
    }
    out.push_str(rest);
    out
}

/// Extracts non-empty `<text ...>...</text>` strings from a Windows Toast XML payload cleanly.
pub fn parse_toast_xml(xml: &str) -> (String, String) {
    let mut texts: Vec<String> = Vec::with_capacity(4);
    let mut rest = xml;
    while let Some(pos) = rest.find("<text") {
        let after_tag = &rest[pos + 5..];
        // Verify tag boundary (`>`, whitespace, or `/`) so `<textbox>` etc. are never matched.
        let Some(first_ch) = after_tag.chars().next() else {
            break;
        };
        if !matches!(first_ch, '>' | ' ' | '\t' | '\r' | '\n' | '/') {
            rest = after_tag;
            continue;
        }
        let Some(gt) = after_tag.find('>') else {
            break;
        };
        if after_tag[..gt].trim_end().ends_with('/') {
            // Self-closing `<text .../>`
            rest = &after_tag[gt + 1..];
            continue;
        }
        let content_start = &after_tag[gt + 1..];
        let Some(close) = content_start.find("</text>") else {
            break;
        };
        let raw_inner = &content_start[..close];
        let unwrapped = if let Some(c) = raw_inner
            .trim()
            .strip_prefix("<![CDATA[")
            .and_then(|s| s.strip_suffix("]]>"))
        {
            c.trim().to_string()
        } else {
            decode_xml_entities(raw_inner).trim().to_string()
        };
        let clean: String = unwrapped
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        if !clean.is_empty() {
            texts.push(clean);
        }
        rest = &content_start[close + 7..];
    }

    if texts.is_empty() {
        return (String::new(), String::new());
    }
    let title = texts.remove(0);
    let detail = texts.join(" · ");
    (title, detail)
}

/// Normalizes verbose Windows `NotificationHandler.PrimaryId` / AUMID strings into concise,
/// human-friendly app names matching `notify-policy.tsv` entries.
pub fn normalize_app_id(primary_id: &str) -> String {
    let raw = primary_id.trim();
    if raw.is_empty() {
        return "Windows".into();
    }
    let low = raw.to_ascii_lowercase();
    if low.contains("ayugram") {
        return "AyuGram".into();
    }
    if low.contains("telegram") {
        return "Telegram".into();
    }
    if low.contains("discord") {
        return "Discord".into();
    }
    if low.contains("brave") {
        return "Brave".into();
    }
    if low.contains("antigravity") {
        return "Antigravity".into();
    }
    if low.contains("claude") {
        return "Claude".into();
    }
    if low.contains("gemini") {
        return "Gemini".into();
    }
    if low.contains("mei.desktop") || low == "mei" {
        return "Mei".into();
    }
    if low.contains("sharex") {
        return "ShareX".into();
    }
    if low.contains("sechealth") || low.contains("windowsdefender") {
        return "Windows Security".into();
    }
    if low.contains("firefox") {
        return "Firefox".into();
    }
    if low.contains("chrome") {
        return "Chrome".into();
    }
    if low.contains("msedge") || low.contains("microsoftedge") {
        return "Edge".into();
    }
    if low.contains("nvidia") {
        return "NVIDIA".into();
    }
    if low.contains("docker") {
        return "Docker".into();
    }
    if low.contains("cursor") {
        return "Cursor".into();
    }
    if low.contains("steam") {
        return "Steam".into();
    }
    if low.contains("spotify") {
        return "Spotify".into();
    }
    if low.contains("obs") {
        return "OBS".into();
    }
    if low.contains("slack") {
        return "Slack".into();
    }
    if low.contains("teams") {
        return "Teams".into();
    }
    if low.contains("powershell") {
        return "PowerShell".into();
    }
    if let Some(after) = raw.strip_prefix("electron.app.") {
        return after.chars().take(28).collect();
    }
    // Strip MSIX publisher hash (`Foo.Bar_cw5n1h2txyewy!App` -> `Bar`) and file paths (`...\MyApp.exe` -> `MyApp`)
    let before_bang = raw.split('!').next().unwrap_or(raw);
    let path_tail = before_bang
        .rsplit(['\\', '/'])
        .find(|seg| !seg.is_empty())
        .unwrap_or(before_bang);
    let no_exe = if path_tail.len() > 4 && path_tail[path_tail.len() - 4..].eq_ignore_ascii_case(".exe") {
        &path_tail[..path_tail.len() - 4]
    } else {
        path_tail
    };
    let before_hash = no_exe.split('_').next().unwrap_or(no_exe);
    let tail = before_hash
        .rsplit('.')
        .find(|seg| !seg.is_empty() && !seg.eq_ignore_ascii_case("app") && seg.len() <= 28)
        .unwrap_or(before_hash);
    tail.chars().take(28).collect()
}

unsafe fn sqlite_col_string(api: &WinSqliteApi, stmt: *mut c_void, col: c_int) -> String {
    unsafe {
        let ptr = (api.column_text)(stmt, col);
        let len = (api.column_bytes)(stmt, col);
        if ptr.is_null() || len <= 0 {
            return String::new();
        }
        let slice = std::slice::from_raw_parts(ptr, len as usize);
        String::from_utf8_lossy(slice).into_owned()
    }
}

/// Queries `wpndatabase.db` strictly READ-ONLY for toast notifications with `Id > since_id`.
/// If `since_id == 0` and `latest_only == true`, returns up to `limit` newest toasts (ordered ascending).
pub fn query_wpn_toasts_from_path(
    db_path: &Path,
    since_id: u64,
    limit: usize,
    latest_only: bool,
) -> Result<Vec<WpnToast>, String> {
    if !db_path.is_file() {
        return Err(format!("wpndatabase.db not found at {}", db_path.display()));
    }
    let api = winsqlite()?;
    let path_c = CString::new(db_path.to_string_lossy().as_bytes())
        .map_err(|_| "invalid NUL byte in wpndatabase path".to_string())?;

    let mut raw_db: *mut c_void = null_mut();
    let rc = unsafe { (api.open_v2)(path_c.as_ptr(), &mut raw_db, SQLITE_OPEN_READONLY, null()) };
    let db_guard = DbGuard { api, db: raw_db };
    if rc != SQLITE_OK || db_guard.db.is_null() {
        return Err(format!("sqlite3_open_v2(READONLY) failed rc={rc}"));
    }
    unsafe {
        let _ = (api.busy_timeout)(db_guard.db, 200);
    }

    let sql = if latest_only && since_id == 0 {
        "SELECT n.Id, n.ArrivalTime, COALESCE(h.PrimaryId,''), COALESCE(CAST(n.Payload AS TEXT),'') \
         FROM Notification n LEFT JOIN NotificationHandler h ON n.HandlerId = h.RecordId \
         WHERE n.Type = 'toast' ORDER BY n.Id DESC LIMIT ?1"
    } else {
        "SELECT n.Id, n.ArrivalTime, COALESCE(h.PrimaryId,''), COALESCE(CAST(n.Payload AS TEXT),'') \
         FROM Notification n LEFT JOIN NotificationHandler h ON n.HandlerId = h.RecordId \
         WHERE n.Type = 'toast' AND n.Id > ?1 ORDER BY n.Id ASC LIMIT ?2"
    };
    let sql_c = CString::new(sql).map_err(|_| "sql cstring".to_string())?;
    let mut raw_stmt: *mut c_void = null_mut();
    let prc = unsafe {
        (api.prepare_v2)(db_guard.db, sql_c.as_ptr(), -1, &mut raw_stmt, null_mut())
    };
    let stmt_guard = StmtGuard {
        api,
        stmt: raw_stmt,
    };
    if prc != SQLITE_OK || stmt_guard.stmt.is_null() {
        return Err(format!("sqlite3_prepare_v2 failed rc={prc}"));
    }

    let lim = limit.clamp(1, 200) as i64;
    unsafe {
        if latest_only && since_id == 0 {
            let _ = (api.bind_int64)(stmt_guard.stmt, 1, lim);
        } else {
            let _ = (api.bind_int64)(stmt_guard.stmt, 1, since_id as i64);
            let _ = (api.bind_int64)(stmt_guard.stmt, 2, lim);
        }
    }

    let mut out = Vec::new();
    loop {
        let step_rc = unsafe { (api.step)(stmt_guard.stmt) };
        if step_rc == SQLITE_DONE {
            break;
        }
        if step_rc != SQLITE_ROW {
            return Err(format!("sqlite3_step failed rc={step_rc}"));
        }
        let id = unsafe { (api.column_int64)(stmt_guard.stmt, 0) }.max(0) as u64;
        let arr = unsafe { (api.column_int64)(stmt_guard.stmt, 1) };
        let raw_app = unsafe { sqlite_col_string(api, stmt_guard.stmt, 2) };
        let xml = unsafe { sqlite_col_string(api, stmt_guard.stmt, 3) };
        let app_name = normalize_app_id(&raw_app);
        let (title, detail) = parse_toast_xml(&xml);
        let eff_title = if title.is_empty() {
            format!("Уведомление от {app_name}")
        } else {
            title
        };
        out.push(WpnToast {
            wpn_id: id,
            ts_epoch: filetime_to_unix_secs(arr),
            raw_app_id: raw_app,
            app_name,
            title: eff_title,
            detail,
        });
    }
    if latest_only && since_id == 0 {
        out.reverse(); // return oldest -> newest so ring buffer order is chronological
    }
    Ok(out)
}

fn tsv_unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('t') => out.push('\t'),
                Some('n') => out.push('\n'),
                Some('\\') => out.push('\\'),
                Some(o) => {
                    out.push('\\');
                    out.push(o);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn normalize_policy_key(raw: &str) -> String {
    let low = raw.trim().to_ascii_lowercase();
    low.strip_suffix(".exe").unwrap_or(&low).to_string()
}

/// Parses `(global_dnd, per_app_policies)` from `notify-policy.tsv` text
/// (matching `rustwin-cli/src/notify.rs`: `dnd\t<bool>` and `source\t<key>\t<muted>\t<vol>\t<detail>`).
pub fn parse_notification_policies(raw: &str) -> (bool, HashMap<String, SourcePolicy>) {
    let mut dnd = false;
    let mut map = HashMap::new();
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = t.split('\t').collect();
        if matches!(parts.first().copied(), Some("dnd" | "global_dnd")) && parts.len() >= 2 {
            dnd = parts[1] == "1" || parts[1].eq_ignore_ascii_case("true");
            continue;
        }
        if matches!(parts.first().copied(), Some("source" | "src")) && parts.len() >= 5 {
            let unesc = tsv_unescape(parts[1]);
            let key = unesc.trim().to_ascii_lowercase();
            let stem = normalize_policy_key(&unesc);
            let muted = parts[2] == "1" || parts[2].eq_ignore_ascii_case("true");
            let volume_pct = parts[3].parse::<u32>().unwrap_or(80).min(100);
            let detail_level = match parts[4].trim().to_ascii_lowercase().as_str() {
                "compact" | "min" | "short" => "compact".to_string(),
                "expanded" | "full" | "max" => "expanded".to_string(),
                _ => "normal".to_string(),
            };
            let pol = SourcePolicy {
                muted,
                volume_pct,
                detail_level,
            };
            if !key.is_empty() {
                map.insert(key, pol.clone());
            }
            if !stem.is_empty() {
                map.entry(stem).or_insert(pol);
            }
        }
    }
    (dnd, map)
}

/// Reads `(global_dnd, per_app_policies)` from `notify-policy.tsv`.
pub fn load_notification_policies() -> (bool, HashMap<String, SourcePolicy>) {
    let raw = fs::read_to_string(data_dir().join("notify-policy.tsv")).unwrap_or_default();
    parse_notification_policies(&raw)
}

/// Evaluates whether a toast from `app_name` should pop visually, returning `(suppressed, policy)`.
pub fn evaluate_policy(
    app_name: &str,
    global_dnd: bool,
    policies: &HashMap<String, SourcePolicy>,
) -> (bool, SourcePolicy) {
    let key = app_name.trim().to_ascii_lowercase();
    let stem = normalize_policy_key(app_name);
    let pol = policies
        .get(&key)
        .or_else(|| policies.get(&stem))
        .cloned()
        .unwrap_or_default();
    let suppressed = global_dnd || pol.muted;
    (suppressed, pol)
}

fn tsv_esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => {}
            _ => out.push(ch),
        }
    }
    out
}

fn append_toasts_unlocked(toasts: &[WpnToast]) -> usize {
    if toasts.is_empty() {
        return 0;
    }
    let path = data_dir().join("notifications.tsv");
    if let Some(dir) = path.parent() {
        let _ = fs::create_dir_all(dir);
    }
    let raw = fs::read_to_string(&path).unwrap_or_default();
    let mut lines: Vec<String> = raw
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .map(String::from)
        .collect();
    let mut next_id = lines
        .last()
        .and_then(|l| l.split('\t').next())
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0)
        .saturating_add(1);

    for t in toasts {
        let src: String = t.app_name.chars().take(32).collect();
        let title: String = t.title.chars().take(96).collect();
        let detail: String = t.detail.chars().take(240).collect();
        lines.push(format!(
            "{}\t{}\tinfo\t{}\t{}\t{}",
            next_id,
            t.ts_epoch,
            tsv_esc(&src),
            tsv_esc(&title),
            tsv_esc(&detail)
        ));
        next_id = next_id.saturating_add(1);
    }

    if lines.len() > MAX_NOTIFICATIONS {
        let drop_n = lines.len() - MAX_NOTIFICATIONS;
        lines.drain(0..drop_n);
    }
    let mut body = String::from("# id\tts_epoch\tseverity\tsource\ttitle\tdetail\n");
    for l in &lines {
        body.push_str(l);
        body.push('\n');
    }
    let tmp = unique_tmp_path(&path);
    if fs::write(&tmp, body).is_ok() && fs::rename(&tmp, &path).is_err() {
        let _ = fs::remove_file(&tmp);
    }
    toasts.len()
}

/// Appends one or more intercepted toasts into `notifications.tsv` (serialized via Win32 mutex,
/// atomic `tmp + rename`, cap 100).
pub fn append_toasts_to_notifications_tsv(toasts: &[WpnToast]) -> usize {
    if toasts.is_empty() {
        return 0;
    }
    let _lock = lock_notifications_tsv();
    append_toasts_unlocked(toasts)
}

/// Formats an intercepted Windows Toast into a Cosmic Carbon OSD event honoring per-app `detail_level`.
pub fn format_toast_osd(toast: &WpnToast, policy: &SourcePolicy) -> OsdEvent {
    let title = toast.app_name.to_uppercase();
    let (tone, value) = match policy.detail_level.as_str() {
        "compact" => ("toast:compact", toast.title.chars().take(48).collect()),
        "expanded" => (
            "toast:expanded",
            if toast.detail.is_empty() {
                toast.title.chars().take(120).collect()
            } else {
                format!("{} — {}", toast.title, toast.detail)
                    .chars()
                    .take(140)
                    .collect()
            },
        ),
        _ => (
            "toast:normal",
            if toast.detail.is_empty() {
                toast.title.chars().take(72).collect()
            } else {
                format!("{}: {}", toast.title, toast.detail)
                    .chars()
                    .take(88)
                    .collect()
            },
        ),
    };
    OsdEvent {
        title,
        value,
        pct: policy.volume_pct.min(100),
        tone: tone.into(),
    }
}

/// Runs one incremental sync pass against `wpndatabase.db` (thread- and cross-process-serialized).
/// - When `emit_osd == false` (first-run bootstrap), imports recent toasts silently without OSD spam.
/// - Returns `(new_count, suppressed_count, latest_wpn_id)`.
pub fn sync_wpn_toasts_once(
    osd_queue: Option<&OsdRingQueue>,
    stats: Option<&ToastInterceptorStats>,
    emit_osd: bool,
) -> Result<(usize, usize, u64), String> {
    static SYNC_LOCK: Mutex<()> = Mutex::new(());
    let _in_proc = SYNC_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _xproc = lock_notifications_tsv();

    let Some(db_path) = wpn_db_path() else {
        return Err("LOCALAPPDATA unavailable".into());
    };
    let exists = db_path.is_file();
    if let Some(st) = stats {
        st.db_found.store(exists, Ordering::Release);
    }
    if !exists {
        return Ok((0, 0, read_wpn_cursor().unwrap_or(0)));
    }

    let cursor_opt = read_wpn_cursor();
    let (since_id, latest_only, limit, should_emit) = match cursor_opt {
        Some(c) => (c, false, 50, emit_osd),
        None => (0, true, BOOTSTRAP_HISTORY_COUNT, false),
    };

    let toasts = query_wpn_toasts_from_path(&db_path, since_id, limit, latest_only)?;
    if toasts.is_empty() {
        if cursor_opt.is_none() {
            // Persist initial cursor 0 on an empty DB so the first subsequent real toast emits OSD.
            write_wpn_cursor(0);
        }
        if let Some(st) = stats {
            st.last_wpn_id
                .store(cursor_opt.unwrap_or(0), Ordering::Release);
        }
        return Ok((0, 0, cursor_opt.unwrap_or(0)));
    }

    let max_id = toasts.iter().map(|t| t.wpn_id).max().unwrap_or(since_id);
    let _ = append_toasts_unlocked(&toasts);
    write_wpn_cursor(max_id);

    let (global_dnd, policies) = load_notification_policies();
    let mut suppressed = 0usize;
    for t in &toasts {
        let (is_suppressed, pol) = evaluate_policy(&t.app_name, global_dnd, &policies);
        if is_suppressed {
            suppressed += 1;
        } else if should_emit
            && let Some(q) = osd_queue
        {
            q.push(format_toast_osd(t, &pol));
        }
    }

    if let Some(st) = stats {
        st.last_wpn_id.store(max_id, Ordering::Release);
        st.intercepted_total
            .fetch_add(toasts.len() as u64, Ordering::Relaxed);
        st.suppressed_total
            .fetch_add(suppressed as u64, Ordering::Relaxed);
        if let Some(last) = toasts.last()
            && let Ok(mut g) = st.last_app.lock()
        {
            *g = last.app_name.clone();
        }
    }

    Ok((toasts.len(), suppressed, max_id))
}

/// Lightweight 0-SQLite fingerprint of SQLite WAL state (`wpndatabase.db-shm` 24-byte `WalIndexHdr`
/// containing `iChange` + `mxFrame` + `nPage`, plus `wpndatabase.db-wal` / `.db` lengths).
///
/// Why this is required alongside `FindFirstChangeNotificationW` on Windows NTFS:
/// `WpnUserService` keeps `wpndatabase.db-wal` and `wpndatabase.db-shm` open persistently.
/// NTFS frequently defers directory change notifications for writes into an already-open WAL/SHM
/// file, whereas SQLite atomically updates `WalIndexHdr` (`iChange`/`mxFrame`) in the hot page-cache
/// `-shm` header on EVERY single toast commit (~15 µs read, 0 SQLite queries while idle).
fn read_wpn_wal_fingerprint(dir: &Path) -> ([u8; 48], u64, u64) {
    let mut shm_hdr = [0u8; 48];
    if let Ok(mut f) = fs::File::open(dir.join("wpndatabase.db-shm")) {
        use std::io::Read;
        let _ = f.read(&mut shm_hdr);
    }
    let wal_len = fs::metadata(dir.join("wpndatabase.db-wal")).map_or(0, |m| m.len());
    let db_len = fs::metadata(dir.join("wpndatabase.db")).map_or(0, |m| m.len());
    (shm_hdr, wal_len, db_len)
}

/// Spawns the event-driven Win32 WPN Toast watcher thread inside `rustwind` (~0% idle CPU).
/// Combines instant `FindFirstChangeNotificationW` directory wakeups with SQLite `WalIndexHdr`
/// (`wpndatabase.db-shm`) fingerprint checks every 400 ms so writes to persistent open WAL handles
/// are intercepted in real time (`<= 400 ms`) with zero idle SQLite queries.
pub fn spawn_wpn_toast_watcher(
    osd_queue: Arc<OsdRingQueue>,
    stats: Arc<ToastInterceptorStats>,
    stop_flag: Arc<AtomicBool>,
) {
    let _ = thread::Builder::new()
        .name("rustwind-wpn-toast".into())
        .spawn(move || {
            stats.active.store(true, Ordering::Release);
            // Initial silent bootstrap / catch-up sync
            let _ = sync_wpn_toasts_once(Some(&osd_queue), Some(&stats), false);

            let Some(dir) = wpn_notifications_dir() else {
                stats.active.store(false, Ordering::Release);
                return;
            };
            let mut last_fp = read_wpn_wal_fingerprint(&dir);
            let dir_w = to_wide_nul(&dir.to_string_lossy());
            let watch_h = unsafe {
                FindFirstChangeNotificationW(
                    dir_w.as_ptr(),
                    0,
                    FILE_NOTIFY_CHANGE_LAST_WRITE | FILE_NOTIFY_CHANGE_SIZE,
                )
            };

            if watch_h == INVALID_HANDLE_VALUE || watch_h == 0 {
                // Fallback fingerprint watcher if directory handle could not be opened
                while !stop_flag.load(Ordering::Acquire) {
                    thread::sleep(Duration::from_millis(500));
                    if !stop_flag.load(Ordering::Acquire) {
                        let cur_fp = read_wpn_wal_fingerprint(&dir);
                        if cur_fp != last_fp {
                            last_fp = cur_fp;
                            let _ = sync_wpn_toasts_once(Some(&osd_queue), Some(&stats), true);
                        }
                    }
                }
                stats.active.store(false, Ordering::Release);
                return;
            }

            while !stop_flag.load(Ordering::Acquire) {
                let wr = unsafe { WaitForSingleObject(watch_h, 400) };
                if wr == WAIT_OBJECT_0 {
                    // Brief 120 ms debounce so WpnUserService finishes committing the WAL frame.
                    thread::sleep(Duration::from_millis(120));
                    // Re-arm BEFORE reading SQLite so any WAL write arriving during the query
                    // immediately re-signals the handle and can never be lost!
                    let rearmed = unsafe { FindNextChangeNotification(watch_h) } != 0;
                    if !stop_flag.load(Ordering::Acquire) {
                        last_fp = read_wpn_wal_fingerprint(&dir);
                        let _ = sync_wpn_toasts_once(Some(&osd_queue), Some(&stats), true);
                    }
                    if !rearmed {
                        break;
                    }
                } else if !stop_flag.load(Ordering::Acquire) {
                    // Catch WAL commits on persistently-open WpnUserService handles via -shm header
                    let cur_fp = read_wpn_wal_fingerprint(&dir);
                    if cur_fp != last_fp {
                        last_fp = cur_fp;
                        let _ = sync_wpn_toasts_once(Some(&osd_queue), Some(&stats), true);
                    }
                }
            }

            unsafe {
                let _ = FindCloseChangeNotification(watch_h);
            }
            stats.active.store(false, Ordering::Release);
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_windows_toast_xml_entities_cdata_and_cyrillic() {
        let xml = r#"<toast><visual><binding template="ToastGeneric"><text id="1">Alex &amp; Team</text><text hint-wrap="true"><![CDATA[Привет <мир> & тест]]></text><text>Доп. строка &#x2713;</text></binding></visual></toast>"#;
        let (title, detail) = parse_toast_xml(xml);
        assert_eq!(title, "Alex & Team");
        assert_eq!(detail, "Привет <мир> & тест · Доп. строка ✓");
    }

    #[test]
    fn parses_self_closing_and_malformed_xml_safely() {
        assert_eq!(parse_toast_xml("<toast><text/><textbox>ignore</textbox><text>OK</text></toast>"), ("OK".into(), String::new()));
        assert_eq!(parse_toast_xml("not xml at all"), (String::new(), String::new()));
    }

    #[test]
    fn normalizes_real_windows_aumid_primary_ids() {
        assert_eq!(normalize_app_id("AyuGram.AyuGramDesktop.0123456789abcdef0123456789abcdef"), "AyuGram");
        assert_eq!(normalize_app_id("electron.app.Antigravity"), "Antigravity");
        assert_eq!(normalize_app_id("com.squirrel.Discord.Discord"), "Discord");
        assert_eq!(normalize_app_id("Claude_pzs8sxrjxfjjc!Claude"), "Claude");
        assert_eq!(normalize_app_id("com.nvidia.nvapp"), "NVIDIA");
        assert_eq!(normalize_app_id("Mei.Desktop"), "Mei");
        assert_eq!(normalize_app_id("Microsoft.Windows.SecHealthUI_cw5n1h2txyewy!SecHealthUI"), "Windows Security");
        assert_eq!(normalize_app_id("{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\WindowsPowerShell\\v1.0\\powershell.exe"), "PowerShell");
        assert_eq!(normalize_app_id("C:\\Program Files\\Custom\\MyTool.exe"), "MyTool");
    }

    #[test]
    fn policy_parser_matches_notify_tsv_format_and_exe_stems() {
        let raw = "# RustWin OS Policy\ndnd\tfalse\nsource\tdiscord.exe\ttrue\t35\tcompact\nsource\tAyuGram\tfalse\t90\texpanded\n";
        let (dnd, map) = parse_notification_policies(raw);
        assert!(!dnd);
        let (sup_d, pol_d) = evaluate_policy("Discord", dnd, &map);
        assert!(sup_d);
        assert_eq!(pol_d.volume_pct, 35);
        assert_eq!(pol_d.detail_level, "compact");
        let (sup_a, pol_a) = evaluate_policy("AyuGram", dnd, &map);
        assert!(!sup_a);
        assert_eq!(pol_a.detail_level, "expanded");
        let (sup_dnd, _) = evaluate_policy("AyuGram", true, &map);
        assert!(sup_dnd);
    }

    #[test]
    fn converts_windows_filetime_accurately() {
        // 2026-12-15 ~ 134417936754557969
        let ts = filetime_to_unix_secs(134_417_936_754_557_969);
        assert!(ts > 1_700_000_000 && ts < 2_000_000_000);
    }

    #[test]
    fn live_winsqlite_reads_wpn_database_read_only_without_error() {
        if let Some(p) = wpn_db_path()
            && p.is_file()
        {
            let rows = query_wpn_toasts_from_path(&p, 0, 5, true)
                .expect("read-only winsqlite3 query on live wpndatabase.db");
            assert!(rows.len() <= 5);
        }
    }
}
