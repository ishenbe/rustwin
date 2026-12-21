//! Declarative Drift & Persistence Guard (`rustwin drift --persistence` & `"drift.status"` IPC).
//!
//! Pure-Win32 (`advapi32.dll`), 0-crate, read-only scanner that checks:
//! 1. Critical OS Policy Drift invariants (PrintScreen Snipping override, HideFileExt,
//!    AllowCrossDeviceClipboard, EnableClipboardHistory, `cbdhsvc\Start != 4`).
//! 2. Persistence Snapshot & Diff (`data_dir()/persistence-baseline.tsv`) across
//!    `HKCU\...\Run`, `HKLM\...\Run`, and `HKLM\...\Image File Execution Options\*\Debugger`.
//! 3. Safe HKCU remediation (`remediate_hkcu_drift()`) with fail-closed `journal::record_before_mutation`.

use std::collections::{BTreeMap, HashMap};
use std::ffi::{OsStr, c_void};
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use crate::journal::{VALUE_ABSENT, record_before_mutation};
use crate::paths::{data_dir, has_no_reparse_in_chain};
use crate::json_escape;

const HKEY_CURRENT_USER: isize = -2147483647i32 as isize;
const HKEY_LOCAL_MACHINE: isize = -2147483646i32 as isize;
const KEY_READ: u32 = 0x0002_0019;
const KEY_WRITE: u32 = 0x0002_0006;
const KEY_WOW64_64KEY: u32 = 0x0100;
const REG_SZ: u32 = 1;
const REG_EXPAND_SZ: u32 = 2;
const REG_DWORD: u32 = 4;
const ERROR_SUCCESS: u32 = 0;
const ERROR_NO_MORE_ITEMS: u32 = 259;

#[link(name = "advapi32")]
unsafe extern "system" {
    fn RegOpenKeyExW(
        hKey: isize,
        lpSubKey: *const u16,
        ulOptions: u32,
        samDesired: u32,
        phkResult: *mut isize,
    ) -> u32;
    fn RegCreateKeyExW(
        hKey: isize,
        lpSubKey: *const u16,
        reserved: u32,
        lpClass: *const u16,
        dwOptions: u32,
        samDesired: u32,
        lpSecurityAttributes: *const c_void,
        phkResult: *mut isize,
        lpdwDisposition: *mut u32,
    ) -> u32;
    fn RegQueryValueExW(
        hKey: isize,
        lpValueName: *const u16,
        lpReserved: *mut u32,
        lpType: *mut u32,
        lpData: *mut u8,
        lpcbData: *mut u32,
    ) -> u32;
    fn RegSetValueExW(
        hKey: isize,
        lpValueName: *const u16,
        reserved: u32,
        dwType: u32,
        lpData: *const u8,
        cbData: u32,
    ) -> u32;
    fn RegEnumKeyExW(
        hKey: isize,
        dwIndex: u32,
        lpName: *mut u16,
        lpcchName: *mut u32,
        lpReserved: *mut u32,
        lpClass: *mut u16,
        lpcchClass: *mut u32,
        lpftLastWriteTime: *mut u64,
    ) -> u32;
    fn RegEnumValueW(
        hKey: isize,
        dwIndex: u32,
        lpValueName: *mut u16,
        lpcchValueName: *mut u32,
        lpReserved: *mut u32,
        lpType: *mut u32,
        lpData: *mut u8,
        lpcbData: *mut u32,
    ) -> u32;
    fn RegCloseKey(hKey: isize) -> u32;
}

struct HKeyGuard(isize);
impl Drop for HKeyGuard {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: Valid HKEY opened/created by advapi32.
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }
}

fn to_wide_checked(s: &str) -> Result<Vec<u16>, String> {
    if s.contains('\0') {
        return Err("registry string contains embedded NUL".into());
    }
    Ok(OsStr::new(s).encode_wide().chain(Some(0)).collect())
}

fn open_key(root: isize, subkey: &str, access: u32) -> Option<HKeyGuard> {
    let w = to_wide_checked(subkey).ok()?;
    let mut h: isize = 0;
    // SAFETY: NUL-terminated UTF-16 subkey on valid predefined root HKEY; wrapped in HKeyGuard.
    let rc = unsafe { RegOpenKeyExW(root, w.as_ptr(), 0, access, &mut h) };
    (rc == ERROR_SUCCESS && h != 0).then_some(HKeyGuard(h))
}

fn query_dword(root: isize, subkey: &str, value_name: &str) -> Option<u32> {
    let h = open_key(root, subkey, KEY_READ | KEY_WOW64_64KEY)?;
    let wname = to_wide_checked(value_name).ok()?;
    let mut kind = 0u32;
    let mut val = 0u32;
    let mut sz = 4u32;
    // SAFETY: Valid HKEY, 4-byte stack output buffer, type and size verified on return.
    let rc = unsafe {
        RegQueryValueExW(
            h.0,
            wname.as_ptr(),
            std::ptr::null_mut(),
            &mut kind,
            (&raw mut val).cast::<u8>(),
            &mut sz,
        )
    };
    (rc == ERROR_SUCCESS && kind == REG_DWORD && sz == 4).then_some(val)
}

fn query_string(root: isize, subkey: &str, value_name: &str) -> Option<String> {
    let h = open_key(root, subkey, KEY_READ | KEY_WOW64_64KEY)?;
    let wname = to_wide_checked(value_name).ok()?;
    let mut kind = 0u32;
    let mut size = 0u32;
    // SAFETY: Size probe on valid HKEY.
    let rc = unsafe {
        RegQueryValueExW(
            h.0,
            wname.as_ptr(),
            std::ptr::null_mut(),
            &mut kind,
            std::ptr::null_mut(),
            &mut size,
        )
    };
    if rc != ERROR_SUCCESS || (kind != REG_SZ && kind != REG_EXPAND_SZ) || size > 64 * 1024 {
        return None;
    }
    let u16_len = (size as usize).div_ceil(2).max(1);
    let mut buf = vec![0u16; u16_len];
    let mut kind2 = 0u32;
    let mut sz = (buf.len() * 2) as u32;
    // SAFETY: Valid HKEY and aligned UTF-16 output buffer.
    let rc2 = unsafe {
        RegQueryValueExW(
            h.0,
            wname.as_ptr(),
            std::ptr::null_mut(),
            &mut kind2,
            buf.as_mut_ptr().cast::<u8>(),
            &mut sz,
        )
    };
    if rc2 != ERROR_SUCCESS || (kind2 != REG_SZ && kind2 != REG_EXPAND_SZ) {
        return None;
    }
    let chars = (sz as usize / 2).min(buf.len());
    let nul = buf[..chars].iter().position(|&c| c == 0).unwrap_or(chars);
    Some(String::from_utf16_lossy(&buf[..nul]))
}

fn hkcu_set_dword(subkey: &str, value_name: &str, val: u32) -> Result<(), String> {
    let wsub = to_wide_checked(subkey)?;
    let wname = to_wide_checked(value_name)?;
    let mut h: isize = 0;
    let mut disp = 0u32;
    // SAFETY: Strictly HKCU key creation wrapped in HKeyGuard.
    let rc = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            wsub.as_ptr(),
            0,
            std::ptr::null(),
            0,
            KEY_WRITE | KEY_READ,
            std::ptr::null(),
            &mut h,
            &mut disp,
        )
    };
    if rc != ERROR_SUCCESS || h == 0 {
        return Err(format!("RegCreateKeyExW(HKCU\\{subkey}) failed: {rc}"));
    }
    let guard = HKeyGuard(h);
    // SAFETY: Valid HKCU handle and 4-byte DWORD value.
    let rc2 = unsafe {
        RegSetValueExW(
            guard.0,
            wname.as_ptr(),
            0,
            REG_DWORD,
            (&raw const val).cast::<u8>(),
            4,
        )
    };
    if rc2 == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(format!("RegSetValueExW(HKCU\\{subkey}\\{value_name}) failed: {rc2}"))
    }
}

fn enum_run_values(root: isize, subkey: &str, location_label: &str) -> Vec<PersistenceEntry> {
    let Some(h) = open_key(root, subkey, KEY_READ | KEY_WOW64_64KEY) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for idx in 0u32..512 {
        let mut name_buf = [0u16; 256];
        let mut name_len = name_buf.len() as u32;
        let mut data_buf = [0u16; 1024];
        let mut data_bytes = (data_buf.len() * 2) as u32;
        let mut kind = 0u32;
        // SAFETY: Valid HKEY and writable UTF-16 name/data buffers.
        let rc = unsafe {
            RegEnumValueW(
                h.0,
                idx,
                name_buf.as_mut_ptr(),
                &mut name_len,
                std::ptr::null_mut(),
                &mut kind,
                data_buf.as_mut_ptr().cast::<u8>(),
                &mut data_bytes,
            )
        };
        if rc == ERROR_NO_MORE_ITEMS {
            break;
        }
        if rc != ERROR_SUCCESS || (kind != REG_SZ && kind != REG_EXPAND_SZ) {
            continue;
        }
        let n_chars = (name_len as usize).min(name_buf.len());
        let name = String::from_utf16_lossy(&name_buf[..n_chars]);
        let d_chars = (data_bytes as usize / 2).min(data_buf.len());
        let nul = data_buf[..d_chars]
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(d_chars);
        let command = String::from_utf16_lossy(&data_buf[..nul]);
        out.push(PersistenceEntry {
            location: location_label.to_string(),
            name,
            command,
        });
    }
    out
}

fn enum_ifeo_debuggers() -> Vec<PersistenceEntry> {
    const IFEO_SUBKEY: &str =
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
    let Some(h) = open_key(HKEY_LOCAL_MACHINE, IFEO_SUBKEY, KEY_READ | KEY_WOW64_64KEY) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for idx in 0u32..4096 {
        let mut name_buf = [0u16; 256];
        let mut name_len = name_buf.len() as u32;
        // SAFETY: Valid HKEY and writable UTF-16 buffer.
        let rc = unsafe {
            RegEnumKeyExW(
                h.0,
                idx,
                name_buf.as_mut_ptr(),
                &mut name_len,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if rc == ERROR_NO_MORE_ITEMS {
            break;
        }
        if rc != ERROR_SUCCESS {
            continue;
        }
        let n_chars = (name_len as usize).min(name_buf.len());
        let exe_key = String::from_utf16_lossy(&name_buf[..n_chars]);
        if exe_key.is_empty() {
            continue;
        }
        let full_sub = format!(r"{IFEO_SUBKEY}\{exe_key}");
        if let Some(dbg) = query_string(HKEY_LOCAL_MACHINE, &full_sub, "Debugger") {
            let trimmed = dbg.trim().to_string();
            if !trimmed.is_empty() {
                out.push(PersistenceEntry {
                    location: format!(r"HKLM\IFEO\{exe_key}"),
                    name: "Debugger".to_string(),
                    command: trimmed,
                });
            }
        }
    }
    out
}

/// Single OS policy drift check result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyDriftItem {
    pub id: &'static str,
    pub scope: &'static str, // "hkcu" | "hklm"
    pub path: &'static str,
    pub value_name: &'static str,
    pub expected: &'static str,
    pub current: String,
    pub ok: bool,
    pub auto_fixable: bool,
}

/// Single Run / IFEO Debugger persistence entry.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct PersistenceEntry {
    pub location: String,
    pub name: String,
    pub command: String,
}

/// Combined Declarative Drift & Persistence Guard report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriftReport {
    pub policy_total: usize,
    pub policy_passed: usize,
    pub policy_drifted: usize,
    pub hkcu_drifted: usize,
    pub hklm_drifted: usize,
    pub policies: Vec<PolicyDriftItem>,
    pub persistence_total: usize,
    pub baseline_initialized: bool,
    pub baseline_error: Option<String>,
    pub new_persistence: Vec<PersistenceEntry>,
}

impl DriftReport {
    /// Compact zero-dependency JSON representation for IPC (`"drift.status"`) and CLI `--json`.
    pub fn to_json(&self) -> String {
        let pols: Vec<String> = self
            .policies
            .iter()
            .map(|p| {
                format!(
                    "{{\"id\":\"{}\",\"scope\":\"{}\",\"path\":\"{}\",\"value\":\"{}\",\"expected\":\"{}\",\"current\":\"{}\",\"ok\":{},\"auto_fixable\":{}}}",
                    json_escape(p.id),
                    json_escape(p.scope),
                    json_escape(p.path),
                    json_escape(p.value_name),
                    json_escape(p.expected),
                    json_escape(&p.current),
                    p.ok,
                    p.auto_fixable,
                )
            })
            .collect();
        let added: Vec<String> = self
            .new_persistence
            .iter()
            .map(|e| {
                format!(
                    "{{\"location\":\"{}\",\"name\":\"{}\",\"command\":\"{}\"}}",
                    json_escape(&e.location),
                    json_escape(&e.name),
                    json_escape(&e.command),
                )
            })
            .collect();
        let err_json = match &self.baseline_error {
            Some(e) => format!("\"{}\"", json_escape(e)),
            None => "null".to_string(),
        };
        format!(
            "{{\"ok\":true,\"policy_total\":{},\"policy_passed\":{},\"policy_drifted\":{},\"hkcu_drifted\":{},\"hklm_drifted\":{},\"persistence_total\":{},\"persistence_new_count\":{},\"baseline_initialized\":{},\"baseline_error\":{},\"policies\":[{}],\"new_persistence\":[{}]}}",
            self.policy_total,
            self.policy_passed,
            self.policy_drifted,
            self.hkcu_drifted,
            self.hklm_drifted,
            self.persistence_total,
            self.new_persistence.len(),
            self.baseline_initialized,
            err_json,
            pols.join(","),
            added.join(","),
        )
    }

    /// Formats a clean human-readable report in English (`ru = false`) or Russian (`ru = true`).
    pub fn format_human(&self, ru: bool) -> String {
        let mut out = String::new();
        if ru {
            out.push_str("=== RustWin OS: Контроль дрейфа и автозагрузки ===\n");
            out.push_str(&format!(
                "Политики ОС: {}/{} OK (дрейф HKCU={}, HKLM={})\n",
                self.policy_passed, self.policy_total, self.hkcu_drifted, self.hklm_drifted
            ));
        } else {
            out.push_str("=== RustWin OS: Declarative Drift & Persistence Guard ===\n");
            out.push_str(&format!(
                "OS Policies: {}/{} OK (HKCU drift={}, HKLM drift={})\n",
                self.policy_passed, self.policy_total, self.hkcu_drifted, self.hklm_drifted
            ));
        }
        for p in &self.policies {
            let tag = if p.ok { "OK   " } else { "DRIFT" };
            out.push_str(&format!(
                "  [{tag}] [{}] {}: {} (expected: {})\n",
                p.scope.to_uppercase(),
                p.id,
                p.current,
                p.expected
            ));
        }
        if ru {
            out.push_str(&format!(
                "\nАвтозагрузка и IFEO: всего {} записей | новых: {}{}\n",
                self.persistence_total,
                self.new_persistence.len(),
                if self.baseline_initialized {
                    " (базовый снимок создан)"
                } else {
                    ""
                }
            ));
        } else {
            out.push_str(&format!(
                "\nPersistence (Run + IFEO): {} total | {} new{}\n",
                self.persistence_total,
                self.new_persistence.len(),
                if self.baseline_initialized {
                    " (baseline initialized)"
                } else {
                    ""
                }
            ));
        }
        if let Some(ref err) = self.baseline_error {
            if ru {
                out.push_str(&format!("  [WARN] Ошибка базового снимка (файл не перезаписан): {err}\n"));
            } else {
                out.push_str(&format!("  [WARN] Baseline error (file preserved, not overwritten): {err}\n"));
            }
        }
        for e in &self.new_persistence {
            out.push_str(&format!(
                "  [NEW ] {} | {} => {}\n",
                e.location, e.name, e.command
            ));
        }
        out
    }
}

fn extract_json_objects_in_array<'a>(json: &'a str, key: &str) -> Vec<&'a str> {
    let pat = format!("\"{key}\":[");
    let Some(start) = json.find(&pat).map(|p| p + pat.len()) else {
        return Vec::new();
    };
    let rest = &json[start..];
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut in_str = false;
    let mut esc = false;
    let mut obj_start: Option<usize> = None;
    for (idx, ch) in rest.char_indices() {
        if in_str {
            if esc {
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => in_str = true,
            '{' => {
                if depth == 0 {
                    obj_start = Some(idx);
                }
                depth += 1;
            }
            '}' => {
                depth = depth.saturating_sub(1);
                if depth == 0
                    && let Some(s) = obj_start.take()
                {
                    out.push(&rest[s..=idx]);
                }
            }
            ']' if depth == 0 => break,
            _ => {}
        }
    }
    out
}

/// Formats a `"drift.status"` JSON payload from `rustwind` IPC into the same human-readable report
/// as `DriftReport::format_human`, returning `(formatted_text, has_issues)`.
pub fn format_drift_json_human(json: &str, ru: bool) -> Option<(String, bool)> {
    use crate::ipc::{ipc_get_bool, ipc_get_str, ipc_get_u64};
    if ipc_get_bool(json, "ok") != Some(true) {
        return None;
    }
    let policy_total = ipc_get_u64(json, "policy_total")? as usize;
    let policy_passed = ipc_get_u64(json, "policy_passed").unwrap_or(0) as usize;
    let policy_drifted = ipc_get_u64(json, "policy_drifted").unwrap_or(0) as usize;
    let hkcu_drifted = ipc_get_u64(json, "hkcu_drifted").unwrap_or(0) as usize;
    let hklm_drifted = ipc_get_u64(json, "hklm_drifted").unwrap_or(0) as usize;
    let persistence_total = ipc_get_u64(json, "persistence_total").unwrap_or(0) as usize;
    let persistence_new = ipc_get_u64(json, "persistence_new_count").unwrap_or(0) as usize;
    let baseline_initialized = ipc_get_bool(json, "baseline_initialized").unwrap_or(false);
    let baseline_error = ipc_get_str(json, "baseline_error");

    let mut out = String::new();
    if ru {
        out.push_str("=== RustWin OS: Контроль дрейфа и автозагрузки ===\n");
        out.push_str(&format!(
            "Политики ОС: {policy_passed}/{policy_total} OK (дрейф HKCU={hkcu_drifted}, HKLM={hklm_drifted})\n"
        ));
    } else {
        out.push_str("=== RustWin OS: Declarative Drift & Persistence Guard ===\n");
        out.push_str(&format!(
            "OS Policies: {policy_passed}/{policy_total} OK (HKCU drift={hkcu_drifted}, HKLM drift={hklm_drifted})\n"
        ));
    }
    for obj in extract_json_objects_in_array(json, "policies") {
        let id = ipc_get_str(obj, "id").unwrap_or_default();
        let scope = ipc_get_str(obj, "scope").unwrap_or_default();
        let current = ipc_get_str(obj, "current").unwrap_or_default();
        let expected = ipc_get_str(obj, "expected").unwrap_or_default();
        let ok = ipc_get_bool(obj, "ok").unwrap_or(false);
        let tag = if ok { "OK   " } else { "DRIFT" };
        out.push_str(&format!(
            "  [{tag}] [{}] {id}: {current} (expected: {expected})\n",
            scope.to_uppercase()
        ));
    }
    if ru {
        out.push_str(&format!(
            "\nАвтозагрузка и IFEO: всего {persistence_total} записей | новых: {persistence_new}{}\n",
            if baseline_initialized {
                " (базовый снимок создан)"
            } else {
                ""
            }
        ));
    } else {
        out.push_str(&format!(
            "\nPersistence (Run + IFEO): {persistence_total} total | {persistence_new} new{}\n",
            if baseline_initialized {
                " (baseline initialized)"
            } else {
                ""
            }
        ));
    }
    if let Some(ref err) = baseline_error {
        if ru {
            out.push_str(&format!(
                "  [WARN] Ошибка базового снимка (файл не перезаписан): {err}\n"
            ));
        } else {
            out.push_str(&format!(
                "  [WARN] Baseline error (file preserved, not overwritten): {err}\n"
            ));
        }
    }
    for obj in extract_json_objects_in_array(json, "new_persistence") {
        let loc = ipc_get_str(obj, "location").unwrap_or_default();
        let name = ipc_get_str(obj, "name").unwrap_or_default();
        let cmd = ipc_get_str(obj, "command").unwrap_or_default();
        out.push_str(&format!("  [NEW ] {loc} | {name} => {cmd}\n"));
    }
    let has_issues = policy_drifted > 0 || persistence_new > 0 || baseline_error.is_some();
    Some((out, has_issues))
}

pub fn persistence_baseline_path() -> PathBuf {
    data_dir().join("persistence-baseline.tsv")
}

fn escape_tsv(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c => out.push(c),
        }
    }
    out
}

fn unescape_tsv(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('t') => out.push('\t'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn encode_persistence_tsv(entries: &[PersistenceEntry]) -> String {
    let mut out = String::from("# location\tname\tcommand\n");
    for e in entries {
        out.push_str(&format!(
            "{}\t{}\t{}\n",
            escape_tsv(&e.location),
            escape_tsv(&e.name),
            escape_tsv(&e.command)
        ));
    }
    out
}

fn parse_persistence_tsv(raw: &str) -> Vec<PersistenceEntry> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let mut parts = t.splitn(3, '\t');
        if let (Some(loc), Some(name), Some(cmd)) = (parts.next(), parts.next(), parts.next()) {
            out.push(PersistenceEntry {
                location: unescape_tsv(loc),
                name: unescape_tsv(name),
                command: unescape_tsv(cmd),
            });
        }
    }
    out
}

/// Pure diff: returns every live persistence entry that is either newly added or whose command
/// changed relative to the saved baseline.
pub fn diff_persistence(
    baseline: &[PersistenceEntry],
    current: &[PersistenceEntry],
) -> Vec<PersistenceEntry> {
    let mut base_map: HashMap<(String, String), String> = HashMap::with_capacity(baseline.len());
    for e in baseline {
        base_map.insert(
            (e.location.to_ascii_lowercase(), e.name.to_ascii_lowercase()),
            e.command.clone(),
        );
    }
    let mut added = Vec::new();
    for e in current {
        let key = (e.location.to_ascii_lowercase(), e.name.to_ascii_lowercase());
        match base_map.get(&key) {
            Some(prev_cmd) if prev_cmd == &e.command => {}
            _ => added.push(e.clone()),
        }
    }
    added.sort();
    added
}

/// Enumerates live Run (HKCU + HKLM) and IFEO Debugger persistence entries.
pub fn enumerate_live_persistence() -> Vec<PersistenceEntry> {
    let mut entries = Vec::new();
    entries.extend(enum_run_values(
        HKEY_CURRENT_USER,
        r"Software\Microsoft\Windows\CurrentVersion\Run",
        r"HKCU\Run",
    ));
    entries.extend(enum_run_values(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        r"HKLM\Run",
    ));
    entries.extend(enum_ifeo_debuggers());
    // Deduplicate deterministically via BTreeMap
    let mut dedup: BTreeMap<(String, String), PersistenceEntry> = BTreeMap::new();
    for e in entries {
        let key = (e.location.to_ascii_lowercase(), e.name.to_ascii_lowercase());
        dedup.insert(key, e);
    }
    dedup.into_values().collect()
}

fn write_persistence_baseline_at(path: &Path, entries: &[PersistenceEntry]) -> Result<usize, String> {
    if !has_no_reparse_in_chain(path) {
        return Err("refusing to write persistence baseline through reparse point".into());
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("create baseline dir {}: {e}", parent.display()))?;
    }
    let tmp = path.with_extension(format!("tsv.{}.tmp", std::process::id()));
    if !has_no_reparse_in_chain(&tmp) {
        return Err("refusing to write persistence baseline tmp through reparse point".into());
    }
    fs::write(&tmp, encode_persistence_tsv(entries))
        .map_err(|e| format!("write baseline tmp {}: {e}", tmp.display()))?;
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("commit persistence baseline {}: {e}", path.display()));
    }
    Ok(entries.len())
}

/// Atomically saves the current live Run + IFEO persistence entries as the new baseline.
pub fn save_persistence_baseline() -> Result<usize, String> {
    let entries = enumerate_live_persistence();
    write_persistence_baseline_at(&persistence_baseline_path(), &entries)
}

/// Returns `true` when an absent `PrintScreenKeyForSnippingEnabled` registry value means
/// Snipping Tool PrintScreen override is OFF (`0`).
///
/// Since KB5027303 on Windows 11 (`build >= 22000`), an absent value defaults to ON (`1`),
/// whereas on Windows 10 (`build < 22000`) an absent value defaults to OFF (`0`).
fn print_screen_absent_is_off(build: u32) -> bool {
    build < 22_000
}

fn is_printscreen_snipping_off_for_build(val: Option<u32>, build: u32) -> bool {
    match val {
        Some(0) => true,
        None => print_screen_absent_is_off(build),
        Some(_) => false,
    }
}

fn is_printscreen_snipping_off(val: Option<u32>) -> bool {
    is_printscreen_snipping_off_for_build(val, crate::nt_basis::windows_build_number())
}

fn scan_os_policies() -> Vec<PolicyDriftItem> {
    let mut items = Vec::with_capacity(5);
    let os_build = crate::nt_basis::windows_build_number();

    // 1. PrintScreenKeyForSnippingEnabled == 0 (on Win10 absent defaults to 0; on Win11 KB5027303+ absent defaults to 1/ON)
    let prtscr = query_dword(
        HKEY_CURRENT_USER,
        r"Control Panel\Keyboard",
        "PrintScreenKeyForSnippingEnabled",
    );
    items.push(PolicyDriftItem {
        id: "printscreen_snipping_off",
        scope: "hkcu",
        path: r"HKCU\Control Panel\Keyboard",
        value_name: "PrintScreenKeyForSnippingEnabled",
        expected: if print_screen_absent_is_off(os_build) {
            "0 (or absent)"
        } else {
            "0"
        },
        current: prtscr.map_or_else(|| VALUE_ABSENT.into(), |v| v.to_string()),
        ok: is_printscreen_snipping_off_for_build(prtscr, os_build),
        auto_fixable: true,
    });

    // 2. HideFileExt == 0
    let hide_ext = query_dword(
        HKEY_CURRENT_USER,
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
        "HideFileExt",
    );
    items.push(PolicyDriftItem {
        id: "show_file_extensions",
        scope: "hkcu",
        path: r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
        value_name: "HideFileExt",
        expected: "0",
        current: hide_ext.map_or_else(|| VALUE_ABSENT.into(), |v| v.to_string()),
        ok: hide_ext == Some(0),
        auto_fixable: true,
    });

    // 3. AllowCrossDeviceClipboard == 0 (HKLM policy)
    let cross_clip = query_dword(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Policies\Microsoft\Windows\System",
        "AllowCrossDeviceClipboard",
    );
    items.push(PolicyDriftItem {
        id: "cross_device_clipboard_off",
        scope: "hklm",
        path: r"HKLM\SOFTWARE\Policies\Microsoft\Windows\System",
        value_name: "AllowCrossDeviceClipboard",
        expected: "0",
        current: cross_clip.map_or_else(|| VALUE_ABSENT.into(), |v| v.to_string()),
        ok: cross_clip == Some(0),
        auto_fixable: false,
    });

    // 4. EnableClipboardHistory == 1 (HKCU)
    let clip_hist = query_dword(
        HKEY_CURRENT_USER,
        r"Software\Microsoft\Clipboard",
        "EnableClipboardHistory",
    );
    items.push(PolicyDriftItem {
        id: "clipboard_history_on",
        scope: "hkcu",
        path: r"HKCU\Software\Microsoft\Clipboard",
        value_name: "EnableClipboardHistory",
        expected: "1",
        current: clip_hist.map_or_else(|| VALUE_ABSENT.into(), |v| v.to_string()),
        ok: clip_hist == Some(1),
        auto_fixable: true,
    });

    // 5. cbdhsvc\Start != 4 (HKLM service start type)
    let cbdh_start = query_dword(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Services\cbdhsvc",
        "Start",
    );
    items.push(PolicyDriftItem {
        id: "cbdhsvc_not_disabled",
        scope: "hklm",
        path: r"HKLM\SYSTEM\CurrentControlSet\Services\cbdhsvc",
        value_name: "Start",
        expected: "!= 4",
        current: cbdh_start.map_or_else(|| VALUE_ABSENT.into(), |v| v.to_string()),
        ok: cbdh_start != Some(4),
        auto_fixable: false,
    });

    items
}

fn scan_drift_with_baseline_path(baseline_path: &Path) -> DriftReport {
    let policies = scan_os_policies();
    let policy_total = policies.len();
    let policy_passed = policies.iter().filter(|p| p.ok).count();
    let policy_drifted = policy_total.saturating_sub(policy_passed);
    let hkcu_drifted = policies
        .iter()
        .filter(|p| !p.ok && p.scope == "hkcu")
        .count();
    let hklm_drifted = policies
        .iter()
        .filter(|p| !p.ok && p.scope == "hklm")
        .count();

    let live_persistence = enumerate_live_persistence();
    let persistence_total = live_persistence.len();
    let (baseline_initialized, new_persistence, baseline_error) =
        match fs::read_to_string(baseline_path) {
            Ok(raw) => {
                let base = parse_persistence_tsv(&raw);
                (false, diff_persistence(&base, &live_persistence), None)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                match write_persistence_baseline_at(baseline_path, &live_persistence) {
                    Ok(_) => (true, Vec::new(), None),
                    Err(we) => (
                        false,
                        Vec::new(),
                        Some(format!("failed to initialize baseline: {we}")),
                    ),
                }
            }
            Err(e) => (
                false,
                Vec::new(),
                Some(format!("failed to read baseline ({:?}): {e}", e.kind())),
            ),
        };

    DriftReport {
        policy_total,
        policy_passed,
        policy_drifted,
        hkcu_drifted,
        hklm_drifted,
        policies,
        persistence_total,
        baseline_initialized,
        baseline_error,
        new_persistence,
    }
}

/// Performs a full read-only OS Policy Drift & Persistence Guard scan (initializing
/// `data_dir()/persistence-baseline.tsv` atomically on first run).
pub fn scan_drift() -> DriftReport {
    scan_drift_with_baseline_path(&persistence_baseline_path())
}

/// Safely remediates drifted HKCU policy keys (`PrintScreenKeyForSnippingEnabled=0`,
/// `HideFileExt=0`, `EnableClipboardHistory=1`), journaling every prior value fail-closed
/// via `journal::record_before_mutation` BEFORE touching the registry.
pub fn remediate_hkcu_drift() -> Result<usize, String> {
    const SAFE_HKCU_POLICIES: &[(&str, &str, u32)] = &[
        (
            r"Control Panel\Keyboard",
            "PrintScreenKeyForSnippingEnabled",
            0,
        ),
        (
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
            "HideFileExt",
            0,
        ),
        (
            r"Software\Microsoft\Clipboard",
            "EnableClipboardHistory",
            1,
        ),
    ];

    let mut fixed = 0usize;
    for &(subkey, val_name, desired) in SAFE_HKCU_POLICIES {
        let cur = query_dword(HKEY_CURRENT_USER, subkey, val_name);
        if cur == Some(desired)
            || (val_name == "PrintScreenKeyForSnippingEnabled"
                && is_printscreen_snipping_off(cur))
        {
            continue;
        }
        let target = format!(r"HKCU\{subkey}\{val_name}");
        let (btype, bval) = match cur {
            Some(v) => ("REG_DWORD", v.to_string()),
            None => ("ABSENT", VALUE_ABSENT.to_string()),
        };
        record_before_mutation(
            "drift",
            "reg_set_dword",
            &target,
            btype,
            &bval,
            &desired.to_string(),
        )?;
        hkcu_set_dword(subkey, val_name, desired)?;
        fixed += 1;
    }
    Ok(fixed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persistence_diff_detects_new_run_and_ifeo_entries_and_command_changes() {
        let baseline = vec![
            PersistenceEntry {
                location: r"HKCU\Run".into(),
                name: "OneApp".into(),
                command: r"C:\Apps\one.exe".into(),
            },
            PersistenceEntry {
                location: r"HKLM\IFEO\resmon.exe".into(),
                name: "Debugger".into(),
                command: r"C:\Tools\taskmgr.exe".into(),
            },
        ];
        let current = vec![
            PersistenceEntry {
                location: r"HKCU\Run".into(),
                name: "oneapp".into(), // case-insensitive match, same command -> unchanged
                command: r"C:\Apps\one.exe".into(),
            },
            PersistenceEntry {
                location: r"HKLM\Run".into(),
                name: "SneakyHelper".into(),
                command: r"C:\Temp\sneaky.exe --silent".into(),
            },
            PersistenceEntry {
                location: r"HKLM\IFEO\resmon.exe".into(),
                name: "Debugger".into(),
                command: r"C:\Tools\other.exe".into(), // changed debugger -> flagged
            },
            PersistenceEntry {
                location: r"HKLM\IFEO\notepad.exe".into(),
                name: "Debugger".into(),
                command: r"C:\Tools\pad.exe".into(), // newly added IFEO -> flagged
            },
        ];

        let diff = diff_persistence(&baseline, &current);
        assert_eq!(diff.len(), 3);
        assert!(diff.iter().any(|e| e.name == "SneakyHelper" && e.location == r"HKLM\Run"));
        assert!(diff.iter().any(|e| e.location == r"HKLM\IFEO\resmon.exe"));
        assert!(diff.iter().any(|e| e.location == r"HKLM\IFEO\notepad.exe"));
    }

    #[test]
    fn persistence_tsv_roundtrips_backslashes_and_tabs() {
        let entries = vec![PersistenceEntry {
            location: r"HKCU\Run".into(),
            name: "My\tApp".into(),
            command: "\"C:\\Program Files\\App\\app.exe\" --arg".into(),
        }];
        let encoded = encode_persistence_tsv(&entries);
        let decoded = parse_persistence_tsv(&encoded);
        assert_eq!(decoded, entries);
    }

    #[test]
    fn drift_report_json_and_human_formatting_are_valid() {
        let report = DriftReport {
            policy_total: 2,
            policy_passed: 1,
            policy_drifted: 1,
            hkcu_drifted: 1,
            hklm_drifted: 0,
            policies: vec![
                PolicyDriftItem {
                    id: "show_file_extensions",
                    scope: "hkcu",
                    path: r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
                    value_name: "HideFileExt",
                    expected: "0",
                    current: "1".into(),
                    ok: false,
                    auto_fixable: true,
                },
                PolicyDriftItem {
                    id: "cbdhsvc_not_disabled",
                    scope: "hklm",
                    path: r"HKLM\SYSTEM\CurrentControlSet\Services\cbdhsvc",
                    value_name: "Start",
                    expected: "!= 4",
                    current: "3".into(),
                    ok: true,
                    auto_fixable: false,
                },
            ],
            persistence_total: 4,
            baseline_initialized: false,
            baseline_error: None,
            new_persistence: vec![PersistenceEntry {
                location: r"HKCU\Run".into(),
                name: "TestEntry".into(),
                command: "\"C:\\App\\test.exe\"".into(),
            }],
        };

        let json = report.to_json();
        assert!(json.starts_with('{') && json.ends_with('}'));
        assert!(json.contains("\"ok\":true"));
        assert!(json.contains("\"policy_drifted\":1"));
        assert!(json.contains("\"persistence_new_count\":1"));
        assert!(json.contains("\"TestEntry\""));

        let (from_ipc, has_issues) =
            format_drift_json_human(&json, false).expect("format from ipc json");
        assert!(has_issues);
        assert!(from_ipc.contains("show_file_extensions"));
        assert!(from_ipc.contains("TestEntry"));

        let en = report.format_human(false);
        assert!(en.contains("show_file_extensions"));
        assert!(en.contains("TestEntry"));
        let ru = report.format_human(true);
        assert!(ru.contains("Контроль дрейфа"));
        assert!(ru.contains("TestEntry"));
    }

    #[test]
    fn live_scan_drift_initializes_temp_baseline_without_crashing() {
        let dir = std::env::temp_dir().join(format!(
            "rustwin_drift_test_{}",
            std::process::id()
        ));
        let _ = fs::create_dir_all(&dir);
        let base_path = dir.join("persistence-baseline.tsv");
        let _ = fs::remove_file(&base_path);

        let first = scan_drift_with_baseline_path(&base_path);
        assert_eq!(first.policy_total, 5);
        assert!(first.baseline_initialized);
        assert!(first.new_persistence.is_empty());
        assert!(base_path.is_file());

        let second = scan_drift_with_baseline_path(&base_path);
        assert_eq!(second.policy_total, 5);
        assert!(!second.baseline_initialized);

        let _ = fs::remove_file(&base_path);
        let _ = fs::remove_dir(&dir);
    }

    #[test]
    fn corrupt_baseline_is_never_overwritten_and_surfaces_error() {
        let dir = std::env::temp_dir().join(format!(
            "rustwin_drift_corrupt_{}",
            std::process::id()
        ));
        let _ = fs::create_dir_all(&dir);
        let base_path = dir.join("persistence-baseline.tsv");
        let corrupt_bytes: &[u8] = &[0xFF, 0xFE, 0x00, b'b', b'a', b'd'];
        fs::write(&base_path, corrupt_bytes).expect("write invalid utf8 baseline");

        let rep = scan_drift_with_baseline_path(&base_path);
        assert!(!rep.baseline_initialized, "must not re-initialize over unreadable file");
        assert!(
            rep.baseline_error.is_some(),
            "must surface baseline_error instead of failing open"
        );
        let after_bytes = fs::read(&base_path).expect("read preserved corrupt baseline");
        assert_eq!(after_bytes, corrupt_bytes, "corrupt baseline must never be overwritten");

        let _ = fs::remove_file(&base_path);
        let _ = fs::remove_dir(&dir);
    }

    #[test]
    fn printscreen_snipping_absent_policy_depends_on_windows_build() {
        // Windows 10 (build < 22000): absent means OFF (0).
        for win10_build in [19_041u32, 19_045] {
            assert!(print_screen_absent_is_off(win10_build));
            assert!(is_printscreen_snipping_off_for_build(None, win10_build));
            assert!(is_printscreen_snipping_off_for_build(Some(0), win10_build));
            assert!(!is_printscreen_snipping_off_for_build(Some(1), win10_build));
        }

        // Windows 11 (build >= 22000, KB5027303+): absent means ON (1), so only explicit 0 is OFF.
        for win11_build in [22_000u32, 22_631, 26_100] {
            assert!(!print_screen_absent_is_off(win11_build));
            assert!(!is_printscreen_snipping_off_for_build(None, win11_build));
            assert!(is_printscreen_snipping_off_for_build(Some(0), win11_build));
            assert!(!is_printscreen_snipping_off_for_build(Some(1), win11_build));
        }

        // Live wrapper matches `!is_windows_11()` for absent values.
        assert_eq!(
            is_printscreen_snipping_off(None),
            !crate::nt_basis::is_windows_11()
        );
        assert!(is_printscreen_snipping_off(Some(0)));
        assert!(!is_printscreen_snipping_off(Some(1)));
    }
}
