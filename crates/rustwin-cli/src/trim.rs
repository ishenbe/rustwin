//! Zero-regret HKCU-only `rustwin trim` engine (`--dry-run` default, `--apply`, `--undo`, `--status`).
//!
//! Safety invariants:
//! - Default invocation performs ZERO writes (read-only `--dry-run`).
//! - Mutations are restricted to the narrow verified HKCU allowlist (`TRIM_ALLOWLIST`).
//! - `SACRED_DENYLIST` is the single source of truth shared with `doctor_guard.rs`; unit tests prove
//!   zero intersection between `TRIM_ALLOWLIST` and `SACRED_DENYLIST`.
//! - Every apply appends and `sync_all()`s exact prior state (`ABSENT` vs `DWORD:<val>`) into
//!   `<data_dir>/trim-transactions.tsv` BEFORE touching the registry, and aborts immediately if
//!   journal persistence fails.
//! - Every applied write is read back to confirm it equals the target `REG_DWORD`.
//! - `--undo` checks live state before restoring; user edits made after apply are never clobbered
//!   and are reported as `[CONFLICT-PRESERVED]`.

use std::collections::HashMap;
use std::ffi::OsStr;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use rustwin_vram::json_escape;
use rustwin_vram::paths::{data_dir, has_no_reparse_in_chain};

const HKEY_CURRENT_USER: isize = -2_147_483_647;
const KEY_READ: u32 = 0x0002_0019;
const KEY_SET_VALUE: u32 = 0x0002;
const REG_OPTION_NON_VOLATILE: u32 = 0;
const REG_DWORD: u32 = 4;

const ERROR_SUCCESS: i32 = 0;
const ERROR_FILE_NOT_FOUND: i32 = 2;
const ERROR_PATH_NOT_FOUND: i32 = 3;

#[link(name = "advapi32")]
unsafe extern "system" {
    fn RegOpenKeyExW(
        hKey: isize,
        lpSubKey: *const u16,
        ulOptions: u32,
        samDesired: u32,
        phkResult: *mut isize,
    ) -> i32;
    fn RegCreateKeyExW(
        hKey: isize,
        lpSubKey: *const u16,
        Reserved: u32,
        lpClass: *mut u16,
        dwOptions: u32,
        samDesired: u32,
        lpSecurityAttributes: *const std::ffi::c_void,
        phkResult: *mut isize,
        lpdwDisposition: *mut u32,
    ) -> i32;
    fn RegQueryValueExW(
        hKey: isize,
        lpValueName: *const u16,
        lpReserved: *mut u32,
        lpType: *mut u32,
        lpData: *mut u8,
        lpcbData: *mut u32,
    ) -> i32;
    fn RegSetValueExW(
        hKey: isize,
        lpValueName: *const u16,
        Reserved: u32,
        dwType: u32,
        lpData: *const u8,
        cbData: u32,
    ) -> i32;
    fn RegDeleteValueW(hKey: isize, lpValueName: *const u16) -> i32;
    fn RegCloseKey(hKey: isize) -> i32;
}

struct HkeyGuard(isize);
impl Drop for HkeyGuard {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: Handle was returned by a successful RegOpenKeyExW/RegCreateKeyExW call.
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }
}

fn to_wide_nul(s: &str) -> Result<Vec<u16>, String> {
    if s.contains('\0') {
        return Err("registry path/value contains embedded NUL byte".into());
    }
    Ok(OsStr::new(s).encode_wide().chain(Some(0)).collect())
}

fn split_hkcu_subkey(key: &str) -> Result<&str, String> {
    let Some((hive, sub)) = key.split_once('\\') else {
        return Err(format!("refusing non-HKCU registry key: {key}"));
    };
    if !hive.eq_ignore_ascii_case("HKCU") && !hive.eq_ignore_ascii_case("HKEY_CURRENT_USER") {
        return Err(format!("refusing non-HKCU hive in key: {key}"));
    }
    if sub.is_empty() {
        return Err(format!("refusing empty HKCU subkey: {key}"));
    }
    Ok(sub)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrimEntry {
    pub key: &'static str,
    pub value: &'static str,
    pub target_value: u32,
    pub label: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SacredRule {
    pub id: &'static str,
    pub category: &'static str,
    pub pattern: &'static str,
    pub reason: &'static str,
}

/// Narrow, verified zero-regret HKCU-only allowlist (0 Admin, 0 system-component removal).
/// Explicitly excludes `TaskbarDa` (Win11 24H2 `UCPD.sys` access-denied) and all HKLM policies,
/// services, Appx packages, Recall, Widgets, Edge, GameDVR, and OneDrive settings.
pub const TRIM_ALLOWLIST: &[TrimEntry] = &[
    TrimEntry {
        key: r"HKCU\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
        value: "SystemPaneSuggestionsEnabled",
        target_value: 0,
        label: "Start pane suggestions",
    },
    TrimEntry {
        key: r"HKCU\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
        value: "SoftLandingEnabled",
        target_value: 0,
        label: "Soft landing tips",
    },
    TrimEntry {
        key: r"HKCU\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
        value: "SubscribedContent-338387Enabled",
        target_value: 0,
        label: "Lock screen tips",
    },
    TrimEntry {
        key: r"HKCU\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
        value: "SubscribedContent-338389Enabled",
        target_value: 0,
        label: "Windows tips & suggestions",
    },
    TrimEntry {
        key: r"HKCU\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
        value: "SubscribedContent-353694Enabled",
        target_value: 0,
        label: "Settings suggestions",
    },
    TrimEntry {
        key: r"HKCU\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
        value: "SubscribedContent-310093Enabled",
        target_value: 0,
        label: "Welcome Experience prompts",
    },
    TrimEntry {
        key: r"HKCU\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
        value: "RotatingLockScreenOverlayEnabled",
        target_value: 0,
        label: "Lock screen trivia links",
    },
    TrimEntry {
        key: r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
        value: "Start_IrisRecommendations",
        target_value: 0,
        label: "Start menu Iris recommendations",
    },
    TrimEntry {
        key: r"HKCU\Software\Microsoft\Windows\CurrentVersion\UserProfileEngagement",
        value: "ScoobeSystemSettingEnabled",
        target_value: 0,
        label: "Post-update setup nags (SCOOBE)",
    },
    TrimEntry {
        key: r"HKCU\Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo",
        value: "Enabled",
        target_value: 0,
        label: "Advertising ID",
    },
    TrimEntry {
        key: r"HKCU\Software\Microsoft\Windows\CurrentVersion\Privacy",
        value: "TailoredExperiencesWithDiagnosticDataEnabled",
        target_value: 0,
        label: "Tailored experiences with diagnostic data",
    },
];

/// Hard-compiled sacred denylist (single source of truth shared with `doctor_guard.rs`).
/// None of these targets may ever appear in `TRIM_ALLOWLIST` or be mutated by `rustwin trim`.
pub const SACRED_DENYLIST: &[SacredRule] = &[
    SacredRule {
        id: "assoc-txt-shellnew",
        category: "File Associations",
        pattern: r"classes\.txt",
        reason: "Protects .txt file associations and New -> Text Document",
    },
    SacredRule {
        id: "assoc-shellnew",
        category: "File Associations",
        pattern: "shellnew",
        reason: "Protects Explorer ShellNew context menu creation entries",
    },
    SacredRule {
        id: "assoc-userchoice",
        category: "File Associations",
        pattern: "userchoice",
        reason: "Protects user default file/protocol choices (UCPD-protected)",
    },
    SacredRule {
        id: "assoc-rustwinpad",
        category: "File Associations",
        pattern: "rustwinpad.file",
        reason: "Protects registered RustWin Pad handler",
    },
    SacredRule {
        id: "ifeo",
        category: "Recovery / Loader",
        pattern: "image file execution options",
        reason: "Never alter IFEO debugger redirects (TaskMgr / Notepad / recovery)",
    },
    SacredRule {
        id: "alttab-settings",
        category: "Shell UX",
        pattern: "alttabsettings",
        reason: "Preserves modern Windows 11 Alt+Tab switcher",
    },
    SacredRule {
        id: "taskbar-da-ucpd",
        category: "Shell UX",
        pattern: "taskbarda",
        reason: "Excluded due to Windows 11 24H2 UCPD.sys protection",
    },
    SacredRule {
        id: "clipboard-cbdhsvc",
        category: "Clipboard",
        pattern: "cbdhsvc",
        reason: "Protects Win+V Clipboard History service",
    },
    SacredRule {
        id: "wpn-service",
        category: "Notifications",
        pattern: "wpnservice",
        reason: "Protects Windows Push Notification service",
    },
    SacredRule {
        id: "wpn-user-service",
        category: "Notifications",
        pattern: "wpnuserservice",
        reason: "Protects per-user Windows Push Notification service",
    },
    SacredRule {
        id: "text-input-host",
        category: "Input / IME",
        pattern: "textinputhost",
        reason: "Protects emoji picker, clipboard UI, touch keyboard, and IME",
    },
    SacredRule {
        id: "screen-sketch",
        category: "Snipping",
        pattern: "screensketch",
        reason: "Protects Win+Shift+S Snipping Tool",
    },
    SacredRule {
        id: "appx-svc",
        category: "AppX / Store",
        pattern: "appxsvc",
        reason: "Protects AppX deployment and packaged shell apps",
    },
    SacredRule {
        id: "clip-svc",
        category: "AppX / Store",
        pattern: "clipsvc",
        reason: "Protects Store client licensing service",
    },
    SacredRule {
        id: "webview2",
        category: "Runtime",
        pattern: "webview2",
        reason: "Protects Edge WebView2 shared runtime",
    },
    SacredRule {
        id: "webview2-guid",
        category: "Runtime",
        pattern: "{f3017226-fe2a-4295-8bdf-00c3a9a7e4c5}",
        reason: "Protects Edge WebView2 client registration",
    },
    SacredRule {
        id: "vclibs",
        category: "Runtime",
        pattern: "vclibs",
        reason: "Protects Microsoft.VCLibs framework packages",
    },
    SacredRule {
        id: "aifabric-cbs",
        category: "Shell Runtime",
        pattern: "aifabric.cbs",
        reason: "Protects Windows Client CBS runtime components",
    },
    SacredRule {
        id: "client-cbs",
        category: "Shell Runtime",
        pattern: "client.cbs",
        reason: "Protects Windows Client CBS shell infrastructure",
    },
    SacredRule {
        id: "audio-srv",
        category: "Core Device",
        pattern: "audiosrv",
        reason: "Protects Windows Audio service",
    },
    SacredRule {
        id: "audio-endpoint",
        category: "Core Device",
        pattern: "audioendpointbuilder",
        reason: "Protects Windows Audio Endpoint Builder",
    },
    SacredRule {
        id: "bluetooth-srv",
        category: "Core Device",
        pattern: "bthserv",
        reason: "Protects Bluetooth Support Service",
    },
    SacredRule {
        id: "wifi-srv",
        category: "Core Device",
        pattern: "wlansvc",
        reason: "Protects WLAN AutoConfig (Wi-Fi)",
    },
    SacredRule {
        id: "print-spooler",
        category: "Core Device",
        pattern: "spooler",
        reason: "Protects Print Spooler service",
    },
    SacredRule {
        id: "defender-srv",
        category: "Security",
        pattern: "windefend",
        reason: "Protects Microsoft Defender Antivirus",
    },
    SacredRule {
        id: "defender-nis",
        category: "Security",
        pattern: "wdnisvc",
        reason: "Protects Microsoft Defender Network Inspection",
    },
    SacredRule {
        id: "security-health",
        category: "Security",
        pattern: "securityhealthservice",
        reason: "Protects Windows Security Health service",
    },
    SacredRule {
        id: "onedrive-kfm",
        category: "User Folders",
        pattern: "onedrive",
        reason: "Protects OneDrive and Known Folder Move (KFM) redirection",
    },
    SacredRule {
        id: "user-shell-folders",
        category: "User Folders",
        pattern: "user shell folders",
        reason: "Protects real known folder paths (Desktop/Documents/Pictures)",
    },
    SacredRule {
        id: "game-bar",
        category: "Gaming / X3D",
        pattern: "gamebar",
        reason: "Protects Xbox Game Bar (critical for AMD X3D core parking)",
    },
    SacredRule {
        id: "game-dvr",
        category: "Gaming / X3D",
        pattern: "gamedvr",
        reason: "Never auto-mutate GameDVR in rustwin trim",
    },
    SacredRule {
        id: "amd-3dvcache",
        category: "Gaming / X3D",
        pattern: "amd3dvcache",
        reason: "Protects AMD 3D V-Cache core-parking driver/service",
    },
    SacredRule {
        id: "hw-accel-avalon",
        category: "Display / GPU",
        pattern: "avalon.graphics",
        reason: "Protects WPF hardware acceleration settings",
    },
    SacredRule {
        id: "disable-hw-accel",
        category: "Display / GPU",
        pattern: "disablehwacceleration",
        reason: "Protects GPU hardware acceleration flag",
    },
    SacredRule {
        id: "force-warp",
        category: "Display / GPU",
        pattern: "forcewarp",
        reason: "Never auto-force WARP software rendering in rustwin trim",
    },
    SacredRule {
        id: "bcdedit",
        category: "Boot / Kernel",
        pattern: "bcdedit",
        reason: "Never touch boot configuration database",
    },
    SacredRule {
        id: "timer-platform-clock",
        category: "Boot / Kernel",
        pattern: "useplatformclock",
        reason: "Never touch boot timer policy",
    },
    SacredRule {
        id: "timer-dynamic-tick",
        category: "Boot / Kernel",
        pattern: "disabledynamictick",
        reason: "Never touch dynamic tick boot policy",
    },
    SacredRule {
        id: "global-timer-requests",
        category: "Boot / Kernel",
        pattern: "globaltimerresolutionrequests",
        reason: "Never auto-mutate NT kernel timer policy in rustwin trim",
    },
    SacredRule {
        id: "pagefile",
        category: "Boot / Kernel",
        pattern: "pagingfiles",
        reason: "Never touch Windows pagefile configuration",
    },
    SacredRule {
        id: "memory-management",
        category: "Boot / Kernel",
        pattern: "memory management",
        reason: "Never touch NT Memory Management key",
    },
];

static NON_HKCU_GUARD: SacredRule = SacredRule {
    id: "hkcu-only-boundary",
    category: "Scope Boundary",
    pattern: "HKCU\\",
    reason: "rustwin trim is strictly HKCU-only and never touches other hives",
};

/// Returns the matching sacred denylist rule if `(key, value)` is forbidden for `rustwin trim`.
pub fn is_denied_by_sacred_list(key: &str, value_name: &str) -> Option<&'static SacredRule> {
    let key_low = key.to_ascii_lowercase();
    if !key_low.starts_with(r"hkcu\") && !key_low.starts_with(r"hkey_current_user\") {
        return Some(&NON_HKCU_GUARD);
    }
    let val_low = value_name.to_ascii_lowercase();
    let combined = format!(r"{key_low}\{val_low}");
    SACRED_DENYLIST.iter().find(|rule| {
        let pat = rule.pattern.to_ascii_lowercase();
        key_low.contains(&pat) || val_low.contains(&pat) || combined.contains(&pat)
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegReadState {
    Absent,
    Dword(u32),
    OtherType(u32),
    Unreadable(u32),
}

impl RegReadState {
    pub fn encode(&self) -> String {
        match self {
            Self::Absent => "ABSENT".to_string(),
            Self::Dword(v) => format!("DWORD:{v}"),
            Self::OtherType(ty) => format!("TYPE:{ty}"),
            Self::Unreadable(err) => format!("ERR:{err}"),
        }
    }

    fn decode_prior(s: &str) -> Option<PriorState> {
        if s == "ABSENT" {
            Some(PriorState::Absent)
        } else {
            s.strip_prefix("DWORD:")
                .and_then(|v| v.parse::<u32>().ok())
                .map(PriorState::Dword)
        }
    }

    fn decode_applied_dword(s: &str) -> Option<u32> {
        s.strip_prefix("DWORD:").and_then(|v| v.parse::<u32>().ok())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PriorState {
    Absent,
    Dword(u32),
}

pub trait RegBackend {
    fn read_state(&self, key: &str, value_name: &str) -> RegReadState;
    fn set_dword(&self, key: &str, value_name: &str, val: u32) -> Result<(), String>;
    fn delete_value(&self, key: &str, value_name: &str) -> Result<(), String>;
}

pub struct Win32HkcuBackend;

/// Native Win32 HKCU `REG_DWORD` reader distinguishing absent, DWORD, wrong type, and unreadable.
pub(crate) fn read_hkcu_dword_state(key: &str, value_name: &str) -> RegReadState {
    let Ok(sub) = split_hkcu_subkey(key) else {
        return RegReadState::Unreadable(5);
    };
    let Ok(sub_w) = to_wide_nul(sub) else {
        return RegReadState::Unreadable(87);
    };
    let Ok(val_w) = to_wide_nul(value_name) else {
        return RegReadState::Unreadable(87);
    };
    let mut hkey: isize = 0;
    // SAFETY: NUL-terminated UTF-16 subkey pointer and valid output handle pointer.
    let rc = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, sub_w.as_ptr(), 0, KEY_READ, &raw mut hkey) };
    if rc == ERROR_FILE_NOT_FOUND || rc == ERROR_PATH_NOT_FOUND {
        return RegReadState::Absent;
    }
    if rc != ERROR_SUCCESS || hkey == 0 {
        return RegReadState::Unreadable(rc as u32);
    }
    let _guard = HkeyGuard(hkey);
    let mut ty = 0u32;
    let mut val = 0u32;
    let mut cb = size_of::<u32>() as u32;
    // SAFETY: Valid open HKCU handle, NUL-terminated value name, and 4-byte output buffer.
    let q = unsafe {
        RegQueryValueExW(
            hkey,
            val_w.as_ptr(),
            null_mut(),
            &raw mut ty,
            (&raw mut val).cast(),
            &mut cb,
        )
    };
    if q == ERROR_FILE_NOT_FOUND {
        return RegReadState::Absent;
    }
    if q != ERROR_SUCCESS {
        // If the value exists with a larger type (e.g. REG_SZ), query its type directly.
        const ERROR_MORE_DATA: i32 = 234;
        if q == ERROR_MORE_DATA && ty != REG_DWORD {
            return RegReadState::OtherType(ty);
        }
        return RegReadState::Unreadable(q as u32);
    }
    if ty != REG_DWORD || cb != 4 {
        return RegReadState::OtherType(ty);
    }
    RegReadState::Dword(val)
}

impl RegBackend for Win32HkcuBackend {
    fn read_state(&self, key: &str, value_name: &str) -> RegReadState {
        read_hkcu_dword_state(key, value_name)
    }

    fn set_dword(&self, key: &str, value_name: &str, val: u32) -> Result<(), String> {
        if let Some(rule) = is_denied_by_sacred_list(key, value_name) {
            return Err(format!(
                "blocked by sacred denylist [{}]: {}",
                rule.id, rule.reason
            ));
        }
        let sub = split_hkcu_subkey(key)?;
        let sub_w = to_wide_nul(sub)?;
        let val_w = to_wide_nul(value_name)?;
        let mut hkey: isize = 0;
        let mut disp = 0u32;
        // SAFETY: Valid NUL-terminated UTF-16 subkey and output pointers for HKCU key creation/open.
        let rc = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                sub_w.as_ptr(),
                0,
                null_mut(),
                REG_OPTION_NON_VOLATILE,
                KEY_SET_VALUE | KEY_READ,
                null(),
                &raw mut hkey,
                &mut disp,
            )
        };
        if rc != ERROR_SUCCESS || hkey == 0 {
            return Err(format!("RegCreateKeyExW({key}) failed with Win32 error {rc}"));
        }
        let _guard = HkeyGuard(hkey);
        let bytes = val.to_le_bytes();
        // SAFETY: Valid open HKCU handle, NUL-terminated value name, and 4-byte DWORD buffer.
        let src = unsafe {
            RegSetValueExW(
                hkey,
                val_w.as_ptr(),
                0,
                REG_DWORD,
                bytes.as_ptr(),
                bytes.len() as u32,
            )
        };
        if src != ERROR_SUCCESS {
            return Err(format!(
                "RegSetValueExW({key}\\{value_name}={val}) failed with Win32 error {src}"
            ));
        }
        Ok(())
    }

    fn delete_value(&self, key: &str, value_name: &str) -> Result<(), String> {
        if let Some(rule) = is_denied_by_sacred_list(key, value_name) {
            return Err(format!(
                "blocked by sacred denylist [{}]: {}",
                rule.id, rule.reason
            ));
        }
        let sub = split_hkcu_subkey(key)?;
        let sub_w = to_wide_nul(sub)?;
        let val_w = to_wide_nul(value_name)?;
        let mut hkey: isize = 0;
        // SAFETY: Valid NUL-terminated UTF-16 subkey and handle output pointer.
        let rc = unsafe {
            RegOpenKeyExW(HKEY_CURRENT_USER, sub_w.as_ptr(), 0, KEY_SET_VALUE, &raw mut hkey)
        };
        if rc == ERROR_FILE_NOT_FOUND || rc == ERROR_PATH_NOT_FOUND {
            return Ok(());
        }
        if rc != ERROR_SUCCESS || hkey == 0 {
            return Err(format!("RegOpenKeyExW({key}) failed with Win32 error {rc}"));
        }
        let _guard = HkeyGuard(hkey);
        // SAFETY: Valid open HKCU handle and NUL-terminated value name.
        let drc = unsafe { RegDeleteValueW(hkey, val_w.as_ptr()) };
        if drc == ERROR_SUCCESS || drc == ERROR_FILE_NOT_FOUND {
            Ok(())
        } else {
            Err(format!(
                "RegDeleteValueW({key}\\{value_name}) failed with Win32 error {drc}"
            ))
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanAction {
    WouldApply,
    AlreadyTrimmed,
    SkipTypeMismatch,
    SkipUnreadable,
    BlockedDenylist(&'static str),
}

impl PlanAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::WouldApply => "would_apply",
            Self::AlreadyTrimmed => "already_trimmed",
            Self::SkipTypeMismatch => "skip_type_mismatch",
            Self::SkipUnreadable => "skip_unreadable",
            Self::BlockedDenylist(_) => "blocked_denylist",
        }
    }

    pub fn tag(&self) -> &'static str {
        match self {
            Self::WouldApply => "TRIM",
            Self::AlreadyTrimmed => "OK",
            Self::SkipTypeMismatch => "SKIP-TYPE",
            Self::SkipUnreadable => "SKIP-ERR",
            Self::BlockedDenylist(_) => "DENIED",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedItem {
    pub entry: TrimEntry,
    pub current: RegReadState,
    pub action: PlanAction,
}

pub fn plan_trim(backend: &dyn RegBackend, allowlist: &[TrimEntry]) -> Vec<PlannedItem> {
    allowlist
        .iter()
        .copied()
        .map(|entry| {
            if let Some(rule) = is_denied_by_sacred_list(entry.key, entry.value) {
                return PlannedItem {
                    entry,
                    current: RegReadState::Unreadable(5),
                    action: PlanAction::BlockedDenylist(rule.id),
                };
            }
            let current = backend.read_state(entry.key, entry.value);
            let action = match current {
                RegReadState::Dword(v) if v == entry.target_value => PlanAction::AlreadyTrimmed,
                RegReadState::Absent | RegReadState::Dword(_) => PlanAction::WouldApply,
                RegReadState::OtherType(_) => PlanAction::SkipTypeMismatch,
                RegReadState::Unreadable(_) => PlanAction::SkipUnreadable,
            };
            PlannedItem {
                entry,
                current,
                action,
            }
        })
        .collect()
}

pub fn trim_journal_path() -> PathBuf {
    data_dir().join("trim-transactions.tsv")
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

static TX_SEQ: AtomicU64 = AtomicU64::new(1);

fn next_tx_id() -> String {
    let seq = TX_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("tx-{}-{}-{seq}", unix_now(), std::process::id())
}

fn sanitize_tsv_field(field: &str) -> Result<&str, String> {
    if field.contains('\t') || field.contains('\r') || field.contains('\n') {
        return Err(format!("refusing control character in TSV journal field: {field:?}"));
    }
    Ok(field)
}

pub trait JournalSink {
    fn append_and_sync(&self, line: &str) -> Result<(), String>;
    fn read_all(&self) -> Result<String, String>;
}

pub struct FileJournal {
    path: PathBuf,
}

impl FileJournal {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }
}

impl JournalSink for FileJournal {
    fn append_and_sync(&self, line: &str) -> Result<(), String> {
        if !has_no_reparse_in_chain(&self.path) {
            return Err("refusing to write trim journal through reparse point / junction".into());
        }
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("create trim journal dir: {e}"))?;
        }
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|e| format!("open trim journal {}: {e}", self.path.display()))?;
        let is_empty = f
            .metadata()
            .map_err(|e| format!("stat trim journal: {e}"))?
            .len()
            == 0;
        if is_empty {
            f.write_all(b"# tx_id\tts_unix\tkind\tkey\tvalue\tprior_state\tapplied_state\tstatus\n")
                .map_err(|e| format!("write trim journal header: {e}"))?;
        }
        f.write_all(line.as_bytes())
            .map_err(|e| format!("write trim journal: {e}"))?;
        f.flush()
            .map_err(|e| format!("flush trim journal: {e}"))?;
        f.sync_all()
            .map_err(|e| format!("fsync trim journal: {e}"))?;
        Ok(())
    }

    fn read_all(&self) -> Result<String, String> {
        match fs::read_to_string(&self.path) {
            Ok(s) => Ok(s),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
            Err(e) => Err(format!("read trim journal {}: {e}", self.path.display())),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TxRecord {
    tx_id: String,
    ts_unix: u64,
    key: String,
    value: String,
    prior: PriorState,
    applied_val: u32,
    state: TxEntryState,
    fail_reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TxEntryState {
    Pending,
    Confirmed,
    Failed,
    Undone,
    ConflictPreserved,
}

#[derive(Debug, Clone)]
struct ParsedJournal {
    tx_order: Vec<String>,
    tx_entries: HashMap<String, Vec<TxRecord>>,
}

struct TsvRow<'a> {
    tx_id: &'a str,
    ts_unix: u64,
    kind: &'a str,
    key: &'a str,
    value: &'a str,
    prior_state: &'a str,
    applied_state: &'a str,
    status: &'a str,
}

impl TsvRow<'_> {
    fn encode(&self) -> Result<String, String> {
        let tx_id = sanitize_tsv_field(self.tx_id)?;
        let kind = sanitize_tsv_field(self.kind)?;
        let key = sanitize_tsv_field(self.key)?;
        let value = sanitize_tsv_field(self.value)?;
        let prior_state = sanitize_tsv_field(self.prior_state)?;
        let applied_state = sanitize_tsv_field(self.applied_state)?;
        let status = sanitize_tsv_field(self.status)?;
        Ok(format!(
            "{tx_id}\t{}\t{kind}\t{key}\t{value}\t{prior_state}\t{applied_state}\t{status}\n",
            self.ts_unix
        ))
    }
}

fn parse_journal(raw: &str) -> ParsedJournal {
    let mut tx_order: Vec<String> = Vec::new();
    let mut tx_entries: HashMap<String, Vec<TxRecord>> = HashMap::new();

    for line in raw.lines() {
        let trimmed = line.trim_end_matches('\r');
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = trimmed.split('\t').collect();
        if cols.len() < 8 {
            continue;
        }
        let tx_id = cols[0];
        let ts_unix = cols[1].parse::<u64>().unwrap_or(0);
        let kind = cols[2];
        let key = cols[3];
        let value = cols[4];
        let prior_s = cols[5];
        let applied_s = cols[6];
        let status = cols[7];

        if kind == "APPLY" {
            let (Some(prior), Some(applied_val)) = (
                RegReadState::decode_prior(prior_s),
                RegReadState::decode_applied_dword(applied_s),
            ) else {
                continue;
            };
            if !tx_entries.contains_key(tx_id) {
                tx_order.push(tx_id.to_string());
            }
            let list = tx_entries.entry(tx_id.to_string()).or_default();
            if !list
                .iter()
                .any(|r| r.key.eq_ignore_ascii_case(key) && r.value.eq_ignore_ascii_case(value))
            {
                list.push(TxRecord {
                    tx_id: tx_id.to_string(),
                    ts_unix,
                    key: key.to_string(),
                    value: value.to_string(),
                    prior,
                    applied_val,
                    state: TxEntryState::Pending,
                    fail_reason: String::new(),
                });
            }
            continue;
        }

        if let Some(list) = tx_entries.get_mut(tx_id)
            && let Some(rec) = list
                .iter_mut()
                .rev()
                .find(|r| r.key.eq_ignore_ascii_case(key) && r.value.eq_ignore_ascii_case(value))
        {
            match kind {
                "CONFIRM" => rec.state = TxEntryState::Confirmed,
                "FAIL" => {
                    rec.state = TxEntryState::Failed;
                    rec.fail_reason = status.to_string();
                }
                "UNDO_OK" => rec.state = TxEntryState::Undone,
                "UNDO_CONFLICT" => rec.state = TxEntryState::ConflictPreserved,
                _ => {}
            }
        }
    }

    ParsedJournal {
        tx_order,
        tx_entries,
    }
}

fn tx_has_undoable_entries(entries: &[TxRecord]) -> bool {
    entries
        .iter()
        .any(|r| matches!(r.state, TxEntryState::Pending | TxEntryState::Confirmed))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyReport {
    pub tx_id: Option<String>,
    pub applied: usize,
    pub already_trimmed: usize,
    pub skipped: usize,
    pub failed: Option<String>,
}

pub fn apply_trim_with(
    backend: &dyn RegBackend,
    journal: &dyn JournalSink,
    allowlist: &[TrimEntry],
) -> Result<ApplyReport, String> {
    let plan = plan_trim(backend, allowlist);
    let to_apply: Vec<&PlannedItem> = plan
        .iter()
        .filter(|p| p.action == PlanAction::WouldApply)
        .collect();
    let already_trimmed = plan
        .iter()
        .filter(|p| p.action == PlanAction::AlreadyTrimmed)
        .count();
    let skipped = plan
        .iter()
        .filter(|p| {
            matches!(
                p.action,
                PlanAction::SkipTypeMismatch
                    | PlanAction::SkipUnreadable
                    | PlanAction::BlockedDenylist(_)
            )
        })
        .count();

    if to_apply.is_empty() {
        return Ok(ApplyReport {
            tx_id: None,
            applied: 0,
            already_trimmed,
            skipped,
            failed: None,
        });
    }

    let tx_id = next_tx_id();
    let mut applied = 0usize;

    for item in to_apply {
        if let Some(rule) = is_denied_by_sacred_list(item.entry.key, item.entry.value) {
            return Err(format!(
                "aborted tx {tx_id}: sacred denylist rule [{}] blocked {}\\{}",
                rule.id, item.entry.key, item.entry.value
            ));
        }
        let prior_encoded = item.current.encode();
        let applied_encoded = format!("DWORD:{}", item.entry.target_value);
        let ts = unix_now();

        // Fail-closed invariant: journal + sync_all() BEFORE touching the registry.
        let pending_line = TsvRow {
            tx_id: &tx_id,
            ts_unix: ts,
            kind: "APPLY",
            key: item.entry.key,
            value: item.entry.value,
            prior_state: &prior_encoded,
            applied_state: &applied_encoded,
            status: "PENDING",
        }
        .encode()?;
        journal.append_and_sync(&pending_line).map_err(|e| {
            format!(
                "aborted before mutating {}\\{}: journal fsync failed ({e}); prior applied={applied}, tx_id={tx_id}",
                item.entry.key, item.entry.value
            )
        })?;

        if let Err(e) = backend.set_dword(item.entry.key, item.entry.value, item.entry.target_value)
        {
            let status = format!("SET_ERR:{e}");
            if let Ok(fail_line) = (TsvRow {
                tx_id: &tx_id,
                ts_unix: unix_now(),
                kind: "FAIL",
                key: item.entry.key,
                value: item.entry.value,
                prior_state: &prior_encoded,
                applied_state: &applied_encoded,
                status: &status,
            })
            .encode()
            {
                let _ = journal.append_and_sync(&fail_line);
            }
            return Ok(ApplyReport {
                tx_id: Some(tx_id),
                applied,
                already_trimmed,
                skipped,
                failed: Some(format!(
                    "{}\\{}: {e}",
                    item.entry.key, item.entry.value
                )),
            });
        }

        // Readback verification: confirm the registry actually holds our applied DWORD.
        let readback = backend.read_state(item.entry.key, item.entry.value);
        if readback == RegReadState::Dword(item.entry.target_value) {
            applied += 1;
            let confirm_line = TsvRow {
                tx_id: &tx_id,
                ts_unix: unix_now(),
                kind: "CONFIRM",
                key: item.entry.key,
                value: item.entry.value,
                prior_state: &prior_encoded,
                applied_state: &applied_encoded,
                status: "CONFIRMED",
            }
            .encode()?;
            journal.append_and_sync(&confirm_line).map_err(|e| {
                format!(
                    "applied {}\\{} but failed to fsync CONFIRM in journal ({e}); tx_id={tx_id}",
                    item.entry.key, item.entry.value
                )
            })?;
        } else {
            let status = format!("READBACK_MISMATCH:{}", readback.encode());
            if let Ok(fail_line) = (TsvRow {
                tx_id: &tx_id,
                ts_unix: unix_now(),
                kind: "FAIL",
                key: item.entry.key,
                value: item.entry.value,
                prior_state: &prior_encoded,
                applied_state: &applied_encoded,
                status: &status,
            })
            .encode()
            {
                let _ = journal.append_and_sync(&fail_line);
            }
            return Ok(ApplyReport {
                tx_id: Some(tx_id),
                applied,
                already_trimmed,
                skipped,
                failed: Some(format!(
                    "readback mismatch on {}\\{}: expected {}, got {}",
                    item.entry.key,
                    item.entry.value,
                    applied_encoded,
                    readback.encode()
                )),
            });
        }
    }

    Ok(ApplyReport {
        tx_id: Some(tx_id),
        applied,
        already_trimmed,
        skipped,
        failed: None,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UndoItemOutcome {
    Restored { key: String, value: String, prior: String },
    ConflictPreserved { key: String, value: String, expected: String, live: String },
    AlreadyUndone { key: String, value: String },
    SkippedNotApplied { key: String, value: String, reason: String },
    Error { key: String, value: String, error: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UndoReport {
    pub tx_id: Option<String>,
    pub outcomes: Vec<UndoItemOutcome>,
}

impl UndoReport {
    pub fn count_restored(&self) -> usize {
        self.outcomes
            .iter()
            .filter(|o| matches!(o, UndoItemOutcome::Restored { .. }))
            .count()
    }

    pub fn count_conflicts(&self) -> usize {
        self.outcomes
            .iter()
            .filter(|o| matches!(o, UndoItemOutcome::ConflictPreserved { .. }))
            .count()
    }

    pub fn count_errors(&self) -> usize {
        self.outcomes
            .iter()
            .filter(|o| matches!(o, UndoItemOutcome::Error { .. }))
            .count()
    }
}

pub fn undo_trim_with(
    backend: &dyn RegBackend,
    journal: &dyn JournalSink,
    requested_tx: Option<&str>,
) -> Result<UndoReport, String> {
    let raw = journal.read_all()?;
    let parsed = parse_journal(&raw);
    if parsed.tx_order.is_empty() {
        return match requested_tx {
            Some(tx) => Err(format!("trim transaction not found: {tx}")),
            None => Ok(UndoReport {
                tx_id: None,
                outcomes: Vec::new(),
            }),
        };
    }

    let target_tx = match requested_tx {
        Some(tx) => {
            if !parsed.tx_entries.contains_key(tx) {
                return Err(format!("trim transaction not found: {tx}"));
            }
            tx.to_string()
        }
        None => {
            let found = parsed
                .tx_order
                .iter()
                .rev()
                .find(|tx| parsed.tx_entries.get(*tx).is_some_and(|e| tx_has_undoable_entries(e)));
            match found {
                Some(tx) => tx.clone(),
                None => {
                    return Ok(UndoReport {
                        tx_id: None,
                        outcomes: Vec::new(),
                    });
                }
            }
        }
    };

    let entries = parsed
        .tx_entries
        .get(&target_tx)
        .cloned()
        .unwrap_or_default();
    let mut outcomes = Vec::new();

    for rec in entries.iter().rev() {
        if rec.state == TxEntryState::Undone {
            outcomes.push(UndoItemOutcome::AlreadyUndone {
                key: rec.key.clone(),
                value: rec.value.clone(),
            });
            continue;
        }
        let prior_s = match rec.prior {
            PriorState::Absent => "ABSENT".to_string(),
            PriorState::Dword(v) => format!("DWORD:{v}"),
        };
        let applied_s = format!("DWORD:{}", rec.applied_val);
        let live = backend.read_state(&rec.key, &rec.value);

        if rec.state == TxEntryState::Failed && live != RegReadState::Dword(rec.applied_val) {
            outcomes.push(UndoItemOutcome::SkippedNotApplied {
                key: rec.key.clone(),
                value: rec.value.clone(),
                reason: rec.fail_reason.clone(),
            });
            continue;
        }

        if live != RegReadState::Dword(rec.applied_val) {
            let status = format!("CONFLICT_PRESERVED:{}", live.encode());
            if let Ok(line) = (TsvRow {
                tx_id: &rec.tx_id,
                ts_unix: unix_now(),
                kind: "UNDO_CONFLICT",
                key: &rec.key,
                value: &rec.value,
                prior_state: &prior_s,
                applied_state: &applied_s,
                status: &status,
            })
            .encode()
            {
                let _ = journal.append_and_sync(&line);
            }
            outcomes.push(UndoItemOutcome::ConflictPreserved {
                key: rec.key.clone(),
                value: rec.value.clone(),
                expected: applied_s,
                live: live.encode(),
            });
            continue;
        }

        let res = match rec.prior {
            PriorState::Absent => backend.delete_value(&rec.key, &rec.value),
            PriorState::Dword(orig) => backend.set_dword(&rec.key, &rec.value, orig),
        };
        if let Err(e) = res {
            outcomes.push(UndoItemOutcome::Error {
                key: rec.key.clone(),
                value: rec.value.clone(),
                error: e,
            });
            continue;
        }

        let expected_after = match rec.prior {
            PriorState::Absent => RegReadState::Absent,
            PriorState::Dword(orig) => RegReadState::Dword(orig),
        };
        let readback = backend.read_state(&rec.key, &rec.value);
        if readback != expected_after {
            outcomes.push(UndoItemOutcome::Error {
                key: rec.key.clone(),
                value: rec.value.clone(),
                error: format!(
                    "undo readback mismatch: expected {}, got {}",
                    expected_after.encode(),
                    readback.encode()
                ),
            });
            continue;
        }

        if let Ok(line) = (TsvRow {
            tx_id: &rec.tx_id,
            ts_unix: unix_now(),
            kind: "UNDO_OK",
            key: &rec.key,
            value: &rec.value,
            prior_state: &prior_s,
            applied_state: &applied_s,
            status: "RESTORED",
        })
        .encode()
            && let Err(e) = journal.append_and_sync(&line)
        {
            outcomes.push(UndoItemOutcome::Error {
                key: rec.key.clone(),
                value: rec.value.clone(),
                error: format!("restored value, but failed to fsync UNDO_OK in journal: {e}"),
            });
            continue;
        }

        outcomes.push(UndoItemOutcome::Restored {
            key: rec.key.clone(),
            value: rec.value.clone(),
            prior: prior_s,
        });
    }

    Ok(UndoReport {
        tx_id: Some(target_tx),
        outcomes,
    })
}

/// Undoes every still-active trim transaction, newest first. Each transaction is visited once, so a
/// key that cannot be written is reported instead of being retried forever.
pub fn undo_all_trim_with(
    backend: &dyn RegBackend,
    journal: &dyn JournalSink,
) -> Result<UndoAllReport, String> {
    let parsed = parse_journal(&journal.read_all()?);
    let mut total = UndoAllReport::default();
    for tx in parsed.tx_order.iter().rev() {
        if !parsed.tx_entries.get(tx).is_some_and(|e| tx_has_undoable_entries(e)) {
            continue;
        }
        let rep = undo_trim_with(backend, journal, Some(tx))?;
        total.restored += rep.count_restored();
        total.conflicts += rep.count_conflicts();
        total.errors += rep.count_errors();
    }
    Ok(total)
}

/// Totals across all transactions; `conflicts` are values the user changed since (left alone).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UndoAllReport {
    pub restored: usize,
    pub conflicts: usize,
    pub errors: usize,
}

/// `rustwin restore` step: put back every HKCU value `rustwin trim --apply` changed.
pub fn undo_all_trim() -> Result<UndoAllReport, String> {
    undo_all_trim_with(&Win32HkcuBackend, &FileJournal::new(trim_journal_path()))
}

pub fn format_dry_run_json(plan: &[PlannedItem]) -> String {
    let would_change = plan
        .iter()
        .filter(|p| p.action == PlanAction::WouldApply)
        .count();
    let already_trimmed = plan
        .iter()
        .filter(|p| p.action == PlanAction::AlreadyTrimmed)
        .count();
    let skipped = plan.len().saturating_sub(would_change + already_trimmed);

    let items: Vec<String> = plan
        .iter()
        .map(|p| {
            format!(
                "{{\"key\":\"{}\",\"value\":\"{}\",\"label\":\"{}\",\"current_state\":\"{}\",\"target_value\":{},\"action\":\"{}\"}}",
                json_escape(p.entry.key),
                json_escape(p.entry.value),
                json_escape(p.entry.label),
                json_escape(&p.current.encode()),
                p.entry.target_value,
                json_escape(p.action.as_str()),
            )
        })
        .collect();

    format!(
        "{{\"mode\":\"dry-run\",\"hkcu_only\":true,\"allowlist_count\":{},\"sacred_denylist_count\":{},\"would_change_count\":{},\"already_trimmed_count\":{},\"skipped_count\":{},\"entries\":[{}]}}",
        plan.len(),
        SACRED_DENYLIST.len(),
        would_change,
        already_trimmed,
        skipped,
        items.join(","),
    )
}

fn print_dry_run(plan: &[PlannedItem], as_json: bool) -> i32 {
    if as_json {
        println!("{}", format_dry_run_json(plan));
        return 0;
    }
    let would_change = plan
        .iter()
        .filter(|p| p.action == PlanAction::WouldApply)
        .count();
    let already_trimmed = plan
        .iter()
        .filter(|p| p.action == PlanAction::AlreadyTrimmed)
        .count();
    let skipped = plan.len().saturating_sub(would_change + already_trimmed);

    println!("=== RustWin Zero-Regret HKCU Trim (DRY-RUN — 0 mutations) ===");
    println!(
        "  Scope: HKCU-only allowlist ({} entries) | Sacred denylist: {} rules",
        plan.len(),
        SACRED_DENYLIST.len()
    );
    println!();
    for item in plan {
        let cur = item.current.encode();
        println!(
            "  [{:<9}] {:<44} {} -> DWORD:{}  ({})",
            item.action.tag(),
            item.entry.value,
            cur,
            item.entry.target_value,
            item.entry.label
        );
    }
    println!(
        "\nSummary: would change {would_change}, already trimmed {already_trimmed}, skipped {skipped}."
    );
    if would_change > 0 {
        println!("Run `rustwin trim --apply` to apply transactionally (reversible with `rustwin trim --undo`).");
    }
    0
}

fn print_status(backend: &dyn RegBackend, journal_path: &Path) -> i32 {
    let plan = plan_trim(backend, TRIM_ALLOWLIST);
    let trimmed = plan
        .iter()
        .filter(|p| p.action == PlanAction::AlreadyTrimmed)
        .count();
    let pending = plan
        .iter()
        .filter(|p| p.action == PlanAction::WouldApply)
        .count();
    let skipped = plan.len().saturating_sub(trimmed + pending);

    println!("=== RustWin Zero-Regret HKCU Trim Status ===");
    println!(
        "  Allowlist:       {} trimmed / {} pending / {} skipped (total {})",
        trimmed,
        pending,
        skipped,
        plan.len()
    );
    println!(
        "  Sacred Denylist: {} protected rules (TaskbarDa/UCPD, HKLM, services, KFM, IFEO, X3D, ...)",
        SACRED_DENYLIST.len()
    );
    println!("  Journal File:    {}", journal_path.display());

    let sink = FileJournal::new(journal_path.to_path_buf());
    match sink.read_all() {
        Ok(raw) => {
            let parsed = parse_journal(&raw);
            let active = parsed
                .tx_order
                .iter()
                .filter(|tx| {
                    parsed
                        .tx_entries
                        .get(*tx)
                        .is_some_and(|e| tx_has_undoable_entries(e))
                })
                .count();
            println!(
                "  Transactions:    {} total, {} active (undoable)",
                parsed.tx_order.len(),
                active
            );
            if let Some(last) = parsed.tx_order.last()
                && let Some(entries) = parsed.tx_entries.get(last)
            {
                let ts = entries.first().map_or(0, |r| r.ts_unix);
                let conf = entries
                    .iter()
                    .filter(|r| r.state == TxEntryState::Confirmed)
                    .count();
                let undone = entries
                    .iter()
                    .filter(|r| r.state == TxEntryState::Undone)
                    .count();
                let conflicts = entries
                    .iter()
                    .filter(|r| r.state == TxEntryState::ConflictPreserved)
                    .count();
                println!(
                    "  Latest Tx:       {last} (ts={ts}, entries={}, confirmed={conf}, undone={undone}, conflicts={conflicts})",
                    entries.len()
                );
            }
        }
        Err(e) => {
            eprintln!("  [WARN] Unable to read trim journal: {e}");
            return 1;
        }
    }
    for item in &plan {
        println!(
            "  [{:<9}] {:<44} {}",
            item.action.tag(),
            item.entry.value,
            item.current.encode()
        );
    }
    0
}

pub fn run_trim_cmd(args: &[String]) -> i32 {
    let mut mode: Option<&str> = None;
    let mut as_json = false;
    let mut undo_tx: Option<&str> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--dry-run" => {
                if mode.is_some() && mode != Some("dry-run") {
                    eprintln!("ERROR: conflicting flags for `rustwin trim`");
                    return 2;
                }
                mode = Some("dry-run");
                i += 1;
            }
            "--json" => {
                as_json = true;
                i += 1;
            }
            "--apply" => {
                if mode.is_some() && mode != Some("apply") {
                    eprintln!("ERROR: conflicting flags for `rustwin trim`");
                    return 2;
                }
                mode = Some("apply");
                i += 1;
            }
            "--status" => {
                if mode.is_some() && mode != Some("status") {
                    eprintln!("ERROR: conflicting flags for `rustwin trim`");
                    return 2;
                }
                mode = Some("status");
                i += 1;
            }
            "--undo" => {
                if mode.is_some() && mode != Some("undo") {
                    eprintln!("ERROR: conflicting flags for `rustwin trim`");
                    return 2;
                }
                mode = Some("undo");
                if let Some(next) = args.get(i + 1)
                    && !next.starts_with('-')
                {
                    undo_tx = Some(next.as_str());
                    i += 2;
                } else {
                    i += 1;
                }
            }
            other => {
                eprintln!(
                    "Unknown trim flag: {other}\nUsage: rustwin trim [--dry-run [--json] | --apply | --undo [<tx-id>] | --status]"
                );
                return 2;
            }
        }
    }

    let backend = Win32HkcuBackend;
    let jpath = trim_journal_path();

    match mode.unwrap_or("dry-run") {
        "dry-run" => {
            let plan = plan_trim(&backend, TRIM_ALLOWLIST);
            print_dry_run(&plan, as_json)
        }
        "status" => print_status(&backend, &jpath),
        "apply" => {
            if as_json {
                eprintln!("ERROR: --json is currently supported only with --dry-run");
                return 2;
            }
            let sink = FileJournal::new(jpath.clone());
            match apply_trim_with(&backend, &sink, TRIM_ALLOWLIST) {
                Ok(rep) => {
                    println!("=== RustWin Zero-Regret HKCU Trim (APPLY) ===");
                    match rep.tx_id.as_deref() {
                        Some(tx) => println!("  Transaction: {tx}"),
                        None => println!("  Transaction: (none — all applicable keys already trimmed)"),
                    }
                    println!(
                        "  Applied: {} | Already trimmed: {} | Skipped: {}",
                        rep.applied, rep.already_trimmed, rep.skipped
                    );
                    println!("  Journal: {}", jpath.display());
                    if let Some(err) = rep.failed {
                        eprintln!("  [ERR] Stopped early: {err}");
                        if let Some(tx) = rep.tx_id {
                            eprintln!("  Rollback prior confirmed writes with: rustwin trim --undo {tx}");
                        }
                        1
                    } else {
                        if let Some(tx) = rep.tx_id {
                            println!("  Undo anytime with: rustwin trim --undo {tx}");
                        }
                        println!("  Note: Some Windows suggestions take full effect after Start/Settings refresh or sign-out.");
                        0
                    }
                }
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    1
                }
            }
        }
        "undo" => {
            if as_json {
                eprintln!("ERROR: --json is currently supported only with --dry-run");
                return 2;
            }
            let sink = FileJournal::new(jpath);
            match undo_trim_with(&backend, &sink, undo_tx) {
                Ok(rep) => {
                    println!("=== RustWin Zero-Regret HKCU Trim (UNDO) ===");
                    let Some(tx) = rep.tx_id.as_deref() else {
                        println!("  No active trim transactions to undo.");
                        return 0;
                    };
                    println!("  Transaction: {tx}");
                    for out in &rep.outcomes {
                        match out {
                            UndoItemOutcome::Restored { key, value, prior } => {
                                println!("  [RESTORED]           {key}\\{value} -> {prior}");
                            }
                            UndoItemOutcome::ConflictPreserved {
                                key,
                                value,
                                expected,
                                live,
                            } => {
                                println!(
                                    "  [CONFLICT-PRESERVED] {key}\\{value}: expected {expected}, live is {live} (user edit kept)"
                                );
                            }
                            UndoItemOutcome::AlreadyUndone { key, value } => {
                                println!("  [ALREADY-UNDONE]     {key}\\{value}");
                            }
                            UndoItemOutcome::SkippedNotApplied { key, value, reason } => {
                                println!("  [SKIP-NOT-APPLIED]   {key}\\{value} ({reason})");
                            }
                            UndoItemOutcome::Error { key, value, error } => {
                                eprintln!("  [ERR]                {key}\\{value}: {error}");
                            }
                        }
                    }
                    println!(
                        "  Summary: restored {}, conflict-preserved {}, errors {}.",
                        rep.count_restored(),
                        rep.count_conflicts(),
                        rep.count_errors()
                    );
                    i32::from(rep.count_errors() > 0)
                }
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    1
                }
            }
        }
        _ => 2,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::HashSet;

    #[derive(Default)]
    struct MockReg {
        values: RefCell<HashMap<String, RegReadState>>,
        fail_set_on: RefCell<Option<String>>,
        corrupt_readback_on: RefCell<Option<String>>,
        writes: RefCell<Vec<(String, String, u32)>>,
        deletes: RefCell<Vec<(String, String)>>,
    }

    impl MockReg {
        fn k(key: &str, val: &str) -> String {
            format!(r"{key}\{val}").to_ascii_lowercase()
        }
        fn seed(&self, key: &str, val: &str, st: RegReadState) {
            self.values.borrow_mut().insert(Self::k(key, val), st);
        }
    }

    impl RegBackend for MockReg {
        fn read_state(&self, key: &str, value_name: &str) -> RegReadState {
            let k = Self::k(key, value_name);
            if self.corrupt_readback_on.borrow().as_deref() == Some(value_name)
                && self.writes.borrow().iter().any(|(_, v, _)| v == value_name)
            {
                return RegReadState::Dword(99);
            }
            self.values
                .borrow()
                .get(&k)
                .cloned()
                .unwrap_or(RegReadState::Absent)
        }

        fn set_dword(&self, key: &str, value_name: &str, val: u32) -> Result<(), String> {
            if let Some(rule) = is_denied_by_sacred_list(key, value_name) {
                return Err(format!("denied: {}", rule.id));
            }
            if self.fail_set_on.borrow().as_deref() == Some(value_name) {
                return Err("mock access denied (5)".into());
            }
            self.writes
                .borrow_mut()
                .push((key.to_string(), value_name.to_string(), val));
            self.values
                .borrow_mut()
                .insert(Self::k(key, value_name), RegReadState::Dword(val));
            Ok(())
        }

        fn delete_value(&self, key: &str, value_name: &str) -> Result<(), String> {
            self.deletes
                .borrow_mut()
                .push((key.to_string(), value_name.to_string()));
            self.values.borrow_mut().remove(&Self::k(key, value_name));
            Ok(())
        }
    }

    #[derive(Default)]
    struct MockJournal {
        content: RefCell<String>,
        fail_on_call: RefCell<Option<usize>>,
        calls: RefCell<usize>,
    }

    impl JournalSink for MockJournal {
        fn append_and_sync(&self, line: &str) -> Result<(), String> {
            let mut c = self.calls.borrow_mut();
            *c += 1;
            if *self.fail_on_call.borrow() == Some(*c) {
                return Err("simulated disk full / fsync error".into());
            }
            self.content.borrow_mut().push_str(line);
            Ok(())
        }

        fn read_all(&self) -> Result<String, String> {
            Ok(self.content.borrow().clone())
        }
    }

    #[test]
    fn allowlist_has_zero_intersection_with_sacred_denylist() {
        let mut seen = HashSet::new();
        for entry in TRIM_ALLOWLIST {
            assert!(
                entry.key.starts_with(r"HKCU\"),
                "non-HKCU allowlist entry: {}",
                entry.key
            );
            assert!(!entry.value.is_empty());
            assert!(!entry.label.is_empty());
            assert_eq!(entry.target_value, 0);
            assert!(
                seen.insert((entry.key.to_ascii_lowercase(), entry.value.to_ascii_lowercase())),
                "duplicate allowlist entry: {}\\{}",
                entry.key,
                entry.value
            );
            assert_eq!(
                is_denied_by_sacred_list(entry.key, entry.value),
                None,
                "allowlist entry collided with sacred denylist: {}\\{}",
                entry.key,
                entry.value
            );
        }
        assert_eq!(TRIM_ALLOWLIST.len(), 11);

        // Explicitly confirm sacred items and HKLM are blocked
        let forbidden: &[(&str, &str)] = &[
            (r"HKCU\Software\Classes\.txt\ShellNew", "NullFile"),
            (r"HKCU\Software\Classes\RustWinPad.File\shell\open\command", ""),
            (r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts\.txt\UserChoice", "ProgId"),
            (r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\notepad.exe", "Debugger"),
            (r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer", "AltTabSettings"),
            (r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "TaskbarDa"),
            (r"HKLM\SYSTEM\CurrentControlSet\Services\cbdhsvc", "Start"),
            (r"HKLM\SYSTEM\CurrentControlSet\Services\WpnService", "Start"),
            (r"HKLM\SYSTEM\CurrentControlSet\Services\WpnUserService", "Start"),
            (r"HKCU\Software\Microsoft\TextInputHost", "Enabled"),
            (r"HKCU\Software\Microsoft\ScreenSketch", "Enabled"),
            (r"HKLM\SYSTEM\CurrentControlSet\Services\AppXSvc", "Start"),
            (r"HKLM\SYSTEM\CurrentControlSet\Services\ClipSVC", "Start"),
            (r"HKCU\Software\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}", "pv"),
            (r"HKCU\Software\Microsoft\VCLibs", "Enabled"),
            (r"HKCU\Software\Microsoft\AIFabric.CBS", "Enabled"),
            (r"HKCU\Software\Microsoft\OneDrive", "Enable"),
            (r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders", "Desktop"),
            (r"HKCU\Software\Microsoft\GameBar", "AllowAutoGameMode"),
            (r"HKCU\Software\Microsoft\Avalon.Graphics", "DisableHWAcceleration"),
            (r"HKCU\Software\Microsoft\Direct3D", "ForceWARP"),
            (r"HKCU\Software\RustWin\Boot", "bcdedit"),
            (r"HKCU\Software\RustWin\Mem", "PagingFiles"),
        ];
        for &(k, v) in forbidden {
            assert!(
                is_denied_by_sacred_list(k, v).is_some(),
                "expected sacred denylist to block {k}\\{v}"
            );
        }
    }

    #[test]
    fn journal_fsync_failure_aborts_before_any_registry_write() {
        let reg = MockReg::default();
        let test_entries = &[TrimEntry {
            key: r"HKCU\Software\RustWinTest\Mock",
            value: "A",
            target_value: 0,
            label: "mock A",
        }];
        reg.seed(test_entries[0].key, "A", RegReadState::Dword(1));
        let journal = MockJournal::default();
        *journal.fail_on_call.borrow_mut() = Some(1);

        let err = apply_trim_with(&reg, &journal, test_entries).unwrap_err();
        assert!(err.contains("journal fsync failed"));
        assert!(reg.writes.borrow().is_empty(), "registry must not be mutated when journal fails");
    }

    #[test]
    fn apply_and_undo_preserve_user_conflicts_and_handle_absent_and_types() {
        let key = r"HKCU\Software\RustWinTest\Mock";
        let entries = &[
            TrimEntry { key, value: "WasOne", target_value: 0, label: "was 1" },
            TrimEntry { key, value: "WasAbsent", target_value: 0, label: "was absent" },
            TrimEntry { key, value: "UserLater", target_value: 0, label: "user edits later" },
            TrimEntry { key, value: "AlreadyZero", target_value: 0, label: "already 0" },
            TrimEntry { key, value: "WrongType", target_value: 0, label: "string value" },
            TrimEntry { key, value: "Locked", target_value: 0, label: "access denied" },
        ];
        let reg = MockReg::default();
        reg.seed(key, "WasOne", RegReadState::Dword(1));
        reg.seed(key, "UserLater", RegReadState::Dword(2));
        reg.seed(key, "AlreadyZero", RegReadState::Dword(0));
        reg.seed(key, "WrongType", RegReadState::OtherType(1));
        reg.seed(key, "Locked", RegReadState::Unreadable(5));

        let journal = MockJournal::default();
        let rep = apply_trim_with(&reg, &journal, entries).unwrap();
        assert_eq!(rep.applied, 3);
        assert_eq!(rep.already_trimmed, 1);
        assert_eq!(rep.skipped, 2);
        assert!(rep.failed.is_none());
        assert_eq!(reg.read_state(key, "WasOne"), RegReadState::Dword(0));
        assert_eq!(reg.read_state(key, "WasAbsent"), RegReadState::Dword(0));
        assert_eq!(reg.read_state(key, "UserLater"), RegReadState::Dword(0));
        assert_eq!(reg.read_state(key, "WrongType"), RegReadState::OtherType(1));
        assert_eq!(reg.read_state(key, "Locked"), RegReadState::Unreadable(5));

        // Simulate user changing UserLater back to 5 after apply.
        reg.seed(key, "UserLater", RegReadState::Dword(5));

        let undo = undo_trim_with(&reg, &journal, None).unwrap();
        assert_eq!(undo.tx_id, rep.tx_id);
        assert_eq!(undo.count_restored(), 2);
        assert_eq!(undo.count_conflicts(), 1);
        assert_eq!(undo.count_errors(), 0);
        assert_eq!(reg.read_state(key, "WasOne"), RegReadState::Dword(1));
        assert_eq!(reg.read_state(key, "WasAbsent"), RegReadState::Absent);
        assert_eq!(
            reg.read_state(key, "UserLater"),
            RegReadState::Dword(5),
            "user edit must be preserved on undo"
        );
    }

    #[test]
    fn readback_mismatch_and_set_failure_stop_apply_cleanly() {
        let key = r"HKCU\Software\RustWinTest\MockFail";
        let entries = &[
            TrimEntry { key, value: "First", target_value: 0, label: "first" },
            TrimEntry { key, value: "Second", target_value: 0, label: "second" },
        ];

        let reg = MockReg::default();
        reg.seed(key, "First", RegReadState::Dword(1));
        reg.seed(key, "Second", RegReadState::Dword(1));
        *reg.corrupt_readback_on.borrow_mut() = Some("First".into());
        let journal = MockJournal::default();
        let rep = apply_trim_with(&reg, &journal, entries).unwrap();
        assert_eq!(rep.applied, 0);
        assert!(rep.failed.as_deref().is_some_and(|s| s.contains("readback mismatch")));
        assert_eq!(reg.read_state(key, "Second"), RegReadState::Dword(1));

        let reg2 = MockReg::default();
        reg2.seed(key, "First", RegReadState::Dword(1));
        reg2.seed(key, "Second", RegReadState::Dword(1));
        *reg2.fail_set_on.borrow_mut() = Some("Second".into());
        let j2 = MockJournal::default();
        let rep2 = apply_trim_with(&reg2, &j2, entries).unwrap();
        assert_eq!(rep2.applied, 1);
        assert!(rep2.failed.as_deref().is_some_and(|s| s.contains("Second")));
        let undo2 = undo_trim_with(&reg2, &j2, rep2.tx_id.as_deref()).unwrap();
        assert_eq!(undo2.count_restored(), 1);
        assert!(undo2.outcomes.iter().any(|o| matches!(
            o,
            UndoItemOutcome::SkippedNotApplied { value, .. } if value == "Second"
        )));
    }

    #[test]
    fn dry_run_json_is_well_formed_and_reports_counts() {
        let key = r"HKCU\Software\RustWinTest\Json";
        let entries = &[
            TrimEntry { key, value: "A", target_value: 0, label: "Tip \"A\"" },
            TrimEntry { key, value: "B", target_value: 0, label: "Tip B" },
        ];
        let reg = MockReg::default();
        reg.seed(key, "A", RegReadState::Dword(1));
        reg.seed(key, "B", RegReadState::Dword(0));
        let plan = plan_trim(&reg, entries);
        let j = format_dry_run_json(&plan);
        assert!(j.contains("\"mode\":\"dry-run\""));
        assert!(j.contains("\"hkcu_only\":true"));
        assert!(j.contains("\"would_change_count\":1"));
        assert!(j.contains("\"already_trimmed_count\":1"));
        assert!(j.contains(r#"Tip \"A\""#));
    }

    #[test]
    fn undo_all_restores_every_transaction_and_terminates_on_write_errors() {
        let key = r"HKCU\Software\RustWinTest\UndoAll";
        let entry = |value: &'static str| TrimEntry { key, value, target_value: 0, label: value };
        let reg = MockReg::default();
        reg.seed(key, "First", RegReadState::Dword(1));
        reg.seed(key, "Second", RegReadState::Dword(1));
        let journal = MockJournal::default();
        apply_trim_with(&reg, &journal, &[entry("First")]).unwrap();
        apply_trim_with(&reg, &journal, &[entry("Second")]).unwrap();

        *reg.fail_set_on.borrow_mut() = Some("Second".into());
        let rep = undo_all_trim_with(&reg, &journal).unwrap();
        assert_eq!((rep.restored, rep.errors), (1, 1));
        assert_eq!(reg.read_state(key, "First"), RegReadState::Dword(1));

        *reg.fail_set_on.borrow_mut() = None;
        let rep = undo_all_trim_with(&reg, &journal).unwrap();
        assert_eq!((rep.restored, rep.errors), (1, 0));
        assert_eq!(reg.read_state(key, "Second"), RegReadState::Dword(1));
    }

    #[test]
    fn undo_skips_conflict_only_tx_to_undo_earlier_applied_tx() {
        let key = r"HKCU\Software\RustWinTest\SkipConflict";
        let tx1_entries = &[TrimEntry {
            key,
            value: "EarlierKey",
            target_value: 0,
            label: "earlier",
        }];
        let tx2_entries = &[TrimEntry {
            key,
            value: "NewerConflictKey",
            target_value: 0,
            label: "newer",
        }];
        let reg = MockReg::default();
        reg.seed(key, "EarlierKey", RegReadState::Dword(1));
        reg.seed(key, "NewerConflictKey", RegReadState::Dword(1));
        let journal = MockJournal::default();

        let rep1 = apply_trim_with(&reg, &journal, tx1_entries).unwrap();
        let rep2 = apply_trim_with(&reg, &journal, tx2_entries).unwrap();
        assert_ne!(rep1.tx_id, rep2.tx_id);

        // User modifies NewerConflictKey after tx2 so tx2 becomes conflict-only on undo.
        reg.seed(key, "NewerConflictKey", RegReadState::Dword(9));

        let undo1 = undo_trim_with(&reg, &journal, None).unwrap();
        assert_eq!(undo1.tx_id, rep2.tx_id);
        assert_eq!(undo1.count_restored(), 0);
        assert_eq!(undo1.count_conflicts(), 1);
        assert_eq!(reg.read_state(key, "NewerConflictKey"), RegReadState::Dword(9));

        // Second implicit --undo must skip conflict-only tx2 and restore earlier tx1.
        let undo2 = undo_trim_with(&reg, &journal, None).unwrap();
        assert_eq!(undo2.tx_id, rep1.tx_id);
        assert_eq!(undo2.count_restored(), 1);
        assert_eq!(undo2.count_conflicts(), 0);
        assert_eq!(reg.read_state(key, "EarlierKey"), RegReadState::Dword(1));

        // Third implicit --undo reports nothing undoable left.
        let undo3 = undo_trim_with(&reg, &journal, None).unwrap();
        assert_eq!(undo3.tx_id, None);
        assert!(undo3.outcomes.is_empty());
    }

    #[test]
    fn isolated_hkcu_synthetic_key_roundtrip_cleans_up_on_drop() {
        #[link(name = "advapi32")]
        unsafe extern "system" {
            fn RegDeleteTreeW(hKey: isize, lpSubKey: *const u16) -> i32;
        }
        struct Cleanup {
            subkey: String,
            journal_path: PathBuf,
        }
        impl Drop for Cleanup {
            fn drop(&mut self) {
                if let Ok(w) = to_wide_nul(&self.subkey) {
                    // SAFETY: Deletes only our isolated synthetic test subkey under HKCU\Software\RustWinTest\.
                    unsafe {
                        let _ = RegDeleteTreeW(HKEY_CURRENT_USER, w.as_ptr());
                    }
                }
                let _ = fs::remove_file(&self.journal_path);
            }
        }

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let subkey = format!(r"Software\RustWinTest\trim-{}-{nanos}", std::process::id());
        let full_key: &'static str = Box::leak(format!(r"HKCU\{subkey}").into_boxed_str());
        let jpath = std::env::temp_dir().join(format!("rustwin-trim-test-{}-{nanos}.tsv", std::process::id()));
        let _cleanup = Cleanup {
            subkey,
            journal_path: jpath.clone(),
        };

        let backend = Win32HkcuBackend;
        backend.set_dword(full_key, "Existing", 1).unwrap();
        backend.set_dword(full_key, "ConflictKey", 1).unwrap();

        let entries = [
            TrimEntry { key: full_key, value: "Existing", target_value: 0, label: "existing" },
            TrimEntry { key: full_key, value: "Missing", target_value: 0, label: "missing" },
            TrimEntry { key: full_key, value: "ConflictKey", target_value: 0, label: "conflict" },
        ];
        let sink = FileJournal::new(jpath);
        let rep = apply_trim_with(&backend, &sink, &entries).unwrap();
        assert_eq!(rep.applied, 3);
        assert!(rep.failed.is_none());
        assert_eq!(backend.read_state(full_key, "Existing"), RegReadState::Dword(0));
        assert_eq!(backend.read_state(full_key, "Missing"), RegReadState::Dword(0));

        // User modifies ConflictKey after apply.
        backend.set_dword(full_key, "ConflictKey", 7).unwrap();

        let undo = undo_trim_with(&backend, &sink, rep.tx_id.as_deref()).unwrap();
        assert_eq!(undo.count_restored(), 2);
        assert_eq!(undo.count_conflicts(), 1);
        assert_eq!(backend.read_state(full_key, "Existing"), RegReadState::Dword(1));
        assert_eq!(backend.read_state(full_key, "Missing"), RegReadState::Absent);
        assert_eq!(backend.read_state(full_key, "ConflictKey"), RegReadState::Dword(7));
    }
}
