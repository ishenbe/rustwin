//! Verified, reversible Windows 10/11 OS Fix Engine (`rustwin fix --audit | --apply | --rollback`).
//! Strictly HKCU-only for all registry writes; HKLM system settings (`LongPathsEnabled`,
//! `NtfsDisableLastAccessUpdate`) are read-only audits so rollback can never break system paths.
//! Persists a pre-apply snapshot of original values before first mutation.

use std::collections::HashMap;
use std::ffi::OsString;
use std::fs;
use std::os::windows::ffi::OsStringExt;
use std::path::PathBuf;

use crate::sys::{reg_query_value, run_silent_result};

fn system32_reg_exe() -> String {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetSystemDirectoryW(lpBuffer: *mut u16, uSize: u32) -> u32;
    }
    let mut buf = [0u16; 260];
    // SAFETY: `buf` is valid writable UTF-16 storage of length `buf.len()`.
    let n = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    let dir = if n > 0 && n < buf.len() {
        let p = PathBuf::from(OsString::from_wide(&buf[..n]));
        if p.is_absolute() {
            p
        } else {
            PathBuf::from(format!(
                "{}:\\Windows\\System32",
                rustwin_vram::paths::system_drive_letter()
            ))
        }
    } else {
        PathBuf::from(format!(
            "{}:\\Windows\\System32",
            rustwin_vram::paths::system_drive_letter()
        ))
    };
    dir.join("reg.exe").to_string_lossy().into_owned()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FixScope {
    Hkcu,
    AuditOnly,
    NotApplicable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegKind {
    Sz,
    Dword,
}

#[derive(Debug, Clone)]
pub struct RegOp {
    pub key: &'static str,
    pub value_name: Option<&'static str>, // None = (Default)
    pub kind: RegKind,
    pub target: &'static str,
    pub stock: Option<&'static str>, // Fallback if no snapshot exists (None = delete value)
    pub rollback_delete_tree: Option<&'static str>, // Explicit HKCU key tree to remove on rollback
    pub ntfs_bit0_mask: bool,        // Only true for NtfsDisableLastAccessUpdate
}

#[derive(Debug, Clone)]
pub struct WinFix {
    pub id: &'static str,
    pub title: &'static str,
    pub problem: &'static str,
    pub scope: FixScope,
    pub ops: Vec<RegOp>,
    pub na_reason: Option<&'static str>,
}

#[derive(Debug, Clone)]
pub struct FixStatus {
    pub id: &'static str,
    pub title: &'static str,
    pub problem: &'static str,
    pub scope: FixScope,
    pub applied: bool,
    pub detail: String,
}

fn reg_op(
    key: &'static str,
    value_name: Option<&'static str>,
    kind: RegKind,
    target: &'static str,
    stock: Option<&'static str>,
) -> RegOp {
    RegOp {
        key,
        value_name,
        kind,
        target,
        stock,
        rollback_delete_tree: None,
        ntfs_bit0_mask: false,
    }
}

pub fn catalog() -> Vec<WinFix> {
    catalog_for_os(rustwin_vram::nt_basis::is_windows_11())
}

pub(crate) fn catalog_for_os(is_win11: bool) -> Vec<WinFix> {
    let classic_ctx_fix = if is_win11 {
        WinFix {
            id: "explorer-classic-context",
            title: "Fast Classic Right-Click Context Menu",
            problem: "Eliminates Windows 11 XAML right-click lag in native Explorer & Open/Save dialogs",
            scope: FixScope::Hkcu,
            ops: vec![RegOp {
                key: r"HKCU\Software\Classes\CLSID\{86ca1aa0-34aa-4e83-a5c9-5291105232b9}\InprocServer32",
                value_name: None,
                kind: RegKind::Sz,
                target: "",
                stock: None,
                rollback_delete_tree: Some(r"HKCU\Software\Classes\CLSID\{86ca1aa0-34aa-4e83-a5c9-5291105232b9}"),
                ntfs_bit0_mask: false,
            }],
            na_reason: None,
        }
    } else {
        WinFix {
            id: "explorer-classic-context",
            title: "Fast Classic Right-Click Context Menu",
            problem: "Windows 10 already uses classic context menu",
            scope: FixScope::NotApplicable,
            ops: Vec::new(),
            na_reason: Some("Windows 10 already uses classic context menu"),
        }
    };

    let taskbar_bloat_fix = if is_win11 {
        WinFix {
            id: "taskbar-bloat-off",
            title: "Disable Taskbar Widgets & Sluggish Animations",
            problem: "Removes Widgets background WebView2 RAM overhead and taskbar delay",
            scope: FixScope::Hkcu,
            ops: vec![
                reg_op(
                    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
                    Some("TaskbarDa"),
                    RegKind::Dword,
                    "0",
                    Some("1"),
                ),
                reg_op(
                    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
                    Some("TaskbarAnimations"),
                    RegKind::Dword,
                    "0",
                    Some("1"),
                ),
            ],
            na_reason: None,
        }
    } else {
        WinFix {
            id: "taskbar-bloat-off",
            title: "Disable News & Interests & Taskbar Animations",
            problem: "Turns off Windows 10 News & Interests taskbar feed and taskbar animation delay",
            scope: FixScope::Hkcu,
            ops: vec![
                reg_op(
                    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Feeds",
                    Some("ShellFeedsTaskbarViewMode"),
                    RegKind::Dword,
                    "2",
                    Some("0"),
                ),
                reg_op(
                    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
                    Some("TaskbarAnimations"),
                    RegKind::Dword,
                    "0",
                    Some("1"),
                ),
            ],
            na_reason: None,
        }
    };

    vec![
        WinFix {
            id: "explorer-folder-type",
            title: "Disable Automatic Folder Type Sniffing",
            problem: "Fixes Explorer green loading bar & massive folder freeze on media/download folders",
            scope: FixScope::Hkcu,
            ops: vec![reg_op(
                r"HKCU\Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\Bags\AllFolders\Shell",
                Some("FolderType"),
                RegKind::Sz,
                "NotSpecified",
                None,
            )],
            na_reason: None,
        },
        classic_ctx_fix,
        WinFix {
            id: "explorer-privacy-hang",
            title: "Disable Explorer Home Recent/Frequent Hang",
            problem: "Prevents Explorer freezing when offline/slow paths sit in Quick Access",
            scope: FixScope::Hkcu,
            ops: vec![
                reg_op(
                    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer",
                    Some("ShowRecent"),
                    RegKind::Dword,
                    "0",
                    Some("1"),
                ),
                reg_op(
                    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer",
                    Some("ShowFrequent"),
                    RegKind::Dword,
                    "0",
                    Some("1"),
                ),
            ],
            na_reason: None,
        },
        WinFix {
            id: "explorer-sync-ads",
            title: "Disable Explorer Sync Provider Ads",
            problem: "Removes OneDrive promotional banners inside Explorer",
            scope: FixScope::Hkcu,
            ops: vec![reg_op(
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
                Some("ShowSyncProviderNotifications"),
                RegKind::Dword,
                "0",
                Some("1"),
            )],
            na_reason: None,
        },
        WinFix {
            id: "search-bing-off",
            title: "Disable Start Menu Bing Web Search Lag",
            problem: "Stops Start/Search typing micro-stutters caused by cloud Bing queries",
            scope: FixScope::Hkcu,
            ops: vec![
                reg_op(
                    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Search",
                    Some("BingSearchEnabled"),
                    RegKind::Dword,
                    "0",
                    Some("1"),
                ),
                reg_op(
                    r"HKCU\Software\Policies\Microsoft\Windows\Explorer",
                    Some("DisableSearchBoxSuggestions"),
                    RegKind::Dword,
                    "1",
                    None,
                ),
            ],
            na_reason: None,
        },
        WinFix {
            id: "start-ads-off",
            title: "Disable Start Menu & Shell Suggestions Bloat",
            problem: "Stops silent Start/Settings promotional content & background tips",
            scope: FixScope::Hkcu,
            ops: vec![
                reg_op(
                    r"HKCU\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
                    Some("SystemPaneSuggestionsEnabled"),
                    RegKind::Dword,
                    "0",
                    Some("1"),
                ),
                reg_op(
                    r"HKCU\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
                    Some("SoftLandingEnabled"),
                    RegKind::Dword,
                    "0",
                    Some("1"),
                ),
                reg_op(
                    r"HKCU\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
                    Some("SubscribedContent-338388Enabled"),
                    RegKind::Dword,
                    "0",
                    Some("1"),
                ),
                reg_op(
                    r"HKCU\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
                    Some("SubscribedContent-338389Enabled"),
                    RegKind::Dword,
                    "0",
                    Some("1"),
                ),
            ],
            na_reason: None,
        },
        WinFix {
            id: "gamedvr-off",
            title: "Disable Background GameDVR Capture Overhead",
            problem: "Mitigates Win10/11 frame-pacing stutters & GPU capture hooks",
            scope: FixScope::Hkcu,
            ops: vec![
                reg_op(
                    r"HKCU\Software\Microsoft\Windows\CurrentVersion\GameDVR",
                    Some("AppCaptureEnabled"),
                    RegKind::Dword,
                    "0",
                    Some("1"),
                ),
                reg_op(
                    r"HKCU\System\GameConfigStore",
                    Some("GameDVR_Enabled"),
                    RegKind::Dword,
                    "0",
                    Some("1"),
                ),
            ],
            na_reason: None,
        },
        taskbar_bloat_fix,
        WinFix {
            id: "ui-snappy-cleartype",
            title: "Instant 0ms Menus & Crisp ClearType",
            problem: "Replaces sluggish 400ms menu delay with 0ms and enforces ClearType",
            scope: FixScope::Hkcu,
            ops: vec![
                reg_op(
                    r"HKCU\Control Panel\Desktop",
                    Some("MenuShowDelay"),
                    RegKind::Sz,
                    "0",
                    Some("400"),
                ),
                reg_op(
                    r"HKCU\Control Panel\Desktop",
                    Some("FontSmoothing"),
                    RegKind::Sz,
                    "2",
                    Some("2"),
                ),
                reg_op(
                    r"HKCU\Control Panel\Desktop",
                    Some("FontSmoothingType"),
                    RegKind::Dword,
                    "2",
                    Some("2"),
                ),
            ],
            na_reason: None,
        },
        WinFix {
            id: "win-instant-animations",
            title: "Zero-Latency Minimize/Maximize Windows",
            problem: "Eliminates 250ms DWM window minimize/maximize animation lag",
            scope: FixScope::Hkcu,
            ops: vec![reg_op(
                r"HKCU\Control Panel\Desktop\WindowMetrics",
                Some("MinAnimate"),
                RegKind::Sz,
                "0",
                Some("1"),
            )],
            na_reason: None,
        },
        WinFix {
            id: "win-snappy-input",
            title: "Responsive Keyboard Repeat & 100ms Hover",
            problem: "Shortens 400ms mouse hover lag to 100ms without causing double-typing or jittery tooltips",
            scope: FixScope::Hkcu,
            ops: vec![
                reg_op(
                    r"HKCU\Control Panel\Keyboard",
                    Some("KeyboardDelay"),
                    RegKind::Sz,
                    "1",
                    Some("1"),
                ),
                reg_op(
                    r"HKCU\Control Panel\Keyboard",
                    Some("KeyboardSpeed"),
                    RegKind::Sz,
                    "31",
                    Some("31"),
                ),
                reg_op(
                    r"HKCU\Control Panel\Mouse",
                    Some("MouseHoverTime"),
                    RegKind::Sz,
                    "100",
                    Some("400"),
                ),
            ],
            na_reason: None,
        },
        WinFix {
            id: "win-startup-delay-zero",
            title: "Remove 10s Login Startup Throttle",
            problem: "Eliminates Windows artificial post-sign-in delay for startup apps",
            scope: FixScope::Hkcu,
            ops: vec![reg_op(
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Serialize",
                Some("StartupDelayInMSec"),
                RegKind::Dword,
                "0",
                None,
            )],
            na_reason: None,
        },
        WinFix {
            id: "win-fast-app-close",
            title: "Safe Hung-App & Shutdown Timeouts",
            problem: "Cuts sluggish 20s shutdown stalls to 10s while preserving 5s hang grace for SQLite/IDE/Docker flushes",
            scope: FixScope::Hkcu,
            ops: vec![
                reg_op(
                    r"HKCU\Control Panel\Desktop",
                    Some("HungAppTimeout"),
                    RegKind::Sz,
                    "5000",
                    Some("5000"),
                ),
                reg_op(
                    r"HKCU\Control Panel\Desktop",
                    Some("WaitToKillAppTimeout"),
                    RegKind::Sz,
                    "10000",
                    Some("20000"),
                ),
            ],
            na_reason: None,
        },
        WinFix {
            id: "ntfs-long-paths-audit",
            title: "Audit Win32 Long Paths (>260 chars, HKLM)",
            problem: "Verifies HKLM LongPathsEnabled=1 (read-only audit; never reverted on rollback)",
            scope: FixScope::AuditOnly,
            ops: vec![reg_op(
                r"HKLM\SYSTEM\CurrentControlSet\Control\FileSystem",
                Some("LongPathsEnabled"),
                RegKind::Dword,
                "1",
                None,
            )],
            na_reason: None,
        },
        WinFix {
            id: "ntfs-last-access-audit",
            title: "Audit NTFS LastAccess Timestamp Overhead",
            problem: "Verifies SSD write amplification from LastAccess updates is disabled (read-only)",
            scope: FixScope::AuditOnly,
            ops: vec![RegOp {
                key: r"HKLM\SYSTEM\CurrentControlSet\Control\FileSystem",
                value_name: Some("NtfsDisableLastAccessUpdate"),
                kind: RegKind::Dword,
                target: "1",
                stock: None,
                rollback_delete_tree: None,
                ntfs_bit0_mask: true,
            }],
            na_reason: None,
        },
    ]
}

fn value_matches(actual: Option<&str>, op: &RegOp) -> bool {
    let Some(raw) = actual else { return false };
    match op.kind {
        RegKind::Sz => raw.trim().eq_ignore_ascii_case(op.target),
        RegKind::Dword => {
            let trimmed = raw.trim();
            let parsed = if let Some(hex) = trimmed.strip_prefix("0x").or_else(|| trimmed.strip_prefix("0X")) {
                u64::from_str_radix(hex, 16).ok()
            } else {
                trimmed.parse::<u64>().ok()
            };
            let exp = op.target.parse::<u64>().ok();
            match (parsed, exp) {
                (Some(v), Some(1)) if op.ntfs_bit0_mask && v >= 0x8000_0000 => (v & 1) == 1,
                (Some(v), Some(e)) => v == e,
                _ => false,
            }
        }
    }
}

fn snapshot_path() -> PathBuf {
    rustwin_vram::paths::data_dir().join("rustwin-reg-snapshot.tsv")
}

fn snapshot_key(op: &RegOp) -> String {
    format!("{}|{}", op.key, op.value_name.unwrap_or("(default)"))
}

/// Saves original HKCU values strictly once per key (preserving prior entries and appending
/// newly added catalog keys) so rollback restores exact prior state.
fn ensure_snapshot_saved() -> Result<(), String> {
    let path = snapshot_path();
    if !rustwin_vram::paths::has_no_reparse_in_chain(&path) {
        return Err(format!(
            "refusing to write registry snapshot through reparse point: {}",
            path.display()
        ));
    }
    let existing = load_snapshot();
    let mut lines: Vec<String> = fs::read_to_string(&path)
        .map(|t| t.lines().map(ToString::to_string).collect())
        .unwrap_or_default();
    let mut added = false;
    for fix in catalog() {
        if fix.scope != FixScope::Hkcu {
            continue;
        }
        for op in &fix.ops {
            let k = snapshot_key(op);
            if existing.contains_key(&k) {
                continue;
            }
            let encoded = match reg_query_value(op.key, op.value_name) {
                Some(v) => format!("SET\t{}", v.replace(['\t', '\r', '\n'], " ")),
                None => "ABSENT\t".to_string(),
            };
            lines.push(format!("{k}\t{encoded}"));
            added = true;
        }
    }
    if !added && path.exists() {
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create snapshot dir: {e}"))?;
    }
    let tmp = path.with_extension(format!("{}.tsv.tmp", std::process::id()));
    if !rustwin_vram::paths::has_no_reparse_in_chain(&tmp) {
        return Err(format!(
            "refusing to write temp registry snapshot through reparse point: {}",
            tmp.display()
        ));
    }
    fs::write(&tmp, lines.join("\n")).map_err(|e| format!("write snapshot tmp: {e}"))?;
    if let Err(e) = fs::rename(&tmp, &path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("replace snapshot: {e}"));
    }
    Ok(())
}

#[repr(C)]
struct AnimationInfo {
    cb_size: u32,
    i_min_animate: i32,
}

#[link(name = "user32")]
unsafe extern "system" {
    fn SystemParametersInfoW(
        uiAction: u32,
        uiParam: u32,
        pvParam: *mut std::ffi::c_void,
        fWinIni: u32,
    ) -> i32;
}

/// Applies instant UI responsiveness parameters live via `SystemParametersInfoW` (no relogin needed).
pub fn apply_live_spi_responsiveness(fast: bool) {
    const SPI_SETKEYBOARDDELAY: u32 = 0x0017;
    const SPI_SETKEYBOARDSPEED: u32 = 0x000B;
    const SPI_SETANIMATION: u32 = 0x0049;
    const SPI_SETMOUSEHOVERTIME: u32 = 0x0067;
    const SPI_SETMENUSHOWDELAY: u32 = 0x006B;
    const SPI_SETCLIENTAREAANIMATION: u32 = 0x1043;
    const SPIF_SENDCHANGE: u32 = 0x0002;

    let mut anim = AnimationInfo {
        cb_size: std::mem::size_of::<AnimationInfo>() as u32,
        i_min_animate: if fast { 0 } else { 1 },
    };
    let menu_delay: u32 = if fast { 0 } else { 400 };
    let hover_ms: u32 = if fast { 100 } else { 400 };
    let kb_delay: u32 = 1;
    let kb_speed: u32 = 31;
    let client_anim: usize = usize::from(!fast);

    // SAFETY: Valid Win32 SPI constants and stack-local pointers.
    unsafe {
        let _ = SystemParametersInfoW(
            SPI_SETANIMATION,
            anim.cb_size,
            (&mut anim as *mut AnimationInfo).cast(),
            SPIF_SENDCHANGE,
        );
        let _ = SystemParametersInfoW(SPI_SETMENUSHOWDELAY, menu_delay, std::ptr::null_mut(), SPIF_SENDCHANGE);
        let _ = SystemParametersInfoW(SPI_SETMOUSEHOVERTIME, hover_ms, std::ptr::null_mut(), SPIF_SENDCHANGE);
        let _ = SystemParametersInfoW(SPI_SETKEYBOARDDELAY, kb_delay, std::ptr::null_mut(), SPIF_SENDCHANGE);
        let _ = SystemParametersInfoW(SPI_SETKEYBOARDSPEED, kb_speed, std::ptr::null_mut(), SPIF_SENDCHANGE);
        let _ = SystemParametersInfoW(
            SPI_SETCLIENTAREAANIMATION,
            0,
            client_anim as *mut std::ffi::c_void,
            SPIF_SENDCHANGE,
        );
    }
}

fn resolve_snapshot_read_path() -> Option<PathBuf> {
    let primary = snapshot_path();
    if primary.is_file() && rustwin_vram::paths::is_safe_local_path(&primary, false) {
        return Some(primary);
    }
    let user_fallback = rustwin_vram::paths::local_appdata_root()
        .join("data")
        .join("rustwin-reg-snapshot.tsv");
    if user_fallback != primary
        && user_fallback.is_file()
        && rustwin_vram::paths::is_safe_local_path(&user_fallback, false)
    {
        return Some(user_fallback);
    }
    None
}

fn load_snapshot() -> HashMap<String, Option<String>> {
    let mut map = HashMap::new();
    let Some(path) = resolve_snapshot_read_path() else {
        return map;
    };
    let Ok(text) = fs::read_to_string(path) else {
        return map;
    };
    for line in text.lines() {
        let mut parts = line.splitn(3, '\t');
        let (Some(k), Some(state), val) = (parts.next(), parts.next(), parts.next()) else {
            continue;
        };
        if state == "ABSENT" {
            map.insert(k.to_string(), None);
        } else if state == "SET" {
            map.insert(k.to_string(), Some(val.unwrap_or("").to_string()));
        }
    }
    map
}

fn audit_catalog(items: &[WinFix]) -> Vec<FixStatus> {
    let mut results = Vec::new();
    for fix in items {
        if fix.scope == FixScope::NotApplicable {
            results.push(FixStatus {
                id: fix.id,
                title: fix.title,
                problem: fix.problem,
                scope: fix.scope,
                applied: true,
                detail: fix
                    .na_reason
                    .unwrap_or("Not applicable on this Windows version")
                    .to_string(),
            });
            continue;
        }
        let mut ok_count = 0usize;
        let mut details = Vec::new();
        for op in &fix.ops {
            let val = reg_query_value(op.key, op.value_name);
            if value_matches(val.as_deref(), op) {
                ok_count += 1;
            }
            let name = op.value_name.unwrap_or("(default)");
            let shown = match val.as_deref() {
                Some("") => "\"\"",
                Some(v) => v,
                None => "(absent)",
            };
            details.push(format!("{name}={shown}"));
        }
        results.push(FixStatus {
            id: fix.id,
            title: fix.title,
            problem: fix.problem,
            scope: fix.scope,
            applied: ok_count == fix.ops.len(),
            detail: details.join(", "),
        });
    }
    results
}

pub fn audit_all() -> Vec<FixStatus> {
    audit_catalog(&catalog())
}

fn normalize_snapshot_value(kind: RegKind, raw: &str) -> Option<String> {
    if raw.contains(['\0', '\r', '\n']) {
        return None;
    }
    match kind {
        RegKind::Dword => {
            let trimmed = raw.trim();
            if let Some(hex) = trimmed.strip_prefix("0x").or_else(|| trimmed.strip_prefix("0X")) {
                u64::from_str_radix(hex, 16).ok().map(|n| n.to_string())
            } else {
                trimmed.parse::<u64>().ok().map(|n| n.to_string())
            }
        }
        RegKind::Sz => Some(raw.to_string()),
    }
}

fn reg_set(key: &str, value_name: Option<&str>, kind: RegKind, val: &str) -> Result<(), String> {
    let reg = system32_reg_exe();
    let reg_type = match kind {
        RegKind::Sz => "REG_SZ",
        RegKind::Dword => "REG_DWORD",
    };
    let mut args = vec!["add", key];
    match value_name {
        Some(v) => {
            args.push("/v");
            args.push(v);
        }
        None => args.push("/ve"),
    }
    args.extend(["/t", reg_type, "/d", val, "/f"]);
    run_silent_result(&reg, &args).map(|_| ())
}

fn reg_delete_value_or_absent(key: &str, value_name: Option<&str>) -> Result<(), String> {
    if reg_query_value(key, value_name).is_none() {
        return Ok(());
    }
    let reg = system32_reg_exe();
    let mut args = vec!["delete", key];
    match value_name {
        Some(v) => {
            args.push("/v");
            args.push(v);
        }
        None => args.push("/ve"),
    }
    args.push("/f");
    run_silent_result(&reg, &args).map(|_| ())
}

fn rollback_reg_op(op: &RegOp, snap: &HashMap<String, Option<String>>) -> Result<(), String> {
    let restore_target: Option<String> = match snap.get(&snapshot_key(op)) {
        Some(Some(orig)) => normalize_snapshot_value(op.kind, orig)
            .or_else(|| op.stock.map(ToString::to_string)),
        Some(None) => None,
        None => op.stock.map(ToString::to_string),
    };
    match restore_target {
        Some(val) => reg_set(op.key, op.value_name, op.kind, &val),
        None => {
            if let Some(tree) = op.rollback_delete_tree {
                let reg = system32_reg_exe();
                if run_silent_result(&reg, &["query", tree]).is_err() {
                    return Ok(());
                }
                return run_silent_result(&reg, &["delete", tree, "/f"]).map(|_| ());
            }
            reg_delete_value_or_absent(op.key, op.value_name)
        }
    }
}

pub fn apply_all() -> (usize, usize) {
    if let Err(e) = ensure_snapshot_saved() {
        eprintln!("ERR: refusing to apply HKCU fixes without pre-mutation snapshot: {e}");
        return (0, 1);
    }
    let _ = rustwin_vram::journal::record_before_mutation(
        "fixes",
        "apply_hkcu_catalog",
        "rustwin-reg-snapshot.tsv",
        "SNAPSHOT",
        "saved",
        "applied",
    );
    let mut applied = 0usize;
    let mut failed = 0usize;
    for fix in catalog() {
        if fix.scope != FixScope::Hkcu {
            continue;
        }
        let mut op_errors = 0usize;
        for op in &fix.ops {
            if let Err(e) = reg_set(op.key, op.value_name, op.kind, op.target) {
                eprintln!("WARN fix {} failed: {e}", fix.id);
                op_errors += 1;
            }
        }
        if op_errors == 0 {
            applied += 1;
        } else {
            failed += 1;
        }
    }
    apply_live_spi_responsiveness(true);
    (applied, failed)
}

pub fn rollback_all() -> (usize, usize) {
    let snap = load_snapshot();
    let mut rolled = 0usize;
    let mut failed = 0usize;
    for fix in catalog() {
        if fix.scope != FixScope::Hkcu {
            continue;
        }
        let mut op_errors = 0usize;
        for op in &fix.ops {
            if let Err(e) = rollback_reg_op(op, &snap) {
                eprintln!("WARN rollback {} failed: {e}", fix.id);
                op_errors += 1;
            }
        }
        if op_errors == 0 {
            rolled += 1;
        } else {
            failed += 1;
        }
    }
    apply_live_spi_responsiveness(false);
    (rolled, failed)
}

pub fn print_audit_report() {
    let statuses = audit_all();
    let passed = statuses.iter().filter(|s| s.applied).count();
    let total = statuses.len();
    println!("=== RustWin Windows 10/11 OS Fix Engine ({passed}/{total} active) ===");
    println!("{:<6} {:<5} {:<24}  {:<40}  CURRENT", "STATE", "SCOPE", "FIX ID", "TITLE");
    println!("{}", "-".repeat(114));
    for st in &statuses {
        let badge = if st.scope == FixScope::NotApplicable {
            "N/A"
        } else if st.applied {
            "OK"
        } else {
            "NEED"
        };
        let scope_tag = match st.scope {
            FixScope::Hkcu => "HKCU",
            FixScope::AuditOnly => "AUDIT",
            FixScope::NotApplicable => "N/A",
        };
        let short_title: String = st.title.chars().take(40).collect();
        let short_det: String = if st.applied {
            st.detail.chars().take(48).collect()
        } else {
            st.problem.chars().take(48).collect()
        };
        println!("[{badge:<4}] {scope_tag:<5} {:<24}  {short_title:<40}  {short_det}", st.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_dword_empty_sz_and_ntfs_bitmask_only_when_enabled() {
        let dword1 = reg_op("K", Some("V"), RegKind::Dword, "1", None);
        assert!(value_matches(Some("0x1"), &dword1));
        assert!(!value_matches(Some("0x80000001"), &dword1));

        let mut ntfs = reg_op("K", Some("NtfsDisableLastAccessUpdate"), RegKind::Dword, "1", None);
        ntfs.ntfs_bit0_mask = true;
        assert!(value_matches(Some("0x80000001"), &ntfs));
        assert!(value_matches(Some("0x80000003"), &ntfs));
        assert!(!value_matches(Some("0x80000002"), &ntfs));

        let empty_clsid = reg_op("K", None, RegKind::Sz, "", None);
        assert!(value_matches(Some(""), &empty_clsid));
        assert!(!value_matches(Some(r"C:\other.dll"), &empty_clsid));
        assert!(!value_matches(None, &empty_clsid));
    }

    #[test]
    fn catalog_ids_are_unique_and_only_hkcu_mutates() {
        for is_win11 in [false, true] {
            let items = catalog_for_os(is_win11);
            assert!(items.len() >= 10);
            let mut ids = std::collections::HashSet::new();
            for f in &items {
                if f.scope == FixScope::NotApplicable {
                    assert!(f.ops.is_empty(), "N/A fix {} must not carry mutating ops", f.id);
                } else {
                    assert!(!f.ops.is_empty(), "{} has no ops", f.id);
                }
                assert!(ids.insert(f.id), "duplicate fix id: {}", f.id);
                assert_ne!(f.id, "win-alttab-classic-fast", "classic Alt+Tab must never be forced");
                for op in &f.ops {
                    assert_ne!(
                        op.value_name,
                        Some("AltTabSettings"),
                        "catalog must not force AltTabSettings"
                    );
                }
                if f.scope == FixScope::Hkcu {
                    for op in &f.ops {
                        assert!(op.key.starts_with(r"HKCU\"), "mutating fix {} must be HKCU-only", f.id);
                    }
                }
            }
        }
    }

    #[test]
    fn win10_gates_classic_context_menu_and_uses_feeds_view_mode() {
        // Windows 10: explorer-classic-context is N/A (satisfied, zero HKCU ops), taskbar-bloat-off uses ShellFeedsTaskbarViewMode=2
        let win10 = catalog_for_os(false);
        let ctx10 = win10.iter().find(|f| f.id == "explorer-classic-context").unwrap();
        assert_eq!(ctx10.scope, FixScope::NotApplicable);
        assert!(ctx10.ops.is_empty());
        let st10 = audit_catalog(std::slice::from_ref(ctx10));
        assert!(st10[0].applied);
        assert!(st10[0].detail.contains("Windows 10 already uses classic context menu"));

        let tb10 = win10.iter().find(|f| f.id == "taskbar-bloat-off").unwrap();
        assert_eq!(tb10.scope, FixScope::Hkcu);
        assert!(tb10.ops.iter().all(|o| o.value_name != Some("TaskbarDa")));
        let feeds = tb10
            .ops
            .iter()
            .find(|o| o.value_name == Some("ShellFeedsTaskbarViewMode"))
            .expect("Win10 taskbar-bloat-off must manage ShellFeedsTaskbarViewMode");
        assert_eq!(feeds.key, r"HKCU\Software\Microsoft\Windows\CurrentVersion\Feeds");
        assert_eq!(feeds.target, "2");
        assert_eq!(feeds.stock, Some("0"));

        // Windows 11: explorer-classic-context manages CLSID, taskbar-bloat-off manages TaskbarDa=0
        let win11 = catalog_for_os(true);
        let ctx11 = win11.iter().find(|f| f.id == "explorer-classic-context").unwrap();
        assert_eq!(ctx11.scope, FixScope::Hkcu);
        assert_eq!(ctx11.ops.len(), 1);
        assert!(ctx11.ops[0].key.contains("86ca1aa0-34aa-4e83-a5c9-5291105232b9"));

        let tb11 = win11.iter().find(|f| f.id == "taskbar-bloat-off").unwrap();
        let da = tb11
            .ops
            .iter()
            .find(|o| o.value_name == Some("TaskbarDa"))
            .expect("Win11 taskbar-bloat-off must manage TaskbarDa");
        assert_eq!(da.target, "0");
    }

    #[test]
    fn daily_driver_timeouts_and_input_defaults_are_safe() {
        let items = catalog();
        let close = items
            .iter()
            .find(|f| f.id == "win-fast-app-close")
            .expect("win-fast-app-close present");
        let hung = close.ops.iter().find(|o| o.value_name == Some("HungAppTimeout")).unwrap();
        let wait = close.ops.iter().find(|o| o.value_name == Some("WaitToKillAppTimeout")).unwrap();
        assert_eq!(hung.target, "5000");
        assert_eq!(wait.target, "10000");

        let input = items
            .iter()
            .find(|f| f.id == "win-snappy-input")
            .expect("win-snappy-input present");
        let hover = input.ops.iter().find(|o| o.value_name == Some("MouseHoverTime")).unwrap();
        let kb = input.ops.iter().find(|o| o.value_name == Some("KeyboardDelay")).unwrap();
        assert_eq!(hover.target, "100");
        assert_eq!(kb.target, "1");
    }

    #[test]
    fn sanitizes_snapshot_values_and_resolves_system32_reg() {
        assert_eq!(normalize_snapshot_value(RegKind::Dword, "0x1"), Some("1".into()));
        assert_eq!(normalize_snapshot_value(RegKind::Dword, "0x10"), Some("16".into()));
        assert_eq!(normalize_snapshot_value(RegKind::Dword, "400"), Some("400".into()));
        assert_eq!(normalize_snapshot_value(RegKind::Dword, "/f /v Evil"), None);
        assert_eq!(normalize_snapshot_value(RegKind::Sz, "400"), Some("400".into()));
        assert_eq!(normalize_snapshot_value(RegKind::Sz, "bad\nline"), None);

        let reg = system32_reg_exe();
        assert!(std::path::Path::new(&reg).is_absolute());
        assert!(reg.to_ascii_lowercase().ends_with(r"\reg.exe"));
    }
}
