//! Monitor Layout Lock (`EnumWindows` / `GetWindowPlacement` / `SetWindowPlacement`)
//! and Hardware DDC/CI Monitor Control (`Dxva2.dll` VCP `0x10` Brightness & `0x60` Input).
//!
//! - Zero external crates, zero `OpenProcess` calls (satisfies Gate G1).
//! - Dynamically loads `dwmapi.dll` and `Dxva2.dll` with `LOAD_LIBRARY_SEARCH_SYSTEM32`.
//! - Always destroys physical monitor handles via RAII (`DestroyPhysicalMonitors`).
//! - Checks `has_no_reparse_in_chain` before reading/writing `%LOCALAPPDATA%\RustWin\window-layout.json`.

/// Scales a percentage (`0..=100`, clamped) to a DDC/CI raw VCP value in `0..=max_val`
/// using overflow-free `u64` rounding arithmetic.
#[allow(dead_code)]
fn scale_pct_to_raw(clamped_pct: u32, max_val: u32) -> u32 {
    if max_val == 0 {
        return 0;
    }
    if max_val == 100 {
        return clamped_pct.min(100);
    }
    let num = (u64::from(clamped_pct.min(100)) * u64::from(max_val)) + 50;
    (num / 100).min(u64::from(u32::MAX)) as u32
}

/// Scales a DDC/CI raw VCP value against `max_val` into a percentage in `0..=100`
/// using overflow-free, division-by-zero-safe `u64` rounding arithmetic.
#[allow(dead_code)]
fn scale_raw_to_pct(raw_val: u32, max_val: u32) -> u32 {
    if max_val == 0 || max_val == 100 {
        return raw_val.min(100);
    }
    let max64 = u64::from(max_val);
    let pct = (u64::from(raw_val) * 100 + max64 / 2) / max64;
    pct.min(100) as u32
}

#[cfg(kani)]
mod kani_proofs {
    use super::{scale_pct_to_raw, scale_raw_to_pct};

    /// Formally proves over the ENTIRE `0..=u32::MAX` domain for `(cur, max, pct)` that
    /// `scale_raw_to_pct(cur, max) <= 100` and `scale_pct_to_raw(pct, max) <= max`
    /// with ZERO panics, ZERO division-by-zero, and ZERO integer overflow.
    #[kani::proof]
    fn prove_ddc_brightness_scaling_never_overflows_or_panics() {
        let cur: u32 = kani::any();
        let max: u32 = kani::any();
        let pct: u32 = kani::any();

        let computed_pct = scale_raw_to_pct(cur, max);
        kani::assert(
            computed_pct <= 100,
            "scale_raw_to_pct must always produce a value in 0..=100",
        );

        let computed_raw = scale_pct_to_raw(pct, max);
        kani::assert(
            computed_raw <= max,
            "scale_pct_to_raw must never exceed max_val",
        );
    }
}

#[cfg(all(windows, not(kani)))]
pub use platform::*;

#[cfg(all(windows, not(kani)))]
mod platform {
use std::collections::HashSet;
use std::ffi::{CStr, OsStr, c_void};
use std::fs;
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr::null;
use std::time::Duration;

use super::{scale_pct_to_raw, scale_raw_to_pct};
use crate::json_escape;
use crate::paths::{has_no_reparse_in_chain, local_appdata_root};

const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;
const DWMWA_CLOAKED: u32 = 14;
const GWL_EXSTYLE: i32 = -20;
const WS_EX_TOOLWINDOW: u32 = 0x0000_0080;
const WS_EX_APPWINDOW: u32 = 0x0004_0000;
const GW_OWNER: u32 = 4;
const MONITOR_DEFAULTTONEAREST: u32 = 2;
const CCHDEVICENAME: usize = 32;
const PHYSICAL_MONITOR_DESCRIPTION_SIZE: usize = 128;

const VCP_LUMINANCE_BRIGHTNESS: u8 = 0x10;
const VCP_INPUT_SOURCE: u8 = 0x60;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Point {
    x: i32,
    y: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Rect {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct WindowPlacement {
    length: u32,
    flags: u32,
    show_cmd: u32,
    pt_min_position: Point,
    pt_max_position: Point,
    rc_normal_position: Rect,
}

impl Default for WindowPlacement {
    fn default() -> Self {
        Self {
            length: size_of::<Self>() as u32,
            flags: 0,
            show_cmd: 1,
            pt_min_position: Point::default(),
            pt_max_position: Point::default(),
            rc_normal_position: Rect::default(),
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct MonitorInfoExW {
    cb_size: u32,
    rc_monitor: Rect,
    rc_work: Rect,
    dw_flags: u32,
    sz_device: [u16; CCHDEVICENAME],
}

impl Default for MonitorInfoExW {
    fn default() -> Self {
        Self {
            cb_size: size_of::<Self>() as u32,
            rc_monitor: Rect::default(),
            rc_work: Rect::default(),
            dw_flags: 0,
            sz_device: [0u16; CCHDEVICENAME],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct PhysicalMonitor {
    h_physical_monitor: isize,
    sz_physical_monitor_description: [u16; PHYSICAL_MONITOR_DESCRIPTION_SIZE],
}

impl Default for PhysicalMonitor {
    fn default() -> Self {
        Self {
            h_physical_monitor: 0,
            sz_physical_monitor_description: [0u16; PHYSICAL_MONITOR_DESCRIPTION_SIZE],
        }
    }
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LoadLibraryExW(lpLibFileName: *const u16, hFile: isize, dwFlags: u32) -> isize;
    fn FreeLibrary(hLibModule: isize) -> i32;
    fn GetProcAddress(hModule: isize, lpProcName: *const u8) -> *const c_void;
    fn GetLastError() -> u32;
}

#[link(name = "user32")]
unsafe extern "system" {
    fn EnumWindows(
        lpEnumFunc: unsafe extern "system" fn(isize, isize) -> i32,
        lParam: isize,
    ) -> i32;
    fn IsWindow(hWnd: isize) -> i32;
    fn IsWindowVisible(hWnd: isize) -> i32;
    fn GetWindowLongW(hWnd: isize, nIndex: i32) -> i32;
    fn GetWindow(hWnd: isize, uCmd: u32) -> isize;
    fn GetWindowTextW(hWnd: isize, lpString: *mut u16, nMaxCount: i32) -> i32;
    fn GetClassNameW(hWnd: isize, lpClassName: *mut u16, nMaxCount: i32) -> i32;
    fn GetWindowPlacement(hWnd: isize, lpwndpl: *mut WindowPlacement) -> i32;
    fn SetWindowPlacement(hWnd: isize, lpwndpl: *const WindowPlacement) -> i32;
    fn MonitorFromWindow(hwnd: isize, dwFlags: u32) -> isize;
}

type GetMonitorInfoWFn = unsafe extern "system" fn(isize, *mut MonitorInfoExW) -> i32;
type EnumDisplayMonitorsFn = unsafe extern "system" fn(
    isize,
    *const Rect,
    unsafe extern "system" fn(isize, isize, *mut Rect, isize) -> i32,
    isize,
) -> i32;

type DwmGetWindowAttributeFn =
    unsafe extern "system" fn(isize, u32, *mut c_void, u32) -> i32;
type GetNumberOfPhysicalMonitorsFn = unsafe extern "system" fn(isize, *mut u32) -> i32;
type GetPhysicalMonitorsFn =
    unsafe extern "system" fn(isize, u32, *mut PhysicalMonitor) -> i32;
type DestroyPhysicalMonitorsFn =
    unsafe extern "system" fn(u32, *mut PhysicalMonitor) -> i32;
type GetVcpFeatureFn =
    unsafe extern "system" fn(isize, u8, *mut u32, *mut u32, *mut u32) -> i32;
type SetVcpFeatureFn = unsafe extern "system" fn(isize, u8, u32) -> i32;

struct ModuleGuard(isize);

impl Drop for ModuleGuard {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe {
                FreeLibrary(self.0);
            }
        }
    }
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

fn wide_to_string(buf: &[u16]) -> String {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..len])
}

fn load_system_dll(name: &str) -> Option<ModuleGuard> {
    let wide = to_wide_nul(name);
    let h = unsafe { LoadLibraryExW(wide.as_ptr(), 0, LOAD_LIBRARY_SEARCH_SYSTEM32) };
    if h == 0 { None } else { Some(ModuleGuard(h)) }
}

// ============================================================================
// Part A: Monitor Layout Lock (0 OpenProcess)
// ============================================================================

/// Captured top-level window placement & monitor assignment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowSlot {
    pub hwnd: usize,
    pub title: String,
    pub class_name: String,
    pub monitor_id: String,
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
    pub show_cmd: u32,
}

impl WindowSlot {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"hwnd\":{},\"title\":\"{}\",\"class_name\":\"{}\",\"monitor_id\":\"{}\",\"left\":{},\"top\":{},\"right\":{},\"bottom\":{},\"show_cmd\":{}}}",
            self.hwnd,
            json_escape(&self.title),
            json_escape(&self.class_name),
            json_escape(&self.monitor_id),
            self.left,
            self.top,
            self.right,
            self.bottom,
            self.show_cmd,
        )
    }
}

/// Serializes a slice of `WindowSlot` into a JSON array string.
pub fn slots_to_json(slots: &[WindowSlot]) -> String {
    let items: Vec<String> = slots.iter().map(WindowSlot::to_json).collect();
    format!("[{}]", items.join(","))
}

fn query_monitor_device_name(hmon: isize) -> String {
    if hmon == 0 {
        return String::new();
    }
    let Some(user32) = load_system_dll("user32.dll") else {
        return String::new();
    };
    let sym = unsafe { GetProcAddress(user32.0, c"GetMonitorInfoW".as_ptr().cast::<u8>()) };
    if sym.is_null() {
        return String::new();
    }
    let get_mi = unsafe { std::mem::transmute::<*const c_void, GetMonitorInfoWFn>(sym) };
    let mut mi = MonitorInfoExW::default();
    if unsafe { get_mi(hmon, &mut mi) } != 0 {
        wide_to_string(&mi.sz_device)
    } else {
        String::new()
    }
}

struct EnumWindowsCtx {
    dwm_get_attr: Option<DwmGetWindowAttributeFn>,
    get_monitor_info: Option<GetMonitorInfoWFn>,
    slots: Vec<WindowSlot>,
}

fn is_shell_desktop_class(cls: &str) -> bool {
    matches!(
        cls,
        "Progman"
            | "WorkerW"
            | "Shell_TrayWnd"
            | "Shell_SecondaryTrayWnd"
            | "Windows.UI.Core.CoreWindow"
            | "ForegroundStaging"
    )
}

unsafe extern "system" fn enum_windows_cb(hwnd: isize, lparam: isize) -> i32 {
    if hwnd == 0 || lparam == 0 {
        return 1;
    }
    let ctx = unsafe { &mut *(lparam as *mut EnumWindowsCtx) };

    if unsafe { IsWindowVisible(hwnd) } == 0 {
        return 1;
    }

    // Skip DWM-cloaked UWP/virtual-desktop windows.
    if let Some(dwm_fn) = ctx.dwm_get_attr {
        let mut cloaked: u32 = 0;
        let hr = unsafe {
            dwm_fn(
                hwnd,
                DWMWA_CLOAKED,
                (&raw mut cloaked).cast::<c_void>(),
                size_of::<u32>() as u32,
            )
        };
        if hr == 0 && cloaked != 0 {
            return 1;
        }
    }

    let ex_style = unsafe { GetWindowLongW(hwnd, GWL_EXSTYLE) } as u32;
    let is_tool = (ex_style & WS_EX_TOOLWINDOW) != 0;
    let is_app = (ex_style & WS_EX_APPWINDOW) != 0;
    if is_tool && !is_app {
        return 1;
    }

    let owner = unsafe { GetWindow(hwnd, GW_OWNER) };
    if owner != 0 && !is_app {
        return 1;
    }

    let mut title_buf = [0u16; 512];
    let title_len = unsafe { GetWindowTextW(hwnd, title_buf.as_mut_ptr(), title_buf.len() as i32) };
    if title_len <= 0 {
        return 1;
    }
    let title = String::from_utf16_lossy(&title_buf[..title_len as usize]);
    if title.trim().is_empty() {
        return 1;
    }

    let mut cls_buf = [0u16; 256];
    let cls_len = unsafe { GetClassNameW(hwnd, cls_buf.as_mut_ptr(), cls_buf.len() as i32) };
    if cls_len <= 0 {
        return 1;
    }
    let class_name = String::from_utf16_lossy(&cls_buf[..cls_len as usize]);
    if is_shell_desktop_class(&class_name) {
        return 1;
    }

    let mut wp = WindowPlacement::default();
    if unsafe { GetWindowPlacement(hwnd, &mut wp) } == 0 {
        return 1;
    }
    let rc = wp.rc_normal_position;
    if rc.right <= rc.left || rc.bottom <= rc.top {
        return 1;
    }

    let hmon = unsafe { MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST) };
    let monitor_id = if hmon != 0
        && let Some(get_mi) = ctx.get_monitor_info
    {
        let mut mi = MonitorInfoExW::default();
        if unsafe { get_mi(hmon, &mut mi) } != 0 {
            wide_to_string(&mi.sz_device)
        } else {
            String::new()
        }
    } else {
        String::new()
    };

    ctx.slots.push(WindowSlot {
        hwnd: hwnd as usize,
        title,
        class_name,
        monitor_id,
        left: rc.left,
        top: rc.top,
        right: rc.right,
        bottom: rc.bottom,
        show_cmd: wp.show_cmd,
    });
    1
}

/// Captures all visible, non-cloaked, non-tool top-level windows and their monitor assignments.
pub fn snapshot_window_layout() -> Vec<WindowSlot> {
    let dwm_mod = load_system_dll("dwmapi.dll");
    let dwm_get_attr: Option<DwmGetWindowAttributeFn> = dwm_mod.as_ref().and_then(|m| {
        let sym = unsafe { GetProcAddress(m.0, c"DwmGetWindowAttribute".as_ptr().cast::<u8>()) };
        if sym.is_null() {
            None
        } else {
            Some(unsafe { std::mem::transmute::<*const c_void, DwmGetWindowAttributeFn>(sym) })
        }
    });
    let user32_mod = load_system_dll("user32.dll");
    let get_monitor_info: Option<GetMonitorInfoWFn> = user32_mod.as_ref().and_then(|m| {
        let sym = unsafe { GetProcAddress(m.0, c"GetMonitorInfoW".as_ptr().cast::<u8>()) };
        if sym.is_null() {
            None
        } else {
            Some(unsafe { std::mem::transmute::<*const c_void, GetMonitorInfoWFn>(sym) })
        }
    });

    let mut ctx = EnumWindowsCtx {
        dwm_get_attr,
        get_monitor_info,
        slots: Vec::new(),
    };
    unsafe {
        EnumWindows(enum_windows_cb, (&raw mut ctx) as isize);
    }
    ctx.slots
}

/// Returns `%LOCALAPPDATA%\RustWin\window-layout.json`.
pub fn window_layout_snapshot_path() -> PathBuf {
    local_appdata_root().join("window-layout.json")
}

/// Saves the current desktop window layout snapshot to `%LOCALAPPDATA%\RustWin\window-layout.json`.
pub fn save_window_layout_snapshot() -> Result<usize, String> {
    let path = window_layout_snapshot_path();
    let slots = snapshot_window_layout();
    write_slots_to_path(&path, &slots)?;
    Ok(slots.len())
}

fn write_slots_to_path(path: &Path, slots: &[WindowSlot]) -> Result<(), String> {
    if !has_no_reparse_in_chain(path) {
        return Err("refusing to write window layout snapshot through reparse point".into());
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create layout snapshot dir: {e}"))?;
    }
    let tmp_name = format!(
        "{}.{}.tmp",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("window-layout.json"),
        std::process::id()
    );
    let tmp = path.with_file_name(tmp_name);
    if !has_no_reparse_in_chain(&tmp) {
        return Err("refusing to write temp layout snapshot through reparse point".into());
    }
    let payload = slots_to_json(slots);
    fs::write(&tmp, payload.as_bytes()).map_err(|e| format!("write temp layout snapshot: {e}"))?;
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("commit layout snapshot: {e}")
    })?;
    Ok(())
}

fn unescape_json_str(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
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

fn parse_json_string_at(bytes: &[u8], raw: &str, pos: usize) -> Option<(String, usize)> {
    if pos >= bytes.len() || bytes[pos] != b'"' {
        return None;
    }
    let start = pos + 1;
    let mut i = start;
    let mut escaped = false;
    while i < bytes.len() {
        let b = bytes[i];
        if escaped {
            escaped = false;
        } else if b == b'\\' {
            escaped = true;
        } else if b == b'"' {
            return Some((unescape_json_str(&raw[start..i]), i + 1));
        }
        i += 1;
    }
    None
}

fn skip_ws(bytes: &[u8], mut pos: usize) -> usize {
    while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
        pos += 1;
    }
    pos
}

fn parse_slot_object(obj: &str) -> Option<WindowSlot> {
    let bytes = obj.as_bytes();
    let mut i = skip_ws(bytes, 0);
    if i >= bytes.len() || bytes[i] != b'{' {
        return None;
    }
    i += 1;

    let mut hwnd: Option<i64> = None;
    let mut title: Option<String> = None;
    let mut class_name: Option<String> = None;
    let mut monitor_id: Option<String> = None;
    let mut left: Option<i64> = None;
    let mut top: Option<i64> = None;
    let mut right: Option<i64> = None;
    let mut bottom: Option<i64> = None;
    let mut show_cmd: Option<i64> = None;

    loop {
        i = skip_ws(bytes, i);
        if i >= bytes.len() || bytes[i] == b'}' {
            break;
        }
        if bytes[i] == b',' {
            i += 1;
            continue;
        }
        let (key, next_i) = parse_json_string_at(bytes, obj, i)?;
        i = skip_ws(bytes, next_i);
        if i >= bytes.len() || bytes[i] != b':' {
            return None;
        }
        i = skip_ws(bytes, i + 1);
        if i >= bytes.len() {
            return None;
        }

        if bytes[i] == b'"' {
            let (val, after_val) = parse_json_string_at(bytes, obj, i)?;
            i = after_val;
            match key.as_str() {
                "title" => title = Some(val),
                "class_name" => class_name = Some(val),
                "monitor_id" => monitor_id = Some(val),
                _ => {}
            }
        } else {
            let val_start = i;
            while i < bytes.len() && bytes[i] != b',' && bytes[i] != b'}' {
                i += 1;
            }
            let num_str = obj[val_start..i].trim();
            if let Ok(v) = num_str.parse::<i64>() {
                match key.as_str() {
                    "hwnd" => hwnd = Some(v),
                    "left" => left = Some(v),
                    "top" => top = Some(v),
                    "right" => right = Some(v),
                    "bottom" => bottom = Some(v),
                    "show_cmd" => show_cmd = Some(v),
                    _ => {}
                }
            }
        }
    }

    Some(WindowSlot {
        hwnd: hwnd?.max(0) as usize,
        title: title?,
        class_name: class_name?,
        monitor_id: monitor_id?,
        left: left? as i32,
        top: top? as i32,
        right: right? as i32,
        bottom: bottom? as i32,
        show_cmd: show_cmd?.max(0) as u32,
    })
}

fn parse_slots_json(raw: &str) -> Vec<WindowSlot> {
    let mut out = Vec::new();
    let bytes = raw.as_bytes();
    let mut i = 0;
    let mut in_str = false;
    let mut escaped = false;
    let mut obj_start: Option<usize> = None;

    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
        } else {
            match b {
                b'"' => in_str = true,
                b'{' if obj_start.is_none() => obj_start = Some(i),
                b'}' => {
                    if let Some(start) = obj_start.take()
                        && let Some(slot) = parse_slot_object(&raw[start..=i])
                    {
                        out.push(slot);
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    out
}

/// Restores window positions from `%LOCALAPPDATA%\RustWin\window-layout.json`.
///
/// Returns `Ok((restored_or_matched, skipped))`. Gracefully skips UIPI-elevated or closed windows.
pub fn restore_window_layout_snapshot(dry_run: bool) -> Result<(usize, usize), String> {
    let path = window_layout_snapshot_path();
    if !has_no_reparse_in_chain(&path) {
        return Err("refusing to read window layout snapshot through reparse point".into());
    }
    let raw = fs::read_to_string(&path)
        .map_err(|e| format!("read window layout snapshot {}: {e}", path.display()))?;
    let saved = parse_slots_json(&raw);
    let live = snapshot_window_layout();

    let mut claimed: HashSet<usize> = HashSet::new();
    let mut restored = 0usize;
    let mut skipped = 0usize;

    for slot in &saved {
        let target_hwnd = if slot.hwnd != 0
            && !claimed.contains(&slot.hwnd)
            && unsafe { IsWindow(slot.hwnd as isize) } != 0
            && live
                .iter()
                .any(|w| w.hwnd == slot.hwnd && w.class_name == slot.class_name)
        {
            Some(slot.hwnd)
        } else {
            live.iter()
                .find(|w| {
                    !claimed.contains(&w.hwnd)
                        && w.class_name == slot.class_name
                        && w.title == slot.title
                })
                .map(|w| w.hwnd)
        };

        let Some(hwnd) = target_hwnd else {
            skipped += 1;
            continue;
        };
        claimed.insert(hwnd);

        if dry_run {
            restored += 1;
            continue;
        }

        let mut wp = WindowPlacement::default();
        if unsafe { GetWindowPlacement(hwnd as isize, &mut wp) } == 0 {
            skipped += 1;
            continue;
        }
        wp.show_cmd = slot.show_cmd;
        wp.rc_normal_position = Rect {
            left: slot.left,
            top: slot.top,
            right: slot.right,
            bottom: slot.bottom,
        };
        if unsafe { SetWindowPlacement(hwnd as isize, &wp) } != 0 {
            restored += 1;
        } else {
            // UIPI-elevated or protected window: skip cleanly.
            skipped += 1;
        }
    }

    Ok((restored, skipped))
}

// ============================================================================
// Part B: DDC/CI Hardware Monitor Control (Dxva2.dll)
// ============================================================================

/// Physical monitor descriptor and DDC/CI VCP capability snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhysicalMonitorInfo {
    pub index: usize,
    pub description: String,
    pub device_name: String,
    pub brightness: Option<u32>,
    pub max_brightness: Option<u32>,
    pub input_source: Option<u32>,
    pub ddc_supported: bool,
}

impl PhysicalMonitorInfo {
    pub fn to_json(&self) -> String {
        let opt_u32 = |v: Option<u32>| v.map_or_else(|| "null".to_string(), |n| n.to_string());
        format!(
            "{{\"index\":{},\"description\":\"{}\",\"device_name\":\"{}\",\"brightness\":{},\"max_brightness\":{},\"input_source\":{},\"ddc_supported\":{}}}",
            self.index,
            json_escape(&self.description),
            json_escape(&self.device_name),
            opt_u32(self.brightness),
            opt_u32(self.max_brightness),
            opt_u32(self.input_source),
            self.ddc_supported,
        )
    }
}

/// Serializes a slice of `PhysicalMonitorInfo` as a JSON array string.
pub fn monitors_to_json(monitors: &[PhysicalMonitorInfo]) -> String {
    let items: Vec<String> = monitors.iter().map(PhysicalMonitorInfo::to_json).collect();
    format!("[{}]", items.join(","))
}

struct Dxva2Api {
    _module: ModuleGuard,
    get_num: GetNumberOfPhysicalMonitorsFn,
    get_mons: GetPhysicalMonitorsFn,
    destroy_mons: DestroyPhysicalMonitorsFn,
    get_vcp: GetVcpFeatureFn,
    set_vcp: SetVcpFeatureFn,
}

impl Dxva2Api {
    fn load() -> Result<Self, String> {
        let module = load_system_dll("Dxva2.dll")
            .ok_or_else(|| "LoadLibraryExW(Dxva2.dll) failed".to_string())?;
        let sym = |name: &CStr| -> Result<*const c_void, String> {
            let p = unsafe { GetProcAddress(module.0, name.as_ptr().cast::<u8>()) };
            if p.is_null() {
                return Err(format!("GetProcAddress({}) failed", name.to_string_lossy()));
            }
            Ok(p)
        };
        Ok(Self {
            get_num: unsafe {
                std::mem::transmute::<*const c_void, GetNumberOfPhysicalMonitorsFn>(sym(
                    c"GetNumberOfPhysicalMonitorsFromHMONITOR",
                )?)
            },
            get_mons: unsafe {
                std::mem::transmute::<*const c_void, GetPhysicalMonitorsFn>(sym(
                    c"GetPhysicalMonitorsFromHMONITOR",
                )?)
            },
            destroy_mons: unsafe {
                std::mem::transmute::<*const c_void, DestroyPhysicalMonitorsFn>(sym(
                    c"DestroyPhysicalMonitors",
                )?)
            },
            get_vcp: unsafe {
                std::mem::transmute::<*const c_void, GetVcpFeatureFn>(sym(
                    c"GetVCPFeatureAndVCPFeatureReply",
                )?)
            },
            set_vcp: unsafe {
                std::mem::transmute::<*const c_void, SetVcpFeatureFn>(sym(c"SetVCPFeature")?)
            },
            _module: module,
        })
    }
}

struct PhysicalMonitorsGuard {
    destroy: DestroyPhysicalMonitorsFn,
    items: Vec<PhysicalMonitor>,
}

impl Drop for PhysicalMonitorsGuard {
    fn drop(&mut self) {
        if !self.items.is_empty() {
            unsafe {
                (self.destroy)(self.items.len() as u32, self.items.as_mut_ptr());
            }
        }
    }
}

unsafe extern "system" fn enum_monitors_cb(
    hmon: isize,
    _hdc: isize,
    _rc: *mut Rect,
    lparam: isize,
) -> i32 {
    if hmon == 0 || lparam == 0 {
        return 1;
    }
    let out = unsafe { &mut *(lparam as *mut Vec<(isize, String)>) };
    let device_name = query_monitor_device_name(hmon);
    out.push((hmon, device_name));
    1
}

fn enumerate_hmonitors() -> Vec<(isize, String)> {
    let mut list: Vec<(isize, String)> = Vec::new();
    let Some(user32) = load_system_dll("user32.dll") else {
        return list;
    };
    let sym = unsafe { GetProcAddress(user32.0, c"EnumDisplayMonitors".as_ptr().cast::<u8>()) };
    if sym.is_null() {
        return list;
    }
    let enum_mons = unsafe { std::mem::transmute::<*const c_void, EnumDisplayMonitorsFn>(sym) };
    unsafe {
        enum_mons(0, null(), enum_monitors_cb, (&raw mut list) as isize);
    }
    list
}

fn query_vcp(api: &Dxva2Api, h_phys: isize, code: u8) -> Option<(u32, u32)> {
    let mut vct: u32 = 0;
    let mut cur: u32 = 0;
    let mut max: u32 = 0;
    let ok = unsafe { (api.get_vcp)(h_phys, code, &mut vct, &mut cur, &mut max) };
    if ok != 0 { Some((cur, max)) } else { None }
}

/// Enumerates all physical monitors via `EnumDisplayMonitors` + `Dxva2.dll` and reads DDC/CI
/// brightness (VCP `0x10`) and input source (VCP `0x60`). Always releases monitor handles.
pub fn list_physical_monitors() -> Vec<PhysicalMonitorInfo> {
    let Ok(api) = Dxva2Api::load() else {
        return Vec::new();
    };
    let hmonitors = enumerate_hmonitors();
    let mut results = Vec::new();
    let mut next_index = 0usize;

    for (hmon, device_name) in hmonitors {
        let mut count: u32 = 0;
        if unsafe { (api.get_num)(hmon, &mut count) } == 0 || count == 0 {
            continue;
        }
        let mut items = vec![PhysicalMonitor::default(); count as usize];
        if unsafe { (api.get_mons)(hmon, count, items.as_mut_ptr()) } == 0 {
            continue;
        }
        let guard = PhysicalMonitorsGuard {
            destroy: api.destroy_mons,
            items,
        };
        for pm in &guard.items {
            let desc = wide_to_string(&pm.sz_physical_monitor_description);
            let br = query_vcp(&api, pm.h_physical_monitor, VCP_LUMINANCE_BRIGHTNESS);
            let inp = query_vcp(&api, pm.h_physical_monitor, VCP_INPUT_SOURCE);
            let ddc_supported = br.is_some() || inp.is_some();
            results.push(PhysicalMonitorInfo {
                index: next_index,
                description: desc,
                device_name: device_name.clone(),
                brightness: br.map(|(cur, _)| cur),
                max_brightness: br.map(|(_, max)| max),
                input_source: inp.map(|(cur, _)| cur),
                ddc_supported,
            });
            next_index += 1;
        }
    }
    results
}

fn with_physical_monitor<F, R>(monitor_index: usize, f: F) -> Result<R, String>
where
    F: FnOnce(&Dxva2Api, isize) -> Result<R, String>,
{
    let api = Dxva2Api::load()?;
    let hmonitors = enumerate_hmonitors();
    let mut idx = 0usize;

    for (hmon, _) in hmonitors {
        let mut count: u32 = 0;
        if unsafe { (api.get_num)(hmon, &mut count) } == 0 || count == 0 {
            continue;
        }
        let mut items = vec![PhysicalMonitor::default(); count as usize];
        if unsafe { (api.get_mons)(hmon, count, items.as_mut_ptr()) } == 0 {
            continue;
        }
        let guard = PhysicalMonitorsGuard {
            destroy: api.destroy_mons,
            items,
        };
        for pm in &guard.items {
            if idx == monitor_index {
                return f(&api, pm.h_physical_monitor);
            }
            idx += 1;
        }
    }
    Err(format!("physical monitor index {monitor_index} not found"))
}

/// Sets hardware monitor brightness via DDC/CI VCP `0x10`, clamping `percent` to `0..=100`.
/// Performs a read-back check to detect HDR / OSD firmware lockout.
pub fn set_monitor_brightness(monitor_index: usize, percent: u32) -> Result<u32, String> {
    let clamped = percent.min(100);
    with_physical_monitor(monitor_index, |api, h_phys| {
        let before = query_vcp(api, h_phys, VCP_LUMINANCE_BRIGHTNESS);
        let max_val = before.map_or(100, |(_, m)| if m > 0 { m } else { 100 });
        let target_raw = scale_pct_to_raw(clamped, max_val);

        if unsafe { (api.set_vcp)(h_phys, VCP_LUMINANCE_BRIGHTNESS, target_raw) } == 0 {
            let err = unsafe { GetLastError() };
            return Err(format!("SetVCPFeature(brightness) failed: error {err}"));
        }

        std::thread::sleep(Duration::from_millis(40));
        if let Some((after_raw, _)) = query_vcp(api, h_phys, VCP_LUMINANCE_BRIGHTNESS) {
            if let Some((before_raw, _)) = before
                && before_raw != target_raw
                && after_raw == before_raw
            {
                return Err(
                    "DDC/CI brightness did not change on read-back (possible HDR firmware lockout)"
                        .into(),
                );
            }
            return Ok(scale_raw_to_pct(after_raw, max_val));
        }

        Ok(clamped)
    })
}

/// Switches hardware monitor input source via DDC/CI VCP `0x60`
/// (e.g., `0x0F` DP1, `0x10` DP2, `0x11` HDMI1, `0x12` HDMI2).
pub fn set_monitor_input(monitor_index: usize, vcp_input_code: u32) -> Result<(), String> {
    with_physical_monitor(monitor_index, |api, h_phys| {
        if unsafe { (api.set_vcp)(h_phys, VCP_INPUT_SOURCE, vcp_input_code) } == 0 {
            let err = unsafe { GetLastError() };
            return Err(format!("SetVCPFeature(input 0x{vcp_input_code:02X}) failed: error {err}"));
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn win32_struct_sizes_match_abi() {
        assert_eq!(size_of::<WindowPlacement>(), 44);
        assert_eq!(size_of::<MonitorInfoExW>(), 104);
        assert_eq!(size_of::<PhysicalMonitor>(), 8 + 256);
    }

    #[test]
    fn window_slots_json_roundtrip() {
        let slots = vec![
            WindowSlot {
                hwnd: 0x1234,
                title: "Editor \"Main\" \\ Work".into(),
                class_name: "Chrome_WidgetWin_1".into(),
                monitor_id: r"\\.\DISPLAY1".into(),
                left: 100,
                top: 200,
                right: 1500,
                bottom: 900,
                show_cmd: 1,
            },
            WindowSlot {
                hwnd: 0x5678,
                title: "Terminal".into(),
                class_name: "CASCADIA_HOSTING_WINDOW_CLASS".into(),
                monitor_id: r"\\.\DISPLAY2".into(),
                left: -1920,
                top: 0,
                right: 0,
                bottom: 1080,
                show_cmd: 3,
            },
        ];
        let json = slots_to_json(&slots);
        let parsed = parse_slots_json(&json);
        assert_eq!(parsed, slots);
    }

    #[test]
    fn snapshot_window_layout_and_monitors_do_not_panic() {
        let slots = snapshot_window_layout();
        for s in &slots {
            assert!(!s.title.is_empty());
            assert!(s.right > s.left);
            assert!(s.bottom > s.top);
        }
        let monitors = list_physical_monitors();
        let json = monitors_to_json(&monitors);
        assert!(json.starts_with('[') && json.ends_with(']'));
    }

    #[test]
    fn physical_monitor_info_json_formats_options() {
        let m = PhysicalMonitorInfo {
            index: 0,
            description: "Generic PnP Monitor".into(),
            device_name: r"\\.\DISPLAY1".into(),
            brightness: Some(75),
            max_brightness: Some(100),
            input_source: None,
            ddc_supported: true,
        };
        let j = m.to_json();
        assert!(j.contains("\"brightness\":75"));
        assert!(j.contains("\"input_source\":null"));
        assert!(j.contains("\"ddc_supported\":true"));
    }

    #[test]
    fn set_monitor_out_of_bounds_returns_err() {
        assert!(set_monitor_brightness(9999, 50).is_err());
        assert!(set_monitor_input(9999, 0x0F).is_err());
    }

    #[test]
    fn window_layout_path_does_not_double_rustwin_segment() {
        let p = window_layout_snapshot_path();
        let s = p.to_string_lossy().to_ascii_lowercase();
        assert!(
            !s.contains(r"\rustwin\rustwin\"),
            "window layout path must not double-append RustWin: {s}"
        );
        assert!(s.ends_with(r"\rustwin\window-layout.json"));
    }

    #[test]
    fn json_parser_ignores_key_like_substrings_inside_title() {
        let slots = vec![WindowSlot {
            hwnd: 0xABCD,
            title: r#"foo "left":999 bar"#.into(),
            class_name: "Notepad".into(),
            monitor_id: r"\\.\DISPLAY1".into(),
            left: 12,
            top: 34,
            right: 560,
            bottom: 780,
            show_cmd: 1,
        }];
        let json = slots_to_json(&slots);
        let parsed = parse_slots_json(&json);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].title, r#"foo "left":999 bar"#);
        assert_eq!(parsed[0].left, 12);
        assert_eq!(parsed[0].top, 34);
    }

    #[test]
    fn ddc_u64_scaling_handles_large_max_values_without_overflow() {
        assert_eq!(scale_pct_to_raw(50, 0), 0);
        assert_eq!(scale_raw_to_pct(50, 0), 50);
        assert_eq!(scale_pct_to_raw(50, 65535), 32768);
        assert_eq!(scale_raw_to_pct(32768, 65535), 50);
        assert_eq!(scale_pct_to_raw(100, u32::MAX), u32::MAX);
        assert_eq!(scale_raw_to_pct(u32::MAX, u32::MAX), 100);
    }
}
}
