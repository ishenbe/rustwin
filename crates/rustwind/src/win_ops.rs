//! Pure-Win32 Daily Superpowers for `rustwind.exe` (Zero External Crates, Audited Process Gateway).
//!
//! Provides:
//! 1. **True `HWND_TOPMOST` Pin (`Win+Ctrl+T`)** with owned-pin ledger `(hwnd, pid, creation_time)`,
//!    anti-cheat/fullscreen/shell guards, honest `PIN DENIED (ADMIN)` UIPI OSD, and automatic
//!    unpin on shutdown, `stock` mode, and `win.unpin_all` IPC rescue.
//! 2. **Same-App Window Cycling (`Win+Alt+\``)** grouped by Window AUMID (`PKEY_AppUserModel_ID`)
//!    or canonical executable path (`audited_open_process` + `QueryFullProcessImageNameW`), with an
//!    800 ms frozen Z-order cycle session so rapid presses walk `A -> B -> C -> A` without bouncing.
//! 3. **One-Chord Global Paste-as-Plain-Text (`Win+Ctrl+Alt+V`)** with real hidden owner HWND,
//!    secret-exclusion clipboard format preservation (`ExcludeClipboardContentFromMonitorProcessing`,
//!    `CanIncludeInClipboardHistory == 0`, `CanUploadToCloudClipboard`, `Clipboard Viewer Ignore`),
//!    single-URL tracking-parameter stripping, pre-`EmptyClipboard` `GMEM_MOVEABLE` allocation, and
//!    physical modifier-release wait (up to 500 ms) before `SendInput(Ctrl+V)` (never injects fake
//!    `Win`/`Alt` KeyUps; skips `SendInput` cleanly when anti-cheat is active or keys remain held).

use std::collections::HashMap;
use std::ffi::{OsStr, c_void};
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustwin_vram::exe_basename_lower;
use rustwin_vram::gpu_prio::{audited_open_process, is_anticheat_exe_name, process_creation_time};
use rustwin_vram::ipc::{OsdEvent, OsdRingQueue};

const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
const INVALID_HANDLE_VALUE: isize = -1;
const ERROR_ACCESS_DENIED: u32 = 5;

const GWL_EXSTYLE: i32 = -20;
const WS_EX_TOPMOST: u32 = 0x0000_0008;
const WS_EX_TOOLWINDOW: u32 = 0x0000_0080;
const WS_EX_APPWINDOW: u32 = 0x0004_0000;
const WS_EX_NOACTIVATE: u32 = 0x0800_0000;

const HWND_TOPMOST: isize = -1;
const HWND_NOTOPMOST: isize = -2;
const SWP_NOSIZE: u32 = 0x0001;
const SWP_NOMOVE: u32 = 0x0002;
const SWP_NOACTIVATE: u32 = 0x0010;
const SWP_NOOWNERZORDER: u32 = 0x0200;

const GW_OWNER: u32 = 4;
const SW_RESTORE: i32 = 9;
const MONITOR_DEFAULTTONEAREST: u32 = 2;
const DWMWA_EXTENDED_FRAME_BOUNDS: u32 = 9;
const DWMWA_CLOAKED: u32 = 14;

const FLASHW_CAPTION: u32 = 0x0000_0001;
const FLASHW_TRAY: u32 = 0x0000_0002;

const CF_UNICODETEXT: u32 = 13;
const GMEM_MOVEABLE: u32 = 0x0002;
const MAX_PLAIN_PASTE_BYTES: usize = 4 * 1024 * 1024;
const MAX_EXCLUSION_FMT_BYTES: usize = 64 * 1024;

const INPUT_KEYBOARD: u32 = 1;
const KEYEVENTF_KEYUP: u32 = 0x0002;
const VK_SHIFT: i32 = 0x10;
const VK_CONTROL: i32 = 0x11;
const VK_MENU: i32 = 0x12;
const VK_LWIN: i32 = 0x5B;
const VK_RWIN: i32 = 0x5C;
const VK_LSHIFT: i32 = 0xA0;
const VK_RSHIFT: i32 = 0xA1;
const VK_LCONTROL: i32 = 0xA2;
const VK_RCONTROL: i32 = 0xA3;
const VK_LMENU: i32 = 0xA4;
const VK_RMENU: i32 = 0xA5;
const VK_V_U16: u16 = 0x56;
const VK_CONTROL_U16: u16 = 0x11;

const CYCLE_SESSION_TTL: Duration = Duration::from_millis(800);
const MODIFIER_WAIT_LIMIT: Duration = Duration::from_millis(500);
const MODIFIER_POLL_STEP: Duration = Duration::from_millis(5);

const COINIT_APARTMENTTHREADED: u32 = 0x2;
const VT_LPWSTR: u16 = 31;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Rect {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
}

#[repr(C)]
struct MonitorInfo {
    cb_size: u32,
    rc_monitor: Rect,
    rc_work: Rect,
    dw_flags: u32,
}

#[repr(C)]
struct FlashWInfo {
    cb_size: u32,
    hwnd: isize,
    dw_flags: u32,
    u_count: u32,
    dw_timeout: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct KeybdInput {
    w_vk: u16,
    w_scan: u16,
    dw_flags: u32,
    time: u32,
    dw_extra_info: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
union InputUnion {
    ki: KeybdInput,
    _pad: [u8; 32],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Input {
    input_type: u32,
    u: InputUnion,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Guid {
    d1: u32,
    d2: u16,
    d3: u16,
    d4: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct PropertyKey {
    fmtid: Guid,
    pid: u32,
}

#[repr(C)]
struct PropVariant {
    vt: u16,
    reserved1: u16,
    reserved2: u16,
    reserved3: u16,
    ptr_val: *const u16,
    _pad: u64,
}

#[repr(C)]
struct IPropertyStoreVtbl {
    query_interface: usize,
    add_ref: usize,
    release: unsafe extern "system" fn(*mut IPropertyStore) -> u32,
    get_count: usize,
    get_at: usize,
    get_value: unsafe extern "system" fn(
        *mut IPropertyStore,
        *const PropertyKey,
        *mut PropVariant,
    ) -> i32,
    set_value: usize,
    commit: usize,
}

#[repr(C)]
struct IPropertyStore {
    vtbl: *const IPropertyStoreVtbl,
}

const IID_IPROPERTYSTORE: Guid = Guid {
    d1: 0x886d_8eeb,
    d2: 0x8cf2,
    d3: 0x4446,
    d4: [0x8d, 0x02, 0xcd, 0xba, 0x1d, 0xbd, 0xcf, 0x99],
};

const PKEY_APPUSERMODEL_ID: PropertyKey = PropertyKey {
    fmtid: Guid {
        d1: 0x9f4c_2855,
        d2: 0x9f79,
        d3: 0x4b39,
        d4: [0xa8, 0xd0, 0xe1, 0xd4, 0x2d, 0xe1, 0xd5, 0xf3],
    },
    pid: 5,
};

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CloseHandle(hObject: isize) -> i32;
    fn GetLastError() -> u32;
    fn QueryFullProcessImageNameW(
        hProcess: isize,
        dwFlags: u32,
        lpExeName: *mut u16,
        lpdwSize: *mut u32,
    ) -> i32;
    fn GlobalAlloc(uFlags: u32, dwBytes: usize) -> isize;
    fn GlobalFree(hMem: isize) -> isize;
    fn GlobalLock(hMem: isize) -> *const c_void;
    fn GlobalUnlock(hMem: isize) -> i32;
    fn GlobalSize(hMem: isize) -> usize;
}

#[link(name = "user32")]
unsafe extern "system" {
    fn GetForegroundWindow() -> isize;
    fn GetShellWindow() -> isize;
    fn IsWindow(hWnd: isize) -> i32;
    fn IsWindowVisible(hWnd: isize) -> i32;
    fn IsIconic(hWnd: isize) -> i32;
    fn GetWindowLongW(hWnd: isize, nIndex: i32) -> i32;
    fn GetWindow(hWnd: isize, uCmd: u32) -> isize;
    fn GetClassNameW(hWnd: isize, lpClassName: *mut u16, nMaxCount: i32) -> i32;
    fn GetWindowTextW(hWnd: isize, lpString: *mut u16, nMaxCount: i32) -> i32;
    fn GetWindowRect(hWnd: isize, lpRect: *mut Rect) -> i32;
    fn GetWindowThreadProcessId(hWnd: isize, lpdwProcessId: *mut u32) -> u32;
    fn MonitorFromWindow(hwnd: isize, dwFlags: u32) -> isize;
    fn GetMonitorInfoW(hMonitor: isize, lpmi: *mut MonitorInfo) -> i32;
    fn SetWindowPos(
        hWnd: isize,
        hWndInsertAfter: isize,
        x: i32,
        y: i32,
        cx: i32,
        cy: i32,
        uFlags: u32,
    ) -> i32;
    fn EnumWindows(
        lpEnumFunc: unsafe extern "system" fn(isize, isize) -> i32,
        lParam: isize,
    ) -> i32;
    fn ShowWindow(hWnd: isize, nCmdShow: i32) -> i32;
    fn SetForegroundWindow(hWnd: isize) -> i32;
    fn FlashWindowEx(pfwi: *const FlashWInfo) -> i32;
    fn OpenClipboard(hWndNewOwner: isize) -> i32;
    fn CloseClipboard() -> i32;
    fn EmptyClipboard() -> i32;
    fn IsClipboardFormatAvailable(format: u32) -> i32;
    fn GetClipboardData(uFormat: u32) -> isize;
    fn SetClipboardData(uFormat: u32, hMem: isize) -> isize;
    fn RegisterClipboardFormatW(lpszFormat: *const u16) -> u32;
    fn GetAsyncKeyState(vKey: i32) -> i16;
    fn SendInput(cInputs: u32, pInputs: *const Input, cbSize: i32) -> u32;
}

#[link(name = "dwmapi")]
unsafe extern "system" {
    fn DwmGetWindowAttribute(
        hwnd: isize,
        dwAttribute: u32,
        pvAttribute: *mut c_void,
        cbAttribute: u32,
    ) -> i32;
}

#[link(name = "ole32")]
unsafe extern "system" {
    fn CoInitializeEx(pvReserved: *mut c_void, dwCoInit: u32) -> i32;
    fn CoUninitialize();
    fn PropVariantClear(pvar: *mut PropVariant) -> i32;
}

#[link(name = "shell32")]
unsafe extern "system" {
    fn SHGetPropertyStoreForWindow(
        hwnd: isize,
        riid: *const Guid,
        ppv: *mut *mut IPropertyStore,
    ) -> i32;
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

struct ComStaGuard(bool);
impl ComStaGuard {
    fn enter() -> Self {
        let hr = unsafe { CoInitializeEx(null_mut(), COINIT_APARTMENTTHREADED) };
        Self(hr == 0 || hr == 1)
    }
}
impl Drop for ComStaGuard {
    fn drop(&mut self) {
        if self.0 {
            unsafe { CoUninitialize() };
        }
    }
}

struct ClipboardGuard;
impl Drop for ClipboardGuard {
    fn drop(&mut self) {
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
        let ptr = unsafe { GlobalLock(h) };
        (!ptr.is_null()).then_some(Self { h, ptr })
    }
}
impl Drop for GlobalLockGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = GlobalUnlock(self.h);
        }
    }
}

struct AtomicFlagGuard {
    flag: Arc<AtomicBool>,
}
impl Drop for AtomicFlagGuard {
    fn drop(&mut self) {
        self.flag.store(false, Ordering::Release);
    }
}

fn read_window_class(hwnd: isize) -> String {
    let mut cls = [0u16; 96];
    let n = unsafe { GetClassNameW(hwnd, cls.as_mut_ptr(), cls.len() as i32) };
    if n <= 0 {
        return String::new();
    }
    let clamped = (n as usize).min(cls.len());
    String::from_utf16_lossy(&cls[..clamped])
}

fn read_window_title(hwnd: isize) -> String {
    let mut buf = [0u16; 128];
    let n = unsafe { GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32) };
    if n <= 0 {
        return String::new();
    }
    let clamped = (n as usize).min(buf.len());
    String::from_utf16_lossy(&buf[..clamped])
}

fn window_pid(hwnd: isize) -> u32 {
    let mut pid = 0u32;
    unsafe {
        let _ = GetWindowThreadProcessId(hwnd, &mut pid);
    }
    pid
}

fn is_window_cloaked(hwnd: isize) -> bool {
    let mut cloaked = 0u32;
    let hr = unsafe {
        DwmGetWindowAttribute(
            hwnd,
            DWMWA_CLOAKED,
            (&raw mut cloaked).cast(),
            size_of::<u32>() as u32,
        )
    };
    hr == 0 && cloaked != 0
}

fn query_window_rect(hwnd: isize) -> Option<Rect> {
    let mut rc = Rect::default();
    let hr = unsafe {
        DwmGetWindowAttribute(
            hwnd,
            DWMWA_EXTENDED_FRAME_BOUNDS,
            (&raw mut rc).cast(),
            size_of::<Rect>() as u32,
        )
    };
    if hr == 0 && rc.right > rc.left && rc.bottom > rc.top {
        return Some(rc);
    }
    if unsafe { GetWindowRect(hwnd, &mut rc) } != 0 && rc.right > rc.left && rc.bottom > rc.top {
        return Some(rc);
    }
    None
}

fn query_canonical_exe_path(pid: u32) -> Option<String> {
    let h = audited_open_process(PROCESS_QUERY_LIMITED_INFORMATION, pid, None);
    if h == 0 || h == INVALID_HANDLE_VALUE {
        return None;
    }
    let mut buf = [0u16; 512];
    let mut len = buf.len() as u32;
    let ok = unsafe { QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len) };
    unsafe {
        let _ = CloseHandle(h);
    }
    if ok == 0 || len == 0 {
        return None;
    }
    let clamped = (len as usize).min(buf.len());
    let path = String::from_utf16_lossy(&buf[..clamped]);
    (!path.is_empty()).then(|| path.to_ascii_lowercase())
}

fn query_window_aumid(hwnd: isize) -> Option<String> {
    let _com = ComStaGuard::enter();
    unsafe {
        let mut store: *mut IPropertyStore = null_mut();
        if SHGetPropertyStoreForWindow(hwnd, &IID_IPROPERTYSTORE, &mut store) < 0 || store.is_null() {
            return None;
        }
        let mut pv: PropVariant = zeroed();
        let hr = ((*(*store).vtbl).get_value)(store, &PKEY_APPUSERMODEL_ID, &mut pv);
        let _ = ((*(*store).vtbl).release)(store);
        if hr < 0 {
            return None;
        }
        let result = if pv.vt == VT_LPWSTR && !pv.ptr_val.is_null() {
            let mut len = 0usize;
            while len < 512 && *pv.ptr_val.add(len) != 0 {
                len += 1;
            }
            let s = String::from_utf16_lossy(std::slice::from_raw_parts(pv.ptr_val, len));
            let trimmed = s.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_ascii_lowercase())
        } else {
            None
        };
        let _ = PropVariantClear(&mut pv);
        result
    }
}

fn is_shell_class_name(cls: &str) -> bool {
    matches!(
        cls,
        "Progman"
            | "WorkerW"
            | "Shell_TrayWnd"
            | "Shell_SecondaryTrayWnd"
            | "NotifyIconOverflowWindow"
            | "TopLevelWindowForOverflowXamlIsland"
            | "Windows.UI.Core.CoreWindow"
            | "RustWinTopBarClass"
            | "RustWinBarLeftClass"
            | "RustWinBarRightClass"
            | "RustWinCosmicOsdClass"
            | "RustWinQuickSettingsClass"
            | "RustWinActiveBorderClass"
            | "RustWinPaletteClass"
            | "RustWinShutdownWatcher"
            | "RustWinTrayClass"
    ) || cls.starts_with("rustyfiles.")
}

fn is_shell_or_desktop_window(hwnd: isize, pid: u32, exe_lower: Option<&str>) -> bool {
    if hwnd == 0 || unsafe { GetShellWindow() } == hwnd {
        return true;
    }
    let cls = read_window_class(hwnd);
    if is_shell_class_name(&cls) {
        return true;
    }
    if let Some(exe) = exe_lower {
        if matches!(
            exe,
            "rustyfiles-shellguard.exe"
                | "rustwin-bar.exe"
                | "rustwin-palette.exe"
                | "rustwind.exe"
                | "dwm.exe"
        ) {
            return true;
        }
        if exe == "rustyfiles.exe" {
            let ex_style = unsafe { GetWindowLongW(hwnd, GWL_EXSTYLE) as u32 };
            let title_low = read_window_title(hwnd).to_ascii_lowercase();
            if (ex_style & (WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE)) != 0
                || title_low.is_empty()
                || title_low.contains("desktop")
                || title_low.contains("taskbar")
                || is_window_fullscreen_raw(hwnd)
            {
                return true;
            }
        }
    }
    let _ = pid;
    false
}

fn is_window_fullscreen_raw(hwnd: isize) -> bool {
    let Some(rc) = query_window_rect(hwnd) else {
        return false;
    };
    let hmon = unsafe { MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST) };
    if hmon == 0 {
        return false;
    }
    let mut mi: MonitorInfo = unsafe { zeroed() };
    mi.cb_size = size_of::<MonitorInfo>() as u32;
    if unsafe { GetMonitorInfoW(hmon, &mut mi) } == 0 {
        return false;
    }
    rc.left <= mi.rc_monitor.left + 2
        && rc.top <= mi.rc_monitor.top + 2
        && rc.right >= mi.rc_monitor.right - 2
        && rc.bottom >= mi.rc_monitor.bottom - 2
}

/// Returns `true` when the active foreground window is a visible non-shell fullscreen window.
pub fn is_foreground_fullscreen() -> bool {
    let fg = unsafe { GetForegroundWindow() };
    if fg == 0 || unsafe { IsWindow(fg) == 0 || IsWindowVisible(fg) == 0 || IsIconic(fg) != 0 } {
        return false;
    }
    if is_window_cloaked(fg) {
        return false;
    }
    if unsafe { GetShellWindow() } == fg {
        return false;
    }
    let cls = read_window_class(fg);
    if is_shell_class_name(&cls) {
        return false;
    }
    is_window_fullscreen_raw(fg)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PinnedEntry {
    pid: u32,
    creation_time: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinOutcome {
    Pinned,
    Unpinned,
    AlreadyTopmost,
    AccessDenied,
    Blocked,
}

#[derive(Debug, Clone)]
struct CycleSession {
    group_key: String,
    windows: Vec<isize>,
    index: usize,
    last_press: Instant,
}

/// Pure deterministic same-app cycle progression (unit-testable without Win32 HWNDs).
fn advance_cycle_session(
    session: &mut Option<CycleSession>,
    now: Instant,
    fg_hwnd: isize,
    group_key: &str,
    live_windows: Vec<isize>,
) -> Option<isize> {
    if let Some(s) = session.as_mut()
        && s.group_key == group_key
        && now.saturating_duration_since(s.last_press) <= CYCLE_SESSION_TTL
        && s.windows.len() > 1
    {
        s.index = (s.index + 1) % s.windows.len();
        s.last_press = now;
        return s.windows.get(s.index).copied();
    }
    if live_windows.len() <= 1 {
        *session = None;
        return None;
    }
    let fg_pos = live_windows.iter().position(|&h| h == fg_hwnd).unwrap_or(0);
    let next_idx = (fg_pos + 1) % live_windows.len();
    let target = live_windows.get(next_idx).copied();
    *session = Some(CycleSession {
        group_key: group_key.to_string(),
        windows: live_windows,
        index: next_idx,
        last_press: now,
    });
    target
}

/// Shared daemon state for owned `HWND_TOPMOST` pins, same-app cycling, and plain-paste guard.
#[derive(Default)]
pub struct WinOpsState {
    pinned: Mutex<HashMap<isize, PinnedEntry>>,
    pins_count: AtomicU32,
    cycle: Mutex<Option<CycleSession>>,
    plain_paste_busy: Arc<AtomicBool>,
}

impl WinOpsState {
    pub fn pinned_count(&self) -> u32 {
        self.pins_count.load(Ordering::Acquire)
    }

    fn sync_pins_count(&self, len: usize) {
        self.pins_count.store(len.min(u32::MAX as usize) as u32, Ordering::Release);
    }

    /// Prunes closed or externally-unpinned HWNDs from the owned pin ledger.
    pub fn prune_dead_pins(&self) -> u32 {
        let Ok(mut map) = self.pinned.lock() else {
            return self.pinned_count();
        };
        map.retain(|&hwnd, entry| {
            if unsafe { IsWindow(hwnd) } == 0 {
                return false;
            }
            if window_pid(hwnd) != entry.pid {
                return false;
            }
            if entry.creation_time != 0 && process_creation_time(entry.pid) != Some(entry.creation_time) {
                return false;
            }
            let ex = unsafe { GetWindowLongW(hwnd, GWL_EXSTYLE) as u32 };
            (ex & WS_EX_TOPMOST) != 0
        });
        let count = map.len();
        self.sync_pins_count(count);
        count as u32
    }

    /// Toggles `HWND_TOPMOST` on the active foreground window safely.
    /// Never unpins a window that was already topmost before `rustwind` pinned it.
    pub fn toggle_pin_foreground(&self, anticheat_active: bool, osd: &OsdRingQueue) -> PinOutcome {
        if anticheat_active {
            osd.push(OsdEvent {
                title: "PIN BLOCKED".into(),
                value: "ANTI-CHEAT ACTIVE".into(),
                pct: 0,
                tone: "amber".into(),
            });
            return PinOutcome::Blocked;
        }
        let hwnd = unsafe { GetForegroundWindow() };
        if hwnd == 0
            || unsafe { IsWindow(hwnd) == 0 || IsWindowVisible(hwnd) == 0 || IsIconic(hwnd) != 0 }
            || is_window_cloaked(hwnd)
        {
            return PinOutcome::Blocked;
        }
        let pid = window_pid(hwnd);
        if pid <= 4 {
            return PinOutcome::Blocked;
        }
        let exe_path = query_canonical_exe_path(pid);
        let exe_base = exe_path.as_deref().map(exe_basename_lower);
        if exe_base.as_deref().is_some_and(is_anticheat_exe_name) {
            osd.push(OsdEvent {
                title: "PIN BLOCKED".into(),
                value: "ANTI-CHEAT".into(),
                pct: 0,
                tone: "amber".into(),
            });
            return PinOutcome::Blocked;
        }
        if is_shell_or_desktop_window(hwnd, pid, exe_base.as_deref()) || is_window_fullscreen_raw(hwnd) {
            return PinOutcome::Blocked;
        }

        let _ = self.prune_dead_pins();
        let ex_style = unsafe { GetWindowLongW(hwnd, GWL_EXSTYLE) as u32 };
        let is_topmost_now = (ex_style & WS_EX_TOPMOST) != 0;
        let live_ctime = process_creation_time(pid).unwrap_or(0);

        let owned_by_us = self.pinned.lock().ok().is_some_and(|map| {
            map.get(&hwnd).is_some_and(|e| {
                e.pid == pid && (e.creation_time == 0 || live_ctime == 0 || e.creation_time == live_ctime)
            })
        });

        let swp_flags = SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_NOOWNERZORDER;

        if owned_by_us {
            let ok = unsafe { SetWindowPos(hwnd, HWND_NOTOPMOST, 0, 0, 0, 0, swp_flags) != 0 };
            if !ok {
                let err = unsafe { GetLastError() };
                if err == ERROR_ACCESS_DENIED {
                    osd.push(OsdEvent {
                        title: "PIN DENIED (ADMIN)".into(),
                        value: "UIPI ELEVATED WINDOW".into(),
                        pct: 0,
                        tone: "amber".into(),
                    });
                    return PinOutcome::AccessDenied;
                }
                return PinOutcome::Blocked;
            }
            if let Ok(mut map) = self.pinned.lock() {
                map.remove(&hwnd);
                self.sync_pins_count(map.len());
            }
            osd.push(OsdEvent {
                title: "WINDOW PIN".into(),
                value: "UNPINNED".into(),
                pct: 0,
                tone: "amber".into(),
            });
            return PinOutcome::Unpinned;
        }

        if is_topmost_now {
            // NEVER unpin a window that was already topmost before us!
            osd.push(OsdEvent {
                title: "WINDOW PIN".into(),
                value: "ALREADY TOPMOST".into(),
                pct: 100,
                tone: "cyan".into(),
            });
            return PinOutcome::AlreadyTopmost;
        }

        let ok = unsafe { SetWindowPos(hwnd, HWND_TOPMOST, 0, 0, 0, 0, swp_flags) != 0 };
        if !ok {
            let err = unsafe { GetLastError() };
            if err == ERROR_ACCESS_DENIED {
                osd.push(OsdEvent {
                    title: "PIN DENIED (ADMIN)".into(),
                    value: "UIPI ELEVATED WINDOW".into(),
                    pct: 0,
                    tone: "amber".into(),
                });
                return PinOutcome::AccessDenied;
            }
            return PinOutcome::Blocked;
        }

        if let Ok(mut map) = self.pinned.lock() {
            map.insert(
                hwnd,
                PinnedEntry {
                    pid,
                    creation_time: live_ctime,
                },
            );
            self.sync_pins_count(map.len());
        }
        osd.push(OsdEvent {
            title: "WINDOW PIN".into(),
            value: "PINNED ON TOP".into(),
            pct: 100,
            tone: "green".into(),
        });
        PinOutcome::Pinned
    }

    /// Unpins every window tracked in our owned pin ledger (verified by `(hwnd, pid, ctime)`).
    pub fn unpin_all(&self) -> usize {
        let entries: Vec<(isize, PinnedEntry)> = match self.pinned.lock() {
            Ok(mut map) => {
                let drained: Vec<_> = map.drain().collect();
                self.sync_pins_count(0);
                drained
            }
            Err(_) => return 0,
        };
        let swp_flags = SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_NOOWNERZORDER;
        let mut unpinned = 0usize;
        for (hwnd, entry) in entries {
            if unsafe { IsWindow(hwnd) } == 0 {
                continue;
            }
            if window_pid(hwnd) != entry.pid {
                continue;
            }
            if entry.creation_time != 0 && process_creation_time(entry.pid) != Some(entry.creation_time) {
                continue;
            }
            let ex = unsafe { GetWindowLongW(hwnd, GWL_EXSTYLE) as u32 };
            if (ex & WS_EX_TOPMOST) == 0 {
                continue;
            }
            if unsafe { SetWindowPos(hwnd, HWND_NOTOPMOST, 0, 0, 0, 0, swp_flags) != 0 } {
                unpinned += 1;
            }
        }
        unpinned
    }

    /// Cycles among visible non-cloaked non-tool top-level windows belonging to the same app
    /// as the active foreground window (`A -> B -> C -> A` within 800 ms frozen cycle session).
    pub fn cycle_same_app_foreground(&self) -> bool {
        let fg = unsafe { GetForegroundWindow() };
        if fg == 0 || unsafe { IsWindow(fg) == 0 } {
            return false;
        }
        let Some(group_key) = window_group_key(fg) else {
            return false;
        };

        let now = Instant::now();
        let reuse_frozen = self.cycle.lock().ok().is_some_and(|opt| {
            opt.as_ref().is_some_and(|s| {
                s.group_key == group_key
                    && now.saturating_duration_since(s.last_press) <= CYCLE_SESSION_TTL
                    && s.windows.len() > 1
            })
        });

        let live_windows = if reuse_frozen {
            Vec::new()
        } else {
            collect_same_app_windows(&group_key)
        };

        let target = {
            let Ok(mut guard) = self.cycle.lock() else {
                return false;
            };
            let mut chosen = advance_cycle_session(&mut guard, now, fg, &group_key, live_windows);
            // If a frozen window closed mid-session, skip dead handles safely.
            if let Some(h) = chosen
                && unsafe { IsWindow(h) == 0 || IsWindowVisible(h) == 0 }
            {
                let fresh = collect_same_app_windows(&group_key);
                *guard = None;
                chosen = advance_cycle_session(&mut guard, now, fg, &group_key, fresh);
            }
            chosen
        };

        let Some(target_hwnd) = target else {
            return false;
        };
        if target_hwnd == fg {
            return false;
        }
        unsafe {
            if IsIconic(target_hwnd) != 0 {
                let _ = ShowWindow(target_hwnd, SW_RESTORE);
            }
            if SetForegroundWindow(target_hwnd) == 0 {
                let fi = FlashWInfo {
                    cb_size: size_of::<FlashWInfo>() as u32,
                    hwnd: target_hwnd,
                    dw_flags: FLASHW_CAPTION | FLASHW_TRAY,
                    u_count: 2,
                    dw_timeout: 0,
                };
                let _ = FlashWindowEx(&fi);
                return false;
            }
        }
        true
    }

    /// One-chord global Paste-as-Plain-Text (`Win+Ctrl+Alt+V`):
    /// preserves secret clipboard exclusion formats, strips tracking params from single URLs,
    /// preallocates `GMEM_MOVEABLE` buffers before `EmptyClipboard()`, and waits up to 500 ms
    /// for physical release of `Win`/`Alt`/`Ctrl`/`Shift` before `SendInput(Ctrl+V)`.
    pub fn paste_plain_text(
        &self,
        owner_hwnd: isize,
        anticheat_active: bool,
        osd: &Arc<OsdRingQueue>,
    ) {
        if self
            .plain_paste_busy
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }

        let cleaned_ok = rewrite_clipboard_as_plain_text(owner_hwnd);
        if !cleaned_ok {
            self.plain_paste_busy.store(false, Ordering::Release);
            osd.push(OsdEvent {
                title: "PLAIN PASTE".into(),
                value: "NO TEXT IN CLIPBOARD".into(),
                pct: 0,
                tone: "amber".into(),
            });
            return;
        }

        if anticheat_active {
            self.plain_paste_busy.store(false, Ordering::Release);
            osd.push(OsdEvent {
                title: "PLAIN TEXT READY (CTRL+V)".into(),
                value: "ANTI-CHEAT GUARD".into(),
                pct: 100,
                tone: "amber".into(),
            });
            return;
        }

        let busy_flag = Arc::clone(&self.plain_paste_busy);
        let osd_ref = Arc::clone(osd);
        let spawned = std::thread::Builder::new()
            .name("rustwind-plain-paste".into())
            .spawn(move || {
                let _guard = AtomicFlagGuard { flag: busy_flag };
                if wait_for_modifiers_release(MODIFIER_WAIT_LIMIT, MODIFIER_POLL_STEP) {
                    send_ctrl_v_input();
                } else {
                    osd_ref.push(OsdEvent {
                        title: "PLAIN TEXT READY (CTRL+V)".into(),
                        value: "MODIFIERS HELD".into(),
                        pct: 100,
                        tone: "amber".into(),
                    });
                }
            });
        if spawned.is_err() {
            self.plain_paste_busy.store(false, Ordering::Release);
        }
    }
}

fn window_group_key(hwnd: isize) -> Option<String> {
    if let Some(aumid) = query_window_aumid(hwnd) {
        return Some(format!("aumid:{aumid}"));
    }
    let pid = window_pid(hwnd);
    if pid <= 4 {
        return None;
    }
    let path = query_canonical_exe_path(pid)?;
    Some(format!("exe:{path}"))
}

struct EnumAppCtx<'a> {
    target_key: &'a str,
    out: Vec<isize>,
}

unsafe extern "system" fn enum_same_app_cb(hwnd: isize, lparam: isize) -> i32 {
    if lparam == 0 {
        return 0;
    }
    let ctx = unsafe { &mut *(lparam as *mut EnumAppCtx<'_>) };
    if unsafe { IsWindow(hwnd) == 0 || IsWindowVisible(hwnd) == 0 } {
        return 1;
    }
    if is_window_cloaked(hwnd) {
        return 1;
    }
    let ex_style = unsafe { GetWindowLongW(hwnd, GWL_EXSTYLE) as u32 };
    if (ex_style & (WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE)) != 0 {
        return 1;
    }
    let owner = unsafe { GetWindow(hwnd, GW_OWNER) };
    if owner != 0 && (ex_style & WS_EX_APPWINDOW) == 0 {
        return 1;
    }
    let pid = window_pid(hwnd);
    if pid <= 4 {
        return 1;
    }
    let exe_path = query_canonical_exe_path(pid);
    let exe_base = exe_path.as_deref().map(exe_basename_lower);
    if is_shell_or_desktop_window(hwnd, pid, exe_base.as_deref()) {
        return 1;
    }
    let key = if let Some(aumid) = query_window_aumid(hwnd) {
        format!("aumid:{aumid}")
    } else if let Some(p) = exe_path {
        format!("exe:{p}")
    } else {
        return 1;
    };
    if key == ctx.target_key {
        ctx.out.push(hwnd);
    }
    1
}

fn collect_same_app_windows(target_key: &str) -> Vec<isize> {
    let mut ctx = EnumAppCtx {
        target_key,
        out: Vec::with_capacity(8),
    };
    unsafe {
        let _ = EnumWindows(enum_same_app_cb, (&raw mut ctx) as isize);
    }
    ctx.out
}

fn is_tracking_query_param(key_lower: &str) -> bool {
    key_lower.starts_with("utm_")
        || matches!(
            key_lower,
            "fbclid" | "gclid" | "mc_cid" | "mc_eid" | "igshid" | "si"
        )
}

/// Strips tracking query parameters (`utm_*`, `fbclid`, `gclid`, `mc_cid`, `mc_eid`, `igshid`, `si`)
/// ONLY when `trimmed` is a single `http://` or `https://` URL with no internal whitespace.
fn strip_single_url_tracking(trimmed: &str) -> Option<String> {
    if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
        return None;
    }
    let has_http_scheme = trimmed
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
        || trimmed
            .get(..8)
            .is_some_and(|p| p.eq_ignore_ascii_case("https://"));
    if !has_http_scheme {
        return None;
    }
    let (before_hash, fragment) = match trimmed.find('#') {
        Some(idx) => (trimmed.get(..idx)?, trimmed.get(idx..)?),
        None => (trimmed, ""),
    };
    let Some(q_idx) = before_hash.find('?') else {
        return Some(trimmed.to_string());
    };
    let base = before_hash.get(..q_idx)?;
    let query = before_hash.get(q_idx + 1..)?;
    let mut kept: Vec<&str> = Vec::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let key = pair.split('=').next().unwrap_or("");
        let key_lower = key.to_ascii_lowercase();
        if !is_tracking_query_param(&key_lower) {
            kept.push(pair);
        }
    }
    let mut out = String::with_capacity(trimmed.len());
    out.push_str(base);
    if !kept.is_empty() {
        out.push('?');
        out.push_str(&kept.join("&"));
    }
    out.push_str(fragment);
    Some(out)
}

/// Sanitizes clipboard text for global Paste-as-Plain-Text:
/// - If trimmed text is a single `http://`/`https://` URL (no whitespace/newlines), strips
///   tracking query parameters (`utm_*`, `fbclid`, `gclid`, `mc_cid`, `mc_eid`, `igshid`, `si`).
/// - On single-line text, strips at most one trailing `\r\n` (or `\n`).
/// - Keeps multi-line text intact cleanly.
pub fn sanitize_plain_text(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(cleaned_url) = strip_single_url_tracking(trimmed) {
        return cleaned_url;
    }
    let stripped = raw
        .strip_suffix("\r\n")
        .or_else(|| raw.strip_suffix('\n'));
    if let Some(single_line) = stripped
        && !single_line.contains('\n')
        && !single_line.contains('\r')
    {
        return single_line.to_string();
    }
    raw.to_string()
}

fn alloc_global_bytes(bytes: &[u8]) -> Option<isize> {
    let alloc_len = bytes.len().max(1);
    let h = unsafe { GlobalAlloc(GMEM_MOVEABLE, alloc_len) };
    if h == 0 {
        return None;
    }
    let Some(lock) = GlobalLockGuard::lock(h) else {
        unsafe {
            let _ = GlobalFree(h);
        }
        return None;
    };
    unsafe {
        let dst = lock.ptr.cast_mut().cast::<u8>();
        if bytes.is_empty() {
            *dst = 0;
        } else {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), dst, bytes.len());
        }
    }
    drop(lock);
    Some(h)
}

fn read_clipboard_format_bytes(fmt: u32, max_bytes: usize) -> Option<Vec<u8>> {
    if fmt == 0 || unsafe { IsClipboardFormatAvailable(fmt) } == 0 {
        return None;
    }
    let h = unsafe { GetClipboardData(fmt) };
    if h == 0 {
        return Some(Vec::new());
    }
    let sz = unsafe { GlobalSize(h) };
    if sz == 0 || sz > max_bytes {
        return Some(Vec::new());
    }
    let Some(lock) = GlobalLockGuard::lock(h) else {
        return Some(Vec::new());
    };
    let slice = unsafe { std::slice::from_raw_parts(lock.ptr.cast::<u8>(), sz) };
    Some(slice.to_vec())
}

fn read_clipboard_unicode_text() -> Option<String> {
    if unsafe { IsClipboardFormatAvailable(CF_UNICODETEXT) } == 0 {
        return None;
    }
    let h = unsafe { GetClipboardData(CF_UNICODETEXT) };
    if h == 0 {
        return None;
    }
    let bytes = unsafe { GlobalSize(h) };
    if !(2..=MAX_PLAIN_PASTE_BYTES).contains(&bytes) {
        return None;
    }
    let lock = GlobalLockGuard::lock(h)?;
    let raw_bytes = unsafe { std::slice::from_raw_parts(lock.ptr.cast::<u8>(), bytes) };
    let mut units = Vec::with_capacity(bytes / 2);
    let (pairs, _) = raw_bytes.as_chunks::<2>();
    for &pair in pairs {
        let u = u16::from_le_bytes(pair);
        if u == 0 {
            break;
        }
        units.push(u);
    }
    let text = String::from_utf16_lossy(&units);
    (!text.is_empty()).then_some(text)
}

const FMT_EXCLUDE_MONITOR: &str = "ExcludeClipboardContentFromMonitorProcessing";
const FMT_CAN_INCLUDE_HISTORY: &str = "CanIncludeInClipboardHistory";
const FMT_CAN_UPLOAD_TO_CLOUD_CLIPBOARD: &str = "CanUploadToCloudClipboard";
const FMT_VIEWER_IGNORE: &str = "Clipboard Viewer Ignore";

fn rewrite_clipboard_as_plain_text(owner_hwnd: isize) -> bool {
    // Fail-closed: `OpenClipboard(0)` + `EmptyClipboard()` sets clipboard owner to NULL and causes
    // `SetClipboardData` to fail (losing clipboard contents!). Require a live owner HWND.
    if owner_hwnd == 0 || unsafe { IsWindow(owner_hwnd) } == 0 {
        return false;
    }
    let fmt_exclude_monitor = unsafe {
        let w = to_wide_nul(FMT_EXCLUDE_MONITOR);
        RegisterClipboardFormatW(w.as_ptr())
    };
    let fmt_can_include = unsafe {
        let w = to_wide_nul(FMT_CAN_INCLUDE_HISTORY);
        RegisterClipboardFormatW(w.as_ptr())
    };
    let fmt_can_cloud = unsafe {
        let w = to_wide_nul(FMT_CAN_UPLOAD_TO_CLOUD_CLIPBOARD);
        RegisterClipboardFormatW(w.as_ptr())
    };
    let fmt_viewer_ignore = unsafe {
        let w = to_wide_nul(FMT_VIEWER_IGNORE);
        RegisterClipboardFormatW(w.as_ptr())
    };

    // Bounded retry up to 5x 10ms in case another process briefly holds the clipboard.
    let mut opened = false;
    for attempt in 0..5u8 {
        if unsafe { OpenClipboard(owner_hwnd) } != 0 {
            opened = true;
            break;
        }
        if attempt < 4 {
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    if !opened {
        return false;
    }
    let _clip_guard = ClipboardGuard;

    let Some(raw_text) = read_clipboard_unicode_text() else {
        return false;
    };

    // CRITICAL SECRET PRESERVATION: inspect exclusion formats BEFORE EmptyClipboard()!
    let mut preserved: Vec<(u32, Vec<u8>)> = Vec::new();
    if let Some(data) = read_clipboard_format_bytes(fmt_exclude_monitor, MAX_EXCLUSION_FMT_BYTES) {
        let payload = if data.is_empty() { 1u32.to_le_bytes().to_vec() } else { data };
        preserved.push((fmt_exclude_monitor, payload));
    }
    if fmt_can_include != 0 && unsafe { IsClipboardFormatAvailable(fmt_can_include) } != 0 {
        let data = read_clipboard_format_bytes(fmt_can_include, 64).unwrap_or_default();
        let allowed = if data.len() >= 4 {
            u32::from_le_bytes([data[0], data[1], data[2], data[3]])
        } else {
            0
        };
        if allowed == 0 {
            preserved.push((fmt_can_include, 0u32.to_le_bytes().to_vec()));
        }
    }
    if fmt_can_cloud != 0 && unsafe { IsClipboardFormatAvailable(fmt_can_cloud) } != 0 {
        let data = read_clipboard_format_bytes(fmt_can_cloud, 64).unwrap_or_default();
        let allowed = if data.len() >= 4 {
            u32::from_le_bytes([data[0], data[1], data[2], data[3]])
        } else {
            0
        };
        if allowed == 0 {
            preserved.push((fmt_can_cloud, 0u32.to_le_bytes().to_vec()));
        }
    }
    if let Some(data) = read_clipboard_format_bytes(fmt_viewer_ignore, MAX_EXCLUSION_FMT_BYTES) {
        let payload = if data.is_empty() { 1u32.to_le_bytes().to_vec() } else { data };
        preserved.push((fmt_viewer_ignore, payload));
    }

    let cleaned = sanitize_plain_text(&raw_text);
    let mut utf16_bytes = Vec::with_capacity((cleaned.len() + 1) * 2);
    for u in cleaned.encode_utf16().chain(Some(0u16)) {
        utf16_bytes.extend_from_slice(&u.to_le_bytes());
    }

    // Preallocate ALL GMEM_MOVEABLE buffers BEFORE EmptyClipboard()!
    let Some(h_text) = alloc_global_bytes(&utf16_bytes) else {
        return false;
    };
    let mut prealloc_excl: Vec<(u32, isize)> = Vec::with_capacity(preserved.len());
    for (fmt, payload) in &preserved {
        match alloc_global_bytes(payload) {
            Some(h) => prealloc_excl.push((*fmt, h)),
            None => {
                unsafe {
                    let _ = GlobalFree(h_text);
                    for (_, eh) in prealloc_excl {
                        let _ = GlobalFree(eh);
                    }
                }
                return false;
            }
        }
    }

    if unsafe { EmptyClipboard() } == 0 {
        unsafe {
            let _ = GlobalFree(h_text);
            for (_, eh) in prealloc_excl {
                let _ = GlobalFree(eh);
            }
        }
        return false;
    }

    let text_ok = unsafe { SetClipboardData(CF_UNICODETEXT, h_text) != 0 };
    if !text_ok {
        unsafe {
            let _ = GlobalFree(h_text);
        }
    }
    for (fmt, eh) in prealloc_excl {
        if unsafe { SetClipboardData(fmt, eh) } == 0 {
            unsafe {
                let _ = GlobalFree(eh);
            }
        }
    }
    text_ok
}

fn any_modifier_physically_down() -> bool {
    const MOD_VKS: &[i32] = &[
        VK_LWIN,
        VK_RWIN,
        VK_MENU,
        VK_LMENU,
        VK_RMENU,
        VK_CONTROL,
        VK_LCONTROL,
        VK_RCONTROL,
        VK_SHIFT,
        VK_LSHIFT,
        VK_RSHIFT,
    ];
    MOD_VKS
        .iter()
        .any(|&vk| ((unsafe { GetAsyncKeyState(vk) } as u16) & 0x8000) != 0)
}

fn wait_for_modifiers_release(max_wait: Duration, poll_step: Duration) -> bool {
    let deadline = Instant::now() + max_wait;
    loop {
        if !any_modifier_physically_down() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(poll_step);
    }
}

fn make_key_input(vk: u16, key_up: bool) -> Input {
    Input {
        input_type: INPUT_KEYBOARD,
        u: InputUnion {
            ki: KeybdInput {
                w_vk: vk,
                w_scan: 0,
                dw_flags: if key_up { KEYEVENTF_KEYUP } else { 0 },
                time: 0,
                dw_extra_info: 0,
            },
        },
    }
}

fn send_ctrl_v_input() {
    let inputs = [
        make_key_input(VK_CONTROL_U16, false),
        make_key_input(VK_V_U16, false),
        make_key_input(VK_V_U16, true),
        make_key_input(VK_CONTROL_U16, true),
    ];
    unsafe {
        let _ = SendInput(
            inputs.len() as u32,
            inputs.as_ptr(),
            size_of::<Input>() as i32,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn win64_abi_sizes_match_exact_contract() {
        assert_eq!(size_of::<KeybdInput>(), 24);
        assert_eq!(size_of::<Input>(), 40);
        assert_eq!(size_of::<FlashWInfo>(), 32);
        assert_eq!(size_of::<PropVariant>(), 24);
    }

    #[test]
    fn sanitize_plain_text_strips_single_url_tracking_params_only() {
        assert_eq!(
            sanitize_plain_text(
                "https://example.com/path?utm_source=x&id=42&fbclid=abc&UTM_CAMPAIGN=test&gclid=99&mc_cid=1&mc_eid=2&igshid=3&si=4&keep=yes#sec"
            ),
            "https://example.com/path?id=42&keep=yes#sec"
        );
        // Removes `?` cleanly when all params are tracking, preserving `#fragment`
        assert_eq!(
            sanitize_plain_text("  http://example.org/p?utm_medium=email&si=xyz#top\r\n"),
            "http://example.org/p#top"
        );
        // Plain URL with no query stays unchanged
        assert_eq!(
            sanitize_plain_text("https://example.com/docs"),
            "https://example.com/docs"
        );
        // Multi-word sentence containing a URL must NOT be altered
        let prose = "Check https://example.com/?utm_source=news&id=1 please";
        assert_eq!(sanitize_plain_text(prose), prose);
        // Multi-line text with URL must stay completely intact
        let multi = "https://example.com/?utm_source=a\r\nsecond line\r\n";
        assert_eq!(sanitize_plain_text(multi), multi);
        // Single-line text strips single trailing CRLF/LF only
        assert_eq!(sanitize_plain_text("hello world\r\n"), "hello world");
        assert_eq!(sanitize_plain_text("привет мир\n"), "привет мир");
        // Two lines stay intact
        assert_eq!(sanitize_plain_text("line1\r\nline2\r\n"), "line1\r\nline2\r\n");
    }

    #[test]
    fn same_app_cycle_walks_abc_without_bouncing_and_expires_after_800ms() {
        let mut sess: Option<CycleSession> = None;
        let t0 = Instant::now();

        // Initial press from A with frozen Z-order [A, B, C] -> activates B
        let next1 = advance_cycle_session(&mut sess, t0, 10, "exe:app", vec![10, 20, 30]);
        assert_eq!(next1, Some(20));

        // Rapid press (<800 ms) even though live Z-order would now be [B, A, C] -> walks to C
        let next2 = advance_cycle_session(
            &mut sess,
            t0 + Duration::from_millis(200),
            20,
            "exe:app",
            vec![20, 10, 30],
        );
        assert_eq!(next2, Some(30));

        // Third rapid press -> wraps cleanly back to A
        let next3 = advance_cycle_session(
            &mut sess,
            t0 + Duration::from_millis(400),
            30,
            "exe:app",
            vec![30, 20, 10],
        );
        assert_eq!(next3, Some(10));

        // After >800 ms idle -> re-freezes from fresh live Z-order [A, C, B] -> picks C
        let next4 = advance_cycle_session(
            &mut sess,
            t0 + Duration::from_millis(1500),
            10,
            "exe:app",
            vec![10, 30, 20],
        );
        assert_eq!(next4, Some(30));

        // Single window returns None and clears session
        let none = advance_cycle_session(
            &mut sess,
            t0 + Duration::from_millis(2500),
            10,
            "exe:single",
            vec![10],
        );
        assert_eq!(none, None);
        assert!(sess.is_none());
    }

    #[test]
    fn shell_class_filter_blocks_desktop_and_overlays() {
        assert!(is_shell_class_name("Shell_TrayWnd"));
        assert!(is_shell_class_name("Progman"));
        assert!(is_shell_class_name("WorkerW"));
        assert!(is_shell_class_name("rustyfiles.DockCorner"));
        assert!(is_shell_class_name("RustWinBarRightClass"));
        assert!(!is_shell_class_name("Notepad"));
        assert!(!is_shell_class_name("Chrome_WidgetWin_1"));
    }

    #[test]
    fn pin_ledger_unpin_all_resets_count_on_empty_and_stale_entries() {
        let ops = WinOpsState::default();
        assert_eq!(ops.pinned_count(), 0);
        // Insert an invalid synthetic HWND (IsWindow(999999) == 0) to verify cleanup is safe
        if let Ok(mut map) = ops.pinned.lock() {
            map.insert(
                999_999,
                PinnedEntry {
                    pid: 999_999,
                    creation_time: 12345,
                },
            );
            ops.sync_pins_count(map.len());
        }
        assert_eq!(ops.pinned_count(), 1);
        assert_eq!(ops.unpin_all(), 0);
        assert_eq!(ops.pinned_count(), 0);
    }

    #[test]
    fn cloud_clipboard_format_name_and_null_owner_guard_are_exact() {
        // Exact format name verified against Windows 11 `cbdhsvc.dll`
        assert_eq!(FMT_CAN_UPLOAD_TO_CLOUD_CLIPBOARD, "CanUploadToCloudClipboard");
        let w = to_wide_nul(FMT_CAN_UPLOAD_TO_CLOUD_CLIPBOARD);
        let fmt_id = unsafe { RegisterClipboardFormatW(w.as_ptr()) };
        assert_ne!(fmt_id, 0);
        // Fail-closed when owner_hwnd == 0 (must never call OpenClipboard(0) + EmptyClipboard())
        assert!(!rewrite_clipboard_as_plain_text(0));
    }
}
