//! `rustwin-bar` — Zero-VRAM Native Win32 Unified Bottom Taskbar Wings for RustWin OS.
//!
//! Integrates directly into the bottom taskbar band flanking `rustyfiles`'s centered App Dock
//! so the TOP of the monitor stays 100% free (`WorkingArea.top == 0`, zero overlap over browser tabs,
//! zero duplicate clock):
//! - **Left Wing (`RustWinBarLeftClass`)**: Ishenbe emblem, 6 Virtual Desktop pills (`1..6`), `ОКНА`, `AI`
//! - **Right Wing (`RustWinBarRightClass`)**: Live `RTX °C · VRAM`, `ТИХО/УВЕД` (DND), `ПУЛЬТ` (pops Quick Settings UPWARDS!)
//! - Dynamically adapts to live dock island bounds and yields cleanly via `SW_HIDE` beneath fullscreen apps.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod border;
mod comfort;
mod dock_slots;
mod hw_worker;
mod osd;
mod quick_settings;
mod taskbar_menu;
mod telemetry;
mod theme;

use std::cell::RefCell;
use std::ffi::{OsStr, c_void};
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use dock_slots::{BottomDockLayout, SlotRect, discover_bottom_dock_layout};
use telemetry::{
    AudioInfo, BarTelemetry, LookMode, data_dir, refresh_look_from_disk, refresh_telemetry,
    spawn_ai_probe_thread,
};
use theme::{FontFaces, LoadedFonts, ThemePalette, UiTheme, register_private_fonts, resolve_fonts};

const CS_HREDRAW: u32 = 0x0002;
const CS_VREDRAW: u32 = 0x0001;
const WS_POPUP: u32 = 0x8000_0000;
const WS_EX_TOPMOST: u32 = 0x0000_0008;
const WS_EX_TOOLWINDOW: u32 = 0x0000_0080;
const WS_EX_NOACTIVATE: u32 = 0x0800_0000;
const SW_HIDE: i32 = 0;
const SW_SHOWNOACTIVATE: i32 = 4;
const MONITOR_DEFAULTTOPRIMARY: u32 = 1;
const MONITOR_DEFAULTTONEAREST: u32 = 2;
const DWMWA_EXTENDED_FRAME_BOUNDS: u32 = 9;
const IDC_ARROW: usize = 32512;
const IDC_HAND: usize = 32649;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

const HWND_TOPMOST: isize = -1;
const SWP_NOACTIVATE: u32 = 0x0010;
const DWMWA_USE_IMMERSIVE_DARK_MODE_BEFORE_20H1: u32 = 19;
const DWMWA_USE_IMMERSIVE_DARK_MODE: u32 = 20;
const DWMWA_WINDOW_CORNER_PREFERENCE: u32 = 33;
const DWMWA_BORDER_COLOR: u32 = 34;
const DWMWCP_DONOTROUND: u32 = 1;
const DWMWCP_ROUND: u32 = 2;
const DWMWA_COLOR_NONE: u32 = 0xFFFF_FFFE;
const GWL_STYLE: i32 = -16;
const GWL_EXSTYLE: i32 = -20;
const WS_MAXIMIZE: u32 = 0x0100_0000;
const WS_CAPTION: u32 = 0x00C0_0000;
const WS_THICKFRAME: u32 = 0x0004_0000;
const DOCK_SOLID_DARK_BG: u32 = 0x0018_1312; // COLORREF RGB(18,19,24) fallback matching rustyfiles solid dark band

const WM_DESTROY: u32 = 0x0002;
const WM_PAINT: u32 = 0x000F;
const WM_CLOSE: u32 = 0x0010;
const WM_QUERYENDSESSION: u32 = 0x0011;
const WM_ERASEBKGND: u32 = 0x0014;
const WM_ENDSESSION: u32 = 0x0016;
const WM_SETTINGCHANGE: u32 = 0x001A;
const WM_DISPLAYCHANGE: u32 = 0x007E;
const WM_TIMER: u32 = 0x0113;
const WM_MOUSEMOVE: u32 = 0x0200;
const WM_LBUTTONDOWN: u32 = 0x0201;
const WM_RBUTTONDOWN: u32 = 0x0204;
const WM_MOUSEWHEEL: u32 = 0x020A;
const WM_MOUSELEAVE: u32 = 0x02A3;
const WM_DWMCOLORIZATIONCOLORCHANGED: u32 = 0x0320;
pub(crate) const WM_TOGGLE_QS: u32 = 0x8004; // WM_APP + 4
const WM_RELOAD_LOOK: u32 = 0x8005; // WM_APP + 5 (instant Dual-Look / Panic Rescue sync)
const WM_APP_OSD_READY: u32 = 0x8006; // WM_APP + 6 (push-driven OSD wake from Local\RustWinOsdEvent)
const WM_APP_DESK_SWITCHED: u32 = 0x8007; // WM_APP + 7 (async virtual desktop switch result)
const WAIT_OBJECT_0: u32 = 0;
const MAX_DESK_SWITCH_WORKERS: usize = 4;

static DESK_SWITCH_WORKERS: AtomicUsize = AtomicUsize::new(0);

const TIMER_REFRESH_ID: usize = 1;
const TIMER_OSD_ID: usize = 2;
const GWLP_USERDATA: i32 = -21;
const SM_CXSCREEN: i32 = 0;
const SM_CYSCREEN: i32 = 1;
const SPI_SETWORKAREA: u32 = 0x002F;
const SPIF_SENDCHANGE: u32 = 0x0002;
const TME_LEAVE: u32 = 0x0000_0002;

const TRANSPARENT: i32 = 1;
const DT_CENTER: u32 = 0x0001;
const DT_VCENTER: u32 = 0x0004;
const DT_SINGLELINE: u32 = 0x0020;
const DT_END_ELLIPSIS: u32 = 0x0000_8000;
const DT_NOPREFIX: u32 = 0x0000_0800;
const SRCCOPY: u32 = 0x00CC_0020;
const CLEARTYPE_QUALITY: u32 = 5;
const FW_SEMIBOLD: i32 = 600;
const FW_BOLD: i32 = 700;
const PS_SOLID: i32 = 0;
const IMAGE_ICON: u32 = 1;
const LR_LOADFROMFILE: u32 = 0x0010;
const DI_NORMAL: u32 = 0x0003;
const ERROR_ALREADY_EXISTS: u32 = 183;
const INVALID_HANDLE_VALUE: isize = -1;

// Dedicated bottom-right class (severed from legacy `RustWinTopBarClass` so rustyfiles's
// `rustwin_top_bar_inset` can NEVER accidentally reserve top screen space).
const WINDOW_CLASS_RIGHT: &str = "RustWinBarRightClass";
const WINDOW_CLASS_LEFT: &str = "RustWinBarLeftClass";
const WINDOW_CLASS_LEGACY_TOP: &str = "RustWinTopBarClass";

#[repr(C)]
struct SystemTimeWin {
    year: u16,
    month: u16,
    day_of_week: u16,
    day: u16,
    hour: u16,
    minute: u16,
    second: u16,
    milliseconds: u16,
}

#[cfg(test)]
const fn rgb(r: u8, g: u8, b: u8) -> u32 {
    (r as u32) | ((g as u32) << 8) | ((b as u32) << 16)
}

#[repr(C)]
struct Point {
    x: i32,
    y: i32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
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
struct TrackMouseEvent {
    cb_size: u32,
    dw_flags: u32,
    hwnd_track: isize,
    dw_hover_time: u32,
}

#[repr(C)]
struct WndClassExW {
    cb_size: u32,
    style: u32,
    lpfn_wnd_proc: unsafe extern "system" fn(isize, u32, usize, isize) -> isize,
    cb_cls_extra: i32,
    cb_wnd_extra: i32,
    h_instance: isize,
    h_icon: isize,
    h_cursor: isize,
    hbr_background: isize,
    lpsz_menu_name: *const u16,
    lpsz_class_name: *const u16,
    h_icon_sm: isize,
}

#[repr(C)]
struct Msg {
    hwnd: isize,
    message: u32,
    wparam: usize,
    lparam: isize,
    time: u32,
    pt: Point,
}

#[repr(C)]
struct PaintStruct {
    hdc: isize,
    f_erase: i32,
    rc_paint: Rect,
    f_restore: i32,
    f_inc_update: i32,
    rgb_reserved: [u8; 32],
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetModuleHandleW(lpModuleName: *const u16) -> isize;
    fn CreateMutexW(lpAttr: *const c_void, bInitialOwner: i32, lpName: *const u16) -> isize;
    fn ReleaseMutex(hMutex: isize) -> i32;
    fn CreateEventW(
        lpEventAttributes: *const c_void,
        bManualReset: i32,
        bInitialState: i32,
        lpName: *const u16,
    ) -> isize;
    fn SetEvent(hEvent: isize) -> i32;
    fn WaitForSingleObject(hHandle: isize, dwMilliseconds: u32) -> u32;
    fn CloseHandle(hObject: isize) -> i32;
    fn GetLastError() -> u32;
    fn GetLocalTime(lpSystemTime: *mut SystemTimeWin);
}

#[link(name = "user32")]
unsafe extern "system" {
    fn SetProcessDpiAwarenessContext(value: isize) -> i32;
    fn GetDpiForWindow(hwnd: isize) -> u32;
    fn GetSystemMetrics(nIndex: i32) -> i32;
    fn RegisterClassExW(lpwcx: *const WndClassExW) -> u16;
    fn FindWindowW(lpClassName: *const u16, lpWindowName: *const u16) -> isize;
    fn CreateWindowExW(
        dwExStyle: u32,
        lpClassName: *const u16,
        lpWindowName: *const u16,
        dwStyle: u32,
        x: i32,
        y: i32,
        nWidth: i32,
        nHeight: i32,
        hWndParent: isize,
        hMenu: isize,
        hInstance: isize,
        lpParam: *const c_void,
    ) -> isize;
    fn DefWindowProcW(hWnd: isize, msg: u32, wParam: usize, lParam: isize) -> isize;
    fn ShowWindow(hWnd: isize, nCmdShow: i32) -> i32;
    fn UpdateWindow(hWnd: isize) -> i32;
    fn DestroyWindow(hWnd: isize) -> i32;
    fn PostQuitMessage(nExitCode: i32);
    fn PostMessageW(hWnd: isize, msg: u32, wParam: usize, lParam: isize) -> i32;
    fn GetMessageW(lpMsg: *mut Msg, hWnd: isize, wMsgFilterMin: u32, wMsgFilterMax: u32) -> i32;
    fn TranslateMessage(lpMsg: *const Msg) -> i32;
    fn DispatchMessageW(lpMsg: *const Msg) -> isize;
    fn InvalidateRect(hWnd: isize, lpRect: *const Rect, bErase: i32) -> i32;
    fn BeginPaint(hWnd: isize, lpPaint: *mut PaintStruct) -> isize;
    fn EndPaint(hWnd: isize, lpPaint: *const PaintStruct) -> i32;
    fn LoadCursorW(hInstance: isize, lpCursorName: *const u16) -> isize;
    fn SetCursor(hCursor: isize) -> isize;
    fn SetWindowLongPtrW(hWnd: isize, nIndex: i32, dwNewLong: isize) -> isize;
    fn GetWindowLongPtrW(hWnd: isize, nIndex: i32) -> isize;
    fn SetWindowPos(
        hWnd: isize,
        hWndInsertAfter: isize,
        x: i32,
        y: i32,
        cx: i32,
        cy: i32,
        uFlags: u32,
    ) -> i32;
    fn SetTimer(hWnd: isize, nIDEvent: usize, uElapse: u32, lpTimerFunc: *const c_void) -> usize;
    fn KillTimer(hWnd: isize, uIDEvent: usize) -> i32;
    fn FillRect(hDC: isize, lprc: *const Rect, hbr: isize) -> i32;
    fn FrameRect(hDC: isize, lprc: *const Rect, hbr: isize) -> i32;
    fn DrawTextW(hdc: isize, lpchText: *const u16, cchText: i32, lprc: *mut Rect, format: u32) -> i32;
    fn TrackMouseEvent(lpEventTrack: *mut TrackMouseEvent) -> i32;
    fn SystemParametersInfoW(uiAction: u32, uiParam: u32, pvParam: *mut c_void, fWinIni: u32) -> i32;
    fn GetForegroundWindow() -> isize;
    fn EnumWindows(
        lpEnumFunc: unsafe extern "system" fn(isize, isize) -> i32,
        lParam: isize,
    ) -> i32;
    fn GetWindowRect(hWnd: isize, lpRect: *mut Rect) -> i32;
    fn GetClassNameW(hWnd: isize, lpClassName: *mut u16, nMaxCount: i32) -> i32;
    fn EnumDisplayMonitors(
        hdc: isize,
        lprcClip: *const c_void,
        lpfnEnum: unsafe extern "system" fn(isize, isize, *const c_void, isize) -> i32,
        dwData: isize,
    ) -> i32;
    fn MonitorFromWindow(hwnd: isize, dwFlags: u32) -> isize;
    fn GetMonitorInfoW(hMonitor: isize, lpmi: *mut MonitorInfo) -> i32;
    fn IsWindowVisible(hWnd: isize) -> i32;
    fn LoadImageW(
        hInst: isize,
        name: *const u16,
        imgType: u32,
        cx: i32,
        cy: i32,
        fuLoad: u32,
    ) -> isize;
    fn DrawIconEx(
        hdc: isize,
        xLeft: i32,
        yTop: i32,
        hIcon: isize,
        cxWidth: i32,
        cyWidth: i32,
        istepIfAniCur: u32,
        hbrFlickerFreeDraw: isize,
        diFlags: u32,
    ) -> i32;
    fn DestroyIcon(hIcon: isize) -> i32;
}

#[link(name = "gdi32")]
unsafe extern "system" {
    fn CreateCompatibleDC(hdc: isize) -> isize;
    fn DeleteDC(hdc: isize) -> i32;
    fn CreateCompatibleBitmap(hdc: isize, cx: i32, cy: i32) -> isize;
    fn SelectObject(hdc: isize, h: isize) -> isize;
    fn DeleteObject(ho: isize) -> i32;
    fn BitBlt(
        hdc: isize,
        x: i32,
        y: i32,
        cx: i32,
        cy: i32,
        hdcSrc: isize,
        x1: i32,
        y1: i32,
        rop: u32,
    ) -> i32;
    fn CreateSolidBrush(color: u32) -> isize;
    fn CreatePen(iStyle: i32, cWidth: i32, color: u32) -> isize;
    fn RoundRect(hdc: isize, left: i32, top: i32, right: i32, bottom: i32, w: i32, h: i32) -> i32;
    fn Ellipse(hdc: isize, left: i32, top: i32, right: i32, bottom: i32) -> i32;
    fn MoveToEx(hdc: isize, x: i32, y: i32, lppt: *mut c_void) -> i32;
    fn LineTo(hdc: isize, x: i32, y: i32) -> i32;
    fn SetBkMode(hdc: isize, mode: i32) -> i32;
    fn SetTextColor(hdc: isize, color: u32) -> u32;
    fn CreateFontW(
        cHeight: i32,
        cWidth: i32,
        cEscapement: i32,
        cOrientation: i32,
        cWeight: i32,
        bItalic: u32,
        bUnderline: u32,
        bStrikeOut: u32,
        iCharSet: u32,
        iOutPrecision: u32,
        iClipPrecision: u32,
        iQuality: u32,
        iPitchAndFamily: u32,
        pszFaceName: *const u16,
    ) -> isize;
}

#[link(name = "dwmapi")]
unsafe extern "system" {
    fn DwmSetWindowAttribute(
        hwnd: isize,
        dwAttribute: u32,
        pvAttribute: *const c_void,
        cbAttribute: u32,
    ) -> i32;
    fn DwmGetWindowAttribute(
        hwnd: isize,
        dwAttribute: u32,
        pvAttribute: *mut c_void,
        cbAttribute: u32,
    ) -> i32;
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

struct SingleInstanceMutex(isize);
impl Drop for SingleInstanceMutex {
    fn drop(&mut self) {
        if self.0 != 0 && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                let _ = ReleaseMutex(self.0);
                let _ = CloseHandle(self.0);
            }
        }
    }
}

fn acquire_mutex() -> Option<SingleInstanceMutex> {
    let w = to_wide_nul("Local\\RustWinTopBarMutex");
    unsafe {
        let h = CreateMutexW(null(), 1, w.as_ptr());
        if h == 0 || h == INVALID_HANDLE_VALUE {
            return None;
        }
        if GetLastError() == ERROR_ALREADY_EXISTS {
            let _ = CloseHandle(h);
            return None;
        }
        Some(SingleInstanceMutex(h))
    }
}

fn sibling_exe(name: &str) -> PathBuf {
    rustwin_vram::paths::sibling_exe(name)
}

pub(crate) fn spawn_tool(exe_name: &str, args: &[&str], hidden: bool) {
    let exe = sibling_exe(exe_name);
    if !exe.is_file() {
        return;
    }
    let mut cmd = Command::new(exe);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if hidden {
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let _ = cmd.spawn();
}

fn read_active_vdesk() -> u8 {
    rustwin_vram::vdesk::read_active_desktop()
}

fn should_skip_top_workarea_cleanup(tray_owner_exe: Option<&str>) -> bool {
    tray_owner_exe.is_some_and(|exe| exe.eq_ignore_ascii_case("rustyfiles.exe"))
}

fn is_stage_b_rustyfiles_shell_active() -> bool {
    let owner = rustwin_vram::tray_host::probe_shell_tray_owner();
    should_skip_top_workarea_cleanup(owner.as_ref().map(|o| o.exe.as_str()))
}

/// Returns `true` when `tray` is a visible Explorer taskbar docked along the TOP edge of `mon`.
/// Protects Windows 10 users with a top-docked `Shell_TrayWnd` or `Shell_SecondaryTrayWnd` so
/// `release_legacy_top_workarea()` NEVER clobbers Explorer's top workarea reservation.
fn is_top_docked_tray_on_monitor(tray: Rect, mon: Rect) -> bool {
    let mon_h = mon.bottom - mon.top;
    if mon_h <= 0 || tray.right <= tray.left || tray.bottom <= tray.top {
        return false;
    }
    let horiz_overlap = tray.left < mon.right && tray.right > mon.left;
    horiz_overlap
        && tray.top <= mon.top + 4
        && tray.bottom > mon.top
        && tray.bottom < mon.top + mon_h / 3
}

fn collect_visible_shell_tray_rects() -> Vec<Rect> {
    unsafe extern "system" fn enum_cb(hwnd: isize, lparam: isize) -> i32 {
        unsafe {
            if IsWindowVisible(hwnd) == 0 {
                return 1;
            }
            let mut cls = [0u16; 64];
            let len = GetClassNameW(hwnd, cls.as_mut_ptr(), cls.len() as i32);
            if len > 0 {
                let name = String::from_utf16_lossy(&cls[..(len as usize).min(cls.len())]);
                if name == "Shell_TrayWnd" || name == "Shell_SecondaryTrayWnd" {
                    let mut rc: Rect = zeroed();
                    if GetWindowRect(hwnd, &mut rc) != 0 {
                        let out = &mut *(lparam as *mut Vec<Rect>);
                        out.push(rc);
                    }
                }
            }
        }
        1
    }
    let mut rects = Vec::with_capacity(4);
    unsafe {
        let _ = EnumWindows(enum_cb, (&raw mut rects) as isize);
    }
    rects
}

/// Ensures NO stale legacy top-bar workarea strip remains reserved on ANY monitor, while strictly
/// preserving Windows 10 top-docked Explorer taskbars (`Shell_TrayWnd` / `Shell_SecondaryTrayWnd`).
fn release_legacy_top_workarea() {
    if is_stage_b_rustyfiles_shell_active() {
        return;
    }
    let tray_rects = collect_visible_shell_tray_rects();
    unsafe extern "system" fn mon_cb(
        hmon: isize,
        _hdc: isize,
        _rc: *const c_void,
        lparam: isize,
    ) -> i32 {
        unsafe {
            let trays = &*(lparam as *const Vec<Rect>);
            let mut mi: MonitorInfo = zeroed();
            mi.cb_size = size_of::<MonitorInfo>() as u32;
            if GetMonitorInfoW(hmon, &mut mi) != 0
                && mi.rc_work.top > mi.rc_monitor.top
                && !trays
                    .iter()
                    .any(|&t| is_top_docked_tray_on_monitor(t, mi.rc_monitor))
            {
                let mut next = mi.rc_work;
                next.top = mi.rc_monitor.top;
                let _ = SystemParametersInfoW(
                    SPI_SETWORKAREA,
                    0,
                    (&raw mut next).cast(),
                    SPIF_SENDCHANGE,
                );
            }
        }
        1
    }

    unsafe {
        let _ = EnumDisplayMonitors(0, null(), mon_cb, (&raw const tray_rects) as isize);
    }
    // Single-owner workarea enforcement lives inside `rustwind` with a persistent per-HWND cap.
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PillId {
    Brand,
    Desk(u8),
    TaskMgr,
    SnipOcr,
    Doctor,
    Windows,
    #[cfg(feature = "ai-ecosystem")]
    AiHub,
    Net,
    Vram,
    Mic,
    Dnd,
    QuickSettings,
}

type OsdInbox = Arc<Mutex<Vec<(String, String, u32, String)>>>;

/// Lightweight push-driven OSD watcher thread waiting on Win32 auto-reset event
/// `"Local\\RustWinOsdEvent"` (matching `rustwind`'s push signal) so `rustwin-bar` does
/// ZERO idle `osd.drain` pipe polls on the UI thread!
struct OsdPushWatcher {
    event_handle: isize,
    stop: Arc<AtomicBool>,
    inbox: OsdInbox,
    handle: Option<JoinHandle<()>>,
}

impl OsdPushWatcher {
    fn spawn(target_hwnd: isize) -> Self {
        let name_w = to_wide_nul("Local\\RustWinOsdEvent");
        let sd = rustwin_vram::ipc::build_cross_il_user_mutex_sd();
        let sa = sd.as_ref().map(|d| d.as_security_attributes());
        let sa_ptr = sa
            .as_ref()
            .map_or(null::<c_void>(), |s| (s as *const rustwin_vram::ipc::SecurityAttributes).cast());
        let ev = unsafe { CreateEventW(sa_ptr, 0, 0, name_w.as_ptr()) };
        let stop = Arc::new(AtomicBool::new(false));
        let inbox: OsdInbox = Arc::new(Mutex::new(Vec::with_capacity(8)));

        let bg_stop = Arc::clone(&stop);
        let bg_inbox = Arc::clone(&inbox);
        let handle = thread::Builder::new()
            .name("rustwin-bar-osd-watch".into())
            .spawn(move || {
                let deliver = |batch: Vec<(String, String, u32, String)>| {
                    if batch.is_empty() || bg_stop.load(Ordering::Acquire) {
                        return;
                    }
                    if let Ok(mut q) = bg_inbox.lock() {
                        q.extend(batch);
                    }
                    unsafe {
                        let _ = PostMessageW(target_hwnd, WM_APP_OSD_READY, 0, 0);
                    }
                };

                // One-time startup drain for any events queued right before bar started
                let mut init_batch: Vec<(String, String, u32, String)> =
                    rustwin_vram::ipc::drain_osd_via_ipc()
                        .unwrap_or_default()
                        .into_iter()
                        .map(|e| (e.title, e.value, e.pct, e.tone))
                        .collect();
                if let Some(legacy) = osd::take_external_osd_trigger() {
                    init_batch.push(legacy);
                }
                deliver(init_batch);

                while !bg_stop.load(Ordering::Acquire) {
                    let signaled = if ev != 0 && ev != INVALID_HANDLE_VALUE {
                        unsafe { WaitForSingleObject(ev, 2500) == WAIT_OBJECT_0 }
                    } else {
                        thread::sleep(Duration::from_millis(2500));
                        false
                    };
                    if bg_stop.load(Ordering::Acquire) {
                        break;
                    }
                    let mut batch = Vec::new();
                    if signaled {
                        // Event pushed by rustwind / palette timer -> drain IPC off the UI thread!
                        if let Some(evts) = rustwin_vram::ipc::drain_osd_via_ipc() {
                            batch.extend(
                                evts.into_iter()
                                    .map(|e| (e.title, e.value, e.pct, e.tone)),
                            );
                        }
                    }
                    // Also check legacy file trigger off the UI thread on every wake (0 pipe calls on timeout!)
                    if let Some(legacy) = osd::take_external_osd_trigger() {
                        batch.push(legacy);
                    }
                    deliver(batch);
                }
            })
            .ok();

        Self {
            event_handle: ev,
            stop,
            inbox,
            handle,
        }
    }

    fn take_pending(&self) -> Vec<(String, String, u32, String)> {
        self.inbox
            .lock()
            .map(|mut q| std::mem::take(&mut *q))
            .unwrap_or_default()
    }

    fn shutdown(&mut self) {
        self.stop.store(true, Ordering::Release);
        if self.event_handle != 0 && self.event_handle != INVALID_HANDLE_VALUE {
            unsafe {
                let _ = SetEvent(self.event_handle);
            }
        }
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        if self.event_handle != 0 && self.event_handle != INVALID_HANDLE_VALUE {
            unsafe {
                let _ = CloseHandle(self.event_handle);
            }
            self.event_handle = 0;
        }
    }
}

impl Drop for OsdPushWatcher {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn fnv1a_u64(hash: &mut u64, bytes: &[u8]) {
    for &b in bytes {
        *hash ^= u64::from(b);
        *hash = hash.wrapping_mul(0x0000_0100_0000_01B3);
    }
}

fn pill_id_tag(id: PillId) -> u16 {
    match id {
        PillId::Brand => 1,
        PillId::Desk(d) => 100 + u16::from(d),
        PillId::TaskMgr => 9,
        PillId::SnipOcr => 10,
        PillId::Doctor => 11,
        PillId::Windows => 2,
        #[cfg(feature = "ai-ecosystem")]
        PillId::AiHub => 3,
        PillId::Net => 4,
        PillId::Vram => 5,
        PillId::Dnd => 6,
        PillId::QuickSettings => 7,
        PillId::Mic => 8,
    }
}

/// Deterministic display fingerprint of a Bar wing's geometry, style, hover, and pill labels/colors.
/// Allows `TIMER_REFRESH_ID` to skip `InvalidateRect` whenever nothing visible changed.
#[allow(clippy::too_many_arguments)]
fn compute_wing_fingerprint(
    rect: Option<SlotRect>,
    dock_attached: bool,
    dock_bg_col: u32,
    ui_theme: UiTheme,
    ui_font: &str,
    dpi: i32,
    hover: Option<PillId>,
    pills: &[PillSlot],
) -> u64 {
    let mut h = 0xCBF2_9CE4_8422_2325u64;
    if let Some(r) = rect {
        fnv1a_u64(&mut h, &[1]);
        fnv1a_u64(&mut h, &r.left.to_le_bytes());
        fnv1a_u64(&mut h, &r.top.to_le_bytes());
        fnv1a_u64(&mut h, &r.right.to_le_bytes());
        fnv1a_u64(&mut h, &r.bottom.to_le_bytes());
    } else {
        fnv1a_u64(&mut h, &[0]);
    }
    fnv1a_u64(&mut h, &[u8::from(dock_attached)]);
    fnv1a_u64(&mut h, &dock_bg_col.to_le_bytes());
    let pal = ui_theme.palette();
    fnv1a_u64(&mut h, &pal.bg.to_le_bytes());
    fnv1a_u64(&mut h, &pal.accent.to_le_bytes());
    fnv1a_u64(&mut h, ui_theme.label().as_bytes());
    fnv1a_u64(&mut h, ui_font.as_bytes());
    fnv1a_u64(&mut h, &dpi.to_le_bytes());
    fnv1a_u64(&mut h, &hover.map_or(0u16, pill_id_tag).to_le_bytes());
    fnv1a_u64(&mut h, &(pills.len() as u32).to_le_bytes());
    for p in pills {
        fnv1a_u64(&mut h, &pill_id_tag(p.id).to_le_bytes());
        fnv1a_u64(&mut h, &p.rc.left.to_le_bytes());
        fnv1a_u64(&mut h, &p.rc.top.to_le_bytes());
        fnv1a_u64(&mut h, &p.rc.right.to_le_bytes());
        fnv1a_u64(&mut h, &p.rc.bottom.to_le_bytes());
        fnv1a_u64(&mut h, &p.color.to_le_bytes());
        fnv1a_u64(&mut h, &[u8::from(p.mono), u8::from(p.active)]);
        fnv1a_u64(&mut h, p.text.as_bytes());
        fnv1a_u64(&mut h, &[0xFF]);
    }
    h
}

#[derive(Debug, Clone)]
struct PillSlot {
    id: PillId,
    rc: Rect,
    text: String,
    color: u32,
    mono: bool,
    active: bool,
}

struct WingBuffer {
    hdc: isize,
    bmp: isize,
    old_bmp: isize,
    w: i32,
    h: i32,
}

impl WingBuffer {
    const fn empty() -> Self {
        Self { hdc: 0, bmp: 0, old_bmp: 0, w: 0, h: 0 }
    }

    unsafe fn ensure(&mut self, screen_hdc: isize, w: i32, h: i32) -> isize {
        unsafe {
            if self.hdc == 0 || self.bmp == 0 || self.w != w || self.h != h {
                self.destroy();
                let mem_dc = CreateCompatibleDC(screen_hdc);
                let bmp = CreateCompatibleBitmap(screen_hdc, w, h);
                if mem_dc != 0 && bmp != 0 {
                    let old_bmp = SelectObject(mem_dc, bmp);
                    SetBkMode(mem_dc, TRANSPARENT);
                    self.hdc = mem_dc;
                    self.bmp = bmp;
                    self.old_bmp = old_bmp;
                    self.w = w;
                    self.h = h;
                } else {
                    if bmp != 0 { let _ = DeleteObject(bmp); }
                    if mem_dc != 0 { let _ = DeleteDC(mem_dc); }
                }
            }
            self.hdc
        }
    }

    fn destroy(&mut self) {
        unsafe {
            if self.hdc != 0 {
                if self.old_bmp != 0 {
                    let _ = SelectObject(self.hdc, self.old_bmp);
                }
                if self.bmp != 0 {
                    let _ = DeleteObject(self.bmp);
                }
                let _ = DeleteDC(self.hdc);
            }
            self.hdc = 0;
            self.bmp = 0;
            self.old_bmp = 0;
            self.w = 0;
            self.h = 0;
        }
    }
}

impl Drop for WingBuffer {
    fn drop(&mut self) {
        self.destroy();
    }
}

struct BarState {
    hwnd_right: isize,
    hwnd_left: isize,
    tel: BarTelemetry,
    ai_live: Arc<AtomicU8>,
    hw: Arc<hw_worker::HwWorker>,
    osd_watcher: Option<OsdPushWatcher>,
    osd: Option<osd::FloatingOsd>,
    border: Option<border::ActiveWindowBorder>,
    qs: Option<quick_settings::QuickSettingsFlyout>,
    loaded_fonts: LoadedFonts,
    ui_theme: UiTheme,
    ui_font: String,
    cached_comfort: comfort::ComfortConfig,
    comfort_stamp: Option<(std::time::SystemTime, u64)>,
    pal: ThemePalette,
    faces: FontFaces,
    last_audio: AudioInfo,
    mic_muted: Option<bool>,
    net_down_kbps: f64,
    net_up_kbps: f64,
    last_auto_window: Option<bool>,
    gpu_hot_since: Option<Instant>,
    last_gpu_alert: Option<Instant>,
    active_desk: u8,
    dpi: i32,
    layout: Option<BottomDockLayout>,
    dock_attached: bool,
    dock_bg_col: u32,
    left_rect: Option<SlotRect>,
    right_rect: Option<SlotRect>,
    fullscreen_yielded: bool,
    hover_left: Option<PillId>,
    hover_right: Option<PillId>,
    tracking_left: bool,
    tracking_right: bool,
    left_pills: Vec<PillSlot>,
    right_pills: Vec<PillSlot>,
    last_left_fp: u64,
    last_right_fp: u64,
    left_buf: WingBuffer,
    right_buf: WingBuffer,
    font_ui: isize,
    font_mono: isize,
    font_brand: isize,
    brand_icon: isize,
    win_stock_icon: rustwin_vram::win_visual::OwnedStockIcon,
    osd_tick: u32,
}

impl BarState {
    fn scale(&self, px: i32) -> i32 {
        (px * self.dpi + 48) / 96
    }

    fn rebuild_fonts(&mut self, dpi: i32) {
        self.destroy_fonts();
        self.dpi = dpi.max(96);
        let mk = |px: i32, weight: i32, face: &str| unsafe {
            let h = -((px * self.dpi + 48) / 96);
            let wf = to_wide_nul(face);
            CreateFontW(
                h, 0, 0, 0, weight, 0, 0, 0, 1, 0, 0, CLEARTYPE_QUALITY, 0, wf.as_ptr(),
            )
        };
        self.font_ui = mk(12, FW_SEMIBOLD, self.faces.ui);
        self.font_mono = mk(11, FW_SEMIBOLD, self.faces.mono);
        self.font_brand = mk(11, FW_BOLD, self.faces.display);
    }

    fn destroy_fonts(&mut self) {
        unsafe {
            for f in [&mut self.font_ui, &mut self.font_mono, &mut self.font_brand] {
                if *f != 0 {
                    let _ = DeleteObject(*f);
                    *f = 0;
                }
            }
        }
    }

    fn sync_border_policy(&mut self) {
        let show_border = !self.tel.mode.eq_ignore_ascii_case("stock")
            && self.tel.active_border_enabled
            && !self.fullscreen_yielded;
        let mode_s = self.tel.mode.clone();
        let theme = self.ui_theme;
        let accent = self.pal.accent;
        if let Some(ref mut brd) = self.border {
            brd.update_policy(show_border, &mode_s, theme, accent);
        }
    }

    fn apply_visual_state(&mut self) {
        self.pal = self.ui_theme.palette();
        let next_faces = resolve_fonts(self.ui_theme, &self.ui_font, self.loaded_fonts);
        if next_faces != self.faces {
            self.faces = next_faces;
            let dpi = self.dpi;
            self.rebuild_fonts(dpi);
        }
        if let Some(ref mut osd) = self.osd {
            osd.update_style(self.ui_theme, self.faces);
        }
        if let Some(ref mut qs) = self.qs {
            qs.update_style(self.ui_theme, self.faces);
        }
        self.sync_border_policy();
        let docked = self.dock_attached;
        let dark = self.ui_theme.is_dark();
        apply_wing_dwm(self.hwnd_right, self.pal.border, docked, dark);
        apply_wing_dwm(self.hwnd_left, self.pal.border, docked, dark);
    }

    fn apply_theme_and_font(&mut self, theme: UiTheme, font_pack: String) {
        if self.ui_theme == theme && self.ui_font == font_pack {
            return;
        }
        self.ui_theme = theme;
        self.ui_font = font_pack;
        self.apply_visual_state();
    }

    fn build_left_layout(&mut self, width: i32, height: i32) {
        self.left_pills = build_left_pills_pure(
            width,
            height,
            self.dpi,
            self.pal,
            self.active_desk,
            self.cached_comfort.bar_virtual_desktops,
            self.cached_comfort.night_enabled,
            self.right_rect.is_some(),
            self.tel.vram_pct,
            self.tel.gpu_temp_c,
            #[cfg(feature = "ai-ecosystem")]
            self.tel.ai_online,
            rustwin_vram::paths::is_ui_russian(),
        );
    }

    fn refresh_comfort_cache(&mut self) -> bool {
        let stamp = comfort_file_stamp();
        if stamp != self.comfort_stamp || self.comfort_stamp.is_none() {
            self.comfort_stamp = stamp;
            self.cached_comfort = comfort::load_comfort_config();
            return true;
        }
        false
    }

    fn build_right_layout(&mut self, width: i32, height: i32) {
        self.right_pills.clear();
        if width <= 0 || height <= 0 {
            return;
        }
        let p = self.pal;
        let pad = self.scale(6);
        let gap = self.scale(4);
        let pill_h = self.scale(34).min((height - self.scale(6)).max(18));
        let top = (height - pill_h) / 2;
        let bot = top + pill_h;
        let mut rx = width - pad;

        // Built right-to-left: ПУЛЬТ (stable honest label!) -> ТИХО/УВЕД -> RTX VRAM
        // Uses mtime-cached comfort config (0 repeated disk parses!).
        let night_on = self.cached_comfort.night_enabled;
        let ru = rustwin_vram::paths::is_ui_russian();
        let qs_w = if night_on { self.scale(74) } else { self.scale(58) };
        let x0 = (rx - qs_w).max(pad);
        self.right_pills.push(PillSlot {
            id: PillId::QuickSettings,
            rc: Rect { left: x0, top, right: rx, bottom: bot },
            text: match (ru, night_on) {
                (true, true) => "ПУЛЬТ · Н".into(),
                (true, false) => "ПУЛЬТ".into(),
                (false, true) => "QS · N".into(),
                (false, false) => "QUICK".into(),
            },
            color: p.accent_ink,
            mono: false,
            active: true,
        });
        rx = x0 - gap;

        let dnd_on = osd::is_dnd_enabled();
        let dnd_w = self.scale(48);
        if rx - dnd_w >= pad {
            let d0 = rx - dnd_w;
            self.right_pills.push(PillSlot {
                id: PillId::Dnd,
                rc: Rect { left: d0, top, right: rx, bottom: bot },
                text: match (ru, dnd_on) {
                    (true, true) => "ТИХО".into(),
                    (true, false) => "УВЕД".into(),
                    (false, true) => "DND".into(),
                    (false, false) => "BELL".into(),
                },
                color: if dnd_on { p.warm } else { p.muted },
                mono: false,
                active: false,
            });
            rx = d0 - gap;
        }

        if let Some(muted) = self.mic_muted {
            let mic_w = self.scale(52);
            if rx - mic_w >= pad {
                let m0 = rx - mic_w;
                self.right_pills.push(PillSlot {
                    id: PillId::Mic,
                    rc: Rect { left: m0, top, right: rx, bottom: bot },
                    text: match (ru, muted) {
                        (true, true) => "МИК×".into(),
                        (true, false) => "МИК●".into(),
                        (false, true) => "MIC×".into(),
                        (false, false) => "MIC●".into(),
                    },
                    color: if muted { p.coral } else { p.green },
                    mono: false,
                    active: false,
                });
                rx = m0 - gap;
            }
        }

        let vram_used_g = self.tel.vram_used_mib as f64 / 1024.0;
        let vram_tot_g = self.tel.vram_total_mib as f64 / 1024.0;
        let vram_txt = match self.tel.gpu_temp_c {
            Some(tc) if tc > 0 => format!("GPU {tc}° {vram_used_g:.1}G"),
            _ => format!("VRAM {vram_used_g:.1}/{vram_tot_g:.0}G"),
        };
        let vram_col = if self.tel.vram_pct >= 90 || self.tel.gpu_temp_c.is_some_and(|t| t >= 83) {
            p.coral
        } else if self.tel.vram_pct >= 75 || self.tel.gpu_temp_c.is_some_and(|t| t >= 72) {
            p.accent
        } else {
            p.green
        };
        let vram_w = self.scale(106);
        if rx - vram_w >= pad {
            let v0 = rx - vram_w;
            self.right_pills.push(PillSlot {
                id: PillId::Vram,
                rc: Rect { left: v0, top, right: rx, bottom: bot },
                text: vram_txt,
                color: vram_col,
                mono: true,
                active: false,
            });
            rx = v0 - gap;
        }

        if let Some(net_txt) =
            hw_worker::format_net_speed_compact(self.net_down_kbps, self.net_up_kbps)
        {
            let net_w = self.scale(102);
            if rx - net_w >= pad {
                let n0 = rx - net_w;
                self.right_pills.push(PillSlot {
                    id: PillId::Net,
                    rc: Rect { left: n0, top, right: rx, bottom: bot },
                    text: net_txt,
                    color: p.secondary,
                    mono: true,
                    active: false,
                });
            }
        }
    }

    fn rebuild_layouts(&mut self) {
        if let Some(lr) = self.left_rect {
            self.build_left_layout(lr.width(), lr.height());
        } else {
            self.left_pills.clear();
        }
        if let Some(rr) = self.right_rect {
            self.build_right_layout(rr.width(), rr.height());
        } else {
            self.right_pills.clear();
        }
    }

    /// Computes current left/right wing display fingerprints and returns `(left_dirty, right_dirty)`.
    fn check_and_mark_wings_dirty(&mut self) -> (bool, bool) {
        let l_fp = compute_wing_fingerprint(
            self.left_rect,
            self.dock_attached,
            self.dock_bg_col,
            self.ui_theme,
            &self.ui_font,
            self.dpi,
            self.hover_left,
            &self.left_pills,
        );
        let r_fp = compute_wing_fingerprint(
            self.right_rect,
            self.dock_attached,
            self.dock_bg_col,
            self.ui_theme,
            &self.ui_font,
            self.dpi,
            self.hover_right,
            &self.right_pills,
        );
        let l_dirty = l_fp != self.last_left_fp;
        let r_dirty = r_fp != self.last_right_fp;
        self.last_left_fp = l_fp;
        self.last_right_fp = r_fp;
        (l_dirty, r_dirty)
    }

    fn invalidate_wing_fingerprints(&mut self) {
        self.last_left_fp = 0;
        self.last_right_fp = 0;
    }
}

impl Drop for BarState {
    fn drop(&mut self) {
        self.destroy_fonts();
        if self.brand_icon != 0 {
            unsafe {
                let _ = DestroyIcon(self.brand_icon);
            }
            self.brand_icon = 0;
        }
    }
}

fn parse_dock_backdrop_bg_toml(raw: &str) -> u32 {
    let mut is_black = false;
    let mut app_theme = false;
    for line in raw.lines() {
        if let Some((k, v)) = line.trim().split_once('=') {
            let k = k.trim();
            let v = v.trim().trim_matches('"').trim_matches('\'');
            if k == "theme" && v.eq_ignore_ascii_case("black") {
                is_black = true;
            } else if k == "dock_bar_app_theme" && v.eq_ignore_ascii_case("true") {
                app_theme = true;
            }
        }
    }
    if is_black && app_theme {
        0x0000_0000
    } else {
        DOCK_SOLID_DARK_BG
    }
}

fn read_safe_settings_toml(path: &Path) -> Option<String> {
    if !path.is_file() || !rustwin_vram::paths::has_no_reparse_in_chain(path) {
        return None;
    }
    std::fs::read_to_string(path).ok()
}

fn detect_dock_backdrop_bg_from_paths(primary: &Path, stage_b_fallback: Option<&Path>) -> u32 {
    if let Some(raw) = read_safe_settings_toml(primary) {
        return parse_dock_backdrop_bg_toml(&raw);
    }
    if let Some(fb) = stage_b_fallback
        && let Some(raw) = read_safe_settings_toml(fb)
    {
        return parse_dock_backdrop_bg_toml(&raw);
    }
    DOCK_SOLID_DARK_BG
}

/// Resolves `<shell_exe_dir>\data\settings.toml` dynamically from
/// `HKCU\Software\Microsoft\Windows NT\CurrentVersion\Winlogon\Shell` (zero hardcoded paths).
fn stage_b_shell_settings_path() -> Option<PathBuf> {
    let shell_exe = rustwin_vram::paths::discover_shell_exe()?;
    let shell_dir = shell_exe.parent()?;
    Some(shell_dir.join("data").join("settings.toml"))
}

fn detect_dock_backdrop_bg() -> u32 {
    let primary = data_dir().join("settings.toml");
    let stage_b = stage_b_shell_settings_path();
    detect_dock_backdrop_bg_from_paths(&primary, stage_b.as_deref())
}

fn load_brand_icon(px: i32) -> isize {
    let Some(path) = rustwin_vram::window_identity::resolve_os_icon_path() else {
        return 0;
    };
    let w = to_wide_nul(&path.to_string_lossy());
    unsafe { LoadImageW(0, w.as_ptr(), IMAGE_ICON, px, px, LR_LOADFROMFILE) }
}

fn wing_backdrop_color(
    ui_theme: UiTheme,
    dock_attached: bool,
    dock_bg_col: u32,
    pal_bg: u32,
) -> u32 {
    if ui_theme == UiTheme::System || !dock_attached {
        pal_bg
    } else {
        dock_bg_col
    }
}

fn apply_wing_dwm(hwnd: isize, border_col: u32, docked: bool, dark: bool) {
    if hwnd == 0 {
        return;
    }
    unsafe {
        let dark_flag: i32 = i32::from(dark);
        let hr = DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            (&raw const dark_flag).cast(),
            size_of::<i32>() as u32,
        );
        if hr < 0 {
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWA_USE_IMMERSIVE_DARK_MODE_BEFORE_20H1,
                (&raw const dark_flag).cast(),
                size_of::<i32>() as u32,
            );
        }
        // When docked inside rustyfiles's solid flat taskbar band, use square borderless edges
        // so both wings fuse seamlessly into one continuous opaque taskbar.
        let corner = if docked { DWMWCP_DONOTROUND } else { DWMWCP_ROUND };
        let bcol = if docked { DWMWA_COLOR_NONE } else { border_col };
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_WINDOW_CORNER_PREFERENCE,
            (&raw const corner).cast(),
            size_of::<u32>() as u32,
        );
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_BORDER_COLOR,
            (&raw const bcol).cast(),
            size_of::<u32>() as u32,
        );
    }
}

/// Checks whether a wing window lost `WS_EX_TOPMOST` or visibility unexpectedly and needs repair.
fn wing_needs_topmost_repair(hwnd: isize) -> bool {
    if hwnd == 0 {
        return false;
    }
    unsafe {
        let ex = GetWindowLongPtrW(hwnd, GWL_EXSTYLE) as u32;
        (ex & WS_EX_TOPMOST) == 0 || IsWindowVisible(hwnd) == 0
    }
}

/// Fits wing rects cleanly into the two bottom dock gaps using short scoped borrows.
/// Never calls `HWND_BOTTOM` (which permanently strips `WS_EX_TOPMOST` in Win32!), and
/// self-heals `WS_EX_TOPMOST` + visibility on EVERY tick so neither wing can ever slip under
/// the desktop host.
unsafe fn sync_bottom_wings(cell: &RefCell<BarState>, force_apply: bool) {
    unsafe {
        let Ok((
            hwnd_r,
            hwnd_l,
            cur_dpi,
            prev_left,
            prev_right,
            yielded,
            prev_docked,
            border_col,
            is_dark,
            stage_a_wings,
            look_classic,
            is_stock,
            net_active,
            mic_visible,
        )) = cell.try_borrow().map(|st| {
            (
                st.hwnd_right,
                st.hwnd_left,
                st.dpi,
                st.left_rect,
                st.right_rect,
                st.fullscreen_yielded,
                st.dock_attached,
                st.pal.border,
                st.ui_theme.is_dark(),
                st.tel.stage_a_floating_wings,
                st.tel.look_mode == LookMode::Classic,
                st.tel.mode.eq_ignore_ascii_case("stock"),
                hw_worker::format_net_speed_compact(st.net_down_kbps, st.net_up_kbps).is_some(),
                st.mic_muted.is_some(),
            )
        }) else {
            return;
        };
        let dpi = (GetDpiForWindow(hwnd_r) as i32).max(96);
        if dpi != cur_dpi
            && let Ok(mut st) = cell.try_borrow_mut()
        {
            st.rebuild_fonts(dpi);
            if st.brand_icon != 0 {
                let _ = DestroyIcon(st.brand_icon);
            }
            st.brand_icon = load_brand_icon(st.scale(20).max(16));
        }

        let lay = discover_bottom_dock_layout(dpi, stage_a_wings);
        let sc = |px: i32| (px * dpi.max(96) + 48) / 96;
        // Fit tightly around actual pills (`Brand 32 + 6×20 + 5×2 + gaps + ОКНА 48 + AI 46 + pads ≈ 326`)
        // and (`RTX 106 + УВЕД 48 + ПУЛЬТ·Н 74 + gaps + pads ≈ 258`) — zero clipping AND zero dead tails!
        let fit_left = if look_classic {
            None
        } else {
            lay.left_slot.map(|s| {
                let ideal_w = sc(if lay.right_slot.is_some() { 274 } else { 344 }).min(s.width());
                SlotRect { left: s.right - ideal_w, top: s.top, right: s.right, bottom: s.bottom }
            })
        };
        let fit_right = if look_classic {
            None
        } else {
            lay.right_slot.map(|s| {
                let mic_extra = if mic_visible { 56 } else { 0 };
                let ideal_w = sc(if net_active { 364 + mic_extra } else { 258 + mic_extra }).min(s.width());
                SlotRect { left: s.left, top: s.top, right: s.left + ideal_w, bottom: s.bottom }
            })
        };

        let eff_yielded = yielded || look_classic || (lay.dock_detected && !lay.dock_visible);
        let mut visible_wings = Vec::with_capacity(2);
        if !eff_yielded {
            if let Some(lr) = fit_left {
                visible_wings.push(lr);
            }
            if let Some(rr) = fit_right {
                visible_wings.push(rr);
            }
        }
        // Replace Explorer's 2-item empty-taskbar context menu whenever Explorer's taskbar is the
        // visible bottom bar (Stage A / Classic Look / fallback) and no fullscreen app is active.
        // Exclude visible rustwin-bar wings so pill RMB clicks reach rustwin-bar directly.
        taskbar_menu::refresh_explorer_empty_rects(
            dpi,
            !lay.dock_detected && !yielded && !is_stock,
            &visible_wings,
        );
        let changed = prev_left != fit_left || prev_right != fit_right || prev_docked != lay.dock_detected;
        if let Ok(mut st) = cell.try_borrow_mut() {
            st.layout = Some(lay);
            st.dock_attached = lay.dock_detected;
            st.left_rect = fit_left;
            st.right_rect = fit_right;
            st.rebuild_layouts();
        }
        if prev_docked != lay.dock_detected {
            apply_wing_dwm(hwnd_r, border_col, lay.dock_detected, is_dark);
            apply_wing_dwm(hwnd_l, border_col, lay.dock_detected, is_dark);
        }

        if eff_yielded {
            if hwnd_l != 0 && IsWindowVisible(hwnd_l) != 0 {
                let _ = ShowWindow(hwnd_l, SW_HIDE);
            }
            if IsWindowVisible(hwnd_r) != 0 {
                let _ = ShowWindow(hwnd_r, SW_HIDE);
            }
            return;
        }

        let repair_l = fit_left.is_some() && wing_needs_topmost_repair(hwnd_l);
        let repair_r = fit_right.is_some() && wing_needs_topmost_repair(hwnd_r);
        if changed || force_apply || repair_l || repair_r {
            if hwnd_l != 0 {
                if let Some(lr) = fit_left {
                    let _ = SetWindowPos(hwnd_l, HWND_TOPMOST, lr.left, lr.top, lr.width(), lr.height(), SWP_NOACTIVATE);
                    let _ = ShowWindow(hwnd_l, SW_SHOWNOACTIVATE);
                } else {
                    let _ = ShowWindow(hwnd_l, SW_HIDE);
                }
            }
            if let Some(rr) = fit_right {
                let _ = SetWindowPos(hwnd_r, HWND_TOPMOST, rr.left, rr.top, rr.width(), rr.height(), SWP_NOACTIVATE);
                let _ = ShowWindow(hwnd_r, SW_SHOWNOACTIVATE);
            } else {
                let _ = ShowWindow(hwnd_r, SW_HIDE);
            }
        }
    }
}

/// Pure fullscreen geometry predicate (unit-tested):
/// Fullscreen ONLY when extended frame covers the full monitor (`±2 px`) AND is NOT a normal
/// maximized framed window (`WS_MAXIMIZE` with caption/thickframe).
fn is_window_fullscreen_rect(ext: Rect, mon: Rect, style: u32) -> bool {
    let is_max_framed = (style & WS_MAXIMIZE) != 0 && (style & (WS_CAPTION | WS_THICKFRAME)) != 0;
    if is_max_framed {
        return false;
    }
    ext.left <= mon.left + 2
        && ext.top <= mon.top + 2
        && ext.right >= mon.right - 2
        && ext.bottom >= mon.bottom - 2
}

fn compute_fullscreen_yield(hwnd_r: isize, hwnd_l: isize, state: &mut BarState) -> Option<bool> {
    unsafe {
        // 1. Primary truth in Stage B: if rustyfiles hid all dock islands, yield synchronously!
        let mut is_fs = state
            .layout
            .is_some_and(|l| l.dock_detected && !l.dock_visible);

        // 2. Official Windows Shell D3D/presentation fullscreen check + direct extended-frame check
        //    (NO longer skips empty-title games/players, checks same monitor as bar).
        if !is_fs {
            let fg = GetForegroundWindow();
            if fg != 0 && fg != hwnd_r && fg != hwnd_l {
                let bar_mon = if state.right_rect.is_some() {
                    MonitorFromWindow(hwnd_r, MONITOR_DEFAULTTONEAREST)
                } else {
                    MonitorFromWindow(0, MONITOR_DEFAULTTOPRIMARY)
                };
                let fg_mon = MonitorFromWindow(fg, MONITOR_DEFAULTTONEAREST);
                if bar_mon != 0 && fg_mon == bar_mon {
                    let mut cls = [0u16; 64];
                    let clen = GetClassNameW(fg, cls.as_mut_ptr(), cls.len() as i32);
                    let cls_name = if clen > 0 {
                        String::from_utf16_lossy(&cls[..clen as usize])
                    } else {
                        String::new()
                    };
                    let is_shell_class = matches!(
                        cls_name.as_str(),
                        "Progman"
                            | "WorkerW"
                            | "Shell_TrayWnd"
                            | "Shell_SecondaryTrayWnd"
                            | "RustWinBarRightClass"
                            | "RustWinTopBarClass"
                            | "RustWinBarLeftClass"
                            | "RustWinQuickSettingsClass"
                            | "RustWinCosmicOsdClass"
                            | "RustWinActiveBorderClass"
                    );
                    if !is_shell_class {
                        let mut mi: MonitorInfo = zeroed();
                        mi.cb_size = size_of::<MonitorInfo>() as u32;
                        let mon_rc = if GetMonitorInfoW(fg_mon, &mut mi) != 0 {
                            mi.rc_monitor
                        } else {
                            Rect {
                                left: 0,
                                top: 0,
                                right: GetSystemMetrics(SM_CXSCREEN).max(800),
                                bottom: GetSystemMetrics(SM_CYSCREEN).max(600),
                            }
                        };
                        let mut ext: Rect = zeroed();
                        let got = DwmGetWindowAttribute(
                            fg,
                            DWMWA_EXTENDED_FRAME_BOUNDS,
                            (&raw mut ext).cast(),
                            size_of::<Rect>() as u32,
                        ) == 0
                            || GetWindowRect(fg, &mut ext) != 0;
                        if got {
                            // rustyfiles desktop cover sits at (0,0,sw,sh-1) with class Zed::Window; never treat as fullscreen game.
                            let is_rf_cover = cls_name == "Zed::Window"
                                && ext.bottom == mon_rc.bottom - 1
                                && ext.top == mon_rc.top;
                            if !is_rf_cover {
                                let style = GetWindowLongPtrW(fg, GWL_STYLE) as u32;
                                is_fs = is_window_fullscreen_rect(ext, mon_rc, style)
                                    || osd::is_system_fullscreen_busy();
                            }
                        }
                    }
                }
            }
        }

        if is_fs != state.fullscreen_yielded {
            state.fullscreen_yielded = is_fs;
            return Some(is_fs);
        }
    }
    None
}

fn paint_wing(hwnd: isize, state: &mut BarState, is_left: bool) {
    let rect_opt = if is_left { state.left_rect } else { state.right_rect };
    let hover = if is_left { state.hover_left } else { state.hover_right };
    let ui_theme = state.ui_theme;
    let pal = state.pal;
    let dock_attached = state.dock_attached;
    let dock_bg_col = state.dock_bg_col;
    let brand_icon = state.brand_icon;
    let win_stock_icon = state.win_stock_icon.handle();
    let font_mono = state.font_mono;
    let font_ui = state.font_ui;
    let sc10 = state.scale(10);
    let rad = if ui_theme == UiTheme::System {
        state.scale(5)
    } else {
        state.scale(8)
    };
    let isz = state.scale(20).max(16);
    let dr = state.scale(4).max(4);

    unsafe {
        let mut ps: PaintStruct = zeroed();
        let hdc = BeginPaint(hwnd, &mut ps);
        if hdc == 0 {
            return;
        }
        let Some(rect) = rect_opt else {
            let _ = EndPaint(hwnd, &ps);
            return;
        };
        let w = rect.width().max(1);
        let h = rect.height().max(1);

        let mem_dc = if is_left {
            state.left_buf.ensure(hdc, w, h)
        } else {
            state.right_buf.ensure(hdc, w, h)
        };
        if mem_dc == 0 {
            let _ = EndPaint(hwnd, &ps);
            return;
        }
        let pills = if is_left { &state.left_pills } else { &state.right_pills };

        // Match Windows Fluent backdrop in `UiTheme::System`, or rustyfiles.DockBackdropLayered when docked.
        let bg_col = wing_backdrop_color(ui_theme, dock_attached, dock_bg_col, pal.bg);
        let br_bg = CreateSolidBrush(bg_col);
        let br_pill = CreateSolidBrush(pal.surface);
        let br_hov = CreateSolidBrush(pal.hover);
        let br_cta = CreateSolidBrush(pal.accent);
        let br_cta_hov = CreateSolidBrush(pal.secondary);
        let br_warn = CreateSolidBrush(pal.tile_warm);
        let pen_border = CreatePen(PS_SOLID, 1, pal.border);
        let pen_spec = CreatePen(PS_SOLID, 1, pal.specular);
        let pen_acc = CreatePen(PS_SOLID, 1, pal.accent);
        let pen_sec = CreatePen(PS_SOLID, 1, pal.secondary);
        let pen_coral = CreatePen(PS_SOLID, 1, pal.coral);
        let pen_green = CreatePen(PS_SOLID, 1, pal.green);

        let full_rc = Rect { left: 0, top: 0, right: w, bottom: h };
        let _ = FillRect(mem_dc, &full_rc, br_bg);

        let old_pen = SelectObject(mem_dc, pen_spec);
        if !dock_attached && ui_theme != UiTheme::System {
            let _ = MoveToEx(mem_dc, sc10, 0, null_mut());
            let _ = LineTo(mem_dc, w - sc10, 0);
        }

        for p in pills {
            let hovered = hover == Some(p.id);
            let is_cta = p.active;
            let is_mic_muted = p.id == PillId::Mic && p.color == pal.coral;
            let is_mic_live = p.id == PillId::Mic && p.color == pal.green;
            let prev_pen = SelectObject(
                mem_dc,
                if is_cta && hovered {
                    pen_sec
                } else if is_cta || hovered {
                    pen_acc
                } else if is_mic_muted {
                    pen_coral
                } else if is_mic_live {
                    pen_green
                } else {
                    pen_border
                },
            );
            let prev_br = SelectObject(
                mem_dc,
                if is_cta && hovered {
                    br_cta_hov
                } else if is_cta {
                    br_cta
                } else if hovered {
                    br_hov
                } else if is_mic_muted {
                    br_warn
                } else {
                    br_pill
                },
            );
            let _ = RoundRect(mem_dc, p.rc.left, p.rc.top, p.rc.right, p.rc.bottom, rad, rad);

            if p.id == PillId::Brand {
                let emblem_icon = if ui_theme == UiTheme::System && win_stock_icon != 0 {
                    win_stock_icon
                } else {
                    brand_icon
                };
                if emblem_icon != 0 {
                    let ix = (p.rc.left + p.rc.right - isz) / 2;
                    let iy = (p.rc.top + p.rc.bottom - isz) / 2;
                    let _ = DrawIconEx(mem_dc, ix, iy, emblem_icon, isz, isz, 0, 0, DI_NORMAL);
                } else {
                    let cx = (p.rc.left + p.rc.right) / 2;
                    let cy = (p.rc.top + p.rc.bottom) / 2;
                    let _ = SelectObject(mem_dc, pen_acc);
                    let _ = SelectObject(mem_dc, br_cta);
                    let _ = Ellipse(mem_dc, cx - dr, cy - dr, cx + dr, cy + dr);
                }
            }
            let _ = SelectObject(mem_dc, prev_br);
            let _ = SelectObject(mem_dc, prev_pen);

            if !p.text.is_empty() {
                let font = if p.mono { font_mono } else { font_ui };
                let prev_f = SelectObject(mem_dc, font);
                SetTextColor(mem_dc, p.color);
                let wide = to_wide_nul(&p.text);
                let mut trc = p.rc;
                let _ = DrawTextW(
                    mem_dc,
                    wide.as_ptr(),
                    (wide.len().saturating_sub(1)) as i32,
                    &mut trc,
                    DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX,
                );
                let _ = SelectObject(mem_dc, prev_f);
            }
        }

        let _ = SelectObject(mem_dc, old_pen);
        if !dock_attached && !rustwin_vram::nt_basis::is_windows_11() {
            let br_rim = CreateSolidBrush(pal.border);
            let _ = FrameRect(mem_dc, &full_rc, br_rim);
            let _ = DeleteObject(br_rim);
        }
        let _ = BitBlt(hdc, 0, 0, w, h, mem_dc, 0, 0, SRCCOPY);
        let _ = DeleteObject(br_bg);
        let _ = DeleteObject(br_pill);
        let _ = DeleteObject(br_hov);
        let _ = DeleteObject(br_cta);
        let _ = DeleteObject(br_cta_hov);
        let _ = DeleteObject(br_warn);
        let _ = DeleteObject(pen_border);
        let _ = DeleteObject(pen_spec);
        let _ = DeleteObject(pen_acc);
        let _ = DeleteObject(pen_sec);
        let _ = DeleteObject(pen_coral);
        let _ = DeleteObject(pen_green);
        let _ = EndPaint(hwnd, &ps);
    }
}

unsafe fn toggle_qs_panel(cell: &RefCell<BarState>, anchor_left_wing: bool) {
    // Take `qs` out and snapshot telemetry BEFORE calling `qs.toggle(...)` so NO `RefMut<BarState>`
    // borrow is ever alive across Win32 `ShowWindow`/`SetForegroundWindow` re-entry!
    let Some((mut qs, anchor_x, mode, border_on, gpu_sum, ai_online, active_desk)) = cell
        .try_borrow_mut()
        .ok()
        .and_then(|mut state| {
            let qs = state.qs.take()?;
            let free_g =
                state.tel.vram_total_mib.saturating_sub(state.tel.vram_used_mib) as f64 / 1024.0;
            let ru = rustwin_vram::paths::is_ui_russian();
            let free_lbl = if ru { "своб." } else { "free" };
            let gpu_sum = match state.tel.gpu_temp_c {
                Some(t) if t > 0 => format!("GPU {t}°C · {free_g:.1}G {free_lbl}"),
                _ => format!("VRAM {free_g:.1}G {free_lbl}"),
            };
            let anchor_x = if anchor_left_wing {
                state
                    .left_rect
                    .map_or(0, |lr| lr.left + state.scale(412))
            } else {
                state.right_rect.map_or(0, |r| r.right)
            };
            Some((
                qs,
                anchor_x,
                state.tel.mode.clone(),
                state.tel.active_border_enabled,
                gpu_sum,
                state.tel.ai_online,
                state.active_desk,
            ))
        })
    else {
        return;
    };
    qs.toggle(anchor_x, &mode, border_on, &gpu_sum, ai_online, active_desk);
    if let Ok(mut state) = cell.try_borrow_mut() {
        state.qs = Some(qs);
    }
}

#[cfg(feature = "ai-ecosystem")]
fn ai_hub_click_should_focus_running(ai_online: u8) -> bool {
    ai_online > 0
}

unsafe fn handle_pill_click(id: PillId, is_left_wing: bool, cell: &RefCell<BarState>) {
    unsafe {
        match id {
            PillId::Brand => spawn_tool("rustwin-palette.exe", &[], false),
            PillId::TaskMgr => spawn_tool("rustwin.exe", &["taskmgr"], true),
            PillId::SnipOcr => spawn_tool("rustwin-palette.exe", &["--snip"], false),
            PillId::Doctor => spawn_tool("rustwin-hub.exe", &["--tab", "doctor"], false),
            PillId::Desk(d) => {
                // Run named-pipe virtual desktop switch off the Win32 WndProc UI thread so the bar
                // never stalls if `rustwind` is busy; notifies `hwnd_right` via `WM_APP_DESK_SWITCHED`.
                let hwnd_notify = cell.try_borrow().ok().map_or(0, |st| st.hwnd_right);
                let prev = DESK_SWITCH_WORKERS.fetch_add(1, Ordering::AcqRel);
                if prev >= MAX_DESK_SWITCH_WORKERS {
                    DESK_SWITCH_WORKERS.fetch_sub(1, Ordering::AcqRel);
                    return;
                }
                struct DeskWorkerGuard;
                impl Drop for DeskWorkerGuard {
                    fn drop(&mut self) {
                        DESK_SWITCH_WORKERS.fetch_sub(1, Ordering::AcqRel);
                    }
                }
                let spawned = thread::Builder::new()
                    .name("rustwin-bar-desk-switch".into())
                    .spawn(move || {
                        let _guard = DeskWorkerGuard;
                        let ipc_ok = rustwin_vram::ipc::switch_desktop_via_ipc(d)
                            .is_ok_and(|r| r.contains("\"ok\":true"));
                        if !ipc_ok {
                            spawn_tool("rustwin.exe", &["desk", "switch", &d.to_string()], true);
                        }
                        if hwnd_notify != 0 {
                            let active = if ipc_ok { d } else { read_active_vdesk() };
                            let _ = PostMessageW(
                                hwnd_notify,
                                WM_APP_DESK_SWITCHED,
                                active as usize,
                                0,
                            );
                        }
                    });
                if spawned.is_err() {
                    DESK_SWITCH_WORKERS.fetch_sub(1, Ordering::AcqRel);
                }
            }
            PillId::Windows => spawn_tool("rustwin-palette.exe", &["--windows"], false),
            #[cfg(feature = "ai-ecosystem")]
            PillId::AiHub => {
                let ai_online = cell.try_borrow().ok().map_or(0, |st| st.tel.ai_online);
                if ai_hub_click_should_focus_running(ai_online) {
                    spawn_tool("rustwin.exe", &["ai-ui"], true);
                } else {
                    // Manual-only guard: never cold-start Mei or AI Universe from a stray bar click.
                    spawn_tool("rustwin-palette.exe", &["--ai"], false);
                }
            }
            PillId::Net | PillId::Vram => spawn_tool("rustwin.exe", &["taskmgr"], true),
            PillId::Mic => {
                let hr = cell.try_borrow_mut().ok().map_or(0, |mut state| {
                    let next_muted = !state.mic_muted.unwrap_or(false);
                    state.mic_muted = Some(next_muted);
                    state.hw.toggle_mic_mute_async();
                    let ru = rustwin_vram::paths::is_ui_russian();
                    let tone = if next_muted { state.pal.coral } else { state.pal.green };
                    if let Some(ref mut osd) = state.osd {
                        osd.show_toast(
                            if ru { "МИКРОФОН" } else { "MICROPHONE" },
                            match (ru, next_muted) {
                                (true, true) => "ВЫКЛЮЧЕН (MUTE)",
                                (true, false) => "ВКЛЮЧЁН (LIVE)",
                                (false, true) => "MUTED",
                                (false, false) => "LIVE",
                            },
                            None,
                            tone,
                            1800,
                        );
                    }
                    state.rebuild_layouts();
                    state.invalidate_wing_fingerprints();
                    state.hwnd_right
                });
                if hr != 0 {
                    let _ = InvalidateRect(hr, null(), 0);
                }
            }
            PillId::Dnd => spawn_tool("rustwin.exe", &["notify", "dnd", "toggle"], true),
            PillId::QuickSettings => toggle_qs_panel(cell, is_left_wing),
        }
    }
}

fn handle_pill_rclick(id: PillId) {
    match id {
        PillId::Brand | PillId::QuickSettings | PillId::Dnd | PillId::Net => {
            spawn_tool("rustwin.exe", &["settings-ui"], true)
        }
        PillId::TaskMgr | PillId::Doctor => spawn_tool("rustwin.exe", &["ram-rescue"], true),
        PillId::SnipOcr => spawn_tool("rustwin.exe", &["ocr", "snip"], true),
        PillId::Mic => spawn_tool("rustwin-hub.exe", &["--tab", "doctor"], false),
        PillId::Desk(_) => spawn_tool("rustwin.exe", &["desk", "show-all"], true),
        PillId::Windows => spawn_tool("rustwin-palette.exe", &["--clip"], false),
        #[cfg(feature = "ai-ecosystem")]
        PillId::AiHub => spawn_tool("rustwin-palette.exe", &["--ai"], false),
        PillId::Vram => spawn_tool("rustwin.exe", &["vram", "trim"], true),
    }
}

unsafe extern "system" fn wnd_proc(hwnd: isize, msg: u32, wparam: usize, lparam: isize) -> isize {
    unsafe {
        let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const RefCell<BarState>;
        if ptr.is_null() {
            return DefWindowProcW(hwnd, msg, wparam, lparam);
        }
        let cell = &*ptr;
        let Ok(is_left) = cell.try_borrow().map(|st| st.hwnd_left == hwnd) else {
            return DefWindowProcW(hwnd, msg, wparam, lparam);
        };

        match msg {
            WM_ERASEBKGND => 1,
            WM_PAINT => {
                if let Ok(mut state) = cell.try_borrow_mut() {
                    paint_wing(hwnd, &mut state, is_left);
                } else {
                    let mut ps: PaintStruct = zeroed();
                    let _ = BeginPaint(hwnd, &mut ps);
                    let _ = EndPaint(hwnd, &ps);
                }
                0
            }
            WM_TIMER if !is_left => {
                if wparam == TIMER_REFRESH_ID {
                    let stop_by_ipc = cell
                        .try_borrow()
                        .is_ok_and(|st| st.hw.take_bar_stop_requested());
                    if stop_by_ipc || data_dir().join("rustwin-bar.stop").exists() {
                        let _ = std::fs::remove_file(data_dir().join("rustwin-bar.stop"));
                        let _ = DestroyWindow(hwnd);
                        return 0;
                    }
                    let Ok((yield_change, look_changed, hl)) = cell.try_borrow_mut().map(|mut state| {
                        let prev_look = (
                            state.tel.look_mode,
                            state.tel.stage_a_floating_wings,
                            state.tel.active_border_enabled,
                        );
                        let ai_n = state.ai_live.load(Ordering::Relaxed);
                        refresh_telemetry(&mut state.tel, hwnd, ai_n);
                        let look_changed = prev_look
                            != (
                                state.tel.look_mode,
                                state.tel.stage_a_floating_wings,
                                state.tel.active_border_enabled,
                            );
                        let hw_snap = state.hw.snapshot();
                        state.tel.audio = hw_snap.audio;
                        state.last_audio = hw_snap.audio;
                        state.mic_muted = hw_snap.mic_muted;
                        state.net_down_kbps = hw_snap.net_down_kbps;
                        state.net_up_kbps = hw_snap.net_up_kbps;
                        if let Some(ref mut qs) = state.qs {
                            qs.sync_hw_snapshot(&hw_snap);
                        }
                        state.active_desk = read_active_vdesk();
                        let yz = compute_fullscreen_yield(state.hwnd_right, state.hwnd_left, &mut state);
                        state.sync_border_policy();
                        let comfort_changed = state.refresh_comfort_cache();
                        if comfort_changed {
                            let (next_theme, next_font) = if let Some(ref mut qs) = state.qs {
                                qs.sync_external_comfort()
                            } else {
                                (state.cached_comfort.ui_theme, state.cached_comfort.ui_font.clone())
                            };
                            state.apply_theme_and_font(next_theme, next_font);
                        }
                        let mut cfg = state.cached_comfort.clone();
                        if cfg.night_auto {
                            let mut st_time: SystemTimeWin = zeroed();
                            GetLocalTime(&mut st_time);
                            let in_win = comfort::is_within_night_schedule(
                                st_time.hour as u8,
                                cfg.night_start_hour,
                                cfg.night_end_hour,
                            );
                            if state.last_auto_window != Some(in_win) {
                                state.last_auto_window = Some(in_win);
                                if cfg.night_enabled != in_win {
                                    let strength = if cfg.night_strength == 0 { 45 } else { cfg.night_strength };
                                    if comfort::apply_night_light(in_win, strength) {
                                        cfg.night_enabled = in_win;
                                        cfg.night_strength = strength;
                                        comfort::save_comfort_config(&cfg);
                                        state.cached_comfort = cfg;
                                        let warm = state.pal.warm;
                                        if let Some(ref mut osd) = state.osd {
                                            let ru = rustwin_vram::paths::is_ui_russian();
                                            let label = if in_win {
                                                format!(
                                                    "{}K {}",
                                                    comfort::strength_to_kelvin(strength),
                                                    if ru { "АВТО" } else { "AUTO" }
                                                )
                                            } else if ru {
                                                "6500K ДЕНЬ".into()
                                            } else {
                                                "6500K DAY".into()
                                            };
                                            osd.show_toast(
                                                if ru { "НОЧНОЙ СВЕТ" } else { "NIGHT LIGHT" },
                                                &label,
                                                Some(if in_win { strength } else { 0 }),
                                                warm,
                                                2400,
                                            );
                                        }
                                    }
                                }
                            }
                        } else {
                            state.last_auto_window = None;
                        }
                        let gpu_hot = state.tel.gpu_temp_c.is_some_and(|t| t >= 85);
                        let vram_high = state.tel.vram_pct >= 95;
                        let suppress_gpu_alert = state.fullscreen_yielded
                            || state.tel.mode.eq_ignore_ascii_case("gaming")
                            || state.tel.active_scene == "call";
                        if (gpu_hot || vram_high) && !suppress_gpu_alert {
                            let since = *state.gpu_hot_since.get_or_insert_with(Instant::now);
                            if since.elapsed() >= Duration::from_secs(30)
                                && state.last_gpu_alert.is_none_or(|t| t.elapsed() >= Duration::from_secs(600))
                            {
                                state.last_gpu_alert = Some(Instant::now());
                                let vram_pct = state.tel.vram_pct;
                                let gpu_temp = state.tel.gpu_temp_c;
                                let coral = state.pal.coral;
                                if let Some(ref mut osd) = state.osd {
                                    let ru = rustwin_vram::paths::is_ui_russian();
                                    let val = match gpu_temp {
                                        Some(tc) => format!("{tc}°C · {vram_pct}%"),
                                        None => format!("{vram_pct}%"),
                                    };
                                    osd.enqueue_banner(
                                        if ru { "ТЕМПЕРАТУРА / VRAM" } else { "GPU TEMP / VRAM" },
                                        &val,
                                        Some(vram_pct),
                                        coral,
                                        3200,
                                    );
                                }
                            }
                        } else {
                            state.gpu_hot_since = None;
                        }
                        (yz, look_changed, state.hwnd_left)
                    }) else {
                        return 0;
                    };
                    sync_bottom_wings(cell, yield_change.is_some() || look_changed);
                    let (left_dirty, right_dirty) = cell
                        .try_borrow_mut()
                        .map_or((true, true), |mut st| st.check_and_mark_wings_dirty());
                    let force_paint = yield_change.is_some() || look_changed;
                    if right_dirty || force_paint {
                        let _ = InvalidateRect(hwnd, null(), 0);
                    }
                    if hl != 0 && (left_dirty || force_paint) {
                        let _ = InvalidateRect(hl, null(), 0);
                    }
                } else if wparam == TIMER_OSD_ID {
                    // ZERO pipe calls or disk polls on the 160 ms UI timer!
                    // OSD push events arrive asynchronously via `WM_APP_OSD_READY` from `OsdPushWatcher`.
                    let Ok((do_sync, force_apply)) = cell.try_borrow_mut().map(|mut state| {
                        state.osd_tick = state.osd_tick.wrapping_add(1);
                        let fs_changed = compute_fullscreen_yield(state.hwnd_right, state.hwnd_left, &mut state);
                        if let Some(is_fs) = fs_changed {
                            if let Some(ref mut osd) = state.osd {
                                osd.set_fullscreen_suppressed(is_fs);
                            }
                            state.sync_border_policy();
                        }
                        let fs_yielded = state.fullscreen_yielded;
                        if let Some(ref mut osd) = state.osd {
                            osd.set_fullscreen_suppressed(fs_yielded);
                            osd.tick_hide();
                        }
                        if let Some(toast) = state.qs.as_mut().and_then(|q| q.take_pending_toast()) {
                            let cfg = comfort::load_comfort_config();
                            state.comfort_stamp = comfort_file_stamp();
                            state.cached_comfort = cfg.clone();
                            state.apply_theme_and_font(cfg.ui_theme, cfg.ui_font);
                            state.rebuild_layouts();
                            let (ld, rd) = state.check_and_mark_wings_dirty();
                            if rd {
                                let _ = InvalidateRect(state.hwnd_right, null(), 0);
                            }
                            if ld && state.hwnd_left != 0 {
                                let _ = InvalidateRect(state.hwnd_left, null(), 0);
                            }
                            if let Some(ref mut osd) = state.osd {
                                osd.show_toast(&toast.0, &toast.1, Some(100), toast.2, 2000);
                            }
                        }
                        if let Some(dev_name) = state.hw.take_cycle_toast() {
                            let sec = state.pal.secondary;
                            if let Some(ref mut osd) = state.osd {
                                let ru = rustwin_vram::paths::is_ui_russian();
                                osd.show_toast(
                                    if ru { "ВЫВОД ЗВУКА" } else { "AUDIO OUTPUT" },
                                    &dev_name,
                                    Some(100),
                                    sec,
                                    2000,
                                );
                            }
                            let hw_snap = state.hw.snapshot();
                            if let Some(ref mut qs) = state.qs {
                                qs.sync_hw_snapshot(&hw_snap);
                            }
                        }
                        let hw_snap = state.hw.snapshot();
                        let cur = hw_snap.audio;
                        if cur.available
                            && state.last_audio.available
                            && (cur.volume_pct != state.last_audio.volume_pct
                                || cur.muted != state.last_audio.muted)
                        {
                            state.last_audio = cur;
                            state.tel.audio = cur;
                            if let Some(ref mut qs) = state.qs {
                                qs.sync_hw_snapshot(&hw_snap);
                            }
                            if let Some(ref mut osd) = state.osd {
                                osd.show_volume(cur.volume_pct, cur.muted);
                            }
                        }
                        let changed_fs = fs_changed.is_some();
                        (changed_fs, changed_fs)
                    }) else {
                        return 0;
                    };
                    if do_sync {
                        sync_bottom_wings(cell, force_apply);
                    }
                }
                0
            }
            WM_APP_OSD_READY if !is_left => {
                // Push-driven OSD batch drained off the UI thread by `OsdPushWatcher`.
                let pending = cell
                    .try_borrow()
                    .ok()
                    .and_then(|st| st.osd_watcher.as_ref().map(OsdPushWatcher::take_pending))
                    .unwrap_or_default();
                if pending.is_empty() {
                    return 0;
                }
                let Ok((do_sync, hl, l_dirty, r_dirty)) = cell.try_borrow_mut().map(|mut state| {
                    let fs_changed = compute_fullscreen_yield(state.hwnd_right, state.hwnd_left, &mut state);
                    let pal = state.pal;
                    let fs_yielded = state.fullscreen_yielded;
                    if let Some(ref mut osd) = state.osd {
                        osd.set_fullscreen_suppressed(fs_yielded);
                        for (title, val, pct, tone) in pending {
                            if let Some(detail_lvl) = tone.strip_prefix("toast:") {
                                osd.enqueue_intercepted_toast(&title, &val, detail_lvl, pal.secondary);
                            } else if let Some(banner_tone) = tone.strip_prefix("banner:") {
                                let col = match banner_tone {
                                    "coral" => pal.coral,
                                    "green" => pal.green,
                                    "warm" => pal.warm,
                                    "amber" | "accent" => pal.accent,
                                    _ => pal.secondary,
                                };
                                osd.enqueue_banner(&title, &val, None, col, 2800);
                            } else {
                                let col = match tone.as_str() {
                                    "coral" => pal.coral,
                                    "green" => pal.green,
                                    "warm" => pal.warm,
                                    "amber" | "accent" => pal.accent,
                                    _ => pal.secondary,
                                };
                                osd.enqueue_banner(&title, &val, Some(pct), col, 1600);
                            }
                        }
                    }
                    let look_changed = refresh_look_from_disk(&mut state.tel, false);
                    if look_changed || fs_changed.is_some() {
                        state.sync_border_policy();
                    }
                    state.active_desk = read_active_vdesk();
                    state.rebuild_layouts();
                    let (ld, rd) = state.check_and_mark_wings_dirty();
                    (look_changed || fs_changed.is_some(), state.hwnd_left, ld, rd)
                }) else {
                    return 0;
                };
                if do_sync {
                    sync_bottom_wings(cell, true);
                }
                if r_dirty || do_sync {
                    let _ = InvalidateRect(hwnd, null(), 0);
                }
                if hl != 0 && (l_dirty || do_sync) {
                    let _ = InvalidateRect(hl, null(), 0);
                }
                0
            }
            WM_APP_DESK_SWITCHED if !is_left => {
                let next_desk = (wparam as u8).clamp(1, 6);
                let hl = cell.try_borrow_mut().ok().map_or(0, |mut state| {
                    state.active_desk = next_desk;
                    state.rebuild_layouts();
                    let (l_dirty, _) = state.check_and_mark_wings_dirty();
                    if l_dirty { state.hwnd_left } else { 0 }
                });
                if hl != 0 {
                    let _ = InvalidateRect(hl, null(), 0);
                }
                0
            }
            taskbar_menu::WM_APP_TASKBAR_MENU if !is_left => {
                let (sx, sy) = taskbar_menu::unpack_screen_coords(wparam, lparam);
                taskbar_menu::show_menu(hwnd, sx, sy);
                0
            }
            WM_SETTINGCHANGE | WM_DWMCOLORIZATIONCOLORCHANGED if !is_left => {
                let _ = rustwin_vram::win_visual::refresh_win_visual();
                let hl = cell.try_borrow_mut().map_or(0, |mut state| {
                    state.apply_visual_state();
                    state.rebuild_layouts();
                    state.invalidate_wing_fingerprints();
                    state.hwnd_left
                });
                let _ = InvalidateRect(hwnd, null(), 0);
                if hl != 0 {
                    let _ = InvalidateRect(hl, null(), 0);
                }
                0
            }
            WM_DISPLAYCHANGE if !is_left => {
                release_legacy_top_workarea();
                if let Ok(mut st) = cell.try_borrow_mut() {
                    st.invalidate_wing_fingerprints();
                }
                sync_bottom_wings(cell, true);
                let _ = InvalidateRect(hwnd, null(), 0);
                let hl = cell.try_borrow().map_or(0, |st| st.hwnd_left);
                if hl != 0 {
                    let _ = InvalidateRect(hl, null(), 0);
                }
                0
            }
            0x0218 /* WM_POWERBROADCAST */ if !is_left => {
                if wparam == 0x0012 || wparam == 0x0007 {
                    let ccfg = comfort::load_comfort_config();
                    if ccfg.night_enabled {
                        let _ = comfort::apply_night_light(true, ccfg.night_strength);
                    }
                    sync_bottom_wings(cell, true);
                }
                1
            }
            0x02E0 /* WM_DPICHANGED */ => {
                let new_dpi = ((wparam & 0xFFFF) as i32).max(96);
                let hl = cell.try_borrow_mut().map_or(0, |mut state| {
                    if new_dpi != state.dpi {
                        state.rebuild_fonts(new_dpi);
                        if state.brand_icon != 0 {
                            let _ = DestroyIcon(state.brand_icon);
                        }
                        state.brand_icon = load_brand_icon(state.scale(22).max(16));
                        state.rebuild_layouts();
                    }
                    state.hwnd_left
                });
                sync_bottom_wings(cell, true);
                let _ = InvalidateRect(hwnd, null(), 0);
                if hl != 0 {
                    let _ = InvalidateRect(hl, null(), 0);
                }
                0
            }
            WM_TOGGLE_QS => {
                toggle_qs_panel(cell, false);
                0
            }
            WM_RELOAD_LOOK if !is_left => {
                // Always refresh live Windows Personalization & DWM accent BEFORE rebuilding palettes
                // so switching to Windows Native immediately picks up restored Windows Blue / Light/Dark!
                let _ = rustwin_vram::win_visual::refresh_win_visual();
                let hl = cell.try_borrow_mut().map_or(0, |mut state| {
                    let _ = refresh_look_from_disk(&mut state.tel, true);
                    state.comfort_stamp = comfort_file_stamp();
                    state.cached_comfort = comfort::load_comfort_config();
                    let (next_theme, next_font) = if let Some(ref mut qs) = state.qs {
                        qs.sync_external_comfort()
                    } else {
                        (state.cached_comfort.ui_theme, state.cached_comfort.ui_font.clone())
                    };
                    state.ui_theme = next_theme;
                    state.ui_font = next_font;
                    state.dock_bg_col = detect_dock_backdrop_bg();
                    // Unconditionally refresh palette, fonts, OSD, Quick Settings & DWM chrome on BOTH wings.
                    state.apply_visual_state();
                    state.rebuild_layouts();
                    state.invalidate_wing_fingerprints();
                    state.hwnd_left
                });
                sync_bottom_wings(cell, true);
                let _ = InvalidateRect(hwnd, null(), 0);
                if hl != 0 {
                    let _ = InvalidateRect(hl, null(), 0);
                }
                0
            }
            WM_MOUSEMOVE => {
                let x = (lparam & 0xFFFF) as i16 as i32;
                let y = ((lparam >> 16) & 0xFFFF) as i16 as i32;
                let (need_track, has_hit, need_paint) = if let Ok(mut state) = cell.try_borrow_mut() {
                    let tracking = if is_left { &mut state.tracking_left } else { &mut state.tracking_right };
                    let track = !*tracking;
                    if track {
                        *tracking = true;
                    }
                    let pills = if is_left { &state.left_pills } else { &state.right_pills };
                    let hit = pills
                        .iter()
                        .find(|p| x >= p.rc.left && x <= p.rc.right && y >= p.rc.top && y <= p.rc.bottom)
                        .map(|p| p.id);
                    let hover_slot = if is_left { &mut state.hover_left } else { &mut state.hover_right };
                    let changed = hit != *hover_slot;
                    if changed {
                        *hover_slot = hit;
                        let _ = state.check_and_mark_wings_dirty();
                    }
                    (track, hit.is_some(), changed)
                } else {
                    (false, false, false)
                };
                if need_track {
                    let mut tme = TrackMouseEvent {
                        cb_size: size_of::<TrackMouseEvent>() as u32,
                        dw_flags: TME_LEAVE,
                        hwnd_track: hwnd,
                        dw_hover_time: 0,
                    };
                    let _ = TrackMouseEvent(&mut tme);
                }
                if has_hit {
                    let _ = SetCursor(LoadCursorW(0, IDC_HAND as *const u16));
                }
                if need_paint {
                    let _ = InvalidateRect(hwnd, null(), 0);
                }
                0
            }
            WM_MOUSELEAVE => {
                let need_paint = if let Ok(mut state) = cell.try_borrow_mut() {
                    let had = if is_left {
                        state.tracking_left = false;
                        state.hover_left.take().is_some()
                    } else {
                        state.tracking_right = false;
                        state.hover_right.take().is_some()
                    };
                    if had {
                        let _ = state.check_and_mark_wings_dirty();
                    }
                    had
                } else {
                    false
                };
                if need_paint {
                    let _ = InvalidateRect(hwnd, null(), 0);
                }
                0
            }
            WM_LBUTTONDOWN => {
                let x = (lparam & 0xFFFF) as i16 as i32;
                let y = ((lparam >> 16) & 0xFFFF) as i16 as i32;
                let hit = cell.try_borrow().ok().and_then(|state| {
                    (if is_left { &state.left_pills } else { &state.right_pills })
                        .iter()
                        .find(|p| x >= p.rc.left && x <= p.rc.right && y >= p.rc.top && y <= p.rc.bottom)
                        .map(|p| p.id)
                });
                if let Some(id) = hit {
                    handle_pill_click(id, is_left, cell);
                }
                0
            }
            WM_RBUTTONDOWN => {
                let x = (lparam & 0xFFFF) as i16 as i32;
                let y = ((lparam >> 16) & 0xFFFF) as i16 as i32;
                let (hit, hwnd_r) = cell
                    .try_borrow()
                    .ok()
                    .map(|state| {
                        let p = (if is_left { &state.left_pills } else { &state.right_pills })
                            .iter()
                            .find(|p| x >= p.rc.left && x <= p.rc.right && y >= p.rc.top && y <= p.rc.bottom)
                            .map(|p| p.id);
                        (p, state.hwnd_right)
                    })
                    .unwrap_or((None, 0));
                if let Some(id) = hit {
                    handle_pill_rclick(id);
                } else if hwnd_r != 0 {
                    let _ = PostMessageW(hwnd_r, taskbar_menu::WM_APP_TASKBAR_MENU, 0, 0);
                }
                0
            }
            WM_MOUSEWHEEL if !is_left => {
                if let Ok(mut state) = cell.try_borrow_mut() {
                    let delta = ((wparam >> 16) & 0xFFFF) as i16;
                    let step = if delta > 0 { 5 } else { -5 };
                    state.hw.adjust_volume_async(step);
                    let a = state.hw.snapshot().audio;
                    state.tel.audio = a;
                    state.last_audio = a;
                    if a.available
                        && let Some(ref mut osd) = state.osd
                    {
                        osd.show_volume(a.volume_pct, a.muted);
                    }
                }
                0
            }
            WM_QUERYENDSESSION => 1,
            WM_ENDSESSION => {
                if !is_left && wparam != 0 {
                    let _ = DestroyWindow(hwnd);
                }
                0
            }
            WM_CLOSE => {
                if is_left {
                    let hr = cell.try_borrow().map_or(0, |st| st.hwnd_right);
                    if hr != 0 {
                        let _ = PostMessageW(hr, WM_CLOSE, 0, 0);
                    } else {
                        let _ = DestroyWindow(hwnd);
                    }
                } else {
                    let _ = DestroyWindow(hwnd);
                }
                0
            }
            WM_DESTROY => {
                if is_left {
                    if let Ok(mut state) = cell.try_borrow_mut() {
                        state.hwnd_left = 0;
                    }
                } else {
                    taskbar_menu::uninstall_hook();
                    let _ = KillTimer(hwnd, TIMER_REFRESH_ID);
                    let _ = KillTimer(hwnd, TIMER_OSD_ID);
                    let (hl, mut watcher) = cell.try_borrow_mut().map_or((0, None), |mut st| {
                        (
                            std::mem::replace(&mut st.hwnd_left, 0),
                            st.osd_watcher.take(),
                        )
                    });
                    if let Some(ref mut w) = watcher {
                        w.shutdown();
                    }
                    if hl != 0 {
                        let _ = SetWindowLongPtrW(hl, GWLP_USERDATA, 0);
                        let _ = DestroyWindow(hl);
                    }
                    PostQuitMessage(0);
                }
                0
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }
}

fn main() {
    rustwin_vram::crash_guard::install("rustwin-bar");
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--stop") {
        for cls in [WINDOW_CLASS_RIGHT, WINDOW_CLASS_LEGACY_TOP] {
            let class_w = to_wide_nul(cls);
            unsafe {
                let existing = FindWindowW(class_w.as_ptr(), null());
                if existing != 0 {
                    let _ = PostMessageW(existing, WM_CLOSE, 0, 0);
                }
            }
        }
        return;
    }

    let toggle_qs_on_start = args.iter().any(|a| a == "--toggle-qs");
    if toggle_qs_on_start {
        for cls in [WINDOW_CLASS_RIGHT, WINDOW_CLASS_LEGACY_TOP] {
            let class_w = to_wide_nul(cls);
            unsafe {
                let existing = FindWindowW(class_w.as_ptr(), null());
                if existing != 0 {
                    let _ = PostMessageW(existing, WM_TOGGLE_QS, 0, 0);
                    return;
                }
            }
        }
    }

    if args.iter().any(|a| a == "--once-json") {
        let mut tel = BarTelemetry::default();
        refresh_telemetry(&mut tel, 0, 0);
        let safe_mode: String = tel
            .mode
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
            .collect();
        println!(
            "{{\"mode\":\"{}\",\"position\":\"bottom-taskbar\",\"vram_used_mib\":{},\"vram_total_mib\":{},\"ram_used_gb\":{:.1},\"c_free_gb\":{:.2},\"audio_pct\":{},\"muted\":{},\"bar_vram_mib\":0.0}}",
            safe_mode,
            tel.vram_used_mib,
            tel.vram_total_mib,
            tel.ram_used_gb,
            tel.c_free_gb,
            tel.audio.volume_pct,
            tel.audio.muted
        );
        return;
    }

    let Some(_mutex) = acquire_mutex() else {
        return;
    };
    let _ = std::fs::remove_file(data_dir().join("rustwin-bar.stop"));

    // Enable Per-Monitor DPI Awareness v2 BEFORE calling SPI_SETWORKAREA so physical monitor
    // pixel dimensions are always exact on 175% / 4K scaling!
    unsafe {
        let _ = SetProcessDpiAwarenessContext(-4isize);
    }
    // Free any top-bar work area left over from earlier versions so the top of screen is 100% clean
    release_legacy_top_workarea();

    let (ai_live, ai_stop) = spawn_ai_probe_thread();
    let mut tel = BarTelemetry::default();
    refresh_telemetry(&mut tel, 0, 0);

    unsafe {
        let hinst = GetModuleHandleW(null());
        let cls_r = to_wide_nul(WINDOW_CLASS_RIGHT);
        let cls_l = to_wide_nul(WINDOW_CLASS_LEFT);
        for cls in [&cls_r, &cls_l] {
            let wc = WndClassExW {
                cb_size: size_of::<WndClassExW>() as u32,
                style: CS_HREDRAW | CS_VREDRAW,
                lpfn_wnd_proc: wnd_proc,
                cb_cls_extra: 0,
                cb_wnd_extra: 0,
                h_instance: hinst,
                h_icon: 0,
                h_cursor: LoadCursorW(0, IDC_ARROW as *const u16),
                hbr_background: 0,
                lpsz_menu_name: null(),
                lpsz_class_name: cls.as_ptr(),
                h_icon_sm: 0,
            };
            let _ = RegisterClassExW(&wc);
        }

        let title_r = to_wide_nul("RustWin Taskbar Right");
        let title_l = to_wide_nul("RustWin Taskbar Left");
        let ex = WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE;
        // Create offscreen initially so no shell/hook can ever mistake them for a top-edge bar
        let hwnd_r = CreateWindowExW(ex, cls_r.as_ptr(), title_r.as_ptr(), WS_POPUP, -32000, -32000, 1, 1, 0, 0, hinst, null());
        let hwnd_l = CreateWindowExW(ex, cls_l.as_ptr(), title_l.as_ptr(), WS_POPUP, -32000, -32000, 1, 1, 0, 0, hinst, null());
        if hwnd_r == 0 || hwnd_l == 0 {
            if hwnd_r != 0 { let _ = DestroyWindow(hwnd_r); }
            if hwnd_l != 0 { let _ = DestroyWindow(hwnd_l); }
            ai_stop.store(true, Ordering::Relaxed);
            return;
        }

        let loaded_fonts = register_private_fonts();
        let init_cfg = comfort::load_comfort_config();
        let init_faces = resolve_fonts(init_cfg.ui_theme, &init_cfg.ui_font, loaded_fonts);
        let init_pal = init_cfg.ui_theme.palette();
        let init_comfort_stamp = comfort_file_stamp();
        let hw = hw_worker::HwWorker::spawn();
        let init_snap = hw.snapshot();
        let init_audio = init_snap.audio;
        let init_mic = init_snap.mic_muted;
        tel.audio = init_audio;
        let initial_border_enabled =
            !tel.mode.eq_ignore_ascii_case("stock") && tel.active_border_enabled;
        let init_mode = tel.mode.clone();
        let mut state = Box::new(BarState {
            hwnd_right: hwnd_r,
            hwnd_left: hwnd_l,
            tel,
            ai_live,
            hw: Arc::clone(&hw),
            osd_watcher: Some(OsdPushWatcher::spawn(hwnd_r)),
            osd: osd::FloatingOsd::create(init_cfg.ui_theme, init_faces),
            border: border::ActiveWindowBorder::create(
                initial_border_enabled,
                &init_mode,
                init_cfg.ui_theme,
                init_pal.accent,
            ),
            qs: quick_settings::QuickSettingsFlyout::create(init_faces, Arc::clone(&hw)),
            loaded_fonts,
            ui_theme: init_cfg.ui_theme,
            ui_font: init_cfg.ui_font.clone(),
            cached_comfort: init_cfg,
            comfort_stamp: init_comfort_stamp,
            pal: init_pal,
            faces: init_faces,
            last_audio: init_audio,
            mic_muted: init_mic,
            net_down_kbps: 0.0,
            net_up_kbps: 0.0,
            last_auto_window: None,
            gpu_hot_since: None,
            last_gpu_alert: None,
            active_desk: read_active_vdesk(),
            dpi: 96,
            layout: None,
            dock_attached: false,
            dock_bg_col: detect_dock_backdrop_bg(),
            left_rect: None,
            right_rect: None,
            fullscreen_yielded: false,
            hover_left: None,
            hover_right: None,
            tracking_left: false,
            tracking_right: false,
            left_pills: Vec::with_capacity(12),
            right_pills: Vec::with_capacity(8),
            last_left_fp: 0,
            last_right_fp: 0,
            left_buf: WingBuffer::empty(),
            right_buf: WingBuffer::empty(),
            font_ui: 0,
            font_mono: 0,
            font_brand: 0,
            brand_icon: 0,
            win_stock_icon: rustwin_vram::win_visual::OwnedStockIcon::load(
                rustwin_vram::win_visual::SIID_DESKTOPPC,
                true,
            ),
            osd_tick: 0,
        });
        let dpi = (GetDpiForWindow(hwnd_r) as i32).max(96);
        state.rebuild_fonts(dpi);
        state.brand_icon = load_brand_icon(state.scale(20).max(16));
        let init_dark = state.ui_theme.is_dark();
        apply_wing_dwm(hwnd_r, init_pal.border, false, init_dark);
        apply_wing_dwm(hwnd_l, init_pal.border, false, init_dark);

        let state_raw = Box::into_raw(Box::new(RefCell::new(*state)));
        let _ = SetWindowLongPtrW(hwnd_r, GWLP_USERDATA, state_raw as isize);
        let _ = SetWindowLongPtrW(hwnd_l, GWLP_USERDATA, state_raw as isize);

        sync_bottom_wings(&*state_raw, true);
        taskbar_menu::install_hook(hwnd_r);
        let _ = UpdateWindow(hwnd_r);
        let _ = UpdateWindow(hwnd_l);
        let _ = SetTimer(hwnd_r, TIMER_REFRESH_ID, 1500, null());
        let _ = SetTimer(hwnd_r, TIMER_OSD_ID, 160, null());
        if toggle_qs_on_start {
            let _ = PostMessageW(hwnd_r, WM_TOGGLE_QS, 0, 0);
        }

        let mut msg: Msg = zeroed();
        while GetMessageW(&mut msg, 0, 0, 0) > 0 {
            let _ = TranslateMessage(&msg);
            let _ = DispatchMessageW(&msg);
        }
        taskbar_menu::uninstall_hook();
        let _ = SetWindowLongPtrW(hwnd_r, GWLP_USERDATA, 0);
        let _ = SetWindowLongPtrW(hwnd_l, GWLP_USERDATA, 0);
        hw.shutdown();
        drop(Box::from_raw(state_raw));
        ai_stop.store(true, Ordering::Relaxed);
    }
}

fn comfort_file_stamp() -> Option<(std::time::SystemTime, u64)> {
    let meta = std::fs::metadata(data_dir().join("display-comfort.toml")).ok()?;
    Some((meta.modified().ok()?, meta.len()))
}

#[allow(clippy::too_many_arguments)]
fn build_left_pills_pure(
    width: i32,
    height: i32,
    dpi: i32,
    p: ThemePalette,
    active_desk: u8,
    bar_virtual_desktops: bool,
    night_on: bool,
    right_wing_visible: bool,
    vram_pct: u32,
    gpu_temp_c: Option<u32>,
    #[cfg(feature = "ai-ecosystem")] ai_online: u8,
    ru: bool,
) -> Vec<PillSlot> {
    let mut out = Vec::with_capacity(8);
    if width <= 0 || height <= 0 {
        return out;
    }
    let sc = |px: i32| (px * dpi.max(96) + 48) / 96;
    let pad = sc(4);
    let gap = sc(3);
    let pill_h = sc(34).min((height - sc(6)).max(18));
    let top = (height - pill_h) / 2;
    let bot = top + pill_h;
    let mut x = pad;

    // 1. RustWin Brand emblem pill (LMB: Command Palette, RMB: Hub Settings)
    let brand_w = sc(30);
    if x + brand_w > width - pad {
        return out;
    }
    out.push(PillSlot {
        id: PillId::Brand,
        rc: Rect { left: x, top, right: x + brand_w, bottom: bot },
        text: String::new(),
        color: p.accent,
        mono: false,
        active: false,
    });
    x += brand_w + gap;

    if bar_virtual_desktops {
        // Opt-in legacy Virtual Desktops (`1..4` or `1..6`), toggled from Quick Settings
        let desk_w = sc(20);
        let desk_gap = sc(2);
        let remaining_after_brand = width - x - pad;
        let max_desks: u8 = if remaining_after_brand >= desk_w * 6 + desk_gap * 5 { 6 } else { 4 };
        for d in 1..=max_desks {
            if x + desk_w > width - pad {
                break;
            }
            let act = active_desk == d;
            out.push(PillSlot {
                id: PillId::Desk(d),
                rc: Rect { left: x, top, right: x + desk_w, bottom: bot },
                text: d.to_string(),
                color: if act { p.accent_ink } else { p.muted },
                mono: true,
                active: act,
            });
            x += desk_w + desk_gap;
        }
        x += gap;
    } else if !right_wing_visible {
        // Primary everyday services when the right wing has no dock gap (typical Stage A dock):
        // Sized with generous horizontal padding for Onest-SemiBold & JetBrainsMono across 96..216 DPI.
        // 1. Quick Settings (`ПУЛЬТ` / `QUICK`) — Sound, Brightness, Night Light, Themes, RAM Rescue & Workspaces
        let qs_w = sc(52);
        if x + qs_w <= width - pad {
            out.push(PillSlot {
                id: PillId::QuickSettings,
                rc: Rect { left: x, top, right: x + qs_w, bottom: bot },
                text: match (ru, night_on) {
                    (true, true) => "ПУЛ·Н".into(),
                    (true, false) => "ПУЛЬТ".into(),
                    (false, true) => "QS·N".into(),
                    (false, false) => "QUICK".into(),
                },
                color: p.accent_ink,
                mono: false,
                active: true,
            });
            x += qs_w + gap;
        }

        // 2. Live compact GPU/VRAM pill -> LMB: Task Manager & Processes, RMB: VRAM Trim
        //    Compact `G 27°` / `G 16%` fits cleanly inside 52 DIPs with JetBrainsMono (no ellipsis at any DPI).
        let gpu_txt = match gpu_temp_c {
            Some(tc) if tc > 0 => format!("G {tc}°"),
            _ => format!("G {vram_pct}%"),
        };
        let gpu_col = if vram_pct >= 90 || gpu_temp_c.is_some_and(|t| t >= 83) {
            p.coral
        } else if vram_pct >= 75 || gpu_temp_c.is_some_and(|t| t >= 72) {
            p.accent
        } else {
            p.green
        };
        let gpu_w = sc(52);
        if x + gpu_w <= width - pad {
            out.push(PillSlot {
                id: PillId::Vram,
                rc: Rect { left: x, top, right: x + gpu_w, bottom: bot },
                text: gpu_txt,
                color: gpu_col,
                mono: true,
                active: false,
            });
            x += gpu_w + gap;
        }

        // 3. Snip / Instant Screen OCR (LMB: Snip & Annotate, RMB: Screen OCR)
        let snip_w = sc(50);
        if x + snip_w <= width - pad {
            out.push(PillSlot {
                id: PillId::SnipOcr,
                rc: Rect { left: x, top, right: x + snip_w, bottom: bot },
                text: if ru { "СНИП" } else { "OCR" }.into(),
                color: p.secondary,
                mono: false,
                active: false,
            });
            x += snip_w + gap;
        }

        // 4. RustWin Doctor / RAM Rescue (LMB: Hub Doctor tab, RMB: 1-click RAM Rescue)
        let doc_w = sc(62);
        if x + doc_w <= width - pad {
            out.push(PillSlot {
                id: PillId::Doctor,
                rc: Rect { left: x, top, right: x + doc_w, bottom: bot },
                text: if ru { "ДОКТОР" } else { "DOC" }.into(),
                color: p.green,
                mono: false,
                active: false,
            });
            x += doc_w + gap;
        }
    } else {
        // Right wing is visible (already carries `ПУЛЬТ`, `GPU`, `МИК`, `УВЕД`) ->
        // fill left wing with distinct non-duplicate daily utilities!
        let task_w = sc(64);
        if x + task_w <= width - pad {
            out.push(PillSlot {
                id: PillId::TaskMgr,
                rc: Rect { left: x, top, right: x + task_w, bottom: bot },
                text: if ru { "ЗАДАЧИ" } else { "TASKS" }.into(),
                color: p.text,
                mono: false,
                active: false,
            });
            x += task_w + gap;
        }

        let snip_w = sc(50);
        if x + snip_w <= width - pad {
            out.push(PillSlot {
                id: PillId::SnipOcr,
                rc: Rect { left: x, top, right: x + snip_w, bottom: bot },
                text: if ru { "СНИП" } else { "OCR" }.into(),
                color: p.secondary,
                mono: false,
                active: false,
            });
            x += snip_w + gap;
        }

        let doc_w = sc(62);
        if x + doc_w <= width - pad {
            out.push(PillSlot {
                id: PillId::Doctor,
                rc: Rect { left: x, top, right: x + doc_w, bottom: bot },
                text: if ru { "ДОКТОР" } else { "DOC" }.into(),
                color: p.green,
                mono: false,
                active: false,
            });
            x += doc_w + gap;
        }
    }

    // Optional DWM Window Switcher when extra room remains
    let win_w = sc(52);
    if x + win_w <= width - pad {
        out.push(PillSlot {
            id: PillId::Windows,
            rc: Rect { left: x, top, right: x + win_w, bottom: bot },
            text: if ru { "ОКНА" } else { "WINS" }.into(),
            color: p.secondary,
            mono: false,
            active: false,
        });
        x += win_w + gap;
    }

    #[cfg(feature = "ai-ecosystem")]
    {
        let ai_txt = if ai_online > 0 {
            format!("AI {ai_online}")
        } else {
            "AI".into()
        };
        let ai_w = sc(46);
        if x + ai_w <= width - pad {
            out.push(PillSlot {
                id: PillId::AiHub,
                rc: Rect { left: x, top, right: x + ai_w, bottom: bot },
                text: ai_txt,
                color: if ai_online > 0 { p.green } else { p.violet },
                mono: true,
                active: false,
            });
        }
    }
    #[cfg(not(feature = "ai-ecosystem"))]
    let _ = x;

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn win32_struct_sizes_match_win64() {
        assert_eq!(size_of::<WndClassExW>(), 80);
        assert_eq!(size_of::<TrackMouseEvent>(), 24);
        assert_eq!(rgb(0xE0, 0xA1, 0x34), 0x0034_A1E0);
    }

    #[test]
    fn fullscreen_predicate_distinguishes_borderless_games_from_maximized_windows() {
        let mon = Rect { left: 0, top: 0, right: 3840, bottom: 2160 };
        let full = Rect { left: 0, top: 0, right: 3840, bottom: 2160 };
        // Borderless fullscreen game/video -> TRUE
        assert!(is_window_fullscreen_rect(full, mon, WS_POPUP));
        // Maximized regular framed window covering monitor -> FALSE
        assert!(!is_window_fullscreen_rect(full, mon, WS_MAXIMIZE | WS_CAPTION | WS_THICKFRAME));
        // Normal maximized window stopping at Work.bottom=2077 -> FALSE
        let max_work = Rect { left: 0, top: 0, right: 3840, bottom: 2077 };
        assert!(!is_window_fullscreen_rect(max_work, mon, WS_POPUP));
    }

    #[test]
    fn skips_top_workarea_cleanup_when_stage_b_rustyfiles_owns_tray() {
        assert!(should_skip_top_workarea_cleanup(Some("rustyfiles.exe")));
        assert!(should_skip_top_workarea_cleanup(Some("RUSTYFILES.EXE")));
        assert!(!should_skip_top_workarea_cleanup(Some("explorer.exe")));
        assert!(!should_skip_top_workarea_cleanup(None));
    }

    #[test]
    fn preserves_win10_top_docked_taskbar_workarea() {
        let mon1 = Rect { left: 0, top: 0, right: 1920, bottom: 1080 };
        let mon2 = Rect { left: 1920, top: 0, right: 3840, bottom: 1080 };

        // Top-docked primary taskbar on mon1 -> preserve mon1, do not block mon2
        let top_tray1 = Rect { left: 0, top: 0, right: 1920, bottom: 40 };
        assert!(is_top_docked_tray_on_monitor(top_tray1, mon1));
        assert!(!is_top_docked_tray_on_monitor(top_tray1, mon2));

        // Top-docked secondary taskbar on mon2 -> preserve mon2, do not block mon1
        let top_tray2 = Rect { left: 1920, top: 0, right: 3840, bottom: 40 };
        assert!(is_top_docked_tray_on_monitor(top_tray2, mon2));
        assert!(!is_top_docked_tray_on_monitor(top_tray2, mon1));

        // Bottom, Left, Right taskbars must NOT be misclassified as top-docked
        let bottom_tray = Rect { left: 0, top: 1040, right: 1920, bottom: 1080 };
        let left_tray = Rect { left: 0, top: 0, right: 62, bottom: 1080 };
        let right_tray = Rect { left: 1858, top: 0, right: 1920, bottom: 1080 };
        assert!(!is_top_docked_tray_on_monitor(bottom_tray, mon1));
        assert!(!is_top_docked_tray_on_monitor(left_tray, mon1));
        assert!(!is_top_docked_tray_on_monitor(right_tray, mon1));
    }

    #[test]
    fn dual_look_mode_controls_stage_a_wings_and_active_border() {
        let work = SlotRect { left: 0, top: 0, right: 1920, bottom: 1032 };
        let classic = telemetry::parse_look_settings(
            "mode = \"workstation\"\nlook_mode = \"classic\"\nstage_a_floating_wings = true\nactive_border = true\n",
        );
        assert_eq!(classic.look_mode, LookMode::Classic);
        assert!(!classic.stage_a_floating_wings);
        assert!(!classic.active_border);
        let lay_classic = dock_slots::solve_bottom_slots(
            1920,
            1080,
            work,
            96,
            &[],
            classic.stage_a_floating_wings,
        );
        assert!(lay_classic.left_slot.is_none() && lay_classic.right_slot.is_none());

        let full = telemetry::parse_look_settings("mode = \"workstation\"\nlook_mode = \"full\"\n");
        assert_eq!(full.look_mode, LookMode::Full);
        assert!(full.stage_a_floating_wings);
        assert!(full.active_border);
        let lay_full = dock_slots::solve_bottom_slots(
            1920,
            1080,
            work,
            96,
            &[],
            full.stage_a_floating_wings,
        );
        assert!(lay_full.left_slot.is_some() && lay_full.right_slot.is_some());

        let hybrid = telemetry::parse_look_settings("mode = \"workstation\"\nlook_mode = \"hybrid\"\n");
        assert_eq!(hybrid.look_mode, LookMode::Hybrid);
        assert!(hybrid.stage_a_floating_wings);
        assert!(hybrid.active_border);
        let lay_hybrid = dock_slots::solve_bottom_slots(
            1920,
            1080,
            work,
            96,
            &[],
            hybrid.stage_a_floating_wings,
        );
        assert!(lay_hybrid.left_slot.is_some() && lay_hybrid.right_slot.is_some());
    }

    #[test]
    fn system_theme_wing_backdrop_always_uses_pal_bg_not_forced_dark() {
        let light_bg = rustwin_vram::win_visual::WIN_LIGHT_BG;
        let dark_bg = rustwin_vram::win_visual::WIN_DARK_BG;
        assert_eq!(
            wing_backdrop_color(UiTheme::System, true, DOCK_SOLID_DARK_BG, light_bg),
            light_bg
        );
        assert_eq!(
            wing_backdrop_color(UiTheme::System, false, DOCK_SOLID_DARK_BG, dark_bg),
            dark_bg
        );
        assert_eq!(
            wing_backdrop_color(UiTheme::SolarForge, true, DOCK_SOLID_DARK_BG, dark_bg),
            DOCK_SOLID_DARK_BG
        );
    }

    #[test]
    fn wing_fingerprint_is_stable_when_unchanged_and_detects_text_or_hover_changes() {
        let sr = Some(SlotRect { left: 1200, top: 1032, right: 1458, bottom: 1080 });
        let pills_a = vec![PillSlot {
            id: PillId::Vram,
            rc: Rect { left: 6, top: 7, right: 112, bottom: 41 },
            text: "GPU 48° 6.2G".into(),
            color: rgb(56, 224, 140),
            mono: true,
            active: false,
        }];
        let fp1 = compute_wing_fingerprint(
            sr,
            true,
            DOCK_SOLID_DARK_BG,
            UiTheme::SolarForge,
            "unbounded",
            96,
            None,
            &pills_a,
        );
        let fp2 = compute_wing_fingerprint(
            sr,
            true,
            DOCK_SOLID_DARK_BG,
            UiTheme::SolarForge,
            "unbounded",
            96,
            None,
            &pills_a,
        );
        assert_eq!(fp1, fp2, "identical wing state must yield identical fingerprint");

        // Hover change must invalidate
        let fp_hov = compute_wing_fingerprint(
            sr,
            true,
            DOCK_SOLID_DARK_BG,
            UiTheme::SolarForge,
            "unbounded",
            96,
            Some(PillId::Vram),
            &pills_a,
        );
        assert_ne!(fp1, fp_hov);

        // Text change (e.g. GPU temp / net speed change) must invalidate
        let mut pills_b = pills_a;
        pills_b[0].text = "GPU 49° 6.2G".into();
        let fp_txt = compute_wing_fingerprint(
            sr,
            true,
            DOCK_SOLID_DARK_BG,
            UiTheme::SolarForge,
            "unbounded",
            96,
            None,
            &pills_b,
        );
        assert_ne!(fp1, fp_txt);

        // Windows Native DWM accent / Light-Dark shift must invalidate System wing fingerprint
        struct OverrideReset;
        impl Drop for OverrideReset {
            fn drop(&mut self) {
                rustwin_vram::win_visual::set_test_visual_override(None);
            }
        }
        let _reset = OverrideReset;
        rustwin_vram::win_visual::set_test_visual_override(Some((
            false,
            false,
            rustwin_vram::win_visual::WIN_DEFAULT_ACCENT,
        )));
        let fp_win_dark = compute_wing_fingerprint(
            sr,
            false,
            DOCK_SOLID_DARK_BG,
            UiTheme::System,
            "system",
            96,
            None,
            &pills_b,
        );
        rustwin_vram::win_visual::set_test_visual_override(Some((
            true,
            true,
            rustwin_vram::win_visual::WIN_DEFAULT_ACCENT,
        )));
        let fp_win_light = compute_wing_fingerprint(
            sr,
            false,
            DOCK_SOLID_DARK_BG,
            UiTheme::System,
            "system",
            96,
            None,
            &pills_b,
        );
        assert_ne!(fp_win_dark, fp_win_light);
    }

    #[test]
    fn dock_backdrop_bg_prefers_data_dir_then_falls_back_to_stage_b_shell_settings() {
        let base = std::env::temp_dir().join(format!(
            "rustwin-bar-backdrop-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let primary = base.join("primary").join("settings.toml");
        let stage_b = base.join("shell").join("data").join("settings.toml");
        std::fs::create_dir_all(stage_b.parent().unwrap()).expect("mkdir stage_b");

        // Neither exists -> default DOCK_SOLID_DARK_BG
        assert_eq!(
            detect_dock_backdrop_bg_from_paths(&primary, Some(&stage_b)),
            DOCK_SOLID_DARK_BG
        );

        // Primary absent, Stage B shell settings has black + dock_bar_app_theme -> pure black (0)
        std::fs::write(&stage_b, "theme = \"black\"\ndock_bar_app_theme = true\n").expect("write stage_b");
        assert_eq!(
            detect_dock_backdrop_bg_from_paths(&primary, Some(&stage_b)),
            0x0000_0000
        );

        // Primary exists with non-black theme -> primary takes precedence over Stage B fallback
        std::fs::create_dir_all(primary.parent().unwrap()).expect("mkdir primary");
        std::fs::write(&primary, "theme = \"dark\"\ndock_bar_app_theme = true\n").expect("write primary");
        assert_eq!(
            detect_dock_backdrop_bg_from_paths(&primary, Some(&stage_b)),
            DOCK_SOLID_DARK_BG
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(feature = "ai-ecosystem")]
    #[test]
    fn ai_hub_pill_left_click_never_cold_starts_when_offline() {
        assert!(!ai_hub_click_should_focus_running(0));
        assert!(ai_hub_click_should_focus_running(1));
        assert!(ai_hub_click_should_focus_running(3));
    }

    #[test]
    fn left_wing_hides_virtual_desktops_by_default_and_fits_useful_services_across_dpis() {
        let pal = UiTheme::SolarForge.palette();
        for dpi in [96i32, 120, 144, 173, 216] {
            let sc = |px: i32| (px * dpi + 48) / 96;
            // Exact narrow Stage A dock gap (149 base units) with right wing hidden:
            // Must fit Brand + QuickSettings (`ПУЛЬТ`/`QUICK`) + live GPU pill with 0 desktops & 0 overlap!
            for ru in [true, false] {
                let w = sc(149);
                let h = sc(48);
                let pills = build_left_pills_pure(
                    w,
                    h,
                    dpi,
                    pal,
                    1,
                    false,
                    false,
                    false,
                    16,
                    Some(27),
                    #[cfg(feature = "ai-ecosystem")]
                    0,
                    ru,
                );
                assert_eq!(pills.len(), 3, "dpi={dpi} ru={ru}: expected 3 pills in 149u slot");
                assert_eq!(pills[0].id, PillId::Brand);
                assert_eq!(pills[1].id, PillId::QuickSettings);
                assert_eq!(pills[2].id, PillId::Vram);
                assert!(
                    pills.iter().all(|p| !matches!(p.id, PillId::Desk(_))),
                    "virtual desktops must be hidden from bar by default"
                );
                for win in pills.windows(2) {
                    assert!(win[0].rc.right < win[1].rc.left, "dpi={dpi}: pills overlap");
                }
                assert!(pills.last().unwrap().rc.right <= w - sc(4) + 1);
            }

            // Wide slot (344 base units) with right wing hidden: fits Brand + QS + GPU + Snip + Doctor + Wins
            let wide_pills = build_left_pills_pure(
                sc(344),
                sc(48),
                dpi,
                pal,
                1,
                false,
                false,
                false,
                42,
                Some(55),
                #[cfg(feature = "ai-ecosystem")]
                0,
                true,
            );
            assert!(wide_pills.iter().any(|p| p.id == PillId::SnipOcr));
            assert!(wide_pills.iter().any(|p| p.id == PillId::Doctor));
            assert!(wide_pills.iter().all(|p| !matches!(p.id, PillId::Desk(_))));

            // When right wing IS visible, left wing avoids duplicating QuickSettings/Vram and shows Tasks/Snip/Doctor
            let split_pills = build_left_pills_pure(
                sc(274),
                sc(48),
                dpi,
                pal,
                1,
                false,
                false,
                true,
                16,
                Some(27),
                #[cfg(feature = "ai-ecosystem")]
                0,
                true,
            );
            assert!(split_pills.iter().any(|p| p.id == PillId::TaskMgr));
            assert!(split_pills.iter().any(|p| p.id == PillId::SnipOcr));
            assert!(split_pills.iter().any(|p| p.id == PillId::Doctor));
            assert!(split_pills.iter().all(|p| p.id != PillId::QuickSettings));

            // Opt-in `bar_virtual_desktops = true` restores 1..4 (narrow) / 1..6 (wide) cleanly
            let opt_in_narrow = build_left_pills_pure(
                sc(149),
                sc(48),
                dpi,
                pal,
                2,
                true,
                false,
                false,
                16,
                Some(27),
                #[cfg(feature = "ai-ecosystem")]
                0,
                true,
            );
            assert_eq!(
                opt_in_narrow
                    .iter()
                    .filter(|p| matches!(p.id, PillId::Desk(_)))
                    .count(),
                4
            );
        }
    }
}
