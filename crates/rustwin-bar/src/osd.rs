//! Zero-VRAM Floating Cosmic OSD & Telemetry Toast Window for `rustwin-bar`.
//!
//! Displays non-intrusive, theme-synchronized floating pills for Volume, OS Mode,
//! Audio Output Switching, Auto Night Light, Theme switches, and GPU/NVMe alerts.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::ffi::{OsStr, c_void};
use std::fs;
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::ptr::null;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::telemetry::data_dir;
use crate::theme::{FontFaces, ThemePalette, UiTheme};

const CS_HREDRAW: u32 = 0x0002;
const CS_VREDRAW: u32 = 0x0001;
const WS_POPUP: u32 = 0x8000_0000;
const WS_EX_TOPMOST: u32 = 0x0000_0008;
const WS_EX_TRANSPARENT: u32 = 0x0000_0020;
const WS_EX_TOOLWINDOW: u32 = 0x0000_0080;
const WS_EX_LAYERED: u32 = 0x0008_0000;
const WS_EX_NOACTIVATE: u32 = 0x0800_0000;
const LWA_ALPHA: u32 = 0x0000_0002;
const MONITOR_DEFAULTTONEAREST: u32 = 2;
const SW_HIDE: i32 = 0;
const SW_SHOWNOACTIVATE: i32 = 4;
const HWND_TOPMOST: isize = -1;
const SWP_NOACTIVATE: u32 = 0x0010;
const SPI_GETWORKAREA: u32 = 0x0030;
const DWMWA_USE_IMMERSIVE_DARK_MODE_BEFORE_20H1: u32 = 19;
const DWMWA_USE_IMMERSIVE_DARK_MODE: u32 = 20;
const DWMWA_WINDOW_CORNER_PREFERENCE: u32 = 33;
const DWMWA_BORDER_COLOR: u32 = 34;
const DWMWCP_ROUND: u32 = 2;
const MAX_OSD_QUEUE: usize = 8;

const WM_PAINT: u32 = 0x000F;
const WM_ERASEBKGND: u32 = 0x0014;
const GWLP_USERDATA: i32 = -21;
const TRANSPARENT: i32 = 1;
const DT_LEFT: u32 = 0x0000;
const DT_RIGHT: u32 = 0x0002;
const DT_SINGLELINE: u32 = 0x0020;
const DT_END_ELLIPSIS: u32 = 0x0000_8000;
const DT_NOPREFIX: u32 = 0x0000_0800;
const SRCCOPY: u32 = 0x00CC_0020;
const CLEARTYPE_QUALITY: u32 = 5;
const FW_SEMIBOLD: i32 = 600;
const FW_BOLD: i32 = 700;
const PS_SOLID: i32 = 0;

const BASE_W: i32 = 400;
const BASE_H: i32 = 72;
const OSD_CLASS: &str = "RustWinCosmicOsdClass";

#[repr(C)]
#[derive(Clone, Copy)]
struct Rect {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
}

#[repr(C)]
struct OsdMonitorInfo {
    cb_size: u32,
    rc_monitor: Rect,
    rc_work: Rect,
    dw_flags: u32,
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
}

#[link(name = "user32")]
unsafe extern "system" {
    fn RegisterClassExW(lpwcx: *const WndClassExW) -> u16;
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
    fn DestroyWindow(hWnd: isize) -> i32;
    fn ShowWindow(hWnd: isize, nCmdShow: i32) -> i32;
    fn SetWindowPos(
        hWnd: isize,
        hWndInsertAfter: isize,
        x: i32,
        y: i32,
        cx: i32,
        cy: i32,
        uFlags: u32,
    ) -> i32;
    fn InvalidateRect(hWnd: isize, lpRect: *const Rect, bErase: i32) -> i32;
    fn BeginPaint(hWnd: isize, lpPaint: *mut PaintStruct) -> isize;
    fn EndPaint(hWnd: isize, lpPaint: *const PaintStruct) -> i32;
    fn SetWindowLongPtrW(hWnd: isize, nIndex: i32, dwNewLong: isize) -> isize;
    fn GetWindowLongPtrW(hWnd: isize, nIndex: i32) -> isize;
    fn GetDpiForWindow(hwnd: isize) -> u32;
    fn SystemParametersInfoW(uiAction: u32, uiParam: u32, pvParam: *mut c_void, fWinIni: u32) -> i32;
    fn SetLayeredWindowAttributes(hwnd: isize, crKey: u32, bAlpha: u8, dwFlags: u32) -> i32;
    fn GetForegroundWindow() -> isize;
    fn MonitorFromWindow(hwnd: isize, dwFlags: u32) -> isize;
    fn GetMonitorInfoW(hMonitor: isize, lpmi: *mut OsdMonitorInfo) -> i32;
    fn FillRect(hDC: isize, lprc: *const Rect, hbr: isize) -> i32;
    fn FrameRect(hDC: isize, lprc: *const Rect, hbr: isize) -> i32;
    fn DrawTextW(hdc: isize, lpchText: *const u16, cchText: i32, lprc: *mut Rect, format: u32) -> i32;
}

#[link(name = "shell32")]
unsafe extern "system" {
    fn SHQueryUserNotificationState(pquns: *mut i32) -> i32;
}

/// Official Windows shell query for fullscreen exclusive D3D games, fullscreen apps, and presentations.
/// `QUNS_BUSY = 2`, `QUNS_RUNNING_D3D_FULL_SCREEN = 3`, `QUNS_PRESENTATION_MODE = 4`.
pub fn is_system_fullscreen_busy() -> bool {
    let mut state: i32 = 0;
    let hr = unsafe { SHQueryUserNotificationState(&mut state) };
    hr == 0 && matches!(state, 2..=4)
}

fn active_monitor_work_area() -> Rect {
    unsafe {
        let fg = GetForegroundWindow();
        if fg != 0 {
            let hmon = MonitorFromWindow(fg, MONITOR_DEFAULTTONEAREST);
            if hmon != 0 {
                let mut mi: OsdMonitorInfo = zeroed();
                mi.cb_size = size_of::<OsdMonitorInfo>() as u32;
                if GetMonitorInfoW(hmon, &mut mi) != 0 {
                    return mi.rc_work;
                }
            }
        }
        let mut work = Rect { left: 0, top: 0, right: 1920, bottom: 1080 };
        let _ = SystemParametersInfoW(SPI_GETWORKAREA, 0, (&raw mut work).cast(), 0);
        work
    }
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
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

unsafe fn apply_immersive_dark_mode(hwnd: isize, dark: bool) {
    let flag: i32 = i32::from(dark);
    unsafe {
        let hr = DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            (&raw const flag).cast(),
            size_of::<i32>() as u32,
        );
        if hr < 0 {
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWA_USE_IMMERSIVE_DARK_MODE_BEFORE_20H1,
                (&raw const flag).cast(),
                size_of::<i32>() as u32,
            );
        }
    }
}

struct OsdInner {
    title: String,
    value: String,
    pct: Option<u32>,
    accent: u32,
    pal: ThemePalette,
    faces: FontFaces,
    dpi: i32,
    width: i32,
    height: i32,
    font_label: isize,
    font_val: isize,
}

impl OsdInner {
    fn scale(&self, px: i32) -> i32 {
        (px * self.dpi + 48) / 96
    }

    fn rebuild_fonts(&mut self, dpi: i32, faces: FontFaces) {
        self.destroy_fonts();
        self.dpi = dpi.max(96);
        self.faces = faces;
        let mk = |px: i32, weight: i32, face: &str| unsafe {
            let h = -((px * self.dpi + 48) / 96);
            let wf = to_wide_nul(face);
            CreateFontW(h, 0, 0, 0, weight, 0, 0, 0, 1, 0, 0, CLEARTYPE_QUALITY, 0, wf.as_ptr())
        };
        self.font_label = mk(13, FW_SEMIBOLD, self.faces.ui);
        self.font_val = mk(14, FW_BOLD, self.faces.mono);
    }

    fn destroy_fonts(&mut self) {
        unsafe {
            for f in [&mut self.font_label, &mut self.font_val] {
                if *f != 0 {
                    let _ = DeleteObject(*f);
                    *f = 0;
                }
            }
        }
    }
}

impl Drop for OsdInner {
    fn drop(&mut self) {
        self.destroy_fonts();
    }
}

unsafe extern "system" fn osd_wnd_proc(
    hwnd: isize,
    msg: u32,
    wparam: usize,
    lparam: isize,
) -> isize {
    unsafe {
        let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const RefCell<OsdInner>;
        if ptr.is_null() {
            return DefWindowProcW(hwnd, msg, wparam, lparam);
        }
        let cell = &*ptr;
        match msg {
            WM_ERASEBKGND => 1,
            WM_PAINT => {
                let Ok(st) = cell.try_borrow() else {
                    let mut ps: PaintStruct = zeroed();
                    let _ = BeginPaint(hwnd, &mut ps);
                    let _ = EndPaint(hwnd, &ps);
                    return 0;
                };
                let mut ps: PaintStruct = zeroed();
                let hdc = BeginPaint(hwnd, &mut ps);
                if hdc != 0 {
                    let w = st.width.max(1);
                    let h = st.height.max(1);
                    let mem_dc = CreateCompatibleDC(hdc);
                    let bmp = CreateCompatibleBitmap(hdc, w, h);
                    let old_bmp = SelectObject(mem_dc, bmp);
                    SetBkMode(mem_dc, TRANSPARENT);

                    let br_bg = CreateSolidBrush(st.pal.surface);
                    let br_trk = CreateSolidBrush(st.pal.track);
                    let br_acc = CreateSolidBrush(st.accent);
                    let pen_trk = CreatePen(PS_SOLID, 1, st.pal.border);
                    let pen_acc = CreatePen(PS_SOLID, 1, st.accent);

                    let full = Rect { left: 0, top: 0, right: w, bottom: h };
                    let _ = FillRect(mem_dc, &full, br_bg);
                    // Crisp top accent stripe (Orbital Cockpit signature)
                    let top_stripe = Rect { left: 0, top: 0, right: w, bottom: st.scale(3).max(2) };
                    let _ = FillRect(mem_dc, &top_stripe, br_acc);

                    let pad = st.scale(16);
                    let top_y = st.scale(14);
                    let row_h = st.scale(22);

                    let old_f = SelectObject(mem_dc, st.font_label);
                    if let Some(pct) = st.pct {
                        SetTextColor(mem_dc, st.pal.text);
                        let wl = to_wide_nul(&st.title);
                        let mut rc_l = Rect { left: pad, top: top_y, right: w - st.scale(174), bottom: top_y + row_h };
                        let _ = DrawTextW(mem_dc, wl.as_ptr(), (wl.len().saturating_sub(1)) as i32, &mut rc_l, DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);

                        let _ = SelectObject(mem_dc, st.font_val);
                        SetTextColor(mem_dc, st.accent);
                        let wv = to_wide_nul(&st.value);
                        let mut rc_v = Rect { left: w - st.scale(170), top: top_y, right: w - pad, bottom: top_y + row_h };
                        let _ = DrawTextW(mem_dc, wv.as_ptr(), (wv.len().saturating_sub(1)) as i32, &mut rc_v, DT_RIGHT | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
                        let _ = SelectObject(mem_dc, old_f);

                        let bar_y = st.scale(46);
                        let bar_h = st.scale(10);
                        let bar_r = st.scale(5);
                        let old_pen = SelectObject(mem_dc, pen_trk);
                        let old_br = SelectObject(mem_dc, br_trk);
                        let _ = RoundRect(mem_dc, pad, bar_y, w - pad, bar_y + bar_h, bar_r, bar_r);
                        let fill_w = (((w - pad * 2) as u64) * u64::from(pct.min(100)) / 100) as i32;
                        if fill_w >= st.scale(6) {
                            let _ = SelectObject(mem_dc, pen_acc);
                            let _ = SelectObject(mem_dc, br_acc);
                            let _ = RoundRect(mem_dc, pad, bar_y, pad + fill_w, bar_y + bar_h, bar_r, bar_r);
                        }
                        let _ = SelectObject(mem_dc, old_br);
                        let _ = SelectObject(mem_dc, old_pen);
                    } else {
                        // Two-line full-width Cosmic Carbon banner for intercepted Windows Toasts
                        let _ = SelectObject(mem_dc, st.font_val);
                        SetTextColor(mem_dc, st.accent);
                        let wl = to_wide_nul(&st.title);
                        let mut rc_l = Rect { left: pad, top: st.scale(10), right: w - pad, bottom: st.scale(30) };
                        let _ = DrawTextW(mem_dc, wl.as_ptr(), (wl.len().saturating_sub(1)) as i32, &mut rc_l, DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);

                        let _ = SelectObject(mem_dc, st.font_label);
                        SetTextColor(mem_dc, st.pal.text);
                        let wv = to_wide_nul(&st.value);
                        let mut rc_v = Rect { left: pad, top: st.scale(34), right: w - pad, bottom: h - st.scale(8) };
                        let _ = DrawTextW(mem_dc, wv.as_ptr(), (wv.len().saturating_sub(1)) as i32, &mut rc_v, DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
                        let _ = SelectObject(mem_dc, old_f);
                    }
                    if !rustwin_vram::nt_basis::is_windows_11() {
                        let _ = FrameRect(mem_dc, &full, br_acc);
                    }
                    let _ = BitBlt(hdc, 0, 0, w, h, mem_dc, 0, 0, SRCCOPY);

                    let _ = SelectObject(mem_dc, old_bmp);
                    let _ = DeleteObject(bmp);
                    let _ = DeleteDC(mem_dc);
                    let _ = DeleteObject(br_bg);
                    let _ = DeleteObject(br_trk);
                    let _ = DeleteObject(br_acc);
                    let _ = DeleteObject(pen_trk);
                    let _ = DeleteObject(pen_acc);
                    let _ = EndPaint(hwnd, &ps);
                }
                0
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }
}

enum QueuedOsd {
    Intercepted {
        app_title: String,
        message: String,
        detail_level: String,
        accent: u32,
    },
    Banner {
        title: String,
        value: String,
        pct: Option<u32>,
        accent: u32,
        duration_ms: u64,
    },
}

pub struct FloatingOsd {
    hwnd: isize,
    inner: *mut RefCell<OsdInner>,
    hide_at: Option<Instant>,
    fullscreen_suppressed: bool,
    last_border_col: u32,
    queue: VecDeque<QueuedOsd>,
}

impl FloatingOsd {
    pub fn create(theme: UiTheme, faces: FontFaces) -> Option<Self> {
        let pal = theme.palette();
        unsafe {
            let hinst = GetModuleHandleW(null());
            let cls_w = to_wide_nul(OSD_CLASS);
            let wc = WndClassExW {
                cb_size: size_of::<WndClassExW>() as u32,
                style: CS_HREDRAW | CS_VREDRAW,
                lpfn_wnd_proc: osd_wnd_proc,
                cb_cls_extra: 0,
                cb_wnd_extra: 0,
                h_instance: hinst,
                h_icon: 0,
                h_cursor: 0,
                hbr_background: 0,
                lpsz_menu_name: null(),
                lpsz_class_name: cls_w.as_ptr(),
                h_icon_sm: 0,
            };
            let _ = RegisterClassExW(&wc);

            let title_w = to_wide_nul("RustWin OSD");
            // WS_EX_LAYERED | WS_EX_TRANSPARENT ensures mouse clicks ALWAYS pass straight through OSD!
            let hwnd = CreateWindowExW(
                WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_LAYERED | WS_EX_TRANSPARENT,
                cls_w.as_ptr(),
                title_w.as_ptr(),
                WS_POPUP,
                0,
                0,
                BASE_W,
                BASE_H,
                0,
                0,
                hinst,
                null(),
            );
            if hwnd == 0 {
                return None;
            }
            let _ = SetLayeredWindowAttributes(hwnd, 0, 245, LWA_ALPHA);
            apply_immersive_dark_mode(hwnd, theme.is_dark());
            let corner = DWMWCP_ROUND;
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWA_WINDOW_CORNER_PREFERENCE,
                (&raw const corner).cast(),
                size_of::<u32>() as u32,
            );
            let border = pal.accent;
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWA_BORDER_COLOR,
                (&raw const border).cast(),
                size_of::<u32>() as u32,
            );

            let mut inner = OsdInner {
                title: String::new(),
                value: String::new(),
                pct: None,
                accent: pal.secondary,
                pal,
                faces,
                dpi: 96,
                width: BASE_W,
                height: BASE_H,
                font_label: 0,
                font_val: 0,
            };
            let dpi = (GetDpiForWindow(hwnd) as i32).max(96);
            inner.rebuild_fonts(dpi, faces);
            let raw = Box::into_raw(Box::new(RefCell::new(inner)));
            let _ = SetWindowLongPtrW(hwnd, GWLP_USERDATA, raw as isize);

            Some(Self {
                hwnd,
                inner: raw,
                hide_at: None,
                fullscreen_suppressed: false,
                last_border_col: border,
                queue: VecDeque::with_capacity(MAX_OSD_QUEUE),
            })
        }
    }

    pub fn set_fullscreen_suppressed(&mut self, suppressed: bool) {
        self.fullscreen_suppressed = suppressed;
        if suppressed && self.hide_at.is_some() {
            self.hide_at = None;
            self.queue.clear();
            unsafe {
                let _ = ShowWindow(self.hwnd, SW_HIDE);
            }
        }
    }

    fn blocked_by_fullscreen(&self) -> bool {
        self.fullscreen_suppressed || is_system_fullscreen_busy()
    }

    fn apply_border_if_changed(&mut self, col: u32) {
        if col != self.last_border_col {
            self.last_border_col = col;
            unsafe {
                let _ = DwmSetWindowAttribute(
                    self.hwnd,
                    DWMWA_BORDER_COLOR,
                    (&raw const col).cast(),
                    size_of::<u32>() as u32,
                );
            }
        }
    }

    pub fn update_style(&mut self, theme: UiTheme, faces: FontFaces) {
        let pal = theme.palette();
        unsafe {
            if let Ok(mut inner) = (*self.inner).try_borrow_mut() {
                inner.pal = pal;
                if inner.faces != faces {
                    let dpi = inner.dpi;
                    inner.rebuild_fonts(dpi, faces);
                }
            }
            apply_immersive_dark_mode(self.hwnd, theme.is_dark());
        }
        self.apply_border_if_changed(pal.accent);
        if self.hide_at.is_some() {
            unsafe {
                let _ = InvalidateRect(self.hwnd, null(), 0);
            }
        }
    }

    pub fn show_volume(&mut self, pct: u32, muted: bool) {
        let Ok(pal) = (unsafe { (*self.inner).try_borrow().map(|i| i.pal) }) else {
            return;
        };
        let ru = rustwin_vram::paths::is_ui_russian();
        if muted {
            self.show_toast(
                if ru { "ЗВУК ВЫКЛЮЧЕН" } else { "SOUND MUTED" },
                "MUTE",
                Some(0),
                pal.coral,
                1500,
            );
        } else {
            self.show_toast(
                if ru { "ГРОМКОСТЬ" } else { "VOLUME" },
                &format!("{pct}%"),
                Some(pct),
                pal.secondary,
                1500,
            );
        }
    }

    #[allow(dead_code)]
    pub fn show_mode(&mut self, mode: &str) {
        let Ok(pal) = (unsafe { (*self.inner).try_borrow().map(|i| i.pal) }) else {
            return;
        };
        let ru = rustwin_vram::paths::is_ui_russian();
        let up = mode.to_ascii_uppercase();
        let col = if mode.eq_ignore_ascii_case("compute") { pal.secondary } else { pal.accent };
        self.show_toast(
            if ru { "РЕЖИМ RUSTWIN OS" } else { "RUSTWIN OS MODE" },
            &up,
            Some(100),
            col,
            1800,
        );
    }

    /// Enqueues an intercepted Windows Toast into the FIFO OSD ring so rapid bursts never drop events.
    pub fn enqueue_intercepted_toast(&mut self, app_title: &str, message: &str, detail_level: &str, accent: u32) {
        if self.blocked_by_fullscreen() {
            return;
        }
        if self.hide_at.is_some() {
            if self.queue.len() >= MAX_OSD_QUEUE {
                self.queue.pop_front();
            }
            self.queue.push_back(QueuedOsd::Intercepted {
                app_title: app_title.to_string(),
                message: message.to_string(),
                detail_level: detail_level.to_string(),
                accent,
            });
        } else {
            self.show_intercepted_toast(app_title, message, detail_level, accent);
        }
    }

    /// Enqueues a regular banner toast into the FIFO OSD ring so burst alerts play sequentially.
    pub fn enqueue_banner(&mut self, title: &str, value: &str, pct: Option<u32>, accent: u32, duration_ms: u64) {
        if self.blocked_by_fullscreen() {
            return;
        }
        if self.hide_at.is_some() {
            if self.queue.len() >= MAX_OSD_QUEUE {
                self.queue.pop_front();
            }
            self.queue.push_back(QueuedOsd::Banner {
                title: title.to_string(),
                value: value.to_string(),
                pct,
                accent,
                duration_ms,
            });
        } else {
            self.show_toast(title, value, pct, accent, duration_ms);
        }
    }

    /// Renders an already-persisted, policy-approved Windows Toast notification from `rustwind`
    /// without re-appending it to `notifications.tsv`.
    pub fn show_intercepted_toast(&mut self, app_title: &str, message: &str, detail_level: &str, accent: u32) {
        if self.blocked_by_fullscreen() {
            return;
        }
        let (base_w, base_h, eff_dur) = match detail_level {
            "compact" => (360, 64, 1800u64),
            "expanded" => (490, 74, 4000u64),
            _ => (420, 68, 2800u64),
        };
        let Ok((w, h, bottom_gap)) = (unsafe {
            (*self.inner).try_borrow_mut().map(|mut inner| {
                inner.title.clear();
                inner.title.push_str(app_title);
                inner.value.clear();
                inner.value.push_str(message);
                inner.pct = None;
                inner.accent = accent;

                let dpi = (GetDpiForWindow(self.hwnd) as i32).max(96);
                if dpi != inner.dpi {
                    let f = inner.faces;
                    inner.rebuild_fonts(dpi, f);
                }
                let w = inner.scale(base_w);
                let h = inner.scale(base_h);
                inner.width = w;
                inner.height = h;
                (w, h, inner.scale(20))
            })
        }) else {
            return;
        };

        self.apply_border_if_changed(accent);
        unsafe {
            let work = active_monitor_work_area();
            let x = (work.right - w - bottom_gap).max(work.left + 16);
            let y = (work.bottom - h - bottom_gap).max(work.top + 16);
            let _ = SetWindowPos(self.hwnd, HWND_TOPMOST, x, y, w, h, SWP_NOACTIVATE);
            let _ = ShowWindow(self.hwnd, SW_SHOWNOACTIVATE);
            let _ = InvalidateRect(self.hwnd, null(), 0);
        }
        self.hide_at = Some(Instant::now() + Duration::from_millis(eff_dur));
    }

    pub fn show_toast(&mut self, title: &str, value: &str, pct: Option<u32>, accent: u32, duration_ms: u64) {
        let source = if title.contains("RTX") || title.contains("GPU") || title.contains("VRAM") {
            "GPU Guard"
        } else {
            "RustWin OS"
        };
        let (suppressed, detail_level) = read_osd_policy(source);
        if duration_ms >= 1800 {
            let Ok(pal) = (unsafe { (*self.inner).try_borrow().map(|i| i.pal) }) else {
                return;
            };
            let sev = if accent == pal.coral {
                "warn"
            } else if accent == pal.green {
                "ok"
            } else {
                "info"
            };
            append_os_notification(sev, source, title, value);
        }
        // Never pop visual OSD over fullscreen games/videos, and honor DND + per-source mute strictly.
        if self.blocked_by_fullscreen() || (suppressed && duration_ms >= 1800) {
            return;
        }
        let (base_w, base_h, eff_dur, show_pct) = osd_toast_dimensions(detail_level, duration_ms, pct);
        let Ok((w, h, bottom_gap)) = (unsafe {
            (*self.inner).try_borrow_mut().map(|mut inner| {
                inner.title.clear();
                inner.title.push_str(title);
                inner.value.clear();
                inner.value.push_str(value);
                inner.pct = show_pct;
                inner.accent = accent;

                let dpi = (GetDpiForWindow(self.hwnd) as i32).max(96);
                if dpi != inner.dpi {
                    let f = inner.faces;
                    inner.rebuild_fonts(dpi, f);
                }
                let w = inner.scale(base_w);
                let h = inner.scale(base_h);
                inner.width = w;
                inner.height = h;
                (w, h, inner.scale(20))
            })
        }) else {
            return;
        };

        self.apply_border_if_changed(accent);
        unsafe {
            let work = active_monitor_work_area();
            let x = (work.right - w - bottom_gap).max(work.left + 16);
            let y = (work.bottom - h - bottom_gap).max(work.top + 16);
            let _ = SetWindowPos(self.hwnd, HWND_TOPMOST, x, y, w, h, SWP_NOACTIVATE);
            let _ = ShowWindow(self.hwnd, SW_SHOWNOACTIVATE);
            let _ = InvalidateRect(self.hwnd, null(), 0);
        }
        self.hide_at = Some(Instant::now() + Duration::from_millis(eff_dur.max(800)));
    }

    pub fn tick_hide(&mut self) {
        if let Some(deadline) = self.hide_at
            && Instant::now() >= deadline
        {
            self.hide_at = None;
            while let Some(next) = self.queue.pop_front() {
                match next {
                    QueuedOsd::Intercepted {
                        app_title,
                        message,
                        detail_level,
                        accent,
                    } => self.show_intercepted_toast(&app_title, &message, &detail_level, accent),
                    QueuedOsd::Banner {
                        title,
                        value,
                        pct,
                        accent,
                        duration_ms,
                    } => self.show_toast(&title, &value, pct, accent, duration_ms),
                }
                // Stop draining once a queued item actually displayed (non-suppressed).
                if self.hide_at.is_some() {
                    return;
                }
            }
            unsafe {
                let _ = ShowWindow(self.hwnd, SW_HIDE);
            }
        }
    }
}

impl Drop for FloatingOsd {
    fn drop(&mut self) {
        if self.hwnd != 0 {
            unsafe {
                let _ = SetWindowLongPtrW(self.hwnd, GWLP_USERDATA, 0);
                let _ = DestroyWindow(self.hwnd);
            }
            self.hwnd = 0;
        }
        if !self.inner.is_null() {
            unsafe {
                drop(Box::from_raw(self.inner));
            }
            self.inner = std::ptr::null_mut();
        }
    }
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

pub fn is_dnd_enabled() -> bool {
    let raw = fs::read_to_string(data_dir().join("notify-policy.tsv")).unwrap_or_default();
    for line in raw.lines() {
        let mut parts = line.split('\t');
        if parts.next() == Some("dnd") {
            return parts
                .next()
                .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1");
        }
    }
    false
}

/// Atomically consumes a one-shot OSD trigger written by `rustwin audio mic` / `rustwin notify dnd`.
pub fn take_external_osd_trigger() -> Option<(String, String, u32, String)> {
    let path = data_dir().join("osd-trigger.tsv");
    let raw = fs::read_to_string(&path).ok()?;
    let _ = fs::remove_file(&path);
    let line = raw.lines().find(|l| !l.trim().is_empty())?;
    let parts: Vec<&str> = line.split('\t').collect();
    if parts.len() < 4 {
        return None;
    }
    let pct = parts[2].parse::<u32>().unwrap_or(100).min(100);
    Some((
        parts[0].to_string(),
        parts[1].to_string(),
        pct,
        parts[3].to_string(),
    ))
}

fn read_osd_policy(source: &str) -> (bool, &'static str) {
    let raw = fs::read_to_string(data_dir().join("notify-policy.tsv")).unwrap_or_default();
    let mut dnd = false;
    let mut muted = false;
    let mut detail: &'static str = "normal";
    for line in raw.lines() {
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.split('\t').collect();
        if parts.len() >= 2 && parts[0] == "dnd" {
            dnd = parts[1].eq_ignore_ascii_case("true") || parts[1] == "1";
        } else if parts.len() >= 5 && parts[0] == "source" && parts[1].eq_ignore_ascii_case(source) {
            muted = parts[2].eq_ignore_ascii_case("true") || parts[2] == "1";
            detail = match parts[4].trim().to_ascii_lowercase().as_str() {
                "compact" => "compact",
                "expanded" => "expanded",
                _ => "normal",
            };
        }
    }
    (dnd || muted, detail)
}

fn append_os_notification(severity: &str, source: &str, title: &str, detail: &str) {
    static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let _lock = rustwin_vram::wpn_toast::lock_notifications_tsv();
    let dir = data_dir();
    let _ = fs::create_dir_all(&dir);
    let path = dir.join("notifications.tsv");
    let raw = fs::read_to_string(&path).unwrap_or_default();
    let mut lines: Vec<String> = raw
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .map(String::from)
        .collect();
    let next_id = lines
        .last()
        .and_then(|l| l.split('\t').next())
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0)
        .saturating_add(1);
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    lines.push(format!(
        "{next_id}\t{ts}\t{severity}\t{}\t{}\t{}",
        tsv_esc(source),
        tsv_esc(title),
        tsv_esc(detail)
    ));
    if lines.len() > 100 {
        let drop_n = lines.len() - 100;
        lines.drain(0..drop_n);
    }
    let body = format!("# id\tts_epoch\tseverity\tsource\ttitle\tdetail\n{}\n", lines.join("\n"));
    let seq = TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = dir.join(format!("notifications.{}.{seq}.tmp", std::process::id()));
    if fs::write(&tmp, body).is_ok() && fs::rename(&tmp, &path).is_err() {
        let _ = fs::remove_file(&tmp);
    }
}

fn osd_toast_dimensions(
    detail_level: &str,
    duration_ms: u64,
    pct: Option<u32>,
) -> (i32, i32, u64, Option<u32>) {
    match detail_level {
        "compact" => (400, 64, duration_ms.min(1400), None),
        "expanded" => (460, 84, duration_ms.max(3600), pct),
        _ => (BASE_W, BASE_H, duration_ms, pct),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn osd_compact_and_normal_dimensions_prevent_russian_clipping() {
        let (cw, ch, _, cpct) = osd_toast_dimensions("compact", 2400, Some(50));
        assert_eq!(cw, 400);
        assert_eq!(ch, 64);
        assert_eq!(cpct, None);

        let (nw, nh, _, npct) = osd_toast_dimensions("normal", 1800, Some(80));
        assert_eq!(nw, 400);
        assert_eq!(nh, 72);
        assert_eq!(npct, Some(80));
    }
}
