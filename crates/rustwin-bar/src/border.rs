//! Zero-VRAM Native Win32 Cosmic Carbon Active Window Border (`tacky-borders` class).
//!
//! Renders a crisp 2 px rounded Solar Amber (`#E0A134`, or Solar Cyan `#32E6F2` in `compute` mode)
//! click-through hollow frame around the focused non-maximized window via `WS_EX_LAYERED |
//! WS_EX_TRANSPARENT` + `LWA_COLORKEY` and `SetWinEventHook(WINEVENT_OUTOFCONTEXT)`.
//! Automatically hides during window drag/resize (`MOVESIZESTART`), on maximized/fullscreen/desktop
//! windows, and in `stock` mode (`active_border = false` in `rustwin-os.toml` disables it).

use std::cell::RefCell;
use std::ffi::{OsStr, c_void};
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::ptr::null;
use std::sync::atomic::{AtomicIsize, Ordering};

const CS_HREDRAW: u32 = 0x0002;
const CS_VREDRAW: u32 = 0x0001;
const WS_POPUP: u32 = 0x8000_0000;
const WS_THICKFRAME: u32 = 0x0004_0000;
const WS_MAXIMIZE: u32 = 0x0100_0000;
const WS_EX_TRANSPARENT: u32 = 0x0000_0020;
const WS_EX_TOOLWINDOW: u32 = 0x0000_0080;
const WS_EX_LAYERED: u32 = 0x0008_0000;
const WS_EX_NOACTIVATE: u32 = 0x0800_0000;
const LWA_COLORKEY: u32 = 0x0000_0001;

const SW_HIDE: i32 = 0;
const SW_SHOWNOACTIVATE: i32 = 4;
const HWND_TOP: isize = 0;
const GW_HWNDPREV: u32 = 3;
const GWL_STYLE: i32 = -16;
const GWLP_USERDATA: i32 = -21;
const SWP_NOACTIVATE: u32 = 0x0010;
const MONITOR_DEFAULTTONEAREST: u32 = 2;
const DWMWA_EXTENDED_FRAME_BOUNDS: u32 = 9;
const DWMWA_CLOAKED: u32 = 14;

const WM_PAINT: u32 = 0x000F;
const WM_ERASEBKGND: u32 = 0x0014;
const WM_BORDER_SYNC: u32 = 0x8002; // WM_APP + 2
const WM_BORDER_HIDE: u32 = 0x8003; // WM_APP + 3

const WINEVENT_OUTOFCONTEXT: u32 = 0x0000;
const WINEVENT_SKIPOWNPROCESS: u32 = 0x0002;
const EVENT_SYSTEM_FOREGROUND: u32 = 0x0003;
const EVENT_SYSTEM_MOVESIZESTART: u32 = 0x000A;
const EVENT_SYSTEM_MOVESIZEEND: u32 = 0x000B;
const EVENT_SYSTEM_MINIMIZESTART: u32 = 0x0016;
const EVENT_OBJECT_LOCATIONCHANGE: u32 = 0x800B;

const SRCCOPY: u32 = 0x00CC_0020;
const PS_SOLID: i32 = 0;
const BORDER_CLASS: &str = "RustWinActiveBorderClass";

const fn rgb(r: u8, g: u8, b: u8) -> u32 {
    (r as u32) | ((g as u32) << 8) | ((b as u32) << 16)
}
const COL_KEY: u32 = rgb(255, 0, 255); // Pure magenta key -> 100% transparent interior
const COL_AMBER: u32 = rgb(224, 161, 52);
const COL_CYAN: u32 = rgb(50, 230, 242);

static BORDER_HWND: AtomicIsize = AtomicIsize::new(0);

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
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
    fn SetLayeredWindowAttributes(hwnd: isize, crKey: u32, bAlpha: u8, dwFlags: u32) -> i32;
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
    fn GetWindowLongW(hWnd: isize, nIndex: i32) -> i32;
    fn GetForegroundWindow() -> isize;
    fn GetWindow(hWnd: isize, uCmd: u32) -> isize;
    fn IsWindow(hWnd: isize) -> i32;
    fn IsWindowVisible(hWnd: isize) -> i32;
    fn IsIconic(hWnd: isize) -> i32;
    fn GetClassNameW(hWnd: isize, lpClassName: *mut u16, nMaxCount: i32) -> i32;
    fn GetDpiForWindow(hwnd: isize) -> u32;
    fn MonitorFromWindow(hwnd: isize, dwFlags: u32) -> isize;
    fn GetMonitorInfoW(hMonitor: isize, lpmi: *mut MonitorInfo) -> i32;
    fn PostMessageW(hWnd: isize, msg: u32, wParam: usize, lParam: isize) -> i32;
    fn FillRect(hDC: isize, lprc: *const Rect, hbr: isize) -> i32;
    fn SetWinEventHook(
        eventMin: u32,
        eventMax: u32,
        hmodWinEventProc: isize,
        pfnWinEventProc: unsafe extern "system" fn(isize, u32, isize, i32, i32, u32, u32),
        idProcess: u32,
        idThread: u32,
        dwFlags: u32,
    ) -> isize;
    fn UnhookWinEvent(hWinEventHook: isize) -> i32;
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

fn to_wide_nul(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

struct BorderInner {
    width: i32,
    height: i32,
    dpi: i32,
    accent: u32,
    enabled: bool,
    dragging: bool,
    visible: bool,
    last_rc: Rect,
}

unsafe extern "system" fn win_event_cb(
    _hook: isize,
    event: u32,
    hwnd: isize,
    id_object: i32,
    id_child: i32,
    _thread: u32,
    _time: u32,
) {
    let b_hwnd = BORDER_HWND.load(Ordering::Acquire);
    if b_hwnd == 0 {
        return;
    }
    unsafe {
        match event {
            EVENT_SYSTEM_MOVESIZESTART if hwnd != 0 && hwnd == GetForegroundWindow() => {
                let _ = PostMessageW(b_hwnd, WM_BORDER_HIDE, 1, 0);
            }
            EVENT_SYSTEM_MINIMIZESTART if hwnd != 0 && hwnd == GetForegroundWindow() => {
                let _ = PostMessageW(b_hwnd, WM_BORDER_HIDE, 0, 0);
            }
            EVENT_SYSTEM_FOREGROUND | EVENT_SYSTEM_MOVESIZEEND => {
                let _ = PostMessageW(b_hwnd, WM_BORDER_SYNC, 1, 0);
            }
            EVENT_OBJECT_LOCATIONCHANGE
                if id_object == 0 && id_child == 0 && hwnd != 0 && hwnd == GetForegroundWindow() =>
            {
                let _ = PostMessageW(b_hwnd, WM_BORDER_SYNC, 0, 0);
            }
            _ => {}
        }
    }
}

fn should_decorate_window(fg: isize, own_border: isize) -> Option<Rect> {
    if fg == 0 || fg == own_border {
        return None;
    }
    unsafe {
        if IsWindow(fg) == 0 || IsWindowVisible(fg) == 0 || IsIconic(fg) != 0 {
            return None;
        }
        let style = GetWindowLongW(fg, GWL_STYLE) as u32;
        if (style & WS_MAXIMIZE) != 0 || (style & WS_THICKFRAME) == 0 {
            return None;
        }
        let mut cloaked: u32 = 0;
        if DwmGetWindowAttribute(
            fg,
            DWMWA_CLOAKED,
            (&raw mut cloaked).cast(),
            size_of::<u32>() as u32,
        ) == 0
            && cloaked != 0
        {
            return None;
        }
        let mut cls = [0u16; 64];
        let n = GetClassNameW(fg, cls.as_mut_ptr(), cls.len() as i32);
        if n > 0 {
            let name = String::from_utf16_lossy(&cls[..n as usize]);
            if matches!(
                name.as_str(),
                "Progman"
                    | "WorkerW"
                    | "Shell_TrayWnd"
                    | "RustWinBarRightClass"
            | "RustWinTopBarClass"
                    | "RustWinBarLeftClass"
                    | "RustWinPaletteClass"
                    | "RustWinCosmicOsdClass"
                    | "RustWinActiveBorderClass"
                    | "RustWinQuickSettingsClass"
            ) {
                return None;
            }
        }

        let mut ext: Rect = zeroed();
        if DwmGetWindowAttribute(
            fg,
            DWMWA_EXTENDED_FRAME_BOUNDS,
            (&raw mut ext).cast(),
            size_of::<Rect>() as u32,
        ) != 0
        {
            return None;
        }
        let w = ext.right - ext.left;
        let h = ext.bottom - ext.top;
        if w < 160 || h < 120 {
            return None;
        }

        // Skip fullscreen windows covering entire monitor (with 2 px borderless tolerance)
        let hmon = MonitorFromWindow(fg, MONITOR_DEFAULTTONEAREST);
        if hmon != 0 {
            let mut mi: MonitorInfo = zeroed();
            mi.cb_size = size_of::<MonitorInfo>() as u32;
            if GetMonitorInfoW(hmon, &mut mi) != 0
                && ext.left <= mi.rc_monitor.left + 2
                && ext.top <= mi.rc_monitor.top + 2
                && ext.right >= mi.rc_monitor.right - 2
                && ext.bottom >= mi.rc_monitor.bottom - 2
            {
                return None;
            }
        }
        Some(ext)
    }
}

unsafe fn sync_border_now(hwnd: isize, cell: &RefCell<BorderInner>) {
    unsafe {
        let Ok((enabled, dragging)) = cell.try_borrow().map(|st| (st.enabled, st.dragging)) else {
            return;
        };
        if !enabled || dragging {
            let need_hide = cell
                .try_borrow_mut()
                .ok()
                .is_some_and(|mut st| std::mem::replace(&mut st.visible, false));
            if need_hide {
                let _ = ShowWindow(hwnd, SW_HIDE);
            }
            return;
        }

        let fg = GetForegroundWindow();
        let Some(ext) = should_decorate_window(fg, hwnd) else {
            let need_hide = cell
                .try_borrow_mut()
                .ok()
                .is_some_and(|mut st| std::mem::replace(&mut st.visible, false));
            if need_hide {
                let _ = ShowWindow(hwnd, SW_HIDE);
            }
            return;
        };

        let dpi = (GetDpiForWindow(fg) as i32).max(96);
        let pad = ((2 * dpi) + 48) / 96;
        let target = Rect {
            left: ext.left - pad,
            top: ext.top - pad,
            right: ext.right + pad,
            bottom: ext.bottom + pad,
        };
        let w = (target.right - target.left).max(1);
        let h = (target.bottom - target.top).max(1);

        let changed = if let Ok(mut st) = cell.try_borrow_mut() {
            let diff = !st.visible || st.last_rc != target || st.dpi != dpi;
            st.width = w;
            st.height = h;
            st.dpi = dpi;
            st.last_rc = target;
            st.visible = true;
            diff
        } else {
            false
        };

        if changed {
            // Place border cleanly directly above `fg` without stealing focus or covering menus/top bar
            let prev = GetWindow(fg, GW_HWNDPREV);
            let insert_after = if prev != 0 && prev != hwnd { prev } else { HWND_TOP };
            let _ = SetWindowPos(
                hwnd,
                insert_after,
                target.left,
                target.top,
                w,
                h,
                SWP_NOACTIVATE,
            );
            let _ = ShowWindow(hwnd, SW_SHOWNOACTIVATE);
            let _ = InvalidateRect(hwnd, null(), 0);
        }
    }
}

unsafe extern "system" fn border_wnd_proc(
    hwnd: isize,
    msg: u32,
    wparam: usize,
    lparam: isize,
) -> isize {
    unsafe {
        let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const RefCell<BorderInner>;
        if ptr.is_null() {
            return DefWindowProcW(hwnd, msg, wparam, lparam);
        }
        let cell = &*ptr;
        match msg {
            WM_ERASEBKGND => 1,
            WM_BORDER_HIDE => {
                let need_hide = if let Ok(mut st) = cell.try_borrow_mut() {
                    if wparam == 1 {
                        st.dragging = true;
                    }
                    std::mem::replace(&mut st.visible, false)
                } else {
                    false
                };
                if need_hide {
                    let _ = ShowWindow(hwnd, SW_HIDE);
                }
                0
            }
            WM_BORDER_SYNC => {
                if wparam == 1
                    && let Ok(mut st) = cell.try_borrow_mut()
                {
                    st.dragging = false;
                }
                sync_border_now(hwnd, cell);
                0
            }
            WM_PAINT => {
                let Ok((w, h, dpi, accent)) = cell
                    .try_borrow()
                    .map(|st| (st.width.max(1), st.height.max(1), st.dpi.max(96), st.accent))
                else {
                    let mut ps: PaintStruct = zeroed();
                    let _ = BeginPaint(hwnd, &mut ps);
                    let _ = EndPaint(hwnd, &ps);
                    return 0;
                };
                let mut ps: PaintStruct = zeroed();
                let hdc = BeginPaint(hwnd, &mut ps);
                if hdc != 0 {
                    let mem_dc = CreateCompatibleDC(hdc);
                    let bmp = CreateCompatibleBitmap(hdc, w, h);
                    let old_bmp = SelectObject(mem_dc, bmp);

                    let br_key = CreateSolidBrush(COL_KEY);
                    let pen_w = ((2 * dpi) + 48) / 96;
                    let pen = CreatePen(PS_SOLID, pen_w.max(2), accent);

                    let full = Rect { left: 0, top: 0, right: w, bottom: h };
                    let _ = FillRect(mem_dc, &full, br_key);

                    let old_pen = SelectObject(mem_dc, pen);
                    let old_br = SelectObject(mem_dc, br_key);
                    let inset = (pen_w / 2).max(1);
                    let rad = ((16 * dpi) + 48) / 96;
                    let _ = RoundRect(
                        mem_dc,
                        inset,
                        inset,
                        w - inset,
                        h - inset,
                        rad,
                        rad,
                    );
                    let _ = SelectObject(mem_dc, old_br);
                    let _ = SelectObject(mem_dc, old_pen);

                    let _ = BitBlt(hdc, 0, 0, w, h, mem_dc, 0, 0, SRCCOPY);
                    let _ = SelectObject(mem_dc, old_bmp);
                    let _ = DeleteObject(bmp);
                    let _ = DeleteDC(mem_dc);
                    let _ = DeleteObject(br_key);
                    let _ = DeleteObject(pen);
                    let _ = EndPaint(hwnd, &ps);
                }
                0
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }
}

pub struct ActiveWindowBorder {
    hwnd: isize,
    inner: *mut RefCell<BorderInner>,
    hooks: Vec<isize>,
}

impl ActiveWindowBorder {
    pub fn create() -> Option<Self> {
        unsafe {
            let hinst = GetModuleHandleW(null());
            let cls_w = to_wide_nul(BORDER_CLASS);
            let wc = WndClassExW {
                cb_size: size_of::<WndClassExW>() as u32,
                style: CS_HREDRAW | CS_VREDRAW,
                lpfn_wnd_proc: border_wnd_proc,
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

            let title_w = to_wide_nul("RustWin Active Border");
            let hwnd = CreateWindowExW(
                WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
                cls_w.as_ptr(),
                title_w.as_ptr(),
                WS_POPUP,
                0,
                0,
                100,
                100,
                0,
                0,
                hinst,
                null(),
            );
            if hwnd == 0 {
                return None;
            }
            let _ = SetLayeredWindowAttributes(hwnd, COL_KEY, 0, LWA_COLORKEY);

            let raw = Box::into_raw(Box::new(RefCell::new(BorderInner {
                width: 100,
                height: 100,
                dpi: 96,
                accent: COL_AMBER,
                enabled: true,
                dragging: false,
                visible: false,
                last_rc: Rect { left: 0, top: 0, right: 0, bottom: 0 },
            })));
            let _ = SetWindowLongPtrW(hwnd, GWLP_USERDATA, raw as isize);
            BORDER_HWND.store(hwnd, Ordering::Release);

            let flags = WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS;
            let mut hooks = Vec::with_capacity(4);
            for (ev_min, ev_max) in [
                (EVENT_SYSTEM_FOREGROUND, EVENT_SYSTEM_FOREGROUND),
                (EVENT_SYSTEM_MOVESIZESTART, EVENT_SYSTEM_MOVESIZEEND),
                (EVENT_SYSTEM_MINIMIZESTART, EVENT_SYSTEM_MINIMIZESTART),
                (EVENT_OBJECT_LOCATIONCHANGE, EVENT_OBJECT_LOCATIONCHANGE),
            ] {
                let h = SetWinEventHook(ev_min, ev_max, 0, win_event_cb, 0, 0, flags);
                if h != 0 {
                    hooks.push(h);
                }
            }
            sync_border_now(hwnd, &*raw);

            Some(Self { hwnd, inner: raw, hooks })
        }
    }

    pub fn update_policy(&mut self, enabled: bool, mode: &str) {
        let next_accent = if mode.eq_ignore_ascii_case("compute") {
            COL_CYAN
        } else {
            COL_AMBER
        };
        unsafe {
            let cell = &*self.inner;
            if let Ok(mut st) = cell.try_borrow_mut()
                && (st.enabled != enabled || st.accent != next_accent)
            {
                st.enabled = enabled;
                st.accent = next_accent;
                st.last_rc = Rect { left: 0, top: 0, right: 0, bottom: 0 };
            }
            // Borrow is dropped BEFORE calling `sync_border_now` (prevents re-entrant borrow conflict!)
            sync_border_now(self.hwnd, cell);
        }
    }
}

impl Drop for ActiveWindowBorder {
    fn drop(&mut self) {
        BORDER_HWND.store(0, Ordering::Release);
        for h in self.hooks.drain(..) {
            unsafe {
                let _ = UnhookWinEvent(h);
            }
        }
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
