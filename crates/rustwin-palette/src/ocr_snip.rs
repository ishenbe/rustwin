//! Interactive Zero-VRAM Frozen-Desktop Screen OCR Region Selector (`Win+Alt+O`).
//!
//! Captures the virtual desktop into a top-down BGRA8 DIB buffer (<10 ms), displays a dimmed
//! fullscreen crosshair overlay where the selected rectangle shines at 100% original brightness
//! with a crisp Solar Amber rim, runs native WinRT `Windows.Media.Ocr` directly on the cropped
//! pixels (<60 ms, 0 extra weights, 0 MiB VRAM), copies text to clipboard, and triggers OSD.

use std::cell::RefCell;
use std::ffi::{OsStr, c_void};
use std::fs;
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::ptr::null;

use rustwin_vram::data_dir;
use rustwin_vram::winrt_ocr::{capture_screen_bgra, copy_text_to_clipboard, ocr_bgra_pixels};

const WS_POPUP: u32 = 0x8000_0000;
const WS_EX_TOPMOST: u32 = 0x0000_0008;
const WS_EX_TOOLWINDOW: u32 = 0x0000_0080;
const CS_HREDRAW: u32 = 0x0002;
const CS_VREDRAW: u32 = 0x0001;
const SW_SHOW: i32 = 5;
const IDC_CROSS: usize = 32515;
const GWLP_USERDATA: i32 = -21;

const SM_XVIRTUALSCREEN: i32 = 76;
const SM_YVIRTUALSCREEN: i32 = 77;
const SM_CXVIRTUALSCREEN: i32 = 78;
const SM_CYVIRTUALSCREEN: i32 = 79;

const WM_DESTROY: u32 = 0x0002;
const WM_PAINT: u32 = 0x000F;
const WM_CLOSE: u32 = 0x0010;
const WM_ERASEBKGND: u32 = 0x0014;
const WM_KEYDOWN: u32 = 0x0100;
const WM_MOUSEMOVE: u32 = 0x0200;
const WM_LBUTTONDOWN: u32 = 0x0201;
const WM_LBUTTONUP: u32 = 0x0202;
const WM_RBUTTONDOWN: u32 = 0x0204;
const WM_CAPTURECHANGED: u32 = 0x0215;
const VK_ESCAPE: usize = 0x1B;

const BI_RGB: u32 = 0;
const DIB_RGB_COLORS: u32 = 0;
const SRCCOPY: u32 = 0x00CC_0020;
const PS_SOLID: i32 = 0;
const TRANSPARENT: i32 = 1;
const DT_CENTER: u32 = 0x0001;
const DT_VCENTER: u32 = 0x0004;
const DT_SINGLELINE: u32 = 0x0020;
const DT_NOPREFIX: u32 = 0x0000_0800;
const CLEARTYPE_QUALITY: u32 = 5;
const FW_BOLD: i32 = 700;
const NULL_BRUSH: i32 = 5;

const WINDOW_CLASS: &str = "RustWinOcrSnipClass";
const COL_AMBER: u32 = 0x0023_A6F5; // rgb(245, 166, 35)
const COL_CYAN: u32 = 0x00F5_E62C;  // rgb(44, 230, 245)
const COL_HUD_BG: u32 = 0x001C_140E; // dark carbon
const COL_TEXT: u32 = 0x00FA_F7F4;

#[repr(C)]
#[derive(Clone, Copy)]
struct Point {
    x: i32,
    y: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Rect {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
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
struct BitmapInfoHeader {
    bi_size: u32,
    bi_width: i32,
    bi_height: i32,
    bi_planes: u16,
    bi_bit_count: u16,
    bi_compression: u32,
    bi_size_image: u32,
    bi_x_pels_per_meter: i32,
    bi_y_pels_per_meter: i32,
    bi_clr_used: u32,
    bi_clr_important: u32,
}

#[repr(C)]
struct BitmapInfo {
    bmi_header: BitmapInfoHeader,
    bmi_colors: [u32; 3],
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetModuleHandleW(lpModuleName: *const u16) -> isize;
}

#[link(name = "user32")]
unsafe extern "system" {
    fn SetProcessDpiAwarenessContext(value: isize) -> i32;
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
    fn SetWindowLongPtrW(hWnd: isize, nIndex: i32, dwNewLong: isize) -> isize;
    fn GetWindowLongPtrW(hWnd: isize, nIndex: i32) -> isize;
    fn SetForegroundWindow(hWnd: isize) -> i32;
    fn SetFocus(hWnd: isize) -> isize;
    fn SetCapture(hWnd: isize) -> isize;
    fn ReleaseCapture() -> i32;
    fn DrawTextW(hdc: isize, lpchText: *const u16, cchText: i32, lprc: *mut Rect, format: u32) -> i32;
}

#[link(name = "gdi32")]
unsafe extern "system" {
    fn CreateCompatibleDC(hdc: isize) -> isize;
    fn DeleteDC(hdc: isize) -> i32;
    fn CreateCompatibleBitmap(hdc: isize, cx: i32, cy: i32) -> isize;
    fn SelectObject(hdc: isize, h: isize) -> isize;
    fn DeleteObject(ho: isize) -> i32;
    fn BitBlt(
        hdc: isize, x: i32, y: i32, cx: i32, cy: i32,
        hdcSrc: isize, x1: i32, y1: i32, rop: u32,
    ) -> i32;
    fn SetDIBitsToDevice(
        hdc: isize, xDest: i32, yDest: i32, w: u32, h: u32,
        xSrc: i32, ySrc: i32, startScan: u32, cLines: u32,
        lpvBits: *const c_void, lpbmi: *const BitmapInfo, colorUse: u32,
    ) -> i32;
    fn CreateSolidBrush(color: u32) -> isize;
    fn CreatePen(iStyle: i32, cWidth: i32, color: u32) -> isize;
    fn GetStockObject(i: i32) -> isize;
    fn Rectangle(hdc: isize, left: i32, top: i32, right: i32, bottom: i32) -> i32;
    fn RoundRect(hdc: isize, left: i32, top: i32, right: i32, bottom: i32, w: i32, h: i32) -> i32;
    fn SetBkMode(hdc: isize, mode: i32) -> i32;
    fn SetTextColor(hdc: isize, color: u32) -> u32;
    fn CreateFontW(
        cHeight: i32, cWidth: i32, cEscapement: i32, cOrientation: i32, cWeight: i32,
        bItalic: u32, bUnderline: u32, bStrikeOut: u32, iCharSet: u32,
        iOutPrecision: u32, iClipPrecision: u32, iQuality: u32, iPitchAndFamily: u32,
        pszFaceName: *const u16,
    ) -> isize;
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

fn write_osd_trigger(title: &str, value: &str, pct: u32, tone: &str) {
    let dir = data_dir();
    let _ = fs::create_dir_all(&dir);
    let clean = |s: &str| s.replace(['\t', '\r', '\n'], " ");
    let line = format!("{}\t{}\t{}\t{}\n", clean(title), clean(value), pct.min(100), tone);
    let target = dir.join("osd-trigger.tsv");
    let tmp = dir.join(format!("osd-trigger.{}.tmp", std::process::id()));
    if fs::write(&tmp, line).is_ok() && fs::rename(&tmp, &target).is_err() {
        let _ = fs::remove_file(&tmp);
    }
}

/// Crops a rectangular sub-region `(rx, ry, rw, rh)` from a top-down BGRA8 buffer.
pub fn crop_bgra(
    src: &[u8],
    src_w: u32,
    src_h: u32,
    rx: u32,
    ry: u32,
    rw: u32,
    rh: u32,
) -> Vec<u8> {
    let x0 = rx.min(src_w);
    let y0 = ry.min(src_h);
    let cw = rw.min(src_w.saturating_sub(x0));
    let ch = rh.min(src_h.saturating_sub(y0));
    let mut out = vec![0u8; (cw as usize) * (ch as usize) * 4];
    let stride = (src_w as usize) * 4;
    let row_bytes = (cw as usize) * 4;
    for row in 0..ch as usize {
        let s0 = (y0 as usize + row) * stride + (x0 as usize) * 4;
        let d0 = row * row_bytes;
        if s0 + row_bytes <= src.len() {
            out[d0..d0 + row_bytes].copy_from_slice(&src[s0..s0 + row_bytes]);
        }
    }
    out
}

struct SnipState {
    width: i32,
    height: i32,
    bright_bgra: Vec<u8>,
    dim_bgra: Vec<u8>,
    dragging: bool,
    start: Point,
    curr: Point,
    result_rect: Option<Rect>,
    font: isize,
}

impl SnipState {
    fn normalized_sel(&self) -> Option<Rect> {
        if !self.dragging {
            return None;
        }
        let l = self.start.x.min(self.curr.x).clamp(0, self.width);
        let t = self.start.y.min(self.curr.y).clamp(0, self.height);
        let r = self.start.x.max(self.curr.x).clamp(0, self.width);
        let b = self.start.y.max(self.curr.y).clamp(0, self.height);
        if r - l >= 4 && b - t >= 4 {
            Some(Rect { left: l, top: t, right: r, bottom: b })
        } else {
            None
        }
    }
}

impl Drop for SnipState {
    fn drop(&mut self) {
        if self.font != 0 {
            unsafe { let _ = DeleteObject(self.font); }
            self.font = 0;
        }
    }
}

fn paint_snip(hwnd: isize, st: &SnipState) {
    unsafe {
        let mut ps: PaintStruct = zeroed();
        let hdc = BeginPaint(hwnd, &mut ps);
        if hdc == 0 {
            return;
        }
        let w = st.width.max(1);
        let h = st.height.max(1);
        let mem = CreateCompatibleDC(hdc);
        let bmp = CreateCompatibleBitmap(hdc, w, h);
        let old = SelectObject(mem, bmp);

        let bmi = BitmapInfo {
            bmi_header: BitmapInfoHeader {
                bi_size: size_of::<BitmapInfoHeader>() as u32,
                bi_width: w,
                bi_height: -h,
                bi_planes: 1,
                bi_bit_count: 32,
                bi_compression: BI_RGB,
                bi_size_image: 0,
                bi_x_pels_per_meter: 0,
                bi_y_pels_per_meter: 0,
                bi_clr_used: 0,
                bi_clr_important: 0,
            },
            bmi_colors: [0; 3],
        };

        // 1. Paint dimmed full-desktop frozen frame
        let _ = SetDIBitsToDevice(
            mem, 0, 0, w as u32, h as u32, 0, 0, 0, h as u32,
            st.dim_bgra.as_ptr().cast(), &bmi, DIB_RGB_COLORS,
        );

        // 2. Paint full-brightness cutout inside active selection rectangle + crisp Solar Amber border
        if let Some(sel) = st.normalized_sel() {
            let sw = (sel.right - sel.left) as u32;
            let sh = (sel.bottom - sel.top) as u32;
            let crop = crop_bgra(
                &st.bright_bgra,
                w as u32,
                h as u32,
                sel.left as u32,
                sel.top as u32,
                sw,
                sh,
            );
            let sub_bmi = BitmapInfo {
                bmi_header: BitmapInfoHeader {
                    bi_size: size_of::<BitmapInfoHeader>() as u32,
                    bi_width: sw as i32,
                    bi_height: -(sh as i32),
                    bi_planes: 1,
                    bi_bit_count: 32,
                    bi_compression: BI_RGB,
                    bi_size_image: 0,
                    bi_x_pels_per_meter: 0,
                    bi_y_pels_per_meter: 0,
                    bi_clr_used: 0,
                    bi_clr_important: 0,
                },
                bmi_colors: [0; 3],
            };
            let _ = SetDIBitsToDevice(
                mem, sel.left, sel.top, sw, sh, 0, 0, 0, sh,
                crop.as_ptr().cast(), &sub_bmi, DIB_RGB_COLORS,
            );
            let pen = CreatePen(PS_SOLID, 2, COL_AMBER);
            let old_p = SelectObject(mem, pen);
            let old_b = SelectObject(mem, GetStockObject(NULL_BRUSH));
            let _ = Rectangle(mem, sel.left, sel.top, sel.right, sel.bottom);
            let _ = SelectObject(mem, old_b);
            let _ = SelectObject(mem, old_p);
            let _ = DeleteObject(pen);
        }

        // 3. Top instruction pill
        let pill_w = 540.min(w - 32);
        let pill_h = 44;
        let px = (w - pill_w) / 2;
        let py = 24;
        let br_hud = CreateSolidBrush(COL_HUD_BG);
        let pen_hud = CreatePen(PS_SOLID, 2, COL_CYAN);
        let old_b = SelectObject(mem, br_hud);
        let old_p = SelectObject(mem, pen_hud);
        let _ = RoundRect(mem, px, py, px + pill_w, py + pill_h, 14, 14);
        let _ = SelectObject(mem, old_b);
        let _ = SelectObject(mem, old_p);
        let _ = DeleteObject(br_hud);
        let _ = DeleteObject(pen_hud);

        let old_f = SelectObject(mem, st.font);
        SetBkMode(mem, TRANSPARENT);
        SetTextColor(mem, COL_TEXT);
        let msg = if let Some(sel) = st.normalized_sel() {
            format!(
                "OCR (RU+EN) · {} × {} px · Отпустите кнопку для распознавания",
                sel.right - sel.left,
                sel.bottom - sel.top
            )
        } else {
            "RustWin OCR · Выделите область текста мышью · Esc / ПКМ — отмена".into()
        };
        let wide = to_wide_nul(&msg);
        let mut trc = Rect { left: px + 10, top: py, right: px + pill_w - 10, bottom: py + pill_h };
        let _ = DrawTextW(
            mem,
            wide.as_ptr(),
            (wide.len().saturating_sub(1)) as i32,
            &mut trc,
            DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
        );
        let _ = SelectObject(mem, old_f);

        let _ = BitBlt(hdc, 0, 0, w, h, mem, 0, 0, SRCCOPY);
        let _ = SelectObject(mem, old);
        let _ = DeleteObject(bmp);
        let _ = DeleteDC(mem);
        let _ = EndPaint(hwnd, &ps);
    }
}

unsafe extern "system" fn snip_wnd_proc(hwnd: isize, msg: u32, wparam: usize, lparam: isize) -> isize {
    unsafe {
        let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const RefCell<SnipState>;
        if ptr.is_null() {
            return DefWindowProcW(hwnd, msg, wparam, lparam);
        }
        let cell = &*ptr;
        match msg {
            WM_ERASEBKGND => 1,
            WM_PAINT => {
                if let Ok(st) = cell.try_borrow() {
                    paint_snip(hwnd, &st);
                } else {
                    let mut ps: PaintStruct = zeroed();
                    let _ = BeginPaint(hwnd, &mut ps);
                    let _ = EndPaint(hwnd, &ps);
                }
                0
            }
            WM_KEYDOWN => {
                if wparam == VK_ESCAPE {
                    let _ = ReleaseCapture();
                    let _ = DestroyWindow(hwnd);
                }
                0
            }
            WM_RBUTTONDOWN => {
                let _ = ReleaseCapture();
                let _ = DestroyWindow(hwnd);
                0
            }
            WM_LBUTTONDOWN => {
                let x = (lparam & 0xFFFF) as i16 as i32;
                let y = ((lparam >> 16) & 0xFFFF) as i16 as i32;
                if let Ok(mut st) = cell.try_borrow_mut() {
                    st.dragging = true;
                    st.start = Point { x, y };
                    st.curr = Point { x, y };
                }
                let _ = SetCapture(hwnd);
                let _ = InvalidateRect(hwnd, null(), 0);
                0
            }
            WM_MOUSEMOVE => {
                let need_paint = if let Ok(mut st) = cell.try_borrow_mut() {
                    if st.dragging {
                        st.curr = Point {
                            x: (lparam & 0xFFFF) as i16 as i32,
                            y: ((lparam >> 16) & 0xFFFF) as i16 as i32,
                        };
                        true
                    } else {
                        false
                    }
                } else {
                    false
                };
                if need_paint {
                    let _ = InvalidateRect(hwnd, null(), 0);
                }
                0
            }
            WM_LBUTTONUP => {
                let should_close = if let Ok(mut st) = cell.try_borrow_mut() {
                    if st.dragging {
                        st.curr = Point {
                            x: (lparam & 0xFFFF) as i16 as i32,
                            y: ((lparam >> 16) & 0xFFFF) as i16 as i32,
                        };
                        st.result_rect = st.normalized_sel();
                        st.dragging = false;
                        true
                    } else {
                        false
                    }
                } else {
                    false
                };
                let _ = ReleaseCapture();
                if should_close {
                    let _ = DestroyWindow(hwnd);
                }
                0
            }
            WM_CAPTURECHANGED => {
                if let Ok(mut st) = cell.try_borrow_mut() {
                    st.dragging = false;
                }
                0
            }
            WM_CLOSE => {
                let _ = ReleaseCapture();
                let _ = DestroyWindow(hwnd);
                0
            }
            WM_DESTROY => {
                PostQuitMessage(0);
                0
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }
}

/// Runs the interactive frozen-desktop OCR snip overlay and copies recognized text to clipboard.
pub fn run_interactive_ocr_snip(lang: Option<&str>) {
    unsafe {
        let _ = SetProcessDpiAwarenessContext(-4isize);
        let cls_w = to_wide_nul(WINDOW_CLASS);
        let existing = FindWindowW(cls_w.as_ptr(), null());
        if existing != 0 {
            let _ = PostMessageW(existing, WM_CLOSE, 0, 0);
            return;
        }

        let vx = GetSystemMetrics(SM_XVIRTUALSCREEN);
        let vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
        let vw = GetSystemMetrics(SM_CXVIRTUALSCREEN).max(1);
        let vh = GetSystemMetrics(SM_CYVIRTUALSCREEN).max(1);

        let Ok(bright_bgra) = capture_screen_bgra(vx, vy, vw as u32, vh as u32) else {
            write_osd_trigger("OCR ОШИБКА", "НЕ УДАЛОСЬ ЗАХВАТИТЬ ЭКРАН", 0, "coral");
            return;
        };
        let mut dim_bgra = bright_bgra.clone();
        for px in dim_bgra.as_chunks_mut::<4>().0 {
            px[0] = ((px[0] as u16 * 52) / 100) as u8;
            px[1] = ((px[1] as u16 * 52) / 100) as u8;
            px[2] = ((px[2] as u16 * 52) / 100) as u8;
        }

        let hinst = GetModuleHandleW(null());
        let wc = WndClassExW {
            cb_size: size_of::<WndClassExW>() as u32,
            style: CS_HREDRAW | CS_VREDRAW,
            lpfn_wnd_proc: snip_wnd_proc,
            cb_cls_extra: 0,
            cb_wnd_extra: 0,
            h_instance: hinst,
            h_icon: 0,
            h_cursor: LoadCursorW(0, IDC_CROSS as *const u16),
            hbr_background: 0,
            lpsz_menu_name: null(),
            lpsz_class_name: cls_w.as_ptr(),
            h_icon_sm: 0,
        };
        let _ = RegisterClassExW(&wc);

        let title_w = to_wide_nul("RustWin OCR Snip");
        let hwnd = CreateWindowExW(
            WS_EX_TOPMOST | WS_EX_TOOLWINDOW,
            cls_w.as_ptr(),
            title_w.as_ptr(),
            WS_POPUP,
            vx,
            vy,
            vw,
            vh,
            0,
            0,
            hinst,
            null(),
        );
        if hwnd == 0 {
            return;
        }

        let face = to_wide_nul("Segoe UI Variable Text");
        let font = CreateFontW(-20, 0, 0, 0, FW_BOLD, 0, 0, 0, 1, 0, 0, CLEARTYPE_QUALITY, 0, face.as_ptr());
        let raw_state = Box::into_raw(Box::new(RefCell::new(SnipState {
            width: vw,
            height: vh,
            bright_bgra,
            dim_bgra,
            dragging: false,
            start: Point { x: 0, y: 0 },
            curr: Point { x: 0, y: 0 },
            result_rect: None,
            font,
        })));
        let _ = SetWindowLongPtrW(hwnd, GWLP_USERDATA, raw_state as isize);

        let _ = ShowWindow(hwnd, SW_SHOW);
        let _ = SetForegroundWindow(hwnd);
        let _ = SetFocus(hwnd);
        let _ = UpdateWindow(hwnd);

        let mut msg: Msg = zeroed();
        while GetMessageW(&mut msg, 0, 0, 0) > 0 {
            let _ = TranslateMessage(&msg);
            let _ = DispatchMessageW(&msg);
        }
        let _ = SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        let st = Box::from_raw(raw_state).into_inner();

        let Some(sel) = st.result_rect else {
            return;
        };
        let cw = (sel.right - sel.left) as u32;
        let ch = (sel.bottom - sel.top) as u32;
        let crop = crop_bgra(
            &st.bright_bgra,
            st.width as u32,
            st.height as u32,
            sel.left as u32,
            sel.top as u32,
            cw,
            ch,
        );
        match ocr_bgra_pixels(&crop, cw, ch, lang) {
            Ok(out) => {
                let trimmed = out.text.trim();
                if trimmed.is_empty() {
                    write_osd_trigger("OCR", "ТЕКСТ НЕ НАЙДЕН", 0, "amber");
                } else {
                    let _ = copy_text_to_clipboard(trimmed);
                    let chars = trimmed.chars().count();
                    let preview: String = trimmed.chars().take(34).collect::<String>().replace('\n', " ");
                    write_osd_trigger(
                        &format!("OCR · {chars} СИМВ. ({} МС)", out.elapsed_ms),
                        &preview,
                        100,
                        "green",
                    );
                }
            }
            Err(e) => {
                write_osd_trigger("OCR ОШИБКА", &e.chars().take(36).collect::<String>(), 0, "coral");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crop_bgra_extracts_exact_subrect_safely() {
        let mut img = vec![0u8; 4 * 4 * 4];
        // Pixel (2, 1) = (10, 20, 30, 255)
        let idx = (4 + 2) * 4;
        img[idx..idx + 4].copy_from_slice(&[10, 20, 30, 255]);
        let cropped = crop_bgra(&img, 4, 4, 2, 1, 2, 2);
        assert_eq!(cropped.len(), 2 * 2 * 4);
        assert_eq!(&cropped[0..4], &[10, 20, 30, 255]);
    }
}
