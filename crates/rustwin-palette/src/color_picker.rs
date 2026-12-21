//! Zero-VRAM 11×11 RAM Color Picker Loupe (`Win+Alt+O -> C` or `rustwin-palette --color`).
//!
//! Samples RGB directly from the frozen top-down BGRA8 desktop buffer in RAM (**ZERO `GetPixel`!**),
//! renders a crisp nearest-neighbour 11×11 magnified GDI loupe with crosshair reticle, supports
//! 1-pixel arrow-key nudging, `F` format cycling (`HEX / RGB / HSL`), HDR approximation badge,
//! and safe clipboard copy via `rustwin_vram::clipboard_io`.

use std::cell::RefCell;
use std::ffi::{OsStr, c_void};
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::ptr::{null, null_mut};

use rustwin_vram::clipboard_io::write_clipboard_text;
use rustwin_vram::ipc::push_osd_via_ipc;
use rustwin_vram::os_native::is_hdr_or_acm_active;
use rustwin_vram::winrt_ocr::capture_screen_bgra;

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
const WM_RBUTTONDOWN: u32 = 0x0204;

const VK_RETURN: usize = 0x0D;
const VK_ESCAPE: usize = 0x1B;
const VK_LEFT: usize = 0x25;
const VK_UP: usize = 0x26;
const VK_RIGHT: usize = 0x27;
const VK_DOWN: usize = 0x28;
const VK_F: usize = 0x46;

const BI_RGB: u32 = 0;
const DIB_RGB_COLORS: u32 = 0;
const SRCCOPY: u32 = 0x00CC_0020;
const COLORONCOLOR: i32 = 3;
const PS_SOLID: i32 = 0;
const TRANSPARENT: i32 = 1;
const NULL_BRUSH: i32 = 5;
const DT_LEFT: u32 = 0x0000;
const DT_CENTER: u32 = 0x0001;
const DT_VCENTER: u32 = 0x0004;
const DT_SINGLELINE: u32 = 0x0020;
const DT_END_ELLIPSIS: u32 = 0x0000_8000;
const DT_NOPREFIX: u32 = 0x0000_0800;
const CLEARTYPE_QUALITY: u32 = 5;
const FW_NORMAL: i32 = 400;
const FW_BOLD: i32 = 700;

const WINDOW_CLASS: &str = "RustWinColorPickerClass";
const LOUPE_GRID: i32 = 11;
const LOUPE_CELL: i32 = 14; // 11 * 14 = 154 px nearest-neighbour grid

const COL_CARD_BG: u32 = 0x0014_100C; // deep obsidian
const COL_BORDER: u32 = 0x0046_392E;
const COL_AMBER: u32 = 0x0023_A6F5;
const COL_CYAN: u32 = 0x00F5_E62C;
const COL_TEXT: u32 = 0x00FA_F7F4;
const COL_MUTED: u32 = 0x00B8_A89A;
const COL_GRID: u32 = 0x0028_2420;
const COL_WHITE: u32 = 0x00FF_FFFF;
const COL_BLACK: u32 = 0x0000_0000;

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
    fn GetCursorPos(lpPoint: *mut Point) -> i32;
    fn SetCursorPos(x: i32, y: i32) -> i32;
    fn SetWindowLongPtrW(hWnd: isize, nIndex: i32, dwNewLong: isize) -> isize;
    fn GetWindowLongPtrW(hWnd: isize, nIndex: i32) -> isize;
    fn SetForegroundWindow(hWnd: isize) -> i32;
    fn SetFocus(hWnd: isize) -> isize;
    fn FillRect(hDC: isize, lprc: *const Rect, hbr: isize) -> i32;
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
    fn StretchDIBits(
        hdc: isize,
        xDest: i32, yDest: i32, destW: i32, destH: i32,
        xSrc: i32, ySrc: i32, srcW: i32, srcH: i32,
        lpBits: *const c_void, lpbmi: *const BitmapInfo, iUsage: u32, rop: u32,
    ) -> i32;
    fn SetStretchBltMode(hdc: isize, mode: i32) -> i32;
    fn CreateSolidBrush(color: u32) -> isize;
    fn CreatePen(iStyle: i32, cWidth: i32, color: u32) -> isize;
    fn GetStockObject(i: i32) -> isize;
    fn Rectangle(hdc: isize, left: i32, top: i32, right: i32, bottom: i32) -> i32;
    fn RoundRect(hdc: isize, left: i32, top: i32, right: i32, bottom: i32, w: i32, h: i32) -> i32;
    fn MoveToEx(hdc: isize, x: i32, y: i32, lppt: *mut Point) -> i32;
    fn LineTo(hdc: isize, x: i32, y: i32) -> i32;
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

/// Scales a logical 96-DPI pixel size to physical pixels for `dpi` (clamped `>= 96`).
pub fn scale_px(logical: i32, dpi: u32) -> i32 {
    ((logical as f32 * (dpi.max(96) as f32 / 96.0)).round() as i32).max(1)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColorFormat {
    Hex,
    Rgb,
    Hsl,
}

impl ColorFormat {
    pub fn next(self) -> Self {
        match self {
            Self::Hex => Self::Rgb,
            Self::Rgb => Self::Hsl,
            Self::Hsl => Self::Hex,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Hex => "HEX",
            Self::Rgb => "RGB",
            Self::Hsl => "HSL",
        }
    }

    pub fn format(self, r: u8, g: u8, b: u8) -> String {
        match self {
            Self::Hex => format!("#{r:02X}{g:02X}{b:02X}"),
            Self::Rgb => format!("rgb({r}, {g}, {b})"),
            Self::Hsl => {
                let (h, s, l) = rgb_to_hsl(r, g, b);
                format!("hsl({h}, {s}%, {l}%)")
            }
        }
    }
}

/// Converts 8-bit sRGB `(r, g, b)` into integer `(hue 0..=359, sat 0..=100, light 0..=100)`.
pub fn rgb_to_hsl(r: u8, g: u8, b: u8) -> (u16, u8, u8) {
    let rf = r as f64 / 255.0;
    let gf = g as f64 / 255.0;
    let bf = b as f64 / 255.0;
    let max = rf.max(gf).max(bf);
    let min = rf.min(gf).min(bf);
    let delta = max - min;
    let l = (max + min) * 0.5;
    if delta < 1e-9 {
        return (0, 0, (l * 100.0).round() as u8);
    }
    let s = if l < 0.5 {
        delta / (max + min)
    } else {
        delta / (2.0 - max - min)
    };
    let mut h = if (max - rf).abs() < 1e-9 {
        ((gf - bf) / delta) % 6.0
    } else if (max - gf).abs() < 1e-9 {
        ((bf - rf) / delta) + 2.0
    } else {
        ((rf - gf) / delta) + 4.0
    };
    h *= 60.0;
    if h < 0.0 {
        h += 360.0;
    }
    let h_deg = (h.round() as u16) % 360;
    let s_pct = (s * 100.0).round().clamp(0.0, 100.0) as u8;
    let l_pct = (l * 100.0).round().clamp(0.0, 100.0) as u8;
    (h_deg, s_pct, l_pct)
}

/// Samples `(r, g, b)` directly from a top-down BGRA8 RAM buffer (ZERO `GetPixel` calls!).
pub fn sample_bgra_rgb(bgra: &[u8], width: u32, height: u32, x: i32, y: i32) -> (u8, u8, u8) {
    if width == 0 || height == 0 || bgra.len() < 4 {
        return (0, 0, 0);
    }
    let cx = x.clamp(0, width as i32 - 1) as usize;
    let cy = y.clamp(0, height as i32 - 1) as usize;
    let idx = (cy * width as usize + cx) * 4;
    if idx + 3 >= bgra.len() {
        return (0, 0, 0);
    }
    // Top-down BGRA byte order: [B, G, R, A]
    (bgra[idx + 2], bgra[idx + 1], bgra[idx])
}

/// Extracts an `11×11` top-down BGRA patch centered on `(cx, cy)` directly from RAM.
/// Out-of-bounds pixels clamp to black so edge pixels inspect cleanly without panic.
pub fn extract_loupe_11x11_bgra(
    bgra: &[u8],
    width: u32,
    height: u32,
    cx: i32,
    cy: i32,
) -> Vec<u8> {
    let half = LOUPE_GRID / 2;
    let mut patch = vec![0u8; (LOUPE_GRID * LOUPE_GRID * 4) as usize];
    let w = width as i32;
    let h = height as i32;
    for dy in -half..=half {
        for dx in -half..=half {
            let sx = cx + dx;
            let sy = cy + dy;
            let dst_idx = (((dy + half) * LOUPE_GRID + (dx + half)) * 4) as usize;
            if sx >= 0 && sy >= 0 && sx < w && sy < h {
                let src_idx = ((sy as usize) * (width as usize) + (sx as usize)) * 4;
                if src_idx + 4 <= bgra.len() {
                    patch[dst_idx..dst_idx + 4].copy_from_slice(&bgra[src_idx..src_idx + 4]);
                    patch[dst_idx + 3] = 255;
                }
            } else {
                patch[dst_idx..dst_idx + 4].copy_from_slice(&[18, 16, 14, 255]);
            }
        }
    }
    patch
}

struct PickerState {
    vx: i32,
    vy: i32,
    width: i32,
    height: i32,
    dpi: u32,
    ru: bool,
    bright_bgra: Vec<u8>,
    cx: i32,
    cy: i32,
    format: ColorFormat,
    hdr_active: bool,
    copied_value: Option<String>,
    font_bold: isize,
    font_mono: isize,
    font_small: isize,
}

impl Drop for PickerState {
    fn drop(&mut self) {
        unsafe {
            for f in [&mut self.font_bold, &mut self.font_mono, &mut self.font_small] {
                if *f != 0 {
                    let _ = DeleteObject(*f);
                    *f = 0;
                }
            }
        }
    }
}

fn draw_text_line(hdc: isize, font: isize, color: u32, text: &str, mut rc: Rect, flags: u32) {
    unsafe {
        let old = SelectObject(hdc, font);
        SetTextColor(hdc, color);
        let w = to_wide_nul(text);
        let _ = DrawTextW(
            hdc,
            w.as_ptr(),
            (w.len().saturating_sub(1)) as i32,
            &mut rc,
            flags | DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS,
        );
        let _ = SelectObject(hdc, old);
    }
}

fn paint_picker(hwnd: isize, st: &PickerState) {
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
        let old_bmp = SelectObject(mem, bmp);

        // 1. Frozen desktop background (0 VRAM)
        let full_bmi = BitmapInfo {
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
        let _ = SetDIBitsToDevice(
            mem,
            0,
            0,
            w as u32,
            h as u32,
            0,
            0,
            0,
            h as u32,
            st.bright_bgra.as_ptr().cast(),
            &full_bmi,
            DIB_RGB_COLORS,
        );

        // 2. Sample pixel from RAM + compute DPI-scaled floating loupe card placement
        let dpi = st.dpi;
        let (r, g, b) = sample_bgra_rgb(&st.bright_bgra, w as u32, h as u32, st.cx, st.cy);
        let formatted = st.format.format(r, g, b);
        let swatch_col = (r as u32) | ((g as u32) << 8) | ((b as u32) << 16);

        let cell = scale_px(LOUPE_CELL, dpi);
        let grid_px = LOUPE_GRID * cell;
        let pad = scale_px(12, dpi);
        let bw1 = scale_px(1, dpi);
        let bw2 = scale_px(2, dpi);
        let min_inner_w = scale_px(232, dpi);
        let card_w = grid_px.max(min_inner_w) + pad * 2;
        let card_h = grid_px + scale_px(if st.hdr_active { 122 } else { 102 }, dpi);
        let offset = scale_px(24, dpi);
        let margin = scale_px(8, dpi);
        let card_x = if st.cx + offset + card_w <= w - margin {
            st.cx + offset
        } else {
            (st.cx - offset - card_w).max(margin)
        };
        let card_y = if st.cy + offset + card_h <= h - margin {
            st.cy + offset
        } else {
            (st.cy - offset - card_h).max(margin)
        };

        // Card container
        let rad = scale_px(12, dpi);
        let br_card = CreateSolidBrush(COL_CARD_BG);
        let pen_card = CreatePen(PS_SOLID, bw2, COL_AMBER);
        let old_b = SelectObject(mem, br_card);
        let old_p = SelectObject(mem, pen_card);
        let _ = RoundRect(mem, card_x, card_y, card_x + card_w, card_y + card_h, rad, rad);
        let _ = SelectObject(mem, old_b);
        let _ = SelectObject(mem, old_p);
        let _ = DeleteObject(br_card);
        let _ = DeleteObject(pen_card);

        // 3. Nearest-neighbour 11×11 magnified loupe directly from RAM
        let patch = extract_loupe_11x11_bgra(&st.bright_bgra, w as u32, h as u32, st.cx, st.cy);
        let patch_bmi = BitmapInfo {
            bmi_header: BitmapInfoHeader {
                bi_size: size_of::<BitmapInfoHeader>() as u32,
                bi_width: LOUPE_GRID,
                bi_height: -LOUPE_GRID,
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
        let gx = card_x + (card_w - grid_px) / 2;
        let gy = card_y + pad;
        let _ = SetStretchBltMode(mem, COLORONCOLOR);
        let _ = StretchDIBits(
            mem,
            gx,
            gy,
            grid_px,
            grid_px,
            0,
            0,
            LOUPE_GRID,
            LOUPE_GRID,
            patch.as_ptr().cast(),
            &patch_bmi,
            DIB_RGB_COLORS,
            SRCCOPY,
        );

        // Subtle pixel grid lines
        let pen_grid = CreatePen(PS_SOLID, 1, COL_GRID);
        let old_p = SelectObject(mem, pen_grid);
        for i in 0..=LOUPE_GRID {
            let x_line = gx + i * cell;
            let _ = MoveToEx(mem, x_line, gy, null_mut());
            let _ = LineTo(mem, x_line, gy + grid_px);
            let y_line = gy + i * cell;
            let _ = MoveToEx(mem, gx, y_line, null_mut());
            let _ = LineTo(mem, gx + grid_px, y_line);
        }
        let _ = SelectObject(mem, old_p);
        let _ = DeleteObject(pen_grid);

        // High-contrast center pixel reticle (outer black + inner white)
        let center_x = gx + (LOUPE_GRID / 2) * cell;
        let center_y = gy + (LOUPE_GRID / 2) * cell;
        let old_b = SelectObject(mem, GetStockObject(NULL_BRUSH));
        let pen_outer = CreatePen(PS_SOLID, bw2, COL_BLACK);
        let old_p = SelectObject(mem, pen_outer);
        let _ = Rectangle(
            mem,
            center_x - bw1,
            center_y - bw1,
            center_x + cell + bw2,
            center_y + cell + bw2,
        );
        let _ = SelectObject(mem, old_p);
        let _ = DeleteObject(pen_outer);

        let pen_inner = CreatePen(PS_SOLID, bw1, COL_WHITE);
        let old_p = SelectObject(mem, pen_inner);
        let _ = Rectangle(mem, center_x, center_y, center_x + cell + bw1, center_y + cell + bw1);
        let _ = SelectObject(mem, old_p);
        let _ = SelectObject(mem, old_b);
        let _ = DeleteObject(pen_inner);

        // 4. Swatch + formatted value + coords + optional HDR approx badge (DPI-scaled, RU+EN)
        SetBkMode(mem, TRANSPARENT);
        let inner_l = card_x + pad;
        let inner_r = card_x + card_w - pad;
        let info_y = gy + grid_px + scale_px(10, dpi);
        let sw_sz = scale_px(28, dpi);
        let sw_rc = Rect {
            left: inner_l,
            top: info_y,
            right: inner_l + sw_sz,
            bottom: info_y + sw_sz,
        };
        let br_sw = CreateSolidBrush(swatch_col);
        let _ = FillRect(mem, &sw_rc, br_sw);
        let _ = DeleteObject(br_sw);
        let pen_sw = CreatePen(PS_SOLID, bw1, COL_BORDER);
        let old_p = SelectObject(mem, pen_sw);
        let old_b = SelectObject(mem, GetStockObject(NULL_BRUSH));
        let _ = Rectangle(mem, sw_rc.left, sw_rc.top, sw_rc.right, sw_rc.bottom);
        let _ = SelectObject(mem, old_b);
        let _ = SelectObject(mem, old_p);
        let _ = DeleteObject(pen_sw);

        let txt_l = inner_l + sw_sz + scale_px(8, dpi);
        draw_text_line(
            mem,
            st.font_mono,
            COL_TEXT,
            &formatted,
            Rect {
                left: txt_l,
                top: info_y - scale_px(1, dpi),
                right: inner_r,
                bottom: info_y + scale_px(18, dpi),
            },
            DT_LEFT | DT_VCENTER,
        );
        let meta = format!("{} · {},{}", st.format.label(), st.vx + st.cx, st.vy + st.cy);
        draw_text_line(
            mem,
            st.font_small,
            COL_MUTED,
            &meta,
            Rect {
                left: txt_l,
                top: info_y + scale_px(17, dpi),
                right: inner_r,
                bottom: info_y + scale_px(33, dpi),
            },
            DT_LEFT | DT_VCENTER,
        );

        let mut hint_y = info_y + scale_px(38, dpi);
        let line_h = scale_px(17, dpi);
        if st.hdr_active {
            let hdr_lbl = if st.ru {
                "HDR приблиз. (SDR захват)"
            } else {
                "HDR approx (SDR capture)"
            };
            draw_text_line(
                mem,
                st.font_bold,
                COL_AMBER,
                hdr_lbl,
                Rect {
                    left: inner_l,
                    top: hint_y,
                    right: inner_r,
                    bottom: hint_y + line_h,
                },
                DT_CENTER | DT_VCENTER,
            );
            hint_y += line_h + scale_px(2, dpi);
        }
        let hint1 = if st.ru {
            "[F] Формат · Стрелки ±1px"
        } else {
            "[F] Format · Arrows ±1px"
        };
        let hint2 = if st.ru {
            "Клик/Enter Копир · Esc"
        } else {
            "Click/Enter Copy · Esc"
        };
        draw_text_line(
            mem,
            st.font_small,
            COL_CYAN,
            hint1,
            Rect {
                left: inner_l,
                top: hint_y,
                right: inner_r,
                bottom: hint_y + line_h,
            },
            DT_CENTER | DT_VCENTER,
        );
        draw_text_line(
            mem,
            st.font_small,
            COL_MUTED,
            hint2,
            Rect {
                left: inner_l,
                top: hint_y + line_h,
                right: inner_r,
                bottom: hint_y + line_h * 2,
            },
            DT_CENTER | DT_VCENTER,
        );

        let _ = BitBlt(hdc, 0, 0, w, h, mem, 0, 0, SRCCOPY);
        let _ = SelectObject(mem, old_bmp);
        let _ = DeleteObject(bmp);
        let _ = DeleteDC(mem);
        let _ = EndPaint(hwnd, &ps);
    }
}

unsafe extern "system" fn picker_wnd_proc(
    hwnd: isize,
    msg: u32,
    wparam: usize,
    lparam: isize,
) -> isize {
    unsafe {
        let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const RefCell<PickerState>;
        if ptr.is_null() {
            return DefWindowProcW(hwnd, msg, wparam, lparam);
        }
        let cell = &*ptr;
        match msg {
            WM_ERASEBKGND => 1,
            WM_PAINT => {
                if let Ok(st) = cell.try_borrow() {
                    paint_picker(hwnd, &st);
                } else {
                    let mut ps: PaintStruct = zeroed();
                    let _ = BeginPaint(hwnd, &mut ps);
                    let _ = EndPaint(hwnd, &ps);
                }
                0
            }
            WM_MOUSEMOVE => {
                let x = (lparam & 0xFFFF) as i16 as i32;
                let y = ((lparam >> 16) & 0xFFFF) as i16 as i32;
                let changed = if let Ok(mut st) = cell.try_borrow_mut() {
                    let nx = x.clamp(0, st.width.saturating_sub(1));
                    let ny = y.clamp(0, st.height.saturating_sub(1));
                    if nx != st.cx || ny != st.cy {
                        st.cx = nx;
                        st.cy = ny;
                        true
                    } else {
                        false
                    }
                } else {
                    false
                };
                if changed {
                    let _ = InvalidateRect(hwnd, null(), 0);
                }
                0
            }
            WM_LBUTTONDOWN => {
                let x = (lparam & 0xFFFF) as i16 as i32;
                let y = ((lparam >> 16) & 0xFFFF) as i16 as i32;
                let picked = if let Ok(mut st) = cell.try_borrow_mut() {
                    st.cx = x.clamp(0, st.width.saturating_sub(1));
                    st.cy = y.clamp(0, st.height.saturating_sub(1));
                    let (r, g, b) = sample_bgra_rgb(
                        &st.bright_bgra,
                        st.width as u32,
                        st.height as u32,
                        st.cx,
                        st.cy,
                    );
                    let val = st.format.format(r, g, b);
                    st.copied_value = Some(val.clone());
                    Some(val)
                } else {
                    None
                };
                if let Some(val) = picked {
                    let _ = write_clipboard_text(hwnd, &val);
                }
                let _ = DestroyWindow(hwnd);
                0
            }
            WM_RBUTTONDOWN => {
                let _ = DestroyWindow(hwnd);
                0
            }
            WM_KEYDOWN => {
                let mut nudge: Option<(i32, i32)> = None;
                let mut should_close = false;
                let mut commit_val: Option<String> = None;
                let mut need_repaint = false;

                if let Ok(mut st) = cell.try_borrow_mut() {
                    match wparam {
                        VK_ESCAPE => {
                            should_close = true;
                        }
                        VK_F => {
                            st.format = st.format.next();
                            need_repaint = true;
                        }
                        VK_LEFT => {
                            st.cx = (st.cx - 1).clamp(0, st.width.saturating_sub(1));
                            nudge = Some((st.vx + st.cx, st.vy + st.cy));
                            need_repaint = true;
                        }
                        VK_RIGHT => {
                            st.cx = (st.cx + 1).clamp(0, st.width.saturating_sub(1));
                            nudge = Some((st.vx + st.cx, st.vy + st.cy));
                            need_repaint = true;
                        }
                        VK_UP => {
                            st.cy = (st.cy - 1).clamp(0, st.height.saturating_sub(1));
                            nudge = Some((st.vx + st.cx, st.vy + st.cy));
                            need_repaint = true;
                        }
                        VK_DOWN => {
                            st.cy = (st.cy + 1).clamp(0, st.height.saturating_sub(1));
                            nudge = Some((st.vx + st.cx, st.vy + st.cy));
                            need_repaint = true;
                        }
                        VK_RETURN => {
                            let (r, g, b) = sample_bgra_rgb(
                                &st.bright_bgra,
                                st.width as u32,
                                st.height as u32,
                                st.cx,
                                st.cy,
                            );
                            let val = st.format.format(r, g, b);
                            st.copied_value = Some(val.clone());
                            commit_val = Some(val);
                            should_close = true;
                        }
                        _ => {}
                    }
                }
                // All Win32 side effects happen AFTER dropping the RefCell borrow!
                if let Some((sx, sy)) = nudge {
                    let _ = SetCursorPos(sx, sy);
                }
                if let Some(val) = commit_val {
                    let _ = write_clipboard_text(hwnd, &val);
                }
                if should_close {
                    let _ = DestroyWindow(hwnd);
                } else if need_repaint {
                    let _ = InvalidateRect(hwnd, null(), 0);
                }
                0
            }
            WM_CLOSE => {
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

/// Launches the RAM color picker using an already-captured virtual desktop BGRA buffer
/// (zero extra screen capture when invoked via `C` from `ocr_snip.rs`!).
pub fn run_with_frozen_frame(vx: i32, vy: i32, vw: i32, vh: i32, bright_bgra: Vec<u8>) {
    unsafe {
        let _ = SetProcessDpiAwarenessContext(-4isize);
        let cls_w = to_wide_nul(WINDOW_CLASS);
        let existing = FindWindowW(cls_w.as_ptr(), null());
        if existing != 0 {
            let _ = PostMessageW(existing, WM_CLOSE, 0, 0);
            return;
        }

        let hinst = GetModuleHandleW(null());
        let wc = WndClassExW {
            cb_size: size_of::<WndClassExW>() as u32,
            style: CS_HREDRAW | CS_VREDRAW,
            lpfn_wnd_proc: picker_wnd_proc,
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

        let title_w = to_wide_nul("RustWin Color Picker");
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

        let mut cur = Point { x: vx + vw / 2, y: vy + vh / 2 };
        let _ = GetCursorPos(&mut cur);
        let init_cx = (cur.x - vx).clamp(0, vw.saturating_sub(1));
        let init_cy = (cur.y - vy).clamp(0, vh.saturating_sub(1));

        let raw_dpi = GetDpiForWindow(hwnd);
        let dpi = if raw_dpi == 0 { 96 } else { raw_dpi.max(96) };
        let ru = rustwin_vram::paths::is_ui_russian();

        let ui_face = to_wide_nul(rustwin_vram::nt_basis::ui_font_fallback());
        let mono_face = to_wide_nul(rustwin_vram::nt_basis::mono_font_fallback());
        let font_bold = CreateFontW(
            -scale_px(13, dpi), 0, 0, 0, FW_BOLD, 0, 0, 0, 1, 0, 0, CLEARTYPE_QUALITY, 0, ui_face.as_ptr(),
        );
        let font_mono = CreateFontW(
            -scale_px(15, dpi), 0, 0, 0, FW_BOLD, 0, 0, 0, 1, 0, 0, CLEARTYPE_QUALITY, 0, mono_face.as_ptr(),
        );
        let font_small = CreateFontW(
            -scale_px(12, dpi), 0, 0, 0, FW_NORMAL, 0, 0, 0, 1, 0, 0, CLEARTYPE_QUALITY, 0, ui_face.as_ptr(),
        );

        let hdr_active = is_hdr_or_acm_active();
        let raw_state = Box::into_raw(Box::new(RefCell::new(PickerState {
            vx,
            vy,
            width: vw,
            height: vh,
            dpi,
            ru,
            bright_bgra,
            cx: init_cx,
            cy: init_cy,
            format: ColorFormat::Hex,
            hdr_active,
            copied_value: None,
            font_bold,
            font_mono,
            font_small,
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
        if let Some(ref val) = st.copied_value {
            let label = match (st.ru, st.hdr_active) {
                (true, true) => "ЦВЕТ (HDR прибл.)",
                (true, false) => "ЦВЕТ",
                (false, true) => "COLOR (HDR approx)",
                (false, false) => "COLOR",
            };
            let _ = push_osd_via_ipc(label, val, 100, "cyan");
        }
    }
}

/// Captures the virtual desktop into RAM and opens the 11×11 Color Picker Loupe (`--color`).
pub fn run_standalone_color_picker() {
    unsafe {
        let _ = SetProcessDpiAwarenessContext(-4isize);
        let vx = GetSystemMetrics(SM_XVIRTUALSCREEN);
        let vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
        let vw = GetSystemMetrics(SM_CXVIRTUALSCREEN).max(1);
        let vh = GetSystemMetrics(SM_CYVIRTUALSCREEN).max(1);
        let Ok(bright_bgra) = capture_screen_bgra(vx, vy, vw as u32, vh as u32) else {
            let ru = rustwin_vram::paths::is_ui_russian();
            let _ = push_osd_via_ipc(
                if ru { "ЦВЕТ" } else { "COLOR" },
                if ru { "Ошибка захвата экрана" } else { "Screen capture failed" },
                0,
                "coral",
            );
            return;
        };
        run_with_frozen_frame(vx, vy, vw, vh, bright_bgra);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sample_bgra_reads_exact_ram_pixels_and_clamps() {
        // 2x2 BGRA: (0,0)=red(255,0,0), (1,0)=green(0,255,0), (0,1)=blue(0,0,255), (1,1)=amber(245,166,35)
        let buf = vec![
            0, 0, 255, 255,   0, 255, 0, 255,
            255, 0, 0, 255,   35, 166, 245, 255,
        ];
        assert_eq!(sample_bgra_rgb(&buf, 2, 2, 0, 0), (255, 0, 0));
        assert_eq!(sample_bgra_rgb(&buf, 2, 2, 1, 0), (0, 255, 0));
        assert_eq!(sample_bgra_rgb(&buf, 2, 2, 0, 1), (0, 0, 255));
        assert_eq!(sample_bgra_rgb(&buf, 2, 2, 1, 1), (245, 166, 35));
        // Out-of-bounds clamps safely
        assert_eq!(sample_bgra_rgb(&buf, 2, 2, -5, -5), (255, 0, 0));
        assert_eq!(sample_bgra_rgb(&buf, 2, 2, 99, 99), (245, 166, 35));
    }

    #[test]
    fn color_format_and_hsl_conversion_are_accurate() {
        assert_eq!(ColorFormat::Hex.format(245, 166, 35), "#F5A623");
        assert_eq!(ColorFormat::Rgb.format(245, 166, 35), "rgb(245, 166, 35)");
        assert_eq!(rgb_to_hsl(255, 0, 0), (0, 100, 50));
        assert_eq!(rgb_to_hsl(0, 255, 0), (120, 100, 50));
        assert_eq!(rgb_to_hsl(0, 0, 255), (240, 100, 50));
        assert_eq!(rgb_to_hsl(128, 128, 128), (0, 0, 50));
        assert_eq!(ColorFormat::Hsl.format(0, 255, 0), "hsl(120, 100%, 50%)");
        assert_eq!(ColorFormat::Hex.next().next().next(), ColorFormat::Hex);
    }

    #[test]
    fn extract_loupe_patch_has_exact_11x11_dimensions() {
        let img = vec![0xAAu8; 4 * 4 * 4];
        let patch = extract_loupe_11x11_bgra(&img, 4, 4, 0, 0);
        assert_eq!(patch.len(), 11 * 11 * 4);
        // Center pixel (5, 5) corresponds to source (0, 0)
        let center = (5 * 11 + 5) * 4;
        assert_eq!(&patch[center..center + 4], &[0xAA, 0xAA, 0xAA, 255]);
    }

    #[test]
    fn color_picker_scales_cleanly_for_225_pct_dpi() {
        assert_eq!(scale_px(14, 96), 14);
        assert_eq!(scale_px(14, 216), 32); // 14 * 2.25 = 31.5 -> 32
        assert_eq!(scale_px(15, 216), 34);
        assert_eq!(scale_px(0, 216), 1);
    }
}
