// SPDX-License-Identifier: Apache-2.0
//! Native Zero-VRAM Win32 32bpp DIBSection + GDI 3-Screen Wizard Renderer & Pure-Rust PNG Exporter.
//!
//! - Uses a single top-down 32bpp `CreateDIBSection` offscreen canvas (0.0 MiB GPU VRAM).
//! - Renders the exact same `paint_to_dc` routine for both live `WM_PAINT` and headless
//!   `--test-render-setup` PNG snapshots.
//! - Zero external crates: pure-Rust CRC-32 + Adler-32 + stored-block RFC 1950/1951 PNG encoder.

use std::ffi::{OsStr, c_void};
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr::null_mut;

use rustwin_vram::suite_catalog::{self, IncumbentAdvice, PaidIncumbents, SuiteApp, SuitePack};

use crate::{InstallReport, 
    AsyncJobKind, BtnAction, Hit, InstallScope, JobOutcome, SetupApp, SetupLook, SetupScreen,
    VERSION, is_safe_non_reparse_path,
};

pub const DEFAULT_W_DIP: i32 = 960;
pub const DEFAULT_H_DIP: i32 = 640;

const PS_SOLID: i32 = 0;
const DC_BRUSH: i32 = 18;
const DC_PEN: i32 = 19;
const TRANSPARENT: i32 = 1;
const SRCCOPY: u32 = 0x00CC_0020;
const CLEARTYPE_QUALITY: u32 = 5;
const DIB_RGB_COLORS: u32 = 0;
const BI_RGB: u32 = 0;

pub const DT_LEFT: u32 = 0x0000;
pub const DT_CENTER: u32 = 0x0001;
pub const DT_RIGHT: u32 = 0x0002;
pub const DT_VCENTER: u32 = 0x0004;
pub const DT_WORDBREAK: u32 = 0x0010;
pub const DT_SINGLELINE: u32 = 0x0020;
pub const DT_NOPREFIX: u32 = 0x0800;
pub const DT_END_ELLIPSIS: u32 = 0x8000;

pub const fn rgb(r: u8, g: u8, b: u8) -> u32 {
    (r as u32) | ((g as u32) << 8) | ((b as u32) << 16)
}

#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Rect {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

impl Rect {
    pub fn new(x: i32, y: i32, w: i32, h: i32) -> Self {
        Self {
            left: x,
            top: y,
            right: x + w,
            bottom: y + h,
        }
    }

    pub fn width(self) -> i32 {
        (self.right - self.left).max(0)
    }

    pub fn height(self) -> i32 {
        (self.bottom - self.top).max(0)
    }

    pub fn contains(self, x: i32, y: i32) -> bool {
        x >= self.left && x < self.right && y >= self.top && y < self.bottom
    }

    pub fn intersect(self, other: Rect) -> Option<Rect> {
        let l = self.left.max(other.left);
        let t = self.top.max(other.top);
        let r = self.right.min(other.right);
        let b = self.bottom.min(other.bottom);
        if r > l && b > t {
            Some(Rect {
                left: l,
                top: t,
                right: r,
                bottom: b,
            })
        } else {
            None
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Size {
    cx: i32,
    cy: i32,
}

#[repr(C)]
pub(crate) struct BitmapInfoHeader {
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
    bmi_colors: [u32; 1],
}

#[link(name = "user32")]
unsafe extern "system" {
    fn DrawTextW(hdc: isize, text: *const u16, len: i32, rc: *mut Rect, fmt: u32) -> i32;
    fn FillRect(hdc: isize, rc: *const Rect, brush: isize) -> i32;
}

#[link(name = "gdi32")]
unsafe extern "system" {
    fn CreateCompatibleDC(hdc: isize) -> isize;
    fn CreateDIBSection(
        hdc: isize,
        pbmi: *const BitmapInfo,
        usage: u32,
        ppv_bits: *mut *mut c_void,
        h_section: isize,
        offset: u32,
    ) -> isize;
    fn SelectObject(hdc: isize, obj: isize) -> isize;
    fn DeleteObject(obj: isize) -> i32;
    fn DeleteDC(hdc: isize) -> i32;
    fn GdiFlush() -> i32;
    fn BitBlt(
        dst: isize,
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        src: isize,
        sx: i32,
        sy: i32,
        rop: u32,
    ) -> i32;
    fn GetStockObject(idx: i32) -> isize;
    fn SetDCBrushColor(hdc: isize, color: u32) -> u32;
    fn SetDCPenColor(hdc: isize, color: u32) -> u32;
    fn CreatePen(style: i32, width: i32, color: u32) -> isize;
    fn RoundRect(hdc: isize, l: i32, t: i32, r: i32, b: i32, rw: i32, rh: i32) -> i32;
    fn Ellipse(hdc: isize, l: i32, t: i32, r: i32, b: i32) -> i32;
    fn CreateRectRgn(x1: i32, y1: i32, x2: i32, y2: i32) -> isize;
    fn SelectClipRgn(hdc: isize, hrgn: isize) -> i32;
    fn MoveToEx(hdc: isize, x: i32, y: i32, lppt: *mut c_void) -> i32;
    fn LineTo(hdc: isize, x: i32, y: i32) -> i32;
    fn SetBkMode(hdc: isize, mode: i32) -> i32;
    fn SetTextColor(hdc: isize, color: u32) -> u32;
    fn GetTextExtentPoint32W(hdc: isize, text: *const u16, len: i32, sz: *mut Size) -> i32;
    fn CreateFontW(
        h: i32,
        w: i32,
        esc: i32,
        ori: i32,
        wt: i32,
        it: u32,
        un: u32,
        st: u32,
        cs: u32,
        op: u32,
        cp: u32,
        q: u32,
        pf: u32,
        face: *const u16,
    ) -> isize;
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

pub fn dip(dpi: u32, v: i32) -> i32 {
    (v as i64 * dpi as i64 / 96) as i32
}

struct Palette {
    bg: u32,
    surface: u32,
    surface_alt: u32,
    pill: u32,
    hover: u32,
    selected_bg: u32,
    border: u32,
    border_soft: u32,
    specular: u32,
    text: u32,
    text_sec: u32,
    muted: u32,
    accent: u32,
    accent_hover: u32,
    accent_dim: u32,
    ink: u32,
    green: u32,
    green_bg: u32,
    green_dim: u32,
    coral: u32,
    coral_bg: u32,
    warn_bg: u32,
    blue_win: u32,
    blue_win_bg: u32,
    blue_win_dim: u32,
}

const PAL: Palette = Palette {
    bg: rgb(16, 19, 24),          // #101318 canvas
    surface: rgb(24, 29, 36),     // #181D24 cards
    surface_alt: rgb(28, 34, 43), // #1C222B nested cards
    pill: rgb(33, 40, 51),        // #212833 elevated
    hover: rgb(42, 51, 66),       // #2A3342 hover
    selected_bg: rgb(39, 34, 25), // warm selected tint
    border: rgb(52, 61, 73),      // #343D49 hairline borders
    border_soft: rgb(38, 46, 56), // subtle inner divider
    specular: rgb(70, 82, 99),    // top specular edge
    text: rgb(244, 246, 250),     // #F4F6FA primary text
    text_sec: rgb(193, 202, 214), // #C1CAD6 secondary text
    muted: rgb(156, 170, 188),    // #9CAABC muted text
    accent: rgb(246, 173, 53),    // #F6AD35 warm amber accent
    accent_hover: rgb(255, 190, 79),
    accent_dim: rgb(156, 109, 34),
    ink: rgb(16, 19, 24),         // #101318 ink on amber
    green: rgb(56, 224, 140),
    green_bg: rgb(18, 38, 30),
    green_dim: rgb(42, 134, 88),
    coral: rgb(232, 106, 92),
    coral_bg: rgb(44, 24, 26),
    warn_bg: rgb(42, 33, 18),
    blue_win: rgb(76, 160, 245),
    blue_win_bg: rgb(20, 34, 52),
    blue_win_dim: rgb(54, 114, 176),
};

struct Fonts {
    title: isize,
    h2: isize,
    card_title: isize,
    sub: isize,
    body: isize,
    small: isize,
    badge: isize,
    mono: isize,
    mono_b: isize,
    mono_xs: isize,
}

impl Fonts {
    fn create(dpi: u32) -> Self {
        let d = |v: i32| dip(dpi, v).max(8);
        Self {
            title: make_font("Segoe UI", d(19), 700),
            h2: make_font("Segoe UI", d(15), 700),
            card_title: make_font("Segoe UI", d(13), 700),
            sub: make_font("Segoe UI", d(13), 600),
            body: make_font("Segoe UI", d(12), 400),
            small: make_font("Segoe UI", d(11), 500),
            badge: make_font("Segoe UI", d(10), 700),
            mono: make_font("Consolas", d(11), 500),
            mono_b: make_font("Consolas", d(11), 700),
            mono_xs: make_font("Consolas", d(10), 600),
        }
    }
}

impl Drop for Fonts {
    fn drop(&mut self) {
        for f in [
            self.title,
            self.h2,
            self.card_title,
            self.sub,
            self.body,
            self.small,
            self.badge,
            self.mono,
            self.mono_b,
            self.mono_xs,
        ] {
            if f != 0 {
                unsafe {
                    let _ = DeleteObject(f);
                }
            }
        }
    }
}

fn make_font(face: &str, px: i32, wt: i32) -> isize {
    let w = to_wide_nul(face);
    unsafe { CreateFontW(-px, 0, 0, 0, wt, 0, 0, 0, 1, 0, 0, CLEARTYPE_QUALITY, 0, w.as_ptr()) }
}

fn fill_solid(hdc: isize, rc: Rect, col: u32) {
    if rc.width() <= 0 || rc.height() <= 0 {
        return;
    }
    unsafe {
        let br = GetStockObject(DC_BRUSH);
        let _ = SetDCBrushColor(hdc, col);
        let _ = FillRect(hdc, &rc, br);
    }
}

fn draw_round(hdc: isize, rc: Rect, fill: u32, border: u32, r: i32) {
    if rc.width() <= 0 || rc.height() <= 0 {
        return;
    }
    // Win32 GDI `RoundRect` expects ellipse diameter (`2 * radius`), not radius.
    let dia = (r.max(0) * 2).min(rc.width()).min(rc.height());
    unsafe {
        let _ = SelectObject(hdc, GetStockObject(DC_BRUSH));
        let _ = SelectObject(hdc, GetStockObject(DC_PEN));
        let _ = SetDCBrushColor(hdc, fill);
        let _ = SetDCPenColor(hdc, border);
        let _ = RoundRect(hdc, rc.left, rc.top, rc.right, rc.bottom, dia, dia);
    }
}

fn draw_round_thick(hdc: isize, rc: Rect, fill: u32, border: u32, r: i32, stroke_px: i32) {
    if rc.width() <= 0 || rc.height() <= 0 {
        return;
    }
    let dia = (r.max(0) * 2).min(rc.width()).min(rc.height());
    unsafe {
        let pen = CreatePen(PS_SOLID, stroke_px.max(1), border);
        let old_p = SelectObject(hdc, pen);
        let _ = SelectObject(hdc, GetStockObject(DC_BRUSH));
        let _ = SetDCBrushColor(hdc, fill);
        let _ = RoundRect(hdc, rc.left, rc.top, rc.right, rc.bottom, dia, dia);
        let _ = SelectObject(hdc, old_p);
        let _ = DeleteObject(pen);
        let _ = SelectObject(hdc, GetStockObject(DC_PEN));
    }
}

fn draw_top_specular(hdc: isize, rc: Rect, col: u32, inset: i32) {
    let w = rc.width() - inset * 2;
    if w > 8 {
        fill_solid(hdc, Rect::new(rc.left + inset, rc.top + 1, w, 1), col);
    }
}

fn draw_txt(hdc: isize, font: isize, col: u32, text: &str, mut rc: Rect, flags: u32) {
    if text.is_empty() || rc.width() <= 0 || rc.height() <= 0 {
        return;
    }
    let w: Vec<u16> = text.encode_utf16().chain(Some(0)).collect();
    unsafe {
        let old = SelectObject(hdc, font);
        let _ = SetTextColor(hdc, col);
        let _ = DrawTextW(hdc, w.as_ptr(), (w.len() - 1) as i32, &mut rc, flags | DT_NOPREFIX);
        let _ = SelectObject(hdc, old);
    }
}

fn measure_txt_w(hdc: isize, font: isize, text: &str) -> i32 {
    if text.is_empty() || hdc == 0 {
        return 0;
    }
    let w: Vec<u16> = text.encode_utf16().collect();
    let mut sz = Size::default();
    unsafe {
        let old = SelectObject(hdc, font);
        let _ = GetTextExtentPoint32W(hdc, w.as_ptr(), w.len() as i32, &mut sz);
        let _ = SelectObject(hdc, old);
    }
    sz.cx.max(0)
}

fn draw_checkmark(hdc: isize, box_rc: Rect, col: u32, stroke: i32) {
    let w = box_rc.width();
    let h = box_rc.height();
    let x1 = box_rc.left + (w * 24) / 100;
    let y1 = box_rc.top + (h * 52) / 100;
    let x2 = box_rc.left + (w * 43) / 100;
    let y2 = box_rc.top + (h * 72) / 100;
    let x3 = box_rc.left + (w * 78) / 100;
    let y3 = box_rc.top + (h * 28) / 100;
    unsafe {
        let pen = CreatePen(PS_SOLID, stroke.max(2), col);
        let old = SelectObject(hdc, pen);
        let _ = MoveToEx(hdc, x1, y1, null_mut());
        let _ = LineTo(hdc, x2, y2);
        let _ = LineTo(hdc, x3, y3);
        let _ = SelectObject(hdc, old);
        let _ = DeleteObject(pen);
        let _ = SelectObject(hdc, GetStockObject(DC_PEN));
    }
}

fn draw_checkbox(hdc: isize, rc: Rect, checked: bool, partial: bool, dpi: u32) {
    let r = dip(dpi, 4).max(3);
    if checked || partial {
        draw_round(hdc, rc, PAL.accent, PAL.accent, r);
        let stroke = dip(dpi, 2).max(2);
        if checked {
            draw_checkmark(hdc, rc, PAL.ink, stroke);
        } else {
            let cy = (rc.top + rc.bottom) / 2;
            let pad = (rc.width() * 24) / 100;
            fill_solid(
                hdc,
                Rect::new(rc.left + pad, cy - stroke / 2, rc.width() - pad * 2, stroke),
                PAL.ink,
            );
        }
    } else {
        let stroke = (dpi / 144).max(1) as i32;
        draw_round_thick(hdc, rc, PAL.bg, rgb(92, 108, 134), r, stroke);
    }
}

fn draw_radio_accent(hdc: isize, rc: Rect, selected: bool, accent: u32, fill_bg: u32, dpi: u32) {
    unsafe {
        let _ = SelectObject(hdc, GetStockObject(DC_BRUSH));
        let _ = SelectObject(hdc, GetStockObject(DC_PEN));
        if selected {
            let pen = CreatePen(PS_SOLID, dip(dpi, 2).max(2), accent);
            let old = SelectObject(hdc, pen);
            let _ = SetDCBrushColor(hdc, fill_bg);
            let _ = Ellipse(hdc, rc.left, rc.top, rc.right, rc.bottom);
            let _ = SelectObject(hdc, old);
            let _ = DeleteObject(pen);
            let _ = SelectObject(hdc, GetStockObject(DC_PEN));

            let ins = (rc.width() * 27 / 100).max(3);
            let _ = SetDCBrushColor(hdc, accent);
            let _ = SetDCPenColor(hdc, accent);
            let _ = Ellipse(hdc, rc.left + ins, rc.top + ins, rc.right - ins, rc.bottom - ins);
        } else {
            let pen = CreatePen(PS_SOLID, (dpi / 144).max(1) as i32, rgb(92, 108, 134));
            let old = SelectObject(hdc, pen);
            let _ = SetDCBrushColor(hdc, PAL.bg);
            let _ = Ellipse(hdc, rc.left, rc.top, rc.right, rc.bottom);
            let _ = SelectObject(hdc, old);
            let _ = DeleteObject(pen);
            let _ = SelectObject(hdc, GetStockObject(DC_PEN));
        }
    }
}

fn draw_radio(hdc: isize, rc: Rect, selected: bool, dpi: u32) {
    draw_radio_accent(hdc, rc, selected, PAL.accent, PAL.selected_bg, dpi);
}

fn draw_chevron(hdc: isize, rc: Rect, expanded: bool, col: u32, stroke: i32) {
    let cx = (rc.left + rc.right) / 2;
    let cy = (rc.top + rc.bottom) / 2;
    let s = (rc.width().min(rc.height()) / 5).max(3);
    unsafe {
        let pen = CreatePen(PS_SOLID, stroke.max(2), col);
        let old = SelectObject(hdc, pen);
        if expanded {
            let _ = MoveToEx(hdc, cx - s, cy - s / 2, null_mut());
            let _ = LineTo(hdc, cx, cy + s / 2);
            let _ = LineTo(hdc, cx + s, cy - s / 2);
        } else {
            let _ = MoveToEx(hdc, cx - s / 2, cy - s, null_mut());
            let _ = LineTo(hdc, cx + s / 2, cy);
            let _ = LineTo(hdc, cx - s / 2, cy + s);
        }
        let _ = SelectObject(hdc, old);
        let _ = DeleteObject(pen);
        let _ = SelectObject(hdc, GetStockObject(DC_PEN));
    }
}

fn draw_warn_triangle(hdc: isize, rc: Rect, col: u32, stroke: i32) {
    let cx = (rc.left + rc.right) / 2;
    let top = rc.top + 1;
    let bot = rc.bottom - 1;
    let left = rc.left + 1;
    let right = rc.right - 1;
    unsafe {
        let pen = CreatePen(PS_SOLID, stroke.max(1), col);
        let old = SelectObject(hdc, pen);
        let _ = MoveToEx(hdc, cx, top, null_mut());
        let _ = LineTo(hdc, right, bot);
        let _ = LineTo(hdc, left, bot);
        let _ = LineTo(hdc, cx, top);
        // Exclamation mark inside triangle
        let stem_top = top + (bot - top) * 35 / 100;
        let stem_bot = top + (bot - top) * 66 / 100;
        let _ = MoveToEx(hdc, cx, stem_top, null_mut());
        let _ = LineTo(hdc, cx, stem_bot);
        let _ = SelectObject(hdc, old);
        let _ = DeleteObject(pen);
        let _ = SelectObject(hdc, GetStockObject(DC_PEN));
    }
    let dot_sz = stroke.max(2);
    let dot_y = top + (bot - top) * 78 / 100;
    fill_solid(hdc, Rect::new(cx - dot_sz / 2, dot_y, dot_sz, dot_sz), col);
}

/// Top-down 32bpp DIBSection buffer (owned and released on Drop).
pub struct OffscreenDib {
    mem_dc: isize,
    bmp: isize,
    old_bmp: isize,
    bits: *mut u32,
    w: i32,
    h: i32,
}

impl OffscreenDib {
    pub fn new(ref_dc: isize, w: i32, h: i32) -> Result<Self, String> {
        let w = w.max(1);
        let h = h.max(1);
        unsafe {
            let dc = CreateCompatibleDC(ref_dc);
            if dc == 0 {
                return Err("CreateCompatibleDC failed".into());
            }
            let mut bi: BitmapInfo = zeroed();
            bi.bmi_header.bi_size = size_of::<BitmapInfoHeader>() as u32;
            bi.bmi_header.bi_width = w;
            bi.bmi_header.bi_height = -h; // top-down DIB
            bi.bmi_header.bi_planes = 1;
            bi.bmi_header.bi_bit_count = 32;
            bi.bmi_header.bi_compression = BI_RGB;
            let mut bits: *mut c_void = null_mut();
            let bmp = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, &mut bits, 0, 0);
            if bmp == 0 || bits.is_null() {
                let _ = DeleteDC(dc);
                return Err("CreateDIBSection failed".into());
            }
            let old = SelectObject(dc, bmp);
            SetBkMode(dc, TRANSPARENT);
            let _ = SelectObject(dc, GetStockObject(DC_BRUSH));
            let _ = SelectObject(dc, GetStockObject(DC_PEN));
            Ok(Self {
                mem_dc: dc,
                bmp,
                old_bmp: old,
                bits: bits.cast::<u32>(),
                w,
                h,
            })
        }
    }

    pub fn hdc(&self) -> isize {
        self.mem_dc
    }

    pub fn blit_to(&self, dst_hdc: isize) {
        unsafe {
            let _ = BitBlt(dst_hdc, 0, 0, self.w, self.h, self.mem_dc, 0, 0, SRCCOPY);
        }
    }

    pub fn encode_png(&self) -> Result<Vec<u8>, String> {
        if self.bits.is_null() || self.w <= 0 || self.h <= 0 {
            return Err("OffscreenDib has no active buffer".into());
        }
        unsafe {
            let _ = GdiFlush();
        }
        let w = self.w as usize;
        let h = self.h as usize;
        let px_count = w.checked_mul(h).ok_or("DIB pixel overflow")?;
        let mut rgb = Vec::with_capacity(px_count.saturating_mul(3));
        // SAFETY: `self.bits` owns `w * h` contiguous 32bpp BGRA pixels until `Drop`.
        let slice = unsafe { std::slice::from_raw_parts(self.bits, px_count) };
        for &px in slice {
            rgb.push(((px >> 16) & 0xFF) as u8);
            rgb.push(((px >> 8) & 0xFF) as u8);
            rgb.push((px & 0xFF) as u8);
        }
        Ok(encode_rgb_png(self.w as u32, self.h as u32, &rgb))
    }
}

impl Drop for OffscreenDib {
    fn drop(&mut self) {
        if self.mem_dc != 0 {
            unsafe {
                if self.old_bmp != 0 {
                    let _ = SelectObject(self.mem_dc, self.old_bmp);
                }
                if self.bmp != 0 {
                    let _ = DeleteObject(self.bmp);
                }
                let _ = DeleteDC(self.mem_dc);
            }
        }
    }
}

// ---------------- Pure-Rust Lossless PNG Encoder (0 External Crates) ----------------

fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn adler32(bytes: &[u8]) -> u32 {
    const MOD: u32 = 65_521;
    let mut s1: u32 = 1;
    let mut s2: u32 = 0;
    for &b in bytes {
        s1 = (s1 + u32::from(b)) % MOD;
        s2 = (s2 + s1) % MOD;
    }
    (s2 << 16) | s1
}

fn push_png_chunk(out: &mut Vec<u8>, chunk_type: [u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    let start = out.len();
    out.extend_from_slice(&chunk_type);
    out.extend_from_slice(data);
    let crc = crc32_ieee(&out[start..]);
    out.extend_from_slice(&crc.to_be_bytes());
}

const MAX_PNG_RAW_BYTES: usize = 128 * 1024 * 1024;

/// Zero-crate pure-Rust 24-bit RGB PNG encoder (`IHDR` + stored-block zlib `IDAT` + `IEND`).
pub fn encode_rgb_png(width: u32, height: u32, rgb: &[u8]) -> Vec<u8> {
    let Some(stride) = (width as usize).checked_mul(3) else {
        return Vec::new();
    };
    let Some(row_bytes) = stride.checked_add(1) else {
        return Vec::new();
    };
    let Some(raw_len) = (height as usize).checked_mul(row_bytes) else {
        return Vec::new();
    };
    if raw_len > MAX_PNG_RAW_BYTES {
        return Vec::new();
    }
    let mut raw = Vec::with_capacity(raw_len);
    for row in 0..(height as usize) {
        raw.push(0u8); // filter type 0 (None)
        let row_start = row.saturating_mul(stride);
        let row_end = row_start.saturating_add(stride).min(rgb.len());
        if row_start < row_end {
            raw.extend_from_slice(&rgb[row_start..row_end]);
        }
        let written = row_end.saturating_sub(row_start);
        if written < stride {
            raw.resize(raw.len() + (stride - written), 0);
        }
    }

    let block_count = raw.len().div_ceil(65_535).max(1);
    let mut zlib = Vec::with_capacity(2 + raw.len() + block_count * 5 + 4);
    zlib.push(0x78);
    zlib.push(0x01);
    if raw.is_empty() {
        zlib.push(0x01);
        zlib.extend_from_slice(&0u16.to_le_bytes());
        zlib.extend_from_slice(&0xFFFFu16.to_le_bytes());
    } else {
        let mut offset = 0usize;
        while offset < raw.len() {
            let chunk_len = (raw.len() - offset).min(65_535);
            let is_last = offset + chunk_len >= raw.len();
            zlib.push(u8::from(is_last));
            let len16 = chunk_len as u16;
            zlib.extend_from_slice(&len16.to_le_bytes());
            zlib.extend_from_slice(&(!len16).to_le_bytes());
            zlib.extend_from_slice(&raw[offset..offset + chunk_len]);
            offset += chunk_len;
        }
    }
    zlib.extend_from_slice(&adler32(&raw).to_be_bytes());

    let mut png = Vec::with_capacity(8 + 25 + 12 + zlib.len() + 12);
    png.extend_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]);

    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&height.to_be_bytes());
    ihdr[8] = 8; // 8-bit depth
    ihdr[9] = 2; // RGB color type
    ihdr[10] = 0;
    ihdr[11] = 0;
    ihdr[12] = 0;
    push_png_chunk(&mut png, *b"IHDR", &ihdr);
    push_png_chunk(&mut png, *b"IDAT", &zlib);
    push_png_chunk(&mut png, *b"IEND", &[]);
    png
}

/// Renders `app` into an offscreen 32bpp DIBSection using the exact live paint path and writes a PNG.
pub fn render_app_to_png(app: &mut SetupApp, out_png: &Path) -> Result<(), String> {
    if !is_safe_non_reparse_path(out_png) {
        return Err(format!("Refusing reparse output PNG path: {}", out_png.display()));
    }
    let dib = OffscreenDib::new(0, app.w, app.h)?;
    paint_app_into_dc(app, dib.hdc());
    let png = dib.encode_png()?;
    if png.is_empty() {
        return Err("PNG encoder produced empty output".into());
    }
    if let Some(parent) = out_png.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }
    std::fs::write(out_png, &png).map_err(|e| format!("write PNG {}: {e}", out_png.display()))?;
    Ok(())
}

// ---------------- Live & Offscreen 3-Screen Wizard Renderer ----------------

pub fn paint_app(app: &mut SetupApp, screen_hdc: isize) {
    let Ok(dib) = OffscreenDib::new(screen_hdc, app.w, app.h) else {
        return;
    };
    paint_app_into_dc(app, dib.hdc());
    dib.blit_to(screen_hdc);
}

pub fn paint_app_into_dc(app: &mut SetupApp, dc: isize) {
    let w = app.w.max(1);
    let h = app.h.max(1);
    let dpi = app.dpi.max(96);
    app.hits.clear();
    app.scrollbar_thumb_rc = Rect::default();
    let f = Fonts::create(dpi);

    fill_solid(dc, Rect::new(0, 0, w, h), PAL.bg);

    match app.screen {
        SetupScreen::Main => paint_screen1(app, dc, &f, w, h, dpi),
        SetupScreen::Packs => paint_screen2(app, dc, &f, w, h, dpi),
        SetupScreen::Progress => paint_screen3(app, dc, &f, w, h, dpi),
    }
}

fn draw_lang_toggle(app: &mut SetupApp, dc: isize, f: &Fonts, rc: Rect, dpi: u32) {
    let d = |v: i32| dip(dpi, v);
    let hov = rc.contains(app.hover.0, app.hover.1);
    draw_round(dc, rc, if hov { PAL.hover } else { PAL.pill }, if hov { PAL.accent } else { PAL.border }, d(6));
    let half = rc.width() / 2;
    let ru_rc = Rect::new(rc.left + d(2), rc.top + d(2), half - d(2), rc.height() - d(4));
    let en_rc = Rect::new(rc.left + half, rc.top + d(2), rc.width() - half - d(2), rc.height() - d(4));
    if app.ru {
        draw_round(dc, ru_rc, PAL.selected_bg, PAL.accent_dim, d(4));
    } else {
        draw_round(dc, en_rc, PAL.selected_bg, PAL.accent_dim, d(4));
    }
    draw_txt(dc, f.mono_b, if app.ru { PAL.accent } else { PAL.muted }, "RU", ru_rc, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    draw_txt(dc, f.mono_b, if !app.ru { PAL.accent } else { PAL.muted }, "EN", en_rc, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    app.hits.push(Hit {
        rc,
        act: BtnAction::ToggleLang,
    });
}

fn draw_brand_header(app: &mut SetupApp, dc: isize, f: &Fonts, w: i32, dpi: u32) -> i32 {
    let d = |v: i32| dip(dpi, v);
    let pad = d(24);
    let hdr_h = d(64);
    fill_solid(dc, Rect::new(0, 0, w, hdr_h), PAL.surface);
    fill_solid(dc, Rect::new(0, 0, w, d(2).max(2)), PAL.accent);
    fill_solid(dc, Rect::new(0, hdr_h - 1, w, 1), PAL.border);

    // Brand emblem dot
    let mark = Rect::new(pad, d(16), d(14), d(14));
    draw_round(dc, mark, PAL.accent, PAL.accent, d(4));
    let inner = Rect::new(mark.left + d(4), mark.top + d(4), d(6), d(6));
    draw_round(dc, inner, PAL.ink, PAL.ink, d(2));

    let lang_w = d(76);
    let lang_rc = Rect::new(w - pad - lang_w, d(17), lang_w, d(30));
    let title_w = (lang_rc.left - (pad + d(24)) - d(12)).max(d(120));

    let title = if app.ru {
        format!("RustWin OS · Установка v{VERSION}")
    } else {
        format!("RustWin OS · Setup v{VERSION}")
    };
    draw_txt(
        dc,
        f.title,
        PAL.text,
        &title,
        Rect::new(pad + d(22), d(10), title_w, d(24)),
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
    );
    draw_txt(
        dc,
        f.small,
        PAL.muted,
        app.t(
            "Лёгкий и быстрый · без телеметрии · легко вернуть Windows обратно",
            "Light & fast · zero telemetry · easy to return Windows back anytime",
        ),
        Rect::new(pad + d(22), d(37), title_w, d(19)),
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
    );
    draw_lang_toggle(app, dc, f, lang_rc, dpi);
    hdr_h
}

fn hover_hint_for_action(app: &SetupApp, act: BtnAction) -> String {
    match act {
        BtnAction::ToggleLang => app
            .t(
                "Переключить язык мастера установки (Русский / English)",
                "Switch installer language (Russian / English)",
            )
            .to_string(),
        BtnAction::SelectLook(SetupLook::Classic) => app
            .t(
                "Панель задач, иконки и цвета Windows не меняются — работает фоновое ускорение и RustWin Hub в теме Windows",
                "Keeps your Windows taskbar, icons & colors untouched — enables background speedups and native-styled RustWin Hub",
            )
            .to_string(),
        BtnAction::SelectLook(SetupLook::Hybrid) => app
            .t(
                "Сохраняет ваши иконки, светлую/тёмную тему, акцент и обои Windows — включает все виджеты RustWin, рамку окна, Пульт, Палитру и Скриншот",
                "Keeps your Windows icons, Light/Dark theme, accent color & wallpaper untouched — turns on all RustWin widgets, active border, Quick Settings, Palette & Snip",
            )
            .to_string(),
        BtnAction::SelectLook(SetupLook::Full) => app
            .t(
                "Тёмная тема Solar Forge, плавающие виджеты и янтарная рамка активного окна (мгновенный откат: Ctrl+Win+Esc)",
                "Solar Forge dark theme, floating widgets & amber active window border (instant rollback: Ctrl+Win+Esc)",
            )
            .to_string(),
        BtnAction::ScopeUser => app
            .t(
                "Установка только для вашей учётной записи без прав администратора (%LOCALAPPDATA%\\RustWin)",
                "Installs for your account only without Administrator prompt (%LOCALAPPDATA%\\RustWin)",
            )
            .to_string(),
        BtnAction::ScopeMachine => app
            .t(
                "Общая установка для всех пользователей компьютера в Program Files (потребуются права администратора)",
                "System-wide install for all users in Program Files (Administrator approval required)",
            )
            .to_string(),
        BtnAction::ToggleAutoStart => app
            .t(
                "Автоматически запускать фоновую службу RustWin после входа в Windows",
                "Automatically start RustWin background service after signing into Windows",
            )
            .to_string(),
        BtnAction::ToggleRemoveApps => app
            .t(
                "Удаляет у вашей учётки Clipchamp, новости, Teams, новый Outlook и т.п. Store и Office не трогает. Возврат: rustwin inbox-apps restore",
                "Removes Clipchamp, News, Teams, new Outlook etc. for your account. Store and Office stay. Undo: rustwin inbox-apps restore",
            )
            .to_string(),
        BtnAction::ToggleFileManager => app
            .t(
                "Скачивает RustyFiles (55 МБ, MIT) с GitHub автора и делает менеджером по умолчанию. Возврат: rustwin filemanager restore",
                "Downloads RustyFiles (55 MB, MIT) from its GitHub and makes it the default. Undo: rustwin filemanager restore",
            )
            .to_string(),
        BtnAction::OpenPacks => app
            .t(
                "Необязательные наборы бесплатных программ (ставятся через официальный WinGet после установки)",
                "Optional free software packs (installed via official WinGet after setup finishes)",
            )
            .to_string(),
        BtnAction::DoInstall => app
            .t(
                "Установить или обновить RustWin OS, сохранив ваши настройки и открытые документы",
                "Install or update RustWin OS cleanly while preserving your settings and documents",
            )
            .to_string(),
        BtnAction::DoRestoreWindows => app
            .t(
                "Вернуть привычный вид и стандартный режим Windows, оставив RustWin OS установленным (с подтверждением)",
                "Restore standard Windows mode & look while keeping RustWin OS installed (asks confirmation)",
            )
            .to_string(),
        BtnAction::DoUninstall => app
            .t(
                "Полностью удалить RustWin OS и вернуть исходные настройки Windows (потребуется подтверждение)",
                "Completely remove RustWin OS and return Windows to its original state (asks confirmation)",
            )
            .to_string(),
        BtnAction::BackToMain => app
            .t(
                "Вернуться на главный экран выбора внешнего вида и параметров установки (Esc)",
                "Return to the main screen to change look or installation options (Esc)",
            )
            .to_string(),
        BtnAction::ClearPacks => app
            .t(
                "Снять выделение со всех дополнительных программ",
                "Uncheck all optional software selections",
            )
            .to_string(),
        BtnAction::TogglePack(pack) => {
            let smart_n = suite_catalog::smart_pack_defaults(pack, &app.paid_incumbents).len();
            let raw_n = suite_catalog::pack_default_ids(pack).len();
            if smart_n < raw_n {
                if app.ru {
                    format!(
                        "Выбрать или снять набор «{}» ({smart_n} программ — уже установленные платные аналоги пропущены)",
                        pack.title(true)
                    )
                } else {
                    format!(
                        "Toggle '{}' pack ({smart_n} apps — detected commercial equivalents skipped automatically)",
                        pack.title(false)
                    )
                }
            } else if app.ru {
                format!(
                    "Выбрать или снять набор «{}» — рекомендуемые программы категории",
                    pack.title(true)
                )
            } else {
                format!(
                    "Toggle '{}' pack — recommended apps in this category",
                    pack.title(false)
                )
            }
        }
        BtnAction::ExpandPack(pack) => {
            if app.ru {
                format!(
                    "Раскрыть или свернуть список программ внутри «{}»",
                    pack.title(true)
                )
            } else {
                format!("Expand or collapse apps inside '{}'", pack.title(false))
            }
        }
        BtnAction::ToggleApp(id) => {
            if let Some(item) = suite_catalog::find_app_by_id(id) {
                let rec = item.recommendation_label(app.ru);
                if let Some(adv) =
                    format_incumbent_advice(item.incumbent_advice(&app.paid_incumbents), app.ru)
                {
                    format!("{} [{} · {}] — {}", item.name, rec, adv, item.desc(app.ru))
                } else {
                    format!("{} [{}] — {}", item.name, rec, item.desc(app.ru))
                }
            } else {
                app.t("Выбрать или снять программу", "Toggle application").to_string()
            }
        }
        BtnAction::ScrollTrackClick => app
            .t(
                "Перетащите ползунок или прокрутите колёсиком мыши для просмотра списка",
                "Drag scrollbar thumb or use mouse wheel to scroll the list",
            )
            .to_string(),
        BtnAction::LaunchHubAndClose | BtnAction::CloseSetup => String::new(),
    }
}

fn draw_hover_hint_strip(app: &SetupApp, dc: isize, f: &Fonts, rc: Rect, default_ru: &str, default_en: &str, dpi: u32) {
    let d = |v: i32| dip(dpi, v);
    if !app.status.is_empty() && app.screen == SetupScreen::Main {
        let bg = if app.status_err { PAL.coral_bg } else { PAL.green_bg };
        let bdr = if app.status_err { PAL.coral } else { PAL.green_dim };
        let fg = if app.status_err { PAL.coral } else { PAL.green };
        draw_round(dc, rc, bg, bdr, d(6));
        draw_txt(
            dc,
            f.small,
            fg,
            &app.status,
            Rect::new(rc.left + d(12), rc.top, rc.width() - d(24), rc.height()),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        return;
    }

    let hovered_act = app
        .hits
        .iter()
        .rev()
        .find(|h| h.rc.contains(app.hover.0, app.hover.1))
        .map(|h| h.act);
    let (hint_text, active) = match hovered_act {
        Some(act) => {
            let s = hover_hint_for_action(app, act);
            if s.is_empty() {
                (app.t(default_ru, default_en).to_string(), false)
            } else {
                (s, true)
            }
        }
        None => (app.t(default_ru, default_en).to_string(), false),
    };

    draw_round(
        dc,
        rc,
        PAL.surface,
        if active { PAL.border } else { PAL.border_soft },
        d(6),
    );
    let dot_col = if active { PAL.accent } else { PAL.muted };
    let dot_sz = d(5).max(4);
    draw_round(
        dc,
        Rect::new(rc.left + d(10), rc.top + (rc.height() - dot_sz) / 2, dot_sz, dot_sz),
        dot_col,
        dot_col,
        dot_sz / 2,
    );
    draw_txt(
        dc,
        f.small,
        if active { PAL.text_sec } else { PAL.muted },
        &hint_text,
        Rect::new(rc.left + d(22), rc.top, rc.width() - d(32), rc.height()),
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
    );
}

#[allow(clippy::too_many_arguments)]
fn draw_button(
    app: &mut SetupApp,
    dc: isize,
    font: isize,
    rc: Rect,
    label: &str,
    bg: u32,
    hov_bg: u32,
    border: u32,
    hov_border: u32,
    fg: u32,
    dpi: u32,
    act: Option<BtnAction>,
) {
    let hov = act.is_some() && rc.contains(app.hover.0, app.hover.1);
    draw_round(
        dc,
        rc,
        if hov { hov_bg } else { bg },
        if hov { hov_border } else { border },
        dip(dpi, 6),
    );
    draw_txt(
        dc,
        font,
        fg,
        label,
        Rect::new(rc.left + dip(dpi, 8), rc.top, rc.width() - dip(dpi, 16), rc.height()),
        DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
    );
    if let Some(a) = act {
        app.hits.push(Hit { rc, act: a });
    }
}

/// Mini GDI Desktop Schematic inside Screen 1 Look Cards (0.0 MiB VRAM).
fn draw_desktop_schematic(dc: isize, f: &Fonts, rc: Rect, look: SetupLook, dpi: u32) {
    let d = |v: i32| dip(dpi, v);
    let rad = d(6);

    match look {
        SetupLook::Classic => {
            // ---- CARD 1: Familiar Windows Desktop ----
            draw_round(dc, rc, rgb(15, 22, 33), PAL.border, rad);
            let bar_h = d(22);
            let band_bot = rc.bottom - bar_h - 1;
            let band1_top = rc.top + rc.height() * 44 / 100;
            let band2_top = rc.top + rc.height() * 64 / 100;
            fill_solid(
                dc,
                Rect::new(rc.left + 2, band1_top, rc.width() - 4, (band_bot - band1_top).max(0)),
                rgb(19, 28, 42),
            );
            fill_solid(
                dc,
                Rect::new(rc.left + 2, band2_top, rc.width() - 4, (band_bot - band2_top).max(0)),
                rgb(23, 34, 51),
            );

            // Standard neutral Windows app window (0 extra overlays)
            let win_w = (rc.width() * 66) / 100;
            let win_h = (rc.height() * 58) / 100;
            let win_x = rc.left + (rc.width() - win_w) / 2;
            let win_y = rc.top + d(14);
            let win_rc = Rect::new(win_x, win_y, win_w, win_h);
            draw_round(dc, win_rc, rgb(25, 32, 44), rgb(70, 85, 110), d(5));
            let tb_h = d(15);
            fill_solid(
                dc,
                Rect::new(win_rc.left + 2, win_rc.top + 2, win_rc.width() - 4, tb_h),
                rgb(33, 42, 58),
            );
            fill_solid(
                dc,
                Rect::new(win_rc.left + d(8), win_rc.top + d(7), d(38), d(4)),
                rgb(88, 104, 128),
            );
            for idx in 0..3 {
                let bx = win_rc.right - d(11) - idx * d(10);
                fill_solid(dc, Rect::new(bx, win_rc.top + d(6), d(5), d(5)), rgb(96, 112, 136));
            }
            fill_solid(
                dc,
                Rect::new(win_rc.left + d(10), win_rc.top + tb_h + d(9), (win_rc.width() - d(36)).max(d(20)), d(5)),
                rgb(52, 66, 88),
            );
            fill_solid(
                dc,
                Rect::new(win_rc.left + d(10), win_rc.top + tb_h + d(19), (win_rc.width() - d(62)).max(d(20)), d(5)),
                rgb(42, 54, 74),
            );
            fill_solid(
                dc,
                Rect::new(win_rc.left + d(10), win_rc.top + tb_h + d(29), (win_rc.width() - d(48)).max(d(20)), d(5)),
                rgb(42, 54, 74),
            );

            // Standard Windows 11 bottom taskbar
            let bar_rc = Rect::new(rc.left + 2, rc.bottom - bar_h - 1, rc.width() - 4, bar_h - 1);
            draw_round(dc, bar_rc, rgb(22, 28, 39), rgb(22, 28, 39), d(4));
            fill_solid(dc, Rect::new(bar_rc.left, bar_rc.top, bar_rc.width(), 1), rgb(52, 64, 84));

            let icon_s = d(10);
            let icon_gap = d(6);
            let total_icons_w = 5 * icon_s + 4 * icon_gap;
            let mut ix = bar_rc.left + (bar_rc.width() - total_icons_w) / 2;
            let iy = bar_rc.top + (bar_h - icon_s) / 2;
            draw_round(dc, Rect::new(ix, iy, icon_s, icon_s), PAL.blue_win, PAL.blue_win, d(2));
            ix += icon_s + icon_gap;
            for col in [rgb(72, 86, 110), rgb(88, 106, 134), rgb(64, 78, 102), rgb(94, 110, 138)] {
                draw_round(dc, Rect::new(ix, iy, icon_s, icon_s), col, col, d(2));
                ix += icon_s + icon_gap;
            }

            // Right system tray: tiny amber RustWin tray dot + clock bars
            let clock_x = bar_rc.right - d(28);
            fill_solid(dc, Rect::new(clock_x, bar_rc.top + d(6), d(20), d(4)), rgb(104, 118, 140));
            fill_solid(dc, Rect::new(clock_x + d(4), bar_rc.top + d(12), d(16), d(3)), rgb(72, 84, 104));
            draw_round(
                dc,
                Rect::new(clock_x - d(11), bar_rc.top + d(8), d(6), d(6)),
                PAL.accent,
                PAL.accent,
                d(3),
            );
        }
        SetupLook::Hybrid => {
            // ---- CARD 2: Windows Visual + All RustWin (Windows Fluent Blue Active Border + Wings) ----
            draw_round(dc, rc, rgb(15, 22, 33), PAL.blue_win_dim, rad);
            let wing_h = d(19);
            let wing_y = rc.bottom - wing_h - d(5);
            let band_bot = wing_y - 2;
            let band1_top = rc.top + rc.height() * 44 / 100;
            let band2_top = rc.top + rc.height() * 64 / 100;
            fill_solid(
                dc,
                Rect::new(rc.left + 2, band1_top, rc.width() - 4, (band_bot - band1_top).max(0)),
                rgb(19, 28, 42),
            );
            fill_solid(
                dc,
                Rect::new(rc.left + 2, band2_top, rc.width() - 4, (band_bot - band2_top).max(0)),
                rgb(23, 35, 53),
            );

            // Top-right emergency rollback micro-badge in Windows Fluent blue
            let hk_w = d(82);
            let hk_rc = Rect::new(rc.right - hk_w - d(6), rc.top + d(5), hk_w, d(15));
            draw_round(dc, hk_rc, PAL.blue_win_bg, PAL.blue_win_dim, d(5));
            draw_txt(dc, f.mono_xs, PAL.blue_win, "Ctrl+Win+Esc", hk_rc, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

            // Standard Windows window enhanced with crisp 2px Windows-Blue active border
            let win_w = (rc.width() * 64) / 100;
            let win_h = (wing_y - hk_rc.bottom - d(10)).max(d(44));
            let win_x = rc.left + (rc.width() - win_w) / 2;
            let win_y = hk_rc.bottom + d(5);
            let win_rc = Rect::new(win_x, win_y, win_w, win_h);
            draw_round_thick(dc, win_rc, rgb(25, 33, 46), PAL.blue_win, d(6), d(2).max(2));
            let tb_h = d(14);
            fill_solid(
                dc,
                Rect::new(win_rc.left + d(2), win_rc.top + d(2), win_rc.width() - d(4), tb_h),
                rgb(33, 44, 62),
            );
            // Windows-blue active indicator dot on titlebar
            draw_round(
                dc,
                Rect::new(win_rc.left + d(7), win_rc.top + d(6), d(6), d(6)),
                PAL.blue_win,
                PAL.blue_win,
                d(3),
            );
            fill_solid(
                dc,
                Rect::new(win_rc.left + d(17), win_rc.top + d(7), d(38), d(4)),
                rgb(142, 164, 194),
            );
            for idx in 0..3 {
                let bx = win_rc.right - d(11) - idx * d(10);
                fill_solid(dc, Rect::new(bx, win_rc.top + d(6), d(5), d(5)), rgb(104, 124, 152));
            }
            fill_solid(
                dc,
                Rect::new(win_rc.left + d(10), win_rc.top + tb_h + d(8), (win_rc.width() - d(34)).max(d(20)), d(5)),
                rgb(46, 86, 134),
            );
            fill_solid(
                dc,
                Rect::new(win_rc.left + d(10), win_rc.top + tb_h + d(18), (win_rc.width() - d(60)).max(d(20)), d(5)),
                rgb(44, 58, 80),
            );
            fill_solid(
                dc,
                Rect::new(win_rc.left + d(10), win_rc.top + tb_h + d(28), (win_rc.width() - d(46)).max(d(20)), d(5)),
                rgb(44, 58, 80),
            );

            // Bottom: standard Windows taskbar pill flanked by subtle Windows-Fluent telemetry wings
            let margin = d(6);
            let wgap = d(5);
            let mid_w = d(86);
            let wing_w = ((rc.width() - margin * 2 - mid_w - wgap * 2) / 2).max(d(58));

            let lw_rc = Rect::new(rc.left + margin, wing_y, wing_w, wing_h);
            draw_round(dc, lw_rc, PAL.blue_win_bg, PAL.blue_win, d(6));
            draw_txt(
                dc,
                f.mono_xs,
                PAL.blue_win,
                "CPU 12%",
                Rect::new(lw_rc.left + d(3), lw_rc.top, lw_rc.width() - d(6), lw_rc.height()),
                DT_CENTER | DT_VCENTER | DT_SINGLELINE,
            );

            let tb_rc = Rect::new(rc.left + (rc.width() - mid_w) / 2, wing_y, mid_w, wing_h);
            draw_round(dc, tb_rc, rgb(22, 29, 41), rgb(56, 72, 96), d(6));
            let icon_s = d(9);
            let icon_gap = d(5);
            let mut ix = tb_rc.left + (tb_rc.width() - (4 * icon_s + 3 * icon_gap)) / 2;
            let iy = tb_rc.top + (wing_h - icon_s) / 2;
            draw_round(dc, Rect::new(ix, iy, icon_s, icon_s), PAL.blue_win, PAL.blue_win, d(2));
            ix += icon_s + icon_gap;
            for col in [rgb(78, 96, 124), rgb(92, 112, 142), rgb(68, 84, 110)] {
                draw_round(dc, Rect::new(ix, iy, icon_s, icon_s), col, col, d(2));
                ix += icon_s + icon_gap;
            }

            let rw_rc = Rect::new(rc.right - margin - wing_w, wing_y, wing_w, wing_h);
            draw_round(dc, rw_rc, PAL.blue_win_bg, PAL.blue_win, d(6));
            draw_txt(
                dc,
                f.mono_xs,
                PAL.green,
                "VOL · QS",
                Rect::new(rw_rc.left + d(3), rw_rc.top, rw_rc.width() - d(6), rw_rc.height()),
                DT_CENTER | DT_VCENTER | DT_SINGLELINE,
            );
        }
        SetupLook::Full => {
            // ---- CARD 3: Full RustWin OS (Solar Forge + Active Amber Border + Floating Wings) ----
            draw_round(dc, rc, rgb(11, 14, 20), PAL.accent_dim, rad);
            let wing_h = d(19);
            let wing_y = rc.bottom - wing_h - d(5);
            fill_solid(
                dc,
                Rect::new(rc.left + 2, rc.top + rc.height() * 46 / 100, rc.width() - 4, (wing_y - rc.top - rc.height() * 46 / 100 - 2).max(0)),
                rgb(23, 18, 15),
            );
            fill_solid(
                dc,
                Rect::new(rc.left + 2, rc.top + rc.height() * 64 / 100, rc.width() - 4, (wing_y - rc.top - rc.height() * 64 / 100 - 2).max(0)),
                rgb(30, 22, 14),
            );

            // Top-right emergency hotkey micro-badge (strictly clear of the active window below!)
            let hk_w = d(82);
            let hk_rc = Rect::new(rc.right - hk_w - d(6), rc.top + d(5), hk_w, d(15));
            draw_round(dc, hk_rc, rgb(32, 25, 14), PAL.accent_dim, d(5));
            draw_txt(dc, f.mono_xs, PAL.accent, "Ctrl+Win+Esc", hk_rc, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

            // Active application window with crisp 2px Solar Amber active border
            let win_w = (rc.width() * 64) / 100;
            let win_h = (wing_y - hk_rc.bottom - d(10)).max(d(44));
            let win_x = rc.left + (rc.width() - win_w) / 2;
            let win_y = hk_rc.bottom + d(5);
            let win_rc = Rect::new(win_x, win_y, win_w, win_h);
            draw_round_thick(dc, win_rc, rgb(19, 24, 34), PAL.accent, d(6), d(2).max(2));
            let tb_h = d(14);
            fill_solid(
                dc,
                Rect::new(win_rc.left + d(2), win_rc.top + d(2), win_rc.width() - d(4), tb_h),
                rgb(28, 33, 45),
            );
            draw_round(
                dc,
                Rect::new(win_rc.left + d(7), win_rc.top + d(6), d(6), d(6)),
                PAL.accent,
                PAL.accent,
                d(3),
            );
            fill_solid(
                dc,
                Rect::new(win_rc.left + d(17), win_rc.top + d(7), d(38), d(4)),
                rgb(154, 166, 188),
            );
            fill_solid(
                dc,
                Rect::new(win_rc.left + d(10), win_rc.top + tb_h + d(8), (win_rc.width() - d(34)).max(d(20)), d(5)),
                rgb(72, 58, 34),
            );
            fill_solid(
                dc,
                Rect::new(win_rc.left + d(10), win_rc.top + tb_h + d(18), (win_rc.width() - d(60)).max(d(20)), d(5)),
                rgb(44, 54, 72),
            );
            fill_solid(
                dc,
                Rect::new(win_rc.left + d(10), win_rc.top + tb_h + d(28), (win_rc.width() - d(46)).max(d(20)), d(5)),
                rgb(44, 54, 72),
            );

            // Bottom: Windows Taskbar flanked by glowing Solar Amber Floating Telemetry Wings
            let margin = d(6);
            let wgap = d(5);
            let mid_w = d(86);
            let wing_w = ((rc.width() - margin * 2 - mid_w - wgap * 2) / 2).max(d(58));

            let lw_rc = Rect::new(rc.left + margin, wing_y, wing_w, wing_h);
            draw_round(dc, lw_rc, rgb(24, 21, 16), PAL.accent, d(6));
            draw_txt(
                dc,
                f.mono_xs,
                PAL.accent,
                "CPU 12%",
                Rect::new(lw_rc.left + d(3), lw_rc.top, lw_rc.width() - d(6), lw_rc.height()),
                DT_CENTER | DT_VCENTER | DT_SINGLELINE,
            );

            let tb_rc = Rect::new(rc.left + (rc.width() - mid_w) / 2, wing_y, mid_w, wing_h);
            draw_round(dc, tb_rc, rgb(22, 28, 40), PAL.border, d(6));
            let icon_s = d(9);
            let icon_gap = d(5);
            let mut ix = tb_rc.left + (tb_rc.width() - (4 * icon_s + 3 * icon_gap)) / 2;
            let iy = tb_rc.top + (wing_h - icon_s) / 2;
            draw_round(dc, Rect::new(ix, iy, icon_s, icon_s), PAL.blue_win, PAL.blue_win, d(2));
            ix += icon_s + icon_gap;
            for col in [PAL.accent, rgb(84, 98, 122), rgb(68, 82, 106)] {
                draw_round(dc, Rect::new(ix, iy, icon_s, icon_s), col, col, d(2));
                ix += icon_s + icon_gap;
            }

            let rw_rc = Rect::new(rc.right - margin - wing_w, wing_y, wing_w, wing_h);
            draw_round(dc, rw_rc, rgb(24, 21, 16), PAL.accent, d(6));
            draw_txt(
                dc,
                f.mono_xs,
                PAL.green,
                "VOL · 0M",
                Rect::new(rw_rc.left + d(3), rw_rc.top, rw_rc.width() - d(6), rw_rc.height()),
                DT_CENTER | DT_VCENTER | DT_SINGLELINE,
            );
        }
    }
}

fn paint_screen1(app: &mut SetupApp, dc: isize, f: &Fonts, w: i32, h: i32, dpi: u32) {
    let d = |v: i32| dip(dpi, v);
    let pad = d(24);
    let gap = d(16);
    let card_gap = d(12);
    let content_w = w - pad * 2;
    let hdr_h = draw_brand_header(app, dc, f, w, dpi);

    // 1. Visual Look Picker Section Label
    let mut y = hdr_h + d(10);
    draw_txt(
        dc,
        f.sub,
        PAL.text_sec,
        app.t(
            "1. Выберите внешний вид Windows (переключается в любой момент):",
            "1. Choose your Windows visual look (switchable anytime):",
        ),
        Rect::new(pad, y, content_w, d(20)),
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
    );
    y += d(26);

    // 2. Three Balanced Side-by-Side Interactive Look Cards
    let card_w = (content_w - card_gap * 2) / 3;
    let card_h = d(262);
    let classic_rc = Rect::new(pad, y, card_w, card_h);
    let hybrid_rc = Rect::new(classic_rc.right + card_gap, y, card_w, card_h);
    let full_rc = Rect::new(
        hybrid_rc.right + card_gap,
        y,
        content_w - card_w * 2 - card_gap * 2,
        card_h,
    );

    let cards = [
        (
            classic_rc,
            SetupLook::Classic,
            BtnAction::SelectLook(SetupLook::Classic),
            app.t("Привычный Windows", "Familiar Windows"),
            app.t("БАЗОВЫЙ", "DEFAULT"),
            [
                app.t(
                    "Панель задач, иконки и цвета Windows",
                    "Windows taskbar, icons & colors untouched",
                ),
                app.t(
                    "Ускорение GPU, памяти и диска в фоне",
                    "Background GPU, RAM & CPU speedups",
                ),
                app.t(
                    "Окна RustWin в системных цветах Win",
                    "All RustWin apps match Windows theme",
                ),
            ],
        ),
        (
            hybrid_rc,
            SetupLook::Hybrid,
            BtnAction::SelectLook(SetupLook::Hybrid),
            app.t("Визуал Win · Всё наше", "Windows + All RustWin"),
            app.t("WIN + ВСЁ", "WIN + ALL"),
            [
                app.t(
                    "Точные иконки, цвета и обои Windows",
                    "Exact Windows icons, colors & wallpaper",
                ),
                app.t(
                    "Все виджеты, рамка и утилиты RustWin",
                    "ALL RustWin widgets, border & tools ON",
                ),
                app.t(
                    "Мгновенный возврат: Ctrl+Win+Esc",
                    "Instant rollback anytime: Ctrl+Win+Esc",
                ),
            ],
        ),
        (
            full_rc,
            SetupLook::Full,
            BtnAction::SelectLook(SetupLook::Full),
            app.t("Полный RustWin OS", "Full RustWin OS"),
            "SOLAR FORGE",
            [
                app.t(
                    "Тёмная тема Solar Forge и обои",
                    "Solar Forge dark theme & wallpaper",
                ),
                app.t(
                    "Плавающие виджеты и янтарная рамка",
                    "Floating widgets & amber window border",
                ),
                app.t(
                    "Мгновенный возврат: Ctrl+Win+Esc",
                    "Instant rollback anytime: Ctrl+Win+Esc",
                ),
            ],
        ),
    ];

    for (rc, look_kind, act, title, badge, bullets) in cards {
        let selected = app.look == look_kind;
        let hov = rc.contains(app.hover.0, app.hover.1);
        let is_hybrid = look_kind == SetupLook::Hybrid;
        let sel_accent = if is_hybrid { PAL.blue_win } else { PAL.accent };
        let sel_dim = if is_hybrid { PAL.blue_win_dim } else { PAL.accent_dim };
        let sel_bg = if is_hybrid { PAL.blue_win_bg } else { PAL.selected_bg };
        let fill = if selected {
            sel_bg
        } else if hov {
            PAL.hover
        } else {
            PAL.surface
        };
        if selected {
            draw_round_thick(dc, rc, fill, sel_accent, d(10), d(2).max(2));
        } else {
            draw_round(dc, rc, fill, if hov { PAL.specular } else { PAL.border }, d(10));
        }
        draw_top_specular(dc, rc, if selected { sel_dim } else { PAL.specular }, d(12));

        // Radio + Title + Badge row (dynamically sized badge pill so zero title truncation!)
        let radio_rc = Rect::new(rc.left + d(12), rc.top + d(14), d(16), d(16));
        draw_radio_accent(dc, radio_rc, selected, sel_accent, sel_bg, dpi);

        let badge_w = (measure_txt_w(dc, f.badge, badge) + d(14)).clamp(d(62), d(96));
        let badge_rc = Rect::new(rc.right - d(12) - badge_w, rc.top + d(11), badge_w, d(21));
        let (badge_bg, badge_bdr, badge_fg) = if selected {
            (sel_accent, sel_accent, PAL.ink)
        } else if is_hybrid {
            (PAL.blue_win_bg, PAL.blue_win, PAL.blue_win)
        } else {
            (PAL.pill, PAL.border, PAL.muted)
        };
        draw_round(dc, badge_rc, badge_bg, badge_bdr, d(6));
        draw_txt(
            dc,
            f.badge,
            badge_fg,
            badge,
            badge_rc,
            DT_CENTER | DT_VCENTER | DT_SINGLELINE,
        );

        let title_x = radio_rc.right + d(8);
        draw_txt(
            dc,
            f.card_title,
            if selected { sel_accent } else { PAL.text },
            title,
            Rect::new(title_x, rc.top + d(10), (badge_rc.left - title_x - d(6)).max(d(40)), d(24)),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );

        // Mini GDI Desktop Schematic
        let schem_rc = Rect::new(rc.left + d(12), rc.top + d(42), rc.width() - d(24), d(128));
        draw_desktop_schematic(dc, f, schem_rc, look_kind, dpi);

        // 3 Crisp Bullets
        let mut by = schem_rc.bottom + d(10);
        for line in bullets {
            draw_round(
                dc,
                Rect::new(rc.left + d(12), by + d(7), d(5), d(5)),
                if selected { sel_accent } else if is_hybrid { PAL.blue_win_dim } else { PAL.muted },
                if selected { sel_accent } else if is_hybrid { PAL.blue_win_dim } else { PAL.muted },
                d(2),
            );
            draw_txt(
                dc,
                f.small,
                if selected { PAL.text } else { PAL.text_sec },
                line,
                Rect::new(rc.left + d(22), by, rc.width() - d(32), d(20)),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            by += d(24);
        }

        app.hits.push(Hit { rc, act });
    }
    y += card_h + d(12);

    // 3. Install Scope Row (plain human labels — evenly split 50/50 across content width)
    let scope_h = d(34);
    let scope_w = (content_w - gap) / 2;
    let user_rc = Rect::new(pad, y, scope_w, scope_h);
    let mach_rc = Rect::new(pad + scope_w + gap, y, content_w - scope_w - gap, scope_h);
    for (rc, sc, label, act) in [
        (
            user_rc,
            InstallScope::User,
            app.t("Только для меня", "Only for me"),
            BtnAction::ScopeUser,
        ),
        (
            mach_rc,
            InstallScope::Machine,
            app.t("Для всех пользователей (Админ)", "For all users (Admin)"),
            BtnAction::ScopeMachine,
        ),
    ] {
        let active = app.scope == sc;
        let hov = rc.contains(app.hover.0, app.hover.1);
        draw_round(
            dc,
            rc,
            if active {
                PAL.selected_bg
            } else if hov {
                PAL.hover
            } else {
                PAL.surface
            },
            if active { PAL.accent } else { PAL.border },
            d(6),
        );
        let dot_rc = Rect::new(rc.left + d(12), rc.top + (scope_h - d(12)) / 2, d(12), d(12));
        draw_radio(dc, dot_rc, active, dpi);
        draw_txt(
            dc,
            f.sub,
            if active { PAL.accent } else { PAL.text_sec },
            label,
            Rect::new(dot_rc.right + d(10), rc.top, rc.width() - d(38), rc.height()),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        app.hits.push(Hit { rc, act });
    }
    y += scope_h + d(4);

    // 3b. Dedicated Install Path Readout directly under Scope row (not crammed onto Autostart!)
    let path_readout = match (app.scope, app.ru) {
        (InstallScope::User, true) => "Папка установки: %LOCALAPPDATA%\\RustWin",
        (InstallScope::User, false) => "Install folder: %LOCALAPPDATA%\\RustWin",
        (InstallScope::Machine, true) => "Папка установки: %ProgramFiles%\\RustWin",
        (InstallScope::Machine, false) => "Install folder: %ProgramFiles%\\RustWin",
    };
    draw_txt(
        dc,
        f.small,
        PAL.muted,
        path_readout,
        Rect::new(pad + d(4), y, content_w - d(8), d(18)),
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
    );
    y += d(20);

    // 4. Option row: autostart plus the two opt-in replacements of stock Windows pieces
    let auto_h = d(34);
    let opt_w = (content_w - card_gap * 2) / 3;
    let options = [
        (
            BtnAction::ToggleAutoStart,
            app.autostart,
            app.t("Автозапуск с Windows", "Start with Windows"),
        ),
        (
            BtnAction::ToggleRemoveApps,
            app.remove_apps(),
            app.t("Убрать приложения Microsoft", "Remove Microsoft apps"),
        ),
        (
            BtnAction::ToggleFileManager,
            app.file_manager(),
            app.t("RustyFiles вместо Проводника", "RustyFiles over Explorer"),
        ),
    ];
    for (i, (act, checked, label)) in options.into_iter().enumerate() {
        let left = pad + (opt_w + card_gap) * i as i32;
        let rc = Rect::new(left, y, opt_w, auto_h);
        let hov = rc.contains(app.hover.0, app.hover.1);
        draw_round(
            dc,
            rc,
            if hov { PAL.hover } else { PAL.surface },
            if hov { PAL.specular } else { PAL.border },
            d(6),
        );
        let cb_rc = Rect::new(rc.left + d(12), rc.top + (auto_h - d(16)) / 2, d(16), d(16));
        draw_checkbox(dc, cb_rc, checked, false, dpi);
        draw_txt(
            dc,
            f.body,
            PAL.text,
            label,
            Rect::new(cb_rc.right + d(10), rc.top, rc.width() - d(46), auto_h),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        app.hits.push(Hit { rc, act });
    }
    y += auto_h + d(8);

    // 5. Optional Software Packs Summary + Open Screen 2 Button (single unified hit rect -> 0 overlap)
    let packs_h = d(40);
    let packs_rc = Rect::new(pad, y, content_w, packs_h);
    let packs_hov = packs_rc.contains(app.hover.0, app.hover.1);
    let sel_cnt = app.selected_apps.len();
    let sel_ids: Vec<&str> = app.selected_apps.iter().copied().collect();
    let sel_mb = suite_catalog::estimate_total_mb(&sel_ids);
    let size_s = suite_catalog::format_est_size(sel_mb, app.ru);

    draw_round(
        dc,
        packs_rc,
        if packs_hov {
            PAL.hover
        } else if sel_cnt > 0 {
            PAL.selected_bg
        } else {
            PAL.surface
        },
        if sel_cnt > 0 || packs_hov {
            PAL.accent_dim
        } else {
            PAL.border
        },
        d(6),
    );
    let btn_pill_w = d(248);
    let btn_pill_rc = Rect::new(
        packs_rc.right - btn_pill_w - d(6),
        packs_rc.top + d(6),
        btn_pill_w,
        packs_h - d(12),
    );
    let summary_txt = if sel_cnt == 0 {
        app.t(
            "Дополнительные программы (необязательно): ничего не выбрано",
            "Optional software packs: nothing selected by default",
        )
        .to_string()
    } else if app.ru {
        format!("Выбрано программ (WinGet): {sel_cnt} ({size_s})")
    } else {
        format!("Selected apps (WinGet): {sel_cnt} ({size_s})")
    };
    draw_txt(
        dc,
        f.body,
        if sel_cnt > 0 { PAL.text } else { PAL.text_sec },
        &summary_txt,
        Rect::new(
            packs_rc.left + d(14),
            packs_rc.top,
            (btn_pill_rc.left - packs_rc.left - d(22)).max(d(80)),
            packs_h,
        ),
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
    );
    draw_round(
        dc,
        btn_pill_rc,
        if packs_hov { PAL.accent } else { PAL.pill },
        if packs_hov { PAL.accent } else { PAL.accent_dim },
        d(6),
    );
    let packs_btn_label = if app.ru {
        format!("Выбрать программы ({sel_cnt}) →")
    } else {
        format!("Choose Software Packs ({sel_cnt}) →")
    };
    draw_txt(
        dc,
        f.small,
        if packs_hov { PAL.ink } else { PAL.accent },
        &packs_btn_label,
        Rect::new(btn_pill_rc.left + d(8), btn_pill_rc.top, btn_pill_rc.width() - d(16), btn_pill_rc.height()),
        DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
    );
    app.hits.push(Hit {
        rc: packs_rc,
        act: BtnAction::OpenPacks,
    });

    // 6. Bottom Action Row (sole solid amber primary button + two calm neutral secondary buttons)
    let btn_h = d(44);
    let btn_y = h - d(18) - btn_h;
    let footer_div_y = btn_y - d(12);
    fill_solid(dc, Rect::new(0, footer_div_y, w, 1), PAL.border_soft);

    let bgap = d(12);
    let unin_w = d(196);
    let rest_w = d(224);
    let inst_w = (content_w - bgap * 2 - rest_w - unin_w).max(d(160));
    let inst_rc = Rect::new(pad, btn_y, inst_w, btn_h);
    let rest_rc = Rect::new(inst_rc.right + bgap, btn_y, rest_w, btn_h);
    let unin_rc = Rect::new(rest_rc.right + bgap, btn_y, unin_w, btn_h);

    let not_busy = !app.busy;
    let active_act = |a: BtnAction| not_busy.then_some(a);
    draw_button(
        app,
        dc,
        f.h2,
        inst_rc,
        app.t("Установить в 1 клик", "1-Click Install"),
        PAL.accent,
        PAL.accent_hover,
        PAL.accent,
        PAL.accent_hover,
        PAL.ink,
        dpi,
        active_act(BtnAction::DoInstall),
    );
    draw_button(
        app,
        dc,
        f.sub,
        rest_rc,
        app.t("Восстановить Windows", "Restore Windows"),
        PAL.pill,
        PAL.hover,
        PAL.border,
        PAL.specular,
        PAL.text_sec,
        dpi,
        active_act(BtnAction::DoRestoreWindows),
    );
    draw_button(
        app,
        dc,
        f.sub,
        unin_rc,
        app.t("Удалить полностью", "Uninstall Completely"),
        PAL.surface,
        PAL.coral_bg,
        PAL.border,
        PAL.coral,
        PAL.muted,
        dpi,
        active_act(BtnAction::DoUninstall),
    );

    // 7. Subtle Hover Status Hint Strip above the footer (covers ALL controls incl. bottom buttons!)
    let hint_h = d(26);
    let hint_y = (footer_div_y - d(8) - hint_h).max(packs_rc.bottom + d(6));
    let hint_rc = Rect::new(pad, hint_y, content_w, hint_h);
    draw_hover_hint_strip(
        app,
        dc,
        f,
        hint_rc,
        "Наведите курсор на любой параметр или кнопку, чтобы увидеть подсказку",
        "Hover over any option or button for a quick plain-language tip",
        dpi,
    );
}

fn license_is_oss(lic: &str) -> bool {
    let u = lic.to_ascii_uppercase();
    u.starts_with("MIT")
        || u.starts_with("APACHE")
        || u.starts_with("GPL")
        || u.starts_with("LGPL")
        || u.starts_with("AGPL")
        || u.starts_with("BSD")
        || u.starts_with("MPL")
        || u.starts_with("ISC")
        || u.starts_with("ZLIB")
        || u.starts_with("CC0")
        || u.starts_with("UNLICENSE")
        || u.starts_with("BSL")
}

/// Returns `(fill_bg, border, text_fg)` for the `1..=5` recommendation badge.
fn recommendation_badge_colors(score: u8) -> (u32, u32, u32) {
    match score {
        5 => (PAL.green_bg, PAL.green_dim, PAL.green),
        4 => (PAL.warn_bg, PAL.accent_dim, PAL.accent),
        3 => (PAL.blue_win_bg, PAL.blue_win_dim, PAL.blue_win),
        2 => (PAL.pill, PAL.border, PAL.text_sec),
        _ => (PAL.bg, PAL.border_soft, PAL.muted),
    }
}

/// Formats contextual paid-incumbent advice into a concise localized pill label.
fn format_incumbent_advice(advice: IncumbentAdvice, ru: bool) -> Option<String> {
    match advice {
        IncumbentAdvice::OptionalMigration { incumbent } => Some(if ru {
            format!("Есть {incumbent} · по желанию")
        } else {
            format!("Has {incumbent} · optional")
        }),
        IncumbentAdvice::RecommendedDefault { missing } => Some(if ru {
            format!("Нет {missing} · рекомендуем")
        } else {
            format!("No {missing} · recommended")
        }),
        IncumbentAdvice::None => None,
    }
}

/// Uniform recommendation column width across all 5 rating labels for the active language.
fn measure_recommendation_col_w(dc: isize, font: isize, ru: bool, dpi: u32) -> i32 {
    let mut seen = [false; 6];
    let mut max_w = 0i32;
    for item in suite_catalog::SUITE_CATALOG {
        let idx = usize::from(item.recommendation.min(5));
        if !seen[idx] {
            seen[idx] = true;
            let w = measure_txt_w(dc, font, item.recommendation_label(ru));
            if w > max_w {
                max_w = w;
            }
        }
    }
    (max_w + dip(dpi, 18)).max(dip(dpi, 76))
}

/// Exact vertical height of an optional app row on Screen 2 (kept strictly identical
/// between virtual scroll-height measurement and painting).
fn app_row_height(item: &SuiteApp, ru: bool, incumbents: &PaidIncumbents, dpi: u32) -> i32 {
    let has_inc = !matches!(item.incumbent_advice(incumbents), IncumbentAdvice::None);
    let has_warn = item.warn(ru).is_some();
    match (has_inc, has_warn) {
        (false, false) => dip(dpi, 60),
        (true, false) | (false, true) => dip(dpi, 86),
        (true, true) => dip(dpi, 112),
    }
}

pub fn compute_packs_viewport(w: i32, h: i32, dpi: u32) -> (Rect, Rect) {
    let d = |v: i32| dip(dpi, v);
    let pad = d(24);
    let top = d(74);
    let bot = h - d(98);
    let sb_w = d(8);
    let list_w = (w - pad * 2 - sb_w - d(10)).max(d(200));
    let vp = Rect::new(pad, top, list_w, (bot - top).max(d(120)));
    let sb = Rect::new(vp.right + d(10), top, sb_w, vp.height());
    (vp, sb)
}

fn paint_screen2(app: &mut SetupApp, dc: isize, f: &Fonts, w: i32, h: i32, dpi: u32) {
    let d = |v: i32| dip(dpi, v);
    let pad = d(24);
    let hdr_h = d(64);

    // Compact Header surface (no duplicate Back button — single Back button lives cleanly in footer)
    fill_solid(dc, Rect::new(0, 0, w, hdr_h), PAL.surface);
    fill_solid(dc, Rect::new(0, 0, w, d(2).max(2)), PAL.accent);
    fill_solid(dc, Rect::new(0, hdr_h - 1, w, 1), PAL.border);

    let lang_w = d(76);
    let lang_rc = Rect::new(w - pad - lang_w, d(17), lang_w, d(30));
    draw_lang_toggle(app, dc, f, lang_rc, dpi);

    // Live selection badge cleanly left of language toggle
    let sel_cnt = app.selected_apps.len();
    let sel_ids: Vec<&str> = app.selected_apps.iter().copied().collect();
    let sel_mb = suite_catalog::estimate_total_mb(&sel_ids);
    let size_s = suite_catalog::format_est_size(sel_mb, app.ru);
    let badge_txt = if app.ru {
        format!("Выбрано: {sel_cnt} · {size_s}")
    } else {
        format!("Selected: {sel_cnt} · {size_s}")
    };
    let badge_w = d(196);
    let badge_rc = Rect::new(lang_rc.left - badge_w - d(10), d(19), badge_w, d(26));
    draw_round(
        dc,
        badge_rc,
        if sel_cnt > 0 { PAL.selected_bg } else { PAL.pill },
        if sel_cnt > 0 { PAL.accent } else { PAL.border },
        d(6),
    );
    draw_txt(
        dc,
        f.badge,
        if sel_cnt > 0 { PAL.accent } else { PAL.muted },
        &badge_txt,
        Rect::new(badge_rc.left + d(6), badge_rc.top, badge_rc.width() - d(12), badge_rc.height()),
        DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
    );

    let title_w = (badge_rc.left - pad - d(14)).max(d(140));
    draw_txt(
        dc,
        f.h2,
        PAL.text,
        app.t(
            "Дополнительные программы (необязательно)",
            "Optional Software Packs",
        ),
        Rect::new(pad, d(11), title_w, d(24)),
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
    );
    draw_txt(
        dc,
        f.small,
        PAL.muted,
        app.t(
            "Все программы сняты по умолчанию · установка через официальный WinGet",
            "All packs unchecked by default · installed via official WinGet",
        ),
        Rect::new(pad, d(37), title_w, d(18)),
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
    );

    // Scrollable Pack & App List
    let (vp, sb_track) = compute_packs_viewport(w, h, dpi);
    let pack_h = d(62);
    let pack_gap = d(8);
    let app_gap = d(6);
    let indent = d(18);
    let rec_col_w = measure_recommendation_col_w(dc, f.badge, app.ru, dpi);

    // First compute total virtual height
    let mut total_h = 0i32;
    for &pack in SuitePack::all() {
        total_h += pack_h + pack_gap;
        if app.expanded_packs.contains(&pack) {
            for item in suite_catalog::apps_in_pack(pack) {
                total_h += app_row_height(item, app.ru, &app.paid_incumbents, dpi) + app_gap;
            }
            total_h += d(4);
        }
    }
    app.pack_max_scroll = (total_h - vp.height()).max(0);
    app.pack_scroll_y = app.pack_scroll_y.clamp(0, app.pack_max_scroll);

    // Clip GDI rendering strictly inside viewport
    let clip_rgn = unsafe { CreateRectRgn(vp.left, vp.top, vp.right, vp.bottom) };
    if clip_rgn != 0 {
        unsafe {
            let _ = SelectClipRgn(dc, clip_rgn);
        }
    }

    let mut cur_y = vp.top - app.pack_scroll_y;
    for &pack in SuitePack::all() {
        let apps: Vec<&'static SuiteApp> = suite_catalog::apps_in_pack(pack).collect();
        let total_in_pack = apps.len();
        let sel_in_pack: Vec<&'static SuiteApp> = apps
            .iter()
            .copied()
            .filter(|a| app.selected_apps.contains(a.id))
            .collect();
        let sel_count_pack = sel_in_pack.len();
        let defaults = suite_catalog::smart_pack_defaults(pack, &app.paid_incumbents);
        let all_defaults_sel = !defaults.is_empty()
            && defaults.iter().all(|id| app.selected_apps.contains(id));
        let pack_mb = if sel_count_pack > 0 {
            sel_in_pack.iter().fold(0u32, |acc, a| acc.saturating_add(a.est_mb))
        } else {
            suite_catalog::estimate_total_mb(&defaults)
        };
        let expanded = app.expanded_packs.contains(&pack);

        let prc = Rect::new(vp.left, cur_y, vp.width(), pack_h);
        if prc.bottom > vp.top && prc.top < vp.bottom {
            let hov = prc.contains(app.hover.0, app.hover.1) && vp.contains(app.hover.0, app.hover.1);
            let fill = if sel_count_pack > 0 {
                PAL.selected_bg
            } else if hov {
                PAL.hover
            } else {
                PAL.surface
            };
            let bdr = if sel_count_pack > 0 || expanded {
                PAL.accent_dim
            } else {
                PAL.border
            };
            draw_round(dc, prc, fill, bdr, d(10));

            // Disjoint hit areas: master checkbox zone [left..cb_zone_r] vs expand row [cb_zone_r..right]
            let cb_zone_w = d(42);
            let cb_zone = Rect::new(prc.left, prc.top, cb_zone_w, prc.height());
            let exp_zone = Rect::new(prc.left + cb_zone_w, prc.top, prc.width() - cb_zone_w, prc.height());

            let cb_rc = Rect::new(prc.left + d(12), prc.top + (pack_h - d(18)) / 2, d(18), d(18));
            draw_checkbox(dc, cb_rc, all_defaults_sel, sel_count_pack > 0 && !all_defaults_sel, dpi);

            let chev_rc = Rect::new(prc.right - d(34), prc.top + (pack_h - d(24)) / 2, d(24), d(24));
            draw_chevron(dc, chev_rc, expanded, if expanded { PAL.accent } else { PAL.muted }, d(2));

            let count_w = d(136);
            let count_rc = Rect::new(chev_rc.left - count_w - d(8), prc.top + (pack_h - d(24)) / 2, count_w, d(24));
            draw_round(
                dc,
                count_rc,
                if sel_count_pack > 0 { PAL.bg } else { PAL.pill },
                if sel_count_pack > 0 { PAL.accent_dim } else { PAL.border_soft },
                d(6),
            );
            let count_txt = format!(
                "{sel_count_pack}/{total_in_pack} · {}",
                suite_catalog::format_est_size(pack_mb, app.ru)
            );
            draw_txt(
                dc,
                f.mono_xs,
                if sel_count_pack > 0 { PAL.accent } else { PAL.muted },
                &count_txt,
                Rect::new(count_rc.left + d(4), count_rc.top, count_rc.width() - d(8), count_rc.height()),
                DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );

            let text_x = prc.left + cb_zone_w;
            let text_w = (count_rc.left - text_x - d(10)).max(d(80));
            draw_txt(
                dc,
                f.sub,
                if sel_count_pack > 0 { PAL.accent } else { PAL.text },
                pack.title(app.ru),
                Rect::new(text_x, prc.top + d(10), text_w, d(22)),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            draw_txt(
                dc,
                f.small,
                PAL.muted,
                pack.subtitle(app.ru),
                Rect::new(text_x, prc.top + d(34), text_w, d(18)),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );

            if let Some(hit_cb) = cb_zone.intersect(vp) {
                app.hits.push(Hit {
                    rc: hit_cb,
                    act: BtnAction::TogglePack(pack),
                });
            }
            if let Some(hit_exp) = exp_zone.intersect(vp) {
                app.hits.push(Hit {
                    rc: hit_exp,
                    act: BtnAction::ExpandPack(pack),
                });
            }
        }
        cur_y += pack_h + pack_gap;

        if expanded {
            for item in apps {
                let advice = item.incumbent_advice(&app.paid_incumbents);
                let advice_opt = format_incumbent_advice(advice, app.ru);
                let warn_opt = item.warn(app.ru);
                let row_h = app_row_height(item, app.ru, &app.paid_incumbents, dpi);
                let arc = Rect::new(vp.left + indent, cur_y, vp.width() - indent, row_h);
                if arc.bottom > vp.top && arc.top < vp.bottom {
                    let is_sel = app.selected_apps.contains(item.id);
                    let hov = arc.contains(app.hover.0, app.hover.1) && vp.contains(app.hover.0, app.hover.1);
                    let fill = if is_sel {
                        PAL.selected_bg
                    } else if hov {
                        PAL.hover
                    } else {
                        PAL.surface_alt
                    };
                    let bdr = if is_sel { PAL.accent_dim } else { PAL.border_soft };
                    draw_round(dc, arc, fill, bdr, d(8));

                    // Left radio circle (exclusive_group) OR checkbox
                    let sel_rc = Rect::new(arc.left + d(12), arc.top + d(12), d(16), d(16));
                    if item.exclusive_group.is_some() {
                        draw_radio(dc, sel_rc, is_sel, dpi);
                    } else {
                        draw_checkbox(dc, sel_rc, is_sel, false, dpi);
                    }

                    // Right-aligned non-overlapping metadata rail on Line 1:
                    // [License (dynamic)]  [Recommendation (aligned col)]  [Size (right-aligned)]
                    let size_txt = suite_catalog::format_est_size(item.est_mb, app.ru);
                    let size_w = (measure_txt_w(dc, f.mono_xs, &size_txt) + d(4)).max(d(66));
                    let size_rc = Rect::new(arc.right - d(12) - size_w, arc.top + d(9), size_w, d(20));
                    draw_txt(
                        dc,
                        f.mono_xs,
                        PAL.muted,
                        &size_txt,
                        size_rc,
                        DT_RIGHT | DT_VCENTER | DT_SINGLELINE,
                    );

                    let rec_label = item.recommendation_label(app.ru);
                    let (rec_bg, rec_bdr, rec_fg) = recommendation_badge_colors(item.recommendation);
                    let rec_rc = Rect::new(size_rc.left - d(8) - rec_col_w, arc.top + d(9), rec_col_w, d(20));
                    draw_round(dc, rec_rc, rec_bg, rec_bdr, d(5));
                    draw_txt(
                        dc,
                        f.badge,
                        rec_fg,
                        rec_label,
                        Rect::new(rec_rc.left + d(4), rec_rc.top, rec_rc.width() - d(8), rec_rc.height()),
                        DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                    );

                    let lic_w = (measure_txt_w(dc, f.mono_xs, item.license) + d(16)).max(d(42));
                    let lic_rc = Rect::new(rec_rc.left - d(6) - lic_w, arc.top + d(9), lic_w, d(20));
                    let oss = license_is_oss(item.license);
                    draw_round(
                        dc,
                        lic_rc,
                        PAL.bg,
                        if oss { rgb(38, 86, 62) } else { PAL.border },
                        d(5),
                    );
                    draw_txt(
                        dc,
                        f.mono_xs,
                        if oss { rgb(118, 206, 158) } else { PAL.muted },
                        item.license,
                        Rect::new(lic_rc.left + d(4), lic_rc.top, lic_rc.width() - d(8), lic_rc.height()),
                        DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                    );

                    // Left Line 1: App Name + "replaces ..."
                    let name_x = sel_rc.right + d(10);
                    let line1_max_w = (lic_rc.left - name_x - d(10)).max(d(60));
                    let name_w = measure_txt_w(dc, f.sub, item.name).min(line1_max_w);
                    draw_txt(
                        dc,
                        f.sub,
                        if is_sel { PAL.accent } else { PAL.text },
                        item.name,
                        Rect::new(name_x, arc.top + d(8), name_w, d(22)),
                        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                    );
                    let rep_x = name_x + name_w + d(8);
                    let rep_w = lic_rc.left - rep_x - d(8);
                    if rep_w > d(40) {
                        let rep_txt = if app.ru {
                            format!("· вместо {}", item.replaces_localized(true))
                        } else {
                            format!("· replaces {}", item.replaces_localized(false))
                        };
                        draw_txt(
                            dc,
                            f.small,
                            PAL.muted,
                            &rep_txt,
                            Rect::new(rep_x, arc.top + d(9), rep_w, d(20)),
                            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                        );
                    }

                    // Line 2: Plain-language description
                    let body_avail_w = (arc.right - name_x - d(12)).max(d(40));
                    draw_txt(
                        dc,
                        f.body,
                        PAL.text_sec,
                        item.desc(app.ru),
                        Rect::new(name_x, arc.top + d(33), body_avail_w, d(20)),
                        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                    );

                    // Line 3 (optional): Smart Paid-Incumbent advice pill
                    let mut next_sub_y = arc.top + d(56);
                    if let Some(ref advice_txt) = advice_opt {
                        let (inc_bg, inc_bdr, inc_dot, inc_fg) = match advice {
                            IncumbentAdvice::OptionalMigration { .. } => {
                                (rgb(35, 36, 40), PAL.accent_dim, PAL.accent, rgb(232, 196, 132))
                            }
                            IncumbentAdvice::RecommendedDefault { .. } => {
                                (PAL.green_bg, PAL.green_dim, PAL.green, PAL.green)
                            }
                            IncumbentAdvice::None => unreachable!(),
                        };
                        let inc_h = d(22);
                        let dot_sz = d(5).max(4);
                        let adv_txt_w = measure_txt_w(dc, f.small, advice_txt);
                        let pill_w = (d(8) + dot_sz + d(6) + adv_txt_w + d(12)).min(body_avail_w);
                        let inc_rc = Rect::new(name_x, next_sub_y, pill_w, inc_h);
                        draw_round(dc, inc_rc, inc_bg, inc_bdr, d(5));
                        draw_round(
                            dc,
                            Rect::new(
                                inc_rc.left + d(8),
                                inc_rc.top + (inc_h - dot_sz) / 2,
                                dot_sz,
                                dot_sz,
                            ),
                            inc_dot,
                            inc_dot,
                            dot_sz / 2,
                        );
                        let adv_tx = inc_rc.left + d(8) + dot_sz + d(6);
                        draw_txt(
                            dc,
                            f.small,
                            inc_fg,
                            advice_txt,
                            Rect::new(
                                adv_tx,
                                inc_rc.top,
                                (inc_rc.right - adv_tx - d(8)).max(d(20)),
                                inc_h,
                            ),
                            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                        );
                        next_sub_y += d(26);
                    }

                    // Line 3/4 (optional): Amber warning badge when `item.warn(app.ru).is_some()`
                    if let Some(warn_txt) = warn_opt {
                        let wrc = Rect::new(name_x, next_sub_y, body_avail_w, d(22));
                        draw_round(dc, wrc, PAL.warn_bg, PAL.accent_dim, d(5));
                        let tri_rc = Rect::new(wrc.left + d(7), wrc.top + d(4), d(13), d(13));
                        draw_warn_triangle(dc, tri_rc, PAL.accent, d(1).max(1));
                        draw_txt(
                            dc,
                            f.small,
                            PAL.accent,
                            warn_txt,
                            Rect::new(tri_rc.right + d(6), wrc.top, (wrc.right - tri_rc.right - d(12)).max(d(20)), wrc.height()),
                            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                        );
                    }

                    if let Some(hit_app) = arc.intersect(vp) {
                        app.hits.push(Hit {
                            rc: hit_app,
                            act: BtnAction::ToggleApp(item.id),
                        });
                    }
                }
                cur_y += row_h + app_gap;
            }
            cur_y += d(4);
        }
    }

    if clip_rgn != 0 {
        unsafe {
            let _ = SelectClipRgn(dc, 0);
            let _ = DeleteObject(clip_rgn);
        }
    }

    // Slim Vertical Scrollbar with smooth thumb-drag hit zone
    if app.pack_max_scroll > 0 && sb_track.height() > d(24) {
        let sb_rad = (sb_track.width() / 2).max(2);
        draw_round(dc, sb_track, PAL.surface, PAL.border_soft, sb_rad);
        let ratio = (vp.height() as f64 / total_h.max(1) as f64).clamp(0.10, 1.0);
        let thumb_h = ((sb_track.height() as f64 * ratio).round() as i32)
            .max(d(26))
            .min(sb_track.height());
        let frac = app.pack_scroll_y as f64 / app.pack_max_scroll.max(1) as f64;
        let thumb_y = sb_track.top + ((sb_track.height() - thumb_h) as f64 * frac).round() as i32;
        let thumb_rc = Rect::new(sb_track.left, thumb_y, sb_track.width(), thumb_h);
        app.scrollbar_thumb_rc = thumb_rc;
        let sb_hit = Rect::new(
            sb_track.left - d(4),
            sb_track.top,
            sb_track.width() + d(8),
            sb_track.height(),
        );
        let sb_active = app.dragging_scrollbar || sb_hit.contains(app.hover.0, app.hover.1);
        draw_round(
            dc,
            thumb_rc,
            if sb_active { PAL.accent } else { PAL.accent_dim },
            PAL.accent,
            sb_rad,
        );
        app.hits.push(Hit {
            rc: sb_hit,
            act: BtnAction::ScrollTrackClick,
        });
    }

    // Footer bar (single Back button + Clear All + sole solid amber primary Install button)
    let foot_y = h - d(62);
    fill_solid(dc, Rect::new(0, foot_y, w, h - foot_y), PAL.surface);
    fill_solid(dc, Rect::new(0, foot_y, w, 1), PAL.border);

    let btn_y = foot_y + d(10);
    let btn_h = d(42);
    let bgap = d(12);
    let back_w = d(150);
    let clear_w = d(168);
    let done_w = (w - pad * 2 - back_w - clear_w - bgap * 2).max(d(180));

    let back_rc = Rect::new(pad, btn_y, back_w, btn_h);
    let clear_rc = Rect::new(back_rc.right + bgap, btn_y, clear_w, btn_h);
    let done_rc = Rect::new(clear_rc.right + bgap, btn_y, done_w, btn_h);

    draw_button(
        app,
        dc,
        f.sub,
        back_rc,
        app.t("← Назад", "← Back"),
        PAL.pill,
        PAL.hover,
        PAL.border,
        PAL.specular,
        PAL.text,
        dpi,
        Some(BtnAction::BackToMain),
    );
    draw_button(
        app,
        dc,
        f.sub,
        clear_rc,
        app.t("Сбросить всё", "Clear All"),
        PAL.surface,
        PAL.hover,
        PAL.border,
        PAL.specular,
        PAL.text_sec,
        dpi,
        Some(BtnAction::ClearPacks),
    );
    draw_button(
        app,
        dc,
        f.h2,
        done_rc,
        app.t("Установить в 1 клик →", "1-Click Install →"),
        PAL.accent,
        PAL.accent_hover,
        PAL.accent,
        PAL.accent_hover,
        PAL.ink,
        dpi,
        (!app.busy).then_some(BtnAction::DoInstall),
    );

    // Subtle Hover Status Hint Strip directly above the Screen 2 footer
    let hint_h = d(24);
    let hint_rc = Rect::new(pad, foot_y - d(6) - hint_h, w - pad * 2, hint_h);
    draw_hover_hint_strip(
        app,
        dc,
        f,
        hint_rc,
        "Нажмите на галочку, чтобы выбрать набор, или на строку — чтобы раскрыть программы",
        "Click a checkbox to toggle a pack, or click a row to expand its apps",
        dpi,
    );
}

/// One line stating what the opt-in replacements actually did.
fn replacement_summary(app: &SetupApp, rep: &InstallReport) -> String {
    let apps = match rep.apps_removed {
        None => app.t("приложения Microsoft не трогали", "Microsoft apps untouched"),
        Some(true) => app.t("приложения Microsoft убраны", "Microsoft apps removed"),
        Some(false) => app.t(
            "ОШИБКА удаления приложений (rustwin inbox-apps remove --apply)",
            "app removal FAILED (rustwin inbox-apps remove --apply)",
        ),
    };
    let files = match rep.file_manager_set {
        None => app.t("Проводник остался", "Explorer kept"),
        Some(true) => app.t("папки открывает RustyFiles", "RustyFiles opens folders"),
        Some(false) => app.t(
            "RustyFiles НЕ включён (rustwin filemanager install --apply)",
            "RustyFiles NOT enabled (rustwin filemanager install --apply)",
        ),
    };
    format!("{apps} · {files}")
}

fn paint_screen3(app: &mut SetupApp, dc: isize, f: &Fonts, w: i32, h: i32, dpi: u32) {
    let d = |v: i32| dip(dpi, v);
    let pad = d(24);
    let content_w = w - pad * 2;
    let hdr_h = draw_brand_header(app, dc, f, w, dpi);

    if app.busy {
        let card_rc = Rect::new(pad, hdr_h + d(52), content_w, d(236));
        draw_round(dc, card_rc, PAL.surface, PAL.border, d(10));
        draw_top_specular(dc, card_rc, PAL.specular, d(12));

        let heading = match app.active_job {
            AsyncJobKind::Install => app.t("Установка RustWin OS...", "Installing RustWin OS..."),
            AsyncJobKind::Uninstall => app.t("Полное удаление RustWin OS...", "Uninstalling RustWin OS..."),
            AsyncJobKind::RestoreWindows => app.t("Восстановление стандартного вида Windows...", "Restoring standard Windows state..."),
        };
        let pct_str = format!("{}%", app.progress_pct);
        draw_txt(
            dc,
            f.title,
            PAL.text,
            heading,
            Rect::new(card_rc.left + d(24), card_rc.top + d(28), card_rc.width() - d(120), d(30)),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        draw_txt(
            dc,
            f.title,
            PAL.accent,
            &pct_str,
            Rect::new(card_rc.right - d(96), card_rc.top + d(28), d(72), d(30)),
            DT_RIGHT | DT_VCENTER | DT_SINGLELINE,
        );

        // Progress bar
        let bar_rc = Rect::new(card_rc.left + d(24), card_rc.top + d(80), card_rc.width() - d(48), d(18));
        draw_round(dc, bar_rc, PAL.bg, PAL.border, d(9));
        let fill_w = ((bar_rc.width() as i64 * i64::from(app.progress_pct.clamp(4, 100))) / 100) as i32;
        draw_round(dc, Rect::new(bar_rc.left, bar_rc.top, fill_w.max(d(14)), bar_rc.height()), PAL.accent, PAL.accent, d(9));

        let step = if app.ru { &app.progress_step_ru } else { &app.progress_step_en };
        draw_txt(
            dc,
            f.sub,
            PAL.text_sec,
            step,
            Rect::new(card_rc.left + d(24), card_rc.top + d(120), card_rc.width() - d(48), d(26)),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        draw_txt(
            dc,
            f.body,
            PAL.muted,
            app.t(
                "Операция выполняется в фоне. Системные файлы Windows и ваши личные данные не затрагиваются.",
                "Running cleanly in the background. Windows system files and your personal data are untouched.",
            ),
            Rect::new(card_rc.left + d(24), card_rc.top + d(162), card_rc.width() - d(48), d(42)),
            DT_LEFT | DT_WORDBREAK,
        );
        return;
    }

    let btn_h = d(44);
    let btn_y = h - d(18) - btn_h;
    let bgap = d(12);

    match app.job_outcome.clone() {
        Some(JobOutcome::Installed(rep)) => {
            // Success banner
            let ban_rc = Rect::new(pad, hdr_h + d(18), content_w, d(68));
            draw_round(dc, ban_rc, PAL.green_bg, PAL.green_dim, d(10));
            let chk_rc = Rect::new(ban_rc.left + d(18), ban_rc.top + d(19), d(30), d(30));
            draw_round(dc, chk_rc, PAL.green, PAL.green, d(15));
            draw_checkmark(dc, chk_rc, PAL.ink, d(3));

            let done_title = match (rep.is_upgrade, app.ru) {
                (true, true) => format!("RustWin OS обновлён до версии v{VERSION}"),
                (true, false) => format!("RustWin OS Updated to v{VERSION}"),
                (false, true) => format!("Установка RustWin OS v{VERSION} завершена"),
                (false, false) => format!("RustWin OS v{VERSION} Installed Successfully"),
            };
            draw_txt(
                dc,
                f.h2,
                PAL.green,
                &done_title,
                Rect::new(chk_rc.right + d(14), ban_rc.top + d(12), ban_rc.width() - d(80), d(24)),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            draw_txt(
                dc,
                f.body,
                PAL.text_sec,
                if rep.daemon_ok {
                    app.t(
                        "Ниже — краткая сводка изменений.",
                        "Plain summary of changes below.",
                    )
                } else {
                    app.t(
                        "Файлы установлены, но фоновая служба пока не ответила. Проверьте: rustwin doctor.",
                        "Files are installed, but the background service did not answer yet. Check: rustwin doctor.",
                    )
                },
                Rect::new(chk_rc.right + d(14), ban_rc.top + d(38), ban_rc.width() - d(80), d(20)),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );

            // Clean Human Summary Card
            let card_y = ban_rc.bottom + d(16);
            let card_h = (btn_y - d(18) - card_y).max(d(260));
            let card_rc = Rect::new(pad, card_y, content_w, card_h);
            draw_round(dc, card_rc, PAL.surface, PAL.border, d(10));
            draw_top_specular(dc, card_rc, PAL.specular, d(12));

            let hdr_row = Rect::new(card_rc.left + d(18), card_rc.top + d(14), card_rc.width() - d(36), d(24));
            draw_txt(
                dc,
                f.badge,
                PAL.accent,
                app.t("ЧТО ИЗМЕНИЛОСЬ", "SUMMARY OF CHANGES"),
                hdr_row,
                DT_LEFT | DT_VCENTER | DT_SINGLELINE,
            );
            let scope_badge = match rep.scope {
                InstallScope::User => app.t("ТОЛЬКО ДЛЯ МЕНЯ", "ONLY FOR ME"),
                InstallScope::Machine => app.t("ДЛЯ ВСЕХ ПОЛЬЗОВАТЕЛЕЙ", "ALL USERS"),
            };
            draw_txt(
                dc,
                f.badge,
                PAL.muted,
                scope_badge,
                hdr_row,
                DT_RIGHT | DT_VCENTER | DT_SINGLELINE,
            );

            let mb = rep.total_bytes as f64 / (1024.0 * 1024.0);
            let row_files = if app.ru {
                format!(
                    "Установлено файлов: {} ({:.2} МБ) · {}",
                    rep.file_count,
                    mb,
                    rep.target_dir.display()
                )
            } else {
                format!(
                    "Installed files: {} ({:.2} MB) · {}",
                    rep.file_count,
                    mb,
                    rep.target_dir.display()
                )
            };
            let row_look = match rep.look {
                SetupLook::Classic => app.t(
                    "Привычный Windows — панель задач, иконки и тема Windows не менялись",
                    "Familiar Windows — taskbar, icons & Windows theme preserved",
                ),
                SetupLook::Hybrid => app.t(
                    "Визуал Windows · Всё наше — цвета, иконки и обои Windows сохранены; все виджеты и утилиты RustWin включены",
                    "Windows Look · All RustWin — Windows colors, icons & wallpaper preserved; all RustWin widgets & tools ON",
                ),
                SetupLook::Full => app.t(
                    "Тема Solar Forge, виджеты и рамка окна. Панель задач и «Пуск» остаются от Windows",
                    "Solar Forge theme, widgets & window border. Taskbar and Start stay Windows",
                ),
            }
            .to_string();
            let row_packs = if rep.selected_apps.is_empty() {
                app.t(
                    "Дополнительные программы не выбраны (доступны в любое время в RustWin Hub)",
                    "No extra apps selected (available anytime inside RustWin Hub)",
                )
                .to_string()
            } else {
                let sz = suite_catalog::format_est_size(rep.selected_est_mb, app.ru);
                let n = rep.selected_apps.len();
                if app.ru {
                    let noun = match (n % 10, n % 100) {
                        (1, m) if m != 11 => "программа",
                        (2..=4, m) if !(12..=14).contains(&m) => "программы",
                        _ => "программ",
                    };
                    format!("Запланировано {n} {noun} ({sz}) — установка продолжится в RustWin Hub")
                } else {
                    let noun = if n == 1 { "app" } else { "apps" };
                    format!("Queued {n} {noun} ({sz}) — installation will continue in RustWin Hub")
                }
            };

            let rows: [(&str, u32, u32, String); 5] = [
                (
                    app.t("СИСТЕМА", "SYSTEM"),
                    PAL.green,
                    PAL.green_bg,
                    replacement_summary(app, &rep),
                ),
                (app.t("ФАЙЛЫ", "FILES"), PAL.accent, PAL.selected_bg, row_files),
                (
                    app.t("ВИД", "LOOK"),
                    match rep.look {
                        SetupLook::Classic | SetupLook::Hybrid => PAL.blue_win,
                        SetupLook::Full => PAL.accent,
                    },
                    match rep.look {
                        SetupLook::Classic => PAL.pill,
                        SetupLook::Hybrid => PAL.blue_win_bg,
                        SetupLook::Full => PAL.selected_bg,
                    },
                    row_look,
                ),
                (
                    app.t("ВОЗВРАТ", "ROLLBACK"),
                    PAL.green,
                    PAL.green_bg,
                    app.t(
                        "Быстрый откат вида: Ctrl+Win+Esc · Полное удаление в любой момент",
                        "Quick look rollback: Ctrl+Win+Esc · Complete removal anytime",
                    )
                    .to_string(),
                ),
                (
                    app.t("ПРОГРАММЫ", "APPS"),
                    if rep.selected_apps.is_empty() { PAL.muted } else { PAL.accent },
                    if rep.selected_apps.is_empty() { PAL.pill } else { PAL.selected_bg },
                    row_packs,
                ),
            ];

            let list_top = card_rc.top + d(48);
            let row_h = ((card_rc.bottom - d(14) - list_top) / 5).max(d(42));
            for (idx, (tag, fg, bg, text_line)) in rows.iter().enumerate() {
                let ry = list_top + idx as i32 * row_h;
                if idx > 0 {
                    fill_solid(
                        dc,
                        Rect::new(card_rc.left + d(18), ry, card_rc.width() - d(36), 1),
                        PAL.border_soft,
                    );
                }
                let tag_rc = Rect::new(card_rc.left + d(18), ry + (row_h - d(24)) / 2, d(84), d(24));
                draw_round(dc, tag_rc, *bg, *fg, d(6));
                draw_txt(dc, f.badge, *fg, tag, tag_rc, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
                draw_txt(
                    dc,
                    f.body,
                    PAL.text,
                    text_line,
                    Rect::new(
                        tag_rc.right + d(14),
                        ry,
                        card_rc.right - tag_rc.right - d(30),
                        row_h,
                    ),
                    DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                );
            }

            // Bottom Action Row
            let close_w = d(170);
            let back_w = d(190);
            let hub_w = (content_w - bgap * 2 - close_w - back_w).max(d(220));
            let hub_rc = Rect::new(pad, btn_y, hub_w, btn_h);
            let back_rc = Rect::new(hub_rc.right + bgap, btn_y, back_w, btn_h);
            let close_rc = Rect::new(back_rc.right + bgap, btn_y, close_w, btn_h);

            let hub_label = if rep.selected_apps.is_empty() {
                app.t("Открыть RustWin Hub", "Open RustWin Hub")
            } else {
                app.t(
                    "Открыть RustWin Hub и установить программы →",
                    "Open RustWin Hub & Install Apps →",
                )
            };
            draw_button(
                app,
                dc,
                f.sub,
                hub_rc,
                hub_label,
                PAL.accent,
                PAL.accent_hover,
                PAL.accent,
                PAL.accent_hover,
                PAL.ink,
                dpi,
                Some(BtnAction::LaunchHubAndClose),
            );
            draw_button(
                app,
                dc,
                f.sub,
                back_rc,
                app.t("← На главный экран", "← Back to Start"),
                PAL.pill,
                PAL.hover,
                PAL.border,
                PAL.specular,
                PAL.text,
                dpi,
                Some(BtnAction::BackToMain),
            );
            draw_button(
                app,
                dc,
                f.sub,
                close_rc,
                app.t("Закрыть", "Close"),
                PAL.surface,
                PAL.hover,
                PAL.border,
                PAL.specular,
                PAL.text_sec,
                dpi,
                Some(BtnAction::CloseSetup),
            );
        }
        Some(JobOutcome::Uninstalled { msg, .. }) | Some(JobOutcome::Restored(msg)) => {
            let card_rc = Rect::new(pad, hdr_h + d(42), content_w, d(240));
            draw_round(dc, card_rc, PAL.green_bg, PAL.green_dim, d(10));
            let chk_rc = Rect::new(card_rc.left + d(24), card_rc.top + d(26), d(32), d(32));
            draw_round(dc, chk_rc, PAL.green, PAL.green, d(16));
            draw_checkmark(dc, chk_rc, PAL.ink, d(3));
            draw_txt(
                dc,
                f.title,
                PAL.green,
                app.t(
                    "Готово — стандартное состояние Windows восстановлено",
                    "Done — Standard Windows State Restored",
                ),
                Rect::new(chk_rc.right + d(14), card_rc.top + d(26), card_rc.width() - d(90), d(32)),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            draw_txt(
                dc,
                f.sub,
                PAL.text,
                &msg,
                Rect::new(card_rc.left + d(24), card_rc.top + d(82), card_rc.width() - d(48), d(120)),
                DT_LEFT | DT_WORDBREAK,
            );

            let close_w = d(210);
            let back_w = content_w - bgap - close_w;
            let back_rc = Rect::new(pad, btn_y, back_w, btn_h);
            let close_rc = Rect::new(back_rc.right + bgap, btn_y, close_w, btn_h);
            draw_button(
                app,
                dc,
                f.sub,
                back_rc,
                app.t("← На главный экран", "← Back to Start"),
                PAL.pill,
                PAL.hover,
                PAL.border,
                PAL.specular,
                PAL.text,
                dpi,
                Some(BtnAction::BackToMain),
            );
            draw_button(
                app,
                dc,
                f.h2,
                close_rc,
                app.t("Закрыть", "Close"),
                PAL.accent,
                PAL.accent_hover,
                PAL.accent,
                PAL.accent_hover,
                PAL.ink,
                dpi,
                Some(BtnAction::CloseSetup),
            );
        }
        Some(JobOutcome::Failed(err)) => {
            let card_rc = Rect::new(pad, hdr_h + d(42), content_w, d(260));
            draw_round(dc, card_rc, PAL.coral_bg, PAL.coral, d(10));
            let tri_rc = Rect::new(card_rc.left + d(24), card_rc.top + d(28), d(26), d(26));
            draw_warn_triangle(dc, tri_rc, PAL.coral, d(2));
            draw_txt(
                dc,
                f.title,
                PAL.coral,
                app.t("Операция безопасно остановлена", "Operation Stopped Safely"),
                Rect::new(tri_rc.right + d(14), card_rc.top + d(26), card_rc.width() - d(86), d(32)),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            draw_txt(
                dc,
                f.sub,
                PAL.text,
                &err,
                Rect::new(card_rc.left + d(24), card_rc.top + d(78), card_rc.width() - d(48), d(154)),
                DT_LEFT | DT_WORDBREAK,
            );

            let close_w = d(210);
            let back_w = content_w - bgap - close_w;
            let back_rc = Rect::new(pad, btn_y, back_w, btn_h);
            let close_rc = Rect::new(back_rc.right + bgap, btn_y, close_w, btn_h);
            draw_button(
                app,
                dc,
                f.sub,
                back_rc,
                app.t("← Назад", "← Back"),
                PAL.accent,
                PAL.accent_hover,
                PAL.accent,
                PAL.accent_hover,
                PAL.ink,
                dpi,
                Some(BtnAction::BackToMain),
            );
            draw_button(
                app,
                dc,
                f.sub,
                close_rc,
                app.t("Закрыть", "Close"),
                PAL.pill,
                PAL.hover,
                PAL.border,
                PAL.specular,
                PAL.text,
                dpi,
                Some(BtnAction::CloseSetup),
            );
        }
        None => {
            let back_rc = Rect::new(pad, btn_y, d(220), btn_h);
            draw_button(
                app,
                dc,
                f.sub,
                back_rc,
                app.t("← Назад", "← Back"),
                PAL.pill,
                PAL.hover,
                PAL.border,
                PAL.specular,
                PAL.text,
                dpi,
                Some(BtnAction::BackToMain),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn png_encoder_and_bitmap_header_match_spec() {
        assert_eq!(size_of::<BitmapInfoHeader>(), 40);
        assert_eq!(crc32_ieee(b"IEND"), 0xAE42_6082);
        assert_eq!(adler32(b"Wikipedia"), 0x11E6_0398);
        let rgb = [10u8, 13, 18, 245, 166, 35, 56, 224, 140, 244, 247, 250];
        let png = encode_rgb_png(2, 2, &rgb);
        assert_eq!(&png[0..8], &[137, 80, 78, 71, 13, 10, 26, 10]);
        assert_eq!(&png[12..16], b"IHDR");
        assert_eq!(u32::from_be_bytes([png[16], png[17], png[18], png[19]]), 2);
        assert_eq!(u32::from_be_bytes([png[20], png[21], png[22], png[23]]), 2);
        assert_eq!(
            &png[png.len() - 12..],
            &[0, 0, 0, 0, b'I', b'E', b'N', b'D', 0xAE, 0x42, 0x60, 0x82]
        );
    }

    #[test]
    fn screen1_three_cards_zero_truncation_across_dpis_and_languages() {
        for dpi in [96u32, 144u32, 173u32, 216u32] {
            let d = |v: i32| dip(dpi, v);
            let w = d(DEFAULT_W_DIP);
            let h = d(DEFAULT_H_DIP);
            let dib = OffscreenDib::new(0, w, h).expect("dib");
            let dc = dib.hdc();
            let f = Fonts::create(dpi);

            let content_w = w - d(24) * 2;
            let card_gap = d(12);
            let card_w = (content_w - card_gap * 2) / 3;
            let bullet_avail_w = card_w - d(32);

            for ru in [true, false] {
                let specs: [(&str, &str, [&str; 3]); 3] = if ru {
                    [
                        (
                            "Привычный Windows",
                            "БАЗОВЫЙ",
                            [
                                "Панель задач, иконки и цвета Windows",
                                "Ускорение GPU, памяти и диска в фоне",
                                "Окна RustWin в системных цветах Win",
                            ],
                        ),
                        (
                            "Визуал Win · Всё наше",
                            "WIN + ВСЁ",
                            [
                                "Точные иконки, цвета и обои Windows",
                                "Все виджеты, рамка и утилиты RustWin",
                                "Мгновенный возврат: Ctrl+Win+Esc",
                            ],
                        ),
                        (
                            "Полный RustWin OS",
                            "SOLAR FORGE",
                            [
                                "Тёмная тема Solar Forge и обои",
                                "Плавающие виджеты и янтарная рамка",
                                "Мгновенный возврат: Ctrl+Win+Esc",
                            ],
                        ),
                    ]
                } else {
                    [
                        (
                            "Familiar Windows",
                            "DEFAULT",
                            [
                                "Windows taskbar, icons & colors untouched",
                                "Background GPU, RAM & CPU speedups",
                                "All RustWin apps match Windows theme",
                            ],
                        ),
                        (
                            "Windows + All RustWin",
                            "WIN + ALL",
                            [
                                "Exact Windows icons, colors & wallpaper",
                                "ALL RustWin widgets, border & tools ON",
                                "Instant rollback anytime: Ctrl+Win+Esc",
                            ],
                        ),
                        (
                            "Full RustWin OS",
                            "SOLAR FORGE",
                            [
                                "Solar Forge dark theme & wallpaper",
                                "Floating widgets & amber window border",
                                "Instant rollback anytime: Ctrl+Win+Esc",
                            ],
                        ),
                    ]
                };

                for (title, badge, bullets) in specs {
                    let badge_txt_w = measure_txt_w(dc, f.badge, badge);
                    let badge_w = (badge_txt_w + d(14)).clamp(d(62), d(96));
                    assert!(
                        badge_txt_w + d(6) <= badge_w,
                        "badge '{badge}' ({badge_txt_w}px) overflows pill ({badge_w}px) @ {dpi} DPI"
                    );
                    let title_avail_w = card_w - d(12) - d(16) - d(8) - d(6) - badge_w - d(12);
                    let title_w = measure_txt_w(dc, f.card_title, title);
                    assert!(
                        title_w <= title_avail_w,
                        "title '{title}' ({title_w}px) overflows avail ({title_avail_w}px) @ {dpi} DPI (ru={ru})"
                    );
                    for line in bullets {
                        let bw = measure_txt_w(dc, f.small, line);
                        assert!(
                            bw <= bullet_avail_w,
                            "bullet '{line}' ({bw}px) overflows avail ({bullet_avail_w}px) @ {dpi} DPI (ru={ru})"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn screen2_all_91_apps_pills_and_incumbent_badges_zero_clipping_across_dpis_and_locales() {
        let all_paid = PaidIncumbents {
            has_ms_office: true,
            has_adobe_photoshop: true,
            has_adobe_acrobat: true,
            has_winrar_or_7zip: true,
            has_visual_studio: true,
        };
        let clean = PaidIncumbents::default();

        for dpi in [96u32, 144u32, 173u32, 216u32] {
            let d = |v: i32| dip(dpi, v);
            let w = d(DEFAULT_W_DIP);
            let h = d(DEFAULT_H_DIP);
            let dib = OffscreenDib::new(0, w, h).expect("dib");
            let dc = dib.hdc();
            let f = Fonts::create(dpi);
            let (vp, _) = compute_packs_viewport(w, h, dpi);
            let indent = d(18);
            let arc_w = vp.width() - indent;

            for ru in [true, false] {
                let rec_col_w = measure_recommendation_col_w(dc, f.badge, ru, dpi);
                for item in suite_catalog::SUITE_CATALOG {
                    let size_txt = suite_catalog::format_est_size(item.est_mb, ru);
                    let size_txt_w = measure_txt_w(dc, f.mono_xs, &size_txt);
                    let size_w = (size_txt_w + d(4)).max(d(66));
                    assert!(
                        size_txt_w <= size_w,
                        "size '{size_txt}' overflows {size_w}px on '{}' @ {dpi} DPI",
                        item.id
                    );

                    let rec_label = item.recommendation_label(ru);
                    let rec_txt_w = measure_txt_w(dc, f.badge, rec_label);
                    assert!(
                        rec_txt_w + d(8) <= rec_col_w,
                        "rec '{rec_label}' ({rec_txt_w}px) overflows pill ({rec_col_w}px) @ {dpi} DPI (ru={ru})"
                    );

                    let lic_txt_w = measure_txt_w(dc, f.mono_xs, item.license);
                    let lic_w = (lic_txt_w + d(16)).max(d(42));
                    assert!(
                        lic_txt_w + d(8) <= lic_w,
                        "license '{}' ({lic_txt_w}px) overflows pill ({lic_w}px) @ {dpi} DPI",
                        item.license
                    );

                    // Verify non-overlapping horizontal Line 1 budget and zero App Name truncation
                    let size_left = arc_w - d(12) - size_w;
                    let rec_left = size_left - d(8) - rec_col_w;
                    let lic_left = rec_left - d(6) - lic_w;
                    let name_x = d(12) + d(16) + d(10);
                    let name_avail = lic_left - name_x - d(10);
                    let name_w = measure_txt_w(dc, f.sub, item.name);
                    assert!(
                        name_w <= name_avail,
                        "app name '{}' ({name_w}px) truncated inside {name_avail}px @ {dpi} DPI (ru={ru})",
                        item.name
                    );
                    assert!(lic_left + lic_w <= rec_left);
                    assert!(rec_left + rec_col_w <= size_left);

                    // Verify incumbent advice pill & row height for both clean & all-paid machines
                    let body_avail_w = arc_w - name_x - d(12);
                    for inc in [&clean, &all_paid] {
                        let row_h = app_row_height(item, ru, inc, dpi);
                        let advice = item.incumbent_advice(inc);
                        let advice_opt = format_incumbent_advice(advice, ru);
                        let mut next_y = d(56);
                        if let Some(ref adv_txt) = advice_opt {
                            let dot_sz = d(5).max(4);
                            let adv_w = measure_txt_w(dc, f.small, adv_txt);
                            let pill_w = d(8) + dot_sz + d(6) + adv_w + d(12);
                            assert!(
                                pill_w <= body_avail_w,
                                "incumbent pill '{adv_txt}' ({pill_w}px) overflows {body_avail_w}px on '{}' @ {dpi} DPI",
                                item.id
                            );
                            assert!(
                                next_y + d(22) < row_h,
                                "incumbent pill escapes row height ({row_h}px) on '{}' @ {dpi} DPI",
                                item.id
                            );
                            next_y += d(26);
                        }
                        if item.warn(ru).is_some() {
                            assert!(
                                next_y + d(22) < row_h,
                                "warning bar escapes row height ({row_h}px) on '{}' @ {dpi} DPI",
                                item.id
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn hover_hint_for_app_includes_recommendation_incumbent_advice_and_description() {
        let mut app = crate::build_test_render_app("screen2-office", 96, true, SetupLook::Classic).unwrap();
        let hint_ru_clean = hover_hint_for_action(&app, BtnAction::ToggleApp("onlyoffice"));
        assert!(hint_ru_clean.contains("4/5 Советуем"));
        assert!(hint_ru_clean.contains("Нет Microsoft Office · рекомендуем"));
        assert!(hint_ru_clean.contains(suite_catalog::find_app_by_id("onlyoffice").unwrap().desc(true)));

        app.paid_incumbents.has_ms_office = true;
        let hint_ru_paid = hover_hint_for_action(&app, BtnAction::ToggleApp("onlyoffice"));
        assert!(hint_ru_paid.contains("4/5 Советуем"));
        assert!(hint_ru_paid.contains("Есть Microsoft Office · по желанию"));

        app.ru = false;
        let hint_en_paid = hover_hint_for_action(&app, BtnAction::ToggleApp("onlyoffice"));
        assert!(hint_en_paid.contains("4/5 Recommended"));
        assert!(hint_en_paid.contains("Has Microsoft Office · optional"));
        assert!(hint_en_paid.contains(suite_catalog::find_app_by_id("onlyoffice").unwrap().desc(false)));

        app.paid_incumbents.has_ms_office = false;
        let hint_en_clean = hover_hint_for_action(&app, BtnAction::ToggleApp("onlyoffice"));
        assert!(hint_en_clean.contains("No Microsoft Office · recommended"));
    }
}
