//! Zero-allocation cached Win32 32bpp DIBSection + GDI rendering engine for `rustwin-hub` (0.0 MiB VRAM).
//!
//! - Top-down 32bpp `CreateDIBSection` offscreen buffer cached per `(width, height)`
//! - 8 `HFONT` handles cached per `(dpi, display_face, ui_face, mono_face)`
//! - Stock `DC_BRUSH` / `DC_PEN` + stack-buffer `draw_text` -> near-zero heap & GDI allocs/frame
//! - Software anti-aliased gradient sparklines, circular slider thumbs, alpha heat cells,
//!   clipped rounded table headers, and vector speaker icons — all at strict 0.0 MiB GPU VRAM!

use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::ptr::null_mut;

use crate::data::to_wide_nul;

const PS_SOLID: i32 = 0;
const DC_BRUSH: i32 = 18;
const DC_PEN: i32 = 19;
const TRANSPARENT: i32 = 1;
const SRCCOPY: u32 = 0x00CC_0020;
const CLEARTYPE_QUALITY: u32 = 5;
const DT_WORDBREAK: u32 = 0x0010;
const DT_CALCRECT: u32 = 0x0400;
const DT_NOPREFIX: u32 = 0x0800;
const DIB_RGB_COLORS: u32 = 0;
const BI_RGB: u32 = 0;

/// Exact DPI-scaled pixel helper matching Win32 `MulDiv(v, dpi, 96)` with rounding.
#[inline]
pub fn dip_px(dpi: u32, v: i32) -> i32 {
    if v >= 0 {
        ((v as i64 * dpi as i64 + 48) / 96) as i32
    } else {
        -((-v as i64 * dpi as i64 + 48) / 96) as i32
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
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
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Size {
    pub cx: i32,
    pub cy: i32,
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
    fn CreateSolidBrush(color: u32) -> isize;
    fn RoundRect(
        hdc: isize,
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
        rw: i32,
        rh: i32,
    ) -> i32;
    fn CreateRoundRectRgn(x1: i32, y1: i32, x2: i32, y2: i32, w: i32, h: i32) -> isize;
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
        weight: i32,
        italic: u32,
        under: u32,
        strike: u32,
        charset: u32,
        out_prec: u32,
        clip_prec: u32,
        quality: u32,
        pitch: u32,
        face: *const u16,
    ) -> isize;
}

#[derive(Default)]
pub struct CachedFonts {
    dpi: u32,
    pub brand: isize,
    pub title: isize,
    pub sub: isize,
    pub body: isize,
    pub small: isize,
    pub kpi: isize,
    pub mono: isize,
    pub mono_small: isize,
}

impl CachedFonts {
    pub fn ensure(&mut self, dpi: u32, display_face: &str, ui_face: &str, mono_face: &str) {
        if self.dpi == dpi && self.title != 0 {
            return;
        }
        self.release();
        let dip = |v: i32| dip_px(dpi, v).max(8);
        self.brand = make_font(display_face, dip(16), 600);
        self.title = make_font(ui_face, dip(17), 600);
        self.sub = make_font(ui_face, dip(14), 600);
        self.body = make_font(ui_face, dip(14), 400);
        self.small = make_font(ui_face, dip(13), 400);
        self.kpi = make_font(mono_face, dip(22), 700);
        self.mono = make_font(mono_face, dip(13), 500);
        self.mono_small = make_font(mono_face, dip(12), 500);
        self.dpi = dpi;
    }

    pub fn release(&mut self) {
        for f in [
            &mut self.brand,
            &mut self.title,
            &mut self.sub,
            &mut self.body,
            &mut self.small,
            &mut self.kpi,
            &mut self.mono,
            &mut self.mono_small,
        ] {
            if *f != 0 {
                unsafe {
                    let _ = DeleteObject(*f);
                }
                *f = 0;
            }
        }
        self.dpi = 0;
    }
}

impl Drop for CachedFonts {
    fn drop(&mut self) {
        self.release();
    }
}

pub struct GdiSurface {
    mem_dc: isize,
    bmp: isize,
    old_bmp: isize,
    bits: *mut u32,
    w: i32,
    h: i32,
    pub fonts: CachedFonts,
}

impl Default for GdiSurface {
    fn default() -> Self {
        Self {
            mem_dc: 0,
            bmp: 0,
            old_bmp: 0,
            bits: null_mut(),
            w: 0,
            h: 0,
            fonts: CachedFonts::default(),
        }
    }
}

/// Safe view over the top-down 32bpp BGRA pixel buffer of `GdiSurface`.
#[derive(Clone, Copy)]
pub struct PixelCanvas {
    bits: *mut u32,
    pub w: i32,
    pub h: i32,
    clip: Rect,
}

impl PixelCanvas {
    #[inline]
    pub fn is_valid(self) -> bool {
        !self.bits.is_null() && self.w > 0 && self.h > 0
    }

    /// Returns a view of this canvas clipped to the intersection with `rc`.
    #[inline]
    pub fn clipped(mut self, rc: Rect) -> Self {
        let left = self.clip.left.max(rc.left).max(0);
        let top = self.clip.top.max(rc.top).max(0);
        let right = self.clip.right.min(rc.right).min(self.w);
        let bottom = self.clip.bottom.min(rc.bottom).min(self.h);
        self.clip = Rect {
            left,
            top,
            right: right.max(left),
            bottom: bottom.max(top),
        };
        self
    }

    #[inline]
    fn blend_px(self, x: i32, y: i32, r: u32, g: u32, b: u32, alpha: u32) {
        if alpha == 0
            || !self.is_valid()
            || x < self.clip.left
            || y < self.clip.top
            || x >= self.clip.right
            || y >= self.clip.bottom
        {
            return;
        }
        let a = alpha.min(255);
        let inv = 255 - a;
        unsafe {
            let idx = (y as usize) * (self.w as usize) + (x as usize);
            let dst = *self.bits.add(idx);
            let dr = (dst >> 16) & 0xFF;
            let dg = (dst >> 8) & 0xFF;
            let db = dst & 0xFF;
            let or = (r * a + dr * inv + 127) / 255;
            let og = (g * a + dg * inv + 127) / 255;
            let ob = (b * a + db * inv + 127) / 255;
            *self.bits.add(idx) = 0xFF00_0000 | (or << 16) | (og << 8) | ob;
        }
    }

    /// Alpha-blends a translucent rectangle directly onto the 32bpp surface (for heatmaps & peaks).
    pub fn fill_alpha_rect(self, rc: Rect, colorref: u32, alpha: u8) {
        if !self.is_valid() || alpha == 0 {
            return;
        }
        unsafe {
            let _ = GdiFlush();
        }
        let x0 = rc.left.max(0);
        let y0 = rc.top.max(0);
        let x1 = rc.right.min(self.w);
        let y1 = rc.bottom.min(self.h);
        if x0 >= x1 || y0 >= y1 {
            return;
        }
        let r = colorref & 0xFF;
        let g = (colorref >> 8) & 0xFF;
        let b = (colorref >> 16) & 0xFF;
        let a = u32::from(alpha);
        for y in y0..y1 {
            for x in x0..x1 {
                self.blend_px(x, y, r, g, b, a);
            }
        }
    }

    /// Draws an anti-aliased solid circle with crisp 1px outer rim (for modern slider thumbs & dots).
    pub fn draw_circle_aa(self, cx: f32, cy: f32, radius: f32, fill_col: u32, rim_col: u32) {
        if !self.is_valid() || radius < 1.0 {
            return;
        }
        unsafe {
            let _ = GdiFlush();
        }
        let fr = fill_col & 0xFF;
        let fg = (fill_col >> 8) & 0xFF;
        let fb = (fill_col >> 16) & 0xFF;
        let rr = rim_col & 0xFF;
        let rg = (rim_col >> 8) & 0xFF;
        let rb = (rim_col >> 16) & 0xFF;

        let outer = radius + 1.2;
        let inner = (radius - 1.3).max(0.0);
        let x0 = ((cx - outer - 1.0).floor() as i32).max(0);
        let y0 = ((cy - outer - 1.0).floor() as i32).max(0);
        let x1 = ((cx + outer + 1.0).ceil() as i32).min(self.w - 1);
        let y1 = ((cy + outer + 1.0).ceil() as i32).min(self.h - 1);
        for y in y0..=y1 {
            let dy = (y as f32 + 0.5) - cy;
            for x in x0..=x1 {
                let dx = (x as f32 + 0.5) - cx;
                let dist = (dx * dx + dy * dy).sqrt();
                if dist <= inner {
                    self.blend_px(x, y, fr, fg, fb, 255);
                } else if dist <= radius + 0.6 {
                    // Blend smooth transition from fill -> rim -> edge AA
                    let edge_cov = ((radius + 0.6) - dist).clamp(0.0, 1.0);
                    let rim_t = ((dist - inner) / (radius - inner).max(0.5)).clamp(0.0, 1.0);
                    let cr = (fr as f32 * (1.0 - rim_t) + rr as f32 * rim_t).round() as u32;
                    let cg = (fg as f32 * (1.0 - rim_t) + rg as f32 * rim_t).round() as u32;
                    let cb = (fb as f32 * (1.0 - rim_t) + rb as f32 * rim_t).round() as u32;
                    self.blend_px(x, y, cr, cg, cb, (edge_cov * 255.0).round() as u32);
                }
            }
        }
    }

    /// Draws an anti-aliased hollow ring (used for geometric info circles & refresh glyphs).
    pub fn draw_ring_aa(self, cx: f32, cy: f32, radius: f32, stroke: f32, col: u32) {
        if !self.is_valid() || radius < 1.5 || stroke <= 0.0 {
            return;
        }
        unsafe {
            let _ = GdiFlush();
        }
        let r = col & 0xFF;
        let g = (col >> 8) & 0xFF;
        let b = (col >> 16) & 0xFF;
        let half = (stroke * 0.5).max(0.55);
        let outer = radius + half + 1.0;
        let x0 = ((cx - outer).floor() as i32).max(0);
        let y0 = ((cy - outer).floor() as i32).max(0);
        let x1 = ((cx + outer).ceil() as i32).min(self.w - 1);
        let y1 = ((cy + outer).ceil() as i32).min(self.h - 1);
        for y in y0..=y1 {
            let dy = (y as f32 + 0.5) - cy;
            for x in x0..=x1 {
                let dx = (x as f32 + 0.5) - cx;
                let dist = (dx * dx + dy * dy).sqrt();
                let d_ring = (dist - radius).abs();
                let cov = (half + 0.65 - d_ring).clamp(0.0, 1.0);
                if cov > 0.01 {
                    self.blend_px(x, y, r, g, b, (cov * 255.0).round() as u32);
                }
            }
        }
    }

    /// Draws an anti-aliased partial arc (angles in radians, standard math screen coords) for crisp icons.
    #[allow(clippy::too_many_arguments)]
    pub fn draw_arc_aa(
        self,
        cx: f32,
        cy: f32,
        radius: f32,
        stroke: f32,
        start_rad: f32,
        sweep_rad: f32,
        col: u32,
    ) {
        if !self.is_valid() || radius < 1.5 || stroke <= 0.0 || sweep_rad <= 0.0 {
            return;
        }
        unsafe {
            let _ = GdiFlush();
        }
        let r = col & 0xFF;
        let g = (col >> 8) & 0xFF;
        let b = (col >> 16) & 0xFF;
        let half = (stroke * 0.5).max(0.55);
        let outer = radius + half + 1.0;
        let x0 = ((cx - outer).floor() as i32).max(0);
        let y0 = ((cy - outer).floor() as i32).max(0);
        let x1 = ((cx + outer).ceil() as i32).min(self.w - 1);
        let y1 = ((cy + outer).ceil() as i32).min(self.h - 1);
        let two_pi = std::f32::consts::TAU;
        for y in y0..=y1 {
            let dy = (y as f32 + 0.5) - cy;
            for x in x0..=x1 {
                let dx = (x as f32 + 0.5) - cx;
                let dist = (dx * dx + dy * dy).sqrt();
                let d_ring = (dist - radius).abs();
                let cov = (half + 0.65 - d_ring).clamp(0.0, 1.0);
                if cov > 0.01 {
                    let mut ang = dy.atan2(dx) - start_rad;
                    while ang < 0.0 {
                        ang += two_pi;
                    }
                    while ang >= two_pi {
                        ang -= two_pi;
                    }
                    if ang <= sweep_rad {
                        self.blend_px(x, y, r, g, b, (cov * 255.0).round() as u32);
                    }
                }
            }
        }
    }

    /// Draws a restrained soft 4-layer elevation shadow beneath a floating popover/tooltip (0.0 MiB VRAM).
    pub fn draw_soft_shadow(self, rc: Rect, offset_y: i32, spread: i32, max_alpha: u8) {
        if !self.is_valid() || max_alpha == 0 {
            return;
        }
        let layers = spread.clamp(2, 6);
        for i in 0..layers {
            let grow = layers - i;
            let s_rc = Rect {
                left: rc.left - grow / 2,
                top: rc.top + offset_y - grow / 3,
                right: rc.right + grow / 2,
                bottom: rc.bottom + offset_y + grow,
            };
            let a = ((max_alpha as i32) * (i + 1) / (layers * 2)).clamp(4, max_alpha as i32) as u8;
            self.fill_alpha_rect(s_rc, 0x0000_0000, a);
        }
    }

    /// Draws an anti-aliased sparkline with subtle 25/50/75% gridlines, translucent vertical gradient
    /// area fill, smooth thick AA curve, and glowing live end-dot — 0.0 MiB GPU VRAM!
    #[allow(clippy::too_many_arguments)]
    pub fn draw_sparkline_aa(
        self,
        hdc: isize,
        rc: Rect,
        samples: &[f32],
        line_col: u32,
        track_col: u32,
        grid_col: u32,
        stroke_px: f32,
    ) {
        if rc.width() < 18 || rc.height() < 12 {
            return;
        }
        draw_round_box(hdc, rc, track_col, track_col, 6);
        if !self.is_valid() {
            return;
        }
        unsafe {
            let _ = GdiFlush();
        }
        let pad = 3;
        let x0 = rc.left + pad;
        let y0 = rc.top + pad;
        let x1 = rc.right - pad;
        let y1 = rc.bottom - pad;
        let w = (x1 - x0).max(1);
        let h = (y1 - y0).max(1);

        // 1. Subtle 25% / 50% / 75% horizontal reference hairlines
        let gr = grid_col & 0xFF;
        let gg = (grid_col >> 8) & 0xFF;
        let gb = (grid_col >> 16) & 0xFF;
        for frac in [0.25f32, 0.50, 0.75] {
            let gy = y0 + ((1.0 - frac) * h as f32).round() as i32;
            for gx in (x0..x1).step_by(2) {
                self.blend_px(gx, gy, gr, gg, gb, 72);
            }
        }

        if samples.len() < 2 {
            return;
        }

        let lr = line_col & 0xFF;
        let lg = (line_col >> 8) & 0xFF;
        let lb = (line_col >> 16) & 0xFF;
        let n = samples.len();

        // Sample Y coordinate per pixel column for crisp gradient fill under the curve
        let mut pts_x: [f32; 64] = [0.0; 64];
        let mut pts_y: [f32; 64] = [0.0; 64];
        let count = n.min(64);
        let skip = n.saturating_sub(count);
        for (i, &val) in samples[skip..].iter().enumerate() {
            let fx = x0 as f32 + (i as f32 / (count - 1).max(1) as f32) * (w as f32 - 1.0);
            let frac = (val / 100.0).clamp(0.0, 1.0);
            let fy = y1 as f32 - frac * (h as f32 - 2.0) - 1.0;
            pts_x[i] = fx;
            pts_y[i] = fy;
        }

        // 2. Vertical translucent gradient area fill beneath the curve (alpha 78 -> 4)
        for col_x in x0..x1 {
            let t = ((col_x - x0) as f32 / (w - 1).max(1) as f32) * (count - 1) as f32;
            let idx = (t.floor() as usize).min(count - 2);
            let frac = (t - idx as f32).clamp(0.0, 1.0);
            let curve_y = pts_y[idx] * (1.0 - frac) + pts_y[idx + 1] * frac;
            let start_y = (curve_y.ceil() as i32).max(y0);
            let span = (y1 - start_y).max(1) as f32;
            for py in start_y..y1 {
                let fade = 1.0 - ((py - start_y) as f32 / span);
                let a = (fade * fade * 76.0).round() as u32;
                self.blend_px(col_x, py, lr, lg, lb, a);
            }
        }

        // 3. Anti-aliased line segments (distance-to-segment coverage)
        let half_w = (stroke_px * 0.5).max(0.75);
        for seg in 0..(count - 1) {
            let (ax, ay) = (pts_x[seg], pts_y[seg]);
            let (bx, by) = (pts_x[seg + 1], pts_y[seg + 1]);
            let dx = bx - ax;
            let dy = by - ay;
            let len_sq = (dx * dx + dy * dy).max(1e-6);
            let min_x = (ax.min(bx) - half_w - 1.5).floor() as i32;
            let max_x = (ax.max(bx) + half_w + 1.5).ceil() as i32;
            let min_y = (ay.min(by) - half_w - 1.5).floor() as i32;
            let max_y = (ay.max(by) + half_w + 1.5).ceil() as i32;
            for py in min_y.max(y0)..=max_y.min(y1) {
                for px in min_x.max(x0)..=max_x.min(x1) {
                    let fx = px as f32 + 0.5;
                    let fy = py as f32 + 0.5;
                    let proj = (((fx - ax) * dx + (fy - ay) * dy) / len_sq).clamp(0.0, 1.0);
                    let cx = ax + proj * dx;
                    let cy = ay + proj * dy;
                    let dist = ((fx - cx) * (fx - cx) + (fy - cy) * (fy - cy)).sqrt();
                    let cov = (half_w + 0.65 - dist).clamp(0.0, 1.0);
                    if cov > 0.01 {
                        self.blend_px(px, py, lr, lg, lb, (cov * 255.0).round() as u32);
                    }
                }
            }
        }

        // 4. Glowing live end-dot on final sample
        let lx = pts_x[count - 1];
        let ly = pts_y[count - 1];
        self.draw_circle_aa(lx, ly, (stroke_px * 1.45).clamp(2.2, 4.2), line_col, line_col);
    }
}

impl GdiSurface {
    /// Ensures the offscreen 32bpp top-down DIBSection matches `(w, h)` and returns `(HDC, PixelCanvas)`.
    #[allow(clippy::too_many_arguments)]
    pub fn begin_frame(
        &mut self,
        screen_hdc: isize,
        w: i32,
        h: i32,
        dpi: u32,
        display_face: &str,
        ui_face: &str,
        mono_face: &str,
    ) -> (isize, PixelCanvas) {
        self.fonts.ensure(dpi, display_face, ui_face, mono_face);
        if self.mem_dc == 0 || self.w != w || self.h != h {
            self.release_buffer();
            unsafe {
                let dc = CreateCompatibleDC(screen_hdc);
                let mut bi: BitmapInfo = zeroed();
                bi.bmi_header.bi_size = size_of::<BitmapInfoHeader>() as u32;
                bi.bmi_header.bi_width = w.max(1);
                bi.bmi_header.bi_height = -h.max(1); // top-down DIB
                bi.bmi_header.bi_planes = 1;
                bi.bmi_header.bi_bit_count = 32;
                bi.bmi_header.bi_compression = BI_RGB;
                let mut bits: *mut c_void = null_mut();
                let bmp = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, &mut bits, 0, 0);
                let old = SelectObject(dc, bmp);
                SetBkMode(dc, TRANSPARENT);
                let _ = SelectObject(dc, GetStockObject(DC_BRUSH));
                let _ = SelectObject(dc, GetStockObject(DC_PEN));
                self.mem_dc = dc;
                self.bmp = bmp;
                self.old_bmp = old;
                self.bits = bits.cast::<u32>();
                self.w = w.max(1);
                self.h = h.max(1);
            }
        }
        (
            self.mem_dc,
            PixelCanvas {
                bits: self.bits,
                w: self.w,
                h: self.h,
                clip: Rect::new(0, 0, self.w, self.h),
            },
        )
    }

    pub fn present(&self, screen_hdc: isize) {
        if self.mem_dc != 0 {
            unsafe {
                let _ = BitBlt(screen_hdc, 0, 0, self.w, self.h, self.mem_dc, 0, 0, SRCCOPY);
            }
        }
    }

    /// Encodes the current offscreen 32bpp top-down BGRA DIB directly into a valid 24-bit RGB PNG
    /// using zero external crates (`IHDR` + stored-block zlib `IDAT` + Adler-32 + `IEND` + CRC-32).
    pub fn encode_png(&self) -> Result<Vec<u8>, String> {
        if self.bits.is_null() || self.w <= 0 || self.h <= 0 {
            return Err("GdiSurface has no active DIB buffer".into());
        }
        unsafe {
            let _ = GdiFlush();
        }
        let w = self.w as usize;
        let h = self.h as usize;
        let px_count = w
            .checked_mul(h)
            .ok_or_else(|| "Surface pixel count overflow".to_string())?;
        let mut rgb = Vec::with_capacity(px_count.saturating_mul(3));
        // SAFETY: `self.bits` points to `w * h` contiguous `u32` BGRA pixels owned by `self.bmp`.
        let slice = unsafe { std::slice::from_raw_parts(self.bits, px_count) };
        for &px in slice {
            // Top-down 32bpp BI_RGB DIB stores `0xAARRGGBB` in little-endian u32 (bytes `[B, G, R, A]`).
            // GDI drawing leaves A=0, so emit opaque 24-bit RGB (color type 2).
            rgb.push(((px >> 16) & 0xFF) as u8);
            rgb.push(((px >> 8) & 0xFF) as u8);
            rgb.push((px & 0xFF) as u8);
        }
        Ok(encode_rgb_png(self.w as u32, self.h as u32, &rgb))
    }

    fn release_buffer(&mut self) {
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
            self.mem_dc = 0;
            self.bmp = 0;
            self.old_bmp = 0;
            self.bits = null_mut();
            self.w = 0;
            self.h = 0;
        }
    }
}

impl Drop for GdiSurface {
    fn drop(&mut self) {
        self.release_buffer();
        self.fonts.release();
    }
}

fn make_font(face: &str, px: i32, weight: i32) -> isize {
    let w = to_wide_nul(face);
    unsafe {
        CreateFontW(
            -px,
            0,
            0,
            0,
            weight,
            0,
            0,
            0,
            1, // DEFAULT_CHARSET
            0,
            0,
            CLEARTYPE_QUALITY,
            0,
            w.as_ptr(),
        )
    }
}

/// Zero-allocation solid rectangle fill using stock `DC_BRUSH`.
pub fn fill_solid(hdc: isize, rc: Rect, color: u32) {
    if rc.width() <= 0 || rc.height() <= 0 {
        return;
    }
    unsafe {
        let br = GetStockObject(DC_BRUSH);
        let _ = SetDCBrushColor(hdc, color);
        let _ = FillRect(hdc, &rc, br);
    }
}

/// Zero-allocation rounded box using stock `DC_BRUSH` + `DC_PEN`.
/// Passes `2 * radius` to Win32 `RoundRect` (which expects full corner ellipse diameter, not radius).
pub fn draw_round_box(hdc: isize, rc: Rect, fill: u32, border: u32, radius: i32) {
    if rc.width() <= 0 || rc.height() <= 0 {
        return;
    }
    let diam = (radius.max(0).saturating_mul(2))
        .min(rc.width())
        .min(rc.height());
    unsafe {
        let _ = SelectObject(hdc, GetStockObject(DC_BRUSH));
        let _ = SelectObject(hdc, GetStockObject(DC_PEN));
        let _ = SetDCBrushColor(hdc, fill);
        let _ = SetDCPenColor(hdc, border);
        let _ = RoundRect(hdc, rc.left, rc.top, rc.right, rc.bottom, diam, diam);
    }
}

/// Draws a rounded box with an explicit border width in physical pixels (e.g. 2 DIP selected cards).
pub fn draw_round_box_stroke(
    hdc: isize,
    rc: Rect,
    fill: u32,
    border: u32,
    radius: i32,
    stroke_px: i32,
) {
    if rc.width() <= 0 || rc.height() <= 0 {
        return;
    }
    if stroke_px <= 1 {
        draw_round_box(hdc, rc, fill, border, radius);
        return;
    }
    let diam = (radius.max(0).saturating_mul(2))
        .min(rc.width())
        .min(rc.height());
    unsafe {
        let _ = SelectObject(hdc, GetStockObject(DC_BRUSH));
        let _ = SetDCBrushColor(hdc, fill);
        let pen = CreatePen(PS_SOLID, stroke_px, border);
        let old_p = SelectObject(hdc, pen);
        let _ = RoundRect(hdc, rc.left, rc.top, rc.right, rc.bottom, diam, diam);
        let _ = SelectObject(hdc, old_p);
        let _ = DeleteObject(pen);
        let _ = SelectObject(hdc, GetStockObject(DC_PEN));
    }
}

/// Draws a crisp `40×22 DIP` pill toggle switch (`radius = 11 DIP`, `16 DIP` AA circular thumb, `inset = 3 DIP`).
/// Uses v2.2.0 palette tokens: amber `#F6AD35` (dark) / `#925000` (light) when ON, slate when OFF.
pub fn draw_toggle_switch(
    hdc: isize,
    canvas: PixelCanvas,
    rc: Rect,
    on: bool,
    enabled: bool,
    p: &crate::theme::Palette,
    dpi: u32,
) {
    let sw_w = dip_px(dpi, 40).min(rc.width()).max(24);
    let sw_h = dip_px(dpi, 22).min(rc.height()).max(14);
    let x = rc.left + (rc.width() - sw_w) / 2;
    let y = rc.top + (rc.height() - sw_h) / 2;
    let pill = Rect::new(x, y, sw_w, sw_h);
    let rad = (sw_h / 2).max(4);

    let (track_bg, track_bd) = if !enabled {
        (p.track, p.border)
    } else if on {
        (p.toggle_on_track, p.toggle_on_track)
    } else {
        (p.toggle_off_track, p.toggle_off_track)
    };
    draw_round_box(hdc, pill, track_bg, track_bd, rad);

    let inset = dip_px(dpi, 3).max(2);
    let thumb_d = (sw_h - inset * 2).max(8);
    let thumb_r = thumb_d as f32 * 0.5;
    let cy = pill.top as f32 + sw_h as f32 * 0.5;
    let cx = if on {
        pill.right as f32 - inset as f32 - thumb_r
    } else {
        pill.left as f32 + inset as f32 + thumb_r
    };
    let thumb_col = if !enabled {
        p.muted
    } else if on {
        p.accent_ink
    } else {
        crate::theme::rgb(248, 250, 252)
    };
    if canvas.is_valid() {
        canvas.draw_circle_aa(cx, cy, thumb_r, thumb_col, thumb_col);
    } else {
        let tx = (cx - thumb_r).round() as i32;
        let ty = (cy - thumb_r).round() as i32;
        draw_round_box(hdc, Rect::new(tx, ty, thumb_d, thumb_d), thumb_col, thumb_col, thumb_d / 2);
    }
}

/// Geometrically draws a crisp `14 DIP` outlined info circle + `i` (ZERO font-dependent Unicode boxes on Win10!).
pub fn draw_info_icon(
    hdc: isize,
    canvas: PixelCanvas,
    cx: i32,
    cy: i32,
    r_px: i32,
    hovered: bool,
    p: &crate::theme::Palette,
) {
    let r = r_px.max(5) as f32;
    let fg = if hovered { p.accent } else { p.muted };
    let fcx = cx as f32;
    let fcy = cy as f32;
    if canvas.is_valid() {
        if hovered {
            let halo = Rect::new(cx - r_px - 3, cy - r_px - 3, (r_px + 3) * 2, (r_px + 3) * 2);
            canvas.fill_alpha_rect(halo, p.accent, 28);
        }
        let stroke = (r * 0.19).clamp(1.15, 2.2);
        canvas.draw_ring_aa(fcx, fcy, r, stroke, fg);
        // Dot of 'i'
        let dot_r = (r * 0.16).clamp(1.0, 2.2);
        canvas.draw_circle_aa(fcx, fcy - r * 0.40, dot_r, fg, fg);
        // Vertical stem of 'i'
        let stem_w = ((r * 0.24).round() as i32).max(1);
        let stem_top = (fcy - r * 0.10).round() as i32;
        let stem_bot = (fcy + r * 0.52).round() as i32;
        fill_solid(
            hdc,
            Rect::new(cx - stem_w / 2, stem_top, stem_w, (stem_bot - stem_top).max(2)),
            fg,
        );
    } else {
        let d = r_px.max(5) * 2;
        draw_round_box(hdc, Rect::new(cx - r_px, cy - r_px, d, d), p.surface, fg, r_px);
    }
}

/// Geometrically draws a crisp circular refresh glyph (open arc + arrowhead) — ZERO font glyph dependency on Win10.
pub fn draw_refresh_icon(
    hdc: isize,
    canvas: PixelCanvas,
    cx: i32,
    cy: i32,
    r_px: i32,
    color: u32,
) {
    let r = r_px.max(4) as f32;
    let stroke = (r * 0.28).clamp(1.25, 2.4);
    if canvas.is_valid() {
        // 292° clockwise open arc ending cleanly at ~2 o'clock (angle = 5.55 rad = -42°)
        canvas.draw_arc_aa(cx as f32, cy as f32, r, stroke, 0.45, 5.55, color);
        let tip_x = (cx as f32 + r * 0.74).round() as i32;
        let tip_y = (cy as f32 - r * 0.67).round() as i32;
        let wing = (r * 0.58).round().max(3.0) as i32;
        unsafe {
            let pen = CreatePen(PS_SOLID, stroke.round().max(1.0) as i32, color);
            let old = SelectObject(hdc, pen);
            let _ = MoveToEx(hdc, tip_x - wing, tip_y + (wing / 4).max(1), null_mut());
            let _ = LineTo(hdc, tip_x + 1, tip_y + (wing / 4).max(1));
            let _ = LineTo(hdc, tip_x + 1, tip_y - wing + (wing / 4).max(1));
            let _ = SelectObject(hdc, old);
            let _ = DeleteObject(pen);
            let _ = SelectObject(hdc, GetStockObject(DC_PEN));
        }
    }
}

/// Draws a rounded-top table header clipped strictly inside `tbl_rc`'s corner radius (zero square corner bleed).
pub fn draw_clipped_table_header(hdc: isize, tbl_rc: Rect, th_h: i32, radius: i32, fill: u32, border: u32) {
    if tbl_rc.width() <= 4 || th_h <= 2 {
        return;
    }
    let diam = (radius.max(0).saturating_mul(2))
        .min(tbl_rc.width())
        .min(tbl_rc.height());
    unsafe {
        let rgn = CreateRoundRectRgn(
            tbl_rc.left + 1,
            tbl_rc.top + 1,
            tbl_rc.right,
            tbl_rc.bottom,
            diam,
            diam,
        );
        if rgn != 0 {
            let _ = SelectClipRgn(hdc, rgn);
            fill_solid(
                hdc,
                Rect::new(tbl_rc.left + 1, tbl_rc.top + 1, tbl_rc.width() - 2, th_h),
                fill,
            );
            let _ = SelectClipRgn(hdc, 0);
            let _ = DeleteObject(rgn);
        } else {
            fill_solid(
                hdc,
                Rect::new(tbl_rc.left + 1, tbl_rc.top + 1, tbl_rc.width() - 2, th_h),
                fill,
            );
        }
        fill_solid(
            hdc,
            Rect::new(tbl_rc.left + 1, tbl_rc.top + th_h, tbl_rc.width() - 2, 1),
            border,
        );
    }
}

/// Draws a crisp GDI vector speaker icon (muted slash or active sound waves).
pub fn draw_speaker_glyph(hdc: isize, cx: i32, cy: i32, s: i32, color: u32, muted: bool) {
    unsafe {
        let pen = CreatePen(PS_SOLID, (s / 6).max(2), color);
        let br = CreateSolidBrush(color);
        let old_p = SelectObject(hdc, pen);
        let old_b = SelectObject(hdc, br);
        let _ = RoundRect(hdc, cx - s / 2, cy - s / 5, cx - s / 8, cy + s / 5, 2, 2);
        let _ = MoveToEx(hdc, cx - s / 8, cy - s / 5, null_mut());
        let _ = LineTo(hdc, cx + s / 5, cy - s / 2);
        let _ = LineTo(hdc, cx + s / 5, cy + s / 2);
        let _ = LineTo(hdc, cx - s / 8, cy + s / 5);
        if muted {
            let _ = MoveToEx(hdc, cx + s / 3, cy - s / 4, null_mut());
            let _ = LineTo(hdc, cx + s * 3 / 4, cy + s / 4);
            let _ = MoveToEx(hdc, cx + s * 3 / 4, cy - s / 4, null_mut());
            let _ = LineTo(hdc, cx + s / 3, cy + s / 4);
        } else {
            let _ = MoveToEx(hdc, cx + s * 2 / 5, cy - s / 4, null_mut());
            let _ = LineTo(hdc, cx + s * 2 / 5, cy + s / 4);
            let _ = MoveToEx(hdc, cx + s * 2 / 3, cy - s * 2 / 5, null_mut());
            let _ = LineTo(hdc, cx + s * 2 / 3, cy + s * 2 / 5);
        }
        let _ = SelectObject(hdc, old_b);
        let _ = SelectObject(hdc, old_p);
        let _ = DeleteObject(br);
        let _ = DeleteObject(pen);
        let _ = SelectObject(hdc, GetStockObject(DC_BRUSH));
        let _ = SelectObject(hdc, GetStockObject(DC_PEN));
    }
}

/// Draws a subtle 1px top specular highlight inside rounded cards.
pub fn draw_top_specular(hdc: isize, rc: Rect, color: u32, inset: i32) {
    let w = rc.width() - inset * 2;
    if w > 8 {
        fill_solid(hdc, Rect::new(rc.left + inset, rc.top + 1, w, 1), color);
    }
}

/// Measures single-line text width in pixels (zero-alloc stack fast path).
pub fn measure_text_width(hdc: isize, font: isize, text: &str) -> i32 {
    if text.is_empty() || hdc == 0 {
        return 0;
    }
    let mut stack = [0u16; 128];
    let mut n = 0usize;
    let mut overflow = false;
    for u in text.encode_utf16() {
        if n < stack.len() {
            stack[n] = u;
            n += 1;
        } else {
            overflow = true;
            break;
        }
    }
    let mut sz = Size::default();
    unsafe {
        let old = SelectObject(hdc, font);
        if !overflow {
            let _ = GetTextExtentPoint32W(hdc, stack.as_ptr(), n as i32, &mut sz);
        } else {
            let v: Vec<u16> = text.encode_utf16().collect();
            let _ = GetTextExtentPoint32W(hdc, v.as_ptr(), v.len() as i32, &mut sz);
        }
        let _ = SelectObject(hdc, old);
    }
    sz.cx.max(0)
}

/// Measures multi-line word-wrapped text `(width, height)` inside `max_w` using `DrawTextW(DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX)`.
pub fn measure_wrapped_text(hdc: isize, font: isize, text: &str, max_w: i32) -> (i32, i32) {
    if text.is_empty() || hdc == 0 || max_w <= 0 {
        return (0, 0);
    }
    let w: Vec<u16> = text.encode_utf16().chain(Some(0)).collect();
    let mut rc = Rect::new(0, 0, max_w.max(16), 0);
    unsafe {
        let old = SelectObject(hdc, font);
        let _ = DrawTextW(
            hdc,
            w.as_ptr(),
            (w.len() - 1) as i32,
            &mut rc,
            DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX,
        );
        let _ = SelectObject(hdc, old);
    }
    (rc.width(), rc.height())
}

/// Draws multi-line word-wrapped text cleanly inside `rc` (`DT_WORDBREAK | DT_NOPREFIX`).
pub fn draw_text_wrapped(hdc: isize, font: isize, color: u32, text: &str, rc: Rect) {
    draw_text(hdc, font, color, text, rc, DT_WORDBREAK);
}

/// Draws text safely with zero-allocation stack `[u16; 256]` fast path for short UI labels.
pub fn draw_text(hdc: isize, font: isize, color: u32, text: &str, mut rc: Rect, flags: u32) {
    if text.is_empty() || rc.width() <= 0 || rc.height() <= 0 {
        return;
    }
    let mut stack = [0u16; 256];
    let mut n = 0usize;
    let mut overflow = false;
    for u in text.encode_utf16() {
        if n + 1 < stack.len() {
            stack[n] = u;
            n += 1;
        } else {
            overflow = true;
            break;
        }
    }
    unsafe {
        let old = SelectObject(hdc, font);
        let _ = SetTextColor(hdc, color);
        if !overflow {
            stack[n] = 0;
            let _ = DrawTextW(hdc, stack.as_ptr(), n as i32, &mut rc, flags | DT_NOPREFIX);
        } else {
            let w: Vec<u16> = text.encode_utf16().chain(Some(0)).collect();
            let _ = DrawTextW(hdc, w.as_ptr(), (w.len() - 1) as i32, &mut rc, flags | DT_NOPREFIX);
        }
        let _ = SelectObject(hdc, old);
    }
}

/// Draws a slim modern vertical scrollbar when `total_items > visible_items`.
pub fn draw_scrollbar(
    hdc: isize,
    track: Rect,
    scroll_pos: usize,
    visible_items: usize,
    total_items: usize,
    track_col: u32,
    thumb_col: u32,
) {
    if total_items <= visible_items || track.height() < 24 {
        return;
    }
    draw_round_box(hdc, track, track_col, track_col, track.width());
    let ratio = (visible_items as f64 / total_items as f64).clamp(0.08, 1.0);
    let thumb_h = ((track.height() as f64 * ratio).round() as i32).max(20).min(track.height());
    let max_scroll = total_items.saturating_sub(vis_clamp(visible_items)).max(1);
    let frac = (scroll_pos.min(max_scroll) as f64) / max_scroll as f64;
    let thumb_y = track.top + ((track.height() - thumb_h) as f64 * frac).round() as i32;
    let thumb = Rect::new(track.left, thumb_y, track.width(), thumb_h);
    draw_round_box(hdc, thumb, thumb_col, thumb_col, track.width());
}

#[inline]
fn vis_clamp(v: usize) -> usize {
    v.max(1)
}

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

    // Stored-block zlib stream (RFC 1950 + RFC 1951): header `78 01`, max 65535-byte blocks, Adler-32 trailer.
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
            zlib.push(u8::from(is_last)); // BFINAL | BTYPE=00 (stored)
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
    ihdr[10] = 0; // deflate
    ihdr[11] = 0; // adaptive filter
    ihdr[12] = 0; // no interlace
    push_png_chunk(&mut png, *b"IHDR", &ihdr);
    push_png_chunk(&mut png, *b"IDAT", &zlib);
    push_png_chunk(&mut png, *b"IEND", &[]);
    png
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn draw_text_handles_empty_string_without_deref() {
        draw_text(0, 0, 0, "", Rect::default(), 0);
    }

    #[test]
    fn rect_geometry_guards_negative_sizes() {
        let r = Rect::new(10, 20, -5, 30);
        assert_eq!(r.width(), 0);
        assert_eq!(r.height(), 30);
    }

    #[test]
    fn bitmap_info_header_is_40_bytes() {
        assert_eq!(size_of::<BitmapInfoHeader>(), 40);
    }

    #[test]
    fn pure_rust_png_encoder_emits_valid_signature_chunks_and_checksums() {
        assert_eq!(crc32_ieee(b"IEND"), 0xAE42_6082);
        assert_eq!(adler32(b"Wikipedia"), 0x11E6_0398);

        let rgb = [255u8, 0, 0, 0, 255, 0, 0, 0, 255, 240, 240, 240];
        let png = encode_rgb_png(2, 2, &rgb);
        assert_eq!(&png[0..8], &[137, 80, 78, 71, 13, 10, 26, 10]);
        assert_eq!(&png[12..16], b"IHDR");
        assert_eq!(u32::from_be_bytes([png[16], png[17], png[18], png[19]]), 2);
        assert_eq!(u32::from_be_bytes([png[20], png[21], png[22], png[23]]), 2);
        assert_eq!(&png[png.len() - 12..png.len()], &[0, 0, 0, 0, b'I', b'E', b'N', b'D', 0xAE, 0x42, 0x60, 0x82]);
    }
}
