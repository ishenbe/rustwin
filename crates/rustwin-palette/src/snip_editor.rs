//! Native Zero-VRAM (<10 ms) Pure Win32 GDI/DIB Snip & Annotate Editor (`rustwin-palette --snip`).
//!
//! Combines Lightshot speed with ShareX/Flameshot annotation power at strict 0.0 MiB GPU VRAM
//! and 0 external Rust crates:
//! - Instant frozen virtual-desktop capture (Per-Monitor DPI v2 multi-monitor aware)
//! - Dark dim outside selection + crisp 1:1 bright cutout + live `W × H px` badge
//! - 8 resize handles + drag-to-move selection rect after initial drag
//! - Floating toolbar (auto-flipped above/inside when near screen edges)
//! - 7 annotation tools: Arrow (`A`), Rectangle (`R`), Freehand Pen (`P`), Highlighter (`H`,
//!   alpha-blended directly in BGRA8), Blur/Pixelate Redact (`B`, irreversible 12×12 block
//!   averaging in BGRA8), Unicode RU+EN inline Text (`T`, ClearType + readable pill),
//!   and auto-incrementing Step Badge (`N`)
//! - 7 crisp color swatches, `S`/`M`/`L` thickness, `Undo` (`Ctrl+Z`), `Redo` (`Ctrl+Y`)
//! - 1-click Actions: Copy `CF_DIB` (`Ctrl+C`/`Enter`), Save atomic PNG (`Ctrl+S`),
//!   Pin (`Ctrl+P`), WinRT OCR (`O`), Color Picker (`C`), Cancel (`Esc`).

use std::cell::RefCell;
use std::ffi::{OsStr, OsString, c_void};
use std::fs::{self, File};
use std::io::Write;
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::MetadataExt;
use std::path::{Component, Path, PathBuf, Prefix};
use std::ptr::{null, null_mut};

use rustwin_vram::clipboard_io::{
    read_clipboard_text, write_clipboard_bitmap_bgra, write_clipboard_text,
};
use rustwin_vram::ipc::push_osd_via_ipc;
use rustwin_vram::winrt_ocr::ocr_bgra_pixels;

const WS_POPUP: u32 = 0x8000_0000;
const WS_EX_TOPMOST: u32 = 0x0000_0008;
const WS_EX_TOOLWINDOW: u32 = 0x0000_0080;
const CS_HREDRAW: u32 = 0x0002;
const CS_VREDRAW: u32 = 0x0001;
const CS_DBLCLKS: u32 = 0x0008;
const SW_SHOW: i32 = 5;
const SW_SHOWNORMAL: i32 = 1;
const MONITOR_DEFAULTTONEAREST: u32 = 2;
const GWL_EXSTYLE: i32 = -20;
const WS_EX_TRANSPARENT: u32 = 0x0000_0020;
const DWMWA_EXTENDED_FRAME_BOUNDS: u32 = 9;
const DWMWA_CLOAKED: u32 = 14;
const IDC_ARROW: usize = 32512;
const IDC_CROSS: usize = 32515;
const IDC_SIZEALL: usize = 32646;
const IDC_SIZENWSE: usize = 32642;
const IDC_SIZENESW: usize = 32643;
const IDC_SIZEWE: usize = 32644;
const IDC_SIZENS: usize = 32645;
const IDC_HAND: usize = 32649;
const GWLP_USERDATA: i32 = -21;

const SM_XVIRTUALSCREEN: i32 = 76;
const SM_YVIRTUALSCREEN: i32 = 77;
const SM_CXVIRTUALSCREEN: i32 = 78;
const SM_CYVIRTUALSCREEN: i32 = 79;

const WM_DESTROY: u32 = 0x0002;
const WM_PAINT: u32 = 0x000F;
const WM_CLOSE: u32 = 0x0010;
const WM_ERASEBKGND: u32 = 0x0014;
const WM_SETTINGCHANGE: u32 = 0x001A;
const WM_SETCURSOR: u32 = 0x0020;
const WM_KEYDOWN: u32 = 0x0100;
const WM_CHAR: u32 = 0x0102;
const WM_MOUSEMOVE: u32 = 0x0200;
const WM_LBUTTONDOWN: u32 = 0x0201;
const WM_LBUTTONUP: u32 = 0x0202;
const WM_LBUTTONDBLCLK: u32 = 0x0203;
const WM_RBUTTONDOWN: u32 = 0x0204;
const WM_CAPTURECHANGED: u32 = 0x0215;
const WM_DWMCOLORIZATIONCOLORCHANGED: u32 = 0x0320;

const VK_BACK: usize = 0x08;
const VK_RETURN: usize = 0x0D;
const VK_SHIFT: i32 = 0x10;
const VK_CONTROL: i32 = 0x11;
const VK_ESCAPE: usize = 0x1B;
const VK_END: usize = 0x23;
const VK_HOME: usize = 0x24;
const VK_LEFT: usize = 0x25;
const VK_RIGHT: usize = 0x27;
const VK_DELETE: usize = 0x2E;
const VK_A: usize = 0x41;
const VK_B: usize = 0x42;
const VK_C: usize = 0x43;
const VK_D: usize = 0x44;
const VK_E: usize = 0x45;
const VK_F: usize = 0x46;
const VK_H: usize = 0x48;
const VK_L: usize = 0x4C;
const VK_N: usize = 0x4E;
const VK_O: usize = 0x4F;
const VK_P: usize = 0x50;
const VK_R: usize = 0x52;
const VK_S: usize = 0x53;
const VK_T: usize = 0x54;
const VK_V: usize = 0x56;
const VK_Y: usize = 0x59;
const VK_Z: usize = 0x5A;

const BI_RGB: u32 = 0;
const DIB_RGB_COLORS: u32 = 0;
const SRCCOPY: u32 = 0x00CC_0020;
const COLORONCOLOR: i32 = 3;
const PS_SOLID: i32 = 0;
const PS_DASH: i32 = 1;
const PS_DOT: i32 = 2;
const TRANSPARENT: i32 = 1;
const DT_LEFT: u32 = 0x0000;
const DT_CENTER: u32 = 0x0001;
const DT_VCENTER: u32 = 0x0004;
const DT_SINGLELINE: u32 = 0x0020;
const DT_NOPREFIX: u32 = 0x0000_0800;
const CLEARTYPE_QUALITY: u32 = 5;
const FW_SEMIBOLD: i32 = 600;
const FW_BOLD: i32 = 700;
const NULL_BRUSH: i32 = 5;
const NULL_PEN: i32 = 8;

const WINDOW_CLASS: &str = "RustWinSnipEditorClass";
const LOUPE_GRID: i32 = 9;
const LOUPE_CELL_LOGICAL: i32 = 14;
const PIXELATE_BLOCK: usize = 12;
const MAX_EXPORT_BYTES: usize = 128 * 1024 * 1024;
const MAX_DESKTOP_SURFACE_BYTES: usize = 512 * 1024 * 1024;
const MAX_DELAY_SECS: u32 = 15;
const INVALID_HANDLE_VALUE: isize = -1;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;

const fn rgb(r: u8, g: u8, b: u8) -> u32 {
    (r as u32) | ((g as u32) << 8) | ((b as u32) << 16)
}

const COL_BG_BAR: u32 = rgb(18, 22, 30);
const COL_BAR_BORDER: u32 = rgb(64, 77, 98);
const COL_SHADOW: u32 = rgb(8, 10, 16);
const COL_BTN_BG: u32 = rgb(28, 34, 46);
const COL_BTN_HOV: u32 = rgb(44, 54, 74);
const COL_BTN_ACT: u32 = rgb(245, 166, 35);
const COL_TEXT: u32 = rgb(244, 247, 250);
const COL_INK: u32 = rgb(14, 18, 26);
const COL_MUTED: u32 = rgb(142, 154, 174);
const COL_SEL_BORDER: u32 = rgb(56, 189, 248);
const COL_GREEN: u32 = rgb(52, 211, 153);
const COL_GREEN_HOV: u32 = rgb(74, 226, 169);
const COL_CYAN_BG: u32 = rgb(20, 62, 78);
const COL_CYAN_HOV: u32 = rgb(28, 86, 108);
const COL_CORAL: u32 = rgb(248, 113, 113);
const COL_CANCEL_BG: u32 = rgb(56, 26, 32);
const COL_CANCEL_HOV: u32 = rgb(82, 34, 42);
const COL_LOUPE_GRID: u32 = rgb(40, 48, 62);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SnipChromePalette {
    is_light: bool,
    bg_bar: u32,
    bar_border: u32,
    shadow: u32,
    btn_bg: u32,
    btn_hov: u32,
    btn_act: u32,
    btn_act_ink: u32,
    text: u32,
    muted: u32,
    sel_border: u32,
    green: u32,
    green_hov: u32,
    green_ink: u32,
    cyan_bg: u32,
    cyan_hov: u32,
    cyan_border: u32,
    cyan_text: u32,
    coral: u32,
    cancel_bg: u32,
    cancel_hov: u32,
    loupe_grid: u32,
    swatch_ring: u32,
    swatch_idle_border: u32,
}

impl SnipChromePalette {
    const fn default_dark() -> Self {
        Self {
            is_light: false,
            bg_bar: COL_BG_BAR,
            bar_border: COL_BAR_BORDER,
            shadow: COL_SHADOW,
            btn_bg: COL_BTN_BG,
            btn_hov: COL_BTN_HOV,
            btn_act: COL_BTN_ACT,
            btn_act_ink: COL_INK,
            text: COL_TEXT,
            muted: COL_MUTED,
            sel_border: COL_SEL_BORDER,
            green: COL_GREEN,
            green_hov: COL_GREEN_HOV,
            green_ink: COL_INK,
            cyan_bg: COL_CYAN_BG,
            cyan_hov: COL_CYAN_HOV,
            cyan_border: COL_SEL_BORDER,
            cyan_text: COL_TEXT,
            coral: COL_CORAL,
            cancel_bg: COL_CANCEL_BG,
            cancel_hov: COL_CANCEL_HOV,
            loupe_grid: COL_LOUPE_GRID,
            swatch_ring: rgb(255, 255, 255),
            swatch_idle_border: rgb(104, 118, 140),
        }
    }
}

fn is_system_theme(theme_name: &str) -> bool {
    matches!(
        theme_name.trim().to_ascii_lowercase().as_str(),
        "system" | "native" | "windows" | "slate"
    )
}

fn snip_palette_for_theme(theme_name: &str) -> SnipChromePalette {
    if !is_system_theme(theme_name) {
        return SnipChromePalette::default_dark();
    }
    use rustwin_vram::win_visual::*;
    let vis = cached_win_visual();
    let accent = vis.app_accent();
    let accent_ink = vis.app_accent_ink();
    if vis.apps_light {
        SnipChromePalette {
            is_light: true,
            bg_bar: WIN_LIGHT_BG,
            bar_border: WIN_LIGHT_BORDER,
            shadow: rgb(140, 140, 140),
            btn_bg: WIN_LIGHT_SURFACE,
            btn_hov: WIN_LIGHT_HOVER,
            btn_act: accent,
            btn_act_ink: accent_ink,
            text: WIN_LIGHT_TEXT,
            muted: WIN_LIGHT_MUTED,
            sel_border: accent,
            green: rgb(15, 123, 15),
            green_hov: rgb(12, 102, 12),
            green_ink: rgb(255, 255, 255),
            cyan_bg: vis.selected_light,
            cyan_hov: blend_rgb(WIN_LIGHT_SURFACE, accent, 58),
            cyan_border: accent,
            cyan_text: WIN_LIGHT_TEXT,
            coral: rgb(196, 43, 28),
            cancel_bg: rgb(253, 231, 233),
            cancel_hov: rgb(249, 206, 210),
            loupe_grid: WIN_LIGHT_BORDER,
            swatch_ring: WIN_LIGHT_TEXT,
            swatch_idle_border: WIN_LIGHT_MUTED,
        }
    } else {
        SnipChromePalette {
            is_light: false,
            bg_bar: WIN_DARK_BG,
            bar_border: WIN_DARK_BORDER,
            shadow: rgb(12, 12, 12),
            btn_bg: WIN_DARK_SURFACE,
            btn_hov: WIN_DARK_HOVER,
            btn_act: accent,
            btn_act_ink: accent_ink,
            text: WIN_DARK_TEXT,
            muted: WIN_DARK_MUTED,
            sel_border: accent,
            green: rgb(108, 203, 95),
            green_hov: rgb(128, 218, 116),
            green_ink: rgb(16, 19, 24),
            cyan_bg: vis.selected_dark,
            cyan_hov: blend_rgb(WIN_DARK_SURFACE, accent, 78),
            cyan_border: accent,
            cyan_text: WIN_DARK_TEXT,
            coral: rgb(255, 153, 164),
            cancel_bg: rgb(68, 39, 38),
            cancel_hov: rgb(92, 48, 46),
            loupe_grid: WIN_DARK_BORDER,
            swatch_ring: rgb(255, 255, 255),
            swatch_idle_border: WIN_DARK_MUTED,
        }
    }
}

fn load_snip_chrome_palette() -> (SnipChromePalette, bool) {
    let raw = fs::read_to_string(rustwin_vram::paths::data_dir().join("display-comfort.toml"))
        .unwrap_or_default();
    let theme_name = raw
        .lines()
        .find_map(|l| {
            let t = l.split('#').next().unwrap_or("").trim();
            let (k, v) = t.split_once('=')?;
            (k.trim() == "ui_theme").then(|| v.trim().trim_matches('"').to_ascii_lowercase())
        })
        .unwrap_or_else(|| "solar-forge".into());
    (snip_palette_for_theme(&theme_name), is_system_theme(&theme_name))
}

/// 7 crisp annotation color swatches (`(R, G, B)`).
pub const COLOR_SWATCHES: [(u8, u8, u8); 7] = [
    (239, 68, 68),   // Red
    (245, 158, 11),  // Amber
    (34, 197, 94),   // Green
    (6, 182, 212),   // Cyan
    (59, 130, 246),  // Blue
    (248, 250, 252), // White
    (15, 23, 42),    // Dark
];

pub const STROKE_SIZES: [(u8, &str); 3] = [(2, "S"), (4, "M"), (7, "L")];
pub const TEXT_FONT_SIZES_PX: [i32; 3] = [16, 24, 36];
pub const MAX_INLINE_TEXT_CHARS: usize = 512;

/// Maps `S / M / L` selector index (`0 / 1 / 2`) to logical text font size (`16px / 24px / 36px`).
pub fn text_font_px_for_size_idx(stroke_idx: usize) -> u8 {
    match stroke_idx {
        0 => 16,
        1 => 24,
        _ => 36,
    }
}

/// Maps a stored `Annotation::Text::size` (either explicit `16/24/36` px or legacy stroke `2/4/7`)
/// to font slot index `0 / 1 / 2` (`16px / 24px / 36px`).
pub fn text_size_idx_from_stored(size: u8) -> usize {
    match size {
        0..=2 | 10..=19 => 0,
        3..=5 | 20..=29 => 1,
        _ => 2,
    }
}

/// Cycles delayed recapture seconds cleanly: `3s -> 5s -> 10s -> 3s`.
pub fn next_delay_secs(current: u32) -> u32 {
    match current {
        3 => 5,
        5 => 10,
        _ => 3,
    }
}

/// UTF-8 char-boundary-safe inline text editor supporting caret movement, forward delete,
/// multiline (`Shift+Enter`), clipboard paste (`Ctrl+V`), UTF-16 surrogate pairs (emoji),
/// and up to `MAX_INLINE_TEXT_CHARS` (512) Unicode scalar values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InlineTextEdit {
    pub pos: Point,
    pub text: String,
    pub caret: usize,
    pub pending_high_surrogate: Option<u16>,
}

impl InlineTextEdit {
    pub fn new(pos: Point) -> Self {
        Self {
            pos,
            text: String::new(),
            caret: 0,
            pending_high_surrogate: None,
        }
    }

    #[cfg(test)]
    pub fn from_text(pos: Point, initial: &str) -> Self {
        let mut ed = Self::new(pos);
        ed.insert_str(initial);
        ed
    }

    fn clamp_caret(&mut self) {
        let mut c = self.caret.min(self.text.len());
        while c > 0 && !self.text.is_char_boundary(c) {
            c -= 1;
        }
        self.caret = c;
    }

    /// Feeds a Win32 `WM_CHAR` UTF-16 code unit, decoding surrogate pairs cleanly so emoji work.
    pub fn push_utf16_unit(&mut self, unit: u16) -> bool {
        if (0xD800..=0xDBFF).contains(&unit) {
            self.pending_high_surrogate = Some(unit);
            return false;
        }
        if (0xDC00..=0xDFFF).contains(&unit) {
            if let Some(hi) = self.pending_high_surrogate.take() {
                let cp = 0x10000 + (((u32::from(hi) - 0xD800) << 10) | (u32::from(unit) - 0xDC00));
                if let Some(ch) = char::from_u32(cp) {
                    return self.insert_char(ch);
                }
            }
            return false;
        }
        self.pending_high_surrogate = None;
        if let Some(ch) = char::from_u32(u32::from(unit)) {
            if ch.is_control() {
                return false;
            }
            return self.insert_char(ch);
        }
        false
    }

    pub fn insert_char(&mut self, ch: char) -> bool {
        if ch.is_control() && ch != '\n' {
            return false;
        }
        if self.text.chars().count() >= MAX_INLINE_TEXT_CHARS {
            return false;
        }
        self.clamp_caret();
        self.text.insert(self.caret, ch);
        self.caret += ch.len_utf8();
        true
    }

    pub fn insert_str(&mut self, raw: &str) -> bool {
        self.pending_high_surrogate = None;
        let remaining = MAX_INLINE_TEXT_CHARS.saturating_sub(self.text.chars().count());
        if remaining == 0 {
            return false;
        }
        let normalized = raw.replace("\r\n", "\n").replace('\r', "\n");
        let clean: String = normalized
            .chars()
            .filter(|&c| !c.is_control() || c == '\n')
            .take(remaining)
            .collect();
        if clean.is_empty() {
            return false;
        }
        self.clamp_caret();
        self.text.insert_str(self.caret, &clean);
        self.caret += clean.len();
        true
    }

    pub fn backspace(&mut self) -> bool {
        self.pending_high_surrogate = None;
        self.clamp_caret();
        if self.caret == 0 {
            return false;
        }
        let prev = self.text[..self.caret]
            .char_indices()
            .next_back()
            .map_or(0, |(idx, _)| idx);
        self.text.drain(prev..self.caret);
        self.caret = prev;
        true
    }

    pub fn delete_forward(&mut self) -> bool {
        self.pending_high_surrogate = None;
        self.clamp_caret();
        if self.caret >= self.text.len() {
            return false;
        }
        let next_len = self.text[self.caret..]
            .chars()
            .next()
            .map_or(0, char::len_utf8);
        if next_len == 0 {
            return false;
        }
        self.text.drain(self.caret..self.caret + next_len);
        true
    }

    pub fn move_left(&mut self) -> bool {
        self.pending_high_surrogate = None;
        self.clamp_caret();
        if self.caret == 0 {
            return false;
        }
        self.caret = self.text[..self.caret]
            .char_indices()
            .next_back()
            .map_or(0, |(idx, _)| idx);
        true
    }

    pub fn move_right(&mut self) -> bool {
        self.pending_high_surrogate = None;
        self.clamp_caret();
        if self.caret >= self.text.len() {
            return false;
        }
        let step = self.text[self.caret..]
            .chars()
            .next()
            .map_or(0, char::len_utf8);
        self.caret = (self.caret + step).min(self.text.len());
        true
    }

    pub fn move_home(&mut self, whole_text: bool) -> bool {
        self.pending_high_surrogate = None;
        self.clamp_caret();
        let target = if whole_text {
            0
        } else {
            self.text[..self.caret]
                .rfind('\n')
                .map_or(0, |nl| nl + 1)
        };
        if self.caret == target {
            false
        } else {
            self.caret = target;
            true
        }
    }

    pub fn move_end(&mut self, whole_text: bool) -> bool {
        self.pending_high_surrogate = None;
        self.clamp_caret();
        let target = if whole_text {
            self.text.len()
        } else {
            self.text[self.caret..]
                .find('\n')
                .map_or(self.text.len(), |rel| self.caret + rel)
        };
        if self.caret == target {
            false
        } else {
            self.caret = target;
            true
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Point {
    pub x: i32,
    pub y: i32,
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
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Size {
    cx: i32,
    cy: i32,
}

#[repr(C)]
struct MonitorInfo {
    cb_size: u32,
    rc_monitor: Rect,
    rc_work: Rect,
    dw_flags: u32,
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

#[repr(C)]
#[derive(Default)]
struct SystemTimeWin {
    w_year: u16,
    w_month: u16,
    w_day_of_week: u16,
    w_day: u16,
    w_hour: u16,
    w_minute: u16,
    w_second: u16,
    w_milliseconds: u16,
}

#[repr(C)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

// FOLDERID_Pictures = {33E28130-4E1E-4676-835A-98395C3BC3BB}
const FOLDERID_PICTURES: Guid = Guid {
    data1: 0x33E2_8130,
    data2: 0x4E1E,
    data3: 0x4676,
    data4: [0x83, 0x5A, 0x98, 0x39, 0x5C, 0x3B, 0xC3, 0xBB],
};

#[repr(C)]
struct FileTime {
    dw_low_date_time: u32,
    dw_high_date_time: u32,
}

#[repr(C)]
struct Win32FindDataW {
    dw_file_attributes: u32,
    ft_creation_time: FileTime,
    ft_last_access_time: FileTime,
    ft_last_write_time: FileTime,
    n_file_size_high: u32,
    n_file_size_low: u32,
    dw_reserved0: u32,
    dw_reserved1: u32,
    c_file_name: [u16; 260],
    c_alternate_file_name: [u16; 14],
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetModuleHandleW(lpModuleName: *const u16) -> isize;
    fn GetLocalTime(lpSystemTime: *mut SystemTimeWin);
    fn FindFirstFileW(lpFileName: *const u16, lpFindFileData: *mut Win32FindDataW) -> isize;
    fn FindClose(hFindFile: isize) -> i32;
}

#[link(name = "shell32")]
unsafe extern "system" {
    fn SHGetKnownFolderPath(
        rfid: *const Guid,
        dwFlags: u32,
        hToken: isize,
        ppszPath: *mut *mut u16,
    ) -> i32;
    fn ShellExecuteW(
        hwnd: isize,
        lpOperation: *const u16,
        lpFile: *const u16,
        lpParameters: *const u16,
        lpDirectory: *const u16,
        nShowCmd: i32,
    ) -> isize;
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
    fn CoTaskMemFree(pv: *mut c_void);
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
    fn SetForegroundWindow(hWnd: isize) -> i32;
    fn SetFocus(hWnd: isize) -> isize;
    fn SetCapture(hWnd: isize) -> isize;
    fn ReleaseCapture() -> i32;
    fn GetKeyState(nVirtKey: i32) -> i16;
    fn DrawTextW(hdc: isize, lpchText: *const u16, cchText: i32, lprc: *mut Rect, format: u32) -> i32;
    fn GetCursorPos(lpPoint: *mut Point) -> i32;
    fn MonitorFromPoint(pt: Point, dwFlags: u32) -> isize;
    fn GetMonitorInfoW(hMonitor: isize, lpmi: *mut MonitorInfo) -> i32;
    fn EnumWindows(
        lpEnumFunc: unsafe extern "system" fn(isize, isize) -> i32,
        lParam: isize,
    ) -> i32;
    fn IsWindowVisible(hWnd: isize) -> i32;
    fn IsIconic(hWnd: isize) -> i32;
    fn GetWindowRect(hWnd: isize, lpRect: *mut Rect) -> i32;
    fn GetWindowLongW(hWnd: isize, nIndex: i32) -> i32;
    fn GetShellWindow() -> isize;
    fn GetClassNameW(hWnd: isize, lpClassName: *mut u16, nMaxCount: i32) -> i32;
    fn GetDC(hWnd: isize) -> isize;
    fn ReleaseDC(hWnd: isize, hDC: isize) -> i32;
}

#[link(name = "gdi32")]
unsafe extern "system" {
    fn CreateCompatibleDC(hdc: isize) -> isize;
    fn DeleteDC(hdc: isize) -> i32;
    fn CreateDIBSection(
        hdc: isize,
        pbmi: *const BitmapInfo,
        usage: u32,
        ppvBits: *mut *mut c_void,
        hSection: isize,
        offset: u32,
    ) -> isize;
    fn SelectObject(hdc: isize, h: isize) -> isize;
    fn DeleteObject(ho: isize) -> i32;
    fn SaveDC(hdc: isize) -> i32;
    fn RestoreDC(hdc: isize, nSavedDC: i32) -> i32;
    fn IntersectClipRect(hdc: isize, left: i32, top: i32, right: i32, bottom: i32) -> i32;
    fn GdiFlush() -> i32;
    fn BitBlt(
        hdc: isize, x: i32, y: i32, cx: i32, cy: i32,
        hdcSrc: isize, x1: i32, y1: i32, rop: u32,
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
    fn Ellipse(hdc: isize, left: i32, top: i32, right: i32, bottom: i32) -> i32;
    fn Polygon(hdc: isize, apt: *const Point, cpt: i32) -> i32;
    fn Polyline(hdc: isize, apt: *const Point, cpt: i32) -> i32;
    fn MoveToEx(hdc: isize, x: i32, y: i32, lppt: *mut Point) -> i32;
    fn LineTo(hdc: isize, x: i32, y: i32) -> i32;
    fn SetBkMode(hdc: isize, mode: i32) -> i32;
    fn SetTextColor(hdc: isize, color: u32) -> u32;
    fn GetTextExtentPoint32W(hdc: isize, lpString: *const u16, c: i32, psizl: *mut Size) -> i32;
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

fn scale_px_fit(logical: i32, dpi: u32, fit_scale: f32) -> i32 {
    ((logical as f32 * (dpi.max(96) as f32 / 96.0) * fit_scale).round() as i32).max(1)
}

// ============================================================================
// PURE-RUST 0-CRATE PNG ENCODER (PNG MAGIC + IHDR + ZLIB STORED IDAT + IEND)
// ============================================================================

const CRC32_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc = CRC32_TABLE[((crc ^ u32::from(b)) & 0xFF) as usize] ^ (crc >> 8);
    }
    !crc
}

pub fn adler32(data: &[u8]) -> u32 {
    const MOD: u32 = 65521;
    // Standard zlib NMAX=5552: maximum chunk before s2 can overflow u32.
    let mut s1 = 1u32;
    let mut s2 = 0u32;
    for chunk in data.chunks(5552) {
        for &b in chunk {
            s1 += u32::from(b);
            s2 += s1;
        }
        s1 %= MOD;
        s2 %= MOD;
    }
    (s2 << 16) | s1
}

fn push_png_chunk(out: &mut Vec<u8>, tag: &[u8; 4], payload: &[u8]) {
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    let crc_start = out.len();
    out.extend_from_slice(tag);
    out.extend_from_slice(payload);
    let crc = crc32_ieee(&out[crc_start..]);
    out.extend_from_slice(&crc.to_be_bytes());
}

/// Encodes a top-down BGRA8 image into a valid RGBA8 PNG file (RFC 1950/1951 stored DEFLATE,
/// IEEE CRC-32 per chunk, Adler-32 zlib trailer). Zero external crates!
pub fn encode_bgra_png(width: u32, height: u32, bgra: &[u8]) -> Option<Vec<u8>> {
    let expected = (width as usize).checked_mul(height as usize)?.checked_mul(4)?;
    if expected == 0 || expected > MAX_EXPORT_BYTES || bgra.len() < expected {
        return None;
    }
    let row_bytes = (width as usize) * 4;
    let out_stride = 1 + row_bytes;
    let raw_len = out_stride.checked_mul(height as usize)?;
    let mut raw = vec![0u8; raw_len];
    for y in 0..height as usize {
        let src_row = &bgra[y * row_bytes..(y + 1) * row_bytes];
        let dst_row = &mut raw[y * out_stride..(y + 1) * out_stride];
        dst_row[0] = 0u8; // Filter type 0 (None)
        for (dst, src) in dst_row[1..].as_chunks_mut::<4>().0.iter_mut().zip(src_row.as_chunks::<4>().0) {
            *dst = [src[2], src[1], src[0], 255u8];
        }
    }

    // Zlib stream (CMF=0x78, FLG=0x01) + DEFLATE stored blocks (<=65535 B each) + Adler-32
    let block_count = raw.len().div_ceil(65535).max(1);
    let mut zlib = Vec::with_capacity(raw.len() + block_count * 5 + 6);
    zlib.push(0x78);
    zlib.push(0x01);
    let mut off = 0usize;
    while off < raw.len() {
        let take = (raw.len() - off).min(65535);
        let is_final = off + take >= raw.len();
        zlib.push(u8::from(is_final));
        let len16 = take as u16;
        zlib.extend_from_slice(&len16.to_le_bytes());
        zlib.extend_from_slice(&(!len16).to_le_bytes());
        zlib.extend_from_slice(&raw[off..off + take]);
        off += take;
    }
    zlib.extend_from_slice(&adler32(&raw).to_be_bytes());

    let mut png = Vec::with_capacity(zlib.len() + 64);
    png.extend_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]);
    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&height.to_be_bytes());
    ihdr[8] = 8; // 8-bit depth
    ihdr[9] = 6; // RGBA color type
    push_png_chunk(&mut png, b"IHDR", &ihdr);
    push_png_chunk(&mut png, b"IDAT", &zlib);
    push_png_chunk(&mut png, b"IEND", &[]);
    Some(png)
}

fn pictures_root_dir() -> PathBuf {
    let mut ptr: *mut u16 = null_mut();
    // SAFETY: Standard Win32 SHGetKnownFolderPath; freed via CoTaskMemFree.
    let hr = unsafe { SHGetKnownFolderPath(&FOLDERID_PICTURES, 0, 0, &mut ptr) };
    if hr >= 0 && !ptr.is_null() {
        let mut len = 0usize;
        unsafe {
            while *ptr.add(len) != 0 && len < 32_768 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(ptr, len);
            let p = PathBuf::from(OsString::from_wide(slice));
            CoTaskMemFree(ptr.cast());
            p
        }
    } else {
        rustwin_vram::paths::user_profile_dir().join("Pictures")
    }
}

fn pictures_snips_dir() -> PathBuf {
    pictures_root_dir().join("RustWin Snips")
}

/// Returns `true` ONLY for Microsoft Cloud Files placeholder reparse tags
/// (OneDrive Known Folder Move: `0x9000_0000..=0x9000_0FFF` and `IO_REPARSE_TAG_CLOUD_1..F`
/// `0x9000_x01A`). Explicitly rejects `IO_REPARSE_TAG_SYMLINK` (`0xA000_000C`),
/// `IO_REPARSE_TAG_MOUNT_POINT` (`0xA000_0003`), and all other unknown non-cloud reparse tags.
pub fn is_allowed_reparse_tag(tag: u32) -> bool {
    if tag == IO_REPARSE_TAG_SYMLINK || tag == IO_REPARSE_TAG_MOUNT_POINT {
        return false;
    }
    (tag & 0xFFFF_F000) == 0x9000_0000 || (tag & 0xFFFF_0FFF) == 0x9000_001A
}

fn query_reparse_tag(path: &Path) -> Option<u32> {
    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    while wide.len() > 2 && matches!(wide.last().copied(), Some(0x5C | 0x2F)) {
        wide.pop();
    }
    wide.push(0);
    // SAFETY: `Win32FindDataW` is a plain POD Win32 struct (`size_of == 592`).
    let mut data: Win32FindDataW = unsafe { zeroed() };
    let h = unsafe { FindFirstFileW(wide.as_ptr(), &mut data) };
    if h == INVALID_HANDLE_VALUE {
        return None;
    }
    unsafe {
        let _ = FindClose(h);
    }
    if (data.dw_file_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        Some(data.dw_reserved0)
    } else {
        Some(0)
    }
}

fn is_safe_screenshots_dir_chain(dir: &Path, allow_cloud_placeholders: bool) -> bool {
    if !dir.is_absolute() {
        return false;
    }
    let Some(Component::Prefix(pref)) = dir.components().next() else {
        return false;
    };
    if matches!(
        pref.kind(),
        Prefix::UNC(_, _) | Prefix::VerbatimUNC(_, _) | Prefix::DeviceNS(_)
    ) {
        return false;
    }
    let mut cur = Some(dir);
    while let Some(node) = cur {
        if node.parent().is_none() {
            break;
        }
        match fs::symlink_metadata(node) {
            Ok(m) => {
                if m.file_type().is_symlink()
                    || (m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                {
                    if !allow_cloud_placeholders {
                        return false;
                    }
                    let Some(tag) = query_reparse_tag(node) else {
                        return false;
                    };
                    if !is_allowed_reparse_tag(tag) {
                        return false;
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return false,
        }
        cur = node.parent();
    }
    true
}

fn local_fallback_snips_dir() -> PathBuf {
    rustwin_vram::paths::user_profile_dir()
        .join("Pictures")
        .join("RustWin Snips")
}

fn resolve_safe_snips_root_dir() -> Result<PathBuf, String> {
    let primary = pictures_snips_dir();
    if is_safe_screenshots_dir_chain(&primary, true) {
        return Ok(primary);
    }
    let fallback = local_fallback_snips_dir();
    if fallback != primary && is_safe_screenshots_dir_chain(&fallback, false) {
        return Ok(fallback);
    }
    Err("disallowed reparse point in snips path".into())
}

fn snips_month_and_filename_from_time(st: &SystemTimeWin) -> (String, String) {
    let month_dir = format!("{:04}-{:02}", st.w_year, st.w_month);
    let fname = format!(
        "Snip_{:04}-{:02}-{:02}_{:02}-{:02}-{:02}.png",
        st.w_year, st.w_month, st.w_day, st.w_hour, st.w_minute, st.w_second
    );
    (month_dir, fname)
}

fn resolve_safe_snips_target_dir_and_filename() -> Result<(PathBuf, String), String> {
    let root = resolve_safe_snips_root_dir()?;
    let mut st = SystemTimeWin::default();
    unsafe {
        GetLocalTime(&mut st);
    }
    let (month_sub, fname) = snips_month_and_filename_from_time(&st);
    let dir = root.join(month_sub);
    if !is_safe_screenshots_dir_chain(&dir, true) {
        return Err("disallowed reparse point in snips month path".into());
    }
    Ok((dir, fname))
}

fn open_snips_folder_safe() -> Result<PathBuf, String> {
    let root = resolve_safe_snips_root_dir()?;
    fs::create_dir_all(&root).map_err(|e| format!("create snips dir: {e}"))?;
    let op = to_wide_nul("open");
    let path_w = to_wide_nul(&root.to_string_lossy());
    unsafe {
        let rc = ShellExecuteW(0, op.as_ptr(), path_w.as_ptr(), null(), null(), SW_SHOWNORMAL);
        if rc <= 32 {
            return Err(format!("ShellExecuteW failed ({rc})"));
        }
    }
    Ok(root)
}

fn unique_screenshot_filename(dir: &Path, filename: &str) -> Result<String, String> {
    if !dir.join(filename).exists() {
        return Ok(filename.to_string());
    }
    let (stem, ext) = match filename.rsplit_once('.') {
        Some((s, e)) => (s, format!(".{e}")),
        None => (filename, String::new()),
    };
    for n in 1..=99u32 {
        let cand = format!("{stem}_{n}{ext}");
        if !dir.join(&cand).exists() {
            return Ok(cand);
        }
    }
    Err("screenshot filename collision limit reached".into())
}

fn save_png_atomic(dir: &Path, filename: &str, bytes: &[u8]) -> Result<PathBuf, String> {
    if !is_safe_screenshots_dir_chain(dir, true) {
        return Err("reparse point in screenshots path".into());
    }
    fs::create_dir_all(dir).map_err(|e| format!("create dir: {e}"))?;
    let unique_name = unique_screenshot_filename(dir, filename)?;
    let target = dir.join(&unique_name);
    let tmp = dir.join(format!(".{unique_name}.{}.tmp", std::process::id()));
    {
        let mut f = File::create(&tmp).map_err(|e| format!("create tmp: {e}"))?;
        f.write_all(bytes).map_err(|e| format!("write png: {e}"))?;
        f.sync_all().map_err(|e| format!("sync png: {e}"))?;
    }
    if let Err(e) = fs::rename(&tmp, &target) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("commit png: {e}"));
    }
    Ok(target)
}

// ============================================================================
// SMART WINDOW HOVER AUTO-SNAP, 9×9 LOUPE & SHIFT PRECISION SNAP GEOMETRY
// ============================================================================

struct SnapEnumCtx {
    vx: i32,
    vy: i32,
    vw: i32,
    vh: i32,
    shell_hwnd: isize,
    rects: Vec<Rect>,
}

unsafe extern "system" fn enum_snap_windows_cb(hwnd: isize, lparam: isize) -> i32 {
    unsafe {
        let ctx = &mut *(lparam as *mut SnapEnumCtx);
        if ctx.rects.len() >= 128 {
            return 0;
        }
        if hwnd == 0 || hwnd == ctx.shell_hwnd {
            return 1;
        }
        if IsWindowVisible(hwnd) == 0 || IsIconic(hwnd) != 0 {
            return 1;
        }
        let ex = GetWindowLongW(hwnd, GWL_EXSTYLE) as u32;
        if (ex & WS_EX_TRANSPARENT) != 0 {
            return 1;
        }
        let mut cloaked = 0u32;
        if DwmGetWindowAttribute(
            hwnd,
            DWMWA_CLOAKED,
            (&raw mut cloaked).cast(),
            size_of::<u32>() as u32,
        ) == 0
            && cloaked != 0
        {
            return 1;
        }
        let mut cls_buf = [0u16; 64];
        let cls_len = GetClassNameW(hwnd, cls_buf.as_mut_ptr(), cls_buf.len() as i32);
        if cls_len > 0 {
            let cls = String::from_utf16_lossy(&cls_buf[..cls_len as usize]);
            if matches!(
                cls.as_str(),
                "Progman"
                    | "WorkerW"
                    | "Windows.UI.Core.CoreWindow"
                    | "RustWinSnipEditorClass"
                    | "RustWinOcrSnipClass"
                    | "RustWinColorPickerClass"
            ) {
                return 1;
            }
        }
        let mut rc = Rect::default();
        let got_dwm = DwmGetWindowAttribute(
            hwnd,
            DWMWA_EXTENDED_FRAME_BOUNDS,
            (&raw mut rc).cast(),
            size_of::<Rect>() as u32,
        ) == 0;
        if !got_dwm && GetWindowRect(hwnd, &mut rc) == 0 {
            return 1;
        }
        let rel = clamp_selection_rect(
            Rect {
                left: rc.left - ctx.vx,
                top: rc.top - ctx.vy,
                right: rc.right - ctx.vx,
                bottom: rc.bottom - ctx.vy,
            },
            ctx.vw,
            ctx.vh,
        );
        if rel.width() >= 32 && rel.height() >= 32 {
            ctx.rects.push(rel);
        }
    }
    1
}

/// Enumerates visible non-cloaked top-level windows in exact Z-order, converted into virtual-screen
/// coordinates `(0..vw, 0..vh)` BEFORE creating the fullscreen capture overlay.
fn enumerate_snap_window_rects(vx: i32, vy: i32, vw: i32, vh: i32) -> Vec<Rect> {
    let mut ctx = SnapEnumCtx {
        vx,
        vy,
        vw,
        vh,
        shell_hwnd: unsafe { GetShellWindow() },
        rects: Vec::with_capacity(64),
    };
    unsafe {
        let _ = EnumWindows(enum_snap_windows_cb, (&raw mut ctx) as isize);
    }
    ctx.rects
}

/// Returns the topmost visible window rect (in Z-order) containing `(x, y)`.
pub fn find_hover_window(windows: &[Rect], x: i32, y: i32) -> Option<Rect> {
    windows.iter().copied().find(|r| r.contains(x, y))
}

/// Returns the monitor rect containing virtual-screen-relative point `pt`, converted into
/// virtual-screen coordinates `(0..vw, 0..vh)` for `Ctrl+A` full-monitor selection.
fn monitor_rect_for_point(vx: i32, vy: i32, vw: i32, vh: i32, pt: Point) -> Rect {
    let scr_pt = Point {
        x: vx + pt.x,
        y: vy + pt.y,
    };
    unsafe {
        let hmon = MonitorFromPoint(scr_pt, MONITOR_DEFAULTTONEAREST);
        if hmon != 0 {
            let mut mi: MonitorInfo = zeroed();
            mi.cb_size = size_of::<MonitorInfo>() as u32;
            if GetMonitorInfoW(hmon, &mut mi) != 0 {
                let rel = clamp_selection_rect(
                    Rect {
                        left: mi.rc_monitor.left - vx,
                        top: mi.rc_monitor.top - vy,
                        right: mi.rc_monitor.right - vx,
                        bottom: mi.rc_monitor.bottom - vy,
                    },
                    vw,
                    vh,
                );
                if rel.width() >= 8 && rel.height() >= 8 {
                    return rel;
                }
            }
        }
    }
    Rect::new(0, 0, vw, vh)
}

/// Samples `(R, G, B)` directly from a top-down BGRA8 RAM buffer (ZERO `GetPixel` calls!).
pub fn sample_pixel_rgb(bgra: &[u8], width: u32, height: u32, x: i32, y: i32) -> (u8, u8, u8) {
    if width == 0 || height == 0 || bgra.len() < 4 {
        return (0, 0, 0);
    }
    let cx = x.clamp(0, width as i32 - 1) as usize;
    let cy = y.clamp(0, height as i32 - 1) as usize;
    let idx = (cy * width as usize + cx) * 4;
    if idx + 3 >= bgra.len() {
        return (0, 0, 0);
    }
    (bgra[idx + 2], bgra[idx + 1], bgra[idx])
}

/// Extracts a `9×9` top-down BGRA8 pixel patch centered at `(cx, cy)` for the precision zoom loupe.
pub fn extract_loupe_9x9_bgra(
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
            let dst = (((dy + half) * LOUPE_GRID + (dx + half)) * 4) as usize;
            if sx >= 0 && sy >= 0 && sx < w && sy < h {
                let src = ((sy as usize) * (width as usize) + (sx as usize)) * 4;
                if src + 4 <= bgra.len() {
                    patch[dst..dst + 4].copy_from_slice(&bgra[src..src + 4]);
                    patch[dst + 3] = 255;
                }
            } else {
                patch[dst..dst + 4].copy_from_slice(&[20, 18, 16, 255]);
            }
        }
    }
    patch
}

/// Snaps endpoint `to` relative to `from` to exact 0° / 45° / 90° / 135° / 180° axes (`Shift` key).
pub fn snap_line_45_deg(from: Point, to: Point) -> Point {
    let dx = (to.x - from.x) as f64;
    let dy = (to.y - from.y) as f64;
    let len = (dx * dx + dy * dy).sqrt();
    if len < 1.0 {
        return to;
    }
    let octant = ((dy.atan2(dx) / std::f64::consts::FRAC_PI_4).round() as i32).rem_euclid(8);
    let diag = (len * std::f64::consts::FRAC_1_SQRT_2).round() as i32;
    let straight = len.round() as i32;
    let (sx, sy) = match octant {
        0 => (straight, 0),
        1 => (diag, diag),
        2 => (0, straight),
        3 => (-diag, diag),
        4 => (-straight, 0),
        5 => (-diag, -diag),
        6 => (0, -straight),
        _ => (diag, -diag),
    };
    Point {
        x: from.x.saturating_add(sx),
        y: from.y.saturating_add(sy),
    }
}

/// Snaps a dragged rectangle from `anchor` to `cur` into an exact Square / Circle bounding box (`Shift` key).
pub fn snap_rect_square(anchor: Point, cur: Point) -> Rect {
    let dx = cur.x - anchor.x;
    let dy = cur.y - anchor.y;
    let side = dx.abs().max(dy.abs());
    let ex = if dx >= 0 {
        anchor.x.saturating_add(side)
    } else {
        anchor.x.saturating_sub(side)
    };
    let ey = if dy >= 0 {
        anchor.y.saturating_add(side)
    } else {
        anchor.y.saturating_sub(side)
    };
    Rect {
        left: anchor.x.min(ex),
        top: anchor.y.min(ey),
        right: anchor.x.max(ex),
        bottom: anchor.y.max(ey),
    }
}

// ============================================================================
// ANNOTATION MODEL, UNDO/REDO STACK, PIXELATE REDACTION & HIGHLIGHTER BLENDING
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tool {
    Select,
    Arrow,
    Line,
    Rect,
    Ellipse,
    Pen,
    Highlighter,
    Blur,
    Text,
    StepBadge,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Annotation {
    Arrow {
        from: Point,
        to: Point,
        color: (u8, u8, u8),
        thickness: u8,
    },
    Line {
        from: Point,
        to: Point,
        color: (u8, u8, u8),
        thickness: u8,
    },
    Rect {
        rect: Rect,
        color: (u8, u8, u8),
        thickness: u8,
    },
    Ellipse {
        rect: Rect,
        color: (u8, u8, u8),
        thickness: u8,
    },
    Pen {
        points: Vec<Point>,
        color: (u8, u8, u8),
        thickness: u8,
    },
    Highlighter {
        points: Vec<Point>,
        color: (u8, u8, u8),
        width: u8,
    },
    Blur {
        rect: Rect,
    },
    Text {
        pos: Point,
        text: String,
        color: (u8, u8, u8),
        size: u8,
    },
    StepBadge {
        pos: Point,
        number: u32,
        color: (u8, u8, u8),
    },
}

#[derive(Debug, Clone, Default)]
pub struct AnnotationStack {
    pub items: Vec<Annotation>,
    pub redo: Vec<Annotation>,
}

impl AnnotationStack {
    pub fn push(&mut self, ann: Annotation) {
        self.items.push(ann);
        self.redo.clear();
    }

    pub fn undo(&mut self) -> bool {
        if let Some(last) = self.items.pop() {
            self.redo.push(last);
            true
        } else {
            false
        }
    }

    pub fn redo(&mut self) -> bool {
        if let Some(last) = self.redo.pop() {
            self.items.push(last);
            true
        } else {
            false
        }
    }

    /// Removes ONLY the annotation at `idx` (for non-linear select-and-delete without linear undo).
    pub fn remove_at(&mut self, idx: usize) -> Option<Annotation> {
        if idx < self.items.len() {
            self.redo.clear();
            Some(self.items.remove(idx))
        } else {
            None
        }
    }

    pub fn next_step_number(&self) -> u32 {
        self.items
            .iter()
            .filter_map(|a| match a {
                Annotation::StepBadge { number, .. } => Some(*number),
                _ => None,
            })
            .max()
            .unwrap_or(0)
            .saturating_add(1)
    }
}

/// Applies genuine irreversible `block_size × block_size` block pixelation directly on a
/// top-down BGRA8 buffer inside `region` (clamped to `0..width, 0..height`).
pub fn pixelate_bgra_region(
    bgra: &mut [u8],
    width: u32,
    height: u32,
    region: Rect,
    block_size: usize,
) {
    let blk = block_size.max(2);
    let w = width as usize;
    let h = height as usize;
    let Some(total_bytes) = w.checked_mul(h).and_then(|px| px.checked_mul(4)) else {
        return;
    };
    if w == 0 || h == 0 || bgra.len() < total_bytes {
        return;
    }
    let wi = i64::from(width);
    let hi = i64::from(height);
    let rl = i64::from(region.left);
    let rr = i64::from(region.right);
    let rt = i64::from(region.top);
    let rb = i64::from(region.bottom);
    let x0 = rl.min(rr).clamp(0, wi) as usize;
    let y0 = rt.min(rb).clamp(0, hi) as usize;
    let x1 = rl.max(rr).clamp(0, wi) as usize;
    let y1 = rt.max(rb).clamp(0, hi) as usize;
    if x0 >= x1 || y0 >= y1 {
        return;
    }
    let stride = w * 4;
    let mut by = y0;
    while by < y1 {
        let by_end = by.saturating_add(blk).min(y1);
        let mut bx = x0;
        while bx < x1 {
            let bx_end = bx.saturating_add(blk).min(x1);
            let mut sb = 0u64;
            let mut sg = 0u64;
            let mut sr = 0u64;
            let mut count = 0u64;
            for y in by..by_end {
                let row = y * stride;
                for x in bx..bx_end {
                    let i = row + x * 4;
                    sb += u64::from(bgra[i]);
                    sg += u64::from(bgra[i + 1]);
                    sr += u64::from(bgra[i + 2]);
                    count += 1;
                }
            }
            if let (Some(ab), Some(ag), Some(ar)) = (
                sb.checked_div(count),
                sg.checked_div(count),
                sr.checked_div(count),
            ) {
                let (ab, ag, ar) = (ab as u8, ag as u8, ar as u8);
                for y in by..by_end {
                    let row = y * stride;
                    for x in bx..bx_end {
                        let i = row + x * 4;
                        bgra[i] = ab;
                        bgra[i + 1] = ag;
                        bgra[i + 2] = ar;
                        bgra[i + 3] = 255;
                    }
                }
            }
            bx = bx_end;
        }
        by = by_end;
    }
}

fn intersect_rect(a: Rect, b: Rect) -> Option<Rect> {
    let left = a.left.min(a.right).max(b.left.min(b.right));
    let top = a.top.min(a.bottom).max(b.top.min(b.bottom));
    let right = a.left.max(a.right).min(b.left.max(b.right));
    let bottom = a.top.max(a.bottom).min(b.top.max(b.bottom));
    if right > left && bottom > top {
        Some(Rect { left, top, right, bottom })
    } else {
        None
    }
}

/// Fast SIMD-friendly ~48% desktop dim pass (`123/256 = 0.4805`, zero integer division).
fn dim_bgra_fast(src: &[u8], dst: &mut [u8]) {
    for (d, s) in dst.as_chunks_mut::<4>().0.iter_mut().zip(src.as_chunks::<4>().0) {
        d[0] = ((u16::from(s[0]) * 123) >> 8) as u8;
        d[1] = ((u16::from(s[1]) * 123) >> 8) as u8;
        d[2] = ((u16::from(s[2]) * 123) >> 8) as u8;
        d[3] = 255;
    }
}

/// Zero-allocation row-by-row copy of `rc` from `src` into `dst` (both top-down BGRA8 `width x height`).
fn copy_rect_into_surface(src: &[u8], dst: &mut [u8], width: usize, height: usize, rc: Rect) {
    let max_w = i64::try_from(width).unwrap_or(i64::MAX);
    let max_h = i64::try_from(height).unwrap_or(i64::MAX);
    let x0 = i64::from(rc.left.min(rc.right)).clamp(0, max_w) as usize;
    let y0 = i64::from(rc.top.min(rc.bottom)).clamp(0, max_h) as usize;
    let x1 = i64::from(rc.left.max(rc.right)).clamp(0, max_w) as usize;
    let y1 = i64::from(rc.top.max(rc.bottom)).clamp(0, max_h) as usize;
    if x1 <= x0 || y1 <= y0 {
        return;
    }
    let Some(stride) = width.checked_mul(4) else {
        return;
    };
    let Some(total) = stride.checked_mul(height) else {
        return;
    };
    if src.len() < total || dst.len() < total {
        return;
    }
    let row_len = (x1 - x0) * 4;
    let x_off = x0 * 4;
    for y in y0..y1 {
        let off = y * stride + x_off;
        dst[off..off + row_len].copy_from_slice(&src[off..off + row_len]);
    }
}

/// Alpha-blends a translucent highlighter polyline directly into a top-down BGRA8 buffer
/// without over-darkening overlapping stamp pixels (uses a tight bounding-box bitmask clipped
/// to `clip`, avoiding megabyte full-screen bitmask allocations on 4K displays).
#[allow(clippy::too_many_arguments)]
fn blend_highlighter_stroke_clipped(
    bgra: &mut [u8],
    width: u32,
    height: u32,
    points: &[Point],
    offset: Point,
    clip: Rect,
    color: (u8, u8, u8),
    radius: i32,
    alpha: u8,
) {
    let w = width as usize;
    let h = height as usize;
    let Some(pixels) = w.checked_mul(h) else {
        return;
    };
    let Some(total_bytes) = pixels.checked_mul(4) else {
        return;
    };
    if w == 0 || h == 0 || points.is_empty() || bgra.len() < total_bytes {
        return;
    }
    let wi = i64::from(width);
    let hi = i64::from(height);
    let clip_x0 = i64::from(clip.left.min(clip.right)).clamp(0, wi);
    let clip_y0 = i64::from(clip.top.min(clip.bottom)).clamp(0, hi);
    let clip_x1 = i64::from(clip.left.max(clip.right)).clamp(0, wi);
    let clip_y1 = i64::from(clip.top.max(clip.bottom)).clamp(0, hi);
    if clip_x1 <= clip_x0 || clip_y1 <= clip_y0 {
        return;
    }

    let ox = i64::from(offset.x);
    let oy = i64::from(offset.y);
    let rad = i64::from(radius).max(4);
    let r2 = i128::from(rad) * i128::from(rad);

    // Compute tight bounding box of stroke +/- rad intersected with clip rect.
    let (mut p_min_x, mut p_max_x) = (i64::MAX, i64::MIN);
    let (mut p_min_y, mut p_max_y) = (i64::MAX, i64::MIN);
    for p in points {
        let px = i64::from(p.x) - ox;
        let py = i64::from(p.y) - oy;
        p_min_x = p_min_x.min(px);
        p_max_x = p_max_x.max(px);
        p_min_y = p_min_y.min(py);
        p_max_y = p_max_y.max(py);
    }
    let box_x0 = p_min_x.saturating_sub(rad).max(clip_x0);
    let box_y0 = p_min_y.saturating_sub(rad).max(clip_y0);
    let box_x1 = p_max_x.saturating_add(rad).min(clip_x1 - 1);
    let box_y1 = p_max_y.saturating_add(rad).min(clip_y1 - 1);
    if box_x1 < box_x0 || box_y1 < box_y0 {
        return;
    }
    let box_w = (box_x1 - box_x0 + 1) as usize;
    let box_h = (box_y1 - box_y0 + 1) as usize;
    let Some(box_pixels) = box_w.checked_mul(box_h) else {
        return;
    };
    let mut painted = vec![0u8; box_pixels.div_ceil(8)];

    let mut stamp = |cx: i64, cy: i64| {
        let x0_i = cx.saturating_sub(rad).max(box_x0);
        let x1_i = cx.saturating_add(rad).min(box_x1);
        let y0_i = cy.saturating_sub(rad).max(box_y0);
        let y1_i = cy.saturating_add(rad).min(box_y1);
        if x1_i < x0_i || y1_i < y0_i {
            return;
        }
        let x0 = x0_i as usize;
        let x1 = x1_i as usize;
        let y0 = y0_i as usize;
        let y1 = y1_i as usize;
        let bx0 = box_x0 as usize;
        let by0 = box_y0 as usize;
        let a = u32::from(alpha);
        let inv = 255 - a;
        let (cr, cg, cb) = (u32::from(color.0), u32::from(color.1), u32::from(color.2));
        for y in y0..=y1 {
            let dy = i128::from(y as i64) - i128::from(cy);
            let dy2 = dy * dy;
            let local_row = (y - by0) * box_w;
            let img_row = y * w;
            for x in x0..=x1 {
                let dx = i128::from(x as i64) - i128::from(cx);
                if dx * dx + dy2 <= r2 {
                    let bit_idx = local_row + (x - bx0);
                    let byte = bit_idx >> 3;
                    let mask = 1u8 << (bit_idx & 7);
                    if (painted[byte] & mask) == 0 {
                        painted[byte] |= mask;
                        let px = (img_row + x) * 4;
                        bgra[px] = ((cb * a + u32::from(bgra[px]) * inv + 127) / 255) as u8;
                        bgra[px + 1] = ((cg * a + u32::from(bgra[px + 1]) * inv + 127) / 255) as u8;
                        bgra[px + 2] = ((cr * a + u32::from(bgra[px + 2]) * inv + 127) / 255) as u8;
                        bgra[px + 3] = 255;
                    }
                }
            }
        }
    };

    if points.len() == 1 {
        stamp(i64::from(points[0].x) - ox, i64::from(points[0].y) - oy);
        return;
    }
    let x_min_b = box_x0.saturating_sub(rad).saturating_sub(1);
    let x_max_b = box_x1.saturating_add(rad).saturating_add(1);
    let y_min_b = box_y0.saturating_sub(rad).saturating_sub(1);
    let y_max_b = box_y1.saturating_add(rad).saturating_add(1);
    for seg in points.windows(2) {
        let ax = i64::from(seg[0].x) - ox;
        let ay = i64::from(seg[0].y) - oy;
        let bx = i64::from(seg[1].x) - ox;
        let by = i64::from(seg[1].y) - oy;
        let dx = bx - ax;
        let dy = by - ay;
        let steps = dx.abs().max(dy.abs()).max(1);
        let step_stride = (rad / 3).max(1);

        let mut t_lo = 0.0f64;
        let mut t_hi = 1.0f64;
        if dx == 0 {
            if ax < x_min_b || ax > x_max_b {
                continue;
            }
        } else {
            let t0 = (x_min_b as f64 - ax as f64) / dx as f64;
            let t1 = (x_max_b as f64 - ax as f64) / dx as f64;
            t_lo = t_lo.max(t0.min(t1));
            t_hi = t_hi.min(t0.max(t1));
        }
        if dy == 0 {
            if ay < y_min_b || ay > y_max_b {
                continue;
            }
        } else {
            let t0 = (y_min_b as f64 - ay as f64) / dy as f64;
            let t1 = (y_max_b as f64 - ay as f64) / dy as f64;
            t_lo = t_lo.max(t0.min(t1));
            t_hi = t_hi.min(t0.max(t1));
        }
        if t_lo > t_hi {
            continue;
        }
        let i_start = ((t_lo * steps as f64).floor() as i64).clamp(0, steps);
        let i_end = ((t_hi * steps as f64).ceil() as i64).clamp(0, steps);
        let mut i = i_start;
        while i <= i_end {
            let x = ax + ((i128::from(dx) * i128::from(i)) / i128::from(steps)) as i64;
            let y = ay + ((i128::from(dy) * i128::from(i)) / i128::from(steps)) as i64;
            stamp(x, y);
            match i.checked_add(step_stride) {
                Some(next) => i = next,
                None => break,
            }
        }
        stamp(bx, by);
    }
}

/// Alpha-blends a translucent highlighter polyline directly into a top-down BGRA8 buffer
/// without over-darkening overlapping stamp pixels (uses a per-stroke bitmask).
#[allow(clippy::too_many_arguments)]
pub fn blend_highlighter_stroke(
    bgra: &mut [u8],
    width: u32,
    height: u32,
    points: &[Point],
    offset: Point,
    color: (u8, u8, u8),
    radius: i32,
    alpha: u8,
) {
    let clip = Rect {
        left: 0,
        top: 0,
        right: width.min(i32::MAX as u32) as i32,
        bottom: height.min(i32::MAX as u32) as i32,
    };
    blend_highlighter_stroke_clipped(bgra, width, height, points, offset, clip, color, radius, alpha);
}

// ============================================================================
// SELECTION CLAMPING, RESIZE HANDLES & FLOATING TOOLBAR LAYOUT
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResizeHandle {
    TL,
    T,
    TR,
    R,
    BR,
    B,
    BL,
    L,
}

pub const ALL_HANDLES: [ResizeHandle; 8] = [
    ResizeHandle::TL,
    ResizeHandle::T,
    ResizeHandle::TR,
    ResizeHandle::R,
    ResizeHandle::BR,
    ResizeHandle::B,
    ResizeHandle::BL,
    ResizeHandle::L,
];

pub fn clamp_selection_rect(sel: Rect, max_w: i32, max_h: i32) -> Rect {
    let mw = max_w.max(1);
    let mh = max_h.max(1);
    let l = sel.left.min(sel.right).clamp(0, mw);
    let r = sel.left.max(sel.right).clamp(0, mw);
    let t = sel.top.min(sel.bottom).clamp(0, mh);
    let b = sel.top.max(sel.bottom).clamp(0, mh);
    Rect { left: l, top: t, right: r, bottom: b }
}

pub fn handle_center(sel: Rect, h: ResizeHandle) -> Point {
    let mx = (sel.left + sel.right) / 2;
    let my = (sel.top + sel.bottom) / 2;
    match h {
        ResizeHandle::TL => Point { x: sel.left, y: sel.top },
        ResizeHandle::T => Point { x: mx, y: sel.top },
        ResizeHandle::TR => Point { x: sel.right, y: sel.top },
        ResizeHandle::R => Point { x: sel.right, y: my },
        ResizeHandle::BR => Point { x: sel.right, y: sel.bottom },
        ResizeHandle::B => Point { x: mx, y: sel.bottom },
        ResizeHandle::BL => Point { x: sel.left, y: sel.bottom },
        ResizeHandle::L => Point { x: sel.left, y: my },
    }
}

pub fn hit_resize_handle_dpi(sel: Rect, x: i32, y: i32, dpi: u32) -> Option<ResizeHandle> {
    let half = scale_px(8, dpi);
    for h in ALL_HANDLES {
        let c = handle_center(sel, h);
        if (x - c.x).abs() <= half && (y - c.y).abs() <= half {
            return Some(h);
        }
    }
    None
}

pub fn apply_resize_handle(orig: Rect, h: ResizeHandle, x: i32, y: i32, max_w: i32, max_h: i32) -> Rect {
    let cx = x.clamp(0, max_w);
    let cy = y.clamp(0, max_h);
    let mut r = orig;
    match h {
        ResizeHandle::TL => { r.left = cx; r.top = cy; }
        ResizeHandle::T => { r.top = cy; }
        ResizeHandle::TR => { r.right = cx; r.top = cy; }
        ResizeHandle::R => { r.right = cx; }
        ResizeHandle::BR => { r.right = cx; r.bottom = cy; }
        ResizeHandle::B => { r.bottom = cy; }
        ResizeHandle::BL => { r.left = cx; r.bottom = cy; }
        ResizeHandle::L => { r.left = cx; }
    }
    let norm = clamp_selection_rect(r, max_w, max_h);
    if norm.width() >= 8 && norm.height() >= 8 {
        norm
    } else {
        orig
    }
}

pub fn move_selection_rect(orig: Rect, dx: i32, dy: i32, max_w: i32, max_h: i32) -> Rect {
    let w = orig.width().min(max_w);
    let h = orig.height().min(max_h);
    let nx = (orig.left + dx).clamp(0, (max_w - w).max(0));
    let ny = (orig.top + dy).clamp(0, (max_h - h).max(0));
    Rect::new(nx, ny, w, h)
}

/// Computes floating toolbar origin `(x, y)` anchored cleanly to `sel`, auto-flipping above
/// when near the bottom edge, or placing inside bottom-right if the selection fills screen height.
pub fn compute_toolbar_rect_dpi(
    sel: Rect,
    bar_w: i32,
    bar_h: i32,
    scr_w: i32,
    scr_h: i32,
    dpi: u32,
) -> Rect {
    let gap = scale_px(10, dpi);
    let margin = scale_px(8, dpi);
    let x = (sel.right - bar_w).clamp(margin, (scr_w - bar_w - margin).max(margin));
    let y = if sel.bottom + gap + bar_h + margin <= scr_h {
        sel.bottom + gap
    } else if sel.top - gap - bar_h >= margin {
        sel.top - gap - bar_h
    } else {
        (sel.bottom - bar_h - gap).clamp(margin, (scr_h - bar_h - margin).max(margin))
    };
    Rect::new(x, y, bar_w, bar_h)
}

#[cfg(test)]
pub fn compute_toolbar_rect(sel: Rect, bar_w: i32, bar_h: i32, scr_w: i32, scr_h: i32) -> Rect {
    compute_toolbar_rect_dpi(sel, bar_w, bar_h, scr_w, scr_h, 96)
}

// ============================================================================
// GDI VECTOR & CLEARTYPE ANNOTATION RENDERING (SHARED BY LIVE PREVIEW & EXPORT)
// ============================================================================

fn draw_arrow_gdi(hdc: isize, from: Point, to: Point, color: (u8, u8, u8), thickness: u8, dpi: u32) {
    let col = rgb(color.0, color.1, color.2);
    let dx = (to.x - from.x) as f64;
    let dy = (to.y - from.y) as f64;
    let len = (dx * dx + dy * dy).sqrt();
    if len < 2.0 {
        return;
    }
    let th = scale_px(i32::from(thickness), dpi);
    let ux = dx / len;
    let uy = dy / len;
    let head_len = (f64::from(th) * 3.8)
        .clamp(f64::from(scale_px(12, dpi)), f64::from(scale_px(32, dpi)))
        .min(len * 0.6);
    let head_w = head_len * 0.52;
    let bx = to.x as f64 - ux * head_len;
    let by = to.y as f64 - uy * head_len;
    let shaft_end = Point {
        x: (to.x as f64 - ux * (head_len * 0.72)).round() as i32,
        y: (to.y as f64 - uy * (head_len * 0.72)).round() as i32,
    };
    let tri = [
        to,
        Point {
            x: (bx - uy * head_w).round() as i32,
            y: (by + ux * head_w).round() as i32,
        },
        Point {
            x: (bx + uy * head_w).round() as i32,
            y: (by - ux * head_w).round() as i32,
        },
    ];
    unsafe {
        let pen = CreatePen(PS_SOLID, th, col);
        let old_p = SelectObject(hdc, pen);
        let _ = MoveToEx(hdc, from.x, from.y, null_mut());
        let _ = LineTo(hdc, shaft_end.x, shaft_end.y);
        let br = CreateSolidBrush(col);
        let old_b = SelectObject(hdc, br);
        let _ = Polygon(hdc, tri.as_ptr(), 3);
        let _ = SelectObject(hdc, old_b);
        let _ = SelectObject(hdc, old_p);
        let _ = DeleteObject(br);
        let _ = DeleteObject(pen);
    }
}

fn point_to_segment_dist_sq(pt: Point, a: Point, b: Point) -> f64 {
    let px = f64::from(pt.x);
    let py = f64::from(pt.y);
    let ax = f64::from(a.x);
    let ay = f64::from(a.y);
    let bx = f64::from(b.x);
    let by = f64::from(b.y);
    let dx = bx - ax;
    let dy = by - ay;
    let len_sq = dx * dx + dy * dy;
    let t = if len_sq <= 1e-6 {
        0.0
    } else {
        (((px - ax) * dx + (py - ay) * dy) / len_sq).clamp(0.0, 1.0)
    };
    let cx = ax + t * dx;
    let cy = ay + t * dy;
    (px - cx).powi(2) + (py - cy).powi(2)
}

/// Computes the deterministic bounding box of a placed annotation in virtual-screen coordinates.
pub fn annotation_bounds(ann: &Annotation, dpi: u32) -> Rect {
    match ann {
        Annotation::Arrow { from, to, thickness, .. }
        | Annotation::Line { from, to, thickness, .. } => {
            let pad = scale_px((i32::from(*thickness) / 2 + 6).max(8), dpi);
            Rect {
                left: from.x.min(to.x) - pad,
                top: from.y.min(to.y) - pad,
                right: from.x.max(to.x) + pad,
                bottom: from.y.max(to.y) + pad,
            }
        }
        Annotation::Rect { rect, thickness, .. } | Annotation::Ellipse { rect, thickness, .. } => {
            let pad = scale_px((i32::from(*thickness) / 2 + 4).max(6), dpi);
            Rect {
                left: rect.left.min(rect.right) - pad,
                top: rect.top.min(rect.bottom) - pad,
                right: rect.left.max(rect.right) + pad,
                bottom: rect.top.max(rect.bottom) + pad,
            }
        }
        Annotation::Blur { rect } => Rect {
            left: rect.left.min(rect.right),
            top: rect.top.min(rect.bottom),
            right: rect.left.max(rect.right),
            bottom: rect.top.max(rect.bottom),
        },
        Annotation::Pen { points, thickness, .. } => {
            if points.is_empty() {
                return Rect::default();
            }
            let pad = scale_px((i32::from(*thickness) / 2 + 6).max(8), dpi);
            let mut l = points[0].x;
            let mut r = points[0].x;
            let mut t = points[0].y;
            let mut b = points[0].y;
            for p in points {
                l = l.min(p.x);
                r = r.max(p.x);
                t = t.min(p.y);
                b = b.max(p.y);
            }
            Rect {
                left: l - pad,
                top: t - pad,
                right: r + pad,
                bottom: b + pad,
            }
        }
        Annotation::Highlighter { points, width, .. } => {
            if points.is_empty() {
                return Rect::default();
            }
            let pad = scale_px(i32::from(*width) * 3, dpi).max(scale_px(8, dpi));
            let mut l = points[0].x;
            let mut r = points[0].x;
            let mut t = points[0].y;
            let mut b = points[0].y;
            for p in points {
                l = l.min(p.x);
                r = r.max(p.x);
                t = t.min(p.y);
                b = b.max(p.y);
            }
            Rect {
                left: l - pad,
                top: t - pad,
                right: r + pad,
                bottom: b + pad,
            }
        }
        Annotation::Text { pos, text, size, .. } => {
            let font_px = TEXT_FONT_SIZES_PX[text_size_idx_from_stored(*size)];
            let scaled_px = scale_px(font_px, dpi);
            let pad_x = scale_px(10, dpi);
            let pad_y = scale_px(5, dpi);
            let min_w = scale_px(24, dpi);
            let min_h = scale_px(20, dpi);
            let line_count = text.split('\n').count().max(1) as i32;
            let max_chars = text
                .split('\n')
                .map(|l| l.chars().count())
                .max()
                .unwrap_or(1)
                .max(1) as i32;
            let est_w = ((max_chars * scaled_px * 58) / 100).max(min_w);
            let est_h = ((line_count * scaled_px * 130) / 100).max(min_h);
            Rect::new(pos.x, pos.y, est_w + pad_x * 2, est_h + pad_y * 2)
        }
        Annotation::StepBadge { pos, .. } => {
            let r = scale_px(15, dpi) + scale_px(2, dpi);
            Rect {
                left: pos.x - r,
                top: pos.y - r,
                right: pos.x + r,
                bottom: pos.y + r,
            }
        }
    }
}

/// Returns the topmost placed annotation index hit by `pt` (for `Tool::Select` click-to-select).
pub fn hit_test_annotation(items: &[Annotation], pt: Point, dpi: u32) -> Option<usize> {
    for (idx, ann) in items.iter().enumerate().rev() {
        let hit = match ann {
            Annotation::Arrow { from, to, thickness, .. }
            | Annotation::Line { from, to, thickness, .. } => {
                let tol = f64::from(scale_px((i32::from(*thickness) / 2 + 8).max(10), dpi));
                point_to_segment_dist_sq(pt, *from, *to) <= tol * tol
            }
            Annotation::Pen { points, thickness, .. } => {
                let tol = f64::from(scale_px((i32::from(*thickness) / 2 + 8).max(10), dpi));
                let tol_sq = tol * tol;
                if points.len() == 1 {
                    point_to_segment_dist_sq(pt, points[0], points[0]) <= tol_sq
                } else {
                    points
                        .windows(2)
                        .any(|seg| point_to_segment_dist_sq(pt, seg[0], seg[1]) <= tol_sq)
                }
            }
            Annotation::Highlighter { points, width, .. } => {
                let tol = f64::from(scale_px(i32::from(*width) * 3, dpi).max(scale_px(10, dpi)));
                let tol_sq = tol * tol;
                if points.len() == 1 {
                    point_to_segment_dist_sq(pt, points[0], points[0]) <= tol_sq
                } else {
                    points
                        .windows(2)
                        .any(|seg| point_to_segment_dist_sq(pt, seg[0], seg[1]) <= tol_sq)
                }
            }
            Annotation::StepBadge { pos, .. } => {
                let r = i64::from(scale_px(15, dpi) + scale_px(4, dpi));
                let dx = i64::from(pt.x - pos.x);
                let dy = i64::from(pt.y - pos.y);
                dx * dx + dy * dy <= r * r
            }
            Annotation::Rect { .. }
            | Annotation::Ellipse { .. }
            | Annotation::Blur { .. }
            | Annotation::Text { .. } => annotation_bounds(ann, dpi).contains(pt.x, pt.y),
        };
        if hit {
            return Some(idx);
        }
    }
    None
}

struct ActiveTextPreview<'a> {
    pos: Point,
    text: &'a str,
    color: (u8, u8, u8),
    size_idx: usize,
    caret_byte: usize,
}

#[allow(clippy::too_many_arguments)]
fn draw_vector_annotations_gdi(
    hdc: isize,
    annotations: &[Annotation],
    in_progress: Option<&Annotation>,
    offset: Point,
    font_texts: [isize; 3],
    font_badge: isize,
    dpi: u32,
    active_text: Option<ActiveTextPreview<'_>>,
) {
    let shift = |p: Point| Point {
        x: p.x - offset.x,
        y: p.y - offset.y,
    };
    unsafe {
        SetBkMode(hdc, TRANSPARENT);
    }
    for ann in annotations.iter().chain(in_progress) {
        match ann {
            Annotation::Blur { .. } | Annotation::Highlighter { .. } => {}
            Annotation::Arrow { from, to, color, thickness } => {
                draw_arrow_gdi(hdc, shift(*from), shift(*to), *color, *thickness, dpi);
            }
            Annotation::Line { from, to, color, thickness } => {
                let col = rgb(color.0, color.1, color.2);
                let a = shift(*from);
                let b = shift(*to);
                let th = scale_px(i32::from(*thickness), dpi);
                unsafe {
                    let pen = CreatePen(PS_SOLID, th, col);
                    let old_p = SelectObject(hdc, pen);
                    let _ = MoveToEx(hdc, a.x, a.y, null_mut());
                    let _ = LineTo(hdc, b.x, b.y);
                    let _ = SelectObject(hdc, old_p);
                    let _ = DeleteObject(pen);
                }
            }
            Annotation::Rect { rect, color, thickness } => {
                let col = rgb(color.0, color.1, color.2);
                let l = rect.left.min(rect.right) - offset.x;
                let t = rect.top.min(rect.bottom) - offset.y;
                let r = rect.left.max(rect.right) - offset.x;
                let b = rect.top.max(rect.bottom) - offset.y;
                let th = scale_px(i32::from(*thickness), dpi);
                unsafe {
                    let pen = CreatePen(PS_SOLID, th, col);
                    let old_p = SelectObject(hdc, pen);
                    let old_b = SelectObject(hdc, GetStockObject(NULL_BRUSH));
                    let _ = Rectangle(hdc, l, t, r, b);
                    let _ = SelectObject(hdc, old_b);
                    let _ = SelectObject(hdc, old_p);
                    let _ = DeleteObject(pen);
                }
            }
            Annotation::Ellipse { rect, color, thickness } => {
                let col = rgb(color.0, color.1, color.2);
                let l = rect.left.min(rect.right) - offset.x;
                let t = rect.top.min(rect.bottom) - offset.y;
                let r = rect.left.max(rect.right) - offset.x;
                let b = rect.top.max(rect.bottom) - offset.y;
                let th = scale_px(i32::from(*thickness), dpi);
                unsafe {
                    let pen = CreatePen(PS_SOLID, th, col);
                    let old_p = SelectObject(hdc, pen);
                    let old_b = SelectObject(hdc, GetStockObject(NULL_BRUSH));
                    let _ = Ellipse(hdc, l, t, r, b);
                    let _ = SelectObject(hdc, old_b);
                    let _ = SelectObject(hdc, old_p);
                    let _ = DeleteObject(pen);
                }
            }
            Annotation::Pen { points, color, thickness } => {
                if points.len() >= 2 {
                    let col = rgb(color.0, color.1, color.2);
                    let th = scale_px(i32::from(*thickness), dpi);
                    unsafe {
                        let pen = CreatePen(PS_SOLID, th, col);
                        let old_p = SelectObject(hdc, pen);
                        if offset.x == 0 && offset.y == 0 {
                            let _ = Polyline(hdc, points.as_ptr(), points.len() as i32);
                        } else {
                            let shifted: Vec<Point> = points.iter().map(|&p| shift(p)).collect();
                            let _ = Polyline(hdc, shifted.as_ptr(), shifted.len() as i32);
                        }
                        let _ = SelectObject(hdc, old_p);
                        let _ = DeleteObject(pen);
                    }
                }
            }
            Annotation::Text { pos, text, color, size } => {
                let f = font_texts[text_size_idx_from_stored(*size)];
                draw_text_pill_gdi(hdc, shift(*pos), text, *color, f, dpi, None);
            }
            Annotation::StepBadge { pos, number, color } => {
                let c = shift(*pos);
                let col = rgb(color.0, color.1, color.2);
                let is_light = (u32::from(color.0) * 299 + u32::from(color.1) * 587 + u32::from(color.2) * 114) > 150_000;
                let fg = if is_light { rgb(15, 23, 42) } else { rgb(255, 255, 255) };
                let r = scale_px(15, dpi);
                let bw = scale_px(2, dpi);
                unsafe {
                    let br = CreateSolidBrush(col);
                    let pen = CreatePen(PS_SOLID, bw, rgb(255, 255, 255));
                    let old_b = SelectObject(hdc, br);
                    let old_p = SelectObject(hdc, pen);
                    let _ = Ellipse(hdc, c.x - r, c.y - r, c.x + r, c.y + r);
                    let _ = SelectObject(hdc, old_b);
                    let _ = SelectObject(hdc, old_p);
                    let _ = DeleteObject(br);
                    let _ = DeleteObject(pen);

                    let old_f = SelectObject(hdc, font_badge);
                    SetTextColor(hdc, fg);
                    let w = to_wide_nul(&number.to_string());
                    let mut rc = Rect {
                        left: c.x - r,
                        top: c.y - r,
                        right: c.x + r,
                        bottom: c.y + r,
                    };
                    let _ = DrawTextW(
                        hdc,
                        w.as_ptr(),
                        (w.len().saturating_sub(1)) as i32,
                        &mut rc,
                        DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
                    );
                    let _ = SelectObject(hdc, old_f);
                }
            }
        }
    }
    if let Some(preview) = active_text {
        let f = font_texts[preview.size_idx.min(2)];
        draw_text_pill_gdi(
            hdc,
            shift(preview.pos),
            preview.text,
            preview.color,
            f,
            dpi,
            Some(preview.caret_byte),
        );
    }
}

fn draw_text_pill_gdi(
    hdc: isize,
    pos: Point,
    text: &str,
    color: (u8, u8, u8),
    font: isize,
    dpi: u32,
    editing_caret: Option<usize>,
) {
    let editing = editing_caret.is_some();
    if !editing && text.is_empty() {
        return;
    }
    let fg = rgb(color.0, color.1, color.2);
    let luma = u32::from(color.0) * 299 + u32::from(color.1) * 587 + u32::from(color.2) * 114;
    let pill_bg = if luma < 90_000 {
        rgb(245, 247, 250)
    } else {
        rgb(15, 20, 30)
    };
    let pill_border = if editing { COL_BTN_ACT } else { fg };
    let pad_x = scale_px(10, dpi);
    let pad_y = scale_px(5, dpi);
    let min_w = scale_px(24, dpi);
    let min_h = scale_px(20, dpi);
    let rad = scale_px(8, dpi);
    let bw = scale_px(if editing { 2 } else { 1 }, dpi);
    let lines: Vec<&str> = text.split('\n').collect();

    unsafe {
        let old_f = SelectObject(hdc, font);
        let sample = to_wide_nul("Ag");
        let mut sample_sz = Size::default();
        let _ = GetTextExtentPoint32W(hdc, sample.as_ptr(), 2, &mut sample_sz);
        let line_h = sample_sz.cy.max(min_h);

        let mut max_w = min_w;
        for line in &lines {
            if !line.is_empty() {
                let wl = to_wide_nul(line);
                let mut lsz = Size::default();
                let _ = GetTextExtentPoint32W(
                    hdc,
                    wl.as_ptr(),
                    (wl.len().saturating_sub(1)) as i32,
                    &mut lsz,
                );
                max_w = max_w.max(lsz.cx);
            }
        }
        let total_h = (line_h * lines.len().max(1) as i32).max(min_h);
        let rc = Rect::new(
            pos.x,
            pos.y,
            max_w + pad_x * 2 + if editing { scale_px(4, dpi) } else { 0 },
            total_h + pad_y * 2,
        );
        let br = CreateSolidBrush(pill_bg);
        let pen = CreatePen(PS_SOLID, bw, pill_border);
        let old_b = SelectObject(hdc, br);
        let old_p = SelectObject(hdc, pen);
        let _ = RoundRect(hdc, rc.left, rc.top, rc.right, rc.bottom, rad, rad);
        let _ = SelectObject(hdc, old_b);
        let _ = SelectObject(hdc, old_p);
        let _ = DeleteObject(br);
        let _ = DeleteObject(pen);

        SetTextColor(hdc, fg);
        for (i, line) in lines.iter().enumerate() {
            if line.is_empty() {
                continue;
            }
            let wl = to_wide_nul(line);
            let y0 = rc.top + pad_y + (i as i32) * line_h;
            let mut trc = Rect {
                left: rc.left + pad_x,
                top: y0,
                right: rc.right - pad_x,
                bottom: y0 + line_h,
            };
            let _ = DrawTextW(
                hdc,
                wl.as_ptr(),
                (wl.len().saturating_sub(1)) as i32,
                &mut trc,
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
            );
        }

        if let Some(raw_caret) = editing_caret {
            let mut cb = raw_caret.min(text.len());
            while cb > 0 && !text.is_char_boundary(cb) {
                cb -= 1;
            }
            let before = &text[..cb];
            let line_idx = before.bytes().filter(|&b| b == b'\n').count() as i32;
            let line_prefix = before.rsplit('\n').next().unwrap_or("");
            let prefix_w = if line_prefix.is_empty() {
                0
            } else {
                let wp = to_wide_nul(line_prefix);
                let mut psz = Size::default();
                let _ = GetTextExtentPoint32W(
                    hdc,
                    wp.as_ptr(),
                    (wp.len().saturating_sub(1)) as i32,
                    &mut psz,
                );
                psz.cx
            };
            let caret_w = scale_px(2, dpi).max(2);
            let cx = (rc.left + pad_x + prefix_w).min(rc.right - pad_x - caret_w);
            let cy0 = rc.top + pad_y + line_idx * line_h + scale_px(1, dpi);
            let cy1 = (cy0 + line_h - scale_px(2, dpi)).max(cy0 + 4);
            let br_c = CreateSolidBrush(COL_BTN_ACT);
            let old_cb = SelectObject(hdc, br_c);
            let old_cp = SelectObject(hdc, GetStockObject(NULL_PEN));
            let _ = Rectangle(hdc, cx, cy0, cx + caret_w + 1, cy1 + 1);
            let _ = SelectObject(hdc, old_cb);
            let _ = SelectObject(hdc, old_cp);
            let _ = DeleteObject(br_c);
        }

        let _ = SelectObject(hdc, old_f);
    }
}

/// Flattens the selected crop + ALL software & GDI annotations into a final top-down BGRA8 buffer.
#[allow(clippy::too_many_arguments)]
fn flatten_annotated_crop(
    bright_bgra: &[u8],
    src_w: u32,
    src_h: u32,
    sel: Rect,
    annotations: &[Annotation],
    in_progress: Option<&Annotation>,
    active_text: Option<ActiveTextPreview<'_>>,
    font_texts: [isize; 3],
    font_badge: isize,
    dpi: u32,
) -> Option<(u32, u32, Vec<u8>)> {
    let cw = sel.width() as u32;
    let ch = sel.height() as u32;
    let (w, h, mut crop) = crate::pin_win::checked_crop_bgra(
        bright_bgra,
        src_w,
        src_h,
        sel.left as u32,
        sel.top as u32,
        cw,
        ch,
    )?;
    let offset = Point { x: sel.left, y: sel.top };

    // Pass 1: Software pixel operations (Blur/Pixelate + Alpha-blended Highlighter) directly on BGRA8
    let all_iter = annotations.iter().chain(in_progress);
    let pix_blk = scale_px(PIXELATE_BLOCK as i32, dpi) as usize;
    for ann in all_iter {
        match ann {
            Annotation::Blur { rect } => {
                let local = Rect {
                    left: rect.left - offset.x,
                    top: rect.top - offset.y,
                    right: rect.right - offset.x,
                    bottom: rect.bottom - offset.y,
                };
                pixelate_bgra_region(&mut crop, w, h, local, pix_blk);
            }
            Annotation::Highlighter { points, color, width } => {
                let rad = scale_px(i32::from(*width) * 3, dpi);
                blend_highlighter_stroke(&mut crop, w, h, points, offset, *color, rad, 110);
            }
            _ => {}
        }
    }

    // Pass 2: GDI vector + ClearType text annotations onto an offscreen 32bpp DIBSection
    let has_vector = annotations.iter().chain(in_progress).any(|a| {
        !matches!(a, Annotation::Blur { .. } | Annotation::Highlighter { .. })
    }) || active_text.is_some();
    if !has_vector {
        return Some((w, h, crop));
    }

    unsafe {
        let mem = CreateCompatibleDC(0);
        if mem == 0 {
            return Some((w, h, crop));
        }
        let bmi = BitmapInfo {
            bmi_header: BitmapInfoHeader {
                bi_size: size_of::<BitmapInfoHeader>() as u32,
                bi_width: w as i32,
                bi_height: -(h as i32),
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
        let mut bits_ptr: *mut c_void = null_mut();
        let dib = CreateDIBSection(mem, &bmi, DIB_RGB_COLORS, &mut bits_ptr, 0, 0);
        if dib == 0 || bits_ptr.is_null() {
            if dib != 0 {
                let _ = DeleteObject(dib);
            }
            let _ = DeleteDC(mem);
            return Some((w, h, crop));
        }
        let old = SelectObject(mem, dib);
        std::ptr::copy_nonoverlapping(crop.as_ptr(), bits_ptr.cast::<u8>(), crop.len());

        draw_vector_annotations_gdi(
            mem,
            annotations,
            in_progress,
            offset,
            font_texts,
            font_badge,
            dpi,
            active_text,
        );
        let _ = GdiFlush();

        let out_slice = std::slice::from_raw_parts(bits_ptr.cast::<u8>(), crop.len());
        crop.copy_from_slice(out_slice);
        for px in crop.as_chunks_mut::<4>().0 {
            px[3] = 255;
        }
        let _ = SelectObject(mem, old);
        let _ = DeleteObject(dib);
        let _ = DeleteDC(mem);
    }
    Some((w, h, crop))
}

// ============================================================================
// INTERACTIVE WINDOW STATE, TOOLBAR HITBOXES & NON-ALIASING WNDPROC
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EditorAction {
    Tool(Tool),
    Color(usize),
    Stroke(usize),
    Undo,
    Redo,
    Copy,
    CopyAndSave,
    SavePng,
    Pin,
    Ocr,
    ColorPicker,
    Delay,
    OpenSnipsFolder,
    Cancel,
}

#[derive(Clone, Copy)]
struct ToolbarHit {
    rect: Rect,
    action: EditorAction,
}

#[derive(Clone, Copy)]
enum DragMode {
    None,
    CreatingSelection {
        anchor: Point,
        snap_candidate: Option<Rect>,
    },
    MovingSelection {
        orig: Rect,
        start: Point,
    },
    ResizingSelection {
        orig: Rect,
        handle: ResizeHandle,
    },
    Drawing {
        start: Point,
    },
}

enum EditorOutcome {
    Cancel,
    Copy { w: u32, h: u32, bgra: Vec<u8> },
    CopyAndSave { w: u32, h: u32, bgra: Vec<u8> },
    SavePng { w: u32, h: u32, bgra: Vec<u8> },
    Pin { sel: Rect, w: u32, h: u32, bgra: Vec<u8> },
    Ocr { w: u32, h: u32, bgra: Vec<u8> },
    ColorPicker,
    OpenSnipsFolder,
    DelayedRecapture { delay_secs: u32 },
}

struct EditorFonts {
    ui: isize,
    btn: isize,
    small: isize,
    mono: isize,
    text: [isize; 3],
    badge: isize,
}

fn create_editor_fonts(dpi: u32) -> EditorFonts {
    let face = to_wide_nul("Segoe UI");
    let mono_face = to_wide_nul(rustwin_vram::nt_basis::mono_font_fallback());
    let mk = |f: &[u16], logical_px: i32, weight: i32| unsafe {
        CreateFontW(
            -scale_px(logical_px, dpi),
            0,
            0,
            0,
            weight,
            0,
            0,
            0,
            1,
            0,
            0,
            CLEARTYPE_QUALITY,
            0,
            f.as_ptr(),
        )
    };
    EditorFonts {
        ui: mk(&face, 15, FW_BOLD),
        btn: mk(&face, 13, FW_BOLD),
        small: mk(&face, 12, FW_SEMIBOLD),
        mono: mk(&mono_face, 12, FW_SEMIBOLD),
        text: [
            mk(&face, TEXT_FONT_SIZES_PX[0], FW_BOLD),
            mk(&face, TEXT_FONT_SIZES_PX[1], FW_BOLD),
            mk(&face, TEXT_FONT_SIZES_PX[2], FW_BOLD),
        ],
        badge: mk(&face, 15, FW_BOLD),
    }
}

/// Persistent top-down 32bpp BGRA GDI DIBSection owned by `EditorState`.
/// Eliminates per-frame `CreateCompatibleBitmap` (31.6 MB on 4K) and `SetDIBitsToDevice` churn.
struct OwnedDibSurface {
    dc: isize,
    dib: isize,
    old_obj: isize,
    bits: *mut u8,
    width: i32,
    height: i32,
    byte_len: usize,
}

impl OwnedDibSurface {
    fn new_blank(width: i32, height: i32) -> Option<Self> {
        if width <= 0 || height <= 0 || width > 16384 || height > 16384 {
            return None;
        }
        let byte_len = (width as usize).checked_mul(height as usize)?.checked_mul(4)?;
        if byte_len > MAX_DESKTOP_SURFACE_BYTES {
            return None;
        }
        unsafe {
            let dc = CreateCompatibleDC(0);
            if dc == 0 {
                return None;
            }
            let bmi = BitmapInfo {
                bmi_header: BitmapInfoHeader {
                    bi_size: size_of::<BitmapInfoHeader>() as u32,
                    bi_width: width,
                    bi_height: -height,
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
            let mut bits_ptr: *mut c_void = null_mut();
            let dib = CreateDIBSection(dc, &bmi, DIB_RGB_COLORS, &mut bits_ptr, 0, 0);
            if dib == 0 || bits_ptr.is_null() {
                if dib != 0 {
                    let _ = DeleteObject(dib);
                }
                let _ = DeleteDC(dc);
                return None;
            }
            let old_obj = SelectObject(dc, dib);
            if old_obj == 0 || old_obj == -1 {
                let _ = DeleteObject(dib);
                let _ = DeleteDC(dc);
                return None;
            }
            Some(Self {
                dc,
                dib,
                old_obj,
                bits: bits_ptr.cast::<u8>(),
                width,
                height,
                byte_len,
            })
        }
    }

    fn capture_screen(vx: i32, vy: i32, vw: i32, vh: i32) -> Option<Self> {
        let mut surf = Self::new_blank(vw, vh)?;
        unsafe {
            let screen_dc = GetDC(0);
            if screen_dc == 0 {
                return None;
            }
            // Plain SRCCOPY captures DWM-composed desktop on Windows 10/11 (including layered
            // windows) while avoiding CAPTUREBLT's cold DWM readback stall, straight into the DIBSection.
            let ok = BitBlt(surf.dc, 0, 0, vw, vh, screen_dc, vx, vy, SRCCOPY);
            let _ = ReleaseDC(0, screen_dc);
            if ok == 0 {
                return None;
            }
            let _ = GdiFlush();
        }
        for px in surf.as_mut_slice().as_chunks_mut::<4>().0 {
            px[3] = 255;
        }
        Some(surf)
    }

    fn from_bgra(width: i32, height: i32, bgra: &[u8]) -> Option<Self> {
        let mut surf = Self::new_blank(width, height)?;
        let n = surf.byte_len;
        if bgra.len() < n {
            return None;
        }
        surf.as_mut_slice().copy_from_slice(&bgra[..n]);
        for px in surf.as_mut_slice().as_chunks_mut::<4>().0 {
            px[3] = 255;
        }
        Some(surf)
    }

    fn dimmed_from(bright: &Self) -> Option<Self> {
        let mut dim = Self::new_blank(bright.width, bright.height)?;
        dim_bgra_fast(bright.as_slice(), dim.as_mut_slice());
        Some(dim)
    }

    fn as_slice(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.bits, self.byte_len) }
    }

    fn as_mut_slice(&mut self) -> &mut [u8] {
        unsafe { std::slice::from_raw_parts_mut(self.bits, self.byte_len) }
    }
}

impl Drop for OwnedDibSurface {
    fn drop(&mut self) {
        unsafe {
            if self.dc != 0 {
                if self.old_obj != 0 {
                    let _ = SelectObject(self.dc, self.old_obj);
                    self.old_obj = 0;
                }
                if self.dib != 0 {
                    let _ = DeleteObject(self.dib);
                    self.dib = 0;
                }
                let _ = DeleteDC(self.dc);
                self.dc = 0;
            }
        }
    }
}

struct EditorState {
    vx: i32,
    vy: i32,
    width: i32,
    height: i32,
    dpi: u32,
    ru: bool,
    pal: SnipChromePalette,
    is_system_theme: bool,
    bright: OwnedDibSurface,
    dim: OwnedDibSurface,
    back: OwnedDibSurface,
    window_rects: Vec<Rect>,
    hover_window: Option<Rect>,
    selection: Option<Rect>,
    tool: Tool,
    color_idx: usize,
    stroke_idx: usize,
    delay_secs: u32,
    drag: DragMode,
    stack: AnnotationStack,
    selected_ann: Option<usize>,
    in_progress: Option<Annotation>,
    text_edit: Option<InlineTextEdit>,
    hover_pt: Point,
    hits: Vec<ToolbarHit>,
    outcome: EditorOutcome,
    font_ui: isize,
    font_btn: isize,
    font_small: isize,
    font_mono: isize,
    font_text: [isize; 3],
    font_badge: isize,
}

impl EditorState {
    fn color(&self) -> (u8, u8, u8) {
        COLOR_SWATCHES[self.color_idx.min(COLOR_SWATCHES.len() - 1)]
    }

    fn stroke_width(&self) -> u8 {
        STROKE_SIZES[self.stroke_idx.min(STROKE_SIZES.len() - 1)].0
    }

    fn commit_active_text(&mut self) {
        if let Some(edit) = self.text_edit.take() {
            let trimmed = edit.text.trim();
            if !trimmed.is_empty() {
                self.stack.push(Annotation::Text {
                    pos: edit.pos,
                    text: trimmed.to_string(),
                    color: self.color(),
                    size: text_font_px_for_size_idx(self.stroke_idx),
                });
            }
        }
    }

    fn delete_selected_annotation(&mut self) -> bool {
        if let Some(idx) = self.selected_ann.take() {
            return self.stack.remove_at(idx).is_some();
        }
        false
    }

    /// Zero-accidental-data-loss right-click handler:
    /// 1) Cancels active inline text edit without closing editor.
    /// 2) Cancels in-progress drag/stroke without closing editor.
    /// 3) Clears selected annotation highlight without closing editor.
    /// 4) Clears selection (ONLY when `stack.items.is_empty()`) so user can re-pick quickly.
    /// 5) Otherwise cancels and closes the editor cleanly.
    fn handle_right_click(&mut self) -> (bool, bool) {
        if self.text_edit.is_some() {
            self.text_edit = None;
            return (false, true);
        }
        if !matches!(self.drag, DragMode::None) {
            self.drag = DragMode::None;
            self.in_progress = None;
            return (false, true);
        }
        if self.selected_ann.take().is_some() {
            return (false, true);
        }
        if self.selection.is_some() && self.stack.items.is_empty() {
            self.selection = None;
            self.hover_window =
                find_hover_window(&self.window_rects, self.hover_pt.x, self.hover_pt.y);
            return (false, true);
        }
        self.outcome = EditorOutcome::Cancel;
        (true, false)
    }

    /// Zero-accidental-data-loss handler for clicking outside an active selection rect:
    /// - Commits active inline text if any.
    /// - When `!stack.items.is_empty()`, NEVER wipes annotations or resets selection!
    /// - Only starts a fresh selection drag / window snap when `stack.items.is_empty()`.
    fn handle_click_outside_selection(&mut self, pt: Point) -> (bool, bool) {
        if self.text_edit.is_some() {
            self.commit_active_text();
            return (false, true);
        }
        if self.selected_ann.take().is_some() {
            return (false, true);
        }
        if !self.stack.items.is_empty() {
            return (false, false);
        }
        let snap = find_hover_window(&self.window_rects, pt.x, pt.y);
        self.selection = None;
        self.hover_window = snap;
        self.drag = DragMode::CreatingSelection {
            anchor: pt,
            snap_candidate: snap,
        };
        (true, true)
    }

    fn finalize_outcome(&mut self, kind: EditorAction) -> bool {
        self.commit_active_text();
        self.selected_ann = None;
        match kind {
            EditorAction::Cancel => {
                self.outcome = EditorOutcome::Cancel;
                true
            }
            EditorAction::ColorPicker => {
                self.outcome = EditorOutcome::ColorPicker;
                true
            }
            EditorAction::OpenSnipsFolder => {
                self.outcome = EditorOutcome::OpenSnipsFolder;
                true
            }
            EditorAction::Delay => {
                self.outcome = EditorOutcome::DelayedRecapture {
                    delay_secs: self.delay_secs.clamp(1, MAX_DELAY_SECS),
                };
                true
            }
            EditorAction::Copy
            | EditorAction::CopyAndSave
            | EditorAction::SavePng
            | EditorAction::Pin
            | EditorAction::Ocr => {
                let Some(sel) = self.selection else {
                    return false;
                };
                if sel.width() < 4 || sel.height() < 4 {
                    return false;
                }
                let flat = flatten_annotated_crop(
                    self.bright.as_slice(),
                    self.width as u32,
                    self.height as u32,
                    sel,
                    &self.stack.items,
                    None,
                    None,
                    self.font_text,
                    self.font_badge,
                    self.dpi,
                );
                let Some((w, h, bgra)) = flat else {
                    return false;
                };
                self.outcome = match kind {
                    EditorAction::Copy => EditorOutcome::Copy { w, h, bgra },
                    EditorAction::CopyAndSave => EditorOutcome::CopyAndSave { w, h, bgra },
                    EditorAction::SavePng => EditorOutcome::SavePng { w, h, bgra },
                    EditorAction::Pin => EditorOutcome::Pin { sel, w, h, bgra },
                    EditorAction::Ocr => EditorOutcome::Ocr { w, h, bgra },
                    _ => EditorOutcome::Cancel,
                };
                true
            }
            _ => false,
        }
    }
}

impl Drop for EditorState {
    fn drop(&mut self) {
        unsafe {
            for f in [
                &mut self.font_ui,
                &mut self.font_btn,
                &mut self.font_small,
                &mut self.font_mono,
                &mut self.font_badge,
            ] {
                if *f != 0 {
                    let _ = DeleteObject(*f);
                    *f = 0;
                }
            }
            for f in &mut self.font_text {
                if *f != 0 {
                    let _ = DeleteObject(*f);
                    *f = 0;
                }
            }
        }
    }
}

fn draw_box(hdc: isize, rc: Rect, fill: u32, border: u32, radius: i32, border_w: i32) {
    unsafe {
        let br = CreateSolidBrush(fill);
        let pen = CreatePen(PS_SOLID, border_w.max(1), border);
        let old_b = SelectObject(hdc, br);
        let old_p = SelectObject(hdc, pen);
        let _ = RoundRect(hdc, rc.left, rc.top, rc.right, rc.bottom, radius, radius);
        let _ = SelectObject(hdc, old_b);
        let _ = SelectObject(hdc, old_p);
        let _ = DeleteObject(br);
        let _ = DeleteObject(pen);
    }
}

fn draw_label(hdc: isize, font: isize, color: u32, text: &str, rc: Rect) {
    let w = to_wide_nul(text);
    let mut r = rc;
    unsafe {
        let old_f = SelectObject(hdc, font);
        SetBkMode(hdc, TRANSPARENT);
        SetTextColor(hdc, color);
        let _ = DrawTextW(
            hdc,
            w.as_ptr(),
            (w.len().saturating_sub(1)) as i32,
            &mut r,
            DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
        );
        let _ = SelectObject(hdc, old_f);
    }
}

// ============================================================================
// CUSTOM GDI VECTOR TOOLBAR ICONS (CRISP AT ANY DPI, ZERO RAW UNICODE EMOJI)
// ============================================================================

fn draw_tool_icon(
    hdc: isize,
    tool: Tool,
    cx: i32,
    cy: i32,
    icon_sz: i32,
    color: u32,
    stroke_px: i32,
) {
    let sz = icon_sz.max(12);
    let r = sz / 2;
    let st = stroke_px.max(1);
    let rf = r as f32;

    unsafe {
        match tool {
            Tool::Select => {
                // 4-way directional arrows cross (N/S/E/W with crisp filled triangular arrowheads)
                let ah = ((sz * 26) / 100).max(4);
                let aw = ((sz * 22) / 100).max(3);
                let pen = CreatePen(PS_SOLID, st, color);
                let old_p = SelectObject(hdc, pen);
                let _ = MoveToEx(hdc, cx, cy - r + ah - 1, null_mut());
                let _ = LineTo(hdc, cx, cy + r - ah + 1);
                let _ = MoveToEx(hdc, cx - r + ah - 1, cy, null_mut());
                let _ = LineTo(hdc, cx + r - ah + 1, cy);
                let _ = SelectObject(hdc, old_p);
                let _ = DeleteObject(pen);

                let br = CreateSolidBrush(color);
                let p1 = CreatePen(PS_SOLID, 1, color);
                let old_b = SelectObject(hdc, br);
                let old_p2 = SelectObject(hdc, p1);
                let north = [
                    Point { x: cx, y: cy - r },
                    Point { x: cx - aw, y: cy - r + ah },
                    Point { x: cx + aw, y: cy - r + ah },
                ];
                let south = [
                    Point { x: cx, y: cy + r },
                    Point { x: cx - aw, y: cy + r - ah },
                    Point { x: cx + aw, y: cy + r - ah },
                ];
                let west = [
                    Point { x: cx - r, y: cy },
                    Point { x: cx - r + ah, y: cy - aw },
                    Point { x: cx - r + ah, y: cy + aw },
                ];
                let east = [
                    Point { x: cx + r, y: cy },
                    Point { x: cx + r - ah, y: cy - aw },
                    Point { x: cx + r - ah, y: cy + aw },
                ];
                let _ = Polygon(hdc, north.as_ptr(), 3);
                let _ = Polygon(hdc, south.as_ptr(), 3);
                let _ = Polygon(hdc, west.as_ptr(), 3);
                let _ = Polygon(hdc, east.as_ptr(), 3);
                let _ = SelectObject(hdc, old_b);
                let _ = SelectObject(hdc, old_p2);
                let _ = DeleteObject(br);
                let _ = DeleteObject(p1);
            }
            Tool::Arrow => {
                // Bold diagonal shaft + crisp filled triangular arrowhead
                let tip = Point { x: cx + r - 1, y: cy - r + 1 };
                let tail = Point { x: cx - r + 1, y: cy + r - 1 };
                let hl = (sz as f32 * 0.46).max(7.0);
                let hw = hl * 0.52;
                let ux = std::f32::consts::FRAC_1_SQRT_2;
                let uy = -std::f32::consts::FRAC_1_SQRT_2;
                let shaft_end = Point {
                    x: (tip.x as f32 - ux * (hl * 0.68)).round() as i32,
                    y: (tip.y as f32 - uy * (hl * 0.68)).round() as i32,
                };
                let bx = tip.x as f32 - ux * hl;
                let by = tip.y as f32 - uy * hl;
                let tri = [
                    tip,
                    Point {
                        x: (bx - uy * hw).round() as i32,
                        y: (by + ux * hw).round() as i32,
                    },
                    Point {
                        x: (bx + uy * hw).round() as i32,
                        y: (by - ux * hw).round() as i32,
                    },
                ];
                let pen = CreatePen(PS_SOLID, (st + 1).max(2), color);
                let old_p = SelectObject(hdc, pen);
                let _ = MoveToEx(hdc, tail.x, tail.y, null_mut());
                let _ = LineTo(hdc, shaft_end.x, shaft_end.y);
                let br = CreateSolidBrush(color);
                let p1 = CreatePen(PS_SOLID, 1, color);
                let old_b = SelectObject(hdc, br);
                let _ = SelectObject(hdc, p1);
                let _ = Polygon(hdc, tri.as_ptr(), 3);
                let _ = SelectObject(hdc, old_b);
                let _ = SelectObject(hdc, old_p);
                let _ = DeleteObject(br);
                let _ = DeleteObject(p1);
                let _ = DeleteObject(pen);
            }
            Tool::Line => {
                // Crisp straight diagonal line with end-cap dots (distinct from Arrow)
                let p0 = Point { x: cx - r + 2, y: cy + r - 2 };
                let p1 = Point { x: cx + r - 2, y: cy - r + 2 };
                let pen = CreatePen(PS_SOLID, (st + 1).max(2), color);
                let old_p = SelectObject(hdc, pen);
                let _ = MoveToEx(hdc, p0.x, p0.y, null_mut());
                let _ = LineTo(hdc, p1.x, p1.y);
                let _ = SelectObject(hdc, old_p);
                let _ = DeleteObject(pen);

                let cap = (st + 1).max(2);
                let br = CreateSolidBrush(color);
                let p_cap = CreatePen(PS_SOLID, 1, color);
                let old_b = SelectObject(hdc, br);
                let old_p2 = SelectObject(hdc, p_cap);
                let _ = Ellipse(hdc, p0.x - cap, p0.y - cap, p0.x + cap + 1, p0.y + cap + 1);
                let _ = Ellipse(hdc, p1.x - cap, p1.y - cap, p1.x + cap + 1, p1.y + cap + 1);
                let _ = SelectObject(hdc, old_b);
                let _ = SelectObject(hdc, old_p2);
                let _ = DeleteObject(br);
                let _ = DeleteObject(p_cap);
            }
            Tool::Rect => {
                // Crisp rounded rectangle outline
                let rx = (r * 92) / 100;
                let ry = (r * 74) / 100;
                let cr = (sz / 4).max(3);
                let pen = CreatePen(PS_SOLID, st, color);
                let old_p = SelectObject(hdc, pen);
                let old_b = SelectObject(hdc, GetStockObject(NULL_BRUSH));
                let _ = RoundRect(hdc, cx - rx, cy - ry, cx + rx, cy + ry, cr, cr);
                let _ = SelectObject(hdc, old_b);
                let _ = SelectObject(hdc, old_p);
                let _ = DeleteObject(pen);
            }
            Tool::Ellipse => {
                // Crisp geometric oval/circle outline
                let rx = (r * 92) / 100;
                let ry = (r * 74) / 100;
                let pen = CreatePen(PS_SOLID, st, color);
                let old_p = SelectObject(hdc, pen);
                let old_b = SelectObject(hdc, GetStockObject(NULL_BRUSH));
                let _ = Ellipse(hdc, cx - rx, cy - ry, cx + rx, cy + ry);
                let _ = SelectObject(hdc, old_b);
                let _ = SelectObject(hdc, old_p);
                let _ = DeleteObject(pen);
            }
            Tool::Pen => {
                // Clean 45-degree diagonal pencil body + eraser band + sharp nib tip
                let d45 = std::f32::consts::FRAC_1_SQRT_2;
                let p = |a: f32, b: f32| Point {
                    x: cx + ((a * d45 + b * d45) * rf).round() as i32,
                    y: cy + ((-a * d45 + b * d45) * rf).round() as i32,
                };
                let body = [
                    p(-0.42, -0.28),
                    p(0.92, -0.28),
                    p(0.92, 0.28),
                    p(-0.42, 0.28),
                ];
                let nib_outline = [p(-0.42, -0.28), p(-1.02, 0.0), p(-0.42, 0.28)];
                let lead_tip = [p(-0.74, -0.13), p(-1.02, 0.0), p(-0.74, 0.13)];
                let band_a = p(0.56, -0.28);
                let band_b = p(0.56, 0.28);

                let pen = CreatePen(PS_SOLID, st, color);
                let old_p = SelectObject(hdc, pen);
                let old_b = SelectObject(hdc, GetStockObject(NULL_BRUSH));
                let _ = Polygon(hdc, body.as_ptr(), 4);
                let _ = Polyline(hdc, nib_outline.as_ptr(), 3);
                let _ = MoveToEx(hdc, band_a.x, band_a.y, null_mut());
                let _ = LineTo(hdc, band_b.x, band_b.y);
                let _ = SelectObject(hdc, old_b);
                let _ = SelectObject(hdc, old_p);
                let _ = DeleteObject(pen);

                let br = CreateSolidBrush(color);
                let p1 = CreatePen(PS_SOLID, 1, color);
                let old_b2 = SelectObject(hdc, br);
                let old_p2 = SelectObject(hdc, p1);
                let _ = Polygon(hdc, lead_tip.as_ptr(), 3);
                let _ = SelectObject(hdc, old_b2);
                let _ = SelectObject(hdc, old_p2);
                let _ = DeleteObject(br);
                let _ = DeleteObject(p1);
            }
            Tool::Highlighter => {
                // Bold angled chisel marker + horizontal highlight bar underneath
                let d45 = std::f32::consts::FRAC_1_SQRT_2;
                let p = |a: f32, b: f32| Point {
                    x: cx + ((a * d45 + b * d45) * rf).round() as i32,
                    y: cy + ((-0.12 - a * d45 + b * d45) * rf).round() as i32,
                };
                let body = [
                    p(-0.22, -0.32),
                    p(0.84, -0.32),
                    p(0.84, 0.32),
                    p(-0.22, 0.32),
                ];
                let chisel = [
                    p(-0.22, -0.24),
                    p(-0.22, 0.24),
                    p(-0.58, 0.16),
                    p(-0.72, -0.18),
                ];
                let pen = CreatePen(PS_SOLID, st, color);
                let old_p = SelectObject(hdc, pen);
                let old_b = SelectObject(hdc, GetStockObject(NULL_BRUSH));
                let _ = Polygon(hdc, body.as_ptr(), 4);
                let _ = SelectObject(hdc, old_b);
                let _ = SelectObject(hdc, old_p);
                let _ = DeleteObject(pen);

                let br = CreateSolidBrush(color);
                let p1 = CreatePen(PS_SOLID, 1, color);
                let old_b2 = SelectObject(hdc, br);
                let old_p2 = SelectObject(hdc, p1);
                let _ = Polygon(hdc, chisel.as_ptr(), 4);
                let bar_t = cy + (r * 64) / 100;
                let bar_b = cy + r;
                let _ = RoundRect(hdc, cx - r, bar_t, cx + r, bar_b, 2, 2);
                let _ = SelectObject(hdc, old_b2);
                let _ = SelectObject(hdc, old_p2);
                let _ = DeleteObject(br);
                let _ = DeleteObject(p1);
            }
            Tool::Blur => {
                // 3x3 alternating mosaic checkerboard grid
                let cell = ((sz * 31) / 100).max(4);
                let grid = cell * 3;
                let gx = cx - grid / 2;
                let gy = cy - grid / 2;

                let br = CreateSolidBrush(color);
                let old_b = SelectObject(hdc, br);
                let old_p = SelectObject(hdc, GetStockObject(NULL_PEN));
                for row in 0..3 {
                    for col in 0..3 {
                        if (row + col) % 2 == 0 {
                            let l = gx + col * cell;
                            let t = gy + row * cell;
                            let _ = Rectangle(hdc, l, t, l + cell + 1, t + cell + 1);
                        }
                    }
                }
                let _ = SelectObject(hdc, old_b);
                let _ = SelectObject(hdc, old_p);
                let _ = DeleteObject(br);

                let pen = CreatePen(PS_SOLID, (st / 2).max(1), color);
                let old_p2 = SelectObject(hdc, pen);
                let old_b2 = SelectObject(hdc, GetStockObject(NULL_BRUSH));
                let _ = Rectangle(hdc, gx, gy, gx + grid, gy + grid);
                let _ = SelectObject(hdc, old_b2);
                let _ = SelectObject(hdc, old_p2);
                let _ = DeleteObject(pen);
            }
            Tool::Text => {
                // Bold crisp geometric serif T
                let bar = (st + 1).max((sz * 15) / 100);
                let half_w = (r * 84) / 100;
                let top_y = cy - (r * 82) / 100;
                let bot_y = cy + (r * 84) / 100;
                let serif_drop = (bar * 2).min((r * 52) / 100);
                let foot_hw = (r * 38) / 100;

                let br = CreateSolidBrush(color);
                let old_b = SelectObject(hdc, br);
                let old_p = SelectObject(hdc, GetStockObject(NULL_PEN));
                // Top crossbar
                let _ = Rectangle(hdc, cx - half_w, top_y, cx + half_w + 1, top_y + bar + 1);
                // Left & right top serifs
                let _ = Rectangle(hdc, cx - half_w, top_y, cx - half_w + bar + 1, top_y + serif_drop + 1);
                let _ = Rectangle(hdc, cx + half_w - bar, top_y, cx + half_w + 1, top_y + serif_drop + 1);
                // Center vertical stem
                let _ = Rectangle(hdc, cx - bar / 2, top_y, cx - bar / 2 + bar + 1, bot_y + 1);
                // Bottom serif foot
                let _ = Rectangle(hdc, cx - foot_hw, bot_y - bar, cx + foot_hw + 1, bot_y + 1);
                let _ = SelectObject(hdc, old_b);
                let _ = SelectObject(hdc, old_p);
                let _ = DeleteObject(br);
            }
            Tool::StepBadge => {
                // Crisp circle outline with geometric "1" dead-center inside
                let pen = CreatePen(PS_SOLID, st, color);
                let old_p = SelectObject(hdc, pen);
                let old_b = SelectObject(hdc, GetStockObject(NULL_BRUSH));
                let _ = Ellipse(hdc, cx - r, cy - r, cx + r, cy + r);
                let stem_t = cy - (r * 44) / 100;
                let stem_b = cy + (r * 44) / 100;
                let flag_x = cx - (r * 28) / 100;
                let flag_y = cy - (r * 16) / 100;
                let foot_w = (r * 28) / 100;
                let _ = MoveToEx(hdc, cx, stem_t, null_mut());
                let _ = LineTo(hdc, cx, stem_b);
                let _ = MoveToEx(hdc, cx, stem_t, null_mut());
                let _ = LineTo(hdc, flag_x, flag_y);
                let _ = MoveToEx(hdc, cx - foot_w, stem_b, null_mut());
                let _ = LineTo(hdc, cx + foot_w, stem_b);
                let _ = SelectObject(hdc, old_b);
                let _ = SelectObject(hdc, old_p);
                let _ = DeleteObject(pen);
            }
        }
    }
}

fn draw_undo_redo_icon(
    hdc: isize,
    is_redo: bool,
    cx: i32,
    cy: i32,
    icon_sz: i32,
    color: u32,
    stroke_px: i32,
) {
    let r = (icon_sz.max(12) / 2) as f32;
    let dir = if is_redo { -1.0f32 } else { 1.0f32 };
    let p = |fx: f32, fy: f32| Point {
        x: cx + (fx * dir * r).round() as i32,
        y: cy + (fy * r).round() as i32,
    };
    let arc = [
        p(-0.42, -0.26),
        p(0.22, -0.26),
        p(0.56, -0.14),
        p(0.76, 0.12),
        p(0.76, 0.44),
        p(0.54, 0.70),
        p(0.16, 0.78),
        p(-0.20, 0.78),
    ];
    let head = [p(-0.88, -0.26), p(-0.30, -0.74), p(-0.30, 0.22)];
    unsafe {
        let pen = CreatePen(PS_SOLID, stroke_px.max(1), color);
        let old_p = SelectObject(hdc, pen);
        let _ = Polyline(hdc, arc.as_ptr(), arc.len() as i32);
        let br = CreateSolidBrush(color);
        let p1 = CreatePen(PS_SOLID, 1, color);
        let old_b = SelectObject(hdc, br);
        let _ = SelectObject(hdc, p1);
        let _ = Polygon(hdc, head.as_ptr(), 3);
        let _ = SelectObject(hdc, old_b);
        let _ = SelectObject(hdc, old_p);
        let _ = DeleteObject(br);
        let _ = DeleteObject(p1);
        let _ = DeleteObject(pen);
    }
}

fn draw_check_icon(hdc: isize, cx: i32, cy: i32, icon_sz: i32, color: u32, stroke_px: i32) {
    let r = (icon_sz.max(10) / 2) as f32;
    let pts = [
        Point {
            x: cx + (-0.75 * r).round() as i32,
            y: cy + (0.04 * r).round() as i32,
        },
        Point {
            x: cx + (-0.18 * r).round() as i32,
            y: cy + (0.62 * r).round() as i32,
        },
        Point {
            x: cx + (0.82 * r).round() as i32,
            y: cy + (-0.56 * r).round() as i32,
        },
    ];
    unsafe {
        let pen = CreatePen(PS_SOLID, stroke_px.max(2), color);
        let old_p = SelectObject(hdc, pen);
        let _ = Polyline(hdc, pts.as_ptr(), 3);
        let _ = SelectObject(hdc, old_p);
        let _ = DeleteObject(pen);
    }
}

fn draw_close_icon(hdc: isize, cx: i32, cy: i32, icon_sz: i32, color: u32, stroke_px: i32) {
    let r = ((icon_sz.max(10) * 34) / 100).max(4);
    unsafe {
        let pen = CreatePen(PS_SOLID, stroke_px.max(2), color);
        let old_p = SelectObject(hdc, pen);
        let _ = MoveToEx(hdc, cx - r, cy - r, null_mut());
        let _ = LineTo(hdc, cx + r, cy + r);
        let _ = MoveToEx(hdc, cx + r, cy - r, null_mut());
        let _ = LineTo(hdc, cx - r, cy + r);
        let _ = SelectObject(hdc, old_p);
        let _ = DeleteObject(pen);
    }
}

fn draw_folder_icon(hdc: isize, cx: i32, cy: i32, icon_sz: i32, color: u32, stroke_px: i32) {
    let sz = icon_sz.max(12);
    let rw = (sz * 46) / 100;
    let rh = (sz * 34) / 100;
    let tab_w = (rw * 86) / 100;
    let tab_h = (rh * 44) / 100;
    let pts = [
        Point { x: cx - rw, y: cy - rh },
        Point { x: cx - rw + tab_w, y: cy - rh },
        Point { x: cx - rw + tab_w + tab_h, y: cy - rh + tab_h },
        Point { x: cx + rw, y: cy - rh + tab_h },
        Point { x: cx + rw, y: cy + rh },
        Point { x: cx - rw, y: cy + rh },
    ];
    unsafe {
        let pen = CreatePen(PS_SOLID, stroke_px.max(1), color);
        let old_p = SelectObject(hdc, pen);
        let old_b = SelectObject(hdc, GetStockObject(NULL_BRUSH));
        let _ = Polygon(hdc, pts.as_ptr(), pts.len() as i32);
        let _ = SelectObject(hdc, old_b);
        let _ = SelectObject(hdc, old_p);
        let _ = DeleteObject(pen);
    }
}

// ============================================================================
// DPI-SCALED 2-ROW FLOATING TOOLBAR LAYOUT & RENDERING
// ============================================================================

struct ToolbarLayout {
    bar_rc: Rect,
    div1_x: i32,
    div2_x: i32,
    row1_y: i32,
    row1_h: i32,
    row2_y: i32,
    row2_h: i32,
    fit_scale: f32,
    hits: Vec<ToolbarHit>,
}

const TOOLBAR_TOOLS: [Tool; 10] = [
    Tool::Select,
    Tool::Arrow,
    Tool::Line,
    Tool::Rect,
    Tool::Ellipse,
    Tool::Pen,
    Tool::Highlighter,
    Tool::Blur,
    Tool::Text,
    Tool::StepBadge,
];

fn tool_label(tool: Tool, ru: bool) -> &'static str {
    match tool {
        Tool::Select => if ru { "Двиг" } else { "Move" },
        Tool::Arrow => if ru { "Стрелка" } else { "Arrow" },
        Tool::Line => if ru { "Линия" } else { "Line" },
        Tool::Rect => if ru { "Рамка" } else { "Rect" },
        Tool::Ellipse => if ru { "Овал" } else { "Oval" },
        Tool::Pen => if ru { "Перо" } else { "Pen" },
        Tool::Highlighter => if ru { "Маркер" } else { "Mark" },
        Tool::Blur => if ru { "Блюр" } else { "Blur" },
        Tool::Text => if ru { "Текст" } else { "Text" },
        Tool::StepBadge => if ru { "Шаги" } else { "Steps" },
    }
}

fn action_specs(ru: bool) -> [(EditorAction, &'static str, i32); 9] {
    [
        (EditorAction::Copy, if ru { "Копия" } else { "Copy" }, if ru { 80 } else { 74 }),
        (EditorAction::CopyAndSave, if ru { "Коп+PNG" } else { "Copy+PNG" }, if ru { 84 } else { 86 }),
        (EditorAction::SavePng, "PNG", 48),
        (EditorAction::Pin, if ru { "Закреп" } else { "Pin" }, if ru { 62 } else { 46 }),
        (EditorAction::Ocr, "OCR", 46),
        (EditorAction::ColorPicker, if ru { "Цвет" } else { "Color" }, if ru { 50 } else { 52 }),
        (EditorAction::Delay, if ru { "3с" } else { "3s" }, 42),
        (EditorAction::OpenSnipsFolder, "", 38),
        (EditorAction::Cancel, "", 38),
    ]
}

fn toolbar_tooltip_text_with_delay(action: EditorAction, ru: bool, delay_secs: u32) -> String {
    match action {
        EditorAction::Tool(Tool::Select) => if ru {
            "[V] Двигать область / выбрать аннотацию (Del — удалить)"
        } else {
            "[V] Move region / select annotation (Del to delete)"
        }
        .into(),
        EditorAction::Tool(Tool::Text) => if ru {
            "[T] Текст (Enter — готово · Shift+Enter — перенос · Ctrl+V)"
        } else {
            "[T] Inline text (Enter — commit · Shift+Enter — newline · Ctrl+V)"
        }
        .into(),
        EditorAction::Stroke(idx) => match (ru, idx) {
            (true, 0) => "Размер: S (тонкая линия / текст 16px)",
            (true, 1) => "Размер: M (средняя линия / текст 24px)",
            (true, _) => "Размер: L (толстая линия / текст 36px)",
            (false, 0) => "Size: S (thin stroke / 16px text)",
            (false, 1) => "Size: M (medium stroke / 24px text)",
            (false, _) => "Size: L (thick stroke / 36px text)",
        }
        .into(),
        EditorAction::Delay => if ru {
            format!("[D] Задержка {delay_secs} сек перед снимком (ПКМ: 3→5→10с)")
        } else {
            format!("[D] {delay_secs}-second capture delay (RMB: 3→5→10s)")
        },
        other => toolbar_tooltip_text(other, ru).to_string(),
    }
}

fn toolbar_tooltip_text(action: EditorAction, ru: bool) -> &'static str {
    match action {
        EditorAction::Tool(Tool::Select) => {
            if ru {
                "[V] Двигать область / выбрать аннотацию (Del — удалить)"
            } else {
                "[V] Move region / select annotation (Del to delete)"
            }
        }
        EditorAction::Tool(Tool::Arrow) => {
            if ru { "[A] Стрелка (Shift — ровно 45°)" } else { "[A] Arrow (Shift — 45° snap)" }
        }
        EditorAction::Tool(Tool::Line) => {
            if ru { "[L] Линия (Shift — ровно 45°)" } else { "[L] Line (Shift — 45° snap)" }
        }
        EditorAction::Tool(Tool::Rect) => {
            if ru { "[R] Прямоугольник (Shift — квадрат)" } else { "[R] Rectangle (Shift — square)" }
        }
        EditorAction::Tool(Tool::Ellipse) => {
            if ru { "[E] Овал / круг (Shift — круг)" } else { "[E] Ellipse (Shift — circle)" }
        }
        EditorAction::Tool(Tool::Pen) => {
            if ru { "[P] Перо — свободное рисование" } else { "[P] Freehand pen" }
        }
        EditorAction::Tool(Tool::Highlighter) => {
            if ru { "[H] Маркер — полупрозрачное выделение" } else { "[H] Translucent highlighter" }
        }
        EditorAction::Tool(Tool::Blur) => {
            if ru { "[B] Размытие — скрыть приватные данные" } else { "[B] Blur / pixelate redaction" }
        }
        EditorAction::Tool(Tool::Text) => {
            if ru { "[T] Текст на снимке (Enter — готово)" } else { "[T] Inline text (Enter — commit)" }
        }
        EditorAction::Tool(Tool::StepBadge) => {
            if ru { "[N] Нумерованные шаги (1, 2, 3…)" } else { "[N] Numbered step badges (1, 2, 3…)" }
        }
        EditorAction::Undo => {
            if ru { "[Ctrl+Z] Отменить последнее действие" } else { "[Ctrl+Z] Undo last annotation" }
        }
        EditorAction::Redo => {
            if ru { "[Ctrl+Y] Повторить отменённое действие" } else { "[Ctrl+Y] Redo annotation" }
        }
        EditorAction::Color(idx) => match (ru, idx) {
            (true, 0) => "Цвет: Красный",
            (true, 1) => "Цвет: Янтарный",
            (true, 2) => "Цвет: Зелёный",
            (true, 3) => "Цвет: Голубой",
            (true, 4) => "Цвет: Синий",
            (true, 5) => "Цвет: Белый",
            (true, _) => "Цвет: Тёмный",
            (false, 0) => "Color: Red",
            (false, 1) => "Color: Amber",
            (false, 2) => "Color: Green",
            (false, 3) => "Color: Cyan",
            (false, 4) => "Color: Blue",
            (false, 5) => "Color: White",
            (false, _) => "Color: Dark",
        },
        EditorAction::Stroke(idx) => match (ru, idx) {
            (true, 0) => "Толщина линии: S (тонкая)",
            (true, 1) => "Толщина линии: M (средняя)",
            (true, _) => "Толщина линии: L (толстая)",
            (false, 0) => "Stroke thickness: S (thin)",
            (false, 1) => "Stroke thickness: M (medium)",
            (false, _) => "Stroke thickness: L (thick)",
        },
        EditorAction::Copy => {
            if ru { "[Enter / Ctrl+C] Скопировать в буфер обмена" } else { "[Enter / Ctrl+C] Copy snip to clipboard" }
        }
        EditorAction::CopyAndSave => {
            if ru { "[Ctrl+Shift+C] Скопировать и сохранить PNG" } else { "[Ctrl+Shift+C] Copy & save PNG" }
        }
        EditorAction::SavePng => {
            if ru { "[Ctrl+S] Сохранить снимок в PNG" } else { "[Ctrl+S] Save snip as PNG" }
        }
        EditorAction::Pin => {
            if ru { "[Ctrl+P] Закрепить снимок поверх окон" } else { "[Ctrl+P] Pin snip on top of windows" }
        }
        EditorAction::Ocr => {
            if ru { "[O] Распознать текст с картинки (OCR)" } else { "[O] Extract text from region (OCR)" }
        }
        EditorAction::ColorPicker => {
            if ru { "[C] Пипетка цвета (HEX / RGB / HSL)" } else { "[C] Color picker loupe (HEX / RGB / HSL)" }
        }
        EditorAction::Delay => {
            if ru { "[D] Задержка 3 сек перед снимком" } else { "[D] 3-second capture delay" }
        }
        EditorAction::OpenSnipsFolder => {
            if ru {
                "[F] Открыть папку снимков (Pictures\\RustWin Snips)"
            } else {
                "[F] Open snips folder (Pictures\\RustWin Snips)"
            }
        }
        EditorAction::Cancel => {
            if ru { "[Esc] Отменить и закрыть редактор" } else { "[Esc] Cancel and close editor" }
        }
    }
}

fn compute_tooltip_rect(
    hit_rc: Rect,
    bar_rc: Rect,
    tip_w: i32,
    tip_h: i32,
    scr_w: i32,
    scr_h: i32,
    dpi: u32,
) -> Rect {
    let margin = scale_px(8, dpi);
    let gap = scale_px(6, dpi);
    let w = tip_w.min((scr_w - margin * 2).max(80));
    let center_x = (hit_rc.left + hit_rc.right) / 2;
    let x = (center_x - w / 2).clamp(margin, (scr_w - w - margin).max(margin));
    let y = if bar_rc.bottom + gap + tip_h <= scr_h - margin {
        bar_rc.bottom + gap
    } else {
        (bar_rc.top - gap - tip_h).max(margin)
    };
    Rect::new(x, y, w, tip_h)
}

fn compute_toolbar_layout(sel: Rect, scr_w: i32, scr_h: i32, dpi: u32, ru: bool) -> ToolbarLayout {
    let acts = action_specs(ru);

    // Compute natural (unshrunk) bar width from exact DPI-scaled Row 1 & Row 2 element sums.
    let measure = |fit: f32| -> (i32, i32, i32, i32, i32, i32) {
        let pad_x = scale_px_fit(12, dpi, fit);
        let tile_w = scale_px_fit(62, dpi, fit);
        let ur_w = scale_px_fit(58, dpi, fit);
        let gap = scale_px_fit(5, dpi, fit);
        let div_sp = scale_px_fit(14, dpi, fit);

        let tools_w = tile_w * (TOOLBAR_TOOLS.len() as i32) + gap * (TOOLBAR_TOOLS.len() as i32 - 1);
        let ur_w_tot = ur_w * 2 + gap;
        let r1_w = tools_w + div_sp + ur_w_tot;

        let sw_slot = scale_px_fit(28, dpi, fit);
        let sw_gap = scale_px_fit(4, dpi, fit);
        let grp_gap = scale_px_fit(8, dpi, fit);
        let th_w_btn = scale_px_fit(34, dpi, fit);
        let th_gap = scale_px_fit(4, dpi, fit);
        let act_gap = scale_px_fit(5, dpi, fit);

        let sw_w = sw_slot * 7 + sw_gap * 6;
        let th_w = th_w_btn * 3 + th_gap * 2;
        let r2_left = sw_w + grp_gap + th_w;
        let act_w: i32 = acts.iter().map(|a| scale_px_fit(a.2, dpi, fit)).sum::<i32>()
            + act_gap * (acts.len() as i32 - 1);
        let r2_w = r2_left + div_sp + act_w;
        let bar_w = r1_w.max(r2_w) + pad_x * 2;
        (bar_w, tools_w, ur_w_tot, r2_left, act_w, pad_x)
    };

    let margin = scale_px(8, dpi);
    let max_bar_w = (scr_w - margin * 2).max(320);
    let (nat_w, _, _, _, _, _) = measure(1.0);
    let fit_scale = if nat_w > max_bar_w {
        (max_bar_w as f32 / nat_w as f32).clamp(0.45, 1.0)
    } else {
        1.0
    };
    let (mut bar_w, tools_w, ur_w_tot, r2_left, act_w, pad_x) = measure(fit_scale);
    // Guard against rounding overshoot when clamped on ultra-narrow displays
    if fit_scale < 1.0 && bar_w > max_bar_w {
        let adjusted = (fit_scale * (max_bar_w as f32 / bar_w as f32)).clamp(0.40, 1.0);
        let m = measure(adjusted);
        bar_w = m.0;
        let pad_y = scale_px(10, dpi);
        let row1_h = scale_px(52, dpi);
        let row_gap = scale_px(10, dpi);
        let row2_h = scale_px(46, dpi);
        let bar_h = pad_y * 2 + row1_h + row_gap + row2_h;
        return build_toolbar_layout_with_fit(sel, scr_w, scr_h, dpi, ru, adjusted, bar_w, bar_h);
    }

    let pad_y = scale_px(10, dpi);
    let row1_h = scale_px(52, dpi);
    let row_gap = scale_px(10, dpi);
    let row2_h = scale_px(46, dpi);
    let bar_h = pad_y * 2 + row1_h + row_gap + row2_h;
    let _ = (tools_w, ur_w_tot, r2_left, act_w, pad_x);
    build_toolbar_layout_with_fit(sel, scr_w, scr_h, dpi, ru, fit_scale, bar_w, bar_h)
}

#[allow(clippy::too_many_arguments)]
fn build_toolbar_layout_with_fit(
    sel: Rect,
    scr_w: i32,
    scr_h: i32,
    dpi: u32,
    ru: bool,
    fit: f32,
    bar_w: i32,
    bar_h: i32,
) -> ToolbarLayout {
    let bar_rc = compute_toolbar_rect_dpi(sel, bar_w, bar_h, scr_w, scr_h, dpi);
    let pad_x = scale_px_fit(12, dpi, fit);
    let pad_y = scale_px(10, dpi);
    let row1_h = scale_px(52, dpi);
    let row_gap = scale_px(10, dpi);
    let row2_h = scale_px(46, dpi);
    let row1_y = bar_rc.top + pad_y;
    let row2_y = row1_y + row1_h + row_gap;

    let mut hits = Vec::with_capacity(32);

    // Row 1: 10 Tool tiles on left + Undo/Redo right-aligned
    let tile_w = scale_px_fit(62, dpi, fit);
    let ur_w = scale_px_fit(58, dpi, fit);
    let gap = scale_px_fit(5, dpi, fit);
    let mut x = bar_rc.left + pad_x;
    for tool in TOOLBAR_TOOLS {
        hits.push(ToolbarHit {
            rect: Rect::new(x, row1_y, tile_w, row1_h),
            action: EditorAction::Tool(tool),
        });
        x += tile_w + gap;
    }
    let tools_right = x - gap;
    let ur_total_w = ur_w * 2 + gap;
    let ur_left = bar_rc.right - pad_x - ur_total_w;
    let div1_x = (tools_right + ur_left) / 2;
    hits.push(ToolbarHit {
        rect: Rect::new(ur_left, row1_y, ur_w, row1_h),
        action: EditorAction::Undo,
    });
    hits.push(ToolbarHit {
        rect: Rect::new(ur_left + ur_w + gap, row1_y, ur_w, row1_h),
        action: EditorAction::Redo,
    });

    // Row 2: 7 Swatches + 3 Thickness buttons on left + 9 Action Pills right-aligned
    let sw_slot = scale_px_fit(28, dpi, fit);
    let sw_gap = scale_px_fit(4, dpi, fit);
    let sw_y = row2_y + (row2_h - sw_slot) / 2;
    let mut sx = bar_rc.left + pad_x;
    for i in 0..COLOR_SWATCHES.len() {
        hits.push(ToolbarHit {
            rect: Rect::new(sx, sw_y, sw_slot, sw_slot),
            action: EditorAction::Color(i),
        });
        sx += sw_slot + sw_gap;
    }
    sx = sx - sw_gap + scale_px_fit(8, dpi, fit);

    let th_w = scale_px_fit(34, dpi, fit);
    let th_h = scale_px(38, dpi);
    let th_gap = scale_px_fit(4, dpi, fit);
    let th_y = row2_y + (row2_h - th_h) / 2;
    for i in 0..STROKE_SIZES.len() {
        hits.push(ToolbarHit {
            rect: Rect::new(sx, th_y, th_w, th_h),
            action: EditorAction::Stroke(i),
        });
        sx += th_w + th_gap;
    }
    let r2_left_right = sx - th_gap;

    let acts = action_specs(ru);
    let act_gap = scale_px_fit(5, dpi, fit);
    let pill_h = scale_px(38, dpi);
    let pill_y = row2_y + (row2_h - pill_h) / 2;
    let act_widths: Vec<i32> = acts.iter().map(|a| scale_px_fit(a.2, dpi, fit)).collect();
    let act_total_w: i32 = act_widths.iter().sum::<i32>() + act_gap * (acts.len() as i32 - 1);
    let act_left = bar_rc.right - pad_x - act_total_w;
    let div2_x = (r2_left_right + act_left) / 2;

    let mut ax = act_left;
    for (idx, &(act, _, _)) in acts.iter().enumerate() {
        let bw = act_widths[idx];
        hits.push(ToolbarHit {
            rect: Rect::new(ax, pill_y, bw, pill_h),
            action: act,
        });
        ax += bw + act_gap;
    }

    ToolbarLayout {
        bar_rc,
        div1_x,
        div2_x,
        row1_y,
        row1_h,
        row2_y,
        row2_h,
        fit_scale: fit,
        hits,
    }
}

fn draw_vertical_divider(hdc: isize, x: i32, top: i32, bottom: i32, width: i32, color: u32) {
    unsafe {
        let pen = CreatePen(PS_SOLID, width.max(1), color);
        let old_p = SelectObject(hdc, pen);
        let _ = MoveToEx(hdc, x, top, null_mut());
        let _ = LineTo(hdc, x, bottom);
        let _ = SelectObject(hdc, old_p);
        let _ = DeleteObject(pen);
    }
}

fn paint_floating_toolbar(hdc: isize, st: &mut EditorState, sel: Rect) {
    let ru = st.ru;
    let dpi = st.dpi;
    let pal = st.pal;
    let layout = compute_toolbar_layout(sel, st.width, st.height, dpi, ru);
    let bar_rc = layout.bar_rc;
    let bw_1 = scale_px(1, dpi);
    let bar_rad = scale_px(12, dpi);
    let btn_rad = scale_px(8, dpi);

    // Subtle dark outer halo so the toolbar pops cleanly even over dark screenshots
    let halo = Rect {
        left: bar_rc.left - bw_1,
        top: bar_rc.top - bw_1,
        right: bar_rc.right + bw_1,
        bottom: bar_rc.bottom + bw_1,
    };
    draw_box(hdc, halo, pal.shadow, pal.shadow, bar_rad + bw_1, bw_1);
    draw_box(hdc, bar_rc, pal.bg_bar, pal.bar_border, bar_rad, bw_1);

    // Vertical dividers for Row 1 and Row 2
    let div_pad = scale_px(6, dpi);
    draw_vertical_divider(hdc, layout.div1_x, layout.row1_y + div_pad, layout.row1_y + layout.row1_h - div_pad, bw_1, pal.bar_border);
    draw_vertical_divider(hdc, layout.div2_x, layout.row2_y + div_pad, layout.row2_y + layout.row2_h - div_pad, bw_1, pal.bar_border);

    let icon_sz = scale_px_fit(20, dpi, layout.fit_scale);
    let stroke_px = scale_px(2, dpi);
    let can_undo = !st.stack.items.is_empty();
    let can_redo = !st.stack.redo.is_empty();
    let acts = action_specs(ru);

    for hit in &layout.hits {
        let rc = hit.rect;
        let hov = rc.contains(st.hover_pt.x, st.hover_pt.y);
        match hit.action {
            EditorAction::Tool(tool) => {
                let active = st.tool == tool;
                let fill = if active { pal.btn_act } else if hov { pal.btn_hov } else { pal.btn_bg };
                let border = if active { pal.btn_act } else if hov { pal.sel_border } else { pal.bar_border };
                let fg = if active { pal.btn_act_ink } else { pal.text };
                draw_box(hdc, rc, fill, border, btn_rad, bw_1);

                let cx = (rc.left + rc.right) / 2;
                let cy = rc.top + scale_px(18, dpi);
                draw_tool_icon(hdc, tool, cx, cy, icon_sz, fg, stroke_px);

                let lbl_rc = Rect {
                    left: rc.left + 2,
                    top: rc.top + scale_px(30, dpi),
                    right: rc.right - 2,
                    bottom: rc.bottom - scale_px(3, dpi),
                };
                draw_label(hdc, st.font_small, fg, tool_label(tool, ru), lbl_rc);
            }
            EditorAction::Undo | EditorAction::Redo => {
                let is_redo = hit.action == EditorAction::Redo;
                let enabled = if is_redo { can_redo } else { can_undo };
                let fill = if enabled && hov { pal.btn_hov } else { pal.btn_bg };
                let border = if enabled && hov { pal.sel_border } else { pal.bar_border };
                let fg = if enabled { pal.text } else { pal.muted };
                draw_box(hdc, rc, fill, border, btn_rad, bw_1);

                let cx = (rc.left + rc.right) / 2;
                let cy = rc.top + scale_px(18, dpi);
                draw_undo_redo_icon(hdc, is_redo, cx, cy, icon_sz, fg, stroke_px);

                let lbl = if is_redo {
                    if ru { "Повтор" } else { "Redo" }
                } else if ru {
                    "Отмена"
                } else {
                    "Undo"
                };
                let lbl_rc = Rect {
                    left: rc.left + 2,
                    top: rc.top + scale_px(30, dpi),
                    right: rc.right - 2,
                    bottom: rc.bottom - scale_px(3, dpi),
                };
                draw_label(hdc, st.font_small, fg, lbl, lbl_rc);
            }
            EditorAction::Color(idx) => {
                let (r, g, b) = COLOR_SWATCHES[idx];
                let selected = st.color_idx == idx;
                let cx = (rc.left + rc.right) / 2;
                let cy = (rc.top + rc.bottom) / 2;
                let slot_r = rc.width().min(rc.height()) / 2;
                unsafe {
                    if selected {
                        // Crisp 2.5px-scaled contrasting outer ring + inner gap + vivid color core
                        let ring_w = ((2.5 * (dpi.max(96) as f32 / 96.0)).round() as i32).max(2);
                        let outer_r = (slot_r - ring_w / 2).max(4);
                        let ring_pen = CreatePen(PS_SOLID, ring_w, pal.swatch_ring);
                        let bg_br = CreateSolidBrush(pal.bg_bar);
                        let old_p = SelectObject(hdc, ring_pen);
                        let old_b = SelectObject(hdc, bg_br);
                        let _ = Ellipse(hdc, cx - outer_r, cy - outer_r, cx + outer_r, cy + outer_r);
                        let _ = SelectObject(hdc, old_b);
                        let _ = SelectObject(hdc, old_p);
                        let _ = DeleteObject(ring_pen);
                        let _ = DeleteObject(bg_br);

                        let inner_gap = scale_px(2, dpi);
                        let core_r = (slot_r - ring_w - inner_gap).max(3);
                        let core_br = CreateSolidBrush(rgb(r, g, b));
                        let core_pen = CreatePen(PS_SOLID, 1, rgb(r, g, b));
                        let old_b2 = SelectObject(hdc, core_br);
                        let old_p2 = SelectObject(hdc, core_pen);
                        let _ = Ellipse(hdc, cx - core_r, cy - core_r, cx + core_r, cy + core_r);
                        let _ = SelectObject(hdc, old_b2);
                        let _ = SelectObject(hdc, old_p2);
                        let _ = DeleteObject(core_br);
                        let _ = DeleteObject(core_pen);
                    } else {
                        let dot_r = (scale_px_fit(13, dpi, layout.fit_scale)).min(slot_r - 1).max(4);
                        let border_col = if hov { pal.text } else { pal.swatch_idle_border };
                        let br = CreateSolidBrush(rgb(r, g, b));
                        let pen = CreatePen(PS_SOLID, if hov { stroke_px } else { bw_1 }, border_col);
                        let old_b = SelectObject(hdc, br);
                        let old_p = SelectObject(hdc, pen);
                        let _ = Ellipse(hdc, cx - dot_r, cy - dot_r, cx + dot_r, cy + dot_r);
                        let _ = SelectObject(hdc, old_b);
                        let _ = SelectObject(hdc, old_p);
                        let _ = DeleteObject(br);
                        let _ = DeleteObject(pen);
                    }
                }
            }
            EditorAction::Stroke(idx) => {
                let active = st.stroke_idx == idx;
                let fill = if active { pal.btn_act } else if hov { pal.btn_hov } else { pal.btn_bg };
                let border = if active { pal.btn_act } else if hov { pal.sel_border } else { pal.bar_border };
                let dot_col = if active { pal.btn_act_ink } else { pal.text };
                draw_box(hdc, rc, fill, border, btn_rad, bw_1);

                // Upper half: filled circle proportional to thickness (`S / M / L`)
                let logical_d = match idx {
                    0 => 5,
                    1 => 9,
                    _ => 13,
                };
                let dot_r = (scale_px_fit(logical_d, dpi, layout.fit_scale) / 2).max(2);
                let cx = (rc.left + rc.right) / 2;
                let cy = rc.top + scale_px(12, dpi);
                unsafe {
                    let br = CreateSolidBrush(dot_col);
                    let pen = CreatePen(PS_SOLID, 1, dot_col);
                    let old_b = SelectObject(hdc, br);
                    let old_p = SelectObject(hdc, pen);
                    let _ = Ellipse(hdc, cx - dot_r, cy - dot_r, cx + dot_r + 1, cy + dot_r + 1);
                    let _ = SelectObject(hdc, old_b);
                    let _ = SelectObject(hdc, old_p);
                    let _ = DeleteObject(br);
                    let _ = DeleteObject(pen);
                }

                // Lower half: crisp `"S"`, `"M"`, `"L"` text label
                let lbl_rc = Rect {
                    left: rc.left + 1,
                    top: rc.top + scale_px(21, dpi),
                    right: rc.right - 1,
                    bottom: rc.bottom - scale_px(2, dpi),
                };
                draw_label(hdc, st.font_small, dot_col, STROKE_SIZES[idx].1, lbl_rc);
            }
            EditorAction::Copy => {
                let fill = if hov { pal.green_hov } else { pal.green };
                draw_box(hdc, rc, fill, pal.green, btn_rad, bw_1);
                let chk_sz = scale_px_fit(13, dpi, layout.fit_scale);
                let pad = scale_px_fit(8, dpi, layout.fit_scale);
                let chk_cx = rc.left + pad + chk_sz / 2;
                let chk_cy = (rc.top + rc.bottom) / 2;
                draw_check_icon(hdc, chk_cx, chk_cy, chk_sz, pal.green_ink, stroke_px);
                let lbl = acts[0].1;
                let trc = Rect {
                    left: rc.left + pad + chk_sz + scale_px_fit(3, dpi, layout.fit_scale),
                    top: rc.top,
                    right: rc.right - scale_px_fit(4, dpi, layout.fit_scale),
                    bottom: rc.bottom,
                };
                draw_label(hdc, st.font_btn, pal.green_ink, lbl, trc);
            }
            EditorAction::CopyAndSave => {
                let lbl = acts
                    .iter()
                    .find(|a| a.0 == EditorAction::CopyAndSave)
                    .map_or("", |a| a.1);
                let fill = if hov { pal.cyan_hov } else { pal.cyan_bg };
                draw_box(hdc, rc, fill, pal.cyan_border, btn_rad, bw_1);
                draw_label(hdc, st.font_btn, pal.cyan_text, lbl, rc);
            }
            EditorAction::OpenSnipsFolder => {
                let fill = if hov { pal.btn_hov } else { pal.btn_bg };
                let border = if hov { pal.sel_border } else { pal.bar_border };
                draw_box(hdc, rc, fill, border, btn_rad, bw_1);
                let cx = (rc.left + rc.right) / 2;
                let cy = (rc.top + rc.bottom) / 2;
                let ico_sz = scale_px_fit(18, dpi, layout.fit_scale);
                draw_folder_icon(hdc, cx, cy, ico_sz, pal.btn_act, stroke_px);
            }
            EditorAction::Cancel => {
                let fill = if hov { pal.cancel_hov } else { pal.cancel_bg };
                draw_box(hdc, rc, fill, pal.coral, btn_rad, bw_1);
                let cx = (rc.left + rc.right) / 2;
                let cy = (rc.top + rc.bottom) / 2;
                let close_sz = scale_px_fit(18, dpi, layout.fit_scale);
                draw_close_icon(hdc, cx, cy, close_sz, pal.coral, stroke_px);
            }
            EditorAction::SavePng
            | EditorAction::Pin
            | EditorAction::Ocr
            | EditorAction::ColorPicker => {
                let lbl = acts
                    .iter()
                    .find(|a| a.0 == hit.action)
                    .map_or("", |a| a.1);
                let fill = if hov { pal.btn_hov } else { pal.btn_bg };
                let border = if hov { pal.sel_border } else { pal.bar_border };
                draw_box(hdc, rc, fill, border, btn_rad, bw_1);
                draw_label(hdc, st.font_btn, pal.text, lbl, rc);
            }
            EditorAction::Delay => {
                let lbl = if ru {
                    format!("{}с", st.delay_secs)
                } else {
                    format!("{}s", st.delay_secs)
                };
                let fill = if hov { pal.btn_hov } else { pal.btn_bg };
                let border = if hov { pal.sel_border } else { pal.bar_border };
                draw_box(hdc, rc, fill, border, btn_rad, bw_1);
                draw_label(hdc, st.font_btn, pal.text, &lbl, rc);
            }
        }
    }

    // Lightweight floating hover tooltip pill below/above the toolbar for every tool/button
    if let Some(hov_hit) = layout
        .hits
        .iter()
        .rev()
        .find(|h| h.rect.contains(st.hover_pt.x, st.hover_pt.y))
    {
        let tip = toolbar_tooltip_text_with_delay(hov_hit.action, ru, st.delay_secs);
        let tip_w_u16 = to_wide_nul(&tip);
        let mut sz = Size::default();
        unsafe {
            let old_f = SelectObject(hdc, st.font_small);
            let _ = GetTextExtentPoint32W(
                hdc,
                tip_w_u16.as_ptr(),
                (tip_w_u16.len().saturating_sub(1)) as i32,
                &mut sz,
            );
            let _ = SelectObject(hdc, old_f);
        }
        let tip_w = sz.cx + scale_px(22, dpi);
        let tip_h = scale_px(28, dpi);
        let tip_rc = compute_tooltip_rect(hov_hit.rect, bar_rc, tip_w, tip_h, st.width, st.height, dpi);
        let tip_rad = scale_px(8, dpi);
        let tip_halo = Rect {
            left: tip_rc.left - bw_1,
            top: tip_rc.top - bw_1,
            right: tip_rc.right + bw_1,
            bottom: tip_rc.bottom + bw_1,
        };
        draw_box(hdc, tip_halo, pal.shadow, pal.shadow, tip_rad + bw_1, bw_1);
        draw_box(hdc, tip_rc, pal.bg_bar, pal.sel_border, tip_rad, bw_1);
        draw_label(hdc, st.font_small, pal.text, &tip, tip_rc);
    }

    st.hits = layout.hits;
}

fn draw_crosshair_and_loupe(hdc: isize, st: &EditorState) {
    let w = st.width.max(1);
    let h = st.height.max(1);
    let px = st.hover_pt.x;
    let py = st.hover_pt.y;
    if px < 0 || py < 0 || px >= w || py >= h {
        return;
    }
    let dpi = st.dpi;
    let pal = st.pal;
    let bw_1 = scale_px(1, dpi);
    let gap = scale_px(10, dpi);

    unsafe {
        // 1. Full-viewport ShareX precision crosshair lines (with clear center gap)
        let cross_pen = CreatePen(PS_DOT, 1, pal.sel_border);
        let old_p = SelectObject(hdc, cross_pen);
        SetBkMode(hdc, TRANSPARENT);
        if py - gap > 0 {
            let _ = MoveToEx(hdc, px, 0, null_mut());
            let _ = LineTo(hdc, px, py - gap);
        }
        if py + gap < h {
            let _ = MoveToEx(hdc, px, py + gap, null_mut());
            let _ = LineTo(hdc, px, h);
        }
        if px - gap > 0 {
            let _ = MoveToEx(hdc, 0, py, null_mut());
            let _ = LineTo(hdc, px - gap, py);
        }
        if px + gap < w {
            let _ = MoveToEx(hdc, px + gap, py, null_mut());
            let _ = LineTo(hdc, w, py);
        }
        let _ = SelectObject(hdc, old_p);
        let _ = DeleteObject(cross_pen);

        // 2. Magnified 9x9 pixel zoom loupe card (auto-flipped away from viewport edges)
        let cell = scale_px(LOUPE_CELL_LOGICAL, dpi);
        let grid_sz = cell * LOUPE_GRID;
        let pad = scale_px(8, dpi);
        let info_h = scale_px(48, dpi);
        let info_gap = scale_px(6, dpi);
        let card_w = (grid_sz + pad * 2).max(scale_px(184, dpi));
        let card_h = pad + grid_sz + info_gap + info_h + pad;
        let offset = scale_px(24, dpi);
        let margin = scale_px(12, dpi);

        let mut lx = px + offset;
        if lx + card_w > w - margin {
            lx = px - offset - card_w;
        }
        lx = lx.clamp(margin, (w - card_w - margin).max(margin));

        let mut ly = py + offset;
        if ly + card_h > h - margin {
            ly = py - offset - card_h;
        }
        ly = ly.clamp(margin, (h - card_h - margin).max(margin));

        let card_rc = Rect::new(lx, ly, card_w, card_h);
        let rad = scale_px(10, dpi);
        let halo = Rect {
            left: card_rc.left - bw_1,
            top: card_rc.top - bw_1,
            right: card_rc.right + bw_1,
            bottom: card_rc.bottom + bw_1,
        };
        draw_box(hdc, halo, pal.shadow, pal.shadow, rad + bw_1, bw_1);
        draw_box(hdc, card_rc, pal.bg_bar, pal.sel_border, rad, bw_1);

        let gx = lx + (card_w - grid_sz) / 2;
        let gy = ly + pad;
        let patch = extract_loupe_9x9_bgra(st.bright.as_slice(), w as u32, h as u32, px, py);
        let bmi = BitmapInfo {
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
        let _ = SetStretchBltMode(hdc, COLORONCOLOR);
        let _ = StretchDIBits(
            hdc,
            gx,
            gy,
            grid_sz,
            grid_sz,
            0,
            0,
            LOUPE_GRID,
            LOUPE_GRID,
            patch.as_ptr().cast(),
            &bmi,
            DIB_RGB_COLORS,
            SRCCOPY,
        );

        // Subtle pixel grid + crisp center pixel reticle
        let grid_pen = CreatePen(PS_SOLID, 1, pal.loupe_grid);
        let old_gp = SelectObject(hdc, grid_pen);
        for i in 1..LOUPE_GRID {
            let ox = gx + i * cell;
            let oy = gy + i * cell;
            let _ = MoveToEx(hdc, ox, gy, null_mut());
            let _ = LineTo(hdc, ox, gy + grid_sz);
            let _ = MoveToEx(hdc, gx, oy, null_mut());
            let _ = LineTo(hdc, gx + grid_sz, oy);
        }
        let _ = SelectObject(hdc, old_gp);
        let _ = DeleteObject(grid_pen);

        let border_pen = CreatePen(PS_SOLID, bw_1, pal.bar_border);
        let old_bp = SelectObject(hdc, border_pen);
        let old_bb = SelectObject(hdc, GetStockObject(NULL_BRUSH));
        let _ = Rectangle(hdc, gx, gy, gx + grid_sz, gy + grid_sz);
        let _ = SelectObject(hdc, old_bb);
        let _ = SelectObject(hdc, old_bp);
        let _ = DeleteObject(border_pen);

        let half = LOUPE_GRID / 2;
        let cx0 = gx + half * cell;
        let cy0 = gy + half * cell;
        let ret_pen = CreatePen(PS_SOLID, scale_px(2, dpi), pal.btn_act);
        let old_rp = SelectObject(hdc, ret_pen);
        let old_rb = SelectObject(hdc, GetStockObject(NULL_BRUSH));
        let _ = Rectangle(hdc, cx0, cy0, cx0 + cell + 1, cy0 + cell + 1);
        let _ = SelectObject(hdc, old_rb);
        let _ = SelectObject(hdc, old_rp);
        let _ = DeleteObject(ret_pen);

        // Color swatch + #RRGGBB + (X, Y) + W × H px readout
        let (r, g, b) = sample_pixel_rgb(st.bright.as_slice(), w as u32, h as u32, px, py);
        let info_y = gy + grid_sz + info_gap;
        let row_h = info_h / 2;
        let sw_sz = scale_px(16, dpi);
        let sw_rc = Rect::new(lx + pad, info_y + (row_h - sw_sz) / 2, sw_sz, sw_sz);
        draw_box(hdc, sw_rc, rgb(r, g, b), pal.text, scale_px(4, dpi), bw_1);

        let hex_txt = format!("#{:02X}{:02X}{:02X}", r, g, b);
        let hex_rc = Rect {
            left: sw_rc.right + scale_px(6, dpi),
            top: info_y,
            right: card_rc.right - pad,
            bottom: info_y + row_h,
        };
        let old_f = SelectObject(hdc, st.font_mono);
        SetBkMode(hdc, TRANSPARENT);
        SetTextColor(hdc, pal.text);
        let hex_w = to_wide_nul(&hex_txt);
        let mut hrc = hex_rc;
        let _ = DrawTextW(
            hdc,
            hex_w.as_ptr(),
            (hex_w.len().saturating_sub(1)) as i32,
            &mut hrc,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
        );
        let _ = SelectObject(hdc, old_f);

        let dim_txt = if let Some(sel) = st.selection {
            format!("({}, {}) · {}×{}", st.vx + px, st.vy + py, sel.width(), sel.height())
        } else if let Some(hw) = st.hover_window {
            format!("({}, {}) · {}×{}", st.vx + px, st.vy + py, hw.width(), hw.height())
        } else {
            format!("X:{} Y:{}", st.vx + px, st.vy + py)
        };
        let dim_rc = Rect {
            left: lx + pad,
            top: info_y + row_h,
            right: card_rc.right - pad,
            bottom: info_y + info_h,
        };
        draw_label(hdc, st.font_small, pal.muted, &dim_txt, dim_rc);
    }
}

fn paint_editor_to_surface(st: &mut EditorState) {
    st.hits.clear();
    let w = st.width.max(1);
    let h = st.height.max(1);
    let wu = w as usize;
    let hu = h as usize;
    let dpi = st.dpi;
    let pal = st.pal;
    let bw_1 = scale_px(1, dpi);

    unsafe {
        // Ensure prior frame GDI commands on `st.back.dc` have completed before direct CPU pixel writes.
        let _ = GdiFlush();

        // 1. Copy pre-dimmed desktop into persistent backbuffer (zero alloc, ~1 ms on 4K)
        st.back.as_mut_slice().copy_from_slice(st.dim.as_slice());

        let hdc = st.back.dc;

        // 2. Selection cutout + zero-alloc direct annotations + 8 handles + W×H badge + floating toolbar
        if let Some(sel) = st.selection
            && sel.width() >= 4
            && sel.height() >= 4
        {
            copy_rect_into_surface(st.bright.as_slice(), st.back.as_mut_slice(), wu, hu, sel);

            // Software pixel annotations (Blur/Highlighter) directly in-place on `st.back`, clipped to `sel`
            let pix_blk = scale_px(PIXELATE_BLOCK as i32, dpi) as usize;
            let mut has_vector = st.text_edit.is_some();
            {
                let back_slice = st.back.as_mut_slice();
                for ann in st.stack.items.iter().chain(st.in_progress.as_ref()) {
                    match ann {
                        Annotation::Blur { rect } => {
                            if let Some(clipped) = intersect_rect(*rect, sel) {
                                pixelate_bgra_region(back_slice, w as u32, h as u32, clipped, pix_blk);
                            }
                        }
                        Annotation::Highlighter { points, color, width } => {
                            let rad = scale_px(i32::from(*width) * 3, dpi);
                            blend_highlighter_stroke_clipped(
                                back_slice,
                                w as u32,
                                h as u32,
                                points,
                                Point { x: 0, y: 0 },
                                sel,
                                *color,
                                rad,
                                110,
                            );
                        }
                        _ => {
                            has_vector = true;
                        }
                    }
                }
            }

            // GDI vector + ClearType text annotations directly onto `st.back.dc`, clipped to `sel`
            if has_vector {
                let active_txt = st.text_edit.as_ref().map(|ed| ActiveTextPreview {
                    pos: ed.pos,
                    text: ed.text.as_str(),
                    color: st.color(),
                    size_idx: st.stroke_idx,
                    caret_byte: ed.caret,
                });
                let saved = SaveDC(hdc);
                if saved != 0 {
                    let _ = IntersectClipRect(hdc, sel.left, sel.top, sel.right, sel.bottom);
                }
                draw_vector_annotations_gdi(
                    hdc,
                    &st.stack.items,
                    st.in_progress.as_ref(),
                    Point { x: 0, y: 0 },
                    st.font_text,
                    st.font_badge,
                    dpi,
                    active_txt,
                );
                if saved != 0 {
                    let _ = RestoreDC(hdc, saved);
                }
            }

            // Crisp dashed accent outline around selected annotation (Select tool only, never exported)
            if st.tool == Tool::Select
                && let Some(sel_idx) = st.selected_ann
                && let Some(ann) = st.stack.items.get(sel_idx)
            {
                let pad = scale_px(4, dpi);
                let b = annotation_bounds(ann, dpi);
                let bx0 = (b.left - pad).max(sel.left);
                let by0 = (b.top - pad).max(sel.top);
                let bx1 = (b.right + pad).min(sel.right);
                let by1 = (b.bottom + pad).min(sel.bottom);
                if bx1 > bx0 + 2 && by1 > by0 + 2 {
                    SetBkMode(hdc, TRANSPARENT);
                    let old_b = SelectObject(hdc, GetStockObject(NULL_BRUSH));
                    let dark_pen = CreatePen(PS_SOLID, scale_px(1, dpi), pal.shadow);
                    let old_p = SelectObject(hdc, dark_pen);
                    let _ = Rectangle(hdc, bx0 - 1, by0 - 1, bx1 + 1, by1 + 1);
                    let dash_pen = CreatePen(PS_DASH, 1, pal.btn_act);
                    let _ = SelectObject(hdc, dash_pen);
                    let _ = Rectangle(hdc, bx0, by0, bx1, by1);
                    let _ = SelectObject(hdc, old_p);
                    let _ = SelectObject(hdc, old_b);
                    let _ = DeleteObject(dash_pen);
                    let _ = DeleteObject(dark_pen);
                }
            }

            // Crisp DPI-scaled selection outline
            let pen = CreatePen(PS_SOLID, scale_px(2, dpi), pal.sel_border);
            let old_p = SelectObject(hdc, pen);
            let old_b = SelectObject(hdc, GetStockObject(NULL_BRUSH));
            let _ = Rectangle(hdc, sel.left, sel.top, sel.right, sel.bottom);
            let _ = SelectObject(hdc, old_b);
            let _ = SelectObject(hdc, old_p);
            let _ = DeleteObject(pen);

            // 8 DPI-scaled resize handles (`scale_px(10, dpi)` squares!)
            if !matches!(st.drag, DragMode::CreatingSelection { .. }) {
                let h_sz = scale_px(10, dpi);
                let h_half = h_sz / 2;
                let br_h = CreateSolidBrush(rgb(255, 255, 255));
                let pen_h = CreatePen(PS_SOLID, bw_1, rgb(15, 23, 42));
                let old_b = SelectObject(hdc, br_h);
                let old_p = SelectObject(hdc, pen_h);
                for hdl in ALL_HANDLES {
                    let c = handle_center(sel, hdl);
                    let _ = Rectangle(
                        hdc,
                        c.x - h_half,
                        c.y - h_half,
                        c.x - h_half + h_sz,
                        c.y - h_half + h_sz,
                    );
                }
                let _ = SelectObject(hdc, old_b);
                let _ = SelectObject(hdc, old_p);
                let _ = DeleteObject(br_h);
                let _ = DeleteObject(pen_h);
            }

            // Live DPI-scaled `W × H px` badge
            let badge_txt = format!("{} × {} px", sel.width(), sel.height());
            let badge_w = scale_px(140, dpi);
            let badge_h = scale_px(30, dpi);
            let b_margin = scale_px(8, dpi);
            let b_gap = scale_px(8, dpi);
            let bx = sel.left.clamp(b_margin, (w - badge_w - b_margin).max(b_margin));
            let by = if sel.top >= badge_h + b_gap + b_margin {
                sel.top - badge_h - b_gap
            } else {
                sel.top + b_gap
            };
            let brc = Rect::new(bx, by, badge_w, badge_h);
            draw_box(hdc, brc, pal.bg_bar, pal.bar_border, scale_px(8, dpi), bw_1);
            draw_label(hdc, st.font_small, pal.text, &badge_txt, brc);

            // Floating Crisp Toolbar (shown once selection drag finishes)
            if !matches!(st.drag, DragMode::CreatingSelection { .. }) {
                paint_floating_toolbar(hdc, st, sel);
            }
        } else {
            // Smart Window Hover Auto-Snap highlight before drag (zero alloc!)
            if let Some(hw) = st.hover_window
                && hw.width() >= 16
                && hw.height() >= 16
            {
                copy_rect_into_surface(st.bright.as_slice(), st.back.as_mut_slice(), wu, hu, hw);
                let pen = CreatePen(PS_SOLID, scale_px(3, dpi), pal.btn_act);
                let old_p = SelectObject(hdc, pen);
                let old_b = SelectObject(hdc, GetStockObject(NULL_BRUSH));
                let _ = Rectangle(hdc, hw.left, hw.top, hw.right, hw.bottom);
                let _ = SelectObject(hdc, old_b);
                let _ = SelectObject(hdc, old_p);
                let _ = DeleteObject(pen);

                let snap_txt = if st.ru {
                    format!("{} × {} px · Клик — захват окна", hw.width(), hw.height())
                } else {
                    format!("{} × {} px · Click to snap window", hw.width(), hw.height())
                };
                let badge_w = scale_px(250, dpi).min((w - scale_px(16, dpi)).max(140));
                let badge_h = scale_px(30, dpi);
                let b_margin = scale_px(8, dpi);
                let b_gap = scale_px(8, dpi);
                let bx = hw.left.clamp(b_margin, (w - badge_w - b_margin).max(b_margin));
                let by = if hw.top >= badge_h + b_gap + b_margin {
                    hw.top - badge_h - b_gap
                } else {
                    hw.top + b_gap
                };
                let brc = Rect::new(bx, by, badge_w, badge_h);
                draw_box(hdc, brc, pal.bg_bar, pal.btn_act, scale_px(8, dpi), bw_1);
                draw_label(hdc, st.font_small, pal.text, &snap_txt, brc);
            }

            // Top DPI-scaled hint pill before first drag
            let hint = if st.ru {
                "RustWin Snip · Клик по окну или выделите область · Ctrl+A экран · [C] Цвет · [D] 3с · Esc"
            } else {
                "RustWin Snip · Click window or drag region · Ctrl+A screen · [C] Color · [D] 3s · Esc"
            };
            let pad_m = scale_px(32, dpi);
            let pw = scale_px(780, dpi).min((w - pad_m).max(200));
            let ph = scale_px(44, dpi);
            let py = scale_px(24, dpi);
            let prc = Rect::new((w - pw) / 2, py, pw, ph);
            draw_box(hdc, prc, pal.bg_bar, pal.sel_border, scale_px(12, dpi), bw_1);
            draw_label(hdc, st.font_ui, pal.text, hint, prc);
        }

        // 3. Precision Crosshair + 9×9 Pixel Zoom Loupe during Idle hover or active selection drag
        if st.selection.is_none() || matches!(st.drag, DragMode::CreatingSelection { .. }) {
            draw_crosshair_and_loupe(hdc, st);
        }
    }
}

fn paint_editor(hwnd: isize, st: &mut EditorState) {
    unsafe {
        let mut ps: PaintStruct = zeroed();
        let hdc = BeginPaint(hwnd, &mut ps);
        if hdc == 0 {
            return;
        }
        paint_editor_to_surface(st);
        let pr = ps.rc_paint;
        let (px, py, pw, ph) = if pr.right > pr.left && pr.bottom > pr.top {
            (pr.left, pr.top, pr.right - pr.left, pr.bottom - pr.top)
        } else {
            (0, 0, st.width.max(1), st.height.max(1))
        };
        let _ = BitBlt(hdc, px, py, pw, ph, st.back.dc, px, py, SRCCOPY);
        let _ = EndPaint(hwnd, &ps);
    }
}

fn desired_cursor_for_state(st: &EditorState) -> usize {
    let pt = st.hover_pt;
    if st.hits.iter().any(|h| h.rect.contains(pt.x, pt.y)) {
        return IDC_HAND;
    }
    if let Some(sel) = st.selection {
        if let Some(hdl) = hit_resize_handle_dpi(sel, pt.x, pt.y, st.dpi) {
            return match hdl {
                ResizeHandle::TL | ResizeHandle::BR => IDC_SIZENWSE,
                ResizeHandle::TR | ResizeHandle::BL => IDC_SIZENESW,
                ResizeHandle::T | ResizeHandle::B => IDC_SIZENS,
                ResizeHandle::L | ResizeHandle::R => IDC_SIZEWE,
            };
        }
        if sel.contains(pt.x, pt.y) && st.tool == Tool::Select {
            if hit_test_annotation(&st.stack.items, pt, st.dpi).is_some() {
                return IDC_HAND;
            }
            return IDC_SIZEALL;
        }
    }
    IDC_CROSS
}

unsafe extern "system" fn editor_wnd_proc(
    hwnd: isize,
    msg: u32,
    wparam: usize,
    lparam: isize,
) -> isize {
    unsafe {
        let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const RefCell<EditorState>;
        if ptr.is_null() {
            return DefWindowProcW(hwnd, msg, wparam, lparam);
        }
        let cell = &*ptr;

        match msg {
            WM_ERASEBKGND => 1,
            WM_SETCURSOR => {
                if (lparam & 0xFFFF) == 1 {
                    let cid = cell
                        .try_borrow()
                        .map_or(IDC_ARROW, |st| desired_cursor_for_state(&st));
                    let _ = SetCursor(LoadCursorW(0, cid as *const u16));
                    return 1;
                }
                DefWindowProcW(hwnd, msg, wparam, lparam)
            }
            WM_PAINT => {
                if let Ok(mut st) = cell.try_borrow_mut() {
                    paint_editor(hwnd, &mut st);
                } else {
                    let mut ps: PaintStruct = zeroed();
                    let _ = BeginPaint(hwnd, &mut ps);
                    let _ = EndPaint(hwnd, &ps);
                }
                0
            }
            WM_CHAR => {
                let repaint = cell.try_borrow_mut().is_ok_and(|mut st| {
                    if let Some(ref mut edit) = st.text_edit {
                        return edit.push_utf16_unit((wparam & 0xFFFF) as u16);
                    }
                    false
                });
                if repaint {
                    let _ = InvalidateRect(hwnd, null(), 0);
                }
                0
            }
            WM_KEYDOWN => {
                let ctrl = (GetKeyState(VK_CONTROL) as u16 & 0x8000) != 0;
                let shift = (GetKeyState(VK_SHIFT) as u16 & 0x8000) != 0;
                // Read clipboard text OUTSIDE any RefCell borrow for Ctrl+V in inline text mode.
                let pasted_clip = if ctrl
                    && wparam == VK_V
                    && cell.try_borrow().is_ok_and(|st| st.text_edit.is_some())
                {
                    read_clipboard_text(hwnd, MAX_INLINE_TEXT_CHARS * 2)
                } else {
                    None
                };
                let (should_close, need_repaint) = if let Ok(mut st) = cell.try_borrow_mut() {
                    if st.text_edit.is_some() {
                        match wparam {
                            VK_RETURN if shift => {
                                let changed = st
                                    .text_edit
                                    .as_mut()
                                    .is_some_and(|e| e.insert_char('\n'));
                                (false, changed)
                            }
                            VK_RETURN => {
                                st.commit_active_text();
                                (false, true)
                            }
                            VK_ESCAPE => {
                                st.text_edit = None;
                                (false, true)
                            }
                            VK_BACK => {
                                let changed = st.text_edit.as_mut().is_some_and(|e| e.backspace());
                                (false, changed)
                            }
                            VK_DELETE => {
                                let changed =
                                    st.text_edit.as_mut().is_some_and(|e| e.delete_forward());
                                (false, changed)
                            }
                            VK_LEFT => {
                                let changed = st.text_edit.as_mut().is_some_and(|e| e.move_left());
                                (false, changed)
                            }
                            VK_RIGHT => {
                                let changed = st.text_edit.as_mut().is_some_and(|e| e.move_right());
                                (false, changed)
                            }
                            VK_HOME => {
                                let changed =
                                    st.text_edit.as_mut().is_some_and(|e| e.move_home(ctrl));
                                (false, changed)
                            }
                            VK_END => {
                                let changed =
                                    st.text_edit.as_mut().is_some_and(|e| e.move_end(ctrl));
                                (false, changed)
                            }
                            VK_V if ctrl => {
                                let changed = pasted_clip
                                    .as_deref()
                                    .is_some_and(|p| st.text_edit.as_mut().is_some_and(|e| e.insert_str(p)));
                                (false, changed)
                            }
                            _ => (false, false),
                        }
                    } else if ctrl {
                        match wparam {
                            VK_C if shift => (st.finalize_outcome(EditorAction::CopyAndSave), false),
                            VK_C => (st.finalize_outcome(EditorAction::Copy), false),
                            VK_S => (st.finalize_outcome(EditorAction::SavePng), false),
                            VK_P => (st.finalize_outcome(EditorAction::Pin), false),
                            VK_A => {
                                let mon = monitor_rect_for_point(
                                    st.vx, st.vy, st.width, st.height, st.hover_pt,
                                );
                                st.selection = Some(mon);
                                st.hover_window = None;
                                st.selected_ann = None;
                                st.drag = DragMode::None;
                                (false, true)
                            }
                            VK_Z => {
                                st.selected_ann = None;
                                (false, st.stack.undo())
                            }
                            VK_Y => {
                                st.selected_ann = None;
                                (false, st.stack.redo())
                            }
                            _ => (false, false),
                        }
                    } else {
                        match wparam {
                            VK_ESCAPE => (st.finalize_outcome(EditorAction::Cancel), false),
                            VK_RETURN => (st.finalize_outcome(EditorAction::Copy), false),
                            VK_DELETE | VK_BACK => (false, st.delete_selected_annotation()),
                            VK_V => { st.tool = Tool::Select; (false, true) }
                            VK_A => { st.selected_ann = None; st.tool = Tool::Arrow; (false, true) }
                            VK_L => { st.selected_ann = None; st.tool = Tool::Line; (false, true) }
                            VK_R => { st.selected_ann = None; st.tool = Tool::Rect; (false, true) }
                            VK_E => { st.selected_ann = None; st.tool = Tool::Ellipse; (false, true) }
                            VK_P => { st.selected_ann = None; st.tool = Tool::Pen; (false, true) }
                            VK_H => { st.selected_ann = None; st.tool = Tool::Highlighter; (false, true) }
                            VK_B => { st.selected_ann = None; st.tool = Tool::Blur; (false, true) }
                            VK_T => { st.selected_ann = None; st.tool = Tool::Text; (false, true) }
                            VK_N => { st.selected_ann = None; st.tool = Tool::StepBadge; (false, true) }
                            VK_O => (st.finalize_outcome(EditorAction::Ocr), false),
                            VK_C => (st.finalize_outcome(EditorAction::ColorPicker), false),
                            VK_D => (st.finalize_outcome(EditorAction::Delay), false),
                            VK_F => (st.finalize_outcome(EditorAction::OpenSnipsFolder), false),
                            _ => (false, false),
                        }
                    }
                } else {
                    (false, false)
                };
                if should_close {
                    let _ = ReleaseCapture();
                    let _ = DestroyWindow(hwnd);
                } else if need_repaint {
                    let _ = InvalidateRect(hwnd, null(), 0);
                }
                0
            }
            WM_RBUTTONDOWN => {
                let x = (lparam & 0xFFFF) as i16 as i32;
                let y = ((lparam >> 16) & 0xFFFF) as i16 as i32;
                let (should_close, need_repaint) = if let Ok(mut st) = cell.try_borrow_mut() {
                    st.hover_pt = Point { x, y };
                    let hit_delay = st
                        .hits
                        .iter()
                        .rev()
                        .find(|h| h.rect.contains(x, y))
                        .is_some_and(|h| h.action == EditorAction::Delay);
                    if hit_delay {
                        st.delay_secs = next_delay_secs(st.delay_secs);
                        (false, true)
                    } else {
                        st.handle_right_click()
                    }
                } else {
                    (true, false)
                };
                if should_close {
                    let _ = ReleaseCapture();
                    let _ = DestroyWindow(hwnd);
                } else if need_repaint {
                    let _ = ReleaseCapture();
                    let _ = InvalidateRect(hwnd, null(), 0);
                }
                0
            }
            WM_LBUTTONDBLCLK => {
                let x = (lparam & 0xFFFF) as i16 as i32;
                let y = ((lparam >> 16) & 0xFFFF) as i16 as i32;
                let should_close = if let Ok(mut st) = cell.try_borrow_mut() {
                    let on_toolbar = st.hits.iter().any(|h| h.rect.contains(x, y));
                    let can_quick_copy = st.text_edit.is_none()
                        && !on_toolbar
                        && !matches!(st.tool, Tool::Text | Tool::StepBadge)
                        && st.selection.is_some_and(|sel| {
                            hit_resize_handle_dpi(sel, x, y, st.dpi).is_none()
                                && sel.contains(x, y)
                        });
                    if can_quick_copy {
                        st.finalize_outcome(EditorAction::Copy)
                    } else {
                        false
                    }
                } else {
                    false
                };
                if should_close {
                    let _ = ReleaseCapture();
                    let _ = DestroyWindow(hwnd);
                }
                0
            }
            WM_LBUTTONDOWN => {
                let x = (lparam & 0xFFFF) as i16 as i32;
                let y = ((lparam >> 16) & 0xFFFF) as i16 as i32;
                let pt = Point { x, y };
                let (want_capture, should_close, need_repaint) =
                    if let Ok(mut st) = cell.try_borrow_mut() {
                        st.hover_pt = pt;
                        // 1. Check floating toolbar buttons first
                        if let Some(act) = st.hits.iter().rev().find(|h| h.rect.contains(x, y)).map(|h| h.action) {
                            match act {
                                EditorAction::Tool(t) => {
                                    st.commit_active_text();
                                    if t != Tool::Select {
                                        st.selected_ann = None;
                                    }
                                    st.tool = t;
                                    (false, false, true)
                                }
                                EditorAction::Color(idx) => {
                                    st.color_idx = idx;
                                    (false, false, true)
                                }
                                EditorAction::Stroke(idx) => {
                                    st.stroke_idx = idx;
                                    (false, false, true)
                                }
                                EditorAction::Undo => {
                                    st.commit_active_text();
                                    st.selected_ann = None;
                                    let _ = st.stack.undo();
                                    (false, false, true)
                                }
                                EditorAction::Redo => {
                                    st.commit_active_text();
                                    st.selected_ann = None;
                                    let _ = st.stack.redo();
                                    (false, false, true)
                                }
                                other => (false, st.finalize_outcome(other), true),
                            }
                        } else if let Some(sel) = st.selection {
                            // 2. Check 8 resize handles
                            if let Some(handle) = hit_resize_handle_dpi(sel, x, y, st.dpi) {
                                st.commit_active_text();
                                st.selected_ann = None;
                                st.drag = DragMode::ResizingSelection { orig: sel, handle };
                                (true, false, true)
                            } else if sel.contains(x, y) {
                                // 3. Inside selection: Move/Select Annotation or Active Annotation Tool
                                match st.tool {
                                    Tool::Select => {
                                        st.commit_active_text();
                                        if let Some(ann_idx) =
                                            hit_test_annotation(&st.stack.items, pt, st.dpi)
                                        {
                                            st.selected_ann = Some(ann_idx);
                                            (false, false, true)
                                        } else {
                                            st.selected_ann = None;
                                            st.drag = DragMode::MovingSelection { orig: sel, start: pt };
                                            (true, false, true)
                                        }
                                    }
                                    Tool::Text => {
                                        st.commit_active_text();
                                        st.selected_ann = None;
                                        st.text_edit = Some(InlineTextEdit::new(pt));
                                        (false, false, true)
                                    }
                                    Tool::StepBadge => {
                                        st.commit_active_text();
                                        let num = st.stack.next_step_number();
                                        let col = st.color();
                                        st.stack.push(Annotation::StepBadge {
                                            pos: pt,
                                            number: num,
                                            color: col,
                                        });
                                        (false, false, true)
                                    }
                                    Tool::Arrow
                                    | Tool::Line
                                    | Tool::Rect
                                    | Tool::Ellipse
                                    | Tool::Pen
                                    | Tool::Highlighter
                                    | Tool::Blur => {
                                        st.commit_active_text();
                                        st.drag = DragMode::Drawing { start: pt };
                                        let col = st.color();
                                        let th = st.stroke_width();
                                        st.in_progress = Some(match st.tool {
                                            Tool::Arrow => Annotation::Arrow { from: pt, to: pt, color: col, thickness: th },
                                            Tool::Line => Annotation::Line { from: pt, to: pt, color: col, thickness: th },
                                            Tool::Rect => Annotation::Rect { rect: Rect { left: x, top: y, right: x, bottom: y }, color: col, thickness: th },
                                            Tool::Ellipse => Annotation::Ellipse { rect: Rect { left: x, top: y, right: x, bottom: y }, color: col, thickness: th },
                                            Tool::Pen => Annotation::Pen { points: vec![pt], color: col, thickness: th },
                                            Tool::Highlighter => Annotation::Highlighter { points: vec![pt], color: col, width: th },
                                            Tool::Blur => Annotation::Blur { rect: Rect { left: x, top: y, right: x, bottom: y } },
                                            _ => unreachable!(),
                                        });
                                        (true, false, true)
                                    }
                                }
                            } else {
                                // Zero accidental data loss: only start fresh selection if no annotations exist
                                let (cap, rep) = st.handle_click_outside_selection(pt);
                                (cap, false, rep)
                            }
                        } else {
                            // First click/drag: either click-snap hovered window (<4px) or drag custom rect
                            let snap = st
                                .hover_window
                                .or_else(|| find_hover_window(&st.window_rects, x, y));
                            st.drag = DragMode::CreatingSelection {
                                anchor: pt,
                                snap_candidate: snap,
                            };
                            (true, false, true)
                        }
                    } else {
                        (false, false, false)
                    };
                if should_close {
                    let _ = ReleaseCapture();
                    let _ = DestroyWindow(hwnd);
                } else {
                    if want_capture {
                        let _ = SetCapture(hwnd);
                    }
                    if need_repaint {
                        let _ = InvalidateRect(hwnd, null(), 0);
                    }
                }
                0
            }
            WM_MOUSEMOVE => {
                let x = (lparam & 0xFFFF) as i16 as i32;
                let y = ((lparam >> 16) & 0xFFFF) as i16 as i32;
                let pt = Point { x, y };
                let shift = (GetKeyState(VK_SHIFT) as u16 & 0x8000) != 0;
                let need_repaint = if let Ok(mut st) = cell.try_borrow_mut() {
                    let prev_hov = st.hits.iter().rposition(|h| h.rect.contains(st.hover_pt.x, st.hover_pt.y));
                    st.hover_pt = pt;
                    let next_hov = st.hits.iter().rposition(|h| h.rect.contains(x, y));
                    match st.drag {
                        DragMode::None => {
                            if st.selection.is_none() {
                                st.hover_window = find_hover_window(&st.window_rects, x, y);
                                true
                            } else {
                                prev_hov != next_hov
                            }
                        }
                        DragMode::CreatingSelection { anchor, .. } => {
                            let dist = (x - anchor.x).abs().max((y - anchor.y).abs());
                            if dist >= 4 {
                                let r = clamp_selection_rect(
                                    Rect { left: anchor.x, top: anchor.y, right: x, bottom: y },
                                    st.width,
                                    st.height,
                                );
                                st.selection = Some(r);
                            }
                            true
                        }
                        DragMode::MovingSelection { orig, start } => {
                            let r = move_selection_rect(orig, x - start.x, y - start.y, st.width, st.height);
                            st.selection = Some(r);
                            true
                        }
                        DragMode::ResizingSelection { orig, handle } => {
                            let r = apply_resize_handle(orig, handle, x, y, st.width, st.height);
                            st.selection = Some(r);
                            true
                        }
                        DragMode::Drawing { start } => {
                            let (mw, mh) = (st.width, st.height);
                            if let Some(ref mut ann) = st.in_progress {
                                match ann {
                                    Annotation::Arrow { to, .. } | Annotation::Line { to, .. } => {
                                        *to = if shift { snap_line_45_deg(start, pt) } else { pt };
                                    }
                                    Annotation::Rect { rect, .. }
                                    | Annotation::Ellipse { rect, .. } => {
                                        let raw = if shift {
                                            snap_rect_square(start, pt)
                                        } else {
                                            Rect { left: start.x, top: start.y, right: x, bottom: y }
                                        };
                                        *rect = clamp_selection_rect(raw, mw, mh);
                                    }
                                    Annotation::Blur { rect } => {
                                        *rect = clamp_selection_rect(
                                            Rect { left: start.x, top: start.y, right: x, bottom: y },
                                            mw,
                                            mh,
                                        );
                                    }
                                    Annotation::Pen { points, .. } | Annotation::Highlighter { points, .. }
                                        if points.last().is_none_or(|p| (p.x - x).abs() + (p.y - y).abs() >= 2) =>
                                    {
                                        points.push(pt);
                                    }
                                    _ => {}
                                }
                            }
                            true
                        }
                    }
                } else {
                    false
                };
                if need_repaint {
                    let _ = InvalidateRect(hwnd, null(), 0);
                }
                0
            }
            WM_LBUTTONUP => {
                let was_dragging = if let Ok(mut st) = cell.try_borrow_mut() {
                    let prev_drag = std::mem::replace(&mut st.drag, DragMode::None);
                    match prev_drag {
                        DragMode::None => false,
                        DragMode::CreatingSelection { anchor, snap_candidate } => {
                            let dist = (st.hover_pt.x - anchor.x)
                                .abs()
                                .max((st.hover_pt.y - anchor.y).abs());
                            if dist < 4 {
                                if let Some(snap) = snap_candidate {
                                    st.selection = Some(snap);
                                    st.hover_window = None;
                                } else {
                                    st.selection = None;
                                }
                            } else if st.selection.is_some_and(|s| s.width() < 8 || s.height() < 8) {
                                st.selection = None;
                            }
                            true
                        }
                        DragMode::MovingSelection { .. } | DragMode::ResizingSelection { .. } => true,
                        DragMode::Drawing { .. } => {
                            if let Some(ann) = st.in_progress.take() {
                                let valid = match &ann {
                                    Annotation::Arrow { from, to, .. }
                                    | Annotation::Line { from, to, .. } => {
                                        (to.x - from.x).abs() + (to.y - from.y).abs() >= 4
                                    }
                                    Annotation::Rect { rect, .. }
                                    | Annotation::Ellipse { rect, .. }
                                    | Annotation::Blur { rect } => {
                                        rect.width() >= 4 && rect.height() >= 4
                                    }
                                    Annotation::Pen { points, .. } | Annotation::Highlighter { points, .. } => {
                                        points.len() >= 2
                                    }
                                    _ => true,
                                };
                                if valid {
                                    st.stack.push(ann);
                                }
                            }
                            true
                        }
                    }
                } else {
                    false
                };
                if was_dragging {
                    let _ = ReleaseCapture();
                    let _ = InvalidateRect(hwnd, null(), 0);
                }
                0
            }
            WM_CAPTURECHANGED => {
                if let Ok(mut st) = cell.try_borrow_mut() {
                    st.drag = DragMode::None;
                    st.in_progress = None;
                }
                0
            }
            WM_SETTINGCHANGE | WM_DWMCOLORIZATIONCOLORCHANGED => {
                let _ = rustwin_vram::win_visual::refresh_win_visual();
                let repaint = if let Ok(mut st) = cell.try_borrow_mut()
                    && st.is_system_theme
                {
                    let new_pal = snip_palette_for_theme("system");
                    if new_pal != st.pal {
                        st.pal = new_pal;
                        true
                    } else {
                        false
                    }
                } else {
                    false
                };
                if repaint {
                    let _ = InvalidateRect(hwnd, null(), 0);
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

/// Captures the full virtual desktop (<10 ms, 0 MiB VRAM) and launches the Native Snip & Annotate Editor.
#[allow(dead_code)]
pub fn run_snip_editor() {
    run_snip_editor_with_options(0, None);
}

/// Captures the full virtual desktop with optional delayed countdown (`0..=15s`) and language override.
pub fn run_snip_editor_with_options(delay_secs: u32, lang_override: Option<bool>) {
    let ru = lang_override.unwrap_or_else(rustwin_vram::paths::is_ui_russian);
    unsafe {
        let _ = SetProcessDpiAwarenessContext(-4isize);
        let cls_w = to_wide_nul(WINDOW_CLASS);
        let existing = FindWindowW(cls_w.as_ptr(), null());
        if existing != 0 {
            let _ = PostMessageW(existing, WM_CLOSE, 0, 0);
            return;
        }
    }

    let mut pending_delay = delay_secs.min(MAX_DELAY_SECS);
    loop {
        if pending_delay > 0 {
            for rem in (1..=pending_delay).rev() {
                let msg = if ru {
                    format!("Захват через {rem} с...")
                } else {
                    format!("Capturing in {rem}s...")
                };
                let pct = ((pending_delay - rem + 1) * 100 / pending_delay.max(1)).min(100);
                let _ = push_osd_via_ipc("SNIP", &msg, pct, "cyan");
                std::thread::sleep(std::time::Duration::from_secs(1));
            }
        }

        let (vx, vy, vw, vh) = unsafe {
            (
                GetSystemMetrics(SM_XVIRTUALSCREEN),
                GetSystemMetrics(SM_YVIRTUALSCREEN),
                GetSystemMetrics(SM_CXVIRTUALSCREEN).max(1),
                GetSystemMetrics(SM_CYVIRTUALSCREEN).max(1),
            )
        };
        let window_rects = enumerate_snap_window_rects(vx, vy, vw, vh);
        let Some(bright) = OwnedDibSurface::capture_screen(vx, vy, vw, vh) else {
            let _ = push_osd_via_ipc(
                "SNIP",
                if ru { "Ошибка захвата экрана" } else { "Screen capture failed" },
                0,
                "coral",
            );
            return;
        };

        match run_snip_editor_session(vx, vy, vw, vh, bright, window_rects, ru) {
            Some(next_delay) => {
                pending_delay = next_delay.clamp(1, MAX_DELAY_SECS);
            }
            None => break,
        }
    }
}

/// Launches the Snip & Annotate Editor over an already-captured top-down BGRA8 desktop frame.
#[allow(dead_code)]
pub fn run_snip_editor_with_frame(
    vx: i32,
    vy: i32,
    vw: i32,
    vh: i32,
    bright_bgra: Vec<u8>,
) {
    let ru = rustwin_vram::paths::is_ui_russian();
    let window_rects = enumerate_snap_window_rects(vx, vy, vw, vh);
    let Some(bright) = OwnedDibSurface::from_bgra(vw, vh, &bright_bgra) else {
        return;
    };
    if let Some(next_delay) = run_snip_editor_session(vx, vy, vw, vh, bright, window_rects, ru) {
        run_snip_editor_with_options(next_delay, Some(ru));
    }
}

fn save_snip_png_to_snips_dir(w: u32, h: u32, bgra: &[u8]) -> Result<PathBuf, String> {
    let png = encode_bgra_png(w, h, bgra).ok_or_else(|| "PNG encode failed".to_string())?;
    let (dir, fname) = resolve_safe_snips_target_dir_and_filename()?;
    save_png_atomic(&dir, &fname, &png)
}

fn run_snip_editor_session(
    vx: i32,
    vy: i32,
    vw: i32,
    vh: i32,
    bright: OwnedDibSurface,
    window_rects: Vec<Rect>,
    ru: bool,
) -> Option<u32> {
    unsafe {
        let _ = SetProcessDpiAwarenessContext(-4isize);
        let cls_w = to_wide_nul(WINDOW_CLASS);
        let existing = FindWindowW(cls_w.as_ptr(), null());
        if existing != 0 {
            let _ = PostMessageW(existing, WM_CLOSE, 0, 0);
            return None;
        }

        let dim = OwnedDibSurface::dimmed_from(&bright)?;
        let back = OwnedDibSurface::new_blank(vw, vh)?;

        let hinst = GetModuleHandleW(null());
        let wc = WndClassExW {
            cb_size: size_of::<WndClassExW>() as u32,
            style: CS_HREDRAW | CS_VREDRAW | CS_DBLCLKS,
            lpfn_wnd_proc: editor_wnd_proc,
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

        let title_w = to_wide_nul("RustWin Snip & Annotate");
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
            return None;
        }

        let raw_dpi = GetDpiForWindow(hwnd);
        let dpi = if raw_dpi == 0 { 96 } else { raw_dpi.max(96) };
        let fonts = create_editor_fonts(dpi);
        let mut cur_pt = Point::default();
        let initial_pt = if GetCursorPos(&mut cur_pt) != 0 {
            Point {
                x: (cur_pt.x - vx).clamp(0, vw - 1),
                y: (cur_pt.y - vy).clamp(0, vh - 1),
            }
        } else {
            Point { x: vw / 2, y: vh / 2 }
        };
        let initial_hover = find_hover_window(&window_rects, initial_pt.x, initial_pt.y);
        let (pal, is_system_theme) = load_snip_chrome_palette();

        let raw_state = Box::into_raw(Box::new(RefCell::new(EditorState {
            vx,
            vy,
            width: vw,
            height: vh,
            dpi,
            ru,
            pal,
            is_system_theme,
            bright,
            dim,
            back,
            window_rects,
            hover_window: initial_hover,
            selection: None,
            tool: Tool::Select,
            color_idx: 0,  // Red default
            stroke_idx: 1, // Medium (4px stroke / 24px text) default
            delay_secs: 3, // Cycles 3s -> 5s -> 10s on right-click
            drag: DragMode::None,
            stack: AnnotationStack::default(),
            selected_ann: None,
            in_progress: None,
            text_edit: None,
            hover_pt: initial_pt,
            hits: Vec::with_capacity(32),
            outcome: EditorOutcome::Cancel,
            font_ui: fonts.ui,
            font_btn: fonts.btn,
            font_small: fonts.small,
            font_mono: fonts.mono,
            font_text: fonts.text,
            font_badge: fonts.badge,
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
        let mut st = Box::from_raw(raw_state).into_inner();

        match std::mem::replace(&mut st.outcome, EditorOutcome::Cancel) {
            EditorOutcome::Cancel => None,
            EditorOutcome::Copy { w, h, bgra } => {
                drop(st);
                if write_clipboard_bitmap_bgra(0, w, h, &bgra) {
                    let msg = if ru {
                        format!("Скопировано {w}×{h} px")
                    } else {
                        format!("Copied {w}×{h} px")
                    };
                    let _ = push_osd_via_ipc("SNIP", &msg, 100, "green");
                } else {
                    let _ = push_osd_via_ipc(
                        "SNIP",
                        if ru { "Ошибка буфера обмена" } else { "Clipboard copy failed" },
                        0,
                        "coral",
                    );
                }
                None
            }
            EditorOutcome::CopyAndSave { w, h, bgra } => {
                drop(st);
                let copied = write_clipboard_bitmap_bgra(0, w, h, &bgra);
                match save_snip_png_to_snips_dir(w, h, &bgra) {
                    Ok(saved_path) => {
                        let shown = saved_path
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("Snip.png");
                        let msg = if copied {
                            if ru {
                                format!("Скопировано + {shown}")
                            } else {
                                format!("Copied + {shown}")
                            }
                        } else if ru {
                            format!("Сохранено: {shown}")
                        } else {
                            format!("Saved: {shown}")
                        };
                        let _ = push_osd_via_ipc("SNIP SAVED", &msg, 100, "green");
                    }
                    Err(_) => {
                        let msg = if copied {
                            if ru {
                                "Скопировано (ошибка записи PNG)"
                            } else {
                                "Copied (PNG save failed)"
                            }
                        } else if ru {
                            "Ошибка сохранения PNG"
                        } else {
                            "Save PNG failed"
                        };
                        let _ = push_osd_via_ipc("SNIP", msg, 0, "coral");
                    }
                }
                None
            }
            EditorOutcome::SavePng { w, h, bgra } => {
                drop(st);
                // Clean Save PNG: saves strictly to Pictures\RustWin Snips WITHOUT overwriting user's clipboard!
                match save_snip_png_to_snips_dir(w, h, &bgra) {
                    Ok(saved_path) => {
                        let shown = saved_path
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("Snip.png");
                        let _ = push_osd_via_ipc("PNG SAVED", shown, 100, "green");
                    }
                    Err(_) => {
                        let _ = push_osd_via_ipc(
                            "SNIP",
                            if ru { "Ошибка сохранения PNG" } else { "Save PNG failed" },
                            0,
                            "coral",
                        );
                    }
                }
                None
            }
            EditorOutcome::Pin { sel, w, h, bgra } => {
                drop(st);
                crate::pin_win::run_pin_window(w, h, bgra, Some((vx + sel.left, vy + sel.top)));
                None
            }
            EditorOutcome::Ocr { w, h, bgra } => {
                drop(st);
                match ocr_bgra_pixels(&bgra, w, h, None) {
                    Ok(out) => {
                        let trimmed = out.text.trim();
                        if trimmed.is_empty() {
                            let _ = push_osd_via_ipc(
                                "OCR",
                                if ru { "Текст не найден" } else { "No text found" },
                                0,
                                "amber",
                            );
                        } else {
                            let _ = write_clipboard_text(0, trimmed);
                            let (title, summary) =
                                crate::ocr_snip::format_ocr_osd_summary(trimmed, out.elapsed_ms, ru);
                            let _ = push_osd_via_ipc(&title, &summary, 100, "green");
                        }
                    }
                    Err(_) => {
                        let _ = push_osd_via_ipc(
                            "OCR",
                            if ru { "WinRT OCR недоступен" } else { "WinRT OCR unavailable" },
                            0,
                            "coral",
                        );
                    }
                }
                None
            }
            EditorOutcome::ColorPicker => {
                let bright = st.bright.as_slice().to_vec();
                drop(st);
                crate::color_picker::run_with_frozen_frame(vx, vy, vw, vh, bright);
                None
            }
            EditorOutcome::OpenSnipsFolder => {
                drop(st);
                if let Err(err) = open_snips_folder_safe() {
                    let msg = if ru {
                        format!("Не удалось открыть папку: {err}")
                    } else {
                        format!("Open folder failed: {err}")
                    };
                    let _ = push_osd_via_ipc("SNIP", &msg, 0, "coral");
                }
                None
            }
            EditorOutcome::DelayedRecapture { delay_secs } => {
                drop(st);
                Some(delay_secs)
            }
        }
    }
}

/// Builds a realistic dark-app mock desktop scene (top-down BGRA8) for offscreen visual diagnostics.
fn build_mock_dark_desktop_bgra(w: i32, h: i32) -> Vec<u8> {
    let wu = w.max(1) as usize;
    let hu = h.max(1) as usize;
    let mut buf = vec![0u8; wu * hu * 4];
    let fill_rect = |b: &mut [u8], rc: Rect, r: u8, g: u8, bl: u8| {
        let x0 = rc.left.clamp(0, w) as usize;
        let x1 = rc.right.clamp(0, w) as usize;
        let y0 = rc.top.clamp(0, h) as usize;
        let y1 = rc.bottom.clamp(0, h) as usize;
        for y in y0..y1 {
            let row = y * wu * 4;
            for x in x0..x1 {
                let i = row + x * 4;
                b[i] = bl;
                b[i + 1] = g;
                b[i + 2] = r;
                b[i + 3] = 255;
            }
        }
    };

    // Subtle dark wallpaper gradient
    for y in 0..hu {
        let t = (y * 255) / hu.max(1);
        let r = (14 + (t * 8) / 255) as u8;
        let g = (19 + (t * 10) / 255) as u8;
        let bl = (30 + (t * 16) / 255) as u8;
        let row = y * wu * 4;
        for x in 0..wu {
            let i = row + x * 4;
            buf[i] = bl;
            buf[i + 1] = g;
            buf[i + 2] = r;
            buf[i + 3] = 255;
        }
    }

    // Mock dark IDE / telemetry app window spanning central desktop
    let win = Rect {
        left: w * 6 / 100,
        top: h * 6 / 100,
        right: w * 94 / 100,
        bottom: h * 90 / 100,
    };
    fill_rect(&mut buf, win, 22, 27, 38);
    // Title bar
    let tb_h = (h * 5 / 100).max(36);
    fill_rect(
        &mut buf,
        Rect { left: win.left, top: win.top, right: win.right, bottom: win.top + tb_h },
        30, 38, 52,
    );
    // Sidebar
    let sb_w = (w * 15 / 100).max(160);
    fill_rect(
        &mut buf,
        Rect { left: win.left, top: win.top + tb_h, right: win.left + sb_w, bottom: win.bottom },
        18, 23, 33,
    );
    // Sidebar nav pills
    for row in 0..7 {
        let py = win.top + tb_h + (h * (3 + row * 6) / 100);
        let ph = (h * 3 / 100).max(18);
        let active = row == 1;
        fill_rect(
            &mut buf,
            Rect::new(win.left + sb_w / 10, py, sb_w * 8 / 10, ph),
            if active { 42 } else { 29 },
            if active { 56 } else { 36 },
            if active { 78 } else { 49 },
        );
    }

    // Main content cards + syntax-like lines
    let content_x = win.left + sb_w + w * 3 / 100;
    let content_w = win.right - content_x - w * 3 / 100;
    let card_h = h * 22 / 100;
    let card1 = Rect::new(content_x, win.top + tb_h + h * 4 / 100, content_w * 48 / 100, card_h);
    let card2 = Rect::new(
        card1.right + content_w * 4 / 100,
        card1.top,
        content_w * 48 / 100,
        card_h,
    );
    fill_rect(&mut buf, card1, 30, 37, 52);
    fill_rect(&mut buf, card2, 30, 37, 52);

    // Accent header bars inside cards
    fill_rect(&mut buf, Rect::new(card1.left + 16, card1.top + 16, card1.width() / 2, 12), 56, 189, 248);
    fill_rect(&mut buf, Rect::new(card2.left + 16, card2.top + 16, card2.width() / 2, 12), 52, 211, 153);

    // Code/log lines in lower pane (including bright alternating pattern for Blur/Pixelate showcase)
    let code_top = card1.bottom + h * 4 / 100;
    let code_rc = Rect {
        left: content_x,
        top: code_top,
        right: win.right - w * 3 / 100,
        bottom: win.bottom - h * 4 / 100,
    };
    fill_rect(&mut buf, code_rc, 16, 20, 30);
    let line_h = (h * 2 / 100).max(12);
    let line_step = (h * 4 / 100).max(24);
    for idx in 0..8 {
        let ly = code_rc.top + 20 + idx * line_step;
        if ly + line_h >= code_rc.bottom - 12 {
            break;
        }
        let lw = code_rc.width() * (42 + ((idx * 17) % 44)) / 100;
        let (cr, cg, cb) = match idx % 4 {
            0 => (125, 211, 252),
            1 => (253, 224, 71),
            2 => (167, 139, 250),
            _ => (203, 213, 225),
        };
        fill_rect(&mut buf, Rect::new(code_rc.left + 24, ly, lw, line_h), cr, cg, cb);
    }

    // High-contrast striped block on card2 so Blur/Pixelate redaction is unmistakably visible
    let stripe_w = (w / 160).max(6);
    for sx in (card2.left + 20..card2.right - 20).step_by((stripe_w * 2) as usize) {
        fill_rect(
            &mut buf,
            Rect::new(sx, card2.top + card2.height() / 3, stripe_w, card2.height() / 2),
            240, 246, 255,
        );
    }

    buf
}

/// Renders the exact live Snip & Annotate editor (`paint_editor_to_dc`, including selection border,
/// 8 resize handles, `W × H px` badge, sample annotations, and floating DPI-scaled toolbar) into an
/// offscreen 32bpp top-down DIB and writes a lossless PNG to `out_path` without opening any window.
#[allow(dead_code)]
pub fn render_snip_test_png(out_path: &Path, dpi: u32) -> Result<(), String> {
    render_snip_test_png_with_lang(out_path, dpi, None)
}

/// Deterministic RU/EN variant of `render_snip_test_png` supporting 96 / 173 / 216 (4K 225%) DPI.
pub fn render_snip_test_png_with_lang(
    out_path: &Path,
    dpi: u32,
    lang_override: Option<bool>,
) -> Result<(), String> {
    let eff_dpi = dpi.clamp(96, 384);
    let ru = lang_override.unwrap_or_else(rustwin_vram::paths::is_ui_russian);
    let (w, h) = if eff_dpi >= 200 {
        (3840i32, 2160i32)
    } else if eff_dpi >= 144 {
        (2400i32, 1350i32)
    } else {
        (1600i32, 900i32)
    };
    let bright_bgra = build_mock_dark_desktop_bgra(w, h);
    let bright = OwnedDibSurface::from_bgra(w, h, &bright_bgra)
        .ok_or_else(|| "OwnedDibSurface::from_bgra failed".to_string())?;
    let dim = OwnedDibSurface::dimmed_from(&bright)
        .ok_or_else(|| "OwnedDibSurface::dimmed_from failed".to_string())?;
    let back = OwnedDibSurface::new_blank(w, h)
        .ok_or_else(|| "OwnedDibSurface::new_blank failed".to_string())?;

    let sel = Rect {
        left: w * 14 / 100,
        top: h * 12 / 100,
        right: w * 86 / 100,
        bottom: h * 70 / 100,
    };
    let sw = sel.width();
    let sh = sel.height();

    let mut stack = AnnotationStack::default();
    // 1. Translucent Highlighter across mock code line
    stack.push(Annotation::Highlighter {
        points: vec![
            Point { x: sel.left + sw * 14 / 100, y: sel.top + sh * 72 / 100 },
            Point { x: sel.left + sw * 52 / 100, y: sel.top + sh * 72 / 100 },
        ],
        color: COLOR_SWATCHES[1], // Amber
        width: 4,
    });
    // 2. Irreversible Blur/Pixelate redaction over bright mock block
    stack.push(Annotation::Blur {
        rect: Rect::new(
            sel.left + sw * 56 / 100,
            sel.top + sh * 16 / 100,
            sw * 32 / 100,
            sh * 22 / 100,
        ),
    });
    // 3. Crisp cyan Rectangle framing a dashboard card
    stack.push(Annotation::Rect {
        rect: Rect::new(
            sel.left + sw * 14 / 100,
            sel.top + sh * 14 / 100,
            sw * 34 / 100,
            sh * 28 / 100,
        ),
        color: COLOR_SWATCHES[3], // Cyan
        thickness: 4,
    });
    // 4. Crisp green Ellipse highlighting a metric
    stack.push(Annotation::Ellipse {
        rect: Rect::new(
            sel.left + sw * 66 / 100,
            sel.top + sh * 68 / 100,
            sw * 18 / 100,
            sh * 18 / 100,
        ),
        color: COLOR_SWATCHES[2], // Green
        thickness: 4,
    });
    // 5. Straight blue Line underline
    stack.push(Annotation::Line {
        from: Point { x: sel.left + sw * 14 / 100, y: sel.top + sh * 84 / 100 },
        to: Point { x: sel.left + sw * 46 / 100, y: sel.top + sh * 84 / 100 },
        color: COLOR_SWATCHES[4], // Blue
        thickness: 4,
    });
    // 6. Bold red Arrow pointing to the framed card
    let arrow_from = Point { x: sel.left + sw * 42 / 100, y: sel.top + sh * 54 / 100 };
    let arrow_to = Point { x: sel.left + sw * 32 / 100, y: sel.top + sh * 32 / 100 };
    stack.push(Annotation::Arrow {
        from: arrow_from,
        to: arrow_to,
        color: COLOR_SWATCHES[0], // Red
        thickness: 4,
    });
    // 7. Unicode Cyrillic + ASCII Text annotation
    stack.push(Annotation::Text {
        pos: Point { x: sel.left + sw * 56 / 100, y: sel.top + sh * 52 / 100 },
        text: "Проверка 123".to_string(),
        color: COLOR_SWATCHES[5], // White on dark pill
        size: 4,
    });
    // 8. Auto-numbered Step Badge "1"
    stack.push(Annotation::StepBadge {
        pos: arrow_from,
        number: 1,
        color: COLOR_SWATCHES[0], // Red
    });

    let fonts = create_editor_fonts(eff_dpi);
    let (pal, is_system_theme) = load_snip_chrome_palette();
    let mut st = EditorState {
        vx: 0,
        vy: 0,
        width: w,
        height: h,
        dpi: eff_dpi,
        ru,
        pal,
        is_system_theme,
        bright,
        dim,
        back,
        window_rects: Vec::new(),
        hover_window: None,
        selection: Some(sel),
        tool: Tool::Arrow,
        color_idx: 0,
        stroke_idx: 1,
        delay_secs: 3,
        drag: DragMode::None,
        stack,
        selected_ann: None,
        in_progress: None,
        text_edit: None,
        hover_pt: Point { x: -1, y: -1 },
        hits: Vec::with_capacity(32),
        outcome: EditorOutcome::Cancel,
        font_ui: fonts.ui,
        font_btn: fonts.btn,
        font_small: fonts.small,
        font_mono: fonts.mono,
        font_text: fonts.text,
        font_badge: fonts.badge,
    };

    paint_editor_to_surface(&mut st);
    unsafe {
        let _ = GdiFlush();
    }
    for px in st.back.as_mut_slice().as_chunks_mut::<4>().0 {
        px[3] = 255;
    }

    let png = encode_bgra_png(w as u32, h as u32, st.back.as_slice())
        .ok_or_else(|| "encode_bgra_png failed".to_string())?;
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| format!("create output dir: {e}"))?;
    }
    fs::write(out_path, &png).map_err(|e| format!("write png: {e}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn png_encoder_produces_valid_magic_ihdr_idat_iend_crc32_and_adler32() {
        let w = 4u32;
        let h = 3u32;
        let mut bgra = Vec::with_capacity((w * h * 4) as usize);
        for y in 0..h {
            for x in 0..w {
                bgra.extend_from_slice(&[(x * 40) as u8, (y * 60) as u8, 200u8, 255u8]);
            }
        }
        let png = encode_bgra_png(w, h, &bgra).expect("valid PNG");
        assert_eq!(&png[0..8], &[137, 80, 78, 71, 13, 10, 26, 10]);

        let mut pos = 8usize;
        let mut saw_ihdr = false;
        let mut saw_idat = false;
        let mut saw_iend = false;
        while pos + 12 <= png.len() {
            let len = u32::from_be_bytes([png[pos], png[pos + 1], png[pos + 2], png[pos + 3]]) as usize;
            let tag = &png[pos + 4..pos + 8];
            let payload_start = pos + 8;
            let payload_end = payload_start + len;
            assert!(payload_end + 4 <= png.len());
            let payload = &png[payload_start..payload_end];
            let stored_crc = u32::from_be_bytes([
                png[payload_end],
                png[payload_end + 1],
                png[payload_end + 2],
                png[payload_end + 3],
            ]);
            let computed_crc = crc32_ieee(&png[pos + 4..payload_end]);
            assert_eq!(stored_crc, computed_crc, "CRC-32 mismatch on chunk {:?}", tag);

            match tag {
                b"IHDR" => {
                    saw_ihdr = true;
                    assert_eq!(len, 13);
                    assert_eq!(u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]), w);
                    assert_eq!(u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]), h);
                    assert_eq!(payload[8], 8); // bit depth
                    assert_eq!(payload[9], 6); // RGBA
                }
                b"IDAT" => {
                    saw_idat = true;
                    assert!(payload.len() >= 11);
                    assert_eq!(payload[0], 0x78);
                    assert_eq!(payload[1], 0x01);
                    // Verify Adler-32 trailer over uncompressed stored scanlines
                    let stored_adler = u32::from_be_bytes([
                        payload[payload.len() - 4],
                        payload[payload.len() - 3],
                        payload[payload.len() - 2],
                        payload[payload.len() - 1],
                    ]);
                    let raw_block = &payload[7..payload.len() - 4];
                    assert_eq!(stored_adler, adler32(raw_block));
                }
                b"IEND" => {
                    saw_iend = true;
                    assert_eq!(len, 0);
                }
                _ => {}
            }
            pos = payload_end + 4;
        }
        assert!(saw_ihdr && saw_idat && saw_iend);
        assert_eq!(pos, png.len());
    }

    #[test]
    fn pixelate_bgra_blocks_redacts_12x12_region_and_preserves_outside() {
        let w = 24u32;
        let h = 24u32;
        let mut bgra = vec![0u8; (w * h * 4) as usize];
        // Fill checkerboard of (0,0,0) and (200,100,50) across entire image
        for y in 0..h as usize {
            for x in 0..w as usize {
                let i = (y * w as usize + x) * 4;
                if (x + y) % 2 == 0 {
                    bgra[i..i + 4].copy_from_slice(&[200, 100, 50, 255]);
                } else {
                    bgra[i..i + 4].copy_from_slice(&[0, 0, 0, 255]);
                }
            }
        }
        // Pixelate only the top-left 12x12 block
        pixelate_bgra_region(&mut bgra, w, h, Rect::new(0, 0, 12, 12), PIXELATE_BLOCK);

        // Every pixel inside [0..12, 0..12] must equal the uniform average (100, 50, 25, 255)
        for y in 0..12usize {
            for x in 0..12usize {
                let i = (y * w as usize + x) * 4;
                assert_eq!(&bgra[i..i + 4], &[100, 50, 25, 255]);
            }
        }
        // Pixels outside the redacted region remain untouched
        let out_even = (14 * w as usize + 14) * 4;
        let out_odd = (14 * w as usize + 15) * 4;
        assert_eq!(&bgra[out_even..out_even + 4], &[200, 100, 50, 255]);
        assert_eq!(&bgra[out_odd..out_odd + 4], &[0, 0, 0, 255]);
    }

    #[test]
    fn annotation_stack_undo_redo_and_step_badge_numbering() {
        let mut st = AnnotationStack::default();
        assert_eq!(st.next_step_number(), 1);
        st.push(Annotation::StepBadge {
            pos: Point { x: 10, y: 10 },
            number: st.next_step_number(),
            color: COLOR_SWATCHES[0],
        });
        assert_eq!(st.next_step_number(), 2);
        st.push(Annotation::StepBadge {
            pos: Point { x: 40, y: 40 },
            number: st.next_step_number(),
            color: COLOR_SWATCHES[1],
        });
        assert_eq!(st.items.len(), 2);
        assert_eq!(st.next_step_number(), 3);

        assert!(st.undo());
        assert_eq!(st.items.len(), 1);
        assert_eq!(st.next_step_number(), 2);

        assert!(st.redo());
        assert_eq!(st.items.len(), 2);
        assert_eq!(st.next_step_number(), 3);

        // Pushing a new annotation after undo clears redo history
        assert!(st.undo());
        st.push(Annotation::Blur { rect: Rect::new(5, 5, 20, 20) });
        assert!(st.redo.is_empty());
        assert!(!st.redo());
    }

    #[test]
    fn selection_rect_clamping_resize_and_toolbar_auto_flip() {
        let clamped = clamp_selection_rect(
            Rect { left: 2500, top: 1200, right: -20, bottom: -10 },
            1920,
            1080,
        );
        assert_eq!(clamped, Rect { left: 0, top: 0, right: 1920, bottom: 1080 });

        let orig = Rect::new(100, 100, 200, 150);
        let resized = apply_resize_handle(orig, ResizeHandle::BR, 420, 380, 1920, 1080);
        assert_eq!(resized, Rect { left: 100, top: 100, right: 420, bottom: 380 });

        let moved = move_selection_rect(orig, 2000, -500, 1920, 1080);
        assert_eq!(moved, Rect::new(1720, 0, 200, 150));

        // Near bottom edge -> toolbar flips ABOVE selection
        let near_bottom = Rect::new(500, 880, 400, 180);
        let tb_above = compute_toolbar_rect(near_bottom, 760, 74, 1920, 1080);
        assert!(tb_above.bottom <= near_bottom.top);

        // Full-height selection -> toolbar sits INSIDE near bottom edge
        let full_h = Rect::new(200, 4, 800, 1070);
        let tb_inside = compute_toolbar_rect(full_h, 760, 74, 1920, 1080);
        assert!(tb_inside.top >= full_h.top && tb_inside.bottom <= full_h.bottom);
    }

    #[test]
    fn reparse_tag_allowlist_permits_cloud_placeholders_and_rejects_symlinks_and_junctions() {
        assert_eq!(size_of::<Win32FindDataW>(), 592);
        // Microsoft Cloud Files placeholder tags (OneDrive Known Folder Move) -> ALLOWED
        assert!(is_allowed_reparse_tag(0x9000_0000));
        assert!(is_allowed_reparse_tag(0x9000_001A)); // IO_REPARSE_TAG_CLOUD
        assert!(is_allowed_reparse_tag(0x9000_101A)); // IO_REPARSE_TAG_CLOUD_1
        assert!(is_allowed_reparse_tag(0x9000_601A)); // IO_REPARSE_TAG_CLOUD_6
        assert!(is_allowed_reparse_tag(0x9000_0FFF));

        // Symlinks, junctions/mount points, AppExecLink, LX symlinks, and unknown tags -> REJECTED
        assert!(!is_allowed_reparse_tag(IO_REPARSE_TAG_SYMLINK));
        assert!(!is_allowed_reparse_tag(IO_REPARSE_TAG_MOUNT_POINT));
        assert!(!is_allowed_reparse_tag(0x8000_001B)); // IO_REPARSE_TAG_APPEXECLINK
        assert!(!is_allowed_reparse_tag(0xA000_001D)); // IO_REPARSE_TAG_LX_SYMLINK
        assert!(!is_allowed_reparse_tag(0x0000_0000));
        assert!(!is_allowed_reparse_tag(0xFFFF_FFFF));
    }

    #[test]
    fn save_png_atomic_increments_collision_suffix_and_never_overwrites() {
        let dir = std::env::temp_dir().join(format!(
            "rustwin-snip-collision-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let base_name = "RustWin_20260101_120000_000.png";
        let p0 = save_png_atomic(&dir, base_name, b"first").expect("first save");
        let p1 = save_png_atomic(&dir, base_name, b"second").expect("second save");
        let p2 = save_png_atomic(&dir, base_name, b"third").expect("third save");

        assert_eq!(p0.file_name().and_then(|n| n.to_str()), Some("RustWin_20260101_120000_000.png"));
        assert_eq!(p1.file_name().and_then(|n| n.to_str()), Some("RustWin_20260101_120000_000_1.png"));
        assert_eq!(p2.file_name().and_then(|n| n.to_str()), Some("RustWin_20260101_120000_000_2.png"));
        assert_eq!(fs::read(&p0).unwrap(), b"first");
        assert_eq!(fs::read(&p1).unwrap(), b"second");
        assert_eq!(fs::read(&p2).unwrap(), b"third");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pixelate_and_highlighter_handle_extreme_synthetic_inputs_without_panic() {
        let mut bgra = vec![128u8; 16 * 16 * 4];
        // Synthetic huge coordinates and huge block_size must not overflow or panic
        pixelate_bgra_region(
            &mut bgra,
            16,
            16,
            Rect { left: i32::MIN, top: i32::MIN, right: i32::MAX, bottom: i32::MAX },
            usize::MAX,
        );
        // Synthetic extreme coordinates & i32::MAX radius must not overflow or hang
        blend_highlighter_stroke(
            &mut bgra,
            16,
            16,
            &[
                Point { x: i32::MIN, y: 8 },
                Point { x: i32::MAX, y: 8 },
            ],
            Point { x: 0, y: 0 },
            (245, 158, 11),
            i32::MAX,
            110,
        );
        // Width > i32::MAX with short buffer must return safely without clamp panic
        pixelate_bgra_region(&mut bgra, u32::MAX, 1, Rect::new(0, 0, 10, 10), 4);
        blend_highlighter_stroke(
            &mut bgra,
            u32::MAX,
            1,
            &[Point { x: 0, y: 0 }],
            Point { x: 0, y: 0 },
            (255, 0, 0),
            10,
            100,
        );
    }

    fn rects_overlap(a: Rect, b: Rect) -> bool {
        a.left < b.right && b.left < a.right && a.top < b.bottom && b.top < a.bottom
    }

    #[test]
    fn scale_px_and_toolbar_layout_are_crisp_non_overlapping_and_complete_at_96_173_and_216_dpi() {
        assert_eq!(scale_px(52, 96), 52);
        assert_eq!(scale_px(52, 72), 52); // Clamped to >= 96 DPI
        assert_eq!(scale_px(0, 173), 1); // Always >= 1
        assert_eq!(scale_px(52, 173), 94);
        assert_eq!(scale_px(52, 216), 117);
        assert!(scale_px(20, 173) >= 36);

        for (dpi, scr_w, scr_h) in [
            (96u32, 1600, 900),
            (173u32, 2400, 1350),
            (216u32, 3840, 2160),
        ] {
            for ru in [true, false] {
                let sel = Rect {
                    left: scr_w * 14 / 100,
                    top: scr_h * 12 / 100,
                    right: scr_w * 86 / 100,
                    bottom: scr_h * 70 / 100,
                };
                let layout = compute_toolbar_layout(sel, scr_w, scr_h, dpi, ru);
                assert_eq!(
                    layout.fit_scale, 1.0,
                    "toolbar should fit at unshrunk scale=1.0 at dpi={dpi} scr={scr_w}x{scr_h} ru={ru}"
                );
                assert_eq!(
                    layout.hits.len(),
                    31,
                    "expected 31 hit zones (10 tools + 2 undo/redo + 7 swatches + 3 sizes + 9 actions) at dpi={dpi} ru={ru}"
                );

                // Every hit rect must be non-empty and fit strictly inside bar_rc
                for (idx, h) in layout.hits.iter().enumerate() {
                    assert!(h.rect.width() > 0 && h.rect.height() > 0, "empty hit #{idx}");
                    assert!(
                        h.rect.left >= layout.bar_rc.left
                            && h.rect.right <= layout.bar_rc.right
                            && h.rect.top >= layout.bar_rc.top
                            && h.rect.bottom <= layout.bar_rc.bottom,
                        "hit #{idx} ({:?}) outside bar_rc {:?} at dpi={dpi} ru={ru}",
                        h.rect,
                        layout.bar_rc
                    );
                }

                // Zero pairwise overlap among all 31 hit zones
                for i in 0..layout.hits.len() {
                    for j in (i + 1)..layout.hits.len() {
                        assert!(
                            !rects_overlap(layout.hits[i].rect, layout.hits[j].rect),
                            "overlapping hit rects #{i} ({:?}) and #{j} ({:?}) at dpi={dpi} ru={ru}",
                            layout.hits[i].rect,
                            layout.hits[j].rect
                        );
                    }
                }

                // Verify all 10 tools, Undo/Redo, 7 swatches, 3 sizes, and 9 actions exist
                for tool in TOOLBAR_TOOLS {
                    let hit = layout
                        .hits
                        .iter()
                        .find(|h| h.action == EditorAction::Tool(tool))
                        .expect("tool hit present");
                    if dpi == 173 {
                        assert!(
                            hit.rect.height() >= 80,
                            "tool {tool:?} height {}px < 80px at 173 DPI",
                            hit.rect.height()
                        );
                    } else if dpi == 216 {
                        assert!(
                            hit.rect.height() >= 110,
                            "tool {tool:?} height {}px < 110px at 216 DPI",
                            hit.rect.height()
                        );
                    }
                }
                for act in [
                    EditorAction::Undo,
                    EditorAction::Redo,
                    EditorAction::Copy,
                    EditorAction::CopyAndSave,
                    EditorAction::SavePng,
                    EditorAction::Pin,
                    EditorAction::Ocr,
                    EditorAction::ColorPicker,
                    EditorAction::Delay,
                    EditorAction::OpenSnipsFolder,
                    EditorAction::Cancel,
                ] {
                    assert!(
                        layout.hits.iter().any(|h| h.action == act),
                        "missing action {act:?}"
                    );
                }
                for c in 0..7 {
                    assert!(
                        layout.hits.iter().any(|h| h.action == EditorAction::Color(c)),
                        "missing color swatch {c}"
                    );
                }
                for s in 0..3 {
                    assert!(
                        layout.hits.iter().any(|h| h.action == EditorAction::Stroke(s)),
                        "missing stroke size {s}"
                    );
                }
            }
        }
    }

    #[test]
    fn sharex_window_snap_loupe_shift_snap_and_filename_format_work() {
        // Z-order hover window auto-snap picks topmost window first
        let wins = [
            Rect::new(200, 200, 400, 300), // top
            Rect::new(100, 100, 800, 600), // behind
        ];
        assert_eq!(find_hover_window(&wins, 250, 250), Some(wins[0]));
        assert_eq!(find_hover_window(&wins, 120, 120), Some(wins[1]));
        assert_eq!(find_hover_window(&wins, 20, 20), None);

        // Shift 45-degree line snap & exact square snap
        let from = Point { x: 100, y: 100 };
        let snapped_h = snap_line_45_deg(from, Point { x: 200, y: 110 });
        assert_eq!(snapped_h.y, 100);
        assert!(snapped_h.x >= 200);
        let snapped_diag = snap_line_45_deg(from, Point { x: 195, y: 185 });
        assert_eq!(snapped_diag.x - from.x, snapped_diag.y - from.y);
        let sq = snap_rect_square(Point { x: 100, y: 100 }, Point { x: 180, y: 130 });
        assert_eq!(sq.width(), 80);
        assert_eq!(sq.height(), 80);

        // 9x9 loupe extraction and pixel RGB sampling
        let mut bgra = vec![0u8; 16 * 16 * 4];
        let idx = (8 * 16 + 8) * 4;
        bgra[idx..idx + 4].copy_from_slice(&[0x33, 0x22, 0x11, 0xFF]); // B=0x33, G=0x22, R=0x11
        assert_eq!(sample_pixel_rgb(&bgra, 16, 16, 8, 8), (0x11, 0x22, 0x33));
        let patch = extract_loupe_9x9_bgra(&bgra, 16, 16, 8, 8);
        assert_eq!(patch.len(), (LOUPE_GRID * LOUPE_GRID * 4) as usize);
        let center = ((4 * LOUPE_GRID + 4) * 4) as usize;
        assert_eq!(&patch[center..center + 4], &[0x33, 0x22, 0x11, 0xFF]);

        // Snips YYYY-MM folder and Snip_YYYY-MM-DD_HH-MM-SS.png naming
        let st = SystemTimeWin {
            w_year: 2026,
            w_month: 4,
            w_day: 9,
            w_hour: 15,
            w_minute: 7,
            w_second: 3,
            ..Default::default()
        };
        let (month_dir, fname) = snips_month_and_filename_from_time(&st);
        assert_eq!(month_dir, "2026-04");
        assert_eq!(fname, "Snip_2026-04-09_15-07-03.png");
    }

    #[test]
    fn zero_accidental_data_loss_preserves_annotations_on_outside_click_and_right_click() {
        let mut st = EditorState {
            vx: 0,
            vy: 0,
            width: 800,
            height: 600,
            dpi: 96,
            ru: true,
            pal: SnipChromePalette::default_dark(),
            is_system_theme: false,
            bright: OwnedDibSurface::new_blank(1, 1).expect("1x1 bright"),
            dim: OwnedDibSurface::new_blank(1, 1).expect("1x1 dim"),
            back: OwnedDibSurface::new_blank(1, 1).expect("1x1 back"),
            window_rects: vec![Rect::new(10, 10, 200, 150)],
            hover_window: None,
            selection: Some(Rect::new(100, 100, 300, 200)),
            tool: Tool::Text,
            color_idx: 0,
            stroke_idx: 1,
            delay_secs: 3,
            drag: DragMode::None,
            stack: AnnotationStack::default(),
            selected_ann: None,
            in_progress: None,
            text_edit: Some(InlineTextEdit::from_text(Point { x: 120, y: 120 }, "Draft")),
            hover_pt: Point { x: 20, y: 20 },
            hits: Vec::new(),
            outcome: EditorOutcome::Cancel,
            font_ui: 0,
            font_btn: 0,
            font_small: 0,
            font_mono: 0,
            font_text: [0; 3],
            font_badge: 0,
        };

        // Right-click while text_edit is active MUST cancel text_edit without closing editor
        let (close, repaint) = st.handle_right_click();
        assert!(!close && repaint);
        assert!(st.text_edit.is_none());
        assert!(st.selection.is_some());

        // Add an annotation, then click 1px outside selection -> MUST NOT wipe annotations or selection!
        st.stack.push(Annotation::Line {
            from: Point { x: 110, y: 110 },
            to: Point { x: 250, y: 180 },
            color: COLOR_SWATCHES[0],
            thickness: 4,
        });
        let (cap, rep) = st.handle_click_outside_selection(Point { x: 99, y: 150 });
        assert!(!cap && !rep);
        assert_eq!(st.stack.items.len(), 1);
        assert_eq!(st.selection, Some(Rect::new(100, 100, 300, 200)));

        // When stack IS empty, outside click starts fresh selection cleanly
        st.stack.items.clear();
        let (cap2, rep2) = st.handle_click_outside_selection(Point { x: 20, y: 20 });
        assert!(cap2 && rep2);
        assert!(matches!(
            st.drag,
            DragMode::CreatingSelection {
                snap_candidate: Some(_),
                ..
            }
        ));
    }

    #[test]
    fn offscreen_test_render_snip_produces_valid_png_at_173_and_216_dpi_ru_and_en() {
        for (dpi, lang, tag) in [
            (173u32, Some(true), "173-ru"),
            (216u32, Some(true), "216-ru"),
            (216u32, Some(false), "216-en"),
        ] {
            let out = std::env::temp_dir().join(format!(
                "rustwin-snip-render-test-{}-{tag}.png",
                std::process::id()
            ));
            let _ = fs::remove_file(&out);
            render_snip_test_png_with_lang(&out, dpi, lang).expect("offscreen render succeeds");
            let bytes = fs::read(&out).expect("read rendered PNG");
            assert!(bytes.len() > 100_000, "expected full-resolution PNG bytes for {tag}");
            assert_eq!(&bytes[0..8], &[137, 80, 78, 71, 13, 10, 26, 10]);
            let _ = fs::remove_file(&out);
        }
    }

    #[test]
    fn toolbar_hover_tooltips_cover_all_actions_and_flip_cleanly() {
        for ru in [true, false] {
            for tool in TOOLBAR_TOOLS {
                let tip = toolbar_tooltip_text(EditorAction::Tool(tool), ru);
                assert!(tip.starts_with('['), "tool tooltip should include hotkey: {tip}");
            }
            assert!(toolbar_tooltip_text(EditorAction::Delay, ru).contains('3'));
            assert!(
                toolbar_tooltip_text(EditorAction::OpenSnipsFolder, ru)
                    .contains(r"Pictures\RustWin Snips")
            );
            assert!(toolbar_tooltip_text(EditorAction::Cancel, ru).contains("Esc"));
            assert!(toolbar_tooltip_text(EditorAction::Stroke(0), ru).contains('S'));
            assert!(toolbar_tooltip_text(EditorAction::Stroke(1), ru).contains('M'));
            assert!(toolbar_tooltip_text(EditorAction::Stroke(2), ru).contains('L'));
        }

        // Below toolbar when room exists
        let bar_mid = Rect::new(200, 400, 900, 128);
        let hit = Rect::new(220, 410, 62, 52);
        let below = compute_tooltip_rect(hit, bar_mid, 240, 28, 1920, 1080, 96);
        assert!(below.top >= bar_mid.bottom);

        // Flips ABOVE toolbar when bar is near bottom edge
        let bar_low = Rect::new(200, 940, 900, 128);
        let hit_low = Rect::new(220, 950, 62, 52);
        let above = compute_tooltip_rect(hit_low, bar_low, 240, 28, 1920, 1080, 96);
        assert!(above.bottom <= bar_low.top);
    }

    #[test]
    fn text_size_mapping_inline_edit_and_delay_cycle_work_cleanly() {
        // S / M / L -> 16px / 24px / 36px
        assert_eq!(text_font_px_for_size_idx(0), 16);
        assert_eq!(text_font_px_for_size_idx(1), 24);
        assert_eq!(text_font_px_for_size_idx(2), 36);
        assert_eq!(text_size_idx_from_stored(16), 0);
        assert_eq!(text_size_idx_from_stored(24), 1);
        assert_eq!(text_size_idx_from_stored(36), 2);
        assert_eq!(text_size_idx_from_stored(2), 0);
        assert_eq!(text_size_idx_from_stored(4), 1);
        assert_eq!(text_size_idx_from_stored(7), 2);

        // InlineTextEdit: Cyrillic, emoji (UTF-16 surrogate pair), caret movement, delete, Shift+Enter, paste, 512 limit
        let mut ed = InlineTextEdit::new(Point { x: 10, y: 20 });
        assert!(ed.insert_str("Привет мир"));
        assert!(ed.move_left()); // before 'р'
        assert!(ed.move_left()); // before 'и'
        assert!(ed.delete_forward()); // deletes 'и' -> "Привет мр"
        assert_eq!(ed.text, "Привет мр");
        assert!(ed.move_home(false));
        assert_eq!(ed.caret, 0);
        assert!(ed.insert_str("🔥 ")); // 4-byte emoji at start
        assert!(ed.move_end(false));
        assert!(ed.insert_char('\n')); // Shift+Enter multiline
        // Feed UTF-16 surrogate pair for 🚀 (U+1F680: 0xD83D, 0xDE80)
        assert!(!ed.push_utf16_unit(0xD83D));
        assert!(ed.push_utf16_unit(0xDE80));
        assert_eq!(ed.text, "🔥 Привет мр\n🚀");
        assert!(ed.backspace());
        assert_eq!(ed.text, "🔥 Привет мр\n");

        // 512-char limit preserves exact UTF-8 boundaries
        let big = "Я".repeat(600);
        let mut ed_cap = InlineTextEdit::new(Point { x: 0, y: 0 });
        assert!(ed_cap.insert_str(&big));
        assert_eq!(ed_cap.text.chars().count(), MAX_INLINE_TEXT_CHARS);

        // Delay cycle: 3s -> 5s -> 10s -> 3s + dynamic tooltip
        assert_eq!(next_delay_secs(3), 5);
        assert_eq!(next_delay_secs(5), 10);
        assert_eq!(next_delay_secs(10), 3);
        assert!(toolbar_tooltip_text_with_delay(EditorAction::Delay, true, 5).contains('5'));
        assert!(toolbar_tooltip_text_with_delay(EditorAction::Delay, false, 10).contains("10"));
    }

    #[test]
    fn annotation_hit_test_and_selective_delete_remove_only_clicked_item() {
        let mut stack = AnnotationStack::default();
        stack.push(Annotation::Rect {
            rect: Rect::new(50, 50, 100, 80),
            color: COLOR_SWATCHES[0],
            thickness: 4,
        });
        stack.push(Annotation::Arrow {
            from: Point { x: 200, y: 200 },
            to: Point { x: 350, y: 200 },
            color: COLOR_SWATCHES[1],
            thickness: 4,
        });
        stack.push(Annotation::Text {
            pos: Point { x: 400, y: 100 },
            text: "Test L".into(),
            color: COLOR_SWATCHES[5],
            size: 36,
        });

        // Clicking each annotation hits its exact index
        assert_eq!(hit_test_annotation(&stack.items, Point { x: 80, y: 80 }, 96), Some(0));
        assert_eq!(hit_test_annotation(&stack.items, Point { x: 275, y: 202 }, 96), Some(1));
        assert_eq!(hit_test_annotation(&stack.items, Point { x: 420, y: 120 }, 96), Some(2));
        assert_eq!(hit_test_annotation(&stack.items, Point { x: 10, y: 10 }, 96), None);

        // Selective delete removes ONLY the middle item (index 1), preserving 0 and 2!
        let removed = stack.remove_at(1).expect("remove middle arrow");
        assert!(matches!(removed, Annotation::Arrow { .. }));
        assert_eq!(stack.items.len(), 2);
        assert!(matches!(stack.items[0], Annotation::Rect { .. }));
        assert!(matches!(stack.items[1], Annotation::Text { size: 36, .. }));
    }

    #[test]
    fn snip_toolbar_palette_uses_windows_native_fluent_and_preserves_solar_forge_amber() {
        use rustwin_vram::win_visual::*;
        let guard = crate::WinVisualOverrideGuard::acquire(Some((true, true, rgb(0, 120, 212))));
        let vis_light = cached_win_visual();
        for alias in ["system", "native", "windows", "slate"] {
            let p = snip_palette_for_theme(alias);
            assert!(p.is_light, "expected light toolbar for {alias}");
            assert_eq!(p.bg_bar, WIN_LIGHT_BG);
            assert_eq!(p.bar_border, WIN_LIGHT_BORDER);
            assert_eq!(p.btn_act, vis_light.app_accent());
            assert_eq!(p.btn_act_ink, vis_light.app_accent_ink());
            assert_ne!(p.btn_act, COL_BTN_ACT);
        }

        guard.set(Some((false, false, rgb(232, 17, 35))));
        let vis_dark = cached_win_visual();
        let p_dark = snip_palette_for_theme("system");
        assert!(!p_dark.is_light);
        assert_eq!(p_dark.bg_bar, WIN_DARK_BG);
        assert_eq!(p_dark.bar_border, WIN_DARK_BORDER);
        assert_eq!(p_dark.btn_act, vis_dark.app_accent());
        assert_eq!(p_dark.btn_act_ink, vis_dark.app_accent_ink());

        let solar = snip_palette_for_theme("solar-forge");
        assert!(!solar.is_light);
        assert_eq!(solar.btn_act, COL_BTN_ACT);
        assert_eq!(solar.bg_bar, COL_BG_BAR);
    }

    #[test]
    fn fast_crc32_and_adler32_match_reference_across_empty_and_multi_nmax_buffers() {
        fn ref_crc32(data: &[u8]) -> u32 {
            let mut crc = 0xFFFF_FFFFu32;
            for &b in data {
                crc ^= u32::from(b);
                for _ in 0..8 {
                    let mask = (crc & 1).wrapping_neg();
                    crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
                }
            }
            !crc
        }
        fn ref_adler32(data: &[u8]) -> u32 {
            const MOD: u32 = 65521;
            let mut s1 = 1u32;
            let mut s2 = 0u32;
            for &b in data {
                s1 = (s1 + u32::from(b)) % MOD;
                s2 = (s2 + s1) % MOD;
            }
            (s2 << 16) | s1
        }
        assert_eq!(crc32_ieee(&[]), ref_crc32(&[]));
        assert_eq!(adler32(&[]), ref_adler32(&[]));
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
        assert_eq!(adler32(b"Wikipedia"), 0x11E6_0398);
        // Multi-chunk (> 2 * 5552) max-byte stress input to test u32 non-overflow at NMAX boundary.
        let stress_ff = vec![0xFFu8; 13_000];
        assert_eq!(crc32_ieee(&stress_ff), ref_crc32(&stress_ff));
        assert_eq!(adler32(&stress_ff), ref_adler32(&stress_ff));
    }

    #[test]
    fn clipped_highlighter_and_dim_fast_respect_clip_bounds_without_bleed() {
        let mut buf = vec![0x40u8; 40 * 40 * 4];
        let clip = Rect { left: 10, top: 10, right: 20, bottom: 20 };
        // Stroke crosses across clip boundary into dimmed region: pixels outside clip MUST remain untouched.
        blend_highlighter_stroke_clipped(
            &mut buf,
            40,
            40,
            &[Point { x: 2, y: 15 }, Point { x: 35, y: 15 }],
            Point { x: 0, y: 0 },
            clip,
            (255, 220, 0),
            6,
            110,
        );
        // Inside clip changed
        let inside = (15 * 40 + 15) * 4;
        assert_ne!(&buf[inside..inside + 3], &[0x40, 0x40, 0x40]);
        // Outside clip untouched (counterexample against bleed)
        let outside_l = (15 * 40 + 5) * 4;
        let outside_r = (15 * 40 + 25) * 4;
        assert_eq!(&buf[outside_l..outside_l + 4], &[0x40, 0x40, 0x40, 0x40]);
        assert_eq!(&buf[outside_r..outside_r + 4], &[0x40, 0x40, 0x40, 0x40]);

        // Dim fast produces proportional ~48% channels and opaque alpha=255
        let src = [200u8, 100, 50, 0, 255, 0, 128, 12];
        let mut dst = [0u8; 8];
        dim_bgra_fast(&src, &mut dst);
        assert_eq!(dst, [96, 48, 24, 255, 122, 0, 61, 255]);
    }
}
