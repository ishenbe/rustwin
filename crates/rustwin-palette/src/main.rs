//! `rustwin-palette` — Zero-VRAM (<3 ms) Native Win32 Command Palette,
//! Ultra-Fast Window Switcher (`Win+Alt+W`), and Searchable Clipboard Picker (`Win+Alt+V`).
//!
//! Pure Win32 GDI/ClearType double-buffered rendering (0 external crates, 0 WebView2, 0 MiB VRAM):
//! - `Win+Alt+Space` (default SAFE): Unified Spotlight + Open Windows + Native App Icons + Live Math (`=`)
//! - `Win+Alt+W` (`--windows`): Instant MRU Window Switcher (`Shift+Del` closes window)
//! - `Win+Alt+V` (`--clip`): Searchable secret-filtered Clipboard History picker
//! - `--once-json [--query <q>]`: Read-only diagnostic JSON snapshot (for automated verification)

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod color_picker;
mod icons;
mod items;
mod ocr_snip;
mod pin_win;
mod scratchpad;
mod snip_editor;
mod transforms;

use std::cell::RefCell;
use std::collections::HashSet;
use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use icons::{PaletteIconStore, WM_APP_ICON_READY};
use items::{
    FreqMap, ItemAction, ItemKind, PaletteItem, PaletteMode, build_transform_items,
    close_window_gracefully, collect_ai_actions, collect_clipboard_items, collect_curated_actions,
    collect_curated_actions_fast, collect_dialog_jump_items, collect_discovered_apps,
    collect_local_files, collect_open_windows, current_foreground_window, delete_clipboard_entry,
    execute_action, filter_items_with_freq, format_timer_duration, load_freq_map, pulse_osd_event,
    record_item_launch, resolved_intent_to_palette_item, to_wide_nul, toggle_clipboard_pin,
};
use rustwin_vram::intent::{IntentItem, build_catalog, resolve_smart};

// Win32 Constants
const CS_HREDRAW: u32 = 0x0002;
const CS_VREDRAW: u32 = 0x0001;
const WS_POPUP: u32 = 0x8000_0000;
const WS_EX_TOPMOST: u32 = 0x0000_0008;
const WS_EX_TOOLWINDOW: u32 = 0x0000_0080;
const SW_SHOW: i32 = 5;
const IDC_ARROW: usize = 32512;
const IDC_HAND: usize = 32649;
const TME_LEAVE: u32 = 0x0000_0002;
const SWP_NOMOVE: u32 = 0x0002;
const SWP_NOZORDER: u32 = 0x0004;
const SWP_NOACTIVATE: u32 = 0x0010;
const MONITOR_DEFAULTTONEAREST: u32 = 2;
const DWMWA_WINDOW_CORNER_PREFERENCE: u32 = 33;
const DWMWA_BORDER_COLOR: u32 = 34;
const DWMWCP_ROUND: u32 = 2;

const WM_DESTROY: u32 = 0x0002;
const WM_PAINT: u32 = 0x000F;
const WM_CLOSE: u32 = 0x0010;
const WM_ERASEBKGND: u32 = 0x0014;
const WM_SETTINGCHANGE: u32 = 0x001A;
const WM_ACTIVATE: u32 = 0x0006;
const WM_SETCURSOR: u32 = 0x0020;
const WM_KEYDOWN: u32 = 0x0100;
const WM_CHAR: u32 = 0x0102;
const WM_TIMER: u32 = 0x0113;
const WM_MOUSEMOVE: u32 = 0x0200;
const WM_LBUTTONDOWN: u32 = 0x0201;
const WM_MOUSEWHEEL: u32 = 0x020A;
const WM_MOUSELEAVE: u32 = 0x02A3;
const WM_DWMCOLORIZATIONCOLORCHANGED: u32 = 0x0320;
const WM_APP_AI_INTENT: u32 = 0x8011;
const WM_APP_ITEMS_READY: u32 = 0x8013;
const TIMER_AI_DEBOUNCE: usize = 9;
const WA_INACTIVE: usize = 0;
const MB_ICONASTERISK: u32 = 0x0000_0040;

const VK_BACK: usize = 0x08;
const VK_TAB: usize = 0x09;
const VK_RETURN: usize = 0x0D;
const VK_SHIFT: i32 = 0x10;
const VK_CONTROL: i32 = 0x11;
const VK_ESCAPE: usize = 0x1B;
const VK_PRIOR: usize = 0x21; // PgUp
const VK_NEXT: usize = 0x22;  // PgDn
const VK_END: usize = 0x23;
const VK_HOME: usize = 0x24;
const VK_UP: usize = 0x26;
const VK_DOWN: usize = 0x28;
const VK_DELETE: usize = 0x2E;
const VK_P: usize = 0x50;
const VK_U: usize = 0x55;
const VK_V: usize = 0x56;

const GWLP_USERDATA: i32 = -21;
const TRANSPARENT: i32 = 1;
const DT_LEFT: u32 = 0x0000;
const DT_CENTER: u32 = 0x0001;
const DT_RIGHT: u32 = 0x0002;
const DT_VCENTER: u32 = 0x0004;
const DT_SINGLELINE: u32 = 0x0020;
const DT_END_ELLIPSIS: u32 = 0x0000_8000;
const DT_NOPREFIX: u32 = 0x0000_0800;
const SRCCOPY: u32 = 0x00CC_0020;
const CLEARTYPE_QUALITY: u32 = 5;
const FW_NORMAL: i32 = 400;
const FW_SEMIBOLD: i32 = 600;
const FW_BOLD: i32 = 700;
const PS_SOLID: i32 = 0;

const FR_PRIVATE: u32 = 0x10;

// Dynamic Multi-Theme COLORREF palette synced with `display-comfort.toml`
const fn rgb(r: u8, g: u8, b: u8) -> u32 {
    (r as u32) | ((g as u32) << 8) | ((b as u32) << 16)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PalTheme {
    is_system: bool,
    bg: u32,
    header: u32,
    row_sel: u32,
    row_hover: u32,
    border: u32,
    text: u32,
    text_row: u32,
    muted: u32,
    accent: u32,
    pill_bg: u32,
    col_cyan: u32,
    col_amber: u32,
    col_violet: u32,
    col_green: u32,
    col_coral: u32,
    col_os: u32,
}

fn palette_style_for(theme: &str, font: &str) -> (PalTheme, String) {
    let norm_theme = theme.trim().to_ascii_lowercase();
    let mut norm_font = font.trim().to_ascii_lowercase();
    let pal = match norm_theme.as_str() {
        "system" | "native" | "windows" | "slate" => {
            use rustwin_vram::win_visual::*;
            norm_font = "system".to_string();
            let vis = cached_win_visual();
            if vis.apps_light {
                PalTheme {
                    is_system: true,
                    bg: WIN_LIGHT_BG,
                    header: WIN_LIGHT_SURFACE,
                    row_sel: vis.selected_light,
                    row_hover: WIN_LIGHT_HOVER,
                    border: WIN_LIGHT_BORDER,
                    text: WIN_LIGHT_TEXT,
                    text_row: WIN_LIGHT_TEXT,
                    muted: WIN_LIGHT_MUTED,
                    accent: vis.accent_on_light,
                    pill_bg: WIN_LIGHT_SURFACE_ALT,
                    col_cyan: rgb(0, 95, 184),
                    col_amber: rgb(157, 93, 0),
                    col_violet: rgb(107, 63, 160),
                    col_green: rgb(15, 123, 15),
                    col_coral: rgb(196, 43, 28),
                    col_os: WIN_LIGHT_TEXT_SEC,
                }
            } else {
                PalTheme {
                    is_system: true,
                    bg: WIN_DARK_BG,
                    header: WIN_DARK_SURFACE,
                    row_sel: vis.selected_dark,
                    row_hover: WIN_DARK_HOVER,
                    border: WIN_DARK_BORDER,
                    text: WIN_DARK_TEXT,
                    text_row: WIN_DARK_TEXT_SEC,
                    muted: WIN_DARK_MUTED,
                    accent: vis.accent_on_dark,
                    pill_bg: WIN_DARK_SURFACE_ALT,
                    col_cyan: rgb(96, 205, 255),
                    col_amber: rgb(247, 178, 59),
                    col_violet: rgb(192, 154, 255),
                    col_green: rgb(108, 203, 95),
                    col_coral: rgb(255, 153, 164),
                    col_os: WIN_DARK_TEXT_SEC,
                }
            }
        }
        "nebula-glass" => PalTheme {
            is_system: false,
            bg: rgb(9, 11, 26),
            header: rgb(19, 23, 43),
            row_sel: rgb(42, 30, 74),
            row_hover: rgb(26, 31, 58),
            border: rgb(46, 55, 96),
            text: rgb(243, 245, 255),
            text_row: rgb(218, 224, 244),
            muted: rgb(158, 168, 202),
            accent: rgb(167, 123, 255),
            pill_bg: rgb(26, 31, 58),
            col_cyan: rgb(56, 232, 255),
            col_amber: rgb(245, 166, 35),
            col_violet: rgb(192, 132, 252),
            col_green: rgb(59, 227, 138),
            col_coral: rgb(255, 107, 122),
            col_os: rgb(218, 224, 244),
        },
        "orbital-cockpit" => PalTheme {
            is_system: false,
            bg: rgb(11, 16, 24),
            header: rgb(18, 26, 38),
            row_sel: rgb(18, 44, 68),
            row_hover: rgb(24, 35, 52),
            border: rgb(39, 57, 82),
            text: rgb(239, 246, 255),
            text_row: rgb(214, 226, 242),
            muted: rgb(148, 168, 194),
            accent: rgb(56, 189, 248),
            pill_bg: rgb(22, 33, 49),
            col_cyan: rgb(56, 189, 248),
            col_amber: rgb(245, 183, 49),
            col_violet: rgb(168, 130, 255),
            col_green: rgb(45, 212, 143),
            col_coral: rgb(248, 113, 113),
            col_os: rgb(214, 226, 242),
        },
        "luminous-studio" => PalTheme {
            is_system: false,
            bg: rgb(6, 7, 10),
            header: rgb(18, 20, 27),
            row_sel: rgb(52, 30, 18),
            row_hover: rgb(25, 29, 39),
            border: rgb(41, 47, 63),
            text: rgb(248, 250, 252),
            text_row: rgb(220, 226, 236),
            muted: rgb(156, 163, 184),
            accent: rgb(255, 138, 76),
            pill_bg: rgb(24, 27, 36),
            col_cyan: rgb(54, 229, 220),
            col_amber: rgb(245, 166, 35),
            col_violet: rgb(176, 136, 255),
            col_green: rgb(74, 222, 128),
            col_coral: rgb(251, 90, 101),
            col_os: rgb(220, 226, 236),
        },
        "daylight-studio" | "daylight" | "light" => PalTheme {
            is_system: false,
            bg: rgb(246, 247, 251),
            header: rgb(255, 255, 255),
            row_sel: rgb(254, 243, 199),
            row_hover: rgb(238, 242, 248),
            border: rgb(203, 213, 225),
            text: rgb(17, 24, 39),
            text_row: rgb(30, 41, 59),     // WCAG >11:1 on #F6F7FB
            muted: rgb(71, 85, 105),       // WCAG >6.8:1
            accent: rgb(180, 83, 9),       // #B45309 WCAG 5.02:1 on white
            pill_bg: rgb(234, 239, 247),
            col_cyan: rgb(3, 105, 161),    // #0369A1 WCAG 5.9:1
            col_amber: rgb(180, 83, 9),    // #B45309 WCAG 5.0:1
            col_violet: rgb(109, 40, 217), // #6D28D9 WCAG 6.7:1
            col_green: rgb(21, 128, 61),   // #15803D WCAG 5.1:1
            col_coral: rgb(185, 28, 28),   // #B91C1C WCAG 6.4:1
            col_os: rgb(51, 65, 85),       // #334155 WCAG 9.8:1
        },
        _ => PalTheme {
            is_system: false,
            bg: rgb(10, 13, 18),
            header: rgb(19, 24, 32),
            row_sel: rgb(46, 34, 16),
            row_hover: rgb(26, 33, 44),
            border: rgb(40, 50, 66),
            text: rgb(244, 247, 250),
            text_row: rgb(215, 224, 236),
            muted: rgb(155, 168, 188),
            accent: rgb(245, 166, 35),
            pill_bg: rgb(24, 30, 40),
            col_cyan: rgb(44, 230, 245),
            col_amber: rgb(245, 166, 35),
            col_violet: rgb(167, 139, 250),
            col_green: rgb(56, 224, 140),
            col_coral: rgb(244, 93, 76),
            col_os: rgb(215, 224, 236),
        },
    };
    (pal, norm_font)
}

fn load_palette_style() -> (PalTheme, String) {
    let dir = rustwin_vram::paths::data_dir();
    let raw = std::fs::read_to_string(dir.join("display-comfort.toml")).unwrap_or_default();
    let mut theme = "solar-forge".to_string();
    let mut font = "unbounded".to_string();
    for line in raw.lines() {
        let t = line.split('#').next().unwrap_or("").trim();
        if let Some((k, v)) = t.split_once('=') {
            let val = v.trim().trim_matches('"').to_ascii_lowercase();
            if k.trim() == "ui_theme" {
                theme = val;
            } else if k.trim() == "ui_font" {
                font = val;
            }
        }
    }
    palette_style_for(&theme, &font)
}

fn resolve_font_pack_faces(
    font_pack: &str,
    mut try_ttf: impl FnMut(&str) -> bool,
) -> (&'static str, &'static str, &'static str) {
    let fallback_ui = rustwin_vram::nt_basis::ui_font_fallback();
    let fallback_mono = rustwin_vram::nt_basis::mono_font_fallback();
    match font_pack.trim().to_ascii_lowercase().as_str() {
        "system" | "native" | "windows" | "geologica" => (fallback_ui, fallback_ui, fallback_mono),
        "exo2" => {
            let has_exo2 = try_ttf("Exo2-SemiBold.ttf");
            let has_onest = !has_exo2 && try_ttf("Onest-SemiBold.ttf");
            let has_jb = try_ttf("JetBrainsMono-Medium.ttf");
            (
                if has_exo2 { "Exo 2" } else { fallback_ui },
                if has_exo2 { "Exo 2" } else if has_onest { "Onest" } else { fallback_ui },
                if has_jb { "JetBrains Mono" } else { fallback_mono },
            )
        }
        "manrope" => {
            let has_onest = try_ttf("Onest-SemiBold.ttf");
            let has_jb = try_ttf("JetBrainsMono-Medium.ttf");
            (
                if has_onest { "Onest" } else { fallback_ui },
                if has_onest { "Onest" } else { fallback_ui },
                if has_jb { "JetBrains Mono" } else { fallback_mono },
            )
        }
        _ => {
            let has_unbounded = try_ttf("Unbounded-Bold.ttf");
            let has_onest = try_ttf("Onest-SemiBold.ttf");
            let has_jb = try_ttf("JetBrainsMono-Medium.ttf");
            (
                if has_unbounded { "Unbounded" } else { fallback_ui },
                if has_onest { "Onest" } else { fallback_ui },
                if has_jb { "JetBrains Mono" } else { fallback_mono },
            )
        }
    }
}

const BASE_W: i32 = 760;
const BASE_W_WINDOWS: i32 = 1040;
const BASE_LIST_W_WINDOWS: i32 = 620;
const BASE_HEADER_H: i32 = 58;
const BASE_ROW_H: i32 = 52;
const BASE_FOOTER_H: i32 = 34;
const MAX_VISIBLE_ROWS: usize = 8;
const WINDOW_CLASS: &str = "RustWinPaletteClass";

const DWM_TNP_RECTDESTINATION: u32 = 0x0000_0001;
const DWM_TNP_OPACITY: u32 = 0x0000_0004;
const DWM_TNP_VISIBLE: u32 = 0x0000_0008;
const DWM_TNP_SOURCECLIENTAREAONLY: u32 = 0x0000_0010;

#[repr(C)]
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
#[derive(Clone, Copy)]
struct Size {
    cx: i32,
    cy: i32,
}

/// Exact Win32 `DWM_THUMBNAIL_PROPERTIES` ABI (`dwmapi.h` uses `#include <pshpack1.h>`, 45 bytes).
#[repr(C, packed)]
struct DwmThumbnailProperties {
    dw_flags: u32,
    rc_destination: Rect,
    rc_source: Rect,
    opacity: u8,
    f_visible: i32,
    f_source_client_area_only: i32,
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
    fn GetCurrentThreadId() -> u32;
}

#[link(name = "user32")]
unsafe extern "system" {
    fn SetProcessDpiAwarenessContext(value: isize) -> i32;
    fn GetDpiForWindow(hwnd: isize) -> u32;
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
    fn TrackMouseEvent(lpEventTrack: *mut TrackMouseEvent) -> i32;
    fn SetWindowPos(
        hWnd: isize,
        hWndInsertAfter: isize,
        x: i32,
        y: i32,
        cx: i32,
        cy: i32,
        uFlags: u32,
    ) -> i32;
    fn GetCursorPos(lpPoint: *mut Point) -> i32;
    fn MonitorFromPoint(pt: Point, dwFlags: u32) -> isize;
    fn GetMonitorInfoW(hMonitor: isize, lpmi: *mut MonitorInfo) -> i32;
    fn SetWindowLongPtrW(hWnd: isize, nIndex: i32, dwNewLong: isize) -> isize;
    fn GetWindowLongPtrW(hWnd: isize, nIndex: i32) -> isize;
    fn GetKeyState(nVirtKey: i32) -> i16;
    fn SetForegroundWindow(hWnd: isize) -> i32;
    fn SetFocus(hWnd: isize) -> isize;
    fn GetWindowThreadProcessId(hWnd: isize, lpdwProcessId: *mut u32) -> u32;
    fn AttachThreadInput(idAttach: u32, idAttachTo: u32, fAttach: i32) -> i32;
    fn FillRect(hDC: isize, lprc: *const Rect, hbr: isize) -> i32;
    fn FrameRect(hDC: isize, lprc: *const Rect, hbr: isize) -> i32;
    fn DrawTextW(hdc: isize, lpchText: *const u16, cchText: i32, lprc: *mut Rect, format: u32) -> i32;
    fn MoveWindow(hWnd: isize, x: i32, y: i32, w: i32, h: i32, repaint: i32) -> i32;
    fn SetTimer(hWnd: isize, nIDEvent: usize, uElapse: u32, lpTimerFunc: *const c_void) -> usize;
    fn KillTimer(hWnd: isize, uIDEvent: usize) -> i32;
    fn MessageBeep(uType: u32) -> i32;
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
    fn MoveToEx(hdc: isize, x: i32, y: i32, lppt: *mut Point) -> i32;
    fn LineTo(hdc: isize, x: i32, y: i32) -> i32;
    fn SetBkMode(hdc: isize, mode: i32) -> i32;
    fn SetTextColor(hdc: isize, color: u32) -> u32;
    fn GetTextExtentPoint32W(hdc: isize, lpString: *const u16, c: i32, psizl: *mut Size) -> i32;
    fn AddFontResourceExW(name: *const u16, fl: u32, res: *mut c_void) -> i32;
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
    fn DwmRegisterThumbnail(
        hwndDestination: isize,
        hwndSource: isize,
        phThumbnailId: *mut isize,
    ) -> i32;
    fn DwmUnregisterThumbnail(hThumbnailId: isize) -> i32;
    fn DwmQueryThumbnailSourceSize(hThumbnail: isize, pSize: *mut Size) -> i32;
    fn DwmUpdateThumbnailProperties(
        hThumbnailId: isize,
        ptnProperties: *const DwmThumbnailProperties,
    ) -> i32;
}

/// Fits a source `(src_w, src_h)` aspect ratio centered inside `bounds` without distortion.
fn fit_aspect_rect(bounds: Rect, src_w: i32, src_h: i32) -> Rect {
    let bw = (bounds.right - bounds.left).max(1) as i64;
    let bh = (bounds.bottom - bounds.top).max(1) as i64;
    let sw = if src_w > 0 { src_w as i64 } else { 16 };
    let sh = if src_h > 0 { src_h as i64 } else { 9 };
    let (dw, dh) = if sw * bh >= sh * bw {
        (bw, ((bw * sh) / sw).max(1))
    } else {
        (((bh * sw) / sh).max(1), bh)
    };
    let left = bounds.left + ((bw - dw) / 2) as i32;
    let top = bounds.top + ((bh - dh) / 2) as i32;
    Rect {
        left,
        top,
        right: left + dw as i32,
        bottom: top + dh as i32,
    }
}

type AiSlot = Arc<Mutex<Option<(u64, String, Vec<PaletteItem>)>>>;

enum BgItemsUpdate {
    FreqCatalogClip {
        freq: FreqMap,
        catalog: Arc<Vec<IntentItem>>,
        clip_items: Vec<PaletteItem>,
    },
    ClipboardOnly(Vec<PaletteItem>),
    ExtraItems(Vec<PaletteItem>),
    Done,
}

type BgSlot = Arc<Mutex<Vec<BgItemsUpdate>>>;

struct AppState {
    mode: PaletteMode,
    pal: PalTheme,
    display_face: &'static str,
    ui_face: &'static str,
    mono_face: &'static str,
    query: String,
    all_items: Vec<PaletteItem>,
    clip_items: Vec<PaletteItem>,
    freq_map: FreqMap,
    transform_mode: bool,
    intent_catalog: Arc<Vec<IntentItem>>,
    intent_catalog_shared: Arc<Mutex<Arc<Vec<IntentItem>>>>,
    bg_slot: BgSlot,
    bg_cancel: Arc<AtomicBool>,
    filtered: Vec<PaletteItem>,
    ai_tx: Option<mpsc::Sender<(u64, isize, String)>>,
    ai_slot: AiSlot,
    ai_gen: u64,
    ai_thinking: bool,
    ai_engine_tag: String,
    selected: usize,
    scroll: usize,
    hover: Option<usize>,
    hover_preview: bool,
    tracking_mouse: bool,
    opened_at: Instant,
    dpi: i32,
    font_input: isize,
    font_title: isize,
    font_sub: isize,
    font_badge: isize,
    font_mode: isize,
    thumb_handle: isize,
    thumb_source: isize,
    icons: PaletteIconStore,
    pending_action: Option<ItemAction>,
}

impl AppState {
    fn scale(&self, px: i32) -> i32 {
        (px * self.dpi + 48) / 96
    }

    fn base_width(&self) -> i32 {
        if self.mode == PaletteMode::Windows {
            BASE_W_WINDOWS
        } else {
            BASE_W
        }
    }

    fn list_width(&self, total_w: i32) -> i32 {
        if self.mode == PaletteMode::Windows {
            self.scale(BASE_LIST_W_WINDOWS).min(total_w)
        } else {
            total_w
        }
    }

    fn preview_outer_rect(&self) -> Rect {
        let total_w = self.scale(self.base_width());
        let total_h = self.scale(BASE_HEADER_H + BASE_ROW_H * MAX_VISIBLE_ROWS as i32 + BASE_FOOTER_H);
        let list_w = self.list_width(total_w);
        let hdr_h = self.scale(BASE_HEADER_H);
        let list_bottom = total_h - self.scale(BASE_FOOTER_H);
        let pad = self.scale(18);
        Rect {
            left: list_w + pad,
            top: hdr_h + self.scale(42),
            right: total_w - pad,
            bottom: list_bottom - self.scale(66),
        }
    }

    fn clear_thumbnail(&mut self) {
        if self.thumb_handle != 0 {
            unsafe {
                let _ = DwmUnregisterThumbnail(self.thumb_handle);
            }
            self.thumb_handle = 0;
            self.thumb_source = 0;
        }
    }

    fn sync_thumbnail(&mut self, dest_hwnd: isize) {
        if self.mode != PaletteMode::Windows || dest_hwnd == 0 {
            self.clear_thumbnail();
            return;
        }
        let target = self
            .filtered
            .get(self.selected)
            .and_then(|it| match it.action {
                ItemAction::FocusWindow(h) => Some(h),
                _ => None,
            })
            .unwrap_or(0);
        if target == 0 || target == dest_hwnd {
            self.clear_thumbnail();
            return;
        }
        if target != self.thumb_source {
            self.clear_thumbnail();
            let mut h_thumb = 0isize;
            let hr = unsafe { DwmRegisterThumbnail(dest_hwnd, target, &mut h_thumb) };
            if hr < 0 || h_thumb == 0 {
                return;
            }
            self.thumb_handle = h_thumb;
            self.thumb_source = target;
        }
        let mut src_sz = Size { cx: 16, cy: 9 };
        let _ = unsafe { DwmQueryThumbnailSourceSize(self.thumb_handle, &mut src_sz) };
        let outer = self.preview_outer_rect();
        let inset = self.scale(4);
        let inner = Rect {
            left: outer.left + inset,
            top: outer.top + inset,
            right: outer.right - inset,
            bottom: outer.bottom - inset,
        };
        let dst = fit_aspect_rect(inner, src_sz.cx, src_sz.cy);
        let props = DwmThumbnailProperties {
            dw_flags: DWM_TNP_RECTDESTINATION
                | DWM_TNP_OPACITY
                | DWM_TNP_VISIBLE
                | DWM_TNP_SOURCECLIENTAREAONLY,
            rc_destination: dst,
            rc_source: Rect {
                left: 0,
                top: 0,
                right: 0,
                bottom: 0,
            },
            opacity: 255,
            f_visible: 1,
            f_source_client_area_only: 0,
        };
        unsafe {
            let _ = DwmUpdateThumbnailProperties(self.thumb_handle, &props);
        }
    }

    fn rebuild_fonts(&mut self, dpi: i32) {
        self.destroy_fonts();
        self.dpi = dpi.max(96);
        let mk = |px: i32, weight: i32, face: &str| unsafe {
            let h = -((px * self.dpi + 48) / 96);
            let wface = to_wide_nul(face);
            CreateFontW(
                h, 0, 0, 0, weight, 0, 0, 0, 1, 0, 0, CLEARTYPE_QUALITY, 0, wface.as_ptr(),
            )
        };
        self.font_input = mk(19, FW_NORMAL, self.mono_face);
        self.font_title = mk(15, FW_SEMIBOLD, self.ui_face);
        self.font_sub = mk(12, FW_NORMAL, self.ui_face);
        self.font_badge = mk(11, FW_BOLD, self.mono_face);
        self.font_mode = mk(10, FW_BOLD, self.display_face);
    }

    fn destroy_fonts(&mut self) {
        unsafe {
            for f in [
                &mut self.font_input,
                &mut self.font_title,
                &mut self.font_sub,
                &mut self.font_badge,
                &mut self.font_mode,
            ] {
                if *f != 0 {
                    let _ = DeleteObject(*f);
                    *f = 0;
                }
            }
        }
    }

    fn refresh_filter(&mut self) {
        self.transform_mode = false;
        self.filtered = filter_items_with_freq(
            self.mode,
            &self.query,
            &self.all_items,
            &self.clip_items,
            &self.intent_catalog,
            &self.freq_map,
        );
        if self.filtered.is_empty() {
            self.selected = 0;
            self.scroll = 0;
        } else {
            if self.selected >= self.filtered.len() {
                self.selected = self.filtered.len() - 1;
            }
            self.ensure_visible();
        }
    }

    fn apply_bg_updates(&mut self) -> bool {
        let updates = match self.bg_slot.lock() {
            Ok(mut q) => std::mem::take(&mut *q),
            Err(_) => return false,
        };
        if updates.is_empty() {
            return false;
        }
        let prev_sel_title = (self.selected > 0)
            .then(|| self.filtered.get(self.selected).map(|i| i.title.clone()))
            .flatten();
        let mut changed = false;
        for upd in updates {
            match upd {
                BgItemsUpdate::FreqCatalogClip {
                    freq,
                    catalog,
                    clip_items,
                } => {
                    self.freq_map = freq;
                    self.intent_catalog = Arc::clone(&catalog);
                    if let Ok(mut shared) = self.intent_catalog_shared.lock() {
                        *shared = catalog;
                    }
                    self.clip_items = clip_items;
                    changed = true;
                }
                BgItemsUpdate::ClipboardOnly(items) => {
                    self.clip_items = items;
                    changed = true;
                }
                BgItemsUpdate::ExtraItems(items) => {
                    if !items.is_empty() {
                        let mut existing_non_files: HashSet<String> = self
                            .all_items
                            .iter()
                            .filter(|i| i.kind != ItemKind::File)
                            .map(|i| i.title.to_lowercase())
                            .collect();
                        for it in items {
                            if it.kind == ItemKind::File
                                || existing_non_files.insert(it.title.to_lowercase())
                            {
                                self.all_items.push(it);
                            }
                        }
                        changed = true;
                    }
                }
                BgItemsUpdate::Done => {}
            }
        }
        if changed && !self.transform_mode {
            self.refresh_filter();
            if let Some(ref wanted) = prev_sel_title
                && let Some(pos) = self.filtered.iter().position(|it| &it.title == wanted)
            {
                self.selected = pos;
                self.ensure_visible();
            }
        }
        changed
    }

    fn toggle_clipboard_transforms(&mut self, hwnd: isize) {
        if self.transform_mode {
            self.refresh_filter();
            return;
        }
        let source_text = self
            .filtered
            .get(self.selected)
            .and_then(|it| match &it.action {
                ItemAction::PasteText(t) | ItemAction::CopyText(t) => Some(t.clone()),
                _ => None,
            })
            .or_else(|| rustwin_vram::clipboard_io::read_clipboard_text(hwnd, 65536));
        let Some(src) = source_text else {
            return;
        };
        let ru = rustwin_vram::paths::is_ui_russian();
        let xforms = build_transform_items(&src, ru);
        if xforms.is_empty() {
            return;
        }
        self.transform_mode = true;
        self.filtered = xforms;
        self.selected = 0;
        self.scroll = 0;
    }

    fn schedule_ai_debounce(&mut self, hwnd: isize) {
        self.ai_gen = self.ai_gen.wrapping_add(1);
        self.ai_thinking = false;
        self.ai_engine_tag.clear();
        unsafe {
            let _ = KillTimer(hwnd, TIMER_AI_DEBOUNCE);
        }
        let q = self.query.trim();
        if self.mode == PaletteMode::Unified
            && !q.starts_with('=')
            && !q.starts_with('@')
            && !q.starts_with('>')
            && q.chars().count() >= 5
            && self.ai_tx.is_some()
        {
            self.ai_thinking = true;
            unsafe {
                let _ = SetTimer(hwnd, TIMER_AI_DEBOUNCE, 140, null());
            }
        }
    }

    fn apply_ai_results(&mut self, req_gen: u64) -> bool {
        if req_gen != self.ai_gen {
            return false;
        }
        self.ai_thinking = false;
        let payload = self
            .ai_slot
            .lock()
            .ok()
            .and_then(|mut g| g.take());
        let Some((res_gen, engine, ai_items)) = payload else {
            return false;
        };
        if res_gen != self.ai_gen || ai_items.is_empty() {
            return false;
        }
        self.ai_engine_tag = engine;
        // Preserve leading Calc or explicit '?' item at index 0, insert AI matches right after
        let insert_at = self
            .filtered
            .iter()
            .take_while(|it| it.kind == ItemKind::Calc)
            .count();
        let mut merged = Vec::with_capacity(self.filtered.len() + ai_items.len());
        merged.extend(self.filtered.iter().take(insert_at).cloned());
        for ai_it in &ai_items {
            merged.push(ai_it.clone());
        }
        for old in self.filtered.iter().skip(insert_at) {
            if !ai_items.iter().any(|a| a.title.eq_ignore_ascii_case(&old.title)) {
                merged.push(old.clone());
            }
        }
        merged.truncate(48);
        self.filtered = merged;
        if self.selected >= self.filtered.len() {
            self.selected = 0;
        }
        true
    }

    fn ensure_visible(&mut self) {
        if self.selected < self.scroll {
            self.scroll = self.selected;
        } else if self.selected >= self.scroll + MAX_VISIBLE_ROWS {
            self.scroll = self.selected + 1 - MAX_VISIBLE_ROWS;
        }
    }

    fn request_visible_icons(&mut self, hwnd: isize) {
        if hwnd == 0 || self.filtered.is_empty() {
            return;
        }
        let end = (self.scroll + MAX_VISIBLE_ROWS).min(self.filtered.len());
        if self.scroll < end {
            self.icons.request_visible(hwnd, &self.filtered[self.scroll..end]);
        }
    }

    fn move_sel(&mut self, delta: isize) {
        if self.filtered.is_empty() {
            return;
        }
        let len = self.filtered.len() as isize;
        let next = (self.selected as isize + delta).rem_euclid(len) as usize;
        self.selected = next;
        self.ensure_visible();
    }

    fn row_at_point(&self, x: i32, y: i32) -> Option<usize> {
        let total_w = self.scale(self.base_width());
        if x < 0 || x >= self.list_width(total_w) {
            return None;
        }
        let top = self.scale(BASE_HEADER_H);
        let row_h = self.scale(BASE_ROW_H).max(1);
        if y < top {
            return None;
        }
        let rel = ((y - top) / row_h) as usize;
        if rel >= MAX_VISIBLE_ROWS {
            return None;
        }
        let idx = self.scroll + rel;
        if idx < self.filtered.len() {
            Some(idx)
        } else {
            None
        }
    }
}

impl Drop for AppState {
    fn drop(&mut self) {
        self.icons.shutdown();
        self.clear_thumbnail();
        self.destroy_fonts();
    }
}

fn kind_color(kind: ItemKind, p: PalTheme) -> u32 {
    match kind {
        ItemKind::Window | ItemKind::File | ItemKind::AiMatch | ItemKind::Transform => p.col_cyan,
        ItemKind::App => p.col_amber,
        ItemKind::Setting | ItemKind::Calc => p.col_violet,
        ItemKind::Folder | ItemKind::Clipboard => p.col_green,
        ItemKind::AiAction => p.col_coral,
        ItemKind::OsAction => p.col_os,
    }
}

/// Deletes the trailing word (UTF-8 char-boundary safe, including multi-byte NBSP `\u{00A0}`).
fn delete_last_word(query: &mut String) {
    let trimmed = query.trim_end();
    if let Some((pos, ch)) = trimmed.char_indices().rev().find(|(_, c)| c.is_whitespace()) {
        query.truncate(pos + ch.len_utf8());
    } else {
        query.clear();
    }
}

fn read_clipboard_text(hwnd: isize) -> Option<String> {
    rustwin_vram::clipboard_io::read_clipboard_text(hwnd, 512)
}

fn draw_text(hdc: isize, font: isize, color: u32, text: &str, mut rc: Rect, flags: u32) {
    unsafe {
        let old = SelectObject(hdc, font);
        SetTextColor(hdc, color);
        let wide = to_wide_nul(text);
        let _ = DrawTextW(hdc, wide.as_ptr(), (wide.len().saturating_sub(1)) as i32, &mut rc, flags | DT_NOPREFIX);
        let _ = SelectObject(hdc, old);
    }
}

fn paint_palette(hwnd: isize, state: &AppState) {
    unsafe {
        let mut ps: PaintStruct = zeroed();
        let hdc = BeginPaint(hwnd, &mut ps);
        if hdc == 0 {
            return;
        }
        let w = ps.rc_paint.right.max(state.scale(state.base_width()));
        let h = ps.rc_paint.bottom.max(state.scale(BASE_HEADER_H + BASE_FOOTER_H + BASE_ROW_H * MAX_VISIBLE_ROWS as i32));
        let list_w = state.list_width(w);

        let mem_dc = CreateCompatibleDC(hdc);
        let bmp = CreateCompatibleBitmap(hdc, w, h);
        let old_bmp = SelectObject(mem_dc, bmp);
        SetBkMode(mem_dc, TRANSPARENT);

        let p = state.pal;
        let br_bg = CreateSolidBrush(p.bg);
        let br_hdr = CreateSolidBrush(p.header);
        let br_sel = CreateSolidBrush(p.row_sel);
        let br_hov = CreateSolidBrush(p.row_hover);
        let br_amber = CreateSolidBrush(p.accent);
        let br_pill = CreateSolidBrush(p.pill_bg);
        let pen_border = CreatePen(PS_SOLID, 1, p.border);

        // Full background
        let full_rc = Rect { left: 0, top: 0, right: w, bottom: h };
        let _ = FillRect(mem_dc, &full_rc, br_bg);

        // Header search bar
        let hdr_h = state.scale(BASE_HEADER_H);
        let hdr_rc = Rect { left: 0, top: 0, right: w, bottom: hdr_h };
        let _ = FillRect(mem_dc, &hdr_rc, br_hdr);

        // Mode indicator badge in header left
        let ru = rustwin_vram::paths::is_ui_russian();
        let mode_label = if state.transform_mode {
            if ru { "ТРАНС" } else { "XFRM" }
        } else {
            match state.mode {
                PaletteMode::Unified => "RUSTWIN",
                PaletteMode::Windows => if ru { "ОКНА" } else { "WINDOWS" },
                PaletteMode::Clipboard => if ru { "БУФЕР" } else { "CLIP" },
                PaletteMode::Ai => "AI HUB",
                PaletteMode::DialogJump(_) => if ru { "ПРЫЖОК" } else { "JUMP" },
            }
        };
        let mode_col = if state.transform_mode {
            p.col_cyan
        } else {
            match state.mode {
                PaletteMode::Unified => p.accent,
                PaletteMode::Windows => p.col_cyan,
                PaletteMode::Clipboard => p.col_green,
                PaletteMode::Ai => p.col_coral,
                PaletteMode::DialogJump(_) => p.col_amber,
            }
        };
        let pad_x = state.scale(16);
        let badge_w = state.scale(76);
        let badge_h = state.scale(26);
        let badge_y = (hdr_h - badge_h) / 2;
        let old_pen = SelectObject(mem_dc, pen_border);
        let old_br = SelectObject(mem_dc, br_pill);
        let _ = RoundRect(mem_dc, pad_x, badge_y, pad_x + badge_w, badge_y + badge_h, state.scale(6), state.scale(6));
        let _ = SelectObject(mem_dc, old_br);
        draw_text(
            mem_dc,
            state.font_mode,
            mode_col,
            mode_label,
            Rect { left: pad_x, top: badge_y, right: pad_x + badge_w, bottom: badge_y + badge_h },
            DT_CENTER | DT_VCENTER | DT_SINGLELINE,
        );

        // Input query text or placeholder
        let input_rc = Rect {
            left: pad_x + badge_w + state.scale(14),
            top: 0,
            right: w - pad_x,
            bottom: hdr_h,
        };
        if state.query.is_empty() {
            let placeholder = match state.mode {
                PaletteMode::Unified => {
                    if ru {
                        "Окна, приложения, >команды, =калькулятор, @буфер…"
                    } else {
                        "Windows, apps, >commands, =calculator, @clipboard…"
                    }
                }
                PaletteMode::Windows => {
                    if ru {
                        "Поиск открытых окон… (Enter — перейти, Shift+Del — закрыть)"
                    } else {
                        "Search open windows… (Enter to focus, Shift+Del to close)"
                    }
                }
                PaletteMode::Clipboard => {
                    if state.transform_mode {
                        if ru {
                            "Трансформации (DevToys) · Enter копировать · Tab / Esc назад"
                        } else {
                            "Clipboard transforms · Enter copy · Tab / Esc back"
                        }
                    } else if ru {
                        "Поиск буфера… (Enter вставить · Tab трансформ · Ctrl+P закрепить)"
                    } else {
                        "Search clipboard… (Enter paste · Tab transform · Ctrl+P pin)"
                    }
                }
                PaletteMode::Ai => {
                    if ru {
                        "Быстрый запуск локальных ИИ-модулей и подготовки GPU…"
                    } else {
                        "Quick launch local AI modules & GPU prep…"
                    }
                }
                PaletteMode::DialogJump(_) => {
                    if ru {
                        "Прыжок в папку в Open/Save диалоге (недавние RustyFiles, Fonts, диски)…"
                    } else {
                        "Jump Open/Save dialog to folder (recent RustyFiles, Fonts, drives)…"
                    }
                }
            };
            draw_text(mem_dc, state.font_title, p.muted, placeholder, input_rc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        } else {
            let char_cnt = state.query.chars().count();
            let shown = if char_cnt > 46 {
                let tail: String = state.query.chars().skip(char_cnt - 46).collect();
                format!("…{tail}")
            } else {
                state.query.clone()
            };
            draw_text(mem_dc, state.font_input, p.text, &shown, input_rc, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
            // Crisp 2px accent caret bar (replaces raw ASCII '|')
            let old_f = SelectObject(mem_dc, state.font_input);
            let wide_s = to_wide_nul(&shown);
            let mut sz = Size { cx: 0, cy: 0 };
            let _ = GetTextExtentPoint32W(
                mem_dc,
                wide_s.as_ptr(),
                (wide_s.len().saturating_sub(1)) as i32,
                &mut sz,
            );
            let _ = SelectObject(mem_dc, old_f);
            let caret_x = (input_rc.left + sz.cx + state.scale(2)).min(input_rc.right - state.scale(3));
            let caret_h = sz.cy.max(state.scale(20));
            let caret_y = (hdr_h - caret_h) / 2;
            let caret_rc = Rect {
                left: caret_x,
                top: caret_y,
                right: caret_x + state.scale(2).max(2),
                bottom: caret_y + caret_h,
            };
            let _ = FillRect(mem_dc, &caret_rc, br_amber);
        }

        // Hairline separator below header
        let _ = MoveToEx(mem_dc, 0, hdr_h - 1, null_mut());
        let _ = LineTo(mem_dc, w, hdr_h - 1);

        // Item list
        let row_h = state.scale(BASE_ROW_H);
        let footer_h = state.scale(BASE_FOOTER_H);
        let list_bottom = h - footer_h;

        if state.filtered.is_empty() {
            draw_text(
                mem_dc,
                state.font_title,
                p.muted,
                if ru {
                    "Ничего не найдено — попробуйте другой запрос или =2+2"
                } else {
                    "Nothing found — try another query or =2+2"
                },
                Rect { left: pad_x, top: hdr_h + state.scale(24), right: list_w - pad_x, bottom: list_bottom },
                DT_CENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
        } else {
            for slot in 0..MAX_VISIBLE_ROWS {
                let idx = state.scroll + slot;
                if idx >= state.filtered.len() {
                    break;
                }
                let item = &state.filtered[idx];
                let y0 = hdr_h + (slot as i32) * row_h;
                let y1 = y0 + row_h;
                if y1 > list_bottom {
                    break;
                }
                let row_rc = Rect { left: 0, top: y0, right: list_w, bottom: y1 };
                if idx == state.selected {
                    let _ = FillRect(mem_dc, &row_rc, br_sel);
                    let accent_rc = Rect { left: 0, top: y0 + state.scale(6), right: state.scale(4), bottom: y1 - state.scale(6) };
                    let _ = FillRect(mem_dc, &accent_rc, br_amber);
                } else if state.hover == Some(idx) {
                    let _ = FillRect(mem_dc, &row_rc, br_hov);
                }

                // Native Win32 app/window icon centered in badge column (0 VRAM), fallback to category pill
                let pill_w = state.scale(58);
                let pill_h = state.scale(22);
                let pill_x = pad_x;
                let pill_y = y0 + (row_h - pill_h) / 2;
                let ico_sz = state.scale(26).max(16);
                let ico_x = pill_x + (pill_w - ico_sz) / 2;
                let ico_y = y0 + (row_h - ico_sz) / 2;
                if !state.icons.draw(mem_dc, &item.action, ico_x, ico_y, ico_sz) {
                    let prev_b = SelectObject(mem_dc, br_pill);
                    let _ = RoundRect(mem_dc, pill_x, pill_y, pill_x + pill_w, pill_y + pill_h, state.scale(5), state.scale(5));
                    let _ = SelectObject(mem_dc, prev_b);
                    draw_text(
                        mem_dc,
                        state.font_badge,
                        kind_color(item.kind, p),
                        item.kind.badge(ru),
                        Rect { left: pill_x, top: pill_y, right: pill_x + pill_w, bottom: pill_y + pill_h },
                        DT_CENTER | DT_VCENTER | DT_SINGLELINE,
                    );
                }

                // Title & subtitle
                let tx = pill_x + pill_w + state.scale(14);
                let tr = list_w - pad_x;
                draw_text(
                    mem_dc,
                    state.font_title,
                    if idx == state.selected { p.text } else { p.text_row },
                    &item.title,
                    Rect { left: tx, top: y0 + state.scale(7), right: tr, bottom: y0 + state.scale(28) },
                    DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
                );
                draw_text(
                    mem_dc,
                    state.font_sub,
                    p.muted,
                    &item.subtitle,
                    Rect { left: tx, top: y0 + state.scale(28), right: tr, bottom: y1 - state.scale(5) },
                    DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
                );
            }
        }

        // Right-side Live Zero-VRAM DWM Thumbnail Pane (Window Switcher mode)
        if state.mode == PaletteMode::Windows && list_w < w {
            let _ = MoveToEx(mem_dc, list_w, hdr_h, null_mut());
            let _ = LineTo(mem_dc, list_w, list_bottom);
            let outer = state.preview_outer_rect();
            draw_text(
                mem_dc,
                state.font_badge,
                p.col_cyan,
                if ru { "ЖИВОЕ ПРЕВЬЮ · DWM (0 VRAM)" } else { "LIVE PREVIEW · DWM (0 VRAM)" },
                Rect { left: outer.left, top: hdr_h + state.scale(14), right: outer.right, bottom: hdr_h + state.scale(34) },
                DT_LEFT | DT_VCENTER | DT_SINGLELINE,
            );
            let prev_b = SelectObject(mem_dc, br_hdr);
            let _ = RoundRect(
                mem_dc,
                outer.left,
                outer.top,
                outer.right,
                outer.bottom,
                state.scale(10),
                state.scale(10),
            );
            let _ = SelectObject(mem_dc, prev_b);
            if let Some(sel) = state.filtered.get(state.selected) {
                if state.thumb_handle == 0 {
                    draw_text(
                        mem_dc,
                        state.font_sub,
                        p.muted,
                        if ru {
                            "Превью недоступно (свёрнутое или системное окно)"
                        } else {
                            "Preview unavailable (minimized or system window)"
                        },
                        outer,
                        DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                    );
                }
                draw_text(
                    mem_dc,
                    state.font_title,
                    p.text,
                    &sel.title,
                    Rect { left: outer.left, top: outer.bottom + state.scale(10), right: outer.right, bottom: outer.bottom + state.scale(32) },
                    DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
                );
                draw_text(
                    mem_dc,
                    state.font_sub,
                    p.muted,
                    &sel.subtitle,
                    Rect { left: outer.left, top: outer.bottom + state.scale(34), right: outer.right, bottom: list_bottom - state.scale(8) },
                    DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
                );
            }
        }

        // Footer bar
        let foot_rc = Rect { left: 0, top: list_bottom, right: w, bottom: h };
        let _ = FillRect(mem_dc, &foot_rc, br_hdr);
        let _ = MoveToEx(mem_dc, 0, list_bottom, null_mut());
        let _ = LineTo(mem_dc, w, list_bottom);
        let _ = SelectObject(mem_dc, old_pen);

        let left_hint = if state.transform_mode {
            if ru {
                "Enter Копировать · Shift+Enter Вставить · Esc Назад"
            } else {
                "Enter Copy · Shift+Enter Paste · Esc Back"
            }
        } else {
            match (state.mode, ru) {
                (PaletteMode::Clipboard, true) => "Enter Вставить · Tab Трансформ · Ctrl+P Закреп · Del Удал.",
                (PaletteMode::Clipboard, false) => "Enter Paste · Tab Transform · Ctrl+P Pin · Del Delete",
                (PaletteMode::Ai, true) => "↑↓ Выбор · Enter Запустить · Esc Закрыть",
                (PaletteMode::Ai, false) => "↑↓ Select · Enter Launch · Esc Close",
                (PaletteMode::Windows, true) => "↑↓ Выбор · Enter Перейти · Shift+Del Закрыть · Esc",
                (PaletteMode::Windows, false) => "↑↓ Select · Enter Focus · Shift+Del Close · Esc",
                (PaletteMode::Unified, true) => "Enter Открыть · Ctrl+Enter Папка · Ctrl+Shift Админ · Esc",
                (PaletteMode::Unified, false) => "Enter Open · Ctrl+Enter Folder · Ctrl+Shift Admin · Esc",
                (PaletteMode::DialogJump(_), true) => "↑↓ Папка · Enter Прыжок в диалоге / Открыть · Esc Закрыть",
                (PaletteMode::DialogJump(_), false) => "↑↓ Folder · Enter Jump in Dialog / Open · Esc Close",
            }
        };
        let right_hint = if state.ai_thinking {
            format!(
                "{}/{} · {} (0 VRAM)...",
                if state.filtered.is_empty() { 0 } else { state.selected + 1 },
                state.filtered.len(),
                if ru { "AI ищет" } else { "AI search" }
            )
        } else if !state.ai_engine_tag.is_empty() {
            format!(
                "{}/{} · {} · 0 VRAM",
                if state.filtered.is_empty() { 0 } else { state.selected + 1 },
                state.filtered.len(),
                state.ai_engine_tag
            )
        } else {
            format!(
                "{}/{} · 0 MiB VRAM",
                if state.filtered.is_empty() { 0 } else { state.selected + 1 },
                state.filtered.len()
            )
        };
        let right_reserve = if state.ai_thinking || !state.ai_engine_tag.is_empty() {
            state.scale(220)
        } else {
            state.scale(156)
        };
        draw_text(
            mem_dc,
            state.font_sub,
            p.muted,
            left_hint,
            Rect { left: pad_x, top: list_bottom, right: w - right_reserve, bottom: h },
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        draw_text(
            mem_dc,
            state.font_badge,
            p.accent,
            &right_hint,
            Rect { left: w - right_reserve, top: list_bottom, right: w - pad_x, bottom: h },
            DT_RIGHT | DT_VCENTER | DT_SINGLELINE,
        );

        if !rustwin_vram::nt_basis::is_windows_11() {
            let _ = FrameRect(mem_dc, &full_rc, br_amber);
        }
        let _ = BitBlt(hdc, 0, 0, w, h, mem_dc, 0, 0, SRCCOPY);

        // Strict GDI handle cleanup
        let _ = SelectObject(mem_dc, old_bmp);
        let _ = DeleteObject(bmp);
        let _ = DeleteDC(mem_dc);
        let _ = DeleteObject(br_bg);
        let _ = DeleteObject(br_hdr);
        let _ = DeleteObject(br_sel);
        let _ = DeleteObject(br_hov);
        let _ = DeleteObject(br_amber);
        let _ = DeleteObject(br_pill);
        let _ = DeleteObject(pen_border);
        let _ = EndPaint(hwnd, &ps);
    }
}

unsafe extern "system" fn wnd_proc(hwnd: isize, msg: u32, wparam: usize, lparam: isize) -> isize {
    unsafe {
        let cell_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const RefCell<AppState>;
        if cell_ptr.is_null() {
            return DefWindowProcW(hwnd, msg, wparam, lparam);
        }
        let cell = &*cell_ptr;

        match msg {
            WM_ERASEBKGND => 1,
            WM_PAINT => {
                if let Ok(state) = cell.try_borrow() {
                    paint_palette(hwnd, &state);
                }
                0
            }
            WM_ACTIVATE => {
                let should_close = (wparam & 0xFFFF) == WA_INACTIVE
                    && cell
                        .try_borrow()
                        .is_ok_and(|s| s.opened_at.elapsed() > Duration::from_millis(140));
                if should_close {
                    let _ = DestroyWindow(hwnd);
                }
                0
            }
            WM_KEYDOWN => {
                let ctrl = (GetKeyState(VK_CONTROL) as u16 & 0x8000) != 0;
                let shift = (GetKeyState(VK_SHIFT) as u16 & 0x8000) != 0;
                let should_close = if let Ok(mut state) = cell.try_borrow_mut() {
                    match wparam {
                        VK_ESCAPE => {
                            if state.transform_mode {
                                state.refresh_filter();
                                let _ = InvalidateRect(hwnd, null(), 0);
                                false
                            } else {
                                true
                            }
                        }
                        VK_DOWN => {
                            state.move_sel(1);
                            state.request_visible_icons(hwnd);
                            state.sync_thumbnail(hwnd);
                            let _ = InvalidateRect(hwnd, null(), 0);
                            false
                        }
                        VK_UP => {
                            state.move_sel(-1);
                            state.request_visible_icons(hwnd);
                            state.sync_thumbnail(hwnd);
                            let _ = InvalidateRect(hwnd, null(), 0);
                            false
                        }
                        VK_TAB => {
                            if state.mode == PaletteMode::Clipboard {
                                state.toggle_clipboard_transforms(hwnd);
                                let _ = InvalidateRect(hwnd, null(), 0);
                            } else {
                                state.move_sel(if shift { -1 } else { 1 });
                                state.request_visible_icons(hwnd);
                                state.sync_thumbnail(hwnd);
                                let _ = InvalidateRect(hwnd, null(), 0);
                            }
                            false
                        }
                        VK_NEXT => {
                            state.move_sel(6);
                            state.request_visible_icons(hwnd);
                            state.sync_thumbnail(hwnd);
                            let _ = InvalidateRect(hwnd, null(), 0);
                            false
                        }
                        VK_PRIOR => {
                            state.move_sel(-6);
                            state.request_visible_icons(hwnd);
                            state.sync_thumbnail(hwnd);
                            let _ = InvalidateRect(hwnd, null(), 0);
                            false
                        }
                        VK_HOME => {
                            state.selected = 0;
                            state.scroll = 0;
                            state.request_visible_icons(hwnd);
                            state.sync_thumbnail(hwnd);
                            let _ = InvalidateRect(hwnd, null(), 0);
                            false
                        }
                        VK_END => {
                            if !state.filtered.is_empty() {
                                state.selected = state.filtered.len() - 1;
                                state.ensure_visible();
                                state.request_visible_icons(hwnd);
                                state.sync_thumbnail(hwnd);
                                let _ = InvalidateRect(hwnd, null(), 0);
                            }
                            false
                        }
                        VK_BACK => {
                            if ctrl {
                                delete_last_word(&mut state.query);
                            } else {
                                state.query.pop();
                            }
                            state.selected = 0;
                            state.scroll = 0;
                            state.refresh_filter();
                            state.request_visible_icons(hwnd);
                            state.schedule_ai_debounce(hwnd);
                            state.sync_thumbnail(hwnd);
                            let _ = InvalidateRect(hwnd, null(), 0);
                            false
                        }
                        VK_U if ctrl => {
                            state.query.clear();
                            state.selected = 0;
                            state.scroll = 0;
                            state.refresh_filter();
                            state.request_visible_icons(hwnd);
                            state.schedule_ai_debounce(hwnd);
                            state.sync_thumbnail(hwnd);
                            let _ = InvalidateRect(hwnd, null(), 0);
                            false
                        }
                        VK_V if ctrl => {
                            if let Some(pasted) = read_clipboard_text(hwnd) {
                                let remaining = 160usize.saturating_sub(state.query.chars().count());
                                if remaining > 0 {
                                    let clean: String = pasted
                                        .chars()
                                        .filter(|c| !c.is_control())
                                        .take(remaining.min(120))
                                        .collect();
                                    state.query.push_str(&clean);
                                    state.selected = 0;
                                    state.scroll = 0;
                                    state.refresh_filter();
                                    state.request_visible_icons(hwnd);
                                    state.schedule_ai_debounce(hwnd);
                                    state.sync_thumbnail(hwnd);
                                    let _ = InvalidateRect(hwnd, null(), 0);
                                }
                            }
                            false
                        }
                        VK_P if ctrl => {
                            if let Some(item) = state.filtered.get(state.selected)
                                && let ItemAction::PasteText(ref txt) | ItemAction::CopyText(ref txt) = item.action
                                && item.kind == ItemKind::Clipboard
                            {
                                let _ = toggle_clipboard_pin(txt);
                                state.clip_items = collect_clipboard_items();
                                state.refresh_filter();
                                let _ = InvalidateRect(hwnd, null(), 0);
                            }
                            false
                        }
                        VK_DELETE if shift => {
                            if let Some(item) = state.filtered.get(state.selected)
                                && let ItemAction::FocusWindow(target_hwnd) = item.action
                            {
                                state.clear_thumbnail();
                                close_window_gracefully(target_hwnd);
                                state.all_items.retain(|it| !matches!(it.action, ItemAction::FocusWindow(h) if h == target_hwnd));
                                state.refresh_filter();
                                state.sync_thumbnail(hwnd);
                                let _ = InvalidateRect(hwnd, null(), 0);
                            }
                            false
                        }
                        VK_DELETE => {
                            if let Some(item) = state.filtered.get(state.selected)
                                && item.kind == ItemKind::Clipboard
                                && let ItemAction::PasteText(ref txt) | ItemAction::CopyText(ref txt) = item.action
                            {
                                delete_clipboard_entry(txt);
                                state.clip_items = collect_clipboard_items();
                                state.refresh_filter();
                                let _ = InvalidateRect(hwnd, null(), 0);
                            }
                            false
                        }
                        VK_RETURN => {
                            if let Some(item) = state.filtered.get(state.selected) {
                                state.pending_action = Some(match &item.action {
                                    ItemAction::CopyText(t) if state.transform_mode && shift => {
                                        ItemAction::PasteText(t.clone())
                                    }
                                    ItemAction::PasteText(t) if shift => ItemAction::CopyText(t.clone()),
                                    ItemAction::ShellOpen(p) if ctrl && shift => ItemAction::ShellOpenElevated(p.clone()),
                                    ItemAction::ShellOpen(p) if ctrl => ItemAction::OpenParentFolder(p.clone()),
                                    other => other.clone(),
                                });
                            }
                            true
                        }
                        _ => false,
                    }
                } else {
                    false
                };
                if should_close {
                    let _ = DestroyWindow(hwnd);
                }
                0
            }
            WM_CHAR => {
                if let Ok(mut state) = cell.try_borrow_mut()
                    && let Some(ch) = char::from_u32(wparam as u32)
                    && !ch.is_control()
                    && state.query.chars().count() < 160
                {
                    state.query.push(ch);
                    state.selected = 0;
                    state.scroll = 0;
                    state.refresh_filter();
                    state.request_visible_icons(hwnd);
                    state.schedule_ai_debounce(hwnd);
                    state.sync_thumbnail(hwnd);
                    let _ = InvalidateRect(hwnd, null(), 0);
                }
                0
            }
            WM_TIMER if wparam == TIMER_AI_DEBOUNCE => {
                let _ = KillTimer(hwnd, TIMER_AI_DEBOUNCE);
                if let Ok(state) = cell.try_borrow()
                    && let Some(ref tx) = state.ai_tx
                {
                    let _ = tx.send((state.ai_gen, hwnd, state.query.clone()));
                }
                0
            }
            WM_APP_AI_INTENT => {
                if let Ok(mut state) = cell.try_borrow_mut()
                    && state.apply_ai_results(wparam as u64)
                {
                    state.request_visible_icons(hwnd);
                    state.sync_thumbnail(hwnd);
                }
                let _ = InvalidateRect(hwnd, null(), 0);
                0
            }
            WM_APP_ICON_READY => {
                if let Ok(mut state) = cell.try_borrow_mut()
                    && state.icons.accept_ready()
                {
                    let _ = InvalidateRect(hwnd, null(), 0);
                }
                0
            }
            WM_APP_ITEMS_READY => {
                if let Ok(mut state) = cell.try_borrow_mut()
                    && state.apply_bg_updates()
                {
                    state.request_visible_icons(hwnd);
                    state.sync_thumbnail(hwnd);
                    let _ = InvalidateRect(hwnd, null(), 0);
                }
                0
            }
            WM_SETCURSOR => {
                if wparam as isize == hwnd && (lparam & 0xFFFF) == 1 {
                    let interactive = cell
                        .try_borrow()
                        .is_ok_and(|s| s.hover.is_some() || s.hover_preview);
                    let cur = if interactive { IDC_HAND } else { IDC_ARROW };
                    let _ = SetCursor(LoadCursorW(0, cur as *const u16));
                    return 1;
                }
                DefWindowProcW(hwnd, msg, wparam, lparam)
            }
            WM_MOUSEMOVE => {
                let x = (lparam & 0xFFFF) as i16 as i32;
                let y = ((lparam >> 16) & 0xFFFF) as i16 as i32;
                let (need_track, need_paint) = if let Ok(mut state) = cell.try_borrow_mut() {
                    let track = !state.tracking_mouse;
                    if track {
                        state.tracking_mouse = true;
                    }
                    let hov = state.row_at_point(x, y);
                    let hov_prev = state.mode == PaletteMode::Windows
                        && !state.filtered.is_empty()
                        && {
                            let outer = state.preview_outer_rect();
                            x >= outer.left && x <= outer.right && y >= outer.top && y <= outer.bottom
                        };
                    let changed = hov != state.hover || hov_prev != state.hover_preview;
                    if changed {
                        state.hover = hov;
                        state.hover_preview = hov_prev;
                    }
                    (track, changed)
                } else {
                    (false, false)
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
                if need_paint {
                    let _ = InvalidateRect(hwnd, null(), 0);
                }
                0
            }
            WM_MOUSELEAVE => {
                let need_paint = if let Ok(mut state) = cell.try_borrow_mut() {
                    state.tracking_mouse = false;
                    let had = state.hover.take().is_some() || state.hover_preview;
                    state.hover_preview = false;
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
                let should_close = if let Ok(mut state) = cell.try_borrow_mut() {
                    if let Some(idx) = state.row_at_point(x, y) {
                        state.selected = idx;
                        if let Some(item) = state.filtered.get(idx) {
                            state.pending_action = Some(item.action.clone());
                        }
                        true
                    } else if state.mode == PaletteMode::Windows {
                        let outer = state.preview_outer_rect();
                        if x >= outer.left && x <= outer.right && y >= outer.top && y <= outer.bottom {
                            if let Some(item) = state.filtered.get(state.selected) {
                                state.pending_action = Some(item.action.clone());
                            }
                            true
                        } else {
                            false
                        }
                    } else {
                        false
                    }
                } else {
                    false
                };
                if should_close {
                    let _ = DestroyWindow(hwnd);
                }
                0
            }
            WM_MOUSEWHEEL => {
                if let Ok(mut state) = cell.try_borrow_mut() {
                    let delta = ((wparam >> 16) & 0xFFFF) as i16;
                    state.move_sel(if delta > 0 { -1 } else { 1 });
                    state.request_visible_icons(hwnd);
                    state.sync_thumbnail(hwnd);
                    let _ = InvalidateRect(hwnd, null(), 0);
                }
                0
            }
            WM_SETTINGCHANGE | WM_DWMCOLORIZATIONCOLORCHANGED => {
                let _ = rustwin_vram::win_visual::refresh_win_visual();
                let new_border = if let Ok(mut state) = cell.try_borrow_mut()
                    && state.pal.is_system
                {
                    let (new_pal, _) = palette_style_for("system", "system");
                    state.pal = new_pal;
                    Some(new_pal.accent)
                } else {
                    None
                };
                if let Some(border) = new_border {
                    let _ = DwmSetWindowAttribute(
                        hwnd,
                        DWMWA_BORDER_COLOR,
                        (&raw const border).cast(),
                        size_of::<u32>() as u32,
                    );
                    let _ = InvalidateRect(hwnd, null(), 0);
                }
                0
            }
            0x02E0 /* WM_DPICHANGED */ => {
                let new_dpi = ((wparam & 0xFFFF) as i32).max(96);
                let resized = if let Ok(mut state) = cell.try_borrow_mut()
                    && new_dpi != state.dpi
                {
                    state.rebuild_fonts(new_dpi);
                    let w = state.scale(state.base_width());
                    let h = state.scale(BASE_HEADER_H + BASE_ROW_H * MAX_VISIBLE_ROWS as i32 + BASE_FOOTER_H);
                    Some((w, h))
                } else {
                    None
                };
                if let Some((w, h)) = resized {
                    if lparam != 0 {
                        let suggested = *(lparam as *const Rect);
                        let _ = SetWindowPos(
                            hwnd,
                            0,
                            suggested.left,
                            suggested.top,
                            w,
                            h,
                            SWP_NOZORDER | SWP_NOACTIVATE,
                        );
                    } else {
                        let _ = SetWindowPos(
                            hwnd,
                            0,
                            0,
                            0,
                            w,
                            h,
                            SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE,
                        );
                    }
                    if let Ok(mut state) = cell.try_borrow_mut() {
                        state.sync_thumbnail(hwnd);
                    }
                    let _ = InvalidateRect(hwnd, null(), 0);
                }
                0
            }
            WM_CLOSE => {
                let _ = DestroyWindow(hwnd);
                0
            }
            WM_DESTROY => {
                let _ = KillTimer(hwnd, TIMER_AI_DEBOUNCE);
                if let Ok(mut state) = cell.try_borrow_mut() {
                    state.bg_cancel.store(true, Ordering::Release);
                    state.ai_tx = None;
                    state.icons.shutdown();
                    state.clear_thumbnail();
                }
                PostQuitMessage(0);
                0
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }
}

fn parse_lang_override(args: &[String]) -> Option<bool> {
    let val = args
        .iter()
        .position(|a| a == "--lang")
        .and_then(|i| args.get(i + 1))?;
    match val.trim().to_ascii_lowercase().as_str() {
        "ru" | "ru-ru" | "russian" => Some(true),
        "en" | "en-us" | "english" => Some(false),
        _ => None,
    }
}

fn parse_delay_secs(args: &[String]) -> u32 {
    args.iter()
        .position(|a| a == "--delay")
        .and_then(|i| args.get(i + 1))
        .and_then(|v| v.parse::<u32>().ok())
        .map(|s| s.min(15))
        .unwrap_or(0)
}

fn run_detached_timer(secs: u64, label: &str) {
    let clamped = secs.clamp(1, 24 * 3600);
    std::thread::sleep(Duration::from_secs(clamped));
    unsafe {
        let _ = MessageBeep(MB_ICONASTERISK);
    }
    let ru = rustwin_vram::paths::is_ui_russian();
    let dur = format_timer_duration(clamped, ru);
    let title = if ru { "ТАЙМЕР ГОТОВ" } else { "TIMER DONE" };
    let body = if label.trim().is_empty() {
        dur
    } else {
        format!("{dur} — {}", label.trim())
    };
    let pushed = rustwin_vram::ipc::push_osd_via_ipc(title, &body, 100, "banner:amber");
    if !pushed {
        // Fallback when rustwind IPC pipe is offline: write legacy osd-trigger.tsv for rustwin-bar
        let dir = rustwin_vram::paths::data_dir();
        let _ = std::fs::create_dir_all(&dir);
        let safe_body = body.replace(['\t', '\r', '\n'], " ");
        let line = format!("{title}\t{safe_body}\t100\tbanner:amber\n");
        let _ = std::fs::write(dir.join("osd-trigger.tsv"), line);
    }
    pulse_osd_event();
}

fn main() {
    rustwin_vram::crash_guard::install("rustwin-palette");
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("--timer-run") {
        if let Some(secs) = args.get(1).and_then(|s| s.parse::<u64>().ok())
            && secs > 0
        {
            let label = if args.len() > 2 {
                args[2..].join(" ")
            } else {
                String::new()
            };
            run_detached_timer(secs, &label);
        }
        return;
    }
    if args.first().map(String::as_str) == Some("--test-render-snip") {
        let Some(out_path) = args.get(1) else {
            eprintln!(
                "Usage: rustwin-palette --test-render-snip <out.png> [--dpi <u32>] [--lang ru|en]"
            );
            std::process::exit(2);
        };
        let dpi = args
            .iter()
            .position(|a| a == "--dpi")
            .and_then(|i| args.get(i + 1))
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(96);
        let lang_override = parse_lang_override(&args);
        if let Err(err) = snip_editor::render_snip_test_png_with_lang(
            std::path::Path::new(out_path),
            dpi,
            lang_override,
        ) {
            eprintln!("test-render-snip failed: {err}");
            std::process::exit(1);
        }
        return;
    }
    if args.iter().any(|a| a == "--snip") {
        let delay = parse_delay_secs(&args);
        let lang_override = parse_lang_override(&args);
        snip_editor::run_snip_editor_with_options(delay, lang_override);
        return;
    }
    if args.iter().any(|a| a == "--ocr") {
        let lang = args
            .iter()
            .position(|a| a == "--lang")
            .and_then(|i| args.get(i + 1))
            .map(String::as_str);
        ocr_snip::run_interactive_ocr_snip(lang);
        return;
    }
    if args.iter().any(|a| a == "--color") {
        color_picker::run_standalone_color_picker();
        return;
    }
    if args.iter().any(|a| a == "--pin-clip") {
        pin_win::run_pin_from_clipboard();
        return;
    }
    if args.iter().any(|a| a == "--note") {
        scratchpad::run_floating_scratchpad();
        return;
    }
    rustwin_vram::paths::migrate_legacy_rustyfiles_clipboard_if_present();
    let fg_before = current_foreground_window();
    let mode = if let Some(pos) = args.iter().position(|a| a == "--dialog-jump") {
        let target = args
            .get(pos + 1)
            .and_then(|s| s.parse::<isize>().ok())
            .filter(|&h| h != 0)
            .unwrap_or(fg_before);
        PaletteMode::DialogJump(target)
    } else if args.iter().any(|a| a == "--windows" || a == "-w") {
        PaletteMode::Windows
    } else if args.iter().any(|a| a == "--clip" || a == "-c") {
        PaletteMode::Clipboard
    } else if args.iter().any(|a| a == "--ai") {
        PaletteMode::Ai
    } else {
        PaletteMode::Unified
    };

    let once_json = args.iter().any(|a| a == "--once-json");
    let initial_query = args
        .iter()
        .position(|a| a == "--query")
        .and_then(|i| args.get(i + 1))
        .cloned()
        .unwrap_or_default();

    if !once_json {
        // Fast single-instance toggle BEFORE any Start Menu disk I/O
        unsafe {
            let class_w = to_wide_nul(WINDOW_CLASS);
            let existing = FindWindowW(class_w.as_ptr(), null());
            if existing != 0 {
                let _ = PostMessageW(existing, WM_CLOSE, 0, 0);
                return;
            }
        }
    }

    if once_json {
        // Diagnostic snapshot keeps complete synchronous collection so automated checks see every source.
        let (windows, curated, clip_items, intent_catalog, freq_map) = match mode {
            PaletteMode::Unified => (
                collect_open_windows(fg_before),
                collect_curated_actions(),
                collect_clipboard_items(),
                Arc::new(build_catalog()),
                load_freq_map(),
            ),
            PaletteMode::Windows => (
                collect_open_windows(fg_before),
                Vec::new(),
                Vec::new(),
                Arc::new(Vec::new()),
                FreqMap::new(),
            ),
            PaletteMode::Clipboard => (
                Vec::new(),
                Vec::new(),
                collect_clipboard_items(),
                Arc::new(Vec::new()),
                FreqMap::new(),
            ),
            PaletteMode::Ai => (
                Vec::new(),
                collect_ai_actions(),
                Vec::new(),
                Arc::new(Vec::new()),
                FreqMap::new(),
            ),
            PaletteMode::DialogJump(target_hwnd) => (
                Vec::new(),
                collect_dialog_jump_items(target_hwnd),
                Vec::new(),
                Arc::new(Vec::new()),
                load_freq_map(),
            ),
        };
        if !initial_query.is_empty() {
            let mut all = windows.clone();
            all.extend(curated.clone());
            let top: Vec<String> = filter_items_with_freq(
                mode,
                &initial_query,
                &all,
                &clip_items,
                &intent_catalog,
                &freq_map,
            )
            .into_iter()
            .take(8)
            .map(|it| format!("\"{}\"", it.title.replace('\\', "\\\\").replace('"', "\\\"")))
            .collect();
            println!(
                "{{\"query\":\"{}\",\"windows\":{},\"actions_and_apps\":{},\"top\":[{}],\"vram_mib\":0.0}}",
                initial_query.replace('\\', "\\\\").replace('"', "\\\""),
                windows.len(),
                curated.len(),
                top.join(",")
            );
            return;
        }
        println!(
            "{{\"windows\":{},\"actions_and_apps\":{},\"clipboard_entries\":{},\"intent_catalog\":{},\"vram_mib\":0.0}}",
            windows.len(),
            curated.len(),
            clip_items.len(),
            intent_catalog.len()
        );
        return;
    }

    // Show First, Fill After: only collect ultra-fast open windows + curated core before `ShowWindow`!
    // Recursive Start Menu scan, registry App Paths, DPAPI clipboard decryption, and local Desktop/
    // Documents/Downloads indexing all run on the background loader thread posting `WM_APP_ITEMS_READY`.
    let (windows, fast_curated) = match mode {
        PaletteMode::Unified => (
            collect_open_windows(fg_before),
            collect_curated_actions_fast(),
        ),
        PaletteMode::Windows => (collect_open_windows(fg_before), Vec::new()),
        PaletteMode::Clipboard => (Vec::new(), Vec::new()),
        PaletteMode::Ai => (Vec::new(), collect_ai_actions()),
        PaletteMode::DialogJump(target_hwnd) => (Vec::new(), collect_dialog_jump_items(target_hwnd)),
    };
    let clip_items = Vec::new();
    let intent_catalog = Arc::new(Vec::new());
    let intent_catalog_shared = Arc::new(Mutex::new(Arc::clone(&intent_catalog)));
    let bg_slot: BgSlot = Arc::new(Mutex::new(Vec::with_capacity(4)));
    let bg_cancel = Arc::new(AtomicBool::new(false));

    unsafe {
        // Per-Monitor DPI Awareness v2 (-4)
        let _ = SetProcessDpiAwarenessContext(-4isize);

        let class_w = to_wide_nul(WINDOW_CLASS);

        let hinst = GetModuleHandleW(null());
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
            lpsz_class_name: class_w.as_ptr(),
            h_icon_sm: 0,
        };
        let _ = RegisterClassExW(&wc);

        let (pal, font_pack) = load_palette_style();
        let try_ttf = |file: &str| -> bool {
            for base in rustwin_vram::paths::theme_font_dirs() {
                let p = base.join(file);
                if p.is_file() {
                    let w = to_wide_nul(&p.to_string_lossy());
                    if AddFontResourceExW(w.as_ptr(), FR_PRIVATE, null_mut()) > 0 {
                        return true;
                    }
                }
            }
            false
        };
        // Load ONLY the TTF files needed by the active font pack (cuts cold-start GDI font parsing!)
        let (display_face, ui_face, mono_face) = resolve_font_pack_faces(&font_pack, try_ttf);

        let mut all_items = windows;
        all_items.extend(fast_curated);
        let initial_titles: HashSet<String> =
            all_items.iter().map(|i| i.title.to_lowercase()).collect();

        // Background non-blocking Tiny-LLM / EmbeddingGemma intent worker (only spawned in Unified mode!)
        let ai_slot: AiSlot = Arc::new(Mutex::new(None));
        let ai_tx = if mode == PaletteMode::Unified {
            let (tx, ai_rx) = mpsc::channel::<(u64, isize, String)>();
            let worker_cat = Arc::clone(&intent_catalog_shared);
            let worker_slot = Arc::clone(&ai_slot);
            let _ = std::thread::Builder::new()
                .name("rustwin-palette-ai".into())
                .spawn(move || {
                    while let Ok(mut latest) = ai_rx.recv() {
                        // Coalesce rapid updates so we only solve the freshest typed query
                        while let Ok(newer) = ai_rx.try_recv() {
                            latest = newer;
                        }
                        let (req_gen, target_hwnd, q) = latest;
                        let cat_snap = worker_cat
                            .lock()
                            .map(|g| Arc::clone(&*g))
                            .unwrap_or_else(|_| Arc::new(Vec::new()));
                        let resp = resolve_smart(&q, &cat_snap, true, Duration::from_millis(1600), 4);
                        if (resp.llm_used || resp.embed_used) && !resp.matches.is_empty() {
                            let items: Vec<PaletteItem> = resp
                                .matches
                                .iter()
                                .take(3)
                                .map(|m| resolved_intent_to_palette_item(m, m.tier != "T0"))
                                .collect();
                            if let Ok(mut g) = worker_slot.lock() {
                                *g = Some((req_gen, resp.engine, items));
                            }
                        } else if let Ok(mut g) = worker_slot.lock() {
                            *g = Some((req_gen, String::new(), Vec::new()));
                        }
                        let _ = PostMessageW(target_hwnd, WM_APP_AI_INTENT, req_gen as usize, 0);
                    }
                });
            Some(tx)
        } else {
            None
        };

        let mut state = Box::new(AppState {
            mode,
            pal,
            display_face,
            ui_face,
            mono_face,
            query: initial_query,
            all_items,
            clip_items,
            freq_map: FreqMap::new(),
            transform_mode: false,
            intent_catalog,
            intent_catalog_shared: Arc::clone(&intent_catalog_shared),
            bg_slot: Arc::clone(&bg_slot),
            bg_cancel: Arc::clone(&bg_cancel),
            filtered: Vec::new(),
            ai_tx,
            ai_slot,
            ai_gen: 0,
            ai_thinking: false,
            ai_engine_tag: String::new(),
            selected: 0,
            scroll: 0,
            hover: None,
            hover_preview: false,
            tracking_mouse: false,
            opened_at: Instant::now(),
            dpi: 96,
            font_input: 0,
            font_title: 0,
            font_sub: 0,
            font_badge: 0,
            font_mode: 0,
            thumb_handle: 0,
            thumb_source: 0,
            icons: PaletteIconStore::new(),
            pending_action: None,
        });
        state.refresh_filter();

        // Center on the monitor currently holding the user's cursor
        let mut cur_pt = Point { x: 0, y: 0 };
        let _ = GetCursorPos(&mut cur_pt);
        let hmon = MonitorFromPoint(cur_pt, MONITOR_DEFAULTTONEAREST);
        let mut mi: MonitorInfo = zeroed();
        mi.cb_size = size_of::<MonitorInfo>() as u32;
        let work = if hmon != 0 && GetMonitorInfoW(hmon, &mut mi) != 0 {
            mi.rc_work
        } else {
            Rect { left: 0, top: 0, right: 1920, bottom: 1080 }
        };

        let init_w = state.base_width();
        let init_h = BASE_HEADER_H + BASE_ROW_H * MAX_VISIBLE_ROWS as i32 + BASE_FOOTER_H;
        let x0 = work.left + ((work.right - work.left) - init_w) / 2;
        let y0 = work.top + ((work.bottom - work.top) - init_h) / 4;

        let title_w = to_wide_nul("RustWin Command Palette");
        let hwnd = CreateWindowExW(
            WS_EX_TOPMOST | WS_EX_TOOLWINDOW,
            class_w.as_ptr(),
            title_w.as_ptr(),
            WS_POPUP,
            x0,
            y0,
            init_w,
            init_h,
            0,
            0,
            hinst,
            null(),
        );
        if hwnd == 0 {
            return;
        }

        // Apply native DPI scaling & DWM rounded corners + Solar Amber rim
        let dpi = (GetDpiForWindow(hwnd) as i32).max(96);
        state.rebuild_fonts(dpi);
        let scaled_w = state.scale(state.base_width());
        let scaled_h = state.scale(BASE_HEADER_H + BASE_ROW_H * MAX_VISIBLE_ROWS as i32 + BASE_FOOTER_H);
        let sx = work.left + ((work.right - work.left) - scaled_w) / 2;
        let sy = work.top + ((work.bottom - work.top) - scaled_h) / 4;
        let _ = MoveWindow(hwnd, sx, sy, scaled_w, scaled_h, 0);

        let corner = DWMWCP_ROUND;
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_WINDOW_CORNER_PREFERENCE,
            (&raw const corner).cast(),
            size_of::<u32>() as u32,
        );
        let border = state.pal.accent;
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_BORDER_COLOR,
            (&raw const border).cast(),
            size_of::<u32>() as u32,
        );

        let raw_state = Box::into_raw(Box::new(RefCell::new(*state)));
        let _ = SetWindowLongPtrW(hwnd, GWLP_USERDATA, raw_state as isize);

        // Reliably take keyboard focus even when invoked from background hotkey daemon
        let cur_tid = GetCurrentThreadId();
        let mut fg_pid = 0u32;
        let fg_tid = if fg_before != 0 {
            GetWindowThreadProcessId(fg_before, &mut fg_pid)
        } else {
            0
        };
        let attached = fg_tid != 0 && fg_tid != cur_tid && AttachThreadInput(cur_tid, fg_tid, 1) != 0;
        let _ = ShowWindow(hwnd, SW_SHOW);
        if let Ok(mut s) = (*raw_state).try_borrow_mut() {
            s.request_visible_icons(hwnd);
            s.sync_thumbnail(hwnd);
        }
        let _ = SetForegroundWindow(hwnd);
        let _ = SetFocus(hwnd);
        if attached {
            let _ = AttachThreadInput(cur_tid, fg_tid, 0);
        }
        let _ = UpdateWindow(hwnd);

        // Spawn background loader AFTER the window is painted & focused so first frame is instant!
        if matches!(mode, PaletteMode::Unified | PaletteMode::Clipboard) {
            let slot = Arc::clone(&bg_slot);
            let cancel = Arc::clone(&bg_cancel);
            let _ = std::thread::Builder::new()
                .name("rustwin-palette-loader".into())
                .spawn(move || {
                    let post = |upd: BgItemsUpdate| {
                        if cancel.load(Ordering::Acquire) {
                            return false;
                        }
                        if let Ok(mut q) = slot.lock() {
                            q.push(upd);
                        }
                        let _ = PostMessageW(hwnd, WM_APP_ITEMS_READY, 0, 0);
                        true
                    };
                    if mode == PaletteMode::Clipboard {
                        let clips = collect_clipboard_items();
                        let _ = post(BgItemsUpdate::ClipboardOnly(clips));
                        let _ = post(BgItemsUpdate::Done);
                        return;
                    }
                    // Stage 1: Frequency map + Intent catalog + DPAPI clipboard history
                    let freq = load_freq_map();
                    let catalog = Arc::new(build_catalog());
                    let clips = collect_clipboard_items();
                    if !post(BgItemsUpdate::FreqCatalogClip {
                        freq,
                        catalog,
                        clip_items: clips,
                    }) {
                        return;
                    }
                    // Stage 2: Start Menu recursive scan + Registry App Paths / Steam discovery
                    let apps = collect_discovered_apps(&initial_titles);
                    if !post(BgItemsUpdate::ExtraItems(apps)) {
                        return;
                    }
                    // Stage 3: Bounded local file index (Desktop, Documents, Downloads; depth <= 2; max 400)
                    let files = collect_local_files();
                    let _ = post(BgItemsUpdate::ExtraItems(files));
                    let _ = post(BgItemsUpdate::Done);
                });
        }

        let mut msg: Msg = zeroed();
        while GetMessageW(&mut msg, 0, 0, 0) > 0 {
            let _ = TranslateMessage(&msg);
            let _ = DispatchMessageW(&msg);
        }
        let _ = SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        let state_cell = Box::from_raw(raw_state);
        let mut state = state_cell.into_inner();

        if let Some(action) = state.pending_action.take() {
            record_item_launch(&action);
            execute_action(&action, fg_before);
        }
    }
}

#[cfg(test)]
pub(crate) static WIN_VISUAL_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
pub(crate) struct WinVisualOverrideGuard<'a>(#[allow(dead_code)] std::sync::MutexGuard<'a, ()>);

#[cfg(test)]
impl<'a> WinVisualOverrideGuard<'a> {
    pub(crate) fn acquire(override_vis: Option<(bool, bool, u32)>) -> Self {
        let g = WIN_VISUAL_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        rustwin_vram::win_visual::set_test_visual_override(override_vis);
        Self(g)
    }

    pub(crate) fn set(&self, override_vis: Option<(bool, bool, u32)>) {
        rustwin_vram::win_visual::set_test_visual_override(override_vis);
    }
}

#[cfg(test)]
impl Drop for WinVisualOverrideGuard<'_> {
    fn drop(&mut self) {
        rustwin_vram::win_visual::set_test_visual_override(None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_theme_dynamically_switches_windows_light_and_dark_with_native_fonts() {
        use rustwin_vram::win_visual::*;
        let guard = WinVisualOverrideGuard::acquire(Some((true, true, rgb(0, 120, 212))));
        let vis_light = cached_win_visual();
        for name in ["system", "native", "windows", "slate"] {
            let (pal, font) = palette_style_for(name, "unbounded");
            assert_eq!(pal.bg, WIN_LIGHT_BG, "light bg mismatch for {name}");
            assert_eq!(pal.header, WIN_LIGHT_SURFACE, "light surface mismatch for {name}");
            assert_eq!(pal.row_sel, vis_light.selected_light);
            assert_eq!(pal.accent, vis_light.accent_on_light);
            assert_eq!(pal.text, WIN_LIGHT_TEXT);
            assert_eq!(font, "system");
            let mut loaded_custom_ttf = false;
            let (disp, ui, mono) = resolve_font_pack_faces(&font, |_| {
                loaded_custom_ttf = true;
                true
            });
            assert!(!loaded_custom_ttf, "system theme must never load bundled TTFs");
            assert_eq!(disp, rustwin_vram::nt_basis::ui_font_fallback());
            assert_eq!(ui, rustwin_vram::nt_basis::ui_font_fallback());
            assert_eq!(mono, rustwin_vram::nt_basis::mono_font_fallback());
        }

        guard.set(Some((false, false, rgb(232, 17, 35))));
        let vis_dark = cached_win_visual();
        let (pal_dark, font_dark) = palette_style_for("system", "exo2");
        assert_eq!(pal_dark.bg, WIN_DARK_BG);
        assert_eq!(pal_dark.header, WIN_DARK_SURFACE);
        assert_eq!(pal_dark.row_sel, vis_dark.selected_dark);
        assert_eq!(pal_dark.accent, vis_dark.accent_on_dark);
        assert_eq!(pal_dark.text, WIN_DARK_TEXT);
        assert_eq!(font_dark, "system");
        assert_ne!(pal_dark.bg, WIN_LIGHT_BG);
    }

    #[test]
    fn win32_colorref_and_struct_layouts_are_valid() {
        assert_eq!(rgb(0xE0, 0xA1, 0x34), 0x0034_A1E0);
        assert_eq!(size_of::<MonitorInfo>(), 40);
        assert_eq!(size_of::<WndClassExW>(), 80);
        assert_eq!(size_of::<DwmThumbnailProperties>(), 45);
    }

    #[test]
    fn dwm_aspect_fit_centers_landscape_and_portrait_without_overflow() {
        let bounds = Rect { left: 100, top: 50, right: 500, bottom: 350 }; // 400x300
        let land = fit_aspect_rect(bounds, 1920, 1080); // 16:9 -> 400x225
        assert_eq!(land.left, 100);
        assert_eq!(land.right, 500);
        assert_eq!(land.bottom - land.top, 225);
        assert!(land.top >= bounds.top && land.bottom <= bounds.bottom);

        let port = fit_aspect_rect(bounds, 600, 1200); // 1:2 -> 150x300
        assert_eq!(port.top, 50);
        assert_eq!(port.bottom, 350);
        assert_eq!(port.right - port.left, 150);
        assert!(port.left >= bounds.left && port.right <= bounds.right);
    }

    #[test]
    fn ctrl_backspace_handles_multibyte_nbsp_and_cyrillic_without_panic() {
        let mut s = "число\u{00A0}12345".to_string();
        delete_last_word(&mut s);
        assert_eq!(s, "число\u{00A0}");
        delete_last_word(&mut s);
        assert_eq!(s, "");
    }

    #[test]
    fn snip_cli_parsers_handle_delay_clamping_and_lang_override() {
        let a1 = vec!["--snip".into(), "--delay".into(), "3".into(), "--lang".into(), "ru".into()];
        assert_eq!(parse_delay_secs(&a1), 3);
        assert_eq!(parse_lang_override(&a1), Some(true));

        let a2 = vec!["--snip".into(), "--delay".into(), "99".into(), "--lang".into(), "en".into()];
        assert_eq!(parse_delay_secs(&a2), 15);
        assert_eq!(parse_lang_override(&a2), Some(false));

        let a3 = vec!["--snip".into()];
        assert_eq!(parse_delay_secs(&a3), 0);
        assert_eq!(parse_lang_override(&a3), None);
    }
}
