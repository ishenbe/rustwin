//! `rustwin-pad` — Native Rust Win32 Cosmic Carbon Text & Log Editor (replaces 2 GB Store Notepad).
//!
//! Zero external crates, <15-20 MB RAM, 0 MiB RTX VRAM (pure Win32/GDI/RichEdit50W):
//! - Reentrancy-safe Win32 state design: `STATE` RefCell is NEVER borrowed across Win32 calls that
//!   send or pump messages (`SendMessageW`, `ShowWindow`, `MoveWindow`, `SetFocus`, `MessageBoxW`,
//!   `GetOpenFileNameW`, `GetSaveFileNameW`).
//! - True 1:1 RichEdit CR-offset indexing (`strip_crlf_for_richedit`) so `Ln/Col`, `Ctrl+F`, and
//!   `Ctrl+G` stay exact across any line count.
//! - True Windows 11 Dark Titlebar + Solar Amber border (`#D99A28`) + Cosmic Void canvas (`#0A0807`).
//! - Unlimited file size (`EM_EXLIMITTEXT = i32::MAX`), UTF-8 / UTF-16 LE / BE auto-decode,
//!   PID-qualified atomic save, Word Wrap (`Alt+Z`), Zoom (`Ctrl++/-/0`), Drag-and-Drop, `--bench-exit`.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod text;

use std::cell::{Cell, RefCell};
use std::ffi::{OsStr, c_void};
use std::fs;
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

// Palette struct supporting Cosmic Carbon dark mode, Daylight Studio light mode, and Windows Native (`system`)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PadPalette {
    is_system: bool,
    is_light: bool,
    bg_void: u32,
    bg_bar: u32,
    border: u32,
    amber: u32,
    gold: u32,
    text: u32,
    muted: u32,
    cyan: u32,
    caption: u32,
    caption_text: u32,
}

fn pad_palette_for_theme(theme_name: &str) -> PadPalette {
    match theme_name.trim().to_ascii_lowercase().as_str() {
        "system" | "native" | "windows" | "slate" => {
            use rustwin_vram::win_visual::*;
            let vis = cached_win_visual();
            if vis.apps_light {
                PadPalette {
                    is_system: true,
                    is_light: true,
                    bg_void: WIN_LIGHT_SURFACE,
                    bg_bar: WIN_LIGHT_BG,
                    border: WIN_LIGHT_BORDER,
                    amber: vis.accent_on_light,
                    gold: WIN_LIGHT_TEXT,
                    text: WIN_LIGHT_TEXT,
                    muted: WIN_LIGHT_MUTED,
                    cyan: WIN_LIGHT_TEXT_SEC,
                    caption: WIN_LIGHT_BG,
                    caption_text: WIN_LIGHT_TEXT,
                }
            } else {
                PadPalette {
                    is_system: true,
                    is_light: false,
                    bg_void: WIN_DARK_BG,
                    bg_bar: WIN_DARK_SURFACE,
                    border: WIN_DARK_BORDER,
                    amber: vis.accent_on_dark,
                    gold: WIN_DARK_TEXT,
                    text: WIN_DARK_TEXT,
                    muted: WIN_DARK_MUTED,
                    cyan: WIN_DARK_TEXT_SEC,
                    caption: WIN_DARK_BG,
                    caption_text: WIN_DARK_TEXT,
                }
            }
        }
        "daylight-studio" | "daylight" | "light" => PadPalette {
            is_system: false,
            is_light: true,
            bg_void: 0x00FB_F7F6,      // #F6F7FB crisp studio paper
            bg_bar: 0x00F1_ECEA,       // #EAECE1 soft chrome bar
            border: 0x00D8_CED0,       // #D0CED8 crisp hairline
            amber: 0x0009_53B4,        // #B45309 WCAG AA solar accent
            gold: 0x0007_4092,         // #924007 high-contrast heading
            text: 0x002A_1E18,         // #181E2A deep ink
            muted: 0x006C_5B52,        // #525B6C muted slate
            cyan: 0x00A1_6903,         // #0369A1 deep telemetry cyan
            caption: 0x00F5_F2F0,      // #F0F2F5 light caption
            caption_text: 0x002A_1E18, // #181E2A dark title
        },
        "nebula-glass" => PadPalette {
            is_system: false,
            is_light: false,
            bg_void: 0x0015_0E0B,
            bg_bar: 0x0020_1712,
            border: 0x004A_352B,
            amber: 0x00FA_8BA7,
            gold: 0x00FC_B4C4,
            text: 0x00FA_F2EE,
            muted: 0x00BC_9D90,
            cyan: 0x00F5_E62C,
            caption: 0x0012_0C09,
            caption_text: 0x00FA_F2EE,
        },
        "orbital-cockpit" => PadPalette {
            is_system: false,
            is_light: false,
            bg_void: 0x0012_0E08,
            bg_bar: 0x001B_150E,
            border: 0x0040_3324,
            amber: 0x00F5_D422,
            gold: 0x00FC_E57C,
            text: 0x00F8_F4ED,
            muted: 0x00B8_A590,
            cyan: 0x00F5_D422,
            caption: 0x000E_0B06,
            caption_text: 0x00F8_F4ED,
        },
        "luminous-studio" => PadPalette {
            is_system: false,
            is_light: false,
            bg_void: 0x0012_1114,
            bg_bar: 0x001C_1A1E,
            border: 0x003D_3942,
            amber: 0x0052_B5F0,
            gold: 0x0090_D4FA,
            text: 0x00F5_F3F8,
            muted: 0x00A6_A0B0,
            cyan: 0x00E8_C842,
            caption: 0x000F_0E11,
            caption_text: 0x00F5_F3F8,
        },
        _ => PadPalette {
            is_system: false,
            is_light: false,
            bg_void: 0x0007_080A,
            bg_bar: 0x0011_1417,
            border: 0x0033_465D,
            amber: 0x0028_9AD9,
            gold: 0x007D_CEF3,
            text: 0x00F7_F5F5,
            muted: 0x009D_B9CD,
            cyan: 0x00FF_F000,
            caption: 0x0004_0506,
            caption_text: 0x00D4_E2FF,
        },
    }
}

fn active_pad_palette() -> PadPalette {
    let raw = fs::read_to_string(rustwin_vram::data_dir().join("display-comfort.toml"))
        .unwrap_or_default();
    let theme_name = raw
        .lines()
        .find_map(|l| {
            let t = l.split('#').next().unwrap_or("").trim();
            let (k, v) = t.split_once('=')?;
            (k.trim() == "ui_theme").then(|| v.trim().trim_matches('"').to_ascii_lowercase())
        })
        .unwrap_or_else(|| "solar-forge".into());
    pad_palette_for_theme(&theme_name)
}

const STATUS_H: i32 = 28;
const BAR_H: i32 = 34;
const WM_ACTIVATE: u32 = 0x0006;
const WM_SETTINGCHANGE: u32 = 0x001A;
const WM_SETCURSOR: u32 = 0x0020;
const WM_DISPLAYCHANGE: u32 = 0x007E;
const WM_DPICHANGED: u32 = 0x02E0;
const WM_DWMCOLORIZATIONCOLORCHANGED: u32 = 0x0320;
const WM_MOUSEMOVE: u32 = 0x0200;
const WM_LBUTTONUP: u32 = 0x0202;
const WM_RBUTTONUP: u32 = 0x0205;
const WM_MOUSEWHEEL: u32 = 0x020A;
const WM_MOUSELEAVE: u32 = 0x02A3;
const TME_LEAVE: u32 = 0x0000_0002;
const IDC_ARROW: usize = 32512;
const IDC_HAND: usize = 32649;
const PS_SOLID: i32 = 0;
const MF_STRING: u32 = 0x0000;
const MF_SEPARATOR: u32 = 0x0800;
const MF_CHECKED: u32 = 0x0008;
const TPM_RETURNCMD: u32 = 0x0100;
const TPM_NONOTIFY: u32 = 0x0080;
const TPM_LEFTALIGN: u32 = 0x0000;
const DT_CENTER: u32 = 0x0001;
const DT_NOPREFIX: u32 = 0x0800;
const EM_REPLACESEL: u32 = 0x00C2;
const EM_GETLINECOUNT: u32 = 0x00BA;
const EM_LINEINDEX: u32 = 0x00BB;
const EM_SETMARGINS: u32 = 0x00D3;
const EM_EXLINEFROMCHAR: u32 = 0x0436;
const EM_SETTEXTMODE: u32 = 0x0459;
const EM_SETZOOM: u32 = 0x04E1;
const TM_PLAINTEXT: usize = 1;
const VK_F5: usize = 0x74;
const VK_NUMPAD0: usize = 0x60;

fn dip(dpi: u32, v: i32) -> i32 {
    (v as i64 * dpi.max(96) as i64 / 96) as i32
}

const ID_EDITOR: usize = 101;
const ID_BAR_INPUT: usize = 102;

// Window & control messages
const WM_DESTROY: u32 = 0x0002;
const WM_SIZE: u32 = 0x0005;
const WM_SETFOCUS: u32 = 0x0007;
const WM_SETFONT: u32 = 0x0030;
const WM_CLOSE: u32 = 0x0010;
const WM_QUERYENDSESSION: u32 = 0x0011;
const WM_ENDSESSION: u32 = 0x0016;
const WM_PAINT: u32 = 0x000F;
const WM_ERASEBKGND: u32 = 0x0014;
const WM_NOTIFY: u32 = 0x004E;
const WM_KEYDOWN: u32 = 0x0100;
const WM_SYSKEYDOWN: u32 = 0x0104;
const WM_COMMAND: u32 = 0x0111;
const WM_CTLCOLOREDIT: u32 = 0x0133;
const WM_DROPFILES: u32 = 0x0233;
const WM_GETTEXT: u32 = 0x000D;
const WM_GETTEXTLENGTH: u32 = 0x000E;
const WM_SETTEXT: u32 = 0x000C;

const EM_SCROLLCARET: u32 = 0x00B7;
const EM_SETSEL: u32 = 0x00B1;
const EM_EXGETSEL: u32 = 0x0434;
const EM_EXLIMITTEXT: u32 = 0x0435;
const EM_EXSETSEL: u32 = 0x0437;
const EM_SETBKGNDCOLOR: u32 = 0x0443;
const EM_SETCHARFORMAT: u32 = 0x0444;
const EM_SETEVENTMASK: u32 = 0x0445;
const EM_SETTARGETDEVICE: u32 = 0x0448;

const EN_CHANGE: u16 = 0x0300;
const EN_SELCHANGE: u32 = 0x0702;
const ENM_CHANGE: usize = 0x0000_0001;
const ENM_SELCHANGE: usize = 0x0008_0000;

const SCF_ALL: usize = 0x0004;
const CFM_COLOR: u32 = 0x4000_0000;
const CFM_FACE: u32 = 0x2000_0000;
const CFM_SIZE: u32 = 0x8000_0000;

const WS_OVERLAPPEDWINDOW: u32 = 0x00CF_0000;
const WS_VISIBLE: u32 = 0x1000_0000;
const WS_CHILD: u32 = 0x4000_0000;
const WS_VSCROLL: u32 = 0x0020_0000;
const WS_HSCROLL: u32 = 0x0010_0000;
const WS_CLIPCHILDREN: u32 = 0x0200_0000;
const ES_MULTILINE: u32 = 0x0004;
const ES_AUTOVSCROLL: u32 = 0x0040;
const ES_AUTOHSCROLL: u32 = 0x0080;
const ES_NOHIDESEL: u32 = 0x0100;
const ES_WANTRETURN: u32 = 0x1000;
const WS_EX_ACCEPTFILES: u32 = 0x0000_0010;

const SW_SHOW: i32 = 5;
const SW_HIDE: i32 = 0;
const CW_USEDEFAULT: i32 = -0x8000_0000;

const VK_RETURN: usize = 0x0D;
const VK_ESCAPE: usize = 0x1B;
const VK_CONTROL: i32 = 0x11;
const VK_SHIFT: i32 = 0x10;
const VK_MENU: i32 = 0x12;
const VK_F3: usize = 0x72;
const VK_OEM_PLUS: usize = 0xBB;
const VK_OEM_MINUS: usize = 0xBD;
const VK_ADD: usize = 0x6B;
const VK_SUBTRACT: usize = 0x6D;

const MB_YESNOCANCEL: u32 = 0x0000_0003;
const MB_ICONWARNING: u32 = 0x0000_0030;
const MB_ICONERROR: u32 = 0x0000_0010;
const IDYES: i32 = 6;
const IDCANCEL: i32 = 2;

const OFN_FILEMUSTEXIST: u32 = 0x0000_1000;
const OFN_PATHMUSTEXIST: u32 = 0x0000_0800;
const OFN_OVERWRITEPROMPT: u32 = 0x0000_0002;
const OFN_NOCHANGEDIR: u32 = 0x0000_0008;

const DT_LEFT: u32 = 0x0000;
const DT_RIGHT: u32 = 0x0002;
const DT_VCENTER: u32 = 0x0004;
const DT_SINGLELINE: u32 = 0x0020;
const DT_END_ELLIPSIS: u32 = 0x8000;
const TRANSPARENT_BK: i32 = 1;
const WM_SETICON: u32 = 0x0080;
const ICON_SMALL: usize = 0;
const ICON_BIG: usize = 1;

const DWMWA_USE_IMMERSIVE_DARK_MODE: u32 = 20;
const DWMWA_BORDER_COLOR: u32 = 34;
const DWMWA_CAPTION_COLOR: u32 = 35;
const DWMWA_TEXT_COLOR: u32 = 36;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Point {
    x: i32,
    y: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Size {
    cx: i32,
    cy: i32,
}

#[repr(C)]
struct TrackMouseEvent {
    cb_size: u32,
    dw_flags: u32,
    hwnd_track: isize,
    dw_hover_time: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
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
    lpfn_wnd_proc: Option<unsafe extern "system" fn(isize, u32, usize, isize) -> isize>,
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
struct NmHdr {
    hwnd_from: isize,
    id_from: usize,
    code: u32,
}

#[repr(C)]
struct CharRange {
    cp_min: i32,
    cp_max: i32,
}

#[repr(C)]
struct CharFormatW {
    cb_size: u32,
    dw_mask: u32,
    dw_effects: u32,
    y_height: i32,
    y_offset: i32,
    cr_text_color: u32,
    b_char_set: u8,
    b_pitch_and_family: u8,
    sz_face_name: [u16; 32],
}

#[repr(C)]
struct OpenFileNameW {
    l_struct_size: u32,
    hwnd_owner: isize,
    h_instance: isize,
    lpstr_filter: *const u16,
    lpstr_custom_filter: *mut u16,
    n_max_cust_filter: u32,
    n_filter_index: u32,
    lpstr_file: *mut u16,
    n_max_file: u32,
    lpstr_file_title: *mut u16,
    n_max_file_title: u32,
    lpstr_initial_dir: *const u16,
    lpstr_title: *const u16,
    flags: u32,
    n_file_offset: u16,
    n_file_extension: u16,
    lpstr_def_ext: *const u16,
    l_cust_data: isize,
    lpfn_hook: isize,
    lp_template_name: *const u16,
    pv_reserved: *mut c_void,
    dw_reserved: u32,
    flags_ex: u32,
}

#[repr(C)]
struct IconInfo {
    f_icon: i32,
    x_hotspot: u32,
    y_hotspot: u32,
    hbm_mask: isize,
    hbm_color: isize,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetModuleHandleW(lpModuleName: *const u16) -> isize;
    fn LoadLibraryExW(lpLibFileName: *const u16, hFile: isize, dwFlags: u32) -> isize;
    fn GetProcAddress(hModule: isize, lpProcName: *const u8) -> *const c_void;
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
        lpParam: *mut c_void,
    ) -> isize;
    fn DefWindowProcW(hwnd: isize, msg: u32, wparam: usize, lparam: isize) -> isize;
    fn ShowWindow(hwnd: isize, nCmdShow: i32) -> i32;
    fn SetForegroundWindow(hwnd: isize) -> i32;
    fn UpdateWindow(hwnd: isize) -> i32;
    fn DestroyWindow(hwnd: isize) -> i32;
    fn PostQuitMessage(nExitCode: i32);
    fn GetMessageW(lpMsg: *mut Msg, hwnd: isize, min: u32, max: u32) -> i32;
    fn TranslateMessage(lpMsg: *const Msg) -> i32;
    fn DispatchMessageW(lpMsg: *const Msg) -> isize;
    fn SendMessageW(hwnd: isize, msg: u32, wparam: usize, lparam: isize) -> isize;
    fn MoveWindow(hwnd: isize, x: i32, y: i32, w: i32, h: i32, repaint: i32) -> i32;
    fn SetWindowPos(hwnd: isize, after: isize, x: i32, y: i32, cx: i32, cy: i32, flags: u32) -> i32;
    fn GetDpiForWindow(hwnd: isize) -> u32;
    fn GetClientRect(hwnd: isize, lpRect: *mut Rect) -> i32;
    fn InvalidateRect(hwnd: isize, lpRect: *const Rect, bErase: i32) -> i32;
    fn SetFocus(hwnd: isize) -> isize;
    fn SetWindowTextW(hwnd: isize, lpString: *const u16) -> i32;
    fn GetKeyState(nVirtKey: i32) -> i16;
    fn LoadCursorW(hInstance: isize, lpCursorName: *const u16) -> isize;
    fn SetCursor(hCursor: isize) -> isize;
    fn TrackMouseEvent(lpEventTrack: *mut TrackMouseEvent) -> i32;
    fn ClientToScreen(hwnd: isize, lpPoint: *mut Point) -> i32;
    fn CreatePopupMenu() -> isize;
    fn AppendMenuW(hMenu: isize, uFlags: u32, uIDNewItem: usize, lpNewItem: *const u16) -> i32;
    fn TrackPopupMenu(
        hMenu: isize,
        uFlags: u32,
        x: i32,
        y: i32,
        nReserved: i32,
        hWnd: isize,
        prcRect: *const c_void,
    ) -> i32;
    fn DestroyMenu(hMenu: isize) -> i32;
    fn BeginPaint(hwnd: isize, lpPaint: *mut PaintStruct) -> isize;
    fn EndPaint(hwnd: isize, lpPaint: *const PaintStruct) -> i32;
    fn FillRect(hdc: isize, lprc: *const Rect, hbr: isize) -> i32;
    fn DrawTextW(hdc: isize, lpchText: *const u16, cchText: i32, lprc: *mut Rect, format: u32) -> i32;
    fn FrameRect(hdc: isize, lprc: *const Rect, hbr: isize) -> i32;
    fn MessageBoxW(hwnd: isize, text: *const u16, caption: *const u16, utype: u32) -> i32;
    fn CreateIconIndirect(piconinfo: *const IconInfo) -> isize;
    fn DestroyIcon(hIcon: isize) -> i32;
    fn ShutdownBlockReasonCreate(hwnd: isize, pwsz_reason: *const u16) -> i32;
    fn ShutdownBlockReasonDestroy(hwnd: isize) -> i32;
}

#[link(name = "gdi32")]
unsafe extern "system" {
    fn CreateSolidBrush(color: u32) -> isize;
    fn CreatePen(iStyle: i32, cWidth: i32, color: u32) -> isize;
    fn RoundRect(hdc: isize, left: i32, top: i32, right: i32, bottom: i32, w: i32, h: i32) -> i32;
    fn GetTextExtentPoint32W(hdc: isize, lpString: *const u16, c: i32, psizl: *mut Size) -> i32;
    fn DeleteObject(ho: isize) -> i32;
    fn CreateBitmap(nWidth: i32, nHeight: i32, nPlanes: u32, nBitCount: u32, lpBits: *const c_void) -> isize;
    fn SetBkMode(hdc: isize, mode: i32) -> i32;
    fn SetBkColor(hdc: isize, color: u32) -> u32;
    fn SetTextColor(hdc: isize, color: u32) -> u32;
    fn SelectObject(hdc: isize, h: isize) -> isize;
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

#[link(name = "comdlg32")]
unsafe extern "system" {
    fn GetOpenFileNameW(lpofn: *mut OpenFileNameW) -> i32;
    fn GetSaveFileNameW(lpofn: *mut OpenFileNameW) -> i32;
}

#[link(name = "shell32")]
unsafe extern "system" {
    fn DragAcceptFiles(hwnd: isize, fAccept: i32);
    fn DragQueryFileW(hDrop: usize, iFile: u32, lpszFile: *mut u16, cch: u32) -> u32;
    fn DragFinish(hDrop: usize);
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

#[link(name = "uxtheme")]
unsafe extern "system" {
    fn SetWindowTheme(hwnd: isize, pszSubAppName: *const u16, pszSubIdList: *const u16) -> i32;
}

fn enable_per_monitor_v2_dpi_and_dark_theme(is_light: bool) {
    // SAFETY: Dynamic lookup avoids import issues on older builds; valid Win10/11 exports.
    unsafe {
        let u32_mod = GetModuleHandleW(wide("user32.dll").as_ptr());
        if u32_mod != 0 {
            let sym = GetProcAddress(u32_mod, c"SetProcessDpiAwarenessContext".as_ptr().cast());
            if !sym.is_null() {
                let func: unsafe extern "system" fn(isize) -> i32 = std::mem::transmute(sym);
                let _ = func(-4isize); // DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2
            }
        }
        let ux = GetModuleHandleW(wide("uxtheme.dll").as_ptr());
        if ux != 0 {
            // Ordinal 135: SetPreferredAppMode(ForceDark = 2 / ForceLight = 3) matching active theme
            let ord135 = GetProcAddress(ux, 135usize as *const u8);
            if !ord135.is_null() {
                let func: unsafe extern "system" fn(i32) -> i32 = std::mem::transmute(ord135);
                let _ = func(if is_light { 3 } else { 2 });
            }
        }
    }
}

/// Generates a crisp 32x32 Cosmic Carbon Solar Halo HICON (forged void, amber frame, gold corner
/// ticks, cyan telemetry core) so RustWin Pad has an unmistakable native OS icon.
fn create_solar_halo_icon() -> isize {
    const W: usize = 32;
    const H: usize = 32;
    let mut bgra = vec![0u32; W * H];
    for y in 0..H {
        for x in 0..W {
            let dx = x as f32 - 15.5;
            let dy = y as f32 - 15.5;
            let r = (dx * dx + dy * dy).sqrt();
            let border = x <= 1 || x >= W - 2 || y <= 1 || y >= H - 2;
            let corner_tick = (!(6..W - 6).contains(&x) && !(2..H - 2).contains(&y))
                || (!(6..H - 6).contains(&y) && !(2..W - 2).contains(&x));
            let px: u32 = if corner_tick {
                0xFF_F3_CE_7D // #F3CE7D warm gold ticks
            } else if border || (8.5..=11.0).contains(&r) {
                0xFF_D9_9A_28 // #D99A28 solar amber frame & halo ring
            } else if r <= 3.6 {
                0xFF_00_F0_FF // #00F0FF cyan telemetry core
            } else {
                0xFF_0A_08_07 // #0A0807 cosmic void
            };
            bgra[y * W + x] = px;
        }
    }
    let mask = [0u8; (W * H) / 8];
    unsafe {
        let hbm_color = CreateBitmap(W as i32, H as i32, 1, 32, bgra.as_ptr().cast());
        let hbm_mask = CreateBitmap(W as i32, H as i32, 1, 1, mask.as_ptr().cast());
        if hbm_color == 0 || hbm_mask == 0 {
            if hbm_color != 0 {
                let _ = DeleteObject(hbm_color);
            }
            if hbm_mask != 0 {
                let _ = DeleteObject(hbm_mask);
            }
            return 0;
        }
        let ii = IconInfo {
            f_icon: 1,
            x_hotspot: 0,
            y_hotspot: 0,
            hbm_mask,
            hbm_color,
        };
        let icon = CreateIconIndirect(&ii);
        let _ = DeleteObject(hbm_color);
        let _ = DeleteObject(hbm_mask);
        icon
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BarMode {
    Hidden,
    Find,
    Replace,
    Goto,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StatusHit {
    Eol,
    HintSave,
    HintFind,
    HintReplace,
    HintWrap,
}

/// Detects RU/EN UI language from `<data_dir>\hub-lang.txt` or `%LOCALAPPDATA%\RustWin\data\hub-lang.txt`,
/// falling back to `GetUserDefaultUILanguage()` via `rustwin_vram::paths::is_ui_russian()`.
fn is_pad_russian() -> bool {
    for dir in [
        rustwin_vram::paths::data_dir(),
        rustwin_vram::paths::local_appdata_root().join("data"),
    ] {
        if let Ok(raw) = fs::read_to_string(dir.join("hub-lang.txt")) {
            let low = raw.trim().to_ascii_lowercase();
            if low == "en" || low == "en-us" {
                return false;
            }
            if low == "ru" || low == "ru-ru" {
                return true;
            }
        }
    }
    rustwin_vram::paths::is_ui_russian()
}

fn untitled_label(ru: bool) -> &'static str {
    if ru { "Безымянный" } else { "Untitled" }
}

fn display_encoding(enc: &'static str, ru: bool) -> &'static str {
    if !ru {
        return enc;
    }
    match enc {
        "UTF-8 (new)" => "UTF-8 (нов.)",
        "UTF-8 (lossy)" => "UTF-8 (потери)",
        other => other,
    }
}

fn pt_in_rect(rc: Rect, x: i32, y: i32) -> bool {
    x >= rc.left && x < rc.right && y >= rc.top && y < rc.bottom
}

fn hit_status_bar(hits: &[(StatusHit, Rect)], x: i32, y: i32) -> Option<StatusHit> {
    hits.iter()
        .find(|(_, rc)| pt_in_rect(*rc, x, y))
        .map(|(h, _)| *h)
}

#[derive(Debug, Clone)]
struct StatusLayout {
    left_rc: Rect,
    pos_rc: Option<Rect>,
    enc_rc: Option<Rect>,
    eol_rc: Option<Rect>,
    wrap_rc: Option<Rect>,
    pt_rc: Rect,
    sep_xs: Vec<i32>,
    hint_pills: Vec<(StatusHit, &'static str, Rect)>,
    hits: Vec<(StatusHit, Rect)>,
}

#[allow(clippy::too_many_arguments)]
fn compute_status_layout(
    client_w: i32,
    st_top: i32,
    st_bottom: i32,
    dpi: u32,
    pos_w: i32,
    enc_w: i32,
    eol_w: i32,
    wrap_w: i32,
    pt_w: i32,
    sep_w: i32,
    hint_specs: [(StatusHit, &'static str, i32); 4],
) -> StatusLayout {
    let margin = dip(dpi, 12);
    let pill_px = dip(dpi, 6);
    let pill_vy = dip(dpi, 3);
    let text_top = st_top + 1;
    let pill_top = (st_top + 1 + pill_vy).min(st_bottom - 2);
    let pill_bot = (st_bottom - pill_vy).max(pill_top + 2);
    let min_right_x = dip(dpi, 96);

    let mut rx = (client_w - margin).max(margin);
    let mut sep_xs = Vec::with_capacity(4);
    let mut hits = Vec::with_capacity(5);

    // Right-to-left exact segment placement: `pt` <- `Wrap` <- `[EOL]` <- `UTF-8` <- `Ln/Col`
    let pt_rc = Rect {
        left: (rx - pt_w).max(min_right_x),
        top: text_top,
        right: rx,
        bottom: st_bottom,
    };
    rx = pt_rc.left;

    let mut wrap_rc = None;
    if rx - sep_w - wrap_w >= min_right_x {
        sep_xs.push(rx - sep_w);
        rx -= sep_w;
        let rc = Rect {
            left: rx - wrap_w,
            top: text_top,
            right: rx,
            bottom: st_bottom,
        };
        rx = rc.left;
        wrap_rc = Some(rc);
    }

    let mut eol_rc = None;
    let eol_pill_w = eol_w + pill_px * 2;
    if rx - sep_w - eol_pill_w >= min_right_x {
        sep_xs.push(rx - sep_w);
        rx -= sep_w;
        let rc = Rect {
            left: rx - eol_pill_w,
            top: pill_top,
            right: rx,
            bottom: pill_bot,
        };
        rx = rc.left;
        eol_rc = Some(rc);
        hits.push((StatusHit::Eol, rc));
    }

    let mut enc_rc = None;
    if rx - sep_w - enc_w >= min_right_x {
        sep_xs.push(rx - sep_w);
        rx -= sep_w;
        let rc = Rect {
            left: rx - enc_w,
            top: text_top,
            right: rx,
            bottom: st_bottom,
        };
        rx = rc.left;
        enc_rc = Some(rc);
    }

    let mut pos_rc = None;
    if rx - sep_w - pos_w >= min_right_x {
        sep_xs.push(rx - sep_w);
        rx -= sep_w;
        let rc = Rect {
            left: rx - pos_w,
            top: text_top,
            right: rx,
            bottom: st_bottom,
        };
        rx = rc.left;
        pos_rc = Some(rc);
    }

    // Optional compact interactive shortcut hint pills (`Ctrl+S · Ctrl+F · Ctrl+H · Alt+Z`)
    // placed between left path and right metrics ONLY when there is generous non-overlapping space.
    let hint_px = dip(dpi, 5);
    let hint_gap = dip(dpi, 4);
    let hints_total_w: i32 = hint_specs.iter().map(|(_, _, w)| *w + hint_px * 2).sum::<i32>()
        + hint_gap * (hint_specs.len() as i32 - 1);
    let right_guard = dip(dpi, 14);
    let min_left_w = dip(dpi, 175);
    let mut hint_pills = Vec::new();
    let left_right = if rx - right_guard - hints_total_w >= margin + min_left_w {
        let mut hx = rx - right_guard - hints_total_w;
        let first_hx = hx;
        for (hit, label, tw) in hint_specs {
            let pw = tw + hint_px * 2;
            let rc = Rect {
                left: hx,
                top: pill_top,
                right: hx + pw,
                bottom: pill_bot,
            };
            hint_pills.push((hit, label, rc));
            hits.push((hit, rc));
            hx += pw + hint_gap;
        }
        (first_hx - dip(dpi, 10)).max(margin + 40)
    } else {
        (rx - dip(dpi, 10)).max(margin + 40)
    };

    let left_rc = Rect {
        left: margin,
        top: text_top,
        right: left_right,
        bottom: st_bottom,
    };

    StatusLayout {
        left_rc,
        pos_rc,
        enc_rc,
        eol_rc,
        wrap_rc,
        pt_rc,
        sep_xs,
        hint_pills,
        hits,
    }
}

/// Computes `(bar_text, sel_start_u16, sel_end_u16)` for `Ctrl+H` Replace pre-fill so typing
/// NEVER overwrites the ` => ` separator.
fn compute_replace_bar_state(
    editor_selection: Option<&str>,
    existing_bar: &str,
) -> (String, usize, usize) {
    if let Some(piece) = editor_selection {
        let text = format!("{piece} => ");
        let end = text.encode_utf16().count();
        return (text, end, end);
    }
    if let Some(arrow_pos) = existing_bar.find("=>") {
        let after = arrow_pos + 2;
        let rest = &existing_bar[after..];
        let trim_lead = rest.len() - rest.trim_start().len();
        let mut text = existing_bar.to_string();
        let caret_byte = if trim_lead == 0 && rest.is_empty() {
            text.push(' ');
            text.len()
        } else {
            after + trim_lead
        };
        if existing_bar[..arrow_pos].trim().is_empty() {
            return (text, 0, 0);
        }
        let start_u16 = text[..caret_byte].encode_utf16().count();
        let end_u16 = text.encode_utf16().count();
        return (text, start_u16, end_u16);
    }
    let existing_trim = existing_bar.trim();
    if !existing_trim.is_empty() {
        let text = format!("{existing_trim} => ");
        let end = text.encode_utf16().count();
        (text, end, end)
    } else {
        (" => ".to_string(), 0, 0)
    }
}

#[derive(Clone, Copy)]
struct Handles {
    main: isize,
    edit: isize,
    bar: isize,
    is_richedit: bool,
}

struct AppState {
    h: Handles,
    dpi: u32,
    pal: PadPalette,
    ru: bool,
    bar_mode: BarMode,
    word_wrap: bool,
    font_pt: i32,
    file_path: Option<PathBuf>,
    recovery_path: PathBuf,
    encoding: &'static str,
    eol: text::LineEnding,
    dirty: bool,
    line: usize,
    col: usize,
    total_lines: usize,
    char_count: usize,
    last_find_msg: String,
    status_hits: Vec<(StatusHit, Rect)>,
    status_hover: Option<StatusHit>,
    tracking_mouse: bool,
    brush_void: isize,
    brush_bar: isize,
    brush_border: isize,
    brush_amber: isize,
    font_ui: isize,
    font_editor_fallback: isize,
    h_icon: isize,
}

thread_local! {
    static STATE: RefCell<Option<AppState>> = const { RefCell::new(None) };
    static SUPPRESS_CHANGE: Cell<bool> = const { Cell::new(false) };
}

fn wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

fn key_down(vk: i32) -> bool {
    unsafe { (GetKeyState(vk) as u16 & 0x8000) != 0 }
}

fn make_font(face: &str, px: i32, weight: i32) -> isize {
    let f = wide(face);
    unsafe { CreateFontW(-px, 0, 0, 0, weight, 0, 0, 0, 1, 0, 0, 5, 0, f.as_ptr()) }
}

fn get_handles() -> Option<Handles> {
    STATE.with(|c| c.borrow().as_ref().map(|s| s.h))
}

/// Applies font/color/word-wrap styling to the edit control with zero active `STATE` borrow.
fn apply_editor_style() {
    let Some((h, pal, font_pt, word_wrap, old_fallback)) = STATE.with(|c| {
        c.borrow()
            .as_ref()
            .map(|s| (s.h, s.pal, s.font_pt, s.word_wrap, s.font_editor_fallback))
    }) else {
        return;
    };
    if h.is_richedit {
        unsafe {
            SendMessageW(h.edit, EM_SETBKGNDCOLOR, 0, pal.bg_void as isize);
            let mut cf: CharFormatW = zeroed();
            cf.cb_size = size_of::<CharFormatW>() as u32;
            cf.dw_mask = CFM_COLOR | CFM_FACE | CFM_SIZE;
            cf.dw_effects = 0;
            cf.y_height = font_pt * 20;
            cf.cr_text_color = pal.text;
            let face = wide(rustwin_vram::nt_basis::mono_font_fallback());
            for (dst, &src) in cf.sz_face_name.iter_mut().zip(face.iter()) {
                *dst = src;
            }
            SendMessageW(
                h.edit,
                EM_SETCHARFORMAT,
                SCF_ALL,
                (&cf as *const CharFormatW) as isize,
            );
            SendMessageW(h.edit, EM_SETTARGETDEVICE, 0, if word_wrap { 0 } else { 1 });
        }
    } else {
        let new_font = make_font(rustwin_vram::nt_basis::mono_font_fallback(), (font_pt * 4) / 3, 400);
        unsafe {
            SendMessageW(h.edit, WM_SETFONT, new_font as usize, 1);
            if old_fallback != 0 {
                let _ = DeleteObject(old_fallback);
            }
        }
        STATE.with(|c| {
            if let Some(s) = c.borrow_mut().as_mut() {
                s.font_editor_fallback = new_font;
            }
        });
    }
}

fn read_window_utf16(hwnd: isize) -> Vec<u16> {
    unsafe {
        let len = SendMessageW(hwnd, WM_GETTEXTLENGTH, 0, 0).max(0) as usize;
        if len == 0 {
            return Vec::new();
        }
        let mut buf = vec![0u16; len + 1];
        let got = SendMessageW(hwnd, WM_GETTEXT, len + 1, buf.as_mut_ptr() as isize).max(0) as usize;
        buf.truncate(got.min(len));
        buf
    }
}

/// Reads editor text normalized into the exact UTF-16 offset space of `EM_EXGETSEL`/`EM_EXSETSEL`.
fn read_editor_index_utf16(h: Handles) -> Vec<u16> {
    let raw = read_window_utf16(h.edit);
    if h.is_richedit {
        text::strip_crlf_for_richedit(&raw)
    } else {
        raw
    }
}

fn get_editor_sel(h: Handles) -> (usize, usize) {
    if h.is_richedit {
        let mut cr = CharRange { cp_min: 0, cp_max: 0 };
        unsafe {
            SendMessageW(h.edit, EM_EXGETSEL, 0, (&mut cr as *mut CharRange) as isize);
        }
        (cr.cp_min.max(0) as usize, cr.cp_max.max(0) as usize)
    } else {
        let mut s: u32 = 0;
        let mut e: u32 = 0;
        unsafe {
            SendMessageW(
                h.edit,
                0x00B0, // EM_GETSEL
                (&mut s as *mut u32) as usize,
                (&mut e as *mut u32) as isize,
            );
        }
        (s as usize, e as usize)
    }
}

fn set_editor_sel(h: Handles, start: usize, end: usize) {
    unsafe {
        if h.is_richedit {
            let cr = CharRange {
                cp_min: start.min(i32::MAX as usize) as i32,
                cp_max: end.min(i32::MAX as usize) as i32,
            };
            SendMessageW(h.edit, EM_EXSETSEL, 0, (&cr as *const CharRange) as isize);
        } else {
            SendMessageW(h.edit, EM_SETSEL, start, end as isize);
        }
        SendMessageW(h.edit, EM_SCROLLCARET, 0, 0);
    }
}

fn unix_now_ms() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis())
}

fn pad_recovery_dir() -> PathBuf {
    rustwin_vram::paths::local_appdata_root()
        .join("data")
        .join("recovery")
}

fn pad_recovery_path_in_dir(dir: &Path, pid: u32, unix_ms: u128) -> PathBuf {
    dir.join(format!("pad-recovery-{pid}-{unix_ms}.txt"))
}

fn pad_recovery_meta_path(txt_path: &Path) -> PathBuf {
    txt_path.with_extension("meta")
}

fn parse_recovery_filename(name: &str) -> Option<(u32, u128)> {
    let stem = name.strip_prefix("pad-recovery-")?.strip_suffix(".txt")?;
    let (pid_s, ts_s) = stem.split_once('-')?;
    let pid = pid_s.parse::<u32>().ok()?;
    let unix_ms = ts_s.parse::<u128>().ok()?;
    Some((pid, unix_ms))
}

fn encode_recovery_meta(original_path: &Path) -> Option<String> {
    let s = original_path.to_str()?.trim();
    if s.is_empty() || s.contains('\0') || s.contains('\r') || s.contains('\n') {
        return None;
    }
    Some(format!("file_path={s}\n"))
}

fn parse_recovery_meta(raw: &str) -> Option<PathBuf> {
    use std::path::{Component, Prefix};
    for line in raw.lines() {
        if let Some(val) = line.strip_prefix("file_path=") {
            let trimmed = val.trim();
            if trimmed.is_empty() || trimmed.contains('\0') {
                return None;
            }
            let p = PathBuf::from(trimmed);
            let is_local_drive = matches!(
                p.components().next(),
                Some(Component::Prefix(pref))
                    if matches!(pref.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
            );
            if p.is_absolute()
                && is_local_drive
                && rustwin_vram::paths::has_no_reparse_in_chain(&p)
            {
                return Some(p);
            }
            return None;
        }
    }
    None
}

/// Atomic, non-reparse recovery snapshot write used during `WM_QUERYENDSESSION`.
fn autosave_recovery_bytes(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if !rustwin_vram::paths::has_no_reparse_in_chain(path) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "reparse point in recovery path",
        ));
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    if !rustwin_vram::paths::has_no_reparse_in_chain(path) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "reparse point appeared in recovery path",
        ));
    }
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("txt");
    let tmp = path.with_extension(format!("{ext}.{}.recovery-tmp", std::process::id()));
    if !rustwin_vram::paths::has_no_reparse_in_chain(&tmp) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "reparse point in recovery tmp path",
        ));
    }
    fs::write(&tmp, bytes)?;
    if !rustwin_vram::paths::has_no_reparse_in_chain(path) {
        let _ = fs::remove_file(&tmp);
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "reparse point appeared before recovery rename",
        ));
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

/// Writes a per-instance recovery text snapshot plus an optional `.meta` sidecar storing
/// the original `file_path` (if any), enforcing `has_no_reparse_in_chain` throughout.
fn autosave_recovery_snapshot(
    txt_path: &Path,
    bytes: &[u8],
    original_path: Option<&Path>,
) -> std::io::Result<()> {
    autosave_recovery_bytes(txt_path, bytes)?;
    let meta_path = pad_recovery_meta_path(txt_path);
    if let Some(meta_text) = original_path.and_then(encode_recovery_meta) {
        autosave_recovery_bytes(&meta_path, meta_text.as_bytes())?;
    } else if meta_path.exists() && rustwin_vram::paths::has_no_reparse_in_chain(&meta_path) {
        let _ = fs::remove_file(&meta_path);
    }
    Ok(())
}

fn remove_recovery_pair(txt_path: &Path) {
    if rustwin_vram::paths::has_no_reparse_in_chain(txt_path) {
        let _ = fs::remove_file(txt_path);
    }
    let meta_path = pad_recovery_meta_path(txt_path);
    if rustwin_vram::paths::has_no_reparse_in_chain(&meta_path) {
        let _ = fs::remove_file(&meta_path);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RecoveredDraft {
    txt_path: PathBuf,
    bytes: Vec<u8>,
    original_path: Option<PathBuf>,
}

fn discover_newest_recovery_in_dir(
    dir: &Path,
    is_pid_live: impl Fn(u32) -> bool,
) -> Option<RecoveredDraft> {
    if !rustwin_vram::paths::has_no_reparse_in_chain(dir) || !dir.is_dir() {
        return None;
    }
    let entries = fs::read_dir(dir).ok()?;
    let mut candidates: Vec<(u128, String, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let fname = entry.file_name();
        let Some(name_str) = fname.to_str() else { continue };
        let Some((pid, unix_ms)) = parse_recovery_filename(name_str) else {
            continue;
        };
        if is_pid_live(pid) {
            continue;
        }
        candidates.push((unix_ms, name_str.to_string(), entry.path()));
    }
    candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));

    for (_, _, txt_path) in candidates {
        if !rustwin_vram::paths::has_no_reparse_in_chain(&txt_path) {
            continue;
        }
        let Ok(md) = fs::symlink_metadata(&txt_path) else {
            continue;
        };
        if !md.is_file() {
            continue;
        }
        let Ok(bytes) = fs::read(&txt_path) else {
            continue;
        };
        let meta_path = pad_recovery_meta_path(&txt_path);
        let original_path = if rustwin_vram::paths::has_no_reparse_in_chain(&meta_path)
            && fs::symlink_metadata(&meta_path).is_ok_and(|m| m.is_file())
        {
            fs::read_to_string(&meta_path)
                .ok()
                .and_then(|raw| parse_recovery_meta(&raw))
        } else {
            None
        };
        return Some(RecoveredDraft {
            txt_path,
            bytes,
            original_path,
        });
    }
    None
}

fn live_pad_pids() -> std::collections::HashSet<u32> {
    rustwin_vram::telemetry::list_processes_with_parent()
        .into_iter()
        .filter_map(|(pid, _, exe)| exe.eq_ignore_ascii_case("rustwin-pad.exe").then_some(pid))
        .collect()
}

fn recovered_status_label(ru: bool) -> &'static str {
    if ru {
        "Восстановлен несохранённый черновик после выключения"
    } else {
        "Recovered unsaved draft from shutdown"
    }
}

fn try_recover_unsaved_draft() -> bool {
    let dir = pad_recovery_dir();
    if !dir.is_dir() || !rustwin_vram::paths::has_no_reparse_in_chain(&dir) {
        return false;
    }
    let has_any = fs::read_dir(&dir).ok().is_some_and(|rd| {
        rd.flatten().any(|e| {
            e.file_name()
                .to_str()
                .and_then(parse_recovery_filename)
                .is_some()
        })
    });
    if !has_any {
        return false;
    }
    let live = live_pad_pids();
    let Some(draft) = discover_newest_recovery_in_dir(&dir, |pid| live.contains(&pid)) else {
        return false;
    };
    let (decoded, enc, eol) = text::decode_file_bytes_with_eol(&draft.bytes);
    set_editor_text(&decoded);
    let applied = STATE.with(|c| {
        if let Some(s) = c.borrow_mut().as_mut() {
            s.file_path = draft.original_path.clone();
            s.encoding = enc;
            s.eol = eol;
            s.dirty = true;
            s.last_find_msg = recovered_status_label(s.ru).into();
            Some(s.recovery_path.clone())
        } else {
            None
        }
    });
    if let Some(new_recovery_path) = applied {
        update_title();
        refresh_metrics();
        // Persist recovered draft under this instance's new recovery_path BEFORE deleting the old pair,
        // so a crash or forced kill right after recovery never loses the only copy of the draft.
        if autosave_recovery_snapshot(
            &new_recovery_path,
            &draft.bytes,
            draft.original_path.as_deref(),
        )
        .is_ok()
            && new_recovery_path != draft.txt_path
        {
            remove_recovery_pair(&draft.txt_path);
        }
        true
    } else {
        false
    }
}

fn clear_shutdown_block_reason(hwnd: isize) {
    if hwnd == 0 {
        return;
    }
    // SAFETY: `ShutdownBlockReasonDestroy` cleanly no-ops when no block reason is active.
    unsafe {
        let _ = ShutdownBlockReasonDestroy(hwnd);
    }
}

/// Allows Windows shutdown/reboot ONLY when the buffer is clean OR when dirty unsaved notes
/// were durably backed up (`save_ok == true`). Returns `0` to block shutdown on backup failure
/// so unsaved user notes are never silently discarded.
fn query_end_session_result(dirty: bool, save_ok: bool) -> isize {
    if !dirty || save_ok { 1 } else { 0 }
}

fn update_title() {
    let Some((hwnd, title_str)) = STATE.with(|c| {
        c.borrow().as_ref().map(|s| {
            let name = s
                .file_path
                .as_ref()
                .and_then(|p| p.file_name())
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| untitled_label(s.ru).into());
            let star = if s.dirty { "*" } else { "" };
            (s.h.main, format!("{name}{star} — RustWin Pad"))
        })
    }) else {
        return;
    };
    let title = wide(&title_str);
    unsafe {
        let _ = SetWindowTextW(hwnd, title.as_ptr());
    }
    clear_shutdown_block_reason(hwnd);
}

fn refresh_metrics() {
    let Some(h) = get_handles() else { return };
    let (line, col, total, char_count) = if h.is_richedit {
        // O(1) Win32 RichEdit queries — ZERO bytes copied on every keystroke/arrow even on 50 MB logs!
        let (_, end) = get_editor_sel(h);
        unsafe {
            let line0 = SendMessageW(h.edit, EM_EXLINEFROMCHAR, 0, end as isize).max(0) as usize;
            let line_start = SendMessageW(h.edit, EM_LINEINDEX, line0, 0).max(0) as usize;
            let total = (SendMessageW(h.edit, EM_GETLINECOUNT, 0, 0).max(1)) as usize;
            let chars = (SendMessageW(h.edit, WM_GETTEXTLENGTH, 0, 0).max(0)) as usize;
            (line0 + 1, end.saturating_sub(line_start) + 1, total, chars)
        }
    } else {
        let u16s = read_editor_index_utf16(h);
        let (_, end) = get_editor_sel(h);
        let (l, c, t) = text::cursor_line_col_utf16(&u16s, end);
        (l, c, t, u16s.len())
    };
    STATE.with(|c| {
        if let Some(s) = c.borrow_mut().as_mut() {
            s.line = line;
            s.col = col;
            s.total_lines = total;
            s.char_count = char_count;
        }
    });
    unsafe {
        let _ = InvalidateRect(h.main, std::ptr::null(), 0);
    }
}

fn layout_children() {
    let Some((h, dpi, bar_mode)) = STATE.with(|c| c.borrow().as_ref().map(|s| (s.h, s.dpi, s.bar_mode))) else {
        return;
    };
    let mut rc = Rect::default();
    unsafe {
        GetClientRect(h.main, &mut rc);
    }
    let w = (rc.right - rc.left).max(100);
    let h_px = (rc.bottom - rc.top).max(100);
    let bar_h = dip(dpi, BAR_H);
    let status_h = dip(dpi, STATUS_H);
    let top_y = if bar_mode == BarMode::Hidden { 0 } else { bar_h };
    let edit_h = (h_px - top_y - status_h).max(32);
    unsafe {
        if bar_mode != BarMode::Hidden {
            let x_in = dip(dpi, 128);
            let max_w = (w - x_in - dip(dpi, 16)).max(dip(dpi, 40));
            let input_w = (w - dip(dpi, 420)).max(dip(dpi, 160)).min(max_w);
            MoveWindow(h.bar, x_in, dip(dpi, 6), input_w, dip(dpi, 22), 1);
            ShowWindow(h.bar, SW_SHOW);
        } else {
            ShowWindow(h.bar, SW_HIDE);
        }
        MoveWindow(h.edit, 0, top_y, w, edit_h, 1);
        InvalidateRect(h.main, std::ptr::null(), 1);
    }
}

fn set_editor_text(content: &str) {
    let Some(h) = get_handles() else { return };
    // Replace embedded NULs with U+FFFD so WM_SETTEXT does not truncate binary/corrupt logs silently.
    let safe_str: std::borrow::Cow<'_, str> = if content.contains('\0') {
        std::borrow::Cow::Owned(content.replace('\0', "\u{FFFD}"))
    } else {
        std::borrow::Cow::Borrowed(content)
    };
    let w = wide(&safe_str);
    SUPPRESS_CHANGE.with(|f| f.set(true));
    unsafe {
        SendMessageW(h.edit, WM_SETTEXT, 0, w.as_ptr() as isize);
    }
    apply_editor_style();
    set_editor_sel(h, 0, 0);
    SUPPRESS_CHANGE.with(|f| f.set(false));
    STATE.with(|c| {
        if let Some(s) = c.borrow_mut().as_mut() {
            s.dirty = false;
        }
    });
    update_title();
    refresh_metrics();
}

fn load_file_into_editor(path: &Path) {
    let Some(h) = get_handles() else { return };
    match fs::read(path) {
        Ok(bytes) => {
            let (decoded, enc, eol) = text::decode_file_bytes_with_eol(&bytes);
            STATE.with(|c| {
                if let Some(s) = c.borrow_mut().as_mut() {
                    s.file_path = Some(path.to_path_buf());
                    s.encoding = enc;
                    s.eol = eol;
                    s.last_find_msg.clear();
                }
            });
            set_editor_text(&decoded);
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            STATE.with(|c| {
                if let Some(s) = c.borrow_mut().as_mut() {
                    s.file_path = Some(path.to_path_buf());
                    s.encoding = "UTF-8 (new)";
                    s.eol = text::LineEnding::Crlf;
                    s.last_find_msg.clear();
                }
            });
            set_editor_text("");
        }
        Err(e) => {
            let ru = STATE.with(|c| c.borrow().as_ref().is_some_and(|s| s.ru));
            let msg = wide(&if ru {
                format!("Не удалось открыть {}:\n{e}", path.display())
            } else {
                format!("Cannot open {}:\n{e}", path.display())
            });
            let cap = wide("RustWin Pad");
            unsafe {
                MessageBoxW(h.main, msg.as_ptr(), cap.as_ptr(), MB_ICONERROR);
            }
        }
    }
}

fn write_atomic_bytes(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension(format!(
        "{}.{}.rustwin-tmp",
        path.extension().and_then(|e| e.to_str()).unwrap_or("txt"),
        std::process::id()
    ));
    if fs::write(&tmp, bytes).is_ok() {
        if fs::rename(&tmp, path).is_ok() {
            return Ok(());
        }
        let _ = fs::remove_file(&tmp);
    }
    fs::write(path, bytes)
}

fn save_to_path(path: &Path) -> bool {
    let Some((h, encoding, eol, ru)) = STATE.with(|c| {
        c.borrow().as_ref().map(|s| (s.h, s.encoding, s.eol, s.ru))
    }) else {
        return false;
    };
    let u16s = read_window_utf16(h.edit);
    let raw = String::from_utf16_lossy(&u16s);
    let target_enc = if encoding == "UTF-8 (new)" || encoding == "UTF-8 (lossy)" {
        "UTF-8"
    } else {
        encoding
    };
    let encoded = text::encode_file_bytes(&raw, target_enc, eol);
    match write_atomic_bytes(path, &encoded) {
        Ok(()) => {
            let rec_to_clean = STATE.with(|c| {
                c.borrow_mut().as_mut().map(|s| {
                    s.file_path = Some(path.to_path_buf());
                    s.encoding = target_enc;
                    s.dirty = false;
                    s.last_find_msg = if ru { "СОХРАНЕНО" } else { "SAVED" }.into();
                    s.recovery_path.clone()
                })
            });
            if let Some(rec) = rec_to_clean {
                remove_recovery_pair(&rec);
            }
            update_title();
            refresh_metrics();
            true
        }
        Err(e) => {
            let msg = wide(&if ru {
                format!("Не удалось сохранить {}:\n{e}", path.display())
            } else {
                format!("Failed to save {}:\n{e}", path.display())
            });
            let cap = wide("RustWin Pad");
            unsafe {
                MessageBoxW(h.main, msg.as_ptr(), cap.as_ptr(), MB_ICONERROR);
            }
            false
        }
    }
}

fn prompt_open_path(hwnd: isize, ru: bool) -> Option<PathBuf> {
    let mut file_buf = vec![0u16; 4096];
    let filter_str = if ru {
        "Текст и код (*.txt;*.log;*.md;*.json;*.toml;*.rs;*.ini)\0*.txt;*.log;*.md;*.json;*.toml;*.rs;*.ini;*.cfg;*.ps1\0Все файлы (*.*)\0*.*\0\0"
    } else {
        "Text & Code (*.txt;*.log;*.md;*.json;*.toml;*.rs;*.ini)\0*.txt;*.log;*.md;*.json;*.toml;*.rs;*.ini;*.cfg;*.ps1\0All Files (*.*)\0*.*\0\0"
    };
    let filter: Vec<u16> = filter_str.encode_utf16().collect();
    let title = wide(if ru {
        "Открыть файл — RustWin Pad"
    } else {
        "Open File — RustWin Pad"
    });
    let mut ofn: OpenFileNameW = unsafe { zeroed() };
    ofn.l_struct_size = size_of::<OpenFileNameW>() as u32;
    ofn.hwnd_owner = hwnd;
    ofn.lpstr_filter = filter.as_ptr();
    ofn.lpstr_file = file_buf.as_mut_ptr();
    ofn.n_max_file = file_buf.len() as u32;
    ofn.lpstr_title = title.as_ptr();
    ofn.flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
    let ok = unsafe { GetOpenFileNameW(&mut ofn) };
    if ok == 0 {
        return None;
    }
    let end = file_buf.iter().position(|&c| c == 0).unwrap_or(file_buf.len());
    Some(PathBuf::from(std::ffi::OsString::from_wide(&file_buf[..end])))
}

fn prompt_save_path(hwnd: isize, current: Option<&Path>, ru: bool) -> Option<PathBuf> {
    let mut file_buf = vec![0u16; 4096];
    if let Some(p) = current {
        let cur_w: Vec<u16> = p.as_os_str().encode_wide().collect();
        let n = cur_w.len().min(file_buf.len() - 1);
        file_buf[..n].copy_from_slice(&cur_w[..n]);
    }
    let filter_str = if ru {
        "Текстовые файлы (*.txt)\0*.txt\0Все файлы (*.*)\0*.*\0\0"
    } else {
        "Text Files (*.txt)\0*.txt\0All Files (*.*)\0*.*\0\0"
    };
    let filter: Vec<u16> = filter_str.encode_utf16().collect();
    let def_ext = wide("txt");
    let title = wide(if ru {
        "Сохранить файл — RustWin Pad"
    } else {
        "Save File — RustWin Pad"
    });
    let mut ofn: OpenFileNameW = unsafe { zeroed() };
    ofn.l_struct_size = size_of::<OpenFileNameW>() as u32;
    ofn.hwnd_owner = hwnd;
    ofn.lpstr_filter = filter.as_ptr();
    ofn.lpstr_file = file_buf.as_mut_ptr();
    ofn.n_max_file = file_buf.len() as u32;
    ofn.lpstr_title = title.as_ptr();
    ofn.lpstr_def_ext = def_ext.as_ptr();
    ofn.flags = OFN_OVERWRITEPROMPT | OFN_NOCHANGEDIR;
    let ok = unsafe { GetSaveFileNameW(&mut ofn) };
    if ok == 0 {
        return None;
    }
    let end = file_buf.iter().position(|&c| c == 0).unwrap_or(file_buf.len());
    Some(PathBuf::from(std::ffi::OsString::from_wide(&file_buf[..end])))
}

fn do_save(force_as: bool) -> bool {
    let Some((hwnd, cur_path, ru)) =
        STATE.with(|c| c.borrow().as_ref().map(|s| (s.h.main, s.file_path.clone(), s.ru)))
    else {
        return false;
    };
    if !force_as
        && let Some(p) = cur_path
    {
        return save_to_path(&p);
    }
    if let Some(p) = prompt_save_path(hwnd, cur_path.as_deref(), ru) {
        save_to_path(&p)
    } else {
        false
    }
}

fn confirm_discard_if_dirty() -> bool {
    let Some((hwnd, dirty, ru)) =
        STATE.with(|c| c.borrow().as_ref().map(|s| (s.h.main, s.dirty, s.ru)))
    else {
        return true;
    };
    if !dirty {
        return true;
    }
    let msg = wide(if ru {
        "Сохранить изменения перед продолжением?"
    } else {
        "Save changes before continuing?"
    });
    let cap = wide("RustWin Pad");
    let ans = unsafe { MessageBoxW(hwnd, msg.as_ptr(), cap.as_ptr(), MB_YESNOCANCEL | MB_ICONWARNING) };
    match ans {
        IDYES => do_save(false),
        IDCANCEL => false,
        _ => true,
    }
}

fn open_bar(mode: BarMode) {
    let Some(h) = get_handles() else { return };
    STATE.with(|c| {
        if let Some(s) = c.borrow_mut().as_mut() {
            s.bar_mode = mode;
        }
    });
    let mut replace_sel: Option<(usize, usize)> = None;
    if mode == BarMode::Goto {
        let empty = wide("");
        unsafe {
            let _ = SetWindowTextW(h.bar, empty.as_ptr());
        }
    } else if matches!(mode, BarMode::Find | BarMode::Replace) {
        // Extract short single-line editor selection if present
        let mut selected_piece: Option<String> = None;
        let (sel_s, sel_e) = get_editor_sel(h);
        if sel_e > sel_s && sel_e - sel_s <= 120 {
            let hay = read_editor_index_utf16(h);
            if sel_e <= hay.len() {
                let piece = String::from_utf16_lossy(&hay[sel_s..sel_e]);
                if !piece.contains('\r') && !piece.contains('\n') && !piece.trim().is_empty() {
                    selected_piece = Some(piece);
                }
            }
        }
        if mode == BarMode::Replace {
            let existing = String::from_utf16_lossy(&read_window_utf16(h.bar));
            let (pre, s0, s1) = compute_replace_bar_state(selected_piece.as_deref(), &existing);
            let w = wide(&pre);
            unsafe {
                let _ = SetWindowTextW(h.bar, w.as_ptr());
            }
            replace_sel = Some((s0, s1));
        } else if let Some(piece) = selected_piece {
            let w = wide(&piece);
            unsafe {
                let _ = SetWindowTextW(h.bar, w.as_ptr());
            }
        }
    }
    layout_children();
    unsafe {
        SetFocus(h.bar);
        if let Some((s0, s1)) = replace_sel {
            SendMessageW(h.bar, EM_SETSEL, s0, s1 as isize);
        } else {
            SendMessageW(h.bar, EM_SETSEL, 0, -1);
        }
    }
}

fn close_bar() {
    let Some((h, was_open)) =
        STATE.with(|c| c.borrow().as_ref().map(|s| (s.h, s.bar_mode != BarMode::Hidden)))
    else {
        return;
    };
    if was_open {
        STATE.with(|c| {
            if let Some(s) = c.borrow_mut().as_mut() {
                s.bar_mode = BarMode::Hidden;
                s.last_find_msg.clear();
            }
        });
        layout_children();
        unsafe {
            SetFocus(h.edit);
        }
    }
}

fn run_find(backwards: bool) {
    let Some((h, ru)) = STATE.with(|c| c.borrow().as_ref().map(|s| (s.h, s.ru))) else {
        return;
    };
    let q_u16 = read_window_utf16(h.bar);
    let query = String::from_utf16_lossy(&q_u16);
    if query.is_empty() {
        return;
    }
    let hay = read_editor_index_utf16(h);
    let (sel_start, sel_end) = get_editor_sel(h);
    let from = if backwards { sel_start } else { sel_end };
    let msg = if let Some((m_start, m_end)) = text::find_utf16(&hay, &query, from, backwards) {
        set_editor_sel(h, m_start, m_end);
        if ru {
            format!("НАЙДЕНО @ {m_start}")
        } else {
            format!("MATCH @ {m_start}")
        }
    } else if ru {
        "НЕ НАЙДЕНО".into()
    } else {
        "NO MATCH".into()
    };
    STATE.with(|c| {
        if let Some(s) = c.borrow_mut().as_mut() {
            s.last_find_msg = msg;
        }
    });
    refresh_metrics();
}

fn run_replace(replace_all: bool) {
    let Some((h, ru)) = STATE.with(|c| c.borrow().as_ref().map(|s| (s.h, s.ru))) else {
        return;
    };
    let q_u16 = read_window_utf16(h.bar);
    let raw = String::from_utf16_lossy(&q_u16);
    let Some((needle, repl)) = text::parse_replace_spec(&raw) else {
        STATE.with(|c| {
            if let Some(s) = c.borrow_mut().as_mut() {
                s.last_find_msg = if ru {
                    "ФОРМАТ: найти => заменить"
                } else {
                    "USE: find => replace"
                }
                .into();
            }
        });
        unsafe {
            InvalidateRect(h.main, std::ptr::null(), 0);
        }
        return;
    };
    if replace_all {
        let cur_u16 = read_window_utf16(h.edit);
        let cur_str = String::from_utf16_lossy(&cur_u16);
        let (replaced, count) = text::replace_all_ci(&cur_str, needle, repl);
        if count > 0 {
            let w = wide(&replaced);
            SUPPRESS_CHANGE.with(|f| f.set(true));
            unsafe {
                SendMessageW(h.edit, WM_SETTEXT, 0, w.as_ptr() as isize);
            }
            apply_editor_style();
            SUPPRESS_CHANGE.with(|f| f.set(false));
            STATE.with(|c| {
                if let Some(s) = c.borrow_mut().as_mut() {
                    s.dirty = true;
                    s.last_find_msg = if ru {
                        format!("ЗАМЕНЕНО: {count}")
                    } else {
                        format!("REPLACED {count}")
                    };
                }
            });
            update_title();
        } else {
            STATE.with(|c| {
                if let Some(s) = c.borrow_mut().as_mut() {
                    s.last_find_msg = if ru { "НЕ НАЙДЕНО" } else { "NO MATCH" }.into();
                }
            });
        }
        refresh_metrics();
        return;
    }

    let hay = read_editor_index_utf16(h);
    let (sel_start, _) = get_editor_sel(h);
    let msg = if let Some((m_start, m_end)) = text::find_utf16(&hay, needle, sel_start, false) {
        set_editor_sel(h, m_start, m_end);
        let repl_w = wide(repl);
        unsafe {
            SendMessageW(h.edit, EM_REPLACESEL, 1, repl_w.as_ptr() as isize);
        }
        STATE.with(|c| {
            if let Some(s) = c.borrow_mut().as_mut() {
                s.dirty = true;
            }
        });
        update_title();
        if ru {
            format!("ЗАМЕНЕНО @ {m_start}")
        } else {
            format!("REPLACED @ {m_start}")
        }
    } else if ru {
        "НЕ НАЙДЕНО".into()
    } else {
        "NO MATCH".into()
    };
    STATE.with(|c| {
        if let Some(s) = c.borrow_mut().as_mut() {
            s.last_find_msg = msg;
        }
    });
    refresh_metrics();
}

fn run_goto() {
    let Some((h, ru)) = STATE.with(|c| c.borrow().as_ref().map(|s| (s.h, s.ru))) else {
        return;
    };
    let q_u16 = read_window_utf16(h.bar);
    let raw = String::from_utf16_lossy(&q_u16);
    if let Ok(line_num) = raw.trim().parse::<usize>() {
        let hay = read_editor_index_utf16(h);
        let pos = text::line_start_utf16(&hay, line_num);
        set_editor_sel(h, pos, pos);
        close_bar();
        refresh_metrics();
    } else {
        STATE.with(|c| {
            if let Some(s) = c.borrow_mut().as_mut() {
                s.last_find_msg = if ru {
                    "НЕВЕРНАЯ СТРОКА"
                } else {
                    "INVALID LINE"
                }
                .into();
            }
        });
        unsafe {
            InvalidateRect(h.main, std::ptr::null(), 0);
        }
    }
}

fn measure_text_w(hdc: isize, text: &str) -> i32 {
    let w = wide(text);
    let len = w.len().saturating_sub(1) as i32;
    let mut sz = Size::default();
    unsafe {
        let _ = GetTextExtentPoint32W(hdc, w.as_ptr(), len, &mut sz);
    }
    sz.cx
}

fn paint_chrome(hwnd: isize) {
    let mut ps: PaintStruct = unsafe { zeroed() };
    let hdc = unsafe { BeginPaint(hwnd, &mut ps) };
    let mut rc = Rect::default();
    unsafe {
        GetClientRect(hwnd, &mut rc);
    }

    // Snapshot display strings & GDI handles in one short immutable borrow; release before EndPaint.
    let snap = STATE.with(|c| {
        c.borrow().as_ref().map(|st| {
            let ru = st.ru;
            let path_disp = st
                .file_path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| untitled_label(ru).into());
            let mod_tag = if st.dirty {
                if ru { " [ИЗМЕНЕНО]" } else { " [MODIFIED]" }
            } else {
                ""
            };
            let left_str = format!(
                "{}{}{}",
                path_disp,
                mod_tag,
                if st.last_find_msg.is_empty() {
                    String::new()
                } else {
                    format!("  ·  {}", st.last_find_msg)
                }
            );
            let pos_str = if ru {
                format!(
                    "Стр {}, Кол {} ({} стр·{} симв)",
                    st.line, st.col, st.total_lines, st.char_count
                )
            } else {
                format!(
                    "Ln {}, Col {} ({}L·{}ch)",
                    st.line, st.col, st.total_lines, st.char_count
                )
            };
            let enc_str = display_encoding(st.encoding, ru).to_string();
            let eol_str = st.eol.label().to_string();
            let wrap_str = if ru {
                if st.word_wrap { "Перенос: ВКЛ" } else { "Перенос: ВЫКЛ" }
            } else if st.word_wrap {
                "Wrap: ON"
            } else {
                "Wrap: OFF"
            }
            .to_string();
            let pt_str = format!("{}pt", st.font_pt);
            let hint_str = match st.bar_mode {
                BarMode::Find => {
                    if st.last_find_msg.is_empty() {
                        if ru {
                            "ENTER: Далее · SHIFT+ENTER: Назад · ESC".to_string()
                        } else {
                            "ENTER: Next · SHIFT+ENTER: Prev · ESC".to_string()
                        }
                    } else {
                        format!("{} · ESC", st.last_find_msg)
                    }
                }
                BarMode::Replace => {
                    if st.last_find_msg.is_empty() {
                        if ru {
                            "найти => заменить · ENTER: Далее · SHIFT+ENTER: Все · ESC".to_string()
                        } else {
                            "find => repl · ENTER: Next · SHIFT+ENTER: All · ESC".to_string()
                        }
                    } else {
                        format!("{} · ESC", st.last_find_msg)
                    }
                }
                BarMode::Goto => {
                    if ru {
                        "ENTER: Перейти · ESC".to_string()
                    } else {
                        "ENTER: Jump · ESC".to_string()
                    }
                }
                BarMode::Hidden => String::new(),
            };
            (
                st.dpi,
                st.pal,
                ru,
                st.bar_mode,
                st.status_hover,
                st.brush_bar,
                st.brush_border,
                st.brush_amber,
                st.font_ui,
                left_str,
                pos_str,
                enc_str,
                eol_str,
                wrap_str,
                pt_str,
                hint_str,
            )
        })
    });

    let mut next_hits: Option<Vec<(StatusHit, Rect)>> = None;
    if let Some((
        dpi,
        pal,
        ru,
        bar_mode,
        status_hover,
        brush_bar,
        brush_border,
        brush_amber,
        font_ui,
        left_str,
        pos_str,
        enc_str,
        eol_str,
        wrap_str,
        pt_str,
        hint_str,
    )) = snap
    {
        let bar_h = dip(dpi, BAR_H);
        let status_h = dip(dpi, STATUS_H);
        unsafe {
            SetBkMode(hdc, TRANSPARENT_BK);
            let prev_font = SelectObject(hdc, font_ui);

            if bar_mode != BarMode::Hidden {
                let x_in = dip(dpi, 128);
                let bar_rc = Rect { left: 0, top: 0, right: rc.right, bottom: bar_h };
                let line_rc = Rect { left: 0, top: bar_h - 1, right: rc.right, bottom: bar_h };
                let accent_rc = Rect { left: 0, top: 0, right: dip(dpi, 3), bottom: bar_h };
                let max_w = (rc.right - x_in - dip(dpi, 16)).max(dip(dpi, 40));
                let input_w = (rc.right - dip(dpi, 420)).max(dip(dpi, 160)).min(max_w);
                let input_frame = Rect {
                    left: x_in - 1,
                    top: dip(dpi, 5),
                    right: x_in + input_w + 1,
                    bottom: dip(dpi, 29),
                };
                FillRect(hdc, &bar_rc, brush_bar);
                FillRect(hdc, &line_rc, brush_border);
                FillRect(hdc, &accent_rc, brush_amber);
                FrameRect(hdc, &input_frame, brush_amber);
                SetTextColor(hdc, pal.gold);
                let label = wide(match (bar_mode, ru) {
                    (BarMode::Find, true) => "НАЙТИ //",
                    (BarMode::Find, false) => "FIND //",
                    (BarMode::Replace, true) => "ЗАМЕНИТЬ //",
                    (BarMode::Replace, false) => "REPLACE //",
                    (BarMode::Goto, true) => "К СТРОКЕ //",
                    (BarMode::Goto, false) => "GOTO LN //",
                    (BarMode::Hidden, _) => "",
                });
                let mut lbl_rc = Rect { left: dip(dpi, 12), top: 0, right: x_in - dip(dpi, 6), bottom: bar_h };
                DrawTextW(hdc, label.as_ptr(), -1, &mut lbl_rc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);

                if rc.right > dip(dpi, 420) {
                    SetTextColor(hdc, pal.muted);
                    let hint = wide(&hint_str);
                    let mut hint_rc = Rect {
                        left: x_in + input_w + dip(dpi, 8),
                        top: 0,
                        right: rc.right - dip(dpi, 12),
                        bottom: bar_h,
                    };
                    DrawTextW(
                        hdc,
                        hint.as_ptr(),
                        -1,
                        &mut hint_rc,
                        DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX,
                    );
                }
            }

            let st_top = (rc.bottom - status_h).max(0);
            let st_rc = Rect { left: 0, top: st_top, right: rc.right, bottom: rc.bottom };
            let st_line = Rect { left: 0, top: st_top, right: rc.right, bottom: st_top + 1 };
            let st_tick = Rect { left: 0, top: st_top, right: dip(dpi, 3), bottom: rc.bottom };
            FillRect(hdc, &st_rc, brush_bar);
            FillRect(hdc, &st_line, brush_border);
            FillRect(hdc, &st_tick, brush_amber);

            // Measure exact segment pixel widths so ONLY the EOL pill & interactive hint pills are clickable
            let sep_txt = " · ";
            let sep_w = measure_text_w(hdc, sep_txt);
            let pos_w = measure_text_w(hdc, &pos_str);
            let enc_w = measure_text_w(hdc, &enc_str);
            let eol_w = measure_text_w(hdc, &eol_str);
            let wrap_w = measure_text_w(hdc, &wrap_str);
            let pt_w = measure_text_w(hdc, &pt_str);
            let hint_specs = [
                (StatusHit::HintSave, "Ctrl+S", measure_text_w(hdc, "Ctrl+S")),
                (StatusHit::HintFind, "Ctrl+F", measure_text_w(hdc, "Ctrl+F")),
                (StatusHit::HintReplace, "Ctrl+H", measure_text_w(hdc, "Ctrl+H")),
                (StatusHit::HintWrap, "Alt+Z", measure_text_w(hdc, "Alt+Z")),
            ];

            let lay = compute_status_layout(
                rc.right,
                st_top,
                rc.bottom,
                dpi,
                pos_w,
                enc_w,
                eol_w,
                wrap_w,
                pt_w,
                sep_w,
                hint_specs,
            );

            // Left filename + modified + find message
            let left_text = wide(&left_str);
            SetTextColor(hdc, pal.gold);
            let mut l_rc = lay.left_rc;
            DrawTextW(
                hdc,
                left_text.as_ptr(),
                -1,
                &mut l_rc,
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX,
            );

            // Interactive shortcut hint pills (`Ctrl+S · Ctrl+F · Ctrl+H · Alt+Z`)
            let rad = dip(dpi, 5);
            let br_pill_idle = CreateSolidBrush(pal.bg_void);
            let br_pill_hov = CreateSolidBrush(pal.border);
            let pen_pill_idle = CreatePen(PS_SOLID, 1, pal.border);
            let pen_pill_hov = CreatePen(PS_SOLID, 1, pal.amber);
            let old_p = SelectObject(hdc, pen_pill_idle);
            let old_b = SelectObject(hdc, br_pill_idle);
            for (hit, label, hrc) in &lay.hint_pills {
                let hovered = status_hover == Some(*hit);
                let _ = SelectObject(hdc, if hovered { pen_pill_hov } else { pen_pill_idle });
                let _ = SelectObject(hdc, if hovered { br_pill_hov } else { br_pill_idle });
                let _ = RoundRect(hdc, hrc.left, hrc.top, hrc.right, hrc.bottom, rad, rad);
                SetTextColor(hdc, if hovered { pal.gold } else { pal.muted });
                let w_lbl = wide(label);
                let mut trc = *hrc;
                DrawTextW(
                    hdc,
                    w_lbl.as_ptr(),
                    -1,
                    &mut trc,
                    DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
                );
            }

            // Right metrics: non-interactive text segments + exact clickable EOL pill
            SetTextColor(hdc, pal.muted);
            let sep_w_u16 = wide(sep_txt);
            for &sx in &lay.sep_xs {
                let mut src = Rect {
                    left: sx,
                    top: st_top + 1,
                    right: sx + sep_w,
                    bottom: rc.bottom,
                };
                DrawTextW(
                    hdc,
                    sep_w_u16.as_ptr(),
                    -1,
                    &mut src,
                    DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
                );
            }

            SetTextColor(hdc, pal.cyan);
            if let Some(mut prc) = lay.pos_rc {
                let w_pos = wide(&pos_str);
                DrawTextW(hdc, w_pos.as_ptr(), -1, &mut prc, DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
            }
            if let Some(mut erc) = lay.enc_rc {
                let w_enc = wide(&enc_str);
                DrawTextW(hdc, w_enc.as_ptr(), -1, &mut erc, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
            }
            if let Some(eol_rc) = lay.eol_rc {
                let hovered = status_hover == Some(StatusHit::Eol);
                let _ = SelectObject(hdc, if hovered { pen_pill_hov } else { pen_pill_idle });
                let _ = SelectObject(hdc, if hovered { br_pill_hov } else { br_pill_idle });
                let _ = RoundRect(hdc, eol_rc.left, eol_rc.top, eol_rc.right, eol_rc.bottom, rad, rad);
                SetTextColor(hdc, if hovered { pal.gold } else { pal.amber });
                let w_eol = wide(&eol_str);
                let mut trc = eol_rc;
                DrawTextW(hdc, w_eol.as_ptr(), -1, &mut trc, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
            }
            SetTextColor(hdc, pal.cyan);
            if let Some(mut wrc) = lay.wrap_rc {
                let w_wrap = wide(&wrap_str);
                DrawTextW(hdc, w_wrap.as_ptr(), -1, &mut wrc, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
            }
            let mut pt_rc = lay.pt_rc;
            let w_pt = wide(&pt_str);
            DrawTextW(hdc, w_pt.as_ptr(), -1, &mut pt_rc, DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);

            let _ = SelectObject(hdc, old_b);
            let _ = SelectObject(hdc, old_p);
            let _ = DeleteObject(br_pill_idle);
            let _ = DeleteObject(br_pill_hov);
            let _ = DeleteObject(pen_pill_idle);
            let _ = DeleteObject(pen_pill_hov);

            if prev_font != 0 {
                let _ = SelectObject(hdc, prev_font);
            }
            next_hits = Some(lay.hits);
        }
    }

    if let Some(hits) = next_hits {
        STATE.with(|c| {
            if let Some(st) = c.borrow_mut().as_mut() {
                st.status_hits = hits;
            }
        });
    }

    unsafe {
        EndPaint(hwnd, &ps);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SaveChord {
    Save,
    SaveAs,
}

const VK_RMENU: i32 = 0xA5;

/// Maps `Ctrl+S` -> Save, and `Ctrl+Shift+S` or Left `Ctrl+Alt+S` -> Save As
/// (while NEVER intercepting `AltGr+S` / `VK_RMENU`, preserving `ś`, `ș`, `ß` on European layouts).
fn classify_save_shortcut(
    wparam: usize,
    ctrl: bool,
    shift: bool,
    alt: bool,
    rmenu: bool,
) -> Option<SaveChord> {
    if wparam != ('S' as usize) || !ctrl || rmenu {
        return None;
    }
    if alt != shift {
        Some(SaveChord::SaveAs)
    } else if !shift && !alt {
        Some(SaveChord::Save)
    } else {
        None
    }
}

fn handle_shortcut(msg: &Msg) -> bool {
    if msg.message == WM_MOUSEWHEEL && key_down(VK_CONTROL) {
        let delta = ((msg.wparam >> 16) & 0xFFFF) as u16 as i16;
        if delta != 0 {
            STATE.with(|c| {
                if let Some(s) = c.borrow_mut().as_mut() {
                    let step = if delta > 0 { 1 } else { -1 };
                    s.font_pt = (s.font_pt + step).clamp(7, 28);
                }
            });
            apply_editor_style();
            refresh_metrics();
            return true;
        }
    }
    if msg.message != WM_KEYDOWN && msg.message != WM_SYSKEYDOWN {
        return false;
    }
    let ctrl = key_down(VK_CONTROL);
    let shift = key_down(VK_SHIFT);
    let alt = key_down(VK_MENU);
    let rmenu = key_down(VK_RMENU);

    let Some((h, bar_mode)) = STATE.with(|c| c.borrow().as_ref().map(|s| (s.h, s.bar_mode))) else {
        return false;
    };

    if !alt && msg.hwnd == h.bar {
        if msg.wparam == VK_ESCAPE {
            close_bar();
            return true;
        }
        if msg.wparam == VK_RETURN {
            match bar_mode {
                BarMode::Find => run_find(shift),
                BarMode::Replace => run_replace(shift),
                BarMode::Goto => run_goto(),
                BarMode::Hidden => {}
            }
            return true;
        }
    }

    if !alt && msg.wparam == VK_ESCAPE && bar_mode != BarMode::Hidden {
        close_bar();
        return true;
    }
    if !alt && msg.wparam == VK_F3 {
        if bar_mode == BarMode::Hidden {
            open_bar(BarMode::Find);
        } else {
            run_find(shift);
        }
        return true;
    }
    if msg.wparam == VK_F5 && !ctrl && !alt {
        let path_opt = STATE.with(|c| c.borrow().as_ref().and_then(|s| s.file_path.clone()));
        if let Some(p) = path_opt
            && confirm_discard_if_dirty()
        {
            load_file_into_editor(&p);
        }
        return true;
    }
    if alt && !ctrl && msg.wparam == ('Z' as usize) {
        STATE.with(|c| {
            if let Some(s) = c.borrow_mut().as_mut() {
                s.word_wrap = !s.word_wrap;
            }
        });
        apply_editor_style();
        refresh_metrics();
        return true;
    }
    if let Some(chord) = classify_save_shortcut(msg.wparam, ctrl, shift, alt, rmenu) {
        let _ = do_save(chord == SaveChord::SaveAs);
        return true;
    }
    if ctrl && !alt {
        match msg.wparam {
            w if w == ('O' as usize) => {
                let ru = STATE.with(|c| c.borrow().as_ref().is_some_and(|s| s.ru));
                if confirm_discard_if_dirty()
                    && let Some(p) = prompt_open_path(h.main, ru)
                {
                    load_file_into_editor(&p);
                }
                return true;
            }
            w if w == ('N' as usize) => {
                if confirm_discard_if_dirty() {
                    STATE.with(|c| {
                        if let Some(s) = c.borrow_mut().as_mut() {
                            s.file_path = None;
                            s.encoding = "UTF-8";
                            s.eol = text::LineEnding::Crlf;
                            s.last_find_msg.clear();
                        }
                    });
                    set_editor_text("");
                }
                return true;
            }
            w if w == ('F' as usize) => {
                open_bar(BarMode::Find);
                return true;
            }
            w if w == ('H' as usize) => {
                open_bar(BarMode::Replace);
                return true;
            }
            w if w == ('G' as usize) => {
                open_bar(BarMode::Goto);
                return true;
            }
            VK_OEM_PLUS | VK_ADD => {
                STATE.with(|c| {
                    if let Some(s) = c.borrow_mut().as_mut() {
                        s.font_pt = (s.font_pt + 1).min(28);
                    }
                });
                apply_editor_style();
                refresh_metrics();
                return true;
            }
            VK_OEM_MINUS | VK_SUBTRACT => {
                STATE.with(|c| {
                    if let Some(s) = c.borrow_mut().as_mut() {
                        s.font_pt = (s.font_pt - 1).max(7);
                    }
                });
                apply_editor_style();
                refresh_metrics();
                return true;
            }
            w if w == ('W' as usize) => {
                unsafe {
                    SendMessageW(h.main, WM_CLOSE, 0, 0);
                }
                return true;
            }
            w if w == ('0' as usize) || w == VK_NUMPAD0 => {
                STATE.with(|c| {
                    if let Some(s) = c.borrow_mut().as_mut() {
                        s.font_pt = 11;
                    }
                });
                if h.is_richedit {
                    unsafe {
                        SendMessageW(h.edit, EM_SETZOOM, 0, 0);
                    }
                }
                apply_editor_style();
                refresh_metrics();
                return true;
            }
            _ => {}
        }
    }
    false
}

unsafe extern "system" fn wnd_proc(hwnd: isize, msg: u32, wparam: usize, lparam: isize) -> isize {
    match msg {
        WM_SIZE => {
            layout_children();
            0
        }
        WM_DPICHANGED => {
            let new_dpi = ((wparam & 0xFFFF) as u32).max(96);
            let new_font_ui = make_font(rustwin_vram::nt_basis::mono_font_fallback(), dip(new_dpi, 11), 600);
            let old_and_bar = STATE.with(|c| {
                c.borrow_mut().as_mut().map(|st| {
                    st.dpi = new_dpi;
                    let old = st.font_ui;
                    st.font_ui = new_font_ui;
                    (old, st.h.bar)
                })
            });
            if let Some((old_f, bar_h)) = old_and_bar {
                unsafe {
                    SendMessageW(bar_h, WM_SETFONT, new_font_ui as usize, 1);
                    if old_f != 0 {
                        let _ = DeleteObject(old_f);
                    }
                }
            }
            if lparam != 0 {
                let r = unsafe { *(lparam as *const Rect) };
                unsafe {
                    let _ = SetWindowPos(hwnd, 0, r.left, r.top, r.right - r.left, r.bottom - r.top, 0x0014);
                }
            }
            layout_children();
            0
        }
        WM_DISPLAYCHANGE => {
            layout_children();
            0
        }
        WM_SETTINGCHANGE | WM_DWMCOLORIZATIONCOLORCHANGED => {
            refresh_system_theme(hwnd);
            0
        }
        WM_SETFOCUS => {
            let target = STATE.with(|c| {
                c.borrow().as_ref().map(|st| {
                    if st.bar_mode != BarMode::Hidden {
                        st.h.bar
                    } else {
                        st.h.edit
                    }
                })
            });
            if let Some(t) = target {
                unsafe {
                    SetFocus(t);
                }
            }
            0
        }
        WM_ERASEBKGND => 1,
        WM_PAINT => {
            paint_chrome(hwnd);
            0
        }
        WM_CTLCOLOREDIT => {
            let info = STATE.with(|c| {
                c.borrow()
                    .as_ref()
                    .map(|st| (st.h.bar, st.brush_void, st.pal))
            });
            if let Some((bar_hwnd, brush_void, pal)) = info {
                let hdc = wparam as isize;
                unsafe {
                    SetBkColor(hdc, pal.bg_void);
                    SetTextColor(hdc, if lparam == bar_hwnd { pal.gold } else { pal.text });
                }
                return brush_void;
            }
            0
        }
        WM_COMMAND => {
            let id = wparam & 0xFFFF;
            let code = ((wparam >> 16) & 0xFFFF) as u16;
            if id == ID_EDITOR && code == EN_CHANGE && !SUPPRESS_CHANGE.with(Cell::get) {
                let became_dirty = STATE.with(|c| {
                    if let Some(st) = c.borrow_mut().as_mut() {
                        let first = !st.dirty;
                        st.dirty = true;
                        st.last_find_msg.clear();
                        first
                    } else {
                        false
                    }
                });
                if became_dirty {
                    update_title();
                }
                refresh_metrics();
            }
            0
        }
        WM_NOTIFY => {
            if lparam != 0 {
                let hdr = unsafe { &*(lparam as *const NmHdr) };
                if hdr.id_from == ID_EDITOR && hdr.code == EN_SELCHANGE && !SUPPRESS_CHANGE.with(Cell::get) {
                    refresh_metrics();
                }
            }
            0
        }
        WM_DROPFILES => {
            let hdrop = wparam;
            let mut path_buf = vec![0u16; 4096];
            let len = unsafe { DragQueryFileW(hdrop, 0, path_buf.as_mut_ptr(), path_buf.len() as u32) } as usize;
            unsafe {
                DragFinish(hdrop);
            }
            if len > 0 {
                let p = PathBuf::from(std::ffi::OsString::from_wide(&path_buf[..len]));
                if confirm_discard_if_dirty() {
                    load_file_into_editor(&p);
                }
            }
            0
        }
        WM_ACTIVATE => {
            if (wparam & 0xFFFF) != 0 {
                let fresh_ru = is_pad_russian();
                let changed = STATE.with(|c| {
                    if let Some(st) = c.borrow_mut().as_mut()
                        && st.ru != fresh_ru
                    {
                        st.ru = fresh_ru;
                        return true;
                    }
                    false
                });
                if changed {
                    update_title();
                    unsafe {
                        let _ = InvalidateRect(hwnd, std::ptr::null(), 0);
                    }
                }
            }
            0
        }
        WM_SETCURSOR => {
            if wparam as isize == hwnd && (lparam & 0xFFFF) == 1 {
                let is_interactive = STATE.with(|c| {
                    c.borrow().as_ref().is_some_and(|st| st.status_hover.is_some())
                });
                let cur = if is_interactive { IDC_HAND } else { IDC_ARROW };
                unsafe {
                    let _ = SetCursor(LoadCursorW(0, cur as *const u16));
                }
                return 1;
            }
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
        WM_MOUSEMOVE => {
            let x = (lparam & 0xFFFF) as i16 as i32;
            let y = ((lparam >> 16) & 0xFFFF) as i16 as i32;
            let (need_track, changed) = STATE.with(|c| {
                if let Some(st) = c.borrow_mut().as_mut() {
                    let track = !st.tracking_mouse;
                    if track {
                        st.tracking_mouse = true;
                    }
                    let hit = hit_status_bar(&st.status_hits, x, y);
                    let diff = hit != st.status_hover;
                    if diff {
                        st.status_hover = hit;
                    }
                    (track, diff)
                } else {
                    (false, false)
                }
            });
            if need_track {
                let mut tme = TrackMouseEvent {
                    cb_size: size_of::<TrackMouseEvent>() as u32,
                    dw_flags: TME_LEAVE,
                    hwnd_track: hwnd,
                    dw_hover_time: 0,
                };
                unsafe {
                    let _ = TrackMouseEvent(&mut tme);
                }
            }
            if changed {
                unsafe {
                    let _ = InvalidateRect(hwnd, std::ptr::null(), 0);
                }
            }
            0
        }
        WM_MOUSELEAVE => {
            let changed = STATE.with(|c| {
                if let Some(st) = c.borrow_mut().as_mut() {
                    st.tracking_mouse = false;
                    st.status_hover.take().is_some()
                } else {
                    false
                }
            });
            if changed {
                unsafe {
                    let _ = InvalidateRect(hwnd, std::ptr::null(), 0);
                }
            }
            0
        }
        WM_LBUTTONUP => {
            let x = (lparam & 0xFFFF) as i16 as i32;
            let y = ((lparam >> 16) & 0xFFFF) as i16 as i32;
            let hit = STATE.with(|c| {
                c.borrow()
                    .as_ref()
                    .and_then(|st| hit_status_bar(&st.status_hits, x, y))
            });
            match hit {
                Some(StatusHit::Eol) => {
                    let toggled = STATE.with(|c| {
                        if let Some(st) = c.borrow_mut().as_mut() {
                            st.eol = match st.eol {
                                text::LineEnding::Crlf => text::LineEnding::Lf,
                                text::LineEnding::Lf => text::LineEnding::Crlf,
                            };
                            st.dirty = true;
                            true
                        } else {
                            false
                        }
                    });
                    if toggled {
                        update_title();
                        refresh_metrics();
                    }
                }
                Some(StatusHit::HintSave) => {
                    let _ = do_save(false);
                }
                Some(StatusHit::HintFind) => {
                    open_bar(BarMode::Find);
                }
                Some(StatusHit::HintReplace) => {
                    open_bar(BarMode::Replace);
                }
                Some(StatusHit::HintWrap) => {
                    STATE.with(|c| {
                        if let Some(s) = c.borrow_mut().as_mut() {
                            s.word_wrap = !s.word_wrap;
                        }
                    });
                    apply_editor_style();
                    refresh_metrics();
                }
                None => {}
            }
            0
        }
        WM_RBUTTONUP => {
            let x = (lparam & 0xFFFF) as i16 as i32;
            let y = ((lparam >> 16) & 0xFFFF) as i16 as i32;
            let info = STATE.with(|c| {
                c.borrow()
                    .as_ref()
                    .map(|st| (st.ru, st.word_wrap, st.eol))
            });
            if let Some((ru, word_wrap, eol)) = info {
                let mut pt = Point { x, y };
                let cmd = unsafe {
                    let _ = ClientToScreen(hwnd, &mut pt);
                    let hmenu = CreatePopupMenu();
                    if hmenu == 0 {
                        0
                    } else {
                        let entries: [(usize, u32, &str); 9] = [
                            (1, MF_STRING, if ru { "Сохранить\tCtrl+S" } else { "Save\tCtrl+S" }),
                            (
                                2,
                                MF_STRING,
                                if ru {
                                    "Сохранить как…\tCtrl+Alt+S / Ctrl+Shift+S"
                                } else {
                                    "Save As…\tCtrl+Alt+S / Ctrl+Shift+S"
                                },
                            ),
                            (3, MF_STRING, if ru { "Открыть…\tCtrl+O" } else { "Open…\tCtrl+O" }),
                            (0, MF_SEPARATOR, ""),
                            (4, MF_STRING, if ru { "Найти\tCtrl+F" } else { "Find\tCtrl+F" }),
                            (5, MF_STRING, if ru { "Заменить\tCtrl+H" } else { "Replace\tCtrl+H" }),
                            (6, MF_STRING, if ru { "Перейти к строке\tCtrl+G" } else { "Go To Line\tCtrl+G" }),
                            (
                                7,
                                MF_STRING | if word_wrap { MF_CHECKED } else { 0 },
                                if ru { "Перенос строк\tAlt+Z" } else { "Word Wrap\tAlt+Z" },
                            ),
                            (
                                8,
                                MF_STRING,
                                match (ru, eol) {
                                    (true, text::LineEnding::Crlf) => "Переключить EOL -> LF",
                                    (true, text::LineEnding::Lf) => "Переключить EOL -> CRLF",
                                    (false, text::LineEnding::Crlf) => "Switch Line Ending -> LF",
                                    (false, text::LineEnding::Lf) => "Switch Line Ending -> CRLF",
                                },
                            ),
                        ];
                        for (id, flags, label) in entries {
                            if flags == MF_SEPARATOR {
                                let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, std::ptr::null());
                            } else {
                                let w = wide(label);
                                let _ = AppendMenuW(hmenu, flags, id, w.as_ptr());
                            }
                        }
                        let picked = TrackPopupMenu(
                            hmenu,
                            TPM_RETURNCMD | TPM_NONOTIFY | TPM_LEFTALIGN,
                            pt.x,
                            pt.y,
                            0,
                            hwnd,
                            std::ptr::null(),
                        );
                        let _ = DestroyMenu(hmenu);
                        picked
                    }
                };
                match cmd {
                    1 => {
                        let _ = do_save(false);
                    }
                    2 => {
                        let _ = do_save(true);
                    }
                    3 => {
                        if confirm_discard_if_dirty()
                            && let Some(p) = prompt_open_path(hwnd, ru)
                        {
                            load_file_into_editor(&p);
                        }
                    }
                    4 => open_bar(BarMode::Find),
                    5 => open_bar(BarMode::Replace),
                    6 => open_bar(BarMode::Goto),
                    7 => {
                        STATE.with(|c| {
                            if let Some(s) = c.borrow_mut().as_mut() {
                                s.word_wrap = !s.word_wrap;
                            }
                        });
                        apply_editor_style();
                        refresh_metrics();
                    }
                    8 => {
                        STATE.with(|c| {
                            if let Some(s) = c.borrow_mut().as_mut() {
                                s.eol = match s.eol {
                                    text::LineEnding::Crlf => text::LineEnding::Lf,
                                    text::LineEnding::Lf => text::LineEnding::Crlf,
                                };
                                s.dirty = true;
                            }
                        });
                        update_title();
                        refresh_metrics();
                    }
                    _ => {}
                }
            }
            0
        }
        WM_QUERYENDSESSION => {
            let dirty_ctx = STATE.with(|c| {
                c.borrow().as_ref().and_then(|st| {
                    st.dirty.then(|| {
                        (
                            st.h,
                            st.encoding,
                            st.eol,
                            st.file_path.clone(),
                            st.recovery_path.clone(),
                            st.ru,
                        )
                    })
                })
            });
            let is_dirty = dirty_ctx.is_some();
            let save_ok = if let Some((h, encoding, eol, file_path, rec_path, ru)) = dirty_ctx {
                let u16s = read_window_utf16(h.edit);
                let raw = String::from_utf16_lossy(&u16s);
                let encoded = text::encode_file_bytes(&raw, encoding, eol);
                let ok = autosave_recovery_snapshot(&rec_path, &encoded, file_path.as_deref())
                    .is_ok();
                if !ok {
                    let reason = wide(if ru {
                        "Не удалось сохранить резервную копию несохранённых заметок"
                    } else {
                        "Unsaved notes could not be backed up"
                    });
                    unsafe {
                        let _ = ShutdownBlockReasonCreate(hwnd, reason.as_ptr());
                    }
                }
                ok
            } else {
                true
            };
            let allow = query_end_session_result(is_dirty, save_ok);
            if allow != 0 {
                clear_shutdown_block_reason(hwnd);
            }
            allow
        }
        WM_ENDSESSION => {
            if wparam != 0 {
                unsafe {
                    PostQuitMessage(0);
                }
            }
            0
        }
        WM_CLOSE => {
            if confirm_discard_if_dirty() {
                unsafe {
                    DestroyWindow(hwnd);
                }
            }
            0
        }
        WM_DESTROY => {
            unsafe {
                let _ = ShutdownBlockReasonDestroy(hwnd);
            }
            let taken = STATE.with(|c| c.borrow_mut().take());
            if let Some(st) = taken {
                if !st.dirty {
                    remove_recovery_pair(&st.recovery_path);
                }
                unsafe {
                    for h in [
                        st.brush_void,
                        st.brush_bar,
                        st.brush_border,
                        st.brush_amber,
                        st.font_ui,
                        st.font_editor_fallback,
                    ] {
                        if h != 0 {
                            let _ = DeleteObject(h);
                        }
                    }
                    if st.h_icon != 0 {
                        let _ = SendMessageW(hwnd, WM_SETICON, ICON_SMALL, 0);
                        let _ = SendMessageW(hwnd, WM_SETICON, ICON_BIG, 0);
                        let _ = DestroyIcon(st.h_icon);
                    }
                }
            }
            unsafe {
                PostQuitMessage(0);
            }
            0
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

fn apply_dwm_cosmic_frame(hwnd: isize, pal: PadPalette) {
    let dark: i32 = i32::from(!pal.is_light);
    let border: u32 = pal.amber;
    let caption: u32 = pal.caption;
    let text: u32 = pal.caption_text;
    unsafe {
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            (&dark as *const i32).cast(),
            size_of::<i32>() as u32,
        );
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_BORDER_COLOR,
            (&border as *const u32).cast(),
            size_of::<u32>() as u32,
        );
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_CAPTION_COLOR,
            (&caption as *const u32).cast(),
            size_of::<u32>() as u32,
        );
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_TEXT_COLOR,
            (&text as *const u32).cast(),
            size_of::<u32>() as u32,
        );
    }
}

fn refresh_system_theme(hwnd: isize) {
    let _ = rustwin_vram::win_visual::refresh_win_visual();
    let updated = STATE.with(|c| {
        let mut borrow = c.borrow_mut();
        let st = borrow.as_mut()?;
        if !st.pal.is_system {
            return None;
        }
        let new_pal = pad_palette_for_theme("system");
        if new_pal == st.pal {
            return None;
        }
        let (nv, nb, nbd, na) = unsafe {
            (
                CreateSolidBrush(new_pal.bg_void),
                CreateSolidBrush(new_pal.bg_bar),
                CreateSolidBrush(new_pal.border),
                CreateSolidBrush(new_pal.amber),
            )
        };
        let old = [
            std::mem::replace(&mut st.brush_void, nv),
            std::mem::replace(&mut st.brush_bar, nb),
            std::mem::replace(&mut st.brush_border, nbd),
            std::mem::replace(&mut st.brush_amber, na),
        ];
        st.pal = new_pal;
        Some((st.h, new_pal, old))
    });
    if let Some((h, new_pal, old_brushes)) = updated {
        unsafe {
            for b in old_brushes {
                if b != 0 {
                    let _ = DeleteObject(b);
                }
            }
            let scroll_theme = wide(if new_pal.is_light {
                "Explorer"
            } else {
                "DarkMode_Explorer"
            });
            let _ = SetWindowTheme(h.edit, scroll_theme.as_ptr(), std::ptr::null());
            let _ = SetWindowTheme(h.bar, scroll_theme.as_ptr(), std::ptr::null());
        }
        apply_dwm_cosmic_frame(hwnd, new_pal);
        let prev_sup = SUPPRESS_CHANGE.with(|f| f.replace(true));
        apply_editor_style();
        SUPPRESS_CHANGE.with(|f| f.set(prev_sup));
        unsafe {
            let _ = InvalidateRect(hwnd, std::ptr::null(), 1);
            let _ = InvalidateRect(h.edit, std::ptr::null(), 1);
            let _ = InvalidateRect(h.bar, std::ptr::null(), 1);
        }
    }
}

fn main() {
    rustwin_vram::crash_guard::install("rustwin-pad");
    let pal = active_pad_palette();
    enable_per_monitor_v2_dpi_and_dark_theme(pal.is_light);
    let args: Vec<String> = std::env::args().skip(1).collect();
    let bench_exit = args.iter().any(|a| a == "--bench-exit");
    let open_arg = args.iter().find(|a| !a.starts_with("--")).map(PathBuf::from);

    unsafe {
        let hinst = GetModuleHandleW(std::ptr::null());
        let msftedit = wide("msftedit.dll");
        // LOAD_LIBRARY_SEARCH_SYSTEM32 (0x0800) prevents CWD/side-by-side DLL hijacking.
        let is_richedit = LoadLibraryExW(msftedit.as_ptr(), 0, 0x0000_0800) != 0;

        let class_name = wide("RustWinPadWindow");
        let brush_void = CreateSolidBrush(pal.bg_void);
        let brush_bar = CreateSolidBrush(pal.bg_bar);
        let brush_border = CreateSolidBrush(pal.border);
        let brush_amber = CreateSolidBrush(pal.amber);
        let h_icon = create_solar_halo_icon();

        let wc = WndClassExW {
            cb_size: size_of::<WndClassExW>() as u32,
            style: 0x0003, // CS_HREDRAW | CS_VREDRAW
            lpfn_wnd_proc: Some(wnd_proc),
            cb_cls_extra: 0,
            cb_wnd_extra: 0,
            h_instance: hinst,
            h_icon: 0, // Applied per-window via WM_SETICON so DestroyIcon never touches a live class icon
            h_cursor: LoadCursorW(0, 32512usize as *const u16), // IDC_ARROW
            hbr_background: 0, // Painted explicitly via WM_PAINT / RichEdit; avoids class-brush DeleteObject race
            lpsz_menu_name: std::ptr::null(),
            lpsz_class_name: class_name.as_ptr(),
            h_icon_sm: 0,
        };
        if RegisterClassExW(&wc) == 0 {
            return;
        }

        let ru = is_pad_russian();
        let title = wide(&format!("{} — RustWin Pad", untitled_label(ru)));
        let hwnd_main = CreateWindowExW(
            WS_EX_ACCEPTFILES,
            class_name.as_ptr(),
            title.as_ptr(),
            WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            1080,
            720,
            0,
            0,
            hinst,
            std::ptr::null_mut(),
        );
        if hwnd_main == 0 {
            return;
        }

        let dpi = GetDpiForWindow(hwnd_main).max(96);
        let font_ui = make_font(rustwin_vram::nt_basis::mono_font_fallback(), dip(dpi, 11), 600);
        apply_dwm_cosmic_frame(hwnd_main, pal);
        if h_icon != 0 {
            SendMessageW(hwnd_main, WM_SETICON, ICON_BIG, h_icon);
            SendMessageW(hwnd_main, WM_SETICON, ICON_SMALL, h_icon);
        }
        DragAcceptFiles(hwnd_main, 1);

        let edit_class = wide(if is_richedit { "RICHEDIT50W" } else { "EDIT" });
        let hwnd_edit = CreateWindowExW(
            0,
            edit_class.as_ptr(),
            std::ptr::null(),
            WS_CHILD
                | WS_VISIBLE
                | WS_VSCROLL
                | WS_HSCROLL
                | ES_MULTILINE
                | ES_AUTOVSCROLL
                | ES_AUTOHSCROLL
                | ES_NOHIDESEL
                | ES_WANTRETURN,
            0,
            0,
            800,
            600,
            hwnd_main,
            ID_EDITOR as isize,
            hinst,
            std::ptr::null_mut(),
        );

        let bar_class = wide("EDIT");
        let hwnd_bar_input = CreateWindowExW(
            0,
            bar_class.as_ptr(),
            std::ptr::null(),
            WS_CHILD | ES_AUTOHSCROLL,
            dip(dpi, 118),
            dip(dpi, 6),
            dip(dpi, 300),
            dip(dpi, 22),
            hwnd_main,
            ID_BAR_INPUT as isize,
            hinst,
            std::ptr::null_mut(),
        );
        SendMessageW(hwnd_bar_input, WM_SETFONT, font_ui as usize, 1);
        let scroll_theme = wide(if pal.is_light { "Explorer" } else { "DarkMode_Explorer" });
        let _ = SetWindowTheme(hwnd_edit, scroll_theme.as_ptr(), std::ptr::null());
        let _ = SetWindowTheme(hwnd_bar_input, scroll_theme.as_ptr(), std::ptr::null());

        if is_richedit {
            // Strictly plain-text mode: prevents white-background RTF paste from browsers / IDEs
            SendMessageW(hwnd_edit, EM_SETTEXTMODE, TM_PLAINTEXT, 0);
            SendMessageW(hwnd_edit, EM_EXLIMITTEXT, 0, i32::MAX as isize);
            SendMessageW(hwnd_edit, EM_SETEVENTMASK, 0, (ENM_CHANGE | ENM_SELCHANGE) as isize);
        }
        let m_left = dip(dpi, 14) as usize & 0xFFFF;
        let m_right = dip(dpi, 12) as usize & 0xFFFF;
        SendMessageW(hwnd_edit, EM_SETMARGINS, 3, ((m_right << 16) | m_left) as isize);

        STATE.with(|c| {
            *c.borrow_mut() = Some(AppState {
                h: Handles {
                    main: hwnd_main,
                    edit: hwnd_edit,
                    bar: hwnd_bar_input,
                    is_richedit,
                },
                dpi,
                pal,
                ru,
                bar_mode: BarMode::Hidden,
                word_wrap: true,
                font_pt: 11,
                file_path: None,
                recovery_path: pad_recovery_path_in_dir(
                    &pad_recovery_dir(),
                    std::process::id(),
                    unix_now_ms(),
                ),
                encoding: "UTF-8",
                eol: text::LineEnding::Crlf,
                dirty: false,
                line: 1,
                col: 1,
                total_lines: 1,
                char_count: 0,
                last_find_msg: String::new(),
                status_hits: Vec::new(),
                status_hover: None,
                tracking_mouse: false,
                brush_void,
                brush_bar,
                brush_border,
                brush_amber,
                font_ui,
                font_editor_fallback: 0,
                h_icon,
            });
        });

        apply_editor_style();
        layout_children();
        if let Some(ref p) = open_arg {
            load_file_into_editor(p);
        } else if bench_exit || !try_recover_unsaved_draft() {
            update_title();
        }

        ShowWindow(hwnd_main, SW_SHOW);
        UpdateWindow(hwnd_main);
        if !bench_exit {
            let _ = SetForegroundWindow(hwnd_main);
        }
        SetFocus(hwnd_edit);

        if bench_exit {
            DestroyWindow(hwnd_main);
            return;
        }

        let mut msg: Msg = zeroed();
        while GetMessageW(&mut msg, 0, 0, 0) > 0 {
            if handle_shortcut(&msg) {
                continue;
            }
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn win32_abi_struct_sizes_match_win64() {
        assert_eq!(size_of::<CharFormatW>(), 92);
        assert_eq!(size_of::<OpenFileNameW>(), 152);
        assert_eq!(size_of::<WndClassExW>(), 80);
        assert_eq!(size_of::<Msg>(), 48);
        assert_eq!(size_of::<CharRange>(), 8);
    }

    #[test]
    fn query_end_session_blocks_when_dirty_and_allows_when_clean() {
        assert_eq!(WM_QUERYENDSESSION, 0x0011);
        assert_eq!(WM_ENDSESSION, 0x0016);
        // Dirty buffer whose backup FAILS must block shutdown (`0`); saved or clean buffers allow (`1`).
        assert_eq!(query_end_session_result(true, false), 0);
        assert_eq!(query_end_session_result(true, true), 1);
        assert_eq!(query_end_session_result(false, false), 1);
        assert_eq!(query_end_session_result(false, true), 1);
    }

    #[test]
    fn recovery_autosave_writes_atomically_without_reparse() {
        let base = std::env::temp_dir().join(format!(
            "rustwin-pad-recovery-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let dir = base.join("data").join("recovery");
        let target = pad_recovery_path_in_dir(&dir, 4242, 1_700_000_000_001);
        autosave_recovery_bytes(&target, b"unsaved note\r\nline 2").expect("first write");
        assert_eq!(fs::read(&target).unwrap(), b"unsaved note\r\nline 2");
        autosave_recovery_bytes(&target, b"").expect("overwrite empty");
        assert_eq!(fs::read(&target).unwrap(), b"");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn recovery_per_instance_files_never_clobber_sibling_windows() {
        let base = std::env::temp_dir().join(format!(
            "rustwin-pad-siblings-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let dir = base.join("recovery");
        let p1 = pad_recovery_path_in_dir(&dir, 1001, 1_700_000_000_100);
        let p2 = pad_recovery_path_in_dir(&dir, 1002, 1_700_000_000_200);
        assert_ne!(p1, p2);

        let orig1 = base.join("draft_one.txt");
        let orig2 = base.join("draft_two.txt");
        autosave_recovery_snapshot(&p1, b"window one content", Some(&orig1)).expect("save win1");
        autosave_recovery_snapshot(&p2, b"window two content", Some(&orig2)).expect("save win2");

        assert_eq!(fs::read(&p1).unwrap(), b"window one content");
        assert_eq!(fs::read(&p2).unwrap(), b"window two content");
        assert_eq!(
            parse_recovery_meta(&fs::read_to_string(pad_recovery_meta_path(&p1)).unwrap()),
            Some(orig1)
        );
        assert_eq!(
            parse_recovery_meta(&fs::read_to_string(pad_recovery_meta_path(&p2)).unwrap()),
            Some(orig2)
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn recovery_discovery_roundtrip_reads_newest_txt_and_meta_skipping_live_pid() {
        let base = std::env::temp_dir().join(format!(
            "rustwin-pad-discover-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let dir = base.join("recovery");
        fs::create_dir_all(&dir).expect("mkdir");

        // Unrelated file must be ignored
        fs::write(dir.join("notes.txt"), b"ignore me").expect("unrelated");

        let older = pad_recovery_path_in_dir(&dir, 2001, 1_700_000_000_100);
        let newest_dead = pad_recovery_path_in_dir(&dir, 2002, 1_700_000_000_500);
        let newest_live = pad_recovery_path_in_dir(&dir, 2003, 1_700_000_000_900);
        let orig = base.join("restored_note.txt");

        autosave_recovery_snapshot(&older, b"older draft", None).expect("older");
        autosave_recovery_snapshot(&newest_dead, b"newest dead draft\r\nline2", Some(&orig))
            .expect("newest dead");
        autosave_recovery_snapshot(&newest_live, b"live sibling draft", None).expect("newest live");

        // PID 2003 is live -> must be skipped in favor of 2002
        let found = discover_newest_recovery_in_dir(&dir, |pid| pid == 2003)
            .expect("should recover newest non-live draft");
        assert_eq!(found.txt_path, newest_dead);
        assert_eq!(found.bytes, b"newest dead draft\r\nline2");
        assert_eq!(found.original_path, Some(orig));

        // Removing consumed pair deletes both .txt and .meta while leaving older & live untouched
        remove_recovery_pair(&found.txt_path);
        assert!(!newest_dead.exists());
        assert!(!pad_recovery_meta_path(&newest_dead).exists());
        assert!(older.exists());
        assert!(newest_live.exists());

        // Adversarial meta check: relative, UNC, device, or NUL paths must be rejected
        assert_eq!(parse_recovery_meta("file_path=relative\\note.txt\n"), None);
        assert_eq!(parse_recovery_meta("file_path=\\\\server\\share\\note.txt\n"), None);
        assert_eq!(parse_recovery_meta("file_path=\\\\.\\PhysicalDrive0\n"), None);
        assert_eq!(parse_recovery_meta("file_path=C:\\bad\0path.txt\n"), None);
        assert_eq!(parse_recovery_meta(""), None);
        assert_eq!(parse_recovery_filename("pad-recovery-bad.txt"), None);
        assert_eq!(parse_recovery_filename("pad-recovery-123-456.txt"), Some((123, 456)));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn status_bar_only_toggles_eol_inside_exact_eol_pill() {
        let hints = [
            (StatusHit::HintSave, "Ctrl+S", 42),
            (StatusHit::HintFind, "Ctrl+F", 42),
            (StatusHit::HintReplace, "Ctrl+H", 42),
            (StatusHit::HintWrap, "Alt+Z", 36),
        ];
        let lay = compute_status_layout(1080, 692, 720, 96, 170, 42, 30, 88, 30, 16, hints);
        let eol_rc = lay.eol_rc.expect("eol pill rect");
        let pos_rc = lay.pos_rc.expect("pos rect");
        let enc_rc = lay.enc_rc.expect("enc rect");
        let wrap_rc = lay.wrap_rc.expect("wrap rect");
        let mid_y = (eol_rc.top + eol_rc.bottom) / 2;

        // Direct click inside EOL pill hits StatusHit::Eol
        assert_eq!(
            hit_status_bar(&lay.hits, (eol_rc.left + eol_rc.right) / 2, mid_y),
            Some(StatusHit::Eol)
        );
        // Clicking Ln/Col, UTF-8, Wrap, or font size MUST NEVER hit Eol!
        assert_eq!(hit_status_bar(&lay.hits, (pos_rc.left + pos_rc.right) / 2, mid_y), None);
        assert_eq!(hit_status_bar(&lay.hits, (enc_rc.left + enc_rc.right) / 2, mid_y), None);
        assert_eq!(hit_status_bar(&lay.hits, (wrap_rc.left + wrap_rc.right) / 2, mid_y), None);
        assert_eq!(hit_status_bar(&lay.hits, (lay.pt_rc.left + lay.pt_rc.right) / 2, mid_y), None);
        // Clicking each shortcut hint pill hits its own action (never Eol)
        assert_eq!(lay.hint_pills.len(), 4);
        for (expected, _, hrc) in &lay.hint_pills {
            assert_eq!(
                hit_status_bar(&lay.hits, (hrc.left + hrc.right) / 2, (hrc.top + hrc.bottom) / 2),
                Some(*expected)
            );
        }
    }

    #[test]
    fn replace_prefill_preserves_arrow_separator_when_typing() {
        // Editor selection pre-fill puts caret AFTER " => "
        let (txt, s0, s1) = compute_replace_bar_state(Some("hello"), "");
        assert_eq!(txt, "hello => ");
        assert_eq!((s0, s1), (9, 9));

        // Empty bar puts caret BEFORE " => "
        let (txt2, s0_2, s1_2) = compute_replace_bar_state(None, "");
        assert_eq!(txt2, " => ");
        assert_eq!((s0_2, s1_2), (0, 0));

        // Existing Find query moves caret AFTER " => "
        let (txt3, s0_3, s1_3) = compute_replace_bar_state(None, "needle");
        assert_eq!(txt3, "needle => ");
        assert_eq!((s0_3, s1_3), (10, 10));

        // Existing "needle => repl" selects only "repl" so " => " is never overwritten
        let (txt4, s0_4, s1_4) = compute_replace_bar_state(None, "needle => repl");
        assert_eq!(txt4, "needle => repl");
        assert_eq!((s0_4, s1_4), (10, 14));
    }

    #[test]
    fn save_as_supports_left_ctrl_alt_s_and_ctrl_shift_s_without_stealing_altgr() {
        assert_eq!(classify_save_shortcut('S' as usize, true, false, false, false), Some(SaveChord::Save));
        assert_eq!(classify_save_shortcut('S' as usize, true, true, false, false), Some(SaveChord::SaveAs));
        assert_eq!(classify_save_shortcut('S' as usize, true, false, true, false), Some(SaveChord::SaveAs));
        // AltGr+S (Windows reports Ctrl + Alt + VK_RMENU) MUST pass through for Polish ś / Romanian ș / US-Intl ß!
        assert_eq!(classify_save_shortcut('S' as usize, true, false, true, true), None);
        assert_eq!(classify_save_shortcut('S' as usize, false, false, true, false), None);
        assert_eq!(classify_save_shortcut('S' as usize, false, true, false, false), None);
        assert_eq!(classify_save_shortcut('S' as usize, true, true, true, false), None);
        assert_eq!(classify_save_shortcut('F' as usize, true, false, true, false), None);
    }

    #[test]
    fn system_pad_palette_dynamically_switches_windows_light_and_dark() {
        use rustwin_vram::win_visual::*;
        struct ResetGuard;
        impl Drop for ResetGuard {
            fn drop(&mut self) {
                set_test_visual_override(None);
            }
        }
        let _guard = ResetGuard;

        set_test_visual_override(Some((true, true, rgb(0, 120, 212))));
        let vis_light = cached_win_visual();
        for alias in ["system", "native", "windows", "slate"] {
            let p = pad_palette_for_theme(alias);
            assert!(p.is_light, "expected light pad palette for {alias}");
            assert_eq!(p.bg_void, WIN_LIGHT_SURFACE);
            assert_eq!(p.bg_bar, WIN_LIGHT_BG);
            assert_eq!(p.border, WIN_LIGHT_BORDER);
            assert_eq!(p.amber, vis_light.accent_on_light);
            assert_eq!(p.text, WIN_LIGHT_TEXT);
            assert_eq!(p.muted, WIN_LIGHT_MUTED);
            assert_eq!(p.caption, WIN_LIGHT_BG);
            assert_eq!(p.caption_text, WIN_LIGHT_TEXT);
        }

        set_test_visual_override(Some((false, false, rgb(232, 17, 35))));
        let vis_dark = cached_win_visual();
        let p_dark = pad_palette_for_theme("system");
        assert!(!p_dark.is_light);
        assert_eq!(p_dark.bg_void, WIN_DARK_BG);
        assert_eq!(p_dark.bg_bar, WIN_DARK_SURFACE);
        assert_eq!(p_dark.border, WIN_DARK_BORDER);
        assert_eq!(p_dark.amber, vis_dark.accent_on_dark);
        assert_eq!(p_dark.text, WIN_DARK_TEXT);
        assert_eq!(p_dark.muted, WIN_DARK_MUTED);
        assert_eq!(p_dark.caption, WIN_DARK_BG);
        assert_eq!(p_dark.caption_text, WIN_DARK_TEXT);
    }
}
