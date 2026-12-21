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

// Palette struct supporting both Cosmic Carbon dark mode and Daylight Studio light mode
#[derive(Clone, Copy)]
struct PadPalette {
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

fn active_pad_palette() -> PadPalette {
    let raw = fs::read_to_string(rustwin_vram::data_dir().join("display-comfort.toml"))
        .unwrap_or_default();
    let theme_name = raw
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once('=')?;
            (k.trim() == "ui_theme").then(|| v.trim().trim_matches('"').to_ascii_lowercase())
        })
        .unwrap_or_else(|| "solar-forge".into());
    match theme_name.as_str() {
        "daylight-studio" => PadPalette {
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

const STATUS_H: i32 = 26;
const BAR_H: i32 = 34;
const WM_DISPLAYCHANGE: u32 = 0x007E;
const WM_DPICHANGED: u32 = 0x02E0;
const WM_LBUTTONUP: u32 = 0x0202;
const WM_MOUSEWHEEL: u32 = 0x020A;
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
const WM_PAINT: u32 = 0x000F;
const WM_ERASEBKGND: u32 = 0x0014;
const WM_NOTIFY: u32 = 0x004E;
const WM_KEYDOWN: u32 = 0x0100;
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
    bar_mode: BarMode,
    word_wrap: bool,
    font_pt: i32,
    file_path: Option<PathBuf>,
    encoding: &'static str,
    eol: text::LineEnding,
    dirty: bool,
    line: usize,
    col: usize,
    total_lines: usize,
    char_count: usize,
    last_find_msg: String,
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

fn sync_shutdown_block_reason(hwnd: isize, dirty: bool) {
    if hwnd == 0 {
        return;
    }
    if dirty {
        let reason = wide("Unsaved changes in RustWin Pad");
        // SAFETY: `hwnd` is the live main window and `reason` is NUL-terminated UTF-16.
        unsafe {
            let _ = ShutdownBlockReasonCreate(hwnd, reason.as_ptr());
        }
    } else {
        // SAFETY: `ShutdownBlockReasonDestroy` cleanly no-ops when no block reason is active.
        unsafe {
            let _ = ShutdownBlockReasonDestroy(hwnd);
        }
    }
}

fn query_end_session_result(dirty: bool) -> isize {
    if dirty { 0 } else { 1 }
}

fn update_title() {
    let Some((hwnd, dirty, title_str)) = STATE.with(|c| {
        c.borrow().as_ref().map(|s| {
            let name = s
                .file_path
                .as_ref()
                .and_then(|p| p.file_name())
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "Untitled".into());
            let star = if s.dirty { "*" } else { "" };
            (s.h.main, s.dirty, format!("{name}{star} — RustWin Pad"))
        })
    }) else {
        return;
    };
    let title = wide(&title_str);
    unsafe {
        let _ = SetWindowTextW(hwnd, title.as_ptr());
    }
    sync_shutdown_block_reason(hwnd, dirty);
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
            let x_in = dip(dpi, 118);
            let max_w = (w - x_in - dip(dpi, 16)).max(dip(dpi, 40));
            let input_w = (w - dip(dpi, 410)).max(dip(dpi, 160)).min(max_w);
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
            let msg = wide(&format!("Cannot open {}:\n{e}", path.display()));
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
    let Some((h, encoding, eol)) = STATE.with(|c| {
        c.borrow().as_ref().map(|s| (s.h, s.encoding, s.eol))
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
            STATE.with(|c| {
                if let Some(s) = c.borrow_mut().as_mut() {
                    s.file_path = Some(path.to_path_buf());
                    s.encoding = target_enc;
                    s.dirty = false;
                    s.last_find_msg = "SAVED".into();
                }
            });
            update_title();
            refresh_metrics();
            true
        }
        Err(e) => {
            let msg = wide(&format!("Failed to save {}:\n{e}", path.display()));
            let cap = wide("RustWin Pad");
            unsafe {
                MessageBoxW(h.main, msg.as_ptr(), cap.as_ptr(), MB_ICONERROR);
            }
            false
        }
    }
}

fn prompt_open_path(hwnd: isize) -> Option<PathBuf> {
    let mut file_buf = vec![0u16; 4096];
    let filter: Vec<u16> = "Text & Code (*.txt;*.log;*.md;*.json;*.toml;*.rs;*.ini)\0*.txt;*.log;*.md;*.json;*.toml;*.rs;*.ini;*.cfg;*.ps1\0All Files (*.*)\0*.*\0\0"
        .encode_utf16()
        .collect();
    let title = wide("Open File — RustWin Pad");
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

fn prompt_save_path(hwnd: isize, current: Option<&Path>) -> Option<PathBuf> {
    let mut file_buf = vec![0u16; 4096];
    if let Some(p) = current {
        let cur_w: Vec<u16> = p.as_os_str().encode_wide().collect();
        let n = cur_w.len().min(file_buf.len() - 1);
        file_buf[..n].copy_from_slice(&cur_w[..n]);
    }
    let filter: Vec<u16> = "Text Files (*.txt)\0*.txt\0All Files (*.*)\0*.*\0\0"
        .encode_utf16()
        .collect();
    let def_ext = wide("txt");
    let title = wide("Save File — RustWin Pad");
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
    let Some((hwnd, cur_path)) =
        STATE.with(|c| c.borrow().as_ref().map(|s| (s.h.main, s.file_path.clone())))
    else {
        return false;
    };
    if !force_as
        && let Some(p) = cur_path
    {
        return save_to_path(&p);
    }
    if let Some(p) = prompt_save_path(hwnd, cur_path.as_deref()) {
        save_to_path(&p)
    } else {
        false
    }
}

fn confirm_discard_if_dirty() -> bool {
    let Some((hwnd, dirty)) = STATE.with(|c| c.borrow().as_ref().map(|s| (s.h.main, s.dirty))) else {
        return true;
    };
    if !dirty {
        return true;
    }
    let msg = wide("Save changes before continuing?");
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
    if mode == BarMode::Goto {
        let empty = wide("");
        unsafe {
            let _ = SetWindowTextW(h.bar, empty.as_ptr());
        }
    } else if matches!(mode, BarMode::Find | BarMode::Replace) {
        // Pre-fill Find/Replace bar with current short single-line editor selection
        let (sel_s, sel_e) = get_editor_sel(h);
        if sel_e > sel_s && sel_e - sel_s <= 120 {
            let hay = read_editor_index_utf16(h);
            if sel_e <= hay.len() {
                let piece = String::from_utf16_lossy(&hay[sel_s..sel_e]);
                if !piece.contains('\r') && !piece.contains('\n') && !piece.trim().is_empty() {
                    let pre = if mode == BarMode::Replace {
                        format!("{piece} => ")
                    } else {
                        piece
                    };
                    let w = wide(&pre);
                    unsafe {
                        let _ = SetWindowTextW(h.bar, w.as_ptr());
                    }
                }
            }
        }
    }
    layout_children();
    unsafe {
        SetFocus(h.bar);
        SendMessageW(h.bar, EM_SETSEL, 0, -1);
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
    let Some(h) = get_handles() else { return };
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
        format!("MATCH @ {m_start}")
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
    let Some(h) = get_handles() else { return };
    let q_u16 = read_window_utf16(h.bar);
    let raw = String::from_utf16_lossy(&q_u16);
    let Some((needle, repl)) = text::parse_replace_spec(&raw) else {
        STATE.with(|c| {
            if let Some(s) = c.borrow_mut().as_mut() {
                s.last_find_msg = "USE: find => replace".into();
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
                    s.last_find_msg = format!("REPLACED {count}");
                }
            });
            update_title();
        } else {
            STATE.with(|c| {
                if let Some(s) = c.borrow_mut().as_mut() {
                    s.last_find_msg = "NO MATCH".into();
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
        format!("REPLACED @ {m_start}")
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
    let Some(h) = get_handles() else { return };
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
                s.last_find_msg = "INVALID LINE".into();
            }
        });
        unsafe {
            InvalidateRect(h.main, std::ptr::null(), 0);
        }
    }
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
            let path_disp = st
                .file_path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "Untitled".into());
            let left_str = format!(
                "{}{}{}",
                path_disp,
                if st.dirty { " [MODIFIED]" } else { "" },
                if st.last_find_msg.is_empty() {
                    String::new()
                } else {
                    format!("  ·  {}", st.last_find_msg)
                }
            );
            let right_str = format!(
                "Ln {}, Col {} ({}L·{}ch) · {} {} · Wrap:{} · {}pt",
                st.line,
                st.col,
                st.total_lines,
                st.char_count,
                st.encoding,
                st.eol.label(),
                if st.word_wrap { "ON" } else { "OFF" },
                st.font_pt
            );
            let hint_str = match st.bar_mode {
                BarMode::Find => {
                    if st.last_find_msg.is_empty() {
                        "ENTER: Next · SHIFT+ENTER: Prev · ESC".to_string()
                    } else {
                        format!("{} · ESC", st.last_find_msg)
                    }
                }
                BarMode::Replace => {
                    if st.last_find_msg.is_empty() {
                        "find => repl · ENTER: Next · SHIFT+ENTER: All · ESC".to_string()
                    } else {
                        format!("{} · ESC", st.last_find_msg)
                    }
                }
                BarMode::Goto => "ENTER: Jump · ESC".to_string(),
                BarMode::Hidden => String::new(),
            };
            (
                st.dpi,
                st.pal,
                st.bar_mode,
                st.brush_bar,
                st.brush_border,
                st.brush_amber,
                st.font_ui,
                left_str,
                right_str,
                hint_str,
            )
        })
    });

    if let Some((dpi, pal, bar_mode, brush_bar, brush_border, brush_amber, font_ui, left_str, right_str, hint_str)) = snap {
        let bar_h = dip(dpi, BAR_H);
        let status_h = dip(dpi, STATUS_H);
        unsafe {
            SetBkMode(hdc, TRANSPARENT_BK);
            let prev_font = SelectObject(hdc, font_ui);

            if bar_mode != BarMode::Hidden {
                let x_in = dip(dpi, 118);
                let bar_rc = Rect { left: 0, top: 0, right: rc.right, bottom: bar_h };
                let line_rc = Rect { left: 0, top: bar_h - 1, right: rc.right, bottom: bar_h };
                let accent_rc = Rect { left: 0, top: 0, right: dip(dpi, 3), bottom: bar_h };
                let max_w = (rc.right - x_in - dip(dpi, 16)).max(dip(dpi, 40));
                let input_w = (rc.right - dip(dpi, 410)).max(dip(dpi, 160)).min(max_w);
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
                let label = wide(match bar_mode {
                    BarMode::Find => "FIND //",
                    BarMode::Replace => "REPLACE //",
                    BarMode::Goto => "GOTO LN //",
                    BarMode::Hidden => "",
                });
                let mut lbl_rc = Rect { left: dip(dpi, 12), top: 0, right: x_in - dip(dpi, 6), bottom: bar_h };
                DrawTextW(hdc, label.as_ptr(), -1, &mut lbl_rc, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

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
                        DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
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

            // Strictly non-overlapping split giving right metrics ample room even on 800px windows
            let split_x = (rc.right * 26) / 100;
            let left_text = wide(&left_str);
            SetTextColor(hdc, pal.gold);
            let mut l_rc = Rect { left: dip(dpi, 12), top: st_top + 1, right: (split_x - dip(dpi, 8)).max(40), bottom: rc.bottom };
            DrawTextW(
                hdc,
                left_text.as_ptr(),
                -1,
                &mut l_rc,
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );

            let right_text = wide(&right_str);
            SetTextColor(hdc, pal.cyan);
            let mut r_rc = Rect { left: split_x.max(48), top: st_top + 1, right: rc.right - dip(dpi, 12), bottom: rc.bottom };
            DrawTextW(
                hdc,
                right_text.as_ptr(),
                -1,
                &mut r_rc,
                DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            if prev_font != 0 {
                let _ = SelectObject(hdc, prev_font);
            }
        }
    }

    unsafe {
        EndPaint(hwnd, &ps);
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
    if msg.message != WM_KEYDOWN {
        return false;
    }
    let ctrl = key_down(VK_CONTROL);
    let shift = key_down(VK_SHIFT);
    let alt = key_down(VK_MENU);

    let Some((h, bar_mode)) = STATE.with(|c| c.borrow().as_ref().map(|s| (s.h, s.bar_mode))) else {
        return false;
    };

    if msg.hwnd == h.bar {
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

    if msg.wparam == VK_ESCAPE && bar_mode != BarMode::Hidden {
        close_bar();
        return true;
    }
    if msg.wparam == VK_F3 {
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
    if ctrl && !alt {
        match msg.wparam {
            w if w == ('S' as usize) => {
                let _ = do_save(shift);
                return true;
            }
            w if w == ('O' as usize) => {
                if confirm_discard_if_dirty()
                    && let Some(p) = prompt_open_path(h.main)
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
        WM_LBUTTONUP => {
            let x = (lparam & 0xFFFF) as i16 as i32;
            let y = ((lparam >> 16) & 0xFFFF) as i16 as i32;
            let mut rc = Rect::default();
            unsafe {
                GetClientRect(hwnd, &mut rc);
            }
            let toggled = STATE.with(|c| {
                if let Some(st) = c.borrow_mut().as_mut() {
                    let st_top = (rc.bottom - dip(st.dpi, STATUS_H)).max(0);
                    if y >= st_top && x >= (rc.right * 65) / 100 {
                        st.eol = match st.eol {
                            text::LineEnding::Crlf => text::LineEnding::Lf,
                            text::LineEnding::Lf => text::LineEnding::Crlf,
                        };
                        st.dirty = true;
                        return true;
                    }
                }
                false
            });
            if toggled {
                update_title();
                refresh_metrics();
            }
            0
        }
        WM_QUERYENDSESSION => {
            let dirty = STATE.with(|c| c.borrow().as_ref().is_some_and(|st| st.dirty));
            sync_shutdown_block_reason(hwnd, dirty);
            query_end_session_result(dirty)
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

        let title = wide("Untitled — RustWin Pad");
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
                bar_mode: BarMode::Hidden,
                word_wrap: true,
                font_pt: 11,
                file_path: None,
                encoding: "UTF-8",
                eol: text::LineEnding::Crlf,
                dirty: false,
                line: 1,
                col: 1,
                total_lines: 1,
                char_count: 0,
                last_find_msg: String::new(),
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
        } else {
            update_title();
        }

        ShowWindow(hwnd_main, SW_SHOW);
        UpdateWindow(hwnd_main);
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
        assert_eq!(query_end_session_result(true), 0);
        assert_eq!(query_end_session_result(false), 1);
    }
}
