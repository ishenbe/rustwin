//! Zero-VRAM Floating Quick Note Scratchpad (`rustwin-palette --note`).
//!
//! - Single-instance per user session (`RustWinScratchpadClass` + `WM_APP_TOGGLE_NOTE`).
//! - 3-state toggle:
//!   1. Hidden -> Show & focus
//!   2. Visible unfocused -> Focus
//!   3. Visible focused -> Flush autosave & hide
//! - Compact 460×340 (DPI-scaled) `WS_EX_TOOLWINDOW` with toggleable topmost pin button,
//!   dark-themed `RICHEDIT50W` plain UTF-8 bound to `<data_dir>\scratch.md`.
//! - Autosaves 500 ms after last keystroke, on hide (`Esc` / toggle), and on `WM_CLOSE` /
//!   `WM_ENDSESSION` using atomic same-directory temp + `sync_all()` + `MoveFileExW` replace
//!   (NEVER silently discards edits on failure!).
//! - 0.0 MiB UI VRAM, 100% non-aliasing `RefCell` `WndProc`.

use std::cell::RefCell;
use std::ffi::{OsStr, c_void};
use std::fs::{self, File};
use std::io::Write;
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicU64, Ordering};

const WINDOW_CLASS: &str = "RustWinScratchpadClass";
const MUTEX_NAME: &str = r"Local\RustWinScratchpadMutex";
const WM_APP_TOGGLE_NOTE: u32 = 0x8042;
const WM_APP_FLUSH_AND_HIDE: u32 = 0x8043;
const WM_APP_SAVE_NOW: u32 = 0x8044;

const BASE_W: i32 = 460;
const BASE_H: i32 = 340;
const BASE_HEADER_H: i32 = 34;

const ID_EDITOR: usize = 201;
const TIMER_AUTOSAVE: usize = 11;
const AUTOSAVE_DEBOUNCE_MS: u32 = 500;

const CS_HREDRAW: u32 = 0x0002;
const CS_VREDRAW: u32 = 0x0001;
const WS_POPUP: u32 = 0x8000_0000;
const WS_THICKFRAME: u32 = 0x0004_0000;
const WS_CLIPCHILDREN: u32 = 0x0200_0000;
const WS_CHILD: u32 = 0x4000_0000;
const WS_VISIBLE: u32 = 0x1000_0000;
const WS_VSCROLL: u32 = 0x0020_0000;
const WS_EX_TOPMOST: u32 = 0x0000_0008;
const WS_EX_TOOLWINDOW: u32 = 0x0000_0080;

const ES_MULTILINE: u32 = 0x0004;
const ES_AUTOVSCROLL: u32 = 0x0040;
const ES_NOHIDESEL: u32 = 0x0100;
const ES_WANTRETURN: u32 = 0x1000;

const SW_HIDE: i32 = 0;
const SW_SHOW: i32 = 5;
const HWND_TOPMOST: isize = -1;
const HWND_NOTOPMOST: isize = -2;
const SWP_NOSIZE: u32 = 0x0001;
const SWP_NOMOVE: u32 = 0x0002;
const SWP_NOZORDER: u32 = 0x0004;
const SWP_NOACTIVATE: u32 = 0x0010;

const IDC_ARROW: usize = 32512;
const IDC_HAND: usize = 32649;
const TME_LEAVE: u32 = 0x0000_0002;
const GWLP_USERDATA: i32 = -21;
const MONITOR_DEFAULTTONEAREST: u32 = 2;
const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;
const MOVEFILE_REPLACE_EXISTING: u32 = 0x0000_0001;
const MOVEFILE_WRITE_THROUGH: u32 = 0x0000_0008;
const ERROR_ALREADY_EXISTS: u32 = 183;

const DWMWA_USE_IMMERSIVE_DARK_MODE: u32 = 20;
const DWMWA_WINDOW_CORNER_PREFERENCE: u32 = 33;
const DWMWA_BORDER_COLOR: u32 = 34;
const DWMWCP_ROUND: u32 = 2;

const WM_DESTROY: u32 = 0x0002;
const WM_SIZE: u32 = 0x0005;
const WM_SETFOCUS: u32 = 0x0007;
const WM_SETTEXT: u32 = 0x000C;
const WM_GETTEXT: u32 = 0x000D;
const WM_GETTEXTLENGTH: u32 = 0x000E;
const WM_PAINT: u32 = 0x000F;
const WM_CLOSE: u32 = 0x0010;
const WM_QUERYENDSESSION: u32 = 0x0011;
const WM_ERASEBKGND: u32 = 0x0014;
const WM_ENDSESSION: u32 = 0x0016;
const WM_SETTINGCHANGE: u32 = 0x001A;
const WM_SETCURSOR: u32 = 0x0020;
const WM_SETFONT: u32 = 0x0030;
const WM_NCHITTEST: u32 = 0x0084;
const WM_KEYDOWN: u32 = 0x0100;
const WM_COMMAND: u32 = 0x0111;
const WM_TIMER: u32 = 0x0113;
const WM_CTLCOLOREDIT: u32 = 0x0133;
const WM_CTLCOLORSTATIC: u32 = 0x0138;
const WM_MOUSEMOVE: u32 = 0x0200;
const WM_LBUTTONDOWN: u32 = 0x0201;
const WM_MOUSELEAVE: u32 = 0x02A3;
const WM_DPICHANGED: u32 = 0x02E0;
const WM_DWMCOLORIZATIONCOLORCHANGED: u32 = 0x0320;

const HTCLIENT: isize = 1;
const HTCAPTION: isize = 2;

const VK_CONTROL: i32 = 0x11;
const VK_ESCAPE: usize = 0x1B;
const VK_S: usize = 0x53;

const EM_SETLIMITTEXT: u32 = 0x00C5;
const EM_SETREADONLY: u32 = 0x00CF;
const EM_SETMARGINS: u32 = 0x00D3;
const EM_EXLIMITTEXT: u32 = 0x0435;
const EM_SETBKGNDCOLOR: u32 = 0x0443;
const EM_SETCHARFORMAT: u32 = 0x0444;
const EM_SETEVENTMASK: u32 = 0x0445;
const EM_SETTEXTMODE: u32 = 0x0459;
const EC_LEFTMARGIN: usize = 0x0001;
const EC_RIGHTMARGIN: usize = 0x0002;
const TM_PLAINTEXT: usize = 1;
const EN_CHANGE: u16 = 0x0300;
const ENM_CHANGE: usize = 0x0000_0001;
const SCF_ALL: usize = 0x0004;
const CFM_COLOR: u32 = 0x4000_0000;
const CFM_FACE: u32 = 0x2000_0000;
const CFM_SIZE: u32 = 0x8000_0000;

const TRANSPARENT: i32 = 1;
const DT_LEFT: u32 = 0x0000;
const DT_CENTER: u32 = 0x0001;
const DT_RIGHT: u32 = 0x0002;
const DT_VCENTER: u32 = 0x0004;
const DT_SINGLELINE: u32 = 0x0020;
const DT_END_ELLIPSIS: u32 = 0x0000_8000;
const DT_NOPREFIX: u32 = 0x0000_0800;
const CLEARTYPE_QUALITY: u32 = 5;
const FW_NORMAL: i32 = 400;
const FW_BOLD: i32 = 700;
const PS_SOLID: i32 = 0;

const fn rgb(r: u8, g: u8, b: u8) -> u32 {
    (r as u32) | ((g as u32) << 8) | ((b as u32) << 16)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ScratchPalette {
    is_light: bool,
    bg: u32,
    header: u32,
    border: u32,
    text: u32,
    muted: u32,
    accent: u32,
    green: u32,
    coral: u32,
    pill: u32,
    pill_hover: u32,
}

fn is_system_theme(theme_name: &str) -> bool {
    matches!(
        theme_name.trim().to_ascii_lowercase().as_str(),
        "system" | "native" | "windows" | "slate"
    )
}

fn scratch_palette_for_theme(theme_name: &str) -> ScratchPalette {
    match theme_name.trim().to_ascii_lowercase().as_str() {
        "system" | "native" | "windows" | "slate" => {
            use rustwin_vram::win_visual::*;
            let vis = cached_win_visual();
            if vis.apps_light {
                ScratchPalette {
                    is_light: true,
                    bg: WIN_LIGHT_SURFACE,
                    header: WIN_LIGHT_BG,
                    border: WIN_LIGHT_BORDER,
                    text: WIN_LIGHT_TEXT,
                    muted: WIN_LIGHT_MUTED,
                    accent: vis.accent_on_light,
                    green: rgb(15, 123, 15),
                    coral: rgb(196, 43, 28),
                    pill: WIN_LIGHT_SURFACE_ALT,
                    pill_hover: WIN_LIGHT_HOVER,
                }
            } else {
                ScratchPalette {
                    is_light: false,
                    bg: WIN_DARK_BG,
                    header: WIN_DARK_SURFACE,
                    border: WIN_DARK_BORDER,
                    text: WIN_DARK_TEXT,
                    muted: WIN_DARK_MUTED,
                    accent: vis.accent_on_dark,
                    green: rgb(108, 203, 95),
                    coral: rgb(255, 153, 164),
                    pill: WIN_DARK_SURFACE_ALT,
                    pill_hover: WIN_DARK_HOVER,
                }
            }
        }
        "daylight-studio" | "daylight" | "light" => ScratchPalette {
            is_light: true,
            bg: rgb(246, 247, 251),
            header: rgb(255, 255, 255),
            border: rgb(203, 213, 225),
            text: rgb(17, 24, 39),
            muted: rgb(71, 85, 105),
            accent: rgb(180, 83, 9),
            green: rgb(21, 128, 61),
            coral: rgb(185, 28, 28),
            pill: rgb(234, 239, 247),
            pill_hover: rgb(222, 230, 242),
        },
        "nebula-glass" => ScratchPalette {
            is_light: false,
            bg: rgb(9, 11, 26),
            header: rgb(19, 23, 43),
            border: rgb(46, 55, 96),
            text: rgb(243, 245, 255),
            muted: rgb(158, 168, 202),
            accent: rgb(167, 123, 255),
            green: rgb(59, 227, 138),
            coral: rgb(255, 107, 122),
            pill: rgb(26, 31, 58),
            pill_hover: rgb(38, 46, 84),
        },
        "orbital-cockpit" => ScratchPalette {
            is_light: false,
            bg: rgb(11, 16, 24),
            header: rgb(18, 26, 38),
            border: rgb(39, 57, 82),
            text: rgb(239, 246, 255),
            muted: rgb(148, 168, 194),
            accent: rgb(56, 189, 248),
            green: rgb(45, 212, 143),
            coral: rgb(248, 113, 113),
            pill: rgb(22, 33, 49),
            pill_hover: rgb(31, 46, 68),
        },
        "luminous-studio" => ScratchPalette {
            is_light: false,
            bg: rgb(10, 11, 16),
            header: rgb(18, 20, 27),
            border: rgb(41, 47, 63),
            text: rgb(248, 250, 252),
            muted: rgb(156, 163, 184),
            accent: rgb(255, 138, 76),
            green: rgb(74, 222, 128),
            coral: rgb(251, 90, 101),
            pill: rgb(24, 27, 36),
            pill_hover: rgb(35, 40, 54),
        },
        _ => ScratchPalette {
            is_light: false,
            bg: 0x0012_0D0A,
            header: 0x001D_1612,
            border: 0x0042_3228,
            text: 0x00FA_F7F4,
            muted: 0x00BC_A89B,
            accent: 0x0023_A6F5,
            green: 0x008C_E038,
            coral: 0x004C_5DF4,
            pill: 0x002A_201A,
            pill_hover: 0x003B_2D24,
        },
    }
}

fn read_scratch_theme_name() -> String {
    let raw = fs::read_to_string(rustwin_vram::paths::data_dir().join("display-comfort.toml"))
        .unwrap_or_default();
    raw.lines()
        .find_map(|l| {
            let t = l.split('#').next().unwrap_or("").trim();
            let (k, v) = t.split_once('=')?;
            (k.trim() == "ui_theme").then(|| v.trim().trim_matches('"').to_string())
        })
        .unwrap_or_else(|| "solar-forge".into())
}

fn load_scratch_palette() -> (ScratchPalette, bool) {
    let theme_name = read_scratch_theme_name();
    (scratch_palette_for_theme(&theme_name), is_system_theme(&theme_name))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeaderBtn {
    Pin,
    Close,
}

#[repr(C)]
struct TrackMouseEvent {
    cb_size: u32,
    dw_flags: u32,
    hwnd_track: isize,
    dw_hover_time: u32,
}

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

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

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetModuleHandleW(lpModuleName: *const u16) -> isize;
    fn LoadLibraryExW(lpLibFileName: *const u16, hFile: isize, dwFlags: u32) -> isize;
    fn CreateMutexW(
        lpMutexAttributes: *const c_void,
        bInitialOwner: i32,
        lpName: *const u16,
    ) -> isize;
    fn GetLastError() -> u32;
    fn CloseHandle(hObject: isize) -> i32;
    fn MoveFileExW(lpExistingFileName: *const u16, lpNewFileName: *const u16, dwFlags: u32) -> i32;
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
    fn IsWindowVisible(hWnd: isize) -> i32;
    fn UpdateWindow(hWnd: isize) -> i32;
    fn DestroyWindow(hWnd: isize) -> i32;
    fn PostQuitMessage(nExitCode: i32);
    fn PostMessageW(hWnd: isize, msg: u32, wParam: usize, lParam: isize) -> i32;
    fn SendMessageW(hWnd: isize, msg: u32, wParam: usize, lParam: isize) -> isize;
    fn GetMessageW(lpMsg: *mut Msg, hWnd: isize, wMsgFilterMin: u32, wMsgFilterMax: u32) -> i32;
    fn TranslateMessage(lpMsg: *const Msg) -> i32;
    fn DispatchMessageW(lpMsg: *const Msg) -> isize;
    fn InvalidateRect(hWnd: isize, lpRect: *const Rect, bErase: i32) -> i32;
    fn BeginPaint(hWnd: isize, lpPaint: *mut PaintStruct) -> isize;
    fn EndPaint(hWnd: isize, lpPaint: *const PaintStruct) -> i32;
    fn LoadCursorW(hInstance: isize, lpCursorName: *const u16) -> isize;
    fn SetCursor(hCursor: isize) -> isize;
    fn TrackMouseEvent(lpEventTrack: *mut TrackMouseEvent) -> i32;
    fn GetCursorPos(lpPoint: *mut Point) -> i32;
    fn ScreenToClient(hWnd: isize, lpPoint: *mut Point) -> i32;
    fn MonitorFromPoint(pt: Point, dwFlags: u32) -> isize;
    fn GetMonitorInfoW(hMonitor: isize, lpmi: *mut MonitorInfo) -> i32;
    fn GetClientRect(hWnd: isize, lpRect: *mut Rect) -> i32;
    fn MoveWindow(hWnd: isize, x: i32, y: i32, w: i32, h: i32, repaint: i32) -> i32;
    fn SetWindowPos(
        hWnd: isize,
        hWndInsertAfter: isize,
        x: i32,
        y: i32,
        cx: i32,
        cy: i32,
        uFlags: u32,
    ) -> i32;
    fn SetWindowLongPtrW(hWnd: isize, nIndex: i32, dwNewLong: isize) -> isize;
    fn GetWindowLongPtrW(hWnd: isize, nIndex: i32) -> isize;
    fn GetForegroundWindow() -> isize;
    fn SetForegroundWindow(hWnd: isize) -> i32;
    fn SetFocus(hWnd: isize) -> isize;
    fn GetWindowThreadProcessId(hWnd: isize, lpdwProcessId: *mut u32) -> u32;
    fn AttachThreadInput(idAttach: u32, idAttachTo: u32, fAttach: i32) -> i32;
    fn GetKeyState(nVirtKey: i32) -> i16;
    fn SetTimer(hWnd: isize, nIDEvent: usize, uElapse: u32, lpTimerFunc: *const c_void) -> usize;
    fn KillTimer(hWnd: isize, uIDEvent: usize) -> i32;
    fn FillRect(hDC: isize, lprc: *const Rect, hbr: isize) -> i32;
    fn FrameRect(hDC: isize, lprc: *const Rect, hbr: isize) -> i32;
    fn DrawTextW(hdc: isize, lpchText: *const u16, cchText: i32, lprc: *mut Rect, format: u32) -> i32;
}

#[link(name = "gdi32")]
unsafe extern "system" {
    fn SelectObject(hdc: isize, h: isize) -> isize;
    fn DeleteObject(ho: isize) -> i32;
    fn CreateSolidBrush(color: u32) -> isize;
    fn CreatePen(iStyle: i32, cWidth: i32, color: u32) -> isize;
    fn RoundRect(hdc: isize, left: i32, top: i32, right: i32, bottom: i32, w: i32, h: i32) -> i32;
    fn MoveToEx(hdc: isize, x: i32, y: i32, lppt: *mut Point) -> i32;
    fn LineTo(hdc: isize, x: i32, y: i32) -> i32;
    fn SetBkMode(hdc: isize, mode: i32) -> i32;
    fn SetBkColor(hdc: isize, color: u32) -> u32;
    fn SetTextColor(hdc: isize, color: u32) -> u32;
    fn CreateFontW(
        cHeight: i32, cWidth: i32, cEscapement: i32, cOrientation: i32, cWeight: i32,
        bItalic: u32, bUnderline: u32, bStrikeOut: u32, iCharSet: u32,
        iOutPrecision: u32, iClipPrecision: u32, iQuality: u32, iPitchAndFamily: u32,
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

#[link(name = "uxtheme")]
unsafe extern "system" {
    fn SetWindowTheme(hwnd: isize, pszSubAppName: *const u16, pszSubIdList: *const u16) -> i32;
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

/// 3-state toggle decision for `rustwin-palette --note`:
/// - hidden -> `ShowAndFocus`
/// - visible unfocused -> `Focus`
/// - visible focused -> `FlushAndHide`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToggleAction {
    ShowAndFocus,
    Focus,
    FlushAndHide,
}

pub fn decide_toggle_action(visible: bool, focused: bool) -> ToggleAction {
    if !visible {
        ToggleAction::ShowAndFocus
    } else if !focused {
        ToggleAction::Focus
    } else {
        ToggleAction::FlushAndHide
    }
}

/// Normalizes RichEdit line endings (`\r\n` / `\r`) cleanly into UTF-8 LF (`\n`).
pub fn normalize_richedit_text(raw: &str) -> String {
    raw.replace("\r\n", "\n").replace('\r', "\n")
}

/// Atomically writes UTF-8 `content` to `target` using a same-directory temp file, `sync_all()`,
/// and `MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)`.
/// Rejects NTFS reparse points / junctions and NEVER silently discards edits on failure.
pub fn write_scratch_atomic(target: &Path, content: &str) -> Result<(), String> {
    if !rustwin_vram::paths::has_no_reparse_in_chain(target) {
        return Err("refused save through reparse point".into());
    }
    let parent = target
        .parent()
        .ok_or_else(|| "scratchpad target has no parent directory".to_string())?;
    fs::create_dir_all(parent).map_err(|e| format!("mkdir failed: {e}"))?;
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let fname = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "scratch.md".into());
    let tmp = parent.join(format!(".{fname}.{}.{seq}.tmp", std::process::id()));
    {
        let mut f = File::create(&tmp).map_err(|e| format!("create tmp: {e}"))?;
        f.write_all(content.as_bytes())
            .map_err(|e| format!("write tmp: {e}"))?;
        f.sync_all().map_err(|e| format!("sync tmp: {e}"))?;
    }
    let src_w = to_wide_nul(&tmp.to_string_lossy());
    let dst_w = to_wide_nul(&target.to_string_lossy());
    let ok = unsafe {
        MoveFileExW(
            src_w.as_ptr(),
            dst_w.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        ) != 0
    };
    if !ok {
        let err = unsafe { GetLastError() };
        let _ = fs::remove_file(&tmp);
        return Err(format!("atomic replace failed (err={err})"));
    }
    Ok(())
}

/// Outcome of loading an existing scratchpad file on startup.
///
/// Only `NotFound` or valid UTF-8 `Loaded` permits saving back to disk. Any non-UTF-8 file,
/// reparse point, permission error, or other read error produces `BlockedReadOnly` so the
/// scratchpad never silently loads an empty buffer and overwrites the user's file on close.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScratchLoadOutcome {
    NotFound,
    Loaded(String),
    BlockedReadOnly(String),
}

/// Fail-closed scratchpad loader: refuses to treat non-UTF-8 or unreadable files as empty.
pub fn load_scratch_checked(target: &Path) -> ScratchLoadOutcome {
    if !rustwin_vram::paths::has_no_reparse_in_chain(target) {
        return ScratchLoadOutcome::BlockedReadOnly("refused load through reparse point".into());
    }
    match fs::read(target) {
        Ok(bytes) => match String::from_utf8(bytes) {
            Ok(text) => ScratchLoadOutcome::Loaded(text),
            Err(_) => ScratchLoadOutcome::BlockedReadOnly(
                "file is not valid UTF-8 (read-only to prevent overwrite)".into(),
            ),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => ScratchLoadOutcome::NotFound,
        Err(e) => ScratchLoadOutcome::BlockedReadOnly(format!("unreadable file ({:?}): {e}", e.kind())),
    }
}

/// Guarded scratchpad save: refuses to overwrite `target` when `read_only_blocked` is active.
pub fn save_scratch_guarded(
    target: &Path,
    content: &str,
    read_only_blocked: bool,
) -> Result<(), String> {
    if read_only_blocked {
        return Err("refused overwrite: scratchpad is read-only after load error".into());
    }
    write_scratch_atomic(target, content)
}

/// Window close/hide gate: returns `true` only when flushing succeeded (never discard edits on error).
pub fn can_close_after_flush(flush_succeeded: bool) -> bool {
    flush_succeeded
}

fn scratch_border_inset(is_win11: bool) -> i32 {
    if is_win11 { 0 } else { 1 }
}

struct ScratchState {
    path: PathBuf,
    editor: isize,
    is_richedit: bool,
    dpi: i32,
    pal: ScratchPalette,
    is_system_theme: bool,
    ru: bool,
    topmost: bool,
    dirty: bool,
    loading: bool,
    read_only_blocked: bool,
    save_error: Option<String>,
    hover_btn: Option<HeaderBtn>,
    tracking_mouse: bool,
    font_title: isize,
    font_btn: isize,
    font_editor: isize,
    brush_bg: isize,
}

impl ScratchState {
    fn scale(&self, px: i32) -> i32 {
        (px * self.dpi + 48) / 96
    }

    fn header_h(&self) -> i32 {
        self.scale(BASE_HEADER_H)
    }

    fn pin_btn_rect(&self, client_w: i32) -> Rect {
        let hh = self.header_h();
        let bw = self.scale(if self.ru { 66 } else { 48 });
        let bh = self.scale(22);
        let close_w = self.scale(28);
        let pad = self.scale(8);
        let right = client_w - pad - close_w - self.scale(6);
        let top = (hh - bh) / 2;
        Rect {
            left: right - bw,
            top,
            right,
            bottom: top + bh,
        }
    }

    fn close_btn_rect(&self, client_w: i32) -> Rect {
        let hh = self.header_h();
        let bw = self.scale(28);
        let bh = self.scale(22);
        let pad = self.scale(8);
        let right = client_w - pad;
        let top = (hh - bh) / 2;
        Rect {
            left: right - bw,
            top,
            right,
            bottom: top + bh,
        }
    }

    fn rebuild_fonts(&mut self, dpi: i32) {
        self.destroy_fonts();
        self.dpi = dpi.max(96);
        let ui = to_wide_nul(rustwin_vram::nt_basis::ui_font_fallback());
        let mono = to_wide_nul(rustwin_vram::nt_basis::mono_font_fallback());
        unsafe {
            self.font_title = CreateFontW(
                -((13 * self.dpi + 48) / 96),
                0,
                0,
                0,
                FW_BOLD,
                0,
                0,
                0,
                1,
                0,
                0,
                CLEARTYPE_QUALITY,
                0,
                ui.as_ptr(),
            );
            self.font_btn = CreateFontW(
                -((11 * self.dpi + 48) / 96),
                0,
                0,
                0,
                FW_NORMAL,
                0,
                0,
                0,
                1,
                0,
                0,
                CLEARTYPE_QUALITY,
                0,
                mono.as_ptr(),
            );
            self.font_editor = CreateFontW(
                -((14 * self.dpi + 48) / 96),
                0,
                0,
                0,
                FW_NORMAL,
                0,
                0,
                0,
                1,
                0,
                0,
                CLEARTYPE_QUALITY,
                0,
                mono.as_ptr(),
            );
        }
    }

    fn destroy_fonts(&mut self) {
        unsafe {
            for f in [&mut self.font_title, &mut self.font_btn, &mut self.font_editor] {
                if *f != 0 {
                    let _ = DeleteObject(*f);
                    *f = 0;
                }
            }
        }
    }
}

impl Drop for ScratchState {
    fn drop(&mut self) {
        self.destroy_fonts();
        if self.brush_bg != 0 {
            unsafe {
                let _ = DeleteObject(self.brush_bg);
            }
            self.brush_bg = 0;
        }
    }
}

fn pt_in_rect(rc: Rect, x: i32, y: i32) -> bool {
    x >= rc.left && x < rc.right && y >= rc.top && y < rc.bottom
}

fn read_editor_text(editor: isize) -> String {
    if editor == 0 {
        return String::new();
    }
    unsafe {
        let len = SendMessageW(editor, WM_GETTEXTLENGTH, 0, 0);
        if len <= 0 {
            return String::new();
        }
        let cap = (len as usize).min(16 * 1024 * 1024) + 1;
        let mut buf = vec![0u16; cap];
        let copied = SendMessageW(editor, WM_GETTEXT, cap, buf.as_mut_ptr() as isize);
        if copied <= 0 {
            return String::new();
        }
        let raw = String::from_utf16_lossy(&buf[..(copied as usize).min(buf.len())]);
        normalize_richedit_text(&raw)
    }
}

fn configure_editor_style(editor: isize, is_richedit: bool, font_editor: isize, pal: ScratchPalette) {
    if editor == 0 {
        return;
    }
    unsafe {
        let scroll_theme = to_wide_nul(if pal.is_light {
            "Explorer"
        } else {
            "DarkMode_Explorer"
        });
        let _ = SetWindowTheme(editor, scroll_theme.as_ptr(), null());
        let margin_lparam = ((10isize) << 16) | 10isize;
        if is_richedit {
            let _ = SendMessageW(editor, EM_SETTEXTMODE, TM_PLAINTEXT, 0);
            let _ = SendMessageW(editor, EM_EXLIMITTEXT, 0, 16 * 1024 * 1024);
            let _ = SendMessageW(editor, EM_SETBKGNDCOLOR, 0, pal.bg as isize);
            let _ = SendMessageW(editor, EM_SETEVENTMASK, 0, ENM_CHANGE as isize);
            let _ = SendMessageW(
                editor,
                EM_SETMARGINS,
                EC_LEFTMARGIN | EC_RIGHTMARGIN,
                margin_lparam,
            );

            let mut cf: CharFormatW = zeroed();
            cf.cb_size = size_of::<CharFormatW>() as u32;
            cf.dw_mask = CFM_COLOR | CFM_FACE | CFM_SIZE;
            cf.y_height = 210; // 10.5 pt in twips
            cf.cr_text_color = pal.text;
            let face = to_wide_nul(rustwin_vram::nt_basis::mono_font_fallback());
            let n = face.len().min(cf.sz_face_name.len());
            cf.sz_face_name[..n].copy_from_slice(&face[..n]);
            let _ = SendMessageW(editor, EM_SETCHARFORMAT, SCF_ALL, (&raw const cf) as isize);
        } else {
            let _ = SendMessageW(editor, EM_SETLIMITTEXT, 16 * 1024 * 1024, 0);
            let _ = SendMessageW(
                editor,
                EM_SETMARGINS,
                EC_LEFTMARGIN | EC_RIGHTMARGIN,
                margin_lparam,
            );
            if font_editor != 0 {
                let _ = SendMessageW(editor, WM_SETFONT, font_editor as usize, 1);
            }
        }
    }
}

fn focus_scratchpad_window(hwnd: isize, editor: isize) {
    unsafe {
        let fg = GetForegroundWindow();
        let cur_tid = GetCurrentThreadId();
        let mut fg_pid = 0u32;
        let fg_tid = if fg != 0 {
            GetWindowThreadProcessId(fg, &mut fg_pid)
        } else {
            0
        };
        let attached =
            fg_tid != 0 && fg_tid != cur_tid && AttachThreadInput(cur_tid, fg_tid, 1) != 0;
        let _ = ShowWindow(hwnd, SW_SHOW);
        let _ = SetForegroundWindow(hwnd);
        if editor != 0 {
            let _ = SetFocus(editor);
        } else {
            let _ = SetFocus(hwnd);
        }
        if attached {
            let _ = AttachThreadInput(cur_tid, fg_tid, 0);
        }
    }
}

/// Flushes dirty text to disk WITHOUT holding any `RefCell` borrow across `SendMessageW` or disk I/O!
/// Refuses to overwrite the file when `read_only_blocked` is set after a non-UTF-8/unreadable load error.
fn flush_if_dirty(hwnd: isize, cell: &RefCell<ScratchState>, force: bool) -> bool {
    let snap = cell
        .try_borrow()
        .ok()
        .map(|st| (st.dirty, st.read_only_blocked, st.editor, st.path.clone()));
    let Some((dirty, read_only_blocked, editor, path)) = snap else {
        return false;
    };
    if read_only_blocked {
        if dirty || force {
            if let Ok(mut st) = cell.try_borrow_mut() {
                st.dirty = false;
                if st.save_error.is_none() {
                    st.save_error = Some(
                        "refused overwrite: scratchpad is read-only after load error".into(),
                    );
                }
            }
            unsafe {
                let _ = InvalidateRect(hwnd, null(), 0);
            }
            return false;
        }
        // No pending edits in read-only mode: allow clean close/hide without touching disk.
        return true;
    }
    if !dirty && !force {
        return true;
    }
    let text = read_editor_text(editor);
    match save_scratch_guarded(&path, &text, false) {
        Ok(()) => {
            if let Ok(mut st) = cell.try_borrow_mut() {
                st.dirty = false;
                st.save_error = None;
            }
            unsafe {
                let _ = InvalidateRect(hwnd, null(), 0);
            }
            true
        }
        Err(e) => {
            // NEVER silently discard edits on failure: retain dirty = true and surface error!
            if let Ok(mut st) = cell.try_borrow_mut() {
                st.dirty = true;
                st.save_error = Some(e);
            }
            unsafe {
                let _ = InvalidateRect(hwnd, null(), 0);
            }
            false
        }
    }
}

fn paint_header(hwnd: isize, st: &ScratchState) {
    let pal = st.pal;
    let ru = st.ru;
    unsafe {
        let mut ps: PaintStruct = zeroed();
        let hdc = BeginPaint(hwnd, &mut ps);
        if hdc == 0 {
            return;
        }
        let mut crc = Rect::default();
        let _ = GetClientRect(hwnd, &mut crc);
        let cw = (crc.right - crc.left).max(1);
        let hh = st.header_h();

        let br_hdr = CreateSolidBrush(pal.header);
        let br_bg = CreateSolidBrush(pal.bg);
        let br_pill = CreateSolidBrush(pal.pill);
        let br_pill_hov = CreateSolidBrush(pal.pill_hover);
        let pen_border = CreatePen(PS_SOLID, 1, pal.border);
        let pen_pin = CreatePen(
            PS_SOLID,
            1,
            if st.topmost || st.hover_btn == Some(HeaderBtn::Pin) {
                pal.accent
            } else {
                pal.border
            },
        );
        let pen_close = CreatePen(
            PS_SOLID,
            1,
            if st.hover_btn == Some(HeaderBtn::Close) {
                pal.coral
            } else {
                pal.border
            },
        );

        let hdr_rc = Rect { left: 0, top: 0, right: cw, bottom: hh };
        let _ = FillRect(hdc, &hdr_rc, br_hdr);
        let body_rc = Rect { left: 0, top: hh, right: cw, bottom: crc.bottom };
        let _ = FillRect(hdc, &body_rc, br_bg);

        let old_p = SelectObject(hdc, pen_border);
        let _ = MoveToEx(hdc, 0, hh - 1, null_mut());
        let _ = LineTo(hdc, cw, hh - 1);
        let _ = SelectObject(hdc, old_p);

        SetBkMode(hdc, TRANSPARENT);
        let pad = st.scale(10);
        let pin_rc = st.pin_btn_rect(cw);
        let close_rc = st.close_btn_rect(cw);
        let status_w_px = st.scale(if ru { 132 } else { 96 });

        // Title
        let old_f = SelectObject(hdc, st.font_title);
        SetTextColor(hdc, if st.save_error.is_some() { pal.coral } else { pal.text });
        let app_name = if ru { "Быстрые заметки" } else { "Quick Notes" };
        let title_owned = match &st.save_error {
            Some(err) => format!("{app_name} · {err}"),
            None => format!("{app_name} · scratch.md"),
        };
        let title_w = to_wide_nul(&title_owned);
        let mut t_rc = Rect {
            left: pad,
            top: 0,
            right: (pin_rc.left - status_w_px - st.scale(8)).max(pad + 60),
            bottom: hh,
        };
        let _ = DrawTextW(
            hdc,
            title_w.as_ptr(),
            (title_w.len().saturating_sub(1)) as i32,
            &mut t_rc,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX,
        );

        // Save status badge
        let _ = SelectObject(hdc, st.font_btn);
        let (status_txt, status_col) = if st.read_only_blocked {
            (if ru { "Только чтение!" } else { "Read-Only!" }, pal.coral)
        } else if st.save_error.is_some() {
            (if ru { "Ошибка сохранения!" } else { "Save Error!" }, pal.coral)
        } else if st.dirty {
            (if ru { "Редактирование…" } else { "Editing…" }, pal.accent)
        } else {
            (if ru { "Сохранено" } else { "Saved" }, pal.green)
        };
        SetTextColor(hdc, status_col);
        let status_w = to_wide_nul(status_txt);
        let mut s_rc = Rect {
            left: (pin_rc.left - status_w_px).max(pad),
            top: 0,
            right: pin_rc.left - st.scale(8),
            bottom: hh,
        };
        let _ = DrawTextW(
            hdc,
            status_w.as_ptr(),
            (status_w.len().saturating_sub(1)) as i32,
            &mut s_rc,
            DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX,
        );

        // [Поверх / Pin] button
        let pin_hov = st.hover_btn == Some(HeaderBtn::Pin);
        let old_b = SelectObject(hdc, if pin_hov { br_pill_hov } else { br_pill });
        let old_p = SelectObject(hdc, pen_pin);
        let _ = RoundRect(hdc, pin_rc.left, pin_rc.top, pin_rc.right, pin_rc.bottom, 6, 6);
        SetTextColor(
            hdc,
            if st.topmost {
                pal.accent
            } else if pin_hov {
                pal.text
            } else {
                pal.muted
            },
        );
        let pin_lbl = match (ru, st.topmost) {
            (true, true) => "Поверх*",
            (true, false) => "Поверх",
            (false, true) => "Pin*",
            (false, false) => "Pin",
        };
        let pin_w = to_wide_nul(pin_lbl);
        let mut prc = pin_rc;
        let _ = DrawTextW(
            hdc,
            pin_w.as_ptr(),
            (pin_w.len().saturating_sub(1)) as i32,
            &mut prc,
            DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
        );

        // [×] hide button
        let close_hov = st.hover_btn == Some(HeaderBtn::Close);
        let _ = SelectObject(hdc, if close_hov { br_pill_hov } else { br_pill });
        let _ = SelectObject(hdc, pen_close);
        let _ = RoundRect(
            hdc,
            close_rc.left,
            close_rc.top,
            close_rc.right,
            close_rc.bottom,
            6,
            6,
        );
        SetTextColor(hdc, if close_hov { pal.coral } else { pal.muted });
        let close_w = to_wide_nul("×");
        let mut clrc = close_rc;
        let _ = DrawTextW(
            hdc,
            close_w.as_ptr(),
            (close_w.len().saturating_sub(1)) as i32,
            &mut clrc,
            DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
        );

        let _ = SelectObject(hdc, old_b);
        let _ = SelectObject(hdc, old_p);
        let _ = SelectObject(hdc, old_f);
        if !rustwin_vram::nt_basis::is_windows_11() {
            let br_rim = CreateSolidBrush(pal.accent);
            let _ = FrameRect(hdc, &crc, br_rim);
            let _ = DeleteObject(br_rim);
        }
        let _ = DeleteObject(br_hdr);
        let _ = DeleteObject(br_bg);
        let _ = DeleteObject(br_pill);
        let _ = DeleteObject(br_pill_hov);
        let _ = DeleteObject(pen_border);
        let _ = DeleteObject(pen_pin);
        let _ = DeleteObject(pen_close);
        let _ = EndPaint(hwnd, &ps);
    }
}

unsafe extern "system" fn scratch_wnd_proc(
    hwnd: isize,
    msg: u32,
    wparam: usize,
    lparam: isize,
) -> isize {
    unsafe {
        let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const RefCell<ScratchState>;
        if ptr.is_null() {
            return DefWindowProcW(hwnd, msg, wparam, lparam);
        }
        let cell = &*ptr;
        match msg {
            WM_ERASEBKGND => 1,
            WM_PAINT => {
                if let Ok(st) = cell.try_borrow() {
                    paint_header(hwnd, &st);
                } else {
                    let mut ps: PaintStruct = zeroed();
                    let _ = BeginPaint(hwnd, &mut ps);
                    let _ = EndPaint(hwnd, &ps);
                }
                0
            }
            WM_SIZE => {
                let layout = cell.try_borrow().ok().map(|st| (st.editor, st.header_h()));
                if let Some((editor, hh)) = layout
                    && editor != 0
                {
                    let inset = scratch_border_inset(rustwin_vram::nt_basis::is_windows_11());
                    let cw = (lparam & 0xFFFF) as i16 as i32;
                    let ch = ((lparam >> 16) & 0xFFFF) as i16 as i32;
                    let _ = MoveWindow(
                        editor,
                        inset,
                        hh,
                        (cw - inset * 2).max(1),
                        (ch - hh - inset).max(1),
                        1,
                    );
                }
                let _ = InvalidateRect(hwnd, null(), 0);
                0
            }
            WM_CTLCOLOREDIT | WM_CTLCOLORSTATIC => {
                if let Ok(st) = cell.try_borrow() {
                    let hdc = wparam as isize;
                    SetBkColor(hdc, st.pal.bg);
                    SetTextColor(hdc, st.pal.text);
                    return st.brush_bg;
                }
                0
            }
            WM_SETCURSOR => {
                if wparam as isize == hwnd && (lparam & 0xFFFF) == 1 {
                    let over_btn = cell.try_borrow().is_ok_and(|st| st.hover_btn.is_some());
                    let cur = if over_btn { IDC_HAND } else { IDC_ARROW };
                    let _ = SetCursor(LoadCursorW(0, cur as *const u16));
                    return 1;
                }
                DefWindowProcW(hwnd, msg, wparam, lparam)
            }
            WM_MOUSEMOVE => {
                let x = (lparam & 0xFFFF) as i16 as i32;
                let y = ((lparam >> 16) & 0xFFFF) as i16 as i32;
                let mut crc = Rect::default();
                let _ = GetClientRect(hwnd, &mut crc);
                let cw = crc.right - crc.left;
                let (need_track, changed) = if let Ok(mut st) = cell.try_borrow_mut() {
                    let track = !st.tracking_mouse;
                    if track {
                        st.tracking_mouse = true;
                    }
                    let next = if pt_in_rect(st.pin_btn_rect(cw), x, y) {
                        Some(HeaderBtn::Pin)
                    } else if pt_in_rect(st.close_btn_rect(cw), x, y) {
                        Some(HeaderBtn::Close)
                    } else {
                        None
                    };
                    let diff = next != st.hover_btn;
                    if diff {
                        st.hover_btn = next;
                    }
                    (track, diff)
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
                if changed {
                    let _ = InvalidateRect(hwnd, null(), 0);
                }
                0
            }
            WM_MOUSELEAVE => {
                let changed = if let Ok(mut st) = cell.try_borrow_mut() {
                    st.tracking_mouse = false;
                    st.hover_btn.take().is_some()
                } else {
                    false
                };
                if changed {
                    let _ = InvalidateRect(hwnd, null(), 0);
                }
                0
            }
            WM_SETFOCUS => {
                let editor = cell.try_borrow().ok().map_or(0, |st| st.editor);
                if editor != 0 {
                    let _ = SetFocus(editor);
                }
                0
            }
            WM_NCHITTEST => {
                let def = DefWindowProcW(hwnd, msg, wparam, lparam);
                if def != HTCLIENT {
                    return def;
                }
                let mut pt = Point {
                    x: (lparam & 0xFFFF) as i16 as i32,
                    y: ((lparam >> 16) & 0xFFFF) as i16 as i32,
                };
                let _ = ScreenToClient(hwnd, &mut pt);
                let mut crc = Rect::default();
                let _ = GetClientRect(hwnd, &mut crc);
                let cw = crc.right - crc.left;
                let is_caption = cell.try_borrow().ok().is_some_and(|st| {
                    pt.y >= 0
                        && pt.y < st.header_h()
                        && !pt_in_rect(st.pin_btn_rect(cw), pt.x, pt.y)
                        && !pt_in_rect(st.close_btn_rect(cw), pt.x, pt.y)
                });
                if is_caption { HTCAPTION } else { HTCLIENT }
            }
            WM_LBUTTONDOWN => {
                let x = (lparam & 0xFFFF) as i16 as i32;
                let y = ((lparam >> 16) & 0xFFFF) as i16 as i32;
                let mut crc = Rect::default();
                let _ = GetClientRect(hwnd, &mut crc);
                let cw = crc.right - crc.left;
                let hit = if let Ok(mut st) = cell.try_borrow_mut() {
                    if pt_in_rect(st.pin_btn_rect(cw), x, y) {
                        st.topmost = !st.topmost;
                        Some((true, st.topmost))
                    } else if pt_in_rect(st.close_btn_rect(cw), x, y) {
                        Some((false, false))
                    } else {
                        None
                    }
                } else {
                    None
                };
                match hit {
                    Some((true, now_topmost)) => {
                        let insert_after = if now_topmost {
                            HWND_TOPMOST
                        } else {
                            HWND_NOTOPMOST
                        };
                        let _ = SetWindowPos(
                            hwnd,
                            insert_after,
                            0,
                            0,
                            0,
                            0,
                            SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
                        );
                        let _ = InvalidateRect(hwnd, null(), 0);
                    }
                    Some((false, _)) => {
                        let _ = KillTimer(hwnd, TIMER_AUTOSAVE);
                        if can_close_after_flush(flush_if_dirty(hwnd, cell, false)) {
                            let _ = ShowWindow(hwnd, SW_HIDE);
                        }
                    }
                    None => {}
                }
                0
            }
            WM_COMMAND => {
                let ctl_id = wparam & 0xFFFF;
                let notif = ((wparam >> 16) & 0xFFFF) as u16;
                if ctl_id == ID_EDITOR && notif == EN_CHANGE {
                    let should_arm = if let Ok(mut st) = cell.try_borrow_mut() {
                        if st.loading || st.read_only_blocked {
                            false
                        } else {
                            st.dirty = true;
                            true
                        }
                    } else {
                        false
                    };
                    if should_arm {
                        let _ = SetTimer(hwnd, TIMER_AUTOSAVE, AUTOSAVE_DEBOUNCE_MS, null());
                        let _ = InvalidateRect(hwnd, null(), 0);
                    }
                }
                0
            }
            WM_TIMER if wparam == TIMER_AUTOSAVE => {
                let _ = KillTimer(hwnd, TIMER_AUTOSAVE);
                let _ = flush_if_dirty(hwnd, cell, false);
                0
            }
            WM_APP_TOGGLE_NOTE => {
                let visible = IsWindowVisible(hwnd) != 0;
                let fg = GetForegroundWindow();
                let editor = cell.try_borrow().ok().map_or(0, |st| st.editor);
                let focused = fg == hwnd || (editor != 0 && fg == editor);
                match decide_toggle_action(visible, focused) {
                    ToggleAction::ShowAndFocus | ToggleAction::Focus => {
                        focus_scratchpad_window(hwnd, editor);
                    }
                    ToggleAction::FlushAndHide => {
                        let _ = KillTimer(hwnd, TIMER_AUTOSAVE);
                        if can_close_after_flush(flush_if_dirty(hwnd, cell, false)) {
                            let _ = ShowWindow(hwnd, SW_HIDE);
                        }
                    }
                }
                0
            }
            WM_APP_FLUSH_AND_HIDE => {
                let _ = KillTimer(hwnd, TIMER_AUTOSAVE);
                if can_close_after_flush(flush_if_dirty(hwnd, cell, false)) {
                    let _ = ShowWindow(hwnd, SW_HIDE);
                }
                0
            }
            WM_APP_SAVE_NOW => {
                let _ = KillTimer(hwnd, TIMER_AUTOSAVE);
                let _ = flush_if_dirty(hwnd, cell, true);
                0
            }
            WM_SETTINGCHANGE | WM_DWMCOLORIZATIONCOLORCHANGED => {
                let _ = rustwin_vram::win_visual::refresh_win_visual();
                let updated = if let Ok(mut st) = cell.try_borrow_mut()
                    && st.is_system_theme
                {
                    let new_pal = scratch_palette_for_theme("system");
                    if new_pal != st.pal {
                        st.pal = new_pal;
                        let new_br = CreateSolidBrush(new_pal.bg);
                        let old_br = std::mem::replace(&mut st.brush_bg, new_br);
                        let prev_loading = st.loading;
                        st.loading = true;
                        Some((st.editor, st.is_richedit, st.font_editor, new_pal, old_br, prev_loading))
                    } else {
                        None
                    }
                } else {
                    None
                };
                if let Some((editor, is_richedit, font_editor, new_pal, old_br, prev_loading)) = updated {
                    if old_br != 0 {
                        let _ = DeleteObject(old_br);
                    }
                    let dark: i32 = i32::from(!new_pal.is_light);
                    let _ = DwmSetWindowAttribute(
                        hwnd,
                        DWMWA_USE_IMMERSIVE_DARK_MODE,
                        (&raw const dark).cast(),
                        size_of::<i32>() as u32,
                    );
                    let border = new_pal.accent;
                    let _ = DwmSetWindowAttribute(
                        hwnd,
                        DWMWA_BORDER_COLOR,
                        (&raw const border).cast(),
                        size_of::<u32>() as u32,
                    );
                    configure_editor_style(editor, is_richedit, font_editor, new_pal);
                    if let Ok(mut st) = cell.try_borrow_mut() {
                        st.loading = prev_loading;
                    }
                    let _ = InvalidateRect(hwnd, null(), 1);
                    if editor != 0 {
                        let _ = InvalidateRect(editor, null(), 1);
                    }
                }
                0
            }
            WM_DPICHANGED => {
                let new_dpi = ((wparam & 0xFFFF) as i32).max(96);
                let changed = if let Ok(mut st) = cell.try_borrow_mut() {
                    if new_dpi != st.dpi {
                        st.rebuild_fonts(new_dpi);
                        Some((st.editor, st.is_richedit, st.font_editor, st.header_h()))
                    } else {
                        None
                    }
                } else {
                    None
                };
                if let Some((editor, is_richedit, font_editor, hh)) = changed {
                    if lparam != 0 {
                        let r = *(lparam as *const Rect);
                        let _ = SetWindowPos(
                            hwnd,
                            0,
                            r.left,
                            r.top,
                            (r.right - r.left).max(200),
                            (r.bottom - r.top).max(160),
                            SWP_NOZORDER | SWP_NOACTIVATE,
                        );
                    }
                    let mut crc = Rect::default();
                    let _ = GetClientRect(hwnd, &mut crc);
                    if editor != 0 {
                        if !is_richedit && font_editor != 0 {
                            let _ = SendMessageW(editor, WM_SETFONT, font_editor as usize, 1);
                        }
                        let inset = scratch_border_inset(rustwin_vram::nt_basis::is_windows_11());
                        let _ = MoveWindow(
                            editor,
                            inset,
                            hh,
                            (crc.right - crc.left - inset * 2).max(1),
                            (crc.bottom - crc.top - hh - inset).max(1),
                            1,
                        );
                    }
                    let _ = InvalidateRect(hwnd, null(), 0);
                }
                0
            }
            WM_QUERYENDSESSION => {
                let _ = KillTimer(hwnd, TIMER_AUTOSAVE);
                let _ = flush_if_dirty(hwnd, cell, false);
                1
            }
            WM_ENDSESSION => {
                if wparam != 0 {
                    let _ = KillTimer(hwnd, TIMER_AUTOSAVE);
                    let _ = flush_if_dirty(hwnd, cell, false);
                }
                0
            }
            WM_CLOSE => {
                let _ = KillTimer(hwnd, TIMER_AUTOSAVE);
                if can_close_after_flush(flush_if_dirty(hwnd, cell, false)) {
                    let _ = DestroyWindow(hwnd);
                } else {
                    // Save failed: keep the window open with user's text intact and surface the error.
                    let _ = ShowWindow(hwnd, SW_SHOW);
                    let _ = InvalidateRect(hwnd, null(), 0);
                }
                0
            }
            WM_DESTROY => {
                let _ = KillTimer(hwnd, TIMER_AUTOSAVE);
                PostQuitMessage(0);
                0
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }
}

/// Runs or toggles the single-instance Floating Quick Note Scratchpad (`--note`).
pub fn run_floating_scratchpad() {
    unsafe {
        let _ = SetProcessDpiAwarenessContext(-4isize);
        let cls_w = to_wide_nul(WINDOW_CLASS);

        // Fast single-instance toggle: if already running, send 3-state toggle and exit!
        let existing = FindWindowW(cls_w.as_ptr(), null());
        if existing != 0 {
            let _ = PostMessageW(existing, WM_APP_TOGGLE_NOTE, 0, 0);
            return;
        }

        // Session mutex prevents duplicate startup on rapid double-press
        let mtx_w = to_wide_nul(MUTEX_NAME);
        let h_mtx = CreateMutexW(null(), 1, mtx_w.as_ptr());
        if h_mtx != 0 && GetLastError() == ERROR_ALREADY_EXISTS {
            let _ = CloseHandle(h_mtx);
            let existing2 = FindWindowW(cls_w.as_ptr(), null());
            if existing2 != 0 {
                let _ = PostMessageW(existing2, WM_APP_TOGGLE_NOTE, 0, 0);
            }
            return;
        }

        // Load RichEdit50W (`msftedit.dll`) strictly from System32
        let dll = to_wide_nul("msftedit.dll");
        let _ = LoadLibraryExW(dll.as_ptr(), 0, LOAD_LIBRARY_SEARCH_SYSTEM32);

        let hinst = GetModuleHandleW(null());
        let wc = WndClassExW {
            cb_size: size_of::<WndClassExW>() as u32,
            style: CS_HREDRAW | CS_VREDRAW,
            lpfn_wnd_proc: scratch_wnd_proc,
            cb_cls_extra: 0,
            cb_wnd_extra: 0,
            h_instance: hinst,
            h_icon: 0,
            h_cursor: LoadCursorW(0, IDC_ARROW as *const u16),
            hbr_background: 0,
            lpsz_menu_name: null(),
            lpsz_class_name: cls_w.as_ptr(),
            h_icon_sm: 0,
        };
        let _ = RegisterClassExW(&wc);

        // Position near top-right/center of the monitor holding the user's cursor
        let mut cur = Point::default();
        let _ = GetCursorPos(&mut cur);
        let hmon = MonitorFromPoint(cur, MONITOR_DEFAULTTONEAREST);
        let mut mi: MonitorInfo = zeroed();
        mi.cb_size = size_of::<MonitorInfo>() as u32;
        let work = if hmon != 0 && GetMonitorInfoW(hmon, &mut mi) != 0 {
            mi.rc_work
        } else {
            Rect { left: 0, top: 0, right: 1920, bottom: 1080 }
        };
        let x0 = work.right - BASE_W - 36;
        let y0 = work.top + 48;

        let (pal, is_system_theme) = load_scratch_palette();
        let ru = rustwin_vram::paths::is_ui_russian();
        let title_w = to_wide_nul(if ru {
            "RustWin Быстрые заметки"
        } else {
            "RustWin Quick Notes"
        });
        let hwnd = CreateWindowExW(
            WS_EX_TOPMOST | WS_EX_TOOLWINDOW,
            cls_w.as_ptr(),
            title_w.as_ptr(),
            WS_POPUP | WS_THICKFRAME | WS_CLIPCHILDREN,
            x0,
            y0,
            BASE_W,
            BASE_H,
            0,
            0,
            hinst,
            null(),
        );
        if hwnd == 0 {
            if h_mtx != 0 {
                let _ = CloseHandle(h_mtx);
            }
            return;
        }

        let dpi = (GetDpiForWindow(hwnd) as i32).max(96);
        let scaled_w = (BASE_W * dpi + 48) / 96;
        let scaled_h = (BASE_H * dpi + 48) / 96;
        let sx = (work.right - scaled_w - (36 * dpi / 96)).max(work.left + 8);
        let sy = (work.top + (48 * dpi / 96)).max(work.top + 8);
        let _ = MoveWindow(hwnd, sx, sy, scaled_w, scaled_h, 0);

        let dark: i32 = i32::from(!pal.is_light);
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            (&raw const dark).cast(),
            size_of::<i32>() as u32,
        );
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

        let scratch_path = rustwin_vram::paths::data_dir().join("scratch.md");
        let mut st = ScratchState {
            path: scratch_path.clone(),
            editor: 0,
            is_richedit: true,
            dpi,
            pal,
            is_system_theme,
            ru,
            topmost: true,
            dirty: false,
            loading: true,
            read_only_blocked: false,
            save_error: None,
            hover_btn: None,
            tracking_mouse: false,
            font_title: 0,
            font_btn: 0,
            font_editor: 0,
            brush_bg: CreateSolidBrush(pal.bg),
        };
        st.rebuild_fonts(dpi);
        let hh = st.header_h();
        let font_editor = st.font_editor;

        let mut crc = Rect::default();
        let _ = GetClientRect(hwnd, &mut crc);
        let inset = scratch_border_inset(rustwin_vram::nt_basis::is_windows_11());
        let ed_w = (crc.right - crc.left - inset * 2).max(1);
        let ed_h = (crc.bottom - crc.top - hh - inset).max(1);
        let edit_style = WS_CHILD
            | WS_VISIBLE
            | WS_VSCROLL
            | ES_MULTILINE
            | ES_AUTOVSCROLL
            | ES_NOHIDESEL
            | ES_WANTRETURN;
        let re_cls = to_wide_nul("RICHEDIT50W");
        let mut is_richedit = true;
        let mut editor = CreateWindowExW(
            0,
            re_cls.as_ptr(),
            null(),
            edit_style,
            inset,
            hh,
            ed_w,
            ed_h,
            hwnd,
            ID_EDITOR as isize,
            hinst,
            null(),
        );
        if editor == 0 {
            is_richedit = false;
            let edit_cls = to_wide_nul("EDIT");
            editor = CreateWindowExW(
                0,
                edit_cls.as_ptr(),
                null(),
                edit_style,
                inset,
                hh,
                ed_w,
                ed_h,
                hwnd,
                ID_EDITOR as isize,
                hinst,
                null(),
            );
        }
        st.editor = editor;
        st.is_richedit = is_richedit;

        let raw_state = Box::into_raw(Box::new(RefCell::new(st)));
        let _ = SetWindowLongPtrW(hwnd, GWLP_USERDATA, raw_state as isize);

        // Configure theme-synced plain-text RichEdit50W (or standard Win32 EDIT fallback) and load `<data_dir>\scratch.md`
        // fail-closed: never treat a non-UTF-8 or unreadable existing file as empty.
        configure_editor_style(editor, is_richedit, font_editor, pal);
        match load_scratch_checked(&scratch_path) {
            ScratchLoadOutcome::Loaded(initial) => {
                if !initial.is_empty() && editor != 0 {
                    let load_txt = if is_richedit {
                        initial
                    } else {
                        normalize_richedit_text(&initial).replace('\n', "\r\n")
                    };
                    let w_init = to_wide_nul(&load_txt);
                    let _ = SendMessageW(editor, WM_SETTEXT, 0, w_init.as_ptr() as isize);
                }
            }
            ScratchLoadOutcome::NotFound => {}
            ScratchLoadOutcome::BlockedReadOnly(err_msg) => {
                if editor != 0 {
                    let notice = if ru {
                        format!(
                            "[Защита только для чтения] Не удалось безопасно загрузить scratch.md: {err_msg}\r\n\r\nСохранение отключено, чтобы не перезаписать существующий файл."
                        )
                    } else {
                        format!(
                            "[Read-Only Protection] Failed to load scratch.md safely: {err_msg}\r\n\r\nSaving is disabled so the existing file on disk will not be overwritten."
                        )
                    };
                    let w_notice = to_wide_nul(&notice);
                    let _ = SendMessageW(editor, WM_SETTEXT, 0, w_notice.as_ptr() as isize);
                    let _ = SendMessageW(editor, EM_SETREADONLY, 1, 0);
                }
                if let Ok(mut s) = (*raw_state).try_borrow_mut() {
                    s.read_only_blocked = true;
                    s.save_error = Some(err_msg);
                }
            }
        }
        if let Ok(mut s) = (*raw_state).try_borrow_mut() {
            s.loading = false;
            s.dirty = false;
        }

        focus_scratchpad_window(hwnd, editor);
        let _ = UpdateWindow(hwnd);

        let mut msg: Msg = zeroed();
        while GetMessageW(&mut msg, 0, 0, 0) > 0 {
            // Intercept Esc (flush & hide) and Ctrl+S (instant flush) even when RichEdit has focus!
            if msg.message == WM_KEYDOWN && (msg.hwnd == hwnd || msg.hwnd == editor) {
                if msg.wparam == VK_ESCAPE {
                    let _ = PostMessageW(hwnd, WM_APP_FLUSH_AND_HIDE, 0, 0);
                    continue;
                }
                let ctrl = (GetKeyState(VK_CONTROL) as u16 & 0x8000) != 0;
                if ctrl && msg.wparam == VK_S {
                    let _ = PostMessageW(hwnd, WM_APP_SAVE_NOW, 0, 0);
                    continue;
                }
            }
            let _ = TranslateMessage(&msg);
            let _ = DispatchMessageW(&msg);
        }

        let _ = SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        let _ = Box::from_raw(raw_state);
        if h_mtx != 0 {
            let _ = CloseHandle(h_mtx);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn three_state_toggle_transitions_match_spec() {
        assert_eq!(decide_toggle_action(false, false), ToggleAction::ShowAndFocus);
        assert_eq!(decide_toggle_action(false, true), ToggleAction::ShowAndFocus);
        assert_eq!(decide_toggle_action(true, false), ToggleAction::Focus);
        assert_eq!(decide_toggle_action(true, true), ToggleAction::FlushAndHide);
    }

    #[test]
    fn atomic_scratch_save_roundtrips_utf8_and_replaces_existing() {
        let dir = std::env::temp_dir().join(format!("rw-scratch-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let file = dir.join("scratch.md");

        write_scratch_atomic(&file, "First note\nПривет мир!").expect("initial atomic save");
        assert_eq!(fs::read_to_string(&file).unwrap(), "First note\nПривет мир!");

        write_scratch_atomic(&file, "Updated note\nLine 2").expect("replace atomic save");
        assert_eq!(fs::read_to_string(&file).unwrap(), "Updated note\nLine 2");

        // Ensure no leftover .tmp files remain in directory
        let leftover_tmp = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .any(|e| e.file_name().to_string_lossy().ends_with(".tmp"));
        assert!(!leftover_tmp, "atomic save must not leave .tmp files behind");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn richedit_text_normalizer_and_abi_sizes_are_valid() {
        assert_eq!(normalize_richedit_text("a\r\nb\rc\n"), "a\nb\nc\n");
        assert_eq!(scratch_border_inset(true), 0);
        assert_eq!(scratch_border_inset(false), 1);
        assert_eq!(size_of::<CharFormatW>(), 92);
        assert_eq!(size_of::<WndClassExW>(), 80);
        assert_eq!(size_of::<MonitorInfo>(), 40);
        assert!(can_close_after_flush(true));
        assert!(!can_close_after_flush(false));
    }

    #[test]
    fn non_utf8_scratch_file_blocks_writes_and_is_never_overwritten() {
        let dir = std::env::temp_dir().join(format!("rw-scratch-nonutf8-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir temp");
        let file = dir.join("scratch.md");

        // Missing file -> NotFound (safe to create)
        assert_eq!(load_scratch_checked(&file), ScratchLoadOutcome::NotFound);

        // Non-UTF-8 (e.g. UTF-16LE / binary) file -> BlockedReadOnly and guarded save refuses overwrite!
        let original_bytes: &[u8] = &[0xFF, 0xFE, 0x48, 0x00, 0x69, 0x00];
        fs::write(&file, original_bytes).expect("write non-utf8 bytes");

        match load_scratch_checked(&file) {
            ScratchLoadOutcome::BlockedReadOnly(msg) => {
                assert!(msg.contains("UTF-8"), "unexpected message: {msg}");
            }
            other => panic!("expected BlockedReadOnly for non-UTF-8 file, got {other:?}"),
        }

        let err = save_scratch_guarded(&file, "", true)
            .expect_err("read_only_blocked must refuse overwrite");
        assert!(err.contains("read-only"), "unexpected error: {err}");
        assert_eq!(
            fs::read(&file).expect("read preserved bytes"),
            original_bytes,
            "original non-UTF-8 file bytes must remain intact"
        );

        // Valid UTF-8 file loads cleanly
        let valid_file = dir.join("valid.md");
        fs::write(&valid_file, "Hello Привет\n").expect("write valid utf8");
        assert_eq!(
            load_scratch_checked(&valid_file),
            ScratchLoadOutcome::Loaded("Hello Привет\n".into())
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn daylight_studio_and_dark_scratch_palettes_sync_properly() {
        let light = scratch_palette_for_theme("daylight-studio");
        assert!(light.is_light);
        assert_ne!(light.bg, light.text);

        let dark = scratch_palette_for_theme("solar-forge");
        assert!(!dark.is_light);
        assert_ne!(dark.bg, light.bg);
    }

    #[test]
    fn system_scratch_palette_tracks_windows_light_dark_and_live_accent() {
        use rustwin_vram::win_visual::*;
        let guard = crate::WinVisualOverrideGuard::acquire(Some((true, true, rgb(0, 120, 212))));
        let vis_light = cached_win_visual();
        for alias in ["system", "native", "windows", "slate"] {
            let p = scratch_palette_for_theme(alias);
            assert!(p.is_light, "expected light flag for {alias}");
            assert_eq!(p.bg, WIN_LIGHT_SURFACE);
            assert_eq!(p.header, WIN_LIGHT_BG);
            assert_eq!(p.accent, vis_light.accent_on_light);
        }

        guard.set(Some((false, false, rgb(16, 124, 16))));
        let vis_dark = cached_win_visual();
        let p_dark = scratch_palette_for_theme("system");
        assert!(!p_dark.is_light);
        assert_eq!(p_dark.bg, WIN_DARK_BG);
        assert_eq!(p_dark.header, WIN_DARK_SURFACE);
        assert_eq!(p_dark.accent, vis_dark.accent_on_dark);
    }
}
