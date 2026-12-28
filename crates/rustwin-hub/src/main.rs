//! `rustwin-hub` — Native Zero-VRAM Win32 Task Manager, Phone-Style Settings, Startup Manager & System Hub.
//!
//! Replaces heavy Chromium (`brave.exe --app :8777`) for Task Manager & Settings:
//! - 0.0 MiB GPU VRAM (zero-alloc cached Win32 GDI + `DC_BRUSH`/`DC_PEN` + ClearType + per-monitor DPI)
//! - Bundled OFL `Onest` + `JetBrains Mono` typography, 4 Dark themes + `Daylight Studio` light mode
//! - Live 60-second CPU/RAM/VRAM sparklines, bilingual RU/EN toggle, slim scrollbars, inline confirm
//! - Single-instance focus + cross-elevation tab switching via `ChangeWindowMessageFilterEx(WM_COPYDATA)`
//! - Non-blocking background telemetry worker joined cleanly on exit

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod about;
mod apps;
mod audio;
mod data;
mod dream_suite;
mod gdi;
mod i18n;
mod icons;
mod net_disk;
mod notifs;
mod onboarding;
mod privacy_panel;
mod subsystems;
mod theme;
mod tools_panel;
mod tooltips;

use std::cell::RefCell;
use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use data::{
    ABOVE_NORMAL_PRIORITY_CLASS, BELOW_NORMAL_PRIORITY_CLASS, CpuDeltaTracker,
    DEFAULT_NIGHT_STRENGTH, HIGH_PRIORITY_CLASS, IDLE_PRIORITY_CLASS, NORMAL_PRIORITY_CLASS,
    ProcItem, RustWinModulesState, SettingsState, SortCol, StartupRow, SystemSnapshot,
    TelemetryHistory, collect_rustwin_modules_state, collect_startup_rows, copy_text_to_clipboard,
    delete_hkcu_startup_row, ensure_rustwind_running, is_onboarding_needed, is_protected_process,
    kill_process_safe, kill_process_tree, launch_cli_elevated_hidden, lock_workstation,
    ElevatedCliError,
    mark_onboarding_done, open_file_location, open_folder_path, open_nvidia_app, open_shell_target,
    parse_dnd_policy, persist_manifest_bool_keys, read_settings_snapshot, relaunch_as_admin,
    run_cli_bg, run_cli_bg_checked, run_new_task, save_hotkeys_profile,
    set_process_priority_class, to_wide_nul, toggle_process_eco, toggle_startup_row,
};
use gdi::{
    GdiSurface, PixelCanvas, Rect, dip_px, draw_clipped_table_header, draw_info_icon,
    draw_refresh_icon, draw_round_box, draw_round_box_stroke, draw_scrollbar, draw_speaker_glyph,
    draw_text, draw_text_wrapped, draw_toggle_switch, draw_top_specular, fill_solid,
    measure_text_width, measure_wrapped_text,
};
use i18n::{Lang, ProcPriority, format_kb_bilingual, format_size_bilingual, tr};
use icons::IconCache;
use theme::{
    FontPair, Palette, UiTheme, contrasting_ink, load_private_fonts, persist_hub_theme,
    read_active_theme, refresh_windows_dwm_accent,
};
use tooltips::{
    HOVER_TIP_DELAY_MS, HOVER_TIP_TIMER_ID, TipKey, TipSafety, TipZone, clip_tips_to_rect,
    compute_tooltip_rect, paint_tooltip_overlay,
};

const HUB_CLASS_NAME: &str = "RustWinHubWndClass";
const HUB_COPYDATA_MAGIC: usize = 0x5257_4855; // "RWHU"
const HUB_COPYDATA_APPLY_PACKS_MAGIC: usize = 0x5257_4850; // "RWHP"
const HUB_COPYDATA_CHECK_UPDATES_MAGIC: usize = 0x5257_4851; // "RWHQ"
const LOOK_REVERT_TIMER_ID: usize = 2;
const LOOK_REVERT_COUNTDOWN_SECS: u8 = 15;

const WM_DESTROY: u32 = 0x0002;
const WM_SIZE: u32 = 0x0005;
const WM_ACTIVATE: u32 = 0x0006;
const WM_PAINT: u32 = 0x000F;
const WM_QUERYENDSESSION: u32 = 0x0011;
const WM_ERASEBKGND: u32 = 0x0014;
const WM_ENDSESSION: u32 = 0x0016;
const WM_SETTINGCHANGE: u32 = 0x001A;
const WM_SETCURSOR: u32 = 0x0020;
const WM_GETMINMAXINFO: u32 = 0x0024;
const SIZE_MINIMIZED: usize = 1;
const WM_COPYGLOBALDATA: u32 = 0x0049;
const WM_COPYDATA: u32 = 0x004A;
const WM_DISPLAYCHANGE: u32 = 0x007E;
const WM_SETICON: u32 = 0x0080;
const WM_KEYDOWN: u32 = 0x0100;
const WM_CHAR: u32 = 0x0102;
const WM_TIMER: u32 = 0x0113;
const WM_MOUSEMOVE: u32 = 0x0200;
const WM_LBUTTONDOWN: u32 = 0x0201;
const WM_LBUTTONUP: u32 = 0x0202;
const WM_RBUTTONUP: u32 = 0x0205;
const WM_MOUSEWHEEL: u32 = 0x020A;
const WM_CAPTURECHANGED: u32 = 0x0215;
const WM_POWERBROADCAST: u32 = 0x0218;
const WM_DROPFILES: u32 = 0x0233;
const WM_MOUSELEAVE: u32 = 0x02A3;
const WM_DPICHANGED: u32 = 0x02E0;
const WM_DWMCOLORIZATIONCOLORCHANGED: u32 = 0x0320;
const WM_APP_DATA: u32 = 0x8001;
const WM_APP_CLI_ERR: u32 = 0x8002;
const WM_APP_CACHE_DONE: u32 = 0x8003;
const WM_APP_APPS_DONE: u32 = 0x8004;
const WM_APP_NOTIFS_DONE: u32 = 0x8005;
const WM_APP_DISPLAY_CLI_DONE: u32 = 0x8006;
const WM_APP_SUBSYSTEM_DONE: u32 = 0x8007;
const WM_APP_SUBSYSTEM_MUTATION_DONE: u32 = 0x8008;
const WM_APP_PACK_QUEUE_UPDATE: u32 = 0x8009;
const WM_APP_UPDATE_STATE: u32 = 0x800A;
const WM_APP_ICONS_READY: u32 = 0x800B;
const WM_APP_LOOK_SYNC_DONE: u32 = 0x800C;
/// Message posted to `RustWinBarRightClass` to toggle Quick Settings flyout.
const BAR_WM_TOGGLE_QS: u32 = 0x8004;
/// Message posted to `RustWinBarRightClass` to trigger instant look/theme reload.
const BAR_WM_RELOAD_LOOK: u32 = 0x8005;
const RUSTWIN_CORE_KEY_PREFIX: &str = "__rustwin_core__:";
const MB_YESNO: u32 = 0x0000_0004;
const MB_ICONQUESTION: u32 = 0x0000_0020;
const MB_DEFBUTTON2: u32 = 0x0000_0100;
const IDYES: i32 = 6;
const HUB_SEARCH_MAX_CHARS: usize = 48;
const HUB_RUN_INPUT_MAX_CHARS: usize = 160;
const SMTO_BLOCK: u32 = 0x0001;
const SMTO_ABORTIFHUNG: u32 = 0x0002;
const WAIT_OBJECT_0: u32 = 0;
const HZ_REVERT_WATCHDOG_MS: u32 = 15_000;
const HZ_KEEP_EVENT_PREFIX: &str = r"Local\RustWinHzKeep_";

const MF_STRING: u32 = 0x0000_0000;
const MF_SEPARATOR: u32 = 0x0000_0800;
const TPM_RIGHTBUTTON: u32 = 0x0002;
const TPM_RETURNCMD: u32 = 0x0100;
const CTX_OPEN_LOC: u32 = 2001;
const CTX_COPY_PID: u32 = 2002;
const CTX_COPY_PATH: u32 = 2003;
const CTX_COPY_NAME: u32 = 2004;
const CTX_PRIO_HIGH: u32 = 2010;
const CTX_PRIO_ABOVE: u32 = 2011;
const CTX_PRIO_NORM: u32 = 2012;
const CTX_PRIO_BELOW: u32 = 2013;
const CTX_PRIO_ECO: u32 = 2014;
const CTX_KILL_ONE: u32 = 2020;
const CTX_KILL_TREE: u32 = 2021;
const CTX_RELAUNCH_ADMIN: u32 = 2030;
const CTX_ST_OPEN_LOC: u32 = 2040;
const CTX_ST_COPY_CMD: u32 = 2041;
const CTX_ST_TOGGLE: u32 = 2042;
const CTX_ST_DELETE: u32 = 2043;
const CTX_OVERFLOW_TAB_BASE: u32 = 2100;

const WS_OVERLAPPEDWINDOW: u32 = 0x00CF_0000;
const WS_CLIPCHILDREN: u32 = 0x0200_0000;
const CS_HREDRAW: u32 = 0x0002;
const CS_VREDRAW: u32 = 0x0001;
const SW_RESTORE: i32 = 9;
const SW_SHOW: i32 = 5;
const SWP_NOSIZE: u32 = 0x0001;
const SWP_NOMOVE: u32 = 0x0002;
const SWP_NOZORDER: u32 = 0x0004;
const SWP_FRAMECHANGED: u32 = 0x0020;
const IDC_ARROW: usize = 32512;
const IDC_HAND: usize = 32649;
const IMAGE_ICON: u32 = 1;
const DI_NORMAL: u32 = 0x0003;
const LR_LOADFROMFILE: u32 = 0x0010;
const LR_DEFAULTSIZE: u32 = 0x0040;
const DWMWA_USE_IMMERSIVE_DARK_MODE_BEFORE_20H1: u32 = 19;
const DWMWA_USE_IMMERSIVE_DARK_MODE: u32 = 20;
const DWMWA_WINDOW_CORNER_PREFERENCE: u32 = 33;
const DWMWA_BORDER_COLOR: u32 = 34;
const DWMWA_CAPTION_COLOR: u32 = 35;
const DWMWA_TEXT_COLOR: u32 = 36;
const DWMWCP_ROUND: u32 = 2;
const SPI_GETWORKAREA: u32 = 0x0030;
const GWLP_USERDATA: i32 = -21;
const NULL_BRUSH: i32 = 5;
const MSGFLT_ALLOW: u32 = 1;
const TME_LEAVE: u32 = 0x0000_0002;

const DT_LEFT: u32 = 0x0000;
const DT_CENTER: u32 = 0x0001;
const DT_RIGHT: u32 = 0x0002;
const DT_VCENTER: u32 = 0x0004;
const DT_SINGLELINE: u32 = 0x0020;
const DT_END_ELLIPSIS: u32 = 0x8000;

const VK_BACK: usize = 0x08;
const VK_TAB: usize = 0x09;
const VK_RETURN: usize = 0x0D;
const VK_SHIFT: i32 = 0x10;
const VK_ESCAPE: usize = 0x1B;
const VK_SPACE: usize = 0x20;
const VK_PRIOR: usize = 0x21;
const VK_NEXT: usize = 0x22;
const VK_UP: usize = 0x26;
const VK_DOWN: usize = 0x28;
const VK_DELETE: usize = 0x2E;
const VK_CONTROL: i32 = 0x11;
const VK_1: usize = 0x31;
const VK_8: usize = 0x38;
const VK_C: usize = 0x43;
const VK_F: usize = 0x46;
const VK_R: usize = 0x52;
const VK_V: usize = 0x56;
const VK_F1: usize = 0x70;
const VK_F5: usize = 0x74;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Point {
    x: i32,
    y: i32,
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

#[repr(C)]
struct CopyDataStruct {
    dw_data: usize,
    cb_data: u32,
    lp_data: *const u8,
}

#[repr(C)]
struct MinMaxInfo {
    pt_reserved: Point,
    pt_max_size: Point,
    pt_max_position: Point,
    pt_min_track_size: Point,
    pt_max_track_size: Point,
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

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetModuleHandleW(name: *const u16) -> isize;
    fn CreateEventW(
        lp_event_attributes: *const c_void,
        b_manual_reset: i32,
        b_initial_state: i32,
        lp_name: *const u16,
    ) -> isize;
    fn SetEvent(h_event: isize) -> i32;
    fn WaitForSingleObject(h_handle: isize, dw_milliseconds: u32) -> u32;
    fn CloseHandle(h_object: isize) -> i32;
    fn GetStdHandle(n_std_handle: u32) -> isize;
    fn AttachConsole(dw_process_id: u32) -> i32;
}

#[link(name = "user32")]
unsafe extern "system" {
    fn SetProcessDpiAwarenessContext(ctx: isize) -> i32;
    fn GetDpiForSystem() -> u32;
    fn GetDpiForWindow(hwnd: isize) -> u32;
    fn DestroyIcon(hicon: isize) -> i32;
    fn DrawIconEx(
        hdc: isize,
        x_left: i32,
        y_top: i32,
        h_icon: isize,
        cx_width: i32,
        cy_width: i32,
        i_step_if_ani_cur: u32,
        hbr_flicker_free_draw: isize,
        di_flags: u32,
    ) -> i32;
    fn SystemParametersInfoW(action: u32, param: u32, pv: *mut c_void, winini: u32) -> i32;
    fn FindWindowW(class: *const u16, title: *const u16) -> isize;
    fn SendMessageW(hwnd: isize, msg: u32, wp: usize, lp: isize) -> isize;
    fn SendMessageTimeoutW(
        hwnd: isize,
        msg: u32,
        wp: usize,
        lp: isize,
        fu_flags: u32,
        u_timeout: u32,
        lpdw_result: *mut usize,
    ) -> isize;
    fn PostMessageW(hwnd: isize, msg: u32, wp: usize, lp: isize) -> i32;
    fn MessageBoxW(hwnd: isize, text: *const u16, caption: *const u16, utype: u32) -> i32;
    fn ShowWindow(hwnd: isize, cmd: i32) -> i32;
    fn SetForegroundWindow(hwnd: isize) -> i32;
    fn SetWindowTextW(hwnd: isize, text: *const u16) -> i32;
    fn LoadCursorW(hinst: isize, name: *const u16) -> isize;
    fn SetCursor(hcursor: isize) -> isize;
    fn LoadImageW(
        hinst: isize,
        name: *const u16,
        img_type: u32,
        cx: i32,
        cy: i32,
        flags: u32,
    ) -> isize;
    fn RegisterClassExW(wc: *const WndClassExW) -> u16;
    fn CreateWindowExW(
        ex_style: u32,
        class: *const u16,
        title: *const u16,
        style: u32,
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        parent: isize,
        menu: isize,
        hinst: isize,
        param: *const c_void,
    ) -> isize;
    fn DefWindowProcW(hwnd: isize, msg: u32, wp: usize, lp: isize) -> isize;
    fn GetMessageW(msg: *mut Msg, hwnd: isize, min: u32, max: u32) -> i32;
    fn TranslateMessage(msg: *const Msg) -> i32;
    fn DispatchMessageW(msg: *const Msg) -> isize;
    fn PostQuitMessage(code: i32);
    fn BeginPaint(hwnd: isize, ps: *mut PaintStruct) -> isize;
    fn EndPaint(hwnd: isize, ps: *const PaintStruct) -> i32;
    fn InvalidateRect(hwnd: isize, rc: *const Rect, erase: i32) -> i32;
    fn GetClientRect(hwnd: isize, rc: *mut Rect) -> i32;
    fn SetWindowLongPtrW(hwnd: isize, idx: i32, val: isize) -> isize;
    fn GetWindowLongPtrW(hwnd: isize, idx: i32) -> isize;
    fn SetWindowPos(
        hwnd: isize,
        after: isize,
        x: i32,
        y: i32,
        cx: i32,
        cy: i32,
        flags: u32,
    ) -> i32;
    fn SetTimer(hwnd: isize, id: usize, elapse: u32, func: *const c_void) -> usize;
    fn KillTimer(hwnd: isize, id: usize) -> i32;
    fn SetCapture(hwnd: isize) -> isize;
    fn ReleaseCapture() -> i32;
    fn GetKeyState(vk: i32) -> i16;
    fn TrackMouseEvent(tme: *mut TrackMouseEvent) -> i32;
    fn CreatePopupMenu() -> isize;
    fn AppendMenuW(hmenu: isize, flags: u32, id: usize, text: *const u16) -> i32;
    fn TrackPopupMenu(
        hmenu: isize,
        flags: u32,
        x: i32,
        y: i32,
        reserved: i32,
        hwnd: isize,
        rect: *const c_void,
    ) -> i32;
    fn DestroyMenu(hmenu: isize) -> i32;
    fn GetCursorPos(pt: *mut Point) -> i32;
    fn ChangeWindowMessageFilterEx(
        hwnd: isize,
        message: u32,
        action: u32,
        change_filter_struct: *mut c_void,
    ) -> i32;
}

#[link(name = "gdi32")]
unsafe extern "system" {
    fn GetStockObject(idx: i32) -> isize;
    fn CreateRectRgn(x1: i32, y1: i32, x2: i32, y2: i32) -> isize;
    fn SelectClipRgn(hdc: isize, hrgn: isize) -> i32;
    fn DeleteObject(obj: isize) -> i32;
}

#[link(name = "dwmapi")]
unsafe extern "system" {
    fn DwmSetWindowAttribute(hwnd: isize, attr: u32, val: *const c_void, cb: u32) -> i32;
}

#[link(name = "shell32")]
unsafe extern "system" {
    fn DragAcceptFiles(hwnd: isize, f_accept: i32);
    fn DragQueryFileW(h_drop: isize, i_file: u32, lpsz_file: *mut u16, cch: u32) -> u32;
    fn DragFinish(h_drop: isize);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum HubTab {
    Processes = 0,
    Apps = 1,
    Notifications = 2,
    Audio = 3,
    Settings = 4,
    Startup = 5,
    System = 6,
    About = 7,
}

impl HubTab {
    fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Apps,
            2 => Self::Notifications,
            3 => Self::Audio,
            4 => Self::Settings,
            5 => Self::Startup,
            6 => Self::System,
            7 => Self::About,
            _ => Self::Processes,
        }
    }
    fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "apps" | "programs" | "uninstall" | "appwiz" | "plugins" | "modules"
            | "программы" | "плагины" | "модули" => Self::Apps,
            "notifications" | "notifs" | "notif" | "уведомления" => Self::Notifications,
            "audio" | "mixer" | "sound" | "звук" | "микшер" => Self::Audio,
            "settings" | "control" | "panel" | "настройки" | "панель" | "hw" | "hardware" => {
                Self::Settings
            }
            "startup" | "autostart" | "автозагрузка" => Self::Startup,
            "system" | "basis" | "health" | "система" => Self::System,
            "about" | "help" | "hotkeys" | "справка" | "хоткеи" => Self::About,
            _ => Self::Processes,
        }
    }
    fn next(self, backward: bool) -> Self {
        let cur = self as u8;
        let next = if backward { (cur + 7) % 8 } else { (cur + 1) % 8 };
        Self::from_u8(next)
    }
    fn slug(self) -> &'static str {
        match self {
            Self::Processes => "processes",
            Self::Apps => "apps",
            Self::Notifications => "notifications",
            Self::Audio => "audio",
            Self::Settings => "settings",
            Self::Startup => "startup",
            Self::System => "system",
            Self::About => "about",
        }
    }
}

fn header_tab_label(tab: HubTab, lang: Lang) -> &'static str {
    match tab {
        HubTab::Processes => tr(lang, "Процессы", "Processes"),
        HubTab::Apps => tr(lang, "Плагины", "Plugins"),
        HubTab::Notifications => tr(lang, "Уведомления", "Notifs"),
        HubTab::Audio => tr(lang, "Звук", "Audio"),
        HubTab::Settings => tr(lang, "Панель", "Control"),
        HubTab::Startup => tr(lang, "Автозагрузка", "Startup"),
        HubTab::System => tr(lang, "Система", "System"),
        HubTab::About => tr(lang, "Справка", "About"),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AppSortCol {
    Name,
    Size,
    Date,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SliderKind {
    Volume,
    MicVolume,
    Brightness,
    NightStrength,
    AppVolume(u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum AppsSubTab {
    #[default]
    Modules,
    DreamSuite,
    CustomPlugins,
    Installed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum SuiteStatusFilter {
    #[default]
    All,
    NotInstalled,
    Installed,
    FossOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum AppsScopeFilter {
    #[default]
    All,
    User,
    System,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ModuleToggleKind {
    Snip,
    Palette,
    Bar,
    Border,
    Pad,
    GpuShield,
}

/// Real 8-EXE RustWin OS release allowlist (every built-in Hub module launcher MUST stay inside this set).
const REAL_RUSTWIN_EXES: &[&str] = &[
    "rustwin.exe",
    "rustwind.exe",
    "rustwin-bar.exe",
    "rustwin-hub.exe",
    "rustwin-palette.exe",
    "rustwin-pad.exe",
    "rustwin-setup.exe",
    "rustwin-mcp.exe",
];

/// Canonical executable + CLI arguments for built-in RustWin OS module cards.
const fn module_launch_target(kind: ModuleToggleKind) -> Option<(&'static str, &'static [&'static str])> {
    match kind {
        ModuleToggleKind::Snip => Some(("rustwin-palette.exe", &["--snip"])),
        ModuleToggleKind::Palette => Some(("rustwin-palette.exe", &[])),
        ModuleToggleKind::Bar => Some(("rustwin-bar.exe", &[])),
        ModuleToggleKind::Pad => Some(("rustwin-pad.exe", &[])),
        ModuleToggleKind::Border | ModuleToggleKind::GpuShield => None,
    }
}

/// Wakes running `rustwin-bar` so theme/look changes propagate instantaneously across the desktop.
fn notify_bar_reload_look() {
    let cls = to_wide_nul("RustWinBarRightClass");
    unsafe {
        let hwnd = FindWindowW(cls.as_ptr(), null());
        if hwnd != 0 {
            let _ = PostMessageW(hwnd, BAR_WM_RELOAD_LOOK, 0, 0);
        }
    }
}

/// If `rustwin-bar.exe` is already active, posts `BAR_WM_TOGGLE_QS` to bring up Quick Settings
/// instead of silently exiting on the bar's single-instance mutex.
fn try_wake_running_bar() -> bool {
    let cls = to_wide_nul("RustWinBarRightClass");
    unsafe {
        let hwnd = FindWindowW(cls.as_ptr(), null());
        if hwnd != 0 {
            let _ = PostMessageW(hwnd, BAR_WM_TOGGLE_QS, 0, 0);
            return true;
        }
    }
    false
}

/// Extracts a JSON array of strings (e.g. `"actions_taken":["..."]`) safely without external crates.
fn parse_ipc_str_array(json: &str, key: &str) -> Vec<String> {
    let needle = format!("\"{key}\"");
    let Some(pos) = json.find(&needle) else {
        return Vec::new();
    };
    let rest = &json[pos + needle.len()..];
    let Some(colon) = rest.find(':') else {
        return Vec::new();
    };
    let after_colon = rest[colon + 1..].trim_start();
    if !after_colon.starts_with('[') {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut chars = after_colon[1..].chars().peekable();
    while let Some(&c) = chars.peek() {
        match c {
            ']' => break,
            '"' => {
                chars.next();
                let mut item = String::new();
                while let Some(ch) = chars.next() {
                    match ch {
                        '"' => break,
                        '\\' => match chars.next() {
                            Some('n') => item.push('\n'),
                            Some('r') => item.push('\r'),
                            Some('t') => item.push('\t'),
                            Some('"') => item.push('"'),
                            Some('\\') => item.push('\\'),
                            Some(other) => item.push(other),
                            None => break,
                        },
                        other => item.push(other),
                    }
                }
                if !item.is_empty() {
                    out.push(item);
                }
            }
            _ => {
                chars.next();
            }
        }
    }
    out
}

fn doctor_card_fallback_title(id: rustwin_vram::doctor::DoctorCardId, lang: Lang) -> &'static str {
    use rustwin_vram::doctor::DoctorCardId;
    match id {
        DoctorCardId::KeyboardInput => tr(
            lang,
            "Клавиатура, ввод и мышь (Экстренно)",
            "Keyboard, Input & Mouse (Emergency)",
        ),
        DoctorCardId::GpuWarpRam => tr(
            lang,
            "GPU, WARP и аварийная RAM",
            "GPU, WARP & Emergency RAM",
        ),
        DoctorCardId::StoreWinGet => tr(lang, "Store / WinGet", "Store / WinGet"),
        DoctorCardId::WindowsUpdate => tr(lang, "Windows Update", "Windows Update"),
        DoctorCardId::AudioBtSpooler => tr(lang, "Звук / BT / Принтер", "Audio / BT / Spooler"),
        DoctorCardId::NetworkDnsSmb => tr(lang, "Сеть / DNS / SMB", "Network / DNS / SMB"),
        DoctorCardId::WslVmmem => tr(lang, "WSL2 / Docker", "WSL2 / Docker"),
        DoctorCardId::GamingFocus => tr(lang, "Игры / MPO / Кэш", "Gaming / MPO / Cache"),
    }
}

fn doctor_card_requires_admin(id: rustwin_vram::doctor::DoctorCardId) -> bool {
    use rustwin_vram::doctor::DoctorCardId;
    matches!(
        id,
        DoctorCardId::StoreWinGet | DoctorCardId::WindowsUpdate | DoctorCardId::AudioBtSpooler
    )
}

/// User-scope Doctor cards (`wsl_vmmem`, `gaming_focus`, and non-admin `keyboard_input`)
/// mutate interactive user-session state (`HKCU`, `SPI_SETFOREGROUNDLOCKTIMEOUT`, `SendInput`)
/// and must execute directly inside Hub's interactive Medium-IL worker thread (never background
/// elevated `rustwind`, where Win32k ignores `SPI_SETFOREGROUNDLOCKTIMEOUT`).
fn doctor_card_runs_in_caller(
    id: rustwin_vram::doctor::DoctorCardId,
    requires_admin: bool,
) -> bool {
    use rustwin_vram::doctor::DoctorCardId;
    matches!(id, DoctorCardId::WslVmmem | DoctorCardId::GamingFocus)
        || (id == DoctorCardId::KeyboardInput && !requires_admin)
}

#[derive(Debug, Clone)]
enum DoctorIpcDecision {
    Completed(rustwin_vram::doctor::DoctorRepairResult),
    PendingInDaemon,
    FallbackLocal,
    FallbackUac,
}

fn is_ipc_refusal_safe_for_fallback(err_lower: &str) -> bool {
    err_lower.contains("run_in_caller")
        || err_lower.contains("unauthorized_caller")
        || err_lower.contains("admin")
        || err_lower.contains("elevat")
        || err_lower.contains("privilege")
        || err_lower.contains("unknown ipc cmd")
}

fn classify_doctor_ipc_result(
    id: rustwin_vram::doctor::DoctorCardId,
    requires_admin: bool,
    lang: Lang,
    res: Result<String, rustwin_vram::ipc::PipeClientError>,
) -> DoctorIpcDecision {
    match res {
        Ok(reply) => {
            if rustwin_vram::ipc::ipc_get_bool(&reply, "ok") == Some(true) {
                let message = rustwin_vram::ipc::ipc_get_str(&reply, "message").unwrap_or_else(|| {
                    tr(
                        lang,
                        "Ремонт успешно выполнен через Supervisor",
                        "Repair completed via Supervisor",
                    )
                    .to_string()
                });
                DoctorIpcDecision::Completed(rustwin_vram::doctor::DoctorRepairResult {
                    ok: true,
                    card_id: id.as_str().to_string(),
                    dry_run: false,
                    actions_taken: parse_ipc_str_array(&reply, "actions_taken"),
                    backup_paths: parse_ipc_str_array(&reply, "backup_paths"),
                    message,
                })
            } else {
                let err = rustwin_vram::ipc::ipc_get_str(&reply, "error")
                    .or_else(|| rustwin_vram::ipc::ipc_get_str(&reply, "message"))
                    .unwrap_or_else(|| {
                        tr(
                            lang,
                            "Supervisor вернул ошибку ремонта",
                            "Supervisor reported a repair failure",
                        )
                        .to_string()
                    });
                let low = err.to_ascii_lowercase();
                if is_ipc_refusal_safe_for_fallback(&low) {
                    if requires_admin {
                        DoctorIpcDecision::FallbackUac
                    } else {
                        DoctorIpcDecision::FallbackLocal
                    }
                } else {
                    DoctorIpcDecision::Completed(rustwin_vram::doctor::DoctorRepairResult {
                        ok: false,
                        card_id: id.as_str().to_string(),
                        dry_run: false,
                        actions_taken: parse_ipc_str_array(&reply, "actions_taken"),
                        backup_paths: parse_ipc_str_array(&reply, "backup_paths"),
                        message: err,
                    })
                }
            }
        }
        Err(rustwin_vram::ipc::PipeClientError::Offline(_)) => {
            if requires_admin {
                DoctorIpcDecision::FallbackUac
            } else {
                DoctorIpcDecision::FallbackLocal
            }
        }
        Err(rustwin_vram::ipc::PipeClientError::AfterWrite(_)) => {
            DoctorIpcDecision::PendingInDaemon
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RebootIpcDecision {
    Requested(String),
    Error(String),
    FallbackLocal,
}

fn honest_reboot_requested_msg(lang: Lang) -> String {
    tr(
        lang,
        "Запрошена перезагрузка — если другое приложение блокирует выключение, проверьте открытые окна",
        "Restart requested — if another app is blocking shutdown, check open windows",
    )
    .to_string()
}

fn classify_reboot_ipc_result(
    lang: Lang,
    res: Result<String, rustwin_vram::ipc::PipeClientError>,
) -> RebootIpcDecision {
    match res {
        Ok(j) if rustwin_vram::ipc::ipc_get_bool(&j, "ok") == Some(true) => {
            RebootIpcDecision::Requested(honest_reboot_requested_msg(lang))
        }
        Ok(j) => {
            let err = rustwin_vram::ipc::ipc_get_str(&j, "error")
                .or_else(|| rustwin_vram::ipc::ipc_get_str(&j, "message"))
                .unwrap_or_else(|| {
                    tr(lang, "Ошибка перезагрузки в Supervisor", "Supervisor reboot failed")
                        .to_string()
                });
            if is_ipc_refusal_safe_for_fallback(&err.to_ascii_lowercase()) {
                RebootIpcDecision::FallbackLocal
            } else {
                RebootIpcDecision::Error(err)
            }
        }
        Err(rustwin_vram::ipc::PipeClientError::Offline(_)) => RebootIpcDecision::FallbackLocal,
        Err(rustwin_vram::ipc::PipeClientError::AfterWrite(_)) => {
            RebootIpcDecision::Requested(honest_reboot_requested_msg(lang))
        }
    }
}

/// Pure state transition for the 1-click `Win ↔ RustWin` header theme toggle.
/// Saves any active non-`System` theme in `last_rustwin_theme` when switching to Windows Native,
/// and restores `last_rustwin_theme` (defaulting to `SolarForge`) when switching back.
pub(crate) fn compute_quick_win_theme_toggle(
    current: UiTheme,
    last_rustwin_theme: &mut UiTheme,
) -> UiTheme {
    if current == UiTheme::System {
        if *last_rustwin_theme == UiTheme::System {
            *last_rustwin_theme = UiTheme::SolarForge;
        }
        *last_rustwin_theme
    } else {
        *last_rustwin_theme = current;
        UiTheme::System
    }
}

/// Maps the target theme of the 1-click header toggle to the full-system `rustwin.exe look` argument.
pub(crate) const fn quick_win_theme_look_arg(next: UiTheme) -> &'static str {
    if matches!(next, UiTheme::System) {
        "classic"
    } else {
        "full"
    }
}

/// Returns the clear localized label for the 1-click header desktop-look toggle button.
pub(crate) fn quick_win_theme_button_label(is_win_theme: bool, lang: Lang) -> &'static str {
    if is_win_theme {
        tr(lang, "Тема: RustWin", "RustWin Look")
    } else {
        tr(lang, "Тема: Обычная Win", "Windows Look")
    }
}

/// Returns dynamic `(title, body)` tooltip copy for the 1-click desktop-look toggle button.
pub(crate) fn quick_win_theme_tooltip_copy(is_win_theme: bool, lang: Lang) -> (&'static str, &'static str) {
    if is_win_theme {
        (
            tr(lang, "Вернуть вид RustWin OS (1 клик)", "Restore RustWin Look (1 Click)"),
            tr(
                lang,
                "В 1 клик возвращает стиль Solar Forge / RustWin для Hub, панелей, обоев и Проводника (0.0 MiB VRAM).",
                "Restores Solar Forge / RustWin look across Hub, panels, wallpaper, and File Explorer in 1 click (0.0 MiB VRAM).",
            ),
        )
    } else {
        (
            tr(lang, "Обычная Windows (1 клик)", "Original Windows Look (1 Click)"),
            tr(
                lang,
                "В 1 клик переключает Hub, панели, цвета/обои Windows, классические иконки и Проводник в оригинальный вид Windows.",
                "Switches Hub, panels, Windows colors/wallpaper, classic icons, and File Explorer to the original Windows look in 1 click.",
            ),
        )
    }
}

/// Authentic Windows 11/10 Fluent corner radius (`6 DIP` cards, `4 DIP` inner controls) in
/// `UiTheme::System`, preserving sculpted RustWin corners for all Cosmic themes.
pub(crate) const fn card_radius_dip(theme: UiTheme, rustwin_dip: i32) -> i32 {
    if matches!(theme, UiTheme::System) {
        if rustwin_dip >= 9 {
            6
        } else if rustwin_dip > 4 {
            4
        } else {
            rustwin_dip
        }
    } else {
        rustwin_dip
    }
}

#[allow(clippy::too_many_arguments)]
fn paint_custom_tooltip_overlay(
    hdc: isize,
    canvas: PixelCanvas,
    viewport_w: i32,
    viewport_h: i32,
    hdr_h: i32,
    footer_h: i32,
    dpi: u32,
    lang: Lang,
    p: &Palette,
    f_sub: isize,
    f_small: isize,
    f_mono_s: isize,
    title: &str,
    body: &str,
    safety: TipSafety,
    anchor: Rect,
    pinned: bool,
    rad_dip: i32,
) -> Rect {
    let pad = dip_px(dpi, 14);
    let max_tip_w = dip_px(dpi, 344).min((viewport_w - dip_px(dpi, 24)).max(dip_px(dpi, 220)));
    let min_tip_w = dip_px(dpi, 280).min(max_tip_w);

    let title_single_w =
        measure_text_width(hdc, f_sub, title) + pad * 2 + if pinned { dip_px(dpi, 20) } else { 0 };
    let safety_txt = safety.label(lang);
    let safety_single_w = measure_text_width(hdc, f_mono_s, safety_txt) + dip_px(dpi, 18) + pad * 2;
    let tip_w = title_single_w.max(safety_single_w).clamp(min_tip_w, max_tip_w);
    let inner_w = (tip_w - pad * 2).max(120);

    let (_, title_h_raw) = measure_wrapped_text(hdc, f_sub, title, inner_w);
    let title_h = title_h_raw.max(dip_px(dpi, 18));
    let (_, body_h_raw) = measure_wrapped_text(hdc, f_small, body, inner_w);
    let body_h = body_h_raw.max(dip_px(dpi, 18));
    let pill_h = dip_px(dpi, 22);
    let gap_tb = dip_px(dpi, 6);
    let gap_bs = dip_px(dpi, 10);
    let tip_h = pad + title_h + gap_tb + body_h + gap_bs + pill_h + pad;

    let rc = compute_tooltip_rect(anchor, tip_w, tip_h, viewport_w, viewport_h, hdr_h, footer_h, dpi);
    let rad = dip_px(dpi, rad_dip);

    canvas.draw_soft_shadow(rc, dip_px(dpi, 4), dip_px(dpi, 4), 88);
    draw_round_box(hdc, rc, p.tooltip_bg, p.tooltip_border, rad);

    let title_rc = Rect::new(
        rc.left + pad,
        rc.top + pad,
        inner_w - if pinned { dip_px(dpi, 18) } else { 0 },
        title_h,
    );
    draw_text_wrapped(hdc, f_sub, p.text, title, title_rc);
    if pinned {
        draw_text(
            hdc,
            f_mono_s,
            p.muted,
            "×",
            Rect::new(rc.right - pad - dip_px(dpi, 14), rc.top + pad, dip_px(dpi, 14), dip_px(dpi, 18)),
            DT_CENTER | DT_VCENTER | DT_SINGLELINE,
        );
    }

    let body_y = rc.top + pad + title_h + gap_tb;
    let body_rc = Rect::new(rc.left + pad, body_y, inner_w, body_h + dip_px(dpi, 2));
    draw_text_wrapped(hdc, f_small, p.text_secondary, body, body_rc);

    let (pill_bg, pill_fg) = safety.colors(p);
    let pill_y = body_y + body_h + gap_bs;
    let pill_w = (measure_text_width(hdc, f_mono_s, safety_txt) + dip_px(dpi, 16)).min(inner_w);
    let pill_rc = Rect::new(rc.left + pad, pill_y, pill_w, pill_h);
    draw_round_box(hdc, pill_rc, pill_bg, pill_bg, dip_px(dpi, 4));
    draw_text(
        hdc,
        f_mono_s,
        pill_fg,
        safety_txt,
        Rect::new(
            pill_rc.left + dip_px(dpi, 6),
            pill_rc.top,
            (pill_rc.width() - dip_px(dpi, 12)).max(20),
            pill_h,
        ),
        DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
    );
    rc
}

/// Returns `true` when clicking the header `↻ Обновления` button should kick off a fresh live check.
/// Always re-checks (including from `UpToDate`, `Available`, `Launched`, `Error`, `Idle`) unless
/// a check or download is already actively in progress.
pub(crate) fn should_recheck_updates_from_header(state: &about::UpdateUiState) -> bool {
    !matches!(
        state,
        about::UpdateUiState::Checking | about::UpdateUiState::Downloading { .. }
    )
}

/// Returns `(fill_bg, border, text_fg)` for `1..=5` recommendation/necessity badges (WCAG-safe on dark & light).
fn recommendation_badge_colors(rating: u8, p: &Palette) -> (u32, u32, u32) {
    match rating {
        5 => (p.safety_green_bg, p.safety_green_fg, p.safety_green_fg),
        4 => (p.safety_info_bg, p.cyan, p.safety_info_fg),
        3 => (p.safety_info_bg, p.border, p.safety_info_fg),
        2 => (p.safety_amber_bg, p.warm, p.safety_amber_fg),
        _ => (p.track, p.border, p.muted),
    }
}

/// Localized necessity/recommendation badge label (`1..=5`) shared across built-in module cards.
fn module_recommendation_label(rating: u8, lang: Lang) -> &'static str {
    match rating {
        5 => tr(lang, "5/5 База", "5/5 Essential"),
        4 => tr(lang, "4/5 Советуем", "4/5 Recommended"),
        3 => tr(lang, "3/5 Полезно", "3/5 Useful"),
        2 => tr(lang, "2/5 По задаче", "2/5 Situational"),
        _ => tr(lang, "1/5 Профи", "1/5 Niche"),
    }
}

/// Incumbent-aware remaining pack defaults for `DreamSuite` (skips `OptionalMigration` apps such as
/// ONLYOFFICE when Microsoft Office is already detected on the machine).
pub(crate) fn smart_remaining_pack_defaults(
    pack: dream_suite::SuitePack,
    installed_ids: &HashSet<&'static str>,
    incumbents: &rustwin_vram::suite_catalog::PaidIncumbents,
) -> (Vec<&'static str>, u32) {
    let smart_ids = rustwin_vram::suite_catalog::smart_pack_defaults(pack, incumbents);
    let (raw_ids, _) = dream_suite::remaining_pack_defaults_cached(pack, installed_ids);
    let ids: Vec<&'static str> = raw_ids
        .into_iter()
        .filter(|id| smart_ids.contains(id))
        .collect();
    let mb = dream_suite::estimate_total_mb(&ids);
    (ids, mb)
}

#[derive(Debug, Clone)]
pub(crate) enum ModControl {
    Toggle(ModuleToggleKind, bool, Option<(&'static str, HitAction)>),
    ActionOnly(&'static str, bool, &'static str, HitAction),
}

#[derive(Debug, Clone)]
pub(crate) struct ModCardSpec {
    pub(crate) title: &'static str,
    pub(crate) desc: &'static str,
    pub(crate) shortcut: String,
    pub(crate) rating: u8,
    pub(crate) tip: TipKey,
    pub(crate) ctrl: ModControl,
}

#[cfg(test)]
pub(crate) const BUILTIN_MODULES_COUNT: usize = 14;

/// Builds all 14 real built-in RustWin OS module cards for `Hub → Плагины → Модули RustWin`.
pub(crate) fn build_builtin_module_cards(
    ms: &RustWinModulesState,
    gpu_on: bool,
    lang: Lang,
) -> Vec<ModCardSpec> {
    let launch_btn = |kind: ModuleToggleKind| -> Option<(&'static str, HitAction)> {
        module_launch_target(kind)
            .map(|(exe, args)| (tr(lang, "Открыть", "Open"), HitAction::LaunchModuleApp(exe, args)))
    };
    vec![
        ModCardSpec {
            title: tr(lang, "Скриншотер и редактор", "Snip & Annotate"),
            desc: tr(
                lang,
                "Мгновенный захват области экрана со стрелками, размытием, OCR и копированием в буфер.",
                "Instant screen region capture with arrows, blur redaction, OCR, and clipboard copy.",
            ),
            shortcut: ms.snip_shortcut.clone(),
            rating: 5,
            tip: TipKey::ModSnip,
            ctrl: ModControl::Toggle(
                ModuleToggleKind::Snip,
                ms.snip_annotate,
                launch_btn(ModuleToggleKind::Snip),
            ),
        },
        ModCardSpec {
            title: tr(lang, "Палитра команд и буфер", "Command Palette & Clipboard"),
            desc: tr(
                lang,
                "Быстрый запуск программ, поиск файлов, калькулятор и история буфера обмена.",
                "Fast app launcher, instant file search, calculator, and clipboard history.",
            ),
            shortcut: ms.palette_shortcut.clone(),
            rating: 5,
            tip: TipKey::ModPalette,
            ctrl: ModControl::Toggle(
                ModuleToggleKind::Palette,
                ms.palette_hotkeys,
                launch_btn(ModuleToggleKind::Palette),
            ),
        },
        ModCardSpec {
            title: tr(lang, "Плавающая панель и пульт", "Floating Bar & Quick Panel"),
            desc: tr(
                lang,
                "Компактный пульт громкости, яркости и датчиков с нулевым расходом видеопамяти.",
                "Compact zero-VRAM quick controls for volume, brightness, and live system sensors.",
            ),
            shortcut: ms.bar_shortcut.clone(),
            rating: 4,
            tip: TipKey::ModBar,
            ctrl: ModControl::Toggle(
                ModuleToggleKind::Bar,
                ms.stage_a_floating_wings,
                launch_btn(ModuleToggleKind::Bar),
            ),
        },
        ModCardSpec {
            title: tr(lang, "Подсветка активного окна", "Active Window Border"),
            desc: tr(
                lang,
                "Тонкая акцентная рамка вокруг окна в фокусе — помогает мгновенно видеть активное окно.",
                "Subtle accent frame around the focused window so you always see where keyboard focus is.",
            ),
            shortcut: tr(lang, "Авто", "Auto").to_string(),
            rating: 3,
            tip: TipKey::ModBorder,
            ctrl: ModControl::Toggle(ModuleToggleKind::Border, ms.active_border, None),
        },
        ModCardSpec {
            title: tr(lang, "Быстрый блокнот RustWin Pad", "RustWin Pad"),
            desc: tr(
                lang,
                "Сверхлёгкий нативный текстовый редактор. Переключатель привязывает .txt только для вашего профиля.",
                "Ultra-fast native text editor. The switch associates .txt files for your current user only.",
            ),
            shortcut: if ms.pad_registered {
                tr(lang, ".txt привязан", ".txt bound").to_string()
            } else {
                tr(lang, ".txt по умолч.", ".txt default").to_string()
            },
            rating: 4,
            tip: TipKey::ModPad,
            ctrl: ModControl::Toggle(
                ModuleToggleKind::Pad,
                ms.pad_registered,
                launch_btn(ModuleToggleKind::Pad),
            ),
        },
        ModCardSpec {
            title: tr(lang, "Защита от фризов GPU", "GPU Freeze Guard"),
            desc: tr(
                lang,
                "Автопилот видеопамяти: мягко освобождает VRAM от локального ИИ при запуске игр и тяжёлых 3D-задач.",
                "VRAM Autopilot: asks local AI runtimes to yield video memory when games or 3D apps start.",
            ),
            shortcut: if gpu_on {
                tr(lang, "Автопилот активен", "Autopilot active").to_string()
            } else {
                tr(lang, "Ручной режим", "Manual mode").to_string()
            },
            rating: 5,
            tip: TipKey::ModGpuShield,
            ctrl: ModControl::Toggle(ModuleToggleKind::GpuShield, gpu_on, None),
        },
        ModCardSpec {
            title: tr(lang, "ИИ-мост (MCP Server)", "AI Bridge (MCP Server)"),
            desc: tr(
                lang,
                "Локальный сервер Model Context Protocol для безопасного доступа ИИ-ассистентов к статусу ПК.",
                "Local Model Context Protocol bridge letting supported AI clients inspect PC health safely.",
            ),
            shortcut: "rustwin-mcp.exe".to_string(),
            rating: 4,
            tip: TipKey::ModMcp,
            ctrl: ModControl::ActionOnly(
                if ms.mcp_exe_present {
                    tr(lang, "Готов", "Ready")
                } else {
                    tr(lang, "Не найден", "Missing")
                },
                ms.mcp_exe_present,
                tr(lang, "Настроить MCP", "Configure MCP"),
                HitAction::SetupMcp,
            ),
        },
        ModCardSpec {
            title: tr(lang, "Защита приватности и USB", "Privacy & USB Guard"),
            desc: tr(
                lang,
                "Очистка EXIF/GPS метаданных, шредер файлов, следы проводника и защита флешек USB.",
                "Lossless EXIF/GPS stripping, file shredder, Explorer trace cleanup, and USB protection.",
            ),
            shortcut: tr(lang, "Инструменты", "Tools").to_string(),
            rating: 5,
            tip: TipKey::ModPrivacy,
            ctrl: ModControl::ActionOnly(
                tr(lang, "Доступен", "Available"),
                true,
                tr(lang, "Открыть", "Open"),
                HitAction::OpenPrivacyTools,
            ),
        },
        ModCardSpec {
            title: tr(lang, "Сборщик .exe без CMake (rustwin build)", "Zero-CMake .exe Builder"),
            desc: tr(
                lang,
                "Собирает .c, .cpp, .rs и rustbuild.toml напрямую через MSVC/Clang/Rust без CMake и vcvars64.",
                "Builds .c, .cpp, .rs and rustbuild.toml directly via MSVC/Clang/Rust without CMake or vcvars64.",
            ),
            shortcut: "rustwin build".to_string(),
            rating: 4,
            tip: TipKey::ModBuilder,
            ctrl: ModControl::ActionOnly(
                tr(lang, "Встроен", "Built-in"),
                true,
                tr(lang, "Проверить", "Check"),
                HitAction::CheckBuildToolchains,
            ),
        },
        ModCardSpec {
            title: tr(lang, "Нативные CLI-утилиты Rust", "Native Rust CLI Tools"),
            desc: tr(
                lang,
                "Встроенные rustwin hash (SHA-256), du (место на диске), find (поиск) и dev (UUID/Base64/JSON) без сторонних установок.",
                "Built-in rustwin hash (SHA-256), du (disk usage), find (fast search), and dev (UUID/Base64/JSON) with 0 external installs.",
            ),
            shortcut: "hash · du · find · dev".to_string(),
            rating: 4,
            tip: TipKey::ModNativeCli,
            ctrl: ModControl::ActionOnly(
                tr(lang, "Встроен", "Built-in"),
                true,
                tr(lang, "Открыть", "Open"),
                HitAction::OpenNativeCliTools,
            ),
        },
        ModCardSpec {
            title: tr(lang, "Доктор системы v2", "Self-Healing Doctor v2"),
            desc: tr(
                lang,
                "Обратимое лечение MS Store, Windows Update, звука, сети, WSL2 и игр в 1 клик с автобэкапом.",
                "1-click reversible fixes for MS Store, Windows Update, Audio, Network, WSL2 & Gaming.",
            ),
            shortcut: tr(lang, "Система → Доктор", "System → Doctor").to_string(),
            rating: 5,
            tip: TipKey::ModDoctor,
            ctrl: ModControl::ActionOnly(
                tr(lang, "Доступен", "Available"),
                true,
                tr(lang, "Открыть", "Open"),
                HitAction::OpenSystemSubTab(SystemSubTab::Doctor),
            ),
        },
        ModCardSpec {
            title: tr(lang, "NVMe SMART и TRIM", "NVMe SMART & TRIM"),
            desc: tr(
                lang,
                "Мониторинг износа и температуры SSD/NVMe и штатная оптимизация TRIM без сторонних программ.",
                "Disk wear & temperature monitoring plus native Windows SSD TRIM with zero bloat.",
            ),
            shortcut: tr(lang, "Система → Сеть/Диски", "System → Net/Disk").to_string(),
            rating: 5,
            tip: TipKey::ModSmartTrim,
            ctrl: ModControl::ActionOnly(
                tr(lang, "Доступен", "Available"),
                true,
                tr(lang, "Открыть", "Open"),
                HitAction::OpenSystemSubTab(SystemSubTab::NetDisk),
            ),
        },
        ModCardSpec {
            title: tr(lang, "Песочница AppContainer и AI Undo", "AppContainer Sandbox & AI Undo"),
            desc: tr(
                lang,
                "Изоляция Win32 AppContainer без лишних прав и побайтный SHA-256 откат изменений файлов.",
                "Zero-capability Win32 AppContainer isolation and SHA-256 byte-for-byte file rollback.",
            ),
            shortcut: "sandbox · undo".to_string(),
            rating: 4,
            tip: TipKey::ModSandboxUndo,
            ctrl: ModControl::ActionOnly(
                tr(lang, "Встроен", "Built-in"),
                true,
                tr(lang, "Открыть", "Open"),
                HitAction::OpenSystemToolsSection(tools_panel::ToolsSection::System),
            ),
        },
        ModCardSpec {
            title: tr(lang, "Радар, Locksmith и BSOD", "Radar, Locksmith & BSOD"),
            desc: tr(
                lang,
                "0 OpenProcess закрытие зависших окон, поиск блокировок файлов, разбор дампов BSOD и убийца портов.",
                "0 OpenProcess hung-window killer, File Locksmith, BSOD PAGEDU64 decoder & port killer.",
            ),
            shortcut: tr(lang, "Диагностика", "Diagnostics").to_string(),
            rating: 5,
            tip: TipKey::ModRadarBsod,
            ctrl: ModControl::ActionOnly(
                tr(lang, "Доступен", "Available"),
                true,
                tr(lang, "Открыть", "Open"),
                HitAction::OpenSystemToolsSection(tools_panel::ToolsSection::Diagnostics),
            ),
        },
    ]
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct CoreToolSpec {
    pub(crate) id: &'static str,
    pub(crate) name_ru: &'static str,
    pub(crate) name_en: &'static str,
    pub(crate) exe: &'static str,
    pub(crate) desc_ru: &'static str,
    pub(crate) desc_en: &'static str,
    pub(crate) btn_ru: &'static str,
    pub(crate) btn_en: &'static str,
}

/// All 8 real installed RustWin OS Core tools showcased in `Custom Plugins` and pinned at the top of `Installed`.
pub(crate) const CORE_RUSTWIN_TOOLS: [CoreToolSpec; 8] = [
    CoreToolSpec {
        id: "rustwin-hub",
        name_ru: "RustWin Hub",
        name_en: "RustWin Hub",
        exe: "rustwin-hub.exe",
        desc_ru: "Диспетчер задач, пульт Windows, каталог программ, автозагрузка и диагностика (0.0 MiB VRAM).",
        desc_en: "Task Manager, Windows control panel, app catalog, startup manager & diagnostics (0.0 MiB VRAM).",
        btn_ru: "Модули",
        btn_en: "Modules",
    },
    CoreToolSpec {
        id: "snip-palette",
        name_ru: "Snip & Palette",
        name_en: "Snip & Palette",
        exe: "rustwin-palette.exe",
        desc_ru: "Скриншотер со стрелками/размытием/OCR, палитра быстрого запуска и история буфера обмена.",
        desc_en: "Screen snip with arrows/blur/OCR, instant command palette launcher & clipboard history.",
        btn_ru: "Открыть",
        btn_en: "Open",
    },
    CoreToolSpec {
        id: "floating-bar",
        name_ru: "Floating Bar & Quick Panel",
        name_en: "Floating Bar & Quick Panel",
        exe: "rustwin-bar.exe",
        desc_ru: "Компактная плавающая панель датчиков CPU/GPU/VRAM и выдвижной пульт звука и яркости.",
        desc_en: "Compact zero-VRAM floating telemetry bar and slide-out quick controls for audio & brightness.",
        btn_ru: "Открыть",
        btn_en: "Open",
    },
    CoreToolSpec {
        id: "rustwin-pad",
        name_ru: "RustWin Pad",
        name_en: "RustWin Pad",
        exe: "rustwin-pad.exe",
        desc_ru: "Сверхлёгкий нативный текстовый блокнот Win32 для заметок, конфигов и больших логов.",
        desc_en: "Ultra-fast native Win32 notepad for notes, configs, and large logs at 0.0 MiB VRAM.",
        btn_ru: "Открыть",
        btn_en: "Open",
    },
    CoreToolSpec {
        id: "rustwin-mcp",
        name_ru: "RustWin MCP (18 tools)",
        name_en: "RustWin MCP (18 tools)",
        exe: "rustwin-mcp.exe",
        desc_ru: "Локальный ИИ-мост Model Context Protocol: безопасный доступ ассистентов к GPU, песочнице и Доктору.",
        desc_en: "Local Model Context Protocol AI bridge for safe assistant access to GPU leases, sandbox & Doctor.",
        btn_ru: "Проверить",
        btn_en: "Configure",
    },
    CoreToolSpec {
        id: "zero-cmake-builder",
        name_ru: "Zero-CMake Builder (rustwin build)",
        name_en: "Zero-CMake Builder (rustwin build)",
        exe: "rustwin.exe",
        desc_ru: "Собирает .c, .cpp, .rs и rustbuild.toml напрямую в .exe через MSVC/Clang/Rust без CMake.",
        desc_en: "Compiles .c, .cpp, .rs & rustbuild.toml straight to .exe via MSVC/Clang/Rust without CMake.",
        btn_ru: "Проверить",
        btn_en: "Check",
    },
    CoreToolSpec {
        id: "native-rust-cli",
        name_ru: "Native Rust CLI (hash/du/find/dev)",
        name_en: "Native Rust CLI (hash/du/find/dev)",
        exe: "rustwin.exe",
        desc_ru: "Встроенные консольные утилиты SHA-256, анализ диска, быстрый поиск, UUID/Base64/JSON и AI Undo.",
        desc_en: "Built-in CLI utilities for SHA-256, disk usage, fast search, UUID/Base64/JSON & AI Undo.",
        btn_ru: "Открыть",
        btn_en: "Open",
    },
    CoreToolSpec {
        id: "setup-repair",
        name_ru: "Setup & System Repair",
        name_en: "Setup & System Repair",
        exe: "rustwin-setup.exe",
        desc_ru: "Мастер установки, Доктор системы v2 и обратимый откат системных изменений RustWin.",
        desc_en: "Guided setup wizard, Doctor v2 self-healing repairs & reversible RustWin rollback.",
        btn_ru: "Открыть",
        btn_en: "Open",
    },
];

pub(crate) fn core_tool_action(spec: &CoreToolSpec) -> HitAction {
    match spec.id {
        "rustwin-hub" => HitAction::AppsSubTab(AppsSubTab::Modules),
        "snip-palette" => HitAction::LaunchModuleApp("rustwin-palette.exe", &[]),
        "floating-bar" => HitAction::LaunchModuleApp("rustwin-bar.exe", &[]),
        "rustwin-pad" => HitAction::LaunchModuleApp("rustwin-pad.exe", &[]),
        "rustwin-mcp" => HitAction::SetupMcp,
        "zero-cmake-builder" => HitAction::CheckBuildToolchains,
        "native-rust-cli" => HitAction::OpenNativeCliTools,
        _ => HitAction::OpenSystemSubTab(SystemSubTab::Doctor),
    }
}

fn probe_core_tool_sizes_kb() -> [u64; 8] {
    let mut out = [0u64; 8];
    for (i, spec) in CORE_RUSTWIN_TOOLS.iter().enumerate() {
        let path = rustwin_vram::paths::sibling_exe(spec.exe);
        if let Ok(meta) = std::fs::metadata(&path) {
            out[i] = meta.len().div_ceil(1024);
        }
    }
    out
}

fn current_rustwin_install_dir() -> String {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_string_lossy().into_owned()))
        .unwrap_or_default()
}

type FileStamp = (bool, Option<std::time::SystemTime>, u64);

#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct ThemeFileStamp {
    dc: FileStamp,
    hub: FileStamp,
}

fn file_stamp(path: &std::path::Path) -> FileStamp {
    match std::fs::metadata(path) {
        Ok(m) => (true, m.modified().ok(), m.len()),
        Err(_) => (false, None, 0),
    }
}

fn current_theme_file_stamp() -> ThemeFileStamp {
    let dir = rustwin_vram::data_dir();
    ThemeFileStamp {
        dc: file_stamp(&dir.join("display-comfort.toml")),
        hub: file_stamp(&dir.join("hub-theme.txt")),
    }
}

/// Sanitizes clipboard text into a single line (strips control chars, maps tabs to spaces,
/// collapses redundant spaces, caps at `max_chars` Unicode scalars).
pub(crate) fn sanitize_search_paste(raw: &str, max_chars: usize) -> String {
    let first_line = raw
        .split(['\r', '\n'])
        .map(str::trim)
        .find(|s| !s.is_empty())
        .unwrap_or("");
    let mut out = String::new();
    let mut prev_space = false;
    let mut count = 0usize;
    for ch in first_line.chars() {
        let mapped = if ch == '\t' { ' ' } else { ch };
        if mapped.is_control() {
            continue;
        }
        if mapped == ' ' {
            if prev_space || out.is_empty() {
                continue;
            }
            prev_space = true;
        } else {
            prev_space = false;
        }
        if count >= max_chars {
            break;
        }
        out.push(mapped);
        count += 1;
    }
    while out.ends_with(' ') {
        out.pop();
    }
    out
}

/// Appends sanitized clipboard text into `dst` without exceeding `max_chars` Unicode scalar values.
pub(crate) fn append_sanitized_search_paste(dst: &mut String, raw: &str, max_chars: usize) -> bool {
    let cur = dst.chars().count();
    if cur >= max_chars {
        return false;
    }
    let cleaned = sanitize_search_paste(raw, max_chars - cur);
    if cleaned.is_empty() {
        return false;
    }
    dst.push_str(&cleaned);
    true
}

/// Formats the calm anti-cheat governor-paused status text for `Панель` / `Процессы`.
pub(crate) fn format_anti_cheat_banner(exe: &str, lang: Lang) -> String {
    match lang {
        Lang::Ru => format!("Античит активен ({exe}): оптимизация временно на паузе"),
        Lang::En => format!("Anti-cheat active ({exe}): governor safely paused"),
    }
}

/// Builds the full un-truncated native consent confirmation dialog title & body for a custom plugin.
pub(crate) fn format_plugin_consent_prompt(
    plugin: &rustwin_vram::plugins::LocalPlugin,
    lang: Lang,
) -> (String, String) {
    let args_full = if plugin.args.is_empty() {
        tr(lang, "(нет аргументов)", "(none)").to_string()
    } else {
        plugin
            .args
            .iter()
            .enumerate()
            .map(|(i, a)| format!("  [{}] {}", i + 1, a))
            .collect::<Vec<_>>()
            .join("\n")
    };
    let title = tr(
        lang,
        "Подтверждение одобрения локального плагина — RustWin OS",
        "Confirm Local Plugin Approval — RustWin OS",
    )
    .to_string();
    let body = match lang {
        Lang::Ru => format!(
            "Вы действительно хотите одобрить и разрешить запуск этого плагина?\n\n\
             Плагин: {} (id: {}, v{})\n\
             Манифест (.toml):\n{}\n\n\
             Исполняемый файл (полный путь):\n{}\n\n\
             Аргументы (без сокращений):\n{}\n\n\
             SHA-256 файла .toml:\n{}\n\n\
             SHA-256 исполняемого файла (.exe):\n{}\n\n\
             Одобряйте только программы, которым полностью доверяете.",
            plugin.name,
            plugin.id,
            plugin.version,
            plugin.toml_path.display(),
            plugin.exe.display(),
            args_full,
            plugin.sha256,
            plugin.exe_sha256,
        ),
        Lang::En => format!(
            "Do you want to approve and allow launching this local plugin?\n\n\
             Plugin: {} (id: {}, v{})\n\
             Manifest (.toml):\n{}\n\n\
             Executable (full path):\n{}\n\n\
             Arguments (untruncated):\n{}\n\n\
             .toml SHA-256:\n{}\n\n\
             .exe SHA-256:\n{}\n\n\
             Only approve executables and arguments that you explicitly trust.",
            plugin.name,
            plugin.id,
            plugin.version,
            plugin.toml_path.display(),
            plugin.exe.display(),
            args_full,
            plugin.sha256,
            plugin.exe_sha256,
        ),
    };
    (title, body)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SystemSubTab {
    Overview,
    Services,
    Tasks,
    NetDisk,
    Crashes,
    Doctor,
    Tools,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClassicApplet {
    Ncpa,
    Mmsys,
    PerfmonRel,
    DevMgmt,
    DevicesPrinters,
    Fonts,
}

#[derive(Debug, Clone, Default)]
struct DoctorV2Snapshot {
    breakers: Option<rustwin_vram::doctor::CircuitBreakerSnapshot>,
    problem_devices: Vec<rustwin_vram::doctor::ProblemDevice>,
    cards: Vec<rustwin_vram::doctor::DoctorTriage>,
    monitors: Vec<rustwin_vram::display::PhysicalMonitorInfo>,
    sovereignty: Option<rustwin_vram::doctor::SovereigntyStatus>,
    path_audit: Option<rustwin_vram::doctor::PathAudit>,
}

#[derive(Debug, Clone)]
enum ConfirmAction {
    KillProc { pid: u32, name: String, tree: bool },
    DeleteStartup { id: String, name: String },
    UninstallApp { name: String, cmd: String },
    MutateService { name: String, display_name: String, op: subsystems::ServiceOp },
    MutateTask { path: String, name: String, enable: bool },
    ToggleFirewall { name: String, exe_path: String, block: bool },
    DreamSuiteAction { id: &'static str, name: &'static str, install: bool },
    RemediateHkcuDrift { count: usize },
    PruneDrivers { infs: Vec<String> },
    PosixDeleteFile { path: String },
    RebootFirmware { uefi: bool },
    RebootPc,
    KillPortOwner { pid: u32, port: u16, name: String },
    ShredFile { path: String },
    CleanFsTraces,
    ToggleUsbWriteProtect { read_only: bool },
    SanitizeUsbVolume { letter: char },
}

fn is_inspectable_container_path(path: &std::path::Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| {
            matches!(
                ext.to_ascii_lowercase().as_str(),
                "pdf" | "docx" | "xlsx" | "pptx" | "mp4" | "mkv" | "mov"
            )
        })
}

fn format_fs_file_sanitize_message(
    rep: &rustwin_vram::fs_privacy::MetadataStripReport,
    inspection: Option<&rustwin_vram::fs_privacy::FilePrivacyInspection>,
    lang: Lang,
) -> String {
    if let Some(insp) = inspection {
        let warn = match lang {
            Lang::Ru => insp.container_warning_ru.as_str(),
            Lang::En => insp.container_warning_en.as_str(),
        };
        if !warn.is_empty() {
            return format!(
                "{} [{}]: ADS: {} · {} — {warn}",
                tr(lang, "Потоки ADS очищены", "ADS stripped"),
                insp.format,
                rep.ads_removed,
                format_size_bilingual(rep.bytes_after, lang),
            );
        }
    }
    format!(
        "{} [{}]: {} {}, ADS: {} · {} -> {}",
        tr(lang, "Метаданные очищены", "Metadata stripped"),
        rep.format,
        tr(lang, "сегментов", "segments"),
        rep.stripped_segments,
        rep.ads_removed,
        format_size_bilingual(rep.bytes_before, lang),
        format_size_bilingual(rep.bytes_after, lang),
    )
}

fn format_volume_sanitize_message(
    rep: &rustwin_vram::fs_privacy::VolumePurgeReport,
    lang: Lang,
) -> String {
    let usn_lbl = if rep.usn_deleted {
        tr(lang, "удалён", "deleted")
    } else {
        tr(lang, "без изм.", "unchanged")
    };
    let trim_lbl = if rep.trim_executed {
        tr(lang, "да", "yes")
    } else {
        tr(lang, "нет", "no")
    };
    let note = match lang {
        Lang::Ru => rep.honest_note_ru.as_str(),
        Lang::En => rep.honest_note_en.as_str(),
    };
    format!(
        "{} {}: MFT {}, USN: {usn_lbl}, TRIM: {trim_lbl}, ADS/clutter: {} — {note}",
        tr(lang, "Санитация NTFS", "NTFS scrub"),
        rep.drive,
        rep.mft_slots_scrubbed,
        rep.removed_items,
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum HitAction {
    Tab(HubTab),
    ToggleLang,
    Sort(SortCol),
    ToggleTreeView,
    TogglePause,
    FocusSearch,
    SelectProc(u32),
    RequestKillSelected,
    ToggleEcoSelected,
    RelaunchAdmin,
    ToggleRunBar,
    RunTaskOpen,
    RunTaskAdmin,
    ConfirmAccept,
    ConfirmCancel,
    Slider(SliderKind),
    SliderStep(SliderKind, i32),
    ToggleMute,
    ToggleMicMute,
    ToggleNight,
    ToggleDnd,
    SelectAudioDevice(usize),
    ToggleAppMute(u32),
    SetMode(&'static str),
    SetLookMode(&'static str),
    KeepFullLook,
    RevertLookNow,
    SetTheme(UiTheme),
    SetHotkeyProfile(&'static str),
    OpenOnboarding,
    FinishOnboardingApply,
    FinishOnboardingStock,
    PurgeStandby,
    LockPc,
    OpenRecovery,
    OpenDataDir,
    CheckUpdatesOnline,
    ExportSettings,
    ImportSettings,
    ApplyUpdateNow,
    OpenUpdateUrl,
    SelectStartup(String),
    ToggleStartupSelected,
    RequestDeleteStartup,
    ScanCaches,
    ToggleCacheCat(&'static str),
    CleanSelectedCaches,
    SwitchHz(u32),
    KeepHz,
    RevertHz,
    OpenNvidiaApp,
    ToggleLagBanner,
    CulpritFocus(u32),
    CulpritEco(u32),
    CulpritEnd(u32),
    SortApps(AppSortCol),
    SelectApp(String),
    RequestUninstallApp,
    OpenAppFolder,
    CopyAppInfo,
    OpenWindowsAppwiz,
    RefreshApps,
    ToggleNotifGlobalBanners,
    ToggleNotifGlobalSound,
    ToggleNotifFilterMuted,
    ToggleNotifShowSystem,
    UnmuteAllNotifs,
    ToggleNotifAppEnabled(String),
    ToggleNotifAppSound(String),
    OpenWindowsNotifs,
    RefreshNotifs,
    RefreshAll,
    SystemSubTab(SystemSubTab),
    SelectService(String),
    ServiceOp(subsystems::ServiceOp),
    RefreshServices,
    SelectTask(String),
    ToggleTaskSelected,
    RefreshTasks,
    SelectEvent(usize),
    CopySelectedEvent,
    RefreshEvents,
    SetPowerPlan(subsystems::PowerPlan),
    SetDnsPreset(subsystems::DnsPreset),
    AppsSubTab(AppsSubTab),
    SuitePack(Option<dream_suite::SuitePack>),
    InstallPackDefaults(dream_suite::SuitePack),
    RetryFailedPacks,
    DismissPackQueue,
    RequestSuiteAction(&'static str, bool),
    SelectNetProc(u32),
    SelectDrive(String),
    OptimizeDrive { target: String, retrim_only: bool },
    RequestToggleFirewall,
    RefreshNetDisk,
    SaveDriftBaseline,
    RequestRemediateHkcuDrift,
    RequestPruneDrivers,
    ToggleAutopilot,
    RefreshDoctor,
    RunDoctorRepair(rustwin_vram::doctor::DoctorCardId),
    EmergencyRamRescue,
    RequestRebootPc,
    SetMonitorBrightness(usize, u32),
    SaveWindowLayout,
    RestoreWindowLayout,
    ApplyWin7Clarity,
    CleanUserPath,
    LaunchClassicApplet(ClassicApplet),
    Tools(tools_panel::ToolsAction),
    ToggleNetPortsMode(bool),
    SelectListeningPort(usize),
    RequestKillPortOwner,
    HeaderUpdates,
    QuickToggleWinTheme,
    HeaderMoreTabs,
    DismissUpdatedBanner,
    ToggleModule(ModuleToggleKind),
    LaunchModuleApp(&'static str, &'static [&'static str]),
    SetupMcp,
    OpenPrivacyTools,
    CheckBuildToolchains,
    OpenNativeCliTools,
    OpenSystemSubTab(SystemSubTab),
    OpenSystemToolsSection(tools_panel::ToolsSection),
    SuiteStatusFilter(SuiteStatusFilter),
    ClearSuiteSearch,
    CancelPackQueue,
    AppsScopeFilter(AppsScopeFilter),
    OpenPluginsFolder,
    CreateExamplePlugin,
    RefreshCustomPlugins,
    TogglePluginApproval(usize),
    LaunchCustomPlugin(usize),
    ToggleBasisExpanded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NightCliCmd {
    Off,
    On(u32),
}

#[derive(Default)]
struct DisplayCliPending {
    night: Option<NightCliCmd>,
    brightness: Option<u32>,
    in_flight: bool,
    stop: bool,
}

#[derive(Debug, Clone)]
enum DisplayCliOutcome {
    NightOk { enabled: bool, strength: u32 },
    NightErr { reason: String },
    BrightnessOk { pct: u32 },
    BrightnessErr { reason: String },
}

/// Serialized latest-wins background queue for `rustwin.exe` Night Light & Brightness CLI writes.
/// Coalesces rapid slider drags and button clicks so child processes NEVER overlap or race,
/// and reports real exit status + stderr back to the UI thread.
struct DisplayCliQueue {
    state: Arc<(Mutex<DisplayCliPending>, Condvar)>,
    outcomes: Arc<Mutex<Vec<DisplayCliOutcome>>>,
}

fn run_rustwin_cli_capture(args: &[String]) -> Result<(), String> {
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let cli = rustwin_vram::paths::sibling_exe("rustwin.exe");
    if !cli.is_file() {
        return Err("rustwin.exe not found".into());
    }
    let out = Command::new(&cli)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("spawn rustwin.exe: {e}"))?;
    if out.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let detail = stderr
        .lines()
        .chain(stdout.lines())
        .map(str::trim)
        .find(|l| !l.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| format!("exit code {}", out.status.code().unwrap_or(-1)));
    Err(detail)
}

impl DisplayCliQueue {
    fn inert() -> Self {
        Self {
            state: Arc::new((Mutex::new(DisplayCliPending::default()), Condvar::new())),
            outcomes: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn spawn(hwnd: isize) -> Self {
        let state = Arc::new((Mutex::new(DisplayCliPending::default()), Condvar::new()));
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let st_bg = Arc::clone(&state);
        let out_bg = Arc::clone(&outcomes);
        let _ = std::thread::Builder::new()
            .name("rustwin-hub-display-cli".into())
            .spawn(move || {
                loop {
                    let (night, brightness) = {
                        let Ok(mut guard) = st_bg.0.lock() else {
                            break;
                        };
                        while !guard.stop && guard.night.is_none() && guard.brightness.is_none() {
                            guard.in_flight = false;
                            guard = match st_bg.1.wait(guard) {
                                Ok(g) => g,
                                Err(_) => return,
                            };
                        }
                        if guard.stop {
                            break;
                        }
                        guard.in_flight = true;
                        (guard.night.take(), guard.brightness.take())
                    };

                    if let Some(cmd) = night {
                        let args: Vec<String> = match cmd {
                            NightCliCmd::Off => vec!["night".into(), "off".into()],
                            NightCliCmd::On(s) => vec!["night".into(), s.min(100).to_string()],
                        };
                        let outcome = match run_rustwin_cli_capture(&args) {
                            Ok(()) => match cmd {
                                NightCliCmd::Off => DisplayCliOutcome::NightOk {
                                    enabled: false,
                                    strength: 0,
                                },
                                NightCliCmd::On(s) => DisplayCliOutcome::NightOk {
                                    enabled: true,
                                    strength: s.min(100),
                                },
                            },
                            Err(reason) => DisplayCliOutcome::NightErr { reason },
                        };
                        if let Ok(mut g) = out_bg.lock() {
                            g.push(outcome);
                        }
                        if hwnd != 0 {
                            unsafe {
                                let _ = PostMessageW(hwnd, WM_APP_DISPLAY_CLI_DONE, 0, 0);
                            }
                        }
                    }

                    if let Some(pct) = brightness {
                        let clamped = pct.min(100);
                        let args = vec!["brightness".into(), clamped.to_string()];
                        let outcome = match run_rustwin_cli_capture(&args) {
                            Ok(()) => DisplayCliOutcome::BrightnessOk { pct: clamped },
                            Err(reason) => DisplayCliOutcome::BrightnessErr { reason },
                        };
                        if let Ok(mut g) = out_bg.lock() {
                            g.push(outcome);
                        }
                        if hwnd != 0 {
                            unsafe {
                                let _ = PostMessageW(hwnd, WM_APP_DISPLAY_CLI_DONE, 0, 0);
                            }
                        }
                    }

                    if let Ok(mut guard) = st_bg.0.lock()
                        && guard.night.is_none()
                        && guard.brightness.is_none()
                    {
                        guard.in_flight = false;
                    }
                }
            });
        Self { state, outcomes }
    }

    fn enqueue_night(&self, cmd: NightCliCmd) {
        if let Ok(mut g) = self.state.0.lock() {
            g.night = Some(cmd);
            self.state.1.notify_one();
        }
    }

    fn enqueue_brightness(&self, pct: u32) {
        if let Ok(mut g) = self.state.0.lock() {
            g.brightness = Some(pct.min(100));
            self.state.1.notify_one();
        }
    }

    fn is_busy(&self) -> bool {
        self.state
            .0
            .lock()
            .is_ok_and(|g| g.in_flight || g.night.is_some() || g.brightness.is_some())
    }

    fn has_pending_night(&self) -> bool {
        self.state.0.lock().is_ok_and(|g| g.night.is_some())
    }

    fn has_pending_brightness(&self) -> bool {
        self.state.0.lock().is_ok_and(|g| g.brightness.is_some())
    }

    fn drain_outcomes(&self) -> Vec<DisplayCliOutcome> {
        self.outcomes
            .lock()
            .map_or_else(|_| Vec::new(), |mut g| std::mem::take(&mut *g))
    }

    fn signal_stop(&self) {
        if let Ok(mut g) = self.state.0.lock() {
            g.stop = true;
            self.state.1.notify_all();
        }
    }
}

/// Clips newly appended hit zones (`hits[from_idx..]`) to `clip`, dropping any zones scrolled off-screen.
fn clip_hits_to_rect(hits: &mut Vec<HitZone>, from_idx: usize, clip: Rect) {
    let mut i = from_idx;
    while i < hits.len() {
        let r = hits[i].rect;
        let left = r.left.max(clip.left);
        let top = r.top.max(clip.top);
        let right = r.right.min(clip.right);
        let bottom = r.bottom.min(clip.bottom);
        if left < right && top < bottom {
            hits[i].rect = Rect { left, top, right, bottom };
            i += 1;
        } else {
            hits.remove(i);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PendingHzOp {
    Switch(u32),
    Keep,
    Revert,
}

struct PendingHzConfirm {
    prev: rustwin_vram::display_mode::DisplayMode,
    target_hz: u32,
    event_handle: isize,
    watchdog_child: Option<std::process::Child>,
    deadline: Instant,
}

#[derive(Default)]
struct CacheCleanerState {
    categories: Vec<rustwin_vram::space_clean::CacheCategory>,
    scanning: bool,
    cleaning: bool,
    scanned_once: bool,
    last_summary: Option<rustwin_vram::space_clean::CleanSummary>,
}

pub(crate) struct HitZone {
    pub(crate) rect: Rect,
    pub(crate) action: HitAction,
}

struct SharedWorkerData {
    snapshot: Option<SystemSnapshot>,
    history: TelemetryHistory,
    settings: SettingsState,
    audio: audio::AudioSnapshot,
    /// Fresh startup list delivered once per explicit scan (consumed via `.take()` in
    /// `apply_shared_data` so 1s telemetry ticks NEVER overwrite toggles/deletions with stale rows).
    startup: Option<Vec<StartupRow>>,
    paused: AtomicBool,
    stop: AtomicBool,
    force_refresh: AtomicBool,
    probe_ddc_requested: AtomicBool,
    active_tab: AtomicU8,
    minimized: AtomicBool,
    entered_settings: AtomicBool,
}

struct AppsScanResult {
    apps: Vec<apps::InstalledApp>,
    catalog_ids: HashSet<&'static str>,
    incumbents: rustwin_vram::suite_catalog::PaidIncumbents,
    core_sizes_kb: [u64; 8],
    core_install_dir: String,
}

struct LaunchOptions {
    tab: HubTab,
    system_subtab: Option<SystemSubTab>,
    tools_section: Option<tools_panel::ToolsSection>,
    lang_override: Option<Lang>,
    theme_override: Option<UiTheme>,
    force_onboarding: bool,
    apply_packs: bool,
    pack_ids: Vec<String>,
    check_updates: bool,
    just_updated: bool,
}

/// Normalizes a 3-way Desktop Look identifier (`"classic"`, `"hybrid"`, `"full"`).
pub(crate) fn parse_look_mode_3way_str(val: &str) -> Option<&'static str> {
    match val.trim().to_ascii_lowercase().as_str() {
        "classic" | "windows" | "native" => Some("classic"),
        "hybrid" | "win-all" | "win+all" | "windows-all" | "native-full" => Some("hybrid"),
        "full" | "rustwin" | "cosmic" => Some("full"),
        _ => None,
    }
}

/// Parses root-level 3-way Desktop Look (`"classic"`, `"hybrid"`, or `"full"`) from `rustwin-os.toml`.
pub(crate) fn parse_look_mode_3way_manifest(raw: &str) -> String {
    let mut explicit: Option<&'static str> = None;
    let mut active_border: Option<bool> = None;
    let mut floating_wings: Option<bool> = None;
    for line in raw.lines() {
        let clean = line.split('#').next().unwrap_or("").trim();
        if clean.starts_with('[') && clean.ends_with(']') {
            break;
        }
        if let Some((k, v)) = clean.split_once('=') {
            let val = v.trim().trim_matches('"').trim_matches('\'');
            match k.trim() {
                "look_mode" => {
                    if let Some(m) = parse_look_mode_3way_str(val) {
                        explicit = Some(m);
                    }
                }
                "active_border" => {
                    if val.eq_ignore_ascii_case("true") {
                        active_border = Some(true);
                    } else if val.eq_ignore_ascii_case("false") {
                        active_border = Some(false);
                    }
                }
                "stage_a_floating_wings" => {
                    if val.eq_ignore_ascii_case("true") {
                        floating_wings = Some(true);
                    } else if val.eq_ignore_ascii_case("false") {
                        floating_wings = Some(false);
                    }
                }
                _ => {}
            }
        }
    }
    if let Some(mode) = explicit {
        return mode.to_string();
    }
    if active_border.unwrap_or(true) && floating_wings.unwrap_or(false) {
        "full".to_string()
    } else {
        "classic".to_string()
    }
}

/// Parses `"look_mode"` (`"classic"`, `"hybrid"`, or `"full"`) from daemon `ping` / `status` JSON.
pub(crate) fn parse_look_mode_3way_ping_json(raw_json: &str) -> Option<String> {
    rustwin_vram::ipc::ipc_get_str(raw_json, "look_mode")
        .as_deref()
        .and_then(parse_look_mode_3way_str)
        .map(str::to_string)
}

/// Resolves the live 3-way Desktop Look mode from daemon `ping` JSON (when online) with clean
/// fallback to `rustwin-os.toml`. Runs off the UI thread.
fn read_effective_look_mode_3way(ipc_online: bool) -> String {
    if ipc_online
        && let Ok(ping_json) = rustwin_vram::ipc::send_request("{\"cmd\":\"ping\"}", 45)
        && let Some(mode) = parse_look_mode_3way_ping_json(&ping_json)
    {
        return mode;
    }
    let manifest = data::read_effective_manifest_raw();
    parse_look_mode_3way_manifest(&manifest)
}

/// Computes non-overlapping 3-way Desktop Look button rects aligned cleanly inside `rc4`.
fn compute_look_button_rects(card: Rect, ip: i32, y: i32, gap: i32, h: i32) -> [Rect; 3] {
    let inner_w = (card.width() - ip * 2).max(180);
    let col_w = ((inner_w - gap * 2) / 3).max(48);
    let x0 = card.left + ip;
    let x1 = x0 + col_w + gap;
    let x2 = x1 + col_w + gap;
    let w2 = (card.right - ip - x2).max(col_w);
    [
        Rect::new(x0, y, col_w, h),
        Rect::new(x1, y, col_w, h),
        Rect::new(x2, y, w2, h),
    ]
}

/// Applies the native Win10/Win11 DWM immersive dark/light titlebar attribute (`0.0 MiB VRAM`).
fn apply_titlebar_dark_mode(hwnd: isize, is_dark: bool) {
    if hwnd == 0 {
        return;
    }
    let dark: i32 = i32::from(is_dark);
    unsafe {
        let hr = DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            (&raw const dark).cast(),
            size_of::<i32>() as u32,
        );
        if hr < 0 {
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWA_USE_IMMERSIVE_DARK_MODE_BEFORE_20H1,
                (&raw const dark).cast(),
                size_of::<i32>() as u32,
            );
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WinStockKind {
    DesktopPc,
    Application,
    Audio,
    Shield,
    DriveFixed,
    DriveRemove,
}

/// Cached 16px classic Windows Shell stock icons (`SHGetStockIconInfo`, RAII `DestroyIcon` on Drop).
struct WinStockIcons {
    desktop_pc: rustwin_vram::win_visual::OwnedStockIcon,
    application: rustwin_vram::win_visual::OwnedStockIcon,
    audio: rustwin_vram::win_visual::OwnedStockIcon,
    shield: rustwin_vram::win_visual::OwnedStockIcon,
    drive_fixed: rustwin_vram::win_visual::OwnedStockIcon,
    drive_remove: rustwin_vram::win_visual::OwnedStockIcon,
}

impl WinStockIcons {
    fn load() -> Self {
        use rustwin_vram::win_visual::{
            OwnedStockIcon, SIID_APPLICATION, SIID_AUDIOFILES, SIID_DESKTOPPC, SIID_DRIVEFIXED,
            SIID_DRIVEREMOVE, SIID_SHIELD,
        };
        let _com = icons::ComStaGuard::init();
        Self {
            desktop_pc: OwnedStockIcon::load(SIID_DESKTOPPC, true),
            application: OwnedStockIcon::load(SIID_APPLICATION, true),
            audio: OwnedStockIcon::load(SIID_AUDIOFILES, true),
            shield: OwnedStockIcon::load(SIID_SHIELD, true),
            drive_fixed: OwnedStockIcon::load(SIID_DRIVEFIXED, true),
            drive_remove: OwnedStockIcon::load(SIID_DRIVEREMOVE, true),
        }
    }

    const fn handle(&self, kind: WinStockKind) -> isize {
        match kind {
            WinStockKind::DesktopPc => self.desktop_pc.handle(),
            WinStockKind::Application => self.application.handle(),
            WinStockKind::Audio => self.audio.handle(),
            WinStockKind::Shield => self.shield.handle(),
            WinStockKind::DriveFixed => self.drive_fixed.handle(),
            WinStockKind::DriveRemove => self.drive_remove.handle(),
        }
    }
}

struct HubApp {
    hwnd: isize,
    window_icon: isize,
    win_icons: WinStockIcons,
    dpi: u32,
    width: i32,
    height: i32,
    fonts_pair: FontPair,
    surface: GdiSurface,
    icon_cache: IconCache,
    lang: Lang,
    theme: UiTheme,
    last_rustwin_theme: UiTheme,
    theme_locked: bool,
    theme_stamp: Option<ThemeFileStamp>,
    onboarding_active: bool,
    updated_banner_visible: bool,
    tab: HubTab,
    overflow_tabs: Vec<HubTab>,
    sort_col: SortCol,
    sort_asc: bool,
    tree_view: bool,
    search_focused: bool,
    search_query: String,
    startup_search: String,
    run_bar_active: bool,
    run_input: String,
    confirm: Option<ConfirmAction>,
    selected_pid: Option<u32>,
    proc_scroll: usize,
    last_proc_vis_rows: usize,
    proc_rows_cache: Vec<(usize, usize)>,
    proc_cache_dirty: bool,
    selected_startup_id: Option<String>,
    startup_scroll: usize,
    last_startup_vis_rows: usize,
    startup_bg: Arc<Mutex<Option<Vec<StartupRow>>>>,
    audio_scroll: usize,
    about_scroll: usize,
    settings_scroll: i32,
    settings_max_scroll: i32,
    system_scroll: i32,
    system_max_scroll: i32,
    basis_expanded: bool,
    paint_clip: Option<Rect>,
    display_cli: DisplayCliQueue,
    display_cli_error: Option<String>,
    hover_pt: (i32, i32),
    hovered_hit: Option<usize>,
    tracking_mouse: bool,
    dragging_slider: Option<(SliderKind, Rect)>,
    last_slider_apply: Instant,
    last_activate_refresh: Instant,
    toast_msg: String,
    toast_is_err: bool,
    toast_until: Option<Instant>,
    hits: Vec<HitZone>,
    tips: Vec<TipZone>,
    hovered_tip: Option<(TipKey, Rect)>,
    pinned_tip: Option<(TipKey, Rect)>,
    tip_visible: bool,
    active_tip_rect: Option<Rect>,
    shared: Arc<Mutex<SharedWorkerData>>,
    snap: Option<SystemSnapshot>,
    history: TelemetryHistory,
    settings: SettingsState,
    audio: audio::AudioSnapshot,
    startup: Vec<StartupRow>,
    paused: bool,
    lag_banner_open: bool,
    cache_state: Arc<Mutex<CacheCleanerState>>,
    cache_selected: HashSet<&'static str>,
    cache_selection_seeded: bool,
    pending_hz_op: Option<PendingHzOp>,
    pending_hz_confirm: Option<PendingHzConfirm>,
    pending_plugin_approval: Option<rustwin_vram::plugins::LocalPlugin>,
    hz_seq: u64,
    look_revert_secs_left: Option<u8>,
    look_switch_until: Option<Instant>,
    look_sync_in_flight: Arc<AtomicBool>,
    apps: Vec<apps::InstalledApp>,
    installed_catalog_ids: HashSet<&'static str>,
    paid_incumbents: rustwin_vram::suite_catalog::PaidIncumbents,
    core_app_sizes_kb: [u64; 8],
    core_install_dir: String,
    apps_loading: bool,
    apps_loaded: bool,
    apps_search: String,
    apps_sort: AppSortCol,
    apps_sort_asc: bool,
    apps_scope_filter: AppsScopeFilter,
    selected_app_id: Option<String>,
    apps_scroll: usize,
    last_apps_vis_rows: usize,
    apps_bg: Arc<Mutex<Option<AppsScanResult>>>,
    apps_subtab: AppsSubTab,
    suite_pack: Option<dream_suite::SuitePack>,
    suite_status_filter: SuiteStatusFilter,
    suite_search: String,
    suite_scroll: usize,
    last_suite_vis_rows: usize,
    suite_busy_id: Option<&'static str>,
    pack_queue: Arc<Mutex<dream_suite::PackQueueState>>,
    modules_state: RustWinModulesState,
    modules_loaded: bool,
    modules_loading: bool,
    modules_bg: Arc<Mutex<Option<RustWinModulesState>>>,
    modules_scroll: i32,
    modules_max_scroll: i32,
    custom_plugins: Option<Result<rustwin_vram::plugins::PluginCatalogResult, String>>,
    custom_plugins_loading: bool,
    custom_plugins_bg: Arc<Mutex<Option<Result<rustwin_vram::plugins::PluginCatalogResult, String>>>>,
    custom_plugins_scroll: i32,
    custom_plugins_max_scroll: i32,
    notifs: notifs::NotifState,
    notifs_loading: bool,
    notifs_loaded: bool,
    notifs_search: String,
    notifs_muted_only: bool,
    notifs_show_system: bool,
    notifs_scroll: usize,
    last_notifs_vis_rows: usize,
    notif_queue: notifs::NotifWriteQueue,
    system_subtab: SystemSubTab,
    services: Vec<subsystems::ServiceEntry>,
    services_loading: bool,
    services_loaded: bool,
    services_search: String,
    selected_service_name: Option<String>,
    services_scroll: usize,
    last_services_vis_rows: usize,
    services_bg: Arc<Mutex<Option<Vec<subsystems::ServiceEntry>>>>,
    tasks: Vec<subsystems::ScheduledTaskEntry>,
    tasks_loading: bool,
    tasks_loaded: bool,
    tasks_search: String,
    selected_task_path: Option<String>,
    tasks_scroll: usize,
    last_tasks_vis_rows: usize,
    tasks_bg: Arc<Mutex<Option<Vec<subsystems::ScheduledTaskEntry>>>>,
    events: Vec<subsystems::EventEntry>,
    events_loading: bool,
    events_loaded: bool,
    events_search: String,
    selected_event_idx: Option<usize>,
    events_scroll: usize,
    last_events_vis_rows: usize,
    events_bg: Arc<Mutex<Option<Vec<subsystems::EventEntry>>>>,
    handle_anomalies: Vec<net_disk::HandleAnomaly>,
    handle_anomalies_bg: Arc<Mutex<Option<Vec<net_disk::HandleAnomaly>>>>,
    minidumps: Vec<rustwin_vram::minidump_ram::MinidumpReport>,
    minidumps_access_denied: usize,
    minidumps_bg: Arc<Mutex<Option<rustwin_vram::minidump_ram::MinidumpScanReport>>>,
    net_disk: net_disk::NetDiskSnapshot,
    net_disk_loading: bool,
    net_disk_loaded: bool,
    disk_optimizing: bool,
    net_disk_search: String,
    net_ports_mode: bool,
    selected_net_pid: Option<u32>,
    selected_port_idx: Option<usize>,
    net_disk_scroll: usize,
    last_net_disk_vis_rows: usize,
    net_disk_bg: Arc<Mutex<Option<net_disk::NetDiskSnapshot>>>,
    hw_controls: subsystems::HardwareControlsSnapshot,
    hw_controls_loading: bool,
    hw_controls_bg: Arc<Mutex<Option<subsystems::HardwareControlsSnapshot>>>,
    drift_report: Option<rustwin_vram::drift::DriftReport>,
    security_hygiene: Option<net_disk::SecurityHygieneSnapshot>,
    drift_loading: bool,
    drift_loaded: bool,
    drift_bg: Arc<Mutex<Option<(rustwin_vram::drift::DriftReport, net_disk::SecurityHygieneSnapshot)>>>,
    autopilot_enabled: bool,
    autopilot_bg: Arc<Mutex<Option<bool>>>,
    doctor_v2: DoctorV2Snapshot,
    doctor_v2_loading: bool,
    doctor_v2_loaded: bool,
    doctor_v2_bg: Arc<Mutex<Option<DoctorV2Snapshot>>>,
    doctor_busy_card: Option<rustwin_vram::doctor::DoctorCardId>,
    doctor_last_repair: Option<rustwin_vram::doctor::DoctorRepairResult>,
    doctor_repair_bg: Arc<Mutex<Option<rustwin_vram::doctor::DoctorRepairResult>>>,
    doctor_monitors_bg: Arc<Mutex<Option<Vec<rustwin_vram::display::PhysicalMonitorInfo>>>>,
    doctor_scroll: i32,
    doctor_max_scroll: i32,
    tools_state: tools_panel::ToolsState,
    subsystem_mutation_result: Arc<Mutex<VecDeque<(String, bool, u8)>>>,
    update_state: Arc<Mutex<about::UpdateUiState>>,
    update_busy: Arc<AtomicBool>,
    settings_dialog: Option<std::process::Child>,
    install_scope: rustwin_vram::updater::UpdateScope,
}

impl HubApp {
    fn dip(&self, v: i32) -> i32 {
        (v as i64 * self.dpi as i64 / 96) as i32
    }

    fn card_radius(&self, rustwin_dip: i32) -> i32 {
        self.dip(card_radius_dip(self.theme, rustwin_dip))
    }

    /// Draws a themed Hub card with crisp 6px Windows Fluent corners & hairline borders in
    /// `UiTheme::System`, or sculpted rounded corners + top specular rim in RustWin themes.
    fn draw_card_box(
        &self,
        hdc: isize,
        rc: Rect,
        fill: u32,
        border: u32,
        specular: u32,
        rustwin_dip: i32,
    ) {
        let rad = self.card_radius(rustwin_dip);
        draw_round_box(hdc, rc, fill, border, rad);
        if self.theme != UiTheme::System {
            draw_top_specular(hdc, rc, specular, rad);
        }
    }

    /// Draws a classic 16 DIP Windows Shell stock icon (`SHGetStockIconInfo`) ONLY when
    /// `self.theme == UiTheme::System`, returning the horizontal x-offset (`icon + gap`) so
    /// section titles never overlap at 96 / 144 / 173 DPI.
    fn draw_win_section_icon(
        &self,
        hdc: isize,
        x: i32,
        row_top: i32,
        row_h: i32,
        kind: WinStockKind,
    ) -> i32 {
        if self.theme != UiTheme::System {
            return 0;
        }
        let hicon = self.win_icons.handle(kind);
        if hicon == 0 {
            return 0;
        }
        let sz = self.dip(16).max(16);
        let iy = row_top + (row_h - sz) / 2;
        let ok = unsafe { DrawIconEx(hdc, x, iy, hicon, sz, sz, 0, 0, DI_NORMAL) != 0 };
        if ok { sz + self.dip(6) } else { 0 }
    }

    /// The CLI owns the file dialog and reports the result, so the Hub never blocks on it.
    fn run_settings_file_cli(&mut self, verb: &str) {
        if self
            .settings_dialog
            .as_mut()
            .is_some_and(|c| matches!(c.try_wait(), Ok(None)))
        {
            return;
        }
        let cli = rustwin_vram::paths::install_dir().join("rustwin.exe");
        let spawned = std::process::Command::new(cli)
            .args(["settings", verb, "--dialog"])
            .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
            .spawn();
        match spawned {
            Ok(child) => self.settings_dialog = Some(child),
            Err(_) => self.set_toast("rustwin.exe not found", true),
        }
    }

    fn set_toast(&mut self, msg: impl Into<String>, is_err: bool) {
        self.toast_msg = msg.into();
        self.toast_is_err = is_err;
        self.toast_until = Some(Instant::now() + Duration::from_secs(4));
    }

    fn apply_dwm_chrome(&self) {
        if self.hwnd == 0 {
            return;
        }
        apply_titlebar_dark_mode(self.hwnd, self.theme.is_dark());
        let p = self.theme.palette();
        unsafe {
            // Match Win11 titlebar & border seamlessly to the active RustWin theme (0.0 MiB VRAM!)
            let _ = DwmSetWindowAttribute(
                self.hwnd,
                DWMWA_CAPTION_COLOR,
                (&raw const p.surface).cast(),
                size_of::<u32>() as u32,
            );
            let _ = DwmSetWindowAttribute(
                self.hwnd,
                DWMWA_TEXT_COLOR,
                (&raw const p.text).cast(),
                size_of::<u32>() as u32,
            );
            let _ = DwmSetWindowAttribute(
                self.hwnd,
                DWMWA_BORDER_COLOR,
                (&raw const p.border).cast(),
                size_of::<u32>() as u32,
            );
            // Force immediate non-client frame repaint on Win10 after runtime dark/light switch
            let _ = SetWindowPos(
                self.hwnd,
                0,
                0,
                0,
                0,
                0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_FRAMECHANGED,
            );
        }
    }

    fn update_window_title(&self) {
        let title = to_wide_nul(tr(
            self.lang,
            "RustWin OS — Диспетчер задач и Настройки",
            "RustWin OS — Task Manager & Settings",
        ));
        unsafe {
            let _ = SetWindowTextW(self.hwnd, title.as_ptr());
        }
    }

    /// Lightweight debounced background refresh when the Hub window is activated or clicked
    /// from the taskbar/dock (`WM_ACTIVATE` / `WM_COPYDATA`). Zero UI-thread blocking and 0 VRAM.
    fn refresh_active_tab_quiet(&mut self) {
        const ACTIVATE_DEBOUNCE: Duration = Duration::from_secs(2);
        if self.last_activate_refresh.elapsed() < ACTIVATE_DEBOUNCE {
            return;
        }
        self.last_activate_refresh = Instant::now();
        if let Ok(g) = self.shared.lock() {
            g.force_refresh.store(true, Ordering::Release);
        }
        match self.tab {
            HubTab::Processes | HubTab::Audio | HubTab::Startup | HubTab::About => {}
            HubTab::Apps => {
                if !self.apps_loading {
                    self.start_apps_scan_bg();
                }
            }
            HubTab::Notifications => {
                if !self.notifs_loading {
                    self.start_notifs_scan_bg();
                }
            }
            HubTab::Settings => {
                self.start_autopilot_scan_bg();
                if !self.hw_controls_loading {
                    self.start_hw_controls_scan_bg();
                }
            }
            HubTab::System => {
                let can_scan_cache = self
                    .cache_state
                    .lock()
                    .is_ok_and(|g| !g.scanning && !g.cleaning);
                if can_scan_cache {
                    self.start_cache_scan_bg();
                }
                match self.system_subtab {
                    SystemSubTab::Overview if !self.drift_loading => self.start_drift_scan_bg(),
                    SystemSubTab::Services if !self.services_loading => {
                        self.start_services_scan_bg();
                    }
                    SystemSubTab::Tasks if !self.tasks_loading => self.start_tasks_scan_bg(),
                    SystemSubTab::NetDisk if !self.net_disk_loading => {
                        self.start_net_disk_scan_bg(None);
                    }
                    SystemSubTab::Crashes if !self.events_loading => self.start_events_scan_bg(),
                    SystemSubTab::Doctor if !self.doctor_v2_loading => {
                        // Never trigger DDC/CI I2C monitor probes on window re-activation (alt-tab).
                        self.start_doctor_v2_scan_bg(!self.doctor_v2_loaded);
                    }
                    SystemSubTab::Tools => {
                        self.start_active_tools_section_scan_bg(true);
                    }
                    _ => {}
                }
            }
        }
    }

    fn start_cache_scan_bg(&self) {
        let should_run = if let Ok(mut g) = self.cache_state.lock() {
            if g.scanning || g.cleaning {
                false
            } else {
                g.scanning = true;
                true
            }
        } else {
            false
        };
        if !should_run {
            return;
        }
        let state_ref = Arc::clone(&self.cache_state);
        let hwnd = self.hwnd;
        let _ = std::thread::Builder::new()
            .name("rustwin-hub-cache-scan".into())
            .spawn(move || {
                let cats = rustwin_vram::space_clean::scan_cache_categories();
                if let Ok(mut g) = state_ref.lock() {
                    g.categories = cats;
                    g.scanning = false;
                    g.scanned_once = true;
                }
                unsafe {
                    let _ = PostMessageW(hwnd, WM_APP_CACHE_DONE, 0, 0);
                }
            });
    }

    fn start_cache_clean_bg(&mut self) {
        let selected: Vec<&'static str> = self.cache_selected.iter().copied().collect();
        if selected.is_empty() {
            self.set_toast(
                tr(
                    self.lang,
                    "Выберите хотя бы одну категорию для очистки",
                    "Select at least one category to clean",
                ),
                true,
            );
            return;
        }
        let should_run = if let Ok(mut g) = self.cache_state.lock() {
            if g.scanning || g.cleaning {
                false
            } else {
                g.cleaning = true;
                true
            }
        } else {
            false
        };
        if !should_run {
            return;
        }
        let state_ref = Arc::clone(&self.cache_state);
        let hwnd = self.hwnd;
        let _ = std::thread::Builder::new()
            .name("rustwin-hub-cache-clean".into())
            .spawn(move || {
                let summary = rustwin_vram::space_clean::clean_selected_categories(&selected, true);
                let refreshed = rustwin_vram::space_clean::scan_cache_categories();
                if let Ok(mut g) = state_ref.lock() {
                    g.categories = refreshed;
                    g.last_summary = Some(summary);
                    g.cleaning = false;
                    g.scanned_once = true;
                }
                unsafe {
                    let _ = PostMessageW(hwnd, WM_APP_CACHE_DONE, 1, 0);
                }
            });
        self.set_toast(
            tr(
                self.lang,
                "Очистка выбранных категорий в фоне...",
                "Cleaning selected categories in background...",
            ),
            false,
        );
    }

    fn sync_cache_selection_defaults(&mut self) {
        if self.cache_selection_seeded {
            return;
        }
        if let Ok(g) = self.cache_state.lock()
            && !g.categories.is_empty()
        {
            self.cache_selected.clear();
            for c in &g.categories {
                if c.safe_auto_clean {
                    self.cache_selected.insert(c.id);
                }
            }
            self.cache_selection_seeded = true;
        }
    }

    fn clear_tooltip_state(&mut self) {
        self.hovered_tip = None;
        self.pinned_tip = None;
        self.tip_visible = false;
        self.active_tip_rect = None;
        if self.hwnd != 0 {
            unsafe {
                let _ = KillTimer(self.hwnd, HOVER_TIP_TIMER_ID);
            }
        }
    }

    fn draw_info_tip_icon(
        &mut self,
        hdc: isize,
        canvas: PixelCanvas,
        x: i32,
        cy: i32,
        key: TipKey,
        p: &Palette,
    ) -> i32 {
        let sz = self.dip(18);
        let rc = Rect::new(x, cy - sz / 2, sz, sz);
        let hov = rc.contains(self.hover_pt.0, self.hover_pt.1)
            || self.pinned_tip.is_some_and(|(k, _)| k == key);
        draw_info_icon(hdc, canvas, x + sz / 2, cy, self.dip(7).max(5), hov, p);
        self.tips.push(TipZone {
            rect: rc,
            key,
            is_icon: true,
        });
        rc.right
    }

    fn start_apps_scan_bg(&mut self) {
        if self.apps_loading || self.hwnd == 0 {
            return;
        }
        self.apps_loading = true;
        let slot = Arc::clone(&self.apps_bg);
        let hwnd = self.hwnd;
        let _ = std::thread::Builder::new()
            .name("rustwin-hub-apps-scan".into())
            .spawn(move || {
                let list = apps::collect_installed_apps();
                let catalog_ids = dream_suite::compute_installed_catalog_ids(&list);
                let incumbents = rustwin_vram::suite_catalog::detect_paid_incumbents();
                let core_sizes_kb = probe_core_tool_sizes_kb();
                let core_install_dir = current_rustwin_install_dir();
                if let Ok(mut g) = slot.lock() {
                    *g = Some(AppsScanResult {
                        apps: list,
                        catalog_ids,
                        incumbents,
                        core_sizes_kb,
                        core_install_dir,
                    });
                }
                unsafe {
                    let _ = PostMessageW(hwnd, WM_APP_APPS_DONE, 0, 0);
                }
            });
    }

    fn start_modules_scan_bg(&mut self) {
        if self.modules_loading || self.hwnd == 0 {
            return;
        }
        self.modules_loading = true;
        let slot = Arc::clone(&self.modules_bg);
        let hwnd = self.hwnd;
        let _ = std::thread::Builder::new()
            .name("rustwin-hub-modules-scan".into())
            .spawn(move || {
                let st = collect_rustwin_modules_state();
                if let Ok(mut g) = slot.lock() {
                    *g = Some(st);
                }
                unsafe {
                    let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_DONE, 17, 0);
                }
            });
    }

    fn start_custom_plugins_scan_bg(&mut self) {
        if self.custom_plugins_loading || self.hwnd == 0 {
            return;
        }
        self.custom_plugins_loading = true;
        let slot = Arc::clone(&self.custom_plugins_bg);
        let hwnd = self.hwnd;
        let _ = std::thread::Builder::new()
            .name("rustwin-hub-plugins-scan".into())
            .spawn(move || {
                let res = rustwin_vram::plugins::load_local_plugins();
                if let Ok(mut g) = slot.lock() {
                    *g = Some(res);
                }
                unsafe {
                    let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_DONE, 18, 0);
                }
            });
    }

    fn start_startup_scan_bg(&mut self) {
        if self.hwnd == 0 {
            return;
        }
        let slot = Arc::clone(&self.startup_bg);
        let hwnd = self.hwnd;
        let _ = std::thread::Builder::new()
            .name("rustwin-hub-startup-scan".into())
            .spawn(move || {
                let rows = collect_startup_rows();
                if let Ok(mut g) = slot.lock() {
                    *g = Some(rows);
                }
                unsafe {
                    let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_DONE, 19, 0);
                }
            });
    }

    fn start_toggle_startup_bg(&mut self, row: StartupRow) {
        let lang = self.lang;
        let hwnd = self.hwnd;
        if hwnd == 0 {
            match toggle_startup_row(&row, lang) {
                Ok(m) => self.set_toast(m, false),
                Err(e) => self.set_toast(e, true),
            }
            return;
        }
        let slot = Arc::clone(&self.subsystem_mutation_result);
        let name = row.name.clone();
        let _ = std::thread::Builder::new()
            .name("rustwin-hub-startup-toggle".into())
            .spawn(move || {
                let (msg, is_err, refresh_kind) = match toggle_startup_row(&row, lang) {
                    Ok(m) => (m, false, 16),
                    Err(e) => (e, true, 0),
                };
                if let Ok(mut g) = slot.lock() {
                    g.push_back((msg, is_err, refresh_kind));
                }
                unsafe {
                    let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_MUTATION_DONE, 0, 0);
                }
            });
        self.set_toast(
            format!("{} {name}...", tr(lang, "Обновление автозагрузки", "Updating startup")),
            false,
        );
    }

    fn start_purge_standby_bg(&mut self) {
        let lang = self.lang;
        let hwnd = self.hwnd;
        let slot = Arc::clone(&self.subsystem_mutation_result);
        if std::thread::Builder::new()
            .name("rustwin-hub-purge-standby".into())
            .spawn(move || {
                let (msg, is_err, refresh_kind) = match rustwin_vram::ipc::send_request(
                    "{\"cmd\":\"ram.emergency_rescue\"}",
                    15_000,
                ) {
                    Ok(j) if rustwin_vram::ipc::ipc_get_bool(&j, "ok") == Some(true) => {
                        let mb = rustwin_vram::ipc::ipc_get_u64(&j, "freed_mib").unwrap_or(0);
                        let trimmed = rustwin_vram::ipc::ipc_get_u64(&j, "trimmed_procs").unwrap_or(0);
                        let commit = rustwin_vram::ipc::ipc_get_u64(&j, "commit_pct");
                        let text = if let Some(c) = commit {
                            format!(
                                "{}: +{mb} MiB · {} {trimmed} · Commit {c}%",
                                tr(lang, "Аварийная очистка RAM", "Emergency RAM Rescue"),
                                tr(lang, "ужато проц.:", "trimmed:")
                            )
                        } else {
                            format!(
                                "{}: +{mb} MiB",
                                tr(lang, "Аварийная очистка RAM", "Emergency RAM Rescue")
                            )
                        };
                        (text, false, 17)
                    }
                    _ => match rustwin_vram::ipc::send_request(
                        "{\"cmd\":\"basis.purge_standby\"}",
                        2000,
                    ) {
                        Ok(j) if rustwin_vram::ipc::ipc_get_bool(&j, "ok") == Some(true) => {
                            let mb = rustwin_vram::ipc::ipc_get_u64(&j, "freed_mib").unwrap_or(0);
                            (
                                format!(
                                    "{}: +{mb} MiB",
                                    tr(lang, "Standby RAM очищен", "Standby RAM purged")
                                ),
                                false,
                                17,
                            )
                        }
                        _ => {
                            let res = rustwin_vram::doctor::repair_card(
                                rustwin_vram::doctor::DoctorCardId::GpuWarpRam,
                                false,
                            );
                            (res.message, !res.ok, if res.ok { 17 } else { 0 })
                        }
                    },
                };
                if let Ok(mut g) = slot.lock() {
                    g.push_back((msg, is_err, refresh_kind));
                }
                if hwnd != 0 {
                    unsafe {
                        let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_MUTATION_DONE, 0, 0);
                    }
                }
            })
            .is_err()
        {
            self.set_toast(
                tr(lang, "Не удалось запустить очистку RAM", "Failed to start RAM rescue worker"),
                true,
            );
            return;
        }
        self.set_toast(
            tr(lang, "Аварийная очистка RAM / Standby...", "Running emergency RAM rescue..."),
            false,
        );
    }

    fn start_plugin_approval_bg(
        &mut self,
        plugin: rustwin_vram::plugins::LocalPlugin,
        approve: bool,
    ) {
        let lang = self.lang;
        let hwnd = self.hwnd;
        let slot = Arc::clone(&self.subsystem_mutation_result);
        let pname = plugin.name.clone();
        let _ = std::thread::Builder::new()
            .name("rustwin-hub-plugin-consent".into())
            .spawn(move || {
                let (msg, is_err) = match rustwin_vram::plugins::set_plugin_approval(&plugin, approve)
                {
                    Ok(()) => (
                        format!(
                            "{pname} → {}",
                            if approve {
                                tr(lang, "ОДОБРЕНО", "APPROVED")
                            } else {
                                tr(lang, "ОТКЛЮЧЕНО", "REVOKED")
                            }
                        ),
                        false,
                    ),
                    Err(e) => (e, true),
                };
                if let Ok(mut g) = slot.lock() {
                    g.push_back((msg, is_err, 15));
                }
                if hwnd != 0 {
                    unsafe {
                        let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_MUTATION_DONE, 0, 0);
                    }
                }
            });
    }

    fn has_active_search_field(&self) -> bool {
        match self.tab {
            HubTab::Processes => true,
            HubTab::Apps => matches!(self.apps_subtab, AppsSubTab::Installed | AppsSubTab::DreamSuite),
            HubTab::Notifications | HubTab::Startup => true,
            HubTab::System => matches!(
                self.system_subtab,
                SystemSubTab::Services
                    | SystemSubTab::Tasks
                    | SystemSubTab::NetDisk
                    | SystemSubTab::Crashes
            ),
            HubTab::Audio | HubTab::Settings | HubTab::About => false,
        }
    }

    fn paste_clipboard_into_active_search(&mut self) -> bool {
        let max_read = if self.tab == HubTab::Processes && self.run_bar_active {
            512
        } else {
            256
        };
        let Some(raw) = rustwin_vram::clipboard_io::read_clipboard_text(self.hwnd, max_read) else {
            return false;
        };
        match self.tab {
            HubTab::Processes if self.run_bar_active => {
                append_sanitized_search_paste(&mut self.run_input, &raw, HUB_RUN_INPUT_MAX_CHARS)
            }
            HubTab::Processes => {
                self.search_focused = true;
                if append_sanitized_search_paste(&mut self.search_query, &raw, HUB_SEARCH_MAX_CHARS) {
                    self.proc_cache_dirty = true;
                    self.proc_scroll = 0;
                    true
                } else {
                    false
                }
            }
            HubTab::Apps if self.apps_subtab == AppsSubTab::DreamSuite => {
                self.search_focused = true;
                if append_sanitized_search_paste(&mut self.suite_search, &raw, HUB_SEARCH_MAX_CHARS) {
                    self.suite_scroll = 0;
                    true
                } else {
                    false
                }
            }
            HubTab::Apps if self.apps_subtab == AppsSubTab::Installed => {
                self.search_focused = true;
                if append_sanitized_search_paste(&mut self.apps_search, &raw, HUB_SEARCH_MAX_CHARS) {
                    self.apps_scroll = 0;
                    true
                } else {
                    false
                }
            }
            HubTab::Notifications => {
                self.search_focused = true;
                if append_sanitized_search_paste(&mut self.notifs_search, &raw, HUB_SEARCH_MAX_CHARS) {
                    self.notifs_scroll = 0;
                    true
                } else {
                    false
                }
            }
            HubTab::Startup => {
                self.search_focused = true;
                if append_sanitized_search_paste(&mut self.startup_search, &raw, HUB_SEARCH_MAX_CHARS) {
                    self.startup_scroll = 0;
                    true
                } else {
                    false
                }
            }
            HubTab::System => match self.system_subtab {
                SystemSubTab::Services => {
                    self.search_focused = true;
                    if append_sanitized_search_paste(&mut self.services_search, &raw, HUB_SEARCH_MAX_CHARS) {
                        self.services_scroll = 0;
                        true
                    } else {
                        false
                    }
                }
                SystemSubTab::Tasks => {
                    self.search_focused = true;
                    if append_sanitized_search_paste(&mut self.tasks_search, &raw, HUB_SEARCH_MAX_CHARS) {
                        self.tasks_scroll = 0;
                        true
                    } else {
                        false
                    }
                }
                SystemSubTab::NetDisk => {
                    self.search_focused = true;
                    if append_sanitized_search_paste(&mut self.net_disk_search, &raw, HUB_SEARCH_MAX_CHARS) {
                        self.net_disk_scroll = 0;
                        true
                    } else {
                        false
                    }
                }
                SystemSubTab::Crashes => {
                    self.search_focused = true;
                    if append_sanitized_search_paste(&mut self.events_search, &raw, HUB_SEARCH_MAX_CHARS) {
                        self.events_scroll = 0;
                        true
                    } else {
                        false
                    }
                }
                _ => false,
            },
            _ => false,
        }
    }

    fn toggle_rustwin_module(&mut self, kind: ModuleToggleKind) {
        let lang = self.lang;
        let hwnd = self.hwnd;
        let slot = Arc::clone(&self.subsystem_mutation_result);
        match kind {
            ModuleToggleKind::GpuShield => {
                let next = !self.autopilot_enabled;
                self.modules_state.gpu_lease_auto_yield = next;
                self.set_autopilot_bg(next, true);
                let _ = std::thread::Builder::new()
                    .name("rustwin-hub-mod-gpu".into())
                    .spawn(move || {
                        let _ = persist_manifest_bool_keys(&[("gpu_lease_auto_yield", next)], false);
                    });
            }
            ModuleToggleKind::Pad => {
                let next = !self.modules_state.pad_registered;
                self.modules_state.pad_registered = next;
                let flag = if next { "--register" } else { "--unregister" };
                let _ = std::thread::Builder::new()
                    .name("rustwin-hub-mod-pad".into())
                    .spawn(move || {
                        let cli = rustwin_vram::paths::sibling_exe("rustwin.exe");
                        let ok = Command::new(&cli)
                            .args(["pad", flag])
                            .stdin(Stdio::null())
                            .stdout(Stdio::null())
                            .stderr(Stdio::null())
                            .creation_flags(0x0800_0000)
                            .status()
                            .is_ok_and(|s| s.success());
                        let msg = if ok {
                            if next {
                                tr(lang, "RustWin Pad связан с .txt (HKCU)", "RustWin Pad associated with .txt (HKCU)")
                            } else {
                                tr(lang, "Ассоциация RustWin Pad (.txt) снята", "RustWin Pad (.txt) association removed")
                            }
                            .to_string()
                        } else {
                            tr(lang, "Не удалось обновить ассоциацию RustWin Pad", "Failed to update RustWin Pad association").to_string()
                        };
                        if let Ok(mut g) = slot.lock() {
                            g.push_back((msg, !ok, 14));
                        }
                        if hwnd != 0 {
                            unsafe {
                                let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_MUTATION_DONE, 0, 0);
                            }
                        }
                    });
            }
            ModuleToggleKind::Snip
            | ModuleToggleKind::Palette
            | ModuleToggleKind::Bar
            | ModuleToggleKind::Border => {
                let (updates, reload_hk, label, next_val): (Vec<(&'static str, bool)>, bool, &'static str, bool) = match kind {
                    ModuleToggleKind::Snip => {
                        let next = !self.modules_state.snip_annotate;
                        self.modules_state.snip_annotate = next;
                        (vec![("snip_annotate", next)], true, tr(lang, "Скриншотер", "Snip & Annotate"), next)
                    }
                    ModuleToggleKind::Palette => {
                        let next = !self.modules_state.palette_hotkeys;
                        self.modules_state.palette_hotkeys = next;
                        self.modules_state.clipboard_history = next;
                        (
                            vec![("palette_hotkeys", next), ("clipboard_history", next)],
                            true,
                            tr(lang, "Палитра команд и буфер", "Command Palette & Clipboard"),
                            next,
                        )
                    }
                    ModuleToggleKind::Bar => {
                        let next = !self.modules_state.stage_a_floating_wings;
                        self.modules_state.stage_a_floating_wings = next;
                        (
                            vec![("stage_a_floating_wings", next)],
                            false,
                            tr(lang, "Плавающая панель", "Floating Bar"),
                            next,
                        )
                    }
                    ModuleToggleKind::Border => {
                        let next = !self.modules_state.active_border;
                        self.modules_state.active_border = next;
                        (
                            vec![("active_border", next)],
                            true,
                            tr(lang, "Подсветка активного окна", "Active Window Border"),
                            next,
                        )
                    }
                    ModuleToggleKind::Pad | ModuleToggleKind::GpuShield => unreachable!(),
                };
                let launch_bar = matches!(kind, ModuleToggleKind::Bar) && next_val;
                let _ = std::thread::Builder::new()
                    .name("rustwin-hub-mod-save".into())
                    .spawn(move || {
                        let res = persist_manifest_bool_keys(&updates, reload_hk);
                        if res.is_ok() && launch_bar {
                            let bar = rustwin_vram::paths::sibling_exe("rustwin-bar.exe");
                            if bar.is_file() {
                                let _ = Command::new(&bar)
                                    .stdin(Stdio::null())
                                    .stdout(Stdio::null())
                                    .stderr(Stdio::null())
                                    .spawn();
                            }
                        }
                        let (msg, is_err) = match res {
                            Ok(()) => (
                                format!(
                                    "{label} → {}",
                                    if next_val {
                                        tr(lang, "ВКЛ", "ON")
                                    } else {
                                        tr(lang, "ВЫКЛ", "OFF")
                                    }
                                ),
                                false,
                            ),
                            Err(e) => (e, true),
                        };
                        if let Ok(mut g) = slot.lock() {
                            g.push_back((msg, is_err, 14));
                        }
                        if hwnd != 0 {
                            unsafe {
                                let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_MUTATION_DONE, 0, 0);
                            }
                        }
                    });
            }
        }
    }

    fn start_notifs_scan_bg(&mut self) {
        if self.hwnd == 0 {
            return;
        }
        self.notifs_loading = true;
        self.notif_queue.enqueue(notifs::NotifJobKind::Refresh);
    }

    fn start_update_check_bg(&mut self) {
        if self.hwnd == 0 {
            return;
        }
        if self
            .update_busy
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            self.set_toast(
                tr(
                    self.lang,
                    "Операция обновления уже выполняется...",
                    "Update operation already in progress...",
                ),
                false,
            );
            return;
        }
        if let Ok(mut st) = self.update_state.lock() {
            *st = about::UpdateUiState::Checking;
        }
        let state = Arc::clone(&self.update_state);
        let busy = Arc::clone(&self.update_busy);
        let hwnd = self.hwnd;
        let spawn_res = std::thread::Builder::new()
            .name("rustwin-hub-updater-check".into())
            .spawn(move || {
                struct BusyReset(Arc<AtomicBool>);
                impl Drop for BusyReset {
                    fn drop(&mut self) {
                        self.0.store(false, Ordering::Release);
                    }
                }
                let _guard = BusyReset(busy);
                let next_state = match rustwin_vram::updater::check_latest_release(env!(
                    "CARGO_PKG_VERSION"
                )) {
                    Ok(info) if info.update_available => about::UpdateUiState::Available(info),
                    Ok(info) => {
                        let latest = if info.latest_tag.is_empty() {
                            info.latest_version
                        } else {
                            info.latest_tag
                        };
                        about::UpdateUiState::UpToDate { latest }
                    }
                    Err(e) => about::UpdateUiState::Error(e),
                };
                if let Ok(mut st) = state.lock() {
                    *st = next_state;
                }
                unsafe {
                    let _ = PostMessageW(hwnd, WM_APP_UPDATE_STATE, 1, 0);
                }
            });
        if let Err(e) = spawn_res {
            self.update_busy.store(false, Ordering::Release);
            let msg = format!("updater thread spawn failed: {e}");
            if let Ok(mut st) = self.update_state.lock() {
                *st = about::UpdateUiState::Error(msg.clone());
            }
            self.set_toast(msg, true);
        }
    }

    fn start_update_apply_bg(&mut self) {
        if self.hwnd == 0 {
            return;
        }
        let release = self.update_state.lock().ok().and_then(|st| match &*st {
            about::UpdateUiState::Available(info) => Some(info.clone()),
            _ => None,
        });
        let Some(info) = release else {
            return;
        };
        if self
            .update_busy
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            self.set_toast(
                tr(
                    self.lang,
                    "Загрузка обновления уже выполняется...",
                    "Update download already in progress...",
                ),
                false,
            );
            return;
        }
        let scope = rustwin_vram::updater::detect_current_install_scope();
        if scope == rustwin_vram::updater::UpdateScope::Portable {
            self.update_busy.store(false, Ordering::Release);
            self.open_verified_update_url();
            return;
        }
        if scope == rustwin_vram::updater::UpdateScope::User
            && rustwin_vram::updater::is_process_elevated()
        {
            self.update_busy.store(false, Ordering::Release);
            let msg = tr(
                self.lang,
                "RustWin Hub запущен от администратора, а установка пользовательская — перезапустите Hub без прав администратора для обновления.",
                "Elevated Hub cannot apply a User-scope update directly; restart Hub as standard user.",
            )
            .to_string();
            if let Ok(mut st) = self.update_state.lock() {
                *st = about::UpdateUiState::Error(msg.clone());
            }
            self.set_toast(msg, true);
            return;
        }
        if let Ok(mut st) = self.update_state.lock() {
            *st = about::UpdateUiState::Downloading {
                done: 0,
                total: info.setup_asset_size,
                stage: "Downloading SHA256SUMS.txt...".into(),
            };
        }
        let state = Arc::clone(&self.update_state);
        let busy = Arc::clone(&self.update_busy);
        let hwnd = self.hwnd;
        let spawn_res = std::thread::Builder::new()
            .name("rustwin-hub-updater-apply".into())
            .spawn(move || {
                struct BusyReset(Arc<AtomicBool>);
                impl Drop for BusyReset {
                    fn drop(&mut self) {
                        self.0.store(false, Ordering::Release);
                    }
                }
                let _guard = BusyReset(busy);
                let mut last_post_done = 0u64;
                let mut last_stage = String::new();
                let mut last_post_at = Instant::now() - Duration::from_secs(1);
                let dl = rustwin_vram::updater::download_and_verify_update(
                    &info,
                    |done, total, stage| {
                        let stage_changed = stage != last_stage;
                        let finished = total > 0 && done >= total;
                        let byte_step = done.saturating_sub(last_post_done) >= 64 * 1024;
                        let time_step = last_post_at.elapsed() >= Duration::from_millis(60);
                        if stage_changed || finished || (byte_step && time_step) {
                            last_post_done = done;
                            if stage_changed {
                                last_stage = stage.to_string();
                            }
                            last_post_at = Instant::now();
                            if let Ok(mut st) = state.lock() {
                                *st = about::UpdateUiState::Downloading {
                                    done,
                                    total,
                                    stage: stage.to_string(),
                                };
                            }
                            unsafe {
                                let _ = PostMessageW(hwnd, WM_APP_UPDATE_STATE, 0, 0);
                            }
                        }
                    },
                );
                let final_state = match dl {
                    Ok(art) => {
                        if let Ok(mut st) = state.lock() {
                            *st = about::UpdateUiState::Downloading {
                                done: art.bytes,
                                total: art.bytes,
                                stage: "Launching installer...".into(),
                            };
                        }
                        unsafe {
                            let _ = PostMessageW(hwnd, WM_APP_UPDATE_STATE, 0, 0);
                        }
                        let scope = rustwin_vram::updater::detect_current_install_scope();
                        match rustwin_vram::updater::launch_verified_installer(
                            &art,
                            scope,
                            // Open the setup window: a silent file swap cannot offer the replacements or a
                            // full reinstall.
                            false,
                        ) {
                            Ok(()) => about::UpdateUiState::Launched {
                                tag: art.tag,
                                sha256_short: about::short_sha256(&art.actual_sha256),
                            },
                            Err(e) => about::UpdateUiState::Error(e),
                        }
                    }
                    Err(e) => about::UpdateUiState::Error(e),
                };
                if let Ok(mut st) = state.lock() {
                    *st = final_state;
                }
                unsafe {
                    let _ = PostMessageW(hwnd, WM_APP_UPDATE_STATE, 1, 0);
                }
            });
        if let Err(e) = spawn_res {
            self.update_busy.store(false, Ordering::Release);
            let msg = format!("updater apply thread spawn failed: {e}");
            if let Ok(mut st) = self.update_state.lock() {
                *st = about::UpdateUiState::Error(msg.clone());
            }
            self.set_toast(msg, true);
        }
    }

    fn open_verified_update_url(&mut self) {
        let raw_url = self.update_state.lock().ok().and_then(|st| match &*st {
            about::UpdateUiState::Available(info) => Some(info.html_url.clone()),
            _ => None,
        });
        let Some(url) = raw_url else {
            return;
        };
        match about::validate_release_page_url(&url) {
            Ok(safe_url) => {
                std::thread::spawn(move || {
                    let _ = open_shell_target(&safe_url);
                });
                self.set_toast(
                    tr(
                        self.lang,
                        "Открывается страница релиза на GitHub...",
                        "Opening GitHub release page...",
                    ),
                    false,
                );
            }
            Err(err) => {
                self.set_toast(
                    format!(
                        "{}: {err}",
                        tr(self.lang, "URL релиза отклонён", "Release URL rejected")
                    ),
                    true,
                );
            }
        }
    }

    fn start_services_scan_bg(&mut self) {
        if self.services_loading || self.hwnd == 0 {
            return;
        }
        self.services_loading = true;
        let slot = Arc::clone(&self.services_bg);
        let hwnd = self.hwnd;
        let _ = std::thread::Builder::new()
            .name("rustwin-hub-services-scan".into())
            .spawn(move || {
                let list = subsystems::collect_services();
                if let Ok(mut g) = slot.lock() {
                    *g = Some(list);
                }
                unsafe {
                    let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_DONE, 1, 0);
                }
            });
    }

    fn start_tasks_scan_bg(&mut self) {
        if self.tasks_loading || self.hwnd == 0 {
            return;
        }
        self.tasks_loading = true;
        let slot = Arc::clone(&self.tasks_bg);
        let hwnd = self.hwnd;
        let _ = std::thread::Builder::new()
            .name("rustwin-hub-tasks-scan".into())
            .spawn(move || {
                let list = subsystems::collect_scheduled_tasks();
                if let Ok(mut g) = slot.lock() {
                    *g = Some(list);
                }
                unsafe {
                    let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_DONE, 2, 0);
                }
            });
    }

    fn start_events_scan_bg(&mut self) {
        if self.events_loading || self.hwnd == 0 {
            return;
        }
        self.events_loading = true;
        let slot = Arc::clone(&self.events_bg);
        let handles_slot = Arc::clone(&self.handle_anomalies_bg);
        let dumps_slot = Arc::clone(&self.minidumps_bg);
        let hwnd = self.hwnd;
        let _ = std::thread::Builder::new()
            .name("rustwin-hub-events-scan".into())
            .spawn(move || {
                let list = subsystems::collect_crash_events();
                let anomalies = net_disk::scan_handle_anomalies(3000);
                let dumps = rustwin_vram::minidump_ram::scan_system_minidumps_report(5);
                if let Ok(mut g) = slot.lock() {
                    *g = Some(list);
                }
                if let Ok(mut g) = handles_slot.lock() {
                    *g = Some(anomalies);
                }
                if let Ok(mut g) = dumps_slot.lock() {
                    *g = Some(dumps);
                }
                unsafe {
                    let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_DONE, 3, 0);
                }
            });
    }

    fn start_net_disk_scan_bg(&mut self, drive: Option<String>) {
        if self.net_disk_loading || self.hwnd == 0 {
            return;
        }
        self.net_disk_loading = true;
        let slot = Arc::clone(&self.net_disk_bg);
        let hwnd = self.hwnd;
        let _ = std::thread::Builder::new()
            .name("rustwin-hub-netdisk-scan".into())
            .spawn(move || {
                let snap = net_disk::collect_net_disk_snapshot(drive.as_deref());
                if let Ok(mut g) = slot.lock() {
                    *g = Some(snap);
                }
                unsafe {
                    let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_DONE, 5, 0);
                }
            });
    }

    fn filtered_net_procs_indices(&self) -> Vec<usize> {
        let q = self.net_disk_search.trim().to_ascii_lowercase();
        self.net_disk
            .net_procs
            .iter()
            .enumerate()
            .filter_map(|(i, np)| {
                if q.is_empty()
                    || np.name.to_ascii_lowercase().contains(&q)
                    || np.top_remote.to_ascii_lowercase().contains(&q)
                    || np.pid.to_string().contains(&q)
                {
                    Some(i)
                } else {
                    None
                }
            })
            .collect()
    }

    fn filtered_listening_ports_indices(&self) -> Vec<usize> {
        let q = self.net_disk_search.trim().to_ascii_lowercase();
        self.net_disk
            .listening_ports
            .iter()
            .enumerate()
            .filter_map(|(i, ep)| {
                if q.is_empty()
                    || ep.proto.to_ascii_lowercase().contains(&q)
                    || ep.local_addr.to_ascii_lowercase().contains(&q)
                    || ep.local_port.to_string().contains(&q)
                    || ep.process_name.to_ascii_lowercase().contains(&q)
                    || ep.pid.to_string().contains(&q)
                    || ep.state.to_ascii_lowercase().contains(&q)
                {
                    Some(i)
                } else {
                    None
                }
            })
            .collect()
    }

    fn start_tools_scan_bg(&mut self) {
        if self.tools_state.loading || self.hwnd == 0 {
            return;
        }
        self.tools_state.loading = true;
        let slot = Arc::clone(&self.tools_state.bg_snapshot);
        let hwnd = self.hwnd;
        if std::thread::Builder::new()
            .name("rustwin-hub-tools-scan".into())
            .spawn(move || {
                let snap = tools_panel::collect_tools_snapshot();
                if let Ok(mut g) = slot.lock() {
                    *g = Some(snap);
                }
                unsafe {
                    let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_DONE, 11, 0);
                }
            })
            .is_err()
        {
            self.tools_state.loading = false;
        }
    }

    fn start_fs_privacy_scan_bg(&mut self) {
        if self.tools_state.fs_loading || self.hwnd == 0 {
            return;
        }
        self.tools_state.fs_loading = true;
        let slot = Arc::clone(&self.tools_state.fs_bg);
        let hwnd = self.hwnd;
        if std::thread::Builder::new()
            .name("rustwin-hub-fs-privacy".into())
            .spawn(move || {
                let snap = tools_panel::collect_fs_privacy_snapshot();
                if let Ok(mut g) = slot.lock() {
                    *g = Some(snap);
                }
                unsafe {
                    let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_DONE, 13, 0);
                }
            })
            .is_err()
        {
            self.tools_state.fs_loading = false;
        }
    }

    fn start_diagnostics_scan_bg(&mut self, include_pulse: bool) {
        if self.tools_state.diag_loading || self.hwnd == 0 {
            return;
        }
        self.tools_state.diag_loading = true;
        let slot = Arc::clone(&self.tools_state.diag_bg);
        let hwnd = self.hwnd;
        if std::thread::Builder::new()
            .name("rustwin-hub-diag-scan".into())
            .spawn(move || {
                let snap = tools_panel::collect_diagnostics_snapshot(include_pulse);
                if let Ok(mut g) = slot.lock() {
                    *g = Some(snap);
                }
                unsafe {
                    let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_DONE, 14, 0);
                }
            })
            .is_err()
        {
            self.tools_state.diag_loading = false;
        }
    }

    fn start_net_pulse_bg(&mut self) {
        if self.tools_state.net_pinging || self.hwnd == 0 {
            return;
        }
        self.tools_state.net_pinging = true;
        let slot = Arc::clone(&self.tools_state.net_pulse_bg);
        let hwnd = self.hwnd;
        if std::thread::Builder::new()
            .name("rustwin-hub-net-pulse".into())
            .spawn(move || {
                let pulse = rustwin_vram::net_diag::quick_network_pulse();
                if let Ok(mut g) = slot.lock() {
                    *g = Some(pulse);
                }
                unsafe {
                    let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_DONE, 16, 0);
                }
            })
            .is_err()
        {
            self.tools_state.net_pinging = false;
        }
    }

    fn start_connectivity_scan_bg(&mut self) {
        if self.tools_state.conn_loading || self.hwnd == 0 {
            return;
        }
        self.tools_state.conn_loading = true;
        let slot = Arc::clone(&self.tools_state.conn_bg);
        let hwnd = self.hwnd;
        if std::thread::Builder::new()
            .name("rustwin-hub-conn-scan".into())
            .spawn(move || {
                let snap = tools_panel::collect_connectivity_snapshot();
                if let Ok(mut g) = slot.lock() {
                    *g = Some(snap);
                }
                unsafe {
                    let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_DONE, 20, 0);
                }
            })
            .is_err()
        {
            self.tools_state.conn_loading = false;
        }
    }

    fn start_active_tools_section_scan_bg(&mut self, force: bool) {
        match self.tools_state.section {
            tools_panel::ToolsSection::System => {
                if force || (!self.tools_state.loaded && !self.tools_state.loading) {
                    self.start_tools_scan_bg();
                }
            }
            tools_panel::ToolsSection::FsPrivacy => {
                if force || (!self.tools_state.fs_loaded && !self.tools_state.fs_loading) {
                    self.start_fs_privacy_scan_bg();
                }
            }
            tools_panel::ToolsSection::Diagnostics => {
                if force || (!self.tools_state.diag_loaded && !self.tools_state.diag_loading) {
                    let need_pulse = force || self.tools_state.diag_snapshot.net_pulse.is_none();
                    self.start_diagnostics_scan_bg(need_pulse);
                }
            }
            tools_panel::ToolsSection::Connectivity => {
                if force || (!self.tools_state.conn_loaded && !self.tools_state.conn_loading) {
                    self.start_connectivity_scan_bg();
                }
            }
        }
    }

    fn start_locksmith_check_bg(&mut self) {
        let raw = self.tools_state.locksmith_path.trim().to_string();
        if raw.is_empty() {
            self.set_toast(
                tr(
                    self.lang,
                    "Укажите или вставьте путь к файлу для проверки блокировок",
                    "Enter or paste a file path to inspect locks",
                ),
                true,
            );
            return;
        }
        if self.tools_state.locksmith_scanning || self.hwnd == 0 {
            return;
        }
        self.tools_state.locksmith_scanning = true;
        self.tools_state.locksmith_error = None;
        let slot = Arc::clone(&self.tools_state.locksmith_bg);
        let hwnd = self.hwnd;
        if std::thread::Builder::new()
            .name("rustwin-hub-locksmith".into())
            .spawn(move || {
                let res = rustwin_vram::locksmith::find_file_locks(std::path::Path::new(&raw));
                if let Ok(mut g) = slot.lock() {
                    *g = Some(res);
                }
                unsafe {
                    let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_DONE, 12, 0);
                }
            })
            .is_err()
        {
            self.tools_state.locksmith_scanning = false;
        }
    }

    fn handle_tools_action(&mut self, action: tools_panel::ToolsAction) {
        let lang = self.lang;
        match action {
            tools_panel::ToolsAction::SetSection(sec) => {
                self.tools_state.section = sec;
                self.tools_state.scroll = 0;
                self.tools_state.max_scroll = 0;
                self.confirm = None;
                self.start_active_tools_section_scan_bg(false);
            }
            tools_panel::ToolsAction::Refresh => {
                self.start_active_tools_section_scan_bg(true);
                self.set_toast(
                    tr(lang, "Обновление нативных инструментов...", "Refreshing native tools..."),
                    false,
                );
            }
            tools_panel::ToolsAction::LaunchColorPicker => {
                let exe = rustwin_vram::paths::sibling_exe("rustwin-palette.exe");
                match Command::new(&exe)
                    .arg("--color")
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                {
                    Ok(_) => self.set_toast(
                        tr(
                            lang,
                            "Запущена пипетка цвета (rustwin-palette --color)",
                            "Launched Color Picker (rustwin-palette --color)",
                        ),
                        false,
                    ),
                    Err(e) => self.set_toast(format!("{}: {e}", exe.display()), true),
                }
            }
            tools_panel::ToolsAction::PastePath => {
                if let Some(pasted) = self.tools_state.paste_from_clipboard(self.hwnd) {
                    self.set_toast(
                        format!(
                            "{}: {pasted}",
                            tr(lang, "Путь вставлен из буфера", "Path pasted from clipboard")
                        ),
                        false,
                    );
                } else {
                    self.set_toast(
                        tr(lang, "Буфер обмена не содержит текста", "Clipboard has no text"),
                        true,
                    );
                }
            }
            tools_panel::ToolsAction::CheckLocks => {
                self.start_locksmith_check_bg();
            }
            tools_panel::ToolsAction::RequestPosixDelete => {
                let path = self.tools_state.locksmith_path.trim().to_string();
                if path.is_empty() {
                    self.set_toast(
                        tr(lang, "Сначала укажите путь к файлу", "Enter a file path first"),
                        true,
                    );
                    return;
                }
                self.confirm = Some(ConfirmAction::PosixDeleteFile { path });
            }
            tools_panel::ToolsAction::KillLockHolder { pid, name } => {
                if is_protected_process(pid, std::process::id(), &name) {
                    self.set_toast(
                        format!(
                            "{}: {name} (PID {pid})",
                            tr(lang, "Защищённый системный процесс", "Protected system process")
                        ),
                        true,
                    );
                    return;
                }
                self.confirm = Some(ConfirmAction::KillProc {
                    pid,
                    name,
                    tree: false,
                });
            }
            tools_panel::ToolsAction::ToggleGlobalPrivacy { device, allow } => {
                let hwnd = self.hwnd;
                let slot = Arc::clone(&self.subsystem_mutation_result);
                let _ = std::thread::Builder::new()
                    .name("rustwin-hub-priv-glob".into())
                    .spawn(move || {
                        let (msg, is_err) = match rustwin_vram::privacy_ports::set_global_privacy_consent(device, allow) {
                            Ok(m) => (m, false),
                            Err(e) => (e, true),
                        };
                        if let Ok(mut g) = slot.lock() {
                            g.push_back((msg, is_err, 9));
                        }
                        if hwnd != 0 {
                            unsafe {
                                let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_MUTATION_DONE, 0, 0);
                            }
                        }
                    });
            }
            tools_panel::ToolsAction::ToggleAppPrivacy {
                device,
                app_key,
                allow,
            } => {
                let hwnd = self.hwnd;
                let slot = Arc::clone(&self.subsystem_mutation_result);
                let _ = std::thread::Builder::new()
                    .name("rustwin-hub-priv-app".into())
                    .spawn(move || {
                        let (msg, is_err) = match rustwin_vram::privacy_ports::set_app_privacy_consent(
                            device, &app_key, allow,
                        ) {
                            Ok(m) => (m, false),
                            Err(e) => (e, true),
                        };
                        if let Ok(mut g) = slot.lock() {
                            g.push_back((msg, is_err, 9));
                        }
                        if hwnd != 0 {
                            unsafe {
                                let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_MUTATION_DONE, 0, 0);
                            }
                        }
                    });
            }
            tools_panel::ToolsAction::ToggleAwake => match self.tools_state.toggle_awake() {
                Ok(true) => self.set_toast(
                    tr(
                        lang,
                        "Режим «Не спать» (Awake) включён — экран и ПК не уснут",
                        "Keep Awake ON — display and PC sleep inhibited",
                    ),
                    false,
                ),
                Ok(false) => self.set_toast(
                    tr(
                        lang,
                        "Режим «Не спать» выключен — восстановлена обычная политика сна",
                        "Keep Awake OFF — normal sleep policy restored",
                    ),
                    false,
                ),
                Err(e) => self.set_toast(e, true),
            },
            tools_panel::ToolsAction::TurnMonitorsOff => {
                let hwnd = self.hwnd;
                let slot = Arc::clone(&self.subsystem_mutation_result);
                let _ = std::thread::Builder::new()
                    .name("rustwin-hub-mon-off".into())
                    .spawn(move || {
                        if let Err(e) = rustwin_vram::power_tools::turn_monitors_off(350) {
                            if let Ok(mut g) = slot.lock() {
                                g.push_back((e, true, 0));
                            }
                            if hwnd != 0 {
                                unsafe {
                                    let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_MUTATION_DONE, 0, 0);
                                }
                            }
                        }
                    });
                self.set_toast(
                    tr(lang, "Отключение экранов...", "Turning monitors off..."),
                    false,
                );
            }
            tools_panel::ToolsAction::RequestRebootFirmware { uefi } => {
                if uefi && !self.tools_state.snapshot.is_uefi {
                    self.set_toast(
                        tr(
                            lang,
                            "Система загружена не в режиме UEFI — вход в UEFI BIOS недоступен",
                            "System is not booted in UEFI mode — UEFI BIOS reboot unavailable",
                        ),
                        true,
                    );
                    return;
                }
                self.confirm = Some(ConfirmAction::RebootFirmware { uefi });
            }
            tools_panel::ToolsAction::CloseHungWindow {
                hwnd: target_hwnd,
                process_name,
                pid,
            } => {
                let hwnd = self.hwnd;
                let slot = Arc::clone(&self.subsystem_mutation_result);
                let _ = std::thread::Builder::new()
                    .name("rustwin-hub-wm-close".into())
                    .spawn(move || {
                        let ok = rustwin_vram::radar::request_graceful_close(target_hwnd);
                        let (msg, is_err) = if ok {
                            (
                                format!(
                                    "{}: {process_name} (PID {pid})",
                                    tr(lang, "Отправлен WM_CLOSE окну", "Sent WM_CLOSE to window")
                                ),
                                false,
                            )
                        } else {
                            (
                                format!(
                                    "{}: {process_name} (PID {pid})",
                                    tr(
                                        lang,
                                        "Не удалось отправить WM_CLOSE (окно защищено или закрыто)",
                                        "Failed to send WM_CLOSE (protected or already closed)"
                                    )
                                ),
                                true,
                            )
                        };
                        std::thread::sleep(Duration::from_millis(120));
                        if let Ok(mut g) = slot.lock() {
                            g.push_back((msg, is_err, 9));
                        }
                        if hwnd != 0 {
                            unsafe {
                                let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_MUTATION_DONE, 0, 0);
                            }
                        }
                    });
            }
            tools_panel::ToolsAction::FsPastePath => {
                if let Some(pasted) = self.tools_state.paste_fs_path_from_clipboard(self.hwnd) {
                    self.set_toast(
                        format!(
                            "{}: {pasted}",
                            tr(lang, "Путь вставлен из буфера", "Path pasted from clipboard")
                        ),
                        false,
                    );
                } else {
                    self.set_toast(
                        tr(lang, "Буфер обмена не содержит текста", "Clipboard has no text"),
                        true,
                    );
                }
            }
            tools_panel::ToolsAction::FsSanitizePath => {
                let raw = self.tools_state.fs_target_path.trim().to_string();
                if raw.is_empty() {
                    self.set_toast(
                        tr(
                            lang,
                            "Укажите или перетащите файл, фото или папку/USB",
                            "Enter or drop a file, photo, or folder/USB path",
                        ),
                        true,
                    );
                    return;
                }
                if self.tools_state.fs_busy || self.hwnd == 0 {
                    return;
                }
                self.tools_state.fs_busy = true;
                let slot = Arc::clone(&self.tools_state.fs_op_bg);
                let hwnd = self.hwnd;
                if std::thread::Builder::new()
                    .name("rustwin-hub-fs-sanitize".into())
                    .spawn(move || {
                        let p = std::path::Path::new(&raw);
                        let (msg, is_err) = if std::fs::symlink_metadata(p)
                            .is_ok_and(|m| m.is_dir())
                        {
                            match rustwin_vram::fs_privacy::sanitize_folder_tracking(
                                p, 10_000, false,
                            ) {
                                Ok((zone_cnt, clutter_cnt)) => (
                                    format!(
                                        "{}: Zone.Id {zone_cnt} · Thumbs.db/.DS_Store {clutter_cnt} ({raw})",
                                        tr(lang, "Папка/USB очищена", "Folder/USB sanitized"),
                                    ),
                                    false,
                                ),
                                Err(e) => (e, true),
                            }
                        } else {
                            match rustwin_vram::fs_privacy::sanitize_file_metadata(p) {
                                Ok(rep) => {
                                    let inspection = if is_inspectable_container_path(p) {
                                        rustwin_vram::fs_privacy::inspect_file_privacy(p).ok()
                                    } else {
                                        None
                                    };
                                    (
                                        format_fs_file_sanitize_message(
                                            &rep,
                                            inspection.as_ref(),
                                            lang,
                                        ),
                                        false,
                                    )
                                }
                                Err(e) => {
                                    if is_inspectable_container_path(p)
                                        && let Ok(insp) =
                                            rustwin_vram::fs_privacy::inspect_file_privacy(p)
                                    {
                                        let warn = match lang {
                                            Lang::Ru => insp.container_warning_ru,
                                            Lang::En => insp.container_warning_en,
                                        };
                                        if !warn.is_empty() {
                                            (format!("{e} — {warn}"), true)
                                        } else {
                                            (e, true)
                                        }
                                    } else {
                                        (e, true)
                                    }
                                }
                            }
                        };
                        if let Ok(mut g) = slot.lock() {
                            *g = Some((msg, is_err, false));
                        }
                        unsafe {
                            let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_DONE, 15, 0);
                        }
                    })
                    .is_err()
                {
                    self.tools_state.fs_busy = false;
                }
            }
            tools_panel::ToolsAction::RequestShredFile => {
                let path = self.tools_state.fs_target_path.trim().to_string();
                if path.is_empty() {
                    self.set_toast(
                        tr(lang, "Сначала укажите путь к файлу", "Enter a file path first"),
                        true,
                    );
                    return;
                }
                self.confirm = Some(ConfirmAction::ShredFile { path });
            }
            tools_panel::ToolsAction::RequestCleanFsTraces => {
                self.confirm = Some(ConfirmAction::CleanFsTraces);
            }
            tools_panel::ToolsAction::ToggleUsbAutorun => {
                let currently_blocked = self
                    .tools_state
                    .fs_snapshot
                    .usb_posture
                    .as_ref()
                    .is_some_and(|u| u.autorun_blocked_hkcu);
                let next_block = !currently_blocked;
                let slot = Arc::clone(&self.tools_state.fs_op_bg);
                let hwnd = self.hwnd;
                let _ = std::thread::Builder::new()
                    .name("rustwin-hub-usb-ar".into())
                    .spawn(move || {
                        let (msg, is_err) =
                            match rustwin_vram::fs_privacy::set_usb_autorun_guard(next_block) {
                                Ok(m) => (m, false),
                                Err(e) => (e, true),
                            };
                        if let Ok(mut g) = slot.lock() {
                            *g = Some((msg, is_err, false));
                        }
                        if hwnd != 0 {
                            unsafe {
                                let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_DONE, 15, 0);
                            }
                        }
                    });
            }
            tools_panel::ToolsAction::RequestToggleUsbWriteProtect => {
                let cur_wp = self
                    .tools_state
                    .fs_snapshot
                    .usb_posture
                    .as_ref()
                    .is_some_and(|u| u.usb_write_protect);
                self.confirm = Some(ConfirmAction::ToggleUsbWriteProtect { read_only: !cur_wp });
            }
            tools_panel::ToolsAction::CleanRemovableDrive(letter) => {
                if self.tools_state.fs_busy || self.hwnd == 0 {
                    return;
                }
                self.tools_state.fs_busy = true;
                let slot = Arc::clone(&self.tools_state.fs_op_bg);
                let hwnd = self.hwnd;
                if std::thread::Builder::new()
                    .name("rustwin-hub-usb-clean".into())
                    .spawn(move || {
                        let root = std::path::PathBuf::from(format!("{letter}:\\"));
                        let (msg, is_err) =
                            match rustwin_vram::fs_privacy::sanitize_folder_tracking(
                                &root, 10_000, false,
                            ) {
                                Ok((zone_cnt, clutter_cnt)) => (
                                    format!(
                                        "USB {letter}: — Zone.Id: {zone_cnt} · Thumbs.db/.DS_Store: {clutter_cnt}"
                                    ),
                                    false,
                                ),
                                Err(e) => (e, true),
                            };
                        if let Ok(mut g) = slot.lock() {
                            *g = Some((msg, is_err, false));
                        }
                        unsafe {
                            let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_DONE, 15, 0);
                        }
                    })
                    .is_err()
                {
                    self.tools_state.fs_busy = false;
                }
            }
            tools_panel::ToolsAction::RequestSanitizeVolume(letter) => {
                if self.tools_state.fs_busy {
                    return;
                }
                self.confirm = Some(ConfirmAction::SanitizeUsbVolume { letter });
            }
            tools_panel::ToolsAction::EjectRemovableDrive(letter) => {
                let slot = Arc::clone(&self.tools_state.fs_op_bg);
                let hwnd = self.hwnd;
                let _ = std::thread::Builder::new()
                    .name("rustwin-hub-usb-eject".into())
                    .spawn(move || {
                        let (msg, is_err) =
                            match rustwin_vram::fs_privacy::safe_eject_removable_drive(letter) {
                                Ok(m) => (m, false),
                                Err(e) => (e, true),
                            };
                        if let Ok(mut g) = slot.lock() {
                            *g = Some((msg, is_err, false));
                        }
                        if hwnd != 0 {
                            unsafe {
                                let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_DONE, 15, 0);
                            }
                        }
                    });
            }
            tools_panel::ToolsAction::TrimWorkingSets => {
                if self.tools_state.ram_trimming || self.hwnd == 0 {
                    return;
                }
                self.tools_state.ram_trimming = true;
                let hwnd = self.hwnd;
                let slot = Arc::clone(&self.subsystem_mutation_result);
                if std::thread::Builder::new()
                    .name("rustwin-hub-ram-trim".into())
                    .spawn(move || {
                        let (msg, is_err) =
                            match rustwin_vram::minidump_ram::trim_background_working_sets(40.0) {
                                Ok(sum) => (
                                    format!(
                                        "{}: {} {} · +{:.0} MiB ({}: {})",
                                        tr(lang, "Рабочие наборы сжаты", "Working sets trimmed"),
                                        sum.trimmed_processes,
                                        tr(lang, "проц.", "procs"),
                                        sum.reclaimed_mib,
                                        tr(lang, "защищено", "protected"),
                                        sum.skipped_protected,
                                    ),
                                    false,
                                ),
                                Err(e) => (e, true),
                            };
                        if let Ok(mut g) = slot.lock() {
                            g.push_back((msg, is_err, 12));
                        }
                        unsafe {
                            let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_MUTATION_DONE, 0, 0);
                        }
                    })
                    .is_err()
                {
                    self.tools_state.ram_trimming = false;
                }
            }
            tools_panel::ToolsAction::RunNetPulse => {
                self.start_net_pulse_bg();
            }
            tools_panel::ToolsAction::FlushDns => {
                let hwnd = self.hwnd;
                let slot = Arc::clone(&self.subsystem_mutation_result);
                let _ = std::thread::Builder::new()
                    .name("rustwin-hub-dns-flush".into())
                    .spawn(move || {
                        let (msg, is_err) = match rustwin_vram::net_diag::flush_dns_cache() {
                            Ok(_) => (
                                tr(
                                    lang,
                                    "Кэш DNS-резолвера Windows очищен (dnsapi.dll)",
                                    "Windows DNS resolver cache flushed (dnsapi.dll)",
                                )
                                .to_string(),
                                false,
                            ),
                            Err(e) => (e, true),
                        };
                        if let Ok(mut g) = slot.lock() {
                            g.push_back((msg, is_err, 0));
                        }
                        if hwnd != 0 {
                            unsafe {
                                let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_MUTATION_DONE, 0, 0);
                            }
                        }
                    });
            }
            tools_panel::ToolsAction::ToggleHostsLine { line_no, enable } => {
                let hwnd = self.hwnd;
                let slot = Arc::clone(&self.subsystem_mutation_result);
                let _ = std::thread::Builder::new()
                    .name("rustwin-hub-hosts-toggle".into())
                    .spawn(move || {
                        let (msg, is_err) =
                            match rustwin_vram::net_diag::set_hosts_entry_enabled(line_no, enable) {
                                Ok(m) => (m, false),
                                Err(e) => (e, true),
                            };
                        if let Ok(mut g) = slot.lock() {
                            g.push_back((msg, is_err, 13));
                        }
                        if hwnd != 0 {
                            unsafe {
                                let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_MUTATION_DONE, 0, 0);
                            }
                        }
                    });
            }
            tools_panel::ToolsAction::WifiScan => {
                let hwnd = self.hwnd;
                let slot = Arc::clone(&self.subsystem_mutation_result);
                let _ = std::thread::Builder::new()
                    .name("rustwin-hub-wifi-scan".into())
                    .spawn(move || {
                        let (msg, is_err) = match rustwin_vram::os_native::wifi_trigger_scan() {
                            Ok(()) => (
                                tr(lang, "Сканирование Wi-Fi запущено", "Wi-Fi scan triggered")
                                    .to_string(),
                                false,
                            ),
                            Err(e) => (e, true),
                        };
                        if let Ok(mut g) = slot.lock() {
                            g.push_back((msg, is_err, 18));
                        }
                        if hwnd != 0 {
                            unsafe {
                                let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_MUTATION_DONE, 0, 0);
                            }
                        }
                    });
            }
            tools_panel::ToolsAction::WifiConnect(profile) => {
                let hwnd = self.hwnd;
                let slot = Arc::clone(&self.subsystem_mutation_result);
                let _ = std::thread::Builder::new()
                    .name("rustwin-hub-wifi-conn".into())
                    .spawn(move || {
                        let (msg, is_err) =
                            match rustwin_vram::os_native::wifi_connect_profile(&profile) {
                                Ok(m) => (m, false),
                                Err(e) => (e, true),
                            };
                        if let Ok(mut g) = slot.lock() {
                            g.push_back((msg, is_err, 18));
                        }
                        if hwnd != 0 {
                            unsafe {
                                let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_MUTATION_DONE, 0, 0);
                            }
                        }
                    });
            }
            tools_panel::ToolsAction::WifiDisconnect => {
                let hwnd = self.hwnd;
                let slot = Arc::clone(&self.subsystem_mutation_result);
                let _ = std::thread::Builder::new()
                    .name("rustwin-hub-wifi-disc".into())
                    .spawn(move || {
                        let (msg, is_err) = match rustwin_vram::os_native::wifi_disconnect_all() {
                            Ok(m) => (m, false),
                            Err(e) => (e, true),
                        };
                        if let Ok(mut g) = slot.lock() {
                            g.push_back((msg, is_err, 18));
                        }
                        if hwnd != 0 {
                            unsafe {
                                let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_MUTATION_DONE, 0, 0);
                            }
                        }
                    });
            }
            tools_panel::ToolsAction::BtSetDiscoverable(enable) => {
                let hwnd = self.hwnd;
                let slot = Arc::clone(&self.subsystem_mutation_result);
                let _ = std::thread::Builder::new()
                    .name("rustwin-hub-bt-disc".into())
                    .spawn(move || {
                        let (msg, is_err) =
                            match rustwin_vram::os_native::set_bluetooth_discoverable(enable) {
                                Ok(n) => (
                                    if lang == Lang::Ru {
                                        format!(
                                            "Bluetooth видимость {}: обновлено радиомодулей: {n}",
                                            if enable { "ВКЛ" } else { "ВЫКЛ" }
                                        )
                                    } else {
                                        format!(
                                            "Bluetooth discoverable {}: updated {n} radio(s)",
                                            if enable { "ON" } else { "OFF" }
                                        )
                                    },
                                    false,
                                ),
                                Err(e) => (e, true),
                            };
                        if let Ok(mut g) = slot.lock() {
                            g.push_back((msg, is_err, 18));
                        }
                        if hwnd != 0 {
                            unsafe {
                                let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_MUTATION_DONE, 0, 0);
                            }
                        }
                    });
            }
            tools_panel::ToolsAction::VpnToggle { name, connect } => {
                let hwnd = self.hwnd;
                let slot = Arc::clone(&self.subsystem_mutation_result);
                let _ = std::thread::Builder::new()
                    .name("rustwin-hub-vpn-toggle".into())
                    .spawn(move || {
                        let res = if connect {
                            rustwin_vram::os_native::connect_ras_vpn(&name)
                        } else {
                            rustwin_vram::os_native::disconnect_ras_vpn(&name)
                        };
                        let (msg, is_err) = match res {
                            Ok(m) => (m, false),
                            Err(e) => (e, true),
                        };
                        if let Ok(mut g) = slot.lock() {
                            g.push_back((msg, is_err, 18));
                        }
                        if hwnd != 0 {
                            unsafe {
                                let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_MUTATION_DONE, 0, 0);
                            }
                        }
                    });
            }
            tools_panel::ToolsAction::EnvSetScope(scope) => {
                self.tools_state.env_scope = scope;
            }
            tools_panel::ToolsAction::CopyEnvValue { name, value } => {
                if copy_text_to_clipboard(&value) {
                    self.set_toast(
                        if lang == Lang::Ru {
                            format!("Скопировано значение {name}")
                        } else {
                            format!("Copied value of {name}")
                        },
                        false,
                    );
                }
            }
            tools_panel::ToolsAction::FontsOpenFolder { user } => {
                match rustwin_vram::fonts_core::open_fonts_folder(user) {
                    Ok(dir) => self.set_toast(
                        if lang == Lang::Ru {
                            format!("Открыта папка шрифтов: {}", dir.display())
                        } else {
                            format!("Opened Fonts folder: {}", dir.display())
                        },
                        false,
                    ),
                    Err(e) => self.set_toast(e, true),
                }
            }
            tools_panel::ToolsAction::FontsInstallPick => {
                static FONT_DIALOG_OPEN: AtomicBool = AtomicBool::new(false);
                if FONT_DIALOG_OPEN.swap(true, Ordering::AcqRel) {
                    return;
                }
                let hwnd = self.hwnd;
                let slot = Arc::clone(&self.subsystem_mutation_result);
                let title = tr(lang, "Выберите шрифт для установки", "Select Font to Install");
                if std::thread::Builder::new()
                    .name("rustwin-hub-font-install".into())
                    .spawn(move || {
                        struct ClearGuard;
                        impl Drop for ClearGuard {
                            fn drop(&mut self) {
                                FONT_DIALOG_OPEN.store(false, Ordering::Release);
                            }
                        }
                        let _guard = ClearGuard;
                        // Pass `owner_hwnd: 0` from worker STA thread so COM modal Show() never
                        // performs cross-thread AttachThreadInput / EnableWindow on Hub's UI thread.
                        let picked = rustwin_vram::file_dialog::pick_open_file(
                            &rustwin_vram::file_dialog::FileDialogSpec {
                                owner_hwnd: 0,
                                title,
                                filters: &[rustwin_vram::file_dialog::FileFilter {
                                    name: "Fonts (*.ttf;*.otf;*.ttc;*.otc;*.fon)",
                                    spec: "*.ttf;*.otf;*.ttc;*.otc;*.fon",
                                }],
                                default_ext: Some("ttf"),
                                initial_file_name: None,
                                initial_dir: None,
                            },
                        );
                        if let Some(src) = picked {
                            let (msg, is_err) =
                                match rustwin_vram::fonts_core::install_user_font(&src) {
                                    Ok(dest) => (
                                        if lang == Lang::Ru {
                                            format!("Шрифт установлен: {}", dest.display())
                                        } else {
                                            format!("Installed font: {}", dest.display())
                                        },
                                        false,
                                    ),
                                    Err(e) => (e, true),
                                };
                            if let Ok(mut g) = slot.lock() {
                                g.push_back((msg, is_err, 18));
                            }
                            if hwnd != 0 {
                                unsafe {
                                    let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_MUTATION_DONE, 0, 0);
                                }
                            }
                        }
                    })
                    .is_err()
                {
                    FONT_DIALOG_OPEN.store(false, Ordering::Release);
                }
            }
            tools_panel::ToolsAction::FontUninstall(filename) => {
                let hwnd = self.hwnd;
                let slot = Arc::clone(&self.subsystem_mutation_result);
                let _ = std::thread::Builder::new()
                    .name("rustwin-hub-font-uninstall".into())
                    .spawn(move || {
                        let (msg, is_err) =
                            match rustwin_vram::fonts_core::uninstall_user_font(&filename) {
                                Ok(removed) => (
                                    if lang == Lang::Ru {
                                        format!("Пользовательский шрифт удалён: {}", removed.display())
                                    } else {
                                        format!("Removed user font: {}", removed.display())
                                    },
                                    false,
                                ),
                                Err(e) => (e, true),
                            };
                        if let Ok(mut g) = slot.lock() {
                            g.push_back((msg, is_err, 18));
                        }
                        if hwnd != 0 {
                            unsafe {
                                let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_MUTATION_DONE, 0, 0);
                            }
                        }
                    });
            }
        }
    }

    fn filtered_suite_indices(&self) -> Vec<usize> {
        let q = self.suite_search.trim().to_lowercase();
        let is_ru = self.lang == Lang::Ru;
        dream_suite::SUITE_CATALOG
            .iter()
            .enumerate()
            .filter_map(|(i, app)| {
                if let Some(pack) = self.suite_pack
                    && app.pack != pack
                {
                    return None;
                }
                let is_inst = self.installed_catalog_ids.contains(app.id);
                match self.suite_status_filter {
                    SuiteStatusFilter::All => {}
                    SuiteStatusFilter::NotInstalled if is_inst => return None,
                    SuiteStatusFilter::Installed if !is_inst => return None,
                    SuiteStatusFilter::FossOnly
                        if app.license.starts_with("Proprietary")
                            || app.license.eq_ignore_ascii_case("Freeware") =>
                    {
                        return None;
                    }
                    _ => {}
                }
                if q.is_empty()
                    || app.name.to_lowercase().contains(&q)
                    || app.replaces.to_lowercase().contains(&q)
                    || app.replaces_localized(is_ru).to_lowercase().contains(&q)
                    || app.id.to_lowercase().contains(&q)
                    || app.winget_id.to_lowercase().contains(&q)
                    || app.license.to_lowercase().contains(&q)
                    || app.desc_ru.to_lowercase().contains(&q)
                    || app.desc_en.to_lowercase().contains(&q)
                    || app.pack.title_ru().to_lowercase().contains(&q)
                    || app.pack.title_en().to_lowercase().contains(&q)
                {
                    Some(i)
                } else {
                    None
                }
            })
            .collect()
    }

    fn is_pack_queue_running(&self) -> bool {
        self.pack_queue.lock().is_ok_and(|g| g.running)
    }

    fn cancel_look_revert_timer(&mut self) {
        self.look_revert_secs_left = None;
        if self.hwnd != 0 {
            unsafe {
                let _ = KillTimer(self.hwnd, LOOK_REVERT_TIMER_ID);
            }
        }
    }

    fn try_begin_look_sync(&mut self) -> bool {
        if self
            .look_sync_in_flight
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            self.set_toast(
                tr(
                    self.lang,
                    "Переключение вида уже выполняется...",
                    "Look switch already in progress...",
                ),
                false,
            );
            return false;
        }
        true
    }

    fn run_look_cli_async(&self, mode: &'static str) {
        self.run_look_cli_async_with_theme(mode, None);
    }

    fn run_look_cli_async_with_theme(&self, mode: &'static str, preserve_daylight: Option<UiTheme>) {
        struct FlagGuard(Arc<AtomicBool>);
        impl Drop for FlagGuard {
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }
        let hwnd = self.hwnd;
        let shared = Arc::clone(&self.shared);
        let guard = FlagGuard(Arc::clone(&self.look_sync_in_flight));
        run_cli_bg_checked(vec!["look".into(), mode.into()], move |ok| {
            drop(guard);
            if let Ok(g) = shared.lock() {
                g.force_refresh.store(true, Ordering::Release);
            }
            if hwnd != 0 {
                let keep_daylight =
                    usize::from(ok && preserve_daylight == Some(UiTheme::DaylightStudio));
                unsafe {
                    if !ok {
                        let _ = PostMessageW(hwnd, WM_APP_CLI_ERR, 0, 0);
                    }
                    let _ = PostMessageW(hwnd, WM_APP_LOOK_SYNC_DONE, keep_daylight, 0);
                }
            }
        });
    }

    fn switch_look_mode(&mut self, mode: &'static str) {
        let lang = self.lang;
        if mode.eq_ignore_ascii_case("full")
            && self.settings.look_mode.eq_ignore_ascii_case("full")
            && self.look_revert_secs_left.is_none()
        {
            self.set_toast(
                tr(
                    lang,
                    "Режим уже «Полный RustWin OS»",
                    "Already using Full RustWin OS look",
                ),
                false,
            );
            return;
        }
        if !self.try_begin_look_sync() {
            return;
        }
        if mode.eq_ignore_ascii_case("full") {
            self.settings.look_mode = "full".into();
            self.look_switch_until = Some(Instant::now() + Duration::from_secs(4));
            self.look_revert_secs_left = Some(LOOK_REVERT_COUNTDOWN_SECS);
            if self.hwnd != 0 {
                unsafe {
                    let _ = SetTimer(self.hwnd, LOOK_REVERT_TIMER_ID, 1000, null());
                }
            }
            self.run_look_cli_async("full");
            self.set_toast(
                tr(
                    lang,
                    "Применяется «Полный RustWin OS» — подтвердите в течение 15с",
                    "Applying Full RustWin OS — confirm within 15s",
                ),
                false,
            );
        } else if mode.eq_ignore_ascii_case("hybrid") {
            self.cancel_look_revert_timer();
            self.settings.look_mode = "hybrid".into();
            self.look_switch_until = Some(Instant::now() + Duration::from_secs(4));
            let _ = rustwin_vram::win_visual::refresh_win_visual();
            if self.theme != UiTheme::System {
                self.last_rustwin_theme = self.theme;
            }
            self.theme = UiTheme::System;
            self.theme_locked = false;
            persist_hub_theme(UiTheme::System);
            self.theme_stamp = Some(current_theme_file_stamp());
            self.apply_dwm_chrome();
            self.run_look_cli_async("hybrid");
            self.set_toast(
                tr(
                    lang,
                    "Внешний вид → Визуал Win + всё наше · сброс: Ctrl+Win+Esc",
                    "Desktop Look → Win + All · reset: Ctrl+Win+Esc",
                ),
                false,
            );
        } else {
            self.cancel_look_revert_timer();
            self.settings.look_mode = "classic".into();
            self.look_switch_until = Some(Instant::now() + Duration::from_secs(4));
            let _ = rustwin_vram::win_visual::refresh_win_visual();
            if self.theme != UiTheme::System {
                self.last_rustwin_theme = self.theme;
            }
            self.theme = UiTheme::System;
            self.theme_locked = false;
            persist_hub_theme(UiTheme::System);
            self.theme_stamp = Some(current_theme_file_stamp());
            self.apply_dwm_chrome();
            self.run_look_cli_async("classic");
            self.set_toast(
                tr(
                    lang,
                    "Внешний вид → Привычный Windows",
                    "Desktop Look → Familiar Windows",
                ),
                false,
            );
        }
    }

    fn revert_look_to_classic(&mut self, auto_timeout: bool) {
        self.cancel_look_revert_timer();
        self.settings.look_mode = "classic".into();
        self.look_switch_until = Some(Instant::now() + Duration::from_secs(4));
        self.look_sync_in_flight.store(true, Ordering::Release);
        self.run_look_cli_async("classic");
        let lang = self.lang;
        self.set_toast(
            if auto_timeout {
                tr(
                    lang,
                    "Авто-возврат: Привычный Windows восстановлен",
                    "Auto-revert: Familiar Windows restored",
                )
            } else {
                tr(
                    lang,
                    "Возврат: Привычный Windows восстановлен",
                    "Reverted: Familiar Windows restored",
                )
            },
            false,
        );
    }

    /// Starts (or extends) the single sequential Medium-IL background WinGet pack install queue.
    /// Guarded against concurrent duplicate worker threads: if already running, newly queued IDs
    /// are picked up automatically by the active worker loop.
    fn start_pack_install_queue(&mut self, ids: &[&'static str]) {
        if ids.is_empty() {
            return;
        }
        let should_spawn = {
            let Ok(mut g) = self.pack_queue.lock() else {
                return;
            };
            let added = g.enqueue_ids(ids);
            if added == 0 && g.next_pending_index().is_none() {
                return;
            }
            if g.running {
                false
            } else if g.next_pending_index().is_some() {
                g.running = true;
                true
            } else {
                false
            }
        };
        if !should_spawn {
            return;
        }
        let queue = Arc::clone(&self.pack_queue);
        let hwnd = self.hwnd;
        let spawn_res = std::thread::Builder::new()
            .name("rustwin-hub-pack-queue".into())
            .spawn(move || {
                if dream_suite::find_safe_winget_exe().is_none() {
                    if let Ok(mut g) = queue.lock() {
                        g.winget_unavailable = true;
                        g.running = false;
                        g.visible = true;
                    }
                    if hwnd != 0 {
                        unsafe {
                            let _ = PostMessageW(hwnd, WM_APP_PACK_QUEUE_UPDATE, 1, 0);
                        }
                    }
                    return;
                }
                loop {
                    let next_job = {
                        let Ok(mut g) = queue.lock() else {
                            return;
                        };
                        if g.cancel_requested {
                            g.cancel_pending();
                            g.running = false;
                            None
                        } else if let Some(idx) = g.next_pending_index() {
                            g.items[idx].status = dream_suite::PackItemStatus::Installing;
                            Some((idx, g.items[idx].app))
                        } else {
                            g.running = false;
                            None
                        }
                    };
                    let Some((idx, app)) = next_job else {
                        if hwnd != 0 {
                            unsafe {
                                let _ = PostMessageW(hwnd, WM_APP_PACK_QUEUE_UPDATE, 1, 0);
                            }
                        }
                        break;
                    };
                    if hwnd != 0 {
                        unsafe {
                            let _ = PostMessageW(hwnd, WM_APP_PACK_QUEUE_UPDATE, 0, 0);
                        }
                    }
                    let outcome = dream_suite::install_suite_app_winget(app);
                    let mut stop_now = false;
                    if let Ok(mut g) = queue.lock()
                        && let Some(item) = g.items.get_mut(idx)
                    {
                        match outcome {
                            dream_suite::WingetInstallOutcome::Installed => {
                                item.status = dream_suite::PackItemStatus::Done;
                            }
                            dream_suite::WingetInstallOutcome::AlreadyInstalled => {
                                item.status = dream_suite::PackItemStatus::Skipped;
                            }
                            dream_suite::WingetInstallOutcome::WingetUnavailable => {
                                item.status = dream_suite::PackItemStatus::Failed(
                                    "WinGet (App Installer) unavailable".into(),
                                );
                                g.winget_unavailable = true;
                                g.running = false;
                                stop_now = true;
                            }
                            dream_suite::WingetInstallOutcome::Failed(err) => {
                                item.status = dream_suite::PackItemStatus::Failed(err);
                            }
                        }
                    }
                    if hwnd != 0 {
                        unsafe {
                            let _ = PostMessageW(
                                hwnd,
                                WM_APP_PACK_QUEUE_UPDATE,
                                usize::from(stop_now),
                                0,
                            );
                        }
                    }
                    if stop_now {
                        break;
                    }
                }
            });
        if let Err(e) = spawn_res {
            if let Ok(mut g) = self.pack_queue.lock() {
                g.running = false;
            }
            self.set_toast(format!("Pack queue thread error: {e}"), true);
        }
    }

    /// Switches immediately to `Apps -> Dream Suite` (exiting onboarding if active) and
    /// queues all strictly allowlisted merged IDs from CLI `--packs` + `pending-packs.txt`.
    fn apply_pack_request(&mut self, cli_ids: &[String], pending_ids: &[String]) {
        let merged = dream_suite::merge_allowlisted_pack_ids(cli_ids, pending_ids);
        self.onboarding_active = false;
        self.tab = HubTab::Apps;
        self.apps_subtab = AppsSubTab::DreamSuite;
        self.confirm = None;
        if let Ok(g) = self.shared.lock() {
            g.active_tab.store(HubTab::Apps as u8, Ordering::Release);
        }
        if !self.apps_loaded && !self.apps_loading {
            self.start_apps_scan_bg();
        }
        if !merged.is_empty() {
            let count = merged.len();
            self.start_pack_install_queue(&merged);
            self.set_toast(
                format!(
                    "{}: {count}",
                    tr(
                        self.lang,
                        "Запущена очередь установки пакетов",
                        "Started pack install queue",
                    )
                ),
                false,
            );
        }
    }

    fn start_hw_controls_scan_bg(&mut self) {
        if self.hw_controls_loading || self.hwnd == 0 {
            return;
        }
        self.hw_controls_loading = true;
        let slot = Arc::clone(&self.hw_controls_bg);
        let hwnd = self.hwnd;
        let _ = std::thread::Builder::new()
            .name("rustwin-hub-hw-scan".into())
            .spawn(move || {
                let snap = subsystems::collect_hardware_controls();
                if let Ok(mut g) = slot.lock() {
                    *g = Some(snap);
                }
                unsafe {
                    let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_DONE, 4, 0);
                }
            });
    }

    fn start_drift_scan_bg(&mut self) {
        if self.drift_loading || self.hwnd == 0 {
            return;
        }
        self.drift_loading = true;
        let slot = Arc::clone(&self.drift_bg);
        let hwnd = self.hwnd;
        let _ = std::thread::Builder::new()
            .name("rustwin-hub-drift-scan".into())
            .spawn(move || {
                let report = rustwin_vram::drift::scan_drift();
                let sec = net_disk::collect_security_hygiene();
                if let Ok(mut g) = slot.lock() {
                    *g = Some((report, sec));
                }
                unsafe {
                    let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_DONE, 6, 0);
                }
            });
    }

    fn start_autopilot_scan_bg(&mut self) {
        if self.hwnd == 0 {
            return;
        }
        let slot = Arc::clone(&self.autopilot_bg);
        let hwnd = self.hwnd;
        let _ = std::thread::Builder::new()
            .name("rustwin-hub-autopilot-scan".into())
            .spawn(move || {
                let enabled = rustwin_vram::ipc::query_autopilot_status_via_ipc()
                    .map(|s| s.enabled)
                    .unwrap_or_else(|_| rustwin_vram::policy::read_vram_autopilot_enabled());
                if let Ok(mut g) = slot.lock() {
                    *g = Some(enabled);
                }
                unsafe {
                    let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_DONE, 7, 0);
                }
            });
    }

    fn start_doctor_v2_scan_bg(&mut self, probe_monitors: bool) {
        if self.doctor_v2_loading || self.hwnd == 0 {
            return;
        }
        self.doctor_v2_loading = true;
        let slot = Arc::clone(&self.doctor_v2_bg);
        let existing_monitors = if probe_monitors {
            Vec::new()
        } else {
            self.doctor_v2.monitors.clone()
        };
        let hwnd = self.hwnd;
        if std::thread::Builder::new()
            .name("rustwin-hub-doctor-v2".into())
            .spawn(move || {
                let monitors = if probe_monitors {
                    rustwin_vram::display::list_physical_monitors()
                } else {
                    existing_monitors
                };
                let snap = DoctorV2Snapshot {
                    breakers: Some(rustwin_vram::doctor::read_circuit_breakers()),
                    problem_devices: rustwin_vram::doctor::scan_problem_devices(),
                    cards: rustwin_vram::doctor::triage_all(),
                    monitors,
                    sovereignty: Some(rustwin_vram::doctor::read_sovereignty_status()),
                    path_audit: Some(rustwin_vram::doctor::audit_user_path()),
                };
                if let Ok(mut g) = slot.lock() {
                    *g = Some(snap);
                }
                unsafe {
                    let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_DONE, 8, 0);
                }
            })
            .is_err()
        {
            self.doctor_v2_loading = false;
        }
    }

    fn run_doctor_repair_bg(&mut self, id: rustwin_vram::doctor::DoctorCardId) {
        if self.doctor_busy_card.is_some() || self.hwnd == 0 {
            return;
        }
        self.doctor_busy_card = Some(id);
        let slot = Arc::clone(&self.doctor_repair_bg);
        let hwnd = self.hwnd;
        let lang = self.lang;
        let requires_admin = self
            .doctor_v2
            .cards
            .iter()
            .find(|c| c.id == id)
            .map_or_else(|| doctor_card_requires_admin(id), |c| c.requires_admin);
        if std::thread::Builder::new()
            .name("rustwin-hub-doctor-repair".into())
            .spawn(move || {
                let effective_requires_admin = requires_admin
                    || (id == rustwin_vram::doctor::DoctorCardId::KeyboardInput
                        && rustwin_vram::doctor::keyboard_needs_service_elevation());
                let res = if doctor_card_runs_in_caller(id, effective_requires_admin)
                    || rustwin_vram::nt_basis::is_process_elevated()
                {
                    rustwin_vram::doctor::repair_card(id, false)
                } else {
                    // Even when `keyboard_input` needs elevation to start/enable
                    // `TextInputManagementService`, reset any broken `ForegroundLockTimeout` right
                    // here in Hub's interactive desktop session FIRST (recorded in OS Change Journal)
                    // so Win32k accepts `SPI_SETFOREGROUNDLOCKTIMEOUT(0)` before IPC/UAC.
                    let local_fg = if id == rustwin_vram::doctor::DoctorCardId::KeyboardInput {
                        rustwin_vram::doctor::repair_keyboard_foreground_timeout_local()
                    } else {
                        None
                    };
                    let req = format!(
                        "{{\"cmd\":\"doctor.repair\",\"card\":\"{}\"}}",
                        rustwin_vram::json_escape(id.as_str())
                    );
                    let ipc_res = rustwin_vram::ipc::send_request_to_checked(
                        rustwin_vram::ipc::OS_PIPE_NAME,
                        &req,
                        3_000,
                        30_000,
                    );
                    let mut out = match classify_doctor_ipc_result(
                        id,
                        effective_requires_admin,
                        lang,
                        ipc_res,
                    ) {
                        DoctorIpcDecision::Completed(done) => done,
                        DoctorIpcDecision::PendingInDaemon => {
                            rustwin_vram::doctor::DoctorRepairResult {
                                ok: false,
                                card_id: id.as_str().to_string(),
                                dry_run: false,
                                actions_taken: Vec::new(),
                                backup_paths: Vec::new(),
                                message: tr(
                                    lang,
                                    "Ремонт ещё выполняется в Supervisor — обновляем статус...",
                                    "Repair is still running in daemon — refreshing status...",
                                )
                                .to_string(),
                            }
                        }
                        DoctorIpcDecision::FallbackLocal => {
                            rustwin_vram::doctor::repair_card(id, false)
                        }
                        DoctorIpcDecision::FallbackUac => {
                            let params = format!("fix --card {} --apply", id.as_str());
                            match launch_cli_elevated_hidden(&params) {
                                Ok(true) => rustwin_vram::doctor::DoctorRepairResult {
                                    ok: true,
                                    card_id: id.as_str().to_string(),
                                    dry_run: false,
                                    actions_taken: vec![format!("UAC elevated: rustwin {params}")],
                                    backup_paths: Vec::new(),
                                    message: tr(
                                        lang,
                                        "Ремонт с правами администратора (UAC) успешно выполнен",
                                        "Elevated repair (UAC) completed successfully",
                                    )
                                    .to_string(),
                                },
                                Ok(false) => rustwin_vram::doctor::DoctorRepairResult {
                                    ok: false,
                                    card_id: id.as_str().to_string(),
                                    dry_run: false,
                                    actions_taken: vec![format!(
                                        "UAC elevated (non-zero exit): rustwin {params}"
                                    )],
                                    backup_paths: Vec::new(),
                                    message: tr(
                                        lang,
                                        "Ремонт с правами администратора (UAC) завершился с ошибкой",
                                        "Elevated repair (UAC) exited with an error",
                                    )
                                    .to_string(),
                                },
                                Err(ElevatedCliError::Cancelled) => {
                                    rustwin_vram::doctor::DoctorRepairResult {
                                        ok: false,
                                        card_id: id.as_str().to_string(),
                                        dry_run: false,
                                        actions_taken: Vec::new(),
                                        backup_paths: Vec::new(),
                                        message: tr(
                                            lang,
                                            "Запрос UAC отменён пользователем",
                                            "UAC elevation cancelled by user",
                                        )
                                        .to_string(),
                                    }
                                }
                                Err(ElevatedCliError::PendingTimeout) => {
                                    rustwin_vram::doctor::DoctorRepairResult {
                                        ok: false,
                                        card_id: id.as_str().to_string(),
                                        dry_run: false,
                                        actions_taken: vec![format!(
                                            "UAC elevated (pending >30s): rustwin {params}"
                                        )],
                                        backup_paths: Vec::new(),
                                        message: tr(
                                            lang,
                                            "Ремонт (UAC) ещё выполняется (>30 с) — обновляем статус...",
                                            "Elevated repair (UAC) is still running (>30s) — refreshing status...",
                                        )
                                        .to_string(),
                                    }
                                }
                                Err(ElevatedCliError::Failed(e)) => {
                                    rustwin_vram::doctor::DoctorRepairResult {
                                        ok: false,
                                        card_id: id.as_str().to_string(),
                                        dry_run: false,
                                        actions_taken: Vec::new(),
                                        backup_paths: Vec::new(),
                                        message: format!(
                                            "{}: {e}",
                                            tr(
                                                lang,
                                                "Не удалось запустить ремонт (UAC)",
                                                "Failed to launch elevated repair (UAC)",
                                            )
                                        ),
                                    }
                                }
                            }
                        }
                    };
                    if let Some((fg_ok, fg_action)) = local_fg {
                        out.actions_taken.insert(0, fg_action);
                        if !fg_ok {
                            out.ok = false;
                        }
                    }
                    out
                };
                if let Ok(mut g) = slot.lock() {
                    *g = Some(res);
                }
                unsafe {
                    let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_DONE, 9, 0);
                }
            })
            .is_err()
        {
            self.doctor_busy_card = None;
            self.set_toast(
                tr(self.lang, "Не удалось запустить поток ремонта", "Failed to spawn repair worker"),
                true,
            );
            return;
        }
        self.set_toast(
            tr(self.lang, "Выполнение ремонта Доктора v2...", "Running Doctor v2 repair..."),
            false,
        );
    }

    fn set_monitor_brightness_bg(&mut self, monitor_index: usize, percent: u32) {
        if self.hwnd == 0 {
            return;
        }
        let lang = self.lang;
        let hwnd = self.hwnd;
        let mut_slot = Arc::clone(&self.subsystem_mutation_result);
        let mon_slot = Arc::clone(&self.doctor_monitors_bg);
        let target = percent.min(100);
        let _ = std::thread::Builder::new()
            .name("rustwin-hub-ddc-bright".into())
            .spawn(move || {
                let (msg, is_err) = match rustwin_vram::display::set_monitor_brightness(monitor_index, target) {
                    Ok(actual) => (
                        format!(
                            "{} #{}: {}%",
                            tr(lang, "Яркость монитора", "Monitor brightness"),
                            monitor_index + 1,
                            actual
                        ),
                        false,
                    ),
                    Err(e) => (e, true),
                };
                let refreshed = rustwin_vram::display::list_physical_monitors();
                if let Ok(mut g) = mon_slot.lock() {
                    *g = Some(refreshed);
                }
                if let Ok(mut g) = mut_slot.lock() {
                    g.push_back((msg, is_err, 0));
                }
                unsafe {
                    let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_DONE, 10, 0);
                    let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_MUTATION_DONE, 0, 0);
                }
            });
    }

    fn save_window_layout_bg(&mut self) {
        if self.hwnd == 0 {
            return;
        }
        let lang = self.lang;
        let hwnd = self.hwnd;
        let slot = Arc::clone(&self.subsystem_mutation_result);
        let _ = std::thread::Builder::new()
            .name("rustwin-hub-win-save".into())
            .spawn(move || {
                let (msg, is_err) = match rustwin_vram::display::save_window_layout_snapshot() {
                    Ok(n) => (
                        format!(
                            "{}: {}",
                            tr(lang, "Сохранена раскладка окон", "Saved window layout"),
                            n
                        ),
                        false,
                    ),
                    Err(e) => (e, true),
                };
                if let Ok(mut g) = slot.lock() {
                    g.push_back((msg, is_err, 0));
                }
                unsafe {
                    let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_MUTATION_DONE, 0, 0);
                }
            });
    }

    fn restore_window_layout_bg(&mut self) {
        if self.hwnd == 0 {
            return;
        }
        let lang = self.lang;
        let hwnd = self.hwnd;
        let slot = Arc::clone(&self.subsystem_mutation_result);
        let _ = std::thread::Builder::new()
            .name("rustwin-hub-win-restore".into())
            .spawn(move || {
                let (msg, is_err) = match rustwin_vram::display::restore_window_layout_snapshot(false) {
                    Ok((restored, skipped)) => (
                        format!(
                            "{}: {} ({}: {})",
                            tr(lang, "Восстановлено окон", "Restored windows"),
                            restored,
                            tr(lang, "пропущено", "skipped"),
                            skipped
                        ),
                        false,
                    ),
                    Err(e) => (e, true),
                };
                if let Ok(mut g) = slot.lock() {
                    g.push_back((msg, is_err, 0));
                }
                unsafe {
                    let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_MUTATION_DONE, 0, 0);
                }
            });
    }

    fn apply_win7_clarity_bg(&mut self) {
        if self.hwnd == 0 {
            return;
        }
        let lang = self.lang;
        let hwnd = self.hwnd;
        let slot = Arc::clone(&self.subsystem_mutation_result);
        let _ = std::thread::Builder::new()
            .name("rustwin-hub-win7-clarity".into())
            .spawn(move || {
                let (msg, is_err) = match rustwin_vram::doctor::apply_sovereignty_hkcu(true) {
                    Ok(actions) => (
                        format!(
                            "{}: {}",
                            tr(lang, "Чёткость Win7 применена", "Win7 Clarity applied"),
                            actions.join(", ")
                        ),
                        false,
                    ),
                    Err(e) => (e, true),
                };
                if let Ok(mut g) = slot.lock() {
                    g.push_back((msg, is_err, 8));
                }
                unsafe {
                    let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_MUTATION_DONE, 0, 0);
                }
            });
    }

    fn clean_user_path_bg(&mut self) {
        if self.hwnd == 0 {
            return;
        }
        let lang = self.lang;
        let hwnd = self.hwnd;
        let slot = Arc::clone(&self.subsystem_mutation_result);
        let _ = std::thread::Builder::new()
            .name("rustwin-hub-path-clean".into())
            .spawn(move || {
                let (msg, is_err) = match rustwin_vram::doctor::clean_user_path(false) {
                    Ok((audit, bak)) => {
                        let bak_s = bak
                            .map(|p| format!(" · backup: {p}"))
                            .unwrap_or_default();
                        (
                            format!(
                                "{}: {} ({} -> {}){}",
                                tr(lang, "PATH очищен", "PATH cleaned"),
                                audit.entries.len(),
                                audit.raw_len,
                                audit.expanded_len,
                                bak_s
                            ),
                            false,
                        )
                    }
                    Err(e) => (e, true),
                };
                if let Ok(mut g) = slot.lock() {
                    g.push_back((msg, is_err, 8));
                }
                unsafe {
                    let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_MUTATION_DONE, 0, 0);
                }
            });
    }

    fn launch_classic_applet_bg(&mut self, applet: ClassicApplet) {
        let lang = self.lang;
        let hwnd = self.hwnd;
        let slot = Arc::clone(&self.subsystem_mutation_result);
        let _ = std::thread::Builder::new()
            .name("rustwin-hub-classic-cpl".into())
            .spawn(move || {
                let res = launch_classic_applet(applet);
                if let Err(e) = res {
                    if let Ok(mut g) = slot.lock() {
                        g.push_back((
                            format!("{}: {e}", tr(lang, "Ошибка запуска апплета", "Applet launch failed")),
                            true,
                            0,
                        ));
                    }
                    if hwnd != 0 {
                        unsafe {
                            let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_MUTATION_DONE, 0, 0);
                        }
                    }
                }
            });
    }

    fn apply_power_plan_bg(&mut self, plan: subsystems::PowerPlan) {
        let lang = self.lang;
        let hwnd = self.hwnd;
        let slot = Arc::clone(&self.subsystem_mutation_result);
        self.hw_controls.power_plan = plan;
        let _ = std::thread::Builder::new()
            .name("rustwin-hub-power".into())
            .spawn(move || {
                let (msg, is_err) = match subsystems::set_power_plan(plan, lang) {
                    Ok(m) => (m, false),
                    Err(e) => (e, true),
                };
                if let Ok(mut g) = slot.lock() {
                    g.push_back((msg, is_err, 4));
                }
                if hwnd != 0 {
                    unsafe {
                        let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_MUTATION_DONE, 0, 0);
                    }
                }
            });
    }

    fn set_autopilot_bg(&mut self, enabled: bool, show_toast: bool) {
        self.autopilot_enabled = enabled;
        let lang = self.lang;
        let hwnd = self.hwnd;
        let slot = Arc::clone(&self.subsystem_mutation_result);
        let _ = std::thread::Builder::new()
            .name("rustwin-hub-autopilot".into())
            .spawn(move || {
                let res = rustwin_vram::ipc::set_autopilot_via_ipc(enabled)
                    .map(|_| ())
                    .or_else(|_| rustwin_vram::policy::set_vram_autopilot_enabled(enabled));
                let (msg, is_err) = match res {
                    Ok(()) => (
                        if enabled {
                            tr(lang, "Автопилот VRAM: ВКЛ", "VRAM Autopilot: ON").to_string()
                        } else {
                            tr(lang, "Автопилот VRAM: ВЫКЛ", "VRAM Autopilot: OFF").to_string()
                        },
                        false,
                    ),
                    Err(e) => (e, true),
                };
                if show_toast || is_err {
                    if let Ok(mut g) = slot.lock() {
                        g.push_back((msg, is_err, 0));
                    }
                    if hwnd != 0 {
                        unsafe {
                            let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_MUTATION_DONE, 0, 0);
                        }
                    }
                }
            });
    }

    fn filtered_services_indices(&self) -> Vec<usize> {
        let q = self.services_search.trim().to_ascii_lowercase();
        self.services
            .iter()
            .enumerate()
            .filter_map(|(i, s)| {
                if q.is_empty()
                    || s.name.to_ascii_lowercase().contains(&q)
                    || s.display_name.to_ascii_lowercase().contains(&q)
                {
                    Some(i)
                } else {
                    None
                }
            })
            .collect()
    }

    fn filtered_tasks_indices(&self) -> Vec<usize> {
        let q = self.tasks_search.trim().to_ascii_lowercase();
        self.tasks
            .iter()
            .enumerate()
            .filter_map(|(i, t)| {
                if q.is_empty()
                    || t.name.to_ascii_lowercase().contains(&q)
                    || t.path.to_ascii_lowercase().contains(&q)
                {
                    Some(i)
                } else {
                    None
                }
            })
            .collect()
    }

    fn filtered_events_indices(&self) -> Vec<usize> {
        let q = self.events_search.trim().to_ascii_lowercase();
        self.events
            .iter()
            .enumerate()
            .filter_map(|(i, e)| {
                if q.is_empty()
                    || e.provider.to_ascii_lowercase().contains(&q)
                    || e.channel.to_ascii_lowercase().contains(&q)
                    || e.summary.to_ascii_lowercase().contains(&q)
                    || e.event_id.to_string().contains(&q)
                {
                    Some(i)
                } else {
                    None
                }
            })
            .collect()
    }

    fn set_unified_dnd(&mut self, next_dnd: bool, show_toast: bool) {
        self.settings.dnd_on = next_dnd;
        self.notifs.banners_enabled = !next_dnd;
        if let Ok(mut g) = self.shared.lock() {
            g.settings.dnd_on = next_dnd;
        }
        self.notif_queue
            .enqueue(notifs::NotifJobKind::SetUnifiedDnd(next_dnd));
        if show_toast {
            self.set_toast(
                if next_dnd {
                    tr(self.lang, "Не беспокоить (DND) ВКЛ", "Do Not Disturb (DND) ON")
                } else {
                    tr(self.lang, "Не беспокоить (DND) ВЫКЛ", "Do Not Disturb (DND) OFF")
                },
                false,
            );
        }
    }

    fn toggle_unified_dnd(&mut self) {
        let next_dnd = !self.settings.dnd_on;
        self.set_unified_dnd(next_dnd, true);
    }

    fn build_core_installed_apps(&self) -> Vec<apps::InstalledApp> {
        let is_user = self.install_scope != rustwin_vram::updater::UpdateScope::Machine;
        let lang = self.lang;
        CORE_RUSTWIN_TOOLS
            .iter()
            .enumerate()
            .map(|(i, spec)| apps::InstalledApp {
                key_name: format!("{RUSTWIN_CORE_KEY_PREFIX}{}", spec.id),
                display_name: tr(lang, spec.name_ru, spec.name_en).to_string(),
                publisher: format!("RustWin OS · Apache-2.0 · {}", spec.exe),
                version: env!("CARGO_PKG_VERSION").to_string(),
                install_date: String::new(),
                estimated_size_kb: self.core_app_sizes_kb[i],
                install_location: self.core_install_dir.clone(),
                uninstall_string: String::new(),
                quiet_uninstall_string: String::new(),
                is_user_scope: is_user,
            })
            .collect()
    }

    fn selected_app_row(&self) -> Option<apps::InstalledApp> {
        let id = self.selected_app_id.as_deref()?;
        if let Some(core) = self
            .build_core_installed_apps()
            .into_iter()
            .find(|a| a.stable_id() == id)
        {
            return Some(core);
        }
        self.apps.iter().find(|a| a.stable_id() == id).cloned()
    }

    fn selected_startup_row(&self) -> Option<&StartupRow> {
        let id = self.selected_startup_id.as_deref()?;
        self.startup.iter().find(|r| r.stable_id() == id)
    }

    fn filtered_installed_rows(&self) -> Vec<apps::InstalledApp> {
        let q = self.apps_search.trim().to_lowercase();
        let mut out: Vec<apps::InstalledApp> = self
            .build_core_installed_apps()
            .into_iter()
            .filter(|a| {
                match self.apps_scope_filter {
                    AppsScopeFilter::All => {}
                    AppsScopeFilter::User if !a.is_user_scope => return false,
                    AppsScopeFilter::System if a.is_user_scope => return false,
                    _ => {}
                }
                q.is_empty()
                    || a.display_name.to_lowercase().contains(&q)
                    || a.publisher.to_lowercase().contains(&q)
                    || a.version.to_lowercase().contains(&q)
                    || "rustwin core 0.0 mib vram встроен built-in".contains(&q)
            })
            .collect();
        for idx in self.filtered_apps_indices() {
            if let Some(app) = self.apps.get(idx) {
                out.push(app.clone());
            }
        }
        out
    }

    fn filtered_apps_indices(&self) -> Vec<usize> {
        let q = self.apps_search.trim().to_lowercase();
        let mut ids: Vec<usize> = self
            .apps
            .iter()
            .enumerate()
            .filter_map(|(i, a)| {
                match self.apps_scope_filter {
                    AppsScopeFilter::All => {}
                    AppsScopeFilter::User if !a.is_user_scope => return None,
                    AppsScopeFilter::System if a.is_user_scope => return None,
                    _ => {}
                }
                if q.is_empty()
                    || a.display_name.to_lowercase().contains(&q)
                    || a.publisher.to_lowercase().contains(&q)
                    || a.version.to_lowercase().contains(&q)
                {
                    Some(i)
                } else {
                    None
                }
            })
            .collect();
        let asc = self.apps_sort_asc;
        let apps = &self.apps;
        ids.sort_by(|&ai, &bi| {
            let (a, b) = (&apps[ai], &apps[bi]);
            let ord = match self.apps_sort {
                AppSortCol::Name => a
                    .display_name
                    .to_lowercase()
                    .cmp(&b.display_name.to_lowercase()),
                AppSortCol::Size => a
                    .estimated_size_kb
                    .cmp(&b.estimated_size_kb)
                    .then_with(|| a.display_name.to_lowercase().cmp(&b.display_name.to_lowercase())),
                AppSortCol::Date => a
                    .install_date
                    .cmp(&b.install_date)
                    .then_with(|| a.display_name.to_lowercase().cmp(&b.display_name.to_lowercase())),
            };
            if asc { ord } else { ord.reverse() }
        });
        ids
    }

    fn filtered_notif_indices(&self) -> Vec<usize> {
        let q = self.notifs_search.trim().to_lowercase();
        self.notifs
            .apps
            .iter()
            .enumerate()
            .filter_map(|(i, a)| {
                if !self.notifs_show_system && notifs::is_system_toast_app(&a.app_id) {
                    return None;
                }
                if self.notifs_muted_only && a.enabled && a.sound_enabled {
                    return None;
                }
                if q.is_empty()
                    || a.display_name.to_lowercase().contains(&q)
                    || a.app_id.to_lowercase().contains(&q)
                {
                    Some(i)
                } else {
                    None
                }
            })
            .collect()
    }

    fn sync_from_worker(&mut self) {
        if let Ok(mut g) = self.shared.lock() {
            if let Some(ref s) = g.snapshot {
                self.snap = Some(s.clone());
                self.proc_cache_dirty = true;
            }
            self.history = g.history.clone();
            if self.dragging_slider.is_none() {
                let prev_dnd = self.settings.dnd_on;
                let prev_night_on = self.settings.night_on;
                let prev_night_str = self.settings.night_strength;
                let prev_br = self.settings.brightness_pct;
                let prev_look = self.settings.look_mode.clone();
                let preserve_look = self.look_revert_secs_left.is_some()
                    || self.look_switch_until.is_some_and(|u| Instant::now() < u);
                self.settings = g.settings.clone();
                if preserve_look {
                    self.settings.look_mode = prev_look;
                }
                if self.notif_queue.is_busy() {
                    self.settings.dnd_on = prev_dnd;
                } else {
                    self.notifs.banners_enabled = !self.settings.dnd_on;
                }
                if self.display_cli.is_busy() {
                    self.settings.night_on = prev_night_on;
                    self.settings.night_strength = prev_night_str;
                    self.settings.brightness_pct = prev_br;
                }
                self.audio = g.audio.clone();
                self.settings.volume_pct = self.audio.master_pct;
                self.settings.muted = self.audio.master_muted;
            }
            if let Some(fresh_startup) = g.startup.take() {
                self.startup = fresh_startup;
            }
        }
        if !self.theme_locked {
            let stamp = current_theme_file_stamp();
            if self.theme_stamp.as_ref() != Some(&stamp) {
                self.theme_stamp = Some(stamp);
                let next = read_active_theme();
                if next != self.theme {
                    if next != UiTheme::System {
                        self.last_rustwin_theme = next;
                    }
                    self.theme = next;
                    self.apply_dwm_chrome();
                }
            }
        }
    }

    /// Rebuilds the cached `(proc_index, tree_depth)` vector ONLY when snapshot/query/sort/tree changes.
    /// Zero `ProcItem` cloning and zero sorting on mousemove/hover/scroll!
    fn ensure_proc_rows(&mut self) {
        if !self.proc_cache_dirty {
            return;
        }
        self.proc_cache_dirty = false;
        self.proc_rows_cache.clear();
        let Some(ref snap) = self.snap else {
            return;
        };
        let q = self.search_query.trim().to_ascii_lowercase();
        let mut indices: Vec<usize> = snap
            .procs
            .iter()
            .enumerate()
            .filter_map(|(i, p)| {
                if q.is_empty()
                    || p.name.to_ascii_lowercase().contains(&q)
                    || p.pid.to_string().contains(&q)
                {
                    Some(i)
                } else {
                    None
                }
            })
            .collect();
        let asc = self.sort_asc;
        let procs = &snap.procs;
        indices.sort_by(|&ai, &bi| {
            let (a, b) = (&procs[ai], &procs[bi]);
            let ord = match self.sort_col {
                SortCol::Name => a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()),
                SortCol::Pid => a.pid.cmp(&b.pid),
                SortCol::Cpu => a
                    .cpu_pct
                    .total_cmp(&b.cpu_pct)
                    .then_with(|| a.ram_mb.total_cmp(&b.ram_mb)),
                SortCol::Ram => a.ram_mb.total_cmp(&b.ram_mb),
                SortCol::Disk => a
                    .disk_kbs
                    .total_cmp(&b.disk_kbs)
                    .then_with(|| a.cpu_pct.total_cmp(&b.cpu_pct)),
                SortCol::Vram => a
                    .vram_mb
                    .total_cmp(&b.vram_mb)
                    .then_with(|| a.ram_mb.total_cmp(&b.ram_mb)),
                SortCol::Prio => {
                    let rank = |pr: ProcPriority| match pr {
                        ProcPriority::High => 4u8,
                        ProcPriority::Above => 3,
                        ProcPriority::Normal => 2,
                        ProcPriority::Below => 1,
                        ProcPriority::Eco => 0,
                    };
                    rank(a.prio).cmp(&rank(b.prio)).then_with(|| a.cpu_pct.total_cmp(&b.cpu_pct))
                }
            };
            if asc { ord } else { ord.reverse() }
        });

        if !self.tree_view || !q.is_empty() {
            self.proc_rows_cache.extend(indices.into_iter().map(|i| (i, 0)));
            return;
        }
        let present: HashSet<u32> = indices.iter().map(|&i| procs[i].pid).collect();
        let mut children: HashMap<u32, Vec<usize>> = HashMap::new();
        let mut roots: Vec<usize> = Vec::new();
        for &idx in &indices {
            let p = &procs[idx];
            if p.parent_pid != p.pid && present.contains(&p.parent_pid) {
                children.entry(p.parent_pid).or_default().push(idx);
            } else {
                roots.push(idx);
            }
        }
        let mut visited: HashSet<usize> = HashSet::with_capacity(indices.len());
        let mut stack: Vec<(usize, usize)> = Vec::new();
        for &r in roots.iter().rev() {
            stack.push((r, 0));
        }
        while let Some((idx, depth)) = stack.pop() {
            if !visited.insert(idx) {
                continue;
            }
            let pid = procs[idx].pid;
            self.proc_rows_cache.push((idx, depth.min(4)));
            if let Some(kids) = children.get(&pid) {
                for &k in kids.iter().rev() {
                    if !visited.contains(&k) {
                        stack.push((k, depth + 1));
                    }
                }
            }
        }
        for idx in indices {
            if visited.insert(idx) {
                self.proc_rows_cache.push((idx, 0));
            }
        }
    }

    fn filtered_startup_indices(&self) -> Vec<usize> {
        let q = self.startup_search.trim().to_ascii_lowercase();
        self.startup
            .iter()
            .enumerate()
            .filter_map(|(i, r)| {
                if q.is_empty()
                    || r.name.to_ascii_lowercase().contains(&q)
                    || r.scope.to_ascii_lowercase().contains(&q)
                    || r.command.to_ascii_lowercase().contains(&q)
                {
                    Some(i)
                } else {
                    None
                }
            })
            .collect()
    }

    fn apply_startup_context_cmd(&mut self, cmd: u32, row: &StartupRow) {
        let lang = self.lang;
        match cmd {
            CTX_ST_OPEN_LOC => {
                let exe = extract_cmd_exe_path(&row.command);
                match open_file_location(&exe, lang) {
                    Ok(m) => self.set_toast(m, false),
                    Err(e) => self.set_toast(e, true),
                }
            }
            CTX_ST_COPY_CMD => {
                if copy_text_to_clipboard(&row.command) {
                    self.set_toast(tr(lang, "Команда скопирована", "Command copied"), false);
                }
            }
            CTX_ST_TOGGLE => {
                self.start_toggle_startup_bg(row.clone());
            }
            CTX_ST_DELETE => {
                // Re-locate exact cloned row by stable identity in case background worker refreshed `self.startup`
                let sid = row.stable_id();
                if self.startup.iter().any(|r| r.stable_id() == sid) {
                    self.selected_startup_id = Some(sid);
                    self.trigger_action(HitAction::RequestDeleteStartup);
                }
            }
            _ => {}
        }
    }

    fn apply_proc_context_cmd(&mut self, cmd: u32, item: &ProcItem) {
        let lang = self.lang;
        let pid = item.pid;
        match cmd {
            CTX_OPEN_LOC => match open_file_location(&item.exe_path, lang) {
                Ok(m) => self.set_toast(m, false),
                Err(e) => self.set_toast(e, true),
            },
            CTX_COPY_NAME => {
                if copy_text_to_clipboard(&item.name) {
                    self.set_toast(format!("{}: {}", tr(lang, "Скопировано", "Copied"), item.name), false);
                }
            }
            CTX_COPY_PID => {
                let s = item.pid.to_string();
                if copy_text_to_clipboard(&s) {
                    self.set_toast(format!("PID {s} {}", tr(lang, "скопирован", "copied")), false);
                }
            }
            CTX_COPY_PATH => {
                let target = if item.exe_path.is_empty() { &item.name } else { &item.exe_path };
                if copy_text_to_clipboard(target) {
                    self.set_toast(tr(lang, "Путь скопирован в буфер", "Path copied to clipboard"), false);
                }
            }
            CTX_PRIO_HIGH => self.apply_proc_prio(pid, &item.name, HIGH_PRIORITY_CLASS),
            CTX_PRIO_ABOVE => self.apply_proc_prio(pid, &item.name, ABOVE_NORMAL_PRIORITY_CLASS),
            CTX_PRIO_NORM => self.apply_proc_prio(pid, &item.name, NORMAL_PRIORITY_CLASS),
            CTX_PRIO_BELOW => self.apply_proc_prio(pid, &item.name, BELOW_NORMAL_PRIORITY_CLASS),
            CTX_PRIO_ECO => self.apply_proc_prio(pid, &item.name, IDLE_PRIORITY_CLASS),
            CTX_KILL_ONE => {
                self.selected_pid = Some(pid);
                self.trigger_action(HitAction::RequestKillSelected);
            }
            CTX_KILL_TREE => {
                if is_protected_process(pid, std::process::id(), &item.name) {
                    self.set_toast(
                        format!(
                            "{}: {}",
                            tr(lang, "Защищённый системный процесс", "Protected system process"),
                            item.name
                        ),
                        true,
                    );
                } else {
                    self.selected_pid = Some(pid);
                    self.run_bar_active = false;
                    self.confirm = Some(ConfirmAction::KillProc {
                        pid,
                        name: item.name.clone(),
                        tree: true,
                    });
                }
            }
            CTX_RELAUNCH_ADMIN => self.trigger_action(HitAction::RelaunchAdmin),
            _ => {}
        }
    }

    fn apply_proc_prio(&mut self, pid: u32, name: &str, cls: u32) {
        match set_process_priority_class(pid, name, cls, self.lang) {
            Ok(m) => {
                self.set_toast(m, false);
                if let Ok(g) = self.shared.lock() {
                    g.force_refresh.store(true, Ordering::Release);
                }
            }
            Err(e) => self.set_toast(e, true),
        }
    }

    fn apply_slider_value(&mut self, kind: SliderKind, pct: u32, commit_now: bool) {
        if kind == SliderKind::Brightness && !self.settings.brightness_supported {
            return;
        }
        if kind == SliderKind::NightStrength && self.settings.hdr_active {
            return;
        }
        let clamped = pct.min(100);
        match kind {
            SliderKind::Volume => {
                self.settings.volume_pct = clamped;
                self.settings.muted = clamped == 0;
                self.audio.master_pct = clamped;
                self.audio.master_muted = clamped == 0;
            }
            SliderKind::MicVolume => {
                self.audio.mic_pct = clamped;
                self.audio.mic_muted = clamped == 0;
            }
            SliderKind::Brightness => {
                self.settings.brightness_pct = clamped;
            }
            SliderKind::NightStrength => {
                self.settings.night_strength = clamped;
                self.settings.night_on = clamped > 0;
            }
            SliderKind::AppVolume(pid) => {
                if let Some(s) = self.audio.sessions.iter_mut().find(|s| s.pid == pid) {
                    s.volume_pct = clamped;
                    if clamped > 0 {
                        s.muted = false;
                    }
                }
            }
        }
        if commit_now || self.last_slider_apply.elapsed() >= Duration::from_millis(45) {
            self.last_slider_apply = Instant::now();
            match kind {
                SliderKind::Volume => {
                    std::thread::spawn(move || {
                        let _ = audio::set_master_volume_direct(clamped);
                        let _ = audio::set_master_mute_direct(clamped == 0);
                    });
                    self.set_toast(
                        format!("{} → {clamped}%", tr(self.lang, "Громкость", "Volume")),
                        false,
                    );
                }
                SliderKind::MicVolume => {
                    std::thread::spawn(move || {
                        let _ = audio::set_mic_volume_direct(clamped);
                        let _ = audio::set_mic_mute_direct(clamped == 0);
                    });
                    self.set_toast(
                        format!("{} → {clamped}%", tr(self.lang, "Микрофон", "Microphone")),
                        false,
                    );
                }
                SliderKind::AppVolume(pid) => {
                    std::thread::spawn(move || {
                        let _ = audio::set_app_volume_direct(pid, clamped);
                        if clamped > 0 {
                            let _ = audio::set_app_mute_direct(pid, false);
                        }
                    });
                    let app_name = self
                        .audio
                        .sessions
                        .iter()
                        .find(|s| s.pid == pid)
                        .map_or_else(|| format!("PID {pid}"), |s| s.name.clone());
                    self.set_toast(format!("{app_name} → {clamped}%"), false);
                }
                SliderKind::Brightness => {
                    self.display_cli_error = None;
                    self.display_cli.enqueue_brightness(clamped);
                }
                SliderKind::NightStrength => {
                    self.display_cli_error = None;
                    let cmd = if clamped == 0 {
                        NightCliCmd::Off
                    } else {
                        NightCliCmd::On(clamped)
                    };
                    self.display_cli.enqueue_night(cmd);
                }
            }
        }
    }

    fn execute_confirm(&mut self) {
        let Some(action) = self.confirm.take() else {
            return;
        };
        match action {
            ConfirmAction::KillProc { pid, name, tree } => {
                let res = if tree {
                    let procs = self.snap.as_ref().map_or(&[][..], |s| s.procs.as_slice());
                    kill_process_tree(pid, &name, procs, self.lang)
                } else {
                    kill_process_safe(pid, &name, self.lang)
                };
                match res {
                    Ok(msg) => {
                        self.set_toast(msg, false);
                        self.selected_pid = None;
                        if let Ok(g) = self.shared.lock() {
                            g.force_refresh.store(true, Ordering::Release);
                        }
                        if self.tab == HubTab::System
                            && self.system_subtab == SystemSubTab::Tools
                            && !self.tools_state.locksmith_path.trim().is_empty()
                        {
                            self.start_locksmith_check_bg();
                        }
                    }
                    Err(e) => self.set_toast(e, true),
                }
            }
            ConfirmAction::DeleteStartup { id, .. } => {
                if let Some(row) = self.startup.iter().find(|r| r.stable_id() == id).cloned() {
                    match delete_hkcu_startup_row(&row, self.lang) {
                        Ok(m) => {
                            self.set_toast(m, false);
                            self.start_startup_scan_bg();
                            self.selected_startup_id = None;
                        }
                        Err(e) => self.set_toast(e, true),
                    }
                }
            }
            ConfirmAction::UninstallApp { name, cmd } => {
                // Validate synchronously, then invoke ShellExecuteW off-thread (never holds RefCell borrow!)
                if let Err(e) = apps::parse_uninstall_command(&cmd) {
                    self.set_toast(e, true);
                    return;
                }
                let hwnd = self.hwnd;
                std::thread::spawn(move || {
                    if apps::launch_uninstaller(&cmd).is_err() && hwnd != 0 {
                        unsafe {
                            let _ = PostMessageW(hwnd, WM_APP_CLI_ERR, 0, 0);
                        }
                    }
                });
                self.set_toast(
                    format!(
                        "{}: {name}",
                        tr(self.lang, "Запущен деинсталлятор", "Launched uninstaller")
                    ),
                    false,
                );
            }
            ConfirmAction::MutateService { name, op, .. } => {
                let lang = self.lang;
                let hwnd = self.hwnd;
                let slot = Arc::clone(&self.subsystem_mutation_result);
                let _ = std::thread::Builder::new()
                    .name("rustwin-hub-svc-op".into())
                    .spawn(move || {
                        let (msg, is_err) = match subsystems::mutate_service(&name, op, lang) {
                            Ok(m) => (m, false),
                            Err(e) => (e, true),
                        };
                        if let Ok(mut g) = slot.lock() {
                            g.push_back((msg, is_err, 1));
                        }
                        if hwnd != 0 {
                            unsafe {
                                let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_MUTATION_DONE, 0, 0);
                            }
                        }
                    });
                self.set_toast(tr(self.lang, "Выполнение операции службы...", "Applying service action..."), false);
            }
            ConfirmAction::MutateTask { path, name, enable } => {
                let lang = self.lang;
                let hwnd = self.hwnd;
                let slot = Arc::clone(&self.subsystem_mutation_result);
                let _ = std::thread::Builder::new()
                    .name("rustwin-hub-task-op".into())
                    .spawn(move || {
                        let (msg, is_err) = match subsystems::set_scheduled_task_enabled(&path, &name, enable, lang) {
                            Ok(m) => (m, false),
                            Err(e) => (e, true),
                        };
                        if let Ok(mut g) = slot.lock() {
                            g.push_back((msg, is_err, 2));
                        }
                        if hwnd != 0 {
                            unsafe {
                                let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_MUTATION_DONE, 0, 0);
                            }
                        }
                    });
                self.set_toast(tr(self.lang, "Изменение задачи планировщика...", "Updating scheduled task..."), false);
            }
            ConfirmAction::ToggleFirewall { name, exe_path, block } => {
                let lang = self.lang;
                let hwnd = self.hwnd;
                let slot = Arc::clone(&self.subsystem_mutation_result);
                let _ = std::thread::Builder::new()
                    .name("rustwin-hub-fw-op".into())
                    .spawn(move || {
                        let (msg, is_err) = match net_disk::toggle_firewall_block(&name, &exe_path, block, lang) {
                            Ok(m) => (m, false),
                            Err(e) => (e, true),
                        };
                        if let Ok(mut g) = slot.lock() {
                            g.push_back((msg, is_err, 5));
                        }
                        if hwnd != 0 {
                            unsafe {
                                let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_MUTATION_DONE, 0, 0);
                            }
                        }
                    });
                self.set_toast(
                    tr(
                        self.lang,
                        "Применение правила брандмауэра Windows...",
                        "Applying Windows Firewall rule...",
                    ),
                    false,
                );
            }
            ConfirmAction::DreamSuiteAction { id, name, install } => {
                if install {
                    self.start_pack_install_queue(&[id]);
                    self.set_toast(
                        format!(
                            "{}: {name} (WinGet)...",
                            tr(self.lang, "Добавлено в очередь установки", "Queued for install")
                        ),
                        false,
                    );
                    return;
                }
                let lang = self.lang;
                let hwnd = self.hwnd;
                let slot = Arc::clone(&self.subsystem_mutation_result);
                self.suite_busy_id = Some(id);
                let spawn_res = std::thread::Builder::new()
                    .name("rustwin-hub-winget".into())
                    .spawn(move || {
                        let (msg, is_err) = match dream_suite::run_winget_single_action(id, false, lang) {
                            Ok(m) => (m, false),
                            Err(e) => (e, true),
                        };
                        if let Ok(mut g) = slot.lock() {
                            g.push_back((msg, is_err, 6));
                        }
                        if hwnd != 0 {
                            unsafe {
                                let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_MUTATION_DONE, 0, 0);
                            }
                        }
                    });
                if let Err(e) = spawn_res {
                    self.suite_busy_id = None;
                    self.set_toast(format!("WinGet worker: {e}"), true);
                    return;
                }
                self.set_toast(
                    format!(
                        "{}: {name} (WinGet)...",
                        tr(self.lang, "Удаление", "Uninstalling")
                    ),
                    false,
                );
            }
            ConfirmAction::RemediateHkcuDrift { .. } => {
                let lang = self.lang;
                let hwnd = self.hwnd;
                let slot = Arc::clone(&self.subsystem_mutation_result);
                let _ = std::thread::Builder::new()
                    .name("rustwin-hub-drift-fix".into())
                    .spawn(move || {
                        let (msg, is_err) = match rustwin_vram::drift::remediate_hkcu_drift() {
                            Ok(n) => (
                                format!(
                                    "{}: {n}",
                                    tr(lang, "Исправлено HKCU-политик", "HKCU policies remediated")
                                ),
                                false,
                            ),
                            Err(e) => (e, true),
                        };
                        if let Ok(mut g) = slot.lock() {
                            g.push_back((msg, is_err, 7));
                        }
                        if hwnd != 0 {
                            unsafe {
                                let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_MUTATION_DONE, 0, 0);
                            }
                        }
                    });
                self.set_toast(
                    tr(self.lang, "Исправление дрейфа HKCU...", "Remediating HKCU drift..."),
                    false,
                );
            }
            ConfirmAction::PruneDrivers { infs } => {
                let hwnd = self.hwnd;
                let slot = Arc::clone(&self.subsystem_mutation_result);
                let _ = std::thread::Builder::new()
                    .name("rustwin-hub-driver-prune".into())
                    .spawn(move || {
                        let (msg, is_err) = match net_disk::prune_superseded_oem_drivers(&infs) {
                            Ok(m) => (m, false),
                            Err(e) => (e, true),
                        };
                        if let Ok(mut g) = slot.lock() {
                            g.push_back((msg, is_err, 5));
                        }
                        if hwnd != 0 {
                            unsafe {
                                let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_MUTATION_DONE, 0, 0);
                            }
                        }
                    });
                self.set_toast(
                    tr(
                        self.lang,
                        "Очистка устаревших OEM-драйверов (pnputil)...",
                        "Pruning superseded OEM drivers (pnputil)...",
                    ),
                    false,
                );
            }
            ConfirmAction::PosixDeleteFile { path } => {
                let lang = self.lang;
                let hwnd = self.hwnd;
                let slot = Arc::clone(&self.subsystem_mutation_result);
                let _ = std::thread::Builder::new()
                    .name("rustwin-hub-posix-del".into())
                    .spawn(move || {
                        let (msg, is_err, rk) = match rustwin_vram::locksmith::delete_file_posix(
                            std::path::Path::new(&path),
                        ) {
                            Ok(()) => (
                                format!(
                                    "{}: {path}",
                                    tr(lang, "Файл удалён (POSIX)", "File deleted (POSIX)")
                                ),
                                false,
                                10,
                            ),
                            Err(e) => (e, true, 0),
                        };
                        if let Ok(mut g) = slot.lock() {
                            g.push_back((msg, is_err, rk));
                        }
                        if hwnd != 0 {
                            unsafe {
                                let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_MUTATION_DONE, 0, 0);
                            }
                        }
                    });
                self.set_toast(
                    tr(lang, "Удаление файла (POSIX unlink)...", "Deleting file (POSIX unlink)..."),
                    false,
                );
            }
            ConfirmAction::RebootFirmware { uefi } => {
                let lang = self.lang;
                let hwnd = self.hwnd;
                let slot = Arc::clone(&self.subsystem_mutation_result);
                let _ = std::thread::Builder::new()
                    .name("rustwin-hub-reboot-fw".into())
                    .spawn(move || {
                        let res = if uefi {
                            rustwin_vram::power_tools::reboot_to_uefi_bios(true)
                        } else {
                            rustwin_vram::power_tools::reboot_to_winre(true)
                        };
                        let (msg, is_err) = match res {
                            Ok(m) => (m, false),
                            Err(e) => (e, true),
                        };
                        if let Ok(mut g) = slot.lock() {
                            g.push_back((msg, is_err, 0));
                        }
                        if hwnd != 0 {
                            unsafe {
                                let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_MUTATION_DONE, 0, 0);
                            }
                        }
                    });
                self.set_toast(
                    if uefi {
                        tr(lang, "Запрос перезагрузки в UEFI BIOS...", "Initiating UEFI BIOS reboot...")
                    } else {
                        tr(lang, "Запрос перезагрузки в WinRE...", "Initiating WinRE reboot...")
                    },
                    false,
                );
            }
            ConfirmAction::RebootPc => {
                let lang = self.lang;
                let hwnd = self.hwnd;
                let slot = Arc::clone(&self.subsystem_mutation_result);
                if std::thread::Builder::new()
                    .name("rustwin-hub-reboot-pc".into())
                    .spawn(move || {
                        let ipc_res = rustwin_vram::ipc::send_request_to_checked(
                            rustwin_vram::ipc::OS_PIPE_NAME,
                            "{\"cmd\":\"sys.power_reboot\",\"confirm\":true}",
                            2_000,
                            10_000,
                        );
                        let (msg, is_err) = match classify_reboot_ipc_result(lang, ipc_res) {
                            RebootIpcDecision::Requested(m) => (m, false),
                            RebootIpcDecision::Error(e) => (e, true),
                            RebootIpcDecision::FallbackLocal => {
                                match rustwin_vram::os_native::execute_power_action(
                                    rustwin_vram::os_native::PowerAction::Reboot,
                                ) {
                                    Ok(_) => (honest_reboot_requested_msg(lang), false),
                                    Err(e) => (e, true),
                                }
                            }
                        };
                        if let Ok(mut g) = slot.lock() {
                            g.push_back((msg, is_err, 0));
                        }
                        if hwnd != 0 {
                            unsafe {
                                let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_MUTATION_DONE, 0, 0);
                            }
                        }
                    })
                    .is_err()
                {
                    self.set_toast(
                        tr(lang, "Не удалось запустить поток перезагрузки", "Failed to spawn reboot worker"),
                        true,
                    );
                    return;
                }
                self.set_toast(
                    tr(lang, "Инициирована перезагрузка ПК...", "Initiating PC reboot..."),
                    false,
                );
            }
            ConfirmAction::KillPortOwner { pid, port, name } => {
                let lang = self.lang;
                let hwnd = self.hwnd;
                let slot = Arc::clone(&self.subsystem_mutation_result);
                let toast_name = name.clone();
                let _ = std::thread::Builder::new()
                    .name("rustwin-hub-kill-port".into())
                    .spawn(move || {
                        let (msg, is_err) =
                            match rustwin_vram::privacy_ports::kill_port_owner_pid(pid, Some(port)) {
                                Ok(m) => (m, false),
                                Err(e) => (format!("{name} (PID {pid}): {e}"), true),
                            };
                        if let Ok(mut g) = slot.lock() {
                            g.push_back((msg, is_err, 5));
                        }
                        if hwnd != 0 {
                            unsafe {
                                let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_MUTATION_DONE, 0, 0);
                            }
                        }
                    });
                self.set_toast(
                    format!(
                        "{} {port} ({toast_name})...",
                        tr(lang, "Освобождение порта", "Freeing port")
                    ),
                    false,
                );
            }
            ConfirmAction::ShredFile { path } => {
                let lang = self.lang;
                let hwnd = self.hwnd;
                let slot = Arc::clone(&self.tools_state.fs_op_bg);
                self.tools_state.fs_busy = true;
                if std::thread::Builder::new()
                    .name("rustwin-hub-shred".into())
                    .spawn(move || {
                        let (msg, is_err, clear_target) =
                            match rustwin_vram::fs_privacy::shred_file_honest(
                                std::path::Path::new(&path),
                                true,
                            ) {
                                Ok(rep) => {
                                    let note = match lang {
                                        Lang::Ru => rep.honest_note_ru,
                                        Lang::En => rep.honest_note_en,
                                    };
                                    (
                                        format!(
                                            "{} ({}): {note}",
                                            tr(lang, "Шредер выполнен", "Shred completed"),
                                            format_size_bilingual(rep.bytes_overwritten, lang),
                                        ),
                                        false,
                                        true,
                                    )
                                }
                                Err(e) => (e, true, false),
                            };
                        if let Ok(mut g) = slot.lock() {
                            *g = Some((msg, is_err, clear_target));
                        }
                        if hwnd != 0 {
                            unsafe {
                                let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_DONE, 15, 0);
                            }
                        }
                    })
                    .is_err()
                {
                    self.tools_state.fs_busy = false;
                }
                self.set_toast(
                    tr(
                        lang,
                        "Перезапись CSPRNG и удаление файла (Шредер)...",
                        "Overwriting with CSPRNG and unlinking file (Shred)...",
                    ),
                    false,
                );
            }
            ConfirmAction::CleanFsTraces => {
                let lang = self.lang;
                let hwnd = self.hwnd;
                let slot = Arc::clone(&self.tools_state.fs_op_bg);
                self.tools_state.fs_busy = true;
                if std::thread::Builder::new()
                    .name("rustwin-hub-fs-traces".into())
                    .spawn(move || {
                        let cats = [
                            "recent_links",
                            "jump_lists",
                            "thumb_cache",
                            "explorer_mru",
                            "downloads_motw",
                            "shellbags",
                            "mount_points",
                            "recent_docs_mru",
                        ];
                        let (msg, is_err) =
                            match rustwin_vram::fs_privacy::clean_windows_fs_traces(&cats, false) {
                                Ok(res) => (
                                    format!(
                                        "{}: {} {} ({}) · {}: {}",
                                        tr(lang, "Следы Windows очищены", "Windows traces cleaned"),
                                        res.cleaned_items,
                                        tr(lang, "эл.", "items"),
                                        format_size_bilingual(res.reclaimed_bytes, lang),
                                        tr(lang, "занято/пропущено", "locked skipped"),
                                        res.skipped_locked,
                                    ),
                                    false,
                                ),
                                Err(e) => (e, true),
                            };
                        if let Ok(mut g) = slot.lock() {
                            *g = Some((msg, is_err, false));
                        }
                        if hwnd != 0 {
                            unsafe {
                                let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_DONE, 15, 0);
                            }
                        }
                    })
                    .is_err()
                {
                    self.tools_state.fs_busy = false;
                }
                self.set_toast(
                    tr(lang, "Очистка следов Windows (HKCU)...", "Cleaning Windows traces (HKCU)..."),
                    false,
                );
            }
            ConfirmAction::ToggleUsbWriteProtect { read_only } => {
                let hwnd = self.hwnd;
                let slot = Arc::clone(&self.tools_state.fs_op_bg);
                let _ = std::thread::Builder::new()
                    .name("rustwin-hub-usb-wp".into())
                    .spawn(move || {
                        let (msg, is_err) =
                            match rustwin_vram::fs_privacy::set_usb_write_protect(read_only) {
                                Ok(m) => (m, false),
                                Err(e) => (e, true),
                            };
                        if let Ok(mut g) = slot.lock() {
                            *g = Some((msg, is_err, false));
                        }
                        if hwnd != 0 {
                            unsafe {
                                let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_DONE, 15, 0);
                            }
                        }
                    });
            }
            ConfirmAction::SanitizeUsbVolume { letter } => {
                if self.tools_state.fs_busy {
                    return;
                }
                let lang = self.lang;
                let hwnd = self.hwnd;
                let slot = Arc::clone(&self.tools_state.fs_op_bg);
                self.tools_state.fs_busy = true;
                if std::thread::Builder::new()
                    .name("rustwin-hub-usb-ntfs-scrub".into())
                    .spawn(move || {
                        let opts = rustwin_vram::fs_privacy::VolumePurgeOptions {
                            delete_usn: true,
                            scrub_mft_slots: 4096,
                            run_trim: true,
                            wipe_free_space: false,
                        };
                        let (msg, is_err) = match rustwin_vram::fs_privacy::sanitize_volume_privacy(
                            letter, opts, true,
                        ) {
                            Ok(rep) => (format_volume_sanitize_message(&rep, lang), false),
                            Err(e) => (e, true),
                        };
                        if let Ok(mut g) = slot.lock() {
                            *g = Some((msg, is_err, false));
                        }
                        if hwnd != 0 {
                            unsafe {
                                let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_DONE, 15, 0);
                            }
                        }
                    })
                    .is_err()
                {
                    self.tools_state.fs_busy = false;
                }
                self.set_toast(
                    format!(
                        "{} {letter}: ($UsnJrnl, 4096 MFT, TRIM)...",
                        tr(
                            lang,
                            "Санитация NTFS тома",
                            "Scrubbing NTFS privacy traces on",
                        ),
                    ),
                    false,
                );
            }
        }
    }

    fn trigger_action(&mut self, action: HitAction) {
        match action {
            HitAction::Tab(t) => {
                self.onboarding_active = false;
                self.clear_tooltip_state();
                self.tab = t;
                self.run_bar_active = false;
                self.search_focused = false;
                self.confirm = None;
                if let Ok(g) = self.shared.lock() {
                    g.active_tab.store(t as u8, Ordering::Release);
                    if t == HubTab::Settings {
                        g.entered_settings.store(true, Ordering::Release);
                    }
                    if matches!(t, HubTab::Audio | HubTab::Settings | HubTab::Startup | HubTab::System) {
                        g.force_refresh.store(true, Ordering::Release);
                    }
                }
                if matches!(t, HubTab::Startup | HubTab::System) {
                    self.start_startup_scan_bg();
                }
                if t == HubTab::Apps {
                    if !self.apps_loaded && !self.apps_loading {
                        self.start_apps_scan_bg();
                    }
                    if !self.modules_loaded && !self.modules_loading {
                        self.start_modules_scan_bg();
                    }
                    if self.apps_subtab == AppsSubTab::CustomPlugins
                        && self.custom_plugins.is_none()
                        && !self.custom_plugins_loading
                    {
                        self.start_custom_plugins_scan_bg();
                    }
                }
                if t == HubTab::Notifications && !self.notifs_loaded && !self.notifs_loading {
                    self.start_notifs_scan_bg();
                }
                if t == HubTab::Settings {
                    self.start_autopilot_scan_bg();
                    if !self.hw_controls.loaded && !self.hw_controls_loading {
                        self.start_hw_controls_scan_bg();
                    }
                }
                if t == HubTab::System {
                    let need_scan = self
                        .cache_state
                        .lock()
                        .is_ok_and(|g| !g.scanned_once && !g.scanning && !g.cleaning);
                    if need_scan {
                        self.start_cache_scan_bg();
                    }
                    match self.system_subtab {
                        SystemSubTab::Overview if !self.drift_loaded && !self.drift_loading => {
                            self.start_drift_scan_bg();
                        }
                        SystemSubTab::Services if !self.services_loaded && !self.services_loading => {
                            self.start_services_scan_bg();
                        }
                        SystemSubTab::Tasks if !self.tasks_loaded && !self.tasks_loading => {
                            self.start_tasks_scan_bg();
                        }
                        SystemSubTab::NetDisk if !self.net_disk_loaded && !self.net_disk_loading => {
                            self.start_net_disk_scan_bg(None);
                        }
                        SystemSubTab::Crashes if !self.events_loaded && !self.events_loading => {
                            self.start_events_scan_bg();
                        }
                        SystemSubTab::Doctor if !self.doctor_v2_loaded && !self.doctor_v2_loading => {
                            self.start_doctor_v2_scan_bg(true);
                        }
                        SystemSubTab::Tools => {
                            self.start_active_tools_section_scan_bg(false);
                        }
                        _ => {}
                    }
                }
            }
            HitAction::ToggleLang => {
                self.lang = self.lang.toggle();
                self.lang.save();
                self.update_window_title();
                self.set_toast(
                    tr(
                        self.lang,
                        "Язык интерфейса → Русский",
                        "Interface language → English",
                    ),
                    false,
                );
            }
            HitAction::Sort(c) => {
                if self.sort_col == c {
                    self.sort_asc = !self.sort_asc;
                } else {
                    self.sort_col = c;
                    self.sort_asc = matches!(c, SortCol::Name | SortCol::Pid);
                }
                self.proc_cache_dirty = true;
                self.proc_scroll = 0;
            }
            HitAction::ToggleTreeView => {
                self.tree_view = !self.tree_view;
                self.proc_cache_dirty = true;
                self.proc_scroll = 0;
            }
            HitAction::RelaunchAdmin => {
                if relaunch_as_admin() {
                    unsafe { PostQuitMessage(0) };
                } else {
                    self.set_toast(
                        tr(self.lang, "Запрос UAC отменён", "UAC elevation cancelled"),
                        true,
                    );
                }
            }
            HitAction::TogglePause => {
                self.paused = !self.paused;
                if let Ok(g) = self.shared.lock() {
                    g.paused.store(self.paused, Ordering::Release);
                }
                self.set_toast(
                    if self.paused {
                        tr(
                            self.lang,
                            "Список на паузе (Space — продолжить)",
                            "Process list paused (Space to resume)",
                        )
                    } else {
                        tr(self.lang, "Обновление возобновлено", "Live updates resumed")
                    },
                    false,
                );
            }
            HitAction::FocusSearch => {
                self.run_bar_active = false;
                self.confirm = None;
                self.search_focused = true;
            }
            HitAction::SelectProc(pid) => {
                self.selected_pid = Some(pid);
                self.confirm = None;
            }
            HitAction::RequestKillSelected => {
                if let Some(pid) = self.selected_pid {
                    let name = self
                        .snap
                        .as_ref()
                        .and_then(|s| s.procs.iter().find(|p| p.pid == pid))
                        .map_or_else(|| format!("PID {pid}"), |p| p.name.clone());
                    if is_protected_process(pid, std::process::id(), &name) {
                        self.set_toast(
                            format!(
                                "{}: {name}",
                                tr(
                                    self.lang,
                                    "Защищённый системный процесс",
                                    "Protected system process"
                                )
                            ),
                            true,
                        );
                    } else {
                        self.run_bar_active = false;
                        self.confirm = Some(ConfirmAction::KillProc {
                            pid,
                            name,
                            tree: false,
                        });
                    }
                } else {
                    self.set_toast(
                        tr(
                            self.lang,
                            "Сначала выберите процесс в списке",
                            "Select a process first",
                        ),
                        true,
                    );
                }
            }
            HitAction::ConfirmAccept => self.execute_confirm(),
            HitAction::ConfirmCancel => {
                self.confirm = None;
            }
            HitAction::ToggleEcoSelected => {
                if let Some(pid) = self.selected_pid {
                    let proc_info = self
                        .snap
                        .as_ref()
                        .and_then(|s| s.procs.iter().find(|p| p.pid == pid))
                        .map(|p| (p.name.clone(), p.prio == ProcPriority::Eco));
                    if let Some((name, is_eco)) = proc_info {
                        match toggle_process_eco(pid, &name, is_eco, self.lang) {
                            Ok(msg) => {
                                self.set_toast(msg, false);
                                if let Ok(g) = self.shared.lock() {
                                    g.force_refresh.store(true, Ordering::Release);
                                }
                            }
                            Err(e) => self.set_toast(e, true),
                        }
                    }
                } else {
                    self.set_toast(
                        tr(
                            self.lang,
                            "Выберите процесс для смены режима Эко/Норм",
                            "Select a process to toggle Eco/Normal QoS",
                        ),
                        true,
                    );
                }
            }
            HitAction::ToggleRunBar => {
                self.confirm = None;
                self.search_focused = false;
                self.run_bar_active = !self.run_bar_active;
                if self.run_bar_active && self.run_input.is_empty() {
                    self.run_input = "explorer.exe".into();
                }
            }
            HitAction::RunTaskOpen => match run_new_task(&self.run_input, false, self.lang) {
                Ok(m) => {
                    self.set_toast(m, false);
                    self.run_bar_active = false;
                }
                Err(e) => self.set_toast(e, true),
            },
            HitAction::RunTaskAdmin => match run_new_task(&self.run_input, true, self.lang) {
                Ok(m) => {
                    self.set_toast(m, false);
                    self.run_bar_active = false;
                }
                Err(e) => self.set_toast(e, true),
            },
            HitAction::Slider(_) => {}
            HitAction::SliderStep(kind, delta) => {
                if kind == SliderKind::Brightness && !self.settings.brightness_supported {
                    return;
                }
                let cur = match kind {
                    SliderKind::Volume => self.settings.volume_pct as i32,
                    SliderKind::MicVolume => self.audio.mic_pct as i32,
                    SliderKind::Brightness => self.settings.brightness_pct as i32,
                    SliderKind::NightStrength => self.settings.night_strength as i32,
                    SliderKind::AppVolume(pid) => self
                        .audio
                        .sessions
                        .iter()
                        .find(|s| s.pid == pid)
                        .map_or(100, |s| s.volume_pct as i32),
                };
                let next = (cur + delta).clamp(0, 100) as u32;
                self.apply_slider_value(kind, next, true);
            }
            HitAction::ToggleMicMute => {
                self.audio.mic_muted = !self.audio.mic_muted;
                let muted = self.audio.mic_muted;
                std::thread::spawn(move || {
                    let _ = audio::set_mic_mute_direct(muted);
                });
                self.set_toast(
                    if muted {
                        tr(self.lang, "Микрофон выключен (Mute)", "Microphone muted")
                    } else {
                        tr(self.lang, "Микрофон включён", "Microphone unmuted")
                    },
                    false,
                );
            }
            HitAction::ToggleMute => {
                self.settings.muted = !self.settings.muted;
                self.audio.master_muted = self.settings.muted;
                let muted = self.settings.muted;
                std::thread::spawn(move || {
                    let _ = audio::set_master_mute_direct(muted);
                });
                self.set_toast(
                    if self.settings.muted {
                        tr(self.lang, "Звук выключен (Mute)", "Audio muted")
                    } else {
                        tr(self.lang, "Звук включён", "Audio unmuted")
                    },
                    false,
                );
            }
            HitAction::SelectAudioDevice(idx) => {
                if let Some(dev) = self.audio.devices.get(idx).cloned() {
                    for (i, d) in self.audio.devices.iter_mut().enumerate() {
                        d.is_default = i == idx;
                    }
                    let dev_id = dev.id.clone();
                    let shared_bg = Arc::clone(&self.shared);
                    std::thread::spawn(move || {
                        let _ = audio::set_default_output_direct(&dev_id);
                        if let Ok(g) = shared_bg.lock() {
                            g.force_refresh.store(true, Ordering::Release);
                        }
                    });
                    self.set_toast(
                        format!("{} → {}", tr(self.lang, "Вывод звука", "Audio output"), dev.name),
                        false,
                    );
                }
            }
            HitAction::ToggleAppMute(pid) => {
                if let Some(s) = self.audio.sessions.iter_mut().find(|s| s.pid == pid) {
                    s.muted = !s.muted;
                    let next_m = s.muted;
                    let name = s.name.clone();
                    std::thread::spawn(move || {
                        let _ = audio::set_app_mute_direct(pid, next_m);
                    });
                    self.set_toast(
                        format!(
                            "{name} → {}",
                            if next_m { "MUTE" } else { tr(self.lang, "ЗВУК ВКЛ", "UNMUTED") }
                        ),
                        false,
                    );
                }
            }
            HitAction::ToggleNight => {
                if self.settings.hdr_active {
                    self.set_toast(
                        tr(
                            self.lang,
                            "Ночной свет отключён, пока активен HDR в Windows",
                            "Night Light is disabled while Windows HDR is active",
                        ),
                        false,
                    );
                    return;
                }
                self.display_cli_error = None;
                self.settings.night_on = !self.settings.night_on;
                if self.settings.night_on {
                    let s = if self.settings.night_strength == 0 {
                        DEFAULT_NIGHT_STRENGTH
                    } else {
                        self.settings.night_strength
                    };
                    self.settings.night_strength = s;
                    self.display_cli.enqueue_night(NightCliCmd::On(s));
                } else {
                    self.display_cli.enqueue_night(NightCliCmd::Off);
                }
            }
            HitAction::ToggleDnd => {
                self.toggle_unified_dnd();
            }
            HitAction::SetMode(m) => {
                self.settings.os_mode = m.into();
                run_cli_bg(vec!["mode".into(), m.into()]);
                match m {
                    "gaming" => {
                        self.apply_power_plan_bg(subsystems::PowerPlan::UltimatePerformance);
                        self.set_unified_dnd(true, false);
                        self.set_autopilot_bg(true, false);
                    }
                    "workstation" => {
                        self.apply_power_plan_bg(subsystems::PowerPlan::Balanced);
                        self.set_unified_dnd(false, false);
                    }
                    "compute" => {
                        self.apply_power_plan_bg(subsystems::PowerPlan::HighPerformance);
                        self.set_autopilot_bg(false, false);
                    }
                    "stock" => {
                        self.apply_power_plan_bg(subsystems::PowerPlan::Balanced);
                        self.set_unified_dnd(false, false);
                        self.set_autopilot_bg(false, false);
                    }
                    _ => {}
                }
                self.set_toast(
                    format!("{} → {}", tr(self.lang, "Профиль ОС", "Workspace Profile"), m.to_uppercase()),
                    false,
                );
            }
            HitAction::SetLookMode(mode) => {
                self.switch_look_mode(mode);
            }
            HitAction::KeepFullLook => {
                self.cancel_look_revert_timer();
                self.set_toast(
                    tr(
                        self.lang,
                        "Вид «Полный RustWin OS» сохранён · Экстренный сброс: Ctrl+Win+Esc",
                        "Full RustWin OS look kept · Emergency reset: Ctrl+Win+Esc",
                    ),
                    false,
                );
            }
            HitAction::RevertLookNow => {
                self.revert_look_to_classic(false);
            }
            HitAction::SetTheme(t) => {
                if t != UiTheme::System {
                    self.last_rustwin_theme = t;
                }
                self.theme = t;
                self.theme_locked = false;
                persist_hub_theme(t);
                self.theme_stamp = Some(current_theme_file_stamp());
                self.apply_dwm_chrome();
                notify_bar_reload_look();
                run_cli_bg(vec!["style".into(), t.as_str().into()]);
                self.set_toast(
                    format!("{} → {}", tr(self.lang, "Тема", "Theme"), t.title()),
                    false,
                );
            }
            HitAction::SetHotkeyProfile(prof) => {
                self.settings.hotkeys_profile = prof.into();
                save_hotkeys_profile(prof);
                self.set_toast(
                    format!(
                        "{} → {}",
                        tr(self.lang, "Профиль хоткеев", "Hotkey profile"),
                        prof.to_uppercase()
                    ),
                    false,
                );
            }
            HitAction::OpenOnboarding => {
                self.onboarding_active = true;
            }
            HitAction::FinishOnboardingApply => {
                mark_onboarding_done();
                self.onboarding_active = false;
                self.settings.os_mode = "workstation".into();
                let hwnd = self.hwnd;
                let _ = std::thread::Builder::new()
                    .name("rustwin-hub-onboarding-apply".into())
                    .spawn(move || {
                        ensure_rustwind_running();
                        let cli = rustwin_vram::paths::sibling_exe("rustwin.exe");
                        let ok = cli.is_file()
                            && Command::new(&cli)
                                .args(["mode", "workstation"])
                                .stdin(Stdio::null())
                                .stdout(Stdio::null())
                                .stderr(Stdio::null())
                                .creation_flags(0x0800_0000)
                                .status()
                                .is_ok_and(|s| s.success());
                        if !ok && hwnd != 0 {
                            unsafe {
                                let _ = PostMessageW(hwnd, WM_APP_CLI_ERR, 0, 0);
                            }
                        }
                    });
                self.tab = HubTab::Processes;
                self.set_toast(
                    tr(
                        self.lang,
                        "RustWin Stage A (Workstation) + rustwind запущены · откат: Настройки → STOCK",
                        "RustWin Stage A (Workstation) + rustwind started · rollback: Settings → STOCK",
                    ),
                    false,
                );
            }
            HitAction::FinishOnboardingStock => {
                mark_onboarding_done();
                self.onboarding_active = false;
                self.settings.os_mode = "stock".into();
                run_cli_bg(vec!["mode".into(), "stock".into()]);
                self.tab = HubTab::Processes;
                self.set_toast(
                    tr(
                        self.lang,
                        "Открыто в безопасном режиме STOCK (Windows без изменений)",
                        "Opened in safe STOCK mode (Windows unchanged)",
                    ),
                    false,
                );
            }
            HitAction::PurgeStandby => {
                self.start_purge_standby_bg();
            }
            HitAction::LockPc => lock_workstation(),
            HitAction::OpenRecovery => {
                let dir = rustwin_vram::paths::program_data_recovery_dir();
                let _ = std::fs::create_dir_all(&dir);
                let dir_s = dir.to_string_lossy().to_string();
                match open_folder_path(&dir_s, self.lang) {
                    Ok(m) => self.set_toast(m, false),
                    Err(e) => self.set_toast(e, true),
                }
            }
            HitAction::OpenDataDir => {
                let dir = rustwin_vram::crash_guard::crash_dir();
                let _ = std::fs::create_dir_all(&dir);
                let dir_s = dir.to_string_lossy().to_string();
                match open_folder_path(&dir_s, self.lang) {
                    Ok(m) => self.set_toast(m, false),
                    Err(e) => self.set_toast(e, true),
                }
            }
            HitAction::ExportSettings => self.run_settings_file_cli("export"),
            HitAction::ImportSettings => self.run_settings_file_cli("import"),
            HitAction::CheckUpdatesOnline => {
                self.start_update_check_bg();
            }
            HitAction::ApplyUpdateNow => {
                self.start_update_apply_bg();
            }
            HitAction::OpenUpdateUrl => {
                self.open_verified_update_url();
            }
            HitAction::SelectStartup(id) => {
                self.selected_startup_id = Some(id);
                self.confirm = None;
            }
            HitAction::ToggleStartupSelected => {
                if let Some(row) = self.selected_startup_row().cloned() {
                    self.start_toggle_startup_bg(row);
                } else {
                    self.set_toast(
                        tr(
                            self.lang,
                            "Выберите программу в списке автозагрузки",
                            "Select a startup item first",
                        ),
                        true,
                    );
                }
            }
            HitAction::RequestDeleteStartup => {
                if let Some(row) = self.selected_startup_row().cloned() {
                    if !row.can_delete {
                        self.set_toast(
                            tr(
                                self.lang,
                                "Системную HKLM запись можно только отключить",
                                "System HKLM entry can only be disabled",
                            ),
                            true,
                        );
                    } else {
                        self.confirm = Some(ConfirmAction::DeleteStartup {
                            id: row.stable_id(),
                            name: row.name,
                        });
                    }
                } else {
                    self.set_toast(
                        tr(
                            self.lang,
                            "Выберите программу в списке автозагрузки",
                            "Select a startup item first",
                        ),
                        true,
                    );
                }
            }
            HitAction::ScanCaches => {
                self.start_cache_scan_bg();
                self.set_toast(
                    tr(self.lang, "Сканирование кэшей...", "Scanning caches..."),
                    false,
                );
            }
            HitAction::ToggleCacheCat(id) => {
                if !self.cache_selected.remove(id) {
                    self.cache_selected.insert(id);
                }
            }
            HitAction::CleanSelectedCaches => {
                self.start_cache_clean_bg();
            }
            HitAction::SwitchHz(hz) => {
                // Strictly deferred outside RefCell borrow in wnd_proc before ChangeDisplaySettingsExW!
                self.pending_hz_op = Some(PendingHzOp::Switch(hz));
            }
            HitAction::KeepHz => {
                self.pending_hz_op = Some(PendingHzOp::Keep);
            }
            HitAction::RevertHz => {
                self.pending_hz_op = Some(PendingHzOp::Revert);
            }
            HitAction::OpenNvidiaApp => match open_nvidia_app(self.lang) {
                Ok(m) => self.set_toast(m, false),
                Err(e) => self.set_toast(e, true),
            },
            HitAction::ToggleLagBanner => {
                self.lag_banner_open = !self.lag_banner_open;
            }
            HitAction::CulpritFocus(pid) => {
                self.selected_pid = Some(pid);
                self.search_query.clear();
                self.proc_cache_dirty = true;
                self.ensure_proc_rows();
                if let Some(ref sn) = self.snap
                    && let Some(pos) = self
                        .proc_rows_cache
                        .iter()
                        .position(|&(i, _)| sn.procs.get(i).is_some_and(|pr| pr.pid == pid))
                {
                    self.proc_scroll = pos.saturating_sub(2);
                }
            }
            HitAction::CulpritEco(pid) => {
                let proc_info = self
                    .snap
                    .as_ref()
                    .and_then(|s| s.procs.iter().find(|p| p.pid == pid))
                    .map(|p| (p.name.clone(), p.prio == ProcPriority::Eco, p.protected));
                if let Some((name, is_eco, protected)) = proc_info {
                    if protected || is_protected_process(pid, std::process::id(), &name) {
                        self.set_toast(
                            format!(
                                "{}: {name}",
                                tr(self.lang, "Защищённый процесс (не трогаем)", "Protected process (never throttled)")
                            ),
                            true,
                        );
                    } else {
                        match toggle_process_eco(pid, &name, is_eco, self.lang) {
                            Ok(msg) => {
                                self.set_toast(msg, false);
                                if let Ok(g) = self.shared.lock() {
                                    g.force_refresh.store(true, Ordering::Release);
                                }
                            }
                            Err(e) => self.set_toast(e, true),
                        }
                    }
                }
            }
            HitAction::CulpritEnd(pid) => {
                self.selected_pid = Some(pid);
                self.trigger_action(HitAction::RequestKillSelected);
            }
            HitAction::SortApps(col) => {
                if self.apps_sort == col {
                    self.apps_sort_asc = !self.apps_sort_asc;
                } else {
                    self.apps_sort = col;
                    self.apps_sort_asc = matches!(col, AppSortCol::Name);
                }
                self.apps_scroll = 0;
            }
            HitAction::SelectApp(id) => {
                self.selected_app_id = Some(id);
                self.confirm = None;
            }
            HitAction::RequestUninstallApp => {
                if let Some(app) = self.selected_app_row() {
                    if app.key_name.starts_with(RUSTWIN_CORE_KEY_PREFIX) {
                        self.set_toast(
                            tr(
                                self.lang,
                                "Встроенный компонент RustWin OS — управляется через RustWin Setup",
                                "Built-in RustWin OS core component — managed via RustWin Setup",
                            ),
                            false,
                        );
                    } else if let Some(cmd) = apps::best_uninstall_cmd(&app).map(ToString::to_string) {
                        self.confirm = Some(ConfirmAction::UninstallApp {
                            name: app.display_name,
                            cmd,
                        });
                    } else {
                        self.set_toast(
                            tr(
                                self.lang,
                                "У этой программы не указана команда удаления",
                                "No uninstall command registered for this app",
                            ),
                            true,
                        );
                    }
                } else {
                    self.set_toast(
                        tr(self.lang, "Сначала выберите программу", "Select an app first"),
                        true,
                    );
                }
            }
            HitAction::OpenAppFolder => {
                if let Some(app) = self.selected_app_row() {
                    if let Some(dir) = apps::resolve_install_folder(&app) {
                        match open_folder_path(&dir, self.lang) {
                            Ok(m) => self.set_toast(m, false),
                            Err(e) => self.set_toast(e, true),
                        }
                    } else {
                        self.set_toast(
                            tr(
                                self.lang,
                                "Папка установки не найдена в реестре",
                                "Install folder not registered",
                            ),
                            true,
                        );
                    }
                } else {
                    self.set_toast(
                        tr(self.lang, "Сначала выберите программу", "Select an app first"),
                        true,
                    );
                }
            }
            HitAction::CopyAppInfo => {
                if let Some(app) = self.selected_app_row() {
                    let info = format!(
                        "{} {} · {} · {}",
                        app.display_name,
                        app.version,
                        if app.publisher.is_empty() { "—" } else { &app.publisher },
                        if app.install_location.is_empty() {
                            &app.uninstall_string
                        } else {
                            &app.install_location
                        }
                    );
                    if copy_text_to_clipboard(&info) {
                        self.set_toast(
                            format!("{}: {}", tr(self.lang, "Скопировано", "Copied"), app.display_name),
                            false,
                        );
                    }
                }
            }
            HitAction::OpenWindowsAppwiz => {
                std::thread::spawn(|| {
                    let _ = open_shell_target("appwiz.cpl");
                });
                self.set_toast(
                    tr(self.lang, "Открывается Windows appwiz.cpl...", "Opening Windows appwiz.cpl..."),
                    false,
                );
            }
            HitAction::RefreshApps => {
                self.start_apps_scan_bg();
                self.set_toast(
                    tr(self.lang, "Обновление списка программ...", "Refreshing installed programs..."),
                    false,
                );
            }
            HitAction::ToggleNotifGlobalBanners => {
                self.toggle_unified_dnd();
            }
            HitAction::ToggleNotifGlobalSound => {
                let next = !self.notifs.global_sound;
                self.notifs.global_sound = next;
                self.notif_queue
                    .enqueue(notifs::NotifJobKind::SetGlobalSound(next));
                self.set_toast(
                    if next {
                        tr(self.lang, "Звуки уведомлений ВКЛ", "Notification sounds ON")
                    } else {
                        tr(self.lang, "Звуки уведомлений ВЫКЛ", "Notification sounds OFF")
                    },
                    false,
                );
            }
            HitAction::ToggleNotifFilterMuted => {
                self.notifs_muted_only = !self.notifs_muted_only;
                self.notifs_scroll = 0;
            }
            HitAction::ToggleNotifShowSystem => {
                self.notifs_show_system = !self.notifs_show_system;
                self.notifs_scroll = 0;
            }
            HitAction::UnmuteAllNotifs => {
                for a in &mut self.notifs.apps {
                    a.enabled = true;
                    a.sound_enabled = true;
                }
                self.notif_queue.enqueue(notifs::NotifJobKind::UnmuteAll);
                self.set_toast(
                    tr(
                        self.lang,
                        "Все приложения уведомлений и их звуки включены",
                        "All notification apps and sounds unmuted",
                    ),
                    false,
                );
            }
            HitAction::ToggleNotifAppEnabled(app_id) => {
                if let Some(row) = self.notifs.apps.iter_mut().find(|r| r.app_id == app_id) {
                    let next = !row.enabled;
                    row.enabled = next;
                    let label = row.display_name.clone();
                    self.notif_queue.enqueue(notifs::NotifJobKind::SetAppEnabled {
                        app_id,
                        enabled: next,
                    });
                    self.set_toast(
                        format!(
                            "{label}: {} {}",
                            tr(self.lang, "уведомления", "notifications"),
                            if next { tr(self.lang, "ВКЛ", "ON") } else { tr(self.lang, "ВЫКЛ", "OFF") }
                        ),
                        false,
                    );
                }
            }
            HitAction::ToggleNotifAppSound(app_id) => {
                if let Some(row) = self.notifs.apps.iter_mut().find(|r| r.app_id == app_id) {
                    let next = !row.sound_enabled;
                    row.sound_enabled = next;
                    let label = row.display_name.clone();
                    self.notif_queue.enqueue(notifs::NotifJobKind::SetAppSound {
                        app_id,
                        enabled: next,
                    });
                    self.set_toast(
                        format!(
                            "{label}: {} {}",
                            tr(self.lang, "звук", "sound"),
                            if next { tr(self.lang, "ВКЛ", "ON") } else { tr(self.lang, "ВЫКЛ", "OFF") }
                        ),
                        false,
                    );
                }
            }
            HitAction::OpenWindowsNotifs => {
                std::thread::spawn(|| {
                    let _ = open_shell_target("ms-settings:notifications");
                });
                self.set_toast(
                    tr(
                        self.lang,
                        "Открываются параметры уведомлений Windows...",
                        "Opening Windows notification settings...",
                    ),
                    false,
                );
            }
            HitAction::RefreshNotifs => {
                self.start_notifs_scan_bg();
                self.set_toast(
                    tr(self.lang, "Обновление списка уведомлений...", "Refreshing notifications..."),
                    false,
                );
            }
            HitAction::RefreshAll => {
                self.start_startup_scan_bg();
                if self.tab == HubTab::Apps {
                    self.start_apps_scan_bg();
                    self.start_modules_scan_bg();
                    if self.apps_subtab == AppsSubTab::CustomPlugins {
                        self.start_custom_plugins_scan_bg();
                    }
                } else if self.tab == HubTab::Notifications {
                    self.start_notifs_scan_bg();
                } else if self.tab == HubTab::Settings {
                    self.start_hw_controls_scan_bg();
                    self.start_autopilot_scan_bg();
                } else if self.tab == HubTab::System {
                    match self.system_subtab {
                        SystemSubTab::Overview => {
                            self.start_cache_scan_bg();
                            self.start_drift_scan_bg();
                        }
                        SystemSubTab::Services => self.start_services_scan_bg(),
                        SystemSubTab::Tasks => self.start_tasks_scan_bg(),
                        SystemSubTab::NetDisk => {
                            let drv = if self.net_disk.selected_drive.is_empty() {
                                None
                            } else {
                                Some(self.net_disk.selected_drive.clone())
                            };
                            self.start_net_disk_scan_bg(drv);
                        }
                        SystemSubTab::Crashes => self.start_events_scan_bg(),
                        SystemSubTab::Doctor => self.start_doctor_v2_scan_bg(true),
                        SystemSubTab::Tools => self.start_active_tools_section_scan_bg(true),
                    }
                }
                if let Ok(g) = self.shared.lock() {
                    g.probe_ddc_requested.store(true, Ordering::Release);
                    g.force_refresh.store(true, Ordering::Release);
                }
                self.set_toast(tr(self.lang, "Данные обновлены", "Data refreshed"), false);
            }
            HitAction::SystemSubTab(sub) => {
                self.system_subtab = sub;
                self.search_focused = false;
                self.confirm = None;
                match sub {
                    SystemSubTab::Overview if !self.drift_loaded && !self.drift_loading => {
                        self.start_drift_scan_bg();
                    }
                    SystemSubTab::Services if !self.services_loaded && !self.services_loading => {
                        self.start_services_scan_bg();
                    }
                    SystemSubTab::Tasks if !self.tasks_loaded && !self.tasks_loading => {
                        self.start_tasks_scan_bg();
                    }
                    SystemSubTab::NetDisk if !self.net_disk_loaded && !self.net_disk_loading => {
                        self.start_net_disk_scan_bg(None);
                    }
                    SystemSubTab::Crashes if !self.events_loaded && !self.events_loading => {
                        self.start_events_scan_bg();
                    }
                    SystemSubTab::Doctor if !self.doctor_v2_loaded && !self.doctor_v2_loading => {
                        self.start_doctor_v2_scan_bg(true);
                    }
                    SystemSubTab::Tools => {
                        self.start_active_tools_section_scan_bg(false);
                    }
                    _ => {}
                }
            }
            HitAction::SelectService(name) => {
                self.selected_service_name = Some(name);
                self.confirm = None;
            }
            HitAction::ServiceOp(op) => {
                let Some(sel) = self.selected_service_name.clone() else {
                    self.set_toast(tr(self.lang, "Выберите службу в списке", "Select a service first"), true);
                    return;
                };
                let Some(svc) = self.services.iter().find(|s| s.name == sel).cloned() else {
                    return;
                };
                if svc.protected && !matches!(op, subsystems::ServiceOp::Start) {
                    self.set_toast(
                        format!(
                            "{}: {}",
                            tr(self.lang, "Защищённая базовая служба NT", "Protected core NT service"),
                            svc.name
                        ),
                        true,
                    );
                    return;
                }
                match op {
                    subsystems::ServiceOp::Start | subsystems::ServiceOp::SetManual => {
                        let lang = self.lang;
                        let hwnd = self.hwnd;
                        let slot = Arc::clone(&self.subsystem_mutation_result);
                        let name = svc.name.clone();
                        let _ = std::thread::Builder::new()
                            .name("rustwin-hub-svc-op".into())
                            .spawn(move || {
                                let (msg, is_err) = match subsystems::mutate_service(&name, op, lang) {
                                    Ok(m) => (m, false),
                                    Err(e) => (e, true),
                                };
                                if let Ok(mut g) = slot.lock() {
                                    g.push_back((msg, is_err, 1));
                                }
                                if hwnd != 0 {
                                    unsafe {
                                        let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_MUTATION_DONE, 0, 0);
                                    }
                                }
                            });
                        self.set_toast(tr(self.lang, "Выполнение операции службы...", "Applying service action..."), false);
                    }
                    subsystems::ServiceOp::Stop | subsystems::ServiceOp::SetDisabled => {
                        self.confirm = Some(ConfirmAction::MutateService {
                            name: svc.name,
                            display_name: svc.display_name,
                            op,
                        });
                    }
                }
            }
            HitAction::RefreshServices => {
                self.start_services_scan_bg();
                self.set_toast(tr(self.lang, "Обновление служб...", "Refreshing services..."), false);
            }
            HitAction::SelectTask(path) => {
                self.selected_task_path = Some(path);
                self.confirm = None;
            }
            HitAction::ToggleTaskSelected => {
                let Some(sel) = self.selected_task_path.clone() else {
                    self.set_toast(tr(self.lang, "Выберите задачу в списке", "Select a scheduled task first"), true);
                    return;
                };
                let Some(task) = self.tasks.iter().find(|t| t.path == sel).cloned() else {
                    return;
                };
                let enable = !task.enabled;
                if !enable && task.protected {
                    self.set_toast(
                        format!(
                            "{}: {}",
                            tr(self.lang, "Защищённая системная задача", "Protected system task"),
                            task.name
                        ),
                        true,
                    );
                    return;
                }
                self.confirm = Some(ConfirmAction::MutateTask {
                    path: task.path,
                    name: task.name,
                    enable,
                });
            }
            HitAction::RefreshTasks => {
                self.start_tasks_scan_bg();
                self.set_toast(tr(self.lang, "Обновление задач планировщика...", "Refreshing scheduled tasks..."), false);
            }
            HitAction::SelectEvent(idx) => {
                self.selected_event_idx = Some(idx);
            }
            HitAction::CopySelectedEvent => {
                if let Some(idx) = self.selected_event_idx
                    && let Some(ev) = self.events.get(idx)
                {
                    let txt = format!(
                        "[{}] {} | {} #{} | {}",
                        ev.time_created, ev.channel, ev.provider, ev.event_id, ev.summary
                    );
                    if copy_text_to_clipboard(&txt) {
                        self.set_toast(tr(self.lang, "Событие скопировано", "Event copied to clipboard"), false);
                    }
                }
            }
            HitAction::RefreshEvents => {
                self.start_events_scan_bg();
                self.set_toast(tr(self.lang, "Обновление журнала сбоев...", "Refreshing crash events..."), false);
            }
            HitAction::SetPowerPlan(plan) => {
                self.apply_power_plan_bg(plan);
            }
            HitAction::SetDnsPreset(preset) => {
                let adapter = self.hw_controls.network.adapter_name.clone();
                if adapter.is_empty() {
                    self.set_toast(
                        tr(self.lang, "Активный сетевой адаптер не найден", "No active network adapter found"),
                        true,
                    );
                    return;
                }
                let lang = self.lang;
                let hwnd = self.hwnd;
                let slot = Arc::clone(&self.subsystem_mutation_result);
                let _ = std::thread::Builder::new()
                    .name("rustwin-hub-dns".into())
                    .spawn(move || {
                        let (msg, is_err) = match subsystems::apply_dns_preset(&adapter, preset, lang) {
                            Ok(m) => (m, false),
                            Err(e) => (e, true),
                        };
                        if let Ok(mut g) = slot.lock() {
                            g.push_back((msg, is_err, 4));
                        }
                        if hwnd != 0 {
                            unsafe {
                                let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_MUTATION_DONE, 0, 0);
                            }
                        }
                    });
                self.set_toast(
                    format!("{} → {}...", tr(self.lang, "Применение IPv4 DNS", "Applying IPv4 DNS"), preset.label()),
                    false,
                );
            }
            HitAction::AppsSubTab(sub) => {
                self.clear_tooltip_state();
                self.apps_subtab = sub;
                self.search_focused = false;
                self.confirm = None;
                match sub {
                    AppsSubTab::Modules if !self.modules_loaded && !self.modules_loading => {
                        self.start_modules_scan_bg();
                    }
                    AppsSubTab::CustomPlugins if self.custom_plugins.is_none() && !self.custom_plugins_loading => {
                        self.start_custom_plugins_scan_bg();
                    }
                    AppsSubTab::DreamSuite | AppsSubTab::Installed if !self.apps_loaded && !self.apps_loading => {
                        self.start_apps_scan_bg();
                    }
                    _ => {}
                }
            }
            HitAction::SuitePack(pack) => {
                self.suite_pack = pack;
                self.suite_scroll = 0;
            }
            HitAction::SuiteStatusFilter(filter) => {
                self.suite_status_filter = filter;
                self.suite_scroll = 0;
            }
            HitAction::ClearSuiteSearch => {
                self.suite_search.clear();
                self.suite_scroll = 0;
            }
            HitAction::CancelPackQueue => {
                let cancelled = self
                    .pack_queue
                    .lock()
                    .map(|mut g| g.cancel_pending())
                    .unwrap_or(0);
                self.set_toast(
                    if cancelled > 0 {
                        format!(
                            "{} ({cancelled})",
                            tr(self.lang, "Очередь отменена · текущая установка завершится корректно", "Queue cancelled · current install will finish safely")
                        )
                    } else {
                        tr(self.lang, "Отмена очереди запрошена", "Queue cancellation requested").to_string()
                    },
                    false,
                );
            }
            HitAction::AppsScopeFilter(scope) => {
                self.apps_scope_filter = scope;
                self.apps_scroll = 0;
            }
            HitAction::InstallPackDefaults(pack) => {
                let (ids, mb) = smart_remaining_pack_defaults(
                    pack,
                    &self.installed_catalog_ids,
                    &self.paid_incumbents,
                );
                if ids.is_empty() {
                    self.set_toast(
                        tr(
                            self.lang,
                            "Все рекомендованные программы этого пака уже установлены",
                            "All recommended apps in this pack are already installed",
                        ),
                        false,
                    );
                } else {
                    let n = ids.len();
                    let sz = dream_suite::format_est_size(mb, self.lang == Lang::Ru);
                    self.start_pack_install_queue(&ids);
                    self.set_toast(
                        format!(
                            "{}: {} ({n}, {sz})",
                            tr(self.lang, "Добавлено в очередь пака", "Queued pack defaults"),
                            dream_suite::pack_pill_label(Some(pack), self.lang)
                        ),
                        false,
                    );
                }
            }
            HitAction::RetryFailedPacks => {
                let failed = self
                    .pack_queue
                    .lock()
                    .map(|g| g.failed_ids())
                    .unwrap_or_default();
                if !failed.is_empty() {
                    let n = failed.len();
                    self.start_pack_install_queue(&failed);
                    self.set_toast(
                        format!(
                            "{}: {n}",
                            tr(self.lang, "Повторная установка ошибок", "Retrying failed installs")
                        ),
                        false,
                    );
                }
            }
            HitAction::DismissPackQueue => {
                if let Ok(mut g) = self.pack_queue.lock() {
                    g.dismiss();
                }
            }
            HitAction::RequestSuiteAction(id, install) => {
                if !install && (self.suite_busy_id.is_some() || self.is_pack_queue_running()) {
                    self.set_toast(
                        tr(
                            self.lang,
                            "Дождитесь завершения текущей операции WinGet",
                            "Wait for active WinGet operation to finish",
                        ),
                        true,
                    );
                    return;
                }
                if let Some(app) = dream_suite::lookup_catalog_app(id) {
                    if install {
                        // True 1-click install directly into the WinGet queue!
                        self.confirm = None;
                        self.start_pack_install_queue(&[app.id]);
                        self.set_toast(
                            format!(
                                "{}: {} (WinGet)...",
                                tr(self.lang, "Установка", "Installing"),
                                app.name
                            ),
                            false,
                        );
                    } else {
                        // Keep confirmation strip strictly on destructive Uninstall!
                        self.confirm = Some(ConfirmAction::DreamSuiteAction {
                            id: app.id,
                            name: app.name,
                            install: false,
                        });
                    }
                }
            }
            HitAction::SelectNetProc(pid) => {
                self.selected_net_pid = Some(pid);
                self.confirm = None;
            }
            HitAction::SelectDrive(drive) => {
                self.net_disk.selected_drive = drive.clone();
                self.start_net_disk_scan_bg(Some(drive));
            }
            HitAction::RequestToggleFirewall => {
                let Some(pid) = self.selected_net_pid else {
                    self.set_toast(tr(self.lang, "Выберите процесс в списке", "Select a network process first"), true);
                    return;
                };
                let Some(np) = self.net_disk.net_procs.iter().find(|p| p.pid == pid).cloned() else {
                    return;
                };
                if net_disk::is_protected_firewall_process(&np.name, &np.exe_path) {
                    self.set_toast(
                        format!(
                            "{}: {}",
                            tr(self.lang, "Защищённый системный процесс", "Protected core process"),
                            np.name
                        ),
                        true,
                    );
                    return;
                }
                if let Err(e) = net_disk::validate_firewall_exe_path(&np.exe_path) {
                    self.set_toast(
                        format!(
                            "{}: {e}",
                            tr(self.lang, "Путь к EXE недоступен", "Executable path unavailable")
                        ),
                        true,
                    );
                    return;
                }
                self.confirm = Some(ConfirmAction::ToggleFirewall {
                    name: np.name,
                    exe_path: np.exe_path,
                    block: !np.firewall_blocked,
                });
            }
            HitAction::RefreshNetDisk => {
                let drv = if self.net_disk.selected_drive.is_empty() {
                    None
                } else {
                    Some(self.net_disk.selected_drive.clone())
                };
                self.start_net_disk_scan_bg(drv);
                self.set_toast(tr(self.lang, "Обновление сети и дисков...", "Refreshing network & disks..."), false);
            }
            HitAction::OptimizeDrive { target, retrim_only } => {
                if self.disk_optimizing {
                    self.set_toast(
                        tr(self.lang, "Оптимизация / TRIM уже выполняется...", "Disk optimization / TRIM already running..."),
                        false,
                    );
                    return;
                }
                self.disk_optimizing = true;
                let hwnd = self.hwnd;
                let lang = self.lang;
                let slot = Arc::clone(&self.subsystem_mutation_result);
                let label = if target.eq_ignore_ascii_case("ALL") {
                    tr(lang, "всех дисков", "all drives").to_string()
                } else {
                    target.clone()
                };
                let _ = std::thread::Builder::new()
                    .name("rustwin-hub-disk-trim".into())
                    .spawn(move || {
                        let (msg, is_err) = match net_disk::optimize_drive(&target, retrim_only, lang) {
                            Ok(m) => (m, false),
                            Err(e) => (e, true),
                        };
                        if let Ok(mut g) = slot.lock() {
                            g.push_back((msg, is_err, 5));
                        }
                        if hwnd != 0 {
                            unsafe {
                                let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_MUTATION_DONE, 0, 0);
                            }
                        }
                    });
                self.set_toast(
                    format!(
                        "{} {label}...",
                        if retrim_only {
                            tr(lang, "Запуск SSD TRIM для", "Running SSD TRIM for")
                        } else {
                            tr(lang, "Оптимизация / TRIM для", "Optimizing / TRIM for")
                        }
                    ),
                    false,
                );
            }
            HitAction::SaveDriftBaseline => {
                let lang = self.lang;
                let hwnd = self.hwnd;
                let slot = Arc::clone(&self.subsystem_mutation_result);
                let _ = std::thread::Builder::new()
                    .name("rustwin-hub-drift-base".into())
                    .spawn(move || {
                        let local_res = rustwin_vram::drift::save_persistence_baseline();
                        let ipc_res = rustwin_vram::ipc::save_drift_baseline_via_ipc();
                        let (msg, is_err) = match (local_res, ipc_res) {
                            (Ok(n), _) => (
                                format!(
                                    "{}: {n}",
                                    tr(lang, "Эталон автозагрузки сохранён", "Persistence baseline saved")
                                ),
                                false,
                            ),
                            (Err(_), Ok((n, _))) => (
                                format!(
                                    "{}: {n}",
                                    tr(lang, "Эталон автозагрузки сохранён (IPC)", "Persistence baseline saved (IPC)")
                                ),
                                false,
                            ),
                            (Err(e), Err(_)) => (e, true),
                        };
                        if let Ok(mut g) = slot.lock() {
                            g.push_back((msg, is_err, 7));
                        }
                        if hwnd != 0 {
                            unsafe {
                                let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_MUTATION_DONE, 0, 0);
                            }
                        }
                    });
                self.set_toast(
                    tr(self.lang, "Сохранение эталона автозагрузки...", "Saving persistence baseline..."),
                    false,
                );
            }
            HitAction::RequestRemediateHkcuDrift => {
                let count = self.drift_report.as_ref().map_or(0, |r| r.hkcu_drifted);
                if count == 0 {
                    self.set_toast(
                        tr(self.lang, "Дрейф HKCU отсутствует — исправление не требуется", "No HKCU drift detected"),
                        false,
                    );
                    return;
                }
                self.confirm = Some(ConfirmAction::RemediateHkcuDrift { count });
            }
            HitAction::RequestPruneDrivers => {
                let infs = self.net_disk.driverstore.superseded_infs.clone();
                if infs.is_empty() {
                    self.set_toast(
                        tr(self.lang, "Устаревшие OEM-драйверы не найдены", "No superseded OEM drivers found"),
                        false,
                    );
                    return;
                }
                self.confirm = Some(ConfirmAction::PruneDrivers { infs });
            }
            HitAction::ToggleAutopilot => {
                let next = !self.autopilot_enabled;
                self.set_autopilot_bg(next, true);
            }
            HitAction::RefreshDoctor => {
                self.start_doctor_v2_scan_bg(true);
                self.set_toast(tr(self.lang, "Сканирование Доктора v2...", "Scanning Doctor v2..."), false);
            }
            HitAction::RunDoctorRepair(id) => {
                self.run_doctor_repair_bg(id);
            }
            HitAction::EmergencyRamRescue => {
                self.start_purge_standby_bg();
            }
            HitAction::RequestRebootPc => {
                self.confirm = Some(ConfirmAction::RebootPc);
            }
            HitAction::SetMonitorBrightness(idx, pct) => {
                self.set_monitor_brightness_bg(idx, pct);
            }
            HitAction::SaveWindowLayout => {
                self.save_window_layout_bg();
            }
            HitAction::RestoreWindowLayout => {
                self.restore_window_layout_bg();
            }
            HitAction::ApplyWin7Clarity => {
                self.apply_win7_clarity_bg();
            }
            HitAction::CleanUserPath => {
                self.clean_user_path_bg();
            }
            HitAction::LaunchClassicApplet(applet) => {
                self.launch_classic_applet_bg(applet);
            }
            HitAction::Tools(act) => {
                self.handle_tools_action(act);
            }
            HitAction::ToggleNetPortsMode(ports_mode) => {
                self.net_ports_mode = ports_mode;
                self.net_disk_scroll = 0;
                self.confirm = None;
                if ports_mode
                    && self.selected_port_idx.is_none()
                    && !self.net_disk.listening_ports.is_empty()
                {
                    self.selected_port_idx = Some(0);
                }
            }
            HitAction::SelectListeningPort(idx) => {
                self.selected_port_idx = Some(idx);
                self.confirm = None;
            }
            HitAction::RequestKillPortOwner => {
                let Some(idx) = self.selected_port_idx else {
                    self.set_toast(
                        tr(self.lang, "Выберите порт в списке", "Select a listening port first"),
                        true,
                    );
                    return;
                };
                let Some(ep) = self.net_disk.listening_ports.get(idx).cloned() else {
                    return;
                };
                if ep.protected {
                    self.set_toast(
                        format!(
                            "{}: {} (PID {})",
                            tr(
                                self.lang,
                                "Защищённый системный процесс — завершение запрещено",
                                "Protected core process — termination is disallowed"
                            ),
                            ep.process_name,
                            ep.pid
                        ),
                        true,
                    );
                    return;
                }
                self.confirm = Some(ConfirmAction::KillPortOwner {
                    pid: ep.pid,
                    port: ep.local_port,
                    name: ep.process_name,
                });
            }
            HitAction::HeaderUpdates => {
                self.onboarding_active = false;
                self.clear_tooltip_state();
                self.tab = HubTab::About;
                self.about_scroll = 0;
                self.confirm = None;
                let should_check = self
                    .update_state
                    .lock()
                    .is_ok_and(|st| should_recheck_updates_from_header(&st));
                if should_check {
                    self.start_update_check_bg();
                }
            }
            HitAction::QuickToggleWinTheme => {
                if !self.try_begin_look_sync() {
                    return;
                }
                let next = compute_quick_win_theme_toggle(self.theme, &mut self.last_rustwin_theme);
                let look_arg = quick_win_theme_look_arg(next);
                self.cancel_look_revert_timer();
                self.settings.look_mode = look_arg.into();
                self.look_switch_until = Some(Instant::now() + Duration::from_secs(4));
                if next == UiTheme::System {
                    let _ = rustwin_vram::win_visual::refresh_win_visual();
                    let _ = refresh_windows_dwm_accent();
                }
                self.theme = next;
                self.theme_locked = false;
                persist_hub_theme(next);
                self.theme_stamp = Some(current_theme_file_stamp());
                self.apply_dwm_chrome();
                notify_bar_reload_look();
                self.run_look_cli_async_with_theme(look_arg, Some(next));
                self.set_toast(
                    if next == UiTheme::System {
                        tr(
                            self.lang,
                            "Обычная Windows: цвета, обои, панели и Проводник возвращены",
                            "Windows Look: colors, wallpaper, panels & File Explorer restored",
                        )
                        .to_string()
                    } else {
                        format!(
                            "{} → {} (RustWin OS)",
                            tr(self.lang, "Вид ОС", "Desktop Look"),
                            next.title()
                        )
                    },
                    false,
                );
            }
            HitAction::HeaderMoreTabs => {
                // Pop up a clean native Win32 menu with any overflow header tabs
                if !self.overflow_tabs.is_empty() && self.hwnd != 0 {
                    let tabs_copy = self.overflow_tabs.clone();
                    let lang = self.lang;
                    let cmd = unsafe {
                        let hm = CreatePopupMenu();
                        if hm != 0 {
                            for (i, &t) in tabs_copy.iter().enumerate() {
                                let lbl = to_wide_nul(header_tab_label(t, lang));
                                let _ = AppendMenuW(
                                    hm,
                                    MF_STRING,
                                    (CTX_OVERFLOW_TAB_BASE + i as u32) as usize,
                                    lbl.as_ptr(),
                                );
                            }
                            let mut pt = Point::default();
                            let _ = GetCursorPos(&mut pt);
                            let picked = TrackPopupMenu(
                                hm,
                                TPM_RIGHTBUTTON | TPM_RETURNCMD,
                                pt.x,
                                pt.y,
                                0,
                                self.hwnd,
                                null(),
                            ) as u32;
                            let _ = DestroyMenu(hm);
                            picked
                        } else {
                            0
                        }
                    };
                    if cmd >= CTX_OVERFLOW_TAB_BASE {
                        let idx = (cmd - CTX_OVERFLOW_TAB_BASE) as usize;
                        if let Some(&t) = tabs_copy.get(idx) {
                            self.trigger_action(HitAction::Tab(t));
                        }
                    }
                }
            }
            HitAction::DismissUpdatedBanner => {
                self.updated_banner_visible = false;
            }
            HitAction::ToggleModule(kind) => {
                self.toggle_rustwin_module(kind);
            }
            HitAction::LaunchModuleApp(exe_name, args) => {
                if !REAL_RUSTWIN_EXES.contains(&exe_name) {
                    self.set_toast(
                        format!(
                            "{}: {exe_name}",
                            tr(self.lang, "Неизвестный бинарник модуля", "Unknown module binary")
                        ),
                        true,
                    );
                    return;
                }
                if exe_name == "rustwin-bar.exe" && args.is_empty() && try_wake_running_bar() {
                    self.set_toast(
                        tr(
                            self.lang,
                            "RustWin Bar уже активен — открыт Пульт управления",
                            "RustWin Bar already running — opened Quick Settings",
                        ),
                        false,
                    );
                    return;
                }
                let exe = rustwin_vram::paths::sibling_exe(exe_name);
                if exe.is_file() {
                    let mut cmd = Command::new(&exe);
                    cmd.args(args)
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null());
                    if exe_name == "rustwin.exe" {
                        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
                    }
                    match cmd.spawn() {
                        Ok(_) => {
                            let label = if args.is_empty() {
                                exe_name.to_string()
                            } else {
                                format!("{exe_name} {}", args.join(" "))
                            };
                            self.set_toast(
                                format!("{}: {label}", tr(self.lang, "Запущено", "Launched")),
                                false,
                            );
                        }
                        Err(e) => self.set_toast(format!("{exe_name}: {e}"), true),
                    }
                } else {
                    self.set_toast(
                        format!(
                            "{}: {exe_name}",
                            tr(self.lang, "Файл модуля не найден рядом с Hub", "Module binary not found next to Hub")
                        ),
                        true,
                    );
                }
            }
            HitAction::SetupMcp => {
                let lang = self.lang;
                let hwnd = self.hwnd;
                let slot = Arc::clone(&self.subsystem_mutation_result);
                if std::thread::Builder::new()
                    .name("rustwin-hub-mcp-setup".into())
                    .spawn(move || {
                        let mcp_exe = rustwin_vram::paths::sibling_exe("rustwin-mcp.exe");
                        let (msg, is_err) = if !mcp_exe.is_file() {
                            (
                                tr(
                                    lang,
                                    "rustwin-mcp.exe не найден рядом с RustWin Hub",
                                    "rustwin-mcp.exe not found next to RustWin Hub",
                                )
                                .to_string(),
                                true,
                            )
                        } else {
                            match rustwin_vram::mcp_setup::register_rustwin_mcp(&mcp_exe, false) {
                                Ok(actions) if actions.is_empty() => (
                                    tr(
                                        lang,
                                        "ИИ-клиенты уже настроены (или не обнаружены на ПК)",
                                        "AI clients already configured (or none detected on this PC)",
                                    )
                                    .to_string(),
                                    false,
                                ),
                                Ok(actions) => (
                                    format!(
                                        "{}: {}",
                                        tr(lang, "MCP настроен", "MCP configured"),
                                        actions.len()
                                    ),
                                    false,
                                ),
                                Err(e) => (e, true),
                            }
                        };
                        if let Ok(mut g) = slot.lock() {
                            g.push_back((msg, is_err, 14));
                        }
                        if hwnd != 0 {
                            unsafe {
                                let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_MUTATION_DONE, 0, 0);
                            }
                        }
                    })
                    .is_err()
                {
                    self.set_toast(
                        tr(lang, "Не удалось запустить поток настройки MCP", "Failed to spawn MCP setup worker"),
                        true,
                    );
                    return;
                }
                self.set_toast(
                    tr(self.lang, "Настройка ИИ-моста (MCP)...", "Configuring AI Bridge (MCP)..."),
                    false,
                );
            }
            HitAction::OpenPrivacyTools => {
                self.trigger_action(HitAction::OpenSystemToolsSection(
                    tools_panel::ToolsSection::FsPrivacy,
                ));
            }
            HitAction::CheckBuildToolchains => {
                let lang = self.lang;
                let hwnd = self.hwnd;
                if hwnd == 0 {
                    let report = rustwin_vram::builder::detect_toolchains();
                    let is_err = !report.has_c_cpp_compiler() && !report.has_rust();
                    self.set_toast(report.summary_line(lang == Lang::Ru), is_err);
                    return;
                }
                let slot = Arc::clone(&self.subsystem_mutation_result);
                if std::thread::Builder::new()
                    .name("rustwin-hub-toolchain-probe".into())
                    .spawn(move || {
                        let report = rustwin_vram::builder::detect_toolchains();
                        let msg = report.summary_line(lang == Lang::Ru);
                        let is_err = !report.has_c_cpp_compiler() && !report.has_rust();
                        if let Ok(mut g) = slot.lock() {
                            g.push_back((msg, is_err, 0));
                        }
                        unsafe {
                            let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_MUTATION_DONE, 0, 0);
                        }
                    })
                    .is_err()
                {
                    self.set_toast(
                        tr(lang, "Не удалось запустить поиск компиляторов", "Failed to spawn toolchain probe"),
                        true,
                    );
                    return;
                }
                self.set_toast(
                    tr(
                        lang,
                        "Поиск компиляторов C/C++/Rust (MSVC, Clang, Cargo)...",
                        "Probing C/C++/Rust toolchains (MSVC, Clang, Cargo)...",
                    ),
                    false,
                );
            }
            HitAction::OpenNativeCliTools => {
                self.trigger_action(HitAction::OpenSystemToolsSection(
                    tools_panel::ToolsSection::System,
                ));
                self.set_toast(
                    tr(
                        self.lang,
                        "CLI: rustwin hash <файл> · du <папка> · find <маска> · dev uuid/b64/json",
                        "CLI: rustwin hash <file> · du <dir> · find <glob> · dev uuid/b64/json",
                    ),
                    false,
                );
            }
            HitAction::OpenSystemSubTab(sub) => {
                self.onboarding_active = false;
                self.clear_tooltip_state();
                self.tab = HubTab::System;
                self.system_subtab = sub;
                self.search_focused = false;
                self.confirm = None;
                if let Ok(g) = self.shared.lock() {
                    g.active_tab.store(HubTab::System as u8, Ordering::Release);
                }
                match sub {
                    SystemSubTab::Overview if !self.drift_loaded && !self.drift_loading => {
                        self.start_drift_scan_bg();
                    }
                    SystemSubTab::Services if !self.services_loaded && !self.services_loading => {
                        self.start_services_scan_bg();
                    }
                    SystemSubTab::Tasks if !self.tasks_loaded && !self.tasks_loading => {
                        self.start_tasks_scan_bg();
                    }
                    SystemSubTab::NetDisk if !self.net_disk_loaded && !self.net_disk_loading => {
                        self.start_net_disk_scan_bg(None);
                    }
                    SystemSubTab::Crashes if !self.events_loaded && !self.events_loading => {
                        self.start_events_scan_bg();
                    }
                    SystemSubTab::Doctor if !self.doctor_v2_loaded && !self.doctor_v2_loading => {
                        self.start_doctor_v2_scan_bg(true);
                    }
                    SystemSubTab::Tools => {
                        self.start_active_tools_section_scan_bg(false);
                    }
                    _ => {}
                }
            }
            HitAction::OpenSystemToolsSection(section) => {
                self.onboarding_active = false;
                self.clear_tooltip_state();
                self.tab = HubTab::System;
                self.system_subtab = SystemSubTab::Tools;
                self.tools_state.section = section;
                self.tools_state.scroll = 0;
                self.search_focused = false;
                self.confirm = None;
                if let Ok(g) = self.shared.lock() {
                    g.active_tab.store(HubTab::System as u8, Ordering::Release);
                }
                self.start_active_tools_section_scan_bg(false);
            }
            HitAction::OpenPluginsFolder => match rustwin_vram::plugins::plugins_dir() {
                Ok(dir) => {
                    let s = dir.to_string_lossy().to_string();
                    match open_folder_path(&s, self.lang) {
                        Ok(m) => self.set_toast(m, false),
                        Err(e) => self.set_toast(e, true),
                    }
                }
                Err(e) => self.set_toast(e, true),
            },
            HitAction::CreateExamplePlugin => {
                let lang = self.lang;
                let hwnd = self.hwnd;
                let slot = Arc::clone(&self.subsystem_mutation_result);
                let _ = std::thread::Builder::new()
                    .name("rustwin-hub-plugin-example".into())
                    .spawn(move || {
                        let (msg, is_err, refresh_kind) =
                            match rustwin_vram::plugins::create_example_plugin() {
                                Ok(path) => {
                                    let fname = path
                                        .file_name()
                                        .map(|n| n.to_string_lossy().into_owned())
                                        .unwrap_or_else(|| "example_calc.toml".to_string());
                                    (
                                        match lang {
                                            Lang::Ru => format!(
                                                "Создан пример плагина {fname} (выключен до вашего одобрения)"
                                            ),
                                            Lang::En => format!(
                                                "Created example plugin {fname} (disabled until you approve it)"
                                            ),
                                        },
                                        false,
                                        15,
                                    )
                                }
                                Err(e) => (e, true, 0),
                            };
                        if let Ok(mut g) = slot.lock() {
                            g.push_back((msg, is_err, refresh_kind));
                        }
                        if hwnd != 0 {
                            unsafe {
                                let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_MUTATION_DONE, 0, 0);
                            }
                        }
                    });
            }
            HitAction::RefreshCustomPlugins => {
                self.start_custom_plugins_scan_bg();
                self.set_toast(
                    tr(self.lang, "Обновление списка плагинов...", "Refreshing custom plugins..."),
                    false,
                );
            }
            HitAction::TogglePluginApproval(idx) => {
                let plugin_opt = self.custom_plugins.as_ref().and_then(|r| {
                    if let Ok(rustwin_vram::plugins::PluginCatalogResult::Ready { plugins, .. }) = r {
                        plugins.get(idx).cloned()
                    } else {
                        None
                    }
                });
                if let Some(plugin) = plugin_opt {
                    if plugin.invalid_reason.is_some() {
                        self.set_toast(
                            tr(
                                self.lang,
                                "Нельзя одобрить плагин с ошибкой проверки",
                                "Cannot approve a plugin that failed validation",
                            ),
                            true,
                        );
                        return;
                    }
                    if !plugin.approved {
                        // OFF -> ON requires explicit native MessageBoxW confirmation outside RefCell borrow!
                        self.pending_plugin_approval = Some(plugin);
                    } else {
                        self.start_plugin_approval_bg(plugin, false);
                    }
                }
            }
            HitAction::LaunchCustomPlugin(idx) => {
                let plugin_opt = self.custom_plugins.as_ref().and_then(|r| {
                    if let Ok(rustwin_vram::plugins::PluginCatalogResult::Ready { plugins, .. }) = r {
                        plugins.get(idx).cloned()
                    } else {
                        None
                    }
                });
                if let Some(plugin) = plugin_opt {
                    let lang = self.lang;
                    let hwnd = self.hwnd;
                    let slot = Arc::clone(&self.subsystem_mutation_result);
                    let pname = plugin.name.clone();
                    let _ = std::thread::Builder::new()
                        .name("rustwin-hub-plugin-launch".into())
                        .spawn(move || {
                            let (msg, is_err) = match rustwin_vram::plugins::launch_local_plugin(&plugin) {
                                Ok(()) => (
                                    format!("{}: {pname}", tr(lang, "Запущен плагин", "Launched plugin")),
                                    false,
                                ),
                                Err(e) => (e, true),
                            };
                            if let Ok(mut g) = slot.lock() {
                                g.push_back((msg, is_err, 15));
                            }
                            if hwnd != 0 {
                                unsafe {
                                    let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_MUTATION_DONE, 0, 0);
                                }
                            }
                        });
                }
            }
            HitAction::ToggleBasisExpanded => {
                self.basis_expanded = !self.basis_expanded;
            }
        }
    }

    // ---------------- Zero-Allocation Cached Double-Buffered GDI Rendering ----------------

    fn paint(&mut self, screen_hdc: isize) {
        self.paint_frame(screen_hdc);
        self.surface.present(screen_hdc);
    }

    /// Renders a full frame into the offscreen 32bpp DIB (`0` visible windows, shared 100% with live `WM_PAINT`).
    fn paint_offscreen(&mut self) {
        self.paint_frame(0);
    }

    fn paint_frame(&mut self, screen_hdc: isize) {
        let w = self.width.max(1);
        let h = self.height.max(1);
        let p = self.theme.palette();
        self.hits.clear();
        self.tips.clear();
        self.overflow_tabs.clear();

        let (mem_dc, canvas) = self.surface.begin_frame(
            screen_hdc,
            w,
            h,
            self.dpi,
            &self.fonts_pair.display,
            &self.fonts_pair.ui,
            &self.fonts_pair.mono,
        );
        let f_brand = self.surface.fonts.brand;
        let f_title = self.surface.fonts.title;
        let f_sub = self.surface.fonts.sub;
        let f_body = self.surface.fonts.body;
        let f_small = self.surface.fonts.small;
        let f_kpi = self.surface.fonts.kpi;
        let f_mono = self.surface.fonts.mono;
        let f_mono_s = self.surface.fonts.mono_small;

        // Background
        fill_solid(mem_dc, Rect::new(0, 0, w, h), p.bg);

        // 1. Streamlined 56 DIP Header Bar (Brand + 8 Tabs + Temp/VRAM pill + Persistent Updates CTA + RU/EN)
        let hdr_h = self.dip(56);
        fill_solid(mem_dc, Rect::new(0, 0, w, hdr_h), p.surface);
        fill_solid(mem_dc, Rect::new(0, hdr_h - 1, w, 1), p.border);

        let pad = self.dip(14);
        let ico_sz = self.dip(24).max(16);
        let drew_header_icon = if self.theme == UiTheme::System && self.win_icons.desktop_pc.handle() != 0 {
            let win_ico_sz = self.dip(20).max(16);
            let win_ico_x = pad + (ico_sz - win_ico_sz) / 2;
            let win_ico_y = (hdr_h - win_ico_sz) / 2;
            unsafe {
                DrawIconEx(
                    mem_dc,
                    win_ico_x,
                    win_ico_y,
                    self.win_icons.desktop_pc.handle(),
                    win_ico_sz,
                    win_ico_sz,
                    0,
                    0,
                    DI_NORMAL,
                ) != 0
            }
        } else {
            self.icon_cache
                .draw_brand_icon(mem_dc, pad, (hdr_h - ico_sz) / 2, ico_sz)
        };
        if !drew_header_icon {
            let dot = Rect::new(
                pad + self.dip(4),
                (hdr_h - self.dip(12)) / 2,
                self.dip(12),
                self.dip(12),
            );
            draw_round_box(mem_dc, dot, p.accent, p.accent, self.dip(6));
        }
        let brand_w = (measure_text_width(mem_dc, f_brand, "RUSTWIN") + self.dip(6)).max(self.dip(82));
        let brand_x = pad + ico_sz + self.dip(8);
        draw_text(
            mem_dc,
            f_brand,
            p.text,
            "RUSTWIN",
            Rect::new(brand_x, 0, brand_w, hdr_h),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );

        // Reserve right-side controls first so 8 tabs NEVER overlap them at any DPI!
        let ctrl_h = self.dip(32);
        let ctrl_y = (hdr_h - ctrl_h) / 2;
        let lang_w = self.dip(44);
        let lang_rc = Rect::new(w - pad - lang_w, ctrl_y, lang_w, ctrl_h);
        self.draw_btn(
            mem_dc,
            f_mono_s,
            &p,
            lang_rc,
            self.lang.badge(),
            p.pill_bg,
            p.accent,
            HitAction::ToggleLang,
        );

        // Persistent 1-click `↻ Обновления` / `Updates` CTA (strictly opt-in — 0 auto network!)
        let (upd_avail_tag, upd_checking) = self
            .update_state
            .lock()
            .map(|st| match &*st {
                about::UpdateUiState::Available(info) => {
                    let raw = if info.latest_tag.is_empty() {
                        info.latest_version.as_str()
                    } else {
                        info.latest_tag.as_str()
                    };
                    (Some(about::format_version_tag(raw)), false)
                }
                about::UpdateUiState::Checking | about::UpdateUiState::Downloading { .. } => {
                    (None, true)
                }
                _ => (None, false),
            })
            .unwrap_or((None, false));
        let upd_available = upd_avail_tag.is_some();
        let upd_lbl = if let Some(ref tag) = upd_avail_tag {
            if self.lang == Lang::Ru {
                format!("Обновить → {tag}")
            } else {
                format!("Update → {tag}")
            }
        } else if upd_checking {
            tr(self.lang, "Проверка...", "Checking...").to_string()
        } else {
            tr(self.lang, "Обновления", "Updates").to_string()
        };
        let icon_slot = self.dip(18);
        let upd_max_w = if upd_available { self.dip(184) } else { self.dip(146) };
        let upd_w = (measure_text_width(mem_dc, f_small, &upd_lbl) + icon_slot + self.dip(22))
            .clamp(self.dip(102), upd_max_w);
        let upd_rc = Rect::new(lang_rc.left - self.dip(6) - upd_w, ctrl_y, upd_w, ctrl_h);
        let upd_hov = upd_rc.contains(self.hover_pt.0, self.hover_pt.1);
        let (upd_bg, upd_bd, upd_ico_col, upd_txt_col) = if upd_available {
            let ink = contrasting_ink(p.accent);
            (p.accent, p.accent, ink, ink)
        } else {
            (
                if upd_hov { p.hover } else { p.pill_bg },
                p.accent,
                p.accent,
                p.text,
            )
        };
        draw_round_box(mem_dc, upd_rc, upd_bg, upd_bd, self.card_radius(8));
        draw_refresh_icon(
            mem_dc,
            canvas,
            upd_rc.left + self.dip(14),
            upd_rc.top + ctrl_h / 2,
            self.dip(5).max(4),
            upd_ico_col,
        );
        draw_text(
            mem_dc,
            f_small,
            upd_txt_col,
            &upd_lbl,
            Rect::new(
                upd_rc.left + self.dip(25),
                upd_rc.top,
                (upd_rc.width() - self.dip(31)).max(40),
                ctrl_h,
            ),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        self.hits.push(HitZone {
            rect: upd_rc,
            action: HitAction::HeaderUpdates,
        });
        self.tips.push(TipZone {
            rect: upd_rc,
            key: TipKey::UpdatesBtn,
            is_icon: false,
        });

        // 1-Click Instant `Win ↔ RustWin` Full Desktop Look Toggle Pill right next to Updates & RU/EN
        let is_win_theme = self.theme == UiTheme::System;
        let theme_lbl = quick_win_theme_button_label(is_win_theme, self.lang);
        let swatch_slot = self.dip(14);
        let theme_w = (measure_text_width(mem_dc, f_small, theme_lbl) + swatch_slot + self.dip(22))
            .clamp(self.dip(98), self.dip(182));
        let theme_rc = Rect::new(upd_rc.left - self.dip(6) - theme_w, ctrl_y, theme_w, ctrl_h);
        let theme_hov = theme_rc.contains(self.hover_pt.0, self.hover_pt.1);
        let theme_bg = if theme_hov { p.hover } else { p.pill_bg };
        let theme_bd = if theme_hov { p.accent } else { p.border };
        draw_round_box(mem_dc, theme_rc, theme_bg, theme_bd, self.card_radius(8));
        let swatch_col = if is_win_theme {
            self.last_rustwin_theme.palette().accent
        } else {
            p.cyan
        };
        canvas.draw_circle_aa(
            (theme_rc.left + self.dip(12)) as f32,
            (theme_rc.top + ctrl_h / 2) as f32,
            self.dip(4).max(3) as f32,
            swatch_col,
            swatch_col,
        );
        draw_text(
            mem_dc,
            f_small,
            p.text,
            theme_lbl,
            Rect::new(
                theme_rc.left + self.dip(21),
                theme_rc.top,
                (theme_rc.width() - self.dip(27)).max(36),
                ctrl_h,
            ),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        self.hits.push(HitZone {
            rect: theme_rc,
            action: HitAction::QuickToggleWinTheme,
        });
        self.tips.push(TipZone {
            rect: theme_rc,
            key: TipKey::QuickThemeToggle,
            is_icon: false,
        });

        let mut right_edge = theme_rc.left - self.dip(8);

        // Compact live GPU temp + 0 VRAM telemetry pill (shown when space allows; read-only tooltip, never clickable)
        let telem_txt = if let Some(ref sn) = self.snap {
            if let Some(t) = sn.gpu_temp_c {
                format!("{t}°C · 0 VRAM")
            } else {
                "0 VRAM".into()
            }
        } else {
            "0 VRAM".into()
        };
        let telem_w = (measure_text_width(mem_dc, f_mono_s, &telem_txt) + self.dip(18))
            .clamp(self.dip(66), self.dip(124));

        let tabs = [
            HubTab::Processes,
            HubTab::Apps,
            HubTab::Notifications,
            HubTab::Audio,
            HubTab::Settings,
            HubTab::Startup,
            HubTab::System,
            HubTab::About,
        ];
        let mut tx = brand_x + brand_w + self.dip(12);
        let tab_gap = self.dip(3);
        let sum_sub: i32 = tabs
            .iter()
            .map(|&t| measure_text_width(mem_dc, f_sub, header_tab_label(t, self.lang)))
            .sum();
        let min_tabs_need = sum_sub + (tabs.len() as i32) * self.dip(12) + ((tabs.len() as i32) - 1) * tab_gap;
        if right_edge - tx >= min_tabs_need + telem_w + self.dip(14) {
            let st_rc = Rect::new(right_edge - telem_w, ctrl_y + self.dip(2), telem_w, ctrl_h - self.dip(4));
            draw_round_box(mem_dc, st_rc, p.track, p.border, self.card_radius(7));
            draw_text(
                mem_dc,
                f_mono_s,
                p.muted,
                &telem_txt,
                st_rc,
                DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            self.tips.push(TipZone {
                rect: st_rc,
                key: TipKey::TempTelemetry,
                is_icon: false,
            });
            right_edge = st_rc.left - self.dip(8);
        }

        let avail_tabs_w = (right_edge - tx).max(self.dip(240));
        let tab_font = if min_tabs_need <= avail_tabs_w { f_sub } else { f_small };
        let label_ws: [i32; 8] = tabs.map(|t| measure_text_width(mem_dc, tab_font, header_tab_label(t, self.lang)));
        let sum_lbl: i32 = label_ws.iter().sum();
        let all_min_w = sum_lbl + (tabs.len() as i32) * self.dip(10) + ((tabs.len() as i32) - 1) * tab_gap;
        let more_lbl = tr(self.lang, "Ещё ▾", "More ▾");
        let more_w = (measure_text_width(mem_dc, f_small, more_lbl) + self.dip(16)).max(self.dip(58));
        let pad_each = if all_min_w <= avail_tabs_w {
            ((avail_tabs_w - sum_lbl - ((tabs.len() as i32) - 1) * tab_gap) / tabs.len() as i32)
                .clamp(self.dip(8), self.dip(18))
        } else {
            self.dip(10)
        };

        let ty = self.dip(8);
        let th = hdr_h - self.dip(12);
        let need_overflow = all_min_w > avail_tabs_w;
        let tab_limit_x = if need_overflow {
            right_edge - more_w - self.dip(6)
        } else {
            right_edge
        };
        for (idx, t) in tabs.into_iter().enumerate() {
            let lbl = header_tab_label(t, self.lang);
            let tw = (label_ws[idx] + pad_each).max(self.dip(42));
            if need_overflow && tx + tw > tab_limit_x {
                self.overflow_tabs.push(t);
                continue;
            }
            let rc = Rect::new(tx, ty, tw, th);
            let active = !self.onboarding_active && self.tab == t;
            let hovered = rc.contains(self.hover_pt.0, self.hover_pt.1);
            if hovered && !active {
                draw_round_box(
                    mem_dc,
                    Rect::new(rc.left, rc.top + self.dip(2), rc.width(), rc.height() - self.dip(6)),
                    p.hover,
                    p.hover,
                    self.card_radius(7),
                );
            }
            draw_text(
                mem_dc,
                tab_font,
                if active { p.accent } else if hovered { p.text } else { p.muted },
                lbl,
                Rect::new(rc.left, rc.top, rc.width(), rc.height() - self.dip(4)),
                DT_CENTER | DT_VCENTER | DT_SINGLELINE,
            );
            if active {
                // Crisp 2 DIP bottom accent bar
                let ind_w = (rc.width() - self.dip(12)).max(self.dip(20));
                let ind_x = rc.left + (rc.width() - ind_w) / 2;
                let ind_h = self.dip(2).max(2);
                draw_round_box(
                    mem_dc,
                    Rect::new(ind_x, hdr_h - ind_h - 1, ind_w, ind_h),
                    p.accent,
                    p.accent,
                    ind_h,
                );
            }
            self.hits.push(HitZone {
                rect: rc,
                action: HitAction::Tab(t),
            });
            tx += tw + tab_gap;
        }
        if !self.overflow_tabs.is_empty() {
            let active_in_overflow = !self.onboarding_active && self.overflow_tabs.contains(&self.tab);
            let mrc = Rect::new(tx.min(tab_limit_x), ctrl_y + self.dip(2), more_w, ctrl_h - self.dip(4));
            self.draw_btn(
                mem_dc,
                f_small,
                &p,
                mrc,
                more_lbl,
                if active_in_overflow { p.selected } else { p.pill_bg },
                if active_in_overflow { p.accent } else { p.text },
                HitAction::HeaderMoreTabs,
            );
        }

        // Content area (with optional post-update confirmation banner & 15s Dual-Look revert safety banner)
        let footer_h = self.dip(28);
        let mut content_top = hdr_h + self.dip(12);
        if self.updated_banner_visible {
            let banner_h = self.dip(40);
            let b_rc = Rect::new(pad, content_top, (w - pad * 2).max(200), banner_h);
            draw_round_box(mem_dc, b_rc, p.safety_green_bg, p.green, self.dip(8));
            let close_sz = self.dip(26);
            let close_rc = Rect::new(
                b_rc.right - self.dip(8) - close_sz,
                b_rc.top + (banner_h - close_sz) / 2,
                close_sz,
                close_sz,
            );
            let ver = env!("CARGO_PKG_VERSION");
            let msg = if self.lang == Lang::Ru {
                format!("RustWin успешно обновлён до v{ver} ✓ — перезапуск выполнен автоматически")
            } else {
                format!("RustWin updated to v{ver} ✓ — restarted automatically")
            };
            draw_text(
                mem_dc,
                f_sub,
                p.safety_green_fg,
                &msg,
                Rect::new(
                    b_rc.left + self.dip(14),
                    b_rc.top,
                    (close_rc.left - b_rc.left - self.dip(20)).max(120),
                    banner_h,
                ),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            self.draw_btn(
                mem_dc,
                f_sub,
                &p,
                close_rc,
                "×",
                p.safety_green_bg,
                p.safety_green_fg,
                HitAction::DismissUpdatedBanner,
            );
            content_top = b_rc.bottom + self.dip(8);
        }
        if let Some(secs) = self.look_revert_secs_left {
            let banner_h = self.dip(44);
            let b_rc = Rect::new(pad, content_top, (w - pad * 2).max(200), banner_h);
            draw_round_box(mem_dc, b_rc, p.selected, p.warm, self.dip(10));
            draw_round_box(
                mem_dc,
                Rect::new(b_rc.left + self.dip(4), b_rc.top + self.dip(6), self.dip(4), banner_h - self.dip(12)),
                p.warm,
                p.warm,
                self.dip(2),
            );
            let keep_lbl = tr(self.lang, "Оставить", "Keep Full Look");
            let rev_lbl = tr(self.lang, "Вернуть Windows", "Revert Now");
            let rev_w = (measure_text_width(mem_dc, f_small, rev_lbl) + self.dip(22)).max(self.dip(110));
            let keep_w = (measure_text_width(mem_dc, f_small, keep_lbl) + self.dip(22)).max(self.dip(96));
            let btn_h = self.dip(30);
            let btn_y = b_rc.top + (banner_h - btn_h) / 2;
            let rev_rc = Rect::new(b_rc.right - self.dip(8) - rev_w, btn_y, rev_w, btn_h);
            let keep_rc = Rect::new(rev_rc.left - self.dip(8) - keep_w, btn_y, keep_w, btn_h);
            let msg = if self.lang == Lang::Ru {
                format!(
                    "Оставить вид «Полный RustWin OS»? Авто-возврат в «Привычный Windows» через {secs}с · Экстренный сброс: Ctrl+Win+Esc"
                )
            } else {
                format!(
                    "Keep Full RustWin OS look? Auto-reverting to Familiar Windows in {secs}s · Emergency reset: Ctrl+Win+Esc"
                )
            };
            draw_text(
                mem_dc,
                f_sub,
                p.text,
                &msg,
                Rect::new(
                    b_rc.left + self.dip(16),
                    b_rc.top,
                    (keep_rc.left - b_rc.left - self.dip(24)).max(120),
                    banner_h,
                ),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            self.draw_btn(
                mem_dc,
                f_small,
                &p,
                keep_rc,
                keep_lbl,
                p.green,
                contrasting_ink(p.green),
                HitAction::KeepFullLook,
            );
            self.draw_btn(
                mem_dc,
                f_small,
                &p,
                rev_rc,
                rev_lbl,
                p.coral,
                contrasting_ink(p.coral),
                HitAction::RevertLookNow,
            );
            content_top = b_rc.bottom + self.dip(8);
        }
        let content = Rect::new(
            pad,
            content_top,
            (w - pad * 2).max(200),
            (h - content_top - footer_h - self.dip(8)).max(200),
        );

        if self.onboarding_active {
            let mut ob_ctx = onboarding::OnboardingCtx {
                hdc: mem_dc,
                area: content,
                p: &p,
                dpi: self.dpi,
                lang: self.lang,
                theme: self.theme,
                hover_pt: self.hover_pt,
                snap: self.snap.as_ref(),
                settings: &self.settings,
                f_title,
                f_sub,
                f_body,
                f_small,
                f_kpi,
                f_mono_s,
                hits: &mut self.hits,
            };
            onboarding::paint_onboarding(&mut ob_ctx);
        } else {
            match self.tab {
                HubTab::Processes => {
                    self.paint_processes(mem_dc, canvas, content, &p, f_sub, f_body, f_small, f_kpi, f_mono, f_mono_s)
                }
                HubTab::Apps => {
                    self.paint_apps(mem_dc, canvas, content, &p, f_title, f_sub, f_body, f_small, f_mono, f_mono_s)
                }
                HubTab::Notifications => {
                    self.paint_notifications(mem_dc, content, &p, f_title, f_sub, f_body, f_small, f_mono_s)
                }
                HubTab::Audio => {
                    self.paint_audio(mem_dc, canvas, content, &p, f_title, f_sub, f_body, f_small, f_mono_s)
                }
                HubTab::Settings => {
                    self.paint_settings(mem_dc, canvas, content, &p, f_title, f_sub, f_body, f_small, f_mono_s)
                }
                HubTab::Startup => self.paint_startup(mem_dc, content, &p, f_sub, f_body, f_small),
                HubTab::System => self.paint_system(mem_dc, canvas, content, &p, f_sub, f_body, f_small, f_mono_s),
                HubTab::About => {
                    let ipc_online = self.snap.as_ref().is_some_and(|s| s.ipc_online);
                    let update_snap = self
                        .update_state
                        .lock()
                        .map(|g| g.clone())
                        .unwrap_or_default();
                    let mut ac = about::AboutCtx {
                        hdc: mem_dc,
                        area: content,
                        p: &p,
                        dpi: self.dpi,
                        lang: self.lang,
                        ipc_online,
                        settings: &self.settings,
                        update_state: &update_snap,
                        install_scope: self.install_scope,
                        scroll: &mut self.about_scroll,
                        hover_pt: self.hover_pt,
                        f_title,
                        f_body,
                        f_small,
                        f_mono_s,
                        hits: &mut self.hits,
                    };
                    about::paint_about(&mut ac);
                }
            }
        }

        // Footer Toast / Hint Bar
        let foot_rc = Rect::new(0, h - footer_h, w, footer_h);
        fill_solid(mem_dc, foot_rc, p.surface);
        fill_solid(mem_dc, Rect::new(0, h - footer_h, w, 1), p.border);
        let show_toast =
            self.toast_until.is_some_and(|u| Instant::now() < u) && !self.toast_msg.is_empty();
        let (foot_txt, foot_col) = if show_toast {
            (
                self.toast_msg.as_str(),
                if self.toast_is_err { p.coral } else { p.green },
            )
        } else {
            (
                tr(
                    self.lang,
                    "Нативный Win32 Hub (0.0 MiB VRAM) · Ctrl+1..8 / Tab — вкладки · F5 — обновить · Ctrl+C — копировать · ПКМ — меню",
                    "Native Win32 Hub (0.0 MiB VRAM) · Ctrl+1..8 / Tab — tabs · F5 — refresh · Ctrl+C — copy · Right-click — menu",
                ),
                p.muted,
            )
        };
        draw_text(
            mem_dc,
            f_small,
            foot_col,
            foot_txt,
            Rect::new(pad, h - footer_h, w - pad * 2, footer_h),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );

        // Render active contextual tooltip overlay LAST into the same 32bpp DIB (`0.0 MiB VRAM`)!
        let active_tip = if let Some((k, rc)) = self.pinned_tip {
            Some((k, rc, true))
        } else if self.tip_visible {
            self.hovered_tip.map(|(k, rc)| (k, rc, false))
        } else {
            None
        };
        if let Some((tip_key, anchor_rc, is_pinned)) = active_tip {
            let painted_rc = if tip_key == TipKey::QuickThemeToggle {
                let (tt, tb) = quick_win_theme_tooltip_copy(self.theme == UiTheme::System, self.lang);
                paint_custom_tooltip_overlay(
                    mem_dc,
                    canvas,
                    w,
                    h,
                    hdr_h,
                    footer_h,
                    self.dpi,
                    self.lang,
                    &p,
                    f_sub,
                    f_small,
                    f_mono_s,
                    tt,
                    tb,
                    TipSafety::Reversible,
                    anchor_rc,
                    is_pinned,
                    card_radius_dip(self.theme, 8),
                )
            } else {
                paint_tooltip_overlay(
                    mem_dc,
                    canvas,
                    w,
                    h,
                    hdr_h,
                    footer_h,
                    self.dpi,
                    self.lang,
                    &p,
                    f_sub,
                    f_small,
                    f_mono_s,
                    tip_key,
                    anchor_rc,
                    is_pinned,
                )
            };
            self.active_tip_rect = Some(painted_rc);
        } else {
            self.active_tip_rect = None;
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn paint_processes(
        &mut self,
        hdc: isize,
        canvas: PixelCanvas,
        area: Rect,
        p: &Palette,
        f_sub: isize,
        f_body: isize,
        f_small: isize,
        f_kpi: isize,
        f_mono: isize,
        f_mono_s: isize,
    ) {
        let gap = self.dip(10);
        let kpi_h = self.dip(94);
        let card_w = (area.width() - gap * 3) / 4;
        let lang = self.lang;

        struct KpiSpec<'a> {
            lbl: &'a str,
            val_main: String,
            val_unit: String,
            sub: String,
            pct: f64,
            col: u32,
            spark: Option<&'a [f32]>,
        }
        let spark_cpu = self.history.cpu.clone();
        let spark_ram = self.history.ram.clone();
        let spark_vram = self.history.vram.clone();

        let (cpu_m, cpu_u, cpu_sub, cpu_pct, ram_m, ram_u, ram_sub, ram_pct, vram_m, vram_u, vram_sub, vram_pct, disk_m, disk_u, disk_sub, disk_pct) =
            if let Some(ref sn) = self.snap {
                let worst = sn
                    .disks
                    .iter()
                    .max_by(|a, b| a.used_pct.total_cmp(&b.used_pct));
                let d_pct = worst.map_or(0.0, |d| d.used_pct);
                let gb = tr(lang, "ГБ", "GB");
                // When a drive is >=88% full, surface that exact drive first so it's never truncated
                let (d_m, d_u) = if let Some(w) = worst.filter(|d| d.used_pct >= 88.0) {
                    (format!("{}:{:.0}", w.letter, w.free_gb), format!(" {gb} {}", tr(lang, "своб.", "free")))
                } else if sn.disks.is_empty() {
                    ("—".into(), String::new())
                } else {
                    let s = sn
                        .disks
                        .iter()
                        .take(3)
                        .map(|d| format!("{}:{:.0}", d.letter, d.free_gb))
                        .collect::<Vec<_>>()
                        .join(" ");
                    (s, format!(" {gb}"))
                };
                let d_sub = match worst {
                    Some(w) if w.used_pct >= 88.0 => format!(
                        "{} {}: {:.0}% ({:.1} {gb} {})",
                        tr(lang, "МАЛО МЕСТА", "LOW SPACE"),
                        w.letter,
                        w.used_pct,
                        w.free_gb,
                        tr(lang, "своб.", "free")
                    ),
                    Some(w) => format!(
                        "{}: {:.0}% {}",
                        w.letter,
                        w.used_pct,
                        tr(lang, "занято (макс.)", "used (peak)")
                    ),
                    None => String::new(),
                };
                let gpu_clean = sn
                    .vram_adapter
                    .replace("NVIDIA GeForce ", "")
                    .replace("AMD Radeon ", "");
                let temp_part = sn
                    .gpu_temp_c
                    .map_or_else(String::new, |t| format!(" · {t}°C"));
                (
                    format!("{:.1}%", sn.cpu_total_pct),
                    String::new(),
                    sn.cpu_name.clone(),
                    sn.cpu_total_pct,
                    format!("{:.1}", sn.ram_used_gb),
                    format!(" / {:.0} {gb}", sn.ram_total_gb),
                    format!(
                        "{} {} MiB · Standby {} MiB",
                        tr(lang, "Своб.", "Free"),
                        sn.free_mib,
                        sn.standby_mib
                    ),
                    sn.ram_pct as f64,
                    format!("{:.1}", sn.vram_used_mb / 1024.0),
                    format!(" / {:.1} {gb}", sn.vram_total_mb / 1024.0),
                    format!("{gpu_clean}{temp_part}"),
                    if sn.vram_total_mb > 0.0 {
                        sn.vram_used_mb / sn.vram_total_mb * 100.0
                    } else {
                        0.0
                    },
                    d_m,
                    d_u,
                    d_sub,
                    d_pct,
                )
            } else {
                (
                    "...".into(), String::new(), String::new(), 0.0,
                    "...".into(), String::new(), String::new(), 0.0,
                    "...".into(), String::new(), String::new(), 0.0,
                    "...".into(), String::new(), String::new(), 0.0,
                )
            };

        let kpis = [
            KpiSpec {
                lbl: tr(lang, "ПРОЦЕССОР", "PROCESSOR"),
                val_main: cpu_m,
                val_unit: cpu_u,
                sub: cpu_sub,
                pct: cpu_pct,
                col: p.cyan,
                spark: Some(&spark_cpu),
            },
            KpiSpec {
                lbl: tr(lang, "ПАМЯТЬ (ОЗУ)", "MEMORY (RAM)"),
                val_main: ram_m,
                val_unit: ram_u,
                sub: ram_sub,
                pct: ram_pct,
                col: p.accent,
                spark: Some(&spark_ram),
            },
            KpiSpec {
                lbl: tr(lang, "ВИДЕОПАМЯТЬ", "GPU MEMORY"),
                val_main: vram_m,
                val_unit: vram_u,
                sub: vram_sub,
                pct: vram_pct,
                col: p.violet,
                spark: Some(&spark_vram),
            },
            KpiSpec {
                lbl: tr(lang, "ДИСКИ", "STORAGE"),
                val_main: disk_m,
                val_unit: disk_u,
                sub: disk_sub,
                pct: disk_pct,
                col: if disk_pct >= 88.0 { p.coral } else { p.green },
                spark: None,
            },
        ];

        let kpi_icons = [
            WinStockKind::Application,
            WinStockKind::DesktopPc,
            WinStockKind::DesktopPc,
            WinStockKind::DriveFixed,
        ];
        for (i, card) in kpis.iter().enumerate() {
            let KpiSpec { lbl, val_main, val_unit, sub, pct, col, spark } = card;
            let cx = area.left + (card_w + gap) * i as i32;
            let rc = Rect::new(cx, area.top, card_w, kpi_h);
            self.draw_card_box(
                hdc,
                rc,
                p.surface,
                if *pct >= 88.0 { p.coral } else { p.border },
                p.specular,
                10,
            );
            let ip = self.dip(12);
            let show_spark = spark.is_some() && card_w >= self.dip(220);
            let spark_w = if show_spark { self.dip(92) } else { 0 };
            let text_w = card_w - ip * 2 - if show_spark { spark_w + self.dip(8) } else { 0 };

            let kpi_ico_dx = self.draw_win_section_icon(
                hdc,
                cx + ip,
                rc.top + self.dip(8),
                self.dip(16),
                kpi_icons[i],
            );
            draw_text(
                hdc,
                f_small,
                p.muted,
                lbl,
                Rect::new(cx + ip + kpi_ico_dx, rc.top + self.dip(8), (text_w - kpi_ico_dx).max(36), self.dip(16)),
                DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            // Split KPI typography: large primary number + muted unit/denominator suffix
            let main_w = measure_text_width(hdc, f_kpi, val_main).min(text_w);
            draw_text(
                hdc,
                f_kpi,
                p.text,
                val_main,
                Rect::new(cx + ip, rc.top + self.dip(25), text_w, self.dip(28)),
                DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            if !val_unit.is_empty() && main_w + self.dip(18) < text_w {
                draw_text(
                    hdc,
                    f_small,
                    p.muted,
                    val_unit,
                    Rect::new(cx + ip + main_w + self.dip(2), rc.top + self.dip(33), text_w - main_w - self.dip(2), self.dip(18)),
                    DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
                );
            }
            draw_text(
                hdc,
                f_small,
                if *pct >= 88.0 { p.coral } else { p.muted },
                sub,
                Rect::new(cx + ip, rc.top + self.dip(60), card_w - ip * 2, self.dip(16)),
                DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            if let Some(samples) = spark
                && show_spark
            {
                let sp_rc = Rect::new(
                    rc.right - ip - spark_w,
                    rc.top + self.dip(10),
                    spark_w,
                    self.dip(44),
                );
                let stroke = (self.dpi as f32 / 96.0 * 1.8).clamp(1.5, 3.2);
                canvas.draw_sparkline_aa(hdc, sp_rc, samples, *col, p.track, p.border, stroke);
            }
            let bar_rc = Rect::new(cx + ip, rc.bottom - self.dip(10), card_w - ip * 2, self.dip(4));
            draw_round_box(hdc, bar_rc, p.track, p.track, self.dip(3));
            let fw = ((bar_rc.width() as f64 * (*pct / 100.0).clamp(0.0, 1.0)) as i32).max(0);
            if fw > 0 {
                draw_round_box(
                    hdc,
                    Rect::new(bar_rc.left, bar_rc.top, fw, bar_rc.height()),
                    *col,
                    *col,
                    self.dip(3),
                );
            }
        }

        // 1a. Calm amber Anti-Cheat status banner (only shown when daemon reports an active protected game)
        let ac_exe = self.snap.as_ref().and_then(|s| s.anti_cheat_paused_by.clone());
        let ac_y = area.top + kpi_h + gap;
        let ac_h = if ac_exe.is_some() { self.dip(28) } else { 0 };
        if let Some(ref exe) = ac_exe {
            let ac_rc = Rect::new(area.left, ac_y, area.width(), ac_h);
            draw_round_box(hdc, ac_rc, p.safety_amber_bg, p.warm, self.dip(8));
            let ac_msg = format_anti_cheat_banner(exe, lang);
            draw_text(
                hdc,
                f_small,
                p.safety_amber_fg,
                &ac_msg,
                Rect::new(
                    ac_rc.left + self.dip(12),
                    ac_rc.top,
                    (ac_rc.width() - self.dip(24)).max(80),
                    ac_h,
                ),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
        }

        // 1b. Collapsible "Why Is My PC Lagging?" / Top-3 Resource Consumers Banner
        let lag_y = ac_y + if ac_h > 0 { ac_h + gap } else { 0 };
        let lag_h = if self.lag_banner_open { self.dip(62) } else { self.dip(30) };
        let lag_rc = Rect::new(area.left, lag_y, area.width(), lag_h);
        draw_round_box(hdc, lag_rc, p.surface, p.border, self.card_radius(9));

        let lag_inputs: Vec<rustwin_vram::telemetry::LagCulpritInput> = self
            .snap
            .as_ref()
            .map(|sn| {
                sn.procs
                    .iter()
                    .map(|pr| rustwin_vram::telemetry::LagCulpritInput {
                        pid: pr.pid,
                        name: pr.name.clone(),
                        cpu_pct: pr.cpu_pct,
                        ram_mb: pr.ram_mb,
                        vram_mb: pr.vram_mb,
                        protected: pr.protected,
                    })
                    .collect()
            })
            .unwrap_or_default();
        let culprits = rustwin_vram::telemetry::compute_top_culprits(&lag_inputs, 3);

        let lag_hdr_h = self.dip(28);
        let tog_w = self.dip(24);
        let tog_rc = Rect::new(lag_rc.left + self.dip(8), lag_rc.top + self.dip(3), tog_w, self.dip(24));
        self.draw_btn(
            hdc,
            f_mono_s,
            p,
            tog_rc,
            if self.lag_banner_open { "▾" } else { "▸" },
            p.pill_bg,
            p.accent,
            HitAction::ToggleLagBanner,
        );
        draw_text(
            hdc,
            f_small,
            p.text,
            tr(
                lang,
                "Почему тормозит ПК? · Топ-3 потребителя CPU / RAM / VRAM",
                "Why Is My PC Lagging? · Top 3 CPU / RAM / VRAM Consumers",
            ),
            Rect::new(
                tog_rc.right + self.dip(8),
                lag_rc.top + self.dip(1),
                self.dip(420),
                lag_hdr_h,
            ),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );

        // Quick 1-click EcoQoS & End buttons on the right of the banner for the active/top culprit
        let quick_target = self
            .selected_pid
            .and_then(|pid| lag_inputs.iter().find(|c| c.pid == pid))
            .or_else(|| culprits.top_cpu.iter().find(|c| !c.protected))
            .or_else(|| culprits.top_mem_vram.iter().find(|c| !c.protected));
        if let Some(qt) = quick_target {
            let end_w = self.dip(92);
            let eco_w = self.dip(128);
            let end_rc = Rect::new(lag_rc.right - self.dip(8) - end_w, lag_rc.top + self.dip(3), end_w, self.dip(24));
            let eco_rc = Rect::new(end_rc.left - self.dip(6) - eco_w, lag_rc.top + self.dip(3), eco_w, self.dip(24));
            if qt.protected {
                draw_text(
                    hdc,
                    f_mono_s,
                    p.muted,
                    &format!("{} ({})", qt.name, tr(lang, "защищён", "protected")),
                    Rect::new(eco_rc.left - self.dip(40), lag_rc.top + self.dip(1), eco_w + end_w + self.dip(46), lag_hdr_h),
                    DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                );
            } else {
                self.draw_btn(
                    hdc,
                    f_mono_s,
                    p,
                    eco_rc,
                    tr(lang, "Притормозить EcoQoS", "Throttle EcoQoS"),
                    p.pill_bg,
                    p.green,
                    HitAction::CulpritEco(qt.pid),
                );
                self.draw_btn(
                    hdc,
                    f_mono_s,
                    p,
                    end_rc,
                    tr(lang, "Завершить", "Focus/End"),
                    p.pill_bg,
                    p.coral,
                    HitAction::CulpritEnd(qt.pid),
                );
            }
        }

        if self.lag_banner_open {
            let chip_y = lag_rc.top + self.dip(31);
            let chip_h = self.dip(24);
            let mut cx = lag_rc.left + self.dip(10);
            let half_mid = lag_rc.left + lag_rc.width() / 2;

            draw_text(
                hdc,
                f_mono_s,
                p.cyan,
                "CPU:",
                Rect::new(cx, chip_y, self.dip(34), chip_h),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE,
            );
            cx += self.dip(36);
            for c in &culprits.top_cpu {
                let short = c.name.strip_suffix(".exe").unwrap_or(&c.name);
                let txt = format!("{short} {:.0}%", c.cpu_pct);
                let cw = (measure_text_width(hdc, f_mono_s, &txt) + self.dip(14))
                    .clamp(self.dip(68), self.dip(146));
                if cx + cw > half_mid - self.dip(8) {
                    break;
                }
                let rc = Rect::new(cx, chip_y, cw, chip_h);
                let sel = self.selected_pid == Some(c.pid);
                draw_round_box(
                    hdc,
                    rc,
                    if sel { p.selected } else { p.pill_bg },
                    if sel { p.accent } else if c.cpu_pct >= 15.0 { p.coral } else { p.border },
                    self.dip(6),
                );
                draw_text(
                    hdc,
                    f_mono_s,
                    if c.protected { p.muted } else { p.text },
                    &txt,
                    Rect::new(rc.left + self.dip(4), rc.top, rc.width() - self.dip(8), rc.height()),
                    DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                );
                self.hits.push(HitZone { rect: rc, action: HitAction::CulpritFocus(c.pid) });
                cx += cw + self.dip(5);
            }

            let mut mx = half_mid + self.dip(4);
            draw_text(
                hdc,
                f_mono_s,
                p.violet,
                "MEM:",
                Rect::new(mx, chip_y, self.dip(38), chip_h),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE,
            );
            mx += self.dip(40);
            for c in &culprits.top_mem_vram {
                let short = c.name.strip_suffix(".exe").unwrap_or(&c.name);
                let txt = if c.vram_mb >= 256.0 {
                    format!("{short} {:.1}G V", c.vram_mb / 1024.0)
                } else if c.ram_mb >= 1024.0 {
                    format!("{short} {:.1}G", c.ram_mb / 1024.0)
                } else {
                    format!("{short} {:.0}M", c.ram_mb)
                };
                let cw = (measure_text_width(hdc, f_mono_s, &txt) + self.dip(14))
                    .clamp(self.dip(72), self.dip(156));
                if mx + cw > lag_rc.right - self.dip(8) {
                    break;
                }
                let rc = Rect::new(mx, chip_y, cw, chip_h);
                let sel = self.selected_pid == Some(c.pid);
                draw_round_box(
                    hdc,
                    rc,
                    if sel { p.selected } else { p.pill_bg },
                    if sel { p.accent } else if c.vram_mb >= 512.0 { p.violet } else { p.border },
                    self.dip(6),
                );
                draw_text(
                    hdc,
                    f_mono_s,
                    if c.protected { p.muted } else { p.text },
                    &txt,
                    Rect::new(rc.left + self.dip(4), rc.top, rc.width() - self.dip(8), rc.height()),
                    DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                );
                self.hits.push(HitZone { rect: rc, action: HitAction::CulpritFocus(c.pid) });
                mx += cw + self.dip(5);
            }
        }

        // 2. Search + Quick Sort + Tree + Pause Bar
        let tb_y = lag_y + lag_h + gap;
        let tb_h = self.dip(36);
        let search_w = self.dip(280).min(area.width() / 3);
        let search_rc = Rect::new(area.left, tb_y, search_w, tb_h);
        let search_active = self.search_focused && !self.run_bar_active;
        if search_active {
            draw_round_box_stroke(hdc, search_rc, p.track, p.accent, self.dip(8), self.dip(2).max(2));
        } else {
            draw_round_box(
                hdc,
                search_rc,
                p.track,
                if !self.run_bar_active && !self.search_query.is_empty() { p.accent } else { p.border },
                self.dip(8),
            );
        }
        let search_txt = if self.search_query.is_empty() {
            let ph = tr(
                lang,
                "Поиск процесса (печатайте имя или PID · Ctrl+F)...",
                "Filter processes (type name or PID · Ctrl+F)...",
            );
            if search_active {
                format!("| {ph}")
            } else {
                ph.to_string()
            }
        } else if search_active {
            format!("{}|", self.search_query)
        } else {
            self.search_query.clone()
        };
        draw_text(
            hdc,
            f_body,
            if self.search_query.is_empty() { p.muted } else { p.text },
            &search_txt,
            Rect::new(
                search_rc.left + self.dip(10),
                search_rc.top,
                search_rc.width() - self.dip(16),
                tb_h,
            ),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        self.hits.push(HitZone {
            rect: search_rc,
            action: HitAction::FocusSearch,
        });

        let sorts = [
            (SortCol::Cpu, "CPU %"),
            (SortCol::Ram, tr(lang, "ОЗУ", "RAM")),
            (SortCol::Disk, tr(lang, "Диск", "Disk")),
            (SortCol::Vram, "VRAM"),
            (SortCol::Name, tr(lang, "Имя", "Name")),
        ];
        let mut sx = search_rc.right + self.dip(8);
        for (sc, sl) in sorts {
            let sw = self.dip(64);
            let rc = Rect::new(sx, tb_y, sw, tb_h);
            let active = self.sort_col == sc;
            draw_round_box(
                hdc,
                rc,
                if active { p.selected } else { p.pill_bg },
                if active { p.accent } else { p.border },
                self.dip(8),
            );
            draw_text(
                hdc,
                f_small,
                if active { p.accent } else { p.text },
                sl,
                rc,
                DT_CENTER | DT_VCENTER | DT_SINGLELINE,
            );
            self.hits.push(HitZone {
                rect: rc,
                action: HitAction::Sort(sc),
            });
            sx += sw + self.dip(5);
        }

        let tree_w = self.dip(86);
        let pause_w = self.dip(104);
        let pause_rc = Rect::new(area.right - pause_w, tb_y, pause_w, tb_h);
        let tree_rc = Rect::new(pause_rc.left - self.dip(6) - tree_w, tb_y, tree_w, tb_h);
        if tree_rc.left > sx + self.dip(4) {
            draw_round_box(
                hdc,
                tree_rc,
                if self.tree_view { p.selected } else { p.pill_bg },
                if self.tree_view { p.cyan } else { p.border },
                self.dip(8),
            );
            draw_text(
                hdc,
                f_small,
                if self.tree_view { p.cyan } else { p.text },
                if self.tree_view {
                    tr(lang, "Дерево", "Tree")
                } else {
                    tr(lang, "Список", "Flat")
                },
                tree_rc,
                DT_CENTER | DT_VCENTER | DT_SINGLELINE,
            );
            self.hits.push(HitZone {
                rect: tree_rc,
                action: HitAction::ToggleTreeView,
            });
        }
        draw_round_box(
            hdc,
            pause_rc,
            if self.paused { p.accent } else { p.pill_bg },
            if self.paused { p.accent } else { p.border },
            self.dip(8),
        );
        draw_text(
            hdc,
            f_small,
            if self.paused { contrasting_ink(p.accent) } else { p.text },
            if self.paused {
                tr(lang, "ПАУЗА (ВКЛ)", "PAUSED")
            } else {
                tr(lang, "Пауза", "Pause")
            },
            pause_rc,
            DT_CENTER | DT_VCENTER | DT_SINGLELINE,
        );
        self.hits.push(HitZone {
            rect: pause_rc,
            action: HitAction::TogglePause,
        });

        // 3. Flagship Process Table + Clipped Sortable Headers + Icons + Heat Cells + Details Strip
        let selected_detail = self.selected_pid.and_then(|pid| {
            self.snap
                .as_ref()
                .and_then(|s| s.procs.iter().find(|pr| pr.pid == pid))
                .map(|pr| (pr.name.clone(), pr.pid, pr.threads, pr.handles, pr.exe_path.clone()))
        });
        let detail_h = if selected_detail.is_some() { self.dip(28) } else { 0 };
        let detail_gap = if selected_detail.is_some() { self.dip(6) } else { 0 };
        let act_h = self.dip(44);
        let act_y = area.bottom - act_h;
        let tbl_top = tb_y + tb_h + gap;
        let tbl_h = (act_y - gap - detail_h - detail_gap - tbl_top).max(100);
        let tbl_rc = Rect::new(area.left, tbl_top, area.width(), tbl_h);
        let tbl_rad = self.card_radius(10);
        draw_round_box(hdc, tbl_rc, p.surface, p.border, tbl_rad);

        let th_h = self.dip(30);
        draw_clipped_table_header(hdc, tbl_rc, th_h, tbl_rad, p.surface_alt, p.border);

        let sb_gutter = self.dip(14);
        let inner_w = tbl_rc.width() - sb_gutter;
        let c_name = (inner_w - self.dip(508)).max(self.dip(160));
        let x_pid = tbl_rc.left + c_name;
        let x_cpu = x_pid + self.dip(68);
        let x_ram = x_cpu + self.dip(76);
        let x_disk = x_ram + self.dip(92);
        let x_vram = x_disk + self.dip(88);
        let x_prio = x_vram + self.dip(86);

        let arrow = if self.sort_asc { " ▲" } else { " ▼" };
        let col_hdrs: [(SortCol, String, Rect, u32); 7] = [
            (
                SortCol::Name,
                format!(
                    "{}{}",
                    tr(lang, "Процесс", "Process"),
                    if self.sort_col == SortCol::Name { arrow } else { "" }
                ),
                Rect::new(tbl_rc.left + self.dip(14), tbl_rc.top, c_name - self.dip(16), th_h),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE,
            ),
            (
                SortCol::Pid,
                format!("PID{}", if self.sort_col == SortCol::Pid { arrow } else { "" }),
                Rect::new(x_pid, tbl_rc.top, self.dip(62), th_h),
                DT_RIGHT | DT_VCENTER | DT_SINGLELINE,
            ),
            (
                SortCol::Cpu,
                format!("CPU %{}", if self.sort_col == SortCol::Cpu { arrow } else { "" }),
                Rect::new(x_cpu, tbl_rc.top, self.dip(70), th_h),
                DT_RIGHT | DT_VCENTER | DT_SINGLELINE,
            ),
            (
                SortCol::Ram,
                format!(
                    "{}{}",
                    tr(lang, "Память", "Memory"),
                    if self.sort_col == SortCol::Ram { arrow } else { "" }
                ),
                Rect::new(x_ram, tbl_rc.top, self.dip(86), th_h),
                DT_RIGHT | DT_VCENTER | DT_SINGLELINE,
            ),
            (
                SortCol::Disk,
                format!(
                    "{}{}",
                    tr(lang, "Диск", "Disk"),
                    if self.sort_col == SortCol::Disk { arrow } else { "" }
                ),
                Rect::new(x_disk, tbl_rc.top, self.dip(82), th_h),
                DT_RIGHT | DT_VCENTER | DT_SINGLELINE,
            ),
            (
                SortCol::Vram,
                format!("VRAM{}", if self.sort_col == SortCol::Vram { arrow } else { "" }),
                Rect::new(x_vram, tbl_rc.top, self.dip(80), th_h),
                DT_RIGHT | DT_VCENTER | DT_SINGLELINE,
            ),
            (
                SortCol::Prio,
                format!(
                    "{}{}",
                    tr(lang, "Режим", "QoS"),
                    if self.sort_col == SortCol::Prio { arrow } else { "" }
                ),
                Rect::new(x_prio, tbl_rc.top, self.dip(76), th_h),
                DT_CENTER | DT_VCENTER | DT_SINGLELINE,
            ),
        ];
        for (sc, title, hrc, align) in col_hdrs {
            let active = self.sort_col == sc;
            let hov = hrc.contains(self.hover_pt.0, self.hover_pt.1);
            draw_text(
                hdc,
                f_small,
                if active { p.accent } else if hov { p.text } else { p.muted },
                &title,
                hrc,
                align,
            );
            self.hits.push(HitZone {
                rect: hrc,
                action: HitAction::Sort(sc),
            });
        }

        // Zero-copy cached row indices (zero ProcItem cloning or sorting on hover/scroll!)
        self.ensure_proc_rows();
        let total_rows = self.proc_rows_cache.len();
        let row_h = self.dip(34);
        let vis_rows = ((tbl_h - th_h - self.dip(4)) / row_h).max(1) as usize;
        self.last_proc_vis_rows = vis_rows;
        let max_scroll = total_rows.saturating_sub(vis_rows);
        if self.proc_scroll > max_scroll {
            self.proc_scroll = max_scroll;
        }
        let icon_sz = self.dip(16).max(14);
        let start = self.proc_scroll;
        let end = (start + vis_rows).min(total_rows);

        for vi in 0..(end - start) {
            let (proc_idx, depth) = self.proc_rows_cache[start + vi];
            let Some(ref sn) = self.snap else { break };
            let Some(item) = sn.procs.get(proc_idx) else { continue };
            let pid = item.pid;
            let cpu_val = item.cpu_pct;
            let ram_val = item.ram_mb;
            let disk_val = item.disk_kbs;
            let vram_val = item.vram_mb;
            let prio_val = item.prio;
            let protected = item.protected;
            let name_clone = item.name.clone();
            let exe_clone = item.exe_path.clone();

            let ry = tbl_rc.top + th_h + self.dip(2) + vi as i32 * row_h;
            let rrc = Rect::new(
                tbl_rc.left + self.dip(4),
                ry,
                inner_w - self.dip(6),
                row_h - self.dip(2),
            );
            let sel = self.selected_pid == Some(pid);
            let hov = rrc.contains(self.hover_pt.0, self.hover_pt.1);
            if sel {
                draw_round_box(hdc, rrc, p.selected, p.accent, self.dip(6));
            } else if hov {
                draw_round_box(hdc, rrc, p.hover, p.hover, self.dip(6));
            } else if vi % 2 == 1 {
                fill_solid(hdc, rrc, p.surface_alt);
            }

            // Subtle Task-Manager heat-tinted cells for hot metrics (32bpp DIB alpha blend)
            if !sel {
                if cpu_val >= 15.0 {
                    canvas.fill_alpha_rect(Rect::new(x_cpu, ry + 1, self.dip(72), row_h - 4), p.coral, 40);
                } else if cpu_val >= 4.0 {
                    canvas.fill_alpha_rect(Rect::new(x_cpu, ry + 1, self.dip(72), row_h - 4), p.accent, 26);
                }
                if ram_val >= 2048.0 {
                    canvas.fill_alpha_rect(Rect::new(x_ram, ry + 1, self.dip(88), row_h - 4), p.accent, 30);
                } else if ram_val >= 512.0 {
                    canvas.fill_alpha_rect(Rect::new(x_ram, ry + 1, self.dip(88), row_h - 4), p.accent, 14);
                }
                if disk_val >= 512.0 {
                    canvas.fill_alpha_rect(Rect::new(x_disk, ry + 1, self.dip(84), row_h - 4), p.cyan, 28);
                }
                if vram_val >= 256.0 {
                    canvas.fill_alpha_rect(Rect::new(x_vram, ry + 1, self.dip(82), row_h - 4), p.violet, 30);
                }
            }

            // DPI-aware real process executable icon (with SHGFI_USEFILEATTRIBUTES fallback for protected procs)
            let indent_px = self.dip(12) + (depth as i32) * self.dip(14);
            let icon_x = tbl_rc.left + indent_px;
            let icon_y = ry + (row_h - icon_sz) / 2;
            let has_ico = self.icon_cache.draw_exe_or_fallback_icon(
                hdc,
                &exe_clone,
                &name_clone,
                icon_x,
                icon_y,
                icon_sz,
            );
            if !has_ico {
                // Clean subtle placeholder monogram dot for protected/kernel processes
                let dr = self.dip(6).max(4);
                let dot_rc = Rect::new(
                    icon_x + (icon_sz - dr) / 2,
                    ry + (row_h - dr) / 2,
                    dr,
                    dr,
                );
                draw_round_box(hdc, dot_rc, p.border, p.border, dr);
            }
            let text_x = icon_x + icon_sz + self.dip(8);
            let name_col = if protected { p.muted } else { p.text };
            let disp_name = if depth > 0 {
                format!("└ {name_clone}")
            } else {
                name_clone
            };
            draw_text(
                hdc,
                f_body,
                name_col,
                &disp_name,
                Rect::new(text_x, ry, (x_pid - text_x - self.dip(6)).max(40), row_h),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            draw_text(
                hdc,
                f_mono_s,
                p.muted,
                &pid.to_string(),
                Rect::new(x_pid, ry, self.dip(62), row_h),
                DT_RIGHT | DT_VCENTER | DT_SINGLELINE,
            );
            let cpu_col = if cpu_val >= 15.0 {
                p.coral
            } else if cpu_val >= 3.0 {
                p.accent
            } else {
                p.text
            };
            draw_text(
                hdc,
                f_mono,
                cpu_col,
                &format!("{cpu_val:.1}%"),
                Rect::new(x_cpu, ry, self.dip(70), row_h),
                DT_RIGHT | DT_VCENTER | DT_SINGLELINE,
            );
            let ram_col = if ram_val >= 1024.0 { p.accent } else { p.text };
            let ram_txt = if ram_val >= 1024.0 {
                format!("{:.1} {}", ram_val / 1024.0, tr(lang, "ГБ", "GB"))
            } else {
                format!("{ram_val:.0} {}", tr(lang, "МБ", "MB"))
            };
            draw_text(
                hdc,
                f_mono,
                ram_col,
                &ram_txt,
                Rect::new(x_ram, ry, self.dip(86), row_h),
                DT_RIGHT | DT_VCENTER | DT_SINGLELINE,
            );
            let disk_txt = if disk_val >= 1024.0 {
                format!("{:.1} {}", disk_val / 1024.0, tr(lang, "МБ/с", "MB/s"))
            } else if disk_val >= 1.0 {
                format!("{disk_val:.0} {}", tr(lang, "КБ/с", "KB/s"))
            } else {
                "—".into()
            };
            draw_text(
                hdc,
                f_mono,
                if disk_val >= 512.0 { p.cyan } else { p.muted },
                &disk_txt,
                Rect::new(x_disk, ry, self.dip(82), row_h),
                DT_RIGHT | DT_VCENTER | DT_SINGLELINE,
            );
            let vram_txt = if vram_val >= 1024.0 {
                format!("{:.1} {}", vram_val / 1024.0, tr(lang, "ГБ", "GB"))
            } else if vram_val >= 1.0 {
                format!("{vram_val:.0} {}", tr(lang, "МБ", "MB"))
            } else {
                "—".into()
            };
            draw_text(
                hdc,
                f_mono,
                if vram_val >= 128.0 { p.violet } else { p.muted },
                &vram_txt,
                Rect::new(x_vram, ry, self.dip(80), row_h),
                DT_RIGHT | DT_VCENTER | DT_SINGLELINE,
            );
            let prio_col = match prio_val {
                ProcPriority::Eco => p.green,
                ProcPriority::High | ProcPriority::Above => p.cyan,
                _ => p.muted,
            };
            draw_text(
                hdc,
                f_small,
                prio_col,
                prio_val.label(lang),
                Rect::new(x_prio, ry, self.dip(76), row_h),
                DT_CENTER | DT_VCENTER | DT_SINGLELINE,
            );

            self.hits.push(HitZone {
                rect: rrc,
                action: HitAction::SelectProc(pid),
            });
        }

        let sb_track = Rect::new(
            tbl_rc.right - self.dip(10),
            tbl_rc.top + th_h + self.dip(6),
            self.dip(5),
            (tbl_h - th_h - self.dip(12)).max(24),
        );
        draw_scrollbar(
            hdc,
            sb_track,
            self.proc_scroll,
            vis_rows,
            total_rows,
            p.track,
            p.border,
        );

        // Compact Process Details Strip when a process row is selected
        if let Some((pname, pid, threads, handles, exe_path)) = selected_detail {
            let det_y = tbl_rc.bottom + detail_gap;
            let det_rc = Rect::new(area.left, det_y, area.width(), detail_h);
            draw_round_box(hdc, det_rc, p.surface, p.border, self.dip(7));
            let path_part = if exe_path.is_empty() {
                tr(lang, "(системный / защищённый)", "(system / protected)")
            } else {
                exe_path.as_str()
            };
            let info = format!(
                "{pname} · PID {pid} · {}: {threads} · {}: {handles} · {path_part}",
                tr(lang, "Потоков", "Threads"),
                tr(lang, "Дескрипторов", "Handles"),
            );
            draw_text(
                hdc,
                f_mono_s,
                p.muted,
                &info,
                Rect::new(det_rc.left + self.dip(10), det_rc.top, det_rc.width() - self.dip(20), det_rc.height()),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
        }

        // 4. Bottom Action / Inline Confirm / Run-New-Task Bar
        if let Some(ConfirmAction::KillProc { pid, ref name, tree }) = self.confirm {
            let prompt = if tree {
                format!(
                    "{} {name} (PID {pid})?",
                    tr(lang, "Завершить дерево процессов", "Terminate process tree")
                )
            } else {
                format!(
                    "{} {name} (PID {pid})?",
                    tr(lang, "Завершить процесс", "Terminate process")
                )
            };
            self.paint_confirm_bar(hdc, p, f_sub, f_small, area, act_y, &prompt);
        } else if self.run_bar_active {
            let in_w = area.width() - self.dip(310);
            let in_rc = Rect::new(area.left, act_y + self.dip(4), in_w.max(180), self.dip(36));
            draw_round_box(hdc, in_rc, p.track, p.cyan, self.dip(8));
            let prompt = format!("{}: {}_", tr(lang, "Выполнить", "Run"), self.run_input);
            draw_text(
                hdc,
                f_body,
                p.text,
                &prompt,
                Rect::new(
                    in_rc.left + self.dip(10),
                    in_rc.top,
                    in_rc.width() - self.dip(16),
                    in_rc.height(),
                ),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            let b1 = Rect::new(in_rc.right + self.dip(8), act_y + self.dip(4), self.dip(92), self.dip(36));
            let b2 = Rect::new(b1.right + self.dip(8), act_y + self.dip(4), self.dip(108), self.dip(36));
            let b3 = Rect::new(b2.right + self.dip(8), act_y + self.dip(4), self.dip(84), self.dip(36));
            self.draw_btn(hdc, f_sub, p, b1, tr(lang, "Запуск", "Run"), p.accent, contrasting_ink(p.accent), HitAction::RunTaskOpen);
            self.draw_btn(hdc, f_sub, p, b2, tr(lang, "От Админа", "As Admin"), p.pill_bg, p.cyan, HitAction::RunTaskAdmin);
            self.draw_btn(hdc, f_small, p, b3, tr(lang, "Отмена", "Cancel"), p.pill_bg, p.muted, HitAction::ToggleRunBar);
        } else {
            let has_sel = self.selected_pid.is_some();
            let b_kill = Rect::new(area.left, act_y + self.dip(4), self.dip(160), self.dip(36));
            let b_eco = Rect::new(b_kill.right + self.dip(8), act_y + self.dip(4), self.dip(146), self.dip(36));
            let b_run = Rect::new(b_eco.right + self.dip(8), act_y + self.dip(4), self.dip(192), self.dip(36));
            let b_ref = Rect::new(area.right - self.dip(116), act_y + self.dip(4), self.dip(116), self.dip(36));
            if !rustwin_vram::nt_basis::is_process_elevated() {
                let b_adm = Rect::new(b_run.right + self.dip(8), act_y + self.dip(4), self.dip(136), self.dip(36));
                if b_adm.right + self.dip(8) < b_ref.left {
                    self.draw_btn(
                        hdc,
                        f_small,
                        p,
                        b_adm,
                        tr(lang, "От Админа (UAC)", "Run as Admin"),
                        p.pill_bg,
                        p.accent,
                        HitAction::RelaunchAdmin,
                    );
                }
            }
            self.draw_btn(
                hdc,
                f_sub,
                p,
                b_kill,
                tr(lang, "Завершить [Del]", "End Task [Del]"),
                if has_sel { p.coral } else { p.track },
                if has_sel { contrasting_ink(p.coral) } else { p.muted },
                HitAction::RequestKillSelected,
            );
            self.draw_btn(
                hdc,
                f_sub,
                p,
                b_eco,
                tr(lang, "Эко-режим", "Eco Mode"),
                if has_sel { p.pill_bg } else { p.track },
                if has_sel { p.text } else { p.muted },
                HitAction::ToggleEcoSelected,
            );
            self.tips.push(TipZone {
                rect: b_eco,
                key: TipKey::EcoQos,
                is_icon: false,
            });
            self.draw_btn(
                hdc,
                f_sub,
                p,
                b_run,
                tr(lang, "+ Запустить задачу", "+ Run New Task"),
                p.pill_bg,
                p.cyan,
                HitAction::ToggleRunBar,
            );
            self.draw_btn(
                hdc,
                f_small,
                p,
                b_ref,
                tr(lang, "Обновить [F5]", "Refresh [F5]"),
                p.pill_bg,
                p.muted,
                HitAction::RefreshAll,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn paint_confirm_bar(
        &mut self,
        hdc: isize,
        p: &Palette,
        f_sub: isize,
        f_small: isize,
        area: Rect,
        act_y: i32,
        prompt: &str,
    ) {
        let lang = self.lang;
        let bar_rc = Rect::new(area.left, act_y + self.dip(2), area.width(), self.dip(40));
        draw_round_box(hdc, bar_rc, p.selected, p.coral, self.dip(8));
        let b_cancel_w = self.dip(124);
        let b_ok_w = self.dip(176);
        let b_cancel = Rect::new(
            bar_rc.right - self.dip(6) - b_cancel_w,
            bar_rc.top + self.dip(4),
            b_cancel_w,
            self.dip(32),
        );
        let b_ok = Rect::new(
            b_cancel.left - self.dip(8) - b_ok_w,
            bar_rc.top + self.dip(4),
            b_ok_w,
            self.dip(32),
        );
        draw_text(
            hdc,
            f_sub,
            p.coral,
            prompt,
            Rect::new(
                bar_rc.left + self.dip(14),
                bar_rc.top,
                (b_ok.left - bar_rc.left - self.dip(20)).max(120),
                bar_rc.height(),
            ),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        self.draw_btn(
            hdc,
            f_sub,
            p,
            b_ok,
            tr(lang, "Подтвердить [Enter]", "Confirm [Enter]"),
            p.coral,
            contrasting_ink(p.coral),
            HitAction::ConfirmAccept,
        );
        self.draw_btn(
            hdc,
            f_small,
            p,
            b_cancel,
            tr(lang, "Отмена [Esc]", "Cancel [Esc]"),
            p.pill_bg,
            p.text,
            HitAction::ConfirmCancel,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn paint_apps(
        &mut self,
        hdc: isize,
        canvas: PixelCanvas,
        area: Rect,
        p: &Palette,
        f_title: isize,
        f_sub: isize,
        f_body: isize,
        f_small: isize,
        f_mono: isize,
        f_mono_s: isize,
    ) {
        let lang = self.lang;
        // ---- Top 4-button segmented sub-bar: RustWin Modules | App Catalog | Custom Plugins | Installed ----
        let bar_h = self.dip(38);
        let bar_rc = Rect::new(area.left, area.top, area.width(), bar_h);
        self.draw_card_box(hdc, bar_rc, p.surface, p.border, p.specular, 10);

        let sub_tabs = [
            (AppsSubTab::Modules, tr(lang, "Модули RustWin", "RustWin Modules")),
            (AppsSubTab::DreamSuite, tr(lang, "Каталог программ", "App Catalog")),
            (AppsSubTab::CustomPlugins, tr(lang, "Свои плагины", "Custom Plugins")),
            (AppsSubTab::Installed, tr(lang, "Установленные", "Installed")),
        ];
        let pad = self.dip(5);
        let seg_gap = self.dip(6);
        let seg_cnt = sub_tabs.len() as i32;
        let seg_w = (bar_rc.width() - pad * 2 - seg_gap * (seg_cnt - 1)) / seg_cnt;
        let seg_font = if seg_w < self.dip(155) { f_small } else { f_sub };
        for (i, (st, lbl)) in sub_tabs.iter().enumerate() {
            let s_rc = Rect::new(
                bar_rc.left + pad + i as i32 * (seg_w + seg_gap),
                bar_rc.top + pad,
                seg_w,
                bar_h - pad * 2,
            );
            let active = self.apps_subtab == *st;
            self.draw_btn(
                hdc,
                seg_font,
                p,
                s_rc,
                lbl,
                if active { p.accent } else { p.pill_bg },
                if active { contrasting_ink(p.accent) } else { p.text },
                HitAction::AppsSubTab(*st),
            );
        }

        let body_top = bar_rc.bottom + self.dip(10);
        let area = Rect::new(area.left, body_top, area.width(), (area.bottom - body_top).max(160));
        match self.apps_subtab {
            AppsSubTab::Modules => {
                self.paint_apps_modules(hdc, canvas, area, p, f_title, f_sub, f_body, f_small, f_mono_s);
                return;
            }
            AppsSubTab::DreamSuite => {
                self.paint_apps_dream_suite(hdc, area, p, f_title, f_sub, f_body, f_small, f_mono, f_mono_s);
                return;
            }
            AppsSubTab::CustomPlugins => {
                self.paint_apps_custom_plugins(hdc, canvas, area, p, f_title, f_sub, f_body, f_small, f_mono_s);
                return;
            }
            AppsSubTab::Installed => {}
        }

        let gap = self.dip(10);

        // 1. Summary Header + Sort Pills + Refresh
        let hdr_h = self.dip(34);
        let core_cnt = CORE_RUSTWIN_TOOLS.len();
        let total_apps_cnt = core_cnt + self.apps.len();
        let core_kb: u64 = self.core_app_sizes_kb.iter().sum();
        let total_kb: u64 = core_kb + self.apps.iter().map(|a| a.estimated_size_kb).sum::<u64>();
        let sum_badge = if self.apps_loading && !self.apps_loaded {
            tr(lang, "Сканирование реестра...", "Scanning registry...").to_string()
        } else {
            format!(
                "{total_apps_cnt} {} · {}",
                tr(lang, "прогр.", "apps"),
                format_kb_bilingual(total_kb, lang)
            )
        };
        let title_str = format!(
            "{} · {sum_badge}",
            tr(lang, "Установленные программы", "Installed Programs")
        );

        let ref_w = self.dip(104);
        let ref_rc = Rect::new(area.right - ref_w, area.top + self.dip(2), ref_w, self.dip(30));
        self.draw_btn(
            hdc,
            f_small,
            p,
            ref_rc,
            tr(lang, "Обновить", "Refresh"),
            p.pill_bg,
            p.cyan,
            HitAction::RefreshApps,
        );

        let sort_specs = [
            (AppSortCol::Name, tr(lang, "Имя", "Name")),
            (AppSortCol::Size, tr(lang, "Размер", "Size")),
            (AppSortCol::Date, tr(lang, "Дата", "Date")),
        ];
        let pill_w = self.dip(84);
        let mut sx = ref_rc.left - self.dip(8) - (pill_w + self.dip(5)) * sort_specs.len() as i32;
        let title_w = (sx - area.left - self.dip(10)).max(self.dip(160));
        draw_text(
            hdc,
            f_title,
            p.text,
            &title_str,
            Rect::new(area.left, area.top, title_w, hdr_h),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );

        let arrow = if self.apps_sort_asc { " ▲" } else { " ▼" };
        for (col, lbl) in sort_specs {
            let active = self.apps_sort == col;
            let rc = Rect::new(sx, area.top + self.dip(2), pill_w, self.dip(30));
            let text = if active { format!("{lbl}{arrow}") } else { lbl.to_string() };
            self.draw_btn(
                hdc,
                f_small,
                p,
                rc,
                &text,
                if active { p.selected } else { p.pill_bg },
                if active { p.accent } else { p.text },
                HitAction::SortApps(col),
            );
            sx += pill_w + self.dip(5);
        }

        // 2. Search Row (`Ctrl+F`) + Scope Filter Pills (All | User | System)
        let tb_y = area.top + hdr_h + self.dip(6);
        let tb_h = self.dip(34);
        let scope_specs = [
            (AppsScopeFilter::All, tr(lang, "Все", "All")),
            (AppsScopeFilter::User, tr(lang, "Пользователь", "User")),
            (AppsScopeFilter::System, tr(lang, "Система", "System")),
        ];
        let mut scope_total_w = 0;
        let scope_ws: [i32; 3] = scope_specs.map(|(_, l)| (measure_text_width(hdc, f_small, l) + self.dip(18)).max(self.dip(56)));
        for w_i in scope_ws {
            scope_total_w += w_i + self.dip(5);
        }
        let search_w = self.dip(340).min((area.width() - scope_total_w - self.dip(120)).max(self.dip(180)));
        let search_rc = Rect::new(area.left, tb_y, search_w, tb_h);
        if self.search_focused {
            draw_round_box_stroke(hdc, search_rc, p.track, p.accent, self.dip(8), self.dip(2).max(2));
        } else {
            draw_round_box(
                hdc,
                search_rc,
                p.track,
                if self.apps_search.is_empty() { p.border } else { p.accent },
                self.dip(8),
            );
        }
        let placeholder = if self.apps_search.is_empty() {
            let ph = tr(
                lang,
                "Поиск программ (имя, издатель, версия) · Ctrl+F...",
                "Filter programs (name, publisher, version) · Ctrl+F...",
            );
            if self.search_focused {
                format!("| {ph}")
            } else {
                ph.to_string()
            }
        } else if self.search_focused {
            format!("{}|", self.apps_search)
        } else {
            self.apps_search.clone()
        };
        draw_text(
            hdc,
            f_body,
            if self.apps_search.is_empty() { p.muted } else { p.text },
            &placeholder,
            Rect::new(
                search_rc.left + self.dip(10),
                search_rc.top,
                search_rc.width() - self.dip(16),
                tb_h,
            ),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        self.hits.push(HitZone {
            rect: search_rc,
            action: HitAction::FocusSearch,
        });

        let mut fx = search_rc.right + self.dip(8);
        for (i, (sc, lbl)) in scope_specs.into_iter().enumerate() {
            let sw = scope_ws[i];
            let frc = Rect::new(fx, tb_y + self.dip(2), sw, tb_h - self.dip(4));
            let active = self.apps_scope_filter == sc;
            self.draw_btn(
                hdc,
                f_small,
                p,
                frc,
                lbl,
                if active { p.selected } else { p.pill_bg },
                if active { p.accent } else { p.text },
                HitAction::AppsScopeFilter(sc),
            );
            fx += sw + self.dip(5);
        }

        let filtered_rows = self.filtered_installed_rows();
        let shown_lbl = format!(
            "{}: {} / {}",
            tr(lang, "Показано", "Showing"),
            filtered_rows.len(),
            total_apps_cnt
        );
        if area.right - fx >= self.dip(70) {
            draw_text(
                hdc,
                f_small,
                p.muted,
                &shown_lbl,
                Rect::new(fx + self.dip(6), tb_y, (area.right - fx - self.dip(6)).max(40), tb_h),
                DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
        }

        // 3. Scrollable Installed Programs Table
        let act_h = self.dip(44);
        let act_y = area.bottom - act_h;
        let tbl_top = tb_y + tb_h + gap;
        let tbl_h = (act_y - gap - tbl_top).max(120);
        let tbl_rc = Rect::new(area.left, tbl_top, area.width(), tbl_h);
        let tbl_rad = self.card_radius(10);
        draw_round_box(hdc, tbl_rc, p.surface, p.border, tbl_rad);

        let th_h = self.dip(30);
        draw_clipped_table_header(hdc, tbl_rc, th_h, tbl_rad, p.surface_alt, p.border);

        let sb_gutter = self.dip(14);
        let inner_w = tbl_rc.width() - sb_gutter;
        let w_date = self.dip(104);
        let w_size = self.dip(102);
        let w_ver = self.dip(136);
        let x_date = tbl_rc.left + inner_w - w_date - self.dip(8);
        let x_size = x_date - w_size - self.dip(8);
        let x_ver = x_size - w_ver - self.dip(8);
        let name_w = (x_ver - tbl_rc.left - self.dip(22)).max(self.dip(180));

        let hdr_name = format!(
            "{}{}",
            tr(lang, "Приложение и издатель", "Application & Publisher"),
            if self.apps_sort == AppSortCol::Name { arrow } else { "" }
        );
        let hdr_size = format!(
            "{}{}",
            tr(lang, "Размер", "Size"),
            if self.apps_sort == AppSortCol::Size { arrow } else { "" }
        );
        let hdr_date = format!(
            "{}{}",
            tr(lang, "Дата", "Installed"),
            if self.apps_sort == AppSortCol::Date { arrow } else { "" }
        );
        let h_name_rc = Rect::new(tbl_rc.left + self.dip(14), tbl_rc.top, name_w, th_h);
        let h_ver_rc = Rect::new(x_ver, tbl_rc.top, w_ver, th_h);
        let h_size_rc = Rect::new(x_size, tbl_rc.top, w_size, th_h);
        let h_date_rc = Rect::new(x_date, tbl_rc.top, w_date, th_h);
        draw_text(hdc, f_small, if self.apps_sort == AppSortCol::Name { p.accent } else { p.muted }, &hdr_name, h_name_rc, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        draw_text(hdc, f_small, p.muted, tr(lang, "Версия", "Version"), h_ver_rc, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        draw_text(hdc, f_small, if self.apps_sort == AppSortCol::Size { p.accent } else { p.muted }, &hdr_size, h_size_rc, DT_RIGHT | DT_VCENTER | DT_SINGLELINE);
        draw_text(hdc, f_small, if self.apps_sort == AppSortCol::Date { p.accent } else { p.muted }, &hdr_date, h_date_rc, DT_RIGHT | DT_VCENTER | DT_SINGLELINE);
        self.hits.push(HitZone { rect: h_name_rc, action: HitAction::SortApps(AppSortCol::Name) });
        self.hits.push(HitZone { rect: h_size_rc, action: HitAction::SortApps(AppSortCol::Size) });
        self.hits.push(HitZone { rect: h_date_rc, action: HitAction::SortApps(AppSortCol::Date) });

        let row_h = self.dip(44);
        let vis = ((tbl_h - th_h - self.dip(4)) / row_h).max(1) as usize;
        self.last_apps_vis_rows = vis;
        let max_sc = filtered_rows.len().saturating_sub(vis);
        if self.apps_scroll > max_sc {
            self.apps_scroll = max_sc;
        }

        if filtered_rows.is_empty() {
            let empty_msg = if self.apps_loading {
                tr(lang, "Загрузка установленных программ из реестра...", "Loading installed applications from registry...")
            } else {
                tr(lang, "Программы по запросу не найдены", "No installed programs match filter")
            };
            draw_text(
                hdc,
                f_body,
                p.muted,
                empty_msg,
                Rect::new(tbl_rc.left + self.dip(16), tbl_rc.top + th_h + self.dip(16), tbl_rc.width() - self.dip(32), self.dip(28)),
                DT_CENTER | DT_VCENTER | DT_SINGLELINE,
            );
        } else {
            let visible_rows: Vec<apps::InstalledApp> = filtered_rows
                .iter()
                .skip(self.apps_scroll)
                .take(vis)
                .cloned()
                .collect();
            for (vi, app) in visible_rows.iter().enumerate() {
                let ry = tbl_rc.top + th_h + self.dip(2) + vi as i32 * row_h;
                let rrc = Rect::new(
                    tbl_rc.left + self.dip(4),
                    ry,
                    inner_w - self.dip(6),
                    row_h - self.dip(2),
                );
                let is_core = app.key_name.starts_with(RUSTWIN_CORE_KEY_PREFIX);
                let app_id = app.stable_id();
                let sel = self.selected_app_id.as_deref() == Some(app_id.as_str());
                let hov = rrc.contains(self.hover_pt.0, self.hover_pt.1);
                if sel {
                    draw_round_box(hdc, rrc, p.selected, p.accent, self.dip(6));
                } else if hov {
                    draw_round_box(hdc, rrc, p.hover, p.hover, self.dip(6));
                } else if vi % 2 == 1 {
                    fill_solid(hdc, rrc, p.surface_alt);
                }

                // Line 1: Display name (+ RustWin Core · 0.0 MiB VRAM badge for built-in components)
                if is_core {
                    let core_badge = "RustWin Core · 0.0 MiB VRAM";
                    let cb_w = measure_text_width(hdc, f_mono_s, core_badge) + self.dip(12);
                    let name_cap = (name_w - cb_w - self.dip(10)).max(self.dip(110));
                    let name_draw_w = measure_text_width(hdc, f_sub, &app.display_name).min(name_cap);
                    draw_text(
                        hdc,
                        f_sub,
                        p.text,
                        &app.display_name,
                        Rect::new(tbl_rc.left + self.dip(14), ry + self.dip(4), name_draw_w + self.dip(4), self.dip(20)),
                        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                    );
                    let cb_x = tbl_rc.left + self.dip(14) + name_draw_w + self.dip(8);
                    let cb_avail = (tbl_rc.left + self.dip(14) + name_w - cb_x).max(0);
                    if cb_avail >= self.dip(90) {
                        let cb_rc = Rect::new(cb_x, ry + self.dip(5), cb_w.min(cb_avail), self.dip(18));
                        draw_round_box(hdc, cb_rc, p.safety_green_bg, p.safety_green_fg, self.dip(5));
                        draw_text(
                            hdc,
                            f_mono_s,
                            p.safety_green_fg,
                            core_badge,
                            Rect::new(cb_rc.left + self.dip(4), cb_rc.top, (cb_rc.width() - self.dip(8)).max(24), cb_rc.height()),
                            DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                        );
                    }
                } else {
                    draw_text(
                        hdc,
                        f_sub,
                        p.text,
                        &app.display_name,
                        Rect::new(tbl_rc.left + self.dip(14), ry + self.dip(4), name_w, self.dip(20)),
                        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                    );
                }
                // Line 2: Publisher + scope tag
                let scope_tag = if is_core {
                    tr(lang, "В комплекте", "Included")
                } else if app.is_user_scope {
                    "HKCU"
                } else {
                    "HKLM"
                };
                let pub_line = if app.publisher.is_empty() {
                    scope_tag.to_string()
                } else {
                    format!("{} · {scope_tag}", app.publisher)
                };
                draw_text(
                    hdc,
                    f_small,
                    p.muted,
                    &pub_line,
                    Rect::new(tbl_rc.left + self.dip(14), ry + self.dip(23), name_w, self.dip(16)),
                    DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                );

                // Version
                let ver_txt = if app.version.is_empty() {
                    "—".to_string()
                } else if is_core {
                    format!("v{}", app.version)
                } else {
                    app.version.clone()
                };
                draw_text(
                    hdc,
                    f_mono_s,
                    if is_core { p.accent } else { p.muted },
                    &ver_txt,
                    Rect::new(x_ver, ry, w_ver, row_h),
                    DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                );
                // Size
                let sz_txt = if is_core && app.estimated_size_kb == 0 {
                    "0 VRAM".to_string()
                } else {
                    format_kb_bilingual(app.estimated_size_kb, lang)
                };
                draw_text(
                    hdc,
                    f_mono,
                    if is_core && app.estimated_size_kb == 0 {
                        p.green
                    } else if app.estimated_size_kb >= 512 * 1024 {
                        p.accent
                    } else if app.estimated_size_kb > 0 {
                        p.text
                    } else {
                        p.muted
                    },
                    &sz_txt,
                    Rect::new(x_size, ry, w_size, row_h),
                    DT_RIGHT | DT_VCENTER | DT_SINGLELINE,
                );
                // Install Date
                let dt_txt = if is_core {
                    tr(lang, "Встроен", "Built-in")
                } else if app.install_date.is_empty() {
                    "—"
                } else {
                    &app.install_date
                };
                draw_text(
                    hdc,
                    f_mono_s,
                    if is_core { p.green } else { p.muted },
                    dt_txt,
                    Rect::new(x_date, ry, w_date, row_h),
                    DT_RIGHT | DT_VCENTER | DT_SINGLELINE,
                );

                self.hits.push(HitZone {
                    rect: rrc,
                    action: HitAction::SelectApp(app_id),
                });
            }
        }

        let sb_track = Rect::new(
            tbl_rc.right - self.dip(10),
            tbl_rc.top + th_h + self.dip(6),
            self.dip(5),
            (tbl_h - th_h - self.dip(12)).max(24),
        );
        draw_scrollbar(
            hdc,
            sb_track,
            self.apps_scroll,
            vis,
            filtered_rows.len(),
            p.track,
            p.border,
        );

        // 4. Bottom Action Bar (with inline Uninstall confirmation strip!)
        if let Some(ConfirmAction::UninstallApp { ref name, .. }) = self.confirm {
            let prompt = format!(
                "{} «{name}»?",
                tr(lang, "Удалить программу", "Uninstall program")
            );
            self.paint_confirm_bar(hdc, p, f_sub, f_small, area, act_y, &prompt);
        } else {
            let sel_row = self.selected_app_row();
            let has_sel = sel_row.is_some();
            let can_uninstall = sel_row
                .as_ref()
                .is_some_and(|a| !a.key_name.starts_with(RUSTWIN_CORE_KEY_PREFIX) && apps::best_uninstall_cmd(a).is_some());
            let b_uninst = Rect::new(area.left, act_y + self.dip(4), self.dip(156), self.dip(36));
            let b_folder = Rect::new(b_uninst.right + self.dip(8), act_y + self.dip(4), self.dip(148), self.dip(36));
            let b_copy = Rect::new(b_folder.right + self.dip(8), act_y + self.dip(4), self.dip(132), self.dip(36));
            let b_cpl_w = self.dip(154);
            let b_cpl = Rect::new(area.right - b_cpl_w, act_y + self.dip(6), b_cpl_w, self.dip(32));

            self.draw_btn(
                hdc,
                f_sub,
                p,
                b_uninst,
                tr(lang, "Удалить [Del]", "Uninstall [Del]"),
                if can_uninstall { p.coral } else { p.track },
                if can_uninstall { contrasting_ink(p.coral) } else { p.muted },
                HitAction::RequestUninstallApp,
            );
            self.draw_btn(
                hdc,
                f_sub,
                p,
                b_folder,
                tr(lang, "Папка", "Open Folder"),
                if has_sel { p.pill_bg } else { p.track },
                if has_sel { p.text } else { p.muted },
                HitAction::OpenAppFolder,
            );
            self.draw_btn(
                hdc,
                f_small,
                p,
                b_copy,
                tr(lang, "Копировать", "Copy Info"),
                if has_sel { p.pill_bg } else { p.track },
                if has_sel { p.text } else { p.muted },
                HitAction::CopyAppInfo,
            );
            self.draw_btn(
                hdc,
                f_mono_s,
                p,
                b_cpl,
                "Windows appwiz.cpl",
                p.track,
                p.muted,
                HitAction::OpenWindowsAppwiz,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn paint_apps_dream_suite(
        &mut self,
        hdc: isize,
        area: Rect,
        p: &Palette,
        _f_title: isize,
        f_sub: isize,
        f_body: isize,
        f_small: isize,
        _f_mono: isize,
        f_mono_s: isize,
    ) {
        let lang = self.lang;
        let is_ru = lang == Lang::Ru;
        let gap = self.dip(8);

        // 1. 6-Pack Filter Bar (All + 6 SuitePack categories, wraps gracefully on narrow windows)
        let cat_h = self.dip(30);
        let pack_filters: [Option<dream_suite::SuitePack>; 7] = [
            None,
            Some(dream_suite::SuitePack::CodingLite),
            Some(dream_suite::SuitePack::CodingHeavy),
            Some(dream_suite::SuitePack::Office),
            Some(dream_suite::SuitePack::Creative),
            Some(dream_suite::SuitePack::GamingHw),
            Some(dream_suite::SuitePack::PrivacyBase),
        ];
        let mut cx = area.left;
        let mut cy = area.top;
        for pack in pack_filters {
            let lbl = dream_suite::pack_pill_label(pack, lang);
            let active = self.suite_pack == pack;
            let pw = (measure_text_width(hdc, f_small, lbl) + self.dip(20)).max(self.dip(54));
            if cx > area.left && cx + pw > area.right {
                cx = area.left;
                cy += cat_h + self.dip(5);
            }
            let rc = Rect::new(cx, cy, pw.min(area.width()), cat_h);
            self.draw_btn(
                hdc,
                f_small,
                p,
                rc,
                lbl,
                if active { p.selected } else { p.pill_bg },
                if active { p.accent } else { p.text },
                HitAction::SuitePack(pack),
            );
            cx += pw + self.dip(6);
        }

        if cy == area.top && area.right - cx >= self.dip(200) {
            draw_text(
                hdc,
                f_mono_s,
                p.muted,
                tr(
                    lang,
                    "Официальный WinGet · 6 паков · 0 бандлов",
                    "Official WinGet · 6 Packs · 0 Bundling",
                ),
                Rect::new(cx + self.dip(8), cy, area.right - cx - self.dip(8), cat_h),
                DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
        }

        // 2. Search Bar + Status Filter Chips + Pack Defaults CTA / Catalog Summary
        let tb_y = cy + cat_h + self.dip(6);
        let tb_h = self.dip(32);
        let filtered = self.filtered_suite_indices();
        let installed_cnt = self.installed_catalog_ids.len();

        let pack_btn_w = if let Some(pack) = self.suite_pack {
            let (rem_ids, rem_mb) = smart_remaining_pack_defaults(
                pack,
                &self.installed_catalog_ids,
                &self.paid_incumbents,
            );
            let btn_lbl = if rem_ids.is_empty() {
                tr(
                    lang,
                    "Рекомендованные пака установлены ✓",
                    "Pack Defaults Installed ✓",
                )
                .to_string()
            } else {
                let sz = dream_suite::format_est_size(rem_mb, is_ru);
                if is_ru {
                    format!("Установить рекомендованные ({} · {sz})", rem_ids.len())
                } else {
                    format!("Install Pack Defaults ({} · {sz})", rem_ids.len())
                }
            };
            let bw = (measure_text_width(hdc, f_small, &btn_lbl) + self.dip(22))
                .clamp(self.dip(180), (area.width() * 44) / 100);
            let brc = Rect::new(area.right - bw, tb_y, bw, tb_h);
            let (bg, fg) = if rem_ids.is_empty() {
                (p.pill_bg, p.green)
            } else {
                (p.accent, contrasting_ink(p.accent))
            };
            self.draw_btn(
                hdc,
                f_small,
                p,
                brc,
                &btn_lbl,
                bg,
                fg,
                HitAction::InstallPackDefaults(pack),
            );
            bw + self.dip(10)
        } else {
            0
        };

        let search_max_w = (area.width() - pack_btn_w - self.dip(130)).max(self.dip(180));
        let search_w = self.dip(340).min(search_max_w);
        let search_rc = Rect::new(area.left, tb_y, search_w, tb_h);
        let has_q = !self.suite_search.is_empty();
        if self.search_focused {
            draw_round_box_stroke(hdc, search_rc, p.track, p.accent, self.dip(8), self.dip(2).max(2));
        } else {
            draw_round_box(
                hdc,
                search_rc,
                p.track,
                if has_q { p.accent } else { p.border },
                self.dip(8),
            );
        }
        let clear_w = if has_q { self.dip(26) } else { 0 };
        let placeholder = if !has_q {
            let ph = tr(
                lang,
                "Поиск программ (VS Code, Office, Blender, Docker) · Ctrl+F...",
                "Filter apps (VS Code, Office, Blender, Docker) · Ctrl+F...",
            );
            if self.search_focused {
                format!("| {ph}")
            } else {
                ph.to_string()
            }
        } else {
            format!("{}|", self.suite_search)
        };
        draw_text(
            hdc,
            f_body,
            if !has_q { p.muted } else { p.text },
            &placeholder,
            Rect::new(
                search_rc.left + self.dip(10),
                search_rc.top,
                (search_rc.width() - self.dip(16) - clear_w).max(40),
                tb_h,
            ),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        self.hits.push(HitZone {
            rect: Rect::new(search_rc.left, search_rc.top, (search_rc.width() - clear_w).max(40), tb_h),
            action: HitAction::FocusSearch,
        });
        if has_q {
            let clr_rc = Rect::new(
                search_rc.right - clear_w - self.dip(2),
                search_rc.top + self.dip(3),
                clear_w,
                tb_h - self.dip(6),
            );
            self.draw_btn(
                hdc,
                f_sub,
                p,
                clr_rc,
                "×",
                p.pill_bg,
                p.text,
                HitAction::ClearSuiteSearch,
            );
        }

        // Compact status filter chips on the same row (or wrapped cleanly if tight)
        let st_filters = [
            (SuiteStatusFilter::All, tr(lang, "Все", "All")),
            (SuiteStatusFilter::NotInstalled, tr(lang, "Не уст.", "Not Inst.")),
            (SuiteStatusFilter::Installed, tr(lang, "Установлены", "Installed")),
            (SuiteStatusFilter::FossOnly, tr(lang, "Свободные", "FOSS")),
        ];
        let mut sfx = search_rc.right + self.dip(8);
        let summary_right = area.right - pack_btn_w;
        for (sf, lbl) in st_filters {
            let bw = (measure_text_width(hdc, f_small, lbl) + self.dip(16)).max(self.dip(48));
            if sfx + bw > summary_right - self.dip(4) {
                break;
            }
            let rc = Rect::new(sfx, tb_y + self.dip(2), bw, tb_h - self.dip(4));
            let active = self.suite_status_filter == sf;
            self.draw_btn(
                hdc,
                f_small,
                p,
                rc,
                lbl,
                if active { p.selected } else { p.pill_bg },
                if active { p.accent } else { p.text },
                HitAction::SuiteStatusFilter(sf),
            );
            sfx += bw + self.dip(4);
        }

        let summary_left = sfx + self.dip(4);
        if summary_right - summary_left >= self.dip(100) {
            let shown_lbl = if let Some(pack) = self.suite_pack {
                let pack_inst = dream_suite::apps_in_pack(pack)
                    .filter(|a| self.installed_catalog_ids.contains(a.id))
                    .count();
                format!(
                    "{} {} · {}: {}",
                    filtered.len(),
                    tr(lang, "в паке", "in pack"),
                    tr(lang, "Уст.", "Inst."),
                    pack_inst
                )
            } else {
                format!(
                    "{}/{} · {}: {}",
                    filtered.len(),
                    dream_suite::SUITE_CATALOG.len(),
                    tr(lang, "Уст.", "Inst."),
                    installed_cnt
                )
            };
            draw_text(
                hdc,
                f_small,
                p.muted,
                &shown_lbl,
                Rect::new(summary_left, tb_y, summary_right - summary_left, tb_h),
                DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
        }

        // 3. Optional Pack Queue Progress Card (live background queue / completion / failures / WinGet missing)
        let queue_snap = self
            .pack_queue
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        let mut list_top = tb_y + tb_h + gap;
        let show_queue = queue_snap.visible
            && (!queue_snap.items.is_empty() || queue_snap.winget_unavailable);
        if show_queue {
            let counts = queue_snap.counts();
            let q_h = if queue_snap.winget_unavailable && counts.total == 0 {
                self.dip(48)
            } else {
                self.dip(76)
            };
            let q_rc = Rect::new(area.left, list_top, area.width(), q_h);
            let q_border = if queue_snap.winget_unavailable {
                p.coral
            } else if counts.failed > 0 && !queue_snap.running {
                p.warm
            } else if queue_snap.running {
                p.accent
            } else {
                p.green
            };
            draw_round_box(hdc, q_rc, p.surface_alt, q_border, self.dip(10));

            let qip = self.dip(12);
            let mut right_edge = q_rc.right - qip;
            let btn_h = self.dip(24);
            let btn_y = q_rc.top + self.dip(7);

            if queue_snap.running {
                let cancel_lbl = tr(lang, "Отмена", "Cancel");
                let cancel_w = (measure_text_width(hdc, f_small, cancel_lbl) + self.dip(20))
                    .max(self.dip(76));
                let cancel_rc = Rect::new(right_edge - cancel_w, btn_y, cancel_w, btn_h);
                self.draw_btn(
                    hdc,
                    f_small,
                    p,
                    cancel_rc,
                    cancel_lbl,
                    p.pill_bg,
                    p.coral,
                    HitAction::CancelPackQueue,
                );
                right_edge = cancel_rc.left - self.dip(8);
            } else {
                let dis_lbl = tr(lang, "Скрыть", "Dismiss");
                let dis_w = (measure_text_width(hdc, f_small, dis_lbl) + self.dip(18))
                    .max(self.dip(72));
                let dis_rc = Rect::new(right_edge - dis_w, btn_y, dis_w, btn_h);
                self.draw_btn(
                    hdc,
                    f_small,
                    p,
                    dis_rc,
                    dis_lbl,
                    p.pill_bg,
                    p.muted,
                    HitAction::DismissPackQueue,
                );
                right_edge = dis_rc.left - self.dip(6);

                if counts.failed > 0 && !queue_snap.winget_unavailable {
                    let retry_lbl = tr(lang, "Повторить ошибки", "Retry Failed");
                    let retry_w = (measure_text_width(hdc, f_small, retry_lbl) + self.dip(20))
                        .max(self.dip(108));
                    let retry_rc = Rect::new(right_edge - retry_w, btn_y, retry_w, btn_h);
                    self.draw_btn(
                        hdc,
                        f_small,
                        p,
                        retry_rc,
                        retry_lbl,
                        p.warm,
                        contrasting_ink(p.warm),
                        HitAction::RetryFailedPacks,
                    );
                    right_edge = retry_rc.left - self.dip(8);
                }
            }

            let (hdr_txt, hdr_col) = if queue_snap.winget_unavailable {
                (
                    format!("⚠ {}", dream_suite::winget_unavailable_banner(lang)),
                    p.coral,
                )
            } else if let Some(cur) = queue_snap.current_installing() {
                (
                    format!(
                        "{} {}...",
                        tr(lang, "Установка", "Installing"),
                        cur.name
                    ),
                    p.accent,
                )
            } else if queue_snap.running {
                (
                    tr(
                        lang,
                        "Подготовка очереди установки WinGet...",
                        "Preparing WinGet install queue...",
                    )
                    .to_string(),
                    p.accent,
                )
            } else if counts.failed > 0 {
                (
                    tr(
                        lang,
                        "Очередь пакетов завершена с ошибками",
                        "Pack install queue finished with errors",
                    )
                    .to_string(),
                    p.warm,
                )
            } else {
                (
                    tr(
                        lang,
                        "Очередь пакетов успешно завершена",
                        "Pack install queue completed",
                    )
                    .to_string(),
                    p.green,
                )
            };
            draw_text(
                hdc,
                f_sub,
                hdr_col,
                &hdr_txt,
                Rect::new(
                    q_rc.left + qip,
                    q_rc.top + self.dip(7),
                    (right_edge - q_rc.left - qip - self.dip(6)).max(120),
                    self.dip(24),
                ),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );

            if counts.total > 0 {
                let bar_y = q_rc.top + self.dip(36);
                let bar_h = self.dip(9).max(6);
                let bar_w = (q_rc.width() - qip * 2).max(80);
                let bar_rc = Rect::new(q_rc.left + qip, bar_y, bar_w, bar_h);
                draw_round_box(hdc, bar_rc, p.track, p.border, bar_h);

                let ok_frac = counts.resolved_ok() as f32 / counts.total as f32;
                let ok_w = ((bar_w as f32 * ok_frac).round() as i32).clamp(0, bar_w);
                if ok_w >= 4 {
                    let fill_col = if queue_snap.running { p.accent } else { p.green };
                    draw_round_box(
                        hdc,
                        Rect::new(bar_rc.left, bar_rc.top, ok_w, bar_h),
                        fill_col,
                        fill_col,
                        bar_h,
                    );
                }
                if counts.failed > 0 {
                    let fail_frac = counts.failed as f32 / counts.total as f32;
                    let fail_w = ((bar_w as f32 * fail_frac).round() as i32)
                        .clamp(4, (bar_w - ok_w).max(0));
                    if fail_w >= 4 && ok_w + fail_w <= bar_w {
                        draw_round_box(
                            hdc,
                            Rect::new(bar_rc.left + ok_w, bar_rc.top, fail_w, bar_h),
                            p.coral,
                            p.coral,
                            bar_h,
                        );
                    }
                }

                let mut sub_line = if is_ru {
                    format!(
                        "Установлено: {} · Уже было: {} · Ошибок: {}  ({}/{})",
                        counts.done,
                        counts.skipped,
                        counts.failed,
                        counts.resolved_ok(),
                        counts.total
                    )
                } else {
                    format!(
                        "Installed: {} · Already installed: {} · Failed: {}  ({}/{})",
                        counts.done,
                        counts.skipped,
                        counts.failed,
                        counts.resolved_ok(),
                        counts.total
                    )
                };
                if let Some((fname, ferr)) = queue_snap.first_failure_summary() {
                    sub_line.push_str(&format!("  ·  {fname}: {ferr}"));
                }
                draw_text(
                    hdc,
                    f_small,
                    if counts.failed > 0 { p.warm } else { p.muted },
                    &sub_line,
                    Rect::new(q_rc.left + qip, q_rc.top + self.dip(50), bar_w, self.dip(20)),
                    DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                );
            }
            list_top = q_rc.bottom + gap;
        }

        // 4. Scrollable Rich Dream Suite App Cards
        let has_confirm = matches!(self.confirm, Some(ConfirmAction::DreamSuiteAction { .. }));
        let foot_h = if has_confirm { self.dip(44) } else { 0 };
        let tbl_h = (area.bottom - list_top - foot_h - if has_confirm { gap } else { 0 }).max(140);
        let tbl_rc = Rect::new(area.left, list_top, area.width(), tbl_h);
        let tbl_rad = self.card_radius(10);
        draw_round_box(hdc, tbl_rc, p.surface, p.border, tbl_rad);

        let th_h = self.dip(28);
        draw_clipped_table_header(hdc, tbl_rc, th_h, tbl_rad, p.surface_alt, p.border);

        let sb_gutter = self.dip(14);
        let inner_w = tbl_rc.width() - sb_gutter;
        let hdr_right_lbl = tr(
            lang,
            "Рейтинг · Лицензия · Размер · Действие",
            "Rating · License · Size · Action",
        );
        let hdr_right_w = measure_text_width(hdc, f_small, hdr_right_lbl) + self.dip(12);
        let hdr_left_txt = if let Some(pack) = self.suite_pack {
            pack.subtitle(is_ru)
        } else {
            tr(
                lang,
                "Единый каталог RustWin OS · проверенные официальные пакеты WinGet",
                "Unified RustWin OS Catalog · verified official WinGet packages",
            )
        };
        draw_text(
            hdc,
            f_small,
            p.muted,
            hdr_left_txt,
            Rect::new(
                tbl_rc.left + self.dip(14),
                tbl_rc.top,
                (inner_w - hdr_right_w - self.dip(28)).max(120),
                th_h,
            ),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        draw_text(
            hdc,
            f_small,
            p.muted,
            hdr_right_lbl,
            Rect::new(
                tbl_rc.left + inner_w - hdr_right_w - self.dip(8),
                tbl_rc.top,
                hdr_right_w,
                th_h,
            ),
            DT_RIGHT | DT_VCENTER | DT_SINGLELINE,
        );

        let row_h = self.dip(84);
        let vis = ((tbl_h - th_h - self.dip(4)) / row_h).max(1) as usize;
        self.last_suite_vis_rows = vis;
        let max_sc = filtered.len().saturating_sub(vis);
        if self.suite_scroll > max_sc {
            self.suite_scroll = max_sc;
        }

        if filtered.is_empty() {
            draw_text(
                hdc,
                f_body,
                p.muted,
                tr(
                    lang,
                    "Ничего не найдено в каталоге Dream Suite",
                    "No matching Dream Suite apps",
                ),
                Rect::new(
                    tbl_rc.left + self.dip(16),
                    tbl_rc.top + th_h + self.dip(16),
                    inner_w,
                    self.dip(24),
                ),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE,
            );
        } else {
            let w_act = self.dip(108);
            let x_act = tbl_rc.left + inner_w - w_act - self.dip(8);

            for (vr, &idx) in filtered.iter().skip(self.suite_scroll).take(vis).enumerate() {
                let app = &dream_suite::SUITE_CATALOG[idx];
                let ry = tbl_rc.top + th_h + self.dip(2) + vr as i32 * row_h;
                let rrc = Rect::new(
                    tbl_rc.left + self.dip(4),
                    ry,
                    inner_w - self.dip(6),
                    row_h - self.dip(2),
                );
                let hov = rrc.contains(self.hover_pt.0, self.hover_pt.1);
                if hov {
                    draw_round_box(hdc, rrc, p.hover, p.hover, self.dip(6));
                } else if vr % 2 == 1 {
                    fill_solid(hdc, rrc, p.surface_alt);
                }

                let installed = self.installed_catalog_ids.contains(app.id);
                let q_status = queue_snap.item_status(app.id);
                let is_installing = self.suite_busy_id == Some(app.id)
                    || matches!(q_status, Some(dream_suite::PackItemStatus::Installing));
                let is_queued = matches!(q_status, Some(dream_suite::PackItemStatus::Pending));

                let content_left = tbl_rc.left + self.dip(14);
                let content_right = x_act - self.dip(12);

                // ---- Line 1: Right-anchored Est Size + License + Recommendation (1/5..5/5) badges ----
                let pill_h = self.dip(20);
                let line1_y = ry + self.dip(6);
                let size_str = dream_suite::format_est_size(app.est_mb, is_ru);
                let size_w = (measure_text_width(hdc, f_mono_s, &size_str) + self.dip(14))
                    .max(self.dip(56));
                let size_rc = Rect::new(content_right - size_w, line1_y, size_w, pill_h);
                draw_round_box(hdc, size_rc, p.track, p.border, self.dip(5));
                draw_text(
                    hdc,
                    f_mono_s,
                    p.text,
                    &size_str,
                    size_rc,
                    DT_CENTER | DT_VCENTER | DT_SINGLELINE,
                );

                let lic_is_proprietary = app.license.starts_with("Proprietary")
                    || app.license.eq_ignore_ascii_case("Freeware");
                let lic_col = if lic_is_proprietary { p.warm } else { p.green };
                let lic_w = (measure_text_width(hdc, f_mono_s, app.license) + self.dip(14))
                    .clamp(self.dip(48), self.dip(156));
                let lic_rc = Rect::new(size_rc.left - self.dip(6) - lic_w, line1_y, lic_w, pill_h);
                draw_round_box(hdc, lic_rc, p.track, lic_col, self.dip(5));
                draw_text(
                    hdc,
                    f_mono_s,
                    lic_col,
                    app.license,
                    Rect::new(lic_rc.left + self.dip(4), lic_rc.top, lic_rc.width() - self.dip(8), pill_h),
                    DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                );

                let rec_lbl = app.recommendation_label(is_ru);
                let (rec_bg, rec_bd, rec_fg) = recommendation_badge_colors(app.recommendation, p);
                let rec_w = (measure_text_width(hdc, f_mono_s, rec_lbl) + self.dip(14))
                    .clamp(self.dip(78), self.dip(136));
                let rec_rc = Rect::new(lic_rc.left - self.dip(6) - rec_w, line1_y, rec_w, pill_h);
                draw_round_box(hdc, rec_rc, rec_bg, rec_bd, self.dip(5));
                draw_text(
                    hdc,
                    f_mono_s,
                    rec_fg,
                    rec_lbl,
                    Rect::new(rec_rc.left + self.dip(4), rec_rc.top, rec_rc.width() - self.dip(8), pill_h),
                    DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                );

                // ---- Line 1: Left-to-right Name + INSTALLED + Smart Incumbent badge + Replaces badge ----
                let left_limit = rec_rc.left - self.dip(10);
                let mut lx = content_left;

                let inst_lbl = tr(lang, "УСТАНОВЛЕНО", "INSTALLED");
                let inst_w = if installed {
                    measure_text_width(hdc, f_mono_s, inst_lbl) + self.dip(14)
                } else {
                    0
                };
                let name_nat_w = measure_text_width(hdc, f_sub, app.name) + self.dip(6);
                let name_max_w = (left_limit - lx - if installed { inst_w + self.dip(8) } else { 0 })
                    .max(self.dip(90));
                let name_w = name_nat_w.min(name_max_w);
                draw_text(
                    hdc,
                    f_sub,
                    if installed { p.green } else { p.text },
                    app.name,
                    Rect::new(lx, line1_y, name_w, pill_h),
                    DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                );
                lx += name_w + self.dip(6);

                if installed && lx + inst_w <= left_limit {
                    let inst_rc = Rect::new(lx, line1_y, inst_w, pill_h);
                    draw_round_box(hdc, inst_rc, p.selected, p.green, self.dip(5));
                    draw_text(
                        hdc,
                        f_mono_s,
                        p.green,
                        inst_lbl,
                        inst_rc,
                        DT_CENTER | DT_VCENTER | DT_SINGLELINE,
                    );
                    lx += inst_w + self.dip(6);
                }

                // Smart MS Office / Adobe / WinRAR / VS incumbent advice pill
                let advice_pill = match app.incumbent_advice(&self.paid_incumbents) {
                    rustwin_vram::suite_catalog::IncumbentAdvice::OptionalMigration { incumbent } => {
                        let txt = if is_ru {
                            format!("Есть {incumbent} · по желанию")
                        } else {
                            format!("Has {incumbent} · optional")
                        };
                        Some((txt, p.safety_info_bg, p.border, p.safety_info_fg))
                    }
                    rustwin_vram::suite_catalog::IncumbentAdvice::RecommendedDefault { missing } => {
                        let txt = if is_ru {
                            format!("Нет {missing} · рекомендуем")
                        } else {
                            format!("No {missing} · recommended")
                        };
                        Some((txt, p.safety_green_bg, p.safety_green_fg, p.safety_green_fg))
                    }
                    rustwin_vram::suite_catalog::IncumbentAdvice::None => None,
                };
                if let Some((adv_txt, adv_bg, adv_bd, adv_fg)) = advice_pill {
                    let adv_rem = left_limit - lx;
                    if adv_rem >= self.dip(96) {
                        let adv_w = (measure_text_width(hdc, f_small, &adv_txt) + self.dip(14))
                            .min(adv_rem);
                        let adv_rc = Rect::new(lx, line1_y, adv_w, pill_h);
                        draw_round_box(hdc, adv_rc, adv_bg, adv_bd, self.dip(5));
                        draw_text(
                            hdc,
                            f_small,
                            adv_fg,
                            &adv_txt,
                            Rect::new(adv_rc.left + self.dip(6), adv_rc.top, (adv_rc.width() - self.dip(12)).max(24), pill_h),
                            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                        );
                        lx += adv_w + self.dip(6);
                    }
                }

                let rep_rem = left_limit - lx;
                if rep_rem >= self.dip(84) {
                    let rep_txt = format!(
                        "{} {}",
                        tr(lang, "вместо", "replaces"),
                        app.replaces_localized(is_ru)
                    );
                    let rep_w = (measure_text_width(hdc, f_small, &rep_txt) + self.dip(14))
                        .min(rep_rem);
                    let rep_rc = Rect::new(lx, line1_y, rep_w, pill_h);
                    draw_round_box(hdc, rep_rc, p.track, p.border, self.dip(5));
                    draw_text(
                        hdc,
                        f_small,
                        p.cyan,
                        &rep_txt,
                        Rect::new(rep_rc.left + self.dip(6), rep_rc.top, rep_rc.width() - self.dip(12), pill_h),
                        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                    );
                }

                // ---- Line 2: Clear plain-language "Для чего" description (2-line generous wrapped height) ----
                let desc_w = (content_right - content_left).max(self.dip(120));
                let desc_line = format!(
                    "{}: {}",
                    tr(lang, "Для чего", "What it's for"),
                    app.desc(is_ru)
                );
                draw_text_wrapped(
                    hdc,
                    f_small,
                    p.text_secondary,
                    &desc_line,
                    Rect::new(content_left, ry + self.dip(29), desc_w, self.dip(33)),
                );

                // ---- Line 3: Amber ⚠ warning note OR quiet WinGet package ID / Pack tag ----
                if let Some(warn) = app.warn(is_ru) {
                    let warn_line = format!("⚠ {warn}");
                    draw_text(
                        hdc,
                        f_small,
                        p.warm,
                        &warn_line,
                        Rect::new(content_left, ry + self.dip(63), desc_w, self.dip(17)),
                        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                    );
                } else {
                    let meta_line = if self.suite_pack.is_none() {
                        format!(
                            "WinGet: {}  ·  {}",
                            app.winget_id,
                            dream_suite::pack_pill_label(Some(app.pack), lang)
                        )
                    } else {
                        format!("WinGet: {}", app.winget_id)
                    };
                    draw_text(
                        hdc,
                        f_mono_s,
                        p.muted,
                        &meta_line,
                        Rect::new(content_left, ry + self.dip(63), desc_w, self.dip(17)),
                        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                    );
                }

                // ---- Right Column: 1-Click Install / Uninstall Button ----
                let btn_rc = Rect::new(
                    x_act,
                    ry + (row_h - self.dip(30)) / 2,
                    w_act,
                    self.dip(30),
                );
                let (btn_lbl, btn_bg, btn_fg) = if is_installing {
                    ("WinGet...", p.track, p.accent)
                } else if is_queued {
                    (tr(lang, "В очереди", "Queued"), p.track, p.muted)
                } else if installed {
                    (tr(lang, "Удалить", "Uninstall"), p.pill_bg, p.coral)
                } else {
                    (
                        tr(lang, "Установить", "Install"),
                        p.accent,
                        contrasting_ink(p.accent),
                    )
                };
                self.draw_btn(
                    hdc,
                    f_small,
                    p,
                    btn_rc,
                    btn_lbl,
                    btn_bg,
                    btn_fg,
                    HitAction::RequestSuiteAction(app.id, !installed),
                );
            }
        }

        let sb_track = Rect::new(
            tbl_rc.right - self.dip(10),
            tbl_rc.top + th_h + self.dip(6),
            self.dip(5),
            (tbl_h - th_h - self.dip(12)).max(24),
        );
        draw_scrollbar(
            hdc,
            sb_track,
            self.suite_scroll,
            vis,
            filtered.len(),
            p.track,
            p.border,
        );

        if let Some(ConfirmAction::DreamSuiteAction { id, name, install }) = self.confirm.clone() {
            let wg = dream_suite::lookup_catalog_app(id)
                .map_or(id, |a| a.winget_id);
            let prompt = format!(
                "{} {name} ({wg})?",
                if install {
                    tr(lang, "Установить через WinGet:", "Install via WinGet:")
                } else {
                    tr(lang, "Удалить через WinGet:", "Uninstall via WinGet:")
                }
            );
            let act_y = area.bottom - foot_h;
            self.paint_confirm_bar(hdc, p, f_sub, f_small, area, act_y, &prompt);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn paint_apps_modules(
        &mut self,
        hdc: isize,
        canvas: PixelCanvas,
        area: Rect,
        p: &Palette,
        f_title: isize,
        f_sub: isize,
        _f_body: isize,
        f_small: isize,
        f_mono_s: isize,
    ) {
        let lang = self.lang;
        let hdr_h = self.dip(34);
        let ref_w = self.dip(104);
        let ref_rc = Rect::new(area.right - ref_w, area.top + self.dip(2), ref_w, self.dip(30));
        self.draw_btn(
            hdc,
            f_small,
            p,
            ref_rc,
            tr(lang, "Обновить", "Refresh"),
            p.pill_bg,
            p.cyan,
            HitAction::RefreshAll,
        );

        let daemon_ok = self.modules_state.daemon_online
            || self.snap.as_ref().is_some_and(|s| s.ipc_online);
        let badge_txt = if daemon_ok {
            tr(lang, "Фоновая служба: активна", "Background service: active")
        } else {
            tr(lang, "Фоновая служба: не запущена", "Background service: offline")
        };
        let badge_w = (measure_text_width(hdc, f_mono_s, badge_txt) + self.dip(18))
            .min(self.dip(240));
        let badge_rc = Rect::new(
            ref_rc.left - self.dip(8) - badge_w,
            area.top + self.dip(5),
            badge_w,
            self.dip(24),
        );
        let (b_bg, b_fg) = if daemon_ok {
            (p.safety_green_bg, p.safety_green_fg)
        } else {
            (p.safety_amber_bg, p.safety_amber_fg)
        };
        draw_round_box(hdc, badge_rc, b_bg, b_bg, self.dip(6));
        draw_text(
            hdc,
            f_mono_s,
            b_fg,
            badge_txt,
            badge_rc,
            DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );

        let mod_ico_dx = self.draw_win_section_icon(hdc, area.left, area.top, hdr_h, WinStockKind::Application);
        draw_text(
            hdc,
            f_title,
            p.text,
            tr(lang, "Встроенные модули RustWin", "Built-in RustWin Modules"),
            Rect::new(
                area.left + mod_ico_dx,
                area.top,
                (badge_rc.left - area.left - mod_ico_dx - self.dip(10)).max(self.dip(120)),
                hdr_h,
            ),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );

        let ms = self.modules_state.clone();
        let gpu_on = self.autopilot_enabled || ms.gpu_lease_auto_yield;
        let cards = build_builtin_module_cards(&ms, gpu_on, lang);

        let list_top = area.top + hdr_h + self.dip(8);
        let vp_h = (area.bottom - list_top).max(160);
        let cols = if area.width() < self.dip(888) { 1 } else { 2 };
        let gap = self.dip(12);
        let card_h = self.dip(124);
        let rows = (cards.len() as i32 + cols - 1) / cols;
        let total_h = rows * card_h + (rows - 1).max(0) * gap + self.dip(4);
        let max_scroll = (total_h - vp_h).max(0);
        self.modules_max_scroll = max_scroll;
        self.modules_scroll = self.modules_scroll.clamp(0, max_scroll);

        let sb_gutter = if max_scroll > 0 { self.dip(10) } else { 0 };
        let clip_rc = Rect::new(area.left, list_top, (area.width() - sb_gutter).max(200), vp_h);
        let card_w = (clip_rc.width() - gap * (cols - 1)) / cols;

        let clip_rgn = unsafe { CreateRectRgn(clip_rc.left, clip_rc.top, clip_rc.right, clip_rc.bottom) };
        if clip_rgn != 0 {
            unsafe {
                let _ = SelectClipRgn(hdc, clip_rgn);
            }
        }
        let clipped_canvas = canvas.clipped(clip_rc);
        let hits_start = self.hits.len();
        let tips_start = self.tips.len();

        let ip = self.dip(14);
        for (i, card) in cards.into_iter().enumerate() {
            let col = (i as i32) % cols;
            let row = (i as i32) / cols;
            let cx = clip_rc.left + col * (card_w + gap);
            let cy = clip_rc.top - self.modules_scroll + row * (card_h + gap);
            let rc = Rect::new(cx, cy, card_w, card_h);
            let is_active = match card.ctrl {
                ModControl::Toggle(_, on, _) => on,
                ModControl::ActionOnly(_, ok, _, _) => ok,
            };
            self.draw_card_box(hdc, rc, p.surface, p.border, p.specular, 10);

            // Top row: Title + geometric ⓘ icon (left), Switch or Status pill (right)
            let top_y = rc.top + self.dip(12);
            let right_ctrl_w = match card.ctrl {
                ModControl::Toggle(_, _, _) => self.dip(44),
                ModControl::ActionOnly(st_lbl, _, _, _) => {
                    (measure_text_width(hdc, f_mono_s, st_lbl) + self.dip(16)).max(self.dip(68))
                }
            };
            let title_max_w = (rc.width() - ip * 2 - right_ctrl_w - self.dip(28)).max(self.dip(100));
            let title_nat = measure_text_width(hdc, f_sub, card.title).min(title_max_w);
            draw_text(
                hdc,
                f_sub,
                p.text,
                card.title,
                Rect::new(rc.left + ip, top_y, title_nat + self.dip(4), self.dip(22)),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            let _ = self.draw_info_tip_icon(
                hdc,
                clipped_canvas,
                rc.left + ip + title_nat + self.dip(6),
                top_y + self.dip(11),
                card.tip,
                p,
            );

            // Necessity rating badge (color-coded 5/5 База | 4/5 Советуем | 3/5 Полезно)
            let rate_lbl = module_recommendation_label(card.rating, lang);
            let (rate_bg, rate_bd, rate_fg) = recommendation_badge_colors(card.rating, p);
            let rate_w = (measure_text_width(hdc, f_mono_s, rate_lbl) + self.dip(14))
                .clamp(self.dip(76), self.dip(126));

            match card.ctrl {
                ModControl::Toggle(kind, on, open_opt) => {
                    let sw_rc = Rect::new(
                        rc.right - ip - self.dip(42),
                        top_y,
                        self.dip(42),
                        self.dip(24),
                    );
                    draw_toggle_switch(hdc, clipped_canvas, sw_rc, on, true, p, self.dpi);
                    self.hits.push(HitZone {
                        rect: sw_rc,
                        action: HitAction::ToggleModule(kind),
                    });

                    // Plain-language 2-line wrapped "Для чего" description
                    draw_text_wrapped(
                        hdc,
                        f_small,
                        p.text_secondary,
                        card.desc,
                        Rect::new(
                            rc.left + ip,
                            rc.top + self.dip(38),
                            rc.width() - ip * 2,
                            self.dip(44),
                        ),
                    );

                    // Bottom metadata row: necessity badge + shortcut badge + optional Launch button
                    let bot_y = rc.bottom - self.dip(34);
                    let mut left_avail = rc.width() - ip * 2;
                    if let Some((btn_lbl, act)) = open_opt {
                        let bw = (measure_text_width(hdc, f_small, btn_lbl) + self.dip(20))
                            .max(self.dip(76));
                        let brc = Rect::new(rc.right - ip - bw, bot_y, bw, self.dip(24));
                        self.draw_btn(hdc, f_small, p, brc, btn_lbl, p.pill_bg, p.text, act);
                        left_avail = (brc.left - rc.left - ip - self.dip(8)).max(60);
                    }
                    let rate_draw_w = rate_w.min(left_avail);
                    let rate_rc = Rect::new(rc.left + ip, bot_y + self.dip(2), rate_draw_w, self.dip(20));
                    draw_round_box(hdc, rate_rc, rate_bg, rate_bd, self.dip(5));
                    draw_text(
                        hdc,
                        f_mono_s,
                        rate_fg,
                        rate_lbl,
                        Rect::new(rate_rc.left + self.dip(4), rate_rc.top, (rate_rc.width() - self.dip(8)).max(20), rate_rc.height()),
                        DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                    );
                    let sc_avail = (left_avail - rate_draw_w - self.dip(6)).max(0);
                    if sc_avail >= self.dip(44) {
                        let sc_w = (measure_text_width(hdc, f_mono_s, &card.shortcut) + self.dip(14))
                            .min(sc_avail);
                        let sc_rc = Rect::new(rate_rc.right + self.dip(6), bot_y + self.dip(2), sc_w, self.dip(20));
                        draw_round_box(hdc, sc_rc, p.surface_alt, p.border, self.dip(5));
                        draw_text(
                            hdc,
                            f_mono_s,
                            if is_active { p.text_secondary } else { p.muted },
                            &card.shortcut,
                            Rect::new(sc_rc.left + self.dip(4), sc_rc.top, (sc_rc.width() - self.dip(8)).max(20), sc_rc.height()),
                            DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                        );
                    }
                }
                ModControl::ActionOnly(status_lbl, ok, btn_lbl, act) => {
                    let st_rc = Rect::new(
                        rc.right - ip - right_ctrl_w,
                        top_y + self.dip(1),
                        right_ctrl_w,
                        self.dip(20),
                    );
                    let (sbg, sfg) = if ok {
                        (p.safety_green_bg, p.safety_green_fg)
                    } else {
                        (p.safety_amber_bg, p.safety_amber_fg)
                    };
                    draw_round_box(hdc, st_rc, sbg, sbg, self.dip(5));
                    draw_text(
                        hdc,
                        f_mono_s,
                        sfg,
                        status_lbl,
                        st_rc,
                        DT_CENTER | DT_VCENTER | DT_SINGLELINE,
                    );

                    draw_text_wrapped(
                        hdc,
                        f_small,
                        p.text_secondary,
                        card.desc,
                        Rect::new(
                            rc.left + ip,
                            rc.top + self.dip(38),
                            rc.width() - ip * 2,
                            self.dip(44),
                        ),
                    );

                    let bot_y = rc.bottom - self.dip(34);
                    let bw = (measure_text_width(hdc, f_small, btn_lbl) + self.dip(22))
                        .max(self.dip(84));
                    let brc = Rect::new(rc.right - ip - bw, bot_y, bw, self.dip(24));
                    self.draw_btn(hdc, f_small, p, brc, btn_lbl, p.pill_bg, p.accent, act);

                    let left_avail = (brc.left - rc.left - ip - self.dip(8)).max(60);
                    let rate_draw_w = rate_w.min(left_avail);
                    let rate_rc = Rect::new(rc.left + ip, bot_y + self.dip(2), rate_draw_w, self.dip(20));
                    draw_round_box(hdc, rate_rc, rate_bg, rate_bd, self.dip(5));
                    draw_text(
                        hdc,
                        f_mono_s,
                        rate_fg,
                        rate_lbl,
                        Rect::new(rate_rc.left + self.dip(4), rate_rc.top, (rate_rc.width() - self.dip(8)).max(20), rate_rc.height()),
                        DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                    );
                    let sc_avail = (left_avail - rate_draw_w - self.dip(6)).max(0);
                    if sc_avail >= self.dip(44) {
                        let sc_w = (measure_text_width(hdc, f_mono_s, &card.shortcut) + self.dip(14))
                            .min(sc_avail);
                        let sc_rc = Rect::new(rate_rc.right + self.dip(6), bot_y + self.dip(2), sc_w, self.dip(20));
                        draw_round_box(hdc, sc_rc, p.surface_alt, p.border, self.dip(5));
                        draw_text(
                            hdc,
                            f_mono_s,
                            p.muted,
                            &card.shortcut,
                            Rect::new(sc_rc.left + self.dip(4), sc_rc.top, (sc_rc.width() - self.dip(8)).max(20), sc_rc.height()),
                            DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                        );
                    }
                }
            }
        }

        if clip_rgn != 0 {
            unsafe {
                let _ = SelectClipRgn(hdc, 0);
                let _ = DeleteObject(clip_rgn);
            }
        }
        clip_hits_to_rect(&mut self.hits, hits_start, clip_rc);
        clip_tips_to_rect(&mut self.tips, tips_start, clip_rc);

        if max_scroll > 0 {
            let sb_track = Rect::new(
                area.right - self.dip(6),
                clip_rc.top + self.dip(4),
                self.dip(5),
                (clip_rc.height() - self.dip(8)).max(24),
            );
            draw_scrollbar(
                hdc,
                sb_track,
                self.modules_scroll as usize,
                vp_h as usize,
                total_h as usize,
                p.track,
                p.border,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn paint_apps_custom_plugins(
        &mut self,
        hdc: isize,
        canvas: PixelCanvas,
        area: Rect,
        p: &Palette,
        f_title: isize,
        f_sub: isize,
        f_body: isize,
        f_small: isize,
        f_mono_s: isize,
    ) {
        let lang = self.lang;
        let hdr_h = self.dip(34);
        let ref_w = self.dip(100);
        let ref_rc = Rect::new(area.right - ref_w, area.top + self.dip(2), ref_w, self.dip(30));
        self.draw_btn(
            hdc,
            f_small,
            p,
            ref_rc,
            tr(lang, "Обновить", "Refresh"),
            p.pill_bg,
            p.cyan,
            HitAction::RefreshCustomPlugins,
        );

        let is_elevated_blocked = matches!(
            self.custom_plugins,
            Some(Ok(rustwin_vram::plugins::PluginCatalogResult::DisabledElevated))
        );
        let folder_lbl = tr(lang, "+ Папка плагинов", "+ Plugins Folder");
        let folder_w = (measure_text_width(hdc, f_small, folder_lbl) + self.dip(22)).max(self.dip(132));
        let folder_rc = Rect::new(
            ref_rc.left - self.dip(8) - folder_w,
            area.top + self.dip(2),
            folder_w,
            self.dip(30),
        );
        let example_lbl = tr(lang, "+ Создать пример", "+ Create Example");
        let example_w = (measure_text_width(hdc, f_small, example_lbl) + self.dip(22)).max(self.dip(132));
        let example_rc = Rect::new(
            folder_rc.left - self.dip(8) - example_w,
            area.top + self.dip(2),
            example_w,
            self.dip(30),
        );
        if !is_elevated_blocked {
            self.draw_btn(
                hdc,
                f_small,
                p,
                example_rc,
                example_lbl,
                p.pill_bg,
                p.accent,
                HitAction::CreateExamplePlugin,
            );
            self.draw_btn(
                hdc,
                f_small,
                p,
                folder_rc,
                folder_lbl,
                p.accent,
                contrasting_ink(p.accent),
                HitAction::OpenPluginsFolder,
            );
        }

        let plug_ico_dx =
            self.draw_win_section_icon(hdc, area.left, area.top, hdr_h, WinStockKind::Application);
        let title = tr(lang, "Встроенные инструменты и свои плагины", "Built-in Tools & Custom Plugins");
        let title_limit = (if is_elevated_blocked { ref_rc.left } else { example_rc.left })
            - area.left
            - plug_ico_dx
            - self.dip(32);
        let title_w = measure_text_width(hdc, f_title, title).min(title_limit.max(110));
        draw_text(
            hdc,
            f_title,
            p.text,
            title,
            Rect::new(area.left + plug_ico_dx, area.top, title_w + self.dip(4), hdr_h),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        let _ = self.draw_info_tip_icon(
            hdc,
            canvas,
            area.left + plug_ico_dx + title_w + self.dip(8),
            area.top + hdr_h / 2,
            TipKey::CustomPlugins,
            p,
        );

        let body_top = area.top + hdr_h + self.dip(10);
        let body_h = (area.bottom - body_top).max(160);
        let body_rc = Rect::new(area.left, body_top, area.width(), body_h);

        let snapshot = self.custom_plugins.clone();

        // Compute unified scrollable content height:
        // Section 1 (always visible & scrollable, even when elevated): 8 Built-in RustWin Core Tools
        // Section 2 (directly below): Custom %LOCALAPPDATA%\RustWin\plugins\*.toml
        let sec_hdr_h = self.dip(26);
        let gap = self.dip(10);
        let core_cols = if body_rc.width() < self.dip(860) { 1 } else { 2 };
        let core_card_h = self.dip(116);
        let core_rows = (CORE_RUSTWIN_TOOLS.len() as i32 + core_cols - 1) / core_cols;
        let core_grid_h = core_rows * core_card_h + (core_rows - 1).max(0) * gap;
        let sec1_h = sec_hdr_h + self.dip(6) + core_grid_h;

        let custom_card_h = self.dip(112);
        let sec2_body_h = match &snapshot {
            None => self.dip(68),
            Some(Err(_)) => self.dip(92),
            Some(Ok(rustwin_vram::plugins::PluginCatalogResult::DisabledElevated)) => self.dip(96),
            Some(Ok(rustwin_vram::plugins::PluginCatalogResult::Ready { plugins, .. })) => {
                if plugins.is_empty() {
                    self.dip(132)
                } else {
                    plugins.len() as i32 * custom_card_h + (plugins.len() as i32 - 1).max(0) * gap
                }
            }
        };
        let sec_gap = self.dip(16);
        let sec2_h = sec_hdr_h + self.dip(6) + sec2_body_h;
        let total_h = sec1_h + sec_gap + sec2_h + self.dip(6);
        let max_scroll = (total_h - body_h).max(0);
        self.custom_plugins_max_scroll = max_scroll;
        self.custom_plugins_scroll = self.custom_plugins_scroll.clamp(0, max_scroll);

        let sb_gutter = if max_scroll > 0 { self.dip(10) } else { 0 };
        let clip_rc = Rect::new(body_rc.left, body_rc.top, (body_rc.width() - sb_gutter).max(200), body_h);
        let clip_rgn = unsafe { CreateRectRgn(clip_rc.left, clip_rc.top, clip_rc.right, clip_rc.bottom) };
        if clip_rgn != 0 {
            unsafe {
                let _ = SelectClipRgn(hdc, clip_rgn);
            }
        }
        let clipped_canvas = canvas.clipped(clip_rc);
        let hits_start = self.hits.len();
        let ip = self.dip(14);
        let mut cursor_y = clip_rc.top - self.custom_plugins_scroll;

        // ---- Section 1: Built-in RustWin Tools (Included by Default) ----
        let sec1_title = tr(
            lang,
            "Встроенные инструменты RustWin (в комплекте по умолчанию)",
            "Built-in RustWin Tools (Included by Default)",
        );
        let sec1_meta = format!("8 · 0.0 MiB VRAM · v{}", env!("CARGO_PKG_VERSION"));
        let sec1_meta_w = measure_text_width(hdc, f_mono_s, &sec1_meta) + self.dip(8);
        draw_text(
            hdc,
            f_sub,
            p.accent,
            sec1_title,
            Rect::new(clip_rc.left, cursor_y, (clip_rc.width() - sec1_meta_w - self.dip(10)).max(120), sec_hdr_h),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        draw_text(
            hdc,
            f_mono_s,
            p.muted,
            &sec1_meta,
            Rect::new(clip_rc.right - sec1_meta_w, cursor_y, sec1_meta_w, sec_hdr_h),
            DT_RIGHT | DT_VCENTER | DT_SINGLELINE,
        );
        cursor_y += sec_hdr_h + self.dip(6);

        let core_card_w = (clip_rc.width() - gap * (core_cols - 1)) / core_cols;
        let builtin_badge = tr(lang, "Встроено · 5/5", "Built-in · 5/5");
        let lic_badge = "Apache-2.0";
        let builtin_w = (measure_text_width(hdc, f_mono_s, builtin_badge) + self.dip(12)).max(self.dip(88));
        let lic_w = (measure_text_width(hdc, f_mono_s, lic_badge) + self.dip(12)).max(self.dip(66));

        for (i, spec) in CORE_RUSTWIN_TOOLS.iter().enumerate() {
            let col = (i as i32) % core_cols;
            let row = (i as i32) / core_cols;
            let cx = clip_rc.left + col * (core_card_w + gap);
            let cy = cursor_y + row * (core_card_h + gap);
            let rc = Rect::new(cx, cy, core_card_w, core_card_h);
            self.draw_card_box(hdc, rc, p.surface, p.border, p.specular, 10);

            let top_y = rc.top + self.dip(10);
            let lic_rc = Rect::new(rc.right - ip - lic_w, top_y, lic_w, self.dip(20));
            draw_round_box(hdc, lic_rc, p.track, p.border, self.dip(5));
            draw_text(hdc, f_mono_s, p.muted, lic_badge, lic_rc, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

            let bi_rc = Rect::new(lic_rc.left - self.dip(6) - builtin_w, top_y, builtin_w, self.dip(20));
            draw_round_box(hdc, bi_rc, p.safety_green_bg, p.safety_green_fg, self.dip(5));
            draw_text(
                hdc,
                f_mono_s,
                p.safety_green_fg,
                builtin_badge,
                bi_rc,
                DT_CENTER | DT_VCENTER | DT_SINGLELINE,
            );

            let name = tr(lang, spec.name_ru, spec.name_en);
            let title_w_avail = (bi_rc.left - rc.left - ip - self.dip(8)).max(self.dip(90));
            draw_text(
                hdc,
                f_sub,
                p.text,
                name,
                Rect::new(rc.left + ip, top_y, title_w_avail, self.dip(20)),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );

            // Plain-language "для чего это" wrapped description
            let desc = tr(lang, spec.desc_ru, spec.desc_en);
            draw_text_wrapped(
                hdc,
                f_small,
                p.text_secondary,
                desc,
                Rect::new(
                    rc.left + ip,
                    rc.top + self.dip(35),
                    rc.width() - ip * 2,
                    self.dip(40),
                ),
            );

            // Bottom row: executable pill (left) + 1-click Open/Check button (right)
            let bot_y = rc.bottom - self.dip(34);
            let btn_lbl = tr(lang, spec.btn_ru, spec.btn_en);
            let bw = (measure_text_width(hdc, f_small, btn_lbl) + self.dip(22)).max(self.dip(84));
            let brc = Rect::new(rc.right - ip - bw, bot_y, bw, self.dip(24));
            self.draw_btn(hdc, f_small, p, brc, btn_lbl, p.pill_bg, p.accent, core_tool_action(spec));

            let exe_avail = (brc.left - rc.left - ip - self.dip(8)).max(56);
            let exe_w = (measure_text_width(hdc, f_mono_s, spec.exe) + self.dip(14)).min(exe_avail);
            let exe_rc = Rect::new(rc.left + ip, bot_y + self.dip(2), exe_w, self.dip(20));
            draw_round_box(hdc, exe_rc, p.surface_alt, p.border, self.dip(5));
            draw_text(
                hdc,
                f_mono_s,
                p.cyan,
                spec.exe,
                Rect::new(exe_rc.left + self.dip(4), exe_rc.top, (exe_rc.width() - self.dip(8)).max(20), exe_rc.height()),
                DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
        }

        cursor_y += core_grid_h + sec_gap;

        // ---- Section 2: Custom User Plugins (%LOCALAPPDATA%\RustWin\plugins\*.toml) ----
        let sec2_title = tr(lang, "Пользовательские плагины (.toml)", "Custom Local Plugins (.toml)");
        let sec2_hint = r"%LOCALAPPDATA%\RustWin\plugins";
        let sec2_hint_w = measure_text_width(hdc, f_mono_s, sec2_hint) + self.dip(8);
        draw_text(
            hdc,
            f_sub,
            p.text,
            sec2_title,
            Rect::new(clip_rc.left, cursor_y, (clip_rc.width() - sec2_hint_w - self.dip(10)).max(120), sec_hdr_h),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        draw_text(
            hdc,
            f_mono_s,
            p.muted,
            sec2_hint,
            Rect::new(clip_rc.right - sec2_hint_w, cursor_y, sec2_hint_w, sec_hdr_h),
            DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        cursor_y += sec_hdr_h + self.dip(6);

        match snapshot {
            None => {
                let st_rc = Rect::new(clip_rc.left, cursor_y, clip_rc.width(), self.dip(68));
                draw_round_box(hdc, st_rc, p.surface, p.border, self.dip(10));
                draw_text(
                    hdc,
                    f_body,
                    p.muted,
                    if self.custom_plugins_loading {
                        tr(lang, "Сканирование папки плагинов...", "Scanning custom plugins folder...")
                    } else {
                        tr(lang, "Нажмите «Обновить» для загрузки плагинов", "Click Refresh to load local plugins")
                    },
                    Rect::new(st_rc.left + self.dip(18), st_rc.top + self.dip(20), st_rc.width() - self.dip(36), self.dip(28)),
                    DT_LEFT | DT_VCENTER | DT_SINGLELINE,
                );
            }
            Some(Err(err)) => {
                let err_rc = Rect::new(clip_rc.left, cursor_y, clip_rc.width(), self.dip(92));
                draw_round_box(hdc, err_rc, p.surface, p.coral, self.dip(10));
                draw_text_wrapped(
                    hdc,
                    f_body,
                    p.coral,
                    &err,
                    Rect::new(err_rc.left + self.dip(18), err_rc.top + self.dip(18), err_rc.width() - self.dip(36), self.dip(60)),
                );
            }
            Some(Ok(rustwin_vram::plugins::PluginCatalogResult::DisabledElevated)) => {
                let notice_rc = Rect::new(clip_rc.left, cursor_y, clip_rc.width(), self.dip(96));
                draw_round_box(hdc, notice_rc, p.safety_amber_bg, p.warm, self.dip(10));
                draw_text(
                    hdc,
                    f_sub,
                    p.safety_amber_fg,
                    tr(
                        lang,
                        "Пользовательские плагины отключены в режиме администратора (безопасность)",
                        "Custom plugins are disabled in Administrator mode (security policy)",
                    ),
                    Rect::new(notice_rc.left + self.dip(16), notice_rc.top + self.dip(14), notice_rc.width() - self.dip(32), self.dip(24)),
                    DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                );
                draw_text_wrapped(
                    hdc,
                    f_small,
                    p.text_secondary,
                    tr(
                        lang,
                        "Встроенные инструменты RustWin выше работают всегда. Чтобы одобрять и запускать свои .toml плагины из %LOCALAPPDATA%\\RustWin\\plugins, запустите Hub от обычного пользователя (без UAC).",
                        "Built-in RustWin tools above stay available anytime. To approve and launch custom .toml plugins from %LOCALAPPDATA%\\RustWin\\plugins, run Hub as a standard user (Medium IL).",
                    ),
                    Rect::new(notice_rc.left + self.dip(16), notice_rc.top + self.dip(42), notice_rc.width() - self.dip(32), self.dip(44)),
                );
            }
            Some(Ok(rustwin_vram::plugins::PluginCatalogResult::Ready { plugins_dir, plugins })) => {
                if plugins.is_empty() {
                    let empty_rc = Rect::new(clip_rc.left, cursor_y, clip_rc.width(), self.dip(132));
                    draw_round_box(hdc, empty_rc, p.surface, p.border, self.dip(10));
                    draw_text(
                        hdc,
                        f_sub,
                        p.text,
                        tr(lang, "Свои плагины ещё не добавлены", "No custom plugins installed yet"),
                        Rect::new(empty_rc.left + self.dip(16), empty_rc.top + self.dip(14), empty_rc.width() - self.dip(32), self.dip(24)),
                        DT_LEFT | DT_VCENTER | DT_SINGLELINE,
                    );
                    let dir_line = format!(
                        "{}: {}",
                        tr(lang, "Папка", "Folder"),
                        plugins_dir.display()
                    );
                    draw_text(
                        hdc,
                        f_mono_s,
                        p.cyan,
                        &dir_line,
                        Rect::new(empty_rc.left + self.dip(16), empty_rc.top + self.dip(44), empty_rc.width() - self.dip(32), self.dip(20)),
                        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                    );
                    draw_text_wrapped(
                        hdc,
                        f_small,
                        p.muted,
                        tr(
                            lang,
                            "Поместите декларативный файл .toml (schema = \"rustwin-plugin/1\", id, name, version, category, description, [launch] exe + args). Новые и изменённые файлы всегда выключены до вашего явного одобрения.",
                            "Drop a declarative .toml manifest (schema = \"rustwin-plugin/1\", id, name, version, category, description, [launch] exe + args). New or modified files stay OFF until explicitly approved.",
                        ),
                        Rect::new(empty_rc.left + self.dip(16), empty_rc.top + self.dip(70), empty_rc.width() - self.dip(32), self.dip(48)),
                    );
                } else {
                    for (idx, pl) in plugins.iter().enumerate() {
                        let cy = cursor_y + idx as i32 * (custom_card_h + gap);
                        let rc = Rect::new(clip_rc.left, cy, clip_rc.width(), custom_card_h);
                        let valid = pl.invalid_reason.is_none();
                        let can_launch = valid && pl.approved;
                        let border_col = if !valid {
                            p.coral
                        } else if pl.approved {
                            p.border
                        } else {
                            p.warm
                        };
                        draw_round_box(hdc, rc, p.surface, border_col, self.dip(10));

                        // Right side: Consent Toggle Switch + Launch button
                        let launch_w = self.dip(104);
                        let launch_rc = Rect::new(
                            rc.right - ip - launch_w,
                            rc.bottom - self.dip(36),
                            launch_w,
                            self.dip(26),
                        );
                        if can_launch {
                            self.draw_btn(
                                hdc,
                                f_small,
                                p,
                                launch_rc,
                                tr(lang, "Запустить", "Launch"),
                                p.accent,
                                contrasting_ink(p.accent),
                                HitAction::LaunchCustomPlugin(idx),
                            );
                        } else {
                            draw_round_box(hdc, launch_rc, p.track, p.border, self.dip(8));
                            draw_text(
                                hdc,
                                f_small,
                                p.muted,
                                tr(lang, "Запустить", "Launch"),
                                launch_rc,
                                DT_CENTER | DT_VCENTER | DT_SINGLELINE,
                            );
                        }

                        let sw_rc = Rect::new(
                            rc.right - ip - self.dip(42),
                            rc.top + self.dip(12),
                            self.dip(42),
                            self.dip(24),
                        );
                        draw_toggle_switch(hdc, clipped_canvas, sw_rc, pl.approved && valid, valid, p, self.dpi);
                        if valid {
                            self.hits.push(HitZone {
                                rect: sw_rc,
                                action: HitAction::TogglePluginApproval(idx),
                            });
                        }
                        let consent_lbl = if !valid {
                            tr(lang, "Заблокирован", "Blocked")
                        } else if pl.approved {
                            tr(lang, "Одобрен", "Approved")
                        } else {
                            tr(lang, "Требует одобрения", "Needs approval")
                        };
                        let cl_w = (measure_text_width(hdc, f_mono_s, consent_lbl) + self.dip(14)).max(self.dip(76));
                        let cl_rc = Rect::new(sw_rc.left - self.dip(8) - cl_w, rc.top + self.dip(14), cl_w, self.dip(20));
                        let (cbg, cfg) = if !valid {
                            (p.safety_red_bg, p.safety_red_fg)
                        } else if pl.approved {
                            (p.safety_green_bg, p.safety_green_fg)
                        } else {
                            (p.safety_amber_bg, p.safety_amber_fg)
                        };
                        draw_round_box(hdc, cl_rc, cbg, cbg, self.dip(5));
                        draw_text(hdc, f_mono_s, cfg, consent_lbl, cl_rc, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

                        // Left side: Name + version + category, Description, Exact command (`exe args`) or invalid reason
                        let title_line = format!("{}  v{}  ·  {}", pl.name, pl.version, pl.category);
                        draw_text(
                            hdc,
                            f_sub,
                            p.text,
                            &title_line,
                            Rect::new(rc.left + ip, rc.top + self.dip(12), (cl_rc.left - rc.left - ip - self.dip(10)).max(120), self.dip(22)),
                            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                        );
                        draw_text(
                            hdc,
                            f_small,
                            p.muted,
                            &pl.description,
                            Rect::new(rc.left + ip, rc.top + self.dip(38), rc.width() - ip * 2, self.dip(20)),
                            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                        );
                        let cmd_str = if let Some(ref reason) = pl.invalid_reason {
                            format!("{}: {reason}", tr(lang, "Ошибка проверки", "Validation error"))
                        } else if pl.args.is_empty() {
                            format!(
                                "{}  ·  SHA-256 {}",
                                pl.exe.display(),
                                &pl.sha256[..pl.sha256.len().min(12)]
                            )
                        } else {
                            format!(
                                "{} {}  ·  SHA-256 {}",
                                pl.exe.display(),
                                pl.args.join(" "),
                                &pl.sha256[..pl.sha256.len().min(12)]
                            )
                        };
                        draw_text(
                            hdc,
                            f_mono_s,
                            if valid { p.text_secondary } else { p.coral },
                            &cmd_str,
                            Rect::new(
                                rc.left + ip,
                                rc.bottom - self.dip(34),
                                (launch_rc.left - rc.left - ip - self.dip(10)).max(120),
                                self.dip(22),
                            ),
                            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                        );
                    }
                }
            }
        }

        if clip_rgn != 0 {
            unsafe {
                let _ = SelectClipRgn(hdc, 0);
                let _ = DeleteObject(clip_rgn);
            }
        }
        clip_hits_to_rect(&mut self.hits, hits_start, clip_rc);

        if max_scroll > 0 {
            let sb_track = Rect::new(
                area.right - self.dip(6),
                clip_rc.top + self.dip(4),
                self.dip(5),
                (clip_rc.height() - self.dip(8)).max(24),
            );
            draw_scrollbar(
                hdc,
                sb_track,
                self.custom_plugins_scroll as usize,
                body_h as usize,
                total_h as usize,
                p.track,
                p.border,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn paint_notifications(
        &mut self,
        hdc: isize,
        area: Rect,
        p: &Palette,
        f_title: isize,
        f_sub: isize,
        f_body: isize,
        f_small: isize,
        f_mono_s: isize,
    ) {
        let lang = self.lang;
        let gap = self.dip(10);
        let ip = self.dip(16);

        // 1. Top Control Card (DND, Global Sounds, Filter, Unmute All, Refresh, Windows Settings fallback)
        let top_h = self.dip(98);
        let top_rc = Rect::new(area.left, area.top, area.width(), top_h);
        draw_round_box(hdc, top_rc, p.surface, p.border, self.dip(12));
        draw_top_specular(hdc, top_rc, p.specular, self.dip(12));

        let muted_cnt = self
            .notifs
            .apps
            .iter()
            .filter(|a| !a.enabled || !a.sound_enabled)
            .count();
        let hdr_title = format!(
            "{} · {} {} · {} {}",
            tr(lang, "Уведомления", "Notifications"),
            self.notifs.apps.len(),
            tr(lang, "прил.", "apps"),
            muted_cnt,
            tr(lang, "без звука/выкл", "muted/off")
        );
        let win_w = self.dip(106);
        let win_rc = Rect::new(top_rc.right - ip - win_w, top_rc.top + self.dip(10), win_w, self.dip(28));
        self.draw_btn(
            hdc,
            f_mono_s,
            p,
            win_rc,
            "Windows ↗",
            p.track,
            p.muted,
            HitAction::OpenWindowsNotifs,
        );
        draw_text(
            hdc,
            f_title,
            p.text,
            &hdr_title,
            Rect::new(
                top_rc.left + ip,
                top_rc.top + self.dip(10),
                (win_rc.left - top_rc.left - ip - self.dip(12)).max(160),
                self.dip(26),
            ),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );

        let ctl_y = top_rc.top + self.dip(48);
        let ctl_h = self.dip(36);
        let dnd_active = self.settings.dnd_on || !self.notifs.banners_enabled;
        let dnd_lbl = if dnd_active {
            tr(lang, "Не беспокоить: ВКЛ", "Do Not Disturb: ON")
        } else {
            tr(lang, "Не беспокоить: ВЫКЛ", "Do Not Disturb: OFF")
        };
        let snd_lbl = if self.notifs.global_sound {
            tr(lang, "Звуки: ВКЛ", "Sounds: ON")
        } else {
            tr(lang, "Звуки: ВЫКЛ", "Sounds: OFF")
        };
        let flt_lbl = if self.notifs_muted_only {
            tr(lang, "Без звука ✓", "Muted ✓")
        } else {
            tr(lang, "Без звука", "Muted")
        };
        let sys_lbl = if self.notifs_show_system {
            tr(lang, "Системные ✓", "System ✓")
        } else {
            tr(lang, "Системные", "System")
        };
        let unm_lbl = tr(lang, "Включить все", "Unmute All");
        let ref_lbl = tr(lang, "Обновить", "Refresh");

        // Measure all 6 toolbar buttons dynamically so every single button fits cleanly at 880 DIP in RU & EN
        let ctl_specs: [(&str, u32, u32, HitAction); 6] = [
            (
                dnd_lbl,
                if dnd_active { p.violet } else { p.pill_bg },
                if dnd_active { contrasting_ink(p.violet) } else { p.text },
                HitAction::ToggleNotifGlobalBanners,
            ),
            (
                snd_lbl,
                if self.notifs.global_sound { p.pill_bg } else { p.coral },
                if self.notifs.global_sound { p.green } else { contrasting_ink(p.coral) },
                HitAction::ToggleNotifGlobalSound,
            ),
            (
                flt_lbl,
                if self.notifs_muted_only { p.selected } else { p.pill_bg },
                if self.notifs_muted_only { p.accent } else { p.text },
                HitAction::ToggleNotifFilterMuted,
            ),
            (
                sys_lbl,
                if self.notifs_show_system { p.selected } else { p.pill_bg },
                if self.notifs_show_system { p.accent } else { p.muted },
                HitAction::ToggleNotifShowSystem,
            ),
            (unm_lbl, p.pill_bg, p.cyan, HitAction::UnmuteAllNotifs),
            (ref_lbl, p.pill_bg, p.text, HitAction::RefreshNotifs),
        ];
        let btn_gap = self.dip(6);
        let avail_bar_w = (top_rc.width() - ip * 2 - btn_gap * 5).max(self.dip(360));
        let desired_ws: [i32; 6] = ctl_specs.each_ref().map(|(lbl, _, _, _)| {
            (measure_text_width(hdc, f_small, lbl) + self.dip(22)).max(self.dip(72))
        });
        let total_desired: i32 = desired_ws.iter().sum();
        let final_ws: [i32; 6] = if total_desired <= avail_bar_w {
            desired_ws
        } else {
            let mut scaled = [0i32; 6];
            let mut sum_s = 0i32;
            for i in 0..6 {
                let w = ((i64::from(desired_ws[i]) * i64::from(avail_bar_w))
                    / i64::from(total_desired.max(1))) as i32;
                scaled[i] = w.max(self.dip(52));
                sum_s += scaled[i];
            }
            if sum_s > avail_bar_w {
                scaled[0] = (scaled[0] - (sum_s - avail_bar_w)).max(self.dip(60));
            }
            scaled
        };
        let mut bx = top_rc.left + ip;
        for (i, (lbl, bg, fg, action)) in ctl_specs.into_iter().enumerate() {
            let bw = final_ws[i];
            let rc = if i == 5 && total_desired <= avail_bar_w {
                Rect::new(top_rc.right - ip - bw, ctl_y, bw, ctl_h)
            } else {
                Rect::new(bx, ctl_y, bw, ctl_h)
            };
            self.draw_btn(hdc, f_small, p, rc, lbl, bg, fg, action);
            bx += bw + btn_gap;
        }

        // 2. Search Bar Row
        let sb_y = top_rc.bottom + gap;
        let sb_h = self.dip(34);
        let search_w = self.dip(380).min((area.width() * 52) / 100);
        let search_rc = Rect::new(area.left, sb_y, search_w, sb_h);
        if self.search_focused {
            draw_round_box_stroke(hdc, search_rc, p.track, p.accent, self.dip(8), self.dip(2).max(2));
        } else {
            draw_round_box(
                hdc,
                search_rc,
                p.track,
                if self.notifs_search.is_empty() { p.border } else { p.accent },
                self.dip(8),
            );
        }
        let ph = if self.notifs_search.is_empty() {
            let base = tr(
                lang,
                "Поиск приложения уведомлений (имя или AppId) · Ctrl+F...",
                "Filter notification senders (name or AppId) · Ctrl+F...",
            );
            if self.search_focused {
                format!("| {base}")
            } else {
                base.to_string()
            }
        } else if self.search_focused {
            format!("{}|", self.notifs_search)
        } else {
            self.notifs_search.clone()
        };
        draw_text(
            hdc,
            f_body,
            if self.notifs_search.is_empty() { p.muted } else { p.text },
            &ph,
            Rect::new(search_rc.left + self.dip(10), sb_y, search_rc.width() - self.dip(16), sb_h),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        self.hits.push(HitZone {
            rect: search_rc,
            action: HitAction::FocusSearch,
        });

        let filtered = self.filtered_notif_indices();
        let hidden_sys = if !self.notifs_show_system {
            self.notifs
                .apps
                .iter()
                .filter(|a| notifs::is_system_toast_app(&a.app_id))
                .count()
        } else {
            0
        };
        let cnt_txt = if hidden_sys > 0 {
            format!(
                "{}: {} / {} ({} {})",
                tr(lang, "Показано", "Showing"),
                filtered.len(),
                self.notifs.apps.len().saturating_sub(hidden_sys),
                tr(lang, "скрыто систем.:", "system hidden:"),
                hidden_sys
            )
        } else {
            format!(
                "{}: {} / {}",
                tr(lang, "Показано", "Showing"),
                filtered.len(),
                self.notifs.apps.len()
            )
        };
        draw_text(
            hdc,
            f_small,
            p.muted,
            &cnt_txt,
            Rect::new(search_rc.right + self.dip(12), sb_y, (area.right - search_rc.right - self.dip(12)).max(80), sb_h),
            DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );

        // 3. Scrollable Per-App Notification Senders Table
        let tbl_top = sb_y + sb_h + gap;
        let tbl_h = (area.bottom - tbl_top).max(120);
        let tbl_rc = Rect::new(area.left, tbl_top, area.width(), tbl_h);
        let tbl_rad = self.card_radius(10);
        draw_round_box(hdc, tbl_rc, p.surface, p.border, tbl_rad);

        let th_h = self.dip(30);
        draw_clipped_table_header(hdc, tbl_rc, th_h, tbl_rad, p.surface_alt, p.border);

        let sb_gutter = self.dip(14);
        let inner_w = tbl_rc.width() - sb_gutter;
        let w_snd = self.dip(122);
        let w_en = self.dip(142);
        let x_snd = tbl_rc.left + inner_w - w_snd - self.dip(12);
        let x_en = x_snd - w_en - self.dip(10);
        let name_w = (x_en - tbl_rc.left - self.dip(22)).max(self.dip(180));

        draw_text(
            hdc,
            f_small,
            p.muted,
            tr(lang, "Приложение (HKCU Notifications)", "Application (HKCU Notifications)"),
            Rect::new(tbl_rc.left + self.dip(14), tbl_rc.top, name_w, th_h),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );
        draw_text(
            hdc,
            f_small,
            p.muted,
            tr(lang, "Уведомления", "Notifications"),
            Rect::new(x_en, tbl_rc.top, w_en, th_h),
            DT_CENTER | DT_VCENTER | DT_SINGLELINE,
        );
        draw_text(
            hdc,
            f_small,
            p.muted,
            tr(lang, "Звук", "Sound"),
            Rect::new(x_snd, tbl_rc.top, w_snd, th_h),
            DT_CENTER | DT_VCENTER | DT_SINGLELINE,
        );

        let row_h = self.dip(46);
        let vis = ((tbl_h - th_h - self.dip(4)) / row_h).max(1) as usize;
        self.last_notifs_vis_rows = vis;
        let max_sc = filtered.len().saturating_sub(vis);
        if self.notifs_scroll > max_sc {
            self.notifs_scroll = max_sc;
        }

        if filtered.is_empty() {
            let msg = if self.notifs_loading {
                tr(lang, "Чтение параметров уведомлений HKCU...", "Reading HKCU notification settings...")
            } else {
                tr(lang, "Нет приложений по текущему фильтру", "No notification senders match filter")
            };
            draw_text(
                hdc,
                f_body,
                p.muted,
                msg,
                Rect::new(tbl_rc.left + self.dip(16), tbl_rc.top + th_h + self.dip(16), tbl_rc.width() - self.dip(32), self.dip(28)),
                DT_CENTER | DT_VCENTER | DT_SINGLELINE,
            );
        } else {
            let rows: Vec<notifs::NotifAppRow> = filtered
                .iter()
                .skip(self.notifs_scroll)
                .take(vis)
                .filter_map(|&idx| self.notifs.apps.get(idx).cloned())
                .collect();
            for (vi, row) in rows.iter().enumerate() {
                let ry = tbl_rc.top + th_h + self.dip(2) + vi as i32 * row_h;
                let rrc = Rect::new(
                    tbl_rc.left + self.dip(4),
                    ry,
                    inner_w - self.dip(6),
                    row_h - self.dip(2),
                );
                let hov = rrc.contains(self.hover_pt.0, self.hover_pt.1);
                if hov {
                    draw_round_box(hdc, rrc, p.hover, p.hover, self.dip(6));
                } else if vi % 2 == 1 {
                    fill_solid(hdc, rrc, p.surface_alt);
                }

                // Status dot + Name + AppId
                let dot = Rect::new(tbl_rc.left + self.dip(14), ry + (row_h - self.dip(8)) / 2, self.dip(8), self.dip(8));
                let dot_col = if !row.enabled {
                    p.coral
                } else if !row.sound_enabled {
                    p.warm
                } else {
                    p.green
                };
                draw_round_box(hdc, dot, dot_col, dot_col, self.dip(4));

                let tx = dot.right + self.dip(10);
                let tw = (x_en - tx - self.dip(8)).max(self.dip(120));
                draw_text(
                    hdc,
                    f_sub,
                    if row.enabled { p.text } else { p.muted },
                    &row.display_name,
                    Rect::new(tx, ry + self.dip(4), tw, self.dip(20)),
                    DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                );
                draw_text(
                    hdc,
                    f_mono_s,
                    p.muted,
                    &row.app_id,
                    Rect::new(tx, ry + self.dip(24), tw, self.dip(16)),
                    DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                );

                // Per-row Notifications ON/OFF pill (targeted by stable app_id!)
                let pill_h = self.dip(28);
                let py = ry + (row_h - pill_h) / 2;
                let en_rc = Rect::new(x_en + self.dip(6), py, w_en - self.dip(12), pill_h);
                self.draw_btn(
                    hdc,
                    f_small,
                    p,
                    en_rc,
                    if row.enabled {
                        tr(lang, "Увед: ВКЛ", "Banners: ON")
                    } else {
                        tr(lang, "Увед: ВЫКЛ", "Banners: OFF")
                    },
                    if row.enabled { p.selected } else { p.track },
                    if row.enabled { p.green } else { p.coral },
                    HitAction::ToggleNotifAppEnabled(row.app_id.clone()),
                );

                // Per-row Sound ON/OFF pill (targeted by stable app_id!)
                let snd_rc = Rect::new(x_snd + self.dip(6), py, w_snd - self.dip(12), pill_h);
                let snd_lbl = if row.sound_enabled {
                    if row.has_custom_sound {
                        tr(lang, "Звук: СВОЙ", "Sound: CUST")
                    } else {
                        tr(lang, "Звук: ВКЛ", "Sound: ON")
                    }
                } else {
                    tr(lang, "Звук: ВЫКЛ", "Sound: OFF")
                };
                self.draw_btn(
                    hdc,
                    f_small,
                    p,
                    snd_rc,
                    snd_lbl,
                    if row.sound_enabled { p.pill_bg } else { p.track },
                    if row.sound_enabled { p.cyan } else { p.warm },
                    HitAction::ToggleNotifAppSound(row.app_id.clone()),
                );
            }
        }

        let sb_track = Rect::new(
            tbl_rc.right - self.dip(10),
            tbl_rc.top + th_h + self.dip(6),
            self.dip(5),
            (tbl_h - th_h - self.dip(12)).max(24),
        );
        draw_scrollbar(
            hdc,
            sb_track,
            self.notifs_scroll,
            vis,
            filtered.len(),
            p.track,
            p.border,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn paint_settings(
        &mut self,
        hdc: isize,
        canvas: PixelCanvas,
        area: Rect,
        p: &Palette,
        _f_title: isize,
        f_sub: isize,
        f_body: isize,
        f_small: isize,
        f_mono_s: isize,
    ) {
        let lang = self.lang;
        let gap = self.dip(12);
        let ip = self.dip(14);
        let single_col = area.width() < self.dip(888);

        let has_hz_confirm = self.pending_hz_confirm.is_some();
        let has_cli_err = self.display_cli_error.is_some();
        let show_night_slider = !self.settings.hdr_active && self.settings.night_on;
        let ac_exe = self.snap.as_ref().and_then(|s| s.anti_cheat_paused_by.clone());
        let ac_banner_h = if ac_exe.is_some() { self.dip(30) } else { 0 };
        let ac_banner_extra = if ac_banner_h > 0 { ac_banner_h + gap } else { 0 };

        // Calculate natural card heights for responsive 2x2 Bento grid (1-col below 888 DIP)
        let c1_h = self.dip(224)
            + if show_night_slider { self.dip(44) } else { 0 }
            + if has_cli_err { self.dip(30) } else { 0 };
        let c2_h = self.dip(244);
        let c3_h = self.dip(240) + if has_hz_confirm { self.dip(42) } else { 0 };
        let c4_h = self.dip(292);
        let bot_h = self.dip(48);

        let row1_h = c1_h.max(c2_h);
        let row2_h = c3_h.max(c4_h);
        let total_nat_h = ac_banner_extra
            + if single_col {
                c1_h + gap + c2_h + gap + c3_h + gap + c4_h + gap + bot_h + self.dip(4)
            } else {
                row1_h + gap + row2_h + gap + bot_h + self.dip(4)
            };

        let reboot_confirm_h = if matches!(self.confirm, Some(ConfirmAction::RebootPc)) {
            self.dip(48)
        } else {
            0
        };
        let vp_h = (area.height() - reboot_confirm_h).max(160);
        let max_scroll = (total_nat_h - vp_h).max(0);
        self.settings_max_scroll = max_scroll;
        self.settings_scroll = self.settings_scroll.clamp(0, max_scroll);

        let sb_gutter = if max_scroll > 0 { self.dip(10) } else { 0 };
        let clip_rc = Rect::new(area.left, area.top, (area.width() - sb_gutter).max(200), vp_h);
        let scrolled_top = area.top - self.settings_scroll;

        let clip_rgn = unsafe { CreateRectRgn(clip_rc.left, clip_rc.top, clip_rc.right, clip_rc.bottom) };
        if clip_rgn != 0 {
            unsafe {
                let _ = SelectClipRgn(hdc, clip_rgn);
            }
        }
        self.paint_clip = Some(clip_rc);
        let clipped_canvas = canvas.clipped(clip_rc);
        let hits_start = self.hits.len();
        let tips_start = self.tips.len();

        if let Some(ref exe) = ac_exe {
            let ac_rc = Rect::new(clip_rc.left, scrolled_top, clip_rc.width(), ac_banner_h);
            draw_round_box(hdc, ac_rc, p.safety_amber_bg, p.warm, self.dip(8));
            let ac_msg = format_anti_cheat_banner(exe, lang);
            draw_text(
                hdc,
                f_small,
                p.safety_amber_fg,
                &ac_msg,
                Rect::new(
                    ac_rc.left + self.dip(12),
                    ac_rc.top,
                    (ac_rc.width() - self.dip(24)).max(80),
                    ac_banner_h,
                ),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
        }
        let cards_top = scrolled_top + ac_banner_extra;

        let (rc1, rc2, rc3, rc4, rc_bot) = if single_col {
            let w = clip_rc.width();
            let r1 = Rect::new(clip_rc.left, cards_top, w, c1_h);
            let r2 = Rect::new(clip_rc.left, r1.bottom + gap, w, c2_h);
            let r3 = Rect::new(clip_rc.left, r2.bottom + gap, w, c3_h);
            let r4 = Rect::new(clip_rc.left, r3.bottom + gap, w, c4_h);
            let rb = Rect::new(clip_rc.left, r4.bottom + gap, w, bot_h);
            (r1, r2, r3, r4, rb)
        } else {
            let col_w = (clip_rc.width() - gap) / 2;
            let lx = clip_rc.left;
            let rx = clip_rc.left + col_w + gap;
            let r1 = Rect::new(lx, cards_top, col_w, row1_h);
            let r2 = Rect::new(rx, cards_top, col_w, row1_h);
            let y2 = cards_top + row1_h + gap;
            let r3 = Rect::new(lx, y2, col_w, row2_h);
            let r4 = Rect::new(rx, y2, col_w, row2_h);
            let rb = Rect::new(lx, y2 + row2_h + gap, clip_rc.width(), bot_h);
            (r1, r2, r3, r4, rb)
        };

        // =====================================================================
        // CARD 1 (Top-Left): «Экран и звук» / Display & Audio
        // =====================================================================
        self.draw_card_box(hdc, rc1, p.surface, p.border, p.specular, 10);
        let mut y = rc1.top + self.dip(12);
        let c1_dx = self.draw_win_section_icon(hdc, rc1.left + ip, y, self.dip(22), WinStockKind::Audio);
        draw_text(
            hdc,
            f_sub,
            p.text,
            tr(lang, "Экран и звук", "Display & Audio"),
            Rect::new(rc1.left + ip + c1_dx, y, (rc1.width() - ip * 2 - c1_dx).max(80), self.dip(22)),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        y += self.dip(28);

        // 1.1 Volume (44 DIP sleek slider row + inline Mute button + ⓘ)
        y = self.paint_settings_slider(
            hdc,
            clipped_canvas,
            p,
            f_body,
            f_small,
            f_mono_s,
            rc1.left + ip,
            y,
            rc1.width() - ip * 2,
            tr(lang, "Громкость", "Volume"),
            self.settings.volume_pct,
            if self.settings.muted { p.muted } else { p.accent },
            SliderKind::Volume,
            true,
            Some(self.settings.muted),
            TipKey::Volume,
        );

        // 1.2 Brightness (honestly muted when unsupported + ⓘ)
        let br_ok = self.settings.brightness_supported;
        y = self.paint_settings_slider(
            hdc,
            clipped_canvas,
            p,
            f_body,
            f_small,
            f_mono_s,
            rc1.left + ip,
            y,
            rc1.width() - ip * 2,
            tr(lang, "Яркость монитора", "Display Brightness"),
            if br_ok { self.settings.brightness_pct } else { 0 },
            if br_ok { p.accent } else { p.muted },
            SliderKind::Brightness,
            br_ok,
            None,
            TipKey::Brightness,
        );

        // 1.3 Night Light row (40×22 pill toggle, honestly disabled when HDR active + ⓘ)
        let row_h = self.dip(34);
        let hdr = self.settings.hdr_active;
        let nl_sw_rc = Rect::new(rc1.right - ip - self.dip(42), y + self.dip(5), self.dip(42), self.dip(24));
        draw_toggle_switch(
            hdc,
            clipped_canvas,
            nl_sw_rc,
            self.settings.night_on && !hdr,
            !hdr,
            p,
            self.dpi,
        );
        if !hdr {
            self.hits.push(HitZone {
                rect: nl_sw_rc,
                action: HitAction::ToggleNight,
            });
        }
        let nl_title = tr(lang, "Ночной свет", "Night Light");
        let nl_tw = measure_text_width(hdc, f_body, nl_title);
        draw_text(
            hdc,
            f_body,
            if hdr { p.muted } else { p.text },
            nl_title,
            Rect::new(rc1.left + ip, y, nl_tw + self.dip(4), row_h),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );
        let after_nl = self.draw_info_tip_icon(
            hdc,
            clipped_canvas,
            rc1.left + ip + nl_tw + self.dip(6),
            y + row_h / 2,
            TipKey::NightLight,
            p,
        );
        let nl_state_txt = if hdr {
            tr(lang, "Отключён (активен HDR)", "Disabled (HDR active)").to_string()
        } else if self.settings.night_on {
            let k = rustwin_vram::paths::night_strength_to_kelvin(self.settings.night_strength);
            format!("{}% · {k}K", self.settings.night_strength)
        } else {
            tr(lang, "Выключен (6500K)", "Off (6500K)").to_string()
        };
        if nl_sw_rc.left - after_nl > self.dip(60) {
            draw_text(
                hdc,
                f_small,
                if hdr { p.warm } else { p.muted },
                &nl_state_txt,
                Rect::new(
                    after_nl + self.dip(6),
                    y,
                    nl_sw_rc.left - after_nl - self.dip(14),
                    row_h,
                ),
                DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
        }
        y += row_h + self.dip(4);

        if show_night_slider {
            y = self.paint_settings_slider(
                hdc,
                clipped_canvas,
                p,
                f_small,
                f_small,
                f_mono_s,
                rc1.left + ip,
                y,
                rc1.width() - ip * 2,
                tr(lang, "Тёплость экрана", "Warmth strength"),
                self.settings.night_strength,
                p.warm,
                SliderKind::NightStrength,
                true,
                None,
                TipKey::NightLight,
            );
        }

        // 1.4 Do Not Disturb row (40×22 pill toggle + ⓘ)
        let dnd_sw_rc = Rect::new(rc1.right - ip - self.dip(42), y + self.dip(5), self.dip(42), self.dip(24));
        draw_toggle_switch(hdc, clipped_canvas, dnd_sw_rc, self.settings.dnd_on, true, p, self.dpi);
        self.hits.push(HitZone {
            rect: dnd_sw_rc,
            action: HitAction::ToggleDnd,
        });
        let dnd_title = tr(lang, "Не беспокоить", "Do Not Disturb");
        let dnd_tw = measure_text_width(hdc, f_body, dnd_title);
        draw_text(
            hdc,
            f_body,
            p.text,
            dnd_title,
            Rect::new(rc1.left + ip, y, dnd_tw + self.dip(4), row_h),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );
        let after_dnd = self.draw_info_tip_icon(
            hdc,
            clipped_canvas,
            rc1.left + ip + dnd_tw + self.dip(6),
            y + row_h / 2,
            TipKey::Dnd,
            p,
        );
        let dnd_status = if self.settings.dnd_on {
            tr(lang, "Уведомления скрыты", "Notifications silenced")
        } else {
            tr(lang, "Уведомления включены", "Notifications active")
        };
        if dnd_sw_rc.left - after_dnd > self.dip(60) {
            draw_text(
                hdc,
                f_small,
                p.muted,
                dnd_status,
                Rect::new(
                    after_dnd + self.dip(6),
                    y,
                    dnd_sw_rc.left - after_dnd - self.dip(14),
                    row_h,
                ),
                DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
        }
        y += row_h + self.dip(4);

        if let Some(ref err_msg) = self.display_cli_error {
            let err_rc = Rect::new(rc1.left + ip, y, rc1.width() - ip * 2, self.dip(24));
            draw_round_box(hdc, err_rc, p.safety_red_bg, p.coral, self.dip(6));
            draw_text(
                hdc,
                f_small,
                p.safety_red_fg,
                err_msg,
                Rect::new(err_rc.left + self.dip(8), err_rc.top, err_rc.width() - self.dip(16), err_rc.height()),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
        }

        // =====================================================================
        // CARD 2 (Top-Right): «Режим работы ПК» / PC Mode + Inline VRAM Autopilot Switch
        // =====================================================================
        self.draw_card_box(hdc, rc2, p.surface, p.border, p.specular, 10);
        let mut ry = rc2.top + self.dip(12);
        let c2_dx =
            self.draw_win_section_icon(hdc, rc2.left + ip, ry, self.dip(22), WinStockKind::DesktopPc);
        draw_text(
            hdc,
            f_sub,
            p.text,
            tr(lang, "Режим работы ПК", "PC Mode"),
            Rect::new(rc2.left + ip + c2_dx, ry, (rc2.width() - ip * 2 - c2_dx).max(80), self.dip(22)),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        ry += self.dip(28);

        let modes = [
            (
                "workstation",
                tr(lang, "Работа", "Workstation"),
                tr(lang, "Плавный интерфейс · сбалансир.", "Smooth UI · Balanced power"),
                TipKey::ProfileWorkstation,
            ),
            (
                "gaming",
                tr(lang, "Игры", "Gaming"),
                tr(lang, "Макс. FPS · тишина · автопилот", "Max FPS · DND · VRAM autopilot"),
                TipKey::ProfileGaming,
            ),
            (
                "compute",
                tr(lang, "Локальный ИИ", "Local AI"),
                tr(lang, "Вся видеопамять моделям", "Full VRAM for AI models"),
                TipKey::ProfileCompute,
            ),
            (
                "stock",
                tr(lang, "Стандарт Windows", "Windows Default"),
                tr(lang, "Обычные настройки без твиков", "Standard Windows, no tweaks"),
                TipKey::ProfileStock,
            ),
        ];
        let tile_gap = self.dip(8);
        let bw = (rc2.width() - ip * 2 - tile_gap) / 2;
        let bh = self.dip(62);
        for (i, (id, title, desc, tip_key)) in modes.iter().enumerate() {
            let col = (i % 2) as i32;
            let row = (i / 2) as i32;
            let mrc = Rect::new(
                rc2.left + ip + col * (bw + tile_gap),
                ry + row * (bh + tile_gap),
                bw,
                bh,
            );
            let active = self.settings.os_mode.eq_ignore_ascii_case(id);
            let hov = mrc.contains(self.hover_pt.0, self.hover_pt.1);
            let mode_rad = self.card_radius(9);
            if active {
                draw_round_box_stroke(hdc, mrc, p.selected, p.accent, mode_rad, self.dip(2).max(2));
            } else {
                draw_round_box(
                    hdc,
                    mrc,
                    if hov { p.hover } else { p.surface_alt },
                    if hov { p.accent } else { p.border },
                    mode_rad,
                );
            }
            draw_text(
                hdc,
                f_sub,
                if active { p.accent } else { p.text },
                title,
                Rect::new(mrc.left + self.dip(12), mrc.top + self.dip(10), mrc.width() - self.dip(22), self.dip(20)),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            draw_text(
                hdc,
                f_small,
                p.muted,
                desc,
                Rect::new(mrc.left + self.dip(12), mrc.top + self.dip(33), mrc.width() - self.dip(22), self.dip(18)),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            self.hits.push(HitZone {
                rect: mrc,
                action: HitAction::SetMode(id),
            });
            self.tips.push(TipZone {
                rect: mrc,
                key: *tip_key,
                is_icon: false,
            });
        }
        ry += (bh + tile_gap) * 2 + self.dip(6);

        // Inline VRAM Autopilot row with real 40×22 toggle switch + geometric ⓘ
        let ap_box = Rect::new(rc2.left + ip, ry, rc2.width() - ip * 2, self.dip(46));
        draw_round_box(hdc, ap_box, p.surface_alt, p.border, self.card_radius(8));
        let ap_sw_rc = Rect::new(
            ap_box.right - self.dip(12) - self.dip(42),
            ap_box.top + (ap_box.height() - self.dip(24)) / 2,
            self.dip(42),
            self.dip(24),
        );
        draw_toggle_switch(hdc, clipped_canvas, ap_sw_rc, self.autopilot_enabled, true, p, self.dpi);
        self.hits.push(HitZone {
            rect: ap_sw_rc,
            action: HitAction::ToggleAutopilot,
        });
        let ap_title = tr(lang, "Автопилот видеопамяти", "VRAM Autopilot");
        let ap_tw = measure_text_width(hdc, f_sub, ap_title);
        draw_text(
            hdc,
            f_sub,
            p.text,
            ap_title,
            Rect::new(ap_box.left + self.dip(12), ap_box.top + self.dip(5), ap_tw + self.dip(4), self.dip(18)),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );
        let _ = self.draw_info_tip_icon(
            hdc,
            clipped_canvas,
            ap_box.left + self.dip(12) + ap_tw + self.dip(6),
            ap_box.top + self.dip(14),
            TipKey::VramAutopilot,
            p,
        );
        let ap_sub = if self.autopilot_enabled {
            tr(lang, "Активен · просит локальный ИИ уступить VRAM играм", "Active · yields local AI VRAM to games")
        } else {
            tr(lang, "Выключен · видеопамять управляется вручную", "Off · VRAM managed manually")
        };
        draw_text(
            hdc,
            f_small,
            p.muted,
            ap_sub,
            Rect::new(
                ap_box.left + self.dip(12),
                ap_box.top + self.dip(24),
                (ap_sw_rc.left - ap_box.left - self.dip(20)).max(80),
                self.dip(17),
            ),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );

        // =====================================================================
        // CARD 3 (Bottom-Left): «Монитор и видеокарта» + Power Plan + DNS
        // =====================================================================
        self.draw_card_box(hdc, rc3, p.surface, p.border, p.specular, 10);
        let mut gy = rc3.top + self.dip(12);
        let nv_btn_w = self.dip(116);
        let nv_btn_rc = Rect::new(rc3.right - ip - nv_btn_w, gy, nv_btn_w, self.dip(24));
        self.draw_btn(
            hdc,
            f_mono_s,
            p,
            nv_btn_rc,
            "NVIDIA App ↗",
            p.pill_bg,
            p.text,
            HitAction::OpenNvidiaApp,
        );
        let gpu_title = if let Some(ref sn) = self.snap {
            let short = sn
                .vram_adapter
                .replace("NVIDIA GeForce ", "")
                .replace("AMD Radeon ", "");
            format!("{} · {short}", tr(lang, "Монитор и видеокарта", "Display & GPU"))
        } else {
            tr(lang, "Монитор и видеокарта", "Display & GPU").to_string()
        };
        let c3_dx =
            self.draw_win_section_icon(hdc, rc3.left + ip, gy, self.dip(22), WinStockKind::DesktopPc);
        draw_text(
            hdc,
            f_sub,
            p.text,
            &gpu_title,
            Rect::new(
                rc3.left + ip + c3_dx,
                gy,
                (nv_btn_rc.left - rc3.left - ip - c3_dx - self.dip(8)).max(80),
                self.dip(22),
            ),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        gy += self.dip(26);

        // Live NVML telemetry line
        let telem_line = if let Some(ref sn) = self.snap {
            let mut parts: Vec<String> = Vec::with_capacity(5);
            parts.push(format!(
                "VRAM {:.1}/{:.1} {}",
                sn.vram_used_mb / 1024.0,
                sn.vram_total_mb / 1024.0,
                tr(lang, "ГБ", "GB")
            ));
            if let Some(t) = sn.gpu_temp_c {
                parts.push(format!("{t}°C"));
            }
            if let Some(pw) = sn.gpu_power_w {
                if let Some(lim) = sn.gpu_power_limit_w {
                    parts.push(format!("{pw:.0}/{lim:.0}W"));
                } else {
                    parts.push(format!("{pw:.0}W"));
                }
            }
            if let Some(gfx) = sn.gpu_gfx_mhz {
                if let Some(mem) = sn.gpu_mem_mhz {
                    parts.push(format!("{gfx}/{mem} MHz"));
                } else {
                    parts.push(format!("{gfx} MHz"));
                }
            }
            if let Some(ref ps) = sn.gpu_pstate {
                parts.push(ps.clone());
            }
            parts.join(" · ")
        } else {
            tr(lang, "Телеметрия GPU загружается...", "Loading GPU telemetry...").into()
        };
        draw_text(
            hdc,
            f_mono_s,
            p.text_secondary,
            &telem_line,
            Rect::new(rc3.left + ip, gy, rc3.width() - ip * 2, self.dip(18)),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        gy += self.dip(24);

        // Refresh rate segmented selector + ⓘ
        let cur_mode = self.settings.display_mode;
        let res_lbl = cur_mode.map_or_else(
            || tr(lang, "Частота:", "Refresh:").to_string(),
            |m| format!("{}×{}:", m.width, m.height),
        );
        let res_w = (measure_text_width(hdc, f_mono_s, &res_lbl) + self.dip(4)).min(self.dip(92));
        draw_text(
            hdc,
            f_mono_s,
            p.muted,
            &res_lbl,
            Rect::new(rc3.left + ip, gy, res_w, self.dip(26)),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );
        let mut hx = self.draw_info_tip_icon(
            hdc,
            clipped_canvas,
            rc3.left + ip + res_w + self.dip(2),
            gy + self.dip(13),
            TipKey::RefreshRate,
            p,
        ) + self.dip(6);
        let avail_hz = self.settings.available_hz.clone();
        let active_hz = cur_mode.map_or(0, |m| m.hz);
        for hz in avail_hz.iter().copied().take(6) {
            let lbl = format!("{hz} Hz");
            let hw = self.dip(56);
            if hx + hw > rc3.right - ip {
                break;
            }
            let hrc = Rect::new(hx, gy, hw, self.dip(26));
            let is_cur = hz == active_hz;
            self.draw_btn(
                hdc,
                f_mono_s,
                p,
                hrc,
                &lbl,
                if is_cur { p.accent } else { p.pill_bg },
                if is_cur { contrasting_ink(p.accent) } else { p.text },
                HitAction::SwitchHz(hz),
            );
            hx += hw + self.dip(5);
        }
        gy += self.dip(34);

        if let Some(ref cfm) = self.pending_hz_confirm {
            let rem = cfm
                .deadline
                .saturating_duration_since(Instant::now())
                .as_secs()
                .max(1);
            let banner_rc = Rect::new(rc3.left + ip, gy, rc3.width() - ip * 2, self.dip(34));
            draw_round_box(hdc, banner_rc, p.selected, p.coral, self.dip(7));
            let rev_w = self.dip(106);
            let keep_w = self.dip(98);
            let keep_rc = Rect::new(banner_rc.right - self.dip(5) - keep_w, banner_rc.top + self.dip(4), keep_w, self.dip(26));
            let rev_rc = Rect::new(keep_rc.left - self.dip(6) - rev_w, banner_rc.top + self.dip(4), rev_w, self.dip(26));
            let msg = format!(
                "{} {} Hz? ({rem}s → {} Hz)",
                tr(lang, "Оставить", "Keep"),
                cfm.target_hz,
                cfm.prev.hz
            );
            draw_text(
                hdc,
                f_small,
                p.text,
                &msg,
                Rect::new(banner_rc.left + self.dip(8), banner_rc.top, (rev_rc.left - banner_rc.left - self.dip(12)).max(60), banner_rc.height()),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            self.draw_btn(hdc, f_mono_s, p, rev_rc, tr(lang, "Откат [Esc]", "Revert [Esc]"), p.coral, contrasting_ink(p.coral), HitAction::RevertHz);
            self.draw_btn(hdc, f_mono_s, p, keep_rc, tr(lang, "Оставить", "Keep"), p.pill_bg, p.green, HitAction::KeepHz);
            gy += self.dip(40);
        }

        // Power Plan (3-segment selector + ⓘ)
        let pp_lbl = tr(lang, "План питания", "Power Plan");
        let pp_tw = measure_text_width(hdc, f_small, pp_lbl);
        draw_text(
            hdc,
            f_small,
            p.muted,
            pp_lbl,
            Rect::new(rc3.left + ip, gy, pp_tw + self.dip(4), self.dip(18)),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );
        let _ = self.draw_info_tip_icon(
            hdc,
            clipped_canvas,
            rc3.left + ip + pp_tw + self.dip(6),
            gy + self.dip(9),
            TipKey::PowerPlan,
            p,
        );
        gy += self.dip(21);
        let p_plans = [
            (subsystems::PowerPlan::Balanced, tr(lang, "Сбалансированный", "Balanced")),
            (subsystems::PowerPlan::HighPerformance, tr(lang, "Высокая", "High Perf")),
            (subsystems::PowerPlan::UltimatePerformance, tr(lang, "Макс.", "Ultimate")),
        ];
        let pw = (rc3.width() - ip * 2 - self.dip(12)) / 3;
        for (i, (plan, lbl)) in p_plans.iter().enumerate() {
            let prc = Rect::new(rc3.left + ip + i as i32 * (pw + self.dip(6)), gy, pw, self.dip(28));
            let active = self.hw_controls.power_plan == *plan;
            self.draw_btn(
                hdc,
                f_small,
                p,
                prc,
                lbl,
                if active { p.selected } else { p.pill_bg },
                if active { p.accent } else { p.text },
                HitAction::SetPowerPlan(*plan),
            );
        }
        gy += self.dip(36);

        // Network IPv4 DNS (3-segment selector + ⓘ)
        let net_hdr = if self.hw_controls.network.adapter_name.is_empty() {
            tr(lang, "IPv4 DNS сети", "Network IPv4 DNS").to_string()
        } else {
            format!(
                "IPv4 DNS · {} ({})",
                self.hw_controls.network.adapter_name,
                self.hw_controls.network.dns_servers
            )
        };
        let net_max_w = (rc3.width() - ip * 2 - self.dip(26)).max(100);
        let net_tw = measure_text_width(hdc, f_small, &net_hdr).min(net_max_w);
        draw_text(
            hdc,
            f_small,
            p.muted,
            &net_hdr,
            Rect::new(rc3.left + ip, gy, net_tw + self.dip(4), self.dip(18)),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        let _ = self.draw_info_tip_icon(
            hdc,
            clipped_canvas,
            rc3.left + ip + net_tw + self.dip(6),
            gy + self.dip(9),
            TipKey::DnsPreset,
            p,
        );
        gy += self.dip(21);
        let dns_presets = [
            (subsystems::DnsPreset::Dhcp, "DHCP"),
            (subsystems::DnsPreset::Cloudflare, "1.1.1.1"),
            (subsystems::DnsPreset::Google, "8.8.8.8"),
        ];
        for (i, (preset, lbl)) in dns_presets.iter().enumerate() {
            let drc = Rect::new(rc3.left + ip + i as i32 * (pw + self.dip(6)), gy, pw, self.dip(28));
            let active = match preset {
                subsystems::DnsPreset::Dhcp => self.hw_controls.network.is_dhcp,
                subsystems::DnsPreset::Cloudflare => self.hw_controls.network.dns_servers.contains("1.1.1.1"),
                subsystems::DnsPreset::Google => self.hw_controls.network.dns_servers.contains("8.8.8.8"),
            };
            self.draw_btn(
                hdc,
                f_mono_s,
                p,
                drc,
                lbl,
                if active { p.selected } else { p.pill_bg },
                if active { p.green } else { p.text },
                HitAction::SetDnsPreset(*preset),
            );
        }

        // =====================================================================
        // CARD 4 (Bottom-Right): «Внешний вид и система» / Appearance & Hotkeys
        // =====================================================================
        self.draw_card_box(hdc, rc4, p.surface, p.border, p.specular, 10);
        let mut ay = rc4.top + self.dip(12);

        // 4.1 3-Way Desktop Look selector (`Familiar` | `Win + All` | `Full RustWin`) + ⓘ
        let c4_dx =
            self.draw_win_section_icon(hdc, rc4.left + ip, ay, self.dip(20), WinStockKind::Application);
        let look_lbl = tr(lang, "Внешний вид Windows", "Windows Desktop Look");
        let look_max_w = (rc4.width() - ip * 2 - c4_dx - self.dip(26)).max(80);
        let look_tw = measure_text_width(hdc, f_sub, look_lbl).min(look_max_w);
        draw_text(
            hdc,
            f_sub,
            p.text,
            look_lbl,
            Rect::new(rc4.left + ip + c4_dx, ay, look_tw + self.dip(4), self.dip(20)),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        let _ = self.draw_info_tip_icon(
            hdc,
            clipped_canvas,
            rc4.left + ip + c4_dx + look_tw + self.dip(6),
            ay + self.dip(10),
            TipKey::DualLook,
            p,
        );
        ay += self.dip(25);

        let look_gap = self.dip(6);
        let look_h = self.dip(66);
        let look_rects = compute_look_button_rects(rc4, ip, ay, look_gap, look_h);
        let look_opts = [
            (
                "classic",
                tr(lang, "Привычный", "Familiar"),
                tr(lang, "Обычный Windows, без виджетов", "Standard taskbar, 0 widgets"),
                TipKey::DualLook,
            ),
            (
                "hybrid",
                tr(lang, "Визуал Win", "Win + All"),
                tr(lang, "Цвета/иконки Win + всё наше", "Windows colors & icons + all RustWin"),
                TipKey::LookHybrid,
            ),
            (
                "full",
                tr(lang, "Полный", "Full RustWin"),
                tr(lang, "Solar Forge + виджеты", "Solar Forge + widgets · Ctrl+Win+Esc"),
                TipKey::DualLook,
            ),
        ];
        for (i, (id, title, sub, tip_key)) in look_opts.iter().enumerate() {
            let lrc = look_rects[i];
            let active = self.settings.look_mode.eq_ignore_ascii_case(id);
            let hov = lrc.contains(self.hover_pt.0, self.hover_pt.1);
            let look_rad = self.card_radius(8);
            if active {
                draw_round_box_stroke(hdc, lrc, p.selected, p.accent, look_rad, self.dip(2).max(2));
            } else {
                draw_round_box(
                    hdc,
                    lrc,
                    if hov { p.hover } else { p.surface_alt },
                    if hov { p.accent } else { p.border },
                    look_rad,
                );
            }
            draw_text(
                hdc,
                f_sub,
                if active { p.accent } else { p.text },
                title,
                Rect::new(
                    lrc.left + self.dip(9),
                    lrc.top + self.dip(5),
                    (lrc.width() - self.dip(16)).max(20),
                    self.dip(18),
                ),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            draw_text_wrapped(
                hdc,
                f_small,
                p.muted,
                sub,
                Rect::new(
                    lrc.left + self.dip(9),
                    lrc.top + self.dip(24),
                    (lrc.width() - self.dip(16)).max(20),
                    (lrc.height() - self.dip(28)).max(16),
                ),
            );
            self.hits.push(HitZone {
                rect: lrc,
                action: HitAction::SetLookMode(id),
            });
            self.tips.push(TipZone {
                rect: lrc,
                key: *tip_key,
                is_icon: false,
            });
        }
        ay += look_h + self.dip(12);

        // 4.2 Compact 6 Theme Color-Swatch Pills + ⓘ
        let th_lbl = tr(lang, "Тема оформления", "Theme");
        let th_tw = measure_text_width(hdc, f_small, th_lbl);
        draw_text(
            hdc,
            f_small,
            p.muted,
            th_lbl,
            Rect::new(rc4.left + ip, ay, th_tw + self.dip(4), self.dip(18)),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );
        let _ = self.draw_info_tip_icon(
            hdc,
            clipped_canvas,
            rc4.left + ip + th_tw + self.dip(6),
            ay + self.dip(9),
            TipKey::ThemePicker,
            p,
        );
        ay += self.dip(22);

        let th_h = self.dip(34);
        let th_gap = self.dip(6);
        let row_w = (rc4.width() - ip * 2 - th_gap * 2) / 3;
        for (i, t) in UiTheme::ALL.iter().enumerate() {
            let col_i = (i % 3) as i32;
            let row_i = (i / 3) as i32;
            let trc = Rect::new(
                rc4.left + ip + col_i * (row_w + th_gap),
                ay + row_i * (th_h + th_gap),
                row_w,
                th_h,
            );
            let active = self.theme == *t;
            let hov = trc.contains(self.hover_pt.0, self.hover_pt.1);
            let tp = t.palette();
            let th_rad = self.card_radius(8);
            if active {
                draw_round_box_stroke(hdc, trc, p.selected, p.accent, th_rad, self.dip(2).max(2));
            } else {
                draw_round_box(
                    hdc,
                    trc,
                    if hov { p.hover } else { p.pill_bg },
                    if hov { p.accent } else { p.border },
                    th_rad,
                );
            }
            let sw_r = self.dip(6).max(5) as f32;
            let sw_cx = (trc.left + self.dip(14)) as f32;
            let sw_cy = (trc.top + th_h / 2) as f32;
            clipped_canvas.draw_circle_aa(sw_cx, sw_cy, sw_r, tp.bg, tp.accent);
            clipped_canvas.draw_circle_aa(sw_cx, sw_cy, (sw_r * 0.48).max(2.5), tp.accent, tp.accent);
            let txt_x = trc.left + self.dip(26);
            draw_text(
                hdc,
                f_small,
                if active { p.text } else { p.text_secondary },
                t.title(),
                Rect::new(txt_x, trc.top, (trc.right - txt_x - self.dip(5)).max(24), th_h),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            self.hits.push(HitZone {
                rect: trc,
                action: HitAction::SetTheme(*t),
            });
        }
        ay += (th_h + th_gap) * 2 + self.dip(10);

        // 4.3 Compact Hotkey Profile Selector + ⓘ
        let hk_lbl = if self.settings.altgr_detected {
            tr(lang, "Горячие клавиши (AltGr → Безопасный)", "Hotkeys (AltGr → Safe)")
        } else {
            tr(lang, "Горячие клавиши", "Global Hotkeys")
        };
        let hk_tw = measure_text_width(hdc, f_small, hk_lbl);
        draw_text(
            hdc,
            f_small,
            p.muted,
            hk_lbl,
            Rect::new(rc4.left + ip, ay, hk_tw + self.dip(4), self.dip(18)),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );
        let _ = self.draw_info_tip_icon(
            hdc,
            clipped_canvas,
            rc4.left + ip + hk_tw + self.dip(6),
            ay + self.dip(9),
            TipKey::HotkeyProfile,
            p,
        );
        ay += self.dip(22);

        let hk_opts = [
            ("auto", tr(lang, "Авто", "Auto")),
            ("safe", tr(lang, "Безопасный", "Safe")),
            ("classic", tr(lang, "Классика", "Classic")),
            ("off", tr(lang, "Выкл", "Off")),
        ];
        let hk_w = (rc4.width() - ip * 2 - self.dip(18)) / 4;
        for (i, (id, lbl)) in hk_opts.iter().enumerate() {
            let hrc = Rect::new(rc4.left + ip + i as i32 * (hk_w + self.dip(6)), ay, hk_w, self.dip(28));
            let active = self.settings.hotkeys_profile.eq_ignore_ascii_case(id);
            self.draw_btn(
                hdc,
                f_small,
                p,
                hrc,
                lbl,
                if active { p.selected } else { p.pill_bg },
                if active { p.accent } else { p.text },
                HitAction::SetHotkeyProfile(id),
            );
        }

        // =====================================================================
        // BOTTOM QUICK UTILITY ROW (No duplicates of top tabs or Stock mode!)
        // =====================================================================
        draw_round_box(hdc, rc_bot, p.surface, p.border, self.card_radius(10));
        let util_y = rc_bot.top + (bot_h - self.dip(30)) / 2;
        let util_h = self.dip(30);
        let util_specs = [
            (tr(lang, "Аварийная очистка RAM", "Emergency RAM Rescue"), HitAction::EmergencyRamRescue, Some(TipKey::StandbyRam), p.green),
            (tr(lang, "Перезагрузить ПК", "Reboot PC"), HitAction::RequestRebootPc, None, p.coral),
            (tr(lang, "Заблокировать ПК", "Lock PC"), HitAction::LockPc, Some(TipKey::LockPc), p.text),
            (tr(lang, "Резервные копии", "Backup Folder"), HitAction::OpenRecovery, Some(TipKey::RecoveryFolder), p.text),
            (tr(lang, "Мастер настройки", "Setup Wizard"), HitAction::OpenOnboarding, Some(TipKey::SetupWizard), p.accent),
        ];
        let mut ux = rc_bot.left + ip;
        for (lbl, act, tip_key, fg) in util_specs {
            let uw = (measure_text_width(hdc, f_small, lbl) + self.dip(20)).max(self.dip(102));
            if ux + uw > rc_bot.right - ip {
                break;
            }
            let urc = Rect::new(ux, util_y, uw, util_h);
            self.draw_btn(hdc, f_small, p, urc, lbl, p.pill_bg, fg, act);
            if let Some(tk) = tip_key {
                self.tips.push(TipZone {
                    rect: urc,
                    key: tk,
                    is_icon: false,
                });
            }
            ux += uw + self.dip(8);
        }

        let bt_rem = rc_bot.right - ip - ux;
        if bt_rem >= self.dip(120) {
            let bt_conn = self.hw_controls.bluetooth.iter().filter(|b| b.connected).count();
            let bt_total = self
                .hw_controls
                .bluetooth
                .iter()
                .filter(|b| b.remembered || b.connected)
                .count();
            let bt_txt = if !self.hw_controls.loaded {
                tr(lang, "Bluetooth: ...", "Bluetooth: ...").to_string()
            } else if bt_total == 0 {
                tr(lang, "Bluetooth: нет устройств", "Bluetooth: none").to_string()
            } else {
                format!(
                    "Bluetooth: {bt_conn}/{bt_total} {}",
                    tr(lang, "подкл.", "connected")
                )
            };
            draw_text(
                hdc,
                f_mono_s,
                if bt_conn > 0 { p.cyan } else { p.muted },
                &bt_txt,
                Rect::new(ux + self.dip(6), rc_bot.top, bt_rem - self.dip(6), bot_h),
                DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
        }

        self.paint_clip = None;
        if clip_rgn != 0 {
            unsafe {
                let _ = SelectClipRgn(hdc, 0);
                let _ = DeleteObject(clip_rgn);
            }
        }
        clip_hits_to_rect(&mut self.hits, hits_start, clip_rc);
        clip_tips_to_rect(&mut self.tips, tips_start, clip_rc);

        if max_scroll > 0 {
            let sb_track = Rect::new(
                area.right - self.dip(6),
                clip_rc.top + self.dip(4),
                self.dip(5),
                (clip_rc.height() - self.dip(8)).max(24),
            );
            draw_scrollbar(
                hdc,
                sb_track,
                self.settings_scroll as usize,
                vp_h as usize,
                total_nat_h as usize,
                p.track,
                p.border,
            );
        }
        if reboot_confirm_h > 0 {
            let act_y = area.bottom - reboot_confirm_h + self.dip(4);
            let prompt = tr(
                lang,
                "Перезагрузить компьютер прямо сейчас?",
                "Reboot this computer immediately?",
            );
            self.paint_confirm_bar(hdc, p, f_sub, f_small, area, act_y, prompt);
        }
    }

    /// Sleek `44 DIP` Settings slider row: single right `%`, thin `4 DIP` track, `16 DIP` circular thumb,
    /// compact `±` steps, optional inline Mute button, and geometric `14 DIP` `ⓘ` hover tooltip trigger.
    #[allow(clippy::too_many_arguments)]
    fn paint_settings_slider(
        &mut self,
        hdc: isize,
        canvas: PixelCanvas,
        p: &Palette,
        f_lbl: isize,
        f_small: isize,
        f_mono_s: isize,
        x: i32,
        y: i32,
        w: i32,
        label: &str,
        pct: u32,
        fill_col: u32,
        kind: SliderKind,
        enabled: bool,
        mute_state: Option<bool>,
        tip_key: TipKey,
    ) -> i32 {
        let lbl_h = self.dip(18);
        let val_w = self.dip(46);
        let tw = measure_text_width(hdc, f_lbl, label).min((w - val_w - self.dip(30)).max(60));
        draw_text(
            hdc,
            f_lbl,
            if enabled { p.text } else { p.muted },
            label,
            Rect::new(x, y, tw + self.dip(4), lbl_h),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        let _ = self.draw_info_tip_icon(hdc, canvas, x + tw + self.dip(6), y + lbl_h / 2, tip_key, p);

        let right_txt = if !enabled {
            tr(self.lang, "Н/Д", "N/A").to_string()
        } else if mute_state == Some(true) {
            tr(self.lang, "ВЫКЛ", "MUTE").to_string()
        } else {
            format!("{pct}%")
        };
        draw_text(
            hdc,
            f_mono_s,
            if enabled && mute_state != Some(true) {
                p.text_secondary
            } else {
                p.muted
            },
            &right_txt,
            Rect::new(x + w - val_w, y, val_w, lbl_h),
            DT_RIGHT | DT_VCENTER | DT_SINGLELINE,
        );

        let sy = y + self.dip(20);
        let sh = self.dip(24);
        let step_w = self.dip(24);
        let mute_w = if mute_state.is_some() { self.dip(58) } else { 0 };
        let mute_gap = if mute_state.is_some() { self.dip(6) } else { 0 };

        let minus_rc = Rect::new(x, sy, step_w, sh);
        let plus_x = x + w - mute_w - mute_gap - step_w;
        let plus_rc = Rect::new(plus_x, sy, step_w, sh);
        let hit_rc = Rect::new(
            minus_rc.right + self.dip(10),
            sy,
            (plus_rc.left - minus_rc.right - self.dip(20)).max(60),
            sh,
        );

        if enabled {
            self.draw_btn(hdc, f_small, p, minus_rc, "−", p.pill_bg, p.text, HitAction::SliderStep(kind, -5));
            self.draw_btn(hdc, f_small, p, plus_rc, "+", p.pill_bg, p.text, HitAction::SliderStep(kind, 5));
        } else {
            draw_round_box(hdc, minus_rc, p.track, p.border, self.dip(6));
            draw_text(hdc, f_small, p.muted, "−", minus_rc, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
            draw_round_box(hdc, plus_rc, p.track, p.border, self.dip(6));
            draw_text(hdc, f_small, p.muted, "+", plus_rc, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        }

        if let Some(muted) = mute_state {
            let mrc = Rect::new(x + w - mute_w, sy, mute_w, sh);
            self.draw_btn(
                hdc,
                f_mono_s,
                p,
                mrc,
                if muted { tr(self.lang, "Вкл", "Unmute") } else { tr(self.lang, "Тихо", "Mute") },
                if muted { p.coral } else { p.pill_bg },
                if muted { contrasting_ink(p.coral) } else { p.text },
                HitAction::ToggleMute,
            );
        }

        // Sleek 4 DIP rail + filled bar + 16 DIP AA circular thumb
        let rail_h = self.dip(4).max(4);
        let rail_y = hit_rc.top + (hit_rc.height() - rail_h) / 2;
        let rail_rc = Rect::new(hit_rc.left, rail_y, hit_rc.width(), rail_h);
        draw_round_box(hdc, rail_rc, p.track, p.track, rail_h / 2);

        if enabled {
            let frac = pct.min(100) as f32 / 100.0;
            let fw = ((rail_rc.width() as f32 * frac).round() as i32).clamp(0, rail_rc.width());
            if fw >= 3 {
                draw_round_box(
                    hdc,
                    Rect::new(rail_rc.left, rail_rc.top, fw, rail_h),
                    fill_col,
                    fill_col,
                    rail_h / 2,
                );
            }
            let thumb_r = (self.dip(8) as f32).clamp(6.0, 14.0);
            let hovered = hit_rc.contains(self.hover_pt.0, self.hover_pt.1)
                || self.dragging_slider.is_some_and(|(k, _)| k == kind);
            let cx = (rail_rc.left as f32 + frac * rail_rc.width() as f32)
                .clamp(rail_rc.left as f32 + thumb_r, rail_rc.right as f32 - thumb_r);
            let cy = (rail_rc.top + rail_rc.bottom) as f32 * 0.5;
            let draw_r = if hovered { thumb_r + 1.0 } else { thumb_r };
            canvas.draw_circle_aa(cx, cy, draw_r, p.surface, fill_col);
            canvas.draw_circle_aa(cx, cy, (thumb_r * 0.45).max(2.5), fill_col, fill_col);
            self.hits.push(HitZone {
                rect: hit_rc,
                action: HitAction::Slider(kind),
            });
        } else {
            draw_text(
                hdc,
                f_mono_s,
                p.muted,
                tr(self.lang, "Монитор не поддерживает DDC/CI", "Monitor has no DDC/CI"),
                hit_rc,
                DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
        }
        sy + sh + self.dip(8)
    }

    #[allow(clippy::too_many_arguments)]
    fn paint_phone_slider(
        &mut self,
        hdc: isize,
        canvas: PixelCanvas,
        p: &Palette,
        f_sub: isize,
        f_mono_s: isize,
        x: i32,
        y: i32,
        w: i32,
        label: &str,
        pct: u32,
        fill_col: u32,
        kind: SliderKind,
        enabled: bool,
        peak_level: f32,
    ) -> i32 {
        let val_w = self.dip(48);
        draw_text(
            hdc,
            f_sub,
            if enabled { p.text } else { p.muted },
            label,
            Rect::new(x, y, (w - val_w - self.dip(6)).max(60), self.dip(20)),
            DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        // Fixed right-aligned tabular percentage (never collides with track fill at 48-49%!)
        let right_txt = if enabled {
            format!("{pct}%")
        } else {
            tr(self.lang, "Н/Д", "N/A").into()
        };
        draw_text(
            hdc,
            f_mono_s,
            if enabled { fill_col } else { p.muted },
            &right_txt,
            Rect::new(x + w - val_w, y, val_w, self.dip(20)),
            DT_RIGHT | DT_VCENTER | DT_SINGLELINE,
        );

        let sy = y + self.dip(24);
        let sh = self.dip(34);
        let btn_w = self.dip(34);
        let minus_rc = Rect::new(x, sy, btn_w, sh);
        let plus_rc = Rect::new(x + w - btn_w, sy, btn_w, sh);
        let hit_rc = Rect::new(
            x + btn_w + self.dip(10),
            sy,
            (w - btn_w * 2 - self.dip(20)).max(60),
            sh,
        );

        if enabled {
            self.draw_btn(hdc, f_sub, p, minus_rc, "−", p.pill_bg, p.text, HitAction::SliderStep(kind, -5));
            self.draw_btn(hdc, f_sub, p, plus_rc, "+", p.pill_bg, p.text, HitAction::SliderStep(kind, 5));
        } else {
            draw_round_box(hdc, minus_rc, p.track, p.border, self.dip(8));
            draw_text(hdc, f_sub, p.muted, "−", minus_rc, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
            draw_round_box(hdc, plus_rc, p.track, p.border, self.dip(8));
            draw_text(hdc, f_sub, p.muted, "+", plus_rc, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        }

        // Sleek 10-dip rail + filled progress + AA circular thumb (Linear / Win11 aesthetic)
        let rail_h = self.dip(10).max(6);
        let rail_y = hit_rc.top + (hit_rc.height() - rail_h) / 2;
        let rail_rc = Rect::new(hit_rc.left, rail_y, hit_rc.width(), rail_h);
        draw_round_box(hdc, rail_rc, p.track, p.border, rail_h);

        if enabled {
            let frac = pct.min(100) as f32 / 100.0;
            let fw = ((rail_rc.width() as f32 * frac).round() as i32).clamp(0, rail_rc.width());
            if fw >= 4 {
                draw_round_box(
                    hdc,
                    Rect::new(rail_rc.left, rail_rc.top, fw, rail_h),
                    fill_col,
                    fill_col,
                    rail_h,
                );
            }
            // Live WASAPI peak strip directly beneath the rail when audio is active
            if peak_level > 0.005 {
                let pk_h = self.dip(3).max(2);
                let pk_w = ((rail_rc.width() as f32 * peak_level.clamp(0.0, 1.0)).round() as i32)
                    .clamp(2, rail_rc.width());
                let pk_col = if peak_level > 0.85 {
                    p.coral
                } else if peak_level > 0.55 {
                    p.accent
                } else {
                    p.green
                };
                draw_round_box(
                    hdc,
                    Rect::new(rail_rc.left, rail_rc.bottom + self.dip(3), pk_w, pk_h),
                    pk_col,
                    pk_col,
                    pk_h,
                );
            }
            let thumb_r = (self.dip(9) as f32).clamp(6.0, 15.0);
            let hovered = hit_rc.contains(self.hover_pt.0, self.hover_pt.1)
                || self.dragging_slider.is_some_and(|(k, _)| k == kind);
            let cx = (rail_rc.left as f32 + frac * rail_rc.width() as f32)
                .clamp(rail_rc.left as f32 + thumb_r * 0.6, rail_rc.right as f32 - thumb_r * 0.6);
            let cy = (rail_rc.top + rail_rc.bottom) as f32 * 0.5;
            let draw_r = if hovered { thumb_r + 1.2 } else { thumb_r };
            let thumb_in_clip = self.paint_clip.is_none_or(|c| {
                cy - draw_r >= c.top as f32 && cy + draw_r <= c.bottom as f32
            });
            if thumb_in_clip {
                canvas.draw_circle_aa(cx, cy, draw_r, p.surface, fill_col);
                canvas.draw_circle_aa(cx, cy, (thumb_r * 0.44).max(2.5), fill_col, fill_col);
            }
            self.hits.push(HitZone {
                rect: hit_rc,
                action: HitAction::Slider(kind),
            });
        } else {
            let dis_lbl = match kind {
                SliderKind::NightStrength => tr(self.lang, "HDR / ACM активен", "HDR / ACM active"),
                SliderKind::Brightness => tr(self.lang, "Нет DDC/CI", "No DDC/CI"),
                SliderKind::Volume | SliderKind::MicVolume | SliderKind::AppVolume(_) => {
                    tr(self.lang, "Недоступно", "Unavailable")
                }
            };
            draw_text(
                hdc,
                f_mono_s,
                p.muted,
                dis_lbl,
                hit_rc,
                DT_CENTER | DT_VCENTER | DT_SINGLELINE,
            );
        }
        sy + sh + self.dip(12)
    }

    #[allow(clippy::too_many_arguments)]
    fn paint_audio(
        &mut self,
        hdc: isize,
        canvas: PixelCanvas,
        area: Rect,
        p: &Palette,
        f_title: isize,
        f_sub: isize,
        f_body: isize,
        f_small: isize,
        f_mono_s: isize,
    ) {
        let lang = self.lang;
        let gap = self.dip(12);
        let ip = self.dip(18);

        // 1. Top Card: Master Volume + Microphone + Output Device Switcher (up to 8 devices in 2 rows)
        let devs = self.audio.devices.clone();
        let dev_rows = if devs.len() > 4 { 2 } else { 1 };
        let mic_extra = if self.audio.mic_available { 74 } else { 0 };
        let top_h = self.dip(172 + (dev_rows - 1) * 38 + mic_extra);
        let top_rc = Rect::new(area.left, area.top, area.width(), top_h);
        self.draw_card_box(hdc, top_rc, p.surface, p.border, p.specular, 12);

        let mut y = top_rc.top + self.dip(14);
        let aud_ico_dx =
            self.draw_win_section_icon(hdc, top_rc.left + ip, y, self.dip(24), WinStockKind::Audio);
        draw_text(
            hdc,
            f_title,
            p.text,
            tr(
                lang,
                "Общая громкость, микрофон и устройства вывода (WASAPI COM)",
                "Master Volume, Microphone & Audio Output Devices (WASAPI COM)",
            ),
            Rect::new(
                top_rc.left + ip + aud_ico_dx,
                y,
                (top_rc.width() - ip * 2 - aud_ico_dx - self.dip(130)).max(120),
                self.dip(24),
            ),
            DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        self.draw_btn(
            hdc,
            f_small,
            p,
            Rect::new(top_rc.right - ip - self.dip(120), y - self.dip(2), self.dip(120), self.dip(28)),
            if self.audio.master_muted {
                tr(lang, "Вкл. звук", "Unmute")
            } else {
                tr(lang, "Выкл. (Mute)", "Mute All")
            },
            if self.audio.master_muted { p.coral } else { p.pill_bg },
            if self.audio.master_muted { contrasting_ink(p.coral) } else { p.text },
            HitAction::ToggleMute,
        );
        y += self.dip(30);

        let master_lbl = if self.audio.master_muted {
            tr(lang, "Мастер-канал (MUTE)", "Master Channel (MUTED)").into()
        } else {
            tr(lang, "Мастер-канал", "Master Channel").to_string()
        };
        let master_pk = if self.audio.master_muted { 0.0 } else { self.audio.master_peak };
        y = self.paint_phone_slider(
            hdc,
            canvas,
            p,
            f_sub,
            f_mono_s,
            top_rc.left + ip,
            y,
            top_rc.width() - ip * 2,
            &master_lbl,
            self.audio.master_pct,
            if self.audio.master_muted { p.muted } else { p.cyan },
            SliderKind::Volume,
            true,
            master_pk,
        );

        if self.audio.mic_available {
            let mic_title = if self.audio.mic_name.is_empty() {
                tr(lang, "Микрофон", "Microphone").to_string()
            } else {
                format!("{}: {}", tr(lang, "Микрофон", "Mic"), self.audio.mic_name)
            };
            let mic_lbl = if self.audio.mic_muted {
                format!("{mic_title} (MUTE)")
            } else {
                mic_title
            };
            let mute_w = self.dip(106);
            // Aligned exact y+24 and height=34 matching the slider's `-` / `+` buttons!
            self.draw_btn(
                hdc,
                f_small,
                p,
                Rect::new(top_rc.right - ip - mute_w, y + self.dip(24), mute_w, self.dip(34)),
                if self.audio.mic_muted { "MIC MUTE" } else { tr(lang, "Выкл. мик", "Mute Mic") },
                if self.audio.mic_muted { p.coral } else { p.pill_bg },
                if self.audio.mic_muted { contrasting_ink(p.coral) } else { p.text },
                HitAction::ToggleMicMute,
            );
            let mic_pk = if self.audio.mic_muted { 0.0 } else { self.audio.mic_peak };
            y = self.paint_phone_slider(
                hdc,
                canvas,
                p,
                f_sub,
                f_mono_s,
                top_rc.left + ip,
                y,
                top_rc.width() - ip * 2 - mute_w - self.dip(10),
                &mic_lbl,
                self.audio.mic_pct,
                if self.audio.mic_muted { p.muted } else { p.violet },
                SliderKind::MicVolume,
                true,
                mic_pk,
            );
        }

        // Output device chips (adaptive 1–2 rows up to 8 active outputs)
        if devs.is_empty() {
            draw_text(
                hdc,
                f_small,
                p.muted,
                tr(lang, "Активные устройства вывода не обнаружены", "No active audio outputs detected"),
                Rect::new(top_rc.left + ip, y, top_rc.width() - ip * 2, self.dip(24)),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE,
            );
        } else {
            let shown = devs.len().min(8);
            let cols = shown.min(4);
            let dw = (top_rc.width() - ip * 2 - self.dip(8) * (cols as i32 - 1)) / cols as i32;
            for (i, d) in devs.iter().take(shown).enumerate() {
                let row = (i / 4) as i32;
                let col = (i % 4) as i32;
                let drc = Rect::new(
                    top_rc.left + ip + col * (dw + self.dip(8)),
                    y + row * self.dip(38),
                    dw,
                    self.dip(32),
                );
                let hov = drc.contains(self.hover_pt.0, self.hover_pt.1);
                draw_round_box(
                    hdc,
                    drc,
                    if d.is_default { p.selected } else if hov { p.hover } else { p.pill_bg },
                    if d.is_default { p.accent } else { p.border },
                    self.dip(8),
                );
                let dot_rc = Rect::new(drc.left + self.dip(10), drc.top + self.dip(12), self.dip(8), self.dip(8));
                draw_round_box(
                    hdc,
                    dot_rc,
                    if d.is_default { p.green } else { p.muted },
                    if d.is_default { p.green } else { p.muted },
                    self.dip(4),
                );
                draw_text(
                    hdc,
                    f_small,
                    if d.is_default { p.accent } else { p.text },
                    &d.name,
                    Rect::new(drc.left + self.dip(24), drc.top, drc.width() - self.dip(32), drc.height()),
                    DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                );
                self.hits.push(HitZone {
                    rect: drc,
                    action: HitAction::SelectAudioDevice(i),
                });
            }
        }

        // 2. Bottom Card: Per-App WASAPI Mixer
        let mix_top = top_rc.bottom + gap;
        let mix_h = (area.bottom - mix_top).max(140);
        let mix_rc = Rect::new(area.left, mix_top, area.width(), mix_h);
        self.draw_card_box(hdc, mix_rc, p.surface, p.border, p.specular, 12);

        let sessions = self.audio.sessions.clone();
        let active_n = sessions.iter().filter(|s| s.active).count();
        let hdr_txt = format!(
            "{} ({} · {}: {active_n})",
            tr(lang, "Микшер громкости приложений", "Per-App Volume Mixer"),
            sessions.len(),
            tr(lang, "играют сейчас", "active now")
        );
        let mix_ico_dx = self.draw_win_section_icon(
            hdc,
            mix_rc.left + ip,
            mix_rc.top + self.dip(14),
            self.dip(24),
            WinStockKind::Audio,
        );
        draw_text(
            hdc,
            f_title,
            p.text,
            &hdr_txt,
            Rect::new(
                mix_rc.left + ip + mix_ico_dx,
                mix_rc.top + self.dip(14),
                (mix_rc.width() - ip * 2 - mix_ico_dx - self.dip(116)).max(120),
                self.dip(24),
            ),
            DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        self.draw_btn(
            hdc,
            f_small,
            p,
            Rect::new(mix_rc.right - ip - self.dip(106), mix_rc.top + self.dip(12), self.dip(106), self.dip(28)),
            tr(lang, "Обновить", "Refresh"),
            p.pill_bg,
            p.cyan,
            HitAction::RefreshAll,
        );

        let list_top = mix_rc.top + self.dip(50);
        let list_h = (mix_rc.bottom - list_top - self.dip(12)).max(60);
        if sessions.is_empty() {
            draw_text(
                hdc,
                f_body,
                p.muted,
                tr(
                    lang,
                    "Нет активных аудиосессий — запустите музыку, видео или игру",
                    "No active audio sessions — play music, video, or a game to adjust per-app volume",
                ),
                Rect::new(mix_rc.left + ip, list_top, mix_rc.width() - ip * 2, list_h),
                DT_CENTER | DT_VCENTER | DT_SINGLELINE,
            );
            return;
        }

        let row_h = self.dip(52);
        let vis = (list_h / row_h).max(1) as usize;
        let max_sc = sessions.len().saturating_sub(vis);
        if self.audio_scroll > max_sc {
            self.audio_scroll = max_sc;
        }
        let sb_gutter = self.dip(14);
        let row_w = mix_rc.width() - ip * 2 - sb_gutter;

        for (vi, s) in sessions.iter().skip(self.audio_scroll).take(vis).enumerate() {
            let ry = list_top + vi as i32 * row_h;
            let rrc = Rect::new(mix_rc.left + ip, ry, row_w, row_h - self.dip(6));
            draw_round_box(hdc, rrc, p.surface_alt, p.border, self.dip(9));

            // Live status indicator dot
            let dot = Rect::new(rrc.left + self.dip(12), rrc.top + (rrc.height() - self.dip(8)) / 2, self.dip(8), self.dip(8));
            let dot_col = if s.muted { p.coral } else if s.active { p.green } else { p.muted };
            draw_round_box(hdc, dot, dot_col, dot_col, self.dip(4));

            // App name + PID
            let name_w = self.dip(220).min(row_w / 3);
            let title_s = if s.is_system {
                tr(lang, "Системные звуки", "System Sounds").to_string()
            } else {
                s.name.clone()
            };
            draw_text(
                hdc,
                f_sub,
                if s.muted { p.muted } else { p.text },
                &title_s,
                Rect::new(rrc.left + self.dip(28), rrc.top + self.dip(5), name_w, self.dip(20)),
                DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            let sub_s = if s.is_system {
                "Windows".into()
            } else {
                format!(
                    "PID {} · {}",
                    s.pid,
                    if s.active { tr(lang, "Активен", "Playing") } else { tr(lang, "Ожидание", "Idle") }
                )
            };
            draw_text(
                hdc,
                f_mono_s,
                if s.active { p.green } else { p.muted },
                &sub_s,
                Rect::new(rrc.left + self.dip(28), rrc.top + self.dip(25), name_w, self.dip(16)),
                DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
            );

            // Right Mute button with crisp vector speaker glyph (replaces ambiguous "Live" text!)
            let mute_w = self.dip(42);
            let mute_rc = Rect::new(
                rrc.right - self.dip(10) - mute_w,
                rrc.top + self.dip(7),
                mute_w,
                rrc.height() - self.dip(14),
            );
            let m_hov = mute_rc.contains(self.hover_pt.0, self.hover_pt.1);
            draw_round_box(
                hdc,
                mute_rc,
                if s.muted { p.coral } else if m_hov { p.hover } else { p.pill_bg },
                if m_hov { p.accent } else { p.border },
                self.dip(8),
            );
            draw_speaker_glyph(
                hdc,
                (mute_rc.left + mute_rc.right) / 2 - self.dip(1),
                (mute_rc.top + mute_rc.bottom) / 2,
                self.dip(12),
                if s.muted { contrasting_ink(p.coral) } else if s.active { p.cyan } else { p.text },
                s.muted,
            );
            self.hits.push(HitZone {
                rect: mute_rc,
                action: HitAction::ToggleAppMute(s.pid),
            });

            // Fixed right-aligned mono percentage slot (zero collision with slider fill!)
            let pct_w = self.dip(44);
            let pct_rc = Rect::new(mute_rc.left - self.dip(8) - pct_w, rrc.top, pct_w, rrc.height());
            draw_text(
                hdc,
                f_mono_s,
                if s.muted { p.muted } else { p.text },
                &format!("{}%", s.volume_pct),
                pct_rc,
                DT_RIGHT | DT_VCENTER | DT_SINGLELINE,
            );

            // Sleek interactive per-app volume rail + AA circular thumb + live WASAPI peak bar
            let tr_left = rrc.left + self.dip(36) + name_w;
            let tr_w = (pct_rc.left - self.dip(12) - tr_left).max(self.dip(100));
            let hit_rc = Rect::new(tr_left, rrc.top + self.dip(4), tr_w, rrc.height() - self.dip(8));
            let rail_h = self.dip(8).max(5);
            let rail_y = hit_rc.top + (hit_rc.height() - rail_h) / 2 - self.dip(2);
            let rail_rc = Rect::new(tr_left, rail_y, tr_w, rail_h);
            draw_round_box(hdc, rail_rc, p.track, p.border, rail_h);
            let frac = s.volume_pct.min(100) as f32 / 100.0;
            let fw = ((rail_rc.width() as f32 * frac).round() as i32).clamp(0, rail_rc.width());
            let fill_col = if s.muted { p.muted } else if s.active { p.accent } else { p.cyan };
            if fw >= 4 {
                draw_round_box(
                    hdc,
                    Rect::new(rail_rc.left, rail_rc.top, fw, rail_h),
                    fill_col,
                    fill_col,
                    rail_h,
                );
            }
            if !s.muted && s.peak > 0.005 {
                let pk_h = self.dip(3).max(2);
                let pk_w = ((rail_rc.width() as f32 * s.peak.clamp(0.0, 1.0)).round() as i32)
                    .clamp(2, rail_rc.width());
                let pk_col = if s.peak > 0.85 {
                    p.coral
                } else if s.peak > 0.55 {
                    p.accent
                } else {
                    p.green
                };
                draw_round_box(
                    hdc,
                    Rect::new(rail_rc.left, rail_rc.bottom + self.dip(3), pk_w, pk_h),
                    pk_col,
                    pk_col,
                    pk_h,
                );
            }
            let thumb_r = (self.dip(8) as f32).clamp(5.0, 13.0);
            let hovered = hit_rc.contains(self.hover_pt.0, self.hover_pt.1)
                || self.dragging_slider.is_some_and(|(k, _)| k == SliderKind::AppVolume(s.pid));
            let cx = (rail_rc.left as f32 + frac * rail_rc.width() as f32)
                .clamp(rail_rc.left as f32 + thumb_r * 0.6, rail_rc.right as f32 - thumb_r * 0.6);
            let cy = (rail_rc.top + rail_rc.bottom) as f32 * 0.5;
            canvas.draw_circle_aa(
                cx,
                cy,
                if hovered { thumb_r + 1.0 } else { thumb_r },
                p.surface,
                fill_col,
            );
            canvas.draw_circle_aa(cx, cy, (thumb_r * 0.44).max(2.2), fill_col, fill_col);
            self.hits.push(HitZone {
                rect: hit_rc,
                action: HitAction::Slider(SliderKind::AppVolume(s.pid)),
            });
        }

        let sb_track = Rect::new(
            mix_rc.right - self.dip(12),
            list_top,
            self.dip(5),
            list_h,
        );
        draw_scrollbar(hdc, sb_track, self.audio_scroll, vis, sessions.len(), p.track, p.border);
    }

    fn paint_startup(
        &mut self,
        hdc: isize,
        area: Rect,
        p: &Palette,
        f_sub: isize,
        f_body: isize,
        f_small: isize,
    ) {
        let lang = self.lang;
        let enabled_n = self.startup.iter().filter(|r| r.enabled).count();
        let disabled_n = self.startup.len().saturating_sub(enabled_n);
        let top_h = self.dip(36);
        let search_w = self.dip(290).min(area.width() / 3);
        let search_rc = Rect::new(area.left, area.top, search_w, top_h);
        if self.search_focused {
            draw_round_box_stroke(hdc, search_rc, p.track, p.accent, self.dip(8), self.dip(2).max(2));
        } else {
            draw_round_box(
                hdc,
                search_rc,
                p.track,
                if self.startup_search.is_empty() { p.border } else { p.accent },
                self.dip(8),
            );
        }
        let st_placeholder = if self.startup_search.is_empty() {
            let ph = tr(lang, "Поиск автозагрузки (имя / путь) · Ctrl+F...", "Filter startup (name / path) · Ctrl+F...");
            if self.search_focused {
                format!("| {ph}")
            } else {
                ph.to_string()
            }
        } else if self.search_focused {
            format!("{}|", self.startup_search)
        } else {
            self.startup_search.clone()
        };
        draw_text(
            hdc,
            f_body,
            if self.startup_search.is_empty() { p.muted } else { p.text },
            &st_placeholder,
            Rect::new(search_rc.left + self.dip(10), search_rc.top, search_rc.width() - self.dip(16), top_h),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        self.hits.push(HitZone {
            rect: search_rc,
            action: HitAction::FocusSearch,
        });
        let hdr = format!(
            "{}: {enabled_n} · {}: {disabled_n} · {}",
            tr(lang, "Активных", "Active"),
            tr(lang, "Отключено", "Disabled"),
            tr(lang, "ПКМ — меню", "Right-click menu")
        );
        draw_text(
            hdc,
            f_small,
            p.muted,
            &hdr,
            Rect::new(
                search_rc.right + self.dip(14),
                area.top,
                (area.right - self.dip(126) - search_rc.right - self.dip(14)).max(100),
                top_h,
            ),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        self.draw_btn(
            hdc,
            f_small,
            p,
            Rect::new(area.right - self.dip(116), area.top + self.dip(2), self.dip(116), self.dip(32)),
            tr(lang, "Обновить", "Refresh"),
            p.pill_bg,
            p.cyan,
            HitAction::RefreshAll,
        );

        let act_h = self.dip(44);
        let act_y = area.bottom - act_h;
        let tbl_top = area.top + top_h + self.dip(8);
        let tbl_h = (act_y - self.dip(10) - tbl_top).max(100);
        let tbl_rc = Rect::new(area.left, tbl_top, area.width(), tbl_h);
        let tbl_rad = self.card_radius(10);
        draw_round_box(hdc, tbl_rc, p.surface, p.border, tbl_rad);

        let th_h = self.dip(30);
        draw_clipped_table_header(hdc, tbl_rc, th_h, tbl_rad, p.surface_alt, p.border);
        let sb_gutter = self.dip(14);
        let inner_w = tbl_rc.width() - sb_gutter;
        let c1 = self.dip(220);
        let c2 = self.dip(140);
        let c3 = self.dip(110);
        let x2 = tbl_rc.left + c1;
        let x3 = x2 + c2;
        let x4 = x3 + c3;
        draw_text(hdc, f_small, p.muted, tr(lang, "Приложение", "Application"), Rect::new(tbl_rc.left + self.dip(14), tbl_rc.top, c1 - self.dip(16), th_h), DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        draw_text(hdc, f_small, p.muted, tr(lang, "Источник", "Source"), Rect::new(x2, tbl_rc.top, c2, th_h), DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        draw_text(hdc, f_small, p.muted, tr(lang, "Статус", "Status"), Rect::new(x3, tbl_rc.top, c3, th_h), DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        draw_text(hdc, f_small, p.muted, tr(lang, "Команда / путь", "Command / Path"), Rect::new(x4 + self.dip(8), tbl_rc.top, (tbl_rc.left + inner_w - x4 - self.dip(12)).max(80), th_h), DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        let filtered_ids = self.filtered_startup_indices();
        let row_h = self.dip(36);
        let vis = ((tbl_h - th_h - self.dip(4)) / row_h).max(1) as usize;
        self.last_startup_vis_rows = vis;
        let max_sc = filtered_ids.len().saturating_sub(vis);
        if self.startup_scroll > max_sc {
            self.startup_scroll = max_sc;
        }
        let items: Vec<StartupRow> = filtered_ids
            .iter()
            .skip(self.startup_scroll)
            .take(vis)
            .filter_map(|&i| self.startup.get(i).cloned())
            .collect();
        for (vi, row) in items.iter().enumerate() {
            let ry = tbl_rc.top + th_h + self.dip(2) + vi as i32 * row_h;
            let rrc = Rect::new(
                tbl_rc.left + self.dip(4),
                ry,
                inner_w - self.dip(6),
                row_h - self.dip(2),
            );
            let sid = row.stable_id();
            let sel = self.selected_startup_id.as_deref() == Some(sid.as_str());
            let hov = rrc.contains(self.hover_pt.0, self.hover_pt.1);
            if sel {
                draw_round_box(hdc, rrc, p.selected, p.accent, self.dip(6));
            } else if hov {
                draw_round_box(hdc, rrc, p.hover, p.hover, self.dip(6));
            } else if vi % 2 == 1 {
                fill_solid(hdc, rrc, p.surface_alt);
            }
            draw_text(hdc, f_body, p.text, &row.name, Rect::new(tbl_rc.left + self.dip(14), ry, c1 - self.dip(18), row_h), DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
            draw_text(hdc, f_small, p.muted, &row.scope, Rect::new(x2, ry, c2, row_h), DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
            draw_text(
                hdc,
                f_small,
                if row.enabled { p.green } else { p.muted },
                if row.enabled {
                    tr(lang, "ВКЛЮЧЕНО", "ENABLED")
                } else {
                    tr(lang, "ОТКЛЮЧЕНО", "DISABLED")
                },
                Rect::new(x3, ry, c3, row_h),
                DT_CENTER | DT_VCENTER | DT_SINGLELINE,
            );
            draw_text(hdc, f_small, p.muted, &row.command, Rect::new(x4 + self.dip(8), ry, (tbl_rc.left + inner_w - x4 - self.dip(12)).max(80), row_h), DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
            self.hits.push(HitZone {
                rect: rrc,
                action: HitAction::SelectStartup(sid),
            });
        }

        let sb_track = Rect::new(
            tbl_rc.right - self.dip(10),
            tbl_rc.top + th_h + self.dip(6),
            self.dip(5),
            (tbl_h - th_h - self.dip(12)).max(24),
        );
        draw_scrollbar(
            hdc,
            sb_track,
            self.startup_scroll,
            vis,
            filtered_ids.len(),
            p.track,
            p.border,
        );

        if let Some(ConfirmAction::DeleteStartup { ref name, .. }) = self.confirm {
            let prompt = format!(
                "{} «{name}»?",
                tr(lang, "Удалить из автозагрузки", "Remove startup entry")
            );
            self.paint_confirm_bar(hdc, p, f_sub, f_small, area, act_y, &prompt);
        } else {
            let b1 = Rect::new(area.left, act_y + self.dip(4), self.dip(200), self.dip(36));
            let b2 = Rect::new(b1.right + self.dip(10), act_y + self.dip(4), self.dip(190), self.dip(36));
            self.draw_btn(
                hdc,
                f_sub,
                p,
                b1,
                tr(lang, "Включить / Отключить", "Enable / Disable"),
                p.accent,
                contrasting_ink(p.accent),
                HitAction::ToggleStartupSelected,
            );
            self.draw_btn(
                hdc,
                f_sub,
                p,
                b2,
                tr(lang, "Удалить / В архив", "Remove / Archive"),
                p.coral,
                contrasting_ink(p.coral),
                HitAction::RequestDeleteStartup,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn paint_system(
        &mut self,
        hdc: isize,
        canvas: PixelCanvas,
        area: Rect,
        p: &Palette,
        f_sub: isize,
        f_body: isize,
        f_small: isize,
        f_mono_s: isize,
    ) {
        let lang = self.lang;
        // ---- Top 7-button segmented sub-bar ----
        let bar_h = self.dip(38);
        let bar_rc = Rect::new(area.left, area.top, area.width(), bar_h);
        self.draw_card_box(hdc, bar_rc, p.surface, p.border, p.specular, 10);

        let sub_tabs = [
            (SystemSubTab::Overview, tr(lang, "Обзор", "Overview")),
            (SystemSubTab::Services, tr(lang, "Службы", "Services")),
            (SystemSubTab::Tasks, tr(lang, "Задачи", "Tasks")),
            (SystemSubTab::NetDisk, tr(lang, "Сеть/Диск", "Net/Disk")),
            (SystemSubTab::Crashes, tr(lang, "Сбои", "Crashes")),
            (SystemSubTab::Doctor, tr(lang, "Доктор", "Doctor")),
            (SystemSubTab::Tools, tr(lang, "Инструменты", "Tools")),
        ];
        let pad = self.dip(5);
        let seg_gap = self.dip(5);
        let seg_count = sub_tabs.len() as i32;
        let seg_w = (bar_rc.width() - pad * 2 - seg_gap * (seg_count - 1)) / seg_count;
        let seg_font = if seg_w < self.dip(122) { f_small } else { f_sub };
        for (i, (st, lbl)) in sub_tabs.iter().enumerate() {
            let s_rc = Rect::new(
                bar_rc.left + pad + i as i32 * (seg_w + seg_gap),
                bar_rc.top + pad,
                seg_w,
                bar_h - pad * 2,
            );
            let active = self.system_subtab == *st;
            self.draw_btn(
                hdc,
                seg_font,
                p,
                s_rc,
                lbl,
                if active { p.accent } else { p.pill_bg },
                if active { contrasting_ink(p.accent) } else { p.text },
                HitAction::SystemSubTab(*st),
            );
        }

        let body_top = bar_rc.bottom + self.dip(8);
        let body_area = Rect::new(area.left, body_top, area.width(), (area.bottom - body_top).max(140));

        match self.system_subtab {
            SystemSubTab::Overview => {
                self.paint_system_overview(hdc, canvas, body_area, p, f_sub, f_body, f_small, f_mono_s);
            }
            SystemSubTab::Services => {
                self.paint_system_services(hdc, body_area, p, f_sub, f_body, f_small, f_mono_s);
            }
            SystemSubTab::Tasks => {
                self.paint_system_tasks(hdc, body_area, p, f_sub, f_body, f_small, f_mono_s);
            }
            SystemSubTab::NetDisk => {
                self.paint_system_net_disk(hdc, body_area, p, f_sub, f_body, f_small, f_mono_s);
            }
            SystemSubTab::Crashes => {
                self.paint_system_crashes(hdc, body_area, p, f_sub, f_body, f_small, f_mono_s);
            }
            SystemSubTab::Doctor => {
                self.paint_system_doctor(hdc, body_area, p, f_sub, f_body, f_small, f_mono_s);
            }
            SystemSubTab::Tools => {
                self.paint_system_tools(hdc, canvas, body_area, p, f_sub, f_body, f_small, f_mono_s);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn paint_system_tools(
        &mut self,
        hdc: isize,
        canvas: PixelCanvas,
        area: Rect,
        p: &Palette,
        f_sub: isize,
        f_body: isize,
        f_small: isize,
        f_mono_s: isize,
    ) {
        let lang = self.lang;
        let confirm_prompt: Option<String> = match self.confirm.as_ref() {
            Some(ConfirmAction::PosixDeleteFile { path }) => Some(format!(
                "{} «{path}»?",
                tr(lang, "Удалить файл (POSIX unlink)", "POSIX-unlink file")
            )),
            Some(ConfirmAction::RebootFirmware { uefi }) => Some(
                if *uefi {
                    tr(
                        lang,
                        "Перезагрузить ПК прямо сейчас в настройки UEFI BIOS (/r /fw)?",
                        "Reboot this PC immediately into UEFI BIOS firmware (/r /fw)?",
                    )
                } else {
                    tr(
                        lang,
                        "Перезагрузить ПК прямо сейчас в среду восстановления WinRE (/r /o)?",
                        "Reboot this PC immediately into Windows Recovery Environment (/r /o)?",
                    )
                }
                .to_string(),
            ),
            Some(ConfirmAction::KillProc { pid, name, .. }) => Some(format!(
                "{} «{name}» (PID {pid})?",
                tr(lang, "Завершить процесс, держащий файл", "Terminate holding process")
            )),
            Some(ConfirmAction::ShredFile { path }) => Some(format!(
                "{} «{path}»?",
                tr(
                    lang,
                    "БЕЗВОЗВРАТНО перезаписать CSPRNG и уничтожить файл",
                    "PERMANENTLY CSPRNG-overwrite and shred file"
                )
            )),
            Some(ConfirmAction::CleanFsTraces) => Some(
                tr(
                    lang,
                    "Очистить все 8 категорий следов Windows (Recent, Jump Lists, Thumbcache, MRU, MOTW, ShellBags, MountPoints2, RecentDocs)?",
                    "Clean all 8 Windows trace categories (Recent, Jump Lists, Thumbcache, MRU, MOTW, ShellBags, MountPoints2, RecentDocs)?",
                )
                .to_string(),
            ),
            Some(ConfirmAction::ToggleUsbWriteProtect { read_only }) => Some(
                if *read_only {
                    tr(
                        lang,
                        "Включить режим «USB Только чтение» (HKLM StorageDevicePolicies, нужен Админ)?",
                        "Enable USB Write-Protection (read-only, HKLM StorageDevicePolicies, Admin)?",
                    )
                } else {
                    tr(
                        lang,
                        "Отключить режим «USB Только чтение» (разрешить запись на USB, нужен Админ)?",
                        "Disable USB Write-Protection (allow USB writes, HKLM, Admin)?",
                    )
                }
                .to_string(),
            ),
            Some(ConfirmAction::SanitizeUsbVolume { letter }) => Some(format!(
                "{} {letter}: (ADS/Thumbs, $UsnJrnl, 4096 MFT, SSD TRIM)?",
                tr(
                    lang,
                    "Выполнить санитацию NTFS-следов тома",
                    "Run NTFS privacy scrub on volume",
                )
            )),
            _ => None,
        };

        let confirm_h = if confirm_prompt.is_some() {
            self.dip(48)
        } else {
            0
        };
        let panel_area = Rect::new(
            area.left,
            area.top,
            area.width(),
            (area.height() - confirm_h).max(120),
        );
        tools_panel::paint(
            &mut self.tools_state,
            hdc,
            canvas,
            panel_area,
            p,
            f_sub,
            f_body,
            f_small,
            f_mono_s,
            self.dpi,
            self.lang,
            self.hover_pt,
            &mut self.hits,
            &mut self.tips,
        );
        if let Some(prompt) = confirm_prompt {
            let act_y = area.bottom - confirm_h + self.dip(4);
            self.paint_confirm_bar(hdc, p, f_sub, f_small, area, act_y, &prompt);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn paint_system_doctor(
        &mut self,
        hdc: isize,
        area: Rect,
        p: &Palette,
        f_sub: isize,
        _f_body: isize,
        f_small: isize,
        f_mono_s: isize,
    ) {
        let lang = self.lang;
        let gap = self.dip(10);
        let pad = self.dip(12);

        let breakers = self.doctor_v2.breakers.clone();
        let problem_devices = self.doctor_v2.problem_devices.clone();
        let cards = self.doctor_v2.cards.clone();
        let monitors = self.doctor_v2.monitors.clone();
        let sovereignty = self.doctor_v2.sovereignty.clone();
        let path_audit = self.doctor_v2.path_audit.clone();
        let last_repair = self.doctor_last_repair.clone();
        let busy_card = self.doctor_busy_card;
        let loading = self.doctor_v2_loading;

        let all_ids = rustwin_vram::doctor::DoctorCardId::ALL;
        let grid_rows = all_ids.len().div_ceil(2) as i32;
        let strip_h = self.dip(72);
        let banner_h = if last_repair.is_some() { self.dip(48) } else { 0 };
        let card_h = self.dip(84);
        let grid_h = if grid_rows > 0 {
            card_h * grid_rows + gap * (grid_rows - 1)
        } else {
            0
        };
        let mon_row_h = self.dip(34);
        let mon_h = self.dip(48) + (monitors.len().max(1) as i32) * mon_row_h + self.dip(8);
        let sov_h = self.dip(146);

        let confirm_h = if matches!(self.confirm, Some(ConfirmAction::RebootPc)) {
            self.dip(48)
        } else {
            0
        };
        let vp_h = (area.height() - confirm_h).max(160);

        let total_nat_h = strip_h
            + if banner_h > 0 { gap + banner_h } else { 0 }
            + gap
            + grid_h
            + gap
            + mon_h
            + gap
            + sov_h
            + self.dip(4);

        let max_scroll = (total_nat_h - vp_h).max(0);
        self.doctor_max_scroll = max_scroll;
        self.doctor_scroll = self.doctor_scroll.clamp(0, max_scroll);

        let sb_gutter = if max_scroll > 0 { self.dip(10) } else { 0 };
        let clip_rc = Rect::new(area.left, area.top, (area.width() - sb_gutter).max(200), vp_h);
        let clip_rgn = unsafe { CreateRectRgn(clip_rc.left, clip_rc.top, clip_rc.right, clip_rc.bottom) };
        if clip_rgn != 0 {
            unsafe {
                let _ = SelectClipRgn(hdc, clip_rgn);
            }
        }
        let hits_start = self.hits.len();
        let mut cur_y = area.top - self.doctor_scroll;

        // ---- 1. Top Strip: Hardware Circuit-Breakers & Emergency Rescue Actions ----
        let strip_rc = Rect::new(clip_rc.left, cur_y, clip_rc.width(), strip_h);
        let any_pressure = breakers
            .as_ref()
            .is_some_and(|b| b.vram_tripped || b.commit_tripped || b.disk_tripped)
            || !problem_devices.is_empty();
        draw_round_box(
            hdc,
            strip_rc,
            p.surface,
            if any_pressure { p.warm } else { p.border },
            self.dip(10),
        );
        draw_top_specular(hdc, strip_rc, p.specular, self.dip(10));

        let btn_gap = self.dip(6);
        let ref_w = self.dip(88);
        let ref_rc = Rect::new(
            strip_rc.right - pad - ref_w,
            strip_rc.top + self.dip(8),
            ref_w,
            self.dip(26),
        );
        self.draw_btn(
            hdc,
            f_small,
            p,
            ref_rc,
            if loading {
                tr(lang, "Скан...", "Scanning...")
            } else {
                tr(lang, "Обновить", "Refresh")
            },
            p.pill_bg,
            p.text,
            HitAction::RefreshDoctor,
        );

        let reboot_lbl = tr(lang, "Перезагрузить ПК", "Reboot PC");
        let reboot_w = (measure_text_width(hdc, f_small, reboot_lbl) + self.dip(18)).max(self.dip(112));
        let reboot_rc = Rect::new(
            ref_rc.left - btn_gap - reboot_w,
            strip_rc.top + self.dip(8),
            reboot_w,
            self.dip(26),
        );
        self.draw_btn(
            hdc,
            f_small,
            p,
            reboot_rc,
            reboot_lbl,
            p.pill_bg,
            p.coral,
            HitAction::RequestRebootPc,
        );

        let ram_lbl = tr(lang, "Аварийная очистка RAM", "Emergency RAM Rescue");
        let ram_w = (measure_text_width(hdc, f_small, ram_lbl) + self.dip(18)).max(self.dip(142));
        let ram_rc = Rect::new(
            reboot_rc.left - btn_gap - ram_w,
            strip_rc.top + self.dip(8),
            ram_w,
            self.dip(26),
        );
        self.draw_btn(
            hdc,
            f_small,
            p,
            ram_rc,
            ram_lbl,
            p.pill_bg,
            p.green,
            HitAction::EmergencyRamRescue,
        );

        let strip_title = tr(
            lang,
            "Аппаратные предохранители и устройства (cfgmgr32)",
            "Hardware Circuit-Breakers & Problem Devices (cfgmgr32)",
        );
        let pill_w = self.dip(84);
        let title_max_w = (ram_rc.left - strip_rc.left - pad * 2 - pill_w - self.dip(10)).max(80);
        let title_w = (measure_text_width(hdc, f_sub, strip_title) + self.dip(6)).min(title_max_w);
        draw_text(
            hdc,
            f_sub,
            p.text,
            strip_title,
            Rect::new(strip_rc.left + pad, strip_rc.top + self.dip(9), title_w, self.dip(22)),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );

        let (status_lbl, status_bg) = if breakers.is_none() {
            (tr(lang, "СКАН", "SCAN"), p.pill_bg)
        } else if any_pressure {
            ("PRESSURE", p.warm)
        } else {
            ("OK", p.green)
        };
        let status_fg = if breakers.is_none() {
            p.muted
        } else {
            contrasting_ink(status_bg)
        };
        let pill_rc = Rect::new(
            strip_rc.left + pad + title_w + self.dip(8),
            strip_rc.top + self.dip(10),
            pill_w,
            self.dip(20),
        );
        draw_round_box(hdc, pill_rc, status_bg, status_bg, self.dip(6));
        draw_text(
            hdc,
            f_mono_s,
            status_fg,
            status_lbl,
            pill_rc,
            DT_CENTER | DT_VCENTER | DT_SINGLELINE,
        );

        let metric_y = strip_rc.top + self.dip(40);
        let metric_h = self.dip(22);
        let metric_w = (strip_rc.width() - pad * 2 - gap * 3) / 4;
        let sys_drive = rustwin_vram::paths::system_drive_letter();
        let (vram_txt, vram_col, commit_txt, commit_col, disk_txt, disk_col) =
            if let Some(ref b) = breakers {
                (
                    format!("VRAM: {:.1}%", b.vram_pct),
                    if b.vram_tripped { p.coral } else { p.green },
                    format!("Commit: {:.1}%", b.commit_pct),
                    if b.commit_tripped { p.coral } else { p.green },
                    format!(
                        "{} {}: {:.1} {}",
                        tr(lang, "Диск", "Drive"),
                        sys_drive,
                        b.system_drive_free_gb,
                        tr(lang, "ГБ", "GB")
                    ),
                    if b.disk_tripped { p.coral } else { p.green },
                )
            } else {
                (
                    "VRAM: ...".to_string(),
                    p.muted,
                    "Commit: ...".to_string(),
                    p.muted,
                    format!("{} {}: ...", tr(lang, "Диск", "Drive"), sys_drive),
                    p.muted,
                )
            };
        let prob_cnt = problem_devices.len();
        let prob_txt = format!(
            "{}: {}",
            tr(lang, "Проблемные устр.", "Problem devices"),
            prob_cnt
        );
        let prob_col = if prob_cnt > 0 { p.warm } else { p.green };
        let metrics = [
            (vram_txt, vram_col),
            (commit_txt, commit_col),
            (disk_txt, disk_col),
            (prob_txt, prob_col),
        ];
        for (i, (txt, col)) in metrics.iter().enumerate() {
            let m_rc = Rect::new(
                strip_rc.left + pad + i as i32 * (metric_w + gap),
                metric_y,
                metric_w,
                metric_h,
            );
            draw_round_box(hdc, m_rc, p.surface_alt, p.border, self.dip(6));
            draw_text(
                hdc,
                f_mono_s,
                *col,
                txt,
                Rect::new(m_rc.left + self.dip(8), m_rc.top, (m_rc.width() - self.dip(16)).max(20), m_rc.height()),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
        }
        cur_y += strip_h + gap;

        // ---- Optional Repair Result Banner ----
        if let Some(ref res) = last_repair {
            let b_rc = Rect::new(clip_rc.left, cur_y, clip_rc.width(), banner_h);
            let b_col = if res.ok { p.green } else { p.coral };
            draw_round_box(hdc, b_rc, p.surface_alt, b_col, self.dip(8));
            let line1 = format!(
                "[{}] {}: {}",
                if res.ok { "OK" } else { "ERR" },
                res.card_id,
                res.message
            );
            draw_text(
                hdc,
                f_small,
                p.text,
                &line1,
                Rect::new(b_rc.left + pad, b_rc.top + self.dip(5), b_rc.width() - pad * 2, self.dip(18)),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            let line2 = if !res.backup_paths.is_empty() {
                format!("Backup: {}", res.backup_paths.join(" | "))
            } else if !res.actions_taken.is_empty() {
                res.actions_taken.join(" · ")
            } else {
                tr(lang, "Изменения записаны в журнал восстановления.", "Recorded in recovery journal.").to_string()
            };
            draw_text(
                hdc,
                f_mono_s,
                p.muted,
                &line2,
                Rect::new(b_rc.left + pad, b_rc.top + self.dip(25), b_rc.width() - pad * 2, self.dip(18)),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            cur_y += banner_h + gap;
        }

        // ---- 2. Dynamic Doctor v2 Cards Grid (all cards in `DoctorCardId::ALL`, 2-col grid) ----
        let col_w = (clip_rc.width() - gap) / 2;
        let daemon_elev = self.snap.as_ref().is_some_and(|s| s.daemon_elevated);
        let proc_elev = rustwin_vram::nt_basis::is_process_elevated();

        for (idx, &card_id) in all_ids.iter().enumerate() {
            let row = (idx / 2) as i32;
            let col = (idx % 2) as i32;
            let cx = clip_rc.left + col * (col_w + gap);
            let cy = cur_y + row * (card_h + gap);
            let c_rc = Rect::new(cx, cy, col_w, card_h);

            let triage = cards.iter().find(|c| c.id == card_id);
            let (title, status_str, summary, req_admin) = if let Some(t) = triage {
                (
                    if lang == Lang::Ru {
                        t.title_ru.as_str()
                    } else {
                        t.title_en.as_str()
                    },
                    t.status.as_str(),
                    t.summary.as_str(),
                    t.requires_admin,
                )
            } else {
                (
                    doctor_card_fallback_title(card_id, lang),
                    "scan",
                    tr(lang, "Выполняется диагностика...", "Running triage..."),
                    doctor_card_requires_admin(card_id),
                )
            };

            let (pill_txt, pill_bg, card_border) = match status_str {
                "ok" => ("OK", p.green, p.border),
                "warn" => ("WARN", p.warm, p.warm),
                "error" => ("ERR", p.coral, p.coral),
                _ => ("...", p.pill_bg, p.border),
            };
            draw_round_box(hdc, c_rc, p.surface, card_border, self.dip(10));
            draw_top_specular(hdc, c_rc, p.specular, self.dip(10));

            let btn_w = self.dip(92);
            let btn_h = self.dip(26);
            let btn_rc = Rect::new(
                c_rc.right - pad - btn_w,
                c_rc.top + self.dip(10),
                btn_w,
                btn_h,
            );
            let is_busy = busy_card == Some(card_id);
            let btn_bg = if is_busy {
                p.track
            } else if status_str == "error" || status_str == "warn" {
                p.accent
            } else {
                p.pill_bg
            };
            let btn_fg = if is_busy {
                p.muted
            } else if status_str == "error" || status_str == "warn" {
                contrasting_ink(p.accent)
            } else {
                p.text
            };
            self.draw_btn(
                hdc,
                f_small,
                p,
                btn_rc,
                if is_busy {
                    "..."
                } else {
                    tr(lang, "Починить", "Repair")
                },
                btn_bg,
                btn_fg,
                HitAction::RunDoctorRepair(card_id),
            );

            let st_w = self.dip(48);
            let st_rc = Rect::new(
                btn_rc.left - self.dip(6) - st_w,
                c_rc.top + self.dip(13),
                st_w,
                self.dip(20),
            );
            draw_round_box(hdc, st_rc, pill_bg, pill_bg, self.dip(6));
            draw_text(
                hdc,
                f_mono_s,
                if status_str == "scan" {
                    p.muted
                } else {
                    contrasting_ink(pill_bg)
                },
                pill_txt,
                st_rc,
                DT_CENTER | DT_VCENTER | DT_SINGLELINE,
            );

            let title_rc = Rect::new(
                c_rc.left + pad,
                c_rc.top + self.dip(11),
                (st_rc.left - c_rc.left - pad - self.dip(6)).max(40),
                self.dip(22),
            );
            draw_text(
                hdc,
                f_sub,
                p.text,
                title,
                title_rc,
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );

            let sum_rc = Rect::new(
                c_rc.left + pad,
                c_rc.top + self.dip(40),
                (c_rc.width() - pad * 2).max(40),
                self.dip(18),
            );
            draw_text(
                hdc,
                f_small,
                p.muted,
                summary,
                sum_rc,
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );

            let (hint, hint_col) = if !req_admin {
                (
                    tr(lang, "Безопасный обратимый ремонт в 1 клик", "Safe 1-click reversible repair"),
                    p.muted,
                )
            } else if proc_elev || daemon_elev {
                (
                    tr(lang, "Готов в 1 клик (через Supervisor)", "Ready in 1 click (via Supervisor)"),
                    p.green,
                )
            } else {
                (
                    tr(lang, "1 клик (запросит UAC)", "1-click (UAC prompt)"),
                    p.cyan,
                )
            };
            draw_text(
                hdc,
                f_mono_s,
                hint_col,
                hint,
                Rect::new(c_rc.left + pad, c_rc.top + self.dip(60), (c_rc.width() - pad * 2).max(40), self.dip(16)),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
        }
        cur_y += grid_h + gap;

        // ---- 3. Monitor Control (DDC/CI) + Window Layout Lock Card ----
        let mon_rc = Rect::new(clip_rc.left, cur_y, clip_rc.width(), mon_h);
        draw_round_box(hdc, mon_rc, p.surface, p.border, self.dip(10));
        draw_top_specular(hdc, mon_rc, p.specular, self.dip(10));

        let restore_w = self.dip(156);
        let save_w = self.dip(140);
        let restore_rc = Rect::new(
            mon_rc.right - pad - restore_w,
            mon_rc.top + self.dip(9),
            restore_w,
            self.dip(26),
        );
        let save_rc = Rect::new(
            restore_rc.left - self.dip(8) - save_w,
            mon_rc.top + self.dip(9),
            save_w,
            self.dip(26),
        );
        self.draw_btn(
            hdc,
            f_small,
            p,
            save_rc,
            tr(lang, "Сохранить окна", "Save Windows"),
            p.pill_bg,
            p.cyan,
            HitAction::SaveWindowLayout,
        );
        self.draw_btn(
            hdc,
            f_small,
            p,
            restore_rc,
            tr(lang, "Восстановить окна", "Restore Windows"),
            p.pill_bg,
            p.text,
            HitAction::RestoreWindowLayout,
        );

        draw_text(
            hdc,
            f_sub,
            p.text,
            tr(
                lang,
                "Мониторы (DDC/CI) и фиксация раскладки окон",
                "Monitor Control (DDC/CI) & Window Layout Lock",
            ),
            Rect::new(
                mon_rc.left + pad,
                mon_rc.top + self.dip(10),
                (save_rc.left - mon_rc.left - pad - self.dip(8)).max(80),
                self.dip(24),
            ),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );

        let mut my = mon_rc.top + self.dip(44);
        if monitors.is_empty() {
            draw_text(
                hdc,
                f_small,
                p.muted,
                if loading {
                    tr(lang, "Поиск физических мониторов DDC/CI...", "Scanning physical DDC/CI monitors...")
                } else {
                    tr(lang, "Физические мониторы DDC/CI не обнаружены (возможно, ноутбук или HDR-блокировка).", "No physical DDC/CI monitors detected.")
                },
                Rect::new(mon_rc.left + pad, my, mon_rc.width() - pad * 2, self.dip(24)),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
        } else {
            for m in &monitors {
                let row_rc = Rect::new(mon_rc.left + pad, my, mon_rc.width() - pad * 2, self.dip(28));
                draw_round_box(hdc, row_rc, p.surface_alt, p.border, self.dip(6));

                let step_w = self.dip(58);
                let plus_rc = Rect::new(row_rc.right - self.dip(6) - step_w, row_rc.top + self.dip(2), step_w, self.dip(24));
                let minus_rc = Rect::new(plus_rc.left - self.dip(6) - step_w, row_rc.top + self.dip(2), step_w, self.dip(24));
                let val_w = self.dip(76);
                let val_rc = Rect::new(minus_rc.left - self.dip(8) - val_w, row_rc.top, val_w, row_rc.height());

                let cur_pct = match (m.brightness, m.max_brightness) {
                    (Some(cur), Some(max)) if max > 0 => {
                        let cur_u64 = u64::from(cur);
                        let max_u64 = u64::from(max);
                        ((cur_u64.saturating_mul(100).saturating_add(max_u64 / 2)) / max_u64)
                            .min(100) as u32
                    }
                    (Some(cur), _) => cur.min(100),
                    _ => 50,
                };
                if m.ddc_supported {
                    self.draw_btn(
                        hdc,
                        f_mono_s,
                        p,
                        minus_rc,
                        "-10%",
                        p.pill_bg,
                        p.text,
                        HitAction::SetMonitorBrightness(m.index, cur_pct.saturating_sub(10)),
                    );
                    self.draw_btn(
                        hdc,
                        f_mono_s,
                        p,
                        plus_rc,
                        "+10%",
                        p.pill_bg,
                        p.text,
                        HitAction::SetMonitorBrightness(m.index, (cur_pct + 10).min(100)),
                    );
                }

                let val_txt = if m.ddc_supported && m.brightness.is_some() {
                    format!("{cur_pct}%")
                } else {
                    "N/A".to_string()
                };
                draw_text(
                    hdc,
                    f_mono_s,
                    if m.ddc_supported { p.cyan } else { p.muted },
                    &val_txt,
                    val_rc,
                    DT_RIGHT | DT_VCENTER | DT_SINGLELINE,
                );

                let name = if m.description.trim().is_empty() {
                    format!("#{} {}", m.index + 1, m.device_name)
                } else {
                    format!("#{} {} ({})", m.index + 1, m.description, m.device_name)
                };
                draw_text(
                    hdc,
                    f_small,
                    p.text,
                    &name,
                    Rect::new(
                        row_rc.left + self.dip(8),
                        row_rc.top,
                        (val_rc.left - row_rc.left - self.dip(12)).max(40),
                        row_rc.height(),
                    ),
                    DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                );
                my += mon_row_h;
            }
        }
        cur_y += mon_h + gap;

        // ---- 4. Win7 Sovereignty, Safe PATH & Classic .cpl (1-click) ----
        let sov_rc = Rect::new(clip_rc.left, cur_y, clip_rc.width(), sov_h);
        draw_round_box(hdc, sov_rc, p.surface, p.border, self.dip(10));
        draw_top_specular(hdc, sov_rc, p.specular, self.dip(10));

        let act_w = self.dip(136);
        let clarity_rc = Rect::new(
            sov_rc.right - pad - act_w,
            sov_rc.top + self.dip(10),
            act_w,
            self.dip(28),
        );
        self.draw_btn(
            hdc,
            f_small,
            p,
            clarity_rc,
            tr(lang, "Чёткость Win7", "Win7 Clarity"),
            p.pill_bg,
            p.cyan,
            HitAction::ApplyWin7Clarity,
        );

        let sov_summary = if let Some(ref s) = sovereignty {
            let yn = |b: bool| if b { "ON" } else { "off" };
            format!(
                "{}: Scrollbars={} · InstantAnim={} · AccentBars={} · WU-NoDrv={} · OneDrive-KFM={}",
                tr(lang, "Win7 Суверенитет", "Win7 Sovereignty"),
                yn(s.always_show_scrollbars),
                yn(s.instant_animations),
                yn(s.accent_titlebars),
                yn(s.wu_drivers_blocked),
                yn(s.onedrive_kfm_blocked),
            )
        } else {
            format!("{}: ...", tr(lang, "Win7 Суверенитет", "Win7 Sovereignty"))
        };
        draw_text(
            hdc,
            f_small,
            p.text,
            &sov_summary,
            Rect::new(
                sov_rc.left + pad,
                sov_rc.top + self.dip(12),
                (clarity_rc.left - sov_rc.left - pad - self.dip(8)).max(60),
                self.dip(24),
            ),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );

        let path_btn_rc = Rect::new(
            sov_rc.right - pad - act_w,
            sov_rc.top + self.dip(48),
            act_w,
            self.dip(28),
        );
        let path_has_issues = path_audit.as_ref().is_some_and(|a| {
            !a.dead_entries.is_empty() || !a.duplicate_entries.is_empty() || a.over_2047_warn
        });
        self.draw_btn(
            hdc,
            f_small,
            p,
            path_btn_rc,
            tr(lang, "Очистить PATH", "Clean PATH"),
            if path_has_issues { p.warm } else { p.pill_bg },
            if path_has_issues { contrasting_ink(p.warm) } else { p.text },
            HitAction::CleanUserPath,
        );

        let (path_summary, path_col) = if let Some(ref a) = path_audit {
            let col = if a.over_4095_danger {
                p.coral
            } else if a.over_2047_warn || !a.dead_entries.is_empty() || !a.duplicate_entries.is_empty() {
                p.warm
            } else {
                p.green
            };
            (
                format!(
                    "User PATH: raw {} / exp {} · {} {} · {} {}",
                    a.raw_len,
                    a.expanded_len,
                    tr(lang, "битых:", "dead:"),
                    a.dead_entries.len(),
                    tr(lang, "дублей:", "dupes:"),
                    a.duplicate_entries.len(),
                ),
                col,
            )
        } else {
            ("User PATH: ...".to_string(), p.muted)
        };
        draw_text(
            hdc,
            f_mono_s,
            path_col,
            &path_summary,
            Rect::new(
                sov_rc.left + pad,
                sov_rc.top + self.dip(50),
                (path_btn_rc.left - sov_rc.left - pad - self.dip(8)).max(60),
                self.dip(24),
            ),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );

        // Classic Win32 .cpl / .msc launcher strip
        draw_text(
            hdc,
            f_small,
            p.muted,
            tr(lang, "Классические апплеты Win32 (System32):", "Classic Win32 Applets (System32):"),
            Rect::new(sov_rc.left + pad, sov_rc.top + self.dip(84), sov_rc.width() - pad * 2, self.dip(18)),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );

        let applets = [
            (ClassicApplet::Ncpa, "ncpa.cpl"),
            (ClassicApplet::Mmsys, "mmsys.cpl"),
            (ClassicApplet::PerfmonRel, "perfmon /rel"),
            (ClassicApplet::DevMgmt, "devmgmt.msc"),
            (
                ClassicApplet::DevicesPrinters,
                tr(lang, "Принтеры", "Printers"),
            ),
            (ClassicApplet::Fonts, tr(lang, "Шрифты", "Fonts")),
        ];
        let app_gap = self.dip(6);
        let app_n = applets.len() as i32;
        let app_w = (sov_rc.width() - pad * 2 - app_gap * (app_n - 1)) / app_n;
        let app_y = sov_rc.top + self.dip(106);
        let app_h = self.dip(28);
        for (i, (kind, lbl)) in applets.iter().enumerate() {
            let a_rc = Rect::new(
                sov_rc.left + pad + i as i32 * (app_w + app_gap),
                app_y,
                app_w,
                app_h,
            );
            self.draw_btn(
                hdc,
                f_small,
                p,
                a_rc,
                lbl,
                p.pill_bg,
                p.text,
                HitAction::LaunchClassicApplet(*kind),
            );
        }

        clip_hits_to_rect(&mut self.hits, hits_start, clip_rc);
        if clip_rgn != 0 {
            unsafe {
                let _ = SelectClipRgn(hdc, 0);
                let _ = DeleteObject(clip_rgn);
            }
        }
        if max_scroll > 0 {
            let sb_x = area.right - self.dip(6);
            draw_scrollbar(
                hdc,
                Rect::new(sb_x, area.top, self.dip(4), vp_h),
                self.doctor_scroll as usize,
                vp_h as usize,
                total_nat_h as usize,
                p.track,
                p.border,
            );
        }
        if confirm_h > 0 {
            let act_y = area.bottom - confirm_h + self.dip(4);
            let prompt = tr(
                lang,
                "Перезагрузить компьютер прямо сейчас?",
                "Reboot this computer immediately?",
            );
            self.paint_confirm_bar(hdc, p, f_sub, f_small, area, act_y, prompt);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn paint_system_services(
        &mut self,
        hdc: isize,
        area: Rect,
        p: &Palette,
        f_sub: isize,
        f_body: isize,
        f_small: isize,
        f_mono_s: isize,
    ) {
        let lang = self.lang;
        let ip = self.dip(12);
        let card = Rect::new(area.left, area.top, area.width(), area.height());
        draw_round_box(hdc, card, p.surface, p.border, self.dip(10));
        draw_top_specular(hdc, card, p.specular, self.dip(10));

        let filtered = self.filtered_services_indices();
        let running_cnt = self
            .services
            .iter()
            .filter(|s| s.state == subsystems::ServiceState::Running)
            .count();

        // Top toolbar: search box + stats + Refresh
        let tb_y = card.top + self.dip(8);
        let tb_h = self.dip(30);
        let ref_w = self.dip(92);
        let ref_rc = Rect::new(card.right - ip - ref_w, tb_y, ref_w, tb_h);
        self.draw_btn(
            hdc,
            f_small,
            p,
            ref_rc,
            if self.services_loading {
                tr(lang, "Скан...", "Loading...")
            } else {
                tr(lang, "Обновить", "Refresh")
            },
            p.pill_bg,
            p.cyan,
            HitAction::RefreshServices,
        );

        let search_w = self.dip(250).min((card.width() * 36) / 100);
        let search_rc = Rect::new(card.left + ip, tb_y, search_w, tb_h);
        if self.search_focused {
            draw_round_box_stroke(hdc, search_rc, p.track, p.accent, self.dip(7), self.dip(2).max(2));
        } else {
            draw_round_box(
                hdc,
                search_rc,
                p.track,
                if self.services_search.is_empty() { p.border } else { p.accent },
                self.dip(7),
            );
        }
        let search_txt = if self.services_search.is_empty() {
            let ph = tr(lang, "Поиск служб (Ctrl+F)...", "Filter services (Ctrl+F)...");
            if self.search_focused {
                format!("| {ph}")
            } else {
                ph.to_string()
            }
        } else {
            format!("{}|", self.services_search)
        };
        draw_text(
            hdc,
            f_small,
            if self.services_search.is_empty() { p.muted } else { p.text },
            &search_txt,
            Rect::new(search_rc.left + self.dip(10), search_rc.top, search_rc.width() - self.dip(16), tb_h),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        self.hits.push(HitZone {
            rect: search_rc,
            action: HitAction::FocusSearch,
        });

        let stat_x = search_rc.right + self.dip(12);
        let stat_w = (ref_rc.left - stat_x - self.dip(8)).max(120);
        let stat_txt = format!(
            "{}: {} · {}: {} · {}: {}",
            tr(lang, "Служб", "Services"),
            filtered.len(),
            tr(lang, "Работает", "Running"),
            running_cnt,
            tr(lang, "Защищено", "Core"),
            subsystems::PROTECTED_CORE_SERVICES.len(),
        );
        draw_text(
            hdc,
            f_mono_s,
            p.muted,
            &stat_txt,
            Rect::new(stat_x, tb_y, stat_w, tb_h),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );

        // Column header
        let hdr_y = tb_y + tb_h + self.dip(6);
        let hdr_h = self.dip(24);
        let list_left = card.left + self.dip(8);
        let list_w = card.width() - self.dip(24);
        let col_state_w = self.dip(104);
        let col_start_w = self.dip(84);
        let col_pid_w = self.dip(66);
        let col_name_w = (list_w - col_state_w - col_start_w - col_pid_w - self.dip(16)).max(160);

        fill_solid(hdc, Rect::new(list_left, hdr_y, list_w, hdr_h), p.surface_alt);
        draw_text(
            hdc,
            f_mono_s,
            p.muted,
            tr(lang, "СЛУЖБА / ОПИСАНИЕ", "SERVICE / DISPLAY NAME"),
            Rect::new(list_left + self.dip(8), hdr_y, col_name_w, hdr_h),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );
        draw_text(
            hdc,
            f_mono_s,
            p.muted,
            tr(lang, "СТАТУС", "STATE"),
            Rect::new(list_left + col_name_w + self.dip(8), hdr_y, col_state_w, hdr_h),
            DT_CENTER | DT_VCENTER | DT_SINGLELINE,
        );
        draw_text(
            hdc,
            f_mono_s,
            p.muted,
            tr(lang, "ЗАПУСК", "START"),
            Rect::new(list_left + col_name_w + col_state_w + self.dip(8), hdr_y, col_start_w, hdr_h),
            DT_CENTER | DT_VCENTER | DT_SINGLELINE,
        );
        draw_text(
            hdc,
            f_mono_s,
            p.muted,
            "PID",
            Rect::new(
                list_left + col_name_w + col_state_w + col_start_w + self.dip(8),
                hdr_y,
                col_pid_w,
                hdr_h,
            ),
            DT_RIGHT | DT_VCENTER | DT_SINGLELINE,
        );

        // Action bar height at bottom
        let act_h = self.dip(46);
        let act_y = card.bottom - act_h - self.dip(6);
        let list_top = hdr_y + hdr_h + self.dip(2);
        let list_h = (act_y - list_top - self.dip(6)).max(60);
        let row_h = self.dip(30);
        let vis_rows = (list_h / row_h).max(1) as usize;
        self.last_services_vis_rows = vis_rows;
        let max_sc = filtered.len().saturating_sub(vis_rows);
        if self.services_scroll > max_sc {
            self.services_scroll = max_sc;
        }

        if self.services_loading && self.services.is_empty() {
            draw_text(
                hdc,
                f_body,
                p.muted,
                tr(lang, "Загрузка служб Windows (SCM)...", "Enumerating Windows services (SCM)..."),
                Rect::new(list_left + self.dip(12), list_top + self.dip(14), list_w, self.dip(24)),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE,
            );
        } else {
            for vr in 0..vis_rows {
                let Some(&idx) = filtered.get(self.services_scroll + vr) else {
                    break;
                };
                let svc = &self.services[idx];
                let ry = list_top + vr as i32 * row_h;
                let rrc = Rect::new(list_left, ry, list_w, row_h - 1);
                let sel = self.selected_service_name.as_deref() == Some(svc.name.as_str());
                let hov = rrc.contains(self.hover_pt.0, self.hover_pt.1);
                if sel {
                    draw_round_box(hdc, rrc, p.selected, p.accent, self.dip(5));
                } else if hov {
                    draw_round_box(hdc, rrc, p.hover, p.hover, self.dip(5));
                } else if vr % 2 == 1 {
                    fill_solid(hdc, rrc, p.surface_alt);
                }

                // Core lock badge if protected
                let mut name_x = list_left + self.dip(8);
                let mut name_avail = col_name_w - self.dip(8);
                if svc.protected {
                    let b_w = self.dip(42);
                    let b_rc = Rect::new(name_x, ry + (row_h - self.dip(18)) / 2, b_w, self.dip(18));
                    draw_round_box(hdc, b_rc, p.track, p.warm, self.dip(4));
                    draw_text(
                        hdc,
                        f_mono_s,
                        p.warm,
                        "CORE",
                        b_rc,
                        DT_CENTER | DT_VCENTER | DT_SINGLELINE,
                    );
                    name_x = b_rc.right + self.dip(6);
                    name_avail = (name_avail - b_w - self.dip(6)).max(60);
                }

                let full_name = if svc.display_name.eq_ignore_ascii_case(&svc.name) {
                    svc.name.clone()
                } else {
                    format!("{}  ({})", svc.display_name, svc.name)
                };
                draw_text(
                    hdc,
                    f_small,
                    p.text,
                    &full_name,
                    Rect::new(name_x, ry, name_avail, row_h),
                    DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                );

                // State badge
                let st_col = match svc.state {
                    subsystems::ServiceState::Running => p.green,
                    subsystems::ServiceState::Stopped => p.muted,
                    subsystems::ServiceState::Other => p.warm,
                };
                let st_rc = Rect::new(
                    list_left + col_name_w + self.dip(12),
                    ry + (row_h - self.dip(18)) / 2,
                    col_state_w - self.dip(8),
                    self.dip(18),
                );
                draw_round_box(hdc, st_rc, p.track, st_col, self.dip(4));
                draw_text(
                    hdc,
                    f_mono_s,
                    st_col,
                    svc.state.label(lang),
                    st_rc,
                    DT_CENTER | DT_VCENTER | DT_SINGLELINE,
                );

                // Start type
                let start_col = match svc.start_type {
                    subsystems::ServiceStartType::Auto => p.cyan,
                    subsystems::ServiceStartType::Disabled => p.coral,
                    _ => p.muted,
                };
                draw_text(
                    hdc,
                    f_mono_s,
                    start_col,
                    svc.start_type.label(lang),
                    Rect::new(
                        list_left + col_name_w + col_state_w + self.dip(8),
                        ry,
                        col_start_w,
                        row_h,
                    ),
                    DT_CENTER | DT_VCENTER | DT_SINGLELINE,
                );

                // PID
                let pid_txt = if svc.pid > 0 { svc.pid.to_string() } else { "—".into() };
                draw_text(
                    hdc,
                    f_mono_s,
                    p.muted,
                    &pid_txt,
                    Rect::new(
                        list_left + col_name_w + col_state_w + col_start_w + self.dip(8),
                        ry,
                        col_pid_w,
                        row_h,
                    ),
                    DT_RIGHT | DT_VCENTER | DT_SINGLELINE,
                );

                self.hits.push(HitZone {
                    rect: rrc,
                    action: HitAction::SelectService(svc.name.clone()),
                });
            }
        }

        let sb_rc = Rect::new(card.right - self.dip(12), list_top, self.dip(5), list_h);
        draw_scrollbar(hdc, sb_rc, self.services_scroll, vis_rows, filtered.len(), p.track, p.border);

        // Inline confirm bar OR action buttons
        if let Some(ConfirmAction::MutateService { name, display_name, op }) = self.confirm.clone() {
            let verb = match op {
                subsystems::ServiceOp::Stop => tr(lang, "Остановить службу", "Stop service"),
                subsystems::ServiceOp::SetDisabled => tr(lang, "Отключить службу", "Disable service"),
                subsystems::ServiceOp::Start => tr(lang, "Запустить службу", "Start service"),
                subsystems::ServiceOp::SetManual => tr(lang, "Вручную", "Set Manual"),
            };
            let prompt = format!("{verb}: {display_name} ({name})?");
            self.paint_confirm_bar(
                hdc,
                p,
                f_sub,
                f_small,
                Rect::new(list_left, act_y, list_w + self.dip(8), act_h),
                act_y,
                &prompt,
            );
        } else {
            let bw = self.dip(112);
            let bgap = self.dip(8);
            let by = act_y + self.dip(8);
            let bh = self.dip(30);
            let b1 = Rect::new(list_left, by, bw, bh);
            let b2 = Rect::new(b1.right + bgap, by, bw, bh);
            let b3 = Rect::new(b2.right + bgap, by, bw, bh);
            let b4 = Rect::new(b3.right + bgap, by, bw, bh);
            self.draw_btn(
                hdc,
                f_small,
                p,
                b1,
                tr(lang, "Запустить", "Start"),
                p.pill_bg,
                p.green,
                HitAction::ServiceOp(subsystems::ServiceOp::Start),
            );
            self.draw_btn(
                hdc,
                f_small,
                p,
                b2,
                tr(lang, "Остановить", "Stop"),
                p.pill_bg,
                p.warm,
                HitAction::ServiceOp(subsystems::ServiceOp::Stop),
            );
            self.draw_btn(
                hdc,
                f_small,
                p,
                b3,
                tr(lang, "Вручную", "Manual"),
                p.pill_bg,
                p.cyan,
                HitAction::ServiceOp(subsystems::ServiceOp::SetManual),
            );
            self.draw_btn(
                hdc,
                f_small,
                p,
                b4,
                tr(lang, "Отключить", "Disable"),
                p.pill_bg,
                p.coral,
                HitAction::ServiceOp(subsystems::ServiceOp::SetDisabled),
            );

            let hint_x = b4.right + self.dip(12);
            let hint_w = (card.right - ip - hint_x).max(60);
            draw_text(
                hdc,
                f_mono_s,
                p.muted,
                tr(
                    lang,
                    "CORE-службы защищены от отключения · Журнал изменений активен",
                    "CORE services protected · Change journal active",
                ),
                Rect::new(hint_x, by, hint_w, bh),
                DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn paint_system_tasks(
        &mut self,
        hdc: isize,
        area: Rect,
        p: &Palette,
        f_sub: isize,
        f_body: isize,
        f_small: isize,
        f_mono_s: isize,
    ) {
        let lang = self.lang;
        let ip = self.dip(12);
        let card = Rect::new(area.left, area.top, area.width(), area.height());
        draw_round_box(hdc, card, p.surface, p.border, self.dip(10));
        draw_top_specular(hdc, card, p.specular, self.dip(10));

        let filtered = self.filtered_tasks_indices();
        let enabled_cnt = self.tasks.iter().filter(|t| t.enabled).count();

        let tb_y = card.top + self.dip(8);
        let tb_h = self.dip(30);
        let ref_w = self.dip(92);
        let ref_rc = Rect::new(card.right - ip - ref_w, tb_y, ref_w, tb_h);
        self.draw_btn(
            hdc,
            f_small,
            p,
            ref_rc,
            if self.tasks_loading {
                tr(lang, "Скан...", "Loading...")
            } else {
                tr(lang, "Обновить", "Refresh")
            },
            p.pill_bg,
            p.cyan,
            HitAction::RefreshTasks,
        );

        let search_w = self.dip(250).min((card.width() * 36) / 100);
        let search_rc = Rect::new(card.left + ip, tb_y, search_w, tb_h);
        if self.search_focused {
            draw_round_box_stroke(hdc, search_rc, p.track, p.accent, self.dip(7), self.dip(2).max(2));
        } else {
            draw_round_box(
                hdc,
                search_rc,
                p.track,
                if self.tasks_search.is_empty() { p.border } else { p.accent },
                self.dip(7),
            );
        }
        let search_txt = if self.tasks_search.is_empty() {
            let ph = tr(lang, "Поиск задач (Ctrl+F)...", "Filter tasks (Ctrl+F)...");
            if self.search_focused {
                format!("| {ph}")
            } else {
                ph.to_string()
            }
        } else {
            format!("{}|", self.tasks_search)
        };
        draw_text(
            hdc,
            f_small,
            if self.tasks_search.is_empty() { p.muted } else { p.text },
            &search_txt,
            Rect::new(search_rc.left + self.dip(10), search_rc.top, search_rc.width() - self.dip(16), tb_h),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        self.hits.push(HitZone {
            rect: search_rc,
            action: HitAction::FocusSearch,
        });

        let stat_x = search_rc.right + self.dip(12);
        let stat_w = (ref_rc.left - stat_x - self.dip(8)).max(120);
        let stat_txt = format!(
            "{}: {} · {}: {}",
            tr(lang, "Задач", "Tasks"),
            filtered.len(),
            tr(lang, "Активно", "Enabled"),
            enabled_cnt,
        );
        draw_text(
            hdc,
            f_mono_s,
            p.muted,
            &stat_txt,
            Rect::new(stat_x, tb_y, stat_w, tb_h),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );

        let hdr_y = tb_y + tb_h + self.dip(6);
        let hdr_h = self.dip(24);
        let list_left = card.left + self.dip(8);
        let list_w = card.width() - self.dip(24);
        let col_state_w = self.dip(104);
        let col_name_w = (list_w - col_state_w - self.dip(12)).max(180);

        fill_solid(hdc, Rect::new(list_left, hdr_y, list_w, hdr_h), p.surface_alt);
        draw_text(
            hdc,
            f_mono_s,
            p.muted,
            tr(lang, "ЗАДАЧА / ПУТЬ В ПЛАНИРОВЩИКЕ", "SCHEDULED TASK PATH"),
            Rect::new(list_left + self.dip(8), hdr_y, col_name_w, hdr_h),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );
        draw_text(
            hdc,
            f_mono_s,
            p.muted,
            tr(lang, "СТАТУС", "STATUS"),
            Rect::new(list_left + col_name_w + self.dip(8), hdr_y, col_state_w, hdr_h),
            DT_CENTER | DT_VCENTER | DT_SINGLELINE,
        );

        let act_h = self.dip(46);
        let act_y = card.bottom - act_h - self.dip(6);
        let list_top = hdr_y + hdr_h + self.dip(2);
        let list_h = (act_y - list_top - self.dip(6)).max(60);
        let row_h = self.dip(30);
        let vis_rows = (list_h / row_h).max(1) as usize;
        self.last_tasks_vis_rows = vis_rows;
        let max_sc = filtered.len().saturating_sub(vis_rows);
        if self.tasks_scroll > max_sc {
            self.tasks_scroll = max_sc;
        }

        if self.tasks_loading && self.tasks.is_empty() {
            draw_text(
                hdc,
                f_body,
                p.muted,
                tr(lang, "Чтение TaskCache реестра Windows...", "Reading Windows TaskCache registry..."),
                Rect::new(list_left + self.dip(12), list_top + self.dip(14), list_w, self.dip(24)),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE,
            );
        } else {
            for vr in 0..vis_rows {
                let Some(&idx) = filtered.get(self.tasks_scroll + vr) else {
                    break;
                };
                let task = &self.tasks[idx];
                let ry = list_top + vr as i32 * row_h;
                let rrc = Rect::new(list_left, ry, list_w, row_h - 1);
                let sel = self.selected_task_path.as_deref() == Some(task.path.as_str());
                let hov = rrc.contains(self.hover_pt.0, self.hover_pt.1);
                if sel {
                    draw_round_box(hdc, rrc, p.selected, p.accent, self.dip(5));
                } else if hov {
                    draw_round_box(hdc, rrc, p.hover, p.hover, self.dip(5));
                } else if vr % 2 == 1 {
                    fill_solid(hdc, rrc, p.surface_alt);
                }

                let mut tx = list_left + self.dip(8);
                let mut tw = col_name_w - self.dip(8);
                if task.protected {
                    let b_w = self.dip(42);
                    let b_rc = Rect::new(tx, ry + (row_h - self.dip(18)) / 2, b_w, self.dip(18));
                    draw_round_box(hdc, b_rc, p.track, p.warm, self.dip(4));
                    draw_text(
                        hdc,
                        f_mono_s,
                        p.warm,
                        "CORE",
                        b_rc,
                        DT_CENTER | DT_VCENTER | DT_SINGLELINE,
                    );
                    tx = b_rc.right + self.dip(6);
                    tw = (tw - b_w - self.dip(6)).max(60);
                }

                draw_text(
                    hdc,
                    f_small,
                    p.text,
                    &task.path,
                    Rect::new(tx, ry, tw, row_h),
                    DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                );

                let st_col = if task.enabled { p.green } else { p.coral };
                let st_lbl = if task.enabled {
                    if task.status_text.eq_ignore_ascii_case("Running") {
                        tr(lang, "Работает", "Running")
                    } else {
                        tr(lang, "Включена", "Enabled")
                    }
                } else {
                    tr(lang, "Отключена", "Disabled")
                };
                let st_rc = Rect::new(
                    list_left + col_name_w + self.dip(12),
                    ry + (row_h - self.dip(18)) / 2,
                    col_state_w - self.dip(8),
                    self.dip(18),
                );
                draw_round_box(hdc, st_rc, p.track, st_col, self.dip(4));
                draw_text(
                    hdc,
                    f_mono_s,
                    st_col,
                    st_lbl,
                    st_rc,
                    DT_CENTER | DT_VCENTER | DT_SINGLELINE,
                );

                self.hits.push(HitZone {
                    rect: rrc,
                    action: HitAction::SelectTask(task.path.clone()),
                });
            }
        }

        let sb_rc = Rect::new(card.right - self.dip(12), list_top, self.dip(5), list_h);
        draw_scrollbar(hdc, sb_rc, self.tasks_scroll, vis_rows, filtered.len(), p.track, p.border);

        if let Some(ConfirmAction::MutateTask { name, enable, .. }) = self.confirm.clone() {
            let prompt = if enable {
                format!("{}: {name}?", tr(lang, "Включить задачу", "Enable scheduled task"))
            } else {
                format!("{}: {name}?", tr(lang, "Отключить задачу", "Disable scheduled task"))
            };
            self.paint_confirm_bar(
                hdc,
                p,
                f_sub,
                f_small,
                Rect::new(list_left, act_y, list_w + self.dip(8), act_h),
                act_y,
                &prompt,
            );
        } else {
            let sel_enabled = self
                .selected_task_path
                .as_deref()
                .and_then(|sp| self.tasks.iter().find(|t| t.path == sp))
                .map(|t| t.enabled);
            let btn_lbl = match sel_enabled {
                Some(true) => tr(lang, "Отключить задачу", "Disable Task"),
                Some(false) => tr(lang, "Включить задачу", "Enable Task"),
                None => tr(lang, "Вкл / Откл задачу", "Enable / Disable Task"),
            };
            let btn_fg = match sel_enabled {
                Some(true) => p.coral,
                Some(false) => p.green,
                None => p.text,
            };
            let by = act_y + self.dip(8);
            let bh = self.dip(30);
            let b1 = Rect::new(list_left, by, self.dip(180), bh);
            self.draw_btn(
                hdc,
                f_small,
                p,
                b1,
                btn_lbl,
                p.pill_bg,
                btn_fg,
                HitAction::ToggleTaskSelected,
            );
            draw_text(
                hdc,
                f_mono_s,
                p.muted,
                tr(
                    lang,
                    "Нативный реестр TaskCache · CORE-задачи защищены",
                    "Native TaskCache registry · CORE tasks protected",
                ),
                Rect::new(b1.right + self.dip(12), by, (card.right - ip - b1.right - self.dip(12)).max(60), bh),
                DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn paint_system_net_disk(
        &mut self,
        hdc: isize,
        area: Rect,
        p: &Palette,
        f_sub: isize,
        f_body: isize,
        f_small: isize,
        f_mono_s: isize,
    ) {
        let lang = self.lang;
        let ip = self.dip(12);
        let gap = self.dip(8);

        // ---- 1. Top Drives + WHQL DriverStore + SSD TRIM / Disk Optimization + Top Folders Card ----
        let top_h = self.dip(132);
        let top_rc = Rect::new(area.left, area.top, area.width(), top_h);
        self.draw_card_box(hdc, top_rc, p.surface, p.border, p.specular, 10);

        let drv_w = self.dip(250).min((top_rc.width() * 30) / 100);
        let drv_rc = Rect::new(
            top_rc.right - ip - drv_w,
            top_rc.top + self.dip(8),
            drv_w,
            self.dip(54),
        );
        draw_round_box(hdc, drv_rc, p.surface_alt, p.border, self.card_radius(8));
        let ds = &self.net_disk.driverstore;
        draw_text(
            hdc,
            f_mono_s,
            p.cyan,
            &format!(
                "WHQL DriverStore · OEM: {}",
                ds.total_oem_packages
            ),
            Rect::new(drv_rc.left + self.dip(10), drv_rc.top + self.dip(6), drv_rc.width() - self.dip(16), self.dip(18)),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        let dup_txt = if ds.duplicate_providers > 0 {
            format!(
                "{}: {} ({} ×{})",
                tr(lang, "Дубли поставщиков", "Dup providers"),
                ds.duplicate_providers,
                ds.top_duplicate_provider,
                ds.top_duplicate_count
            )
        } else {
            tr(lang, "Дубликатов драйверов не найдено", "No duplicate OEM providers").to_string()
        };
        draw_text(
            hdc,
            f_small,
            if ds.duplicate_providers > 0 { p.warm } else { p.green },
            &dup_txt,
            Rect::new(drv_rc.left + self.dip(10), drv_rc.top + self.dip(28), drv_rc.width() - self.dip(16), self.dip(18)),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );

        // Fixed local drive mini-cards
        let drives_avail_w = (drv_rc.left - top_rc.left - ip - self.dip(10)).max(160);
        let drives = self.net_disk.drives.clone();
        if drives.is_empty() {
            draw_text(
                hdc,
                f_body,
                p.muted,
                if self.net_disk_loading {
                    tr(lang, "Сканирование дисков и DriverStore...", "Scanning drives & DriverStore...")
                } else {
                    tr(lang, "Нет данных о локальных дисках", "No fixed local drives detected")
                },
                Rect::new(top_rc.left + ip, top_rc.top + self.dip(16), drives_avail_w, self.dip(24)),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE,
            );
        } else {
            let show_n = drives.len().min(4);
            let card_gap = self.dip(8);
            let card_w = ((drives_avail_w - card_gap * (show_n as i32 - 1)) / show_n as i32).max(self.dip(110));
            for (i, d) in drives.iter().take(show_n).enumerate() {
                let d_rc = Rect::new(
                    top_rc.left + ip + i as i32 * (card_w + card_gap),
                    top_rc.top + self.dip(8),
                    card_w,
                    self.dip(54),
                );
                let sel = self.net_disk.selected_drive.eq_ignore_ascii_case(&d.letter);
                draw_round_box(
                    hdc,
                    d_rc,
                    if sel { p.selected } else { p.surface_alt },
                    if sel { p.accent } else { p.border },
                    self.card_radius(8),
                );
                let pct_col = if d.used_pct >= 90.0 {
                    p.coral
                } else if d.used_pct >= 75.0 {
                    p.warm
                } else {
                    p.green
                };
                let drv_kind = if d.bus_type.eq_ignore_ascii_case("USB") {
                    WinStockKind::DriveRemove
                } else {
                    WinStockKind::DriveFixed
                };
                let drv_ico_dx = self.draw_win_section_icon(
                    hdc,
                    d_rc.left + self.dip(8),
                    d_rc.top + self.dip(4),
                    self.dip(20),
                    drv_kind,
                );
                draw_text(
                    hdc,
                    f_sub,
                    p.text,
                    &d.letter,
                    Rect::new(
                        d_rc.left + self.dip(8) + drv_ico_dx,
                        d_rc.top + self.dip(4),
                        self.dip(28),
                        self.dip(20),
                    ),
                    DT_LEFT | DT_VCENTER | DT_SINGLELINE,
                );
                let media_lbl = if d.bus_type.eq_ignore_ascii_case("NVMe") {
                    "NVMe"
                } else {
                    match d.is_ssd {
                        Some(true) => "SSD",
                        Some(false) => "HDD",
                        None => "DISK",
                    }
                };
                let mut smart_parts: Vec<String> = vec![media_lbl.to_string()];
                if d.volume_dirty == Some(true) {
                    smart_parts.push("!DIRTY".to_string());
                }
                if let Some(temp) = d.temp_celsius {
                    smart_parts.push(format!("{temp}°C"));
                }
                if let Some(wear) = d.wear_pct {
                    smart_parts.push(format!("{wear}%"));
                } else if d.temp_celsius.is_none()
                    && let Some(pd) = d.physical_drive
                {
                    smart_parts.push(format!("Disk{pd}"));
                }
                let smart_lbl = smart_parts.join(" · ");
                let smart_col = if d.volume_dirty == Some(true)
                    || d.temp_celsius.is_some_and(|t| t >= 75)
                    || d.wear_pct.is_some_and(|w| w >= 95)
                    || d.spare_pct.is_some_and(|sp| sp <= 10)
                    || d.media_errors.is_some_and(|m| m > 0)
                {
                    p.coral
                } else if d.temp_celsius.is_some_and(|t| t >= 70)
                    || d.wear_pct.is_some_and(|w| w >= 90)
                    || d.spare_pct.is_some_and(|sp| sp <= 20)
                    || d.is_ssd == Some(false)
                {
                    p.warm
                } else if d.is_ssd == Some(true) || d.bus_type.eq_ignore_ascii_case("NVMe") {
                    p.cyan
                } else {
                    p.muted
                };
                let smart_x = d_rc.left + self.dip(34) + drv_ico_dx;
                let smart_w = (d_rc.right - self.dip(48) - smart_x).max(self.dip(20));
                draw_text(
                    hdc,
                    f_mono_s,
                    smart_col,
                    &smart_lbl,
                    Rect::new(smart_x, d_rc.top + self.dip(5), smart_w, self.dip(18)),
                    DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                );
                draw_text(
                    hdc,
                    f_mono_s,
                    pct_col,
                    &format!("{:.0}%", d.used_pct),
                    Rect::new(d_rc.right - self.dip(46), d_rc.top + self.dip(4), self.dip(38), self.dip(20)),
                    DT_RIGHT | DT_VCENTER | DT_SINGLELINE,
                );
                draw_text(
                    hdc,
                    f_mono_s,
                    p.muted,
                    &format!("{:.0}/{:.0} GB ({:.0} free)", d.used_gb, d.total_gb, d.free_gb),
                    Rect::new(d_rc.left + self.dip(8), d_rc.top + self.dip(23), d_rc.width() - self.dip(14), self.dip(16)),
                    DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                );
                let bar_w = (d_rc.width() - self.dip(16)).max(20);
                let bar_rc = Rect::new(d_rc.left + self.dip(8), d_rc.bottom - self.dip(10), bar_w, self.dip(5));
                draw_round_box(hdc, bar_rc, p.track, p.track, self.dip(3));
                let fill_w = ((bar_w as f64 * (d.used_pct / 100.0)) as i32).clamp(2, bar_w);
                draw_round_box(
                    hdc,
                    Rect::new(bar_rc.left, bar_rc.top, fill_w, bar_rc.height()),
                    pct_col,
                    pct_col,
                    self.dip(3),
                );
                self.hits.push(HitZone {
                    rect: d_rc,
                    action: HitAction::SelectDrive(d.letter.clone()),
                });
            }
        }

        // ---- 1b. Native SSD TRIM & Disk Optimization Action Row ----
        let opt_y = top_rc.top + self.dip(68);
        let opt_h = self.dip(26);
        let sel_drv = if self.net_disk.selected_drive.is_empty() {
            drives.first().map(|d| d.letter.clone()).unwrap_or_else(|| "C:".into())
        } else {
            self.net_disk.selected_drive.clone()
        };
        let sel_is_hdd = drives
            .iter()
            .find(|d| d.letter.eq_ignore_ascii_case(&sel_drv))
            .is_some_and(|d| d.is_ssd == Some(false));
        let trim_all_w = self.dip(150);
        let trim_one_w = self.dip(182);
        let trim_all_rc = Rect::new(top_rc.right - ip - trim_all_w, opt_y, trim_all_w, opt_h);
        let trim_one_rc = Rect::new(trim_all_rc.left - self.dip(8) - trim_one_w, opt_y, trim_one_w, opt_h);
        let one_lbl = if self.disk_optimizing {
            tr(lang, "TRIM / Оптим...", "Optimizing...").to_string()
        } else if sel_is_hdd {
            format!("{} {sel_drv}", tr(lang, "Оптимизация", "Optimize"))
        } else {
            format!("{} {sel_drv}", tr(lang, "TRIM / Оптим.", "TRIM / Optimize"))
        };
        self.draw_btn(
            hdc,
            f_small,
            p,
            trim_one_rc,
            &one_lbl,
            if self.disk_optimizing { p.track } else { p.accent },
            if self.disk_optimizing { p.muted } else { contrasting_ink(p.accent) },
            HitAction::OptimizeDrive {
                target: sel_drv.clone(),
                retrim_only: false,
            },
        );
        self.draw_btn(
            hdc,
            f_small,
            p,
            trim_all_rc,
            tr(lang, "TRIM все диски", "TRIM All Drives"),
            p.pill_bg,
            if self.disk_optimizing { p.muted } else { p.cyan },
            HitAction::OptimizeDrive {
                target: "ALL".into(),
                retrim_only: true,
            },
        );
        self.tips.push(TipZone {
            rect: trim_one_rc,
            key: TipKey::TrimDisk,
            is_icon: false,
        });
        self.tips.push(TipZone {
            rect: trim_all_rc,
            key: TipKey::TrimDisk,
            is_icon: false,
        });
        let trim_badge_w = self.dip(122);
        let trim_badge_rc = Rect::new(
            trim_one_rc.left - self.dip(8) - trim_badge_w,
            opt_y + self.dip(2),
            trim_badge_w,
            opt_h - self.dip(4),
        );
        let (trim_pol_lbl, trim_pol_col) = if !self.net_disk_loaded {
            ("NTFS TRIM: ...", p.muted)
        } else if self.net_disk.trim_policy_enabled {
            ("NTFS TRIM: ON", p.green)
        } else {
            ("NTFS TRIM: OFF", p.coral)
        };
        draw_round_box(hdc, trim_badge_rc, p.track, trim_pol_col, self.dip(5));
        draw_text(
            hdc,
            f_mono_s,
            trim_pol_col,
            trim_pol_lbl,
            trim_badge_rc,
            DT_CENTER | DT_VCENTER | DT_SINGLELINE,
        );
        let sel_info = drives
            .iter()
            .find(|d| d.letter.eq_ignore_ascii_case(&sel_drv));
        let opt_txt = if let Some(d) = sel_info
            && !d.model.is_empty()
        {
            let trim_hw = match d.trim_supported {
                Some(true) => " · TRIM OK",
                Some(false) => " · NO TRIM",
                None => "",
            };
            let spare_hw = d
                .spare_pct
                .map_or_else(String::new, |sp| format!(" · Spare {sp}%"));
            format!(
                "{} {} ({}){trim_hw}{spare_hw}",
                d.letter, d.model, d.bus_type
            )
        } else {
            tr(
                lang,
                "Оптимизация дисков и SSD TRIM (defrag /O · /L)",
                "Disk Optimization & SSD TRIM (defrag /O · /L)",
            )
            .to_string()
        };
        let opt_lbl_w = (trim_badge_rc.left - top_rc.left - ip - self.dip(10)).max(120);
        draw_text(
            hdc,
            f_small,
            p.text,
            &opt_txt,
            Rect::new(top_rc.left + ip, opt_y, opt_lbl_w, opt_h),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );

        // Top-level folder breakdown inline strip + optional Safe DriverStore Prune button
        let fold_y = top_rc.top + self.dip(102);
        let sup_count = self.net_disk.driverstore.superseded_infs.len();
        let prune_btn_w = if sup_count > 0 { self.dip(216) } else { 0 };
        if sup_count > 0 {
            let prune_rc = Rect::new(
                top_rc.right - ip - prune_btn_w,
                fold_y - self.dip(1),
                prune_btn_w,
                self.dip(24),
            );
            let prune_lbl = format!(
                "{} ({sup_count})",
                tr(lang, "Удалить старые драйверы", "Prune Old Drivers")
            );
            self.draw_btn(
                hdc,
                f_small,
                p,
                prune_rc,
                &prune_lbl,
                p.pill_bg,
                p.warm,
                HitAction::RequestPruneDrivers,
            );
            self.tips.push(TipZone {
                rect: prune_rc,
                key: TipKey::DriverStore,
                is_icon: false,
            });
        }
        let fold_txt = if self.net_disk.top_folders.is_empty() {
            format!(
                "{} {}: —",
                tr(lang, "Крупные папки", "Top folders"),
                self.net_disk.selected_drive
            )
        } else {
            let parts: Vec<String> = self
                .net_disk
                .top_folders
                .iter()
                .take(5)
                .map(|f| format!("{} ({})", f.name, format_size_bilingual(f.size_bytes, lang)))
                .collect();
            format!(
                "{} {}: {}",
                tr(lang, "Топ папок", "Top folders"),
                self.net_disk.selected_drive,
                parts.join(" · ")
            )
        };
        let fold_w = (top_rc.width() - ip * 2 - if sup_count > 0 { prune_btn_w + self.dip(10) } else { 0 }).max(120);
        draw_text(
            hdc,
            f_mono_s,
            p.muted,
            &fold_txt,
            Rect::new(top_rc.left + ip, fold_y, fold_w, self.dip(22)),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );

        // ---- 2. Main Table Card: Live Per-Process Network / IPv4+IPv6 Listening Ports ----
        let card_top = top_rc.bottom + gap;
        let card = Rect::new(area.left, card_top, area.width(), (area.bottom - card_top).max(160));
        draw_round_box(hdc, card, p.surface, p.border, self.dip(10));
        draw_top_specular(hdc, card, p.specular, self.dip(10));

        let tb_y = card.top + self.dip(8);
        let tb_h = self.dip(30);
        let ref_w = self.dip(92);
        let ref_rc = Rect::new(card.right - ip - ref_w, tb_y, ref_w, tb_h);
        self.draw_btn(
            hdc,
            f_small,
            p,
            ref_rc,
            if self.net_disk_loading {
                tr(lang, "Скан...", "Scanning...")
            } else {
                tr(lang, "Обновить", "Refresh")
            },
            p.pill_bg,
            p.cyan,
            HitAction::RefreshNetDisk,
        );

        // 2-pill mode toggle: Processes vs Ports (IPv4/IPv6)
        let p_procs_w = self.dip(100);
        let p_ports_w = self.dip(148);
        let p_procs_rc = Rect::new(card.left + ip, tb_y, p_procs_w, tb_h);
        let p_ports_rc = Rect::new(p_procs_rc.right + self.dip(4), tb_y, p_ports_w, tb_h);
        let procs_active = !self.net_ports_mode;
        self.draw_btn(
            hdc,
            f_small,
            p,
            p_procs_rc,
            tr(lang, "Процессы", "Processes"),
            if procs_active { p.accent } else { p.pill_bg },
            if procs_active { contrasting_ink(p.accent) } else { p.text },
            HitAction::ToggleNetPortsMode(false),
        );
        self.draw_btn(
            hdc,
            f_small,
            p,
            p_ports_rc,
            tr(lang, "Порты (IPv4/IPv6)", "Ports (IPv4/IPv6)"),
            if self.net_ports_mode { p.accent } else { p.pill_bg },
            if self.net_ports_mode { contrasting_ink(p.accent) } else { p.text },
            HitAction::ToggleNetPortsMode(true),
        );

        let search_x = p_ports_rc.right + self.dip(8);
        let search_w = self.dip(216).min((card.width() * 26) / 100);
        let search_rc = Rect::new(search_x, tb_y, search_w, tb_h);
        if self.search_focused {
            draw_round_box_stroke(hdc, search_rc, p.track, p.accent, self.dip(7), self.dip(2).max(2));
        } else {
            draw_round_box(
                hdc,
                search_rc,
                p.track,
                if self.net_disk_search.is_empty() { p.border } else { p.accent },
                self.dip(7),
            );
        }
        let search_txt = if self.net_disk_search.is_empty() {
            let ph = if self.net_ports_mode {
                tr(lang, "Фильтр портов (порт, IP, PID)...", "Filter ports (port, IP, PID)...")
            } else {
                tr(lang, "Фильтр сети (процесс, IP, PID)...", "Filter network (process, IP, PID)...")
            };
            if self.search_focused {
                format!("| {ph}")
            } else {
                ph.to_string()
            }
        } else {
            format!("{}|", self.net_disk_search)
        };
        draw_text(
            hdc,
            f_small,
            if self.net_disk_search.is_empty() { p.muted } else { p.text },
            &search_txt,
            Rect::new(search_rc.left + self.dip(10), search_rc.top, search_rc.width() - self.dip(16), tb_h),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        self.hits.push(HitZone {
            rect: search_rc,
            action: HitAction::FocusSearch,
        });

        let hdr_y = tb_y + tb_h + self.dip(6);
        let hdr_h = self.dip(24);
        let list_left = card.left + self.dip(8);
        let list_w = card.width() - self.dip(24);
        let foot_h = self.dip(44);
        let foot_y = card.bottom - foot_h - self.dip(6);
        let list_top = hdr_y + hdr_h + self.dip(2);
        let list_h = (foot_y - list_top - self.dip(6)).max(60);
        let row_h = self.dip(30);
        let vis_rows = (list_h / row_h).max(1) as usize;
        self.last_net_disk_vis_rows = vis_rows;

        if self.net_ports_mode {
            let filtered_ports = self.filtered_listening_ports_indices();
            let tcp_cnt = self
                .net_disk
                .listening_ports
                .iter()
                .filter(|e| e.proto == "TCP")
                .count();
            let udp_cnt = self.net_disk.listening_ports.len().saturating_sub(tcp_cnt);
            let stat_x = search_rc.right + self.dip(10);
            let stat_w = (ref_rc.left - stat_x - self.dip(8)).max(100);
            let stat_txt = format!(
                "iphlpapi.dll · {}: {} · TCP: {} · UDP: {}",
                tr(lang, "Портов", "Ports"),
                filtered_ports.len(),
                tcp_cnt,
                udp_cnt
            );
            draw_text(
                hdc,
                f_mono_s,
                p.muted,
                &stat_txt,
                Rect::new(stat_x, tb_y, stat_w, tb_h),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );

            let col_proto_w = self.dip(82);
            let col_addr_w = self.dip(240).min((list_w * 32) / 100);
            let col_status_w = self.dip(126);
            let col_proc_w = (list_w - col_proto_w - col_addr_w - col_status_w - self.dip(24)).max(140);

            fill_solid(hdc, Rect::new(list_left, hdr_y, list_w, hdr_h), p.surface_alt);
            let x_proto = list_left + self.dip(8);
            let x_addr = x_proto + col_proto_w + self.dip(6);
            let x_proc = x_addr + col_addr_w + self.dip(8);
            let x_st = x_proc + col_proc_w + self.dip(6);
            draw_text(
                hdc,
                f_mono_s,
                p.muted,
                tr(lang, "ПРОТО", "PROTO"),
                Rect::new(x_proto, hdr_y, col_proto_w, hdr_h),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE,
            );
            draw_text(
                hdc,
                f_mono_s,
                p.muted,
                tr(lang, "АДРЕС : ПОРТ", "ADDRESS : PORT"),
                Rect::new(x_addr, hdr_y, col_addr_w, hdr_h),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE,
            );
            draw_text(
                hdc,
                f_mono_s,
                p.muted,
                tr(lang, "ПРОЦЕСС (PID)", "PROCESS (PID)"),
                Rect::new(x_proc, hdr_y, col_proc_w, hdr_h),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE,
            );
            draw_text(
                hdc,
                f_mono_s,
                p.muted,
                tr(lang, "СТАТУС", "STATUS"),
                Rect::new(x_st, hdr_y, col_status_w, hdr_h),
                DT_CENTER | DT_VCENTER | DT_SINGLELINE,
            );

            let max_sc = filtered_ports.len().saturating_sub(vis_rows);
            if self.net_disk_scroll > max_sc {
                self.net_disk_scroll = max_sc;
            }

            if self.net_disk_loading && self.net_disk.listening_ports.is_empty() {
                draw_text(
                    hdc,
                    f_body,
                    p.muted,
                    tr(
                        lang,
                        "Опрос прослушиваемых портов IPv4/IPv6 (iphlpapi.dll)...",
                        "Querying IPv4/IPv6 listening ports (iphlpapi.dll)...",
                    ),
                    Rect::new(list_left + self.dip(12), list_top + self.dip(14), list_w, self.dip(24)),
                    DT_LEFT | DT_VCENTER | DT_SINGLELINE,
                );
            } else if filtered_ports.is_empty() {
                draw_text(
                    hdc,
                    f_body,
                    p.muted,
                    tr(lang, "Прослушиваемых портов не найдено", "No listening ports found"),
                    Rect::new(list_left + self.dip(12), list_top + self.dip(14), list_w, self.dip(24)),
                    DT_LEFT | DT_VCENTER | DT_SINGLELINE,
                );
            } else {
                for vr in 0..vis_rows {
                    let Some(&idx) = filtered_ports.get(self.net_disk_scroll + vr) else {
                        break;
                    };
                    let ep = &self.net_disk.listening_ports[idx];
                    let ry = list_top + vr as i32 * row_h;
                    let rrc = Rect::new(list_left, ry, list_w, row_h - 1);
                    let sel = self.selected_port_idx == Some(idx);
                    let hov = rrc.contains(self.hover_pt.0, self.hover_pt.1);
                    if sel {
                        draw_round_box(hdc, rrc, p.selected, p.accent, self.dip(5));
                    } else if hov {
                        draw_round_box(hdc, rrc, p.hover, p.hover, self.dip(5));
                    } else if vr % 2 == 1 {
                        fill_solid(hdc, rrc, p.surface_alt);
                    }

                    let proto_lbl = format!("{} v{}", ep.proto, ep.ip_version);
                    draw_text(
                        hdc,
                        f_mono_s,
                        if ep.proto == "TCP" { p.cyan } else { p.violet },
                        &proto_lbl,
                        Rect::new(x_proto, ry, col_proto_w, row_h),
                        DT_LEFT | DT_VCENTER | DT_SINGLELINE,
                    );
                    let addr_lbl = format!("{}:{}", ep.local_addr, ep.local_port);
                    draw_text(
                        hdc,
                        f_mono_s,
                        p.text,
                        &addr_lbl,
                        Rect::new(x_addr, ry, col_addr_w, row_h),
                        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                    );
                    let proc_lbl = format!("{} ({})", ep.process_name, ep.pid);
                    draw_text(
                        hdc,
                        f_small,
                        p.text,
                        &proc_lbl,
                        Rect::new(x_proc, ry, col_proc_w, row_h),
                        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                    );
                    let (st_lbl, st_col) = if ep.protected {
                        (
                            format!("{} · {}", ep.state, tr(lang, "ЯДРО", "CORE")),
                            p.muted,
                        )
                    } else if ep.state == "LISTEN" {
                        ("LISTEN".to_string(), p.green)
                    } else {
                        (ep.state.to_string(), p.cyan)
                    };
                    let st_rc = Rect::new(
                        x_st + self.dip(4),
                        ry + (row_h - self.dip(18)) / 2,
                        col_status_w - self.dip(8),
                        self.dip(18),
                    );
                    draw_round_box(hdc, st_rc, p.track, st_col, self.dip(4));
                    draw_text(
                        hdc,
                        f_mono_s,
                        st_col,
                        &st_lbl,
                        st_rc,
                        DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                    );
                    self.hits.push(HitZone {
                        rect: rrc,
                        action: HitAction::SelectListeningPort(idx),
                    });
                }
            }

            let sb_rc = Rect::new(card.right - self.dip(12), list_top, self.dip(5), list_h);
            draw_scrollbar(
                hdc,
                sb_rc,
                self.net_disk_scroll,
                vis_rows,
                filtered_ports.len(),
                p.track,
                p.border,
            );

            // Footer: KillPortOwner / PruneDrivers confirm bar OR Free Port action bar
            if let Some(ConfirmAction::KillPortOwner { pid, port, name }) = self.confirm.clone() {
                let prompt = format!(
                    "{} «{name}» (PID {pid}, {} {port})?",
                    tr(
                        lang,
                        "Завершить процесс и освободить порт",
                        "Terminate process and free port"
                    ),
                    tr(lang, "порт", "port")
                );
                self.paint_confirm_bar(hdc, p, f_sub, f_small, card, foot_y, &prompt);
            } else if let Some(ConfirmAction::PruneDrivers { infs }) = self.confirm.clone() {
                let prompt = format!(
                    "{} ({})? {}",
                    tr(
                        lang,
                        "Удалить устаревшие OEM-драйверы через pnputil",
                        "Prune superseded OEM drivers via pnputil"
                    ),
                    infs.len(),
                    tr(lang, "(активные драйверы защищены)", "(active drivers are protected)")
                );
                self.paint_confirm_bar(hdc, p, f_sub, f_small, card, foot_y, &prompt);
            } else {
                let foot_rc = Rect::new(
                    list_left,
                    foot_y + self.dip(4),
                    list_w + self.dip(8),
                    foot_h - self.dip(4),
                );
                draw_round_box(hdc, foot_rc, p.surface_alt, p.border, self.dip(7));
                let sel_ep = self
                    .selected_port_idx
                    .and_then(|i| self.net_disk.listening_ports.get(i))
                    .cloned();
                let can_kill = sel_ep.as_ref().is_some_and(|e| !e.protected);
                let btn_w = self.dip(178);
                let btn_rc = Rect::new(
                    foot_rc.right - self.dip(6) - btn_w,
                    foot_rc.top + self.dip(5),
                    btn_w,
                    foot_rc.height() - self.dip(10),
                );
                self.draw_btn(
                    hdc,
                    f_small,
                    p,
                    btn_rc,
                    tr(lang, "Освободить порт", "Free Port"),
                    if can_kill { p.coral } else { p.track },
                    if can_kill { contrasting_ink(p.coral) } else { p.muted },
                    HitAction::RequestKillPortOwner,
                );
                let detail = sel_ep
                    .map(|e| {
                        let prot_tag = if e.protected {
                            tr(lang, " [защищён]", " [protected]")
                        } else {
                            ""
                        };
                        format!(
                            "{}v{} {}:{} — {} (PID {}){prot_tag}",
                            e.proto, e.ip_version, e.local_addr, e.local_port, e.process_name, e.pid
                        )
                    })
                    .unwrap_or_else(|| {
                        tr(
                            lang,
                            "Выберите порт IPv4/IPv6 для безопасного освобождения (завершения владельца)",
                            "Select an IPv4/IPv6 port to safely terminate its owning process",
                        )
                        .to_string()
                    });
                draw_text(
                    hdc,
                    f_mono_s,
                    p.text,
                    &detail,
                    Rect::new(
                        foot_rc.left + self.dip(10),
                        foot_rc.top,
                        (btn_rc.left - foot_rc.left - self.dip(16)).max(120),
                        foot_rc.height(),
                    ),
                    DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                );
            }
            return;
        }

        let filtered = self.filtered_net_procs_indices();
        let total_estab: u32 = self.net_disk.net_procs.iter().map(|n| n.tcp_established).sum();
        let total_blocked: usize = self.net_disk.net_procs.iter().filter(|n| n.firewall_blocked).count();

        let stat_x = search_rc.right + self.dip(10);
        let stat_w = (ref_rc.left - stat_x - self.dip(8)).max(100);
        let stat_txt = format!(
            "iphlpapi.dll · {}: {} · TCP ESTAB: {} · {}: {}",
            tr(lang, "Процессов", "Procs"),
            filtered.len(),
            total_estab,
            tr(lang, "Блок", "Blocked"),
            total_blocked
        );
        draw_text(
            hdc,
            f_mono_s,
            if total_blocked > 0 { p.warm } else { p.muted },
            &stat_txt,
            Rect::new(stat_x, tb_y, stat_w, tb_h),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );

        let col_status_w = self.dip(98);
        let col_remote_w = self.dip(178);
        let col_udp_w = self.dip(62);
        let col_tcp_w = self.dip(92);
        let col_proc_w = (list_w - col_status_w - col_remote_w - col_udp_w - col_tcp_w - self.dip(24)).max(140);

        fill_solid(hdc, Rect::new(list_left, hdr_y, list_w, hdr_h), p.surface_alt);
        draw_text(
            hdc,
            f_mono_s,
            p.muted,
            tr(lang, "ПРОЦЕСС (PID)", "PROCESS (PID)"),
            Rect::new(list_left + self.dip(8), hdr_y, col_proc_w, hdr_h),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );
        let x_tcp = list_left + col_proc_w + self.dip(10);
        let x_udp = x_tcp + col_tcp_w + self.dip(4);
        let x_rem = x_udp + col_udp_w + self.dip(8);
        let x_st = x_rem + col_remote_w + self.dip(6);
        draw_text(hdc, f_mono_s, p.muted, "TCP E/L", Rect::new(x_tcp, hdr_y, col_tcp_w, hdr_h), DT_RIGHT | DT_VCENTER | DT_SINGLELINE);
        draw_text(hdc, f_mono_s, p.muted, "UDP", Rect::new(x_udp, hdr_y, col_udp_w, hdr_h), DT_RIGHT | DT_VCENTER | DT_SINGLELINE);
        draw_text(
            hdc,
            f_mono_s,
            p.muted,
            tr(lang, "УДАЛЁННЫЙ АДРЕС", "REMOTE ENDPOINT"),
            Rect::new(x_rem, hdr_y, col_remote_w, hdr_h),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );
        draw_text(
            hdc,
            f_mono_s,
            p.muted,
            tr(lang, "СТАТУС", "STATUS"),
            Rect::new(x_st, hdr_y, col_status_w, hdr_h),
            DT_CENTER | DT_VCENTER | DT_SINGLELINE,
        );

        let max_sc = filtered.len().saturating_sub(vis_rows);
        if self.net_disk_scroll > max_sc {
            self.net_disk_scroll = max_sc;
        }

        if self.net_disk_loading && self.net_disk.net_procs.is_empty() {
            draw_text(
                hdc,
                f_body,
                p.muted,
                tr(lang, "Опрос TCP/UDP-таблиц (iphlpapi.dll)...", "Querying TCP/UDP tables (iphlpapi.dll)..."),
                Rect::new(list_left + self.dip(12), list_top + self.dip(14), list_w, self.dip(24)),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE,
            );
        } else if filtered.is_empty() {
            draw_text(
                hdc,
                f_body,
                p.muted,
                tr(lang, "Активных сетевых процессов не найдено", "No active network processes found"),
                Rect::new(list_left + self.dip(12), list_top + self.dip(14), list_w, self.dip(24)),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE,
            );
        } else {
            for vr in 0..vis_rows {
                let Some(&idx) = filtered.get(self.net_disk_scroll + vr) else {
                    break;
                };
                let np = &self.net_disk.net_procs[idx];
                let ry = list_top + vr as i32 * row_h;
                let rrc = Rect::new(list_left, ry, list_w, row_h - 1);
                let sel = self.selected_net_pid == Some(np.pid);
                let hov = rrc.contains(self.hover_pt.0, self.hover_pt.1);
                if sel {
                    draw_round_box(hdc, rrc, p.selected, p.accent, self.dip(5));
                } else if hov {
                    draw_round_box(hdc, rrc, p.hover, p.hover, self.dip(5));
                } else if vr % 2 == 1 {
                    fill_solid(hdc, rrc, p.surface_alt);
                }

                let proc_lbl = format!("{} ({})", np.name, np.pid);
                draw_text(
                    hdc,
                    f_small,
                    p.text,
                    &proc_lbl,
                    Rect::new(list_left + self.dip(8), ry, col_proc_w, row_h),
                    DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                );
                draw_text(
                    hdc,
                    f_mono_s,
                    if np.tcp_established > 0 { p.cyan } else { p.muted },
                    &format!("{}/{}", np.tcp_established, np.tcp_listen),
                    Rect::new(x_tcp, ry, col_tcp_w, row_h),
                    DT_RIGHT | DT_VCENTER | DT_SINGLELINE,
                );
                draw_text(
                    hdc,
                    f_mono_s,
                    if np.udp_endpoints > 0 { p.text } else { p.muted },
                    &np.udp_endpoints.to_string(),
                    Rect::new(x_udp, ry, col_udp_w, row_h),
                    DT_RIGHT | DT_VCENTER | DT_SINGLELINE,
                );
                draw_text(
                    hdc,
                    f_mono_s,
                    p.text,
                    &np.top_remote,
                    Rect::new(x_rem, ry, col_remote_w, row_h),
                    DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                );

                let prot = net_disk::is_protected_firewall_process(&np.name, &np.exe_path);
                let (st_lbl, st_col) = if np.firewall_blocked {
                    (tr(lang, "ЗАБЛОК.", "BLOCKED"), p.coral)
                } else if prot {
                    (tr(lang, "ЯДРО", "CORE"), p.muted)
                } else {
                    (tr(lang, "АКТИВЕН", "ACTIVE"), p.green)
                };
                let st_rc = Rect::new(
                    x_st + self.dip(4),
                    ry + (row_h - self.dip(18)) / 2,
                    col_status_w - self.dip(8),
                    self.dip(18),
                );
                draw_round_box(hdc, st_rc, p.track, st_col, self.dip(4));
                draw_text(
                    hdc,
                    f_mono_s,
                    st_col,
                    st_lbl,
                    st_rc,
                    DT_CENTER | DT_VCENTER | DT_SINGLELINE,
                );

                self.hits.push(HitZone {
                    rect: rrc,
                    action: HitAction::SelectNetProc(np.pid),
                });
            }
        }

        let sb_rc = Rect::new(card.right - self.dip(12), list_top, self.dip(5), list_h);
        draw_scrollbar(hdc, sb_rc, self.net_disk_scroll, vis_rows, filtered.len(), p.track, p.border);

        // Footer: selected EXE path + 1-click Block / Unblock Network (with inline confirmation!)
        if let Some(ConfirmAction::ToggleFirewall { name, block, .. }) = self.confirm.clone() {
            let prompt = format!(
                "{} «{name}»?",
                if block {
                    tr(lang, "Заблокировать исходящую сеть в брандмауэре для", "Block outbound network in Windows Firewall for")
                } else {
                    tr(lang, "Разблокировать исходящую сеть для", "Unblock outbound network for")
                }
            );
            self.paint_confirm_bar(hdc, p, f_sub, f_small, card, foot_y, &prompt);
        } else if let Some(ConfirmAction::PruneDrivers { infs }) = self.confirm.clone() {
            let prompt = format!(
                "{} ({})? {}",
                tr(lang, "Удалить устаревшие OEM-драйверы через pnputil", "Prune superseded OEM drivers via pnputil"),
                infs.len(),
                tr(lang, "(активные драйверы защищены)", "(active drivers are protected)")
            );
            self.paint_confirm_bar(hdc, p, f_sub, f_small, card, foot_y, &prompt);
        } else {
            let foot_rc = Rect::new(list_left, foot_y + self.dip(4), list_w + self.dip(8), foot_h - self.dip(4));
            draw_round_box(hdc, foot_rc, p.surface_alt, p.border, self.dip(7));
            let sel_np = self
                .selected_net_pid
                .and_then(|pid| self.net_disk.net_procs.iter().find(|n| n.pid == pid))
                .cloned();
            let can_toggle = sel_np.as_ref().is_some_and(|n| {
                !net_disk::is_protected_firewall_process(&n.name, &n.exe_path)
                    && !n.exe_path.is_empty()
            });
            let is_blocked = sel_np.as_ref().is_some_and(|n| n.firewall_blocked);
            let btn_w = self.dip(178);
            let btn_rc = Rect::new(
                foot_rc.right - self.dip(6) - btn_w,
                foot_rc.top + self.dip(5),
                btn_w,
                foot_rc.height() - self.dip(10),
            );
            if !can_toggle {
                draw_round_box(hdc, btn_rc, p.track, p.border, self.dip(8));
                draw_text(
                    hdc,
                    f_small,
                    p.muted,
                    tr(lang, "Блокировать сеть", "Block Network"),
                    btn_rc,
                    DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                );
            } else {
                let (btn_lbl, btn_bg, btn_fg) = if is_blocked {
                    (tr(lang, "Разблокировать", "Unblock Network"), p.green, contrasting_ink(p.green))
                } else {
                    (tr(lang, "Блокировать сеть", "Block Network"), p.coral, contrasting_ink(p.coral))
                };
                self.draw_btn(
                    hdc,
                    f_small,
                    p,
                    btn_rc,
                    btn_lbl,
                    btn_bg,
                    btn_fg,
                    HitAction::RequestToggleFirewall,
                );
            }
            let detail = sel_np
                .map(|n| {
                    if n.exe_path.is_empty() {
                        format!("{} (PID {}) — {}", n.name, n.pid, tr(lang, "путь EXE недоступен", "EXE path unavailable"))
                    } else {
                        format!("{} — {}", n.name, n.exe_path)
                    }
                })
                .unwrap_or_else(|| {
                    tr(
                        lang,
                        "Выберите процесс для 1-клик блокировки в брандмауэре Windows",
                        "Select a process for 1-click Windows Firewall outbound blocking",
                    )
                    .to_string()
                });
            draw_text(
                hdc,
                f_mono_s,
                p.text,
                &detail,
                Rect::new(
                    foot_rc.left + self.dip(10),
                    foot_rc.top,
                    (btn_rc.left - foot_rc.left - self.dip(16)).max(120),
                    foot_rc.height(),
                ),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn paint_system_crashes(
        &mut self,
        hdc: isize,
        area: Rect,
        p: &Palette,
        _f_sub: isize,
        f_body: isize,
        f_small: isize,
        f_mono_s: isize,
    ) {
        let lang = self.lang;
        let ip = self.dip(12);
        let card = Rect::new(area.left, area.top, area.width(), area.height());
        draw_round_box(hdc, card, p.surface, p.border, self.dip(10));
        draw_top_specular(hdc, card, p.specular, self.dip(10));

        let filtered = self.filtered_events_indices();
        let crit_cnt = self.events.iter().filter(|e| e.level == 1).count();

        let tb_y = card.top + self.dip(8);
        let tb_h = self.dip(30);
        let ref_w = self.dip(92);
        let ref_rc = Rect::new(card.right - ip - ref_w, tb_y, ref_w, tb_h);
        self.draw_btn(
            hdc,
            f_small,
            p,
            ref_rc,
            if self.events_loading {
                tr(lang, "Скан...", "Loading...")
            } else {
                tr(lang, "Обновить", "Refresh")
            },
            p.pill_bg,
            p.cyan,
            HitAction::RefreshEvents,
        );

        let search_w = self.dip(250).min((card.width() * 36) / 100);
        let search_rc = Rect::new(card.left + ip, tb_y, search_w, tb_h);
        if self.search_focused {
            draw_round_box_stroke(hdc, search_rc, p.track, p.accent, self.dip(7), self.dip(2).max(2));
        } else {
            draw_round_box(
                hdc,
                search_rc,
                p.track,
                if self.events_search.is_empty() { p.border } else { p.accent },
                self.dip(7),
            );
        }
        let search_txt = if self.events_search.is_empty() {
            let ph = tr(lang, "Фильтр сбоев (источник, ID)...", "Filter crashes (provider, ID)...");
            if self.search_focused {
                format!("| {ph}")
            } else {
                ph.to_string()
            }
        } else {
            format!("{}|", self.events_search)
        };
        draw_text(
            hdc,
            f_small,
            if self.events_search.is_empty() { p.muted } else { p.text },
            &search_txt,
            Rect::new(search_rc.left + self.dip(10), search_rc.top, search_rc.width() - self.dip(16), tb_h),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        self.hits.push(HitZone {
            rect: search_rc,
            action: HitAction::FocusSearch,
        });

        let stat_x = search_rc.right + self.dip(12);
        let has_leak = !self.handle_anomalies.is_empty();
        let leak_w = if has_leak { self.dip(250).min((card.width() * 32) / 100) } else { 0 };
        let stat_w = (ref_rc.left - stat_x - leak_w - self.dip(12)).max(100);
        let stat_txt = format!(
            "wevtapi.dll · {}: {} · CRIT: {}",
            tr(lang, "Событий", "Events"),
            filtered.len(),
            crit_cnt,
        );
        draw_text(
            hdc,
            f_mono_s,
            if crit_cnt > 0 { p.coral } else { p.muted },
            &stat_txt,
            Rect::new(stat_x, tb_y, stat_w, tb_h),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        if let Some(top_leak) = self.handle_anomalies.first() {
            let leak_rc = Rect::new(ref_rc.left - self.dip(8) - leak_w, tb_y + self.dip(2), leak_w, tb_h - self.dip(4));
            draw_round_box(hdc, leak_rc, p.track, p.warm, self.dip(6));
            let leak_lbl = format!(
                "⚠ {}: {} ({})",
                tr(lang, "Хендлы", "Handles"),
                top_leak.name,
                top_leak.handles
            );
            draw_text(
                hdc,
                f_mono_s,
                p.warm,
                &leak_lbl,
                Rect::new(leak_rc.left + self.dip(6), leak_rc.top, leak_rc.width() - self.dip(12), leak_rc.height()),
                DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
        }

        // Compact live BSOD Minidump (%SystemRoot%\Minidump) status strip
        let bsod_y = tb_y + tb_h + self.dip(6);
        let bsod_h = self.dip(26);
        let bsod_rc = Rect::new(card.left + ip, bsod_y, card.width() - ip * 2, bsod_h);
        let (bsod_txt, bsod_col, bsod_bd) = if let Some(latest) = self.minidumps.first() {
            let fault_mod = latest
                .faulting_module
                .as_deref()
                .unwrap_or(tr(lang, "не определён", "unknown"));
            let expl = match lang {
                Lang::Ru => latest.explanation_ru.as_str(),
                Lang::En => latest.explanation_en.as_str(),
            };
            (
                format!(
                    "BSOD Minidump ({}): {} · {}: {} · {} (0x{:08X}) — {expl}",
                    self.minidumps.len(),
                    latest.bugcheck_name,
                    tr(lang, "модуль", "module"),
                    fault_mod,
                    latest.file_name,
                    latest.exception_code,
                ),
                p.coral,
                p.coral,
            )
        } else if self.events_loading && !self.events_loaded {
            (
                tr(
                    lang,
                    "BSOD Minidump (%SystemRoot%\\Minidump): сканирование дампов...",
                    "BSOD Minidump (%SystemRoot%\\Minidump): scanning crash dumps...",
                )
                .to_string(),
                p.muted,
                p.border,
            )
        } else if self.minidumps_access_denied > 0 {
            let denied = self.minidumps_access_denied;
            (
                match lang {
                    Lang::Ru => format!(
                        "⚠ BSOD Minidump (%SystemRoot%\\Minidump): Нужны права администратора ({denied} защищённых дампов)"
                    ),
                    Lang::En => format!(
                        "⚠ BSOD Minidump (%SystemRoot%\\Minidump): Needs Administrator ({denied} protected dumps)"
                    ),
                },
                p.warm,
                p.warm,
            )
        } else {
            (
                tr(
                    lang,
                    "BSOD Minidump (%SystemRoot%\\Minidump): дампов не найдено",
                    "BSOD Minidump (%SystemRoot%\\Minidump): no crash dumps found",
                )
                .to_string(),
                p.green,
                p.green,
            )
        };
        draw_round_box(hdc, bsod_rc, p.track, bsod_bd, self.dip(6));
        draw_text(
            hdc,
            f_mono_s,
            bsod_col,
            &bsod_txt,
            Rect::new(
                bsod_rc.left + self.dip(10),
                bsod_rc.top,
                (bsod_rc.width() - self.dip(20)).max(80),
                bsod_h,
            ),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );

        let hdr_y = bsod_y + bsod_h + self.dip(6);
        let hdr_h = self.dip(24);
        let list_left = card.left + self.dip(8);
        let list_w = card.width() - self.dip(24);
        let col_lvl_w = self.dip(52);
        let col_time_w = self.dip(132);
        let col_ch_w = self.dip(82);
        let col_id_w = self.dip(58);
        let col_msg_w = (list_w - col_lvl_w - col_time_w - col_ch_w - col_id_w - self.dip(18)).max(140);

        fill_solid(hdc, Rect::new(list_left, hdr_y, list_w, hdr_h), p.surface_alt);
        draw_text(
            hdc,
            f_mono_s,
            p.muted,
            "LVL",
            Rect::new(list_left + self.dip(4), hdr_y, col_lvl_w, hdr_h),
            DT_CENTER | DT_VCENTER | DT_SINGLELINE,
        );
        draw_text(
            hdc,
            f_mono_s,
            p.muted,
            tr(lang, "ВРЕМЯ (UTC)", "TIME (UTC)"),
            Rect::new(list_left + col_lvl_w + self.dip(6), hdr_y, col_time_w, hdr_h),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );
        draw_text(
            hdc,
            f_mono_s,
            p.muted,
            tr(lang, "КАНАЛ", "CHANNEL"),
            Rect::new(list_left + col_lvl_w + col_time_w + self.dip(8), hdr_y, col_ch_w, hdr_h),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );
        draw_text(
            hdc,
            f_mono_s,
            p.muted,
            "ID",
            Rect::new(list_left + col_lvl_w + col_time_w + col_ch_w + self.dip(8), hdr_y, col_id_w, hdr_h),
            DT_RIGHT | DT_VCENTER | DT_SINGLELINE,
        );
        draw_text(
            hdc,
            f_mono_s,
            p.muted,
            tr(lang, "ИСТОЧНИК / ОПИСАНИЕ", "PROVIDER / SUMMARY"),
            Rect::new(
                list_left + col_lvl_w + col_time_w + col_ch_w + col_id_w + self.dip(16),
                hdr_y,
                col_msg_w,
                hdr_h,
            ),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );

        let sel_verdict = self
            .selected_event_idx
            .and_then(|i| self.events.get(i))
            .and_then(|e| net_disk::explain_crash_event(&e.channel, e.event_id, &e.provider, lang == Lang::Ru));
        let foot_h = if sel_verdict.is_some() { self.dip(70) } else { self.dip(44) };
        let foot_y = card.bottom - foot_h - self.dip(6);
        let list_top = hdr_y + hdr_h + self.dip(2);
        let list_h = (foot_y - list_top - self.dip(6)).max(60);
        let row_h = self.dip(30);
        let vis_rows = (list_h / row_h).max(1) as usize;
        self.last_events_vis_rows = vis_rows;
        let max_sc = filtered.len().saturating_sub(vis_rows);
        if self.events_scroll > max_sc {
            self.events_scroll = max_sc;
        }

        if self.events_loading && self.events.is_empty() {
            draw_text(
                hdc,
                f_body,
                p.muted,
                tr(lang, "Чтение журнала событий Windows (wevtapi.dll)...", "Querying Windows Event Log (wevtapi.dll)..."),
                Rect::new(list_left + self.dip(12), list_top + self.dip(14), list_w, self.dip(24)),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE,
            );
        } else if filtered.is_empty() {
            draw_text(
                hdc,
                f_body,
                p.green,
                tr(lang, "Критических ошибок и сбоев не найдено", "No Critical or Error events found"),
                Rect::new(list_left + self.dip(12), list_top + self.dip(14), list_w, self.dip(24)),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE,
            );
        } else {
            for vr in 0..vis_rows {
                let Some(&idx) = filtered.get(self.events_scroll + vr) else {
                    break;
                };
                let ev = &self.events[idx];
                let ry = list_top + vr as i32 * row_h;
                let rrc = Rect::new(list_left, ry, list_w, row_h - 1);
                let sel = self.selected_event_idx == Some(idx);
                let hov = rrc.contains(self.hover_pt.0, self.hover_pt.1);
                if sel {
                    draw_round_box(hdc, rrc, p.selected, p.accent, self.dip(5));
                } else if hov {
                    draw_round_box(hdc, rrc, p.hover, p.hover, self.dip(5));
                } else if vr % 2 == 1 {
                    fill_solid(hdc, rrc, p.surface_alt);
                }

                let is_crit = ev.level == 1;
                let lvl_col = if is_crit { p.coral } else { p.warm };
                let lvl_rc = Rect::new(
                    list_left + self.dip(4),
                    ry + (row_h - self.dip(18)) / 2,
                    col_lvl_w - self.dip(4),
                    self.dip(18),
                );
                draw_round_box(hdc, lvl_rc, p.track, lvl_col, self.dip(4));
                draw_text(
                    hdc,
                    f_mono_s,
                    lvl_col,
                    if is_crit { "CRIT" } else { "ERR" },
                    lvl_rc,
                    DT_CENTER | DT_VCENTER | DT_SINGLELINE,
                );

                draw_text(
                    hdc,
                    f_mono_s,
                    p.muted,
                    &ev.time_created,
                    Rect::new(list_left + col_lvl_w + self.dip(6), ry, col_time_w, row_h),
                    DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                );
                draw_text(
                    hdc,
                    f_mono_s,
                    if ev.channel.eq_ignore_ascii_case("System") { p.cyan } else { p.violet },
                    &ev.channel,
                    Rect::new(list_left + col_lvl_w + col_time_w + self.dip(8), ry, col_ch_w, row_h),
                    DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                );
                draw_text(
                    hdc,
                    f_mono_s,
                    p.text,
                    &ev.event_id.to_string(),
                    Rect::new(
                        list_left + col_lvl_w + col_time_w + col_ch_w + self.dip(8),
                        ry,
                        col_id_w,
                        row_h,
                    ),
                    DT_RIGHT | DT_VCENTER | DT_SINGLELINE,
                );
                let msg = format!("{}: {}", ev.provider, ev.summary);
                draw_text(
                    hdc,
                    f_small,
                    p.text,
                    &msg,
                    Rect::new(
                        list_left + col_lvl_w + col_time_w + col_ch_w + col_id_w + self.dip(16),
                        ry,
                        col_msg_w,
                        row_h,
                    ),
                    DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                );

                self.hits.push(HitZone {
                    rect: rrc,
                    action: HitAction::SelectEvent(idx),
                });
            }
        }

        let sb_rc = Rect::new(card.right - self.dip(12), list_top, self.dip(5), list_h);
        draw_scrollbar(hdc, sb_rc, self.events_scroll, vis_rows, filtered.len(), p.track, p.border);

        // Footer: Smart Forensics Verdict banner + selected event detail + Copy button
        let foot_rc = Rect::new(list_left, foot_y + self.dip(4), list_w + self.dip(8), foot_h - self.dip(4));
        draw_round_box(
            hdc,
            foot_rc,
            p.surface_alt,
            if sel_verdict.is_some() { p.accent } else { p.border },
            self.dip(7),
        );
        let cp_w = self.dip(112);
        let cp_h = self.dip(28);
        let cp_rc = Rect::new(
            foot_rc.right - self.dip(8) - cp_w,
            foot_rc.top + (foot_rc.height() - cp_h) / 2,
            cp_w,
            cp_h,
        );
        self.draw_btn(
            hdc,
            f_small,
            p,
            cp_rc,
            tr(lang, "Копировать", "Copy Event"),
            p.pill_bg,
            p.cyan,
            HitAction::CopySelectedEvent,
        );
        let detail = self
            .selected_event_idx
            .and_then(|i| self.events.get(i))
            .map(|e| format!("[{}] #{} {} — {}", e.channel, e.event_id, e.provider, e.summary))
            .unwrap_or_else(|| {
                tr(
                    lang,
                    "Нативный просмотрщик EventLog (System + Application, без wevtutil.exe)",
                    "Native EventLog Viewer (System + Application, zero wevtutil.exe)",
                )
                .to_string()
            });
        let text_w = (cp_rc.left - foot_rc.left - self.dip(16)).max(120);
        if let Some(verdict) = sel_verdict {
            let v_txt = format!("✦ {}: {verdict}", tr(lang, "Вердикт", "Verdict"));
            draw_text(
                hdc,
                f_small,
                p.accent,
                &v_txt,
                Rect::new(foot_rc.left + self.dip(10), foot_rc.top + self.dip(6), text_w, self.dip(24)),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            draw_text(
                hdc,
                f_mono_s,
                p.muted,
                &detail,
                Rect::new(foot_rc.left + self.dip(10), foot_rc.top + self.dip(34), text_w, self.dip(24)),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
        } else {
            draw_text(
                hdc,
                f_mono_s,
                p.text,
                &detail,
                Rect::new(foot_rc.left + self.dip(10), foot_rc.top, text_w, foot_rc.height()),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn paint_system_overview(
        &mut self,
        hdc: isize,
        canvas: PixelCanvas,
        area: Rect,
        p: &Palette,
        f_sub: isize,
        f_body: isize,
        f_small: isize,
        f_mono_s: isize,
    ) {
        let lang = self.lang;
        let gap = self.dip(10);
        let disk_h = self.dip(70);
        let disks = self
            .snap
            .as_ref()
            .map(|s| s.disks.clone())
            .unwrap_or_default();
        let (cats, scanning, cleaning, last_summary) = if let Ok(g) = self.cache_state.lock() {
            (
                g.categories.clone(),
                g.scanning,
                g.cleaning,
                g.last_summary.clone(),
            )
        } else {
            (Vec::new(), false, false, None)
        };
        if !self.cache_selection_seeded && !cats.is_empty() {
            self.sync_cache_selection_defaults();
        }

        let cat_row_h = self.dip(36);
        let chk_row_h = self.dip(36);
        let foot_summary_h = self.dip(26);
        let has_drift_confirm = matches!(self.confirm, Some(ConfirmAction::RemediateHkcuDrift { .. }));
        let drift_h = if has_drift_confirm { self.dip(120) } else { self.dip(78) };
        let all_basis_pass = self.snap.as_ref().is_some_and(|s| {
            s.basis.total_count > 0 && s.basis.applied_count == s.basis.total_count
        });
        let basis_collapsed = all_basis_pass && !self.basis_expanded;
        let chk_count = self.snap.as_ref().map_or(0, |s| s.basis.checks.len());
        let left_nat_h = self.dip(46) + (cats.len().max(1) as i32) * cat_row_h + foot_summary_h + self.dip(8);
        let right_nat_h = if basis_collapsed {
            self.dip(116)
        } else {
            self.dip(46) + (chk_count.max(1) as i32) * chk_row_h + self.dip(12)
        };
        let min_box_h = (area.height() - disk_h - gap - drift_h - gap).max(self.dip(160));
        let box_h = left_nat_h.max(right_nat_h).max(min_box_h);
        let total_nat_h = disk_h + gap + drift_h + gap + box_h;
        let max_scroll = (total_nat_h - area.height()).max(0);
        self.system_max_scroll = max_scroll;
        self.system_scroll = self.system_scroll.clamp(0, max_scroll);

        let sb_gutter = if max_scroll > 0 { self.dip(10) } else { 0 };
        let clip_rc = Rect::new(area.left, area.top, (area.width() - sb_gutter).max(200), area.height());
        let clip_rgn = unsafe { CreateRectRgn(clip_rc.left, clip_rc.top, clip_rc.right, clip_rc.bottom) };
        if clip_rgn != 0 {
            unsafe {
                let _ = SelectClipRgn(hdc, clip_rgn);
            }
        }
        let clipped_canvas = canvas.clipped(clip_rc);
        let hits_start = self.hits.len();
        let tips_start = self.tips.len();
        let top_y = area.top - self.system_scroll;

        let shown: Vec<_> = disks.iter().take(6).collect();
        let dn = shown.len().max(1) as i32;
        let dw = (clip_rc.width() - gap * (dn - 1)) / dn;
        for (i, d) in shown.iter().enumerate() {
            let dx = clip_rc.left + i as i32 * (dw + gap);
            let rc = Rect::new(dx, top_y, dw, disk_h);
            let col = if d.used_pct >= 88.0 {
                p.coral
            } else if d.used_pct >= 75.0 {
                p.accent
            } else {
                p.green
            };
            self.draw_card_box(
                hdc,
                rc,
                p.surface,
                if d.used_pct >= 88.0 { p.coral } else { p.border },
                p.specular,
                10,
            );
            let ip = self.dip(12);
            let disk_ico_dx = self.draw_win_section_icon(
                hdc,
                dx + ip,
                rc.top + self.dip(9),
                self.dip(20),
                WinStockKind::DriveFixed,
            );
            draw_text(
                hdc,
                f_sub,
                p.text,
                &format!(
                    "{}:\\ · {:.1} {}",
                    d.letter,
                    d.free_gb,
                    tr(lang, "ГБ своб.", "GB free")
                ),
                Rect::new(
                    dx + ip + disk_ico_dx,
                    rc.top + self.dip(9),
                    (dw - ip * 2 - disk_ico_dx).max(40),
                    self.dip(20),
                ),
                DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            draw_text(
                hdc,
                f_mono_s,
                col,
                &format!(
                    "{:.1}% / {:.0} {}",
                    d.used_pct,
                    d.total_gb,
                    tr(lang, "ГБ", "GB")
                ),
                Rect::new(dx + ip, rc.top + self.dip(31), dw - ip * 2, self.dip(16)),
                DT_LEFT | DT_SINGLELINE,
            );
            let brc = Rect::new(dx + ip, rc.bottom - self.dip(11), dw - ip * 2, self.dip(5));
            draw_round_box(hdc, brc, p.track, p.track, self.dip(3));
            let fw = ((brc.width() as f64 * (d.used_pct / 100.0).clamp(0.0, 1.0)) as i32).max(0);
            if fw > 0 {
                draw_round_box(hdc, Rect::new(brc.left, brc.top, fw, brc.height()), col, col, self.dip(3));
            }
        }

        // ---- DECLARATIVE DRIFT GUARD & HONEST SECURITY HYGIENE CARD ----
        let drift_top = top_y + disk_h + gap;
        let drift_rc = Rect::new(clip_rc.left, drift_top, clip_rc.width(), drift_h);
        let drift_clean = self.drift_report.as_ref().is_some_and(|r| {
            r.policy_drifted == 0 && r.new_persistence.is_empty() && r.baseline_error.is_none()
        });
        let drift_border = if self.drift_report.is_none() || drift_clean {
            p.border
        } else {
            p.warm
        };
        self.draw_card_box(hdc, drift_rc, p.surface, drift_border, p.specular, 10);

        let dip_pad = self.dip(14);
        let fix_lbl = tr(lang, "Восстановить настройки", "Restore Settings");
        let fix_w = (measure_text_width(hdc, f_small, fix_lbl) + self.dip(20)).max(self.dip(148));
        let base_w = self.dip(168);
        let fix_rc = Rect::new(
            drift_rc.right - dip_pad - fix_w,
            drift_rc.top + self.dip(10),
            fix_w,
            self.dip(28),
        );
        let base_rc = Rect::new(
            fix_rc.left - self.dip(8) - base_w,
            drift_rc.top + self.dip(10),
            base_w,
            self.dip(28),
        );
        let hkcu_drifted = self.drift_report.as_ref().map_or(0, |r| r.hkcu_drifted);
        self.draw_btn(
            hdc,
            f_small,
            p,
            base_rc,
            tr(lang, "Зафиксировать эталон", "Save Baseline"),
            p.pill_bg,
            p.cyan,
            HitAction::SaveDriftBaseline,
        );
        if hkcu_drifted > 0 {
            self.draw_btn(
                hdc,
                f_small,
                p,
                fix_rc,
                fix_lbl,
                p.warm,
                contrasting_ink(p.warm),
                HitAction::RequestRemediateHkcuDrift,
            );
        } else {
            draw_round_box(hdc, fix_rc, p.track, p.border, self.dip(8));
            draw_text(
                hdc,
                f_small,
                p.muted,
                fix_lbl,
                fix_rc,
                DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
        }

        let drift_ico_dx = self.draw_win_section_icon(
            hdc,
            drift_rc.left + dip_pad,
            drift_rc.top + self.dip(12),
            self.dip(24),
            WinStockKind::Shield,
        );
        let drift_title = tr(lang, "Контроль настроек и безопасности", "Settings Drift & Security");
        let title_w = measure_text_width(hdc, f_sub, drift_title)
            .min((base_rc.left - drift_rc.left - dip_pad - drift_ico_dx - self.dip(36)).max(90));
        draw_text(
            hdc,
            f_sub,
            p.text,
            drift_title,
            Rect::new(
                drift_rc.left + dip_pad + drift_ico_dx,
                drift_rc.top + self.dip(12),
                title_w + self.dip(4),
                self.dip(24),
            ),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        let after_drift_ico = self.draw_info_tip_icon(
            hdc,
            clipped_canvas,
            drift_rc.left + dip_pad + drift_ico_dx + title_w + self.dip(6),
            drift_rc.top + self.dip(24),
            TipKey::DriftMonitor,
            p,
        );

        let (pill_txt, pill_col) = match &self.drift_report {
            None => (
                if self.drift_loading {
                    tr(lang, "Сканирование...", "Scanning...").to_string()
                } else {
                    tr(lang, "Ожидание проверки...", "Pending scan...").to_string()
                },
                p.muted,
            ),
            Some(rep) if rep.baseline_error.is_some() => (
                format!(
                    "{}: {}",
                    tr(lang, "Ошибка эталона", "Baseline error"),
                    rep.baseline_error.as_deref().unwrap_or("")
                ),
                p.coral,
            ),
            Some(rep) if rep.policy_drifted == 0 && rep.new_persistence.is_empty() => (
                tr(lang, "0 дрейфа · Эталон чист", "0 drift · Baseline clean").to_string(),
                p.green,
            ),
            Some(rep) => (
                format!(
                    "{}: {} · {}: {}",
                    tr(lang, "Дрейф", "Drift"),
                    rep.policy_drifted,
                    tr(lang, "Новых записей", "New entries"),
                    rep.new_persistence.len()
                ),
                if rep.policy_drifted > 0 { p.coral } else { p.warm },
            ),
        };
        let pill_x = after_drift_ico + self.dip(8);
        let pill_max_w = (base_rc.left - pill_x - self.dip(10)).max(0);
        if pill_max_w >= self.dip(80) {
            let pill_w = (measure_text_width(hdc, f_mono_s, &pill_txt) + self.dip(18)).min(pill_max_w);
            let pill_rc = Rect::new(pill_x, drift_rc.top + self.dip(13), pill_w, self.dip(22));
            draw_round_box(hdc, pill_rc, p.track, pill_col, self.dip(6));
            draw_text(
                hdc,
                f_mono_s,
                pill_col,
                &pill_txt,
                pill_rc,
                DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
        }

        let sec_line = if let Some(ref sec) = self.security_hygiene {
            let persist_part = self.drift_report.as_ref().map_or_else(String::new, |r| {
                format!(
                    "  |  {}: {} ({}/{} OK)",
                    tr(lang, "Автозагрузка/IFEO", "Run/IFEO"),
                    r.persistence_total,
                    r.policy_passed,
                    r.policy_total
                )
            });
            format!(
                "Firewall: {} · Defender: {} · SmartScreen: {} · ASR: {} {}{}",
                if sec.firewall_on { "ON" } else { "OFF" },
                sec.defender.label(),
                if sec.smartscreen_on { "ON" } else { "OFF" },
                sec.asr_rules_count,
                tr(lang, "правил", "rules"),
                persist_part,
            )
        } else {
            tr(
                lang,
                "Гигиена безопасности Windows (только чтение): сканирование...",
                "Windows Security Hygiene (read-only): scanning...",
            )
            .to_string()
        };
        let sec_col = self
            .security_hygiene
            .as_ref()
            .map_or(p.muted, |s| if s.firewall_on { p.cyan } else { p.warm });
        draw_text(
            hdc,
            f_mono_s,
            sec_col,
            &sec_line,
            Rect::new(
                drift_rc.left + dip_pad,
                drift_rc.top + self.dip(46),
                drift_rc.width() - dip_pad * 2,
                self.dip(20),
            ),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );

        if let Some(ConfirmAction::RemediateHkcuDrift { count }) = self.confirm.clone() {
            let prompt = format!(
                "{} ({count})? {}",
                tr(lang, "Исправить HKCU-политики ОС", "Remediate drifted HKCU policies"),
                tr(lang, "(запись в журнал отката)", "(recorded in rollback journal)")
            );
            self.paint_confirm_bar(hdc, p, f_sub, f_small, drift_rc, drift_rc.top + self.dip(74), &prompt);
        }

        let box_top = drift_rc.bottom + gap;
        let split_gap = self.dip(12);
        let clean_w = ((clip_rc.width() - split_gap) * 53) / 100;
        let basis_w = clip_rc.width() - split_gap - clean_w;

        // ---- LEFT CARD: Safe Visual Cache & Junk Cleaner (Preview-First) ----
        let clean_rc = Rect::new(clip_rc.left, box_top, clean_w, box_h);
        self.draw_card_box(hdc, clean_rc, p.surface, p.border, p.specular, 10);

        let cip = self.dip(14);
        let btn_clean_w = self.dip(138);
        let btn_scan_w = self.dip(86);
        let btn_clean_rc = Rect::new(
            clean_rc.right - cip - btn_clean_w,
            clean_rc.top + self.dip(8),
            btn_clean_w,
            self.dip(28),
        );
        let btn_scan_rc = Rect::new(
            btn_clean_rc.left - self.dip(6) - btn_scan_w,
            clean_rc.top + self.dip(8),
            btn_scan_w,
            self.dip(28),
        );
        self.draw_btn(
            hdc,
            f_small,
            p,
            btn_scan_rc,
            if scanning {
                tr(lang, "Скан...", "Scan...")
            } else {
                tr(lang, "Сканир.", "Scan")
            },
            p.pill_bg,
            p.cyan,
            HitAction::ScanCaches,
        );
        self.draw_btn(
            hdc,
            f_small,
            p,
            btn_clean_rc,
            if cleaning {
                tr(lang, "Очистка...", "Cleaning...")
            } else {
                tr(lang, "Очистить выбр.", "Clean Selected")
            },
            p.green,
            contrasting_ink(p.green),
            HitAction::CleanSelectedCaches,
        );

        let sel_bytes: u64 = cats
            .iter()
            .filter(|c| self.cache_selected.contains(c.id))
            .map(|c| c.bytes)
            .sum();
        let clean_ico_dx = self.draw_win_section_icon(
            hdc,
            clean_rc.left + cip,
            clean_rc.top + self.dip(10),
            self.dip(24),
            WinStockKind::DriveFixed,
        );
        let clean_hdr = format!(
            "{} · {}",
            tr(lang, "Очистка кэша", "Safe Cache Cleaner"),
            format_size_bilingual(sel_bytes, lang)
        );
        let ch_max_w = (btn_scan_rc.left - clean_rc.left - cip - clean_ico_dx - self.dip(30)).max(80);
        let ch_tw = measure_text_width(hdc, f_sub, &clean_hdr).min(ch_max_w);
        draw_text(
            hdc,
            f_sub,
            p.text,
            &clean_hdr,
            Rect::new(
                clean_rc.left + cip + clean_ico_dx,
                clean_rc.top + self.dip(10),
                ch_tw + self.dip(4),
                self.dip(24),
            ),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        let _ = self.draw_info_tip_icon(
            hdc,
            clipped_canvas,
            clean_rc.left + cip + clean_ico_dx + ch_tw + self.dip(6),
            clean_rc.top + self.dip(22),
            TipKey::CacheCleaner,
            p,
        );

        let list_top = clean_rc.top + self.dip(42);
        if cats.is_empty() {
            let empty_msg = if scanning {
                tr(lang, "Безопасное сканирование кэшей (reparse-safe)...", "Scanning caches safely (reparse-safe)...")
            } else {
                tr(lang, "Нажмите «Сканир.» для предпросмотра кэшей", "Click Scan to preview reclaimable caches")
            };
            draw_text(
                hdc,
                f_body,
                p.muted,
                empty_msg,
                Rect::new(clean_rc.left + cip, list_top + self.dip(12), clean_rc.width() - cip * 2, self.dip(24)),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
        } else {
            let avail_list_h = (clean_rc.bottom - foot_summary_h - list_top - self.dip(6)).max(60);
            let row_h = (avail_list_h / cats.len().max(1) as i32).clamp(cat_row_h, self.dip(42));
            for (i, cat) in cats.iter().enumerate() {
                let ry = list_top + i as i32 * row_h;
                let rrc = Rect::new(clean_rc.left + self.dip(6), ry, clean_rc.width() - self.dip(12), row_h - 1);
                let checked = self.cache_selected.contains(cat.id);
                let hov = rrc.contains(self.hover_pt.0, self.hover_pt.1);
                if hov {
                    draw_round_box(hdc, rrc, p.hover, p.hover, self.dip(6));
                } else if i % 2 == 1 {
                    fill_solid(hdc, rrc, p.surface_alt);
                }

                // Checkbox
                let cb_sz = self.dip(18);
                let cb_rc = Rect::new(clean_rc.left + cip, ry + (row_h - cb_sz) / 2, cb_sz, cb_sz);
                draw_round_box(
                    hdc,
                    cb_rc,
                    if checked { p.accent } else { p.track },
                    if checked { p.accent } else { p.border },
                    self.dip(4),
                );
                if checked {
                    draw_text(
                        hdc,
                        f_mono_s,
                        contrasting_ink(p.accent),
                        "✓",
                        cb_rc,
                        DT_CENTER | DT_VCENTER | DT_SINGLELINE,
                    );
                }

                // Localized SAFE / OPT-IN badge
                let b_txt = if cat.safe_auto_clean {
                    tr(lang, "БЕЗОПАСНО", "SAFE")
                } else {
                    tr(lang, "ПО ВЫБОРУ", "OPT-IN")
                };
                let b_w = (measure_text_width(hdc, f_mono_s, b_txt) + self.dip(12)).max(self.dip(68));
                let b_rc = Rect::new(cb_rc.right + self.dip(8), ry + (row_h - self.dip(18)) / 2, b_w, self.dip(18));
                let b_col = if cat.safe_auto_clean { p.green } else { p.warm };
                draw_round_box(hdc, b_rc, p.track, b_col, self.dip(4));
                draw_text(
                    hdc,
                    f_mono_s,
                    b_col,
                    b_txt,
                    b_rc,
                    DT_CENTER | DT_VCENTER | DT_SINGLELINE,
                );

                // Size + files on right
                let sz_w = self.dip(116);
                let sz_txt = format!("{} ({})", format_size_bilingual(cat.bytes, lang), cat.files);
                draw_text(
                    hdc,
                    f_mono_s,
                    if cat.bytes > 0 { p.text } else { p.muted },
                    &sz_txt,
                    Rect::new(clean_rc.right - cip - sz_w, ry, sz_w, row_h),
                    DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                );

                // Label (+ app-closed note if browser cache)
                let base_lbl = match lang {
                    Lang::Ru => cat.label_ru,
                    Lang::En => cat.label_en,
                };
                let full_lbl = if cat.requires_app_closed.is_some() {
                    format!(
                        "{base_lbl} ({})",
                        tr(lang, "закройте браузер", "close browser")
                    )
                } else {
                    base_lbl.to_string()
                };
                let lx = b_rc.right + self.dip(8);
                let lw = (clean_rc.right - cip - sz_w - lx - self.dip(6)).max(80);
                draw_text(
                    hdc,
                    f_small,
                    p.text,
                    &full_lbl,
                    Rect::new(lx, ry, lw, row_h),
                    DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                );

                self.hits.push(HitZone {
                    rect: rrc,
                    action: HitAction::ToggleCacheCat(cat.id),
                });
            }
        }

        // Bottom summary strip inside Cache Cleaner card
        let sum_rc = Rect::new(
            clean_rc.left + cip,
            clean_rc.bottom - foot_summary_h,
            clean_rc.width() - cip * 2,
            foot_summary_h - self.dip(2),
        );
        let sum_txt = if let Some(ref s) = last_summary {
            let skip_apps = if s.skipped_running_apps.is_empty() {
                String::new()
            } else {
                format!(
                    " · {}: {}",
                    tr(lang, "активны", "running"),
                    s.skipped_running_apps.join(",")
                )
            };
            format!(
                "{}: {} ({} {}, {} {}){skip_apps}",
                tr(lang, "Освобождено", "Reclaimed"),
                format_size_bilingual(s.reclaimed_bytes, lang),
                s.deleted_files,
                tr(lang, "ф.", "files"),
                s.skipped_locked,
                tr(lang, "занято", "locked skipped"),
            )
        } else {
            tr(
                lang,
                "Reparse-safe · Cookies/профили не трогаются · Выберите и нажмите «Очистить выбр.»",
                "Reparse-safe · Cookies/profiles untouched · Preview first, then click Clean Selected",
            )
            .into()
        };
        draw_text(
            hdc,
            f_mono_s,
            if last_summary.is_some() { p.green } else { p.muted },
            &sum_txt,
            sum_rc,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );

        // ---- RIGHT CARD: Collapsible «Проверки системы» (NT Basis Health Checks) ----
        let basis_card_h = if basis_collapsed {
            right_nat_h.min(box_h)
        } else {
            box_h
        };
        let box_rc = Rect::new(clean_rc.right + split_gap, box_top, basis_w, basis_card_h);
        self.draw_card_box(hdc, box_rc, p.surface, p.border, p.specular, 10);

        let ip = self.dip(14);
        let btn_ref_rc = Rect::new(
            box_rc.right - ip - self.dip(86),
            box_rc.top + self.dip(8),
            self.dip(86),
            self.dip(28),
        );
        self.draw_btn(
            hdc,
            f_small,
            p,
            btn_ref_rc,
            tr(lang, "Обновить", "Refresh"),
            p.pill_bg,
            p.text,
            HitAction::RefreshAll,
        );

        let mut hdr_right = btn_ref_rc.left - self.dip(6);
        if all_basis_pass {
            let exp_lbl = if self.basis_expanded {
                tr(lang, "Свернуть ▴", "Collapse ▴")
            } else {
                tr(lang, "Подробнее ▾", "Details ▾")
            };
            let exp_w = (measure_text_width(hdc, f_small, exp_lbl) + self.dip(18)).max(self.dip(92));
            let exp_rc = Rect::new(hdr_right - exp_w, box_rc.top + self.dip(8), exp_w, self.dip(28));
            self.draw_btn(
                hdc,
                f_small,
                p,
                exp_rc,
                exp_lbl,
                p.pill_bg,
                p.accent,
                HitAction::ToggleBasisExpanded,
            );
            hdr_right = exp_rc.left - self.dip(6);
        }

        let mut basis_tip_pos: Option<(i32, i32)> = None;
        if let Some(ref sn) = self.snap {
            let basis_ico_dx = self.draw_win_section_icon(
                hdc,
                box_rc.left + ip,
                box_rc.top + self.dip(10),
                self.dip(24),
                WinStockKind::DesktopPc,
            );
            let hdr = format!(
                "{} · {}/{}",
                tr(lang, "Проверки системы", "System Checks"),
                sn.basis.applied_count,
                sn.basis.total_count
            );
            let hdr_max_w = (hdr_right - box_rc.left - ip - basis_ico_dx - self.dip(26)).max(80);
            let hdr_tw = measure_text_width(hdc, f_sub, &hdr).min(hdr_max_w);
            draw_text(
                hdc,
                f_sub,
                if all_basis_pass { p.green } else { p.warm },
                &hdr,
                Rect::new(
                    box_rc.left + ip + basis_ico_dx,
                    box_rc.top + self.dip(10),
                    hdr_tw + self.dip(4),
                    self.dip(24),
                ),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            basis_tip_pos = Some((
                box_rc.left + ip + basis_ico_dx + hdr_tw + self.dip(6),
                box_rc.top + self.dip(22),
            ));

            if basis_collapsed {
                let sum_rc = Rect::new(
                    box_rc.left + ip,
                    box_rc.top + self.dip(46),
                    box_rc.width() - ip * 2,
                    self.dip(56),
                );
                draw_round_box(hdc, sum_rc, p.safety_green_bg, p.green, self.dip(8));
                let ok_line = if lang == Lang::Ru {
                    format!(
                        "Проверки системы · {} из {} в норме ✓",
                        sn.basis.applied_count, sn.basis.total_count
                    )
                } else {
                    format!(
                        "System Health Checks · {} of {} OK ✓",
                        sn.basis.applied_count, sn.basis.total_count
                    )
                };
                let meta_line = format!(
                    "{}: {:.2} ms · FG:{} · {}",
                    tr(lang, "Таймер", "Timer"),
                    sn.timer_ms,
                    sn.fg_switches,
                    if sn.daemon_elevated {
                        tr(lang, "Админ", "Admin")
                    } else {
                        tr(lang, "Пользователь", "User")
                    }
                );
                draw_text(
                    hdc,
                    f_sub,
                    p.safety_green_fg,
                    &ok_line,
                    Rect::new(sum_rc.left + self.dip(12), sum_rc.top + self.dip(7), sum_rc.width() - self.dip(24), self.dip(22)),
                    DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                );
                draw_text(
                    hdc,
                    f_mono_s,
                    p.text_secondary,
                    &meta_line,
                    Rect::new(sum_rc.left + self.dip(12), sum_rc.top + self.dip(30), sum_rc.width() - self.dip(24), self.dip(18)),
                    DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                );
            } else {
                // Sort WARN checks first so issues are immediately surfaced!
                let mut sorted_idx: Vec<usize> = (0..sn.basis.checks.len()).collect();
                sorted_idx.sort_by_key(|&i| sn.basis.checks[i].applied);
                let row_h = ((box_rc.height() - self.dip(50)) / sn.basis.checks.len().max(1) as i32)
                    .clamp(chk_row_h, self.dip(40));
                for (vi, idx) in sorted_idx.into_iter().enumerate() {
                    let chk = &sn.basis.checks[idx];
                    let ry = box_rc.top + self.dip(42) + vi as i32 * row_h;
                    if vi % 2 == 1 {
                        fill_solid(
                            hdc,
                            Rect::new(box_rc.left + self.dip(6), ry, box_rc.width() - self.dip(12), row_h - 1),
                            p.surface_alt,
                        );
                    }
                    let badge_rc = Rect::new(
                        box_rc.left + ip,
                        ry + (row_h - self.dip(18)) / 2,
                        self.dip(52),
                        self.dip(18),
                    );
                    let bcol = if chk.applied { p.green } else { p.coral };
                    draw_round_box(hdc, badge_rc, p.track, bcol, self.dip(4));
                    draw_text(
                        hdc,
                        f_mono_s,
                        bcol,
                        if chk.applied {
                            tr(lang, "НОРМА", "PASS")
                        } else {
                            tr(lang, "ВНИМ.", "WARN")
                        },
                        badge_rc,
                        DT_CENTER | DT_VCENTER | DT_SINGLELINE,
                    );

                    let tx = badge_rc.right + self.dip(8);
                    let val_w = self.dip(110);
                    let title_w = (box_rc.right - ip - val_w - tx - self.dip(6)).max(90);
                    draw_text(
                        hdc,
                        f_small,
                        p.text,
                        chk.title,
                        Rect::new(tx, ry, title_w, row_h),
                        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                    );
                    draw_text(
                        hdc,
                        f_mono_s,
                        p.muted,
                        &chk.current,
                        Rect::new(box_rc.right - ip - val_w, ry, val_w, row_h),
                        DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                    );
                }
            }
        }
        if let Some((tx, ty)) = basis_tip_pos {
            let _ = self.draw_info_tip_icon(hdc, clipped_canvas, tx, ty, TipKey::NtBasis, p);
        }

        if clip_rgn != 0 {
            unsafe {
                let _ = SelectClipRgn(hdc, 0);
                let _ = DeleteObject(clip_rgn);
            }
        }
        clip_hits_to_rect(&mut self.hits, hits_start, clip_rc);
        clip_tips_to_rect(&mut self.tips, tips_start, clip_rc);

        if max_scroll > 0 {
            let sb_track = Rect::new(
                area.right - self.dip(6),
                area.top + self.dip(4),
                self.dip(5),
                (area.height() - self.dip(8)).max(24),
            );
            draw_scrollbar(
                hdc,
                sb_track,
                self.system_scroll as usize,
                area.height() as usize,
                total_nat_h as usize,
                p.track,
                p.border,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn draw_btn(
        &mut self,
        hdc: isize,
        font: isize,
        p: &Palette,
        rc: Rect,
        label: &str,
        bg: u32,
        fg: u32,
        action: HitAction,
    ) {
        let hov = rc.contains(self.hover_pt.0, self.hover_pt.1);
        let fill = if hov && bg == p.pill_bg { p.hover } else { bg };
        let border = if hov { p.accent } else { p.border };
        draw_round_box(hdc, rc, fill, border, self.card_radius(8));
        let pad_x = self.dip(4);
        let txt_rc = Rect::new(
            rc.left + pad_x,
            rc.top,
            (rc.width() - pad_x * 2).max(12),
            rc.height(),
        );
        draw_text(
            hdc,
            font,
            fg,
            label,
            txt_rc,
            DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        self.hits.push(HitZone { rect: rc, action });
    }
}

fn classic_applet_command_spec(applet: ClassicApplet) -> (std::path::PathBuf, Vec<String>) {
    match applet {
        ClassicApplet::Ncpa => (subsystems::system32_exe("control.exe"), vec!["ncpa.cpl".into()]),
        ClassicApplet::Mmsys => (subsystems::system32_exe("control.exe"), vec!["mmsys.cpl".into()]),
        ClassicApplet::PerfmonRel => (subsystems::system32_exe("perfmon.exe"), vec!["/rel".into()]),
        ClassicApplet::DevMgmt => (
            subsystems::system32_exe("mmc.exe"),
            vec![subsystems::system32_exe("devmgmt.msc").to_string_lossy().into_owned()],
        ),
        ClassicApplet::DevicesPrinters => (
            subsystems::system32_exe("control.exe"),
            vec!["/name".into(), "Microsoft.DevicesAndPrinters".into()],
        ),
        ClassicApplet::Fonts => (
            subsystems::system32_exe("control.exe"),
            vec!["/name".into(), "Microsoft.Fonts".into()],
        ),
    }
}

fn system_fonts_dir_path() -> std::path::PathBuf {
    if let Some(w) = std::env::var_os("WINDIR").or_else(|| std::env::var_os("SystemRoot")) {
        let p = std::path::PathBuf::from(w).join("Fonts");
        if p.is_dir() {
            return p;
        }
    }
    std::path::PathBuf::from(r"C:\Windows\Fonts")
}

fn launch_classic_applet(applet: ClassicApplet) -> Result<(), String> {
    if applet == ClassicApplet::Fonts {
        let dir = system_fonts_dir_path();
        if dir.is_dir() && rustwin_vram::paths::has_no_reparse_in_chain(&dir) {
            return open_shell_target(&dir.to_string_lossy());
        }
    }
    let (exe, args) = classic_applet_command_spec(applet);
    Command::new(&exe)
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("{}: {e}", exe.display()))
}

fn extract_cmd_exe_path(cmd: &str) -> String {
    let t = cmd.trim();
    if let Some(rest) = t.strip_prefix('"') {
        if let Some((path, _)) = rest.split_once('"') {
            return path.trim().to_string();
        }
        return rest.trim().to_string();
    }
    let lower = t.to_ascii_lowercase();
    for ext in [".exe", ".cmd", ".bat", ".lnk", ".msc", ".vbs", ".ps1"] {
        if let Some(pos) = lower.find(ext) {
            return t[..pos + ext.len()].trim().to_string();
        }
    }
    t.split_whitespace().next().unwrap_or(t).to_string()
}

/// Modal popup menu for Startup rows — invoked strictly outside any `RefCell<HubApp>` borrow.
fn run_startup_popup_menu(hwnd: isize, lang: Lang, row: &StartupRow) -> u32 {
    unsafe {
        let hmenu = CreatePopupMenu();
        if hmenu == 0 {
            return 0;
        }
        let add = |id: u32, text: &str| {
            let w = to_wide_nul(text);
            let _ = AppendMenuW(hmenu, MF_STRING, id as usize, w.as_ptr());
        };
        add(CTX_ST_OPEN_LOC, tr(lang, "Открыть расположение файла", "Open File Location"));
        add(CTX_ST_COPY_CMD, tr(lang, "Скопировать команду", "Copy Command"));
        let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, null());
        add(
            CTX_ST_TOGGLE,
            if row.enabled {
                tr(lang, "Отключить автозагрузку", "Disable Startup")
            } else {
                tr(lang, "Включить автозагрузку", "Enable Startup")
            },
        );
        if row.can_delete {
            add(CTX_ST_DELETE, tr(lang, "Удалить / В архив", "Remove / Archive"));
        }
        let mut pt = Point::default();
        let _ = GetCursorPos(&mut pt);
        let _ = SetForegroundWindow(hwnd);
        let chosen = TrackPopupMenu(
            hmenu,
            TPM_RIGHTBUTTON | TPM_RETURNCMD,
            pt.x,
            pt.y,
            0,
            hwnd,
            null(),
        ) as u32;
        let _ = DestroyMenu(hmenu);
        chosen
    }
}

/// Modal popup menu for Process rows — invoked strictly outside any `RefCell<HubApp>` borrow.
fn run_proc_popup_menu(hwnd: isize, lang: Lang, elevated: bool) -> u32 {
    unsafe {
        let hmenu = CreatePopupMenu();
        if hmenu == 0 {
            return 0;
        }
        let add = |id: u32, text: &str| {
            let w = to_wide_nul(text);
            let _ = AppendMenuW(hmenu, MF_STRING, id as usize, w.as_ptr());
        };
        add(CTX_OPEN_LOC, tr(lang, "Открыть расположение файла", "Open File Location"));
        add(CTX_COPY_NAME, tr(lang, "Скопировать имя процесса", "Copy Process Name"));
        add(CTX_COPY_PID, tr(lang, "Скопировать PID", "Copy PID"));
        add(CTX_COPY_PATH, tr(lang, "Скопировать путь к файлу", "Copy File Path"));
        let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, null());
        add(CTX_PRIO_HIGH, tr(lang, "Приоритет: Высокий", "Priority: High"));
        add(CTX_PRIO_ABOVE, tr(lang, "Приоритет: Выше нормы", "Priority: Above Normal"));
        add(CTX_PRIO_NORM, tr(lang, "Приоритет: Нормальный", "Priority: Normal"));
        add(CTX_PRIO_BELOW, tr(lang, "Приоритет: Ниже нормы", "Priority: Below Normal"));
        add(CTX_PRIO_ECO, tr(lang, "Приоритет: EcoQoS (Энергосбережение)", "Priority: EcoQoS (Efficiency)"));
        let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, null());
        add(CTX_KILL_ONE, tr(lang, "Завершить процесс", "End Task"));
        add(CTX_KILL_TREE, tr(lang, "Завершить дерево процессов", "End Process Tree"));
        if !elevated {
            let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, null());
            add(CTX_RELAUNCH_ADMIN, tr(lang, "Перезапустить Hub от Администратора", "Restart Hub as Administrator"));
        }
        let mut pt = Point::default();
        let _ = GetCursorPos(&mut pt);
        let _ = SetForegroundWindow(hwnd);
        let chosen = TrackPopupMenu(
            hmenu,
            TPM_RIGHTBUTTON | TPM_RETURNCMD,
            pt.x,
            pt.y,
            0,
            hwnd,
            null(),
        ) as u32;
        let _ = DestroyMenu(hmenu);
        chosen
    }
}

/// Cancels the detached 15s display revert watchdog race-free:
/// 1) signals `h_event` so a waiting watchdog exits immediately,
/// 2) terminates and reaps the child process so it cannot open the named event after close,
/// 3) closes `h_event` only AFTER the child has exited.
///
/// Never called if Hub crashes or hangs, leaving the watchdog free to revert after 15s.
fn cancel_watchdog(h_event: isize, child: Option<std::process::Child>) {
    unsafe {
        if h_event != 0 {
            let _ = SetEvent(h_event);
        }
    }
    if let Some(mut c) = child {
        let _ = c.kill();
        let _ = c.wait();
    }
    unsafe {
        if h_event != 0 {
            let _ = CloseHandle(h_event);
        }
    }
}

/// Executes any deferred display refresh-rate transition STRICTLY OUTSIDE `RefCell<HubApp>`
/// borrows so `ChangeDisplaySettingsExW` (which synchronously dispatches `WM_DISPLAYCHANGE`)
/// can NEVER trigger a `RefCell` reentrancy panic under `panic = "abort"`.
fn execute_pending_hz_op(hwnd: isize, cell: &RefCell<HubApp>) {
    let op = cell
        .try_borrow_mut()
        .ok()
        .and_then(|mut app| app.pending_hz_op.take());
    let Some(op) = op else {
        return;
    };

    match op {
        PendingHzOp::Switch(target_hz) => {
            // Release any prior pending confirmation before starting a fresh switch
            let prior = cell
                .try_borrow_mut()
                .ok()
                .and_then(|mut app| app.pending_hz_confirm.take());
            if let Some(old) = prior {
                cancel_watchdog(old.event_handle, old.watchdog_child);
            }

            let Some(cur) = rustwin_vram::display_mode::current_display_mode() else {
                if let Ok(mut app) = cell.try_borrow_mut() {
                    let lang = app.lang;
                    app.set_toast(
                        tr(lang, "Не удалось прочитать режим дисплея", "Cannot read current display mode"),
                        true,
                    );
                }
                return;
            };
            if cur.hz == target_hz {
                return;
            }

            let seq = cell
                .try_borrow_mut()
                .map(|mut app| {
                    app.hz_seq = app.hz_seq.wrapping_add(1);
                    app.hz_seq
                })
                .unwrap_or(1);
            let event_name = format!("{HZ_KEEP_EVENT_PREFIX}{}_{seq}", std::process::id());
            let wide_ev = to_wide_nul(&event_name);
            let h_event = unsafe { CreateEventW(null(), 1, 0, wide_ev.as_ptr()) };
            if h_event == 0 {
                if let Ok(mut app) = cell.try_borrow_mut() {
                    let lang = app.lang;
                    app.set_toast(
                        tr(lang, "Ошибка создания watchdog-события", "Failed to create watchdog event"),
                        true,
                    );
                }
                return;
            }

            // Spawn detached 15s revert watchdog BEFORE calling ChangeDisplaySettingsExW!
            let watchdog_child = std::env::current_exe().ok().and_then(|exe| {
                use std::os::windows::process::CommandExt;
                std::process::Command::new(exe)
                    .args([
                        "--revert-watchdog",
                        &cur.width.to_string(),
                        &cur.height.to_string(),
                        &cur.hz.to_string(),
                        &event_name,
                    ])
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .creation_flags(0x0800_0000)
                    .spawn()
                    .ok()
            });
            let Some(watchdog_child) = watchdog_child else {
                unsafe {
                    let _ = CloseHandle(h_event);
                }
                if let Ok(mut app) = cell.try_borrow_mut() {
                    let lang = app.lang;
                    app.set_toast(
                        tr(lang, "Не удалось запустить защитный таймер отката 15с", "Failed to spawn 15s revert watchdog"),
                        true,
                    );
                }
                return;
            };

            // CRITICAL: Zero RefCell borrows held across ChangeDisplaySettingsExW!
            match rustwin_vram::display_mode::apply_hz_temporary(target_hz) {
                Ok(prev) => {
                    let live = rustwin_vram::display_mode::current_display_mode();
                    if let Ok(mut app) = cell.try_borrow_mut() {
                        app.settings.display_mode = live;
                        app.pending_hz_confirm = Some(PendingHzConfirm {
                            prev,
                            target_hz,
                            event_handle: h_event,
                            watchdog_child: Some(watchdog_child),
                            deadline: Instant::now() + Duration::from_secs(15),
                        });
                        let lang = app.lang;
                        app.set_toast(
                            format!(
                                "{} {target_hz} Hz — {} (15s · Esc = {})",
                                tr(lang, "Применено", "Applied"),
                                tr(lang, "подтвердите или откат", "confirm or auto-revert"),
                                tr(lang, "откат", "revert"),
                            ),
                            false,
                        );
                    } else {
                        let _ = rustwin_vram::display_mode::revert_display_mode_exact(prev);
                        cancel_watchdog(h_event, Some(watchdog_child));
                    }
                }
                Err(e) => {
                    cancel_watchdog(h_event, Some(watchdog_child));
                    if let Ok(mut app) = cell.try_borrow_mut() {
                        app.set_toast(e, true);
                    }
                }
            }
        }
        PendingHzOp::Keep => {
            let cfm = cell
                .try_borrow_mut()
                .ok()
                .and_then(|mut app| app.pending_hz_confirm.take());
            let Some(cfm) = cfm else {
                return;
            };
            // Strictly outside RefCell borrow!
            let res = rustwin_vram::display_mode::commit_current_mode_persistent();
            cancel_watchdog(cfm.event_handle, cfm.watchdog_child);
            let live = rustwin_vram::display_mode::current_display_mode();
            if let Ok(mut app) = cell.try_borrow_mut() {
                app.settings.display_mode = live;
                let lang = app.lang;
                match res {
                    Ok(()) => app.set_toast(
                        format!(
                            "{}: {} Hz",
                            tr(lang, "Частота сохранена", "Refresh rate saved"),
                            cfm.target_hz
                        ),
                        false,
                    ),
                    Err(e) => app.set_toast(e, true),
                }
            }
        }
        PendingHzOp::Revert => {
            let cfm = cell
                .try_borrow_mut()
                .ok()
                .and_then(|mut app| app.pending_hz_confirm.take());
            let Some(cfm) = cfm else {
                return;
            };
            // Strictly outside RefCell borrow!
            let res = rustwin_vram::display_mode::revert_display_mode_exact(cfm.prev);
            cancel_watchdog(cfm.event_handle, cfm.watchdog_child);
            let live = rustwin_vram::display_mode::current_display_mode();
            if let Ok(mut app) = cell.try_borrow_mut() {
                app.settings.display_mode = live;
                let lang = app.lang;
                match res {
                    Ok(_) => app.set_toast(
                        format!(
                            "{}: {} Hz",
                            tr(lang, "Возвращена частота", "Reverted refresh rate"),
                            cfm.prev.hz
                        ),
                        false,
                    ),
                    Err(e) => app.set_toast(e, true),
                }
            }
        }
    }
    unsafe {
        let _ = InvalidateRect(hwnd, null(), 0);
    }
}

/// Detached 15-second safe display revert watchdog (`--revert-watchdog <w> <h> <hz> <event_name>`).
/// Waits up to 15s on the named event; if Hub crashes, hangs, or closes without signaling Keep,
/// automatically restores `<w>×<h>@<hz>` with 0.0 MiB VRAM and zero UI.
fn maybe_run_revert_watchdog() -> bool {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) != Some("--revert-watchdog") {
        return false;
    }
    if args.len() < 5 {
        return true;
    }
    let Ok(w) = args[1].parse::<u32>() else { return true };
    let Ok(h) = args[2].parse::<u32>() else { return true };
    let Ok(hz) = args[3].parse::<u32>() else { return true };
    let ev_name = &args[4];
    if !ev_name.starts_with(HZ_KEEP_EVENT_PREFIX)
        || !(640..=7680).contains(&w)
        || !(480..=4320).contains(&h)
        || !(24..=540).contains(&hz)
    {
        return true;
    }
    let wide = to_wide_nul(ev_name);
    let h_ev = unsafe { CreateEventW(null(), 1, 0, wide.as_ptr()) };
    if h_ev == 0 {
        return true;
    }
    let wait_rc = unsafe { WaitForSingleObject(h_ev, HZ_REVERT_WATCHDOG_MS) };
    unsafe {
        let _ = CloseHandle(h_ev);
    }
    if wait_rc != WAIT_OBJECT_0 {
        let _ = rustwin_vram::display_mode::revert_display_mode_exact(
            rustwin_vram::display_mode::DisplayMode { width: w, height: h, hz },
        );
    }
    true
}

/// Runs the native `MessageBoxW(MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2)` confirmation
/// for approving a custom `.toml` plugin (OFF -> ON) strictly OUTSIDE any `RefCell<HubApp>` borrow
/// so nested `WM_PAINT` / `WM_ACTIVATE` messages during the modal dialog never fail `try_borrow_mut`.
fn execute_pending_plugin_approval(hwnd: isize, cell: &RefCell<HubApp>) {
    let pending = cell.try_borrow_mut().ok().and_then(|mut app| {
        let plugin = app.pending_plugin_approval.take()?;
        Some((plugin, app.lang))
    });
    let Some((plugin, lang)) = pending else {
        return;
    };
    let (title, body) = format_plugin_consent_prompt(&plugin, lang);
    let title_w = to_wide_nul(&title);
    let body_w = to_wide_nul(&body);
    let choice = unsafe {
        MessageBoxW(
            hwnd,
            body_w.as_ptr(),
            title_w.as_ptr(),
            MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2,
        )
    };
    if let Ok(mut app) = cell.try_borrow_mut() {
        if choice == IDYES {
            app.start_plugin_approval_bg(plugin, true);
        } else {
            app.set_toast(
                tr(lang, "Одобрение плагина отменено", "Plugin approval cancelled"),
                false,
            );
        }
    }
    unsafe {
        let _ = InvalidateRect(hwnd, null(), 0);
    }
}

unsafe extern "system" fn wnd_proc(hwnd: isize, msg: u32, wp: usize, lp: isize) -> isize {
    let ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const RefCell<HubApp> };
    if ptr.is_null() {
        return unsafe { DefWindowProcW(hwnd, msg, wp, lp) };
    }
    let cell = unsafe { &*ptr };

    match msg {
        WM_ERASEBKGND => 1,
        WM_SETCURSOR => {
            if (lp & 0xFFFF) == 1 {
                let is_hand = cell.try_borrow().is_ok_and(|app| {
                    app.hovered_hit.is_some()
                        || app.dragging_slider.is_some()
                        || app
                            .tips
                            .iter()
                            .rev()
                            .any(|z| z.is_icon && z.rect.contains(app.hover_pt.0, app.hover_pt.1))
                });
                let cid = if is_hand { IDC_HAND } else { IDC_ARROW };
                unsafe {
                    let _ = SetCursor(LoadCursorW(0, cid as *const u16));
                }
                return 1;
            }
            unsafe { DefWindowProcW(hwnd, msg, wp, lp) }
        }
        WM_GETMINMAXINFO => {
            let mmi = lp as *mut MinMaxInfo;
            if !mmi.is_null()
                && let Ok(app) = cell.try_borrow()
            {
                let m = unsafe { &mut *mmi };
                m.pt_min_track_size.x = app.dip(880);
                m.pt_min_track_size.y = app.dip(580);
            }
            0
        }
        WM_SIZE => {
            if let Ok(mut app) = cell.try_borrow_mut() {
                app.width = (lp & 0xFFFF) as i16 as i32;
                app.height = ((lp >> 16) & 0xFFFF) as i16 as i32;
                let is_min = wp == SIZE_MINIMIZED;
                if let Ok(g) = app.shared.lock() {
                    let was_min = g.minimized.swap(is_min, Ordering::AcqRel);
                    if was_min && !is_min {
                        g.force_refresh.store(true, Ordering::Release);
                    }
                }
            }
            unsafe {
                let _ = InvalidateRect(hwnd, null(), 0);
            }
            0
        }
        WM_DPICHANGED => {
            if let Ok(mut app) = cell.try_borrow_mut() {
                app.dpi = ((wp & 0xFFFF) as u32).max(96);
            }
            // Release RefMut BEFORE SetWindowPos (which synchronously dispatches WM_SIZE/WM_GETMINMAXINFO)
            let suggested = lp as *const Rect;
            if !suggested.is_null() {
                let r = unsafe { *suggested };
                unsafe {
                    let _ = SetWindowPos(hwnd, 0, r.left, r.top, r.width(), r.height(), 0x0014);
                }
            }
            unsafe {
                let _ = InvalidateRect(hwnd, null(), 0);
            }
            0
        }
        WM_ACTIVATE => {
            let state = (wp & 0xFFFF) as u16;
            let minimized = ((wp >> 16) & 0xFFFF) != 0;
            if state != 0
                && !minimized
                && let Ok(mut app) = cell.try_borrow_mut()
            {
                app.refresh_active_tab_quiet();
            }
            unsafe { DefWindowProcW(hwnd, msg, wp, lp) }
        }
        WM_COPYDATA => {
            let cds = lp as *const CopyDataStruct;
            let mut activate_tab: Option<(u8, Option<u8>)> = None;
            let mut apply_packs_csv: Option<String> = None;
            let mut check_updates_now = false;
            if !cds.is_null() {
                let c = unsafe { &*cds };
                if c.dw_data == HUB_COPYDATA_MAGIC && c.cb_data >= 1 && !c.lp_data.is_null() {
                    let t = unsafe { *c.lp_data };
                    let sub = if c.cb_data >= 2 {
                        Some(unsafe { *c.lp_data.add(1) })
                    } else {
                        None
                    };
                    activate_tab = Some((t, sub));
                } else if c.dw_data == HUB_COPYDATA_CHECK_UPDATES_MAGIC {
                    check_updates_now = true;
                } else if c.dw_data == HUB_COPYDATA_APPLY_PACKS_MAGIC && c.cb_data <= 65_536 {
                    let csv = if c.cb_data > 0 && !c.lp_data.is_null() {
                        let slice = unsafe { std::slice::from_raw_parts(c.lp_data, c.cb_data as usize) };
                        String::from_utf8_lossy(slice)
                            .trim_end_matches('\0')
                            .to_string()
                    } else {
                        String::new()
                    };
                    apply_packs_csv = Some(csv);
                }
            }
            if check_updates_now {
                if let Ok(mut app) = cell.try_borrow_mut() {
                    app.trigger_action(HitAction::Tab(HubTab::About));
                    app.about_scroll = 0;
                    app.start_update_check_bg();
                }
                unsafe {
                    let _ = ShowWindow(hwnd, SW_RESTORE);
                    let _ = SetForegroundWindow(hwnd);
                    let _ = InvalidateRect(hwnd, null(), 0);
                }
                return 1;
            }
            if let Some(csv) = apply_packs_csv {
                let pending = dream_suite::take_pending_packs();
                let cli_ids: Vec<String> = if csv.trim().is_empty() {
                    Vec::new()
                } else {
                    vec![csv]
                };
                if let Ok(mut app) = cell.try_borrow_mut() {
                    app.apply_pack_request(&cli_ids, &pending);
                }
                unsafe {
                    let _ = ShowWindow(hwnd, SW_RESTORE);
                    let _ = SetForegroundWindow(hwnd);
                    let _ = InvalidateRect(hwnd, null(), 0);
                }
                return 1;
            }
            if let Some((tab_id, sub_id)) = activate_tab {
                if let Ok(mut app) = cell.try_borrow_mut() {
                    if let Some(s) = sub_id {
                        match s {
                            1 => app.system_subtab = SystemSubTab::Services,
                            2 => app.system_subtab = SystemSubTab::Tasks,
                            3 => app.system_subtab = SystemSubTab::NetDisk,
                            4 => app.system_subtab = SystemSubTab::Crashes,
                            5 => app.system_subtab = SystemSubTab::Doctor,
                            6 => {
                                app.system_subtab = SystemSubTab::Tools;
                                app.tools_state.section = tools_panel::ToolsSection::System;
                                app.tools_state.scroll = 0;
                            }
                            7 => {
                                app.system_subtab = SystemSubTab::Tools;
                                app.tools_state.section = tools_panel::ToolsSection::FsPrivacy;
                                app.tools_state.scroll = 0;
                            }
                            8 => {
                                app.system_subtab = SystemSubTab::Tools;
                                app.tools_state.section = tools_panel::ToolsSection::Diagnostics;
                                app.tools_state.scroll = 0;
                            }
                            9 => {
                                app.system_subtab = SystemSubTab::Tools;
                                app.tools_state.section = tools_panel::ToolsSection::Connectivity;
                                app.tools_state.scroll = 0;
                            }
                            _ => app.system_subtab = SystemSubTab::Overview,
                        }
                    }
                    app.trigger_action(HitAction::Tab(HubTab::from_u8(tab_id)));
                    app.refresh_active_tab_quiet();
                }
                // Release RefMut BEFORE ShowWindow/SetForegroundWindow
                unsafe {
                    let _ = ShowWindow(hwnd, SW_RESTORE);
                    let _ = SetForegroundWindow(hwnd);
                    let _ = InvalidateRect(hwnd, null(), 0);
                }
                return 1;
            }
            0
        }
        WM_APP_DATA => {
            if let Ok(mut app) = cell.try_borrow_mut() {
                app.sync_from_worker();
            }
            unsafe {
                let _ = InvalidateRect(hwnd, null(), 0);
            }
            0
        }
        WM_APP_LOOK_SYNC_DONE => {
            let _ = rustwin_vram::win_visual::refresh_win_visual();
            let _ = refresh_windows_dwm_accent();
            if let Ok(mut app) = cell.try_borrow_mut() {
                if wp == 1 && app.theme == UiTheme::DaylightStudio {
                    persist_hub_theme(UiTheme::DaylightStudio);
                    app.theme_stamp = Some(current_theme_file_stamp());
                }
                app.sync_from_worker();
                app.apply_dwm_chrome();
                notify_bar_reload_look();
            }
            unsafe {
                let _ = InvalidateRect(hwnd, null(), 0);
            }
            0
        }
        WM_APP_ICONS_READY => {
            let changed = cell
                .try_borrow_mut()
                .is_ok_and(|mut app| app.icon_cache.drain_ready());
            if changed {
                unsafe {
                    let _ = InvalidateRect(hwnd, null(), 0);
                }
            }
            0
        }
        WM_APP_CLI_ERR => {
            if let Ok(mut app) = cell.try_borrow_mut() {
                let lang = app.lang;
                app.set_toast(
                    tr(
                        lang,
                        "Команда завершилась с ошибкой — проверьте права/режим",
                        "Background command failed — check privileges/status",
                    ),
                    true,
                );
            }
            unsafe {
                let _ = InvalidateRect(hwnd, null(), 0);
            }
            0
        }
        WM_APP_CACHE_DONE => {
            if let Ok(mut app) = cell.try_borrow_mut() {
                app.sync_cache_selection_defaults();
                if wp == 1 {
                    let sum = app.cache_state.lock().ok().and_then(|g| g.last_summary.clone());
                    if let Some(s) = sum {
                        let lang = app.lang;
                        app.set_toast(
                            format!(
                                "{}: {} ({} {}, {} {})",
                                tr(lang, "Очищено", "Cleaned"),
                                format_size_bilingual(s.reclaimed_bytes, lang),
                                s.deleted_files,
                                tr(lang, "ф.", "files"),
                                s.skipped_locked,
                                tr(lang, "занято", "locked skipped"),
                            ),
                            false,
                        );
                    }
                }
            }
            unsafe {
                let _ = InvalidateRect(hwnd, null(), 0);
            }
            0
        }
        WM_APP_APPS_DONE => {
            if let Ok(mut app) = cell.try_borrow_mut() {
                let fresh = app.apps_bg.lock().ok().and_then(|mut g| g.take());
                if let Some(res) = fresh {
                    app.apps = res.apps;
                    app.installed_catalog_ids = res.catalog_ids;
                    app.paid_incumbents = res.incumbents;
                    app.core_app_sizes_kb = res.core_sizes_kb;
                    app.core_install_dir = res.core_install_dir;
                    app.apps_loaded = true;
                }
                app.apps_loading = false;
            }
            unsafe {
                let _ = InvalidateRect(hwnd, null(), 0);
            }
            0
        }
        WM_APP_SUBSYSTEM_DONE => {
            if let Ok(mut app) = cell.try_borrow_mut() {
                match wp {
                    1 => {
                        if let Some(fresh) = app.services_bg.lock().ok().and_then(|mut g| g.take()) {
                            app.services = fresh;
                            app.services_loaded = true;
                        }
                        app.services_loading = false;
                    }
                    2 => {
                        if let Some(fresh) = app.tasks_bg.lock().ok().and_then(|mut g| g.take()) {
                            app.tasks = fresh;
                            app.tasks_loaded = true;
                        }
                        app.tasks_loading = false;
                    }
                    3 => {
                        if let Some(fresh) = app.events_bg.lock().ok().and_then(|mut g| g.take()) {
                            if app.selected_event_idx.is_none() && !fresh.is_empty() {
                                app.selected_event_idx = Some(0);
                            }
                            app.events = fresh;
                            app.events_loaded = true;
                        }
                        if let Some(anoms) = app.handle_anomalies_bg.lock().ok().and_then(|mut g| g.take()) {
                            app.handle_anomalies = anoms;
                        }
                        if let Some(report) = app.minidumps_bg.lock().ok().and_then(|mut g| g.take()) {
                            app.minidumps = report.dumps;
                            app.minidumps_access_denied = report.access_denied_count;
                        }
                        app.events_loading = false;
                    }
                    4 => {
                        if let Some(fresh) = app.hw_controls_bg.lock().ok().and_then(|mut g| g.take()) {
                            app.hw_controls = fresh;
                        }
                        app.hw_controls_loading = false;
                    }
                    5 => {
                        if let Some(fresh) = app.net_disk_bg.lock().ok().and_then(|mut g| g.take()) {
                            if app.selected_net_pid.is_none() {
                                app.selected_net_pid = fresh.net_procs.first().map(|n| n.pid);
                            }
                            if app.selected_port_idx.is_none() && !fresh.listening_ports.is_empty() {
                                app.selected_port_idx = Some(0);
                            } else if app
                                .selected_port_idx
                                .is_some_and(|idx| idx >= fresh.listening_ports.len())
                            {
                                app.selected_port_idx =
                                    (!fresh.listening_ports.is_empty()).then_some(0);
                            }
                            app.net_disk = fresh;
                            app.net_disk_loaded = true;
                        }
                        app.net_disk_loading = false;
                    }
                    6 => {
                        if let Some((rep, sec)) = app.drift_bg.lock().ok().and_then(|mut g| g.take()) {
                            app.drift_report = Some(rep);
                            app.security_hygiene = Some(sec);
                            app.drift_loaded = true;
                        }
                        app.drift_loading = false;
                    }
                    7 => {
                        if let Some(enabled) = app.autopilot_bg.lock().ok().and_then(|mut g| g.take()) {
                            app.autopilot_enabled = enabled;
                        }
                    }
                    8 => {
                        if let Some(fresh) = app.doctor_v2_bg.lock().ok().and_then(|mut g| g.take()) {
                            app.doctor_v2 = fresh;
                            app.doctor_v2_loaded = true;
                        }
                        app.doctor_v2_loading = false;
                    }
                    9 => {
                        if let Some(res) = app.doctor_repair_bg.lock().ok().and_then(|mut g| g.take()) {
                            let is_err = !res.ok;
                            let mut toast = format!("{}: {}", res.card_id, res.message);
                            if let Some(bak) = res.backup_paths.first() {
                                toast.push_str(&format!(" · backup: {bak}"));
                            }
                            app.set_toast(toast, is_err);
                            app.doctor_last_repair = Some(res);
                        }
                        app.doctor_busy_card = None;
                        app.start_doctor_v2_scan_bg(true);
                    }
                    10 => {
                        if let Some(mons) = app.doctor_monitors_bg.lock().ok().and_then(|mut g| g.take()) {
                            app.doctor_v2.monitors = mons;
                        }
                    }
                    11 => {
                        if let Some(fresh) = app
                            .tools_state
                            .bg_snapshot
                            .lock()
                            .ok()
                            .and_then(|mut g| g.take())
                        {
                            app.tools_state.snapshot = fresh;
                            app.tools_state.loaded = true;
                        }
                        app.tools_state.loading = false;
                    }
                    12 => {
                        if let Some(res) = app
                            .tools_state
                            .locksmith_bg
                            .lock()
                            .ok()
                            .and_then(|mut g| g.take())
                        {
                            match res {
                                Ok(holders) => {
                                    app.tools_state.locksmith_holders = holders;
                                    app.tools_state.locksmith_error = None;
                                }
                                Err(err) => {
                                    app.tools_state.locksmith_holders.clear();
                                    app.tools_state.locksmith_error = Some(err);
                                }
                            }
                            app.tools_state.locksmith_checked = true;
                        }
                        app.tools_state.locksmith_scanning = false;
                    }
                    13 => {
                        if let Some(fresh) = app
                            .tools_state
                            .fs_bg
                            .lock()
                            .ok()
                            .and_then(|mut g| g.take())
                        {
                            app.tools_state.fs_snapshot = fresh;
                            app.tools_state.fs_loaded = true;
                        }
                        app.tools_state.fs_loading = false;
                    }
                    14 => {
                        if let Some(mut fresh) = app
                            .tools_state
                            .diag_bg
                            .lock()
                            .ok()
                            .and_then(|mut g| g.take())
                        {
                            if fresh.net_pulse.is_none() {
                                fresh.net_pulse = app.tools_state.diag_snapshot.net_pulse.take();
                            }
                            app.tools_state.diag_snapshot = fresh;
                            app.tools_state.diag_loaded = true;
                        }
                        app.tools_state.diag_loading = false;
                    }
                    15 => {
                        if let Some((msg, is_err, clear_target)) = app
                            .tools_state
                            .fs_op_bg
                            .lock()
                            .ok()
                            .and_then(|mut g| g.take())
                        {
                            app.tools_state.fs_last_result = Some((msg.clone(), is_err));
                            if clear_target {
                                app.tools_state.fs_target_path.clear();
                            }
                            app.set_toast(msg, is_err);
                            app.start_fs_privacy_scan_bg();
                        }
                        app.tools_state.fs_busy = false;
                    }
                    16 => {
                        if let Some(pulse) = app
                            .tools_state
                            .net_pulse_bg
                            .lock()
                            .ok()
                            .and_then(|mut g| g.take())
                        {
                            app.tools_state.diag_snapshot.net_pulse = Some(pulse);
                        }
                        app.tools_state.net_pinging = false;
                    }
                    17 => {
                        if let Some(fresh) = app.modules_bg.lock().ok().and_then(|mut g| g.take()) {
                            app.autopilot_enabled = fresh.gpu_lease_auto_yield || app.autopilot_enabled;
                            app.modules_state = fresh;
                            app.modules_loaded = true;
                        }
                        app.modules_loading = false;
                    }
                    18 => {
                        if let Some(fresh) = app.custom_plugins_bg.lock().ok().and_then(|mut g| g.take()) {
                            app.custom_plugins = Some(fresh);
                        }
                        app.custom_plugins_loading = false;
                    }
                    19 => {
                        if let Some(rows) = app.startup_bg.lock().ok().and_then(|mut g| g.take()) {
                            app.startup = rows;
                            // Drop any older queued background startup snapshot so the next
                            // 1s telemetry tick cannot revert the freshly toggled/deleted list.
                            if let Ok(mut sh) = app.shared.lock() {
                                sh.startup = None;
                            }
                        }
                    }
                    20 => {
                        if let Some(fresh) = app
                            .tools_state
                            .conn_bg
                            .lock()
                            .ok()
                            .and_then(|mut g| g.take())
                        {
                            app.tools_state.conn_snapshot = fresh;
                            app.tools_state.conn_loaded = true;
                        }
                        app.tools_state.conn_loading = false;
                    }
                    _ => {}
                }
            }
            unsafe {
                let _ = InvalidateRect(hwnd, null(), 0);
            }
            0
        }
        WM_APP_SUBSYSTEM_MUTATION_DONE => {
            if let Ok(mut app) = cell.try_borrow_mut() {
                let drained: Vec<(String, bool, u8)> = app
                    .subsystem_mutation_result
                    .lock()
                    .ok()
                    .map(|mut g| g.drain(..).collect())
                    .unwrap_or_default();
                for (msg, is_err, refresh_kind) in drained {
                    app.set_toast(msg, is_err);
                    match refresh_kind {
                        1 => app.start_services_scan_bg(),
                        2 => app.start_tasks_scan_bg(),
                        4 => app.start_hw_controls_scan_bg(),
                        5 => {
                            app.disk_optimizing = false;
                            let drv = if app.net_disk.selected_drive.is_empty() {
                                None
                            } else {
                                Some(app.net_disk.selected_drive.clone())
                            };
                            app.start_net_disk_scan_bg(drv);
                        }
                        6 => {
                            app.suite_busy_id = None;
                            app.start_apps_scan_bg();
                        }
                        7 => app.start_drift_scan_bg(),
                        8 => app.start_doctor_v2_scan_bg(true),
                        9 => app.start_tools_scan_bg(),
                        10 => {
                            app.tools_state.clear_locksmith_results_after_delete();
                            app.start_tools_scan_bg();
                        }
                        11 => app.start_fs_privacy_scan_bg(),
                        12 => {
                            app.tools_state.ram_trimming = false;
                            app.start_diagnostics_scan_bg(false);
                        }
                        13 => app.start_diagnostics_scan_bg(false),
                        14 => app.start_modules_scan_bg(),
                        15 => app.start_custom_plugins_scan_bg(),
                        16 => app.start_startup_scan_bg(),
                        17 => {
                            if app.tab == HubTab::System
                                && app.system_subtab == SystemSubTab::Tools
                                && app.tools_state.section == tools_panel::ToolsSection::Diagnostics
                            {
                                app.start_diagnostics_scan_bg(false);
                            }
                            if let Ok(g) = app.shared.lock() {
                                g.force_refresh.store(true, Ordering::Release);
                            }
                        }
                        18 => app.start_connectivity_scan_bg(),
                        _ => {}
                    }
                }
            }
            unsafe {
                let _ = InvalidateRect(hwnd, null(), 0);
            }
            0
        }
        WM_APP_PACK_QUEUE_UPDATE => {
            if wp == 1
                && let Ok(mut app) = cell.try_borrow_mut()
            {
                let lang = app.lang;
                let summary = app
                    .pack_queue
                    .lock()
                    .ok()
                    .map(|g| (g.winget_unavailable, g.counts()));
                if let Some((unavail, c)) = summary {
                    if unavail {
                        app.set_toast(dream_suite::winget_unavailable_banner(lang), true);
                    } else if c.total > 0 {
                        let msg = if lang == Lang::Ru {
                            format!(
                                "Пакеты: установлено {}, уже было {}, ошибок {}",
                                c.done, c.skipped, c.failed
                            )
                        } else {
                            format!(
                                "Packs done: {} installed, {} already installed, {} failed",
                                c.done, c.skipped, c.failed
                            )
                        };
                        app.set_toast(msg, c.failed > 0);
                    }
                }
                app.start_apps_scan_bg();
            }
            unsafe {
                let _ = InvalidateRect(hwnd, null(), 0);
            }
            0
        }
        WM_APP_UPDATE_STATE => {
            if wp == 1
                && let Ok(mut app) = cell.try_borrow_mut()
            {
                let lang = app.lang;
                let toast = app
                    .update_state
                    .lock()
                    .ok()
                    .and_then(|st| about::format_update_toast(&st, lang));
                if let Some((msg, is_err)) = toast {
                    app.set_toast(msg, is_err);
                }
            }
            unsafe {
                let _ = InvalidateRect(hwnd, null(), 0);
            }
            0
        }
        WM_DWMCOLORIZATIONCOLORCHANGED | WM_SETTINGCHANGE => {
            let _ = rustwin_vram::win_visual::refresh_win_visual();
            refresh_windows_dwm_accent();
            if let Ok(app) = cell.try_borrow()
                && app.theme == UiTheme::System
            {
                apply_titlebar_dark_mode(hwnd, app.theme.is_dark());
                app.apply_dwm_chrome();
            }
            unsafe {
                let _ = InvalidateRect(hwnd, null(), 0);
            }
            0
        }
        WM_APP_NOTIFS_DONE => {
            if let Ok(mut app) = cell.try_borrow_mut() {
                if let Some(comp) = app.notif_queue.take_completion() {
                    if let Some(err) = comp.error {
                        let lang = app.lang;
                        app.set_toast(
                            format!(
                                "{}: {err}",
                                tr(lang, "Ошибка записи параметров уведомлений", "Failed to write notification setting")
                            ),
                            true,
                        );
                    }
                    if notifs::is_generation_current(comp.generation, app.notif_queue.current_generation()) {
                        if let Some(fresh) = comp.state {
                            app.notifs = fresh;
                            app.notifs_loaded = true;
                            let policy_raw = std::fs::read_to_string(
                                rustwin_vram::paths::data_dir().join("notify-policy.tsv"),
                            )
                            .unwrap_or_default();
                            let policy_dnd = parse_dnd_policy(&policy_raw);
                            app.settings.dnd_on =
                                notifs::combine_unified_dnd(policy_dnd, app.notifs.banners_enabled);
                            if let Ok(mut g) = app.shared.lock() {
                                g.settings.dnd_on = app.settings.dnd_on;
                            }
                        }
                        app.notifs_loading = false;
                    }
                } else if !app.notif_queue.is_busy() {
                    app.notifs_loading = false;
                }
            }
            unsafe {
                let _ = InvalidateRect(hwnd, null(), 0);
            }
            0
        }
        WM_APP_DISPLAY_CLI_DONE => {
            if let Ok(mut app) = cell.try_borrow_mut() {
                let outcomes = app.display_cli.drain_outcomes();
                let lang = app.lang;
                for outcome in outcomes {
                    match outcome {
                        DisplayCliOutcome::NightOk { enabled, strength } => {
                            app.display_cli_error = None;
                            if !app.display_cli.has_pending_night() {
                                app.settings.night_on = enabled;
                                if enabled {
                                    app.settings.night_strength = strength;
                                }
                                if let Ok(mut g) = app.shared.lock() {
                                    g.settings.night_on = app.settings.night_on;
                                    g.settings.night_strength = app.settings.night_strength;
                                }
                                let msg = if enabled {
                                    format!("{} → {strength}%", tr(lang, "Ночной свет", "Night light"))
                                } else {
                                    tr(lang, "Ночной свет выключен", "Night light off").into()
                                };
                                app.set_toast(msg, false);
                            }
                        }
                        DisplayCliOutcome::NightErr { reason } => {
                            let low = reason.to_ascii_lowercase();
                            let msg = if app.settings.hdr_active
                                || low.contains("gamma")
                                || low.contains("hdr")
                                || low.contains("acm")
                            {
                                tr(
                                    lang,
                                    "Ночной свет не применён: активен HDR/ACM или драйвер отклонил гамму",
                                    "Night Light failed: HDR/ACM active or display driver rejected gamma",
                                )
                                .to_string()
                            } else {
                                format!(
                                    "{}: {reason}",
                                    tr(lang, "Ошибка ночного света", "Night Light failed")
                                )
                            };
                            app.display_cli_error = Some(msg.clone());
                            app.set_toast(msg, true);
                            if !app.display_cli.has_pending_night()
                                && let Ok(g) = app.shared.lock()
                            {
                                g.force_refresh.store(true, Ordering::Release);
                            }
                        }
                        DisplayCliOutcome::BrightnessOk { pct } => {
                            app.display_cli_error = None;
                            if !app.display_cli.has_pending_brightness() {
                                if let Ok(mut g) = app.shared.lock() {
                                    g.settings.brightness_pct = pct;
                                }
                                app.set_toast(
                                    format!(
                                        "{} → {pct}%",
                                        tr(lang, "Яркость монитора", "Display brightness")
                                    ),
                                    false,
                                );
                            }
                        }
                        DisplayCliOutcome::BrightnessErr { reason } => {
                            let msg = format!(
                                "{}: {reason}",
                                tr(lang, "Ошибка яркости монитора", "Display brightness failed")
                            );
                            app.display_cli_error = Some(msg.clone());
                            app.set_toast(msg, true);
                            if !app.display_cli.has_pending_brightness()
                                && let Ok(g) = app.shared.lock()
                            {
                                g.force_refresh.store(true, Ordering::Release);
                            }
                        }
                    }
                }
            }
            unsafe {
                let _ = InvalidateRect(hwnd, null(), 0);
            }
            0
        }
        WM_DROPFILES => {
            let h_drop = wp as isize;
            let len = unsafe { DragQueryFileW(h_drop, 0, null_mut(), 0) };
            let dropped = if len > 0 && len < 32_768 {
                let mut buf = vec![0u16; len as usize + 1];
                let got =
                    unsafe { DragQueryFileW(h_drop, 0, buf.as_mut_ptr(), buf.len() as u32) } as usize;
                let s = String::from_utf16_lossy(&buf[..got.min(buf.len())]);
                (!s.trim().is_empty()).then_some(s)
            } else {
                None
            };
            unsafe {
                DragFinish(h_drop);
            }
            if let Some(path) = dropped
                && let Ok(mut app) = cell.try_borrow_mut()
            {
                let lang = app.lang;
                if app.tab == HubTab::System
                    && app.system_subtab == SystemSubTab::Tools
                    && app.tools_state.section == tools_panel::ToolsSection::FsPrivacy
                {
                    app.confirm = None;
                    app.tools_state.set_fs_target_path(&path);
                    let target = app.tools_state.fs_target_path.clone();
                    app.set_toast(
                        format!(
                            "{}: {target}",
                            tr(
                                lang,
                                "Путь загружен для очистки метаданных / шредера",
                                "Path loaded for metadata strip / shredder"
                            )
                        ),
                        false,
                    );
                } else {
                    app.onboarding_active = false;
                    app.tab = HubTab::System;
                    app.system_subtab = SystemSubTab::Tools;
                    app.tools_state.section = tools_panel::ToolsSection::System;
                    app.confirm = None;
                    if let Ok(g) = app.shared.lock() {
                        g.active_tab.store(HubTab::System as u8, Ordering::Release);
                    }
                    if !app.tools_state.loaded && !app.tools_state.loading {
                        app.start_tools_scan_bg();
                    }
                    app.tools_state.set_locksmith_path(&path);
                    app.start_locksmith_check_bg();
                    let checked_path = app.tools_state.locksmith_path.clone();
                    app.set_toast(
                        format!(
                            "{}: {checked_path}",
                            tr(lang, "Проверка блокировок файла", "Checking file locks")
                        ),
                        false,
                    );
                }
            }
            unsafe {
                let _ = InvalidateRect(hwnd, null(), 0);
            }
            0
        }
        WM_DISPLAYCHANGE | WM_POWERBROADCAST => {
            if let Ok(app) = cell.try_borrow()
                && let Ok(g) = app.shared.lock()
            {
                g.force_refresh.store(true, Ordering::Release);
            }
            unsafe {
                let _ = InvalidateRect(hwnd, null(), 0);
            }
            if msg == WM_POWERBROADCAST { 1 } else { 0 }
        }
        WM_RBUTTONUP => {
            let x = (lp & 0xFFFF) as i16 as i32;
            let y = ((lp >> 16) & 0xFFFF) as i16 as i32;
            enum PendingMenu {
                Proc(ProcItem, Lang),
                Startup(StartupRow, Lang),
            }
            let pending = cell.try_borrow_mut().ok().and_then(|mut app| {
                if app.onboarding_active {
                    return None;
                }
                if app.tab == HubTab::Processes {
                    let hit_pid = app.hits.iter().rev().find_map(|z| {
                        if z.rect.contains(x, y)
                            && let HitAction::SelectProc(pid) = z.action
                        {
                            Some(pid)
                        } else {
                            None
                        }
                    })?;
                    let item = app
                        .snap
                        .as_ref()
                        .and_then(|s| s.procs.iter().find(|p| p.pid == hit_pid))
                        .cloned()?;
                    app.selected_pid = Some(hit_pid);
                    Some(PendingMenu::Proc(item, app.lang))
                } else if app.tab == HubTab::Startup {
                    let hit_id = app.hits.iter().rev().find_map(|z| {
                        if z.rect.contains(x, y)
                            && let HitAction::SelectStartup(ref sid) = z.action
                        {
                            Some(sid.clone())
                        } else {
                            None
                        }
                    })?;
                    let row = app
                        .startup
                        .iter()
                        .find(|r| r.stable_id() == hit_id)
                        .cloned()?;
                    app.selected_startup_id = Some(hit_id);
                    Some(PendingMenu::Startup(row, app.lang))
                } else {
                    None
                }
            });
            // Borrow is strictly released BEFORE modal TrackPopupMenu!
            if let Some(menu) = pending {
                match menu {
                    PendingMenu::Proc(item, lang) => {
                        let cmd = run_proc_popup_menu(hwnd, lang, rustwin_vram::nt_basis::is_process_elevated());
                        if cmd != 0
                            && let Ok(mut app) = cell.try_borrow_mut()
                        {
                            app.apply_proc_context_cmd(cmd, &item);
                        }
                    }
                    PendingMenu::Startup(row, lang) => {
                        let cmd = run_startup_popup_menu(hwnd, lang, &row);
                        if cmd != 0
                            && let Ok(mut app) = cell.try_borrow_mut()
                        {
                            app.apply_startup_context_cmd(cmd, &row);
                        }
                    }
                }
                unsafe {
                    let _ = InvalidateRect(hwnd, null(), 0);
                }
            }
            0
        }
        WM_TIMER => {
            if wp == HOVER_TIP_TIMER_ID {
                unsafe {
                    let _ = KillTimer(hwnd, HOVER_TIP_TIMER_ID);
                }
                let repaint = cell.try_borrow_mut().is_ok_and(|mut app| {
                    if app.hovered_tip.is_some()
                        && app.pinned_tip.is_none()
                        && app.dragging_slider.is_none()
                        && !app.tip_visible
                    {
                        app.tip_visible = true;
                        true
                    } else {
                        false
                    }
                });
                if repaint {
                    unsafe {
                        let _ = InvalidateRect(hwnd, null(), 0);
                    }
                }
                return 0;
            }
            if wp == LOOK_REVERT_TIMER_ID {
                let repaint = cell.try_borrow_mut().is_ok_and(|mut app| {
                    if let Some(secs) = app.look_revert_secs_left {
                        if secs > 1 {
                            app.look_revert_secs_left = Some(secs - 1);
                        } else {
                            app.revert_look_to_classic(true);
                        }
                        true
                    } else {
                        app.cancel_look_revert_timer();
                        false
                    }
                });
                if repaint {
                    unsafe {
                        let _ = InvalidateRect(hwnd, null(), 0);
                    }
                }
                return 0;
            }
            let (need_repaint, auto_revert) = cell.try_borrow_mut().map_or((false, false), |mut app| {
                let mut repaint = false;
                if app.toast_until.is_some_and(|u| Instant::now() >= u) {
                    app.toast_until = None;
                    repaint = true;
                }
                let mut revert = false;
                if let Some(ref cfm) = app.pending_hz_confirm {
                    repaint = true;
                    if Instant::now() >= cfm.deadline {
                        app.pending_hz_op = Some(PendingHzOp::Revert);
                        revert = true;
                    }
                }
                (repaint, revert)
            });
            if auto_revert {
                execute_pending_hz_op(hwnd, cell);
            } else if need_repaint {
                unsafe {
                    let _ = InvalidateRect(hwnd, null(), 0);
                }
            }
            0
        }
        WM_MOUSEMOVE => {
            let x = (lp & 0xFFFF) as i16 as i32;
            let y = ((lp >> 16) & 0xFFFF) as i16 as i32;
            let (need_tme, need_repaint, tip_timer_op) = if let Ok(mut app) = cell.try_borrow_mut() {
                app.hover_pt = (x, y);
                let tme = !app.tracking_mouse;
                if tme {
                    app.tracking_mouse = true;
                }
                let mut timer_op: i8 = 0; // -1 kill, +1 arm 150ms
                let repaint = if let Some((kind, rc)) = app.dragging_slider {
                    if app.hovered_tip.take().is_some() || app.tip_visible {
                        app.tip_visible = false;
                        timer_op = -1;
                    }
                    let pct = (((x - rc.left) as f64 / rc.width().max(1) as f64) * 100.0)
                        .round()
                        .clamp(0.0, 100.0) as u32;
                    app.apply_slider_value(kind, pct, false);
                    true
                } else {
                    let mut rep = false;
                    let hit_idx = app.hits.iter().rposition(|z| z.rect.contains(x, y));
                    if hit_idx != app.hovered_hit {
                        app.hovered_hit = hit_idx;
                        rep = true;
                    }
                    // Contextual hover tooltip state machine (instant on ⓘ icon, 150ms on row/control)
                    if app.pinned_tip.is_none() {
                        let icon_zone = app
                            .tips
                            .iter()
                            .rev()
                            .find(|z| z.is_icon && z.rect.contains(x, y))
                            .copied();
                        let any_zone = icon_zone.or_else(|| {
                            app.tips
                                .iter()
                                .rev()
                                .find(|z| z.rect.contains(x, y))
                                .copied()
                        });
                        if let Some(z) = any_zone {
                            let same_key = app.hovered_tip.is_some_and(|(k, _)| k == z.key);
                            if z.is_icon {
                                if !same_key || !app.tip_visible {
                                    app.hovered_tip = Some((z.key, z.rect));
                                    app.tip_visible = true;
                                    timer_op = -1;
                                    rep = true;
                                }
                            } else if !same_key {
                                app.hovered_tip = Some((z.key, z.rect));
                                if app.tip_visible {
                                    // Moving cleanly between adjacent hover targets keeps delay fresh
                                    app.tip_visible = false;
                                    rep = true;
                                }
                                timer_op = 1;
                            }
                        } else if app
                            .active_tip_rect
                            .is_some_and(|trc| app.tip_visible && trc.contains(x, y))
                        {
                            // WCAG 2.2: hovering inside the open tooltip popover keeps it open!
                        } else if app.hovered_tip.is_some() || app.tip_visible {
                            app.hovered_tip = None;
                            app.tip_visible = false;
                            timer_op = -1;
                            rep = true;
                        }
                    }
                    rep
                };
                (tme, repaint, timer_op)
            } else {
                (false, false, 0)
            };
            if tip_timer_op < 0 {
                unsafe {
                    let _ = KillTimer(hwnd, HOVER_TIP_TIMER_ID);
                }
            } else if tip_timer_op > 0 {
                unsafe {
                    let _ = SetTimer(hwnd, HOVER_TIP_TIMER_ID, HOVER_TIP_DELAY_MS, null());
                }
            }
            if need_tme {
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
            if need_repaint {
                unsafe {
                    let _ = InvalidateRect(hwnd, null(), 0);
                }
            }
            0
        }
        WM_MOUSELEAVE => {
            unsafe {
                let _ = KillTimer(hwnd, HOVER_TIP_TIMER_ID);
            }
            let repaint = cell.try_borrow_mut().is_ok_and(|mut app| {
                app.tracking_mouse = false;
                app.hover_pt = (-1, -1);
                let mut rep = app.hovered_hit.take().is_some();
                if app.hovered_tip.take().is_some() || app.tip_visible {
                    app.tip_visible = false;
                    rep = true;
                }
                rep
            });
            if repaint {
                unsafe {
                    let _ = InvalidateRect(hwnd, null(), 0);
                }
            }
            0
        }
        WM_CAPTURECHANGED => {
            if let Ok(mut app) = cell.try_borrow_mut() {
                app.dragging_slider = None;
            }
            0
        }
        WM_LBUTTONDOWN => {
            let x = (lp & 0xFFFF) as i16 as i32;
            let y = ((lp >> 16) & 0xFFFF) as i16 as i32;
            let (want_capture, repaint) = if let Ok(mut app) = cell.try_borrow_mut() {
                app.hover_pt = (x, y);
                // 1. Clicking a geometric ⓘ icon pins/unpins its tooltip without toggling underlying settings!
                if let Some(icon_z) = app
                    .tips
                    .iter()
                    .rev()
                    .find(|z| z.is_icon && z.rect.contains(x, y))
                    .copied()
                {
                    if app.pinned_tip.is_some_and(|(k, _)| k == icon_z.key) {
                        app.pinned_tip = None;
                        app.hovered_tip = None;
                        app.tip_visible = false;
                    } else {
                        app.pinned_tip = Some((icon_z.key, icon_z.rect));
                        app.hovered_tip = Some((icon_z.key, icon_z.rect));
                        app.tip_visible = true;
                    }
                    unsafe {
                        let _ = KillTimer(hwnd, HOVER_TIP_TIMER_ID);
                    }
                    (false, true)
                } else if app.pinned_tip.is_some()
                    && app.active_tip_rect.is_some_and(|trc| trc.contains(x, y))
                {
                    // Clicking inside a pinned tooltip dismisses it cleanly without clicking through
                    app.pinned_tip = None;
                    app.hovered_tip = None;
                    app.tip_visible = false;
                    (false, true)
                } else {
                    let mut rep = app.pinned_tip.take().is_some();
                    if app.tip_visible {
                        app.tip_visible = false;
                        rep = true;
                    }
                    let hit = app
                        .hits
                        .iter()
                        .rev()
                        .find(|z| z.rect.contains(x, y))
                        .map(|z| (z.action.clone(), z.rect));
                    if let Some((act, rc)) = hit {
                        if let HitAction::Slider(kind) = act {
                            app.hovered_tip = None;
                            app.dragging_slider = Some((kind, rc));
                            let pct = (((x - rc.left) as f64 / rc.width().max(1) as f64) * 100.0)
                                .round()
                                .clamp(0.0, 100.0) as u32;
                            app.apply_slider_value(kind, pct, true);
                            (true, true)
                        } else {
                            app.trigger_action(act);
                            (false, true)
                        }
                    } else {
                        (false, rep)
                    }
                }
            } else {
                (false, false)
            };
            if want_capture {
                unsafe {
                    let _ = SetCapture(hwnd);
                }
            }
            execute_pending_hz_op(hwnd, cell);
            execute_pending_plugin_approval(hwnd, cell);
            if repaint {
                unsafe {
                    let _ = InvalidateRect(hwnd, null(), 0);
                }
            }
            0
        }
        WM_LBUTTONUP => {
            let was_dragging = if let Ok(mut app) = cell.try_borrow_mut() {
                if let Some((kind, rc)) = app.dragging_slider.take() {
                    let x = (lp & 0xFFFF) as i16 as i32;
                    let pct = (((x - rc.left) as f64 / rc.width().max(1) as f64) * 100.0)
                        .round()
                        .clamp(0.0, 100.0) as u32;
                    app.apply_slider_value(kind, pct, true);
                    true
                } else {
                    false
                }
            } else {
                false
            };
            if was_dragging {
                unsafe {
                    let _ = ReleaseCapture();
                    let _ = InvalidateRect(hwnd, null(), 0);
                }
            }
            0
        }
        WM_MOUSEWHEEL => {
            let delta = ((wp >> 16) & 0xFFFF) as i16;
            if let Ok(mut app) = cell.try_borrow_mut() {
                if app.onboarding_active {
                    return 0;
                }
                app.clear_tooltip_state();
                let hovered_slider = app.hits.iter().rev().find_map(|z| {
                    if z.rect.contains(app.hover_pt.0, app.hover_pt.1)
                        && let HitAction::Slider(kind) = z.action
                    {
                        Some(kind)
                    } else {
                        None
                    }
                });
                if let Some(kind) = hovered_slider {
                    let d = if delta > 0 { 5 } else { -5 };
                    app.trigger_action(HitAction::SliderStep(kind, d));
                } else {
                    let step: isize = if delta > 0 { -3 } else { 3 };
                    let px_step = app.dip(if delta > 0 { -48 } else { 48 });
                    match app.tab {
                        HubTab::Processes => {
                            app.proc_scroll = app.proc_scroll.saturating_add_signed(step);
                        }
                        HubTab::Apps => match app.apps_subtab {
                            AppsSubTab::Modules => {
                                app.modules_scroll =
                                    (app.modules_scroll + px_step).clamp(0, app.modules_max_scroll);
                            }
                            AppsSubTab::CustomPlugins => {
                                app.custom_plugins_scroll = (app.custom_plugins_scroll + px_step)
                                    .clamp(0, app.custom_plugins_max_scroll);
                            }
                            AppsSubTab::Installed => {
                                app.apps_scroll = app.apps_scroll.saturating_add_signed(step);
                            }
                            AppsSubTab::DreamSuite => {
                                app.suite_scroll = app.suite_scroll.saturating_add_signed(step);
                            }
                        },
                        HubTab::Notifications => {
                            app.notifs_scroll = app.notifs_scroll.saturating_add_signed(step);
                        }
                        HubTab::Audio => {
                            app.audio_scroll = app.audio_scroll.saturating_add_signed(step);
                        }
                        HubTab::Settings => {
                            app.settings_scroll =
                                (app.settings_scroll + px_step).clamp(0, app.settings_max_scroll);
                        }
                        HubTab::Startup => {
                            app.startup_scroll = app.startup_scroll.saturating_add_signed(step);
                        }
                        HubTab::System => match app.system_subtab {
                            SystemSubTab::Overview => {
                                app.system_scroll =
                                    (app.system_scroll + px_step).clamp(0, app.system_max_scroll);
                            }
                            SystemSubTab::Services => {
                                app.services_scroll = app.services_scroll.saturating_add_signed(step);
                            }
                            SystemSubTab::Tasks => {
                                app.tasks_scroll = app.tasks_scroll.saturating_add_signed(step);
                            }
                            SystemSubTab::NetDisk => {
                                app.net_disk_scroll = app.net_disk_scroll.saturating_add_signed(step);
                            }
                            SystemSubTab::Crashes => {
                                app.events_scroll = app.events_scroll.saturating_add_signed(step);
                            }
                            SystemSubTab::Doctor => {
                                app.doctor_scroll =
                                    (app.doctor_scroll + px_step).clamp(0, app.doctor_max_scroll);
                            }
                            SystemSubTab::Tools => {
                                app.tools_state.scroll = (app.tools_state.scroll + px_step)
                                    .clamp(0, app.tools_state.max_scroll);
                            }
                        },
                        HubTab::About => {
                            app.about_scroll = app.about_scroll.saturating_add_signed(step);
                        }
                    }
                }
            }
            unsafe {
                let _ = InvalidateRect(hwnd, null(), 0);
            }
            0
        }
        WM_KEYDOWN => {
            let ctrl = unsafe { (GetKeyState(VK_CONTROL) as u16 & 0x8000) != 0 };
            let shift = unsafe { (GetKeyState(VK_SHIFT) as u16 & 0x8000) != 0 };
            if let Ok(mut app) = cell.try_borrow_mut() {
                if wp == VK_ESCAPE && (app.pinned_tip.is_some() || app.tip_visible) {
                    app.clear_tooltip_state();
                } else if app.pending_hz_confirm.is_some() {
                    match wp {
                        VK_ESCAPE => app.pending_hz_op = Some(PendingHzOp::Revert),
                        VK_RETURN => app.pending_hz_op = Some(PendingHzOp::Keep),
                        _ => {}
                    }
                } else if app.look_revert_secs_left.is_some() && wp == VK_ESCAPE {
                    app.trigger_action(HitAction::RevertLookNow);
                } else if app.confirm.is_some() {
                    match wp {
                        VK_RETURN => app.execute_confirm(),
                        VK_ESCAPE => app.confirm = None,
                        _ => {}
                    }
                } else if app.onboarding_active {
                    // Ignore all background tab shortcuts while the onboarding wizard is active
                } else if wp == VK_F1 {
                    app.trigger_action(HitAction::Tab(HubTab::About));
                } else if wp == VK_F5 {
                    app.trigger_action(HitAction::RefreshAll);
                } else if wp == VK_TAB && !app.run_bar_active {
                    let next_tab = app.tab.next(shift);
                    app.trigger_action(HitAction::Tab(next_tab));
                } else if ctrl && matches!(wp, VK_1..=VK_8) {
                    app.trigger_action(HitAction::Tab(HubTab::from_u8((wp - VK_1) as u8)));
                } else if ctrl && wp == VK_R && app.tab == HubTab::Processes {
                    app.trigger_action(HitAction::ToggleRunBar);
                } else if ctrl && wp == VK_F {
                    app.run_bar_active = false;
                    app.confirm = None;
                    app.clear_tooltip_state();
                    if app.has_active_search_field() {
                        app.search_focused = true;
                    }
                } else if ctrl
                    && wp == VK_V
                    && !(app.tab == HubTab::System && app.system_subtab == SystemSubTab::Tools)
                {
                    let _ = app.paste_clipboard_into_active_search();
                } else if ctrl && wp == VK_C && app.tab == HubTab::Apps {
                    app.trigger_action(HitAction::CopyAppInfo);
                } else if ctrl && wp == VK_C && app.tab == HubTab::Processes && !app.run_bar_active {
                    if let Some(pid) = app.selected_pid
                        && let Some(item) = app.snap.as_ref().and_then(|s| s.procs.iter().find(|p| p.pid == pid))
                    {
                        let info = if item.exe_path.is_empty() {
                            format!("{} (PID {})", item.name, item.pid)
                        } else {
                            format!("{} (PID {}) — {}", item.name, item.pid, item.exe_path)
                        };
                        let name = item.name.clone();
                        let lang = app.lang;
                        if copy_text_to_clipboard(&info) {
                            app.set_toast(format!("{}: {}", tr(lang, "Скопировано", "Copied"), name), false);
                        }
                    }
                } else if ctrl && wp == VK_C && app.tab == HubTab::Startup {
                    if let Some(row) = app.selected_startup_row()
                        && copy_text_to_clipboard(&row.command)
                    {
                        let lang = app.lang;
                        app.set_toast(tr(lang, "Команда скопирована", "Command copied"), false);
                    }
                } else if app.tab == HubTab::Processes && app.run_bar_active {
                    match wp {
                        VK_ESCAPE => app.run_bar_active = false,
                        VK_RETURN => app.trigger_action(HitAction::RunTaskOpen),
                        VK_BACK => {
                            app.run_input.pop();
                        }
                        _ => {}
                    }
                } else if app.tab == HubTab::Processes {
                    match wp {
                        VK_ESCAPE => {
                            app.search_query.clear();
                            app.search_focused = false;
                            app.proc_cache_dirty = true;
                            app.proc_scroll = 0;
                        }
                        VK_BACK => {
                            app.search_query.pop();
                            app.proc_cache_dirty = true;
                            app.proc_scroll = 0;
                        }
                        VK_SPACE if app.search_query.is_empty() && !app.search_focused => {
                            app.trigger_action(HitAction::TogglePause);
                        }
                        VK_DELETE => {
                            app.trigger_action(HitAction::RequestKillSelected);
                        }
                        VK_UP => {
                            app.ensure_proc_rows();
                            if let Some(ref sn) = app.snap {
                                let pids: Vec<u32> = app
                                    .proc_rows_cache
                                    .iter()
                                    .filter_map(|&(i, _)| sn.procs.get(i).map(|p| p.pid))
                                    .collect();
                                if let Some(pid) = app.selected_pid
                                    && let Some(pos) = pids.iter().position(|&p| p == pid)
                                    && pos > 0
                                {
                                    app.selected_pid = Some(pids[pos - 1]);
                                    if pos - 1 < app.proc_scroll {
                                        app.proc_scroll = pos - 1;
                                    }
                                } else if let Some(&first) = pids.first() {
                                    app.selected_pid = Some(first);
                                }
                            }
                        }
                        VK_DOWN => {
                            app.ensure_proc_rows();
                            if let Some(ref sn) = app.snap {
                                let pids: Vec<u32> = app
                                    .proc_rows_cache
                                    .iter()
                                    .filter_map(|&(i, _)| sn.procs.get(i).map(|p| p.pid))
                                    .collect();
                                if let Some(pid) = app.selected_pid
                                    && let Some(pos) = pids.iter().position(|&p| p == pid)
                                    && pos + 1 < pids.len()
                                {
                                    let next = pos + 1;
                                    app.selected_pid = Some(pids[next]);
                                    let vis = app.last_proc_vis_rows.max(1);
                                    if next >= app.proc_scroll + vis {
                                        app.proc_scroll = next + 1 - vis;
                                    }
                                } else if let Some(&first) = pids.first() {
                                    app.selected_pid = Some(first);
                                }
                            }
                        }
                        VK_PRIOR => app.proc_scroll = app.proc_scroll.saturating_sub(10),
                        VK_NEXT => app.proc_scroll = app.proc_scroll.saturating_add(10),
                        _ => {}
                    }
                } else if app.tab == HubTab::Apps && app.apps_subtab == AppsSubTab::Modules {
                    let page = app.dip(180);
                    match wp {
                        VK_PRIOR => {
                            app.modules_scroll = (app.modules_scroll - page).clamp(0, app.modules_max_scroll);
                        }
                        VK_NEXT => {
                            app.modules_scroll = (app.modules_scroll + page).clamp(0, app.modules_max_scroll);
                        }
                        _ => {}
                    }
                } else if app.tab == HubTab::Apps && app.apps_subtab == AppsSubTab::CustomPlugins {
                    let page = app.dip(180);
                    match wp {
                        VK_PRIOR => {
                            app.custom_plugins_scroll = (app.custom_plugins_scroll - page)
                                .clamp(0, app.custom_plugins_max_scroll);
                        }
                        VK_NEXT => {
                            app.custom_plugins_scroll = (app.custom_plugins_scroll + page)
                                .clamp(0, app.custom_plugins_max_scroll);
                        }
                        _ => {}
                    }
                } else if app.tab == HubTab::Apps && app.apps_subtab == AppsSubTab::DreamSuite {
                    match wp {
                        VK_ESCAPE => {
                            app.suite_search.clear();
                            app.search_focused = false;
                            app.suite_scroll = 0;
                        }
                        VK_BACK => {
                            app.suite_search.pop();
                            app.suite_scroll = 0;
                        }
                        VK_PRIOR => app.suite_scroll = app.suite_scroll.saturating_sub(6),
                        VK_NEXT => app.suite_scroll = app.suite_scroll.saturating_add(6),
                        _ => {}
                    }
                } else if app.tab == HubTab::Apps && app.apps_subtab == AppsSubTab::Installed {
                    let rows = app.filtered_installed_rows();
                    let vis = app.last_apps_vis_rows.max(1);
                    match wp {
                        VK_ESCAPE => {
                            app.apps_search.clear();
                            app.search_focused = false;
                            app.apps_scroll = 0;
                        }
                        VK_BACK => {
                            app.apps_search.pop();
                            app.apps_scroll = 0;
                        }
                        VK_UP if !rows.is_empty() => {
                            let cur_pos = app.selected_app_id.as_deref().and_then(|sel| {
                                rows.iter().position(|r| r.stable_id() == sel)
                            });
                            let next_pos = cur_pos.map_or(0, |p| p.saturating_sub(1));
                            app.selected_app_id = Some(rows[next_pos].stable_id());
                            if next_pos < app.apps_scroll {
                                app.apps_scroll = next_pos;
                            }
                        }
                        VK_DOWN if !rows.is_empty() => {
                            let cur_pos = app.selected_app_id.as_deref().and_then(|sel| {
                                rows.iter().position(|r| r.stable_id() == sel)
                            });
                            let next_pos = cur_pos.map_or(0, |p| (p + 1).min(rows.len() - 1));
                            app.selected_app_id = Some(rows[next_pos].stable_id());
                            if next_pos >= app.apps_scroll + vis {
                                app.apps_scroll = next_pos + 1 - vis;
                            }
                        }
                        VK_DELETE => app.trigger_action(HitAction::RequestUninstallApp),
                        VK_PRIOR => app.apps_scroll = app.apps_scroll.saturating_sub(8),
                        VK_NEXT => app.apps_scroll = app.apps_scroll.saturating_add(8),
                        _ => {}
                    }
                } else if app.tab == HubTab::Notifications {
                    match wp {
                        VK_ESCAPE => {
                            app.notifs_search.clear();
                            app.search_focused = false;
                            app.notifs_scroll = 0;
                        }
                        VK_BACK => {
                            app.notifs_search.pop();
                            app.notifs_scroll = 0;
                        }
                        VK_PRIOR => app.notifs_scroll = app.notifs_scroll.saturating_sub(8),
                        VK_NEXT => app.notifs_scroll = app.notifs_scroll.saturating_add(8),
                        _ => {}
                    }
                } else if app.tab == HubTab::Startup {
                    let ids = app.filtered_startup_indices();
                    let vis = app.last_startup_vis_rows.max(1);
                    match wp {
                        VK_ESCAPE => {
                            app.startup_search.clear();
                            app.search_focused = false;
                            app.startup_scroll = 0;
                        }
                        VK_BACK => {
                            app.startup_search.pop();
                            app.startup_scroll = 0;
                        }
                        VK_UP if !ids.is_empty() => {
                            let cur_pos = app.selected_startup_id.as_deref().and_then(|sel| {
                                ids.iter().position(|&x| app.startup[x].stable_id() == sel)
                            });
                            let next_pos = cur_pos.map_or(0, |p| p.saturating_sub(1));
                            app.selected_startup_id = Some(app.startup[ids[next_pos]].stable_id());
                            if next_pos < app.startup_scroll {
                                app.startup_scroll = next_pos;
                            }
                        }
                        VK_DOWN if !ids.is_empty() => {
                            let cur_pos = app.selected_startup_id.as_deref().and_then(|sel| {
                                ids.iter().position(|&x| app.startup[x].stable_id() == sel)
                            });
                            let next_pos = cur_pos.map_or(0, |p| (p + 1).min(ids.len() - 1));
                            app.selected_startup_id = Some(app.startup[ids[next_pos]].stable_id());
                            if next_pos >= app.startup_scroll + vis {
                                app.startup_scroll = next_pos + 1 - vis;
                            }
                        }
                        VK_RETURN => app.trigger_action(HitAction::ToggleStartupSelected),
                        VK_SPACE if app.startup_search.is_empty() && !app.search_focused => {
                            app.trigger_action(HitAction::ToggleStartupSelected);
                        }
                        VK_DELETE => app.trigger_action(HitAction::RequestDeleteStartup),
                        VK_PRIOR => app.startup_scroll = app.startup_scroll.saturating_sub(8),
                        VK_NEXT => app.startup_scroll = app.startup_scroll.saturating_add(8),
                        _ => {}
                    }
                } else if app.tab == HubTab::Audio {
                    match wp {
                        VK_UP => app.audio_scroll = app.audio_scroll.saturating_sub(1),
                        VK_DOWN => app.audio_scroll = app.audio_scroll.saturating_add(1),
                        VK_PRIOR => app.audio_scroll = app.audio_scroll.saturating_sub(5),
                        VK_NEXT => app.audio_scroll = app.audio_scroll.saturating_add(5),
                        _ => {}
                    }
                } else if app.tab == HubTab::About {
                    match wp {
                        VK_UP => app.about_scroll = app.about_scroll.saturating_sub(1),
                        VK_DOWN => app.about_scroll = app.about_scroll.saturating_add(1),
                        VK_PRIOR => app.about_scroll = app.about_scroll.saturating_sub(5),
                        VK_NEXT => app.about_scroll = app.about_scroll.saturating_add(5),
                        _ => {}
                    }
                } else if app.tab == HubTab::Settings {
                    let page = app.dip(180);
                    match wp {
                        VK_PRIOR => {
                            app.settings_scroll = (app.settings_scroll - page).clamp(0, app.settings_max_scroll);
                        }
                        VK_NEXT => {
                            app.settings_scroll = (app.settings_scroll + page).clamp(0, app.settings_max_scroll);
                        }
                        _ => {}
                    }
                } else if app.tab == HubTab::System {
                    match app.system_subtab {
                        SystemSubTab::Overview => {
                            let page = app.dip(180);
                            match wp {
                                VK_PRIOR => {
                                    app.system_scroll = (app.system_scroll - page).clamp(0, app.system_max_scroll);
                                }
                                VK_NEXT => {
                                    app.system_scroll = (app.system_scroll + page).clamp(0, app.system_max_scroll);
                                }
                                _ => {}
                            }
                        }
                        SystemSubTab::Doctor => {
                            let page = app.dip(180);
                            match wp {
                                VK_PRIOR => {
                                    app.doctor_scroll = (app.doctor_scroll - page).clamp(0, app.doctor_max_scroll);
                                }
                                VK_NEXT => {
                                    app.doctor_scroll = (app.doctor_scroll + page).clamp(0, app.doctor_max_scroll);
                                }
                                _ => {}
                            }
                        }
                        SystemSubTab::Services => {
                            let ids = app.filtered_services_indices();
                            let vis = app.last_services_vis_rows.max(1);
                            match wp {
                                VK_ESCAPE => {
                                    app.services_search.clear();
                                    app.search_focused = false;
                                    app.services_scroll = 0;
                                }
                                VK_BACK => {
                                    app.services_search.pop();
                                    app.services_scroll = 0;
                                }
                                VK_UP if !ids.is_empty() => {
                                    let cur = app.selected_service_name.as_deref().and_then(|sel| {
                                        ids.iter().position(|&x| app.services[x].name == sel)
                                    });
                                    let next = cur.map_or(0, |p| p.saturating_sub(1));
                                    app.selected_service_name = Some(app.services[ids[next]].name.clone());
                                    if next < app.services_scroll {
                                        app.services_scroll = next;
                                    }
                                }
                                VK_DOWN if !ids.is_empty() => {
                                    let cur = app.selected_service_name.as_deref().and_then(|sel| {
                                        ids.iter().position(|&x| app.services[x].name == sel)
                                    });
                                    let next = cur.map_or(0, |p| (p + 1).min(ids.len() - 1));
                                    app.selected_service_name = Some(app.services[ids[next]].name.clone());
                                    if next >= app.services_scroll + vis {
                                        app.services_scroll = next + 1 - vis;
                                    }
                                }
                                VK_PRIOR => app.services_scroll = app.services_scroll.saturating_sub(10),
                                VK_NEXT => app.services_scroll = app.services_scroll.saturating_add(10),
                                _ => {}
                            }
                        }
                        SystemSubTab::Tasks => {
                            let ids = app.filtered_tasks_indices();
                            let vis = app.last_tasks_vis_rows.max(1);
                            match wp {
                                VK_ESCAPE => {
                                    app.tasks_search.clear();
                                    app.search_focused = false;
                                    app.tasks_scroll = 0;
                                }
                                VK_BACK => {
                                    app.tasks_search.pop();
                                    app.tasks_scroll = 0;
                                }
                                VK_UP if !ids.is_empty() => {
                                    let cur = app.selected_task_path.as_deref().and_then(|sel| {
                                        ids.iter().position(|&x| app.tasks[x].path == sel)
                                    });
                                    let next = cur.map_or(0, |p| p.saturating_sub(1));
                                    app.selected_task_path = Some(app.tasks[ids[next]].path.clone());
                                    if next < app.tasks_scroll {
                                        app.tasks_scroll = next;
                                    }
                                }
                                VK_DOWN if !ids.is_empty() => {
                                    let cur = app.selected_task_path.as_deref().and_then(|sel| {
                                        ids.iter().position(|&x| app.tasks[x].path == sel)
                                    });
                                    let next = cur.map_or(0, |p| (p + 1).min(ids.len() - 1));
                                    app.selected_task_path = Some(app.tasks[ids[next]].path.clone());
                                    if next >= app.tasks_scroll + vis {
                                        app.tasks_scroll = next + 1 - vis;
                                    }
                                }
                                VK_PRIOR => app.tasks_scroll = app.tasks_scroll.saturating_sub(10),
                                VK_NEXT => app.tasks_scroll = app.tasks_scroll.saturating_add(10),
                                _ => {}
                            }
                        }
                        SystemSubTab::NetDisk => {
                            let vis = app.last_net_disk_vis_rows.max(1);
                            if app.net_ports_mode {
                                let ids = app.filtered_listening_ports_indices();
                                match wp {
                                    VK_ESCAPE => {
                                        app.net_disk_search.clear();
                                        app.search_focused = false;
                                        app.net_disk_scroll = 0;
                                    }
                                    VK_BACK => {
                                        app.net_disk_search.pop();
                                        app.net_disk_scroll = 0;
                                    }
                                    VK_UP if !ids.is_empty() => {
                                        let cur = app
                                            .selected_port_idx
                                            .and_then(|sel| ids.iter().position(|&x| x == sel));
                                        let next = cur.map_or(0, |p| p.saturating_sub(1));
                                        app.selected_port_idx = Some(ids[next]);
                                        if next < app.net_disk_scroll {
                                            app.net_disk_scroll = next;
                                        }
                                    }
                                    VK_DOWN if !ids.is_empty() => {
                                        let cur = app
                                            .selected_port_idx
                                            .and_then(|sel| ids.iter().position(|&x| x == sel));
                                        let next = cur.map_or(0, |p| (p + 1).min(ids.len() - 1));
                                        app.selected_port_idx = Some(ids[next]);
                                        if next >= app.net_disk_scroll + vis {
                                            app.net_disk_scroll = next + 1 - vis;
                                        }
                                    }
                                    VK_PRIOR => app.net_disk_scroll = app.net_disk_scroll.saturating_sub(10),
                                    VK_NEXT => app.net_disk_scroll = app.net_disk_scroll.saturating_add(10),
                                    _ => {}
                                }
                            } else {
                                let ids = app.filtered_net_procs_indices();
                                match wp {
                                    VK_ESCAPE => {
                                        app.net_disk_search.clear();
                                        app.search_focused = false;
                                        app.net_disk_scroll = 0;
                                    }
                                    VK_BACK => {
                                        app.net_disk_search.pop();
                                        app.net_disk_scroll = 0;
                                    }
                                    VK_UP if !ids.is_empty() => {
                                        let cur = app.selected_net_pid.and_then(|sel| {
                                            ids.iter().position(|&x| app.net_disk.net_procs[x].pid == sel)
                                        });
                                        let next = cur.map_or(0, |p| p.saturating_sub(1));
                                        app.selected_net_pid = Some(app.net_disk.net_procs[ids[next]].pid);
                                        if next < app.net_disk_scroll {
                                            app.net_disk_scroll = next;
                                        }
                                    }
                                    VK_DOWN if !ids.is_empty() => {
                                        let cur = app.selected_net_pid.and_then(|sel| {
                                            ids.iter().position(|&x| app.net_disk.net_procs[x].pid == sel)
                                        });
                                        let next = cur.map_or(0, |p| (p + 1).min(ids.len() - 1));
                                        app.selected_net_pid = Some(app.net_disk.net_procs[ids[next]].pid);
                                        if next >= app.net_disk_scroll + vis {
                                            app.net_disk_scroll = next + 1 - vis;
                                        }
                                    }
                                    VK_PRIOR => app.net_disk_scroll = app.net_disk_scroll.saturating_sub(10),
                                    VK_NEXT => app.net_disk_scroll = app.net_disk_scroll.saturating_add(10),
                                    _ => {}
                                }
                            }
                        }
                        SystemSubTab::Crashes => {
                            let ids = app.filtered_events_indices();
                            let vis = app.last_events_vis_rows.max(1);
                            match wp {
                                VK_ESCAPE => {
                                    app.events_search.clear();
                                    app.search_focused = false;
                                    app.events_scroll = 0;
                                }
                                VK_BACK => {
                                    app.events_search.pop();
                                    app.events_scroll = 0;
                                }
                                VK_UP if !ids.is_empty() => {
                                    let cur = app.selected_event_idx.and_then(|sel| {
                                        ids.iter().position(|&x| x == sel)
                                    });
                                    let next = cur.map_or(0, |p| p.saturating_sub(1));
                                    app.selected_event_idx = Some(ids[next]);
                                    if next < app.events_scroll {
                                        app.events_scroll = next;
                                    }
                                }
                                VK_DOWN if !ids.is_empty() => {
                                    let cur = app.selected_event_idx.and_then(|sel| {
                                        ids.iter().position(|&x| x == sel)
                                    });
                                    let next = cur.map_or(0, |p| (p + 1).min(ids.len() - 1));
                                    app.selected_event_idx = Some(ids[next]);
                                    if next >= app.events_scroll + vis {
                                        app.events_scroll = next + 1 - vis;
                                    }
                                }
                                VK_C if ctrl => app.trigger_action(HitAction::CopySelectedEvent),
                                VK_PRIOR => app.events_scroll = app.events_scroll.saturating_sub(10),
                                VK_NEXT => app.events_scroll = app.events_scroll.saturating_add(10),
                                _ => {}
                            }
                        }
                        SystemSubTab::Tools => {
                            let page = app.dip(180);
                            match wp {
                                VK_V if ctrl => match app.tools_state.section {
                                    tools_panel::ToolsSection::System => {
                                        app.trigger_action(HitAction::Tools(
                                            tools_panel::ToolsAction::PastePath,
                                        ));
                                    }
                                    tools_panel::ToolsSection::FsPrivacy => {
                                        app.trigger_action(HitAction::Tools(
                                            tools_panel::ToolsAction::FsPastePath,
                                        ));
                                    }
                                    tools_panel::ToolsSection::Diagnostics
                                    | tools_panel::ToolsSection::Connectivity => {}
                                },
                                VK_BACK => match app.tools_state.section {
                                    tools_panel::ToolsSection::System => {
                                        app.tools_state.locksmith_path.pop();
                                        app.tools_state.locksmith_checked = false;
                                        app.tools_state.locksmith_error = None;
                                    }
                                    tools_panel::ToolsSection::FsPrivacy => {
                                        app.tools_state.fs_target_path.pop();
                                    }
                                    tools_panel::ToolsSection::Diagnostics
                                    | tools_panel::ToolsSection::Connectivity => {}
                                },
                                VK_ESCAPE => match app.tools_state.section {
                                    tools_panel::ToolsSection::System => {
                                        app.tools_state.locksmith_path.clear();
                                        app.tools_state.locksmith_holders.clear();
                                        app.tools_state.locksmith_checked = false;
                                        app.tools_state.locksmith_error = None;
                                    }
                                    tools_panel::ToolsSection::FsPrivacy => {
                                        app.tools_state.fs_target_path.clear();
                                    }
                                    tools_panel::ToolsSection::Diagnostics
                                    | tools_panel::ToolsSection::Connectivity => {}
                                },
                                VK_RETURN
                                    if app.tools_state.section
                                        == tools_panel::ToolsSection::System =>
                                {
                                    app.trigger_action(HitAction::Tools(
                                        tools_panel::ToolsAction::CheckLocks,
                                    ));
                                }
                                VK_PRIOR => {
                                    app.tools_state.scroll = (app.tools_state.scroll - page)
                                        .clamp(0, app.tools_state.max_scroll);
                                }
                                VK_NEXT => {
                                    app.tools_state.scroll = (app.tools_state.scroll + page)
                                        .clamp(0, app.tools_state.max_scroll);
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
            execute_pending_hz_op(hwnd, cell);
            execute_pending_plugin_approval(hwnd, cell);
            unsafe {
                let _ = InvalidateRect(hwnd, null(), 0);
            }
            0
        }
        WM_CHAR => {
            let repaint = cell.try_borrow_mut().is_ok_and(|mut app| {
                if !app.onboarding_active
                    && app.confirm.is_none()
                    && let Some(ch) = char::from_u32(wp as u32)
                    && !ch.is_control()
                {
                    if app.tab == HubTab::Processes {
                        if app.run_bar_active {
                            if app.run_input.chars().count() < 160 {
                                app.run_input.push(ch);
                            }
                        } else if !(ch == ' ' && app.search_query.is_empty())
                            && app.search_query.chars().count() < 48
                        {
                            app.search_query.push(ch);
                            app.proc_cache_dirty = true;
                            app.proc_scroll = 0;
                        }
                        return true;
                    } else if app.tab == HubTab::Apps
                        && app.apps_subtab == AppsSubTab::DreamSuite
                        && app.suite_search.chars().count() < 48
                    {
                        app.suite_search.push(ch);
                        app.suite_scroll = 0;
                        return true;
                    } else if app.tab == HubTab::Apps
                        && app.apps_subtab == AppsSubTab::Installed
                        && app.apps_search.chars().count() < 48
                    {
                        app.apps_search.push(ch);
                        app.apps_scroll = 0;
                        return true;
                    } else if app.tab == HubTab::Notifications
                        && app.notifs_search.chars().count() < 48
                    {
                        app.notifs_search.push(ch);
                        app.notifs_scroll = 0;
                        return true;
                    } else if app.tab == HubTab::Startup
                        && !(ch == ' ' && app.startup_search.is_empty())
                        && app.startup_search.chars().count() < 48
                    {
                        app.startup_search.push(ch);
                        app.startup_scroll = 0;
                        return true;
                    } else if app.tab == HubTab::System {
                        match app.system_subtab {
                            SystemSubTab::Services if app.services_search.chars().count() < 48 => {
                                app.services_search.push(ch);
                                app.services_scroll = 0;
                                return true;
                            }
                            SystemSubTab::Tasks if app.tasks_search.chars().count() < 48 => {
                                app.tasks_search.push(ch);
                                app.tasks_scroll = 0;
                                return true;
                            }
                            SystemSubTab::NetDisk if app.net_disk_search.chars().count() < 48 => {
                                app.net_disk_search.push(ch);
                                app.net_disk_scroll = 0;
                                return true;
                            }
                            SystemSubTab::Crashes if app.events_search.chars().count() < 48 => {
                                app.events_search.push(ch);
                                app.events_scroll = 0;
                                return true;
                            }
                            SystemSubTab::Tools => match app.tools_state.section {
                                tools_panel::ToolsSection::System
                                    if app.tools_state.locksmith_path.chars().count() < 320 =>
                                {
                                    app.tools_state.locksmith_path.push(ch);
                                    app.tools_state.locksmith_checked = false;
                                    app.tools_state.locksmith_error = None;
                                    return true;
                                }
                                tools_panel::ToolsSection::FsPrivacy
                                    if app.tools_state.fs_target_path.chars().count() < 320 =>
                                {
                                    app.tools_state.fs_target_path.push(ch);
                                    return true;
                                }
                                _ => {}
                            },
                            _ => {}
                        }
                    }
                }
                false
            });
            if repaint {
                unsafe {
                    let _ = InvalidateRect(hwnd, null(), 0);
                }
            }
            0
        }
        WM_PAINT => {
            let mut ps: PaintStruct = unsafe { zeroed() };
            let hdc = unsafe { BeginPaint(hwnd, &mut ps) };
            if hdc != 0
                && let Ok(mut app) = cell.try_borrow_mut()
            {
                app.paint(hdc);
            }
            unsafe {
                let _ = EndPaint(hwnd, &ps);
            }
            0
        }
        WM_QUERYENDSESSION => 1,
        WM_ENDSESSION => {
            if wp != 0 {
                unsafe {
                    PostQuitMessage(0);
                }
            }
            0
        }
        WM_DESTROY => {
            let (pending_hz, had_unconfirmed_look, hico) = cell.try_borrow_mut().map_or((None, false, 0), |mut app| {
                if let Ok(g) = app.shared.lock() {
                    g.stop.store(true, Ordering::Release);
                }
                app.icon_cache.signal_stop();
                app.display_cli.signal_stop();
                app.tools_state.awake_guard = None;
                let unconfirmed_look = app.look_revert_secs_left.take().is_some();
                let icon = std::mem::take(&mut app.window_icon);
                (app.pending_hz_confirm.take(), unconfirmed_look, icon)
            });
            // Revert any unconfirmed temporary Hz or Full Look mode cleanly on window close
            if let Some(cfm) = pending_hz {
                let _ = rustwin_vram::display_mode::revert_display_mode_exact(cfm.prev);
                cancel_watchdog(cfm.event_handle, cfm.watchdog_child);
            }
            if had_unconfirmed_look {
                run_cli_bg(vec!["look".into(), "classic".into()]);
            }
            unsafe {
                if hico != 0 {
                    let _ = DestroyIcon(hico);
                }
                let _ = KillTimer(hwnd, 1);
                let _ = KillTimer(hwnd, LOOK_REVERT_TIMER_ID);
                let _ = KillTimer(hwnd, HOVER_TIP_TIMER_ID);
                let _ = SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                PostQuitMessage(0);
            }
            0
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wp, lp) },
    }
}

fn parse_launch_target(
    raw: &str,
) -> (HubTab, Option<SystemSubTab>, Option<tools_panel::ToolsSection>) {
    match raw.trim().to_ascii_lowercase().as_str() {
        "netdisk" | "disks" | "disk" | "trim" | "defrag" | "optimize" | "smart" | "ports"
        | "диски" | "трим" => (HubTab::System, Some(SystemSubTab::NetDisk), None),
        "services" | "service" | "службы" => {
            (HubTab::System, Some(SystemSubTab::Services), None)
        }
        "crashes" | "bsod" | "minidump" | "сбои" => {
            (HubTab::System, Some(SystemSubTab::Crashes), None)
        }
        "doctor" | "доктор" => (HubTab::System, Some(SystemSubTab::Doctor), None),
        "tools" | "locksmith" | "privacy" | "awake" | "инструменты" => (
            HubTab::System,
            Some(SystemSubTab::Tools),
            Some(tools_panel::ToolsSection::System),
        ),
        "privacy-fs" | "fs-privacy" | "usb" | "metadata" | "shred" | "файлы" => (
            HubTab::System,
            Some(SystemSubTab::Tools),
            Some(tools_panel::ToolsSection::FsPrivacy),
        ),
        "diag" | "diagnostics" | "rammap" | "hosts" | "autoruns" | "диагностика" => (
            HubTab::System,
            Some(SystemSubTab::Tools),
            Some(tools_panel::ToolsSection::Diagnostics),
        ),
        "connectivity" | "wifi" | "wi-fi" | "bluetooth" | "bt" | "vpn" | "env" | "fonts"
        | "font" | "шрифты" | "вайфай" | "блютуз" => (
            HubTab::System,
            Some(SystemSubTab::Tools),
            Some(tools_panel::ToolsSection::Connectivity),
        ),
        _ => (HubTab::parse(raw), None, None),
    }
}

fn parse_launch_args(args: &[String]) -> LaunchOptions {
    let mut tab = HubTab::Processes;
    let mut system_subtab: Option<SystemSubTab> = None;
    let mut tools_section: Option<tools_panel::ToolsSection> = None;
    let mut lang_override = None;
    let mut theme_override = None;
    let mut force_onboarding = false;
    let mut apply_packs = false;
    let mut pack_ids: Vec<String> = Vec::new();
    let mut check_updates = false;
    let mut just_updated = false;
    let mut i = 0;
    let parse_target = |raw: &str,
                        tab: &mut HubTab,
                        sub: &mut Option<SystemSubTab>,
                        sec: &mut Option<tools_panel::ToolsSection>| {
        let (t, s, ts) = parse_launch_target(raw);
        *tab = t;
        if s.is_some() {
            *sub = s;
        }
        if ts.is_some() {
            *sec = ts;
        }
    };
    while i < args.len() {
        match args[i].as_str() {
            "--onboarding" | "--wizard" => {
                force_onboarding = true;
            }
            "--apply-packs" => {
                apply_packs = true;
                tab = HubTab::Apps;
            }
            "--packs" => {
                if let Some(csv) = args.get(i + 1) {
                    for tok in csv.split(',') {
                        let t = tok.trim();
                        if !t.is_empty() {
                            pack_ids.push(t.to_string());
                        }
                    }
                    i += 2;
                    continue;
                }
            }
            flag if flag.starts_with("--packs=") => {
                if let Some(csv) = flag.strip_prefix("--packs=") {
                    for tok in csv.split(',') {
                        let t = tok.trim();
                        if !t.is_empty() {
                            pack_ids.push(t.to_string());
                        }
                    }
                }
            }
            "--apps" | "--programs" | "--appwiz" => tab = HubTab::Apps,
            "--notifications" | "--notifs" => tab = HubTab::Notifications,
            "--audio" | "--mixer" => tab = HubTab::Audio,
            "--settings" | "--control" => tab = HubTab::Settings,
            "--startup" => tab = HubTab::Startup,
            "--system" => tab = HubTab::System,
            "--services" => {
                tab = HubTab::System;
                system_subtab = Some(SystemSubTab::Services);
            }
            "--netdisk" | "--disks" | "--trim" | "--defrag" | "--smart" | "--ports" => {
                tab = HubTab::System;
                system_subtab = Some(SystemSubTab::NetDisk);
            }
            "--crashes" | "--bsod" | "--minidump" => {
                tab = HubTab::System;
                system_subtab = Some(SystemSubTab::Crashes);
            }
            "--tools" | "--locksmith" | "--privacy" | "--awake" => {
                tab = HubTab::System;
                system_subtab = Some(SystemSubTab::Tools);
                tools_section = Some(tools_panel::ToolsSection::System);
            }
            "--privacy-fs" | "--usb" | "--metadata" | "--shred" => {
                tab = HubTab::System;
                system_subtab = Some(SystemSubTab::Tools);
                tools_section = Some(tools_panel::ToolsSection::FsPrivacy);
            }
            "--diag" | "--rammap" | "--hosts" | "--autoruns" => {
                tab = HubTab::System;
                system_subtab = Some(SystemSubTab::Tools);
                tools_section = Some(tools_panel::ToolsSection::Diagnostics);
            }
            "--connectivity" | "--wifi" | "--bluetooth" | "--vpn" | "--fonts" | "--env" => {
                tab = HubTab::System;
                system_subtab = Some(SystemSubTab::Tools);
                tools_section = Some(tools_panel::ToolsSection::Connectivity);
            }
            "--about" | "--help" | "--hotkeys" => tab = HubTab::About,
            "--check-updates" => {
                tab = HubTab::About;
                check_updates = true;
            }
            "--updated" => {
                just_updated = true;
            }
            "--tab" => {
                if let Some(t) = args.get(i + 1) {
                    parse_target(t, &mut tab, &mut system_subtab, &mut tools_section);
                    i += 2;
                    continue;
                }
            }
            "--lang" => {
                if let Some(l) = args.get(i + 1) {
                    lang_override = match l.trim().to_ascii_lowercase().as_str() {
                        "en" => Some(Lang::En),
                        "ru" => Some(Lang::Ru),
                        _ => None,
                    };
                    i += 2;
                    continue;
                }
            }
            "--theme" => {
                if let Some(th) = args.get(i + 1) {
                    theme_override = Some(UiTheme::parse(th));
                    i += 2;
                    continue;
                }
            }
            other if !other.starts_with('-') && i == 0 => {
                parse_target(other, &mut tab, &mut system_subtab, &mut tools_section);
            }
            _ => {}
        }
        i += 1;
    }
    LaunchOptions {
        tab,
        system_subtab,
        tools_section,
        lang_override,
        theme_override,
        force_onboarding,
        apply_packs,
        pack_ids,
        check_updates,
        just_updated,
    }
}

fn parse_launch_options() -> LaunchOptions {
    let args: Vec<String> = std::env::args().skip(1).collect();
    parse_launch_args(&args)
}

fn try_focus_existing_hub(
    tab: HubTab,
    system_subtab: Option<SystemSubTab>,
    tools_section: Option<tools_panel::ToolsSection>,
    apply_packs: bool,
    pack_ids: &[String],
    check_updates: bool,
) -> bool {
    let cls = to_wide_nul(HUB_CLASS_NAME);
    let existing = unsafe { FindWindowW(cls.as_ptr(), null()) };
    if existing == 0 {
        return false;
    }
    if check_updates {
        let marker = [1u8];
        let cds = CopyDataStruct {
            dw_data: HUB_COPYDATA_CHECK_UPDATES_MAGIC,
            cb_data: 1,
            lp_data: marker.as_ptr(),
        };
        let mut result = 0usize;
        let sent = unsafe {
            SendMessageTimeoutW(
                existing,
                WM_COPYDATA,
                0,
                (&raw const cds) as isize,
                SMTO_ABORTIFHUNG | SMTO_BLOCK,
                800,
                &mut result,
            )
        };
        return sent != 0;
    }
    if apply_packs {
        let validated = dream_suite::merge_allowlisted_pack_ids(pack_ids, &[]);
        let mut payload = validated.join(",").into_bytes();
        payload.push(0);
        let cds = CopyDataStruct {
            dw_data: HUB_COPYDATA_APPLY_PACKS_MAGIC,
            cb_data: payload.len() as u32,
            lp_data: payload.as_ptr(),
        };
        let mut result = 0usize;
        let sent = unsafe {
            SendMessageTimeoutW(
                existing,
                WM_COPYDATA,
                0,
                (&raw const cds) as isize,
                SMTO_ABORTIFHUNG | SMTO_BLOCK,
                800,
                &mut result,
            )
        };
        return sent != 0;
    }
    let sub_byte = match system_subtab.unwrap_or(SystemSubTab::Overview) {
        SystemSubTab::Overview => 0,
        SystemSubTab::Services => 1,
        SystemSubTab::Tasks => 2,
        SystemSubTab::NetDisk => 3,
        SystemSubTab::Crashes => 4,
        SystemSubTab::Doctor => 5,
        SystemSubTab::Tools => match tools_section.unwrap_or(tools_panel::ToolsSection::System) {
            tools_panel::ToolsSection::System => 6,
            tools_panel::ToolsSection::FsPrivacy => 7,
            tools_panel::ToolsSection::Diagnostics => 8,
            tools_panel::ToolsSection::Connectivity => 9,
        },
    };
    let bytes = [tab as u8, sub_byte];
    let cb = if system_subtab.is_some() { 2 } else { 1 };
    let cds = CopyDataStruct {
        dw_data: HUB_COPYDATA_MAGIC,
        cb_data: cb,
        lp_data: bytes.as_ptr(),
    };
    let mut result = 0usize;
    // Bounded SendMessageTimeoutW (800 ms, SMTO_ABORTIFHUNG) so forwarding never hangs!
    let sent = unsafe {
        SendMessageTimeoutW(
            existing,
            WM_COPYDATA,
            0,
            (&raw const cds) as isize,
            SMTO_ABORTIFHUNG | SMTO_BLOCK,
            800,
            &mut result,
        )
    };
    sent != 0
}

fn attach_parent_console_if_needed() {
    const STD_OUTPUT_HANDLE: u32 = (-11i32) as u32;
    const ATTACH_PARENT_PROCESS: u32 = u32::MAX;
    unsafe {
        let h = GetStdHandle(STD_OUTPUT_HANDLE);
        if h == 0 || h == -1 {
            let _ = AttachConsole(ATTACH_PARENT_PROCESS);
        }
    }
}

/// Builds a 100% synthetic, privacy-clean `SystemSnapshot` with neutral hardware metrics
/// for public GitHub documentation renders (`system-tools-privacy-demo`, `settings-clean`).
fn build_neutral_demo_snapshot() -> SystemSnapshot {
    SystemSnapshot {
        cpu_name: "Desktop CPU (8C/16T)".into(),
        cpu_total_pct: 14.2,
        ram_used_gb: 11.4,
        ram_total_gb: 32.0,
        ram_pct: 36,
        vram_used_mb: 3_276.8,
        vram_total_mb: 12_288.0,
        vram_adapter: "NVIDIA GeForce RTX 4070".into(),
        gpu_temp_c: Some(46),
        gpu_power_w: Some(42.0),
        gpu_power_limit_w: Some(200.0),
        gpu_gfx_mhz: Some(1920),
        gpu_mem_mhz: Some(5001),
        gpu_pstate: Some("P8".into()),
        timer_ms: 0.5,
        ipc_online: true,
        daemon_elevated: false,
        fg_switches: 128,
        anti_cheat_paused_by: None,
        standby_mib: 4096,
        free_mib: 16384,
        disks: vec![data::DiskRow {
            letter: 'C',
            free_gb: 316.0,
            total_gb: 500.0,
            used_pct: 36.8,
        }],
        procs: Vec::new(),
        basis: rustwin_vram::nt_basis::NtBasisAudit {
            checks: Vec::new(),
            applied_count: 6,
            total_count: 6,
            timer: rustwin_vram::nt_basis::TimerResolution {
                min_100ns: 156_250,
                max_100ns: 5_000,
                current_100ns: 5_000,
            },
            memory: rustwin_vram::nt_basis::MemoryListSnapshot {
                total_phys_mib: 32_768,
                avail_phys_mib: 20_480,
                memory_load_pct: 36,
                lists_available: true,
                zero_mib: 8_192,
                free_mib: 8_192,
                standby_mib: 4_096,
                modified_mib: 256,
            },
            elevated: false,
        },
    }
}

/// Builds clean neutral `SettingsState` for `--test-render settings-clean` (0 personal hardware/monitor leaks).
fn build_clean_demo_settings() -> SettingsState {
    SettingsState {
        volume_pct: 64,
        muted: false,
        brightness_pct: 75,
        brightness_supported: true,
        night_on: false,
        night_strength: DEFAULT_NIGHT_STRENGTH,
        hdr_active: false,
        os_mode: "workstation".into(),
        look_mode: "classic".into(),
        dnd_on: false,
        hotkeys_profile: "auto".into(),
        altgr_detected: false,
        display_mode: Some(rustwin_vram::display_mode::DisplayMode {
            width: 2560,
            height: 1440,
            hz: 144,
        }),
        available_hz: vec![60, 120, 144],
    }
}

/// Builds clean neutral `HardwareControlsSnapshot` for `--test-render settings-clean`.
fn build_clean_demo_hw_controls() -> subsystems::HardwareControlsSnapshot {
    subsystems::HardwareControlsSnapshot {
        power_plan: subsystems::PowerPlan::Balanced,
        bluetooth: Vec::new(),
        network: subsystems::NetworkDnsInfo {
            adapter_name: "Ethernet".into(),
            dns_servers: "1.1.1.1".into(),
            is_dhcp: false,
        },
        loaded: true,
    }
}

/// Real diagnostic CLI modes (0 visible windows, 0.0 MiB GPU VRAM):
/// - `--dump-apps-json`: enumerates real installed apps and prints JSON summary to stdout
/// - `--dump-notifs-json`: enumerates real HKCU notification settings and prints JSON summary to stdout
/// - `--test-render <tab> <out.png> [--dpi <96|173>] [--lang <ru|en>] [--theme <name>]`:
///   loads real live system state, runs the EXACT live `paint_frame` renderer into an offscreen
///   32bpp DIB, encodes to pure-Rust 0-crate PNG, and writes `<out.png>` with 0 visible windows.
fn maybe_run_diagnostic_cli() -> bool {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(first) = args.first().map(String::as_str) else {
        return false;
    };

    match first {
        "--dump-apps-json" => {
            attach_parent_console_if_needed();
            let t0 = Instant::now();
            let list = apps::collect_installed_apps();
            let ms = t0.elapsed().as_millis() as u64;
            println!("{}", apps::apps_to_dump_json(&list, ms));
            true
        }
        "--dump-notifs-json" => {
            attach_parent_console_if_needed();
            let t0 = Instant::now();
            let st = notifs::collect_notif_state();
            let ms = t0.elapsed().as_millis() as u64;
            println!("{}", notifs::notifs_to_dump_json(&st, ms));
            true
        }
        "--test-render" => {
            attach_parent_console_if_needed();
            if args.len() < 3 {
                eprintln!("Usage: rustwin-hub --test-render <apps|apps-suite|notifications|settings|settings-clean|settings-win-dark|settings-win-light|settings-tooltip|processes|system|system-overview|system-services|system-tasks|system-netdisk|system-crashes|system-doctor|system-tools|system-tools-privacy|system-tools-privacy-demo|system-tools-diag|onboarding|about|audio|startup> <out.png> [--dpi <96|216>] [--lang <ru|en>] [--theme <name>] [--width <dip>] [--height <dip>]");
                std::process::exit(2);
            }
            let tab_arg = args[1].trim().to_ascii_lowercase();
            let is_privacy_demo = tab_arg == "system-tools-privacy-demo";
            let is_settings_win_dark = tab_arg == "settings-win-dark";
            let is_settings_win_light = tab_arg == "settings-win-light";
            let is_settings_clean =
                tab_arg == "settings-clean" || is_settings_win_dark || is_settings_win_light;
            let onboarding_active = matches!(tab_arg.as_str(), "onboarding" | "wizard");
            let net_ports_mode = tab_arg == "system-netdisk-ports";
            let tools_render_section = match tab_arg.as_str() {
                "system-tools-privacy" | "system-tools-privacy-demo" => {
                    tools_panel::ToolsSection::FsPrivacy
                }
                "system-tools-diag" => tools_panel::ToolsSection::Diagnostics,
                "system-tools-conn" => tools_panel::ToolsSection::Connectivity,
                _ => tools_panel::ToolsSection::System,
            };
            let (tab, apps_subtab, system_subtab) = match tab_arg.as_str() {
                "apps-modules" => (HubTab::Apps, AppsSubTab::Modules, SystemSubTab::Overview),
                "apps-plugins" => (HubTab::Apps, AppsSubTab::CustomPlugins, SystemSubTab::Overview),
                "apps-installed" => (HubTab::Apps, AppsSubTab::Installed, SystemSubTab::Overview),
                "apps-suite" | "apps-suite-heavy" | "apps-suite-office" | "apps-suite-queue" => {
                    (HubTab::Apps, AppsSubTab::DreamSuite, SystemSubTab::Overview)
                }
                "settings-look-revert"
                | "settings-tooltip"
                | "settings-clean"
                | "settings-win-dark"
                | "settings-win-light" => {
                    (HubTab::Settings, AppsSubTab::Modules, SystemSubTab::Overview)
                }
                "system-overview" => (HubTab::System, AppsSubTab::Modules, SystemSubTab::Overview),
                "system-services" => (HubTab::System, AppsSubTab::Modules, SystemSubTab::Services),
                "system-tasks" => (HubTab::System, AppsSubTab::Modules, SystemSubTab::Tasks),
                "system-netdisk" | "system-netdisk-ports" => {
                    (HubTab::System, AppsSubTab::Modules, SystemSubTab::NetDisk)
                }
                "system-crashes" => (HubTab::System, AppsSubTab::Modules, SystemSubTab::Crashes),
                "system-doctor" => (HubTab::System, AppsSubTab::Modules, SystemSubTab::Doctor),
                "system-tools"
                | "system-tools-privacy"
                | "system-tools-privacy-demo"
                | "system-tools-diag"
                | "system-tools-conn" => {
                    (HubTab::System, AppsSubTab::Modules, SystemSubTab::Tools)
                }
                "about-update-available"
                | "about-update-downloading"
                | "about-update-launched"
                | "about-update-error"
                | "about-updated" => (HubTab::About, AppsSubTab::Modules, SystemSubTab::Overview),
                _ => (HubTab::parse(&args[1]), AppsSubTab::Installed, SystemSubTab::Overview),
            };
            let out_path = std::path::PathBuf::from(&args[2]);
            let mut dpi: u32 = 96;
            let mut width_dip: i64 = 1200;
            let mut height_dip: i64 = 780;
            let mut lang_override: Option<Lang> = None;
            let mut theme_override: Option<UiTheme> = None;
            let mut i = 3usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--dpi" => {
                        if let Some(v) = args.get(i + 1).and_then(|s| s.parse::<u32>().ok()) {
                            dpi = v.clamp(96, 288);
                            i += 2;
                            continue;
                        }
                    }
                    "--width" => {
                        if let Some(v) = args.get(i + 1).and_then(|s| s.parse::<i64>().ok()) {
                            width_dip = v.clamp(640, 2400);
                            i += 2;
                            continue;
                        }
                    }
                    "--height" => {
                        if let Some(v) = args.get(i + 1).and_then(|s| s.parse::<i64>().ok()) {
                            height_dip = v.clamp(480, 1600);
                            i += 2;
                            continue;
                        }
                    }
                    "--lang" => {
                        if let Some(l) = args.get(i + 1) {
                            lang_override = match l.trim().to_ascii_lowercase().as_str() {
                                "en" => Some(Lang::En),
                                "ru" => Some(Lang::Ru),
                                _ => None,
                            };
                            i += 2;
                            continue;
                        }
                    }
                    "--theme" => {
                        if let Some(th) = args.get(i + 1) {
                            theme_override = Some(UiTheme::parse(th));
                            i += 2;
                            continue;
                        }
                    }
                    _ => {}
                }
                i += 1;
            }

            unsafe {
                let _ = SetProcessDpiAwarenessContext(-4isize);
            }
            let _com_guard = icons::ComStaGuard::init();
            let mut fonts_pair = load_private_fonts();
            if is_settings_win_dark || is_settings_win_light {
                let sys_ui = rustwin_vram::nt_basis::ui_font_fallback();
                fonts_pair.display = sys_ui.into();
                fonts_pair.ui = sys_ui.into();
            }
            let lang = lang_override.unwrap_or_else(Lang::load);
            let theme = if is_settings_win_dark || is_settings_win_light {
                UiTheme::System
            } else {
                theme_override.unwrap_or_else(read_active_theme)
            };

            let width = ((width_dip * i64::from(dpi)) / 96).clamp(640, 3840) as i32;
            let height = ((height_dip * i64::from(dpi)) / 96).clamp(480, 2400) as i32;

            // Load live system state (strictly synthetic & privacy-clean for `-demo` / `settings-clean` modes)
            let is_clean_synthetic = is_privacy_demo || is_settings_clean;
            let live_apps = if is_clean_synthetic {
                Vec::new()
            } else {
                apps::collect_installed_apps()
            };
            let live_notifs = if is_clean_synthetic {
                notifs::NotifState::default()
            } else {
                notifs::collect_notif_state()
            };
            let live_audio = if is_clean_synthetic {
                audio::AudioSnapshot::default()
            } else if matches!(tab, HubTab::Audio | HubTab::Settings) {
                audio::query_audio_snapshot()
            } else {
                audio::AudioSnapshot::default()
            };
            let mut live_settings = if is_settings_clean {
                let mut s = build_clean_demo_settings();
                if is_settings_win_dark || is_settings_win_light {
                    s.look_mode = "hybrid".into();
                }
                s
            } else if is_privacy_demo {
                SettingsState::default()
            } else {
                let live_hz = rustwin_vram::display_mode::list_refresh_rates_for_current_res();
                let mut s = read_settings_snapshot(&live_audio, false, (true, 80), &live_hz);
                s.look_mode = read_effective_look_mode_3way(false);
                s.dnd_on = !live_notifs.banners_enabled;
                s
            };
            let live_startup = if is_clean_synthetic {
                Vec::new()
            } else {
                collect_startup_rows()
            };

            let live_snap = if is_clean_synthetic {
                build_neutral_demo_snapshot()
            } else {
                let mut tracker = CpuDeltaTracker::default();
                std::thread::sleep(Duration::from_millis(80));
                tracker.capture(tab == HubTab::System)
            };
            let vram_pct = if live_snap.vram_total_mb > 0.0 {
                (live_snap.vram_used_mb / live_snap.vram_total_mb * 100.0) as f32
            } else {
                0.0
            };
            let mut history = TelemetryHistory::default();
            for _ in 0..8 {
                history.push(live_snap.cpu_total_pct as f32, live_snap.ram_pct as f32, vram_pct);
            }

            let cache_state = Arc::new(Mutex::new(CacheCleanerState::default()));
            if tab == HubTab::System && system_subtab == SystemSubTab::Overview {
                let cats = rustwin_vram::space_clean::scan_cache_categories();
                if let Ok(mut g) = cache_state.lock() {
                    g.categories = cats;
                    g.scanned_once = true;
                }
            }
            let live_services = if tab == HubTab::System && system_subtab == SystemSubTab::Services {
                subsystems::collect_services()
            } else {
                Vec::new()
            };
            let live_tasks = if tab == HubTab::System && system_subtab == SystemSubTab::Tasks {
                subsystems::collect_scheduled_tasks()
            } else {
                Vec::new()
            };
            let live_events = if tab == HubTab::System && system_subtab == SystemSubTab::Crashes {
                subsystems::collect_crash_events()
            } else {
                Vec::new()
            };
            let live_handle_anomalies = if tab == HubTab::System && system_subtab == SystemSubTab::Crashes {
                net_disk::scan_handle_anomalies(3000)
            } else {
                Vec::new()
            };
            let live_minidump_report = if tab == HubTab::System && system_subtab == SystemSubTab::Crashes {
                rustwin_vram::minidump_ram::scan_system_minidumps_report(5)
            } else {
                rustwin_vram::minidump_ram::MinidumpScanReport::default()
            };
            let live_net_disk = if tab == HubTab::System && system_subtab == SystemSubTab::NetDisk {
                net_disk::collect_net_disk_snapshot(None)
            } else {
                net_disk::NetDiskSnapshot::default()
            };
            let live_hw = if is_settings_clean {
                build_clean_demo_hw_controls()
            } else if tab == HubTab::Settings {
                subsystems::collect_hardware_controls()
            } else {
                subsystems::HardwareControlsSnapshot::default()
            };
            let (live_drift, live_sec_hygiene) =
                if tab == HubTab::System && system_subtab == SystemSubTab::Overview {
                    (
                        Some(rustwin_vram::drift::scan_drift()),
                        Some(net_disk::collect_security_hygiene()),
                    )
                } else {
                    (None, None)
                };
            let live_autopilot = if is_clean_synthetic {
                true
            } else {
                rustwin_vram::ipc::query_autopilot_status_via_ipc()
                    .map(|s| s.enabled)
                    .unwrap_or_else(|_| rustwin_vram::policy::read_vram_autopilot_enabled())
            };
            let live_doctor_v2 = if tab == HubTab::System && system_subtab == SystemSubTab::Doctor {
                DoctorV2Snapshot {
                    breakers: Some(rustwin_vram::doctor::read_circuit_breakers()),
                    problem_devices: rustwin_vram::doctor::scan_problem_devices(),
                    cards: rustwin_vram::doctor::triage_all(),
                    monitors: rustwin_vram::display::list_physical_monitors(),
                    sovereignty: Some(rustwin_vram::doctor::read_sovereignty_status()),
                    path_audit: Some(rustwin_vram::doctor::audit_user_path()),
                }
            } else {
                DoctorV2Snapshot::default()
            };
            let live_tools_state = if tab == HubTab::System && system_subtab == SystemSubTab::Tools {
                match tools_render_section {
                    tools_panel::ToolsSection::System => {
                        tools_panel::ToolsState::with_snapshot(tools_panel::collect_tools_snapshot())
                    }
                    tools_panel::ToolsSection::FsPrivacy => {
                        let fs_snap = if is_privacy_demo {
                            privacy_panel::build_demo_fs_privacy_snapshot()
                        } else {
                            tools_panel::collect_fs_privacy_snapshot()
                        };
                        tools_panel::ToolsState::with_fs_privacy(fs_snap)
                    }
                    tools_panel::ToolsSection::Diagnostics => {
                        tools_panel::ToolsState::with_diagnostics(
                            tools_panel::collect_diagnostics_snapshot(true),
                        )
                    }
                    tools_panel::ToolsSection::Connectivity => {
                        tools_panel::ToolsState::with_connectivity(
                            tools_panel::collect_connectivity_snapshot(),
                        )
                    }
                }
            } else {
                tools_panel::ToolsState::default()
            };

            let shared = Arc::new(Mutex::new(SharedWorkerData {
                snapshot: Some(live_snap.clone()),
                history: history.clone(),
                settings: live_settings.clone(),
                audio: live_audio.clone(),
                startup: None,
                paused: AtomicBool::new(false),
                stop: AtomicBool::new(true),
                force_refresh: AtomicBool::new(false),
                probe_ddc_requested: AtomicBool::new(false),
                active_tab: AtomicU8::new(tab as u8),
                minimized: AtomicBool::new(false),
                entered_settings: AtomicBool::new(false),
            }));

            let test_suite_pack = if tab_arg == "apps-suite-heavy" {
                Some(dream_suite::SuitePack::CodingHeavy)
            } else if tab_arg == "apps-suite-office" {
                Some(dream_suite::SuitePack::Office)
            } else {
                None
            };
            let test_pack_queue = {
                let mut q = dream_suite::PackQueueState::default();
                if tab_arg == "apps-suite-queue" {
                    q.enqueue_ids(&["git", "vscode", "vs2022_bt", "onlyoffice"]);
                    q.running = true;
                    if q.items.len() >= 4 {
                        q.items[0].status = dream_suite::PackItemStatus::Done;
                        q.items[1].status = dream_suite::PackItemStatus::Skipped;
                        q.items[2].status = dream_suite::PackItemStatus::Installing;
                    }
                }
                Arc::new(Mutex::new(q))
            };
            let test_look_revert = if tab_arg == "settings-look-revert" {
                live_settings.look_mode = "full".into();
                Some(14u8)
            } else {
                None
            };
            // Strictly offline synthetic updater states for --test-render previews (0 network calls!).
            let test_update_state = match tab_arg.as_str() {
                "about-update-available" => about::UpdateUiState::Available(rustwin_vram::updater::ReleaseInfo {
                    current_version: env!("CARGO_PKG_VERSION").into(),
                    latest_tag: "v2.2.0".into(),
                    latest_version: "2.2.0".into(),
                    update_available: true,
                    html_url: "https://github.com/ishenbe/rustwin/releases/tag/v2.2.0".into(),
                    setup_asset_name: "RustWin-Setup-v2.2.0.exe".into(),
                    setup_asset_url: "https://github.com/ishenbe/rustwin/releases/download/v2.2.0/RustWin-Setup-v2.2.0.exe".into(),
                    setup_asset_size: 5_976_883,
                    checksums_asset_url: "https://github.com/ishenbe/rustwin/releases/download/v2.2.0/SHA256SUMS.txt".into(),
                    notes_summary: "## Highlights\n- 1-Click Opt-In Fast Updater with SHA-256 verification\n- Crisp 216 DPI HiDPI polish".into(),
                }),
                "about-update-downloading" => about::UpdateUiState::Downloading {
                    done: 2_650_000,
                    total: 5_976_883,
                    stage: "Downloading installer...".into(),
                },
                "about-update-launched" => about::UpdateUiState::Launched {
                    tag: "v2.2.0".into(),
                    sha256_short: "a1b2c3d4e5f6".into(),
                },
                "about-update-error" => about::UpdateUiState::Error(
                    "WinHttpSendRequest failed: no network route to api.github.com (12007)".into(),
                ),
                _ => about::UpdateUiState::Idle,
            };
            let selected_app_id = live_apps.first().map(apps::InstalledApp::stable_id);
            let live_catalog_ids = dream_suite::compute_installed_catalog_ids(&live_apps);
            let live_modules = collect_rustwin_modules_state();
            let live_custom_plugins = if apps_subtab == AppsSubTab::CustomPlugins {
                Some(rustwin_vram::plugins::load_local_plugins())
            } else {
                None
            };
            let mut app = HubApp {
                hwnd: 0,
                window_icon: 0,
                win_icons: WinStockIcons::load(),
                dpi,
                width,
                height,
                fonts_pair,
                surface: GdiSurface::default(),
                icon_cache: IconCache::default(),
                lang,
                theme,
                last_rustwin_theme: if theme != UiTheme::System {
                    theme
                } else {
                    UiTheme::SolarForge
                },
                theme_locked: true,
                theme_stamp: None,
                onboarding_active,
                updated_banner_visible: tab_arg == "about-updated",
                tab,
                overflow_tabs: Vec::new(),
                sort_col: SortCol::Cpu,
                sort_asc: false,
                tree_view: false,
                search_focused: false,
                search_query: String::new(),
                startup_search: String::new(),
                run_bar_active: false,
                run_input: String::new(),
                confirm: None,
                selected_pid: None,
                proc_scroll: 0,
                last_proc_vis_rows: 12,
                proc_rows_cache: Vec::with_capacity(256),
                proc_cache_dirty: true,
                selected_startup_id: None,
                startup_scroll: 0,
                last_startup_vis_rows: 12,
                startup_bg: Arc::new(Mutex::new(None)),
                audio_scroll: 0,
                about_scroll: 0,
                settings_scroll: 0,
                settings_max_scroll: 0,
                system_scroll: 0,
                system_max_scroll: 0,
                basis_expanded: false,
                paint_clip: None,
                display_cli: DisplayCliQueue::inert(),
                display_cli_error: None,
                hover_pt: (-1, -1),
                hovered_hit: None,
                tracking_mouse: false,
                dragging_slider: None,
                last_slider_apply: Instant::now(),
                last_activate_refresh: Instant::now() - Duration::from_secs(5),
                toast_msg: String::new(),
                toast_is_err: false,
                toast_until: None,
                hits: Vec::with_capacity(128),
                tips: Vec::with_capacity(64),
                hovered_tip: None,
                pinned_tip: None,
                tip_visible: false,
                active_tip_rect: None,
                shared,
                snap: Some(live_snap),
                history,
                settings: live_settings,
                audio: live_audio,
                startup: live_startup,
                paused: false,
                lag_banner_open: true,
                cache_state,
                cache_selected: HashSet::new(),
                cache_selection_seeded: false,
                pending_hz_op: None,
                pending_hz_confirm: None,
                pending_plugin_approval: None,
                hz_seq: 0,
                look_revert_secs_left: test_look_revert,
                look_switch_until: None,
                look_sync_in_flight: Arc::new(AtomicBool::new(false)),
                apps: live_apps,
                installed_catalog_ids: live_catalog_ids,
                paid_incumbents: rustwin_vram::suite_catalog::PaidIncumbents::default(),
                core_app_sizes_kb: [0; 8],
                core_install_dir: String::new(),
                apps_loading: false,
                apps_loaded: true,
                apps_search: String::new(),
                apps_sort: AppSortCol::Name,
                apps_sort_asc: true,
                apps_scope_filter: AppsScopeFilter::All,
                selected_app_id,
                apps_scroll: 0,
                last_apps_vis_rows: 12,
                apps_bg: Arc::new(Mutex::new(None)),
                apps_subtab,
                suite_pack: test_suite_pack,
                suite_status_filter: SuiteStatusFilter::All,
                suite_search: String::new(),
                suite_scroll: 0,
                last_suite_vis_rows: 10,
                suite_busy_id: None,
                pack_queue: test_pack_queue,
                modules_state: live_modules,
                modules_loaded: true,
                modules_loading: false,
                modules_bg: Arc::new(Mutex::new(None)),
                modules_scroll: 0,
                modules_max_scroll: 0,
                custom_plugins: live_custom_plugins,
                custom_plugins_loading: false,
                custom_plugins_bg: Arc::new(Mutex::new(None)),
                custom_plugins_scroll: 0,
                custom_plugins_max_scroll: 0,
                notifs: live_notifs,
                notifs_loading: false,
                notifs_loaded: true,
                notifs_search: String::new(),
                notifs_muted_only: false,
                notifs_show_system: false,
                notifs_scroll: 0,
                last_notifs_vis_rows: 12,
                notif_queue: notifs::NotifWriteQueue::inert(),
                system_subtab,
                selected_service_name: live_services.first().map(|s| s.name.clone()),
                services_loaded: !live_services.is_empty(),
                services: live_services,
                services_loading: false,
                services_search: String::new(),
                services_scroll: 0,
                last_services_vis_rows: 12,
                services_bg: Arc::new(Mutex::new(None)),
                selected_task_path: live_tasks.first().map(|t| t.path.clone()),
                tasks_loaded: !live_tasks.is_empty(),
                tasks: live_tasks,
                tasks_loading: false,
                tasks_search: String::new(),
                tasks_scroll: 0,
                last_tasks_vis_rows: 12,
                tasks_bg: Arc::new(Mutex::new(None)),
                selected_event_idx: if live_events.is_empty() { None } else { Some(0) },
                events_loaded: !live_events.is_empty(),
                events: live_events,
                events_loading: false,
                events_search: String::new(),
                events_scroll: 0,
                last_events_vis_rows: 12,
                events_bg: Arc::new(Mutex::new(None)),
                handle_anomalies: live_handle_anomalies,
                handle_anomalies_bg: Arc::new(Mutex::new(None)),
                minidumps: live_minidump_report.dumps,
                minidumps_access_denied: live_minidump_report.access_denied_count,
                minidumps_bg: Arc::new(Mutex::new(None)),
                selected_net_pid: live_net_disk.net_procs.first().map(|n| n.pid),
                selected_port_idx: (!live_net_disk.listening_ports.is_empty()).then_some(0),
                net_disk_loaded: !live_net_disk.drives.is_empty() || !live_net_disk.net_procs.is_empty(),
                disk_optimizing: false,
                net_disk: live_net_disk,
                net_disk_loading: false,
                net_disk_search: String::new(),
                net_ports_mode,
                net_disk_scroll: 0,
                last_net_disk_vis_rows: 10,
                net_disk_bg: Arc::new(Mutex::new(None)),
                hw_controls: live_hw,
                hw_controls_loading: false,
                hw_controls_bg: Arc::new(Mutex::new(None)),
                drift_loaded: live_drift.is_some(),
                drift_report: live_drift,
                security_hygiene: live_sec_hygiene,
                drift_loading: false,
                drift_bg: Arc::new(Mutex::new(None)),
                autopilot_enabled: live_autopilot,
                autopilot_bg: Arc::new(Mutex::new(None)),
                doctor_v2_loaded: live_doctor_v2.breakers.is_some(),
                doctor_v2: live_doctor_v2,
                doctor_v2_loading: false,
                doctor_v2_bg: Arc::new(Mutex::new(None)),
                doctor_busy_card: None,
                doctor_last_repair: None,
                doctor_repair_bg: Arc::new(Mutex::new(None)),
                doctor_monitors_bg: Arc::new(Mutex::new(None)),
                doctor_scroll: 0,
                doctor_max_scroll: 0,
                tools_state: live_tools_state,
                subsystem_mutation_result: Arc::new(Mutex::new(VecDeque::new())),
                update_state: Arc::new(Mutex::new(test_update_state)),
                update_busy: Arc::new(AtomicBool::new(false)),
                settings_dialog: None,
                install_scope: rustwin_vram::updater::detect_current_install_scope(),
            };

            struct RenderVisualOverrideGuard;
            impl Drop for RenderVisualOverrideGuard {
                fn drop(&mut self) {
                    rustwin_vram::win_visual::set_test_visual_override(None);
                }
            }
            let _visual_override_guard = if is_settings_win_dark {
                rustwin_vram::win_visual::set_test_visual_override(Some((
                    false,
                    false,
                    rustwin_vram::win_visual::WIN_DEFAULT_ACCENT,
                )));
                Some(RenderVisualOverrideGuard)
            } else if is_settings_win_light {
                rustwin_vram::win_visual::set_test_visual_override(Some((
                    true,
                    true,
                    rustwin_vram::win_visual::WIN_DEFAULT_ACCENT,
                )));
                Some(RenderVisualOverrideGuard)
            } else {
                None
            };

            app.paint_offscreen();
            if tab_arg == "settings-tooltip"
                && let Some(tz) = app
                    .tips
                    .iter()
                    .find(|z| z.key == TipKey::VramAutopilot)
                    .or_else(|| app.tips.first())
                    .copied()
            {
                app.pinned_tip = Some((tz.key, tz.rect));
                app.hovered_tip = Some((tz.key, tz.rect));
                app.tip_visible = true;
                app.paint_offscreen();
            }
            drop(_visual_override_guard);
            rustwin_vram::win_visual::set_test_visual_override(None);
            match app.surface.encode_png() {
                Ok(png_bytes) => {
                    if let Some(parent) = out_path.parent()
                        && !parent.as_os_str().is_empty()
                    {
                        let _ = std::fs::create_dir_all(parent);
                    }
                    if let Err(e) = std::fs::write(&out_path, &png_bytes) {
                        eprintln!("Failed to write {}: {e}", out_path.display());
                        std::process::exit(1);
                    }
                    println!(
                        "{{\"ok\":true,\"tab\":\"{}\",\"dpi\":{dpi},\"width\":{width},\"height\":{height},\"bytes\":{},\"path\":\"{}\"}}",
                        tab.slug(),
                        png_bytes.len(),
                        rustwin_vram::json_escape(&out_path.to_string_lossy())
                    );
                }
                Err(e) => {
                    eprintln!("Offscreen PNG render failed: {e}");
                    std::process::exit(1);
                }
            }
            true
        }
        _ => false,
    }
}

fn main() {
    if maybe_run_revert_watchdog() {
        return;
    }
    if maybe_run_diagnostic_cli() {
        return;
    }
    rustwin_vram::crash_guard::install("rustwin-hub");
    unsafe {
        let _ = SetProcessDpiAwarenessContext(-4isize);
    }
    let opts = parse_launch_options();
    if opts.lang_override.is_none()
        && opts.theme_override.is_none()
        && !opts.force_onboarding
        && !opts.just_updated
        && try_focus_existing_hub(
            opts.tab,
            opts.system_subtab,
            opts.tools_section,
            opts.apply_packs,
            &opts.pack_ids,
            opts.check_updates,
        )
    {
        return;
    }

    let pending_packs_on_disk = dream_suite::take_pending_packs();
    let startup_pack_cli_ids: &[String] = if opts.apply_packs { &opts.pack_ids } else { &[] };
    let startup_merged_packs =
        dream_suite::merge_allowlisted_pack_ids(startup_pack_cli_ids, &pending_packs_on_disk);
    let launch_into_suite = opts.apply_packs || !startup_merged_packs.is_empty();
    let initial_tab = if launch_into_suite { HubTab::Apps } else { opts.tab };
    let initial_apps_subtab = if launch_into_suite {
        AppsSubTab::DreamSuite
    } else {
        AppsSubTab::Modules
    };
    let initial_onboarding = if launch_into_suite || opts.check_updates || opts.just_updated {
        false
    } else {
        opts.force_onboarding || is_onboarding_needed()
    };

    let fonts_pair = load_private_fonts();
    let initial_lang = opts.lang_override.unwrap_or_else(Lang::load);
    let initial_theme = opts.theme_override.unwrap_or_else(read_active_theme);
    let theme_locked = opts.theme_override.is_some();
    let initial_startup: Vec<StartupRow> = Vec::new();

    // Keep the Win32 GUI thread free of COM MTA initialization; worker thread populates live audio on tick 0.
    let initial_audio = audio::AudioSnapshot::default();
    let shared = Arc::new(Mutex::new(SharedWorkerData {
        snapshot: None,
        history: TelemetryHistory::default(),
        settings: SettingsState::default(),
        audio: initial_audio.clone(),
        startup: None,
        paused: AtomicBool::new(false),
        stop: AtomicBool::new(false),
        force_refresh: AtomicBool::new(false),
        probe_ddc_requested: AtomicBool::new(false),
        active_tab: AtomicU8::new(initial_tab as u8),
        minimized: AtomicBool::new(false),
        entered_settings: AtomicBool::new(initial_tab == HubTab::Settings),
    }));

    let _com_guard = icons::ComStaGuard::init();
    let cls_w = to_wide_nul(HUB_CLASS_NAME);
    let title_w = to_wide_nul(tr(
        initial_lang,
        "RustWin OS — Диспетчер задач и Настройки",
        "RustWin OS — Task Manager & Settings",
    ));
    let hinst = unsafe { GetModuleHandleW(null()) };

    let wc = WndClassExW {
        cb_size: size_of::<WndClassExW>() as u32,
        style: CS_HREDRAW | CS_VREDRAW,
        lpfn_wnd_proc: wnd_proc,
        cb_cls_extra: 0,
        cb_wnd_extra: 0,
        h_instance: hinst,
        h_icon: 0,
        h_cursor: unsafe { LoadCursorW(0, IDC_ARROW as *const u16) },
        hbr_background: unsafe { GetStockObject(NULL_BRUSH) },
        lpsz_menu_name: null(),
        lpsz_class_name: cls_w.as_ptr(),
        h_icon_sm: 0,
    };
    unsafe {
        let _ = RegisterClassExW(&wc);
    }

    let mut work = Rect::new(0, 0, 1920, 1080);
    unsafe {
        let _ = SystemParametersInfoW(SPI_GETWORKAREA, 0, (&raw mut work).cast(), 0);
    }
    let sys_dpi = unsafe { GetDpiForSystem() }.max(96);
    let dip_sys = |v: i32| dip_px(sys_dpi, v);
    let init_w = ((work.width() * 64) / 100)
        .max(dip_sys(960))
        .min((work.width() - dip_sys(40)).max(dip_sys(880)));
    let init_h = ((work.height() * 76) / 100)
        .max(dip_sys(680))
        .min((work.height() - dip_sys(40)).max(dip_sys(580)));
    let init_x = work.left + (work.width() - init_w) / 2;
    let init_y = work.top + (work.height() - init_h) / 2;

    let hwnd = unsafe {
        CreateWindowExW(
            0,
            cls_w.as_ptr(),
            title_w.as_ptr(),
            WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
            init_x,
            init_y,
            init_w,
            init_h,
            0,
            0,
            hinst,
            null(),
        )
    };
    if hwnd == 0 {
        return;
    }

    // Allow unelevated callers (rustwin-bar / CLI) to send WM_COPYDATA tab switches if elevated,
    // and accept Explorer Drag & Drop files for File Locksmith (WM_DROPFILES).
    let window_icon = unsafe {
        let _ = ChangeWindowMessageFilterEx(hwnd, WM_COPYDATA, MSGFLT_ALLOW, null_mut());
        let _ = ChangeWindowMessageFilterEx(hwnd, WM_DROPFILES, MSGFLT_ALLOW, null_mut());
        let _ = ChangeWindowMessageFilterEx(hwnd, WM_COPYGLOBALDATA, MSGFLT_ALLOW, null_mut());
        DragAcceptFiles(hwnd, 1);
        apply_titlebar_dark_mode(hwnd, initial_theme.is_dark());
        let corner = DWMWCP_ROUND;
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_WINDOW_CORNER_PREFERENCE,
            (&raw const corner).cast(),
            size_of::<u32>() as u32,
        );
        let _ = SetWindowPos(
            hwnd,
            0,
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_FRAMECHANGED,
        );
        let mut loaded_icon: isize = 0;
        if let Some(ico) = rustwin_vram::window_identity::resolve_os_icon_path() {
            let ico_w = to_wide_nul(&ico.to_string_lossy());
            let hico = LoadImageW(0, ico_w.as_ptr(), IMAGE_ICON, 0, 0, LR_LOADFROMFILE | LR_DEFAULTSIZE);
            if hico != 0 {
                let _ = SendMessageW(hwnd, WM_SETICON, 0, hico);
                let _ = SendMessageW(hwnd, WM_SETICON, 1, hico);
                loaded_icon = hico;
            }
        }
        loaded_icon
    };

    let dpi = unsafe { GetDpiForWindow(hwnd) }.max(96);
    let mut cr = Rect::default();
    unsafe {
        let _ = GetClientRect(hwnd, &mut cr);
    }

    let app = Box::new(RefCell::new(HubApp {
        hwnd,
        window_icon,
        win_icons: WinStockIcons::load(),
        dpi,
        width: cr.width(),
        height: cr.height(),
        fonts_pair,
        surface: GdiSurface::default(),
        icon_cache: IconCache::new_async(hwnd, WM_APP_ICONS_READY),
        lang: initial_lang,
        theme: initial_theme,
        last_rustwin_theme: if initial_theme != UiTheme::System {
            initial_theme
        } else {
            UiTheme::SolarForge
        },
        theme_locked,
        theme_stamp: Some(current_theme_file_stamp()),
        onboarding_active: initial_onboarding,
        updated_banner_visible: opts.just_updated,
        tab: initial_tab,
        overflow_tabs: Vec::new(),
        sort_col: SortCol::Cpu,
        sort_asc: false,
        tree_view: false,
        search_focused: false,
        search_query: String::new(),
        startup_search: String::new(),
        run_bar_active: false,
        run_input: String::new(),
        confirm: None,
        selected_pid: None,
        proc_scroll: 0,
        last_proc_vis_rows: 12,
        proc_rows_cache: Vec::with_capacity(256),
        proc_cache_dirty: true,
        selected_startup_id: None,
        startup_scroll: 0,
        last_startup_vis_rows: 12,
        startup_bg: Arc::new(Mutex::new(None)),
        audio_scroll: 0,
        about_scroll: 0,
        settings_scroll: 0,
        settings_max_scroll: 0,
        system_scroll: 0,
        system_max_scroll: 0,
        basis_expanded: false,
        paint_clip: None,
        display_cli: DisplayCliQueue::spawn(hwnd),
        display_cli_error: None,
        hover_pt: (-1, -1),
        hovered_hit: None,
        tracking_mouse: false,
        dragging_slider: None,
        last_slider_apply: Instant::now() - Duration::from_secs(1),
        last_activate_refresh: Instant::now() - Duration::from_secs(5),
        toast_msg: String::new(),
        toast_is_err: false,
        toast_until: None,
        hits: Vec::with_capacity(128),
        tips: Vec::with_capacity(64),
        hovered_tip: None,
        pinned_tip: None,
        tip_visible: false,
        active_tip_rect: None,
        shared: Arc::clone(&shared),
        snap: None,
        history: TelemetryHistory::default(),
        settings: SettingsState::default(),
        audio: initial_audio,
        startup: initial_startup,
        paused: false,
        lag_banner_open: true,
        cache_state: Arc::new(Mutex::new(CacheCleanerState::default())),
        cache_selected: HashSet::new(),
        cache_selection_seeded: false,
        pending_hz_op: None,
        pending_hz_confirm: None,
        pending_plugin_approval: None,
        hz_seq: 0,
        look_revert_secs_left: None,
        look_switch_until: None,
        look_sync_in_flight: Arc::new(AtomicBool::new(false)),
        apps: Vec::new(),
        installed_catalog_ids: HashSet::new(),
        paid_incumbents: rustwin_vram::suite_catalog::PaidIncumbents::default(),
        core_app_sizes_kb: [0; 8],
        core_install_dir: String::new(),
        apps_loading: false,
        apps_loaded: false,
        apps_search: String::new(),
        apps_sort: AppSortCol::Name,
        apps_sort_asc: true,
        apps_scope_filter: AppsScopeFilter::All,
        selected_app_id: None,
        apps_scroll: 0,
        last_apps_vis_rows: 12,
        apps_bg: Arc::new(Mutex::new(None)),
        apps_subtab: initial_apps_subtab,
        suite_pack: None,
        suite_status_filter: SuiteStatusFilter::All,
        suite_search: String::new(),
        suite_scroll: 0,
        last_suite_vis_rows: 10,
        suite_busy_id: None,
        pack_queue: Arc::new(Mutex::new(dream_suite::PackQueueState::default())),
        modules_state: RustWinModulesState::default(),
        modules_loaded: false,
        modules_loading: false,
        modules_bg: Arc::new(Mutex::new(None)),
        modules_scroll: 0,
        modules_max_scroll: 0,
        custom_plugins: None,
        custom_plugins_loading: false,
        custom_plugins_bg: Arc::new(Mutex::new(None)),
        custom_plugins_scroll: 0,
        custom_plugins_max_scroll: 0,
        notifs: notifs::NotifState::default(),
        notifs_loading: false,
        notifs_loaded: false,
        notifs_search: String::new(),
        notifs_muted_only: false,
        notifs_show_system: false,
        notifs_scroll: 0,
        last_notifs_vis_rows: 12,
        notif_queue: notifs::NotifWriteQueue::spawn(move |has_err| unsafe {
            let _ = PostMessageW(hwnd, WM_APP_NOTIFS_DONE, usize::from(has_err), 0);
        }),
        system_subtab: opts.system_subtab.unwrap_or(SystemSubTab::Overview),
        services: Vec::new(),
        services_loading: false,
        services_loaded: false,
        services_search: String::new(),
        selected_service_name: None,
        services_scroll: 0,
        last_services_vis_rows: 12,
        services_bg: Arc::new(Mutex::new(None)),
        tasks: Vec::new(),
        tasks_loading: false,
        tasks_loaded: false,
        tasks_search: String::new(),
        selected_task_path: None,
        tasks_scroll: 0,
        last_tasks_vis_rows: 12,
        tasks_bg: Arc::new(Mutex::new(None)),
        events: Vec::new(),
        events_loading: false,
        events_loaded: false,
        events_search: String::new(),
        selected_event_idx: None,
        events_scroll: 0,
        last_events_vis_rows: 12,
        events_bg: Arc::new(Mutex::new(None)),
        handle_anomalies: Vec::new(),
        handle_anomalies_bg: Arc::new(Mutex::new(None)),
        minidumps: Vec::new(),
        minidumps_access_denied: 0,
        minidumps_bg: Arc::new(Mutex::new(None)),
        net_disk: net_disk::NetDiskSnapshot::default(),
        net_disk_loading: false,
        net_disk_loaded: false,
        disk_optimizing: false,
        net_disk_search: String::new(),
        net_ports_mode: false,
        selected_net_pid: None,
        selected_port_idx: None,
        net_disk_scroll: 0,
        last_net_disk_vis_rows: 10,
        net_disk_bg: Arc::new(Mutex::new(None)),
        hw_controls: subsystems::HardwareControlsSnapshot::default(),
        hw_controls_loading: false,
        hw_controls_bg: Arc::new(Mutex::new(None)),
        drift_report: None,
        security_hygiene: None,
        drift_loading: false,
        drift_loaded: false,
        drift_bg: Arc::new(Mutex::new(None)),
        autopilot_enabled: false,
        autopilot_bg: Arc::new(Mutex::new(None)),
        doctor_v2: DoctorV2Snapshot::default(),
        doctor_v2_loading: false,
        doctor_v2_loaded: false,
        doctor_v2_bg: Arc::new(Mutex::new(None)),
        doctor_busy_card: None,
        doctor_last_repair: None,
        doctor_repair_bg: Arc::new(Mutex::new(None)),
        doctor_monitors_bg: Arc::new(Mutex::new(None)),
        doctor_scroll: 0,
        doctor_max_scroll: 0,
        tools_state: tools_panel::ToolsState {
            section: opts.tools_section.unwrap_or_default(),
            ..tools_panel::ToolsState::default()
        },
        subsystem_mutation_result: Arc::new(Mutex::new(VecDeque::new())),
        update_state: Arc::new(Mutex::new(about::UpdateUiState::Idle)),
        update_busy: Arc::new(AtomicBool::new(false)),
        settings_dialog: None,
        install_scope: rustwin_vram::updater::detect_current_install_scope(),
    }));
    app.borrow_mut().apply_dwm_chrome();
    if initial_tab == HubTab::System {
        app.borrow().start_cache_scan_bg();
        if opts.system_subtab == Some(SystemSubTab::Services) {
            app.borrow_mut().start_services_scan_bg();
        } else if opts.system_subtab == Some(SystemSubTab::NetDisk) {
            app.borrow_mut().start_net_disk_scan_bg(None);
        } else if opts.system_subtab == Some(SystemSubTab::Crashes) {
            app.borrow_mut().start_events_scan_bg();
        } else if opts.system_subtab == Some(SystemSubTab::Doctor) {
            app.borrow_mut().start_doctor_v2_scan_bg(true);
        } else if opts.system_subtab == Some(SystemSubTab::Tools) {
            app.borrow_mut().start_active_tools_section_scan_bg(true);
        } else {
            app.borrow_mut().start_drift_scan_bg();
        }
    } else if initial_tab == HubTab::Apps {
        app.borrow_mut().start_apps_scan_bg();
        app.borrow_mut().start_modules_scan_bg();
    } else if initial_tab == HubTab::Notifications {
        app.borrow_mut().start_notifs_scan_bg();
    } else if initial_tab == HubTab::Settings {
        app.borrow_mut().start_hw_controls_scan_bg();
        app.borrow_mut().start_autopilot_scan_bg();
    }
    if opts.check_updates {
        app.borrow_mut().start_update_check_bg();
    }
    if !startup_merged_packs.is_empty() {
        app.borrow_mut().start_pack_install_queue(&startup_merged_packs);
    }

    let app_ptr: *const RefCell<HubApp> = &*app;
    unsafe {
        let _ = SetWindowLongPtrW(hwnd, GWLP_USERDATA, app_ptr as isize);
        let _ = SetTimer(hwnd, 1, 500, null());
        let _ = ShowWindow(hwnd, SW_SHOW);
        let _ = SetForegroundWindow(hwnd);
    }

    // Tab- and minimized-aware staged background worker:
    // - Zero artificial startup sleep: Stage 1 posts fast process rows immediately, Stage 2 loads settings/startup
    // - Zero polling when minimized
    // - Zero DDC/CI I2C probes on WM_ACTIVATE window re-activation (DDC probed ONLY on explicit F5/Refresh or initial Settings entry)
    // - Smooth 200ms live WASAPI peak meters when viewing the Audio tab!
    let bg_shared = Arc::clone(&shared);
    let bg_hwnd = hwnd;
    let worker = std::thread::Builder::new()
        .name("rustwin-hub-worker".into())
        .spawn(move || {
            let mut tracker = CpuDeltaTracker::default();
            let mut tick: u64 = 0;
            let mut last_sys_capture = Instant::now() - Duration::from_secs(10);
            let mut last_audio_snap = audio::AudioSnapshot::default();
            let mut cached_br: (bool, u32) = (false, 80);
            let mut cached_hz: Vec<u32> = Vec::new();
            let mut ddc_probed_once = false;
            loop {
                let (stop, paused, force, probe_ddc_req, tab_u8, minimized, entered_settings) =
                    if let Ok(g) = bg_shared.lock() {
                        (
                            g.stop.load(Ordering::Acquire),
                            g.paused.load(Ordering::Acquire),
                            g.force_refresh.swap(false, Ordering::AcqRel),
                            g.probe_ddc_requested.swap(false, Ordering::AcqRel),
                            g.active_tab.load(Ordering::Acquire),
                            g.minimized.load(Ordering::Acquire),
                            g.entered_settings.swap(false, Ordering::AcqRel),
                        )
                    } else {
                        (true, false, false, false, 0, false, false)
                    };
                if stop {
                    break;
                }
                if minimized && !force && !probe_ddc_req && tick > 0 {
                    std::thread::sleep(Duration::from_millis(200));
                    continue;
                }

                let cur_tab = HubTab::from_u8(tab_u8);

                if tick == 0 {
                    // Stage 1: fast process snapshot posted IMMEDIATELY so rows appear with zero startup latency!
                    last_sys_capture = Instant::now();
                    let snap = tracker.capture(cur_tab == HubTab::System);
                    let snap_ipc_online = snap.ipc_online;
                    let vram_pct = if snap.vram_total_mb > 0.0 {
                        (snap.vram_used_mb / snap.vram_total_mb * 100.0) as f32
                    } else {
                        0.0
                    };
                    if let Ok(mut g) = bg_shared.lock() {
                        g.history
                            .push(snap.cpu_total_pct as f32, snap.ram_pct as f32, vram_pct);
                        g.snapshot = Some(snap);
                    }
                    unsafe {
                        let _ = PostMessageW(bg_hwnd, WM_APP_DATA, 0, 0);
                    }

                    // Stage 2: audio + settings (DDC probed only if initial tab is Settings!) + startup rows
                    let probe_ddc = probe_ddc_req || (entered_settings && !ddc_probed_once);
                    if probe_ddc {
                        ddc_probed_once = true;
                    }
                    last_audio_snap = audio::query_audio_snapshot();
                    let mut hw = read_settings_snapshot(&last_audio_snap, probe_ddc, cached_br, &cached_hz);
                    hw.look_mode = read_effective_look_mode_3way(snap_ipc_online);
                    cached_br = (hw.brightness_supported, hw.brightness_pct);
                    cached_hz = hw.available_hz.clone();
                    let st = collect_startup_rows();
                    if let Ok(mut g) = bg_shared.lock() {
                        g.audio = last_audio_snap.clone();
                        g.settings = hw;
                        g.startup = Some(st);
                    }
                    unsafe {
                        let _ = PostMessageW(bg_hwnd, WM_APP_DATA, 0, 0);
                    }
                    tick += 1;
                    continue;
                }

                let sys_due = force
                    || probe_ddc_req
                    || entered_settings
                    || last_sys_capture.elapsed() >= Duration::from_millis(1500);
                let mut updated = false;

                if cur_tab == HubTab::Audio || cur_tab == HubTab::Settings || force || probe_ddc_req {
                    last_audio_snap = audio::query_audio_snapshot();
                    if let Ok(mut g) = bg_shared.lock() {
                        g.audio = last_audio_snap.clone();
                    }
                    updated = true;
                }

                if (!paused || force || probe_ddc_req || entered_settings) && sys_due {
                    last_sys_capture = Instant::now();
                    let full_audit = force || probe_ddc_req || cur_tab == HubTab::System;
                    let snap = tracker.capture(full_audit);
                    let vram_pct = if snap.vram_total_mb > 0.0 {
                        (snap.vram_used_mb / snap.vram_total_mb * 100.0) as f32
                    } else {
                        0.0
                    };
                    // DDC/CI probed ONLY on explicit Refresh (F5/button) or initial entry into Settings (NEVER on WM_ACTIVATE!)
                    let probe_ddc = probe_ddc_req || (entered_settings && !ddc_probed_once);
                    if probe_ddc {
                        ddc_probed_once = true;
                    }
                    let hw = if probe_ddc || force || entered_settings || cur_tab == HubTab::Settings {
                        let mut s = read_settings_snapshot(&last_audio_snap, probe_ddc, cached_br, &cached_hz);
                        s.look_mode = read_effective_look_mode_3way(snap.ipc_online);
                        cached_br = (s.brightness_supported, s.brightness_pct);
                        cached_hz = s.available_hz.clone();
                        Some(s)
                    } else {
                        None
                    };
                    let st = if force || probe_ddc_req {
                        Some(collect_startup_rows())
                    } else {
                        None
                    };
                    if let Ok(mut g) = bg_shared.lock() {
                        g.history
                            .push(snap.cpu_total_pct as f32, snap.ram_pct as f32, vram_pct);
                        g.snapshot = Some(snap);
                        if let Some(h) = hw {
                            g.settings = h;
                        }
                        if let Some(s) = st {
                            g.startup = Some(s);
                        }
                    }
                    updated = true;
                }

                if updated {
                    unsafe {
                        let _ = PostMessageW(bg_hwnd, WM_APP_DATA, 0, 0);
                    }
                }
                tick += 1;

                let wait_steps = if cur_tab == HubTab::Audio { 2 } else { 15 };
                for _ in 0..wait_steps {
                    let should_wake = bg_shared.lock().is_ok_and(|g| {
                        g.stop.load(Ordering::Acquire)
                            || g.force_refresh.load(Ordering::Acquire)
                            || g.probe_ddc_requested.load(Ordering::Acquire)
                            || g.entered_settings.load(Ordering::Acquire)
                    });
                    if should_wake {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        });

    let mut msg: Msg = unsafe { zeroed() };
    unsafe {
        while GetMessageW(&mut msg, 0, 0, 0) > 0 {
            let _ = TranslateMessage(&msg);
            let _ = DispatchMessageW(&msg);
        }
    }
    if let Ok(g) = shared.lock() {
        g.stop.store(true, Ordering::Release);
    }
    if let Ok(handle) = worker {
        let _ = handle.join();
    }
    drop(app);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn win64_hub_struct_sizes_match_sdk() {
        assert_eq!(size_of::<Rect>(), 16);
        assert_eq!(size_of::<Msg>(), 48);
        assert_eq!(size_of::<PaintStruct>(), 72);
        assert_eq!(size_of::<WndClassExW>(), 80);
        assert_eq!(size_of::<CopyDataStruct>(), 24);
        assert_eq!(size_of::<MinMaxInfo>(), 40);
        assert_eq!(size_of::<TrackMouseEvent>(), 24);
    }

    #[test]
    fn eight_tab_hub_navigation_and_parsing_work() {
        assert_eq!(HubTab::parse("apps"), HubTab::Apps);
        assert_eq!(HubTab::parse("programs"), HubTab::Apps);
        assert_eq!(HubTab::parse("uninstall"), HubTab::Apps);
        assert_eq!(HubTab::parse("appwiz"), HubTab::Apps);
        assert_eq!(HubTab::parse("программы"), HubTab::Apps);
        assert_eq!(HubTab::parse("notifications"), HubTab::Notifications);
        assert_eq!(HubTab::parse("notifs"), HubTab::Notifications);
        assert_eq!(HubTab::parse("уведомления"), HubTab::Notifications);
        assert_eq!(HubTab::parse("settings"), HubTab::Settings);
        assert_eq!(HubTab::parse("control"), HubTab::Settings);
        assert_eq!(HubTab::parse("panel"), HubTab::Settings);
        assert_eq!(HubTab::parse("панель"), HubTab::Settings);

        let mut cur = HubTab::Processes;
        for expected in 0u8..8 {
            assert_eq!(cur as u8, expected);
            assert_eq!(HubTab::from_u8(expected), cur);
            cur = cur.next(false);
        }
        assert_eq!(cur, HubTab::Processes);
        assert_eq!(HubTab::Processes.next(true), HubTab::About);
        assert_eq!(HubTab::About.next(false), HubTab::Processes);
    }

    #[test]
    fn display_cli_queue_coalesces_rapid_writes_to_latest_value() {
        let q = DisplayCliQueue::inert();
        assert!(!q.is_busy());
        for pct in [10u32, 25, 45, 70, 92] {
            q.enqueue_brightness(pct);
        }
        for s in [20u32, 40, 65] {
            q.enqueue_night(NightCliCmd::On(s));
        }
        q.enqueue_night(NightCliCmd::Off);
        assert!(q.is_busy());
        assert!(q.has_pending_brightness());
        assert!(q.has_pending_night());
        let g = q.state.0.lock().unwrap();
        assert_eq!(g.brightness, Some(92));
        assert_eq!(g.night, Some(NightCliCmd::Off));
    }

    #[test]
    fn clip_hits_to_rect_clips_partial_and_drops_offscreen_zones() {
        let vp = Rect::new(10, 100, 400, 300); // [10..410, 100..400]
        let mut hits = vec![
            // Pinned header hit before from_idx — untouched
            HitZone {
                rect: Rect::new(0, 0, 100, 40),
                action: HitAction::RefreshAll,
            },
            // Completely above viewport — dropped
            HitZone {
                rect: Rect::new(20, 40, 100, 40),
                action: HitAction::ToggleNight,
            },
            // Partially overlapping top edge — clipped to top=100
            HitZone {
                rect: Rect::new(20, 80, 100, 50),
                action: HitAction::ToggleDnd,
            },
            // Completely below viewport — dropped
            HitZone {
                rect: Rect::new(20, 410, 100, 40),
                action: HitAction::LockPc,
            },
        ];
        clip_hits_to_rect(&mut hits, 1, vp);
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].action, HitAction::RefreshAll);
        assert_eq!(hits[1].action, HitAction::ToggleDnd);
        assert_eq!(hits[1].rect.top, 100);
        assert_eq!(hits[1].rect.bottom, 130);
    }

    #[test]
    fn classic_applets_resolve_strictly_inside_system32() {
        let all = [
            ClassicApplet::Ncpa,
            ClassicApplet::Mmsys,
            ClassicApplet::PerfmonRel,
            ClassicApplet::DevMgmt,
            ClassicApplet::DevicesPrinters,
            ClassicApplet::Fonts,
        ];
        for app in all {
            let (exe, args) = classic_applet_command_spec(app);
            assert!(exe.is_absolute(), "exe must be absolute: {}", exe.display());
            let low = exe.to_string_lossy().to_ascii_lowercase();
            assert!(
                low.contains(r"\system32\"),
                "exe must resolve inside System32: {low}"
            );
            assert!(!args.is_empty());
        }
        let (mmc, args) = classic_applet_command_spec(ClassicApplet::DevMgmt);
        assert!(mmc.to_string_lossy().to_ascii_lowercase().ends_with(r"\system32\mmc.exe"));
        assert!(args[0].to_ascii_lowercase().ends_with(r"\system32\devmgmt.msc"));
    }

    #[test]
    fn wave1_launch_targets_resolve_to_tools_and_netdisk() {
        for tok in ["tools", "locksmith", "privacy", "awake", "инструменты"] {
            assert_eq!(
                parse_launch_target(tok),
                (
                    HubTab::System,
                    Some(SystemSubTab::Tools),
                    Some(tools_panel::ToolsSection::System)
                ),
                "target {tok} should open System -> Tools (System)"
            );
        }
        for tok in ["smart", "ports", "netdisk", "trim"] {
            assert_eq!(
                parse_launch_target(tok),
                (HubTab::System, Some(SystemSubTab::NetDisk), None),
                "target {tok} should open System -> NetDisk"
            );
        }
    }

    #[test]
    fn wave2_launch_flags_and_targets_resolve_to_privacy_diag_and_crashes() {
        for flag in ["--privacy-fs", "--usb", "--metadata", "--shred"] {
            let opts = parse_launch_args(&[flag.to_string()]);
            assert_eq!(opts.tab, HubTab::System, "flag {flag}");
            assert_eq!(opts.system_subtab, Some(SystemSubTab::Tools), "flag {flag}");
            assert_eq!(
                opts.tools_section,
                Some(tools_panel::ToolsSection::FsPrivacy),
                "flag {flag}"
            );
        }
        for flag in ["--diag", "--rammap", "--hosts", "--autoruns"] {
            let opts = parse_launch_args(&[flag.to_string()]);
            assert_eq!(opts.tab, HubTab::System, "flag {flag}");
            assert_eq!(opts.system_subtab, Some(SystemSubTab::Tools), "flag {flag}");
            assert_eq!(
                opts.tools_section,
                Some(tools_panel::ToolsSection::Diagnostics),
                "flag {flag}"
            );
        }
        for flag in ["--crashes", "--bsod", "--minidump"] {
            let opts = parse_launch_args(&[flag.to_string()]);
            assert_eq!(opts.tab, HubTab::System, "flag {flag}");
            assert_eq!(
                opts.system_subtab,
                Some(SystemSubTab::Crashes),
                "flag {flag}"
            );
        }
        for tok in ["crashes", "bsod", "minidump"] {
            assert_eq!(
                parse_launch_target(tok),
                (HubTab::System, Some(SystemSubTab::Crashes), None),
                "target {tok} should open System -> Crashes"
            );
        }
        for tok in ["privacy-fs", "usb", "metadata", "shred"] {
            assert_eq!(
                parse_launch_target(tok),
                (
                    HubTab::System,
                    Some(SystemSubTab::Tools),
                    Some(tools_panel::ToolsSection::FsPrivacy)
                ),
                "target {tok} should open System -> Tools (FsPrivacy)"
            );
        }
        for tok in ["diag", "rammap", "hosts", "autoruns"] {
            assert_eq!(
                parse_launch_target(tok),
                (
                    HubTab::System,
                    Some(SystemSubTab::Tools),
                    Some(tools_panel::ToolsSection::Diagnostics)
                ),
                "target {tok} should open System -> Tools (Diagnostics)"
            );
        }
    }

    #[test]
    fn wave25_container_inspection_and_volume_scrub_formatting_work() {
        for ext in ["pdf", "PDF", "docx", "xlsx", "pptx", "mp4", "mkv", "MOV"] {
            let p = std::path::PathBuf::from(format!("sample.{ext}"));
            assert!(
                is_inspectable_container_path(&p),
                "extension .{ext} should trigger inspect_file_privacy"
            );
        }
        for ext in ["jpg", "jpeg", "png", "txt", "bin"] {
            let p = std::path::PathBuf::from(format!("sample.{ext}"));
            assert!(
                !is_inspectable_container_path(&p),
                "extension .{ext} should not trigger container warning path"
            );
        }

        let rep = rustwin_vram::fs_privacy::MetadataStripReport {
            file_path: "sample.pdf".into(),
            format: "other",
            stripped_segments: 0,
            ads_removed: 2,
            bytes_before: 4096,
            bytes_after: 4096,
        };
        let insp = rustwin_vram::fs_privacy::FilePrivacyInspection {
            path: "sample.pdf".into(),
            format: "pdf",
            ads_streams: Vec::new(),
            strippable_segments: 0,
            container_warning_ru: "PDF-контейнер хранит XMP.".into(),
            container_warning_en: "PDF container retains XMP.".into(),
        };
        let ru = format_fs_file_sanitize_message(&rep, Some(&insp), Lang::Ru);
        let en = format_fs_file_sanitize_message(&rep, Some(&insp), Lang::En);
        assert!(ru.contains("[pdf]") && ru.contains("ADS: 2") && ru.contains("PDF-контейнер"));
        assert!(en.contains("[pdf]") && en.contains("ADS: 2") && en.contains("PDF container"));

        let vrep = rustwin_vram::fs_privacy::VolumePurgeReport {
            drive: "F:".into(),
            cutoff_ymd: String::new(),
            removed_items: 3,
            removed_recycle_entries: 0,
            bytes_removed: 0,
            usn_deleted: true,
            mft_slots_scrubbed: 4096,
            trim_executed: true,
            free_space_wiped: false,
            honest_note_ru: "Честное ограничение SSD FTL.".into(),
            honest_note_en: "Honest SSD FTL limitation.".into(),
        };
        let vru = format_volume_sanitize_message(&vrep, Lang::Ru);
        let ven = format_volume_sanitize_message(&vrep, Lang::En);
        assert!(
            vru.contains("F:")
                && vru.contains("MFT 4096")
                && vru.contains("USN: удалён")
                && vru.contains("TRIM: да")
                && vru.contains("SSD FTL")
        );
        assert!(
            ven.contains("F:")
                && ven.contains("MFT 4096")
                && ven.contains("USN: deleted")
                && ven.contains("TRIM: yes")
                && ven.contains("SSD FTL")
        );
    }

    #[test]
    fn apply_packs_cli_parsing_and_allowlist_filtering_work() {
        let opts = parse_launch_args(&[
            "--apply-packs".into(),
            "--packs".into(),
            "git,vs2022_bt,Evil.Pkg,git".into(),
        ]);
        assert!(opts.apply_packs);
        assert_eq!(opts.tab, HubTab::Apps);
        let merged = dream_suite::merge_allowlisted_pack_ids(&opts.pack_ids, &["onlyoffice".into()]);
        assert_eq!(merged, vec!["git", "vs2022_bt", "onlyoffice"]);

        let opts_eq = parse_launch_args(&[
            "--apply-packs".into(),
            "--packs=uv,zed".into(),
        ]);
        assert!(opts_eq.apply_packs);
        let merged_eq = dream_suite::merge_allowlisted_pack_ids(&opts_eq.pack_ids, &[]);
        assert_eq!(merged_eq, vec!["uv", "zed"]);
    }

    #[test]
    fn v22_launch_flags_and_apps_subtabs_work() {
        let chk = parse_launch_args(&["--check-updates".into()]);
        assert_eq!(chk.tab, HubTab::About);
        assert!(chk.check_updates);
        assert!(!chk.just_updated);

        let upd = parse_launch_args(&["--updated".into()]);
        assert!(upd.just_updated);
        assert!(!upd.check_updates);

        let both = parse_launch_args(&["--about".into(), "--updated".into()]);
        assert_eq!(both.tab, HubTab::About);
        assert!(both.just_updated);

        assert_eq!(AppsSubTab::default(), AppsSubTab::Modules);
        assert_ne!(AppsSubTab::Modules, AppsSubTab::CustomPlugins);
        assert_eq!(HubTab::parse("plugins"), HubTab::Apps);
        assert_eq!(HubTab::parse("модули"), HubTab::Apps);
        assert_eq!(HubTab::parse("плагины"), HubTab::Apps);

        // 48 Cyrillic characters (96 UTF-8 bytes) must stay cleanly allowed
        let cyr_48: String = "абвгдеёжзийклмнопрстуфхцчшщъыьэюяабвгдеёжзийклмн".into();
        assert_eq!(cyr_48.chars().count(), 48);
        assert!(cyr_48.len() > 48);
    }

    #[test]
    fn all_module_card_targets_are_in_real_8_exe_allowlist() {
        assert_eq!(REAL_RUSTWIN_EXES.len(), 8);
        assert_eq!(
            module_launch_target(ModuleToggleKind::Snip),
            Some(("rustwin-palette.exe", &["--snip"][..]))
        );
        let all_kinds = [
            ModuleToggleKind::Snip,
            ModuleToggleKind::Palette,
            ModuleToggleKind::Bar,
            ModuleToggleKind::Border,
            ModuleToggleKind::Pad,
            ModuleToggleKind::GpuShield,
        ];
        let mut launchable_count = 0usize;
        for kind in all_kinds {
            if let Some((exe, _args)) = module_launch_target(kind) {
                launchable_count += 1;
                assert_ne!(exe, "rustwin-snip.exe", "broken nonexistent rustwin-snip.exe must never be referenced");
                assert!(
                    REAL_RUSTWIN_EXES.contains(&exe),
                    "module target `{exe}` is not in the real 8-EXE allowlist"
                );
            }
        }
        assert_eq!(launchable_count, 4);
        assert!(REAL_RUSTWIN_EXES.contains(&"rustwin-mcp.exe"));
    }

    #[test]
    fn search_paste_helper_sanitizes_multiline_control_chars_and_enforces_limit() {
        assert_eq!(
            sanitize_search_paste("\r\n  chrome\t.exe\x00\x07  \r\nsecond_line", 48),
            "chrome .exe"
        );
        assert_eq!(sanitize_search_paste("   \r\n\t\x1b  ", 48), "");

        let mut query = "rust".to_string();
        assert!(append_sanitized_search_paste(&mut query, "win-hub\nignored", 48));
        assert_eq!(query, "rustwin-hub");

        let mut capped = "абвгд".to_string();
        let long_cyr = "еёжзийклмнопрстуфхцчшщъыьэюяабвгдеёжзийклмнопрстуфхцч";
        assert!(append_sanitized_search_paste(&mut capped, long_cyr, HUB_SEARCH_MAX_CHARS));
        assert_eq!(capped.chars().count(), HUB_SEARCH_MAX_CHARS);
        assert!(!append_sanitized_search_paste(&mut capped, "extra", HUB_SEARCH_MAX_CHARS));
    }

    #[test]
    fn plugin_consent_prompt_includes_full_untruncated_exe_args_and_both_sha256() {
        let toml_sha = "a".repeat(64);
        let exe_sha = "b".repeat(64);
        let long_exe = r"C:\Program Files\CustomTools\VeryLongDirectoryName\MyTrustedUtility.exe";
        let long_arg = "--config=C:\\ProgramData\\MyTrustedUtility\\settings-verbose-untruncated.json";
        let plugin = rustwin_vram::plugins::LocalPlugin {
            id: "my_util".into(),
            name: "My Trusted Utility".into(),
            version: "1.2.3".into(),
            category: "tools".into(),
            description: "Test plugin".into(),
            exe: std::path::PathBuf::from(long_exe),
            args: vec!["--safe".into(), long_arg.into()],
            toml_path: std::path::PathBuf::from(r"C:\DemoAppData\RustWin\plugins\my_util.toml"),
            sha256: toml_sha.clone(),
            exe_sha256: exe_sha.clone(),
            approved: false,
            invalid_reason: None,
        };
        for lang in [Lang::Ru, Lang::En] {
            let (title, body) = format_plugin_consent_prompt(&plugin, lang);
            assert!(!title.is_empty());
            assert!(body.contains(long_exe), "full exe path must not be truncated");
            assert!(body.contains("--safe"), "args must be present");
            assert!(body.contains(long_arg), "full args must not be truncated");
            assert!(body.contains(&toml_sha), "full .toml SHA-256 must be present");
            assert!(body.contains(&exe_sha), "full .exe SHA-256 must be present");
        }
    }

    #[test]
    fn anti_cheat_banner_and_demo_renders_are_clean() {
        let ru = format_anti_cheat_banner("vgc.exe", Lang::Ru);
        let en = format_anti_cheat_banner("vgc.exe", Lang::En);
        assert_eq!(ru, "Античит активен (vgc.exe): оптимизация временно на паузе");
        assert_eq!(en, "Anti-cheat active (vgc.exe): governor safely paused");

        let demo_snap = build_neutral_demo_snapshot();
        let demo_settings = build_clean_demo_settings();
        let demo_hw = build_clean_demo_hw_controls();
        let demo_priv = privacy_panel::build_demo_fs_privacy_snapshot();
        let combined = format!("{demo_snap:?} {demo_settings:?} {demo_hw:?} {demo_priv:?}")
            .to_ascii_lowercase();
        for forbidden in ["google drive", "unprotected", "administrator", "users\\"] {
            assert!(
                !combined.contains(forbidden),
                "demo render state must never contain `{forbidden}`"
            );
        }
    }

    #[test]
    fn three_way_look_mode_parses_manifest_ping_json_and_non_overlapping_buttons() {
        assert_eq!(parse_look_mode_3way_manifest(""), "classic");
        assert_eq!(parse_look_mode_3way_manifest("look_mode = \"classic\"\n"), "classic");
        assert_eq!(parse_look_mode_3way_manifest("look_mode = \"hybrid\"\n"), "hybrid");
        assert_eq!(parse_look_mode_3way_manifest("look_mode = \"win+all\"\n"), "hybrid");
        assert_eq!(parse_look_mode_3way_manifest("look_mode = \"full\"\n"), "full");
        // Section-scoped look_mode must never override root-level setting
        assert_eq!(
            parse_look_mode_3way_manifest("look_mode = \"hybrid\"\n[nested]\nlook_mode = \"full\"\n"),
            "hybrid"
        );
        // Legacy fallback without explicit look_mode
        assert_eq!(
            parse_look_mode_3way_manifest("active_border = true\nstage_a_floating_wings = true\n"),
            "full"
        );
        assert_eq!(
            parse_look_mode_3way_manifest("active_border = false\nstage_a_floating_wings = true\n"),
            "classic"
        );

        // Daemon ping JSON parsing
        assert_eq!(
            parse_look_mode_3way_ping_json(r#"{"ok":true,"pong":true,"look_mode":"hybrid"}"#).as_deref(),
            Some("hybrid")
        );
        assert_eq!(
            parse_look_mode_3way_ping_json(r#"{"ok":true,"pong":true,"look_mode":"classic"}"#).as_deref(),
            Some("classic")
        );
        assert_eq!(
            parse_look_mode_3way_ping_json(r#"{"ok":true,"pong":true,"look_mode":"full"}"#).as_deref(),
            Some("full")
        );
        assert_eq!(
            parse_look_mode_3way_ping_json(r#"{"ok":true,"pong":true,"look_mode":"unknown"}"#),
            None
        );

        // 3-way buttons must NEVER overlap or overflow card bounds across widths & DPIs
        for (card_w, dpi) in [(410, 96u32), (552, 96), (720, 144), (1240, 216)] {
            let ip = dip_px(dpi, 14);
            let gap = dip_px(dpi, 6);
            let h = dip_px(dpi, 66);
            let card = Rect::new(20, 100, card_w, dip_px(dpi, 292));
            let rects = compute_look_button_rects(card, ip, card.top + dip_px(dpi, 37), gap, h);
            assert!(rects[0].left >= card.left + ip);
            assert!(rects[0].right + gap <= rects[1].left);
            assert!(rects[1].right + gap <= rects[2].left);
            assert!(rects[2].right <= card.right - ip);
            for r in rects {
                assert!(r.width() >= 48, "button too narrow at card_w={card_w}, dpi={dpi}");
                assert_eq!(r.height(), h);
            }
        }
    }

    #[test]
    fn quick_win_theme_toggle_roundtrips_solar_forge_and_nebula_glass() {
        // SolarForge -> System -> SolarForge
        let mut last = UiTheme::SolarForge;
        let t1 = compute_quick_win_theme_toggle(UiTheme::SolarForge, &mut last);
        assert_eq!(t1, UiTheme::System);
        assert_eq!(last, UiTheme::SolarForge);
        let t2 = compute_quick_win_theme_toggle(t1, &mut last);
        assert_eq!(t2, UiTheme::SolarForge);
        assert_eq!(last, UiTheme::SolarForge);

        // NebulaGlass -> System -> NebulaGlass
        let mut last_nebula = UiTheme::SolarForge;
        let n1 = compute_quick_win_theme_toggle(UiTheme::NebulaGlass, &mut last_nebula);
        assert_eq!(n1, UiTheme::System);
        assert_eq!(last_nebula, UiTheme::NebulaGlass);
        let n2 = compute_quick_win_theme_toggle(n1, &mut last_nebula);
        assert_eq!(n2, UiTheme::NebulaGlass);
        assert_eq!(last_nebula, UiTheme::NebulaGlass);

        // Defensive guard: if last_rustwin_theme somehow equals System, falls back to SolarForge
        let mut corrupt_last = UiTheme::System;
        let recovered = compute_quick_win_theme_toggle(UiTheme::System, &mut corrupt_last);
        assert_eq!(recovered, UiTheme::SolarForge);
        assert_eq!(corrupt_last, UiTheme::SolarForge);

        // Full-system `rustwin.exe look` arg mapping + header labels & dynamic tooltips
        assert_eq!(quick_win_theme_look_arg(UiTheme::System), "classic");
        assert_eq!(quick_win_theme_look_arg(UiTheme::SolarForge), "full");
        assert_eq!(quick_win_theme_look_arg(UiTheme::NebulaGlass), "full");
        assert_eq!(quick_win_theme_look_arg(UiTheme::DaylightStudio), "full");

        assert_eq!(quick_win_theme_button_label(false, Lang::Ru), "Тема: Обычная Win");
        assert_eq!(quick_win_theme_button_label(false, Lang::En), "Windows Look");
        assert_eq!(quick_win_theme_button_label(true, Lang::Ru), "Тема: RustWin");
        assert_eq!(quick_win_theme_button_label(true, Lang::En), "RustWin Look");

        for is_win in [false, true] {
            for lang in [Lang::Ru, Lang::En] {
                let (tt, tb) = quick_win_theme_tooltip_copy(is_win, lang);
                assert!(!tt.is_empty() && !tb.is_empty());
            }
        }

        // Authentic Windows 11/10 Fluent 6px card / 4px control geometry in System mode
        assert_eq!(card_radius_dip(UiTheme::System, 12), 6);
        assert_eq!(card_radius_dip(UiTheme::System, 10), 6);
        assert_eq!(card_radius_dip(UiTheme::System, 8), 4);
        assert_eq!(card_radius_dip(UiTheme::System, 3), 3);
        assert_eq!(card_radius_dip(UiTheme::SolarForge, 10), 10);
        assert_eq!(card_radius_dip(UiTheme::SolarForge, 8), 8);

        // All 6 classic Windows Shell stock icons must load cleanly and drop without leaking
        let icons = WinStockIcons::load();
        for kind in [
            WinStockKind::DesktopPc,
            WinStockKind::Application,
            WinStockKind::Audio,
            WinStockKind::Shield,
            WinStockKind::DriveFixed,
            WinStockKind::DriveRemove,
        ] {
            assert_ne!(icons.handle(kind), 0, "expected valid shell32 stock HICON");
        }
    }

    #[test]
    fn header_updates_rechecks_from_up_to_date_and_blocks_only_active_ops() {
        assert!(should_recheck_updates_from_header(&about::UpdateUiState::Idle));
        assert!(should_recheck_updates_from_header(
            &about::UpdateUiState::UpToDate {
                latest: "v2.3.1".into()
            }
        ));
        assert!(should_recheck_updates_from_header(
            &about::UpdateUiState::Error("timeout".into())
        ));
        assert!(should_recheck_updates_from_header(
            &about::UpdateUiState::Launched {
                tag: "v2.4.0".into(),
                sha256_short: "abcdef123456".into(),
            }
        ));
        assert!(!should_recheck_updates_from_header(&about::UpdateUiState::Checking));
        assert!(!should_recheck_updates_from_header(
            &about::UpdateUiState::Downloading {
                done: 100,
                total: 1000,
                stage: "Downloading...".into(),
            }
        ));
    }

    #[test]
    fn all_14_builtin_modules_and_8_core_tools_are_complete_and_allowlisted() {
        let ms = RustWinModulesState::default();
        for lang in [Lang::Ru, Lang::En] {
            let cards = build_builtin_module_cards(&ms, true, lang);
            assert_eq!(cards.len(), BUILTIN_MODULES_COUNT);
            assert_eq!(cards.len(), 14);
            for card in &cards {
                assert!(!card.title.trim().is_empty());
                assert!(!card.desc.trim().is_empty());
                assert!(!card.shortcut.trim().is_empty());
                assert!((1..=5).contains(&card.rating), "invalid rating for {}", card.title);
                assert!(!module_recommendation_label(card.rating, lang).is_empty());
                if let ModControl::Toggle(_, _, Some((_, HitAction::LaunchModuleApp(exe, _))))
                | ModControl::ActionOnly(_, _, _, HitAction::LaunchModuleApp(exe, _)) = &card.ctrl
                {
                    assert!(
                        REAL_RUSTWIN_EXES.contains(exe),
                        "module launch target `{exe}` must stay inside REAL_RUSTWIN_EXES"
                    );
                }
            }
        }

        // All 8 built-in core tools showcased in Custom Plugins & pinned in Installed
        assert_eq!(CORE_RUSTWIN_TOOLS.len(), 8);
        for spec in &CORE_RUSTWIN_TOOLS {
            assert!(!spec.name_ru.trim().is_empty() && !spec.name_en.trim().is_empty());
            assert!(!spec.desc_ru.trim().is_empty() && !spec.desc_en.trim().is_empty());
            assert!(
                REAL_RUSTWIN_EXES.contains(&spec.exe),
                "core tool `{}` binary `{}` must be in REAL_RUSTWIN_EXES",
                spec.id,
                spec.exe
            );
            if let HitAction::LaunchModuleApp(exe, _) = core_tool_action(spec) {
                assert!(REAL_RUSTWIN_EXES.contains(&exe));
            }
        }

        // Incumbent-aware pack defaults: MS Office owners must NOT have ONLYOFFICE auto-selected
        let installed: HashSet<&'static str> = HashSet::new();
        let no_inc = rustwin_vram::suite_catalog::PaidIncumbents::default();
        let (ids_without_office, _) =
            smart_remaining_pack_defaults(dream_suite::SuitePack::Office, &installed, &no_inc);
        assert!(ids_without_office.contains(&"onlyoffice"));

        let with_office = rustwin_vram::suite_catalog::PaidIncumbents {
            has_ms_office: true,
            ..Default::default()
        };
        let (ids_with_office, _) =
            smart_remaining_pack_defaults(dream_suite::SuitePack::Office, &installed, &with_office);
        assert!(
            !ids_with_office.contains(&"onlyoffice"),
            "ONLYOFFICE must not be auto-checked when Microsoft Office is installed"
        );
    }

    #[test]
    fn shutdown_messages_doctor_cards_and_ipc_array_parser_invariants() {
        assert_eq!(WM_QUERYENDSESSION, 0x0011);
        assert_eq!(WM_ENDSESSION, 0x0016);
        // Every DoctorCardId::ALL variant has non-empty RU/EN fallback titles (zero index panics)
        assert!(rustwin_vram::doctor::DoctorCardId::ALL.len() >= 8);
        for &id in rustwin_vram::doctor::DoctorCardId::ALL {
            assert!(!doctor_card_fallback_title(id, Lang::Ru).is_empty());
            assert!(!doctor_card_fallback_title(id, Lang::En).is_empty());
        }
        // IPC string array parser handles escapes, spaces, empty arrays, and missing keys
        let sample = r#"{"ok":true,"actions_taken":["Reset \"FilterKeys\"","Restarted ctfmon"],"backup_paths":[]}"#;
        assert_eq!(
            parse_ipc_str_array(sample, "actions_taken"),
            vec!["Reset \"FilterKeys\"".to_string(), "Restarted ctfmon".to_string()]
        );
        assert!(parse_ipc_str_array(sample, "backup_paths").is_empty());
        assert!(parse_ipc_str_array(sample, "missing").is_empty());
        assert!(parse_ipc_str_array(r#"{"actions_taken":["unterminated"#, "actions_taken").len() == 1);
    }

    #[test]
    fn doctor_repair_routing_keeps_wsl_gaming_local_and_never_duplicates_after_write() {
        use rustwin_vram::doctor::DoctorCardId;
        use rustwin_vram::ipc::PipeClientError;

        assert!(doctor_card_runs_in_caller(DoctorCardId::WslVmmem, false));
        assert!(doctor_card_runs_in_caller(DoctorCardId::GamingFocus, false));
        assert!(doctor_card_runs_in_caller(DoctorCardId::KeyboardInput, false));
        assert!(!doctor_card_runs_in_caller(DoctorCardId::KeyboardInput, true));
        assert!(!doctor_card_runs_in_caller(DoctorCardId::StoreWinGet, true));
        assert!(!doctor_card_runs_in_caller(DoctorCardId::WindowsUpdate, true));
        assert!(!doctor_card_runs_in_caller(DoctorCardId::AudioBtSpooler, true));
        assert!(!doctor_card_runs_in_caller(DoctorCardId::NetworkDnsSmb, false));
        assert!(!doctor_card_runs_in_caller(DoctorCardId::GpuWarpRam, false));

        // AfterWrite (daemon already received request) MUST NEVER launch UAC fallback!
        assert!(matches!(
            classify_doctor_ipc_result(
                DoctorCardId::WindowsUpdate,
                true,
                Lang::En,
                Err(PipeClientError::AfterWrite("IPC read timed out".into())),
            ),
            DoctorIpcDecision::PendingInDaemon
        ));

        // Offline / run_in_caller / unauthorized_caller allow fallback to UAC (admin) or Local (non-admin)
        assert!(matches!(
            classify_doctor_ipc_result(
                DoctorCardId::WindowsUpdate,
                true,
                Lang::En,
                Err(PipeClientError::Offline("offline".into())),
            ),
            DoctorIpcDecision::FallbackUac
        ));
        assert!(matches!(
            classify_doctor_ipc_result(
                DoctorCardId::NetworkDnsSmb,
                false,
                Lang::En,
                Err(PipeClientError::Offline("offline".into())),
            ),
            DoctorIpcDecision::FallbackLocal
        ));
        assert!(matches!(
            classify_doctor_ipc_result(
                DoctorCardId::StoreWinGet,
                true,
                Lang::En,
                Ok(r#"{"ok":false,"error":"unauthorized_caller"}"#.into()),
            ),
            DoctorIpcDecision::FallbackUac
        ));
        assert!(matches!(
            classify_doctor_ipc_result(
                DoctorCardId::GpuWarpRam,
                false,
                Lang::En,
                Ok(r#"{"ok":false,"error":"run_in_caller"}"#.into()),
            ),
            DoctorIpcDecision::FallbackLocal
        ));

        // Real daemon repair error must NOT re-run via UAC
        let err_dec = classify_doctor_ipc_result(
            DoctorCardId::StoreWinGet,
            true,
            Lang::En,
            Ok(r#"{"ok":false,"card_id":"store_winget","error":"wsreset failed"}"#.into()),
        );
        assert!(matches!(
            err_dec,
            DoctorIpcDecision::Completed(ref r) if !r.ok && r.message == "wsreset failed"
        ));

        // Reboot IPC: AfterWrite must NEVER double-invoke reboot; Ok/AfterWrite give honest message
        let rb_ok = classify_reboot_ipc_result(Lang::En, Ok(r#"{"ok":true,"message":"ok"}"#.into()));
        assert!(matches!(
            rb_ok,
            RebootIpcDecision::Requested(ref m) if m.contains("blocking shutdown")
        ));
        let rb_timeout = classify_reboot_ipc_result(
            Lang::En,
            Err(PipeClientError::AfterWrite("read timeout".into())),
        );
        assert!(matches!(rb_timeout, RebootIpcDecision::Requested(_)));
        assert_eq!(
            classify_reboot_ipc_result(Lang::En, Err(PipeClientError::Offline("offline".into()))),
            RebootIpcDecision::FallbackLocal
        );
        assert_eq!(
            classify_reboot_ipc_result(
                Lang::En,
                Ok(r#"{"ok":false,"error":"unauthorized_caller"}"#.into())
            ),
            RebootIpcDecision::FallbackLocal
        );
        assert!(matches!(
            classify_reboot_ipc_result(
                Lang::En,
                Ok(r#"{"ok":false,"error":"confirm:true required"}"#.into())
            ),
            RebootIpcDecision::Error(_)
        ));
    }
}
