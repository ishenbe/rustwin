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
mod gdi;
mod i18n;
mod icons;
mod notifs;
mod onboarding;
mod subsystems;
mod theme;

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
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
    ProcItem, SettingsState, SortCol, StartupRow, SystemSnapshot, TelemetryHistory,
    collect_startup_rows, copy_text_to_clipboard, delete_hkcu_startup_row,
    ensure_rustwind_running, is_onboarding_needed, is_protected_process, kill_process_safe,
    kill_process_tree, lock_workstation, mark_onboarding_done, open_file_location,
    open_folder_path, open_nvidia_app, open_shell_target, read_settings_snapshot,
    relaunch_as_admin, run_cli_bg, run_cli_bg_checked, run_new_task, save_hotkeys_profile,
    set_process_priority_class, to_wide_nul, toggle_process_eco, toggle_startup_row,
};
use gdi::{
    GdiSurface, PixelCanvas, Rect, draw_clipped_table_header, draw_round_box, draw_scrollbar,
    draw_speaker_glyph, draw_text, draw_top_specular, fill_solid, measure_text_width,
};
use i18n::{Lang, ProcPriority, format_kb_bilingual, format_size_bilingual, tr};
use icons::IconCache;
use theme::{
    FontPair, Palette, UiTheme, contrasting_ink, load_private_fonts, persist_hub_theme,
    read_active_theme, refresh_windows_dwm_accent,
};

const HUB_CLASS_NAME: &str = "RustWinHubWndClass";
const HUB_COPYDATA_MAGIC: usize = 0x5257_4855; // "RWHU"

const WM_DESTROY: u32 = 0x0002;
const WM_SIZE: u32 = 0x0005;
const WM_PAINT: u32 = 0x000F;
const WM_ERASEBKGND: u32 = 0x0014;
const WM_SETTINGCHANGE: u32 = 0x001A;
const WM_SETCURSOR: u32 = 0x0020;
const WM_GETMINMAXINFO: u32 = 0x0024;
const SIZE_MINIMIZED: usize = 1;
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

const WS_OVERLAPPEDWINDOW: u32 = 0x00CF_0000;
const WS_VISIBLE: u32 = 0x1000_0000;
const WS_CLIPCHILDREN: u32 = 0x0200_0000;
const CS_HREDRAW: u32 = 0x0002;
const CS_VREDRAW: u32 = 0x0001;
const SW_RESTORE: i32 = 9;
const SW_SHOW: i32 = 5;
const IDC_ARROW: usize = 32512;
const IDC_HAND: usize = 32649;
const IMAGE_ICON: u32 = 1;
const LR_LOADFROMFILE: u32 = 0x0010;
const LR_DEFAULTSIZE: u32 = 0x0040;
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
    fn GetDpiForWindow(hwnd: isize) -> u32;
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
            "apps" | "programs" | "uninstall" | "appwiz" | "программы" => Self::Apps,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SystemSubTab {
    Overview,
    Services,
    Tasks,
    Crashes,
}

#[derive(Debug, Clone)]
enum ConfirmAction {
    KillProc { pid: u32, name: String, tree: bool },
    DeleteStartup { id: String, name: String },
    UninstallApp { name: String, cmd: String },
    MutateService { name: String, display_name: String, op: subsystems::ServiceOp },
    MutateTask { path: String, name: String, enable: bool },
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
    SetTheme(UiTheme),
    SetHotkeyProfile(&'static str),
    OpenOnboarding,
    FinishOnboardingApply,
    FinishOnboardingStock,
    PurgeStandby,
    LockPc,
    OpenRecovery,
    OpenDataDir,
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
    startup: Vec<StartupRow>,
    paused: AtomicBool,
    stop: AtomicBool,
    force_refresh: AtomicBool,
    active_tab: AtomicU8,
    minimized: AtomicBool,
    entered_settings: AtomicBool,
}

struct LaunchOptions {
    tab: HubTab,
    lang_override: Option<Lang>,
    theme_override: Option<UiTheme>,
    force_onboarding: bool,
}

struct HubApp {
    hwnd: isize,
    dpi: u32,
    width: i32,
    height: i32,
    fonts_pair: FontPair,
    surface: GdiSurface,
    icon_cache: IconCache,
    lang: Lang,
    theme: UiTheme,
    theme_locked: bool,
    onboarding_active: bool,
    tab: HubTab,
    sort_col: SortCol,
    sort_asc: bool,
    tree_view: bool,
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
    audio_scroll: usize,
    about_scroll: usize,
    settings_scroll: i32,
    settings_max_scroll: i32,
    system_scroll: i32,
    system_max_scroll: i32,
    paint_clip: Option<Rect>,
    display_cli: DisplayCliQueue,
    display_cli_error: Option<String>,
    hover_pt: (i32, i32),
    hovered_hit: Option<usize>,
    tracking_mouse: bool,
    dragging_slider: Option<(SliderKind, Rect)>,
    last_slider_apply: Instant,
    toast_msg: String,
    toast_is_err: bool,
    toast_until: Option<Instant>,
    hits: Vec<HitZone>,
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
    hz_seq: u64,
    apps: Vec<apps::InstalledApp>,
    apps_loading: bool,
    apps_loaded: bool,
    apps_search: String,
    apps_sort: AppSortCol,
    apps_sort_asc: bool,
    selected_app_id: Option<String>,
    apps_scroll: usize,
    last_apps_vis_rows: usize,
    apps_bg: Arc<Mutex<Option<Vec<apps::InstalledApp>>>>,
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
    hw_controls: subsystems::HardwareControlsSnapshot,
    hw_controls_loading: bool,
    hw_controls_bg: Arc<Mutex<Option<subsystems::HardwareControlsSnapshot>>>,
    subsystem_mutation_result: Arc<Mutex<Option<(String, bool, usize)>>>,
}

impl HubApp {
    fn dip(&self, v: i32) -> i32 {
        (v as i64 * self.dpi as i64 / 96) as i32
    }

    fn set_toast(&mut self, msg: impl Into<String>, is_err: bool) {
        self.toast_msg = msg.into();
        self.toast_is_err = is_err;
        self.toast_until = Some(Instant::now() + Duration::from_secs(4));
    }

    fn apply_dwm_chrome(&self) {
        let dark: i32 = i32::from(self.theme.is_dark());
        let p = self.theme.palette();
        unsafe {
            let _ = DwmSetWindowAttribute(
                self.hwnd,
                DWMWA_USE_IMMERSIVE_DARK_MODE,
                (&raw const dark).cast(),
                size_of::<i32>() as u32,
            );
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
                if let Ok(mut g) = slot.lock() {
                    *g = Some(list);
                }
                unsafe {
                    let _ = PostMessageW(hwnd, WM_APP_APPS_DONE, 0, 0);
                }
            });
    }

    fn start_notifs_scan_bg(&mut self) {
        if self.hwnd == 0 {
            return;
        }
        self.notifs_loading = true;
        self.notif_queue.enqueue(notifs::NotifJobKind::Refresh);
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
        let hwnd = self.hwnd;
        let _ = std::thread::Builder::new()
            .name("rustwin-hub-events-scan".into())
            .spawn(move || {
                let list = subsystems::collect_crash_events();
                if let Ok(mut g) = slot.lock() {
                    *g = Some(list);
                }
                unsafe {
                    let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_DONE, 3, 0);
                }
            });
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

    fn toggle_unified_dnd(&mut self) {
        let next_dnd = !self.settings.dnd_on;
        self.settings.dnd_on = next_dnd;
        self.notifs.banners_enabled = !next_dnd;
        if let Ok(mut g) = self.shared.lock() {
            g.settings.dnd_on = next_dnd;
        }
        self.notif_queue
            .enqueue(notifs::NotifJobKind::SetUnifiedDnd(next_dnd));
        self.set_toast(
            if next_dnd {
                tr(self.lang, "Не беспокоить (DND) ВКЛ", "Do Not Disturb (DND) ON")
            } else {
                tr(self.lang, "Не беспокоить (DND) ВЫКЛ", "Do Not Disturb (DND) OFF")
            },
            false,
        );
    }

    fn selected_app_row(&self) -> Option<&apps::InstalledApp> {
        let id = self.selected_app_id.as_deref()?;
        self.apps.iter().find(|a| a.stable_id() == id)
    }

    fn selected_startup_row(&self) -> Option<&StartupRow> {
        let id = self.selected_startup_id.as_deref()?;
        self.startup.iter().find(|r| r.stable_id() == id)
    }

    fn filtered_apps_indices(&self) -> Vec<usize> {
        let q = self.apps_search.trim().to_lowercase();
        let mut ids: Vec<usize> = self
            .apps
            .iter()
            .enumerate()
            .filter_map(|(i, a)| {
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
        if let Ok(g) = self.shared.lock() {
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
                self.settings = g.settings.clone();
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
            self.startup = g.startup.clone();
        }
        if !self.theme_locked {
            let next = read_active_theme();
            if next != self.theme {
                self.theme = next;
                self.apply_dwm_chrome();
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
            CTX_ST_TOGGLE => match toggle_startup_row(row, lang) {
                Ok(m) => {
                    self.set_toast(m, false);
                    self.startup = collect_startup_rows();
                }
                Err(e) => self.set_toast(e, true),
            },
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
                    }
                    Err(e) => self.set_toast(e, true),
                }
            }
            ConfirmAction::DeleteStartup { id, .. } => {
                if let Some(row) = self.startup.iter().find(|r| r.stable_id() == id).cloned() {
                    match delete_hkcu_startup_row(&row, self.lang) {
                        Ok(m) => {
                            self.set_toast(m, false);
                            self.startup = collect_startup_rows();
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
                            *g = Some((msg, is_err, 1));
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
                            *g = Some((msg, is_err, 2));
                        }
                        if hwnd != 0 {
                            unsafe {
                                let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_MUTATION_DONE, 0, 0);
                            }
                        }
                    });
                self.set_toast(tr(self.lang, "Изменение задачи планировщика...", "Updating scheduled task..."), false);
            }
        }
    }

    fn trigger_action(&mut self, action: HitAction) {
        match action {
            HitAction::Tab(t) => {
                self.onboarding_active = false;
                self.tab = t;
                self.run_bar_active = false;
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
                    self.startup = collect_startup_rows();
                }
                if t == HubTab::Apps && !self.apps_loaded && !self.apps_loading {
                    self.start_apps_scan_bg();
                }
                if t == HubTab::Notifications && !self.notifs_loaded && !self.notifs_loading {
                    self.start_notifs_scan_bg();
                }
                if t == HubTab::Settings && !self.hw_controls.loaded && !self.hw_controls_loading {
                    self.start_hw_controls_scan_bg();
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
                        SystemSubTab::Overview => {}
                        SystemSubTab::Services if !self.services_loaded && !self.services_loading => {
                            self.start_services_scan_bg();
                        }
                        SystemSubTab::Tasks if !self.tasks_loaded && !self.tasks_loading => {
                            self.start_tasks_scan_bg();
                        }
                        SystemSubTab::Crashes if !self.events_loaded && !self.events_loading => {
                            self.start_events_scan_bg();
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
                self.set_toast(
                    format!("{} → {}", tr(self.lang, "Режим ОС", "OS Mode"), m.to_uppercase()),
                    false,
                );
            }
            HitAction::SetTheme(t) => {
                self.theme = t;
                self.theme_locked = false;
                persist_hub_theme(t);
                self.apply_dwm_chrome();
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
                ensure_rustwind_running();
                let hwnd = self.hwnd;
                run_cli_bg_checked(vec!["mode".into(), "workstation".into()], move |ok| {
                    if !ok {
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
                match rustwin_vram::ipc::send_request("{\"cmd\":\"basis.purge_standby\"}", 1200) {
                    Ok(j) if j.contains("\"ok\":true") => {
                        let mb = rustwin_vram::ipc::ipc_get_u64(&j, "freed_mib").unwrap_or(0);
                        self.set_toast(
                            format!(
                                "{}: +{mb} MiB",
                                tr(self.lang, "Standby RAM очищен", "Standby RAM purged")
                            ),
                            false,
                        );
                    }
                    Ok(j) => {
                        let err = rustwin_vram::ipc::ipc_get_str(&j, "error").unwrap_or_else(|| {
                            tr(self.lang, "ограничение частоты (60 с)", "cooldown active (60s)")
                                .into()
                        });
                        self.set_toast(err, true);
                    }
                    Err(e) => self.set_toast(e, true),
                }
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
            HitAction::SelectStartup(id) => {
                self.selected_startup_id = Some(id);
                self.confirm = None;
            }
            HitAction::ToggleStartupSelected => {
                if let Some(row) = self.selected_startup_row().cloned() {
                    match toggle_startup_row(&row, self.lang) {
                        Ok(m) => {
                            self.set_toast(m, false);
                            self.startup = collect_startup_rows();
                        }
                        Err(e) => self.set_toast(e, true),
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
                if let Some(app) = self.selected_app_row().cloned() {
                    if let Some(cmd) = apps::best_uninstall_cmd(&app).map(ToString::to_string) {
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
                if let Some(app) = self.selected_app_row().cloned() {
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
                if let Some(app) = self.selected_app_row().cloned() {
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
                self.startup = collect_startup_rows();
                if self.tab == HubTab::Apps {
                    self.start_apps_scan_bg();
                } else if self.tab == HubTab::Notifications {
                    self.start_notifs_scan_bg();
                } else if self.tab == HubTab::Settings {
                    self.start_hw_controls_scan_bg();
                } else if self.tab == HubTab::System {
                    match self.system_subtab {
                        SystemSubTab::Overview => self.start_cache_scan_bg(),
                        SystemSubTab::Services => self.start_services_scan_bg(),
                        SystemSubTab::Tasks => self.start_tasks_scan_bg(),
                        SystemSubTab::Crashes => self.start_events_scan_bg(),
                    }
                }
                if let Ok(g) = self.shared.lock() {
                    g.force_refresh.store(true, Ordering::Release);
                }
                self.set_toast(tr(self.lang, "Данные обновлены", "Data refreshed"), false);
            }
            HitAction::SystemSubTab(sub) => {
                self.system_subtab = sub;
                self.confirm = None;
                match sub {
                    SystemSubTab::Overview => {}
                    SystemSubTab::Services if !self.services_loaded && !self.services_loading => {
                        self.start_services_scan_bg();
                    }
                    SystemSubTab::Tasks if !self.tasks_loaded && !self.tasks_loading => {
                        self.start_tasks_scan_bg();
                    }
                    SystemSubTab::Crashes if !self.events_loaded && !self.events_loading => {
                        self.start_events_scan_bg();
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
                                    *g = Some((msg, is_err, 1));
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
                            *g = Some((msg, is_err, 4));
                        }
                        if hwnd != 0 {
                            unsafe {
                                let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_MUTATION_DONE, 0, 0);
                            }
                        }
                    });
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
                            *g = Some((msg, is_err, 4));
                        }
                        if hwnd != 0 {
                            unsafe {
                                let _ = PostMessageW(hwnd, WM_APP_SUBSYSTEM_MUTATION_DONE, 0, 0);
                            }
                        }
                    });
                self.set_toast(
                    format!("{} → {}...", tr(self.lang, "Применение DNS", "Applying DNS"), preset.label()),
                    false,
                );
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

        // 1. Seamless Header Bar with real brand icon + wordmark + 8 DPI-adaptive underline tabs
        let hdr_h = self.dip(54);
        fill_solid(mem_dc, Rect::new(0, 0, w, hdr_h), p.surface);
        fill_solid(mem_dc, Rect::new(0, hdr_h - 1, w, 1), p.border);

        let pad = self.dip(14);
        let ico_sz = self.dip(22).max(16);
        if !self
            .icon_cache
            .draw_brand_icon(mem_dc, pad, (hdr_h - ico_sz) / 2, ico_sz)
        {
            let dot = Rect::new(pad + self.dip(4), (hdr_h - self.dip(10)) / 2, self.dip(10), self.dip(10));
            draw_round_box(mem_dc, dot, p.accent, p.accent, self.dip(10));
        }
        let brand_w = (measure_text_width(mem_dc, f_brand, "RUSTWIN") + self.dip(8)).max(self.dip(86));
        let brand_x = pad + ico_sz + self.dip(8);
        draw_text(
            mem_dc,
            f_brand,
            p.text,
            "RUSTWIN",
            Rect::new(brand_x, 0, brand_w, hdr_h),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );

        // Right-side [RU|EN] toggle pill reserved first so 8 tabs NEVER overlap it at any DPI!
        let lang_w = self.dip(44);
        let lang_rc = Rect::new(w - pad - lang_w, (hdr_h - self.dip(28)) / 2, lang_w, self.dip(28));

        let tabs = [
            (HubTab::Processes, tr(self.lang, "Процессы", "Processes")),
            (HubTab::Apps, tr(self.lang, "Программы", "Apps")),
            (HubTab::Notifications, tr(self.lang, "Уведомления", "Notifs")),
            (HubTab::Audio, tr(self.lang, "Звук", "Audio")),
            (HubTab::Settings, tr(self.lang, "Панель", "Control")),
            (HubTab::Startup, tr(self.lang, "Автозагрузка", "Startup")),
            (HubTab::System, tr(self.lang, "Система", "System")),
            (HubTab::About, tr(self.lang, "Справка", "About")),
        ];
        let mut tx = brand_x + brand_w + self.dip(10);
        let avail_tabs_w = (lang_rc.left - self.dip(8) - tx).max(self.dip(360));
        let tab_gap = self.dip(3);
        let sum_sub: i32 = tabs
            .iter()
            .map(|(_, lbl)| measure_text_width(mem_dc, f_sub, lbl))
            .sum();
        let tab_font = if sum_sub + (tabs.len() as i32) * self.dip(14) + ((tabs.len() as i32) - 1) * tab_gap <= avail_tabs_w {
            f_sub
        } else {
            f_small
        };
        let label_ws: [i32; 8] = tabs.map(|(_, lbl)| measure_text_width(mem_dc, tab_font, lbl));
        let sum_lbl: i32 = label_ws.iter().sum();
        let max_pad_total = ((avail_tabs_w - sum_lbl - ((tabs.len() as i32) - 1) * tab_gap)
            / tabs.len() as i32)
            .clamp(self.dip(6), self.dip(20));

        let ty = self.dip(8);
        let th = hdr_h - self.dip(12);
        for (idx, (t, lbl)) in tabs.into_iter().enumerate() {
            let tw = (label_ws[idx] + max_pad_total).max(self.dip(44));
            let rc = Rect::new(tx, ty, tw, th);
            let active = !self.onboarding_active && self.tab == t;
            let hovered = rc.contains(self.hover_pt.0, self.hover_pt.1);
            if hovered && !active {
                draw_round_box(
                    mem_dc,
                    Rect::new(rc.left, rc.top + self.dip(2), rc.width(), rc.height() - self.dip(6)),
                    p.hover,
                    p.hover,
                    self.dip(7),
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
                // Crisp 3px bottom accent bar (Linear/Win11 tab indicator)
                let ind_w = (rc.width() - self.dip(12)).max(self.dip(20));
                let ind_x = rc.left + (rc.width() - ind_w) / 2;
                let ind_h = self.dip(3).max(2);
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

        let status_txt = if let Some(ref sn) = self.snap {
            let temp_s = sn
                .gpu_temp_c
                .map_or_else(String::new, |t| format!(" · {t}°C"));
            format!(
                "{} · {:.2} ms{temp_s} · 0 VRAM",
                self.settings.os_mode.to_uppercase(),
                sn.timer_ms
            )
        } else {
            tr(self.lang, "Загрузка телеметрии...", "Loading telemetry...").into()
        };
        let st_w = (measure_text_width(mem_dc, f_mono_s, &status_txt) + self.dip(20))
            .clamp(self.dip(180), self.dip(264));
        if lang_rc.left - tx > st_w + self.dip(12) {
            let st_rc = Rect::new(
                lang_rc.left - self.dip(8) - st_w,
                (hdr_h - self.dip(28)) / 2,
                st_w,
                self.dip(28),
            );
            draw_round_box(mem_dc, st_rc, p.track, p.border, self.dip(8));
            draw_text(
                mem_dc,
                f_mono_s,
                p.cyan,
                &status_txt,
                st_rc,
                DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
        }

        // Content area
        let footer_h = self.dip(28);
        let content = Rect::new(
            pad,
            hdr_h + self.dip(12),
            (w - pad * 2).max(200),
            (h - hdr_h - footer_h - self.dip(20)).max(200),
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
                    self.paint_apps(mem_dc, content, &p, f_title, f_sub, f_body, f_small, f_mono, f_mono_s)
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
                HubTab::System => self.paint_system(mem_dc, content, &p, f_sub, f_body, f_small, f_mono_s),
                HubTab::About => {
                    let ipc_online = self.snap.as_ref().is_some_and(|s| s.ipc_online);
                    let mut ac = about::AboutCtx {
                        hdc: mem_dc,
                        area: content,
                        p: &p,
                        dpi: self.dpi,
                        lang: self.lang,
                        ipc_online,
                        settings: &self.settings,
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

        for (i, card) in kpis.iter().enumerate() {
            let KpiSpec { lbl, val_main, val_unit, sub, pct, col, spark } = card;
            let cx = area.left + (card_w + gap) * i as i32;
            let rc = Rect::new(cx, area.top, card_w, kpi_h);
            draw_round_box(
                hdc,
                rc,
                p.surface,
                if *pct >= 88.0 { p.coral } else { p.border },
                self.dip(10),
            );
            draw_top_specular(hdc, rc, p.specular, self.dip(10));
            let ip = self.dip(12);
            let show_spark = spark.is_some() && card_w >= self.dip(220);
            let spark_w = if show_spark { self.dip(92) } else { 0 };
            let text_w = card_w - ip * 2 - if show_spark { spark_w + self.dip(8) } else { 0 };

            draw_text(
                hdc,
                f_small,
                p.muted,
                lbl,
                Rect::new(cx + ip, rc.top + self.dip(8), text_w, self.dip(16)),
                DT_LEFT | DT_SINGLELINE,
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

        // 1b. Collapsible "Why Is My PC Lagging?" / Top-3 Resource Consumers Banner
        let lag_y = area.top + kpi_h + gap;
        let lag_h = if self.lag_banner_open { self.dip(62) } else { self.dip(30) };
        let lag_rc = Rect::new(area.left, lag_y, area.width(), lag_h);
        draw_round_box(hdc, lag_rc, p.surface, p.border, self.dip(9));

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
        draw_round_box(
            hdc,
            search_rc,
            p.track,
            if !self.run_bar_active { p.accent } else { p.border },
            self.dip(8),
        );
        let search_txt = if self.search_query.is_empty() {
            tr(
                lang,
                "Поиск процесса (печатайте имя или PID)...",
                "Filter processes (type name or PID)...",
            )
        } else {
            &self.search_query
        };
        draw_text(
            hdc,
            f_body,
            if self.search_query.is_empty() { p.muted } else { p.text },
            search_txt,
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
        draw_round_box(hdc, tbl_rc, p.surface, p.border, self.dip(10));

        let th_h = self.dip(30);
        draw_clipped_table_header(hdc, tbl_rc, th_h, self.dip(10), p.surface_alt, p.border);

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
                format!("{:.1} MB/s", disk_val / 1024.0)
            } else if disk_val >= 1.0 {
                format!("{disk_val:.0} KB/s")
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
                format!("{:.1} GB", vram_val / 1024.0)
            } else if vram_val >= 1.0 {
                format!("{vram_val:.0} MB")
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
                tr(lang, "Эко / Норм", "Eco / Normal"),
                if has_sel { p.pill_bg } else { p.track },
                if has_sel { p.text } else { p.muted },
                HitAction::ToggleEcoSelected,
            );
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
        let gap = self.dip(10);

        // 1. Summary Header + Sort Pills + Refresh
        let hdr_h = self.dip(34);
        let total_kb: u64 = self.apps.iter().map(|a| a.estimated_size_kb).sum();
        let sum_badge = if self.apps_loading && !self.apps_loaded {
            tr(lang, "Сканирование реестра...", "Scanning registry...").to_string()
        } else {
            format!(
                "{} {} · {}",
                self.apps.len(),
                tr(lang, "прогр.", "apps"),
                format_kb_bilingual(total_kb, lang)
            )
        };
        let title_str = format!(
            "{} · {sum_badge}",
            tr(lang, "Программы и компоненты", "Programs & Features")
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

        // 2. Search Row (`Ctrl+F`)
        let tb_y = area.top + hdr_h + self.dip(6);
        let tb_h = self.dip(34);
        let search_w = self.dip(380).min((area.width() * 55) / 100);
        let search_rc = Rect::new(area.left, tb_y, search_w, tb_h);
        draw_round_box(hdc, search_rc, p.track, p.accent, self.dip(8));
        let placeholder = if self.apps_search.is_empty() {
            tr(
                lang,
                "Поиск программ (имя, издатель, версия) · Ctrl+F...",
                "Filter programs (name, publisher, version) · Ctrl+F...",
            )
        } else {
            &self.apps_search
        };
        draw_text(
            hdc,
            f_body,
            if self.apps_search.is_empty() { p.muted } else { p.text },
            placeholder,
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

        let filtered = self.filtered_apps_indices();
        let shown_lbl = format!(
            "{}: {} / {}",
            tr(lang, "Показано", "Showing"),
            filtered.len(),
            self.apps.len()
        );
        draw_text(
            hdc,
            f_small,
            p.muted,
            &shown_lbl,
            Rect::new(
                search_rc.right + self.dip(14),
                tb_y,
                (area.right - search_rc.right - self.dip(14)).max(80),
                tb_h,
            ),
            DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );

        // 3. Scrollable Installed Programs Table
        let act_h = self.dip(44);
        let act_y = area.bottom - act_h;
        let tbl_top = tb_y + tb_h + gap;
        let tbl_h = (act_y - gap - tbl_top).max(120);
        let tbl_rc = Rect::new(area.left, tbl_top, area.width(), tbl_h);
        draw_round_box(hdc, tbl_rc, p.surface, p.border, self.dip(10));

        let th_h = self.dip(30);
        draw_clipped_table_header(hdc, tbl_rc, th_h, self.dip(10), p.surface_alt, p.border);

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
        let max_sc = filtered.len().saturating_sub(vis);
        if self.apps_scroll > max_sc {
            self.apps_scroll = max_sc;
        }

        if filtered.is_empty() {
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
            let visible_rows: Vec<apps::InstalledApp> = filtered
                .iter()
                .skip(self.apps_scroll)
                .take(vis)
                .filter_map(|&idx| self.apps.get(idx).cloned())
                .collect();
            for (vi, app) in visible_rows.iter().enumerate() {
                let ry = tbl_rc.top + th_h + self.dip(2) + vi as i32 * row_h;
                let rrc = Rect::new(
                    tbl_rc.left + self.dip(4),
                    ry,
                    inner_w - self.dip(6),
                    row_h - self.dip(2),
                );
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

                // Line 1: Display name
                draw_text(
                    hdc,
                    f_sub,
                    p.text,
                    &app.display_name,
                    Rect::new(tbl_rc.left + self.dip(14), ry + self.dip(4), name_w, self.dip(20)),
                    DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                );
                // Line 2: Publisher + scope tag
                let scope_tag = if app.is_user_scope { "HKCU" } else { "HKLM" };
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
                let ver_txt = if app.version.is_empty() { "—" } else { &app.version };
                draw_text(
                    hdc,
                    f_mono_s,
                    p.muted,
                    ver_txt,
                    Rect::new(x_ver, ry, w_ver, row_h),
                    DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                );
                // Size
                let sz_txt = format_kb_bilingual(app.estimated_size_kb, lang);
                draw_text(
                    hdc,
                    f_mono,
                    if app.estimated_size_kb >= 512 * 1024 {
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
                let dt_txt = if app.install_date.is_empty() { "—" } else { &app.install_date };
                draw_text(
                    hdc,
                    f_mono_s,
                    p.muted,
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
            filtered.len(),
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
            let has_sel = self.selected_app_row().is_some();
            let can_uninstall = self
                .selected_app_row()
                .is_some_and(|a| apps::best_uninstall_cmd(a).is_some());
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
        draw_round_box(hdc, search_rc, p.track, p.accent, self.dip(8));
        let ph = if self.notifs_search.is_empty() {
            tr(
                lang,
                "Поиск приложения уведомлений (имя или AppId)...",
                "Filter notification senders (name or AppId)...",
            )
        } else {
            &self.notifs_search
        };
        draw_text(
            hdc,
            f_body,
            if self.notifs_search.is_empty() { p.muted } else { p.text },
            ph,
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
        draw_round_box(hdc, tbl_rc, p.surface, p.border, self.dip(10));

        let th_h = self.dip(30);
        draw_clipped_table_header(hdc, tbl_rc, th_h, self.dip(10), p.surface_alt, p.border);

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
        f_title: isize,
        f_sub: isize,
        f_body: isize,
        f_small: isize,
        f_mono_s: isize,
    ) {
        let lang = self.lang;
        let gap = self.dip(14);

        // ---- TOP QUICK CONTROL PANEL JUMP STRIP (1-click access to every native RustWin panel) ----
        let jump_h = self.dip(44);
        let jump_rc = Rect::new(area.left, area.top, area.width(), jump_h);
        draw_round_box(hdc, jump_rc, p.surface, p.border, self.dip(10));
        draw_top_specular(hdc, jump_rc, p.specular, self.dip(10));
        let jip = self.dip(12);
        let strip_title = tr(lang, "Панель управления:", "Control Panel:");
        let title_w = measure_text_width(hdc, f_sub, strip_title) + self.dip(12);
        let show_strip_title = area.width() >= self.dip(860);
        let pills_left = if show_strip_title {
            draw_text(
                hdc,
                f_sub,
                p.muted,
                strip_title,
                Rect::new(jump_rc.left + jip, jump_rc.top, title_w, jump_h),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE,
            );
            jump_rc.left + jip + title_w + self.dip(4)
        } else {
            jump_rc.left + jip
        };
        let jumps = [
            (tr(lang, "Программы", "Programs"), HubTab::Apps, p.accent),
            (tr(lang, "Уведомления", "Notifications"), HubTab::Notifications, p.violet),
            (tr(lang, "Звук", "Audio"), HubTab::Audio, p.cyan),
            (tr(lang, "Очистка кэша", "Cache Cleaner"), HubTab::System, p.green),
            (tr(lang, "Автозагрузка", "Startup"), HubTab::Startup, p.warm),
            (tr(lang, "Процессы", "Processes"), HubTab::Processes, p.text),
        ];
        let jgap = self.dip(6);
        let avail_jw = (jump_rc.right - jip - pills_left).max(self.dip(300));
        let jw = (avail_jw - jgap * (jumps.len() as i32 - 1)) / jumps.len() as i32;
        for (i, (lbl, target_tab, fg)) in jumps.into_iter().enumerate() {
            let jrc = Rect::new(
                pills_left + i as i32 * (jw + jgap),
                jump_rc.top + self.dip(7),
                jw,
                jump_h - self.dip(14),
            );
            self.draw_btn(
                hdc,
                f_small,
                p,
                jrc,
                lbl,
                p.pill_bg,
                fg,
                HitAction::Tab(target_tab),
            );
        }

        let cols_top = jump_rc.bottom + self.dip(10);
        let vp_h = (area.bottom - cols_top).max(160);
        let has_hz_confirm = self.pending_hz_confirm.is_some();
        let has_cli_err = self.display_cli_error.is_some();
        let gpu_card_h = if has_hz_confirm { self.dip(132) } else { self.dip(92) };
        let cli_err_h = if has_cli_err { self.dip(30) } else { 0 };
        // Natural content heights of both columns so bottom cards/buttons scroll smoothly at 580 DIP
        let left_nat_h = self.dip(416) + cli_err_h + gpu_card_h;
        let right_nat_h = self.dip(664);
        let cols_h = left_nat_h.max(right_nat_h).max(vp_h);
        let max_scroll = cols_h.saturating_sub(vp_h);
        self.settings_max_scroll = max_scroll;
        self.settings_scroll = self.settings_scroll.clamp(0, max_scroll);

        let sb_gutter = if max_scroll > 0 { self.dip(10) } else { 0 };
        let clip_rc = Rect::new(area.left, cols_top, (area.width() - sb_gutter).max(200), vp_h);
        let col_w = (clip_rc.width() - gap) / 2;
        let left_x = clip_rc.left;
        let right_x = clip_rc.left + col_w + gap;
        let scrolled_top = cols_top - self.settings_scroll;

        let clip_rgn = unsafe { CreateRectRgn(clip_rc.left, clip_rc.top, clip_rc.right, clip_rc.bottom) };
        if clip_rgn != 0 {
            unsafe {
                let _ = SelectClipRgn(hdc, clip_rgn);
            }
        }
        self.paint_clip = Some(clip_rc);
        let hits_start = self.hits.len();

        // ---- LEFT COLUMN: Phone-style interactive sliders & toggles ----
        let card_l = Rect::new(left_x, scrolled_top, col_w, cols_h);
        draw_round_box(hdc, card_l, p.surface, p.border, self.dip(12));
        draw_top_specular(hdc, card_l, p.specular, self.dip(12));
        let ip = self.dip(16);
        let mut y = card_l.top + self.dip(12);
        draw_text(
            hdc,
            f_title,
            p.text,
            tr(lang, "Экран, звук и комфорт", "Display, Audio & Comfort"),
            Rect::new(left_x + ip, y, col_w - ip * 2, self.dip(26)),
            DT_LEFT | DT_SINGLELINE,
        );
        y += self.dip(30);

        // Slider 1: Volume
        let vol_lbl = if self.settings.muted {
            tr(lang, "Громкость (ВЫКЛ / MUTE)", "Volume (MUTED)").into()
        } else {
            format!("{} · {}%", tr(lang, "Громкость", "Volume"), self.settings.volume_pct)
        };
        y = self.paint_phone_slider(
            hdc,
            canvas,
            p,
            f_sub,
            f_mono_s,
            left_x + ip,
            y,
            col_w - ip * 2,
            &vol_lbl,
            self.settings.volume_pct,
            if self.settings.muted { p.muted } else { p.cyan },
            SliderKind::Volume,
            true,
            0.0,
        );
        let mute_rc = Rect::new(left_x + ip, y, self.dip(168), self.dip(30));
        self.draw_btn(
            hdc,
            f_small,
            p,
            mute_rc,
            if self.settings.muted {
                tr(lang, "Включить звук", "Unmute Audio")
            } else {
                tr(lang, "Выключить (Mute)", "Mute Audio")
            },
            if self.settings.muted { p.coral } else { p.pill_bg },
            if self.settings.muted { contrasting_ink(p.coral) } else { p.text },
            HitAction::ToggleMute,
        );
        y += self.dip(38);

        // Slider 2: Monitor Brightness (honest DDC/CI availability)
        let br_ok = self.settings.brightness_supported;
        let br_lbl = if br_ok {
            format!(
                "{} · {}%",
                tr(lang, "Яркость монитора", "Display Brightness"),
                self.settings.brightness_pct
            )
        } else {
            tr(
                lang,
                "Яркость монитора · DDC/CI недоступен",
                "Display Brightness · DDC/CI unavailable",
            )
            .into()
        };
        y = self.paint_phone_slider(
            hdc,
            canvas,
            p,
            f_sub,
            f_mono_s,
            left_x + ip,
            y,
            col_w - ip * 2,
            &br_lbl,
            if br_ok { self.settings.brightness_pct } else { 0 },
            if br_ok { p.accent } else { p.muted },
            SliderKind::Brightness,
            br_ok,
            0.0,
        );
        y += self.dip(6);

        // Slider 3: Night Light (Kelvin) — unified formula shared with rustwin-bar & rustwin-cli
        let hdr = self.settings.hdr_active;
        let hdr_tag = if hdr { " [HDR]" } else { "" };
        let kelvin = rustwin_vram::paths::night_strength_to_kelvin(self.settings.night_strength);
        let nl_lbl = if self.settings.night_on {
            format!(
                "{}{hdr_tag} · {}% ({kelvin}K)",
                tr(lang, "Ночной режим (Тёплый свет)", "Night Light (Warmth)"),
                self.settings.night_strength
            )
        } else {
            format!(
                "{}{hdr_tag}",
                tr(
                    lang,
                    "Ночной режим · Выключен (6500K)",
                    "Night Light · Off (6500K)",
                )
            )
        };
        y = self.paint_phone_slider(
            hdc,
            canvas,
            p,
            f_sub,
            f_mono_s,
            left_x + ip,
            y,
            col_w - ip * 2,
            &nl_lbl,
            if self.settings.night_on {
                self.settings.night_strength
            } else {
                0
            },
            p.warm,
            SliderKind::NightStrength,
            true,
            0.0,
        );

        let nl_btn = Rect::new(left_x + ip, y, (col_w - ip * 2 - self.dip(10)) / 2, self.dip(32));
        let dnd_btn = Rect::new(nl_btn.right + self.dip(10), y, nl_btn.width(), self.dip(32));
        self.draw_btn(
            hdc,
            f_sub,
            p,
            nl_btn,
            if self.settings.night_on {
                tr(lang, "Ночь: ВКЛ", "Night: ON")
            } else {
                tr(lang, "Ночь: ВЫКЛ", "Night: OFF")
            },
            if self.settings.night_on { p.warm } else { p.pill_bg },
            if self.settings.night_on { contrasting_ink(p.warm) } else { p.text },
            HitAction::ToggleNight,
        );
        self.draw_btn(
            hdc,
            f_sub,
            p,
            dnd_btn,
            if self.settings.dnd_on {
                tr(lang, "Не беспокоить: ВКЛ", "DND: ON")
            } else {
                tr(lang, "Не беспокоить: ВЫКЛ", "DND: OFF")
            },
            if self.settings.dnd_on { p.violet } else { p.pill_bg },
            if self.settings.dnd_on { contrasting_ink(p.violet) } else { p.text },
            HitAction::ToggleDnd,
        );
        y += self.dip(42);

        if let Some(ref err_msg) = self.display_cli_error {
            let err_rc = Rect::new(left_x + ip, y, col_w - ip * 2, self.dip(24));
            draw_round_box(hdc, err_rc, p.selected, p.coral, self.dip(6));
            draw_text(
                hdc,
                f_small,
                p.coral,
                err_msg,
                Rect::new(err_rc.left + self.dip(8), err_rc.top, err_rc.width() - self.dip(16), err_rc.height()),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            y += self.dip(30);
        }

        // ---- GPU & Display Card (Extended NVML Telemetry + Safe 15s Hz Switcher + NVIDIA App) ----
        let gpu_rc = Rect::new(left_x + ip, y, col_w - ip * 2, gpu_card_h);
        draw_round_box(
            hdc,
            gpu_rc,
            p.surface_alt,
            if has_hz_confirm { p.accent } else { p.border },
            self.dip(10),
        );
        let gip = self.dip(12);
        let nv_btn_w = self.dip(122);
        let nv_btn_rc = Rect::new(
            gpu_rc.right - gip - nv_btn_w,
            gpu_rc.top + self.dip(8),
            nv_btn_w,
            self.dip(24),
        );
        self.draw_btn(
            hdc,
            f_mono_s,
            p,
            nv_btn_rc,
            tr(lang, "NVIDIA App ↗", "Open NVIDIA App"),
            p.pill_bg,
            p.green,
            HitAction::OpenNvidiaApp,
        );

        let gpu_title = if let Some(ref sn) = self.snap {
            sn.vram_adapter
                .replace("NVIDIA GeForce ", "")
                .replace("AMD Radeon ", "")
        } else {
            "GPU & Display".into()
        };
        draw_text(
            hdc,
            f_sub,
            p.text,
            &format!("GPU & Display · {gpu_title}"),
            Rect::new(
                gpu_rc.left + gip,
                gpu_rc.top + self.dip(8),
                (nv_btn_rc.left - gpu_rc.left - gip - self.dip(8)).max(120),
                self.dip(22),
            ),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );

        // Live NVML telemetry line (VRAM · Temp · Power W / Limit W · Gfx/Mem MHz · P-State)
        let telem_line = if let Some(ref sn) = self.snap {
            let mut parts: Vec<String> = Vec::with_capacity(5);
            parts.push(format!(
                "VRAM {:.1}/{:.1} GB",
                sn.vram_used_mb / 1024.0,
                sn.vram_total_mb / 1024.0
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
            p.cyan,
            &telem_line,
            Rect::new(gpu_rc.left + gip, gpu_rc.top + self.dip(32), gpu_rc.width() - gip * 2, self.dip(18)),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );

        // Compact Refresh Rate (Hz) switcher pills for current resolution
        let hz_y = gpu_rc.top + self.dip(54);
        let cur_mode = self.settings.display_mode;
        let res_lbl = cur_mode.map_or_else(
            || "Hz:".to_string(),
            |m| format!("{}×{}:", m.width, m.height),
        );
        let res_w = (measure_text_width(hdc, f_mono_s, &res_lbl) + self.dip(8)).min(self.dip(98));
        draw_text(
            hdc,
            f_mono_s,
            p.muted,
            &res_lbl,
            Rect::new(gpu_rc.left + gip, hz_y, res_w, self.dip(26)),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );
        let mut hx = gpu_rc.left + gip + res_w + self.dip(4);
        let avail_hz = self.settings.available_hz.clone();
        let active_hz = cur_mode.map_or(0, |m| m.hz);
        for hz in avail_hz.iter().copied().take(6) {
            let lbl = format!("{hz} Hz");
            let hw = self.dip(56);
            if hx + hw > gpu_rc.right - gip {
                break;
            }
            let hrc = Rect::new(hx, hz_y, hw, self.dip(26));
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

        // 15-Second Safe Hz Confirmation Banner (default visual focus on Revert + Esc!)
        if let Some(ref cfm) = self.pending_hz_confirm {
            let rem = cfm
                .deadline
                .saturating_duration_since(Instant::now())
                .as_secs()
                .max(1);
            let banner_y = gpu_rc.top + self.dip(88);
            let banner_rc = Rect::new(gpu_rc.left + gip, banner_y, gpu_rc.width() - gip * 2, self.dip(34));
            draw_round_box(hdc, banner_rc, p.selected, p.coral, self.dip(7));
            let rev_w = self.dip(112);
            let keep_w = self.dip(106);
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
                Rect::new(
                    banner_rc.left + self.dip(8),
                    banner_rc.top,
                    (rev_rc.left - banner_rc.left - self.dip(12)).max(80),
                    banner_rc.height(),
                ),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            // Primary focus on Revert [Esc] for safe rollback!
            self.draw_btn(
                hdc,
                f_mono_s,
                p,
                rev_rc,
                tr(lang, "Откат [Esc]", "Revert [Esc]"),
                p.coral,
                contrasting_ink(p.coral),
                HitAction::RevertHz,
            );
            self.draw_btn(
                hdc,
                f_mono_s,
                p,
                keep_rc,
                tr(lang, "Оставить", "Keep [Enter]"),
                p.pill_bg,
                p.green,
                HitAction::KeepHz,
            );
        }

        y += gpu_card_h + self.dip(10);

        // Compact Hotkey Profile selector (AltGr-safe) directly on Left Column bottom (reachable via scroll!)
        let hk_hdr = if self.settings.altgr_detected {
            tr(lang, "Хоткеи (обнаружен AltGr → SAFE)", "Hotkeys (AltGr detected → SAFE)")
        } else {
            tr(lang, "Профиль горячих клавиш", "Global Hotkey Profile")
        };
        draw_text(
            hdc,
            f_small,
            p.muted,
            hk_hdr,
            Rect::new(left_x + ip, y, col_w - ip * 2, self.dip(18)),
            DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        y += self.dip(21);
        let hk_opts = [
            ("auto", "AUTO"),
            ("safe", "SAFE"),
            ("classic", "CLASSIC"),
            ("off", "OFF"),
        ];
        let hk_w = (col_w - ip * 2 - self.dip(18)) / 4;
        for (i, (id, lbl)) in hk_opts.iter().enumerate() {
            let hrc = Rect::new(left_x + ip + i as i32 * (hk_w + self.dip(6)), y, hk_w, self.dip(28));
            let active = self.settings.hotkeys_profile.eq_ignore_ascii_case(id);
            self.draw_btn(
                hdc,
                f_mono_s,
                p,
                hrc,
                lbl,
                if active { p.selected } else { p.pill_bg },
                if active { p.accent } else { p.text },
                HitAction::SetHotkeyProfile(id),
            );
        }

        // ---- RIGHT COLUMN: OS Mode + 6 Themes (incl. System & Daylight Studio) + Quick OS Actions ----
        let card_r = Rect::new(right_x, scrolled_top, col_w, cols_h);
        draw_round_box(hdc, card_r, p.surface, p.border, self.dip(12));
        draw_top_specular(hdc, card_r, p.specular, self.dip(12));
        let mut ry = card_r.top + self.dip(12);
        draw_text(
            hdc,
            f_title,
            p.text,
            tr(lang, "Режим RustWin OS", "RustWin OS Profile"),
            Rect::new(right_x + ip, ry, col_w - ip * 2, self.dip(26)),
            DT_LEFT | DT_SINGLELINE,
        );
        ry += self.dip(28);

        let modes = [
            (
                "workstation",
                "WORKSTATION",
                tr(lang, "Плавный GPU-рендер + защита VRAM", "Smooth GPU + VRAM protection"),
            ),
            (
                "compute",
                "COMPUTE (0 VRAM)",
                tr(lang, "Минимум VRAM под LLM / 3D", "Zero shell VRAM for LLM / 3D"),
            ),
            (
                "gaming",
                "GAMING",
                tr(lang, "Максимум FPS · античит-безопасно", "Max FPS · Anti-cheat safe"),
            ),
            (
                "stock",
                "STOCK",
                tr(lang, "Стандартное поведение Windows", "Standard Windows behavior"),
            ),
        ];
        let bw = (col_w - ip * 2 - self.dip(10)) / 2;
        let bh = self.dip(52);
        for (i, (id, title, desc)) in modes.iter().enumerate() {
            let col = (i % 2) as i32;
            let row = (i / 2) as i32;
            let rc = Rect::new(
                right_x + ip + col * (bw + self.dip(10)),
                ry + row * (bh + self.dip(8)),
                bw,
                bh,
            );
            let active = self.settings.os_mode.eq_ignore_ascii_case(id);
            let hov = rc.contains(self.hover_pt.0, self.hover_pt.1);
            draw_round_box(
                hdc,
                rc,
                if active { p.selected } else if hov { p.hover } else { p.pill_bg },
                if active { p.accent } else { p.border },
                self.dip(10),
            );
            draw_text(
                hdc,
                f_sub,
                if active { p.accent } else { p.text },
                title,
                Rect::new(rc.left + self.dip(12), rc.top + self.dip(7), rc.width() - self.dip(20), self.dip(20)),
                DT_LEFT | DT_SINGLELINE,
            );
            draw_text(
                hdc,
                f_small,
                p.muted,
                desc,
                Rect::new(rc.left + self.dip(12), rc.top + self.dip(28), rc.width() - self.dip(20), self.dip(18)),
                DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            self.hits.push(HitZone {
                rect: rc,
                action: HitAction::SetMode(id),
            });
        }
        ry += (bh + self.dip(8)) * 2 + self.dip(12);

        draw_text(
            hdc,
            f_title,
            p.text,
            tr(lang, "Тема оформления (System + 4 Dark + Light)", "Theme (System + 4 Dark + Light)"),
            Rect::new(right_x + ip, ry, col_w - ip * 2, self.dip(24)),
            DT_LEFT | DT_SINGLELINE,
        );
        ry += self.dip(28);

        // 6 Themes neatly laid out: 2 rows × 3 cards
        let th_h = self.dip(38);
        let row_w = (col_w - ip * 2 - self.dip(16)) / 3;
        for (i, t) in UiTheme::ALL.iter().enumerate() {
            let col_i = (i % 3) as i32;
            let row_i = (i / 3) as i32;
            let rc = Rect::new(
                right_x + ip + col_i * (row_w + self.dip(8)),
                ry + row_i * (th_h + self.dip(8)),
                row_w,
                th_h,
            );
            let active = self.theme == *t;
            let hov = rc.contains(self.hover_pt.0, self.hover_pt.1);
            let tp = t.palette();
            draw_round_box(
                hdc,
                rc,
                if active { p.selected } else if hov { p.hover } else { p.pill_bg },
                if active { tp.accent } else { p.border },
                self.dip(9),
            );
            // Dual swatch dot (bg + accent ring) so Daylight Studio stands out immediately
            let sw_sz = self.dip(14).max(10);
            let sw_y = rc.top + (th_h - sw_sz) / 2;
            draw_round_box(
                hdc,
                Rect::new(rc.left + self.dip(8), sw_y, sw_sz, sw_sz),
                tp.bg,
                tp.accent,
                sw_sz / 2,
            );
            let in_sz = (sw_sz / 2).max(4);
            let in_off = (sw_sz - in_sz) / 2;
            draw_round_box(
                hdc,
                Rect::new(rc.left + self.dip(8) + in_off, sw_y + in_off, in_sz, in_sz),
                tp.accent,
                tp.accent,
                in_sz / 2,
            );
            let txt_x = rc.left + self.dip(8) + sw_sz + self.dip(6);
            let th_font = if row_w < self.dip(148) { f_small } else { f_body };
            draw_text(
                hdc,
                th_font,
                p.text,
                t.title(),
                Rect::new(txt_x, rc.top, (rc.right - txt_x - self.dip(5)).max(24), th_h),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            self.hits.push(HitZone {
                rect: rc,
                action: HitAction::SetTheme(*t),
            });
        }
        ry += (th_h + self.dip(8)) * 2 + self.dip(12);

        draw_text(
            hdc,
            f_sub,
            p.muted,
            tr(lang, "Быстрые действия ОС", "Quick OS Actions"),
            Rect::new(right_x + ip, ry, col_w - ip * 2, self.dip(20)),
            DT_LEFT | DT_SINGLELINE,
        );
        ry += self.dip(24);
        let qa_h = self.dip(36);
        let q1 = Rect::new(right_x + ip, ry, bw, qa_h);
        let q2 = Rect::new(q1.right + self.dip(10), ry, bw, qa_h);
        let q3 = Rect::new(right_x + ip, ry + qa_h + self.dip(8), bw, qa_h);
        let q4 = Rect::new(q3.right + self.dip(10), ry + qa_h + self.dip(8), bw, qa_h);
        let q5 = Rect::new(right_x + ip, ry + (qa_h + self.dip(8)) * 2, bw, qa_h);
        let q6 = Rect::new(q5.right + self.dip(10), ry + (qa_h + self.dip(8)) * 2, bw, qa_h);
        self.draw_btn(
            hdc,
            f_small,
            p,
            q1,
            tr(lang, "Очистить Standby RAM", "Purge Standby RAM"),
            p.pill_bg,
            p.green,
            HitAction::PurgeStandby,
        );
        self.draw_btn(
            hdc,
            f_small,
            p,
            q2,
            tr(lang, "Заблокировать экран", "Lock Screen"),
            p.pill_bg,
            p.text,
            HitAction::LockPc,
        );
        self.draw_btn(
            hdc,
            f_small,
            p,
            q3,
            tr(lang, "Папка восстановления", "Recovery Folder"),
            p.pill_bg,
            p.cyan,
            HitAction::OpenRecovery,
        );
        self.draw_btn(
            hdc,
            f_small,
            p,
            q4,
            tr(lang, "Хоткеи и Справка", "Hotkeys & About"),
            p.pill_bg,
            p.violet,
            HitAction::Tab(HubTab::About),
        );
        self.draw_btn(
            hdc,
            f_small,
            p,
            q5,
            tr(lang, "Мастер настройки", "Setup Wizard"),
            p.pill_bg,
            p.accent,
            HitAction::OpenOnboarding,
        );
        self.draw_btn(
            hdc,
            f_small,
            p,
            q6,
            tr(lang, "Откат в Stock", "Rollback to Stock"),
            p.pill_bg,
            p.coral,
            HitAction::SetMode("stock"),
        );

        // ---- Compact Power Plan, Bluetooth & Network DNS Card (scrollable on Right Column) ----
        ry += (qa_h + self.dip(8)) * 3 + self.dip(6);
        let hw_card_h = self.dip(174);
        let hw_rc = Rect::new(right_x + ip, ry, col_w - ip * 2, hw_card_h);
        draw_round_box(hdc, hw_rc, p.surface_alt, p.border, self.dip(10));
        let hip = self.dip(10);
        let mut hy = hw_rc.top + self.dip(8);

        // 1) Power Plan (3-button segmented selector)
        draw_text(
            hdc,
            f_small,
            p.muted,
            tr(lang, "План питания Windows", "Windows Power Plan"),
            Rect::new(hw_rc.left + hip, hy, hw_rc.width() - hip * 2, self.dip(18)),
            DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        hy += self.dip(20);
        let p_plans = [
            (subsystems::PowerPlan::Balanced, tr(lang, "Сбалансированный", "Balanced")),
            (subsystems::PowerPlan::HighPerformance, tr(lang, "Высокая", "High Perf")),
            (subsystems::PowerPlan::UltimatePerformance, tr(lang, "Макс.", "Ultimate")),
        ];
        let pw = (hw_rc.width() - hip * 2 - self.dip(12)) / 3;
        for (i, (plan, lbl)) in p_plans.iter().enumerate() {
            let prc = Rect::new(hw_rc.left + hip + i as i32 * (pw + self.dip(6)), hy, pw, self.dip(28));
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
        hy += self.dip(36);

        // 2) Paired Bluetooth count / connected status
        let bt_total = self
            .hw_controls
            .bluetooth
            .iter()
            .filter(|b| b.remembered || b.connected)
            .count();
        let bt_conn = self.hw_controls.bluetooth.iter().filter(|b| b.connected).count();
        let bt_first = self
            .hw_controls
            .bluetooth
            .iter()
            .find(|b| b.connected)
            .map(|b| format!(" ({})", b.name))
            .unwrap_or_default();
        let bt_text = if !self.hw_controls.loaded {
            tr(lang, "Bluetooth: сканирование...", "Bluetooth: scanning...").to_string()
        } else if bt_total == 0 {
            tr(lang, "Bluetooth: нет сопряжённых устройств", "Bluetooth: no paired devices").to_string()
        } else {
            format!(
                "Bluetooth: {bt_total} {} · {bt_conn} {}{bt_first}",
                tr(lang, "устр.", "paired"),
                tr(lang, "подкл.", "connected"),
            )
        };
        draw_text(
            hdc,
            f_mono_s,
            if bt_conn > 0 { p.cyan } else { p.muted },
            &bt_text,
            Rect::new(hw_rc.left + hip, hy, hw_rc.width() - hip * 2, self.dip(20)),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        hy += self.dip(24);

        // 3) Network Adapter + Current DNS + 1-click presets (DHCP / 1.1.1.1 / 8.8.8.8)
        let net_hdr = if self.hw_controls.network.adapter_name.is_empty() {
            tr(lang, "Сеть / DNS: адаптер не обнаружен", "Network / DNS: no active adapter").to_string()
        } else {
            format!(
                "{}: {} · DNS {}",
                tr(lang, "Сеть", "Net"),
                self.hw_controls.network.adapter_name,
                self.hw_controls.network.dns_servers
            )
        };
        draw_text(
            hdc,
            f_small,
            p.text,
            &net_hdr,
            Rect::new(hw_rc.left + hip, hy, hw_rc.width() - hip * 2, self.dip(18)),
            DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        hy += self.dip(22);
        let dns_presets = [
            (subsystems::DnsPreset::Dhcp, "DHCP"),
            (subsystems::DnsPreset::Cloudflare, "1.1.1.1"),
            (subsystems::DnsPreset::Google, "8.8.8.8"),
        ];
        for (i, (preset, lbl)) in dns_presets.iter().enumerate() {
            let drc = Rect::new(hw_rc.left + hip + i as i32 * (pw + self.dip(6)), hy, pw, self.dip(28));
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

        self.paint_clip = None;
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
                self.settings_scroll as usize,
                vp_h as usize,
                cols_h as usize,
                p.track,
                p.border,
            );
        }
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
        draw_round_box(hdc, top_rc, p.surface, p.border, self.dip(12));
        draw_top_specular(hdc, top_rc, p.specular, self.dip(12));

        let mut y = top_rc.top + self.dip(14);
        draw_text(
            hdc,
            f_title,
            p.text,
            tr(
                lang,
                "Общая громкость, микрофон и устройства вывода (WASAPI COM)",
                "Master Volume, Microphone & Audio Output Devices (WASAPI COM)",
            ),
            Rect::new(top_rc.left + ip, y, top_rc.width() - ip * 2 - self.dip(130), self.dip(24)),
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
        draw_round_box(hdc, mix_rc, p.surface, p.border, self.dip(12));
        draw_top_specular(hdc, mix_rc, p.specular, self.dip(12));

        let sessions = self.audio.sessions.clone();
        let active_n = sessions.iter().filter(|s| s.active).count();
        let hdr_txt = format!(
            "{} ({} · {}: {active_n})",
            tr(lang, "Микшер громкости приложений", "Per-App Volume Mixer"),
            sessions.len(),
            tr(lang, "играют сейчас", "active now")
        );
        draw_text(
            hdc,
            f_title,
            p.text,
            &hdr_txt,
            Rect::new(mix_rc.left + ip, mix_rc.top + self.dip(14), mix_rc.width() - ip * 2 - self.dip(116), self.dip(24)),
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
        draw_round_box(hdc, search_rc, p.track, p.accent, self.dip(8));
        let st_placeholder = if self.startup_search.is_empty() {
            tr(lang, "Поиск автозагрузки (имя / путь)...", "Filter startup (name / path)...")
        } else {
            &self.startup_search
        };
        draw_text(
            hdc,
            f_body,
            if self.startup_search.is_empty() { p.muted } else { p.text },
            st_placeholder,
            Rect::new(search_rc.left + self.dip(10), search_rc.top, search_rc.width() - self.dip(16), top_h),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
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
        draw_round_box(hdc, tbl_rc, p.surface, p.border, self.dip(10));

        let th_h = self.dip(30);
        draw_clipped_table_header(hdc, tbl_rc, th_h, self.dip(10), p.surface_alt, p.border);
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
        area: Rect,
        p: &Palette,
        f_sub: isize,
        f_body: isize,
        f_small: isize,
        f_mono_s: isize,
    ) {
        let lang = self.lang;
        // ---- Top 4-button segmented sub-bar ----
        let bar_h = self.dip(38);
        let bar_rc = Rect::new(area.left, area.top, area.width(), bar_h);
        draw_round_box(hdc, bar_rc, p.surface, p.border, self.dip(10));
        draw_top_specular(hdc, bar_rc, p.specular, self.dip(10));

        let sub_tabs = [
            (SystemSubTab::Overview, tr(lang, "Обзор и Кэш", "Overview & Cache")),
            (SystemSubTab::Services, tr(lang, "Службы", "Services")),
            (SystemSubTab::Tasks, tr(lang, "Планировщик", "Tasks")),
            (SystemSubTab::Crashes, tr(lang, "Сбои", "Crashes")),
        ];
        let pad = self.dip(5);
        let seg_gap = self.dip(6);
        let seg_w = (bar_rc.width() - pad * 2 - seg_gap * 3) / 4;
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
                f_sub,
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
                self.paint_system_overview(hdc, body_area, p, f_sub, f_body, f_small, f_mono_s);
            }
            SystemSubTab::Services => {
                self.paint_system_services(hdc, body_area, p, f_sub, f_body, f_small, f_mono_s);
            }
            SystemSubTab::Tasks => {
                self.paint_system_tasks(hdc, body_area, p, f_sub, f_body, f_small, f_mono_s);
            }
            SystemSubTab::Crashes => {
                self.paint_system_crashes(hdc, body_area, p, f_sub, f_body, f_small, f_mono_s);
            }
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
        draw_round_box(hdc, search_rc, p.track, p.border, self.dip(7));
        let search_txt = if self.services_search.is_empty() {
            tr(lang, "Поиск служб (начните ввод)...", "Filter services (type to search)...").to_string()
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
        draw_round_box(hdc, search_rc, p.track, p.border, self.dip(7));
        let search_txt = if self.tasks_search.is_empty() {
            tr(lang, "Поиск задач (начните ввод)...", "Filter tasks (type to search)...").to_string()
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
        draw_round_box(hdc, search_rc, p.track, p.border, self.dip(7));
        let search_txt = if self.events_search.is_empty() {
            tr(lang, "Фильтр сбоев (источник, ID)...", "Filter crashes (provider, ID)...").to_string()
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

        let stat_x = search_rc.right + self.dip(12);
        let stat_w = (ref_rc.left - stat_x - self.dip(8)).max(120);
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

        let hdr_y = tb_y + tb_h + self.dip(6);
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

        let foot_h = self.dip(44);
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

        // Footer: selected event detail + Copy button
        let foot_rc = Rect::new(list_left, foot_y + self.dip(4), list_w + self.dip(8), foot_h - self.dip(4));
        draw_round_box(hdc, foot_rc, p.surface_alt, p.border, self.dip(7));
        let cp_w = self.dip(112);
        let cp_rc = Rect::new(foot_rc.right - self.dip(6) - cp_w, foot_rc.top + self.dip(5), cp_w, foot_rc.height() - self.dip(10));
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
        draw_text(
            hdc,
            f_mono_s,
            p.text,
            &detail,
            Rect::new(
                foot_rc.left + self.dip(10),
                foot_rc.top,
                (cp_rc.left - foot_rc.left - self.dip(16)).max(120),
                foot_rc.height(),
            ),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn paint_system_overview(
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
        let chk_count = self.snap.as_ref().map_or(0, |s| s.basis.checks.len());
        let left_nat_h = self.dip(46) + (cats.len().max(1) as i32) * cat_row_h + foot_summary_h + self.dip(8);
        let right_nat_h = self.dip(46) + (chk_count.max(1) as i32) * chk_row_h + self.dip(12);
        let min_box_h = (area.height() - disk_h - gap).max(self.dip(160));
        let box_h = left_nat_h.max(right_nat_h).max(min_box_h);
        let total_nat_h = disk_h + gap + box_h;
        let max_scroll = total_nat_h.saturating_sub(area.height());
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
        let hits_start = self.hits.len();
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
            draw_round_box(
                hdc,
                rc,
                p.surface,
                if d.used_pct >= 88.0 { p.coral } else { p.border },
                self.dip(10),
            );
            draw_top_specular(hdc, rc, p.specular, self.dip(10));
            let ip = self.dip(12);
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
                Rect::new(dx + ip, rc.top + self.dip(9), dw - ip * 2, self.dip(20)),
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

        let box_top = top_y + disk_h + gap;
        let split_gap = self.dip(12);
        let clean_w = ((clip_rc.width() - split_gap) * 53) / 100;
        let basis_w = clip_rc.width() - split_gap - clean_w;

        // ---- LEFT CARD: Safe Visual Cache & Junk Cleaner (Preview-First) ----
        let clean_rc = Rect::new(clip_rc.left, box_top, clean_w, box_h);
        draw_round_box(hdc, clean_rc, p.surface, p.border, self.dip(10));
        draw_top_specular(hdc, clean_rc, p.specular, self.dip(10));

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
        let clean_hdr = format!(
            "{} · {}",
            tr(lang, "Очистка кэша", "Safe Cache Cleaner"),
            format_size_bilingual(sel_bytes, lang)
        );
        draw_text(
            hdc,
            f_sub,
            p.text,
            &clean_hdr,
            Rect::new(
                clean_rc.left + cip,
                clean_rc.top + self.dip(10),
                (btn_scan_rc.left - clean_rc.left - cip - self.dip(8)).max(120),
                self.dip(24),
            ),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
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

                // SAFE / OPT-IN badge
                let b_w = self.dip(52);
                let b_rc = Rect::new(cb_rc.right + self.dip(8), ry + (row_h - self.dip(18)) / 2, b_w, self.dip(18));
                let b_col = if cat.safe_auto_clean { p.green } else { p.warm };
                draw_round_box(hdc, b_rc, p.track, b_col, self.dip(4));
                draw_text(
                    hdc,
                    f_mono_s,
                    b_col,
                    if cat.safe_auto_clean { "SAFE" } else { "OPT-IN" },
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

        // ---- RIGHT CARD: Windows NT Basis Health Checks ----
        let box_rc = Rect::new(clean_rc.right + split_gap, box_top, basis_w, box_h);
        draw_round_box(hdc, box_rc, p.surface, p.border, self.dip(10));
        draw_top_specular(hdc, box_rc, p.specular, self.dip(10));

        let ip = self.dip(14);
        let btn_ref_rc = Rect::new(
            box_rc.right - ip - self.dip(92),
            box_rc.top + self.dip(8),
            self.dip(92),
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

        if let Some(ref sn) = self.snap {
            let hdr = format!(
                "NT Basis ({}/{}) · {:.2} ms · FG:{} · {}",
                sn.basis.applied_count,
                sn.basis.total_count,
                sn.timer_ms,
                sn.fg_switches,
                if sn.daemon_elevated { "ADMIN" } else { "USER" }
            );
            draw_text(
                hdc,
                f_sub,
                p.cyan,
                &hdr,
                Rect::new(
                    box_rc.left + ip,
                    box_rc.top + self.dip(10),
                    (btn_ref_rc.left - box_rc.left - ip - self.dip(8)).max(120),
                    self.dip(24),
                ),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );

            let row_h = ((box_rc.height() - self.dip(50)) / sn.basis.checks.len().max(1) as i32)
                .clamp(chk_row_h, self.dip(40));
            for (i, chk) in sn.basis.checks.iter().enumerate() {
                let ry = box_rc.top + self.dip(42) + i as i32 * row_h;
                if i % 2 == 1 {
                    fill_solid(
                        hdc,
                        Rect::new(box_rc.left + self.dip(6), ry, box_rc.width() - self.dip(12), row_h - 1),
                        p.surface_alt,
                    );
                }
                let badge_rc = Rect::new(
                    box_rc.left + ip,
                    ry + (row_h - self.dip(18)) / 2,
                    self.dip(48),
                    self.dip(18),
                );
                let bcol = if chk.applied { p.green } else { p.coral };
                draw_round_box(hdc, badge_rc, p.track, bcol, self.dip(4));
                draw_text(
                    hdc,
                    f_mono_s,
                    bcol,
                    if chk.applied { "PASS" } else { "WARN" },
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
        draw_round_box(hdc, rc, fill, border, self.dip(8));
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
                let is_hand = cell
                    .try_borrow()
                    .is_ok_and(|app| app.hovered_hit.is_some() || app.dragging_slider.is_some());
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
                app.dpi = (wp & 0xFFFF) as u32;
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
        WM_COPYDATA => {
            let cds = lp as *const CopyDataStruct;
            let mut activate_tab: Option<u8> = None;
            if !cds.is_null() {
                let c = unsafe { &*cds };
                if c.dw_data == HUB_COPYDATA_MAGIC && c.cb_data >= 1 && !c.lp_data.is_null() {
                    activate_tab = Some(unsafe { *c.lp_data });
                }
            }
            if let Some(tab_id) = activate_tab {
                if let Ok(mut app) = cell.try_borrow_mut() {
                    app.trigger_action(HitAction::Tab(HubTab::from_u8(tab_id)));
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
                if let Some(fresh) = fresh {
                    app.apps = fresh;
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
                        app.events_loading = false;
                    }
                    4 => {
                        if let Some(fresh) = app.hw_controls_bg.lock().ok().and_then(|mut g| g.take()) {
                            app.hw_controls = fresh;
                        }
                        app.hw_controls_loading = false;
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
            if let Ok(mut app) = cell.try_borrow_mut()
                && let Some((msg, is_err, refresh_kind)) = app
                    .subsystem_mutation_result
                    .lock()
                    .ok()
                    .and_then(|mut g| g.take())
            {
                app.set_toast(msg, is_err);
                match refresh_kind {
                    1 => app.start_services_scan_bg(),
                    2 => app.start_tasks_scan_bg(),
                    4 => app.start_hw_controls_scan_bg(),
                    _ => {}
                }
            }
            unsafe {
                let _ = InvalidateRect(hwnd, null(), 0);
            }
            0
        }
        WM_DWMCOLORIZATIONCOLORCHANGED | WM_SETTINGCHANGE => {
            refresh_windows_dwm_accent();
            if let Ok(app) = cell.try_borrow()
                && app.theme == UiTheme::System
            {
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
                            app.settings.dnd_on = !app.notifs.banners_enabled;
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
            let (need_tme, need_repaint) = if let Ok(mut app) = cell.try_borrow_mut() {
                app.hover_pt = (x, y);
                let tme = !app.tracking_mouse;
                if tme {
                    app.tracking_mouse = true;
                }
                let repaint = if let Some((kind, rc)) = app.dragging_slider {
                    let pct = (((x - rc.left) as f64 / rc.width().max(1) as f64) * 100.0)
                        .round()
                        .clamp(0.0, 100.0) as u32;
                    app.apply_slider_value(kind, pct, false);
                    true
                } else {
                    let hit_idx = app.hits.iter().rposition(|z| z.rect.contains(x, y));
                    if hit_idx != app.hovered_hit {
                        app.hovered_hit = hit_idx;
                        true
                    } else {
                        false
                    }
                };
                (tme, repaint)
            } else {
                (false, false)
            };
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
            let repaint = cell.try_borrow_mut().is_ok_and(|mut app| {
                app.tracking_mouse = false;
                app.hover_pt = (-1, -1);
                app.hovered_hit.take().is_some()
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
                let hit = app
                    .hits
                    .iter()
                    .rev()
                    .find(|z| z.rect.contains(x, y))
                    .map(|z| (z.action.clone(), z.rect));
                if let Some((act, rc)) = hit {
                    if let HitAction::Slider(kind) = act {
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
                    (false, false)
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
                        HubTab::Apps => {
                            app.apps_scroll = app.apps_scroll.saturating_add_signed(step);
                        }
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
                            SystemSubTab::Crashes => {
                                app.events_scroll = app.events_scroll.saturating_add_signed(step);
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
                if app.pending_hz_confirm.is_some() {
                    match wp {
                        VK_ESCAPE => app.pending_hz_op = Some(PendingHzOp::Revert),
                        VK_RETURN => app.pending_hz_op = Some(PendingHzOp::Keep),
                        _ => {}
                    }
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
                            app.proc_cache_dirty = true;
                            app.proc_scroll = 0;
                        }
                        VK_BACK => {
                            app.search_query.pop();
                            app.proc_cache_dirty = true;
                            app.proc_scroll = 0;
                        }
                        VK_SPACE if app.search_query.is_empty() => {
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
                } else if app.tab == HubTab::Apps {
                    let ids = app.filtered_apps_indices();
                    let vis = app.last_apps_vis_rows.max(1);
                    match wp {
                        VK_ESCAPE => {
                            app.apps_search.clear();
                            app.apps_scroll = 0;
                        }
                        VK_BACK => {
                            app.apps_search.pop();
                            app.apps_scroll = 0;
                        }
                        VK_UP if !ids.is_empty() => {
                            let cur_pos = app.selected_app_id.as_deref().and_then(|sel| {
                                ids.iter().position(|&x| app.apps[x].stable_id() == sel)
                            });
                            let next_pos = cur_pos.map_or(0, |p| p.saturating_sub(1));
                            app.selected_app_id = Some(app.apps[ids[next_pos]].stable_id());
                            if next_pos < app.apps_scroll {
                                app.apps_scroll = next_pos;
                            }
                        }
                        VK_DOWN if !ids.is_empty() => {
                            let cur_pos = app.selected_app_id.as_deref().and_then(|sel| {
                                ids.iter().position(|&x| app.apps[x].stable_id() == sel)
                            });
                            let next_pos = cur_pos.map_or(0, |p| (p + 1).min(ids.len() - 1));
                            app.selected_app_id = Some(app.apps[ids[next_pos]].stable_id());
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
                        VK_SPACE if app.startup_search.is_empty() => {
                            app.trigger_action(HitAction::ToggleStartupSelected);
                        }
                        VK_DELETE => app.trigger_action(HitAction::RequestDeleteStartup),
                        VK_PRIOR => app.startup_scroll = app.startup_scroll.saturating_sub(8),
                        VK_NEXT => app.startup_scroll = app.startup_scroll.saturating_add(8),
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
                        SystemSubTab::Services => {
                            let ids = app.filtered_services_indices();
                            let vis = app.last_services_vis_rows.max(1);
                            match wp {
                                VK_ESCAPE => {
                                    app.services_search.clear();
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
                        SystemSubTab::Crashes => {
                            let ids = app.filtered_events_indices();
                            let vis = app.last_events_vis_rows.max(1);
                            match wp {
                                VK_ESCAPE => {
                                    app.events_search.clear();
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
                    }
                }
            }
            execute_pending_hz_op(hwnd, cell);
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
                            if app.run_input.len() < 160 {
                                app.run_input.push(ch);
                            }
                        } else if !(ch == ' ' && app.search_query.is_empty()) && app.search_query.len() < 48 {
                            app.search_query.push(ch);
                            app.proc_cache_dirty = true;
                            app.proc_scroll = 0;
                        }
                        return true;
                    } else if app.tab == HubTab::Apps && app.apps_search.len() < 48 {
                        app.apps_search.push(ch);
                        app.apps_scroll = 0;
                        return true;
                    } else if app.tab == HubTab::Notifications && app.notifs_search.len() < 48 {
                        app.notifs_search.push(ch);
                        app.notifs_scroll = 0;
                        return true;
                    } else if app.tab == HubTab::Startup
                        && !(ch == ' ' && app.startup_search.is_empty())
                        && app.startup_search.len() < 48
                    {
                        app.startup_search.push(ch);
                        app.startup_scroll = 0;
                        return true;
                    } else if app.tab == HubTab::System {
                        match app.system_subtab {
                            SystemSubTab::Services if app.services_search.len() < 48 => {
                                app.services_search.push(ch);
                                app.services_scroll = 0;
                                return true;
                            }
                            SystemSubTab::Tasks if app.tasks_search.len() < 48 => {
                                app.tasks_search.push(ch);
                                app.tasks_scroll = 0;
                                return true;
                            }
                            SystemSubTab::Crashes if app.events_search.len() < 48 => {
                                app.events_search.push(ch);
                                app.events_scroll = 0;
                                return true;
                            }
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
        WM_DESTROY => {
            let pending_hz = cell.try_borrow_mut().ok().and_then(|mut app| {
                if let Ok(g) = app.shared.lock() {
                    g.stop.store(true, Ordering::Release);
                }
                app.display_cli.signal_stop();
                app.pending_hz_confirm.take()
            });
            // Revert any unconfirmed temporary Hz mode cleanly on window close
            if let Some(cfm) = pending_hz {
                let _ = rustwin_vram::display_mode::revert_display_mode_exact(cfm.prev);
                cancel_watchdog(cfm.event_handle, cfm.watchdog_child);
            }
            unsafe {
                let _ = KillTimer(hwnd, 1);
                let _ = SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                PostQuitMessage(0);
            }
            0
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wp, lp) },
    }
}

fn parse_launch_options() -> LaunchOptions {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut tab = HubTab::Processes;
    let mut lang_override = None;
    let mut theme_override = None;
    let mut force_onboarding = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--onboarding" | "--wizard" => {
                force_onboarding = true;
            }
            "--apps" | "--programs" | "--appwiz" => tab = HubTab::Apps,
            "--notifications" | "--notifs" => tab = HubTab::Notifications,
            "--audio" | "--mixer" => tab = HubTab::Audio,
            "--settings" | "--control" => tab = HubTab::Settings,
            "--startup" => tab = HubTab::Startup,
            "--system" => tab = HubTab::System,
            "--about" | "--help" | "--hotkeys" => tab = HubTab::About,
            "--tab" => {
                if let Some(t) = args.get(i + 1) {
                    tab = HubTab::parse(t);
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
                tab = HubTab::parse(other);
            }
            _ => {}
        }
        i += 1;
    }
    LaunchOptions {
        tab,
        lang_override,
        theme_override,
        force_onboarding,
    }
}

fn try_focus_existing_hub(tab: HubTab) -> bool {
    let cls = to_wide_nul(HUB_CLASS_NAME);
    let existing = unsafe { FindWindowW(cls.as_ptr(), null()) };
    if existing == 0 {
        return false;
    }
    let byte = tab as u8;
    let cds = CopyDataStruct {
        dw_data: HUB_COPYDATA_MAGIC,
        cb_data: 1,
        lp_data: &raw const byte,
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
                eprintln!("Usage: rustwin-hub --test-render <apps|notifications|settings|processes|system|system-services|system-tasks|system-crashes|onboarding|about|audio|startup> <out.png> [--dpi <96|216>] [--lang <ru|en>] [--theme <name>] [--width <dip>] [--height <dip>]");
                std::process::exit(2);
            }
            let tab_arg = args[1].trim().to_ascii_lowercase();
            let onboarding_active = matches!(tab_arg.as_str(), "onboarding" | "wizard");
            let (tab, system_subtab) = match tab_arg.as_str() {
                "system-services" => (HubTab::System, SystemSubTab::Services),
                "system-tasks" => (HubTab::System, SystemSubTab::Tasks),
                "system-crashes" => (HubTab::System, SystemSubTab::Crashes),
                _ => (HubTab::parse(&args[1]), SystemSubTab::Overview),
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
            let fonts_pair = load_private_fonts();
            let lang = lang_override.unwrap_or_else(Lang::load);
            let theme = theme_override.unwrap_or_else(read_active_theme);

            let width = ((width_dip * i64::from(dpi)) / 96).clamp(640, 3840) as i32;
            let height = ((height_dip * i64::from(dpi)) / 96).clamp(480, 2400) as i32;

            // Load REAL live system state from this PC
            let live_apps = apps::collect_installed_apps();
            let live_notifs = notifs::collect_notif_state();
            let live_audio = if matches!(tab, HubTab::Audio | HubTab::Settings) {
                audio::query_audio_snapshot()
            } else {
                audio::AudioSnapshot::default()
            };
            let live_hz = rustwin_vram::display_mode::list_refresh_rates_for_current_res();
            let mut live_settings = read_settings_snapshot(&live_audio, false, (true, 80), &live_hz);
            live_settings.dnd_on = !live_notifs.banners_enabled;
            let live_startup = collect_startup_rows();

            let mut tracker = CpuDeltaTracker::default();
            std::thread::sleep(Duration::from_millis(80));
            let live_snap = tracker.capture(tab == HubTab::System);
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
            let live_hw = if tab == HubTab::Settings {
                subsystems::collect_hardware_controls()
            } else {
                subsystems::HardwareControlsSnapshot::default()
            };

            let shared = Arc::new(Mutex::new(SharedWorkerData {
                snapshot: Some(live_snap.clone()),
                history: history.clone(),
                settings: live_settings.clone(),
                audio: live_audio.clone(),
                startup: live_startup.clone(),
                paused: AtomicBool::new(false),
                stop: AtomicBool::new(true),
                force_refresh: AtomicBool::new(false),
                active_tab: AtomicU8::new(tab as u8),
                minimized: AtomicBool::new(false),
                entered_settings: AtomicBool::new(false),
            }));

            let selected_app_id = live_apps.first().map(apps::InstalledApp::stable_id);
            let mut app = HubApp {
                hwnd: 0,
                dpi,
                width,
                height,
                fonts_pair,
                surface: GdiSurface::default(),
                icon_cache: IconCache::default(),
                lang,
                theme,
                theme_locked: true,
                onboarding_active,
                tab,
                sort_col: SortCol::Cpu,
                sort_asc: false,
                tree_view: false,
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
                audio_scroll: 0,
                about_scroll: 0,
                settings_scroll: 0,
                settings_max_scroll: 0,
                system_scroll: 0,
                system_max_scroll: 0,
                paint_clip: None,
                display_cli: DisplayCliQueue::inert(),
                display_cli_error: None,
                hover_pt: (-1, -1),
                hovered_hit: None,
                tracking_mouse: false,
                dragging_slider: None,
                last_slider_apply: Instant::now(),
                toast_msg: String::new(),
                toast_is_err: false,
                toast_until: None,
                hits: Vec::with_capacity(128),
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
                hz_seq: 0,
                apps: live_apps,
                apps_loading: false,
                apps_loaded: true,
                apps_search: String::new(),
                apps_sort: AppSortCol::Name,
                apps_sort_asc: true,
                selected_app_id,
                apps_scroll: 0,
                last_apps_vis_rows: 12,
                apps_bg: Arc::new(Mutex::new(None)),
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
                hw_controls: live_hw,
                hw_controls_loading: false,
                hw_controls_bg: Arc::new(Mutex::new(None)),
                subsystem_mutation_result: Arc::new(Mutex::new(None)),
            };

            app.paint_offscreen();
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
        && try_focus_existing_hub(opts.tab)
    {
        return;
    }

    let fonts_pair = load_private_fonts();
    let initial_lang = opts.lang_override.unwrap_or_else(Lang::load);
    let initial_theme = opts.theme_override.unwrap_or_else(read_active_theme);
    let theme_locked = opts.theme_override.is_some();
    let initial_startup = collect_startup_rows();

    // Keep the Win32 GUI thread free of COM MTA initialization; worker thread populates live audio on tick 0.
    let initial_audio = audio::AudioSnapshot::default();
    let shared = Arc::new(Mutex::new(SharedWorkerData {
        snapshot: None,
        history: TelemetryHistory::default(),
        settings: SettingsState::default(),
        audio: initial_audio.clone(),
        startup: initial_startup.clone(),
        paused: AtomicBool::new(false),
        stop: AtomicBool::new(false),
        force_refresh: AtomicBool::new(true),
        active_tab: AtomicU8::new(opts.tab as u8),
        minimized: AtomicBool::new(false),
        entered_settings: AtomicBool::new(opts.tab == HubTab::Settings),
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
    let init_w = ((work.width() * 62) / 100).clamp(960, 2100);
    let init_h = ((work.height() * 72) / 100).clamp(640, 1400);
    let init_x = work.left + (work.width() - init_w) / 2;
    let init_y = work.top + (work.height() - init_h) / 2;

    let hwnd = unsafe {
        CreateWindowExW(
            0,
            cls_w.as_ptr(),
            title_w.as_ptr(),
            WS_OVERLAPPEDWINDOW | WS_VISIBLE | WS_CLIPCHILDREN,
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

    // Allow unelevated callers (rustwin-bar / CLI) to send WM_COPYDATA tab switches if elevated
    unsafe {
        let _ = ChangeWindowMessageFilterEx(hwnd, WM_COPYDATA, MSGFLT_ALLOW, null_mut());
        let dark: i32 = i32::from(initial_theme.is_dark());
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
        if let Some(ico) = rustwin_vram::window_identity::resolve_os_icon_path() {
            let ico_w = to_wide_nul(&ico.to_string_lossy());
            let hico = LoadImageW(0, ico_w.as_ptr(), IMAGE_ICON, 0, 0, LR_LOADFROMFILE | LR_DEFAULTSIZE);
            if hico != 0 {
                let _ = SendMessageW(hwnd, WM_SETICON, 0, hico);
                let _ = SendMessageW(hwnd, WM_SETICON, 1, hico);
            }
        }
    }

    let dpi = unsafe { GetDpiForWindow(hwnd) }.max(96);
    let mut cr = Rect::default();
    unsafe {
        let _ = GetClientRect(hwnd, &mut cr);
    }

    let app = Box::new(RefCell::new(HubApp {
        hwnd,
        dpi,
        width: cr.width(),
        height: cr.height(),
        fonts_pair,
        surface: GdiSurface::default(),
        icon_cache: IconCache::default(),
        lang: initial_lang,
        theme: initial_theme,
        theme_locked,
        onboarding_active: opts.force_onboarding || is_onboarding_needed(),
        tab: opts.tab,
        sort_col: SortCol::Cpu,
        sort_asc: false,
        tree_view: false,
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
        audio_scroll: 0,
        about_scroll: 0,
        settings_scroll: 0,
        settings_max_scroll: 0,
        system_scroll: 0,
        system_max_scroll: 0,
        paint_clip: None,
        display_cli: DisplayCliQueue::spawn(hwnd),
        display_cli_error: None,
        hover_pt: (-1, -1),
        hovered_hit: None,
        tracking_mouse: false,
        dragging_slider: None,
        last_slider_apply: Instant::now() - Duration::from_secs(1),
        toast_msg: String::new(),
        toast_is_err: false,
        toast_until: None,
        hits: Vec::with_capacity(128),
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
        hz_seq: 0,
        apps: Vec::new(),
        apps_loading: false,
        apps_loaded: false,
        apps_search: String::new(),
        apps_sort: AppSortCol::Name,
        apps_sort_asc: true,
        selected_app_id: None,
        apps_scroll: 0,
        last_apps_vis_rows: 12,
        apps_bg: Arc::new(Mutex::new(None)),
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
        system_subtab: SystemSubTab::Overview,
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
        hw_controls: subsystems::HardwareControlsSnapshot::default(),
        hw_controls_loading: false,
        hw_controls_bg: Arc::new(Mutex::new(None)),
        subsystem_mutation_result: Arc::new(Mutex::new(None)),
    }));
    app.borrow_mut().apply_dwm_chrome();
    if opts.tab == HubTab::System {
        app.borrow().start_cache_scan_bg();
    } else if opts.tab == HubTab::Apps {
        app.borrow_mut().start_apps_scan_bg();
    } else if opts.tab == HubTab::Notifications {
        app.borrow_mut().start_notifs_scan_bg();
    } else if opts.tab == HubTab::Settings {
        app.borrow_mut().start_hw_controls_scan_bg();
    }

    let app_ptr: *const RefCell<HubApp> = &*app;
    unsafe {
        let _ = SetWindowLongPtrW(hwnd, GWLP_USERDATA, app_ptr as isize);
        let _ = SetTimer(hwnd, 1, 500, null());
        let _ = ShowWindow(hwnd, SW_SHOW);
        let _ = SetForegroundWindow(hwnd);
    }

    // Tab- and minimized-aware background worker:
    // - Zero polling when minimized
    // - Zero periodic 4.5s DDC/CI I2C stutters (DDC probed ONLY on startup, Refresh, or entering Settings)
    // - Smooth 200ms live WASAPI peak meters when viewing the Audio tab!
    let bg_shared = Arc::clone(&shared);
    let bg_hwnd = hwnd;
    let worker = std::thread::Builder::new()
        .name("rustwin-hub-worker".into())
        .spawn(move || {
            let mut tracker = CpuDeltaTracker::default();
            std::thread::sleep(Duration::from_millis(100));
            let mut tick: u64 = 0;
            let mut last_sys_capture = Instant::now() - Duration::from_secs(10);
            let mut last_audio_snap = audio::AudioSnapshot::default();
            let mut cached_br: (bool, u32) = (false, 80);
            let mut cached_hz: Vec<u32> = Vec::new();
            loop {
                let (stop, paused, force, tab_u8, minimized, entered_settings) = if let Ok(g) = bg_shared.lock() {
                    (
                        g.stop.load(Ordering::Acquire),
                        g.paused.load(Ordering::Acquire),
                        g.force_refresh.swap(false, Ordering::AcqRel),
                        g.active_tab.load(Ordering::Acquire),
                        g.minimized.load(Ordering::Acquire),
                        g.entered_settings.swap(false, Ordering::AcqRel),
                    )
                } else {
                    (true, false, false, 0, false, false)
                };
                if stop {
                    break;
                }
                if minimized && !force && tick > 0 {
                    std::thread::sleep(Duration::from_millis(200));
                    continue;
                }

                let cur_tab = HubTab::from_u8(tab_u8);
                let sys_due = tick == 0 || force || last_sys_capture.elapsed() >= Duration::from_millis(1500);
                let mut updated = false;

                if cur_tab == HubTab::Audio || cur_tab == HubTab::Settings || tick == 0 || force {
                    last_audio_snap = audio::query_audio_snapshot();
                    if let Ok(mut g) = bg_shared.lock() {
                        g.audio = last_audio_snap.clone();
                    }
                    updated = true;
                }

                if (!paused || force || tick == 0) && sys_due {
                    last_sys_capture = Instant::now();
                    let full_audit = tick == 0 || force || cur_tab == HubTab::System;
                    let snap = tracker.capture(full_audit);
                    let vram_pct = if snap.vram_total_mb > 0.0 {
                        (snap.vram_used_mb / snap.vram_total_mb * 100.0) as f32
                    } else {
                        0.0
                    };
                    let probe_ddc = tick == 0 || force || entered_settings;
                    let hw = if tick == 0 || force || entered_settings || cur_tab == HubTab::Settings {
                        let s = read_settings_snapshot(&last_audio_snap, probe_ddc, cached_br, &cached_hz);
                        cached_br = (s.brightness_supported, s.brightness_pct);
                        cached_hz = s.available_hz.clone();
                        Some(s)
                    } else {
                        None
                    };
                    let st = if tick == 0 || force {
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
                            g.startup = s;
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
}
