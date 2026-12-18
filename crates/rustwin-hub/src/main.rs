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
mod audio;
mod data;
mod gdi;
mod i18n;
mod icons;
mod onboarding;
mod theme;

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use data::{
    ABOVE_NORMAL_PRIORITY_CLASS, BELOW_NORMAL_PRIORITY_CLASS, CpuDeltaTracker,
    HIGH_PRIORITY_CLASS, IDLE_PRIORITY_CLASS, NORMAL_PRIORITY_CLASS, ProcItem, SettingsState,
    SortCol, StartupRow, SystemSnapshot, TelemetryHistory, collect_startup_rows,
    copy_text_to_clipboard, delete_hkcu_startup_row, ensure_rustwind_running, is_onboarding_needed,
    is_protected_process, kill_process_safe, kill_process_tree, lock_workstation,
    mark_onboarding_done, open_file_location, read_settings_snapshot, relaunch_as_admin,
    run_cli_bg, run_cli_bg_checked, run_new_task, save_hotkeys_profile,
    set_process_priority_class, to_wide_nul, toggle_process_eco, toggle_startup_row,
};
use gdi::{
    GdiSurface, PixelCanvas, Rect, draw_clipped_table_header, draw_round_box, draw_scrollbar,
    draw_speaker_glyph, draw_text, draw_top_specular, fill_solid, measure_text_width,
};
use i18n::{Lang, ProcPriority, tr};
use icons::IconCache;
use theme::{FontPair, Palette, UiTheme, load_private_fonts, persist_hub_theme, read_active_theme};

const HUB_CLASS_NAME: &str = "RustWinHubWndClass";
const HUB_COPYDATA_MAGIC: usize = 0x5257_4855; // "RWHU"

const WM_DESTROY: u32 = 0x0002;
const WM_SIZE: u32 = 0x0005;
const WM_PAINT: u32 = 0x000F;
const WM_ERASEBKGND: u32 = 0x0014;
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
const WM_APP_DATA: u32 = 0x8001;
const WM_APP_CLI_ERR: u32 = 0x8002;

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
const VK_6: usize = 0x36;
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
}

#[link(name = "user32")]
unsafe extern "system" {
    fn SetProcessDpiAwarenessContext(ctx: isize) -> i32;
    fn GetDpiForWindow(hwnd: isize) -> u32;
    fn SystemParametersInfoW(action: u32, param: u32, pv: *mut c_void, winini: u32) -> i32;
    fn FindWindowW(class: *const u16, title: *const u16) -> isize;
    fn SendMessageW(hwnd: isize, msg: u32, wp: usize, lp: isize) -> isize;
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
}

#[link(name = "dwmapi")]
unsafe extern "system" {
    fn DwmSetWindowAttribute(hwnd: isize, attr: u32, val: *const c_void, cb: u32) -> i32;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum HubTab {
    Processes = 0,
    Audio = 1,
    Settings = 2,
    Startup = 3,
    System = 4,
    About = 5,
}

impl HubTab {
    fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Audio,
            2 => Self::Settings,
            3 => Self::Startup,
            4 => Self::System,
            5 => Self::About,
            _ => Self::Processes,
        }
    }
    fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "audio" | "mixer" | "sound" | "звук" | "микшер" => Self::Audio,
            "settings" | "настройки" | "hw" | "hardware" => Self::Settings,
            "startup" | "autostart" | "автозагрузка" => Self::Startup,
            "system" | "basis" | "health" | "система" => Self::System,
            "about" | "help" | "hotkeys" | "справка" | "хоткеи" => Self::About,
            _ => Self::Processes,
        }
    }
    fn next(self, backward: bool) -> Self {
        let cur = self as u8;
        let next = if backward { (cur + 5) % 6 } else { (cur + 1) % 6 };
        Self::from_u8(next)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SliderKind {
    Volume,
    MicVolume,
    Brightness,
    NightStrength,
    AppVolume(u32),
}

#[derive(Debug, Clone)]
enum ConfirmAction {
    KillProc { pid: u32, name: String },
    DeleteStartup { idx: usize, name: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
    SelectStartup(usize),
    ToggleStartupSelected,
    RequestDeleteStartup,
    CleanDiskCaches,
    RefreshAll,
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
    selected_startup: Option<usize>,
    startup_scroll: usize,
    last_startup_vis_rows: usize,
    audio_scroll: usize,
    about_scroll: usize,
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

    fn sync_from_worker(&mut self) {
        if let Ok(g) = self.shared.lock() {
            if let Some(ref s) = g.snapshot {
                self.snap = Some(s.clone());
                self.proc_cache_dirty = true;
            }
            self.history = g.history.clone();
            if self.dragging_slider.is_none() {
                self.settings = g.settings.clone();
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
                // Re-locate exact cloned row in case background worker refreshed `self.startup` while menu was open
                if let Some(live_idx) = self.startup.iter().position(|r| {
                    r.scope == row.scope && r.name == row.name && r.command == row.command
                }) {
                    self.selected_startup = Some(live_idx);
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
                let procs = self.snap.as_ref().map_or(&[][..], |s| s.procs.as_slice());
                match kill_process_tree(pid, &item.name, procs, lang) {
                    Ok(m) => {
                        self.set_toast(m, false);
                        self.selected_pid = None;
                        if let Ok(g) = self.shared.lock() {
                            g.force_refresh.store(true, Ordering::Release);
                        }
                    }
                    Err(e) => self.set_toast(e, true),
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
                    run_cli_bg(vec!["brightness".into(), clamped.to_string()]);
                    self.set_toast(
                        format!(
                            "{} → {clamped}%",
                            tr(self.lang, "Яркость монитора", "Display brightness")
                        ),
                        false,
                    );
                }
                SliderKind::NightStrength => {
                    if clamped == 0 {
                        run_cli_bg(vec!["night".into(), "off".into()]);
                        self.set_toast(
                            tr(self.lang, "Ночной свет выключен", "Night light off"),
                            false,
                        );
                    } else {
                        run_cli_bg(vec!["night".into(), clamped.to_string()]);
                        self.set_toast(
                            format!("{} → {clamped}%", tr(self.lang, "Ночной свет", "Night light")),
                            false,
                        );
                    }
                }
            }
        }
    }

    fn execute_confirm(&mut self) {
        let Some(action) = self.confirm.take() else {
            return;
        };
        match action {
            ConfirmAction::KillProc { pid, name } => match kill_process_safe(pid, &name, self.lang) {
                Ok(msg) => {
                    self.set_toast(msg, false);
                    self.selected_pid = None;
                    if let Ok(g) = self.shared.lock() {
                        g.force_refresh.store(true, Ordering::Release);
                    }
                }
                Err(e) => self.set_toast(e, true),
            },
            ConfirmAction::DeleteStartup { idx, .. } => {
                if let Some(row) = self.startup.get(idx).cloned() {
                    match delete_hkcu_startup_row(&row, self.lang) {
                        Ok(m) => {
                            self.set_toast(m, false);
                            self.startup = collect_startup_rows();
                            self.selected_startup = None;
                        }
                        Err(e) => self.set_toast(e, true),
                    }
                }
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
                        self.confirm = Some(ConfirmAction::KillProc { pid, name });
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
                self.settings.night_on = !self.settings.night_on;
                if self.settings.night_on {
                    let s = if self.settings.night_strength == 0 {
                        35
                    } else {
                        self.settings.night_strength
                    };
                    self.settings.night_strength = s;
                    run_cli_bg(vec!["night".into(), s.to_string()]);
                    self.set_toast(
                        format!(
                            "{} ({s}%)",
                            tr(self.lang, "Ночной режим включён", "Night light enabled")
                        ),
                        false,
                    );
                } else {
                    run_cli_bg(vec!["night".into(), "off".into()]);
                    self.set_toast(
                        tr(self.lang, "Ночной режим выключен", "Night light disabled"),
                        false,
                    );
                }
            }
            HitAction::ToggleDnd => {
                self.settings.dnd_on = !self.settings.dnd_on;
                run_cli_bg(vec![
                    "notify".into(),
                    "dnd".into(),
                    if self.settings.dnd_on {
                        "on".into()
                    } else {
                        "off".into()
                    },
                ]);
                self.set_toast(
                    if self.settings.dnd_on {
                        tr(self.lang, "Не беспокоить (DND) ВКЛ", "Do Not Disturb ON")
                    } else {
                        tr(self.lang, "Не беспокоить (DND) ВЫКЛ", "Do Not Disturb OFF")
                    },
                    false,
                );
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
                let dir_s = dir.to_string_lossy().to_string();
                let _ = run_new_task(&dir_s, false, self.lang);
                self.set_toast(
                    format!(
                        "{}: {dir_s}",
                        tr(self.lang, "Открыта папка восстановления", "Opened recovery folder")
                    ),
                    false,
                );
            }
            HitAction::OpenDataDir => {
                let dir = rustwin_vram::crash_guard::crash_dir();
                let _ = std::fs::create_dir_all(&dir);
                let dir_s = dir.to_string_lossy().to_string();
                let _ = run_new_task(&dir_s, false, self.lang);
                self.set_toast(
                    format!("{}: {dir_s}", tr(self.lang, "Открыто", "Opened")),
                    false,
                );
            }
            HitAction::SelectStartup(idx) => {
                self.selected_startup = Some(idx);
                self.confirm = None;
            }
            HitAction::ToggleStartupSelected => {
                if let Some(idx) = self.selected_startup
                    && let Some(row) = self.startup.get(idx).cloned()
                {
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
                if let Some(idx) = self.selected_startup
                    && let Some(row) = self.startup.get(idx).cloned()
                {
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
                            idx,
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
            HitAction::CleanDiskCaches => {
                run_cli_bg(vec!["clean".into(), "--apply".into(), "--quiet".into()]);
                if let Ok(g) = self.shared.lock() {
                    g.force_refresh.store(true, Ordering::Release);
                }
                self.set_toast(
                    tr(
                        self.lang,
                        "Запущена безопасная очистка кэшей...",
                        "Safe cache cleanup started...",
                    ),
                    false,
                );
            }
            HitAction::RefreshAll => {
                self.startup = collect_startup_rows();
                if let Ok(g) = self.shared.lock() {
                    g.force_refresh.store(true, Ordering::Release);
                }
                self.set_toast(tr(self.lang, "Данные обновлены", "Data refreshed"), false);
            }
        }
    }

    // ---------------- Zero-Allocation Cached Double-Buffered GDI Rendering ----------------

    fn paint(&mut self, screen_hdc: isize) {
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

        // 1. Seamless Header Bar with real brand icon + Unbounded wordmark + Win11 underline tabs
        let hdr_h = self.dip(54);
        fill_solid(mem_dc, Rect::new(0, 0, w, hdr_h), p.surface);
        fill_solid(mem_dc, Rect::new(0, hdr_h - 1, w, 1), p.border);

        let pad = self.dip(16);
        let ico_sz = self.dip(22).max(16);
        if !self
            .icon_cache
            .draw_brand_icon(mem_dc, pad, (hdr_h - ico_sz) / 2, ico_sz)
        {
            let dot = Rect::new(pad + self.dip(4), (hdr_h - self.dip(10)) / 2, self.dip(10), self.dip(10));
            draw_round_box(mem_dc, dot, p.accent, p.accent, self.dip(10));
        }
        draw_text(
            mem_dc,
            f_brand,
            p.text,
            "RUSTWIN",
            Rect::new(pad + ico_sz + self.dip(10), 0, self.dip(126), hdr_h),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );

        let tabs = [
            (HubTab::Processes, tr(self.lang, "Процессы", "Processes")),
            (HubTab::Audio, tr(self.lang, "Звук", "Audio")),
            (HubTab::Settings, tr(self.lang, "Настройки", "Settings")),
            (HubTab::Startup, tr(self.lang, "Автозагрузка", "Startup")),
            (HubTab::System, tr(self.lang, "Система", "System")),
            (HubTab::About, tr(self.lang, "Справка", "About")),
        ];
        let mut tx = pad + ico_sz + self.dip(132);
        let ty = self.dip(8);
        let th = hdr_h - self.dip(12);
        for (t, lbl) in tabs {
            let tw = (measure_text_width(mem_dc, f_sub, lbl) + self.dip(26)).max(self.dip(64));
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
                f_sub,
                if active { p.accent } else if hovered { p.text } else { p.muted },
                lbl,
                Rect::new(rc.left, rc.top, rc.width(), rc.height() - self.dip(4)),
                DT_CENTER | DT_VCENTER | DT_SINGLELINE,
            );
            if active {
                // Crisp 3px bottom accent bar (Linear/Win11 tab indicator)
                let ind_w = (rc.width() - self.dip(16)).max(self.dip(24));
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
            tx += tw + self.dip(4);
        }

        // Right-side [RU|EN] toggle pill + Live Telemetry Pill
        let lang_w = self.dip(44);
        let lang_rc = Rect::new(w - pad - lang_w, (hdr_h - self.dip(28)) / 2, lang_w, self.dip(28));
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
        let st_w = self.dip(272);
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
                DT_CENTER | DT_VCENTER | DT_SINGLELINE,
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
                    "Нативный Win32 Hub (0.0 MiB VRAM) · Ctrl+1..6 / Tab — вкладки · F5 — обновить · Ctrl+C — копировать · ПКМ — меню",
                    "Native Win32 Hub (0.0 MiB VRAM) · Ctrl+1..6 / Tab — tabs · F5 — refresh · Ctrl+C — copy · Right-click — menu",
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

        self.surface.present(screen_hdc);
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

        // 2. Search + Quick Sort + Tree + Pause Bar
        let tb_y = area.top + kpi_h + gap;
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
            if self.paused { p.accent_ink } else { p.text },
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
        if let Some(ConfirmAction::KillProc { pid, ref name }) = self.confirm {
            let prompt = format!(
                "{} {name} (PID {pid})?",
                tr(lang, "Завершить процесс", "Terminate process")
            );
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
            self.draw_btn(hdc, f_sub, p, b1, tr(lang, "Запуск", "Run"), p.accent, p.accent_ink, HitAction::RunTaskOpen);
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
                if has_sel { p.accent_ink } else { p.muted },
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
            p.accent_ink,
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
        let gap = self.dip(16);
        let col_w = (area.width() - gap) / 2;
        let left_x = area.left;
        let right_x = area.left + col_w + gap;

        // ---- LEFT COLUMN: Phone-style interactive sliders & toggles ----
        let card_l = Rect::new(left_x, area.top, col_w, area.height());
        draw_round_box(hdc, card_l, p.surface, p.border, self.dip(12));
        draw_top_specular(hdc, card_l, p.specular, self.dip(12));
        let ip = self.dip(18);
        let mut y = card_l.top + self.dip(16);
        draw_text(
            hdc,
            f_title,
            p.text,
            tr(lang, "Экран, звук и комфорт", "Display, Audio & Comfort"),
            Rect::new(left_x + ip, y, col_w - ip * 2, self.dip(24)),
            DT_LEFT | DT_SINGLELINE,
        );
        y += self.dip(34);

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
        let mute_rc = Rect::new(left_x + ip, y, self.dip(168), self.dip(32));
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
            if self.settings.muted { p.accent_ink } else { p.text },
            HitAction::ToggleMute,
        );
        y += self.dip(46);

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
        y += self.dip(14);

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

        let nl_btn = Rect::new(left_x + ip, y, (col_w - ip * 2 - self.dip(10)) / 2, self.dip(36));
        let dnd_btn = Rect::new(nl_btn.right + self.dip(10), y, nl_btn.width(), self.dip(36));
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
            if self.settings.night_on { p.accent_ink } else { p.text },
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
            if self.settings.dnd_on { p.accent_ink } else { p.text },
            HitAction::ToggleDnd,
        );
        y += self.dip(48);

        // Compact Hotkey Profile selector (AltGr-safe) directly on Left Column bottom!
        let hk_hdr = if self.settings.altgr_detected {
            tr(lang, "Хоткеи (обнаружен AltGr → SAFE)", "Hotkeys (AltGr detected → SAFE)")
        } else {
            tr(lang, "Профиль горячих клавиш", "Global Hotkey Profile")
        };
        draw_text(
            hdc,
            f_sub,
            p.muted,
            hk_hdr,
            Rect::new(left_x + ip, y, col_w - ip * 2, self.dip(20)),
            DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        y += self.dip(24);
        let hk_opts = [
            ("auto", "AUTO"),
            ("safe", "SAFE"),
            ("classic", "CLASSIC"),
            ("off", "OFF"),
        ];
        let hk_w = (col_w - ip * 2 - self.dip(18)) / 4;
        for (i, (id, lbl)) in hk_opts.iter().enumerate() {
            let hrc = Rect::new(left_x + ip + i as i32 * (hk_w + self.dip(6)), y, hk_w, self.dip(32));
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

        // ---- RIGHT COLUMN: OS Mode + 5 Themes (incl. Daylight Studio) + Quick OS Actions ----
        let card_r = Rect::new(right_x, area.top, col_w, area.height());
        draw_round_box(hdc, card_r, p.surface, p.border, self.dip(12));
        draw_top_specular(hdc, card_r, p.specular, self.dip(12));
        let mut ry = card_r.top + self.dip(16);
        draw_text(
            hdc,
            f_title,
            p.text,
            tr(lang, "Режим RustWin OS", "RustWin OS Profile"),
            Rect::new(right_x + ip, ry, col_w - ip * 2, self.dip(24)),
            DT_LEFT | DT_SINGLELINE,
        );
        ry += self.dip(30);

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
            tr(lang, "Тема оформления (4 Dark + Light)", "Theme (4 Dark + Light)"),
            Rect::new(right_x + ip, ry, col_w - ip * 2, self.dip(24)),
            DT_LEFT | DT_SINGLELINE,
        );
        ry += self.dip(28);

        // 5 Themes neatly laid out: Row 1 = 3 cards, Row 2 = 2 cards
        let th_h = self.dip(38);
        let row1_w = (col_w - ip * 2 - self.dip(16)) / 3;
        for (i, t) in UiTheme::ALL.iter().enumerate() {
            let rc = if i < 3 {
                Rect::new(
                    right_x + ip + i as i32 * (row1_w + self.dip(8)),
                    ry,
                    row1_w,
                    th_h,
                )
            } else {
                let c = (i - 3) as i32;
                Rect::new(
                    right_x + ip + c * (bw + self.dip(10)),
                    ry + th_h + self.dip(8),
                    bw,
                    th_h,
                )
            };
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
            draw_round_box(
                hdc,
                Rect::new(rc.left + self.dip(10), rc.top + self.dip(11), self.dip(16), self.dip(16)),
                tp.bg,
                tp.accent,
                self.dip(8),
            );
            draw_round_box(
                hdc,
                Rect::new(rc.left + self.dip(14), rc.top + self.dip(15), self.dip(8), self.dip(8)),
                tp.accent,
                tp.accent,
                self.dip(4),
            );
            draw_text(
                hdc,
                f_body,
                p.text,
                t.title(),
                Rect::new(rc.left + self.dip(32), rc.top, rc.width() - self.dip(38), th_h),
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
            canvas.draw_circle_aa(
                cx,
                cy,
                if hovered { thumb_r + 1.2 } else { thumb_r },
                p.surface,
                fill_col,
            );
            canvas.draw_circle_aa(cx, cy, (thumb_r * 0.44).max(2.5), fill_col, fill_col);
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
            if self.audio.master_muted { p.accent_ink } else { p.text },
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
                if self.audio.mic_muted { p.accent_ink } else { p.text },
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
                if s.muted { p.accent_ink } else if s.active { p.cyan } else { p.text },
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
        let items: Vec<(usize, StartupRow)> = filtered_ids
            .iter()
            .skip(self.startup_scroll)
            .take(vis)
            .filter_map(|&i| self.startup.get(i).cloned().map(|r| (i, r)))
            .collect();
        for (vi, (idx, row)) in items.iter().enumerate() {
            let ry = tbl_rc.top + th_h + self.dip(2) + vi as i32 * row_h;
            let rrc = Rect::new(
                tbl_rc.left + self.dip(4),
                ry,
                inner_w - self.dip(6),
                row_h - self.dip(2),
            );
            let sel = self.selected_startup == Some(*idx);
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
                action: HitAction::SelectStartup(*idx),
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
                p.accent_ink,
                HitAction::ToggleStartupSelected,
            );
            self.draw_btn(
                hdc,
                f_sub,
                p,
                b2,
                tr(lang, "Удалить / В архив", "Remove / Archive"),
                p.coral,
                p.accent_ink,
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
        let gap = self.dip(10);
        let disk_h = self.dip(70);
        let disks = self
            .snap
            .as_ref()
            .map(|s| s.disks.clone())
            .unwrap_or_default();
        let shown: Vec<_> = disks.iter().take(6).collect();
        let dn = shown.len().max(1) as i32;
        let dw = (area.width() - gap * (dn - 1)) / dn;
        for (i, d) in shown.iter().enumerate() {
            let dx = area.left + i as i32 * (dw + gap);
            let rc = Rect::new(dx, area.top, dw, disk_h);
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

        let box_top = area.top + disk_h + gap;
        let box_rc = Rect::new(area.left, box_top, area.width(), (area.bottom - box_top).max(120));
        draw_round_box(hdc, box_rc, p.surface, p.border, self.dip(10));
        draw_top_specular(hdc, box_rc, p.specular, self.dip(10));

        let ip = self.dip(16);
        let btn_ref_rc = Rect::new(
            box_rc.right - ip - self.dip(98),
            box_rc.top + self.dip(8),
            self.dip(98),
            self.dip(28),
        );
        let btn_clean_rc = Rect::new(
            btn_ref_rc.left - self.dip(8) - self.dip(142),
            box_rc.top + self.dip(8),
            self.dip(142),
            self.dip(28),
        );
        self.draw_btn(
            hdc,
            f_small,
            p,
            btn_clean_rc,
            tr(lang, "Очистить кэши", "Clean Caches"),
            p.pill_bg,
            p.green,
            HitAction::CleanDiskCaches,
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
                "Windows NT Basis ({}/{}) · {} {:.3} ms · FG: {} · rustwind={}",
                sn.basis.applied_count,
                sn.basis.total_count,
                tr(lang, "Таймер", "Timer"),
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
                    (btn_clean_rc.left - box_rc.left - ip - self.dip(12)).max(160),
                    self.dip(24),
                ),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );

            let row_h = ((box_rc.height() - self.dip(50)) / 9).clamp(self.dip(28), self.dip(42));
            for (i, chk) in sn.basis.checks.iter().enumerate() {
                let ry = box_rc.top + self.dip(42) + i as i32 * row_h;
                if ry + row_h > box_rc.bottom - self.dip(4) {
                    break;
                }
                if i % 2 == 1 {
                    fill_solid(
                        hdc,
                        Rect::new(box_rc.left + self.dip(6), ry, box_rc.width() - self.dip(12), row_h - 1),
                        p.surface_alt,
                    );
                }
                let badge_rc = Rect::new(
                    box_rc.left + ip,
                    ry + (row_h - self.dip(20)) / 2,
                    self.dip(54),
                    self.dip(20),
                );
                let bcol = if chk.applied { p.green } else { p.coral };
                draw_round_box(hdc, badge_rc, p.track, bcol, self.dip(5));
                draw_text(
                    hdc,
                    f_mono_s,
                    bcol,
                    if chk.applied { "PASS" } else { "WARN" },
                    badge_rc,
                    DT_CENTER | DT_VCENTER | DT_SINGLELINE,
                );

                let tx = badge_rc.right + self.dip(12);
                let title_w = (box_rc.width() / 2) - self.dip(90);
                draw_text(
                    hdc,
                    f_body,
                    p.text,
                    chk.title,
                    Rect::new(tx, ry, title_w.max(160), row_h),
                    DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                );
                let vx = tx + title_w.max(160) + self.dip(10);
                let vw = (box_rc.right - ip - vx).max(100);
                draw_text(
                    hdc,
                    f_mono_s,
                    p.muted,
                    &chk.current,
                    Rect::new(vx, ry, vw, row_h),
                    DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                );
            }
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
        draw_text(hdc, font, fg, label, rc, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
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
                    let hit_idx = app.hits.iter().rev().find_map(|z| {
                        if z.rect.contains(x, y)
                            && let HitAction::SelectStartup(idx) = z.action
                        {
                            Some(idx)
                        } else {
                            None
                        }
                    })?;
                    let row = app.startup.get(hit_idx).cloned()?;
                    app.selected_startup = Some(hit_idx);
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
            let expired = cell.try_borrow_mut().is_ok_and(|mut app| {
                if app.toast_until.is_some_and(|u| Instant::now() >= u) {
                    app.toast_until = None;
                    true
                } else {
                    false
                }
            });
            if expired {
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
                    .map(|z| (z.action, z.rect));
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
                    match app.tab {
                        HubTab::Processes => {
                            app.proc_scroll = app.proc_scroll.saturating_add_signed(step);
                        }
                        HubTab::Audio => {
                            app.audio_scroll = app.audio_scroll.saturating_add_signed(step);
                        }
                        HubTab::Startup => {
                            app.startup_scroll = app.startup_scroll.saturating_add_signed(step);
                        }
                        HubTab::About => {
                            app.about_scroll = app.about_scroll.saturating_add_signed(step);
                        }
                        _ => {}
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
                if app.confirm.is_some() {
                    match wp {
                        VK_RETURN => app.execute_confirm(),
                        VK_ESCAPE => app.confirm = None,
                        _ => {}
                    }
                } else if wp == VK_F1 {
                    app.trigger_action(HitAction::Tab(HubTab::About));
                } else if wp == VK_F5 {
                    app.trigger_action(HitAction::RefreshAll);
                } else if wp == VK_TAB && !app.run_bar_active {
                    let next_tab = app.tab.next(shift);
                    app.trigger_action(HitAction::Tab(next_tab));
                } else if ctrl && matches!(wp, VK_1..=VK_6) {
                    app.trigger_action(HitAction::Tab(HubTab::from_u8((wp - VK_1) as u8)));
                } else if ctrl && wp == VK_R && app.tab == HubTab::Processes {
                    app.trigger_action(HitAction::ToggleRunBar);
                } else if ctrl && wp == VK_F && app.tab == HubTab::Processes {
                    app.run_bar_active = false;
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
                    if let Some(idx) = app.selected_startup
                        && let Some(row) = app.startup.get(idx)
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
                            let cur_pos = app
                                .selected_startup
                                .and_then(|s| ids.iter().position(|&x| x == s));
                            let next_pos = cur_pos.map_or(0, |p| p.saturating_sub(1));
                            app.selected_startup = Some(ids[next_pos]);
                            if next_pos < app.startup_scroll {
                                app.startup_scroll = next_pos;
                            }
                        }
                        VK_DOWN if !ids.is_empty() => {
                            let cur_pos = app
                                .selected_startup
                                .and_then(|s| ids.iter().position(|&x| x == s));
                            let next_pos = cur_pos.map_or(0, |p| (p + 1).min(ids.len() - 1));
                            app.selected_startup = Some(ids[next_pos]);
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
                }
            }
            unsafe {
                let _ = InvalidateRect(hwnd, null(), 0);
            }
            0
        }
        WM_CHAR => {
            let repaint = cell.try_borrow_mut().is_ok_and(|mut app| {
                if app.confirm.is_none()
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
                    } else if app.tab == HubTab::Startup
                        && !(ch == ' ' && app.startup_search.is_empty())
                        && app.startup_search.len() < 48
                    {
                        app.startup_search.push(ch);
                        app.startup_scroll = 0;
                        return true;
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
            if let Ok(app) = cell.try_borrow()
                && let Ok(g) = app.shared.lock()
            {
                g.stop.store(true, Ordering::Release);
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
            "--audio" | "--mixer" => tab = HubTab::Audio,
            "--settings" => tab = HubTab::Settings,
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
    unsafe {
        let _ = SendMessageW(existing, WM_COPYDATA, 0, (&raw const cds) as isize);
    }
    true
}

fn main() {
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
        selected_startup: None,
        startup_scroll: 0,
        last_startup_vis_rows: 12,
        audio_scroll: 0,
        about_scroll: 0,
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
    }));
    app.borrow_mut().apply_dwm_chrome();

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
                        let s = read_settings_snapshot(&last_audio_snap, probe_ddc, cached_br);
                        cached_br = (s.brightness_supported, s.brightness_pct);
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
}
