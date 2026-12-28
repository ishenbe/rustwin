//! Phone-Style Multi-Theme Quick Settings Control Center Flyout (`Win+Alt+Q` or Bar `ПУЛЬТ`).
//!
//! Zero-VRAM pure Win32 GDI/ClearType sculpted flyout synthesized from the 4 Nano Banana 3 concepts:
//! - 2x2 glowing icon toggle tiles with illuminated top-right LED status pips
//! - 1-click Audio Output Device switcher pill (Headphones / Monitor / VB-Audio via COM IPolicyConfig)
//! - 3 chunky 46 px tactile pill sliders with visible glowing round thumb knobs, GDI vector icons,
//!   circular `-` / `+` steppers, drag capture, and mouse-wheel support
//! - 5-theme live swatch switcher (`Forge`, `Nebula`, `Orbital`, `Studio`, `Light`) synced with Dashboard
//! - 3 sculpted utility pills (`Не спать` / Awake RAII guard, `Экран OFF` 1-click display off, `Инструменты` Hub Tools)
//! - 5 sculpted quick-action footer buttons (`Палитра`, `Задачи`, `Скрин`, `Блок`, `↻ Обновить`)

use std::cell::RefCell;
use std::ffi::{OsStr, c_void};
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::ptr::{null, null_mut};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::comfort::{
    ComfortState, apply_night_light, load_comfort_config, save_active_border_setting,
    save_comfort_config, strength_to_kelvin,
};
use crate::hw_worker::{HwSnapshot, HwWorker, format_net_speed};
use crate::telemetry::AudioInfo;
use crate::theme::{FontFaces, ThemePalette, UiTheme};

const CS_HREDRAW: u32 = 0x0002;
const CS_VREDRAW: u32 = 0x0001;
const WS_POPUP: u32 = 0x8000_0000;
const WS_EX_TOPMOST: u32 = 0x0000_0008;
const WS_EX_TOOLWINDOW: u32 = 0x0000_0080;
const SW_HIDE: i32 = 0;
const SW_SHOW: i32 = 5;
const HWND_TOPMOST: isize = -1;
const SWP_NOACTIVATE: u32 = 0x0010;
const DWMWA_USE_IMMERSIVE_DARK_MODE_BEFORE_20H1: u32 = 19;
const DWMWA_USE_IMMERSIVE_DARK_MODE: u32 = 20;
const DWMWA_WINDOW_CORNER_PREFERENCE: u32 = 33;
const DWMWA_BORDER_COLOR: u32 = 34;
const DWMWCP_ROUND: u32 = 2;
const SM_CXSCREEN: i32 = 0;
const SM_CYSCREEN: i32 = 1;
const SPI_GETWORKAREA: u32 = 0x0030;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

const WM_PAINT: u32 = 0x000F;
const WM_QUERYENDSESSION: u32 = 0x0011;
const WM_ERASEBKGND: u32 = 0x0014;
const WM_ENDSESSION: u32 = 0x0016;
const WM_SETTINGCHANGE: u32 = 0x001A;
const WM_ACTIVATE: u32 = 0x0006;
const WM_SETCURSOR: u32 = 0x0020;
const WM_KEYDOWN: u32 = 0x0100;
const WM_MOUSEMOVE: u32 = 0x0200;
const WM_LBUTTONDOWN: u32 = 0x0201;
const WM_LBUTTONUP: u32 = 0x0202;
const WM_RBUTTONDOWN: u32 = 0x0204;
const WM_MOUSEWHEEL: u32 = 0x020A;
const WM_CAPTURECHANGED: u32 = 0x0215;
const WM_MOUSELEAVE: u32 = 0x02A3;
const WM_DWMCOLORIZATIONCOLORCHANGED: u32 = 0x0320;
const DI_NORMAL: u32 = 0x0003;
const TME_LEAVE: u32 = 0x0000_0002;
const SWP_NOMOVE: u32 = 0x0002;
const SWP_NOZORDER: u32 = 0x0004;
const IDC_ARROW: usize = 32512;
const IDC_HAND: usize = 32649;
const MF_STRING: u32 = 0x0000;
const MF_GRAYED: u32 = 0x0001;
const MF_CHECKED: u32 = 0x0008;
const MF_SEPARATOR: u32 = 0x0800;
const TPM_RETURNCMD: u32 = 0x0100;
const TPM_NONOTIFY: u32 = 0x0080;
const TPM_LEFTALIGN: u32 = 0x0000;
const SW_SHOWNORMAL: i32 = 1;
const WA_INACTIVE: usize = 0;
const VK_TAB: usize = 0x09;
const VK_RETURN: usize = 0x0D;
const VK_SHIFT: i32 = 0x10;
const VK_ESCAPE: usize = 0x1B;
const VK_SPACE: usize = 0x20;
const VK_LEFT: usize = 0x25;
const VK_UP: usize = 0x26;
const VK_RIGHT: usize = 0x27;
const VK_DOWN: usize = 0x28;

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

const BASE_W: i32 = 412;
const BASE_H: i32 = 648;
const QS_CLASS: &str = "RustWinQuickSettingsClass";

#[repr(C)]
struct TrackMouseEvent {
    cb_size: u32,
    dw_flags: u32,
    hwnd_track: isize,
    dw_hover_time: u32,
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
        lpParam: *const c_void,
    ) -> isize;
    fn DefWindowProcW(hWnd: isize, msg: u32, wParam: usize, lParam: isize) -> isize;
    fn DestroyWindow(hWnd: isize) -> i32;
    fn ShowWindow(hWnd: isize, nCmdShow: i32) -> i32;
    fn SetForegroundWindow(hWnd: isize) -> i32;
    fn SetCapture(hWnd: isize) -> isize;
    fn ReleaseCapture() -> i32;
    fn SetWindowPos(
        hWnd: isize,
        hWndInsertAfter: isize,
        x: i32,
        y: i32,
        cx: i32,
        cy: i32,
        uFlags: u32,
    ) -> i32;
    fn InvalidateRect(hWnd: isize, lpRect: *const Rect, bErase: i32) -> i32;
    fn BeginPaint(hWnd: isize, lpPaint: *mut PaintStruct) -> isize;
    fn EndPaint(hWnd: isize, lpPaint: *const PaintStruct) -> i32;
    fn SetWindowLongPtrW(hWnd: isize, nIndex: i32, dwNewLong: isize) -> isize;
    fn GetWindowLongPtrW(hWnd: isize, nIndex: i32) -> isize;
    fn GetDpiForWindow(hwnd: isize) -> u32;
    fn GetSystemMetrics(nIndex: i32) -> i32;
    fn SystemParametersInfoW(uiAction: u32, uiParam: u32, pvParam: *mut c_void, fWinIni: u32) -> i32;
    fn MonitorFromPoint(pt: QsPoint, dwFlags: u32) -> isize;
    fn GetMonitorInfoW(hMonitor: isize, lpmi: *mut QsMonitorInfo) -> i32;
    fn FillRect(hDC: isize, lprc: *const Rect, hbr: isize) -> i32;
    fn FrameRect(hDC: isize, lprc: *const Rect, hbr: isize) -> i32;
    fn DrawTextW(hdc: isize, lpchText: *const u16, cchText: i32, lprc: *mut Rect, format: u32) -> i32;
    fn LockWorkStation() -> i32;
    fn GetKeyState(nVirtKey: i32) -> i16;
    fn LoadCursorW(hInstance: isize, lpCursorName: *const u16) -> isize;
    fn SetCursor(hCursor: isize) -> isize;
    fn TrackMouseEvent(lpEventTrack: *mut TrackMouseEvent) -> i32;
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
    fn ClientToScreen(hWnd: isize, lpPoint: *mut QsPoint) -> i32;
    fn DrawIconEx(
        hdc: isize,
        xLeft: i32,
        yTop: i32,
        hIcon: isize,
        cxWidth: i32,
        cyWidth: i32,
        istepIfAniCur: u32,
        hbrFlickerFreeDraw: isize,
        diFlags: u32,
    ) -> i32;
}

#[link(name = "shell32")]
unsafe extern "system" {
    fn ShellExecuteW(
        hwnd: isize,
        lpOperation: *const u16,
        lpFile: *const u16,
        lpParameters: *const u16,
        lpDirectory: *const u16,
        nShowCmd: i32,
    ) -> isize;
}

#[repr(C)]
#[derive(Clone, Copy)]
struct QsPoint {
    x: i32,
    y: i32,
}

#[repr(C)]
struct QsMonitorInfo {
    cb_size: u32,
    rc_monitor: Rect,
    rc_work: Rect,
    dw_flags: u32,
}

const MONITOR_DEFAULTTONEAREST: u32 = 2;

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
    fn Ellipse(hdc: isize, left: i32, top: i32, right: i32, bottom: i32) -> i32;
    fn MoveToEx(hdc: isize, x: i32, y: i32, lppt: *mut c_void) -> i32;
    fn LineTo(hdc: isize, x: i32, y: i32) -> i32;
    fn SetBkMode(hdc: isize, mode: i32) -> i32;
    fn SetTextColor(hdc: isize, color: u32) -> u32;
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
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

unsafe fn apply_immersive_dark_mode(hwnd: isize, dark: bool) {
    let flag: i32 = i32::from(dark);
    unsafe {
        let hr = DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            (&raw const flag).cast(),
            size_of::<i32>() as u32,
        );
        if hr < 0 {
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWA_USE_IMMERSIVE_DARK_MODE_BEFORE_20H1,
                (&raw const flag).cast(),
                size_of::<i32>() as u32,
            );
        }
    }
}

fn sibling_exe(name: &str) -> PathBuf {
    rustwin_vram::paths::sibling_exe(name)
}

/// Maps Quick Settings theme switches across the Windows Native (`UiTheme::System`) <-> RustWin
/// boundary to the corresponding `rustwin.exe look` subcommand so OS theme + `theme-sync-hook.ps1`
/// stay in full sync with Hub and Tray.
fn quick_settings_look_sync_arg(prev: UiTheme, next: UiTheme) -> Option<&'static str> {
    match (prev == UiTheme::System, next == UiTheme::System) {
        (false, true) => Some("classic"),
        (true, false) => Some("full"),
        _ => None,
    }
}

/// Runs `rustwin.exe look <classic|full> --json` (quiet mode) on a background thread with
/// `CREATE_NO_WINDOW`, preserving `DaylightStudio` in `display-comfort.toml` when selected.
fn spawn_look_sync_bg(
    look_arg: &'static str,
    preserve_daylight_cfg: Option<crate::comfort::ComfortConfig>,
) {
    let exe = sibling_exe("rustwin.exe");
    if !exe.is_file() {
        return;
    }
    let _ = std::thread::Builder::new()
        .name("rustwin-qs-look-sync".into())
        .spawn(move || {
            let mut cmd = Command::new(exe);
            cmd.args(["look", look_arg, "--json"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .creation_flags(CREATE_NO_WINDOW);
            if let Ok(mut child) = cmd.spawn()
                && let Some(cfg) = preserve_daylight_cfg
            {
                let _ = child.wait();
                save_comfort_config(&cfg);
            }
        });
}

fn spawn_helper(exe_name: &str, args: &[&str], hidden: bool) {
    let exe = sibling_exe(exe_name);
    if !exe.is_file() {
        return;
    }
    let mut cmd = Command::new(exe);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if hidden {
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let _ = cmd.spawn();
}

fn open_ms_settings(uri: &str) {
    let op = to_wide_nul("open");
    let target = to_wide_nul(uri);
    unsafe {
        let _ = ShellExecuteW(0, op.as_ptr(), target.as_ptr(), null(), null(), SW_SHOWNORMAL);
    }
}

fn is_os_mode_active(mode: &str) -> bool {
    !mode.eq_ignore_ascii_case("stock")
}

fn is_zone_interactive(zone: HitZone, ddc_supported: bool) -> bool {
    ddc_supported
        || !matches!(
            zone,
            HitZone::SliderTrack(SliderKind::Brightness)
                | HitZone::SliderMinus(SliderKind::Brightness)
                | HitZone::SliderPlus(SliderKind::Brightness)
        )
}

fn should_apply_night_now(last: Option<Instant>, now: Instant, commit: bool) -> bool {
    commit || last.is_none_or(|t| now.saturating_duration_since(t) >= Duration::from_millis(35))
}

fn zone_hint_text(zone: Option<HitZone>, ddc_supported: bool, ru: bool) -> String {
    match zone {
        Some(HitZone::TileNight) => if ru {
            "Снижает синий свет вечером для комфорта глаз"
        } else {
            "Reduces blue light in the evening for eye comfort"
        }
        .into(),
        Some(HitZone::TileMode) => if ru {
            "Переключает профиль GPU/CPU (Workstation / Compute / Gaming)"
        } else {
            "Cycles GPU/CPU profile (Workstation / Compute / Gaming)"
        }
        .into(),
        Some(HitZone::TileBorder) => if ru {
            "Включает подсветку активного окна"
        } else {
            "Toggles accent glow frame on the active window"
        }
        .into(),
        Some(HitZone::TileAi) => if ru {
            "Открывает быстрый пуск локальных ИИ-модулей"
        } else {
            "Opens quick launch for local AI modules"
        }
        .into(),
        Some(HitZone::AudioOutput) => if ru {
            "ЛКМ — выбрать вывод · ПКМ — переключить звук"
        } else {
            "LMB — pick output · RMB — cycle audio device"
        }
        .into(),
        Some(HitZone::ConnBt) => if ru {
            "Открывает настройки Bluetooth в Windows"
        } else {
            "Opens Windows Bluetooth settings directly"
        }
        .into(),
        Some(HitZone::ConnVpn) => if ru {
            "Открывает настройки VPN в Windows"
        } else {
            "Opens Windows VPN settings directly"
        }
        .into(),
        Some(HitZone::ConnMic) => if ru {
            "Отключает микрофон по всей системе"
        } else {
            "Mutes or unmutes the system microphone globally"
        }
        .into(),
        Some(HitZone::SliderMute) => if ru {
            "Быстро выключить или включить звук системы"
        } else {
            "Mute or unmute system audio immediately"
        }
        .into(),
        Some(HitZone::SliderMic) => if ru {
            "Индикатор микрофона · 1 клик — выключить или включить микрофон"
        } else {
            "Microphone status badge · 1-click mute or unmute mic globally"
        }
        .into(),
        Some(
            HitZone::SliderTrack(SliderKind::Volume)
            | HitZone::SliderMinus(SliderKind::Volume)
            | HitZone::SliderPlus(SliderKind::Volume),
        ) => if ru {
            "Громкость системы · тяните ползунок или крутите колесо"
        } else {
            "System volume · drag slider or scroll wheel"
        }
        .into(),
        Some(
            HitZone::SliderTrack(SliderKind::Brightness)
            | HitZone::SliderMinus(SliderKind::Brightness)
            | HitZone::SliderPlus(SliderKind::Brightness),
        ) => {
            if ddc_supported {
                if ru {
                    "Аппаратная яркость монитора (DDC/CI)"
                } else {
                    "Hardware monitor brightness (DDC/CI)"
                }
            } else if ru {
                "Монитор не поддерживает управление яркостью (DDC/CI)"
            } else {
                "Monitor does not support DDC/CI brightness control"
            }
            .into()
        }
        Some(
            HitZone::SliderTrack(SliderKind::Night)
            | HitZone::SliderMinus(SliderKind::Night)
            | HitZone::SliderPlus(SliderKind::Night),
        ) => if ru {
            "Тёплый оттенок экрана (6500K день — 3000K ночь)"
        } else {
            "Warm screen color temperature (6500K day — 3000K night)"
        }
        .into(),
        Some(HitZone::DeskPick(d)) => {
            if ru {
                format!("Переключить рабочий стол #{d} (опционально · Win+{d})")
            } else {
                format!("Switch to virtual workspace #{d} (optional · Win+{d})")
            }
        }
        Some(HitZone::DeskPinBar) => if ru {
            "Показать или скрыть кнопки столов 1–6 на нижней панели"
        } else {
            "Show or hide workspace 1–6 pills on the bottom taskbar"
        }
        .into(),
        Some(HitZone::ThemePick(theme)) => {
            if ru {
                format!("Тема оформления: {}", theme.display_name())
            } else {
                format!("UI theme: {}", theme.display_name())
            }
        }
        Some(HitZone::UtilAwake) => if ru {
            "Не даёт экрану и ПК уснуть, пока режим активен"
        } else {
            "Keeps display and PC awake while enabled"
        }
        .into(),
        Some(HitZone::UtilScreenOff) => if ru {
            "Погасить мониторы в один клик без блокировки ПК"
        } else {
            "Turn monitors off in one click without locking"
        }
        .into(),
        Some(HitZone::UtilTools) => if ru {
            "Открывает инструменты и утилиты RustWin Hub"
        } else {
            "Opens RustWin Hub tools and utilities"
        }
        .into(),
        Some(HitZone::UtilRamRescue) => if ru {
            "Аварийная очистка RAM / Standby и сжатие памяти в 1 клик"
        } else {
            "1-click emergency RAM / Standby purge & working-set trim"
        }
        .into(),
        Some(HitZone::FootPalette) => if ru {
            "Командная палитра (Win+Alt+Space)"
        } else {
            "Open Command Palette (Win+Alt+Space)"
        }
        .into(),
        Some(HitZone::FootTaskMgr) => if ru {
            "Диспетчер задач, процессы и мониторинг VRAM"
        } else {
            "Open Task Manager & live VRAM monitor"
        }
        .into(),
        Some(HitZone::FootSnip) => if ru {
            "Снимок области экрана с аннотациями и OCR"
        } else {
            "Capture screen region with annotations & OCR"
        }
        .into(),
        Some(HitZone::FootLock) => if ru {
            "Заблокировать компьютер (Win+L)"
        } else {
            "Lock workstation (Win+L)"
        }
        .into(),
        Some(HitZone::FootUpdate) => if ru {
            "Проверить и установить обновление RustWin OS"
        } else {
            "Check & install RustWin OS update"
        }
        .into(),
        None => if ru {
            "Наведите на элемент для подсказки · Tab / Esc"
        } else {
            "Hover any control for a hint · Tab / Esc"
        }
        .into(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SliderKind {
    Volume,
    Brightness,
    Night,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HitZone {
    TileNight,
    TileMode,
    TileBorder,
    TileAi,
    AudioOutput,
    ConnBt,
    ConnVpn,
    ConnMic,
    SliderTrack(SliderKind),
    SliderMinus(SliderKind),
    SliderPlus(SliderKind),
    SliderMute,
    SliderMic,
    DeskPick(u8),
    DeskPinBar,
    ThemePick(UiTheme),
    UtilAwake,
    UtilScreenOff,
    UtilRamRescue,
    UtilTools,
    FootPalette,
    FootTaskMgr,
    FootSnip,
    FootLock,
    FootUpdate,
}

const FOCUS_ORDER: [HitZone; 34] = [
    HitZone::TileNight,
    HitZone::TileMode,
    HitZone::TileBorder,
    HitZone::TileAi,
    HitZone::AudioOutput,
    HitZone::ConnBt,
    HitZone::ConnVpn,
    HitZone::ConnMic,
    HitZone::SliderMic,
    HitZone::SliderTrack(SliderKind::Volume),
    HitZone::SliderTrack(SliderKind::Brightness),
    HitZone::SliderTrack(SliderKind::Night),
    HitZone::DeskPick(1),
    HitZone::DeskPick(2),
    HitZone::DeskPick(3),
    HitZone::DeskPick(4),
    HitZone::DeskPick(5),
    HitZone::DeskPick(6),
    HitZone::DeskPinBar,
    HitZone::ThemePick(UiTheme::System),
    HitZone::ThemePick(UiTheme::SolarForge),
    HitZone::ThemePick(UiTheme::NebulaGlass),
    HitZone::ThemePick(UiTheme::OrbitalCockpit),
    HitZone::ThemePick(UiTheme::LuminousStudio),
    HitZone::ThemePick(UiTheme::DaylightStudio),
    HitZone::UtilAwake,
    HitZone::UtilScreenOff,
    HitZone::UtilRamRescue,
    HitZone::UtilTools,
    HitZone::FootPalette,
    HitZone::FootTaskMgr,
    HitZone::FootSnip,
    HitZone::FootLock,
    HitZone::FootUpdate,
];

fn step_focus(current: Option<HitZone>, delta: isize) -> HitZone {
    let len = FOCUS_ORDER.len() as isize;
    let idx = match current.and_then(|z| FOCUS_ORDER.iter().position(|&x| x == z)) {
        Some(i) => (i as isize + delta).rem_euclid(len) as usize,
        None => {
            if delta >= 0 {
                0
            } else {
                FOCUS_ORDER.len() - 1
            }
        }
    };
    FOCUS_ORDER[idx]
}

#[derive(Clone, Copy)]
struct ZoneRect {
    zone: HitZone,
    rc: Rect,
}

struct QsInner {
    visible: bool,
    menu_open: bool,
    opened_at: Instant,
    dpi: i32,
    width: i32,
    height: i32,
    pal: ThemePalette,
    faces: FontFaces,
    hw: Arc<HwWorker>,
    audio: AudioInfo,
    mic_muted: Option<bool>,
    audio_device_name: String,
    audio_outputs: Vec<(String, String, bool)>,
    bt_available: bool,
    bt_connected: usize,
    bt_label: String,
    vpn_active: bool,
    vpn_label: String,
    net_down_kbps: f64,
    net_up_kbps: f64,
    comfort: ComfortState,
    mode: String,
    border_enabled: bool,
    gpu_summary: String,
    ai_online: u8,
    active_desk: u8,
    hover: Option<HitZone>,
    focused: Option<HitZone>,
    dragging: Option<SliderKind>,
    tracking_mouse: bool,
    last_night_apply: Option<Instant>,
    night_dirty_config: bool,
    awake_guard: Option<rustwin_vram::power_tools::AwakeGuard>,
    pending_toast: Option<(String, String, u32)>,
    zones: Vec<ZoneRect>,
    font_hdr: isize,
    font_title: isize,
    font_sub: isize,
    font_foot: isize,
    font_val: isize,
    win_pc_icon: rustwin_vram::win_visual::OwnedStockIcon,
}

impl QsInner {
    fn scale(&self, px: i32) -> i32 {
        (px * self.dpi + 48) / 96
    }

    fn rebuild_fonts(&mut self, dpi: i32, faces: FontFaces) {
        self.destroy_fonts();
        self.dpi = dpi.max(96);
        self.faces = faces;
        let mk = |px: i32, weight: i32, face: &str| unsafe {
            let h = -((px * self.dpi + 48) / 96);
            let wf = to_wide_nul(face);
            CreateFontW(h, 0, 0, 0, weight, 0, 0, 0, 1, 0, 0, CLEARTYPE_QUALITY, 0, wf.as_ptr())
        };
        self.font_hdr = mk(11, FW_BOLD, self.faces.display);
        self.font_title = mk(13, FW_SEMIBOLD, self.faces.ui);
        self.font_sub = mk(11, FW_NORMAL, self.faces.ui);
        self.font_foot = mk(12, FW_SEMIBOLD, self.faces.ui);
        self.font_val = mk(12, FW_BOLD, self.faces.mono);
    }

    fn destroy_fonts(&mut self) {
        unsafe {
            for f in [
                &mut self.font_hdr,
                &mut self.font_title,
                &mut self.font_sub,
                &mut self.font_foot,
                &mut self.font_val,
            ] {
                if *f != 0 {
                    let _ = DeleteObject(*f);
                    *f = 0;
                }
            }
        }
    }

    fn build_zones(&mut self) {
        self.zones.clear();
        let pad = self.scale(14);
        let gap = self.scale(8);
        let inner_w = self.width - pad * 2;
        let tile_w = (inner_w - gap) / 2;
        let tile_h = self.scale(60);
        let y_tiles = self.scale(40);

        // 2x2 Glowing Icon Toggle Tiles
        self.zones.push(ZoneRect {
            zone: HitZone::TileNight,
            rc: Rect { left: pad, top: y_tiles, right: pad + tile_w, bottom: y_tiles + tile_h },
        });
        self.zones.push(ZoneRect {
            zone: HitZone::TileMode,
            rc: Rect { left: pad + tile_w + gap, top: y_tiles, right: pad + inner_w, bottom: y_tiles + tile_h },
        });
        let y_tiles2 = y_tiles + tile_h + gap;
        self.zones.push(ZoneRect {
            zone: HitZone::TileBorder,
            rc: Rect { left: pad, top: y_tiles2, right: pad + tile_w, bottom: y_tiles2 + tile_h },
        });
        self.zones.push(ZoneRect {
            zone: HitZone::TileAi,
            rc: Rect { left: pad + tile_w + gap, top: y_tiles2, right: pad + inner_w, bottom: y_tiles2 + tile_h },
        });

        // Audio Output Device Switcher Pill
        let y_aud = y_tiles2 + tile_h + self.scale(8);
        let aud_h = self.scale(36);
        self.zones.push(ZoneRect {
            zone: HitZone::AudioOutput,
            rc: Rect { left: pad, top: y_aud, right: pad + inner_w, bottom: y_aud + aud_h },
        });

        // Native Bluetooth + VPN + Microphone Mute Connectivity Strip (with live net-speed header above)
        let y_net = y_aud + aud_h + self.scale(26);
        let net_h = self.scale(30);
        let net_gap = self.scale(6);
        let net_w = (inner_w - net_gap * 2) / 3;
        self.zones.push(ZoneRect {
            zone: HitZone::ConnBt,
            rc: Rect { left: pad, top: y_net, right: pad + net_w, bottom: y_net + net_h },
        });
        self.zones.push(ZoneRect {
            zone: HitZone::ConnVpn,
            rc: Rect {
                left: pad + net_w + net_gap,
                top: y_net,
                right: pad + net_w * 2 + net_gap,
                bottom: y_net + net_h,
            },
        });
        self.zones.push(ZoneRect {
            zone: HitZone::ConnMic,
            rc: Rect {
                left: pad + (net_w + net_gap) * 2,
                top: y_net,
                right: pad + inner_w,
                bottom: y_net + net_h,
            },
        });

        // 3 Big Phone-Style Pill Sliders (Volume, Brightness, Night Warmth)
        let mut sy = y_net + net_h + self.scale(8);
        let sl_h = self.scale(44);
        let sl_gap = self.scale(7);
        let btn_w = self.scale(34);
        let b_gap = self.scale(6);

        for kind in [SliderKind::Volume, SliderKind::Brightness, SliderKind::Night] {
            let mut left_x = pad;
            if kind == SliderKind::Volume {
                let vol_btn_w = self.scale(32);
                let vol_step_w = self.scale(30);
                let vol_gap = self.scale(5);
                self.zones.push(ZoneRect {
                    zone: HitZone::SliderMute,
                    rc: Rect { left: left_x, top: sy, right: left_x + vol_btn_w, bottom: sy + sl_h },
                });
                left_x += vol_btn_w + vol_gap;
                self.zones.push(ZoneRect {
                    zone: HitZone::SliderMic,
                    rc: Rect { left: left_x, top: sy, right: left_x + vol_btn_w, bottom: sy + sl_h },
                });
                left_x += vol_btn_w + vol_gap;
                self.zones.push(ZoneRect {
                    zone: HitZone::SliderMinus(kind),
                    rc: Rect { left: left_x, top: sy, right: left_x + vol_step_w, bottom: sy + sl_h },
                });
                let track_l = left_x + vol_step_w + vol_gap;
                let track_r = pad + inner_w - vol_step_w - vol_gap;
                self.zones.push(ZoneRect {
                    zone: HitZone::SliderTrack(kind),
                    rc: Rect { left: track_l, top: sy, right: track_r, bottom: sy + sl_h },
                });
                self.zones.push(ZoneRect {
                    zone: HitZone::SliderPlus(kind),
                    rc: Rect { left: track_r + vol_gap, top: sy, right: pad + inner_w, bottom: sy + sl_h },
                });
            } else {
                self.zones.push(ZoneRect {
                    zone: HitZone::SliderMinus(kind),
                    rc: Rect { left: left_x, top: sy, right: left_x + btn_w, bottom: sy + sl_h },
                });
                let track_l = left_x + btn_w + b_gap;
                let track_r = pad + inner_w - btn_w - b_gap;
                self.zones.push(ZoneRect {
                    zone: HitZone::SliderTrack(kind),
                    rc: Rect { left: track_l, top: sy, right: track_r, bottom: sy + sl_h },
                });
                self.zones.push(ZoneRect {
                    zone: HitZone::SliderPlus(kind),
                    rc: Rect { left: track_r + b_gap, top: sy, right: pad + inner_w, bottom: sy + sl_h },
                });
            }
            sy += sl_h + sl_gap;
        }

        // Optional Virtual Workspaces Strip (`1..6` + `На панель` / `On bar` toggle) tucked cleanly inside Quick Settings
        let wy = sy;
        let wh = self.scale(30);
        let w_gap = self.scale(4);
        let pin_w = self.scale(96);
        for zr in layout_workspace_zones(pad, inner_w, wy, wh, w_gap, pin_w) {
            self.zones.push(zr);
        }

        // 6 Live Theme Swatch Capsules (Windows Native + 4 Dark + Daylight Studio)
        let ty = wy + wh + self.scale(8);
        let th = self.scale(32);
        let t_gap = self.scale(4);
        let tw = (inner_w - t_gap * 5) / 6;
        for (i, theme) in [
            UiTheme::System,
            UiTheme::SolarForge,
            UiTheme::NebulaGlass,
            UiTheme::OrbitalCockpit,
            UiTheme::LuminousStudio,
            UiTheme::DaylightStudio,
        ]
        .into_iter()
        .enumerate()
        {
            let x0 = pad + (i as i32) * (tw + t_gap);
            let x1 = if i == 5 { pad + inner_w } else { x0 + tw };
            self.zones.push(ZoneRect {
                zone: HitZone::ThemePick(theme),
                rc: Rect { left: x0, top: ty, right: x1, bottom: ty + th },
            });
        }

        // 4 Sculpted Utility Pills (Awake keep-alive, 1-Click Monitor Off, 1-Click RAM Rescue, Hub Tools)
        let uy = ty + th + self.scale(8);
        let uh = self.scale(34);
        let u_gap = self.scale(6);
        for zr in layout_utility_zones(pad, inner_w, uy, uh, u_gap, self.scale(76)) {
            self.zones.push(zr);
        }

        // 5 Sculpted Footer Quick-Action Pills (4 standard + wider `↻ Обновить` / `↻ Update` pill)
        let fy = uy + uh + self.scale(8);
        let fh = self.scale(38);
        let f_gap = self.scale(6);
        let upd_w = self.scale(94);
        for zr in layout_footer_zones(pad, inner_w, fy, fh, f_gap, upd_w) {
            self.zones.push(zr);
        }
    }

    fn hit_test(&self, x: i32, y: i32) -> Option<HitZone> {
        self.zones
            .iter()
            .find(|z| x >= z.rc.left && x <= z.rc.right && y >= z.rc.top && y <= z.rc.bottom)
            .map(|z| z.zone)
    }

    fn zone_rect(&self, zone: HitZone) -> Option<Rect> {
        self.zones.iter().find(|z| z.zone == zone).map(|z| z.rc)
    }

    fn slider_pct_from_x(&self, kind: SliderKind, x: i32) -> u32 {
        let Some(rc) = self.zone_rect(HitZone::SliderTrack(kind)) else {
            return 0;
        };
        let inset = self.scale(12);
        let left = rc.left + inset;
        let right = (rc.right - inset).max(left + 1);
        let span = (right - left).max(1);
        let rel = (x - left).clamp(0, span);
        ((rel * 100 + span / 2) / span).clamp(0, 100) as u32
    }

    fn apply_slider_value(&mut self, kind: SliderKind, pct: u32, commit: bool) {
        let pct = pct.min(100);
        match kind {
            SliderKind::Volume => {
                let cur = self.audio.volume_pct;
                if cur != pct || (self.audio.muted && pct > 0) {
                    self.audio.volume_pct = pct;
                    if pct > 0 {
                        self.audio.muted = false;
                    }
                    self.hw.set_volume_async(pct);
                }
            }
            SliderKind::Brightness => {
                if !self.comfort.ddc_supported {
                    return;
                }
                self.comfort.brightness_pct = pct;
                self.hw.set_brightness_async(pct);
            }
            SliderKind::Night => {
                let next_on = pct > 0;
                if pct > 0 {
                    self.comfort.cfg.night_strength = pct;
                }
                self.comfort.cfg.night_enabled = next_on;
                let now = Instant::now();
                if commit {
                    let _ = apply_night_light(next_on, pct);
                    self.last_night_apply = Some(now);
                    save_comfort_config(&self.comfort.cfg);
                    self.night_dirty_config = false;
                } else {
                    self.night_dirty_config = true;
                    if should_apply_night_now(self.last_night_apply, now, false) {
                        let _ = apply_night_light(next_on, pct);
                        self.last_night_apply = Some(now);
                    }
                }
            }
        }
    }

    fn flush_deferred_night_config(&mut self) {
        if self.night_dirty_config {
            let pct = if self.comfort.cfg.night_enabled {
                self.comfort.cfg.night_strength
            } else {
                0
            };
            let _ = apply_night_light(self.comfort.cfg.night_enabled, pct);
            self.last_night_apply = Some(Instant::now());
            save_comfort_config(&self.comfort.cfg);
            self.night_dirty_config = false;
        }
    }

    fn step_slider(&mut self, kind: SliderKind, delta: i32) {
        match kind {
            SliderKind::Volume => {
                let next = (self.audio.volume_pct as i32 + delta).clamp(0, 100) as u32;
                self.audio.volume_pct = next;
                if delta > 0 {
                    self.audio.muted = false;
                }
                self.hw.adjust_volume_async(delta);
            }
            SliderKind::Brightness => {
                if !self.comfort.ddc_supported {
                    return;
                }
                let next = (self.comfort.brightness_pct as i32 + delta).clamp(0, 100) as u32;
                self.apply_slider_value(SliderKind::Brightness, next, true);
            }
            SliderKind::Night => {
                let cur = if self.comfort.cfg.night_enabled {
                    self.comfort.cfg.night_strength as i32
                } else {
                    0
                };
                let next = (cur + delta).clamp(0, 100) as u32;
                self.apply_slider_value(SliderKind::Night, next, true);
            }
        }
    }
}

impl Drop for QsInner {
    fn drop(&mut self) {
        self.destroy_fonts();
    }
}

fn draw_txt(hdc: isize, font: isize, color: u32, text: &str, mut rc: Rect, flags: u32) {
    unsafe {
        let old = SelectObject(hdc, font);
        SetTextColor(hdc, color);
        let w = to_wide_nul(text);
        let _ = DrawTextW(
            hdc,
            w.as_ptr(),
            (w.len().saturating_sub(1)) as i32,
            &mut rc,
            flags | DT_NOPREFIX,
        );
        let _ = SelectObject(hdc, old);
    }
}

/// Draws a crisp 1px top specular highlight inside rounded cards for tactile sculpted depth.
unsafe fn draw_specular_edge(hdc: isize, rc: Rect, inset: i32, pen: isize) {
    unsafe {
        let old = SelectObject(hdc, pen);
        let _ = MoveToEx(hdc, rc.left + inset, rc.top + 1, null_mut());
        let _ = LineTo(hdc, rc.right - inset, rc.top + 1);
        let _ = SelectObject(hdc, old);
    }
}

/// Computes non-overlapping, DPI-exact rects for the compact Virtual Workspaces strip
/// (`1..6` + `На панель` / `On bar` pin toggle) inside Quick Settings.
fn layout_workspace_zones(
    pad: i32,
    inner_w: i32,
    wy: i32,
    wh: i32,
    w_gap: i32,
    pin_w: i32,
) -> [ZoneRect; 7] {
    let desks_w = (inner_w - pin_w - w_gap * 6).max(6);
    let desk_w = (desks_w / 6).max(1);
    let mut out = [ZoneRect {
        zone: HitZone::DeskPick(1),
        rc: Rect { left: pad, top: wy, right: pad + desk_w, bottom: wy + wh },
    }; 7];
    let mut x = pad;
    for (i, slot) in out.iter_mut().enumerate().take(6) {
        let right = x + desk_w;
        *slot = ZoneRect {
            zone: HitZone::DeskPick((i + 1) as u8),
            rc: Rect { left: x, top: wy, right, bottom: wy + wh },
        };
        x = right + w_gap;
    }
    out[6] = ZoneRect {
        zone: HitZone::DeskPinBar,
        rc: Rect { left: x, top: wy, right: pad + inner_w, bottom: wy + wh },
    };
    out
}

/// Computes non-overlapping, DPI-exact rects for the 4 utility pills (`Awake`, `Screen Off`,
/// `RAM` emergency rescue, `Tools`) spanning `[pad, pad + inner_w]` with exact `u_gap` spacing.
fn layout_utility_zones(pad: i32, inner_w: i32, uy: i32, uh: i32, u_gap: i32, ram_w: i32) -> [ZoneRect; 4] {
    let std_w = ((inner_w - ram_w - u_gap * 3) / 3).max(1);
    let zones = [
        (HitZone::UtilAwake, std_w),
        (HitZone::UtilScreenOff, std_w),
        (HitZone::UtilRamRescue, ram_w),
        (HitZone::UtilTools, 0), // remainder aligns flush with right edge
    ];
    let mut out = [ZoneRect {
        zone: HitZone::UtilAwake,
        rc: Rect { left: pad, top: uy, right: pad + std_w, bottom: uy + uh },
    }; 4];
    let mut x = pad;
    for (i, (zone, w)) in zones.into_iter().enumerate() {
        let right = if i == 3 { pad + inner_w } else { x + w };
        out[i] = ZoneRect {
            zone,
            rc: Rect { left: x, top: uy, right, bottom: uy + uh },
        };
        x = right + u_gap;
    }
    out
}

/// Computes non-overlapping, DPI-exact rects for the 5 footer pills (`Palette`, `Tasks`, `Snip`,
/// `Lock`, and wider `↻ Update`) spanning `[pad, pad + inner_w]` with exact `f_gap` spacing.
fn layout_footer_zones(pad: i32, inner_w: i32, fy: i32, fh: i32, f_gap: i32, upd_w: i32) -> [ZoneRect; 5] {
    let std_w = ((inner_w - upd_w - f_gap * 4) / 4).max(1);
    let zones = [
        HitZone::FootPalette,
        HitZone::FootTaskMgr,
        HitZone::FootSnip,
        HitZone::FootLock,
        HitZone::FootUpdate,
    ];
    let mut out = [ZoneRect {
        zone: HitZone::FootPalette,
        rc: Rect { left: pad, top: fy, right: pad + std_w, bottom: fy + fh },
    }; 5];
    let mut x = pad;
    for (i, zone) in zones.into_iter().enumerate() {
        let right = if i == 4 { pad + inner_w } else { x + std_w };
        out[i] = ZoneRect {
            zone,
            rc: Rect { left: x, top: fy, right, bottom: fy + fh },
        };
        x = right + f_gap;
    }
    out
}

/// Draws a crisp GDI vector clockwise refresh arrow (`↻`) with zero missing-glyph font fallback.
unsafe fn draw_refresh_icon(hdc: isize, cx: i32, cy: i32, r: i32, color: u32) {
    unsafe {
        let r = r.max(4);
        let pen_w = (r / 3).clamp(1, 2);
        let pen = CreatePen(PS_SOLID, pen_w, color);
        let old_p = SelectObject(hdc, pen);
        let steps = 12i32;
        let a0 = 0.65_f32;
        let a1 = 5.55_f32;
        let rf = r as f32;
        let mut tip_x = cx;
        let mut tip_y = cy;
        for i in 0..=steps {
            let a = a0 + (a1 - a0) * (i as f32 / steps as f32);
            let px = cx + (rf * a.cos()).round() as i32;
            let py = cy + (rf * a.sin()).round() as i32;
            if i == 0 {
                let _ = MoveToEx(hdc, px, py, null_mut());
            } else {
                let _ = LineTo(hdc, px, py);
            }
            if i == steps {
                tip_x = px;
                tip_y = py;
            }
        }
        let wing = (r * 3 / 5).max(3);
        let _ = MoveToEx(hdc, tip_x - wing, tip_y, null_mut());
        let _ = LineTo(hdc, tip_x, tip_y);
        let _ = LineTo(hdc, tip_x, tip_y - wing);
        let _ = SelectObject(hdc, old_p);
        let _ = DeleteObject(pen);
    }
}

/// Draws a crisp GDI vector microphone icon with optional muted slash (zero missing font glyphs).
unsafe fn draw_mic_icon(hdc: isize, cx: i32, cy: i32, s: i32, color: u32, muted: bool) {
    unsafe {
        let stroke = (s / 6).max(2);
        let pen = CreatePen(PS_SOLID, stroke, color);
        let br = CreateSolidBrush(color);
        let old_p = SelectObject(hdc, pen);
        let old_b = SelectObject(hdc, br);
        // Mic capsule
        let cap_w = (s / 4).max(2);
        let cap_top = cy - s / 2;
        let cap_bot = cy + s / 10;
        let _ = RoundRect(hdc, cx - cap_w, cap_top, cx + cap_w, cap_bot, cap_w, cap_w);
        // U-cradle & stand stem
        let cradle_w = (s * 2 / 5).max(cap_w + 2);
        let cradle_y = cy + s / 5;
        let _ = MoveToEx(hdc, cx - cradle_w, cy - s / 10, null_mut());
        let _ = LineTo(hdc, cx - cradle_w, cradle_y);
        let _ = LineTo(hdc, cx + cradle_w, cradle_y);
        let _ = LineTo(hdc, cx + cradle_w, cy - s / 10);
        let _ = MoveToEx(hdc, cx, cradle_y, null_mut());
        let _ = LineTo(hdc, cx, cy + s / 2);
        let _ = MoveToEx(hdc, cx - cradle_w * 3 / 4, cy + s / 2, null_mut());
        let _ = LineTo(hdc, cx + cradle_w * 3 / 4, cy + s / 2);
        if muted {
            let _ = MoveToEx(hdc, cx - s / 2, cy - s / 2, null_mut());
            let _ = LineTo(hdc, cx + s / 2, cy + s / 2);
        }
        let _ = SelectObject(hdc, old_b);
        let _ = SelectObject(hdc, old_p);
        let _ = DeleteObject(br);
        let _ = DeleteObject(pen);
    }
}

/// Draws a clean GDI vector speaker icon (zero reliance on missing Unicode music/speaker glyphs).
unsafe fn draw_speaker_icon(hdc: isize, cx: i32, cy: i32, s: i32, color: u32, muted: bool) {
    unsafe {
        let pen = CreatePen(PS_SOLID, (s / 6).max(2), color);
        let br = CreateSolidBrush(color);
        let old_p = SelectObject(hdc, pen);
        let old_b = SelectObject(hdc, br);
        // Speaker body box
        let _ = RoundRect(hdc, cx - s / 2, cy - s / 5, cx - s / 8, cy + s / 5, 2, 2);
        // Speaker cone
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
    }
}

/// Draws a crisp GDI vector tile icon (0 = night moon/sun, 1 = mode gauge, 2 = window frame, 3 = AI nodes).
unsafe fn draw_tile_icon(hdc: isize, kind: u8, cx: i32, cy: i32, r: i32, color: u32, bg: u32) {
    unsafe {
        let pen = CreatePen(PS_SOLID, (r / 4).max(2), color);
        let br_col = CreateSolidBrush(color);
        let br_bg = CreateSolidBrush(bg);
        let old_p = SelectObject(hdc, pen);
        let old_b = SelectObject(hdc, br_bg);
        match kind {
            0 => {
                // Warm crescent / sun disk
                let _ = SelectObject(hdc, br_col);
                let _ = Ellipse(hdc, cx - r, cy - r, cx + r, cy + r);
                let pen_bg = CreatePen(PS_SOLID, 1, bg);
                let _ = SelectObject(hdc, pen_bg);
                let _ = SelectObject(hdc, br_bg);
                let _ = Ellipse(hdc, cx - r / 3, cy - r, cx + r + r / 3, cy + r * 2 / 3);
                let _ = SelectObject(hdc, pen);
                let _ = DeleteObject(pen_bg);
            }
            1 => {
                // Telemetry gauge + needle
                let _ = Ellipse(hdc, cx - r, cy - r, cx + r, cy + r);
                let _ = MoveToEx(hdc, cx, cy, null_mut());
                let _ = LineTo(hdc, cx + r * 2 / 3, cy - r * 2 / 3);
            }
            2 => {
                // Active window frame icon
                let _ = RoundRect(hdc, cx - r, cy - r * 4 / 5, cx + r, cy + r * 4 / 5, r / 2, r / 2);
                let _ = MoveToEx(hdc, cx - r, cy - r / 4, null_mut());
                let _ = LineTo(hdc, cx + r, cy - r / 4);
            }
            _ => {
                // AI neural constellation (center + 3 outer nodes)
                let _ = MoveToEx(hdc, cx, cy, null_mut());
                let _ = LineTo(hdc, cx, cy - r);
                let _ = MoveToEx(hdc, cx, cy, null_mut());
                let _ = LineTo(hdc, cx - r * 4 / 5, cy + r * 3 / 5);
                let _ = MoveToEx(hdc, cx, cy, null_mut());
                let _ = LineTo(hdc, cx + r * 4 / 5, cy + r * 3 / 5);
                let _ = SelectObject(hdc, br_col);
                let nr = (r / 3).max(2);
                let _ = Ellipse(hdc, cx - nr, cy - nr, cx + nr, cy + nr);
                let _ = Ellipse(hdc, cx - nr, cy - r - nr, cx + nr, cy - r + nr);
                let _ = Ellipse(hdc, cx - r * 4 / 5 - nr, cy + r * 3 / 5 - nr, cx - r * 4 / 5 + nr, cy + r * 3 / 5 + nr);
                let _ = Ellipse(hdc, cx + r * 4 / 5 - nr, cy + r * 3 / 5 - nr, cx + r * 4 / 5 + nr, cy + r * 3 / 5 + nr);
            }
        }
        let _ = SelectObject(hdc, old_b);
        let _ = SelectObject(hdc, old_p);
        let _ = DeleteObject(br_bg);
        let _ = DeleteObject(br_col);
        let _ = DeleteObject(pen);
    }
}

/// Returns `(card_rad, pill_rad, small_rad)` scaled for `dpi`: crisp authentic Windows 11/10
/// Fluent geometry (`6 / 5 / 4 DIP`) in `UiTheme::System`, vs sculpted rounded pills in RustWin.
fn qs_corner_radii(theme: UiTheme, dpi: i32) -> (i32, i32, i32) {
    let sc = |px: i32| (px * dpi.max(96) + 48) / 96;
    if theme == UiTheme::System {
        (sc(6), sc(5), sc(4))
    } else {
        (sc(12), sc(10), sc(9))
    }
}

fn qs_dwm_border_color(theme: UiTheme, pal: ThemePalette) -> u32 {
    if theme == UiTheme::System {
        pal.border
    } else {
        pal.accent
    }
}

fn paint_qs(hwnd: isize, st: &QsInner) {
    let p = st.pal;
    let is_win_native = st.comfort.cfg.ui_theme == UiTheme::System;
    let (rad, pill_rad, small_rad) = qs_corner_radii(st.comfort.cfg.ui_theme, st.dpi);
    unsafe {
        let mut ps: PaintStruct = zeroed();
        let hdc = BeginPaint(hwnd, &mut ps);
        if hdc == 0 {
            return;
        }
        let w = st.width.max(1);
        let h = st.height.max(1);
        let mem_dc = CreateCompatibleDC(hdc);
        let bmp = CreateCompatibleBitmap(hdc, w, h);
        let old_bmp = SelectObject(mem_dc, bmp);
        SetBkMode(mem_dc, TRANSPARENT);

        let br_bg = CreateSolidBrush(p.bg);
        let br_tile = CreateSolidBrush(p.surface);
        let br_hov = CreateSolidBrush(p.hover);
        let br_acc_t = CreateSolidBrush(p.tile_accent);
        let br_sec_t = CreateSolidBrush(p.tile_sec);
        let br_warm_t = CreateSolidBrush(p.tile_warm);
        let br_ai_t = CreateSolidBrush(p.tile_ai);
        let br_trk = CreateSolidBrush(p.track);
        let br_f_warm = CreateSolidBrush(p.fill_warm);
        let pen_b = CreatePen(PS_SOLID, 1, p.border);
        let pen_spec = CreatePen(PS_SOLID, 1, p.specular);
        let pen_acc = CreatePen(PS_SOLID, 1, p.accent);
        let pen_sec = CreatePen(PS_SOLID, 1, p.secondary);
        let pen_warm = CreatePen(PS_SOLID, 1, p.warm);
        let pen_coral = CreatePen(PS_SOLID, 1, p.coral);
        let pen_green = CreatePen(PS_SOLID, 1, p.green);
        let pen_ai = CreatePen(PS_SOLID, 1, p.violet);

        let full = Rect { left: 0, top: 0, right: w, bottom: h };
        let _ = FillRect(mem_dc, &full, br_bg);

        let pad = st.scale(14);

        // Header strip: authentic classic Windows PC stock icon in Windows Native mode, or GDI brand dot
        let hdr_text_x = if is_win_native && st.win_pc_icon.handle() != 0 {
            let ico_sz = st.scale(16).max(16);
            let ico_y = st.scale(22) - ico_sz / 2;
            let _ = DrawIconEx(
                mem_dc,
                pad,
                ico_y,
                st.win_pc_icon.handle(),
                ico_sz,
                ico_sz,
                0,
                0,
                DI_NORMAL,
            );
            pad + ico_sz + st.scale(6)
        } else {
            let dr = st.scale(4).max(3);
            let dcx = pad + dr;
            let dcy = st.scale(22);
            let br_dot = CreateSolidBrush(p.accent);
            let prev_p = SelectObject(mem_dc, pen_acc);
            let prev_b = SelectObject(mem_dc, br_dot);
            let _ = Ellipse(mem_dc, dcx - dr, dcy - dr, dcx + dr, dcy + dr);
            let _ = SelectObject(mem_dc, prev_b);
            let _ = SelectObject(mem_dc, prev_p);
            let _ = DeleteObject(br_dot);
            pad + st.scale(14)
        };
        let ru = rustwin_vram::paths::is_ui_russian();
        draw_txt(
            mem_dc,
            st.font_hdr,
            p.accent,
            if ru { "ПУЛЬТ RUSTWIN" } else { "RUSTWIN QUICK" },
            Rect { left: hdr_text_x, top: st.scale(10), right: w / 2 + st.scale(8), bottom: st.scale(34) },
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        draw_txt(
            mem_dc,
            st.font_val,
            p.green,
            &st.gpu_summary,
            Rect { left: w / 2 + st.scale(10), top: st.scale(10), right: w - pad, bottom: st.scale(34) },
            DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );

        let old_pen = SelectObject(mem_dc, pen_b);
        let old_br = SelectObject(mem_dc, br_tile);

        // 2x2 Sculpted Glowing Toggle Tiles with GDI Vector Icons + LED Status Pips
        let night_sub = if st.comfort.cfg.night_enabled {
            format!("{} · {}K", if ru { "ВКЛ" } else { "ON" }, strength_to_kelvin(st.comfort.cfg.night_strength))
        } else if st.comfort.cfg.night_auto {
            format!("{} {:02}–{:02}", if ru { "АВТО" } else { "AUTO" }, st.comfort.cfg.night_start_hour, st.comfort.cfg.night_end_hour)
        } else if ru {
            "ВЫКЛ · 6500K".into()
        } else {
            "OFF · 6500K".into()
        };
        let is_stock = !is_os_mode_active(&st.mode);
        let is_compute = st.mode.eq_ignore_ascii_case("compute");
        let mode_sub = if is_stock {
            if ru {
                "STOCK (БАЗОВЫЙ)".into()
            } else {
                "STOCK (DEFAULT)".into()
            }
        } else {
            st.mode.to_ascii_uppercase()
        };
        struct TileSpec<'a> {
            zone: HitZone,
            icon_id: u8,
            title: &'a str,
            sub: String,
            active: bool,
            accent: u32,
            tile_bg: u32,
            act_br: isize,
            act_pen: isize,
        }
        let tile_specs = [
            TileSpec {
                zone: HitZone::TileNight,
                icon_id: 0,
                title: if ru { "Ночной свет" } else { "Night Light" },
                sub: night_sub,
                active: st.comfort.cfg.night_enabled,
                accent: p.warm,
                tile_bg: p.tile_warm,
                act_br: br_warm_t,
                act_pen: pen_warm,
            },
            TileSpec {
                zone: HitZone::TileMode,
                icon_id: 1,
                title: if ru { "Режим ОС" } else { "OS Mode" },
                sub: mode_sub,
                active: !is_stock,
                accent: if is_compute { p.secondary } else { p.accent },
                tile_bg: if is_compute { p.tile_sec } else { p.tile_accent },
                act_br: if is_compute { br_sec_t } else { br_acc_t },
                act_pen: if is_compute { pen_sec } else { pen_acc },
            },
            TileSpec {
                zone: HitZone::TileBorder,
                icon_id: 2,
                title: if ru { "Рамка окон" } else { "Window Glow" },
                sub: match (ru, st.border_enabled) {
                    (true, true) => "Свечение ВКЛ".into(),
                    (true, false) => "Выключена".into(),
                    (false, true) => "Border ON".into(),
                    (false, false) => "Disabled".into(),
                },
                active: st.border_enabled,
                accent: p.accent,
                tile_bg: p.tile_accent,
                act_br: br_acc_t,
                act_pen: pen_acc,
            },
            TileSpec {
                zone: HitZone::TileAi,
                icon_id: 3,
                title: if ru { "AI Станция" } else { "AI Hub" },
                sub: if st.ai_online > 0 {
                    format!("LIVE · {}/4", st.ai_online)
                } else if ru {
                    "Быстрый пуск".into()
                } else {
                    "Quick Launch".into()
                },
                active: st.ai_online > 0,
                accent: if st.ai_online > 0 { p.green } else { p.violet },
                tile_bg: p.tile_ai,
                act_br: br_ai_t,
                act_pen: pen_ai,
            },
        ];

        for ts in tile_specs {
            let TileSpec { zone, icon_id, title, sub, active, accent, tile_bg: tile_bg_col, act_br, act_pen } = ts;
            let Some(rc) = st.zone_rect(zone) else { continue };
            let hov = st.hover == Some(zone) || st.focused == Some(zone);
            let _ = SelectObject(mem_dc, if active || hov { act_pen } else { pen_b });
            let _ = SelectObject(mem_dc, if active { act_br } else if hov { br_hov } else { br_tile });
            let _ = RoundRect(mem_dc, rc.left, rc.top, rc.right, rc.bottom, rad, rad);
            if !is_win_native {
                draw_specular_edge(mem_dc, rc, st.scale(10), if active { act_pen } else { pen_spec });
            }

            // Left crisp vector icon
            let ic_cx = rc.left + st.scale(22);
            let ic_cy = (rc.top + rc.bottom) / 2;
            let fill_c = if active { tile_bg_col } else if hov { p.hover } else { p.surface };
            draw_tile_icon(
                mem_dc,
                icon_id,
                ic_cx,
                ic_cy,
                st.scale(9),
                if active { accent } else { p.muted },
                fill_c,
            );

            // Top-right LED status dot (strictly deselect before DeleteObject)
            let led_r = st.scale(4).max(3);
            let led_cx = rc.right - st.scale(13);
            let led_cy = rc.top + st.scale(13);
            let led_col = if active { accent } else { p.border };
            let br_led = CreateSolidBrush(led_col);
            let pen_led = CreatePen(PS_SOLID, 1, led_col);
            let prev_p = SelectObject(mem_dc, pen_led);
            let prev_b = SelectObject(mem_dc, br_led);
            let _ = Ellipse(mem_dc, led_cx - led_r, led_cy - led_r, led_cx + led_r, led_cy + led_r);
            let _ = SelectObject(mem_dc, prev_b);
            let _ = SelectObject(mem_dc, prev_p);
            let _ = DeleteObject(br_led);
            let _ = DeleteObject(pen_led);

            draw_txt(
                mem_dc,
                st.font_title,
                p.text,
                title,
                Rect { left: rc.left + st.scale(40), top: rc.top + st.scale(10), right: rc.right - st.scale(22), bottom: rc.top + st.scale(31) },
                DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            draw_txt(
                mem_dc,
                st.font_sub,
                if active { accent } else { p.muted },
                &sub,
                Rect { left: rc.left + st.scale(40), top: rc.top + st.scale(32), right: rc.right - st.scale(10), bottom: rc.bottom - st.scale(6) },
                DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
        }

        // Audio Output Device Switcher Pill
        if let Some(arc) = st.zone_rect(HitZone::AudioOutput) {
            let hov = st.hover == Some(HitZone::AudioOutput) || st.focused == Some(HitZone::AudioOutput);
            let _ = SelectObject(mem_dc, if hov { pen_sec } else { pen_b });
            let _ = SelectObject(mem_dc, if hov { br_hov } else { br_tile });
            let _ = RoundRect(mem_dc, arc.left, arc.top, arc.right, arc.bottom, pill_rad, pill_rad);
            if !is_win_native {
                draw_specular_edge(mem_dc, arc, st.scale(10), if hov { pen_sec } else { pen_spec });
            }
            draw_speaker_icon(mem_dc, arc.left + st.scale(19), (arc.top + arc.bottom) / 2, st.scale(12), p.secondary, false);
            draw_txt(
                mem_dc,
                st.font_title,
                p.text,
                &st.audio_device_name,
                Rect { left: arc.left + st.scale(38), top: arc.top, right: arc.right - st.scale(84), bottom: arc.bottom },
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            draw_txt(
                mem_dc,
                st.font_sub,
                if hov { p.secondary } else { p.muted },
                if ru { "ВЫБОР ▾" } else { "PICK ▾" },
                Rect { left: arc.right - st.scale(82), top: arc.top, right: arc.right - st.scale(12), bottom: arc.bottom },
                DT_RIGHT | DT_VCENTER | DT_SINGLELINE,
            );
        }

        // Live Network Speed Connectivity Header directly above BT / VPN / MIC strip
        if let Some(bt_rc) = st.zone_rect(HitZone::ConnBt) {
            let hdr_top = bt_rc.top - st.scale(22);
            let hdr_bot = bt_rc.top - st.scale(4);
            let net_txt = format_net_speed(st.net_down_kbps, st.net_up_kbps);
            let net_active = st.net_down_kbps >= 1.0 || st.net_up_kbps >= 1.0;
            draw_txt(
                mem_dc,
                st.font_sub,
                p.muted,
                if ru { "СЕТЬ И СВЯЗЬ" } else { "CONNECTIVITY" },
                Rect {
                    left: pad + st.scale(2),
                    top: hdr_top,
                    right: pad + st.scale(136),
                    bottom: hdr_bot,
                },
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            draw_txt(
                mem_dc,
                st.font_val,
                if net_active { p.secondary } else { p.muted },
                &net_txt,
                Rect {
                    left: pad + st.scale(136),
                    top: hdr_top,
                    right: w - pad - st.scale(2),
                    bottom: hdr_bot,
                },
                DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
        }

        // Native Bluetooth + VPN + Microphone Mute Live Connectivity Pills
        let mic_muted = st.mic_muted.unwrap_or(false);
        let mic_label = match (ru, st.mic_muted) {
            (true, Some(true)) => "МИК: ВЫКЛ",
            (true, Some(false)) => "МИК: ВКЛ ●",
            (true, None) => "МИК: --",
            (false, Some(true)) => "MIC: MUTE",
            (false, Some(false)) => "MIC: LIVE ●",
            (false, None) => "MIC: --",
        };
        for (zone, label, active, accent, is_warn) in [
            (HitZone::ConnBt, st.bt_label.as_str(), st.bt_connected > 0 || st.bt_available, p.secondary, false),
            (HitZone::ConnVpn, st.vpn_label.as_str(), st.vpn_active, p.green, false),
            (HitZone::ConnMic, mic_label, st.mic_muted.is_some(), if mic_muted { p.coral } else { p.green }, mic_muted),
        ] {
            let Some(nrc) = st.zone_rect(zone) else { continue };
            let hov = st.hover == Some(zone) || st.focused == Some(zone);
            let is_mic_live = zone == HitZone::ConnMic && st.mic_muted == Some(false);
            let _ = SelectObject(
                mem_dc,
                if is_warn {
                    pen_coral
                } else if is_mic_live {
                    pen_green
                } else if active || hov {
                    pen_sec
                } else {
                    pen_b
                },
            );
            let _ = SelectObject(mem_dc, if is_warn { br_warm_t } else if active { br_sec_t } else if hov { br_hov } else { br_tile });
            let _ = RoundRect(mem_dc, nrc.left, nrc.top, nrc.right, nrc.bottom, small_rad, small_rad);
            if !is_win_native {
                draw_specular_edge(mem_dc, nrc, st.scale(8), if is_warn { pen_coral } else if is_mic_live { pen_green } else if active || hov { pen_sec } else { pen_spec });
            }
            let dot_r = st.scale(3).max(2);
            let dot_x = nrc.left + st.scale(11);
            let dot_y = (nrc.top + nrc.bottom) / 2;
            let dot_col = if active { accent } else { p.border };
            let br_d = CreateSolidBrush(dot_col);
            let pen_d = CreatePen(PS_SOLID, 1, dot_col);
            let old_p2 = SelectObject(mem_dc, pen_d);
            let old_b2 = SelectObject(mem_dc, br_d);
            let _ = Ellipse(mem_dc, dot_x - dot_r, dot_y - dot_r, dot_x + dot_r, dot_y + dot_r);
            let _ = SelectObject(mem_dc, old_b2);
            let _ = SelectObject(mem_dc, old_p2);
            let _ = DeleteObject(br_d);
            let _ = DeleteObject(pen_d);
            draw_txt(
                mem_dc,
                st.font_sub,
                if is_warn { p.coral } else if active { p.text } else { p.muted },
                label,
                Rect { left: nrc.left + st.scale(20), top: nrc.top, right: nrc.right - st.scale(6), bottom: nrc.bottom },
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
        }

        // 3 Chunky Tactile Phone-Style Pill Sliders with Glowing Thumb Knobs
        struct SliderSpec<'a> {
            kind: SliderKind,
            label: &'a str,
            val_str: String,
            pct: u32,
            enabled: bool,
            acc_pen: isize,
            val_col: u32,
            knob_col: u32,
            halo_col: u32,
        }
        let slider_specs = [
            SliderSpec {
                kind: SliderKind::Volume,
                label: if ru { "Звук" } else { "Volume" },
                val_str: if st.audio.muted { "MUTE".into() } else { format!("{}%", st.audio.volume_pct) },
                pct: if st.audio.muted { 0 } else { st.audio.volume_pct },
                enabled: true,
                acc_pen: pen_sec,
                val_col: if st.audio.muted { p.coral } else { p.val_sec },
                knob_col: p.secondary,
                halo_col: p.fill_sec,
            },
            SliderSpec {
                kind: SliderKind::Brightness,
                label: match (ru, st.comfort.ddc_supported) {
                    (true, true) => "Яркость",
                    (true, false) => "Яркость (не подд.)",
                    (false, true) => "Brightness",
                    (false, false) => "Brightness (N/A)",
                },
                val_str: if st.comfort.ddc_supported {
                    format!("{}%", st.comfort.brightness_pct)
                } else if ru {
                    "Н/Д".into()
                } else {
                    "N/A".into()
                },
                pct: if st.comfort.ddc_supported { st.comfort.brightness_pct } else { 0 },
                enabled: st.comfort.ddc_supported,
                acc_pen: pen_acc,
                val_col: if st.comfort.ddc_supported { p.val_accent } else { p.muted },
                knob_col: p.accent,
                halo_col: p.fill_accent,
            },
            SliderSpec {
                kind: SliderKind::Night,
                label: if ru { "Тёплый свет" } else { "Warm Light" },
                val_str: if st.comfort.cfg.night_enabled {
                    format!("{}K", strength_to_kelvin(st.comfort.cfg.night_strength))
                } else if ru {
                    "Выкл".into()
                } else {
                    "Off".into()
                },
                pct: if st.comfort.cfg.night_enabled { st.comfort.cfg.night_strength } else { 0 },
                enabled: true,
                acc_pen: pen_warm,
                val_col: p.val_warm,
                knob_col: p.warm,
                halo_col: p.fill_warm,
            },
        ];

        for ss in slider_specs {
            let SliderSpec { kind, label, val_str, pct, enabled, acc_pen, val_col, knob_col, halo_col } = ss;
            if kind == SliderKind::Volume
                && let Some(mrc) = st.zone_rect(HitZone::SliderMute)
            {
                let hov = st.hover == Some(HitZone::SliderMute);
                let _ = SelectObject(mem_dc, if st.audio.muted || hov { pen_coral } else { pen_b });
                let _ = SelectObject(mem_dc, if st.audio.muted { br_warm_t } else if hov { br_hov } else { br_tile });
                let _ = RoundRect(mem_dc, mrc.left, mrc.top, mrc.right, mrc.bottom, pill_rad, pill_rad);
                draw_speaker_icon(
                    mem_dc,
                    (mrc.left + mrc.right) / 2 - st.scale(1),
                    (mrc.top + mrc.bottom) / 2,
                    st.scale(12),
                    if st.audio.muted { p.coral } else { p.secondary },
                    st.audio.muted,
                );
            }
            if kind == SliderKind::Volume
                && let Some(mic_rc) = st.zone_rect(HitZone::SliderMic)
            {
                let hov = st.hover == Some(HitZone::SliderMic) || st.focused == Some(HitZone::SliderMic);
                let is_muted = st.mic_muted == Some(true);
                let is_live = st.mic_muted == Some(false);
                let _ = SelectObject(
                    mem_dc,
                    if is_muted {
                        pen_coral
                    } else if is_live {
                        pen_green
                    } else if hov {
                        pen_acc
                    } else {
                        pen_b
                    },
                );
                let _ = SelectObject(
                    mem_dc,
                    if is_muted {
                        br_warm_t
                    } else if is_live {
                        br_sec_t
                    } else if hov {
                        br_hov
                    } else {
                        br_tile
                    },
                );
                let _ = RoundRect(mem_dc, mic_rc.left, mic_rc.top, mic_rc.right, mic_rc.bottom, pill_rad, pill_rad);
                draw_mic_icon(
                    mem_dc,
                    (mic_rc.left + mic_rc.right) / 2,
                    (mic_rc.top + mic_rc.bottom) / 2,
                    st.scale(12),
                    if is_muted { p.coral } else if is_live { p.green } else { p.muted },
                    is_muted,
                );
                // Crisp coral/green status badge pip at top-right corner of Mic button
                if st.mic_muted.is_some() {
                    let pip_r = st.scale(3).max(2);
                    let pip_x = mic_rc.right - st.scale(6);
                    let pip_y = mic_rc.top + st.scale(6);
                    let pip_col = if is_muted { p.coral } else { p.green };
                    let br_pip = CreateSolidBrush(pip_col);
                    let pen_pip = CreatePen(PS_SOLID, 1, pip_col);
                    let old_pp = SelectObject(mem_dc, pen_pip);
                    let old_pb = SelectObject(mem_dc, br_pip);
                    let _ = Ellipse(mem_dc, pip_x - pip_r, pip_y - pip_r, pip_x + pip_r, pip_y + pip_r);
                    let _ = SelectObject(mem_dc, old_pb);
                    let _ = SelectObject(mem_dc, old_pp);
                    let _ = DeleteObject(br_pip);
                    let _ = DeleteObject(pen_pip);
                }
            }

            for (btn_zone, sym) in [(HitZone::SliderMinus(kind), "−"), (HitZone::SliderPlus(kind), "+")] {
                let Some(brc) = st.zone_rect(btn_zone) else { continue };
                let hov = enabled && st.hover == Some(btn_zone);
                let _ = SelectObject(mem_dc, if hov { acc_pen } else { pen_b });
                let _ = SelectObject(mem_dc, if hov { br_hov } else { br_tile });
                let _ = RoundRect(mem_dc, brc.left, brc.top, brc.right, brc.bottom, pill_rad, pill_rad);
                draw_txt(
                    mem_dc,
                    st.font_val,
                    if enabled { p.text } else { p.muted },
                    sym,
                    brc,
                    DT_CENTER | DT_VCENTER | DT_SINGLELINE,
                );
            }

            let Some(trc) = st.zone_rect(HitZone::SliderTrack(kind)) else { continue };
            let hov = enabled
                && (st.hover == Some(HitZone::SliderTrack(kind))
                    || st.focused == Some(HitZone::SliderTrack(kind))
                    || st.dragging == Some(kind));
            let _ = SelectObject(mem_dc, if hov { acc_pen } else { pen_b });
            let _ = SelectObject(mem_dc, br_trk);
            let track_rad = if is_win_native { pill_rad } else { st.scale(11) };
            let _ = RoundRect(mem_dc, trc.left, trc.top, trc.right, trc.bottom, track_rad, track_rad);

            // Top row inside capsule: label (left) + crisp mono readout (right)
            draw_txt(
                mem_dc,
                st.font_title,
                if enabled { p.text } else { p.muted },
                label,
                Rect {
                    left: trc.left + st.scale(12),
                    top: trc.top + st.scale(2),
                    right: trc.right - st.scale(68),
                    bottom: trc.top + st.scale(20),
                },
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            draw_txt(
                mem_dc,
                st.font_val,
                val_col,
                &val_str,
                Rect {
                    left: trc.right - st.scale(66),
                    top: trc.top + st.scale(2),
                    right: trc.right - st.scale(12),
                    bottom: trc.top + st.scale(20),
                },
                DT_RIGHT | DT_VCENTER | DT_SINGLELINE,
            );

            // Bottom row inside capsule: sleek horizontal rail + active fill + crisp 14-16 DIP circular thumb
            let rail_inset = st.scale(12);
            let rail_l = trc.left + rail_inset;
            let rail_r = (trc.right - rail_inset).max(rail_l + 4);
            let rail_span = (rail_r - rail_l).max(1);
            let rail_cy = trc.top + st.scale(30);
            let rail_half_h = st.scale(3).max(2);
            let rail_rad = rail_half_h * 2;
            let _ = SelectObject(mem_dc, pen_b);
            let _ = SelectObject(mem_dc, br_bg);
            let _ = RoundRect(
                mem_dc,
                rail_l,
                rail_cy - rail_half_h,
                rail_r,
                rail_cy + rail_half_h,
                rail_rad,
                rail_rad,
            );

            if enabled {
                let thumb_cx = rail_l + ((rail_span as u64) * u64::from(pct.min(100)) / 100) as i32;
                let br_k = CreateSolidBrush(knob_col);
                let pen_k = CreatePen(PS_SOLID, 1, knob_col);
                if thumb_cx > rail_l + 1 {
                    let prev_p = SelectObject(mem_dc, pen_k);
                    let prev_b = SelectObject(mem_dc, br_k);
                    let _ = RoundRect(
                        mem_dc,
                        rail_l,
                        rail_cy - rail_half_h,
                        thumb_cx.max(rail_l + rail_rad),
                        rail_cy + rail_half_h,
                        rail_rad,
                        rail_rad,
                    );
                    let _ = SelectObject(mem_dc, prev_b);
                    let _ = SelectObject(mem_dc, prev_p);
                }

                // Crisp circular thumb knob (14 DIP idle, 16 DIP hovered/dragged) with subtle halo
                let thumb_r = if hov { st.scale(8) } else { st.scale(7) }.max(5);
                if hov {
                    let halo_r = thumb_r + st.scale(2).max(2);
                    let br_halo = CreateSolidBrush(halo_col);
                    let pen_halo = CreatePen(PS_SOLID, 1, halo_col);
                    let hp = SelectObject(mem_dc, pen_halo);
                    let hb = SelectObject(mem_dc, br_halo);
                    let _ = Ellipse(
                        mem_dc,
                        thumb_cx - halo_r,
                        rail_cy - halo_r,
                        thumb_cx + halo_r,
                        rail_cy + halo_r,
                    );
                    let _ = SelectObject(mem_dc, hb);
                    let _ = SelectObject(mem_dc, hp);
                    let _ = DeleteObject(br_halo);
                    let _ = DeleteObject(pen_halo);
                }
                let br_core = CreateSolidBrush(0x00FF_FFFF);
                let pen_ring = CreatePen(PS_SOLID, st.scale(2).max(2), knob_col);
                let prev_p = SelectObject(mem_dc, pen_ring);
                let prev_b = SelectObject(mem_dc, br_core);
                let _ = Ellipse(
                    mem_dc,
                    thumb_cx - thumb_r,
                    rail_cy - thumb_r,
                    thumb_cx + thumb_r,
                    rail_cy + thumb_r,
                );
                // Small center accent dot for tactile depth
                let inner_r = st.scale(2).max(2);
                let _ = SelectObject(mem_dc, pen_k);
                let _ = SelectObject(mem_dc, br_k);
                let _ = Ellipse(
                    mem_dc,
                    thumb_cx - inner_r,
                    rail_cy - inner_r,
                    thumb_cx + inner_r,
                    rail_cy + inner_r,
                );
                let _ = SelectObject(mem_dc, prev_b);
                let _ = SelectObject(mem_dc, prev_p);
                let _ = DeleteObject(br_core);
                let _ = DeleteObject(pen_ring);
                let _ = DeleteObject(br_k);
                let _ = DeleteObject(pen_k);
            }
        }

        // Compact Virtual Workspaces Strip (`1..6` + optional `На панель` / `On bar` pin toggle)
        for d in 1..=6u8 {
            let Some(drc) = st.zone_rect(HitZone::DeskPick(d)) else { continue };
            let active = st.active_desk == d;
            let hov = st.hover == Some(HitZone::DeskPick(d)) || st.focused == Some(HitZone::DeskPick(d));
            let _ = SelectObject(mem_dc, if active || hov { pen_acc } else { pen_b });
            let _ = SelectObject(mem_dc, if active { br_acc_t } else if hov { br_hov } else { br_tile });
            let _ = RoundRect(mem_dc, drc.left, drc.top, drc.right, drc.bottom, small_rad, small_rad);
            let lbl = d.to_string();
            draw_txt(
                mem_dc,
                st.font_val,
                if active { p.accent } else if hov { p.text } else { p.muted },
                &lbl,
                drc,
                DT_CENTER | DT_VCENTER | DT_SINGLELINE,
            );
        }
        if let Some(prc) = st.zone_rect(HitZone::DeskPinBar) {
            let pinned = st.comfort.cfg.bar_virtual_desktops;
            let hov = st.hover == Some(HitZone::DeskPinBar) || st.focused == Some(HitZone::DeskPinBar);
            let _ = SelectObject(mem_dc, if pinned || hov { pen_sec } else { pen_b });
            let _ = SelectObject(mem_dc, if pinned { br_sec_t } else if hov { br_hov } else { br_tile });
            let _ = RoundRect(mem_dc, prc.left, prc.top, prc.right, prc.bottom, small_rad, small_rad);
            let pin_lbl = match (ru, pinned) {
                (true, true) => "Столы: ВКЛ",
                (true, false) => "Столы: СКР",
                (false, true) => "Bar: ON",
                (false, false) => "Bar: OFF",
            };
            draw_txt(
                mem_dc,
                st.font_sub,
                if pinned { p.secondary } else if hov { p.text } else { p.muted },
                pin_lbl,
                Rect { left: prc.left + st.scale(4), top: prc.top, right: prc.right - st.scale(4), bottom: prc.bottom },
                DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
        }

        // 6 Live Theme Swatch Pills (Windows Native + 4 Dark + Daylight Studio)
        for theme in [
            UiTheme::System,
            UiTheme::SolarForge,
            UiTheme::NebulaGlass,
            UiTheme::OrbitalCockpit,
            UiTheme::LuminousStudio,
            UiTheme::DaylightStudio,
        ] {
            let Some(trc) = st.zone_rect(HitZone::ThemePick(theme)) else { continue };
            let active = st.comfort.cfg.ui_theme == theme;
            let hov = st.hover == Some(HitZone::ThemePick(theme)) || st.focused == Some(HitZone::ThemePick(theme));
            let tp = theme.palette();
            let pen_t = CreatePen(PS_SOLID, 1, if active || hov { tp.accent } else { p.border });
            let br_t = CreateSolidBrush(if active { tp.tile_accent } else if hov { p.hover } else { p.surface });
            let prev_p = SelectObject(mem_dc, pen_t);
            let prev_b = SelectObject(mem_dc, br_t);
            let _ = RoundRect(mem_dc, trc.left, trc.top, trc.right, trc.bottom, small_rad, small_rad);

            // Theme accent swatch dot (strictly deselect before DeleteObject)
            let dr = st.scale(3).max(3);
            let dcx = trc.left + st.scale(8);
            let dcy = (trc.top + trc.bottom) / 2;
            let br_dot = CreateSolidBrush(tp.accent);
            let _ = SelectObject(mem_dc, br_dot);
            let _ = Ellipse(mem_dc, dcx - dr, dcy - dr, dcx + dr, dcy + dr);
            let _ = SelectObject(mem_dc, prev_b);
            let _ = SelectObject(mem_dc, prev_p);
            let _ = DeleteObject(br_dot);
            let _ = DeleteObject(br_t);
            let _ = DeleteObject(pen_t);

            let short_lbl = match theme {
                UiTheme::System => "Win",
                UiTheme::DaylightStudio => "Light",
                other => other.label(),
            };
            draw_txt(
                mem_dc,
                st.font_sub,
                if active { tp.text } else { p.muted },
                short_lbl,
                Rect { left: trc.left + st.scale(15), top: trc.top, right: trc.right - st.scale(2), bottom: trc.bottom },
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
        }

        // 3 Sculpted Utility Pills (Awake keep-alive, 1-Click Monitor Off, Hub Tools)
        let awake_on = st.awake_guard.is_some();
        if let Some(urc) = st.zone_rect(HitZone::UtilAwake) {
            let hov = st.hover == Some(HitZone::UtilAwake) || st.focused == Some(HitZone::UtilAwake);
            let _ = SelectObject(mem_dc, if awake_on || hov { pen_warm } else { pen_b });
            let _ = SelectObject(
                mem_dc,
                if awake_on {
                    br_warm_t
                } else if hov {
                    br_hov
                } else {
                    br_tile
                },
            );
            let _ = RoundRect(mem_dc, urc.left, urc.top, urc.right, urc.bottom, small_rad, small_rad);
            if !is_win_native {
                draw_specular_edge(mem_dc, urc, st.scale(8), if awake_on || hov { pen_warm } else { pen_spec });
            }

            // Glowing status indicator dot (outer warm halo when active + bright core; strictly deselect before DeleteObject)
            let dot_cx = urc.left + st.scale(13);
            let dot_cy = (urc.top + urc.bottom) / 2;
            let dot_r = st.scale(3).max(2);
            if awake_on {
                let halo_r = dot_r + st.scale(2).max(2);
                let prev_p = SelectObject(mem_dc, pen_warm);
                let prev_b = SelectObject(mem_dc, br_f_warm);
                let _ = Ellipse(
                    mem_dc,
                    dot_cx - halo_r,
                    dot_cy - halo_r,
                    dot_cx + halo_r,
                    dot_cy + halo_r,
                );
                let _ = SelectObject(mem_dc, prev_b);
                let _ = SelectObject(mem_dc, prev_p);
            }
            let dot_col = if awake_on {
                p.warm
            } else if hov {
                p.accent
            } else {
                p.border
            };
            let br_dot = CreateSolidBrush(dot_col);
            let pen_dot = CreatePen(PS_SOLID, 1, dot_col);
            let prev_p = SelectObject(mem_dc, pen_dot);
            let prev_b = SelectObject(mem_dc, br_dot);
            let _ = Ellipse(
                mem_dc,
                dot_cx - dot_r,
                dot_cy - dot_r,
                dot_cx + dot_r,
                dot_cy + dot_r,
            );
            let _ = SelectObject(mem_dc, prev_b);
            let _ = SelectObject(mem_dc, prev_p);
            let _ = DeleteObject(br_dot);
            let _ = DeleteObject(pen_dot);

            draw_txt(
                mem_dc,
                st.font_foot,
                if awake_on {
                    p.val_warm
                } else if hov {
                    p.warm
                } else {
                    p.text
                },
                if ru { "Не спать" } else { "Awake" },
                Rect {
                    left: urc.left + st.scale(23),
                    top: urc.top,
                    right: urc.right - st.scale(6),
                    bottom: urc.bottom,
                },
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
        }

        // Restrained neutral/accent utility pills (`Screen Off`, 1-click `RAM` rescue, `Tools`)
        for (zone, label, is_ram) in [
            (HitZone::UtilScreenOff, if ru { "Экран OFF" } else { "Screen Off" }, false),
            (HitZone::UtilRamRescue, "RAM", true),
            (HitZone::UtilTools, if ru { "Инструменты" } else { "Tools" }, false),
        ] {
            let Some(urc) = st.zone_rect(zone) else { continue };
            let hov = st.hover == Some(zone) || st.focused == Some(zone);
            let _ = SelectObject(mem_dc, if is_ram && hov { pen_green } else if hov { pen_acc } else if is_ram { pen_green } else { pen_b });
            let _ = SelectObject(mem_dc, if hov { br_hov } else { br_tile });
            let _ = RoundRect(mem_dc, urc.left, urc.top, urc.right, urc.bottom, small_rad, small_rad);
            if !is_win_native {
                draw_specular_edge(mem_dc, urc, st.scale(8), if is_ram { pen_green } else if hov { pen_acc } else { pen_spec });
            }
            if is_ram {
                draw_refresh_icon(
                    mem_dc,
                    urc.left + st.scale(14),
                    (urc.top + urc.bottom) / 2,
                    st.scale(5).max(4),
                    p.green,
                );
                draw_txt(
                    mem_dc,
                    st.font_foot,
                    p.green,
                    label,
                    Rect {
                        left: urc.left + st.scale(23),
                        top: urc.top,
                        right: urc.right - st.scale(5),
                        bottom: urc.bottom,
                    },
                    DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                );
            } else {
                draw_txt(
                    mem_dc,
                    st.font_foot,
                    p.text,
                    label,
                    Rect {
                        left: urc.left + st.scale(5),
                        top: urc.top,
                        right: urc.right - st.scale(5),
                        bottom: urc.bottom,
                    },
                    DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                );
            }
        }

        // 5 Neutral Footer Quick Actions (`Palette`, `Tasks`, `Snip`, `Lock`, `↻ Update`)
        let mut footer_bottom = h - st.scale(30);
        for (zone, label) in [
            (HitZone::FootPalette, if ru { "Палитра" } else { "Palette" }),
            (HitZone::FootTaskMgr, if ru { "Задачи" } else { "Tasks" }),
            (HitZone::FootSnip, if ru { "Скрин" } else { "Snip" }),
            (HitZone::FootLock, if ru { "Блокир." } else { "Lock" }),
        ] {
            let Some(frc) = st.zone_rect(zone) else { continue };
            footer_bottom = frc.bottom;
            let hov = st.hover == Some(zone) || st.focused == Some(zone);
            let _ = SelectObject(mem_dc, if hov { pen_acc } else { pen_b });
            let _ = SelectObject(mem_dc, if hov { br_hov } else { br_tile });
            let _ = RoundRect(mem_dc, frc.left, frc.top, frc.right, frc.bottom, small_rad, small_rad);
            if !is_win_native {
                draw_specular_edge(mem_dc, frc, st.scale(8), if hov { pen_acc } else { pen_spec });
            }
            draw_txt(
                mem_dc,
                st.font_foot,
                p.text,
                label,
                Rect {
                    left: frc.left + st.scale(3),
                    top: frc.top,
                    right: frc.right - st.scale(3),
                    bottom: frc.bottom,
                },
                DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
        }
        if let Some(frc) = st.zone_rect(HitZone::FootUpdate) {
            footer_bottom = frc.bottom;
            let hov = st.hover == Some(HitZone::FootUpdate) || st.focused == Some(HitZone::FootUpdate);
            let _ = SelectObject(mem_dc, if hov { pen_acc } else { pen_b });
            let _ = SelectObject(mem_dc, if hov { br_hov } else { br_tile });
            let _ = RoundRect(mem_dc, frc.left, frc.top, frc.right, frc.bottom, small_rad, small_rad);
            if !is_win_native {
                draw_specular_edge(mem_dc, frc, st.scale(8), if hov { pen_acc } else { pen_spec });
            }
            draw_refresh_icon(
                mem_dc,
                frc.left + st.scale(14),
                (frc.top + frc.bottom) / 2,
                st.scale(5).max(4),
                if hov { p.accent } else { p.secondary },
            );
            draw_txt(
                mem_dc,
                st.font_foot,
                if hov { p.accent } else { p.text },
                if ru { "Обновить" } else { "Update" },
                Rect {
                    left: frc.left + st.scale(23),
                    top: frc.top,
                    right: frc.right - st.scale(5),
                    bottom: frc.bottom,
                },
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
        }

        // 1-line bottom hover-hint bar explaining any hovered/focused tile, pill, or slider
        let active_zone = st.hover.or(st.focused);
        let hint_text = zone_hint_text(active_zone, st.comfort.ddc_supported, ru);
        let sep_y = footer_bottom + st.scale(7);
        let _ = SelectObject(mem_dc, pen_b);
        let _ = MoveToEx(mem_dc, pad, sep_y, null_mut());
        let _ = LineTo(mem_dc, w - pad, sep_y);
        draw_txt(
            mem_dc,
            st.font_sub,
            if active_zone.is_some() { p.text } else { p.muted },
            &hint_text,
            Rect {
                left: pad,
                top: sep_y + st.scale(3),
                right: w - pad,
                bottom: h - st.scale(4),
            },
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );

        let _ = SelectObject(mem_dc, old_br);
        let _ = SelectObject(mem_dc, old_pen);
        if !rustwin_vram::nt_basis::is_windows_11() {
            let br_rim = CreateSolidBrush(if is_win_native { p.border } else { p.accent });
            let _ = FrameRect(mem_dc, &full, br_rim);
            let _ = DeleteObject(br_rim);
        }
        let _ = BitBlt(hdc, 0, 0, w, h, mem_dc, 0, 0, SRCCOPY);

        let _ = SelectObject(mem_dc, old_bmp);
        let _ = DeleteObject(bmp);
        let _ = DeleteDC(mem_dc);
        let _ = DeleteObject(br_bg);
        let _ = DeleteObject(br_tile);
        let _ = DeleteObject(br_hov);
        let _ = DeleteObject(br_acc_t);
        let _ = DeleteObject(br_sec_t);
        let _ = DeleteObject(br_warm_t);
        let _ = DeleteObject(br_ai_t);
        let _ = DeleteObject(br_trk);
        let _ = DeleteObject(br_f_warm);
        let _ = DeleteObject(pen_b);
        let _ = DeleteObject(pen_spec);
        let _ = DeleteObject(pen_acc);
        let _ = DeleteObject(pen_sec);
        let _ = DeleteObject(pen_warm);
        let _ = DeleteObject(pen_coral);
        let _ = DeleteObject(pen_green);
        let _ = DeleteObject(pen_ai);
        let _ = EndPaint(hwnd, &ps);
    }
}

/// Activates a non-drag Quick Settings control (shared between mouse click and keyboard Enter/Space).
unsafe fn activate_zone(hwnd: isize, cell: &RefCell<QsInner>, zone: HitZone) {
    unsafe {
        let mut hide_after = false;
        let mut lock_after = false;
        let mut screen_off_after = false;
        let mut new_border_col: Option<(u32, bool)> = None;
        let mut audio_menu_req = None;
        let mut bt_menu_req: Option<Rect> = None;
        let mut vpn_menu_req: Option<Rect> = None;
        if let Ok(mut st) = cell.try_borrow_mut() {
            match zone {
                HitZone::TileNight => {
                    let next_on = !st.comfort.cfg.night_enabled;
                    let next_str = if next_on && st.comfort.cfg.night_strength == 0 {
                        45
                    } else {
                        st.comfort.cfg.night_strength
                    };
                    if apply_night_light(next_on, next_str) {
                        st.comfort.cfg.night_enabled = next_on;
                        st.comfort.cfg.night_strength = next_str;
                        save_comfort_config(&st.comfort.cfg);
                    }
                }
                HitZone::TileMode => {
                    let next = if st.mode.eq_ignore_ascii_case("workstation") {
                        "compute"
                    } else if st.mode.eq_ignore_ascii_case("compute") {
                        "gaming"
                    } else {
                        "workstation"
                    };
                    st.mode = next.to_string();
                    spawn_helper("rustwin.exe", &["mode", next], true);
                }
                HitZone::TileBorder => {
                    st.border_enabled = !st.border_enabled;
                    save_active_border_setting(st.border_enabled);
                }
                HitZone::TileAi => {
                    spawn_helper("rustwin-palette.exe", &["--ai"], false);
                    hide_after = true;
                }
                HitZone::AudioOutput => {
                    // Snapshot output list and release `&mut *ptr` BEFORE modal `TrackPopupMenu`
                    // so re-entrant Win32 messages / WM_TIMER never alias `&mut QsInner`!
                    let outputs = st.audio_outputs.clone();
                    let anchor = st.zone_rect(HitZone::AudioOutput);
                    if outputs.len() >= 2
                        && let Some(rc) = anchor
                    {
                        st.menu_open = true;
                        audio_menu_req = Some((outputs, rc));
                    } else {
                        st.hw.cycle_audio_output_async();
                    }
                }
                HitZone::ConnBt => {
                    if let Some(rc) = st.zone_rect(HitZone::ConnBt) {
                        st.menu_open = true;
                        bt_menu_req = Some(rc);
                    } else {
                        spawn_helper("rustwin-hub.exe", &["--tab", "bluetooth"], false);
                        hide_after = true;
                    }
                }
                HitZone::ConnVpn => {
                    if let Some(rc) = st.zone_rect(HitZone::ConnVpn) {
                        st.menu_open = true;
                        vpn_menu_req = Some(rc);
                    } else {
                        spawn_helper("rustwin-hub.exe", &["--tab", "vpn"], false);
                        hide_after = true;
                    }
                }
                HitZone::ConnMic | HitZone::SliderMic => {
                    let ru = rustwin_vram::paths::is_ui_russian();
                    let next_muted = !st.mic_muted.unwrap_or(false);
                    if st.mic_muted.is_some() {
                        st.mic_muted = Some(next_muted);
                    }
                    st.hw.toggle_mic_mute_async();
                    st.pending_toast = Some((
                        if ru { "МИКРОФОН" } else { "MICROPHONE" }.into(),
                        match (ru, next_muted) {
                            (true, true) => "ВЫКЛЮЧЕН (MUTE)",
                            (true, false) => "ВКЛЮЧЁН (LIVE)",
                            (false, true) => "MUTED",
                            (false, false) => "LIVE",
                        }
                        .into(),
                        if next_muted { st.pal.coral } else { st.pal.green },
                    ));
                }
                HitZone::DeskPick(d) => {
                    let ru = rustwin_vram::paths::is_ui_russian();
                    st.active_desk = d;
                    st.pending_toast = Some((
                        if ru { "РАБОЧИЙ СТОЛ" } else { "WORKSPACE" }.into(),
                        format!("#{d}"),
                        st.pal.accent,
                    ));
                    let _ = std::thread::Builder::new()
                        .name("rustwin-qs-desk-switch".into())
                        .spawn(move || {
                            let ok = rustwin_vram::ipc::switch_desktop_via_ipc(d)
                                .is_ok_and(|r| r.contains("\"ok\":true"));
                            if !ok {
                                spawn_helper("rustwin.exe", &["desk", "switch", &d.to_string()], true);
                            }
                        });
                }
                HitZone::DeskPinBar => {
                    let ru = rustwin_vram::paths::is_ui_russian();
                    let next = !st.comfort.cfg.bar_virtual_desktops;
                    st.comfort.cfg.bar_virtual_desktops = next;
                    save_comfort_config(&st.comfort.cfg);
                    st.pending_toast = Some((
                        if ru { "РАБОЧИЕ СТОЛЫ НА ПАНЕЛИ" } else { "TASKBAR WORKSPACES" }.into(),
                        match (ru, next) {
                            (true, true) => "ПОКАЗАНЫ".into(),
                            (true, false) => "СКРЫТЫ (В ПУЛЬТЕ)".into(),
                            (false, true) => "SHOWN".into(),
                            (false, false) => "HIDDEN (IN QUICK SETTINGS)".into(),
                        },
                        if next { st.pal.secondary } else { st.pal.accent },
                    ));
                }
                HitZone::ThemePick(theme) => {
                    let ru = rustwin_vram::paths::is_ui_russian();
                    let prev_theme = st.comfort.cfg.ui_theme;
                    if theme == UiTheme::System {
                        let _ = rustwin_vram::win_visual::refresh_win_visual();
                    }
                    st.comfort.cfg.ui_theme = theme;
                    st.pal = theme.palette();
                    save_comfort_config(&st.comfort.cfg);
                    if let Some(look_arg) = quick_settings_look_sync_arg(prev_theme, theme) {
                        let preserve_daylight =
                            (theme == UiTheme::DaylightStudio).then(|| st.comfort.cfg.clone());
                        spawn_look_sync_bg(look_arg, preserve_daylight);
                    }
                    new_border_col = Some((qs_dwm_border_color(theme, st.pal), theme.is_dark()));
                    st.pending_toast = Some((
                        if ru { "ТЕМА RUSTWIN OS" } else { "RUSTWIN OS THEME" }.into(),
                        theme.display_name().into(),
                        st.pal.accent,
                    ));
                }
                HitZone::SliderMute => {
                    st.audio.muted = !st.audio.muted;
                    st.hw.toggle_mute_async();
                }
                HitZone::SliderMinus(kind) => {
                    let step = if kind == SliderKind::Volume { -5 } else { -10 };
                    st.step_slider(kind, step);
                }
                HitZone::SliderPlus(kind) => {
                    let step = if kind == SliderKind::Volume { 5 } else { 10 };
                    st.step_slider(kind, step);
                }
                HitZone::SliderTrack(_) => {}
                HitZone::UtilAwake => {
                    let ru = rustwin_vram::paths::is_ui_russian();
                    if st.awake_guard.is_some() {
                        st.awake_guard = None;
                        st.pending_toast = Some((
                            if ru { "АВТОСОН ВОЗОБНОВЛЁН" } else { "Sleep timer restored" }.into(),
                            if ru { "ВЫКЛ" } else { "OFF" }.into(),
                            st.pal.secondary,
                        ));
                    } else {
                        match rustwin_vram::power_tools::acquire_awake(
                            true,
                            "RustWin Quick Settings Awake",
                        ) {
                            Ok(g) => {
                                st.awake_guard = Some(g);
                                st.pending_toast = Some((
                                    if ru {
                                        "РЕЖИМ «НЕ СПАТЬ» ВКЛ"
                                    } else {
                                        "Awake mode ON (screen stays on)"
                                    }
                                    .into(),
                                    if ru { "АКТИВЕН" } else { "ON" }.into(),
                                    st.pal.warm,
                                ));
                            }
                            Err(e) => {
                                st.pending_toast = Some((
                                    if ru { "ОШИБКА «НЕ СПАТЬ»" } else { "Awake mode error" }
                                        .into(),
                                    e,
                                    st.pal.coral,
                                ));
                            }
                        }
                    }
                }
                HitZone::UtilScreenOff => {
                    hide_after = true;
                    screen_off_after = true;
                }
                HitZone::UtilRamRescue => {
                    let ru = rustwin_vram::paths::is_ui_russian();
                    st.pending_toast = Some((
                        if ru { "ОЧИСТКА RAM" } else { "RAM RESCUE" }.into(),
                        if ru { "Запущена..." } else { "Running..." }.into(),
                        st.pal.green,
                    ));
                    let _ = std::thread::Builder::new()
                        .name("rustwin-qs-ram-rescue".into())
                        .spawn(move || {
                            let ok = rustwin_vram::ipc::send_request(
                                "{\"cmd\":\"ram.emergency_rescue\"}",
                                10_000,
                            )
                            .is_ok_and(|j| j.contains("\"ok\":true"));
                            if !ok {
                                spawn_helper("rustwin.exe", &["ram-rescue"], true);
                            }
                        });
                }
                HitZone::UtilTools => {
                    spawn_helper("rustwin-hub.exe", &["--tools"], false);
                    hide_after = true;
                }
                HitZone::FootPalette => {
                    spawn_helper("rustwin-palette.exe", &[], false);
                    hide_after = true;
                }
                HitZone::FootTaskMgr => {
                    spawn_helper("rustwin.exe", &["taskmgr"], true);
                    hide_after = true;
                }
                HitZone::FootSnip => {
                    spawn_helper("rustwin-palette.exe", &["--snip"], false);
                    hide_after = true;
                }
                HitZone::FootLock => {
                    hide_after = true;
                    lock_after = true;
                }
                HitZone::FootUpdate => {
                    spawn_helper("rustwin-hub.exe", &["--about", "--check-updates"], false);
                    hide_after = true;
                }
            }
        }
        if let Some(rc) = bt_menu_req {
            let ru = rustwin_vram::paths::is_ui_russian();
            let snap = rustwin_vram::os_native::query_bluetooth_snapshot();
            let any_disc = snap.radios.iter().any(|r| r.discoverable);
            let hmenu = CreatePopupMenu();
            let mut cmd_chosen: i32 = 0;
            if hmenu != 0 {
                if !snap.available {
                    let lbl = to_wide_nul(if ru {
                        "Bluetooth-адаптер не обнаружен"
                    } else {
                        "No Bluetooth adapter detected"
                    });
                    let _ = AppendMenuW(hmenu, MF_STRING | MF_GRAYED, 0, lbl.as_ptr());
                } else {
                    let disc_lbl = to_wide_nul(if ru {
                        if any_disc {
                            "Выключить видимость Bluetooth"
                        } else {
                            "Включить видимость Bluetooth"
                        }
                    } else if any_disc {
                        "Disable Bluetooth Discoverable"
                    } else {
                        "Enable Bluetooth Discoverable"
                    });
                    let _ = AppendMenuW(
                        hmenu,
                        MF_STRING | if any_disc { MF_CHECKED } else { 0 },
                        1,
                        disc_lbl.as_ptr(),
                    );
                    if !snap.devices.is_empty() {
                        let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, null());
                        for dev in snap.devices.iter().take(6) {
                            let mark = if dev.connected { "●" } else { "○" };
                            let line = format!("{mark} {} ({})", dev.name.replace('&', "&&"), dev.category);
                            let w = to_wide_nul(&line);
                            let _ = AppendMenuW(hmenu, MF_STRING | MF_GRAYED, 0, w.as_ptr());
                        }
                    }
                }
                let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, null());
                let hub_w = to_wide_nul(if ru {
                    "Открыть Bluetooth в RustWin Hub →"
                } else {
                    "Open Bluetooth in RustWin Hub →"
                });
                let _ = AppendMenuW(hmenu, MF_STRING, 2, hub_w.as_ptr());
                let win_w = to_wide_nul(if ru {
                    "Мастер сопряжения Windows…"
                } else {
                    "Windows Pairing Settings…"
                });
                let _ = AppendMenuW(hmenu, MF_STRING, 3, win_w.as_ptr());
                let mut pt = QsPoint { x: rc.left, y: rc.bottom };
                let _ = ClientToScreen(hwnd, &mut pt);
                cmd_chosen = TrackPopupMenu(
                    hmenu,
                    TPM_RETURNCMD | TPM_NONOTIFY | TPM_LEFTALIGN,
                    pt.x,
                    pt.y,
                    0,
                    hwnd,
                    null(),
                );
                let _ = DestroyMenu(hmenu);
            }
            if let Ok(mut st) = cell.try_borrow_mut() {
                st.menu_open = false;
                st.opened_at = Instant::now();
                match cmd_chosen {
                    1 => {
                        let next_disc = !any_disc;
                        let _ = std::thread::Builder::new()
                            .name("rustwin-qs-bt-disc".into())
                            .spawn(move || {
                                if let Err(e) = rustwin_vram::os_native::set_bluetooth_discoverable(next_disc) {
                                    let _ = rustwin_vram::ipc::push_osd_via_ipc("BLUETOOTH", &e, 100, "amber");
                                }
                            });
                        st.pending_toast = Some((
                            "BLUETOOTH".into(),
                            if ru {
                                if next_disc { "ВИДИМОСТЬ ВКЛ…" } else { "ВИДИМОСТЬ ВЫКЛ…" }
                            } else if next_disc {
                                "DISCOVERABLE ON…"
                            } else {
                                "DISCOVERABLE OFF…"
                            }
                            .into(),
                            if next_disc { st.pal.green } else { st.pal.secondary },
                        ));
                    }
                    2 => {
                        spawn_helper("rustwin-hub.exe", &["--tab", "bluetooth"], false);
                        hide_after = true;
                    }
                    3 => {
                        open_ms_settings("ms-settings:bluetooth");
                        hide_after = true;
                    }
                    _ => {}
                }
            }
        }
        if let Some(rc) = vpn_menu_req {
            let ru = rustwin_vram::paths::is_ui_russian();
            let vpns = rustwin_vram::os_native::list_vpn_profiles();
            let wifis = rustwin_vram::os_native::list_wifi_networks().unwrap_or_default();
            let hmenu = CreatePopupMenu();
            let mut cmd_chosen: i32 = 0;
            let mut ras_targets: Vec<(String, bool)> = Vec::new();
            let mut wifi_targets: Vec<(String, bool)> = Vec::new();
            if hmenu != 0 {
                if vpns.is_empty() {
                    let lbl = to_wide_nul(if ru {
                        "VPN-профилей нет"
                    } else {
                        "No VPN profiles found"
                    });
                    let _ = AppendMenuW(hmenu, MF_STRING | MF_GRAYED, 0, lbl.as_ptr());
                } else {
                    for v in vpns.iter().take(6) {
                        if v.kind == "ras" {
                            let id = 100 + ras_targets.len();
                            ras_targets.push((v.name.clone(), v.connected));
                            let lbl = format!("VPN: {}", v.name.replace('&', "&&"));
                            let w = to_wide_nul(&lbl);
                            let _ = AppendMenuW(
                                hmenu,
                                MF_STRING | if v.connected { MF_CHECKED } else { 0 },
                                id,
                                w.as_ptr(),
                            );
                        } else {
                            let mark = if v.connected { "●" } else { "○" };
                            let lbl = format!("{mark} {} ({})", v.name.replace('&', "&&"), v.kind);
                            let w = to_wide_nul(&lbl);
                            let _ = AppendMenuW(hmenu, MF_STRING | MF_GRAYED, 0, w.as_ptr());
                        }
                    }
                }
                if !wifis.is_empty() {
                    let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, null());
                    for wf in wifis.iter().take(5) {
                        if !wf.profile_name.is_empty() || wf.connected {
                            let id = 200 + wifi_targets.len();
                            let key = if !wf.profile_name.is_empty() {
                                wf.profile_name.clone()
                            } else {
                                wf.ssid.clone()
                            };
                            wifi_targets.push((key, wf.connected));
                            let lbl = format!("Wi-Fi: {} ({}%)", wf.ssid.replace('&', "&&"), wf.signal_pct);
                            let w = to_wide_nul(&lbl);
                            let _ = AppendMenuW(
                                hmenu,
                                MF_STRING | if wf.connected { MF_CHECKED } else { 0 },
                                id,
                                w.as_ptr(),
                            );
                        }
                    }
                }
                let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, null());
                let hub_w = to_wide_nul(if ru {
                    "Открыть Сеть / VPN / Wi-Fi в Hub →"
                } else {
                    "Open Network / VPN / Wi-Fi in Hub →"
                });
                let _ = AppendMenuW(hmenu, MF_STRING, 1, hub_w.as_ptr());
                let win_w = to_wide_nul(if ru {
                    "Параметры VPN Windows…"
                } else {
                    "Windows VPN Settings…"
                });
                let _ = AppendMenuW(hmenu, MF_STRING, 2, win_w.as_ptr());
                let mut pt = QsPoint { x: rc.left, y: rc.bottom };
                let _ = ClientToScreen(hwnd, &mut pt);
                cmd_chosen = TrackPopupMenu(
                    hmenu,
                    TPM_RETURNCMD | TPM_NONOTIFY | TPM_LEFTALIGN,
                    pt.x,
                    pt.y,
                    0,
                    hwnd,
                    null(),
                );
                let _ = DestroyMenu(hmenu);
            }
            if let Ok(mut st) = cell.try_borrow_mut() {
                st.menu_open = false;
                st.opened_at = Instant::now();
                if cmd_chosen == 1 {
                    spawn_helper("rustwin-hub.exe", &["--tab", "vpn"], false);
                    hide_after = true;
                } else if cmd_chosen == 2 {
                    open_ms_settings("ms-settings:network-vpn");
                    hide_after = true;
                } else if (100..200).contains(&cmd_chosen)
                    && let Some((name, connected)) = ras_targets.get((cmd_chosen - 100) as usize)
                {
                    let name_owned = name.clone();
                    let was_conn = *connected;
                    let _ = std::thread::Builder::new()
                        .name("rustwin-qs-vpn".into())
                        .spawn(move || {
                            let res = if was_conn {
                                rustwin_vram::os_native::disconnect_ras_vpn(&name_owned)
                            } else {
                                rustwin_vram::os_native::connect_ras_vpn(&name_owned)
                            };
                            if let Err(e) = res {
                                let _ = rustwin_vram::ipc::push_osd_via_ipc("VPN", &e, 100, "amber");
                            }
                        });
                    st.pending_toast = Some((
                        "VPN".into(),
                        if was_conn {
                            format!("{name}: OFF")
                        } else {
                            format!("{name}: ON…")
                        },
                        if was_conn { st.pal.secondary } else { st.pal.green },
                    ));
                } else if cmd_chosen >= 200
                    && let Some((profile, connected)) = wifi_targets.get((cmd_chosen - 200) as usize)
                {
                    let prof_owned = profile.clone();
                    let was_conn = *connected;
                    let _ = std::thread::Builder::new()
                        .name("rustwin-qs-wifi".into())
                        .spawn(move || {
                            let res = if was_conn {
                                rustwin_vram::os_native::wifi_disconnect_all()
                            } else {
                                rustwin_vram::os_native::wifi_connect_profile(&prof_owned)
                            };
                            if let Err(e) = res {
                                let _ = rustwin_vram::ipc::push_osd_via_ipc("WI-FI", &e, 100, "amber");
                            }
                        });
                    st.pending_toast = Some((
                        "WI-FI".into(),
                        if was_conn {
                            format!("{profile}: OFF")
                        } else {
                            format!("{profile}: ON…")
                        },
                        if was_conn { st.pal.secondary } else { st.pal.green },
                    ));
                }
            }
        }
        if let Some((outputs, rc)) = audio_menu_req {
            let hmenu = CreatePopupMenu();
            let mut chosen: Option<(String, String)> = None;
            if hmenu != 0 {
                for (idx, (_, name, is_def)) in outputs.iter().enumerate() {
                    let flags = MF_STRING | if *is_def { MF_CHECKED } else { 0 };
                    let w = to_wide_nul(name);
                    let _ = AppendMenuW(hmenu, flags, idx + 1, w.as_ptr());
                }
                let mut pt = QsPoint { x: rc.left, y: rc.bottom };
                let _ = ClientToScreen(hwnd, &mut pt);
                let cmd = TrackPopupMenu(
                    hmenu,
                    TPM_RETURNCMD | TPM_NONOTIFY | TPM_LEFTALIGN,
                    pt.x,
                    pt.y,
                    0,
                    hwnd,
                    null(),
                );
                let _ = DestroyMenu(hmenu);
                if cmd > 0
                    && let Some((id, name, _)) = outputs.get((cmd - 1) as usize)
                {
                    chosen = Some((id.clone(), name.clone()));
                }
            }
            if let Ok(mut st) = cell.try_borrow_mut() {
                if let Some((id, name)) = chosen {
                    st.audio_device_name = name.clone();
                    st.hw.select_audio_output_async(id, name);
                }
                st.menu_open = false;
                st.opened_at = Instant::now();
            }
        }
        if let Some((bc, is_dark)) = new_border_col {
            apply_immersive_dark_mode(hwnd, is_dark);
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWA_BORDER_COLOR,
                (&raw const bc).cast(),
                size_of::<u32>() as u32,
            );
        }
        let _ = InvalidateRect(hwnd, null(), 0);
        if hide_after {
            let had_drag = if let Ok(mut st) = cell.try_borrow_mut() {
                st.visible = false;
                st.hw.set_qs_visible(false);
                st.dragging.take().is_some()
            } else {
                false
            };
            if had_drag {
                let _ = ReleaseCapture();
            }
            let _ = ShowWindow(hwnd, SW_HIDE);
        }
        if screen_off_after {
            let _ = std::thread::Builder::new()
                .name("rustwin-screen-off".into())
                .spawn(|| {
                    let _ = rustwin_vram::power_tools::turn_monitors_off(350);
                });
        }
        if lock_after {
            let _ = LockWorkStation();
        }
    }
}

unsafe extern "system" fn qs_wnd_proc(
    hwnd: isize,
    msg: u32,
    wparam: usize,
    lparam: isize,
) -> isize {
    unsafe {
        let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const RefCell<QsInner>;
        if ptr.is_null() {
            return DefWindowProcW(hwnd, msg, wparam, lparam);
        }
        let cell = &*ptr;
        match msg {
            WM_QUERYENDSESSION => 1,
            WM_ENDSESSION => {
                if wparam != 0 {
                    let _ = ShowWindow(hwnd, SW_HIDE);
                }
                0
            }
            WM_ERASEBKGND => 1,
            WM_PAINT => {
                if let Ok(st) = cell.try_borrow() {
                    paint_qs(hwnd, &st);
                } else {
                    let mut ps: PaintStruct = zeroed();
                    let _ = BeginPaint(hwnd, &mut ps);
                    let _ = EndPaint(hwnd, &ps);
                }
                0
            }
            WM_SETTINGCHANGE | WM_DWMCOLORIZATIONCOLORCHANGED => {
                let _ = rustwin_vram::win_visual::refresh_win_visual();
                let dwm_upd = cell.try_borrow_mut().ok().map(|mut st| {
                    let theme = st.comfort.cfg.ui_theme;
                    st.pal = theme.palette();
                    (qs_dwm_border_color(theme, st.pal), theme.is_dark(), st.visible)
                });
                if let Some((bc, is_dark, vis)) = dwm_upd {
                    apply_immersive_dark_mode(hwnd, is_dark);
                    let _ = DwmSetWindowAttribute(
                        hwnd,
                        DWMWA_BORDER_COLOR,
                        (&raw const bc).cast(),
                        size_of::<u32>() as u32,
                    );
                    if vis {
                        let _ = InvalidateRect(hwnd, null(), 0);
                    }
                }
                0
            }
            WM_CAPTURECHANGED => {
                if let Ok(mut st) = cell.try_borrow_mut() {
                    st.dragging = None;
                    st.flush_deferred_night_config();
                }
                0
            }
            WM_SETCURSOR => {
                if wparam as isize == hwnd && (lparam & 0xFFFF) == 1 {
                    let is_interactive = cell.try_borrow().is_ok_and(|st| {
                        st.hover
                            .is_some_and(|z| is_zone_interactive(z, st.comfort.ddc_supported))
                    });
                    let cur = if is_interactive { IDC_HAND } else { IDC_ARROW };
                    let _ = SetCursor(LoadCursorW(0, cur as *const u16));
                    return 1;
                }
                DefWindowProcW(hwnd, msg, wparam, lparam)
            }
            WM_ACTIVATE => {
                if (wparam & 0xFFFF) == WA_INACTIVE {
                    let (had_drag, should_hide) = if let Ok(mut st) = cell.try_borrow_mut() {
                        let drag = st.dragging.take().is_some();
                        st.flush_deferred_night_config();
                        let hide = st.visible
                            && !st.menu_open
                            && st.opened_at.elapsed() > Duration::from_millis(160);
                        if hide {
                            st.visible = false;
                            st.hw.set_qs_visible(false);
                        }
                        (drag, hide)
                    } else {
                        (false, false)
                    };
                    if had_drag {
                        let _ = ReleaseCapture();
                    }
                    if should_hide {
                        let _ = ShowWindow(hwnd, SW_HIDE);
                    }
                }
                0
            }
            WM_KEYDOWN => {
                match wparam {
                    VK_ESCAPE => {
                        let had_drag = if let Ok(mut st) = cell.try_borrow_mut() {
                            st.visible = false;
                            st.hw.set_qs_visible(false);
                            let drag = st.dragging.take().is_some();
                            st.flush_deferred_night_config();
                            drag
                        } else {
                            false
                        };
                        if had_drag {
                            let _ = ReleaseCapture();
                        }
                        let _ = ShowWindow(hwnd, SW_HIDE);
                    }
                    VK_TAB | VK_DOWN | VK_UP => {
                        let shift = (GetKeyState(VK_SHIFT) as u16 & 0x8000) != 0;
                        let delta = if wparam == VK_UP || (wparam == VK_TAB && shift) { -1 } else { 1 };
                        if let Ok(mut st) = cell.try_borrow_mut() {
                            st.focused = Some(step_focus(st.focused, delta));
                        }
                        let _ = InvalidateRect(hwnd, null(), 0);
                    }
                    VK_LEFT | VK_RIGHT => {
                        let dir = if wparam == VK_RIGHT { 1 } else { -1 };
                        if let Ok(mut st) = cell.try_borrow_mut() {
                            if let Some(HitZone::SliderTrack(kind)) = st.focused {
                                let step = if kind == SliderKind::Volume { 5 } else { 10 };
                                st.step_slider(kind, dir * step);
                            } else {
                                st.focused = Some(step_focus(st.focused, dir as isize));
                            }
                        }
                        let _ = InvalidateRect(hwnd, null(), 0);
                    }
                    VK_RETURN | VK_SPACE => {
                        let target = cell.try_borrow().ok().and_then(|st| st.focused);
                        if let Some(zone) = target {
                            match zone {
                                HitZone::SliderTrack(SliderKind::Volume) if wparam == VK_SPACE => {
                                    activate_zone(hwnd, cell, HitZone::SliderMute);
                                }
                                HitZone::SliderTrack(_) => {}
                                other => activate_zone(hwnd, cell, other),
                            }
                        }
                    }
                    _ => {}
                }
                0
            }
            WM_MOUSEMOVE => {
                let x = (lparam & 0xFFFF) as i16 as i32;
                let y = ((lparam >> 16) & 0xFFFF) as i16 as i32;
                let (need_track, repaint) = if let Ok(mut st) = cell.try_borrow_mut() {
                    let track = !st.tracking_mouse;
                    if track {
                        st.tracking_mouse = true;
                    }
                    if let Some(kind) = st.dragging {
                        let pct = st.slider_pct_from_x(kind, x);
                        st.apply_slider_value(kind, pct, false);
                        (track, true)
                    } else {
                        let hit = st.hit_test(x, y);
                        if hit.is_some() && st.focused.is_some() {
                            st.focused = None;
                        }
                        if hit != st.hover {
                            st.hover = hit;
                            (track, true)
                        } else {
                            (track, false)
                        }
                    }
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
                if repaint {
                    let _ = InvalidateRect(hwnd, null(), 0);
                }
                0
            }
            WM_MOUSELEAVE => {
                let repaint = if let Ok(mut st) = cell.try_borrow_mut() {
                    st.tracking_mouse = false;
                    st.hover.take().is_some()
                } else {
                    false
                };
                if repaint {
                    let _ = InvalidateRect(hwnd, null(), 0);
                }
                0
            }
            WM_LBUTTONUP => {
                let x = (lparam & 0xFFFF) as i16 as i32;
                let was_dragging = if let Ok(mut st) = cell.try_borrow_mut() {
                    if let Some(kind) = st.dragging.take() {
                        let pct = st.slider_pct_from_x(kind, x);
                        st.apply_slider_value(kind, pct, true);
                        true
                    } else {
                        false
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
            WM_LBUTTONDOWN => {
                let x = (lparam & 0xFFFF) as i16 as i32;
                let y = ((lparam >> 16) & 0xFFFF) as i16 as i32;
                let action = if let Ok(mut st) = cell.try_borrow_mut() {
                    if let Some(zone) = st.hit_test(x, y) {
                        st.focused = None;
                        if let HitZone::SliderTrack(kind) = zone {
                            if kind == SliderKind::Brightness && !st.comfort.ddc_supported {
                                None
                            } else {
                                st.dragging = Some(kind);
                                Some(zone)
                            }
                        } else {
                            Some(zone)
                        }
                    } else {
                        None
                    }
                } else {
                    None
                };
                if let Some(zone) = action {
                    if let HitZone::SliderTrack(kind) = zone {
                        let _ = SetCapture(hwnd);
                        if let Ok(mut st) = cell.try_borrow_mut() {
                            let pct = st.slider_pct_from_x(kind, x);
                            st.apply_slider_value(kind, pct, false);
                        }
                        let _ = InvalidateRect(hwnd, null(), 0);
                    } else {
                        activate_zone(hwnd, cell, zone);
                    }
                }
                0
            }
            WM_RBUTTONDOWN => {
                let x = (lparam & 0xFFFF) as i16 as i32;
                let y = ((lparam >> 16) & 0xFFFF) as i16 as i32;
                if let Ok(st) = cell.try_borrow()
                    && st.hit_test(x, y) == Some(HitZone::AudioOutput)
                {
                    st.hw.cycle_audio_output_async();
                }
                0
            }
            WM_MOUSEWHEEL => {
                let delta = ((wparam >> 16) & 0xFFFF) as i16;
                let dir = if delta > 0 { 1 } else { -1 };
                let changed = if let Ok(mut st) = cell.try_borrow_mut() {
                    if let Some(
                        HitZone::SliderTrack(k) | HitZone::SliderMinus(k) | HitZone::SliderPlus(k),
                    ) = st.hover
                        && (k != SliderKind::Brightness || st.comfort.ddc_supported)
                    {
                        let step = if k == SliderKind::Volume { 5 } else { 10 };
                        st.step_slider(k, dir * step);
                        true
                    } else {
                        false
                    }
                } else {
                    false
                };
                if changed {
                    let _ = InvalidateRect(hwnd, null(), 0);
                }
                0
            }
            0x02E0 /* WM_DPICHANGED */ => {
                let new_dpi = ((wparam & 0xFFFF) as i32).max(96);
                let resized = if let Ok(mut st) = cell.try_borrow_mut() {
                    if new_dpi != st.dpi {
                        let f = st.faces;
                        st.rebuild_fonts(new_dpi, f);
                        st.width = st.scale(BASE_W);
                        st.height = st.scale(BASE_H);
                        st.build_zones();
                        Some((st.width, st.height))
                    } else {
                        None
                    }
                } else {
                    None
                };
                if let Some((w, h)) = resized {
                    if lparam != 0 {
                        let suggested = *(lparam as *const Rect);
                        let _ = SetWindowPos(
                            hwnd,
                            HWND_TOPMOST,
                            suggested.left,
                            suggested.top,
                            w,
                            h,
                            SWP_NOZORDER | SWP_NOACTIVATE,
                        );
                    } else {
                        let _ = SetWindowPos(
                            hwnd,
                            HWND_TOPMOST,
                            0,
                            0,
                            w,
                            h,
                            SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE,
                        );
                    }
                    let _ = InvalidateRect(hwnd, null(), 0);
                }
                0
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }
}

pub struct QuickSettingsFlyout {
    hwnd: isize,
    inner: *mut RefCell<QsInner>,
}

impl QuickSettingsFlyout {
    pub fn create(faces: FontFaces, hw: Arc<HwWorker>) -> Option<Self> {
        let cfg = load_comfort_config();
        let pal = cfg.ui_theme.palette();
        let snap = hw.snapshot();
        if cfg.night_enabled {
            let _ = apply_night_light(true, cfg.night_strength);
        }
        unsafe {
            let hinst = GetModuleHandleW(null());
            let cls_w = to_wide_nul(QS_CLASS);
            let wc = WndClassExW {
                cb_size: size_of::<WndClassExW>() as u32,
                style: CS_HREDRAW | CS_VREDRAW,
                lpfn_wnd_proc: qs_wnd_proc,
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

            let title_w = to_wide_nul("RustWin Quick Settings");
            let hwnd = CreateWindowExW(
                WS_EX_TOPMOST | WS_EX_TOOLWINDOW,
                cls_w.as_ptr(),
                title_w.as_ptr(),
                WS_POPUP,
                0,
                0,
                BASE_W,
                BASE_H,
                0,
                0,
                hinst,
                null(),
            );
            if hwnd == 0 {
                return None;
            }
            apply_immersive_dark_mode(hwnd, cfg.ui_theme.is_dark());
            let corner = DWMWCP_ROUND;
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWA_WINDOW_CORNER_PREFERENCE,
                (&raw const corner).cast(),
                size_of::<u32>() as u32,
            );
            let border = qs_dwm_border_color(cfg.ui_theme, pal);
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWA_BORDER_COLOR,
                (&raw const border).cast(),
                size_of::<u32>() as u32,
            );

            let mut inner = QsInner {
                visible: false,
                menu_open: false,
                opened_at: Instant::now(),
                dpi: 96,
                width: BASE_W,
                height: BASE_H,
                pal,
                faces,
                hw,
                audio: snap.audio,
                mic_muted: snap.mic_muted,
                audio_device_name: snap.audio_device_name,
                audio_outputs: snap.audio_outputs,
                bt_available: snap.bt_available,
                bt_connected: snap.bt_connected,
                bt_label: snap.bt_label,
                vpn_active: snap.vpn_active,
                vpn_label: snap.vpn_label,
                net_down_kbps: snap.net_down_kbps,
                net_up_kbps: snap.net_up_kbps,
                comfort: ComfortState {
                    cfg,
                    brightness_pct: snap.ddc_brightness.unwrap_or(100),
                    ddc_supported: snap.ddc_brightness.is_some(),
                },
                mode: "workstation".into(),
                border_enabled: true,
                gpu_summary: String::new(),
                ai_online: 0,
                active_desk: 1,
                hover: None,
                focused: None,
                dragging: None,
                tracking_mouse: false,
                last_night_apply: None,
                night_dirty_config: false,
                awake_guard: None,
                pending_toast: None,
                zones: Vec::with_capacity(32),
                font_hdr: 0,
                font_title: 0,
                font_sub: 0,
                font_foot: 0,
                font_val: 0,
                win_pc_icon: rustwin_vram::win_visual::OwnedStockIcon::load(
                    rustwin_vram::win_visual::SIID_DESKTOPPC,
                    true,
                ),
            };
            let dpi = (GetDpiForWindow(hwnd) as i32).max(96);
            inner.rebuild_fonts(dpi, faces);
            let raw = Box::into_raw(Box::new(RefCell::new(inner)));
            let _ = SetWindowLongPtrW(hwnd, GWLP_USERDATA, raw as isize);

            Some(Self { hwnd, inner: raw })
        }
    }

    pub fn update_style(&mut self, theme: UiTheme, faces: FontFaces) {
        let pal = theme.palette();
        let vis = unsafe {
            if let Ok(mut st) = (*self.inner).try_borrow_mut() {
                st.pal = pal;
                st.comfort.cfg.ui_theme = theme;
                if st.faces != faces {
                    let dpi = st.dpi;
                    st.rebuild_fonts(dpi, faces);
                }
                st.visible
            } else {
                false
            }
        };
        unsafe {
            apply_immersive_dark_mode(self.hwnd, theme.is_dark());
            let border = qs_dwm_border_color(theme, pal);
            let _ = DwmSetWindowAttribute(
                self.hwnd,
                DWMWA_BORDER_COLOR,
                (&raw const border).cast(),
                size_of::<u32>() as u32,
            );
            if vis {
                let _ = InvalidateRect(self.hwnd, null(), 0);
            }
        }
    }

    pub fn sync_hw_snapshot(&mut self, snap: &HwSnapshot) {
        let should_repaint = unsafe {
            if let Ok(mut st) = (*self.inner).try_borrow_mut() {
                let mut changed = false;
                if st.dragging.is_none() {
                    if st.audio.volume_pct != snap.audio.volume_pct
                        || st.audio.muted != snap.audio.muted
                        || st.audio.available != snap.audio.available
                    {
                        st.audio = snap.audio;
                        changed = true;
                    }
                    if let Some(b) = snap.ddc_brightness
                        && (st.comfort.brightness_pct != b || !st.comfort.ddc_supported)
                    {
                        st.comfort.brightness_pct = b;
                        st.comfort.ddc_supported = true;
                        changed = true;
                    }
                }
                if st.mic_muted != snap.mic_muted {
                    st.mic_muted = snap.mic_muted;
                    changed = true;
                }
                if st.audio_device_name != snap.audio_device_name {
                    st.audio_device_name.clone_from(&snap.audio_device_name);
                    changed = true;
                }
                if st.audio_outputs != snap.audio_outputs {
                    st.audio_outputs.clone_from(&snap.audio_outputs);
                    changed = true;
                }
                if st.bt_available != snap.bt_available
                    || st.bt_connected != snap.bt_connected
                    || st.bt_label != snap.bt_label
                {
                    st.bt_available = snap.bt_available;
                    st.bt_connected = snap.bt_connected;
                    st.bt_label.clone_from(&snap.bt_label);
                    changed = true;
                }
                if st.vpn_active != snap.vpn_active || st.vpn_label != snap.vpn_label {
                    st.vpn_active = snap.vpn_active;
                    st.vpn_label.clone_from(&snap.vpn_label);
                    changed = true;
                }
                let prev_net = format_net_speed(st.net_down_kbps, st.net_up_kbps);
                let next_net = format_net_speed(snap.net_down_kbps, snap.net_up_kbps);
                st.net_down_kbps = snap.net_down_kbps;
                st.net_up_kbps = snap.net_up_kbps;
                if prev_net != next_net {
                    changed = true;
                }
                st.visible && changed
            } else {
                false
            }
        };
        if should_repaint {
            unsafe {
                let _ = InvalidateRect(self.hwnd, null(), 0);
            }
        }
    }

    pub fn take_pending_toast(&mut self) -> Option<(String, String, u32)> {
        unsafe { (*self.inner).try_borrow_mut().ok()?.pending_toast.take() }
    }

    pub fn toggle(
        &mut self,
        anchor_x: i32,
        mode: &str,
        border_enabled: bool,
        gpu_summary: &str,
        ai_online: u8,
        active_desk: u8,
    ) {
        let currently_vis = unsafe { (*self.inner).try_borrow().is_ok_and(|st| st.visible) };
        if currently_vis {
            unsafe {
                let had_drag = if let Ok(mut st) = (*self.inner).try_borrow_mut() {
                    st.visible = false;
                    st.hw.set_qs_visible(false);
                    let drag = st.dragging.take().is_some();
                    st.flush_deferred_night_config();
                    drag
                } else {
                    false
                };
                if had_drag {
                    let _ = ReleaseCapture();
                }
                let _ = ShowWindow(self.hwnd, SW_HIDE);
            }
            return;
        }

        let cfg = load_comfort_config();
        if cfg.ui_theme == UiTheme::System {
            let _ = rustwin_vram::win_visual::refresh_win_visual();
        }
        let Ok(snap) = (unsafe {
            (*self.inner).try_borrow().map(|st| {
                st.hw.set_qs_visible(true);
                st.hw.snapshot()
            })
        }) else {
            return;
        };
        let Ok((w, h, margin, border_col, is_dark)) = (unsafe {
            (*self.inner).try_borrow_mut().map(|mut st| {
                let dpi = (GetDpiForWindow(self.hwnd) as i32).max(96);
                if dpi != st.dpi {
                    let f = st.faces;
                    st.rebuild_fonts(dpi, f);
                }
                st.width = st.scale(BASE_W);
                st.height = st.scale(BASE_H);
                st.audio = snap.audio;
                st.mic_muted = snap.mic_muted;
                st.audio_device_name = snap.audio_device_name;
                st.audio_outputs = snap.audio_outputs;
                st.bt_available = snap.bt_available;
                st.bt_connected = snap.bt_connected;
                st.bt_label = snap.bt_label;
                st.vpn_active = snap.vpn_active;
                st.vpn_label = snap.vpn_label;
                st.net_down_kbps = snap.net_down_kbps;
                st.net_up_kbps = snap.net_up_kbps;
                let is_dark = cfg.ui_theme.is_dark();
                let theme = cfg.ui_theme;
                st.pal = theme.palette();
                st.comfort.cfg = cfg;
                if let Some(b) = snap.ddc_brightness {
                    st.comfort.brightness_pct = b;
                    st.comfort.ddc_supported = true;
                }
                st.mode = mode.to_string();
                st.border_enabled = border_enabled;
                st.gpu_summary = gpu_summary.to_string();
                st.ai_online = ai_online;
                st.active_desk = active_desk.clamp(1, 6);
                st.hover = None;
                st.focused = None;
                st.dragging = None;
                st.opened_at = Instant::now();
                st.visible = true;
                st.build_zones();
                (
                    st.width,
                    st.height,
                    st.scale(10),
                    qs_dwm_border_color(theme, st.pal),
                    is_dark,
                )
            })
        }) else {
            return;
        };

        unsafe {
            apply_immersive_dark_mode(self.hwnd, is_dark);
            let _ = DwmSetWindowAttribute(
                self.hwnd,
                DWMWA_BORDER_COLOR,
                (&raw const border_col).cast(),
                size_of::<u32>() as u32,
            );
            // Multi-monitor safe placement: resolve exact monitor work area containing `anchor_x`
            // (works on secondary monitors and negative virtual desktop coordinates!).
            let sw = GetSystemMetrics(SM_CXSCREEN).max(800);
            let sh = GetSystemMetrics(SM_CYSCREEN).max(600);
            let mut work = Rect { left: 0, top: 0, right: sw, bottom: sh - 60 };
            let _ = SystemParametersInfoW(SPI_GETWORKAREA, 0, (&raw mut work).cast(), 0);
            let probe_x = if anchor_x != 0 { anchor_x - 4 } else { work.right - 4 };
            let probe_y = (work.bottom - 4).max(work.top);
            let hmon = MonitorFromPoint(QsPoint { x: probe_x, y: probe_y }, MONITOR_DEFAULTTONEAREST);
            if hmon != 0 {
                let mut mi: QsMonitorInfo = zeroed();
                mi.cb_size = size_of::<QsMonitorInfo>() as u32;
                if GetMonitorInfoW(hmon, &mut mi) != 0 {
                    work = mi.rc_work;
                }
            }
            let min_x = work.left + margin;
            let max_x = (work.right - w - margin).max(min_x);
            let x = if anchor_x != 0 {
                (anchor_x - w).clamp(min_x, max_x)
            } else {
                max_x
            };
            // Anchor UPWARDS directly above the unified bottom taskbar (never overlapping it)
            let y = (work.bottom - h - margin).max(work.top + margin);
            let _ = SetWindowPos(self.hwnd, HWND_TOPMOST, x, y, w, h, SWP_NOACTIVATE);
            let _ = ShowWindow(self.hwnd, SW_SHOW);
            let _ = SetForegroundWindow(self.hwnd);
            let _ = InvalidateRect(self.hwnd, null(), 0);
        }
    }

    pub fn sync_external_comfort(&mut self) -> (UiTheme, String) {
        let cfg = load_comfort_config();
        let (night_diff, vis) = unsafe {
            if let Ok(mut st) = (*self.inner).try_borrow_mut() {
                let diff = st.comfort.cfg.night_enabled != cfg.night_enabled
                    || st.comfort.cfg.night_strength != cfg.night_strength;
                let style_diff = st.comfort.cfg.ui_theme != cfg.ui_theme
                    || st.comfort.cfg.ui_font != cfg.ui_font
                    || st.comfort.cfg.bar_virtual_desktops != cfg.bar_virtual_desktops;
                st.comfort.cfg = cfg.clone();
                st.pal = cfg.ui_theme.palette();
                (diff, st.visible && (diff || style_diff))
            } else {
                (false, false)
            }
        };
        if night_diff {
            let _ = apply_night_light(cfg.night_enabled, cfg.night_strength);
        }
        if vis {
            unsafe {
                let _ = InvalidateRect(self.hwnd, null(), 0);
            }
        }
        (cfg.ui_theme, cfg.ui_font)
    }
}

impl Drop for QuickSettingsFlyout {
    fn drop(&mut self) {
        if self.hwnd != 0 {
            unsafe {
                let _ = SetWindowLongPtrW(self.hwnd, GWLP_USERDATA, 0);
                let _ = DestroyWindow(self.hwnd);
            }
            self.hwnd = 0;
        }
        if !self.inner.is_null() {
            unsafe {
                drop(Box::from_raw(self.inner));
            }
            self.inner = std::ptr::null_mut();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keyboard_focus_wraps_cleanly_in_both_directions() {
        assert_eq!(step_focus(None, 1), FOCUS_ORDER[0]);
        assert_eq!(step_focus(None, -1), FOCUS_ORDER[FOCUS_ORDER.len() - 1]);
        assert_eq!(step_focus(Some(FOCUS_ORDER[0]), -1), FOCUS_ORDER[FOCUS_ORDER.len() - 1]);
        assert_eq!(step_focus(Some(FOCUS_ORDER[FOCUS_ORDER.len() - 1]), 1), FOCUS_ORDER[0]);
    }

    #[test]
    fn utility_row_zones_are_in_focus_order() {
        let awake_idx = FOCUS_ORDER.iter().position(|&z| z == HitZone::UtilAwake);
        let screen_off_idx = FOCUS_ORDER.iter().position(|&z| z == HitZone::UtilScreenOff);
        let ram_idx = FOCUS_ORDER.iter().position(|&z| z == HitZone::UtilRamRescue);
        let tools_idx = FOCUS_ORDER.iter().position(|&z| z == HitZone::UtilTools);
        let theme_last_idx = FOCUS_ORDER
            .iter()
            .position(|&z| z == HitZone::ThemePick(UiTheme::DaylightStudio));
        let foot_first_idx = FOCUS_ORDER.iter().position(|&z| z == HitZone::FootPalette);

        assert_eq!(awake_idx, theme_last_idx.map(|i| i + 1));
        assert_eq!(screen_off_idx, awake_idx.map(|i| i + 1));
        assert_eq!(ram_idx, screen_off_idx.map(|i| i + 1));
        assert_eq!(tools_idx, ram_idx.map(|i| i + 1));
        assert_eq!(foot_first_idx, tools_idx.map(|i| i + 1));
        assert!(FOCUS_ORDER.contains(&HitZone::SliderMic));
        assert!(!zone_hint_text(Some(HitZone::SliderMic), false, true).is_empty());
        assert!(!zone_hint_text(Some(HitZone::UtilRamRescue), false, true).is_empty());
        assert!(!zone_hint_text(Some(HitZone::UtilRamRescue), false, false).is_empty());
    }

    #[test]
    fn utility_row_with_ram_rescue_fits_without_overlap_at_96_144_173_dpi() {
        for dpi in [96i32, 144, 173] {
            let sc = |px: i32| (px * dpi + 48) / 96;
            let w = sc(BASE_W);
            let pad = sc(14);
            let inner_w = w - pad * 2;
            let uy = sc(520);
            let uh = sc(34);
            let u_gap = sc(6);
            let ram_w = sc(76);
            let rects = layout_utility_zones(pad, inner_w, uy, uh, u_gap, ram_w);
            assert_eq!(rects[0].rc.left, pad);
            assert_eq!(rects[2].zone, HitZone::UtilRamRescue);
            assert_eq!(rects[3].rc.right, pad + inner_w);
            for i in 0..3 {
                assert!(rects[i].rc.right - rects[i].rc.left >= sc(74), "dpi={dpi}: pill {i} too narrow");
                assert_eq!(rects[i].rc.right + u_gap, rects[i + 1].rc.left, "dpi={dpi}: gap mismatch");
            }
            assert!(rects[3].rc.right - rects[3].rc.left >= sc(84), "dpi={dpi}: tools pill too narrow");
        }
    }

    #[test]
    fn disabled_brightness_slider_is_not_interactive_and_night_throttle_works() {
        assert!(!is_zone_interactive(HitZone::SliderTrack(SliderKind::Brightness), false));
        assert!(!is_zone_interactive(HitZone::SliderMinus(SliderKind::Brightness), false));
        assert!(!is_zone_interactive(HitZone::SliderPlus(SliderKind::Brightness), false));
        assert!(is_zone_interactive(HitZone::SliderTrack(SliderKind::Brightness), true));
        assert!(is_zone_interactive(HitZone::SliderTrack(SliderKind::Volume), false));

        let t0 = Instant::now();
        assert!(should_apply_night_now(None, t0, false));
        assert!(!should_apply_night_now(Some(t0), t0 + Duration::from_millis(10), false));
        assert!(should_apply_night_now(Some(t0), t0 + Duration::from_millis(10), true));
        assert!(should_apply_night_now(Some(t0), t0 + Duration::from_millis(40), false));

        assert!(!zone_hint_text(Some(HitZone::ConnMic), false, true).is_empty());
        assert!(!zone_hint_text(Some(HitZone::ConnBt), false, false).is_empty());
        assert!(!is_os_mode_active("stock"));
        assert!(!is_os_mode_active("STOCK"));
        assert!(is_os_mode_active("workstation"));
        assert!(is_os_mode_active("compute"));
        assert!(is_os_mode_active("gaming"));
    }

    #[test]
    fn footer_update_pill_fits_without_overlap_at_96_144_173_dpi_and_is_focusable() {
        assert!(FOCUS_ORDER.contains(&HitZone::FootUpdate));
        assert!(!zone_hint_text(Some(HitZone::FootUpdate), false, true).is_empty());
        assert!(!zone_hint_text(Some(HitZone::FootUpdate), false, false).is_empty());
        assert!(is_zone_interactive(HitZone::FootUpdate, false));

        for dpi in [96i32, 144, 173] {
            let sc = |px: i32| (px * dpi + 48) / 96;
            let w = sc(BASE_W);
            let pad = sc(14);
            let inner_w = w - pad * 2;
            let fy = sc(564);
            let fh = sc(40);
            let f_gap = sc(6);
            let upd_w = sc(94);
            let rects = layout_footer_zones(pad, inner_w, fy, fh, f_gap, upd_w);
            assert_eq!(rects[0].rc.left, pad, "dpi={dpi}: first footer pill starts at pad");
            assert_eq!(rects[4].zone, HitZone::FootUpdate);
            assert_eq!(rects[4].rc.right, pad + inner_w, "dpi={dpi}: update pill aligns with right pad");
            for i in 0..4 {
                assert!(
                    rects[i].rc.right - rects[i].rc.left >= sc(60),
                    "dpi={dpi}: standard footer pill {i} too narrow"
                );
                assert_eq!(
                    rects[i].rc.right + f_gap,
                    rects[i + 1].rc.left,
                    "dpi={dpi}: gap mismatch between pill {i} and {}",
                    i + 1
                );
            }
            assert!(
                rects[4].rc.right - rects[4].rc.left >= sc(92),
                "dpi={dpi}: update pill too narrow for ↻ Обновить / ↻ Update"
            );
        }
    }

    #[test]
    fn windows_native_quick_settings_uses_crisp_fluent_radii_and_stock_icon() {
        for dpi in [96i32, 144, 173] {
            let (sys_card, sys_pill, sys_small) = qs_corner_radii(UiTheme::System, dpi);
            let (rw_card, rw_pill, rw_small) = qs_corner_radii(UiTheme::SolarForge, dpi);
            assert!(sys_card < rw_card && sys_pill < rw_pill && sys_small < rw_small);
            assert_eq!(sys_card, (6 * dpi + 48) / 96);
            assert_eq!(sys_pill, (5 * dpi + 48) / 96);
            assert_eq!(sys_small, (4 * dpi + 48) / 96);
        }
        let sys_pal = UiTheme::System.palette();
        assert_eq!(qs_dwm_border_color(UiTheme::System, sys_pal), sys_pal.border);
        let sf_pal = UiTheme::SolarForge.palette();
        assert_eq!(qs_dwm_border_color(UiTheme::SolarForge, sf_pal), sf_pal.accent);

        let ico = rustwin_vram::win_visual::OwnedStockIcon::load(
            rustwin_vram::win_visual::SIID_DESKTOPPC,
            true,
        );
        assert_ne!(ico.handle(), 0, "Quick Settings SIID_DESKTOPPC stock icon must load");
    }

    #[test]
    fn quick_settings_theme_toggle_triggers_full_look_sync_on_system_boundary() {
        assert_eq!(
            quick_settings_look_sync_arg(UiTheme::SolarForge, UiTheme::System),
            Some("classic")
        );
        assert_eq!(
            quick_settings_look_sync_arg(UiTheme::NebulaGlass, UiTheme::System),
            Some("classic")
        );
        assert_eq!(
            quick_settings_look_sync_arg(UiTheme::DaylightStudio, UiTheme::System),
            Some("classic")
        );
        assert_eq!(
            quick_settings_look_sync_arg(UiTheme::System, UiTheme::SolarForge),
            Some("full")
        );
        assert_eq!(
            quick_settings_look_sync_arg(UiTheme::System, UiTheme::NebulaGlass),
            Some("full")
        );
        assert_eq!(
            quick_settings_look_sync_arg(UiTheme::System, UiTheme::DaylightStudio),
            Some("full")
        );
        // Staying within the same look domain does not re-trigger full OS wallpaper switch
        assert_eq!(
            quick_settings_look_sync_arg(UiTheme::SolarForge, UiTheme::NebulaGlass),
            None
        );
        assert_eq!(
            quick_settings_look_sync_arg(UiTheme::System, UiTheme::System),
            None
        );
    }

    #[test]
    fn workspace_row_and_full_qs_stack_fit_without_overlap_across_dpis() {
        for d in 1..=6u8 {
            assert!(FOCUS_ORDER.contains(&HitZone::DeskPick(d)));
            assert!(!zone_hint_text(Some(HitZone::DeskPick(d)), false, true).is_empty());
            assert!(!zone_hint_text(Some(HitZone::DeskPick(d)), false, false).is_empty());
        }
        assert!(FOCUS_ORDER.contains(&HitZone::DeskPinBar));
        assert!(!zone_hint_text(Some(HitZone::DeskPinBar), false, true).is_empty());
        assert!(!zone_hint_text(Some(HitZone::DeskPinBar), false, false).is_empty());

        for dpi in [96i32, 120, 144, 173, 216] {
            let sc = |px: i32| (px * dpi + 48) / 96;
            let w = sc(BASE_W);
            let h = sc(BASE_H);
            let pad = sc(14);
            let inner_w = w - pad * 2;
            let rects = layout_workspace_zones(pad, inner_w, sc(422), sc(30), sc(4), sc(96));
            assert_eq!(rects[0].rc.left, pad);
            assert_eq!(rects[6].zone, HitZone::DeskPinBar);
            assert_eq!(rects[6].rc.right, pad + inner_w);
            for i in 0..6 {
                assert!(rects[i].rc.right - rects[i].rc.left >= sc(34), "dpi={dpi}: desk {i} too narrow");
                assert_eq!(rects[i].rc.right + sc(4), rects[i + 1].rc.left, "dpi={dpi}: gap mismatch");
            }
            assert!(rects[6].rc.right - rects[6].rc.left >= sc(90), "dpi={dpi}: pin pill too narrow");

            // Verify slider hover halo stays strictly inside the slider capsule (zero bottom clip)
            let sl_h = sc(44);
            let rail_cy = sc(30);
            let halo_r = sc(8).max(5) + sc(2).max(2);
            assert!(
                rail_cy + halo_r < sl_h,
                "dpi={dpi}: slider hover halo overflows capsule bottom ({} + {} > {})",
                rail_cy,
                halo_r,
                sl_h - 1
            );

            // Verify vertical stack from tiles through footer + hint separator fits strictly inside BASE_H
            let y_tiles2 = sc(40) + sc(60) + sc(8);
            let y_aud = y_tiles2 + sc(60) + sc(8);
            let y_net = y_aud + sc(36) + sc(26);
            let sy_end = y_net + sc(30) + sc(8) + 3 * (sl_h + sc(7));
            let wy = sy_end;
            let ty = wy + sc(30) + sc(8);
            let uy = ty + sc(32) + sc(8);
            let fy = uy + sc(34) + sc(8);
            let footer_bot = fy + sc(38);
            let hint_top = footer_bot + sc(10);
            let hint_bot = h - sc(4);
            assert!(
                hint_bot - hint_top >= sc(22),
                "dpi={dpi}: insufficient vertical room for hint bar ({hint_top}..{hint_bot}, h={h})"
            );
        }
    }
}
