//! Pure-Rust Win32 item collectors, fuzzy matcher, safe math evaluator, and actions
//! for `rustwin-palette` (0 external crates, 0 MiB VRAM, <3 ms startup).

use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const GWL_EXSTYLE: i32 = -20;
const WS_EX_TOOLWINDOW: u32 = 0x0000_0080;
const DWMWA_CLOAKED: u32 = 14;
const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
const SW_RESTORE: i32 = 9;
const SW_SHOWNORMAL: i32 = 1;
const WM_CLOSE: u32 = 0x0010;
const INPUT_KEYBOARD: u32 = 1;
const KEYEVENTF_KEYUP: u32 = 0x0002;
const VK_CONTROL_U16: u16 = 0x11;
const VK_V_U16: u16 = 0x56;

#[repr(C)]
#[derive(Clone, Copy)]
struct KeybdInput {
    w_vk: u16,
    w_scan: u16,
    dw_flags: u32,
    time: u32,
    dw_extra_info: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
union InputUnion {
    ki: KeybdInput,
    _pad: [u8; 32],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct WinInput {
    r#type: u32,
    u: InputUnion,
}

#[link(name = "user32")]
unsafe extern "system" {
    fn EnumWindows(lpEnumFunc: unsafe extern "system" fn(isize, isize) -> i32, lParam: isize) -> i32;
    fn IsWindowVisible(hWnd: isize) -> i32;
    fn IsIconic(hWnd: isize) -> i32;
    fn GetWindowTextLengthW(hWnd: isize) -> i32;
    fn GetWindowTextW(hWnd: isize, lpString: *mut u16, nMaxCount: i32) -> i32;
    fn GetWindowLongW(hWnd: isize, nIndex: i32) -> i32;
    fn GetWindowThreadProcessId(hWnd: isize, lpdwProcessId: *mut u32) -> u32;
    fn GetForegroundWindow() -> isize;
    fn SetForegroundWindow(hWnd: isize) -> i32;
    fn BringWindowToTop(hWnd: isize) -> i32;
    fn ShowWindow(hWnd: isize, nCmdShow: i32) -> i32;
    fn PostMessageW(hWnd: isize, msg: u32, wParam: usize, lParam: isize) -> i32;
    fn AttachThreadInput(idAttach: u32, idAttachTo: u32, fAttach: i32) -> i32;
    fn MessageBoxW(hWnd: isize, lpText: *const u16, lpCaption: *const u16, uType: u32) -> i32;
    fn SendInput(cInputs: u32, pInputs: *const WinInput, cbSize: i32) -> u32;
}

#[link(name = "dwmapi")]
unsafe extern "system" {
    fn DwmGetWindowAttribute(
        hwnd: isize,
        dwAttribute: u32,
        pvAttribute: *mut std::ffi::c_void,
        cbAttribute: u32,
    ) -> i32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn OpenProcess(dwDesiredAccess: u32, bInheritHandle: i32, dwProcessId: u32) -> isize;
    fn CloseHandle(hObject: isize) -> i32;
    fn QueryFullProcessImageNameW(
        hProcess: isize,
        dwFlags: u32,
        lpExeName: *mut u16,
        lpdwSize: *mut u32,
    ) -> i32;
    fn GetCurrentThreadId() -> u32;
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

use rustwin_vram::intent::{
    HardwareOp, IntentItem, IntentKind, IntentTarget, RelAction, ResolvedIntent,
    is_valid_existing_folder, normalize_text, resolve_t0, swap_keyboard_layout,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaletteMode {
    Unified,
    Windows,
    Clipboard,
    Ai,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ItemKind {
    Window,
    App,
    Setting,
    Folder,
    AiMatch,
    AiAction,
    OsAction,
    Clipboard,
    Transform,
    Calc,
}

impl ItemKind {
    pub fn badge(self, ru: bool) -> &'static str {
        match (self, ru) {
            (Self::Window, true) => "ОКНО",
            (Self::Window, false) => "WIN",
            (Self::App, true) => "ПРИЛ",
            (Self::App, false) => "APP",
            (Self::Setting, true) => "НАСТР",
            (Self::Setting, false) => "SET",
            (Self::Folder, true) => "ПАПКА",
            (Self::Folder, false) => "DIR",
            (Self::AiMatch | Self::AiAction, _) => "AI",
            (Self::OsAction, true) => "ОС",
            (Self::OsAction, false) => "OS",
            (Self::Clipboard, true) => "БУФЕР",
            (Self::Clipboard, false) => "CLIP",
            (Self::Transform, true) => "ТРАНС",
            (Self::Transform, false) => "XFRM",
            (Self::Calc, true) => "КАЛЬК",
            (Self::Calc, false) => "CALC",
        }
    }
}

#[derive(Debug, Clone)]
pub enum ItemAction {
    FocusWindow(isize),
    ShellOpen(PathBuf),
    ShellOpenElevated(PathBuf),
    OpenParentFolder(PathBuf),
    OpenUri(String),
    OpenFolder(PathBuf),
    RunRustwin(Vec<String>),
    ConfirmThenRustwin { prompt: String, args: Vec<String> },
    InspectGguf(PathBuf),
    CopyText(String),
    PasteText(String),
    LockWorkstation,
}

#[derive(Debug, Clone)]
pub struct PaletteItem {
    pub kind: ItemKind,
    pub title: String,
    pub subtitle: String,
    pub search_blob: String,
    pub base_rank: i32,
    pub action: ItemAction,
}

pub fn to_wide_nul(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

/// Strictly syntactic local fixed-drive path check (Fable P0-2): rejects UNC `\\host\share`,
/// `//host/share`, extended device paths `\\?\` / `\\.\`, and mapped network drive letters
/// without touching any filesystem or network I/O.
fn is_local_fixed_drive_path(s: &str) -> bool {
    if s.starts_with(r"\\") || s.starts_with("//") {
        return false;
    }
    let b = s.as_bytes();
    if b.len() < 3 || !b[0].is_ascii_alphabetic() || b[1] != b':' || !matches!(b[2], b'\\' | b'/') {
        return false;
    }
    let drv = (b[0] as char).to_ascii_uppercase();
    rustwin_vram::paths::local_fixed_drives().contains(&drv)
}

pub fn rustwin_cli_exe() -> PathBuf {
    rustwin_vram::paths::sibling_exe("rustwin.exe")
}

fn query_exe_name(pid: u32) -> String {
    if pid <= 4 {
        return String::new();
    }
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h == 0 {
            return String::new();
        }
        let mut buf = [0u16; 512];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len) != 0;
        let _ = CloseHandle(h);
        if !ok || len == 0 {
            return String::new();
        }
        let full = String::from_utf16_lossy(&buf[..len as usize]);
        Path::new(&full)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or(full)
    }
}

struct EnumCtx {
    self_pid: u32,
    fg_hwnd: isize,
    ru: bool,
    items: Vec<PaletteItem>,
}

unsafe extern "system" fn enum_window_cb(hwnd: isize, lparam: isize) -> i32 {
    unsafe {
        if IsWindowVisible(hwnd) == 0 {
            return 1;
        }
        let ex_style = GetWindowLongW(hwnd, GWL_EXSTYLE) as u32;
        if (ex_style & WS_EX_TOOLWINDOW) != 0 {
            return 1;
        }
        let mut cloaked: u32 = 0;
        let hr = DwmGetWindowAttribute(
            hwnd,
            DWMWA_CLOAKED,
            (&raw mut cloaked).cast(),
            std::mem::size_of::<u32>() as u32,
        );
        if hr == 0 && cloaked != 0 {
            return 1;
        }
        let title_len = GetWindowTextLengthW(hwnd);
        if title_len <= 0 {
            return 1;
        }
        let mut buf = vec![0u16; (title_len as usize).min(512) + 1];
        let copied = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
        if copied <= 0 {
            return 1;
        }
        let title = String::from_utf16_lossy(&buf[..copied as usize]).trim().to_string();
        if title.is_empty() || title == "Program Manager" || title == "RustWin Command Palette" {
            return 1;
        }

        let ctx = &mut *(lparam as *mut EnumCtx);
        let mut pid = 0u32;
        let _ = GetWindowThreadProcessId(hwnd, &mut pid);
        if pid == ctx.self_pid {
            return 1;
        }
        let exe = query_exe_name(pid);
        let is_fg = hwnd == ctx.fg_hwnd;
        let minimized = IsIconic(hwnd) != 0;
        let status = match (ctx.ru, is_fg, minimized) {
            (true, true, _) => "активное",
            (true, false, true) => "свёрнуто",
            (true, false, false) => "открыто",
            (false, true, _) => "active",
            (false, false, true) => "minimized",
            (false, false, false) => "open",
        };
        let subtitle = if exe.is_empty() {
            format!("PID {pid} · {status}")
        } else {
            format!("{exe} · PID {pid} · {status}")
        };
        // Put the previously active window at rank 0 (highest!) and the currently focused window
        // slightly below it so `Ctrl+Alt+W` + `Enter` bounces instantly like Alt+Tab!
        let order_penalty = ctx.items.len() as i32;
        let base_rank = if is_fg {
            500 - order_penalty
        } else {
            1000 - order_penalty * 2
        };
        let search_blob = format!("{} {}", title.to_lowercase(), exe.to_lowercase());
        ctx.items.push(PaletteItem {
            kind: ItemKind::Window,
            title,
            subtitle,
            search_blob,
            base_rank,
            action: ItemAction::FocusWindow(hwnd),
        });
    }
    1
}

pub fn collect_open_windows(fg_hwnd: isize) -> Vec<PaletteItem> {
    let mut ctx = EnumCtx {
        self_pid: std::process::id(),
        fg_hwnd,
        ru: rustwin_vram::paths::is_ui_russian(),
        items: Vec::with_capacity(32),
    };
    unsafe {
        let _ = EnumWindows(enum_window_cb, (&raw mut ctx) as isize);
    }
    ctx.items.sort_by_key(|a| std::cmp::Reverse(a.base_rank));
    ctx.items
}

pub fn current_foreground_window() -> isize {
    unsafe { GetForegroundWindow() }
}

fn collect_ai_actions_for(ru: bool) -> Vec<PaletteItem> {
    let mut out = Vec::new();
    if !rustwin_vram::paths::is_ai_ecosystem_enabled() {
        return out;
    }
    let mut push_cmd = |title_ru: &str, sub_ru: &str, title_en: &str, sub_en: &str, args: &[&str], rank: i32| {
        let (title, subtitle) = if ru { (title_ru, sub_ru) } else { (title_en, sub_en) };
        out.push(PaletteItem {
            kind: ItemKind::AiAction,
            title: title.to_string(),
            subtitle: subtitle.to_string(),
            search_blob: format!(
                "{} {} {} {}",
                title_ru.to_lowercase(),
                sub_ru.to_lowercase(),
                title_en.to_lowercase(),
                sub_en.to_lowercase()
            ),
            base_rank: rank,
            action: ItemAction::RunRustwin(args.iter().map(|s| (*s).to_string()).collect()),
        });
    };
    push_cmd(
        "AI Mission Control (AI Universe · AI-OS · Mei v2)",
        ">ai-ui · GPU VRAM, локальные LLM и агенты",
        "AI Mission Control (AI Universe · AI-OS · Mei v2)",
        ">ai-ui · GPU VRAM, local LLMs & agents",
        &["ai-ui"],
        680,
    );
    push_cmd(
        "Подготовить GPU для AI / LLM (освободить VRAM)",
        ">ai prepare-gpu · Сброс десктопной VRAM в WARP / trim",
        "Prepare GPU for AI / LLM (free VRAM)",
        ">ai prepare-gpu · Trim desktop VRAM to WARP",
        &["ai", "prepare-gpu"],
        670,
    );
    push_cmd(
        "Запустить AI Universe (hub-rs :8780)",
        ">ai launch universe · Главный оркестратор агентов",
        "Launch AI Universe (hub-rs :8780)",
        ">ai launch universe · Primary agent orchestrator",
        &["ai", "launch", "universe"],
        665,
    );
    push_cmd(
        "Запустить AI-OS Daemon + Dashboard (:8765 / :8770)",
        ">ai launch aios · FastAPI + Next.js Control Plane",
        "Launch AI-OS Daemon + Dashboard (:8765 / :8770)",
        ">ai launch aios · FastAPI + Next.js Control Plane",
        &["ai", "launch", "aios"],
        660,
    );
    push_cmd(
        "Запустить Mei v2 WebUI (0 MiB VRAM)",
        ">ai launch mei webui · Безопасный старт без GPU-конфликта",
        "Launch Mei v2 WebUI (0 MiB VRAM)",
        ">ai launch mei webui · Safe launch without GPU contention",
        &["ai", "launch", "mei", "webui"],
        655,
    );
    push_cmd(
        "Запустить Mei v2 Headless LLM (BerryLM / LFM3)",
        ">ai launch mei headless · Локальный инференс на GPU",
        "Launch Mei v2 Headless LLM (BerryLM / LFM3)",
        ">ai launch mei headless · Local GPU inference",
        &["ai", "launch", "mei", "headless"],
        653,
    );
    push_cmd(
        "Запустить Ishenbe Browser MCP Daemon (:9333)",
        ">ai launch ishenbe-daemon · Brave fast-path + 0-VRAM auto",
        "Launch Ishenbe Browser MCP Daemon (:9333)",
        ">ai launch ishenbe-daemon · Fast-path browser + 0-VRAM auto",
        &["ai", "launch", "ishenbe-daemon"],
        650,
    );
    out
}

pub fn collect_ai_actions() -> Vec<PaletteItem> {
    collect_ai_actions_for(rustwin_vram::paths::is_ui_russian())
}

fn collect_curated_actions_core(ru: bool) -> Vec<PaletteItem> {
    let mut out = collect_ai_actions_for(ru);
    let mut push_cmd = |kind: ItemKind,
                        title_ru: &str,
                        sub_ru: &str,
                        title_en: &str,
                        sub_en: &str,
                        args: &[&str],
                        rank: i32| {
        let (title, subtitle) = if ru { (title_ru, sub_ru) } else { (title_en, sub_en) };
        out.push(PaletteItem {
            kind,
            title: title.to_string(),
            subtitle: subtitle.to_string(),
            search_blob: format!(
                "{} {} {} {}",
                title_ru.to_lowercase(),
                sub_ru.to_lowercase(),
                title_en.to_lowercase(),
                sub_en.to_lowercase()
            ),
            base_rank: rank,
            action: ItemAction::RunRustwin(args.iter().map(|s| (*s).to_string()).collect()),
        });
    };
    push_cmd(
        ItemKind::OsAction,
        "Тайлинг окна: Левая половина",
        ">tile left · Выровнять активное окно по левой половине экрана",
        "Tile Window: Left Half",
        ">tile left · Snap active window to left half of screen",
        &["tile", "left"],
        604,
    );
    push_cmd(
        ItemKind::OsAction,
        "Тайлинг окна: Правая половина",
        ">tile right · Выровнять активное окно по правой половине экрана",
        "Tile Window: Right Half",
        ">tile right · Snap active window to right half of screen",
        &["tile", "right"],
        603,
    );
    push_cmd(
        ItemKind::OsAction,
        "Тайлинг окна: По центру",
        ">tile center · Компактное центрирование 78% × 84%",
        "Tile Window: Center",
        ">tile center · Compact centered layout 78% × 84%",
        &["tile", "center"],
        602,
    );
    push_cmd(
        ItemKind::OsAction,
        "Пульт управления (яркость, ночной режим, звук)",
        ">qs · Win+Alt+Q · Наглядный пульт в стиле смартфона (0 VRAM)",
        "Quick Settings Flyout (brightness, night light, volume)",
        ">qs · Win+Alt+Q · Native 0-VRAM quick controls",
        &["bar", "qs"],
        638,
    );
    push_cmd(
        ItemKind::OsAction,
        "Ночной режим: Включить тёплый свет (45% / 4925K)",
        ">night on · Защита глаз без потери производительности",
        "Night Light: Turn On Warm Light (45% / 4925K)",
        ">night on · Eye comfort gamma LUT with zero GPU cost",
        &["night", "on"],
        636,
    );
    push_cmd(
        ItemKind::OsAction,
        "Ночной режим: Выключить (6500K дневной свет)",
        ">night off · Вернуть нейтральный цветовой профиль",
        "Night Light: Turn Off (6500K daylight)",
        ">night off · Restore neutral display color profile",
        &["night", "off"],
        634,
    );
    push_cmd(
        ItemKind::OsAction,
        "Тема оформления: Solar Forge (Обсидиан + Янтарь)",
        ">style solar-forge · Скульптурный карбон и золотые акценты",
        "UI Theme: Solar Forge (Obsidian + Amber)",
        ">style solar-forge · Sculpted dark slate with amber accents",
        &["style", "solar-forge"],
        632,
    );
    push_cmd(
        ItemKind::OsAction,
        "Тема оформления: Nebula Glass (Космическое стекло + Фиолет)",
        ">style nebula-glass · Глубокий индиго и неоновое стекло",
        "UI Theme: Nebula Glass (Midnight Indigo + Violet)",
        ">style nebula-glass · Deep indigo glass surfaces",
        &["style", "nebula-glass"],
        631,
    );
    push_cmd(
        ItemKind::OsAction,
        "Тема оформления: Orbital Cockpit (Орбитальный кокпит + Циан)",
        ">style orbital-cockpit · Высококонтрастный аэрокосмический интерфейс",
        "UI Theme: Orbital Cockpit (Aerospace Slate + Cyan)",
        ">style orbital-cockpit · High-contrast aerospace telemetry UI",
        &["style", "orbital-cockpit"],
        630,
    );
    push_cmd(
        ItemKind::OsAction,
        "Тема оформления: Luminous Studio (OLED Чёрный + Коралл)",
        ">style luminous-studio · Глубокий чёрный OLED и мягкий свет",
        "UI Theme: Luminous Studio (OLED Black + Coral)",
        ">style luminous-studio · Deep OLED velvet with warm coral",
        &["style", "luminous-studio"],
        629,
    );
    push_cmd(
        ItemKind::OsAction,
        "Тема оформления: Daylight Studio (Светлая студийная)",
        ">style daylight-studio · Высококонтрастная светлая тема",
        "UI Theme: Daylight Studio (Light Mode)",
        ">style daylight-studio · High-contrast daylight studio theme",
        &["style", "daylight-studio"],
        628,
    );
    push_cmd(
        ItemKind::OsAction,
        "Панель RustWin Bar: Старт / Перезапуск",
        ">bar start · Включить нулевую по VRAM панель крыльев",
        "RustWin Bar: Start / Restart",
        ">bar start · Launch zero-VRAM taskbar wings",
        &["bar", "start"],
        601,
    );

    // Core RustWin OS Controls
    push_cmd(
        ItemKind::OsAction,
        "RustWin Task Manager (Диспетчер задач)",
        ">taskmgr · Ctrl+Alt+End · Процессы, VRAM, SSD, Службы",
        "RustWin Task Manager",
        ">taskmgr · Ctrl+Alt+End · Processes, VRAM, SSD, Services",
        &["taskmgr"],
        720,
    );
    push_cmd(
        ItemKind::OsAction,
        "RustWin Pad (быстрый редактор текста)",
        ">pad · notepad · блокнот · Мгновенная замена Блокноту (<5 мс)",
        "RustWin Pad (Fast Text Editor)",
        ">pad · notepad · Instant native Notepad replacement (<5 ms)",
        &["pad"],
        640,
    );
    if rustwin_vram::paths::is_ai_ecosystem_enabled() {
        push_cmd(
            ItemKind::OsAction,
            "Ishenbe Browser (опциональная экосистема)",
            ">browser · Профиль Chromium без телеметрии",
            "Ishenbe Browser (optional ecosystem)",
            ">browser · Zero-telemetry Chromium profile",
            &["browser"],
            645,
        );
    }
    push_cmd(
        ItemKind::OsAction,
        "RustWin Настройки и Темы (Hub Settings)",
        ">desktop · Темы оформления, ночной свет, комфорт и параметры ОС",
        "RustWin Settings & Themes (Hub Settings)",
        ">desktop · Themes, night light, comfort & OS preferences",
        &["desktop"],
        635,
    );
    push_cmd(
        ItemKind::OsAction,
        "Режим ОС: Workstation (сбалансированный)",
        ">mode workstation · P-core shield + умеренный VRAM-контроль",
        "OS Mode: Workstation (Balanced)",
        ">mode workstation · P-core shield + balanced VRAM control",
        &["mode", "workstation"],
        620,
    );
    push_cmd(
        ItemKind::OsAction,
        "GPU Lease: Освободить VRAM ИИ-рантаймов (Ollama / ComfyUI)",
        ">lease yield · Кооперативно выгрузить модели с GPU без убийства серверов",
        "GPU Lease: Yield AI Runtime VRAM (Ollama / ComfyUI)",
        ">lease yield · Cooperatively unload models without killing servers",
        &["lease", "yield"],
        615,
    );
    push_cmd(
        ItemKind::OsAction,
        "Режим ОС: Compute / AI (максимум VRAM)",
        ">mode compute · Агрессивное освобождение VRAM под LLM/UE5",
        "OS Mode: Compute / AI (Max VRAM)",
        ">mode compute · Aggressive VRAM reclaim for LLM / UE5",
        &["mode", "compute"],
        625,
    );
    push_cmd(
        ItemKind::OsAction,
        "Режим ОС: Gaming (низкая задержка)",
        ">mode gaming · Минимум фоновых вмешательств",
        "OS Mode: Gaming (Low Latency)",
        ">mode gaming · Minimal background interference",
        &["mode", "gaming"],
        615,
    );
    push_cmd(
        ItemKind::OsAction,
        "Освободить VRAM прямо сейчас (Trim + Occlusion)",
        ">vram trim · Свёртывание скрытых окон и сброс буферов",
        "Trim VRAM Now (Trim + Occlusion)",
        ">vram trim · Minimize hidden windows & reclaim GPU buffers",
        &["vram", "trim"],
        610,
    );
    push_cmd(
        ItemKind::OsAction,
        "Звук: Выключить (Mute)",
        ">audio mute · Мгновенный WASAPI mute",
        "Audio: Mute",
        ">audio mute · Instant WASAPI mute",
        &["audio", "mute"],
        590,
    );
    push_cmd(
        ItemKind::OsAction,
        "Звук: 100% / Unmute",
        ">audio unmute · Вернуть звук WASAPI",
        "Audio: Unmute",
        ">audio unmute · Restore WASAPI sound",
        &["audio", "unmute"],
        585,
    );
    out.push(PaletteItem {
        kind: ItemKind::OsAction,
        title: if ru {
            "Заблокировать экран (Lock Workstation)"
        } else {
            "Lock Workstation"
        }
        .into(),
        subtitle: if ru {
            ">lock · Мгновенная блокировка Win32 LockWorkStation"
        } else {
            ">lock · Instant Win32 LockWorkStation"
        }
        .into(),
        search_blob: "заблокировать экран lock workstation >lock".into(),
        base_rank: 570,
        action: ItemAction::LockWorkstation,
    });
    out
}

pub fn collect_curated_actions() -> Vec<PaletteItem> {
    let ru = rustwin_vram::paths::is_ui_russian();
    let mut out = collect_curated_actions_core(ru);

    // Direct sibling companion (installed tools are discovered cleanly via Start Menu / App Paths / Uninstall)
    let direct_apps: Vec<(&str, &str, PathBuf, i32)> = vec![(
        if ru { "RustyFiles (файловый менеджер)" } else { "RustyFiles (File Manager)" },
        if ru { "Быстрый нативный файловый менеджер Rust" } else { "Fast native Rust file manager" },
        rustwin_vram::paths::sibling_exe("rustyfiles.exe"),
        710,
    )];
    for (title, sub, pb, rank) in direct_apps {
        if pb.is_file() {
            let exe_name = pb
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_lowercase();
            let exe_stem = pb
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_lowercase();
            out.push(PaletteItem {
                kind: ItemKind::App,
                title: title.to_string(),
                subtitle: format!("{sub} · {}", pb.display()),
                search_blob: format!(
                    "{} {} {exe_name} {exe_stem} files файловый менеджер",
                    title.to_lowercase(),
                    sub.to_lowercase()
                ),
                base_rank: rank,
                action: ItemAction::ShellOpen(pb),
            });
        }
    }
    if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
        let wt = PathBuf::from(local_app).join(r"Microsoft\WindowsApps\wt.exe");
        if wt.is_file() {
            out.push(PaletteItem {
                kind: ItemKind::App,
                title: "Windows Terminal".into(),
                subtitle: if ru { "Консоль / PowerShell" } else { "Console / PowerShell" }.into(),
                search_blob: "windows terminal wt wt.exe консоль console powershell".into(),
                base_rank: 612,
                action: ItemAction::ShellOpen(wt),
            });
        }
    }

    // Auto-discover Start Menu .lnk & non-HTTP .url game shortcuts (dedicated 600-shortcut cap, depth <= 3)
    let mut seen = HashSet::new();
    for item in &out {
        seen.insert(item.title.to_lowercase());
    }
    let mut roots = Vec::new();
    if let Ok(appdata) = std::env::var("APPDATA") {
        roots.push(PathBuf::from(appdata).join(r"Microsoft\Windows\Start Menu\Programs"));
    }
    let prog_data = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into());
    roots.push(PathBuf::from(prog_data).join(r"Microsoft\Windows\Start Menu\Programs"));
    let mut shortcut_count = 0usize;
    for root in roots {
        scan_lnk_dir(&root, 0, &mut shortcut_count, &mut seen, &mut out);
    }

    // Multi-source registry discovery: SteamExe + HKCU/HKLM App Paths (finds apps without Start Menu .lnk!)
    let app_lbl = if ru { "Программа" } else { "Application" };
    for (title, exe) in rustwin_vram::os_native::registered_programs() {
        let lower_title = title.to_lowercase();
        let file_name = exe
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_lowercase();
        let file_stem = exe
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_lowercase();
        if !seen.insert(lower_title.clone()) {
            continue;
        }
        out.push(PaletteItem {
            kind: ItemKind::App,
            title,
            subtitle: format!("{app_lbl} · {}", exe.display()),
            search_blob: format!("{lower_title} {file_name} {file_stem}"),
            base_rank: 460,
            action: ItemAction::ShellOpen(exe),
        });
    }

    out
}

const MAX_START_MENU_SHORTCUTS: usize = 600;

/// Extracts a validated game/app launcher URI (`steam://`, `com.epicgames.launcher://`, etc.)
/// from the `[InternetShortcut]` section of a `.url` file, rejecting `http(s)://`, `file://`,
/// `search-ms://`, and arbitrary non-launcher schemes.
pub(crate) fn parse_url_shortcut(text: &str) -> Option<String> {
    const ALLOWED_SCHEMES: &[&str] = &[
        "steam://",
        "com.epicgames.launcher://",
        "uplay://",
        "uplayconnect://",
        "battlenet://",
        "origin://",
        "origin2://",
        "ea://",
        "goggalaxy://",
        "xbox://",
        "minecraft://",
        "riotclient://",
        "itch://",
        "playnite://",
    ];
    let clean = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut in_shortcut_section = false;
    let mut saw_any_section = false;
    for line in clean.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            saw_any_section = true;
            in_shortcut_section = trimmed.eq_ignore_ascii_case("[InternetShortcut]");
            continue;
        }
        if saw_any_section && !in_shortcut_section {
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        if !k.trim().eq_ignore_ascii_case("URL") {
            continue;
        }
        let url = v.trim();
        let lower = url.to_ascii_lowercase();
        if ALLOWED_SCHEMES.iter().any(|scheme| lower.starts_with(scheme)) {
            return Some(url.to_string());
        }
        return None;
    }
    None
}

fn is_shortcut_noise(lower_stem: &str) -> bool {
    const NOISE_TOKENS: &[&str] = &[
        "uninstall",
        "удалить",
        "деинсталл",
        "readme",
        "справка",
        "руководство",
        "новости",
        "release notes",
        "documentation",
        "website",
    ];
    NOISE_TOKENS.iter().any(|tok| lower_stem.contains(tok))
}

fn scan_lnk_dir(
    dir: &Path,
    depth: usize,
    shortcut_count: &mut usize,
    seen: &mut HashSet<String>,
    out: &mut Vec<PaletteItem>,
) {
    if depth > 3 || *shortcut_count >= MAX_START_MENU_SHORTCUTS {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        if *shortcut_count >= MAX_START_MENU_SHORTCUTS {
            return;
        }
        let path = entry.path();
        if path.is_dir() {
            scan_lnk_dir(&path, depth + 1, shortcut_count, seen, out);
            continue;
        }
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase);
        let is_lnk = ext.as_deref() == Some("lnk");
        let is_url = ext.as_deref() == Some("url");
        if !is_lnk && !is_url {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        let lower = stem.to_lowercase();
        if is_shortcut_noise(&lower) {
            continue;
        }
        let folder = path
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|s| s.to_str())
            .unwrap_or("Start Menu");
        if is_url {
            let Ok(meta) = fs::metadata(&path) else { continue };
            if meta.len() > 4096 {
                continue;
            }
            let Ok(content) = fs::read_to_string(&path) else { continue };
            if parse_url_shortcut(&content).is_none() {
                continue;
            }
            if !seen.insert(lower.clone()) {
                continue;
            }
            *shortcut_count += 1;
            // Use `ShellOpen(path)` on validated non-HTTP game `.url` files so Windows Shell launches
            // the URI AND `SHGetFileInfoW` automatically extracts the `.url`'s real `IconFile=` icon!
            let ru = rustwin_vram::paths::is_ui_russian();
            out.push(PaletteItem {
                kind: ItemKind::App,
                title: stem.to_string(),
                subtitle: if ru {
                    format!("Игра / Ярлык · {folder}")
                } else {
                    format!("Game / Shortcut · {folder}")
                },
                search_blob: format!("{lower} {}", folder.to_lowercase()),
                base_rank: 425,
                action: ItemAction::ShellOpen(path),
            });
            continue;
        }
        if !seen.insert(lower.clone()) {
            continue;
        }
        *shortcut_count += 1;
        let ru = rustwin_vram::paths::is_ui_russian();
        out.push(PaletteItem {
            kind: ItemKind::App,
            title: stem.to_string(),
            subtitle: if ru {
                format!("Ярлык · {folder}")
            } else {
                format!("Shortcut · {folder}")
            },
            search_blob: format!("{lower} {}", folder.to_lowercase()),
            base_rank: 420,
            action: ItemAction::ShellOpen(path),
        });
    }
}

fn unescape_tsv(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn escape_tsv(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

fn load_clipboard_pins(dir: &Path) -> Vec<String> {
    let Some(raw) = rustwin_vram::dpapi::read_clip_pins_raw(dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        let text = unescape_tsv(t);
        if !text.is_empty() && seen.insert(text.clone()) {
            out.push(text);
        }
    }
    out
}

fn looks_like_pin_secret(text: &str) -> bool {
    let low = text.to_ascii_lowercase();
    if low.contains("-----begin ") && low.contains("private key-----") {
        return true;
    }
    for tok in low.split(|c: char| {
        c.is_whitespace() || matches!(c, '"' | '\'' | '=' | ':' | ',' | ';' | '{' | '}')
    }) {
        for pat in ["sk-", "ghp_", "gho_", "github_pat_", "aiza", "akia", "xoxb-", "xoxp-"] {
            if tok.starts_with(pat) && tok.len() >= pat.len() + 8 {
                return true;
            }
        }
        if tok.starts_with("eyj") && tok.split('.').count() == 3 && tok.len() >= 36 {
            return true;
        }
    }
    false
}

pub fn toggle_clipboard_pin(text: &str) -> bool {
    let dir = rustwin_vram::paths::data_dir();
    let mut pins = load_clipboard_pins(&dir);
    let now_pinned = if let Some(pos) = pins.iter().position(|p| p == text) {
        pins.remove(pos);
        false
    } else {
        if looks_like_pin_secret(text) {
            return false;
        }
        pins.insert(0, text.to_string());
        pins.truncate(30);
        true
    };
    let escaped: Vec<String> = pins.iter().map(|p| escape_tsv(p)).collect();
    let _ = rustwin_vram::dpapi::write_clip_pins_atomic(&dir, &escaped.join("\n"));
    now_pinned
}

pub fn delete_clipboard_entry(text: &str) {
    let dir = rustwin_vram::paths::data_dir();
    let mut pins = load_clipboard_pins(&dir);
    let old_pins_len = pins.len();
    pins.retain(|p| p != text);
    if pins.len() != old_pins_len {
        let escaped: Vec<String> = pins.iter().map(|p| escape_tsv(p)).collect();
        let _ = rustwin_vram::dpapi::write_clip_pins_atomic(&dir, &escaped.join("\n"));
    }
    if let Some(raw) = rustwin_vram::dpapi::read_clip_history_raw(&dir) {
        let mut kept = Vec::new();
        let mut removed = false;
        for line in raw.lines() {
            if line.trim().is_empty() {
                continue;
            }
            let mut parts = line.splitn(3, '\t');
            let _ts = parts.next();
            let _src = parts.next();
            let entry_text = unescape_tsv(parts.next().unwrap_or(""));
            if entry_text == text {
                removed = true;
            } else {
                kept.push(line.to_string());
            }
        }
        if removed {
            let _ = rustwin_vram::dpapi::write_clip_history_atomic(&dir, &kept.join("\n"));
        }
    }
}

pub fn parse_clipboard_items(raw_history: &str, pins: &[String], ru: bool) -> Vec<PaletteItem> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();

    // Pinned entries always sit on top in user-pin order
    for (idx, text) in pins.iter().enumerate() {
        if text.is_empty() || !seen.insert(text.clone()) {
            continue;
        }
        let preview: String = text
            .replace(['\r', '\n', '\t'], " ")
            .chars()
            .take(86)
            .collect();
        let n_chars = text.chars().count();
        let subtitle = if ru {
            format!("Закреплено · {n_chars} симв. · Enter вставить · Shift+Enter копир · Ctrl+P открепить")
        } else {
            format!("Pinned · {n_chars} chars · Enter paste · Shift+Enter copy · Ctrl+P unpin")
        };
        let search_blob = format!("pin закреп {} {}", text.to_lowercase(), preview.to_lowercase());
        out.push(PaletteItem {
            kind: ItemKind::Clipboard,
            title: format!("[PIN] {preview}"),
            subtitle,
            search_blob,
            base_rank: 2000 - idx as i32,
            action: ItemAction::PasteText(text.clone()),
        });
    }

    // `clip_watch.rs` prepends the NEWEST entry at line 0 — iterate forward so newest stays on top!
    for (idx, line) in raw_history.lines().enumerate() {
        if out.len() >= 100 {
            break;
        }
        if line.trim().is_empty() {
            continue;
        }
        let mut parts = line.splitn(3, '\t');
        let _ts = parts.next().unwrap_or("0");
        let source = parts.next().unwrap_or("clipboard").to_string();
        let text = unescape_tsv(parts.next().unwrap_or(""));
        if text.is_empty() || !seen.insert(text.clone()) {
            continue;
        }
        let preview: String = text
            .replace(['\r', '\n', '\t'], " ")
            .chars()
            .take(92)
            .collect();
        let n_chars = text.chars().count();
        let subtitle = if ru {
            format!("Из {source} · {n_chars} симв. · Enter вставить · Shift+Enter копир · Ctrl+P закрепить")
        } else {
            format!("From {source} · {n_chars} chars · Enter paste · Shift+Enter copy · Ctrl+P pin")
        };
        let search_blob = format!("{} {}", text.to_lowercase(), source.to_lowercase());
        out.push(PaletteItem {
            kind: ItemKind::Clipboard,
            title: preview,
            subtitle,
            search_blob,
            base_rank: 1000 - idx as i32,
            action: ItemAction::PasteText(text),
        });
    }
    out
}

pub fn collect_clipboard_items() -> Vec<PaletteItem> {
    let dir = rustwin_vram::paths::data_dir();
    let pins = load_clipboard_pins(&dir);
    let raw = rustwin_vram::dpapi::read_clip_history_raw(&dir).unwrap_or_default();
    parse_clipboard_items(&raw, &pins, rustwin_vram::paths::is_ui_russian())
}

/// Evaluates arithmetic expressions (`+ - * / % ^ ( )`, Russian `,` decimals, `sqrt`/`abs`/`round`/`pi`,
/// `15% of 240` / `15% от 240`, `200 + 15%`, `0x` hex, `0b` binary).
pub fn eval_math(expr: &str) -> Option<f64> {
    let norm = preprocess_math_expr(expr);
    let tokens = tokenize_math(&norm)?;
    if tokens.is_empty() {
        return None;
    }
    let mut pos = 0usize;
    let val = parse_add_sub(&tokens, &mut pos)?;
    if pos == tokens.len() && val.is_finite() {
        Some(val)
    } else {
        None
    }
}

fn preprocess_math_expr(raw: &str) -> String {
    let s = raw.trim().replace(',', ".").replace('×', "*").replace('÷', "/");
    let lower = s.to_lowercase();
    // Handle `X% of Y` / `X% от Y` (multiply before dividing by 100 to avoid IEEE-754 0.15 drift)
    for sep in ["% of ", "% от "] {
        if let Some((lhs, rhs)) = lower.split_once(sep) {
            return format!("(({lhs}) * ({rhs})) / 100");
        }
    }
    // Handle trailing `A + B%` / `A - B%`
    if let Some(body) = s.strip_suffix('%') {
        let body = body.trim();
        if let Some(idx) = body.rfind(['+', '-']) {
            let lhs = body[..idx].trim();
            let op = &body[idx..idx + 1];
            let rhs = body[idx + 1..].trim();
            if !lhs.is_empty() && !rhs.is_empty() {
                return format!("({lhs}) {op} ((({lhs}) * ({rhs})) / 100)");
            }
        }
    }
    s
}

/// Evaluates deterministic unit, data-size (exact IEC vs SI), temperature, length,
/// number-base, and aspect-ratio conversions via `rustwin_vram::conversion`.
#[cfg(test)]
pub fn eval_unit_conversion(expr: &str) -> Option<(String, String)> {
    let res = rustwin_vram::conversion::evaluate(expr)?;
    Some((res.copy_value, res.display))
}

/// Builds up to 5 deterministic DevToys/Klipper clipboard transform items for `source_text`.
pub fn build_transform_items(source_text: &str, ru: bool) -> Vec<PaletteItem> {
    crate::transforms::suggest_transforms(source_text, ru)
        .into_iter()
        .enumerate()
        .map(|(i, offer)| PaletteItem {
            kind: ItemKind::Transform,
            title: offer.label,
            subtitle: offer.preview,
            search_blob: offer.id.to_string(),
            base_rank: 3000 - i as i32,
            action: ItemAction::CopyText(offer.output),
        })
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum MathFn {
    Sqrt,
    Abs,
    Round,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Tok {
    Num(f64),
    Func(MathFn),
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    Caret,
    LParen,
    RParen,
}

fn tokenize_math(s: &str) -> Option<Vec<Tok>> {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut out = Vec::new();
    while i < bytes.len() {
        match bytes[i] {
            b' ' | b'\t' => i += 1,
            b'+' => { out.push(Tok::Plus); i += 1; }
            b'-' => { out.push(Tok::Minus); i += 1; }
            b'*' => { out.push(Tok::Star); i += 1; }
            b'/' => { out.push(Tok::Slash); i += 1; }
            b'%' => { out.push(Tok::Percent); i += 1; }
            b'^' => { out.push(Tok::Caret); i += 1; }
            b'(' => { out.push(Tok::LParen); i += 1; }
            b')' => { out.push(Tok::RParen); i += 1; }
            b'a'..=b'z' | b'A'..=b'Z' => {
                let start = i;
                while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
                    i += 1;
                }
                let ident = s[start..i].to_ascii_lowercase();
                match ident.as_str() {
                    "sqrt" => out.push(Tok::Func(MathFn::Sqrt)),
                    "abs" => out.push(Tok::Func(MathFn::Abs)),
                    "round" => out.push(Tok::Func(MathFn::Round)),
                    "pi" => out.push(Tok::Num(std::f64::consts::PI)),
                    _ => return None,
                }
            }
            b'0' if i + 2 < bytes.len() && matches!(bytes[i + 1], b'x' | b'X') => {
                i += 2;
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_hexdigit() || bytes[i] == b'_') {
                    i += 1;
                }
                let cleaned: String = s[start..i].chars().filter(|&c| c != '_').collect();
                let v = u64::from_str_radix(&cleaned, 16).ok()?;
                out.push(Tok::Num(v as f64));
            }
            b'0' if i + 2 < bytes.len() && matches!(bytes[i + 1], b'b' | b'B') => {
                i += 2;
                let start = i;
                while i < bytes.len() && matches!(bytes[i], b'0' | b'1' | b'_') {
                    i += 1;
                }
                let cleaned: String = s[start..i].chars().filter(|&c| c != '_').collect();
                let v = u64::from_str_radix(&cleaned, 2).ok()?;
                out.push(Tok::Num(v as f64));
            }
            b'0'..=b'9' | b'.' => {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_digit() || matches!(bytes[i], b'.' | b'_')) {
                    i += 1;
                }
                let cleaned: String = s[start..i].chars().filter(|&c| c != '_').collect();
                let v: f64 = cleaned.parse().ok()?;
                out.push(Tok::Num(v));
            }
            _ => return None,
        }
    }
    Some(out)
}

fn parse_add_sub(t: &[Tok], pos: &mut usize) -> Option<f64> {
    let mut left = parse_mul_div(t, pos)?;
    while *pos < t.len() {
        match t[*pos] {
            Tok::Plus => { *pos += 1; left += parse_mul_div(t, pos)?; }
            Tok::Minus => { *pos += 1; left -= parse_mul_div(t, pos)?; }
            _ => break,
        }
    }
    Some(left)
}

fn parse_mul_div(t: &[Tok], pos: &mut usize) -> Option<f64> {
    let mut left = parse_pow(t, pos)?;
    while *pos < t.len() {
        match t[*pos] {
            Tok::Star => { *pos += 1; left *= parse_pow(t, pos)?; }
            Tok::Slash => {
                *pos += 1;
                let r = parse_pow(t, pos)?;
                if r == 0.0 { return None; }
                left /= r;
            }
            Tok::Percent => {
                *pos += 1;
                let r = parse_pow(t, pos)?;
                if r == 0.0 { return None; }
                left %= r;
            }
            _ => break,
        }
    }
    Some(left)
}

fn parse_pow(t: &[Tok], pos: &mut usize) -> Option<f64> {
    let base = parse_unary(t, pos)?;
    if *pos < t.len() && t[*pos] == Tok::Caret {
        *pos += 1;
        let exp = parse_pow(t, pos)?;
        Some(base.powf(exp))
    } else {
        Some(base)
    }
}

fn parse_unary(t: &[Tok], pos: &mut usize) -> Option<f64> {
    if *pos >= t.len() {
        return None;
    }
    match t[*pos] {
        Tok::Plus => { *pos += 1; parse_unary(t, pos) }
        Tok::Minus => { *pos += 1; Some(-parse_unary(t, pos)?) }
        Tok::LParen => {
            *pos += 1;
            let v = parse_add_sub(t, pos)?;
            if *pos < t.len() && t[*pos] == Tok::RParen {
                *pos += 1;
                Some(v)
            } else {
                None
            }
        }
        Tok::Func(func) => {
            *pos += 1;
            let arg = parse_unary(t, pos)?;
            match func {
                MathFn::Sqrt => (arg >= 0.0).then(|| arg.sqrt()),
                MathFn::Abs => Some(arg.abs()),
                MathFn::Round => Some(arg.round()),
            }
        }
        Tok::Num(v) => { *pos += 1; Some(v) }
        _ => None,
    }
}

pub fn format_math_result(v: f64) -> String {
    if (v.fract()).abs() < 1e-9 && v.abs() < 1e15 {
        format!("{}", v.round() as i64)
    } else {
        let s = format!("{v:.6}");
        s.trim_end_matches('0').trim_end_matches('.').to_string()
    }
}

/// Fuzzy score: supports multi-word queries, Cyrillic `ё→е`, wrong-layout `йцукен↔qwerty`
/// recovery, exact prefix boost, and ordered character subsequence matching.
/// Strips a trailing `.exe` / `.lnk` executable hint on single-token queries before normalization
/// (so `steam.exe` matches `Steam` instead of turning `.` into a space token `exe`).
pub(crate) fn strip_exec_suffix(q: &str) -> &str {
    let t = q.trim();
    if t.contains(char::is_whitespace) {
        return t;
    }
    let lower = t.to_ascii_lowercase();
    for suffix in [".exe", ".lnk"] {
        if lower.ends_with(suffix) && t.len() > suffix.len() {
            return &t[..t.len() - suffix.len()];
        }
    }
    t
}

pub fn score_match(query: &str, title: &str, blob: &str) -> Option<i32> {
    let q_raw = strip_exec_suffix(query.trim());
    if q_raw.is_empty() {
        return Some(0);
    }
    let title_l = normalize_text(title);
    let blob_l = normalize_text(blob);
    let q_main = normalize_text(q_raw);
    let s1 = score_match_norm(&q_main, &title_l, &blob_l);
    let q_swap = normalize_text(&swap_keyboard_layout(q_raw));
    let s2 = if q_swap != q_main {
        score_match_norm(&q_swap, &title_l, &blob_l).map(|v| (v * 95) / 100)
    } else {
        None
    };
    match (s1, s2) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

fn score_match_norm(q: &str, title_l: &str, blob_l: &str) -> Option<i32> {
    let mut total = 0i32;
    let mut toks = 0i32;
    for token in q.split_whitespace() {
        toks += 1;
        if title_l == token {
            total += 650;
        } else if title_l.starts_with(token) {
            total += 460;
        } else if blob_l.split_whitespace().any(|w| w == token) {
            total += 440;
        } else if title_l.split_whitespace().any(|w| w.starts_with(token)) {
            total += 340;
        } else if title_l.contains(token) {
            total += 260;
        } else if blob_l.contains(token) {
            total += 170;
        } else if is_acronym_match(token, title_l) {
            total += 150;
        } else if token.chars().count() <= 4 && is_subsequence(token, title_l) {
            total += 60;
        } else {
            return None;
        }
    }
    if toks == 0 {
        return Some(0);
    }
    Some(total / toks.max(1) + (toks - 1) * 40)
}

fn is_acronym_match(needle: &str, haystack: &str) -> bool {
    if needle.chars().count() < 2 {
        return false;
    }
    let initials: Vec<char> = haystack
        .split_whitespace()
        .filter_map(|w| w.chars().next())
        .collect();
    let mut it = initials.iter();
    needle.chars().all(|nc| it.any(|&ic| ic == nc))
}

fn is_subsequence(needle: &str, haystack: &str) -> bool {
    let mut h_iter = haystack.chars();
    for nc in needle.chars() {
        if !h_iter.any(|hc| hc == nc) {
            return false;
        }
    }
    true
}

/// Converts a resolved catalog intent (T0, T1, or T2 Tiny-LLM) into an executable `PaletteItem`.
pub fn resolved_intent_to_palette_item(r: &ResolvedIntent, ai_promoted: bool) -> PaletteItem {
    let kind = if ai_promoted {
        ItemKind::AiMatch
    } else {
        match r.item.kind {
            IntentKind::Setting => ItemKind::Setting,
            IntentKind::Folder => ItemKind::Folder,
            IntentKind::OsAction => ItemKind::OsAction,
        }
    };

    let ru = rustwin_vram::paths::is_ui_russian();
    let mut title = r.item.title.clone();
    let mut subtitle = r.item.subtitle.clone();
    let action = match &r.item.target {
        IntentTarget::Uri(u) => ItemAction::OpenUri(u.clone()),
        IntentTarget::ControlPanel(cpl) => ItemAction::OpenUri(cpl.clone()),
        IntentTarget::Folder(p) => ItemAction::OpenFolder(p.clone()),
        IntentTarget::RustwinCmd(args) => {
            if r.item.risk == rustwin_vram::intent::IntentRisk::Confirm {
                let mut confirmed_args = args.clone();
                if matches!(args.first().map(String::as_str), Some("power"))
                    && matches!(args.get(1).map(String::as_str), Some("signout" | "reboot" | "shutdown"))
                    && !confirmed_args.iter().any(|a| a == "--confirm")
                {
                    confirmed_args.push("--confirm".into());
                }
                ItemAction::ConfirmThenRustwin {
                    prompt: if ru {
                        format!(
                            "Выполнить системное действие «{}»?\n\nВсе окна виртуальных столов будут предварительно восстановлены.",
                            r.item.title
                        )
                    } else {
                        format!(
                            "Run system action \"{}\"?\n\nAll virtual desktop windows will be restored first.",
                            r.item.title
                        )
                    },
                    args: confirmed_args,
                }
            } else {
                ItemAction::RunRustwin(args.clone())
            }
        }
        IntentTarget::Hardware(op) => match op {
            HardwareOp::Volume => {
                if let Some(pct) = r.value {
                    title = if ru {
                        format!("Громкость звука -> {pct}%")
                    } else {
                        format!("Audio Volume -> {pct}%")
                    };
                    subtitle = if ru {
                        format!("rustwin audio vol {pct} · Enter -> применить")
                    } else {
                        format!("rustwin audio vol {pct} · Enter -> apply")
                    };
                    ItemAction::RunRustwin(vec!["audio".into(), "vol".into(), pct.to_string()])
                } else {
                    match r.rel {
                        Some(RelAction::Off) => {
                            title = if ru { "Выключить звук (MUTE)" } else { "Mute Audio" }.into();
                            subtitle = "rustwin audio mute".into();
                            ItemAction::RunRustwin(vec!["audio".into(), "mute".into()])
                        }
                        Some(RelAction::On) => {
                            title = if ru { "Включить звук (UNMUTE)" } else { "Unmute Audio" }.into();
                            subtitle = "rustwin audio unmute".into();
                            ItemAction::RunRustwin(vec!["audio".into(), "unmute".into()])
                        }
                        Some(RelAction::Down) => {
                            title = if ru {
                                "Сделать звук тише (-15%)"
                            } else {
                                "Volume Down (-15%)"
                            }
                            .into();
                            subtitle = "rustwin audio down 15".into();
                            ItemAction::RunRustwin(vec!["audio".into(), "down".into(), "15".into()])
                        }
                        Some(RelAction::Up) => {
                            title = if ru {
                                "Сделать звук громче (+15%)"
                            } else {
                                "Volume Up (+15%)"
                            }
                            .into();
                            subtitle = "rustwin audio up 15".into();
                            ItemAction::RunRustwin(vec!["audio".into(), "up".into(), "15".into()])
                        }
                        None => ItemAction::OpenUri("ms-settings:sound".into()),
                    }
                }
            }
            HardwareOp::Brightness => {
                if let Some(pct) = r.value {
                    title = if ru {
                        format!("Яркость монитора -> {pct}%")
                    } else {
                        format!("Monitor Brightness -> {pct}%")
                    };
                    subtitle = format!("rustwin brightness set {pct}");
                    ItemAction::RunRustwin(vec!["brightness".into(), "set".into(), pct.to_string()])
                } else if r.rel == Some(RelAction::Down) {
                    title = if ru {
                        "Сделать экран темнее (-15%)"
                    } else {
                        "Decrease Brightness (-15%)"
                    }
                    .into();
                    subtitle = "rustwin brightness down 15 (DDC/CI)".into();
                    ItemAction::RunRustwin(vec!["brightness".into(), "down".into(), "15".into()])
                } else if r.rel == Some(RelAction::Up) {
                    title = if ru {
                        "Сделать экран ярче (+15%)"
                    } else {
                        "Increase Brightness (+15%)"
                    }
                    .into();
                    subtitle = "rustwin brightness up 15 (DDC/CI)".into();
                    ItemAction::RunRustwin(vec!["brightness".into(), "up".into(), "15".into()])
                } else {
                    ItemAction::OpenUri("ms-settings:display".into())
                }
            }
            HardwareOp::NightLight => {
                if r.rel == Some(RelAction::Off) {
                    title = if ru { "Выключить ночной свет" } else { "Turn Off Night Light" }.into();
                    subtitle = "rustwin night off".into();
                    ItemAction::RunRustwin(vec!["night".into(), "off".into()])
                } else if let Some(pct) = r.value {
                    let k = rustwin_vram::paths::night_strength_to_kelvin(pct);
                    title = if ru {
                        format!("Ночной свет -> {pct}% ({k}K)")
                    } else {
                        format!("Night Light -> {pct}% ({k}K)")
                    };
                    subtitle = format!("rustwin night {pct}");
                    ItemAction::RunRustwin(vec!["night".into(), pct.to_string()])
                } else if r.rel == Some(RelAction::Up) {
                    title = if ru {
                        "Сделать экран теплее (Ночной свет +15%)"
                    } else {
                        "Warmer Screen (Night Light +15%)"
                    }
                    .into();
                    subtitle = if ru {
                        "rustwin night up 15 (гамма без VRAM)"
                    } else {
                        "rustwin night up 15 (zero-VRAM gamma)"
                    }
                    .into();
                    ItemAction::RunRustwin(vec!["night".into(), "up".into(), "15".into()])
                } else if r.rel == Some(RelAction::Down) {
                    title = if ru {
                        "Сделать экран холоднее (Ночной свет -15%)"
                    } else {
                        "Cooler Screen (Night Light -15%)"
                    }
                    .into();
                    subtitle = "rustwin night down 15".into();
                    ItemAction::RunRustwin(vec!["night".into(), "down".into(), "15".into()])
                } else {
                    title = if ru {
                        "Включить ночной свет (50%)"
                    } else {
                        "Enable Night Light (50%)"
                    }
                    .into();
                    subtitle = "rustwin night 50".into();
                    ItemAction::RunRustwin(vec!["night".into(), "50".into()])
                }
            }
            HardwareOp::MicMute => {
                let sub_cmd = match r.rel {
                    Some(RelAction::Off) => "mute",
                    Some(RelAction::On) => "unmute",
                    _ => "toggle",
                };
                title = match (ru, sub_cmd) {
                    (true, "mute") => "Заглушить микрофон (MUTE)",
                    (true, "unmute") => "Включить микрофон (UNMUTE)",
                    (true, _) => "Переключить микрофон (Вкл / Мьют)",
                    (false, "mute") => "Mute Microphone",
                    (false, "unmute") => "Unmute Microphone",
                    (false, _) => "Toggle Microphone Mute",
                }
                .into();
                subtitle = format!("rustwin audio mic {sub_cmd}");
                ItemAction::RunRustwin(vec!["audio".into(), "mic".into(), sub_cmd.into()])
            }
            HardwareOp::Dnd => {
                let arg = match r.rel {
                    Some(RelAction::On) => "on",
                    Some(RelAction::Off) => "off",
                    _ => "toggle",
                };
                title = match (ru, arg) {
                    (true, "on") => "Включить режим «Не беспокоить»",
                    (true, "off") => "Выключить режим «Не беспокоить»",
                    (true, _) => "Переключить режим «Не беспокоить»",
                    (false, "on") => "Enable Do Not Disturb",
                    (false, "off") => "Disable Do Not Disturb",
                    (false, _) => "Toggle Do Not Disturb",
                }
                .into();
                subtitle = format!("rustwin notify dnd {arg}");
                ItemAction::RunRustwin(vec!["notify".into(), "dnd".into(), arg.into()])
            }
            HardwareOp::DesktopSwitch => {
                let d = r.value.unwrap_or(1).clamp(1, 6);
                title = if ru {
                    format!("Переключить на рабочий стол {d}")
                } else {
                    format!("Switch to Desktop {d}")
                };
                subtitle = format!("rustwin desk switch {d}");
                ItemAction::RunRustwin(vec!["desk".into(), "switch".into(), d.to_string()])
            }
            HardwareOp::LockWorkstation => ItemAction::LockWorkstation,
        },
    };

    if ai_promoted {
        subtitle = format!("[{}] {}", r.tier, subtitle);
    }

    PaletteItem {
        kind,
        title,
        subtitle,
        search_blob: r.item.keywords.clone(),
        base_rank: r.score,
        action,
    }
}

pub fn filter_items(
    mode: PaletteMode,
    query: &str,
    all_items: &[PaletteItem],
    clip_items: &[PaletteItem],
    intent_catalog: &[IntentItem],
) -> Vec<PaletteItem> {
    let ru = rustwin_vram::paths::is_ui_russian();
    let trimmed = query.trim();

    // 1. Deterministic converter: exact IEC/SI data sizes, temperature, length, mass,
    //    number bases (`0xff`, `255 to hex`), and aspect ratios (`2560x1440 ratio`).
    let conv_expr = trimmed.strip_prefix('=').map_or(trimmed, str::trim);
    let mut scored: Vec<(i32, PaletteItem)> = Vec::new();
    let mut matched_conv = false;
    if mode != PaletteMode::Clipboard
        && let Some(conv) = rustwin_vram::conversion::evaluate(conv_expr)
    {
        matched_conv = true;
        let copy_hint = if ru {
            "Enter -> скопировать результат"
        } else {
            "Enter -> copy result"
        };
        let sub = if conv.detail.is_empty() {
            format!("[{}] {conv_expr} · {copy_hint}", conv.category)
        } else {
            format!("[{}] {} · {copy_hint}", conv.category, conv.detail)
        };
        scored.push((
            50000,
            PaletteItem {
                kind: ItemKind::Calc,
                title: format!("= {}", conv.display),
                subtitle: sub,
                search_blob: String::new(),
                base_rank: 5000,
                action: ItemAction::CopyText(conv.copy_value),
            },
        ));
    }

    // 2. Dynamic live math (`=`, arithmetic, `sqrt(...)`, `15% of 240`)
    let math_candidate = if matched_conv {
        None
    } else {
        trimmed
            .strip_prefix('=')
            .map(str::trim)
            .or_else(|| {
                let low = trimmed.to_lowercase();
                let has_digit = trimmed.chars().any(|c| c.is_ascii_digit());
                if has_digit
                    && (trimmed
                        .chars()
                        .any(|c| matches!(c, '+' | '-' | '*' | '/' | '^' | '%' | '×' | '÷'))
                        || low.starts_with("sqrt(")
                        || low.starts_with("abs(")
                        || low.starts_with("round("))
                {
                    Some(trimmed)
                } else {
                    None
                }
            })
    };

    if let Some(expr) = math_candidate
        && let Some(val) = eval_math(expr)
    {
        let formatted = format_math_result(val);
        let hex_hint = if (val.fract()).abs() < 1e-9 && (0.0..1e15).contains(&val) {
            format!(" · 0x{:X}", val.round() as u64)
        } else {
            String::new()
        };
        scored.push((
            50000,
            PaletteItem {
                kind: ItemKind::Calc,
                title: format!("= {formatted}"),
                subtitle: if ru {
                    format!("{expr}{hex_hint} · Enter -> скопировать результат")
                } else {
                    format!("{expr}{hex_hint} · Enter -> copy result")
                },
                search_blob: String::new(),
                base_rank: 5000,
                action: ItemAction::CopyText(formatted),
            },
        ));
    }

    // Direct URL or existing local filesystem path launcher
    if mode == PaletteMode::Unified {
        let lower_t = trimmed.to_ascii_lowercase();
        if (lower_t.starts_with("https://") || lower_t.starts_with("http://"))
            && trimmed.len() > 10
            && !trimmed.contains(char::is_whitespace)
        {
            scored.push((
                49800,
                PaletteItem {
                    kind: ItemKind::OsAction,
                    title: if ru {
                        format!("Открыть URL: {trimmed}")
                    } else {
                        format!("Open URL: {trimmed}")
                    },
                    subtitle: if ru {
                        "Enter -> открыть в браузере по умолчанию"
                    } else {
                        "Enter -> open in default browser"
                    }
                    .into(),
                    search_blob: String::new(),
                    base_rank: 4980,
                    action: ItemAction::OpenUri(trimmed.to_string()),
                },
            ));
        } else if is_local_fixed_drive_path(trimmed.trim_matches('"')) {
            // Local DRIVE_FIXED paths only (never probe UNC `\\server\share` or mapped SMB drives on the UI thread!)
            let clean = trimmed.trim_matches('"');
            let p = PathBuf::from(clean);
            if !clean.to_ascii_lowercase().ends_with(".gguf") {
                if p.is_dir() {
                    scored.push((
                        49800,
                        PaletteItem {
                            kind: ItemKind::Folder,
                            title: if ru {
                                format!("Открыть папку: {}", p.display())
                            } else {
                                format!("Open folder: {}", p.display())
                            },
                            subtitle: if ru {
                                "Enter -> открыть в RustyFiles / Проводнике"
                            } else {
                                "Enter -> open in RustyFiles / Explorer"
                            }
                            .into(),
                            search_blob: String::new(),
                            base_rank: 4980,
                            action: ItemAction::OpenFolder(p),
                        },
                    ));
                } else if p.is_file() {
                    scored.push((
                        49800,
                        PaletteItem {
                            kind: ItemKind::App,
                            title: if ru {
                                format!("Открыть файл: {}", p.display())
                            } else {
                                format!("Open file: {}", p.display())
                            },
                            subtitle: if ru {
                                "Enter -> открыть · Ctrl+Enter -> показать в папке"
                            } else {
                                "Enter -> open · Ctrl+Enter -> reveal in folder"
                            }
                            .into(),
                            search_blob: String::new(),
                            base_rank: 4980,
                            action: ItemAction::ShellOpen(p),
                        },
                    ));
                }
            }
        }
    }

    if rustwin_vram::paths::is_ai_ecosystem_enabled()
        && let Some(rest) = trimmed.strip_prefix('?')
    {
        let q = rest.trim();
        if !q.is_empty() {
            scored.push((
                49500,
                PaletteItem {
                    kind: ItemKind::AiMatch,
                    title: if ru {
                        format!("Умный AI-поиск (0 VRAM): {q}")
                    } else {
                        format!("Smart AI search (0 VRAM): {q}")
                    },
                    subtitle: if ru {
                        "Optional ai-ecosystem · Enter -> выполнить/открыть"
                    } else {
                        "Optional ai-ecosystem · Enter -> run/open"
                    }
                    .into(),
                    search_blob: String::new(),
                    base_rank: 4950,
                    action: ItemAction::RunRustwin(vec!["intent".into(), "--exec".into(), q.into()]),
                },
            ));
        }
    }

    // Zero-UI-I/O GGUF "Will It Fit?" action (Fable P0-2): never call `is_file()` or parse headers
    // synchronously inside `filter_items` on the UI thread, and strictly reject UNC/network/device paths.
    let gguf_candidate = trimmed
        .strip_prefix(">fit ")
        .or_else(|| trimmed.strip_prefix("fit "))
        .unwrap_or(trimmed)
        .trim()
        .trim_matches('"');
    if gguf_candidate.to_ascii_lowercase().ends_with(".gguf")
        && is_local_fixed_drive_path(gguf_candidate)
    {
        let label = Path::new(gguf_candidate)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| gguf_candidate.to_string());
        scored.push((
            49800,
            PaletteItem {
                kind: ItemKind::OsAction,
                title: format!("GGUF Will It Fit?: {label}"),
                subtitle: if ru {
                    "Enter -> проверить live VRAM (@8k ctx) и скопировать флаги -ngl/-c"
                } else {
                    "Enter -> check live VRAM (@8k ctx) & copy -ngl/-c flags"
                }
                .into(),
                search_blob: String::new(),
                base_rank: 4980,
                action: ItemAction::InspectGguf(PathBuf::from(gguf_candidate)),
            },
        ));
    }

    // Direct volume / brightness shortcuts: `>vol 65` or `>bright 80`
    if let Some(rest) = trimmed.strip_prefix(">vol ")
        && let Ok(pct) = rest.trim().parse::<u32>()
    {
        let pct = pct.min(100);
        scored.push((
            48000,
            PaletteItem {
                kind: ItemKind::OsAction,
                title: if ru {
                    format!("Установить громкость WASAPI: {pct}%")
                } else {
                    format!("Set WASAPI volume: {pct}%")
                },
                subtitle: format!("rustwin audio vol {pct}"),
                search_blob: String::new(),
                base_rank: 4800,
                action: ItemAction::RunRustwin(vec!["audio".into(), "vol".into(), pct.to_string()]),
            },
        ));
    }
    if let Some(rest) = trimmed.strip_prefix(">bright ")
        && let Ok(pct) = rest.trim().parse::<u32>()
    {
        let pct = pct.min(100);
        scored.push((
            48000,
            PaletteItem {
                kind: ItemKind::OsAction,
                title: if ru {
                    format!("Установить яркость монитора DDC/CI: {pct}%")
                } else {
                    format!("Set monitor brightness DDC/CI: {pct}%")
                },
                subtitle: format!("rustwin brightness set {pct}"),
                search_blob: String::new(),
                base_rank: 4800,
                action: ItemAction::RunRustwin(vec!["brightness".into(), "set".into(), pct.to_string()]),
            },
        ));
    }
    if let Some(rest) = trimmed.strip_prefix(">night ") {
        let arg = rest.trim();
        if let Ok(pct) = arg.parse::<u32>() {
            let pct = pct.min(100);
            let k = rustwin_vram::paths::night_strength_to_kelvin(pct);
            scored.push((
                48000,
                PaletteItem {
                    kind: ItemKind::OsAction,
                    title: if ru {
                        format!("Ночной режим: {pct}% ({k}K)")
                    } else {
                        format!("Night Light: {pct}% ({k}K)")
                    },
                    subtitle: format!("rustwin night {pct}"),
                    search_blob: String::new(),
                    base_rank: 4800,
                    action: ItemAction::RunRustwin(vec!["night".into(), pct.to_string()]),
                },
            ));
        }
    }

    let (source, effective_query) = match mode {
        PaletteMode::Clipboard => (clip_items, trimmed),
        PaletteMode::Windows | PaletteMode::Ai => (all_items, trimmed),
        PaletteMode::Unified => {
            if let Some(cq) = trimmed.strip_prefix('@') {
                (clip_items, cq.trim())
            } else {
                (all_items, trimmed)
            }
        }
    };

    let q_for_intent = effective_query
        .trim_start_matches('?')
        .trim_start_matches('>')
        .trim();

    // Instant T0 fuzzy Settings + Real Folders + Parameterized Hardware intents (<2 ms!)
    if mode == PaletteMode::Unified
        && !trimmed.starts_with('@')
        && !q_for_intent.is_empty()
        && !intent_catalog.is_empty()
    {
        for hit in resolve_t0(q_for_intent, intent_catalog, 10) {
            let rank = hit.score * 12;
            scored.push((rank, resolved_intent_to_palette_item(&hit, false)));
        }
    }

    for item in source {
        if mode == PaletteMode::Windows && item.kind != ItemKind::Window {
            continue;
        }
        if mode == PaletteMode::Ai && item.kind != ItemKind::AiAction {
            continue;
        }
        if effective_query.starts_with('>')
            && !matches!(item.kind, ItemKind::OsAction | ItemKind::AiAction)
        {
            continue;
        }
        let q_match = effective_query.strip_prefix('>').unwrap_or(effective_query).trim();
        if let Some(m) = score_match(q_match, &item.title, &item.search_blob) {
            // FIXED ranking: when user typed a query, match quality dominates (base_rank is only a
            // bounded tie-breaker so unfocused windows NEVER outrank exact app/setting/folder matches!).
            let rank = if q_match.is_empty() {
                item.base_rank
            } else {
                m * 10 + (item.base_rank / 10).clamp(0, 120)
            };
            scored.push((rank, item.clone()));
        }
    }

    scored.sort_by_key(|a| std::cmp::Reverse(a.0));
    // Deduplicate identical titles (keep highest ranked)
    let mut seen_titles: HashSet<String> = HashSet::with_capacity(48);
    let mut out = Vec::with_capacity(48);
    for (_, it) in scored {
        if out.len() >= 48 {
            break;
        }
        if seen_titles.insert(it.title.to_lowercase()) {
            out.push(it);
        }
    }
    out
}

/// Safely writes UTF-8 text to the Windows clipboard via `rustwin_vram::clipboard_io`
/// (preallocated BEFORE `EmptyClipboard`, real owner HWND with retry, preserves exclusion markers).
pub fn set_clipboard_text(text: &str) -> bool {
    rustwin_vram::clipboard_io::write_clipboard_text(0, text)
}

pub fn focus_window(hwnd: isize) {
    if hwnd == 0 {
        return;
    }
    unsafe {
        if IsIconic(hwnd) != 0 {
            let _ = ShowWindow(hwnd, SW_RESTORE);
        }
        let fg = GetForegroundWindow();
        let mut fg_pid = 0u32;
        let fg_tid = if fg != 0 {
            GetWindowThreadProcessId(fg, &mut fg_pid)
        } else {
            0
        };
        let cur_tid = GetCurrentThreadId();
        let attached = fg_tid != 0 && fg_tid != cur_tid && AttachThreadInput(cur_tid, fg_tid, 1) != 0;
        let _ = BringWindowToTop(hwnd);
        let _ = SetForegroundWindow(hwnd);
        if attached {
            let _ = AttachThreadInput(cur_tid, fg_tid, 0);
        }
    }
}

pub fn close_window_gracefully(hwnd: isize) {
    if hwnd != 0 {
        unsafe {
            let _ = PostMessageW(hwnd, WM_CLOSE, 0, 0);
        }
    }
}

pub fn paste_into_window(fg_before: isize, text: &str) {
    if !set_clipboard_text(text) {
        return;
    }
    if fg_before == 0 {
        return;
    }
    focus_window(fg_before);
    std::thread::sleep(std::time::Duration::from_millis(30));
    let mk_key = |vk: u16, flags: u32| WinInput {
        r#type: INPUT_KEYBOARD,
        u: InputUnion {
            ki: KeybdInput {
                w_vk: vk,
                w_scan: 0,
                dw_flags: flags,
                time: 0,
                dw_extra_info: 0,
            },
        },
    };
    let inputs = [
        mk_key(VK_CONTROL_U16, 0),
        mk_key(VK_V_U16, 0),
        mk_key(VK_V_U16, KEYEVENTF_KEYUP),
        mk_key(VK_CONTROL_U16, KEYEVENTF_KEYUP),
    ];
    unsafe {
        let _ = SendInput(
            inputs.len() as u32,
            inputs.as_ptr(),
            std::mem::size_of::<WinInput>() as i32,
        );
    }
}

pub fn execute_action(action: &ItemAction, fg_before: isize) {
    match action {
        ItemAction::FocusWindow(hwnd) => focus_window(*hwnd),
        ItemAction::ShellOpen(path) => {
            let op = to_wide_nul("open");
            let file = to_wide_nul(&path.to_string_lossy());
            let dir = path
                .parent()
                .map(|p| to_wide_nul(&p.to_string_lossy()));
            unsafe {
                let _ = ShellExecuteW(
                    0,
                    op.as_ptr(),
                    file.as_ptr(),
                    std::ptr::null(),
                    dir.as_ref().map_or(std::ptr::null(), |d| d.as_ptr()),
                    SW_SHOWNORMAL,
                );
            }
        }
        ItemAction::ShellOpenElevated(path) => {
            let op = to_wide_nul("runas");
            let file = to_wide_nul(&path.to_string_lossy());
            let dir = path
                .parent()
                .map(|p| to_wide_nul(&p.to_string_lossy()));
            unsafe {
                let _ = ShellExecuteW(
                    0,
                    op.as_ptr(),
                    file.as_ptr(),
                    std::ptr::null(),
                    dir.as_ref().map_or(std::ptr::null(), |d| d.as_ptr()),
                    SW_SHOWNORMAL,
                );
            }
        }
        ItemAction::OpenParentFolder(path) => {
            if let Some(parent) = path.parent() {
                execute_action(&ItemAction::OpenFolder(parent.to_path_buf()), fg_before);
            }
        }
        ItemAction::OpenUri(uri) => {
            let op = to_wide_nul("open");
            let target = to_wide_nul(uri);
            unsafe {
                let _ = ShellExecuteW(
                    0,
                    op.as_ptr(),
                    target.as_ptr(),
                    std::ptr::null(),
                    std::ptr::null(),
                    SW_SHOWNORMAL,
                );
            }
        }
        ItemAction::OpenFolder(path) => {
            if !is_valid_existing_folder(path) {
                return;
            }
            let rf = rustwin_vram::paths::sibling_exe("rustyfiles.exe");
            if rf.is_file()
                && Command::new(&rf)
                    .arg(path)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .is_ok()
            {
                return;
            }
            let op = to_wide_nul("open");
            let target = to_wide_nul(&path.to_string_lossy());
            unsafe {
                let _ = ShellExecuteW(
                    0,
                    op.as_ptr(),
                    target.as_ptr(),
                    std::ptr::null(),
                    std::ptr::null(),
                    SW_SHOWNORMAL,
                );
            }
        }
        ItemAction::RunRustwin(args) => {
            let exe = rustwin_cli_exe();
            if exe.is_file() {
                let _ = Command::new(exe)
                    .args(args)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .creation_flags(CREATE_NO_WINDOW)
                    .spawn();
            }
        }
        ItemAction::ConfirmThenRustwin { prompt, args } => {
            const MB_YESNO: u32 = 0x0000_0004;
            const MB_ICONWARNING: u32 = 0x0000_0030;
            const MB_DEFBUTTON2: u32 = 0x0000_0100;
            const MB_TOPMOST: u32 = 0x0004_0000;
            const IDYES: i32 = 6;
            let ru = rustwin_vram::paths::is_ui_russian();
            let text_w = to_wide_nul(prompt);
            let cap_w = to_wide_nul(if ru {
                "RustWin OS — Подтверждение"
            } else {
                "RustWin OS — Confirmation"
            });
            let ans = unsafe {
                MessageBoxW(
                    0,
                    text_w.as_ptr(),
                    cap_w.as_ptr(),
                    MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2 | MB_TOPMOST,
                )
            };
            if ans == IDYES {
                let exe = rustwin_cli_exe();
                if exe.is_file() {
                    let _ = Command::new(exe)
                        .args(args)
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .creation_flags(CREATE_NO_WINDOW)
                        .spawn();
                }
            }
        }
        ItemAction::InspectGguf(path) => {
            const MB_OK: u32 = 0x0000_0000;
            const MB_ICONINFORMATION: u32 = 0x0000_0040;
            const MB_ICONERROR: u32 = 0x0000_0010;
            const MB_TOPMOST: u32 = 0x0004_0000;
            let cap = to_wide_nul("RustWin GGUF — Will It Fit?");
            match rustwin_vram::gguf::check_gguf_fit_live(
                path,
                8192,
                rustwin_vram::gguf::KvQuant::Fp16,
            ) {
                Ok(rep) => {
                    let can_copy = matches!(
                        rep.verdict,
                        rustwin_vram::gguf::FitVerdict::FitsNow
                            | rustwin_vram::gguf::FitVerdict::FitsAfterReclaim
                            | rustwin_vram::gguf::FitVerdict::PartialOffload
                    );
                    let flags = format!("-ngl {} -c {}", rep.recommended_ngl, rep.context_tokens);
                    let ru = rustwin_vram::paths::is_ui_russian();
                    let clip_note = if can_copy {
                        let _ = set_clipboard_text(&flags);
                        if ru {
                            format!("\n\nСкопировано в буфер: {flags}")
                        } else {
                            format!("\n\nCopied to clipboard: {flags}")
                        }
                    } else {
                        String::new()
                    };
                    let body = format!(
                        "[{}] {} ({}, arch={})\n\nWeights: {:.2} GiB | KV@8k (fp16): {:.1} MiB | Total: {:.2} GiB\nLive GPU: {} ({} / {} MiB used, {} MiB free)\n\n{}{clip_note}",
                        rep.verdict.as_str(),
                        rep.model.name,
                        rep.model.quant_label,
                        rep.model.architecture,
                        rep.weights_mib / 1024.0,
                        rep.kv_cache_mib,
                        rep.total_required_mib / 1024.0,
                        rep.gpu_name,
                        rep.gpu_used_mib,
                        rep.gpu_total_mib,
                        rep.gpu_free_mib,
                        rep.summary,
                    );
                    let body_w = to_wide_nul(&body);
                    unsafe {
                        let _ = MessageBoxW(0, body_w.as_ptr(), cap.as_ptr(), MB_OK | MB_ICONINFORMATION | MB_TOPMOST);
                    }
                }
                Err(err) => {
                    let body = format!("Ошибка разбора GGUF:\n{}\n\n{}", path.display(), err);
                    let body_w = to_wide_nul(&body);
                    unsafe {
                        let _ = MessageBoxW(0, body_w.as_ptr(), cap.as_ptr(), MB_OK | MB_ICONERROR | MB_TOPMOST);
                    }
                }
            }
        }
        ItemAction::CopyText(text) => {
            let _ = set_clipboard_text(text);
        }
        ItemAction::PasteText(text) => {
            paste_into_window(fg_before, text);
        }
        ItemAction::LockWorkstation => {
            #[link(name = "user32")]
            unsafe extern "system" {
                fn LockWorkStation() -> i32;
            }
            unsafe {
                let _ = LockWorkStation();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confirm_risk_power_intents_require_dialog_in_palette() {
        let cat = rustwin_vram::intent::build_catalog();
        // Every Confirm-risk RustwinCmd item in the entire catalog MUST wrap in ConfirmThenRustwin!
        let mut checked = 0usize;
        for item in &cat {
            if item.risk == rustwin_vram::intent::IntentRisk::Confirm
                && matches!(item.target, rustwin_vram::intent::IntentTarget::RustwinCmd(_))
            {
                let res = ResolvedIntent {
                    item: item.clone(),
                    score: 100,
                    value: None,
                    rel: None,
                    tier: "t0",
                };
                let pal_item = resolved_intent_to_palette_item(&res, false);
                assert!(
                    matches!(pal_item.action, ItemAction::ConfirmThenRustwin { .. }),
                    "expected ConfirmThenRustwin for {}, got {:?}",
                    item.id,
                    pal_item.action
                );
                checked += 1;
            }
        }
        assert!(checked >= 3, "expected at least sleep/reboot/shutdown Confirm intents");

        for q in ["перезагрузить комп", "выключение компа", "shutdown", "reboot"] {
            let hits = resolve_t0(q, &cat, 3);
            let top = hits.first().expect("power intent hit");
            assert_eq!(top.item.risk, rustwin_vram::intent::IntentRisk::Confirm, "query: {q}, got {}", top.item.id);
            let pal_item = resolved_intent_to_palette_item(top, false);
            assert!(matches!(pal_item.action, ItemAction::ConfirmThenRustwin { .. }));
        }
    }

    #[test]
    fn math_evaluator_handles_precedence_hex_and_errors() {
        assert_eq!(eval_math("16050 - 1140"), Some(14910.0));
        assert_eq!(eval_math("2 + 3 * 4"), Some(14.0));
        assert_eq!(eval_math("(2 + 3) * 4"), Some(20.0));
        assert_eq!(eval_math("2 ^ 10"), Some(1024.0));
        assert_eq!(eval_math("0xFF + 1"), Some(256.0));
        assert_eq!(eval_math("0b1010 * 3"), Some(30.0));
        assert_eq!(eval_math("10 / 0"), None);
        assert_eq!(eval_math("drop table"), None);
    }

    #[test]
    fn fuzzy_matcher_supports_cyrillic_and_acronyms() {
        assert!(score_match("дисп", "RustWin Task Manager (Диспетчер задач)", "taskmgr").is_some());
        assert!(score_match("ai mei", "AI Mission Control", "ai universe mei v2").is_some());
        assert!(score_match("rtm", "RustWin Task Manager", "").is_some());
        assert!(score_match("zzz_nope", "RustWin Task Manager", "taskmgr").is_none());
    }

    #[test]
    fn filter_generates_dynamic_calc_and_volume_items() {
        let items = collect_curated_actions();
        let catalog = rustwin_vram::intent::build_catalog();
        let res = filter_items(PaletteMode::Unified, "= 16050 - 1306", &items, &[], &catalog);
        assert!(!res.is_empty());
        assert_eq!(res[0].kind, ItemKind::Calc);
        assert_eq!(res[0].title, "= 14744");

        let vol = filter_items(PaletteMode::Unified, ">vol 45", &items, &[], &catalog);
        assert!(!vol.is_empty());
        assert!(vol[0].title.contains("45%"));

        // Exact setting match must beat an unfocused window with weak subsequence match!
        let mut fake_items = vec![PaletteItem {
            kind: ItemKind::Window,
            title: "Random Browser Tab — g e r c o v k a".into(),
            subtitle: "brave.exe".into(),
            search_blob: "random browser tab g e r c o v k a".into(),
            base_rank: 1000,
            action: ItemAction::FocusWindow(1),
        }];
        fake_items.extend(items);
        let hz = filter_items(PaletteMode::Unified, "герцовка монитора", &fake_items, &[], &catalog);
        assert!(!hz.is_empty());
        assert_eq!(hz[0].kind, ItemKind::Setting);

        // Regression test (Round 15 blocker #1): valid `audio unmute` and `audio mic mute|toggle` CLI args!
        let unmute = filter_items(PaletteMode::Unified, "включи звук", &[], &[], &catalog);
        assert!(matches!(
            &unmute[0].action,
            ItemAction::RunRustwin(args) if args == &["audio", "unmute"]
        ));
        let mic_off = filter_items(PaletteMode::Unified, "выключи микрофон", &[], &[], &catalog);
        assert!(matches!(
            &mic_off[0].action,
            ItemAction::RunRustwin(args) if args == &["audio", "mic", "mute"]
        ));
    }

    #[test]
    fn win_input_x64_abi_size_is_40_bytes() {
        assert_eq!(std::mem::size_of::<WinInput>(), 40);
    }

    #[test]
    fn clipboard_order_keeps_newest_first_and_pins_on_top() {
        // clip_watch.rs writes newest at line 0 and oldest at the end
        let raw = "300\tcode.exe\tnewest copy\n200\tbrave.exe\tmiddle copy\n100\tpad.exe\toldest copy\n";
        let pins = vec!["pinned snippet".to_string()];
        let items = parse_clipboard_items(raw, &pins, true);
        assert_eq!(items.len(), 4);
        assert!(items[0].title.starts_with("[PIN] pinned snippet"));
        assert_eq!(items[1].title, "newest copy");
        assert_eq!(items[2].title, "middle copy");
        assert_eq!(items[3].title, "oldest copy");
        assert!(matches!(items[1].action, ItemAction::PasteText(ref s) if s == "newest copy"));
    }

    #[test]
    fn calc_supports_commas_percent_functions_units_and_urls() {
        assert_eq!(eval_math("12,5 * 2"), Some(25.0));
        assert_eq!(eval_math("15% of 240"), Some(36.0));
        assert_eq!(eval_math("15% от 200"), Some(30.0));
        assert_eq!(eval_math("200 + 15%"), Some(230.0));
        assert_eq!(eval_math("sqrt(144) + 8"), Some(20.0));
        let (f_raw, f_disp) = eval_unit_conversion("100 c to f").expect("c to f");
        assert_eq!(f_raw, "212");
        assert_eq!(f_disp, "212 °F");

        // Exact IEC vs SI semantics + ambiguous lowercase dual reading
        let (si_raw, si_disp) = eval_unit_conversion("16 GB to MiB").expect("GB to MiB");
        assert_eq!(si_raw, "15258.79");
        assert_eq!(si_disp, "15258.79 MiB");
        let (iec_raw, iec_disp) = eval_unit_conversion("16 GiB to MiB").expect("GiB to MiB");
        assert_eq!(iec_raw, "16384");
        assert_eq!(iec_disp, "16384 MiB");
        let (amb_raw, amb_disp) = eval_unit_conversion("16gb to mib").expect("ambiguous gb to mib");
        assert_eq!(amb_raw, "15258.79");
        assert_eq!(amb_disp, "16 GB = 15258.79 MiB · 16 GiB = 16384 MiB");

        // Palette filter surfaces hex literals & aspect ratios with zero false positives on filenames
        let hex_hits = filter_items(PaletteMode::Unified, "0xff", &[], &[], &[]);
        assert_eq!(hex_hits[0].title, "= 255");
        let ratio_hits = filter_items(PaletteMode::Unified, "3440x1440 ratio", &[], &[], &[]);
        assert_eq!(ratio_hits[0].title, "= 43:18 (21:9)");
        assert!(filter_items(PaletteMode::Unified, "7-zip", &[], &[], &[]).is_empty());
        assert!(filter_items(PaletteMode::Unified, "foo.psd", &[], &[], &[]).is_empty());

        let url_hits = filter_items(PaletteMode::Unified, "https://github.com/rust-lang", &[], &[], &[]);
        assert!(matches!(&url_hits[0].action, ItemAction::OpenUri(u) if u == "https://github.com/rust-lang"));
    }

    #[test]
    fn strip_exec_suffix_matches_apps() {
        assert_eq!(strip_exec_suffix("steam.exe"), "steam");
        assert_eq!(strip_exec_suffix("NOTEPAD.EXE"), "NOTEPAD");
        assert_eq!(strip_exec_suffix("app.lnk"), "app");
        assert_eq!(strip_exec_suffix(".exe"), ".exe");
        assert!(score_match("steam.exe", "Steam", "steam steam").is_some());
        assert!(score_match("notepad.exe", "Notepad", "notepad").is_some());
        assert!(score_match("ыеуфь", "Steam", "steam").is_some());
        // Regression: "notepad.exe" must NOT falsely match "Windows Software Development Kit"
        assert!(score_match("notepad.exe", "Windows Software Development Kit", "windows software development kit").is_none());
        // Acronym matching ("vsc" -> "Visual Studio Code") still works!
        assert!(score_match("vsc", "Visual Studio Code", "visual studio code").is_some());
    }

    #[test]
    fn parse_url_shortcut_accepts_steam_and_rejects_https() {
        let steam = "\u{feff}[InternetShortcut]\r\nURL=steam://rungameid/570\r\nIconIndex=0\r\n";
        assert_eq!(parse_url_shortcut(steam).as_deref(), Some("steam://rungameid/570"));
        let epic = "[InternetShortcut]\nURL=com.epicgames.launcher://apps/fn\n";
        assert_eq!(parse_url_shortcut(epic).as_deref(), Some("com.epicgames.launcher://apps/fn"));
        let web = "[InternetShortcut]\r\nURL=https://store.steampowered.com/\r\n";
        assert_eq!(parse_url_shortcut(web), None);
        let file_uri = "[InternetShortcut]\r\nURL=file://server/share/evil.exe\r\n";
        assert_eq!(parse_url_shortcut(file_uri), None);
        let search_uri = "[InternetShortcut]\r\nURL=search-ms://query=secret\r\n";
        assert_eq!(parse_url_shortcut(search_uri), None);
        let wrong_sec = "[Other]\r\nURL=steam://rungameid/570\r\n";
        assert_eq!(parse_url_shortcut(wrong_sec), None);
        assert!(is_shortcut_noise("удалить программу"));
        assert!(is_shortcut_noise("release notes"));
        assert!(!is_shortcut_noise("dota 2"));
    }

    #[test]
    fn lnk_cap_counts_only_shortcuts() {
        let tmp = std::env::temp_dir().join(format!("rw-palette-cap-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        fs::write(tmp.join("AlphaApp.lnk"), b"fake").unwrap();
        fs::write(tmp.join("Dota 2.url"), b"[InternetShortcut]\r\nURL=steam://rungameid/570\r\n").unwrap();
        // Pre-fill `out` with 300 curated items (> old shared cap 260) and verify shortcuts still get added!
        let mut out: Vec<PaletteItem> = (0..300)
            .map(|i| PaletteItem {
                kind: ItemKind::OsAction,
                title: format!("Curated {i}"),
                subtitle: String::new(),
                search_blob: String::new(),
                base_rank: 500,
                action: ItemAction::LockWorkstation,
            })
            .collect();
        let mut seen = HashSet::new();
        let mut count = 0usize;
        scan_lnk_dir(&tmp, 0, &mut count, &mut seen, &mut out);
        let _ = fs::remove_dir_all(&tmp);
        assert_eq!(count, 2);
        assert!(out.iter().any(|it| it.title == "AlphaApp"));
        assert!(out.iter().any(|it| it.title == "Dota 2"));
    }

    #[test]
    fn gguf_palette_filter_rejects_unc_and_does_zero_ui_io() {
        // UNC and device paths must NEVER be accepted or probed in `filter_items` (Fable P0-2).
        for bad in [
            r"\\deadhost\share\model.gguf",
            "//deadhost/share/model.gguf",
            r"\\?\C:\models\model.gguf",
            r"\\.\C:\models\model.gguf",
            r">fit \\deadhost\share\model.gguf",
        ] {
            let hits = filter_items(PaletteMode::Unified, bad, &[], &[], &[]);
            assert!(
                !hits.iter().any(|h| matches!(h.action, ItemAction::InspectGguf(_))),
                "UNC/device path must be rejected: {bad}"
            );
        }
        // Local DRIVE_FIXED `.gguf` path produces a deferred `InspectGguf` action without touching disk.
        let sys_drv = rustwin_vram::paths::system_drive_letter();
        let synthetic = format!(r"{sys_drv}:\nonexistent_dir_zero_io\demo-q4.gguf");
        let hits = filter_items(PaletteMode::Unified, &synthetic, &[], &[], &[]);
        assert!(
            matches!(hits.first().map(|h| &h.action), Some(ItemAction::InspectGguf(p)) if p == Path::new(&synthetic)),
            "expected zero-IO deferred InspectGguf action for local fixed drive path"
        );
    }

    #[test]
    fn curated_actions_localize_cleanly_for_en_and_ru() {
        let en = collect_curated_actions_core(false);
        assert!(!en.is_empty());
        for item in &en {
            assert!(
                !item.title.chars().any(|c| ('\u{0400}'..='\u{04FF}').contains(&c)),
                "EN curated title must not contain Cyrillic: {}",
                item.title
            );
            assert!(
                !item.subtitle.chars().any(|c| ('\u{0400}'..='\u{04FF}').contains(&c)),
                "EN curated subtitle must not contain Cyrillic: {}",
                item.subtitle
            );
        }
        let ru = collect_curated_actions_core(true);
        assert!(ru.iter().any(|i| i.title.contains("Ночной режим")));
        assert!(en.iter().any(|i| i.title.contains("Night Light")));
    }
}
