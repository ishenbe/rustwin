// SPDX-License-Identifier: Apache-2.0
//! Zero-flicker, 0.0 MiB VRAM contextual hover tooltips for `rustwin-hub`.
//!
//! Renders LAST into the same cached 32bpp DIB surface with:
//! - Geometric `14 DIP` info icon triggers (instant on icon hover, 150ms on row hover, click pins)
//! - Smart viewport placement & automatic flip (`8 DIP` anchor gap, `12 DIP` viewport clearance)
//! - Measured height via `DrawTextW(DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX)`
//! - Honest 4-tier safety classification (`Reversible`, `AdminOrBackup`, `Irreversible`, `Info`)

use crate::gdi::{
    PixelCanvas, Rect, dip_px, draw_round_box, draw_text, draw_text_wrapped, measure_text_width,
    measure_wrapped_text,
};
use crate::i18n::{Lang, tr};
use crate::theme::Palette;
use crate::{DT_CENTER, DT_END_ELLIPSIS, DT_LEFT, DT_SINGLELINE, DT_VCENTER};

pub const HOVER_TIP_TIMER_ID: usize = 3;
pub const HOVER_TIP_DELAY_MS: u32 = 150;

/// Honest safety/reversibility badge rendered at the bottom of every contextual tooltip.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TipSafety {
    /// Confirmed user-reversible setting; can be toggled back immediately without data loss.
    Reversible,
    /// System/HKLM/policy mutation backed by journal/backup or requiring Administrator rights.
    AdminOrBackup,
    /// Permanently deletes/modifies data or files (cannot be undone from Recycle Bin).
    Irreversible,
    /// Pure read-only status, diagnostics, or launcher info; changes nothing by itself.
    Info,
}

impl TipSafety {
    pub fn label(self, lang: Lang) -> &'static str {
        match self {
            Self::Reversible => tr(
                lang,
                "Можно отключить в любой момент",
                "Reversible anytime",
            ),
            Self::AdminOrBackup => tr(
                lang,
                "Системное изменение · с журналом / правами Админа",
                "System change · journaled / may need Admin",
            ),
            Self::Irreversible => tr(
                lang,
                "Необратимое действие · файлы не вернуть из Корзины",
                "Irreversible · cannot be undone from Recycle Bin",
            ),
            Self::Info => tr(
                lang,
                "Только информация · ничего не меняет",
                "Read-only info · makes no changes",
            ),
        }
    }

    pub fn colors(self, p: &Palette) -> (u32, u32) {
        match self {
            Self::Reversible => (p.safety_green_bg, p.safety_green_fg),
            Self::AdminOrBackup => (p.safety_amber_bg, p.safety_amber_fg),
            Self::Irreversible => (p.safety_red_bg, p.safety_red_fg),
            Self::Info => (p.safety_info_bg, p.safety_info_fg),
        }
    }
}

/// Complete catalog of contextual help entries across every Hub panel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TipKey {
    Volume,
    Brightness,
    NightLight,
    Dnd,
    RefreshRate,
    DualLook,
    LookHybrid,
    HotkeyProfile,
    VramAutopilot,
    ProfileWorkstation,
    ProfileCompute,
    ProfileGaming,
    ProfileStock,
    ThemePicker,
    PowerPlan,
    DnsPreset,
    StandbyRam,
    RecoveryFolder,
    LockPc,
    SetupWizard,
    ModSnip,
    ModPalette,
    ModBar,
    ModBorder,
    ModPad,
    ModGpuShield,
    ModMcp,
    ModPrivacy,
    ModBuilder,
    ModNativeCli,
    ModDoctor,
    ModSmartTrim,
    ModSandboxUndo,
    ModRadarBsod,
    CustomPlugins,
    DriftMonitor,
    CacheCleaner,
    NtBasis,
    FileLocksmith,
    PosixDelete,
    ConsentStore,
    Awake,
    UefiBios,
    WinRe,
    HungRadar,
    MetadataStrip,
    FileShredder,
    FsTraces,
    UsbAutorun,
    UsbReadOnly,
    NtfsScrub,
    TrimDisk,
    DriverStore,
    EcoQos,
    UpdatesBtn,
    QuickThemeToggle,
    TempTelemetry,
}

impl TipKey {
    #[cfg(test)]
    pub const ALL: [TipKey; 57] = [
        Self::Volume,
        Self::Brightness,
        Self::NightLight,
        Self::Dnd,
        Self::RefreshRate,
        Self::DualLook,
        Self::LookHybrid,
        Self::HotkeyProfile,
        Self::VramAutopilot,
        Self::ProfileWorkstation,
        Self::ProfileCompute,
        Self::ProfileGaming,
        Self::ProfileStock,
        Self::ThemePicker,
        Self::PowerPlan,
        Self::DnsPreset,
        Self::StandbyRam,
        Self::RecoveryFolder,
        Self::LockPc,
        Self::SetupWizard,
        Self::ModSnip,
        Self::ModPalette,
        Self::ModBar,
        Self::ModBorder,
        Self::ModPad,
        Self::ModGpuShield,
        Self::ModMcp,
        Self::ModPrivacy,
        Self::ModBuilder,
        Self::ModNativeCli,
        Self::ModDoctor,
        Self::ModSmartTrim,
        Self::ModSandboxUndo,
        Self::ModRadarBsod,
        Self::CustomPlugins,
        Self::DriftMonitor,
        Self::CacheCleaner,
        Self::NtBasis,
        Self::FileLocksmith,
        Self::PosixDelete,
        Self::ConsentStore,
        Self::Awake,
        Self::UefiBios,
        Self::WinRe,
        Self::HungRadar,
        Self::MetadataStrip,
        Self::FileShredder,
        Self::FsTraces,
        Self::UsbAutorun,
        Self::UsbReadOnly,
        Self::NtfsScrub,
        Self::TrimDisk,
        Self::DriverStore,
        Self::EcoQos,
        Self::UpdatesBtn,
        Self::QuickThemeToggle,
        Self::TempTelemetry,
    ];
}

#[derive(Debug, Clone, Copy)]
pub struct TipSpec {
    pub title: &'static str,
    pub body: &'static str,
    pub safety: TipSafety,
}

/// Hover/pin zone stored separately from clickable `HitZone`s so read-only metrics never turn
/// the cursor into `IDC_HAND`.
#[derive(Debug, Clone, Copy)]
pub struct TipZone {
    pub rect: Rect,
    pub key: TipKey,
    pub is_icon: bool,
}

/// Clips tooltip zones emitted inside a scrolled container to the visible viewport rectangle.
pub fn clip_tips_to_rect(tips: &mut Vec<TipZone>, start_idx: usize, clip: Rect) {
    let mut write = start_idx;
    for read in start_idx..tips.len() {
        let mut z = tips[read];
        z.rect.left = z.rect.left.max(clip.left);
        z.rect.top = z.rect.top.max(clip.top);
        z.rect.right = z.rect.right.min(clip.right);
        z.rect.bottom = z.rect.bottom.min(clip.bottom);
        if z.rect.right > z.rect.left && z.rect.bottom > z.rect.top {
            tips[write] = z;
            write += 1;
        }
    }
    tips.truncate(write);
}

/// Returns human-friendly plain-language RU/EN copy and honest safety classification for any control.
pub fn tip_spec(key: TipKey, lang: Lang) -> TipSpec {
    match key {
        TipKey::Volume => TipSpec {
            title: tr(lang, "Общая громкость", "Master Volume"),
            body: tr(
                lang,
                "Управляет системным выводом звука напрямую через Windows WASAPI без задержек. Кнопка выключения звука не сбрасывает выбранный уровень.",
                "Controls the default Windows audio output directly through WASAPI with zero latency. Muting preserves your current level.",
            ),
            safety: TipSafety::Reversible,
        },
        TipKey::Brightness => TipSpec {
            title: tr(lang, "Яркость монитора", "Display Brightness"),
            body: tr(
                lang,
                "Регулирует аппаратную подсветку экрана ноутбука или внешнего монитора через DDC/CI. Если монитор не поддерживает DDC/CI, ползунок отключён.",
                "Adjusts hardware backlight on laptop panels or external monitors over DDC/CI. Disabled honestly when the display does not expose DDC/CI.",
            ),
            safety: TipSafety::Reversible,
        },
        TipKey::NightLight => TipSpec {
            title: tr(lang, "Ночной свет", "Night Light"),
            body: tr(
                lang,
                "Снижает долю синего света и делает экран теплее вечером (до 3000K). При активном HDR или ACM управление гаммой заблокировано самой Windows.",
                "Reduces blue light for warmer evening viewing (down to 3000K). Automatically disabled when Windows HDR or ACM owns display color management.",
            ),
            safety: TipSafety::Reversible,
        },
        TipKey::Dnd => TipSpec {
            title: tr(lang, "Не беспокоить (DND)", "Do Not Disturb (DND)"),
            body: tr(
                lang,
                "Скрывает всплывающие баннеры уведомлений Windows и синхронизирует режим тишины в RustWin. Приложения продолжат работать в фоне.",
                "Suppresses Windows toast banners and syncs quiet mode across RustWin. Background apps keep running normally.",
            ),
            safety: TipSafety::Reversible,
        },
        TipKey::RefreshRate => TipSpec {
            title: tr(lang, "Частота обновления экрана", "Display Refresh Rate"),
            body: tr(
                lang,
                "Переключает герцовку текущего разрешения монитора. Если экран не подтвердить за 15 секунд или нажать Esc, прежняя частота вернётся автоматически.",
                "Switches the monitor refresh rate at the current resolution. Automatically reverts to the previous rate after 15 seconds or on Esc unless confirmed.",
            ),
            safety: TipSafety::Reversible,
        },
        TipKey::DualLook => TipSpec {
            title: tr(lang, "Внешний вид Windows", "Windows Desktop Look"),
            body: tr(
                lang,
                "«Привычный» оставляет стандартную панель задач без виджетов. «Визуал Win» сохраняет цвета и иконки Windows, но включает все функции RustWin. «Полный» включает Solar Forge и виджеты с автооткатом за 15с (экстренный сброс: Ctrl+Win+Esc).",
                "Familiar keeps the stock taskbar with zero widgets. Win + All matches native Windows colors and icons while keeping every RustWin feature active. Full RustWin enables Solar Forge and widgets with a 15s auto-revert guard (emergency reset: Ctrl+Win+Esc).",
            ),
            safety: TipSafety::Reversible,
        },
        TipKey::LookHybrid => TipSpec {
            title: tr(lang, "Визуал Win + всё наше", "Win + All (Windows Native Visual)"),
            body: tr(
                lang,
                "Подстраивается под светлую/тёмную тему Windows, живой цвет акцента DWM и стандартные иконки Windows, сохраняя все возможности RustWin OS (палитра, скриншотер, хоткеи, автопилот VRAM). Обои Windows не трогает; экстренный сброс: Ctrl+Win+Esc.",
                "Matches live Windows light/dark surfaces, DWM accent color, and native Windows stock icons while keeping every RustWin OS feature active (palette, snip, hotkeys, VRAM autopilot). Never overrides Windows wallpaper; emergency reset: Ctrl+Win+Esc.",
            ),
            safety: TipSafety::Reversible,
        },
        TipKey::HotkeyProfile => TipSpec {
            title: tr(lang, "Профиль горячих клавиш", "Global Hotkey Profile"),
            body: tr(
                lang,
                "«Безопасный» использует Win+Alt+клавиша и не мешает IDE и AltGr. «Классика» включает сочетания Ctrl+Alt+..., «Выкл» полностью снимает все глобальные хоткеи.",
                "Safe uses Win+Alt+key chords that avoid IDE and AltGr conflicts. Classic enables legacy Ctrl+Alt+... bindings; Off unregisters every global hotkey.",
            ),
            safety: TipSafety::Reversible,
        },
        TipKey::VramAutopilot => TipSpec {
            title: tr(lang, "Автопилот видеопамяти", "VRAM Autopilot"),
            body: tr(
                lang,
                "Когда вы запускаете игру, RustWin может попросить Ollama и ComfyUI освободить видеопамять. При следующем обращении модель может загружаться дольше.",
                "When you launch a game, RustWin can ask Ollama and ComfyUI to release GPU memory. The model may take longer to reload the next time you use it.",
            ),
            safety: TipSafety::Reversible,
        },
        TipKey::ProfileWorkstation => TipSpec {
            title: tr(lang, "Режим «Работа»", "Workstation Profile"),
            body: tr(
                lang,
                "Сбалансированный план питания Windows, плавный приоритет активного окна и включённые уведомления. Подходит для повседневной работы.",
                "Balanced Windows power plan, smooth foreground window priority, and normal notifications. Best for everyday productivity.",
            ),
            safety: TipSafety::Reversible,
        },
        TipKey::ProfileCompute => TipSpec {
            title: tr(lang, "Режим «Локальный ИИ»", "Local AI Profile"),
            body: tr(
                lang,
                "Высокая производительность и отключённый автопилот видеопамяти, чтобы локальные нейросети (Ollama, ComfyUI) не выгружались из GPU.",
                "High-performance power with VRAM Autopilot turned off so local AI models (Ollama, ComfyUI) keep dedicated GPU memory without eviction.",
            ),
            safety: TipSafety::Reversible,
        },
        TipKey::ProfileGaming => TipSpec {
            title: tr(lang, "Режим «Игры»", "Gaming Profile"),
            body: tr(
                lang,
                "Максимальная производительность, режим «Не беспокоить» и Автопилот видеопамяти для освобождения GPU перед запуском игр.",
                "Ultimate Performance power, Do Not Disturb, and VRAM Autopilot enabled to keep frame times steady during games.",
            ),
            safety: TipSafety::Reversible,
        },
        TipKey::ProfileStock => TipSpec {
            title: tr(lang, "Стандарт Windows", "Windows Stock Mode"),
            body: tr(
                lang,
                "Полностью переводит RustWin в пассивный режим: сбалансированное питание, уведомления включены, автопилот и вмешательства ОС выключены.",
                "Puts RustWin into passive mode: balanced power, notifications on, and automatic OS optimizations turned off.",
            ),
            safety: TipSafety::Reversible,
        },
        TipKey::ThemePicker => TipSpec {
            title: tr(lang, "Тема оформления", "Visual Theme"),
            body: tr(
                lang,
                "Мгновенно меняет цвета Hub, панели и палитры без использования видеопамяти (0.0 MiB VRAM). Доступны тёмные темы и светлая Daylight Studio.",
                "Switches colors across Hub, Bar, and Palette immediately at 0.0 MiB GPU VRAM. Includes high-contrast dark themes and light Daylight Studio.",
            ),
            safety: TipSafety::Reversible,
        },
        TipKey::PowerPlan => TipSpec {
            title: tr(lang, "План питания Windows", "Windows Power Plan"),
            body: tr(
                lang,
                "Переключает активную схему электропитания Windows (Сбалансированная, Высокая или Максимальная производительность).",
                "Switches the active Windows power scheme between Balanced, High Performance, and Ultimate Performance.",
            ),
            safety: TipSafety::Reversible,
        },
        TipKey::DnsPreset => TipSpec {
            title: tr(lang, "Быстрый выбор DNS", "DNS Server Preset"),
            body: tr(
                lang,
                "Меняет DNS-серверы активного сетевого адаптера на DHCP провайдера, Cloudflare (1.1.1.1) или Google (8.8.8.8). Для изменения требуются права администратора.",
                "Updates DNS servers on the active network adapter to ISP DHCP, Cloudflare (1.1.1.1), or Google (8.8.8.8). Requires Administrator rights.",
            ),
            safety: TipSafety::AdminOrBackup,
        },
        TipKey::StandbyRam => TipSpec {
            title: tr(lang, "Очистить кэш памяти (Standby RAM)", "Clear Memory Cache (Standby RAM)"),
            body: tr(
                lang,
                "Освобождает неиспользуемый файловый кэш (Standby List) в оперативной памяти. Запущенные программы не закрываются; не чаще 1 раза в 60 сек.",
                "Releases unused cached memory (Windows Standby List) without closing open apps. Rate-limited to once every 60 seconds.",
            ),
            safety: TipSafety::Reversible,
        },
        TipKey::RecoveryFolder => TipSpec {
            title: tr(lang, "Папка резервных копий", "Recovery & Backup Folder"),
            body: tr(
                lang,
                "Открывает папку с точками восстановления настроек и журналом изменений RustWin в ProgramData.",
                "Opens the ProgramData folder containing RustWin setting backups and the rollback journal.",
            ),
            safety: TipSafety::Info,
        },
        TipKey::LockPc => TipSpec {
            title: tr(lang, "Заблокировать ПК", "Lock PC"),
            body: tr(
                lang,
                "Мгновенно блокирует сеанс Windows (аналог Win+L). Все открытые окна и файлы сохраняются.",
                "Immediately locks your Windows session (same as Win+L). All open windows and work stay untouched.",
            ),
            safety: TipSafety::Info,
        },
        TipKey::SetupWizard => TipSpec {
            title: tr(lang, "Мастер первичной настройки", "Setup Wizard"),
            body: tr(
                lang,
                "Повторно открывает экран приветствия для выбора режима работы и темы оформления.",
                "Reopens the guided setup screen to review your operating mode and theme preferences.",
            ),
            safety: TipSafety::Info,
        },
        TipKey::ModSnip => TipSpec {
            title: tr(lang, "Скриншотер и редактор", "Snip & Annotate"),
            body: tr(
                lang,
                "Выделение области экрана, стрелки, подписи, размытие и распознавание текста (OCR) с мгновенным копированием в буфер (PrintScreen / Win+Shift+Alt+S).",
                "Capture any screen region with arrows, highlights, blur, and OCR text capture straight to the clipboard (PrintScreen / Win+Shift+Alt+S).",
            ),
            safety: TipSafety::Reversible,
        },
        TipKey::ModPalette => TipSpec {
            title: tr(lang, "Палитра команд и буфер обмена", "Command Palette & Clipboard"),
            body: tr(
                lang,
                "Быстрый запуск программ, калькулятор, переключение окон и история буфера обмена с закреплением часто нужных фрагментов.",
                "Instant app launcher, quick calculator, window switcher, and searchable clipboard history with pinned snippets.",
            ),
            safety: TipSafety::Reversible,
        },
        TipKey::ModBar => TipSpec {
            title: tr(lang, "Плавающая панель и пульт", "Floating Bar & Quick Settings"),
            body: tr(
                lang,
                "Компактная верхняя панель состояния и быстрый выдвижной пульт звука, яркости, микрофона и режимов ПК.",
                "Compact top status bar and slide-out quick controls for audio, brightness, microphone, and PC operating modes.",
            ),
            safety: TipSafety::Reversible,
        },
        TipKey::ModBorder => TipSpec {
            title: tr(lang, "Подсветка активного окна", "Active Window Border"),
            body: tr(
                lang,
                "Рисует тонкую аккуратную рамку вокруг текущего активного окна, чтобы фокус сразу был виден на больших и нескольких мониторах.",
                "Draws a subtle accent outline around the focused window so active focus is unmistakable on large or multi-monitor setups.",
            ),
            safety: TipSafety::Reversible,
        },
        TipKey::ModPad => TipSpec {
            title: tr(lang, "Быстрый блокнот RustWin Pad", "RustWin Pad"),
            body: tr(
                lang,
                "Сверхлёгкий нативный редактор текста (0.0 MiB VRAM). Переключатель связывает или отвязывает расширение .txt только для вашего пользователя (HKCU).",
                "Ultra-fast native text editor (0.0 MiB VRAM). The switch binds or unbinds .txt files for your current user (HKCU) only.",
            ),
            safety: TipSafety::Reversible,
        },
        TipKey::ModGpuShield => TipSpec {
            title: tr(lang, "Защита от фризов GPU", "GPU Freeze Guard & Autopilot"),
            body: tr(
                lang,
                "Отслеживает загрузку видеопамяти и позволяет автоматически просить локальные ИИ-рантаймы освободить VRAM при запуске игр.",
                "Monitors GPU memory pressure and optionally asks local AI runtimes to yield VRAM when games start.",
            ),
            safety: TipSafety::Reversible,
        },
        TipKey::ModMcp => TipSpec {
            title: tr(lang, "ИИ-мост (MCP Server)", "AI Bridge (MCP Server)"),
            body: tr(
                lang,
                "Локальный сервер Model Context Protocol (rustwin-mcp.exe), позволяющий поддерживаемым ИИ-клиентам безопасно читать статус системы и запускать разрешённые действия.",
                "Local Model Context Protocol bridge (rustwin-mcp.exe) that lets supported AI clients inspect system status and run allowlisted actions safely.",
            ),
            safety: TipSafety::Info,
        },
        TipKey::ModPrivacy => TipSpec {
            title: tr(lang, "Защита приватности и USB", "Privacy & USB Guard"),
            body: tr(
                lang,
                "Очистка EXIF/GPS метаданных, шредер файлов, контроль следов Windows в проводнике и защита съёмных USB-дисков.",
                "Lossless EXIF/GPS metadata stripping, file shredder, Windows Explorer trace cleanup, and removable USB protection.",
            ),
            safety: TipSafety::Info,
        },
        TipKey::ModBuilder => TipSpec {
            title: tr(lang, "Сборщик .exe без CMake (rustwin build)", "Zero-CMake .exe Builder (rustwin build)"),
            body: tr(
                lang,
                "Автоматически находит MSVC (cl.exe + Windows SDK), Clang или Rust и собирает .c, .cpp, .rs или rustbuild.toml в нативный .exe без CMake и ручного vcvars64.bat.",
                "Automatically detects MSVC (cl.exe + Windows SDK), Clang, or Rust and compiles .c, .cpp, .rs, or rustbuild.toml into native .exe binaries without CMake or vcvars64.bat.",
            ),
            safety: TipSafety::Info,
        },
        TipKey::ModNativeCli => TipSpec {
            title: tr(lang, "Нативные CLI-утилиты Rust", "Native Rust CLI Tools"),
            body: tr(
                lang,
                "Встроенные команды rustwin hash (SHA-256), du (место на диске), find (быстрый поиск) и dev (UUID, Base64, JSON) работают прямо из rustwin.exe без сторонних установок.",
                "Built-in rustwin hash (SHA-256), du (disk usage), find (fast file search), and dev (UUID, Base64, JSON) commands run directly from rustwin.exe with zero external installs.",
            ),
            safety: TipSafety::Info,
        },
        TipKey::ModDoctor => TipSpec {
            title: tr(lang, "Доктор системы v2", "Self-Healing Doctor v2"),
            body: tr(
                lang,
                "Диагностирует и обратимо чинит Microsoft Store, Windows Update, звук, сеть, WSL2 и игровой стек в 1 клик с журналом и автоматическим откатом.",
                "Diagnoses and reversibly repairs Microsoft Store, Windows Update, Audio, Network, WSL2, and Gaming stack in one click with journaled rollback.",
            ),
            safety: TipSafety::Reversible,
        },
        TipKey::ModSmartTrim => TipSpec {
            title: tr(lang, "NVMe SMART и TRIM", "NVMe SMART & TRIM"),
            body: tr(
                lang,
                "Отслеживает температуру, износ и счётчики здоровья SSD/NVMe и запускает штатную оптимизацию TRIM Windows без сторонних утилит.",
                "Monitors SSD/NVMe temperature, wear, and health counters and runs native Windows TRIM optimization with zero third-party bloat.",
            ),
            safety: TipSafety::Info,
        },
        TipKey::ModSandboxUndo => TipSpec {
            title: tr(lang, "Песочница AppContainer и AI Undo", "AppContainer Sandbox & AI Undo"),
            body: tr(
                lang,
                "Запускает команды в изолированном Win32 AppContainer без лишних прав и хранит побайтные SHA-256 снимки для мгновенного отката файлов.",
                "Runs tools inside a zero-capability Win32 AppContainer and keeps byte-exact SHA-256 snapshots for instant file rollback.",
            ),
            safety: TipSafety::Reversible,
        },
        TipKey::ModRadarBsod => TipSpec {
            title: tr(lang, "Радар, Locksmith и разбор BSOD", "Radar, Locksmith & BSOD Decoder"),
            body: tr(
                lang,
                "Находит и закрывает зависшие окна без OpenProcess, показывает кто блокирует файл, расшифровывает дампы BSOD (PAGEDU64) и освобождает занятые порты.",
                "Detects hung windows with zero OpenProcess, finds file lock holders, decodes BSOD PAGEDU64 dumps, and releases occupied listening ports.",
            ),
            safety: TipSafety::Info,
        },
        TipKey::CustomPlugins => TipSpec {
            title: tr(lang, "Свои плагины (.toml)", "Custom Plugins (.toml)"),
            body: tr(
                lang,
                "Декларативные ярлыки запуска из %LOCALAPPDATA%\\RustWin\\plugins. Работают только без прав админа, запрещают cmd/PowerShell и требуют вашего одобрения после каждого изменения файла (SHA-256).",
                "Declarative launchers loaded from %LOCALAPPDATA%\\RustWin\\plugins. Medium-IL only, blocks shell/LOLBin executables, and requires fresh user consent whenever a .toml SHA-256 changes.",
            ),
            safety: TipSafety::Info,
        },
        TipKey::DriftMonitor => TipSpec {
            title: tr(lang, "Контроль настроек и безопасности", "Settings Drift & Security Monitor"),
            body: tr(
                lang,
                "Сравнивает текущие политики HKCU и список автозапуска с сохранённым эталоном. Показывает состояние Windows Firewall, Defender и SmartScreen.",
                "Compares live HKCU policies and startup entries against your saved baseline, and reports Windows Firewall, Defender, and SmartScreen status.",
            ),
            safety: TipSafety::AdminOrBackup,
        },
        TipKey::CacheCleaner => TipSpec {
            title: tr(lang, "Очистка временных файлов и кэшей", "Cache & Temporary File Cleaner"),
            body: tr(
                lang,
                "Удаляет выбранные временные файлы и кэши (без перехода по симлинкам и не трогая cookies и пароли). Удалённые файлы кэша не попадают в Корзину — приложения пересоздадут их заново.",
                "Deletes selected temporary and cache files (reparse-safe, keeping cookies and profiles intact). Deleted files bypass the Recycle Bin and are rebuilt by apps as needed.",
            ),
            safety: TipSafety::Irreversible,
        },
        TipKey::NtBasis => TipSpec {
            title: tr(lang, "Проверки системы (NT Basis)", "System Health Checks (NT Basis)"),
            body: tr(
                lang,
                "Показывает состояние таймера Windows, доступность списков памяти, приоритета активного окна и базовых системных проверок. Неисправные проверки всегда выводятся первыми.",
                "Audits Windows timer resolution, memory list counters, foreground boost, and core OS health checks. Any warnings are always surfaced first.",
            ),
            safety: TipSafety::Info,
        },
        TipKey::FileLocksmith => TipSpec {
            title: tr(lang, "Кто держит файл (File Locksmith)", "File Locksmith"),
            body: tr(
                lang,
                "Использует системный Windows Restart Manager (rstrtmgr.dll), чтобы показать, какие процессы удерживают выбранный файл и мешают его удалить или переименовать.",
                "Uses Windows Restart Manager (rstrtmgr.dll) to identify which processes hold open handles on a file blocking rename or deletion.",
            ),
            safety: TipSafety::Info,
        },
        TipKey::PosixDelete => TipSpec {
            title: tr(lang, "Принудительное удаление (POSIX unlink)", "Force Delete (POSIX Unlink)"),
            body: tr(
                lang,
                "Удаляет файл напрямую на уровне NTFS (POSIX semantics), минуя Корзину — полезно для «застрявших» файлов. Восстановить удалённый файл невозможно.",
                "Unlinks a file directly via NTFS POSIX semantics, bypassing the Recycle Bin. Useful for stubborn files, but deletion cannot be undone.",
            ),
            safety: TipSafety::Irreversible,
        },
        TipKey::ConsentStore => TipSpec {
            title: tr(lang, "Доступ к микрофону и камере", "Microphone & Camera Access"),
            body: tr(
                lang,
                "Показывает приложения из системного журнала Windows ConsentStore, которые запрашивали микрофон или камеру, и позволяет запретить им доступ.",
                "Lists apps recorded in Windows ConsentStore that accessed your microphone or camera, with one-click allow/deny switches.",
            ),
            safety: TipSafety::Reversible,
        },
        TipKey::Awake => TipSpec {
            title: tr(lang, "Режим «Не спать» (Keep Awake)", "Keep Awake"),
            body: tr(
                lang,
                "Временно не даёт ПК уйти в сон и погасить экран, пока открыт RustWin Hub (например, во время долгой загрузки или рендера).",
                "Temporarily prevents sleep and display timeout while RustWin Hub stays open (handy during long downloads or renders).",
            ),
            safety: TipSafety::Reversible,
        },
        TipKey::UefiBios => TipSpec {
            title: tr(lang, "Перезагрузка в UEFI BIOS", "Reboot to UEFI BIOS"),
            body: tr(
                lang,
                "Перезагружает компьютер сразу в экран настроек материнской платы UEFI (shutdown /r /fw) без нажатия Del/F2. Запрашивает подтверждение и права админа.",
                "Restarts the PC directly into UEFI firmware setup (shutdown /r /fw) without mashing Del/F2. Requires confirmation and Admin rights.",
            ),
            safety: TipSafety::AdminOrBackup,
        },
        TipKey::WinRe => TipSpec {
            title: tr(lang, "Перезагрузка в среду восстановления (WinRE)", "Reboot to Windows Recovery (WinRE)"),
            body: tr(
                lang,
                "Перезагружает ПК в меню восстановления Windows (безопасный режим, восстановление загрузки, командная строка). Запрашивает подтверждение.",
                "Restarts into Windows Recovery Environment (Safe Mode, Startup Repair, troubleshooting). Asks for confirmation first.",
            ),
            safety: TipSafety::AdminOrBackup,
        },
        TipKey::HungRadar => TipSpec {
            title: tr(lang, "Зависшие окна (Radar)", "Hung Window Radar"),
            body: tr(
                lang,
                "Находит окна, которые перестали отвечать на сообщения Windows, и позволяет аккуратно отправить им команду закрытия (WM_CLOSE).",
                "Detects windows that stopped responding to Windows messages and lets you send a clean close request (WM_CLOSE).",
            ),
            safety: TipSafety::Info,
        },
        TipKey::MetadataStrip => TipSpec {
            title: tr(lang, "Очистка скрытых метаданных", "Lossless Metadata Stripper"),
            body: tr(
                lang,
                "Удаляет EXIF/GPS-координаты, модель камеры, дату и потоки Zone.Identifier из JPEG/PNG без пережатия картинки (изменяет файл на месте).",
                "Strips EXIF/GPS location, camera info, and Zone.Identifier streams from JPEG/PNG without re-encoding pixels (modifies the file in place).",
            ),
            safety: TipSafety::Irreversible,
        },
        TipKey::FileShredder => TipSpec {
            title: tr(lang, "Шредер файлов", "Honest File Shredder"),
            body: tr(
                lang,
                "Перезаписывает файл криптографически случайными байтами (BCryptGenRandom), переименовывает и удаляет безвозвратно. На SSD учитывайте особенности wear-leveling контроллера.",
                "Overwrites the file with CSPRNG bytes (BCryptGenRandom), obfuscates its name, and unlinks permanently. On SSDs, hardware wear-leveling limits physical guarantees.",
            ),
            safety: TipSafety::Irreversible,
        },
        TipKey::FsTraces => TipSpec {
            title: tr(lang, "Следы Windows в файловой системе", "Windows Filesystem Traces"),
            body: tr(
                lang,
                "Очищает историю недавно открытых файлов, списки переходов, кэш миниатюр, ShellBags, MountPoints2 и метки загрузок Zone.Identifier.",
                "Clears Recent shortcuts, Jump Lists, thumbnail cache, Explorer MRU, ShellBags, MountPoints2, and Downloads Zone.Identifier tags.",
            ),
            safety: TipSafety::Irreversible,
        },
        TipKey::UsbAutorun => TipSpec {
            title: tr(lang, "Запрет автозапуска с USB", "Block USB AutoRun"),
            body: tr(
                lang,
                "Блокирует автоматический запуск программ при подключении флешек и внешних дисков (NoDriveTypeAutoRun в HKCU). Если уже заблокировано политикой ПК (HKLM), показано как политика.",
                "Blocks automatic program execution when USB drives are inserted (HKCU NoDriveTypeAutoRun). Shows as PC policy when enforced in HKLM.",
            ),
            safety: TipSafety::Reversible,
        },
        TipKey::UsbReadOnly => TipSpec {
            title: tr(lang, "USB: только чтение", "USB Write Protection (Read-Only)"),
            body: tr(
                lang,
                "Запрещает запись на подключаемые USB-накопители через системную политику StorageDevicePolicies (требует прав админа и переподключения флешки).",
                "Blocks writing to removable USB storage via HKLM StorageDevicePolicies (requires Admin rights and re-plugging the USB drive).",
            ),
            safety: TipSafety::AdminOrBackup,
        },
        TipKey::NtfsScrub => TipSpec {
            title: tr(lang, "Очистить журнал NTFS ($UsnJrnl / MFT)", "Scrub NTFS Journal ($UsnJrnl / MFT)"),
            body: tr(
                lang,
                "Удаляет журнал изменений NTFS ($UsnJrnl) на выбранном съёмном томе, затирает свободные слоты имён MFT и запускает TRIM. Требует прав администратора и подтверждения.",
                "Deletes the NTFS change journal ($UsnJrnl) on the selected removable volume, scrubs free MFT name slots, and runs TRIM. Requires Admin and confirmation.",
            ),
            safety: TipSafety::Irreversible,
        },
        TipKey::TrimDisk => TipSpec {
            title: tr(lang, "Оптимизация / TRIM диска", "Drive TRIM / Optimization"),
            body: tr(
                lang,
                "Запускает штатную оптимизацию Windows (TRIM для SSD или дефрагментацию для HDD) через системный defrag.exe. Требует прав администратора.",
                "Runs native Windows drive optimization (TRIM on SSDs or defragmentation on HDDs) via System32 defrag.exe. Requires Admin rights.",
            ),
            safety: TipSafety::AdminOrBackup,
        },
        TipKey::DriverStore => TipSpec {
            title: tr(lang, "Очистка старых драйверов (DriverStore)", "Prune Old Drivers (DriverStore)"),
            body: tr(
                lang,
                "Удаляет только устаревшие дубликаты OEM-драйверов через pnputil. Активно используемые драйверы устройств защищены и не удаляются.",
                "Removes only superseded OEM driver packages via pnputil. Drivers currently in use by hardware are protected.",
            ),
            safety: TipSafety::AdminOrBackup,
        },
        TipKey::EcoQos => TipSpec {
            title: tr(lang, "Эко-режим процесса (EcoQoS)", "Process Eco Mode (EcoQoS)"),
            body: tr(
                lang,
                "Переводит выбранный фоновый процесс на энергоэффективные ядра CPU и снижает его приоритет, чтобы он не мешал активной работе или игре.",
                "Moves the selected background process to efficiency CPU cores with lower priority so it stops competing with foreground work or games.",
            ),
            safety: TipSafety::Reversible,
        },
        TipKey::UpdatesBtn => TipSpec {
            title: tr(lang, "Проверка обновлений", "Check for Updates"),
            body: tr(
                lang,
                "RustWin никогда не ходит в сеть сам. Проверка релизов на GitHub и загрузка с проверкой SHA-256 выполняются строго по вашему нажатию.",
                "RustWin never checks the network on its own. GitHub release checks and SHA-256 verified updates run strictly when you click.",
            ),
            safety: TipSafety::Info,
        },
        TipKey::QuickThemeToggle => TipSpec {
            title: tr(lang, "Мгновенная смена стиля (Win ↔ RustWin)", "Instant Style Toggle (Win ↔ RustWin)"),
            body: tr(
                lang,
                "В один клик переключает интерфейс Hub и панели между нативной темой Windows (ваш светлый/тёмный режим и акцент DWM) и выбранной темой RustWin без расхода видеопамяти.",
                "Switches Hub and Bar in one click between native Windows visuals (your live light/dark mode and DWM accent) and your chosen RustWin theme at 0.0 MiB VRAM.",
            ),
            safety: TipSafety::Reversible,
        },
        TipKey::TempTelemetry => TipSpec {
            title: tr(lang, "Температура GPU и память оболочки", "GPU Temp & UI VRAM"),
            body: tr(
                lang,
                "Показывает живую температуру видеокарты и подтверждает, что сам интерфейс RustWin Hub рисуется через Win32 GDI и занимает 0.0 MiB видеопамяти.",
                "Shows live GPU temperature and confirms RustWin Hub renders via native Win32 GDI using 0.0 MiB of GPU VRAM.",
            ),
            safety: TipSafety::Info,
        },
    }
}

/// Computes smart clamped viewport placement for a tooltip popover (`8 DIP` anchor gap, `12 DIP` clearance).
/// Automatically prefers below the anchor, flips above when near the bottom, and clamps horizontally/vertically.
#[allow(clippy::too_many_arguments)]
pub fn compute_tooltip_rect(
    anchor: Rect,
    tip_w: i32,
    tip_h: i32,
    viewport_w: i32,
    viewport_h: i32,
    hdr_h: i32,
    footer_h: i32,
    dpi: u32,
) -> Rect {
    let gap = dip_px(dpi, 8);
    let clear = dip_px(dpi, 12);
    let min_x = clear;
    let max_x = (viewport_w - clear - tip_w).max(min_x);
    let min_y = hdr_h + dip_px(dpi, 6);
    let max_y = (viewport_h - footer_h - dip_px(dpi, 6) - tip_h).max(min_y);

    // Center horizontally around anchor, preferring left alignment when anchor is wide.
    let ideal_x = if anchor.width() > tip_w {
        anchor.left
    } else {
        (anchor.left + anchor.right - tip_w) / 2
    };
    let x = ideal_x.clamp(min_x, max_x);

    let below_y = anchor.bottom + gap;
    let above_y = anchor.top - gap - tip_h;
    let y = if below_y + tip_h <= viewport_h - footer_h - dip_px(dpi, 6) {
        below_y.clamp(min_y, max_y)
    } else if above_y >= min_y {
        above_y.clamp(min_y, max_y)
    } else {
        // Pick side with more vertical headroom
        let space_below = (viewport_h - footer_h) - anchor.bottom;
        let space_above = anchor.top - hdr_h;
        if space_above > space_below {
            above_y.clamp(min_y, max_y)
        } else {
            below_y.clamp(min_y, max_y)
        }
    };

    Rect::new(x, y, tip_w.min((viewport_w - clear * 2).max(160)), tip_h)
}

/// Renders the active tooltip popover LAST into the offscreen 32bpp DIB (`0.0 MiB VRAM`).
/// Returns the final painted tooltip `Rect` so mouse hover over the tooltip keeps it open (WCAG 2.2).
#[allow(clippy::too_many_arguments)]
pub fn paint_tooltip_overlay(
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
    key: TipKey,
    anchor: Rect,
    pinned: bool,
) -> Rect {
    let spec = tip_spec(key, lang);
    let pad = dip_px(dpi, 14);
    let max_tip_w = dip_px(dpi, 332).min((viewport_w - dip_px(dpi, 24)).max(dip_px(dpi, 220)));
    let min_tip_w = dip_px(dpi, 280).min(max_tip_w);

    let title_single_w = measure_text_width(hdc, f_sub, spec.title) + pad * 2 + if pinned { dip_px(dpi, 20) } else { 0 };
    let safety_txt = spec.safety.label(lang);
    let safety_single_w = measure_text_width(hdc, f_mono_s, safety_txt) + dip_px(dpi, 18) + pad * 2;
    let tip_w = title_single_w.max(safety_single_w).clamp(min_tip_w, max_tip_w);
    let inner_w = (tip_w - pad * 2).max(120);

    let (_, title_h_raw) = measure_wrapped_text(hdc, f_sub, spec.title, inner_w);
    let title_h = title_h_raw.max(dip_px(dpi, 18));
    let (_, body_h_raw) = measure_wrapped_text(hdc, f_small, spec.body, inner_w);
    let body_h = body_h_raw.max(dip_px(dpi, 18));
    let pill_h = dip_px(dpi, 22);
    let gap_tb = dip_px(dpi, 6);
    let gap_bs = dip_px(dpi, 10);
    let tip_h = pad + title_h + gap_tb + body_h + gap_bs + pill_h + pad;

    let rc = compute_tooltip_rect(anchor, tip_w, tip_h, viewport_w, viewport_h, hdr_h, footer_h, dpi);
    let rad = dip_px(dpi, 8);

    // Restrained 4 DIP offset elevation shadow + opaque tooltip surface + crisp 1px border
    canvas.draw_soft_shadow(rc, dip_px(dpi, 4), dip_px(dpi, 4), 88);
    draw_round_box(hdc, rc, p.tooltip_bg, p.tooltip_border, rad);

    // Bold title (+ subtle pin indicator when pinned)
    let title_rc = Rect::new(
        rc.left + pad,
        rc.top + pad,
        inner_w - if pinned { dip_px(dpi, 18) } else { 0 },
        title_h,
    );
    draw_text_wrapped(hdc, f_sub, p.text, spec.title, title_rc);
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

    // Wrapped plain-language description
    let body_y = rc.top + pad + title_h + gap_tb;
    let body_rc = Rect::new(rc.left + pad, body_y, inner_w, body_h + dip_px(dpi, 2));
    draw_text_wrapped(hdc, f_small, p.text_secondary, spec.body, body_rc);

    // Honest safety / reversibility badge
    let (pill_bg, pill_fg) = spec.safety.colors(p);
    let pill_y = body_y + body_h + gap_bs;
    let pill_w = (measure_text_width(hdc, f_mono_s, safety_txt) + dip_px(dpi, 16)).min(inner_w);
    let pill_rc = Rect::new(rc.left + pad, pill_y, pill_w, pill_h);
    draw_round_box(hdc, pill_rc, pill_bg, pill_bg, dip_px(dpi, 5));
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
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
    );

    rc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_tooltip_keys_have_non_empty_bilingual_copy_and_honest_safety() {
        for key in TipKey::ALL {
            let ru = tip_spec(key, Lang::Ru);
            let en = tip_spec(key, Lang::En);
            assert!(!ru.title.trim().is_empty(), "empty RU title for {key:?}");
            assert!(!ru.body.trim().is_empty(), "empty RU body for {key:?}");
            assert!(!en.title.trim().is_empty(), "empty EN title for {key:?}");
            assert!(!en.body.trim().is_empty(), "empty EN body for {key:?}");
            assert_eq!(ru.safety, en.safety, "safety mismatch between RU/EN for {key:?}");
        }

        // Honest safety classification invariants:
        assert_eq!(tip_spec(TipKey::VramAutopilot, Lang::Ru).safety, TipSafety::Reversible);
        assert_eq!(tip_spec(TipKey::LookHybrid, Lang::Ru).safety, TipSafety::Reversible);
        assert_eq!(tip_spec(TipKey::LookHybrid, Lang::En).safety, TipSafety::Reversible);
        assert_eq!(tip_spec(TipKey::CacheCleaner, Lang::Ru).safety, TipSafety::Irreversible);
        assert_eq!(tip_spec(TipKey::FileShredder, Lang::Ru).safety, TipSafety::Irreversible);
        assert_eq!(tip_spec(TipKey::PosixDelete, Lang::Ru).safety, TipSafety::Irreversible);
        assert_eq!(tip_spec(TipKey::NtfsScrub, Lang::Ru).safety, TipSafety::Irreversible);
        assert_eq!(tip_spec(TipKey::UpdatesBtn, Lang::Ru).safety, TipSafety::Info);
        assert_eq!(tip_spec(TipKey::QuickThemeToggle, Lang::Ru).safety, TipSafety::Reversible);
        assert_eq!(tip_spec(TipKey::QuickThemeToggle, Lang::En).safety, TipSafety::Reversible);
        assert_eq!(tip_spec(TipKey::ModDoctor, Lang::Ru).safety, TipSafety::Reversible);
        assert_eq!(tip_spec(TipKey::ModBuilder, Lang::Ru).safety, TipSafety::Info);
        assert_eq!(tip_spec(TipKey::NtBasis, Lang::Ru).safety, TipSafety::Info);
        assert_eq!(tip_spec(TipKey::DnsPreset, Lang::Ru).safety, TipSafety::AdminOrBackup);
    }

    #[test]
    fn tooltip_placement_flips_above_bottom_and_clamps_inside_viewport() {
        // Near top-left -> placed below anchor and clamped to clearance
        let r1 = compute_tooltip_rect(Rect::new(4, 70, 20, 20), 300, 120, 1200, 780, 56, 28, 96);
        assert!(r1.left >= 12);
        assert!(r1.top >= 90 + 8);
        assert!(r1.bottom <= 780 - 28);

        // Near bottom-right -> flips above anchor and stays inside right edge
        let r2 = compute_tooltip_rect(Rect::new(1150, 700, 24, 24), 320, 140, 1200, 780, 56, 28, 96);
        assert!(r2.right <= 1200 - 12);
        assert!(r2.bottom <= 700 - 8);
        assert!(r2.top >= 56);
    }

    #[test]
    fn clip_tips_to_rect_drops_offscreen_and_clamps_partial_zones() {
        let mut tips = vec![
            TipZone { rect: Rect::new(0, 0, 100, 30), key: TipKey::UpdatesBtn, is_icon: false },
            TipZone { rect: Rect::new(10, 80, 100, 40), key: TipKey::Volume, is_icon: false },
            TipZone { rect: Rect::new(10, 300, 100, 40), key: TipKey::Dnd, is_icon: true },
        ];
        clip_tips_to_rect(&mut tips, 1, Rect::new(0, 100, 200, 150));
        assert_eq!(tips.len(), 2);
        assert_eq!(tips[0].key, TipKey::UpdatesBtn);
        assert_eq!(tips[1].key, TipKey::Volume);
        assert_eq!(tips[1].rect.top, 100);
        assert_eq!(tips[1].rect.bottom, 120);
    }
}
