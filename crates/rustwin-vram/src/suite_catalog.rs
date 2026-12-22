// SPDX-License-Identifier: Apache-2.0
#![cfg(windows)]
//! Unified Zero-Dependency App Packs & Software Suite Catalog (`suite_catalog.rs`).
//!
//! Shared single source of truth across `rustwin-hub` (App Store / Dream Suite) and
//! `rustwin-setup` (first-install optional packs).
//!
//! Strict invariants (Gates G1 & G6):
//! - Zero external crates (`std`-only) and zero `OpenProcess` FFI declarations.
//! - Strictly static allowlisted catalog of verified official WinGet package IDs.
//! - Zero bundled third-party binaries or installers; installs run on-demand via WinGet.
//! - Resolves `winget.exe` strictly through `SHGetKnownFolderPath` (never env vars), verifying
//!   zero reparse points in the ancestor chain AND `IO_REPARSE_TAG_APPEXECLINK` (`0x8000_001B`)
//!   on the WindowsApps execution alias to prevent High-IL LPE.
//! - Every WinGet install/uninstall is fail-closed journaled via `crate::journal::record_before_mutation`.
//! - `pending-packs.txt` persistence validates every ID against `SUITE_CATALOG` fail-closed and
//!   rejects NTFS reparse points / junctions in the path chain.

use std::collections::HashSet;
use std::ffi::{OsStr, OsString, c_void};
use std::fs::{self, File};
use std::io::Write;
use std::mem::zeroed;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::MetadataExt;
use std::os::windows::process::CommandExt;
use std::path::{Component, Path, PathBuf, Prefix};
use std::process::{Command, Stdio};
use std::ptr::{null, null_mut};
use std::sync::OnceLock;

use crate::journal::{self, VALUE_ABSENT};
use crate::paths::has_no_reparse_in_chain;

// ---------------------------------------------------------------------------
// Win32 Constants & FFI (Known Folders + AppExecLink Reparse Verification)
// ---------------------------------------------------------------------------

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
const IO_REPARSE_TAG_APPEXECLINK: u32 = 0x8000_001B;
const INVALID_HANDLE_VALUE: isize = -1;

/// WinGet `APPINSTALLER_CLI_ERROR_UPDATE_NOT_APPLICABLE` (`0x8A15002B` = `-1978335189`):
/// existing package already installed with no newer applicable upgrade.
pub const WINGET_EXIT_UPDATE_NOT_APPLICABLE: i32 = 0x8A15_002Bu32 as i32;

/// WinGet `APPINSTALLER_CLI_ERROR_PACKAGE_ALREADY_INSTALLED` (`0x8A150061` = `-1978335135`):
/// exact package is already installed on the machine.
pub const WINGET_EXIT_ALREADY_INSTALLED: i32 = 0x8A15_0061u32 as i32;

#[repr(C)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

/// `{F1B32785-6FBA-4FCF-9D55-7B8E7F157091}` — `FOLDERID_LocalAppData`.
const FOLDERID_LOCAL_APP_DATA: Guid = Guid {
    data1: 0xF1B3_2785,
    data2: 0x6FBA,
    data3: 0x4FCF,
    data4: [0x9D, 0x55, 0x7B, 0x8E, 0x7F, 0x15, 0x70, 0x91],
};

/// `{905E63B6-C1BF-494E-B29C-65B732D3D21A}` — `FOLDERID_ProgramFiles`.
const FOLDERID_PROGRAM_FILES: Guid = Guid {
    data1: 0x905E_63B6,
    data2: 0xC1BF,
    data3: 0x494E,
    data4: [0xB2, 0x9C, 0x65, 0xB7, 0x32, 0xD3, 0xD2, 0x1A],
};

/// `{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}` — `FOLDERID_ProgramFilesX86`.
const FOLDERID_PROGRAM_FILES_X86: Guid = Guid {
    data1: 0x7C5A_40EF,
    data2: 0xA0FB,
    data3: 0x4BFC,
    data4: [0x87, 0x4A, 0xC0, 0xF2, 0xE0, 0xB9, 0xFA, 0x8E],
};

const HKEY_LOCAL_MACHINE: isize = -2147483646i32 as isize;
const KEY_READ: u32 = 0x0002_0019;
const KEY_WOW64_64KEY: u32 = 0x0100;
const KEY_WOW64_32KEY: u32 = 0x0200;
const ERROR_SUCCESS: u32 = 0;
const REG_SZ: u32 = 1;
const REG_EXPAND_SZ: u32 = 2;

#[repr(C)]
struct Win32FindDataW {
    dw_file_attributes: u32,
    ft_creation_time: [u32; 2],
    ft_last_access_time: [u32; 2],
    ft_last_write_time: [u32; 2],
    n_file_size_high: u32,
    n_file_size_low: u32,
    dw_reserved0: u32,
    dw_reserved1: u32,
    c_file_name: [u16; 260],
    c_alternate_file_name: [u16; 14],
}

#[link(name = "shell32")]
unsafe extern "system" {
    fn SHGetKnownFolderPath(
        rfid: *const Guid,
        dw_flags: u32,
        h_token: isize,
        ppsz_path: *mut *mut u16,
    ) -> i32;
}

#[link(name = "ole32")]
unsafe extern "system" {
    fn CoTaskMemFree(pv: *mut c_void);
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn FindFirstFileW(file_name: *const u16, find_data: *mut Win32FindDataW) -> isize;
    fn FindClose(find_file: isize) -> i32;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn RegOpenKeyExW(
        h_key: isize,
        lp_sub_key: *const u16,
        ul_options: u32,
        sam_desired: u32,
        phk_result: *mut isize,
    ) -> u32;
    fn RegQueryValueExW(
        h_key: isize,
        lp_value_name: *const u16,
        lp_reserved: *mut u32,
        lp_type: *mut u32,
        lp_data: *mut u8,
        lpcb_data: *mut u32,
    ) -> u32;
    fn RegCloseKey(h_key: isize) -> u32;
}

struct HKeyGuard(isize);

impl Drop for HKeyGuard {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: Valid HKEY opened via `RegOpenKeyExW` and owned exclusively by this guard.
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }
}

struct FindHandleGuard(isize);

impl Drop for FindHandleGuard {
    fn drop(&mut self) {
        if self.0 != 0 && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: Valid search handle returned by `FindFirstFileW`.
            unsafe {
                let _ = FindClose(self.0);
            }
        }
    }
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

// ---------------------------------------------------------------------------
// Pack Categories & Curated App Metadata
// ---------------------------------------------------------------------------

/// Six user-selectable curated software pack categories shared across Installer and Hub.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SuitePack {
    CodingLite,
    CodingHeavy,
    Office,
    Creative,
    GamingHw,
    PrivacyBase,
}

impl SuitePack {
    /// All six curated pack categories in UI presentation order.
    pub const fn all() -> &'static [SuitePack] {
        &[
            Self::CodingLite,
            Self::CodingHeavy,
            Self::Office,
            Self::Creative,
            Self::GamingHw,
            Self::PrivacyBase,
        ]
    }

    /// Stable lowercase ASCII slug for CLI, config files, and persistence.
    pub const fn id(&self) -> &'static str {
        match self {
            Self::CodingLite => "coding_lite",
            Self::CodingHeavy => "coding_heavy",
            Self::Office => "office",
            Self::Creative => "creative",
            Self::GamingHw => "gaming_hw",
            Self::PrivacyBase => "privacy_base",
        }
    }

    /// Plain-Russian pack display title.
    pub const fn title_ru(&self) -> &'static str {
        match self {
            Self::CodingLite => "Кодинг: База",
            Self::CodingHeavy => "Кодинг: Visual Studio, C++ и Docker",
            Self::Office => "Полный Офис, PDF и Заметки",
            Self::Creative => "Графика, Фото, Видео, 3D и Звук",
            Self::GamingHw => "Игры, Стриминг и Железо",
            Self::PrivacyBase => "Приватность, Сеть и База",
        }
    }

    /// English pack display title.
    pub const fn title_en(&self) -> &'static str {
        match self {
            Self::CodingLite => "Coding Lite",
            Self::CodingHeavy => "Coding Heavy: Visual Studio & Docker",
            Self::Office => "Full Office, PDF & Notes",
            Self::Creative => "Creative, Photo, Video & 3D",
            Self::GamingHw => "Gaming, Streaming & Hardware",
            Self::PrivacyBase => "Privacy, Security & Essentials",
        }
    }

    /// Concise Russian summary of what the pack covers.
    pub const fn subtitle_ru(&self) -> &'static str {
        match self {
            Self::CodingLite => "Git, терминал, редакторы кода, Python (uv), Rust, Node.js и быстрый поиск",
            Self::CodingHeavy => "Visual Studio / Build Tools C++, CMake, Ninja, LLVM, .NET, контейнеры и БД",
            Self::Office => "ONLYOFFICE / LibreOffice, PDF-инструменты, заметки, почта, Everything и Typst",
            Self::Creative => "GIMP 3, Krita, Inkscape, Blender, Kdenlive, OBS, аудио и видеоплееры",
            Self::GamingHw => "Steam, Playnite, Heroic, Discord/Vesktop, HWiNFO, Afterburner и стриминг",
            Self::PrivacyBase => "NanaZip/7-Zip, LocalSend, KeePassXC/Bitwarden, VeraCrypt, VPN, браузеры и WFP",
        }
    }

    /// Concise English summary of what the pack covers.
    pub const fn subtitle_en(&self) -> &'static str {
        match self {
            Self::CodingLite => "Git, terminal, code editors, Python (uv), Rust, Node.js & fast search",
            Self::CodingHeavy => "Visual Studio / Build Tools C++, CMake, Ninja, LLVM, .NET, containers & DBs",
            Self::Office => "ONLYOFFICE / LibreOffice, PDF tools, notes, email, Everything & Typst",
            Self::Creative => "GIMP 3, Krita, Inkscape, Blender, Kdenlive, OBS, audio & media players",
            Self::GamingHw => "Steam, Playnite, Heroic, Discord/Vesktop, HWiNFO, Afterburner & streaming",
            Self::PrivacyBase => "NanaZip/7-Zip, LocalSend, KeePassXC/Bitwarden, VeraCrypt, VPN, browsers & WFP",
        }
    }

    /// Localized title helper for bilingual RU/EN UIs.
    pub const fn title(&self, russian: bool) -> &'static str {
        if russian {
            self.title_ru()
        } else {
            self.title_en()
        }
    }

    /// Localized subtitle helper for bilingual RU/EN UIs.
    pub const fn subtitle(&self, russian: bool) -> &'static str {
        if russian {
            self.subtitle_ru()
        } else {
            self.subtitle_en()
        }
    }

    /// Parses a pack identifier or common CLI alias case-insensitively.
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "coding_lite" | "coding-lite" | "codinglite" | "dev_lite" | "dev-lite" | "dev"
            | "coding" => Some(Self::CodingLite),
            "coding_heavy" | "coding-heavy" | "codingheavy" | "dev_heavy" | "dev-heavy" | "vs"
            | "cpp" => Some(Self::CodingHeavy),
            "office" | "docs" | "pdf" => Some(Self::Office),
            "creative" | "media" | "graphics" | "photo" | "video" => Some(Self::Creative),
            "gaming_hw" | "gaming-hw" | "gaminghw" | "gaming" | "games" | "hardware" | "hw" => {
                Some(Self::GamingHw)
            }
            "privacy_base" | "privacy-base" | "privacybase" | "privacy" | "base" | "essentials"
            | "security" => Some(Self::PrivacyBase),
            _ => None,
        }
    }
}

/// Commercial / incumbent software detected on the machine via fast read-only
/// Registry App Paths and standard Program Files checks.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PaidIncumbents {
    pub has_ms_office: bool,
    pub has_adobe_photoshop: bool,
    pub has_adobe_acrobat: bool,
    pub has_winrar_or_7zip: bool,
    pub has_visual_studio: bool,
}

/// Contextual recommendation badge for a curated app relative to detected commercial incumbents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IncumbentAdvice {
    /// The user already has a paid/commercial incumbent installed; offer this app only as an
    /// optional migration rather than auto-checking it in pack defaults.
    OptionalMigration { incumbent: &'static str },
    /// No incumbent was found; highlight this single clean replacement as the recommended default.
    RecommendedDefault { missing: &'static str },
    /// No special incumbent advice applies.
    None,
}

/// Curated software entry backed by an exact verified WinGet package ID.
#[derive(Debug, Clone, Copy)]
pub struct SuiteApp {
    /// Short stable ASCII slug (e.g. `"vscode"`, `"vs2022_bt"`, `"onlyoffice"`).
    pub id: &'static str,
    /// Exact verified WinGet package identifier (`Publisher.Package`).
    pub winget_id: &'static str,
    /// Optional WinGet `--override` installer arguments (e.g. VCTools workload for VS Build Tools).
    pub winget_override_args: Option<&'static str>,
    /// Human-readable application name.
    pub name: &'static str,
    /// Parent pack category.
    pub pack: SuitePack,
    /// Honest software license label (e.g. `"MIT"`, `"GPL-3.0"`, `"Proprietary (Free)"`).
    pub license: &'static str,
    /// Honest approximate installed footprint in MiB.
    pub est_mb: u32,
    /// Optional mutual-exclusion radio group (e.g. `Some("office")`, `Some("code_editor")`).
    pub exclusive_group: Option<&'static str>,
    /// Paid or bloated software this package replaces.
    pub replaces: &'static str,
    /// Plain-Russian one-sentence description.
    pub desc_ru: &'static str,
    /// Plain-English one-sentence description.
    pub desc_en: &'static str,
    /// Optional honest Russian warning badge (closed source, telemetry, large download, corp license).
    pub warn_ru: Option<&'static str>,
    /// Optional honest English warning badge.
    pub warn_en: Option<&'static str>,
    /// Honest usefulness/recommendation rating (`1..=5`: 5=Essential, 4=Recommended, 3=Useful, 2=Situational, 1=Niche).
    pub recommendation: u8,
    /// Whether this app is pre-checked when the user selects its parent `SuitePack`.
    pub default_in_pack: bool,
}

impl SuiteApp {
    /// Returns localized one-sentence description.
    pub const fn desc(&self, russian: bool) -> &'static str {
        if russian { self.desc_ru } else { self.desc_en }
    }

    /// Returns honest localized recommendation tier badge (`1..=5`).
    pub const fn recommendation_label(&self, russian: bool) -> &'static str {
        match (self.recommendation, russian) {
            (5, true) => "5/5 База",
            (5, false) => "5/5 Essential",
            (4, true) => "4/5 Советуем",
            (4, false) => "4/5 Recommended",
            (3, true) => "3/5 Полезно",
            (3, false) => "3/5 Useful",
            (2, true) => "2/5 По задаче",
            (2, false) => "2/5 Situational",
            (_, true) => "1/5 Профи",
            (_, false) => "1/5 Niche",
        }
    }

    /// Returns optional localized honest warning badge text.
    pub const fn warn(&self, russian: bool) -> Option<&'static str> {
        if russian { self.warn_ru } else { self.warn_en }
    }

    /// Returns contextual incumbent migration/default advice for this app based on detected
    /// commercial software on the workstation.
    pub const fn incumbent_advice(&self, inc: &PaidIncumbents) -> IncumbentAdvice {
        let bytes = self.id.as_bytes();
        if eq_bytes(bytes, b"onlyoffice") || eq_bytes(bytes, b"libreoffice") {
            if inc.has_ms_office {
                IncumbentAdvice::OptionalMigration {
                    incumbent: "Microsoft Office",
                }
            } else if eq_bytes(bytes, b"onlyoffice") {
                IncumbentAdvice::RecommendedDefault {
                    missing: "Microsoft Office",
                }
            } else {
                IncumbentAdvice::None
            }
        } else if eq_bytes(bytes, b"gimp")
            || eq_bytes(bytes, b"gimp3")
            || eq_bytes(bytes, b"krita")
            || eq_bytes(bytes, b"paintdotnet")
            || eq_bytes(bytes, b"photocraft")
        {
            if inc.has_adobe_photoshop {
                IncumbentAdvice::OptionalMigration {
                    incumbent: "Adobe Photoshop",
                }
            } else if eq_bytes(bytes, b"gimp") || eq_bytes(bytes, b"gimp3") {
                IncumbentAdvice::RecommendedDefault {
                    missing: "Adobe Photoshop",
                }
            } else {
                IncumbentAdvice::None
            }
        } else if eq_bytes(bytes, b"sumatrapdf") || eq_bytes(bytes, b"pdf24") {
            if inc.has_adobe_acrobat {
                IncumbentAdvice::OptionalMigration {
                    incumbent: "Adobe Acrobat",
                }
            } else if eq_bytes(bytes, b"sumatrapdf") {
                IncumbentAdvice::RecommendedDefault {
                    missing: "Adobe Acrobat",
                }
            } else {
                IncumbentAdvice::None
            }
        } else if eq_bytes(bytes, b"nanazip") {
            if inc.has_winrar_or_7zip {
                IncumbentAdvice::OptionalMigration {
                    incumbent: "WinRAR / 7-Zip",
                }
            } else {
                IncumbentAdvice::RecommendedDefault {
                    missing: "WinRAR / 7-Zip",
                }
            }
        } else if eq_bytes(bytes, b"vs2022_community") || eq_bytes(bytes, b"vs2026_community") {
            if inc.has_visual_studio {
                IncumbentAdvice::OptionalMigration {
                    incumbent: "Visual Studio",
                }
            } else {
                IncumbentAdvice::None
            }
        } else {
            IncumbentAdvice::None
        }
    }

    /// Returns localized `"replaces"` label (`ru == true` produces natural Russian without
    /// half-Russian/half-English phrases; `ru == false` returns the canonical English `replaces`).
    pub fn replaces_localized(&self, ru: bool) -> &'static str {
        if !ru {
            return self.replaces;
        }
        match self.replaces {
            "Manual backups / SVN" => "Ручные бэкапы / SVN",
            "Browser PR & release workflow" => "PR и релизы через браузер",
            "Legacy conhost / cmd" => "Старый conhost / cmd",
            "Paid IDEs / Sublime Text" => "Платные IDE / Sublime Text",
            "VS Code (Microsoft build)" => "VS Code (сборка Microsoft)",
            "Heavy Electron editors" => "Тяжёлые Electron-редакторы",
            "Manual Rust toolchain setup" => "Ручная настройка Rust",
            "Manual JS runtime install" => "Ручная установка Node.js",
            "Online JSON / JWT / Base64 sites" => "Онлайн-сервисы JSON / JWT / Base64",
            "Windows Notepad" => "Блокнот Windows",
            "Full Visual Studio IDE (for CLI builds)" => "Полная Visual Studio IDE (для CLI-сборок)",
            "Manual JetBrains IDE installs" => "Ручная установка IDE JetBrains",
            "Hand-maintained solution files" => "Ручные файлы проектов (.sln)",
            "Slow Make / MSBuild passes" => "Медленные сборки Make / MSBuild",
            "Proprietary C/C++ toolchains" => "Проприетарные C/C++ компиляторы",
            "Legacy .NET Framework SDK" => "Устаревший .NET Framework SDK",
            "Manual VM container setups" => "Ручная настройка ВМ-контейнеров",
            "Acrobat Pro (page organizer)" => "Acrobat Pro (работа со страницами)",
            "OneNote / PDF Markup" => "OneNote / разметка PDF",
            "Windows Search Indexing" => "Индексация поиска Windows",
            "Paid desktop translators" => "Платные десктоп-переводчики",
            "MS Paint / Photoshop Lite" => "MS Paint / лёгкий Photoshop",
            "Re-encoding video trimmers" => "Обрезка видео с перекодированием",
            "Commercial media CLI converters" => "Платные CLI-конвертеры медиа",
            "Windows Media Player" => "Проигрыватель Windows Media",
            "Windows Photos" => "Фотографии Windows",
            "Scattered PC game clients" => "Разрозненные игровые клиенты",
            "Epic Games / GOG Galaxy bloat" => "Тяжёлые Epic Games / GOG Galaxy",
            "Multiple store launchers" => "Несколько игровых лаунчеров",
            "Official Discord client" => "Официальный клиент Discord",
            "Vendor GPU control suites" => "Тяжёлые утилиты вендоров GPU",
            "Driver FPS limiters & overlays" => "Оверлеи и лимитеры FPS драйверов",
            "AIDA64 / Vendor diagnostics" => "AIDA64 / утилиты вендоров",
            "NVIDIA GameStream / Parsec host" => "Хост NVIDIA GameStream / Parsec",
            "Parsec / Steam Link client" => "Клиент Parsec / Steam Link",
            "Single-ISO USB formatters" => "Однообразные USB-форматтеры",
            "AirDrop / Cloud file links" => "AirDrop / облачные ссылки",
            "BitLocker / Cloud-escrowed keys" => "BitLocker / ключи в облаке",
            "Legacy OpenVPN clients" => "Старые клиенты OpenVPN",
            "Ad-funded VPN clients" => "VPN-клиенты с рекламой",
            "CCleaner Duplicate Finder" => "Поиск дубликатов CCleaner",
            "Cloud Dictation" => "Облачная диктовка",
            other => other,
        }
    }
}

const fn eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// Official unattended MSVC C++ + Windows SDK workload override for VS 2022 Build Tools.
const VS2022_BUILDTOOLS_VCTOOLS_OVERRIDE: &str =
    "--quiet --wait --norestart --nocache --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended";

/// Complete static allowlist of verified zero-bloat WinGet packages across all 6 packs.
pub const SUITE_CATALOG: &[SuiteApp] = &[
    // =========================================================================
    // 1. CodingLite — Кодинг: База / Coding Lite
    // =========================================================================
    SuiteApp {
        id: "git",
        winget_id: "Git.Git",
        winget_override_args: None,
        name: "Git",
        pack: SuitePack::CodingLite,
        license: "GPL-2.0",
        est_mb: 350,
        exclusive_group: None,
        replaces: "Manual backups / SVN",
        desc_ru: "Хранение истории кода, ветки и синхронизация проектов (стандарт разработки + Git Bash)",
        desc_en: "Track code history, branches, and repositories everywhere (standard Git + Git Bash)",
        warn_ru: None,
        warn_en: None,
        recommendation: 5,
        default_in_pack: true,
    },
    SuiteApp {
        id: "gh",
        winget_id: "GitHub.cli",
        winget_override_args: None,
        name: "GitHub CLI (gh)",
        pack: SuitePack::CodingLite,
        license: "MIT",
        est_mb: 45,
        exclusive_group: None,
        replaces: "Browser PR & release workflow",
        desc_ru: "Работа с GitHub прямо из терминала: pull request, задачи, релизы и Actions без браузера",
        desc_en: "Manage GitHub pull requests, issues, releases, and Actions straight from your terminal",
        warn_ru: None,
        warn_en: None,
        recommendation: 3,
        default_in_pack: true,
    },
    SuiteApp {
        id: "windows_terminal",
        winget_id: "Microsoft.WindowsTerminal",
        winget_override_args: None,
        name: "Windows Terminal",
        pack: SuitePack::CodingLite,
        license: "MIT",
        est_mb: 50,
        exclusive_group: None,
        replaces: "Legacy conhost / cmd",
        desc_ru: "Удобный терминал Windows с вкладками, делением окна и полной поддержкой UTF-8 для PowerShell и WSL",
        desc_en: "Fast tabbed Windows terminal with split panes and clean UTF-8 for PowerShell, cmd, and WSL",
        warn_ru: None,
        warn_en: None,
        recommendation: 5,
        default_in_pack: true,
    },
    SuiteApp {
        id: "pwsh",
        winget_id: "Microsoft.PowerShell",
        winget_override_args: None,
        name: "PowerShell 7",
        pack: SuitePack::CodingLite,
        license: "MIT",
        est_mb: 300,
        exclusive_group: None,
        replaces: "Windows PowerShell 5.1",
        desc_ru: "Новая быстрая консоль PowerShell 7 с UTF-8 и поддержкой &&/|| вместо устаревшей версии 5.1",
        desc_en: "Modern fast PowerShell 7 shell with UTF-8 defaults and &&/|| chaining instead of legacy 5.1",
        warn_ru: None,
        warn_en: None,
        recommendation: 4,
        default_in_pack: true,
    },
    SuiteApp {
        id: "vscode",
        winget_id: "Microsoft.VisualStudioCode",
        winget_override_args: None,
        name: "Visual Studio Code",
        pack: SuitePack::CodingLite,
        license: "Proprietary (Free)",
        est_mb: 300,
        exclusive_group: Some("code_editor"),
        replaces: "Paid IDEs / Sublime Text",
        desc_ru: "Универсальный редактор кода с тысячами плагинов, отладчиком и терминалом для любых языков",
        desc_en: "All-purpose code editor with rich debugging, terminal, and the full Microsoft extension marketplace",
        warn_ru: Some("Закрытая сборка Microsoft с телеметрией (открытая альтернатива — VSCodium)"),
        warn_en: Some("Proprietary Microsoft build with telemetry (FOSS alternative: VSCodium)"),
        recommendation: 4,
        default_in_pack: true,
    },
    SuiteApp {
        id: "vscodium",
        winget_id: "VSCodium.VSCodium",
        winget_override_args: None,
        name: "VSCodium",
        pack: SuitePack::CodingLite,
        license: "MIT",
        est_mb: 280,
        exclusive_group: Some("code_editor"),
        replaces: "VS Code (Microsoft build)",
        desc_ru: "Тот же редактор VS Code, но полностью открытый и без телеметрии Microsoft (плагины Open VSX)",
        desc_en: "Same VS Code editor compiled cleanly under MIT with zero Microsoft telemetry (Open VSX plugins)",
        warn_ru: None,
        warn_en: None,
        recommendation: 4,
        default_in_pack: false,
    },
    SuiteApp {
        id: "zed",
        winget_id: "ZedIndustries.Zed",
        winget_override_args: None,
        name: "Zed",
        pack: SuitePack::CodingLite,
        license: "GPL-3.0",
        est_mb: 280,
        exclusive_group: None,
        replaces: "Heavy Electron editors",
        desc_ru: "Мгновенный редактор кода на Rust с GPU-отрисовкой и умной подсветкой для больших проектов",
        desc_en: "Ultra-fast Rust code editor with GPU rendering and built-in LSP for snappy editing on big repos",
        warn_ru: None,
        warn_en: None,
        recommendation: 3,
        default_in_pack: true,
    },
    SuiteApp {
        id: "uv",
        winget_id: "astral-sh.uv",
        winget_override_args: None,
        name: "uv (Python)",
        pack: SuitePack::CodingLite,
        license: "Apache-2.0/MIT",
        est_mb: 35,
        exclusive_group: None,
        replaces: "pip / poetry / pyenv",
        desc_ru: "Мгновенная установка Python, библиотек и виртуальных окружений (быстрая замена pip и poetry)",
        desc_en: "Install Python versions, packages, and virtualenvs in seconds (fast Rust replacement for pip/poetry)",
        warn_ru: None,
        warn_en: None,
        recommendation: 4,
        default_in_pack: true,
    },
    SuiteApp {
        id: "rustup",
        winget_id: "Rustlang.Rustup",
        winget_override_args: None,
        name: "Rustup (Rust)",
        pack: SuitePack::CodingLite,
        license: "Apache-2.0/MIT",
        est_mb: 1500,
        exclusive_group: None,
        replaces: "Manual Rust toolchain setup",
        desc_ru: "Установка компилятора Rust (rustc, cargo, clippy) для сборки быстрых программ и системных утилит",
        desc_en: "Official installer for Rust (rustc, cargo, clippy) to build fast native apps and system tools",
        warn_ru: Some("Загрузка ~1.5 ГБ; для MSVC-сборки нужны VS 2022 Build Tools (C++)"),
        warn_en: Some("~1.5 GB footprint; MSVC targets require VS 2022 Build Tools (C++)"),
        recommendation: 4,
        default_in_pack: false,
    },
    SuiteApp {
        id: "nodejs_lts",
        winget_id: "OpenJS.NodeJS.LTS",
        winget_override_args: None,
        name: "Node.js LTS",
        pack: SuitePack::CodingLite,
        license: "MIT",
        est_mb: 80,
        exclusive_group: Some("node"),
        replaces: "Manual JS runtime install",
        desc_ru: "Запуск JavaScript/TypeScript-приложений, веб-сборок и пакетов npm (стабильная LTS-версия)",
        desc_en: "Run JavaScript/TypeScript apps, web toolchains, and npm packages on the stable LTS branch",
        warn_ru: None,
        warn_en: None,
        recommendation: 3,
        default_in_pack: false,
    },
    SuiteApp {
        id: "fnm",
        winget_id: "Schniz.fnm",
        winget_override_args: None,
        name: "fnm (Fast Node Manager)",
        pack: SuitePack::CodingLite,
        license: "GPL-3.0",
        est_mb: 15,
        exclusive_group: Some("node"),
        replaces: "nvm-windows",
        desc_ru: "Переключение между разными версиями Node.js под каждый веб-проект на лету (замена nvm)",
        desc_en: "Switch between multiple Node.js versions per web project automatically (fast nvm replacement)",
        warn_ru: None,
        warn_en: None,
        recommendation: 2,
        default_in_pack: false,
    },
    SuiteApp {
        id: "devtoys",
        winget_id: "DevToys-app.DevToys",
        winget_override_args: None,
        name: "DevToys",
        pack: SuitePack::CodingLite,
        license: "MIT",
        est_mb: 150,
        exclusive_group: None,
        replaces: "Online JSON / JWT / Base64 sites",
        desc_ru: "Офлайн-набор мелочей для кода: форматтер JSON, Base64, JWT, регулярки, хеши и сравнение текста",
        desc_en: "Offline developer toolbox for formatting JSON, decoding Base64/JWT, testing regex, hashes, and diffs",
        warn_ru: None,
        warn_en: None,
        recommendation: 3,
        default_in_pack: false,
    },
    SuiteApp {
        id: "ripgrep",
        winget_id: "BurntSushi.ripgrep.MSVC",
        winget_override_args: None,
        name: "ripgrep (rg)",
        pack: SuitePack::CodingLite,
        license: "MIT",
        est_mb: 10,
        exclusive_group: None,
        replaces: "findstr / grep",
        desc_ru: "Мгновенный поиск нужной строки по тысячам файлов кода с автоматическим пропуском мусора (.gitignore)",
        desc_en: "Search text and regex across thousands of code files in milliseconds while respecting .gitignore",
        warn_ru: None,
        warn_en: None,
        recommendation: 4,
        default_in_pack: true,
    },
    SuiteApp {
        id: "fd",
        winget_id: "sharkdp.fd",
        winget_override_args: None,
        name: "fd (Fast Find)",
        pack: SuitePack::CodingLite,
        license: "Apache-2.0",
        est_mb: 8,
        exclusive_group: None,
        replaces: "find / dir /s",
        desc_ru: "Быстрый поиск файлов по имени из консоли — проще и в разы быстрее стандартных find и dir",
        desc_en: "Find files by name fast from the terminal — simpler and much quicker than find or dir /s",
        warn_ru: None,
        warn_en: None,
        recommendation: 4,
        default_in_pack: false,
    },
    SuiteApp {
        id: "notepadpp",
        winget_id: "Notepad++.Notepad++",
        winget_override_args: None,
        name: "Notepad++",
        pack: SuitePack::CodingLite,
        license: "GPL-3.0",
        est_mb: 25,
        exclusive_group: None,
        replaces: "Windows Notepad",
        desc_ru: "Лёгкий текстовый редактор для логов, конфигов и кода с подсветкой и быстрым поиском/заменой",
        desc_en: "Fast lightweight editor for logs, configs, and source code with syntax highlighting and macros",
        warn_ru: None,
        warn_en: None,
        recommendation: 3,
        default_in_pack: false,
    },
    // =========================================================================
    // 2. CodingHeavy — Кодинг: Visual Studio, C++ и Docker
    // =========================================================================
    SuiteApp {
        id: "vs2022_bt",
        winget_id: "Microsoft.VisualStudio.2022.BuildTools",
        winget_override_args: Some(VS2022_BUILDTOOLS_VCTOOLS_OVERRIDE),
        name: "Visual Studio 2022 Build Tools (C++)",
        pack: SuitePack::CodingHeavy,
        license: "Proprietary (Free)",
        est_mb: 4500,
        exclusive_group: Some("vs_suite"),
        replaces: "Full Visual Studio IDE (for CLI builds)",
        desc_ru: "Только компилятор MSVC C++ и Windows SDK без тяжёлой IDE — для сборки Rust, C/C++ и rustwin build",
        desc_en: "MSVC C++ compiler, linker, and Windows SDK without the heavy IDE — powers Rust, C/C++, and rustwin build",
        warn_ru: Some("Крупная загрузка ~4-10 ГБ (MSVC C++ и Windows SDK)"),
        warn_en: Some("Large download ~4-10 GB (MSVC C++ & Windows SDK)"),
        recommendation: 2,
        default_in_pack: true,
    },
    SuiteApp {
        id: "vs2022_community",
        winget_id: "Microsoft.VisualStudio.2022.Community",
        winget_override_args: None,
        name: "Visual Studio 2022 Community",
        pack: SuitePack::CodingHeavy,
        license: "Proprietary (Free*)",
        est_mb: 25000,
        exclusive_group: Some("vs_suite"),
        replaces: "Visual Studio Professional",
        desc_ru: "Полная тяжёлая среда разработки Microsoft для крупных проектов C++, C#, .NET и движков вроде UE5",
        desc_en: "Full heavy Microsoft IDE for large C++, C#, .NET, and game-engine solutions with visual debugging",
        warn_ru: Some("Очень крупная IDE ~20-50 ГБ (бесплатно для физлиц и команд <5 чел.)"),
        warn_en: Some("Very large IDE ~20-50 GB (free for individuals and small teams <5)"),
        recommendation: 2,
        default_in_pack: false,
    },
    SuiteApp {
        id: "vs2026_community",
        winget_id: "Microsoft.VisualStudio.Community",
        winget_override_args: None,
        name: "Visual Studio 2026 Community",
        pack: SuitePack::CodingHeavy,
        license: "Proprietary (Free*)",
        est_mb: 25000,
        exclusive_group: Some("vs_suite"),
        replaces: "Visual Studio Professional",
        desc_ru: "Новейшая полная IDE Visual Studio 2026 для крупных проектов C++, .NET и нативной отладки",
        desc_en: "Latest full Visual Studio 2026 IDE for large C++, .NET, and native Windows desktop engineering",
        warn_ru: Some("Очень крупная IDE ~20-50 ГБ (VS 2026; Win10 22H2 19045+ / Win11; бесплатно для физлиц и команд <5 чел.)"),
        warn_en: Some("Very large IDE ~20-50 GB (VS 2026; Win10 22H2 19045+ / Win11; free for individuals and teams <5)"),
        recommendation: 2,
        default_in_pack: false,
    },
    SuiteApp {
        id: "jetbrains_toolbox",
        winget_id: "JetBrains.Toolbox",
        winget_override_args: None,
        name: "JetBrains Toolbox",
        pack: SuitePack::CodingHeavy,
        license: "Freeware",
        est_mb: 300,
        exclusive_group: None,
        replaces: "Manual JetBrains IDE installs",
        desc_ru: "Установщик и автообновление профессиональных IDE JetBrains (PyCharm, CLion, Rider, RustRover, IDEA)",
        desc_en: "Single manager to install and auto-update JetBrains IDEs (PyCharm, CLion, Rider, RustRover, IDEA)",
        warn_ru: Some("Менеджер IDE JetBrains (часть IDE платные)"),
        warn_en: Some("JetBrains IDE manager (several IDEs require a paid license)"),
        recommendation: 2,
        default_in_pack: false,
    },
    SuiteApp {
        id: "cmake",
        winget_id: "Kitware.CMake",
        winget_override_args: None,
        name: "CMake",
        pack: SuitePack::CodingHeavy,
        license: "BSD-3-Clause",
        est_mb: 80,
        exclusive_group: None,
        replaces: "Hand-maintained solution files",
        desc_ru: "Только для чужих C/C++ проектов с готовым CMakeLists.txt — для сборки своих .exe без CMake в RustWin уже встроен rustwin build",
        desc_en: "Only needed for external C/C++ repos with CMakeLists.txt — RustWin already includes native zero-CMake rustwin build for your own .exe",
        warn_ru: None,
        warn_en: None,
        recommendation: 2,
        default_in_pack: false,
    },
    SuiteApp {
        id: "ninja",
        winget_id: "Ninja-build.Ninja",
        winget_override_args: None,
        name: "Ninja",
        pack: SuitePack::CodingHeavy,
        license: "Apache-2.0",
        est_mb: 2,
        exclusive_group: None,
        replaces: "Slow Make / MSBuild passes",
        desc_ru: "Быстрый исполнитель шагов сборки для крупных C/C++ проектов на CMake или LLVM",
        desc_en: "Ultra-fast low-level build runner used underneath CMake and LLVM on large C/C++ projects",
        warn_ru: None,
        warn_en: None,
        recommendation: 2,
        default_in_pack: true,
    },
    SuiteApp {
        id: "llvm",
        winget_id: "LLVM.LLVM",
        winget_override_args: None,
        name: "LLVM / Clang",
        pack: SuitePack::CodingHeavy,
        license: "Apache-2.0",
        est_mb: 900,
        exclusive_group: None,
        replaces: "Proprietary C/C++ toolchains",
        desc_ru: "Открытый компилятор C/C++ Clang, линкер lld, форматтер clang-format и libclang для FFI/bindgen",
        desc_en: "Open-source Clang C/C++ compiler, lld linker, clang-format, and libclang for Rust bindgen/FFI",
        warn_ru: None,
        warn_en: None,
        recommendation: 2,
        default_in_pack: false,
    },
    SuiteApp {
        id: "dotnet10_sdk",
        winget_id: "Microsoft.DotNet.SDK.10",
        winget_override_args: None,
        name: ".NET 10 SDK",
        pack: SuitePack::CodingHeavy,
        license: "MIT",
        est_mb: 800,
        exclusive_group: None,
        replaces: "Legacy .NET Framework SDK",
        desc_ru: "Сборка и запуск приложений на C#, F# и .NET 10 — нужен, если пишете под платформу .NET",
        desc_en: "Build and run C#, F#, and .NET 10 apps — install only if you develop for the .NET platform",
        warn_ru: Some("Поддерживается на Windows 10 LTSC и Windows 11"),
        warn_en: Some("Supported on Windows 10 LTSC and Windows 11"),
        recommendation: 2,
        default_in_pack: false,
    },
    SuiteApp {
        id: "podman_desktop",
        winget_id: "RedHat.Podman-Desktop",
        winget_override_args: None,
        name: "Podman Desktop",
        pack: SuitePack::CodingHeavy,
        license: "Apache-2.0",
        est_mb: 450,
        exclusive_group: Some("containers"),
        replaces: "Docker Desktop",
        desc_ru: "Запуск Docker-контейнеров и локальных сервисов без платной корпоративной лицензии и фонового демона",
        desc_en: "Run OCI/Docker containers and local dev stacks without a paid enterprise license or background daemon",
        warn_ru: None,
        warn_en: None,
        recommendation: 2,
        default_in_pack: true,
    },
    SuiteApp {
        id: "docker_desktop",
        winget_id: "Docker.DockerDesktop",
        winget_override_args: None,
        name: "Docker Desktop",
        pack: SuitePack::CodingHeavy,
        license: "Proprietary",
        est_mb: 2500,
        exclusive_group: Some("containers"),
        replaces: "Manual VM container setups",
        desc_ru: "Запуск изолированных контейнеров и Docker Compose поверх WSL2 для бэкендов и баз данных",
        desc_en: "Run isolated Docker containers and Compose stacks on WSL2 for backend services and databases",
        warn_ru: Some("Win10 22H2 (19045+) / Win11; платная лицензия для крупных компаний; фоновая ВМ потребляет RAM"),
        warn_en: Some("Win10 22H2 (19045+) / Win11; paid license for larger companies; background VM uses RAM"),
        recommendation: 2,
        default_in_pack: false,
    },
    SuiteApp {
        id: "dbeaver",
        winget_id: "DBeaver.DBeaver.Community",
        winget_override_args: None,
        name: "DBeaver Community",
        pack: SuitePack::CodingHeavy,
        license: "Apache-2.0",
        est_mb: 350,
        exclusive_group: None,
        replaces: "DataGrip / Navicat",
        desc_ru: "Удобный просмотр таблиц и выполнение SQL-запросов в PostgreSQL, SQLite, MySQL и других БД",
        desc_en: "Browse tables, schemas, and run SQL queries across PostgreSQL, SQLite, MySQL, and ClickHouse",
        warn_ru: None,
        warn_en: None,
        recommendation: 2,
        default_in_pack: false,
    },
    SuiteApp {
        id: "bruno",
        winget_id: "Bruno.Bruno",
        winget_override_args: None,
        name: "Bruno",
        pack: SuitePack::CodingHeavy,
        license: "MIT",
        est_mb: 200,
        exclusive_group: None,
        replaces: "Postman / Insomnia",
        desc_ru: "Тестирование HTTP/REST API без регистрации и облака — запросы хранятся обычными файлами в Git",
        desc_en: "Test HTTP/REST APIs offline with no cloud account — collections live as plain files in Git",
        warn_ru: None,
        warn_en: None,
        recommendation: 3,
        default_in_pack: false,
    },
    SuiteApp {
        id: "winmerge",
        winget_id: "WinMerge.WinMerge",
        winget_override_args: None,
        name: "WinMerge",
        pack: SuitePack::CodingHeavy,
        license: "GPL-2.0",
        est_mb: 60,
        exclusive_group: None,
        replaces: "Beyond Compare",
        desc_ru: "Наглядное сравнение двух файлов или целых папок по строкам с удобным слиянием правок",
        desc_en: "Compare two files or entire folders side by side and merge changes cleanly",
        warn_ru: None,
        warn_en: None,
        recommendation: 3,
        default_in_pack: false,
    },
    // =========================================================================
    // 3. Office — Полный Офис, PDF и Заметки
    // =========================================================================
    SuiteApp {
        id: "onlyoffice",
        winget_id: "ONLYOFFICE.DesktopEditors",
        winget_override_args: None,
        name: "ONLYOFFICE",
        pack: SuitePack::Office,
        license: "AGPL-3.0",
        est_mb: 286,
        exclusive_group: Some("office"),
        replaces: "MS Office 365",
        desc_ru: "Бесплатная работа с документами Word, таблицами Excel и презентациями с точной вёрсткой DOCX/XLSX",
        desc_en: "Free desktop editors for Word, Excel, and PowerPoint files with high DOCX/XLSX layout accuracy",
        warn_ru: None,
        warn_en: None,
        recommendation: 4,
        default_in_pack: true,
    },
    SuiteApp {
        id: "libreoffice",
        winget_id: "TheDocumentFoundation.LibreOffice",
        winget_override_args: None,
        name: "LibreOffice",
        pack: SuitePack::Office,
        license: "MPL-2.0",
        est_mb: 359,
        exclusive_group: Some("office"),
        replaces: "MS Office 365",
        desc_ru: "Классический открытый офис (тексты, таблицы, слайды, схемы) для работы с документами офлайн",
        desc_en: "Classic open-source office suite for documents, spreadsheets, slides, diagrams, and databases offline",
        warn_ru: None,
        warn_en: None,
        recommendation: 4,
        default_in_pack: false,
    },
    SuiteApp {
        id: "sumatrapdf",
        winget_id: "SumatraPDF.SumatraPDF",
        winget_override_args: None,
        name: "SumatraPDF",
        pack: SuitePack::Office,
        license: "GPL-3.0",
        est_mb: 11,
        exclusive_group: None,
        replaces: "Adobe Acrobat Reader",
        desc_ru: "Моментальное открытие PDF, книг EPUB/FB2/DJVU и комиксов — запускается за долю секунды и ест <15 МБ RAM",
        desc_en: "Open PDF, EPUB, FB2, DJVU, and comic files instantly with near-zero memory (<15 MB RAM)",
        warn_ru: None,
        warn_en: None,
        recommendation: 5,
        default_in_pack: true,
    },
    SuiteApp {
        id: "pdf24",
        winget_id: "geeksoftwareGmbH.PDF24Creator",
        winget_override_args: None,
        name: "PDF24 Creator",
        pack: SuitePack::Office,
        license: "Freeware",
        est_mb: 494,
        exclusive_group: None,
        replaces: "Adobe Acrobat Pro",
        desc_ru: "Склейка, сжатие, подпись, распознавание текста (OCR) и печать в PDF полностью офлайн без лимитов",
        desc_en: "Merge, compress, sign, OCR, and print any document to PDF completely offline with no limits",
        warn_ru: Some("Закрытый бесплатный софт (обработка файлов выполняется локально)"),
        warn_en: Some("Closed-source freeware (all PDF processing runs locally)"),
        recommendation: 4,
        default_in_pack: true,
    },
    SuiteApp {
        id: "pdfgear",
        winget_id: "PDFgear.PDFgear",
        winget_override_args: None,
        name: "PDFgear",
        pack: SuitePack::Office,
        license: "Proprietary (Free)",
        est_mb: 140,
        exclusive_group: None,
        replaces: "Adobe Acrobat Pro",
        desc_ru: "Бесплатное редактирование текста и форм прямо внутри PDF с конвертацией в Word и Excel",
        desc_en: "Edit text and fill forms directly inside PDF files and convert them to Word or Excel for free",
        warn_ru: Some("Закрытый код; ИИ-помощник отправляет текст в облако"),
        warn_en: Some("Closed source; built-in AI assistant sends document text to the cloud"),
        recommendation: 3,
        default_in_pack: false,
    },
    SuiteApp {
        id: "pdfarranger",
        winget_id: "PDFArranger.PDFArranger",
        winget_override_args: None,
        name: "PDF Arranger",
        pack: SuitePack::Office,
        license: "GPL-3.0",
        est_mb: 95,
        exclusive_group: None,
        replaces: "Acrobat Pro (page organizer)",
        desc_ru: "Быстрая перестановка, удаление, поворот, склейка и обрезка страниц в PDF без лишних функций",
        desc_en: "Quickly reorder, split, merge, rotate, and crop PDF pages offline in a tiny open-source app",
        warn_ru: None,
        warn_en: None,
        recommendation: 3,
        default_in_pack: false,
    },
    SuiteApp {
        id: "xournalpp",
        winget_id: "Xournal++.Xournal++",
        winget_override_args: None,
        name: "Xournal++",
        pack: SuitePack::Office,
        license: "GPL-2.0",
        est_mb: 92,
        exclusive_group: None,
        replaces: "OneNote / PDF Markup",
        desc_ru: "Рукописные конспекты и пометки стилусом/мышкой прямо поверх PDF-файлов и лекций",
        desc_en: "Take handwritten notes and annotate PDF documents cleanly using a stylus, tablet, or mouse",
        warn_ru: None,
        warn_en: None,
        recommendation: 2,
        default_in_pack: false,
    },
    SuiteApp {
        id: "obsidian",
        winget_id: "Obsidian.Obsidian",
        winget_override_args: None,
        name: "Obsidian",
        pack: SuitePack::Office,
        license: "Proprietary (Free)",
        est_mb: 324,
        exclusive_group: Some("notes"),
        replaces: "Notion / Evernote",
        desc_ru: "Личная база знаний и заметки в обычных Markdown-файлах на диске с графом связей и досками",
        desc_en: "Personal knowledge base and notes stored as local Markdown files with link graphs and visual canvases",
        warn_ru: Some("Закрытый код; заметки хранятся локально, коммерческое использование платное"),
        warn_en: Some("Closed source; local Markdown files (commercial license required for work)"),
        recommendation: 3,
        default_in_pack: true,
    },
    SuiteApp {
        id: "joplin",
        winget_id: "Joplin.Joplin",
        winget_override_args: None,
        name: "Joplin",
        pack: SuitePack::Office,
        license: "AGPL-3.0",
        est_mb: 352,
        exclusive_group: Some("notes"),
        replaces: "Evernote / OneNote",
        desc_ru: "Открытый блокнот для заметок, списков дел и веб-вырезок с шифрованной синхронизацией",
        desc_en: "Open-source notebook for Markdown notes, to-dos, and web clips with end-to-end encrypted sync",
        warn_ru: None,
        warn_en: None,
        recommendation: 3,
        default_in_pack: false,
    },
    SuiteApp {
        id: "logseq",
        winget_id: "Logseq.Logseq",
        winget_override_args: None,
        name: "Logseq",
        pack: SuitePack::Office,
        license: "AGPL-3.0",
        est_mb: 150,
        exclusive_group: Some("notes"),
        replaces: "Roam Research / Notion",
        desc_ru: "Специализированный дневник-аутлайнер и граф знаний в Markdown/Org для исследователей и Zettelkasten",
        desc_en: "Specialized local outliner and knowledge graph over Markdown/Org files for Zettelkasten workflows",
        warn_ru: None,
        warn_en: None,
        recommendation: 1,
        default_in_pack: false,
    },
    SuiteApp {
        id: "betterbird",
        winget_id: "Betterbird.Betterbird",
        winget_override_args: None,
        name: "Betterbird",
        pack: SuitePack::Office,
        license: "MPL-2.0",
        est_mb: 82,
        exclusive_group: None,
        replaces: "Microsoft Outlook",
        desc_ru: "Надёжная почта, календарь и RSS на ПК — улучшенный Thunderbird без рекламы и лишних подписок",
        desc_en: "Reliable desktop email, calendar, and RSS client — an enhanced ad-free fork of Thunderbird",
        warn_ru: None,
        warn_en: None,
        recommendation: 3,
        default_in_pack: false,
    },
    SuiteApp {
        id: "everything",
        winget_id: "voidtools.Everything",
        winget_override_args: None,
        name: "Everything",
        pack: SuitePack::Office,
        license: "MIT",
        est_mb: 3,
        exclusive_group: None,
        replaces: "Windows Search Indexing",
        desc_ru: "Мгновенный поиск любого файла на всех дисках ПК по имени за миллисекунду вместо медленного поиска Windows",
        desc_en: "Find any file across all your NTFS drives by name in milliseconds instead of slow Windows Search",
        warn_ru: None,
        warn_en: None,
        recommendation: 5,
        default_in_pack: true,
    },
    SuiteApp {
        id: "crow_translate",
        winget_id: "KDE.CrowTranslate",
        winget_override_args: None,
        name: "Crow Translate",
        pack: SuitePack::Office,
        license: "GPL-3.0",
        est_mb: 89,
        exclusive_group: None,
        replaces: "Paid desktop translators",
        desc_ru: "Быстрый перевод выделенного текста или фрагмента экрана по горячей клавише (нужен интернет)",
        desc_en: "Translate selected text or on-screen OCR snippets via global hotkey (online translation engines)",
        warn_ru: None,
        warn_en: None,
        recommendation: 1,
        default_in_pack: false,
    },
    SuiteApp {
        id: "typst",
        winget_id: "Typst.Typst",
        winget_override_args: None,
        name: "Typst",
        pack: SuitePack::Office,
        license: "Apache-2.0",
        est_mb: 22,
        exclusive_group: None,
        replaces: "LaTeX / Word",
        desc_ru: "Вёрстка научных статей, отчётов и математических формул в PDF из кода — быстрая замена LaTeX",
        desc_en: "Typeset scientific papers, reports, and math formulas into PDF from code — modern fast LaTeX alternative",
        warn_ru: None,
        warn_en: None,
        recommendation: 1,
        default_in_pack: false,
    },
    SuiteApp {
        id: "calibre",
        winget_id: "calibre.calibre",
        winget_override_args: None,
        name: "calibre",
        pack: SuitePack::Office,
        license: "GPL-3.0",
        est_mb: 283,
        exclusive_group: None,
        replaces: "Kindle / Adobe Digital Editions",
        desc_ru: "Каталог домашней библиотеки электронных книг, отправка на читалку и конвертация EPUB/FB2/MOBI",
        desc_en: "Organize your e-book library, sync to e-readers, and convert between EPUB, FB2, MOBI, and PDF",
        warn_ru: None,
        warn_en: None,
        recommendation: 1,
        default_in_pack: false,
    },
    // =========================================================================
    // 4. Creative — Графика, Фото, Видео, 3D и Звук
    // =========================================================================
    SuiteApp {
        id: "gimp3",
        winget_id: "GIMP.GIMP.3",
        winget_override_args: None,
        name: "GIMP 3",
        pack: SuitePack::Creative,
        license: "GPL-3.0",
        est_mb: 1100,
        exclusive_group: None,
        replaces: "Adobe Photoshop",
        desc_ru: "Полноценная обработка фото, ретушь, слои и графика бесплатно — главная открытая замена Photoshop",
        desc_en: "Full photo retouching, layers, non-destructive filters, and CMYK graphics — free Photoshop alternative",
        warn_ru: None,
        warn_en: None,
        recommendation: 4,
        default_in_pack: true,
    },
    SuiteApp {
        id: "krita",
        winget_id: "KDE.Krita",
        winget_override_args: None,
        name: "Krita",
        pack: SuitePack::Creative,
        license: "GPL-3.0",
        est_mb: 550,
        exclusive_group: None,
        replaces: "Photoshop / Corel Painter",
        desc_ru: "Рисование иллюстраций, комиксов и 2D-анимации с богатым набором кистей и поддержкой планшетов",
        desc_en: "Digital painting, concept art, comics, and 2D animation with natural brushes and pen-tablet support",
        warn_ru: None,
        warn_en: None,
        recommendation: 3,
        default_in_pack: true,
    },
    SuiteApp {
        id: "paintdotnet",
        winget_id: "dotPDN.PaintDotNet",
        winget_override_args: None,
        name: "Paint.NET",
        pack: SuitePack::Creative,
        license: "Freeware",
        est_mb: 250,
        exclusive_group: None,
        replaces: "MS Paint / Photoshop Lite",
        desc_ru: "Быстро обрезать скриншот, наложить текст, слои и эффекты — проще GIMP, но мощнее Paint",
        desc_en: "Quickly crop screenshots, edit layers, and apply effects — simpler than GIMP, far better than Paint",
        warn_ru: Some("Закрытый бесплатный софт (Windows 10 21H2 19044+ / Windows 11)"),
        warn_en: Some("Closed-source freeware (Windows 10 21H2 19044+ / Windows 11)"),
        recommendation: 3,
        default_in_pack: false,
    },
    SuiteApp {
        id: "photocraft",
        winget_id: "ArtCraft.PhotoCraft",
        winget_override_args: None,
        name: "PhotoCraft",
        pack: SuitePack::Creative,
        license: "MIT/Apache-2.0",
        est_mb: 200,
        exclusive_group: None,
        replaces: "Adobe Photoshop",
        desc_ru: "Экспериментальный быстрый фоторедактор на Rust + GPU (ранняя альфа для тех, кто хочет попробовать)",
        desc_en: "Experimental GPU-accelerated photo editor in Rust + wgpu (early alpha for enthusiasts to try)",
        warn_ru: Some("Alpha-версия на Rust+wgpu"),
        warn_en: Some("Early alpha release built with Rust+wgpu"),
        recommendation: 2,
        default_in_pack: false,
    },
    SuiteApp {
        id: "rapidraw",
        winget_id: "CyberTimon.RapidRAW",
        winget_override_args: None,
        name: "RapidRAW",
        pack: SuitePack::Creative,
        license: "AGPL-3.0",
        est_mb: 80,
        exclusive_group: None,
        replaces: "Adobe Lightroom",
        desc_ru: "Быстрый отбор и проявка RAW-снимков с камеры на видеокарте — лёгкая альтернатива Lightroom",
        desc_en: "Fast GPU-accelerated culling and RAW photo development — lightweight Rust alternative to Lightroom",
        warn_ru: Some("Beta-версия на Rust+wgpu"),
        warn_en: Some("Beta release built with Rust+wgpu"),
        recommendation: 2,
        default_in_pack: false,
    },
    SuiteApp {
        id: "darktable",
        winget_id: "darktable.darktable",
        winget_override_args: None,
        name: "darktable",
        pack: SuitePack::Creative,
        license: "GPL-3.0",
        est_mb: 750,
        exclusive_group: None,
        replaces: "Adobe Lightroom",
        desc_ru: "Профессиональная проявка RAW-файлов с фотоаппаратов и точная цветокоррекция (для фотографов)",
        desc_en: "Professional RAW camera development, cataloguing, and non-destructive color grading for photographers",
        warn_ru: None,
        warn_en: None,
        recommendation: 2,
        default_in_pack: false,
    },
    SuiteApp {
        id: "inkscape",
        winget_id: "Inkscape.Inkscape",
        winget_override_args: None,
        name: "Inkscape",
        pack: SuitePack::Creative,
        license: "GPL-2.0",
        est_mb: 550,
        exclusive_group: None,
        replaces: "Adobe Illustrator",
        desc_ru: "Создание логотипов, иконок, схем и векторной графики SVG без потери качества при увеличении",
        desc_en: "Create scalable SVG logos, icons, diagrams, and print layouts without subscriptions",
        warn_ru: None,
        warn_en: None,
        recommendation: 3,
        default_in_pack: true,
    },
    SuiteApp {
        id: "blender",
        winget_id: "BlenderFoundation.Blender",
        winget_override_args: None,
        name: "Blender",
        pack: SuitePack::Creative,
        license: "GPL-3.0",
        est_mb: 1800,
        exclusive_group: None,
        replaces: "Cinema 4D / Maya / 3ds Max",
        desc_ru: "Бесплатная 3D-студия мирового уровня: моделирование, скульпт, анимация, рендер на GPU и VFX",
        desc_en: "World-class free 3D studio for modeling, sculpting, animation, GPU Cycles rendering, and VFX",
        warn_ru: Some("Крупная загрузка ~1.8 ГБ (полный 3D-пакет)"),
        warn_en: Some("Large install ~1.8 GB (complete 3D suite)"),
        recommendation: 4,
        default_in_pack: false,
    },
    SuiteApp {
        id: "kdenlive",
        winget_id: "KDE.Kdenlive",
        winget_override_args: None,
        name: "Kdenlive",
        pack: SuitePack::Creative,
        license: "GPL-3.0",
        est_mb: 750,
        exclusive_group: None,
        replaces: "Adobe Premiere Pro",
        desc_ru: "Монтаж роликов на нескольких дорожках с эффектами, титрами и быстрым экспортом через NVENC",
        desc_en: "Multi-track video editing with effects, titles, proxies, and hardware-accelerated export",
        warn_ru: None,
        warn_en: None,
        recommendation: 3,
        default_in_pack: true,
    },
    SuiteApp {
        id: "losslesscut",
        winget_id: "ch.LosslessCut",
        winget_override_args: None,
        name: "LosslessCut",
        pack: SuitePack::Creative,
        license: "GPL-2.0",
        est_mb: 250,
        exclusive_group: None,
        replaces: "Re-encoding video trimmers",
        desc_ru: "Моментальная вырезка лишних кусков и склейка видео/аудио без перекодирования и потери качества",
        desc_en: "Trim unwanted segments and merge video or audio files in seconds with zero quality loss",
        warn_ru: None,
        warn_en: None,
        recommendation: 3,
        default_in_pack: false,
    },
    SuiteApp {
        id: "handbrake",
        winget_id: "HandBrake.HandBrake",
        winget_override_args: None,
        name: "HandBrake",
        pack: SuitePack::Creative,
        license: "GPL-2.0",
        est_mb: 200,
        exclusive_group: None,
        replaces: "Adobe Media Encoder",
        desc_ru: "Сжатие тяжёлых видеофайлов и перекодировка в H.264/H.265/AV1 для телефона, веба или архива",
        desc_en: "Compress large videos and convert formats to H.264, H.265, or AV1 with fast GPU presets",
        warn_ru: None,
        warn_en: None,
        recommendation: 3,
        default_in_pack: false,
    },
    SuiteApp {
        id: "obs",
        winget_id: "OBSProject.OBSStudio",
        winget_override_args: None,
        name: "OBS Studio",
        pack: SuitePack::Creative,
        license: "GPL-2.0",
        est_mb: 450,
        exclusive_group: None,
        replaces: "ShadowPlay / Camtasia",
        desc_ru: "Запись экрана, игр и вебкамеры, а также прямые трансляции с минимальной нагрузкой через NVENC/AV1",
        desc_en: "Record your screen, gameplay, or tutorials and livestream with minimal overhead via NVENC/AV1",
        warn_ru: None,
        warn_en: None,
        recommendation: 4,
        default_in_pack: true,
    },
    SuiteApp {
        id: "tenacity",
        winget_id: "TenacityTeam.Tenacity",
        winget_override_args: None,
        name: "Tenacity",
        pack: SuitePack::Creative,
        license: "GPL-2.0",
        est_mb: 120,
        exclusive_group: None,
        replaces: "Adobe Audition / Audacity",
        desc_ru: "Запись голоса, чистка шума, обрезка и сведение аудиодорожек — чистый форк Audacity без телеметрии",
        desc_en: "Record voice, reduce noise, cut, and mix multi-track audio — clean Audacity fork with zero telemetry",
        warn_ru: None,
        warn_en: None,
        recommendation: 3,
        default_in_pack: false,
    },
    SuiteApp {
        id: "ffmpeg",
        winget_id: "Gyan.FFmpeg",
        winget_override_args: None,
        name: "FFmpeg",
        pack: SuitePack::Creative,
        license: "GPL-3.0",
        est_mb: 180,
        exclusive_group: None,
        replaces: "Commercial media CLI converters",
        desc_ru: "Консольный стандарт для конвертации, склейки, извлечения звука и пакетной обработки любого видео/аудио",
        desc_en: "Essential CLI tool to convert, extract audio, filter, and batch-process any video or audio format",
        warn_ru: None,
        warn_en: None,
        recommendation: 4,
        default_in_pack: false,
    },
    SuiteApp {
        id: "mpv",
        winget_id: "shinchiro.mpv",
        winget_override_args: None,
        name: "mpv",
        pack: SuitePack::Creative,
        license: "GPL-2.0",
        est_mb: 60,
        exclusive_group: Some("media_player"),
        replaces: "Windows Media Player",
        desc_ru: "Быстрый видеоплеер без лишних окон — открывает любые фильмы и 4K HDR с аппаратным ускорением",
        desc_en: "Clean, instant video player that plays virtually any codec and 4K HDR with hardware decoding",
        warn_ru: None,
        warn_en: None,
        recommendation: 5,
        default_in_pack: true,
    },
    SuiteApp {
        id: "vlc",
        winget_id: "VideoLAN.VLC",
        winget_override_args: None,
        name: "VLC Media Player",
        pack: SuitePack::Creative,
        license: "GPL-2.0",
        est_mb: 130,
        exclusive_group: Some("media_player"),
        replaces: "Windows Media Player",
        desc_ru: "Универсальный видео- и аудиоплеер с привычным меню, субтитрами и сетевыми потоками",
        desc_en: "Universal media player with familiar controls, subtitles, playlists, and network stream playback",
        warn_ru: None,
        warn_en: None,
        recommendation: 5,
        default_in_pack: false,
    },
    SuiteApp {
        id: "imageglass",
        winget_id: "DuongDieuPhap.ImageGlass",
        winget_override_args: None,
        name: "ImageGlass",
        pack: SuitePack::Creative,
        license: "GPL-3.0",
        est_mb: 120,
        exclusive_group: None,
        replaces: "Windows Photos",
        desc_ru: "Быстрый просмотр фото вместо медленных «Фотографий» Windows — открывает WebP, HEIC, SVG, PSD и RAW",
        desc_en: "Fast photo viewer replacing slow Windows Photos — opens WebP, HEIC, SVG, PSD, and RAW smoothly",
        warn_ru: None,
        warn_en: None,
        recommendation: 3,
        default_in_pack: false,
    },
    // =========================================================================
    // 5. GamingHw — Игры, Стриминг и Железо
    // =========================================================================
    SuiteApp {
        id: "steam",
        winget_id: "Valve.Steam",
        winget_override_args: None,
        name: "Steam",
        pack: SuitePack::GamingHw,
        license: "Proprietary (Free)",
        est_mb: 250,
        exclusive_group: None,
        replaces: "Scattered PC game clients",
        desc_ru: "Главный магазин и лаунчер игр на ПК с облачными сохранениями, мастерской модов и Remote Play",
        desc_en: "Primary PC game store and launcher with cloud saves, mod Workshop, and Remote Play",
        warn_ru: Some("Закрытый клиент Valve"),
        warn_en: Some("Proprietary Valve desktop client"),
        recommendation: 4,
        default_in_pack: true,
    },
    SuiteApp {
        id: "heroic",
        winget_id: "HeroicGamesLauncher.HeroicGamesLauncher",
        winget_override_args: None,
        name: "Heroic Games Launcher",
        pack: SuitePack::GamingHw,
        license: "GPL-3.0",
        est_mb: 150,
        exclusive_group: None,
        replaces: "Epic Games / GOG Galaxy bloat",
        desc_ru: "Лёгкий открытый запуск игр из Epic Games, GOG и Amazon вместо тяжёлых фирменных лаунчеров",
        desc_en: "Lightweight open-source launcher for Epic Games, GOG, and Amazon libraries without store bloat",
        warn_ru: None,
        warn_en: None,
        recommendation: 3,
        default_in_pack: false,
    },
    SuiteApp {
        id: "playnite",
        winget_id: "Playnite.Playnite",
        winget_override_args: None,
        name: "Playnite",
        pack: SuitePack::GamingHw,
        license: "MIT",
        est_mb: 150,
        exclusive_group: None,
        replaces: "Multiple store launchers",
        desc_ru: "Единая витрина всех ваших игр из Steam, Epic, GOG и эмуляторов с удобным режимом для геймпада",
        desc_en: "One clean library for all your Steam, Epic, GOG, and emulator games with fullscreen gamepad mode",
        warn_ru: None,
        warn_en: None,
        recommendation: 4,
        default_in_pack: true,
    },
    SuiteApp {
        id: "discord",
        winget_id: "Discord.Discord",
        winget_override_args: None,
        name: "Discord",
        pack: SuitePack::GamingHw,
        license: "Proprietary (Free)",
        est_mb: 160,
        exclusive_group: Some("discord"),
        replaces: "TeamSpeak / Skype",
        desc_ru: "Голосовая связь, чаты с друзьями и демонстрация экрана в играх и сообществах (официальный клиент)",
        desc_en: "Voice chat, servers, messaging, and game screen-sharing with friends (official desktop client)",
        warn_ru: Some("Закрытый клиент с телеметрией (открытая альтернатива — Vesktop)"),
        warn_en: Some("Proprietary client with telemetry (open alternative: Vesktop)"),
        recommendation: 4,
        default_in_pack: false,
    },
    SuiteApp {
        id: "vesktop",
        winget_id: "Vencord.Vesktop",
        winget_override_args: None,
        name: "Vesktop",
        pack: SuitePack::GamingHw,
        license: "GPL-3.0",
        est_mb: 227,
        exclusive_group: Some("discord"),
        replaces: "Official Discord client",
        desc_ru: "Открытый и более лёгкий клиент Discord со встроенным Vencord и стабильным показом экрана",
        desc_en: "Open-source lighter Discord desktop client with built-in Vencord and cleaner screensharing",
        warn_ru: Some("Неофициальный сторонний клиент Discord"),
        warn_en: Some("Unofficial third-party Discord desktop client"),
        recommendation: 4,
        default_in_pack: false,
    },
    SuiteApp {
        id: "afterburner",
        winget_id: "Guru3D.Afterburner",
        winget_override_args: None,
        name: "MSI Afterburner",
        pack: SuitePack::GamingHw,
        license: "Freeware",
        est_mb: 41,
        exclusive_group: Some("gpu_osd"),
        replaces: "Vendor GPU control suites",
        desc_ru: "Андервольт видеокарты для тишины и прохлады, свои кривые кулеров и счётчик FPS в играх",
        desc_en: "Undervolt your GPU for lower heat and noise, tune fan curves, and show live in-game FPS stats",
        warn_ru: Some("Закрытый freeware; устанавливает драйвер мониторинга и RTSS"),
        warn_en: Some("Closed-source freeware; installs hardware monitoring driver and RTSS"),
        recommendation: 3,
        default_in_pack: false,
    },
    SuiteApp {
        id: "rtss",
        winget_id: "Guru3D.RTSS",
        winget_override_args: None,
        name: "RivaTuner Statistics Server",
        pack: SuitePack::GamingHw,
        license: "Freeware",
        est_mb: 18,
        exclusive_group: Some("gpu_osd"),
        replaces: "Driver FPS limiters & overlays",
        desc_ru: "Точный ограничитель FPS для идеально плавной картинки без рывков и настройка оверлея в играх",
        desc_en: "Precision FPS cap for rock-flat frametimes and customizable hardware overlay inside games",
        warn_ru: Some("Закрытый freeware; OSD-оверлей может конфликтовать со строгими античитами"),
        warn_en: Some("Closed-source freeware; OSD hooking can conflict with strict anti-cheats"),
        recommendation: 2,
        default_in_pack: false,
    },
    SuiteApp {
        id: "fancontrol",
        winget_id: "Rem0o.FanControl",
        winget_override_args: None,
        name: "Fan Control",
        pack: SuitePack::GamingHw,
        license: "Freeware",
        est_mb: 22,
        exclusive_group: None,
        replaces: "Armoury Crate / iCUE / Dragon Center",
        desc_ru: "Тихая настройка всех вентиляторов ПК по температурам CPU/GPU без тяжёлых утилит от ASUS/MSI",
        desc_en: "Quietly control all PC and GPU fans from any sensor without bloated vendor software suites",
        warn_ru: Some("Закрытый бесплатный софт (использует драйвер датчиков платы)"),
        warn_en: Some("Closed-source freeware (uses hardware sensor driver)"),
        recommendation: 4,
        default_in_pack: false,
    },
    SuiteApp {
        id: "hwinfo",
        winget_id: "REALiX.HWiNFO",
        winget_override_args: None,
        name: "HWiNFO",
        pack: SuitePack::GamingHw,
        license: "Freeware",
        est_mb: 21,
        exclusive_group: None,
        replaces: "AIDA64 / Vendor diagnostics",
        desc_ru: "Точный контроль температур CPU/GPU/SSD, напряжений, частот и здоровья всего железа ПК",
        desc_en: "Accurate real-time monitoring of CPU, GPU, SSD temperatures, voltages, clocks, and hardware health",
        warn_ru: Some("Закрытый freeware (бесплатно для некоммерческого использования)"),
        warn_en: Some("Closed-source freeware (free for non-commercial use)"),
        recommendation: 5,
        default_in_pack: true,
    },
    SuiteApp {
        id: "sunshine",
        winget_id: "LizardByte.Sunshine",
        winget_override_args: None,
        name: "Sunshine",
        pack: SuitePack::GamingHw,
        license: "GPL-3.0",
        est_mb: 33,
        exclusive_group: None,
        replaces: "NVIDIA GameStream / Parsec host",
        desc_ru: "Стриминг игр и рабочего стола с вашего ПК на телефон, ТВ или ноутбук с минимальной задержкой",
        desc_en: "Stream games and your desktop from this PC to phones, TVs, or laptops with ultra-low latency",
        warn_ru: None,
        warn_en: None,
        recommendation: 2,
        default_in_pack: false,
    },
    SuiteApp {
        id: "moonlight",
        winget_id: "MoonlightGameStreamingProject.Moonlight",
        winget_override_args: None,
        name: "Moonlight",
        pack: SuitePack::GamingHw,
        license: "GPL-3.0",
        est_mb: 54,
        exclusive_group: None,
        replaces: "Parsec / Steam Link client",
        desc_ru: "Приём игрового видеопотока с домашнего ПК (работает в паре с хостом Sunshine)",
        desc_en: "Play games streamed from your home PC over LAN or VPN (client paired with a Sunshine host)",
        warn_ru: None,
        warn_en: None,
        recommendation: 2,
        default_in_pack: false,
    },
    SuiteApp {
        id: "rufus",
        winget_id: "Rufus.Rufus",
        winget_override_args: None,
        name: "Rufus",
        pack: SuitePack::GamingHw,
        license: "GPL-3.0",
        est_mb: 2,
        exclusive_group: None,
        replaces: "Windows Media Creation Tool",
        desc_ru: "Создание загрузочной USB-флешки с Windows или Linux для переустановки системы за пару кликов",
        desc_en: "Create bootable Windows or Linux installation USB drives cleanly in a couple of clicks",
        warn_ru: None,
        warn_en: None,
        recommendation: 4,
        default_in_pack: false,
    },
    SuiteApp {
        id: "ventoy",
        winget_id: "Ventoy.Ventoy",
        winget_override_args: None,
        name: "Ventoy",
        pack: SuitePack::GamingHw,
        license: "GPL-3.0",
        est_mb: 16,
        exclusive_group: None,
        replaces: "Single-ISO USB formatters",
        desc_ru: "Многозагрузочная флешка: просто скопируйте на неё несколько ISO-образов Windows/Linux без форматирования",
        desc_en: "Multi-boot USB drive: drop multiple Windows and Linux ISO files directly onto one stick",
        warn_ru: None,
        warn_en: None,
        recommendation: 3,
        default_in_pack: false,
    },
    SuiteApp {
        id: "sdi_origin",
        winget_id: "GlennDelahoy.SnappyDriverInstallerOrigin",
        winget_override_args: None,
        name: "Snappy Driver Installer Origin",
        pack: SuitePack::GamingHw,
        license: "GPL-3.0",
        est_mb: 15,
        exclusive_group: None,
        replaces: "Driver Booster / DriverPack",
        desc_ru: "Аварийный подбор и установка чистых WHQL-драйверов на старое или редкое железо без рекламы",
        desc_en: "Emergency offline/online WHQL hardware driver installer for rare or fresh setups with zero adware",
        warn_ru: None,
        warn_en: None,
        recommendation: 1,
        default_in_pack: false,
    },
    // =========================================================================
    // 6. PrivacyBase — Приватность, Сеть и База
    // =========================================================================
    SuiteApp {
        id: "nanazip",
        winget_id: "M2Team.NanaZip",
        winget_override_args: None,
        name: "NanaZip",
        pack: SuitePack::PrivacyBase,
        license: "MIT",
        est_mb: 12,
        exclusive_group: Some("archiver"),
        replaces: "WinRAR / WinZip",
        desc_ru: "Открытие и упаковка любых архивов (ZIP, RAR, 7z, zstd) прямо из контекстного меню Windows 10/11",
        desc_en: "Open and pack ZIP, RAR, 7z, and zstd archives right from the native Windows 10/11 context menu",
        warn_ru: None,
        warn_en: None,
        recommendation: 5,
        default_in_pack: true,
    },
    SuiteApp {
        id: "sevenzip",
        winget_id: "7zip.7zip",
        winget_override_args: None,
        name: "7-Zip",
        pack: SuitePack::PrivacyBase,
        license: "LGPL-2.1",
        est_mb: 2,
        exclusive_group: Some("archiver"),
        replaces: "WinRAR / WinZip",
        desc_ru: "Классический сверхлёгкий архиватор для распаковки ZIP/RAR/7z и максимального сжатия файлов",
        desc_en: "Classic ultra-lightweight archiver for extracting ZIP/RAR/7z and maximum LZMA2 compression",
        warn_ru: None,
        warn_en: None,
        recommendation: 5,
        default_in_pack: false,
    },
    SuiteApp {
        id: "localsend",
        winget_id: "LocalSend.LocalSend",
        winget_override_args: None,
        name: "LocalSend",
        pack: SuitePack::PrivacyBase,
        license: "Apache-2.0",
        est_mb: 19,
        exclusive_group: None,
        replaces: "AirDrop / Cloud file links",
        desc_ru: "Мгновенная пересылка фото и файлов между телефоном и ПК по Wi-Fi без проводов и облака (как AirDrop)",
        desc_en: "Send photos and files instantly between phone and PC over local Wi-Fi with zero cloud (AirDrop-like)",
        warn_ru: None,
        warn_en: None,
        recommendation: 5,
        default_in_pack: true,
    },
    SuiteApp {
        id: "keepassxc",
        winget_id: "KeePassXCTeam.KeePassXC",
        winget_override_args: None,
        name: "KeePassXC",
        pack: SuitePack::PrivacyBase,
        license: "GPL-2.0",
        est_mb: 66,
        exclusive_group: Some("passwords"),
        replaces: "1Password / LastPass",
        desc_ru: "Надёжное офлайн-хранилище паролей и 2FA-кодов в зашифрованном файле только на вашем устройстве",
        desc_en: "Secure offline password, passkey, and 2FA vault stored in an encrypted file you fully own",
        warn_ru: None,
        warn_en: None,
        recommendation: 5,
        default_in_pack: true,
    },
    SuiteApp {
        id: "bitwarden",
        winget_id: "Bitwarden.Bitwarden",
        winget_override_args: None,
        name: "Bitwarden",
        pack: SuitePack::PrivacyBase,
        license: "GPL-3.0",
        est_mb: 201,
        exclusive_group: Some("passwords"),
        replaces: "1Password / LastPass",
        desc_ru: "Открытый менеджер паролей со сквозным шифрованием и удобной синхронизацией между ПК и телефоном",
        desc_en: "Open-source end-to-end encrypted password manager that syncs safely across PC and phone",
        warn_ru: None,
        warn_en: None,
        recommendation: 5,
        default_in_pack: false,
    },
    SuiteApp {
        id: "veracrypt",
        winget_id: "IDRIX.VeraCrypt",
        winget_override_args: None,
        name: "VeraCrypt",
        pack: SuitePack::PrivacyBase,
        license: "Apache-2.0",
        est_mb: 54,
        exclusive_group: None,
        replaces: "BitLocker / Cloud-escrowed keys",
        desc_ru: "Надёжное шифрование флешек, дисков и секретных папок-контейнеров с ключами только у вас",
        desc_en: "Encrypt USB drives, disks, or private file containers with strong open-source cryptography",
        warn_ru: None,
        warn_en: None,
        recommendation: 3,
        default_in_pack: false,
    },
    SuiteApp {
        id: "wireguard",
        winget_id: "WireGuard.WireGuard",
        winget_override_args: None,
        name: "WireGuard",
        pack: SuitePack::PrivacyBase,
        license: "MIT",
        est_mb: 4,
        exclusive_group: None,
        replaces: "Legacy OpenVPN clients",
        desc_ru: "Подключение к своему или рабочему VPN-серверу с максимальной скоростью и минимальной задержкой",
        desc_en: "Connect to your self-hosted or work VPN tunnel at full line speed using native Windows WireGuardNT",
        warn_ru: None,
        warn_en: None,
        recommendation: 4,
        default_in_pack: false,
    },
    SuiteApp {
        id: "protonvpn",
        winget_id: "Proton.ProtonVPN",
        winget_override_args: None,
        name: "Proton VPN",
        pack: SuitePack::PrivacyBase,
        license: "GPL-3.0",
        est_mb: 130,
        exclusive_group: None,
        replaces: "Ad-funded VPN clients",
        desc_ru: "Готовый открытый VPN-клиент с независимым аудитом и бесплатным базовым тарифом",
        desc_en: "Ready-to-use audited open-source VPN desktop app with WireGuard and a free tier",
        warn_ru: Some("Требуется аккаунт Proton (есть бесплатный тариф)"),
        warn_en: Some("Requires a Proton account (free tier available)"),
        recommendation: 3,
        default_in_pack: false,
    },
    SuiteApp {
        id: "brave",
        winget_id: "Brave.Brave",
        winget_override_args: None,
        name: "Brave Browser",
        pack: SuitePack::PrivacyBase,
        license: "MPL-2.0",
        est_mb: 168,
        exclusive_group: Some("browser"),
        replaces: "Google Chrome / Edge",
        desc_ru: "Быстрый Chromium-браузер, который сразу блокирует рекламу и трекеры из коробки без расширений",
        desc_en: "Fast Chromium web browser that blocks ads and trackers out of the box without extra extensions",
        warn_ru: None,
        warn_en: None,
        recommendation: 4,
        default_in_pack: false,
    },
    SuiteApp {
        id: "librewolf",
        winget_id: "LibreWolf.LibreWolf",
        winget_override_args: None,
        name: "LibreWolf",
        pack: SuitePack::PrivacyBase,
        license: "MPL-2.0",
        est_mb: 167,
        exclusive_group: Some("browser"),
        replaces: "Google Chrome / Edge",
        desc_ru: "Максимально приватный браузер на базе Firefox без телеметрии и со встроенным uBlock Origin",
        desc_en: "Privacy-first Firefox build with telemetry stripped out and uBlock Origin pre-installed",
        warn_ru: None,
        warn_en: None,
        recommendation: 3,
        default_in_pack: false,
    },
    SuiteApp {
        id: "firefox",
        winget_id: "Mozilla.Firefox",
        winget_override_args: None,
        name: "Mozilla Firefox",
        pack: SuitePack::PrivacyBase,
        license: "MPL-2.0",
        est_mb: 93,
        exclusive_group: Some("browser"),
        replaces: "Google Chrome / Edge",
        desc_ru: "Независимый открытый браузер не на движке Google с полной поддержкой блокировщиков рекламы",
        desc_en: "Independent open-source web browser outside Google's engine with full ad-blocker extension support",
        warn_ru: None,
        warn_en: None,
        recommendation: 4,
        default_in_pack: false,
    },
    SuiteApp {
        id: "qbittorrent",
        winget_id: "qBittorrent.qBittorrent",
        winget_override_args: None,
        name: "qBittorrent",
        pack: SuitePack::PrivacyBase,
        license: "GPL-3.0",
        est_mb: 48,
        exclusive_group: None,
        replaces: "uTorrent / BitTorrent",
        desc_ru: "Скачивание торрентов (ISO-образов, больших файлов) без рекламы, майнеров и скрытого мусора",
        desc_en: "Download torrents (Linux ISOs and large files) cleanly with zero ads, miners, or bundled bloat",
        warn_ru: None,
        warn_en: None,
        recommendation: 3,
        default_in_pack: false,
    },
    SuiteApp {
        id: "unigetui",
        winget_id: "Devolutions.UniGetUI",
        winget_override_args: None,
        name: "UniGetUI",
        pack: SuitePack::PrivacyBase,
        license: "MIT",
        est_mb: 120,
        exclusive_group: None,
        replaces: "Microsoft Store",
        desc_ru: "Удобный список всех программ ПК с обновлением в один клик через WinGet, Scoop и Chocolatey",
        desc_en: "One dashboard to keep all your installed apps up to date via WinGet, Scoop, and Chocolatey",
        warn_ru: None,
        warn_en: None,
        recommendation: 3,
        default_in_pack: false,
    },
    SuiteApp {
        id: "simplewall",
        winget_id: "Henry++.simplewall",
        winget_override_args: None,
        name: "simplewall",
        pack: SuitePack::PrivacyBase,
        license: "GPL-3.0",
        est_mb: 5,
        exclusive_group: None,
        replaces: "GlassWire",
        desc_ru: "Контроль выхода программ в интернет: разрешайте или блокируйте сеть любому .exe в один клик",
        desc_en: "Control which programs may access the internet — allow or block any app in one click via Windows WFP",
        warn_ru: None,
        warn_en: None,
        recommendation: 4,
        default_in_pack: false,
    },
    SuiteApp {
        id: "krokiet",
        winget_id: "qarmin.krokiet",
        winget_override_args: None,
        name: "Krokiet",
        pack: SuitePack::PrivacyBase,
        license: "MIT",
        est_mb: 25,
        exclusive_group: None,
        replaces: "CCleaner Duplicate Finder",
        desc_ru: "Быстрая чистка диска от одинаковых файлов, дубликатов фото и пустых папок на Rust",
        desc_en: "Clean up duplicate files, similar photos, and empty folders fast in a native Rust scanner",
        warn_ru: None,
        warn_en: None,
        recommendation: 1,
        default_in_pack: false,
    },
    SuiteApp {
        id: "handy",
        winget_id: "cjpais.Handy",
        winget_override_args: None,
        name: "Handy",
        pack: SuitePack::PrivacyBase,
        license: "MIT",
        est_mb: 120,
        exclusive_group: None,
        replaces: "Cloud Dictation",
        desc_ru: "Набор текста голосом прямо на ПК через локальный Whisper — запись никуда не отправляется",
        desc_en: "Dictate speech into text locally using on-device Whisper with zero cloud audio uploads",
        warn_ru: None,
        warn_en: None,
        recommendation: 3,
        default_in_pack: false,
    },
    SuiteApp {
        id: "windirstat",
        winget_id: "WinDirStat.WinDirStat",
        winget_override_args: None,
        name: "WinDirStat",
        pack: SuitePack::PrivacyBase,
        license: "GPL-2.0",
        est_mb: 5,
        exclusive_group: None,
        replaces: "TreeSize",
        desc_ru: "Наглядная цветная карта диска, сразу показывающая какие папки и файлы съели больше всего места",
        desc_en: "Visual color-coded disk map that instantly shows which folders and files eat the most space",
        warn_ru: None,
        warn_en: None,
        recommendation: 3,
        default_in_pack: false,
    },
];

// ---------------------------------------------------------------------------
// Catalog Queries, Selection State & Installed Matching Helpers
// ---------------------------------------------------------------------------

/// Looks up a curated app by its short stable slug (`SuiteApp::id`).
pub fn find_app_by_id(id: &str) -> Option<&'static SuiteApp> {
    SUITE_CATALOG.iter().find(|app| app.id == id)
}

/// Looks up a curated app by its exact verified WinGet package ID (`SuiteApp::winget_id`).
pub fn find_app_by_winget_id(winget_id: &str) -> Option<&'static SuiteApp> {
    SUITE_CATALOG.iter().find(|app| app.winget_id == winget_id)
}

/// Returns an iterator over all curated apps belonging to `pack`.
pub fn apps_in_pack(pack: SuitePack) -> impl Iterator<Item = &'static SuiteApp> {
    SUITE_CATALOG.iter().filter(move |app| app.pack == pack)
}

/// Returns the default pre-checked app IDs when the user selects `pack`.
pub fn pack_default_ids(pack: SuitePack) -> Vec<&'static str> {
    SUITE_CATALOG
        .iter()
        .filter(|app| app.pack == pack && app.default_in_pack)
        .map(|app| app.id)
        .collect()
}

/// Returns incumbent-aware default app IDs for `pack`: includes all apps with
/// `default_in_pack == true` EXCEPT any app whose `incumbent_advice(inc)` is
/// `IncumbentAdvice::OptionalMigration { .. }`.
pub fn smart_pack_defaults(pack: SuitePack, inc: &PaidIncumbents) -> Vec<&'static str> {
    SUITE_CATALOG
        .iter()
        .filter(|app| {
            app.pack == pack
                && app.default_in_pack
                && !matches!(
                    app.incumbent_advice(inc),
                    IncumbentAdvice::OptionalMigration { .. }
                )
        })
        .map(|app| app.id)
        .collect()
}

/// Alias for [`smart_pack_defaults`] matching `pack_default_ids` naming.
pub fn smart_default_ids_for_pack(pack: SuitePack, inc: &PaidIncumbents) -> Vec<&'static str> {
    smart_pack_defaults(pack, inc)
}

fn app_paths_entry_present(exe_name: &str) -> bool {
    let subkey = format!(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\{exe_name}"
    );
    let wide = to_wide_nul(&subkey);
    for sam in [KEY_READ | KEY_WOW64_64KEY, KEY_READ | KEY_WOW64_32KEY] {
        let mut hkey: isize = 0;
        // SAFETY: `wide` is NUL-terminated UTF-16; resulting HKEY is wrapped in `HKeyGuard`.
        let rc = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, wide.as_ptr(), 0, sam, &raw mut hkey) };
        if rc != ERROR_SUCCESS || hkey == 0 {
            continue;
        }
        let guard = HKeyGuard(hkey);
        let mut reg_type: u32 = 0;
        let mut buf = [0u16; 520];
        let mut byte_len = (buf.len() * 2) as u32;
        // SAFETY: Querying default (`null()`) string value into properly sized UTF-16 buffer.
        let qrc = unsafe {
            RegQueryValueExW(
                guard.0,
                null(),
                null_mut(),
                &raw mut reg_type,
                buf.as_mut_ptr().cast::<u8>(),
                &raw mut byte_len,
            )
        };
        if qrc == ERROR_SUCCESS && matches!(reg_type, REG_SZ | REG_EXPAND_SZ) && byte_len >= 2 {
            let units = (byte_len as usize / 2).min(buf.len());
            let len = buf[..units].iter().position(|&c| c == 0).unwrap_or(units);
            let raw = String::from_utf16_lossy(&buf[..len]);
            let trimmed = raw.trim().trim_matches('"');
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.contains('%') {
                return true;
            }
            let p = Path::new(trimmed);
            if p.is_absolute() {
                if p.is_file() {
                    return true;
                }
                continue;
            }
            return true;
        }
        return true;
    }
    false
}

fn collect_standard_program_files_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let mut seen = HashSet::new();
    let mut push = |p: PathBuf| {
        if !is_local_drive_dir(&p) || !p.is_dir() {
            return;
        }
        let key = p
            .to_string_lossy()
            .trim_end_matches(['\\', '/'])
            .to_ascii_lowercase();
        if seen.insert(key) {
            dirs.push(p);
        }
    };

    if let Some(pf) = known_folder_path(&FOLDERID_PROGRAM_FILES) {
        push(pf);
    } else if let Some(v) = std::env::var_os("ProgramFiles") {
        push(PathBuf::from(v));
    }

    if let Some(pf86) = known_folder_path(&FOLDERID_PROGRAM_FILES_X86) {
        push(pf86);
    } else if let Some(v) = std::env::var_os("ProgramFiles(x86)") {
        push(PathBuf::from(v));
    }

    dirs
}

fn has_office_binaries_under(office_dir: &Path) -> bool {
    if !office_dir.is_dir() {
        return false;
    }
    for bin in ["WINWORD.EXE", "EXCEL.EXE"] {
        if office_dir.join(bin).is_file() {
            return true;
        }
    }
    for container in [office_dir.to_path_buf(), office_dir.join("root")] {
        let Ok(rd) = fs::read_dir(&container) else {
            continue;
        };
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if name.starts_with("office") {
                let sub = entry.path();
                if sub.join("WINWORD.EXE").is_file() || sub.join("EXCEL.EXE").is_file() {
                    return true;
                }
            }
        }
    }
    false
}

fn detect_paid_incumbents_in_program_dirs(program_dirs: &[PathBuf]) -> PaidIncumbents {
    let mut inc = PaidIncumbents::default();

    for pf in program_dirs {
        if !inc.has_ms_office && has_office_binaries_under(&pf.join("Microsoft Office")) {
            inc.has_ms_office = true;
        }

        if (!inc.has_adobe_photoshop || !inc.has_adobe_acrobat)
            && let Ok(rd) = fs::read_dir(pf.join("Adobe"))
        {
            for entry in rd.flatten() {
                let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
                let path = entry.path();
                if !inc.has_adobe_photoshop
                    && name.starts_with("adobe photoshop")
                    && path.join("Photoshop.exe").is_file()
                {
                    inc.has_adobe_photoshop = true;
                }
                if !inc.has_adobe_acrobat
                    && name.starts_with("acrobat")
                    && (path.join("Acrobat").join("Acrobat.exe").is_file()
                        || path.join("Acrobat.exe").is_file()
                        || path.join("Reader").join("AcroRd32.exe").is_file())
                {
                    inc.has_adobe_acrobat = true;
                }
            }
        }

        if !inc.has_winrar_or_7zip
            && (pf.join("WinRAR").join("WinRAR.exe").is_file()
                || pf.join("7-Zip").join("7zFM.exe").is_file())
        {
            inc.has_winrar_or_7zip = true;
        }

        if !inc.has_visual_studio {
            let vs_root = pf.join("Microsoft Visual Studio");
            for year in ["2022", "2026", "18"] {
                let Ok(rd) = fs::read_dir(vs_root.join(year)) else {
                    continue;
                };
                for entry in rd.flatten() {
                    if entry
                        .path()
                        .join("Common7")
                        .join("IDE")
                        .join("devenv.exe")
                        .is_file()
                    {
                        inc.has_visual_studio = true;
                        break;
                    }
                }
                if inc.has_visual_studio {
                    break;
                }
            }
        }
    }

    inc
}

/// Fast (`< 15 ms`), read-only, non-elevated detector for common commercial/incumbent Windows
/// applications via `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths` and standard
/// `%ProgramFiles%` / `%ProgramFiles(x86)%` locations.
pub fn detect_paid_incumbents() -> PaidIncumbents {
    let program_dirs = collect_standard_program_files_dirs();
    let mut inc = detect_paid_incumbents_in_program_dirs(&program_dirs);

    if !inc.has_ms_office
        && (app_paths_entry_present("WINWORD.EXE") || app_paths_entry_present("EXCEL.EXE"))
    {
        inc.has_ms_office = true;
    }
    if !inc.has_adobe_photoshop && app_paths_entry_present("Photoshop.exe") {
        inc.has_adobe_photoshop = true;
    }
    if !inc.has_adobe_acrobat && app_paths_entry_present("Acrobat.exe") {
        inc.has_adobe_acrobat = true;
    }
    if !inc.has_winrar_or_7zip
        && (app_paths_entry_present("WinRAR.exe") || app_paths_entry_present("7zFM.exe"))
    {
        inc.has_winrar_or_7zip = true;
    }

    inc
}

/// Returns total estimated disk footprint (MiB) of a pack's default selection.
pub fn pack_default_mb(pack: SuitePack) -> u32 {
    SUITE_CATALOG
        .iter()
        .filter(|app| app.pack == pack && app.default_in_pack)
        .fold(0u32, |acc, app| acc.saturating_add(app.est_mb))
}

/// Computes deduplicated approximate disk footprint (in MiB) for the given selected app IDs.
/// Unknown IDs are ignored safely.
pub fn estimate_total_mb(selected_ids: &[&str]) -> u32 {
    let mut seen = HashSet::new();
    let mut total = 0u32;
    for &id in selected_ids {
        if seen.insert(id)
            && let Some(app) = find_app_by_id(id)
        {
            total = total.saturating_add(app.est_mb);
        }
    }
    total
}

/// Formats an estimated MiB footprint cleanly as MiB or GiB for RU/EN UI badges.
pub fn format_est_size(mb: u32, russian: bool) -> String {
    if mb >= 1024 {
        let gb = f64::from(mb) / 1024.0;
        if russian {
            format!("~{gb:.1} ГБ")
        } else {
            format!("~{gb:.1} GB")
        }
    } else if russian {
        format!("~{mb} МБ")
    } else {
        format!("~{mb} MB")
    }
}

/// Toggles `app_id` inside `selected`, cleanly enforcing `exclusive_group` mutual exclusion
/// (radio-button semantics) when selecting an app that belongs to an exclusive group.
/// Unknown `app_id` values are ignored fail-closed.
pub fn toggle_selection_with_radio(selected: &mut HashSet<&'static str>, app_id: &'static str) {
    let Some(app) = find_app_by_id(app_id) else {
        return;
    };
    if selected.contains(app.id) {
        selected.remove(app.id);
        return;
    }
    if let Some(group) = app.exclusive_group {
        for peer in SUITE_CATALOG {
            if peer.exclusive_group == Some(group) {
                selected.remove(peer.id);
            }
        }
    }
    selected.insert(app.id);
}

/// Enables (`enable == true`) a pack's `default_in_pack` apps (respecting `exclusive_group`),
/// or clears (`enable == false`) all apps belonging to `pack` from `selected`.
pub fn toggle_pack_defaults(selected: &mut HashSet<&'static str>, pack: SuitePack, enable: bool) {
    if enable {
        for app in SUITE_CATALOG {
            if app.pack == pack && app.default_in_pack {
                if let Some(group) = app.exclusive_group {
                    for peer in SUITE_CATALOG {
                        if peer.exclusive_group == Some(group) {
                            selected.remove(peer.id);
                        }
                    }
                }
                selected.insert(app.id);
            }
        }
    } else {
        for app in SUITE_CATALOG {
            if app.pack == pack {
                selected.remove(app.id);
            }
        }
    }
}

/// Word-boundary-safe matcher for registry DisplayName/KeyName lookups (prevents short tokens
/// like `"zed"`, `"git"`, `"uv"`, `"fd"`, or `"mpv"` from false-matching unrelated names).
fn token_matches(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    if needle.len() > 3 {
        return haystack.contains(needle);
    }
    let bytes = haystack.as_bytes();
    let nlen = needle.len();
    let mut start = 0usize;
    while let Some(rel) = haystack[start..].find(needle) {
        let idx = start + rel;
        let before_ok = idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric();
        let after_idx = idx + nlen;
        let after_ok = after_idx >= bytes.len() || !bytes[after_idx].is_ascii_alphanumeric();
        if before_ok && after_ok {
            return true;
        }
        start = idx + 1;
        if start >= haystack.len() {
            break;
        }
    }
    false
}

/// Extra lowercase registry display/key hints for accurate installed-app detection in `rustwin-hub`.
pub fn app_match_hints(app: &SuiteApp) -> &'static [&'static str] {
    match app.id {
        "git" => &["git"],
        "gh" => &["github cli"],
        "windows_terminal" => &["windows terminal"],
        "pwsh" => &["powershell 7", "powershell"],
        "vscode" => &["visual studio code"],
        "vscodium" => &["vscodium"],
        "zed" => &["zed"],
        "uv" => &["uv"],
        "rustup" => &["rustup"],
        "nodejs_lts" => &["node.js"],
        "fnm" => &["fnm"],
        "devtoys" => &["devtoys"],
        "ripgrep" => &["ripgrep"],
        "fd" => &["fd"],
        "notepadpp" => &["notepad++"],
        "vs2022_bt" => &["visual studio build tools 2022"],
        "vs2022_community" => &["visual studio community 2022"],
        "vs2026_community" => &["visual studio community 2026"],
        "jetbrains_toolbox" => &["jetbrains toolbox"],
        "cmake" => &["cmake"],
        "ninja" => &["ninja"],
        "llvm" => &["llvm"],
        "dotnet10_sdk" => &["microsoft .net sdk 10", ".net sdk 10"],
        "podman_desktop" => &["podman desktop"],
        "docker_desktop" => &["docker desktop"],
        "dbeaver" => &["dbeaver"],
        "bruno" => &["bruno"],
        "winmerge" => &["winmerge"],
        "onlyoffice" => &["onlyoffice"],
        "libreoffice" => &["libreoffice"],
        "sumatrapdf" => &["sumatrapdf"],
        "pdf24" => &["pdf24"],
        "pdfgear" => &["pdfgear"],
        "pdfarranger" => &["pdfarranger", "pdf arranger"],
        "xournalpp" => &["xournal++"],
        "obsidian" => &["obsidian"],
        "joplin" => &["joplin"],
        "logseq" => &["logseq"],
        "betterbird" => &["betterbird"],
        "everything" => &["everything"],
        "crow_translate" => &["crow translate"],
        "typst" => &["typst"],
        "calibre" => &["calibre"],
        "gimp3" => &["gimp 3", "gimp"],
        "krita" => &["krita"],
        "paintdotnet" => &["paint.net"],
        "photocraft" => &["photocraft"],
        "rapidraw" => &["rapidraw"],
        "darktable" => &["darktable"],
        "inkscape" => &["inkscape"],
        "blender" => &["blender"],
        "kdenlive" => &["kdenlive"],
        "losslesscut" => &["losslesscut"],
        "handbrake" => &["handbrake"],
        "obs" => &["obs studio"],
        "tenacity" => &["tenacity"],
        "ffmpeg" => &["ffmpeg"],
        "mpv" => &["mpv"],
        "vlc" => &["vlc media player", "vlc"],
        "imageglass" => &["imageglass"],
        "steam" => &["steam"],
        "heroic" => &["heroic games launcher", "heroic"],
        "playnite" => &["playnite"],
        "discord" => &["discord"],
        "vesktop" => &["vesktop"],
        "afterburner" => &["msi afterburner", "afterburner"],
        "rtss" => &["rivatuner statistics server", "rtss"],
        "fancontrol" => &["fancontrol", "fan control"],
        "hwinfo" => &["hwinfo"],
        "sunshine" => &["sunshine"],
        "moonlight" => &["moonlight"],
        "rufus" => &["rufus"],
        "ventoy" => &["ventoy"],
        "sdi_origin" => &["snappy driver"],
        "nanazip" => &["nanazip"],
        "sevenzip" => &["7-zip"],
        "localsend" => &["localsend"],
        "keepassxc" => &["keepassxc"],
        "bitwarden" => &["bitwarden"],
        "veracrypt" => &["veracrypt"],
        "wireguard" => &["wireguard"],
        "protonvpn" => &["proton vpn", "protonvpn"],
        "brave" => &["brave"],
        "librewolf" => &["librewolf"],
        "firefox" => &["mozilla firefox", "firefox"],
        "qbittorrent" => &["qbittorrent"],
        "unigetui" => &["unigetui", "wingetui"],
        "simplewall" => &["simplewall"],
        "krokiet" => &["krokiet"],
        "handy" => &["handy"],
        "windirstat" => &["windirstat"],
        _ => &[],
    }
}

/// Checks whether a Windows Uninstall registry entry (`display_name`, `key_name`) matches `app`.
pub fn matches_installed_entry(app: &SuiteApp, display_name: &str, key_name: &str) -> bool {
    let disp = display_name.to_ascii_lowercase();
    let key = key_name.to_ascii_lowercase();
    let name_low = app.name.to_ascii_lowercase();
    if token_matches(&disp, &name_low) || token_matches(&key, &name_low) {
        return true;
    }
    app_match_hints(app).iter().any(|hint| {
        let h = hint.to_ascii_lowercase();
        token_matches(&disp, &h) || token_matches(&key, &h)
    })
}

/// Known CLI / MSIX executable filenames for curated `SUITE_CATALOG` apps that often lack
/// traditional Win32 Uninstall registry entries (portable CLI tools, Cargo/uv binaries, MSIX apps).
const CATALOG_CLI_BINARIES: &[(&str, &[&str])] = &[
    ("windows_terminal", &["wt.exe"]),
    ("uv", &["uv.exe"]),
    ("ripgrep", &["rg.exe"]),
    ("fd", &["fd.exe"]),
    ("typst", &["typst.exe"]),
    ("ffmpeg", &["ffmpeg.exe"]),
    ("rustup", &["rustup.exe"]),
    ("git", &["git.exe"]),
    ("gh", &["gh.exe"]),
    ("pwsh", &["pwsh.exe"]),
    ("nanazip", &["NanaZip.exe", "NanaZipC.exe"]),
    ("everything", &["Everything.exe"]),
    ("nodejs_lts", &["node.exe"]),
    ("fnm", &["fnm.exe"]),
    ("cmake", &["cmake.exe"]),
    ("ninja", &["ninja.exe"]),
    ("llvm", &["clang.exe"]),
    ("docker_desktop", &["docker.exe"]),
    ("podman_desktop", &["podman.exe"]),
    ("vscode", &["code.cmd", "Code.exe"]),
    ("vscodium", &["codium.cmd", "VSCodium.exe"]),
    ("zed", &["zed.exe"]),
    ("sevenzip", &["7z.exe"]),
    ("mpv", &["mpv.exe"]),
    ("vlc", &["vlc.exe"]),
    ("devtoys", &["DevToys.exe", "DevToys.CLI.exe"]),
    ("notepadpp", &["notepad++.exe"]),
    ("sumatrapdf", &["SumatraPDF.exe"]),
    ("blender", &["blender.exe"]),
    ("inkscape", &["inkscape.exe"]),
    ("handbrake", &["HandBrake.exe", "HandBrakeCLI.exe"]),
    ("keepassxc", &["KeePassXC.exe", "keepassxc-cli.exe"]),
    ("wireguard", &["wireguard.exe"]),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BinaryDirKind {
    Standard,
    WindowsApps,
    WingetLinks,
}

fn is_local_drive_dir(p: &Path) -> bool {
    if !p.is_absolute() {
        return false;
    }
    let Some(Component::Prefix(pref)) = p.components().next() else {
        return false;
    };
    !matches!(
        pref.kind(),
        Prefix::UNC(_, _) | Prefix::VerbatimUNC(_, _) | Prefix::DeviceNS(_)
    )
}

fn is_regular_non_reparse_file(p: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(p) else {
        return false;
    };
    meta.is_file()
        && !meta.file_type().is_symlink()
        && (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) == 0
}

fn is_valid_winget_package_link(cand: &Path, packages_root: Option<&Path>) -> bool {
    if is_regular_non_reparse_file(cand) {
        return true;
    }
    let Some(pkg_root) = packages_root else {
        return false;
    };
    let Ok(canon_cand) = fs::canonicalize(cand) else {
        return false;
    };
    let Ok(canon_root) = fs::canonicalize(pkg_root) else {
        return false;
    };
    let cand_s = canon_cand
        .to_string_lossy()
        .trim_start_matches(r"\\?\")
        .to_ascii_lowercase();
    let mut root_s = canon_root
        .to_string_lossy()
        .trim_start_matches(r"\\?\")
        .trim_end_matches('\\')
        .to_ascii_lowercase();
    root_s.push('\\');
    cand_s.starts_with(&root_s) && canon_cand.is_file()
}

fn collect_safe_cli_search_dirs() -> (Vec<(PathBuf, BinaryDirKind)>, Option<PathBuf>) {
    let mut out: Vec<(PathBuf, BinaryDirKind)> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    let mut push_dir = |dir: PathBuf, kind: BinaryDirKind| {
        if !is_local_drive_dir(&dir) || !dir.is_dir() || !has_no_reparse_in_chain(&dir) {
            return;
        }
        let key = dir
            .to_string_lossy()
            .trim_end_matches(['\\', '/'])
            .to_ascii_lowercase();
        if seen.insert(key) {
            out.push((dir, kind));
        }
    };

    let mut winget_packages_root = None;
    if let Some(local) = known_folder_path(&FOLDERID_LOCAL_APP_DATA) {
        push_dir(
            local.join("Microsoft").join("WindowsApps"),
            BinaryDirKind::WindowsApps,
        );
        push_dir(
            local.join("Microsoft").join("WinGet").join("Links"),
            BinaryDirKind::WingetLinks,
        );
        let pkgs = local.join("Microsoft").join("WinGet").join("Packages");
        if pkgs.is_dir() && has_no_reparse_in_chain(&pkgs) {
            winget_packages_root = Some(pkgs);
        }
    }

    let profile = crate::paths::user_profile_dir();
    push_dir(profile.join(".cargo").join("bin"), BinaryDirKind::Standard);
    push_dir(profile.join(".local").join("bin"), BinaryDirKind::Standard);

    if let Some(path_os) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_os) {
            if !dir.as_os_str().is_empty() {
                push_dir(dir, BinaryDirKind::Standard);
            }
        }
    }

    (out, winget_packages_root)
}

fn detect_installed_catalog_ids_in_dirs(
    registry_entries: &[(String, String)],
    search_dirs: &[(PathBuf, BinaryDirKind)],
    winget_packages_root: Option<&Path>,
) -> HashSet<&'static str> {
    let mut installed: HashSet<&'static str> = HashSet::new();

    // 1. Registry Uninstall DisplayName / KeyName matching.
    for app in SUITE_CATALOG {
        if registry_entries
            .iter()
            .any(|(disp, key)| matches_installed_entry(app, disp, key))
        {
            installed.insert(app.id);
        }
    }

    // 2. Single-pass non-reparse CLI / MSIX binary verification for remaining catalog apps.
    for &(app_id, bins) in CATALOG_CLI_BINARIES {
        if installed.contains(app_id) {
            continue;
        }
        let found = search_dirs.iter().any(|(dir, kind)| {
            bins.iter().any(|bin| {
                let cand = dir.join(bin);
                match kind {
                    BinaryDirKind::Standard => is_regular_non_reparse_file(&cand),
                    BinaryDirKind::WindowsApps => {
                        is_valid_app_exec_link(&cand) || is_regular_non_reparse_file(&cand)
                    }
                    BinaryDirKind::WingetLinks => {
                        is_valid_winget_package_link(&cand, winget_packages_root)
                    }
                }
            })
        });
        if found {
            installed.insert(app_id);
        }
    }

    installed
}

/// Detects installed `SUITE_CATALOG` app IDs by combining Windows Uninstall registry entries
/// (`(display_name, key_name)`) with a single fast non-reparse scan of standard CLI/MSIX binary
/// locations (`%LOCALAPPDATA%\Microsoft\WindowsApps`, `%LOCALAPPDATA%\Microsoft\WinGet\Links`,
/// `%USERPROFILE%\.cargo\bin`, `%USERPROFILE%\.local\bin`, and local `PATH` directories).
pub fn detect_installed_catalog_ids(
    registry_entries: &[(String, String)],
) -> HashSet<&'static str> {
    let (dirs, winget_pkgs) = collect_safe_cli_search_dirs();
    detect_installed_catalog_ids_in_dirs(registry_entries, &dirs, winget_pkgs.as_deref())
}

// ---------------------------------------------------------------------------
// Pending Packs Queue (`<data_dir>\pending-packs.txt`) — Fail-Closed
// ---------------------------------------------------------------------------

/// Default path for queued post-setup pack installations (`<data_dir>\pending-packs.txt`).
pub fn pending_packs_path() -> PathBuf {
    crate::data_dir().join("pending-packs.txt")
}

/// Atomically writes validated suite app IDs to `path`, rejecting ANY unknown ID fail-closed
/// before touching disk and refusing NTFS reparse points / junctions in the path chain.
pub fn write_pending_packs_to(path: &Path, ids: &[String]) -> Result<(), String> {
    let mut validated: Vec<&'static str> = Vec::with_capacity(ids.len());
    let mut seen: HashSet<&'static str> = HashSet::with_capacity(ids.len());
    for raw in ids {
        let trimmed = raw.trim();
        let Some(app) = find_app_by_id(trimmed) else {
            return Err(format!(
                "refusing to queue unknown suite app id: '{}'",
                trimmed.chars().take(64).collect::<String>()
            ));
        };
        if seen.insert(app.id) {
            validated.push(app.id);
        }
    }

    if !has_no_reparse_in_chain(path) {
        return Err(format!(
            "refusing to write pending packs through reparse point / junction: {}",
            path.display()
        ));
    }

    if validated.is_empty() {
        if path.exists() {
            fs::remove_file(path)
                .map_err(|e| format!("remove empty pending-packs file {}: {e}", path.display()))?;
        }
        return Ok(());
    }

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("create pending-packs dir {}: {e}", parent.display()))?;
        if !has_no_reparse_in_chain(parent) {
            return Err(format!(
                "refusing to write pending packs into reparse directory: {}",
                parent.display()
            ));
        }
    }

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("invalid pending-packs path: {}", path.display()))?;
    let tmp_path = path.with_file_name(format!("{file_name}.{}.tmp", std::process::id()));
    if !has_no_reparse_in_chain(&tmp_path) {
        return Err(format!(
            "refusing to write temp file through reparse point: {}",
            tmp_path.display()
        ));
    }

    let mut body = String::with_capacity(validated.len() * 16 + 32);
    for id in &validated {
        body.push_str(id);
        body.push('\n');
    }

    let write_res = (|| -> Result<(), String> {
        let mut f = File::create(&tmp_path)
            .map_err(|e| format!("create temp file {}: {e}", tmp_path.display()))?;
        f.write_all(body.as_bytes())
            .map_err(|e| format!("write temp file {}: {e}", tmp_path.display()))?;
        f.sync_all()
            .map_err(|e| format!("fsync temp file {}: {e}", tmp_path.display()))?;
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }

    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "atomic rename {} -> {} failed: {e}",
            tmp_path.display(),
            path.display()
        ));
    }

    Ok(())
}

/// Atomically writes validated suite app IDs to `pending_packs_path()` fail-closed.
pub fn write_pending_packs(ids: &[String]) -> Result<(), String> {
    write_pending_packs_to(&pending_packs_path(), ids)
}

/// Reads, validates against `SUITE_CATALOG` fail-closed (dropping unknown/tampered lines),
/// deduplicates, and removes `path` so queued packs are consumed once.
pub fn take_pending_packs_from(path: &Path) -> Vec<String> {
    if !path.is_file() || !has_no_reparse_in_chain(path) {
        return Vec::new();
    }
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let _ = fs::remove_file(path);

    let mut out = Vec::new();
    let mut seen: HashSet<&'static str> = HashSet::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(app) = find_app_by_id(trimmed)
            && seen.insert(app.id)
        {
            out.push(app.id.to_string());
        }
    }
    out
}

/// Reads and consumes `pending_packs_path()`, returning strictly allowlisted suite app IDs.
pub fn take_pending_packs() -> Vec<String> {
    take_pending_packs_from(&pending_packs_path())
}

// ---------------------------------------------------------------------------
// Safe WinGet Resolution & Journaled Execution
// ---------------------------------------------------------------------------

fn known_folder_path(rfid: &Guid) -> Option<PathBuf> {
    let mut ptr: *mut u16 = null_mut();
    // SAFETY: `SHGetKnownFolderPath` writes an allocated NUL-terminated UTF-16 string pointer.
    let hr = unsafe { SHGetKnownFolderPath(rfid, 0, 0, &raw mut ptr) };
    if ptr.is_null() {
        return None;
    }
    let path = if hr >= 0 {
        // SAFETY: `ptr` is non-null, valid, and NUL-terminated per Win32 KnownFolders contract.
        unsafe {
            let mut len = 0usize;
            while *ptr.add(len) != 0 && len < 32_768 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(ptr, len);
            let os = OsString::from_wide(slice);
            CoTaskMemFree(ptr.cast());
            Some(PathBuf::from(os))
        }
    } else {
        // SAFETY: `ptr` was allocated by the COM task allocator and must be freed even on error.
        unsafe {
            CoTaskMemFree(ptr.cast());
        }
        None
    };
    path.filter(|p| p.is_absolute())
}

/// Returns `true` strictly when `WIN32_FIND_DATAW` attributes & reparse tag describe a Windows
/// `IO_REPARSE_TAG_APPEXECLINK` (`0x8000_001B`) execution alias (rejecting regular PE files,
/// symlinks, or junctions planted in `WindowsApps`).
pub fn is_app_exec_link_find_data(attrs: u32, reparse_tag: u32) -> bool {
    (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 && reparse_tag == IO_REPARSE_TAG_APPEXECLINK
}

fn is_valid_app_exec_link(path: &Path) -> bool {
    let w = to_wide_nul(&path.to_string_lossy());
    // SAFETY: `Win32FindDataW` is a plain C POD struct safe to zero-initialize.
    let mut fd: Win32FindDataW = unsafe { zeroed() };
    // SAFETY: Null-terminated UTF-16 path and valid output struct pointer.
    let h = unsafe { FindFirstFileW(w.as_ptr(), &raw mut fd) };
    if h == 0 || h == INVALID_HANDLE_VALUE {
        return false;
    }
    let _guard = FindHandleGuard(h);
    is_app_exec_link_find_data(fd.dw_file_attributes, fd.dw_reserved0)
}

/// Resolves `winget.exe` strictly via `SHGetKnownFolderPath(FOLDERID_LocalAppData)` (never
/// trusting `%LOCALAPPDATA%` env vars), verifying zero reparse points in the ancestor chain
/// AND confirming `IO_REPARSE_TAG_APPEXECLINK` (`0x8000_001B`) on `WindowsApps\winget.exe`.
/// Falls back cleanly to Admin-owned `%ProgramFiles%\WindowsApps\Microsoft.DesktopAppInstaller_*`.
pub fn find_safe_winget_exe() -> Option<PathBuf> {
    if let Some(local) = known_folder_path(&FOLDERID_LOCAL_APP_DATA) {
        let parent = local.join("Microsoft").join("WindowsApps");
        let cand = parent.join("winget.exe");
        if cand.is_absolute()
            && parent.is_dir()
            && has_no_reparse_in_chain(&parent)
            && is_valid_app_exec_link(&cand)
        {
            return Some(cand);
        }
    }
    if let Some(pf) = known_folder_path(&FOLDERID_PROGRAM_FILES) {
        let wa = pf.join("WindowsApps");
        if wa.is_dir()
            && has_no_reparse_in_chain(&wa)
            && let Ok(rd) = fs::read_dir(&wa)
        {
            let mut candidates: Vec<PathBuf> = rd
                .flatten()
                .filter(|entry| {
                    entry
                        .file_name()
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .starts_with("microsoft.desktopappinstaller_")
                })
                .map(|entry| entry.path().join("winget.exe"))
                .collect();
            candidates.sort_by(|a, b| b.cmp(a));
            for cand in candidates {
                if cand.is_absolute() && has_no_reparse_in_chain(&cand) && cand.is_file() {
                    return Some(cand);
                }
            }
        }
    }
    None
}

/// Parses `winget --version` stdout (e.g. `"v1.3.2691"`, `"v1.9.25180"`, `"1.4.10173-preview"`)
/// into `(major, minor)`. Returns `None` on empty or malformed output.
pub fn parse_winget_version(raw: &str) -> Option<(u32, u32)> {
    let line = raw
        .trim_start_matches('\u{FEFF}')
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())?;
    let stripped = line
        .strip_prefix('v')
        .or_else(|| line.strip_prefix('V'))
        .unwrap_or(line);
    let mut parts = stripped.split('.');
    let major_s = parts.next()?;
    let minor_s = parts.next()?;
    if major_s.is_empty()
        || minor_s.is_empty()
        || !major_s.bytes().all(|b| b.is_ascii_digit())
        || !minor_s.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    if let Some(patch_s) = parts.next() {
        let patch_num = patch_s.split(['-', '+']).next().unwrap_or("");
        if patch_num.is_empty() || !patch_num.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
    }
    let major = major_s.parse::<u32>().ok()?;
    let minor = minor_s.parse::<u32>().ok()?;
    Some((major, minor))
}

fn cached_winget_version() -> Option<(u32, u32)> {
    static WINGET_VERSION: OnceLock<Option<(u32, u32)>> = OnceLock::new();
    *WINGET_VERSION.get_or_init(|| {
        let winget_exe = find_safe_winget_exe()?;
        let out = Command::new(&winget_exe)
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .arg("--version")
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        parse_winget_version(&stdout)
    })
}

fn winget_supports_disable_interactivity(version: Option<(u32, u32)>) -> bool {
    // `--disable-interactivity` was introduced in WinGet 1.4; omit it when WinGet is explicitly < 1.4.
    !matches!(version, Some(v) if v < (1, 4))
}

/// Structured outcome of a WinGet package installation attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WingetInstallOutcome {
    Installed,
    AlreadyInstalled,
    WingetUnavailable,
    Failed(String),
}

/// Classifies a `winget install` exit code and captured output into `WingetInstallOutcome`.
pub fn classify_winget_install_exit(
    exit_code: Option<i32>,
    stdout: &str,
    stderr: &str,
) -> WingetInstallOutcome {
    match exit_code {
        Some(0) => WingetInstallOutcome::Installed,
        Some(WINGET_EXIT_UPDATE_NOT_APPLICABLE | WINGET_EXIT_ALREADY_INSTALLED) => {
            WingetInstallOutcome::AlreadyInstalled
        }
        other => {
            let detail = if !stderr.trim().is_empty() {
                stderr.trim()
            } else {
                stdout
                    .lines()
                    .rev()
                    .find(|l| !l.trim().is_empty())
                    .map_or("winget exited with an error", str::trim)
            };
            let snippet: String = detail.chars().take(160).collect();
            match other {
                Some(code) => WingetInstallOutcome::Failed(format!(
                    "exit 0x{:08X}: {snippet}",
                    code as u32
                )),
                None => WingetInstallOutcome::Failed(format!("terminated: {snippet}")),
            }
        }
    }
}

fn verify_allowlisted_app(app: &SuiteApp) -> Option<&'static SuiteApp> {
    find_app_by_id(app.id).filter(|canonical| {
        canonical.winget_id == app.winget_id
            && canonical.winget_override_args == app.winget_override_args
    })
}

/// Installs an allowlisted `SUITE_CATALOG` app silently via WinGet, journaling the intent
/// fail-closed in `rustwin-journal.jsonl` before invoking `winget.exe`.
///
/// Intended to be called off the UI thread.
pub fn install_suite_app_winget(app: &SuiteApp) -> WingetInstallOutcome {
    let Some(canonical) = verify_allowlisted_app(app) else {
        return WingetInstallOutcome::Failed(
            "rejected: app is not in the curated SUITE_CATALOG allowlist".into(),
        );
    };
    let Some(winget_exe) = find_safe_winget_exe() else {
        return WingetInstallOutcome::WingetUnavailable;
    };

    if let Err(e) = journal::record_before_mutation(
        "suite_catalog",
        "winget_install",
        canonical.winget_id,
        "WINGET_PKG",
        VALUE_ABSENT,
        canonical.id,
    ) {
        return WingetInstallOutcome::Failed(format!("journal pre-commit failed: {e}"));
    }

    let mut args = vec![
        "install",
        "--id",
        canonical.winget_id,
        "--exact",
        "--source",
        "winget",
        "--silent",
    ];
    if winget_supports_disable_interactivity(cached_winget_version()) {
        args.push("--disable-interactivity");
    }
    args.extend([
        "--accept-source-agreements",
        "--accept-package-agreements",
    ]);

    let mut cmd = Command::new(&winget_exe);
    cmd.creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .args(&args);
    if let Some(override_args) = canonical.winget_override_args {
        cmd.args(["--override", override_args]);
    }

    let out = match cmd.output() {
        Ok(o) => o,
        Err(e) => return WingetInstallOutcome::Failed(format!("winget.exe spawn failed: {e}")),
    };

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    classify_winget_install_exit(out.status.code(), &stdout, &stderr)
}

/// Uninstalls an allowlisted `SUITE_CATALOG` app silently via WinGet, journaling fail-closed first.
///
/// Intended to be called off the UI thread (used by `rustwin-hub` Dream Suite uninstall button).
pub fn uninstall_suite_app_winget(app: &SuiteApp) -> Result<(), String> {
    let Some(canonical) = verify_allowlisted_app(app) else {
        return Err("rejected: app is not in the curated SUITE_CATALOG allowlist".into());
    };
    let Some(winget_exe) = find_safe_winget_exe() else {
        return Err("WinGet (App Installer) not found in WindowsApps".into());
    };

    journal::record_before_mutation(
        "suite_catalog",
        "winget_uninstall",
        canonical.winget_id,
        "WINGET_PKG",
        canonical.id,
        VALUE_ABSENT,
    )
    .map_err(|e| format!("journal pre-commit failed: {e}"))?;

    let mut args = vec![
        "uninstall",
        "--id",
        canonical.winget_id,
        "--exact",
        "--source",
        "winget",
        "--silent",
    ];
    if winget_supports_disable_interactivity(cached_winget_version()) {
        args.push("--disable-interactivity");
    }
    args.push("--accept-source-agreements");

    let out = Command::new(&winget_exe)
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .args(&args)
        .output()
        .map_err(|e| format!("winget.exe spawn failed: {e}"))?;

    if out.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let detail = if !stderr.trim().is_empty() {
            stderr.trim()
        } else {
            stdout
                .lines()
                .rev()
                .find(|l| !l.trim().is_empty())
                .map_or("winget uninstall failed", str::trim)
        };
        let snippet: String = detail.chars().take(160).collect();
        Err(format!("WinGet ({}): {snippet}", canonical.name))
    }
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    fn temp_pending_path(tag: &str) -> PathBuf {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir()
            .join(format!("rustwin-suite-test-{}-{seq}", std::process::id()))
            .join(format!("{tag}-pending-packs.txt"))
    }

    #[test]
    fn test1_catalog_ids_and_winget_ids_unique_ascii_zero_shell_meta() {
        assert!(SUITE_CATALOG.len() >= 85);
        let mut seen_ids = HashSet::new();
        let mut seen_winget = HashSet::new();

        for app in SUITE_CATALOG {
            assert!(!app.id.is_empty(), "empty app id");
            assert!(
                app.id
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
                "app id '{}' must be lowercase ASCII [a-z0-9_]",
                app.id
            );
            assert!(seen_ids.insert(app.id), "duplicate app id: {}", app.id);

            assert!(!app.winget_id.is_empty(), "empty winget_id for {}", app.id);
            assert!(app.winget_id.is_ascii(), "non-ASCII winget_id: {}", app.winget_id);
            assert!(
                app.winget_id.contains('.'),
                "winget_id '{}' must be Publisher.Package format",
                app.winget_id
            );
            assert!(
                app.winget_id.bytes().all(|b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+')
                }),
                "shell metacharacter or unsafe char in winget_id: {}",
                app.winget_id
            );
            assert!(
                seen_winget.insert(app.winget_id),
                "duplicate winget_id: {}",
                app.winget_id
            );

            assert!(!app.name.is_empty(), "empty name for {}", app.id);
            assert!(!app.license.is_empty(), "empty license for {}", app.id);
            assert!(app.est_mb > 0, "est_mb must be > 0 for {}", app.id);
            assert!(!app.replaces.is_empty(), "empty replaces for {}", app.id);
            assert!(!app.desc_ru.is_empty(), "empty desc_ru for {}", app.id);
            assert!(!app.desc_en.is_empty(), "empty desc_en for {}", app.id);
            assert_eq!(
                app.warn_ru.is_some(),
                app.warn_en.is_some(),
                "warn_ru / warn_en mismatch for {}",
                app.id
            );
            if let Some(group) = app.exclusive_group {
                assert!(
                    !group.is_empty()
                        && group
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
                    "invalid exclusive_group '{group}' on {}",
                    app.id
                );
            }
        }
    }

    #[test]
    fn test2_every_pack_has_four_plus_apps_and_clean_exclusive_defaults() {
        assert_eq!(SuitePack::all().len(), 6);
        let mut seen_pack_ids = HashSet::new();

        for &pack in SuitePack::all() {
            assert!(seen_pack_ids.insert(pack.id()), "duplicate pack id: {}", pack.id());
            assert_eq!(SuitePack::parse(pack.id()), Some(pack));
            assert!(!pack.title_ru().is_empty());
            assert!(!pack.title_en().is_empty());
            assert!(!pack.subtitle_ru().is_empty());
            assert!(!pack.subtitle_en().is_empty());

            let apps: Vec<&SuiteApp> = apps_in_pack(pack).collect();
            assert!(
                apps.len() >= 4,
                "pack {:?} has only {} apps (expected >= 4)",
                pack,
                apps.len()
            );

            let defaults = pack_default_ids(pack);
            assert!(
                !defaults.is_empty(),
                "pack {:?} must have at least 1 default_in_pack == true",
                pack
            );

            // ZERO duplicate exclusive_group defaults within the same pack!
            let mut default_groups: HashSet<&str> = HashSet::new();
            for app in apps.iter().filter(|a| a.default_in_pack) {
                if let Some(group) = app.exclusive_group {
                    assert!(
                        default_groups.insert(group),
                        "pack {:?} has duplicate default_in_pack in exclusive_group '{group}' (app '{}')",
                        pack,
                        app.id
                    );
                }
            }
        }

        // Also ensure every exclusive_group has >= 2 members and <= 1 default globally.
        let mut group_counts: HashMap<&str, (usize, usize)> = HashMap::new();
        for app in SUITE_CATALOG {
            if let Some(group) = app.exclusive_group {
                let entry = group_counts.entry(group).or_insert((0, 0));
                entry.0 += 1;
                if app.default_in_pack {
                    entry.1 += 1;
                }
            }
        }
        for (group, (members, defaults)) in group_counts {
            assert!(
                members >= 2,
                "exclusive_group '{group}' has only {members} member(s)"
            );
            assert!(
                defaults <= 1,
                "exclusive_group '{group}' has {defaults} global defaults (expected <= 1)"
            );
        }
    }

    #[test]
    fn test3_toggle_selection_with_radio_enforces_mutual_exclusion() {
        let mut sel: HashSet<&'static str> = HashSet::new();

        // Office radio group: onlyoffice <-> libreoffice
        toggle_selection_with_radio(&mut sel, "onlyoffice");
        assert!(sel.contains("onlyoffice"));
        assert!(!sel.contains("libreoffice"));

        toggle_selection_with_radio(&mut sel, "libreoffice");
        assert!(!sel.contains("onlyoffice"));
        assert!(sel.contains("libreoffice"));

        toggle_selection_with_radio(&mut sel, "onlyoffice");
        assert!(sel.contains("onlyoffice"));
        assert!(!sel.contains("libreoffice"));

        // Re-toggling an active radio item deselects it cleanly
        toggle_selection_with_radio(&mut sel, "onlyoffice");
        assert!(!sel.contains("onlyoffice"));
        assert!(!sel.contains("libreoffice"));

        // Code editor radio group: vscode <-> vscodium
        toggle_selection_with_radio(&mut sel, "vscode");
        assert!(sel.contains("vscode"));
        assert!(!sel.contains("vscodium"));

        toggle_selection_with_radio(&mut sel, "vscodium");
        assert!(!sel.contains("vscode"));
        assert!(sel.contains("vscodium"));

        toggle_selection_with_radio(&mut sel, "vscode");
        assert!(sel.contains("vscode"));
        assert!(!sel.contains("vscodium"));

        // Unknown IDs fail closed and never enter `selected`
        toggle_selection_with_radio(&mut sel, "unknown_malicious_pkg");
        assert!(!sel.contains("unknown_malicious_pkg"));
        assert_eq!(sel.len(), 1);
    }

    #[test]
    fn test4_pending_packs_roundtrip_and_rejects_unknown_ids_fail_closed() {
        assert!(pending_packs_path().ends_with("pending-packs.txt"));

        // Public `write_pending_packs` rejects unknown IDs fail-closed BEFORE touching disk.
        let err = write_pending_packs(&["git".into(), "Evil.NotInCatalog".into()]).unwrap_err();
        assert!(err.contains("unknown suite app id"));

        // Isolated round-trip test using production `write_pending_packs_to` / `take_pending_packs_from`.
        let p = temp_pending_path("roundtrip");
        let dir = p.parent().unwrap().to_path_buf();

        // Unknown ID rejected -> file NOT created
        assert!(write_pending_packs_to(&p, &["vscode".into(), "bad_id".into()]).is_err());
        assert!(!p.exists());

        // Valid IDs deduplicated & written atomically
        write_pending_packs_to(
            &p,
            &["git".into(), "vscode".into(), "git".into(), "onlyoffice".into()],
        )
        .expect("valid pending packs should write");
        assert!(p.is_file());

        // Consuming once returns deduplicated valid IDs and deletes file
        let taken = take_pending_packs_from(&p);
        assert_eq!(taken, vec!["git", "vscode", "onlyoffice"]);
        assert!(!p.exists());
        assert!(take_pending_packs_from(&p).is_empty());

        // Tampered on-disk file with injected unknown IDs & shell commands -> dropped fail-closed!
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            &p,
            "# comment\ngit\nEvil.Malware && calc.exe\n   \nunknown_slug\nsumatrapdf\ngit\n",
        )
        .unwrap();
        let filtered = take_pending_packs_from(&p);
        assert_eq!(filtered, vec!["git", "sumatrapdf"]);
        assert!(!p.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn winget_exit_classification_and_allowlist_and_app_exec_link_guards() {
        assert_eq!(std::mem::size_of::<Win32FindDataW>(), 592);

        // WinGet exit codes
        assert_eq!(
            classify_winget_install_exit(Some(0), "", ""),
            WingetInstallOutcome::Installed
        );
        assert_eq!(WINGET_EXIT_UPDATE_NOT_APPLICABLE, -1_978_335_189);
        assert_eq!(WINGET_EXIT_ALREADY_INSTALLED, -1_978_335_135);
        assert_eq!(
            classify_winget_install_exit(Some(-1_978_335_189), "No applicable upgrade", ""),
            WingetInstallOutcome::AlreadyInstalled
        );
        assert_eq!(
            classify_winget_install_exit(Some(-1_978_335_135), "Already installed", ""),
            WingetInstallOutcome::AlreadyInstalled
        );
        assert!(matches!(
            classify_winget_install_exit(Some(1), "", "network timeout"),
            WingetInstallOutcome::Failed(ref m) if m.contains("network timeout")
        ));

        // Forged SuiteApp rejected fail-closed before invoking winget or journal
        let forged = SuiteApp {
            id: "git",
            winget_id: "Evil.Payload",
            winget_override_args: None,
            name: "Forged",
            pack: SuitePack::CodingLite,
            license: "MIT",
            est_mb: 1,
            exclusive_group: None,
            replaces: "none",
            desc_ru: "x",
            desc_en: "x",
            warn_ru: None,
            warn_en: None,
            recommendation: 1,
            default_in_pack: false,
        };
        assert!(matches!(
            install_suite_app_winget(&forged),
            WingetInstallOutcome::Failed(ref m) if m.contains("allowlist")
        ));

        // AppExecLink verification rejects regular PE files, symlinks, and junctions
        assert!(is_app_exec_link_find_data(
            FILE_ATTRIBUTE_REPARSE_POINT | 0x20,
            IO_REPARSE_TAG_APPEXECLINK
        ));
        assert!(!is_app_exec_link_find_data(0x20, 0));
        assert!(!is_app_exec_link_find_data(0x20, IO_REPARSE_TAG_APPEXECLINK));
        assert!(!is_app_exec_link_find_data(
            FILE_ATTRIBUTE_REPARSE_POINT,
            0xA000_000C
        ));
        assert!(!is_app_exec_link_find_data(
            FILE_ATTRIBUTE_REPARSE_POINT,
            0xA000_0003
        ));
    }

    #[test]
    fn estimate_total_mb_and_installed_matching_boundaries() {
        let git = find_app_by_id("git").unwrap();
        let sumatra = find_app_by_id("sumatrapdf").unwrap();
        assert_eq!(
            estimate_total_mb(&["git", "sumatrapdf", "git", "nonexistent"]),
            git.est_mb + sumatra.est_mb
        );

        let bt = find_app_by_id("vs2022_bt").unwrap();
        assert!(
            bt.winget_override_args
                .is_some_and(|a| a.contains("Microsoft.VisualStudio.Workload.VCTools"))
        );

        let zed = find_app_by_id("zed").unwrap();
        assert!(!matches_installed_entry(
            zed,
            "Customized Audio Suite",
            "CustomizedTool"
        ));
        assert!(matches_installed_entry(zed, "Zed", "Zed"));
        assert!(matches_installed_entry(zed, "Zed 0.180.0", "Zed"));

        let fd = find_app_by_id("fd").unwrap();
        assert!(!matches_installed_entry(fd, "SumatraPDF", "SumatraPDF"));
        assert!(matches_installed_entry(fd, "fd 10.2.0", "fd-find"));
    }

    #[test]
    fn parse_winget_version_and_interactivity_flag_gate() {
        assert_eq!(parse_winget_version("v1.3.2691"), Some((1, 3)));
        assert_eq!(parse_winget_version("v1.4.10173\r\n"), Some((1, 4)));
        assert_eq!(parse_winget_version("v1.9.25180"), Some((1, 9)));
        assert_eq!(parse_winget_version("V1.10.340-preview"), Some((1, 10)));
        assert_eq!(parse_winget_version("1.4"), Some((1, 4)));
        assert_eq!(parse_winget_version("garbage"), None);
        assert_eq!(parse_winget_version(""), None);
        assert_eq!(parse_winget_version("v1.bad.0"), None);
        assert_eq!(parse_winget_version("v1.4.garbage"), None);

        assert!(!winget_supports_disable_interactivity(Some((1, 3))));
        assert!(!winget_supports_disable_interactivity(Some((0, 9))));
        assert!(winget_supports_disable_interactivity(Some((1, 4))));
        assert!(winget_supports_disable_interactivity(Some((1, 9))));
        assert!(winget_supports_disable_interactivity(None));

        let nanazip = find_app_by_id("nanazip").unwrap();
        assert!(nanazip.desc_en.contains("Windows 10/11"));
        assert!(nanazip.desc_ru.contains("Windows 10/11"));
    }

    #[test]
    fn detect_installed_catalog_ids_combines_registry_and_cli_binaries_safely() {
        // Every CLI mapping entry must reference a real catalog ID.
        for &(app_id, bins) in CATALOG_CLI_BINARIES {
            assert!(
                find_app_by_id(app_id).is_some(),
                "CATALOG_CLI_BINARIES references unknown app id '{app_id}'"
            );
            assert!(!bins.is_empty(), "empty binaries list for '{app_id}'");
        }

        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "rustwin-suite-cli-detect-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp cli dir");

        for name in ["uv.exe", "rg.exe", "fd.exe", "typst.exe", "wt.exe"] {
            fs::write(dir.join(name), b"MZ").expect("write stub bin");
        }

        let reg = vec![("Mozilla Firefox (x64)".to_string(), "Mozilla Firefox".to_string())];
        let detected = detect_installed_catalog_ids_in_dirs(
            &reg,
            &[(dir.clone(), BinaryDirKind::Standard)],
            None,
        );
        assert!(detected.contains("firefox"));
        assert!(detected.contains("uv"));
        assert!(detected.contains("ripgrep"));
        assert!(detected.contains("fd"));
        assert!(detected.contains("typst"));
        assert!(detected.contains("windows_terminal"));
        assert!(!detected.contains("blender"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn replaces_localized_translates_descriptive_english_labels_to_russian() {
        for app in SUITE_CATALOG {
            assert_eq!(app.replaces_localized(false), app.replaces);
            assert!(
                !app.replaces_localized(true).is_empty(),
                "empty Russian replaces label for {}",
                app.id
            );
        }

        let git = find_app_by_id("git").unwrap();
        assert_eq!(git.replaces_localized(false), "Manual backups / SVN");
        assert_eq!(git.replaces_localized(true), "Ручные бэкапы / SVN");

        let zed = find_app_by_id("zed").unwrap();
        assert_eq!(zed.replaces_localized(true), "Тяжёлые Electron-редакторы");

        let handy = find_app_by_id("handy").unwrap();
        assert_eq!(handy.replaces_localized(true), "Облачная диктовка");

        let everything = find_app_by_id("everything").unwrap();
        assert_eq!(everything.replaces_localized(true), "Индексация поиска Windows");

        // Brand proper names stay clean in both locales.
        let gimp = find_app_by_id("gimp3").unwrap();
        assert_eq!(gimp.replaces_localized(true), "Adobe Photoshop");
    }

    #[test]
    fn all_91_apps_have_valid_recommendations_plain_descriptions_and_cmake_is_optional_2_of_5() {
        assert_eq!(SUITE_CATALOG.len(), 91);

        let mut seen_ratings = [0usize; 6];
        for app in SUITE_CATALOG {
            assert!(
                (1..=5).contains(&app.recommendation),
                "app '{}' has out-of-range recommendation {}",
                app.id,
                app.recommendation
            );
            seen_ratings[app.recommendation as usize] += 1;
            assert!(!app.desc_ru.trim().is_empty(), "empty desc_ru on {}", app.id);
            assert!(!app.desc_en.trim().is_empty(), "empty desc_en on {}", app.id);
            assert!(!app.recommendation_label(true).is_empty());
            assert!(!app.recommendation_label(false).is_empty());
        }

        // Every rating bucket 1..=5 is used honestly across the catalog.
        for (score, &count) in seen_ratings.iter().enumerate().skip(1) {
            assert!(
                count > 0,
                "expected at least one app with recommendation {score}/5"
            );
        }

        // Verify all 5 localized recommendation labels.
        let git = find_app_by_id("git").unwrap();
        assert_eq!(git.recommendation, 5);
        assert_eq!(git.recommendation_label(true), "5/5 База");
        assert_eq!(git.recommendation_label(false), "5/5 Essential");

        let vscode = find_app_by_id("vscode").unwrap();
        assert_eq!(vscode.recommendation, 4);
        assert_eq!(vscode.recommendation_label(true), "4/5 Советуем");
        assert_eq!(vscode.recommendation_label(false), "4/5 Recommended");

        let zed = find_app_by_id("zed").unwrap();
        assert_eq!(zed.recommendation, 3);
        assert_eq!(zed.recommendation_label(true), "3/5 Полезно");
        assert_eq!(zed.recommendation_label(false), "3/5 Useful");

        let cmake = find_app_by_id("cmake").unwrap();
        assert_eq!(cmake.recommendation, 2);
        assert!(!cmake.default_in_pack);
        assert_eq!(cmake.recommendation_label(true), "2/5 По задаче");
        assert_eq!(cmake.recommendation_label(false), "2/5 Situational");
        assert!(cmake.desc_ru.contains("rustwin build"));
        assert!(cmake.desc_en.contains("rustwin build"));

        let typst = find_app_by_id("typst").unwrap();
        assert_eq!(typst.recommendation, 1);
        assert_eq!(typst.recommendation_label(true), "1/5 Профи");
        assert_eq!(typst.recommendation_label(false), "1/5 Niche");
    }

    #[test]
    fn incumbent_advice_and_smart_pack_defaults_respect_paid_incumbents() {
        let onlyoffice = find_app_by_id("onlyoffice").unwrap();
        let libreoffice = find_app_by_id("libreoffice").unwrap();
        let gimp3 = find_app_by_id("gimp3").unwrap();
        let krita = find_app_by_id("krita").unwrap();
        let paintdotnet = find_app_by_id("paintdotnet").unwrap();
        let photocraft = find_app_by_id("photocraft").unwrap();
        let sumatrapdf = find_app_by_id("sumatrapdf").unwrap();
        let pdf24 = find_app_by_id("pdf24").unwrap();
        let nanazip = find_app_by_id("nanazip").unwrap();
        let vs2022 = find_app_by_id("vs2022_community").unwrap();
        let vs2026 = find_app_by_id("vs2026_community").unwrap();
        let git = find_app_by_id("git").unwrap();

        // 1. Clean machine (no commercial incumbents detected)
        let clean = PaidIncumbents::default();
        assert_eq!(
            onlyoffice.incumbent_advice(&clean),
            IncumbentAdvice::RecommendedDefault {
                missing: "Microsoft Office"
            }
        );
        assert_eq!(libreoffice.incumbent_advice(&clean), IncumbentAdvice::None);
        assert_eq!(
            gimp3.incumbent_advice(&clean),
            IncumbentAdvice::RecommendedDefault {
                missing: "Adobe Photoshop"
            }
        );
        assert_eq!(krita.incumbent_advice(&clean), IncumbentAdvice::None);
        assert_eq!(paintdotnet.incumbent_advice(&clean), IncumbentAdvice::None);
        assert_eq!(photocraft.incumbent_advice(&clean), IncumbentAdvice::None);
        assert_eq!(
            sumatrapdf.incumbent_advice(&clean),
            IncumbentAdvice::RecommendedDefault {
                missing: "Adobe Acrobat"
            }
        );
        assert_eq!(pdf24.incumbent_advice(&clean), IncumbentAdvice::None);
        assert_eq!(
            nanazip.incumbent_advice(&clean),
            IncumbentAdvice::RecommendedDefault {
                missing: "WinRAR / 7-Zip"
            }
        );
        assert_eq!(vs2022.incumbent_advice(&clean), IncumbentAdvice::None);
        assert_eq!(vs2026.incumbent_advice(&clean), IncumbentAdvice::None);
        assert_eq!(git.incumbent_advice(&clean), IncumbentAdvice::None);

        let clean_office = smart_pack_defaults(SuitePack::Office, &clean);
        assert_eq!(clean_office, smart_default_ids_for_pack(SuitePack::Office, &clean));
        assert!(
            clean_office.contains(&"onlyoffice"),
            "ONLYOFFICE must be auto-selected when MS Office is absent"
        );
        assert!(clean_office.contains(&"sumatrapdf"));
        assert!(clean_office.contains(&"pdf24"));

        let clean_creative = smart_pack_defaults(SuitePack::Creative, &clean);
        assert!(clean_creative.contains(&"gimp3"));
        assert!(clean_creative.contains(&"krita"));

        let clean_privacy = smart_pack_defaults(SuitePack::PrivacyBase, &clean);
        assert!(clean_privacy.contains(&"nanazip"));

        // 2. Machine WITH Microsoft Office -> ONLYOFFICE is NOT auto-selected & shows OptionalMigration
        let with_office = PaidIncumbents {
            has_ms_office: true,
            ..PaidIncumbents::default()
        };
        assert_eq!(
            onlyoffice.incumbent_advice(&with_office),
            IncumbentAdvice::OptionalMigration {
                incumbent: "Microsoft Office"
            }
        );
        assert_eq!(
            libreoffice.incumbent_advice(&with_office),
            IncumbentAdvice::OptionalMigration {
                incumbent: "Microsoft Office"
            }
        );
        let office_with_ms = smart_pack_defaults(SuitePack::Office, &with_office);
        assert!(
            !office_with_ms.contains(&"onlyoffice"),
            "ONLYOFFICE must NOT be auto-selected when MS Office is already installed"
        );
        assert!(office_with_ms.contains(&"sumatrapdf"));
        assert!(office_with_ms.contains(&"everything"));

        // 3. Machine WITH all incumbents detected
        let all_paid = PaidIncumbents {
            has_ms_office: true,
            has_adobe_photoshop: true,
            has_adobe_acrobat: true,
            has_winrar_or_7zip: true,
            has_visual_studio: true,
        };
        assert_eq!(
            gimp3.incumbent_advice(&all_paid),
            IncumbentAdvice::OptionalMigration {
                incumbent: "Adobe Photoshop"
            }
        );
        assert_eq!(
            krita.incumbent_advice(&all_paid),
            IncumbentAdvice::OptionalMigration {
                incumbent: "Adobe Photoshop"
            }
        );
        assert_eq!(
            paintdotnet.incumbent_advice(&all_paid),
            IncumbentAdvice::OptionalMigration {
                incumbent: "Adobe Photoshop"
            }
        );
        assert_eq!(
            photocraft.incumbent_advice(&all_paid),
            IncumbentAdvice::OptionalMigration {
                incumbent: "Adobe Photoshop"
            }
        );
        assert_eq!(
            sumatrapdf.incumbent_advice(&all_paid),
            IncumbentAdvice::OptionalMigration {
                incumbent: "Adobe Acrobat"
            }
        );
        assert_eq!(
            pdf24.incumbent_advice(&all_paid),
            IncumbentAdvice::OptionalMigration {
                incumbent: "Adobe Acrobat"
            }
        );
        assert_eq!(
            nanazip.incumbent_advice(&all_paid),
            IncumbentAdvice::OptionalMigration {
                incumbent: "WinRAR / 7-Zip"
            }
        );
        assert_eq!(
            vs2022.incumbent_advice(&all_paid),
            IncumbentAdvice::OptionalMigration {
                incumbent: "Visual Studio"
            }
        );
        assert_eq!(
            vs2026.incumbent_advice(&all_paid),
            IncumbentAdvice::OptionalMigration {
                incumbent: "Visual Studio"
            }
        );

        let creative_paid = smart_pack_defaults(SuitePack::Creative, &all_paid);
        assert!(!creative_paid.contains(&"gimp3"));
        assert!(!creative_paid.contains(&"krita"));
        assert!(creative_paid.contains(&"mpv"));

        let office_paid = smart_pack_defaults(SuitePack::Office, &all_paid);
        assert!(!office_paid.contains(&"onlyoffice"));
        assert!(!office_paid.contains(&"sumatrapdf"));
        assert!(!office_paid.contains(&"pdf24"));
        assert!(office_paid.contains(&"everything"));

        let privacy_paid = smart_pack_defaults(SuitePack::PrivacyBase, &all_paid);
        assert!(!privacy_paid.contains(&"nanazip"));
        assert!(privacy_paid.contains(&"localsend"));
    }

    #[test]
    fn detect_paid_incumbents_filesystem_probe_and_live_smoke() {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "rustwin-incumbents-test-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let pf = root.join("Program Files");
        let pf86 = root.join("Program Files (x86)");
        fs::create_dir_all(&pf).unwrap();
        fs::create_dir_all(&pf86).unwrap();

        // Empty stub Microsoft Office folder must NOT false-positive
        fs::create_dir_all(pf.join("Microsoft Office")).unwrap();
        let empty = detect_paid_incumbents_in_program_dirs(&[pf.clone(), pf86.clone()]);
        assert_eq!(empty, PaidIncumbents::default());

        // Populate realistic standard paths across PF and PF(x86)
        let office_bin = pf.join("Microsoft Office").join("root").join("Office16");
        fs::create_dir_all(&office_bin).unwrap();
        fs::write(office_bin.join("WINWORD.EXE"), b"MZ").unwrap();

        let ps_dir = pf.join("Adobe").join("Adobe Photoshop 2026");
        fs::create_dir_all(&ps_dir).unwrap();
        fs::write(ps_dir.join("Photoshop.exe"), b"MZ").unwrap();

        let acrobat_dir = pf86.join("Adobe").join("Acrobat DC").join("Acrobat");
        fs::create_dir_all(&acrobat_dir).unwrap();
        fs::write(acrobat_dir.join("Acrobat.exe"), b"MZ").unwrap();

        let sevenzip_dir = pf.join("7-Zip");
        fs::create_dir_all(&sevenzip_dir).unwrap();
        fs::write(sevenzip_dir.join("7zFM.exe"), b"MZ").unwrap();

        let vs_dir = pf
            .join("Microsoft Visual Studio")
            .join("2022")
            .join("Community")
            .join("Common7")
            .join("IDE");
        fs::create_dir_all(&vs_dir).unwrap();
        fs::write(vs_dir.join("devenv.exe"), b"MZ").unwrap();

        let full = detect_paid_incumbents_in_program_dirs(&[pf, pf86]);
        assert!(full.has_ms_office);
        assert!(full.has_adobe_photoshop);
        assert!(full.has_adobe_acrobat);
        assert!(full.has_winrar_or_7zip);
        assert!(full.has_visual_studio);

        // Live host probe smoke check (read-only, non-elevated, never panics)
        let _live = detect_paid_incumbents();

        let _ = fs::remove_dir_all(&root);
    }
}
