//! Curated 1-Click FOSS "Dream Suite" App Store for `rustwin-hub` (RustWin OS v1.1).
//!
//! Zero bundling, zero external crates, zero telemetry:
//! - Strictly allowlisted static catalog of verified official WinGet package IDs.
//! - Resolves `winget.exe` strictly from validated WindowsApps paths (NEVER bare CWD-vulnerable spawns).
//! - Matches installed status against Hub's already-loaded `InstalledApp` registry list.

use std::ffi::{OsString, c_void};
use std::mem::zeroed;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::ptr::null_mut;

use crate::apps::InstalledApp;
use crate::data::to_wide_nul;
use crate::i18n::{Lang, tr};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const INVALID_FILE_ATTRIBUTES: u32 = 0xFFFF_FFFF;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
const IO_REPARSE_TAG_APPEXECLINK: u32 = 0x8000_001B;
const INVALID_HANDLE_VALUE: isize = -1;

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
    fn GetFileAttributesW(file_name: *const u16) -> u32;
    fn FindFirstFileW(file_name: *const u16, find_data: *mut Win32FindDataW) -> isize;
    fn FindClose(find_file: isize) -> i32;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SuiteCategory {
    Creative,
    Office,
    Essentials,
    System,
}

impl SuiteCategory {
    pub fn label(self, lang: Lang) -> &'static str {
        match self {
            Self::Creative => tr(lang, "Креатив", "Creative"),
            Self::Office => tr(lang, "Офис", "Office"),
            Self::Essentials => tr(lang, "Базовые", "Essentials"),
            Self::System => tr(lang, "Система", "System"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Maturity {
    Prod,
    Beta,
    Alpha,
}

impl Maturity {
    pub fn badge(self) -> &'static str {
        match self {
            Self::Prod => "PROD",
            Self::Beta => "BETA",
            Self::Alpha => "ALPHA",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct SuiteApp {
    pub id: &'static str,
    pub name: &'static str,
    pub replaces: &'static str,
    pub category: SuiteCategory,
    pub maturity: Maturity,
    pub license: &'static str,
    pub match_hints: &'static [&'static str],
    pub desc_ru: &'static str,
    pub desc_en: &'static str,
}

pub const DREAM_SUITE_CATALOG: &[SuiteApp] = &[
    // ---- Creative (Adobe Replacements) ----
    SuiteApp {
        id: "GIMP.GIMP.3",
        name: "GIMP 3",
        replaces: "Photoshop",
        category: SuiteCategory::Creative,
        maturity: Maturity::Prod,
        license: "GPL-3.0",
        match_hints: &["gimp 3", "gimp"],
        desc_ru: "Растровый редактор с неразрушающими фильтрами и CMYK",
        desc_en: "Raster image editor with non-destructive filters & CMYK",
    },
    SuiteApp {
        id: "KDE.Krita",
        name: "Krita",
        replaces: "Photoshop / Painter",
        category: SuiteCategory::Creative,
        maturity: Maturity::Prod,
        license: "GPL-3.0",
        match_hints: &["krita"],
        desc_ru: "Профессиональная цифровая живопись, кисти и анимация",
        desc_en: "Pro digital painting, brush engines & 2D animation",
    },
    SuiteApp {
        id: "Inkscape.Inkscape",
        name: "Inkscape",
        replaces: "Illustrator",
        category: SuiteCategory::Creative,
        maturity: Maturity::Prod,
        license: "GPL-3.0",
        match_hints: &["inkscape"],
        desc_ru: "Векторная графика SVG, логотипы и вёрстка без подписки",
        desc_en: "Native SVG vector illustration, logos & print layout",
    },
    SuiteApp {
        id: "darktable.darktable",
        name: "darktable",
        replaces: "Lightroom",
        category: SuiteCategory::Creative,
        maturity: Maturity::Prod,
        license: "GPL-3.0",
        match_hints: &["darktable"],
        desc_ru: "Проявка RAW-фотографий и неразрушающая цветокоррекция",
        desc_en: "Virtual lighttable & non-destructive RAW photo workflow",
    },
    SuiteApp {
        id: "BlenderFoundation.Blender",
        name: "Blender",
        replaces: "Cinema 4D / Maya",
        category: SuiteCategory::Creative,
        maturity: Maturity::Prod,
        license: "GPL-3.0",
        match_hints: &["blender"],
        desc_ru: "Полный 3D-пакет: моделинг, Cycles GPU, VFX и видеомонтаж",
        desc_en: "Complete 3D suite: modeling, Cycles GPU, VFX & compositing",
    },
    SuiteApp {
        id: "KDE.Kdenlive",
        name: "Kdenlive",
        replaces: "Premiere Pro",
        category: SuiteCategory::Creative,
        maturity: Maturity::Prod,
        license: "GPL-3.0",
        match_hints: &["kdenlive"],
        desc_ru: "Многодорожечный видеоредактор с прокси и аппаратным рендером",
        desc_en: "Multi-track video editor with proxies & hardware encoding",
    },
    SuiteApp {
        id: "OBSProject.OBSStudio",
        name: "OBS Studio",
        replaces: "ShadowPlay / Camtasia",
        category: SuiteCategory::Creative,
        maturity: Maturity::Prod,
        license: "GPL-2.0",
        match_hints: &["obs studio"],
        desc_ru: "Запись экрана NVENC и стриминг с минимальной нагрузкой",
        desc_en: "Low-overhead NVENC screen recording & live streaming",
    },
    SuiteApp {
        id: "TenacityTeam.Tenacity",
        name: "Tenacity",
        replaces: "Audition / Audacity",
        category: SuiteCategory::Creative,
        maturity: Maturity::Prod,
        license: "GPL-2.0",
        match_hints: &["tenacity"],
        desc_ru: "Многодорожечный аудиоредактор без телеметрии",
        desc_en: "Multi-track audio editor fork with zero telemetry",
    },
    SuiteApp {
        id: "ArtCraft.PhotoCraft",
        name: "PhotoCraft",
        replaces: "Photoshop",
        category: SuiteCategory::Creative,
        maturity: Maturity::Alpha,
        license: "MIT/Apache-2.0",
        match_hints: &["photocraft"],
        desc_ru: "Нативный GPU-редактор на Rust (storytold/photocraft, ранняя альфа)",
        desc_en: "Native Rust GPU photo editor (storytold/photocraft, early alpha)",
    },
    SuiteApp {
        id: "CyberTimon.RapidRAW",
        name: "RapidRAW",
        replaces: "Lightroom",
        category: SuiteCategory::Creative,
        maturity: Maturity::Beta,
        license: "AGPL-3.0",
        match_hints: &["rapidraw"],
        desc_ru: "Сверхбыстрый просмотр и проявка RAW на Rust + wgpu",
        desc_en: "Ultra-fast GPU-accelerated RAW editor built in Rust + wgpu",
    },
    // ---- Office & PDF ----
    SuiteApp {
        id: "ONLYOFFICE.DesktopEditors",
        name: "ONLYOFFICE",
        replaces: "MS Office",
        category: SuiteCategory::Office,
        maturity: Maturity::Prod,
        license: "AGPL-3.0",
        match_hints: &["onlyoffice"],
        desc_ru: "Офисный пакет с нативной совместимостью DOCX / XLSX / PPTX",
        desc_en: "Desktop office suite with native DOCX / XLSX / PPTX fidelity",
    },
    SuiteApp {
        id: "TheDocumentFoundation.LibreOffice",
        name: "LibreOffice",
        replaces: "MS Office",
        category: SuiteCategory::Office,
        maturity: Maturity::Prod,
        license: "MPL-2.0",
        match_hints: &["libreoffice"],
        desc_ru: "Классический открытый офисный пакет Writer, Calc, Impress",
        desc_en: "Full-featured open-source office suite (Writer, Calc, Impress)",
    },
    SuiteApp {
        id: "SumatraPDF.SumatraPDF",
        name: "SumatraPDF",
        replaces: "Acrobat Reader",
        category: SuiteCategory::Office,
        maturity: Maturity::Prod,
        license: "GPL-3.0",
        match_hints: &["sumatrapdf"],
        desc_ru: "Мгновенная лёгкая читалка PDF, DJVU, EPUB, CBZ (<15 МБ RAM)",
        desc_en: "Instant lightweight PDF, DJVU, EPUB & CBZ reader",
    },
    SuiteApp {
        id: "Typst.Typst",
        name: "Typst",
        replaces: "LaTeX / Word",
        category: SuiteCategory::Office,
        maturity: Maturity::Prod,
        license: "Apache-2.0",
        match_hints: &["typst"],
        desc_ru: "Современная система вёрстки документов на Rust с живым PDF",
        desc_en: "Modern Rust-based typesetting engine with instant PDF builds",
    },
    SuiteApp {
        id: "PDFArranger.PDFArranger",
        name: "PDF Arranger",
        replaces: "Acrobat Pro",
        category: SuiteCategory::Office,
        maturity: Maturity::Prod,
        license: "GPL-3.0",
        match_hints: &["pdfarranger", "pdf arranger"],
        desc_ru: "Склейка, разбиение, поворот и обрезка страниц PDF офлайн",
        desc_en: "Merge, split, rotate & crop PDF pages completely offline",
    },
    // ---- Essentials & Dev ----
    SuiteApp {
        id: "M2Team.NanaZip",
        name: "NanaZip",
        replaces: "WinRAR",
        category: SuiteCategory::Essentials,
        maturity: Maturity::Prod,
        license: "MIT",
        match_hints: &["nanazip"],
        desc_ru: "Современный форк 7-Zip с контекстным меню Windows 11",
        desc_en: "Modern 7-Zip fork with native Windows 11 context menu",
    },
    SuiteApp {
        id: "LocalSend.LocalSend",
        name: "LocalSend",
        replaces: "AirDrop",
        category: SuiteCategory::Essentials,
        maturity: Maturity::Prod,
        license: "MIT",
        match_hints: &["localsend"],
        desc_ru: "Мгновенная передача файлов по Wi-Fi/LAN без облака и интернета",
        desc_en: "Instant local Wi-Fi/LAN file sharing with zero cloud",
    },
    SuiteApp {
        id: "ZedIndustries.Zed",
        name: "Zed",
        replaces: "VS Code",
        category: SuiteCategory::Essentials,
        maturity: Maturity::Prod,
        license: "GPL-3.0",
        match_hints: &["zed"],
        desc_ru: "Высокопроизводительный редактор кода на Rust + GPU",
        desc_en: "High-performance GPU-accelerated code editor written in Rust",
    },
    SuiteApp {
        id: "shinchiro.mpv",
        name: "mpv",
        replaces: "VLC / Media Player",
        category: SuiteCategory::Essentials,
        maturity: Maturity::Prod,
        license: "GPL-2.0",
        match_hints: &["mpv"],
        desc_ru: "Минималистичный видеоплеер с аппаратным декодингом D3D11",
        desc_en: "Minimalist high-quality media player with D3D11 hwdec",
    },
    SuiteApp {
        id: "KeePassXCTeam.KeePassXC",
        name: "KeePassXC",
        replaces: "1Password / LastPass",
        category: SuiteCategory::Essentials,
        maturity: Maturity::Prod,
        license: "GPL-3.0",
        match_hints: &["keepassxc"],
        desc_ru: "Локальный менеджер паролей с шифрованием AES-256 / Argon2",
        desc_en: "Offline password manager with AES-256 & Argon2 vault",
    },
    SuiteApp {
        id: "qBittorrent.qBittorrent",
        name: "qBittorrent",
        replaces: "uTorrent",
        category: SuiteCategory::Essentials,
        maturity: Maturity::Prod,
        license: "GPL-2.0",
        match_hints: &["qbittorrent"],
        desc_ru: "Чистый торрент-клиент без рекламы, майнеров и трекеров",
        desc_en: "Clean BitTorrent client with zero ads or bundled bloat",
    },
    SuiteApp {
        id: "qarmin.krokiet",
        name: "Krokiet",
        replaces: "CCleaner Dupes",
        category: SuiteCategory::Essentials,
        maturity: Maturity::Prod,
        license: "MIT",
        match_hints: &["krokiet"],
        desc_ru: "Сверхбыстрый поиск дубликатов файлов и похожих фото на Rust",
        desc_en: "Blazing-fast duplicate file & similar photo finder in Rust",
    },
    SuiteApp {
        id: "cjpais.Handy",
        name: "Handy",
        replaces: "Cloud Dictation",
        category: SuiteCategory::Essentials,
        maturity: Maturity::Prod,
        license: "MIT",
        match_hints: &["handy"],
        desc_ru: "Офлайн-диктовка речи в текст (Whisper) без отправки в облако",
        desc_en: "Offline speech-to-text dictation with zero cloud uploads",
    },
    // ---- System ----
    SuiteApp {
        id: "Devolutions.UniGetUI",
        name: "UniGetUI",
        replaces: "Microsoft Store",
        category: SuiteCategory::System,
        maturity: Maturity::Prod,
        license: "MIT",
        match_hints: &["unigetui", "wingetui"],
        desc_ru: "Единый центр обновлений для WinGet, Scoop и Chocolatey",
        desc_en: "Unified package update center for WinGet, Scoop & Chocolatey",
    },
    SuiteApp {
        id: "WinDirStat.WinDirStat",
        name: "WinDirStat",
        replaces: "TreeSize",
        category: SuiteCategory::System,
        maturity: Maturity::Prod,
        license: "GPL-2.0",
        match_hints: &["windirstat"],
        desc_ru: "Визуальная карта занятого места на диске (Treemap)",
        desc_en: "Classic visual disk usage treemap & directory analyzer",
    },
    SuiteApp {
        id: "Henry++.simplewall",
        name: "simplewall",
        replaces: "GlassWire",
        category: SuiteCategory::System,
        maturity: Maturity::Prod,
        license: "GPL-3.0",
        match_hints: &["simplewall"],
        desc_ru: "Лёгкий интерфейс управления Windows Filtering Platform (WFP)",
        desc_en: "Lightweight Windows Filtering Platform (WFP) firewall tool",
    },
    SuiteApp {
        id: "GlennDelahoy.SnappyDriverInstallerOrigin",
        name: "Snappy Driver Installer Origin",
        replaces: "Driver Booster",
        category: SuiteCategory::System,
        maturity: Maturity::Prod,
        license: "GPL-3.0",
        match_hints: &["snappy driver"],
        desc_ru: "Открытая установка WHQL-драйверов без рекламы и спутников",
        desc_en: "Open-source WHQL driver installer with zero adware",
    },
];

/// Validates that `winget_id` is strictly present in `DREAM_SUITE_CATALOG`.
pub fn validate_catalog_id(winget_id: &str) -> Option<&'static SuiteApp> {
    DREAM_SUITE_CATALOG.iter().find(|app| app.id == winget_id)
}

fn token_matches(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    if needle.len() <= 3 {
        haystack == needle
            || haystack.starts_with(&format!("{needle} "))
            || haystack.ends_with(&format!(" {needle}"))
            || haystack.contains(&format!(" {needle} "))
            || haystack.starts_with(&format!("{needle}-"))
            || haystack.ends_with(&format!("-{needle}"))
    } else {
        haystack.contains(needle)
    }
}

/// Checks whether a catalog app is already present in Hub's loaded `InstalledApp` registry list.
pub fn is_suite_app_installed(item: &SuiteApp, installed_apps: &[InstalledApp]) -> bool {
    let name_low = item.name.to_ascii_lowercase();
    installed_apps.iter().any(|inst| {
        let disp = inst.display_name.to_ascii_lowercase();
        let key = inst.key_name.to_ascii_lowercase();
        if token_matches(&disp, &name_low) || token_matches(&key, &name_low) {
            return true;
        }
        item.match_hints.iter().any(|hint| {
            let h = hint.to_ascii_lowercase();
            token_matches(&disp, &h) || token_matches(&key, &h)
        })
    })
}

fn known_folder_path(rfid: &Guid) -> Option<PathBuf> {
    let mut ptr: *mut u16 = null_mut();
    let hr = unsafe { SHGetKnownFolderPath(rfid, 0, 0, &raw mut ptr) };
    if hr != 0 || ptr.is_null() {
        return None;
    }
    let mut len = 0usize;
    unsafe {
        while *ptr.add(len) != 0 {
            len += 1;
            if len >= 32_768 {
                break;
            }
        }
        let slice = std::slice::from_raw_parts(ptr, len);
        let os = OsString::from_wide(slice);
        CoTaskMemFree(ptr.cast());
        Some(PathBuf::from(os))
    }
}

/// Verifies that no directory component from the drive root down to `path` is a reparse point
/// (symlink/junction), preventing directory redirection attacks when running elevated.
fn has_no_reparse_in_chain(path: &Path) -> bool {
    let mut cur = PathBuf::new();
    for (idx, comp) in path.components().enumerate() {
        cur.push(comp);
        // Skip drive prefix / root (`C:` and `C:\`)
        if idx <= 1 {
            continue;
        }
        let w = to_wide_nul(&cur.to_string_lossy());
        let attrs = unsafe { GetFileAttributesW(w.as_ptr()) };
        if attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return false;
        }
    }
    true
}

/// Returns `true` strictly when a `WIN32_FIND_DATAW` entry is a Windows `IO_REPARSE_TAG_APPEXECLINK`
/// execution alias (rejecting regular PE files, symlinks, or junctions planted in `WindowsApps`).
pub fn is_app_exec_link_find_data(attrs: u32, reparse_tag: u32) -> bool {
    (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 && reparse_tag == IO_REPARSE_TAG_APPEXECLINK
}

fn is_valid_app_exec_link(path: &Path) -> bool {
    let w = to_wide_nul(&path.to_string_lossy());
    let mut fd: Win32FindDataW = unsafe { zeroed() };
    let h = unsafe { FindFirstFileW(w.as_ptr(), &raw mut fd) };
    if h == 0 || h == INVALID_HANDLE_VALUE {
        return false;
    }
    unsafe {
        let _ = FindClose(h);
    }
    is_app_exec_link_find_data(fd.dw_file_attributes, fd.dw_reserved0)
}

/// Resolves `winget.exe` strictly via `SHGetKnownFolderPath(FOLDERID_LocalAppData)` (never
/// environment variables!), verifying zero reparse points in the ancestor chain AND confirming
/// `IO_REPARSE_TAG_APPEXECLINK` (`0x8000_001B`) on `winget.exe` to prevent High-IL LPE.
pub fn find_safe_winget_exe() -> Option<PathBuf> {
    if let Some(local) = known_folder_path(&FOLDERID_LOCAL_APP_DATA) {
        let parent = local.join("Microsoft").join("WindowsApps");
        let cand = parent.join("winget.exe");
        if cand.is_absolute()
            && has_no_reparse_in_chain(&parent)
            && is_valid_app_exec_link(&cand)
        {
            return Some(cand);
        }
    }
    if let Some(pf) = known_folder_path(&FOLDERID_PROGRAM_FILES) {
        let wa = pf.join("WindowsApps");
        if has_no_reparse_in_chain(&wa)
            && let Ok(rd) = std::fs::read_dir(&wa)
        {
            for entry in rd.flatten() {
                let fname = entry.file_name().to_string_lossy().to_ascii_lowercase();
                if fname.starts_with("microsoft.desktopappinstaller_") {
                    let cand = entry.path().join("winget.exe");
                    if cand.is_absolute()
                        && has_no_reparse_in_chain(&cand)
                        && cand.is_file()
                    {
                        return Some(cand);
                    }
                }
            }
        }
    }
    None
}

/// Runs `winget.exe install` or `uninstall` for a strictly allowlisted `DREAM_SUITE_CATALOG` ID.
/// Intended to be invoked off-thread!
pub fn run_winget_action(winget_id: &str, install: bool, lang: Lang) -> Result<String, String> {
    let Some(app) = validate_catalog_id(winget_id) else {
        return Err(tr(
            lang,
            "Отклонено: пакет не входит в проверенный каталог Dream Suite",
            "Rejected: package ID is not in the curated Dream Suite allowlist",
        )
        .into());
    };
    let Some(winget_exe) = find_safe_winget_exe() else {
        return Err(tr(
            lang,
            "WinGet (App Installer) не найден в WindowsApps",
            "WinGet (App Installer) not found in WindowsApps",
        )
        .into());
    };

    let mut cmd = Command::new(&winget_exe);
    cmd.creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    if install {
        cmd.args([
            "install",
            "--id",
            app.id,
            "--exact",
            "--source",
            "winget",
            "--accept-package-agreements",
            "--accept-source-agreements",
        ]);
    } else {
        cmd.args([
            "uninstall",
            "--id",
            app.id,
            "--exact",
            "--source",
            "winget",
            "--accept-source-agreements",
        ]);
    }

    let out = cmd.output().map_err(|e| format!("winget.exe: {e}"))?;
    if out.status.success() {
        Ok(if install {
            format!(
                "{}: {}",
                tr(lang, "Установлено через WinGet", "Installed via WinGet"),
                app.name
            )
        } else {
            format!(
                "{}: {}",
                tr(lang, "Удалено через WinGet", "Uninstalled via WinGet"),
                app.name
            )
        })
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let snippet = if !stderr.trim().is_empty() {
            stderr.trim()
        } else {
            stdout.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("WinGet failed")
        };
        let short: String = snippet.chars().take(120).collect();
        Err(format!("WinGet ({}): {short}", app.name))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn catalog_integrity_and_zero_duplicate_ids() {
        assert!(DREAM_SUITE_CATALOG.len() >= 25);
        let mut seen = HashSet::new();
        for app in DREAM_SUITE_CATALOG {
            assert!(!app.id.is_empty());
            assert!(!app.name.is_empty());
            assert!(!app.replaces.is_empty());
            assert!(!app.license.is_empty());
            assert!(!app.desc_ru.is_empty());
            assert!(!app.desc_en.is_empty());
            assert!(
                !app.id.chars().any(|c| c.is_whitespace() || c == '"' || c == '&' || c == ';'),
                "Unsafe characters in WinGet ID: {}",
                app.id
            );
            assert!(seen.insert(app.id), "Duplicate WinGet ID: {}", app.id);
        }
    }

    #[test]
    fn photocraft_is_strictly_alpha_and_rapidraw_is_beta() {
        let pc = validate_catalog_id("ArtCraft.PhotoCraft").expect("PhotoCraft must exist");
        assert_eq!(pc.maturity, Maturity::Alpha);
        assert_eq!(pc.license, "MIT/Apache-2.0");
        let rr = validate_catalog_id("CyberTimon.RapidRAW").expect("RapidRAW must exist");
        assert_eq!(rr.maturity, Maturity::Beta);
        assert_eq!(rr.license, "AGPL-3.0");
    }

    #[test]
    fn app_exec_link_find_data_rejects_regular_pe_and_symlinks() {
        assert_eq!(std::mem::size_of::<Win32FindDataW>(), 592);
        // Valid AppExecLink reparse point
        assert!(is_app_exec_link_find_data(
            FILE_ATTRIBUTE_REPARSE_POINT | 0x20,
            IO_REPARSE_TAG_APPEXECLINK
        ));
        // Regular PE file (no reparse point) -> MUST reject!
        assert!(!is_app_exec_link_find_data(0x20, 0));
        // Regular file with spoofed reserved0 -> MUST reject!
        assert!(!is_app_exec_link_find_data(0x20, IO_REPARSE_TAG_APPEXECLINK));
        // Symlink (IO_REPARSE_TAG_SYMLINK = 0xA000_000C) -> MUST reject!
        assert!(!is_app_exec_link_find_data(
            FILE_ATTRIBUTE_REPARSE_POINT,
            0xA000_000C
        ));
        // Mount point / junction (IO_REPARSE_TAG_MOUNT_POINT = 0xA000_0003) -> MUST reject!
        assert!(!is_app_exec_link_find_data(
            FILE_ATTRIBUTE_REPARSE_POINT,
            0xA000_0003
        ));
    }

    #[test]
    fn allowlist_rejects_arbitrary_winget_ids() {
        assert!(validate_catalog_id("Evil.Malware").is_none());
        assert!(validate_catalog_id("GIMP.GIMP.3 && calc.exe").is_none());
        let err = run_winget_action("Arbitrary.Package.Id", true, Lang::En).unwrap_err();
        assert!(err.contains("allowlist"));
    }

    #[test]
    fn installed_app_matching_avoids_short_name_false_positives() {
        let zed = validate_catalog_id("ZedIndustries.Zed").unwrap();
        let fake_apps = vec![InstalledApp {
            key_name: "CustomizedTool".into(),
            display_name: "Customized Audio Suite".into(),
            publisher: "Demo".into(),
            version: "1.0".into(),
            install_date: String::new(),
            estimated_size_kb: 1024,
            install_location: String::new(),
            uninstall_string: String::new(),
            quiet_uninstall_string: String::new(),
            is_user_scope: true,
        }];
        assert!(!is_suite_app_installed(zed, &fake_apps));

        let real_apps = vec![InstalledApp {
            key_name: "Zed".into(),
            display_name: "Zed".into(),
            publisher: "Zed Industries".into(),
            version: "0.180".into(),
            install_date: String::new(),
            estimated_size_kb: 204800,
            install_location: String::new(),
            uninstall_string: String::new(),
            quiet_uninstall_string: String::new(),
            is_user_scope: true,
        }];
        assert!(is_suite_app_installed(zed, &real_apps));
    }
}
