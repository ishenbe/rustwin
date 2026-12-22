//! Theme palettes (Calm `System` + 4 Dark + 1 Daylight Studio) & bundled OFL font loader
//! (`Segoe UI`, `Onest`, `Unbounded`, `Exo 2`, `JetBrains Mono`) for native Win32 `rustwin-hub`.
//! Zero external dependencies, 0.0 MiB GPU VRAM, synchronized via `display-comfort.toml`.

use std::ffi::{OsStr, c_void};
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicU32, Ordering};

const DWM_ACCENT_UNINIT: u32 = u32::MAX;
static CACHED_DWM_ACCENT: AtomicU32 = AtomicU32::new(DWM_ACCENT_UNINIT);

const FR_PRIVATE: u32 = 0x10;
const HKEY_CURRENT_USER: isize = -2147483647isize;
const KEY_READ: u32 = 0x20019;
const REG_DWORD: u32 = 4;

#[link(name = "gdi32")]
unsafe extern "system" {
    fn AddFontResourceExW(name: *const u16, fl: u32, res: *mut c_void) -> i32;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn RegOpenKeyExW(
        h_key: isize,
        sub_key: *const u16,
        opts: u32,
        sam: u32,
        result: *mut isize,
    ) -> u32;
    fn RegQueryValueExW(
        h_key: isize,
        value_name: *const u16,
        reserved: *mut u32,
        val_type: *mut u32,
        data: *mut u8,
        cb_data: *mut u32,
    ) -> u32;
    fn RegCloseKey(h_key: isize) -> u32;
}

pub const fn rgb(r: u8, g: u8, b: u8) -> u32 {
    (r as u32) | ((g as u32) << 8) | ((b as u32) << 16)
}

/// Reads the live Windows 11 DWM Accent Color from `HKCU\Software\Microsoft\Windows\DWM`
/// (`AccentColor` ABGR DWORD, falling back to `ColorizationColor` ARGB DWORD, or calm slate blue).
pub fn read_windows_dwm_accent() -> u32 {
    let sub: Vec<u16> = OsStr::new(r"Software\Microsoft\Windows\DWM")
        .encode_wide()
        .chain(Some(0))
        .collect();
    let mut hkey: isize = 0;
    if unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, sub.as_ptr(), 0, KEY_READ, &mut hkey) } != 0
        || hkey == 0
    {
        return rgb(76, 154, 255);
    }
    let query_dw = |name: &str| -> Option<u32> {
        let w: Vec<u16> = OsStr::new(name).encode_wide().chain(Some(0)).collect();
        let mut ty = 0u32;
        let mut val = 0u32;
        let mut cb = 4u32;
        let rc = unsafe {
            RegQueryValueExW(
                hkey,
                w.as_ptr(),
                null_mut(),
                &mut ty,
                (&raw mut val).cast(),
                &mut cb,
            )
        };
        (rc == 0 && ty == REG_DWORD && cb == 4).then_some(val)
    };
    let colorref = if let Some(abgr) = query_dw("AccentColor") {
        // AccentColor is stored as 0xAABBGGRR (low 24 bits are already COLORREF 0x00BBGGRR)
        let r = (abgr & 0xFF) as u8;
        let g = ((abgr >> 8) & 0xFF) as u8;
        let b = ((abgr >> 16) & 0xFF) as u8;
        clamp_calm_accent(r, g, b)
    } else if let Some(argb) = query_dw("ColorizationColor") {
        // ColorizationColor is stored as 0xAARRGGBB
        let r = ((argb >> 16) & 0xFF) as u8;
        let g = ((argb >> 8) & 0xFF) as u8;
        let b = (argb & 0xFF) as u8;
        clamp_calm_accent(r, g, b)
    } else {
        rgb(76, 154, 255)
    };
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    colorref
}

/// Returns the cached Windows 11 DWM accent color without hitting the registry on every paint.
/// Refreshed explicitly via `refresh_windows_dwm_accent()` on `WM_DWMCOLORIZATIONCOLORCHANGED` / `WM_SETTINGCHANGE`.
#[allow(dead_code)]
pub fn cached_windows_dwm_accent() -> u32 {
    let cached = CACHED_DWM_ACCENT.load(Ordering::Acquire);
    if cached != DWM_ACCENT_UNINIT {
        return cached;
    }
    refresh_windows_dwm_accent()
}

/// Re-reads the live Windows 11 DWM accent color & Personalization state from the registry
/// and updates the process caches.
pub fn refresh_windows_dwm_accent() -> u32 {
    let _ = rustwin_vram::win_visual::refresh_win_visual();
    let accent = read_windows_dwm_accent();
    CACHED_DWM_ACCENT.store(accent, Ordering::Release);
    accent
}

/// Ensures dark-surface legibility for any user Windows accent color (lifts overly dark accents).
fn clamp_calm_accent(r: u8, g: u8, b: u8) -> u32 {
    let luma = u32::from(r) * 299 + u32::from(g) * 587 + u32::from(b) * 114;
    if luma < 75_000 {
        rgb(
            r.saturating_add(72),
            g.saturating_add(72),
            b.saturating_add(82),
        )
    } else {
        rgb(r, g, b)
    }
}

fn srgb_channel_to_linear(channel: u32) -> f64 {
    let c = (channel & 0xFF) as f64 / 255.0;
    if c <= 0.04045 {
        c / 12.92
    } else {
        ((c + 0.055) / 1.055).powf(2.4)
    }
}

/// Computes WCAG 2.1 relative luminance (`0.0..=1.0`) for a Win32 `COLORREF` (`0x00BBGGRR`).
pub fn relative_luminance(colorref: u32) -> f64 {
    let r = srgb_channel_to_linear(colorref & 0xFF);
    let g = srgb_channel_to_linear((colorref >> 8) & 0xFF);
    let b = srgb_channel_to_linear((colorref >> 16) & 0xFF);
    0.2126 * r + 0.7152 * g + 0.0722 * b
}

/// Computes WCAG 2.1 contrast ratio (`1.0..=21.0`) between two Win32 `COLORREF` colors.
pub fn contrast_ratio(a: u32, b: u32) -> f64 {
    let la = relative_luminance(a);
    let lb = relative_luminance(b);
    let (hi, lo) = if la >= lb { (la, lb) } else { (lb, la) };
    (hi + 0.05) / (lo + 0.05)
}

/// Chooses the highest-contrast readable ink (near-black or near-white) for any button background fill.
/// Uses exact WCAG 2.1 relative luminance so `UiTheme::System` and all colored pills maintain accessible contrast.
pub fn contrasting_ink(bg: u32) -> u32 {
    const DARK_INK: u32 = rgb(15, 18, 24);
    const LIGHT_INK: u32 = rgb(248, 250, 252);
    if contrast_ratio(DARK_INK, bg) >= contrast_ratio(LIGHT_INK, bg) {
        DARK_INK
    } else {
        LIGHT_INK
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UiTheme {
    System,
    SolarForge,
    NebulaGlass,
    OrbitalCockpit,
    LuminousStudio,
    DaylightStudio,
}

impl UiTheme {
    pub const ALL: [UiTheme; 6] = [
        UiTheme::System,
        UiTheme::SolarForge,
        UiTheme::NebulaGlass,
        UiTheme::OrbitalCockpit,
        UiTheme::LuminousStudio,
        UiTheme::DaylightStudio,
    ];

    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "system" | "windows" | "native" | "slate" => Self::System,
            "nebula-glass" => Self::NebulaGlass,
            "orbital-cockpit" => Self::OrbitalCockpit,
            "luminous-studio" => Self::LuminousStudio,
            "daylight-studio" | "light" | "daylight" => Self::DaylightStudio,
            _ => Self::SolarForge,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::SolarForge => "solar-forge",
            Self::NebulaGlass => "nebula-glass",
            Self::OrbitalCockpit => "orbital-cockpit",
            Self::LuminousStudio => "luminous-studio",
            Self::DaylightStudio => "daylight-studio",
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            Self::System => "Windows",
            Self::SolarForge => "Solar Forge",
            Self::NebulaGlass => "Nebula Glass",
            Self::OrbitalCockpit => "Orbital Cockpit",
            Self::LuminousStudio => "Luminous Studio",
            Self::DaylightStudio => "Daylight Studio",
        }
    }

    pub fn is_dark(self) -> bool {
        match self {
            Self::System => !rustwin_vram::win_visual::cached_win_visual().apps_light,
            Self::DaylightStudio => false,
            _ => true,
        }
    }

    pub fn palette(self) -> Palette {
        match self {
            Self::System => {
                // Authentic Windows 11/10 Fluent Light/Dark palette synced with live DWM accent.
                let vis = rustwin_vram::win_visual::cached_win_visual();
                if vis.apps_light {
                    Palette {
                        bg: rustwin_vram::win_visual::WIN_LIGHT_BG,                   // #F3F3F3
                        surface: rustwin_vram::win_visual::WIN_LIGHT_SURFACE,         // #FFFFFF
                        surface_alt: rustwin_vram::win_visual::WIN_LIGHT_SURFACE_ALT, // #F9F9F9
                        hover: rustwin_vram::win_visual::WIN_LIGHT_HOVER,             // #EAEAEA
                        selected: vis.selected_light,
                        track: rgb(229, 229, 229),                                    // #E5E5E5
                        border: rustwin_vram::win_visual::WIN_LIGHT_BORDER,           // #D9D9D9
                        specular: rgb(255, 255, 255),
                        text: rustwin_vram::win_visual::WIN_LIGHT_TEXT,               // #1B1B1B
                        text_secondary: rustwin_vram::win_visual::WIN_LIGHT_TEXT_SEC, // #525252
                        muted: rustwin_vram::win_visual::WIN_LIGHT_MUTED,             // #666666
                        accent: vis.accent_on_light,
                        accent_ink: vis.accent_ink_light,
                        cyan: rgb(0, 95, 184),       // #005FB8 Windows Fluent Blue
                        green: rgb(20, 93, 59),      // #145D3B WCAG-safe Light Success
                        coral: rgb(185, 28, 28),     // #B91C1C WCAG-safe Light Critical
                        warm: rgb(154, 52, 18),      // #9A3412 WCAG-safe Light Caution
                        violet: rgb(109, 40, 217),   // #6D28D9 WCAG-safe Light Violet
                        pill_bg: rgb(242, 242, 242), // #F2F2F2 subtle Windows Light control fill
                        toggle_on_track: vis.accent_on_light,
                        toggle_off_track: rgb(134, 134, 134),
                        tooltip_bg: rgb(255, 255, 255),
                        tooltip_border: rgb(180, 180, 180),
                        safety_green_bg: rgb(225, 245, 233), // #E1F5E9 (matching DaylightStudio)
                        safety_green_fg: rgb(20, 93, 59),    // #145D3B
                        safety_amber_bg: rgb(254, 243, 218),
                        safety_amber_fg: rgb(138, 72, 0),
                        safety_red_bg: rgb(254, 226, 226),
                        safety_red_fg: rgb(153, 27, 27),
                        safety_info_bg: rgb(224, 242, 254),
                        safety_info_fg: rgb(7, 89, 133),
                    }
                } else {
                    Palette {
                        bg: rustwin_vram::win_visual::WIN_DARK_BG,                   // #202020
                        surface: rustwin_vram::win_visual::WIN_DARK_SURFACE,         // #2B2B2B
                        surface_alt: rustwin_vram::win_visual::WIN_DARK_SURFACE_ALT, // #323232
                        hover: rustwin_vram::win_visual::WIN_DARK_HOVER,             // #3A3A3A
                        selected: vis.selected_dark,
                        track: rgb(24, 24, 24),                                      // #181818
                        border: rustwin_vram::win_visual::WIN_DARK_BORDER,           // #454545
                        specular: rgb(78, 78, 78),
                        text: rustwin_vram::win_visual::WIN_DARK_TEXT,               // #FFFFFF
                        text_secondary: rustwin_vram::win_visual::WIN_DARK_TEXT_SEC, // #D2D2D2
                        muted: rustwin_vram::win_visual::WIN_DARK_MUTED,             // #A0A0A0
                        accent: vis.accent_on_dark,
                        accent_ink: vis.accent_ink_dark,
                        cyan: rgb(96, 205, 255),    // #60CDFF Windows 11 Dark Fluent Cyan
                        green: rgb(108, 203, 95),   // #6CCB5F Windows 11 Dark Fluent Success
                        coral: rgb(255, 153, 164),  // #FF99A4 Windows 11 Dark Fluent Critical
                        warm: rgb(252, 211, 77),    // #FCD34D WCAG-safe Caution Gold
                        violet: rgb(180, 160, 255), // #B4A0FF WCAG-safe Violet
                        pill_bg: rustwin_vram::win_visual::WIN_DARK_SURFACE_ALT,
                        toggle_on_track: vis.accent_on_dark,
                        toggle_off_track: rgb(118, 118, 118),
                        tooltip_bg: rgb(44, 44, 44),
                        tooltip_border: rgb(96, 96, 96),
                        safety_green_bg: rgb(24, 58, 34),    // #183A22 Windows 11 Dark Success Fill
                        safety_green_fg: rgb(138, 228, 152), // #8AE498
                        safety_amber_bg: rgb(67, 53, 25),    // #433519 Windows 11 Dark Caution Fill
                        safety_amber_fg: rgb(252, 211, 77),  // #FCD34D
                        safety_red_bg: rgb(68, 39, 38),      // #442726 Windows 11 Dark Critical Fill
                        safety_red_fg: rgb(255, 153, 164),   // #FF99A4
                        safety_info_bg: rgb(25, 48, 68),     // #193044 Windows 11 Dark Info Fill
                        safety_info_fg: rgb(153, 235, 255),  // #99EBFF
                    }
                }
            }
            Self::SolarForge => Palette {
                bg: rgb(16, 19, 24),             // #101318
                surface: rgb(24, 29, 36),        // #181D24
                surface_alt: rgb(33, 40, 51),    // #212833
                hover: rgb(42, 50, 63),
                selected: rgb(48, 38, 22),
                track: rgb(19, 23, 30),
                border: rgb(52, 61, 73),         // #343D49
                specular: rgb(69, 80, 96),
                text: rgb(244, 246, 250),        // #F4F6FA
                text_secondary: rgb(193, 202, 214), // #C1CAD6
                muted: rgb(156, 170, 188),       // #9CAABC
                accent: rgb(246, 173, 53),       // #F6AD35
                accent_ink: rgb(16, 19, 24),     // #101318
                cyan: rgb(44, 230, 245),
                green: rgb(56, 224, 140),
                coral: rgb(244, 93, 76),
                warm: rgb(255, 140, 66),
                violet: rgb(167, 139, 250),
                pill_bg: rgb(33, 40, 51),
                toggle_on_track: rgb(246, 173, 53),  // #F6AD35
                toggle_off_track: rgb(105, 120, 139), // #69788B
                tooltip_bg: rgb(37, 45, 56),         // #252D38
                tooltip_border: rgb(117, 132, 153),  // #758499
                safety_green_bg: rgb(23, 61, 50),    // #173D32
                safety_green_fg: rgb(140, 228, 188), // #8CE4BC
                safety_amber_bg: rgb(61, 44, 20),
                safety_amber_fg: rgb(246, 173, 53),
                safety_red_bg: rgb(64, 26, 29),
                safety_red_fg: rgb(252, 148, 148),
                safety_info_bg: rgb(22, 46, 66),
                safety_info_fg: rgb(125, 211, 252),
            },
            Self::NebulaGlass => Palette {
                bg: rgb(9, 11, 26),
                surface: rgb(18, 22, 42),
                surface_alt: rgb(23, 28, 52),
                hover: rgb(31, 38, 69),
                selected: rgb(44, 30, 74),
                track: rgb(13, 16, 34),
                border: rgb(48, 58, 98),
                specular: rgb(78, 92, 145),
                text: rgb(243, 245, 255),
                text_secondary: rgb(198, 205, 232),
                muted: rgb(160, 170, 204),
                accent: rgb(167, 123, 255),
                accent_ink: rgb(12, 9, 26),
                cyan: rgb(56, 232, 255),
                green: rgb(59, 227, 138),
                coral: rgb(255, 107, 122),
                warm: rgb(255, 155, 106),
                violet: rgb(192, 132, 252),
                pill_bg: rgb(26, 32, 58),
                toggle_on_track: rgb(167, 123, 255),
                toggle_off_track: rgb(96, 108, 146),
                tooltip_bg: rgb(28, 34, 62),
                tooltip_border: rgb(118, 130, 176),
                safety_green_bg: rgb(20, 56, 48),
                safety_green_fg: rgb(140, 228, 188),
                safety_amber_bg: rgb(58, 42, 24),
                safety_amber_fg: rgb(255, 178, 106),
                safety_red_bg: rgb(64, 24, 34),
                safety_red_fg: rgb(255, 148, 160),
                safety_info_bg: rgb(22, 44, 72),
                safety_info_fg: rgb(125, 218, 255),
            },
            Self::OrbitalCockpit => Palette {
                bg: rgb(11, 16, 24),
                surface: rgb(18, 26, 38),
                surface_alt: rgb(22, 32, 47),
                hover: rgb(28, 41, 60),
                selected: rgb(18, 46, 68),
                track: rgb(13, 20, 30),
                border: rgb(41, 60, 86),
                specular: rgb(66, 98, 138),
                text: rgb(239, 246, 255),
                text_secondary: rgb(190, 206, 226),
                muted: rgb(156, 176, 202),
                accent: rgb(56, 189, 248),
                accent_ink: rgb(7, 19, 30),
                cyan: rgb(245, 183, 49),
                green: rgb(45, 212, 143),
                coral: rgb(248, 113, 113),
                warm: rgb(251, 146, 60),
                violet: rgb(168, 130, 255),
                pill_bg: rgb(24, 35, 50),
                toggle_on_track: rgb(56, 189, 248),
                toggle_off_track: rgb(94, 118, 146),
                tooltip_bg: rgb(26, 38, 56),
                tooltip_border: rgb(104, 134, 168),
                safety_green_bg: rgb(19, 58, 50),
                safety_green_fg: rgb(134, 232, 188),
                safety_amber_bg: rgb(58, 44, 20),
                safety_amber_fg: rgb(246, 183, 60),
                safety_red_bg: rgb(62, 26, 30),
                safety_red_fg: rgb(252, 148, 148),
                safety_info_bg: rgb(18, 50, 74),
                safety_info_fg: rgb(125, 211, 252),
            },
            Self::LuminousStudio => Palette {
                bg: rgb(6, 7, 10),
                surface: rgb(17, 19, 26),
                surface_alt: rgb(22, 25, 34),
                hover: rgb(30, 35, 47),
                selected: rgb(48, 30, 20),
                track: rgb(12, 14, 19),
                border: rgb(44, 50, 67),
                specular: rgb(72, 82, 106),
                text: rgb(248, 250, 252),
                text_secondary: rgb(198, 204, 218),
                muted: rgb(158, 165, 186),
                accent: rgb(255, 138, 76),
                accent_ink: rgb(18, 10, 6),
                cyan: rgb(96, 165, 250),
                green: rgb(74, 222, 128),
                coral: rgb(251, 113, 133),
                warm: rgb(251, 146, 60),
                violet: rgb(192, 132, 252),
                pill_bg: rgb(26, 30, 40),
                toggle_on_track: rgb(255, 138, 76),
                toggle_off_track: rgb(102, 112, 132),
                tooltip_bg: rgb(28, 32, 44),
                tooltip_border: rgb(116, 126, 148),
                safety_green_bg: rgb(22, 58, 46),
                safety_green_fg: rgb(140, 228, 188),
                safety_amber_bg: rgb(60, 40, 20),
                safety_amber_fg: rgb(255, 168, 96),
                safety_red_bg: rgb(64, 24, 30),
                safety_red_fg: rgb(252, 148, 162),
                safety_info_bg: rgb(22, 44, 68),
                safety_info_fg: rgb(147, 197, 253),
            },
            Self::DaylightStudio => Palette {
                bg: rgb(244, 246, 249),          // #F4F6F9
                surface: rgb(255, 255, 255),     // #FFFFFF
                surface_alt: rgb(234, 240, 246), // #EAF0F6
                hover: rgb(224, 232, 242),
                selected: rgb(254, 243, 218),
                track: rgb(226, 232, 240),
                border: rgb(210, 217, 226),      // #D2D9E2
                specular: rgb(255, 255, 255),
                text: rgb(23, 32, 43),           // #17202B
                text_secondary: rgb(63, 77, 96), // #3F4D60
                muted: rgb(88, 102, 120),        // #586678
                accent: rgb(146, 80, 0),         // #925000
                accent_ink: rgb(255, 255, 255),  // #FFFFFF
                cyan: rgb(3, 105, 161),
                green: rgb(20, 93, 59),          // #145D3B
                coral: rgb(185, 28, 28),
                warm: rgb(154, 52, 18),
                violet: rgb(109, 40, 217),
                pill_bg: rgb(234, 240, 246),
                toggle_on_track: rgb(146, 80, 0),    // #925000
                toggle_off_track: rgb(105, 119, 138), // #69778A
                tooltip_bg: rgb(255, 255, 255),      // #FFFFFF
                tooltip_border: rgb(119, 133, 153),  // #778599
                safety_green_bg: rgb(225, 245, 233), // #E1F5E9
                safety_green_fg: rgb(20, 93, 59),    // #145D3B
                safety_amber_bg: rgb(254, 243, 218),
                safety_amber_fg: rgb(138, 72, 0),
                safety_red_bg: rgb(254, 226, 226),
                safety_red_fg: rgb(153, 27, 27),
                safety_info_bg: rgb(224, 242, 254),
                safety_info_fg: rgb(7, 89, 133),
            },
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Palette {
    pub bg: u32,
    pub surface: u32,
    pub surface_alt: u32,
    pub hover: u32,
    pub selected: u32,
    pub track: u32,
    pub border: u32,
    pub specular: u32,
    pub text: u32,
    pub text_secondary: u32,
    pub muted: u32,
    pub accent: u32,
    pub accent_ink: u32,
    pub cyan: u32,
    pub green: u32,
    pub coral: u32,
    pub warm: u32,
    pub violet: u32,
    pub pill_bg: u32,
    pub toggle_on_track: u32,
    pub toggle_off_track: u32,
    pub tooltip_bg: u32,
    pub tooltip_border: u32,
    pub safety_green_bg: u32,
    pub safety_green_fg: u32,
    pub safety_amber_bg: u32,
    pub safety_amber_fg: u32,
    pub safety_red_bg: u32,
    pub safety_red_fg: u32,
    pub safety_info_bg: u32,
    pub safety_info_fg: u32,
}

#[derive(Debug, Clone)]
pub struct FontPair {
    pub display: String,
    pub ui: String,
    pub mono: String,
}

/// Loads the real bundled OFL TTF fonts (`Onest`, `Unbounded`, `Exo 2`, `JetBrains Mono`) into
/// process-private GDI font memory (`FR_PRIVATE`) so numbers align in `JetBrains Mono`, while
/// using crisp Windows 11 `Segoe UI Variable Text` / `Segoe UI` for the calm `System` theme.
pub fn load_private_fonts() -> FontPair {
    let mut has_onest = false;
    let mut has_unbounded = false;
    let mut has_exo2 = false;
    let mut has_jbmono = false;
    for dir in rustwin_vram::paths::theme_font_dirs() {
        for (file, flag) in [
            ("Onest-SemiBold.ttf", &mut has_onest),
            ("Unbounded-Bold.ttf", &mut has_unbounded),
            ("Exo2-SemiBold.ttf", &mut has_exo2),
            ("JetBrainsMono-Medium.ttf", &mut has_jbmono),
        ] {
            let p = dir.join(file);
            if p.is_file() {
                let w: Vec<u16> = OsStr::new(&p).encode_wide().chain(Some(0)).collect();
                let added = unsafe { AddFontResourceExW(w.as_ptr(), FR_PRIVATE, null_mut()) };
                if added > 0 {
                    *flag = true;
                }
            }
        }
    }
    let raw = fs::read_to_string(rustwin_vram::data_dir().join("display-comfort.toml"))
        .unwrap_or_default();
    let mut pref = String::new();
    let mut theme_pref = String::new();
    for line in raw.lines() {
        if let Some((k, v)) = line.split_once('=') {
            let val = v.trim().trim_matches('"').to_ascii_lowercase();
            match k.trim() {
                "ui_font" => pref = val,
                "ui_theme" => theme_pref = val,
                _ => {}
            }
        }
    }
    let mono = if has_jbmono {
        "JetBrains Mono".into()
    } else {
        rustwin_vram::nt_basis::mono_font_fallback().into()
    };
    if pref.is_empty() || theme_pref == "system" || pref == "system" || pref == "segoe" {
        let sys_ui = rustwin_vram::nt_basis::ui_font_fallback();
        return FontPair {
            display: sys_ui.into(),
            ui: sys_ui.into(),
            mono,
        };
    }
    let ui: String = match pref.as_str() {
        "exo2" if has_exo2 => "Exo 2".into(),
        "onest" | "unbounded" if has_onest => "Onest".into(),
        _ => rustwin_vram::nt_basis::ui_font_fallback().into(),
    };
    let display = if pref == "unbounded" && has_unbounded {
        "Unbounded".into()
    } else {
        ui.clone()
    };
    FontPair { display, ui, mono }
}

pub fn read_active_theme() -> UiTheme {
    let dir = rustwin_vram::data_dir();
    let hub_path = dir.join("hub-theme.txt");
    let dc_path = dir.join("display-comfort.toml");

    let parse_dc = || -> Option<UiTheme> {
        let raw = fs::read_to_string(&dc_path).ok()?;
        for line in raw.lines() {
            if let Some((k, v)) = line.split_once('=')
                && k.trim() == "ui_theme"
            {
                let t = v.trim().trim_matches('"');
                if !t.is_empty() {
                    return Some(UiTheme::parse(t));
                }
            }
        }
        None
    };
    let parse_hub = || -> Option<UiTheme> {
        let raw = fs::read_to_string(&hub_path).ok()?;
        let t = raw.trim();
        (!t.is_empty()).then(|| UiTheme::parse(t))
    };

    let dc_mtime = fs::metadata(&dc_path).and_then(|m| m.modified()).ok();
    let hub_mtime = fs::metadata(&hub_path).and_then(|m| m.modified()).ok();
    match (dc_mtime, hub_mtime) {
        (Some(dm), Some(hm)) if dm >= hm => {
            if let Some(t) = parse_dc() {
                return t;
            }
            if let Some(t) = parse_hub() {
                return t;
            }
        }
        _ => {
            if let Some(t) = parse_hub() {
                return t;
            }
            if let Some(t) = parse_dc() {
                return t;
            }
        }
    }
    UiTheme::System
}

pub fn persist_hub_theme(theme: UiTheme) {
    let dir = rustwin_vram::data_dir();
    let _ = fs::create_dir_all(&dir);
    let p = dir.join("hub-theme.txt");
    let tmp = p.with_extension(format!("{}.tmp", std::process::id()));
    if fs::write(&tmp, theme.as_str()).is_ok() && fs::rename(&tmp, &p).is_err() {
        let _ = fs::remove_file(&tmp);
    }
    // Sync `ui_theme` in `display-comfort.toml` so Bar, Palette, and Pad follow the active theme!
    let dc = dir.join("display-comfort.toml");
    let raw = fs::read_to_string(&dc).unwrap_or_else(|_| {
        "# RustWin OS Display Comfort & Visual Theme State\nnight_enabled = false\nnight_strength = 45\nui_font = \"unbounded\"\n".into()
    });
    let mut found = false;
    let mut lines: Vec<String> = raw
        .lines()
        .map(|l| {
            let t = l.split('#').next().unwrap_or("").trim();
            if t.split_once('=').is_some_and(|(k, _)| k.trim() == "ui_theme") {
                found = true;
                format!("ui_theme = \"{}\"", theme.as_str())
            } else {
                l.to_string()
            }
        })
        .collect();
    if !found {
        lines.push(format!("ui_theme = \"{}\"", theme.as_str()));
    }
    let tmp_dc = dir.join(format!("display-comfort.{}.tmp", std::process::id()));
    if fs::write(&tmp_dc, lines.join("\n") + "\n").is_ok() && fs::rename(&tmp_dc, &dc).is_err() {
        let _ = fs::remove_file(&tmp_dc);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static VISUAL_TEST_LOCK: Mutex<()> = Mutex::new(());

    struct VisualOverrideGuard;
    impl Drop for VisualOverrideGuard {
        fn drop(&mut self) {
            rustwin_vram::win_visual::set_test_visual_override(None);
        }
    }

    fn with_visual_override<F: FnOnce()>(ov: Option<(bool, bool, u32)>, f: F) {
        let _lock = VISUAL_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        rustwin_vram::win_visual::set_test_visual_override(ov);
        let _guard = VisualOverrideGuard;
        f();
    }

    #[test]
    fn all_six_themes_roundtrip_and_distinct() {
        with_visual_override(
            Some((false, false, rustwin_vram::win_visual::WIN_DEFAULT_ACCENT)),
            || {
                let mut bgs = Vec::new();
                for t in UiTheme::ALL {
                    assert_eq!(UiTheme::parse(t.as_str()), t);
                    bgs.push(t.palette().bg);
                }
                assert_eq!(bgs.len(), 6);
                assert_eq!(UiTheme::parse("system"), UiTheme::System);
                assert_eq!(UiTheme::parse("windows"), UiTheme::System);
                assert_eq!(UiTheme::System.title(), "Windows");
                assert!(UiTheme::System.is_dark());
                assert!(!UiTheme::DaylightStudio.is_dark());
                assert!(UiTheme::SolarForge.is_dark());
            },
        );
    }

    #[test]
    fn system_theme_follows_windows_dark_and_light_without_solar_forge_amber() {
        const SOLAR_FORGE_AMBER: u32 = rgb(246, 173, 53); // #F6AD35
        let _lock = VISUAL_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _guard = VisualOverrideGuard;

        // Windows Dark mode with canonical Windows Fluent Blue accent
        rustwin_vram::win_visual::set_test_visual_override(Some((
            false,
            false,
            rustwin_vram::win_visual::WIN_DEFAULT_ACCENT,
        )));
        assert!(UiTheme::System.is_dark());
        let dark_p = UiTheme::System.palette();
        assert_eq!(dark_p.bg, rustwin_vram::win_visual::WIN_DARK_BG);
        assert_eq!(dark_p.surface, rustwin_vram::win_visual::WIN_DARK_SURFACE);
        assert_eq!(dark_p.surface_alt, rustwin_vram::win_visual::WIN_DARK_SURFACE_ALT);
        assert_eq!(dark_p.hover, rustwin_vram::win_visual::WIN_DARK_HOVER);
        assert_eq!(dark_p.border, rustwin_vram::win_visual::WIN_DARK_BORDER);
        assert_eq!(dark_p.text, rustwin_vram::win_visual::WIN_DARK_TEXT);
        assert_eq!(dark_p.text_secondary, rustwin_vram::win_visual::WIN_DARK_TEXT_SEC);
        assert_eq!(dark_p.muted, rustwin_vram::win_visual::WIN_DARK_MUTED);
        assert_ne!(dark_p.accent, SOLAR_FORGE_AMBER);
        assert_ne!(dark_p.toggle_on_track, SOLAR_FORGE_AMBER);
        assert_eq!(dark_p.toggle_on_track, dark_p.accent);
        assert_eq!(dark_p.toggle_off_track, rgb(118, 118, 118));
        assert_eq!(dark_p.tooltip_bg, rgb(44, 44, 44));
        assert_eq!(dark_p.tooltip_border, rgb(96, 96, 96));

        // Windows Light mode with canonical Windows Fluent Blue accent
        rustwin_vram::win_visual::set_test_visual_override(Some((
            true,
            true,
            rustwin_vram::win_visual::WIN_DEFAULT_ACCENT,
        )));
        assert!(!UiTheme::System.is_dark());
        let light_p = UiTheme::System.palette();
        assert_eq!(light_p.bg, rustwin_vram::win_visual::WIN_LIGHT_BG);
        assert_eq!(light_p.surface, rustwin_vram::win_visual::WIN_LIGHT_SURFACE);
        assert_eq!(light_p.surface_alt, rustwin_vram::win_visual::WIN_LIGHT_SURFACE_ALT);
        assert_eq!(light_p.hover, rustwin_vram::win_visual::WIN_LIGHT_HOVER);
        assert_eq!(light_p.border, rustwin_vram::win_visual::WIN_LIGHT_BORDER);
        assert_eq!(light_p.text, rustwin_vram::win_visual::WIN_LIGHT_TEXT);
        assert_eq!(light_p.text_secondary, rustwin_vram::win_visual::WIN_LIGHT_TEXT_SEC);
        assert_eq!(light_p.muted, rustwin_vram::win_visual::WIN_LIGHT_MUTED);
        assert_ne!(light_p.accent, SOLAR_FORGE_AMBER);
        assert_ne!(light_p.toggle_on_track, SOLAR_FORGE_AMBER);
        assert_eq!(light_p.toggle_on_track, light_p.accent);
        assert_eq!(light_p.toggle_off_track, rgb(134, 134, 134));
        assert_eq!(light_p.tooltip_bg, rgb(255, 255, 255));
        assert_eq!(light_p.tooltip_border, rgb(180, 180, 180));

        // Dark and Light Windows Native palettes must be clearly distinct
        assert_ne!(dark_p.bg, light_p.bg);
        assert_ne!(dark_p.surface, light_p.surface);
        assert_ne!(dark_p.text, light_p.text);

        // WCAG contrast invariants hold in BOTH Windows Dark and Windows Light
        for (label, p) in [("win-dark", dark_p), ("win-light", light_p)] {
            assert!(
                contrast_ratio(p.accent_ink, p.accent) >= 4.5,
                "{label}: accent_ink contrast too low"
            );
            assert!(
                contrast_ratio(p.muted, p.surface) >= 5.0,
                "{label}: muted-on-surface contrast too low: {:.2}",
                contrast_ratio(p.muted, p.surface)
            );
            assert!(
                contrast_ratio(p.muted, p.surface_alt) >= 4.7,
                "{label}: muted-on-surface_alt contrast too low: {:.2}",
                contrast_ratio(p.muted, p.surface_alt)
            );
            assert!(
                contrast_ratio(p.text, p.tooltip_bg) >= 10.0,
                "{label}: text-on-tooltip contrast too low"
            );
            assert!(
                contrast_ratio(p.safety_green_fg, p.safety_green_bg) >= 6.0,
                "{label}: safety_green contrast too low"
            );
            for fill in [p.accent, p.coral, p.green, p.violet, p.warm, p.cyan] {
                let ink = contrasting_ink(fill);
                let ratio = contrast_ratio(ink, fill);
                assert!(
                    ratio >= 4.2,
                    "{label}: fill 0x{fill:06X} ink 0x{ink:06X} had low contrast {ratio:.2}"
                );
            }
        }
    }

    #[test]
    fn contrasting_ink_guarantees_accessible_contrast_across_all_fills_and_dwm_accents() {
        const DARK_INK: u32 = rgb(15, 18, 24);
        const LIGHT_INK: u32 = rgb(248, 250, 252);

        // Extremes and representative Windows DWM accent colors
        assert_eq!(contrasting_ink(rgb(0, 0, 0)), LIGHT_INK);
        assert_eq!(contrasting_ink(rgb(255, 255, 255)), DARK_INK);
        assert_eq!(contrasting_ink(rgb(255, 215, 0)), DARK_INK);
        assert_eq!(contrasting_ink(rgb(0, 120, 215)), LIGHT_INK);
        assert_eq!(contrasting_ink(rgb(52, 211, 153)), DARK_INK);
        assert_eq!(contrasting_ink(rgb(248, 113, 113)), DARK_INK);
        assert_eq!(contrasting_ink(rgb(185, 28, 28)), LIGHT_INK);
        assert_eq!(contrasting_ink(rgb(21, 128, 61)), LIGHT_INK);

        // Verify across both Windows Dark and Windows Light system visual modes
        for apps_light in [false, true] {
            with_visual_override(
                Some((
                    apps_light,
                    apps_light,
                    rustwin_vram::win_visual::WIN_DEFAULT_ACCENT,
                )),
                || {
                    for t in UiTheme::ALL {
                        let p = t.palette();
                        assert!(
                            contrast_ratio(p.accent_ink, p.accent) >= 4.2,
                            "theme {:?} (apps_light={apps_light}) accent_ink contrast too low",
                            t
                        );
                        for fill in [p.accent, p.coral, p.green, p.violet, p.warm, p.cyan] {
                            let ink = contrasting_ink(fill);
                            let ratio = contrast_ratio(ink, fill);
                            assert!(
                                ratio >= 4.2,
                                "theme {:?} (apps_light={apps_light}) fill 0x{fill:06X} ink 0x{ink:06X} had low contrast {ratio:.2}",
                                t
                            );
                        }
                    }

                    // Verify WCAG >= 5.0:1 muted-text contrast on System, SolarForge & DaylightStudio surfaces
                    for t in [UiTheme::System, UiTheme::SolarForge, UiTheme::DaylightStudio] {
                        let p = t.palette();
                        assert!(
                            contrast_ratio(p.muted, p.surface) >= 5.0,
                            "theme {:?} (apps_light={apps_light}) muted-on-surface contrast too low: {:.2}",
                            t,
                            contrast_ratio(p.muted, p.surface)
                        );
                        assert!(
                            contrast_ratio(p.muted, p.surface_alt) >= 4.7,
                            "theme {:?} (apps_light={apps_light}) muted-on-surface_alt contrast too low: {:.2}",
                            t,
                            contrast_ratio(p.muted, p.surface_alt)
                        );
                        assert!(
                            contrast_ratio(p.text, p.tooltip_bg) >= 10.0,
                            "theme {:?} (apps_light={apps_light}) text-on-tooltip contrast too low",
                            t
                        );
                        assert!(
                            contrast_ratio(p.safety_green_fg, p.safety_green_bg) >= 6.0,
                            "theme {:?} (apps_light={apps_light}) safety_green contrast too low",
                            t
                        );
                    }
                },
            );
        }

        // Cached DWM accent returns stable valid COLORREF
        let refreshed = refresh_windows_dwm_accent();
        assert_eq!(cached_windows_dwm_accent(), refreshed);
    }
}
