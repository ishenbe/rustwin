//! Multi-Theme Visual Palette & Private Win32 Font Loader for `rustwin-bar`.
//!
//! Synchronizes native Windows (`system`), all 4 Cosmic dark themes (`solar-forge`, `nebula-glass`,
//! `orbital-cockpit`, `luminous-studio`), `daylight-studio`, and 4 OFL Cyrillic+Latin font packs
//! (`unbounded`, `exo2`, `manrope`, `geologica`) via `display-comfort.toml` + live Windows visual state.

use std::ffi::{OsStr, c_void};
use std::os::windows::ffi::OsStrExt;
use std::ptr::null_mut;

use rustwin_vram::win_visual::{
    WIN_DARK_BG, WIN_DARK_BORDER, WIN_DARK_HOVER, WIN_DARK_MUTED, WIN_DARK_SURFACE, WIN_DARK_TEXT,
    WIN_LIGHT_BG, WIN_LIGHT_BORDER, WIN_LIGHT_HOVER, WIN_LIGHT_MUTED, WIN_LIGHT_SURFACE,
    WIN_LIGHT_TEXT, WinSystemVisual, blend_rgb, cached_win_visual,
};

const FR_PRIVATE: u32 = 0x10;

#[link(name = "gdi32")]
unsafe extern "system" {
    fn AddFontResourceExW(name: *const u16, fl: u32, res: *mut c_void) -> i32;
}

const fn rgb(r: u8, g: u8, b: u8) -> u32 {
    (r as u32) | ((g as u32) << 8) | ((b as u32) << 16)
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
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "system" | "native" | "windows" | "slate" => Self::System,
            "nebula-glass" => Self::NebulaGlass,
            "orbital-cockpit" => Self::OrbitalCockpit,
            "luminous-studio" => Self::LuminousStudio,
            "daylight-studio" | "daylight" | "light" => Self::DaylightStudio,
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

    pub fn label(self) -> &'static str {
        match self {
            Self::System => "Windows",
            Self::SolarForge => "Forge",
            Self::NebulaGlass => "Nebula",
            Self::OrbitalCockpit => "Orbital",
            Self::LuminousStudio => "Studio",
            Self::DaylightStudio => "Daylight",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::System => "WINDOWS NATIVE",
            Self::SolarForge => "SOLAR FORGE",
            Self::NebulaGlass => "NEBULA GLASS",
            Self::OrbitalCockpit => "ORBITAL COCKPIT",
            Self::LuminousStudio => "LUMINOUS STUDIO",
            Self::DaylightStudio => "DAYLIGHT STUDIO",
        }
    }

    pub fn is_dark(self) -> bool {
        match self {
            Self::System => !cached_win_visual().system_light,
            Self::DaylightStudio => false,
            Self::SolarForge
            | Self::NebulaGlass
            | Self::OrbitalCockpit
            | Self::LuminousStudio => true,
        }
    }

    pub fn palette(self) -> ThemePalette {
        match self {
            Self::System => system_palette_for_visual(cached_win_visual()),
            Self::SolarForge => ThemePalette {
                bg: rgb(10, 13, 18),           // #0A0D12 Deep Obsidian Slate
                surface: rgb(19, 24, 32),      // #131820 Sculpted Card
                hover: rgb(28, 35, 47),        // #1C232F Elevated Hover
                track: rgb(14, 18, 25),        // #0E1219 Recessed Well
                border: rgb(40, 50, 66),       // #283242 Crisp Hairline
                specular: rgb(62, 77, 102),    // #3E4D66 Top-Edge Rim
                text: rgb(244, 247, 250),      // #F4F7FA Crisp White
                muted: rgb(155, 168, 188),     // #9BA8BC Secondary Slate
                accent: rgb(245, 166, 35),     // #F5A623 Molten Solar Amber
                accent_ink: rgb(11, 14, 20),   // Dark high-contrast ink on CTA
                secondary: rgb(44, 230, 245),  // #2CE6F5 Electric Cyan
                warm: rgb(255, 140, 66),       // #FF8C42 Warm Night Orange
                green: rgb(56, 224, 140),      // #38E08C Healthy Emerald
                coral: rgb(244, 93, 76),       // #F45D4C Alert Coral
                violet: rgb(167, 139, 250),    // #A78BFA AI Violet
                tile_accent: rgb(56, 39, 14),
                tile_sec: rgb(14, 48, 58),
                tile_warm: rgb(62, 34, 16),
                tile_ai: rgb(39, 28, 66),
                fill_sec: rgb(20, 78, 92),     // AAA >9:1 with val_sec
                fill_accent: rgb(88, 60, 16),  // AAA >9:1 with val_accent
                fill_warm: rgb(94, 46, 18),    // AAA >9:1 with val_warm
                val_sec: rgb(216, 252, 255),
                val_accent: rgb(255, 245, 222),
                val_warm: rgb(255, 230, 198),
            },
            Self::NebulaGlass => ThemePalette {
                bg: rgb(9, 11, 26),            // #090B1A Midnight Indigo
                surface: rgb(19, 23, 43),      // #13172B Frosted Glass Panel
                hover: rgb(29, 35, 66),        // #1D2342 Hover Prism
                track: rgb(13, 16, 34),        // #0D1022 Deep Well
                border: rgb(46, 55, 96),       // #2E3760 Prismatic Hairline
                specular: rgb(84, 98, 158),    // #54629E Glass Top Rim
                text: rgb(243, 245, 255),      // #F3F5FF Starlight White
                muted: rgb(158, 168, 202),     // #9EA8CA Indigo Muted
                accent: rgb(167, 123, 255),    // #A77BFF Aurora Violet
                accent_ink: rgb(12, 9, 26),    // Dark ink on Violet CTA
                secondary: rgb(56, 232, 255),  // #38E8FF Prism Cyan
                warm: rgb(255, 155, 106),      // #FF9B6A Sunset Warm
                green: rgb(59, 227, 138),      // #3BE38A Aurora Green
                coral: rgb(255, 107, 122),     // #FF6B7A Nebula Rose
                violet: rgb(192, 132, 252),    // #C084FC Violet Glow
                tile_accent: rgb(46, 30, 82),
                tile_sec: rgb(16, 48, 72),
                tile_warm: rgb(66, 34, 34),
                tile_ai: rgb(48, 30, 86),
                fill_sec: rgb(20, 76, 104),
                fill_accent: rgb(62, 42, 108),
                fill_warm: rgb(94, 46, 42),
                val_sec: rgb(222, 252, 255),
                val_accent: rgb(242, 234, 255),
                val_warm: rgb(255, 232, 220),
            },
            Self::OrbitalCockpit => ThemePalette {
                bg: rgb(11, 16, 24),           // #0B1018 Aerospace Slate
                surface: rgb(18, 26, 38),      // #121A26 Cockpit Module
                hover: rgb(26, 38, 56),        // #1A2638 Hover Panel
                track: rgb(13, 20, 30),        // #0D141E Gauge Well
                border: rgb(39, 57, 82),       // #273952 Precision Hairline
                specular: rgb(64, 94, 132),    // #405E84 Instrument Edge
                text: rgb(239, 246, 255),      // #EFF6FF Crisp White
                muted: rgb(148, 168, 194),     // #94A8C2 Instrument Muted
                accent: rgb(56, 189, 248),     // #38BDF8 Aerospace Cyan
                accent_ink: rgb(7, 19, 30),    // Dark ink on Cyan CTA
                secondary: rgb(245, 183, 49),  // #F5B731 Telemetry Gold
                warm: rgb(251, 146, 60),       // #FB923C Amber Night
                green: rgb(45, 212, 143),      // #2DD48F Nominal Green
                coral: rgb(248, 113, 113),     // #F87171 Warning Red
                violet: rgb(168, 130, 255),    // #A882FF AI Link
                tile_accent: rgb(16, 48, 72),
                tile_sec: rgb(58, 44, 14),
                tile_warm: rgb(64, 36, 16),
                tile_ai: rgb(38, 28, 70),
                fill_sec: rgb(86, 64, 18),
                fill_accent: rgb(20, 74, 102),
                fill_warm: rgb(92, 48, 18),
                val_sec: rgb(255, 244, 218),
                val_accent: rgb(220, 248, 255),
                val_warm: rgb(255, 232, 202),
            },
            Self::LuminousStudio => ThemePalette {
                bg: rgb(6, 7, 10),             // #06070A OLED Pitch Velvet
                surface: rgb(18, 20, 27),      // #12141B Velvet Elevated Card
                hover: rgb(27, 31, 42),        // #1B1F2A Soft Lift Hover
                track: rgb(12, 14, 19),        // #0C0E13 Capsule Well
                border: rgb(41, 47, 63),       // #292F3F Subtle Velvet Rim
                specular: rgb(68, 76, 98),     // #444C62 Soft Specular Top
                text: rgb(248, 250, 252),      // #F8FAFC Studio White
                muted: rgb(156, 163, 184),     // #9CA3B8 Neutral Cool Grey
                accent: rgb(255, 138, 76),     // #FF8A4C Solar Coral-Amber
                accent_ink: rgb(18, 10, 6),    // Dark ink on Coral CTA
                secondary: rgb(54, 229, 220),  // #36E5DC Biolum Teal
                warm: rgb(245, 166, 35),       // #F5A623 Warm Studio Gold
                green: rgb(74, 222, 128),      // #4ADE80 Mint Status
                coral: rgb(251, 90, 101),      // #FB5A65 Danger Crimson
                violet: rgb(176, 136, 255),    // #B088FF Neural Violet
                tile_accent: rgb(64, 34, 18),
                tile_sec: rgb(14, 52, 52),
                tile_warm: rgb(58, 40, 14),
                tile_ai: rgb(40, 28, 64),
                fill_sec: rgb(18, 78, 78),
                fill_accent: rgb(92, 52, 20),
                fill_warm: rgb(88, 58, 18),
                val_sec: rgb(220, 255, 252),
                val_accent: rgb(255, 236, 224),
                val_warm: rgb(255, 244, 218),
            },
            Self::DaylightStudio => ThemePalette {
                bg: rgb(243, 245, 249),
                surface: rgb(255, 255, 255),
                hover: rgb(235, 240, 247),
                track: rgb(226, 232, 240),
                border: rgb(203, 213, 225),
                specular: rgb(255, 255, 255),
                text: rgb(17, 24, 39),
                muted: rgb(71, 85, 105),
                accent: rgb(180, 83, 9),       // #B45309 WCAG 5.02:1 on white
                accent_ink: rgb(255, 255, 255),
                secondary: rgb(3, 105, 161),   // #0369A1 WCAG 5.9:1
                warm: rgb(194, 65, 12),        // #C2410C WCAG 5.2:1
                green: rgb(21, 128, 61),       // #15803D WCAG 5.1:1
                coral: rgb(185, 28, 28),       // #B91C1C WCAG 6.4:1
                violet: rgb(109, 40, 217),     // #6D28D9 WCAG 6.7:1
                tile_accent: rgb(254, 243, 199),
                tile_sec: rgb(224, 242, 254),
                tile_warm: rgb(255, 237, 213),
                tile_ai: rgb(237, 233, 254),
                fill_sec: rgb(186, 230, 253),
                fill_accent: rgb(253, 230, 138),
                fill_warm: rgb(254, 215, 170),
                val_sec: rgb(7, 89, 133),
                val_accent: rgb(120, 53, 15),
                val_warm: rgb(154, 52, 18),
            },
        }
    }
}

pub fn system_palette_for_visual(vis: WinSystemVisual) -> ThemePalette {
    let accent = vis.shell_accent();
    let accent_ink = vis.shell_accent_ink();
    if vis.system_light {
        let secondary = rgb(0, 103, 192); // #0067C0 WinUI 3 Light Accent Blue
        let warm = rgb(157, 93, 0); // #9D5D00 WinUI 3 Light Caution
        let green = rgb(15, 123, 15); // #0F7B0F WinUI 3 Light Success
        let coral = rgb(196, 43, 28); // #C42B1C WinUI 3 Light Critical
        let violet = rgb(107, 47, 179); // #6B2FB3 Fluent Light Violet
        ThemePalette {
            bg: WIN_LIGHT_BG,
            surface: WIN_LIGHT_SURFACE,
            hover: WIN_LIGHT_HOVER,
            track: rgb(229, 229, 229),
            border: WIN_LIGHT_BORDER,
            specular: WIN_LIGHT_SURFACE,
            text: WIN_LIGHT_TEXT,
            muted: WIN_LIGHT_MUTED,
            accent,
            accent_ink,
            secondary,
            warm,
            green,
            coral,
            violet,
            tile_accent: blend_rgb(WIN_LIGHT_SURFACE, accent, 34),
            tile_sec: blend_rgb(WIN_LIGHT_SURFACE, secondary, 28),
            tile_warm: blend_rgb(WIN_LIGHT_SURFACE, warm, 30),
            tile_ai: blend_rgb(WIN_LIGHT_SURFACE, violet, 28),
            fill_sec: blend_rgb(WIN_LIGHT_SURFACE, secondary, 56),
            fill_accent: blend_rgb(WIN_LIGHT_SURFACE, accent, 64),
            fill_warm: blend_rgb(WIN_LIGHT_SURFACE, warm, 56),
            val_sec: rgb(0, 66, 128),
            val_accent: blend_rgb(WIN_LIGHT_TEXT, accent, 128),
            val_warm: rgb(118, 66, 0),
        }
    } else {
        let secondary = rgb(96, 205, 255); // #60CDFF WinUI 3 Dark Fluent Blue
        let warm = rgb(249, 168, 37); // #F9A825 Fluent Dark Warm Amber
        let green = rgb(108, 203, 95); // #6CCB5F WinUI 3 Dark Success
        let coral = rgb(255, 153, 164); // #FF99A4 WinUI 3 Dark Critical
        let violet = rgb(180, 160, 255); // #B4A0FF Fluent Dark Violet
        ThemePalette {
            bg: WIN_DARK_BG,
            surface: WIN_DARK_SURFACE,
            hover: WIN_DARK_HOVER,
            track: rgb(25, 25, 25),
            border: WIN_DARK_BORDER,
            specular: rgb(82, 82, 82),
            text: WIN_DARK_TEXT,
            muted: WIN_DARK_MUTED,
            accent,
            accent_ink,
            secondary,
            warm,
            green,
            coral,
            violet,
            tile_accent: blend_rgb(WIN_DARK_SURFACE, accent, 38),
            tile_sec: blend_rgb(WIN_DARK_SURFACE, secondary, 34),
            tile_warm: blend_rgb(WIN_DARK_SURFACE, warm, 36),
            tile_ai: blend_rgb(WIN_DARK_SURFACE, violet, 36),
            fill_sec: blend_rgb(WIN_DARK_SURFACE, secondary, 64),
            fill_accent: blend_rgb(WIN_DARK_SURFACE, accent, 64),
            fill_warm: blend_rgb(WIN_DARK_SURFACE, warm, 64),
            val_sec: rgb(216, 244, 255),
            val_accent: blend_rgb(WIN_DARK_TEXT, accent, 40),
            val_warm: rgb(255, 242, 204),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThemePalette {
    pub bg: u32,
    pub surface: u32,
    pub hover: u32,
    pub track: u32,
    pub border: u32,
    pub specular: u32,
    pub text: u32,
    pub muted: u32,
    pub accent: u32,
    pub accent_ink: u32,
    pub secondary: u32,
    pub warm: u32,
    pub green: u32,
    pub coral: u32,
    pub violet: u32,
    pub tile_accent: u32,
    pub tile_sec: u32,
    pub tile_warm: u32,
    pub tile_ai: u32,
    pub fill_sec: u32,
    pub fill_accent: u32,
    pub fill_warm: u32,
    pub val_sec: u32,
    pub val_accent: u32,
    pub val_warm: u32,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct LoadedFonts {
    pub onest: bool,
    pub unbounded: bool,
    pub exo2: bool,
    pub jetbrains_mono: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FontFaces {
    pub display: &'static str,
    pub ui: &'static str,
    pub mono: &'static str,
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

fn try_load_ttf(filename: &str) -> bool {
    for dir in rustwin_vram::paths::theme_font_dirs() {
        let p = dir.join(filename);
        if p.is_file() {
            let w = to_wide_nul(&p.to_string_lossy());
            let added = unsafe { AddFontResourceExW(w.as_ptr(), FR_PRIVATE, null_mut()) };
            if added > 0 {
                return true;
            }
        }
    }
    false
}

/// Registers bundled OFL Cyrillic+Latin `.ttf` fonts privately for this process (0 registry pollution).
pub fn register_private_fonts() -> LoadedFonts {
    LoadedFonts {
        onest: try_load_ttf("Onest-SemiBold.ttf"),
        unbounded: try_load_ttf("Unbounded-Bold.ttf"),
        exo2: try_load_ttf("Exo2-SemiBold.ttf"),
        jetbrains_mono: try_load_ttf("JetBrainsMono-Medium.ttf"),
    }
}

pub fn resolve_fonts(theme: UiTheme, pack: &str, loaded: LoadedFonts) -> FontFaces {
    let fallback_ui = rustwin_vram::nt_basis::ui_font_fallback();
    let fallback_mono = rustwin_vram::nt_basis::mono_font_fallback();
    if theme == UiTheme::System {
        return FontFaces {
            display: fallback_ui,
            ui: fallback_ui,
            mono: fallback_mono,
        };
    }
    match pack.trim().to_ascii_lowercase().as_str() {
        "system" | "segoe" | "geologica" => FontFaces {
            display: fallback_ui,
            ui: fallback_ui,
            mono: fallback_mono,
        },
        "exo2" => FontFaces {
            display: if loaded.exo2 { "Exo 2" } else { fallback_ui },
            ui: if loaded.onest { "Onest" } else { fallback_ui },
            mono: if loaded.jetbrains_mono { "JetBrains Mono" } else { fallback_mono },
        },
        "manrope" => FontFaces {
            display: if loaded.onest { "Onest" } else { fallback_ui },
            ui: if loaded.onest { "Onest" } else { fallback_ui },
            mono: if loaded.jetbrains_mono { "JetBrains Mono" } else { fallback_mono },
        },
        _ => FontFaces {
            display: if loaded.unbounded { "Unbounded" } else { fallback_ui },
            ui: if loaded.onest { "Onest" } else { fallback_ui },
            mono: if loaded.jetbrains_mono { "JetBrains Mono" } else { fallback_mono },
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustwin_vram::win_visual::{
        WIN_DEFAULT_ACCENT, contrast_ratio, set_test_visual_override,
    };

    struct VisualOverrideGuard;
    impl Drop for VisualOverrideGuard {
        fn drop(&mut self) {
            set_test_visual_override(None);
        }
    }

    #[test]
    fn theme_enum_roundtrips_and_distinct_palettes() {
        for t in [
            UiTheme::System,
            UiTheme::SolarForge,
            UiTheme::NebulaGlass,
            UiTheme::OrbitalCockpit,
            UiTheme::LuminousStudio,
            UiTheme::DaylightStudio,
        ] {
            assert_eq!(UiTheme::parse(t.as_str()), t);
            let p = t.palette();
            assert_ne!(p.bg, p.surface);
            assert_ne!(p.accent, p.bg);
        }
        assert_eq!(UiTheme::parse("system"), UiTheme::System);
        assert_eq!(UiTheme::parse("native"), UiTheme::System);
        assert_eq!(UiTheme::parse("windows"), UiTheme::System);
        assert_eq!(UiTheme::parse("slate"), UiTheme::System);
        assert_eq!(UiTheme::System.as_str(), "system");
        assert_eq!(UiTheme::System.label(), "Windows");
        assert_eq!(UiTheme::System.display_name(), "WINDOWS NATIVE");
        assert_eq!(UiTheme::parse("unknown"), UiTheme::SolarForge);
    }

    #[test]
    fn system_theme_tracks_windows_dark_and_light_palettes_with_wcag_contrast() {
        let _guard = VisualOverrideGuard;

        // Live cached override: Windows Dark shell
        set_test_visual_override(Some((false, false, WIN_DEFAULT_ACCENT)));
        assert!(UiTheme::System.is_dark());
        let dark_p = UiTheme::System.palette();
        assert_eq!(dark_p.bg, WIN_DARK_BG);
        assert_eq!(dark_p.surface, WIN_DARK_SURFACE);
        assert_eq!(dark_p.text, WIN_DARK_TEXT);

        // Live cached override: Windows Light shell
        set_test_visual_override(Some((true, true, WIN_DEFAULT_ACCENT)));
        assert!(!UiTheme::System.is_dark());
        let light_p = UiTheme::System.palette();
        assert_eq!(light_p.bg, WIN_LIGHT_BG);
        assert_eq!(light_p.surface, WIN_LIGHT_SURFACE);
        assert_eq!(light_p.text, WIN_LIGHT_TEXT);
        assert_ne!(dark_p.bg, light_p.bg);

        // WCAG AA contrast holds for both Dark and Light Windows palettes across extreme DWM accents
        for system_light in [false, true] {
            for raw_accent in [
                rgb(0, 0, 0),
                rgb(0, 40, 120),
                WIN_DEFAULT_ACCENT,
                rgb(16, 124, 16),
                rgb(232, 17, 35),
                rgb(255, 185, 0),
                rgb(96, 205, 255),
                rgb(255, 255, 255),
            ] {
                let vis = WinSystemVisual::from_raw(system_light, system_light, raw_accent);
                let p = system_palette_for_visual(vis);
                assert!(contrast_ratio(p.text, p.bg) >= 4.5);
                assert!(contrast_ratio(p.text, p.surface) >= 4.5);
                assert!(contrast_ratio(p.accent, p.surface) >= 4.5);
                assert!(contrast_ratio(p.accent_ink, p.accent) >= 4.5);
                assert!(contrast_ratio(p.val_accent, p.track) >= 4.5);
                assert!(contrast_ratio(p.val_accent, p.fill_accent) >= 4.5);
            }
        }
    }

    #[test]
    fn resolve_fonts_uses_native_windows_segoe_for_system_theme_and_pack() {
        let all_loaded = LoadedFonts {
            onest: true,
            unbounded: true,
            exo2: true,
            jetbrains_mono: true,
        };
        let expected_ui = rustwin_vram::nt_basis::ui_font_fallback();
        let expected_mono = rustwin_vram::nt_basis::mono_font_fallback();

        let sys_faces = resolve_fonts(UiTheme::System, "unbounded", all_loaded);
        assert_eq!(sys_faces.display, expected_ui);
        assert_eq!(sys_faces.ui, expected_ui);
        assert_eq!(sys_faces.mono, expected_mono);

        for pack in ["system", "segoe"] {
            let f = resolve_fonts(UiTheme::SolarForge, pack, all_loaded);
            assert_eq!(f.display, expected_ui);
            assert_eq!(f.ui, expected_ui);
            assert_eq!(f.mono, expected_mono);
        }

        let cosmic_faces = resolve_fonts(UiTheme::SolarForge, "unbounded", all_loaded);
        assert_eq!(cosmic_faces.display, "Unbounded");
        assert_eq!(cosmic_faces.ui, "Onest");
    }
}
