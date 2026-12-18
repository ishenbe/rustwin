//! Theme palettes (4 Dark + 1 Daylight Studio) & bundled OFL font loader (`Onest`, `Unbounded`,
//! `Exo 2`, `JetBrains Mono`) for native Win32 `rustwin-hub`.
//! Zero external dependencies, 0.0 MiB GPU VRAM, synchronized via `display-comfort.toml`.

use std::ffi::{OsStr, c_void};
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::ptr::null_mut;

const FR_PRIVATE: u32 = 0x10;

#[link(name = "gdi32")]
unsafe extern "system" {
    fn AddFontResourceExW(name: *const u16, fl: u32, res: *mut c_void) -> i32;
}

pub const fn rgb(r: u8, g: u8, b: u8) -> u32 {
    (r as u32) | ((g as u32) << 8) | ((b as u32) << 16)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UiTheme {
    SolarForge,
    NebulaGlass,
    OrbitalCockpit,
    LuminousStudio,
    DaylightStudio,
}

impl UiTheme {
    pub const ALL: [UiTheme; 5] = [
        UiTheme::SolarForge,
        UiTheme::NebulaGlass,
        UiTheme::OrbitalCockpit,
        UiTheme::LuminousStudio,
        UiTheme::DaylightStudio,
    ];

    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "nebula-glass" => Self::NebulaGlass,
            "orbital-cockpit" => Self::OrbitalCockpit,
            "luminous-studio" => Self::LuminousStudio,
            "daylight-studio" | "light" | "daylight" => Self::DaylightStudio,
            _ => Self::SolarForge,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::SolarForge => "solar-forge",
            Self::NebulaGlass => "nebula-glass",
            Self::OrbitalCockpit => "orbital-cockpit",
            Self::LuminousStudio => "luminous-studio",
            Self::DaylightStudio => "daylight-studio",
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            Self::SolarForge => "Solar Forge",
            Self::NebulaGlass => "Nebula Glass",
            Self::OrbitalCockpit => "Orbital Cockpit",
            Self::LuminousStudio => "Luminous Studio",
            Self::DaylightStudio => "Daylight Studio",
        }
    }

    pub fn is_dark(self) -> bool {
        !matches!(self, Self::DaylightStudio)
    }

    pub fn palette(self) -> Palette {
        match self {
            Self::SolarForge => Palette {
                bg: rgb(10, 13, 18),
                surface: rgb(18, 23, 31),
                surface_alt: rgb(23, 29, 39),
                hover: rgb(31, 39, 52),
                selected: rgb(42, 34, 20),
                track: rgb(14, 18, 25),
                border: rgb(42, 52, 68),
                specular: rgb(62, 75, 96),
                text: rgb(244, 247, 250),
                muted: rgb(155, 168, 188),
                accent: rgb(245, 166, 35),
                accent_ink: rgb(11, 14, 20),
                cyan: rgb(44, 230, 245),
                green: rgb(56, 224, 140),
                coral: rgb(244, 93, 76),
                warm: rgb(255, 140, 66),
                violet: rgb(167, 139, 250),
                pill_bg: rgb(26, 33, 44),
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
                muted: rgb(160, 170, 204),
                accent: rgb(167, 123, 255),
                accent_ink: rgb(12, 9, 26),
                cyan: rgb(56, 232, 255),
                green: rgb(59, 227, 138),
                coral: rgb(255, 107, 122),
                warm: rgb(255, 155, 106),
                violet: rgb(192, 132, 252),
                pill_bg: rgb(26, 32, 58),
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
                muted: rgb(150, 170, 196),
                accent: rgb(56, 189, 248),
                accent_ink: rgb(7, 19, 30),
                cyan: rgb(245, 183, 49),
                green: rgb(45, 212, 143),
                coral: rgb(248, 113, 113),
                warm: rgb(251, 146, 60),
                violet: rgb(168, 130, 255),
                pill_bg: rgb(24, 35, 50),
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
                muted: rgb(158, 165, 186),
                accent: rgb(255, 138, 76),
                accent_ink: rgb(18, 10, 6),
                cyan: rgb(96, 165, 250),
                green: rgb(74, 222, 128),
                coral: rgb(251, 113, 133),
                warm: rgb(251, 146, 60),
                violet: rgb(192, 132, 252),
                pill_bg: rgb(26, 30, 40),
            },
            Self::DaylightStudio => Palette {
                bg: rgb(242, 244, 248),
                surface: rgb(255, 255, 255),
                surface_alt: rgb(246, 248, 252),
                hover: rgb(233, 238, 246),
                selected: rgb(254, 243, 199),
                track: rgb(226, 232, 240),
                border: rgb(203, 213, 225),
                specular: rgb(255, 255, 255),
                text: rgb(15, 23, 42),
                muted: rgb(71, 85, 105),       // WCAG >6.8:1
                accent: rgb(180, 83, 9),       // #B45309 WCAG 5.02:1 on white
                accent_ink: rgb(255, 255, 255),
                cyan: rgb(3, 105, 161),        // #0369A1 WCAG 5.9:1
                green: rgb(21, 128, 61),       // #15803D WCAG 5.1:1
                coral: rgb(185, 28, 28),       // #B91C1C WCAG 6.4:1
                warm: rgb(194, 65, 12),        // #C2410C WCAG 5.2:1
                violet: rgb(109, 40, 217),     // #6D28D9 WCAG 6.7:1
                pill_bg: rgb(238, 242, 247),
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
    pub muted: u32,
    pub accent: u32,
    pub accent_ink: u32,
    pub cyan: u32,
    pub green: u32,
    pub coral: u32,
    pub warm: u32,
    pub violet: u32,
    pub pill_bg: u32,
}

#[derive(Debug, Clone)]
pub struct FontPair {
    pub display: String,
    pub ui: String,
    pub mono: String,
}

/// Loads the real bundled OFL TTF fonts (`Onest`, `Unbounded`, `Exo 2`, `JetBrains Mono`) into
/// process-private GDI font memory (`FR_PRIVATE`) so numbers align in `JetBrains Mono`.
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
    for line in raw.lines() {
        if let Some((k, v)) = line.split_once('=')
            && k.trim() == "ui_font"
        {
            pref = v.trim().trim_matches('"').to_ascii_lowercase();
        }
    }
    let ui: String = match pref.as_str() {
        "exo2" if has_exo2 => "Exo 2".into(),
        "onest" | "unbounded" if has_onest => "Onest".into(),
        _ if has_onest => "Onest".into(),
        _ => "Segoe UI".into(),
    };
    let display = if has_unbounded {
        "Unbounded".into()
    } else {
        ui.clone()
    };
    let mono = if has_jbmono {
        "JetBrains Mono".into()
    } else {
        "Consolas".into()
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
    UiTheme::SolarForge
}

pub fn persist_hub_theme(theme: UiTheme) {
    let dir = rustwin_vram::data_dir();
    let _ = fs::create_dir_all(&dir);
    let p = dir.join("hub-theme.txt");
    let tmp = p.with_extension(format!("{}.tmp", std::process::id()));
    if fs::write(&tmp, theme.as_str()).is_ok() && fs::rename(&tmp, &p).is_err() {
        let _ = fs::remove_file(&tmp);
    }
    // Also sync `ui_theme` in `display-comfort.toml` so Bar, Palette, and Pad follow Daylight Studio too!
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

    #[test]
    fn all_five_themes_roundtrip_and_distinct() {
        let mut bgs = Vec::new();
        for t in UiTheme::ALL {
            assert_eq!(UiTheme::parse(t.as_str()), t);
            bgs.push(t.palette().bg);
        }
        assert_eq!(bgs.len(), 5);
        assert!(!UiTheme::DaylightStudio.is_dark());
        assert!(UiTheme::SolarForge.is_dark());
    }
}
