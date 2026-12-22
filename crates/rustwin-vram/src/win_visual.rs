//! Authentic Windows 10/11 Visual Identity (`win_visual.rs`) — Zero External Crates.
//!
//! Reads the user's live Windows Personalization & DWM visual state so RustWin OS's
//! `Windows Native` (`ui_theme = "system"`, `look_mode = "classic"` / `"hybrid"`) mode
//! matches the exact native Windows 10/11 Light/Dark palette, live DWM Accent Color,
//! WCAG contrast ratios, and official Windows Shell Stock Icons (`SHGetStockIconInfo`).
//!
//! - Zero external crates, 0.0 MiB GPU VRAM, 100% Windows 10 22H2+ & Windows 11 compatible.
//! - Cached process-wide via atomics (zero registry queries in `WM_PAINT`); call
//!   `refresh_win_visual()` on `WM_SETTINGCHANGE` / `WM_DWMCOLORIZATIONCOLORCHANGED`.

use std::ffi::OsStr;
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicU64, Ordering};

const HKEY_CURRENT_USER: isize = -2147483647isize;
const KEY_READ: u32 = 0x20019;
const REG_DWORD: u32 = 4;

const SHGSI_ICON: u32 = 0x0000_0100;
const SHGSI_LARGEICON: u32 = 0x0000_0000;
const SHGSI_SMALLICON: u32 = 0x0000_0001;

/// Native Windows Shell Stock Icon IDs (`SHSTOCKICONID`, `shellapi.h`).
pub const SIID_APPLICATION: u32 = 2;
pub const SIID_FOLDER: u32 = 3;
pub const SIID_FOLDEROPEN: u32 = 4;
pub const SIID_DRIVEREMOVE: u32 = 7;
pub const SIID_DRIVEFIXED: u32 = 8;
pub const SIID_MYNETWORK: u32 = 17;
pub const SIID_AUDIOFILES: u32 = 71;
pub const SIID_SHIELD: u32 = 77;
pub const SIID_INFO: u32 = 79;
pub const SIID_SOFTWARE: u32 = 82;
pub const SIID_DESKTOPPC: u32 = 94;

/// Canonical Windows 11/10 Fluent surface reference colors (`COLORREF = 0x00BBGGRR`).
pub const WIN_DARK_BG: u32 = rgb(32, 32, 32); // #202020 Windows 11 Dark Mica base
pub const WIN_DARK_SURFACE: u32 = rgb(43, 43, 43); // #2B2B2B Windows 11 Dark Card
pub const WIN_DARK_SURFACE_ALT: u32 = rgb(50, 50, 50); // #323232 Windows 11 Dark Elevated
pub const WIN_DARK_HOVER: u32 = rgb(58, 58, 58); // #3A3A3A
pub const WIN_DARK_BORDER: u32 = rgb(69, 69, 69); // #454545
pub const WIN_DARK_TEXT: u32 = rgb(255, 255, 255); // #FFFFFF
pub const WIN_DARK_TEXT_SEC: u32 = rgb(210, 210, 210); // #D2D2D2
pub const WIN_DARK_MUTED: u32 = rgb(160, 160, 160); // #A0A0A0

pub const WIN_LIGHT_BG: u32 = rgb(243, 243, 243); // #F3F3F3 Windows 11 Light Mica base
pub const WIN_LIGHT_SURFACE: u32 = rgb(255, 255, 255); // #FFFFFF Windows 11 Light Card
pub const WIN_LIGHT_SURFACE_ALT: u32 = rgb(249, 249, 249); // #F9F9F9
pub const WIN_LIGHT_HOVER: u32 = rgb(234, 234, 234); // #EAEAEA
pub const WIN_LIGHT_BORDER: u32 = rgb(217, 217, 217); // #D9D9D9
pub const WIN_LIGHT_TEXT: u32 = rgb(27, 27, 27); // #1B1B1B
pub const WIN_LIGHT_TEXT_SEC: u32 = rgb(82, 82, 82); // #525252
pub const WIN_LIGHT_MUTED: u32 = rgb(102, 102, 102); // #666666

/// Canonical Windows Fluent Blue fallback (`#0078D4`).
pub const WIN_DEFAULT_ACCENT: u32 = rgb(0, 120, 212);

const CACHE_UNINIT: u64 = 0;
/// Packed cache layout:
/// - bit 63: initialized flag (1)
/// - bit 62: `apps_light`
/// - bit 61: `system_light`
/// - bits 0..24: raw `accent` COLORREF (`0x00BBGGRR`)
static CACHED_VISUAL: AtomicU64 = AtomicU64::new(CACHE_UNINIT);
/// Optional deterministic test/preview override (bit 63 = active).
static TEST_OVERRIDE: AtomicU64 = AtomicU64::new(CACHE_UNINIT);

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

#[repr(C)]
struct ShStockIconInfo {
    cb_size: u32,
    h_icon: isize,
    i_sys_image_index: i32,
    i_icon: i32,
    sz_path: [u16; 260],
}

#[link(name = "shell32")]
unsafe extern "system" {
    fn SHGetStockIconInfo(siid: u32, u_flags: u32, psii: *mut ShStockIconInfo) -> i32;
}

#[link(name = "user32")]
unsafe extern "system" {
    fn DestroyIcon(h_icon: isize) -> i32;
}

pub const fn rgb(r: u8, g: u8, b: u8) -> u32 {
    (r as u32) | ((g as u32) << 8) | ((b as u32) << 16)
}

pub const fn r_of(c: u32) -> u8 {
    (c & 0xFF) as u8
}

pub const fn g_of(c: u32) -> u8 {
    ((c >> 8) & 0xFF) as u8
}

pub const fn b_of(c: u32) -> u8 {
    ((c >> 16) & 0xFF) as u8
}

/// Returns `true` if a Windows DWM `AccentColor` DWORD (`0xAABBGGRR`, or 24-bit `COLORREF`)
/// matches a RustWin Solar Forge / Cosmic Carbon amber accent (within ±8 per RGB channel).
pub const fn is_rustwin_amber_accent_abgr(abgr: u32) -> bool {
    const AMBER_ACCENTS: [(u8, u8, u8); 4] = [
        (0xD9, 0x9A, 0x28), // 0xFF289AD9 (#D99A28)
        (0xF6, 0xAD, 0x35), // 0xFF35ADF6 (#F6AD35)
        (0xF5, 0xA6, 0x23), // 0xFF23A6F5 (#F5A623)
        (0xC9, 0x8A, 0x1A), // 0xFF1A8AC9 (#C98A1A)
    ];
    const TOLERANCE: u8 = 8;
    let r = r_of(abgr);
    let g = g_of(abgr);
    let b = b_of(abgr);
    let mut i = 0;
    while i < AMBER_ACCENTS.len() {
        let (ar, ag, ab) = AMBER_ACCENTS[i];
        if r.abs_diff(ar) <= TOLERANCE
            && g.abs_diff(ag) <= TOLERANCE
            && b.abs_diff(ab) <= TOLERANCE
        {
            return true;
        }
        i += 1;
    }
    false
}

/// Blends `fg` over `bg` with integer weight `alpha` in `0..=255`.
pub const fn blend_rgb(bg: u32, fg: u32, alpha: u8) -> u32 {
    let a = alpha as u32;
    let inv = 255 - a;
    let r = (r_of(bg) as u32 * inv + r_of(fg) as u32 * a + 127) / 255;
    let g = (g_of(bg) as u32 * inv + g_of(fg) as u32 * a + 127) / 255;
    let b = (b_of(bg) as u32 * inv + b_of(fg) as u32 * a + 127) / 255;
    rgb(r as u8, g as u8, b as u8)
}

fn srgb_channel_to_linear(channel: u32) -> f64 {
    let c = (channel & 0xFF) as f64 / 255.0;
    if c <= 0.04045 {
        c / 12.92
    } else {
        ((c + 0.055) / 1.055).powf(2.4)
    }
}

/// Computes WCAG 2.1 relative luminance (`0.0..=1.0`) for a Win32 `COLORREF`.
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

/// Returns highest-contrast ink (`#101318` or `#FFFFFF`) on top of `bg`.
pub fn contrasting_ink(bg: u32) -> u32 {
    const DARK_INK: u32 = rgb(16, 19, 24);
    const LIGHT_INK: u32 = rgb(255, 255, 255);
    if contrast_ratio(DARK_INK, bg) >= contrast_ratio(LIGHT_INK, bg) {
        DARK_INK
    } else {
        LIGHT_INK
    }
}

/// Adjusts a raw Windows DWM accent color so it meets WCAG AA (`>= 4.5:1`) on `WIN_DARK_SURFACE`.
pub fn readable_accent_on_dark(raw: u32) -> u32 {
    if contrast_ratio(raw, WIN_DARK_SURFACE) >= 4.6 {
        return raw;
    }
    // Lift toward cool white while preserving hue.
    let target = rgb(224, 240, 255);
    for step in 1u8..=20 {
        let alpha = (u16::from(step) * 255 / 20) as u8;
        let cand = blend_rgb(raw, target, alpha);
        if contrast_ratio(cand, WIN_DARK_SURFACE) >= 4.6 {
            return cand;
        }
    }
    rgb(96, 205, 255) // #60CDFF canonical Windows 11 Dark Fluent accent
}

/// Adjusts a raw Windows DWM accent color so it meets WCAG AA (`>= 4.5:1`) on `WIN_LIGHT_SURFACE`.
pub fn readable_accent_on_light(raw: u32) -> u32 {
    if contrast_ratio(raw, WIN_LIGHT_SURFACE) >= 4.6 {
        return raw;
    }
    // Deepen toward deep navy/slate while preserving hue.
    let target = rgb(0, 48, 96);
    for step in 1u8..=20 {
        let alpha = (u16::from(step) * 255 / 20) as u8;
        let cand = blend_rgb(raw, target, alpha);
        if contrast_ratio(cand, WIN_LIGHT_SURFACE) >= 4.6 {
            return cand;
        }
    }
    rgb(0, 95, 184) // #005FB8 canonical Windows 11 Light Fluent accent
}

/// Resolved Windows 10/11 system visual state (Light/Dark + WCAG-adjusted DWM accent).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WinSystemVisual {
    /// `true` when Windows Apps are in Light mode (`AppsUseLightTheme == 1`).
    pub apps_light: bool,
    /// `true` when Windows Taskbar/Shell is in Light mode (`SystemUsesLightTheme == 1`).
    pub system_light: bool,
    /// Raw live Windows DWM accent `COLORREF` (`0x00BBGGRR`).
    pub raw_accent: u32,
    /// WCAG `>= 4.6:1` accent for Windows Dark surfaces (`#202020` / `#2B2B2B`).
    pub accent_on_dark: u32,
    /// WCAG `>= 4.6:1` accent for Windows Light surfaces (`#F3F3F3` / `#FFFFFF`).
    pub accent_on_light: u32,
    /// Highest-contrast button text color on `accent_on_dark`.
    pub accent_ink_dark: u32,
    /// Highest-contrast button text color on `accent_on_light`.
    pub accent_ink_light: u32,
    /// Subtle selection background tint on Windows Dark cards.
    pub selected_dark: u32,
    /// Subtle selection background tint on Windows Light cards.
    pub selected_light: u32,
}

impl WinSystemVisual {
    pub fn from_raw(apps_light: bool, system_light: bool, raw_accent: u32) -> Self {
        let raw_accent = raw_accent & 0x00FF_FFFF;
        let accent_on_dark = readable_accent_on_dark(raw_accent);
        let accent_on_light = readable_accent_on_light(raw_accent);
        Self {
            apps_light,
            system_light,
            raw_accent,
            accent_on_dark,
            accent_on_light,
            accent_ink_dark: contrasting_ink(accent_on_dark),
            accent_ink_light: contrasting_ink(accent_on_light),
            selected_dark: blend_rgb(WIN_DARK_SURFACE, accent_on_dark, 46),
            selected_light: blend_rgb(WIN_LIGHT_SURFACE, accent_on_light, 34),
        }
    }

    /// Returns the active accent color for app windows (`Hub`, `Palette`, `Pad`).
    pub const fn app_accent(self) -> u32 {
        if self.apps_light {
            self.accent_on_light
        } else {
            self.accent_on_dark
        }
    }

    /// Returns the active button ink color for app windows.
    pub const fn app_accent_ink(self) -> u32 {
        if self.apps_light {
            self.accent_ink_light
        } else {
            self.accent_ink_dark
        }
    }

    /// Returns the active accent color for shell/taskbar surfaces (`Bar`, `Quick Settings`, `OSD`).
    pub const fn shell_accent(self) -> u32 {
        if self.system_light {
            self.accent_on_light
        } else {
            self.accent_on_dark
        }
    }

    /// Returns the active button ink color for shell/taskbar surfaces.
    pub const fn shell_accent_ink(self) -> u32 {
        if self.system_light {
            self.accent_ink_light
        } else {
            self.accent_ink_dark
        }
    }
}

fn pack_visual(apps_light: bool, system_light: bool, raw_accent: u32) -> u64 {
    (1u64 << 63)
        | (u64::from(apps_light) << 62)
        | (u64::from(system_light) << 61)
        | u64::from(raw_accent & 0x00FF_FFFF)
}

fn unpack_visual(packed: u64) -> WinSystemVisual {
    let apps_light = ((packed >> 62) & 1) != 0;
    let system_light = ((packed >> 61) & 1) != 0;
    let raw_accent = (packed & 0x00FF_FFFF) as u32;
    WinSystemVisual::from_raw(apps_light, system_light, raw_accent)
}

fn query_hkcu_dword(subkey: &str, value_name: &str) -> Option<u32> {
    let sub: Vec<u16> = OsStr::new(subkey).encode_wide().chain(Some(0)).collect();
    let mut hkey: isize = 0;
    // SAFETY: Standard read-only registry open on HKCU with null-terminated UTF-16 subkey.
    if unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, sub.as_ptr(), 0, KEY_READ, &mut hkey) } != 0
        || hkey == 0
    {
        return None;
    }
    let val_w: Vec<u16> = OsStr::new(value_name).encode_wide().chain(Some(0)).collect();
    let mut ty = 0u32;
    let mut val = 0u32;
    let mut cb = 4u32;
    // SAFETY: `val` is a valid 4-byte output buffer; key is always closed immediately after.
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            val_w.as_ptr(),
            null_mut(),
            &mut ty,
            (&raw mut val).cast(),
            &mut cb,
        )
    };
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    (rc == 0 && ty == REG_DWORD && cb == 4).then_some(val)
}

/// Reads the live Windows Personalization & DWM state directly from HKCU.
pub fn read_live_win_visual() -> WinSystemVisual {
    let pers = r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize";
    let apps_light = query_hkcu_dword(pers, "AppsUseLightTheme").is_some_and(|v| v != 0);
    let system_light = query_hkcu_dword(pers, "SystemUsesLightTheme")
        .map(|v| v != 0)
        .unwrap_or(apps_light);

    let dwm = r"Software\Microsoft\Windows\DWM";
    let raw_accent = if let Some(abgr) = query_hkcu_dword(dwm, "AccentColor") {
        // AccentColor is 0xAABBGGRR — low 24 bits are already Win32 COLORREF (0x00BBGGRR).
        abgr & 0x00FF_FFFF
    } else if let Some(argb) = query_hkcu_dword(dwm, "ColorizationColor") {
        // ColorizationColor is 0xAARRGGBB -> convert to COLORREF rgb(r, g, b).
        let r = ((argb >> 16) & 0xFF) as u8;
        let g = ((argb >> 8) & 0xFF) as u8;
        let b = (argb & 0xFF) as u8;
        rgb(r, g, b)
    } else {
        WIN_DEFAULT_ACCENT
    };

    WinSystemVisual::from_raw(apps_light, system_light, raw_accent)
}

/// Returns the cached live Windows visual state (zero registry reads on hot paint paths).
pub fn cached_win_visual() -> WinSystemVisual {
    let ov = TEST_OVERRIDE.load(Ordering::Acquire);
    if ov != CACHE_UNINIT {
        return unpack_visual(ov);
    }
    let cached = CACHED_VISUAL.load(Ordering::Acquire);
    if cached != CACHE_UNINIT {
        return unpack_visual(cached);
    }
    refresh_win_visual()
}

/// Re-reads Windows Personalization & DWM accent from HKCU and updates the process cache.
pub fn refresh_win_visual() -> WinSystemVisual {
    let ov = TEST_OVERRIDE.load(Ordering::Acquire);
    if ov != CACHE_UNINIT {
        return unpack_visual(ov);
    }
    let vis = read_live_win_visual();
    CACHED_VISUAL.store(
        pack_visual(vis.apps_light, vis.system_light, vis.raw_accent),
        Ordering::Release,
    );
    vis
}

/// Sets or clears a deterministic preview/test override for `cached_win_visual()`.
/// Used by offscreen `--test-render` previews so Windows Light & Dark can both be rendered
/// cleanly without touching host registry settings.
pub fn set_test_visual_override(override_vis: Option<(bool, bool, u32)>) {
    match override_vis {
        Some((apps_light, system_light, raw_accent)) => {
            TEST_OVERRIDE.store(
                pack_visual(apps_light, system_light, raw_accent),
                Ordering::Release,
            );
        }
        None => {
            TEST_OVERRIDE.store(CACHE_UNINIT, Ordering::Release);
        }
    }
}

/// Loads an official Windows Shell Stock Icon (`SHGetStockIconInfo`) as an owned `HICON`.
/// Caller owns the returned handle and MUST destroy it with `destroy_stock_icon()` when done.
/// Returns `0` if unavailable.
pub fn load_windows_stock_icon(siid: u32, small: bool) -> isize {
    let mut info = ShStockIconInfo {
        cb_size: size_of::<ShStockIconInfo>() as u32,
        h_icon: 0,
        i_sys_image_index: 0,
        i_icon: 0,
        sz_path: [0u16; 260],
    };
    let flags = SHGSI_ICON | if small { SHGSI_SMALLICON } else { SHGSI_LARGEICON };
    // SAFETY: `info.cb_size` is initialized to exact `size_of::<ShStockIconInfo>()` (544 on x64).
    let hr = unsafe { SHGetStockIconInfo(siid, flags, &mut info) };
    if hr == 0 { info.h_icon } else { 0 }
}

/// Safely destroys an `HICON` previously returned by `load_windows_stock_icon()`.
pub fn destroy_stock_icon(h_icon: isize) {
    if h_icon != 0 {
        // SAFETY: Destroys an owned HICON returned by SHGetStockIconInfo.
        unsafe {
            let _ = DestroyIcon(h_icon);
        }
    }
}

/// RAII wrapper for a cached Windows Shell Stock Icon (`HICON`), guaranteeing `DestroyIcon` on Drop.
pub struct OwnedStockIcon(isize);

impl OwnedStockIcon {
    pub fn load(siid: u32, small: bool) -> Self {
        Self(load_windows_stock_icon(siid, small))
    }

    pub const fn handle(&self) -> isize {
        self.0
    }
}

impl Drop for OwnedStockIcon {
    fn drop(&mut self) {
        destroy_stock_icon(self.0);
        self.0 = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stock_icon_info_abi_size_matches_win64_header() {
        assert_eq!(size_of::<ShStockIconInfo>(), 544);
    }

    #[test]
    fn wcag_contrast_holds_across_extreme_windows_accent_colors() {
        for raw in [
            rgb(0, 0, 0),          // pitch black
            rgb(0, 40, 120),       // dark navy
            WIN_DEFAULT_ACCENT,    // Windows Blue #0078D4
            rgb(16, 124, 16),      // Windows Green
            rgb(232, 17, 35),      // Windows Red
            rgb(255, 185, 0),      // Windows Gold
            rgb(96, 205, 255),     // Bright sky blue
            rgb(255, 255, 255),    // pure white
        ] {
            let v = WinSystemVisual::from_raw(false, false, raw);
            let dark_cr = contrast_ratio(v.accent_on_dark, WIN_DARK_SURFACE);
            assert!(
                dark_cr >= 4.5,
                "accent_on_dark contrast {dark_cr:.2} < 4.5 for raw=0x{raw:06X}"
            );
            let light_cr = contrast_ratio(v.accent_on_light, WIN_LIGHT_SURFACE);
            assert!(
                light_cr >= 4.5,
                "accent_on_light contrast {light_cr:.2} < 4.5 for raw=0x{raw:06X}"
            );
            assert!(
                contrast_ratio(v.accent_ink_dark, v.accent_on_dark) >= 4.5,
                "accent_ink_dark contrast too low for raw=0x{raw:06X}"
            );
            assert!(
                contrast_ratio(v.accent_ink_light, v.accent_on_light) >= 4.5,
                "accent_ink_light contrast too low for raw=0x{raw:06X}"
            );
        }
    }

    #[test]
    fn pack_unpack_and_test_override_roundtrip() {
        let p = pack_visual(true, false, rgb(0, 120, 212));
        let u = unpack_visual(p);
        assert!(u.apps_light);
        assert!(!u.system_light);
        assert_eq!(u.raw_accent, rgb(0, 120, 212));
        assert_eq!(u.app_accent(), u.accent_on_light);
        assert_eq!(u.shell_accent(), u.accent_on_dark);

        set_test_visual_override(Some((true, true, WIN_DEFAULT_ACCENT)));
        let ov = cached_win_visual();
        assert!(ov.apps_light && ov.system_light);
        set_test_visual_override(None);
    }

    #[test]
    fn live_windows_stock_icon_loads_and_frees_cleanly() {
        for siid in [
            SIID_FOLDER,
            SIID_FOLDEROPEN,
            SIID_MYNETWORK,
            SIID_SHIELD,
            SIID_INFO,
            SIID_SOFTWARE,
            SIID_DESKTOPPC,
        ] {
            let ico = OwnedStockIcon::load(siid, true);
            assert_ne!(ico.handle(), 0, "expected valid stock icon HICON for SIID={siid}");
        }
    }

    #[test]
    fn detects_rustwin_amber_accents_without_false_positives_on_windows_accents() {
        // Exact Solar Forge / Cosmic Carbon amber accents (0xAABBGGRR and alpha-stripped)
        for amber in [
            0xFF28_9AD9, // #D99A28
            0x0028_9AD9, // #D99A28 (alpha 0)
            0xFF35_ADF6, // #F6AD35
            0xFF23_A6F5, // #F5A623
            0xFF1A_8AC9, // #C98A1A
        ] {
            assert!(
                is_rustwin_amber_accent_abgr(amber),
                "expected RustWin amber detection for 0x{amber:08X}"
            );
        }

        // ±8 per-channel tolerance boundary
        assert!(is_rustwin_amber_accent_abgr(
            0xFF00_0000 | rgb(0xD9 + 8, 0x9A - 8, 0x28 + 8)
        ));
        assert!(is_rustwin_amber_accent_abgr(
            0xFF00_0000 | rgb(0xC9 - 8, 0x8A + 8, 0x1A - 8)
        ));
        assert!(!is_rustwin_amber_accent_abgr(
            0xFF00_0000 | rgb(0xD9 + 9, 0x9A, 0x28)
        ));

        // Standard Windows 10/11 accents and extremes must NEVER false-positive
        for non_amber in [
            0xFFD4_7800, // Windows Blue #0078D4
            0xFF00_B9FF, // Windows Gold #FFB900
            0xFF0C_63F7, // Windows Orange #F7630C
            0xFF10_7C10, // Windows Green #107C10
            0xFF23_11E8, // Windows Red #E81123
            0xFF98_1788, // Windows Purple #881798
            0xFF9A_8200, // Windows Teal #00829A
            0xFF6B_5C51, // Windows Slate #515C6B
            0xFF00_0000, // Black
            0xFFFF_FFFF, // White
            0x0000_0000, // Zero
        ] {
            assert!(
                !is_rustwin_amber_accent_abgr(non_amber),
                "unexpected amber false positive on 0x{non_amber:08X}"
            );
        }
    }
}
