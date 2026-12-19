//! Pure-Rust Adaptive Display Mode Controller (`EnumDisplaySettingsW` / `ChangeDisplaySettingsExW`).
//!
//! Explicitly opt-in (`rustwin vram display 1080p|720p|restore`) — NEVER invoked automatically
//! behind the user's back. Reduces 4K DWM/CSRSS scanout & compositor surface VRAM by ~400-800 MiB
//! during overnight LLM training / UE5 bakes, with atomic snapshot & exact resolution/Hz restore.

use std::fs;
use std::mem::size_of;
use std::path::PathBuf;

use crate::data_dir;

const ENUM_CURRENT_SETTINGS: u32 = u32::MAX; // -1
const DM_PELSWIDTH: u32 = 0x0008_0000;
const DM_PELSHEIGHT: u32 = 0x0010_0000;
const DM_DISPLAYFREQUENCY: u32 = 0x0040_0000;
const CDS_UPDATEREGISTRY: u32 = 0x0000_0001;
const CDS_TEST: u32 = 0x0000_0002;
const DISP_CHANGE_SUCCESSFUL: i32 = 0;

#[repr(C)]
#[derive(Clone, Copy)]
struct DevModeW {
    dm_device_name: [u16; 32],
    dm_spec_version: u16,
    dm_driver_version: u16,
    dm_size: u16,
    dm_driver_extra: u16,
    dm_fields: u32,
    dm_position_x: i32,
    dm_position_y: i32,
    dm_display_orientation: u32,
    dm_display_fixed_output: u32,
    dm_color: i16,
    dm_duplex: i16,
    dm_y_resolution: i16,
    dm_tt_option: i16,
    dm_collate: i16,
    dm_form_name: [u16; 32],
    dm_log_pixels: u16,
    dm_bits_per_pel: u32,
    dm_pels_width: u32,
    dm_pels_height: u32,
    dm_display_flags: u32,
    dm_display_frequency: u32,
    dm_icm_method: u32,
    dm_icm_intent: u32,
    dm_media_type: u32,
    dm_dither_type: u32,
    dm_reserved1: u32,
    dm_reserved2: u32,
    dm_panning_width: u32,
    dm_panning_height: u32,
}

impl Default for DevModeW {
    fn default() -> Self {
        Self {
            dm_device_name: [0u16; 32],
            dm_spec_version: 0,
            dm_driver_version: 0,
            dm_size: size_of::<Self>() as u16,
            dm_driver_extra: 0,
            dm_fields: 0,
            dm_position_x: 0,
            dm_position_y: 0,
            dm_display_orientation: 0,
            dm_display_fixed_output: 0,
            dm_color: 0,
            dm_duplex: 0,
            dm_y_resolution: 0,
            dm_tt_option: 0,
            dm_collate: 0,
            dm_form_name: [0u16; 32],
            dm_log_pixels: 0,
            dm_bits_per_pel: 0,
            dm_pels_width: 0,
            dm_pels_height: 0,
            dm_display_flags: 0,
            dm_display_frequency: 0,
            dm_icm_method: 0,
            dm_icm_intent: 0,
            dm_media_type: 0,
            dm_dither_type: 0,
            dm_reserved1: 0,
            dm_reserved2: 0,
            dm_panning_width: 0,
            dm_panning_height: 0,
        }
    }
}

#[link(name = "user32")]
unsafe extern "system" {
    fn EnumDisplaySettingsW(
        lpszDeviceName: *const u16,
        iModeNum: u32,
        lpDevMode: *mut DevModeW,
    ) -> i32;
    fn ChangeDisplaySettingsExW(
        lpszDeviceName: *const u16,
        lpDevMode: *mut DevModeW,
        hwnd: isize,
        dwflags: u32,
        lParam: *mut std::ffi::c_void,
    ) -> i32;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DisplayMode {
    pub width: u32,
    pub height: u32,
    pub hz: u32,
}

fn snapshot_file() -> PathBuf {
    data_dir().join("rustwin-display-snapshot.toml")
}

/// Queries current primary monitor resolution and refresh rate.
pub fn current_display_mode() -> Option<DisplayMode> {
    let mut dm = DevModeW::default();
    // SAFETY: `dm.dm_size` equals `size_of::<DevModeW>() == 220`.
    let ok = unsafe { EnumDisplaySettingsW(std::ptr::null(), ENUM_CURRENT_SETTINGS, &mut dm) };
    (ok != 0 && dm.dm_pels_width > 0 && dm.dm_pels_height > 0).then_some(DisplayMode {
        width: dm.dm_pels_width,
        height: dm.dm_pels_height,
        hz: dm.dm_display_frequency,
    })
}

fn save_display_snapshot_once(cur: DisplayMode) -> Result<(), String> {
    let path = snapshot_file();
    if path.exists() {
        return Ok(());
    }
    if let Some(p) = path.parent() {
        let _ = fs::create_dir_all(p);
    }
    let body = format!("width = {}\nheight = {}\nhz = {}\n", cur.width, cur.height, cur.hz);
    let tmp = path.with_extension(format!("toml.{}.tmp", std::process::id()));
    fs::write(&tmp, body).map_err(|e| format!("write display snapshot: {e}"))?;
    if let Err(e) = fs::rename(&tmp, &path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("commit display snapshot: {e}"));
    }
    Ok(())
}

pub fn saved_display_snapshot() -> Option<DisplayMode> {
    let text = fs::read_to_string(snapshot_file()).ok()?;
    let mut w = 0u32;
    let mut h = 0u32;
    let mut hz = 0u32;
    for line in text.lines() {
        if let Some((k, v)) = line.split_once('=') {
            let val = v.trim().parse::<u32>().unwrap_or(0);
            match k.trim() {
                "width" => w = val,
                "height" => h = val,
                "hz" => hz = val,
                _ => {}
            }
        }
    }
    (w >= 640 && h >= 480).then_some(DisplayMode { width: w, height: h, hz })
}

fn apply_raw_mode(width: u32, height: u32, hz: u32, flags: u32) -> Result<DisplayMode, String> {
    let mut dm = DevModeW::default();
    // SAFETY: Queries current DEVMODEW before updating strictly width/height/frequency.
    let ok = unsafe { EnumDisplaySettingsW(std::ptr::null(), ENUM_CURRENT_SETTINGS, &mut dm) };
    if ok == 0 {
        return Err("EnumDisplaySettingsW failed".into());
    }
    // Enforce exact struct size and zero dmDriverExtra so ChangeDisplaySettingsExW can never
    // overread past the stack-allocated DevModeW if the display driver reported extra bytes.
    dm.dm_size = size_of::<DevModeW>() as u16;
    dm.dm_driver_extra = 0;
    dm.dm_pels_width = width;
    dm.dm_pels_height = height;
    dm.dm_fields = DM_PELSWIDTH | DM_PELSHEIGHT;
    if hz > 0 {
        dm.dm_display_frequency = hz;
        dm.dm_fields |= DM_DISPLAYFREQUENCY;
    }
    // SAFETY: Valid populated DEVMODEW (`dm_size == 220`, `dm_driver_extra == 0`) passed to Win32.
    let rc = unsafe {
        ChangeDisplaySettingsExW(
            std::ptr::null(),
            &mut dm,
            0,
            flags,
            std::ptr::null_mut(),
        )
    };
    if rc != DISP_CHANGE_SUCCESSFUL {
        return Err(format!("ChangeDisplaySettingsExW({width}x{height}@{hz}) returned {rc}"));
    }
    Ok(current_display_mode().unwrap_or(DisplayMode { width, height, hz }))
}

/// Switches primary monitor to a lower-VRAM preset (`1080p` or `720p`) dynamically (non-persistent
/// across reboot so crashes always recover natively) after `CDS_TEST` validation & atomic snapshot.
pub fn set_display_preset(preset: &str) -> Result<DisplayMode, String> {
    let cur = current_display_mode().ok_or_else(|| "cannot read current display mode".to_string())?;
    let (w, h) = match preset.trim().to_ascii_lowercase().as_str() {
        "1080p" | "fhd" | "quiet" => (1920, 1080),
        "720p" | "hd" | "deep" => (1280, 720),
        "4k" | "uhd" | "native" => (3840, 2160),
        other => return Err(format!("unknown display preset '{other}' (expected: 1080p, 720p, 4k, restore)")),
    };
    let _ = apply_raw_mode(w, h, 0, CDS_TEST)?;
    save_display_snapshot_once(cur)?;
    // Use dynamic flags=0 (does not overwrite registry mode, so reboot always recovers native mode).
    apply_raw_mode(w, h, 0, 0)
}

/// Enumerates unique 32-bit display modes (`width >= 1280`, `hz >= 50`) supported by the primary monitor,
/// sorted descending by resolution and refresh rate.
pub fn list_supported_modes() -> Vec<DisplayMode> {
    let mut set = std::collections::BTreeSet::new();
    for idx in 0u32..512 {
        let mut dm = DevModeW::default();
        // SAFETY: `dm.dm_size` equals `size_of::<DevModeW>() == 220`.
        let ok = unsafe { EnumDisplaySettingsW(std::ptr::null(), idx, &mut dm) };
        if ok == 0 {
            break;
        }
        if dm.dm_bits_per_pel == 32
            && dm.dm_pels_width >= 1280
            && dm.dm_pels_height >= 720
            && dm.dm_display_frequency >= 50
        {
            set.insert((dm.dm_pels_width, dm.dm_pels_height, dm.dm_display_frequency));
        }
    }
    let mut out: Vec<DisplayMode> = set
        .into_iter()
        .map(|(width, height, hz)| DisplayMode { width, height, hz })
        .collect();
    out.sort_by(|a, b| {
        (u64::from(b.width) * u64::from(b.height))
            .cmp(&(u64::from(a.width) * u64::from(a.height)))
            .then_with(|| b.hz.cmp(&a.hz))
    });
    out
}

/// Switches primary monitor to an exact `(width, height, hz)` mode after `CDS_TEST` validation
/// and atomic original-mode snapshot (non-persistent across reboot for 100% crash safety).
pub fn apply_exact_mode(width: u32, height: u32, hz: u32) -> Result<DisplayMode, String> {
    if !(1280..=7680).contains(&width) || !(720..=4320).contains(&height) || !(50..=540).contains(&hz) {
        return Err(format!("display mode {width}x{height}@{hz} out of safe bounds"));
    }
    let cur = current_display_mode().ok_or_else(|| "cannot read current display mode".to_string())?;
    let _ = apply_raw_mode(width, height, hz, CDS_TEST)?;
    save_display_snapshot_once(cur)?;
    apply_raw_mode(width, height, hz, 0)
}

/// Lists deduplicated, sorted refresh rates (Hz) supported at the primary monitor's current
/// resolution, each validated via `ChangeDisplaySettingsExW(..., CDS_TEST)`.
pub fn list_refresh_rates_for_current_res() -> Vec<u32> {
    let Some(cur) = current_display_mode() else {
        return Vec::new();
    };
    let mut set = std::collections::BTreeSet::new();
    for idx in 0u32..1024 {
        let mut dm = DevModeW::default();
        // SAFETY: `dm.dm_size` equals `size_of::<DevModeW>() == 220`.
        let ok = unsafe { EnumDisplaySettingsW(std::ptr::null(), idx, &mut dm) };
        if ok == 0 {
            break;
        }
        if dm.dm_bits_per_pel == 32
            && dm.dm_pels_width == cur.width
            && dm.dm_pels_height == cur.height
            && (50..=540).contains(&dm.dm_display_frequency)
        {
            set.insert(dm.dm_display_frequency);
        }
    }
    if (50..=540).contains(&cur.hz) {
        set.insert(cur.hz);
    }
    set.into_iter()
        .filter(|&hz| hz == cur.hz || apply_raw_mode(cur.width, cur.height, hz, CDS_TEST).is_ok())
        .collect()
}

/// Switches primary monitor refresh rate at the current resolution in TEMPORARY mode (`dwflags = 0`,
/// NOT written to registry) after `CDS_TEST` validation.
///
/// Captures and returns the FRESH in-memory previous `DisplayMode` (never relies on any stale
/// cross-reboot snapshot file). Caller MUST spawn the detached 15s revert watchdog BEFORE calling
/// this function, and call `commit_current_mode_persistent()` only if the user clicks "Keep".
pub fn apply_hz_temporary(hz: u32) -> Result<DisplayMode, String> {
    if !(50..=540).contains(&hz) {
        return Err(format!("refresh rate {hz} Hz out of safe bounds (50..=540)"));
    }
    let prev = current_display_mode().ok_or_else(|| "cannot read current display mode".to_string())?;
    let _ = apply_raw_mode(prev.width, prev.height, hz, CDS_TEST)?;
    let _ = apply_raw_mode(prev.width, prev.height, hz, 0)?;
    Ok(prev)
}

/// Reverts the primary monitor to an exact in-memory `(width, height, hz)` mode (`dwflags = 0`).
pub fn revert_display_mode_exact(prev: DisplayMode) -> Result<DisplayMode, String> {
    if !(640..=7680).contains(&prev.width)
        || !(480..=4320).contains(&prev.height)
        || !(24..=540).contains(&prev.hz)
    {
        return Err(format!(
            "revert display mode {}x{}@{} out of safe bounds",
            prev.width, prev.height, prev.hz
        ));
    }
    apply_raw_mode(prev.width, prev.height, prev.hz, 0)
}

/// Persists the currently active primary display mode to the registry (`CDS_UPDATEREGISTRY`)
/// once the user explicitly confirms "Keep" within the 15-second safety window.
pub fn commit_current_mode_persistent() -> Result<(), String> {
    let cur = current_display_mode().ok_or_else(|| "cannot read current display mode".to_string())?;
    let _ = apply_raw_mode(cur.width, cur.height, cur.hz, CDS_TEST)?;
    let _ = apply_raw_mode(cur.width, cur.height, cur.hz, CDS_UPDATEREGISTRY)?;
    Ok(())
}

/// Restores exact saved native resolution & refresh rate from `rustwin-display-snapshot.toml`.
pub fn restore_display_mode() -> Result<DisplayMode, String> {
    let Some(saved) = saved_display_snapshot() else {
        return current_display_mode()
            .ok_or_else(|| "no display snapshot saved and cannot read current mode".to_string());
    };
    let applied = apply_raw_mode(saved.width, saved.height, saved.hz, 0)?;
    let _ = fs::remove_file(snapshot_file());
    Ok(applied)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn devmodew_size_matches_win32_abi() {
        assert_eq!(size_of::<DevModeW>(), 220);
    }

    #[test]
    fn reads_live_primary_display_mode() {
        let mode = current_display_mode().expect("should read primary display resolution");
        assert!(mode.width >= 640 && mode.height >= 480);
    }

    #[test]
    fn refresh_rate_enumeration_is_sorted_unique_and_bounds_checked() {
        let rates = list_refresh_rates_for_current_res();
        for w in rates.windows(2) {
            assert!(w[0] < w[1], "refresh rates must be strictly sorted and deduplicated");
        }
        assert!(apply_hz_temporary(10).is_err());
        assert!(apply_hz_temporary(999).is_err());
        assert!(revert_display_mode_exact(DisplayMode { width: 100, height: 100, hz: 60 }).is_err());
    }
}
