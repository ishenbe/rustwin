//! Native Win32 Display Comfort, Theme Config & Audio Output Engine for `rustwin-bar`:
//! - Real hardware DDC/CI monitor brightness (`dxva2.dll`)
//! - Real hardware LUT Night Light (`gdi32::SetDeviceGammaRamp`, 6500K -> 3200K) + Auto Schedule
//! - Native COM Audio Playback Output Enumerator & 1-click Cycle Switcher (`IPolicyConfig`)
//! - Atomic persistence in `<data_dir>\display-comfort.toml`

use std::ffi::c_void;
use std::fs;
use std::mem::zeroed;
use std::path::PathBuf;

use crate::telemetry::data_dir;
use crate::theme::UiTheme;

#[repr(C)]
#[derive(Clone, Copy)]
struct PhysicalMonitor {
    h_physical_monitor: isize,
    sz_description: [u16; 128],
}

#[repr(C)]
pub struct GammaRamp {
    pub r: [u16; 256],
    pub g: [u16; 256],
    pub b: [u16; 256],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct PropertyKey {
    fmtid: Guid,
    pid: u32,
}

#[repr(C)]
struct PropVariant {
    vt: u16,
    r1: u16,
    r2: u16,
    r3: u16,
    data1: usize,
    data2: usize,
}

const COINIT_MULTITHREADED: u32 = 0x0;
const CLSCTX_ALL: u32 = 0x17;
const E_RENDER: u32 = 0;
const E_CONSOLE: u32 = 0;
const DEVICE_STATE_ACTIVE: u32 = 0x0000_0001;
const STGM_READ: u32 = 0;
const VT_LPWSTR: u16 = 31;

const CLSID_MM_DEVICE_ENUMERATOR: Guid = Guid {
    data1: 0xBCDE0395,
    data2: 0xE52F,
    data3: 0x467C,
    data4: [0x8E, 0x3D, 0xC4, 0x57, 0x92, 0x91, 0x69, 0x2E],
};
const IID_IMM_DEVICE_ENUMERATOR: Guid = Guid {
    data1: 0xA95664D2,
    data2: 0x9614,
    data3: 0x4F35,
    data4: [0xA7, 0x46, 0xDE, 0x8D, 0xB6, 0x36, 0x17, 0xE6],
};
const CLSID_POLICY_CONFIG_CLIENT: Guid = Guid {
    data1: 0x870AF99C,
    data2: 0x171D,
    data3: 0x4F9E,
    data4: [0xAF, 0x0D, 0xE6, 0x3D, 0xF4, 0x0C, 0x2B, 0xC9],
};
const IID_I_POLICY_CONFIG: Guid = Guid {
    data1: 0xF8679F50,
    data2: 0x850A,
    data3: 0x41CF,
    data4: [0x9C, 0x72, 0x43, 0x0F, 0x29, 0x02, 0x90, 0xC8],
};
const IID_I_POLICY_CONFIG_VISTA: Guid = Guid {
    data1: 0x568B9108,
    data2: 0x44BF,
    data3: 0x40B4,
    data4: [0x90, 0x06, 0x86, 0xAF, 0xE5, 0xB5, 0xA6, 0x20],
};
const PKEY_DEVICE_FRIENDLY_NAME: PropertyKey = PropertyKey {
    fmtid: Guid {
        data1: 0xA45C254E,
        data2: 0xDF1C,
        data3: 0x4EFD,
        data4: [0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0],
    },
    pid: 14,
};

#[link(name = "ole32")]
unsafe extern "system" {
    fn CoInitializeEx(pvReserved: *mut c_void, dwCoInit: u32) -> i32;
    fn CoUninitialize();
    fn CoTaskMemFree(pv: *mut c_void);
    fn PropVariantClear(pvar: *mut PropVariant) -> i32;
    fn CoCreateInstance(
        rclsid: *const Guid,
        pUnkOuter: *mut c_void,
        dwClsContext: u32,
        riid: *const Guid,
        ppv: *mut *mut c_void,
    ) -> i32;
}

#[link(name = "user32")]
unsafe extern "system" {
    fn GetDC(hWnd: isize) -> isize;
    fn ReleaseDC(hWnd: isize, hDC: isize) -> i32;
    fn EnumDisplayMonitors(
        hdc: isize,
        lprcClip: *const c_void,
        lpfnEnum: unsafe extern "system" fn(isize, isize, *const c_void, isize) -> i32,
        dwData: isize,
    ) -> i32;
}

#[link(name = "gdi32")]
unsafe extern "system" {
    fn SetDeviceGammaRamp(hdc: isize, lpRamp: *const GammaRamp) -> i32;
}

#[link(name = "dxva2")]
unsafe extern "system" {
    fn GetNumberOfPhysicalMonitorsFromHMONITOR(hMonitor: isize, pdwNumber: *mut u32) -> i32;
    fn GetPhysicalMonitorsFromHMONITOR(
        hMonitor: isize,
        dwPhysicalMonitorArraySize: u32,
        pPhysicalMonitorArray: *mut PhysicalMonitor,
    ) -> i32;
    fn DestroyPhysicalMonitors(
        dwPhysicalMonitorArraySize: u32,
        pPhysicalMonitorArray: *const PhysicalMonitor,
    ) -> i32;
    fn GetMonitorBrightness(
        hMonitor: isize,
        pdwMinimumBrightness: *mut u32,
        pdwCurrentBrightness: *mut u32,
        pdwMaximumBrightness: *mut u32,
    ) -> i32;
    fn SetMonitorBrightness(hMonitor: isize, dwNewBrightness: u32) -> i32;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComfortConfig {
    pub night_enabled: bool,
    pub night_strength: u32, // 0..=100 (0 = 6500K daylight, 100 = 3200K warm)
    pub night_auto: bool,
    pub night_start_hour: u8,
    pub night_end_hour: u8,
    pub ui_theme: UiTheme,
    pub ui_font: String,
    /// Opt-in: show virtual desktop pills (`1..6`) directly on the bottom left wing.
    /// Off by default so the bar holds everyday utility services (`ПУЛЬТ`, `GPU`, `СНИП`, `ДОКТОР`),
    /// while virtual desktops live cleanly inside Quick Settings (and `Win+1..6`).
    pub bar_virtual_desktops: bool,
}

impl Default for ComfortConfig {
    fn default() -> Self {
        Self {
            night_enabled: false,
            night_strength: 45,
            night_auto: false,
            night_start_hour: 21,
            night_end_hour: 7,
            ui_theme: UiTheme::SolarForge,
            ui_font: "unbounded".into(),
            bar_virtual_desktops: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ComfortState {
    pub cfg: ComfortConfig,
    pub brightness_pct: u32,
    pub ddc_supported: bool,
}

impl Default for ComfortState {
    fn default() -> Self {
        Self {
            cfg: ComfortConfig::default(),
            brightness_pct: 100,
            ddc_supported: false,
        }
    }
}

pub fn strength_to_kelvin(strength: u32) -> u32 {
    rustwin_vram::paths::night_strength_to_kelvin(strength)
}

pub fn is_within_night_schedule(hour: u8, start_hour: u8, end_hour: u8) -> bool {
    let h = hour % 24;
    let s = start_hour % 24;
    let e = end_hour % 24;
    if s == e {
        return false;
    }
    if s < e {
        h >= s && h < e
    } else {
        h >= s || h < e
    }
}

/// Builds a monotonic Win32-ICM-valid 16-bit gamma LUT for Night Light warmth (`0..=100`).
/// Standard Windows ICM (`SetDeviceGammaRamp` without `GdiIcmGammaRange`) rejects ramps where
/// `|ramp[i] - i*256| >= 0x8000 (32768)`. Keeping green >= 0.76 and blue >= 0.54 keeps max
/// deviation <= 29,891 < 32,768 across `0..=100`.
pub fn build_night_gamma_ramp(enabled: bool, strength: u32) -> GammaRamp {
    let s = if enabled {
        strength.min(100) as f64 / 100.0
    } else {
        0.0
    };
    let r_scale = 1.0;
    let g_scale = 1.0 - 0.24 * s;
    let b_scale = 1.0 - 0.46 * s;

    let mut ramp = GammaRamp {
        r: [0u16; 256],
        g: [0u16; 256],
        b: [0u16; 256],
    };
    for i in 0..256 {
        let base = (i as f64 / 255.0) * 65535.0;
        ramp.r[i] = (base * r_scale).round().clamp(0.0, 65535.0) as u16;
        ramp.g[i] = (base * g_scale).round().clamp(0.0, 65535.0) as u16;
        ramp.b[i] = (base * b_scale).round().clamp(0.0, 65535.0) as u16;
    }
    ramp
}

pub fn apply_night_light(enabled: bool, strength: u32) -> bool {
    // Apply across EVERY attached monitor via EnumDisplayDevicesW + CreateDCW, with primary fallback.
    // Never silently block explicit user toggles on HDR/WCG displays where WDDM drivers accept LUTs.
    let (applied, _total) = rustwin_vram::os_native::apply_night_light_all_monitors(enabled, strength);
    if applied > 0 {
        return true;
    }
    let ramp = build_night_gamma_ramp(enabled, strength);
    unsafe {
        let hdc = GetDC(0);
        if hdc == 0 {
            return false;
        }
        let ok = SetDeviceGammaRamp(hdc, &raw const ramp) != 0;
        let _ = ReleaseDC(0, hdc);
        ok
    }
}

fn comfort_file() -> PathBuf {
    data_dir().join("display-comfort.toml")
}

pub fn parse_comfort_config_toml(raw: &str) -> ComfortConfig {
    let mut cfg = ComfortConfig::default();
    for line in raw.lines() {
        let t = line.split('#').next().unwrap_or("").trim();
        if let Some((k, v)) = t.split_once('=') {
            let key = k.trim();
            let val = v.trim().trim_matches('"');
            match key {
                "night_enabled" => cfg.night_enabled = val.eq_ignore_ascii_case("true"),
                "night_strength" => {
                    if let Ok(n) = val.parse::<u32>() {
                        cfg.night_strength = n.min(100);
                    }
                }
                "night_auto" => cfg.night_auto = val.eq_ignore_ascii_case("true"),
                "night_start_hour" => {
                    if let Ok(h) = val.parse::<u8>() {
                        cfg.night_start_hour = h.min(23);
                    }
                }
                "night_end_hour" => {
                    if let Ok(h) = val.parse::<u8>() {
                        cfg.night_end_hour = h.min(23);
                    }
                }
                "ui_theme" => cfg.ui_theme = UiTheme::parse(val),
                "ui_font" => {
                    let norm = val.to_ascii_lowercase();
                    if matches!(norm.as_str(), "unbounded" | "exo2" | "manrope" | "geologica") {
                        cfg.ui_font = norm;
                    }
                }
                "bar_virtual_desktops" => {
                    cfg.bar_virtual_desktops = val.eq_ignore_ascii_case("true");
                }
                _ => {}
            }
        }
    }
    cfg
}

pub fn load_comfort_config() -> ComfortConfig {
    let Ok(raw) = fs::read_to_string(comfort_file()) else {
        return ComfortConfig::default();
    };
    parse_comfort_config_toml(&raw)
}

pub fn format_comfort_config_toml(cfg: &ComfortConfig) -> String {
    format!(
        "# RustWin OS Display Comfort & Visual Theme State\nnight_enabled = {}\nnight_strength = {}\nnight_auto = {}\nnight_start_hour = {}\nnight_end_hour = {}\nui_theme = \"{}\"\nui_font = \"{}\"\nbar_virtual_desktops = {}\n",
        cfg.night_enabled,
        cfg.night_strength.min(100),
        cfg.night_auto,
        cfg.night_start_hour.min(23),
        cfg.night_end_hour.min(23),
        cfg.ui_theme.as_str(),
        cfg.ui_font,
        cfg.bar_virtual_desktops
    )
}

pub fn save_comfort_config(cfg: &ComfortConfig) {
    let dir = data_dir();
    let _ = fs::create_dir_all(&dir);
    let target = comfort_file();
    let tmp = dir.join(format!("display-comfort.{}.tmp", std::process::id()));
    let body = format_comfort_config_toml(cfg);
    if fs::write(&tmp, body).is_ok() && fs::rename(&tmp, &target).is_err() {
        let _ = fs::remove_file(&tmp);
    }
}

// ---------------- Native COM Audio Output Device Query & Cycle ----------------

unsafe fn com_release(obj: *mut c_void) {
    if obj.is_null() {
        return;
    }
    unsafe {
        let vtbl = *(obj as *const *const *const c_void);
        let rel: unsafe extern "system" fn(*mut c_void) -> u32 = std::mem::transmute(*vtbl.add(2));
        let _ = rel(obj);
    }
}

struct ComGuard(bool);
impl ComGuard {
    fn init() -> Self {
        let hr = unsafe { CoInitializeEx(std::ptr::null_mut(), COINIT_MULTITHREADED) };
        Self(hr == 0 || hr == 1)
    }
}
impl Drop for ComGuard {
    fn drop(&mut self) {
        if self.0 {
            unsafe { CoUninitialize() };
        }
    }
}

unsafe fn wide_ptr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    unsafe {
        while len < 512 && *ptr.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
    }
}

unsafe fn dev_id(dev: *mut c_void) -> String {
    unsafe {
        let vtbl = *(dev as *const *const *const c_void);
        let get_id: unsafe extern "system" fn(*mut c_void, *mut *mut u16) -> i32 =
            std::mem::transmute(*vtbl.add(5));
        let mut raw: *mut u16 = std::ptr::null_mut();
        if get_id(dev, &mut raw) >= 0 && !raw.is_null() {
            let s = wide_ptr_to_string(raw);
            CoTaskMemFree(raw.cast());
            s
        } else {
            String::new()
        }
    }
}

unsafe fn dev_name(dev: *mut c_void) -> String {
    unsafe {
        let vtbl = *(dev as *const *const *const c_void);
        let open_store: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> i32 =
            std::mem::transmute(*vtbl.add(4));
        let mut store: *mut c_void = std::ptr::null_mut();
        if open_store(dev, STGM_READ, &mut store) < 0 || store.is_null() {
            return String::new();
        }
        let s_vtbl = *(store as *const *const *const c_void);
        let get_val: unsafe extern "system" fn(*mut c_void, *const PropertyKey, *mut PropVariant) -> i32 =
            std::mem::transmute(*s_vtbl.add(5));
        let mut pv: PropVariant = zeroed();
        let name = if get_val(store, &PKEY_DEVICE_FRIENDLY_NAME, &mut pv) >= 0 && pv.vt == VT_LPWSTR {
            wide_ptr_to_string(pv.data1 as *const u16)
        } else {
            String::new()
        };
        let _ = PropVariantClear(&mut pv);
        com_release(store);
        name
    }
}

pub fn list_audio_outputs() -> Vec<(String, String, bool)> {
    let _com = ComGuard::init();
    unsafe {
        let mut enumerator: *mut c_void = std::ptr::null_mut();
        if CoCreateInstance(
            &CLSID_MM_DEVICE_ENUMERATOR,
            std::ptr::null_mut(),
            CLSCTX_ALL,
            &IID_IMM_DEVICE_ENUMERATOR,
            &mut enumerator,
        ) < 0
            || enumerator.is_null()
        {
            return Vec::new();
        }
        let e_vtbl = *(enumerator as *const *const *const c_void);
        let get_def: unsafe extern "system" fn(*mut c_void, u32, u32, *mut *mut c_void) -> i32 =
            std::mem::transmute(*e_vtbl.add(4));
        let mut def_dev: *mut c_void = std::ptr::null_mut();
        let def_id = if get_def(enumerator, E_RENDER, E_CONSOLE, &mut def_dev) >= 0 && !def_dev.is_null() {
            let s = dev_id(def_dev);
            com_release(def_dev);
            s
        } else {
            String::new()
        };
        let enum_eps: unsafe extern "system" fn(*mut c_void, u32, u32, *mut *mut c_void) -> i32 =
            std::mem::transmute(*e_vtbl.add(3));
        let mut coll: *mut c_void = std::ptr::null_mut();
        let hr = enum_eps(enumerator, E_RENDER, DEVICE_STATE_ACTIVE, &mut coll);
        com_release(enumerator);
        if hr < 0 || coll.is_null() {
            return Vec::new();
        }
        let c_vtbl = *(coll as *const *const *const c_void);
        let get_cnt: unsafe extern "system" fn(*mut c_void, *mut u32) -> i32 =
            std::mem::transmute(*c_vtbl.add(3));
        let get_item: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> i32 =
            std::mem::transmute(*c_vtbl.add(4));
        let mut cnt = 0u32;
        if get_cnt(coll, &mut cnt) < 0 {
            com_release(coll);
            return Vec::new();
        }
        let mut out = Vec::new();
        for idx in 0..cnt.min(24) {
            let mut d: *mut c_void = std::ptr::null_mut();
            if get_item(coll, idx, &mut d) < 0 || d.is_null() {
                continue;
            }
            let id = dev_id(d);
            let name = dev_name(d);
            com_release(d);
            if !id.is_empty() {
                let is_def = !def_id.is_empty() && id.eq_ignore_ascii_case(&def_id);
                out.push((id, if name.is_empty() { "Audio Output".into() } else { name }, is_def));
            }
        }
        com_release(coll);
        out
    }
}

// `list_audio_outputs` returns all active endpoints with their default flag directly.

pub fn set_audio_output_by_id(target_id: &str) -> bool {
    if target_id.is_empty() {
        return false;
    }
    let wide: Vec<u16> = target_id.encode_utf16().chain(Some(0)).collect();
    let _com = ComGuard::init();
    unsafe {
        let mut pc: *mut c_void = std::ptr::null_mut();
        let hr1 = CoCreateInstance(
            &CLSID_POLICY_CONFIG_CLIENT,
            std::ptr::null_mut(),
            CLSCTX_ALL,
            &IID_I_POLICY_CONFIG,
            &mut pc,
        );
        let (obj, slot) = if hr1 >= 0 && !pc.is_null() {
            (pc, 13usize)
        } else {
            let hr2 = CoCreateInstance(
                &CLSID_POLICY_CONFIG_CLIENT,
                std::ptr::null_mut(),
                CLSCTX_ALL,
                &IID_I_POLICY_CONFIG_VISTA,
                &mut pc,
            );
            if hr2 >= 0 && !pc.is_null() {
                (pc, 12usize)
            } else {
                return false;
            }
        };
        let vtbl = *(obj as *const *const *const c_void);
        let set_def: unsafe extern "system" fn(*mut c_void, *const u16, u32) -> i32 =
            std::mem::transmute(*vtbl.add(slot));
        let mut ok = true;
        for role in 0u32..3u32 {
            if set_def(obj, wide.as_ptr(), role) < 0 {
                ok = false;
            }
        }
        com_release(obj);
        ok
    }
}

pub fn cycle_next_audio_output() -> Option<String> {
    let list = list_audio_outputs();
    if list.len() < 2 {
        return list.first().map(|(_, n, _)| n.clone());
    }
    let cur_idx = list.iter().position(|(_, _, d)| *d).unwrap_or(0);
    let next_idx = (cur_idx + 1) % list.len();
    let (ref target_id, ref target_name, _) = list[next_idx];
    if set_audio_output_by_id(target_id) {
        Some(target_name.clone())
    } else {
        None
    }
}

// ---------------- DDC/CI Brightness ----------------

unsafe extern "system" fn enum_mon_cb(
    hmon: isize,
    _hdc: isize,
    _rc: *const c_void,
    lparam: isize,
) -> i32 {
    unsafe {
        let v = &mut *(lparam as *mut Vec<isize>);
        v.push(hmon);
    }
    1
}

fn enumerate_monitors() -> Vec<isize> {
    let mut mons = Vec::new();
    unsafe {
        let _ = EnumDisplayMonitors(
            0,
            std::ptr::null(),
            enum_mon_cb,
            (&raw mut mons) as isize,
        );
    }
    mons
}

pub fn query_ddc_brightness() -> Option<u32> {
    for hmon in enumerate_monitors() {
        let mut count = 0u32;
        if unsafe { GetNumberOfPhysicalMonitorsFromHMONITOR(hmon, &mut count) } == 0 || count == 0 {
            continue;
        }
        let mut arr = vec![unsafe { zeroed::<PhysicalMonitor>() }; count as usize];
        if unsafe { GetPhysicalMonitorsFromHMONITOR(hmon, count, arr.as_mut_ptr()) } == 0 {
            continue;
        }
        let mut res = None;
        for pm in &arr {
            let mut min = 0u32;
            let mut cur = 0u32;
            let mut max = 100u32;
            if unsafe { GetMonitorBrightness(pm.h_physical_monitor, &mut min, &mut cur, &mut max) } != 0
                && max > min
            {
                let pct = ((u64::from(cur.saturating_sub(min)) * 100) / u64::from(max - min)).min(100);
                res = Some(pct as u32);
                break;
            }
        }
        unsafe {
            let _ = DestroyPhysicalMonitors(count, arr.as_ptr());
        }
        if res.is_some() {
            return res;
        }
    }
    // Laptop built-in LCD panel fallback (`\\.\LCD` IOCTL, 0 WMI)
    rustwin_vram::os_native::query_laptop_lcd_brightness()
}

pub fn set_ddc_brightness(pct: u32) -> bool {
    let target = pct.min(100);
    let mut any = false;
    for hmon in enumerate_monitors() {
        let mut count = 0u32;
        if unsafe { GetNumberOfPhysicalMonitorsFromHMONITOR(hmon, &mut count) } == 0 || count == 0 {
            continue;
        }
        let mut arr = vec![unsafe { zeroed::<PhysicalMonitor>() }; count as usize];
        if unsafe { GetPhysicalMonitorsFromHMONITOR(hmon, count, arr.as_mut_ptr()) } == 0 {
            continue;
        }
        for pm in &arr {
            let mut min = 0u32;
            let mut cur = 0u32;
            let mut max = 100u32;
            if unsafe { GetMonitorBrightness(pm.h_physical_monitor, &mut min, &mut cur, &mut max) } != 0
                && max > min
            {
                let raw = min + ((u64::from(max - min) * u64::from(target) + 50) / 100) as u32;
                if unsafe { SetMonitorBrightness(pm.h_physical_monitor, raw.clamp(min, max)) } != 0 {
                    any = true;
                }
            }
        }
        unsafe {
            let _ = DestroyPhysicalMonitors(count, arr.as_ptr());
        }
    }
    if rustwin_vram::os_native::set_laptop_lcd_brightness(target) {
        any = true;
    }
    any
}

/// Persists `active_border = true/false` cleanly inside `rustwin-os.toml` without losing other keys.
pub fn save_active_border_setting(enabled: bool) {
    let dir = data_dir();
    let _ = fs::create_dir_all(&dir);
    let path = dir.join("rustwin-os.toml");
    let raw = fs::read_to_string(&path).unwrap_or_else(|_| {
        "# RustWin OS Declarative State Manifest\nmode = \"workstation\"\n".into()
    });
    let mut found = false;
    let mut lines: Vec<String> = raw
        .lines()
        .map(|l| {
            let t = l.split('#').next().unwrap_or("").trim();
            if t.split_once('=').is_some_and(|(k, _)| k.trim() == "active_border") {
                found = true;
                format!("active_border = {enabled}")
            } else {
                l.to_string()
            }
        })
        .collect();
    if !found {
        lines.push(format!("active_border = {enabled}"));
    }
    let tmp = dir.join(format!("rustwin-os.{}.tmp", std::process::id()));
    let body = lines.join("\n") + "\n";
    if fs::write(&tmp, body).is_ok() && fs::rename(&tmp, &path).is_err() {
        let _ = fs::remove_file(&tmp);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn night_gamma_ramp_is_linear_identity_when_off_and_warm_monotonic_when_on() {
        let off = build_night_gamma_ramp(false, 80);
        assert_eq!(off.r[0], 0);
        assert_eq!(off.r[255], 65535);
        assert_eq!(off.g[255], 65535);
        assert_eq!(off.b[255], 65535);

        let warm = build_night_gamma_ramp(true, 100);
        assert_eq!(warm.r[255], 65535);
        assert!(warm.g[255] < warm.r[255] && warm.g[255] > 40000);
        assert!(warm.b[255] < warm.g[255] && warm.b[255] > 25000);
        for i in 1..256 {
            assert!(warm.r[i] >= warm.r[i - 1]);
            assert!(warm.g[i] >= warm.g[i - 1]);
            assert!(warm.b[i] >= warm.b[i - 1]);
        }
        for strength in [0u32, 25, 50, 75, 100] {
            let r = build_night_gamma_ramp(true, strength);
            for i in 0..256 {
                let ident = (i as i32) * 256;
                assert!((i32::from(r.r[i]) - ident).abs() < 32768);
                assert!((i32::from(r.g[i]) - ident).abs() < 32768);
                assert!((i32::from(r.b[i]) - ident).abs() < 32768);
            }
        }
        assert_eq!(strength_to_kelvin(0), 6500);
        assert_eq!(strength_to_kelvin(100), 3000);
    }

    #[test]
    fn night_schedule_handles_overnight_and_daytime_windows() {
        assert!(is_within_night_schedule(21, 21, 7));
        assert!(is_within_night_schedule(2, 21, 7));
        assert!(is_within_night_schedule(6, 21, 7));
        assert!(!is_within_night_schedule(7, 21, 7));
        assert!(!is_within_night_schedule(14, 21, 7));
        assert!(is_within_night_schedule(14, 13, 17));
        assert!(!is_within_night_schedule(18, 13, 17));
        assert!(!is_within_night_schedule(10, 10, 10));
    }

    #[test]
    fn comfort_config_defaults_bar_virtual_desktops_off_and_roundtrips() {
        let def = ComfortConfig::default();
        assert!(!def.bar_virtual_desktops);
        let parsed_legacy = parse_comfort_config_toml("ui_theme = \"solar-forge\"\nui_font = \"unbounded\"\n");
        assert!(!parsed_legacy.bar_virtual_desktops);

        let mut on = def.clone();
        on.bar_virtual_desktops = true;
        on.night_enabled = true;
        on.night_strength = 60;
        let toml = format_comfort_config_toml(&on);
        assert!(toml.contains("bar_virtual_desktops = true"));
        let round = parse_comfort_config_toml(&toml);
        assert_eq!(round, on);
    }
}
