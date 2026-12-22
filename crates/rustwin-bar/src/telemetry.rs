//! Pure-Rust zero-subprocess telemetry & native WASAPI audio control for `rustwin-bar`.
//!
//! Reads:
//! - `rustwind-telemetry.json` (DXGI VRAM, GPU temp, active mode, system-drive headroom, GPU leases)
//! - Win32 `GlobalMemoryStatusEx` (RAM usage)
//! - Win32 `GetLocalTime` (local clock + Russian short date)
//! - Win32 `GetForegroundWindow` + `GetWindowTextW` (active window title)
//! - Native COM WASAPI `IAudioEndpointVolume` (volume get/set/mute toggle in <1 ms)
//! - Background TCP loopback probes for AI Universe (:8780), AI-OS (:8765), Mei v2 (:28770), Ishenbe MCP (:9333)

use std::ffi::c_void;
use std::fs;
use std::mem::{size_of, zeroed};
#[cfg(feature = "ai-ecosystem")]
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
#[cfg(feature = "ai-ecosystem")]
use std::sync::atomic::Ordering;
use std::sync::atomic::{AtomicBool, AtomicU8};
#[cfg(feature = "ai-ecosystem")]
use std::time::Duration;

const COINIT_MULTITHREADED: u32 = 0x0;
const CLSCTX_ALL: u32 = 0x17;
const E_RENDER: u32 = 0;
const E_CAPTURE: u32 = 1;
const E_CONSOLE: u32 = 0;

#[repr(C)]
#[derive(Clone, Copy)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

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
const IID_I_AUDIO_ENDPOINT_VOLUME: Guid = Guid {
    data1: 0x5CDF2C82,
    data2: 0x841E,
    data3: 0x4546,
    data4: [0x97, 0x22, 0x0C, 0xF7, 0x40, 0x78, 0x22, 0x9A],
};

#[repr(C)]
struct MemoryStatusEx {
    dw_length: u32,
    dw_memory_load: u32,
    ull_total_phys: u64,
    ull_avail_phys: u64,
    ull_total_page_file: u64,
    ull_avail_page_file: u64,
    ull_total_virtual: u64,
    ull_avail_virtual: u64,
    ull_avail_extended_virtual: u64,
}

#[repr(C)]
struct SystemTimeWin {
    year: u16,
    month: u16,
    day_of_week: u16,
    day: u16,
    hour: u16,
    minute: u16,
    second: u16,
    milliseconds: u16,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GlobalMemoryStatusEx(lpBuffer: *mut MemoryStatusEx) -> i32;
    fn GetLocalTime(lpSystemTime: *mut SystemTimeWin);
}

#[link(name = "user32")]
unsafe extern "system" {
    fn GetForegroundWindow() -> isize;
    fn GetWindowTextLengthW(hWnd: isize) -> i32;
    fn GetWindowTextW(hWnd: isize, lpString: *mut u16, nMaxCount: i32) -> i32;
}

#[link(name = "ole32")]
unsafe extern "system" {
    fn CoInitializeEx(pvReserved: *mut c_void, dwCoInit: u32) -> i32;
    fn CoUninitialize();
    fn CoCreateInstance(
        rclsid: *const Guid,
        pUnkOuter: *mut c_void,
        dwClsContext: u32,
        riid: *const Guid,
        ppv: *mut *mut c_void,
    ) -> i32;
}

unsafe fn com_release(obj: *mut c_void) {
    if obj.is_null() {
        return;
    }
    unsafe {
        let vtbl = *(obj as *const *const *const c_void);
        let release: unsafe extern "system" fn(*mut c_void) -> u32 =
            std::mem::transmute(*vtbl.add(2));
        let _ = release(obj);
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

/// Persistent per-thread WASAPI COM session: binds `IMMDeviceEnumerator` and default
/// `IAudioEndpointVolume` ONCE instead of calling `CoInitializeEx`/`CoCreateInstance` 4×/s.
pub struct WasapiSession {
    _com: ComGuard,
    enumerator: *mut c_void,
    render_ep: *mut c_void,
    capture_ep: *mut c_void,
}

impl WasapiSession {
    pub fn new() -> Self {
        let com = ComGuard::init();
        let mut enumerator: *mut c_void = std::ptr::null_mut();
        unsafe {
            let hr = CoCreateInstance(
                &CLSID_MM_DEVICE_ENUMERATOR,
                std::ptr::null_mut(),
                CLSCTX_ALL,
                &IID_IMM_DEVICE_ENUMERATOR,
                &mut enumerator,
            );
            if hr < 0 {
                enumerator = std::ptr::null_mut();
            }
        }
        let mut s = Self {
            _com: com,
            enumerator,
            render_ep: std::ptr::null_mut(),
            capture_ep: std::ptr::null_mut(),
        };
        s.rebind_render();
        s.rebind_capture();
        s
    }

    unsafe fn activate_default(&self, data_flow: u32) -> *mut c_void {
        if self.enumerator.is_null() {
            return std::ptr::null_mut();
        }
        unsafe {
            let enum_vtbl = *(self.enumerator as *const *const *const c_void);
            let get_default: unsafe extern "system" fn(*mut c_void, u32, u32, *mut *mut c_void) -> i32 =
                std::mem::transmute(*enum_vtbl.add(4));
            let mut device: *mut c_void = std::ptr::null_mut();
            if get_default(self.enumerator, data_flow, E_CONSOLE, &mut device) < 0 || device.is_null() {
                return std::ptr::null_mut();
            }
            let dev_vtbl = *(device as *const *const *const c_void);
            let activate: unsafe extern "system" fn(
                *mut c_void,
                *const Guid,
                u32,
                *mut c_void,
                *mut *mut c_void,
            ) -> i32 = std::mem::transmute(*dev_vtbl.add(3));
            let mut endpoint: *mut c_void = std::ptr::null_mut();
            let hr = activate(
                device,
                &IID_I_AUDIO_ENDPOINT_VOLUME,
                CLSCTX_ALL,
                std::ptr::null_mut(),
                &mut endpoint,
            );
            com_release(device);
            if hr < 0 { std::ptr::null_mut() } else { endpoint }
        }
    }

    pub fn rebind_render(&mut self) {
        unsafe {
            com_release(self.render_ep);
            self.render_ep = self.activate_default(E_RENDER);
        }
    }

    pub fn rebind_capture(&mut self) {
        unsafe {
            com_release(self.capture_ep);
            self.capture_ep = self.activate_default(E_CAPTURE);
        }
    }

    pub fn query_audio(&mut self) -> AudioInfo {
        for attempt in 0..2 {
            if self.render_ep.is_null() {
                self.rebind_render();
            }
            if !self.render_ep.is_null() {
                if let Some(info) = unsafe { read_ep_audio(self.render_ep) } {
                    return info;
                }
                if attempt == 0 {
                    self.rebind_render();
                }
            }
        }
        AudioInfo::default()
    }

    pub fn toggle_mute(&mut self) -> AudioInfo {
        if self.render_ep.is_null() {
            self.rebind_render();
        }
        if !self.render_ep.is_null() {
            if let Some(info) = unsafe { toggle_ep_mute(self.render_ep) } {
                return info;
            }
            self.rebind_render();
            if !self.render_ep.is_null()
                && let Some(info) = unsafe { toggle_ep_mute(self.render_ep) }
            {
                return info;
            }
        }
        AudioInfo::default()
    }

    pub fn adjust_volume(&mut self, delta_pct: i32) -> AudioInfo {
        if self.render_ep.is_null() {
            self.rebind_render();
        }
        if !self.render_ep.is_null() {
            if let Some(info) = unsafe { adjust_ep_volume(self.render_ep, delta_pct) } {
                return info;
            }
            self.rebind_render();
            if !self.render_ep.is_null()
                && let Some(info) = unsafe { adjust_ep_volume(self.render_ep, delta_pct) }
            {
                return info;
            }
        }
        AudioInfo::default()
    }

    pub fn query_mic_muted(&mut self) -> Option<bool> {
        if self.capture_ep.is_null() {
            self.rebind_capture();
        }
        if self.capture_ep.is_null() {
            return None;
        }
        unsafe {
            let vtbl = *(self.capture_ep as *const *const *const c_void);
            let get_mute: unsafe extern "system" fn(*mut c_void, *mut i32) -> i32 =
                std::mem::transmute(*vtbl.add(15));
            let mut m = 0i32;
            if get_mute(self.capture_ep, &mut m) >= 0 {
                return Some(m != 0);
            }
        }
        self.rebind_capture();
        None
    }

    pub fn toggle_mic_mute(&mut self) -> Option<bool> {
        if self.capture_ep.is_null() {
            self.rebind_capture();
        }
        if self.capture_ep.is_null() {
            return None;
        }
        unsafe {
            let vtbl = *(self.capture_ep as *const *const *const c_void);
            let get_mute: unsafe extern "system" fn(*mut c_void, *mut i32) -> i32 =
                std::mem::transmute(*vtbl.add(15));
            let set_mute: unsafe extern "system" fn(*mut c_void, i32, *const Guid) -> i32 =
                std::mem::transmute(*vtbl.add(14));
            let mut m = 0i32;
            if get_mute(self.capture_ep, &mut m) >= 0 {
                let next = if m != 0 { 0 } else { 1 };
                if set_mute(self.capture_ep, next, std::ptr::null()) >= 0 {
                    return Some(next != 0);
                }
            }
        }
        self.rebind_capture();
        None
    }
}

impl Drop for WasapiSession {
    fn drop(&mut self) {
        unsafe {
            com_release(self.render_ep);
            com_release(self.capture_ep);
            com_release(self.enumerator);
        }
    }
}

unsafe fn read_ep_audio(ep: *mut c_void) -> Option<AudioInfo> {
    unsafe {
        let vtbl = *(ep as *const *const *const c_void);
        let get_scalar: unsafe extern "system" fn(*mut c_void, *mut f32) -> i32 =
            std::mem::transmute(*vtbl.add(9));
        let get_mute: unsafe extern "system" fn(*mut c_void, *mut i32) -> i32 =
            std::mem::transmute(*vtbl.add(15));
        let mut vol = 0.0f32;
        let mut mute = 0i32;
        if get_scalar(ep, &mut vol) < 0 || get_mute(ep, &mut mute) < 0 {
            return None;
        }
        Some(AudioInfo {
            volume_pct: (vol.clamp(0.0, 1.0) * 100.0).round() as u32,
            muted: mute != 0,
            available: true,
        })
    }
}

unsafe fn toggle_ep_mute(ep: *mut c_void) -> Option<AudioInfo> {
    unsafe {
        let vtbl = *(ep as *const *const *const c_void);
        let get_mute: unsafe extern "system" fn(*mut c_void, *mut i32) -> i32 =
            std::mem::transmute(*vtbl.add(15));
        let set_mute: unsafe extern "system" fn(*mut c_void, i32, *const Guid) -> i32 =
            std::mem::transmute(*vtbl.add(14));
        let get_scalar: unsafe extern "system" fn(*mut c_void, *mut f32) -> i32 =
            std::mem::transmute(*vtbl.add(9));
        let mut mute = 0i32;
        if get_mute(ep, &mut mute) < 0 {
            return None;
        }
        let next = if mute != 0 { 0 } else { 1 };
        if set_mute(ep, next, std::ptr::null()) < 0 {
            return None;
        }
        let mut vol = 0.0f32;
        if get_scalar(ep, &mut vol) < 0 {
            return None;
        }
        Some(AudioInfo {
            volume_pct: (vol.clamp(0.0, 1.0) * 100.0).round() as u32,
            muted: next != 0,
            available: true,
        })
    }
}

unsafe fn adjust_ep_volume(ep: *mut c_void, delta_pct: i32) -> Option<AudioInfo> {
    unsafe {
        let vtbl = *(ep as *const *const *const c_void);
        let get_scalar: unsafe extern "system" fn(*mut c_void, *mut f32) -> i32 =
            std::mem::transmute(*vtbl.add(9));
        let set_scalar: unsafe extern "system" fn(*mut c_void, f32, *const Guid) -> i32 =
            std::mem::transmute(*vtbl.add(7));
        let get_mute: unsafe extern "system" fn(*mut c_void, *mut i32) -> i32 =
            std::mem::transmute(*vtbl.add(15));
        let set_mute: unsafe extern "system" fn(*mut c_void, i32, *const Guid) -> i32 =
            std::mem::transmute(*vtbl.add(14));
        let mut vol = 0.0f32;
        let mut mute = 0i32;
        if get_scalar(ep, &mut vol) < 0 || get_mute(ep, &mut mute) < 0 {
            return None;
        }
        let cur = (vol.clamp(0.0, 1.0) * 100.0).round() as i32;
        let next_pct = (cur + delta_pct).clamp(0, 100) as u32;
        if set_scalar(ep, next_pct as f32 / 100.0, std::ptr::null()) < 0 {
            return None;
        }
        let mut final_muted = mute != 0;
        if next_pct > 0 && final_muted && set_mute(ep, 0, std::ptr::null()) >= 0 {
            final_muted = false;
        }
        Some(AudioInfo {
            volume_pct: next_pct,
            muted: final_muted,
            available: true,
        })
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct AudioInfo {
    pub volume_pct: u32,
    pub muted: bool,
    pub available: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LookMode {
    Default,
    Classic,
    Hybrid,
    Full,
}

impl LookMode {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "classic" | "windows" | "native" => Some(Self::Classic),
            "hybrid" | "windows-plus" | "windows-visual" | "win-native" => Some(Self::Hybrid),
            "full" | "rustwin" | "cosmic" => Some(Self::Full),
            _ => None,
        }
    }

    #[allow(dead_code)]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Classic => "classic",
            Self::Hybrid => "hybrid",
            Self::Full => "full",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LookSettings {
    pub look_mode: LookMode,
    pub stage_a_floating_wings: bool,
    pub active_border: bool,
}

/// Parses `look_mode`, `stage_a_floating_wings`, and `active_border` from the root section
/// of `rustwin-os.toml`:
/// - `look_mode = "classic"`: forces BOTH `stage_a_floating_wings = false` and `active_border = false`
///   so stock Windows 11 taskbar, Start, and window borders stay 100% untouched.
/// - `look_mode = "hybrid"` / `"full"`: enables BOTH `stage_a_floating_wings = true` and
///   `active_border = true` unless explicitly overridden to `false`.
/// - Unset `look_mode`: preserves existing behavior (`stage_a_floating_wings = false`,
///   `active_border = true`, honoring explicit overrides).
pub fn parse_look_settings(toml: &str) -> LookSettings {
    let mut look_mode = LookMode::Default;
    let mut explicit_wings: Option<bool> = None;
    let mut explicit_border: Option<bool> = None;
    let mut in_section = false;

    for raw_line in toml.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_section = true;
            continue;
        }
        if in_section {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim().trim_matches('"').trim_matches('\'').trim();
        match key {
            "look_mode" => {
                if let Some(lm) = LookMode::parse(val) {
                    look_mode = lm;
                }
            }
            "stage_a_floating_wings" => {
                if val.eq_ignore_ascii_case("true") {
                    explicit_wings = Some(true);
                } else if val.eq_ignore_ascii_case("false") {
                    explicit_wings = Some(false);
                }
            }
            "active_border" => {
                if val.eq_ignore_ascii_case("true") {
                    explicit_border = Some(true);
                } else if val.eq_ignore_ascii_case("false") {
                    explicit_border = Some(false);
                }
            }
            _ => {}
        }
    }

    let (stage_a_floating_wings, active_border) = match look_mode {
        LookMode::Classic => (false, false),
        LookMode::Hybrid | LookMode::Full => (
            explicit_wings.unwrap_or(true),
            explicit_border.unwrap_or(true),
        ),
        LookMode::Default => (
            explicit_wings.unwrap_or(false),
            explicit_border.unwrap_or(true),
        ),
    };

    LookSettings {
        look_mode,
        stage_a_floating_wings,
        active_border,
    }
}

#[derive(Debug, Clone)]
pub struct BarTelemetry {
    pub mode: String,
    pub vram_used_mib: u64,
    pub vram_total_mib: u64,
    pub vram_pct: u32,
    pub gpu_temp_c: Option<u32>,
    pub gpu_util_pct: Option<u32>,
    pub c_free_gb: f64,
    pub ram_used_gb: f64,
    pub ram_total_gb: f64,
    pub ram_pct: u32,
    pub active_title: String,
    pub clock_label: String,
    pub audio: AudioInfo,
    pub ai_online: u8,
    pub ssd_temp_c: Option<i32>,
    pub look_mode: LookMode,
    pub stage_a_floating_wings: bool,
    pub active_border_enabled: bool,
    pub active_scene: String,
    smart_mtime: Option<std::time::SystemTime>,
    toml_mtime: Option<std::time::SystemTime>,
    toml_len: u64,
    toml_loaded: bool,
}

impl Default for BarTelemetry {
    fn default() -> Self {
        Self {
            mode: "workstation".into(),
            vram_used_mib: 0,
            vram_total_mib: 16050,
            vram_pct: 0,
            gpu_temp_c: None,
            gpu_util_pct: None,
            c_free_gb: 0.0,
            ram_used_gb: 0.0,
            ram_total_gb: 32.0,
            ram_pct: 0,
            active_title: String::new(),
            clock_label: "--:--".into(),
            audio: AudioInfo::default(),
            ai_online: 0,
            ssd_temp_c: None,
            look_mode: LookMode::Default,
            stage_a_floating_wings: false,
            active_border_enabled: true,
            active_scene: "idle".into(),
            smart_mtime: None,
            toml_mtime: None,
            toml_len: 0,
            toml_loaded: false,
        }
    }
}

pub fn data_dir() -> PathBuf {
    rustwin_vram::paths::data_dir()
}

pub fn parse_json_str_field(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\":");
    let start = json.find(&needle)? + needle.len();
    let rest = json[start..].trim_start();
    let rest = rest.strip_prefix('"')?;
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

pub fn parse_json_num_field(json: &str, key: &str) -> Option<f64> {
    let needle = format!("\"{key}\":");
    let start = json.find(&needle)? + needle.len();
    let rest = json[start..].trim_start();
    let end = rest
        .find(|c: char| !(c.is_ascii_digit() || matches!(c, '.' | '-')))
        .unwrap_or(rest.len());
    rest[..end].parse::<f64>().ok().filter(|v| v.is_finite())
}

pub fn parse_smart_temp(report: &str) -> Option<i32> {
    for line in report.lines() {
        if line.contains("NVMe")
            && let Some(pos) = line.find("Temp=")
        {
            let rest = &line[pos + 5..];
            if let Some(end) = rest.find('C')
                && let Ok(t) = rest[..end].trim().parse::<i32>()
                && (1..130).contains(&t)
            {
                return Some(t);
            }
        }
    }
    None
}

pub fn format_clock_parts(
    hour: u16,
    minute: u16,
    day: u16,
    day_of_week: u16,
    month: u16,
    ru: bool,
) -> String {
    let dow = if ru {
        match day_of_week {
            0 => "Вс",
            1 => "Пн",
            2 => "Вт",
            3 => "Ср",
            4 => "Чт",
            5 => "Пт",
            6 => "Сб",
            _ => "",
        }
    } else {
        match day_of_week {
            0 => "Sun",
            1 => "Mon",
            2 => "Tue",
            3 => "Wed",
            4 => "Thu",
            5 => "Fri",
            6 => "Sat",
            _ => "",
        }
    };
    let mon = if ru {
        match month {
            1 => "янв",
            2 => "фев",
            3 => "мар",
            4 => "апр",
            5 => "май",
            6 => "июн",
            7 => "июл",
            8 => "авг",
            9 => "сен",
            10 => "окт",
            11 => "ноя",
            12 => "дек",
            _ => "",
        }
    } else {
        match month {
            1 => "Jan",
            2 => "Feb",
            3 => "Mar",
            4 => "Apr",
            5 => "May",
            6 => "Jun",
            7 => "Jul",
            8 => "Aug",
            9 => "Sep",
            10 => "Oct",
            11 => "Nov",
            12 => "Dec",
            _ => "",
        }
    };
    format!("{hour:02}:{minute:02} · {dow} {day} {mon}")
}

pub fn format_clock() -> String {
    let mut st: SystemTimeWin = unsafe { zeroed() };
    unsafe { GetLocalTime(&mut st) };
    format_clock_parts(
        st.hour,
        st.minute,
        st.day,
        st.day_of_week,
        st.month,
        rustwin_vram::paths::is_ui_russian(),
    )
}

fn query_ram_gb() -> (f64, f64, u32) {
    let mut ms: MemoryStatusEx = unsafe { zeroed() };
    ms.dw_length = size_of::<MemoryStatusEx>() as u32;
    if unsafe { GlobalMemoryStatusEx(&mut ms) } == 0 || ms.ull_total_phys == 0 {
        return (0.0, 0.0, 0);
    }
    let gib = 1024.0 * 1024.0 * 1024.0;
    let total = ms.ull_total_phys as f64 / gib;
    let used = ms.ull_total_phys.saturating_sub(ms.ull_avail_phys) as f64 / gib;
    (used, total, ms.dw_memory_load.min(100))
}

fn query_foreground_title(own_hwnd: isize) -> String {
    unsafe {
        let fg = GetForegroundWindow();
        if fg == 0 || fg == own_hwnd {
            return String::new();
        }
        let len = GetWindowTextLengthW(fg);
        if len <= 0 {
            return String::new();
        }
        let mut buf = vec![0u16; (len as usize).min(256) + 1];
        let copied = GetWindowTextW(fg, buf.as_mut_ptr(), buf.len() as i32);
        if copied <= 0 {
            return String::new();
        }
        let s = String::from_utf16_lossy(&buf[..copied as usize]).trim().to_string();
        if s == "RustWin Top Bar" || s == "Program Manager" {
            String::new()
        } else {
            s
        }
    }
}

/// Re-reads `rustwin-os.toml` when `(mtime, len)` changed (or when `force` is true) and
/// updates `look_mode`, `stage_a_floating_wings`, and `active_border_enabled`.
/// Returns `true` if any effective look setting changed.
pub fn refresh_look_from_disk(prev: &mut BarTelemetry, force: bool) -> bool {
    let toml_path = data_dir().join("rustwin-os.toml");
    let (toml_mt, toml_len) = match fs::metadata(&toml_path) {
        Ok(m) => (m.modified().ok(), m.len()),
        Err(_) => (None, 0),
    };
    if !force && prev.toml_loaded && toml_mt == prev.toml_mtime && toml_len == prev.toml_len {
        return false;
    }
    prev.toml_loaded = true;
    prev.toml_mtime = toml_mt;
    prev.toml_len = toml_len;
    let raw = fs::read_to_string(&toml_path).unwrap_or_default();
    let look = parse_look_settings(&raw);
    let changed = prev.look_mode != look.look_mode
        || prev.stage_a_floating_wings != look.stage_a_floating_wings
        || prev.active_border_enabled != look.active_border;
    prev.look_mode = look.look_mode;
    prev.stage_a_floating_wings = look.stage_a_floating_wings;
    prev.active_border_enabled = look.active_border;
    changed
}

pub fn refresh_telemetry(prev: &mut BarTelemetry, own_hwnd: isize, ai_online: u8) {
    let dir = data_dir();
    if let Some(raw) = rustwin_vram::paths::read_daemon_state_file("rustwind-telemetry.json") {
        if let Some(m) = parse_json_str_field(&raw, "mode") {
            prev.mode = m;
        }
        if let Some(scene) = parse_json_str_field(&raw, "active_scene") {
            prev.active_scene = scene;
        }
        if let Some(v) = parse_json_num_field(&raw, "vram_used_mib") {
            prev.vram_used_mib = v.max(0.0) as u64;
        }
        if let Some(v) = parse_json_num_field(&raw, "vram_total_mib") {
            prev.vram_total_mib = v.max(1.0) as u64;
        }
        if let Some(v) = parse_json_num_field(&raw, "vram_pct") {
            prev.vram_pct = v.clamp(0.0, 100.0) as u32;
        }
        if let Some(v) = parse_json_num_field(&raw, "c_free_gb") {
            prev.c_free_gb = v.max(0.0);
        }
        prev.gpu_temp_c = parse_json_num_field(&raw, "gpu_temp_c")
            .filter(|v| (10.0..130.0).contains(v))
            .map(|v| v.round() as u32);
        prev.gpu_util_pct = parse_json_num_field(&raw, "gpu_util_pct")
            .filter(|v| (0.0..=100.0).contains(v))
            .map(|v| v.round() as u32);
    }
    let smart_path = dir.join("nvme-smart-report.txt");
    let smart_mt = fs::metadata(&smart_path).and_then(|m| m.modified()).ok();
    if smart_mt != prev.smart_mtime {
        prev.smart_mtime = smart_mt;
        if let Ok(smart) = fs::read_to_string(&smart_path) {
            prev.ssd_temp_c = parse_smart_temp(&smart);
        }
    }
    let _ = refresh_look_from_disk(prev, false);
    let (ru, rt, rp) = query_ram_gb();
    prev.ram_used_gb = ru;
    prev.ram_total_gb = rt;
    prev.ram_pct = rp;
    let title = query_foreground_title(own_hwnd);
    if !title.is_empty() {
        prev.active_title = title;
    }
    prev.clock_label = format_clock();
    prev.ai_online = ai_online;
}

/// Spawns a tiny background thread that checks optional local AI ecosystem ports every 10s
/// when compiled with `--features ai-ecosystem` (disabled with 0 threads & 0 port probes in Core).
#[cfg(feature = "ai-ecosystem")]
pub fn spawn_ai_probe_thread() -> (Arc<AtomicU8>, Arc<AtomicBool>) {
    let count = Arc::new(AtomicU8::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let ai_enabled = rustwin_vram::paths::read_os_config_value("ai_bridge")
        .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1")
        || rustwin_vram::paths::resolve_llama_server().is_some();
    if !ai_enabled {
        return (count, stop);
    }
    let c_bg = Arc::clone(&count);
    let s_bg = Arc::clone(&stop);
    let _ = std::thread::Builder::new()
        .name("rustwin-bar-ai-probe".into())
        .spawn(move || {
            let ports: [u16; 3] = [8780, 8765, 9333];
            while !s_bg.load(Ordering::Relaxed) {
                let mut live = u8::from(rustwin_vram::mei_bridge::is_mei_online());
                for p in ports {
                    let addr = SocketAddr::from(([127, 0, 0, 1], p));
                    if TcpStream::connect_timeout(&addr, Duration::from_millis(25)).is_ok() {
                        live += 1;
                    }
                }
                c_bg.store(live, Ordering::Relaxed);
                for _ in 0..20 {
                    if s_bg.load(Ordering::Relaxed) {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(500));
                }
            }
        });
    (count, stop)
}

/// Clean Core builds never spawn background loopback port probes.
#[cfg(not(feature = "ai-ecosystem"))]
pub fn spawn_ai_probe_thread() -> (Arc<AtomicU8>, Arc<AtomicBool>) {
    (Arc::new(AtomicU8::new(0)), Arc::new(AtomicBool::new(false)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rustwind_telemetry_and_smart_temp_cleanly() {
        let j = "{\n  \"mode\": \"compute\",\n  \"vram_used_mib\": 1180,\n  \"vram_total_mib\": 16050,\n  \"vram_pct\": 7,\n  \"c_free_gb\": 27.12\n}";
        assert_eq!(parse_json_str_field(j, "mode").as_deref(), Some("compute"));
        assert_eq!(parse_json_num_field(j, "vram_used_mib"), Some(1180.0));
        assert_eq!(parse_json_num_field(j, "c_free_gb"), Some(27.12));

        let smart = "Disk0 XPG GAMMIX S70Q [NVMe] FW=SN14436 Health=Healthy | Temp=48C (Max=90C) | Wear=0%";
        assert_eq!(parse_smart_temp(smart), Some(48));
        assert_eq!(parse_smart_temp("Disk1 USB | Temp=0C"), None);
    }

    #[test]
    fn win32_struct_sizes_match_win64() {
        assert_eq!(size_of::<MemoryStatusEx>(), 64);
        assert_eq!(size_of::<SystemTimeWin>(), 16);
    }

    #[test]
    fn format_clock_respects_ru_and_en_locale() {
        assert_eq!(format_clock_parts(9, 5, 21, 1, 12, true), "09:05 · Пн 21 дек");
        assert_eq!(format_clock_parts(9, 5, 21, 1, 12, false), "09:05 · Mon 21 Dec");
        assert_eq!(format_clock_parts(23, 59, 4, 0, 7, false), "23:59 · Sun 4 Jul");
        assert_eq!(format_clock_parts(23, 59, 4, 6, 1, true), "23:59 · Сб 4 янв");
    }

    #[test]
    fn parse_look_settings_enforces_classic_full_and_default_precedence() {
        // Default (unset look_mode): preserves existing Stage A hidden wings + enabled border
        let def = parse_look_settings("mode = \"workstation\"\n");
        assert_eq!(def.look_mode, LookMode::Default);
        assert!(!def.stage_a_floating_wings);
        assert!(def.active_border);

        // Unset look_mode still respects explicit legacy keys
        let legacy = parse_look_settings("stage_a_floating_wings = true\nactive_border = false\n");
        assert_eq!(legacy.look_mode, LookMode::Default);
        assert!(legacy.stage_a_floating_wings);
        assert!(!legacy.active_border);

        // Classic FORCES floating wings & active border OFF even if explicitly set true
        let classic = parse_look_settings(
            "mode = \"workstation\"\nlook_mode = \"classic\" # stock Win11\nstage_a_floating_wings = true\nactive_border = true\n",
        );
        assert_eq!(classic.look_mode, LookMode::Classic);
        assert!(!classic.stage_a_floating_wings);
        assert!(!classic.active_border);

        // Full enables floating wings & active border by default
        let full = parse_look_settings("mode = \"workstation\"\nlook_mode = \"full\"\n");
        assert_eq!(full.look_mode, LookMode::Full);
        assert!(full.stage_a_floating_wings);
        assert!(full.active_border);

        // Full respects explicit false overrides and ignores section keys
        let full_override = parse_look_settings(
            "look_mode = \"full\"\nactive_border = false\n[ai]\nlook_mode = \"classic\"\nstage_a_floating_wings = false\n",
        );
        assert_eq!(full_override.look_mode, LookMode::Full);
        assert!(full_override.stage_a_floating_wings);
        assert!(!full_override.active_border);

        // Hybrid enables floating wings & active border by default across all aliases
        for alias in ["hybrid", "windows-plus", "windows-visual", "win-native"] {
            let hyb = parse_look_settings(&format!("mode = \"workstation\"\nlook_mode = \"{alias}\"\n"));
            assert_eq!(hyb.look_mode, LookMode::Hybrid);
            assert!(hyb.stage_a_floating_wings);
            assert!(hyb.active_border);
        }
        assert_eq!(LookMode::Hybrid.as_str(), "hybrid");

        // Hybrid respects explicit false overrides
        let hyb_override = parse_look_settings(
            "look_mode = \"hybrid\"\nstage_a_floating_wings = false\nactive_border = false\n",
        );
        assert_eq!(hyb_override.look_mode, LookMode::Hybrid);
        assert!(!hyb_override.stage_a_floating_wings);
        assert!(!hyb_override.active_border);
    }
}
