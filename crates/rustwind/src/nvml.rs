//! Zero-subprocess dynamic NVIDIA NVML (`nvml.dll`) GPU telemetry reader.
//!
//! Security (Wave 4A P0-3): loads `nvml.dll` strictly via
//! `LoadLibraryExW("nvml.dll", 0, LOAD_LIBRARY_SEARCH_SYSTEM32)` — never trusts `%ProgramFiles%`
//! or any user-controllable environment variable (eliminating Medium->High IL DLL hijacking on
//! non-NVIDIA machines when `rustwind` runs elevated).
//!
//! Hardware note (Blackwell RTX 50-series fan guard): raw `nvmlDeviceGetFanSpeed` is intentionally
//! NOT queried or surfaced as an alarm because Blackwell firmware can report spurious 99% fan
//! telemetry during zero-RPM transitions.

use std::ffi::{OsStr, c_void};
use std::os::windows::ffi::OsStrExt;
use std::sync::OnceLock;

const NVML_TEMPERATURE_GPU: u32 = 0;
const NVML_CLOCK_GRAPHICS: u32 = 0;
const NVML_CLOCK_MEM: u32 = 2;
const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;

#[repr(C)]
#[derive(Default)]
struct NvmlUtilization {
    gpu: u32,
    memory: u32,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LoadLibraryExW(lpLibFileName: *const u16, hFile: isize, dwFlags: u32) -> isize;
    fn GetProcAddress(hModule: isize, lpProcName: *const i8) -> *const c_void;
}

type FnInit = unsafe extern "C" fn() -> i32;
type FnGetHandle = unsafe extern "C" fn(u32, *mut *mut c_void) -> i32;
type FnGetTemp = unsafe extern "C" fn(*mut c_void, u32, *mut u32) -> i32;
type FnGetUtil = unsafe extern "C" fn(*mut c_void, *mut NvmlUtilization) -> i32;
type FnGetPower = unsafe extern "C" fn(*mut c_void, *mut u32) -> i32;
type FnGetClock = unsafe extern "C" fn(*mut c_void, u32, *mut u32) -> i32;
type FnGetPState = unsafe extern "C" fn(*mut c_void, *mut u32) -> i32;

struct NvmlApi {
    device: usize, // *mut c_void stored as usize for Sync
    get_temp: FnGetTemp,
    get_util: FnGetUtil,
    get_power_usage: Option<FnGetPower>,
    get_power_limit: Option<FnGetPower>,
    get_clock_info: Option<FnGetClock>,
    get_pstate: Option<FnGetPState>,
}

static NVML: OnceLock<Option<NvmlApi>> = OnceLock::new();

fn init_nvml() -> Option<NvmlApi> {
    let dll: Vec<u16> = OsStr::new("nvml.dll").encode_wide().chain(Some(0)).collect();
    unsafe {
        let hmod = LoadLibraryExW(dll.as_ptr(), 0, LOAD_LIBRARY_SEARCH_SYSTEM32);
        if hmod == 0 {
            return None;
        }
        let p_init = GetProcAddress(hmod, c"nvmlInit_v2".as_ptr());
        let p_handle = GetProcAddress(hmod, c"nvmlDeviceGetHandleByIndex_v2".as_ptr());
        let p_temp = GetProcAddress(hmod, c"nvmlDeviceGetTemperature".as_ptr());
        let p_util = GetProcAddress(hmod, c"nvmlDeviceGetUtilizationRates".as_ptr());
        if p_init.is_null() || p_handle.is_null() || p_temp.is_null() || p_util.is_null() {
            return None;
        }
        let init: FnInit = std::mem::transmute(p_init);
        let get_handle: FnGetHandle = std::mem::transmute(p_handle);
        let get_temp: FnGetTemp = std::mem::transmute(p_temp);
        let get_util: FnGetUtil = std::mem::transmute(p_util);

        let p_power = GetProcAddress(hmod, c"nvmlDeviceGetPowerUsage".as_ptr());
        let p_limit = GetProcAddress(hmod, c"nvmlDeviceGetPowerManagementLimit".as_ptr());
        let p_clock = GetProcAddress(hmod, c"nvmlDeviceGetClockInfo".as_ptr());
        let p_pstate = GetProcAddress(hmod, c"nvmlDeviceGetPerformanceState".as_ptr());

        let get_power_usage: Option<FnGetPower> =
            (!p_power.is_null()).then(|| std::mem::transmute(p_power));
        let get_power_limit: Option<FnGetPower> =
            (!p_limit.is_null()).then(|| std::mem::transmute(p_limit));
        let get_clock_info: Option<FnGetClock> =
            (!p_clock.is_null()).then(|| std::mem::transmute(p_clock));
        let get_pstate: Option<FnGetPState> =
            (!p_pstate.is_null()).then(|| std::mem::transmute(p_pstate));

        if init() != 0 {
            return None;
        }
        let mut dev: *mut c_void = std::ptr::null_mut();
        if get_handle(0, &mut dev) != 0 || dev.is_null() {
            return None;
        }
        Some(NvmlApi {
            device: dev as usize,
            get_temp,
            get_util,
            get_power_usage,
            get_power_limit,
            get_clock_info,
            get_pstate,
        })
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct GpuThermals {
    pub temp_c: Option<u32>,
    pub util_pct: Option<u32>,
    pub power_w: Option<f32>,
    pub power_limit_w: Option<f32>,
    pub gfx_mhz: Option<u32>,
    pub mem_mhz: Option<u32>,
    pub pstate: Option<u32>,
}

impl GpuThermals {
    pub fn pstate_label(self) -> Option<String> {
        self.pstate.filter(|&p| p <= 12).map(|p| format!("P{p}"))
    }
}

pub fn query_gpu_thermals() -> GpuThermals {
    let Some(api) = NVML.get_or_init(init_nvml).as_ref() else {
        return GpuThermals::default();
    };
    unsafe {
        let dev = api.device as *mut c_void;
        let mut temp = 0u32;
        let temp_c = if (api.get_temp)(dev, NVML_TEMPERATURE_GPU, &mut temp) == 0 && temp < 140 {
            Some(temp)
        } else {
            None
        };
        let mut util = NvmlUtilization::default();
        let util_pct = if (api.get_util)(dev, &mut util) == 0 && util.gpu <= 100 {
            Some(util.gpu)
        } else {
            None
        };
        let power_w = api.get_power_usage.and_then(|f| {
            let mut mw = 0u32;
            (f(dev, &mut mw) == 0 && mw > 0 && mw < 2_000_000).then_some(mw as f32 / 1000.0)
        });
        let power_limit_w = api.get_power_limit.and_then(|f| {
            let mut mw = 0u32;
            (f(dev, &mut mw) == 0 && mw > 0 && mw < 2_000_000).then_some(mw as f32 / 1000.0)
        });
        let gfx_mhz = api.get_clock_info.and_then(|f| {
            let mut mhz = 0u32;
            (f(dev, NVML_CLOCK_GRAPHICS, &mut mhz) == 0 && mhz > 0 && mhz < 10_000).then_some(mhz)
        });
        let mem_mhz = api.get_clock_info.and_then(|f| {
            let mut mhz = 0u32;
            (f(dev, NVML_CLOCK_MEM, &mut mhz) == 0 && mhz > 0 && mhz < 50_000).then_some(mhz)
        });
        let pstate = api.get_pstate.and_then(|f| {
            let mut ps = 0u32;
            (f(dev, &mut ps) == 0 && ps <= 12).then_some(ps)
        });
        GpuThermals {
            temp_c,
            util_pct,
            power_w,
            power_limit_w,
            gfx_mhz,
            mem_mhz,
            pstate,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nvml_query_is_safe_and_returns_valid_bounds() {
        let t = query_gpu_thermals();
        if let Some(c) = t.temp_c {
            assert!(c > 10 && c < 130);
        }
        if let Some(u) = t.util_pct {
            assert!(u <= 100);
        }
        if let Some(w) = t.power_w {
            assert!(w > 0.0 && w < 2000.0);
        }
        if let Some(lim) = t.power_limit_w {
            assert!(lim > 0.0 && lim < 2000.0);
        }
        if let Some(g) = t.gfx_mhz {
            assert!(g > 0 && g < 10_000);
        }
        if let Some(m) = t.mem_mhz {
            assert!(m > 0 && m < 50_000);
        }
        if let Some(p) = t.pstate {
            assert!(p <= 12);
            assert_eq!(t.pstate_label(), Some(format!("P{p}")));
        }
    }
}
