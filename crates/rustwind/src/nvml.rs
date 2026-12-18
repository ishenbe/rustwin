//! Zero-subprocess dynamic NVIDIA NVML (`nvml.dll`) GPU temperature & utilization reader.
//!
//! Security (Wave 4A P0-3): loads `nvml.dll` strictly via
//! `LoadLibraryExW("nvml.dll", 0, LOAD_LIBRARY_SEARCH_SYSTEM32)` — never trusts `%ProgramFiles%`
//! or any user-controllable environment variable (eliminating Medium->High IL DLL hijacking on
//! non-NVIDIA machines when `rustwind` runs elevated).

use std::ffi::{OsStr, c_void};
use std::os::windows::ffi::OsStrExt;
use std::sync::OnceLock;

const NVML_TEMPERATURE_GPU: u32 = 0;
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

struct NvmlApi {
    device: usize, // *mut c_void stored as usize for Sync
    get_temp: FnGetTemp,
    get_util: FnGetUtil,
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
        })
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct GpuThermals {
    pub temp_c: Option<u32>,
    pub util_pct: Option<u32>,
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
        GpuThermals { temp_c, util_pct }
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
    }
}
