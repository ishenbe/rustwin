//! `rustwin audio` & `rustwin brightness` — Pure-Rust Win32 WASAPI Master Volume + DDC/CI Hardware
//! Monitor Brightness control (zero external crates, zero subprocesses, <2 ms latency).

use std::ffi::c_void;
use std::mem::zeroed;

use crate::sys::json_escape;

// ---------------- WASAPI Core Audio COM (Master Volume & Mute) ----------------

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

// BCDE0395-E52F-467C-8E3D-C4579291692E
const CLSID_MM_DEVICE_ENUMERATOR: Guid = Guid {
    data1: 0xBCDE0395,
    data2: 0xE52F,
    data3: 0x467C,
    data4: [0x8E, 0x3D, 0xC4, 0x57, 0x92, 0x91, 0x69, 0x2E],
};

// A95664D2-9614-4F35-A746-DE8DB63617E6
const IID_IMM_DEVICE_ENUMERATOR: Guid = Guid {
    data1: 0xA95664D2,
    data2: 0x9614,
    data3: 0x4F35,
    data4: [0xA7, 0x46, 0xDE, 0x8D, 0xB6, 0x36, 0x17, 0xE6],
};

// 5CDF2C82-841E-4546-9722-0CF74078229A
const IID_I_AUDIO_ENDPOINT_VOLUME: Guid = Guid {
    data1: 0x5CDF2C82,
    data2: 0x841E,
    data3: 0x4546,
    data4: [0x97, 0x22, 0x0C, 0xF7, 0x40, 0x78, 0x22, 0x9A],
};

// 77AA99A0-1BD6-484F-8BC7-2C654C9A9B6F
const IID_I_AUDIO_SESSION_MANAGER2: Guid = Guid {
    data1: 0x77AA99A0,
    data2: 0x1BD6,
    data3: 0x484F,
    data4: [0x8B, 0xC7, 0x2C, 0x65, 0x4C, 0x9A, 0x9B, 0x6F],
};

// BFB7FF88-7239-4FC9-8FA2-07C950BE9C6D
const IID_I_AUDIO_SESSION_CONTROL2: Guid = Guid {
    data1: 0xBFB7FF88,
    data2: 0x7239,
    data3: 0x4FC9,
    data4: [0x8F, 0xA2, 0x07, 0xC9, 0x50, 0xBE, 0x9C, 0x6D],
};

// 87CE5498-68D6-44E5-9215-6DA47EF883D8
const IID_I_SIMPLE_AUDIO_VOLUME: Guid = Guid {
    data1: 0x87CE5498,
    data2: 0x68D6,
    data3: 0x44E5,
    data4: [0x92, 0x15, 0x6D, 0xA4, 0x7E, 0xF8, 0x83, 0xD8],
};

// 870AF99C-171D-4F9E-AF0D-E63DF40C2BC9 (CPolicyConfigClient)
const CLSID_POLICY_CONFIG_CLIENT: Guid = Guid {
    data1: 0x870AF99C,
    data2: 0x171D,
    data3: 0x4F9E,
    data4: [0xAF, 0x0D, 0xE6, 0x3D, 0xF4, 0x0C, 0x2B, 0xC9],
};

// F8679F50-850A-41CF-9C72-430F290290C8 (IPolicyConfig Win7/10/11, SetDefaultEndpoint = vtable slot 13)
const IID_I_POLICY_CONFIG: Guid = Guid {
    data1: 0xF8679F50,
    data2: 0x850A,
    data3: 0x41CF,
    data4: [0x9C, 0x72, 0x43, 0x0F, 0x29, 0x02, 0x90, 0xC8],
};

// 568B9108-44BF-40B4-9006-86AFE5B5A620 (IPolicyConfigVista fallback, SetDefaultEndpoint = vtable slot 12)
const IID_I_POLICY_CONFIG_VISTA: Guid = Guid {
    data1: 0x568B9108,
    data2: 0x44BF,
    data3: 0x40B4,
    data4: [0x90, 0x06, 0x86, 0xAF, 0xE5, 0xB5, 0xA6, 0x20],
};

// PKEY_Device_FriendlyName = {A45C254E-DF1C-4EFD-8020-67D146A850E0}, 14
const PKEY_DEVICE_FRIENDLY_NAME: PropertyKey = PropertyKey {
    fmtid: Guid {
        data1: 0xA45C254E,
        data2: 0xDF1C,
        data3: 0x4EFD,
        data4: [0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0],
    },
    pid: 14,
};

const DEVICE_STATE_ACTIVE: u32 = 0x0000_0001;
const STGM_READ: u32 = 0x0000_0000;
const VT_LPWSTR: u16 = 31;

#[repr(C)]
#[derive(Clone, Copy)]
struct PropertyKey {
    fmtid: Guid,
    pid: u32,
}

#[repr(C)]
struct PropVariant {
    vt: u16,
    w_reserved1: u16,
    w_reserved2: u16,
    w_reserved3: u16,
    data1: usize,
    data2: usize,
}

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

unsafe fn com_query_interface(obj: *mut c_void, riid: *const Guid) -> *mut c_void {
    if obj.is_null() {
        return std::ptr::null_mut();
    }
    unsafe {
        let vtbl = *(obj as *const *const *const c_void);
        let qi: unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32 =
            std::mem::transmute(*vtbl);
        let mut out: *mut c_void = std::ptr::null_mut();
        if qi(obj, riid, &mut out) >= 0 && !out.is_null() {
            out
        } else {
            std::ptr::null_mut()
        }
    }
}

/// Calls `IUnknown::Release` (vtable slot 2) on a non-null COM object pointer.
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
        // S_OK (0) or S_FALSE (1) require matching CoUninitialize; RPC_E_CHANGED_MODE (0x80010106) does not.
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

#[derive(Debug, Clone)]
pub struct AudioState {
    pub volume_pct: u32,
    pub muted: bool,
}

fn with_endpoint_volume_flow<T>(
    flow: u32,
    f: impl FnOnce(*mut c_void) -> Result<T, String>,
) -> Result<T, String> {
    let _com = ComGuard::init();
    unsafe {
        let mut enumerator: *mut c_void = std::ptr::null_mut();
        let hr = CoCreateInstance(
            &CLSID_MM_DEVICE_ENUMERATOR,
            std::ptr::null_mut(),
            CLSCTX_ALL,
            &IID_IMM_DEVICE_ENUMERATOR,
            &mut enumerator,
        );
        if hr < 0 || enumerator.is_null() {
            return Err(format!("CoCreateInstance(MMDeviceEnumerator) failed: 0x{:08X}", hr as u32));
        }

        // IMMDeviceEnumerator vtable: 0 QI, 1 AddRef, 2 Release, 3 EnumAudioEndpoints, 4 GetDefaultAudioEndpoint
        let enum_vtbl = *(enumerator as *const *const *const c_void);
        let get_default: unsafe extern "system" fn(*mut c_void, u32, u32, *mut *mut c_void) -> i32 =
            std::mem::transmute(*enum_vtbl.add(4));
        let mut device: *mut c_void = std::ptr::null_mut();
        let hr_dev = get_default(enumerator, flow, E_CONSOLE, &mut device);
        com_release(enumerator);
        if hr_dev < 0 || device.is_null() {
            return Err(format!("GetDefaultAudioEndpoint(flow={flow}) failed: 0x{:08X}", hr_dev as u32));
        }

        // IMMDevice vtable: 0 QI, 1 AddRef, 2 Release, 3 Activate
        let dev_vtbl = *(device as *const *const *const c_void);
        let activate: unsafe extern "system" fn(
            *mut c_void,
            *const Guid,
            u32,
            *mut c_void,
            *mut *mut c_void,
        ) -> i32 = std::mem::transmute(*dev_vtbl.add(3));
        let mut endpoint: *mut c_void = std::ptr::null_mut();
        let hr_act = activate(
            device,
            &IID_I_AUDIO_ENDPOINT_VOLUME,
            CLSCTX_ALL,
            std::ptr::null_mut(),
            &mut endpoint,
        );
        com_release(device);
        if hr_act < 0 || endpoint.is_null() {
            return Err(format!("IMMDevice::Activate(IAudioEndpointVolume) failed: 0x{:08X}", hr_act as u32));
        }

        let res = f(endpoint);
        com_release(endpoint);
        res
    }
}

fn with_endpoint_volume<T>(f: impl FnOnce(*mut c_void) -> Result<T, String>) -> Result<T, String> {
    with_endpoint_volume_flow(E_RENDER, f)
}

fn read_endpoint_state(ep: *mut c_void) -> Result<AudioState, String> {
    unsafe {
        let vtbl = *(ep as *const *const *const c_void);
        let get_scalar: unsafe extern "system" fn(*mut c_void, *mut f32) -> i32 =
            std::mem::transmute(*vtbl.add(9));
        let get_mute: unsafe extern "system" fn(*mut c_void, *mut i32) -> i32 =
            std::mem::transmute(*vtbl.add(15));
        let mut vol = 0.0f32;
        let mut mute = 0i32;
        let hr1 = get_scalar(ep, &mut vol);
        let hr2 = get_mute(ep, &mut mute);
        if hr1 < 0 || hr2 < 0 {
            return Err("failed to query endpoint volume/mute".into());
        }
        Ok(AudioState {
            volume_pct: (vol.clamp(0.0, 1.0) * 100.0).round() as u32,
            muted: mute != 0,
        })
    }
}

pub fn get_mic_state() -> Result<AudioState, String> {
    with_endpoint_volume_flow(E_CAPTURE, read_endpoint_state)
}

pub fn set_mic_volume(pct: u32) -> Result<AudioState, String> {
    let clamped = pct.min(100);
    let scalar = clamped as f32 / 100.0;
    with_endpoint_volume_flow(E_CAPTURE, |ep| unsafe {
        let vtbl = *(ep as *const *const *const c_void);
        let set_scalar: unsafe extern "system" fn(*mut c_void, f32, *const Guid) -> i32 =
            std::mem::transmute(*vtbl.add(7));
        let hr = set_scalar(ep, scalar, std::ptr::null());
        if hr < 0 {
            return Err(format!("SetMicVolumeScalar failed: 0x{:08X}", hr as u32));
        }
        read_endpoint_state(ep)
    })
}

pub fn set_mic_mute(muted: bool) -> Result<AudioState, String> {
    with_endpoint_volume_flow(E_CAPTURE, |ep| unsafe {
        let vtbl = *(ep as *const *const *const c_void);
        let set_mute: unsafe extern "system" fn(*mut c_void, i32, *const Guid) -> i32 =
            std::mem::transmute(*vtbl.add(14));
        let hr = set_mute(ep, i32::from(muted), std::ptr::null());
        if hr < 0 {
            return Err(format!("SetMicMute failed: 0x{:08X}", hr as u32));
        }
        read_endpoint_state(ep)
    })
}

pub fn toggle_mic_mute() -> Result<AudioState, String> {
    let cur = get_mic_state()?;
    set_mic_mute(!cur.muted)
}

pub fn get_audio_state() -> Result<AudioState, String> {
    with_endpoint_volume(|ep| unsafe {
        // IAudioEndpointVolume vtable slots:
        // 0..2 IUnknown, 3 Register, 4 Unregister, 5 GetChannelCount,
        // 6 SetMasterVolumeLevel, 7 SetMasterVolumeLevelScalar,
        // 8 GetMasterVolumeLevel, 9 GetMasterVolumeLevelScalar,
        // 10 SetChannelVolumeLevel, 11 SetChannelVolumeLevelScalar,
        // 12 GetChannelVolumeLevel, 13 GetChannelVolumeLevelScalar,
        // 14 SetMute, 15 GetMute
        let vtbl = *(ep as *const *const *const c_void);
        let get_scalar: unsafe extern "system" fn(*mut c_void, *mut f32) -> i32 =
            std::mem::transmute(*vtbl.add(9));
        let get_mute: unsafe extern "system" fn(*mut c_void, *mut i32) -> i32 =
            std::mem::transmute(*vtbl.add(15));
        let mut vol = 0.0f32;
        let mut mute = 0i32;
        let hr1 = get_scalar(ep, &mut vol);
        let hr2 = get_mute(ep, &mut mute);
        if hr1 < 0 || hr2 < 0 {
            return Err("failed to query master volume/mute".into());
        }
        Ok(AudioState {
            volume_pct: (vol.clamp(0.0, 1.0) * 100.0).round() as u32,
            muted: mute != 0,
        })
    })
}

pub fn set_master_volume(pct: u32) -> Result<AudioState, String> {
    let clamped = pct.min(100);
    let scalar = clamped as f32 / 100.0;
    with_endpoint_volume(|ep| unsafe {
        let vtbl = *(ep as *const *const *const c_void);
        let set_scalar: unsafe extern "system" fn(*mut c_void, f32, *const Guid) -> i32 =
            std::mem::transmute(*vtbl.add(7));
        let hr = set_scalar(ep, scalar, std::ptr::null());
        if hr < 0 {
            return Err(format!("SetMasterVolumeLevelScalar failed: 0x{:08X}", hr as u32));
        }
        Ok(())
    })?;
    get_audio_state()
}

pub fn set_master_mute(muted: bool) -> Result<AudioState, String> {
    with_endpoint_volume(|ep| unsafe {
        let vtbl = *(ep as *const *const *const c_void);
        let set_mute: unsafe extern "system" fn(*mut c_void, i32, *const Guid) -> i32 =
            std::mem::transmute(*vtbl.add(14));
        let hr = set_mute(ep, i32::from(muted), std::ptr::null());
        if hr < 0 {
            return Err(format!("SetMute failed: 0x{:08X}", hr as u32));
        }
        Ok(())
    })?;
    get_audio_state()
}

// ---------------- Per-App WASAPI Audio Session Mixer (`IAudioSessionManager2`) ----------------

#[derive(Debug, Clone)]
pub struct AudioSession {
    pub pid: u32,
    pub name: String,
    pub active: bool,
    pub is_system: bool,
    pub volume_pct: u32,
    pub muted: bool,
}

fn with_session_enumerator<T>(
    f: impl FnOnce(*mut c_void) -> Result<T, String>,
) -> Result<T, String> {
    let _com = ComGuard::init();
    unsafe {
        let mut enumerator: *mut c_void = std::ptr::null_mut();
        let hr = CoCreateInstance(
            &CLSID_MM_DEVICE_ENUMERATOR,
            std::ptr::null_mut(),
            CLSCTX_ALL,
            &IID_IMM_DEVICE_ENUMERATOR,
            &mut enumerator,
        );
        if hr < 0 || enumerator.is_null() {
            return Err(format!("MMDeviceEnumerator failed: 0x{:08X}", hr as u32));
        }
        let enum_vtbl = *(enumerator as *const *const *const c_void);
        let get_default: unsafe extern "system" fn(*mut c_void, u32, u32, *mut *mut c_void) -> i32 =
            std::mem::transmute(*enum_vtbl.add(4));
        let mut device: *mut c_void = std::ptr::null_mut();
        let hr_dev = get_default(enumerator, E_RENDER, E_CONSOLE, &mut device);
        com_release(enumerator);
        if hr_dev < 0 || device.is_null() {
            return Err(format!("GetDefaultAudioEndpoint failed: 0x{:08X}", hr_dev as u32));
        }
        let dev_vtbl = *(device as *const *const *const c_void);
        let activate: unsafe extern "system" fn(
            *mut c_void,
            *const Guid,
            u32,
            *mut c_void,
            *mut *mut c_void,
        ) -> i32 = std::mem::transmute(*dev_vtbl.add(3));
        let mut mgr2: *mut c_void = std::ptr::null_mut();
        let hr_act = activate(
            device,
            &IID_I_AUDIO_SESSION_MANAGER2,
            CLSCTX_ALL,
            std::ptr::null_mut(),
            &mut mgr2,
        );
        com_release(device);
        if hr_act < 0 || mgr2.is_null() {
            return Err(format!("Activate(IAudioSessionManager2) failed: 0x{:08X}", hr_act as u32));
        }
        // IAudioSessionManager2 vtable slot 5: GetSessionEnumerator
        let mgr_vtbl = *(mgr2 as *const *const *const c_void);
        let get_enum: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32 =
            std::mem::transmute(*mgr_vtbl.add(5));
        let mut ses_enum: *mut c_void = std::ptr::null_mut();
        let hr_e = get_enum(mgr2, &mut ses_enum);
        com_release(mgr2);
        if hr_e < 0 || ses_enum.is_null() {
            return Err(format!("GetSessionEnumerator failed: 0x{:08X}", hr_e as u32));
        }
        let res = f(ses_enum);
        com_release(ses_enum);
        res
    }
}

unsafe fn read_cotask_wide(ptr: *mut u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    unsafe {
        let mut len = 0usize;
        while len < 260 && *ptr.add(len) != 0 {
            len += 1;
        }
        let s = String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len));
        CoTaskMemFree(ptr.cast());
        s
    }
}

pub fn list_audio_sessions() -> Result<Vec<AudioSession>, String> {
    with_session_enumerator(|ses_enum| unsafe {
        let vtbl = *(ses_enum as *const *const *const c_void);
        let get_count: unsafe extern "system" fn(*mut c_void, *mut i32) -> i32 =
            std::mem::transmute(*vtbl.add(3));
        let get_session: unsafe extern "system" fn(*mut c_void, i32, *mut *mut c_void) -> i32 =
            std::mem::transmute(*vtbl.add(4));
        let mut count = 0i32;
        if get_count(ses_enum, &mut count) < 0 || count <= 0 {
            return Ok(Vec::new());
        }

        let proc_names = crate::taskmgr::process_name_map();
        let mut by_pid: std::collections::HashMap<u32, AudioSession> =
            std::collections::HashMap::new();
        for idx in 0..count.min(128) {
            let mut ctrl: *mut c_void = std::ptr::null_mut();
            if get_session(ses_enum, idx, &mut ctrl) < 0 || ctrl.is_null() {
                continue;
            }
            let c_vtbl = *(ctrl as *const *const *const c_void);
            let get_state: unsafe extern "system" fn(*mut c_void, *mut u32) -> i32 =
                std::mem::transmute(*c_vtbl.add(3));
            let get_disp: unsafe extern "system" fn(*mut c_void, *mut *mut u16) -> i32 =
                std::mem::transmute(*c_vtbl.add(4));
            let mut st = 0u32;
            let _ = get_state(ctrl, &mut st);
            if st == 2 {
                // Expired session
                com_release(ctrl);
                continue;
            }

            let ctrl2 = com_query_interface(ctrl, &IID_I_AUDIO_SESSION_CONTROL2);
            let simp = com_query_interface(ctrl, &IID_I_SIMPLE_AUDIO_VOLUME);
            if ctrl2.is_null() || simp.is_null() {
                com_release(ctrl2);
                com_release(simp);
                com_release(ctrl);
                continue;
            }

            let c2_vtbl = *(ctrl2 as *const *const *const c_void);
            let get_pid: unsafe extern "system" fn(*mut c_void, *mut u32) -> i32 =
                std::mem::transmute(*c2_vtbl.add(14));
            let is_sys_fn: unsafe extern "system" fn(*mut c_void) -> i32 =
                std::mem::transmute(*c2_vtbl.add(15));
            let mut pid = 0u32;
            let _ = get_pid(ctrl2, &mut pid);
            let is_system = is_sys_fn(ctrl2) == 0;

            let s_vtbl = *(simp as *const *const *const c_void);
            let get_vol: unsafe extern "system" fn(*mut c_void, *mut f32) -> i32 =
                std::mem::transmute(*s_vtbl.add(4));
            let get_mute: unsafe extern "system" fn(*mut c_void, *mut i32) -> i32 =
                std::mem::transmute(*s_vtbl.add(6));
            let mut vol = 1.0f32;
            let mut mute = 0i32;
            let _ = get_vol(simp, &mut vol);
            let _ = get_mute(simp, &mut mute);

            let mut disp_ptr: *mut u16 = std::ptr::null_mut();
            let disp_raw = if get_disp(ctrl, &mut disp_ptr) >= 0 {
                read_cotask_wide(disp_ptr)
            } else {
                String::new()
            };

            com_release(simp);
            com_release(ctrl2);
            com_release(ctrl);

            let key_pid = if is_system { 0 } else { pid };
            let name = if is_system {
                "Системные звуки".into()
            } else if let Some(proc_name) = proc_names.get(&pid) {
                proc_name.clone()
            } else if !disp_raw.trim().is_empty() && !disp_raw.starts_with('@') {
                disp_raw
            } else {
                format!("PID {pid}")
            };

            let active = st == 1;
            let entry = AudioSession {
                pid: key_pid,
                name,
                active,
                is_system,
                volume_pct: (vol.clamp(0.0, 1.0) * 100.0).round() as u32,
                muted: mute != 0,
            };
            by_pid
                .entry(key_pid)
                .and_modify(|e| {
                    e.active |= entry.active;
                    if entry.active {
                        e.volume_pct = entry.volume_pct;
                        e.muted = entry.muted;
                    }
                })
                .or_insert(entry);
        }

        let mut list: Vec<AudioSession> = by_pid.into_values().collect();
        list.sort_by(|a, b| {
            b.active
                .cmp(&a.active)
                .then_with(|| a.is_system.cmp(&b.is_system))
                .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
        });
        Ok(list)
    })
}

fn mutate_session_by_pid(
    target_pid: u32,
    vol_pct: Option<u32>,
    mute_state: Option<bool>,
) -> Result<usize, String> {
    with_session_enumerator(|ses_enum| unsafe {
        let vtbl = *(ses_enum as *const *const *const c_void);
        let get_count: unsafe extern "system" fn(*mut c_void, *mut i32) -> i32 =
            std::mem::transmute(*vtbl.add(3));
        let get_session: unsafe extern "system" fn(*mut c_void, i32, *mut *mut c_void) -> i32 =
            std::mem::transmute(*vtbl.add(4));
        let mut count = 0i32;
        if get_count(ses_enum, &mut count) < 0 || count <= 0 {
            return Ok(0);
        }
        let mut updated = 0usize;
        for idx in 0..count.min(128) {
            let mut ctrl: *mut c_void = std::ptr::null_mut();
            if get_session(ses_enum, idx, &mut ctrl) < 0 || ctrl.is_null() {
                continue;
            }
            let c_vtbl = *(ctrl as *const *const *const c_void);
            let get_state: unsafe extern "system" fn(*mut c_void, *mut u32) -> i32 =
                std::mem::transmute(*c_vtbl.add(3));
            let mut st = 0u32;
            if get_state(ctrl, &mut st) >= 0 && st == 2 {
                com_release(ctrl);
                continue;
            }
            let ctrl2 = com_query_interface(ctrl, &IID_I_AUDIO_SESSION_CONTROL2);
            let simp = com_query_interface(ctrl, &IID_I_SIMPLE_AUDIO_VOLUME);
            if !ctrl2.is_null() && !simp.is_null() {
                let c2_vtbl = *(ctrl2 as *const *const *const c_void);
                let get_pid: unsafe extern "system" fn(*mut c_void, *mut u32) -> i32 =
                    std::mem::transmute(*c2_vtbl.add(14));
                let is_sys_fn: unsafe extern "system" fn(*mut c_void) -> i32 =
                    std::mem::transmute(*c2_vtbl.add(15));
                let is_sys = is_sys_fn(ctrl2) == 0;
                let mut pid = 0u32;
                let pid_ok = is_sys || get_pid(ctrl2, &mut pid) >= 0;
                let eff_pid = if is_sys { 0 } else { pid };
                if pid_ok && eff_pid == target_pid {
                    let s_vtbl = *(simp as *const *const *const c_void);
                    let mut ok = true;
                    if let Some(pct) = vol_pct {
                        let set_vol: unsafe extern "system" fn(*mut c_void, f32, *const Guid) -> i32 =
                            std::mem::transmute(*s_vtbl.add(3));
                        ok &= set_vol(simp, pct.min(100) as f32 / 100.0, std::ptr::null()) >= 0;
                    }
                    if let Some(m) = mute_state {
                        let set_mute: unsafe extern "system" fn(*mut c_void, i32, *const Guid) -> i32 =
                            std::mem::transmute(*s_vtbl.add(5));
                        ok &= set_mute(simp, i32::from(m), std::ptr::null()) >= 0;
                    }
                    if ok {
                        updated += 1;
                    }
                }
            }
            com_release(simp);
            com_release(ctrl2);
            com_release(ctrl);
        }
        Ok(updated)
    })
}

pub fn set_session_volume(pid: u32, pct: u32) -> Result<usize, String> {
    mutate_session_by_pid(pid, Some(pct.min(100)), None)
}

pub fn set_session_mute(pid: u32, muted: bool) -> Result<usize, String> {
    mutate_session_by_pid(pid, None, Some(muted))
}

// ---------------- Audio Playback Output Device Enumerator & Switcher ----------------

#[derive(Debug, Clone)]
pub struct AudioOutputDevice {
    pub index: usize,
    pub id: String,
    pub name: String,
    pub is_default: bool,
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

unsafe fn read_device_id(dev: *mut c_void) -> String {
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

unsafe fn read_device_friendly_name(dev: *mut c_void) -> String {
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

fn list_audio_endpoints(flow: u32) -> Result<Vec<AudioOutputDevice>, String> {
    let _com = ComGuard::init();
    unsafe {
        let mut enumerator: *mut c_void = std::ptr::null_mut();
        let hr = CoCreateInstance(
            &CLSID_MM_DEVICE_ENUMERATOR,
            std::ptr::null_mut(),
            CLSCTX_ALL,
            &IID_IMM_DEVICE_ENUMERATOR,
            &mut enumerator,
        );
        if hr < 0 || enumerator.is_null() {
            return Err(format!("MMDeviceEnumerator failed: 0x{:08X}", hr as u32));
        }
        let enum_vtbl = *(enumerator as *const *const *const c_void);
        let get_default: unsafe extern "system" fn(*mut c_void, u32, u32, *mut *mut c_void) -> i32 =
            std::mem::transmute(*enum_vtbl.add(4));
        let mut def_dev: *mut c_void = std::ptr::null_mut();
        let def_id = if get_default(enumerator, flow, E_CONSOLE, &mut def_dev) >= 0 && !def_dev.is_null() {
            let id = read_device_id(def_dev);
            com_release(def_dev);
            id
        } else {
            String::new()
        };

        let enum_eps: unsafe extern "system" fn(*mut c_void, u32, u32, *mut *mut c_void) -> i32 =
            std::mem::transmute(*enum_vtbl.add(3));
        let mut coll: *mut c_void = std::ptr::null_mut();
        let hr_c = enum_eps(enumerator, flow, DEVICE_STATE_ACTIVE, &mut coll);
        com_release(enumerator);
        if hr_c < 0 || coll.is_null() {
            return Err(format!("EnumAudioEndpoints(flow={flow}) failed: 0x{:08X}", hr_c as u32));
        }

        let c_vtbl = *(coll as *const *const *const c_void);
        let get_cnt: unsafe extern "system" fn(*mut c_void, *mut u32) -> i32 =
            std::mem::transmute(*c_vtbl.add(3));
        let get_item: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> i32 =
            std::mem::transmute(*c_vtbl.add(4));
        let mut count = 0u32;
        if get_cnt(coll, &mut count) < 0 {
            com_release(coll);
            return Ok(Vec::new());
        }

        let mut out = Vec::new();
        for idx in 0..count.min(32) {
            let mut dev: *mut c_void = std::ptr::null_mut();
            if get_item(coll, idx, &mut dev) < 0 || dev.is_null() {
                continue;
            }
            let id = read_device_id(dev);
            let name = read_device_friendly_name(dev);
            com_release(dev);
            if !id.is_empty() {
                let is_default = !def_id.is_empty() && id.eq_ignore_ascii_case(&def_id);
                let label = if name.is_empty() { id.clone() } else { name };
                out.push(AudioOutputDevice {
                    index: out.len(),
                    id,
                    name: label,
                    is_default,
                });
            }
        }
        com_release(coll);
        Ok(out)
    }
}

pub fn list_audio_output_devices() -> Result<Vec<AudioOutputDevice>, String> {
    list_audio_endpoints(E_RENDER)
}

pub fn list_audio_input_devices() -> Result<Vec<AudioOutputDevice>, String> {
    list_audio_endpoints(E_CAPTURE)
}

pub fn set_default_audio_input_by_index(index: usize) -> Result<AudioOutputDevice, String> {
    let devs = list_audio_input_devices()?;
    let target = devs
        .into_iter()
        .find(|d| d.index == index)
        .ok_or_else(|| format!("audio input index {index} out of range"))?;
    set_default_audio_output_by_id(&target.id)?;
    Ok(target)
}

pub fn set_default_audio_output_by_id(device_id: &str) -> Result<(), String> {
    if device_id.is_empty() || device_id.contains('\0') {
        return Err("invalid audio endpoint id".into());
    }
    let wide: Vec<u16> = device_id.encode_utf16().chain(Some(0)).collect();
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
                return Err(format!("CPolicyConfigClient unavailable: 0x{:08X}", hr1 as u32));
            }
        };
        let vtbl = *(obj as *const *const *const c_void);
        let set_def: unsafe extern "system" fn(*mut c_void, *const u16, u32) -> i32 =
            std::mem::transmute(*vtbl.add(slot));
        let mut last_hr = 0i32;
        for role in 0u32..3u32 {
            let hr = set_def(obj, wide.as_ptr(), role);
            if hr < 0 {
                last_hr = hr;
            }
        }
        com_release(obj);
        if last_hr < 0 {
            return Err(format!("SetDefaultEndpoint failed: 0x{:08X}", last_hr as u32));
        }
        Ok(())
    }
}

pub fn set_default_audio_output_by_index(index: usize) -> Result<AudioOutputDevice, String> {
    let devs = list_audio_output_devices()?;
    let target = devs
        .into_iter()
        .find(|d| d.index == index)
        .ok_or_else(|| format!("audio output index {index} out of range"))?;
    set_default_audio_output_by_id(&target.id)?;
    Ok(target)
}

// ---------------- DDC/CI Hardware Monitor Brightness (`dxva2.dll`) ----------------

#[repr(C)]
#[derive(Clone, Copy)]
struct PhysicalMonitor {
    h_physical_monitor: isize,
    sz_description: [u16; 128],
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

#[repr(C)]
struct GammaRamp {
    r: [u16; 256],
    g: [u16; 256],
    b: [u16; 256],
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

#[derive(Debug, Clone)]
pub struct MonitorBrightness {
    pub index: usize,
    pub name: String,
    pub supported: bool,
    pub min: u32,
    pub current: u32,
    pub max: u32,
    pub pct: u32,
}

unsafe extern "system" fn enum_mon_cb(
    hmon: isize,
    _hdc: isize,
    _rect: *const c_void,
    lparam: isize,
) -> i32 {
    unsafe {
        let vec = &mut *(lparam as *mut Vec<isize>);
        vec.push(hmon);
    }
    1
}

fn enumerate_hmonitors() -> Vec<isize> {
    let mut mons = Vec::new();
    unsafe {
        let _ = EnumDisplayMonitors(0, std::ptr::null(), enum_mon_cb, (&mut mons as *mut Vec<isize>) as isize);
    }
    mons
}

fn describe_physical(m: &PhysicalMonitor) -> String {
    let end = m.sz_description.iter().position(|&c| c == 0).unwrap_or(m.sz_description.len());
    String::from_utf16_lossy(&m.sz_description[..end]).trim().to_string()
}

pub fn query_monitors_brightness() -> Vec<MonitorBrightness> {
    let mut out = Vec::new();
    let mut idx = 0usize;
    for hmon in enumerate_hmonitors() {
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
            let ok = unsafe { GetMonitorBrightness(pm.h_physical_monitor, &mut min, &mut cur, &mut max) } != 0;
            let pct = if ok && max > min {
                ((u64::from(cur.saturating_sub(min)) * 100) / u64::from(max - min)).min(100) as u32
            } else {
                0
            };
            let name = describe_physical(pm);
            out.push(MonitorBrightness {
                index: idx,
                name: if name.is_empty() { format!("Display #{idx}") } else { name },
                supported: ok,
                min,
                current: cur,
                max,
                pct,
            });
            idx += 1;
        }
        unsafe {
            let _ = DestroyPhysicalMonitors(count, arr.as_ptr());
        }
    }
    // Laptop internal panel fallback/companion via native `\\.\LCD` IOCTL (0 WMI overhead)
    if let Some(lcd_pct) = rustwin_vram::os_native::query_laptop_lcd_brightness() {
        out.push(MonitorBrightness {
            index: idx,
            name: "Internal Laptop Panel (LCD)".into(),
            supported: true,
            min: 0,
            current: lcd_pct,
            max: 100,
            pct: lcd_pct,
        });
    }
    out
}

pub fn set_all_monitors_brightness(pct: u32) -> Result<usize, String> {
    let clamped = pct.min(100);
    let mut updated = 0usize;
    for hmon in enumerate_hmonitors() {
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
                && max >= min
            {
                let target = min + ((u64::from(max - min) * u64::from(clamped)) / 100) as u32;
                if unsafe { SetMonitorBrightness(pm.h_physical_monitor, target) } != 0 {
                    updated += 1;
                }
            }
        }
        unsafe {
            let _ = DestroyPhysicalMonitors(count, arr.as_ptr());
        }
    }
    if rustwin_vram::os_native::set_laptop_lcd_brightness(clamped) {
        updated += 1;
    }
    if updated == 0 {
        return Err("no DDC/CI monitor or laptop LCD panel responded".into());
    }
    Ok(updated)
}

#[derive(Debug, Clone)]
pub struct NightLightState {
    pub enabled: bool,
    pub strength: u32,
    pub kelvin: u32,
    pub auto: bool,
    pub start_hour: u8,
    pub end_hour: u8,
    pub ui_theme: String,
    pub ui_font: String,
    pub bar_virtual_desktops: bool,
}

const VALID_THEMES: &[&str] = &[
    "system",
    "solar-forge",
    "nebula-glass",
    "orbital-cockpit",
    "luminous-studio",
    "daylight-studio",
];
const VALID_FONTS: &[&str] = &["unbounded", "exo2", "manrope", "geologica"];

pub fn is_valid_ui_theme(t: &str) -> bool {
    VALID_THEMES.contains(&t)
}

pub fn is_valid_ui_font(f: &str) -> bool {
    VALID_FONTS.contains(&f)
}

fn comfort_path() -> std::path::PathBuf {
    rustwin_vram::paths::data_dir().join("display-comfort.toml")
}

fn parse_comfort_toml(raw: &str) -> NightLightState {
    let mut enabled = false;
    let mut strength = 45u32;
    let mut auto = false;
    let mut start_hour = 21u8;
    let mut end_hour = 7u8;
    let mut ui_theme = "solar-forge".to_string();
    let mut ui_font = "unbounded".to_string();
    let mut bar_virtual_desktops = false;
    for line in raw.lines() {
        let t = line.split('#').next().unwrap_or("").trim();
        if let Some((k, v)) = t.split_once('=') {
            let key = k.trim();
            let val = v.trim().trim_matches('"');
            match key {
                "night_enabled" => enabled = val.eq_ignore_ascii_case("true"),
                "night_strength" => {
                    if let Ok(n) = val.parse::<u32>() {
                        strength = n.min(100);
                    }
                }
                "night_auto" => auto = val.eq_ignore_ascii_case("true"),
                "night_start_hour" => {
                    if let Ok(h) = val.parse::<u8>() {
                        start_hour = h.min(23);
                    }
                }
                "night_end_hour" => {
                    if let Ok(h) = val.parse::<u8>() {
                        end_hour = h.min(23);
                    }
                }
                "ui_theme" => {
                    let norm = val.to_ascii_lowercase();
                    if is_valid_ui_theme(&norm) {
                        ui_theme = norm;
                    }
                }
                "ui_font" => {
                    let norm = val.to_ascii_lowercase();
                    if is_valid_ui_font(&norm) {
                        ui_font = norm;
                    }
                }
                "bar_virtual_desktops" => {
                    bar_virtual_desktops = val.eq_ignore_ascii_case("true");
                }
                _ => {}
            }
        }
    }
    let kelvin = if enabled {
        rustwin_vram::paths::night_strength_to_kelvin(strength)
    } else {
        6500
    };
    NightLightState {
        enabled,
        strength,
        kelvin,
        auto,
        start_hour,
        end_hour,
        ui_theme,
        ui_font,
        bar_virtual_desktops,
    }
}

fn save_comfort_state_to_path(path: &std::path::Path, st: &NightLightState) -> Result<(), String> {
    if !rustwin_vram::paths::has_no_reparse_in_chain(path) {
        return Err(format!(
            "refusing to write display comfort config through reparse point: {}",
            path.display()
        ));
    }
    let dir = path
        .parent()
        .ok_or_else(|| format!("invalid display comfort path: {}", path.display()))?;
    std::fs::create_dir_all(dir)
        .map_err(|e| format!("failed creating config dir {}: {e}", dir.display()))?;
    let tmp = dir.join(format!("display-comfort.{}.tmp", std::process::id()));
    let body = format!(
        "# RustWin OS Display Comfort & Visual Theme State\nnight_enabled = {}\nnight_strength = {}\nnight_auto = {}\nnight_start_hour = {}\nnight_end_hour = {}\nui_theme = \"{}\"\nui_font = \"{}\"\nbar_virtual_desktops = {}\n",
        st.enabled,
        st.strength.min(100),
        st.auto,
        st.start_hour.min(23),
        st.end_hour.min(23),
        st.ui_theme,
        st.ui_font,
        st.bar_virtual_desktops
    );
    std::fs::write(&tmp, body)
        .map_err(|e| format!("failed writing temp comfort config {}: {e}", tmp.display()))?;
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("failed committing comfort config {}: {e}", path.display()));
    }
    Ok(())
}

fn save_comfort_state(st: &NightLightState) -> Result<(), String> {
    save_comfort_state_to_path(&comfort_path(), st)
}

fn format_gamma_ramp_error(hdr_active: bool) -> String {
    if hdr_active {
        "SetDeviceGammaRamp rejected: Windows HDR or Auto Color Management (ACM) is active and locks legacy hardware gamma LUTs. Disable HDR/ACM in Windows Display Settings or use Windows built-in Night Light.".into()
    } else {
        "SetDeviceGammaRamp rejected by display driver (check if Windows HDR, Auto Color Management (ACM), or ICC profile lock is active in Display Settings).".into()
    }
}

pub fn get_night_light() -> NightLightState {
    let raw = std::fs::read_to_string(comfort_path()).unwrap_or_default();
    parse_comfort_toml(&raw)
}

pub fn set_night_auto(
    auto: bool,
    start_hour: Option<u8>,
    end_hour: Option<u8>,
) -> Result<NightLightState, String> {
    let mut cur = get_night_light();
    cur.auto = auto;
    if let Some(s) = start_hour {
        cur.start_hour = s.min(23);
    }
    if let Some(e) = end_hour {
        cur.end_hour = e.min(23);
    }
    save_comfort_state(&cur)?;
    Ok(cur)
}

pub fn set_ui_theme(theme: &str, font: &str) -> Result<(String, String), String> {
    let t = theme.trim().to_ascii_lowercase();
    let f = font.trim().to_ascii_lowercase();
    if !is_valid_ui_theme(&t) {
        return Err(format!("unknown theme '{theme}' (valid: {})", VALID_THEMES.join(", ")));
    }
    if !is_valid_ui_font(&f) {
        return Err(format!("unknown font '{font}' (valid: {})", VALID_FONTS.join(", ")));
    }
    let mut cur = get_night_light();
    cur.ui_theme = t.clone();
    cur.ui_font = f.clone();
    save_comfort_state(&cur)?;
    Ok((t, f))
}

fn build_night_gamma_ramp(enabled: bool, strength: u32) -> GammaRamp {
    let s = if enabled { strength.min(100) as f64 / 100.0 } else { 0.0 };
    let mut ramp = GammaRamp {
        r: [0u16; 256],
        g: [0u16; 256],
        b: [0u16; 256],
    };
    for i in 0..256 {
        let base = (i as f64 / 255.0) * 65535.0;
        ramp.r[i] = base.round().clamp(0.0, 65535.0) as u16;
        ramp.g[i] = (base * (1.0 - 0.24 * s)).round().clamp(0.0, 65535.0) as u16;
        ramp.b[i] = (base * (1.0 - 0.46 * s)).round().clamp(0.0, 65535.0) as u16;
    }
    ramp
}

pub fn set_night_light(enabled: bool, strength: u32) -> Result<NightLightState, String> {
    let strength = strength.min(100);
    let prev = get_night_light();
    let (applied, _total) = rustwin_vram::os_native::apply_night_light_all_monitors(enabled, strength);
    let ok = if applied > 0 {
        true
    } else {
        let ramp = build_night_gamma_ramp(enabled, strength);
        unsafe {
            let hdc = GetDC(0);
            if hdc == 0 {
                false
            } else {
                let r = SetDeviceGammaRamp(hdc, &raw const ramp) != 0;
                let _ = ReleaseDC(0, hdc);
                r
            }
        }
    };
    if !ok {
        return Err(format_gamma_ramp_error(
            rustwin_vram::os_native::is_hdr_or_acm_active(),
        ));
    }
    let _ = rustwin_vram::journal::record_before_mutation(
        "night_light",
        "set_gamma",
        "display-comfort.toml",
        "BOOL:U32",
        &format!("{}:{}", prev.enabled, prev.strength),
        &format!("{enabled}:{strength}"),
    );
    let mut next = prev;
    next.enabled = enabled;
    next.strength = strength;
    next.kelvin = if enabled {
        rustwin_vram::paths::night_strength_to_kelvin(strength)
    } else {
        6500
    };
    save_comfort_state(&next)?;
    Ok(next)
}

pub fn run_night_cmd(args: &[String]) -> i32 {
    let cur = get_night_light();
    match args.first().map(String::as_str) {
        None | Some("status") => {
            println!(
                "=== RustWin Night Light (Hardware Gamma LUT) ===\n  Enabled:  {}\n  Strength: {}% ({}K)\n  Auto:     {} ({:02}:00 -> {:02}:00)\n  UI Theme: {} | Font: {}",
                if cur.enabled { "ON" } else { "OFF" },
                cur.strength,
                cur.kelvin,
                if cur.auto { "ON" } else { "OFF" },
                cur.start_hour,
                cur.end_hour,
                cur.ui_theme,
                cur.ui_font
            );
            0
        }
        Some("auto") => match args.get(1).map(String::as_str) {
            Some("on") => {
                let s = args.get(2).and_then(|v| v.parse::<u8>().ok());
                let e = args.get(3).and_then(|v| v.parse::<u8>().ok());
                match set_night_auto(true, s, e) {
                    Ok(n) => {
                        println!("OK: Auto Night Light ON ({:02}:00 -> {:02}:00)", n.start_hour, n.end_hour);
                        0
                    }
                    Err(err) => {
                        eprintln!("ERROR: {err}");
                        1
                    }
                }
            }
            Some("off") => match set_night_auto(false, None, None) {
                Ok(_) => {
                    println!("OK: Auto Night Light OFF");
                    0
                }
                Err(err) => {
                    eprintln!("ERROR: {err}");
                    1
                }
            },
            _ => {
                eprintln!("Usage: rustwin night auto <on|off> [start_hour] [end_hour]");
                2
            }
        },
        Some("on") => {
            let s = if cur.strength == 0 { 45 } else { cur.strength };
            match set_night_light(true, s) {
                Ok(n) => {
                    println!("OK: Night Light ON ({}% / {}K)", n.strength, n.kelvin);
                    0
                }
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    1
                }
            }
        }
        Some("up") | Some("warmer") => {
            let step = args.get(1).and_then(|v| v.parse::<u32>().ok()).unwrap_or(15);
            let base = if cur.enabled { cur.strength } else { 0 };
            let next = base.saturating_add(step).min(100);
            match set_night_light(true, next) {
                Ok(n) => {
                    println!("OK: Night Light ON ({}% / {}K)", n.strength, n.kelvin);
                    0
                }
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    1
                }
            }
        }
        Some("down") | Some("cooler") => {
            let step = args.get(1).and_then(|v| v.parse::<u32>().ok()).unwrap_or(15);
            let next = cur.strength.saturating_sub(step);
            match set_night_light(next > 0, next) {
                Ok(n) => {
                    println!("OK: Night Light {} ({}% / {}K)", if n.enabled { "ON" } else { "OFF" }, n.strength, n.kelvin);
                    0
                }
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    1
                }
            }
        }
        Some("toggle") => {
            let next = !cur.enabled;
            let s = if cur.strength == 0 { 45 } else { cur.strength };
            match set_night_light(next, s) {
                Ok(n) => {
                    println!(
                        "OK: Night Light {} ({}% / {}K)",
                        if n.enabled { "ON" } else { "OFF" },
                        n.strength,
                        n.kelvin
                    );
                    0
                }
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    1
                }
            }
        }
        Some("reapply") => {
            if cur.enabled {
                match set_night_light(true, cur.strength) {
                    Ok(_) => 0,
                    Err(_) => 1,
                }
            } else {
                0
            }
        }
        Some("off") => match set_night_light(false, cur.strength) {
            Ok(_) => {
                println!("OK: Night Light OFF (6500K daylight)");
                0
            }
            Err(e) => {
                eprintln!("ERROR: {e}");
                1
            }
        },
        Some(v) if v.parse::<u32>().is_ok() => {
            let s = v.parse::<u32>().unwrap_or(45).min(100);
            match set_night_light(s > 0, s) {
                Ok(n) => {
                    println!(
                        "OK: Night Light {} ({}% / {}K)",
                        if n.enabled { "ON" } else { "OFF" },
                        n.strength,
                        n.kelvin
                    );
                    0
                }
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    1
                }
            }
        }
        Some(other) => {
            eprintln!("Usage: rustwin night [status | on | off | auto on|off | <0..100>] (got '{other}')");
            2
        }
    }
}

pub fn hardware_json() -> String {
    let audio_j = match get_audio_state() {
        Ok(a) => format!("{{\"ok\":true,\"volume_pct\":{},\"muted\":{}}}", a.volume_pct, a.muted),
        Err(e) => format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(&e)),
    };
    let night = get_night_light();
    let hdr_active = rustwin_vram::os_native::is_hdr_or_acm_active();
    let night_j = format!(
        "{{\"enabled\":{},\"strength\":{},\"kelvin\":{},\"auto\":{},\"start_hour\":{},\"end_hour\":{},\"hdr_active\":{hdr_active}}}",
        night.enabled, night.strength, night.kelvin, night.auto, night.start_hour, night.end_hour
    );
    let ui_j = format!(
        "{{\"theme\":\"{}\",\"font\":\"{}\"}}",
        json_escape(&night.ui_theme),
        json_escape(&night.ui_font)
    );
    let devs: Vec<String> = list_audio_output_devices()
        .unwrap_or_default()
        .into_iter()
        .map(|d| {
            format!(
                "{{\"index\":{},\"id\":\"{}\",\"name\":\"{}\",\"is_default\":{}}}",
                d.index,
                json_escape(&d.id),
                json_escape(&d.name),
                d.is_default
            )
        })
        .collect();
    let mons: Vec<String> = query_monitors_brightness()
        .into_iter()
        .map(|m| {
            format!(
                "{{\"index\":{},\"name\":\"{}\",\"supported\":{},\"pct\":{},\"current\":{},\"min\":{},\"max\":{}}}",
                m.index,
                json_escape(&m.name),
                m.supported,
                m.pct,
                m.current,
                m.min,
                m.max
            )
        })
        .collect();
    format!(
        "{{\"audio\":{audio_j},\"night\":{night_j},\"ui\":{ui_j},\"devices\":[{}],\"monitors\":[{}]}}",
        devs.join(","),
        mons.join(",")
    )
}

pub fn write_osd_trigger(title: &str, value: &str, pct: u32, tone: &str) {
    // Primary path: real local-only Named-Pipe IPC FIFO ring queue in `rustwind` (zero lost events!)
    if rustwin_vram::ipc::push_osd_via_ipc(title, value, pct, tone) {
        return;
    }
    let dir = rustwin_vram::paths::data_dir();
    let _ = std::fs::create_dir_all(&dir);
    let clean = |s: &str| s.replace(['\t', '\r', '\n'], " ");
    let line = format!("{}\t{}\t{}\t{}\n", clean(title), clean(value), pct.min(100), clean(tone));
    let dst = dir.join("osd-trigger.tsv");
    let tmp = dir.join(format!("osd-trigger.{}.tmp", std::process::id()));
    if std::fs::write(&tmp, line).is_ok() && std::fs::rename(&tmp, &dst).is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
}

pub fn run_audio_cmd(args: &[String]) -> i32 {
    match args.first().map(String::as_str) {
        None | Some("status") => match get_audio_state() {
            Ok(a) => {
                println!(
                    "=== RustWin Master Audio (WASAPI) ===\n  Volume: {}%\n  Mute:   {}",
                    a.volume_pct,
                    if a.muted { "MUTED" } else { "LIVE" }
                );
                0
            }
            Err(e) => {
                eprintln!("ERROR: {e}");
                1
            }
        },
        Some("vol") | Some("set") => match args.get(1).and_then(|s| s.parse::<u32>().ok()) {
            Some(v) => match set_master_volume(v) {
                Ok(a) => {
                    println!("OK: master volume set to {}% (mute={})", a.volume_pct, a.muted);
                    0
                }
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    1
                }
            },
            None => {
                eprintln!("Usage: rustwin audio vol <0..100>");
                2
            }
        },
        Some("up") | Some("down") => {
            let is_up = args.first().map(String::as_str) == Some("up");
            let step = args.get(1).and_then(|s| s.parse::<u32>().ok()).unwrap_or(15);
            match get_audio_state().and_then(|a| {
                let next = if is_up {
                    a.volume_pct.saturating_add(step).min(100)
                } else {
                    a.volume_pct.saturating_sub(step)
                };
                set_master_volume(next)
            }) {
                Ok(a) => {
                    println!("OK: master volume set to {}% (mute={})", a.volume_pct, a.muted);
                    0
                }
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    1
                }
            }
        }
        Some("mute") => match set_master_mute(true) {
            Ok(_) => {
                println!("OK: audio muted");
                0
            }
            Err(e) => {
                eprintln!("ERROR: {e}");
                1
            }
        },
        Some("unmute") => match set_master_mute(false) {
            Ok(a) => {
                println!("OK: audio unmuted ({}%)", a.volume_pct);
                0
            }
            Err(e) => {
                eprintln!("ERROR: {e}");
                1
            }
        },
        Some("toggle") => match get_audio_state().and_then(|a| set_master_mute(!a.muted)) {
            Ok(a) => {
                println!(
                    "OK: audio {} ({}%)",
                    if a.muted { "muted" } else { "unmuted" },
                    a.volume_pct
                );
                0
            }
            Err(e) => {
                eprintln!("ERROR: {e}");
                1
            }
        },
        Some("mic") => match args.get(1).map(String::as_str) {
            None | Some("status") => match get_mic_state() {
                Ok(m) => {
                    println!(
                        "=== RustWin Microphone (WASAPI eCapture) ===\n  Gain: {}%\n  Mute: {}",
                        m.volume_pct,
                        if m.muted { "MUTED" } else { "LIVE" }
                    );
                    0
                }
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    1
                }
            },
            Some("toggle") => match toggle_mic_mute() {
                Ok(m) => {
                    let lbl = if m.muted { "ВЫКЛЮЧЕН" } else { "ВКЛЮЧЁН" };
                    write_osd_trigger("МИКРОФОН", lbl, if m.muted { 0 } else { m.volume_pct }, if m.muted { "coral" } else { "green" });
                    println!("OK: microphone {} ({}%)", if m.muted { "MUTED" } else { "LIVE" }, m.volume_pct);
                    0
                }
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    1
                }
            },
            Some("mute") => match set_mic_mute(true) {
                Ok(_) => {
                    write_osd_trigger("МИКРОФОН", "ВЫКЛЮЧЕН", 0, "coral");
                    println!("OK: microphone muted");
                    0
                }
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    1
                }
            },
            Some("unmute") => match set_mic_mute(false) {
                Ok(m) => {
                    write_osd_trigger("МИКРОФОН", "ВКЛЮЧЁН", m.volume_pct, "green");
                    println!("OK: microphone unmuted ({}%)", m.volume_pct);
                    0
                }
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    1
                }
            },
            Some("vol") | Some("set") => match args.get(2).and_then(|s| s.parse::<u32>().ok()) {
                Some(v) => match set_mic_volume(v) {
                    Ok(m) => {
                        println!("OK: microphone gain set to {}% (mute={})", m.volume_pct, m.muted);
                        0
                    }
                    Err(e) => {
                        eprintln!("ERROR: {e}");
                        1
                    }
                },
                None => {
                    eprintln!("Usage: rustwin audio mic vol <0..100>");
                    2
                }
            },
            Some("devices") => match list_audio_input_devices() {
                Ok(list) => {
                    println!("=== RustWin Microphones ({}) ===", list.len());
                    for d in list {
                        println!("  [{}]{} {}", d.index, if d.is_default { " *" } else { "  " }, d.name);
                    }
                    0
                }
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    1
                }
            },
            Some("input") => match args.get(2).and_then(|s| s.parse::<usize>().ok()) {
                Some(idx) => match set_default_audio_input_by_index(idx) {
                    Ok(dev) => {
                        write_osd_trigger("МИКРОФОН", &dev.name, 100, "cyan");
                        println!("OK: Default microphone -> [{}] {}", dev.index, dev.name);
                        0
                    }
                    Err(e) => {
                        eprintln!("ERROR: {e}");
                        1
                    }
                },
                None => {
                    eprintln!("Usage: rustwin audio mic input <index>");
                    2
                }
            },
            _ => {
                eprintln!("Usage: rustwin audio mic [status|toggle|mute|unmute|vol <0..100>|devices|input <idx>]");
                2
            }
        },
        Some("devices") => match list_audio_output_devices() {
            Ok(list) => {
                println!("=== RustWin Audio Output Devices ({}) ===", list.len());
                for d in list {
                    println!(
                        "  [{}]{} {}",
                        d.index,
                        if d.is_default { " *" } else { "  " },
                        d.name
                    );
                }
                println!("\nTip: `rustwin audio output <index>` to switch default output");
                0
            }
            Err(e) => {
                eprintln!("ERROR: {e}");
                1
            }
        },
        Some("output") => match args.get(1).and_then(|s| s.parse::<usize>().ok()) {
            Some(idx) => match set_default_audio_output_by_index(idx) {
                Ok(dev) => {
                    println!("OK: Switched default audio output -> [{}] {}", dev.index, dev.name);
                    0
                }
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    1
                }
            },
            None => {
                eprintln!("Usage: rustwin audio output <index>");
                2
            }
        },
        Some("mixer") => match list_audio_sessions() {
            Ok(list) => {
                println!("=== RustWin Per-App WASAPI Audio Mixer ({} sessions) ===", list.len());
                println!("{:<7} {:<26} {:<8} {:<6} STATE", "PID", "APPLICATION", "VOL", "MUTE");
                println!("{}", "-".repeat(60));
                for s in list {
                    println!(
                        "{:<7} {:<26} {:>3}%     {:<6} {}",
                        s.pid,
                        s.name,
                        s.volume_pct,
                        if s.muted { "MUTED" } else { "on" },
                        if s.active { "ACTIVE" } else { "idle" }
                    );
                }
                println!("\nTip: `rustwin audio app <pid> vol <0..100>` | `rustwin audio app <pid> mute|unmute`");
                0
            }
            Err(e) => {
                eprintln!("ERROR: {e}");
                1
            }
        },
        Some("app") => {
            let pid = args.get(1).and_then(|s| s.parse::<u32>().ok());
            let act = args.get(2).map(String::as_str);
            match (pid, act) {
                (Some(p), Some("vol")) => match args.get(3).and_then(|s| s.parse::<u32>().ok()) {
                    Some(v) => match set_session_volume(p, v) {
                        Ok(n) if n > 0 => {
                            println!("OK: set PID {p} audio volume to {}% ({n} stream(s))", v.min(100));
                            0
                        }
                        Ok(_) => {
                            eprintln!("ERROR: no active audio session for PID {p}");
                            1
                        }
                        Err(e) => {
                            eprintln!("ERROR: {e}");
                            1
                        }
                    },
                    None => {
                        eprintln!("Usage: rustwin audio app <pid> vol <0..100>");
                        2
                    }
                },
                (Some(p), Some("mute" | "unmute")) => {
                    let m = act == Some("mute");
                    match set_session_mute(p, m) {
                        Ok(n) if n > 0 => {
                            println!("OK: PID {p} {} ({n} stream(s))", if m { "muted" } else { "unmuted" });
                            0
                        }
                        Ok(_) => {
                            eprintln!("ERROR: no active audio session for PID {p}");
                            1
                        }
                        Err(e) => {
                            eprintln!("ERROR: {e}");
                            1
                        }
                    }
                }
                _ => {
                    eprintln!("Usage: rustwin audio app <pid> <vol 0..100 | mute | unmute>");
                    2
                }
            }
        }
        Some(other) => {
            eprintln!("Usage: rustwin audio [status | mixer | vol <0..100> | mute | unmute | app <pid> ...] (got '{other}')");
            2
        }
    }
}

pub fn run_brightness_cmd(args: &[String]) -> i32 {
    match args.first().map(String::as_str) {
        None | Some("status") => {
            let mons = query_monitors_brightness();
            println!("=== RustWin Hardware Monitor Brightness (DDC/CI) ===");
            if mons.is_empty() {
                println!("  No physical monitors detected.");
            }
            for m in mons {
                if m.supported {
                    println!("  [{}] {}: {}% ({} / {}..{})", m.index, m.name, m.pct, m.current, m.min, m.max);
                } else {
                    println!("  [{}] {}: DDC/CI unavailable or disabled in monitor OSD", m.index, m.name);
                }
            }
            0
        }
        Some("up") | Some("down") => {
            let is_up = args.first().map(String::as_str) == Some("up");
            let step = args.get(1).and_then(|s| s.parse::<u32>().ok()).unwrap_or(15);
            let cur = query_monitors_brightness()
                .into_iter()
                .find(|m| m.supported)
                .map_or(50, |m| m.pct);
            let next = if is_up {
                cur.saturating_add(step).min(100)
            } else {
                cur.saturating_sub(step)
            };
            match set_all_monitors_brightness(next) {
                Ok(n) => {
                    println!("OK: set DDC/CI brightness to {next}% on {n} monitor(s)");
                    0
                }
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    1
                }
            }
        }
        Some("set") => match args.get(1).and_then(|s| s.parse::<u32>().ok()) {
            Some(pct) => match set_all_monitors_brightness(pct) {
                Ok(n) => {
                    println!("OK: set DDC/CI brightness to {}% on {n} monitor(s)", pct.min(100));
                    0
                }
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    1
                }
            },
            None => {
                eprintln!("Usage: rustwin brightness set <0..100>");
                2
            }
        },
        Some(val) if val.parse::<u32>().is_ok() => {
            let pct = val.parse::<u32>().unwrap_or(50);
            match set_all_monitors_brightness(pct) {
                Ok(n) => {
                    println!("OK: set DDC/CI brightness to {}% on {n} monitor(s)", pct.min(100));
                    0
                }
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    1
                }
            }
        }
        Some(other) => {
            eprintln!("Usage: rustwin brightness [status | set <0..100>] (got '{other}')");
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wasapi_and_dxva2_live_queries_do_not_panic() {
        let _ = get_audio_state();
        let _ = list_audio_sessions();
        let _ = list_audio_output_devices();
        let _ = query_monitors_brightness();
        assert_eq!(std::mem::size_of::<PhysicalMonitor>(), 264);
        assert_eq!(std::mem::size_of::<PropertyKey>(), 20);
        assert_eq!(std::mem::size_of::<PropVariant>(), 24);
    }

    #[test]
    fn parses_comfort_schedule_and_ui_theme_tokens() {
        let raw = "night_enabled = true\nnight_strength = 60\nnight_auto = true\nnight_start_hour = 22\nnight_end_hour = 6\nui_theme = \"nebula-glass\"\nui_font = \"exo2\"\n";
        let st = parse_comfort_toml(raw);
        assert!(st.enabled);
        assert_eq!(st.strength, 60);
        assert!(st.auto);
        assert_eq!(st.start_hour, 22);
        assert_eq!(st.end_hour, 6);
        assert_eq!(st.ui_theme, "nebula-glass");
        assert_eq!(st.ui_font, "exo2");

        let bad = parse_comfort_toml("ui_theme = \"hack\"\nui_font = \"bad\"\n");
        assert_eq!(bad.ui_theme, "solar-forge");
        assert_eq!(bad.ui_font, "unbounded");

        let light = parse_comfort_toml("ui_theme = \"daylight-studio\"\nui_font = \"manrope\"\n");
        assert!(is_valid_ui_theme("daylight-studio"));
        assert_eq!(light.ui_theme, "daylight-studio");
        assert_eq!(light.ui_font, "manrope");

        // Regression: "system" theme must be accepted and persist cleanly without reverting to solar-forge
        assert!(is_valid_ui_theme("system"));
        let sys = parse_comfort_toml("ui_theme = \"system\"\nui_font = \"geologica\"\n");
        assert_eq!(sys.ui_theme, "system");
        assert_eq!(sys.ui_font, "geologica");
    }

    #[test]
    fn gamma_ramp_error_mentions_hdr_and_acm_and_save_propagates_io_errors() {
        let hdr_err = format_gamma_ramp_error(true);
        assert!(hdr_err.contains("HDR") && hdr_err.contains("ACM"));
        let sdr_err = format_gamma_ramp_error(false);
        assert!(sdr_err.contains("HDR") && sdr_err.contains("ACM"));

        let st = parse_comfort_toml("ui_theme = \"system\"\n");
        // Invalid path with illegal Windows filename characters must return Err (never silently swallowed)
        let bad_path = std::path::Path::new(r"C:\bad?invalid*dir\display-comfort.toml");
        assert!(save_comfort_state_to_path(bad_path, &st).is_err());

        // Valid temp path persists "system" and `bar_virtual_desktops = true` cleanly and roundtrips
        let st_vdesk = parse_comfort_toml("ui_theme = \"system\"\nbar_virtual_desktops = true\n");
        assert!(st_vdesk.bar_virtual_desktops);
        let dir = std::env::temp_dir().join(format!(
            "rustwin-comfort-save-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let ok_path = dir.join("display-comfort.toml");
        save_comfort_state_to_path(&ok_path, &st_vdesk).expect("save succeeds");
        let body = std::fs::read_to_string(&ok_path).unwrap();
        assert!(body.contains("bar_virtual_desktops = true"));
        let reloaded = parse_comfort_toml(&body);
        assert_eq!(reloaded.ui_theme, "system");
        assert!(reloaded.bar_virtual_desktops);
        // Default when omitted must stay false
        assert!(!parse_comfort_toml("ui_theme = \"solar-forge\"\n").bar_virtual_desktops);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn night_gamma_ramp_stays_within_win32_icm_deviation_limit() {
        for strength in [0u32, 35, 50, 100] {
            let ramp = build_night_gamma_ramp(true, strength);
            for i in 0..256 {
                let ident = (i as i32) * 256;
                assert!((i32::from(ramp.r[i]) - ident).abs() < 32768);
                assert!((i32::from(ramp.g[i]) - ident).abs() < 32768);
                assert!((i32::from(ramp.b[i]) - ident).abs() < 32768);
            }
        }
    }
}
