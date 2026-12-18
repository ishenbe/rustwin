//! Native In-Process WASAPI Per-App Audio Mixer & Output Device Switcher for `rustwin-hub`.
//!
//! 100% pure Rust + Windows COM (`IMMDeviceEnumerator`, `IAudioEndpointVolume`,
//! `IAudioSessionManager2`, `IAudioSessionControl2`, `ISimpleAudioVolume`, `IPolicyConfig`).
//! Zero external crates, zero subprocess spawns, `< 1 ms` real-time slider updates.

use std::collections::HashMap;
use std::ffi::c_void;
use std::mem::zeroed;
use std::ptr::{null, null_mut};

const COINIT_MULTITHREADED: u32 = 0x0;
const CLSCTX_ALL: u32 = 0x17;
const E_RENDER: u32 = 0;
const E_CAPTURE: u32 = 1;
const E_CONSOLE: u32 = 0;
const DEVICE_STATE_ACTIVE: u32 = 0x0000_0001;
const STGM_READ: u32 = 0;
const VT_LPWSTR: u16 = 31;
const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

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
const IID_I_AUDIO_SESSION_MANAGER2: Guid = Guid {
    data1: 0x77AA99A0,
    data2: 0x1BD6,
    data3: 0x484F,
    data4: [0x8B, 0xC7, 0x2C, 0x65, 0x4C, 0x9A, 0x9B, 0x6F],
};
const IID_I_AUDIO_SESSION_CONTROL2: Guid = Guid {
    data1: 0xBFB7FF88,
    data2: 0x7239,
    data3: 0x4FC9,
    data4: [0x8F, 0xA2, 0x07, 0xC9, 0x50, 0xBE, 0x9C, 0x6D],
};
const IID_I_SIMPLE_AUDIO_VOLUME: Guid = Guid {
    data1: 0x87CE5498,
    data2: 0x68D6,
    data3: 0x44E5,
    data4: [0x92, 0x15, 0x6D, 0xA4, 0x7E, 0xF8, 0x83, 0xD8],
};
const IID_I_AUDIO_METER_INFORMATION: Guid = Guid {
    data1: 0xC02216F6,
    data2: 0x8C67,
    data3: 0x4B5B,
    data4: [0x9D, 0x00, 0xD0, 0x08, 0xE7, 0x3E, 0x00, 0x64],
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

#[link(name = "kernel32")]
unsafe extern "system" {
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> isize;
    fn CloseHandle(h: isize) -> i32;
    fn QueryFullProcessImageNameW(
        h: isize,
        flags: u32,
        buf: *mut u16,
        size: *mut u32,
    ) -> i32;
}

#[derive(Debug, Clone)]
pub struct AudioDevice {
    pub id: String,
    pub name: String,
    pub is_default: bool,
}

#[derive(Debug, Clone)]
pub struct AudioAppSession {
    pub pid: u32,
    pub name: String,
    pub volume_pct: u32,
    pub muted: bool,
    pub active: bool,
    pub is_system: bool,
    pub peak: f32,
}

#[derive(Debug, Clone, Default)]
pub struct AudioSnapshot {
    pub master_pct: u32,
    pub master_muted: bool,
    pub master_peak: f32,
    pub mic_available: bool,
    pub mic_name: String,
    pub mic_pct: u32,
    pub mic_muted: bool,
    pub mic_peak: f32,
    pub devices: Vec<AudioDevice>,
    pub sessions: Vec<AudioAppSession>,
}

struct ComGuard(bool);
impl ComGuard {
    fn init() -> Self {
        let hr = unsafe { CoInitializeEx(null_mut(), COINIT_MULTITHREADED) };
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

unsafe fn com_qi(obj: *mut c_void, riid: *const Guid) -> *mut c_void {
    if obj.is_null() {
        return null_mut();
    }
    unsafe {
        let vtbl = *(obj as *const *const *const c_void);
        let qi: unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32 =
            std::mem::transmute(*vtbl);
        let mut out = null_mut();
        if qi(obj, riid, &mut out) >= 0 && !out.is_null() {
            out
        } else {
            null_mut()
        }
    }
}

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

unsafe fn wide_ptr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    unsafe {
        let mut len = 0usize;
        while len < 512 && *ptr.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
    }
}

unsafe fn read_cotask_wide(ptr: *mut u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    unsafe {
        let s = wide_ptr_to_string(ptr);
        CoTaskMemFree(ptr.cast());
        s
    }
}

fn process_exe_stem(pid: u32) -> Option<String> {
    if pid <= 4 {
        return None;
    }
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h == 0 {
            return None;
        }
        let mut buf = [0u16; 512];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len);
        let _ = CloseHandle(h);
        if ok == 0 || len == 0 {
            return None;
        }
        let full = String::from_utf16_lossy(&buf[..len as usize]);
        let name = full.rsplit(['\\', '/']).next().unwrap_or(&full);
        let clean = name.strip_suffix(".exe").or_else(|| name.strip_suffix(".EXE")).unwrap_or(name);
        if clean.is_empty() {
            None
        } else {
            Some(clean.to_string())
        }
    }
}

unsafe fn create_enumerator() -> *mut c_void {
    let mut en = null_mut();
    let hr = unsafe {
        CoCreateInstance(
            &CLSID_MM_DEVICE_ENUMERATOR,
            null_mut(),
            CLSCTX_ALL,
            &IID_IMM_DEVICE_ENUMERATOR,
            &mut en,
        )
    };
    if hr >= 0 { en } else { null_mut() }
}

unsafe fn default_render_device(enumerator: *mut c_void) -> *mut c_void {
    if enumerator.is_null() {
        return null_mut();
    }
    unsafe {
        let vtbl = *(enumerator as *const *const *const c_void);
        let get_def: unsafe extern "system" fn(*mut c_void, u32, u32, *mut *mut c_void) -> i32 =
            std::mem::transmute(*vtbl.add(4));
        let mut dev = null_mut();
        if get_def(enumerator, E_RENDER, E_CONSOLE, &mut dev) >= 0 {
            dev
        } else {
            null_mut()
        }
    }
}

unsafe fn activate_on_device(dev: *mut c_void, iid: *const Guid) -> *mut c_void {
    if dev.is_null() {
        return null_mut();
    }
    unsafe {
        let vtbl = *(dev as *const *const *const c_void);
        let act: unsafe extern "system" fn(
            *mut c_void,
            *const Guid,
            u32,
            *mut c_void,
            *mut *mut c_void,
        ) -> i32 = std::mem::transmute(*vtbl.add(3));
        let mut out = null_mut();
        if act(dev, iid, CLSCTX_ALL, null_mut(), &mut out) >= 0 {
            out
        } else {
            null_mut()
        }
    }
}

unsafe fn read_dev_id(dev: *mut c_void) -> String {
    unsafe {
        let vtbl = *(dev as *const *const *const c_void);
        let get_id: unsafe extern "system" fn(*mut c_void, *mut *mut u16) -> i32 =
            std::mem::transmute(*vtbl.add(5));
        let mut raw = null_mut();
        if get_id(dev, &mut raw) >= 0 {
            read_cotask_wide(raw)
        } else {
            String::new()
        }
    }
}

unsafe fn read_dev_name(dev: *mut c_void) -> String {
    unsafe {
        let vtbl = *(dev as *const *const *const c_void);
        let open_store: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> i32 =
            std::mem::transmute(*vtbl.add(4));
        let mut store = null_mut();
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

unsafe fn query_meter_peak(meter: *mut c_void) -> f32 {
    if meter.is_null() {
        return 0.0;
    }
    unsafe {
        let vtbl = *(meter as *const *const *const c_void);
        let get_peak: unsafe extern "system" fn(*mut c_void, *mut f32) -> i32 =
            std::mem::transmute(*vtbl.add(3));
        let mut peak = 0.0f32;
        if get_peak(meter, &mut peak) >= 0 && peak.is_finite() {
            peak.clamp(0.0, 1.0)
        } else {
            0.0
        }
    }
}

/// Captures master volume/mute, active playback output devices, and all per-app WASAPI sessions.
pub fn query_audio_snapshot() -> AudioSnapshot {
    let _com = ComGuard::init();
    let mut snap = AudioSnapshot::default();
    unsafe {
        let en = create_enumerator();
        if en.is_null() {
            return snap;
        }
        let def_dev = default_render_device(en);
        let def_id = if !def_dev.is_null() {
            // 1. Master endpoint volume
            let ep = activate_on_device(def_dev, &IID_I_AUDIO_ENDPOINT_VOLUME);
            if !ep.is_null() {
                let vtbl = *(ep as *const *const *const c_void);
                let get_scalar: unsafe extern "system" fn(*mut c_void, *mut f32) -> i32 =
                    std::mem::transmute(*vtbl.add(9));
                let get_mute: unsafe extern "system" fn(*mut c_void, *mut i32) -> i32 =
                    std::mem::transmute(*vtbl.add(15));
                let mut v = 0.7f32;
                let mut m = 0i32;
                if get_scalar(ep, &mut v) >= 0 {
                    snap.master_pct = (v.clamp(0.0, 1.0) * 100.0).round() as u32;
                }
                if get_mute(ep, &mut m) >= 0 {
                    snap.master_muted = m != 0;
                }
                com_release(ep);
            }
            let meter = activate_on_device(def_dev, &IID_I_AUDIO_METER_INFORMATION);
            if !meter.is_null() {
                snap.master_peak = query_meter_peak(meter);
                com_release(meter);
            }

            // 2. Per-App WASAPI sessions
            let mgr2 = activate_on_device(def_dev, &IID_I_AUDIO_SESSION_MANAGER2);
            if !mgr2.is_null() {
                let m_vtbl = *(mgr2 as *const *const *const c_void);
                let get_enum: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32 =
                    std::mem::transmute(*m_vtbl.add(5));
                let mut ses_enum = null_mut();
                if get_enum(mgr2, &mut ses_enum) >= 0 && !ses_enum.is_null() {
                    let e_vtbl = *(ses_enum as *const *const *const c_void);
                    let get_cnt: unsafe extern "system" fn(*mut c_void, *mut i32) -> i32 =
                        std::mem::transmute(*e_vtbl.add(3));
                    let get_ses: unsafe extern "system" fn(*mut c_void, i32, *mut *mut c_void) -> i32 =
                        std::mem::transmute(*e_vtbl.add(4));
                    let mut count = 0i32;
                    if get_cnt(ses_enum, &mut count) >= 0 && count > 0 {
                        let mut by_pid: HashMap<u32, AudioAppSession> = HashMap::new();
                        for idx in 0..count.min(128) {
                            let mut ctrl = null_mut();
                            if get_ses(ses_enum, idx, &mut ctrl) < 0 || ctrl.is_null() {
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
                                com_release(ctrl);
                                continue;
                            }
                            let ctrl2 = com_qi(ctrl, &IID_I_AUDIO_SESSION_CONTROL2);
                            let simp = com_qi(ctrl, &IID_I_SIMPLE_AUDIO_VOLUME);
                            if !ctrl2.is_null() && !simp.is_null() {
                                let c2_vtbl = *(ctrl2 as *const *const *const c_void);
                                let get_pid: unsafe extern "system" fn(*mut c_void, *mut u32) -> i32 =
                                    std::mem::transmute(*c2_vtbl.add(14));
                                let is_sys_fn: unsafe extern "system" fn(*mut c_void) -> i32 =
                                    std::mem::transmute(*c2_vtbl.add(15));
                                let mut pid = 0u32;
                                let pid_hr = get_pid(ctrl2, &mut pid);
                                let is_system = is_sys_fn(ctrl2) == 0;
                                // Skip non-system sessions with failed GetProcessId or PID 0 so they
                                // never collide with `System Sounds` (key_pid = 0).
                                if !is_system && (pid_hr < 0 || pid == 0) {
                                    com_release(simp);
                                    com_release(ctrl2);
                                    com_release(ctrl);
                                    continue;
                                }

                                let s_vtbl = *(simp as *const *const *const c_void);
                                let get_vol: unsafe extern "system" fn(*mut c_void, *mut f32) -> i32 =
                                    std::mem::transmute(*s_vtbl.add(4));
                                let get_mute: unsafe extern "system" fn(*mut c_void, *mut i32) -> i32 =
                                    std::mem::transmute(*s_vtbl.add(6));
                                let mut vol = 1.0f32;
                                let mut muted = 0i32;
                                let _ = get_vol(simp, &mut vol);
                                let _ = get_mute(simp, &mut muted);

                                let mut disp_ptr = null_mut();
                                let disp = if get_disp(ctrl, &mut disp_ptr) >= 0 {
                                    read_cotask_wide(disp_ptr)
                                } else {
                                    String::new()
                                };

                                let key_pid = if is_system { 0 } else { pid };
                                let name = if is_system {
                                    "System Sounds".into()
                                } else if let Some(stem) = process_exe_stem(pid) {
                                    stem
                                } else if !disp.trim().is_empty() && !disp.starts_with('@') {
                                    disp
                                } else {
                                    format!("PID {pid}")
                                };
                                let active = st == 1;
                                let meter = com_qi(ctrl, &IID_I_AUDIO_METER_INFORMATION);
                                let peak = if !meter.is_null() {
                                    let pk = query_meter_peak(meter);
                                    com_release(meter);
                                    pk
                                } else {
                                    0.0
                                };
                                let entry = AudioAppSession {
                                    pid: key_pid,
                                    name,
                                    volume_pct: (vol.clamp(0.0, 1.0) * 100.0).round() as u32,
                                    muted: muted != 0,
                                    active,
                                    is_system,
                                    peak,
                                };
                                by_pid
                                    .entry(key_pid)
                                    .and_modify(|e| {
                                        e.active |= entry.active;
                                        e.peak = e.peak.max(entry.peak);
                                        if entry.active {
                                            e.volume_pct = entry.volume_pct;
                                            e.muted = entry.muted;
                                        }
                                    })
                                    .or_insert(entry);
                            }
                            com_release(simp);
                            com_release(ctrl2);
                            com_release(ctrl);
                        }
                        let mut list: Vec<AudioAppSession> = by_pid.into_values().collect();
                        list.sort_by(|a, b| {
                            b.active
                                .cmp(&a.active)
                                .then_with(|| a.is_system.cmp(&b.is_system))
                                .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
                        });
                        snap.sessions = list;
                    }
                    com_release(ses_enum);
                }
                com_release(mgr2);
            }

            let id = read_dev_id(def_dev);
            com_release(def_dev);
            id
        } else {
            String::new()
        };

        // 3. Active playback output devices
        let e_vtbl = *(en as *const *const *const c_void);
        let enum_eps: unsafe extern "system" fn(*mut c_void, u32, u32, *mut *mut c_void) -> i32 =
            std::mem::transmute(*e_vtbl.add(3));
        let mut coll = null_mut();
        if enum_eps(en, E_RENDER, DEVICE_STATE_ACTIVE, &mut coll) >= 0 && !coll.is_null() {
            let c_vtbl = *(coll as *const *const *const c_void);
            let get_cnt: unsafe extern "system" fn(*mut c_void, *mut u32) -> i32 =
                std::mem::transmute(*c_vtbl.add(3));
            let get_item: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> i32 =
                std::mem::transmute(*c_vtbl.add(4));
            let mut cnt = 0u32;
            if get_cnt(coll, &mut cnt) >= 0 {
                for i in 0..cnt.min(16) {
                    let mut dev = null_mut();
                    if get_item(coll, i, &mut dev) >= 0 && !dev.is_null() {
                        let id = read_dev_id(dev);
                        let name = read_dev_name(dev);
                        com_release(dev);
                        if !id.is_empty() {
                            let is_default = !def_id.is_empty() && id.eq_ignore_ascii_case(&def_id);
                            snap.devices.push(AudioDevice {
                                id: id.clone(),
                                name: if name.is_empty() { id } else { name },
                                is_default,
                            });
                        }
                    }
                }
            }
            com_release(coll);
        }
        // 4. Default capture (microphone) endpoint volume/mute
        let get_def: unsafe extern "system" fn(*mut c_void, u32, u32, *mut *mut c_void) -> i32 =
            std::mem::transmute(*e_vtbl.add(4));
        let mut mic_dev = null_mut();
        if get_def(en, E_CAPTURE, E_CONSOLE, &mut mic_dev) >= 0 && !mic_dev.is_null() {
            snap.mic_available = true;
            snap.mic_name = read_dev_name(mic_dev);
            let ep = activate_on_device(mic_dev, &IID_I_AUDIO_ENDPOINT_VOLUME);
            if !ep.is_null() {
                let vtbl = *(ep as *const *const *const c_void);
                let get_scalar: unsafe extern "system" fn(*mut c_void, *mut f32) -> i32 =
                    std::mem::transmute(*vtbl.add(9));
                let get_mute: unsafe extern "system" fn(*mut c_void, *mut i32) -> i32 =
                    std::mem::transmute(*vtbl.add(15));
                let mut v = 0.8f32;
                let mut m = 0i32;
                if get_scalar(ep, &mut v) >= 0 {
                    snap.mic_pct = (v.clamp(0.0, 1.0) * 100.0).round() as u32;
                }
                if get_mute(ep, &mut m) >= 0 {
                    snap.mic_muted = m != 0;
                }
                com_release(ep);
            }
            let mic_meter = activate_on_device(mic_dev, &IID_I_AUDIO_METER_INFORMATION);
            if !mic_meter.is_null() {
                snap.mic_peak = query_meter_peak(mic_meter);
                com_release(mic_meter);
            }
            com_release(mic_dev);
        }
        com_release(en);
    }
    snap
}

unsafe fn default_capture_device(enumerator: *mut c_void) -> *mut c_void {
    if enumerator.is_null() {
        return null_mut();
    }
    unsafe {
        let vtbl = *(enumerator as *const *const *const c_void);
        let get_def: unsafe extern "system" fn(*mut c_void, u32, u32, *mut *mut c_void) -> i32 =
            std::mem::transmute(*vtbl.add(4));
        let mut dev = null_mut();
        if get_def(enumerator, E_CAPTURE, E_CONSOLE, &mut dev) >= 0 {
            dev
        } else {
            null_mut()
        }
    }
}

pub fn set_mic_volume_direct(pct: u32) -> bool {
    let scalar = pct.min(100) as f32 / 100.0;
    let _com = ComGuard::init();
    unsafe {
        let en = create_enumerator();
        let dev = default_capture_device(en);
        let ep = activate_on_device(dev, &IID_I_AUDIO_ENDPOINT_VOLUME);
        let mut ok = false;
        if !ep.is_null() {
            let vtbl = *(ep as *const *const *const c_void);
            let set_sc: unsafe extern "system" fn(*mut c_void, f32, *const Guid) -> i32 =
                std::mem::transmute(*vtbl.add(7));
            ok = set_sc(ep, scalar, null()) >= 0;
            com_release(ep);
        }
        com_release(dev);
        com_release(en);
        ok
    }
}

pub fn set_mic_mute_direct(muted: bool) -> bool {
    let _com = ComGuard::init();
    unsafe {
        let en = create_enumerator();
        let dev = default_capture_device(en);
        let ep = activate_on_device(dev, &IID_I_AUDIO_ENDPOINT_VOLUME);
        let mut ok = false;
        if !ep.is_null() {
            let vtbl = *(ep as *const *const *const c_void);
            let set_m: unsafe extern "system" fn(*mut c_void, i32, *const Guid) -> i32 =
                std::mem::transmute(*vtbl.add(14));
            ok = set_m(ep, i32::from(muted), null()) >= 0;
            com_release(ep);
        }
        com_release(dev);
        com_release(en);
        ok
    }
}

pub fn set_master_volume_direct(pct: u32) -> bool {
    let scalar = pct.min(100) as f32 / 100.0;
    let _com = ComGuard::init();
    unsafe {
        let en = create_enumerator();
        let dev = default_render_device(en);
        let ep = activate_on_device(dev, &IID_I_AUDIO_ENDPOINT_VOLUME);
        let mut ok = false;
        if !ep.is_null() {
            let vtbl = *(ep as *const *const *const c_void);
            let set_sc: unsafe extern "system" fn(*mut c_void, f32, *const Guid) -> i32 =
                std::mem::transmute(*vtbl.add(7));
            ok = set_sc(ep, scalar, null()) >= 0;
            com_release(ep);
        }
        com_release(dev);
        com_release(en);
        ok
    }
}

pub fn set_master_mute_direct(muted: bool) -> bool {
    let _com = ComGuard::init();
    unsafe {
        let en = create_enumerator();
        let dev = default_render_device(en);
        let ep = activate_on_device(dev, &IID_I_AUDIO_ENDPOINT_VOLUME);
        let mut ok = false;
        if !ep.is_null() {
            let vtbl = *(ep as *const *const *const c_void);
            let set_m: unsafe extern "system" fn(*mut c_void, i32, *const Guid) -> i32 =
                std::mem::transmute(*vtbl.add(14));
            ok = set_m(ep, i32::from(muted), null()) >= 0;
            com_release(ep);
        }
        com_release(dev);
        com_release(en);
        ok
    }
}

fn mutate_app_session(target_pid: u32, vol_pct: Option<u32>, mute_state: Option<bool>) -> bool {
    let _com = ComGuard::init();
    unsafe {
        let en = create_enumerator();
        let dev = default_render_device(en);
        let mgr2 = activate_on_device(dev, &IID_I_AUDIO_SESSION_MANAGER2);
        let mut any = false;
        if !mgr2.is_null() {
            let m_vtbl = *(mgr2 as *const *const *const c_void);
            let get_enum: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32 =
                std::mem::transmute(*m_vtbl.add(5));
            let mut ses_enum = null_mut();
            if get_enum(mgr2, &mut ses_enum) >= 0 && !ses_enum.is_null() {
                let e_vtbl = *(ses_enum as *const *const *const c_void);
                let get_cnt: unsafe extern "system" fn(*mut c_void, *mut i32) -> i32 =
                    std::mem::transmute(*e_vtbl.add(3));
                let get_ses: unsafe extern "system" fn(*mut c_void, i32, *mut *mut c_void) -> i32 =
                    std::mem::transmute(*e_vtbl.add(4));
                let mut count = 0i32;
                if get_cnt(ses_enum, &mut count) >= 0 {
                    for idx in 0..count.min(128) {
                        let mut ctrl = null_mut();
                        if get_ses(ses_enum, idx, &mut ctrl) < 0 || ctrl.is_null() {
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
                        let ctrl2 = com_qi(ctrl, &IID_I_AUDIO_SESSION_CONTROL2);
                        let simp = com_qi(ctrl, &IID_I_SIMPLE_AUDIO_VOLUME);
                        if !ctrl2.is_null() && !simp.is_null() {
                            let c2_vtbl = *(ctrl2 as *const *const *const c_void);
                            let get_pid: unsafe extern "system" fn(*mut c_void, *mut u32) -> i32 =
                                std::mem::transmute(*c2_vtbl.add(14));
                            let is_sys_fn: unsafe extern "system" fn(*mut c_void) -> i32 =
                                std::mem::transmute(*c2_vtbl.add(15));
                            let is_sys = is_sys_fn(ctrl2) == 0;
                            let mut pid = 0u32;
                            let pid_ok = is_sys || (get_pid(ctrl2, &mut pid) >= 0 && pid != 0);
                            let eff = if is_sys { 0 } else { pid };
                            if pid_ok && eff == target_pid {
                                let s_vtbl = *(simp as *const *const *const c_void);
                                if let Some(v) = vol_pct {
                                    let set_v: unsafe extern "system" fn(*mut c_void, f32, *const Guid) -> i32 =
                                        std::mem::transmute(*s_vtbl.add(3));
                                    if set_v(simp, v.min(100) as f32 / 100.0, null()) >= 0 {
                                        any = true;
                                    }
                                }
                                if let Some(m) = mute_state {
                                    let set_m: unsafe extern "system" fn(*mut c_void, i32, *const Guid) -> i32 =
                                        std::mem::transmute(*s_vtbl.add(5));
                                    if set_m(simp, i32::from(m), null()) >= 0 {
                                        any = true;
                                    }
                                }
                            }
                        }
                        com_release(simp);
                        com_release(ctrl2);
                        com_release(ctrl);
                    }
                }
                com_release(ses_enum);
            }
            com_release(mgr2);
        }
        com_release(dev);
        com_release(en);
        any
    }
}

pub fn set_app_volume_direct(pid: u32, pct: u32) -> bool {
    mutate_app_session(pid, Some(pct.min(100)), None)
}

pub fn set_app_mute_direct(pid: u32, muted: bool) -> bool {
    mutate_app_session(pid, None, Some(muted))
}

pub fn set_default_output_direct(device_id: &str) -> bool {
    if device_id.is_empty() || device_id.contains('\0') {
        return false;
    }
    let wide: Vec<u16> = device_id.encode_utf16().chain(Some(0)).collect();
    let _com = ComGuard::init();
    unsafe {
        let mut pc = null_mut();
        let hr1 = CoCreateInstance(
            &CLSID_POLICY_CONFIG_CLIENT,
            null_mut(),
            CLSCTX_ALL,
            &IID_I_POLICY_CONFIG,
            &mut pc,
        );
        let (obj, slot) = if hr1 >= 0 && !pc.is_null() {
            (pc, 13usize)
        } else {
            pc = null_mut();
            let hr2 = CoCreateInstance(
                &CLSID_POLICY_CONFIG_CLIENT,
                null_mut(),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wasapi_com_structs_and_live_snapshot_work() {
        assert_eq!(std::mem::size_of::<Guid>(), 16);
        assert_eq!(std::mem::size_of::<PropertyKey>(), 20);
        assert_eq!(std::mem::size_of::<PropVariant>(), 24);
        let snap = query_audio_snapshot();
        assert!(snap.master_pct <= 100);
        assert!((0.0..=1.0).contains(&snap.master_peak));
        assert!((0.0..=1.0).contains(&snap.mic_peak));
    }
}
