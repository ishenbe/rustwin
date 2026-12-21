//! Native zero-subprocess WDDM / PDH / DXGI VRAM Telemetry & Workstation GPU Lease Reader.
//!
//! - Uses `pdh.dll` (`\GPU Process Memory(*)\Local Usage`, `\GPU Process Memory(*)\Shared Usage`,
//!   `\GPU Adapter Memory(*)\Dedicated Usage`) so per-PID physical resident VRAM is measured in <5ms
//!   without spawning `nvidia-smi.exe` and without the Win11 24H2 `dwm.exe` `Dedicated Usage` bug.
//! - Uses `dxgi.dll` (`CreateDXGIFactory1` -> `IDXGIAdapter1::GetDesc1` + `IDXGIAdapter3::QueryVideoMemoryInfo`)
//!   to read exact adapter name, total dedicated VRAM, WDDM budget, and WARP adapter presence.
//! - Reads optional shared GPU lease files (`<data_dir>\gpu-leases\*.json` / `RUSTWIN_GPU_LEASES_DIR`) and `.owner` locks.

use std::collections::HashMap;
use std::ffi::{OsStr, c_void};
use std::fs;
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::sync::Mutex;

use crate::{ProcCategory, classify_process, json_escape};

const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
const INVALID_HANDLE_VALUE: isize = -1;
const PDH_FMT_LARGE: u32 = 0x0000_0400;
const PDH_MORE_DATA: u32 = 0x8000_07D2;
const DXGI_ADAPTER_FLAG_SOFTWARE: u32 = 2;
const DXGI_MEMORY_SEGMENT_GROUP_LOCAL: u32 = 0;
const DXGI_MEMORY_SEGMENT_GROUP_NON_LOCAL: u32 = 1;
const PCI_VENDOR_NVIDIA: u32 = 0x10DE;

#[repr(C)]
#[derive(Default)]
struct SystemTimeWin {
    w_year: u16,
    w_month: u16,
    w_day_of_week: u16,
    w_day: u16,
    w_hour: u16,
    w_minute: u16,
    w_second: u16,
    w_milliseconds: u16,
}

#[repr(C)]
struct ProcessEntry32W {
    dw_size: u32,
    cnt_usage: u32,
    th32_process_id: u32,
    th32_default_heap_id: usize,
    th32_module_id: u32,
    cnt_threads: u32,
    th32_parent_process_id: u32,
    pc_pri_class_base: i32,
    dw_flags: u32,
    sz_exe_file: [u16; 260],
}

#[repr(C)]
struct PdhFmtCountervalue {
    c_status: u32,
    _pad: u32,
    large_value: i64,
}

#[repr(C)]
struct PdhFmtCountervalueItemW {
    sz_name: *mut u16,
    fmt_value: PdhFmtCountervalue,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

const IID_IDXGIFACTORY1: Guid = Guid {
    data1: 0x770a_ae78,
    data2: 0xf26f,
    data3: 0x4dba,
    data4: [0xa8, 0x29, 0x25, 0x3c, 0x83, 0xd1, 0xb3, 0x87],
};

const IID_IDXGIADAPTER3: Guid = Guid {
    data1: 0x6459_67a4,
    data2: 0x1392,
    data3: 0x4310,
    data4: [0xa7, 0x98, 0x80, 0x53, 0xce, 0x3e, 0x93, 0xfd],
};

#[repr(C)]
struct DxgiAdapterDesc1 {
    description: [u16; 128],
    vendor_id: u32,
    device_id: u32,
    sub_sys_id: u32,
    revision: u32,
    dedicated_video_memory: usize,
    dedicated_system_memory: usize,
    shared_system_memory: usize,
    adapter_luid_low: u32,
    adapter_luid_high: i32,
    flags: u32,
}

#[repr(C)]
#[derive(Default)]
struct DxgiQueryVideoMemoryInfo {
    budget: u64,
    current_usage: u64,
    available_for_reservation: u64,
    current_reservation: u64,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateToolhelp32Snapshot(dwFlags: u32, th32ProcessID: u32) -> isize;
    fn Process32FirstW(hSnapshot: isize, lppe: *mut ProcessEntry32W) -> i32;
    fn Process32NextW(hSnapshot: isize, lppe: *mut ProcessEntry32W) -> i32;
    fn CloseHandle(hObject: isize) -> i32;
    fn GetLocalTime(lpSystemTime: *mut SystemTimeWin);
}

#[link(name = "pdh")]
unsafe extern "system" {
    fn PdhOpenQueryW(szDataSource: *const u16, dwUserData: usize, phQuery: *mut isize) -> u32;
    fn PdhAddEnglishCounterW(
        hQuery: isize,
        szFullCounterPath: *const u16,
        dwUserData: usize,
        phCounter: *mut isize,
    ) -> u32;
    fn PdhCollectQueryData(hQuery: isize) -> u32;
    fn PdhGetFormattedCounterArrayW(
        hCounter: isize,
        dwFormat: u32,
        lpdwBufferSize: *mut u32,
        lpdwItemCount: *mut u32,
        itemBuffer: *mut c_void,
    ) -> u32;
    fn PdhCloseQuery(hQuery: isize) -> u32;
}

#[link(name = "dxgi")]
unsafe extern "system" {
    fn CreateDXGIFactory1(riid: *const Guid, ppFactory: *mut *mut c_void) -> i32;
}

struct PersistentPdh {
    query: isize,
    h_adp: isize,
    h_adp_shr: isize,
    h_loc: isize,
    h_shr: isize,
    ok_adp: bool,
    ok_adp_shr: bool,
    ok_loc: bool,
    ok_shr: bool,
}

impl PersistentPdh {
    fn open() -> Option<Self> {
        let mut query: isize = 0;
        // SAFETY: Standard PDH query lifecycle; closed on Drop.
        let open_st = unsafe { PdhOpenQueryW(std::ptr::null(), 0, &mut query) };
        if open_st != 0 || query == 0 {
            return None;
        }
        let mut h_adp: isize = 0;
        let mut h_adp_shr: isize = 0;
        let mut h_loc: isize = 0;
        let mut h_shr: isize = 0;

        let p_adp = to_wide(r"\GPU Adapter Memory(*)\Dedicated Usage");
        let p_adp_shr = to_wide(r"\GPU Adapter Memory(*)\Shared Usage");
        let p_loc = to_wide(r"\GPU Process Memory(*)\Local Usage");
        let p_shr = to_wide(r"\GPU Process Memory(*)\Shared Usage");

        // SAFETY: Valid PDH query handle and null-terminated UTF-16 counter paths.
        let ok_adp = unsafe { PdhAddEnglishCounterW(query, p_adp.as_ptr(), 0, &mut h_adp) == 0 };
        let ok_adp_shr =
            unsafe { PdhAddEnglishCounterW(query, p_adp_shr.as_ptr(), 0, &mut h_adp_shr) == 0 };
        let ok_loc = unsafe { PdhAddEnglishCounterW(query, p_loc.as_ptr(), 0, &mut h_loc) == 0 };
        let ok_shr = unsafe { PdhAddEnglishCounterW(query, p_shr.as_ptr(), 0, &mut h_shr) == 0 };

        if !ok_adp && !ok_adp_shr && !ok_loc && !ok_shr {
            // SAFETY: Valid PDH query handle opened above.
            unsafe {
                let _ = PdhCloseQuery(query);
            }
            return None;
        }
        Some(Self {
            query,
            h_adp,
            h_adp_shr,
            h_loc,
            h_shr,
            ok_adp,
            ok_adp_shr,
            ok_loc,
            ok_shr,
        })
    }
}

impl Drop for PersistentPdh {
    fn drop(&mut self) {
        if self.query != 0 {
            // SAFETY: Valid PDH query handle opened by PdhOpenQueryW.
            unsafe {
                let _ = PdhCloseQuery(self.query);
            }
            self.query = 0;
        }
    }
}

static PERSISTENT_PDH: Mutex<Option<PersistentPdh>> = Mutex::new(None);
static LAST_DXGI_ADAPTERS: Mutex<Vec<DxgiAdapterInfo>> = Mutex::new(Vec::new());

struct ComPtr(*mut c_void);
impl ComPtr {
    fn vtable(&self) -> *const *const c_void {
        // SAFETY: Valid non-null COM object starts with a pointer to its vtable.
        unsafe { *(self.0.cast::<*const *const c_void>()) }
    }
}
impl Drop for ComPtr {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: Slot 2 of every IUnknown COM vtable is `Release(this) -> u32`.
            unsafe {
                let vt = self.vtable();
                let release: unsafe extern "system" fn(*mut c_void) -> u32 =
                    std::mem::transmute(*vt.add(2));
                release(self.0);
            }
        }
    }
}

struct SnapHandleGuard(isize);
impl Drop for SnapHandleGuard {
    fn drop(&mut self) {
        if self.0 != 0 && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: Valid snapshot handle returned by CreateToolhelp32Snapshot.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

/// Bounds- and alignment-checked UTF-16 string reader strictly within `[buf_start, buf_end)`.
fn utf16_ptr_in_buf(ptr: *const u16, buf_start: usize, buf_end: usize) -> String {
    if ptr.is_null() || !ptr.is_aligned() {
        return String::new();
    }
    let addr = ptr as usize;
    if addr < buf_start || addr >= buf_end {
        return String::new();
    }
    let max_units = ((buf_end - addr) / size_of::<u16>()).min(512);
    // SAFETY: `ptr` is non-null, 2-byte aligned, and `[addr, addr + max_units * 2)` lies strictly
    // inside the live `backing` buffer.
    unsafe {
        let slice = std::slice::from_raw_parts(ptr, max_units);
        let len = slice.iter().position(|&c| c == 0).unwrap_or(max_units);
        String::from_utf16_lossy(&slice[..len])
    }
}

/// Detailed per-adapter DXGI hardware telemetry covering discrete GPUs and integrated UMA APUs
/// (including hybrid Optimus / AMD Switchable laptops where iGPU and dGPU coexist).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DxgiAdapterInfo {
    pub name: String,
    pub vendor_id: u32,
    pub device_id: u32,
    pub luid_high: i32,
    pub luid_low: u32,
    pub dedicated_total_mib: u64,
    pub shared_system_mib: u64,
    pub local_budget_mib: u64,
    pub local_usage_mib: u64,
    pub non_local_budget_mib: u64,
    pub non_local_usage_mib: u64,
    pub available_for_reservation_mib: u64,
    pub is_uma: bool,
}

impl DxgiAdapterInfo {
    /// Returns the PDH instance LUID substring `luid_0xHHHHHHHH_0xLLLLLLLL`.
    pub fn pdh_luid_tag(&self) -> String {
        format!("luid_0x{:08x}_0x{:08x}", self.luid_high as u32, self.luid_low)
    }

    /// Total effective memory budget in MiB (dedicated VRAM on discrete GPUs, combined local +
    /// shared WDDM budget on integrated UMA GPUs).
    pub fn effective_total_mib(&self) -> u64 {
        if self.is_uma {
            self.local_budget_mib
                .saturating_add(self.non_local_budget_mib)
                .max(self.shared_system_mib)
                .max(self.dedicated_total_mib)
        } else {
            self.dedicated_total_mib
        }
    }

    /// Effective current GPU memory usage in MiB (dedicated + shared on UMA; local on discrete).
    pub fn effective_used_mib(&self) -> u64 {
        if self.is_uma {
            self.local_usage_mib.saturating_add(self.non_local_usage_mib)
        } else {
            self.local_usage_mib
        }
    }

    /// Effective GPU memory pressure percentage (`0..=100`).
    pub fn usage_pct(&self) -> u32 {
        let total = self.effective_total_mib();
        if total == 0 {
            return 0;
        }
        (self
            .effective_used_mib()
            .saturating_mul(100)
            .checked_div(total)
            .unwrap_or(0) as u32)
            .min(100)
    }
}

/// Normalizes GPU adapter names for matching: lowercase, strips `(tm)`/`(r)` trademark markers,
/// and collapses repeated ASCII whitespace (so `"Radeon (TM) RX 470"` matches `"radeon rx"`).
fn normalize_gpu_name(name: &str) -> String {
    let cleaned = name
        .to_ascii_lowercase()
        .replace("(tm)", " ")
        .replace("(r)", " ");
    let mut out = String::with_capacity(cleaned.len());
    let mut prev_space = true;
    for ch in cleaned.chars() {
        if ch.is_ascii_whitespace() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

/// Returns `true` when `name` explicitly identifies a known discrete GPU line (NVIDIA GeForce/RTX/
/// GTX/Quadro, AMD Radeon RX/R9/discrete R7/R5/HD/Pro/FirePro, Intel Arc A/B/Pro) so 2–4 GB
/// discrete GPUs are never misclassified as integrated UMA.
pub fn is_explicit_discrete_gpu_name(name: &str) -> bool {
    let norm = normalize_gpu_name(name);
    norm.contains("nvidia")
        || norm.contains("geforce")
        || norm.contains("quadro")
        || norm.contains("rtx ")
        || norm.contains("gtx ")
        || norm.contains("titan ")
        || norm.contains("radeon rx")
        || norm.contains("radeon r9")
        || norm.contains("radeon r7 2")
        || norm.contains("radeon r7 3")
        || norm.contains("radeon r7 4")
        || norm.contains("radeon r5 2")
        || norm.contains("radeon r5 3")
        || norm.contains("radeon r5 4")
        || norm.contains("radeon hd 5")
        || norm.contains("radeon hd 6")
        || norm.contains("radeon hd 7")
        || norm.contains("radeon pro")
        || norm.contains("radeon vii")
        || norm.contains("firepro")
        || norm.contains("instinct")
        || norm.contains("arc a")
        || norm.contains("arc b")
        || norm.contains("arc pro")
}

/// Returns `true` when `name` matches a known integrated UMA GPU (AMD Radeon 780M / 890M /
/// Strix Halo / `Radeon(TM) Graphics`, Intel UHD / Iris Xe / Arc iGPU, Qualcomm Adreno).
pub fn is_integrated_uma_name(name: &str) -> bool {
    if is_explicit_discrete_gpu_name(name) {
        return false;
    }
    let norm = normalize_gpu_name(name);
    // AMD Ryzen / Strix Point / Strix Halo APUs
    if norm.contains("radeon graphics")
        || norm.contains("radeon 780m")
        || norm.contains("radeon 760m")
        || norm.contains("radeon 740m")
        || norm.contains("radeon 680m")
        || norm.contains("radeon 660m")
        || norm.contains("radeon 610m")
        || norm.contains("radeon 890m")
        || norm.contains("radeon 880m")
        || norm.contains("radeon 860m")
        || norm.contains("radeon 840m")
        || norm.contains("radeon 8060s")
        || norm.contains("radeon 8050s")
        || norm.contains("radeon 8040s")
        || norm.contains("vega 8")
        || norm.contains("vega 7")
        || norm.contains("vega 6")
        || norm.contains("vega 3")
        || norm.contains("vega 11")
    {
        return true;
    }
    // Intel UHD / HD / Iris Xe / Meteor-Lunar-Arrow Lake Arc iGPU (discrete A/B/Pro excluded above)
    if norm.contains("uhd graphics")
        || norm.contains("hd graphics")
        || norm.contains("iris xe")
        || norm.contains("iris plus")
        || norm.contains("intel arc graphics")
        || norm.contains("arc 140v")
        || norm.contains("arc 130v")
        || norm.contains("arc 140t")
        || norm.contains("arc 130t")
        || norm.contains("adreno")
    {
        return true;
    }
    false
}

/// Pure UMA classifier combining adapter description, PCI vendor ID, dedicated carve-out,
/// shared system memory, and presence of a higher-VRAM discrete GPU on the system.
pub fn is_uma_adapter_desc(
    name: &str,
    vendor_id: u32,
    dedicated_mib: u64,
    shared_system_mib: u64,
    has_higher_vram_discrete: bool,
) -> bool {
    if is_integrated_uma_name(name) {
        return true;
    }
    if has_higher_vram_discrete || vendor_id == PCI_VENDOR_NVIDIA || is_explicit_discrete_gpu_name(name) {
        return false;
    }
    // Recognize APUs with up to 4 GB BIOS carve-out when SharedSystemMemory >= 2x DedicatedVideoMemory
    dedicated_mib <= 4096
        && shared_system_mib > 0
        && shared_system_mib >= dedicated_mib.saturating_mul(2)
}

/// Hardware DXGI adapter summary (discrete GPU + WARP detection).
#[derive(Debug, Clone)]
pub struct AdapterSummary {
    pub name: String,
    pub luid_high: i32,
    pub luid_low: u32,
    pub dedicated_total_mib: u64,
    pub wddm_budget_mib: u64,
    pub available_for_reservation_mib: u64,
    pub has_warp_adapter: bool,
    pub hardware_adapter_count: u32,
}

impl AdapterSummary {
    /// Returns the PDH instance LUID substring `luid_0xHHHHHHHH_0xLLLLLLLL`.
    pub fn pdh_luid_tag(&self) -> String {
        format!("luid_0x{:08x}_0x{:08x}", self.luid_high as u32, self.luid_low)
    }

    /// Returns `true` if this adapter summary represents an integrated UMA GPU.
    pub fn is_uma(&self) -> bool {
        if is_integrated_uma_name(&self.name) {
            return true;
        }
        if is_explicit_discrete_gpu_name(&self.name) {
            return false;
        }
        self.dedicated_total_mib <= 4096
            && self.wddm_budget_mib > self.dedicated_total_mib
            && self.wddm_budget_mib >= self.dedicated_total_mib.saturating_mul(2)
    }
}

fn enumerate_dxgi_adapters_raw() -> (Vec<DxgiAdapterInfo>, bool) {
    let mut factory_raw: *mut c_void = std::ptr::null_mut();
    // SAFETY: Standard DXGI COM factory creation; wrapped immediately in ComPtr Drop guard.
    let hr = unsafe { CreateDXGIFactory1(&IID_IDXGIFACTORY1, &mut factory_raw) };
    if hr < 0 || factory_raw.is_null() {
        return (Vec::new(), false);
    }
    let factory = ComPtr(factory_raw);
    let mut adapters: Vec<DxgiAdapterInfo> = Vec::new();
    let mut has_warp = false;

    for idx in 0u32..16 {
        let mut adp_raw: *mut c_void = std::ptr::null_mut();
        // SAFETY: IDXGIFactory1::EnumAdapters1 is vtable slot 12.
        let hr_enum = unsafe {
            let vt = factory.vtable();
            let enum_adapters1: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> i32 =
                std::mem::transmute(*vt.add(12));
            enum_adapters1(factory.0, idx, &mut adp_raw)
        };
        if hr_enum < 0 || adp_raw.is_null() {
            break;
        }
        let adp = ComPtr(adp_raw);
        let mut desc = DxgiAdapterDesc1 {
            description: [0u16; 128],
            vendor_id: 0,
            device_id: 0,
            sub_sys_id: 0,
            revision: 0,
            dedicated_video_memory: 0,
            dedicated_system_memory: 0,
            shared_system_memory: 0,
            adapter_luid_low: 0,
            adapter_luid_high: 0,
            flags: 0,
        };
        // SAFETY: IDXGIAdapter1::GetDesc1 is vtable slot 10.
        let hr_desc = unsafe {
            let vt = adp.vtable();
            let get_desc1: unsafe extern "system" fn(*mut c_void, *mut DxgiAdapterDesc1) -> i32 =
                std::mem::transmute(*vt.add(10));
            get_desc1(adp.0, &mut desc)
        };
        if hr_desc < 0 {
            continue;
        }
        let is_sw = (desc.flags & DXGI_ADAPTER_FLAG_SOFTWARE) != 0;
        if is_sw {
            has_warp = true;
            continue;
        }

        let ded_mib = (desc.dedicated_video_memory as u64) / (1024 * 1024);
        let shared_mib = (desc.shared_system_memory as u64) / (1024 * 1024);
        let mut vmi_local = DxgiQueryVideoMemoryInfo::default();
        let mut vmi_non_local = DxgiQueryVideoMemoryInfo::default();
        let mut adp3_raw: *mut c_void = std::ptr::null_mut();
        // SAFETY: IUnknown::QueryInterface is slot 0; IDXGIAdapter3::QueryVideoMemoryInfo is slot 14.
        unsafe {
            let vt = adp.vtable();
            let qi: unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32 =
                std::mem::transmute(*vt.add(0));
            if qi(adp.0, &IID_IDXGIADAPTER3, &mut adp3_raw) >= 0 && !adp3_raw.is_null() {
                let adp3 = ComPtr(adp3_raw);
                let vt3 = adp3.vtable();
                let qvmi: unsafe extern "system" fn(
                    *mut c_void,
                    u32,
                    u32,
                    *mut DxgiQueryVideoMemoryInfo,
                ) -> i32 = std::mem::transmute(*vt3.add(14));
                let _ = qvmi(adp3.0, 0, DXGI_MEMORY_SEGMENT_GROUP_LOCAL, &mut vmi_local);
                let _ = qvmi(
                    adp3.0,
                    0,
                    DXGI_MEMORY_SEGMENT_GROUP_NON_LOCAL,
                    &mut vmi_non_local,
                );
            }
        }

        let len = desc
            .description
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(desc.description.len());
        let name = String::from_utf16_lossy(&desc.description[..len]);

        adapters.push(DxgiAdapterInfo {
            name,
            vendor_id: desc.vendor_id,
            device_id: desc.device_id,
            luid_high: desc.adapter_luid_high,
            luid_low: desc.adapter_luid_low,
            dedicated_total_mib: ded_mib,
            shared_system_mib: shared_mib,
            local_budget_mib: vmi_local.budget / (1024 * 1024),
            local_usage_mib: vmi_local.current_usage / (1024 * 1024),
            non_local_budget_mib: vmi_non_local.budget / (1024 * 1024),
            non_local_usage_mib: vmi_non_local.current_usage / (1024 * 1024),
            available_for_reservation_mib: vmi_local.available_for_reservation / (1024 * 1024),
            is_uma: false,
        });
    }

    // Second pass: classify each adapter's `is_uma` with full knowledge of whether a higher-VRAM
    // discrete GPU also exists in the system (hybrid Optimus / AMD Switchable laptop support).
    let max_discrete_mib = adapters
        .iter()
        .filter(|a| !is_integrated_uma_name(&a.name))
        .filter(|a| {
            a.vendor_id == PCI_VENDOR_NVIDIA
                || is_explicit_discrete_gpu_name(&a.name)
                || a.dedicated_total_mib > 4096
        })
        .map(|a| a.dedicated_total_mib)
        .max()
        .unwrap_or(0);

    for adp in &mut adapters {
        let has_higher_discrete = max_discrete_mib > adp.dedicated_total_mib;
        adp.is_uma = is_uma_adapter_desc(
            &adp.name,
            adp.vendor_id,
            adp.dedicated_total_mib,
            adp.shared_system_mib,
            has_higher_discrete,
        );
    }

    if let Ok(mut cache) = LAST_DXGI_ADAPTERS.lock() {
        *cache = adapters.clone();
    }
    (adapters, has_warp)
}

/// Enumerates ALL hardware DXGI adapters (primary discrete + secondary integrated GPUs on hybrid
/// Optimus / Switchable laptops) with local and non-local video memory telemetry.
pub fn query_all_dxgi_adapters() -> Vec<DxgiAdapterInfo> {
    enumerate_dxgi_adapters_raw().0
}

/// Returns the most recently enumerated list of all hardware DXGI adapters without issuing a new
/// DXGI enumeration.
pub fn cached_dxgi_adapters() -> Vec<DxgiAdapterInfo> {
    LAST_DXGI_ADAPTERS
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default()
}

/// Returns `true` when at least one hardware adapter exists and EVERY hardware adapter is an
/// integrated UMA GPU (i.e. no discrete GPU is installed on the system).
pub fn is_uma_only_system_from(adapters: &[DxgiAdapterInfo]) -> bool {
    !adapters.is_empty() && adapters.iter().all(|a| a.is_uma)
}

/// Queries DXGI adapters and returns `true` if the machine is a UMA-only system (no discrete GPU).
pub fn is_uma_only_system() -> bool {
    let adapters = query_all_dxgi_adapters();
    is_uma_only_system_from(&adapters)
}

/// Picks the primary adapter index (preferring discrete over UMA, then highest dedicated VRAM).
pub fn select_primary_adapter_index(adapters: &[DxgiAdapterInfo]) -> Option<usize> {
    adapters
        .iter()
        .enumerate()
        .max_by_key(|(_, a)| (!a.is_uma, a.dedicated_total_mib, a.effective_total_mib()))
        .map(|(i, _)| i)
}

/// Returns `true` when any secondary (non-primary) adapter on a hybrid laptop (e.g. Intel/AMD iGPU
/// paired with an NVIDIA Optimus dGPU) is experiencing memory pressure `>= threshold_pct`.
pub fn has_secondary_adapter_pressure(adapters: &[DxgiAdapterInfo], threshold_pct: u32) -> bool {
    let Some(primary_idx) = select_primary_adapter_index(adapters) else {
        return false;
    };
    adapters
        .iter()
        .enumerate()
        .any(|(i, a)| i != primary_idx && a.usage_pct() >= threshold_pct)
}

/// Queries DXGI adapters and WDDM local video memory budget (zero subprocesses).
pub fn query_dxgi_adapter() -> Option<AdapterSummary> {
    let (adapters, has_warp) = enumerate_dxgi_adapters_raw();
    let hw_count = adapters.len() as u32;
    let primary_idx = select_primary_adapter_index(&adapters)?;
    let p = &adapters[primary_idx];
    let wddm_budget_mib = if p.is_uma {
        p.effective_total_mib()
    } else {
        p.local_budget_mib
    };
    Some(AdapterSummary {
        name: p.name.clone(),
        luid_high: p.luid_high,
        luid_low: p.luid_low,
        dedicated_total_mib: p.dedicated_total_mib,
        wddm_budget_mib,
        available_for_reservation_mib: p.available_for_reservation_mib,
        has_warp_adapter: has_warp,
        hardware_adapter_count: hw_count,
    })
}

/// Lists all running processes `(pid, parent_pid, exe_name)` via Toolhelp32.
pub fn list_processes_with_parent() -> Vec<(u32, u32, String)> {
    let mut out = Vec::new();
    // SAFETY: Standard Toolhelp32 snapshot wrapped immediately in SnapHandleGuard.
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == INVALID_HANDLE_VALUE || snap == 0 {
        return out;
    }
    let _guard = SnapHandleGuard(snap);
    let mut entry = ProcessEntry32W {
        dw_size: size_of::<ProcessEntry32W>() as u32,
        cnt_usage: 0,
        th32_process_id: 0,
        th32_default_heap_id: 0,
        th32_module_id: 0,
        cnt_threads: 0,
        th32_parent_process_id: 0,
        pc_pri_class_base: 0,
        dw_flags: 0,
        sz_exe_file: [0u16; 260],
    };
    // SAFETY: `snap` is valid and owned by `_guard`; `entry.dw_size` is initialized.
    unsafe {
        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                let len = entry
                    .sz_exe_file
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.sz_exe_file.len());
                let name = String::from_utf16_lossy(&entry.sz_exe_file[..len]);
                out.push((entry.th32_process_id, entry.th32_parent_process_id, name));
                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
    }
    out
}

/// Parses `pid_<N>_luid_...` PDH GPU Process Memory instance names.
pub fn parse_pdh_pid(instance_name: &str) -> Option<u32> {
    let rest = instance_name.strip_prefix("pid_")?;
    let digits = rest.split('_').next()?;
    digits.parse::<u32>().ok()
}

fn is_fatal_pdh_error(status: u32) -> bool {
    status != 0 && status != PDH_MORE_DATA && (status & 0xC000_0000) == 0xC000_0000
}

fn read_pdh_large_array_checked(counter: isize) -> Result<Vec<(String, u64)>, u32> {
    for attempt in 0..2 {
        let mut buf_bytes = 0u32;
        let mut item_count = 0u32;
        // SAFETY: First call with null buffer queries exact required byte length.
        let st = unsafe {
            PdhGetFormattedCounterArrayW(
                counter,
                PDH_FMT_LARGE,
                &mut buf_bytes,
                &mut item_count,
                std::ptr::null_mut(),
            )
        };
        if is_fatal_pdh_error(st) {
            return Err(st);
        }
        if st != PDH_MORE_DATA || buf_bytes == 0 || buf_bytes > 16 * 1024 * 1024 {
            return Ok(Vec::new());
        }
        // Add +4096 B headroom in case a GPU process appears between the two calls.
        let padded_bytes = (buf_bytes as usize).saturating_add(4096).min(16 * 1024 * 1024);
        let u64_len = padded_bytes.div_ceil(size_of::<u64>());
        let mut backing = vec![0u64; u64_len];
        let mut actual_bytes = (u64_len * size_of::<u64>()) as u32;
        let mut actual_count = 0u32;
        // SAFETY: `backing` is properly 8-byte aligned and sized >= `buf_bytes`.
        let st2 = unsafe {
            PdhGetFormattedCounterArrayW(
                counter,
                PDH_FMT_LARGE,
                &mut actual_bytes,
                &mut actual_count,
                backing.as_mut_ptr().cast::<c_void>(),
            )
        };
        if st2 == PDH_MORE_DATA && attempt == 0 {
            continue;
        }
        if is_fatal_pdh_error(st2) {
            return Err(st2);
        }
        if st2 != 0 || actual_count == 0 {
            return Ok(Vec::new());
        }
        let alloc_bytes = backing.len() * size_of::<u64>();
        let valid_bytes = (actual_bytes as usize).min(alloc_bytes);
        let max_items = valid_bytes / size_of::<PdhFmtCountervalueItemW>();
        let count = (actual_count as usize).min(max_items);
        let mut results = Vec::with_capacity(count);
        let buf_start = backing.as_ptr() as usize;
        let buf_end = buf_start.saturating_add(valid_bytes);
        let items_ptr = backing.as_ptr().cast::<PdhFmtCountervalueItemW>();
        for i in 0..count {
            // SAFETY: `i < count <= max_items`, aligned to 8 bytes, within `backing[..valid_bytes]`.
            let item = unsafe { &*items_ptr.add(i) };
            if item.fmt_value.c_status == 0 && item.fmt_value.large_value >= 0 {
                let name = utf16_ptr_in_buf(item.sz_name, buf_start, buf_end);
                results.push((name, item.fmt_value.large_value as u64));
            }
        }
        return Ok(results);
    }
    Ok(Vec::new())
}

/// Per-process physical resident (`local_bytes`) and evicted/shared (`shared_bytes`) VRAM.
#[derive(Debug, Clone)]
pub struct ProcVramEntry {
    pub pid: u32,
    pub name: String,
    pub category: ProcCategory,
    pub local_bytes: u64,
    pub shared_bytes: u64,
}

impl ProcVramEntry {
    pub fn local_mib(&self) -> f64 {
        self.local_bytes as f64 / (1024.0 * 1024.0)
    }
    pub fn shared_mib(&self) -> f64 {
        self.shared_bytes as f64 / (1024.0 * 1024.0)
    }
}

/// Full point-in-time VRAM snapshot combining DXGI, PDH, and workstation GPU leases.
#[derive(Debug, Clone)]
pub struct VramSnapshot {
    pub adapter: Option<AdapterSummary>,
    pub adapter_dedicated_bytes: u64,
    pub desktop_local_bytes: u64,
    pub compositor_local_bytes: u64,
    pub shell_local_bytes: u64,
    pub compute_local_bytes: u64,
    pub other_local_bytes: u64,
    pub processes: Vec<ProcVramEntry>,
    pub active_leases: Vec<String>,
    pub gpu_owners: Vec<String>,
}

impl VramSnapshot {
    /// Returns `true` for integrated UMA GPUs (e.g. AMD Radeon 780M / 890M / Strix Halo with up to
    /// 4 GB BIOS carve-out, or Intel UHD / Iris Xe / Arc iGPU whose primary pool is shared RAM).
    pub fn is_integrated_uma(&self) -> bool {
        self.adapter.as_ref().is_some_and(AdapterSummary::is_uma)
    }
    pub fn total_mib(&self) -> u64 {
        self.adapter.as_ref().map_or(0, |a| {
            if self.is_integrated_uma() {
                a.wddm_budget_mib.max(a.dedicated_total_mib)
            } else {
                a.dedicated_total_mib
            }
        })
    }
    pub fn used_mib(&self) -> u64 {
        if self.is_integrated_uma() {
            // On UMA GPUs, combine dedicated carve-out + shared system RAM allocations so the
            // numerator matches the combined UMA budget denominator (no bogus ~0% mismatch).
            let proc_total_bytes: u64 = self
                .processes
                .iter()
                .map(|p| p.local_bytes.saturating_add(p.shared_bytes))
                .sum();
            return self.adapter_dedicated_bytes.max(proc_total_bytes) / (1024 * 1024);
        }
        if self.adapter_dedicated_bytes > 0 {
            self.adapter_dedicated_bytes / (1024 * 1024)
        } else {
            let sum: u64 = self.processes.iter().map(|p| p.local_bytes).sum();
            sum / (1024 * 1024)
        }
    }
    pub fn vram_pct(&self) -> u32 {
        let total = self.total_mib();
        if total == 0 {
            return 0;
        }
        (self.used_mib().saturating_mul(100).checked_div(total).unwrap_or(0) as u32).min(100)
    }
    pub fn desktop_total_mib(&self) -> f64 {
        (self.desktop_local_bytes + self.compositor_local_bytes + self.shell_local_bytes) as f64
            / (1024.0 * 1024.0)
    }
    pub fn compute_total_mib(&self) -> f64 {
        self.compute_local_bytes as f64 / (1024.0 * 1024.0)
    }
    pub fn has_active_compute_or_lease(&self) -> bool {
        !self.active_leases.is_empty()
            || !self.gpu_owners.is_empty()
            || self.compute_local_bytes >= 256 * 1024 * 1024
    }

    /// Formats the top `limit` VRAM consumers as a JSON array string.
    pub fn top_procs_json(&self, limit: usize) -> String {
        let items: Vec<String> = self
            .processes
            .iter()
            .take(limit)
            .map(|p| {
                format!(
                    "{{\"pid\":{},\"name\":\"{}\",\"cat\":\"{}\",\"local_mib\":{:.1},\"shared_mib\":{:.1}}}",
                    p.pid,
                    json_escape(&p.name),
                    p.category.as_str(),
                    p.local_mib(),
                    p.shared_mib()
                )
            })
            .collect();
        format!("[{}]", items.join(","))
    }
}

fn current_local_iso_tuple() -> (u16, u16, u16, u16, u16, u16) {
    let mut st = SystemTimeWin::default();
    // SAFETY: Standard Win32 GetLocalTime writing to stack-local SYSTEMTIME.
    unsafe {
        GetLocalTime(&mut st);
    }
    (st.w_year, st.w_month, st.w_day, st.w_hour, st.w_minute, st.w_second)
}

/// Parses local ISO timestamp `YYYY-MM-DDTHH:MM:SS` (as written by `gpu_mode.ps1`) into a comparable tuple.
pub fn parse_local_iso_timestamp(s: &str) -> Option<(u16, u16, u16, u16, u16, u16)> {
    let trimmed = s.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() < 19 || !bytes[..19].is_ascii() {
        return None;
    }
    if bytes[4] != b'-' || bytes[7] != b'-' || (bytes[10] != b'T' && bytes[10] != b' ') || bytes[13] != b':' || bytes[16] != b':' {
        return None;
    }
    let y = trimmed[0..4].parse::<u16>().ok()?;
    let mo = trimmed[5..7].parse::<u16>().ok()?;
    let d = trimmed[8..10].parse::<u16>().ok()?;
    let h = trimmed[11..13].parse::<u16>().ok()?;
    let mi = trimmed[14..16].parse::<u16>().ok()?;
    let se = trimmed[17..19].parse::<u16>().ok()?;
    Some((y, mo, d, h, mi, se))
}

/// Reads non-expired workstation GPU leases (`gpu-quiet\leases\*.json`) and active `.owner` locks (read-only).
pub fn read_workstation_gpu_leases() -> (Vec<String>, Vec<String>) {
    let mut leases = Vec::new();
    let lease_dir = crate::paths::resolve_asset_path(
        "gpu_leases_dir",
        "RUSTWIN_GPU_LEASES_DIR",
        &["data\\gpu-leases"],
        &[],
        true,
    );
    if let Some(ld) = lease_dir
        && let Ok(rd) = fs::read_dir(&ld)
    {
        let now_local = current_local_iso_tuple();
        for entry in rd.flatten() {
            let p = entry.path();
            if p.extension().is_some_and(|e| e.eq_ignore_ascii_case("json"))
                && let Ok(text) = fs::read_to_string(&p)
            {
                let stem = p
                    .file_stem()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let level = extract_json_str(&text, "level").unwrap_or_else(|| "quiet".into());
                let expired = extract_json_str(&text, "expires")
                    .and_then(|exp| parse_local_iso_timestamp(&exp))
                    .is_some_and(|exp_t| exp_t < now_local);
                if !expired && !stem.is_empty() {
                    leases.push(format!("{stem}:{level}"));
                }
            }
        }
    }

    let mut owners = Vec::new();
    let owner_dir = crate::paths::resolve_asset_path(
        "gpu_owners_dir",
        "RUSTWIN_GPU_OWNERS_DIR",
        &["data\\gpu-owners"],
        &[],
        true,
    );
    if let Some(od) = owner_dir
        && let Ok(rd) = fs::read_dir(&od)
    {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.extension().is_some_and(|e| e.eq_ignore_ascii_case("owner")) {
                let name = p
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default();
                if !name.is_empty() {
                    owners.push(name);
                }
            }
        }
    }
    (leases, owners)
}

fn extract_json_str(text: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let pos = text.find(&needle)?;
    let after = text[pos + needle.len()..].trim_start();
    let after = after.strip_prefix(':')?.trim_start();
    let after = after.strip_prefix('"')?;
    let end = after.find('"')?;
    Some(after[..end].to_string())
}

/// Collects a full zero-subprocess DXGI + PDH VRAM snapshot (typical latency 3–8 ms).
pub fn collect_vram_snapshot() -> VramSnapshot {
    let adapter = query_dxgi_adapter();
    let procs_raw = list_processes_with_parent();
    let pid_names: HashMap<u32, String> = procs_raw
        .into_iter()
        .map(|(pid, _, name)| (pid, name))
        .collect();

    let mut adapter_dedicated_bytes = 0u64;
    let mut adapter_shared_bytes = 0u64;
    let mut by_pid: HashMap<u32, (u64, u64)> = HashMap::new();
    let primary_is_uma = adapter.as_ref().is_some_and(AdapterSummary::is_uma);

    if let Ok(mut guard) = PERSISTENT_PDH.lock() {
        let luid_filter = adapter.as_ref().map(|a| a.pdh_luid_tag());
        let matches_luid = |inst: &str| -> bool {
            match luid_filter.as_deref() {
                Some(tag) => inst.to_ascii_lowercase().contains(tag),
                None => true,
            }
        };
        for attempt in 0..2 {
            if guard.is_none() {
                *guard = PersistentPdh::open();
            }
            let Some(pdh) = guard.as_ref() else {
                break;
            };
            // SAFETY: Collects data on valid persistent PDH query protected by PERSISTENT_PDH mutex.
            let collect_st = unsafe { PdhCollectQueryData(pdh.query) };
            if collect_st != 0 {
                *guard = None;
                if attempt == 0 {
                    continue;
                }
                break;
            }
            let mut had_err = false;
            if pdh.ok_adp {
                match read_pdh_large_array_checked(pdh.h_adp) {
                    Ok(items) => {
                        for (inst, bytes) in items {
                            if matches_luid(&inst) {
                                adapter_dedicated_bytes =
                                    adapter_dedicated_bytes.saturating_add(bytes);
                            }
                        }
                    }
                    Err(_) => had_err = true,
                }
            }
            if primary_is_uma && pdh.ok_adp_shr {
                match read_pdh_large_array_checked(pdh.h_adp_shr) {
                    Ok(items) => {
                        for (inst, bytes) in items {
                            if matches_luid(&inst) {
                                adapter_shared_bytes = adapter_shared_bytes.saturating_add(bytes);
                            }
                        }
                    }
                    Err(_) => had_err = true,
                }
            }
            if pdh.ok_loc {
                match read_pdh_large_array_checked(pdh.h_loc) {
                    Ok(items) => {
                        for (inst, bytes) in items {
                            if matches_luid(&inst)
                                && let Some(pid) = parse_pdh_pid(&inst)
                            {
                                let entry = by_pid.entry(pid).or_insert((0, 0));
                                entry.0 = entry.0.saturating_add(bytes);
                            }
                        }
                    }
                    Err(_) => had_err = true,
                }
            }
            if pdh.ok_shr {
                match read_pdh_large_array_checked(pdh.h_shr) {
                    Ok(items) => {
                        for (inst, bytes) in items {
                            if matches_luid(&inst)
                                && let Some(pid) = parse_pdh_pid(&inst)
                            {
                                let entry = by_pid.entry(pid).or_insert((0, 0));
                                entry.1 = entry.1.saturating_add(bytes);
                            }
                        }
                    }
                    Err(_) => had_err = true,
                }
            }
            if had_err {
                *guard = None;
                if attempt == 0 {
                    adapter_dedicated_bytes = 0;
                    adapter_shared_bytes = 0;
                    by_pid.clear();
                    continue;
                }
            }
            break;
        }
    }

    if primary_is_uma {
        adapter_dedicated_bytes = adapter_dedicated_bytes.saturating_add(adapter_shared_bytes);
        if adapter_dedicated_bytes == 0
            && let Some(ref a) = adapter
        {
            let tag = a.pdh_luid_tag();
            if let Some(info) = cached_dxgi_adapters()
                .into_iter()
                .find(|x| x.pdh_luid_tag() == tag)
            {
                adapter_dedicated_bytes = info.effective_used_mib().saturating_mul(1024 * 1024);
            }
        }
    }

    let mut desktop_local_bytes = 0u64;
    let mut compositor_local_bytes = 0u64;
    let mut shell_local_bytes = 0u64;
    let mut compute_local_bytes = 0u64;
    let mut other_local_bytes = 0u64;

    let mut processes: Vec<ProcVramEntry> = by_pid
        .into_iter()
        .filter(|(_, (loc, shr))| *loc >= 512 * 1024 || *shr >= 5 * 1024 * 1024)
        .map(|(pid, (local_bytes, shared_bytes))| {
            let name = pid_names
                .get(&pid)
                .cloned()
                .unwrap_or_else(|| format!("pid_{pid}"));
            let category = classify_process(&name);
            match category {
                ProcCategory::DesktopHog => desktop_local_bytes = desktop_local_bytes.saturating_add(local_bytes),
                ProcCategory::Compositor => compositor_local_bytes = compositor_local_bytes.saturating_add(local_bytes),
                ProcCategory::ShellHost => shell_local_bytes = shell_local_bytes.saturating_add(local_bytes),
                ProcCategory::Compute => compute_local_bytes = compute_local_bytes.saturating_add(local_bytes),
                ProcCategory::Protected | ProcCategory::Other => other_local_bytes = other_local_bytes.saturating_add(local_bytes),
            }
            ProcVramEntry {
                pid,
                name,
                category,
                local_bytes,
                shared_bytes,
            }
        })
        .collect();

    processes.sort_by(|a, b| b.local_bytes.cmp(&a.local_bytes).then_with(|| a.pid.cmp(&b.pid)));

    let (active_leases, gpu_owners) = read_workstation_gpu_leases();

    VramSnapshot {
        adapter,
        adapter_dedicated_bytes,
        desktop_local_bytes,
        compositor_local_bytes,
        shell_local_bytes,
        compute_local_bytes,
        other_local_bytes,
        processes,
        active_leases,
        gpu_owners,
    }
}

/// Input row for ranking the top CPU and RAM/VRAM resource consumers ("Why Is My PC Lagging?").
#[derive(Debug, Clone, PartialEq)]
pub struct LagCulpritInput {
    pub pid: u32,
    pub name: String,
    pub cpu_pct: f64,
    pub ram_mb: f64,
    pub vram_mb: f64,
    pub protected: bool,
}

/// Ranked top resource consumers split into CPU hotspots and Memory/VRAM hotspots.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct LagCulprits {
    pub top_cpu: Vec<LagCulpritInput>,
    pub top_mem_vram: Vec<LagCulpritInput>,
}

/// Ranks the top `limit` CPU consumers and top `limit` RAM/VRAM consumers from a process snapshot.
/// Ignores kernel idle pseudo-PIDs (`pid <= 4`) and zero-usage entries.
pub fn compute_top_culprits(procs: &[LagCulpritInput], limit: usize) -> LagCulprits {
    if limit == 0 || procs.is_empty() {
        return LagCulprits::default();
    }
    let mut by_cpu: Vec<LagCulpritInput> = procs
        .iter()
        .filter(|p| p.pid > 4 && p.cpu_pct >= 0.2)
        .cloned()
        .collect();
    by_cpu.sort_by(|a, b| {
        b.cpu_pct
            .total_cmp(&a.cpu_pct)
            .then_with(|| b.ram_mb.total_cmp(&a.ram_mb))
            .then_with(|| a.pid.cmp(&b.pid))
    });
    by_cpu.truncate(limit);

    let mut by_mem: Vec<LagCulpritInput> = procs
        .iter()
        .filter(|p| p.pid > 4 && (p.ram_mb >= 32.0 || p.vram_mb >= 32.0))
        .cloned()
        .collect();
    by_mem.sort_by(|a, b| {
        let score = |x: &LagCulpritInput| x.ram_mb + x.vram_mb * 2.0;
        score(b)
            .total_cmp(&score(a))
            .then_with(|| b.vram_mb.total_cmp(&a.vram_mb))
            .then_with(|| a.pid.cmp(&b.pid))
    });
    by_mem.truncate(limit);

    LagCulprits {
        top_cpu: by_cpu,
        top_mem_vram: by_mem,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pdh_struct_layout_matches_win64_abi() {
        use std::mem::align_of;
        assert_eq!(size_of::<PdhFmtCountervalue>(), 16);
        assert_eq!(align_of::<PdhFmtCountervalue>(), 8);
        assert_eq!(size_of::<PdhFmtCountervalueItemW>(), 24);
        assert_eq!(align_of::<PdhFmtCountervalueItemW>(), 8);
    }

    #[test]
    fn parses_pdh_pid_instances() {
        assert_eq!(
            parse_pdh_pid("pid_7496_luid_0x00000000_0x0000e117_phys_0"),
            Some(7496)
        );
        assert_eq!(parse_pdh_pid("pid_4_luid_0x0_0x1_phys_0"), Some(4));
        assert_eq!(parse_pdh_pid("luid_0x00000000_0x0000e117_phys_0"), None);
    }

    #[test]
    fn iso_timestamp_parser_rejects_multibyte_utf8_without_panic() {
        assert_eq!(
            parse_local_iso_timestamp("2026-12-14T18:30:45"),
            Some((2026, 12, 14, 18, 30, 45))
        );
        assert_eq!(parse_local_iso_timestamp("2026-12-14T18:30:😀"), None);
        assert_eq!(parse_local_iso_timestamp("кириллица-строка-тест"), None);
    }

    #[test]
    fn computes_top_cpu_and_ram_vram_lag_culprits() {
        let sample = vec![
            LagCulpritInput { pid: 4, name: "System".into(), cpu_pct: 99.0, ram_mb: 5000.0, vram_mb: 0.0, protected: true },
            LagCulpritInput { pid: 101, name: "brave.exe".into(), cpu_pct: 28.5, ram_mb: 2400.0, vram_mb: 420.0, protected: false },
            LagCulpritInput { pid: 102, name: "worker.exe".into(), cpu_pct: 61.0, ram_mb: 350.0, vram_mb: 0.0, protected: false },
            LagCulpritInput { pid: 103, name: "renderer.exe".into(), cpu_pct: 12.0, ram_mb: 1100.0, vram_mb: 4096.0, protected: false },
            LagCulpritInput { pid: 104, name: "idle_app.exe".into(), cpu_pct: 0.0, ram_mb: 12.0, vram_mb: 0.0, protected: false },
            LagCulpritInput { pid: 105, name: "compiler.exe".into(), cpu_pct: 19.0, ram_mb: 900.0, vram_mb: 0.0, protected: true },
        ];
        let res = compute_top_culprits(&sample, 3);
        assert_eq!(res.top_cpu.len(), 3);
        assert_eq!(res.top_cpu[0].pid, 102);
        assert_eq!(res.top_cpu[1].pid, 101);
        assert_eq!(res.top_cpu[2].pid, 105);

        assert_eq!(res.top_mem_vram.len(), 3);
        assert_eq!(res.top_mem_vram[0].pid, 103); // 4096 MiB VRAM ranks #1
        assert_eq!(res.top_mem_vram[1].pid, 101); // 2400 MiB RAM + 420 MiB VRAM
        assert_eq!(res.top_mem_vram[2].pid, 105);
        assert!(res.top_mem_vram[2].protected);
    }

    #[test]
    fn live_dxgi_and_pdh_snapshot_returns_valid_gpu_data() {
        let snap = collect_vram_snapshot();
        // Second call verifies persistent PDH handle reuse across ticks
        let snap2 = collect_vram_snapshot();
        // Headless CI runners (e.g., GitHub Actions windows-latest) only expose WARP/software adapters
        if let Some(adp) = snap.adapter.as_ref() {
            assert!(adp.has_warp_adapter || adp.dedicated_total_mib > 0);
            if adp.dedicated_total_mib > 1000 && std::env::var_os("CI").is_none() {
                assert!(snap.used_mib() > 0, "expected non-zero live VRAM usage on desktop GPU");
                assert!(!snap.processes.is_empty(), "expected non-empty per-PID VRAM list");
                assert!(snap2.used_mib() > 0, "expected persistent PDH query reuse to return live VRAM");
            }
        }
    }

    #[test]
    fn detects_amd_780m_890m_strix_intel_arc_igpu_uma_and_excludes_discrete_gpus() {
        // AMD Radeon 780M with 4 GB BIOS carve-out + 16 GB shared RAM (no discrete GPU)
        assert!(is_uma_adapter_desc(
            "AMD Radeon(TM) 780M Graphics",
            0x1002,
            4096,
            16384,
            false
        ));
        assert!(is_uma_adapter_desc(
            "AMD Radeon(TM) 890M Graphics",
            0x1002,
            4096,
            16384,
            false
        ));
        assert!(is_uma_adapter_desc(
            "AMD Radeon(TM) 8060S Graphics",
            0x1002,
            4096,
            49152,
            false
        ));
        assert!(is_uma_adapter_desc(
            "AMD Radeon(TM) Graphics",
            0x1002,
            512,
            15872,
            false
        ));
        assert!(is_uma_adapter_desc(
            "Intel(R) Iris(R) Xe Graphics",
            0x8086,
            128,
            16256,
            false
        ));
        assert!(is_uma_adapter_desc(
            "Intel(R) Arc(TM) Graphics",
            0x8086,
            2048,
            16384,
            false
        ));
        assert!(is_uma_adapter_desc(
            "Generic Integrated APU",
            0x1002,
            4096,
            8192,
            false
        ));

        // Discrete GPUs (including 4 GB discrete GTX 1650 / RX 6400 / Arc A770 / RTX 5060 Ti)
        // MUST NEVER be misclassified as UMA.
        assert!(!is_uma_adapter_desc(
            "NVIDIA GeForce GTX 1650",
            0x10DE,
            4096,
            16384,
            false
        ));
        assert!(!is_uma_adapter_desc(
            "AMD Radeon RX 6400",
            0x1002,
            4096,
            16384,
            false
        ));
        assert!(!is_uma_adapter_desc(
            "Intel(R) Arc(TM) A770 Graphics",
            0x8086,
            16384,
            16384,
            false
        ));
        assert!(!is_uma_adapter_desc(
            "NVIDIA GeForce RTX 5060 Ti",
            0x10DE,
            16050,
            16384,
            false
        ));
        // Older 2–4 GB discrete AMD cards (including space before `(TM)` and R9/R7/HD/FirePro)
        // must NEVER be misclassified as UMA when paired with 16+ GB system RAM.
        for discrete_amd in [
            "Radeon (TM) RX 470 Graphics",
            "AMD Radeon R9 200 Series",
            "AMD Radeon (TM) R9 380 Series",
            "AMD Radeon R7 370 Series",
            "AMD Radeon HD 7970",
            "AMD FirePro W5100",
        ] {
            assert!(
                !is_uma_adapter_desc(discrete_amd, 0x1002, 4096, 16384, false),
                "expected discrete AMD GPU '{discrete_amd}' NOT to be classified as UMA"
            );
        }

        // UMA VramSnapshot computes effective usage cleanly (dedicated + shared vs total budget)
        // instead of bogus ~0% mismatch when only the small carve-out is reported as dedicated.
        let uma_snap = VramSnapshot {
            adapter: Some(AdapterSummary {
                name: "AMD Radeon(TM) 780M Graphics".into(),
                luid_high: 0,
                luid_low: 7,
                dedicated_total_mib: 4096,
                wddm_budget_mib: 16384,
                available_for_reservation_mib: 8192,
                has_warp_adapter: true,
                hardware_adapter_count: 1,
            }),
            adapter_dedicated_bytes: 256 * 1024 * 1024,
            desktop_local_bytes: 0,
            compositor_local_bytes: 0,
            shell_local_bytes: 0,
            compute_local_bytes: 0,
            other_local_bytes: 0,
            processes: vec![ProcVramEntry {
                pid: 1001,
                name: "game.exe".into(),
                category: ProcCategory::Other,
                local_bytes: 512 * 1024 * 1024,
                shared_bytes: 3584 * 1024 * 1024,
            }],
            active_leases: Vec::new(),
            gpu_owners: Vec::new(),
        };
        assert!(uma_snap.is_integrated_uma());
        assert_eq!(uma_snap.total_mib(), 16384);
        assert_eq!(uma_snap.used_mib(), 4096);
        assert_eq!(uma_snap.vram_pct(), 25);

        // Hybrid Optimus laptop: primary is dGPU, secondary is pressured iGPU
        let optimus = vec![
            DxgiAdapterInfo {
                name: "Intel(R) Iris(R) Xe Graphics".into(),
                vendor_id: 0x8086,
                device_id: 1,
                luid_high: 0,
                luid_low: 1,
                dedicated_total_mib: 128,
                shared_system_mib: 8192,
                local_budget_mib: 8192,
                local_usage_mib: 7200,
                non_local_budget_mib: 0,
                non_local_usage_mib: 0,
                available_for_reservation_mib: 4096,
                is_uma: true,
            },
            DxgiAdapterInfo {
                name: "NVIDIA GeForce RTX 4060 Laptop GPU".into(),
                vendor_id: 0x10DE,
                device_id: 2,
                luid_high: 0,
                luid_low: 2,
                dedicated_total_mib: 8192,
                shared_system_mib: 8192,
                local_budget_mib: 7500,
                local_usage_mib: 1000,
                non_local_budget_mib: 8192,
                non_local_usage_mib: 0,
                available_for_reservation_mib: 3500,
                is_uma: false,
            },
        ];
        assert!(!is_uma_only_system_from(&optimus));
        assert_eq!(select_primary_adapter_index(&optimus), Some(1));
        assert!(has_secondary_adapter_pressure(&optimus, 80));
        assert!(is_uma_only_system_from(&optimus[..1]));
    }
}
