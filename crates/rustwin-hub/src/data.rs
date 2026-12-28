//! Native Win32/NT Process Monitor, Startup Manager, Phone-Style Settings & System Health Engine.
//!
//! 100% pure Rust + Win32/NT/DXGI/PDH APIs — ZERO Chromium, ZERO Node, ZERO external crates.

use std::collections::{HashMap, HashSet};
use std::ffi::{OsStr, OsString, c_void};
use std::fs;
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::ptr::{null, null_mut};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::i18n::{Lang, ProcPriority, tr};
use rustwin_vram::gpu_prio::set_process_eco_qos;
use rustwin_vram::nt_basis::{self, NtBasisAudit};
use rustwin_vram::telemetry::collect_vram_snapshot;

const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
const INVALID_HANDLE_VALUE: isize = -1;
const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
const PROCESS_SET_INFORMATION: u32 = 0x0200;
const PROCESS_TERMINATE: u32 = 0x0001;
pub const IDLE_PRIORITY_CLASS: u32 = 0x0000_0040;
pub const BELOW_NORMAL_PRIORITY_CLASS: u32 = 0x0000_4000;
pub const NORMAL_PRIORITY_CLASS: u32 = 0x0000_0020;
pub const ABOVE_NORMAL_PRIORITY_CLASS: u32 = 0x0000_8000;
pub const HIGH_PRIORITY_CLASS: u32 = 0x0000_0080;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const SW_HIDE: i32 = 0;
const SW_SHOWNORMAL: i32 = 1;
const SEE_MASK_NOCLOSEPROCESS: u32 = 0x0000_0040;
const WAIT_OBJECT_0: u32 = 0x0000_0000;
const WAIT_TIMEOUT: u32 = 0x0000_0102;
const ERROR_CANCELLED: u32 = 1223;
const ELEVATED_CLI_WAIT_TIMEOUT_MS: u32 = 30_000;
const HKEY_CURRENT_USER: isize = -2147483647isize;
const HKEY_LOCAL_MACHINE: isize = -2147483646isize;
const KEY_READ: u32 = 0x20019;
const KEY_SET_VALUE: u32 = 0x0002;
const KEY_WOW64_64KEY: u32 = 0x0100;
const REG_BINARY: u32 = 3;
const REG_DWORD: u32 = 4;
const REG_SZ: u32 = 1;
const REG_EXPAND_SZ: u32 = 2;

#[repr(C)]
struct FileTime {
    low: u32,
    high: u32,
}

impl FileTime {
    fn as_u64(&self) -> u64 {
        ((self.high as u64) << 32) | (self.low as u64)
    }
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
struct ProcessMemoryCountersEx {
    cb: u32,
    page_fault_count: u32,
    peak_working_set_size: usize,
    working_set_size: usize,
    quota_peak_paged_pool_usage: usize,
    quota_paged_pool_usage: usize,
    quota_peak_non_paged_pool_usage: usize,
    quota_non_paged_pool_usage: usize,
    pagefile_usage: usize,
    peak_pagefile_usage: usize,
    private_usage: usize,
}

#[repr(C)]
struct IoCounters {
    read_operation_count: u64,
    write_operation_count: u64,
    other_operation_count: u64,
    read_transfer_count: u64,
    write_transfer_count: u64,
    other_transfer_count: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct PhysicalMonitor {
    h_physical_monitor: isize,
    sz_physical_monitor_description: [u16; 128],
}

// Verified against Windows 11 SDK `shellapi.h` (`#if !defined(_WIN64)` packs 1; x64 = 112 bytes).
#[cfg_attr(target_pointer_width = "32", repr(C, packed(1)))]
#[cfg_attr(not(target_pointer_width = "32"), repr(C))]
struct ShellExecuteInfoW {
    cb_size: u32,
    f_mask: u32,
    hwnd: isize,
    lp_verb: *const u16,
    lp_file: *const u16,
    lp_parameters: *const u16,
    lp_directory: *const u16,
    n_show: i32,
    h_inst_app: isize,
    lp_id_list: *mut c_void,
    lp_class: *const u16,
    hkey_class: isize,
    dw_hot_key: u32,
    h_monitor: isize,
    h_process: isize,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> isize;
    fn Process32FirstW(snap: isize, entry: *mut ProcessEntry32W) -> i32;
    fn Process32NextW(snap: isize, entry: *mut ProcessEntry32W) -> i32;
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> isize;
    fn CloseHandle(h: isize) -> i32;
    fn WaitForSingleObject(h: isize, timeout_ms: u32) -> u32;
    fn GetExitCodeProcess(h: isize, exit_code: *mut u32) -> i32;
    fn GetLastError() -> u32;
    fn QueryFullProcessImageNameW(h: isize, flags: u32, buf: *mut u16, len: *mut u32) -> i32;
    fn GetProcessTimes(
        h: isize,
        creation: *mut FileTime,
        exit: *mut FileTime,
        kernel: *mut FileTime,
        user: *mut FileTime,
    ) -> i32;
    fn GetProcessIoCounters(h: isize, counters: *mut IoCounters) -> i32;
    fn GetSystemTimes(idle: *mut FileTime, kernel: *mut FileTime, user: *mut FileTime) -> i32;
    fn K32GetProcessMemoryInfo(h: isize, counters: *mut ProcessMemoryCountersEx, cb: u32) -> i32;
    fn GetPriorityClass(h: isize) -> u32;
    fn SetPriorityClass(h: isize, cls: u32) -> i32;
    fn GetProcessHandleCount(h: isize, pdw_handle_count: *mut u32) -> i32;
    fn TerminateProcess(h: isize, code: u32) -> i32;
    fn GlobalAlloc(flags: u32, bytes: usize) -> isize;
    fn GlobalLock(hmem: isize) -> *mut c_void;
    fn GlobalUnlock(hmem: isize) -> i32;
    fn GlobalFree(hmem: isize) -> isize;
    fn GetDiskFreeSpaceExW(
        dir: *const u16,
        avail: *mut u64,
        total: *mut u64,
        free: *mut u64,
    ) -> i32;
    fn GetSystemDirectoryW(buf: *mut u16, size: u32) -> u32;
    fn ExpandEnvironmentStringsW(src: *const u16, dst: *mut u16, size: u32) -> u32;
    fn MultiByteToWideChar(
        code_page: u32,
        flags: u32,
        mb_str: *const u8,
        cb_mb: i32,
        wide_str: *mut u16,
        cch_wide: i32,
    ) -> i32;
}

#[link(name = "dxva2")]
unsafe extern "system" {
    fn GetNumberOfPhysicalMonitorsFromHMONITOR(hmon: isize, count: *mut u32) -> i32;
    fn GetPhysicalMonitorsFromHMONITOR(hmon: isize, size: u32, arr: *mut PhysicalMonitor) -> i32;
    fn DestroyPhysicalMonitors(size: u32, arr: *const PhysicalMonitor) -> i32;
    fn GetMonitorBrightness(hmon: isize, min: *mut u32, cur: *mut u32, max: *mut u32) -> i32;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn RegOpenKeyExW(
        h_key: isize,
        sub_key: *const u16,
        opts: u32,
        sam: u32,
        result: *mut isize,
    ) -> u32;
    fn RegEnumKeyExW(
        h_key: isize,
        index: u32,
        name: *mut u16,
        cch_name: *mut u32,
        reserved: *mut u32,
        class: *mut u16,
        cch_class: *mut u32,
        last_write: *mut FileTime,
    ) -> u32;
    fn RegEnumValueW(
        h_key: isize,
        index: u32,
        value_name: *mut u16,
        cch_value_name: *mut u32,
        reserved: *mut u32,
        val_type: *mut u32,
        data: *mut u8,
        cb_data: *mut u32,
    ) -> u32;
    fn RegQueryValueExW(
        h_key: isize,
        value_name: *const u16,
        reserved: *mut u32,
        val_type: *mut u32,
        data: *mut u8,
        cb_data: *mut u32,
    ) -> u32;
    fn RegSetValueExW(
        h_key: isize,
        value_name: *const u16,
        reserved: u32,
        val_type: u32,
        data: *const u8,
        cb_data: u32,
    ) -> u32;
    fn RegDeleteValueW(h_key: isize, value_name: *const u16) -> u32;
    fn RegCreateKeyExW(
        h_key: isize,
        sub_key: *const u16,
        reserved: u32,
        class: *const u16,
        options: u32,
        sam: u32,
        security: *const c_void,
        result: *mut isize,
        disposition: *mut u32,
    ) -> u32;
    fn RegCloseKey(h_key: isize) -> u32;
}

#[link(name = "shell32")]
unsafe extern "system" {
    fn ShellExecuteW(
        hwnd: isize,
        verb: *const u16,
        file: *const u16,
        params: *const u16,
        dir: *const u16,
        show: i32,
    ) -> isize;
    fn ShellExecuteExW(p_exec_info: *mut ShellExecuteInfoW) -> i32;
}

#[link(name = "user32")]
unsafe extern "system" {
    fn LockWorkStation() -> i32;
    fn OpenClipboard(hwnd_owner: isize) -> i32;
    fn CloseClipboard() -> i32;
    fn EmptyClipboard() -> i32;
    fn SetClipboardData(fmt: u32, hmem: isize) -> isize;
    fn EnumDisplayMonitors(
        hdc: isize,
        clip: *const c_void,
        cb: unsafe extern "system" fn(isize, isize, *const c_void, isize) -> i32,
        data: isize,
    ) -> i32;
}

pub const DEFAULT_NIGHT_STRENGTH: u32 = 45;

pub fn to_wide_nul(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

/// Expands Windows `%VAR%` environment placeholders via `ExpandEnvironmentStringsW`
/// for registry values stored as `REG_EXPAND_SZ`.
pub fn expand_env_strings(raw: &str) -> String {
    if raw.is_empty() || !raw.contains('%') {
        return raw.to_string();
    }
    let wsrc = to_wide_nul(raw);
    let mut stack = [0u16; 512];
    let needed = unsafe {
        ExpandEnvironmentStringsW(wsrc.as_ptr(), stack.as_mut_ptr(), stack.len() as u32)
    };
    if needed == 0 {
        return raw.to_string();
    }
    let needed_usize = needed as usize;
    if needed_usize <= stack.len() {
        let len = stack[..needed_usize]
            .iter()
            .position(|&w| w == 0)
            .unwrap_or(needed_usize.saturating_sub(1));
        return String::from_utf16_lossy(&stack[..len]);
    }
    if needed_usize <= 32_768 {
        let mut heap = vec![0u16; needed_usize];
        let n2 = unsafe {
            ExpandEnvironmentStringsW(wsrc.as_ptr(), heap.as_mut_ptr(), heap.len() as u32)
        } as usize;
        if n2 > 0 && n2 <= heap.len() {
            let len = heap[..n2]
                .iter()
                .position(|&w| w == 0)
                .unwrap_or(n2.saturating_sub(1));
            return String::from_utf16_lossy(&heap[..len]);
        }
    }
    raw.to_string()
}

#[derive(Debug, Clone)]
pub struct ProcItem {
    pub pid: u32,
    pub parent_pid: u32,
    pub threads: u32,
    pub handles: u32,
    pub name: String,
    pub exe_path: String,
    pub cpu_pct: f64,
    pub ram_mb: f64,
    pub disk_kbs: f64,
    pub vram_mb: f64,
    pub prio: ProcPriority,
    pub protected: bool,
}

#[derive(Debug, Clone, Default)]
pub struct TelemetryHistory {
    pub cpu: Vec<f32>,
    pub ram: Vec<f32>,
    pub vram: Vec<f32>,
}

impl TelemetryHistory {
    pub const CAP: usize = 60;

    pub fn push(&mut self, cpu: f32, ram: f32, vram: f32) {
        for (buf, v) in [(&mut self.cpu, cpu), (&mut self.ram, ram), (&mut self.vram, vram)] {
            if buf.len() >= Self::CAP {
                buf.remove(0);
            }
            buf.push(v.clamp(0.0, 100.0));
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortCol {
    Name,
    Pid,
    Cpu,
    Ram,
    Disk,
    Vram,
    Prio,
}

#[derive(Debug, Clone, Default)]
pub struct DiskRow {
    pub letter: char,
    pub free_gb: f64,
    pub total_gb: f64,
    pub used_pct: f64,
}

#[derive(Debug, Clone)]
pub struct StartupRow {
    pub name: String,
    pub scope: String,
    pub command: String,
    pub enabled: bool,
    pub can_delete: bool,
}

impl StartupRow {
    /// Stable cross-refresh identity string (`scope|name|command`, case-folded)
    /// so async refreshes never shift selection onto a different startup entry.
    pub fn stable_id(&self) -> String {
        format!(
            "{}|{}|{}",
            self.scope.to_ascii_lowercase(),
            self.name.to_ascii_lowercase(),
            self.command.to_ascii_lowercase()
        )
    }
}

#[derive(Debug, Clone)]
pub struct SettingsState {
    pub volume_pct: u32,
    pub muted: bool,
    pub brightness_pct: u32,
    pub brightness_supported: bool,
    pub night_on: bool,
    pub night_strength: u32,
    pub hdr_active: bool,
    pub os_mode: String,
    pub look_mode: String,
    pub dnd_on: bool,
    pub hotkeys_profile: String,
    pub altgr_detected: bool,
    pub display_mode: Option<rustwin_vram::display_mode::DisplayMode>,
    pub available_hz: Vec<u32>,
}

impl Default for SettingsState {
    fn default() -> Self {
        Self {
            volume_pct: 70,
            muted: false,
            brightness_pct: 80,
            brightness_supported: true,
            night_on: false,
            night_strength: DEFAULT_NIGHT_STRENGTH,
            hdr_active: false,
            os_mode: "workstation".into(),
            look_mode: "classic".into(),
            dnd_on: false,
            hotkeys_profile: "auto".into(),
            altgr_detected: false,
            display_mode: None,
            available_hz: Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct SystemSnapshot {
    pub cpu_name: String,
    pub cpu_total_pct: f64,
    pub ram_used_gb: f64,
    pub ram_total_gb: f64,
    pub ram_pct: u32,
    pub vram_used_mb: f64,
    pub vram_total_mb: f64,
    pub vram_adapter: String,
    pub gpu_temp_c: Option<u32>,
    pub gpu_power_w: Option<f32>,
    pub gpu_power_limit_w: Option<f32>,
    pub gpu_gfx_mhz: Option<u32>,
    pub gpu_mem_mhz: Option<u32>,
    pub gpu_pstate: Option<String>,
    pub timer_ms: f64,
    pub ipc_online: bool,
    pub daemon_elevated: bool,
    pub fg_switches: u64,
    pub anti_cheat_paused_by: Option<String>,
    pub standby_mib: u64,
    pub free_mib: u64,
    pub disks: Vec<DiskRow>,
    pub procs: Vec<ProcItem>,
    pub basis: NtBasisAudit,
}

pub struct CpuDeltaTracker {
    prev_sys_total: u64,
    prev_sys_idle: u64,
    prev_proc_time: HashMap<u32, u64>,
    prev_proc_io: HashMap<u32, u64>,
    exe_path_cache: HashMap<(u32, u64), String>,
    cached_basis: Option<NtBasisAudit>,
    prev_capture_at: Instant,
}

impl Default for CpuDeltaTracker {
    fn default() -> Self {
        let mut s = Self {
            prev_sys_total: 0,
            prev_sys_idle: 0,
            prev_proc_time: HashMap::with_capacity(256),
            prev_proc_io: HashMap::with_capacity(256),
            exe_path_cache: HashMap::with_capacity(256),
            cached_basis: None,
            prev_capture_at: Instant::now(),
        };
        s.seed_baseline();
        s
    }
}

impl CpuDeltaTracker {
    fn seed_baseline(&mut self) {
        let mut idle: FileTime = unsafe { zeroed() };
        let mut kern: FileTime = unsafe { zeroed() };
        let mut user: FileTime = unsafe { zeroed() };
        unsafe {
            let _ = GetSystemTimes(&mut idle, &mut kern, &mut user);
        }
        self.prev_sys_idle = idle.as_u64();
        self.prev_sys_total = kern.as_u64().saturating_add(user.as_u64());
        // Pre-seed per-process CPU times so the very first UI snapshot already shows real CPU %.
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap != INVALID_HANDLE_VALUE && snap != 0 {
                let mut pe: ProcessEntry32W = zeroed();
                pe.dw_size = size_of::<ProcessEntry32W>() as u32;
                if Process32FirstW(snap, &mut pe) != 0 {
                    loop {
                        let pid = pe.th32_process_id;
                        if pid > 4 {
                            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
                            if h != 0 {
                                let (mut c, mut e, mut k, mut u): (FileTime, FileTime, FileTime, FileTime) =
                                    (zeroed(), zeroed(), zeroed(), zeroed());
                                if GetProcessTimes(h, &mut c, &mut e, &mut k, &mut u) != 0 {
                                    self.prev_proc_time
                                        .insert(pid, k.as_u64().saturating_add(u.as_u64()));
                                }
                                let mut io: IoCounters = zeroed();
                                if GetProcessIoCounters(h, &mut io) != 0 {
                                    self.prev_proc_io.insert(
                                        pid,
                                        io.read_transfer_count.saturating_add(io.write_transfer_count),
                                    );
                                }
                                let _ = CloseHandle(h);
                            }
                        }
                        if Process32NextW(snap, &mut pe) == 0 {
                            break;
                        }
                    }
                }
                let _ = CloseHandle(snap);
            }
        }
    }

    pub fn capture(&mut self, full_audit: bool) -> SystemSnapshot {
        let mut idle: FileTime = unsafe { zeroed() };
        let mut kern: FileTime = unsafe { zeroed() };
        let mut user: FileTime = unsafe { zeroed() };
        unsafe {
            let _ = GetSystemTimes(&mut idle, &mut kern, &mut user);
        }
        let cur_idle = idle.as_u64();
        let cur_total = kern.as_u64().saturating_add(user.as_u64());
        let d_total = cur_total.saturating_sub(self.prev_sys_total);
        let d_idle = cur_idle.saturating_sub(self.prev_sys_idle);
        let cpu_total_pct = if d_total > 0 {
            ((d_total.saturating_sub(d_idle)) as f64 / d_total as f64 * 100.0).clamp(0.0, 100.0)
        } else {
            0.0
        };
        self.prev_sys_total = cur_total;
        self.prev_sys_idle = cur_idle;

        let vram = collect_vram_snapshot();
        let mut vram_by_pid: HashMap<u32, f64> = HashMap::new();
        for p in &vram.processes {
            *vram_by_pid.entry(p.pid).or_insert(0.0) += p.local_bytes as f64 / (1024.0 * 1024.0);
        }

        let elapsed_s = self.prev_capture_at.elapsed().as_secs_f64().max(0.1);
        self.prev_capture_at = Instant::now();
        let mut next_times: HashMap<u32, u64> = HashMap::with_capacity(256);
        let mut next_io: HashMap<u32, u64> = HashMap::with_capacity(256);
        let mut next_exe_cache: HashMap<(u32, u64), String> = HashMap::with_capacity(256);
        let mut procs: Vec<ProcItem> = Vec::with_capacity(256);
        let self_pid = std::process::id();

        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap != INVALID_HANDLE_VALUE && snap != 0 {
                let mut pe: ProcessEntry32W = zeroed();
                pe.dw_size = size_of::<ProcessEntry32W>() as u32;
                if Process32FirstW(snap, &mut pe) != 0 {
                    loop {
                        let pid = pe.th32_process_id;
                        let parent_pid = pe.th32_parent_process_id;
                        let threads = pe.cnt_threads;
                        if pid > 4 {
                            let len = pe
                                .sz_exe_file
                                .iter()
                                .position(|&c| c == 0)
                                .unwrap_or(pe.sz_exe_file.len());
                            let name = String::from_utf16_lossy(&pe.sz_exe_file[..len]);
                            let mut exe_path = String::new();
                            let mut ram_mb = 0.0;
                            let mut disk_kbs = 0.0;
                            let mut cpu_pct = 0.0;
                            let mut handles = 0u32;
                            let mut prio = ProcPriority::Normal;
                            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
                            if h != 0 {
                                let mut c_ft: FileTime = zeroed();
                                let mut e_ft: FileTime = zeroed();
                                let mut k_ft: FileTime = zeroed();
                                let mut u_ft: FileTime = zeroed();
                                let got_times = GetProcessTimes(h, &mut c_ft, &mut e_ft, &mut k_ft, &mut u_ft) != 0;
                                let create_key = if got_times { c_ft.as_u64() } else { 0 };
                                if got_times
                                    && let Some(cached) = self.exe_path_cache.get(&(pid, create_key))
                                {
                                    exe_path = cached.clone();
                                    next_exe_cache.insert((pid, create_key), exe_path.clone());
                                } else {
                                    let mut pbuf = [0u16; 1024];
                                    let mut plen = pbuf.len() as u32;
                                    if QueryFullProcessImageNameW(h, 0, pbuf.as_mut_ptr(), &mut plen) != 0
                                        && plen > 0
                                    {
                                        exe_path = String::from_utf16_lossy(&pbuf[..plen as usize]);
                                    } else {
                                        let mut big = vec![0u16; 32_768];
                                        let mut blen = big.len() as u32;
                                        if QueryFullProcessImageNameW(h, 0, big.as_mut_ptr(), &mut blen) != 0
                                            && blen > 0
                                        {
                                            exe_path = String::from_utf16_lossy(&big[..blen as usize]);
                                        }
                                    }
                                    if got_times && !exe_path.is_empty() {
                                        next_exe_cache.insert((pid, create_key), exe_path.clone());
                                    }
                                }
                                let _ = GetProcessHandleCount(h, &mut handles);
                                let mut pmc: ProcessMemoryCountersEx = zeroed();
                                pmc.cb = size_of::<ProcessMemoryCountersEx>() as u32;
                                if K32GetProcessMemoryInfo(h, &mut pmc, pmc.cb) != 0 {
                                    let bytes = if pmc.private_usage > 0 {
                                        pmc.private_usage
                                    } else {
                                        pmc.working_set_size
                                    };
                                    ram_mb = bytes as f64 / (1024.0 * 1024.0);
                                }
                                let mut io: IoCounters = zeroed();
                                if GetProcessIoCounters(h, &mut io) != 0 {
                                    let cur_io = io
                                        .read_transfer_count
                                        .saturating_add(io.write_transfer_count);
                                    if let Some(&prev_io) = self.prev_proc_io.get(&pid) {
                                        let delta = cur_io.saturating_sub(prev_io);
                                        disk_kbs = (delta as f64 / 1024.0) / elapsed_s;
                                    }
                                    next_io.insert(pid, cur_io);
                                }
                                if got_times {
                                    let p_tot = k_ft.as_u64().saturating_add(u_ft.as_u64());
                                    if let Some(&prev) = self.prev_proc_time.get(&pid)
                                        && d_total > 0
                                    {
                                        let dp = p_tot.saturating_sub(prev);
                                        cpu_pct =
                                            (dp as f64 / d_total as f64 * 100.0).clamp(0.0, 100.0);
                                    }
                                    next_times.insert(pid, p_tot);
                                }
                                let pc = GetPriorityClass(h);
                                prio = match pc {
                                    IDLE_PRIORITY_CLASS => ProcPriority::Eco,
                                    BELOW_NORMAL_PRIORITY_CLASS => ProcPriority::Below,
                                    ABOVE_NORMAL_PRIORITY_CLASS => ProcPriority::Above,
                                    HIGH_PRIORITY_CLASS => ProcPriority::High,
                                    _ => ProcPriority::Normal,
                                };
                                let _ = CloseHandle(h);
                            }
                            let vram_mb = vram_by_pid.get(&pid).copied().unwrap_or(0.0);
                            let protected = is_protected_process(pid, self_pid, &name);
                            procs.push(ProcItem {
                                pid,
                                parent_pid,
                                threads,
                                handles,
                                name,
                                exe_path,
                                cpu_pct,
                                ram_mb,
                                disk_kbs,
                                vram_mb,
                                prio,
                                protected,
                            });
                        }
                        if Process32NextW(snap, &mut pe) == 0 {
                            break;
                        }
                    }
                }
                let _ = CloseHandle(snap);
            }
        }
        self.prev_proc_time = next_times;
        self.prev_proc_io = next_io;
        self.exe_path_cache = next_exe_cache;

        let basis = if full_audit || self.cached_basis.is_none() {
            let fresh = nt_basis::audit_nt_basis();
            self.cached_basis = Some(fresh.clone());
            fresh
        } else {
            let mut b = self.cached_basis.clone().unwrap_or_else(nt_basis::audit_nt_basis);
            b.memory = nt_basis::query_memory_lists();
            if let Some(tr) = nt_basis::query_timer_resolution() {
                b.timer = tr;
            }
            b
        };
        let ram_total_gb = basis.memory.total_phys_mib as f64 / 1024.0;
        let ram_avail_gb = basis.memory.avail_phys_mib as f64 / 1024.0;
        let ram_used_gb = (ram_total_gb - ram_avail_gb).max(0.0);

        let mut ipc_online = false;
        let mut daemon_elevated = false;
        let mut fg_switches = 0u64;
        if let Ok(j) = rustwin_vram::ipc::send_request("{\"cmd\":\"basis.status\"}", 60) {
            ipc_online = true;
            daemon_elevated = j.contains("\"elevated\":true");
            fg_switches = rustwin_vram::ipc::ipc_get_u64(&j, "fg_switches").unwrap_or(0);
        }

        let gpu_ext = read_gpu_extended_telemetry(ipc_online);

        SystemSnapshot {
            cpu_name: rustwin_vram::paths::cpu_brand_name().to_string(),
            cpu_total_pct,
            ram_used_gb,
            ram_total_gb,
            ram_pct: basis.memory.memory_load_pct,
            vram_used_mb: vram.used_mib() as f64,
            vram_total_mb: vram.total_mib() as f64,
            vram_adapter: vram
                .adapter
                .map_or_else(|| "GPU".into(), |a| a.name),
            gpu_temp_c: gpu_ext.temp_c,
            gpu_power_w: gpu_ext.power_w,
            gpu_power_limit_w: gpu_ext.power_limit_w,
            gpu_gfx_mhz: gpu_ext.gfx_mhz,
            gpu_mem_mhz: gpu_ext.mem_mhz,
            gpu_pstate: gpu_ext.pstate,
            timer_ms: basis.timer.current_ms(),
            ipc_online,
            daemon_elevated,
            fg_switches,
            anti_cheat_paused_by: gpu_ext.anti_cheat_paused_by,
            standby_mib: basis.memory.standby_mib,
            free_mib: basis.memory.free_plus_zero_mib(),
            disks: query_disks(),
            procs,
            basis,
        }
    }
}

pub fn is_protected_process(pid: u32, self_pid: u32, name: &str) -> bool {
    if pid <= 4 || pid == self_pid {
        return true;
    }
    if rustwin_vram::is_protected_app(name) {
        return true;
    }
    matches!(
        name.to_ascii_lowercase().as_str(),
        "system"
            | "smss.exe"
            | "csrss.exe"
            | "wininit.exe"
            | "winlogon.exe"
            | "services.exe"
            | "lsass.exe"
            | "dwm.exe"
            | "svchost.exe"
            | "rustyfiles.exe"
            | "rustyfiles-shellguard.exe"
            | "rustwind.exe"
            | "rustwin-bar.exe"
            | "rustwin-hub.exe"
    )
}

pub fn kill_process_safe(pid: u32, name: &str, lang: Lang) -> Result<String, String> {
    if is_protected_process(pid, std::process::id(), name) {
        return Err(format!("{}: {name}", tr(lang, "Защищённый системный процесс", "Protected system process")));
    }
    unsafe {
        let h = OpenProcess(PROCESS_TERMINATE, 0, pid);
        if h == 0 {
            return Err(format!(
                "{} {name} (PID {pid})",
                tr(lang, "Нет прав завершить — запустите от Админа:", "Access denied (try Run as Admin):")
            ));
        }
        let ok = TerminateProcess(h, 1) != 0;
        let _ = CloseHandle(h);
        if ok {
            Ok(format!("{}: {name} (PID {pid})", tr(lang, "Завершён", "Terminated")))
        } else {
            Err(format!("{} {name} (PID {pid})", tr(lang, "Не удалось завершить", "Failed to terminate")))
        }
    }
}

pub fn kill_process_tree(root_pid: u32, root_name: &str, procs: &[ProcItem], lang: Lang) -> Result<String, String> {
    if is_protected_process(root_pid, std::process::id(), root_name) {
        return Err(format!("{}: {root_name}", tr(lang, "Защищённый системный процесс", "Protected system process")));
    }
    let mut to_kill: Vec<(u32, String)> = vec![(root_pid, root_name.to_string())];
    let mut seen: HashSet<u32> = HashSet::new();
    seen.insert(root_pid);
    let mut idx = 0usize;
    while idx < to_kill.len() {
        let cur = to_kill[idx].0;
        idx += 1;
        for p in procs {
            if p.parent_pid == cur && !seen.contains(&p.pid) && !p.protected {
                seen.insert(p.pid);
                to_kill.push((p.pid, p.name.clone()));
            }
        }
    }
    let mut killed = 0usize;
    for (pid, name) in to_kill.into_iter().rev() {
        if kill_process_safe(pid, &name, lang).is_ok() {
            killed += 1;
        }
    }
    if killed > 0 {
        Ok(format!(
            "{} {root_name} ({killed} {})",
            tr(lang, "Завершено дерево", "Killed process tree"),
            tr(lang, "проц.", "proc(s)")
        ))
    } else {
        Err(format!("{} {root_name}", tr(lang, "Не удалось завершить дерево", "Failed to kill tree")))
    }
}

pub fn set_process_priority_class(pid: u32, name: &str, cls: u32, lang: Lang) -> Result<String, String> {
    if is_protected_process(pid, std::process::id(), name) {
        return Err(format!("{}: {name}", tr(lang, "Системный процесс защищён", "System process protected")));
    }
    if cls == IDLE_PRIORITY_CLASS {
        if set_process_eco_qos(pid, true) {
            return Ok(format!("{name} (PID {pid}) → EcoQoS"));
        }
        return Err(format!("{} {name}", tr(lang, "Не удалось сменить приоритет", "Failed to set priority")));
    }
    let _ = set_process_eco_qos(pid, false);
    unsafe {
        let h = OpenProcess(PROCESS_SET_INFORMATION, 0, pid);
        if h == 0 {
            return Err(format!("{} {name} (PID {pid})", tr(lang, "Нет прав сменить приоритет", "Access denied")));
        }
        let ok = SetPriorityClass(h, cls) != 0;
        let _ = CloseHandle(h);
        if ok {
            let lbl = match cls {
                HIGH_PRIORITY_CLASS => tr(lang, "Высокий", "High"),
                ABOVE_NORMAL_PRIORITY_CLASS => tr(lang, "Выше нормы", "Above Normal"),
                BELOW_NORMAL_PRIORITY_CLASS => tr(lang, "Ниже нормы", "Below Normal"),
                _ => tr(lang, "Нормальный", "Normal"),
            };
            Ok(format!("{name} (PID {pid}) → {lbl}"))
        } else {
            Err(format!("{} {name}", tr(lang, "Не удалось сменить приоритет", "Failed to set priority")))
        }
    }
}

pub fn open_file_location(path: &str, lang: Lang) -> Result<String, String> {
    if path.is_empty() {
        return Err(tr(lang, "Путь недоступен (требуются права Админа)", "Path unavailable (try Run as Admin)").into());
    }
    let p = std::path::Path::new(path);
    if !p.exists() {
        return Err(format!("{}: {path}", tr(lang, "Файл не найден", "File not found")));
    }
    let rf = rustwin_vram::paths::resolve_rustyfiles_exe();
    let ok = if let Some(rf) = rf {
        Command::new(&rf)
            .arg("--select")
            .arg(p)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .is_ok()
    } else {
        Command::new("explorer.exe")
            .arg(format!("/select,\"{path}\""))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .is_ok()
    };
    if ok {
        Ok(format!("{}: {path}", tr(lang, "Открыто", "Opened")))
    } else {
        Err(tr(lang, "Не удалось открыть расположение файла", "Failed to open file location").into())
    }
}

/// Opens a directory in sibling `rustyfiles.exe` (or falls back to `explorer.exe`).
pub fn open_folder_path(path: &str, lang: Lang) -> Result<String, String> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Err(tr(lang, "Папка установки не указана", "Install folder unavailable").into());
    }
    let p = std::path::Path::new(trimmed);
    if !p.is_dir() {
        return Err(format!("{}: {trimmed}", tr(lang, "Папка не найдена", "Folder not found")));
    }
    let rf = rustwin_vram::paths::resolve_rustyfiles_exe();
    let ok = if let Some(rf) = rf {
        Command::new(&rf)
            .arg(p)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .is_ok()
    } else {
        Command::new("explorer.exe")
            .arg(p)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .is_ok()
    };
    if ok {
        Ok(format!("{}: {trimmed}", tr(lang, "Открыто", "Opened")))
    } else {
        Err(tr(lang, "Не удалось открыть папку", "Failed to open folder").into())
    }
}

/// Opens a Windows URI or Control Panel applet (`ms-settings:...`, `appwiz.cpl`) via `ShellExecuteW`.
/// Call strictly outside any `RefCell` borrow (or from a background thread).
pub fn open_shell_target(target: &str) -> Result<(), String> {
    let verb_w = to_wide_nul("open");
    let file_w = to_wide_nul(target);
    let rc = unsafe {
        ShellExecuteW(0, verb_w.as_ptr(), file_w.as_ptr(), null(), null(), SW_SHOWNORMAL)
    };
    if rc > 32 {
        Ok(())
    } else {
        Err(format!("ShellExecuteW failed for `{target}` (code {rc})"))
    }
}

pub fn relaunch_as_admin() -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let verb = to_wide_nul("runas");
    let file = to_wide_nul(&exe.to_string_lossy());
    unsafe { ShellExecuteW(0, verb.as_ptr(), file.as_ptr(), null(), null(), SW_SHOWNORMAL) > 32 }
}

/// Typed outcome for elevated `rustwin.exe` execution via `ShellExecuteExW`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ElevatedCliError {
    Cancelled,
    PendingTimeout,
    Failed(String),
}

impl std::fmt::Display for ElevatedCliError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Cancelled => f.write_str("UAC elevation cancelled by user"),
            Self::PendingTimeout => {
                f.write_str("Elevated command still running after 30s timeout")
            }
            Self::Failed(s) => f.write_str(s),
        }
    }
}

fn classify_elevated_wait_result(
    wait_rc: u32,
    exit_code: Option<u32>,
) -> Result<bool, ElevatedCliError> {
    if wait_rc == WAIT_OBJECT_0 {
        match exit_code {
            Some(code) => Ok(code == 0),
            None => Err(ElevatedCliError::Failed(
                "GetExitCodeProcess failed after child exit".into(),
            )),
        }
    } else if wait_rc == WAIT_TIMEOUT {
        Err(ElevatedCliError::PendingTimeout)
    } else {
        Err(ElevatedCliError::Failed(format!(
            "WaitForSingleObject failed (rc=0x{wait_rc:08X})"
        )))
    }
}

/// Launches sibling `rustwin.exe` elevated via `ShellExecuteExW("runas", SEE_MASK_NOCLOSEPROCESS, SW_HIDE)`,
/// waits up to 30 s for completion, and returns the real process exit status (`Ok(exit_code == 0)`).
/// Never fakes `Ok(true)` on timeout or missing handle.
pub fn launch_cli_elevated_hidden(params: &str) -> Result<bool, ElevatedCliError> {
    struct OwnedHandle(isize);
    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if self.0 != 0 && self.0 != INVALID_HANDLE_VALUE {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    let exe = rustwin_vram::paths::sibling_exe("rustwin.exe");
    if !exe.is_file() {
        return Err(ElevatedCliError::Failed("rustwin.exe not found".into()));
    }
    let verb = to_wide_nul("runas");
    let file = to_wide_nul(&exe.to_string_lossy());
    let args_w = to_wide_nul(params);

    let mut sei: ShellExecuteInfoW = unsafe { zeroed() };
    sei.cb_size = size_of::<ShellExecuteInfoW>() as u32;
    sei.f_mask = SEE_MASK_NOCLOSEPROCESS;
    sei.lp_verb = verb.as_ptr();
    sei.lp_file = file.as_ptr();
    sei.lp_parameters = args_w.as_ptr();
    sei.n_show = SW_HIDE;

    let ok = unsafe { ShellExecuteExW(&mut sei) };
    if ok == 0 {
        let err = unsafe { GetLastError() };
        if err == ERROR_CANCELLED {
            return Err(ElevatedCliError::Cancelled);
        }
        return Err(ElevatedCliError::Failed(format!(
            "ShellExecuteExW(runas) failed (Win32 error {err})"
        )));
    }
    if sei.h_process == 0 || sei.h_process == INVALID_HANDLE_VALUE {
        return Err(ElevatedCliError::PendingTimeout);
    }
    let proc_guard = OwnedHandle(sei.h_process);
    let wait_rc = unsafe { WaitForSingleObject(proc_guard.0, ELEVATED_CLI_WAIT_TIMEOUT_MS) };
    let exit_code = if wait_rc == WAIT_OBJECT_0 {
        let mut code: u32 = 1;
        if unsafe { GetExitCodeProcess(proc_guard.0, &mut code) } != 0 {
            Some(code)
        } else {
            None
        }
    } else {
        None
    };
    classify_elevated_wait_result(wait_rc, exit_code)
}

const SUPERVISOR_TASK_NAME: &str = "RustWin OS Core Supervisor";

/// Pure guard: Hub may only spawn a direct Medium-IL `rustwind.exe` when
/// BOTH IPC ping fails AND no `RustWin OS Core Supervisor` scheduled task exists.
pub fn should_spawn_direct_daemon(ping_ok: bool, has_supervisor_task: bool) -> bool {
    !ping_ok && !has_supervisor_task
}

fn supervisor_task_exists() -> bool {
    let schtasks = system32_exe("schtasks.exe");
    Command::new(&schtasks)
        .args(["/Query", "/TN", SUPERVISOR_TASK_NAME])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .is_ok_and(|s| s.success())
}

pub fn ensure_rustwind_running() {
    let ping_ok = rustwin_vram::ipc::send_request("{\"cmd\":\"ping\"}", 60)
        .is_ok_and(|r| r.contains("\"pong\":true"));
    if ping_ok {
        return;
    }
    let has_supervisor = supervisor_task_exists();
    if !should_spawn_direct_daemon(ping_ok, has_supervisor) {
        return;
    }
    let daemon = rustwin_vram::paths::sibling_exe("rustwind.exe");
    if daemon.is_file() {
        let _ = rustwin_vram::nt_basis::spawn_medium_integrity(&daemon, &[], true);
    }
}

/// Live state of the 8 built-in RustWin OS modules surfaced in `Плагины -> Модули RustWin`.
#[derive(Debug, Clone)]
pub struct RustWinModulesState {
    pub snip_annotate: bool,
    pub palette_hotkeys: bool,
    pub clipboard_history: bool,
    pub stage_a_floating_wings: bool,
    pub active_border: bool,
    pub pad_registered: bool,
    pub gpu_lease_auto_yield: bool,
    pub mcp_exe_present: bool,
    pub daemon_online: bool,
    pub hotkeys_profile: String,
    pub snip_shortcut: String,
    pub palette_shortcut: String,
    pub bar_shortcut: String,
}

impl Default for RustWinModulesState {
    fn default() -> Self {
        Self {
            snip_annotate: true,
            palette_hotkeys: true,
            clipboard_history: false,
            stage_a_floating_wings: false,
            active_border: false,
            pad_registered: false,
            gpu_lease_auto_yield: false,
            mcp_exe_present: false,
            daemon_online: false,
            hotkeys_profile: "auto".into(),
            snip_shortcut: "PrintScreen / Win+Shift+Alt+S".into(),
            palette_shortcut: "Win+Alt+Space".into(),
            bar_shortcut: "Win+Alt+Q".into(),
        }
    }
}

/// Reads `rustwin-os.toml` from canonical user manifest candidates (`per_user_data_dir()` first).
pub fn read_effective_manifest_raw() -> String {
    for cand in rustwin_vram::paths::user_manifest_candidates() {
        if let Ok(raw) = fs::read_to_string(&cand) {
            return raw;
        }
    }
    fs::read_to_string(rustwin_vram::paths::data_dir().join("rustwin-os.toml")).unwrap_or_default()
}

/// Checks whether RustWin Pad is currently registered under HKCU (`RustWinPad.File`).
pub fn is_rustwin_pad_registered() -> bool {
    let sub = to_wide_nul(r"Software\Classes\RustWinPad.File\shell\open\command");
    let mut hkey: isize = 0;
    let ok = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, sub.as_ptr(), 0, KEY_READ, &mut hkey) } == 0
        && hkey != 0;
    if ok {
        unsafe {
            let _ = RegCloseKey(hkey);
        }
    }
    ok
}

/// Parses root-level boolean/string module keys from `rustwin-os.toml` cleanly.
pub fn parse_modules_from_manifest(raw: &str) -> RustWinModulesState {
    let mut st = RustWinModulesState::default();
    let mut look_mode: Option<String> = None;
    let mut explicit_wings: Option<bool> = None;
    let mut explicit_border: Option<bool> = None;
    let mut explicit_palette_hk: Option<bool> = None;
    let mut snip_ctrl_shift_s = false;
    for line in raw.lines() {
        let clean = line.split('#').next().unwrap_or("").trim();
        if clean.is_empty() {
            continue;
        }
        if clean.starts_with('[') && clean.ends_with(']') {
            break;
        }
        let Some((k, v)) = clean.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim().trim_matches('"').trim_matches('\'');
        let is_true = val.eq_ignore_ascii_case("true");
        let is_false = val.eq_ignore_ascii_case("false");
        match key {
            "snip_annotate" if is_true || is_false => st.snip_annotate = is_true,
            "snip_ctrl_shift_s" if is_true || is_false => snip_ctrl_shift_s = is_true,
            "palette_hotkeys" if is_true || is_false => explicit_palette_hk = Some(is_true),
            "clipboard_history" if is_true || is_false => st.clipboard_history = is_true,
            "stage_a_floating_wings" if is_true || is_false => explicit_wings = Some(is_true),
            "active_border" if is_true || is_false => explicit_border = Some(is_true),
            "gpu_lease_auto_yield" if is_true || is_false => st.gpu_lease_auto_yield = is_true,
            "look_mode" => look_mode = Some(val.to_ascii_lowercase()),
            "hotkeys_profile" => st.hotkeys_profile = val.to_ascii_lowercase(),
            _ => {}
        }
    }
    st.palette_hotkeys = explicit_palette_hk.unwrap_or(!st.hotkeys_profile.eq_ignore_ascii_case("off"));
    match look_mode.as_deref() {
        Some("classic") => {
            st.stage_a_floating_wings = explicit_wings.unwrap_or(false);
            st.active_border = explicit_border.unwrap_or(false);
        }
        Some("full") => {
            st.stage_a_floating_wings = explicit_wings.unwrap_or(true);
            st.active_border = explicit_border.unwrap_or(true);
        }
        _ => {
            st.stage_a_floating_wings = explicit_wings.unwrap_or(false);
            st.active_border = explicit_border.unwrap_or(true);
        }
    }
    let classic = st.hotkeys_profile.eq_ignore_ascii_case("classic");
    let off = st.hotkeys_profile.eq_ignore_ascii_case("off");
    st.snip_shortcut = if off || !st.snip_annotate {
        "—".into()
    } else if snip_ctrl_shift_s {
        "Ctrl+Shift+S".into()
    } else {
        "PrintScreen / Win+Shift+Alt+S".into()
    };
    st.palette_shortcut = if off || !st.palette_hotkeys {
        "—".into()
    } else if classic {
        "Ctrl+Shift+Space".into()
    } else {
        "Win+Alt+Space".into()
    };
    st.bar_shortcut = if off {
        "—".into()
    } else if classic {
        "Ctrl+Alt+Q".into()
    } else {
        "Win+Alt+Q".into()
    };
    st
}

/// Collects live module states from `rustwind` IPC (when online) with fallback to `rustwin-os.toml` + HKCU.
pub fn collect_rustwin_modules_state() -> RustWinModulesState {
    let raw = read_effective_manifest_raw();
    let mut st = parse_modules_from_manifest(&raw);
    st.pad_registered = is_rustwin_pad_registered();
    st.mcp_exe_present = rustwin_vram::paths::sibling_exe("rustwin-mcp.exe").is_file();

    if let Ok(ap) = rustwin_vram::ipc::query_autopilot_status_via_ipc() {
        st.daemon_online = true;
        st.gpu_lease_auto_yield = ap.enabled;
    } else if rustwin_vram::ipc::send_request("{\"cmd\":\"ping\"}", 60)
        .is_ok_and(|r| r.contains("\"pong\":true"))
    {
        st.daemon_online = true;
    }
    // Check live hotkey bindings for exact registered shortcuts (never invent shortcuts!)
    let bindings = read_hotkey_bindings();
    for (id, chord, ok) in &bindings {
        if !*ok {
            continue;
        }
        let key_only = chord.split(" (").next().unwrap_or(chord).trim();
        let low = chord.to_ascii_lowercase();
        let id_low = id.to_ascii_lowercase();
        if (low.contains("palette") && !low.contains("ai")) || id_low == "3" {
            st.palette_shortcut = key_only.to_string();
        } else if low.contains("quick settings") || id_low == "9" {
            st.bar_shortcut = key_only.to_string();
        } else if low.contains("snip") || id_low == "40" || id_low == "41" {
            st.snip_shortcut = key_only.to_string();
        }
    }
    st
}

/// Updates or inserts root-level boolean keys in a TOML manifest string (strictly before any `[section]`).
pub fn upsert_manifest_bool_keys(raw: &str, updates: &[(&str, bool)]) -> String {
    let mut remaining: Vec<(&str, bool)> = updates.to_vec();
    let mut out: Vec<String> = Vec::new();
    let mut in_section = false;
    let mut inserted_before_section = false;

    for line in raw.lines() {
        let trimmed = line.split('#').next().unwrap_or("").trim();
        if !in_section && trimmed.starts_with('[') && trimmed.ends_with(']') {
            for (k, v) in remaining.drain(..) {
                out.push(format!("{k} = {v}"));
            }
            inserted_before_section = true;
            in_section = true;
            out.push(line.to_string());
            continue;
        }
        if !in_section
            && let Some((k, _)) = trimmed.split_once('=')
        {
            let kt = k.trim();
            if let Some(pos) = remaining.iter().position(|(uk, _)| *uk == kt) {
                let (uk, uv) = remaining.remove(pos);
                out.push(format!("{uk} = {uv}"));
                continue;
            }
        }
        out.push(line.to_string());
    }
    if !inserted_before_section {
        for (k, v) in remaining {
            out.push(format!("{k} = {v}"));
        }
    }
    let mut res = out.join("\n");
    if !res.ends_with('\n') {
        res.push('\n');
    }
    res
}

/// Atomically persists boolean module toggles to `%LOCALAPPDATA%\RustWin\data\rustwin-os.toml`
/// (and active `data_dir()` when different & writable) with reparse-point safety, then notifies `rustwind`.
pub fn persist_manifest_bool_keys(updates: &[(&str, bool)], reload_hotkeys: bool) -> Result<(), String> {
    let mut targets: Vec<PathBuf> = Vec::new();
    if let Some(user_dir) = rustwin_vram::paths::per_user_data_dir() {
        targets.push(user_dir.join("rustwin-os.toml"));
    }
    let active = rustwin_vram::paths::data_dir().join("rustwin-os.toml");
    if !targets.iter().any(|p| p == &active) && rustwin_vram::paths::has_no_reparse_in_chain(&active) {
        targets.push(active);
    }
    if targets.is_empty() {
        return Err("No safe manifest directory available".into());
    }
    let seed = read_effective_manifest_raw();
    let base = if seed.trim().is_empty() {
        "# RustWin OS Declarative State Manifest\nmode = \"workstation\"\n".to_string()
    } else {
        seed
    };
    let next_body = upsert_manifest_bool_keys(&base, updates);
    let mut wrote_any = false;
    let mut last_err = String::new();
    for path in targets {
        if !rustwin_vram::paths::has_no_reparse_in_chain(&path) {
            continue;
        }
        if let Some(dir) = path.parent() {
            let _ = fs::create_dir_all(dir);
            let tmp = dir.join(format!("rustwin-os.mod.{}.tmp", std::process::id()));
            if !rustwin_vram::paths::has_no_reparse_in_chain(&tmp) {
                continue;
            }
            match fs::write(&tmp, &next_body).and_then(|()| fs::rename(&tmp, &path)) {
                Ok(()) => wrote_any = true,
                Err(e) => {
                    let _ = fs::remove_file(&tmp);
                    last_err = format!("{}: {e}", path.display());
                }
            }
        }
    }
    if !wrote_any {
        return Err(if last_err.is_empty() {
            "Failed to write rustwin-os.toml".into()
        } else {
            last_err
        });
    }
    if reload_hotkeys {
        let _ = rustwin_vram::ipc::send_request("{\"cmd\":\"hotkey.reload\"}", 180);
    }
    Ok(())
}

pub fn toggle_process_eco(pid: u32, name: &str, currently_eco: bool, lang: Lang) -> Result<String, String> {
    if is_protected_process(pid, std::process::id(), name) {
        return Err(format!("{}: {name}", tr(lang, "Системный процесс защищён", "System process protected")));
    }
    let next_eco = !currently_eco;
    if set_process_eco_qos(pid, next_eco) {
        Ok(format!(
            "{name} (PID {pid}) → {}",
            if next_eco {
                tr(lang, "ЭкоQoS", "EcoQoS")
            } else {
                tr(lang, "Нормальный", "Normal")
            }
        ))
    } else {
        Err(format!("{} {name} (PID {pid})", tr(lang, "Не удалось сменить приоритет", "Failed to change priority")))
    }
}

/// Native "Run new task" (`ShellExecuteW`) — closes the emergency shell-recovery gap permanently.
pub fn run_new_task(cmdline: &str, as_admin: bool, lang: Lang) -> Result<String, String> {
    let trimmed = cmdline.trim();
    if trimmed.is_empty() {
        return Err(tr(lang, "Введите команду (например: explorer.exe, cmd, wt)", "Enter a command (e.g. explorer.exe, cmd, wt)").into());
    }
    let (file, params) = if let Some(rest) = trimmed.strip_prefix('"') {
        if let Some((f, p)) = rest.split_once('"') {
            (f.trim(), p.trim())
        } else {
            (rest.trim(), "")
        }
    } else if let Some((f, p)) = trimmed.split_once(' ') {
        (f.trim(), p.trim())
    } else {
        (trimmed, "")
    };
    let verb_w = to_wide_nul(if as_admin { "runas" } else { "open" });
    let file_w = to_wide_nul(file);
    let params_w = to_wide_nul(params);
    let rc = unsafe {
        ShellExecuteW(
            0,
            verb_w.as_ptr(),
            file_w.as_ptr(),
            if params.is_empty() {
                null()
            } else {
                params_w.as_ptr()
            },
            null(),
            SW_SHOWNORMAL,
        )
    };
    if rc > 32 {
        Ok(format!("{}: {trimmed}", tr(lang, "Запущено", "Launched")))
    } else {
        Err(format!("{} «{trimmed}» (code {rc})", tr(lang, "Не удалось запустить", "Failed to launch")))
    }
}

pub fn lock_workstation() {
    unsafe {
        let _ = LockWorkStation();
    }
}

pub fn query_disks() -> Vec<DiskRow> {
    let mut out = Vec::new();
    for letter in rustwin_vram::paths::local_fixed_drives() {
        let root = to_wide_nul(&format!("{letter}:\\"));
        let mut avail = 0u64;
        let mut total = 0u64;
        let mut free = 0u64;
        let ok = unsafe { GetDiskFreeSpaceExW(root.as_ptr(), &mut avail, &mut total, &mut free) };
        if ok != 0 && total > 0 {
            let total_gb = total as f64 / (1024.0 * 1024.0 * 1024.0);
            let free_gb = avail as f64 / (1024.0 * 1024.0 * 1024.0);
            let used_pct = ((total.saturating_sub(avail)) as f64 / total as f64 * 100.0)
                .clamp(0.0, 100.0);
            out.push(DiskRow {
                letter,
                free_gb,
                total_gb,
                used_pct,
            });
        }
    }
    out
}

#[derive(Default)]
struct GpuExtendedTelemetry {
    temp_c: Option<u32>,
    power_w: Option<f32>,
    power_limit_w: Option<f32>,
    gfx_mhz: Option<u32>,
    mem_mhz: Option<u32>,
    pstate: Option<String>,
    anti_cheat_paused_by: Option<String>,
}

/// Parses `"anti_cheat_paused_by"` from daemon `status` / `ping` / `os.snapshot` JSON.
/// Returns `None` when the key is missing, `null`, or blank.
pub fn parse_anti_cheat_paused_by(raw_json: &str) -> Option<String> {
    rustwin_vram::ipc::ipc_get_str(raw_json, "anti_cheat_paused_by")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn parse_json_f32(raw: &str, key: &str) -> Option<f32> {
    let needle = format!("\"{key}\"");
    let pos = raw.find(&needle)?;
    let rest = raw[pos + needle.len()..].trim_start().strip_prefix(':')?.trim_start();
    if rest.starts_with("null") {
        return None;
    }
    let end = rest
        .find(|c: char| !c.is_ascii_digit() && c != '.' && c != '-')
        .unwrap_or(rest.len());
    rest[..end].parse::<f32>().ok().filter(|v| v.is_finite() && *v > 0.0)
}

fn read_gpu_extended_telemetry(ipc_online: bool) -> GpuExtendedTelemetry {
    let raw = if ipc_online {
        rustwin_vram::ipc::send_request("{\"cmd\":\"os.snapshot\",\"v\":1}", 60)
            .ok()
            .filter(|s| s.contains("\"ok\":true"))
    } else {
        None
    }
    .or_else(|| rustwin_vram::paths::read_daemon_state_file("rustwind-telemetry.json"))
    .unwrap_or_default();

    let mut anti_cheat_paused_by = parse_anti_cheat_paused_by(&raw);
    if anti_cheat_paused_by.is_none()
        && ipc_online
        && !raw.contains("\"anti_cheat_paused_by\"")
        && let Ok(status_json) = rustwin_vram::ipc::send_request("{\"cmd\":\"status\"}", 60)
    {
        anti_cheat_paused_by = parse_anti_cheat_paused_by(&status_json);
    }

    GpuExtendedTelemetry {
        temp_c: rustwin_vram::ipc::ipc_get_u32(&raw, "gpu_temp_c").filter(|&t| t > 0),
        power_w: parse_json_f32(&raw, "gpu_power_w"),
        power_limit_w: parse_json_f32(&raw, "gpu_power_limit_w"),
        gfx_mhz: rustwin_vram::ipc::ipc_get_u32(&raw, "gpu_gfx_mhz").filter(|&m| m > 0),
        mem_mhz: rustwin_vram::ipc::ipc_get_u32(&raw, "gpu_mem_mhz").filter(|&m| m > 0),
        pstate: rustwin_vram::ipc::ipc_get_str(&raw, "gpu_pstate").filter(|s| !s.is_empty()),
        anti_cheat_paused_by,
    }
}

/// Auto-detects standard Program Files NVIDIA App / Control Panel path (zero hardcoded usernames)
/// and launches it via `ShellExecuteW`.
pub fn open_nvidia_app(lang: Lang) -> Result<String, String> {
    let pf = std::env::var_os("ProgramFiles")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(format!(
                "{}:\\Program Files",
                rustwin_vram::paths::system_drive_letter()
            ))
        });
    let candidates = [
        pf.join(r"NVIDIA Corporation\NVIDIA App\CEF\NVIDIA App.exe"),
        pf.join(r"NVIDIA Corporation\NVIDIA GeForce Experience\NVIDIA GeForce Experience.exe"),
    ];
    let target = candidates
        .into_iter()
        .find(|p| p.is_file())
        .map_or_else(|| "nvcplui.exe".to_string(), |p| p.to_string_lossy().into_owned());
    let verb_w = to_wide_nul("open");
    let file_w = to_wide_nul(&target);
    let rc = unsafe {
        ShellExecuteW(0, verb_w.as_ptr(), file_w.as_ptr(), null(), null(), SW_SHOWNORMAL)
    };
    if rc > 32 {
        Ok(tr(lang, "Открыто приложение NVIDIA", "Opened NVIDIA App").into())
    } else {
        Err(tr(lang, "NVIDIA App / Панель управления не найдены", "NVIDIA App / Control Panel not found").into())
    }
}

unsafe extern "system" fn enum_brightness_cb(
    hmon: isize,
    _hdc: isize,
    _rc: *const c_void,
    data: isize,
) -> i32 {
    let out = unsafe { &mut *(data as *mut Option<u32>) };
    if out.is_some() {
        return 0;
    }
    let mut cnt = 0u32;
    if unsafe { GetNumberOfPhysicalMonitorsFromHMONITOR(hmon, &mut cnt) } == 0 || cnt == 0 {
        return 1;
    }
    let mut mons = vec![
        PhysicalMonitor {
            h_physical_monitor: 0,
            sz_physical_monitor_description: [0; 128],
        };
        cnt.min(4) as usize
    ];
    if unsafe { GetPhysicalMonitorsFromHMONITOR(hmon, mons.len() as u32, mons.as_mut_ptr()) } != 0 {
        for m in &mons {
            let (mut mn, mut cur, mut mx) = (0u32, 0u32, 0u32);
            if unsafe { GetMonitorBrightness(m.h_physical_monitor, &mut mn, &mut cur, &mut mx) } != 0
                && mx > mn
            {
                let pct = ((cur.saturating_sub(mn) as f64) / ((mx - mn) as f64) * 100.0).round() as u32;
                *out = Some(pct.min(100));
                break;
            }
        }
        unsafe {
            let _ = DestroyPhysicalMonitors(mons.len() as u32, mons.as_ptr());
        }
    }
    if out.is_some() { 0 } else { 1 }
}

/// Native zero-subprocess brightness probe (laptop `\\.\LCD` first, then multi-monitor DDC/CI).
/// Fixes the multi-monitor bug where monitor 0 (`supported:false, pct:0`) masked a working monitor 1.
pub fn query_brightness_in_process() -> Option<u32> {
    if let Some(lcd) = rustwin_vram::os_native::query_laptop_lcd_brightness() {
        return Some(lcd.min(100));
    }
    let mut found: Option<u32> = None;
    unsafe {
        let _ = EnumDisplayMonitors(0, null(), enum_brightness_cb, (&raw mut found) as isize);
    }
    found
}

pub fn copy_text_to_clipboard(text: &str) -> bool {
    const CF_UNICODETEXT: u32 = 13;
    const GMEM_MOVEABLE: u32 = 0x0002;
    let wide = to_wide_nul(text);
    let bytes = wide.len() * 2;
    unsafe {
        if OpenClipboard(0) == 0 {
            return false;
        }
        if EmptyClipboard() == 0 {
            let _ = CloseClipboard();
            return false;
        }
        let hmem = GlobalAlloc(GMEM_MOVEABLE, bytes);
        if hmem == 0 {
            let _ = CloseClipboard();
            return false;
        }
        let ptr = GlobalLock(hmem).cast::<u8>();
        if ptr.is_null() {
            let _ = GlobalFree(hmem);
            let _ = CloseClipboard();
            return false;
        }
        std::ptr::copy_nonoverlapping(wide.as_ptr().cast::<u8>(), ptr, bytes);
        let _ = GlobalUnlock(hmem);
        let ok = SetClipboardData(CF_UNICODETEXT, hmem) != 0;
        if !ok {
            let _ = GlobalFree(hmem);
        }
        let _ = CloseClipboard();
        ok
    }
}

pub fn parse_dnd_policy(raw: &str) -> bool {
    raw.lines().any(|l| {
        let mut p = l.trim().split('\t');
        p.next().is_some_and(|k| k.eq_ignore_ascii_case("dnd"))
            && p.next()
                .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
    })
}

/// Parses the effective Dual-Look mode (`"classic"` or `"full"`) from `rustwin-os.toml`,
/// matching the exact precedence of `rustwin look status`:
/// 1. Explicit root-level `look_mode` (`classic|windows|native` or `full|rustwin|cosmic`).
/// 2. Legacy fallback: `"full"` iff `active_border` (default `true`) AND `stage_a_floating_wings` (default `false`) are both `true`.
/// 3. Default: `"classic"`.
pub fn parse_look_mode_from_manifest(raw: &str) -> String {
    let mut explicit: Option<&'static str> = None;
    let mut active_border: Option<bool> = None;
    let mut floating_wings: Option<bool> = None;
    for line in raw.lines() {
        let clean = line.split('#').next().unwrap_or("").trim();
        if clean.starts_with('[') && clean.ends_with(']') {
            break;
        }
        if let Some((k, v)) = clean.split_once('=') {
            let val = v.trim().trim_matches('"').trim_matches('\'');
            match k.trim() {
                "look_mode" => match val.to_ascii_lowercase().as_str() {
                    "classic" | "windows" | "native" => explicit = Some("classic"),
                    "full" | "rustwin" | "cosmic" => explicit = Some("full"),
                    _ => {}
                },
                "active_border" => {
                    if val.eq_ignore_ascii_case("true") {
                        active_border = Some(true);
                    } else if val.eq_ignore_ascii_case("false") {
                        active_border = Some(false);
                    }
                }
                "stage_a_floating_wings" => {
                    if val.eq_ignore_ascii_case("true") {
                        floating_wings = Some(true);
                    } else if val.eq_ignore_ascii_case("false") {
                        floating_wings = Some(false);
                    }
                }
                _ => {}
            }
        }
    }
    if let Some(mode) = explicit {
        return mode.to_string();
    }
    if active_border.unwrap_or(true) && floating_wings.unwrap_or(false) {
        "full".to_string()
    } else {
        "classic".to_string()
    }
}

pub fn read_settings_snapshot(
    audio: &crate::audio::AudioSnapshot,
    probe_ddc: bool,
    prev_brightness: (bool, u32),
    prev_hz: &[u32],
) -> SettingsState {
    let mut s = SettingsState::default();
    let dc = fs::read_to_string(rustwin_vram::data_dir().join("display-comfort.toml"))
        .unwrap_or_default();
    for line in dc.lines() {
        if let Some((k, v)) = line.split_once('=') {
            let val = v.trim().trim_matches('"');
            match k.trim() {
                "night_enabled" => s.night_on = val == "true",
                "night_strength" => {
                    if let Ok(n) = val.parse::<u32>() {
                        s.night_strength = n.min(100);
                    }
                }
                _ => {}
            }
        }
    }
    let manifest = read_effective_manifest_raw();
    for line in manifest.lines() {
        let clean = line.split('#').next().unwrap_or("").trim();
        if clean.starts_with('[') && clean.ends_with(']') {
            break;
        }
        if let Some((k, v)) = clean.split_once('=') {
            let val = v.trim().trim_matches('"');
            match k.trim() {
                "mode" => s.os_mode = val.to_string(),
                "hotkeys_profile" => s.hotkeys_profile = val.to_ascii_lowercase(),
                _ => {}
            }
        }
    }
    s.look_mode = parse_look_mode_from_manifest(&manifest);
    s.hdr_active = rustwin_vram::os_native::is_hdr_or_acm_active();
    s.altgr_detected = rustwin_vram::os_native::detect_altgr_keyboard_layout();
    let np = fs::read_to_string(rustwin_vram::data_dir().join("notify-policy.tsv"))
        .unwrap_or_default();
    let policy_dnd = parse_dnd_policy(&np);
    let win_banners = crate::notifs::read_global_banners();
    s.dnd_on = crate::notifs::combine_unified_dnd(policy_dnd, win_banners);
    s.display_mode = rustwin_vram::display_mode::current_display_mode();
    // 100% in-process audio + on-demand DDC/CI brightness & Hz enumeration (zero periodic stutters!)
    s.volume_pct = audio.master_pct.min(100);
    s.muted = audio.master_muted;
    if probe_ddc {
        match query_brightness_in_process() {
            Some(pct) => {
                s.brightness_supported = true;
                s.brightness_pct = pct;
            }
            None => {
                s.brightness_supported = false;
            }
        }
        s.available_hz = rustwin_vram::display_mode::list_refresh_rates_for_current_res();
    } else {
        s.brightness_supported = prev_brightness.0;
        s.brightness_pct = prev_brightness.1;
        s.available_hz = prev_hz.to_vec();
    }
    s
}

/// Runs `rustwin.exe` in background and invokes `on_done(ok)` with the real exit code.
pub fn run_cli_bg_checked(args: Vec<String>, on_done: impl FnOnce(bool) + Send + 'static) {
    let mut cb = Some(on_done);
    let spawned = std::thread::Builder::new()
        .name("rustwin-hub-cli".into())
        .spawn(move || {
            let cli = rustwin_vram::paths::sibling_exe("rustwin.exe");
            let ok = cli.is_file()
                && Command::new(&cli)
                    .args(&args)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .creation_flags(CREATE_NO_WINDOW)
                    .status()
                    .is_ok_and(|s| s.success());
            if let Some(f) = cb.take() {
                f(ok);
            }
        });
    if spawned.is_err() {
        // Thread never started — closure was dropped cleanly before spawn; nothing left hung.
    }
}

pub fn run_cli_bg(args: Vec<String>) {
    run_cli_bg_checked(args, |_| {});
}

/// Persists `hotkeys_profile` in `data_dir()/rustwin-os.toml` and reloads `rustwind` hotkeys live.
pub fn save_hotkeys_profile(profile: &str) {
    let norm = match profile.trim().to_ascii_lowercase().as_str() {
        "safe" => "safe",
        "classic" => "classic",
        "off" => "off",
        _ => "auto",
    };
    let dir = rustwin_vram::data_dir();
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
            if t.split_once('=').is_some_and(|(k, _)| k.trim() == "hotkeys_profile") {
                found = true;
                format!("hotkeys_profile = \"{norm}\"")
            } else {
                l.to_string()
            }
        })
        .collect();
    if !found {
        lines.push(format!("hotkeys_profile = \"{norm}\""));
    }
    let tmp = dir.join(format!("rustwin-os.{}.tmp", std::process::id()));
    if fs::write(&tmp, lines.join("\n") + "\n").is_ok() && fs::rename(&tmp, &path).is_err() {
        let _ = fs::remove_file(&tmp);
    }
    let _ = std::thread::spawn(|| {
        let _ = rustwin_vram::ipc::send_request("{\"cmd\":\"hotkey.reload\"}", 180);
    });
}

/// Returns `true` only on truly fresh installs (no `onboarding-done.txt` and no `rustwin-os.toml`).
pub fn is_onboarding_needed() -> bool {
    let dir = rustwin_vram::data_dir();
    !dir.join("onboarding-done.txt").is_file() && !dir.join("rustwin-os.toml").is_file()
}

pub fn mark_onboarding_done() {
    let dir = rustwin_vram::data_dir();
    let _ = fs::create_dir_all(&dir);
    let p = dir.join("onboarding-done.txt");
    let tmp = dir.join(format!("onboarding-done.{}.tmp", std::process::id()));
    if fs::write(&tmp, concat!("v", env!("CARGO_PKG_VERSION"), "\n")).is_ok()
        && fs::rename(&tmp, &p).is_err()
    {
        let _ = fs::remove_file(&tmp);
    }
}

// ---------------- Native In-Process Startup Manager ----------------

fn read_approved_map(root: isize, subkey: &str) -> HashMap<String, bool> {
    let mut map = HashMap::new();
    let wsub = to_wide_nul(subkey);
    let mut hkey: isize = 0;
    if unsafe { RegOpenKeyExW(root, wsub.as_ptr(), 0, KEY_READ | KEY_WOW64_64KEY, &mut hkey) } != 0
        || hkey == 0
    {
        return map;
    }
    let mut idx = 0u32;
    loop {
        let mut name_buf = [0u16; 260];
        let mut name_len = name_buf.len() as u32;
        let mut ty = 0u32;
        let mut data = [0u8; 32];
        let mut data_len = data.len() as u32;
        let rc = unsafe {
            RegEnumValueW(
                hkey,
                idx,
                name_buf.as_mut_ptr(),
                &mut name_len,
                null_mut(),
                &mut ty,
                data.as_mut_ptr(),
                &mut data_len,
            )
        };
        if rc != 0 {
            break;
        }
        idx += 1;
        if ty == REG_BINARY && data_len >= 1 {
            let n = String::from_utf16_lossy(&name_buf[..name_len as usize]);
            let enabled = data[0] == 2 || data[0] == 6;
            map.insert(n.to_ascii_lowercase(), enabled);
        }
    }
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    map
}

fn read_reg_run_entries(
    root: isize,
    subkey: &str,
    scope: &str,
    approved: &HashMap<String, bool>,
    can_delete: bool,
    out: &mut Vec<StartupRow>,
) {
    let wsub = to_wide_nul(subkey);
    let mut hkey: isize = 0;
    if unsafe { RegOpenKeyExW(root, wsub.as_ptr(), 0, KEY_READ | KEY_WOW64_64KEY, &mut hkey) } != 0
        || hkey == 0
    {
        return;
    }
    let mut idx = 0u32;
    loop {
        let mut name_buf = [0u16; 260];
        let mut name_len = name_buf.len() as u32;
        let mut ty = 0u32;
        let mut data = [0u8; 1024];
        let mut data_len = data.len() as u32;
        let rc = unsafe {
            RegEnumValueW(
                hkey,
                idx,
                name_buf.as_mut_ptr(),
                &mut name_len,
                null_mut(),
                &mut ty,
                data.as_mut_ptr(),
                &mut data_len,
            )
        };
        if rc != 0 {
            break;
        }
        idx += 1;
        if ty == REG_SZ || ty == REG_EXPAND_SZ {
            let name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
            let u16s: Vec<u16> = data[..data_len as usize]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
                .take_while(|&w| w != 0)
                .collect();
            let raw_cmd = String::from_utf16_lossy(&u16s);
            let command = if ty == REG_EXPAND_SZ {
                expand_env_strings(&raw_cmd)
            } else {
                raw_cmd
            };
            let enabled = approved
                .get(&name.to_ascii_lowercase())
                .copied()
                .unwrap_or(true);
            out.push(StartupRow {
                name,
                scope: scope.into(),
                command,
                enabled,
                can_delete,
            });
        }
    }
    unsafe {
        let _ = RegCloseKey(hkey);
    }
}

fn system32_exe(name: &str) -> PathBuf {
    let mut buf = [0u16; 260];
    let n = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if n > 0 && n < buf.len() {
        let dir = PathBuf::from(OsString::from_wide(&buf[..n]));
        if dir.is_absolute() {
            return dir.join(name);
        }
    }
    PathBuf::from(format!(
        "{}:\\Windows\\System32\\{name}",
        rustwin_vram::paths::system_drive_letter()
    ))
}

fn decode_console_xml_bytes(raw: &[u8]) -> String {
    if raw.len() >= 2 && raw[0] == 0xFF && raw[1] == 0xFE {
        let u16s: Vec<u16> = raw[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        return String::from_utf16_lossy(&u16s);
    }
    if let Ok(s) = std::str::from_utf8(raw) {
        return s.to_string();
    }
    if raw.is_empty() || raw.len() > i32::MAX as usize {
        return String::new();
    }
    const CP_OEMCP: u32 = 1;
    // SAFETY: Queries required UTF-16 length then decodes Windows OEM console codepage (e.g. CP866/CP437).
    unsafe {
        let len = MultiByteToWideChar(CP_OEMCP, 0, raw.as_ptr(), raw.len() as i32, null_mut(), 0);
        if len <= 0 {
            return String::from_utf8_lossy(raw).into_owned();
        }
        let mut wide = vec![0u16; len as usize];
        let written = MultiByteToWideChar(
            CP_OEMCP,
            0,
            raw.as_ptr(),
            raw.len() as i32,
            wide.as_mut_ptr(),
            len,
        );
        if written > 0 {
            String::from_utf16_lossy(&wide[..written as usize])
        } else {
            String::from_utf8_lossy(raw).into_owned()
        }
    }
}

fn xml_unescape_basic(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
}

fn xml_tag_text<'a>(block: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = block.find(&open)? + open.len();
    let end = block[start..].find(&close)?;
    Some(block[start..start + end].trim())
}

/// Locale-independent parser for `schtasks.exe /Query /XML ONE`.
/// Uses invariant XML tags (`<URI>`, `<LogonTrigger>`, `<BootTrigger>`, `<Settings><Enabled>`, `<Exec>`)
/// so it works identically on Russian, English, German, Chinese, and Japanese Windows 11.
fn parse_schtasks_logon_xml(xml: &str) -> Vec<StartupRow> {
    let mut out = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut cursor = 0usize;
    while let Some(rel_start) = xml[cursor..].find("<Task") {
        let start = cursor + rel_start;
        let next_byte = xml.as_bytes().get(start + 5).copied();
        if !matches!(next_byte, Some(b' ' | b'>' | b'\r' | b'\n' | b'\t')) {
            cursor = start + 5;
            continue;
        }
        let Some(rel_end) = xml[start..].find("</Task>") else {
            break;
        };
        let block = &xml[start..start + rel_end + "</Task>".len()];
        cursor = start + rel_end + "</Task>".len();

        let Some(uri_raw) = xml_tag_text(block, "URI") else {
            continue;
        };
        let uri = xml_unescape_basic(uri_raw);
        let uri_low = uri.to_lowercase();
        if uri.is_empty() || uri_low.starts_with(r"\microsoft\") {
            continue;
        }
        let has_logon_or_boot = block.contains("<LogonTrigger") || block.contains("<BootTrigger");
        if !has_logon_or_boot || !seen.insert(uri_low) {
            continue;
        }
        let settings_block = xml_tag_text(block, "Settings").unwrap_or("");
        let enabled = !xml_tag_text(settings_block, "Enabled")
            .is_some_and(|v| v.eq_ignore_ascii_case("false"));
        let exec_block = xml_tag_text(block, "Exec").unwrap_or("");
        let cmd_base = xml_tag_text(exec_block, "Command")
            .map(xml_unescape_basic)
            .unwrap_or_default();
        let cmd_args = xml_tag_text(exec_block, "Arguments")
            .map(xml_unescape_basic)
            .unwrap_or_default();
        let command = if cmd_args.is_empty() {
            cmd_base
        } else {
            format!("{cmd_base} {cmd_args}")
        };
        let short_name = uri.trim_start_matches('\\').to_string();
        out.push(StartupRow {
            name: short_name,
            scope: "TaskScheduler".into(),
            command,
            enabled,
            can_delete: false,
        });
    }
    out
}

#[derive(Default)]
struct ScheduledTaskCache {
    fetched_at: Option<Instant>,
    in_flight: bool,
    generation: u64,
    rows: Vec<StartupRow>,
}

fn task_scheduler_cache() -> &'static Mutex<ScheduledTaskCache> {
    static CACHE: OnceLock<Mutex<ScheduledTaskCache>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(ScheduledTaskCache::default()))
}

/// Non-blocking 60s-cached Task Scheduler Logon/Boot query.
/// Never stalls the Win32 UI thread: spawns a background refresh when empty/stale and returns cached rows immediately.
/// Uses a monotonic `generation` guard so an older in-flight `schtasks /Query` can NEVER overwrite a newer toggle.
fn collect_scheduled_logon_tasks_cached() -> Vec<StartupRow> {
    let lock = task_scheduler_cache();
    let (rows, spawn_gen) = {
        let Ok(mut g) = lock.lock() else {
            return Vec::new();
        };
        let fresh = g
            .fetched_at
            .is_some_and(|ts| ts.elapsed() < Duration::from_secs(60));
        let spawn = if !fresh && !g.in_flight {
            g.in_flight = true;
            Some(g.generation)
        } else {
            None
        };
        (g.rows.clone(), spawn)
    };
    if let Some(expected_gen) = spawn_gen {
        std::thread::spawn(move || {
            let schtasks_exe = system32_exe("schtasks.exe");
            let parsed = Command::new(schtasks_exe)
                .args(["/Query", "/XML", "ONE"])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| parse_schtasks_logon_xml(&decode_console_xml_bytes(&o.stdout)));
            if let Ok(mut g) = task_scheduler_cache().lock() {
                g.in_flight = false;
                // Only commit if no newer toggle/invalidation bumped `generation` while we ran.
                if g.generation == expected_gen
                    && let Some(fresh_rows) = parsed
                {
                    g.rows = fresh_rows;
                    g.fetched_at = Some(Instant::now());
                }
            }
        });
    }
    rows
}

/// Verifies a single Task Scheduler task's live `<Settings><Enabled>` state after `/Change`.
fn query_single_task_enabled(tn: &str) -> Option<bool> {
    let out = Command::new(system32_exe("schtasks.exe"))
        .args(["/Query", "/XML", "/TN", tn])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let xml = decode_console_xml_bytes(&out.stdout);
    let settings_block = xml_tag_text(&xml, "Settings").unwrap_or("");
    let enabled = !xml_tag_text(settings_block, "Enabled")
        .is_some_and(|v| v.eq_ignore_ascii_case("false"));
    Some(enabled)
}

fn collect_uwp_startup_tasks(out: &mut Vec<StartupRow>) {
    let base = r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\SystemAppData";
    let wbase = to_wide_nul(base);
    let mut hbase: isize = 0;
    if unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, wbase.as_ptr(), 0, KEY_READ | KEY_WOW64_64KEY, &mut hbase) } != 0
        || hbase == 0
    {
        return;
    }
    let mut pkg_idx = 0u32;
    loop {
        let mut pkg_buf = [0u16; 260];
        let mut pkg_len = pkg_buf.len() as u32;
        let rc = unsafe {
            RegEnumKeyExW(
                hbase,
                pkg_idx,
                pkg_buf.as_mut_ptr(),
                &mut pkg_len,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
            )
        };
        if rc != 0 {
            break;
        }
        pkg_idx += 1;
        let pkg = String::from_utf16_lossy(&pkg_buf[..pkg_len as usize]);
        let wpkg = to_wide_nul(&pkg);
        let mut hpkg: isize = 0;
        if unsafe { RegOpenKeyExW(hbase, wpkg.as_ptr(), 0, KEY_READ | KEY_WOW64_64KEY, &mut hpkg) } != 0
            || hpkg == 0
        {
            continue;
        }
        let mut t_idx = 0u32;
        loop {
            let mut t_buf = [0u16; 260];
            let mut t_len = t_buf.len() as u32;
            let trc = unsafe {
                RegEnumKeyExW(
                    hpkg,
                    t_idx,
                    t_buf.as_mut_ptr(),
                    &mut t_len,
                    null_mut(),
                    null_mut(),
                    null_mut(),
                    null_mut(),
                )
            };
            if trc != 0 {
                break;
            }
            t_idx += 1;
            let task = String::from_utf16_lossy(&t_buf[..t_len as usize]);
            let wtask = to_wide_nul(&task);
            let mut htask: isize = 0;
            if unsafe { RegOpenKeyExW(hpkg, wtask.as_ptr(), 0, KEY_READ | KEY_WOW64_64KEY, &mut htask) } != 0
                || htask == 0
            {
                continue;
            }
            let wstate = to_wide_nul("State");
            let mut ty = 0u32;
            let mut state_val = 0u32;
            let mut cb = 4u32;
            let ok = unsafe {
                RegQueryValueExW(
                    htask,
                    wstate.as_ptr(),
                    null_mut(),
                    &mut ty,
                    (&raw mut state_val).cast(),
                    &mut cb,
                )
            } == 0
                && ty == REG_DWORD;
            unsafe {
                let _ = RegCloseKey(htask);
            }
            if ok {
                let short_pkg = pkg.split('_').next().unwrap_or(&pkg);
                let enabled = state_val == 2 || state_val == 4;
                out.push(StartupRow {
                    name: format!("{short_pkg} ({task})"),
                    scope: "UWP\\StartupTask".into(),
                    command: format!(r"{base}\{pkg}\{task}"),
                    enabled,
                    can_delete: false,
                });
            }
        }
        unsafe {
            let _ = RegCloseKey(hpkg);
        }
    }
    unsafe {
        let _ = RegCloseKey(hbase);
    }
}

pub fn collect_startup_rows() -> Vec<StartupRow> {
    let mut out = Vec::new();
    let hkcu_app = read_approved_map(
        HKEY_CURRENT_USER,
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
    );
    let hklm_app = read_approved_map(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
    );
    let hklm32_app = read_approved_map(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32",
    );
    let folder_app = read_approved_map(
        HKEY_CURRENT_USER,
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder",
    );
    let common_folder_app = read_approved_map(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder",
    );

    read_reg_run_entries(
        HKEY_CURRENT_USER,
        r"Software\Microsoft\Windows\CurrentVersion\Run",
        "HKCU\\Run",
        &hkcu_app,
        true,
        &mut out,
    );
    read_reg_run_entries(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        "HKLM\\Run",
        &hklm_app,
        false,
        &mut out,
    );
    read_reg_run_entries(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
        "HKLM32\\Run",
        &hklm32_app,
        false,
        &mut out,
    );

    if let Ok(appdata) = std::env::var("APPDATA") {
        let dir = PathBuf::from(appdata).join(r"Microsoft\Windows\Start Menu\Programs\Startup");
        if let Ok(rd) = fs::read_dir(&dir) {
            for e in rd.flatten() {
                let p = e.path();
                if !p.is_file() {
                    continue;
                }
                let name = e.file_name().to_string_lossy().to_string();
                if name.eq_ignore_ascii_case("desktop.ini") {
                    continue;
                }
                let enabled = folder_app
                    .get(&name.to_ascii_lowercase())
                    .copied()
                    .unwrap_or(true);
                out.push(StartupRow {
                    name,
                    scope: "StartupFolder".into(),
                    command: p.display().to_string(),
                    enabled,
                    can_delete: true,
                });
            }
        }
    }
    if let Ok(pd) = std::env::var("ProgramData") {
        let dir = PathBuf::from(pd).join(r"Microsoft\Windows\Start Menu\Programs\Startup");
        if let Ok(rd) = fs::read_dir(&dir) {
            for e in rd.flatten() {
                let p = e.path();
                if !p.is_file() {
                    continue;
                }
                let name = e.file_name().to_string_lossy().to_string();
                if name.eq_ignore_ascii_case("desktop.ini") {
                    continue;
                }
                let enabled = common_folder_app
                    .get(&name.to_ascii_lowercase())
                    .copied()
                    .unwrap_or(true);
                out.push(StartupRow {
                    name,
                    scope: "CommonStartup".into(),
                    command: p.display().to_string(),
                    enabled,
                    can_delete: false,
                });
            }
        }
    }
    collect_uwp_startup_tasks(&mut out);
    out.extend(collect_scheduled_logon_tasks_cached());

    // Show any legacy items previously parked in `data/startup-disabled/` so users can restore them safely
    let dis_dir = rustwin_vram::data_dir().join("startup-disabled");
    if let Ok(rd) = fs::read_dir(&dis_dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_file() {
                out.push(StartupRow {
                    name: e.file_name().to_string_lossy().to_string(),
                    scope: "LegacyArchive".into(),
                    command: p.display().to_string(),
                    enabled: false,
                    can_delete: false,
                });
            }
        }
    }
    out.sort_by(|a, b| b.enabled.cmp(&a.enabled).then(a.name.cmp(&b.name)));
    out
}

pub fn toggle_startup_row(row: &StartupRow, lang: Lang) -> Result<String, String> {
    if row.scope == "LegacyArchive" {
        let appdata = std::env::var("APPDATA").map_err(|_| "APPDATA not found")?;
        let dst = PathBuf::from(appdata)
            .join(r"Microsoft\Windows\Start Menu\Programs\Startup")
            .join(&row.name);
        fs::rename(&row.command, &dst).map_err(|e| format!("{}: {e}", tr(lang, "Не удалось вернуть", "Restore failed")))?;
        return Ok(format!("{}: {}", tr(lang, "Восстановлено", "Restored"), row.name));
    }
    if row.scope == "UWP\\StartupTask" {
        let wsub = to_wide_nul(&row.command);
        let mut hkey: isize = 0;
        let rc = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                wsub.as_ptr(),
                0,
                KEY_SET_VALUE | KEY_WOW64_64KEY,
                &mut hkey,
            )
        };
        if rc != 0 || hkey == 0 {
            return Err(format!("{} (code {rc})", tr(lang, "Ошибка доступа к UWP StartupTask", "UWP StartupTask access error")));
        }
        let next_state: u32 = if row.enabled { 1 } else { 2 };
        let wname = to_wide_nul("State");
        let wrc = unsafe {
            RegSetValueExW(
                hkey,
                wname.as_ptr(),
                0,
                REG_DWORD,
                (&raw const next_state).cast(),
                4,
            )
        };
        unsafe {
            let _ = RegCloseKey(hkey);
        }
        return if wrc == 0 {
            Ok(format!(
                "{} → {}",
                row.name,
                if row.enabled {
                    tr(lang, "ОТКЛЮЧЕНО", "DISABLED")
                } else {
                    tr(lang, "ВКЛЮЧЕНО", "ENABLED")
                }
            ))
        } else {
            Err(format!("{} (code {wrc})", tr(lang, "Ошибка записи реестра", "Registry write error")))
        };
    }
    if row.scope == "TaskScheduler" {
        if row.name.is_empty() || row.name.bytes().any(|b| b < 0x20) {
            return Err("Invalid scheduled task name".into());
        }
        let tn = format!("\\{}", row.name.trim_start_matches('\\'));
        let want_enabled = !row.enabled;
        let flag = if want_enabled { "/ENABLE" } else { "/DISABLE" };
        let status = Command::new(system32_exe("schtasks.exe"))
            .args(["/Change", "/TN", &tn, flag])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("schtasks.exe error: {e}"))?;
        if status.status.success() {
            // Verify live Task Scheduler XML so we never claim DISABLED if Windows or a watchdog
            // silently kept/reverted the task enabled.
            let actual_enabled = query_single_task_enabled(&tn).unwrap_or(want_enabled);
            if let Ok(mut g) = task_scheduler_cache().lock() {
                g.generation = g.generation.wrapping_add(1);
                for r in &mut g.rows {
                    if r.name == row.name {
                        r.enabled = actual_enabled;
                    }
                }
                g.fetched_at = Some(Instant::now());
            }
            if actual_enabled != want_enabled {
                return Err(format!(
                    "{}: {}",
                    row.name,
                    tr(
                        lang,
                        "Windows/служба не дала изменить состояние задачи (запустите Hub от Администратора или отключите службу автообновления)",
                        "Windows or an updater service kept this task in its previous state (run Hub as Administrator or disable its updater service)",
                    )
                ));
            }
            return Ok(format!(
                "{} → {}",
                row.name,
                if want_enabled {
                    tr(lang, "ВКЛЮЧЕНО", "ENABLED")
                } else {
                    tr(lang, "ОТКЛЮЧЕНО", "DISABLED")
                }
            ));
        }
        let err_detail = decode_console_xml_bytes(&status.stderr)
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty())
            .unwrap_or("")
            .chars()
            .take(120)
            .collect::<String>();
        return Err(if err_detail.is_empty() {
            tr(
                lang,
                "Для изменения этой задачи планировщика требуются права Администратора",
                "Modifying this Task Scheduler entry requires Administrator rights",
            )
            .into()
        } else {
            format!(
                "{}: {err_detail}",
                tr(
                    lang,
                    "Планировщик отклонил изменение (нужны права Администратора)",
                    "Task Scheduler rejected change (Administrator required)",
                )
            )
        });
    }
    // Always toggle StartupFolder via Windows native `StartupApproved\StartupFolder` (NEVER moves/deletes user .lnk files!)
    let elevated = nt_basis::is_process_elevated();
    let (root, subkey) = match row.scope.as_str() {
        "HKCU\\Run" => (
            HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
        ),
        "StartupFolder" => (
            HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder",
        ),
        "HKLM\\Run" if elevated => (
            HKEY_LOCAL_MACHINE,
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
        ),
        "HKLM32\\Run" if elevated => (
            HKEY_LOCAL_MACHINE,
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32",
        ),
        "CommonStartup" if elevated => (
            HKEY_LOCAL_MACHINE,
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder",
        ),
        _ => {
            return Err(
                tr(lang, "Изменение HKLM/Common требует запуска от Администратора", "Modifying HKLM/Common entries requires Administrator").into(),
            );
        }
    };
    let wsub = to_wide_nul(subkey);
    let mut hkey: isize = 0;
    let mut disp = 0u32;
    let rc = unsafe {
        RegCreateKeyExW(
            root,
            wsub.as_ptr(),
            0,
            null(),
            0,
            KEY_SET_VALUE | KEY_READ | KEY_WOW64_64KEY,
            null(),
            &mut hkey,
            &mut disp,
        )
    };
    if rc != 0 || hkey == 0 {
        return Err(format!("{} (code {rc})", tr(lang, "Ошибка открытия реестра", "Registry open error")));
    }
    let mut bytes = [0u8; 12];
    bytes[0] = if row.enabled { 3 } else { 2 };
    let wname = to_wide_nul(&row.name);
    let mut existing = [0u8; 12];
    let mut cb = existing.len() as u32;
    let mut ty = 0u32;
    if unsafe {
        RegQueryValueExW(
            hkey,
            wname.as_ptr(),
            null_mut(),
            &mut ty,
            existing.as_mut_ptr(),
            &mut cb,
        )
    } == 0
        && cb == 12
    {
        bytes[1..].copy_from_slice(&existing[1..]);
    }
    let set_rc = unsafe {
        RegSetValueExW(
            hkey,
            wname.as_ptr(),
            0,
            REG_BINARY,
            bytes.as_ptr(),
            bytes.len() as u32,
        )
    };
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    if set_rc == 0 {
        Ok(format!(
            "{} → {}",
            row.name,
            if row.enabled {
                tr(lang, "ОТКЛЮЧЕНО", "DISABLED")
            } else {
                tr(lang, "ВКЛЮЧЕНО", "ENABLED")
            }
        ))
    } else {
        Err(format!("{} (code {set_rc})", tr(lang, "Ошибка записи реестра", "Registry write error")))
    }
}

pub fn delete_hkcu_startup_row(row: &StartupRow, lang: Lang) -> Result<String, String> {
    if row.scope == "HKCU\\Run" {
        let wsub = to_wide_nul(r"Software\Microsoft\Windows\CurrentVersion\Run");
        let mut hkey: isize = 0;
        let rc = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                wsub.as_ptr(),
                0,
                KEY_SET_VALUE | KEY_WOW64_64KEY,
                &mut hkey,
            )
        };
        if rc != 0 || hkey == 0 {
            return Err(format!("{} (code {rc})", tr(lang, "Нет доступа к HKCU\\Run", "HKCU\\Run access denied")));
        }
        let wname = to_wide_nul(&row.name);
        let drc = unsafe { RegDeleteValueW(hkey, wname.as_ptr()) };
        unsafe {
            let _ = RegCloseKey(hkey);
        }
        if drc == 0 {
            Ok(format!("{}: {}", tr(lang, "Удалено из HKCU\\Run", "Deleted from HKCU\\Run"), row.name))
        } else {
            Err(format!("{} {} (code {drc})", tr(lang, "Ошибка удаления", "Delete failed"), row.name))
        }
    } else if row.scope == "StartupFolder" {
        // Safely disable via StartupApproved rather than destroying the user's .lnk file
        toggle_startup_row(
            &StartupRow {
                enabled: true,
                ..row.clone()
            },
            lang,
        )
    } else {
        Err(tr(lang, "Удаление системных записей требует Администратора", "Deleting system entries requires Administrator").into())
    }
}

/// Reads active hotkey bindings `(action_id, chord, ok)` from `data_dir()/hotkey-status.tsv`.
pub fn read_hotkey_bindings() -> Vec<(String, String, bool)> {
    let raw = fs::read_to_string(rustwin_vram::data_dir().join("hotkey-status.tsv"))
        .unwrap_or_default();
    let mut out = Vec::new();
    for line in raw.lines() {
        let parts: Vec<&str> = line.split('\t').collect();
        if parts.len() >= 3 && !parts[0].starts_with('#') {
            out.push((parts[0].trim().to_string(), parts[1].trim().to_string(), parts[2].trim() == "1"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn win64_process_and_monitor_structs_match_sdk() {
        assert_eq!(size_of::<ProcessMemoryCountersEx>(), 80);
        assert_eq!(size_of::<IoCounters>(), 48);
        assert_eq!(size_of::<PhysicalMonitor>(), 264);
        #[cfg(target_pointer_width = "64")]
        assert_eq!(size_of::<ShellExecuteInfoW>(), 112);
        let xml = r#"<Tasks>
            <Task version="1.3">
              <RegistrationInfo><URI>\БэкапПриВходе</URI></RegistrationInfo>
              <Triggers><CalendarTrigger/><LogonTrigger><Enabled>true</Enabled></LogonTrigger></Triggers>
              <Settings><Enabled>true</Enabled></Settings>
              <Actions><Exec><Command>C:\App\run.exe</Command><Arguments>--quiet &amp; ok</Arguments></Exec></Actions>
            </Task>
            <Task version="1.3">
              <RegistrationInfo><URI>\DisabledBootTask</URI></RegistrationInfo>
              <Triggers><BootTrigger/></Triggers>
              <Settings><Enabled>false</Enabled></Settings>
              <Actions><Exec><Command>C:\App\boot.exe</Command></Exec></Actions>
            </Task>
            <Task version="1.3">
              <RegistrationInfo><URI>\Microsoft\Windows\Ignored</URI></RegistrationInfo>
              <Triggers><LogonTrigger/></Triggers>
              <Settings><Enabled>true</Enabled></Settings>
              <Actions><Exec><Command>cmd.exe</Command></Exec></Actions>
            </Task>
        </Tasks>"#;
        let rows = parse_schtasks_logon_xml(xml);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].name, "БэкапПриВходе");
        assert_eq!(rows[0].scope, "TaskScheduler");
        assert_eq!(rows[0].command, r"C:\App\run.exe --quiet & ok");
        assert!(rows[0].enabled);
        assert_eq!(rows[1].name, "DisabledBootTask");
        assert!(!rows[1].enabled);
    }

    #[test]
    fn protected_process_guard_blocks_critical_and_shell_processes() {
        assert!(is_protected_process(4, 999, "System"));
        assert!(is_protected_process(999, 999, "notepad.exe"));
        assert!(is_protected_process(1234, 999, "dwm.exe"));
        assert!(is_protected_process(1234, 999, "rustwind.exe"));
        assert!(is_protected_process(1234, 999, "rustyfiles.exe"));
        assert!(!is_protected_process(1234, 999, "brave.exe"));
    }

    #[test]
    fn live_disk_and_startup_queries_work_safely() {
        let disks = query_disks();
        assert!(disks.iter().any(|d| d.letter == 'C' && d.total_gb > 10.0));
        let _ = collect_startup_rows();
    }

    #[test]
    fn dnd_policy_parser_matches_lowercase_and_uppercase_formats() {
        assert!(parse_dnd_policy("dnd\ttrue\n"));
        assert!(parse_dnd_policy("DND\t1\n"));
        assert!(parse_dnd_policy("app\tdiscord\tmute\ndnd\ttrue\n"));
        assert!(!parse_dnd_policy("dnd\tfalse\n"));
        assert!(!parse_dnd_policy(""));
    }

    #[test]
    fn expand_env_strings_expands_systemroot_and_preserves_plain_paths() {
        let expanded = expand_env_strings(r"%SystemRoot%\System32\cmd.exe");
        assert!(
            !expanded.contains("%SystemRoot%"),
            "expected %SystemRoot% to expand, got: {expanded}"
        );
        assert!(expanded.to_ascii_lowercase().ends_with(r"\system32\cmd.exe"));
        assert_eq!(expand_env_strings(r"C:\Plain\App.exe"), r"C:\Plain\App.exe");
        assert_eq!(expand_env_strings(""), "");
        assert_eq!(SettingsState::default().night_strength, 45);
    }

    #[test]
    fn startup_row_stable_id_distinguishes_scope_and_name() {
        let a = StartupRow {
            name: "SampleApp".into(),
            scope: "HKCU\\Run".into(),
            command: r"C:\Apps\Sample.exe".into(),
            enabled: true,
            can_delete: true,
        };
        let b = StartupRow {
            scope: "HKLM\\Run".into(),
            ..a.clone()
        };
        assert_ne!(a.stable_id(), b.stable_id());
        let mut toggled = a.clone();
        toggled.enabled = false;
        assert_eq!(a.stable_id(), toggled.stable_id());
    }

    #[test]
    fn parse_look_mode_matches_cli_precedence() {
        assert_eq!(SettingsState::default().look_mode, "classic");
        assert_eq!(parse_look_mode_from_manifest(""), "classic");
        assert_eq!(
            parse_look_mode_from_manifest("mode = \"workstation\"\n"),
            "classic"
        );
        assert_eq!(
            parse_look_mode_from_manifest("look_mode = \"full\"\nactive_border = false\nstage_a_floating_wings = false\n"),
            "full"
        );
        assert_eq!(
            parse_look_mode_from_manifest("look_mode = \"classic\"\nactive_border = true\nstage_a_floating_wings = true\n"),
            "classic"
        );
        assert_eq!(
            parse_look_mode_from_manifest("active_border = true\nstage_a_floating_wings = true\n"),
            "full"
        );
        assert_eq!(
            parse_look_mode_from_manifest("active_border = false\nstage_a_floating_wings = true\n"),
            "classic"
        );
        assert_eq!(
            parse_look_mode_from_manifest("stage_a_floating_wings = true\n"),
            "full"
        );
        assert_eq!(
            parse_look_mode_from_manifest("# look_mode = \"full\"\n[section]\nlook_mode = \"full\"\n"),
            "classic"
        );
    }

    #[test]
    fn daemon_spawn_guard_and_manifest_module_upserts_work() {
        // Never spawn Medium-IL rustwind when ping succeeds OR supervisor task exists
        assert!(!should_spawn_direct_daemon(true, false));
        assert!(!should_spawn_direct_daemon(false, true));
        assert!(!should_spawn_direct_daemon(true, true));
        assert!(should_spawn_direct_daemon(false, false));

        // Module manifest upsert inserts before [section] and preserves existing sections
        let raw = "mode = \"workstation\"\nsnip_annotate = true\n[extra]\nfoo = 1\n";
        let updated = upsert_manifest_bool_keys(
            raw,
            &[("snip_annotate", false), ("clipboard_history", true)],
        );
        assert!(updated.contains("snip_annotate = false\n"));
        assert!(updated.contains("clipboard_history = true\n[extra]\nfoo = 1"));

        let parsed = parse_modules_from_manifest(&updated);
        assert!(!parsed.snip_annotate);
        assert!(parsed.clipboard_history);
        assert_eq!(parsed.snip_shortcut, "—");
    }

    #[test]
    fn anti_cheat_paused_by_json_parsing_handles_active_null_and_missing() {
        let active = r#"{"ok":true,"pid":42,"mode":"gaming","anti_cheat_paused_by":"EasyAntiCheat_EOS.exe"}"#;
        assert_eq!(
            parse_anti_cheat_paused_by(active).as_deref(),
            Some("EasyAntiCheat_EOS.exe")
        );

        let snap_active = r#"{"ok":true,"anti_cheat":true,"anti_cheat_paused_by":"vgc.exe","fullscreen":true}"#;
        assert_eq!(
            parse_anti_cheat_paused_by(snap_active).as_deref(),
            Some("vgc.exe")
        );

        let null_val = r#"{"ok":true,"anti_cheat_paused_by":null}"#;
        assert_eq!(parse_anti_cheat_paused_by(null_val), None);

        let empty_val = r#"{"ok":true,"anti_cheat_paused_by":"   "}"#;
        assert_eq!(parse_anti_cheat_paused_by(empty_val), None);

        let missing = r#"{"ok":true,"mode":"workstation"}"#;
        assert_eq!(parse_anti_cheat_paused_by(missing), None);
    }

    #[test]
    fn elevated_cli_wait_classification_reports_real_exit_and_never_fakes_timeout_ok() {
        assert_eq!(classify_elevated_wait_result(WAIT_OBJECT_0, Some(0)), Ok(true));
        assert_eq!(classify_elevated_wait_result(WAIT_OBJECT_0, Some(1)), Ok(false));
        assert_eq!(classify_elevated_wait_result(WAIT_OBJECT_0, Some(5)), Ok(false));
        assert!(matches!(
            classify_elevated_wait_result(WAIT_OBJECT_0, None),
            Err(ElevatedCliError::Failed(_))
        ));
        assert_eq!(
            classify_elevated_wait_result(WAIT_TIMEOUT, None),
            Err(ElevatedCliError::PendingTimeout)
        );
        assert!(matches!(
            classify_elevated_wait_result(0xFFFF_FFFF, None),
            Err(ElevatedCliError::Failed(_))
        ));
    }
}
