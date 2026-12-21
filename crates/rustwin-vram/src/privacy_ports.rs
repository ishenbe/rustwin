// SPDX-License-Identifier: Apache-2.0
#![cfg(windows)]
//! IPv4 + IPv6 Port Owner Lookup, Safe 1-Click Port Killer, and Camera/Mic Privacy Monitor.
//!
//! Pure-Rust (`std`-only, 0 external crates, `Apache-2.0`) Windows 11 Win32 module:
//! 1. **IPv4 + IPv6 Port Owner Lookup (`list_listening_ports`)**:
//!    Dynamically loads `iphlpapi.dll` strictly via `LoadLibraryExW(..., 0, LOAD_LIBRARY_SEARCH_SYSTEM32)`
//!    and queries `GetExtendedTcpTable` (`AF_INET`/`AF_INET6`, `TCP_TABLE_OWNER_PID_LISTENER`) plus
//!    `GetExtendedUdpTable` (`AF_INET`/`AF_INET6`, `UDP_TABLE_OWNER_PID`) into 8-byte aligned
//!    `Vec<u64>` buffers. Resolves every PID -> process name exclusively through
//!    `crate::radar::snapshot_processes_nt()` (`NtQuerySystemInformation(5)`) with zero process handles.
//! 2. **Safe 1-Click Port Killer (`kill_port_owner_pid`)**:
//!    Refuses system PIDs (`<= 4`), self PID, critical Windows/shell/RustWin core processes, and
//!    known anti-cheat processes. Re-verifies expected port ownership and process creation time to
//!    defeat PID-reuse races, journals before termination, and opens the target exclusively via
//!    `crate::gpu_prio::audited_open_process`.
//! 3. **Camera & Microphone Privacy Monitor + HKCU Consent Toggle**:
//!    Scans `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore`
//!    (`microphone` & `webcam`, packaged + `NonPackaged`) read-only without elevation, surfaces
//!    honest `stale_active_hint` (>24h crash-residue detection), and supports journaled HKCU
//!    `"Allow"`/`"Deny"` consent toggles with strict subkey validation.

use std::collections::{HashMap, HashSet};
use std::ffi::{OsStr, c_void};
use std::mem::size_of;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::windows::ffi::OsStrExt;
use std::ptr::{null, null_mut};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------------------
// Win32 constants & FFI declarations (zero raw process-open FFI in this file)
// ---------------------------------------------------------------------------

const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;

const AF_INET: u32 = 2;
const AF_INET6: u32 = 23;
const TCP_TABLE_OWNER_PID_LISTENER: u32 = 3;
const UDP_TABLE_OWNER_PID: u32 = 1;

const NO_ERROR: u32 = 0;
const ERROR_SUCCESS: u32 = 0;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const ERROR_MORE_DATA: u32 = 234;
const ERROR_NO_MORE_ITEMS: u32 = 259;

const INVALID_HANDLE_VALUE: isize = -1;
const PROCESS_TERMINATE: u32 = 0x0001;

const MAX_MIB_BUF_BYTES: usize = 64 * 1024 * 1024;
const MAX_MIB_ATTEMPTS: usize = 8;

// Win64 sign-extended HKEY_CURRENT_USER = (HKEY)(ULONG_PTR)((LONG)0x80000001)
const HKEY_CURRENT_USER: isize = -2147483647i32 as isize;
const KEY_READ: u32 = 0x0002_0019;
const KEY_WRITE: u32 = 0x0002_0006;
const KEY_WOW64_64KEY: u32 = 0x0100;
const REG_SZ: u32 = 1;
const REG_QWORD: u32 = 11;

const MAX_REG_ENUM_KEYS: u32 = 4096;
const MAX_APP_KEY_LEN: usize = 512;

/// 100-ns ticks between Windows FILETIME epoch (`1601-01-01`) and Unix epoch (`1970-01-01`).
const FILETIME_UNIX_EPOCH_TICKS: u64 = 116_444_736_000_000_000;
const TICKS_PER_SECOND: u64 = 10_000_000;
const STALE_ACTIVE_THRESHOLD_SECS: i64 = 24 * 60 * 60;

const CONSENT_STORE_BASE: &str =
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore";

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct WinFileTime {
    low: u32,
    high: u32,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    #[link_name = "LoadLibraryExW"]
    fn pp_load_library_ex_w(
        lp_lib_file_name: *const u16,
        h_file: isize,
        dw_flags: u32,
    ) -> isize;
    #[link_name = "GetProcAddress"]
    fn pp_get_proc_address(h_module: isize, lp_proc_name: *const u8) -> *const c_void;
    fn CloseHandle(h_object: isize) -> i32;
    fn TerminateProcess(h_process: isize, u_exit_code: u32) -> i32;
    fn GetProcessTimes(
        h_process: isize,
        lp_creation_time: *mut WinFileTime,
        lp_exit_time: *mut WinFileTime,
        lp_kernel_time: *mut WinFileTime,
        lp_user_time: *mut WinFileTime,
    ) -> i32;
    fn GetLastError() -> u32;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn RegOpenKeyExW(
        h_key: isize,
        lp_sub_key: *const u16,
        ul_options: u32,
        sam_desired: u32,
        phk_result: *mut isize,
    ) -> u32;
    fn RegCreateKeyExW(
        h_key: isize,
        lp_sub_key: *const u16,
        reserved: u32,
        lp_class: *const u16,
        dw_options: u32,
        sam_desired: u32,
        lp_security_attributes: *const c_void,
        phk_result: *mut isize,
        lpdw_disposition: *mut u32,
    ) -> u32;
    fn RegQueryValueExW(
        h_key: isize,
        lp_value_name: *const u16,
        lp_reserved: *mut u32,
        lp_type: *mut u32,
        lp_data: *mut u8,
        lpcb_data: *mut u32,
    ) -> u32;
    fn RegSetValueExW(
        h_key: isize,
        lp_value_name: *const u16,
        reserved: u32,
        dw_type: u32,
        lp_data: *const u8,
        cb_data: u32,
    ) -> u32;
    fn RegEnumKeyExW(
        h_key: isize,
        dw_index: u32,
        lp_name: *mut u16,
        lpcch_name: *mut u32,
        lp_reserved: *mut u32,
        lp_class: *mut u16,
        lpcch_class: *mut u32,
        lpft_last_write_time: *mut u64,
    ) -> u32;
    fn RegCloseKey(h_key: isize) -> u32;
}

struct HandleGuard(isize);
impl Drop for HandleGuard {
    fn drop(&mut self) {
        if self.0 != 0 && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: Valid Win32 handle owned exclusively by this guard.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

struct HKeyGuard(isize);
impl Drop for HKeyGuard {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: Valid registry key handle returned by `RegOpenKeyExW`/`RegCreateKeyExW`.
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

fn load_system32_dll(name: &str) -> isize {
    let wide = to_wide_nul(name);
    // SAFETY: `wide` is NUL-terminated UTF-16; `LOAD_LIBRARY_SEARCH_SYSTEM32` restricts search strictly to System32.
    unsafe { pp_load_library_ex_w(wide.as_ptr(), 0, LOAD_LIBRARY_SEARCH_SYSTEM32) }
}

fn load_proc(module: isize, symbol_nul: &[u8]) -> *const c_void {
    if module == 0 {
        return null();
    }
    // SAFETY: `module` is a valid HMODULE from `LoadLibraryExW` and `symbol_nul` is NUL-terminated ASCII.
    unsafe { pp_get_proc_address(module, symbol_nul.as_ptr()) }
}

// ---------------------------------------------------------------------------
// Dynamic `iphlpapi.dll` loader & Win64 MIB row ABI structs
// ---------------------------------------------------------------------------

type FnGetExtendedTcpTable = unsafe extern "system" fn(
    p_tcp_table: *mut c_void,
    pdw_size: *mut u32,
    b_order: i32,
    ul_af: u32,
    table_class: u32,
    reserved: u32,
) -> u32;

type FnGetExtendedUdpTable = unsafe extern "system" fn(
    p_udp_table: *mut c_void,
    pdw_size: *mut u32,
    b_order: i32,
    ul_af: u32,
    table_class: u32,
    reserved: u32,
) -> u32;

struct IpHlpApi {
    get_extended_tcp_table: Option<FnGetExtendedTcpTable>,
    get_extended_udp_table: Option<FnGetExtendedUdpTable>,
}

fn iphlpapi() -> &'static IpHlpApi {
    static API: OnceLock<IpHlpApi> = OnceLock::new();
    API.get_or_init(|| {
        let module = load_system32_dll("iphlpapi.dll");
        let tcp_ptr = load_proc(module, b"GetExtendedTcpTable\0");
        let udp_ptr = load_proc(module, b"GetExtendedUdpTable\0");
        // SAFETY: Symbol signatures match documented Windows `iphlpapi.dll` `stdcall`/`system` ABI.
        unsafe {
            IpHlpApi {
                get_extended_tcp_table: if tcp_ptr.is_null() {
                    None
                } else {
                    Some(std::mem::transmute::<*const c_void, FnGetExtendedTcpTable>(
                        tcp_ptr,
                    ))
                },
                get_extended_udp_table: if udp_ptr.is_null() {
                    None
                } else {
                    Some(std::mem::transmute::<*const c_void, FnGetExtendedUdpTable>(
                        udp_ptr,
                    ))
                },
            }
        }
    })
}

/// Exact Win64 `MIB_TCPROW_OWNER_PID` ABI (`size_of == 24`, `align_of == 4`).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct MibTcpRowOwnerPid {
    dw_state: u32,
    dw_local_addr: u32,
    dw_local_port: u32,
    _dw_remote_addr: u32,
    _dw_remote_port: u32,
    dw_owning_pid: u32,
}

/// Exact Win64 `MIB_TCP6ROW_OWNER_PID` ABI (`size_of == 56`, `align_of == 4`).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct MibTcp6RowOwnerPid {
    uc_local_addr: [u8; 16],
    _dw_local_scope_id: u32,
    dw_local_port: u32,
    _uc_remote_addr: [u8; 16],
    _dw_remote_scope_id: u32,
    _dw_remote_port: u32,
    dw_state: u32,
    dw_owning_pid: u32,
}

/// Exact Win64 `MIB_UDPROW_OWNER_PID` ABI (`size_of == 12`, `align_of == 4`).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct MibUdpRowOwnerPid {
    dw_local_addr: u32,
    dw_local_port: u32,
    dw_owning_pid: u32,
}

/// Exact Win64 `MIB_UDP6ROW_OWNER_PID` ABI (`size_of == 28`, `align_of == 4`).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct MibUdp6RowOwnerPid {
    uc_local_addr: [u8; 16],
    _dw_local_scope_id: u32,
    dw_local_port: u32,
    dw_owning_pid: u32,
}

// ---------------------------------------------------------------------------
// 1. IPv4 + IPv6 Port Owner Lookup & Safe 1-Click Port Killer
// ---------------------------------------------------------------------------

/// Listening TCP/UDP endpoint enriched with owning PID, process name, and safety protection flag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortOwnerEntry {
    pub proto: &'static str,
    pub ip_version: u8,
    pub local_addr: String,
    pub local_port: u16,
    pub state: &'static str,
    pub pid: u32,
    pub process_name: String,
    pub protected: bool,
}

fn mib_port_to_host(raw_port: u32) -> u16 {
    // Win32 MIB structs store port in network byte order in the low 16 bits; upper 16 bits are undefined.
    let net_bytes = (raw_port as u16).to_ne_bytes();
    u16::from_be_bytes(net_bytes)
}

fn tcp_state_label(state: u32) -> &'static str {
    match state {
        1 => "CLOSED",
        2 => "LISTEN",
        3 => "SYN_SENT",
        4 => "SYN_RCVD",
        5 => "ESTAB",
        6 => "FIN_WAIT1",
        7 => "FIN_WAIT2",
        8 => "CLOSE_WAIT",
        9 => "CLOSING",
        10 => "LAST_ACK",
        11 => "TIME_WAIT",
        12 => "DELETE_TCB",
        _ => "UNKNOWN",
    }
}

fn is_protected_port_process(pid: u32, process_name: &str) -> bool {
    if pid <= 4 {
        return true;
    }
    if crate::radar::is_critical_system_process(process_name) {
        return true;
    }
    let base = process_name
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(process_name)
        .trim();
    matches!(
        base.to_ascii_lowercase().as_str(),
        "rustwind.exe"
            | "rustwin-hub.exe"
            | "rustwin.exe"
            | "rustyfiles.exe"
            | "rustyfiles-shellguard.exe"
            | "explorer.exe"
            | "dwm.exe"
    )
}

/// Queries a variable-length `iphlpapi.dll` MIB table into an 8-byte aligned `Vec<u64>` buffer.
fn query_mib_table<F>(mut call: F) -> Option<(Vec<u64>, usize)>
where
    F: FnMut(*mut c_void, *mut u32) -> u32,
{
    let mut size: u32 = 0;
    let probe_rc = call(null_mut(), &mut size);
    if probe_rc != NO_ERROR && probe_rc != ERROR_INSUFFICIENT_BUFFER {
        return None;
    }

    let mut cap_bytes = (size as usize).saturating_add(4096).max(4096);
    let mut buf: Vec<u64> = Vec::new();

    for _ in 0..MAX_MIB_ATTEMPTS {
        if cap_bytes > MAX_MIB_BUF_BYTES {
            return None;
        }
        let words = cap_bytes.div_ceil(size_of::<u64>());
        buf.resize(words, 0u64);
        let allocated_bytes = buf.len() * size_of::<u64>();
        let Ok(mut req_size) = u32::try_from(allocated_bytes) else {
            return None;
        };

        let rc = call(buf.as_mut_ptr().cast::<c_void>(), &mut req_size);
        if rc == NO_ERROR {
            let valid_bytes = if req_size > 0 {
                (req_size as usize).min(allocated_bytes)
            } else {
                allocated_bytes
            };
            return Some((buf, valid_bytes));
        }
        if rc == ERROR_INSUFFICIENT_BUFFER {
            let requested = (req_size as usize).saturating_add(4096);
            cap_bytes = requested.max(cap_bytes.saturating_mul(2));
            continue;
        }
        return None;
    }
    None
}

/// Reads `dwNumEntries` + tightly packed `T` rows from an 8-byte aligned MIB table buffer.
fn parse_mib_rows<T: Copy>(buf: &[u64], valid_bytes: usize) -> Vec<T> {
    let header_size = size_of::<u32>();
    let row_size = size_of::<T>();
    if valid_bytes < header_size || row_size == 0 {
        return Vec::new();
    }

    let base = buf.as_ptr().cast::<u8>();
    // SAFETY: `buf` is 8-byte aligned and `valid_bytes >= 4` so reading leading `u32` is in-bounds.
    let raw_count = unsafe { base.cast::<u32>().read_unaligned() } as usize;
    let max_rows = (valid_bytes - header_size) / row_size;
    let count = raw_count.min(max_rows);

    let mut rows = Vec::with_capacity(count);
    for idx in 0..count {
        let offset = header_size + idx * row_size;
        // SAFETY: `offset + row_size <= valid_bytes <= buf.len() * 8`; `read_unaligned` handles 4-byte offset cleanly.
        let row = unsafe { base.add(offset).cast::<T>().read_unaligned() };
        rows.push(row);
    }
    rows
}

fn build_pid_name_map() -> HashMap<u32, String> {
    let mut map = HashMap::new();
    if let Ok(procs) = crate::radar::snapshot_processes_nt() {
        map.reserve(procs.len());
        for p in procs {
            map.insert(p.pid, p.name);
        }
    }
    map
}

fn resolve_pid_name(pid: u32, pid_names: &HashMap<u32, String>) -> String {
    if let Some(name) = pid_names.get(&pid)
        && !name.is_empty()
    {
        return name.clone();
    }
    match pid {
        0 => "System Idle Process".to_string(),
        4 => "System".to_string(),
        _ => "<unknown>".to_string(),
    }
}

/// Lists active listening TCP (IPv4 + IPv6) and bound UDP (IPv4 + IPv6) endpoints with owning PID
/// and process name resolved strictly via `NtQuerySystemInformation(5)` (zero process handles).
///
/// Deduplicates identical `(proto, ip_version, local_addr, local_port, pid)` rows, filters by
/// `filter_port` when `Some(port)`, and sorts deterministically by `(local_port, proto, pid)`.
pub fn list_listening_ports(filter_port: Option<u16>) -> Vec<PortOwnerEntry> {
    let api = iphlpapi();
    let pid_names = build_pid_name_map();

    let mut seen: HashSet<(&'static str, u8, String, u16, u32)> = HashSet::new();
    let mut entries: Vec<PortOwnerEntry> = Vec::new();

    let mut push_entry =
        |proto: &'static str, ip_version: u8, local_addr: String, local_port: u16, state: &'static str, pid: u32| {
            if let Some(target_port) = filter_port
                && local_port != target_port
            {
                return;
            }
            if !seen.insert((proto, ip_version, local_addr.clone(), local_port, pid)) {
                return;
            }
            let process_name = resolve_pid_name(pid, &pid_names);
            let protected = is_protected_port_process(pid, &process_name);
            entries.push(PortOwnerEntry {
                proto,
                ip_version,
                local_addr,
                local_port,
                state,
                pid,
                process_name,
                protected,
            });
        };

    if let Some(get_tcp) = api.get_extended_tcp_table {
        // TCP IPv4 listeners
        if let Some((buf, valid_bytes)) = query_mib_table(|ptr, sz| {
            // SAFETY: Valid dynamic `GetExtendedTcpTable` pointer and aligned buffer/size pointers.
            unsafe { get_tcp(ptr, sz, 0, AF_INET, TCP_TABLE_OWNER_PID_LISTENER, 0) }
        }) {
            for row in parse_mib_rows::<MibTcpRowOwnerPid>(&buf, valid_bytes) {
                let addr = Ipv4Addr::from(row.dw_local_addr.to_ne_bytes()).to_string();
                let port = mib_port_to_host(row.dw_local_port);
                let state = tcp_state_label(row.dw_state);
                push_entry("TCP", 4, addr, port, state, row.dw_owning_pid);
            }
        }

        // TCP IPv6 listeners
        if let Some((buf, valid_bytes)) = query_mib_table(|ptr, sz| {
            // SAFETY: Valid dynamic `GetExtendedTcpTable` pointer and aligned buffer/size pointers.
            unsafe { get_tcp(ptr, sz, 0, AF_INET6, TCP_TABLE_OWNER_PID_LISTENER, 0) }
        }) {
            for row in parse_mib_rows::<MibTcp6RowOwnerPid>(&buf, valid_bytes) {
                let addr = format!("[{}]", Ipv6Addr::from(row.uc_local_addr));
                let port = mib_port_to_host(row.dw_local_port);
                let state = tcp_state_label(row.dw_state);
                push_entry("TCP", 6, addr, port, state, row.dw_owning_pid);
            }
        }
    }

    if let Some(get_udp) = api.get_extended_udp_table {
        // UDP IPv4 endpoints
        if let Some((buf, valid_bytes)) = query_mib_table(|ptr, sz| {
            // SAFETY: Valid dynamic `GetExtendedUdpTable` pointer and aligned buffer/size pointers.
            unsafe { get_udp(ptr, sz, 0, AF_INET, UDP_TABLE_OWNER_PID, 0) }
        }) {
            for row in parse_mib_rows::<MibUdpRowOwnerPid>(&buf, valid_bytes) {
                let addr = Ipv4Addr::from(row.dw_local_addr.to_ne_bytes()).to_string();
                let port = mib_port_to_host(row.dw_local_port);
                push_entry("UDP", 4, addr, port, "UDP", row.dw_owning_pid);
            }
        }

        // UDP IPv6 endpoints
        if let Some((buf, valid_bytes)) = query_mib_table(|ptr, sz| {
            // SAFETY: Valid dynamic `GetExtendedUdpTable` pointer and aligned buffer/size pointers.
            unsafe { get_udp(ptr, sz, 0, AF_INET6, UDP_TABLE_OWNER_PID, 0) }
        }) {
            for row in parse_mib_rows::<MibUdp6RowOwnerPid>(&buf, valid_bytes) {
                let addr = format!("[{}]", Ipv6Addr::from(row.uc_local_addr));
                let port = mib_port_to_host(row.dw_local_port);
                push_entry("UDP", 6, addr, port, "UDP", row.dw_owning_pid);
            }
        }
    }

    entries.sort_by(|a, b| {
        a.local_port
            .cmp(&b.local_port)
            .then_with(|| a.proto.cmp(b.proto))
            .then_with(|| a.pid.cmp(&b.pid))
            .then_with(|| a.ip_version.cmp(&b.ip_version))
            .then_with(|| a.local_addr.cmp(&b.local_addr))
    });

    entries
}

/// Safely terminates the process owning a listening port with multi-layer guardrails:
/// 1. Refuses system PIDs (`<= 4`), current process PID, critical Windows/RustWin/shell processes,
///    and anti-cheat executables.
/// 2. When `expected_port` is `Some(port)`, verifies `pid` currently owns `port` right before opening.
/// 3. Records a best-effort journal entry via `crate::journal::record_before_mutation`.
/// 4. Opens the process strictly through `crate::gpu_prio::audited_open_process(PROCESS_TERMINATE, pid, None)`,
///    checks live creation time against the NT snapshot to defeat PID-reuse races, and calls
///    `TerminateProcess(h, 1)` followed by RAII `CloseHandle(h)`.
pub fn kill_port_owner_pid(pid: u32, expected_port: Option<u16>) -> Result<String, String> {
    if pid <= 4 {
        return Err(format!("refusing to terminate protected system PID {pid}"));
    }
    let self_pid = std::process::id();
    if pid == self_pid {
        return Err(format!(
            "refusing to terminate current process (PID {pid})"
        ));
    }

    let procs = crate::radar::snapshot_processes_nt()
        .map_err(|e| format!("failed to inspect live processes before termination: {e}"))?;
    let Some(proc_info) = procs.into_iter().find(|p| p.pid == pid) else {
        return Err(format!("PID {pid} is not running"));
    };

    if is_protected_port_process(pid, &proc_info.name) {
        return Err(format!(
            "refusing to terminate protected system/core process '{}' (PID {pid})",
            proc_info.name
        ));
    }
    let base_lower = proc_info
        .name
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(&proc_info.name)
        .trim()
        .to_ascii_lowercase();
    if crate::gpu_prio::is_anticheat_exe_name(&base_lower) {
        return Err(format!(
            "refusing to terminate protected anti-cheat process '{}' (PID {pid})",
            proc_info.name
        ));
    }

    if let Some(port) = expected_port {
        let owners = list_listening_ports(Some(port));
        if !owners.iter().any(|e| e.pid == pid && e.local_port == port) {
            return Err(format!(
                "PID {pid} ('{}') does not currently own listening port {port}; aborted to prevent PID-reuse termination",
                proc_info.name
            ));
        }
    }

    // Best-effort audit journal: never block a non-elevated developer from killing their own server.
    let journal_note = match crate::journal::record_before_mutation(
        "network",
        "kill_port_owner",
        &format!("pid={pid}"),
        "TERMINATE_PROCESS",
        "LISTENING",
        "TERMINATED",
    ) {
        Ok(()) => String::new(),
        Err(e) => format!(" (journal skipped: {e})"),
    };

    let h = crate::gpu_prio::audited_open_process(PROCESS_TERMINATE, pid, None);
    if h == 0 || h == INVALID_HANDLE_VALUE {
        // SAFETY: `GetLastError` is thread-local and always safe to call.
        let err = unsafe { GetLastError() };
        return Err(format!(
            "failed to open PID {pid} ('{}') for termination (Win32 error {err})",
            proc_info.name
        ));
    }
    let guard = HandleGuard(h);

    // Secondary PID-reuse check using creation time from the live handle when available.
    if proc_info.create_time_100ns > 0 {
        let mut create = WinFileTime::default();
        let mut exit = WinFileTime::default();
        let mut kernel = WinFileTime::default();
        let mut user = WinFileTime::default();
        // SAFETY: `guard.0` is a valid process handle and all 4 output pointers point to stack variables.
        let got_times = unsafe {
            GetProcessTimes(guard.0, &mut create, &mut exit, &mut kernel, &mut user) != 0
        };
        if got_times {
            let live_create = ((u64::from(create.high) << 32) | u64::from(create.low)) as i64;
            if live_create > 0 && live_create != proc_info.create_time_100ns {
                return Err(format!(
                    "PID {pid} was recycled before termination; aborted safely"
                ));
            }
        }
    }

    // SAFETY: `guard.0` is a verified handle opened with `PROCESS_TERMINATE` via `audited_open_process`.
    let terminated = unsafe { TerminateProcess(guard.0, 1) };
    drop(guard);

    if terminated == 0 {
        // SAFETY: `GetLastError` is thread-local and always safe to call.
        let err = unsafe { GetLastError() };
        return Err(format!(
            "TerminateProcess failed for PID {pid} ('{}') (Win32 error {err})",
            proc_info.name
        ));
    }

    let port_suffix = match expected_port {
        Some(port) => format!(" on port {port}"),
        None => String::new(),
    };
    Ok(format!(
        "Terminated PID {pid} ('{}'){port_suffix}{journal_note}",
        proc_info.name
    ))
}

// ---------------------------------------------------------------------------
// 2. Camera & Mic Privacy Monitor + HKCU Consent Toggle
// ---------------------------------------------------------------------------

/// Supported CapabilityAccessManager privacy devices.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivacyDevice {
    Microphone,
    Webcam,
}

impl PrivacyDevice {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Microphone => "microphone",
            Self::Webcam => "webcam",
        }
    }

    fn consent_root_subkey(self) -> String {
        format!(r"{CONSENT_STORE_BASE}\{}", self.as_str())
    }
}

/// Per-application camera or microphone consent and usage record from Windows `ConsentStore`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivacyAccessEntry {
    pub device: PrivacyDevice,
    pub app_key: String,
    pub display_name: String,
    pub full_path_or_id: String,
    pub non_packaged: bool,
    pub allowed: Option<bool>,
    pub active_now: bool,
    pub stale_active_hint: bool,
    pub last_used_unix_secs: Option<i64>,
}

/// Combined read-only snapshot of HKCU camera & microphone global consent and per-app history.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PrivacySnapshot {
    pub mic_global_allowed: Option<bool>,
    pub cam_global_allowed: Option<bool>,
    pub entries: Vec<PrivacyAccessEntry>,
}

/// Replaces `#` path separators used in Windows `ConsentStore\*\NonPackaged` subkey names with `\`
/// and returns the clean executable basename.
pub fn unescape_consent_nonpackaged_path(raw: &str) -> String {
    let unescaped = raw.replace('#', "\\");
    let trimmed = unescaped.trim().trim_end_matches(['\\', '/']);
    if trimmed.is_empty() {
        return String::new();
    }
    trimmed
        .rsplit(['\\', '/'])
        .find(|seg| !seg.is_empty())
        .unwrap_or(trimmed)
        .to_string()
}

/// Converts a Windows FILETIME (100-ns ticks since `1601-01-01T00:00:00Z`) into Unix epoch seconds.
/// Returns `None` for zero or pre-1970 timestamps.
pub fn filetime_to_unix_secs(ft: u64) -> Option<i64> {
    if ft < FILETIME_UNIX_EPOCH_TICKS {
        return None;
    }
    let unix_secs = (ft - FILETIME_UNIX_EPOCH_TICKS) / TICKS_PER_SECOND;
    i64::try_from(unix_secs).ok()
}

fn friendly_uwp_display_name(subkey: &str) -> String {
    if let Some((prefix, _publisher)) = subkey.rsplit_once('_')
        && !prefix.is_empty()
    {
        return prefix.to_string();
    }
    subkey.to_string()
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

fn reg_open_hkcu_read(subkey: &str) -> Option<HKeyGuard> {
    let wide = to_wide_nul(subkey);
    let mut hkey: isize = 0;
    // SAFETY: `wide` is NUL-terminated UTF-16; `hkey` is valid stack output storage.
    let rc = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            wide.as_ptr(),
            0,
            KEY_READ | KEY_WOW64_64KEY,
            &mut hkey,
        )
    };
    if rc == ERROR_SUCCESS && hkey != 0 {
        Some(HKeyGuard(hkey))
    } else {
        None
    }
}

fn reg_query_sz(hkey: isize, value_name: &str) -> Option<String> {
    let name_wide = to_wide_nul(value_name);
    let mut reg_type: u32 = 0;
    let mut byte_len: u32 = 0;
    // SAFETY: Standard size-query call to `RegQueryValueExW`.
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            name_wide.as_ptr(),
            null_mut(),
            &mut reg_type,
            null_mut(),
            &mut byte_len,
        )
    };
    if rc != ERROR_SUCCESS || reg_type != REG_SZ || byte_len == 0 || byte_len > 65_536 {
        return None;
    }

    let mut raw = vec![0u8; byte_len as usize];
    let mut actual_len = byte_len;
    // SAFETY: `raw` has length `byte_len` matching `actual_len`.
    let rc2 = unsafe {
        RegQueryValueExW(
            hkey,
            name_wide.as_ptr(),
            null_mut(),
            &mut reg_type,
            raw.as_mut_ptr(),
            &mut actual_len,
        )
    };
    if rc2 != ERROR_SUCCESS || reg_type != REG_SZ {
        return None;
    }

    let used = (actual_len as usize).min(raw.len());
    let (pairs, _) = raw[..used].as_chunks::<2>();
    let mut units = Vec::with_capacity(pairs.len());
    for &pair in pairs {
        units.push(u16::from_le_bytes(pair));
    }
    while units.last() == Some(&0) {
        units.pop();
    }
    Some(String::from_utf16_lossy(&units))
}

fn reg_query_qword(hkey: isize, value_name: &str) -> Option<u64> {
    let name_wide = to_wide_nul(value_name);
    let mut reg_type: u32 = 0;
    let mut raw = [0u8; 8];
    let mut byte_len: u32 = 8;
    // SAFETY: `raw` is 8 bytes matching `byte_len`.
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            name_wide.as_ptr(),
            null_mut(),
            &mut reg_type,
            raw.as_mut_ptr(),
            &mut byte_len,
        )
    };
    if rc == ERROR_SUCCESS && reg_type == REG_QWORD && byte_len == 8 {
        Some(u64::from_le_bytes(raw))
    } else {
        None
    }
}

fn reg_enum_subkeys(hkey: isize) -> Vec<String> {
    let mut out = Vec::new();
    let mut name_buf = [0u16; 512];
    for idx in 0..MAX_REG_ENUM_KEYS {
        let mut name_len = name_buf.len() as u32;
        // SAFETY: `name_buf` has capacity `name_len` UTF-16 code units.
        let rc = unsafe {
            RegEnumKeyExW(
                hkey,
                idx,
                name_buf.as_mut_ptr(),
                &mut name_len,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
            )
        };
        if rc == ERROR_NO_MORE_ITEMS {
            break;
        }
        if rc == ERROR_MORE_DATA {
            continue;
        }
        if rc != ERROR_SUCCESS {
            break;
        }
        let len = (name_len as usize).min(name_buf.len());
        if len > 0 {
            out.push(String::from_utf16_lossy(&name_buf[..len]));
        }
    }
    out
}

fn parse_consent_value(raw: Option<&str>) -> Option<bool> {
    let val = raw?.trim();
    if val.eq_ignore_ascii_case("Allow") {
        Some(true)
    } else if val.eq_ignore_ascii_case("Deny") {
        Some(false)
    } else {
        None
    }
}

fn read_privacy_entry(
    device: PrivacyDevice,
    full_reg_subkey: &str,
    app_key: String,
    display_name: String,
    full_path_or_id: String,
    non_packaged: bool,
    now_secs: i64,
) -> Option<PrivacyAccessEntry> {
    let key = reg_open_hkcu_read(full_reg_subkey)?;
    let raw_val = reg_query_sz(key.0, "Value");
    let allowed = parse_consent_value(raw_val.as_deref());
    let last_used_start = reg_query_qword(key.0, "LastUsedTimeStart").unwrap_or(0);
    let last_used_stop = reg_query_qword(key.0, "LastUsedTimeStop").unwrap_or(0);

    let active_now = last_used_start > 0 && last_used_stop == 0;
    let start_unix = filetime_to_unix_secs(last_used_start);
    let stale_active_hint = active_now
        && start_unix
            .is_some_and(|start| now_secs.saturating_sub(start) > STALE_ACTIVE_THRESHOLD_SECS);
    let latest_ft = last_used_start.max(last_used_stop);
    let last_used_unix_secs = filetime_to_unix_secs(latest_ft);

    Some(PrivacyAccessEntry {
        device,
        app_key,
        display_name,
        full_path_or_id,
        non_packaged,
        allowed,
        active_now,
        stale_active_hint,
        last_used_unix_secs,
    })
}

fn combine_global_consent(
    root_allowed: Option<bool>,
    nonpackaged_allowed: Option<bool>,
) -> Option<bool> {
    match (root_allowed, nonpackaged_allowed) {
        (Some(false), _) | (_, Some(false)) => Some(false),
        (Some(true), _) | (_, Some(true)) => Some(true),
        (None, None) => None,
    }
}

fn effective_nonpackaged_entry_allowed(
    entry_val: Option<bool>,
    effective_global: Option<bool>,
) -> Option<bool> {
    if effective_global == Some(false) {
        Some(false)
    } else {
        entry_val.or(effective_global)
    }
}

fn scan_device_consent(
    device: PrivacyDevice,
    now_secs: i64,
    entries: &mut Vec<PrivacyAccessEntry>,
) -> Option<bool> {
    let root_subkey = device.consent_root_subkey();
    let root_key = reg_open_hkcu_read(&root_subkey)?;
    let global_val = reg_query_sz(root_key.0, "Value");
    let root_allowed = parse_consent_value(global_val.as_deref());
    let mut nonpackaged_allowed: Option<bool> = None;

    let children = reg_enum_subkeys(root_key.0);
    for child in children {
        if child.eq_ignore_ascii_case("NonPackaged") {
            let np_root_subkey = format!(r"{root_subkey}\{child}");
            if let Some(np_key) = reg_open_hkcu_read(&np_root_subkey) {
                let np_val = reg_query_sz(np_key.0, "Value");
                nonpackaged_allowed = parse_consent_value(np_val.as_deref());
                let effective_np = combine_global_consent(root_allowed, nonpackaged_allowed);
                for np_child in reg_enum_subkeys(np_key.0) {
                    let full_reg = format!(r"{np_root_subkey}\{np_child}");
                    let app_key = format!(r"NonPackaged\{np_child}");
                    let display_name = unescape_consent_nonpackaged_path(&np_child);
                    let full_path = np_child.replace('#', "\\");
                    if let Some(mut entry) = read_privacy_entry(
                        device,
                        &full_reg,
                        app_key,
                        display_name,
                        full_path,
                        true,
                        now_secs,
                    ) {
                        entry.allowed =
                            effective_nonpackaged_entry_allowed(entry.allowed, effective_np);
                        entries.push(entry);
                    }
                }
            }
        } else {
            let full_reg = format!(r"{root_subkey}\{child}");
            let display_name = friendly_uwp_display_name(&child);
            if let Some(entry) = read_privacy_entry(
                device,
                &full_reg,
                child.clone(),
                display_name,
                child,
                false,
                now_secs,
            ) {
                entries.push(entry);
            }
        }
    }

    combine_global_consent(root_allowed, nonpackaged_allowed)
}

/// 100% read-only, non-elevated scan of Windows HKCU `CapabilityAccessManager\ConsentStore`
/// for both `microphone` and `webcam` (packaged UWP/MSIX + `NonPackaged` desktop apps).
///
/// Entries are sorted with `active_now` first, then newest `last_used_unix_secs` descending.
pub fn scan_privacy_access() -> PrivacySnapshot {
    let now_secs = now_unix_secs();
    let mut entries = Vec::new();
    let mic_global_allowed = scan_device_consent(PrivacyDevice::Microphone, now_secs, &mut entries);
    let cam_global_allowed = scan_device_consent(PrivacyDevice::Webcam, now_secs, &mut entries);

    entries.sort_by(|a, b| {
        b.active_now
            .cmp(&a.active_now)
            .then_with(|| b.last_used_unix_secs.cmp(&a.last_used_unix_secs))
            .then_with(|| {
                a.display_name
                    .to_ascii_lowercase()
                    .cmp(&b.display_name.to_ascii_lowercase())
            })
            .then_with(|| a.app_key.cmp(&b.app_key))
    });

    PrivacySnapshot {
        mic_global_allowed,
        cam_global_allowed,
        entries,
    }
}

fn validate_privacy_app_key(app_key: &str) -> Result<&str, String> {
    if app_key.is_empty() || app_key.trim().is_empty() {
        return Err("app_key must not be empty".to_string());
    }
    if app_key.len() > MAX_APP_KEY_LEN {
        return Err(format!("app_key exceeds maximum length ({MAX_APP_KEY_LEN})"));
    }
    if app_key.contains('\0') {
        return Err("app_key must not contain NUL bytes".to_string());
    }
    if app_key.contains("..") {
        return Err("app_key must not contain path traversal ('..')".to_string());
    }
    if app_key.starts_with('\\')
        || app_key.starts_with('/')
        || app_key.ends_with('\\')
        || app_key.ends_with('/')
    {
        return Err("app_key must not start or end with a path separator".to_string());
    }
    if app_key.contains('/') || app_key.contains("\\\\") {
        return Err("app_key contains invalid path separator sequence".to_string());
    }

    let segments: Vec<&str> = app_key.split('\\').collect();
    if segments.is_empty() || segments.len() > 2 {
        return Err("app_key must be '<subkey>' or 'NonPackaged\\<subkey>'".to_string());
    }
    for seg in &segments {
        if seg.trim().is_empty() || *seg == "." || *seg == ".." {
            return Err("app_key contains invalid segment".to_string());
        }
    }
    if segments.len() == 2 && !segments[0].eq_ignore_ascii_case("NonPackaged") {
        return Err(
            "nested app_key must start with 'NonPackaged\\' under ConsentStore".to_string(),
        );
    }

    Ok(app_key)
}

fn write_hkcu_consent_value(subkey: &str, op: &str, allow: bool) -> Result<String, String> {
    let target_val = if allow { "Allow" } else { "Deny" };
    let prev_val = reg_open_hkcu_read(subkey).and_then(|k| reg_query_sz(k.0, "Value"));
    let (before_type, before_val) = match prev_val {
        Some(v) => ("SZ", v),
        None => ("ABSENT", crate::journal::VALUE_ABSENT.to_string()),
    };

    // Journal before mutating HKCU so `rustwin restore` can reverse cleanly.
    let target_label = format!(r"HKCU\{subkey}\Value");
    crate::journal::record_before_mutation(
        "privacy",
        op,
        &target_label,
        before_type,
        &before_val,
        target_val,
    )?;

    let subkey_wide = to_wide_nul(subkey);
    let mut hkey: isize = 0;
    // SAFETY: `subkey_wide` is NUL-terminated UTF-16; writes strictly inside `HKEY_CURRENT_USER`.
    let rc_open = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            subkey_wide.as_ptr(),
            0,
            null(),
            0,
            KEY_WRITE | KEY_WOW64_64KEY,
            null(),
            &mut hkey,
            null_mut(),
        )
    };
    if rc_open != ERROR_SUCCESS || hkey == 0 {
        return Err(format!(
            "RegCreateKeyExW failed for HKCU\\{subkey} (Win32 error {rc_open})"
        ));
    }
    let key_guard = HKeyGuard(hkey);

    let val_name_wide = to_wide_nul("Value");
    let val_data_wide = to_wide_nul(target_val);
    let byte_len = u32::try_from(val_data_wide.len().saturating_mul(size_of::<u16>()))
        .map_err(|_| "registry value exceeds u32 byte length".to_string())?;

    // SAFETY: `key_guard.0` is a valid writable HKCU handle; pointers and byte_len match `val_data_wide`.
    let rc_set = unsafe {
        RegSetValueExW(
            key_guard.0,
            val_name_wide.as_ptr(),
            0,
            REG_SZ,
            val_data_wide.as_ptr().cast::<u8>(),
            byte_len,
        )
    };
    if rc_set != ERROR_SUCCESS {
        return Err(format!(
            "RegSetValueExW failed for HKCU\\{subkey}\\Value (Win32 error {rc_set})"
        ));
    }

    Ok(format!(
        "Set HKCU\\{subkey}\\Value = \"{target_val}\" (was \"{before_val}\")"
    ))
}

/// Safely toggles global HKCU `"Value" = "Allow" | "Deny"` on the device's `ConsentStore` root
/// (`microphone` or `webcam`) with pre-mutation journaling. Works non-elevated.
pub fn set_global_privacy_consent(device: PrivacyDevice, allow: bool) -> Result<String, String> {
    let subkey = device.consent_root_subkey();
    write_hkcu_consent_value(&subkey, "set_global_privacy_consent", allow)
}

/// Safely toggles per-app HKCU `"Value" = "Allow" | "Deny"` under `ConsentStore\{device}\{app_key}`
/// after strict validation rejecting `..`, NUL bytes, leading/trailing `\`, and invalid paths.
/// Journaled before mutation; works non-elevated.
pub fn set_app_privacy_consent(
    device: PrivacyDevice,
    app_key: &str,
    allow: bool,
) -> Result<String, String> {
    let validated = validate_privacy_app_key(app_key)?;
    let subkey = format!(r"{}\{validated}", device.consent_root_subkey());
    write_hkcu_consent_value(&subkey, "set_app_privacy_consent", allow)
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{align_of, size_of};
    use std::net::TcpListener;

    #[test]
    fn mib_v4_and_v6_structs_match_win64_abi() {
        assert_eq!(size_of::<MibTcpRowOwnerPid>(), 24);
        assert_eq!(size_of::<MibTcp6RowOwnerPid>(), 56);
        assert_eq!(size_of::<MibUdpRowOwnerPid>(), 12);
        assert_eq!(size_of::<MibUdp6RowOwnerPid>(), 28);

        assert_eq!(align_of::<MibTcpRowOwnerPid>(), 4);
        assert_eq!(align_of::<MibTcp6RowOwnerPid>(), 4);
        assert_eq!(align_of::<MibUdpRowOwnerPid>(), 4);
        assert_eq!(align_of::<MibUdp6RowOwnerPid>(), 4);

        // Verify network-byte-order port decoding in the low 16 bits with dirty upper 16 bits.
        let raw_port_443 = 0xDEAD_0000u32 | u32::from(u16::from_ne_bytes(443u16.to_be_bytes()));
        assert_eq!(mib_port_to_host(raw_port_443), 443);
        let raw_port_8080 = u32::from(u16::from_ne_bytes(8080u16.to_be_bytes()));
        assert_eq!(mib_port_to_host(raw_port_8080), 8080);
    }

    #[test]
    fn unescape_nonpackaged_and_filetime_conversion_work() {
        assert_eq!(
            unescape_consent_nonpackaged_path("C:#Program Files#Acme#Studio#demo.exe"),
            "demo.exe"
        );
        assert_eq!(
            unescape_consent_nonpackaged_path(r"NonPackaged\C:#Program Files#App#audio_host.exe"),
            "audio_host.exe"
        );
        assert_eq!(
            unescape_consent_nonpackaged_path("C:#ProgramData#Tools#app#"),
            "app"
        );
        assert_eq!(unescape_consent_nonpackaged_path("plain.exe"), "plain.exe");
        assert_eq!(unescape_consent_nonpackaged_path(""), "");

        assert_eq!(filetime_to_unix_secs(0), None);
        assert_eq!(filetime_to_unix_secs(FILETIME_UNIX_EPOCH_TICKS - 1), None);
        assert_eq!(filetime_to_unix_secs(FILETIME_UNIX_EPOCH_TICKS), Some(0));

        let sample_unix: u64 = 1_700_000_000;
        let sample_ft = FILETIME_UNIX_EPOCH_TICKS + sample_unix * TICKS_PER_SECOND + 9_999_999;
        assert_eq!(filetime_to_unix_secs(sample_ft), Some(sample_unix as i64));

        // App key validation safety checks (without mutating HKCU).
        assert!(validate_privacy_app_key("Microsoft.WindowsCamera_8wekyb3d8bbwe").is_ok());
        assert!(
            validate_privacy_app_key(r"NonPackaged\C:#Program Files#Acme#demo.exe").is_ok()
        );
        assert!(validate_privacy_app_key("NonPackaged").is_ok());
        assert!(validate_privacy_app_key("").is_err());
        assert!(validate_privacy_app_key(r"..\webcam").is_err());
        assert!(validate_privacy_app_key(r"\Microsoft.WindowsCamera_8wekyb3d8bbwe").is_err());
        assert!(validate_privacy_app_key("bad\0key").is_err());
        assert!(validate_privacy_app_key(r"NonPackaged\..\webcam").is_err());
        assert!(validate_privacy_app_key(r"OtherDir\sub").is_err());
        assert!(set_app_privacy_consent(PrivacyDevice::Microphone, r"..\webcam", false).is_err());
    }

    #[test]
    fn kill_port_owner_refuses_system_and_self_pids() {
        assert!(kill_port_owner_pid(0, None).is_err());
        assert!(kill_port_owner_pid(4, None).is_err());
        assert!(kill_port_owner_pid(std::process::id(), None).is_err());
        assert!(kill_port_owner_pid(std::process::id(), Some(8080)).is_err());

        assert!(is_protected_port_process(0, "System Idle Process"));
        assert!(is_protected_port_process(4, "System"));
        assert!(is_protected_port_process(1000, "csrss.exe"));
        assert!(is_protected_port_process(1001, "lsass.exe"));
        assert!(is_protected_port_process(1002, "dwm.exe"));
        assert!(is_protected_port_process(1003, "explorer.exe"));
        assert!(is_protected_port_process(1004, "rustwind.exe"));
        assert!(is_protected_port_process(1005, "rustwin-hub.exe"));
        assert!(is_protected_port_process(1006, "rustyfiles.exe"));
        assert!(!is_protected_port_process(42_424, "node.exe"));
    }

    #[test]
    fn live_listening_ports_and_privacy_scan_smoke() {
        // Bind an ephemeral loopback TCPv4 listener and confirm live MIB lookup resolves our PID + port.
        let listener_v4 = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral IPv4 listener");
        let port_v4 = listener_v4.local_addr().expect("local_addr").port();
        let self_pid = std::process::id();

        let filtered = list_listening_ports(Some(port_v4));
        assert!(
            filtered.iter().any(|e| {
                e.proto == "TCP"
                    && e.ip_version == 4
                    && e.local_addr == "127.0.0.1"
                    && e.local_port == port_v4
                    && e.state == "LISTEN"
                    && e.pid == self_pid
            }),
            "expected ephemeral IPv4 listener (pid={self_pid}, port={port_v4}) in {filtered:?}"
        );

        // If IPv6 loopback is available on this host, verify IPv6 bracketed formatting & port decoding too.
        if let Ok(listener_v6) = TcpListener::bind("[::1]:0") {
            let port_v6 = listener_v6.local_addr().expect("local_addr v6").port();
            let filtered_v6 = list_listening_ports(Some(port_v6));
            assert!(
                filtered_v6.iter().any(|e| {
                    e.proto == "TCP"
                        && e.ip_version == 6
                        && e.local_addr == "[::1]"
                        && e.local_port == port_v6
                        && e.state == "LISTEN"
                        && e.pid == self_pid
                }),
                "expected ephemeral IPv6 listener (pid={self_pid}, port={port_v6}) in {filtered_v6:?}"
            );
            drop(listener_v6);
        }
        drop(listener_v4);

        // Full unfiltered port listing invariants: valid proto/ip_version, bracketed IPv6, deduped, sorted.
        let all_ports = list_listening_ports(None);
        assert!(!all_ports.is_empty(), "expected at least one listening port on Windows");
        let mut dedup_check = HashSet::new();
        for pair in all_ports.windows(2) {
            let lhs = (pair[0].local_port, pair[0].proto, pair[0].pid);
            let rhs = (pair[1].local_port, pair[1].proto, pair[1].pid);
            assert!(lhs <= rhs, "ports not sorted by (local_port, proto, pid): {lhs:?} > {rhs:?}");
        }
        for e in &all_ports {
            assert!(matches!(e.proto, "TCP" | "UDP"));
            assert!(matches!(e.ip_version, 4 | 6));
            if e.ip_version == 6 {
                assert!(
                    e.local_addr.starts_with('[') && e.local_addr.ends_with(']'),
                    "IPv6 address must be bracketed: {}",
                    e.local_addr
                );
            }
            assert!(
                dedup_check.insert((e.proto, e.ip_version, e.local_addr.clone(), e.local_port, e.pid)),
                "duplicate port entry found: {e:?}"
            );
        }

        // Read-only privacy snapshot invariants: no panic, active_now first then newest timestamp descending.
        let snap = scan_privacy_access();
        for pair in snap.entries.windows(2) {
            let a = &pair[0];
            let b = &pair[1];
            assert!(
                (a.active_now, a.last_used_unix_secs) >= (b.active_now, b.last_used_unix_secs),
                "privacy entries not sorted (active_now desc, last_used desc): {a:?} before {b:?}"
            );
        }
        for entry in &snap.entries {
            if entry.stale_active_hint {
                assert!(entry.active_now, "stale_active_hint requires active_now=true");
            }
        }
    }

    #[test]
    fn nonpackaged_deny_overrides_root_allow_for_global_and_desktop_entries() {
        assert_eq!(combine_global_consent(Some(true), Some(true)), Some(true));
        assert_eq!(combine_global_consent(Some(true), None), Some(true));
        assert_eq!(combine_global_consent(Some(true), Some(false)), Some(false));
        assert_eq!(combine_global_consent(Some(false), Some(true)), Some(false));
        assert_eq!(combine_global_consent(None, Some(false)), Some(false));
        assert_eq!(combine_global_consent(None, None), None);

        assert_eq!(
            effective_nonpackaged_entry_allowed(None, Some(false)),
            Some(false)
        );
        assert_eq!(
            effective_nonpackaged_entry_allowed(Some(true), Some(false)),
            Some(false)
        );
        assert_eq!(
            effective_nonpackaged_entry_allowed(None, Some(true)),
            Some(true)
        );
        assert_eq!(
            effective_nonpackaged_entry_allowed(Some(false), Some(true)),
            Some(false)
        );
    }
}
