//! Pure Win32 Per-Process Network/Firewall, Disk/DriverStore & Crash/Handle Forensics
//! for `rustwin-hub` (RustWin OS v1.1 — 0 external crates, 0.0 MiB VRAM).
//!
//! Security & FFI invariants:
//! - ALL dynamic DLL loads use `LoadLibraryExW(..., 0, LOAD_LIBRARY_SEARCH_SYSTEM32)`.
//! - ALL system subprocesses (`netsh.exe`, `pnputil.exe`) use absolute `%SystemRoot%\System32` paths.
//! - ALL `GetExtendedTcpTable` / `GetExtendedUdpTable` buffers are 8-byte aligned `Vec<u64>`.
//! - Firewall mutations require elevation, strict EXE path validation, protected core process
//!   denylist checks, and fail-closed `rustwin_vram::journal::record_before_mutation`.

use std::collections::{HashMap, HashSet};
use std::ffi::{OsString, c_void};
use std::fs;
use std::mem::{size_of, zeroed};
use std::net::Ipv4Addr;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::fs::MetadataExt;
use std::os::windows::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::ptr::null_mut;
use std::time::{Duration, Instant};

use crate::data::{expand_env_strings, to_wide_nul};
use crate::i18n::{Lang, tr};
use crate::subsystems::system32_exe;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;
const CP_OEMCP: u32 = 1;

const AF_INET: u32 = 2;
const TCP_TABLE_OWNER_PID_ALL: u32 = 5;
const UDP_TABLE_OWNER_PID: u32 = 1;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const MIB_TCP_STATE_LISTEN: u32 = 2;
const MIB_TCP_STATE_ESTAB: u32 = 5;

const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
const INVALID_HANDLE_VALUE: isize = -1;

const DRIVE_FIXED: u32 = 3;
const INVALID_FILE_ATTRIBUTES: u32 = 0xFFFF_FFFF;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
const FILE_SHARE_READ: u32 = 0x0000_0001;
const FILE_SHARE_WRITE: u32 = 0x0000_0002;
const OPEN_EXISTING: u32 = 3;
const IOCTL_STORAGE_QUERY_PROPERTY: u32 = 0x002D_1400;
const STORAGE_DEVICE_SEEK_PENALTY_PROPERTY: u32 = 7;
const PROPERTY_STANDARD_QUERY: u32 = 0;
const SW_SHOWNORMAL: i32 = 1;

#[repr(C)]
struct StoragePropertyQuery {
    property_id: u32,
    query_type: u32,
    additional_parameters: [u8; 1],
}

#[repr(C)]
struct DeviceSeekPenaltyDescriptor {
    version: u32,
    size: u32,
    incurs_seek_penalty: u8,
}

const HKEY_LOCAL_MACHINE: isize = -2147483646isize;
const KEY_READ: u32 = 0x20019;
const KEY_WOW64_64KEY: u32 = 0x0100;
const REG_SZ: u32 = 1;
const REG_EXPAND_SZ: u32 = 2;
const REG_DWORD: u32 = 4;
const ERROR_NO_MORE_ITEMS: u32 = 259;

/// Critical Windows & RustWin OS processes that MUST NEVER be blocked in Windows Firewall.
pub const PROTECTED_FIREWALL_PROCESSES: &[&str] = &[
    "svchost.exe",
    "system",
    "lsass.exe",
    "rustwind.exe",
    "rustwin-hub.exe",
    "rustyfiles.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "smss.exe",
    "winlogon.exe",
    "dwm.exe",
];

#[repr(C)]
#[derive(Clone, Copy)]
struct MibTcpRowOwnerPid {
    dw_state: u32,
    dw_local_addr: u32,
    dw_local_port: u32,
    dw_remote_addr: u32,
    dw_remote_port: u32,
    dw_owning_pid: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct MibUdpRowOwnerPid {
    dw_local_addr: u32,
    dw_local_port: u32,
    dw_owning_pid: u32,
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

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LoadLibraryExW(name: *const u16, file: isize, flags: u32) -> isize;
    fn FreeLibrary(module: isize) -> i32;
    fn GetProcAddress(module: isize, proc_name: *const i8) -> *const c_void;
    fn MultiByteToWideChar(
        code_page: u32,
        flags: u32,
        src: *const u8,
        src_len: i32,
        dst: *mut u16,
        dst_len: i32,
    ) -> i32;
    fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> isize;
    fn Process32FirstW(snapshot: isize, entry: *mut ProcessEntry32W) -> i32;
    fn Process32NextW(snapshot: isize, entry: *mut ProcessEntry32W) -> i32;
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> isize;
    fn QueryFullProcessImageNameW(
        h_proc: isize,
        flags: u32,
        exe_name: *mut u16,
        size: *mut u32,
    ) -> i32;
    fn GetProcessHandleCount(h_proc: isize, handle_count: *mut u32) -> i32;
    fn CloseHandle(handle: isize) -> i32;
    fn GetLogicalDrives() -> u32;
    fn GetFileAttributesW(file_name: *const u16) -> u32;
    fn GetDriveTypeW(root_path: *const u16) -> u32;
    fn GetDiskFreeSpaceExW(
        directory_name: *const u16,
        free_bytes_available: *mut u64,
        total_bytes: *mut u64,
        total_free_bytes: *mut u64,
    ) -> i32;
    fn CreateFileW(
        file_name: *const u16,
        desired_access: u32,
        share_mode: u32,
        security_attrs: *const c_void,
        creation_disposition: u32,
        flags_and_attrs: u32,
        template_file: isize,
    ) -> isize;
    fn DeviceIoControl(
        h_device: isize,
        io_control_code: u32,
        in_buffer: *const c_void,
        in_buffer_size: u32,
        out_buffer: *mut c_void,
        out_buffer_size: u32,
        bytes_returned: *mut u32,
        overlapped: *mut c_void,
    ) -> i32;
}

#[link(name = "shell32")]
unsafe extern "system" {
    fn ShellExecuteW(
        hwnd: isize,
        operation: *const u16,
        file: *const u16,
        parameters: *const u16,
        directory: *const u16,
        show_cmd: i32,
    ) -> isize;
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
    fn RegCloseKey(h_key: isize) -> u32;
}

fn load_system32_dll(name: &str) -> isize {
    let w = to_wide_nul(name);
    unsafe { LoadLibraryExW(w.as_ptr(), 0, LOAD_LIBRARY_SEARCH_SYSTEM32) }
}

fn decode_oem_bytes(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    let len = i32::try_from(bytes.len()).unwrap_or(i32::MAX);
    let needed = unsafe { MultiByteToWideChar(CP_OEMCP, 0, bytes.as_ptr(), len, null_mut(), 0) };
    if needed <= 0 {
        return String::from_utf8_lossy(bytes).into_owned();
    }
    let mut wide = vec![0u16; needed as usize];
    let written = unsafe {
        MultiByteToWideChar(
            CP_OEMCP,
            0,
            bytes.as_ptr(),
            len,
            wide.as_mut_ptr(),
            needed,
        )
    };
    if written > 0 {
        OsString::from_wide(&wide[..written as usize])
            .to_string_lossy()
            .into_owned()
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    }
}

/// Converts a Win32 MIB IPv4 address (network byte order in u32) and MIB port (network byte order
/// in low 16 bits) into `"A.B.C.D:PORT"`.
pub fn format_ipv4_port(addr_nbo: u32, port_nbo: u32) -> String {
    let ip = Ipv4Addr::from(addr_nbo.to_ne_bytes());
    let port = u16::from_be((port_nbo & 0xFFFF) as u16);
    format!("{ip}:{port}")
}

fn port_from_mib(port_nbo: u32) -> u16 {
    u16::from_be((port_nbo & 0xFFFF) as u16)
}

// ---------------- 1. Per-Process Network & Firewall ----------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetProcessEntry {
    pub pid: u32,
    pub name: String,
    pub exe_path: String,
    pub tcp_established: u32,
    pub tcp_listen: u32,
    pub udp_endpoints: u32,
    pub top_remote: String,
    pub firewall_blocked: bool,
}

impl NetProcessEntry {
    pub fn total_sockets(&self) -> u32 {
        self.tcp_established
            .saturating_add(self.tcp_listen)
            .saturating_add(self.udp_endpoints)
    }
}

fn snapshot_process_names() -> HashMap<u32, String> {
    let mut map = HashMap::new();
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == 0 || snap == INVALID_HANDLE_VALUE {
        return map;
    }
    let mut pe: ProcessEntry32W = unsafe { zeroed() };
    pe.dw_size = size_of::<ProcessEntry32W>() as u32;
    let mut ok = unsafe { Process32FirstW(snap, &raw mut pe) } != 0;
    while ok {
        let nul = pe
            .sz_exe_file
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(pe.sz_exe_file.len());
        let name = OsString::from_wide(&pe.sz_exe_file[..nul])
            .to_string_lossy()
            .into_owned();
        map.insert(pe.th32_process_id, name);
        ok = unsafe { Process32NextW(snap, &raw mut pe) } != 0;
    }
    unsafe {
        let _ = CloseHandle(snap);
    }
    map
}

fn query_process_exe_path(pid: u32) -> String {
    if pid <= 4 {
        return String::new();
    }
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if h == 0 {
        return String::new();
    }
    let mut buf = [0u16; 1024];
    let mut len = buf.len() as u32;
    let ok = unsafe { QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &raw mut len) } != 0;
    unsafe {
        let _ = CloseHandle(h);
    }
    if ok && len > 0 {
        OsString::from_wide(&buf[..len as usize])
            .to_string_lossy()
            .into_owned()
    } else {
        String::new()
    }
}

/// Reads active `RustWin Block: *` outbound block rules directly from the Windows Firewall
/// policy registry key (pure Win32 read-only, <2ms, zero subprocesses).
/// Returns canonical lowercase expanded EXE paths (`App=`) so same-name binaries never collide.
fn read_rustwin_blocked_apps() -> HashSet<String> {
    let mut blocked_paths = HashSet::new();
    let subkey = to_wide_nul(
        r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules",
    );
    let mut h_key: isize = 0;
    let rc = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            0,
            KEY_READ | KEY_WOW64_64KEY,
            &raw mut h_key,
        )
    };
    if rc != 0 || h_key == 0 {
        return blocked_paths;
    }

    let mut name_buf = vec![0u16; 512];
    let mut data_buf = vec![0u8; 4096];
    let mut idx = 0u32;
    loop {
        let mut cch_name = name_buf.len() as u32;
        let mut cb_data = data_buf.len() as u32;
        let mut val_type = 0u32;
        let err = unsafe {
            RegEnumValueW(
                h_key,
                idx,
                name_buf.as_mut_ptr(),
                &raw mut cch_name,
                null_mut(),
                &raw mut val_type,
                data_buf.as_mut_ptr(),
                &raw mut cb_data,
            )
        };
        if err == ERROR_NO_MORE_ITEMS {
            break;
        }
        idx += 1;
        if err != 0 || val_type != REG_SZ || cb_data < 2 {
            continue;
        }
        let valid_bytes = (cb_data as usize).min(data_buf.len());
        let u16_len = valid_bytes / 2;
        let mut wide = Vec::with_capacity(u16_len);
        for &[lo, hi] in data_buf[..u16_len * 2].as_chunks::<2>().0 {
            let w = u16::from_le_bytes([lo, hi]);
            if w == 0 {
                break;
            }
            wide.push(w);
        }
        let rule_str = OsString::from_wide(&wide).to_string_lossy().into_owned();
        if !rule_str.contains("Name=RustWin Block: ") {
            continue;
        }
        let mut is_block = false;
        let mut is_active = false;
        let mut is_out = false;
        let mut app_path = String::new();
        for part in rule_str.split('|') {
            if let Some(v) = part.strip_prefix("Action=") {
                is_block = v.eq_ignore_ascii_case("Block");
            } else if let Some(v) = part.strip_prefix("Active=") {
                is_active = v.eq_ignore_ascii_case("TRUE");
            } else if let Some(v) = part.strip_prefix("Dir=") {
                is_out = v.eq_ignore_ascii_case("Out");
            } else if let Some(v) = part.strip_prefix("App=") {
                let raw_app = v.trim();
                let expanded = if raw_app.contains('%') {
                    expand_env_strings(raw_app)
                } else {
                    raw_app.to_string()
                };
                app_path = expanded.trim().to_ascii_lowercase();
            }
        }
        if is_block && is_active && is_out && !app_path.is_empty() {
            blocked_paths.insert(app_path);
        }
    }

    unsafe {
        let _ = RegCloseKey(h_key);
    }
    blocked_paths
}

#[derive(Default)]
struct PidNetAgg {
    tcp_established: u32,
    tcp_listen: u32,
    udp_endpoints: u32,
    top_remote: String,
    top_remote_is_external: bool,
    first_listen_port: Option<u16>,
}

/// Queries live IPv4 TCP & UDP tables via `iphlpapi.dll` into 8-byte aligned `Vec<u64>` buffers
/// and returns per-process aggregated network summaries sorted by active connections.
pub fn collect_net_processes() -> Vec<NetProcessEntry> {
    let h_mod = load_system32_dll("iphlpapi.dll");
    if h_mod == 0 {
        return Vec::new();
    }

    let tcp_ptr = unsafe { GetProcAddress(h_mod, c"GetExtendedTcpTable".as_ptr()) };
    let udp_ptr = unsafe { GetProcAddress(h_mod, c"GetExtendedUdpTable".as_ptr()) };
    let mut agg: HashMap<u32, PidNetAgg> = HashMap::new();

    if !tcp_ptr.is_null() {
        let get_tcp: FnGetExtendedTcpTable = unsafe { std::mem::transmute(tcp_ptr) };
        let mut size: u32 = 0;
        let _ = unsafe {
            get_tcp(
                null_mut(),
                &raw mut size,
                0,
                AF_INET,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if size >= 4 {
            let mut buf: Vec<u64> = Vec::new();
            for _ in 0..3 {
                let cap_bytes = (size as usize).saturating_add(256);
                buf.resize(cap_bytes.div_ceil(8), 0u64);
                let mut sz = (buf.len() * 8) as u32;
                let rc = unsafe {
                    get_tcp(
                        buf.as_mut_ptr().cast(),
                        &raw mut sz,
                        0,
                        AF_INET,
                        TCP_TABLE_OWNER_PID_ALL,
                        0,
                    )
                };
                if rc == 0 {
                    let bytes_len = buf.len() * 8;
                    let base = buf.as_ptr().cast::<u8>();
                    let count = unsafe { std::ptr::read_unaligned(base.cast::<u32>()) } as usize;
                    let max_rows = bytes_len
                        .saturating_sub(4)
                        / size_of::<MibTcpRowOwnerPid>();
                    let rows = count.min(max_rows);
                    for i in 0..rows {
                        let row_ptr = unsafe {
                            base.add(4 + i * size_of::<MibTcpRowOwnerPid>())
                                .cast::<MibTcpRowOwnerPid>()
                        };
                        let row = unsafe { std::ptr::read_unaligned(row_ptr) };
                        let entry = agg.entry(row.dw_owning_pid).or_default();
                        if row.dw_state == MIB_TCP_STATE_ESTAB {
                            entry.tcp_established = entry.tcp_established.saturating_add(1);
                            let remote_ip = Ipv4Addr::from(row.dw_remote_addr.to_ne_bytes());
                            let is_ext = !remote_ip.is_loopback() && !remote_ip.is_unspecified();
                            if entry.top_remote.is_empty()
                                || (is_ext && !entry.top_remote_is_external)
                            {
                                entry.top_remote =
                                    format_ipv4_port(row.dw_remote_addr, row.dw_remote_port);
                                entry.top_remote_is_external = is_ext;
                            }
                        } else if row.dw_state == MIB_TCP_STATE_LISTEN {
                            entry.tcp_listen = entry.tcp_listen.saturating_add(1);
                            if entry.first_listen_port.is_none() {
                                entry.first_listen_port = Some(port_from_mib(row.dw_local_port));
                            }
                        }
                    }
                    break;
                } else if rc == ERROR_INSUFFICIENT_BUFFER && sz > size {
                    size = sz;
                } else {
                    break;
                }
            }
        }
    }

    if !udp_ptr.is_null() {
        let get_udp: FnGetExtendedUdpTable = unsafe { std::mem::transmute(udp_ptr) };
        let mut size: u32 = 0;
        let _ = unsafe {
            get_udp(
                null_mut(),
                &raw mut size,
                0,
                AF_INET,
                UDP_TABLE_OWNER_PID,
                0,
            )
        };
        if size >= 4 {
            let mut buf: Vec<u64> = Vec::new();
            for _ in 0..3 {
                let cap_bytes = (size as usize).saturating_add(256);
                buf.resize(cap_bytes.div_ceil(8), 0u64);
                let mut sz = (buf.len() * 8) as u32;
                let rc = unsafe {
                    get_udp(
                        buf.as_mut_ptr().cast(),
                        &raw mut sz,
                        0,
                        AF_INET,
                        UDP_TABLE_OWNER_PID,
                        0,
                    )
                };
                if rc == 0 {
                    let bytes_len = buf.len() * 8;
                    let base = buf.as_ptr().cast::<u8>();
                    let count = unsafe { std::ptr::read_unaligned(base.cast::<u32>()) } as usize;
                    let max_rows = bytes_len
                        .saturating_sub(4)
                        / size_of::<MibUdpRowOwnerPid>();
                    let rows = count.min(max_rows);
                    for i in 0..rows {
                        let row_ptr = unsafe {
                            base.add(4 + i * size_of::<MibUdpRowOwnerPid>())
                                .cast::<MibUdpRowOwnerPid>()
                        };
                        let row = unsafe { std::ptr::read_unaligned(row_ptr) };
                        let entry = agg.entry(row.dw_owning_pid).or_default();
                        entry.udp_endpoints = entry.udp_endpoints.saturating_add(1);
                    }
                    break;
                } else if rc == ERROR_INSUFFICIENT_BUFFER && sz > size {
                    size = sz;
                } else {
                    break;
                }
            }
        }
    }

    unsafe {
        let _ = FreeLibrary(h_mod);
    }

    let pid_names = snapshot_process_names();
    let blocked_paths = read_rustwin_blocked_apps();

    let mut out: Vec<NetProcessEntry> = agg
        .into_iter()
        .filter(|(pid, st)| {
            *pid > 0 && (st.tcp_established > 0 || st.tcp_listen > 0 || st.udp_endpoints > 0)
        })
        .map(|(pid, st)| {
            let name = pid_names
                .get(&pid)
                .cloned()
                .unwrap_or_else(|| if pid == 4 { "System".into() } else { format!("PID {pid}") });
            let exe_path = query_process_exe_path(pid);
            let top_remote = if !st.top_remote.is_empty() {
                st.top_remote
            } else if let Some(lp) = st.first_listen_port {
                format!("*:{lp} (LISTEN)")
            } else {
                "—".into()
            };
            let exe_low = exe_path.to_ascii_lowercase();
            let firewall_blocked = !exe_low.is_empty() && blocked_paths.contains(&exe_low);
            NetProcessEntry {
                pid,
                name,
                exe_path,
                tcp_established: st.tcp_established,
                tcp_listen: st.tcp_listen,
                udp_endpoints: st.udp_endpoints,
                top_remote,
                firewall_blocked,
            }
        })
        .collect();

    out.sort_by(|a, b| {
        b.tcp_established
            .cmp(&a.tcp_established)
            .then_with(|| b.total_sockets().cmp(&a.total_sockets()))
            .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
            .then_with(|| a.pid.cmp(&b.pid))
    });
    out
}

/// Returns `true` if the process is protected and MUST NOT be blocked in Windows Firewall.
pub fn is_protected_firewall_process(name: &str, exe_path: &str) -> bool {
    let n = name.trim().to_ascii_lowercase();
    if PROTECTED_FIREWALL_PROCESSES
        .iter()
        .any(|p| p.eq_ignore_ascii_case(&n))
    {
        return true;
    }
    if let Some(base) = Path::new(exe_path)
        .file_name()
        .and_then(|s| s.to_str())
    {
        let b = base.to_ascii_lowercase();
        if PROTECTED_FIREWALL_PROCESSES
            .iter()
            .any(|p| p.eq_ignore_ascii_case(&b))
        {
            return true;
        }
    }
    false
}

/// Verifies that no component from the drive root down to `path` is a reparse point
/// (symlink/junction/AppExecLink) before any filesystem metadata probe.
fn has_no_reparse_in_chain(path: &Path) -> bool {
    let mut cur = PathBuf::new();
    for (idx, comp) in path.components().enumerate() {
        cur.push(comp);
        if idx <= 1 {
            continue;
        }
        let w = to_wide_nul(&cur.to_string_lossy());
        let attrs = unsafe { GetFileAttributesW(w.as_ptr()) };
        if attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return false;
        }
    }
    true
}

/// Strictly validates an EXE path before passing it to `netsh.exe advfirewall`:
/// - Strictly local drive path (`^[A-Za-z]:\\`), rejecting UNC (`\\`), device (`\\?\`, `\\.\`),
///   env expansion (`%`), `netsh` key-value injection (`=`), quotes/shell metacharacters, and `..`.
/// - Checks `has_no_reparse_in_chain` BEFORE `is_file()` (zero SMB/NTLM leak!).
pub fn validate_firewall_exe_path(exe_path: &str) -> Result<String, String> {
    let trimmed = exe_path.trim();
    if trimmed.is_empty() {
        return Err("Empty executable path".into());
    }
    if trimmed.starts_with(r"\\") || trimmed.starts_with("//") {
        return Err("UNC and device paths are disallowed".into());
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() < 4 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return Err("Executable path must be a local drive path (e.g. C:\\...)".into());
    }
    if trimmed.chars().any(|c| {
        c == '"'
            || c == '\''
            || c == '='
            || c == '%'
            || c == '|'
            || c == '&'
            || c == ';'
            || c.is_control()
    }) {
        return Err("Executable path contains forbidden characters".into());
    }
    if !trimmed.to_ascii_lowercase().ends_with(".exe") {
        return Err("Target must be a .exe file".into());
    }
    let path = Path::new(trimmed);
    if !path.is_absolute()
        || path.components().any(|c| matches!(c, Component::ParentDir))
    {
        return Err("Executable path must be canonical absolute".into());
    }
    if !has_no_reparse_in_chain(path) {
        return Err("Executable path missing or traverses a reparse point".into());
    }
    if !path.is_file() {
        return Err("Executable file does not exist on disk".into());
    }
    Ok(trimmed.to_string())
}

fn sanitize_rule_label(name: &str) -> String {
    let clean: String = name
        .trim()
        .chars()
        .filter(|c| !c.is_control() && *c != '"' && *c != '|' && *c != '&' && *c != ';' && *c != '=')
        .take(52)
        .collect();
    if clean.is_empty() {
        "Process".into()
    } else {
        clean
    }
}

fn fnv1a_32(bytes: &[u8]) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    for &b in bytes {
        h ^= u32::from(b);
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

/// Builds a collision-free Windows Firewall rule name disambiguated by an 8-hex-char FNV-1a hash
/// of the lowercase executable path so multiple `python.exe` / `node.exe` binaries never collide.
pub fn firewall_rule_name(name: &str, exe_path: &str) -> String {
    let safe_name = sanitize_rule_label(name);
    let low = exe_path.trim().to_ascii_lowercase();
    let hash8 = fnv1a_32(low.as_bytes());
    format!("RustWin Block: {safe_name} [{hash8:08x}]")
}

/// Blocks or unblocks outbound network access for `exe_path` in Windows Firewall using
/// `%SystemRoot%\System32\netsh.exe`. Enforces elevation, protected-process denylist,
/// strict EXE validation, and fail-closed mutation journaling.
pub fn toggle_firewall_block(
    name: &str,
    exe_path: &str,
    block: bool,
    lang: Lang,
) -> Result<String, String> {
    if is_protected_firewall_process(name, exe_path) {
        return Err(tr(
            lang,
            "Защищённый системный процесс — блокировка в брандмауэре запрещена",
            "Protected core process — firewall blocking is disallowed",
        )
        .into());
    }
    let valid_exe = validate_firewall_exe_path(exe_path)?;
    if !rustwin_vram::nt_basis::is_process_elevated() {
        return Err(tr(
            lang,
            "Для изменения правил брандмауэра нужны права администратора",
            "Administrator privileges are required to modify Windows Firewall rules",
        )
        .into());
    }

    let safe_name = sanitize_rule_label(name);
    let rule_name = firewall_rule_name(name, &valid_exe);
    rustwin_vram::journal::record_before_mutation(
        "firewall",
        if block { "block_out" } else { "unblock_out" },
        &rule_name,
        "NETSH_ADVFIREWALL",
        if block { "ALLOW" } else { "BLOCK" },
        if block { "BLOCK" } else { "ALLOW" },
    )
    .map_err(|e| format!("journal: {e}"))?;

    let netsh = system32_exe("netsh.exe");
    let mut cmd = Command::new(&netsh);
    cmd.creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    if block {
        cmd.args([
            "advfirewall",
            "firewall",
            "add",
            "rule",
            &format!("name={rule_name}"),
            "dir=out",
            "action=block",
            &format!("program={valid_exe}"),
            "enable=yes",
        ]);
    } else {
        cmd.args([
            "advfirewall",
            "firewall",
            "delete",
            "rule",
            &format!("name={rule_name}"),
            "dir=out",
            &format!("program={valid_exe}"),
        ]);
    }

    let out = cmd.output().map_err(|e| format!("netsh.exe: {e}"))?;
    if out.status.success() {
        Ok(if block {
            format!(
                "{}: {safe_name}",
                tr(lang, "Сеть заблокирована в брандмауэре", "Outbound network blocked")
            )
        } else {
            format!(
                "{}: {safe_name}",
                tr(lang, "Сеть разблокирована", "Outbound network unblocked")
            )
        })
    } else {
        let msg = decode_oem_bytes(&out.stderr);
        let msg = if msg.trim().is_empty() {
            decode_oem_bytes(&out.stdout)
        } else {
            msg
        };
        Err(format!("netsh: {}", msg.trim()))
    }
}

// ---------------- 2. Disk Space & WHQL DriverStore Summary ----------------

#[derive(Debug, Clone)]
pub struct DriveInfo {
    pub letter: String,
    pub total_gb: f64,
    pub used_gb: f64,
    pub free_gb: f64,
    pub used_pct: f64,
    /// `Some(true)` for SSD/NVMe (`IncursSeekPenalty == 0`), `Some(false)` for spinning HDD,
    /// `None` if the storage controller does not report seek penalty.
    pub is_ssd: Option<bool>,
    pub physical_drive: Option<u32>,
    pub trim_supported: Option<bool>,
    pub volume_dirty: Option<bool>,
    pub model: String,
    pub bus_type: String,
    pub temp_celsius: Option<i32>,
    pub wear_pct: Option<u8>,
    pub spare_pct: Option<u8>,
    pub media_errors: Option<u128>,
}

#[derive(Debug, Clone)]
pub struct FolderSizeItem {
    pub name: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Default)]
pub struct DriverStoreSummary {
    pub total_oem_packages: usize,
    pub duplicate_providers: usize,
    pub top_duplicate_provider: String,
    pub top_duplicate_count: usize,
    pub superseded_infs: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct NetDiskSnapshot {
    pub drives: Vec<DriveInfo>,
    pub selected_drive: String,
    pub top_folders: Vec<FolderSizeItem>,
    pub driverstore: DriverStoreSummary,
    pub net_procs: Vec<NetProcessEntry>,
    pub trim_policy_enabled: bool,
    pub listening_ports: Vec<rustwin_vram::privacy_ports::PortOwnerEntry>,
}

/// Queries `StorageDeviceSeekPenaltyProperty` on `\\.\<X>:` via pure Win32 `DeviceIoControl`
/// (desired_access = 0 works without elevation on Windows 10/11).
fn query_drive_is_ssd(drive_letter: char) -> Option<bool> {
    let dev = format!(r"\\.\{}:", drive_letter.to_ascii_uppercase());
    let wdev = to_wide_nul(&dev);
    let h = unsafe {
        CreateFileW(
            wdev.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null(),
            OPEN_EXISTING,
            0,
            0,
        )
    };
    if h == 0 || h == INVALID_HANDLE_VALUE {
        return None;
    }
    let query = StoragePropertyQuery {
        property_id: STORAGE_DEVICE_SEEK_PENALTY_PROPERTY,
        query_type: PROPERTY_STANDARD_QUERY,
        additional_parameters: [0],
    };
    let mut desc = DeviceSeekPenaltyDescriptor {
        version: 0,
        size: 0,
        incurs_seek_penalty: 0,
    };
    let mut returned: u32 = 0;
    let ok = unsafe {
        DeviceIoControl(
            h,
            IOCTL_STORAGE_QUERY_PROPERTY,
            (&raw const query).cast(),
            size_of::<StoragePropertyQuery>() as u32,
            (&raw mut desc).cast(),
            size_of::<DeviceSeekPenaltyDescriptor>() as u32,
            &raw mut returned,
            null_mut(),
        )
    } != 0;
    unsafe {
        let _ = CloseHandle(h);
    }
    if ok && returned as usize >= size_of::<DeviceSeekPenaltyDescriptor>() {
        Some(desc.incurs_seek_penalty == 0)
    } else {
        None
    }
}

/// Validates a disk optimization target: strictly `"ALL"` (case-insensitive) or a single ASCII
/// drive letter (`"C:"` / `"C:\\"`). Rejects shell metacharacters, UNC paths, and arbitrary args.
pub fn validate_drive_target(target: &str) -> Result<String, String> {
    let t = target.trim();
    if t.eq_ignore_ascii_case("ALL") {
        return Ok("ALL".into());
    }
    let trimmed = t.trim_end_matches(['\\', '/']);
    let bytes = trimmed.as_bytes();
    if bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        Ok(format!("{}:", (bytes[0] as char).to_ascii_uppercase()))
    } else {
        Err(format!("Invalid drive target: '{target}' (expected e.g. 'C:' or 'ALL')"))
    }
}

/// Builds strict, injection-free arguments for `%SystemRoot%\System32\defrag.exe`.
/// - `retrim_only = true`: passes `/L` (explicit SSD TRIM / Retrim pass).
/// - `retrim_only = false`: passes `/O` (Windows media-aware optimize: ReTrim on SSD/NVMe, Defrag on HDD).
pub fn build_defrag_args(target: &str, retrim_only: bool) -> Result<Vec<String>, String> {
    let norm = validate_drive_target(target)?;
    let op = if retrim_only { "/L" } else { "/O" };
    if norm == "ALL" {
        Ok(vec!["/C".into(), op.into()])
    } else {
        Ok(vec![norm, op.into()])
    }
}

/// Runs native Windows SSD TRIM / Disk Optimization via `%SystemRoot%\System32\defrag.exe`.
/// - When elevated: runs hidden (`CREATE_NO_WINDOW`), journals mutation, and returns concise status.
/// - When non-elevated: requests 1-click UAC elevation (`ShellExecuteW("runas")`) directly on
///   `%SystemRoot%\System32\defrag.exe` with strictly validated arguments.
pub fn optimize_drive(target: &str, retrim_only: bool, lang: Lang) -> Result<String, String> {
    let norm = validate_drive_target(target)?;
    let args = build_defrag_args(&norm, retrim_only)?;
    let defrag = system32_exe("defrag.exe");
    let label = if norm == "ALL" {
        tr(lang, "всех дисков", "all drives").to_string()
    } else {
        norm.clone()
    };

    if !rustwin_vram::nt_basis::is_process_elevated() {
        let op = to_wide_nul("runas");
        let exe_w = to_wide_nul(&defrag.to_string_lossy());
        let params_w = to_wide_nul(&args.join(" "));
        let rc = unsafe {
            ShellExecuteW(
                0,
                op.as_ptr(),
                exe_w.as_ptr(),
                params_w.as_ptr(),
                std::ptr::null(),
                SW_SHOWNORMAL,
            )
        };
        if rc > 32 {
            return Ok(format!(
                "{} ({label})",
                tr(
                    lang,
                    "Запущена оптимизация / TRIM с правами администратора",
                    "Launched elevated TRIM / disk optimization",
                )
            ));
        }
        return Err(tr(
            lang,
            "Отменено UAC или требуются права администратора для TRIM / оптимизации",
            "UAC cancelled or Administrator privileges required for TRIM / optimization",
        )
        .into());
    }

    let _ = rustwin_vram::journal::record_before_mutation(
        "disk",
        if retrim_only { "ssd_retrim" } else { "optimize_volume" },
        &norm,
        if retrim_only { "DEFRAG_RETRIM" } else { "DEFRAG_OPTIMIZE" },
        "READY",
        "OPTIMIZED",
    );

    let out = Command::new(&defrag)
        .args(&args)
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("defrag.exe: {e}"))?;

    if out.status.success() {
        Ok(format!(
            "{} {label} ({})",
            if retrim_only {
                tr(lang, "TRIM выполнен:", "TRIM completed:")
            } else {
                tr(lang, "Оптимизация / TRIM выполнена:", "Optimization / TRIM completed:")
            },
            args.join(" ")
        ))
    } else {
        let combined = if !out.stderr.is_empty() {
            decode_oem_bytes(&out.stderr)
        } else {
            decode_oem_bytes(&out.stdout)
        };
        let brief = combined
            .lines()
            .rev()
            .map(str::trim)
            .find(|l| !l.is_empty())
            .unwrap_or("defrag.exe failed");
        Err(format!("defrag ({label}): {brief}"))
    }
}

/// Enumerates all fixed local drives (`DRIVE_FIXED`) with total/used/free GB, usage %,
/// and optional NVMe SMART / TRIM / dirty-volume telemetry matched from `vols_health`.
fn collect_drives_with_health(
    vols_health: &[rustwin_vram::storage_smart::VolumeStorageHealth],
) -> Vec<DriveInfo> {
    let mask = unsafe { GetLogicalDrives() };
    let mut out = Vec::new();
    for i in 0..26u32 {
        if (mask & (1 << i)) == 0 {
            continue;
        }
        let ch = (b'A' + i as u8) as char;
        let root = format!("{ch}:\\");
        let wroot = to_wide_nul(&root);
        let dtype = unsafe { GetDriveTypeW(wroot.as_ptr()) };
        if dtype != DRIVE_FIXED {
            continue;
        }
        let mut free_avail = 0u64;
        let mut total = 0u64;
        let mut total_free = 0u64;
        let ok = unsafe {
            GetDiskFreeSpaceExW(
                wroot.as_ptr(),
                &raw mut free_avail,
                &raw mut total,
                &raw mut total_free,
            )
        } != 0;
        if !ok || total == 0 {
            continue;
        }
        const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
        let total_gb = total as f64 / GIB;
        let free_gb = total_free as f64 / GIB;
        let used_gb = (total.saturating_sub(total_free)) as f64 / GIB;
        let used_pct = (used_gb / total_gb * 100.0).clamp(0.0, 100.0);
        let letter = format!("{ch}:");
        let health = vols_health
            .iter()
            .find(|v| v.letter.eq_ignore_ascii_case(&letter));
        let smart = health.and_then(|h| h.smart);
        out.push(DriveInfo {
            letter,
            total_gb,
            used_gb,
            free_gb,
            used_pct,
            is_ssd: health
                .and_then(|h| h.is_ssd)
                .or_else(|| query_drive_is_ssd(ch)),
            physical_drive: health.and_then(|h| h.physical_drive),
            trim_supported: health.and_then(|h| h.trim_supported),
            volume_dirty: health.and_then(|h| h.volume_dirty),
            model: health.map(|h| h.model.clone()).unwrap_or_default(),
            bus_type: health.map(|h| h.bus_type.clone()).unwrap_or_default(),
            temp_celsius: smart.map(|s| s.temp_celsius),
            wear_pct: smart.map(|s| s.percentage_used),
            spare_pct: smart.map(|s| s.available_spare_pct),
            media_errors: smart.map(|s| u128::from(s.media_errors)),
        });
    }
    out
}

/// Enumerates all fixed local drives (`DRIVE_FIXED`) with total/used/free GB, usage %, and SMART health.
#[allow(dead_code)]
pub fn collect_drives() -> Vec<DriveInfo> {
    let (vols_health, _) = rustwin_vram::storage_smart::query_all_fixed_volumes_health();
    collect_drives_with_health(&vols_health)
}

/// Fast, strictly time- and entry-bounded top-level folder size breakdown for a drive (returns in <1.5s).
pub fn scan_top_folders(drive_letter: &str, max_duration: Duration) -> Vec<FolderSizeItem> {
    let root_str = if drive_letter.ends_with('\\') {
        drive_letter.to_string()
    } else {
        format!("{drive_letter}\\")
    };
    let root = Path::new(&root_str);
    let Ok(rd) = fs::read_dir(root) else {
        return Vec::new();
    };
    let deadline = Instant::now() + max_duration;
    let mut items = Vec::new();
    let mut visited_entries: usize = 0;
    const MAX_ENTRIES: usize = 55_000;
    const MAX_DEPTH: usize = 3;

    for entry in rd.flatten() {
        if Instant::now() >= deadline || visited_entries >= MAX_ENTRIES {
            break;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if meta.is_file() {
            items.push(FolderSizeItem {
                name,
                size_bytes: meta.len(),
            });
            continue;
        }
        if !meta.is_dir() {
            continue;
        }
        let mut dir_bytes: u64 = 0;
        let mut stack = vec![(entry.path(), 0usize)];
        while let Some((dir, depth)) = stack.pop() {
            if Instant::now() >= deadline || visited_entries >= MAX_ENTRIES {
                break;
            }
            let Ok(sub_rd) = fs::read_dir(&dir) else {
                continue;
            };
            for sub in sub_rd.flatten() {
                visited_entries += 1;
                if visited_entries >= MAX_ENTRIES || (visited_entries & 255 == 0 && Instant::now() >= deadline) {
                    break;
                }
                let Ok(m) = sub.metadata() else {
                    continue;
                };
                if (m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                    continue;
                }
                if m.is_file() {
                    dir_bytes = dir_bytes.saturating_add(m.len());
                } else if m.is_dir() && depth < MAX_DEPTH {
                    stack.push((sub.path(), depth + 1));
                }
            }
        }
        if dir_bytes > 0 {
            items.push(FolderSizeItem {
                name,
                size_bytes: dir_bytes,
            });
        }
    }

    items.sort_by_key(|a| std::cmp::Reverse(a.size_bytes));
    items.truncate(8);
    items
}

/// Strictly validates an OEM driver package published name (`^oem\d{1,5}\.inf$`, case-insensitive).
/// Rejects arbitrary arguments, whitespace, path separators, or non-OEM INF names.
pub fn validate_oem_inf_name(inf: &str) -> Result<String, String> {
    let low = inf.to_ascii_lowercase();
    let Some(rest) = low.strip_prefix("oem") else {
        return Err(format!("invalid OEM INF name: '{inf}'"));
    };
    let Some(digits) = rest.strip_suffix(".inf") else {
        return Err(format!("invalid OEM INF name: '{inf}'"));
    };
    if digits.is_empty() || digits.len() > 5 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid OEM INF name: '{inf}'"));
    }
    Ok(low)
}

fn parse_dotted_driver_version(val: &str) -> Option<(u64, u64, u64, u64)> {
    // pnputil /enum-drivers outputs e.g. "03/14/2025 32.0.15.7283" or "10.0.19041.1".
    // Scan tokens from the right so the dotted version is picked over any DD.MM.YYYY date prefix.
    for tok in val.split_whitespace().rev() {
        if tok.contains('/') || tok.starts_with('{') {
            continue;
        }
        let parts: Vec<&str> = tok.split('.').collect();
        if parts.len() < 2 || parts.len() > 4 {
            continue;
        }
        if !parts.iter().all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())) {
            continue;
        }
        let a = parts[0].parse::<u64>().ok()?;
        let b = parts[1].parse::<u64>().ok()?;
        let c = parts.get(2).and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
        let d = parts.get(3).and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
        return Some((a, b, c, d));
    }
    None
}

#[derive(Debug, Clone)]
struct ParsedOemDriver {
    published: String,
    original_name: String,
    provider: String,
    class_name: String,
    version: Option<(u64, u64, u64, u64)>,
}

fn parse_pnputil_blocks(raw: &str) -> Vec<ParsedOemDriver> {
    let mut blocks: Vec<ParsedOemDriver> = Vec::new();
    let mut cur: Option<ParsedOemDriver> = None;
    let mut block_line_idx = 0usize;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            if let Some(drv) = cur.take() {
                blocks.push(drv);
            }
            block_line_idx = 0;
            continue;
        }
        let Some((key, val)) = trimmed.split_once(':') else {
            continue;
        };
        let key_low = key.trim().to_ascii_lowercase();
        let val = val.trim();
        if let Ok(oem_inf) = validate_oem_inf_name(val) {
            if let Some(drv) = cur.take() {
                blocks.push(drv);
            }
            cur = Some(ParsedOemDriver {
                published: oem_inf,
                original_name: String::new(),
                provider: String::new(),
                class_name: String::new(),
                version: None,
            });
            block_line_idx = 0;
            continue;
        }
        if let Some(ref mut drv) = cur {
            block_line_idx += 1;
            // In pnputil /enum-drivers across all Windows locales:
            // line 0 = Published Name (oemXX.inf)
            // line 1 = Original Name (*.inf)
            // line 2 = Provider Name
            // line 3 = Class Name
            // line 4.. = Class GUID, Driver Version, Signer Name
            if block_line_idx == 1 {
                let orig = val.to_ascii_lowercase();
                if !orig.is_empty() && orig.ends_with(".inf") {
                    drv.original_name = orig;
                }
            } else if block_line_idx == 2 && !val.is_empty() {
                drv.provider = val.to_string();
            } else if block_line_idx == 3 && !val.is_empty() {
                drv.class_name = val.to_string();
            } else if drv.version.is_none() {
                let is_ver_key = key_low.contains("version") || key_low.contains("версия");
                if (is_ver_key || (block_line_idx >= 4 && !val.starts_with('{')))
                    && let Some(v) = parse_dotted_driver_version(val)
                {
                    drv.version = Some(v);
                }
            }
        }
    }
    if let Some(drv) = cur {
        blocks.push(drv);
    }
    blocks
}

type DriverGroupKey = (String, String, String);
type DriverVersionTuple = (u64, u64, u64, u64);

/// Identifies strictly older OEM `.inf` packages (`oem<N>.inf`) where the EXACT SAME
/// `(Original Name, Provider, Class)` has a strictly newer driver version installed
/// in the Windows DriverStore. Different `.inf` filenames are NEVER compared.
pub fn find_superseded_oem_infs(raw: &str) -> Vec<String> {
    let blocks = parse_pnputil_blocks(raw);
    let mut max_ver_by_group: HashMap<DriverGroupKey, DriverVersionTuple> = HashMap::new();
    for drv in &blocks {
        if drv.original_name.is_empty()
            || !drv.original_name.ends_with(".inf")
            || drv.provider.is_empty()
            || drv.class_name.is_empty()
        {
            continue;
        }
        let Some(ver) = drv.version else {
            continue;
        };
        let key = (
            drv.original_name.clone(),
            drv.provider.trim().to_ascii_lowercase(),
            drv.class_name.trim().to_ascii_lowercase(),
        );
        max_ver_by_group
            .entry(key)
            .and_modify(|cur_max| {
                if ver > *cur_max {
                    *cur_max = ver;
                }
            })
            .or_insert(ver);
    }

    let mut superseded: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for drv in &blocks {
        if drv.original_name.is_empty()
            || !drv.original_name.ends_with(".inf")
            || drv.provider.is_empty()
            || drv.class_name.is_empty()
        {
            continue;
        }
        let Some(ver) = drv.version else {
            continue;
        };
        let key = (
            drv.original_name.clone(),
            drv.provider.trim().to_ascii_lowercase(),
            drv.class_name.trim().to_ascii_lowercase(),
        );
        if let Some(&max_ver) = max_ver_by_group.get(&key)
            && ver < max_ver
            && seen.insert(drv.published.clone())
        {
            superseded.push(drv.published.clone());
        }
    }
    superseded.sort();
    superseded
}

/// Parses locale-independent `pnputil.exe /enum-drivers` output into a `DriverStoreSummary`.
pub fn parse_pnputil_output(raw: &str) -> DriverStoreSummary {
    let blocks = parse_pnputil_blocks(raw);
    let total_oem = blocks.len();
    let mut provider_counts: HashMap<String, usize> = HashMap::new();
    for drv in &blocks {
        if !drv.provider.is_empty() {
            *provider_counts.entry(drv.provider.clone()).or_insert(0) += 1;
        }
    }

    let mut dup_providers = 0usize;
    let mut top_dup = String::new();
    let mut top_dup_cnt = 0usize;
    for (prov, cnt) in provider_counts {
        if cnt > 1 {
            dup_providers += 1;
            if cnt > top_dup_cnt {
                top_dup_cnt = cnt;
                top_dup = prov;
            }
        }
    }

    let superseded_infs = find_superseded_oem_infs(raw);

    DriverStoreSummary {
        total_oem_packages: total_oem,
        duplicate_providers: dup_providers,
        top_duplicate_provider: top_dup,
        top_duplicate_count: top_dup_cnt,
        superseded_infs,
    }
}

/// Safely prunes superseded OEM driver packages via `%SystemRoot%\System32\pnputil.exe /delete-driver <inf>`.
/// NEVER passes `/force`, so Windows refuses to remove any currently active/in-use driver.
/// Enforces elevation, strict `^oem\d{1,5}\.inf$` validation, and fail-closed mutation journaling.
pub fn prune_superseded_oem_drivers(infs: &[String]) -> Result<String, String> {
    if infs.is_empty() {
        return Err("No superseded OEM drivers to prune".into());
    }
    if !rustwin_vram::nt_basis::is_process_elevated() {
        return Err("Administrator privileges are required to prune DriverStore packages".into());
    }

    let mut validated = Vec::with_capacity(infs.len());
    let mut seen = HashSet::with_capacity(infs.len());
    for raw in infs {
        let valid = validate_oem_inf_name(raw)?;
        if seen.insert(valid.clone()) {
            validated.push(valid);
        }
    }

    rustwin_vram::journal::record_before_mutation(
        "driverstore",
        "prune_superseded",
        &validated.join(","),
        "PNPUTIL_DELETE_DRIVER",
        "PRESENT",
        "DELETED",
    )
    .map_err(|e| format!("journal: {e}"))?;

    let pnputil = system32_exe("pnputil.exe");
    let mut deleted = 0usize;
    let mut skipped_in_use = 0usize;
    let mut spawn_err: Option<String> = None;

    for inf in &validated {
        match Command::new(&pnputil)
            .args(["/delete-driver", inf.as_str()])
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
        {
            Ok(out) if out.status.success() => deleted += 1,
            Ok(_) => skipped_in_use += 1,
            Err(e) => {
                spawn_err = Some(format!("pnputil.exe: {e}"));
                break;
            }
        }
    }

    if let Some(err) = spawn_err
        && deleted == 0
    {
        return Err(err);
    }

    Ok(format!(
        "DriverStore: {deleted}/{} OEM ({skipped_in_use} active/skipped)",
        validated.len()
    ))
}

// ---------------- 2b. Honest Read-Only Windows Security Hygiene ----------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DefenderStatus {
    On,
    Off,
    #[default]
    Absent,
}

impl DefenderStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::On => "ON",
            Self::Off => "OFF",
            Self::Absent => "Absent",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SecurityHygieneSnapshot {
    pub firewall_on: bool,
    pub defender: DefenderStatus,
    pub smartscreen_on: bool,
    pub asr_rules_count: usize,
}

fn hklm_query_dword(subkey: &str, value_name: &str) -> Option<u32> {
    let wsub = to_wide_nul(subkey);
    let mut h_key: isize = 0;
    let rc = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            wsub.as_ptr(),
            0,
            KEY_READ | KEY_WOW64_64KEY,
            &raw mut h_key,
        )
    };
    if rc != 0 || h_key == 0 {
        return None;
    }
    let wname = to_wide_nul(value_name);
    let mut kind = 0u32;
    let mut val = 0u32;
    let mut sz = 4u32;
    let qrc = unsafe {
        RegQueryValueExW(
            h_key,
            wname.as_ptr(),
            null_mut(),
            &raw mut kind,
            (&raw mut val).cast::<u8>(),
            &raw mut sz,
        )
    };
    unsafe {
        let _ = RegCloseKey(h_key);
    }
    (qrc == 0 && kind == REG_DWORD && sz == 4).then_some(val)
}

fn hklm_query_string(subkey: &str, value_name: &str) -> Option<String> {
    let wsub = to_wide_nul(subkey);
    let mut h_key: isize = 0;
    let rc = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            wsub.as_ptr(),
            0,
            KEY_READ | KEY_WOW64_64KEY,
            &raw mut h_key,
        )
    };
    if rc != 0 || h_key == 0 {
        return None;
    }
    let wname = to_wide_nul(value_name);
    let mut kind = 0u32;
    let mut buf = [0u16; 256];
    let mut sz = (buf.len() * 2) as u32;
    let qrc = unsafe {
        RegQueryValueExW(
            h_key,
            wname.as_ptr(),
            null_mut(),
            &raw mut kind,
            buf.as_mut_ptr().cast::<u8>(),
            &raw mut sz,
        )
    };
    unsafe {
        let _ = RegCloseKey(h_key);
    }
    if qrc != 0 || (kind != REG_SZ && kind != REG_EXPAND_SZ) {
        return None;
    }
    let chars = (sz as usize / 2).min(buf.len());
    let nul = buf[..chars].iter().position(|&c| c == 0).unwrap_or(chars);
    Some(String::from_utf16_lossy(&buf[..nul]))
}

fn count_active_asr_rules_in_key(subkey: &str, seen: &mut HashSet<String>) {
    let wsub = to_wide_nul(subkey);
    let mut h_key: isize = 0;
    let rc = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            wsub.as_ptr(),
            0,
            KEY_READ | KEY_WOW64_64KEY,
            &raw mut h_key,
        )
    };
    if rc != 0 || h_key == 0 {
        return;
    }
    let mut name_buf = [0u16; 256];
    let mut data_buf = [0u8; 64];
    for idx in 0u32..128 {
        let mut cch_name = name_buf.len() as u32;
        let mut cb_data = data_buf.len() as u32;
        let mut kind = 0u32;
        let err = unsafe {
            RegEnumValueW(
                h_key,
                idx,
                name_buf.as_mut_ptr(),
                &raw mut cch_name,
                null_mut(),
                &raw mut kind,
                data_buf.as_mut_ptr(),
                &raw mut cb_data,
            )
        };
        if err == ERROR_NO_MORE_ITEMS {
            break;
        }
        if err != 0 || cch_name == 0 {
            continue;
        }
        let rule_id = String::from_utf16_lossy(&name_buf[..(cch_name as usize).min(name_buf.len())])
            .trim()
            .to_ascii_lowercase();
        let active = match kind {
            REG_DWORD if cb_data >= 4 => {
                u32::from_le_bytes([data_buf[0], data_buf[1], data_buf[2], data_buf[3]]) != 0
            }
            REG_SZ | REG_EXPAND_SZ if cb_data >= 2 => {
                let n = (cb_data as usize / 2).min(data_buf.len() / 2);
                let mut wide = Vec::with_capacity(n);
                for &[lo, hi] in data_buf[..n * 2].as_chunks::<2>().0 {
                    let w = u16::from_le_bytes([lo, hi]);
                    if w == 0 {
                        break;
                    }
                    wide.push(w);
                }
                let s = String::from_utf16_lossy(&wide);
                let t = s.trim();
                !t.is_empty() && t != "0"
            }
            _ => false,
        };
        if active && !rule_id.is_empty() {
            seen.insert(rule_id);
        }
    }
    unsafe {
        let _ = RegCloseKey(h_key);
    }
}

/// Strictly read-only probe of built-in Windows Security Hygiene (`mpssvc` Firewall, `WinDefend`
/// Defender, SmartScreen, and active ASR rules count from HKLM Registry). Zero fake AV claims.
pub fn collect_security_hygiene() -> SecurityHygieneSnapshot {
    let mpssvc_start = hklm_query_dword(r"SYSTEM\CurrentControlSet\Services\mpssvc", "Start");
    let std_fw = hklm_query_dword(
        r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile",
        "EnableFirewall",
    );
    let pub_fw = hklm_query_dword(
        r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile",
        "EnableFirewall",
    );
    let firewall_on = mpssvc_start.is_some_and(|s| s != 4)
        && (std_fw == Some(1) || pub_fw == Some(1));

    let defender = match hklm_query_dword(r"SYSTEM\CurrentControlSet\Services\WinDefend", "Start") {
        None => DefenderStatus::Absent,
        Some(4) => DefenderStatus::Off,
        Some(_) => {
            let pol_off = hklm_query_dword(
                r"SOFTWARE\Policies\Microsoft\Windows Defender",
                "DisableAntiSpyware",
            ) == Some(1);
            let rtp_off = hklm_query_dword(
                r"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection",
                "DisableRealtimeMonitoring",
            ) == Some(1);
            if pol_off || rtp_off {
                DefenderStatus::Off
            } else {
                DefenderStatus::On
            }
        }
    };

    let ss_policy = hklm_query_dword(
        r"SOFTWARE\Policies\Microsoft\Windows\System",
        "EnableSmartScreen",
    );
    let ss_explorer = hklm_query_string(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer",
        "SmartScreenEnabled",
    );
    let smartscreen_on = if let Some(pol) = ss_policy {
        pol != 0
    } else if let Some(ref val) = ss_explorer {
        let t = val.trim();
        !t.is_empty() && !t.eq_ignore_ascii_case("off")
    } else {
        false
    };

    let mut asr_seen = HashSet::new();
    count_active_asr_rules_in_key(
        r"SOFTWARE\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules",
        &mut asr_seen,
    );
    count_active_asr_rules_in_key(
        r"SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules",
        &mut asr_seen,
    );

    SecurityHygieneSnapshot {
        firewall_on,
        defender,
        smartscreen_on,
        asr_rules_count: asr_seen.len(),
    }
}

/// Runs `%SystemRoot%\System32\pnputil.exe /enum-drivers` and parses OEM WHQL driver counts.
pub fn collect_driverstore_summary() -> DriverStoreSummary {
    let pnputil = system32_exe("pnputil.exe");
    let Ok(out) = Command::new(&pnputil)
        .arg("/enum-drivers")
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
    else {
        return DriverStoreSummary::default();
    };
    let text = decode_oem_bytes(&out.stdout);
    parse_pnputil_output(&text)
}

/// Collects a full Net/Disk snapshot off-thread (drives + SMART/TRIM + bounded top folders +
/// DriverStore + per-process net table + IPv4/IPv6 listening ports).
pub fn collect_net_disk_snapshot(selected_drive: Option<&str>) -> NetDiskSnapshot {
    let (vols_health, trim_pol) = rustwin_vram::storage_smart::query_all_fixed_volumes_health();
    let drives = collect_drives_with_health(&vols_health);
    let chosen = selected_drive
        .filter(|d| drives.iter().any(|x| x.letter.eq_ignore_ascii_case(d)))
        .map(String::from)
        .or_else(|| drives.first().map(|d| d.letter.clone()))
        .unwrap_or_else(|| "C:".into());
    let top_folders = scan_top_folders(&chosen, Duration::from_millis(900));
    let driverstore = collect_driverstore_summary();
    let net_procs = collect_net_processes();
    let listening_ports = rustwin_vram::privacy_ports::list_listening_ports(None);
    NetDiskSnapshot {
        drives,
        selected_drive: chosen,
        top_folders,
        driverstore,
        net_procs,
        trim_policy_enabled: trim_pol.trim_effectively_enabled,
        listening_ports,
    }
}

// ---------------- 3. Smart Crash & Handle-Leak Forensics ----------------

/// Translates key Windows Event Log crash IDs into plain human verdicts (RU / EN).
pub fn explain_crash_event(
    channel: &str,
    event_id: u32,
    provider: &str,
    ru: bool,
) -> Option<&'static str> {
    let prov = provider.to_ascii_lowercase();
    let ch = channel.to_ascii_lowercase();
    match event_id {
        41 if prov.contains("kernel-power") || ch == "system" => Some(if ru {
            "Внезапная потеря питания, просадка БП, нестабильный разгон или перезагрузка после BSOD"
        } else {
            "Sudden power loss, PSU drop, unstable OC, or forced reboot after BSOD"
        }),
        153 | 4101 if prov.contains("nvlddmkm") || prov.contains("display") => Some(if ru {
            "Сброс GPU-драйвера NVIDIA (TDR): нехватка VRAM или сбой видеодрайвера"
        } else {
            "NVIDIA GPU TDR reset: VRAM exhaustion or display driver crash"
        }),
        129 if prov.contains("stornvme") || prov.contains("nvme") || prov.contains("disk") => {
            Some(if ru {
                "Таймаут NVMe-контроллера: проверьте политику HMB, температуру SSD или слот M.2"
            } else {
                "NVMe controller timeout: check HMB policy, SSD temperature, or M.2 slot"
            })
        }
        6008 if prov.contains("eventlog") || ch == "system" => Some(if ru {
            "Неожиданное завершение работы Windows (предыдущая сессия завершилась аварийно)"
        } else {
            "Unexpected Windows shutdown (previous session ended abnormally)"
        }),
        1000 | 1026
            if prov.contains("application error")
                || prov.contains(".net runtime")
                || ch == "application" =>
        {
            Some(if ru {
                "Аварийный сбой приложения (необработанное исключение процесса или .NET Runtime)"
            } else {
                "Application crash (unhandled process exception or .NET Runtime error)"
            })
        }
        10010 if prov.contains("distributedcom") || prov.contains("dcom") => Some(if ru {
            "Безобидный таймаут DCOM (обычно удалённая заглушка Xbox / GameBar)"
        } else {
            "Harmless DCOM timeout (usually removed Xbox / GameBar stub)"
        }),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandleAnomaly {
    pub pid: u32,
    pub name: String,
    pub handles: u32,
}

/// Scans running processes via `GetProcessHandleCount` to detect handle leaks (default >= 3000).
pub fn scan_handle_anomalies(threshold: u32) -> Vec<HandleAnomaly> {
    let names = snapshot_process_names();
    let mut out = Vec::new();
    for (pid, name) in names {
        if pid <= 4 {
            continue;
        }
        let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if h == 0 {
            continue;
        }
        let mut count: u32 = 0;
        let ok = unsafe { GetProcessHandleCount(h, &raw mut count) } != 0;
        unsafe {
            let _ = CloseHandle(h);
        }
        if ok && count >= threshold {
            out.push(HandleAnomaly {
                pid,
                name,
                handles: count,
            });
        }
    }
    out.sort_by(|a, b| b.handles.cmp(&a.handles).then_with(|| a.pid.cmp(&b.pid)));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mib_struct_sizes_and_alignment_are_exact() {
        assert_eq!(size_of::<MibTcpRowOwnerPid>(), 24);
        assert_eq!(std::mem::align_of::<MibTcpRowOwnerPid>(), 4);
        assert_eq!(size_of::<MibUdpRowOwnerPid>(), 12);
        assert_eq!(std::mem::align_of::<MibUdpRowOwnerPid>(), 4);
        let buf: Vec<u64> = vec![0u64; 16];
        assert_eq!((buf.as_ptr() as usize) % 8, 0);
    }

    #[test]
    fn ipv4_port_formatting_matches_network_byte_order() {
        // 1.1.1.1 = 0x01010101, port 443 = 0x01BB -> network byte order low u16 is 0xBB01 on LE
        let addr = u32::from_ne_bytes([1, 1, 1, 1]);
        let port = u32::from(443u16.to_be());
        assert_eq!(format_ipv4_port(addr, port), "1.1.1.1:443");

        let addr2 = u32::from_ne_bytes([192, 168, 1, 10]);
        let port2 = u32::from(8080u16.to_be());
        assert_eq!(format_ipv4_port(addr2, port2), "192.168.1.10:8080");
    }

    #[test]
    fn protected_firewall_process_guard_blocks_core_processes() {
        assert!(is_protected_firewall_process("svchost.exe", ""));
        assert!(is_protected_firewall_process("System", ""));
        assert!(is_protected_firewall_process("LSASS.EXE", ""));
        assert!(is_protected_firewall_process("rustwind.exe", ""));
        assert!(is_protected_firewall_process("rustwin-hub.exe", ""));
        assert!(is_protected_firewall_process("rustyfiles.exe", ""));
        assert!(is_protected_firewall_process("helper", r"C:\Windows\System32\svchost.exe"));
        assert!(!is_protected_firewall_process("telemetry_app.exe", r"C:\Program Files\Demo\app.exe"));
    }

    #[test]
    fn validate_firewall_exe_path_rejects_invalid_inputs() {
        assert!(validate_firewall_exe_path("").is_err());
        assert!(validate_firewall_exe_path("relative.exe").is_err());
        assert!(validate_firewall_exe_path(r"\\attacker\share\evil.exe").is_err());
        assert!(validate_firewall_exe_path(r"\\?\C:\Windows\System32\notepad.exe").is_err());
        assert!(validate_firewall_exe_path(r"\\.\C:\Windows\System32\notepad.exe").is_err());
        assert!(validate_firewall_exe_path(r"C:\Tools\app=bad.exe").is_err());
        assert!(validate_firewall_exe_path(r"%SystemRoot%\System32\notepad.exe").is_err());
        assert!(validate_firewall_exe_path(r"C:\Windows\..\Windows\System32\notepad.exe").is_err());
        assert!(validate_firewall_exe_path(r#"C:\Windows\System32\cmd.exe" & calc"#).is_err());
        assert!(validate_firewall_exe_path(r"C:\Windows\System32\notepad.txt").is_err());
        assert!(validate_firewall_exe_path(r"C:\nonexistent_rustwin_test_binary.exe").is_err());
    }

    #[test]
    fn firewall_rule_name_disambiguates_same_name_binaries_by_path_hash() {
        let r1 = firewall_rule_name("python.exe", r"C:\Python312\python.exe");
        let r2 = firewall_rule_name("python.exe", r"D:\Venv\Scripts\python.exe");
        let r1_upper = firewall_rule_name("python.exe", r"c:\python312\PYTHON.EXE");
        assert!(r1.starts_with("RustWin Block: python.exe ["));
        assert!(r1.ends_with(']'));
        assert_ne!(r1, r2);
        assert_eq!(r1, r1_upper);
    }

    #[test]
    fn explain_crash_event_covers_key_windows_events_ru_and_en() {
        assert!(explain_crash_event("System", 41, "Microsoft-Windows-Kernel-Power", true)
            .unwrap()
            .contains("BSOD"));
        assert!(explain_crash_event("System", 41, "Microsoft-Windows-Kernel-Power", false)
            .unwrap()
            .contains("PSU"));
        assert!(explain_crash_event("System", 153, "nvlddmkm", true)
            .unwrap()
            .contains("TDR"));
        assert!(explain_crash_event("System", 4101, "Display", false)
            .unwrap()
            .contains("VRAM"));
        assert!(explain_crash_event("System", 129, "stornvme", true)
            .unwrap()
            .contains("NVMe"));
        assert!(explain_crash_event("System", 129, "stornvme", false)
            .unwrap()
            .contains("HMB"));
        assert!(explain_crash_event("System", 6008, "EventLog", true)
            .unwrap()
            .contains("Неожиданное"));
        assert!(explain_crash_event("Application", 1000, "Application Error", false)
            .unwrap()
            .contains("Application crash"));
        assert!(explain_crash_event("Application", 1026, ".NET Runtime", true)
            .unwrap()
            .contains(".NET"));
        assert!(explain_crash_event("System", 10010, "Microsoft-Windows-DistributedCOM", false)
            .unwrap()
            .contains("DCOM"));
        assert!(explain_crash_event("System", 99999, "UnknownProvider", true).is_none());
    }

    #[test]
    fn parse_pnputil_output_handles_en_and_ru_locales() {
        let sample = "\
Published Name:     oem1.inf
Original Name:      nv_dispi.inf
Provider Name:      NVIDIA
Class Name:         Display adapters

Опубликованное имя: oem2.inf
Исходное имя:       nv_dispi.inf
Имя поставщика:     NVIDIA
Имя класса:         Видеоадаптеры

Published Name:     oem3.inf
Original Name:      rt640x64.inf
Provider Name:      Realtek
Class Name:         Network adapters
";
        let sum = parse_pnputil_output(sample);
        assert_eq!(sum.total_oem_packages, 3);
        assert_eq!(sum.duplicate_providers, 1);
        assert_eq!(sum.top_duplicate_provider, "NVIDIA");
        assert_eq!(sum.top_duplicate_count, 2);
    }

    #[test]
    fn validate_oem_inf_name_accepts_valid_and_rejects_invalid() {
        assert_eq!(validate_oem_inf_name("oem0.inf").as_deref(), Ok("oem0.inf"));
        assert_eq!(validate_oem_inf_name("OEM42.INF").as_deref(), Ok("oem42.inf"));
        assert_eq!(validate_oem_inf_name("oem99999.inf").as_deref(), Ok("oem99999.inf"));

        assert!(validate_oem_inf_name("").is_err());
        assert!(validate_oem_inf_name("oem.inf").is_err());
        assert!(validate_oem_inf_name("oem123456.inf").is_err());
        assert!(validate_oem_inf_name("oem1.inf /force").is_err());
        assert!(validate_oem_inf_name("oem1.inf & calc").is_err());
        assert!(validate_oem_inf_name("nv_dispi.inf").is_err());
        assert!(validate_oem_inf_name("..\\oem1.inf").is_err());
        assert!(validate_oem_inf_name(" oem1.inf").is_err());
    }

    #[test]
    fn find_superseded_oem_infs_keeps_newest_per_provider_and_class() {
        let sample = "\
Published Name:     oem10.inf
Original Name:      nv_dispi.inf
Provider Name:      NVIDIA
Class Name:         Display adapters
Class GUID:         {4d36e968-e325-11ce-bfc1-08002be10318}
Driver Version:     01/10/2025 32.0.15.6636

Published Name:     oem12.inf
Original Name:      nv_dispi.inf
Provider Name:      NVIDIA
Class Name:         Display adapters
Class GUID:         {4d36e968-e325-11ce-bfc1-08002be10318}
Driver Version:     03/14/2025 32.0.15.7283

Опубликованное имя: oem15.inf
Исходное имя:       nvhda.inf
Имя поставщика:     NVIDIA
Имя класса:         Sound, video and game controllers
GUID класса:        {4d36e96c-e325-11ce-bfc1-08002be10318}
Версия драйвера:    02/01/2024 1.4.0.1

Published Name:     oem20.inf
Original Name:      rt640x64.inf
Provider Name:      Realtek
Class Name:         Network adapters
Driver Version:     05/01/2024 10.0.19041.1
";
        let superseded = find_superseded_oem_infs(sample);
        // Only oem10.inf is superseded by oem12.inf (same Provider=NVIDIA, Class=Display adapters).
        // oem15.inf is a different Class, oem20.inf is a different Provider, oem12.inf is newest!
        assert_eq!(superseded, vec!["oem10.inf".to_string()]);

        let sum = parse_pnputil_output(sample);
        assert_eq!(sum.total_oem_packages, 4);
        assert_eq!(sum.superseded_infs, vec!["oem10.inf".to_string()]);
    }

    #[test]
    fn find_superseded_oem_infs_never_flags_distinct_original_names_in_same_provider_class() {
        let sample = "\
Published Name:     oem30.inf
Original Name:      heci.inf
Provider Name:      Intel
Class Name:         System devices
Driver Version:     01/05/2023 2306.4.3.0

Published Name:     oem31.inf
Original Name:      iccwdt.inf
Provider Name:      Intel
Class Name:         System devices
Driver Version:     05/12/2024 11.7.0.1006

Published Name:     oem32.inf
Original Name:      vbmmecable64_win10.inf
Provider Name:      VB-Audio Software
Class Name:         Sound, video and game controllers
Driver Version:     04/01/2022 2.1.5.2

Published Name:     oem33.inf
Original Name:      vbmmecablea64_win7.inf
Provider Name:      VB-Audio Software
Class Name:         Sound, video and game controllers
Driver Version:     08/10/2023 3.0.1.0

Published Name:     oem40.inf
Original Name:      nv_dispi.inf
Provider Name:      NVIDIA
Class Name:         Display adapters
Driver Version:     01/10/2025 32.0.15.6636

Published Name:     oem41.inf
Original Name:      NV_DISPI.INF
Provider Name:      NVIDIA
Class Name:         Display adapters
Driver Version:     03/14/2025 32.0.15.7283
";
        let superseded = find_superseded_oem_infs(sample);
        // heci.inf vs iccwdt.inf and vbmmecable64_win10.inf vs vbmmecablea64_win7.inf
        // share (Provider, Class) but have distinct Original Names — MUST NOT be flagged!
        // Only oem40.inf (older nv_dispi.inf) is superseded by oem41.inf.
        assert_eq!(superseded, vec!["oem40.inf".to_string()]);
    }

    #[test]
    fn collect_security_hygiene_smoke_does_not_panic() {
        let sec = collect_security_hygiene();
        assert!(matches!(
            sec.defender,
            DefenderStatus::On | DefenderStatus::Off | DefenderStatus::Absent
        ));
    }

    #[test]
    fn validate_drive_target_rejects_injection_and_normalizes_valid() {
        assert_eq!(validate_drive_target("c:").unwrap(), "C:");
        assert_eq!(validate_drive_target("D:\\").unwrap(), "D:");
        assert_eq!(validate_drive_target(" all ").unwrap(), "ALL");
        for bad in ["", "C", "C: & calc", r"\\server\share", "1:", "C:\\Windows", "/C /X"] {
            assert!(validate_drive_target(bad).is_err(), "must reject {bad}");
        }
    }

    #[test]
    fn build_defrag_args_covers_single_and_all_modes() {
        assert_eq!(build_defrag_args("c:", true).unwrap(), vec!["C:", "/L"]);
        assert_eq!(build_defrag_args("D:\\", false).unwrap(), vec!["D:", "/O"]);
        assert_eq!(build_defrag_args("all", true).unwrap(), vec!["/C", "/L"]);
        assert_eq!(build_defrag_args("ALL", false).unwrap(), vec!["/C", "/O"]);
    }

    #[test]
    fn live_collect_net_processes_and_drives_smoke() {
        let drives = collect_drives();
        assert!(!drives.is_empty(), "Expected at least one fixed drive");
        assert!(drives.iter().all(|d| d.total_gb > 0.0 && d.used_pct >= 0.0 && d.used_pct <= 100.0));
        let procs = collect_net_processes();
        // Smoke check: must not crash and every returned entry must have pid > 0
        assert!(procs.iter().all(|p| p.pid > 0 && !p.name.is_empty()));
    }

    #[test]
    fn live_net_disk_snapshot_populates_ports_and_drive_health() {
        let snap = collect_net_disk_snapshot(None);
        assert!(!snap.drives.is_empty(), "Expected at least one fixed drive in snapshot");
        assert!(
            !snap.listening_ports.is_empty(),
            "Expected at least one listening TCP/UDP port on Windows"
        );
        assert!(
            snap.listening_ports
                .iter()
                .all(|e| matches!(e.proto, "TCP" | "UDP") && matches!(e.ip_version, 4 | 6))
        );
    }
}
