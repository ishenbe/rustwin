//! Native Win32 Subsystem Replacements for RustWin OS v0.9.0 (0 external crates, 0.0 MiB VRAM).
//!
//! Replaces legacy Windows MMC/Settings surfaces with pure Win32/NT FFI:
//! - **Services Manager** (`services.msc` replacement) via `advapi32.dll` SCM APIs
//! - **Event / Crash Viewer** (`eventvwr.msc` replacement) via dynamic `wevtapi.dll` (`EvtQuery`/`EvtNext`/`EvtRender`)
//! - **Scheduled Tasks Viewer** (`taskschd.msc` replacement) via native Win32 Registry `TaskCache` + safe `schtasks` mutations
//! - **Power Plan / Bluetooth / Network DNS** controls for the Settings panel via `powrprof.dll`, `BluetoothAPIs.dll`, and Registry/netsh

use std::collections::HashMap;
use std::ffi::{OsStr, OsString, c_void};
use std::mem::{size_of, zeroed};
use std::net::Ipv4Addr;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::ptr::{null, null_mut};

use crate::i18n::{Lang, tr};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;
const CP_OEMCP: u32 = 1;
const AF_UNSPEC: u32 = 0;
const AF_INET: u16 = 2;
const GAA_FLAG_INCLUDE_GATEWAYS: u32 = 0x0080;
const ERROR_BUFFER_OVERFLOW: u32 = 111;
const IF_OPER_STATUS_UP: u32 = 1;
const IF_TYPE_ETHERNET_CSMACD: u32 = 6;
const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
const IF_TYPE_IEEE80211: u32 = 71;

// ---------------- Win32 FFI Declarations ----------------

const SC_MANAGER_CONNECT: u32 = 0x0001;
const SC_MANAGER_ENUMERATE_SERVICE: u32 = 0x0004;
const SC_ENUM_PROCESS_INFO: u32 = 0;
const SERVICE_WIN32: u32 = 0x0000_0030;
const SERVICE_STATE_ALL: u32 = 0x0000_0003;
const SERVICE_QUERY_CONFIG: u32 = 0x0001;
const SERVICE_CHANGE_CONFIG: u32 = 0x0002;
const SERVICE_QUERY_STATUS: u32 = 0x0004;
const SERVICE_START: u32 = 0x0010;
const SERVICE_STOP: u32 = 0x0020;
const SERVICE_CONTROL_STOP: u32 = 0x0000_0001;
const SERVICE_NO_CHANGE: u32 = 0xFFFF_FFFF;

const SERVICE_STOPPED: u32 = 1;
const SERVICE_RUNNING: u32 = 4;

const SERVICE_BOOT_START: u32 = 0;
const SERVICE_SYSTEM_START: u32 = 1;
const SERVICE_AUTO_START: u32 = 2;
const SERVICE_DEMAND_START: u32 = 3;
const SERVICE_DISABLED: u32 = 4;

const ERROR_MORE_DATA: u32 = 234;
const ERROR_NO_MORE_ITEMS: u32 = 259;

const HKEY_LOCAL_MACHINE: isize = -2147483646isize;
const KEY_READ: u32 = 0x20019;
const KEY_WOW64_64KEY: u32 = 0x0100;
const REG_SZ: u32 = 1;
const REG_EXPAND_SZ: u32 = 2;
const REG_BINARY: u32 = 3;
const REG_DWORD: u32 = 4;

const EVT_QUERY_CHANNEL_PATH: u32 = 0x1;
const EVT_QUERY_REVERSE_DIRECTION: u32 = 0x200;
const EVT_RENDER_EVENT_XML: u32 = 1;

#[repr(C)]
#[derive(Clone, Copy)]
struct ServiceStatusProcess {
    dw_service_type: u32,
    dw_current_state: u32,
    dw_controls_accepted: u32,
    dw_win32_exit_code: u32,
    dw_service_specific_exit_code: u32,
    dw_check_point: u32,
    dw_wait_hint: u32,
    dw_process_id: u32,
    dw_service_flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct ServiceStatus {
    dw_service_type: u32,
    dw_current_state: u32,
    dw_controls_accepted: u32,
    dw_win32_exit_code: u32,
    dw_service_specific_exit_code: u32,
    dw_check_point: u32,
    dw_wait_hint: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct EnumServiceStatusProcessW {
    lp_service_name: *const u16,
    lp_display_name: *const u16,
    service_status_process: ServiceStatusProcess,
}

#[repr(C)]
struct QueryServiceConfigW {
    dw_service_type: u32,
    dw_start_type: u32,
    dw_error_control: u32,
    lp_binary_path_name: *const u16,
    lp_load_order_group: *const u16,
    dw_tag_id: u32,
    lp_dependencies: *const u16,
    lp_service_start_name: *const u16,
    lp_display_name: *const u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct FileTime {
    low: u32,
    high: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SystemTime {
    year: u16,
    month: u16,
    day_of_week: u16,
    day: u16,
    hour: u16,
    minute: u16,
    second: u16,
    milliseconds: u16,
}

#[repr(C)]
struct BluetoothDeviceSearchParams {
    dw_size: u32,
    f_return_authenticated: i32,
    f_return_remembered: i32,
    f_return_unknown: i32,
    f_return_connected: i32,
    f_issue_inquiry: i32,
    c_timeout_multiplier: u8,
    h_radio: isize,
}

#[repr(C)]
struct BluetoothDeviceInfoW {
    dw_size: u32,
    address: u64,
    ul_class_of_device: u32,
    f_connected: i32,
    f_remembered: i32,
    f_authenticated: i32,
    st_last_seen: SystemTime,
    st_last_used: SystemTime,
    sz_name: [u16; 248],
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Guid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

#[repr(C)]
struct SocketAddress {
    lp_sockaddr: *const u8,
    i_sockaddr_length: i32,
}

#[repr(C)]
struct IpAdapterDnsServerAddressXp {
    length: u32,
    reserved: u32,
    next: *const IpAdapterDnsServerAddressXp,
    address: SocketAddress,
}

#[repr(C)]
struct IpAdapterGatewayAddressLh {
    length: u32,
    reserved: u32,
    next: *const IpAdapterGatewayAddressLh,
    address: SocketAddress,
}

#[repr(C)]
struct IpAdapterAddressesLh {
    length: u32,
    if_index: u32,
    next: *const IpAdapterAddressesLh,
    adapter_name: *const u8,
    first_unicast_address: *const c_void,
    first_anycast_address: *const c_void,
    first_multicast_address: *const c_void,
    first_dns_server_address: *const IpAdapterDnsServerAddressXp,
    dns_suffix: *const u16,
    description: *const u16,
    friendly_name: *const u16,
    physical_address: [u8; 8],
    physical_address_length: u32,
    flags: u32,
    mtu: u32,
    if_type: u32,
    oper_status: u32,
    ipv6_if_index: u32,
    zone_indices: [u32; 16],
    first_prefix: *const c_void,
    transmit_link_speed: u64,
    receive_link_speed: u64,
    first_wins_server_address: *const c_void,
    first_gateway_address: *const IpAdapterGatewayAddressLh,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetLastError() -> u32;
    fn LoadLibraryExW(name: *const u16, file: isize, flags: u32) -> isize;
    fn GetProcAddress(module: isize, name: *const i8) -> *const c_void;
    fn FreeLibrary(module: isize) -> i32;
    fn LocalFree(hmem: *mut c_void) -> *mut c_void;
    fn GetSystemDirectoryW(buf: *mut u16, size: u32) -> u32;
    fn MultiByteToWideChar(
        code_page: u32,
        flags: u32,
        mb_str: *const u8,
        cb_mb: i32,
        wide_str: *mut u16,
        cch_wide: i32,
    ) -> i32;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn OpenSCManagerW(machine: *const u16, database: *const u16, access: u32) -> isize;
    fn EnumServicesStatusExW(
        h_scm: isize,
        info_level: u32,
        service_type: u32,
        service_state: u32,
        buf: *mut u8,
        buf_size: u32,
        bytes_needed: *mut u32,
        services_returned: *mut u32,
        resume_handle: *mut u32,
        group_name: *const u16,
    ) -> i32;
    fn OpenServiceW(h_scm: isize, service_name: *const u16, desired_access: u32) -> isize;
    fn QueryServiceConfigW(
        h_service: isize,
        buf: *mut u8,
        buf_size: u32,
        bytes_needed: *mut u32,
    ) -> i32;
    fn StartServiceW(h_service: isize, num_args: u32, arg_vectors: *const *const u16) -> i32;
    fn ControlService(h_service: isize, control: u32, status: *mut ServiceStatus) -> i32;
    fn ChangeServiceConfigW(
        h_service: isize,
        service_type: u32,
        start_type: u32,
        error_control: u32,
        binary_path: *const u16,
        load_order_group: *const u16,
        tag_id: *mut u32,
        dependencies: *const u16,
        start_name: *const u16,
        password: *const u16,
        display_name: *const u16,
    ) -> i32;
    fn CloseServiceHandle(h_sc_object: isize) -> i32;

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

fn to_wide_nul(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

unsafe fn wide_ptr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while len < 4096 {
        // SAFETY: Win32 guarantees NUL-terminated UTF-16 string in the SCM buffer.
        if unsafe { *ptr.add(len) } == 0 {
            break;
        }
        len += 1;
    }
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    OsString::from_wide(slice).to_string_lossy().into_owned()
}

fn wide_buf_to_string(buf: &[u16]) -> String {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    OsString::from_wide(&buf[..len]).to_string_lossy().into_owned()
}

unsafe fn ascii_ptr_to_string(ptr: *const u8) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while len < 1024 {
        if unsafe { *ptr.add(len) } == 0 {
            break;
        }
        len += 1;
    }
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    String::from_utf8_lossy(slice).into_owned()
}

/// Loads a Windows system DLL strictly from `%SystemRoot%\System32` (`LOAD_LIBRARY_SEARCH_SYSTEM32`),
/// preventing CWD / PATH DLL hijacking even when running elevated.
fn load_system32_dll(name: &str) -> isize {
    let w = to_wide_nul(name);
    unsafe { LoadLibraryExW(w.as_ptr(), 0, LOAD_LIBRARY_SEARCH_SYSTEM32) }
}

/// Resolves an executable strictly inside `%SystemRoot%\System32` via `GetSystemDirectoryW`,
/// preventing CWD / PATH binary hijacking when running elevated.
pub fn system32_exe(name: &str) -> PathBuf {
    let mut buf = [0u16; 260];
    let n = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if n > 0 && n < buf.len() {
        let dir = OsString::from_wide(&buf[..n]);
        PathBuf::from(dir).join(name)
    } else {
        PathBuf::from(r"C:\Windows\System32").join(name)
    }
}

/// Decodes Windows console OEM output bytes (e.g. CP866 on RU Windows, CP437 on EN Windows)
/// into UTF-8 via `MultiByteToWideChar(CP_OEMCP)`.
fn decode_oem_bytes(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    let len = i32::try_from(bytes.len()).unwrap_or(i32::MAX);
    let needed = unsafe {
        MultiByteToWideChar(CP_OEMCP, 0, bytes.as_ptr(), len, null_mut(), 0)
    };
    if needed <= 0 {
        return String::from_utf8_lossy(bytes).into_owned();
    }
    let mut wide = vec![0u16; needed as usize];
    let written = unsafe {
        MultiByteToWideChar(CP_OEMCP, 0, bytes.as_ptr(), len, wide.as_mut_ptr(), needed)
    };
    if written > 0 {
        OsString::from_wide(&wide[..written as usize])
            .to_string_lossy()
            .into_owned()
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    }
}

// ---------------- 1. Native Services Manager (SCM) ----------------

/// Critical Windows NT / GPU / Audio / WPN / Network / Security services that MUST NOT be stopped or disabled from the UI.
pub const PROTECTED_CORE_SERVICES: &[&str] = &[
    "DcomLaunch",
    "RpcSs",
    "RpcEptMapper",
    "PlugPlay",
    "Power",
    "LSM",
    "SamSs",
    "BFE",
    "mpssvc",
    "Audiosrv",
    "AudioEndpointBuilder",
    "EventLog",
    "Schedule",
    "Winmgmt",
    "CryptSvc",
    "WpnService",
    "StateRepository",
    "LanmanServer",
    "NVDisplay.ContainerLocalSystem",
    "TextInputManagementService",
    "Dhcp",
    "Dnscache",
    "nsi",
    "BrokerInfrastructure",
    "ProfSvc",
];

pub fn is_protected_core_service(name: &str) -> bool {
    let trimmed = name.trim();
    PROTECTED_CORE_SERVICES
        .iter()
        .any(|p| p.eq_ignore_ascii_case(trimmed))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceState {
    Running,
    Stopped,
    Other,
}

impl ServiceState {
    pub fn label(self, lang: Lang) -> &'static str {
        match self {
            Self::Running => tr(lang, "Работает", "Running"),
            Self::Stopped => tr(lang, "Остановлена", "Stopped"),
            Self::Other => tr(lang, "Переход", "Pending"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceStartType {
    Auto,
    Manual,
    Disabled,
    System,
    Unknown,
}

impl ServiceStartType {
    pub fn label(self, lang: Lang) -> &'static str {
        match self {
            Self::Auto => tr(lang, "Авто", "Auto"),
            Self::Manual => tr(lang, "Вручную", "Manual"),
            Self::Disabled => tr(lang, "Откл.", "Disabled"),
            Self::System => tr(lang, "Систем.", "System"),
            Self::Unknown => "—",
        }
    }

    fn from_win32(code: u32) -> Self {
        match code {
            SERVICE_AUTO_START => Self::Auto,
            SERVICE_DEMAND_START => Self::Manual,
            SERVICE_DISABLED => Self::Disabled,
            SERVICE_BOOT_START | SERVICE_SYSTEM_START => Self::System,
            _ => Self::Unknown,
        }
    }

    fn as_journal_str(self) -> &'static str {
        match self {
            Self::Auto => "AUTO",
            Self::Manual => "MANUAL",
            Self::Disabled => "DISABLED",
            Self::System => "SYSTEM",
            Self::Unknown => "UNKNOWN",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ServiceEntry {
    pub name: String,
    pub display_name: String,
    pub state: ServiceState,
    pub start_type: ServiceStartType,
    pub pid: u32,
    pub protected: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceOp {
    Start,
    Stop,
    SetManual,
    SetDisabled,
}

/// Enumerates Win32 services via `advapi32.dll` (`EnumServicesStatusExW` + `QueryServiceConfigW`).
pub fn collect_services() -> Vec<ServiceEntry> {
    let h_scm = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_ENUMERATE_SERVICE) };
    if h_scm == 0 {
        return Vec::new();
    }

    let mut needed: u32 = 0;
    let mut returned: u32 = 0;
    let mut resume: u32 = 0;
    unsafe {
        let _ = EnumServicesStatusExW(
            h_scm,
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32,
            SERVICE_STATE_ALL,
            null_mut(),
            0,
            &mut needed,
            &mut returned,
            &mut resume,
            null(),
        );
    }
    if needed == 0 {
        unsafe {
            let _ = CloseServiceHandle(h_scm);
        }
        return Vec::new();
    }

    // 8-byte aligned buffer (`Vec<u64>`) guarantees proper alignment for `EnumServiceStatusProcessW`.
    let byte_cap = (needed as usize).saturating_add(4096);
    let mut buf = vec![0u64; byte_cap.div_ceil(8)];
    let buf_bytes = buf.len() * 8;
    let mut resume2: u32 = 0;
    let ok = unsafe {
        EnumServicesStatusExW(
            h_scm,
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32,
            SERVICE_STATE_ALL,
            buf.as_mut_ptr().cast::<u8>(),
            buf_bytes as u32,
            &mut needed,
            &mut returned,
            &mut resume2,
            null(),
        )
    };
    if ok == 0 && unsafe { GetLastError() } != ERROR_MORE_DATA {
        unsafe {
            let _ = CloseServiceHandle(h_scm);
        }
        return Vec::new();
    }

    let count = returned as usize;
    let max_fit = buf_bytes / size_of::<EnumServiceStatusProcessW>();
    let n = count.min(max_fit);
    let entries_ptr = buf.as_ptr().cast::<EnumServiceStatusProcessW>();

    let mut cfg_buf = vec![0u64; 512];
    let mut out = Vec::with_capacity(n);

    for i in 0..n {
        let item = unsafe { *entries_ptr.add(i) };
        let name = unsafe { wide_ptr_to_string(item.lp_service_name) };
        if name.is_empty() {
            continue;
        }
        let display_name = {
            let d = unsafe { wide_ptr_to_string(item.lp_display_name) };
            if d.is_empty() { name.clone() } else { d }
        };
        let state = match item.service_status_process.dw_current_state {
            SERVICE_RUNNING => ServiceState::Running,
            SERVICE_STOPPED => ServiceState::Stopped,
            _ => ServiceState::Other,
        };
        let pid = item.service_status_process.dw_process_id;

        let start_type = query_service_start_type(h_scm, &name, &mut cfg_buf);
        let protected = is_protected_core_service(&name);

        out.push(ServiceEntry {
            name,
            display_name,
            state,
            start_type,
            pid,
            protected,
        });
    }

    unsafe {
        let _ = CloseServiceHandle(h_scm);
    }

    out.sort_by(|a, b| {
        let rank = |s: ServiceState| match s {
            ServiceState::Running => 0u8,
            ServiceState::Other => 1u8,
            ServiceState::Stopped => 2u8,
        };
        rank(a.state)
            .cmp(&rank(b.state))
            .then_with(|| a.display_name.to_ascii_lowercase().cmp(&b.display_name.to_ascii_lowercase()))
    });
    out
}

fn query_service_start_type(h_scm: isize, name: &str, cfg_buf: &mut Vec<u64>) -> ServiceStartType {
    let wname = to_wide_nul(name);
    let h_svc = unsafe { OpenServiceW(h_scm, wname.as_ptr(), SERVICE_QUERY_CONFIG) };
    if h_svc == 0 {
        return ServiceStartType::Unknown;
    }
    let mut needed: u32 = 0;
    let mut ok = unsafe {
        QueryServiceConfigW(
            h_svc,
            cfg_buf.as_mut_ptr().cast::<u8>(),
            (cfg_buf.len() * 8) as u32,
            &mut needed,
        )
    };
    if ok == 0 && needed as usize > cfg_buf.len() * 8 && needed <= 65_536 {
        cfg_buf.resize((needed as usize).div_ceil(8), 0);
        ok = unsafe {
            QueryServiceConfigW(
                h_svc,
                cfg_buf.as_mut_ptr().cast::<u8>(),
                (cfg_buf.len() * 8) as u32,
                &mut needed,
            )
        };
    }
    let st = if ok != 0 && cfg_buf.len() * 8 >= size_of::<QueryServiceConfigW>() {
        let cfg = unsafe { &*cfg_buf.as_ptr().cast::<QueryServiceConfigW>() };
        ServiceStartType::from_win32(cfg.dw_start_type)
    } else {
        ServiceStartType::Unknown
    };
    unsafe {
        let _ = CloseServiceHandle(h_svc);
    }
    st
}

/// Safely mutates a Windows service (Start / Stop / Set Manual / Set Disabled).
/// Enforces `PROTECTED_CORE_SERVICES`, elevation check, and fail-closed `rustwin_vram::journal` logging.
pub fn mutate_service(name: &str, op: ServiceOp, lang: Lang) -> Result<String, String> {
    if is_protected_core_service(name) && !matches!(op, ServiceOp::Start) {
        return Err(format!(
            "{}: {name}",
            tr(
                lang,
                "Защищённая базовая служба NT (изменение запрещено)",
                "Protected core NT service (mutation blocked)",
            )
        ));
    }
    if !rustwin_vram::nt_basis::is_process_elevated() {
        return Err(tr(
            lang,
            "Нужны права администратора для управления службами (нажмите «Админ»)",
            "Administrator privileges required to manage services (click Admin)",
        )
        .into());
    }

    let h_scm = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) };
    if h_scm == 0 {
        let err = unsafe { GetLastError() };
        return Err(format!(
            "{} (Win32={err})",
            tr(lang, "Не удалось открыть SCM", "Failed to open Service Control Manager")
        ));
    }

    let mut cfg_buf = vec![0u64; 512];
    let prev_start = query_service_start_type(h_scm, name, &mut cfg_buf);

    let (access, op_tag, after_tag) = match op {
        ServiceOp::Start => (SERVICE_START | SERVICE_QUERY_STATUS, "start", "RUNNING"),
        ServiceOp::Stop => (SERVICE_STOP | SERVICE_QUERY_STATUS, "stop", "STOPPED"),
        ServiceOp::SetManual => (SERVICE_CHANGE_CONFIG | SERVICE_QUERY_CONFIG, "set_start", "MANUAL"),
        ServiceOp::SetDisabled => (SERVICE_CHANGE_CONFIG | SERVICE_QUERY_CONFIG, "set_start", "DISABLED"),
    };

    if let Err(e) = rustwin_vram::journal::record_before_mutation(
        "service",
        op_tag,
        name,
        "SC_CONFIG",
        prev_start.as_journal_str(),
        after_tag,
    ) {
        unsafe {
            let _ = CloseServiceHandle(h_scm);
        }
        return Err(format!("journal: {e}"));
    }

    let wname = to_wide_nul(name);
    let h_svc = unsafe { OpenServiceW(h_scm, wname.as_ptr(), access) };
    if h_svc == 0 {
        let err = unsafe { GetLastError() };
        unsafe {
            let _ = CloseServiceHandle(h_scm);
        }
        return Err(format!(
            "{}: {name} (Win32={err})",
            tr(lang, "Нет доступа к службе", "Cannot open service")
        ));
    }

    let res = match op {
        ServiceOp::Start => {
            let ok = unsafe { StartServiceW(h_svc, 0, null()) };
            if ok != 0 {
                Ok(format!("{}: {name}", tr(lang, "Служба запущена", "Service started")))
            } else {
                let err = unsafe { GetLastError() };
                Err(format!(
                    "{}: {name} (Win32={err})",
                    tr(lang, "Ошибка запуска службы", "Failed to start service")
                ))
            }
        }
        ServiceOp::Stop => {
            let mut status: ServiceStatus = unsafe { zeroed() };
            let ok = unsafe { ControlService(h_svc, SERVICE_CONTROL_STOP, &mut status) };
            if ok != 0 {
                Ok(format!("{}: {name}", tr(lang, "Служба остановлена", "Service stopped")))
            } else {
                let err = unsafe { GetLastError() };
                Err(format!(
                    "{}: {name} (Win32={err})",
                    tr(lang, "Ошибка остановки службы", "Failed to stop service")
                ))
            }
        }
        ServiceOp::SetManual | ServiceOp::SetDisabled => {
            let new_start = if matches!(op, ServiceOp::SetManual) {
                SERVICE_DEMAND_START
            } else {
                SERVICE_DISABLED
            };
            let ok = unsafe {
                ChangeServiceConfigW(
                    h_svc,
                    SERVICE_NO_CHANGE,
                    new_start,
                    SERVICE_NO_CHANGE,
                    null(),
                    null(),
                    null_mut(),
                    null(),
                    null(),
                    null(),
                    null(),
                )
            };
            if ok != 0 {
                let lbl = if matches!(op, ServiceOp::SetManual) {
                    tr(lang, "Вручную", "Manual")
                } else {
                    tr(lang, "Отключена", "Disabled")
                };
                Ok(format!("{name} → {lbl}"))
            } else {
                let err = unsafe { GetLastError() };
                Err(format!(
                    "{}: {name} (Win32={err})",
                    tr(lang, "Ошибка изменения типа запуска", "Failed to change start type")
                ))
            }
        }
    };

    unsafe {
        let _ = CloseServiceHandle(h_svc);
        let _ = CloseServiceHandle(h_scm);
    }
    res
}

// ---------------- 2. Native Event / Crash Viewer (wevtapi.dll) ----------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventEntry {
    pub event_id: u32,
    pub level: u8,
    pub channel: String,
    pub provider: String,
    pub time_created: String,
    pub summary: String,
}

type FnEvtQuery = unsafe extern "system" fn(isize, *const u16, *const u16, u32) -> isize;
type FnEvtNext =
    unsafe extern "system" fn(isize, u32, *mut isize, u32, u32, *mut u32) -> i32;
type FnEvtRender =
    unsafe extern "system" fn(isize, isize, u32, u32, *mut c_void, *mut u32, *mut u32) -> i32;
type FnEvtClose = unsafe extern "system" fn(isize) -> i32;

/// Queries the latest 60 Critical/Error events across `System` and `Application` channels
/// using System32-locked `wevtapi.dll` (ZERO `wevtutil.exe` subprocesses).
pub fn collect_crash_events() -> Vec<EventEntry> {
    let hmod = load_system32_dll("wevtapi.dll");
    if hmod == 0 {
        return Vec::new();
    }

    let p_query = unsafe { GetProcAddress(hmod, c"EvtQuery".as_ptr()) };
    let p_next = unsafe { GetProcAddress(hmod, c"EvtNext".as_ptr()) };
    let p_render = unsafe { GetProcAddress(hmod, c"EvtRender".as_ptr()) };
    let p_close = unsafe { GetProcAddress(hmod, c"EvtClose".as_ptr()) };

    if p_query.is_null() || p_next.is_null() || p_render.is_null() || p_close.is_null() {
        unsafe {
            let _ = FreeLibrary(hmod);
        }
        return Vec::new();
    }

    let evt_query: FnEvtQuery = unsafe { std::mem::transmute(p_query) };
    let evt_next: FnEvtNext = unsafe { std::mem::transmute(p_next) };
    let evt_render: FnEvtRender = unsafe { std::mem::transmute(p_render) };
    let evt_close: FnEvtClose = unsafe { std::mem::transmute(p_close) };

    let mut all = Vec::with_capacity(80);
    let query_w = to_wide_nul("*[System[(Level=1 or Level=2)]]");
    let mut xml_buf: Vec<u16> = vec![0u16; 8192];

    for channel in ["System", "Application"] {
        let ch_w = to_wide_nul(channel);
        let h_res = unsafe {
            evt_query(
                0,
                ch_w.as_ptr(),
                query_w.as_ptr(),
                EVT_QUERY_CHANNEL_PATH | EVT_QUERY_REVERSE_DIRECTION,
            )
        };
        if h_res == 0 {
            continue;
        }

        let mut handles = [0isize; 40];
        let mut returned: u32 = 0;
        let ok = unsafe {
            evt_next(
                h_res,
                handles.len() as u32,
                handles.as_mut_ptr(),
                2000,
                0,
                &mut returned,
            )
        };
        if ok != 0 {
            for &h_ev in handles.iter().take((returned as usize).min(handles.len())) {
                if h_ev == 0 {
                    continue;
                }
                let mut used_bytes: u32 = 0;
                let mut prop_cnt: u32 = 0;
                let mut r_ok = unsafe {
                    evt_render(
                        0,
                        h_ev,
                        EVT_RENDER_EVENT_XML,
                        (xml_buf.len() * 2) as u32,
                        xml_buf.as_mut_ptr().cast::<c_void>(),
                        &mut used_bytes,
                        &mut prop_cnt,
                    )
                };
                if r_ok == 0 && used_bytes > 0 && used_bytes <= 262_144 {
                    let needed_u16 = (used_bytes as usize).div_ceil(2) + 1;
                    xml_buf.resize(needed_u16, 0);
                    r_ok = unsafe {
                        evt_render(
                            0,
                            h_ev,
                            EVT_RENDER_EVENT_XML,
                            (xml_buf.len() * 2) as u32,
                            xml_buf.as_mut_ptr().cast::<c_void>(),
                            &mut used_bytes,
                            &mut prop_cnt,
                        )
                    };
                }
                if r_ok != 0 {
                    let chars = ((used_bytes as usize) / 2).min(xml_buf.len());
                    let xml = wide_buf_to_string(&xml_buf[..chars]);
                    if let Some(entry) = parse_event_xml(&xml, channel) {
                        all.push(entry);
                    }
                }
                unsafe {
                    let _ = evt_close(h_ev);
                }
            }
        }
        unsafe {
            let _ = evt_close(h_res);
        }
    }

    unsafe {
        let _ = FreeLibrary(hmod);
    }

    all.sort_by(|a, b| b.time_created.cmp(&a.time_created));
    all.truncate(60);
    all
}

fn extract_xml_attr<'a>(xml: &'a str, tag_prefix: &str, attr_name: &str) -> Option<&'a str> {
    let start = xml.find(tag_prefix)?;
    let rest = &xml[start..];
    let tag_end = rest.find('>')?;
    let tag = &rest[..tag_end];
    let pat = format!("{attr_name}='");
    if let Some(pos) = tag.find(&pat) {
        let after = &tag[pos + pat.len()..];
        let end = after.find('\'')?;
        return Some(&after[..end]);
    }
    let pat2 = format!("{attr_name}=\"");
    if let Some(pos) = tag.find(&pat2) {
        let after = &tag[pos + pat2.len()..];
        let end = after.find('"')?;
        return Some(&after[..end]);
    }
    None
}

fn extract_xml_tag_text<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}");
    let pos = xml.find(&open)?;
    let after_open = &xml[pos + open.len()..];
    let gt = after_open.find('>')?;
    let body = &after_open[gt + 1..];
    let close = format!("</{tag}>");
    let end = body.find(&close)?;
    Some(body[..end].trim())
}

fn format_iso_time(raw: &str) -> String {
    // e.g. "2026-12-19T16:45:12.1234567Z" -> "2026-12-19 16:45:12"
    if raw.is_ascii() && raw.len() >= 19 && raw.as_bytes()[10] == b'T' {
        format!("{} {}", &raw[..10], &raw[11..19])
    } else {
        raw.to_string()
    }
}

fn decode_xml_entities(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

/// Parses a Windows EventLog XML string into a structured `EventEntry`.
pub fn parse_event_xml(xml: &str, fallback_channel: &str) -> Option<EventEntry> {
    if !xml.contains("<Event") {
        return None;
    }
    let event_id = extract_xml_tag_text(xml, "EventID")
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);
    let level = extract_xml_tag_text(xml, "Level")
        .and_then(|s| s.parse::<u8>().ok())
        .unwrap_or(2);
    let provider = extract_xml_attr(xml, "<Provider", "Name")
        .map(decode_xml_entities)
        .unwrap_or_else(|| "Unknown".into());
    let channel = extract_xml_tag_text(xml, "Channel")
        .map(decode_xml_entities)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| fallback_channel.to_string());
    let time_created = extract_xml_attr(xml, "<TimeCreated", "SystemTime")
        .map(format_iso_time)
        .unwrap_or_default();

    // Build a clean short summary from <EventData> <Data> values (or fallback to Provider #ID)
    let mut parts: Vec<String> = Vec::new();
    if let Some(ed_start) = xml.find("<EventData") {
        let rest = &xml[ed_start..];
        let end = rest.find("</EventData>").unwrap_or(rest.len());
        let mut cursor = &rest[..end];
        while let Some(d_pos) = cursor.find("<Data") {
            let after = &cursor[d_pos + 5..];
            let Some(gt) = after.find('>') else { break };
            let tag_head = &after[..gt];
            if tag_head.ends_with('/') {
                cursor = &after[gt + 1..];
                continue;
            }
            let body = &after[gt + 1..];
            let Some(close) = body.find("</Data>") else {
                break;
            };
            let val = decode_xml_entities(body[..close].trim());
            let clean: String = val
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            if !clean.is_empty() && clean != "0" && clean != "-" && parts.len() < 4 {
                parts.push(clean);
            }
            cursor = &body[close + 7..];
        }
    }

    let summary = if !parts.is_empty() {
        let joined = parts.join(" · ");
        if joined.chars().count() > 140 {
            let clipped: String = joined.chars().take(137).collect();
            format!("{clipped}...")
        } else {
            joined
        }
    } else {
        format!("{provider} (Event #{event_id})")
    };

    Some(EventEntry {
        event_id,
        level,
        channel,
        provider,
        time_created,
        summary,
    })
}

// ---------------- 3. Native Scheduled Tasks Viewer (TaskCache Registry) ----------------

pub const PROTECTED_SCHEDULED_TASKS: &[&str] = &[
    "RustWin OS Core Supervisor",
    "ScheduledDefrag",
    "MsCtfMonitor",
    "StateRepository",
];

pub fn is_protected_scheduled_task(path: &str, name: &str) -> bool {
    let p_low = path.to_ascii_lowercase();
    let n_low = name.to_ascii_lowercase();
    PROTECTED_SCHEDULED_TASKS.iter().any(|prot| {
        let pr = prot.to_ascii_lowercase();
        n_low == pr || p_low.contains(&pr)
    })
}

#[derive(Debug, Clone)]
pub struct ScheduledTaskEntry {
    pub path: String,
    pub name: String,
    pub enabled: bool,
    pub status_text: String,
    pub protected: bool,
}

fn reg_read_string(h_key: isize, value_name: &str) -> Option<String> {
    let wval = to_wide_nul(value_name);
    let mut val_type: u32 = 0;
    let mut cb: u32 = 0;
    let rc = unsafe {
        RegQueryValueExW(
            h_key,
            wval.as_ptr(),
            null_mut(),
            &mut val_type,
            null_mut(),
            &mut cb,
        )
    };
    if rc != 0 || cb == 0 || (val_type != REG_SZ && val_type != REG_EXPAND_SZ) {
        return None;
    }
    let mut buf = vec![0u8; cb as usize];
    let rc2 = unsafe {
        RegQueryValueExW(
            h_key,
            wval.as_ptr(),
            null_mut(),
            &mut val_type,
            buf.as_mut_ptr(),
            &mut cb,
        )
    };
    if rc2 != 0 {
        return None;
    }
    let u16s: Vec<u16> = buf
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_le_bytes(c))
        .collect();
    Some(wide_buf_to_string(&u16s))
}

fn reg_read_binary(h_key: isize, value_name: &str) -> Option<Vec<u8>> {
    let wval = to_wide_nul(value_name);
    let mut val_type: u32 = 0;
    let mut cb: u32 = 0;
    let rc = unsafe {
        RegQueryValueExW(
            h_key,
            wval.as_ptr(),
            null_mut(),
            &mut val_type,
            null_mut(),
            &mut cb,
        )
    };
    if rc != 0 || cb == 0 || cb > 65_536 || val_type != REG_BINARY {
        return None;
    }
    let mut buf = vec![0u8; cb as usize];
    let rc2 = unsafe {
        RegQueryValueExW(
            h_key,
            wval.as_ptr(),
            null_mut(),
            &mut val_type,
            buf.as_mut_ptr(),
            &mut cb,
        )
    };
    if rc2 != 0 {
        return None;
    }
    buf.truncate(cb as usize);
    Some(buf)
}

fn reg_read_dword(h_key: isize, value_name: &str) -> Option<u32> {
    let wval = to_wide_nul(value_name);
    let mut val_type: u32 = 0;
    let mut data: u32 = 0;
    let mut cb: u32 = size_of::<u32>() as u32;
    let rc = unsafe {
        RegQueryValueExW(
            h_key,
            wval.as_ptr(),
            null_mut(),
            &mut val_type,
            (&mut data as *mut u32).cast::<u8>(),
            &mut cb,
        )
    };
    if rc == 0 && val_type == REG_DWORD {
        Some(data)
    } else {
        None
    }
}

fn walk_task_tree(
    h_key: isize,
    prefix: &str,
    depth: u32,
    status_map: &HashMap<String, (String, bool, String)>,
    out: &mut Vec<ScheduledTaskEntry>,
) {
    if depth > 6 || out.len() >= 500 {
        return;
    }

    // Check if this node is a task (has "Id" GUID value)
    if !prefix.is_empty()
        && let Some(guid) = reg_read_string(h_key, "Id")
    {
        let name = prefix.rsplit('\\').next().unwrap_or(prefix).to_string();
        let path_low = prefix.to_ascii_lowercase();
        let (enabled, status_text) = if let Some((_, en, st)) = status_map.get(&path_low) {
            (*en, st.clone())
        } else {
            // Check TaskCache\Tasks\{GUID}\DynamicInfo as native fallback
            let task_key = format!(
                r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\{guid}"
            );
            let w_tk = to_wide_nul(&task_key);
            let mut h_tk: isize = 0;
            let mut en = true;
            if unsafe {
                RegOpenKeyExW(
                    HKEY_LOCAL_MACHINE,
                    w_tk.as_ptr(),
                    0,
                    KEY_READ | KEY_WOW64_64KEY,
                    &mut h_tk,
                )
            } == 0
            {
                if let Some(dyn_info) = reg_read_binary(h_tk, "DynamicInfo")
                    && dyn_info.len() >= 24
                {
                    // Last error code at offset 20 (0x00041302 = SCHED_S_TASK_DISABLED)
                    let last_err = u32::from_le_bytes([
                        dyn_info[20],
                        dyn_info[21],
                        dyn_info[22],
                        dyn_info[23],
                    ]);
                    if last_err == 0x0004_1302 {
                        en = false;
                    }
                }
                unsafe {
                    let _ = RegCloseKey(h_tk);
                }
            }
            (en, if en { "Ready".into() } else { "Disabled".into() })
        };

        let protected = is_protected_scheduled_task(prefix, &name);
        out.push(ScheduledTaskEntry {
            path: prefix.to_string(),
            name,
            enabled,
            status_text,
            protected,
        });
    }

    // Enumerate child subkeys
    let mut idx: u32 = 0;
    let mut name_buf = [0u16; 260];
    loop {
        if out.len() >= 500 {
            break;
        }
        let mut cch: u32 = name_buf.len() as u32;
        let rc = unsafe {
            RegEnumKeyExW(
                h_key,
                idx,
                name_buf.as_mut_ptr(),
                &mut cch,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
            )
        };
        if rc == ERROR_NO_MORE_ITEMS {
            break;
        }
        idx += 1;
        if rc != 0 {
            continue;
        }
        let child_name = wide_buf_to_string(&name_buf[..cch as usize]);
        if child_name.is_empty() {
            continue;
        }
        let wchild = to_wide_nul(&child_name);
        let mut h_child: isize = 0;
        if unsafe {
            RegOpenKeyExW(
                h_key,
                wchild.as_ptr(),
                0,
                KEY_READ | KEY_WOW64_64KEY,
                &mut h_child,
            )
        } == 0
        {
            let child_path = format!(r"{prefix}\{child_name}");
            walk_task_tree(h_child, &child_path, depth + 1, status_map, out);
            unsafe {
                let _ = RegCloseKey(h_child);
            }
        }
    }
}

/// Optional off-thread read of `schtasks /Query /FO CSV /NH` (System32-locked, OEM CP decoded)
/// to enrich exact Enabled/Disabled status (and provide non-elevated Windows 11 fallback).
fn read_schtasks_status_map() -> HashMap<String, (String, bool, String)> {
    let mut map = HashMap::new();
    let Ok(out) = Command::new(system32_exe("schtasks.exe"))
        .args(["/Query", "/FO", "CSV", "/NH"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    else {
        return map;
    };
    if !out.status.success() {
        return map;
    }
    let text = decode_oem_bytes(&out.stdout);
    for line in text.lines() {
        let fields = parse_csv_row(line);
        if fields.len() >= 3 {
            let path = fields[0].trim();
            let status = fields[2].trim();
            if path.starts_with('\\') {
                let st_low = status.to_ascii_lowercase();
                let enabled = !(st_low.contains("disabled")
                    || st_low.contains("откл")
                    || status.contains("Отключено"));
                let norm_status = if !enabled {
                    "Disabled".to_string()
                } else if st_low.contains("running") || status.contains("Выполняется") {
                    "Running".to_string()
                } else {
                    "Ready".to_string()
                };
                map.insert(path.to_ascii_lowercase(), (path.to_string(), enabled, norm_status));
            }
        }
    }
    map
}

fn parse_csv_row(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    let _ = chars.next();
                    cur.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                cur.push(c);
            }
        } else if c == '"' {
            in_quotes = true;
        } else if c == ',' {
            out.push(std::mem::take(&mut cur));
        } else {
            cur.push(c);
        }
    }
    out.push(cur);
    out
}

/// Enumerates Windows Scheduled Tasks from native Win32 Registry `TaskCache\Tree` + `TaskCache\Tasks`.
pub fn collect_scheduled_tasks() -> Vec<ScheduledTaskEntry> {
    let status_map = read_schtasks_status_map();
    let root_path = to_wide_nul(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree");
    let mut h_root: isize = 0;
    let _ = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            root_path.as_ptr(),
            0,
            KEY_READ | KEY_WOW64_64KEY,
            &mut h_root,
        )
    };

    let mut out = Vec::with_capacity(128);
    if h_root != 0 {
        walk_task_tree(h_root, "", 0, &status_map, &mut out);
        unsafe {
            let _ = RegCloseKey(h_root);
        }
    }

    // Fallback when running non-elevated (Windows 11 restricts TaskCache\Tree ACL to SYSTEM/Admins):
    // populate directly from the off-thread `schtasks /Query /FO CSV /NH` snapshot.
    if out.is_empty() && !status_map.is_empty() {
        for (orig_path, enabled, status_text) in status_map.values() {
            let name = orig_path.rsplit('\\').next().unwrap_or(orig_path).to_string();
            let protected = is_protected_scheduled_task(orig_path, &name);
            out.push(ScheduledTaskEntry {
                path: orig_path.clone(),
                name,
                enabled: *enabled,
                status_text: status_text.clone(),
                protected,
            });
        }
    }

    // Prioritize top-level/custom tasks first, then Microsoft tasks alphabetically
    out.sort_by(|a, b| {
        let a_ms = a.path.to_ascii_lowercase().starts_with(r"\microsoft\");
        let b_ms = b.path.to_ascii_lowercase().starts_with(r"\microsoft\");
        a_ms.cmp(&b_ms)
            .then_with(|| b.enabled.cmp(&a.enabled))
            .then_with(|| a.path.to_ascii_lowercase().cmp(&b.path.to_ascii_lowercase()))
    });
    out
}

/// Validates a Windows Task Scheduler path (`\Folder\TaskName`) before passing to `schtasks.exe`.
pub fn validate_task_path(task_path: &str) -> Result<(), String> {
    if task_path.is_empty() || task_path.len() > 260 {
        return Err("Invalid scheduled task path length".into());
    }
    if !task_path.starts_with('\\') {
        return Err("Scheduled task path must start with '\\'".into());
    }
    if task_path
        .chars()
        .any(|c| c.is_control() || matches!(c, '\0' | '"' | '\r' | '\n'))
    {
        return Err("Unsafe characters in scheduled task path".into());
    }
    Ok(())
}

/// Enables or disables a scheduled task via System32 `schtasks.exe /Change /TN <path> /ENABLE|/DISABLE`.
/// Enforces `validate_task_path`, `PROTECTED_SCHEDULED_TASKS`, elevation check, and fail-closed journal logging.
pub fn set_scheduled_task_enabled(
    task_path: &str,
    task_name: &str,
    enable: bool,
    lang: Lang,
) -> Result<String, String> {
    validate_task_path(task_path)?;
    if !enable && is_protected_scheduled_task(task_path, task_name) {
        return Err(format!(
            "{}: {task_name}",
            tr(
                lang,
                "Защищённая системная задача (отключение запрещено)",
                "Protected system task (disable blocked)",
            )
        ));
    }
    if !rustwin_vram::nt_basis::is_process_elevated() {
        return Err(tr(
            lang,
            "Нужны права администратора для изменения задач (нажмите «Админ»)",
            "Administrator privileges required to modify scheduled tasks (click Admin)",
        )
        .into());
    }

    rustwin_vram::journal::record_before_mutation(
        "task",
        if enable { "enable" } else { "disable" },
        task_path,
        "SCHTASK",
        if enable { "DISABLED" } else { "ENABLED" },
        if enable { "ENABLED" } else { "DISABLED" },
    )
    .map_err(|e| format!("journal: {e}"))?;

    let flag = if enable { "/ENABLE" } else { "/DISABLE" };
    let out = Command::new(system32_exe("schtasks.exe"))
        .args(["/Change", "/TN", task_path, flag])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("schtasks: {e}"))?;

    if out.status.success() {
        Ok(format!(
            "{task_name} → {}",
            if enable {
                tr(lang, "Включена", "Enabled")
            } else {
                tr(lang, "Отключена", "Disabled")
            }
        ))
    } else {
        let err = decode_oem_bytes(&out.stderr);
        let msg = err.lines().next().unwrap_or("access denied").trim();
        Err(format!("{task_name}: {msg}"))
    }
}

// ---------------- 4. Power Plan / Bluetooth / Network DNS (Settings Tab) ----------------

pub const GUID_POWER_BALANCED: &str = "381b4222-f694-41f0-9685-ff5bb260df2e";
pub const GUID_POWER_HIGH_PERF: &str = "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c";
pub const GUID_POWER_ULTIMATE: &str = "e9a42b02-d5df-448d-aa00-03f14749eb61";
pub const GUID_POWER_SAVER: &str = "a1841308-3541-4fab-bc81-f71556f20b4a";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PowerPlan {
    Balanced,
    HighPerformance,
    UltimatePerformance,
    PowerSaver,
    Custom,
}

impl PowerPlan {
    pub fn guid_str(self) -> Option<&'static str> {
        match self {
            Self::Balanced => Some(GUID_POWER_BALANCED),
            Self::HighPerformance => Some(GUID_POWER_HIGH_PERF),
            Self::UltimatePerformance => Some(GUID_POWER_ULTIMATE),
            Self::PowerSaver => Some(GUID_POWER_SAVER),
            Self::Custom => None,
        }
    }

    pub fn from_guid_str(s: &str) -> Self {
        let low = s.trim().trim_matches(|c| c == '{' || c == '}').to_ascii_lowercase();
        match low.as_str() {
            GUID_POWER_BALANCED => Self::Balanced,
            GUID_POWER_HIGH_PERF => Self::HighPerformance,
            GUID_POWER_ULTIMATE => Self::UltimatePerformance,
            GUID_POWER_SAVER => Self::PowerSaver,
            _ => Self::Custom,
        }
    }

    pub fn label(self, lang: Lang) -> &'static str {
        match self {
            Self::Balanced => tr(lang, "Сбалансированный", "Balanced"),
            Self::HighPerformance => tr(lang, "Высокая", "High Perf"),
            Self::UltimatePerformance => tr(lang, "Макс.", "Ultimate"),
            Self::PowerSaver => tr(lang, "Экономия", "Power Saver"),
            Self::Custom => tr(lang, "Свой", "Custom"),
        }
    }
}

/// Parses a standard hyphenated GUID (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`, with optional `{}`).
pub fn parse_power_guid(s: &str) -> Option<Guid> {
    let clean = s.trim().trim_matches(|c| c == '{' || c == '}');
    let parts: Vec<&str> = clean.split('-').collect();
    if parts.len() != 5
        || parts[0].len() != 8
        || parts[1].len() != 4
        || parts[2].len() != 4
        || parts[3].len() != 4
        || parts[4].len() != 12
    {
        return None;
    }
    let data1 = u32::from_str_radix(parts[0], 16).ok()?;
    let data2 = u16::from_str_radix(parts[1], 16).ok()?;
    let data3 = u16::from_str_radix(parts[2], 16).ok()?;
    let d4_hi = u16::from_str_radix(parts[3], 16).ok()?;
    let d4_lo = u64::from_str_radix(parts[4], 16).ok()?;
    let mut data4 = [0u8; 8];
    data4[0] = (d4_hi >> 8) as u8;
    data4[1] = (d4_hi & 0xFF) as u8;
    for i in 0..6 {
        data4[2 + i] = ((d4_lo >> ((5 - i) * 8)) & 0xFF) as u8;
    }
    Some(Guid {
        data1,
        data2,
        data3,
        data4,
    })
}

pub fn format_guid(g: &Guid) -> String {
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        g.data1,
        g.data2,
        g.data3,
        g.data4[0],
        g.data4[1],
        g.data4[2],
        g.data4[3],
        g.data4[4],
        g.data4[5],
        g.data4[6],
        g.data4[7],
    )
}

/// Extracts the first valid hyphenated GUID (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`) from a `powercfg` line.
pub fn extract_power_scheme_guid(line: &str) -> Option<String> {
    for tok in line.split_whitespace() {
        let clean = tok.trim_matches(|c: char| !c.is_ascii_hexdigit() && c != '-');
        if clean.len() == 36 && parse_power_guid(clean).is_some() {
            return Some(clean.to_ascii_lowercase());
        }
    }
    None
}

/// Searches `powercfg /L` output for an existing Ultimate Performance scheme GUID
/// (either canonical `e9a42b02-...` or a previously duplicated Ultimate Performance scheme).
pub fn find_ultimate_scheme_guid_in_list(output: &str) -> Option<String> {
    let mut named_match: Option<String> = None;
    for line in output.lines() {
        let Some(guid) = extract_power_scheme_guid(line) else {
            continue;
        };
        if guid.eq_ignore_ascii_case(GUID_POWER_ULTIMATE) {
            return Some(guid);
        }
        let low = line.to_lowercase();
        if (low.contains("ultimate performance") || low.contains("максимальная производительность"))
            && named_match.is_none()
        {
            named_match = Some(guid);
        }
    }
    named_match
}

fn is_ultimate_scheme_in_registry(guid: &str) -> bool {
    let key_path = format!(r"SYSTEM\CurrentControlSet\Control\Power\User\PowerSchemes\{guid}");
    let wkey = to_wide_nul(&key_path);
    let mut h_key: isize = 0;
    if unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            wkey.as_ptr(),
            0,
            KEY_READ | KEY_WOW64_64KEY,
            &mut h_key,
        )
    } != 0
    {
        return false;
    }
    let friendly = reg_read_string(h_key, "FriendlyName").unwrap_or_default();
    unsafe {
        let _ = RegCloseKey(h_key);
    }
    let low = friendly.to_lowercase();
    low.contains("ultimate performance") || low.contains("максимальная производительность")
}

type FnPowerGetActiveScheme = unsafe extern "system" fn(isize, *mut *mut Guid) -> u32;
type FnPowerSetActiveScheme = unsafe extern "system" fn(isize, *const Guid) -> u32;

/// Reads active Windows Power Scheme via System32-locked `powrprof.dll` (`PowerGetActiveScheme`).
pub fn read_active_power_plan() -> (PowerPlan, String) {
    let hmod = load_system32_dll("powrprof.dll");
    if hmod == 0 {
        return (PowerPlan::Balanced, GUID_POWER_BALANCED.into());
    }
    let p_get = unsafe { GetProcAddress(hmod, c"PowerGetActiveScheme".as_ptr()) };
    if p_get.is_null() {
        unsafe {
            let _ = FreeLibrary(hmod);
        }
        return (PowerPlan::Balanced, GUID_POWER_BALANCED.into());
    }
    let power_get: FnPowerGetActiveScheme = unsafe { std::mem::transmute(p_get) };
    let mut guid_ptr: *mut Guid = null_mut();
    let rc = unsafe { power_get(0, &mut guid_ptr) };
    let out = if rc == 0 && !guid_ptr.is_null() {
        let g = unsafe { *guid_ptr };
        unsafe {
            let _ = LocalFree(guid_ptr.cast::<c_void>());
        }
        let s = format_guid(&g);
        let mut plan = PowerPlan::from_guid_str(&s);
        if plan == PowerPlan::Custom && is_ultimate_scheme_in_registry(&s) {
            plan = PowerPlan::UltimatePerformance;
        }
        (plan, s)
    } else {
        (PowerPlan::Balanced, GUID_POWER_BALANCED.into())
    };
    unsafe {
        let _ = FreeLibrary(hmod);
    }
    out
}

/// Switches Windows Power Plan via System32-locked `powrprof.dll` (`PowerSetActiveScheme`)
/// with best-effort journal logging (since `PowerSetActiveScheme` can run non-elevated).
/// For `UltimatePerformance`, reuses any existing Ultimate Performance scheme before duplicating once.
pub fn set_power_plan(plan: PowerPlan, lang: Lang) -> Result<String, String> {
    let Some(base_guid_str) = plan.guid_str() else {
        return Err("Invalid power plan".into());
    };
    let mut target_guid_str = base_guid_str.to_string();

    if plan == PowerPlan::UltimatePerformance {
        // First check existing schemes via System32 `powercfg.exe /L` to avoid duplicating an existing scheme
        if let Ok(list_out) = Command::new(system32_exe("powercfg.exe"))
            .arg("/L")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            && list_out.status.success()
        {
            let text = decode_oem_bytes(&list_out.stdout);
            if let Some(existing) = find_ultimate_scheme_guid_in_list(&text) {
                target_guid_str = existing;
            }
        }
    }

    let Some(mut target_guid) = parse_power_guid(&target_guid_str) else {
        return Err("Invalid power GUID".into());
    };
    let (_, prev_guid) = read_active_power_plan();

    let hmod = load_system32_dll("powrprof.dll");
    if hmod == 0 {
        return Err("powrprof.dll unavailable".into());
    }
    let p_set = unsafe { GetProcAddress(hmod, c"PowerSetActiveScheme".as_ptr()) };
    if p_set.is_null() {
        unsafe {
            let _ = FreeLibrary(hmod);
        }
        return Err("PowerSetActiveScheme unavailable".into());
    }
    let power_set: FnPowerSetActiveScheme = unsafe { std::mem::transmute(p_set) };

    let mut rc = unsafe { power_set(0, &target_guid) };
    // If Ultimate Performance is not yet instantiated, duplicate once and activate the newly minted GUID!
    if rc != 0
        && plan == PowerPlan::UltimatePerformance
        && let Ok(dup_out) = Command::new(system32_exe("powercfg.exe"))
            .args(["-duplicatescheme", GUID_POWER_ULTIMATE])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        && dup_out.status.success()
    {
        let text = decode_oem_bytes(&dup_out.stdout);
        if let Some(minted_str) = extract_power_scheme_guid(&text)
            && let Some(minted_guid) = parse_power_guid(&minted_str)
        {
            target_guid_str = minted_str;
            target_guid = minted_guid;
            rc = unsafe { power_set(0, &target_guid) };
        }
    }
    unsafe {
        let _ = FreeLibrary(hmod);
    }

    if rc == 0 {
        let _ = rustwin_vram::journal::record_before_mutation(
            "power",
            "set_scheme",
            "ActivePowerScheme",
            "GUID",
            &prev_guid,
            &target_guid_str,
        );
        Ok(format!(
            "{}: {}",
            tr(lang, "План питания", "Power plan"),
            plan.label(lang)
        ))
    } else {
        Err(format!(
            "{} (Win32={rc})",
            tr(lang, "Не удалось переключить план питания", "Failed to switch power plan")
        ))
    }
}

#[derive(Debug, Clone)]
pub struct BluetoothDevice {
    pub name: String,
    pub connected: bool,
    pub remembered: bool,
}

type FnBtFindFirst =
    unsafe extern "system" fn(*const BluetoothDeviceSearchParams, *mut BluetoothDeviceInfoW) -> isize;
type FnBtFindNext = unsafe extern "system" fn(isize, *mut BluetoothDeviceInfoW) -> i32;
type FnBtFindClose = unsafe extern "system" fn(isize) -> i32;

/// Enumerates paired Bluetooth devices via System32-locked `BluetoothAPIs.dll` (non-blocking, no inquiry).
pub fn collect_bluetooth_devices() -> Vec<BluetoothDevice> {
    let hmod = load_system32_dll("BluetoothAPIs.dll");
    if hmod == 0 {
        return Vec::new();
    }
    let p_first = unsafe { GetProcAddress(hmod, c"BluetoothFindFirstDevice".as_ptr()) };
    let p_next = unsafe { GetProcAddress(hmod, c"BluetoothFindNextDevice".as_ptr()) };
    let p_close = unsafe { GetProcAddress(hmod, c"BluetoothFindDeviceClose".as_ptr()) };
    if p_first.is_null() || p_next.is_null() || p_close.is_null() {
        unsafe {
            let _ = FreeLibrary(hmod);
        }
        return Vec::new();
    }

    let bt_first: FnBtFindFirst = unsafe { std::mem::transmute(p_first) };
    let bt_next: FnBtFindNext = unsafe { std::mem::transmute(p_next) };
    let bt_close: FnBtFindClose = unsafe { std::mem::transmute(p_close) };

    let params = BluetoothDeviceSearchParams {
        dw_size: size_of::<BluetoothDeviceSearchParams>() as u32,
        f_return_authenticated: 1,
        f_return_remembered: 1,
        f_return_unknown: 0,
        f_return_connected: 1,
        f_issue_inquiry: 0,
        c_timeout_multiplier: 0,
        h_radio: 0,
    };
    let mut info: BluetoothDeviceInfoW = unsafe { zeroed() };
    info.dw_size = size_of::<BluetoothDeviceInfoW>() as u32;

    let mut out = Vec::new();
    let h_find = unsafe { bt_first(&params, &mut info) };
    if h_find != 0 {
        loop {
            let name = wide_buf_to_string(&info.sz_name);
            if !name.is_empty() {
                out.push(BluetoothDevice {
                    name,
                    connected: info.f_connected != 0,
                    remembered: info.f_remembered != 0,
                });
            }
            if out.len() >= 64 {
                break;
            }
            info = unsafe { zeroed() };
            info.dw_size = size_of::<BluetoothDeviceInfoW>() as u32;
            if unsafe { bt_next(h_find, &mut info) } == 0 {
                break;
            }
        }
        unsafe {
            let _ = bt_close(h_find);
        }
    }
    unsafe {
        let _ = FreeLibrary(hmod);
    }
    out.sort_by(|a, b| b.connected.cmp(&a.connected).then_with(|| a.name.cmp(&b.name)));
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsPreset {
    Dhcp,
    Cloudflare,
    Google,
}

impl DnsPreset {
    pub fn primary_ip(self) -> Option<&'static str> {
        match self {
            Self::Dhcp => None,
            Self::Cloudflare => Some("1.1.1.1"),
            Self::Google => Some("8.8.8.8"),
        }
    }

    pub fn secondary_ip(self) -> Option<&'static str> {
        match self {
            Self::Dhcp => None,
            Self::Cloudflare => Some("1.0.0.1"),
            Self::Google => Some("8.8.4.4"),
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Dhcp => "DHCP",
            Self::Cloudflare => "1.1.1.1",
            Self::Google => "8.8.8.8",
        }
    }
}

/// Validates adapter name and DNS preset before invoking `netsh`.
pub fn validate_dns_preset(adapter_name: &str, preset: DnsPreset) -> Result<(), String> {
    let trimmed = adapter_name.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err("Invalid network adapter name".into());
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || matches!(c, '"' | '&' | '|' | ';' | '<' | '>' | '`'))
    {
        return Err("Unsafe characters in network adapter name".into());
    }
    if let Some(ip) = preset.primary_ip()
        && ip.parse::<std::net::Ipv4Addr>().is_err()
    {
        return Err("Invalid primary DNS IP".into());
    }
    if let Some(ip) = preset.secondary_ip()
        && ip.parse::<std::net::Ipv4Addr>().is_err()
    {
        return Err("Invalid secondary DNS IP".into());
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct NetworkDnsInfo {
    pub adapter_name: String,
    pub dns_servers: String,
    pub is_dhcp: bool,
}

type FnGetAdaptersAddresses =
    unsafe extern "system" fn(u32, u32, *mut c_void, *mut c_void, *mut u32) -> u32;

unsafe fn sockaddr_to_ipv4(sa: &SocketAddress) -> Option<Ipv4Addr> {
    if sa.lp_sockaddr.is_null() || sa.i_sockaddr_length < 8 {
        return None;
    }
    let family = u16::from_ne_bytes([unsafe { *sa.lp_sockaddr }, unsafe { *sa.lp_sockaddr.add(1) }]);
    if family != AF_INET {
        return None;
    }
    let octets = [
        unsafe { *sa.lp_sockaddr.add(4) },
        unsafe { *sa.lp_sockaddr.add(5) },
        unsafe { *sa.lp_sockaddr.add(6) },
        unsafe { *sa.lp_sockaddr.add(7) },
    ];
    let ip = Ipv4Addr::from(octets);
    if ip.is_unspecified() {
        None
    } else {
        Some(ip)
    }
}

fn read_interface_dhcp_and_static_dns(adapter_guid: &str) -> (bool, String) {
    if adapter_guid.is_empty() {
        return (true, String::new());
    }
    let key_path = format!(r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{adapter_guid}");
    let wkey = to_wide_nul(&key_path);
    let mut h_if: isize = 0;
    if unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            wkey.as_ptr(),
            0,
            KEY_READ | KEY_WOW64_64KEY,
            &mut h_if,
        )
    } != 0
    {
        return (true, String::new());
    }
    let static_dns = reg_read_string(h_if, "NameServer")
        .unwrap_or_default()
        .trim()
        .to_string();
    let enable_dhcp = reg_read_dword(h_if, "EnableDHCP").unwrap_or(1) != 0;
    unsafe {
        let _ = RegCloseKey(h_if);
    }
    (static_dns.is_empty() && enable_dhcp, static_dns)
}

/// Reads active UP network adapter name and live DNS servers via System32-locked `iphlpapi.dll`
/// (`GetAdaptersAddresses`), filtering strictly `OperStatus == IfOperStatusUp` and preferring
/// physical non-virtual adapters with an IPv4 gateway.
pub fn read_active_network_dns() -> NetworkDnsInfo {
    let hmod = load_system32_dll("iphlpapi.dll");
    if hmod == 0 {
        return NetworkDnsInfo {
            adapter_name: String::new(),
            dns_servers: "—".into(),
            is_dhcp: true,
        };
    }
    let p_get = unsafe { GetProcAddress(hmod, c"GetAdaptersAddresses".as_ptr()) };
    if p_get.is_null() {
        unsafe {
            let _ = FreeLibrary(hmod);
        }
        return NetworkDnsInfo {
            adapter_name: String::new(),
            dns_servers: "—".into(),
            is_dhcp: true,
        };
    }
    let get_adapters: FnGetAdaptersAddresses = unsafe { std::mem::transmute(p_get) };

    let mut buf_len: u32 = 32_768;
    let mut buf = vec![0u64; (buf_len as usize).div_ceil(8)];
    let mut rc = unsafe {
        get_adapters(
            AF_UNSPEC,
            GAA_FLAG_INCLUDE_GATEWAYS,
            null_mut(),
            buf.as_mut_ptr().cast::<c_void>(),
            &mut buf_len,
        )
    };
    if rc == ERROR_BUFFER_OVERFLOW && buf_len > 0 && buf_len <= 4 * 1024 * 1024 {
        buf.resize((buf_len as usize).div_ceil(8), 0);
        rc = unsafe {
            get_adapters(
                AF_UNSPEC,
                GAA_FLAG_INCLUDE_GATEWAYS,
                null_mut(),
                buf.as_mut_ptr().cast::<c_void>(),
                &mut buf_len,
            )
        };
    }

    let mut best: Option<(i32, NetworkDnsInfo)> = None;
    if rc == 0 && !buf.is_empty() {
        let mut cur = buf.as_ptr().cast::<IpAdapterAddressesLh>();
        let mut guard = 0usize;
        while !cur.is_null() && guard < 256 {
            guard += 1;
            let a = unsafe { &*cur };
            cur = a.next;

            // Strictly require OperStatus == IfOperStatusUp and non-loopback
            if a.oper_status != IF_OPER_STATUS_UP || a.if_type == IF_TYPE_SOFTWARE_LOOPBACK {
                continue;
            }
            let friendly = unsafe { wide_ptr_to_string(a.friendly_name) };
            if friendly.is_empty() {
                continue;
            }
            let desc = unsafe { wide_ptr_to_string(a.description) };
            let adapter_guid = unsafe { ascii_ptr_to_string(a.adapter_name) };

            // Check IPv4 default gateway
            let mut has_ipv4_gw = false;
            let mut gw = a.first_gateway_address;
            let mut gw_guard = 0usize;
            while !gw.is_null() && gw_guard < 16 {
                gw_guard += 1;
                let g = unsafe { &*gw };
                if unsafe { sockaddr_to_ipv4(&g.address) }.is_some() {
                    has_ipv4_gw = true;
                    break;
                }
                gw = g.next;
            }

            // Collect live IPv4 DNS servers from FirstDnsServerAddress
            let mut dns_ips: Vec<String> = Vec::new();
            let mut dns = a.first_dns_server_address;
            let mut dns_guard = 0usize;
            while !dns.is_null() && dns_guard < 16 && dns_ips.len() < 2 {
                dns_guard += 1;
                let d = unsafe { &*dns };
                if let Some(ip) = unsafe { sockaddr_to_ipv4(&d.address) } {
                    let s = ip.to_string();
                    if !dns_ips.contains(&s) {
                        dns_ips.push(s);
                    }
                }
                dns = d.next;
            }

            let (is_dhcp, static_dns) = read_interface_dhcp_and_static_dns(&adapter_guid);
            let dns_servers = if !dns_ips.is_empty() {
                dns_ips.join(", ")
            } else if !static_dns.is_empty() {
                static_dns
                    .split([',', ' '])
                    .filter(|s| !s.is_empty())
                    .take(2)
                    .collect::<Vec<_>>()
                    .join(", ")
            } else {
                "DHCP".into()
            };

            let combined = format!("{friendly} {desc}").to_ascii_lowercase();
            let mut score: i32 = 0;
            if has_ipv4_gw {
                score += 12;
            }
            if !a.first_unicast_address.is_null() {
                score += 4;
            }
            if !dns_ips.is_empty() {
                score += 4;
            }
            if a.if_type == IF_TYPE_ETHERNET_CSMACD || a.if_type == IF_TYPE_IEEE80211 {
                score += 4;
            }
            if combined.contains("vethernet")
                || combined.contains("wsl")
                || combined.contains("docker")
                || combined.contains("hyper-v")
                || combined.contains("virtual")
                || combined.contains("tailscale")
                || combined.contains("wireguard")
                || combined.contains("wintun")
                || combined.contains("loopback")
            {
                score -= 10;
            }

            let info = NetworkDnsInfo {
                adapter_name: friendly,
                dns_servers,
                is_dhcp,
            };
            if best.as_ref().is_none_or(|(s, _)| score > *s) {
                best = Some((score, info));
            }
        }
    }

    unsafe {
        let _ = FreeLibrary(hmod);
    }

    best.map(|(_, info)| info).unwrap_or(NetworkDnsInfo {
        adapter_name: String::new(),
        dns_servers: "—".into(),
        is_dhcp: true,
    })
}

fn extract_netsh_detail(out: &std::process::Output) -> String {
    let stderr = decode_oem_bytes(&out.stderr);
    let stdout = decode_oem_bytes(&out.stdout);
    stderr
        .lines()
        .chain(stdout.lines())
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("netsh failed")
        .to_string()
}

fn finalize_static_ipv4_dns_results(
    adapter_name: &str,
    pri: &str,
    sec: &str,
    primary_ok: bool,
    primary_detail: &str,
    secondary_ok: bool,
    secondary_detail: &str,
) -> Result<String, String> {
    if !primary_ok {
        return Err(format!("IPv4 DNS: {primary_detail}"));
    }
    if !secondary_ok {
        return Err(format!(
            "IPv4 DNS ({adapter_name}): primary {pri} set, but secondary {sec} failed: {secondary_detail}"
        ));
    }
    Ok(format!("IPv4 DNS ({adapter_name}) → {pri}, {sec}"))
}

/// Applies a 1-click IPv4 DNS preset (`DHCP`, `1.1.1.1`, `8.8.8.8`) via elevated `rustwind` IPC
/// (at Medium IL) or System32 `netsh.exe` (`CREATE_NO_WINDOW`) when running elevated.
/// Enforces `validate_dns_preset`, elevation/IPC cascade, secondary DNS verification, and fail-closed journal logging.
pub fn apply_dns_preset(adapter_name: &str, preset: DnsPreset, lang: Lang) -> Result<String, String> {
    validate_dns_preset(adapter_name, preset)?;
    if !rustwin_vram::nt_basis::is_process_elevated() {
        let preset_key = match preset {
            DnsPreset::Dhcp => "dhcp",
            DnsPreset::Cloudflare => "cloudflare",
            DnsPreset::Google => "google",
        };
        let req = format!(
            "{{\"cmd\":\"sys.set_dns\",\"adapter\":\"{}\",\"preset\":\"{}\"}}",
            rustwin_vram::json_escape(adapter_name),
            preset_key,
        );
        match rustwin_vram::ipc::send_request_to_checked(
            rustwin_vram::ipc::OS_PIPE_NAME,
            &req,
            2000,
            8000,
        ) {
            Ok(reply) => {
                if rustwin_vram::ipc::ipc_get_bool(&reply, "ok") == Some(true) {
                    return Ok(
                        rustwin_vram::ipc::ipc_get_str(&reply, "message").unwrap_or_else(|| {
                            format!("IPv4 DNS ({adapter_name}) → {}", preset.label())
                        }),
                    );
                }
                if let Some(err) = rustwin_vram::ipc::ipc_get_str(&reply, "error") {
                    let low = err.to_ascii_lowercase();
                    if !low.contains("admin")
                        && !low.contains("elevat")
                        && !low.contains("unknown ipc cmd")
                        && !low.contains("unauthorized_caller")
                        && !low.contains("run_in_caller")
                    {
                        return Err(format!("IPv4 DNS: {err}"));
                    }
                }
            }
            Err(rustwin_vram::ipc::PipeClientError::AfterWrite(_)) => {
                return Err(tr(
                    lang,
                    "IPv4 DNS: запрос отправлен в Supervisor (ожидание ответа истекло — обновите статус)",
                    "IPv4 DNS: request sent to Supervisor (reply timed out — refresh to verify)",
                )
                .into());
            }
            Err(rustwin_vram::ipc::PipeClientError::Offline(_)) => {}
        }
        return Err(tr(
            lang,
            "Нужны права администратора для смены IPv4 DNS (Supervisor не запущен с правами Админа — нажмите «Админ»)",
            "Administrator privileges required to change IPv4 DNS (Supervisor offline/non-elevated — click Admin)",
        )
        .into());
    }

    let cur = read_active_network_dns();
    rustwin_vram::journal::record_before_mutation(
        "network",
        "set_dns",
        adapter_name,
        "IPv4 DNS",
        &cur.dns_servers,
        preset.label(),
    )
    .map_err(|e| format!("journal: {e}"))?;

    let netsh = system32_exe("netsh.exe");
    let name_arg = format!("name={adapter_name}");
    match preset {
        DnsPreset::Dhcp => {
            let out = Command::new(&netsh)
                .args(["interface", "ip", "set", "dns", &name_arg, "source=dhcp"])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .map_err(|e| format!("netsh: {e}"))?;
            if out.status.success() {
                Ok(format!("IPv4 DNS ({adapter_name}) → {}", preset.label()))
            } else {
                Err(format!("IPv4 DNS: {}", extract_netsh_detail(&out)))
            }
        }
        DnsPreset::Cloudflare | DnsPreset::Google => {
            let pri = preset.primary_ip().unwrap_or("1.1.1.1");
            let sec = preset.secondary_ip().unwrap_or("1.0.0.1");
            let o1 = Command::new(&netsh)
                .args(["interface", "ip", "set", "dns", &name_arg, "static", pri, "primary"])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .map_err(|e| format!("netsh: {e}"))?;
            if !o1.status.success() {
                let d1 = extract_netsh_detail(&o1);
                return finalize_static_ipv4_dns_results(
                    adapter_name,
                    pri,
                    sec,
                    false,
                    &d1,
                    false,
                    "",
                );
            }
            let o2 = Command::new(&netsh)
                .args(["interface", "ip", "add", "dns", &name_arg, sec, "index=2"])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .map_err(|e| format!("netsh secondary: {e}"))?;
            let d2 = if o2.status.success() {
                String::new()
            } else {
                extract_netsh_detail(&o2)
            };
            finalize_static_ipv4_dns_results(
                adapter_name,
                pri,
                sec,
                true,
                "",
                o2.status.success(),
                &d2,
            )
        }
    }
}

/// Aggregated snapshot for the Settings tab Power / Bluetooth / DNS control card.
#[derive(Debug, Clone)]
pub struct HardwareControlsSnapshot {
    pub power_plan: PowerPlan,
    pub bluetooth: Vec<BluetoothDevice>,
    pub network: NetworkDnsInfo,
    pub loaded: bool,
}

impl Default for HardwareControlsSnapshot {
    fn default() -> Self {
        Self {
            power_plan: PowerPlan::Balanced,
            bluetooth: Vec::new(),
            network: NetworkDnsInfo {
                adapter_name: String::new(),
                dns_servers: "—".into(),
                is_dhcp: true,
            },
            loaded: false,
        }
    }
}

pub fn collect_hardware_controls() -> HardwareControlsSnapshot {
    let (power_plan, _) = read_active_power_plan();
    let bluetooth = collect_bluetooth_devices();
    let network = read_active_network_dns();
    HardwareControlsSnapshot {
        power_plan,
        bluetooth,
        network,
        loaded: true,
    }
}

// ---------------- Unit Tests ----------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protected_core_services_denylist_matches_case_insensitively() {
        assert!(is_protected_core_service("RpcSs"));
        assert!(is_protected_core_service("rpcss"));
        assert!(is_protected_core_service("NVDisplay.ContainerLocalSystem"));
        assert!(is_protected_core_service("Audiosrv"));
        assert!(is_protected_core_service("WpnService"));
        assert!(is_protected_core_service("StateRepository"));
        assert!(is_protected_core_service("TextInputManagementService"));
        assert!(is_protected_core_service("Dhcp"));
        assert!(is_protected_core_service("Dnscache"));
        assert!(is_protected_core_service("nsi"));
        assert!(is_protected_core_service("BrokerInfrastructure"));
        assert!(is_protected_core_service("ProfSvc"));
        assert!(!is_protected_core_service("Spooler"));
        assert!(!is_protected_core_service("DiagTrack"));
    }

    #[test]
    fn task_path_validator_and_system32_exe_work() {
        assert!(validate_task_path(r"\Microsoft\Windows\Defrag\ScheduledDefrag").is_ok());
        assert!(validate_task_path(r"\MyCustomTask").is_ok());
        assert!(validate_task_path("").is_err());
        assert!(validate_task_path("NoLeadingSlash").is_err());
        assert!(validate_task_path("\\Bad\"Quote").is_err());
        assert!(validate_task_path("\\Bad\nNewline").is_err());

        let p = system32_exe("netsh.exe");
        assert!(p.to_string_lossy().to_ascii_lowercase().contains("system32"));
        assert!(p.is_file());
    }

    #[test]
    fn powercfg_guid_extraction_handles_en_and_ru_outputs() {
        let dup_en = "Power Scheme GUID: 7b123456-aaaa-bbbb-cccc-112233445566  (Ultimate Performance)";
        assert_eq!(
            extract_power_scheme_guid(dup_en).as_deref(),
            Some("7b123456-aaaa-bbbb-cccc-112233445566")
        );

        let list_ru = "\
Существующие схемы управления питанием (* активна)\r\n\
GUID схемы питания: 381b4222-f694-41f0-9685-ff5bb260df2e  (Сбалансированная) *\r\n\
GUID схемы питания: 99aabbcc-1122-3344-5566-778899aabbcc  (Максимальная производительность)\r\n";
        assert_eq!(
            find_ultimate_scheme_guid_in_list(list_ru).as_deref(),
            Some("99aabbcc-1122-3344-5566-778899aabbcc")
        );

        // Non-ASCII ISO timestamp guard must never panic on multi-byte UTF-8 slicing
        assert_eq!(format_iso_time("2026-12-19T16:45:12.123Z"), "2026-12-19 16:45:12");
        assert_eq!(format_iso_time("дата-время-пример-длинная"), "дата-время-пример-длинная");
    }

    #[test]
    fn protected_scheduled_tasks_denylist_blocks_core_tasks() {
        assert!(is_protected_scheduled_task(
            r"\RustWin OS Core Supervisor",
            "RustWin OS Core Supervisor"
        ));
        assert!(is_protected_scheduled_task(
            r"\Microsoft\Windows\Defrag\ScheduledDefrag",
            "ScheduledDefrag"
        ));
        assert!(is_protected_scheduled_task(
            r"\Microsoft\Windows\TextServicesFramework\MsCtfMonitor",
            "MsCtfMonitor"
        ));
        assert!(!is_protected_scheduled_task(
            r"\Microsoft\Windows\Customer Experience Improvement Program\Consolidator",
            "Consolidator"
        ));
    }

    #[test]
    fn event_xml_parser_extracts_id_provider_time_and_data() {
        let sample = r#"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
            <System>
                <Provider Name='Application Error' Guid='{a0e9b465-b939-57d7-b27d-95d8e925ff57}'/>
                <EventID>1000</EventID>
                <Level>2</Level>
                <TimeCreated SystemTime='2026-12-19T16:45:12.9876543Z'/>
                <Channel>Application</Channel>
            </System>
            <EventData>
                <Data Name='AppName'>sample_app.exe</Data>
                <Data Name='ExceptionCode'>0xc0000005</Data>
            </EventData>
        </Event>"#;

        let ev = parse_event_xml(sample, "Application").expect("must parse event xml");
        assert_eq!(ev.event_id, 1000);
        assert_eq!(ev.level, 2);
        assert_eq!(ev.provider, "Application Error");
        assert_eq!(ev.channel, "Application");
        assert_eq!(ev.time_created, "2026-12-19 16:45:12");
        assert!(ev.summary.contains("sample_app.exe"));
        assert!(ev.summary.contains("0xc0000005"));
    }

    #[test]
    fn dns_preset_validator_accepts_safe_and_rejects_injection() {
        assert!(validate_dns_preset("Ethernet", DnsPreset::Cloudflare).is_ok());
        assert!(validate_dns_preset("Wi-Fi", DnsPreset::Google).is_ok());
        assert!(validate_dns_preset("Ethernet 2", DnsPreset::Dhcp).is_ok());
        assert!(validate_dns_preset("", DnsPreset::Dhcp).is_err());
        assert!(validate_dns_preset("Ethernet\" & calc.exe", DnsPreset::Cloudflare).is_err());
        assert!(validate_dns_preset("Eth;rm", DnsPreset::Google).is_err());

        // Static IPv4 DNS must surface secondary failure instead of silently returning Ok
        let ok = finalize_static_ipv4_dns_results(
            "Ethernet",
            "1.1.1.1",
            "1.0.0.1",
            true,
            "",
            true,
            "",
        )
        .expect("both primary and secondary ok");
        assert!(ok.starts_with("IPv4 DNS"), "expected explicit IPv4 DNS label, got: {ok}");
        assert!(ok.contains("1.1.1.1") && ok.contains("1.0.0.1"));

        let sec_err = finalize_static_ipv4_dns_results(
            "Ethernet",
            "1.1.1.1",
            "1.0.0.1",
            true,
            "",
            false,
            "Access is denied.",
        )
        .expect_err("secondary failure must return Err");
        assert!(sec_err.contains("IPv4 DNS"));
        assert!(sec_err.contains("secondary 1.0.0.1"));
        assert!(sec_err.contains("Access is denied."));

        let pri_err = finalize_static_ipv4_dns_results(
            "Ethernet",
            "8.8.8.8",
            "8.8.4.4",
            false,
            "Element not found.",
            false,
            "",
        )
        .expect_err("primary failure must return Err");
        assert!(pri_err.contains("IPv4 DNS"));
        assert!(pri_err.contains("Element not found."));
    }

    #[test]
    fn power_guid_parser_roundtrips_standard_schemes() {
        for raw in [
            GUID_POWER_BALANCED,
            GUID_POWER_HIGH_PERF,
            GUID_POWER_ULTIMATE,
            GUID_POWER_SAVER,
        ] {
            let g = parse_power_guid(raw).expect("valid power guid");
            assert_eq!(format_guid(&g), raw);
        }
        assert!(parse_power_guid("not-a-guid").is_none());
        assert_eq!(
            PowerPlan::from_guid_str(GUID_POWER_ULTIMATE),
            PowerPlan::UltimatePerformance
        );
    }

    #[test]
    fn bluetooth_struct_size_matches_win32_x64_abi() {
        #[cfg(target_pointer_width = "64")]
        assert_eq!(size_of::<BluetoothDeviceInfoW>(), 560);
    }

    #[test]
    fn live_non_crashing_read_smoke_for_services_events_tasks_and_hw() {
        let services = collect_services();
        assert!(!services.is_empty(), "SCM should return at least 1 Win32 service");
        assert!(
            services.iter().any(|s| s.protected),
            "at least one protected core service should be present"
        );

        let _events = collect_crash_events();
        let tasks = collect_scheduled_tasks();
        assert!(!tasks.is_empty(), "TaskCache registry should return scheduled tasks");

        let hw = collect_hardware_controls();
        assert!(hw.loaded);
        assert!(
            !hw.network.adapter_name.is_empty(),
            "expected at least one UP network adapter"
        );
        eprintln!(
            "[smoke] active_adapter='{}' dns='{}' dhcp={}",
            hw.network.adapter_name, hw.network.dns_servers, hw.network.is_dhcp
        );
    }
}
