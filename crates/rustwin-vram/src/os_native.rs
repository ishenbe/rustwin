//! Native Windows OS Subsystems (`os_native.rs`) — Pure-Rust Win32 implementations closing the
//! daily OS-parity gaps that previously forced users back to `explorer.exe` / `SystemSettings.exe`:
//!
//! 1. **Power Management** (`Lock`, `Sleep`, `Hibernate`, `SignOut`, `Reboot`, `Shutdown`)
//!    with `SE_SHUTDOWN_NAME` token privilege elevation and mandatory `vdesk::restore_all_desktop_windows()`
//!    before session termination.
//! 2. **Native Wi-Fi (`wlanapi.dll`, dynamically loaded)** — list available SSIDs with signal % &
//!    security, trigger scan, connect to saved profiles, disconnect (zero crashes on Ethernet-only PCs).
//! 3. **Safe USB Eject** (`GetDriveTypeW` + `FSCTL_LOCK_VOLUME` / `FSCTL_DISMOUNT_VOLUME` /
//!    `IOCTL_STORAGE_EJECT_MEDIA`) — native "Safely Remove Hardware" without `explorer.exe`.
//! 4. **Native Installed Apps Registry** (`advapi32.dll` over all 3 Uninstall hives) + safe `winget`
//!    search/install/uninstall.
//! 5. **Multi-Monitor Night Light** (`EnumDisplayDevicesW` + `CreateDCW`) applying Win32-ICM-valid
//!    gamma ramps across EVERY attached display instead of only the primary screen (`GetDC(0)`).

use std::collections::HashSet;
use std::ffi::{OsStr, c_void};
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::path::PathBuf;
use std::ptr::{null, null_mut};

use crate::{json_escape, vdesk};

fn to_wide_nul(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

fn wide_slice_to_string(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

// ============================================================================
// 1. NATIVE POWER MANAGEMENT (Lock / Sleep / Hibernate / SignOut / Reboot / Shutdown)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PowerAction {
    Lock,
    Sleep,
    Hibernate,
    SignOut,
    Reboot,
    Shutdown,
}

impl PowerAction {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "lock" | "блок" | "блокировка" => Some(Self::Lock),
            "sleep" | "suspend" | "сон" => Some(Self::Sleep),
            "hibernate" | "гибернация" => Some(Self::Hibernate),
            "signout" | "logoff" | "logout" | "выход" => Some(Self::SignOut),
            "reboot" | "restart" | "перезагрузка" => Some(Self::Reboot),
            "shutdown" | "poweroff" | "выключение" | "выкл" => Some(Self::Shutdown),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Lock => "lock",
            Self::Sleep => "sleep",
            Self::Hibernate => "hibernate",
            Self::SignOut => "signout",
            Self::Reboot => "reboot",
            Self::Shutdown => "shutdown",
        }
    }
}

const EWX_LOGOFF: u32 = 0x0000_0000;
const EWX_REBOOT: u32 = 0x0000_0002;
const EWX_POWEROFF: u32 = 0x0000_0008;
const EWX_FORCEIFHUNG: u32 = 0x0000_0010;
const SHTDN_REASON_MAJOR_OTHER: u32 = 0x0000_0000;
const TOKEN_ADJUST_PRIVILEGES: u32 = 0x0020;
const TOKEN_QUERY: u32 = 0x0008;
const SE_PRIVILEGE_ENABLED: u32 = 0x0000_0002;

#[repr(C)]
#[derive(Clone, Copy)]
struct Luid {
    low_part: u32,
    high_part: i32,
}

#[repr(C)]
struct TokenPrivileges {
    privilege_count: u32,
    luid: Luid,
    attributes: u32,
}

#[link(name = "user32")]
unsafe extern "system" {
    fn LockWorkStation() -> i32;
    fn ExitWindowsEx(uFlags: u32, dwReason: u32) -> i32;
    fn EnumDisplayDevicesW(
        lpDevice: *const u16,
        iDevNum: u32,
        lpDisplayDevice: *mut DisplayDeviceW,
        dwFlags: u32,
    ) -> i32;
    fn EnumDisplayMonitors(
        hdc: isize,
        lprcClip: *const OsRect,
        lpfnEnum: unsafe extern "system" fn(isize, isize, *const OsRect, isize) -> i32,
        dwData: isize,
    ) -> i32;
    fn GetMonitorInfoW(hMonitor: isize, lpmi: *mut OsMonitorInfo) -> i32;
    fn SystemParametersInfoW(uiAction: u32, uiParam: u32, pvParam: *mut c_void, fWinIni: u32) -> i32;
    fn FindWindowExW(
        hWndParent: isize,
        hWndChildAfter: isize,
        lpszClass: *const u16,
        lpszWindow: *const u16,
    ) -> isize;
    fn IsWindowVisible(hWnd: isize) -> i32;
    fn GetWindowRect(hWnd: isize, lpRect: *mut OsRect) -> i32;
    fn GetDisplayConfigBufferSizes(
        flags: u32,
        numPathArrayElements: *mut u32,
        numModeInfoArrayElements: *mut u32,
    ) -> i32;
    fn QueryDisplayConfig(
        flags: u32,
        numPathArrayElements: *mut u32,
        pathArray: *mut DisplayConfigPathInfo,
        numModeInfoArrayElements: *mut u32,
        modeInfoArray: *mut DisplayConfigModeInfo,
        currentTopologyId: *mut u32,
    ) -> i32;
    fn DisplayConfigGetDeviceInfo(requestPacket: *mut DisplayConfigDeviceInfoHeader) -> i32;
    fn GetKeyboardLayoutList(nBuff: i32, lpList: *mut isize) -> i32;
}

#[repr(C)]
#[derive(Clone, Copy)]
struct OsRect {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
}

#[repr(C)]
struct OsMonitorInfo {
    cb_size: u32,
    rc_monitor: OsRect,
    rc_work: OsRect,
    dw_flags: u32,
}

#[link(name = "powrprof")]
unsafe extern "system" {
    fn SetSuspendState(bHibernate: u8, bForce: u8, bWakeupEventsDisabled: u8) -> u8;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn OpenProcessToken(ProcessHandle: isize, DesiredAccess: u32, TokenHandle: *mut isize) -> i32;
    fn LookupPrivilegeValueW(
        lpSystemName: *const u16,
        lpName: *const u16,
        lpLuid: *mut Luid,
    ) -> i32;
    fn AdjustTokenPrivileges(
        TokenHandle: isize,
        DisableAllPrivileges: i32,
        NewState: *const TokenPrivileges,
        BufferLength: u32,
        PreviousState: *mut c_void,
        ReturnLength: *mut u32,
    ) -> i32;
    fn RegOpenKeyExW(
        hKey: isize,
        lpSubKey: *const u16,
        ulOptions: u32,
        samDesired: u32,
        phkResult: *mut isize,
    ) -> u32;
    fn RegEnumKeyExW(
        hKey: isize,
        dwIndex: u32,
        lpName: *mut u16,
        lpcchName: *mut u32,
        lpReserved: *mut u32,
        lpClass: *mut u16,
        lpcchClass: *mut u32,
        lpftLastWriteTime: *mut u64,
    ) -> u32;
    fn RegQueryValueExW(
        hKey: isize,
        lpValueName: *const u16,
        lpReserved: *mut u32,
        lpType: *mut u32,
        lpData: *mut u8,
        lpcbData: *mut u32,
    ) -> u32;
    fn RegCloseKey(hKey: isize) -> u32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentProcess() -> isize;
    fn CloseHandle(hObject: isize) -> i32;
    fn LoadLibraryExW(lpLibFileName: *const u16, hFile: isize, dwFlags: u32) -> isize;
    fn FreeLibrary(hLibModule: isize) -> i32;
    fn GetProcAddress(hModule: isize, lpProcName: *const u8) -> *const c_void;
    fn GetLogicalDrives() -> u32;
    fn GetDriveTypeW(lpRootPathName: *const u16) -> u32;
    fn GetVolumeInformationW(
        lpRootPathName: *const u16,
        lpVolumeNameBuffer: *mut u16,
        nVolumeNameSize: u32,
        lpVolumeSerialNumber: *mut u32,
        lpMaximumComponentLength: *mut u32,
        lpFileSystemFlags: *mut u32,
        lpFileSystemNameBuffer: *mut u16,
        nFileSystemNameSize: u32,
    ) -> i32;
    fn GetDiskFreeSpaceExW(
        lpDirectoryName: *const u16,
        lpFreeBytesAvailableToCaller: *mut u64,
        lpTotalNumberOfBytes: *mut u64,
        lpTotalNumberOfFreeBytes: *mut u64,
    ) -> i32;
    fn CreateFileW(
        lpFileName: *const u16,
        dwDesiredAccess: u32,
        dwShareMode: u32,
        lpSecurityAttributes: *const c_void,
        dwCreationDisposition: u32,
        dwFlagsAndAttributes: u32,
        hTemplateFile: isize,
    ) -> isize;
    fn DeviceIoControl(
        hDevice: isize,
        dwIoControlCode: u32,
        lpInBuffer: *const c_void,
        nInBufferSize: u32,
        lpOutBuffer: *mut c_void,
        nOutBufferSize: u32,
        lpBytesReturned: *mut u32,
        lpOverlapped: *mut c_void,
    ) -> i32;
    fn GetLastError() -> u32;
    fn GetSystemDirectoryW(lpBuffer: *mut u16, uSize: u32) -> u32;
    fn GetSystemPowerStatus(lpSystemPowerStatus: *mut SystemPowerStatusOs) -> i32;
}

#[repr(C)]
#[derive(Default)]
struct SystemPowerStatusOs {
    ac_line_status: u8,
    battery_flag: u8,
    battery_life_percent: u8,
    system_status_flag: u8,
    battery_life_time: u32,
    battery_full_life_time: u32,
}

pub(crate) fn enable_process_privilege(name: &str) -> Result<(), String> {
    unsafe {
        let mut token: isize = 0;
        if OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        ) == 0
        {
            return Err("OpenProcessToken failed".into());
        }
        let priv_name = to_wide_nul(name);
        let mut luid = Luid {
            low_part: 0,
            high_part: 0,
        };
        let ok_lookup = LookupPrivilegeValueW(null(), priv_name.as_ptr(), &mut luid) != 0;
        if !ok_lookup {
            let _ = CloseHandle(token);
            return Err(format!("LookupPrivilegeValueW({name}) failed"));
        }
        let tp = TokenPrivileges {
            privilege_count: 1,
            luid,
            attributes: SE_PRIVILEGE_ENABLED,
        };
        let ok_adj = AdjustTokenPrivileges(token, 0, &tp, 0, null_mut(), null_mut()) != 0;
        let err = GetLastError();
        let _ = CloseHandle(token);
        if !ok_adj || err == 1300 {
            return Err(format!("{name} not granted"));
        }
        Ok(())
    }
}

fn enable_shutdown_privilege() -> Result<(), String> {
    enable_process_privilege("SeShutdownPrivilege")
}

fn fallback_shutdown_exe(args: &[&str]) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let mut buf = [0u16; 512];
    let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    let sys32 = if len > 0 && len < buf.len() {
        PathBuf::from(String::from_utf16_lossy(&buf[..len]))
    } else {
        let sysroot = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        PathBuf::from(sysroot).join("System32")
    };
    let exe = sys32.join("shutdown.exe");
    let out = std::process::Command::new(&exe)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("shutdown.exe spawn failed: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "shutdown.exe exited with {:?}",
            out.status.code()
        ))
    }
}

fn power_shutdown_fallback_args(action: PowerAction) -> Option<&'static [&'static str]> {
    match action {
        // NEVER pass `/f` silently so responsive apps with unsaved work get normal shutdown prompts.
        PowerAction::Reboot => Some(&["/r", "/t", "0"]),
        PowerAction::Shutdown => Some(&["/s", "/t", "0"]),
        _ => None,
    }
}

/// Executes a native Windows power action. Always restores hidden `vdesk` windows BEFORE
/// SignOut / Reboot / Shutdown so user applications save cleanly.
pub fn execute_power_action(action: PowerAction) -> Result<String, String> {
    match action {
        PowerAction::Lock => {
            if unsafe { LockWorkStation() } != 0 {
                Ok("Рабочая станция заблокирована".into())
            } else {
                Err("LockWorkStation failed".into())
            }
        }
        PowerAction::Sleep => {
            if unsafe { SetSuspendState(0, 0, 0) } != 0 {
                Ok("ПК переведён в спящий режим".into())
            } else {
                Err("SetSuspendState(Sleep) failed".into())
            }
        }
        PowerAction::Hibernate => {
            if unsafe { SetSuspendState(1, 0, 0) } != 0 {
                Ok("ПК переведён в гибернацию".into())
            } else {
                Err("SetSuspendState(Hibernate) failed (проверьте powercfg /a)".into())
            }
        }
        PowerAction::SignOut => {
            let _ = vdesk::restore_all_desktop_windows();
            if unsafe { ExitWindowsEx(EWX_LOGOFF | EWX_FORCEIFHUNG, SHTDN_REASON_MAJOR_OTHER) } != 0
            {
                Ok("Выполняется выход из сеанса Windows".into())
            } else {
                Err("ExitWindowsEx(LOGOFF) failed".into())
            }
        }
        PowerAction::Reboot => {
            let _ = vdesk::restore_all_desktop_windows();
            let priv_res = enable_shutdown_privilege();
            if priv_res.is_ok()
                && unsafe { ExitWindowsEx(EWX_REBOOT | EWX_FORCEIFHUNG, SHTDN_REASON_MAJOR_OTHER) }
                    != 0
            {
                Ok("Выполняется перезагрузка ПК".into())
            } else if power_shutdown_fallback_args(PowerAction::Reboot)
                .is_some_and(|args| fallback_shutdown_exe(args).is_ok())
            {
                Ok("Выполняется перезагрузка ПК (shutdown.exe)".into())
            } else {
                Err(match priv_res {
                    Err(e) => format!("{e}; shutdown.exe /r fallback failed"),
                    Ok(()) => "ExitWindowsEx(REBOOT) and shutdown.exe /r fallback failed".into(),
                })
            }
        }
        PowerAction::Shutdown => {
            let _ = vdesk::restore_all_desktop_windows();
            let priv_res = enable_shutdown_privilege();
            if priv_res.is_ok()
                && unsafe { ExitWindowsEx(EWX_POWEROFF | EWX_FORCEIFHUNG, SHTDN_REASON_MAJOR_OTHER) }
                    != 0
            {
                Ok("Выполняется завершение работы ПК".into())
            } else if power_shutdown_fallback_args(PowerAction::Shutdown)
                .is_some_and(|args| fallback_shutdown_exe(args).is_ok())
            {
                Ok("Выполняется завершение работы ПК (shutdown.exe)".into())
            } else {
                Err(match priv_res {
                    Err(e) => format!("{e}; shutdown.exe /s fallback failed"),
                    Ok(()) => "ExitWindowsEx(POWEROFF) and shutdown.exe /s fallback failed".into(),
                })
            }
        }
    }
}

// ============================================================================
// 2. NATIVE WI-FI MANAGEMENT (dynamic wlanapi.dll — 0 deps, safe on Ethernet-only PCs)
// ============================================================================

#[derive(Debug, Clone)]
pub struct WifiNetwork {
    pub ssid: String,
    pub profile_name: String,
    pub signal_pct: u32,
    pub connected: bool,
    pub secured: bool,
    pub interface_desc: String,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Dot11Ssid {
    u_ssid_length: u32,
    uc_ssid: [u8; 32],
}

#[repr(C)]
struct WlanInterfaceInfo {
    interface_guid: [u8; 16],
    str_interface_description: [u16; 256],
    is_state: u32,
}

#[repr(C)]
struct WlanInterfaceInfoListHeader {
    dw_number_of_items: u32,
    dw_index: u32,
}

#[repr(C)]
struct WlanAvailableNetwork {
    str_profile_name: [u16; 256],
    dot11_ssid: Dot11Ssid,
    dot11_bss_type: u32,
    u_number_of_bssids: u32,
    b_network_connectable: i32,
    wlan_not_connectable_reason: u32,
    u_number_of_phy_types: u32,
    dot11_phy_types: [u32; 8],
    b_more_phy_types: i32,
    wlan_signal_quality: u32,
    b_security_enabled: i32,
    dot11_default_auth_algorithm: u32,
    dot11_default_cipher_algorithm: u32,
    dw_flags: u32,
    dw_reserved: u32,
}

#[repr(C)]
struct WlanConnectionParameters {
    wlan_connection_mode: u32,
    str_profile: *const u16,
    p_dot11_ssid: *const Dot11Ssid,
    p_desired_bssid_list: *const c_void,
    dot11_bss_type: u32,
    dw_flags: u32,
}

type FnWlanOpenHandle = unsafe extern "system" fn(u32, *mut c_void, *mut u32, *mut isize) -> u32;
type FnWlanCloseHandle = unsafe extern "system" fn(isize, *mut c_void) -> u32;
type FnWlanEnumInterfaces = unsafe extern "system" fn(isize, *mut c_void, *mut *mut c_void) -> u32;
type FnWlanGetAvailableNetworkList =
    unsafe extern "system" fn(isize, *const [u8; 16], u32, *mut c_void, *mut *mut c_void) -> u32;
type FnWlanConnect =
    unsafe extern "system" fn(isize, *const [u8; 16], *const WlanConnectionParameters, *mut c_void) -> u32;
type FnWlanDisconnect = unsafe extern "system" fn(isize, *const [u8; 16], *mut c_void) -> u32;
type FnWlanScan =
    unsafe extern "system" fn(isize, *const [u8; 16], *const Dot11Ssid, *const c_void, *mut c_void) -> u32;
type FnWlanFreeMemory = unsafe extern "system" fn(*mut c_void);

struct WlanApi {
    dll: isize,
    open_handle: FnWlanOpenHandle,
    close_handle: FnWlanCloseHandle,
    enum_interfaces: FnWlanEnumInterfaces,
    get_networks: FnWlanGetAvailableNetworkList,
    connect: FnWlanConnect,
    disconnect: FnWlanDisconnect,
    scan: FnWlanScan,
    free_memory: FnWlanFreeMemory,
}

impl Drop for WlanApi {
    fn drop(&mut self) {
        if self.dll != 0 {
            unsafe {
                let _ = FreeLibrary(self.dll);
            }
        }
    }
}

const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;

impl WlanApi {
    fn load() -> Result<Self, String> {
        let name = to_wide_nul("wlanapi.dll");
        unsafe {
            let dll = LoadLibraryExW(name.as_ptr(), 0, LOAD_LIBRARY_SEARCH_SYSTEM32);
            if dll == 0 {
                return Err("wlanapi.dll недоступна (нет Wi-Fi службы)".into());
            }
            macro_rules! sym {
                ($cname:literal, $ty:ty) => {{
                    let p = GetProcAddress(dll, concat!($cname, "\0").as_ptr());
                    if p.is_null() {
                        let _ = FreeLibrary(dll);
                        return Err(concat!("wlanapi missing ", $cname).into());
                    }
                    std::mem::transmute::<*const c_void, $ty>(p)
                }};
            }
            Ok(Self {
                dll,
                open_handle: sym!("WlanOpenHandle", FnWlanOpenHandle),
                close_handle: sym!("WlanCloseHandle", FnWlanCloseHandle),
                enum_interfaces: sym!("WlanEnumInterfaces", FnWlanEnumInterfaces),
                get_networks: sym!("WlanGetAvailableNetworkList", FnWlanGetAvailableNetworkList),
                connect: sym!("WlanConnect", FnWlanConnect),
                disconnect: sym!("WlanDisconnect", FnWlanDisconnect),
                scan: sym!("WlanScan", FnWlanScan),
                free_memory: sym!("WlanFreeMemory", FnWlanFreeMemory),
            })
        }
    }
}

/// Enumerates visible Wi-Fi networks across all WLAN adapters natively via `wlanapi.dll`.
pub fn list_wifi_networks() -> Result<Vec<WifiNetwork>, String> {
    let api = WlanApi::load()?;
    unsafe {
        let mut neg_ver = 0u32;
        let mut client: isize = 0;
        let rc = (api.open_handle)(2, null_mut(), &mut neg_ver, &mut client);
        if rc != 0 || client == 0 {
            return Err(format!("WlanOpenHandle error {rc} (служба WlanSvc не запущена)"));
        }
        let mut if_list_ptr: *mut c_void = null_mut();
        let rc_enum = (api.enum_interfaces)(client, null_mut(), &mut if_list_ptr);
        if rc_enum != 0 || if_list_ptr.is_null() {
            let _ = (api.close_handle)(client, null_mut());
            return Err(format!("WlanEnumInterfaces error {rc_enum}"));
        }

        let hdr = &*(if_list_ptr as *const WlanInterfaceInfoListHeader);
        let if_count = (hdr.dw_number_of_items as usize).min(16);
        let if_base = (if_list_ptr as *const u8).add(size_of::<WlanInterfaceInfoListHeader>())
            as *const WlanInterfaceInfo;

        let mut nets: Vec<WifiNetwork> = Vec::new();
        let mut seen_ssid: HashSet<String> = HashSet::new();

        for i in 0..if_count {
            let info = &*if_base.add(i);
            let iface_desc = wide_slice_to_string(&info.str_interface_description);
            let mut net_list_ptr: *mut c_void = null_mut();
            if (api.get_networks)(client, &info.interface_guid, 0, null_mut(), &mut net_list_ptr) == 0
                && !net_list_ptr.is_null()
            {
                let nhdr = &*(net_list_ptr as *const WlanInterfaceInfoListHeader);
                let ncount = (nhdr.dw_number_of_items as usize).min(128);
                let nbase = (net_list_ptr as *const u8).add(size_of::<WlanInterfaceInfoListHeader>())
                    as *const WlanAvailableNetwork;
                for j in 0..ncount {
                    let n = &*nbase.add(j);
                    let slen = (n.dot11_ssid.u_ssid_length as usize).min(32);
                    let ssid = String::from_utf8_lossy(&n.dot11_ssid.uc_ssid[..slen]).trim().to_string();
                    if ssid.is_empty() || !seen_ssid.insert(ssid.clone()) {
                        continue;
                    }
                    let profile_name = wide_slice_to_string(&n.str_profile_name);
                    nets.push(WifiNetwork {
                        ssid,
                        profile_name,
                        signal_pct: n.wlan_signal_quality.min(100),
                        connected: (n.dw_flags & 0x1) != 0,
                        secured: n.b_security_enabled != 0,
                        interface_desc: iface_desc.clone(),
                    });
                }
                (api.free_memory)(net_list_ptr);
            }
        }

        (api.free_memory)(if_list_ptr);
        let _ = (api.close_handle)(client, null_mut());
        nets.sort_by(|a, b| b.connected.cmp(&a.connected).then_with(|| b.signal_pct.cmp(&a.signal_pct)));
        Ok(nets)
    }
}

pub fn wifi_connect_profile(profile_or_ssid: &str) -> Result<String, String> {
    let target = profile_or_ssid.trim();
    if target.is_empty() {
        return Err("укажите имя Wi-Fi сети".into());
    }
    let api = WlanApi::load()?;
    unsafe {
        let mut neg_ver = 0u32;
        let mut client: isize = 0;
        let rc = (api.open_handle)(2, null_mut(), &mut neg_ver, &mut client);
        if rc != 0 || client == 0 {
            return Err(format!("WlanOpenHandle error {rc}"));
        }
        let mut if_list_ptr: *mut c_void = null_mut();
        if (api.enum_interfaces)(client, null_mut(), &mut if_list_ptr) != 0 || if_list_ptr.is_null() {
            let _ = (api.close_handle)(client, null_mut());
            return Err("Wi-Fi адаптеры не найдены".into());
        }
        let hdr = &*(if_list_ptr as *const WlanInterfaceInfoListHeader);
        let res = if hdr.dw_number_of_items == 0 {
            Err("Wi-Fi адаптеры отсутствуют на этом ПК".into())
        } else {
            let info = &*((if_list_ptr as *const u8).add(size_of::<WlanInterfaceInfoListHeader>())
                as *const WlanInterfaceInfo);
            let prof_w = to_wide_nul(target);
            let params = WlanConnectionParameters {
                wlan_connection_mode: 0, // wlan_connection_mode_profile
                str_profile: prof_w.as_ptr(),
                p_dot11_ssid: null(),
                p_desired_bssid_list: null(),
                dot11_bss_type: 3, // dot11_BSS_type_any
                dw_flags: 0,
            };
            let c_rc = (api.connect)(client, &info.interface_guid, &params, null_mut());
            if c_rc == 0 {
                Ok(format!("Подключение к Wi-Fi «{target}» инициировано"))
            } else {
                let hint = if crate::paths::sibling_exe("rustwin-hub.exe").is_file() {
                    "откройте RustWin Hub (`rustwin-hub.exe --tab settings`)"
                } else {
                    "откройте ms-settings:network-wifi"
                };
                Err(format!(
                    "WlanConnect error {c_rc} (профиль «{target}» не сохранён в Windows; {hint} для ввода пароля)"
                ))
            }
        };
        (api.free_memory)(if_list_ptr);
        let _ = (api.close_handle)(client, null_mut());
        res
    }
}

pub fn wifi_disconnect_all() -> Result<String, String> {
    let api = WlanApi::load()?;
    unsafe {
        let mut neg_ver = 0u32;
        let mut client: isize = 0;
        let rc = (api.open_handle)(2, null_mut(), &mut neg_ver, &mut client);
        if rc != 0 || client == 0 {
            return Err(format!("WlanOpenHandle error {rc}"));
        }
        let mut if_list_ptr: *mut c_void = null_mut();
        if (api.enum_interfaces)(client, null_mut(), &mut if_list_ptr) != 0 || if_list_ptr.is_null() {
            let _ = (api.close_handle)(client, null_mut());
            return Err("Wi-Fi адаптеры не найдены".into());
        }
        let hdr = &*(if_list_ptr as *const WlanInterfaceInfoListHeader);
        let count = (hdr.dw_number_of_items as usize).min(16);
        let if_base = (if_list_ptr as *const u8).add(size_of::<WlanInterfaceInfoListHeader>())
            as *const WlanInterfaceInfo;
        let mut disc = 0usize;
        for i in 0..count {
            let info = &*if_base.add(i);
            if (api.disconnect)(client, &info.interface_guid, null_mut()) == 0 {
                disc += 1;
            }
        }
        (api.free_memory)(if_list_ptr);
        let _ = (api.close_handle)(client, null_mut());
        Ok(format!("Отключено Wi-Fi адаптеров: {disc}"))
    }
}

pub fn wifi_trigger_scan() -> Result<(), String> {
    let api = WlanApi::load()?;
    unsafe {
        let mut neg_ver = 0u32;
        let mut client: isize = 0;
        if (api.open_handle)(2, null_mut(), &mut neg_ver, &mut client) != 0 || client == 0 {
            return Err("WlanSvc недоступна".into());
        }
        let mut if_list_ptr: *mut c_void = null_mut();
        if (api.enum_interfaces)(client, null_mut(), &mut if_list_ptr) == 0 && !if_list_ptr.is_null() {
            let hdr = &*(if_list_ptr as *const WlanInterfaceInfoListHeader);
            let count = (hdr.dw_number_of_items as usize).min(16);
            let if_base = (if_list_ptr as *const u8).add(size_of::<WlanInterfaceInfoListHeader>())
                as *const WlanInterfaceInfo;
            for i in 0..count {
                let info = &*if_base.add(i);
                let _ = (api.scan)(client, &info.interface_guid, null(), null(), null_mut());
            }
            (api.free_memory)(if_list_ptr);
        }
        let _ = (api.close_handle)(client, null_mut());
        Ok(())
    }
}

pub fn wifi_json() -> String {
    match list_wifi_networks() {
        Ok(nets) => {
            let rows: Vec<String> = nets
                .iter()
                .map(|n| {
                    format!(
                        "{{\"ssid\":\"{}\",\"profile\":\"{}\",\"signal_pct\":{},\"connected\":{},\"secured\":{},\"iface\":\"{}\"}}",
                        json_escape(&n.ssid),
                        json_escape(&n.profile_name),
                        n.signal_pct,
                        n.connected,
                        n.secured,
                        json_escape(&n.interface_desc)
                    )
                })
                .collect();
            format!("{{\"ok\":true,\"available\":true,\"networks\":[{}]}}", rows.join(","))
        }
        Err(e) => format!(
            "{{\"ok\":true,\"available\":false,\"error\":\"{}\",\"networks\":[]}}",
            json_escape(&e)
        ),
    }
}

// ============================================================================
// 3. NATIVE SAFE USB EJECT (DRIVE_REMOVABLE + FSCTL_LOCK/DISMOUNT + IOCTL_STORAGE_EJECT)
// ============================================================================

const DRIVE_REMOVABLE: u32 = 2;
const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const FILE_SHARE_READ: u32 = 0x0000_0001;
const FILE_SHARE_WRITE: u32 = 0x0000_0002;
const OPEN_EXISTING: u32 = 3;
const INVALID_HANDLE_VALUE: isize = -1;

const FSCTL_LOCK_VOLUME: u32 = 0x0009_0018;
const FSCTL_DISMOUNT_VOLUME: u32 = 0x0009_0020;
const IOCTL_STORAGE_MEDIA_REMOVAL: u32 = 0x002D_4804;
const IOCTL_STORAGE_EJECT_MEDIA: u32 = 0x002D_4808;

#[derive(Debug, Clone)]
pub struct UsbDrive {
    pub letter: char,
    pub label: String,
    pub fs_name: String,
    pub total_gb: f64,
    pub free_gb: f64,
}

/// Lists all mounted removable USB drives (`DRIVE_REMOVABLE`) using pure Win32 APIs.
pub fn list_removable_usb_drives() -> Vec<UsbDrive> {
    let mask = unsafe { GetLogicalDrives() };
    let mut out = Vec::new();
    for i in 0..26u32 {
        if (mask & (1 << i)) == 0 {
            continue;
        }
        let letter = (b'A' + i as u8) as char;
        let root = format!("{letter}:\\");
        let root_w = to_wide_nul(&root);
        if unsafe { GetDriveTypeW(root_w.as_ptr()) } != DRIVE_REMOVABLE {
            continue;
        }
        let mut vol_buf = [0u16; 128];
        let mut fs_buf = [0u16; 64];
        let mut free_avail = 0u64;
        let mut total_b = 0u64;
        let mut total_free = 0u64;
        unsafe {
            let _ = GetVolumeInformationW(
                root_w.as_ptr(),
                vol_buf.as_mut_ptr(),
                vol_buf.len() as u32,
                null_mut(),
                null_mut(),
                null_mut(),
                fs_buf.as_mut_ptr(),
                fs_buf.len() as u32,
            );
            let _ = GetDiskFreeSpaceExW(
                root_w.as_ptr(),
                &mut free_avail,
                &mut total_b,
                &mut total_free,
            );
        }
        let label = wide_slice_to_string(&vol_buf);
        let fs_name = wide_slice_to_string(&fs_buf);
        out.push(UsbDrive {
            letter,
            label: if label.is_empty() { "USB Накопитель".into() } else { label },
            fs_name,
            total_gb: total_b as f64 / (1024.0 * 1024.0 * 1024.0),
            free_gb: free_avail as f64 / (1024.0 * 1024.0 * 1024.0),
        });
    }
    out
}

/// Safely locks, dismounts, and ejects a removable USB drive (`letter`, e.g. `'G'`).
pub fn eject_usb_drive(letter: char) -> Result<String, String> {
    let ch = letter.to_ascii_uppercase();
    if !ch.is_ascii_uppercase() || ch == 'C' {
        return Err("недопустимая буква съёмного диска".into());
    }
    let root_w = to_wide_nul(&format!("{ch}:\\"));
    if unsafe { GetDriveTypeW(root_w.as_ptr()) } != DRIVE_REMOVABLE {
        return Err(format!("диск {ch}: не является съёмным USB-накопителем"));
    }
    let vol_path = to_wide_nul(&format!(r"\\.\{ch}:"));
    unsafe {
        let h = CreateFileW(
            vol_path.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            null(),
            OPEN_EXISTING,
            0,
            0,
        );
        if h == INVALID_HANDLE_VALUE || h == 0 {
            return Err(format!(
                "не удалось открыть том {ch}: (err={}, возможно нужны права или диск занят)",
                GetLastError()
            ));
        }
        let mut bytes_ret = 0u32;
        if DeviceIoControl(h, FSCTL_LOCK_VOLUME, null(), 0, null_mut(), 0, &mut bytes_ret, null_mut()) == 0 {
            let err = GetLastError();
            let _ = CloseHandle(h);
            return Err(format!("диск {ch}: сейчас используется другой программой (lock err={err})"));
        }
        if DeviceIoControl(h, FSCTL_DISMOUNT_VOLUME, null(), 0, null_mut(), 0, &mut bytes_ret, null_mut()) == 0 {
            let err = GetLastError();
            let _ = CloseHandle(h);
            return Err(format!("не удалось размонтировать том {ch}: (dismount err={err}) — не вынимайте диск"));
        }
        let prevent_removal: u8 = 0; // allow removal
        let _ = DeviceIoControl(
            h,
            IOCTL_STORAGE_MEDIA_REMOVAL,
            (&raw const prevent_removal).cast(),
            1,
            null_mut(),
            0,
            &mut bytes_ret,
            null_mut(),
        );
        let ejected = DeviceIoControl(
            h,
            IOCTL_STORAGE_EJECT_MEDIA,
            null(),
            0,
            null_mut(),
            0,
            &mut bytes_ret,
            null_mut(),
        ) != 0;
        let _ = CloseHandle(h);
        if ejected {
            Ok(format!("USB-диск {ch}: безопасно извлечён — можно вынимать"))
        } else {
            Ok(format!("Том {ch}: размонтирован и готов к безопасному извлечению"))
        }
    }
}

pub fn usb_json() -> String {
    let drives: Vec<String> = list_removable_usb_drives()
        .iter()
        .map(|d| {
            format!(
                "{{\"letter\":\"{}\",\"label\":\"{}\",\"fs\":\"{}\",\"total_gb\":{:.1},\"free_gb\":{:.1}}}",
                d.letter,
                json_escape(&d.label),
                json_escape(&d.fs_name),
                d.total_gb,
                d.free_gb
            )
        })
        .collect();
    format!("{{\"ok\":true,\"drives\":[{}]}}", drives.join(","))
}

// ============================================================================
// 4. NATIVE INSTALLED APPS MANAGER (Win32 Uninstall Registry — 0 subprocesses!)
// ============================================================================

const HKEY_CURRENT_USER: isize = -2147483647; // 0x80000001
const HKEY_LOCAL_MACHINE: isize = -2147483646; // 0x80000002
const KEY_READ: u32 = 0x20019;
const REG_SZ: u32 = 1;
const REG_EXPAND_SZ: u32 = 2;
const REG_DWORD: u32 = 4;

#[derive(Debug, Clone)]
pub struct InstalledApp {
    pub name: String,
    pub version: String,
    pub publisher: String,
    pub size_mb: f64,
    pub scope: &'static str,
    pub uninstall_cmd: String,
}

fn reg_read_sz(hkey: isize, value_name: &str) -> Option<String> {
    let val_w = to_wide_nul(value_name);
    let mut ty = 0u32;
    let mut cb = 0u32;
    unsafe {
        if RegQueryValueExW(hkey, val_w.as_ptr(), null_mut(), &mut ty, null_mut(), &mut cb) != 0
            || cb == 0
            || cb > 16 * 1024
            || (ty != REG_SZ && ty != REG_EXPAND_SZ)
        {
            return None;
        }
        let mut buf = vec![0u8; cb as usize];
        if RegQueryValueExW(hkey, val_w.as_ptr(), null_mut(), &mut ty, buf.as_mut_ptr(), &mut cb) != 0 {
            return None;
        }
        let u16s: Vec<u16> = buf[..cb as usize]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        let s = wide_slice_to_string(&u16s).trim().to_string();
        (!s.is_empty()).then_some(s)
    }
}

fn reg_read_dword(hkey: isize, value_name: &str) -> Option<u32> {
    let val_w = to_wide_nul(value_name);
    let mut ty = 0u32;
    let mut val = 0u32;
    let mut cb = size_of::<u32>() as u32;
    unsafe {
        if RegQueryValueExW(
            hkey,
            val_w.as_ptr(),
            null_mut(),
            &mut ty,
            (&raw mut val).cast(),
            &mut cb,
        ) == 0
            && ty == REG_DWORD
        {
            Some(val)
        } else {
            None
        }
    }
}

/// Lists all user-visible installed Windows applications from HKLM / WOW6432Node / HKCU Uninstall hives.
pub fn list_installed_apps() -> Vec<InstalledApp> {
    let hives: &[(isize, &str, &str)] = &[
        (HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", "HKLM64"),
        (HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall", "HKLM32"),
        (HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", "HKCU"),
    ];
    let mut apps = Vec::with_capacity(128);
    let mut seen: HashSet<String> = HashSet::new();

    for &(root, subkey, scope) in hives {
        let sub_w = to_wide_nul(subkey);
        let mut h_parent: isize = 0;
        if unsafe { RegOpenKeyExW(root, sub_w.as_ptr(), 0, KEY_READ, &mut h_parent) } != 0 {
            continue;
        }
        let mut idx = 0u32;
        let mut name_buf = [0u16; 256];
        loop {
            let mut nlen = name_buf.len() as u32;
            let rc = unsafe {
                RegEnumKeyExW(
                    h_parent,
                    idx,
                    name_buf.as_mut_ptr(),
                    &mut nlen,
                    null_mut(),
                    null_mut(),
                    null_mut(),
                    null_mut(),
                )
            };
            if rc != 0 {
                break;
            }
            idx += 1;
            let mut h_app: isize = 0;
            if unsafe { RegOpenKeyExW(h_parent, name_buf.as_ptr(), 0, KEY_READ, &mut h_app) } != 0 {
                continue;
            }
            let sys_comp = reg_read_dword(h_app, "SystemComponent").unwrap_or(0);
            if sys_comp == 0
                && let Some(name) = reg_read_sz(h_app, "DisplayName")
                && let Some(uninst) = reg_read_sz(h_app, "UninstallString")
            {
                let key = name.to_ascii_lowercase();
                if seen.insert(key) {
                    let version = reg_read_sz(h_app, "DisplayVersion").unwrap_or_default();
                    let publisher = reg_read_sz(h_app, "Publisher").unwrap_or_default();
                    let size_kb = reg_read_dword(h_app, "EstimatedSize").unwrap_or(0);
                    apps.push(InstalledApp {
                        name,
                        version,
                        publisher,
                        size_mb: size_kb as f64 / 1024.0,
                        scope,
                        uninstall_cmd: uninst,
                    });
                }
            }
            unsafe {
                let _ = RegCloseKey(h_app);
            }
        }
        unsafe {
            let _ = RegCloseKey(h_parent);
        }
    }

    apps.sort_by_key(|a| a.name.to_ascii_lowercase());
    apps
}

/// Expands `%VAR%` Windows environment variables in a registry path string (0 subprocesses).
pub fn expand_env_vars(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        if let Some(end) = after.find('%') {
            let var = &after[..end];
            if !var.is_empty()
                && let Ok(val) = std::env::var(var)
            {
                out.push_str(&val);
            } else {
                out.push('%');
                out.push_str(var);
                out.push('%');
            }
            rest = &after[end + 1..];
        } else {
            out.push_str(&rest[start..]);
            return out;
        }
    }
    out.push_str(rest);
    out
}

/// Discovers registered desktop executables that may lack a Start Menu `.lnk` shortcut:
/// 1. `HKCU\Software\Valve\Steam` → `SteamExe` (normalizing `/` to `\`)
/// 2. `App Paths\*.exe` (`HKCU`, `HKLM`)
///
/// Returns `(display_name, canonical_exe_path)` deduplicated by lowercased path, filtered to existing files.
pub fn registered_programs() -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    let mut seen_paths: HashSet<String> = HashSet::new();
    let mut push_exe = |title: String, raw: &str| {
        let cleaned = expand_env_vars(raw.trim().trim_matches('"')).replace('/', "\\");
        // Skip UNC/network paths to avoid multi-second SMB timeouts on offline shares during Palette open.
        if cleaned.is_empty() || cleaned.starts_with(r"\\") {
            return;
        }
        let pb = PathBuf::from(&cleaned);
        if !pb.is_file() {
            return;
        }
        let key = pb.to_string_lossy().to_ascii_lowercase();
        if seen_paths.insert(key) {
            let final_title = if title.trim().is_empty() {
                pb.file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("App")
                    .to_string()
            } else {
                title.trim().to_string()
            };
            out.push((final_title, pb));
        }
    };

    // 1. Steam (`HKCU\Software\Valve\Steam\SteamExe`, typically stored with forward slashes)
    {
        let sub_w = to_wide_nul(r"Software\Valve\Steam");
        let mut h_steam: isize = 0;
        if unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, sub_w.as_ptr(), 0, KEY_READ, &mut h_steam) } == 0 {
            if let Some(exe) = reg_read_sz(h_steam, "SteamExe") {
                push_exe("Steam".to_string(), &exe);
            }
            unsafe {
                let _ = RegCloseKey(h_steam);
            }
        }
    }

    // 2. App Paths (`HKCU` first, then `HKLM`)
    let app_path_hives = [
        (HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths"),
        (HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths"),
    ];
    for &(root, subkey) in &app_path_hives {
        let sub_w = to_wide_nul(subkey);
        let mut h_parent: isize = 0;
        if unsafe { RegOpenKeyExW(root, sub_w.as_ptr(), 0, KEY_READ, &mut h_parent) } != 0 {
            continue;
        }
        let mut idx = 0u32;
        let mut name_buf = [0u16; 256];
        loop {
            let mut nlen = name_buf.len() as u32;
            let rc = unsafe {
                RegEnumKeyExW(
                    h_parent,
                    idx,
                    name_buf.as_mut_ptr(),
                    &mut nlen,
                    null_mut(),
                    null_mut(),
                    null_mut(),
                    null_mut(),
                )
            };
            if rc != 0 {
                break;
            }
            idx += 1;
            let key_name = wide_slice_to_string(&name_buf[..nlen as usize]);
            if !key_name.to_ascii_lowercase().ends_with(".exe") {
                continue;
            }
            let mut h_app: isize = 0;
            if unsafe { RegOpenKeyExW(h_parent, name_buf.as_ptr(), 0, KEY_READ, &mut h_app) } != 0 {
                continue;
            }
            if let Some(raw_exe) = reg_read_sz(h_app, "") {
                let stem = key_name
                    .rsplit_once('.')
                    .map_or(key_name.as_str(), |(s, _)| s);
                let title = if stem.len() <= 3 {
                    stem.to_string()
                } else {
                    let mut chars = stem.chars();
                    match chars.next() {
                        Some(first) => format!("{}{}", first.to_uppercase(), chars.as_str()),
                        None => stem.to_string(),
                    }
                };
                push_exe(title, &raw_exe);
            }
            unsafe {
                let _ = RegCloseKey(h_app);
            }
        }
        unsafe {
            let _ = RegCloseKey(h_parent);
        }
    }

    // 3. Uninstall keys (`HKCU`, `HKLM`, `HKLM\WOW6432Node`) -> `DisplayIcon` (excluding uninstallers/installers)
    let uninstall_hives = [
        (HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        (HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        (HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
    ];
    for &(root, subkey) in &uninstall_hives {
        let sub_w = to_wide_nul(subkey);
        let mut h_parent: isize = 0;
        if unsafe { RegOpenKeyExW(root, sub_w.as_ptr(), 0, KEY_READ, &mut h_parent) } != 0 {
            continue;
        }
        let mut idx = 0u32;
        let mut name_buf = [0u16; 256];
        loop {
            let mut nlen = name_buf.len() as u32;
            let rc = unsafe {
                RegEnumKeyExW(
                    h_parent,
                    idx,
                    name_buf.as_mut_ptr(),
                    &mut nlen,
                    null_mut(),
                    null_mut(),
                    null_mut(),
                    null_mut(),
                )
            };
            if rc != 0 {
                break;
            }
            idx += 1;
            let mut h_app: isize = 0;
            if unsafe { RegOpenKeyExW(h_parent, name_buf.as_ptr(), 0, KEY_READ, &mut h_app) } != 0 {
                continue;
            }
            if reg_read_dword(h_app, "SystemComponent").unwrap_or(0) == 0
                && let Some(raw_icon) = reg_read_sz(h_app, "DisplayIcon")
                && let Some(exe_str) = extract_exe_from_display_icon(&raw_icon)
            {
                let stem_low = PathBuf::from(&exe_str)
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let excluded = stem_low.is_empty()
                    || stem_low.starts_with("unins")
                    || stem_low.starts_with("uninstall")
                    || stem_low.starts_with("setup")
                    || matches!(stem_low.as_str(), "msiexec" | "install" | "installer" | "update" | "updater");
                if !excluded {
                    let title = reg_read_sz(h_app, "DisplayName").unwrap_or_default();
                    push_exe(title, &exe_str);
                }
            }
            unsafe {
                let _ = RegCloseKey(h_app);
            }
        }
        unsafe {
            let _ = RegCloseKey(h_parent);
        }
    }

    // 4. Essential System32 tools allowlist (so `cmd.exe`, `regedit.exe`, `mspaint.exe`, `calc.exe`, etc. always resolve)
    if let Ok(sysroot) = std::env::var("SystemRoot") {
        let sys32 = PathBuf::from(sysroot).join("System32");
        for &(title, exe_name) in &[
            ("Command Prompt (cmd)", "cmd.exe"),
            ("Windows PowerShell", "WindowsPowerShell\\v1.0\\powershell.exe"),
            ("Registry Editor (regedit)", "regedit.exe"),
            ("Paint (mspaint)", "mspaint.exe"),
            ("Calculator (calc)", "calc.exe"),
            ("Resource Monitor (resmon)", "resmon.exe"),
            ("DirectX Diagnostics (dxdiag)", "dxdiag.exe"),
        ] {
            let p = sys32.join(exe_name);
            if p.is_file() {
                push_exe(title.to_string(), &p.to_string_lossy());
            }
        }
    }

    out
}

fn extract_exe_from_display_icon(raw: &str) -> Option<String> {
    let mut s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(rest) = s.strip_prefix('"') {
        s = rest.split('"').next().unwrap_or("").trim();
    } else if let Some((head, tail)) = s.rsplit_once(',') {
        let t = tail.trim();
        let digits = t.strip_prefix('-').unwrap_or(t);
        if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
            s = head.trim();
        }
    }
    let cleaned = expand_env_vars(s.trim_matches('"').trim()).replace('/', "\\");
    let low = cleaned.to_ascii_lowercase();
    if !low.ends_with(".exe") || low.contains(r"\windows\installer\") || low.contains(r"\package cache\") {
        return None;
    }
    Some(cleaned)
}

pub fn installed_apps_json(query_filter: &str, limit: usize) -> String {
    let q = query_filter.trim().to_ascii_lowercase();
    let all = list_installed_apps();
    let total = all.len();
    let rows: Vec<String> = all
        .into_iter()
        .filter(|a| {
            q.is_empty()
                || a.name.to_ascii_lowercase().contains(&q)
                || a.publisher.to_ascii_lowercase().contains(&q)
        })
        .take(limit.clamp(1, 250))
        .map(|a| {
            format!(
                "{{\"name\":\"{}\",\"version\":\"{}\",\"publisher\":\"{}\",\"size_mb\":{:.1},\"scope\":\"{}\"}}",
                json_escape(&a.name),
                json_escape(&a.version),
                json_escape(&a.publisher),
                a.size_mb,
                a.scope
            )
        })
        .collect();
    format!("{{\"ok\":true,\"total\":{total},\"apps\":[{}]}}", rows.join(","))
}

// ============================================================================
// 5. MULTI-MONITOR NIGHT LIGHT (EnumDisplayDevicesW + CreateDCW on ALL displays)
// ============================================================================

const DISPLAY_DEVICE_ATTACHED_TO_DESKTOP: u32 = 0x0000_0001;
const QDC_ONLY_ACTIVE_PATHS: u32 = 0x0000_0002;
const DISPLAYCONFIG_DEVICE_INFO_GET_ADVANCED_COLOR_INFO: i32 = 9;
const IOCTL_VIDEO_QUERY_DISPLAY_BRIGHTNESS: u32 = 0x0023_0498;
const IOCTL_VIDEO_SET_DISPLAY_BRIGHTNESS: u32 = 0x0023_049C;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct DisplayConfigRational {
    numerator: u32,
    denominator: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct DisplayConfigPathSourceInfo {
    adapter_id_low: u32,
    adapter_id_high: i32,
    id: u32,
    mode_info_idx: u32,
    status_flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct DisplayConfigPathTargetInfo {
    adapter_id_low: u32,
    adapter_id_high: i32,
    id: u32,
    mode_info_idx: u32,
    output_technology: u32,
    rotation: u32,
    scaling: u32,
    refresh_rate: DisplayConfigRational,
    scan_line_ordering: u32,
    target_available: i32,
    status_flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct DisplayConfigPathInfo {
    source_info: DisplayConfigPathSourceInfo,
    target_info: DisplayConfigPathTargetInfo,
    flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct DisplayConfigModeInfo {
    info_type: u32,
    id: u32,
    adapter_id_low: u32,
    adapter_id_high: i32,
    payload: [u64; 6], // SDK alignof == 8 (UINT64 pixelRate), total size == 64 bytes
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct DisplayConfigDeviceInfoHeader {
    r#type: i32,
    size: u32,
    adapter_id_low: u32,
    adapter_id_high: i32,
    id: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct DisplayConfigGetAdvancedColorInfo {
    header: DisplayConfigDeviceInfoHeader,
    value: u32, // bit 0: advancedColorSupported, bit 1: advancedColorEnabled, bit 2: wideColorEnforced
    color_encoding: u32,
    bits_per_color_channel: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct DisplayBrightnessIoctl {
    display_policy: u8, // 1 = AC, 2 = DC, 3 = BOTH
    ac_brightness: u8,
    dc_brightness: u8,
}

/// Queries Windows DisplayConfig to count `(hdr_or_acm_enabled_displays, total_active_paths)`.
/// Protects HDR / Windows 11 Auto Color Management (ACM) displays from destructive GDI gamma LUTs.
pub fn query_display_hdr_status() -> (usize, usize) {
    const ERROR_INSUFFICIENT_BUFFER: i32 = 122;
    unsafe {
        for _ in 0..3 {
            let mut num_paths = 0u32;
            let mut num_modes = 0u32;
            if GetDisplayConfigBufferSizes(QDC_ONLY_ACTIVE_PATHS, &mut num_paths, &mut num_modes) != 0
                || num_paths == 0
            {
                return (0, 0);
            }
            let mut paths = vec![DisplayConfigPathInfo::default(); num_paths as usize];
            let mut modes = vec![zeroed::<DisplayConfigModeInfo>(); num_modes.max(1) as usize];
            let rc = QueryDisplayConfig(
                QDC_ONLY_ACTIVE_PATHS,
                &mut num_paths,
                paths.as_mut_ptr(),
                &mut num_modes,
                modes.as_mut_ptr(),
                null_mut(),
            );
            if rc == ERROR_INSUFFICIENT_BUFFER {
                continue;
            }
            if rc != 0 {
                return (0, 0);
            }
            let mut hdr_active = 0usize;
            let total = num_paths as usize;
            for path in paths.iter().take(total) {
                let mut info = DisplayConfigGetAdvancedColorInfo {
                    header: DisplayConfigDeviceInfoHeader {
                        r#type: DISPLAYCONFIG_DEVICE_INFO_GET_ADVANCED_COLOR_INFO,
                        size: size_of::<DisplayConfigGetAdvancedColorInfo>() as u32,
                        adapter_id_low: path.target_info.adapter_id_low,
                        adapter_id_high: path.target_info.adapter_id_high,
                        id: path.target_info.id,
                    },
                    ..Default::default()
                };
                if DisplayConfigGetDeviceInfo(&mut info.header) == 0 && (info.value & 0x2) != 0 {
                    hdr_active += 1;
                }
            }
            return (hdr_active, total);
        }
        (0, 0)
    }
}

/// Returns `true` if any active monitor currently uses Windows HDR or Auto Color Management (ACM).
pub fn is_hdr_or_acm_active() -> bool {
    query_display_hdr_status().0 > 0
}

/// Queries built-in laptop panel brightness (`0..=100`) via native `\\.\LCD` IOCTL (zero WMI).
/// Returns `None` cleanly on desktop PCs without an internal ACPI LCD panel.
pub fn query_laptop_lcd_brightness() -> Option<u32> {
    let dev = to_wide_nul(r"\\.\LCD");
    unsafe {
        let h = CreateFileW(
            dev.as_ptr(),
            0x8000_0000, // GENERIC_READ
            3,           // FILE_SHARE_READ | FILE_SHARE_WRITE
            null(),
            3, // OPEN_EXISTING
            0,
            0,
        );
        if h == -1 || h == 0 {
            return None;
        }
        let mut br = DisplayBrightnessIoctl::default();
        let mut ret = 0u32;
        let ok = DeviceIoControl(
            h,
            IOCTL_VIDEO_QUERY_DISPLAY_BRIGHTNESS,
            null(),
            0,
            (&raw mut br).cast(),
            size_of::<DisplayBrightnessIoctl>() as u32,
            &mut ret,
            null_mut(),
        ) != 0;
        let _ = CloseHandle(h);
        if ok && ret >= 3 {
            let mut ps = SystemPowerStatusOs::default();
            let on_dc = GetSystemPowerStatus(&mut ps) != 0 && ps.ac_line_status == 0;
            let val = if on_dc {
                br.dc_brightness
            } else {
                br.ac_brightness
            };
            Some(u32::from(val.min(100)))
        } else {
            None
        }
    }
}

/// Sets built-in laptop panel brightness (`0..=100`) via native `\\.\LCD` IOCTL (zero WMI).
pub fn set_laptop_lcd_brightness(pct: u32) -> bool {
    let clamped = pct.min(100) as u8;
    let dev = to_wide_nul(r"\\.\LCD");
    unsafe {
        let h = CreateFileW(
            dev.as_ptr(),
            0xC000_0000, // GENERIC_READ | GENERIC_WRITE
            3,
            null(),
            3,
            0,
            0,
        );
        if h == -1 || h == 0 {
            return false;
        }
        let br = DisplayBrightnessIoctl {
            display_policy: 3, // apply to both AC and DC
            ac_brightness: clamped,
            dc_brightness: clamped,
        };
        let mut ret = 0u32;
        let ok = DeviceIoControl(
            h,
            IOCTL_VIDEO_SET_DISPLAY_BRIGHTNESS,
            (&raw const br).cast(),
            size_of::<DisplayBrightnessIoctl>() as u32,
            null_mut(),
            0,
            &mut ret,
            null_mut(),
        ) != 0;
        let _ = CloseHandle(h);
        ok
    }
}

/// Returns `true` if any installed Windows keyboard layout uses `AltGr` (`Ctrl+Alt` character layer),
/// such as US-International (`HIWORD=0xF001`), UK (`0x0809`), German, French, Polish, Spanish,
/// Italian, Dutch, Portuguese, Nordic, Czech, Hungarian, Turkish, etc.
pub fn detect_altgr_keyboard_layout() -> bool {
    unsafe {
        let count = GetKeyboardLayoutList(0, null_mut());
        if count <= 0 {
            return false;
        }
        let mut hkls = vec![0isize; (count as usize).min(32)];
        let got = GetKeyboardLayoutList(hkls.len() as i32, hkls.as_mut_ptr());
        if got <= 0 {
            return false;
        }
        for &hkl in hkls.iter().take(got as usize) {
            let raw = hkl as usize;
            let lang_id = raw & 0xFFFF;
            let device_id = (raw >> 16) & 0xFFFF;
            // US-International (`00020409`) has Layout Id 0x0001 -> HIWORD(HKL) == 0xF001
            if device_id == 0xF001 && lang_id == 0x0409 {
                return true;
            }
            // Use the actual physical layout ID (HIWORD) when standard (non-0xF0xx alias), else LOWORD
            let effective_id = if device_id != 0 && (device_id & 0xF000) != 0xF000 {
                device_id
            } else {
                lang_id
            };
            // UK (`0x0809`) & Irish (`0x1809`) use AltGr (é/á/€/¦)
            if matches!(effective_id, 0x0809 | 0x1809) {
                return true;
            }
            let primary = effective_id & 0x03FF;
            if matches!(
                primary,
                0x05 // Czech
                | 0x06 // Danish
                | 0x07 // German
                | 0x08 // Greek
                | 0x0A // Spanish
                | 0x0B // Finnish
                | 0x0C // French
                | 0x0E // Hungarian
                | 0x0F // Icelandic
                | 0x10 // Italian
                | 0x13 // Dutch
                | 0x14 // Norwegian
                | 0x15 // Polish
                | 0x16 // Portuguese
                | 0x18 // Romanian
                | 0x1A // Croatian / Serbian Latin
                | 0x1B // Slovak
                | 0x1D // Swedish
                | 0x1F // Turkish
                | 0x24 // Slovenian
                | 0x25 // Estonian
                | 0x26 // Latvian
                | 0x27 // Lithuanian
            ) {
                return true;
            }
        }
        false
    }
}

#[repr(C)]
struct DisplayDeviceW {
    cb: u32,
    device_name: [u16; 32],
    device_string: [u16; 128],
    state_flags: u32,
    device_id: [u16; 128],
    device_key: [u16; 128],
}

#[repr(C)]
pub struct MultiGammaRamp {
    pub r: [u16; 256],
    pub g: [u16; 256],
    pub b: [u16; 256],
}

#[link(name = "gdi32")]
unsafe extern "system" {
    fn CreateDCW(
        pwszDriver: *const u16,
        pwszDevice: *const u16,
        pszPort: *const u16,
        pdm: *const c_void,
    ) -> isize;
    fn DeleteDC(hdc: isize) -> i32;
    fn SetDeviceGammaRamp(hdc: isize, lpRamp: *const MultiGammaRamp) -> i32;
}

/// Builds a monotonic Win32-ICM-valid gamma LUT for Night Light (`0..=100`).
pub fn build_night_gamma_ramp(enabled: bool, strength: u32) -> MultiGammaRamp {
    let s = if enabled {
        strength.min(100) as f64 / 100.0
    } else {
        0.0
    };
    let g_scale = 1.0 - 0.24 * s;
    let b_scale = 1.0 - 0.46 * s;
    let mut ramp = MultiGammaRamp {
        r: [0u16; 256],
        g: [0u16; 256],
        b: [0u16; 256],
    };
    for i in 0..256 {
        let base = (i as f64 / 255.0) * 65535.0;
        ramp.r[i] = base.round().clamp(0.0, 65535.0) as u16;
        ramp.g[i] = (base * g_scale).round().clamp(0.0, 65535.0) as u16;
        ramp.b[i] = (base * b_scale).round().clamp(0.0, 65535.0) as u16;
    }
    ramp
}

/// Applies Night Light gamma ramp to **EVERY** active attached monitor (fixes primary-only `GetDC(0)` bug!).
/// Lets the display driver decide hardware LUT support (works cleanly on WDDM 3.2 HDR displays where
/// `SetDeviceGammaRamp` is supported, and returns `applied == 0` if a driver rejects LUT writes).
/// Returns `(applied_monitors, total_attached_monitors)`.
pub fn apply_night_light_all_monitors(enabled: bool, strength: u32) -> (usize, usize) {
    let ramp = build_night_gamma_ramp(enabled, strength);
    let drv_w = to_wide_nul("DISPLAY");
    let mut applied = 0usize;
    let mut total = 0usize;
    unsafe {
        let mut dev_num = 0u32;
        loop {
            let mut dd: DisplayDeviceW = zeroed();
            dd.cb = size_of::<DisplayDeviceW>() as u32;
            if EnumDisplayDevicesW(null(), dev_num, &mut dd, 0) == 0 {
                break;
            }
            dev_num += 1;
            if (dd.state_flags & DISPLAY_DEVICE_ATTACHED_TO_DESKTOP) == 0 {
                continue;
            }
            total += 1;
            let hdc = CreateDCW(drv_w.as_ptr(), dd.device_name.as_ptr(), null(), null());
            if hdc != 0 {
                if SetDeviceGammaRamp(hdc, &raw const ramp) != 0 {
                    applied += 1;
                }
                let _ = DeleteDC(hdc);
            }
        }
    }
    (applied, total)
}

/// Pure geometry helper checking whether an Explorer taskbar rectangle (`Shell_TrayWnd` or
/// `Shell_SecondaryTrayWnd`) is docked along the **top** edge of monitor `mon`.
///
/// Protects Windows 10 users with a top-docked taskbar from having `SPI_SETWORKAREA` clobber
/// their reserved `rcWork.top`, while ignoring bottom/left/right taskbars and taskbars belonging
/// to adjacent or vertically stacked monitors.
fn is_top_docked_taskbar_on_monitor(mon: OsRect, tray: OsRect) -> bool {
    let mon_w = i64::from(mon.right) - i64::from(mon.left);
    let mon_h = i64::from(mon.bottom) - i64::from(mon.top);
    if mon_w <= 0 || mon_h <= 0 || tray.right <= tray.left || tray.bottom <= tray.top {
        return false;
    }
    // Require substantial horizontal overlap with this monitor so an adjacent monitor's tray
    // (even with a 1-2px DPI border overhang) never blocks workarea cleanup here.
    let overlap_x = i64::from(tray.right.min(mon.right)) - i64::from(tray.left.max(mon.left));
    if overlap_x <= mon_w / 4 {
        return false;
    }
    let mon_top = i64::from(mon.top);
    let tray_top = i64::from(tray.top);
    let tray_bottom = i64::from(tray.bottom);
    let inside_top_height = tray_bottom - tray_top.max(mon_top);
    tray_top <= mon_top + 4
        && tray_bottom > mon_top
        && tray_bottom < mon_top + mon_h / 3
        && inside_top_height >= (tray_bottom - tray_top) / 2
}

fn collect_visible_explorer_taskbar_rects() -> Vec<OsRect> {
    let mut rects = Vec::new();
    for class_name in ["Shell_TrayWnd", "Shell_SecondaryTrayWnd"] {
        let class_w = to_wide_nul(class_name);
        let mut prev: isize = 0;
        for _ in 0..32 {
            // SAFETY: `class_w` is NUL-terminated UTF-16; `prev` is 0 or a prior top-level HWND.
            let hwnd = unsafe { FindWindowExW(0, prev, class_w.as_ptr(), null()) };
            if hwnd == 0 {
                break;
            }
            prev = hwnd;
            // SAFETY: `hwnd` is a live top-level window handle returned by `FindWindowExW`.
            if unsafe { IsWindowVisible(hwnd) } == 0 {
                continue;
            }
            let mut rc = OsRect {
                left: 0,
                top: 0,
                right: 0,
                bottom: 0,
            };
            if unsafe { GetWindowRect(hwnd, &mut rc) } != 0 {
                rects.push(rc);
            }
        }
    }
    rects
}

/// Clears any stale top workarea reservation (`rcWork.top > rcMonitor.top`) across EVERY display
/// monitor so maximized windows always flush to `y == rcMonitor.top` with zero leftover top gap,
/// while strictly preserving monitors that have an active Top-docked Windows 10 Explorer taskbar.
/// Returns the number of monitors whose work area was corrected.
pub fn release_top_workarea_all_monitors() -> usize {
    const SPI_SETWORKAREA: u32 = 0x002F;
    const SPIF_SENDCHANGE: u32 = 0x0002;

    struct MonCtx<'a> {
        trays: &'a [OsRect],
        fixed: usize,
    }

    unsafe extern "system" fn mon_cb(
        hmon: isize,
        _hdc: isize,
        _rc: *const OsRect,
        lparam: isize,
    ) -> i32 {
        unsafe {
            let ctx = &mut *(lparam as *mut MonCtx<'_>);
            let mut mi: OsMonitorInfo = zeroed();
            mi.cb_size = size_of::<OsMonitorInfo>() as u32;
            if GetMonitorInfoW(hmon, &mut mi) != 0 && mi.rc_work.top > mi.rc_monitor.top {
                if ctx
                    .trays
                    .iter()
                    .any(|&tray| is_top_docked_taskbar_on_monitor(mi.rc_monitor, tray))
                {
                    return 1;
                }
                let mut next = mi.rc_work;
                next.top = mi.rc_monitor.top;
                if SystemParametersInfoW(
                    SPI_SETWORKAREA,
                    0,
                    (&raw mut next).cast(),
                    SPIF_SENDCHANGE,
                ) != 0
                {
                    ctx.fixed += 1;
                }
            }
        }
        1
    }

    let trays = collect_visible_explorer_taskbar_rects();
    let mut ctx = MonCtx {
        trays: &trays,
        fixed: 0,
    };
    unsafe {
        let _ = EnumDisplayMonitors(0, null(), mon_cb, (&raw mut ctx) as isize);
    }
    ctx.fixed
}

// ============================================================================
// 6. NATIVE WIN32 BLUETOOTH (`BluetoothAPIs.dll`, LOAD_LIBRARY_SEARCH_SYSTEM32)
// ============================================================================

#[repr(C)]
struct BluetoothFindRadioParams {
    dw_size: u32,
}

#[repr(C)]
struct BtSystemTime {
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
struct BluetoothRadioInfo {
    dw_size: u32,
    address: u64,
    sz_name: [u16; 248],
    ul_class_of_device: u32,
    lmp_subversion: u16,
    manufacturer: u16,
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
struct BluetoothDeviceInfo {
    dw_size: u32,
    address: u64,
    ul_class_of_device: u32,
    f_connected: i32,
    f_remembered: i32,
    f_authenticated: i32,
    st_last_seen: BtSystemTime,
    st_last_used: BtSystemTime,
    sz_name: [u16; 248],
}

type FnBtFindFirstRadio =
    unsafe extern "system" fn(*const BluetoothFindRadioParams, *mut isize) -> isize;
type FnBtFindNextRadio = unsafe extern "system" fn(isize, *mut isize) -> i32;
type FnBtFindRadioClose = unsafe extern "system" fn(isize) -> i32;
type FnBtGetRadioInfo = unsafe extern "system" fn(isize, *mut BluetoothRadioInfo) -> u32;
type FnBtIsConnectable = unsafe extern "system" fn(isize) -> i32;
type FnBtIsDiscoverable = unsafe extern "system" fn(isize) -> i32;
type FnBtEnableDiscovery = unsafe extern "system" fn(isize, i32) -> i32;
type FnBtFindFirstDevice =
    unsafe extern "system" fn(*const BluetoothDeviceSearchParams, *mut BluetoothDeviceInfo) -> isize;
type FnBtFindNextDevice = unsafe extern "system" fn(isize, *mut BluetoothDeviceInfo) -> i32;
type FnBtFindDeviceClose = unsafe extern "system" fn(isize) -> i32;

struct BtApi {
    find_first_radio: FnBtFindFirstRadio,
    find_next_radio: FnBtFindNextRadio,
    find_radio_close: FnBtFindRadioClose,
    get_radio_info: FnBtGetRadioInfo,
    is_connectable: FnBtIsConnectable,
    is_discoverable: FnBtIsDiscoverable,
    enable_discovery: FnBtEnableDiscovery,
    find_first_device: FnBtFindFirstDevice,
    find_next_device: FnBtFindNextDevice,
    find_device_close: FnBtFindDeviceClose,
}

unsafe impl Send for BtApi {}
unsafe impl Sync for BtApi {}

fn bt_api() -> Result<&'static BtApi, String> {
    static API: std::sync::OnceLock<Result<BtApi, String>> = std::sync::OnceLock::new();
    API.get_or_init(|| unsafe {
        let dll = to_wide_nul("BluetoothAPIs.dll");
        let h = LoadLibraryExW(dll.as_ptr(), 0, LOAD_LIBRARY_SEARCH_SYSTEM32);
        if h == 0 {
            return Err("BluetoothAPIs.dll unavailable".into());
        }
        macro_rules! sym {
            ($name:literal, $ty:ty) => {{
                let p = GetProcAddress(h, concat!($name, "\0").as_ptr());
                if p.is_null() {
                    return Err(concat!("BluetoothAPIs.dll missing ", $name).into());
                }
                std::mem::transmute::<*const c_void, $ty>(p)
            }};
        }
        Ok(BtApi {
            find_first_radio: sym!("BluetoothFindFirstRadio", FnBtFindFirstRadio),
            find_next_radio: sym!("BluetoothFindNextRadio", FnBtFindNextRadio),
            find_radio_close: sym!("BluetoothFindRadioClose", FnBtFindRadioClose),
            get_radio_info: sym!("BluetoothGetRadioInfo", FnBtGetRadioInfo),
            is_connectable: sym!("BluetoothIsConnectable", FnBtIsConnectable),
            is_discoverable: sym!("BluetoothIsDiscoverable", FnBtIsDiscoverable),
            enable_discovery: sym!("BluetoothEnableDiscovery", FnBtEnableDiscovery),
            find_first_device: sym!("BluetoothFindFirstDevice", FnBtFindFirstDevice),
            find_next_device: sym!("BluetoothFindNextDevice", FnBtFindNextDevice),
            find_device_close: sym!("BluetoothFindDeviceClose", FnBtFindDeviceClose),
        })
    })
    .as_ref()
    .map_err(Clone::clone)
}

fn format_bt_mac(addr: u64) -> String {
    let b = addr.to_le_bytes();
    format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        b[5], b[4], b[3], b[2], b[1], b[0]
    )
}

fn bt_major_class_label(cod: u32) -> &'static str {
    match (cod >> 8) & 0x1F {
        1 => "Computer",
        2 => "Phone",
        4 => "Audio",
        5 => "Peripheral",
        6 => "Imaging",
        7 => "Wearable",
        _ => "Device",
    }
}

#[derive(Debug, Clone)]
pub struct BtRadio {
    pub name: String,
    pub address: String,
    pub connectable: bool,
    pub discoverable: bool,
}

#[derive(Debug, Clone)]
pub struct BtDevice {
    pub name: String,
    pub address: String,
    pub category: &'static str,
    pub connected: bool,
    pub remembered: bool,
    pub authenticated: bool,
}

#[derive(Debug, Clone, Default)]
pub struct BluetoothSnapshot {
    pub available: bool,
    pub radios: Vec<BtRadio>,
    pub devices: Vec<BtDevice>,
}

/// Queries live local Bluetooth radios and paired/connected devices via System32 `BluetoothAPIs.dll`.
pub fn query_bluetooth_snapshot() -> BluetoothSnapshot {
    let Ok(api) = bt_api() else {
        return BluetoothSnapshot::default();
    };
    let mut radios = Vec::new();
    let mut devices = Vec::new();
    let mut seen_addr: HashSet<u64> = HashSet::new();

    unsafe {
        let params = BluetoothFindRadioParams {
            dw_size: size_of::<BluetoothFindRadioParams>() as u32,
        };
        let mut h_radio: isize = 0;
        let h_find = (api.find_first_radio)(&params, &mut h_radio);
        if h_find != 0 {
            loop {
                if h_radio != 0 && h_radio != INVALID_HANDLE_VALUE {
                    let mut ri: BluetoothRadioInfo = zeroed();
                    ri.dw_size = size_of::<BluetoothRadioInfo>() as u32;
                    let name = if (api.get_radio_info)(h_radio, &mut ri) == 0 {
                        let s = wide_slice_to_string(&ri.sz_name);
                        if s.is_empty() { "Bluetooth Radio".into() } else { s }
                    } else {
                        "Bluetooth Radio".into()
                    };
                    radios.push(BtRadio {
                        name,
                        address: format_bt_mac(ri.address),
                        connectable: (api.is_connectable)(h_radio) != 0,
                        discoverable: (api.is_discoverable)(h_radio) != 0,
                    });

                    let sp = BluetoothDeviceSearchParams {
                        dw_size: size_of::<BluetoothDeviceSearchParams>() as u32,
                        f_return_authenticated: 1,
                        f_return_remembered: 1,
                        f_return_unknown: 0,
                        f_return_connected: 1,
                        f_issue_inquiry: 0,
                        c_timeout_multiplier: 1,
                        h_radio,
                    };
                    let mut di: BluetoothDeviceInfo = zeroed();
                    di.dw_size = size_of::<BluetoothDeviceInfo>() as u32;
                    let h_dev = (api.find_first_device)(&sp, &mut di);
                    if h_dev != 0 {
                        loop {
                            if seen_addr.insert(di.address) {
                                let nm = wide_slice_to_string(&di.sz_name);
                                devices.push(BtDevice {
                                    name: if nm.is_empty() { format_bt_mac(di.address) } else { nm },
                                    address: format_bt_mac(di.address),
                                    category: bt_major_class_label(di.ul_class_of_device),
                                    connected: di.f_connected != 0,
                                    remembered: di.f_remembered != 0,
                                    authenticated: di.f_authenticated != 0,
                                });
                            }
                            di = zeroed();
                            di.dw_size = size_of::<BluetoothDeviceInfo>() as u32;
                            if (api.find_next_device)(h_dev, &mut di) == 0 {
                                break;
                            }
                        }
                        let _ = (api.find_device_close)(h_dev);
                    }
                    let _ = CloseHandle(h_radio);
                }
                h_radio = 0;
                if (api.find_next_radio)(h_find, &mut h_radio) == 0 {
                    break;
                }
            }
            let _ = (api.find_radio_close)(h_find);
        }
    }

    devices.sort_by(|a, b| {
        b.connected
            .cmp(&a.connected)
            .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
    });

    BluetoothSnapshot {
        available: !radios.is_empty(),
        radios,
        devices,
    }
}

/// Enables or disables Bluetooth discovery on all local radios via `BluetoothEnableDiscovery`.
pub fn set_bluetooth_discoverable(enabled: bool) -> Result<usize, String> {
    let api = bt_api()?;
    let mut updated = 0usize;
    unsafe {
        let params = BluetoothFindRadioParams {
            dw_size: size_of::<BluetoothFindRadioParams>() as u32,
        };
        let mut h_radio: isize = 0;
        let h_find = (api.find_first_radio)(&params, &mut h_radio);
        if h_find == 0 {
            return Err("Bluetooth радиоадаптер не обнаружен".into());
        }
        loop {
            if h_radio != 0 && h_radio != INVALID_HANDLE_VALUE {
                if (api.enable_discovery)(h_radio, i32::from(enabled)) != 0 {
                    updated += 1;
                }
                let _ = CloseHandle(h_radio);
            }
            h_radio = 0;
            if (api.find_next_radio)(h_find, &mut h_radio) == 0 {
                break;
            }
        }
        let _ = (api.find_radio_close)(h_find);
    }
    Ok(updated)
}

pub fn bluetooth_json() -> String {
    let snap = query_bluetooth_snapshot();
    let radios: Vec<String> = snap
        .radios
        .iter()
        .map(|r| {
            format!(
                "{{\"name\":\"{}\",\"address\":\"{}\",\"connectable\":{},\"discoverable\":{}}}",
                json_escape(&r.name),
                json_escape(&r.address),
                r.connectable,
                r.discoverable
            )
        })
        .collect();
    let devs: Vec<String> = snap
        .devices
        .iter()
        .map(|d| {
            format!(
                "{{\"name\":\"{}\",\"address\":\"{}\",\"category\":\"{}\",\"connected\":{},\"remembered\":{},\"authenticated\":{}}}",
                json_escape(&d.name),
                json_escape(&d.address),
                d.category,
                d.connected,
                d.remembered,
                d.authenticated
            )
        })
        .collect();
    let connected_count = snap.devices.iter().filter(|d| d.connected).count();
    format!(
        "{{\"ok\":true,\"available\":{},\"connected_count\":{connected_count},\"radios\":[{}],\"devices\":[{}]}}",
        snap.available,
        radios.join(","),
        devs.join(",")
    )
}

// ============================================================================
// 7. NATIVE WIN32 VPN (`rasapi32.dll` + TUN/WireGuard/Ishen adapter detection)
// ============================================================================

const ERROR_BUFFER_TOO_SMALL: u32 = 603;

// `ras.h` uses `#include <pshpack4.h>` on Win64 (`RASENTRYNAMEW` = 1048 bytes, `RASCONNW` = 1388 bytes).
#[repr(C, packed(4))]
struct RasEntryNameW {
    dw_size: u32,
    sz_entry_name: [u16; 257],
    dw_flags: u32,
    sz_phonebook_path: [u16; 261],
}

#[repr(C, packed(4))]
struct RasConnW {
    dw_size: u32,
    hrasconn: isize,
    sz_entry_name: [u16; 257],
    sz_device_type: [u16; 17],
    sz_device_name: [u16; 129],
    sz_phonebook: [u16; 260],
    dw_sub_entry: u32,
    guid_entry: [u8; 16],
    dw_flags: u32,
    luid: u64,
    guid_correlation_id: [u8; 16],
}

type FnRasEnumEntriesW = unsafe extern "system" fn(
    *const u16,
    *const u16,
    *mut RasEntryNameW,
    *mut u32,
    *mut u32,
) -> u32;
type FnRasEnumConnectionsW =
    unsafe extern "system" fn(*mut RasConnW, *mut u32, *mut u32) -> u32;
type FnRasHangUpW = unsafe extern "system" fn(isize) -> u32;

struct RasApi {
    enum_entries: FnRasEnumEntriesW,
    enum_connections: FnRasEnumConnectionsW,
    hang_up: FnRasHangUpW,
}

unsafe impl Send for RasApi {}
unsafe impl Sync for RasApi {}

fn ras_api() -> Result<&'static RasApi, String> {
    static API: std::sync::OnceLock<Result<RasApi, String>> = std::sync::OnceLock::new();
    API.get_or_init(|| unsafe {
        let dll = to_wide_nul("rasapi32.dll");
        let h = LoadLibraryExW(dll.as_ptr(), 0, LOAD_LIBRARY_SEARCH_SYSTEM32);
        if h == 0 {
            return Err("rasapi32.dll unavailable".into());
        }
        macro_rules! sym {
            ($name:literal, $ty:ty) => {{
                let p = GetProcAddress(h, concat!($name, "\0").as_ptr());
                if p.is_null() {
                    return Err(concat!("rasapi32.dll missing ", $name).into());
                }
                std::mem::transmute::<*const c_void, $ty>(p)
            }};
        }
        Ok(RasApi {
            enum_entries: sym!("RasEnumEntriesW", FnRasEnumEntriesW),
            enum_connections: sym!("RasEnumConnectionsW", FnRasEnumConnectionsW),
            hang_up: sym!("RasHangUpW", FnRasHangUpW),
        })
    })
    .as_ref()
    .map_err(Clone::clone)
}

#[derive(Debug, Clone)]
pub struct VpnProfile {
    pub name: String,
    pub kind: &'static str, // "ras" | "tun"
    pub device: String,
    pub connected: bool,
}

fn ras_active_connections() -> Vec<(String, String, isize)> {
    let Ok(api) = ras_api() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    unsafe {
        let mut count = 16usize;
        for _ in 0..2 {
            let mut buf: Vec<RasConnW> = (0..count)
                .map(|_| {
                    let mut c: RasConnW = zeroed();
                    c.dw_size = size_of::<RasConnW>() as u32;
                    c
                })
                .collect();
            let mut cb = (buf.len() * size_of::<RasConnW>()) as u32;
            let mut n_conns = 0u32;
            let rc = (api.enum_connections)(buf.as_mut_ptr(), &mut cb, &mut n_conns);
            if rc == ERROR_BUFFER_TOO_SMALL && cb > 0 {
                count = (cb as usize).div_ceil(size_of::<RasConnW>()).clamp(1, 256);
                continue;
            }
            if rc == 0 {
                for item in buf.iter().take((n_conns as usize).min(buf.len())) {
                    let name_arr = std::ptr::addr_of!(item.sz_entry_name).read_unaligned();
                    let dev_arr = std::ptr::addr_of!(item.sz_device_name).read_unaligned();
                    let h = std::ptr::addr_of!(item.hrasconn).read_unaligned();
                    let name = wide_slice_to_string(&name_arr);
                    let dev = wide_slice_to_string(&dev_arr);
                    if !name.is_empty() {
                        out.push((name, dev, h));
                    }
                }
            }
            break;
        }
    }
    out
}

fn ras_saved_entries() -> Vec<String> {
    let Ok(api) = ras_api() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    unsafe {
        let mut count = 32usize;
        for _ in 0..2 {
            let mut buf: Vec<RasEntryNameW> = (0..count)
                .map(|_| {
                    let mut e: RasEntryNameW = zeroed();
                    e.dw_size = size_of::<RasEntryNameW>() as u32;
                    e
                })
                .collect();
            let mut cb = (buf.len() * size_of::<RasEntryNameW>()) as u32;
            let mut n_entries = 0u32;
            let rc = (api.enum_entries)(null(), null(), buf.as_mut_ptr(), &mut cb, &mut n_entries);
            if rc == ERROR_BUFFER_TOO_SMALL && cb > 0 {
                count = (cb as usize).div_ceil(size_of::<RasEntryNameW>()).clamp(1, 256);
                continue;
            }
            if rc == 0 {
                for item in buf.iter().take((n_entries as usize).min(buf.len())) {
                    let name_arr = std::ptr::addr_of!(item.sz_entry_name).read_unaligned();
                    let name = wide_slice_to_string(&name_arr);
                    if !name.is_empty() {
                        out.push(name);
                    }
                }
            }
            break;
        }
    }
    out
}

// Lightweight Win32 `GetAdaptersAddresses` probe for live WireGuard / Wintun / OpenVPN / Ishen VPN TUN adapters.
const AF_UNSPEC: u32 = 0;
const GAA_FLAG_SKIP_MULTICAST: u32 = 0x0004;
const GAA_FLAG_SKIP_DNS_SERVER: u32 = 0x0008;
const IF_OPER_STATUS_UP: u32 = 1;
const IF_TYPE_TUNNEL: u32 = 131;
const IF_TYPE_PROP_VIRTUAL: u32 = 53;

#[repr(C)]
struct IpAdapterAddressesHead {
    length: u32,
    if_index: u32,
    next: *const IpAdapterAddressesHead,
    adapter_name: *const u8,
    first_unicast: *const c_void,
    first_anycast: *const c_void,
    first_multicast: *const c_void,
    first_dns: *const c_void,
    dns_suffix: *const u16,
    description: *const u16,
    friendly_name: *const u16,
    physical_address: [u8; 8],
    physical_address_length: u32,
    flags: u32,
    mtu: u32,
    if_type: u32,
    oper_status: u32,
}

#[link(name = "iphlpapi")]
unsafe extern "system" {
    fn GetAdaptersAddresses(
        family: u32,
        flags: u32,
        reserved: *const c_void,
        adapterAddresses: *mut c_void,
        sizePointer: *mut u32,
    ) -> u32;
}

unsafe fn read_pwstr(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    unsafe {
        while len < 256 && *ptr.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
    }
}

fn detect_tun_vpn_adapters() -> Vec<VpnProfile> {
    let mut out = Vec::new();
    let flags = GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let mut size = 32 * 1024u32;
    let mut buf = vec![0u64; (size as usize).div_ceil(8)];
    let rc = unsafe {
        let r = GetAdaptersAddresses(AF_UNSPEC, flags, null(), buf.as_mut_ptr().cast(), &mut size);
        if r == 111 /* ERROR_BUFFER_OVERFLOW */ && size > 0 && size <= 2 * 1024 * 1024 {
            buf.resize((size as usize).div_ceil(8), 0);
            GetAdaptersAddresses(AF_UNSPEC, flags, null(), buf.as_mut_ptr().cast(), &mut size)
        } else {
            r
        }
    };
    let head_size = size_of::<IpAdapterAddressesHead>();
    if rc != 0 || (size as usize) < head_size {
        return out;
    }
    let buf_start = buf.as_ptr() as usize;
    let buf_end = buf_start.saturating_add((buf.len() * size_of::<u64>()).min(size as usize));
    unsafe {
        let mut cur = buf.as_ptr().cast::<IpAdapterAddressesHead>();
        let mut guard = 0usize;
        while !cur.is_null() && guard < 256 {
            let addr = cur as usize;
            if !cur.is_aligned() || addr < buf_start || addr.saturating_add(head_size) > buf_end {
                break;
            }
            guard += 1;
            let a = &*cur;
            let friendly = read_pwstr(a.friendly_name);
            let desc = read_pwstr(a.description);
            let low = format!("{friendly} {desc}").to_ascii_lowercase();
            let looks_vpn = low.contains("wintun")
                || low.contains("wireguard")
                || low.contains("amnezia")
                || low.contains("openvpn")
                || low.contains("sing-box")
                || low.contains("xray")
                || low.contains("ishen")
                || low.contains("tailscale")
                || low.contains("zerotier")
                || low.contains("nordlynx")
                || low.contains("proton")
                || low.contains("vpn")
                || a.if_type == IF_TYPE_PROP_VIRTUAL
                || (a.if_type == IF_TYPE_TUNNEL
                    && !low.contains("teredo")
                    && !low.contains("isatap")
                    && !low.contains("6to4"));
            if looks_vpn && !friendly.is_empty() {
                out.push(VpnProfile {
                    name: friendly,
                    kind: "tun",
                    device: desc,
                    connected: a.oper_status == IF_OPER_STATUS_UP,
                });
            }
            cur = a.next;
        }
    }
    out
}

/// Lists all Windows RAS VPN profiles (`rasapi32.dll`) AND detected TUN/WireGuard/Ishen VPN adapters.
pub fn list_vpn_profiles() -> Vec<VpnProfile> {
    let active = ras_active_connections();
    let entries = ras_saved_entries();
    let mut seen: HashSet<String> = HashSet::new();
    let mut out = Vec::new();

    for (name, dev, _) in &active {
        let k = name.to_ascii_lowercase();
        if seen.insert(k) {
            out.push(VpnProfile {
                name: name.clone(),
                kind: "ras",
                device: dev.clone(),
                connected: true,
            });
        }
    }
    for name in entries {
        let k = name.to_ascii_lowercase();
        if seen.insert(k) {
            out.push(VpnProfile {
                name,
                kind: "ras",
                device: "Windows RAS/VPN".into(),
                connected: false,
            });
        }
    }
    for tun in detect_tun_vpn_adapters() {
        let k = tun.name.to_ascii_lowercase();
        if seen.insert(k) {
            out.push(tun);
        }
    }

    out.sort_by(|a, b| {
        b.connected
            .cmp(&a.connected)
            .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
    });
    out
}

/// Connects a saved Windows RAS VPN profile by exact verified entry name (no shell injection).
pub fn connect_ras_vpn(entry_name: &str) -> Result<String, String> {
    use std::os::windows::process::CommandExt;
    use std::process::Stdio;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let target = entry_name.trim();
    if target.is_empty()
        || target.len() > 256
        || target.contains(['\0', '\r', '\n'])
        || target.starts_with('/')
        || target.starts_with('-')
    {
        return Err("некорректное имя VPN-профиля".into());
    }
    let saved = ras_saved_entries();
    let exact = saved
        .into_iter()
        .find(|e| e.eq_ignore_ascii_case(target))
        .ok_or_else(|| format!("Windows RAS VPN профиль '{target}' не найден"))?;
    if exact.starts_with('/') || exact.starts_with('-') {
        return Err("имя VPN-профиля не может начинаться с '/' или '-'".into());
    }
    let out = std::process::Command::new("rasdial.exe")
        .arg(&exact)
        .stdin(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("rasdial.exe: {e}"))?;
    if out.status.success() {
        Ok(format!("VPN '{exact}' подключён"))
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let msg = if !stderr.trim().is_empty() {
            stderr.trim()
        } else {
            stdout.trim()
        };
        Err(format!("не удалось подключить VPN '{exact}': {msg}"))
    }
}

/// Disconnects an active Windows RAS VPN connection natively via `rasapi32.dll::RasHangUpW`.
pub fn disconnect_ras_vpn(entry_name: &str) -> Result<String, String> {
    let api = ras_api()?;
    let target = entry_name.trim();
    let active = ras_active_connections();
    let matched = active
        .into_iter()
        .find(|(n, _, _)| target.is_empty() || n.eq_ignore_ascii_case(target))
        .ok_or_else(|| {
            if target.is_empty() {
                "нет активных Windows RAS VPN соединений".into()
            } else {
                format!("активное RAS VPN соединение '{target}' не найдено")
            }
        })?;
    let rc = unsafe { (api.hang_up)(matched.2) };
    if rc == 0 {
        Ok(format!("VPN '{}' отключён", matched.0))
    } else {
        Err(format!("RasHangUpW({}) вернул ошибку {rc}", matched.0))
    }
}

pub fn vpn_json() -> String {
    let profiles = list_vpn_profiles();
    let active_count = profiles.iter().filter(|p| p.connected).count();
    let rows: Vec<String> = profiles
        .iter()
        .map(|p| {
            format!(
                "{{\"name\":\"{}\",\"kind\":\"{}\",\"device\":\"{}\",\"connected\":{}}}",
                json_escape(&p.name),
                p.kind,
                json_escape(&p.device),
                p.connected
            )
        })
        .collect();
    format!(
        "{{\"ok\":true,\"active_count\":{active_count},\"profiles\":[{}]}}",
        rows.join(",")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn win64_os_native_struct_sizes_match_sdk() {
        assert_eq!(size_of::<DisplayDeviceW>(), 840);
        assert_eq!(size_of::<TokenPrivileges>(), 16);
        assert_eq!(size_of::<WlanInterfaceInfo>(), 532);
        assert_eq!(size_of::<WlanAvailableNetwork>(), 628);
        assert_eq!(size_of::<WlanConnectionParameters>(), 40);
        assert_eq!(size_of::<BluetoothFindRadioParams>(), 4);
        assert_eq!(size_of::<BluetoothRadioInfo>(), 520);
        assert_eq!(size_of::<BluetoothDeviceSearchParams>(), 40);
        assert_eq!(size_of::<BluetoothDeviceInfo>(), 560);
        assert_eq!(size_of::<RasEntryNameW>(), 1048);
        assert_eq!(size_of::<RasConnW>(), 1388);
        assert_eq!(size_of::<DisplayConfigPathInfo>(), 72);
        assert_eq!(size_of::<DisplayConfigModeInfo>(), 64);
        assert_eq!(std::mem::align_of::<DisplayConfigModeInfo>(), 8);
        assert_eq!(size_of::<DisplayConfigDeviceInfoHeader>(), 20);
        assert_eq!(size_of::<DisplayConfigGetAdvancedColorInfo>(), 32);
        assert_eq!(size_of::<DisplayBrightnessIoctl>(), 3);
    }

    #[test]
    fn hdr_lcd_and_altgr_live_probes_run_safely() {
        let (hdr, paths) = query_display_hdr_status();
        assert!(hdr <= paths);
        let _lcd = query_laptop_lcd_brightness();
        let _altgr = detect_altgr_keyboard_layout();
    }

    #[test]
    fn bluetooth_and_vpn_live_queries_and_mac_format_work() {
        assert_eq!(format_bt_mac(0x0000_AABB_CCDD_EEFF), "AA:BB:CC:DD:EE:FF");
        assert_eq!(bt_major_class_label(0x0004_0400), "Audio");
        let _bt = query_bluetooth_snapshot();
        let _vpn = list_vpn_profiles();
    }

    #[test]
    fn power_action_parser_covers_ru_and_en() {
        assert_eq!(PowerAction::parse("сон"), Some(PowerAction::Sleep));
        assert_eq!(PowerAction::parse("перезагрузка"), Some(PowerAction::Reboot));
        assert_eq!(PowerAction::parse("выключение"), Some(PowerAction::Shutdown));
        assert_eq!(PowerAction::parse("lock"), Some(PowerAction::Lock));
        assert_eq!(PowerAction::parse("invalid"), None);
    }

    #[test]
    fn enumerates_installed_apps_and_usb_drives_without_panic() {
        let apps = list_installed_apps();
        assert!(!apps.is_empty(), "Windows machine must report installed apps");
        let _usb = list_removable_usb_drives();
    }

    #[test]
    fn top_docked_taskbar_detection_protects_win10_top_bar_only() {
        let primary = OsRect {
            left: 0,
            top: 0,
            right: 1920,
            bottom: 1080,
        };
        let secondary_right = OsRect {
            left: 1920,
            top: 0,
            right: 3840,
            bottom: 1080,
        };
        let secondary_below = OsRect {
            left: 0,
            top: 1080,
            right: 1920,
            bottom: 2160,
        };

        // Standard 1-row and 2-row Windows 10 top-docked taskbars on primary monitor -> protected
        let top_bar = OsRect {
            left: 0,
            top: 0,
            right: 1920,
            bottom: 40,
        };
        assert!(is_top_docked_taskbar_on_monitor(primary, top_bar));
        assert!(is_top_docked_taskbar_on_monitor(
            primary,
            OsRect {
                left: 0,
                top: 0,
                right: 1920,
                bottom: 80,
            }
        ));
        // Must NOT match adjacent right monitor (even with 2px overhang)
        assert!(!is_top_docked_taskbar_on_monitor(secondary_right, top_bar));
        assert!(!is_top_docked_taskbar_on_monitor(
            secondary_right,
            OsRect {
                left: 0,
                top: 0,
                right: 1922,
                bottom: 40,
            }
        ));

        // Bottom-, left-, and right-docked taskbars -> NOT top-docked
        let bottom_bar = OsRect {
            left: 0,
            top: 1040,
            right: 1920,
            bottom: 1080,
        };
        assert!(!is_top_docked_taskbar_on_monitor(primary, bottom_bar));
        // Upper monitor's bottom taskbar touching or slightly overhanging lower monitor's top edge -> NOT top-docked on lower monitor
        assert!(!is_top_docked_taskbar_on_monitor(secondary_below, bottom_bar));
        assert!(!is_top_docked_taskbar_on_monitor(
            secondary_below,
            OsRect {
                left: 0,
                top: 1040,
                right: 1920,
                bottom: 1082,
            }
        ));
        assert!(!is_top_docked_taskbar_on_monitor(
            primary,
            OsRect {
                left: 0,
                top: 0,
                right: 62,
                bottom: 1080,
            }
        ));
        assert!(!is_top_docked_taskbar_on_monitor(
            primary,
            OsRect {
                left: 1858,
                top: 0,
                right: 1920,
                bottom: 1080,
            }
        ));

        // Empty / inverted rects fail closed
        assert!(!is_top_docked_taskbar_on_monitor(
            primary,
            OsRect {
                left: 0,
                top: 0,
                right: 0,
                bottom: 0,
            }
        ));
    }

    #[test]
    fn shutdown_fallback_never_passes_force_flag() {
        let reboot = power_shutdown_fallback_args(PowerAction::Reboot).expect("reboot args");
        assert_eq!(reboot, &["/r", "/t", "0"]);
        assert!(!reboot.iter().any(|a| a.eq_ignore_ascii_case("/f")));

        let shutdown = power_shutdown_fallback_args(PowerAction::Shutdown).expect("shutdown args");
        assert_eq!(shutdown, &["/s", "/t", "0"]);
        assert!(!shutdown.iter().any(|a| a.eq_ignore_ascii_case("/f")));

        assert_eq!(power_shutdown_fallback_args(PowerAction::Lock), None);
        assert_eq!(power_shutdown_fallback_args(PowerAction::Sleep), None);
    }
}
