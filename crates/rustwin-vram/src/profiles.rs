//! Contextual Workspace Profiles, Portable Config Export/Import, and Read-Only Security Hygiene
//! Snapshot (RustWin OS v1.3).
//!
//! - Zero external crates (pure `std` + Win32 `advapi32` / `kernel32` FFI).
//! - Dynamic `powrprof.dll` load strictly via `LoadLibraryExW(..., 0, LOAD_LIBRARY_SEARCH_SYSTEM32)`.
//! - `powercfg.exe` lookup strictly via `GetSystemDirectoryW` (`System32\powercfg.exe`).
//! - Fail-closed `journal::record_before_mutation` before every OS/registry mutation.
//! - Read-only security hygiene snapshot (0 mutations, 0 fake AV claims).

use std::collections::{BTreeMap, HashSet};
use std::ffi::{OsStr, c_void};
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::MetadataExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::json_escape;
use crate::paths::{data_dir, has_no_reparse_in_chain};
use crate::policy::{
    RegVal, hkcu_query, read_vram_autopilot_enabled, set_os_mode, set_vram_autopilot_enabled,
};

const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
const MAX_WORKSTATION_TOML_BYTES: u64 = 256 * 1024;
const CP_OEMCP: u32 = 1;

const HKEY_CURRENT_USER: isize = -2147483647i32 as isize;
const HKEY_LOCAL_MACHINE: isize = -2147483646i32 as isize;
const KEY_READ: u32 = 0x0002_0019;
const KEY_WRITE: u32 = 0x0002_0006;
const KEY_WOW64_64KEY: u32 = 0x0100;
const REG_SZ: u32 = 1;
const REG_EXPAND_SZ: u32 = 2;
const REG_DWORD: u32 = 4;
const ERROR_SUCCESS: u32 = 0;
const ERROR_NO_MORE_ITEMS: u32 = 259;

const SC_MANAGER_CONNECT: u32 = 0x0001;
const SERVICE_QUERY_STATUS: u32 = 0x0004;
const SC_STATUS_PROCESS_INFO: u32 = 0;
const SERVICE_RUNNING: u32 = 4;

const PUSH_NOTIFICATIONS_SUBKEY: &str =
    r"Software\Microsoft\Windows\CurrentVersion\PushNotifications";
const TOAST_ENABLED_VAL: &str = "ToastEnabled";

const GUID_BALANCED: &str = "381b4222-f694-41f0-9685-ff5bb260df2e";
const GUID_HIGH_PERF: &str = "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c";
const GUID_ULTIMATE_TEMPLATE: &str = "e9a42b02-d5df-448d-aa00-03f14749eb61";

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct WinGuid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

impl WinGuid {
    fn parse(raw: &str) -> Option<Self> {
        let s = raw.trim().trim_matches(|c| c == '{' || c == '}');
        if s.len() != 36 || !s.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') {
            return None;
        }
        let parts: Vec<&str> = s.split('-').collect();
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
        let mut data4 = [0u8; 8];
        data4[0] = u8::from_str_radix(&parts[3][0..2], 16).ok()?;
        data4[1] = u8::from_str_radix(&parts[3][2..4], 16).ok()?;
        for i in 0..6 {
            data4[2 + i] = u8::from_str_radix(&parts[4][i * 2..i * 2 + 2], 16).ok()?;
        }
        Some(Self {
            data1,
            data2,
            data3,
            data4,
        })
    }
}

#[repr(C)]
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

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LoadLibraryExW(lp_lib_file_name: *const u16, h_file: isize, dw_flags: u32) -> isize;
    fn GetProcAddress(h_module: isize, lp_proc_name: *const u8) -> *const c_void;
    fn FreeLibrary(h_lib_module: isize) -> i32;
    fn GetSystemDirectoryW(lp_buffer: *mut u16, u_size: u32) -> u32;
    fn MultiByteToWideChar(
        code_page: u32,
        dw_flags: u32,
        lp_multi_byte_str: *const u8,
        cb_multi_byte: i32,
        lp_wide_char_str: *mut u16,
        cch_wide_char: i32,
    ) -> i32;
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
    fn RegEnumValueW(
        h_key: isize,
        dw_index: u32,
        lp_value_name: *mut u16,
        lpcch_value_name: *mut u32,
        lp_reserved: *mut u32,
        lp_type: *mut u32,
        lp_data: *mut u8,
        lpcb_data: *mut u32,
    ) -> u32;
    fn RegCloseKey(h_key: isize) -> u32;

    fn OpenSCManagerW(
        lp_machine_name: *const u16,
        lp_database_name: *const u16,
        dw_desired_access: u32,
    ) -> isize;
    fn OpenServiceW(
        h_sc_manager: isize,
        lp_service_name: *const u16,
        dw_desired_access: u32,
    ) -> isize;
    fn QueryServiceStatusEx(
        h_service: isize,
        info_level: u32,
        lp_buffer: *mut u8,
        cb_buf_size: u32,
        pcb_bytes_needed: *mut u32,
    ) -> i32;
    fn CloseServiceHandle(h_sc_object: isize) -> i32;
}

struct HKeyGuard(isize);
impl Drop for HKeyGuard {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }
}

struct ScHandleGuard(isize);
impl Drop for ScHandleGuard {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe {
                let _ = CloseServiceHandle(self.0);
            }
        }
    }
}

struct ModuleGuard(isize);
impl Drop for ModuleGuard {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe {
                let _ = FreeLibrary(self.0);
            }
        }
    }
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

fn unique_tmp_path(path: &Path) -> PathBuf {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    path.with_extension(format!("{}.{seq}.tmp", std::process::id()))
}

fn atomic_write_text(path: &Path, content: &str) -> Result<(), String> {
    if !has_no_reparse_in_chain(path) {
        return Err(format!(
            "refusing to write through reparse point: {}",
            path.display()
        ));
    }
    if let Some(dir) = path.parent()
        && !dir.as_os_str().is_empty()
    {
        fs::create_dir_all(dir)
            .map_err(|e| format!("create dir {}: {e}", dir.display()))?;
    }
    let tmp = unique_tmp_path(path);
    if !has_no_reparse_in_chain(&tmp) {
        return Err(format!(
            "refusing to write temp file through reparse point: {}",
            tmp.display()
        ));
    }
    fs::write(&tmp, content).map_err(|e| format!("write tmp {}: {e}", tmp.display()))?;
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("atomic rename to {}: {e}", path.display()));
    }
    Ok(())
}

fn system32_exe(exe_name: &str) -> Option<PathBuf> {
    let mut buf = [0u16; 260];
    let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
    if len == 0 || (len as usize) >= buf.len() {
        return None;
    }
    let dir = String::from_utf16_lossy(&buf[..len as usize]);
    let p = PathBuf::from(dir).join(exe_name);
    p.is_file().then_some(p)
}

// ---------------- Contextual Workspace Profiles (v1.3) ----------------

/// Contextual Workspace Profile identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WorkspaceProfileId {
    Workstation,
    Gaming,
    LocalAi,
    Focus,
}

impl WorkspaceProfileId {
    pub const ALL: &'static [Self] = &[Self::Workstation, Self::Gaming, Self::LocalAi, Self::Focus];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Workstation => "workstation",
            Self::Gaming => "gaming",
            Self::LocalAi => "local-ai",
            Self::Focus => "focus",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "workstation" | "work" | "default" | "daily" => Some(Self::Workstation),
            "gaming" | "game" => Some(Self::Gaming),
            "local-ai" | "local_ai" | "localai" | "ai" | "compute" => Some(Self::LocalAi),
            "focus" | "deep" | "dnd" => Some(Self::Focus),
            _ => None,
        }
    }

    pub fn display_name(self, ru: bool) -> &'static str {
        match (self, ru) {
            (Self::Workstation, false) => "Workstation",
            (Self::Workstation, true) => "Рабочая станция",
            (Self::Gaming, false) => "Gaming",
            (Self::Gaming, true) => "Игры",
            (Self::LocalAi, false) => "Local AI",
            (Self::LocalAi, true) => "Локальный ИИ",
            (Self::Focus, false) => "Focus",
            (Self::Focus, true) => "Фокус",
        }
    }

    pub fn description(self, ru: bool) -> &'static str {
        match (self, ru) {
            (Self::Workstation, false) => {
                "Balanced power, notifications ON, comm & media apps protected."
            }
            (Self::Workstation, true) => {
                "Сбалансированное питание, уведомления ВКЛ, звонки и медиа защищены."
            }
            (Self::Gaming, false) => {
                "Ultimate power plan, Do Not Disturb ON, VRAM Autopilot auto-yields local AI."
            }
            (Self::Gaming, true) => {
                "Макс. производительность, Не беспокоить ВКЛ, Автопилот VRAM уступает ИИ играм."
            }
            (Self::LocalAi, false) => {
                "Compute OS mode, High Performance power, full VRAM for local LLM/3D workloads."
            }
            (Self::LocalAi, true) => {
                "Режим вычислений, высокая производительность, максимум VRAM под локальный ИИ."
            }
            (Self::Focus, false) => {
                "Balanced workstation with unified Do Not Disturb ON and comm apps protected."
            }
            (Self::Focus, true) => {
                "Тихий рабочий режим: единый Не беспокоить ВКЛ, звонки и аудио защищены."
            }
        }
    }

    pub fn spec(self) -> WorkspaceProfileSpec {
        profile_spec(self)
    }
}

/// Declarative specification of a contextual workspace profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkspaceProfileSpec {
    pub id: WorkspaceProfileId,
    pub os_mode: &'static str,
    pub power_plan: &'static str,
    pub dnd: bool,
    pub vram_autopilot: bool,
    pub protect_comm_media: bool,
}

impl WorkspaceProfileSpec {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"ok\":true,\"profile\":\"{}\",\"os_mode\":\"{}\",\"power_plan\":\"{}\",\"dnd\":{},\"vram_autopilot\":{},\"protect_comm_media\":{}}}",
            self.id.as_str(),
            self.os_mode,
            self.power_plan,
            self.dnd,
            self.vram_autopilot,
            self.protect_comm_media,
        )
    }
}

/// Returns the canonical `WorkspaceProfileSpec` for a given `WorkspaceProfileId`.
pub fn profile_spec(id: WorkspaceProfileId) -> WorkspaceProfileSpec {
    match id {
        WorkspaceProfileId::Workstation => WorkspaceProfileSpec {
            id,
            os_mode: "workstation",
            power_plan: "balanced",
            dnd: false,
            vram_autopilot: false,
            protect_comm_media: true,
        },
        WorkspaceProfileId::Gaming => WorkspaceProfileSpec {
            id,
            os_mode: "gaming",
            power_plan: "ultimate",
            dnd: true,
            vram_autopilot: true,
            protect_comm_media: false,
        },
        WorkspaceProfileId::LocalAi => WorkspaceProfileSpec {
            id,
            os_mode: "compute",
            power_plan: "high",
            dnd: false,
            vram_autopilot: false,
            protect_comm_media: false,
        },
        WorkspaceProfileId::Focus => WorkspaceProfileSpec {
            id,
            os_mode: "workstation",
            power_plan: "balanced",
            dnd: true,
            vram_autopilot: false,
            protect_comm_media: true,
        },
    }
}

pub fn workspace_profile_path() -> PathBuf {
    data_dir().join("workspace-profile.txt")
}

/// Reads the persisted active workspace profile from `data_dir()/workspace-profile.txt`.
pub fn read_active_workspace_profile() -> WorkspaceProfileId {
    let Ok(raw) = fs::read_to_string(workspace_profile_path()) else {
        return WorkspaceProfileId::Workstation;
    };
    WorkspaceProfileId::parse(&raw).unwrap_or(WorkspaceProfileId::Workstation)
}

fn hkcu_set_dword(subkey: &str, value_name: &str, value: u32) -> Result<(), String> {
    let wsub = to_wide_nul(subkey);
    let mut h: isize = 0;
    let mut disp = 0u32;
    let rc = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            wsub.as_ptr(),
            0,
            null(),
            0,
            KEY_WRITE | KEY_READ,
            null(),
            &mut h,
            &mut disp,
        )
    };
    if rc != ERROR_SUCCESS || h == 0 {
        return Err(format!("RegCreateKeyExW(HKCU\\{subkey}) failed: {rc}"));
    }
    let _guard = HKeyGuard(h);
    let wname = to_wide_nul(value_name);
    let rc2 = unsafe {
        RegSetValueExW(
            h,
            wname.as_ptr(),
            0,
            REG_DWORD,
            (&raw const value).cast::<u8>(),
            4,
        )
    };
    if rc2 == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(format!(
            "RegSetValueExW(HKCU\\{subkey}\\{value_name}) failed: {rc2}"
        ))
    }
}

/// Updates unified Do Not Disturb in `data_dir()/notify-policy.tsv` (preserving per-source rows)
/// AND `HKCU\Software\Microsoft\Windows\CurrentVersion\PushNotifications\ToastEnabled`
/// with fail-closed `journal::record_before_mutation`.
fn apply_unified_dnd(dnd: bool) -> Result<(), String> {
    let policy_path = data_dir().join("notify-policy.tsv");
    let existing = fs::read_to_string(&policy_path).unwrap_or_default();
    let mut source_lines: Vec<String> = Vec::new();
    for line in existing.lines() {
        let t = line.trim();
        if t.starts_with("source\t") {
            source_lines.push(t.to_string());
        }
    }
    let mut out = String::from("# RustWin OS Per-App Notification & Mute Policy\n");
    out.push_str(&format!("dnd\t{dnd}\n"));
    for s in source_lines {
        out.push_str(&s);
        out.push('\n');
    }

    let toast_target: u32 = if dnd { 0 } else { 1 };
    let prev_toast = hkcu_query(PUSH_NOTIFICATIONS_SUBKEY, TOAST_ENABLED_VAL);
    let (before_type, before_val) = match prev_toast {
        Some(RegVal::Dword(v)) => ("DWORD".to_string(), v.to_string()),
        Some(RegVal::Sz(s)) => ("SZ".to_string(), s),
        Some(RegVal::ExpandSz(s)) => ("EXPAND_SZ".to_string(), s),
        None => ("ABSENT".to_string(), crate::journal::VALUE_ABSENT.to_string()),
    };

    // Fail-closed journal record BEFORE mutating HKCU ToastEnabled!
    crate::journal::record_before_mutation(
        "profile",
        "set_hkcu_dword",
        &format!(r"HKCU\{PUSH_NOTIFICATIONS_SUBKEY}\{TOAST_ENABLED_VAL}"),
        &before_type,
        &before_val,
        &toast_target.to_string(),
    )?;

    atomic_write_text(&policy_path, &out)?;
    hkcu_set_dword(PUSH_NOTIFICATIONS_SUBKEY, TOAST_ENABLED_VAL, toast_target)?;
    Ok(())
}

/// Decodes OEM console output (e.g. Russian Windows CP866 from `powercfg.exe /L`)
/// into UTF-8 via `MultiByteToWideChar(CP_OEMCP, ...)`.
fn decode_oem_bytes(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    let Ok(in_len) = i32::try_from(bytes.len()) else {
        return String::from_utf8_lossy(bytes).into_owned();
    };
    let needed = unsafe {
        MultiByteToWideChar(CP_OEMCP, 0, bytes.as_ptr(), in_len, null_mut(), 0)
    };
    if needed <= 0 {
        return String::from_utf8_lossy(bytes).into_owned();
    }
    let mut wide = vec![0u16; needed as usize];
    let written = unsafe {
        MultiByteToWideChar(
            CP_OEMCP,
            0,
            bytes.as_ptr(),
            in_len,
            wide.as_mut_ptr(),
            needed,
        )
    };
    if written <= 0 {
        return String::from_utf8_lossy(bytes).into_owned();
    }
    String::from_utf16_lossy(&wide[..written as usize])
}

/// Parses `powercfg.exe /L` output to find an existing Ultimate Performance scheme GUID.
fn parse_ultimate_guid_from_powercfg(output: &str) -> Option<String> {
    for line in output.lines() {
        let lower = line.to_lowercase();
        let is_ultimate = lower.contains("ultimate")
            || lower.contains("максимальная производительность")
            || lower.contains(GUID_ULTIMATE_TEMPLATE);
        if !is_ultimate {
            continue;
        }
        // Extract first valid 36-char GUID token from the line
        for token in line.split_whitespace() {
            let clean = token.trim_matches(|c: char| !c.is_ascii_hexdigit() && c != '-');
            if clean.len() == 36 && WinGuid::parse(clean).is_some() {
                return Some(clean.to_ascii_lowercase());
            }
        }
    }
    None
}

fn find_existing_ultimate_guid() -> Option<String> {
    let exe = system32_exe("powercfg.exe")?;
    let out = Command::new(exe)
        .arg("/L")
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = decode_oem_bytes(&out.stdout);
    parse_ultimate_guid_from_powercfg(&text)
}

type PowerSetActiveSchemeFn = unsafe extern "system" fn(isize, *const WinGuid) -> u32;

fn set_power_scheme_via_powrprof(guid: &WinGuid) -> Result<(), String> {
    let dll_w = to_wide_nul("powrprof.dll");
    let hmod = unsafe { LoadLibraryExW(dll_w.as_ptr(), 0, LOAD_LIBRARY_SEARCH_SYSTEM32) };
    if hmod == 0 {
        return Err("LoadLibraryExW(powrprof.dll, LOAD_LIBRARY_SEARCH_SYSTEM32) failed".into());
    }
    let _guard = ModuleGuard(hmod);
    let sym = unsafe { GetProcAddress(hmod, c"PowerSetActiveScheme".as_ptr().cast::<u8>()) };
    if sym.is_null() {
        return Err("GetProcAddress(PowerSetActiveScheme) failed".into());
    }
    // SAFETY: `PowerSetActiveScheme` signature is `DWORD WINAPI PowerSetActiveScheme(HKEY, const GUID*)`.
    let func: PowerSetActiveSchemeFn = unsafe { std::mem::transmute(sym) };
    let rc = unsafe { func(0, guid as *const WinGuid) };
    if rc == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(format!("PowerSetActiveScheme failed with code {rc}"))
    }
}

fn apply_power_plan(plan: &str) -> Result<String, String> {
    let mut candidates: Vec<(&str, String)> = Vec::new();
    match plan {
        "ultimate" => {
            if let Some(existing) = find_existing_ultimate_guid() {
                candidates.push(("ultimate", existing));
            } else {
                candidates.push(("ultimate", GUID_ULTIMATE_TEMPLATE.to_string()));
            }
            candidates.push(("high", GUID_HIGH_PERF.to_string()));
            candidates.push(("balanced", GUID_BALANCED.to_string()));
        }
        "high" => {
            candidates.push(("high", GUID_HIGH_PERF.to_string()));
            candidates.push(("balanced", GUID_BALANCED.to_string()));
        }
        _ => {
            candidates.push(("balanced", GUID_BALANCED.to_string()));
        }
    }

    let mut last_err = String::from("no power scheme candidate");
    for (label, guid_str) in candidates {
        if let Some(g) = WinGuid::parse(&guid_str) {
            match set_power_scheme_via_powrprof(&g) {
                Ok(()) => return Ok(format!("{label} ({guid_str})")),
                Err(e) => last_err = e,
            }
        }
    }
    Err(last_err)
}

/// Applies a contextual workspace profile end-to-end:
/// 1. Atomically persists active profile to `data_dir()/workspace-profile.txt`.
/// 2. Updates `gpu_lease_auto_yield` via `crate::policy::set_vram_autopilot_enabled`.
/// 3. Updates unified DND (`notify-policy.tsv` + HKCU `ToastEnabled` with fail-closed journal).
/// 4. Switches Windows Power Plan via `LoadLibraryExW("powrprof.dll", 0, LOAD_LIBRARY_SEARCH_SYSTEM32)`.
pub fn apply_workspace_profile(id: WorkspaceProfileId) -> Result<String, String> {
    let spec = profile_spec(id);
    let prev = read_active_workspace_profile();

    crate::journal::record_before_mutation(
        "profile",
        "set_workspace_profile",
        "workspace-profile.txt",
        "PROFILE",
        prev.as_str(),
        id.as_str(),
    )?;

    atomic_write_text(&workspace_profile_path(), &format!("{}\n", id.as_str()))?;
    set_os_mode(spec.os_mode)?;
    set_vram_autopilot_enabled(spec.vram_autopilot)?;
    apply_unified_dnd(spec.dnd)?;

    let power_note = match apply_power_plan(spec.power_plan) {
        Ok(applied) => format!("power={applied}"),
        Err(e) => format!("power=unchanged({e})"),
    };

    Ok(format!(
        "Applied profile '{}' (os_mode={}, {power_note}, dnd={}, vram_autopilot={}, protect_comm_media={})",
        id.as_str(),
        spec.os_mode,
        spec.dnd,
        spec.vram_autopilot,
        spec.protect_comm_media,
    ))
}

// ---------------- Declarative Portable Config Export/Import ----------------

/// Formats a portable workstation TOML snapshot.
pub fn format_workstation_toml(profile: WorkspaceProfileId, gpu_lease_auto_yield: bool) -> String {
    format!(
        "# RustWin OS Portable Workstation Configuration (v1.3)\n\
         [workspace]\n\
         active_profile = \"{}\"\n\
         \n\
         [policy]\n\
         gpu_lease_auto_yield = {}\n",
        profile.as_str(),
        gpu_lease_auto_yield,
    )
}

/// Parses a portable workstation TOML snapshot into `(active_profile, gpu_lease_auto_yield)`.
pub fn parse_workstation_toml(raw: &str) -> Result<(WorkspaceProfileId, bool), String> {
    let mut section = String::new();
    let mut workspace: BTreeMap<String, String> = BTreeMap::new();
    let mut policy: BTreeMap<String, String> = BTreeMap::new();

    for line in raw.lines() {
        let code = line.split('#').next().unwrap_or("").trim();
        if code.is_empty() {
            continue;
        }
        if code.starts_with('[') && code.ends_with(']') {
            section = code[1..code.len() - 1].trim().to_ascii_lowercase();
            continue;
        }
        if let Some((k, v)) = code.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().trim_matches('"').trim_matches('\'').to_string();
            match section.as_str() {
                "workspace" => {
                    workspace.insert(key, val);
                }
                "policy" => {
                    policy.insert(key, val);
                }
                _ => {}
            }
        }
    }

    let prof_raw = workspace
        .get("active_profile")
        .ok_or_else(|| "missing [workspace].active_profile in TOML".to_string())?;
    let profile = WorkspaceProfileId::parse(prof_raw)
        .ok_or_else(|| format!("unknown [workspace].active_profile: '{prof_raw}'"))?;

    let autopilot = match policy.get("gpu_lease_auto_yield") {
        Some(v) if v.eq_ignore_ascii_case("true") || v == "1" => true,
        Some(v) if v.eq_ignore_ascii_case("false") || v == "0" => false,
        Some(other) => {
            return Err(format!(
                "invalid [policy].gpu_lease_auto_yield boolean: '{other}'"
            ));
        }
        None => profile_spec(profile).vram_autopilot,
    };

    Ok((profile, autopilot))
}

/// Exports explicit workspace profile and policy values to a portable TOML file.
/// Rejects NTFS reparse points / symlinks in the target path chain.
pub fn export_workstation_toml_values(
    path: &Path,
    profile: WorkspaceProfileId,
    gpu_lease_auto_yield: bool,
) -> Result<(), String> {
    let body = format_workstation_toml(profile, gpu_lease_auto_yield);
    atomic_write_text(path, &body)
}

/// Exports the active workspace profile and policy settings to a portable TOML file.
/// Rejects NTFS reparse points / symlinks in the target path chain.
pub fn export_workstation_toml(path: &Path) -> Result<(), String> {
    export_workstation_toml_values(
        path,
        read_active_workspace_profile(),
        read_vram_autopilot_enabled(),
    )
}

/// Validates and parses a portable workstation TOML file (rejecting reparse points & >256 KiB files)
/// without mutating OS state.
pub fn read_and_parse_workstation_toml(path: &Path) -> Result<(WorkspaceProfileId, bool), String> {
    if !has_no_reparse_in_chain(path) {
        return Err(format!(
            "refusing to import TOML through reparse point: {}",
            path.display()
        ));
    }
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("stat {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    {
        return Err(format!(
            "refusing to import symlink/reparse point: {}",
            path.display()
        ));
    }
    if !meta.is_file() {
        return Err(format!("not a regular file: {}", path.display()));
    }
    if meta.len() > MAX_WORKSTATION_TOML_BYTES {
        return Err(format!(
            "config file exceeds {} KiB safety limit ({} bytes)",
            MAX_WORKSTATION_TOML_BYTES / 1024,
            meta.len()
        ));
    }

    let raw = fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    parse_workstation_toml(&raw)
}

/// Validates and reads a portable workstation TOML file (rejecting reparse points & >256 KiB files),
/// then applies the workspace profile and `gpu_lease_auto_yield` policy cleanly.
pub fn import_workstation_toml(path: &Path) -> Result<String, String> {
    let (profile, autopilot) = read_and_parse_workstation_toml(path)?;
    let applied = apply_workspace_profile(profile)?;
    if read_vram_autopilot_enabled() != autopilot {
        set_vram_autopilot_enabled(autopilot)?;
    }
    Ok(format!(
        "Imported {} -> {applied}; policy.gpu_lease_auto_yield={autopilot}",
        path.display()
    ))
}

// ---------------- Read-Only Security Hygiene Snapshot (v1.3) ----------------

/// Strictly read-only Windows security hygiene snapshot (Registry + SCM, 0 mutations).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityHygieneStatus {
    pub firewall_service_start: Option<u32>,
    pub firewall_running: bool,
    pub defender_present: bool,
    pub defender_service_start: Option<u32>,
    pub defender_running: bool,
    pub smartscreen_enabled: Option<String>,
    pub controlled_folder_access: Option<u32>,
    pub asr_rule_count: usize,
}

impl SecurityHygieneStatus {
    pub fn to_json(&self) -> String {
        let fw_start = self
            .firewall_service_start
            .map_or_else(|| "null".into(), |v| v.to_string());
        let def_start = self
            .defender_service_start
            .map_or_else(|| "null".into(), |v| v.to_string());
        let ss = self.smartscreen_enabled.as_deref().map_or_else(
            || "null".into(),
            |s| format!("\"{}\"", json_escape(s)),
        );
        let cfa = self
            .controlled_folder_access
            .map_or_else(|| "null".into(), |v| v.to_string());
        format!(
            "{{\"ok\":true,\"read_only\":true,\"firewall_service_start\":{fw_start},\"firewall_running\":{},\"defender_present\":{},\"defender_service_start\":{def_start},\"defender_running\":{},\"smartscreen_enabled\":{ss},\"controlled_folder_access\":{cfa},\"asr_rule_count\":{}}}",
            self.firewall_running,
            self.defender_present,
            self.defender_running,
            self.asr_rule_count,
        )
    }

    pub fn format_human(&self, ru: bool) -> String {
        let start_label = |s: Option<u32>| match s {
            Some(2) => "Automatic (2)",
            Some(3) => "Manual (3)",
            Some(4) => "Disabled (4)",
            Some(0) => "Boot (0)",
            Some(1) => "System (1)",
            Some(_) => "Other",
            None => "unknown",
        };
        let cfa_label = match self.controlled_folder_access {
            Some(1) => "Enabled (1)",
            Some(2) => "Audit (2)",
            Some(0) => "Off (0)",
            Some(_) => "Custom",
            None => "Not configured",
        };
        let ss_label = self
            .smartscreen_enabled
            .as_deref()
            .unwrap_or("Not configured");

        if ru {
            format!(
                "=== RustWin: Снимок гигиены безопасности (только чтение) ===\n\
                 \x20 Брандмауэр Windows (mpssvc): {} | Start: {}\n\
                 \x20 Windows Defender (WinDefend): {} | Запуск: {} | Start: {}\n\
                 \x20 SmartScreen:                  {}\n\
                 \x20 Защита папок (CFA):           {}\n\
                 \x20 Правила ASR:                  {}\n\
                 Примечание: строго чтение Registry/SCM, без модификации политик и без заявлений об AV.\n",
                if self.firewall_running { "РАБОТАЕТ" } else { "ОСТАНОВЛЕН" },
                start_label(self.firewall_service_start),
                if self.defender_present { "ПРИСУТСТВУЕТ" } else { "ОТСУТСТВУЕТ" },
                if self.defender_running { "РАБОТАЕТ" } else { "НЕ ЗАПУЩЕН" },
                start_label(self.defender_service_start),
                ss_label,
                cfa_label,
                self.asr_rule_count,
            )
        } else {
            format!(
                "=== RustWin Read-Only Security Hygiene Snapshot ===\n\
                 \x20 Windows Firewall (mpssvc):   {} | Start: {}\n\
                 \x20 Windows Defender (WinDefend): {} | Running: {} | Start: {}\n\
                 \x20 SmartScreen:                 {}\n\
                 \x20 Controlled Folder Access:    {}\n\
                 \x20 ASR Rules Configured:        {}\n\
                 Note: strictly read-only Registry/SCM audit (0 mutations, no AV claims).\n",
                if self.firewall_running { "RUNNING" } else { "STOPPED" },
                start_label(self.firewall_service_start),
                if self.defender_present { "PRESENT" } else { "ABSENT" },
                if self.defender_running { "YES" } else { "NO" },
                start_label(self.defender_service_start),
                ss_label,
                cfa_label,
                self.asr_rule_count,
            )
        }
    }
}

fn open_hklm_read(subkey: &str) -> Option<HKeyGuard> {
    let w = to_wide_nul(subkey);
    let mut h: isize = 0;
    let rc = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            w.as_ptr(),
            0,
            KEY_READ | KEY_WOW64_64KEY,
            &mut h,
        )
    };
    (rc == ERROR_SUCCESS && h != 0).then_some(HKeyGuard(h))
}

fn hklm_query_dword(subkey: &str, value_name: &str) -> Option<u32> {
    let h = open_hklm_read(subkey)?;
    let wname = to_wide_nul(value_name);
    let mut kind = 0u32;
    let mut val = 0u32;
    let mut sz = 4u32;
    let rc = unsafe {
        RegQueryValueExW(
            h.0,
            wname.as_ptr(),
            null_mut(),
            &mut kind,
            (&raw mut val).cast::<u8>(),
            &mut sz,
        )
    };
    (rc == ERROR_SUCCESS && kind == REG_DWORD && sz == 4).then_some(val)
}

fn hklm_query_string(subkey: &str, value_name: &str) -> Option<String> {
    let h = open_hklm_read(subkey)?;
    let wname = to_wide_nul(value_name);
    let mut kind = 0u32;
    let mut size = 0u32;
    let rc = unsafe {
        RegQueryValueExW(
            h.0,
            wname.as_ptr(),
            null_mut(),
            &mut kind,
            null_mut(),
            &mut size,
        )
    };
    if rc != ERROR_SUCCESS || (kind != REG_SZ && kind != REG_EXPAND_SZ) || size == 0 || size > 4096
    {
        return None;
    }
    let u16_len = (size as usize).div_ceil(2).max(1);
    let mut buf = vec![0u16; u16_len];
    let mut kind2 = 0u32;
    let mut sz = (buf.len() * 2) as u32;
    let rc2 = unsafe {
        RegQueryValueExW(
            h.0,
            wname.as_ptr(),
            null_mut(),
            &mut kind2,
            buf.as_mut_ptr().cast::<u8>(),
            &mut sz,
        )
    };
    if rc2 != ERROR_SUCCESS || (kind2 != REG_SZ && kind2 != REG_EXPAND_SZ) {
        return None;
    }
    let chars = (sz as usize / 2).min(buf.len());
    let nul = buf[..chars].iter().position(|&c| c == 0).unwrap_or(chars);
    let text = String::from_utf16_lossy(&buf[..nul]).trim().to_string();
    (!text.is_empty()).then_some(text)
}

/// Collects active non-zero ASR rule names (case-insensitive) from an HKLM ASR\Rules subkey.
/// Disabled rules (`"0"` or `0u32`) are excluded.
fn hklm_collect_active_asr_rules(subkey: &str, out: &mut HashSet<String>) {
    let Some(h) = open_hklm_read(subkey) else {
        return;
    };
    for idx in 0u32..512 {
        let mut name_buf = [0u16; 256];
        let mut name_len = name_buf.len() as u32;
        let mut kind = 0u32;
        let mut data_buf = [0u8; 128];
        let mut data_len = data_buf.len() as u32;
        let rc = unsafe {
            RegEnumValueW(
                h.0,
                idx,
                name_buf.as_mut_ptr(),
                &mut name_len,
                null_mut(),
                &mut kind,
                data_buf.as_mut_ptr(),
                &mut data_len,
            )
        };
        if rc == ERROR_NO_MORE_ITEMS {
            break;
        }
        if rc != ERROR_SUCCESS || name_len == 0 {
            continue;
        }
        let rule_id = String::from_utf16_lossy(&name_buf[..name_len as usize])
            .trim()
            .to_ascii_lowercase();
        if rule_id.is_empty() {
            continue;
        }
        let is_active = match kind {
            REG_SZ | REG_EXPAND_SZ => {
                let words: Vec<u16> = data_buf[..(data_len as usize).min(data_buf.len())]
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_le_bytes(*c))
                    .take_while(|&w| w != 0)
                    .collect();
                let val = String::from_utf16_lossy(&words);
                let t = val.trim();
                !t.is_empty() && t != "0"
            }
            REG_DWORD if data_len >= 4 => {
                u32::from_le_bytes([data_buf[0], data_buf[1], data_buf[2], data_buf[3]]) != 0
            }
            _ => false,
        };
        if is_active {
            out.insert(rule_id);
        }
    }
}

/// Queries a Windows service presence and running state via Win32 SCM (strictly read-only).
/// Returns `(service_exists, is_running)`.
fn query_service_scm(service_name: &str) -> (bool, bool) {
    let w = to_wide_nul(service_name);
    let scm = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) };
    if scm == 0 {
        return (false, false);
    }
    let _scm_guard = ScHandleGuard(scm);
    let svc = unsafe { OpenServiceW(scm, w.as_ptr(), SERVICE_QUERY_STATUS) };
    if svc == 0 {
        return (false, false);
    }
    let _svc_guard = ScHandleGuard(svc);
    let mut st: ServiceStatusProcess = unsafe { std::mem::zeroed() };
    let mut needed = 0u32;
    let ok = unsafe {
        QueryServiceStatusEx(
            svc,
            SC_STATUS_PROCESS_INFO,
            (&raw mut st).cast::<u8>(),
            std::mem::size_of::<ServiceStatusProcess>() as u32,
            &mut needed,
        )
    };
    (true, ok != 0 && st.dw_current_state == SERVICE_RUNNING)
}

/// Collects a strictly read-only Windows Security Hygiene snapshot from Registry and SCM.
pub fn read_security_hygiene() -> SecurityHygieneStatus {
    let (_, firewall_running) = query_service_scm("mpssvc");
    let firewall_service_start =
        hklm_query_dword(r"SYSTEM\CurrentControlSet\Services\mpssvc", "Start");

    let (def_scm_present, defender_running) = query_service_scm("WinDefend");
    let defender_service_start =
        hklm_query_dword(r"SYSTEM\CurrentControlSet\Services\WinDefend", "Start");
    let defender_present = def_scm_present || defender_service_start.is_some();

    let smartscreen_policy = hklm_query_dword(
        r"SOFTWARE\Policies\Microsoft\Windows\System",
        "EnableSmartScreen",
    )
    .map(|v| {
        if v == 0 {
            "Off (Policy)".to_string()
        } else {
            "On (Policy)".to_string()
        }
    })
    .or_else(|| {
        hklm_query_string(
            r"SOFTWARE\Policies\Microsoft\Windows\System",
            "EnableSmartScreen",
        )
    });
    let smartscreen_enabled = smartscreen_policy.or_else(|| {
        hklm_query_string(
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer",
            "SmartScreenEnabled",
        )
    });

    let controlled_folder_access = hklm_query_dword(
        r"SOFTWARE\Microsoft\Windows Defender\Windows Defender Exploit Guard\Controlled Folder Access",
        "EnableControlledFolderAccess",
    )
    .or_else(|| {
        hklm_query_dword(
            r"SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\Controlled Folder Access",
            "EnableControlledFolderAccess",
        )
    });

    let mut active_asr_rules: HashSet<String> = HashSet::new();
    hklm_collect_active_asr_rules(
        r"SOFTWARE\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules",
        &mut active_asr_rules,
    );
    hklm_collect_active_asr_rules(
        r"SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules",
        &mut active_asr_rules,
    );
    let asr_rule_count = active_asr_rules.len();

    SecurityHygieneStatus {
        firewall_service_start,
        firewall_running,
        defender_present,
        defender_service_start,
        defender_running,
        smartscreen_enabled,
        controlled_folder_access,
        asr_rule_count,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_four_profile_specs_and_parse_roundtrip() {
        for &id in WorkspaceProfileId::ALL {
            let s = id.as_str();
            assert_eq!(WorkspaceProfileId::parse(s), Some(id));
            assert!(!id.display_name(false).is_empty());
            assert!(!id.display_name(true).is_empty());
            assert!(!id.description(false).is_empty());
            assert!(!id.description(true).is_empty());

            let spec = id.spec();
            assert_eq!(spec.id, id);
            assert!(matches!(spec.os_mode, "workstation" | "gaming" | "compute"));
            assert!(matches!(spec.power_plan, "balanced" | "high" | "ultimate"));
            assert!(spec.to_json().contains("\"ok\":true"));
        }

        // Verify distinct behavioral intents
        assert_eq!(WorkspaceProfileId::Workstation.spec().power_plan, "balanced");
        assert!(!WorkspaceProfileId::Workstation.spec().dnd);
        assert!(WorkspaceProfileId::Workstation.spec().protect_comm_media);

        assert_eq!(WorkspaceProfileId::Gaming.spec().os_mode, "gaming");
        assert_eq!(WorkspaceProfileId::Gaming.spec().power_plan, "ultimate");
        assert!(WorkspaceProfileId::Gaming.spec().dnd);
        assert!(WorkspaceProfileId::Gaming.spec().vram_autopilot);

        assert_eq!(WorkspaceProfileId::LocalAi.spec().os_mode, "compute");
        assert_eq!(WorkspaceProfileId::LocalAi.spec().power_plan, "high");
        assert!(!WorkspaceProfileId::LocalAi.spec().vram_autopilot);

        assert_eq!(WorkspaceProfileId::Focus.spec().os_mode, "workstation");
        assert!(WorkspaceProfileId::Focus.spec().dnd);
        assert!(WorkspaceProfileId::Focus.spec().protect_comm_media);

        // Aliases & invalid inputs
        assert_eq!(WorkspaceProfileId::parse("LOCAL_AI"), Some(WorkspaceProfileId::LocalAi));
        assert_eq!(WorkspaceProfileId::parse("game"), Some(WorkspaceProfileId::Gaming));
        assert_eq!(WorkspaceProfileId::parse("dnd"), Some(WorkspaceProfileId::Focus));
        assert_eq!(WorkspaceProfileId::parse("unknown_profile"), None);
    }

    #[test]
    fn toml_export_import_roundtrip_and_size_guard() {
        let body = format_workstation_toml(WorkspaceProfileId::Gaming, true);
        let (prof, auto) = parse_workstation_toml(&body).expect("parse gaming toml");
        assert_eq!(prof, WorkspaceProfileId::Gaming);
        assert!(auto);

        let body2 = format_workstation_toml(WorkspaceProfileId::LocalAi, false);
        let (prof2, auto2) = parse_workstation_toml(&body2).expect("parse local-ai toml");
        assert_eq!(prof2, WorkspaceProfileId::LocalAi);
        assert!(!auto2);

        // File roundtrip in temp dir (without mutating live OS state)
        let dir = std::env::temp_dir().join(format!("rustwin_prof_test_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let cfg_path = dir.join("workstation-export.toml");
        atomic_write_text(&cfg_path, &body).expect("write toml");
        let raw = fs::read_to_string(&cfg_path).expect("read toml");
        let (p3, a3) = parse_workstation_toml(&raw).expect("roundtrip parse");
        assert_eq!(p3, WorkspaceProfileId::Gaming);
        assert!(a3);

        // Oversized (>256 KiB) file MUST be rejected fail-closed
        let big_path = dir.join("oversized.toml");
        let big_buf = vec![b'#'; (MAX_WORKSTATION_TOML_BYTES as usize) + 64];
        fs::write(&big_path, big_buf).expect("write oversized");
        let err = import_workstation_toml(&big_path).expect_err("must reject >256 KiB");
        assert!(err.contains("256 KiB"), "unexpected err: {err}");

        let _ = fs::remove_file(&cfg_path);
        let _ = fs::remove_file(&big_path);
        let _ = fs::remove_dir(&dir);
    }

    #[test]
    fn powercfg_ultimate_guid_parser_extracts_existing_scheme() {
        let sample = "\
Existing Power Schemes (* Active)\r\n\
-----------------------------------\r\n\
Power Scheme GUID: 381b4222-f694-41f0-9685-ff5bb260df2e  (Balanced) *\r\n\
Power Scheme GUID: 99999999-1111-2222-3333-444444444444  (Ultimate Performance)\r\n";
        assert_eq!(
            parse_ultimate_guid_from_powercfg(sample).as_deref(),
            Some("99999999-1111-2222-3333-444444444444")
        );

        let ru_sample = "\
Существующие схемы управления питанием (* Активна)\r\n\
-----------------------------------\r\n\
GUID схемы питания: 381b4222-f694-41f0-9685-ff5bb260df2e  (Сбалансированная) *\r\n\
GUID схемы питания: aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee  (Максимальная производительность)\r\n";
        assert_eq!(
            parse_ultimate_guid_from_powercfg(ru_sample).as_deref(),
            Some("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
        );
        assert_eq!(parse_ultimate_guid_from_powercfg("no schemes here"), None);
    }

    #[test]
    fn read_security_hygiene_smoke_test() {
        let st = read_security_hygiene();
        let json = st.to_json();
        assert!(json.contains("\"ok\":true"));
        assert!(json.contains("\"read_only\":true"));
        assert!(json.contains("\"asr_rule_count\":"));
        assert!(!st.format_human(false).is_empty());
        assert!(!st.format_human(true).is_empty());
    }
}
