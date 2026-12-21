//! Native Win32 AppContainer + Job Object Sandbox & Windows Sandbox (`wsb.exe`) Honeypot
//! Configuration Generator.
//!
//! 100% pure-Rust `Apache-2.0`, zero external crates:
//! - Loads `userenv.dll` strictly via `LoadLibraryExW(..., 0, LOAD_LIBRARY_SEARCH_SYSTEM32)`.
//! - Creates/derives a zero-capability AppContainer SID (`CapabilityCount = 0`).
//! - Attaches `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES` (`0x0002_0009`) via
//!   `InitializeProcThreadAttributeList` / `UpdateProcThreadAttribute`.
//! - Launches child suspended with `EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW | CREATE_SUSPENDED`,
//!   assigns `PROCESS_INFORMATION.hProcess` to an anonymous Win32 Job Object
//!   (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` + optional `JOB_OBJECT_LIMIT_JOB_MEMORY`) BEFORE
//!   `ResumeThread`, and captures stdout/stderr via anonymous pipes capped at 64 KiB.
//! - Uses RAII guards for `FreeSid`, `CloseHandle`, `DeleteProcThreadAttributeList`, and `FreeLibrary`.

use std::ffi::{OsStr, OsString, c_void};
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::thread;

use crate::paths::has_no_reparse_in_chain;

const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;
const HRESULT_ERROR_ALREADY_EXISTS: i32 = 0x8007_00B7_u32 as i32;
const PROC_THREAD_ATTRIBUTE_HANDLE_LIST: usize = 0x0002_0002;
const PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES: usize = 0x0002_0009;

const EXTENDED_STARTUPINFO_PRESENT: u32 = 0x0008_0000;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const CREATE_SUSPENDED: u32 = 0x0000_0004;
const STARTF_USESTDHANDLES: u32 = 0x0000_0100;
const HANDLE_FLAG_INHERIT: u32 = 0x0000_0001;

const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: u32 = 9;
const JOB_OBJECT_LIMIT_JOB_MEMORY: u32 = 0x0000_0200;
const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;

const WAIT_OBJECT_0: u32 = 0x0000_0000;
const WAIT_TIMEOUT: u32 = 0x0000_0102;
const MAX_PIPE_CAPTURE_BYTES: usize = 64 * 1024;

/// Specification for launching a child process inside a zero-capability Win32 AppContainer
/// bounded by an anonymous Win32 Job Object.
#[derive(Debug, Clone)]
pub struct AppContainerSpec {
    pub profile_name: String,
    pub exe_path: PathBuf,
    pub args: Vec<String>,
    pub work_dir: Option<PathBuf>,
    pub timeout_ms: u32,
    pub memory_limit_mb: u64,
}

/// Result of a Win32 AppContainer execution.
#[derive(Debug, Clone)]
pub struct AppContainerResult {
    pub ok: bool,
    pub exit_code: Option<u32>,
    pub timed_out: bool,
    pub enforcement: &'static str,
    pub stdout: String,
    pub stderr: String,
    pub note: String,
}

impl AppContainerResult {
    fn err(note: impl Into<String>) -> Self {
        Self {
            ok: false,
            exit_code: None,
            timed_out: false,
            enforcement: "os_enforced_appcontainer",
            stdout: String::new(),
            stderr: String::new(),
            note: note.into(),
        }
    }
}

#[repr(C)]
struct SecurityAttributes {
    n_length: u32,
    lp_security_descriptor: *mut c_void,
    b_inherit_handle: i32,
}

#[repr(C)]
struct SecurityCapabilities {
    app_container_sid: *mut c_void,
    capabilities: *mut c_void,
    capability_count: u32,
    reserved: u32,
}

#[repr(C)]
struct StartupInfoW {
    cb: u32,
    lp_reserved: *mut u16,
    lp_desktop: *mut u16,
    lp_title: *mut u16,
    dw_x: u32,
    dw_y: u32,
    dw_x_size: u32,
    dw_y_size: u32,
    dw_x_count_chars: u32,
    dw_y_count_chars: u32,
    dw_fill_attribute: u32,
    dw_flags: u32,
    w_show_window: u16,
    cb_reserved2: u16,
    lp_reserved2: *mut u8,
    h_std_input: isize,
    h_std_output: isize,
    h_std_error: isize,
}

#[repr(C)]
struct StartupInfoExW {
    startup_info: StartupInfoW,
    lp_attribute_list: *mut c_void,
}

#[repr(C)]
struct ProcessInformation {
    h_process: isize,
    h_thread: isize,
    dw_process_id: u32,
    dw_thread_id: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct JobObjectBasicLimitInformation {
    per_process_user_time_limit: i64,
    per_job_user_time_limit: i64,
    limit_flags: u32,
    minimum_working_set_size: usize,
    maximum_working_set_size: usize,
    active_process_limit: u32,
    affinity: usize,
    priority_class: u32,
    scheduling_class: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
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
struct JobObjectExtendedLimitInformation {
    basic_limit_information: JobObjectBasicLimitInformation,
    io_info: IoCounters,
    process_memory_limit: usize,
    job_memory_limit: usize,
    peak_process_memory_used: usize,
    peak_job_memory_used: usize,
}

type CreateAppContainerProfileFn = unsafe extern "system" fn(
    psz_app_container_name: *const u16,
    psz_display_name: *const u16,
    psz_description: *const u16,
    p_capabilities: *const c_void,
    dw_capability_count: u32,
    pp_sid_app_container_sid: *mut *mut c_void,
) -> i32;

type DeriveAppContainerSidFn = unsafe extern "system" fn(
    psz_app_container_name: *const u16,
    ppsid_app_container_sid: *mut *mut c_void,
) -> i32;

type CreateProcessWExFn = unsafe extern "system" fn(
    lp_application_name: *const u16,
    lp_command_line: *mut u16,
    lp_process_attributes: *const c_void,
    lp_thread_attributes: *const c_void,
    b_inherit_handles: i32,
    dw_creation_flags: u32,
    lp_environment: *const c_void,
    lp_current_directory: *const u16,
    lp_startup_info: *const StartupInfoExW,
    lp_process_information: *mut ProcessInformation,
) -> i32;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LoadLibraryExW(lpLibFileName: *const u16, hFile: isize, dwFlags: u32) -> isize;
    fn GetProcAddress(hModule: isize, lpProcName: *const u8) -> *const c_void;
    fn FreeLibrary(hLibModule: isize) -> i32;

    fn InitializeProcThreadAttributeList(
        lpAttributeList: *mut c_void,
        dwAttributeCount: u32,
        dwFlags: u32,
        lpSize: *mut usize,
    ) -> i32;
    fn UpdateProcThreadAttribute(
        lpAttributeList: *mut c_void,
        dwFlags: u32,
        attribute: usize,
        lpValue: *mut c_void,
        cbSize: usize,
        lpPreviousValue: *mut c_void,
        lpReturnSize: *mut usize,
    ) -> i32;
    fn DeleteProcThreadAttributeList(lpAttributeList: *mut c_void);

    fn CreatePipe(
        hReadPipe: *mut isize,
        hWritePipe: *mut isize,
        lpPipeAttributes: *const SecurityAttributes,
        nSize: u32,
    ) -> i32;
    fn SetHandleInformation(hObject: isize, dwMask: u32, dwFlags: u32) -> i32;
    fn ReadFile(
        hFile: isize,
        lpBuffer: *mut u8,
        nNumberOfBytesToRead: u32,
        lpNumberOfBytesRead: *mut u32,
        lpOverlapped: *mut c_void,
    ) -> i32;

    fn CreateJobObjectW(lpJobAttributes: *const c_void, lpName: *const u16) -> isize;
    fn SetInformationJobObject(
        hJob: isize,
        jobObjectInformationClass: u32,
        lpJobObjectInformation: *const c_void,
        cbJobObjectInformationLength: u32,
    ) -> i32;
    fn AssignProcessToJobObject(hJob: isize, hProcess: isize) -> i32;
    fn TerminateJobObject(hJob: isize, uExitCode: u32) -> i32;
    fn ResumeThread(hThread: isize) -> u32;
    fn WaitForSingleObject(hHandle: isize, dwMilliseconds: u32) -> u32;
    fn GetExitCodeProcess(hProcess: isize, lpExitCode: *mut u32) -> i32;
    fn TerminateProcess(hProcess: isize, uExitCode: u32) -> i32;
    fn GetSystemDirectoryW(lpBuffer: *mut u16, uSize: u32) -> u32;
    fn GetLastError() -> u32;
    fn CloseHandle(hObject: isize) -> i32;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn FreeSid(pSid: *mut c_void) -> *mut c_void;
}

struct OwnedHandle(isize);
impl OwnedHandle {
    fn raw(&self) -> isize {
        self.0
    }
    fn into_raw(mut self) -> isize {
        let h = self.0;
        self.0 = 0;
        h
    }
}
impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: Valid Win32 kernel handle owned exclusively by this guard.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

struct LoadedLibrary(isize);
impl Drop for LoadedLibrary {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: Valid HMODULE loaded via `LoadLibraryExW`.
            unsafe {
                let _ = FreeLibrary(self.0);
            }
        }
    }
}

struct OwnedSid(*mut c_void);
impl Drop for OwnedSid {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: Valid SID returned by `CreateAppContainerProfile` or
            // `DeriveAppContainerSidFromAppContainerName`.
            unsafe {
                let _ = FreeSid(self.0);
            }
        }
    }
}

struct ProcThreadAttrList {
    _buf: Vec<usize>,
    ptr: *mut c_void,
}

impl ProcThreadAttrList {
    fn new(attribute_count: u32) -> Result<Self, String> {
        let mut size: usize = 0;
        // First call queries the required byte buffer size (returns 0 with ERROR_INSUFFICIENT_BUFFER).
        unsafe {
            let _ = InitializeProcThreadAttributeList(null_mut(), attribute_count, 0, &mut size);
        }
        if size == 0 {
            return Err(format!(
                "InitializeProcThreadAttributeList size query failed (err={})",
                unsafe { GetLastError() }
            ));
        }
        let words = size.div_ceil(size_of::<usize>());
        let mut buf = vec![0usize; words];
        let ptr = buf.as_mut_ptr().cast::<c_void>();
        // SAFETY: `ptr` points to an aligned buffer of at least `size` bytes.
        let ok = unsafe { InitializeProcThreadAttributeList(ptr, attribute_count, 0, &mut size) };
        if ok == 0 {
            return Err(format!(
                "InitializeProcThreadAttributeList failed (err={})",
                unsafe { GetLastError() }
            ));
        }
        Ok(Self { _buf: buf, ptr })
    }

    fn as_mut_ptr(&mut self) -> *mut c_void {
        self.ptr
    }
}

impl Drop for ProcThreadAttrList {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            // SAFETY: `self.ptr` was successfully initialized by `InitializeProcThreadAttributeList`.
            unsafe {
                DeleteProcThreadAttributeList(self.ptr);
            }
        }
    }
}

fn to_wide_nul(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(Some(0)).collect()
}

fn str_to_wide_nul(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

/// Enforces a strict local Windows drive path (`^[A-Za-z]:\\`), rejecting UNC (`\\`),
/// device namespaces (`\\.\`, `\??\`), verbatim prefixes (`\\?\`), NTFS alternate data streams
/// (`:` after index 1), `..` / `.` traversal segments, trailing dots or spaces on segments,
/// ASCII control characters (`< 0x20` or `0x7F`), and any NTFS reparse point in the chain.
pub(crate) fn validate_strict_local_drive_path(path: &Path, label: &str) -> Result<(), String> {
    let Some(s) = path.to_str() else {
        return Err(format!("{label}: non-UTF-8 path rejected"));
    };
    let bytes = s.as_bytes();
    if bytes.len() < 3
        || !bytes[0].is_ascii_alphabetic()
        || bytes[1] != b':'
        || bytes[2] != b'\\'
    {
        return Err(format!(
            "{label}: must be a strict local drive path (^[A-Za-z]:\\)"
        ));
    }
    if s.chars().any(|c| (c as u32) < 0x20 || c as u32 == 0x7F) {
        return Err(format!("{label}: control characters rejected"));
    }
    if s[2..].contains(':') {
        return Err(format!(
            "{label}: NTFS alternate data stream / extra colon rejected"
        ));
    }
    for seg in s[3..].split(['\\', '/']) {
        if seg.is_empty() {
            continue;
        }
        if seg == "." || seg == ".." {
            return Err(format!("{label}: relative traversal segment rejected"));
        }
        if seg.ends_with('.') || seg.ends_with(' ') {
            return Err(format!(
                "{label}: trailing dot or space in path segment rejected"
            ));
        }
    }
    if !has_no_reparse_in_chain(path) {
        return Err(format!(
            "{label}: reparse point / junction detected in path chain"
        ));
    }
    Ok(())
}

fn quote_win32_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.bytes().any(|b| matches!(b, b' ' | b'\t' | b'"')) {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push(ch);
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

fn build_cmdline(exe: &Path, args: &[String]) -> Vec<u16> {
    let mut cmd = quote_win32_arg(&exe.to_string_lossy());
    for a in args {
        cmd.push(' ');
        cmd.push_str(&quote_win32_arg(a));
    }
    str_to_wide_nul(&cmd)
}

fn create_or_derive_appcontainer_sid(profile_name: &str) -> Result<OwnedSid, String> {
    if profile_name.is_empty()
        || profile_name.len() > 64
        || !profile_name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err("invalid AppContainer profile name".into());
    }

    let dll_name = str_to_wide_nul("userenv.dll");
    // SAFETY: Loads system `userenv.dll` strictly from System32 (zero DLL search-order hijacking).
    let hmod = unsafe { LoadLibraryExW(dll_name.as_ptr(), 0, LOAD_LIBRARY_SEARCH_SYSTEM32) };
    if hmod == 0 {
        return Err(format!(
            "LoadLibraryExW(userenv.dll) failed (err={})",
            unsafe { GetLastError() }
        ));
    }
    let _lib = LoadedLibrary(hmod);

    let create_ptr =
        unsafe { GetProcAddress(hmod, c"CreateAppContainerProfile".as_ptr().cast()) };
    let derive_ptr = unsafe {
        GetProcAddress(
            hmod,
            c"DeriveAppContainerSidFromAppContainerName".as_ptr().cast(),
        )
    };
    if create_ptr.is_null() || derive_ptr.is_null() {
        return Err("userenv.dll missing AppContainer exports".into());
    }

    // SAFETY: Export signatures match documented Win32 `userenv.dll` functions.
    let create_profile: CreateAppContainerProfileFn = unsafe { std::mem::transmute(create_ptr) };
    let derive_sid: DeriveAppContainerSidFn = unsafe { std::mem::transmute(derive_ptr) };

    let w_name = str_to_wide_nul(profile_name);
    let w_disp = str_to_wide_nul("RustWin AppContainer Sandbox");
    let w_desc = str_to_wide_nul("Zero-capability isolated execution container");

    let mut sid: *mut c_void = null_mut();
    let hr = unsafe {
        create_profile(
            w_name.as_ptr(),
            w_disp.as_ptr(),
            w_desc.as_ptr(),
            null(),
            0,
            &mut sid,
        )
    };

    if hr == HRESULT_ERROR_ALREADY_EXISTS {
        sid = null_mut();
        let hr2 = unsafe { derive_sid(w_name.as_ptr(), &mut sid) };
        if hr2 < 0 || sid.is_null() {
            return Err(format!(
                "DeriveAppContainerSidFromAppContainerName failed (hr=0x{:08x})",
                hr2 as u32
            ));
        }
        return Ok(OwnedSid(sid));
    }

    if hr < 0 || sid.is_null() {
        return Err(format!(
            "CreateAppContainerProfile failed (hr=0x{:08x})",
            hr as u32
        ));
    }
    Ok(OwnedSid(sid))
}

fn create_pipe_pair() -> Result<(OwnedHandle, OwnedHandle), String> {
    let sa = SecurityAttributes {
        n_length: size_of::<SecurityAttributes>() as u32,
        lp_security_descriptor: null_mut(),
        b_inherit_handle: 1,
    };
    let mut read_h: isize = 0;
    let mut write_h: isize = 0;
    // SAFETY: Valid pointers for `CreatePipe`.
    let ok = unsafe { CreatePipe(&mut read_h, &mut write_h, &sa, 0) };
    if ok == 0 {
        return Err(format!("CreatePipe failed (err={})", unsafe {
            GetLastError()
        }));
    }
    let read_guard = OwnedHandle(read_h);
    let write_guard = OwnedHandle(write_h);

    // Ensure the child process does NOT inherit our read end of the pipe.
    let ok_flag = unsafe { SetHandleInformation(read_guard.raw(), HANDLE_FLAG_INHERIT, 0) };
    if ok_flag == 0 {
        return Err(format!("SetHandleInformation failed (err={})", unsafe {
            GetLastError()
        }));
    }
    Ok((read_guard, write_guard))
}

fn drain_pipe_bounded(read_handle: isize, cap: usize) -> Vec<u8> {
    let _guard = OwnedHandle(read_handle);
    let mut captured = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let mut n_read: u32 = 0;
        // SAFETY: `buf` is valid for `buf.len()` bytes; `read_handle` is owned by `_guard`.
        let ok = unsafe {
            ReadFile(
                read_handle,
                buf.as_mut_ptr(),
                buf.len() as u32,
                &mut n_read,
                null_mut(),
            )
        };
        if ok == 0 || n_read == 0 {
            break;
        }
        let chunk = &buf[..n_read as usize];
        if captured.len() < cap {
            let take = (cap - captured.len()).min(chunk.len());
            captured.extend_from_slice(&chunk[..take]);
        }
        // Keep draining after cap is reached so the child never blocks on a full pipe.
    }
    captured
}

/// Launches `spec.exe_path` inside a zero-capability Win32 AppContainer bound to an anonymous
/// Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` + optional `JobMemoryLimit`).
pub fn run_in_appcontainer(spec: &AppContainerSpec) -> AppContainerResult {
    if let Err(e) = validate_strict_local_drive_path(&spec.exe_path, "exe_path") {
        return AppContainerResult::err(e);
    }
    if !spec.exe_path.is_file() {
        return AppContainerResult::err(format!(
            "executable not found: {}",
            spec.exe_path.display()
        ));
    }
    if let Some(ref wd) = spec.work_dir {
        if let Err(e) = validate_strict_local_drive_path(wd, "work_dir") {
            return AppContainerResult::err(e);
        }
        if !wd.is_dir() {
            return AppContainerResult::err(format!(
                "work_dir is not an existing directory: {}",
                wd.display()
            ));
        }
    }

    let sid = match create_or_derive_appcontainer_sid(&spec.profile_name) {
        Ok(s) => s,
        Err(e) => return AppContainerResult::err(e),
    };

    let (out_read, out_write) = match create_pipe_pair() {
        Ok(p) => p,
        Err(e) => return AppContainerResult::err(e),
    };
    let (err_read, err_write) = match create_pipe_pair() {
        Ok(p) => p,
        Err(e) => return AppContainerResult::err(e),
    };

    // Declare attribute backing buffers BEFORE `ProcThreadAttrList` so Rust's reverse drop order
    // guarantees `DeleteProcThreadAttributeList` runs BEFORE `sec_caps` and `inherit_list` drop.
    let mut sec_caps = SecurityCapabilities {
        app_container_sid: sid.0,
        capabilities: null_mut(),
        capability_count: 0,
        reserved: 0,
    };
    let mut inherit_list: [isize; 2] = [out_write.raw(), err_write.raw()];

    let mut attr_list = match ProcThreadAttrList::new(2) {
        Ok(l) => l,
        Err(e) => return AppContainerResult::err(e),
    };

    // SAFETY: `sec_caps`, `sid`, and `inherit_list` outlive `attr_list` and `CreateProcessW`.
    let attr_sec_ok = unsafe {
        UpdateProcThreadAttribute(
            attr_list.as_mut_ptr(),
            0,
            PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
            (&mut sec_caps as *mut SecurityCapabilities).cast(),
            size_of::<SecurityCapabilities>(),
            null_mut(),
            null_mut(),
        )
    };
    if attr_sec_ok == 0 {
        return AppContainerResult::err(format!(
            "UpdateProcThreadAttribute(SECURITY_CAPABILITIES) failed (err={})",
            unsafe { GetLastError() }
        ));
    }

    // Restrict handle inheritance strictly to `[out_write, err_write]` — zero parent handle leaks.
    let attr_handles_ok = unsafe {
        UpdateProcThreadAttribute(
            attr_list.as_mut_ptr(),
            0,
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            inherit_list.as_mut_ptr().cast(),
            size_of::<[isize; 2]>(),
            null_mut(),
            null_mut(),
        )
    };
    if attr_handles_ok == 0 {
        return AppContainerResult::err(format!(
            "UpdateProcThreadAttribute(HANDLE_LIST) failed (err={})",
            unsafe { GetLastError() }
        ));
    }

    // Create anonymous Job Object with KILL_ON_JOB_CLOSE + optional JobMemoryLimit.
    let job_h = unsafe { CreateJobObjectW(null(), null()) };
    if job_h == 0 {
        return AppContainerResult::err(format!(
            "CreateJobObjectW failed (err={})",
            unsafe { GetLastError() }
        ));
    }
    let job = OwnedHandle(job_h);

    let mut job_info: JobObjectExtendedLimitInformation = unsafe { zeroed() };
    job_info.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if spec.memory_limit_mb > 0 {
        let limit_bytes = (spec.memory_limit_mb as usize).saturating_mul(1024 * 1024);
        if limit_bytes > 0 {
            job_info.basic_limit_information.limit_flags |= JOB_OBJECT_LIMIT_JOB_MEMORY;
            job_info.job_memory_limit = limit_bytes;
        }
    }
    let job_set_ok = unsafe {
        SetInformationJobObject(
            job.raw(),
            JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
            (&job_info as *const JobObjectExtendedLimitInformation).cast(),
            size_of::<JobObjectExtendedLimitInformation>() as u32,
        )
    };
    if job_set_ok == 0 {
        return AppContainerResult::err(format!(
            "SetInformationJobObject failed (err={})",
            unsafe { GetLastError() }
        ));
    }

    let mut si: StartupInfoExW = unsafe { zeroed() };
    si.startup_info.cb = size_of::<StartupInfoExW>() as u32;
    si.startup_info.dw_flags = STARTF_USESTDHANDLES;
    si.startup_info.h_std_output = out_write.raw();
    si.startup_info.h_std_error = err_write.raw();
    si.lp_attribute_list = attr_list.as_mut_ptr();

    let app_w = to_wide_nul(spec.exe_path.as_os_str());
    let mut cmd_w = build_cmdline(&spec.exe_path, &spec.args);
    let cwd_w = spec.work_dir.as_ref().map(|d| to_wide_nul(d.as_os_str()));
    let cwd_ptr = cwd_w.as_ref().map_or(null(), |v| v.as_ptr());

    let k32_name = str_to_wide_nul("kernel32.dll");
    let h_k32 = unsafe { LoadLibraryExW(k32_name.as_ptr(), 0, LOAD_LIBRARY_SEARCH_SYSTEM32) };
    if h_k32 == 0 {
        return AppContainerResult::err(format!(
            "LoadLibraryExW(kernel32.dll) failed (err={})",
            unsafe { GetLastError() }
        ));
    }
    let _k32_lib = LoadedLibrary(h_k32);
    let cp_ptr = unsafe { GetProcAddress(h_k32, c"CreateProcessW".as_ptr().cast()) };
    if cp_ptr.is_null() {
        return AppContainerResult::err("kernel32.dll missing CreateProcessW export");
    }
    // SAFETY: Signature matches Win32 `CreateProcessW` with `EXTENDED_STARTUPINFO_PRESENT`.
    let create_process_w_ex: CreateProcessWExFn = unsafe { std::mem::transmute(cp_ptr) };

    let mut pi: ProcessInformation = unsafe { zeroed() };
    let flags = EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW | CREATE_SUSPENDED;
    // SAFETY: All wide strings, `si`, `attr_list`, `sec_caps`, and `sid` are alive for this call.
    let created = unsafe {
        create_process_w_ex(
            app_w.as_ptr(),
            cmd_w.as_mut_ptr(),
            null(),
            null(),
            1,
            flags,
            null(),
            cwd_ptr,
            &si,
            &mut pi,
        )
    };
    if created == 0 {
        return AppContainerResult::err(format!(
            "CreateProcessW(AppContainer) failed (err={})",
            unsafe { GetLastError() }
        ));
    }

    let proc_h = OwnedHandle(pi.h_process);
    let thread_h = OwnedHandle(pi.h_thread);

    // Close parent's write ends immediately so pipe readers observe EOF when the child exits.
    drop(out_write);
    drop(err_write);

    // Assign process to Job Object BEFORE resuming the primary thread (zero fast-exit race).
    let assigned = unsafe { AssignProcessToJobObject(job.raw(), proc_h.raw()) };
    if assigned == 0 {
        let err = unsafe { GetLastError() };
        unsafe {
            let _ = TerminateProcess(proc_h.raw(), 1);
        }
        return AppContainerResult::err(format!(
            "AssignProcessToJobObject failed (err={err})"
        ));
    }

    // Spawn bounded stdout/stderr reader threads (64 KiB cap each).
    let out_raw = out_read.into_raw();
    let err_raw = err_read.into_raw();
    let out_thread = thread::spawn(move || drain_pipe_bounded(out_raw, MAX_PIPE_CAPTURE_BYTES));
    let err_thread = thread::spawn(move || drain_pipe_bounded(err_raw, MAX_PIPE_CAPTURE_BYTES));

    let resumed = unsafe { ResumeThread(thread_h.raw()) };
    if resumed == u32::MAX {
        let err = unsafe { GetLastError() };
        unsafe {
            let _ = TerminateJobObject(job.raw(), 1);
        }
        let _ = out_thread.join();
        let _ = err_thread.join();
        return AppContainerResult::err(format!("ResumeThread failed (err={err})"));
    }

    let wait_ms = if spec.timeout_ms == 0 { 5_000 } else { spec.timeout_ms };
    let wait_res = unsafe { WaitForSingleObject(proc_h.raw(), wait_ms) };
    let timed_out = wait_res == WAIT_TIMEOUT;
    if timed_out {
        unsafe {
            let _ = TerminateJobObject(job.raw(), 1);
            let _ = WaitForSingleObject(proc_h.raw(), 2_000);
        }
    }

    let mut exit_code_raw: u32 = 0;
    let exit_code = if !timed_out
        && wait_res == WAIT_OBJECT_0
        && unsafe { GetExitCodeProcess(proc_h.raw(), &mut exit_code_raw) } != 0
    {
        Some(exit_code_raw)
    } else {
        None
    };

    // Dropping `job` terminates any lingering grandchildren via KILL_ON_JOB_CLOSE.
    drop(thread_h);
    drop(proc_h);
    drop(job);

    let stdout_bytes = out_thread.join().unwrap_or_default();
    let stderr_bytes = err_thread.join().unwrap_or_default();

    let ok = !timed_out && exit_code == Some(0);
    let note = if timed_out {
        format!("terminated after {}ms timeout", wait_ms)
    } else if let Some(code) = exit_code {
        format!("exited with code {code}")
    } else {
        format!("wait returned status 0x{wait_res:08x}")
    };

    AppContainerResult {
        ok,
        exit_code,
        timed_out,
        enforcement: "os_enforced_appcontainer",
        stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
        stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
        note,
    }
}

/// Resolves the Windows System32 directory via `GetSystemDirectoryW` (never trusts `%SystemRoot%`).
fn system32_dir() -> Option<PathBuf> {
    let mut buf = vec![0u16; 260];
    loop {
        // SAFETY: `buf` is a writable UTF-16 buffer of `buf.len()` elements.
        let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
        if len == 0 {
            return None;
        }
        if len < buf.len() {
            return Some(PathBuf::from(OsString::from_wide(&buf[..len])));
        }
        buf.resize(len + 1, 0);
    }
}

/// Checks whether Windows Sandbox (`WindowsSandbox.exe` / `wsb.exe`) is installed under
/// the OS-resolved System32 directory (`GetSystemDirectoryW`, never `%SystemRoot%`).
/// Honestly returns `false` on Windows Home or systems without the optional feature enabled.
pub fn is_windows_sandbox_available() -> bool {
    let Some(sys32) = system32_dir() else {
        return false;
    };
    sys32.join("WindowsSandbox.exe").is_file() || sys32.join("wsb.exe").is_file()
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

/// Renders a Windows Sandbox `.wsb` XML configuration mapping `ro_host_folder` read-only into
/// an isolated honeypot container. Pass `networking = false, vgpu = false` for zero-escape mode.
pub fn render_wsb_honeypot_xml(
    ro_host_folder: &Path,
    networking: bool,
    vgpu: bool,
) -> Result<String, String> {
    validate_strict_local_drive_path(ro_host_folder, "ro_host_folder")?;
    let raw = ro_host_folder.to_string_lossy();
    let escaped_host = xml_escape(&raw);
    let net_val = if networking { "Enable" } else { "Disable" };
    let vgpu_val = if vgpu { "Enable" } else { "Disable" };

    Ok(format!(
        "<Configuration>\n\
         \x20\x20<VGpu>{vgpu_val}</VGpu>\n\
         \x20\x20<Networking>{net_val}</Networking>\n\
         \x20\x20<MappedFolders>\n\
         \x20\x20\x20\x20<MappedFolder>\n\
         \x20\x20\x20\x20\x20\x20<HostFolder>{escaped_host}</HostFolder>\n\
         \x20\x20\x20\x20\x20\x20<SandboxFolder>C:\\Users\\WDAGUtilityAccount\\Desktop\\ro</SandboxFolder>\n\
         \x20\x20\x20\x20\x20\x20<ReadOnly>true</ReadOnly>\n\
         \x20\x20\x20\x20</MappedFolder>\n\
         \x20\x20</MappedFolders>\n\
         \x20\x20<AudioInput>Disable</AudioInput>\n\
         \x20\x20<VideoInput>Disable</VideoInput>\n\
         \x20\x20<ProtectedClient>Enable</ProtectedClient>\n\
         \x20\x20<PrinterRedirection>Disable</PrinterRedirection>\n\
         \x20\x20<ClipboardRedirection>Disable</ClipboardRedirection>\n\
         </Configuration>\n"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wsb_honeypot_xml_escapes_path_and_disables_networking_and_vgpu() {
        let xml = render_wsb_honeypot_xml(
            Path::new(r"C:\RustWinSandboxFixture\a&b<c>'d'"),
            false,
            false,
        )
        .expect("valid absolute path");
        assert!(xml.contains("<Networking>Disable</Networking>"));
        assert!(xml.contains("<VGpu>Disable</VGpu>"));
        assert!(xml.contains("<ReadOnly>true</ReadOnly>"));
        assert!(xml.contains("<ProtectedClient>Enable</ProtectedClient>"));
        assert!(xml.contains(
            r"<HostFolder>C:\RustWinSandboxFixture\a&amp;b&lt;c&gt;&apos;d&apos;</HostFolder>"
        ));
    }

    #[test]
    fn wsb_honeypot_xml_rejects_relative_unc_device_ads_trailing_and_control_paths() {
        for bad in [
            r"relative\dir",
            r"\\server\share\dir",
            r"\\.\C:\Temp",
            r"\??\C:\Temp",
            r"C:\Temp\folder:ads",
            r"C:\Temp\bad. ",
            r"C:\Temp\trailing.",
            r"C:\Temp\..\escape",
            "C:\\bad\npath",
            "C:\\bad\x7fpath",
        ] {
            assert!(
                render_wsb_honeypot_xml(Path::new(bad), false, false).is_err(),
                "must reject unsafe path: {bad:?}"
            );
        }
    }

    #[test]
    fn appcontainer_rejects_unc_device_ads_and_bad_work_dir() {
        for bad_exe in [
            r"\\server\share\evil.exe",
            r"\\.\C:\Windows\System32\cmd.exe",
            r"C:\Windows\System32\cmd.exe:stream",
            r"C:\Windows\System32\..\cmd.exe",
        ] {
            let res = run_in_appcontainer(&AppContainerSpec {
                profile_name: "RustWin.UnitTest.BadPath".into(),
                exe_path: PathBuf::from(bad_exe),
                args: vec![],
                work_dir: None,
                timeout_ms: 1_000,
                memory_limit_mb: 64,
            });
            assert!(!res.ok, "must reject unsafe exe_path: {bad_exe:?}");
        }

        if let Some(sys32) = system32_dir() {
            let cmd = sys32.join("cmd.exe");
            if cmd.is_file() {
                let res = run_in_appcontainer(&AppContainerSpec {
                    profile_name: "RustWin.UnitTest.BadWorkDir".into(),
                    exe_path: cmd,
                    args: vec![],
                    work_dir: Some(PathBuf::from(r"\\server\share\wd")),
                    timeout_ms: 1_000,
                    memory_limit_mb: 64,
                });
                assert!(!res.ok);
                assert!(res.note.contains("work_dir"), "unexpected note: {}", res.note);
            }
        }
    }

    #[test]
    fn windows_sandbox_availability_probe_uses_system_directory() {
        let sys32 = system32_dir().expect("GetSystemDirectoryW must succeed");
        assert!(sys32.is_dir());
        let _avail = is_windows_sandbox_available();
    }

    #[test]
    fn appcontainer_executes_system_binary_and_captures_stdout() {
        let Some(sys32) = system32_dir() else {
            return;
        };
        let cmd_exe = sys32.join("cmd.exe");
        if !cmd_exe.is_file() {
            return;
        }
        let spec = AppContainerSpec {
            profile_name: "RustWin.UnitTest.Sandbox".into(),
            exe_path: cmd_exe,
            args: vec!["/C".into(), "echo".into(), "rustwin-appcontainer-ok".into()],
            work_dir: None,
            timeout_ms: 5_000,
            memory_limit_mb: 128,
        };
        let res = run_in_appcontainer(&spec);
        assert_eq!(res.enforcement, "os_enforced_appcontainer");
        if std::env::var_os("GITHUB_ACTIONS").is_some() && !res.ok {
            // Non-interactive Session-0 CI service runners may disallow AppContainer profile creation.
            return;
        }
        assert!(
            res.ok,
            "AppContainer cmd.exe failed: exit={:?} timed_out={} note={} stderr={}",
            res.exit_code, res.timed_out, res.note, res.stderr
        );
        assert!(
            res.stdout.contains("rustwin-appcontainer-ok"),
            "unexpected stdout: {:?}",
            res.stdout
        );
    }

    #[test]
    fn appcontainer_rejects_invalid_profile_and_missing_exe() {
        let spec = AppContainerSpec {
            profile_name: "bad profile!name".into(),
            exe_path: PathBuf::from(r"C:\Windows\System32\cmd.exe"),
            args: vec![],
            work_dir: None,
            timeout_ms: 1_000,
            memory_limit_mb: 64,
        };
        let res = run_in_appcontainer(&spec);
        assert!(!res.ok);
        assert!(res.note.contains("invalid AppContainer profile"));

        let missing = AppContainerSpec {
            profile_name: "RustWin.UnitTest.Missing".into(),
            exe_path: PathBuf::from(r"C:\nonexistent_rustwin_test_binary_12345.exe"),
            args: vec![],
            work_dir: None,
            timeout_ms: 1_000,
            memory_limit_mb: 64,
        };
        let res2 = run_in_appcontainer(&missing);
        assert!(!res2.ok);
        assert!(res2.note.contains("executable not found"));
    }
}
