//! Pure-Win32 Job Object Process Tree Runner with `gpu-lease/1` lifecycle (`rustwin run --lease`).
//!
//! Launches any game, LLM server, or training script via `CreateProcessW(..., CREATE_SUSPENDED, ...)`,
//! atomically assigns it to an anonymous Win32 Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`)
//! BEFORE `ResumeThread` (zero grandchild/fast-exit race!), maintains a live `gpu-lease/1` heartbeat
//! over `\\.\pipe\rustwin-os`, and releases the lease unconditionally on exit.
//!
//! Uses `PROCESS_INFORMATION.hProcess` directly — **0 `OpenProcess` calls**.

use std::ffi::{OsStr, c_void};
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::ptr::null;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::gpu_lease::LeasePriority;
use crate::{ipc, json_escape};

const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: u32 = 9;
const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;
const CREATE_SUSPENDED: u32 = 0x0000_0004;
const INFINITE: u32 = 0xFFFF_FFFF;
const WAIT_FAILED: u32 = 0xFFFF_FFFF;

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

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateJobObjectW(lpJobAttributes: *const c_void, lpName: *const u16) -> isize;
    fn SetInformationJobObject(
        hJob: isize,
        jobObjectInformationClass: u32,
        lpJobObjectInformation: *const c_void,
        cbJobObjectInformationLength: u32,
    ) -> i32;
    fn AssignProcessToJobObject(hJob: isize, hProcess: isize) -> i32;
    fn CreateProcessW(
        lpApplicationName: *const u16,
        lpCommandLine: *mut u16,
        lpProcessAttributes: *const c_void,
        lpThreadAttributes: *const c_void,
        bInheritHandles: i32,
        dwCreationFlags: u32,
        lpEnvironment: *const c_void,
        lpCurrentDirectory: *const u16,
        lpStartupInfo: *const StartupInfoW,
        lpProcessInformation: *mut ProcessInformation,
    ) -> i32;
    fn ResumeThread(hThread: isize) -> u32;
    fn WaitForSingleObject(hHandle: isize, dwMilliseconds: u32) -> u32;
    fn GetExitCodeProcess(hProcess: isize, lpExitCode: *mut u32) -> i32;
    fn TerminateProcess(hProcess: isize, uExitCode: u32) -> i32;
    fn GetLastError() -> u32;
    fn SetConsoleCtrlHandler(
        handlerRoutine: Option<unsafe extern "system" fn(u32) -> i32>,
        add: i32,
    ) -> i32;
    fn CloseHandle(hObject: isize) -> i32;
}

struct OwnedHandle(isize);
impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: Handle created by `CreateProcessW`.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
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

fn build_win32_cmdline(program: &str, args: &[String]) -> Vec<u16> {
    let mut cmd = quote_win32_arg(program);
    for a in args {
        cmd.push(' ');
        cmd.push_str(&quote_win32_arg(a));
    }
    OsStr::new(&cmd).encode_wide().chain(Some(0)).collect()
}

const CTRL_C_EVENT: u32 = 0;
const CTRL_BREAK_EVENT: u32 = 1;

unsafe extern "system" fn ignore_ctrl_c_while_waiting(ctrl_type: u32) -> i32 {
    // Allow Ctrl+C / Ctrl+Break to deliver cleanly to the child process while keeping the runner
    // alive until `child.wait()` finishes so the child can flush checkpoints AND our lease releases cleanly.
    i32::from(ctrl_type == CTRL_C_EVENT || ctrl_type == CTRL_BREAK_EVENT)
}

struct CtrlCWaitGuard;
impl CtrlCWaitGuard {
    fn install() -> Self {
        unsafe {
            let _ = SetConsoleCtrlHandler(Some(ignore_ctrl_c_while_waiting), 1);
        }
        Self
    }
}
impl Drop for CtrlCWaitGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = SetConsoleCtrlHandler(Some(ignore_ctrl_c_while_waiting), 0);
        }
    }
}

/// RAII wrapper around a Win32 Job Object configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
pub struct KillOnCloseJob(isize);

impl KillOnCloseJob {
    pub fn create() -> Result<Self, String> {
        // SAFETY: Creating an anonymous Job Object with valid struct size (verified by ABI test).
        unsafe {
            let h = CreateJobObjectW(null(), null());
            if h == 0 {
                return Err("CreateJobObjectW failed".into());
            }
            let mut info: JobObjectExtendedLimitInformation = zeroed();
            info.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let ok = SetInformationJobObject(
                h,
                JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                (&raw const info).cast(),
                size_of::<JobObjectExtendedLimitInformation>() as u32,
            );
            if ok == 0 {
                let _ = CloseHandle(h);
                return Err("SetInformationJobObject(KILL_ON_JOB_CLOSE) failed".into());
            }
            Ok(Self(h))
        }
    }

    pub fn assign_handle(&self, process_handle: isize) -> bool {
        if self.0 == 0 || process_handle == 0 {
            return false;
        }
        // SAFETY: Both `self.0` and `process_handle` are live kernel handles.
        unsafe { AssignProcessToJobObject(self.0, process_handle) != 0 }
    }
}

impl Drop for KillOnCloseJob {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: Valid handle created by `CreateJobObjectW`.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

/// Configuration for `run_with_gpu_lease`.
#[derive(Debug, Clone)]
pub struct LeaseRunConfig {
    pub holder: String,
    pub priority: LeasePriority,
    pub requested_mib: u64,
    pub ttl_secs: u64,
    pub yield_ai_before_start: bool,
    pub program: String,
    pub args: Vec<String>,
}

/// Result returned after the leased child process completes.
#[derive(Debug, Clone)]
pub struct LeaseRunOutcome {
    pub exit_code: i32,
    pub lease_id: Option<u64>,
    pub assigned_to_job: bool,
    pub yield_requested_during_run: bool,
}

/// Executes `cfg.program` inside a `KillOnCloseJob` while holding & renewing a `gpu-lease/1`
/// lease over `\\.\pipe\rustwin-os` (gracefully runs even if `rustwind` daemon is offline).
pub fn run_with_gpu_lease(cfg: &LeaseRunConfig) -> Result<LeaseRunOutcome, String> {
    if cfg.yield_ai_before_start {
        let _ = crate::ai_adapters::yield_local_ai_runtimes(false);
    }

    let ttl = cfg.ttl_secs.clamp(5, 3600);
    let job = KillOnCloseJob::create()?;
    // Keep runner alive on Ctrl+C while child performs clean shutdown, then release gpu-lease/1 cleanly (Fable P1).
    let _ctrl_guard = CtrlCWaitGuard::install();

    // Atomic Job Object enrollment: spawn CREATE_SUSPENDED -> AssignProcessToJobObject -> ResumeThread
    // so zero instructions run before job membership (no grandchild escape or fast-exit race, 0 OpenProcess calls).
    if cfg.program.contains('\0') || cfg.args.iter().any(|a| a.contains('\0')) {
        return Err("program/args contain embedded NUL byte".into());
    }
    let mut cmdline = build_win32_cmdline(&cfg.program, &cfg.args);
    let mut si: StartupInfoW = unsafe { zeroed() };
    si.cb = size_of::<StartupInfoW>() as u32;
    let mut pi: ProcessInformation = unsafe { zeroed() };
    let created = unsafe {
        CreateProcessW(
            null(),
            cmdline.as_mut_ptr(),
            null(),
            null(),
            1, // inherit console stdio handles cleanly
            CREATE_SUSPENDED,
            null(),
            null(),
            &si,
            &mut pi,
        )
    };
    if created == 0 {
        let err = unsafe { GetLastError() };
        return Err(format!("CreateProcessW('{}') failed (Win32 error {err})", cfg.program));
    }
    let child_proc = OwnedHandle(pi.h_process);
    let child_thread = OwnedHandle(pi.h_thread);
    let child_pid = pi.dw_process_id;
    let assigned_to_job = job.assign_handle(child_proc.0);
    let prev_suspend = unsafe { ResumeThread(child_thread.0) };
    drop(child_thread);
    if prev_suspend == u32::MAX {
        unsafe {
            let _ = TerminateProcess(child_proc.0, 1);
        }
        return Err(format!("ResumeThread('{}') failed", cfg.program));
    }

    // Acquire lease from live `rustwind` broker (non-fatal if daemon is offline; parses full u64 lease_id).
    let acquire_req = format!(
        "{{\"cmd\":\"gpu.lease.acquire\",\"holder\":\"{}\",\"pid\":{},\"priority\":\"{}\",\"requested_mib\":{},\"ttl_secs\":{}}}",
        json_escape(&cfg.holder),
        child_pid,
        cfg.priority.as_str(),
        cfg.requested_mib,
        ttl
    );
    let mut initial_yield = false;
    let lease_id = ipc::send_request(&acquire_req, 350)
        .ok()
        .filter(|r| ipc::ipc_get_bool(r, "ok") == Some(true))
        .and_then(|r| {
            if ipc::ipc_get_bool(&r, "yield_requested") == Some(true) {
                initial_yield = true;
            }
            ipc::ipc_get_u64(&r, "lease_id")
        });

    let stop_flag = Arc::new(AtomicBool::new(false));
    let saw_yield = Arc::new(AtomicBool::new(initial_yield));

    let hb_thread = lease_id.map(|lid| {
        let stop = Arc::clone(&stop_flag);
        let yflag = Arc::clone(&saw_yield);
        let renew_every_secs = (ttl / 3).clamp(2, 30);
        std::thread::Builder::new()
            .name("rustwin-lease-heartbeat".into())
            .spawn(move || {
                let req = format!("{{\"cmd\":\"gpu.lease.renew\",\"lease_id\":{lid},\"ttl_secs\":{ttl}}}");
                while !stop.load(Ordering::Acquire) {
                    for _ in 0..(renew_every_secs * 5) {
                        if stop.load(Ordering::Acquire) {
                            return;
                        }
                        std::thread::sleep(Duration::from_millis(200));
                    }
                    if let Ok(resp) = ipc::send_request(&req, 250)
                        && ipc::ipc_get_bool(&resp, "yield_requested") == Some(true)
                    {
                        yflag.store(true, Ordering::Release);
                    }
                }
            })
            .ok()
    });

    let wait_res = unsafe { WaitForSingleObject(child_proc.0, INFINITE) };
    let mut exit_u32 = 1u32;
    if wait_res != WAIT_FAILED {
        unsafe {
            let _ = GetExitCodeProcess(child_proc.0, &mut exit_u32);
        }
    }
    drop(child_proc);

    stop_flag.store(true, Ordering::Release);
    if let Some(Some(handle)) = hb_thread {
        let _ = handle.join();
    }
    if let Some(lid) = lease_id {
        let rel = format!("{{\"cmd\":\"gpu.lease.release\",\"lease_id\":{lid}}}");
        let _ = ipc::send_request(&rel, 250);
    }

    if wait_res == WAIT_FAILED {
        return Err(format!("WaitForSingleObject('{}') failed", cfg.program));
    }
    Ok(LeaseRunOutcome {
        exit_code: exit_u32 as i32,
        lease_id,
        assigned_to_job,
        yield_requested_during_run: saw_yield.load(Ordering::Acquire),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn job_object_abi_size_and_spawn_succeed() {
        #[cfg(target_pointer_width = "64")]
        {
            assert_eq!(size_of::<JobObjectBasicLimitInformation>(), 64);
            assert_eq!(size_of::<IoCounters>(), 48);
            assert_eq!(size_of::<JobObjectExtendedLimitInformation>(), 144);
            assert_eq!(size_of::<StartupInfoW>(), 104);
            assert_eq!(size_of::<ProcessInformation>(), 24);
        }
        assert_eq!(quote_win32_arg("plain"), "plain");
        assert_eq!(quote_win32_arg("a b"), "\"a b\"");
        assert_eq!(quote_win32_arg(r#"C:\dir with space\"#), r#""C:\dir with space\\""#);
        let cfg = LeaseRunConfig {
            holder: "unit-test".into(),
            priority: LeasePriority::Compute,
            requested_mib: 0,
            ttl_secs: 15,
            yield_ai_before_start: false,
            program: "cmd.exe".into(),
            args: vec!["/C".into(), "exit".into(), "0".into()],
        };
        let out = run_with_gpu_lease(&cfg).expect("Job Object child run must succeed");
        assert_eq!(out.exit_code, 0);
        assert!(out.assigned_to_job, "CREATE_SUSPENDED atomic job assignment must succeed");

        let bad_nul = LeaseRunConfig {
            args: vec!["/C".into(), "echo\0evil".into()],
            ..cfg
        };
        assert!(run_with_gpu_lease(&bad_nul).is_err());
    }
}
