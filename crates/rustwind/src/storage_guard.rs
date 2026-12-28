//! Anti-Freeze NVMe Storage Stall & Runaway Background Writer Survival Guard.
//!
//! Protects workstations on single-drive QLC NVMe SSDs (where pSLC write-cache collapse can cause
//! 30–85 second `Microsoft-Windows-Ntfs` Event 147 stalls across the entire desktop) via 3 layers:
//! 1. **Non-blocking Async Telemetry Writer (`AsyncTelemetryWriter`)**: moves `rustwind-telemetry.json`
//!    disk writes off the main governor/OOM loop onto a 1-slot latest-wins worker thread while
//!    tracking exact wall-clock write latency and in-flight stall duration (`current_disk_stall_ms()`).
//! 2. **Stage 1 — Proactive I/O & Page Priority Clamp**: demotes runaway background writers
//!    (`>= 25 MiB/s` normal, or `>= 8 MiB/s` while `disk_stall_ms >= 1500 ms` or system physical SSD
//!    usage >= 85%) to `IoPriority::VeryLow` (`0`) + `PagePriority::VeryLow` (`1`) so Windows
//!    `stornvme`/`ClassPnP` services interactive desktop, `dwm`, `explorer`, `Registry`, and
//!    foreground apps first.
//! 3. **Stage 2 — Active Disk-Freeze Emergency Brake (`disk_stall_ms >= 4000 ms`)**: temporarily pauses
//!    the single heaviest non-protected, non-system, non-IDE background writer (`>= 40 MiB` recent
//!    writes) for 4 seconds via a **single verified handle** (`PROCESS_SUSPEND_RESUME |
//!    PROCESS_QUERY_LIMITED_INFORMATION`) held by a dedicated zero-disk-I/O high-priority
//!    `ResumeWatchdog` thread. Guaranteed resume even under `panic = "abort"`, `WM_ENDSESSION`,
//!    `CTRL_C`, 85-second main-loop disk stalls, or hard `TerminateProcess` crash (via RAM-only
//!    `REG_OPTION_VOLATILE` recovery on startup).

use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rustwin_vram::gpu_prio::{audited_open_process, is_anticheat_exe_name, process_creation_time};
use rustwin_vram::nt_basis::{self, PagePriority};

use crate::cpu_sched::{IoPriority, set_process_io_priority};

const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
const PROCESS_SUSPEND_RESUME: u32 = 0x0800;
const THREAD_PRIORITY_HIGHEST: i32 = 2;

const HKEY_CURRENT_USER: isize = -2147483647; // 0x8000_0001
const KEY_READ: u32 = 0x20019;
const KEY_SET_VALUE: u32 = 0x0002;
const REG_OPTION_VOLATILE: u32 = 0x0001;
const REG_SZ: u32 = 1;
const RRF_RT_REG_SZ: u32 = 0x0002;

/// Sustained write rate that triggers Stage-1 I/O clamping when Disk0 is healthy.
pub const STAGE1_WRITE_RATE_BPS_NORMAL: u64 = 25 * 1024 * 1024;
/// Lower write-rate threshold when Disk0 is already showing latency (`>= 1500 ms`) or >= 85% full.
pub const STAGE1_WRITE_RATE_BPS_STRESSED: u64 = 8 * 1024 * 1024;
/// Disk write latency (in-flight or recent completion) indicating early QLC FTL stall.
pub const DISK_STRESS_LATENCY_MS: u64 = 1_500;
/// Active NVMe freeze threshold triggering Stage-2 temporary 4-second pause of top runaway writer.
pub const STAGE2_FREEZE_LATENCY_MS: u64 = 4_000;
/// Minimum recent write delta (bytes) required before a process is eligible for Stage-2 pause.
pub const STAGE2_MIN_WRITE_DELTA_BYTES: u64 = 40 * 1024 * 1024;
/// Maximum duration a runaway background writer may be paused to drain the NVMe queue.
pub const STAGE2_PAUSE_DURATION: Duration = Duration::from_secs(4);
/// Minimum cooldown before the same `(pid, ctime)` may be paused again.
pub const STAGE2_PID_COOLDOWN: Duration = Duration::from_secs(20);
/// Idle window after which Stage-1 clamped writers are restored to Normal I/O + Page priority.
const CLAMP_RELEASE_IDLE: Duration = Duration::from_secs(15);

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct FileTime {
    low: u32,
    high: u32,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct IoCounters {
    read_operation_count: u64,
    write_operation_count: u64,
    other_operation_count: u64,
    read_transfer_count: u64,
    write_transfer_count: u64,
    other_transfer_count: u64,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CloseHandle(hObject: isize) -> i32;
    fn GetCurrentThread() -> isize;
    fn SetThreadPriority(hThread: isize, nPriority: i32) -> i32;
    fn GetProcessTimes(
        hProcess: isize,
        lpCreationTime: *mut FileTime,
        lpExitTime: *mut FileTime,
        lpKernelTime: *mut FileTime,
        lpUserTime: *mut FileTime,
    ) -> i32;
    fn GetProcessIoCounters(hProcess: isize, lpIoCounters: *mut IoCounters) -> i32;
    fn GetTickCount64() -> u64;
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtSuspendProcess(process_handle: isize) -> i32;
    fn NtResumeProcess(process_handle: isize) -> i32;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn RegCreateKeyExW(
        hKey: isize,
        lpSubKey: *const u16,
        Reserved: u32,
        lpClass: *mut u16,
        dwOptions: u32,
        samDesired: u32,
        lpSecurityAttributes: *const c_void,
        phkResult: *mut isize,
        lpdwDisposition: *mut u32,
    ) -> i32;
    fn RegOpenKeyExW(
        hKey: isize,
        lpSubKey: *const u16,
        ulOptions: u32,
        samDesired: u32,
        phkResult: *mut isize,
    ) -> i32;
    fn RegSetValueExW(
        hKey: isize,
        lpValueName: *const u16,
        Reserved: u32,
        dwType: u32,
        lpData: *const u8,
        cbData: u32,
    ) -> i32;
    fn RegDeleteValueW(hKey: isize, lpValueName: *const u16) -> i32;
    fn RegGetValueW(
        hkey: isize,
        lpSubKey: *const u16,
        lpValue: *const u16,
        dwFlags: u32,
        pdwType: *mut u32,
        pvData: *mut c_void,
        pcbData: *mut u32,
    ) -> i32;
    fn RegCloseKey(hKey: isize) -> i32;
}

fn wide_nul(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn handle_creation_time(h: isize) -> Option<u64> {
    let mut create = FileTime::default();
    let mut exit = FileTime::default();
    let mut kernel = FileTime::default();
    let mut user = FileTime::default();
    let ok = unsafe {
        GetProcessTimes(
            h,
            &raw mut create,
            &raw mut exit,
            &raw mut kernel,
            &raw mut user,
        ) != 0
    };
    ok.then_some(((create.high as u64) << 32) | (create.low as u64))
}

// ---------------------------------------------------------------------------
// RAM-Only Volatile Crash Recovery Marker (0 Disk I/O)
// ---------------------------------------------------------------------------

const VOLATILE_SUBKEY: &str = r"Software\RustWinRuntime";
const VOLATILE_VAL_NAME: &str = "StoragePausedPid";

fn format_volatile_marker(pid: u32, ctime: u64) -> String {
    format!("{pid}:{ctime}")
}

fn parse_volatile_marker(raw: &str) -> Option<(u32, u64)> {
    let (p, c) = raw.trim().split_once(':')?;
    let pid = p.parse::<u32>().ok()?;
    let ctime = c.parse::<u64>().ok()?;
    (pid > 4 && ctime > 0).then_some((pid, ctime))
}

fn write_volatile_paused_marker(pid: u32, ctime: u64) {
    let sub = wide_nul(VOLATILE_SUBKEY);
    let val = wide_nul(VOLATILE_VAL_NAME);
    let data = wide_nul(&format_volatile_marker(pid, ctime));
    let mut hkey: isize = 0;
    let mut disp: u32 = 0;
    unsafe {
        if RegCreateKeyExW(
            HKEY_CURRENT_USER,
            sub.as_ptr(),
            0,
            std::ptr::null_mut(),
            REG_OPTION_VOLATILE,
            KEY_SET_VALUE,
            std::ptr::null(),
            &raw mut hkey,
            &raw mut disp,
        ) == 0
            && hkey != 0
        {
            let _ = RegSetValueExW(
                hkey,
                val.as_ptr(),
                0,
                REG_SZ,
                data.as_ptr().cast(),
                (data.len() * std::mem::size_of::<u16>()) as u32,
            );
            let _ = RegCloseKey(hkey);
        }
    }
}

fn clear_volatile_paused_marker() {
    let sub = wide_nul(VOLATILE_SUBKEY);
    let val = wide_nul(VOLATILE_VAL_NAME);
    let mut hkey: isize = 0;
    unsafe {
        if RegOpenKeyExW(HKEY_CURRENT_USER, sub.as_ptr(), 0, KEY_SET_VALUE, &raw mut hkey) == 0
            && hkey != 0
        {
            let _ = RegDeleteValueW(hkey, val.as_ptr());
            let _ = RegCloseKey(hkey);
        }
    }
}

fn read_volatile_paused_marker() -> Option<(u32, u64)> {
    let sub = wide_nul(VOLATILE_SUBKEY);
    let val = wide_nul(VOLATILE_VAL_NAME);
    let mut buf = [0u16; 64];
    let mut cb = (buf.len() * std::mem::size_of::<u16>()) as u32;
    let mut ty = 0u32;
    let rc = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            sub.as_ptr(),
            val.as_ptr(),
            RRF_RT_REG_SZ,
            &raw mut ty,
            buf.as_mut_ptr().cast(),
            &raw mut cb,
        )
    };
    if rc != 0 {
        // Ignore missing key (silent clean startup)
        let _ = KEY_READ;
        return None;
    }
    let nul = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    let s = String::from_utf16_lossy(&buf[..nul]);
    parse_volatile_marker(&s)
}

/// Startup crash-recovery pass: if a prior `rustwind` process was killed via `TerminateProcess` or
/// SEH during a 4-second NVMe pause, verifies `(pid, ctime)` on a single audited handle and resumes it.
pub fn recover_orphaned_paused_on_startup() {
    let Some((pid, ctime)) = read_volatile_paused_marker() else {
        return;
    };
    let h = audited_open_process(
        PROCESS_SUSPEND_RESUME | PROCESS_QUERY_LIMITED_INFORMATION,
        pid,
        None,
    );
    if h != 0 {
        if handle_creation_time(h) == Some(ctime) {
            unsafe {
                let _ = NtResumeProcess(h);
            }
        }
        unsafe {
            let _ = CloseHandle(h);
        }
    }
    clear_volatile_paused_marker();
}

// ---------------------------------------------------------------------------
// Dedicated Zero-Disk-I/O High-Priority Resume Watchdog (P0 Guarantee)
// ---------------------------------------------------------------------------

struct PausedHandle {
    handle: isize,
    pid: u32,
    ctime: u64,
    resume_at: Instant,
}

struct ResumeWatchdog {
    slot: Mutex<Option<PausedHandle>>,
    cv: Condvar,
    alive: AtomicBool,
}

static GLOBAL_WATCHDOG: OnceLock<Arc<ResumeWatchdog>> = OnceLock::new();

fn resume_and_close_paused(p: PausedHandle, wd: Option<&ResumeWatchdog>) {
    unsafe {
        let _ = NtResumeProcess(p.handle);
        let _ = CloseHandle(p.handle);
    }
    if wd.is_none_or(|w| w.slot.lock().is_ok_and(|g| g.is_none())) {
        clear_volatile_paused_marker();
    }
}

fn global_watchdog() -> Arc<ResumeWatchdog> {
    Arc::clone(GLOBAL_WATCHDOG.get_or_init(|| {
        let wd = Arc::new(ResumeWatchdog {
            slot: Mutex::new(None),
            cv: Condvar::new(),
            alive: AtomicBool::new(false),
        });
        let w_ref = Arc::clone(&wd);
        let spawned = thread::Builder::new()
            .name("rustwind-storage-resume".into())
            .spawn(move || {
                unsafe {
                    let _ = SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST);
                }
                loop {
                    let due: Option<PausedHandle> = {
                        let Ok(mut guard) = w_ref.slot.lock() else {
                            break;
                        };
                        match guard.as_ref() {
                            None => {
                                let Ok(g) = w_ref.cv.wait(guard) else {
                                    break;
                                };
                                drop(g);
                                None
                            }
                            Some(p) => {
                                let now = Instant::now();
                                if now >= p.resume_at {
                                    guard.take()
                                } else {
                                    let rem = p.resume_at.saturating_duration_since(now);
                                    let Ok((mut g, _)) = w_ref.cv.wait_timeout(guard, rem) else {
                                        break;
                                    };
                                    if g.as_ref().is_some_and(|cur| Instant::now() >= cur.resume_at)
                                    {
                                        g.take()
                                    } else {
                                        None
                                    }
                                }
                            }
                        }
                    };
                    if let Some(p) = due {
                        resume_and_close_paused(p, Some(&w_ref));
                    }
                }
                w_ref.alive.store(false, Ordering::Release);
            });
        if spawned.is_ok() {
            wd.alive.store(true, Ordering::Release);
        }
        wd
    }))
}

/// Immediately resumes and closes any held Stage-2 paused process handle.
/// Safe and non-blocking from `panic::set_hook` (even under `panic = "abort"`),
/// `console_ctrl_handler`, `WM_ENDSESSION`, and `StorageStallGuard::release_all`.
pub fn emergency_resume_all() {
    let Some(wd) = GLOBAL_WATCHDOG.get() else {
        return;
    };
    let taken = wd.slot.lock().ok().and_then(|mut g| g.take());
    if let Some(p) = taken {
        resume_and_close_paused(p, Some(wd));
        wd.cv.notify_all();
    }
}

fn watchdog_has_paused() -> bool {
    GLOBAL_WATCHDOG
        .get()
        .and_then(|wd| wd.slot.lock().ok().map(|g| g.is_some()))
        .unwrap_or(false)
}

fn watchdog_is_pid_paused(pid: u32, ctime: u64) -> bool {
    GLOBAL_WATCHDOG
        .get()
        .and_then(|wd| {
            wd.slot
                .lock()
                .ok()
                .map(|g| g.as_ref().is_some_and(|p| p.pid == pid && p.ctime == ctime))
        })
        .unwrap_or(false)
}

fn watchdog_resume_if_foreground(fg_pid: u32) {
    if fg_pid <= 4 {
        return;
    }
    let Some(wd) = GLOBAL_WATCHDOG.get() else {
        return;
    };
    let taken = wd.slot.lock().ok().and_then(|mut g| {
        if g.as_ref().is_some_and(|p| p.pid == fg_pid) {
            g.take()
        } else {
            None
        }
    });
    if let Some(p) = taken {
        resume_and_close_paused(p, Some(wd));
        wd.cv.notify_all();
    }
}

/// Opens ONE audited handle (`PROCESS_SUSPEND_RESUME | PROCESS_QUERY_LIMITED_INFORMATION`),
/// verifies `GetProcessTimes(h) == ctime` on that exact handle (zero PID-reuse TOCTOU), suspends
/// the process, and hands ownership of the handle to the zero-disk-I/O `ResumeWatchdog`.
fn pause_process_with_watchdog(pid: u32, ctime: u64, exe_lower: &str) -> bool {
    let wd = global_watchdog();
    if !wd.alive.load(Ordering::Acquire) {
        return false;
    }
    if wd.slot.lock().map_or(true, |g| g.is_some()) {
        return false;
    }
    let h = audited_open_process(
        PROCESS_SUSPEND_RESUME | PROCESS_QUERY_LIMITED_INFORMATION,
        pid,
        Some(exe_lower),
    );
    if h == 0 {
        return false;
    }
    if handle_creation_time(h) != Some(ctime) {
        unsafe {
            let _ = CloseHandle(h);
        }
        return false;
    }
    write_volatile_paused_marker(pid, ctime);
    let status = unsafe { NtSuspendProcess(h) };
    if status < 0 {
        clear_volatile_paused_marker();
        unsafe {
            let _ = CloseHandle(h);
        }
        return false;
    }
    let prev = {
        let Ok(mut guard) = wd.slot.lock() else {
            resume_and_close_paused(
                PausedHandle {
                    handle: h,
                    pid,
                    ctime,
                    resume_at: Instant::now(),
                },
                None,
            );
            return false;
        };
        guard.replace(PausedHandle {
            handle: h,
            pid,
            ctime,
            resume_at: Instant::now() + STAGE2_PAUSE_DURATION,
        })
    };
    if let Some(old) = prev {
        resume_and_close_paused(old, Some(&wd));
    }
    wd.cv.notify_all();
    true
}

// ---------------------------------------------------------------------------
// Layer 1: Non-Blocking Async Telemetry Writer + Real-Time Disk Stall Sensor
// ---------------------------------------------------------------------------

struct TelemetryWriterInner {
    pending: Mutex<Option<(PathBuf, String)>>,
    cv: Condvar,
    stop: AtomicBool,
    in_flight_since_tick_ms: AtomicU64,
    last_write_ms: AtomicU64,
    last_write_done_tick_ms: AtomicU64,
}

/// Dedicated 1-slot latest-wins telemetry disk writer that never blocks the daemon governor loop
/// and exposes real-time `Disk0` write stall latency (even while a write is still blocked in kernel).
pub struct AsyncTelemetryWriter {
    inner: Arc<TelemetryWriterInner>,
    handle: Option<JoinHandle<()>>,
}

impl AsyncTelemetryWriter {
    pub fn spawn() -> Self {
        let inner = Arc::new(TelemetryWriterInner {
            pending: Mutex::new(None),
            cv: Condvar::new(),
            stop: AtomicBool::new(false),
            in_flight_since_tick_ms: AtomicU64::new(0),
            last_write_ms: AtomicU64::new(0),
            last_write_done_tick_ms: AtomicU64::new(0),
        });
        let worker_inner = Arc::clone(&inner);
        let handle = thread::Builder::new()
            .name("rustwind-telem-io".into())
            .spawn(move || {
                loop {
                    let next = {
                        let Ok(mut guard) = worker_inner.pending.lock() else {
                            break;
                        };
                        while guard.is_none() && !worker_inner.stop.load(Ordering::Acquire) {
                            let Ok(g) = worker_inner.cv.wait(guard) else {
                                return;
                            };
                            guard = g;
                        }
                        if worker_inner.stop.load(Ordering::Acquire) {
                            break;
                        }
                        guard.take()
                    };
                    if let Some((dir, json)) = next {
                        let start_tick = unsafe { GetTickCount64() };
                        worker_inner
                            .in_flight_since_tick_ms
                            .store(start_tick.max(1), Ordering::Release);
                        write_telemetry_atomic_sync(&dir, &json);
                        let end_tick = unsafe { GetTickCount64() };
                        let elapsed = end_tick.saturating_sub(start_tick);
                        // Store completion metrics BEFORE clearing `in_flight_since_tick_ms` so
                        // `current_disk_stall_ms()` never observes a transient 0 ms dip.
                        worker_inner.last_write_ms.store(elapsed, Ordering::Release);
                        worker_inner
                            .last_write_done_tick_ms
                            .store(end_tick, Ordering::Release);
                        worker_inner
                            .in_flight_since_tick_ms
                            .store(0, Ordering::Release);
                    }
                }
            })
            .ok();
        Self { inner, handle }
    }

    /// Enqueues the latest telemetry snapshot without ever blocking on disk I/O.
    /// Overwrites any older unconsumed snapshot so the worker never accumulates a backlog.
    pub fn submit(&self, dir: PathBuf, json: String) {
        if let Ok(mut guard) = self.inner.pending.lock() {
            *guard = Some((dir, json));
            self.inner.cv.notify_one();
        }
    }

    /// Real-time `Disk0` stall duration in milliseconds (non-blocking, zero I/O).
    pub fn current_disk_stall_ms(&self) -> u64 {
        let now = unsafe { GetTickCount64() };
        let in_flight_since = self.inner.in_flight_since_tick_ms.load(Ordering::Acquire);
        let in_flight_ms = if in_flight_since > 0 {
            now.saturating_sub(in_flight_since)
        } else {
            0
        };
        let done_tick = self.inner.last_write_done_tick_ms.load(Ordering::Acquire);
        let recent_last_ms = if done_tick > 0 && now.saturating_sub(done_tick) <= 12_000 {
            self.inner.last_write_ms.load(Ordering::Acquire)
        } else {
            0
        };
        in_flight_ms.max(recent_last_ms)
    }

    pub fn shutdown(&mut self) {
        // Hold `pending` lock while setting `stop` + notifying `cv` to prevent lost wakeup.
        if let Ok(_guard) = self.inner.pending.lock() {
            self.inner.stop.store(true, Ordering::Release);
            self.inner.cv.notify_all();
        } else {
            self.inner.stop.store(true, Ordering::Release);
            self.inner.cv.notify_all();
        }
        // Do not block shutdown if Disk0 is actively stalled inside `fs::write`.
        let _ = self.handle.take();
    }
}

impl Drop for AsyncTelemetryWriter {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn write_telemetry_atomic_sync(dir: &PathBuf, json: &str) {
    let target = dir.join("rustwind-telemetry.json");
    let tmp = dir.join(format!("rustwind-telemetry.{}.json.tmp", std::process::id()));
    if !rustwin_vram::paths::has_no_reparse_in_chain(&target)
        || !rustwin_vram::paths::has_no_reparse_in_chain(&tmp)
    {
        return;
    }
    let _ = fs::create_dir_all(dir);
    if fs::write(&tmp, json).is_ok() && fs::rename(&tmp, &target).is_err() {
        let _ = fs::remove_file(&tmp);
    }
}

// ---------------------------------------------------------------------------
// Layer 2 & 3: Pure Classification + Live Storage Stall Guard
// ---------------------------------------------------------------------------

/// Strict safety gate for Stage-1 I/O clamping and Stage-2 temporary suspension.
/// Never touches OS kernel/shell/compositor, Windows servicing/installers, RustWin/RustyFiles,
/// IDEs, AI assistants, Unreal/creative editors, anti-cheat, virtualization/VPN, self, or foreground.
pub fn is_safe_background_writer_target(
    exe_lower: &str,
    pid: u32,
    self_pid: u32,
    fg_pid: u32,
    extra_protected: &[String],
) -> bool {
    if pid <= 4 || pid == self_pid || (fg_pid > 4 && pid == fg_pid) {
        return false;
    }
    if exe_lower.is_empty() || is_anticheat_exe_name(exe_lower) {
        return false;
    }
    if extra_protected
        .iter()
        .any(|p| !p.is_empty() && p.eq_ignore_ascii_case(exe_lower))
    {
        return false;
    }
    !matches!(
        exe_lower,
        "system"
            | "registry"
            | "memory compression"
            | "smss.exe"
            | "csrss.exe"
            | "wininit.exe"
            | "winlogon.exe"
            | "services.exe"
            | "lsass.exe"
            | "svchost.exe"
            | "fontdrvhost.exe"
            | "dwm.exe"
            | "explorer.exe"
            | "sihost.exe"
            | "taskhostw.exe"
            | "ctfmon.exe"
            | "conhost.exe"
            | "openconsole.exe"
            | "windowsterminal.exe"
            | "audiodg.exe"
            | "msmpeng.exe"
            | "nissrv.exe"
            | "securityhealthservice.exe"
            | "tiworker.exe"
            | "trustedinstaller.exe"
            | "msiexec.exe"
            | "rustwind.exe"
            | "rustwin.exe"
            | "rustwin-bar.exe"
            | "rustwin-hub.exe"
            | "rustwin-palette.exe"
            | "rustwin-pad.exe"
            | "rustwin-setup.exe"
            | "rustwin-mcp.exe"
            | "rustyfiles.exe"
            | "rustyfiles-shellguard.exe"
            | "rustyfiles-elevated.exe"
            | "directlook.exe"
            | "antigravity.exe"
            | "language_server.exe"
            | "language_server_windows_x64.exe"
            | "claude.exe"
            | "codex.exe"
            | "chatgpt.exe"
            | "code.exe"
            | "devenv.exe"
            | "cursor.exe"
            | "unrealeditor.exe"
            | "docker desktop.exe"
            | "com.docker.backend.exe"
            | "vmmem"
            | "vmmemwsl"
            | "wsl.exe"
            | "wslhost.exe"
            | "wslservice.exe"
            | "netbird.exe"
            | "googledrivefs.exe"
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageBrakeAction {
    None,
    ClampIoOnly,
    PauseTopWriter { pid: u32 },
}

/// Pure decision function (unit-tested) selecting Stage-1 I/O clamping vs Stage-2 emergency pause.
pub fn decide_storage_brake(
    disk_stall_ms: u64,
    disk_high_pressure: bool,
    dt_ms: u64,
    candidates: &[(u32, u64, bool)], // (pid, write_delta_bytes, cooldown_ok)
) -> (Vec<u32>, StorageBrakeAction) {
    let dt_ms = dt_ms.max(100);
    let rate_threshold = if disk_stall_ms >= DISK_STRESS_LATENCY_MS || disk_high_pressure {
        STAGE1_WRITE_RATE_BPS_STRESSED
    } else {
        STAGE1_WRITE_RATE_BPS_NORMAL
    };
    let mut to_clamp = Vec::new();
    let mut top_pause: Option<(u32, u64)> = None;

    for &(pid, delta_bytes, cooldown_ok) in candidates {
        let rate_bps = delta_bytes.saturating_mul(1000) / dt_ms;
        let active_stall_writer =
            disk_stall_ms >= STAGE2_FREEZE_LATENCY_MS && delta_bytes >= 2 * 1024 * 1024;
        if rate_bps >= rate_threshold || active_stall_writer {
            to_clamp.push(pid);
        }
        if disk_stall_ms >= STAGE2_FREEZE_LATENCY_MS
            && cooldown_ok
            && delta_bytes >= STAGE2_MIN_WRITE_DELTA_BYTES
            && top_pause.is_none_or(|(_, best)| delta_bytes > best)
        {
            top_pause = Some((pid, delta_bytes));
        }
    }

    let action = match top_pause {
        Some((pid, _)) => StorageBrakeAction::PauseTopWriter { pid },
        None if !to_clamp.is_empty() => StorageBrakeAction::ClampIoOnly,
        None => StorageBrakeAction::None,
    };
    (to_clamp, action)
}

/// Pure helper (unit-tested) classifying which clamped processes must be removed and restored to
/// Normal I/O + Page priority. Uses unfiltered `all_live_pids` so a process promoted to foreground
/// is NEVER mistaken for exited!
fn classify_clamped_restore_actions(
    clamped: &HashMap<(u32, u64), (String, Instant)>,
    all_live_pids: &HashSet<u32>,
    fg_pid: u32,
    now: Instant,
) -> Vec<(u32, u64, bool)> {
    let mut out = Vec::new();
    for (&(pid, ctime), (_, last_heavy)) in clamped {
        let is_fg = fg_pid > 4 && pid == fg_pid;
        let still_live = all_live_pids.contains(&pid);
        let idle = now.saturating_duration_since(*last_heavy) >= CLAMP_RELEASE_IDLE;
        if is_fg || !still_live || idle {
            out.push((pid, ctime, still_live));
        }
    }
    out
}

/// Single-handle query returning `(creation_time, write_transfer_bytes)` in one audited `OpenProcess`.
fn query_process_ctime_and_write_bytes(pid: u32, exe_lower: &str) -> Option<(u64, u64)> {
    let h = audited_open_process(PROCESS_QUERY_LIMITED_INFORMATION, pid, Some(exe_lower));
    if h == 0 {
        return None;
    }
    let ctime = handle_creation_time(h);
    let mut io = IoCounters::default();
    let io_ok = unsafe { GetProcessIoCounters(h, &raw mut io) != 0 };
    unsafe {
        let _ = CloseHandle(h);
    }
    match (ctime, io_ok) {
        (Some(ct), true) => Some((ct, io.write_transfer_count)),
        _ => None,
    }
}

#[derive(Debug, Clone, Default)]
pub struct StorageGuardStepReport {
    pub disk_stall_ms: u64,
    pub active: bool,
    pub clamped_count: usize,
    pub paused_notice: Option<(String, u64)>,
}

pub struct StorageStepInput<'a> {
    pub enabled: bool,
    pub disk_stall_ms: u64,
    pub disk_high_pressure: bool,
    pub fg_pid: u32,
    pub extra_protected: &'a [String],
    pub already_governed_io: &'a HashSet<(u32, u64)>,
    pub procs: &'a [(u32, u32, String)],
}

/// Stateful Anti-Freeze NVMe Storage Stall Guard owned by `rustwind`'s main loop.
/// Stage-2 pause lifetime is enforced by the independent zero-disk-I/O `ResumeWatchdog`.
pub struct StorageStallGuard {
    prev_writes: HashMap<(u32, u64), u64>,
    last_sample_at: Option<Instant>,
    clamped: HashMap<(u32, u64), (String, Instant)>,
    pause_cooldown: HashMap<(u32, u64), Instant>,
    pub pauses_total: u64,
}

impl StorageStallGuard {
    pub fn new() -> Self {
        Self {
            prev_writes: HashMap::new(),
            last_sample_at: None,
            clamped: HashMap::new(),
            pause_cooldown: HashMap::new(),
            pauses_total: 0,
        }
    }

    /// Immediately resumes any Stage-2 paused process if it just received foreground focus.
    pub fn tick_resume_due(&mut self, fg_pid: u32) {
        watchdog_resume_if_foreground(fg_pid);
    }

    /// Unconditionally resumes every paused process and restores every clamped process's I/O priority.
    pub fn release_all(&mut self) {
        emergency_resume_all();
        for ((pid, ctime), _) in self.clamped.drain() {
            if process_creation_time(pid) == Some(ctime) {
                let _ = set_process_io_priority(pid, IoPriority::Normal);
                let _ = nt_basis::set_process_page_priority(pid, PagePriority::Normal);
            }
        }
        self.prev_writes.clear();
    }

    /// Evaluates current disk stall latency and background writer throughput (~every 1–2 seconds).
    /// `already_governed_io` contains `(pid, ctime)` pairs already throttled by `GovernorState` so
    /// Stage-1 clamping never overlaps or fights with `GovernorState`'s I/O ownership.
    pub fn step(&mut self, input: &StorageStepInput<'_>) -> StorageGuardStepReport {
        let StorageStepInput {
            enabled,
            disk_stall_ms,
            disk_high_pressure,
            fg_pid,
            extra_protected,
            already_governed_io,
            procs,
        } = *input;
        self.tick_resume_due(fg_pid);
        if !enabled {
            if !self.clamped.is_empty() || watchdog_has_paused() {
                self.release_all();
            }
            return StorageGuardStepReport {
                disk_stall_ms,
                active: false,
                clamped_count: 0,
                paused_notice: None,
            };
        }

        let now = Instant::now();
        let dt_ms = self
            .last_sample_at
            .map_or(1_500u64, |t| now.saturating_duration_since(t).as_millis() as u64)
            .clamp(250, 30_000);
        self.last_sample_at = Some(now);

        let self_pid = std::process::id();
        // Collect ALL live PIDs BEFORE filtering out foreground/protected targets so foreground
        // restore and pause cooldown retention never mistake a focused process for exited!
        let all_live_pids: HashSet<u32> = procs.iter().map(|&(pid, _, _)| pid).collect();

        let mut candidates: Vec<(u32, u64, bool)> = Vec::new();
        let mut meta_by_pid: HashMap<u32, (u64, String)> = HashMap::new();

        for (pid, _ppid, name) in procs {
            let exe_lower = rustwin_vram::exe_basename_lower(name);
            if !is_safe_background_writer_target(
                &exe_lower,
                *pid,
                self_pid,
                fg_pid,
                extra_protected,
            ) {
                continue;
            }
            let Some((ctime, cur_write)) = query_process_ctime_and_write_bytes(*pid, &exe_lower)
            else {
                continue;
            };
            let key = (*pid, ctime);
            let prev = self.prev_writes.insert(key, cur_write);
            if let Some(prev_bytes) = prev {
                let delta = cur_write.saturating_sub(prev_bytes);
                if delta > 0 {
                    let already_paused = watchdog_is_pid_paused(*pid, ctime);
                    let cd_ok = !already_paused
                        && self
                            .pause_cooldown
                            .get(&key)
                            .is_none_or(|t| now.saturating_duration_since(*t) >= STAGE2_PID_COOLDOWN);
                    candidates.push((*pid, delta, cd_ok));
                    meta_by_pid.insert(*pid, (ctime, exe_lower));
                }
            }
        }

        // Prune genuinely exited PIDs while preserving cooldowns across brief focus switches.
        self.prev_writes.retain(|&(pid, _), _| all_live_pids.contains(&pid));
        self.pause_cooldown
            .retain(|&(pid, _), _| all_live_pids.contains(&pid));

        // Restore any clamped process that became foreground, exited, or has been idle > 15s.
        let to_restore =
            classify_clamped_restore_actions(&self.clamped, &all_live_pids, fg_pid, now);
        for (pid, ctime, still_live) in to_restore {
            self.clamped.remove(&(pid, ctime));
            if still_live && process_creation_time(pid) == Some(ctime) {
                let _ = set_process_io_priority(pid, IoPriority::Normal);
                let _ = nt_basis::set_process_page_priority(pid, PagePriority::Normal);
            }
        }

        let (to_clamp, action) =
            decide_storage_brake(disk_stall_ms, disk_high_pressure, dt_ms, &candidates);

        for pid in to_clamp {
            if let Some((ctime, exe_lower)) = meta_by_pid.get(&pid) {
                let key = (pid, *ctime);
                if already_governed_io.contains(&key) {
                    continue;
                }
                if let Some(entry) = self.clamped.get_mut(&key) {
                    entry.1 = now;
                } else {
                    let io_ok = set_process_io_priority(pid, IoPriority::VeryLow);
                    let page_ok = nt_basis::set_process_page_priority(pid, PagePriority::VeryLow);
                    if io_ok || page_ok {
                        self.clamped.insert(key, (exe_lower.clone(), now));
                    }
                }
            }
        }

        let mut paused_notice = None;
        if let StorageBrakeAction::PauseTopWriter { pid } = action
            && let Some((ctime, exe_lower)) = meta_by_pid.get(&pid)
            && pause_process_with_watchdog(pid, *ctime, exe_lower)
        {
            self.pause_cooldown.insert((pid, *ctime), now);
            self.pauses_total = self.pauses_total.saturating_add(1);
            paused_notice = Some((exe_lower.clone(), disk_stall_ms));
        }

        let active = !self.clamped.is_empty()
            || watchdog_has_paused()
            || disk_stall_ms >= DISK_STRESS_LATENCY_MS;
        StorageGuardStepReport {
            disk_stall_ms,
            active,
            clamped_count: self.clamped.len(),
            paused_notice,
        }
    }
}

impl Drop for StorageStallGuard {
    fn drop(&mut self) {
        self.release_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protects_kernel_shell_ides_anticheat_servicing_and_foreground_from_storage_brake() {
        let extra = vec!["my_custom_db.exe".to_string()];
        for protected in [
            "system",
            "dwm.exe",
            "explorer.exe",
            "tiworker.exe",
            "trustedinstaller.exe",
            "msiexec.exe",
            "rustwind.exe",
            "rustwin-bar.exe",
            "rustyfiles.exe",
            "antigravity.exe",
            "claude.exe",
            "chatgpt.exe",
            "code.exe",
            "unrealeditor.exe",
            "wsl.exe",
            "wslhost.exe",
            "vgc.exe",
            "easyanticheat_eos.exe",
            "beservice.exe",
            "my_custom_db.exe",
        ] {
            assert!(
                !is_safe_background_writer_target(protected, 5000, 1000, 2000, &extra),
                "{protected} must NEVER be clamped or paused by StorageStallGuard"
            );
        }
        assert!(!is_safe_background_writer_target("python.exe", 4, 1000, 2000, &extra));
        assert!(!is_safe_background_writer_target("python.exe", 1000, 1000, 2000, &extra));
        assert!(!is_safe_background_writer_target("python.exe", 2000, 1000, 2000, &extra));
        assert!(is_safe_background_writer_target("python.exe", 5555, 1000, 2000, &extra));
        assert!(is_safe_background_writer_target("benchkit.exe", 5556, 1000, 2000, &extra));
    }

    #[test]
    fn stage1_clamps_runaway_writer_and_stage2_pauses_top_writer_only_during_active_stall() {
        let (clamped, act) = decide_storage_brake(0, false, 2000, &[(101, 4 * 1024 * 1024, true)]);
        assert!(clamped.is_empty());
        assert_eq!(act, StorageBrakeAction::None);

        let (clamped, act) =
            decide_storage_brake(0, true, 2000, &[(202, 20 * 1024 * 1024, true)]);
        assert_eq!(clamped, vec![202]);
        assert_eq!(act, StorageBrakeAction::ClampIoOnly);

        let (clamped, act) = decide_storage_brake(
            5_200,
            true,
            2000,
            &[
                (301, 45 * 1024 * 1024, true),
                (302, 120 * 1024 * 1024, true),
                (303, 200 * 1024 * 1024, false),
            ],
        );
        assert_eq!(clamped, vec![301, 302, 303]);
        assert_eq!(act, StorageBrakeAction::PauseTopWriter { pid: 302 });
    }

    #[test]
    fn foreground_transition_restores_clamped_process_while_still_alive() {
        let now = Instant::now();
        let mut clamped = HashMap::new();
        clamped.insert((4001, 999), ("python.exe".to_string(), now));
        clamped.insert((4002, 888), ("exited.exe".to_string(), now));
        clamped.insert((4003, 777), ("busy_bg.exe".to_string(), now));

        // 4001 is alive AND became foreground; 4002 exited; 4003 is still busy in background.
        let all_live_pids: HashSet<u32> = [4001, 4003].into_iter().collect();
        let mut actions = classify_clamped_restore_actions(&clamped, &all_live_pids, 4001, now);
        actions.sort_unstable();
        assert_eq!(
            actions,
            vec![
                (4001, 999, true),  // foreground -> MUST restore I/O + Page priority!
                (4002, 888, false), // exited -> drop tracking without touching PID
            ]
        );
    }

    #[test]
    fn volatile_marker_roundtrips_and_rejects_invalid_values() {
        let s = format_volatile_marker(12345, 987654321);
        assert_eq!(parse_volatile_marker(&s), Some((12345, 987654321)));
        assert_eq!(parse_volatile_marker("4:999"), None);
        assert_eq!(parse_volatile_marker("12345:0"), None);
        assert_eq!(parse_volatile_marker("garbage"), None);
    }
}
