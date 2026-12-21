//! Lifecycle management for the always-on `rustwind.exe` OS daemon (`start|stop|status|install-startup|uninstall-startup`).

use std::ffi::OsString;
use std::fs;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::sys::{CREATE_NO_WINDOW, reg_query_value, run_silent_result};

const HKCU_RUN: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
const RUN_VALUE: &str = "RustWinOS";
const LEGACY_RUN_VALUE: &str = "RustWinDaemon";
const SUPERVISOR_TASK_NAME: &str = "RustWin OS Core Supervisor";

fn daemon_exe() -> PathBuf {
    rustwin_vram::paths::sibling_exe("rustwind.exe")
}

fn data_dir() -> PathBuf {
    rustwin_vram::paths::data_dir()
}

const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetSystemDirectoryW(buf: *mut u16, size: u32) -> u32;
    fn OpenProcess(dwDesiredAccess: u32, bInheritHandle: i32, dwProcessId: u32) -> isize;
    fn CloseHandle(hObject: isize) -> i32;
    fn QueryFullProcessImageNameW(
        hProcess: isize,
        dwFlags: u32,
        lpExeName: *mut u16,
        lpdwSize: *mut u32,
    ) -> i32;
}

fn system32_schtasks() -> PathBuf {
    let mut buf = [0u16; 260];
    let n = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    let sys32 = if n > 0 && n < buf.len() {
        let p = PathBuf::from(OsString::from_wide(&buf[..n]));
        if p.is_absolute() {
            p
        } else {
            PathBuf::from(format!(
                "{}:\\Windows\\System32",
                rustwin_vram::paths::system_drive_letter()
            ))
        }
    } else {
        PathBuf::from(format!(
            "{}:\\Windows\\System32",
            rustwin_vram::paths::system_drive_letter()
        ))
    };
    sys32.join("schtasks.exe")
}

fn supervisor_task_exists() -> bool {
    let schtasks = system32_schtasks();
    Command::new(&schtasks)
        .args(["/Query", "/TN", SUPERVISOR_TASK_NAME])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .is_ok_and(|s| s.success())
}

fn start_supervisor_task() -> bool {
    let schtasks = system32_schtasks();
    Command::new(&schtasks)
        .args(["/Run", "/TN", SUPERVISOR_TASK_NAME])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .is_ok_and(|s| s.success())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DaemonPingReply {
    pid: u32,
    version: String,
}

fn parse_ping_reply(resp: &str) -> Option<DaemonPingReply> {
    if rustwin_vram::ipc::ipc_get_bool(resp, "ok") != Some(true) {
        return None;
    }
    let pid = rustwin_vram::ipc::ipc_get_u32(resp, "pid").filter(|&p| p > 0)?;
    let version = rustwin_vram::ipc::ipc_get_str(resp, "version").unwrap_or_default();
    Some(DaemonPingReply { pid, version })
}

fn probe_daemon_ping() -> Option<DaemonPingReply> {
    let resp = rustwin_vram::ipc::send_request("{\"cmd\":\"ping\"}", 250).ok()?;
    parse_ping_reply(&resp)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DaemonStartAction {
    AlreadyRunning(u32),
    StartViaSupervisor,
    RefuseUnprivilegedWithSupervisor,
    SpawnDirect,
}

fn decide_daemon_start(
    live_ping_pid: Option<u32>,
    pid_file_pid: Option<u32>,
    has_supervisor: bool,
    elevated: bool,
) -> DaemonStartAction {
    if let Some(pid) = live_ping_pid.or(pid_file_pid) {
        return DaemonStartAction::AlreadyRunning(pid);
    }
    if has_supervisor {
        if elevated {
            DaemonStartAction::StartViaSupervisor
        } else {
            DaemonStartAction::RefuseUnprivilegedWithSupervisor
        }
    } else {
        DaemonStartAction::SpawnDirect
    }
}

fn is_pid_rustwind(pid: u32) -> bool {
    if pid <= 4 {
        return false;
    }
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h == 0 {
            return false;
        }
        let mut buf = [0u16; 512];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len) != 0;
        let _ = CloseHandle(h);
        if !ok || len == 0 {
            return false;
        }
        let full = String::from_utf16_lossy(&buf[..len as usize]);
        full.rsplit(['\\', '/'])
            .next()
            .is_some_and(|n| n.eq_ignore_ascii_case("rustwind.exe"))
    }
}

pub fn read_running_pid() -> Option<u32> {
    let pid_text = rustwin_vram::paths::read_daemon_state_file("rustwind.pid")?;
    let pid = pid_text.trim().parse::<u32>().ok()?;
    // Native Win32 OpenProcess + QueryFullProcessImageNameW (<0.1 ms, zero tasklist.exe spawn!)
    is_pid_rustwind(pid).then_some(pid)
}

pub fn read_telemetry_raw() -> Option<String> {
    rustwin_vram::paths::read_daemon_state_file("rustwind-telemetry.json")
}

pub fn start_daemon() -> i32 {
    // 1. Check live IPC ping FIRST (even if pid-file is elevated/unreadable) + pid-file guard.
    if let Some(reply) = probe_daemon_ping() {
        if reply.version.is_empty() {
            println!("rustwind is already running (PID {}).", reply.pid);
        } else {
            println!(
                "rustwind is already running (PID {}, v{}).",
                reply.pid, reply.version
            );
        }
        return 0;
    }
    let pid_file_pid = read_running_pid();
    let has_supervisor = supervisor_task_exists();
    let elevated = rustwin_vram::nt_basis::is_process_elevated();

    match decide_daemon_start(None, pid_file_pid, has_supervisor, elevated) {
        DaemonStartAction::AlreadyRunning(pid) => {
            println!("rustwind is already running (PID {pid}).");
            0
        }
        DaemonStartAction::StartViaSupervisor => {
            let _ = fs::remove_file(data_dir().join("rustwind.stop"));
            // Keep Task Scheduler `IgnoreNew`: retry `schtasks /Run` and poll IPC `ping` up to 15s.
            let deadline = Instant::now() + Duration::from_secs(15);
            let mut last_kick = Instant::now()
                .checked_sub(Duration::from_secs(10))
                .unwrap_or_else(Instant::now);
            loop {
                if let Some(reply) = probe_daemon_ping() {
                    if reply.version.is_empty() {
                        println!(
                            "OK started rustwind via '{SUPERVISOR_TASK_NAME}' (PID {}).",
                            reply.pid
                        );
                    } else {
                        println!(
                            "OK started rustwind via '{SUPERVISOR_TASK_NAME}' (PID {}, v{}).",
                            reply.pid, reply.version
                        );
                    }
                    return 0;
                }
                if Instant::now() >= deadline {
                    break;
                }
                if last_kick.elapsed() >= Duration::from_millis(800) {
                    let _ = start_supervisor_task();
                    last_kick = Instant::now();
                }
                std::thread::sleep(Duration::from_millis(400));
            }
            eprintln!(
                "ERROR: '{SUPERVISOR_TASK_NAME}' did not bring rustwind online within 15s (not spawning a duplicate Medium-IL daemon)."
            );
            1
        }
        DaemonStartAction::RefuseUnprivilegedWithSupervisor => {
            eprintln!(
                "INFO: Elevated scheduled task '{SUPERVISOR_TASK_NAME}' owns the rustwind daemon on this PC."
            );
            eprintln!(
                "Refusing to spawn a second conflicting Medium-IL rustwind.exe. Run from an elevated Administrator prompt (`rustwin daemon start` or `schtasks /Run /TN \"{SUPERVISOR_TASK_NAME}\"`) to start it."
            );
            1
        }
        DaemonStartAction::SpawnDirect => {
            let exe = daemon_exe();
            if !exe.is_file() {
                eprintln!("ERROR: {} not found.", exe.display());
                return 1;
            }
            let _ = fs::remove_file(data_dir().join("rustwind.stop"));
            match Command::new(&exe)
                .creation_flags(CREATE_NO_WINDOW)
                .spawn()
            {
                Ok(child) => {
                    let child_pid = child.id();
                    let deadline = Instant::now() + Duration::from_secs(6);
                    while Instant::now() < deadline {
                        if let Some(reply) = probe_daemon_ping() {
                            if reply.version.is_empty() {
                                println!("OK started rustwind OS daemon (PID {}).", reply.pid);
                            } else {
                                println!(
                                    "OK started rustwind OS daemon (PID {}, v{}).",
                                    reply.pid, reply.version
                                );
                            }
                            return 0;
                        }
                        std::thread::sleep(Duration::from_millis(250));
                    }
                    if is_pid_rustwind(child_pid) {
                        println!("OK started rustwind OS daemon (PID {child_pid}).");
                        0
                    } else {
                        eprintln!("ERROR: rustwind (PID {child_pid}) exited before answering IPC ping.");
                        1
                    }
                }
                Err(e) => {
                    eprintln!("ERROR starting rustwind: {e}");
                    1
                }
            }
        }
    }
}

pub fn stop_daemon() -> i32 {
    let live_pid = probe_daemon_ping().map(|r| r.pid).or_else(read_running_pid);
    let Some(pid) = live_pid else {
        println!("rustwind is not running.");
        return 0;
    };
    let stop_file = data_dir().join("rustwind.stop");
    let _ = rustwin_vram::ipc::stop_daemon_via_ipc();
    let _ = fs::write(&stop_file, "stop");
    for _ in 0..40 {
        std::thread::sleep(Duration::from_millis(125));
        if !is_pid_rustwind(pid) && probe_daemon_ping().is_none() && read_running_pid().is_none() {
            println!("OK stopped rustwind cleanly (PID {pid}, EcoQoS restored).");
            return 0;
        }
    }
    eprintln!("WARN: rustwind (PID {pid}) did not exit within 5s.");
    1
}

pub fn install_startup() -> i32 {
    let exe = daemon_exe();
    let cmd = format!("\"{}\"", exe.display());
    match run_silent_result(
        "reg.exe",
        &["add", HKCU_RUN, "/v", RUN_VALUE, "/t", "REG_SZ", "/d", &cmd, "/f"],
    ) {
        Ok(_) => {
            println!("OK registered {RUN_VALUE} in HKCU Run -> {cmd}");
            0
        }
        Err(e) => {
            eprintln!("ERROR: {e}");
            1
        }
    }
}

pub fn uninstall_startup() -> i32 {
    let mut removed_any = false;
    let mut had_err = false;
    for key in [RUN_VALUE, LEGACY_RUN_VALUE] {
        if reg_query_value(HKCU_RUN, Some(key)).is_some() {
            match run_silent_result("reg.exe", &["delete", HKCU_RUN, "/v", key, "/f"]) {
                Ok(_) => {
                    println!("OK removed {key} from HKCU Run.");
                    removed_any = true;
                }
                Err(e) => {
                    eprintln!("ERROR removing {key}: {e}");
                    had_err = true;
                }
            }
        }
    }
    if !removed_any && !had_err {
        println!("{RUN_VALUE} is not registered in HKCU Run.");
    }
    if had_err { 1 } else { 0 }
}

pub fn print_daemon_status() {
    println!("=== RustWin OS Daemon (`rustwind`) ===");
    if let Some(reply) = probe_daemon_ping() {
        if reply.version.is_empty() {
            println!("  State:   RUNNING (PID {}, IPC online)", reply.pid);
        } else {
            println!(
                "  State:   RUNNING (PID {}, v{}, IPC online)",
                reply.pid, reply.version
            );
        }
    } else if let Some(pid) = read_running_pid() {
        println!("  State:   RUNNING (PID {pid})");
    } else {
        println!("  State:   STOPPED");
    }
    let has_supervisor = supervisor_task_exists();
    let hkcu_autostart = reg_query_value(HKCU_RUN, Some(RUN_VALUE)).is_some()
        || reg_query_value(HKCU_RUN, Some(LEGACY_RUN_VALUE)).is_some();
    let startup_label = if has_supervisor {
        "enabled (Task Scheduler: RustWin OS Core Supervisor)"
    } else if hkcu_autostart {
        "enabled (HKCU Run)"
    } else {
        "disabled"
    };
    println!("  Startup: {startup_label}");
    if let Some(tel) = read_telemetry_raw() {
        println!("  Latest telemetry:\n{tel}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ping_reply_parser_and_single_daemon_guard_decisions() {
        let rep = parse_ping_reply(r#"{"ok":true,"pong":true,"pid":7504,"version":"2.2.0"}"#)
            .expect("valid ping");
        assert_eq!(rep.pid, 7504);
        assert_eq!(rep.version, "2.2.0");
        assert!(parse_ping_reply(r#"{"ok":false,"pid":7504}"#).is_none());
        assert!(parse_ping_reply(r#"{"ok":true,"pid":0}"#).is_none());

        // Live ping or pid-file always reports AlreadyRunning (never duplicates!)
        assert_eq!(
            decide_daemon_start(Some(100), None, true, false),
            DaemonStartAction::AlreadyRunning(100)
        );
        assert_eq!(
            decide_daemon_start(None, Some(200), true, true),
            DaemonStartAction::AlreadyRunning(200)
        );

        // When Supervisor task exists: elevated starts via Supervisor; unprivileged refuses duplicate
        assert_eq!(
            decide_daemon_start(None, None, true, true),
            DaemonStartAction::StartViaSupervisor
        );
        assert_eq!(
            decide_daemon_start(None, None, true, false),
            DaemonStartAction::RefuseUnprivilegedWithSupervisor
        );

        // Without Supervisor task and no running daemon: direct spawn allowed
        assert_eq!(
            decide_daemon_start(None, None, false, false),
            DaemonStartAction::SpawnDirect
        );
        assert_eq!(
            decide_daemon_start(None, None, false, true),
            DaemonStartAction::SpawnDirect
        );
    }
}
