//! Lifecycle management for the always-on `rustwind.exe` OS daemon (`start|stop|status|install-startup|uninstall-startup`).

use std::fs;
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

use crate::sys::{CREATE_NO_WINDOW, reg_query_value, run_silent_result};

const HKCU_RUN: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
const RUN_VALUE: &str = "RustWinOS";
const LEGACY_RUN_VALUE: &str = "RustWinDaemon";

fn daemon_exe() -> PathBuf {
    rustwin_vram::paths::sibling_exe("rustwind.exe")
}

fn data_dir() -> PathBuf {
    rustwin_vram::paths::data_dir()
}

const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn OpenProcess(dwDesiredAccess: u32, bInheritHandle: i32, dwProcessId: u32) -> isize;
    fn CloseHandle(hObject: isize) -> i32;
    fn QueryFullProcessImageNameW(
        hProcess: isize,
        dwFlags: u32,
        lpExeName: *mut u16,
        lpdwSize: *mut u32,
    ) -> i32;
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
    if let Some(pid) = read_running_pid() {
        println!("rustwind is already running (PID {pid}).");
        return 0;
    }
    let exe = daemon_exe();
    if !exe.is_file() {
        eprintln!("ERROR: {} not found.", exe.display());
        return 1;
    }
    let _ = fs::remove_file(data_dir().join("rustwind.stop"));
    let cfg = data_dir();
    match Command::new(&exe)
        .env("RUSTYFILES_CONFIG_DIR", &cfg)
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
    {
        Ok(child) => {
            std::thread::sleep(Duration::from_millis(400));
            println!("OK started rustwind OS daemon (PID {}).", child.id());
            0
        }
        Err(e) => {
            eprintln!("ERROR starting rustwind: {e}");
            1
        }
    }
}

pub fn stop_daemon() -> i32 {
    let Some(pid) = read_running_pid() else {
        println!("rustwind is not running.");
        return 0;
    };
    let stop_file = data_dir().join("rustwind.stop");
    let _ = rustwin_vram::ipc::stop_daemon_via_ipc();
    let _ = fs::write(&stop_file, "stop");
    for _ in 0..25 {
        std::thread::sleep(Duration::from_millis(120));
        if read_running_pid().is_none() {
            println!("OK stopped rustwind cleanly (PID {pid}, EcoQoS restored).");
            return 0;
        }
    }
    eprintln!("WARN: rustwind (PID {pid}) did not exit within 3s.");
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
    match read_running_pid() {
        Some(pid) => println!("  State:   RUNNING (PID {pid})"),
        None => println!("  State:   STOPPED"),
    }
    let autostart = reg_query_value(HKCU_RUN, Some(RUN_VALUE)).is_some()
        || reg_query_value(HKCU_RUN, Some(LEGACY_RUN_VALUE)).is_some();
    println!("  Startup: {}", if autostart { "enabled (HKCU Run)" } else { "disabled" });
    if let Some(tel) = read_telemetry_raw() {
        println!("  Latest telemetry:\n{tel}");
    }
}
