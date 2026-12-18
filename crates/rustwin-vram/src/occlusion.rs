//! macOS App Nap / Linux Wayland Exact 2D Z-Order Window Occlusion Engine &
//! Windowless `explorer.exe /factory` Zombie Detector.
//!
//! - Walks visible top-level windows in exact front-to-back Z-order (`EnumWindows`) with
//!   `catch_unwind` FFI protection and saturating `i64` rectangle geometry.
//! - Uses `DwmGetWindowAttribute(DWMWA_EXTENDED_FRAME_BOUNDS)` with multi-monitor-safe clipping
//!   and exact 2D rectangle subtraction to identify windows >=99.5% covered by higher-Z opaque windows.
//! - Minimizes occluded background hog windows via `ShowWindowAsync(SW_SHOWMINNOACTIVE = 7)`
//!   without stealing keyboard focus, triggering Chromium Viz `IDXGIDevice3::Trim()` and DWM
//!   4K swapchain buffer release.
//! - Detects and (strictly on explicit user opt-in) terminates orphaned secondary
//!   `explorer.exe /factory,` COM processes using TOCTOU-free handle-pinned verification:
//!   same logon session, non-empty verified primary shell, `QueryFullProcessImageNameW` ending in
//!   `\windows\explorer.exe`, `NtQueryInformationProcess(ProcessCommandLineInformation)` containing
//!   `/factory,`, process age >= 30s, and re-verified zero visible/folder/shell windows while holding
//!   the open process handle.

use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::mem::size_of;

use crate::telemetry::list_processes_with_parent;
use crate::{PROTECTED_NEVER_THROTTLE, exe_basename_lower, should_govern_when_background};

const DWMWA_EXTENDED_FRAME_BOUNDS: u32 = 9;
const DWMWA_CLOAKED: u32 = 14;
const GWL_EXSTYLE: i32 = -20;
const WS_EX_TOOLWINDOW: i32 = 0x0000_0080;
const WS_EX_LAYERED: i32 = 0x0008_0000;
const WS_EX_TRANSPARENT: i32 = 0x0000_0020;
const SW_SHOWMINNOACTIVE: i32 = 7;
const MONITOR_DEFAULTTONEAREST: u32 = 2;
const PROCESS_TERMINATE: u32 = 0x0001;
const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
const PROCESS_COMMAND_LINE_INFORMATION: u32 = 60;
const INVALID_HANDLE_VALUE: isize = -1;
const EXPLORER_ZOMBIE_MIN_AGE_100NS: u64 = 30 * 10_000_000; // 30 seconds
const OCCLUSION_FULL_PCT: f64 = 99.5;

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Rect {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

impl Rect {
    pub fn width_i64(self) -> i64 {
        (i64::from(self.right) - i64::from(self.left)).max(0)
    }
    pub fn height_i64(self) -> i64 {
        (i64::from(self.bottom) - i64::from(self.top)).max(0)
    }
    pub fn area(self) -> i64 {
        self.width_i64().saturating_mul(self.height_i64())
    }
    pub fn intersect(self, other: Rect) -> Option<Rect> {
        let r = Rect {
            left: self.left.max(other.left),
            top: self.top.max(other.top),
            right: self.right.min(other.right),
            bottom: self.bottom.min(other.bottom),
        };
        (r.right > r.left && r.bottom > r.top).then_some(r)
    }
}

#[repr(C)]
struct MonitorInfo {
    cb_size: u32,
    rc_monitor: Rect,
    rc_work: Rect,
    dw_flags: u32,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct FileTime {
    low: u32,
    high: u32,
}

impl FileTime {
    fn as_u64(self) -> u64 {
        (u64::from(self.high) << 32) | u64::from(self.low)
    }
}

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *const u16,
}

type EnumWindowsProc = unsafe extern "system" fn(isize, isize) -> i32;

#[link(name = "user32")]
unsafe extern "system" {
    fn EnumWindows(lpEnumFunc: EnumWindowsProc, lParam: isize) -> i32;
    fn GetForegroundWindow() -> isize;
    fn GetShellWindow() -> isize;
    fn FindWindowW(lpClassName: *const u16, lpWindowName: *const u16) -> isize;
    fn GetWindowThreadProcessId(hWnd: isize, lpdwProcessId: *mut u32) -> u32;
    fn IsWindowVisible(hWnd: isize) -> i32;
    fn IsIconic(hWnd: isize) -> i32;
    fn GetWindowRect(hWnd: isize, lpRect: *mut Rect) -> i32;
    fn GetWindowTextW(hWnd: isize, lpString: *mut u16, nMaxCount: i32) -> i32;
    fn GetClassNameW(hWnd: isize, lpClassName: *mut u16, nMaxCount: i32) -> i32;
    fn GetWindowLongW(hWnd: isize, nIndex: i32) -> i32;
    fn MonitorFromWindow(hWnd: isize, dwFlags: u32) -> isize;
    fn GetMonitorInfoW(hMonitor: isize, lpmi: *mut MonitorInfo) -> i32;
    fn ShowWindowAsync(hWnd: isize, nCmdShow: i32) -> i32;
}

#[link(name = "dwmapi")]
unsafe extern "system" {
    fn DwmGetWindowAttribute(
        hwnd: isize,
        dwAttribute: u32,
        pvAttribute: *mut c_void,
        cbAttribute: u32,
    ) -> i32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentProcessId() -> u32;
    fn ProcessIdToSessionId(dwProcessId: u32, pSessionId: *mut u32) -> i32;
    fn TerminateProcess(hProcess: isize, uExitCode: u32) -> i32;
    fn CloseHandle(hObject: isize) -> i32;
    fn QueryFullProcessImageNameW(
        hProcess: isize,
        dwFlags: u32,
        lpExeName: *mut u16,
        lpdwSize: *mut u32,
    ) -> i32;
    fn GetProcessTimes(
        hProcess: isize,
        lpCreationTime: *mut FileTime,
        lpExitTime: *mut FileTime,
        lpKernelTime: *mut FileTime,
        lpUserTime: *mut FileTime,
    ) -> i32;
    fn GetSystemTimeAsFileTime(lpSystemTimeAsFileTime: *mut FileTime);
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtQueryInformationProcess(
        processHandle: isize,
        processInformationClass: u32,
        processInformation: *mut c_void,
        processInformationLength: u32,
        returnLength: *mut u32,
    ) -> i32;
}

struct OwnedProcessHandle(isize);
impl OwnedProcessHandle {
    fn open(access: u32, pid: u32) -> Option<Self> {
        let h = crate::gpu_prio::audited_open_process(access, pid, None);
        (h != 0 && h != INVALID_HANDLE_VALUE).then_some(Self(h))
    }
}
impl Drop for OwnedProcessHandle {
    fn drop(&mut self) {
        if self.0 != 0 && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: Valid process handle opened by OpenProcess.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

/// Exact 2D rectangle subtraction: returns the fragments of `base` NOT covered by `cut`.
pub fn subtract_rect(base: Rect, cut: Rect) -> Vec<Rect> {
    let Some(ov) = base.intersect(cut) else {
        return vec![base];
    };
    let mut out = Vec::with_capacity(4);
    if ov.top > base.top {
        out.push(Rect {
            left: base.left,
            top: base.top,
            right: base.right,
            bottom: ov.top,
        });
    }
    if ov.bottom < base.bottom {
        out.push(Rect {
            left: base.left,
            top: ov.bottom,
            right: base.right,
            bottom: base.bottom,
        });
    }
    if ov.left > base.left {
        out.push(Rect {
            left: base.left,
            top: ov.top,
            right: ov.left,
            bottom: ov.bottom,
        });
    }
    if ov.right < base.right {
        out.push(Rect {
            left: ov.right,
            top: ov.top,
            right: base.right,
            bottom: ov.bottom,
        });
    }
    out
}

/// Computes what fraction (0.0..=100.0) of `target` is covered by the union of `occluders`.
pub fn compute_occluded_pct(target: Rect, occluders: &[Rect]) -> f64 {
    let total_area = target.area();
    if total_area <= 0 {
        return 0.0;
    }
    let mut uncovered = vec![target];
    for &occ in occluders {
        if uncovered.is_empty() {
            break;
        }
        let mut next = Vec::with_capacity(uncovered.len() + 4);
        for r in uncovered {
            next.extend(subtract_rect(r, occ));
        }
        if next.len() > 256 {
            let rem_area: i64 = next.iter().fold(0i64, |acc, r| acc.saturating_add(r.area()));
            let covered = total_area.saturating_sub(rem_area).clamp(0, total_area);
            return (covered as f64 / total_area as f64) * 100.0;
        }
        uncovered = next;
    }
    let rem_area: i64 = uncovered.iter().fold(0i64, |acc, r| acc.saturating_add(r.area()));
    let covered = total_area.saturating_sub(rem_area).clamp(0, total_area);
    (covered as f64 / total_area as f64) * 100.0
}

#[derive(Debug, Clone)]
pub struct WindowOcclusionInfo {
    pub hwnd: isize,
    pub pid: u32,
    pub exe_name: String,
    pub title: String,
    pub class_name: String,
    pub rect: Rect,
    pub is_iconic: bool,
    pub is_foreground: bool,
    pub occluded_pct: f64,
    pub fully_occluded: bool,
    pub eligible_hog: bool,
}

/// Returns current foreground window PID (0 if none).
pub fn foreground_pid() -> u32 {
    // SAFETY: Standard user32 queries with valid stack output pointer.
    unsafe {
        let hwnd = GetForegroundWindow();
        if hwnd == 0 {
            return 0;
        }
        let mut pid = 0u32;
        GetWindowThreadProcessId(hwnd, &mut pid);
        pid
    }
}

fn read_window_text(hwnd: isize) -> String {
    let mut buf = [0u16; 256];
    // SAFETY: Valid buffer and length passed to GetWindowTextW.
    let len = unsafe { GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32) };
    if len <= 0 {
        String::new()
    } else {
        let clamped = (len as usize).min(buf.len());
        String::from_utf16_lossy(&buf[..clamped])
    }
}

fn read_class_name(hwnd: isize) -> String {
    let mut buf = [0u16; 128];
    // SAFETY: Valid buffer and length passed to GetClassNameW.
    let len = unsafe { GetClassNameW(hwnd, buf.as_mut_ptr(), buf.len() as i32) };
    if len <= 0 {
        String::new()
    } else {
        let clamped = (len as usize).min(buf.len());
        String::from_utf16_lossy(&buf[..clamped])
    }
}

fn is_window_cloaked(hwnd: isize) -> bool {
    let mut cloaked = 0u32;
    // SAFETY: Standard DwmGetWindowAttribute query for u32 DWMWA_CLOAKED.
    let hr = unsafe {
        DwmGetWindowAttribute(
            hwnd,
            DWMWA_CLOAKED,
            (&raw mut cloaked).cast::<c_void>(),
            size_of::<u32>() as u32,
        )
    };
    hr == 0 && cloaked != 0
}

/// Returns `(visual_rect, spans_multiple_monitors)`.
/// Clips invisible maximized -8px borders to `rc_work` ONLY when the window lies within a single
/// monitor (16px border margin); windows spanning multiple monitors are NOT clipped so visible
/// portions on secondary monitors cannot be falsely marked 100% occluded.
fn visual_window_rect(hwnd: isize) -> Option<(Rect, bool)> {
    let mut rect = Rect::default();
    // SAFETY: DWMWA_EXTENDED_FRAME_BOUNDS writes a RECT; fallback to GetWindowRect.
    let hr = unsafe {
        DwmGetWindowAttribute(
            hwnd,
            DWMWA_EXTENDED_FRAME_BOUNDS,
            (&raw mut rect).cast::<c_void>(),
            size_of::<Rect>() as u32,
        )
    };
    // SAFETY: Fallback GetWindowRect on same valid stack local.
    if hr != 0 && unsafe { GetWindowRect(hwnd, &mut rect) } == 0 {
        return None;
    }
    // SAFETY: Read-only monitor bounds lookup for `hwnd`.
    let hmon = unsafe { MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST) };
    if hmon != 0 {
        let mut mi = MonitorInfo {
            cb_size: size_of::<MonitorInfo>() as u32,
            rc_monitor: Rect::default(),
            rc_work: Rect::default(),
            dw_flags: 0,
        };
        // SAFETY: `mi.cb_size` initialized to `size_of::<MonitorInfo>()`.
        if unsafe { GetMonitorInfoW(hmon, &mut mi) } != 0 {
            const BORDER_TOL: i64 = 16;
            let fits_single_mon = i64::from(rect.left) >= i64::from(mi.rc_monitor.left) - BORDER_TOL
                && i64::from(rect.top) >= i64::from(mi.rc_monitor.top) - BORDER_TOL
                && i64::from(rect.right) <= i64::from(mi.rc_monitor.right) + BORDER_TOL
                && i64::from(rect.bottom) <= i64::from(mi.rc_monitor.bottom) + BORDER_TOL;
            if fits_single_mon {
                if let Some(clipped) = rect.intersect(mi.rc_work) {
                    return Some((clipped, false));
                }
            } else if rect.area() > 0 {
                return Some((rect, true));
            }
        }
    }
    (rect.area() > 0).then_some((rect, false))
}

unsafe extern "system" fn collect_hwnd_cb(hwnd: isize, lparam: isize) -> i32 {
    if lparam == 0 {
        return 0;
    }
    let res = std::panic::catch_unwind(|| {
        // SAFETY: `lparam` is the address of a stack-local `Vec<isize>` alive during synchronous EnumWindows.
        let list = unsafe { &mut *(std::ptr::with_exposed_provenance_mut::<Vec<isize>>(lparam as usize)) };
        if list.len() < 4096 {
            list.push(hwnd);
        }
    });
    i32::from(res.is_ok())
}

fn enumerate_top_level_hwnds() -> Vec<isize> {
    let mut hwnds = Vec::with_capacity(256);
    let ptr_val = (&raw mut hwnds).expose_provenance() as isize;
    // SAFETY: `hwnds` lives on this stack frame for the synchronous EnumWindows call.
    unsafe {
        let _ = EnumWindows(collect_hwnd_cb, ptr_val);
    }
    hwnds
}

/// Computes exact front-to-back 2D occlusion state for all visible top-level application windows.
pub fn scan_window_occlusion() -> Vec<WindowOcclusionInfo> {
    // SAFETY: Read-only Win32 foreground window query.
    let fg_hwnd = unsafe { GetForegroundWindow() };
    let mut fg_pid = 0u32;
    if fg_hwnd != 0 {
        // SAFETY: `fg_pid` is a valid stack output pointer.
        unsafe {
            GetWindowThreadProcessId(fg_hwnd, &mut fg_pid);
        }
    }
    let pid_names: HashMap<u32, String> = list_processes_with_parent()
        .into_iter()
        .map(|(pid, _, name)| (pid, name))
        .collect();
    let fg_exe = pid_names.get(&fg_pid).map(|s| exe_basename_lower(s));

    let hwnds = enumerate_top_level_hwnds();
    let mut occluders: Vec<Rect> = Vec::new();
    let mut out = Vec::new();

    for hwnd in hwnds {
        // SAFETY: Read-only Win32 window state queries.
        let visible = unsafe { IsWindowVisible(hwnd) != 0 };
        if !visible || is_window_cloaked(hwnd) {
            continue;
        }
        // SAFETY: Read-only extended style lookup.
        let ex_style = unsafe { GetWindowLongW(hwnd, GWL_EXSTYLE) };
        if (ex_style & WS_EX_TOOLWINDOW) != 0 || (ex_style & WS_EX_TRANSPARENT) != 0 {
            continue;
        }
        let title = read_window_text(hwnd);
        if title.is_empty() {
            continue;
        }
        let class_name = read_class_name(hwnd);
        if matches!(
            class_name.as_str(),
            "Progman" | "WorkerW" | "Shell_TrayWnd" | "Shell_SecondaryTrayWnd" | "Windows.UI.Core.CoreWindow"
        ) {
            continue;
        }

        let mut pid = 0u32;
        // SAFETY: `pid` is a valid stack output pointer.
        unsafe {
            GetWindowThreadProcessId(hwnd, &mut pid);
        }
        let exe_name = pid_names
            .get(&pid)
            .cloned()
            .unwrap_or_else(|| format!("pid_{pid}"));
        // SAFETY: Read-only iconic state check.
        let iconic = unsafe { IsIconic(hwnd) != 0 };
        let is_fg = hwnd == fg_hwnd
            || fg_exe
                .as_deref()
                .is_some_and(|f| f == exe_basename_lower(&exe_name));

        let (rect, spans_multi_mon) = if iconic {
            (Rect::default(), false)
        } else {
            let Some((r, multi)) = visual_window_rect(hwnd) else {
                continue;
            };
            if r.width_i64() < 120 || r.height_i64() < 80 {
                continue;
            }
            (r, multi)
        };

        let occluded_pct = if iconic || is_fg {
            0.0
        } else {
            compute_occluded_pct(rect, &occluders)
        };
        let fully_occluded = !iconic && !is_fg && !spans_multi_mon && occluded_pct >= OCCLUSION_FULL_PCT;

        let is_layered = (ex_style & WS_EX_LAYERED) != 0;
        if !iconic && !is_layered && rect.width_i64() >= 240 && rect.height_i64() >= 180 {
            occluders.push(rect);
        }

        let base = exe_basename_lower(&exe_name);
        let protected = PROTECTED_NEVER_THROTTLE.iter().any(|&p| p == base);
        let eligible_hog = !protected && should_govern_when_background(&exe_name);

        out.push(WindowOcclusionInfo {
            hwnd,
            pid,
            exe_name,
            title,
            class_name,
            rect,
            is_iconic: iconic,
            is_foreground: is_fg,
            occluded_pct,
            fully_occluded,
            eligible_hog,
        });
    }
    out
}

/// Minimizes an occluded background window WITHOUT stealing focus (`SW_SHOWMINNOACTIVE`),
/// prompting Chromium/Electron/DWM to drop 4K swapchain backbuffers & call `IDXGIDevice3::Trim()`.
pub fn minimize_window_noactivate(hwnd: isize) -> bool {
    if hwnd == 0 {
        return false;
    }
    // SAFETY: Non-blocking Win32 minimize without activation.
    unsafe { ShowWindowAsync(hwnd, SW_SHOWMINNOACTIVE) != 0 }
}

fn query_process_image_path(h: isize) -> Option<String> {
    let mut buf = [0u16; 512];
    let mut len = buf.len() as u32;
    // SAFETY: Valid process handle and writable UTF-16 buffer.
    let ok = unsafe { QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len) };
    if ok == 0 {
        return None;
    }
    let clamped = (len as usize).min(buf.len());
    Some(String::from_utf16_lossy(&buf[..clamped]))
}

fn query_process_command_line(h: isize) -> Option<String> {
    let mut backing = vec![0u64; 512]; // 4096 bytes, 8-byte aligned for UnicodeString
    let mut ret_len = 0u32;
    // SAFETY: `backing` is 8-byte aligned; ProcessCommandLineInformation (60) works with PROCESS_QUERY_LIMITED_INFORMATION.
    let st = unsafe {
        NtQueryInformationProcess(
            h,
            PROCESS_COMMAND_LINE_INFORMATION,
            backing.as_mut_ptr().cast::<c_void>(),
            (backing.len() * size_of::<u64>()) as u32,
            &mut ret_len,
        )
    };
    if st != 0 {
        return None;
    }
    let alloc_bytes = backing.len() * size_of::<u64>();
    let valid_bytes = (ret_len as usize).min(alloc_bytes);
    if valid_bytes < size_of::<UnicodeString>() {
        return None;
    }
    let buf_start = backing.as_ptr() as usize;
    let buf_end = buf_start.saturating_add(valid_bytes);
    // SAFETY: `backing` is 8-byte aligned and `valid_bytes >= size_of::<UnicodeString>()`.
    let us = unsafe { &*(backing.as_ptr().cast::<UnicodeString>()) };
    if us.buffer.is_null() || !us.buffer.is_aligned() {
        return None;
    }
    let ptr_addr = us.buffer as usize;
    let byte_len = usize::from(us.length);
    if ptr_addr < buf_start || ptr_addr.saturating_add(byte_len) > buf_end {
        return None;
    }
    let units = byte_len / size_of::<u16>();
    // SAFETY: Verified aligned and strictly within `[buf_start, buf_end)`.
    let slice = unsafe { std::slice::from_raw_parts(us.buffer, units) };
    Some(String::from_utf16_lossy(slice))
}

fn process_age_100ns(h: isize) -> Option<u64> {
    let mut create = FileTime::default();
    let mut exit = FileTime::default();
    let mut kernel = FileTime::default();
    let mut user = FileTime::default();
    // SAFETY: Valid process handle and stack-local FILETIME outputs.
    if unsafe { GetProcessTimes(h, &mut create, &mut exit, &mut kernel, &mut user) } == 0 {
        return None;
    }
    let mut now = FileTime::default();
    // SAFETY: Valid stack-local FILETIME output.
    unsafe {
        GetSystemTimeAsFileTime(&mut now);
    }
    Some(now.as_u64().saturating_sub(create.as_u64()))
}

fn current_session_id() -> Option<u32> {
    let mut sid = 0u32;
    // SAFETY: Standard Win32 session query for current process.
    let ok = unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut sid) };
    (ok != 0).then_some(sid)
}

fn pid_session_id(pid: u32) -> Option<u32> {
    let mut sid = 0u32;
    // SAFETY: Standard Win32 session query for `pid`.
    let ok = unsafe { ProcessIdToSessionId(pid, &mut sid) };
    (ok != 0).then_some(sid)
}

fn collect_primary_shell_pids() -> HashSet<u32> {
    let mut shell_pids = HashSet::new();
    // SAFETY: Standard read-only Win32 shell window lookups.
    unsafe {
        let sh = GetShellWindow();
        if sh != 0 {
            let mut p = 0u32;
            GetWindowThreadProcessId(sh, &mut p);
            if p != 0 {
                shell_pids.insert(p);
            }
        }
        let tray_cls: Vec<u16> = "Shell_TrayWnd\0".encode_utf16().collect();
        let tray = FindWindowW(tray_cls.as_ptr(), std::ptr::null());
        if tray != 0 {
            let mut p = 0u32;
            GetWindowThreadProcessId(tray, &mut p);
            if p != 0 {
                shell_pids.insert(p);
            }
        }
    }
    shell_pids
}

fn explorer_pids_with_windows(explorer_pids: &HashSet<u32>) -> HashSet<u32> {
    let mut active = HashSet::new();
    for hwnd in enumerate_top_level_hwnds() {
        let mut pid = 0u32;
        // SAFETY: Valid stack output pointer.
        unsafe {
            GetWindowThreadProcessId(hwnd, &mut pid);
        }
        if !explorer_pids.contains(&pid) {
            continue;
        }
        // SAFETY: Read-only visibility query.
        let visible = unsafe { IsWindowVisible(hwnd) != 0 };
        let cls = read_class_name(hwnd);
        if visible
            || matches!(
                cls.as_str(),
                "CabinetWClass" | "ExploreWClass" | "Progman" | "WorkerW" | "Shell_TrayWnd"
            )
        {
            active.insert(pid);
        }
    }
    active
}

fn verify_handle_is_aged_explorer_factory(h: isize) -> bool {
    let Some(img) = query_process_image_path(h) else {
        return false;
    };
    if !img.to_ascii_lowercase().ends_with(r"\windows\explorer.exe") {
        return false;
    }
    let Some(cmd) = query_process_command_line(h) else {
        return false;
    };
    if !cmd.to_ascii_lowercase().contains("/factory,") {
        return false;
    }
    let Some(age) = process_age_100ns(h) else {
        return false;
    };
    age >= EXPLORER_ZOMBIE_MIN_AGE_100NS
}

/// Identifies orphaned secondary `explorer.exe /factory,` COM processes in the current logon session
/// that are NOT the primary shell, have age >= 30s, have `/factory,` in their verified command line,
/// and own ZERO visible windows and ZERO `CabinetWClass` folder windows.
pub fn find_windowless_explorer_zombies() -> Vec<u32> {
    let Some(my_sid) = current_session_id() else {
        return Vec::new();
    };
    let shell_pids = collect_primary_shell_pids();
    // Fail-closed: if we cannot identify the primary shell, NEVER flag any explorer.exe as zombie.
    if shell_pids.is_empty() {
        return Vec::new();
    }

    let explorer_pids: HashSet<u32> = list_processes_with_parent()
        .into_iter()
        .filter(|(pid, _, name)| {
            name.eq_ignore_ascii_case("explorer.exe") && pid_session_id(*pid) == Some(my_sid)
        })
        .map(|(pid, _, _)| pid)
        .collect();

    if explorer_pids.is_empty() || !explorer_pids.iter().any(|p| shell_pids.contains(p)) {
        return Vec::new();
    }

    let mut active_window_pids = shell_pids;
    active_window_pids.extend(explorer_pids_with_windows(&explorer_pids));

    let mut zombies = Vec::new();
    for pid in explorer_pids {
        if active_window_pids.contains(&pid) {
            continue;
        }
        if let Some(h) = OwnedProcessHandle::open(PROCESS_QUERY_LIMITED_INFORMATION, pid)
            && verify_handle_is_aged_explorer_factory(h.0)
        {
            zombies.push(pid);
        }
    }
    zombies.sort_unstable();
    zombies
}

/// Explicitly terminates verified windowless secondary `explorer.exe /factory,` zombie processes
/// via `TerminateProcess`. Opens `PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION` in an
/// RAII handle (preventing PID reuse while pinned) and re-verifies session, image path, `/factory,`
/// command line, >=30s age, primary shell presence, and zero windows before termination.
pub fn reclaim_windowless_explorer_zombies() -> Vec<u32> {
    let Some(my_sid) = current_session_id() else {
        return Vec::new();
    };
    let candidates = find_windowless_explorer_zombies();
    let mut reclaimed = Vec::new();
    for pid in candidates {
        let Some(h) =
            OwnedProcessHandle::open(PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION, pid)
        else {
            continue;
        };
        if pid_session_id(pid) != Some(my_sid) || !verify_handle_is_aged_explorer_factory(h.0) {
            continue;
        }
        // Re-check shell & window ownership while handle is pinned to defeat TOCTOU
        let shell_pids = collect_primary_shell_pids();
        if shell_pids.is_empty() || shell_pids.contains(&pid) {
            continue;
        }
        let mut check_set = HashSet::with_capacity(1);
        check_set.insert(pid);
        if !explorer_pids_with_windows(&check_set).is_empty() {
            continue;
        }
        // SAFETY: Handle `h.0` is pinned, verified `\windows\explorer.exe /factory,` age >=30s,
        // same session, non-shell, zero visible/folder windows.
        if unsafe { TerminateProcess(h.0, 0) } != 0 {
            reclaimed.push(pid);
        }
    }
    reclaimed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rect_occlusion_handles_full_partial_split_and_extreme_coords() {
        let target = Rect { left: 0, top: 0, right: 1000, bottom: 1000 };
        assert_eq!(compute_occluded_pct(target, &[]), 0.0);

        let left_half = Rect { left: 0, top: 0, right: 500, bottom: 1000 };
        assert!((compute_occluded_pct(target, &[left_half]) - 50.0).abs() < 1e-6);

        let right_half = Rect { left: 500, top: 0, right: 1000, bottom: 1000 };
        assert!((compute_occluded_pct(target, &[left_half, right_half]) - 100.0).abs() < 1e-6);

        let middle = Rect { left: 250, top: 0, right: 750, bottom: 1000 };
        assert!((compute_occluded_pct(target, &[left_half, middle]) - 75.0).abs() < 1e-6);

        // Extreme i32 coordinates must never overflow or panic
        let extreme = Rect { left: i32::MIN, top: i32::MIN, right: i32::MAX, bottom: i32::MAX };
        assert!(extreme.width_i64() > 0 && extreme.area() > 0);
    }

    #[test]
    fn live_window_occlusion_scan_runs_without_panic() {
        let wins = scan_window_occlusion();
        for w in &wins {
            assert!(w.occluded_pct >= 0.0 && w.occluded_pct <= 100.01);
        }
    }
}
