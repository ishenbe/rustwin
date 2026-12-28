//! Native Stage-B 6-Workspace Virtual Desktop Engine (`vdesk.rs`, zero `explorer.exe` dependency).
//!
//! Manages 6 independent workspaces (`1..=6`) using Win32 window visibility (`ShowWindowAsync`)
//! with atomic persistence (`vdesk-state.tsv`) so hidden windows are ALWAYS tracked and cleanly
//! restored on `rustwind` shutdown, `WM_ENDSESSION`, `rustwin desk show-all`, or `rustwin restore`.
//! Never touches `dwm`, `rustyfiles`, `rustwin-bar`, `rustwin-palette`, desktop/shell hosts, or tool windows.

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

use crate::data_dir;

pub const DESKTOP_COUNT: u8 = 6;

pub const DESKTOP_NAMES: [&str; 6] = [
    "Основной",
    "Код / IDE",
    #[cfg(feature = "ai-ecosystem")]
    "AI / Мэй",
    #[cfg(not(feature = "ai-ecosystem"))]
    "AI / Compute",
    "3D / UE5",
    "Медиа",
    "Фон",
];

const SW_HIDE: i32 = 0;
const SW_SHOWNA: i32 = 8;
const SW_RESTORE: i32 = 9;
const GWL_EXSTYLE: i32 = -20;
const GW_OWNER: u32 = 4;
const WS_EX_TOOLWINDOW: u32 = 0x0000_0080;
const WS_EX_NOACTIVATE: u32 = 0x0800_0000;
const WS_EX_APPWINDOW: u32 = 0x0004_0000;
const DWMWA_CLOAKED: u32 = 14;
const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

#[link(name = "dwmapi")]
unsafe extern "system" {
    fn DwmGetWindowAttribute(
        hwnd: isize,
        dwAttribute: u32,
        pvAttribute: *mut std::ffi::c_void,
        cbAttribute: u32,
    ) -> i32;
}

#[link(name = "user32")]
unsafe extern "system" {
    fn EnumWindows(
        lpEnumFunc: unsafe extern "system" fn(isize, isize) -> i32,
        lParam: isize,
    ) -> i32;
    fn IsWindow(hWnd: isize) -> i32;
    fn IsWindowVisible(hWnd: isize) -> i32;
    fn IsIconic(hWnd: isize) -> i32;
    fn GetForegroundWindow() -> isize;
    fn SetForegroundWindow(hWnd: isize) -> i32;
    fn ShowWindowAsync(hWnd: isize, nCmdShow: i32) -> i32;
    fn GetWindowLongPtrW(hWnd: isize, nIndex: i32) -> isize;
    fn GetWindow(hWnd: isize, uCmd: u32) -> isize;
    fn GetClassNameW(hWnd: isize, lpClassName: *mut u16, nMaxCount: i32) -> i32;
    fn GetWindowTextLengthW(hWnd: isize) -> i32;
    fn GetWindowTextW(hWnd: isize, lpString: *mut u16, nMaxCount: i32) -> i32;
    fn GetWindowThreadProcessId(hWnd: isize, lpdwProcessId: *mut u32) -> u32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CloseHandle(hObject: isize) -> i32;
    fn QueryFullProcessImageNameW(
        hProcess: isize,
        dwFlags: u32,
        lpExeName: *mut u16,
        lpdwSize: *mut u32,
    ) -> i32;
    fn CreateMutexW(
        lpMutexAttributes: *const std::ffi::c_void,
        bInitialOwner: i32,
        lpName: *const u16,
    ) -> isize;
    fn WaitForSingleObject(hHandle: isize, dwMilliseconds: u32) -> u32;
    fn ReleaseMutex(hMutex: isize) -> i32;
}

const WAIT_OBJECT_0: u32 = 0x0000_0000;
const WAIT_ABANDONED: u32 = 0x0000_0080;

struct VDeskLock {
    handle: isize,
    acquired: bool,
}

impl VDeskLock {
    fn acquire() -> Self {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        let name: Vec<u16> = OsStr::new("Local\\RustWinVDeskLock")
            .encode_wide()
            .chain(Some(0))
            .collect();
        let sd = crate::ipc::build_cross_il_user_mutex_sd();
        let sa = sd
            .as_ref()
            .map(crate::ipc::OwnedSecurityDescriptor::as_security_attributes);
        let sa_ptr = sa.as_ref().map_or(std::ptr::null(), |s| {
            (s as *const crate::ipc::SecurityAttributes).cast()
        });
        unsafe {
            let handle = CreateMutexW(sa_ptr, 0, name.as_ptr());
            if handle == 0 {
                return Self {
                    handle: 0,
                    acquired: false,
                };
            }
            let wait = WaitForSingleObject(handle, 2000);
            let acquired = wait == WAIT_OBJECT_0 || wait == WAIT_ABANDONED;
            Self { handle, acquired }
        }
    }

    fn acquire_strict() -> Result<Self, String> {
        let lock = Self::acquire();
        if lock.acquired {
            Ok(lock)
        } else {
            Err("virtual desktop state lock busy — retry in a moment".into())
        }
    }
}

impl Drop for VDeskLock {
    fn drop(&mut self) {
        if self.handle != 0 {
            unsafe {
                if self.acquired {
                    let _ = ReleaseMutex(self.handle);
                }
                let _ = CloseHandle(self.handle);
            }
        }
    }
}

fn hwnd_pid(hwnd: isize) -> u32 {
    let mut pid = 0u32;
    unsafe {
        let _ = GetWindowThreadProcessId(hwnd, &mut pid);
    }
    pid
}

fn hwnd_pid_ctime(hwnd: isize) -> (u32, u64) {
    let pid = hwnd_pid(hwnd);
    let ctime = if pid > 4 {
        crate::gpu_prio::process_creation_time(pid).unwrap_or(0)
    } else {
        0
    };
    (pid, ctime)
}

#[derive(Debug, Clone)]
pub struct VDeskState {
    pub active: u8,
    /// Maps `hwnd -> (desktop_1_to_6, owner_pid, proc_creation_time)` so recycled HWNDs/PIDs are never touched.
    pub assignments: HashMap<isize, (u8, u32, u64)>,
    /// Maps pinned `hwnd -> (owner_pid, proc_creation_time)`.
    pub pinned: HashMap<isize, (u32, u64)>,
}

impl Default for VDeskState {
    fn default() -> Self {
        Self {
            active: 1,
            assignments: HashMap::new(),
            pinned: HashMap::new(),
        }
    }
}

pub fn state_path() -> PathBuf {
    data_dir().join("vdesk-state.tsv")
}

pub fn desktop_name(id: u8) -> &'static str {
    let idx = id.clamp(1, DESKTOP_COUNT) as usize - 1;
    DESKTOP_NAMES[idx]
}

fn parse_state(raw: &str) -> VDeskState {
    let mut st = VDeskState::default();
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = t.split('\t').collect();
        match parts.as_slice() {
            ["active", v] => {
                if let Ok(d) = v.parse::<u8>()
                    && (1..=DESKTOP_COUNT).contains(&d)
                {
                    st.active = d;
                }
            }
            ["win", h, d, p, ct] => {
                if let (Ok(hwnd), Ok(desk), Ok(pid), Ok(ctime)) = (
                    h.parse::<isize>(),
                    d.parse::<u8>(),
                    p.parse::<u32>(),
                    ct.parse::<u64>(),
                ) && hwnd != 0
                    && (1..=DESKTOP_COUNT).contains(&desk)
                {
                    st.assignments.insert(hwnd, (desk, pid, ctime));
                }
            }
            ["win", h, d, p] => {
                if let (Ok(hwnd), Ok(desk), Ok(pid)) =
                    (h.parse::<isize>(), d.parse::<u8>(), p.parse::<u32>())
                    && hwnd != 0
                    && (1..=DESKTOP_COUNT).contains(&desk)
                {
                    st.assignments.insert(hwnd, (desk, pid, 0));
                }
            }
            ["win", h, d] => {
                if let (Ok(hwnd), Ok(desk)) = (h.parse::<isize>(), d.parse::<u8>())
                    && hwnd != 0
                    && (1..=DESKTOP_COUNT).contains(&desk)
                {
                    st.assignments.insert(hwnd, (desk, 0, 0));
                }
            }
            ["pin", h, p, ct] => {
                if let (Ok(hwnd), Ok(pid), Ok(ctime)) =
                    (h.parse::<isize>(), p.parse::<u32>(), ct.parse::<u64>())
                    && hwnd != 0
                {
                    st.pinned.insert(hwnd, (pid, ctime));
                }
            }
            ["pin", h, p] => {
                if let (Ok(hwnd), Ok(pid)) = (h.parse::<isize>(), p.parse::<u32>())
                    && hwnd != 0
                {
                    st.pinned.insert(hwnd, (pid, 0));
                }
            }
            ["pin", h] => {
                if let Ok(hwnd) = h.parse::<isize>()
                    && hwnd != 0
                {
                    st.pinned.insert(hwnd, (0, 0));
                }
            }
            _ => {}
        }
    }
    st
}

fn format_state(st: &VDeskState) -> String {
    let mut out = format!("# RustWin OS Virtual Desktops State\nactive\t{}\n", st.active);
    let mut wins: Vec<(isize, u8, u32, u64)> = st
        .assignments
        .iter()
        .map(|(&h, &(d, p, ct))| (h, d, p, ct))
        .collect();
    wins.sort_by_key(|(h, _, _, _)| *h);
    for (h, d, p, ct) in wins {
        out.push_str(&format!("win\t{h}\t{d}\t{p}\t{ct}\n"));
    }
    let mut pins: Vec<(isize, u32, u64)> = st
        .pinned
        .iter()
        .map(|(&h, &(p, ct))| (h, p, ct))
        .collect();
    pins.sort_by_key(|(h, _, _)| *h);
    for (h, p, ct) in pins {
        out.push_str(&format!("pin\t{h}\t{p}\t{ct}\n"));
    }
    out
}

fn hwnd_matches_identity(hwnd: isize, expected_pid: u32, expected_ctime: u64) -> bool {
    if unsafe { IsWindow(hwnd) == 0 } {
        return false;
    }
    if expected_pid != 0 {
        if hwnd_pid(hwnd) != expected_pid {
            return false;
        }
        if expected_ctime != 0
            && crate::gpu_prio::process_creation_time(expected_pid) != Some(expected_ctime)
        {
            return false;
        }
    }
    !is_protected_shell_window(hwnd)
}

pub fn load_state() -> VDeskState {
    let raw = fs::read_to_string(state_path()).unwrap_or_default();
    let mut st = parse_state(&raw);
    // Prune closed, protected, or PID/ctime-recycled HWNDs immediately
    st.assignments
        .retain(|&h, &mut (_, pid, ct)| hwnd_matches_identity(h, pid, ct));
    st.pinned
        .retain(|&h, &mut (pid, ct)| hwnd_matches_identity(h, pid, ct));
    st
}

pub fn read_active_desktop() -> u8 {
    let raw = fs::read_to_string(state_path()).unwrap_or_default();
    parse_state(&raw).active
}

pub fn save_state(st: &VDeskState) -> Result<(), String> {
    let path = state_path();
    if let Some(dir) = path.parent() {
        let _ = fs::create_dir_all(dir);
    }
    let tmp = path.with_extension(format!("{}.tmp", std::process::id()));
    fs::write(&tmp, format_state(st)).map_err(|e| format!("write vdesk state: {e}"))?;
    if let Err(e) = fs::rename(&tmp, &path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("replace vdesk state: {e}"));
    }
    Ok(())
}

fn process_exe_lower(pid: u32) -> String {
    let h = crate::gpu_prio::audited_open_process(PROCESS_QUERY_LIMITED_INFORMATION, pid, None);
    if h == 0 {
        return String::new();
    }
    unsafe {
        let mut buf = [0u16; 512];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len);
        let _ = CloseHandle(h);
        if ok == 0 || len == 0 {
            return String::new();
        }
        let full = String::from_utf16_lossy(&buf[..len as usize]);
        full.rsplit(['\\', '/']).next().unwrap_or("").to_ascii_lowercase()
    }
}

fn is_protected_shell_window(hwnd: isize) -> bool {
    unsafe {
        let mut cls = [0u16; 64];
        let clen = GetClassNameW(hwnd, cls.as_mut_ptr(), cls.len() as i32);
        if clen > 0 {
            let name = String::from_utf16_lossy(&cls[..clen as usize]);
            if matches!(
                name.as_str(),
                "Progman"
                    | "WorkerW"
                    | "Shell_TrayWnd"
                    | "Shell_SecondaryTrayWnd"
                    | "RustWinTopBarClass"
                    | "RustWinBarLeftClass"
                    | "RustWinBarRightClass"
                    | "RustWinCosmicOsdClass"
                    | "RustWinQuickSettingsClass"
                    | "RustWinActiveBorderClass"
                    | "RustWinPaletteClass"
                    | "RustWinPadClass"
                    | "RustWinShutdownWatcher"
                    | "rustyfiles.DockCorner"
                    | "rustyfiles.CornerPatch"
            ) {
                return true;
            }
        }
        // Protect RustWin Control Center / Task Manager / Live Desktop Studio app windows
        let mut title_buf = [0u16; 96];
        let tlen = GetWindowTextW(hwnd, title_buf.as_mut_ptr(), title_buf.len() as i32);
        if tlen > 0 {
            let title = String::from_utf16_lossy(&title_buf[..tlen as usize]);
            if title.starts_with("RustWin") {
                return true;
            }
        }
        let mut pid = 0u32;
        let _ = GetWindowThreadProcessId(hwnd, &mut pid);
        let exe = process_exe_lower(pid);
        matches!(
            exe.as_str(),
            "rustyfiles.exe"
                | "rustyfiles-shellguard.exe"
                | "rustwin-bar.exe"
                | "rustwin-palette.exe"
                | "rustwin-pad.exe"
                | "rustwind.exe"
                | "dwm.exe"
                | "textinputhost.exe"
        )
    }
}

fn is_manageable_app_window(hwnd: isize) -> bool {
    unsafe {
        if IsWindow(hwnd) == 0 || GetWindowTextLengthW(hwnd) <= 0 {
            return false;
        }
        let mut cloaked = 0u32;
        if DwmGetWindowAttribute(
            hwnd,
            DWMWA_CLOAKED,
            (&raw mut cloaked).cast(),
            std::mem::size_of::<u32>() as u32,
        ) == 0
            && cloaked != 0
        {
            return false;
        }
        let ex = GetWindowLongPtrW(hwnd, GWL_EXSTYLE) as u32;
        let has_owner = GetWindow(hwnd, GW_OWNER) != 0;
        let is_app = (ex & WS_EX_APPWINDOW) != 0;
        if !is_app && (has_owner || (ex & (WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE)) != 0) {
            return false;
        }
        !is_protected_shell_window(hwnd)
    }
}

fn collect_visible_app_windows() -> Vec<isize> {
    unsafe extern "system" fn cb(hwnd: isize, lparam: isize) -> i32 {
        unsafe {
            if IsWindowVisible(hwnd) != 0 && is_manageable_app_window(hwnd) {
                let out = &mut *(lparam as *mut Vec<isize>);
                out.push(hwnd);
            }
            1
        }
    }
    let mut out = Vec::new();
    unsafe {
        let _ = EnumWindows(cb, (&raw mut out) as isize);
    }
    out
}

/// Switches instantaneously to virtual desktop `target` (`1..=6`), hiding windows on other
/// desktops and restoring windows assigned to `target`.
pub fn switch_desktop(target: u8) -> Result<(u8, usize, usize), String> {
    if !(1..=DESKTOP_COUNT).contains(&target) {
        return Err(format!("desktop must be 1..={DESKTOP_COUNT}"));
    }
    let _lock = VDeskLock::acquire_strict()?;
    let mut st = load_state();
    // Register any newly opened visible app windows onto the currently active desktop
    for hwnd in collect_visible_app_windows() {
        if !st.pinned.contains_key(&hwnd) {
            let (pid, ct) = hwnd_pid_ctime(hwnd);
            st.assignments.entry(hwnd).or_insert((st.active, pid, ct));
        }
    }
    if st.active == target {
        save_state(&st)?;
        let vis = st.assignments.values().filter(|&&(d, _, _)| d == target).count();
        return Ok((target, vis, 0));
    }

    let mut hidden_n = 0usize;
    let mut shown_n = 0usize;
    let mut focus_candidate: Option<isize> = None;

    // Persist target state BEFORE hiding so crashes can always recover every tracked HWND
    st.active = target;
    save_state(&st)?;

    for (&hwnd, &(desk, pid, ct)) in &st.assignments {
        if st.pinned.contains_key(&hwnd) || !hwnd_matches_identity(hwnd, pid, ct) {
            continue;
        }
        if desk == target {
            unsafe {
                let _ = ShowWindowAsync(hwnd, SW_SHOWNA);
            }
            shown_n += 1;
            if focus_candidate.is_none() && unsafe { IsIconic(hwnd) == 0 } {
                focus_candidate = Some(hwnd);
            }
        } else if unsafe { IsWindowVisible(hwnd) != 0 } {
            unsafe {
                let _ = ShowWindowAsync(hwnd, SW_HIDE);
            }
            hidden_n += 1;
        }
    }

    if let Some(h) = focus_candidate {
        unsafe {
            let _ = SetForegroundWindow(h);
        }
    }
    Ok((target, shown_n, hidden_n))
}

/// Moves the currently focused application window to target desktop `target` (`1..=6`).
pub fn move_foreground_to_desktop(target: u8) -> Result<bool, String> {
    if !(1..=DESKTOP_COUNT).contains(&target) {
        return Err(format!("desktop must be 1..={DESKTOP_COUNT}"));
    }
    let _lock = VDeskLock::acquire_strict()?;
    let fg = unsafe { GetForegroundWindow() };
    if fg == 0 || !is_manageable_app_window(fg) {
        return Ok(false);
    }
    let (pid, ct) = hwnd_pid_ctime(fg);
    let mut st = load_state();
    st.pinned.remove(&fg);
    st.assignments.insert(fg, (target, pid, ct));
    save_state(&st)?;
    if target != st.active {
        unsafe {
            let _ = ShowWindowAsync(fg, SW_HIDE);
        }
    }
    Ok(true)
}

/// Toggles sticky pinning of the foreground window across all 6 virtual desktops.
pub fn toggle_pin_foreground() -> Result<bool, String> {
    let _lock = VDeskLock::acquire_strict()?;
    let fg = unsafe { GetForegroundWindow() };
    if fg == 0 || !is_manageable_app_window(fg) {
        return Err("no manageable foreground window".into());
    }
    let (pid, ct) = hwnd_pid_ctime(fg);
    let mut st = load_state();
    let now_pinned = if st.pinned.remove(&fg).is_some() {
        st.assignments.insert(fg, (st.active, pid, ct));
        false
    } else {
        st.assignments.remove(&fg);
        st.pinned.insert(fg, (pid, ct));
        true
    };
    save_state(&st)?;
    Ok(now_pinned)
}

/// Emergency & graceful-shutdown recovery: unhides EVERY window ever hidden by `vdesk` and
/// resets active desktop to 1. Called on `rustwind` stop, `WM_ENDSESSION`, panic, and `rustwin restore`.
pub fn restore_all_desktop_windows() -> usize {
    let _lock = VDeskLock::acquire();
    let mut st = load_state();
    let mut restored = 0usize;
    let mut failed_retain: HashMap<isize, (u8, u32, u64)> = HashMap::new();
    for (&hwnd, &(desk, pid, ct)) in &st.assignments {
        unsafe {
            if hwnd_matches_identity(hwnd, pid, ct) && IsWindowVisible(hwnd) == 0 {
                let shown = ShowWindowAsync(hwnd, SW_SHOWNA) != 0;
                if IsIconic(hwnd) != 0 {
                    let _ = ShowWindowAsync(hwnd, SW_RESTORE);
                }
                if shown {
                    restored += 1;
                } else {
                    // Retain entries whose unhide call failed so a retry can still rescue them!
                    failed_retain.insert(hwnd, (desk, pid, ct));
                }
            }
        }
    }
    st.active = 1;
    st.assignments = failed_retain;
    let _ = save_state(&st);
    restored
}

/// Crash-recovery sweep executed at `rustwind` startup: if a previous `rustwind` instance crashed
/// or was force-killed (`taskkill /F`) leaving hidden windows in `vdesk-state.tsv`, restore them all!
pub fn recover_orphaned_windows_on_startup() -> usize {
    let st = load_state();
    let has_hidden = st.assignments.iter().any(|(&hwnd, &(_, pid, ct))| {
        hwnd_matches_identity(hwnd, pid, ct) && unsafe { IsWindowVisible(hwnd) == 0 }
    });
    if has_hidden {
        restore_all_desktop_windows()
    } else {
        0
    }
}

/// Returns `(active_desktop, [count_per_desktop; 6])` for UI & taskbar indicators.
pub fn desktop_summary() -> (u8, [usize; 6]) {
    let mut st = load_state();
    for hwnd in collect_visible_app_windows() {
        if !st.pinned.contains_key(&hwnd) {
            let (pid, ct) = hwnd_pid_ctime(hwnd);
            st.assignments.entry(hwnd).or_insert((st.active, pid, ct));
        }
    }
    let mut counts = [0usize; 6];
    for &(d, _, _) in st.assignments.values() {
        if (1..=DESKTOP_COUNT).contains(&d) {
            counts[(d - 1) as usize] += 1;
        }
    }
    (st.active, counts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_tsv_roundtrips_active_windows_and_pins() {
        let mut st = VDeskState {
            active: 3,
            assignments: HashMap::new(),
            pinned: HashMap::new(),
        };
        st.assignments.insert(1001, (1, 4242, 99112233));
        st.assignments.insert(2002, (4, 8888, 44556677));
        st.pinned.insert(3003, (9999, 77889900));

        let raw = format_state(&st);
        let parsed = parse_state(&raw);
        assert_eq!(parsed.active, 3);
        assert_eq!(parsed.assignments.get(&1001), Some(&(1, 4242, 99112233)));
        assert_eq!(parsed.assignments.get(&2002), Some(&(4, 8888, 44556677)));
        assert_eq!(parsed.pinned.get(&3003), Some(&(9999, 77889900)));

        // Legacy 4-column format without ctime remains backwards compatible
        let legacy = parse_state("active\t2\nwin\t555\t2\t1234\npin\t777\t5678\n");
        assert_eq!(legacy.active, 2);
        assert_eq!(legacy.assignments.get(&555), Some(&(2, 1234, 0)));
        assert_eq!(legacy.pinned.get(&777), Some(&(5678, 0)));
    }

    #[test]
    fn desktop_names_cover_all_six_workspaces() {
        assert_eq!(desktop_name(1), "Основной");
        assert_eq!(desktop_name(6), "Фон");
        assert_eq!(desktop_name(99), "Фон");
    }
}
