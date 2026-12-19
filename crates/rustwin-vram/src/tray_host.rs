//! Cooperative Stage-B System Tray Host & `Shell_TrayWnd` Bridge (`tray_host.rs`).
//!
//! Two collision-free operating modes:
//! 1. **Delegated Mode (`rustyfiles.exe` or `explorer.exe` already owns `Shell_TrayWnd`)**:
//!    - NEVER creates a competing `Shell_TrayWnd` (prevents hijacking `rustyfiles`'s Stage-B right
//!      tray island or `explorer.exe`'s taskbar).
//!    - Reports live `Shell_TrayWnd` owner `(hwnd, pid, exe)` cleanly to `rustwin tray` / `/api/tray`.
//!    - Provides `broadcast_taskbar_created()` (`RegisterWindowMessageW("TaskbarCreated")` +
//!      `SendNotifyMessageW(HWND_BROADCAST)`) so early-boot apps re-register their tray icons.
//! 2. **Standalone Fallback Mode (NO `Shell_TrayWnd` exists anywhere in the session)**:
//!    - Creates a real native hidden `Shell_TrayWnd` + child `TrayNotifyWnd` window in `rustwind`.
//!    - Implements exact `shell32.dll` `WM_COPYDATA(dwData=1)` `TRAYNOTIFYDATAW` wire decoding
//!      (signature `0x34753423`, 32-bit wire handles, `NIM_ADD`/`NIM_MODIFY`/`NIM_DELETE`/
//!      `NIM_SETVERSION` + `NIF_INFO` balloon toast forwarding into RustWin Notification Center &
//!      `OsdRingQueue` honoring `notify-policy.tsv` + DND!).
//!    - Delivers non-blocking left/right tray icon clicks (`PostMessageW`) verifying live window &
//!      owner PID.

use std::ffi::{OsStr, c_void};
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::ptr::null;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::ipc::OsdRingQueue;
use crate::wpn_toast::{
    WpnToast, append_toasts_to_notifications_tsv, evaluate_policy, format_toast_osd,
    load_notification_policies, normalize_app_id,
};
use crate::{exe_basename_lower, json_escape};

pub const NOTIFY_WIRE_SIGNATURE: u32 = 0x3475_3423;
pub const NIM_ADD: u32 = 0;
pub const NIM_MODIFY: u32 = 1;
pub const NIM_DELETE: u32 = 2;
pub const NIM_SETFOCUS: u32 = 3;
pub const NIM_SETVERSION: u32 = 4;

pub const NIF_MESSAGE: u32 = 0x0000_0001;
pub const NIF_TIP: u32 = 0x0000_0004;
pub const NIF_STATE: u32 = 0x0000_0008;
pub const NIF_INFO: u32 = 0x0000_0010;
pub const NIF_GUID: u32 = 0x0000_0020;
pub const NIS_HIDDEN: u32 = 0x0000_0001;

const WM_CLOSE: u32 = 0x0010;
const WM_DESTROY: u32 = 0x0002;
const WM_COPYDATA: u32 = 0x004A;
const WM_LBUTTONDOWN: u32 = 0x0201;
const WM_LBUTTONUP: u32 = 0x0202;
const WM_RBUTTONDOWN: u32 = 0x0204;
const WM_RBUTTONUP: u32 = 0x0205;
const WM_CONTEXTMENU: u32 = 0x007B;
const NIN_SELECT: u32 = 0x0400;
const WS_POPUP: u32 = 0x8000_0000;
const WS_CHILD: u32 = 0x4000_0000;
const WS_EX_TOOLWINDOW: u32 = 0x0000_0080;
const GWLP_USERDATA: i32 = -21;
const HWND_BROADCAST: isize = 0xFFFF;
const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
const MAX_TRAY_ICONS: usize = 64;

#[repr(C)]
struct CopyDataStruct {
    dw_data: usize,
    cb_data: u32,
    lp_data: *const u8,
}

#[repr(C)]
struct Point {
    x: i32,
    y: i32,
}

#[repr(C)]
struct Msg {
    hwnd: isize,
    message: u32,
    wparam: usize,
    lparam: isize,
    time: u32,
    pt: Point,
}

#[repr(C)]
struct WndClassExW {
    cb_size: u32,
    style: u32,
    lpfn_wnd_proc: unsafe extern "system" fn(isize, u32, usize, isize) -> isize,
    cb_cls_extra: i32,
    cb_wnd_extra: i32,
    h_instance: isize,
    h_icon: isize,
    h_cursor: isize,
    hbr_background: isize,
    lpsz_menu_name: *const u16,
    lpsz_class_name: *const u16,
    h_icon_sm: isize,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetModuleHandleW(lpModuleName: *const u16) -> isize;
    fn QueryFullProcessImageNameW(
        hProcess: isize,
        dwFlags: u32,
        lpExeName: *mut u16,
        lpdwSize: *mut u32,
    ) -> i32;
    fn CloseHandle(hObject: isize) -> i32;
}

const MSGFLT_ALLOW: u32 = 1;
const STAGE_B_TRAY_GRACE_POLLS: usize = 120; // 120 * 250ms = 30s cold-boot grace for 84MB rustyfiles.exe
const NON_STAGE_B_TRAY_GRACE_POLLS: usize = 12; // 3s grace otherwise

#[link(name = "user32")]
unsafe extern "system" {
    fn ChangeWindowMessageFilterEx(
        hwnd: isize,
        message: u32,
        action: u32,
        pChangeFilterStruct: *mut c_void,
    ) -> i32;
    fn FindWindowW(lpClassName: *const u16, lpWindowName: *const u16) -> isize;
    fn FindWindowExW(
        hWndParent: isize,
        hWndChildAfter: isize,
        lpszClass: *const u16,
        lpszWindow: *const u16,
    ) -> isize;
    fn GetWindowThreadProcessId(hWnd: isize, lpdwProcessId: *mut u32) -> u32;
    fn IsWindow(hWnd: isize) -> i32;
    fn RegisterWindowMessageW(lpString: *const u16) -> u32;
    fn SendNotifyMessageW(hWnd: isize, msg: u32, wParam: usize, lParam: isize) -> i32;
    fn PostMessageW(hWnd: isize, msg: u32, wParam: usize, lParam: isize) -> i32;
    fn SetForegroundWindow(hWnd: isize) -> i32;
    fn RegisterClassExW(lpwcx: *const WndClassExW) -> u16;
    fn CreateWindowExW(
        dwExStyle: u32,
        lpClassName: *const u16,
        lpWindowName: *const u16,
        dwStyle: u32,
        x: i32,
        y: i32,
        nWidth: i32,
        nHeight: i32,
        hWndParent: isize,
        hMenu: isize,
        hInstance: isize,
        lpParam: *const c_void,
    ) -> isize;
    fn DefWindowProcW(hWnd: isize, msg: u32, wParam: usize, lParam: isize) -> isize;
    fn DestroyWindow(hWnd: isize) -> i32;
    fn PostQuitMessage(nExitCode: i32);
    fn GetMessageW(lpMsg: *mut Msg, hWnd: isize, wMsgFilterMin: u32, wMsgFilterMax: u32) -> i32;
    fn TranslateMessage(lpMsg: *const Msg) -> i32;
    fn DispatchMessageW(lpMsg: *const Msg) -> isize;
    fn SetWindowLongPtrW(hWnd: isize, nIndex: i32, dwNewLong: isize) -> isize;
    fn GetWindowLongPtrW(hWnd: isize, nIndex: i32) -> isize;
    fn SetTimer(hWnd: isize, nIDEvent: usize, uElapse: u32, lpTimerFunc: *const c_void) -> usize;
    fn KillTimer(hWnd: isize, uIDEvent: usize) -> i32;
    fn GetCursorPos(lpPoint: *mut Point) -> i32;
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

fn query_pid_exe_name(pid: u32) -> String {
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
        exe_basename_lower(&full)
    }
}

/// Live owner of `Shell_TrayWnd` on the current Windows desktop session.
#[derive(Debug, Clone)]
pub struct ShellTrayOwner {
    pub hwnd: isize,
    pub pid: u32,
    pub exe: String,
}

/// Returns `(hwnd, owner_pid)` of the live `Shell_TrayWnd` via `FindWindowW` + `GetWindowThreadProcessId`
/// without opening any process handles (`pid > 0` guaranteed).
pub fn shell_tray_window_pid() -> Option<(isize, u32)> {
    let cls = to_wide_nul("Shell_TrayWnd");
    let hwnd = unsafe { FindWindowW(cls.as_ptr(), null()) };
    if hwnd == 0 {
        return None;
    }
    let mut pid = 0u32;
    unsafe {
        let _ = GetWindowThreadProcessId(hwnd, &mut pid);
    }
    (pid != 0).then_some((hwnd, pid))
}

/// Inspects who currently owns `Shell_TrayWnd` via `FindWindowW` + owning PID without mutating any window state.
pub fn probe_shell_tray_owner() -> Option<ShellTrayOwner> {
    let (hwnd, pid) = shell_tray_window_pid()?;
    let exe = query_pid_exe_name(pid);
    Some(ShellTrayOwner { hwnd, pid, exe })
}

/// Finds a live `Shell_TrayWnd` owned by another process (`pid != 0 && pid != exclude_pid`),
/// verifying real window ownership via `FindWindowExW` + `GetWindowThreadProcessId`.
fn probe_external_shell_tray_owner(exclude_pid: u32) -> Option<ShellTrayOwner> {
    let cls = to_wide_nul("Shell_TrayWnd");
    let mut cur = 0isize;
    for _ in 0..32 {
        cur = unsafe { FindWindowExW(0, cur, cls.as_ptr(), null()) };
        if cur == 0 {
            break;
        }
        let mut pid = 0u32;
        unsafe {
            let _ = GetWindowThreadProcessId(cur, &mut pid);
        }
        if pid != 0 && pid != exclude_pid {
            let exe = query_pid_exe_name(pid);
            return Some(ShellTrayOwner { hwnd: cur, pid, exe });
        }
    }
    None
}

/// Broadcasts the standard Windows `TaskbarCreated` message (non-blocking `SendNotifyMessageW`)
/// so running tray applications re-register their notification icons with the active `Shell_TrayWnd`.
pub fn broadcast_taskbar_created() -> bool {
    let msg_name = to_wide_nul("TaskbarCreated");
    unsafe {
        let msg = RegisterWindowMessageW(msg_name.as_ptr());
        if msg == 0 {
            return false;
        }
        SendNotifyMessageW(HWND_BROADCAST, msg, 0, 0) != 0
    }
}

/// Decoded `shell32.dll` `TRAYNOTIFYDATAW` wire message (`WM_COPYDATA`, `dwData == 1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedTrayMsg {
    pub dw_message: u32,
    pub hwnd: isize,
    pub u_id: u32,
    pub u_flags: u32,
    pub callback_msg: u32,
    pub tip: Option<String>,
    pub hidden: Option<bool>,
    pub version: Option<u32>,
    pub info_title: Option<String>,
    pub info_body: Option<String>,
    pub guid: Option<[u8; 16]>,
}

fn read_u32_le(bytes: &[u8], off: usize) -> Option<u32> {
    let b: [u8; 4] = bytes.get(off..off + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(b))
}

fn read_wide_z(bytes: &[u8], off: usize, max_units: usize) -> Option<String> {
    let byte_len = max_units * 2;
    let slice = bytes.get(off..off + byte_len)?;
    let mut units = Vec::with_capacity(max_units);
    for &chunk in slice.as_chunks::<2>().0 {
        let u = u16::from_le_bytes(chunk);
        if u == 0 {
            break;
        }
        units.push(u);
    }
    Some(String::from_utf16_lossy(&units).trim().to_string())
}

/// Decodes shell32's wire-format `TRAYNOTIFYDATAW` buffer safely with strict bounds checks.
/// Layout verified against Windows 11 `shell32.dll` (`0x000` sig `0x34753423`, `0x004` `dwMessage`,
/// `0x008` 32-bit handle `NOTIFYICONDATAW`).
pub fn decode_tray_notify_wire(bytes: &[u8]) -> Option<DecodedTrayMsg> {
    // Minimum valid wire payload: 8-byte header + cbSize/hWnd/uID/uFlags/uCallbackMessage/hIcon (24 bytes) = 32 bytes.
    if bytes.len() < 32 {
        return None;
    }
    let sig = read_u32_le(bytes, 0)?;
    if sig != NOTIFY_WIRE_SIGNATURE {
        return None;
    }
    let dw_message = read_u32_le(bytes, 4)?;
    let base = 8usize;
    // Sign-extend 32-bit HWND to 64-bit pointer width per Win64 handle convention
    let hwnd = (read_u32_le(bytes, base + 0x004)? as i32) as isize;
    let u_id = read_u32_le(bytes, base + 0x008)?;
    let u_flags = read_u32_le(bytes, base + 0x00C)?;
    let callback_msg = if (u_flags & NIF_MESSAGE) != 0 {
        read_u32_le(bytes, base + 0x010).unwrap_or(0)
    } else {
        0
    };
    let tip = if (u_flags & NIF_TIP) != 0 {
        read_wide_z(bytes, base + 0x018, 128)
    } else {
        None
    };
    let hidden = if (u_flags & NIF_STATE) != 0 {
        let state = read_u32_le(bytes, base + 0x118);
        let mask = read_u32_le(bytes, base + 0x11C);
        match (state, mask) {
            (Some(s), Some(m)) if (m & NIS_HIDDEN) != 0 => Some((s & NIS_HIDDEN) != 0),
            _ => None,
        }
    } else {
        None
    };
    let version = if dw_message == NIM_SETVERSION {
        read_u32_le(bytes, base + 0x320)
    } else {
        None
    };
    let (info_title, info_body) = if (u_flags & NIF_INFO) != 0 {
        (
            read_wide_z(bytes, base + 0x324, 64),
            read_wide_z(bytes, base + 0x120, 256),
        )
    } else {
        (None, None)
    };
    let guid = if (u_flags & NIF_GUID) != 0 {
        bytes
            .get(base + 0x3A8..base + 0x3B8)
            .and_then(|s| <[u8; 16]>::try_from(s).ok())
            .filter(|g| g.iter().any(|&b| b != 0))
    } else {
        None
    };

    Some(DecodedTrayMsg {
        dw_message,
        hwnd,
        u_id,
        u_flags,
        callback_msg,
        tip,
        hidden,
        version,
        info_title,
        info_body,
        guid,
    })
}

#[derive(Debug, Clone)]
pub struct TrayIconEntry {
    pub id: u32,
    pub hwnd: isize,
    pub u_id: u32,
    pub owner_pid: u32,
    pub exe: String,
    pub tip: String,
    pub callback_msg: u32,
    pub version: u32,
    pub hidden: bool,
    pub guid: Option<[u8; 16]>,
}

#[derive(Default)]
pub struct TrayModel {
    pub mode: String, // "delegated" | "standalone"
    pub owner_exe: String,
    pub owner_pid: u32,
    pub owner_hwnd: isize,
    pub next_id: u32,
    pub balloons_intercepted: u64,
    pub icons: Vec<TrayIconEntry>,
}

impl TrayModel {
    pub fn apply_wire_msg(&mut self, msg: &DecodedTrayMsg, owner_pid: u32, exe: &str) -> Option<WpnToast> {
        if msg.hwnd == 0 && msg.guid.is_none() {
            return None;
        }
        let idx = self.icons.iter().position(|e| {
            (msg.guid.is_some() && e.guid == msg.guid) || (e.hwnd == msg.hwnd && e.u_id == msg.u_id)
        });
        match msg.dw_message {
            NIM_ADD | NIM_MODIFY => {
                let entry = if let Some(i) = idx {
                    &mut self.icons[i]
                } else {
                    if self.icons.len() >= MAX_TRAY_ICONS {
                        self.icons.remove(0);
                    }
                    self.next_id = self.next_id.saturating_add(1).max(1);
                    self.icons.push(TrayIconEntry {
                        id: self.next_id,
                        hwnd: msg.hwnd,
                        u_id: msg.u_id,
                        owner_pid,
                        exe: exe.to_string(),
                        tip: String::new(),
                        callback_msg: msg.callback_msg,
                        version: 0,
                        hidden: false,
                        guid: msg.guid,
                    });
                    self.icons.last_mut().expect("just pushed")
                };
                if msg.callback_msg != 0 {
                    entry.callback_msg = msg.callback_msg;
                }
                if let Some(ref tip) = msg.tip {
                    entry.tip.clone_from(tip);
                }
                if let Some(h) = msg.hidden {
                    entry.hidden = h;
                }
                if msg.guid.is_some() {
                    entry.guid = msg.guid;
                }
                if owner_pid != 0 {
                    entry.owner_pid = owner_pid;
                }
                if !exe.is_empty() {
                    entry.exe = exe.to_string();
                }

                // Classic tray balloon toast (`NIF_INFO`). Per Win32 NOTIFYICONDATAW spec,
                // an empty `szInfo` (`body.is_empty()`) dismisses any active balloon rather than showing one.
                let title = msg.info_title.clone().unwrap_or_default();
                let body = msg.info_body.clone().unwrap_or_default();
                if !body.is_empty() {
                    self.balloons_intercepted = self.balloons_intercepted.saturating_add(1);
                    let app_name = if !entry.exe.is_empty() {
                        normalize_app_id(entry.exe.trim_end_matches(".exe"))
                    } else if !entry.tip.is_empty() {
                        entry.tip.chars().take(24).collect()
                    } else {
                        "Tray".into()
                    };
                    let ts_epoch = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map_or(0, |d| d.as_secs());
                    let has_title = !title.is_empty();
                    return Some(WpnToast {
                        wpn_id: 0,
                        ts_epoch,
                        raw_app_id: entry.exe.clone(),
                        app_name,
                        title: if has_title { title } else { body.clone() },
                        detail: if has_title { body } else { String::new() },
                    });
                }
            }
            NIM_DELETE => {
                if let Some(i) = idx {
                    self.icons.remove(i);
                }
            }
            NIM_SETVERSION => {
                if let Some(i) = idx
                    && let Some(v) = msg.version
                {
                    self.icons[i].version = v;
                }
            }
            NIM_SETFOCUS => {}
            _ => {}
        }
        None
    }

    pub fn prune_dead_windows(&mut self) {
        self.icons.retain(|e| e.hwnd != 0 && unsafe { IsWindow(e.hwnd) != 0 });
    }

    pub fn to_json(&self) -> String {
        let items: Vec<String> = self
            .icons
            .iter()
            .filter(|i| !i.hidden)
            .map(|i| {
                format!(
                    "{{\"id\":{},\"pid\":{},\"exe\":\"{}\",\"tip\":\"{}\"}}",
                    i.id,
                    i.owner_pid,
                    json_escape(&i.exe),
                    json_escape(&i.tip)
                )
            })
            .collect();
        format!(
            "{{\"ok\":true,\"mode\":\"{}\",\"owner_exe\":\"{}\",\"owner_pid\":{},\"owner_hwnd\":{},\"balloons_intercepted\":{},\"icons\":[{}]}}",
            json_escape(&self.mode),
            json_escape(&self.owner_exe),
            self.owner_pid,
            self.owner_hwnd,
            self.balloons_intercepted,
            items.join(",")
        )
    }
}

/// Shared runtime state for the cooperative System Tray Host inside `rustwind`.
pub struct TrayHostState {
    pub model: Mutex<TrayModel>,
    pub osd_queue: Arc<OsdRingQueue>,
    pub stop_flag: Arc<AtomicBool>,
}

impl TrayHostState {
    pub fn snapshot_json(&self) -> String {
        if let Ok(mut m) = self.model.lock() {
            if m.mode == "delegated" {
                if let Some(owner) = probe_shell_tray_owner() {
                    m.owner_exe = owner.exe;
                    m.owner_pid = owner.pid;
                    m.owner_hwnd = owner.hwnd;
                } else {
                    m.owner_exe.clear();
                    m.owner_pid = 0;
                    m.owner_hwnd = 0;
                }
            } else {
                m.prune_dead_windows();
            }
            m.to_json()
        } else {
            "{\"ok\":false,\"error\":\"tray lock poisoned\"}".into()
        }
    }

    pub fn click_icon(&self, icon_id: u32, right_click: bool) -> Result<String, String> {
        let entry = {
            let mut m = self.model.lock().map_err(|_| "tray lock".to_string())?;
            if m.mode != "standalone" {
                return Err(format!(
                    "System tray is currently owned by {} (click its bottom-right dock tray directly)",
                    m.owner_exe
                ));
            }
            m.prune_dead_windows();
            m.icons
                .iter()
                .find(|i| i.id == icon_id)
                .cloned()
                .ok_or_else(|| format!("tray icon #{icon_id} not found"))?
        };
        if entry.callback_msg == 0 || unsafe { IsWindow(entry.hwnd) == 0 } {
            return Err("tray icon window no longer valid".into());
        }
        let mut live_pid = 0u32;
        unsafe {
            let _ = GetWindowThreadProcessId(entry.hwnd, &mut live_pid);
        }
        if entry.owner_pid != 0 && live_pid != entry.owner_pid {
            return Err("tray icon owner PID changed".into());
        }
        unsafe {
            let _ = SetForegroundWindow(entry.hwnd);
            if entry.version >= 4 {
                let mut pt = Point { x: 0, y: 0 };
                let _ = GetCursorPos(&mut pt);
                let xy_wparam = (((pt.y as u16) as usize) << 16) | ((pt.x as u16) as usize);
                let id_hi = ((entry.u_id & 0xFFFF) as usize) << 16;
                if right_click {
                    let _ = PostMessageW(entry.hwnd, entry.callback_msg, xy_wparam, (id_hi | (WM_RBUTTONDOWN as usize)) as isize);
                    let _ = PostMessageW(entry.hwnd, entry.callback_msg, xy_wparam, (id_hi | (WM_RBUTTONUP as usize)) as isize);
                    let _ = PostMessageW(entry.hwnd, entry.callback_msg, xy_wparam, (id_hi | (WM_CONTEXTMENU as usize)) as isize);
                } else {
                    let _ = PostMessageW(entry.hwnd, entry.callback_msg, xy_wparam, (id_hi | (WM_LBUTTONDOWN as usize)) as isize);
                    let _ = PostMessageW(entry.hwnd, entry.callback_msg, xy_wparam, (id_hi | (WM_LBUTTONUP as usize)) as isize);
                    let _ = PostMessageW(entry.hwnd, entry.callback_msg, xy_wparam, (id_hi | (NIN_SELECT as usize)) as isize);
                }
            } else if right_click {
                let _ = PostMessageW(entry.hwnd, entry.callback_msg, entry.u_id as usize, WM_RBUTTONDOWN as isize);
                let _ = PostMessageW(entry.hwnd, entry.callback_msg, entry.u_id as usize, WM_RBUTTONUP as isize);
            } else {
                let _ = PostMessageW(entry.hwnd, entry.callback_msg, entry.u_id as usize, WM_LBUTTONDOWN as isize);
                let _ = PostMessageW(entry.hwnd, entry.callback_msg, entry.u_id as usize, WM_LBUTTONUP as isize);
            }
        }
        Ok(format!(
            "Delivered {} click to {} (#{})",
            if right_click { "right" } else { "left" },
            entry.exe,
            entry.id
        ))
    }
}

unsafe extern "system" fn tray_wnd_proc(
    hwnd: isize,
    msg: u32,
    wparam: usize,
    lparam: isize,
) -> isize {
    unsafe {
        let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const TrayHostState;
        match msg {
            WM_COPYDATA if !ptr.is_null() && lparam != 0 => {
                let cds = &*(lparam as *const CopyDataStruct);
                if cds.dw_data == 1 && !cds.lp_data.is_null() && cds.cb_data >= 32 && cds.cb_data <= 4096 {
                    let bytes = std::slice::from_raw_parts(cds.lp_data, cds.cb_data as usize);
                    if let Some(decoded) = decode_tray_notify_wire(bytes) {
                        let mut pid = 0u32;
                        if decoded.hwnd != 0 {
                            let _ = GetWindowThreadProcessId(decoded.hwnd, &mut pid);
                        }
                        let exe = query_pid_exe_name(pid);
                        let st = &*ptr;
                        let balloon = st
                            .model
                            .lock()
                            .ok()
                            .and_then(|mut m| m.apply_wire_msg(&decoded, pid, &exe));
                        if let Some(toast) = balloon {
                            let _ = append_toasts_to_notifications_tsv(std::slice::from_ref(&toast));
                            let (dnd, pols) = load_notification_policies();
                            let (sup, pol) = evaluate_policy(&toast.app_name, dnd, &pols);
                            if !sup {
                                st.osd_queue.push(format_toast_osd(&toast, &pol));
                            }
                        }
                        return 1;
                    }
                }
                0
            }
            0x0113 /* WM_TIMER */ if !ptr.is_null() => {
                let st = &*ptr;
                if st.stop_flag.load(Ordering::Acquire) {
                    let _ = DestroyWindow(hwnd);
                    return 0;
                }
                // Cooperative Stage-B yield: verify real external `Shell_TrayWnd` ownership via
                // `FindWindowExW` + owning PID (never yield merely because a file-manager `rustyfiles.exe`
                // process exists without owning `Shell_TrayWnd`).
                if let Some(owner) = probe_external_shell_tray_owner(std::process::id()) {
                    if let Ok(mut m) = st.model.lock() {
                        m.mode = "delegated".into();
                        m.owner_exe = owner.exe;
                        m.owner_pid = owner.pid;
                        m.owner_hwnd = owner.hwnd;
                    }
                    let _ = DestroyWindow(hwnd);
                }
                0
            }
            WM_CLOSE => {
                let _ = DestroyWindow(hwnd);
                0
            }
            WM_DESTROY => {
                let _ = KillTimer(hwnd, 1);
                let _ = SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                PostQuitMessage(0);
                0
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }
}

/// Initializes cooperative System Tray support inside `rustwind`:
/// - If `rustyfiles.exe` or `explorer.exe` already owns `Shell_TrayWnd`, runs in zero-collision
///   `delegated` mode (never creates a second `Shell_TrayWnd`!).
/// - Otherwise spawns `rustwind`'s standalone hidden `Shell_TrayWnd` + `TrayNotifyWnd` host.
pub fn start_cooperative_tray_host(
    osd_queue: Arc<OsdRingQueue>,
    stop_flag: Arc<AtomicBool>,
) -> Arc<TrayHostState> {
    let existing = probe_shell_tray_owner();
    let initial = match existing {
        Some(owner) => TrayModel {
            mode: "delegated".into(),
            owner_exe: owner.exe,
            owner_pid: owner.pid,
            owner_hwnd: owner.hwnd,
            ..TrayModel::default()
        },
        None => TrayModel {
            mode: "waiting".into(),
            owner_exe: String::new(),
            owner_pid: 0,
            owner_hwnd: 0,
            ..TrayModel::default()
        },
    };
    let need_watcher = initial.mode == "waiting";
    let state = Arc::new(TrayHostState {
        model: Mutex::new(initial),
        osd_queue,
        stop_flag,
    });

    if need_watcher {
        let st = Arc::clone(&state);
        let _ = thread::Builder::new()
            .name("rustwind-tray-host".into())
            .spawn(move || unsafe {
                // Cold-boot anti-race guard (BLOCKER-4): elevated `rustwind.exe` (700 KB, Priority=4)
                // boots far faster than 84 MB `rustyfiles.exe` via Winlogon\Shell. Wait cleanly so
                // `rustyfiles.exe` ALWAYS claims `Shell_TrayWnd` first in Stage B!
                let stage_b = crate::nt_basis::is_stage_b_shell_configured();
                let grace_polls = if stage_b {
                    STAGE_B_TRAY_GRACE_POLLS
                } else {
                    NON_STAGE_B_TRAY_GRACE_POLLS
                };
                for _ in 0..grace_polls {
                    if st.stop_flag.load(Ordering::Acquire) {
                        return;
                    }
                    if let Some(owner) = probe_shell_tray_owner() {
                        if let Ok(mut m) = st.model.lock() {
                            m.mode = "delegated".into();
                            m.owner_exe = owner.exe;
                            m.owner_pid = owner.pid;
                            m.owner_hwnd = owner.hwnd;
                        }
                        return;
                    }
                    thread::sleep(std::time::Duration::from_millis(250));
                }
                // Verify real `Shell_TrayWnd` ownership via `FindWindowW` + owning PID rather than
                // trusting mere existence of any `rustyfiles.exe` process in Toolhelp32.
                if let Some(owner) = probe_shell_tray_owner() {
                    if let Ok(mut m) = st.model.lock() {
                        m.mode = "delegated".into();
                        m.owner_exe = owner.exe;
                        m.owner_pid = owner.pid;
                        m.owner_hwnd = owner.hwnd;
                    }
                    return;
                }

                let hinst = GetModuleHandleW(null());
                let cls_tray = to_wide_nul("Shell_TrayWnd");
                let cls_notify = to_wide_nul("TrayNotifyWnd");
                let wc_tray = WndClassExW {
                    cb_size: size_of::<WndClassExW>() as u32,
                    style: 0,
                    lpfn_wnd_proc: tray_wnd_proc,
                    cb_cls_extra: 0,
                    cb_wnd_extra: 0,
                    h_instance: hinst,
                    h_icon: 0,
                    h_cursor: 0,
                    hbr_background: 0,
                    lpsz_menu_name: null(),
                    lpsz_class_name: cls_tray.as_ptr(),
                    h_icon_sm: 0,
                };
                let wc_notify = WndClassExW {
                    cb_size: size_of::<WndClassExW>() as u32,
                    style: 0,
                    lpfn_wnd_proc: DefWindowProcW,
                    cb_cls_extra: 0,
                    cb_wnd_extra: 0,
                    h_instance: hinst,
                    h_icon: 0,
                    h_cursor: 0,
                    hbr_background: 0,
                    lpsz_menu_name: null(),
                    lpsz_class_name: cls_notify.as_ptr(),
                    h_icon_sm: 0,
                };
                let _ = RegisterClassExW(&wc_tray);
                let _ = RegisterClassExW(&wc_notify);

                // Re-check Shell_TrayWnd ownership right before creation to avoid startup races
                if let Some(owner) = probe_shell_tray_owner() {
                    if let Ok(mut m) = st.model.lock() {
                        m.mode = "delegated".into();
                        m.owner_exe = owner.exe;
                        m.owner_pid = owner.pid;
                        m.owner_hwnd = owner.hwnd;
                    }
                    return;
                }

                let empty = to_wide_nul("");
                let hwnd = CreateWindowExW(
                    WS_EX_TOOLWINDOW,
                    cls_tray.as_ptr(),
                    empty.as_ptr(),
                    WS_POPUP,
                    -32000,
                    -32000,
                    1,
                    1,
                    0,
                    0,
                    hinst,
                    null(),
                );
                if hwnd == 0 {
                    if let Ok(mut m) = st.model.lock() {
                        m.mode = "offline".into();
                        m.owner_exe.clear();
                        m.owner_pid = 0;
                        m.owner_hwnd = 0;
                    }
                    return;
                }
                // UIPI fix: allow Medium-IL apps (Discord, ShareX, NetBird, Docker) to deliver
                // `WM_COPYDATA` (`Shell_NotifyIconW`) even if `rustwind` runs in High IL.
                let _ = ChangeWindowMessageFilterEx(hwnd, WM_COPYDATA, MSGFLT_ALLOW, std::ptr::null_mut());
                let tc_msg = RegisterWindowMessageW(to_wide_nul("TaskbarCreated").as_ptr());
                if tc_msg != 0 {
                    let _ = ChangeWindowMessageFilterEx(hwnd, tc_msg, MSGFLT_ALLOW, std::ptr::null_mut());
                }
                let _notify_child = CreateWindowExW(
                    0,
                    cls_notify.as_ptr(),
                    empty.as_ptr(),
                    WS_CHILD,
                    0,
                    0,
                    1,
                    1,
                    hwnd,
                    0,
                    hinst,
                    null(),
                );
                if let Ok(mut m) = st.model.lock() {
                    m.mode = "standalone".into();
                    m.owner_exe = "rustwind.exe".into();
                    m.owner_pid = std::process::id();
                    m.owner_hwnd = hwnd;
                }
                let raw_ptr = Arc::as_ptr(&st) as isize;
                let _ = SetWindowLongPtrW(hwnd, GWLP_USERDATA, raw_ptr);
                let _ = SetTimer(hwnd, 1, 2000, null());
                let _ = broadcast_taskbar_created();

                let mut msg: Msg = zeroed();
                while GetMessageW(&mut msg, 0, 0, 0) > 0 {
                    let _ = TranslateMessage(&msg);
                    let _ = DispatchMessageW(&msg);
                }
                // Guaranteed cleanup even if GetMessageW exits with -1 without running WM_DESTROY,
                // ensuring GWLP_USERDATA never outlives `st: Arc<TrayHostState>`.
                if IsWindow(hwnd) != 0 {
                    let _ = SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                    let _ = DestroyWindow(hwnd);
                }
            });
    }

    state
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put_u32(buf: &mut [u8], off: usize, v: u32) {
        buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }

    fn put_utf16(buf: &mut [u8], off: usize, s: &str) {
        for (i, u) in s.encode_utf16().enumerate() {
            let p = off + i * 2;
            buf[p..p + 2].copy_from_slice(&u.to_le_bytes());
        }
    }

    #[test]
    fn decodes_shell32_tray_wire_add_modify_balloon_and_delete() {
        let mut pkt = vec![0u8; 8 + 0x3BC];
        put_u32(&mut pkt, 0, NOTIFY_WIRE_SIGNATURE);
        put_u32(&mut pkt, 4, NIM_ADD);
        let b = 8;
        put_u32(&mut pkt, b + 0x004, 0x0012_3456); // hwnd
        put_u32(&mut pkt, b + 0x008, 7); // uID
        put_u32(&mut pkt, b + 0x00C, NIF_MESSAGE | NIF_TIP | NIF_INFO);
        put_u32(&mut pkt, b + 0x010, 0x8001); // callback
        put_utf16(&mut pkt, b + 0x018, "ShareX Capture");
        put_utf16(&mut pkt, b + 0x120, "Скриншот сохранён");
        put_utf16(&mut pkt, b + 0x324, "ShareX");

        let dec = decode_tray_notify_wire(&pkt).expect("valid wire packet");
        assert_eq!(dec.dw_message, NIM_ADD);
        assert_eq!(dec.hwnd, 0x0012_3456);
        assert_eq!(dec.u_id, 7);
        assert_eq!(dec.callback_msg, 0x8001);
        assert_eq!(dec.tip.as_deref(), Some("ShareX Capture"));
        assert_eq!(dec.info_title.as_deref(), Some("ShareX"));
        assert_eq!(dec.info_body.as_deref(), Some("Скриншот сохранён"));

        let mut model = TrayModel {
            mode: "standalone".into(),
            ..TrayModel::default()
        };
        let balloon = model
            .apply_wire_msg(&dec, 4242, "sharex.exe")
            .expect("balloon toast");
        assert_eq!(balloon.title, "ShareX");
        assert_eq!(balloon.detail, "Скриншот сохранён");
        assert_eq!(model.icons.len(), 1);
        assert_eq!(model.balloons_intercepted, 1);

        // Delete removes the icon cleanly
        put_u32(&mut pkt, 4, NIM_DELETE);
        let del = decode_tray_notify_wire(&pkt).expect("delete packet");
        assert!(model.apply_wire_msg(&del, 4242, "sharex.exe").is_none());
        assert!(model.icons.is_empty());
    }

    #[test]
    fn ignores_zero_guid_collisions_and_empty_szinfo_balloon_dismissal() {
        let mut p1 = vec![0u8; 8 + 0x3BC];
        put_u32(&mut p1, 0, NOTIFY_WIRE_SIGNATURE);
        put_u32(&mut p1, 4, NIM_ADD);
        let b = 8;
        put_u32(&mut p1, b + 0x004, 0x1001);
        put_u32(&mut p1, b + 0x008, 1);
        // NIF_GUID set with all-zero 16-byte GUID, plus NIF_INFO with non-empty title but empty szInfo (dismissal)
        put_u32(&mut p1, b + 0x00C, NIF_GUID | NIF_INFO | NIF_TIP);
        put_utf16(&mut p1, b + 0x018, "App One");
        put_utf16(&mut p1, b + 0x324, "Dismiss Title Only");

        let d1 = decode_tray_notify_wire(&p1).expect("packet 1");
        assert!(d1.guid.is_none(), "all-zero GUID must be ignored");

        let mut p2 = p1.clone();
        put_u32(&mut p2, b + 0x004, 0x2002);
        put_u32(&mut p2, b + 0x008, 2);
        put_utf16(&mut p2, b + 0x018, "App Two");
        let d2 = decode_tray_notify_wire(&p2).expect("packet 2");
        assert!(d2.guid.is_none());

        let mut model = TrayModel {
            mode: "standalone".into(),
            ..TrayModel::default()
        };
        assert!(
            model.apply_wire_msg(&d1, 100, "one.exe").is_none(),
            "empty szInfo dismisses balloon and must NOT emit toast"
        );
        assert!(model.apply_wire_msg(&d2, 200, "two.exe").is_none());
        assert_eq!(model.icons.len(), 2, "distinct icons with zero GUID must not collide");
        assert_eq!(model.balloons_intercepted, 0);
    }

    #[test]
    fn rejects_short_or_bad_signature_wire_packets() {
        assert!(decode_tray_notify_wire(&[0u8; 16]).is_none());
        let mut bad = vec![0u8; 64];
        put_u32(&mut bad, 0, 0xDEAD_BEEF);
        assert!(decode_tray_notify_wire(&bad).is_none());
    }

    #[test]
    fn shell_tray_owner_probe_verifies_real_hwnd_and_pid() {
        if let Some((hwnd, pid)) = shell_tray_window_pid() {
            assert_ne!(hwnd, 0);
            assert_ne!(pid, 0);
            let owner = probe_shell_tray_owner().expect("owner must match live Shell_TrayWnd");
            assert_eq!(owner.hwnd, hwnd);
            assert_eq!(owner.pid, pid);
            // Excluding the live owner's PID must not falsely return that same owner
            if let Some(other) = probe_external_shell_tray_owner(pid) {
                assert_ne!(other.pid, pid);
            }
        }
    }
}
