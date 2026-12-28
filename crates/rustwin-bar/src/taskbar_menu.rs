//! Zero-injection native RustWin Taskbar Context Menu for Windows Explorer taskbars
//! (`Shell_TrayWnd` / `Shell_SecondaryTrayWnd`) and empty `rustwin-bar` wing areas.
//!
//! Replaces Windows 11's 2-item empty-taskbar right-click menu ("Taskbar settings" + "Task Manager")
//! with native RustWin Hub actions (`processes`, `settings`, `connectivity`, `audio`, `doctor`,
//! Quick Settings, and 1-click Look Toggle), while NEVER interfering with pinned/running app jump
//! lists, Start button menus, Widgets, or System Tray icon menus:
//! - Occupied child regions (`Start`, `ReBarWindow32`, `MSTaskSwWClass`, `MSTaskListWClass`,
//!   `TrayNotifyWnd`, `ClockButton`, `TrayShowDesktopButtonWClass`, and Win11 Widgets when
//!   `TaskbarDa == 1`) are subtracted off-hook on the 1.5 s layout timer.
//! - The `WH_MOUSE_LL` hook callback is 100% lock-free (seqlock over atomic coordinates), performs
//!   zero allocations and zero cross-thread Win32 queries (`WindowFromPoint` is NEVER called inside
//!   the hook), passes all mouse moves / left clicks / scrolls through in 2 instructions, and stands
//!   down completely (`count == 0`) when RustyFiles Dock owns the taskbar, during fullscreen apps,
//!   or in `stock` mode.

use std::ffi::{OsStr, c_void};
use std::mem::zeroed;
use std::os::windows::ffi::OsStrExt;
use std::ptr::null;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicIsize, AtomicU32, AtomicUsize, Ordering};
use std::thread;

use crate::dock_slots::SlotRect;
use crate::{WM_TOGGLE_QS, spawn_tool};

pub const WM_APP_TASKBAR_MENU: u32 = 0x8008; // WM_APP + 8
const WM_HOOK_SET_ARMED: u32 = 0x8010; // WM_APP + 16 (sent to isolated mouse-hook thread)
const WM_QUIT: u32 = 0x0012;
const THREAD_PRIORITY_HIGHEST: i32 = 2;

const WH_MOUSE_LL: i32 = 14;
const WM_NULL: u32 = 0x0000;
const WM_RBUTTONDOWN: usize = 0x0204;
const WM_RBUTTONUP: usize = 0x0205;
const LLMHF_INJECTED: u32 = 0x0000_0001;
const LLMHF_LOWER_IL_INJECTED: u32 = 0x0000_0002;

const MF_STRING: u32 = 0x0000;
const MF_SEPARATOR: u32 = 0x0800;
const TPM_LEFTALIGN: u32 = 0x0000;
const TPM_BOTTOMALIGN: u32 = 0x0020;
const TPM_RETURNCMD: u32 = 0x0100;
const TPM_NONOTIFY: u32 = 0x0080;
const TPM_RIGHTBUTTON: u32 = 0x0002;

const HKEY_CURRENT_USER: isize = -2147483647; // 0x8000_0001
const RRF_RT_REG_DWORD: u32 = 0x0000_0010;
const SW_SHOWNORMAL: i32 = 1;

const MAX_EMPTY_RECTS: usize = 8;
const CHILD_SAFETY_MARGIN_96DPI: i32 = 6;
const MIN_EMPTY_BAND_96DPI: i32 = 24;
const WIDGETS_RESERVE_96DPI: i32 = 168;

const CMD_TASKMGR: i32 = 101;
const CMD_SETTINGS: i32 = 102;
const CMD_CONNECTIVITY: i32 = 103;
const CMD_AUDIO: i32 = 104;
const CMD_DOCTOR: i32 = 105;
const CMD_QUICK_SETTINGS: i32 = 106;
const CMD_TOGGLE_LOOK: i32 = 107;
const CMD_WIN_TASKBAR_SETTINGS: i32 = 108;

#[repr(C)]
#[derive(Clone, Copy)]
struct Point {
    x: i32,
    y: i32,
}

#[repr(C)]
struct MsLlHookStruct {
    pt: Point,
    mouse_data: u32,
    flags: u32,
    time: u32,
    dw_extra_info: usize,
}

// Lock-free seqlock storage for up to MAX_EMPTY_RECTS empty taskbar rectangles.
// Odd SEQ = write in progress; reader returns false immediately without blocking.
static RECT_SEQ: AtomicU32 = AtomicU32::new(0);
static RECT_COUNT: AtomicUsize = AtomicUsize::new(0);
static RECT_DATA: [AtomicI32; MAX_EMPTY_RECTS * 4] = [const { AtomicI32::new(0) }; MAX_EMPTY_RECTS * 4];

static TARGET_HWND: AtomicIsize = AtomicIsize::new(0);
static HOOK_THREAD_ID: AtomicU32 = AtomicU32::new(0);
static HOOK_STOP_REQUESTED: AtomicBool = AtomicBool::new(false);
static HOOK_ARMED_WANTED: AtomicBool = AtomicBool::new(false);
static HOOK_ACTUALLY_ARMED: AtomicBool = AtomicBool::new(false);
static HOOK_THREAD: Mutex<Option<thread::JoinHandle<()>>> = Mutex::new(None);
static MENU_OPEN: AtomicBool = AtomicBool::new(false);
static RBTN_SWALLOWED: AtomicBool = AtomicBool::new(false);

#[repr(C)]
struct HookMsg {
    hwnd: isize,
    message: u32,
    wparam: usize,
    lparam: isize,
    time: u32,
    pt: Point,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentThreadId() -> u32;
    fn GetCurrentThread() -> isize;
    fn SetThreadPriority(hThread: isize, nPriority: i32) -> i32;
}

#[link(name = "user32")]
unsafe extern "system" {
    fn SetWindowsHookExW(
        idHook: i32,
        lpfn: unsafe extern "system" fn(i32, usize, isize) -> isize,
        hmod: isize,
        dwThreadId: u32,
    ) -> isize;
    fn UnhookWindowsHookEx(hhk: isize) -> i32;
    fn CallNextHookEx(hhk: isize, nCode: i32, wParam: usize, lParam: isize) -> isize;
    fn PostMessageW(hWnd: isize, msg: u32, wParam: usize, lParam: isize) -> i32;
    fn PostThreadMessageW(idThread: u32, msg: u32, wParam: usize, lParam: isize) -> i32;
    fn PeekMessageW(lpMsg: *mut HookMsg, hWnd: isize, min: u32, max: u32, remove: u32) -> i32;
    fn GetMessageW(lpMsg: *mut HookMsg, hWnd: isize, min: u32, max: u32) -> i32;
    fn EnumWindows(
        lpEnumFunc: unsafe extern "system" fn(isize, isize) -> i32,
        lParam: isize,
    ) -> i32;
    fn EnumChildWindows(
        hWndParent: isize,
        lpEnumFunc: unsafe extern "system" fn(isize, isize) -> i32,
        lParam: isize,
    ) -> i32;
    fn IsWindowVisible(hWnd: isize) -> i32;
    fn GetWindowRect(hWnd: isize, lpRect: *mut SlotRect) -> i32;
    fn GetClassNameW(hWnd: isize, lpClassName: *mut u16, nMaxCount: i32) -> i32;
    fn CreatePopupMenu() -> isize;
    fn AppendMenuW(hMenu: isize, uFlags: u32, uIDNewItem: usize, lpNewItem: *const u16) -> i32;
    fn TrackPopupMenu(
        hMenu: isize,
        uFlags: u32,
        x: i32,
        y: i32,
        nReserved: i32,
        hWnd: isize,
        prcRect: *const c_void,
    ) -> i32;
    fn DestroyMenu(hMenu: isize) -> i32;
    fn SetForegroundWindow(hWnd: isize) -> i32;
    fn GetCursorPos(lpPoint: *mut Point) -> i32;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn RegGetValueW(
        hkey: isize,
        lpSubKey: *const u16,
        lpValue: *const u16,
        dwFlags: u32,
        pdwType: *mut u32,
        pvData: *mut c_void,
        pcbData: *mut u32,
    ) -> i32;
}

#[link(name = "shell32")]
unsafe extern "system" {
    fn ShellExecuteW(
        hwnd: isize,
        lpOperation: *const u16,
        lpFile: *const u16,
        lpParameters: *const u16,
        lpDirectory: *const u16,
        nShowCmd: i32,
    ) -> isize;
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

fn pack_screen_coords(x: i32, y: i32) -> (usize, isize) {
    (x as isize as usize, y as isize)
}

pub fn unpack_screen_coords(wparam: usize, lparam: isize) -> (i32, i32) {
    (wparam as isize as i32, lparam as i32)
}

fn store_empty_rects(rects: &[SlotRect]) {
    let n = rects.len().min(MAX_EMPTY_RECTS);
    let seq = RECT_SEQ.load(Ordering::Relaxed);
    RECT_SEQ.store(seq.wrapping_add(1) | 1, Ordering::Release);
    for (i, r) in rects.iter().take(n).enumerate() {
        let base = i * 4;
        RECT_DATA[base].store(r.left, Ordering::Relaxed);
        RECT_DATA[base + 1].store(r.top, Ordering::Relaxed);
        RECT_DATA[base + 2].store(r.right, Ordering::Relaxed);
        RECT_DATA[base + 3].store(r.bottom, Ordering::Relaxed);
    }
    RECT_COUNT.store(n, Ordering::Relaxed);
    RECT_SEQ.store((seq.wrapping_add(1) | 1).wrapping_add(1), Ordering::Release);
}

#[inline]
fn point_in_empty_rects_lockfree(x: i32, y: i32) -> bool {
    let s1 = RECT_SEQ.load(Ordering::Acquire);
    if (s1 & 1) != 0 {
        return false;
    }
    let n = RECT_COUNT.load(Ordering::Relaxed).min(MAX_EMPTY_RECTS);
    if n == 0 {
        return false;
    }
    let mut hit = false;
    for i in 0..n {
        let base = i * 4;
        let l = RECT_DATA[base].load(Ordering::Relaxed);
        let t = RECT_DATA[base + 1].load(Ordering::Relaxed);
        let r = RECT_DATA[base + 2].load(Ordering::Relaxed);
        let b = RECT_DATA[base + 3].load(Ordering::Relaxed);
        if x >= l && x < r && y >= t && y < b {
            hit = true;
            break;
        }
    }
    let s2 = RECT_SEQ.load(Ordering::Acquire);
    s1 == s2 && hit
}

unsafe extern "system" fn mouse_ll_proc(ncode: i32, wparam: usize, lparam: isize) -> isize {
    unsafe {
        if ncode < 0 || (wparam != WM_RBUTTONDOWN && wparam != WM_RBUTTONUP) {
            return CallNextHookEx(0, ncode, wparam, lparam);
        }
        if MENU_OPEN.load(Ordering::Acquire) || lparam == 0 {
            RBTN_SWALLOWED.store(false, Ordering::Relaxed);
            return CallNextHookEx(0, ncode, wparam, lparam);
        }
        let info = &*(lparam as *const MsLlHookStruct);
        if (info.flags & (LLMHF_INJECTED | LLMHF_LOWER_IL_INJECTED)) != 0 {
            return CallNextHookEx(0, ncode, wparam, lparam);
        }
        let x = info.pt.x;
        let y = info.pt.y;
        if wparam == WM_RBUTTONDOWN {
            if point_in_empty_rects_lockfree(x, y) {
                RBTN_SWALLOWED.store(true, Ordering::Release);
                return 1;
            }
            return CallNextHookEx(0, ncode, wparam, lparam);
        }
        // WM_RBUTTONUP
        if RBTN_SWALLOWED.swap(false, Ordering::AcqRel) {
            if point_in_empty_rects_lockfree(x, y) {
                let hwnd = TARGET_HWND.load(Ordering::Acquire);
                if hwnd != 0 {
                    let (wp, lp) = pack_screen_coords(x, y);
                    let _ = PostMessageW(hwnd, WM_APP_TASKBAR_MENU, wp, lp);
                }
            }
            return 1;
        }
        CallNextHookEx(0, ncode, wparam, lparam)
    }
}

/// Spawns the isolated, high-priority, zero-disk-I/O mouse-hook pump thread.
/// Keeping `WH_MOUSE_LL` strictly off `rustwin-bar`'s main GUI thread guarantees a 30–85 s
/// storage/NVMe stall on `Disk0` can NEVER freeze the system mouse cursor, AND the hook is
/// dynamically unhooked whenever Explorer's taskbar is hidden or RustyFiles Dock is active.
pub fn install_hook(target_hwnd: isize) {
    TARGET_HWND.store(target_hwnd, Ordering::SeqCst);
    let Ok(mut slot) = HOOK_THREAD.lock() else {
        return;
    };
    if slot.is_some() {
        return;
    }
    HOOK_STOP_REQUESTED.store(false, Ordering::SeqCst);
    if let Ok(handle) = thread::Builder::new()
        .name("rustwin-bar-mouse-hook".into())
        .spawn(move || unsafe {
            let _ = SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST);
            let mut msg: HookMsg = zeroed();
            // Force Win32 thread message queue creation before publishing thread ID.
            let _ = PeekMessageW(&raw mut msg, 0, 0, 0, 0);
            let tid = GetCurrentThreadId();
            HOOK_THREAD_ID.store(tid, Ordering::SeqCst);

            let mut hhook: isize = 0;
            let sync_arm = |hhook: &mut isize, want: bool| {
                if want && *hhook == 0 {
                    *hhook = SetWindowsHookExW(WH_MOUSE_LL, mouse_ll_proc, 0, 0);
                } else if !want && *hhook != 0 {
                    let _ = UnhookWindowsHookEx(*hhook);
                    *hhook = 0;
                    RBTN_SWALLOWED.store(false, Ordering::Release);
                }
                HOOK_ACTUALLY_ARMED.store(*hhook != 0, Ordering::SeqCst);
            };
            if !HOOK_STOP_REQUESTED.load(Ordering::SeqCst) {
                sync_arm(&mut hhook, HOOK_ARMED_WANTED.load(Ordering::SeqCst));
                while !HOOK_STOP_REQUESTED.load(Ordering::SeqCst)
                    && GetMessageW(&raw mut msg, 0, 0, 0) > 0
                {
                    if msg.message == WM_HOOK_SET_ARMED {
                        sync_arm(&mut hhook, HOOK_ARMED_WANTED.load(Ordering::SeqCst));
                    }
                }
            }
            if hhook != 0 {
                let _ = UnhookWindowsHookEx(hhook);
            }
            HOOK_ACTUALLY_ARMED.store(false, Ordering::SeqCst);
            HOOK_THREAD_ID
                .compare_exchange(tid, 0, Ordering::SeqCst, Ordering::SeqCst)
                .ok();
        })
    {
        *slot = Some(handle);
    }
}

fn set_hook_armed(want: bool) {
    let prev = HOOK_ARMED_WANTED.swap(want, Ordering::SeqCst);
    let actual = HOOK_ACTUALLY_ARMED.load(Ordering::SeqCst);
    // Always re-post whenever actual hook state disagrees with wanted state so transient
    // `SetWindowsHookExW` failures (e.g. UAC secure desktop) recover automatically on next tick.
    if prev != want || actual != want {
        let tid = HOOK_THREAD_ID.load(Ordering::SeqCst);
        if tid != 0 {
            unsafe {
                let _ = PostThreadMessageW(tid, WM_HOOK_SET_ARMED, usize::from(want), 0);
            }
        }
    }
}

/// Stops and joins the isolated mouse-hook thread cleanly and clears all tracked regions.
pub fn uninstall_hook() {
    HOOK_STOP_REQUESTED.store(true, Ordering::SeqCst);
    clear_explorer_empty_rects();
    TARGET_HWND.store(0, Ordering::SeqCst);
    RBTN_SWALLOWED.store(false, Ordering::Release);
    let handle = HOOK_THREAD.lock().ok().and_then(|mut g| g.take());
    if let Some(h) = handle {
        // Wait briefly for thread queue creation if uninstall happened immediately after install.
        for _ in 0..50 {
            if h.is_finished() {
                break;
            }
            let tid = HOOK_THREAD_ID.load(Ordering::SeqCst);
            if tid != 0 {
                unsafe {
                    let _ = PostThreadMessageW(tid, WM_QUIT, 0, 0);
                }
                break;
            }
            thread::sleep(std::time::Duration::from_millis(2));
        }
        let _ = h.join();
    }
    HOOK_ACTUALLY_ARMED.store(false, Ordering::SeqCst);
}

pub fn clear_explorer_empty_rects() {
    store_empty_rects(&[]);
    set_hook_armed(false);
}

fn is_win11_widgets_enabled() -> bool {
    let sub = to_wide_nul(r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced");
    let val = to_wide_nul("TaskbarDa");
    let mut data: u32 = 0;
    let mut len: u32 = std::mem::size_of::<u32>() as u32;
    let mut ty: u32 = 0;
    unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            sub.as_ptr(),
            val.as_ptr(),
            RRF_RT_REG_DWORD,
            &raw mut ty,
            (&raw mut data).cast(),
            &raw mut len,
        ) == 0
            && data != 0
    }
}

fn is_occupied_taskbar_child(cls: &str, child: SlotRect, tray: SlotRect) -> bool {
    if child.width() <= 0 || child.height() <= 0 {
        return false;
    }
    // Never subtract full-width XAML composition host layers (they cover the entire bar).
    if matches!(
        cls,
        "Windows.UI.Composition.DesktopWindowContentBridge"
            | "Windows.UI.Core.CoreWindow"
            | "Windows.UI.Input.InputSite.WindowClass"
    ) {
        return false;
    }
    let horizontal = tray.width() >= tray.height();
    let spans_nearly_all = if horizontal {
        child.width() * 10 >= tray.width() * 9
    } else {
        child.height() * 10 >= tray.height() * 9
    };
    if cls == "WorkerW" {
        return !spans_nearly_all;
    }
    matches!(
        cls,
        "Start"
            | "ReBarWindow32"
            | "MSTaskSwWClass"
            | "MSTaskListWClass"
            | "TrayNotifyWnd"
            | "TrayButton"
            | "ClockButton"
            | "TrayShowDesktopButtonWClass"
            | "TrayDummySearchControl"
    )
}

/// Pure interval-subtraction solver for empty taskbar glass rectangles.
/// Subtracts every occupied child span (expanded by `margin`) from `tray` along its primary axis,
/// plus optional Windows 11 left-corner Widgets reserve (`widgets_reserve_px > 0`).
pub fn subtract_occupied_taskbar_regions(
    tray: SlotRect,
    occupied: &[SlotRect],
    dpi: i32,
    widgets_reserve_px: i32,
) -> Vec<SlotRect> {
    let sc = |px: i32| (px * dpi.max(96) + 48) / 96;
    let min_band = sc(MIN_EMPTY_BAND_96DPI);
    if tray.width() < min_band || tray.height() < sc(16) {
        return Vec::new();
    }
    let margin = sc(CHILD_SAFETY_MARGIN_96DPI);
    let horizontal = tray.width() >= tray.height();

    let (span_lo, span_hi) = if horizontal {
        (tray.left, tray.right)
    } else {
        (tray.top, tray.bottom)
    };

    let mut blocked: Vec<(i32, i32)> = Vec::with_capacity(occupied.len() + 1);
    if horizontal && widgets_reserve_px > 0 {
        let r = (tray.left + widgets_reserve_px).min(tray.right);
        if r > tray.left {
            blocked.push((tray.left, r));
        }
    }
    for &c in occupied {
        if c.width() <= 0 || c.height() <= 0 {
            continue;
        }
        let (a, b) = if horizontal {
            (c.left.saturating_sub(margin), c.right.saturating_add(margin))
        } else {
            (c.top.saturating_sub(margin), c.bottom.saturating_add(margin))
        };
        let ca = a.max(span_lo);
        let cb = b.min(span_hi);
        if cb > ca {
            blocked.push((ca, cb));
        }
    }
    blocked.sort_unstable_by_key(|&(a, _)| a);

    let mut merged: Vec<(i32, i32)> = Vec::with_capacity(blocked.len());
    for (a, b) in blocked {
        if let Some(last) = merged.last_mut()
            && a <= last.1
        {
            if b > last.1 {
                last.1 = b;
            }
        } else {
            merged.push((a, b));
        }
    }

    let mut out = Vec::new();
    let mut cur = span_lo;
    for (a, b) in merged {
        if a - cur >= min_band {
            out.push(if horizontal {
                SlotRect { left: cur, top: tray.top, right: a, bottom: tray.bottom }
            } else {
                SlotRect { left: tray.left, top: cur, right: tray.right, bottom: a }
            });
        }
        if b > cur {
            cur = b;
        }
    }
    if span_hi - cur >= min_band {
        out.push(if horizontal {
            SlotRect { left: cur, top: tray.top, right: span_hi, bottom: tray.bottom }
        } else {
            SlotRect { left: tray.left, top: cur, right: tray.right, bottom: span_hi }
        });
    }
    out
}

/// Scans visible `Shell_TrayWnd` and `Shell_SecondaryTrayWnd` windows off-hook and updates the
/// lock-free empty-glass snapshot used by `WH_MOUSE_LL`.
/// `extra_occupied` lists any visible `rustwin-bar` wings so pill right-clicks on our own wings
/// always reach `rustwin-bar`'s `WM_RBUTTONDOWN` handler untouched.
pub fn refresh_explorer_empty_rects(dpi: i32, active: bool, extra_occupied: &[SlotRect]) {
    if !active {
        clear_explorer_empty_rects();
        return;
    }

    struct TrayCtx {
        trays: Vec<(isize, SlotRect, bool)>,
    }
    unsafe extern "system" fn enum_trays(hwnd: isize, lparam: isize) -> i32 {
        unsafe {
            if IsWindowVisible(hwnd) == 0 {
                return 1;
            }
            let mut buf = [0u16; 48];
            let n = GetClassNameW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
            if n <= 0 {
                return 1;
            }
            let cls = String::from_utf16_lossy(&buf[..n as usize]);
            let is_primary = cls == "Shell_TrayWnd";
            if !is_primary && cls != "Shell_SecondaryTrayWnd" {
                return 1;
            }
            let mut rc = SlotRect { left: 0, top: 0, right: 0, bottom: 0 };
            if GetWindowRect(hwnd, &raw mut rc) != 0 && rc.width() > 0 && rc.height() > 0 {
                let ctx = &mut *(lparam as *mut TrayCtx);
                ctx.trays.push((hwnd, rc, is_primary));
            }
            1
        }
    }

    struct ChildCtx {
        tray: SlotRect,
        occupied: Vec<SlotRect>,
    }
    unsafe extern "system" fn enum_children(hwnd: isize, lparam: isize) -> i32 {
        unsafe {
            let mut buf = [0u16; 80];
            let n = GetClassNameW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
            if n <= 0 {
                return 1;
            }
            let cls = String::from_utf16_lossy(&buf[..n as usize]);
            let mut rc = SlotRect { left: 0, top: 0, right: 0, bottom: 0 };
            if GetWindowRect(hwnd, &raw mut rc) != 0 {
                let ctx = &mut *(lparam as *mut ChildCtx);
                if is_occupied_taskbar_child(&cls, rc, ctx.tray) {
                    ctx.occupied.push(rc);
                }
            }
            1
        }
    }

    let mut tctx = TrayCtx { trays: Vec::new() };
    unsafe {
        let _ = EnumWindows(enum_trays, (&raw mut tctx) as isize);
    }
    if tctx.trays.is_empty() {
        clear_explorer_empty_rects();
        return;
    }

    let widgets_px = if is_win11_widgets_enabled() {
        (WIDGETS_RESERVE_96DPI * dpi.max(96) + 48) / 96
    } else {
        0
    };

    let mut all_empty = Vec::with_capacity(MAX_EMPTY_RECTS);
    for (hwnd, tray_rc, is_primary) in tctx.trays {
        let mut cctx = ChildCtx { tray: tray_rc, occupied: Vec::new() };
        unsafe {
            let _ = EnumChildWindows(hwnd, enum_children, (&raw mut cctx) as isize);
        }
        // Fail closed if Explorer's child regions could not be enumerated (never swallow icons).
        if cctx.occupied.is_empty() {
            continue;
        }
        // Exclude visible rustwin-bar wings overlapping this taskbar so wing pills keep their RMB actions.
        for &wing in extra_occupied {
            if wing.width() > 0
                && wing.height() > 0
                && wing.left < tray_rc.right
                && wing.right > tray_rc.left
                && wing.top < tray_rc.bottom
                && wing.bottom > tray_rc.top
            {
                cctx.occupied.push(wing);
            }
        }
        let empty = subtract_occupied_taskbar_regions(
            tray_rc,
            &cctx.occupied,
            dpi,
            if is_primary { widgets_px } else { 0 },
        );
        for r in empty {
            if all_empty.len() < MAX_EMPTY_RECTS {
                all_empty.push(r);
            }
        }
    }
    store_empty_rects(&all_empty);
    set_hook_armed(!all_empty.is_empty());
}

fn open_ms_settings_uri(uri: &str) {
    let verb = to_wide_nul("open");
    let target = to_wide_nul(uri);
    unsafe {
        let _ = ShellExecuteW(0, verb.as_ptr(), target.as_ptr(), null(), null(), SW_SHOWNORMAL);
    }
}

/// Shows the native Win32 RustWin Taskbar Context Menu at `(screen_x, screen_y)` (or current cursor
/// when coordinates are `(0, 0)`). Safe to call from both `WM_APP_TASKBAR_MENU` and wing empty
/// `WM_RBUTTONDOWN` handlers; uses `MENU_OPEN` re-entry guard + Microsoft Q135788 focus choreography.
pub fn show_menu(owner_hwnd: isize, mut screen_x: i32, mut screen_y: i32) {
    if owner_hwnd == 0 || MENU_OPEN.swap(true, Ordering::AcqRel) {
        return;
    }
    let ru = rustwin_vram::paths::is_ui_russian();
    let chosen: i32 = unsafe {
        if screen_x == 0 && screen_y == 0 {
            let mut pt = Point { x: 0, y: 0 };
            if GetCursorPos(&raw mut pt) != 0 {
                screen_x = pt.x;
                screen_y = pt.y;
            }
        }
        let hmenu = CreatePopupMenu();
        if hmenu == 0 {
            MENU_OPEN.store(false, Ordering::Release);
            return;
        }
        let add_item = |id: i32, ru_s: &str, en_s: &str| {
            let w = to_wide_nul(if ru { ru_s } else { en_s });
            let _ = AppendMenuW(hmenu, MF_STRING, id as usize, w.as_ptr());
        };
        add_item(CMD_TASKMGR, "Диспетчер задач RustWin", "RustWin Task Manager");
        add_item(CMD_SETTINGS, "Настройки системы RustWin", "RustWin System Settings");
        add_item(
            CMD_CONNECTIVITY,
            "Сеть, VPN, Bluetooth и Шрифты",
            "Network, VPN, BT & Fonts",
        );
        add_item(CMD_AUDIO, "Звук и микрофон", "Audio & Microphone");
        add_item(CMD_DOCTOR, "Доктор и восстановление", "Doctor & Rescue");
        let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, null());
        add_item(CMD_QUICK_SETTINGS, "Быстрая панель RustWin", "RustWin Quick Settings");
        add_item(
            CMD_TOGGLE_LOOK,
            "Переключить тему (RustWin ↔ Windows)",
            "Switch Theme (RustWin ↔ Windows)",
        );
        let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, null());
        add_item(
            CMD_WIN_TASKBAR_SETTINGS,
            "Параметры панели задач Windows…",
            "Windows Taskbar Settings…",
        );

        let _ = SetForegroundWindow(owner_hwnd);
        let cmd = TrackPopupMenu(
            hmenu,
            TPM_LEFTALIGN | TPM_BOTTOMALIGN | TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON,
            screen_x,
            screen_y,
            0,
            owner_hwnd,
            null(),
        );
        let _ = PostMessageW(owner_hwnd, WM_NULL, 0, 0);
        let _ = DestroyMenu(hmenu);
        cmd
    };
    MENU_OPEN.store(false, Ordering::Release);

    match chosen {
        CMD_TASKMGR => spawn_tool("rustwin-hub.exe", &["--tab", "processes"], false),
        CMD_SETTINGS => spawn_tool("rustwin-hub.exe", &["--tab", "settings"], false),
        CMD_CONNECTIVITY => spawn_tool("rustwin-hub.exe", &["--tab", "connectivity"], false),
        CMD_AUDIO => spawn_tool("rustwin-hub.exe", &["--tab", "audio"], false),
        CMD_DOCTOR => spawn_tool("rustwin-hub.exe", &["--tab", "doctor"], false),
        CMD_QUICK_SETTINGS => unsafe {
            let _ = PostMessageW(owner_hwnd, WM_TOGGLE_QS, 0, 0);
        },
        CMD_TOGGLE_LOOK => spawn_tool("rustwin.exe", &["look", "toggle"], true),
        CMD_WIN_TASKBAR_SETTINGS => open_ms_settings_uri("ms-settings:taskbar"),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn win11_centered_taskbar_yields_exact_left_and_right_empty_glass_slots() {
        let tray = SlotRect { left: 0, top: 959, right: 1707, bottom: 1007 };
        let occupied = [
            SlotRect { left: 295, top: 959, right: 340, bottom: 1007 },   // Start
            SlotRect { left: 340, top: 959, right: 1224, bottom: 1007 },  // ReBarWindow32
            SlotRect { left: 1458, top: 959, right: 1707, bottom: 1007 }, // TrayNotifyWnd
        ];
        let empty = subtract_occupied_taskbar_regions(tray, &occupied, 96, 0);
        assert_eq!(
            empty,
            vec![
                SlotRect { left: 0, top: 959, right: 289, bottom: 1007 },
                SlotRect { left: 1230, top: 959, right: 1452, bottom: 1007 },
            ]
        );
        // Occupied Start, pinned icons, and TrayNotifyWnd are strictly excluded (plus 6px margin)
        for &(x, y) in &[(300, 980), (700, 980), (1500, 980), (292, 980), (1227, 980)] {
            assert!(
                !empty.iter().any(|r| x >= r.left && x < r.right && y >= r.top && y < r.bottom),
                "point ({x},{y}) must never match empty taskbar rect"
            );
        }
    }

    #[test]
    fn widgets_reserve_protects_left_corner_from_interception() {
        let tray = SlotRect { left: 0, top: 959, right: 1707, bottom: 1007 };
        let occupied = [
            SlotRect { left: 295, top: 959, right: 1224, bottom: 1007 },
            SlotRect { left: 1458, top: 959, right: 1707, bottom: 1007 },
        ];
        let empty = subtract_occupied_taskbar_regions(tray, &occupied, 96, 168);
        assert_eq!(empty[0].left, 168);
        assert_eq!(empty[0].right, 289);
    }

    #[test]
    fn vertical_win10_taskbar_subtracts_along_y_axis_and_auto_hidden_yields_empty() {
        let vertical = SlotRect { left: 0, top: 0, right: 62, bottom: 1080 };
        let occ = [
            SlotRect { left: 0, top: 0, right: 62, bottom: 48 },
            SlotRect { left: 0, top: 48, right: 62, bottom: 600 },
            SlotRect { left: 0, top: 920, right: 62, bottom: 1080 },
        ];
        let empty = subtract_occupied_taskbar_regions(vertical, &occ, 96, 0);
        assert_eq!(empty, vec![SlotRect { left: 0, top: 606, right: 62, bottom: 914 }]);

        let auto_hidden = SlotRect { left: 0, top: 1078, right: 1920, bottom: 1080 };
        assert!(subtract_occupied_taskbar_regions(auto_hidden, &[], 96, 0).is_empty());
    }

    #[test]
    fn xaml_full_width_bridge_never_blocks_child_filtering() {
        let tray = SlotRect { left: 0, top: 959, right: 1707, bottom: 1007 };
        assert!(!is_occupied_taskbar_child(
            "Windows.UI.Composition.DesktopWindowContentBridge",
            tray,
            tray
        ));
        assert!(!is_occupied_taskbar_child("Windows.UI.Core.CoreWindow", tray, tray));
        assert!(is_occupied_taskbar_child(
            "Start",
            SlotRect { left: 295, top: 959, right: 340, bottom: 1007 },
            tray
        ));
        assert!(is_occupied_taskbar_child(
            "TrayNotifyWnd",
            SlotRect { left: 1458, top: 959, right: 1707, bottom: 1007 },
            tray
        ));
        // A packed ReBarWindow32 (>90% width) MUST still be treated as occupied (never swallow app icons!),
        // whereas a full-width background WorkerW is ignored.
        let wide_rebar = SlotRect { left: 48, top: 959, right: 1650, bottom: 1007 };
        assert!(is_occupied_taskbar_child("ReBarWindow32", wide_rebar, tray));
        assert!(!is_occupied_taskbar_child("WorkerW", wide_rebar, tray));
    }

    #[test]
    fn visible_bar_wings_are_excluded_from_explorer_empty_glass() {
        let tray = SlotRect { left: 0, top: 959, right: 1707, bottom: 1007 };
        let wing_l = SlotRect { left: 10, top: 960, right: 280, bottom: 1007 };
        let occupied = [
            SlotRect { left: 295, top: 959, right: 1224, bottom: 1007 },
            SlotRect { left: 1458, top: 959, right: 1707, bottom: 1007 },
            wing_l,
        ];
        let empty = subtract_occupied_taskbar_regions(tray, &occupied, 96, 0);
        // Left wing is fully protected so pill RMB reaches rustwin-bar directly; right empty glass remains active.
        assert_eq!(empty, vec![SlotRect { left: 1230, top: 959, right: 1452, bottom: 1007 }]);
    }

    #[test]
    fn pack_and_unpack_preserve_negative_secondary_monitor_coordinates() {
        for (x, y) in [(-1200, 980), (0, 0), (3840, 2140), (-1, -50)] {
            let (wp, lp) = pack_screen_coords(x, y);
            assert_eq!(unpack_screen_coords(wp, lp), (x, y));
        }
    }

    #[test]
    fn lockfree_seqlock_roundtrips_and_clears_cleanly() {
        let r = SlotRect { left: 10, top: 960, right: 200, bottom: 1008 };
        store_empty_rects(&[r]);
        assert!(point_in_empty_rects_lockfree(100, 980));
        assert!(!point_in_empty_rects_lockfree(5, 980));
        assert!(!point_in_empty_rects_lockfree(200, 980));
        clear_explorer_empty_rects();
        assert!(!point_in_empty_rects_lockfree(100, 980));
    }
}
