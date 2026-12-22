//! Zero-VRAM Native Win32 Cosmic Carbon Active Window Border (`tacky-borders` class).
//!
//! Renders a crisp 2 px rounded Solar Amber (`#E0A134`, or Solar Cyan `#32E6F2` in `compute` mode)
//! click-through hollow frame around the focused non-maximized window via `WS_EX_LAYERED |
//! WS_EX_TRANSPARENT` + `LWA_COLORKEY` and `SetWinEventHook(WINEVENT_OUTOFCONTEXT)`.
//! Automatically hides during window drag/resize (`MOVESIZESTART`), on maximized/fullscreen/desktop
//! windows, and in `stock` mode (`active_border = false` in `rustwin-os.toml` disables it).

use std::cell::RefCell;
use std::ffi::{OsStr, c_void};
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::ptr::null;
use std::sync::atomic::{AtomicIsize, Ordering};
use std::time::{Duration, Instant};

use rustwin_vram::gpu_prio::is_anticheat_exe_name;
use rustwin_vram::telemetry::list_processes_with_parent;
use rustwin_vram::{exe_basename_lower, is_compute_app, is_protected_app};

use crate::theme::UiTheme;

const CS_HREDRAW: u32 = 0x0002;
const CS_VREDRAW: u32 = 0x0001;
const WS_POPUP: u32 = 0x8000_0000;
const WS_THICKFRAME: u32 = 0x0004_0000;
const WS_MAXIMIZE: u32 = 0x0100_0000;
const WS_EX_TRANSPARENT: u32 = 0x0000_0020;
const WS_EX_TOOLWINDOW: u32 = 0x0000_0080;
const WS_EX_LAYERED: u32 = 0x0008_0000;
const WS_EX_NOACTIVATE: u32 = 0x0800_0000;
const BORDER_EX_STYLE: u32 =
    WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE;
const LWA_COLORKEY: u32 = 0x0000_0001;
const PROC_CACHE_TTL: Duration = Duration::from_millis(1500);

const SW_HIDE: i32 = 0;
const SW_SHOWNOACTIVATE: i32 = 4;
const HWND_TOP: isize = 0;
const GW_HWNDPREV: u32 = 3;
const GWL_STYLE: i32 = -16;
const GWLP_USERDATA: i32 = -21;
const SWP_NOACTIVATE: u32 = 0x0010;
const MONITOR_DEFAULTTONEAREST: u32 = 2;
const DWMWA_EXTENDED_FRAME_BOUNDS: u32 = 9;
const DWMWA_CLOAKED: u32 = 14;

const WM_PAINT: u32 = 0x000F;
const WM_ERASEBKGND: u32 = 0x0014;
const WM_BORDER_SYNC: u32 = 0x8002; // WM_APP + 2
const WM_BORDER_HIDE: u32 = 0x8003; // WM_APP + 3

const WINEVENT_OUTOFCONTEXT: u32 = 0x0000;
const WINEVENT_SKIPOWNPROCESS: u32 = 0x0002;
const EVENT_SYSTEM_FOREGROUND: u32 = 0x0003;
const EVENT_SYSTEM_MOVESIZESTART: u32 = 0x000A;
const EVENT_SYSTEM_MOVESIZEEND: u32 = 0x000B;
const EVENT_SYSTEM_MINIMIZESTART: u32 = 0x0016;
const EVENT_OBJECT_LOCATIONCHANGE: u32 = 0x800B;

const SRCCOPY: u32 = 0x00CC_0020;
const PS_SOLID: i32 = 0;
const BORDER_CLASS: &str = "RustWinActiveBorderClass";

const fn rgb(r: u8, g: u8, b: u8) -> u32 {
    (r as u32) | ((g as u32) << 8) | ((b as u32) << 16)
}
const COL_KEY: u32 = rgb(255, 0, 255); // Pure magenta key -> 100% transparent interior
const COL_AMBER: u32 = rgb(224, 161, 52);
const COL_CYAN: u32 = rgb(50, 230, 242);

static BORDER_HWND: AtomicIsize = AtomicIsize::new(0);

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
struct Rect {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
}

#[repr(C)]
struct MonitorInfo {
    cb_size: u32,
    rc_monitor: Rect,
    rc_work: Rect,
    dw_flags: u32,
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

#[repr(C)]
struct PaintStruct {
    hdc: isize,
    f_erase: i32,
    rc_paint: Rect,
    f_restore: i32,
    f_inc_update: i32,
    rgb_reserved: [u8; 32],
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetModuleHandleW(lpModuleName: *const u16) -> isize;
}

#[link(name = "user32")]
unsafe extern "system" {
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
    fn ShowWindow(hWnd: isize, nCmdShow: i32) -> i32;
    fn SetLayeredWindowAttributes(hwnd: isize, crKey: u32, bAlpha: u8, dwFlags: u32) -> i32;
    fn SetWindowPos(
        hWnd: isize,
        hWndInsertAfter: isize,
        x: i32,
        y: i32,
        cx: i32,
        cy: i32,
        uFlags: u32,
    ) -> i32;
    fn InvalidateRect(hWnd: isize, lpRect: *const Rect, bErase: i32) -> i32;
    fn BeginPaint(hWnd: isize, lpPaint: *mut PaintStruct) -> isize;
    fn EndPaint(hWnd: isize, lpPaint: *const PaintStruct) -> i32;
    fn SetWindowLongPtrW(hWnd: isize, nIndex: i32, dwNewLong: isize) -> isize;
    fn GetWindowLongPtrW(hWnd: isize, nIndex: i32) -> isize;
    fn GetWindowLongW(hWnd: isize, nIndex: i32) -> i32;
    fn GetForegroundWindow() -> isize;
    fn GetWindow(hWnd: isize, uCmd: u32) -> isize;
    fn IsWindow(hWnd: isize) -> i32;
    fn IsWindowVisible(hWnd: isize) -> i32;
    fn IsIconic(hWnd: isize) -> i32;
    fn GetClassNameW(hWnd: isize, lpClassName: *mut u16, nMaxCount: i32) -> i32;
    fn GetWindowThreadProcessId(hWnd: isize, lpdwProcessId: *mut u32) -> u32;
    fn GetDpiForWindow(hwnd: isize) -> u32;
    fn MonitorFromWindow(hwnd: isize, dwFlags: u32) -> isize;
    fn GetMonitorInfoW(hMonitor: isize, lpmi: *mut MonitorInfo) -> i32;
    fn PostMessageW(hWnd: isize, msg: u32, wParam: usize, lParam: isize) -> i32;
    fn FillRect(hDC: isize, lprc: *const Rect, hbr: isize) -> i32;
    fn SetWinEventHook(
        eventMin: u32,
        eventMax: u32,
        hmodWinEventProc: isize,
        pfnWinEventProc: unsafe extern "system" fn(isize, u32, isize, i32, i32, u32, u32),
        idProcess: u32,
        idThread: u32,
        dwFlags: u32,
    ) -> isize;
    fn UnhookWinEvent(hWinEventHook: isize) -> i32;
}

#[link(name = "gdi32")]
unsafe extern "system" {
    fn CreateCompatibleDC(hdc: isize) -> isize;
    fn DeleteDC(hdc: isize) -> i32;
    fn CreateCompatibleBitmap(hdc: isize, cx: i32, cy: i32) -> isize;
    fn SelectObject(hdc: isize, h: isize) -> isize;
    fn DeleteObject(ho: isize) -> i32;
    fn BitBlt(
        hdc: isize,
        x: i32,
        y: i32,
        cx: i32,
        cy: i32,
        hdcSrc: isize,
        x1: i32,
        y1: i32,
        rop: u32,
    ) -> i32;
    fn CreateSolidBrush(color: u32) -> isize;
    fn CreatePen(iStyle: i32, cWidth: i32, color: u32) -> isize;
    fn RoundRect(hdc: isize, left: i32, top: i32, right: i32, bottom: i32, w: i32, h: i32) -> i32;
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

fn to_wide_nul(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

struct BorderInner {
    width: i32,
    height: i32,
    dpi: i32,
    accent: u32,
    enabled: bool,
    dragging: bool,
    visible: bool,
    last_rc: Rect,
    last_checked_pid: u32,
    last_checked_class: String,
    last_checked_at: Option<Instant>,
    last_pid_blocked: bool,
}

fn is_game_launcher_exe(exe_lower: &str) -> bool {
    matches!(
        exe_lower,
        "steam.exe"
            | "epicgameslauncher.exe"
            | "eadesktop.exe"
            | "upc.exe"
            | "battle.net.exe"
            | "riotclientservices.exe"
            | "gog galaxy.exe"
    )
}

fn is_launcher_helper_or_browser(exe_lower: &str) -> bool {
    matches!(
        exe_lower,
        "steam.exe"
            | "steamwebhelper.exe"
            | "epicgameslauncher.exe"
            | "epicwebhelper.exe"
            | "eadesktop.exe"
            | "eabackgroundservice.exe"
            | "battle.net.exe"
            | "upc.exe"
            | "brave.exe"
            | "chrome.exe"
            | "msedge.exe"
            | "firefox.exe"
            | "explorer.exe"
            | "cmd.exe"
            | "powershell.exe"
            | "pwsh.exe"
            | "windowsterminal.exe"
            | "code.exe"
    )
}

/// Returns `true` when the focused window belongs to an anti-cheat or windowed/fullscreen 3D GPU
/// game process (zero `OpenProcess` calls — classified strictly from Toolhelp snapshot + window class).
fn is_anticheat_or_game_process(
    fg_exe_lower: &str,
    fg_class: &str,
    parent_exe_lower: Option<&str>,
) -> bool {
    if is_anticheat_exe_name(fg_exe_lower) {
        return true;
    }
    if matches!(
        fg_class,
        "UnityWndClass"
            | "SDL_app"
            | "Valve001"
            | "RiotWindowClass"
            | "GxWindowClass"
            | "GxWindowClassD3d"
            | "LaunchUnrealUWindowsClient"
            | "CryENGINE"
            | "Frostbite"
            | "Direct3DWindowClass"
    ) {
        return true;
    }
    if fg_class == "UnrealWindow" && !is_compute_app(fg_exe_lower) {
        return true;
    }
    if fg_exe_lower.ends_with("-win64-shipping.exe")
        || fg_exe_lower.ends_with("-win64-test.exe")
        || fg_exe_lower.ends_with("-win32-shipping.exe")
    {
        return true;
    }
    if matches!(
        fg_exe_lower,
        "dota2.exe"
            | "cs2.exe"
            | "csgo.exe"
            | "valorant.exe"
            | "r5apex.exe"
            | "tslgame.exe"
            | "overwatch.exe"
            | "league of legends.exe"
            | "eldenring.exe"
            | "cyberpunk2077.exe"
            | "helldivers2.exe"
            | "destiny2.exe"
            | "cod.exe"
            | "gta5.exe"
            | "rdr2.exe"
            | "bg3.exe"
            | "bg3_dx11.exe"
            | "starfield.exe"
            | "witcher3.exe"
            | "minecraft.windows.exe"
            | "robloxplayerbeta.exe"
            | "genshinimpact.exe"
            | "wuthering waves.exe"
            | "escapefromtarkov.exe"
            | "rustclient.exe"
            | "dayz_x64.exe"
            | "arma3_x64.exe"
            | "rainbowsix.exe"
            | "rainbowsix_vulkan.exe"
            | "bf2042.exe"
            | "fc24.exe"
            | "fc25.exe"
            | "warthunder.exe"
            | "aces.exe"
            | "worldoftanks.exe"
            | "diablo iv.exe"
            | "wow.exe"
            | "wowclassic.exe"
            | "ffxiv_dx11.exe"
    ) {
        return true;
    }
    if let Some(parent) = parent_exe_lower
        && is_game_launcher_exe(parent)
        && !fg_exe_lower.is_empty()
        && !is_launcher_helper_or_browser(fg_exe_lower)
        && !is_compute_app(fg_exe_lower)
        && !is_protected_app(fg_exe_lower)
    {
        return true;
    }
    false
}

/// Evaluates whether the active border should be hidden given the live Toolhelp process snapshot.
/// Checks for ANY running anti-cheat service (`vgc.exe`, `EasyAntiCheat_EOS.exe`, `BEService.exe`,
/// etc.) FIRST so any windowed/borderless game running alongside anti-cheat immediately hides the
/// border even if its executable is not in the explicit game list.
fn is_blocked_for_process_snapshot(
    pid: u32,
    fg_class: &str,
    procs: &[(u32, u32, String)],
) -> bool {
    if procs
        .iter()
        .any(|(_, _, n)| is_anticheat_exe_name(&exe_basename_lower(n)))
    {
        return true;
    }
    if let Some((_, ppid, name)) = procs.iter().find(|(p, _, _)| *p == pid) {
        let fg_exe = exe_basename_lower(name);
        let parent_exe = procs
            .iter()
            .find(|(p, _, _)| *p == *ppid)
            .map(|(_, _, pn)| exe_basename_lower(pn));
        is_anticheat_or_game_process(&fg_exe, fg_class, parent_exe.as_deref())
    } else {
        is_anticheat_or_game_process("", fg_class, None)
    }
}

/// Resolves whether `pid` (with window class `fg_class`) is an anti-cheat or windowed/fullscreen
/// game process using `CreateToolhelp32Snapshot` ONLY (zero `OpenProcess` calls), cached in
/// `BorderInner` so high-frequency `EVENT_OBJECT_LOCATIONCHANGE` events do zero syscalls.
fn is_foreground_pid_blocked(pid: u32, fg_class: &str, cell: &RefCell<BorderInner>) -> bool {
    if pid <= 4 {
        return true;
    }
    let now = Instant::now();
    if let Ok(st) = cell.try_borrow()
        && st.last_checked_pid == pid
        && st.last_checked_class == fg_class
        && st.last_checked_at.is_some_and(|t| now.saturating_duration_since(t) < PROC_CACHE_TTL)
    {
        return st.last_pid_blocked;
    }
    let procs = list_processes_with_parent();
    let blocked = is_blocked_for_process_snapshot(pid, fg_class, &procs);
    if let Ok(mut st) = cell.try_borrow_mut() {
        st.last_checked_pid = pid;
        st.last_checked_class.clear();
        st.last_checked_class.push_str(fg_class);
        st.last_checked_at = Some(now);
        st.last_pid_blocked = blocked;
    }
    blocked
}

unsafe extern "system" fn win_event_cb(
    _hook: isize,
    event: u32,
    hwnd: isize,
    id_object: i32,
    id_child: i32,
    _thread: u32,
    _time: u32,
) {
    let b_hwnd = BORDER_HWND.load(Ordering::Acquire);
    if b_hwnd == 0 {
        return;
    }
    unsafe {
        match event {
            EVENT_SYSTEM_MOVESIZESTART if hwnd != 0 && hwnd == GetForegroundWindow() => {
                let _ = PostMessageW(b_hwnd, WM_BORDER_HIDE, 1, 0);
            }
            EVENT_SYSTEM_MINIMIZESTART if hwnd != 0 && hwnd == GetForegroundWindow() => {
                let _ = PostMessageW(b_hwnd, WM_BORDER_HIDE, 0, 0);
            }
            EVENT_SYSTEM_FOREGROUND | EVENT_SYSTEM_MOVESIZEEND => {
                let _ = PostMessageW(b_hwnd, WM_BORDER_SYNC, 1, 0);
            }
            EVENT_OBJECT_LOCATIONCHANGE
                if id_object == 0 && id_child == 0 && hwnd != 0 && hwnd == GetForegroundWindow() =>
            {
                let _ = PostMessageW(b_hwnd, WM_BORDER_SYNC, 0, 0);
            }
            _ => {}
        }
    }
}

fn should_decorate_window(fg: isize, own_border: isize, cell: &RefCell<BorderInner>) -> Option<Rect> {
    if fg == 0 || fg == own_border {
        return None;
    }
    unsafe {
        if IsWindow(fg) == 0 || IsWindowVisible(fg) == 0 || IsIconic(fg) != 0 {
            return None;
        }
        let style = GetWindowLongW(fg, GWL_STYLE) as u32;
        if (style & WS_MAXIMIZE) != 0 || (style & WS_THICKFRAME) == 0 {
            return None;
        }
        let mut cloaked: u32 = 0;
        if DwmGetWindowAttribute(
            fg,
            DWMWA_CLOAKED,
            (&raw mut cloaked).cast(),
            size_of::<u32>() as u32,
        ) == 0
            && cloaked != 0
        {
            return None;
        }
        let mut cls = [0u16; 64];
        let n = GetClassNameW(fg, cls.as_mut_ptr(), cls.len() as i32);
        let class_name = if n > 0 {
            String::from_utf16_lossy(&cls[..(n as usize).min(cls.len())])
        } else {
            String::new()
        };
        if matches!(
            class_name.as_str(),
            "Progman"
                | "WorkerW"
                | "Shell_TrayWnd"
                | "Shell_SecondaryTrayWnd"
                | "RustWinBarRightClass"
                | "RustWinTopBarClass"
                | "RustWinBarLeftClass"
                | "RustWinPaletteClass"
                | "RustWinCosmicOsdClass"
                | "RustWinActiveBorderClass"
                | "RustWinQuickSettingsClass"
        ) || class_name.starts_with("rustyfiles.")
        {
            return None;
        }

        // Anti-cheat & windowed/fullscreen GPU game guard (zero OpenProcess calls!)
        let mut fg_pid = 0u32;
        let _ = GetWindowThreadProcessId(fg, &mut fg_pid);
        if is_foreground_pid_blocked(fg_pid, &class_name, cell) {
            return None;
        }

        let mut ext: Rect = zeroed();
        if DwmGetWindowAttribute(
            fg,
            DWMWA_EXTENDED_FRAME_BOUNDS,
            (&raw mut ext).cast(),
            size_of::<Rect>() as u32,
        ) != 0
        {
            return None;
        }
        let w = ext.right - ext.left;
        let h = ext.bottom - ext.top;
        if w < 160 || h < 120 {
            return None;
        }

        // Skip fullscreen windows covering entire monitor (with 2 px borderless tolerance)
        let hmon = MonitorFromWindow(fg, MONITOR_DEFAULTTONEAREST);
        if hmon != 0 {
            let mut mi: MonitorInfo = zeroed();
            mi.cb_size = size_of::<MonitorInfo>() as u32;
            if GetMonitorInfoW(hmon, &mut mi) != 0
                && ext.left <= mi.rc_monitor.left + 2
                && ext.top <= mi.rc_monitor.top + 2
                && ext.right >= mi.rc_monitor.right - 2
                && ext.bottom >= mi.rc_monitor.bottom - 2
            {
                return None;
            }
        }
        Some(ext)
    }
}

unsafe fn sync_border_now(hwnd: isize, cell: &RefCell<BorderInner>) {
    unsafe {
        let Ok((enabled, dragging)) = cell.try_borrow().map(|st| (st.enabled, st.dragging)) else {
            return;
        };
        if !enabled || dragging {
            let need_hide = cell
                .try_borrow_mut()
                .ok()
                .is_some_and(|mut st| std::mem::replace(&mut st.visible, false));
            if need_hide {
                let _ = ShowWindow(hwnd, SW_HIDE);
            }
            return;
        }

        let fg = GetForegroundWindow();
        let Some(ext) = should_decorate_window(fg, hwnd, cell) else {
            let need_hide = cell
                .try_borrow_mut()
                .ok()
                .is_some_and(|mut st| std::mem::replace(&mut st.visible, false));
            if need_hide {
                let _ = ShowWindow(hwnd, SW_HIDE);
            }
            return;
        };

        let dpi = (GetDpiForWindow(fg) as i32).max(96);
        let pad = ((2 * dpi) + 48) / 96;
        let target = Rect {
            left: ext.left - pad,
            top: ext.top - pad,
            right: ext.right + pad,
            bottom: ext.bottom + pad,
        };
        let w = (target.right - target.left).max(1);
        let h = (target.bottom - target.top).max(1);

        let changed = if let Ok(mut st) = cell.try_borrow_mut() {
            let diff = !st.visible || st.last_rc != target || st.dpi != dpi;
            st.width = w;
            st.height = h;
            st.dpi = dpi;
            st.last_rc = target;
            st.visible = true;
            diff
        } else {
            false
        };

        if changed {
            // Place border cleanly directly above `fg` without stealing focus or covering menus/top bar
            let prev = GetWindow(fg, GW_HWNDPREV);
            let insert_after = if prev != 0 && prev != hwnd { prev } else { HWND_TOP };
            let _ = SetWindowPos(
                hwnd,
                insert_after,
                target.left,
                target.top,
                w,
                h,
                SWP_NOACTIVATE,
            );
            let _ = ShowWindow(hwnd, SW_SHOWNOACTIVATE);
            let _ = InvalidateRect(hwnd, null(), 0);
        }
    }
}

fn border_corner_radius(dpi: i32, is_win11: bool) -> i32 {
    if is_win11 {
        ((16 * dpi.max(96)) + 48) / 96
    } else {
        0
    }
}

unsafe extern "system" fn border_wnd_proc(
    hwnd: isize,
    msg: u32,
    wparam: usize,
    lparam: isize,
) -> isize {
    unsafe {
        let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const RefCell<BorderInner>;
        if ptr.is_null() {
            return DefWindowProcW(hwnd, msg, wparam, lparam);
        }
        let cell = &*ptr;
        match msg {
            WM_ERASEBKGND => 1,
            WM_BORDER_HIDE => {
                let need_hide = if let Ok(mut st) = cell.try_borrow_mut() {
                    if wparam == 1 {
                        st.dragging = true;
                    }
                    std::mem::replace(&mut st.visible, false)
                } else {
                    false
                };
                if need_hide {
                    let _ = ShowWindow(hwnd, SW_HIDE);
                }
                0
            }
            WM_BORDER_SYNC => {
                if wparam == 1
                    && let Ok(mut st) = cell.try_borrow_mut()
                {
                    st.dragging = false;
                }
                sync_border_now(hwnd, cell);
                0
            }
            WM_PAINT => {
                let Ok((w, h, dpi, accent)) = cell
                    .try_borrow()
                    .map(|st| (st.width.max(1), st.height.max(1), st.dpi.max(96), st.accent))
                else {
                    let mut ps: PaintStruct = zeroed();
                    let _ = BeginPaint(hwnd, &mut ps);
                    let _ = EndPaint(hwnd, &ps);
                    return 0;
                };
                let mut ps: PaintStruct = zeroed();
                let hdc = BeginPaint(hwnd, &mut ps);
                if hdc != 0 {
                    let mem_dc = CreateCompatibleDC(hdc);
                    let bmp = CreateCompatibleBitmap(hdc, w, h);
                    let old_bmp = SelectObject(mem_dc, bmp);

                    let br_key = CreateSolidBrush(COL_KEY);
                    let pen_w = ((2 * dpi) + 48) / 96;
                    let pen = CreatePen(PS_SOLID, pen_w.max(2), accent);

                    let full = Rect { left: 0, top: 0, right: w, bottom: h };
                    let _ = FillRect(mem_dc, &full, br_key);

                    let old_pen = SelectObject(mem_dc, pen);
                    let old_br = SelectObject(mem_dc, br_key);
                    let inset = (pen_w / 2).max(1);
                    let rad = border_corner_radius(dpi, rustwin_vram::nt_basis::is_windows_11());
                    let _ = RoundRect(
                        mem_dc,
                        inset,
                        inset,
                        w - inset,
                        h - inset,
                        rad,
                        rad,
                    );
                    let _ = SelectObject(mem_dc, old_br);
                    let _ = SelectObject(mem_dc, old_pen);

                    let _ = BitBlt(hdc, 0, 0, w, h, mem_dc, 0, 0, SRCCOPY);
                    let _ = SelectObject(mem_dc, old_bmp);
                    let _ = DeleteObject(bmp);
                    let _ = DeleteDC(mem_dc);
                    let _ = DeleteObject(br_key);
                    let _ = DeleteObject(pen);
                    let _ = EndPaint(hwnd, &ps);
                }
                0
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }
}

pub fn border_accent_for_policy(mode: &str, theme: UiTheme, pal_accent: u32) -> u32 {
    if theme == UiTheme::System {
        pal_accent
    } else if mode.eq_ignore_ascii_case("compute") {
        COL_CYAN
    } else {
        COL_AMBER
    }
}

pub struct ActiveWindowBorder {
    hwnd: isize,
    inner: *mut RefCell<BorderInner>,
    hooks: Vec<isize>,
}

impl ActiveWindowBorder {
    pub fn create(
        initial_enabled: bool,
        initial_mode: &str,
        initial_theme: UiTheme,
        initial_pal_accent: u32,
    ) -> Option<Self> {
        let initial_accent = border_accent_for_policy(initial_mode, initial_theme, initial_pal_accent);
        unsafe {
            let hinst = GetModuleHandleW(null());
            let cls_w = to_wide_nul(BORDER_CLASS);
            let wc = WndClassExW {
                cb_size: size_of::<WndClassExW>() as u32,
                style: CS_HREDRAW | CS_VREDRAW,
                lpfn_wnd_proc: border_wnd_proc,
                cb_cls_extra: 0,
                cb_wnd_extra: 0,
                h_instance: hinst,
                h_icon: 0,
                h_cursor: 0,
                hbr_background: 0,
                lpsz_menu_name: null(),
                lpsz_class_name: cls_w.as_ptr(),
                h_icon_sm: 0,
            };
            let _ = RegisterClassExW(&wc);

            let title_w = to_wide_nul("RustWin Active Border");
            let hwnd = CreateWindowExW(
                BORDER_EX_STYLE,
                cls_w.as_ptr(),
                title_w.as_ptr(),
                WS_POPUP,
                0,
                0,
                100,
                100,
                0,
                0,
                hinst,
                null(),
            );
            if hwnd == 0 {
                return None;
            }
            let _ = SetLayeredWindowAttributes(hwnd, COL_KEY, 0, LWA_COLORKEY);

            let raw = Box::into_raw(Box::new(RefCell::new(BorderInner {
                width: 100,
                height: 100,
                dpi: 96,
                accent: initial_accent,
                enabled: initial_enabled,
                dragging: false,
                visible: false,
                last_rc: Rect { left: 0, top: 0, right: 0, bottom: 0 },
                last_checked_pid: 0,
                last_checked_class: String::new(),
                last_checked_at: None,
                last_pid_blocked: false,
            })));
            let _ = SetWindowLongPtrW(hwnd, GWLP_USERDATA, raw as isize);
            BORDER_HWND.store(hwnd, Ordering::Release);

            let flags = WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS;
            let mut hooks = Vec::with_capacity(4);
            for (ev_min, ev_max) in [
                (EVENT_SYSTEM_FOREGROUND, EVENT_SYSTEM_FOREGROUND),
                (EVENT_SYSTEM_MOVESIZESTART, EVENT_SYSTEM_MOVESIZEEND),
                (EVENT_SYSTEM_MINIMIZESTART, EVENT_SYSTEM_MINIMIZESTART),
                (EVENT_OBJECT_LOCATIONCHANGE, EVENT_OBJECT_LOCATIONCHANGE),
            ] {
                let h = SetWinEventHook(ev_min, ev_max, 0, win_event_cb, 0, 0, flags);
                if h != 0 {
                    hooks.push(h);
                }
            }
            sync_border_now(hwnd, &*raw);

            Some(Self { hwnd, inner: raw, hooks })
        }
    }

    pub fn update_policy(
        &mut self,
        enabled: bool,
        mode: &str,
        theme: UiTheme,
        pal_accent: u32,
    ) {
        let next_accent = border_accent_for_policy(mode, theme, pal_accent);
        unsafe {
            let cell = &*self.inner;
            if let Ok(mut st) = cell.try_borrow_mut()
                && (st.enabled != enabled || st.accent != next_accent)
            {
                st.enabled = enabled;
                st.accent = next_accent;
                st.last_rc = Rect { left: 0, top: 0, right: 0, bottom: 0 };
            }
            // Borrow is dropped BEFORE calling `sync_border_now` (prevents re-entrant borrow conflict!)
            sync_border_now(self.hwnd, cell);
        }
    }
}

impl Drop for ActiveWindowBorder {
    fn drop(&mut self) {
        BORDER_HWND.store(0, Ordering::Release);
        for h in self.hooks.drain(..) {
            unsafe {
                let _ = UnhookWinEvent(h);
            }
        }
        if self.hwnd != 0 {
            unsafe {
                let _ = SetWindowLongPtrW(self.hwnd, GWLP_USERDATA, 0);
                let _ = DestroyWindow(self.hwnd);
            }
            self.hwnd = 0;
        }
        if !self.inner.is_null() {
            unsafe {
                drop(Box::from_raw(self.inner));
            }
            self.inner = std::ptr::null_mut();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn border_never_uses_ws_ex_topmost() {
        const WS_EX_TOPMOST: u32 = 0x0000_0008;
        assert_eq!(BORDER_EX_STYLE & WS_EX_TOPMOST, 0);
        assert_ne!(BORDER_EX_STYLE & WS_EX_NOACTIVATE, 0);
        assert_ne!(BORDER_EX_STYLE & WS_EX_TRANSPARENT, 0);
        assert_ne!(BORDER_EX_STYLE & WS_EX_LAYERED, 0);
    }

    #[test]
    fn border_hides_for_anticheat_and_windowed_games_but_keeps_editors() {
        // Anti-cheat processes must always hide border
        assert!(is_anticheat_or_game_process("vgc.exe", "SomeClass", None));
        assert!(is_anticheat_or_game_process("easyanticheat_eos.exe", "Window", None));
        assert!(is_anticheat_or_game_process("beservice_x64.exe", "Window", None));

        // Windowed 3D games (known exe, shipping suffix, game class, or Steam-launched child)
        assert!(is_anticheat_or_game_process("dota2.exe", "SDL_app", Some("steam.exe")));
        assert!(is_anticheat_or_game_process(
            "demo-win64-shipping.exe",
            "UnrealWindow",
            None
        ));
        assert!(is_anticheat_or_game_process("indie.exe", "UnityWndClass", None));
        assert!(is_anticheat_or_game_process("valorant.exe", "RiotWindowClass", None));
        assert!(is_anticheat_or_game_process("hades.exe", "CustomWnd", Some("steam.exe")));

        // Normal productivity / browser / compute editors keep border
        assert!(!is_anticheat_or_game_process("notepad.exe", "Notepad", None));
        assert!(!is_anticheat_or_game_process("code.exe", "Chrome_WidgetWin_1", None));
        assert!(!is_anticheat_or_game_process("brave.exe", "Chrome_WidgetWin_1", None));
        assert!(!is_anticheat_or_game_process("steamwebhelper.exe", "Chrome_WidgetWin_1", Some("steam.exe")));
        assert!(!is_anticheat_or_game_process("unrealeditor.exe", "UnrealWindow", None));
    }

    #[test]
    fn border_hides_unlisted_app_when_session_anticheat_is_running() {
        let clean_procs = vec![
            (100, 4, "explorer.exe".to_string()),
            (200, 100, "custom_unlisted_game.exe".to_string()),
        ];
        assert!(!is_blocked_for_process_snapshot(
            200,
            "CustomGameWindow",
            &clean_procs
        ));

        let with_vanguard = vec![
            (100, 4, "explorer.exe".to_string()),
            (150, 4, "vgc.exe".to_string()),
            (200, 100, "custom_unlisted_game.exe".to_string()),
        ];
        assert!(is_blocked_for_process_snapshot(
            200,
            "CustomGameWindow",
            &with_vanguard
        ));

        let with_eac = vec![
            (100, 4, "explorer.exe".to_string()),
            (160, 4, "EasyAntiCheat_EOS.exe".to_string()),
            (200, 100, "custom_unlisted_game.exe".to_string()),
        ];
        assert!(is_blocked_for_process_snapshot(
            200,
            "CustomGameWindow",
            &with_eac
        ));
    }

    #[test]
    fn border_uses_square_corners_on_win10_and_rounded_on_win11() {
        assert_eq!(border_corner_radius(96, false), 0);
        assert_eq!(border_corner_radius(168, false), 0);
        assert_eq!(border_corner_radius(96, true), 16);
        assert_eq!(border_corner_radius(168, true), 28);
    }

    #[test]
    fn border_uses_live_windows_accent_in_system_theme_and_mode_colors_in_cosmic() {
        let win_blue = rgb(0, 120, 212);
        assert_eq!(
            border_accent_for_policy("workstation", UiTheme::System, win_blue),
            win_blue
        );
        assert_eq!(
            border_accent_for_policy("compute", UiTheme::System, win_blue),
            win_blue
        );
        assert_eq!(
            border_accent_for_policy("workstation", UiTheme::SolarForge, win_blue),
            COL_AMBER
        );
        assert_eq!(
            border_accent_for_policy("compute", UiTheme::SolarForge, win_blue),
            COL_CYAN
        );
    }
}
