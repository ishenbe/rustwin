//! Opt-in Ultra-Low-Latency `Alt+Tab` & Solo-`Win` Low-Level Keyboard Hook (`kbd_hook.rs`).
//!
//! Safety & Windows `LowLevelHooksTimeout` guarantees:
//! - **OFF by default** (`intercept_alt_tab = false`, `intercept_win_key = false` in `rustwin-os.toml`).
//! - **Zero-overhead detach:** When both flags are `false` (or OS mode is `stock`), NO
//!   `WH_KEYBOARD_LL` hook is installed at all (0 ns keyboard overhead).
//! - **Sub-10 µs callback:** `ll_kbd_proc` NEVER spawns processes, NEVER touches disk, and NEVER
//!   blocks; it updates an atomic state machine and notifies a dedicated worker thread via a
//!   bounded `SyncSender::try_send`.
//! - **Solo-`Win` preservation:** Any `Win+<key>` shortcut (`Win+E`, `Win+R`, `Win+L`, `Win+Shift+S`,
//!   etc.) passes through 100% untouched. Only an isolated tap-and-release of `Win` opens
//!   `rustwin-palette.exe`.
//! - **No stuck keys & no synthetic loops:** Skips `LLKHF_INJECTED` events and cleanly swallows the
//!   matching `VK_TAB` keyup when `Alt+Tab` keydown was intercepted.

use std::ffi::OsStr;
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc::{SyncSender, sync_channel};
use std::sync::{Arc, Condvar, Mutex, OnceLock, Weak};
use std::thread;
use std::time::{Duration, Instant};

use rustwin_vram::paths::sibling_exe;

const WH_KEYBOARD_LL: i32 = 13;
const WM_KEYDOWN: u32 = 0x0100;
const WM_KEYUP: u32 = 0x0101;
const WM_SYSKEYDOWN: u32 = 0x0104;
const WM_SYSKEYUP: u32 = 0x0105;
const WM_QUIT: u32 = 0x0012;

const VK_TAB: u32 = 0x09;
const VK_RETURN: u32 = 0x0D;
const VK_SHIFT: i32 = 0x10;
const VK_CONTROL: i32 = 0x11;
const VK_MENU: u32 = 0x12;
const VK_ESCAPE: u32 = 0x1B;
const VK_LEFT: u32 = 0x25;
const VK_UP: u32 = 0x26;
const VK_RIGHT: u32 = 0x27;
const VK_DOWN: u32 = 0x28;
const VK_DELETE: u32 = 0x2E;
const VK_W: u32 = 0x57;
const VK_LWIN: u32 = 0x5B;
const VK_RWIN: u32 = 0x5C;
const VK_LSHIFT: u32 = 0xA0;
const VK_RSHIFT: u32 = 0xA1;
const VK_LCONTROL: u32 = 0xA2;
const VK_RCONTROL: u32 = 0xA3;
const VK_LMENU: u32 = 0xA4;
const VK_RMENU: u32 = 0xA5;
const SCAN_ABOVE_TAB: u32 = 0x29;
const VK_MENU_MASK: u16 = 0xE8; // Microsoft unassigned VK used to mask stock Start Menu / menu bar cleanly

const LLKHF_INJECTED: u32 = 0x0000_0010;
const LLKHF_ALTDOWN: u32 = 0x0000_0020;

const INPUT_KEYBOARD: u32 = 1;
const KEYEVENTF_KEYUP: u32 = 0x0002;
const PM_NOREMOVE: u32 = 0x0000;

const GENERIC_WRITE: u32 = 0x4000_0000;
const OPEN_EXISTING: u32 = 3;
const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
const SECURITY_SQOS_PRESENT: u32 = 0x0010_0000;
const SECURITY_ANONYMOUS: u32 = 0x0000_0000;
const PIPE_BRIDGE_OPEN_FLAGS: u32 = FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS;
const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_PIPE_BUSY: u32 = 231;
const ERROR_IO_PENDING: u32 = 997;
const WAIT_OBJECT_0: u32 = 0;
const INVALID_HANDLE_VALUE: isize = -1;
const SYNCHRONIZE: u32 = 0x0010_0000;
const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
const TOKEN_QUERY: u32 = 0x0008;
const TOKEN_ELEVATION_CLASS: u32 = 20;
const MONITOR_DEFAULTTONEAREST: u32 = 2;
const GWL_STYLE: i32 = -16;
const WS_CAPTION: i32 = 0x00C0_0000;
const BRIDGE_MIN_POLL_INTERVAL_MS: u64 = 900;
const BRIDGE_WRITE_TIMEOUT_MS: u32 = 200;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct WinRect {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
}

#[repr(C)]
struct WinMonitorInfo {
    cb_size: u32,
    rc_monitor: WinRect,
    rc_work: WinRect,
    dw_flags: u32,
}

#[repr(C)]
struct RawOverlapped {
    internal: usize,
    internal_high: usize,
    offset: u32,
    offset_high: u32,
    h_event: isize,
}

#[repr(C)]
struct KbdLlHookStruct {
    vk_code: u32,
    scan_code: u32,
    flags: u32,
    time: u32,
    dw_extra_info: usize,
}

#[repr(C)]
struct HookPoint {
    x: i32,
    y: i32,
}

#[repr(C)]
struct HookMsg {
    hwnd: isize,
    message: u32,
    wparam: usize,
    lparam: isize,
    time: u32,
    pt: HookPoint,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct KeybdInput {
    w_vk: u16,
    w_scan: u16,
    dw_flags: u32,
    time: u32,
    dw_extra_info: usize,
}

#[repr(C)]
union InputUnion {
    ki: KeybdInput,
    _pad: [u8; 32],
}

#[repr(C)]
struct WinInput {
    r#type: u32,
    u: InputUnion,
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
    fn GetAsyncKeyState(vKey: i32) -> i16;
    fn GetForegroundWindow() -> isize;
    fn GetShellWindow() -> isize;
    fn IsWindow(hWnd: isize) -> i32;
    fn IsWindowVisible(hWnd: isize) -> i32;
    fn IsIconic(hWnd: isize) -> i32;
    fn IsZoomed(hWnd: isize) -> i32;
    fn GetWindowLongW(hWnd: isize, nIndex: i32) -> i32;
    fn GetClassNameW(hWnd: isize, lpClassName: *mut u16, nMaxCount: i32) -> i32;
    fn GetWindowRect(hWnd: isize, lpRect: *mut WinRect) -> i32;
    fn MonitorFromWindow(hwnd: isize, dwFlags: u32) -> isize;
    fn GetMonitorInfoW(hMonitor: isize, lpmi: *mut WinMonitorInfo) -> i32;
    fn FindWindowW(lpClassName: *const u16, lpWindowName: *const u16) -> isize;
    fn GetWindowThreadProcessId(hWnd: isize, lpdwProcessId: *mut u32) -> u32;
    fn AllowSetForegroundWindow(dwProcessId: u32) -> i32;
    fn PeekMessageW(
        lpMsg: *mut HookMsg,
        hWnd: isize,
        wMsgFilterMin: u32,
        wMsgFilterMax: u32,
        wRemoveMsg: u32,
    ) -> i32;
    fn GetMessageW(lpMsg: *mut HookMsg, hWnd: isize, wMsgFilterMin: u32, wMsgFilterMax: u32) -> i32;
    fn TranslateMessage(lpMsg: *const HookMsg) -> i32;
    fn DispatchMessageW(lpMsg: *const HookMsg) -> isize;
    fn PostThreadMessageW(idThread: u32, msg: u32, wParam: usize, lParam: isize) -> i32;
    fn SendInput(cInputs: u32, pInputs: *const WinInput, cbSize: i32) -> u32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentThread() -> isize;
    fn GetCurrentThreadId() -> u32;
    fn SetThreadPriority(hThread: isize, nPriority: i32) -> i32;
    fn GetCurrentProcessId() -> u32;
    fn GetLastError() -> u32;
    fn CloseHandle(hObject: isize) -> i32;
    fn OpenMutexW(dwDesiredAccess: u32, bInheritHandle: i32, lpName: *const u16) -> isize;
    fn OpenEventW(dwDesiredAccess: u32, bInheritHandle: i32, lpName: *const u16) -> isize;
    fn CreateEventW(
        lpEventAttributes: *const std::ffi::c_void,
        bManualReset: i32,
        bInitialState: i32,
        lpName: *const u16,
    ) -> isize;
    fn WaitForSingleObject(hHandle: isize, dwMilliseconds: u32) -> u32;
    fn GetOverlappedResult(
        hFile: isize,
        lpOverlapped: *const RawOverlapped,
        lpNumberOfBytesTransferred: *mut u32,
        bWait: i32,
    ) -> i32;
    fn CancelIoEx(hFile: isize, lpOverlapped: *const RawOverlapped) -> i32;
    fn CreateFileW(
        lpFileName: *const u16,
        dwDesiredAccess: u32,
        dwShareMode: u32,
        lpSecurityAttributes: *const std::ffi::c_void,
        dwCreationDisposition: u32,
        dwFlagsAndAttributes: u32,
        hTemplateFile: isize,
    ) -> isize;
    fn WaitNamedPipeW(lpNamedPipeName: *const u16, nTimeOut: u32) -> i32;
    fn WriteFile(
        hFile: isize,
        lpBuffer: *const u8,
        nNumberOfBytesToWrite: u32,
        lpNumberOfBytesWritten: *mut u32,
        lpOverlapped: *mut RawOverlapped,
    ) -> i32;
    fn GetNamedPipeServerProcessId(Pipe: isize, ServerProcessId: *mut u32) -> i32;
    fn QueryFullProcessImageNameW(
        hProcess: isize,
        dwFlags: u32,
        lpExeName: *mut u16,
        lpdwSize: *mut u32,
    ) -> i32;
    fn ProcessIdToSessionId(dwProcessId: u32, pSessionId: *mut u32) -> i32;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn OpenProcessToken(ProcessHandle: isize, DesiredAccess: u32, TokenHandle: *mut isize) -> i32;
    fn GetTokenInformation(
        TokenHandle: isize,
        TokenInformationClass: u32,
        TokenInformation: *mut std::ffi::c_void,
        TokenInformationLength: u32,
        ReturnLength: *mut u32,
    ) -> i32;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BridgeDir {
    Left,
    Right,
    Up,
    Down,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BridgeVerb {
    Open { this_app: bool, backwards: bool },
    Step { backwards: bool },
    Move(BridgeDir),
    Choose,
    Cancel,
    Close,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BridgeEvent {
    pub bridge_id: u32,
    pub ev_seq: u32,
    pub verb: BridgeVerb,
}

impl BridgeEvent {
    pub fn wire_line(self, sender_pid: u32) -> String {
        let verb = match self.verb {
            BridgeVerb::Open { this_app: false, backwards: false } => "open",
            BridgeVerb::Open { this_app: false, backwards: true } => "open-back",
            BridgeVerb::Open { this_app: true, backwards: false } => "open-app",
            BridgeVerb::Open { this_app: true, backwards: true } => "open-app-back",
            BridgeVerb::Step { backwards: false } => "step",
            BridgeVerb::Step { backwards: true } => "step-back",
            BridgeVerb::Move(BridgeDir::Left) => "left",
            BridgeVerb::Move(BridgeDir::Right) => "right",
            BridgeVerb::Move(BridgeDir::Up) => "up",
            BridgeVerb::Move(BridgeDir::Down) => "down",
            BridgeVerb::Choose => "choose",
            BridgeVerb::Cancel => "cancel",
            BridgeVerb::Close => "close",
        };
        format!("switcher-bridge {sender_pid}:{}:{} {verb}\n", self.bridge_id, self.ev_seq)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookAction {
    OpenWindowSwitcher,
    OpenPalette,
    Bridge(BridgeEvent),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HookDecision {
    pub swallow: bool,
    pub action: Option<HookAction>,
    pub mask_alt: bool,
}

fn is_alt_vk(vk: u32) -> bool {
    matches!(vk, VK_MENU | VK_LMENU | VK_RMENU)
}

fn is_modifier_vk(vk: u32) -> bool {
    matches!(
        vk,
        VK_LSHIFT | VK_RSHIFT | VK_LCONTROL | VK_RCONTROL | VK_MENU | VK_LMENU | VK_RMENU | 0x10 | 0x11
    )
}

fn bridge_key_bit(vk: u32, scan: u32) -> Option<u16> {
    if scan == SCAN_ABOVE_TAB && !is_modifier_vk(vk) {
        return Some(1 << 1);
    }
    match vk {
        VK_TAB => Some(1 << 0),
        VK_LEFT => Some(1 << 2),
        VK_RIGHT => Some(1 << 3),
        VK_UP => Some(1 << 4),
        VK_DOWN => Some(1 << 5),
        VK_RETURN => Some(1 << 6),
        VK_ESCAPE => Some(1 << 7),
        VK_W | VK_DELETE => Some(1 << 8),
        _ => None,
    }
}

/// Pure, deterministic state machine for `Alt+Tab`, solo-`Win`, and High-IL RustyFiles bridge
/// detection (unit-tested in isolation).
#[derive(Default)]
pub struct KbdStateMachine {
    win_held: bool,
    win_dirty: bool,
    win_down_ms: u32,
    swallowed_tab_down: bool,
    lctrl: bool,
    rctrl: bool,
    ctrl_down_ms: u32,
    lshift: bool,
    rshift: bool,
    shift_down_ms: u32,
    bridge_open: bool,
    bridge_tainted: bool,
    bridge_swallowed: u16,
    bridge_id: u32,
    bridge_ev_seq: u32,
}

impl KbdStateMachine {
    pub fn reset(&mut self) {
        self.win_held = false;
        self.win_dirty = false;
        self.win_down_ms = 0;
        self.swallowed_tab_down = false;
        self.lctrl = false;
        self.rctrl = false;
        self.ctrl_down_ms = 0;
        self.lshift = false;
        self.rshift = false;
        self.shift_down_ms = 0;
        self.bridge_open = false;
        self.bridge_tainted = false;
        self.bridge_swallowed = 0;
        self.bridge_ev_seq = 0;
    }

    pub fn sync_mods_from_async(&mut self, lctrl: bool, rctrl: bool, lshift: bool, rshift: bool) {
        self.lctrl = lctrl;
        self.rctrl = rctrl;
        self.lshift = lshift;
        self.rshift = rshift;
    }

    /// Ends the active bridged chord when transport fails or config turns off. Returns a `Cancel`
    /// event if a chord was open so callers turning off the bridge (stock mode / anti-cheat) can
    /// close any visible `SwitcherView`. Deliberately keeps `bridge_tainted` intact so releasing
    /// `Alt` still injects `VK_E8` and avoids activating the foreground elevated window's menu bar.
    pub fn cancel_bridge_session(&mut self) -> Option<BridgeEvent> {
        if self.bridge_open {
            self.bridge_open = false;
            let ev_seq = self.next_bridge_ev_seq();
            Some(BridgeEvent {
                bridge_id: self.bridge_id,
                ev_seq,
                verb: BridgeVerb::Cancel,
            })
        } else {
            None
        }
    }

    /// Ends the active bridged chord ONLY if it matches `bridge_id` (used when `SwitcherView`
    /// closes locally via mouse click, lost foreground, `Alt+W` on last card, or open failure
    /// while `Alt` is still held). Preserves `bridge_tainted` and `bridge_swallowed` for keyup pairing.
    pub fn close_bridge_session_if(&mut self, bridge_id: u32) -> bool {
        if bridge_id != 0 && self.bridge_open && self.bridge_id == bridge_id {
            self.bridge_open = false;
            true
        } else {
            false
        }
    }

    fn next_bridge_ev_seq(&mut self) -> u32 {
        let s = self.bridge_ev_seq;
        self.bridge_ev_seq = self.bridge_ev_seq.saturating_add(1);
        s
    }

    fn clear_passed_bridge_bit(&mut self, vk: u32, scan: u32) {
        if let Some(bit) = bridge_key_bit(vk, scan) {
            self.bridge_swallowed &= !bit;
        }
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub fn process_key(
        &mut self,
        msg: u32,
        vk: u32,
        flags: u32,
        time_ms: u32,
        ctrl_down: bool,
        alt_tab_enabled: bool,
        win_key_enabled: bool,
    ) -> HookDecision {
        self.process_key_ex(
            msg,
            vk,
            0,
            flags,
            time_ms,
            ctrl_down,
            false,
            alt_tab_enabled,
            win_key_enabled,
            false,
            || false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn process_key_ex(
        &mut self,
        msg: u32,
        vk: u32,
        scan: u32,
        flags: u32,
        time_ms: u32,
        ctrl_down: bool,
        shift_down: bool,
        alt_tab_enabled: bool,
        win_key_enabled: bool,
        rf_bridge_enabled: bool,
        fg_elevated: impl FnOnce() -> bool,
    ) -> HookDecision {
        let is_down = msg == WM_KEYDOWN || msg == WM_SYSKEYDOWN;
        let is_up = msg == WM_KEYUP || msg == WM_SYSKEYUP;
        let is_win = vk == VK_LWIN || vk == VK_RWIN;

        // Never intercept synthetic/injected keystrokes (prevents loops with accessibility/macros),
        // but still mark an active Win hold dirty if a macro injects a non-Win keydown.
        if (flags & LLKHF_INJECTED) != 0 {
            if !is_win && is_down && self.win_held {
                self.win_dirty = true;
            }
            return HookDecision {
                swallow: false,
                action: None,
                mask_alt: false,
            };
        }

        // Track Ctrl / Shift directly from the hook stream (immune to fast-tap GetAsyncKeyState
        // races on AltGr, Ctrl+Alt+Tab, and Alt+Shift+Tab), with 500 ms self-heal if a key-up was
        // dropped on a secure desktop.
        match vk {
            VK_LCONTROL => {
                self.lctrl = is_down;
                if is_down {
                    self.ctrl_down_ms = time_ms;
                }
            }
            VK_RCONTROL => {
                self.rctrl = is_down;
                if is_down {
                    self.ctrl_down_ms = time_ms;
                }
            }
            v if v == VK_CONTROL as u32 => {
                self.lctrl = is_down;
                if is_down {
                    self.ctrl_down_ms = time_ms;
                }
            }
            VK_LSHIFT => {
                self.lshift = is_down;
                if is_down {
                    self.shift_down_ms = time_ms;
                }
            }
            VK_RSHIFT => {
                self.rshift = is_down;
                if is_down {
                    self.shift_down_ms = time_ms;
                }
            }
            v if v == VK_SHIFT as u32 => {
                self.lshift = is_down;
                if is_down {
                    self.shift_down_ms = time_ms;
                }
            }
            _ => {
                if !ctrl_down
                    && (self.lctrl || self.rctrl)
                    && time_ms.wrapping_sub(self.ctrl_down_ms) > 500
                {
                    self.lctrl = false;
                    self.rctrl = false;
                }
                if !shift_down
                    && (self.lshift || self.rshift)
                    && time_ms.wrapping_sub(self.shift_down_ms) > 500
                {
                    self.lshift = false;
                    self.rshift = false;
                }
            }
        }
        let eff_ctrl = ctrl_down || self.lctrl || self.rctrl;
        let eff_shift = shift_down || self.lshift || self.rshift;
        let alt_down = (flags & LLKHF_ALTDOWN) != 0;

        // 1. Solo-Win tap detection (NEVER breaks Win+E, Win+R, Win+L, Win+D, Win+Shift+S!)
        if is_win {
            if is_down {
                // Re-arm if stale (>1500 ms since down, e.g. Win+L / secure desktop dropped Win-up).
                if !self.win_held || time_ms.wrapping_sub(self.win_down_ms) > 1500 {
                    self.win_held = true;
                    self.win_dirty = false;
                    self.win_down_ms = time_ms;
                }
                return HookDecision {
                    swallow: false,
                    action: None,
                    mask_alt: false,
                };
            }
            if is_up {
                let was_solo = self.win_held && !self.win_dirty;
                self.win_held = false;
                self.win_dirty = false;
                self.win_down_ms = 0;
                if was_solo && win_key_enabled {
                    return HookDecision {
                        swallow: false,
                        action: Some(HookAction::OpenPalette),
                        mask_alt: false,
                    };
                }
                return HookDecision {
                    swallow: false,
                    action: None,
                    mask_alt: false,
                };
            }
        } else if is_down && self.win_held {
            if time_ms.wrapping_sub(self.win_down_ms) > 1500 {
                // Stale Win hold (e.g. Win+L secure desktop swallowed Win-up): clear so Alt+Tab works immediately.
                self.win_held = false;
                self.win_dirty = false;
                self.win_down_ms = 0;
            } else {
                // Another key was pressed while Win is held -> combo shortcut, not solo Win tap.
                self.win_dirty = true;
            }
        }

        // 2. Opt-in RustWin Palette Alt+Tab interception (takes precedence when explicitly enabled)
        if vk == VK_TAB {
            if is_down && alt_tab_enabled && alt_down && !eff_ctrl && !self.win_held {
                self.swallowed_tab_down = true;
                return HookDecision {
                    swallow: true,
                    action: Some(HookAction::OpenWindowSwitcher),
                    mask_alt: false,
                };
            }
            if is_up && self.swallowed_tab_down {
                self.swallowed_tab_down = false;
                return HookDecision {
                    swallow: true,
                    action: None,
                    mask_alt: false,
                };
            }
        }

        // 3. Elevated-only RustyFiles Alt+Tab bridge (closes Windows UIPI gap for Admin windows):
        //    - Key-ups always follow their swallowed key-downs even after the chord closes.
        //    - Alt key-up ends an active bridged chord and injects VK_E8 mask before letting Alt pass.
        if is_up {
            if is_alt_vk(vk) {
                let mask = self.bridge_tainted;
                self.bridge_tainted = false;
                if self.bridge_open {
                    self.bridge_open = false;
                    let ev_seq = self.next_bridge_ev_seq();
                    return HookDecision {
                        swallow: false,
                        action: Some(HookAction::Bridge(BridgeEvent {
                            bridge_id: self.bridge_id,
                            ev_seq,
                            verb: BridgeVerb::Choose,
                        })),
                        mask_alt: mask,
                    };
                }
                return HookDecision {
                    swallow: false,
                    action: None,
                    mask_alt: mask,
                };
            }
            if let Some(bit) = bridge_key_bit(vk, scan)
                && (self.bridge_swallowed & bit) != 0
            {
                self.bridge_swallowed &= !bit;
                return HookDecision {
                    swallow: true,
                    action: None,
                    mask_alt: false,
                };
            }
            return HookDecision {
                swallow: false,
                action: None,
                mask_alt: false,
            };
        }

        if is_down {
            if self.bridge_open {
                if !rf_bridge_enabled || alt_tab_enabled {
                    // Keep `bridge_tainted` so releasing Alt still masks the elevated app's menu bar.
                    self.bridge_open = false;
                    self.clear_passed_bridge_bit(vk, scan);
                    let ev_seq = self.next_bridge_ev_seq();
                    return HookDecision {
                        swallow: false,
                        action: Some(HookAction::Bridge(BridgeEvent {
                            bridge_id: self.bridge_id,
                            ev_seq,
                            verb: BridgeVerb::Cancel,
                        })),
                        mask_alt: false,
                    };
                }
                if is_alt_vk(vk) {
                    return HookDecision {
                        swallow: false,
                        action: None,
                        mask_alt: false,
                    };
                }
                // Fail-safe: if Alt key-up was lost (e.g. UAC / Win+L secure desktop), clear all
                // stale swallowed bits + modifier latches so no key can ever stick in the target app.
                if !alt_down {
                    self.bridge_open = false;
                    self.bridge_tainted = false;
                    self.bridge_swallowed = 0;
                    if !ctrl_down {
                        self.lctrl = false;
                        self.rctrl = false;
                    }
                    if !shift_down {
                        self.lshift = false;
                        self.rshift = false;
                    }
                    let ev_seq = self.next_bridge_ev_seq();
                    return HookDecision {
                        swallow: false,
                        action: Some(HookAction::Bridge(BridgeEvent {
                            bridge_id: self.bridge_id,
                            ev_seq,
                            verb: BridgeVerb::Cancel,
                        })),
                        mask_alt: false,
                    };
                }
                if !eff_ctrl && let Some(bit) = bridge_key_bit(vk, scan) {
                    let verb = if vk == VK_TAB || (scan == SCAN_ABOVE_TAB && !is_modifier_vk(vk)) {
                        BridgeVerb::Step { backwards: eff_shift }
                    } else {
                        match vk {
                            VK_LEFT => BridgeVerb::Move(BridgeDir::Left),
                            VK_RIGHT => BridgeVerb::Move(BridgeDir::Right),
                            VK_UP => BridgeVerb::Move(BridgeDir::Up),
                            VK_DOWN => BridgeVerb::Move(BridgeDir::Down),
                            VK_RETURN => {
                                self.bridge_open = false;
                                BridgeVerb::Choose
                            }
                            VK_ESCAPE => {
                                self.bridge_open = false;
                                BridgeVerb::Cancel
                            }
                            VK_W | VK_DELETE => BridgeVerb::Close,
                            _ => unreachable!(),
                        }
                    };
                    let ev_seq = self.next_bridge_ev_seq();
                    self.bridge_swallowed |= bit;
                    self.bridge_tainted = true;
                    return HookDecision {
                        swallow: true,
                        action: Some(HookAction::Bridge(BridgeEvent {
                            bridge_id: self.bridge_id,
                            ev_seq,
                            verb,
                        })),
                        mask_alt: false,
                    };
                }
            } else if rf_bridge_enabled && !alt_tab_enabled && alt_down && !eff_ctrl && !self.win_held {
                let open_scope = if vk == VK_TAB {
                    Some((false, 1u16 << 0))
                } else if scan == SCAN_ABOVE_TAB && !is_modifier_vk(vk) {
                    Some((true, 1u16 << 1))
                } else {
                    None
                };
                if let Some((this_app, bit)) = open_scope && fg_elevated() {
                    self.bridge_id = self.bridge_id.wrapping_add(1).max(1);
                    self.bridge_ev_seq = 1; // Open is always ev_seq == 0
                    self.bridge_open = true;
                    self.bridge_tainted = true;
                    self.bridge_swallowed |= bit;
                    return HookDecision {
                        swallow: true,
                        action: Some(HookAction::Bridge(BridgeEvent {
                            bridge_id: self.bridge_id,
                            ev_seq: 0,
                            verb: BridgeVerb::Open {
                                this_app,
                                backwards: eff_shift,
                            },
                        })),
                        mask_alt: false,
                    };
                }
            }
            // Invariant: any key-down passed through to the OS/app must clear any stale swallowed
            // bit so its upcoming key-up is never swallowed (prevents stuck keys after secure desktop).
            self.clear_passed_bridge_bit(vk, scan);
        }

        HookDecision {
            swallow: false,
            action: None,
            mask_alt: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WorkerCmd {
    Action(HookAction),
    Shutdown,
}

#[derive(Default)]
struct KbdSupervisorState {
    alt_tab: bool,
    win_key: bool,
    rf_bridge: bool,
    stock_mode: bool,
    shutdown: bool,
    generation: u64,
}

struct BridgeTarget {
    pipe: String,
    dock_pid: u32,
}

#[derive(Default)]
struct BridgeDiscoveryState {
    target: Option<BridgeTarget>,
    last_poll_at: Option<Instant>,
}

static ALT_TAB_ENABLED: AtomicBool = AtomicBool::new(false);
static WIN_KEY_ENABLED: AtomicBool = AtomicBool::new(false);
static RF_BRIDGE_ENABLED: AtomicBool = AtomicBool::new(false);
static EXPLORER_SHELL_PRESENT: AtomicBool = AtomicBool::new(true);
static HOOK_ACTIVE: AtomicBool = AtomicBool::new(false);
static HOOK_THREAD_ID: AtomicU32 = AtomicU32::new(0);
static ACTION_TX: OnceLock<SyncSender<WorkerCmd>> = OnceLock::new();
static KBD_SM: OnceLock<Mutex<KbdStateMachine>> = OnceLock::new();
static ACTIVE_CTRL: OnceLock<Mutex<Option<Weak<KbdHookController>>>> = OnceLock::new();
static RF_BRIDGE_STATE: OnceLock<Mutex<BridgeDiscoveryState>> = OnceLock::new();

fn sm_lock() -> &'static Mutex<KbdStateMachine> {
    KBD_SM.get_or_init(|| Mutex::new(KbdStateMachine::default()))
}

fn rf_state_lock() -> &'static Mutex<BridgeDiscoveryState> {
    RF_BRIDGE_STATE.get_or_init(|| Mutex::new(BridgeDiscoveryState::default()))
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

fn utf16_eq_ascii(units: &[u16], ascii: &str) -> bool {
    units.len() == ascii.len()
        && units
            .iter()
            .zip(ascii.bytes())
            .all(|(&u, b)| u <= 0x7F && (u as u8).eq_ignore_ascii_case(&b))
}

/// Pure user32, zero-alloc, zero-DWM fullscreen check safe inside `WH_KEYBOARD_LL`:
/// never issues synchronous `DwmGetWindowAttribute` ALPC calls into `dwm.exe` and never allocates.
/// Excludes shell surfaces and normal maximized captioned desktop windows (e.g. maximized Admin PowerShell).
fn is_hwnd_fullscreen_zero_dwm(fg: isize) -> bool {
    unsafe {
        if fg == 0
            || IsWindow(fg) == 0
            || IsWindowVisible(fg) == 0
            || IsIconic(fg) != 0
            || GetShellWindow() == fg
        {
            return false;
        }
        // Normal maximized desktop windows (with title bar) can cover the entire monitor when
        // the dock is auto-hidden or non-reserving; never confuse them with fullscreen games.
        let style = GetWindowLongW(fg, GWL_STYLE);
        if IsZoomed(fg) != 0 && (style & WS_CAPTION) == WS_CAPTION {
            return false;
        }
        let mut cls = [0u16; 64];
        let n = GetClassNameW(fg, cls.as_mut_ptr(), cls.len() as i32);
        if n > 0 {
            let slice = &cls[..(n as usize).min(cls.len())];
            if utf16_eq_ascii(slice, "Progman")
                || utf16_eq_ascii(slice, "WorkerW")
                || utf16_eq_ascii(slice, "Shell_TrayWnd")
                || utf16_eq_ascii(slice, "Shell_SecondaryTrayWnd")
                || utf16_eq_ascii(slice, "Windows.UI.Core.CoreWindow")
            {
                return false;
            }
        }
        let mut rc = WinRect::default();
        if GetWindowRect(fg, &mut rc) == 0 || rc.right <= rc.left || rc.bottom <= rc.top {
            return false;
        }
        let hmon = MonitorFromWindow(fg, MONITOR_DEFAULTTONEAREST);
        if hmon == 0 {
            return false;
        }
        let mut mi: WinMonitorInfo = zeroed();
        mi.cb_size = size_of::<WinMonitorInfo>() as u32;
        if GetMonitorInfoW(hmon, &mut mi) == 0 {
            return false;
        }
        rc.left <= mi.rc_monitor.left + 2
            && rc.top <= mi.rc_monitor.top + 2
            && rc.right >= mi.rc_monitor.right - 2
            && rc.bottom >= mi.rc_monitor.bottom - 2
    }
}

/// Checks whether Windows Explorer currently owns `Shell_TrayWnd` (Beside mode vs Shell mode)
/// and caches the result for fast zero-DWM fullscreen stand-down checks inside `ll_kbd_proc`.
pub fn refresh_explorer_shell_present() -> bool {
    let cls = to_wide_nul("Shell_TrayWnd");
    let present = unsafe {
        let hwnd = FindWindowW(cls.as_ptr(), std::ptr::null());
        if hwnd == 0 {
            false
        } else {
            let mut pid = 0u32;
            let _ = GetWindowThreadProcessId(hwnd, &mut pid);
            process_image_matches(pid, "explorer.exe")
        }
    };
    EXPLORER_SHELL_PRESENT.store(present, Ordering::Release);
    present
}

/// Fast (<20 µs, zero `SendMessage`, zero DWM ALPC, zero heap alloc) check whether the foreground
/// window belongs to an elevated (High IL / protected) process whose keyboard input Windows UIPI
/// hides from Medium-IL hooks, while immediately standing down for elevated fullscreen games
/// whenever Explorer is present to handle fullscreen `Alt+Tab`.
fn is_foreground_elevated_for_bridge() -> bool {
    let fg = unsafe { GetForegroundWindow() };
    if fg == 0 {
        return false;
    }
    let elevated = unsafe {
        let mut pid: u32 = 0;
        let _ = GetWindowThreadProcessId(fg, &mut pid);
        if pid == 0 {
            return false;
        }
        let proc_h = rustwin_vram::gpu_prio::audited_open_process(
            PROCESS_QUERY_LIMITED_INFORMATION,
            pid,
            None,
        );
        if proc_h == 0 {
            GetLastError() == ERROR_ACCESS_DENIED
        } else {
            let mut tok: isize = 0;
            let tok_ok = OpenProcessToken(proc_h, TOKEN_QUERY, &mut tok) != 0;
            let tok_err = if tok_ok { 0 } else { GetLastError() };
            let _ = CloseHandle(proc_h);
            if !tok_ok {
                tok_err == ERROR_ACCESS_DENIED
            } else {
                let mut elevated_flag: u32 = 0;
                let mut ret_len: u32 = 0;
                let info_ok = GetTokenInformation(
                    tok,
                    TOKEN_ELEVATION_CLASS,
                    (&raw mut elevated_flag).cast(),
                    size_of::<u32>() as u32,
                    &mut ret_len,
                ) != 0;
                let _ = CloseHandle(tok);
                info_ok && elevated_flag != 0
            }
        }
    };
    if !elevated {
        return false;
    }
    if EXPLORER_SHELL_PRESENT.load(Ordering::Relaxed) && is_hwnd_fullscreen_zero_dwm(fg) {
        return false;
    }
    true
}

fn current_session_id() -> u32 {
    let mut sid = 0u32;
    unsafe {
        let _ = ProcessIdToSessionId(GetCurrentProcessId(), &mut sid);
    }
    sid
}

/// Strictly matches a bare pipe name from `\\.\pipe\` against RustyFiles's dock pipe grammar:
/// - Session 0/1: `rustyfiles-dock-<user>` or `rustyfiles-dock-<user>-<8 lowercase hex>`
/// - Session N>1: `rustyfiles-dock-<user>-s<N>` or `rustyfiles-dock-<user>-<8 lowercase hex>-s<N>`
fn matches_rf_dock_pipe(bare_name: &str, user: &str, session_id: u32) -> bool {
    let prefix = format!("rustyfiles-dock-{user}");
    let lower = bare_name.to_ascii_lowercase();
    let p_lower = prefix.to_ascii_lowercase();
    let Some(rest) = lower.strip_prefix(&p_lower) else {
        return false;
    };
    let mid = if session_id > 1 {
        let sess_suffix = format!("-s{session_id}");
        let Some(m) = rest.strip_suffix(&sess_suffix) else {
            return false;
        };
        m
    } else {
        rest
    };
    if mid.is_empty() {
        return true;
    }
    let Some(hash) = mid.strip_prefix('-') else {
        return false;
    };
    hash.len() == 8 && hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn process_image_matches(pid: u32, expected_exe: &str) -> bool {
    if pid <= 4 {
        return false;
    }
    let mut server_sid = 0u32;
    let sid_ok = unsafe { ProcessIdToSessionId(pid, &mut server_sid) != 0 };
    if !sid_ok || server_sid != current_session_id() {
        return false;
    }
    unsafe {
        let h = rustwin_vram::gpu_prio::audited_open_process(
            PROCESS_QUERY_LIMITED_INFORMATION,
            pid,
            Some(expected_exe),
        );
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
        let path = String::from_utf16_lossy(&buf[..len as usize]);
        path.rsplit(['\\', '/'])
            .next()
            .is_some_and(|f| f.eq_ignore_ascii_case(expected_exe))
    }
}

/// Verifies that `pid` is the live `rustyfiles.exe` process in the current logon session that owns
/// the `RustyfilesDockSystem` Stage-A window (rejects spoofed `%TEMP%\rustyfiles.exe` or other sessions).
pub(crate) fn process_is_rustyfiles_dock(pid: u32) -> bool {
    if pid <= 4 {
        return false;
    }
    let live_pid = crate::dock_watchdog::find_live_rustyfiles_dock_pid();
    live_pid > 4 && pid == live_pid && process_image_matches(pid, "rustyfiles.exe")
}

fn verify_pipe_owner_pid(pipe_path: &str, expected_pid: u32) -> bool {
    let w = to_wide_nul(pipe_path);
    unsafe {
        let mut tries = 0u32;
        let h = loop {
            let h = CreateFileW(
                w.as_ptr(),
                GENERIC_WRITE,
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                PIPE_BRIDGE_OPEN_FLAGS,
                0,
            );
            if h != 0 && h != INVALID_HANDLE_VALUE {
                break h;
            }
            if GetLastError() == ERROR_PIPE_BUSY && tries < 2 {
                tries += 1;
                let _ = WaitNamedPipeW(w.as_ptr(), 50);
                continue;
            }
            return false;
        };
        let mut server_pid = 0u32;
        let pid_ok = GetNamedPipeServerProcessId(h, &mut server_pid) != 0;
        let _ = CloseHandle(h);
        pid_ok && server_pid == expected_pid
    }
}

fn bridge_mutex_exists(user: &str) -> bool {
    let mutex_w = to_wide_nul(&format!("Local\\rustyfiles-switcher-bridge-{user}"));
    let h = unsafe { OpenMutexW(SYNCHRONIZE, 0, mutex_w.as_ptr()) };
    if h == 0 {
        return false;
    }
    unsafe {
        let _ = CloseHandle(h);
    }
    true
}

/// Non-consuming cache reader for IPC handlers such as `"kbd.reload"`: NEVER calls
/// `WaitForSingleObject` on the auto-reset heartbeat event (so back-to-back calls inside `< 250 ms`
/// can never falsely starve the 1-second heartbeat poller).
pub fn cached_rf_switcher_bridge_pipe() -> Option<String> {
    let user = std::env::var("USERNAME").ok()?;
    let live_pid = crate::dock_watchdog::find_live_rustyfiles_dock_pid();
    if live_pid <= 4 || !bridge_mutex_exists(&user) || !process_image_matches(live_pid, "rustyfiles.exe") {
        if let Ok(mut st) = rf_state_lock().lock() {
            st.target = None;
        }
        return None;
    }
    rf_state_lock()
        .lock()
        .ok()
        .and_then(|st| st.target.as_ref().filter(|t| t.dock_pid == live_pid).map(|t| t.pipe.clone()))
}

/// Single-owner 1-second heartbeat & discovery poller called from `rustwind`'s 1-second inner loop.
/// Enforces a minimum `BRIDGE_MIN_POLL_INTERVAL_MS` (900 ms) spacing between auto-reset event reads
/// so a healthy GPUI UI thread (beating every 250 ms = ~4 beats/sec) is never falsely dropped, while
/// a genuinely hung UI thread fails open deterministically within 1.0–2.0 seconds.
pub fn poll_rf_switcher_bridge_1s() -> Option<String> {
    let user = std::env::var("USERNAME").ok()?;
    let live_pid = crate::dock_watchdog::find_live_rustyfiles_dock_pid();
    if live_pid <= 4 || !bridge_mutex_exists(&user) || !process_image_matches(live_pid, "rustyfiles.exe") {
        if let Ok(mut st) = rf_state_lock().lock() {
            st.target = None;
            st.last_poll_at = None;
        }
        return None;
    }

    let now = Instant::now();
    // Guard against back-to-back invocations within < 900 ms (e.g. manifest reload loop break):
    // return cached target without double-consuming the auto-reset heartbeat event.
    if let Ok(st) = rf_state_lock().lock()
        && let Some(prev_poll) = st.last_poll_at
        && now.duration_since(prev_poll) < Duration::from_millis(BRIDGE_MIN_POLL_INTERVAL_MS)
        && let Some(t) = st.target.as_ref().filter(|t| t.dock_pid == live_pid)
    {
        return Some(t.pipe.clone());
    }

    let beat_w = to_wide_nul(&format!("Local\\rustyfiles-switcher-beat-{user}-{live_pid}"));
    let beat_h = unsafe { OpenEventW(SYNCHRONIZE, 0, beat_w.as_ptr()) };
    if beat_h == 0 {
        if let Ok(mut st) = rf_state_lock().lock() {
            st.target = None;
            st.last_poll_at = Some(now);
        }
        return None;
    }
    let beat_signaled = unsafe {
        let r = WaitForSingleObject(beat_h, 0);
        let _ = CloseHandle(beat_h);
        r == WAIT_OBJECT_0
    };

    if let Ok(mut st) = rf_state_lock().lock() {
        st.last_poll_at = Some(now);
        if !beat_signaled {
            // Zero GPUI UI heartbeats received during a full >= 900 ms interval -> fail open!
            st.target = None;
            return None;
        }
        if let Some(t) = st.target.as_ref().filter(|t| t.dock_pid == live_pid) {
            return Some(t.pipe.clone());
        }
    }

    // Enumerate ALL matching dock pipe names and verify actual kernel server PID == live_pid
    // so a squatted pipe (`rustyfiles-dock-<user>-00000000`) can never hijack discovery.
    let sid = current_session_id();
    let entries = std::fs::read_dir(r"\\.\pipe\").ok()?;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else { continue };
        if !matches_rf_dock_pipe(name_str, &user, sid) {
            continue;
        }
        let full = format!(r"\\.\pipe\{name_str}");
        if verify_pipe_owner_pid(&full, live_pid) {
            if let Ok(mut st) = rf_state_lock().lock() {
                st.target = Some(BridgeTarget {
                    pipe: full.clone(),
                    dock_pid: live_pid,
                });
            }
            return Some(full);
        }
    }
    None
}

fn send_rf_bridge_payload(payload: &str) -> bool {
    let target = rf_state_lock()
        .lock()
        .ok()
        .and_then(|st| st.target.as_ref().map(|t| (t.pipe.clone(), t.dock_pid)));
    let Some((pipe, expected_pid)) = target else {
        return false;
    };
    if !process_is_rustyfiles_dock(expected_pid) {
        if let Ok(mut st) = rf_state_lock().lock() {
            st.target = None;
        }
        return false;
    }
    let w = to_wide_nul(&pipe);
    unsafe {
        let mut tries = 0u32;
        let h = loop {
            let h = CreateFileW(
                w.as_ptr(),
                GENERIC_WRITE,
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                PIPE_BRIDGE_OPEN_FLAGS,
                0,
            );
            if h != 0 && h != INVALID_HANDLE_VALUE {
                break h;
            }
            if GetLastError() == ERROR_PIPE_BUSY && tries < 5 {
                tries += 1;
                let _ = WaitNamedPipeW(w.as_ptr(), 60);
                continue;
            }
            if let Ok(mut st) = rf_state_lock().lock() {
                st.target = None;
            }
            return false;
        };
        let mut server_pid = 0u32;
        let pid_ok = GetNamedPipeServerProcessId(h, &mut server_pid) != 0;
        if !pid_ok || server_pid != expected_pid || !process_is_rustyfiles_dock(server_pid) {
            let _ = CloseHandle(h);
            if let Ok(mut st) = rf_state_lock().lock() {
                st.target = None;
            }
            return false;
        }
        let _ = AllowSetForegroundWindow(server_pid);
        let ev = CreateEventW(std::ptr::null(), 1, 0, std::ptr::null());
        if ev == 0 {
            let _ = CloseHandle(h);
            return false;
        }
        let mut ov = RawOverlapped {
            internal: 0,
            internal_high: 0,
            offset: 0,
            offset_high: 0,
            h_event: ev,
        };
        let bytes = payload.as_bytes();
        let mut written = 0u32;
        let mut ok = WriteFile(h, bytes.as_ptr(), bytes.len() as u32, &mut written, &mut ov) != 0;
        if ok && written == 0 {
            let _ = GetOverlappedResult(h, &ov, &mut written, 0);
        } else if !ok && GetLastError() == ERROR_IO_PENDING {
            if WaitForSingleObject(ev, BRIDGE_WRITE_TIMEOUT_MS) == WAIT_OBJECT_0 {
                ok = GetOverlappedResult(h, &ov, &mut written, 0) != 0;
            } else {
                let _ = CancelIoEx(h, &ov);
                let _ = GetOverlappedResult(h, &ov, &mut written, 1);
            }
        }
        let _ = CloseHandle(ev);
        let _ = CloseHandle(h);
        let done = ok && written as usize == bytes.len();
        if !done && let Ok(mut st) = rf_state_lock().lock() {
            st.target = None;
        }
        done
    }
}

unsafe extern "system" fn ll_kbd_proc(n_code: i32, wparam: usize, lparam: isize) -> isize {
    if n_code >= 0 && lparam != 0 {
        let kb = unsafe { &*(lparam as *const KbdLlHookStruct) };
        let ctrl_down = unsafe { (GetAsyncKeyState(VK_CONTROL) as u16 & 0x8000) != 0 };
        let shift_down = unsafe { (GetAsyncKeyState(VK_SHIFT) as u16 & 0x8000) != 0 };
        let alt_tab_on = ALT_TAB_ENABLED.load(Ordering::Relaxed);
        let win_key_on = WIN_KEY_ENABLED.load(Ordering::Relaxed);
        let rf_bridge_on = RF_BRIDGE_ENABLED.load(Ordering::Relaxed);
        let dec = sm_lock().try_lock().ok().map(|mut sm| {
            sm.process_key_ex(
                wparam as u32,
                kb.vk_code,
                kb.scan_code,
                kb.flags,
                kb.time,
                ctrl_down,
                shift_down,
                alt_tab_on,
                win_key_on,
                rf_bridge_on,
                is_foreground_elevated_for_bridge,
            )
        });
        // Release sm_lock BEFORE calling SendInput or channel try_send.
        if let Some(dec) = dec {
            if dec.mask_alt || dec.action == Some(HookAction::OpenPalette) {
                // Inject unassigned VK 0xE8 (LLKHF_INJECTED) BEFORE passing Win/Alt keyup so
                // Explorer does not pop the legacy Start Menu and the active app does not light
                // up its menu bar.
                mask_stock_start_menu();
            }
            if let Some(act) = dec.action
                && let Some(tx) = ACTION_TX.get()
            {
                let _ = tx.try_send(WorkerCmd::Action(act));
            }
            if dec.swallow {
                return 1;
            }
        }
    }
    unsafe { CallNextHookEx(0, n_code, wparam, lparam) }
}

fn mask_stock_start_menu() {
    let inputs = [
        WinInput {
            r#type: INPUT_KEYBOARD,
            u: InputUnion {
                ki: KeybdInput {
                    w_vk: VK_MENU_MASK,
                    w_scan: 0,
                    dw_flags: 0,
                    time: 0,
                    dw_extra_info: 0,
                },
            },
        },
        WinInput {
            r#type: INPUT_KEYBOARD,
            u: InputUnion {
                ki: KeybdInput {
                    w_vk: VK_MENU_MASK,
                    w_scan: 0,
                    dw_flags: KEYEVENTF_KEYUP,
                    time: 0,
                    dw_extra_info: 0,
                },
            },
        },
    ];
    unsafe {
        let _ = SendInput(
            inputs.len() as u32,
            inputs.as_ptr(),
            size_of::<WinInput>() as i32,
        );
    }
}

/// Shared controller managing the opt-in `WH_KEYBOARD_LL` hook lifecycle inside `rustwind`.
///
/// Both background threads (`rustwind-kbd-worker` and `rustwind-kbd-supervisor`) block cleanly
/// on `mpsc::Receiver::recv()` and `Condvar::wait()` — **zero periodic wakeups when idle**.
pub struct KbdHookController {
    stop_flag: Arc<AtomicBool>,
    stock_mode: AtomicBool,
    state: Mutex<KbdSupervisorState>,
    cv: Condvar,
    worker_tx: SyncSender<WorkerCmd>,
}

/// Wakes any active `KbdHookController` supervisor and worker threads immediately on daemon shutdown.
pub fn notify_shutdown() {
    if let Some(slot) = ACTIVE_CTRL.get()
        && let Ok(guard) = slot.lock()
        && let Some(ctrl) = guard.as_ref().and_then(Weak::upgrade)
    {
        ctrl.shutdown();
    }
    detach_ll_hook_pump();
}

impl KbdHookController {
    pub fn spawn(stop_flag: Arc<AtomicBool>) -> Arc<Self> {
        let (tx, rx) = sync_channel::<WorkerCmd>(64);
        let worker_tx = tx.clone();
        let _ = ACTION_TX.set(tx);

        // Dedicated action worker thread — blocks on `rx.recv()` (0 idle wakeups/sec).
        // Spawns palette off the hook callback with 180 ms debounce, and forwards High-IL
        // RustyFiles switcher bridge events immediately with ZERO debounce (coalescing any
        // already-queued bridge events into one ordered pipe write).
        let worker_stop = Arc::clone(&stop_flag);
        let _ = thread::Builder::new()
            .name("rustwind-kbd-worker".into())
            .spawn(move || {
                let mut last_palette_fire: Option<Instant> = None;
                let mut pending_cmd: Option<WorkerCmd> = None;
                loop {
                    let cmd = match pending_cmd.take() {
                        Some(c) => c,
                        None => match rx.recv() {
                            Ok(c) => c,
                            Err(_) => break,
                        },
                    };
                    if worker_stop.load(Ordering::Acquire) {
                        break;
                    }
                    let act = match cmd {
                        WorkerCmd::Action(a) => a,
                        WorkerCmd::Shutdown => break,
                    };
                    if let HookAction::Bridge(first_ev) = act {
                        let sender_pid = std::process::id();
                        let mut payload = first_ev.wire_line(sender_pid);
                        while let Ok(next) = rx.try_recv() {
                            match next {
                                WorkerCmd::Action(HookAction::Bridge(ev)) => {
                                    payload.push_str(&ev.wire_line(sender_pid));
                                }
                                other => {
                                    pending_cmd = Some(other);
                                    break;
                                }
                            }
                        }
                        if !send_rf_bridge_payload(&payload) {
                            // Dock pipe disappeared or timed out mid-chord: fail open immediately.
                            if let Ok(mut sm) = sm_lock().lock() {
                                let _ = sm.cancel_bridge_session();
                            }
                            RF_BRIDGE_ENABLED.store(false, Ordering::Release);
                        }
                        continue;
                    }
                    let now = Instant::now();
                    if last_palette_fire.is_some_and(|prev| {
                        now.duration_since(prev) < Duration::from_millis(180)
                    }) {
                        continue;
                    }
                    last_palette_fire = Some(now);
                    let exe = sibling_exe("rustwin-palette.exe");
                    if !exe.is_file() {
                        continue;
                    }
                    match act {
                        HookAction::OpenWindowSwitcher => {
                            let _ = rustwin_vram::nt_basis::spawn_medium_integrity(
                                &exe,
                                &["--windows"],
                                false,
                            );
                        }
                        HookAction::OpenPalette => {
                            let _ = rustwin_vram::nt_basis::spawn_medium_integrity(
                                &exe,
                                &[],
                                false,
                            );
                        }
                        HookAction::Bridge(_) => unreachable!(),
                    }
                }
            });

        let ctrl = Arc::new(Self {
            stop_flag,
            stock_mode: AtomicBool::new(false),
            state: Mutex::new(KbdSupervisorState::default()),
            cv: Condvar::new(),
            worker_tx,
        });
        if let Ok(mut slot) = ACTIVE_CTRL.get_or_init(|| Mutex::new(None)).lock() {
            *slot = Some(Arc::downgrade(&ctrl));
        }

        let sup_ctrl = Arc::clone(&ctrl);
        let _ = thread::Builder::new()
            .name("rustwind-kbd-supervisor".into())
            .spawn(move || {
                let mut seen_gen = 0u64;
                loop {
                    let (want_hook, should_stop) = {
                        let Ok(mut st) = sup_ctrl.state.lock() else {
                            break;
                        };
                        loop {
                            let stop_now =
                                st.shutdown || sup_ctrl.stop_flag.load(Ordering::Acquire);
                            if stop_now {
                                break (false, true);
                            }
                            if st.generation != seen_gen {
                                seen_gen = st.generation;
                                let want = !st.stock_mode
                                    && (st.alt_tab || st.win_key || st.rf_bridge);
                                break (want, false);
                            }
                            match sup_ctrl.cv.wait(st) {
                                Ok(guard) => st = guard,
                                Err(_) => break (false, true),
                            }
                        }
                    };
                    if should_stop {
                        break;
                    }
                    let is_active = HOOK_ACTIVE.load(Ordering::Acquire);
                    if want_hook && !is_active {
                        spawn_ll_hook_pump();
                    } else if !want_hook && is_active {
                        detach_ll_hook_pump();
                    }
                }
                detach_ll_hook_pump();
            });

        ctrl
    }

    pub fn close_bridge_for_id(&self, bridge_id: u32) -> bool {
        if let Ok(mut sm) = sm_lock().lock() {
            sm.close_bridge_session_if(bridge_id)
        } else {
            false
        }
    }

    #[cfg(test)]
    pub fn sync_config(&self, alt_tab: bool, win_key: bool, is_stock: bool) {
        self.sync_config_with_bridge(alt_tab, win_key, None, is_stock);
    }

    pub fn sync_config_with_bridge(
        &self,
        alt_tab: bool,
        win_key: bool,
        rf_bridge_pipe: Option<String>,
        is_stock: bool,
    ) {
        let rf_bridge = !is_stock && !alt_tab && rf_bridge_pipe.is_some();
        ALT_TAB_ENABLED.store(alt_tab, Ordering::Release);
        WIN_KEY_ENABLED.store(win_key, Ordering::Release);
        RF_BRIDGE_ENABLED.store(rf_bridge, Ordering::Release);
        self.stock_mode.store(is_stock, Ordering::Release);
        let want_hook = !is_stock && (alt_tab || win_key || rf_bridge);

        let mut bridge_turned_off = false;
        let mut should_notify = false;
        if let Ok(mut st) = self.state.lock() {
            bridge_turned_off = st.rf_bridge && !rf_bridge;
            let changed = st.alt_tab != alt_tab
                || st.win_key != win_key
                || st.rf_bridge != rf_bridge
                || st.stock_mode != is_stock;
            st.alt_tab = alt_tab;
            st.win_key = win_key;
            st.rf_bridge = rf_bridge;
            st.stock_mode = is_stock;
            // Only wake the blocking supervisor when config actually changed or hook state diverged.
            if changed || (want_hook != HOOK_ACTIVE.load(Ordering::Acquire)) {
                st.generation = st.generation.wrapping_add(1);
                should_notify = true;
            }
        }

        // Extract any active bridge `Cancel` BEFORE `detach_ll_hook_pump()` / `cv.notify_all()`,
        // because the TIME_CRITICAL hook thread exits and calls `sm.reset()` immediately on WM_QUIT.
        let cancel_ev = if bridge_turned_off {
            sm_lock()
                .lock()
                .ok()
                .and_then(|mut sm| sm.cancel_bridge_session())
        } else {
            None
        };

        if !want_hook {
            detach_ll_hook_pump();
        }
        if should_notify {
            self.cv.notify_all();
        }

        if let Some(ev) = cancel_ev {
            // Close any visible bridged SwitcherView before dropping the target pipe (e.g.
            // stock mode or anti-cheat activated mid-chord while an elevated window has focus).
            let _ = send_rf_bridge_payload(&ev.wire_line(std::process::id()));
        }
        if !rf_bridge && let Ok(mut st) = rf_state_lock().lock() {
            st.target = None;
        }
    }

    /// Cleanly wakes and terminates both blocking background threads and detaches any active hook.
    pub fn shutdown(&self) {
        self.stop_flag.store(true, Ordering::Release);
        RF_BRIDGE_ENABLED.store(false, Ordering::Release);
        if let Ok(mut st) = self.state.lock() {
            st.shutdown = true;
            st.generation = st.generation.wrapping_add(1);
            self.cv.notify_all();
        }
        let _ = self.worker_tx.try_send(WorkerCmd::Shutdown);
        detach_ll_hook_pump();
    }

    pub fn status_json(&self) -> String {
        format!(
            "{{\"ok\":true,\"hook_active\":{},\"intercept_alt_tab\":{},\"intercept_win_key\":{},\"rf_elevated_bridge\":{},\"stock_mode\":{}}}",
            HOOK_ACTIVE.load(Ordering::Acquire),
            ALT_TAB_ENABLED.load(Ordering::Acquire),
            WIN_KEY_ENABLED.load(Ordering::Acquire),
            RF_BRIDGE_ENABLED.load(Ordering::Acquire),
            self.stock_mode.load(Ordering::Acquire),
        )
    }
}

impl Drop for KbdHookController {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn spawn_ll_hook_pump() {
    if HOOK_ACTIVE
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    let (ready_tx, ready_rx) = sync_channel::<u32>(1);
    let spawned = thread::Builder::new()
        .name("rustwind-kbd-llhook".into())
        .spawn(move || unsafe {
            const THREAD_PRIORITY_TIME_CRITICAL: i32 = 15;
            let _ = SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_TIME_CRITICAL);
            let tid = GetCurrentThreadId();
            if let Ok(mut sm) = sm_lock().lock() {
                sm.reset();
                sm.sync_mods_from_async(
                    (GetAsyncKeyState(VK_LCONTROL as i32) as u16 & 0x8000) != 0,
                    (GetAsyncKeyState(VK_RCONTROL as i32) as u16 & 0x8000) != 0,
                    (GetAsyncKeyState(VK_LSHIFT as i32) as u16 & 0x8000) != 0,
                    (GetAsyncKeyState(VK_RSHIFT as i32) as u16 & 0x8000) != 0,
                );
            }
            // Force Windows message queue creation BEFORE SetWindowsHookExW and BEFORE publishing tid,
            // guaranteeing PostThreadMessageW(tid, WM_QUIT, ...) can never race and fail with ERROR_INVALID_THREAD_ID.
            let mut msg: HookMsg = zeroed();
            let _ = PeekMessageW(&mut msg, 0, 0, 0, PM_NOREMOVE);
            let hhook = SetWindowsHookExW(WH_KEYBOARD_LL, ll_kbd_proc, 0, 0);
            if hhook == 0 {
                let _ = ready_tx.send(0);
                HOOK_THREAD_ID.store(0, Ordering::Release);
                HOOK_ACTIVE.store(false, Ordering::Release);
                return;
            }
            HOOK_THREAD_ID.store(tid, Ordering::Release);
            let _ = ready_tx.send(tid);
            while GetMessageW(&mut msg, 0, 0, 0) > 0 {
                let _ = TranslateMessage(&msg);
                let _ = DispatchMessageW(&msg);
            }
            let _ = UnhookWindowsHookEx(hhook);
            if let Ok(mut sm) = sm_lock().lock() {
                sm.reset();
                sm.sync_mods_from_async(
                    (GetAsyncKeyState(VK_LCONTROL as i32) as u16 & 0x8000) != 0,
                    (GetAsyncKeyState(VK_RCONTROL as i32) as u16 & 0x8000) != 0,
                    (GetAsyncKeyState(VK_LSHIFT as i32) as u16 & 0x8000) != 0,
                    (GetAsyncKeyState(VK_RSHIFT as i32) as u16 & 0x8000) != 0,
                );
            }
            HOOK_THREAD_ID.store(0, Ordering::Release);
            HOOK_ACTIVE.store(false, Ordering::Release);
        });
    match spawned {
        Ok(_) => {
            let _ = ready_rx.recv_timeout(Duration::from_secs(2));
        }
        Err(_) => {
            HOOK_ACTIVE.store(false, Ordering::Release);
        }
    }
}

pub fn detach_ll_hook_pump() {
    let tid = HOOK_THREAD_ID.load(Ordering::Acquire);
    if tid != 0 {
        unsafe {
            let _ = PostThreadMessageW(tid, WM_QUIT, 0, 0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn win64_kbd_hook_structs_match_sdk() {
        assert_eq!(size_of::<KbdLlHookStruct>(), 24);
        assert_eq!(size_of::<WinInput>(), 40);
    }

    #[test]
    fn solo_win_tap_opens_palette_while_win_combos_pass_untouched() {
        let mut sm = KbdStateMachine::default();
        // Solo Win down -> up triggers palette
        assert_eq!(
            sm.process_key(WM_KEYDOWN, VK_LWIN, 0, 100, false, false, true),
            HookDecision { swallow: false, action: None, mask_alt: false }
        );
        assert_eq!(
            sm.process_key(WM_KEYUP, VK_LWIN, 0, 180, false, false, true),
            HookDecision { swallow: false, action: Some(HookAction::OpenPalette), mask_alt: false }
        );

        // Win + E (with Win auto-repeat!) must NOT trigger palette
        assert_eq!(
            sm.process_key(WM_KEYDOWN, VK_LWIN, 0, 200, false, false, true).action,
            None
        );
        assert_eq!(
            sm.process_key(WM_KEYDOWN, b'E' as u32, 0, 250, false, false, true).action,
            None
        );
        // Key repeat of Win while E already pressed must not clear dirty flag
        assert_eq!(
            sm.process_key(WM_KEYDOWN, VK_LWIN, 0, 500, false, false, true).action,
            None
        );
        assert_eq!(
            sm.process_key(WM_KEYUP, b'E' as u32, 0, 520, false, false, true).action,
            None
        );
        assert_eq!(
            sm.process_key(WM_KEYUP, VK_LWIN, 0, 560, false, false, true).action,
            None
        );
    }

    #[test]
    fn a_stale_win_hold_is_rearmed_after_a_lock() {
        let mut sm = KbdStateMachine::default();
        // Win+L locks screen: Win-down + L-down arrive, Win-up is swallowed by secure desktop.
        sm.process_key(WM_KEYDOWN, VK_LWIN, 0, 1_000, false, false, true);
        sm.process_key(WM_KEYDOWN, b'L' as u32, 0, 1_050, false, false, true);
        // After unlock (>1500 ms later), Alt+Tab must work immediately even before Win is tapped again!
        assert_eq!(
            sm.process_key(WM_SYSKEYDOWN, VK_TAB, LLKHF_ALTDOWN, 4_500, false, true, true),
            HookDecision { swallow: true, action: Some(HookAction::OpenWindowSwitcher), mask_alt: false }
        );
        sm.process_key(WM_SYSKEYUP, VK_TAB, LLKHF_ALTDOWN, 4_550, false, true, true);
        // And the very first solo Win tap must re-arm and open Palette!
        assert_eq!(
            sm.process_key(WM_KEYDOWN, VK_LWIN, 0, 5_000, false, false, true).action,
            None
        );
        assert_eq!(
            sm.process_key(WM_KEYUP, VK_LWIN, 0, 5_090, false, false, true).action,
            Some(HookAction::OpenPalette)
        );
    }

    #[test]
    fn alt_tab_intercepts_cleanly_swallows_matching_keyup_and_skips_injected() {
        let mut sm = KbdStateMachine::default();
        // Disabled -> pass through
        assert_eq!(
            sm.process_key(WM_SYSKEYDOWN, VK_TAB, LLKHF_ALTDOWN, 100, false, false, false),
            HookDecision { swallow: false, action: None, mask_alt: false }
        );
        // Injected -> pass through even when enabled
        assert_eq!(
            sm.process_key(WM_SYSKEYDOWN, VK_TAB, LLKHF_ALTDOWN | LLKHF_INJECTED, 110, false, true, true),
            HookDecision { swallow: false, action: None, mask_alt: false }
        );
        // Ctrl+Alt+Tab -> pass through
        assert_eq!(
            sm.process_key(WM_SYSKEYDOWN, VK_TAB, LLKHF_ALTDOWN, 120, true, true, true),
            HookDecision { swallow: false, action: None, mask_alt: false }
        );
        // Enabled Alt+Tab -> opens switcher & swallows down + matching up
        assert_eq!(
            sm.process_key(WM_SYSKEYDOWN, VK_TAB, LLKHF_ALTDOWN, 130, false, true, false),
            HookDecision { swallow: true, action: Some(HookAction::OpenWindowSwitcher), mask_alt: false }
        );
        assert_eq!(
            sm.process_key(WM_SYSKEYUP, VK_TAB, LLKHF_ALTDOWN, 180, false, true, false),
            HookDecision { swallow: true, action: None, mask_alt: false }
        );
        // Subsequent plain Tab -> untouched
        assert_eq!(
            sm.process_key(WM_KEYDOWN, VK_TAB, 0, 200, false, true, false),
            HookDecision { swallow: false, action: None, mask_alt: false }
        );
    }

    #[test]
    fn elevated_bridge_only_engages_for_elevated_fg_and_tracks_full_chord() {
        let mut sm = KbdStateMachine::default();
        let mut fg_probes = 0u32;

        // Ordinary typing never even invokes `fg_elevated`!
        let d = sm.process_key_ex(WM_KEYDOWN, b'A' as u32, 0x1E, 0, 10, false, false, false, false, true, || {
            fg_probes += 1;
            true
        });
        assert_eq!(d, HookDecision { swallow: false, action: None, mask_alt: false });
        assert_eq!(fg_probes, 0);

        // Medium-IL foreground Alt+Tab -> passes straight through to RustyFiles's own hook
        let d = sm.process_key_ex(WM_SYSKEYDOWN, VK_TAB, 0x0F, LLKHF_ALTDOWN, 20, false, false, false, false, true, || {
            fg_probes += 1;
            false
        });
        assert_eq!(d, HookDecision { swallow: false, action: None, mask_alt: false });
        assert_eq!(fg_probes, 1);

        // High-IL foreground Alt+Tab -> opens bridge (id=1, ev_seq=0), swallows Tab down + up
        let d = sm.process_key_ex(WM_SYSKEYDOWN, VK_TAB, 0x0F, LLKHF_ALTDOWN, 30, false, false, false, false, true, || true);
        assert_eq!(
            d,
            HookDecision {
                swallow: true,
                action: Some(HookAction::Bridge(BridgeEvent {
                    bridge_id: 1,
                    ev_seq: 0,
                    verb: BridgeVerb::Open { this_app: false, backwards: false },
                })),
                mask_alt: false,
            }
        );
        assert_eq!(
            sm.process_key_ex(WM_SYSKEYUP, VK_TAB, 0x0F, LLKHF_ALTDOWN, 40, false, false, false, false, true, || false),
            HookDecision { swallow: true, action: None, mask_alt: false }
        );

        // While bridge is active, even if foreground becomes Medium-IL SwitcherView, Tab steps & Shift+Tab steps back!
        assert_eq!(
            sm.process_key_ex(WM_SYSKEYDOWN, VK_TAB, 0x0F, LLKHF_ALTDOWN, 500, false, false, false, false, true, || false),
            HookDecision {
                swallow: true,
                action: Some(HookAction::Bridge(BridgeEvent {
                    bridge_id: 1,
                    ev_seq: 1,
                    verb: BridgeVerb::Step { backwards: false },
                })),
                mask_alt: false,
            }
        );
        assert_eq!(
            sm.process_key_ex(WM_SYSKEYUP, VK_TAB, 0x0F, LLKHF_ALTDOWN, 520, false, false, false, false, true, || false),
            HookDecision { swallow: true, action: None, mask_alt: false }
        );
        assert_eq!(
            sm.process_key_ex(WM_SYSKEYDOWN, VK_TAB, 0x0F, LLKHF_ALTDOWN, 600, false, true, false, false, true, || false),
            HookDecision {
                swallow: true,
                action: Some(HookAction::Bridge(BridgeEvent {
                    bridge_id: 1,
                    ev_seq: 2,
                    verb: BridgeVerb::Step { backwards: true },
                })),
                mask_alt: false,
            }
        );
        assert_eq!(
            sm.process_key_ex(WM_SYSKEYUP, VK_TAB, 0x0F, LLKHF_ALTDOWN, 620, false, true, false, false, true, || false),
            HookDecision { swallow: true, action: None, mask_alt: false }
        );

        // Releasing Alt chooses, sends mask_alt=true, and NEVER swallows Alt-up
        assert_eq!(
            sm.process_key_ex(WM_KEYUP, VK_LMENU, 0x38, 0, 700, false, false, false, false, true, || false),
            HookDecision {
                swallow: false,
                action: Some(HookAction::Bridge(BridgeEvent {
                    bridge_id: 1,
                    ev_seq: 3,
                    verb: BridgeVerb::Choose,
                })),
                mask_alt: true,
            }
        );
    }

    #[test]
    fn elevated_bridge_self_heals_if_alt_up_was_lost_on_secure_desktop() {
        let mut sm = KbdStateMachine::default();
        // Open bridge on elevated window; UAC / Win+L drops BOTH Tab-up and Alt-up!
        let _ = sm.process_key_ex(WM_SYSKEYDOWN, VK_TAB, 0x0F, LLKHF_ALTDOWN, 10, false, false, false, false, true, || true);
        // Next plain Tab DOWN without LLKHF_ALTDOWN cancels bridge & passes through.
        assert_eq!(
            sm.process_key_ex(WM_KEYDOWN, VK_TAB, 0x0F, 0, 1000, false, false, false, false, true, || false),
            HookDecision {
                swallow: false,
                action: Some(HookAction::Bridge(BridgeEvent {
                    bridge_id: 1,
                    ev_seq: 1,
                    verb: BridgeVerb::Cancel,
                })),
                mask_alt: false,
            }
        );
        // CRITICAL P0-1 check: matching Tab UP must NOT be swallowed (no stuck Tab key!).
        assert_eq!(
            sm.process_key_ex(WM_KEYUP, VK_TAB, 0x0F, 0, 1030, false, false, false, false, true, || false),
            HookDecision { swallow: false, action: None, mask_alt: false }
        );
        // Next plain Enter passes completely untouched
        assert_eq!(
            sm.process_key_ex(WM_KEYDOWN, VK_RETURN, 0x1C, 0, 1050, false, false, false, false, true, || false),
            HookDecision { swallow: false, action: None, mask_alt: false }
        );
    }

    #[test]
    fn elevated_bridge_local_close_and_cancel_preserve_alt_mask_and_unlock_shortcuts() {
        let mut sm = KbdStateMachine::default();
        // Open bridge id=1 while holding Alt
        let _ = sm.process_key_ex(WM_SYSKEYDOWN, VK_TAB, 0x0F, LLKHF_ALTDOWN, 10, false, false, false, false, true, || true);
        let _ = sm.process_key_ex(WM_SYSKEYUP, VK_TAB, 0x0F, LLKHF_ALTDOWN, 20, false, false, false, false, true, || true);
        // Mouse click closes SwitcherView locally while Alt is STILL held -> rustwind receives bridge_close(1)
        assert!(!sm.close_bridge_session_if(99), "wrong bridge_id must not close active session");
        assert!(sm.close_bridge_session_if(1), "matching bridge_id closes active session");
        // While Alt is still held, Alt+Left must now pass straight to the active browser/app!
        assert_eq!(
            sm.process_key_ex(WM_SYSKEYDOWN, VK_LEFT, 0x4B, LLKHF_ALTDOWN, 100, false, false, false, false, true, || false),
            HookDecision { swallow: false, action: None, mask_alt: false }
        );
        // And releasing Alt STILL injects VK_E8 mask because Tab was swallowed under this Alt hold!
        assert_eq!(
            sm.process_key_ex(WM_KEYUP, VK_LMENU, 0x38, 0, 200, false, false, false, false, true, || false),
            HookDecision { swallow: false, action: None, mask_alt: true }
        );
    }

    #[test]
    fn hook_stream_tracks_altgr_ctrl_and_shift_against_async_key_state_race() {
        let mut sm = KbdStateMachine::default();
        // Fast AltGr (Windows sends hardware VK_LCONTROL down then VK_RMENU down) + key above Tab:
        // even if GetAsyncKeyState already sees Ctrl=false due to callback latency, tracked lctrl blocks bridge!
        let _ = sm.process_key_ex(WM_KEYDOWN, VK_LCONTROL, 0x1D, 0, 100, true, false, false, false, true, || true);
        let _ = sm.process_key_ex(WM_SYSKEYDOWN, VK_RMENU, 0x38, LLKHF_ALTDOWN, 101, true, false, false, false, true, || true);
        assert_eq!(
            sm.process_key_ex(WM_SYSKEYDOWN, 0xC0, SCAN_ABOVE_TAB, LLKHF_ALTDOWN, 110, false, false, false, false, true, || true),
            HookDecision { swallow: false, action: None, mask_alt: false }
        );
        // Release AltGr cleanly
        let _ = sm.process_key_ex(WM_KEYUP, VK_LCONTROL, 0x1D, 0, 130, false, false, false, false, true, || true);
        let _ = sm.process_key_ex(WM_KEYUP, VK_RMENU, 0x38, 0, 131, false, false, false, false, true, || true);

        // Fast Alt+Shift+Tab where GetAsyncKeyState already sees Shift=false -> tracked lshift ensures backwards=true!
        let _ = sm.process_key_ex(WM_KEYDOWN, VK_LSHIFT, 0x2A, 0, 200, false, true, false, false, true, || true);
        assert_eq!(
            sm.process_key_ex(WM_SYSKEYDOWN, VK_TAB, 0x0F, LLKHF_ALTDOWN, 210, false, false, false, false, true, || true),
            HookDecision {
                swallow: true,
                action: Some(HookAction::Bridge(BridgeEvent {
                    bridge_id: 1,
                    ev_seq: 0,
                    verb: BridgeVerb::Open { this_app: false, backwards: true },
                })),
                mask_alt: false,
            }
        );
    }

    #[test]
    fn rf_dock_pipe_matcher_respects_user_and_session_scope() {
        assert!(matches_rf_dock_pipe("rustyfiles-dock-Administrator", "Administrator", 1));
        assert!(matches_rf_dock_pipe("rustyfiles-dock-Administrator-3dc7defc", "Administrator", 1));
        assert!(!matches_rf_dock_pipe("rustyfiles-dock-Administrator-3dc7defc-s2", "Administrator", 1));
        assert!(matches_rf_dock_pipe("rustyfiles-dock-Administrator-3dc7defc-s2", "Administrator", 2));
        assert!(matches_rf_dock_pipe("rustyfiles-dock-Administrator-s2", "Administrator", 2));
        assert!(!matches_rf_dock_pipe("rustyfiles-dock-Administrator-3dc7defc", "Administrator", 2));
        assert!(!matches_rf_dock_pipe("rustyfiles-dock-Administrator2-3dc7defc", "Administrator", 1));
        assert!(!matches_rf_dock_pipe("rustyfiles-Administrator-3dc7defc", "Administrator", 1));
        // Strict 8-hex hash enforcement blocks arbitrary squatter suffixes!
        assert!(!matches_rf_dock_pipe("rustyfiles-dock-Administrator-evil", "Administrator", 1));
        assert!(!matches_rf_dock_pipe("rustyfiles-dock-Administrator-3dc7defg", "Administrator", 1));
        assert!(!matches_rf_dock_pipe("rustyfiles-dock-Administrator-3dc7defc-extra", "Administrator", 1));
    }

    #[test]
    fn blocking_kbd_controller_shuts_down_immediately_without_polling() {
        let stop = Arc::new(AtomicBool::new(false));
        let ctrl = KbdHookController::spawn(Arc::clone(&stop));
        ctrl.sync_config(false, false, false);
        assert!(ctrl.status_json().contains("\"hook_active\":false"));
        let t0 = Instant::now();
        ctrl.shutdown();
        assert!(t0.elapsed() < Duration::from_millis(200));
        assert!(stop.load(Ordering::Acquire));
    }
}
