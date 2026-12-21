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

use std::mem::{size_of, zeroed};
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
const VK_CONTROL: i32 = 0x11;
const VK_LWIN: u32 = 0x5B;
const VK_RWIN: u32 = 0x5C;
const VK_MENU_MASK: u16 = 0xE8; // Microsoft unassigned VK used to mask stock Start Menu cleanly

const LLKHF_INJECTED: u32 = 0x0000_0010;
const LLKHF_ALTDOWN: u32 = 0x0000_0020;

const INPUT_KEYBOARD: u32 = 1;
const KEYEVENTF_KEYUP: u32 = 0x0002;
const PM_NOREMOVE: u32 = 0x0000;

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
    fn GetCurrentThreadId() -> u32;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookAction {
    OpenWindowSwitcher,
    OpenPalette,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HookDecision {
    pub swallow: bool,
    pub action: Option<HookAction>,
}

/// Pure, deterministic state machine for `Alt+Tab` & solo-`Win` detection (unit-tested in isolation).
#[derive(Default)]
pub struct KbdStateMachine {
    win_held: bool,
    win_dirty: bool,
    win_down_ms: u32,
    swallowed_tab_down: bool,
}

impl KbdStateMachine {
    pub fn reset(&mut self) {
        self.win_held = false;
        self.win_dirty = false;
        self.win_down_ms = 0;
        self.swallowed_tab_down = false;
    }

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
            };
        }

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
                    };
                }
                return HookDecision {
                    swallow: false,
                    action: None,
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

        // 2. Opt-in Alt+Tab interception -> opens instant DWM Window Switcher (`rustwin-palette --windows`)
        if vk == VK_TAB {
            if is_down && alt_tab_enabled && alt_down && !ctrl_down && !self.win_held {
                self.swallowed_tab_down = true;
                return HookDecision {
                    swallow: true,
                    action: Some(HookAction::OpenWindowSwitcher),
                };
            }
            if is_up && self.swallowed_tab_down {
                self.swallowed_tab_down = false;
                return HookDecision {
                    swallow: true,
                    action: None,
                };
            }
        }

        HookDecision {
            swallow: false,
            action: None,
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
    stock_mode: bool,
    shutdown: bool,
    generation: u64,
}

static ALT_TAB_ENABLED: AtomicBool = AtomicBool::new(false);
static WIN_KEY_ENABLED: AtomicBool = AtomicBool::new(false);
static HOOK_ACTIVE: AtomicBool = AtomicBool::new(false);
static HOOK_THREAD_ID: AtomicU32 = AtomicU32::new(0);
static ACTION_TX: OnceLock<SyncSender<WorkerCmd>> = OnceLock::new();
static KBD_SM: OnceLock<Mutex<KbdStateMachine>> = OnceLock::new();
static ACTIVE_CTRL: OnceLock<Mutex<Option<Weak<KbdHookController>>>> = OnceLock::new();

fn sm_lock() -> &'static Mutex<KbdStateMachine> {
    KBD_SM.get_or_init(|| Mutex::new(KbdStateMachine::default()))
}

unsafe extern "system" fn ll_kbd_proc(n_code: i32, wparam: usize, lparam: isize) -> isize {
    if n_code >= 0 && lparam != 0 {
        let kb = unsafe { &*(lparam as *const KbdLlHookStruct) };
        let ctrl_down = unsafe { (GetAsyncKeyState(VK_CONTROL) as u16 & 0x8000) != 0 };
        let alt_tab_on = ALT_TAB_ENABLED.load(Ordering::Relaxed);
        let win_key_on = WIN_KEY_ENABLED.load(Ordering::Relaxed);
        let dec = sm_lock().try_lock().ok().map(|mut sm| {
            sm.process_key(
                wparam as u32,
                kb.vk_code,
                kb.flags,
                kb.time,
                ctrl_down,
                alt_tab_on,
                win_key_on,
            )
        });
        // Release sm_lock BEFORE calling SendInput or channel try_send.
        if let Some(dec) = dec {
            if let Some(act) = dec.action {
                if act == HookAction::OpenPalette {
                    // Inject unassigned VK 0xE8 (LLKHF_INJECTED) BEFORE passing Win keyup
                    // so Stage-A explorer.exe does not also pop the legacy Start Menu.
                    mask_stock_start_menu();
                }
                if let Some(tx) = ACTION_TX.get() {
                    let _ = tx.try_send(WorkerCmd::Action(act));
                }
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
        let (tx, rx) = sync_channel::<WorkerCmd>(16);
        let worker_tx = tx.clone();
        let _ = ACTION_TX.set(tx);

        // Dedicated action worker thread — blocks on `rx.recv()` (0 idle wakeups/sec) and spawns
        // palette off the hook callback with 180 ms debounce.
        let worker_stop = Arc::clone(&stop_flag);
        let _ = thread::Builder::new()
            .name("rustwind-kbd-worker".into())
            .spawn(move || {
                let mut last_fire: Option<Instant> = None;
                while let Ok(cmd) = rx.recv() {
                    if worker_stop.load(Ordering::Acquire) {
                        break;
                    }
                    let act = match cmd {
                        WorkerCmd::Action(a) => a,
                        WorkerCmd::Shutdown => break,
                    };
                    let now = Instant::now();
                    if last_fire.is_some_and(|prev| {
                        now.duration_since(prev) < Duration::from_millis(180)
                    }) {
                        continue;
                    }
                    last_fire = Some(now);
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
                                let want = !st.stock_mode && (st.alt_tab || st.win_key);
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

    pub fn sync_config(&self, alt_tab: bool, win_key: bool, is_stock: bool) {
        ALT_TAB_ENABLED.store(alt_tab, Ordering::Release);
        WIN_KEY_ENABLED.store(win_key, Ordering::Release);
        self.stock_mode.store(is_stock, Ordering::Release);
        let want_hook = !is_stock && (alt_tab || win_key);
        if !want_hook {
            detach_ll_hook_pump();
        }
        if let Ok(mut st) = self.state.lock() {
            let changed =
                st.alt_tab != alt_tab || st.win_key != win_key || st.stock_mode != is_stock;
            st.alt_tab = alt_tab;
            st.win_key = win_key;
            st.stock_mode = is_stock;
            // Only wake the blocking supervisor when config actually changed or hook state diverged.
            if changed || (want_hook != HOOK_ACTIVE.load(Ordering::Acquire)) {
                st.generation = st.generation.wrapping_add(1);
                self.cv.notify_all();
            }
        }
    }

    /// Cleanly wakes and terminates both blocking background threads and detaches any active hook.
    pub fn shutdown(&self) {
        self.stop_flag.store(true, Ordering::Release);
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
            "{{\"ok\":true,\"hook_active\":{},\"intercept_alt_tab\":{},\"intercept_win_key\":{},\"stock_mode\":{}}}",
            HOOK_ACTIVE.load(Ordering::Acquire),
            ALT_TAB_ENABLED.load(Ordering::Acquire),
            WIN_KEY_ENABLED.load(Ordering::Acquire),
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
            let tid = GetCurrentThreadId();
            if let Ok(mut sm) = sm_lock().lock() {
                sm.reset();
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
            HookDecision { swallow: false, action: None }
        );
        assert_eq!(
            sm.process_key(WM_KEYUP, VK_LWIN, 0, 180, false, false, true),
            HookDecision { swallow: false, action: Some(HookAction::OpenPalette) }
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
            HookDecision { swallow: true, action: Some(HookAction::OpenWindowSwitcher) }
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
            HookDecision { swallow: false, action: None }
        );
        // Injected -> pass through even when enabled
        assert_eq!(
            sm.process_key(WM_SYSKEYDOWN, VK_TAB, LLKHF_ALTDOWN | LLKHF_INJECTED, 110, false, true, true),
            HookDecision { swallow: false, action: None }
        );
        // Ctrl+Alt+Tab -> pass through
        assert_eq!(
            sm.process_key(WM_SYSKEYDOWN, VK_TAB, LLKHF_ALTDOWN, 120, true, true, true),
            HookDecision { swallow: false, action: None }
        );
        // Enabled Alt+Tab -> opens switcher & swallows down + matching up
        assert_eq!(
            sm.process_key(WM_SYSKEYDOWN, VK_TAB, LLKHF_ALTDOWN, 130, false, true, false),
            HookDecision { swallow: true, action: Some(HookAction::OpenWindowSwitcher) }
        );
        assert_eq!(
            sm.process_key(WM_SYSKEYUP, VK_TAB, LLKHF_ALTDOWN, 180, false, true, false),
            HookDecision { swallow: true, action: None }
        );
        // Subsequent plain Tab -> untouched
        assert_eq!(
            sm.process_key(WM_KEYDOWN, VK_TAB, 0, 200, false, true, false),
            HookDecision { swallow: false, action: None }
        );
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
