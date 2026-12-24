//! Native Windows System Tray Icon (`Shell_NotifyIconW`) & Power-Resume Handler for `rustwind`.
//!
//! Ensures Stage A users always have a visible, reliable entry point in the Windows taskbar tray:
//! - Left-click / double-click opens `rustwin-hub.exe` (Medium-IL).
//! - Right-click opens a native Win32 popup menu (RU/EN): Mouse-Only Emergency Rescue (Doctor,
//!   RAM Rescue, Restart PC), Command Palette, Hub, Audio Mixer, Settings & Hotkeys, and OS Modes
//!   (`Workstation` / `Compute` / `Gaming` / `Stock`). Clean daemon stop stays in Task Manager / `daemon.stop`.
//! - Auto-restores itself on Explorer restart (`TaskbarCreated` registered message).
//! - Handles `WM_POWERBROADCAST` (`PBT_APMRESUMEAUTOMATIC`) to notify `rustwin-bar` / re-apply comfort
//!   gamma ramps after Modern Standby / Sleep wakeups.

use std::ffi::{OsStr, c_void};
use std::fs;
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::ptr::{null, null_mut};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU32, Ordering};
use std::thread::JoinHandle;
use std::time::SystemTime;

const WM_NULL: u32 = 0x0000;
const WM_DESTROY: u32 = 0x0002;
const WM_CLOSE: u32 = 0x0010;
const WM_COMMAND: u32 = 0x0111;
const WM_TIMER: u32 = 0x0113;
const WM_POWERBROADCAST: u32 = 0x0218;
const TIMER_TRAY_RETRY: usize = 1;
const MAX_TRAY_RETRIES: u32 = 15;
const WM_APP_TRAY: u32 = 0x8000 + 42;
const WM_LBUTTONUP: isize = 0x0202;
#[cfg(test)]
const WM_LBUTTONDBLCLK: isize = 0x0203;
const WM_RBUTTONUP: isize = 0x0205;
const WM_CONTEXTMENU: isize = 0x007B;
const PBT_APMRESUMEAUTOMATIC: usize = 0x0012;
const PBT_APMRESUMESUSPEND: usize = 0x0007;

const NIM_ADD: u32 = 0x0000_0000;
const NIM_DELETE: u32 = 0x0000_0002;
const NIF_MESSAGE: u32 = 0x0000_0001;
const NIF_ICON: u32 = 0x0000_0002;
const NIF_TIP: u32 = 0x0000_0004;

const IMAGE_ICON: u32 = 1;
const LR_LOADFROMFILE: u32 = 0x0010;
const LR_DEFAULTSIZE: u32 = 0x0040;
const IDI_APPLICATION: usize = 32512;
const SM_CXSMICON: i32 = 49;
const SM_CYSMICON: i32 = 50;

const MF_STRING: u32 = 0x0000_0000;
const MF_CHECKED: u32 = 0x0000_0008;
const MF_SEPARATOR: u32 = 0x0000_0800;
const TPM_RIGHTBUTTON: u32 = 0x0002;
const TPM_BOTTOMALIGN: u32 = 0x0020;

const CMD_OPEN_PALETTE: usize = 1000;
const CMD_OPEN_HUB: usize = 1001;
const CMD_OPEN_AUDIO: usize = 1002;
const CMD_OPEN_SETTINGS: usize = 1003;
const CMD_OPEN_ABOUT: usize = 1004;
const CMD_OPEN_QS: usize = 1005;
const CMD_OPEN_CLIP: usize = 1006;
const CMD_OPEN_PAD: usize = 1007;
const CMD_TOGGLE_NIGHT: usize = 1008;
const CMD_TOGGLE_MIC: usize = 1009;
const CMD_MODE_WORKSTATION: usize = 1010;
const CMD_MODE_COMPUTE: usize = 1011;
const CMD_MODE_GAMING: usize = 1012;
const CMD_MODE_STOCK: usize = 1013;
const CMD_TOGGLE_AUDIO: usize = 1014;
const CMD_CHECK_UPDATES: usize = 1015;
const CMD_TOGGLE_WIN_THEME: usize = 1016;
const CMD_OPEN_DOCTOR: usize = 1017;
const CMD_RAM_RESCUE: usize = 1018;
const CMD_REBOOT_PC: usize = 1019;

const MB_OK: u32 = 0x0000_0000;
const MB_YESNO: u32 = 0x0000_0004;
const MB_ICONQUESTION: u32 = 0x0000_0020;
const MB_ICONWARNING: u32 = 0x0000_0030;
const MB_DEFBUTTON2: u32 = 0x0000_0100;
const MB_SETFOREGROUND: u32 = 0x0001_0000;
const MB_TOPMOST: u32 = 0x0004_0000;
const IDYES: i32 = 6;

const MSGFLT_ALLOW: u32 = 1;

static ACTIVE_TRAY_HWND: AtomicIsize = AtomicIsize::new(0);
static REBOOT_PROMPT_OPEN: AtomicBool = AtomicBool::new(false);
static WARNING_BOX_OPEN: AtomicBool = AtomicBool::new(false);

#[repr(C)]
#[derive(Clone, Copy, Default)]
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

#[repr(C)]
#[derive(Clone, Copy)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

#[repr(C)]
struct NotifyIconDataW {
    cb_size: u32,
    hwnd: isize,
    u_id: u32,
    u_flags: u32,
    u_callback_message: u32,
    h_icon: isize,
    sz_tip: [u16; 128],
    dw_state: u32,
    dw_state_mask: u32,
    sz_info: [u16; 256],
    u_timeout_or_version: u32,
    sz_info_title: [u16; 64],
    dw_info_flags: u32,
    guid_item: Guid,
    h_balloon_icon: isize,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetModuleHandleW(name: *const u16) -> isize;
}

#[link(name = "user32")]
unsafe extern "system" {
    fn RegisterClassExW(wc: *const WndClassExW) -> u16;
    fn RegisterWindowMessageW(msg: *const u16) -> u32;
    fn CreateWindowExW(
        ex: u32,
        cls: *const u16,
        title: *const u16,
        style: u32,
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        parent: isize,
        menu: isize,
        hinst: isize,
        param: *const c_void,
    ) -> isize;
    fn DefWindowProcW(hwnd: isize, msg: u32, wp: usize, lp: isize) -> isize;
    fn GetMessageW(msg: *mut Msg, hwnd: isize, min: u32, max: u32) -> i32;
    fn TranslateMessage(msg: *const Msg) -> i32;
    fn DispatchMessageW(msg: *const Msg) -> isize;
    fn PostMessageW(hwnd: isize, msg: u32, wp: usize, lp: isize) -> i32;
    fn PostQuitMessage(code: i32);
    fn DestroyWindow(hwnd: isize) -> i32;
    fn LoadImageW(hinst: isize, name: *const u16, ty: u32, cx: i32, cy: i32, fl: u32) -> isize;
    fn LoadIconW(hinst: isize, name: *const u16) -> isize;
    fn DestroyIcon(hicon: isize) -> i32;
    fn CreatePopupMenu() -> isize;
    fn AppendMenuW(hmenu: isize, flags: u32, id: usize, text: *const u16) -> i32;
    fn TrackPopupMenu(
        hmenu: isize,
        flags: u32,
        x: i32,
        y: i32,
        reserved: i32,
        hwnd: isize,
        rect: *const c_void,
    ) -> i32;
    fn DestroyMenu(hmenu: isize) -> i32;
    fn GetCursorPos(pt: *mut Point) -> i32;
    fn SetForegroundWindow(hwnd: isize) -> i32;
    fn SetWindowLongPtrW(hwnd: isize, idx: i32, val: isize) -> isize;
    fn GetWindowLongPtrW(hwnd: isize, idx: i32) -> isize;
    fn SetTimer(hwnd: isize, id: usize, elapse: u32, func: *const c_void) -> usize;
    fn KillTimer(hwnd: isize, id: usize) -> i32;
    fn GetSystemMetrics(n_index: i32) -> i32;
    fn MessageBoxW(hwnd: isize, text: *const u16, caption: *const u16, u_type: u32) -> i32;
    fn ChangeWindowMessageFilterEx(
        hwnd: isize,
        message: u32,
        action: u32,
        p_change_filter_struct: *mut c_void,
    ) -> i32;
}

#[link(name = "shell32")]
unsafe extern "system" {
    fn Shell_NotifyIconW(dw_message: u32, lp_data: *const NotifyIconDataW) -> i32;
}

const GWLP_USERDATA: i32 = -21;

fn to_wide_nul(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

fn is_ru_locale() -> bool {
    rustwin_vram::paths::is_ui_russian()
}

fn show_warning_dialog_async(caption: String, text: String) {
    if WARNING_BOX_OPEN
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    let spawned = std::thread::Builder::new()
        .name("rustwind-tray-warn".into())
        .spawn(move || {
            struct ClearGuard;
            impl Drop for ClearGuard {
                fn drop(&mut self) {
                    WARNING_BOX_OPEN.store(false, Ordering::Release);
                }
            }
            let _guard = ClearGuard;
            let text_w = to_wide_nul(&text);
            let cap_w = to_wide_nul(&caption);
            // SAFETY: Valid NUL-terminated UTF-16 strings for non-blocking warning MessageBoxW.
            unsafe {
                let _ = MessageBoxW(
                    0,
                    text_w.as_ptr(),
                    cap_w.as_ptr(),
                    MB_OK | MB_ICONWARNING | MB_SETFOREGROUND | MB_TOPMOST,
                );
            }
        });
    if spawned.is_err() {
        WARNING_BOX_OPEN.store(false, Ordering::Release);
    }
}

fn spawn_sibling_medium(exe_name: &str, args: &[&str], hidden: bool) {
    let exe = rustwin_vram::paths::sibling_exe(exe_name);
    let ru = is_ru_locale();
    if !exe.is_file() {
        let title = if ru { "ОШИБКА ЗАПУСКА" } else { "LAUNCH FAILED" };
        let detail = if ru {
            format!("Файл {exe_name} не найден рядом с rustwind.exe")
        } else {
            format!("{exe_name} not found next to rustwind.exe")
        };
        crate::push_tray_warning_osd(title, &detail);
        if !hidden {
            show_warning_dialog_async(format!("RustWin OS — {title}"), detail);
        }
        return;
    }
    if !rustwin_vram::nt_basis::spawn_medium_integrity(&exe, args, hidden) {
        let reason = rustwin_vram::nt_basis::last_spawn_failure()
            .unwrap_or_else(|| format!("{exe_name} Medium-IL launch failed"));
        let title = if ru { "ОШИБКА ЗАПУСКА" } else { "LAUNCH FAILED" };
        let detail = if ru {
            format!("Не удалось запустить {exe_name}: {reason}")
        } else {
            format!("Failed to launch {exe_name}: {reason}")
        };
        crate::push_tray_warning_osd(title, &detail);
        if !hidden {
            show_warning_dialog_async(format!("RustWin OS — {title}"), detail);
        }
    }
}

fn should_open_hub_on_tray_event(ev: isize) -> bool {
    ev == WM_LBUTTONUP
}

fn read_active_mode() -> String {
    crate::read_effective_manifest_config(&rustwin_vram::data_dir()).mode
}

fn read_night_enabled() -> bool {
    crate::read_comfort_night_state().0
}

fn parse_comfort_ui_theme(raw: &str) -> String {
    for line in raw.lines() {
        let t = line.split('#').next().unwrap_or("").trim();
        if let Some((k, v)) = t.split_once('=')
            && k.trim() == "ui_theme"
        {
            let val = v.trim().trim_matches('"').trim_matches('\'').trim();
            if !val.is_empty() {
                return val.to_ascii_lowercase();
            }
        }
    }
    "solar-forge".into()
}

fn read_active_ui_theme() -> String {
    let mut best: Option<(Option<SystemTime>, String)> = None;
    for p in rustwin_vram::paths::comfort_config_candidates() {
        if !rustwin_vram::paths::has_no_reparse_in_chain(&p) {
            continue;
        }
        if let Ok(raw) = fs::read_to_string(&p) {
            let mt = fs::metadata(&p).and_then(|m| m.modified()).ok();
            let take = match &best {
                None => true,
                Some((prev_mt, _)) => match (prev_mt, mt) {
                    (Some(a), Some(b)) => b > *a,
                    (None, Some(_)) => true,
                    _ => false,
                },
            };
            if take {
                best = Some((mt, raw));
            }
        }
    }
    match best {
        Some((_, raw)) => parse_comfort_ui_theme(&raw),
        None => "solar-forge".into(),
    }
}

fn is_windows_native_theme(theme: &str) -> bool {
    matches!(
        theme.trim().to_ascii_lowercase().as_str(),
        "system" | "native" | "windows"
    )
}

fn next_toggled_look_args(current: &str) -> [&'static str; 2] {
    if is_windows_native_theme(current) {
        ["look", "full"]
    } else {
        ["look", "classic"]
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TrayMenuEntry {
    Item {
        id: usize,
        text: &'static str,
        checked: bool,
    },
    Separator,
}

fn build_tray_menu_items(
    ru: bool,
    active_mode: &str,
    night_on: bool,
    win_native: bool,
) -> Vec<TrayMenuEntry> {
    let tr = |r: &'static str, e: &'static str| if ru { r } else { e };
    vec![
        // Mouse-only Emergency Rescue right at the top (accessible even when keyboard fails!)
        TrayMenuEntry::Item {
            id: CMD_OPEN_DOCTOR,
            text: tr(
                "Доктор и починка клавиатуры",
                "Emergency Doctor & Keyboard Fix",
            ),
            checked: false,
        },
        TrayMenuEntry::Item {
            id: CMD_RAM_RESCUE,
            text: tr("Аварийная очистка RAM", "Emergency RAM Rescue"),
            checked: false,
        },
        TrayMenuEntry::Item {
            id: CMD_REBOOT_PC,
            text: tr("Перезагрузить ПК...", "Restart PC..."),
            checked: false,
        },
        TrayMenuEntry::Separator,
        TrayMenuEntry::Item {
            id: CMD_OPEN_PALETTE,
            text: tr(
                "Палитра команд (Поиск / Окна)",
                "Command Palette (Apps / Math)",
            ),
            checked: false,
        },
        TrayMenuEntry::Item {
            id: CMD_OPEN_QS,
            text: tr("Быстрый пульт (Quick Settings)", "Quick Settings Panel"),
            checked: false,
        },
        TrayMenuEntry::Item {
            id: CMD_OPEN_CLIP,
            text: tr("История буфера обмена", "Clipboard History"),
            checked: false,
        },
        TrayMenuEntry::Item {
            id: CMD_OPEN_PAD,
            text: tr("RustWin Pad (Быстрый блокнот)", "RustWin Pad (Fast Editor)"),
            checked: false,
        },
        TrayMenuEntry::Separator,
        TrayMenuEntry::Item {
            id: CMD_OPEN_HUB,
            text: tr(
                "RustWin Hub (Диспетчер задач)",
                "RustWin Hub (Task Manager)",
            ),
            checked: false,
        },
        TrayMenuEntry::Item {
            id: CMD_OPEN_AUDIO,
            text: tr("Аудио-микшер (WASAPI)", "Audio Mixer (WASAPI)"),
            checked: false,
        },
        TrayMenuEntry::Item {
            id: CMD_OPEN_SETTINGS,
            text: tr("Настройки и Система", "Settings & System"),
            checked: false,
        },
        TrayMenuEntry::Item {
            id: CMD_OPEN_ABOUT,
            text: tr("Хоткеи и О программе", "Hotkeys & About"),
            checked: false,
        },
        TrayMenuEntry::Item {
            id: CMD_CHECK_UPDATES,
            text: tr("Проверить обновления...", "Check for Updates..."),
            checked: false,
        },
        TrayMenuEntry::Item {
            id: CMD_TOGGLE_WIN_THEME,
            text: if win_native {
                tr(
                    "Переключить вид: RustWin (Solar Forge)",
                    "Switch Look: RustWin (Solar Forge)",
                )
            } else {
                tr(
                    "Переключить вид: Обычная Windows",
                    "Switch Look: Classic Windows",
                )
            },
            checked: false,
        },
        TrayMenuEntry::Separator,
        TrayMenuEntry::Item {
            id: CMD_TOGGLE_NIGHT,
            text: tr("Ночной свет (Вкл/Выкл)", "Night Light (Toggle)"),
            checked: night_on,
        },
        TrayMenuEntry::Item {
            id: CMD_TOGGLE_MIC,
            text: tr("Микрофон (Мьют/Вкл)", "Microphone (Mute/Unmute)"),
            checked: false,
        },
        TrayMenuEntry::Item {
            id: CMD_TOGGLE_AUDIO,
            text: tr("Звук (Мьют/Вкл)", "Master Audio (Mute/Unmute)"),
            checked: false,
        },
        TrayMenuEntry::Separator,
        TrayMenuEntry::Item {
            id: CMD_MODE_WORKSTATION,
            text: tr(
                "Режим: Workstation (Баланс)",
                "Mode: Workstation (Balanced)",
            ),
            checked: active_mode == "workstation",
        },
        TrayMenuEntry::Item {
            id: CMD_MODE_COMPUTE,
            text: tr(
                "Режим: Compute (0 VRAM для ИИ)",
                "Mode: Compute (0 VRAM for AI)",
            ),
            checked: active_mode == "compute",
        },
        TrayMenuEntry::Item {
            id: CMD_MODE_GAMING,
            text: tr(
                "Режим: Gaming (Античит-safe)",
                "Mode: Gaming (Anti-Cheat Safe)",
            ),
            checked: active_mode == "gaming",
        },
        TrayMenuEntry::Item {
            id: CMD_MODE_STOCK,
            text: tr(
                "Режим: Stock (Сброс Windows)",
                "Mode: Stock (Reset Windows)",
            ),
            checked: active_mode == "stock",
        },
    ]
}

fn confirm_and_reboot_pc_async() {
    if REBOOT_PROMPT_OPEN
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    let ru = is_ru_locale();
    let spawned = std::thread::Builder::new()
        .name("rustwind-tray-reboot".into())
        .spawn(move || {
            struct ClearGuard;
            impl Drop for ClearGuard {
                fn drop(&mut self) {
                    REBOOT_PROMPT_OPEN.store(false, Ordering::Release);
                }
            }
            let _guard = ClearGuard;
            let text = if ru {
                "Перезагрузить компьютер прямо сейчас?\nВсе несохранённые данные в открытых приложениях могут быть потеряны."
            } else {
                "Restart this PC right now?\nUnsaved work in open applications may be lost."
            };
            let caption = if ru {
                "RustWin OS — Перезагрузка ПК"
            } else {
                "RustWin OS — Restart PC"
            };
            let text_w = to_wide_nul(text);
            let cap_w = to_wide_nul(caption);
            // SAFETY: Valid NUL-terminated UTF-16 strings; default button is NO (MB_DEFBUTTON2).
            let ans = unsafe {
                MessageBoxW(
                    0,
                    text_w.as_ptr(),
                    cap_w.as_ptr(),
                    MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2 | MB_SETFOREGROUND | MB_TOPMOST,
                )
            };
            if ans == IDYES
                && let Err(e) = rustwin_vram::os_native::execute_power_action(
                    rustwin_vram::os_native::PowerAction::Reboot,
                )
            {
                let title = if ru {
                    "ОШИБКА ПЕРЕЗАГРУЗКИ"
                } else {
                    "RESTART FAILED"
                };
                let msg = if ru {
                    format!("Не удалось выполнить перезагрузку ПК:\n{e}")
                } else {
                    format!("Failed to restart this PC:\n{e}")
                };
                crate::push_tray_warning_osd(title, &e);
                let msg_w = to_wide_nul(&msg);
                let warn_cap_w = to_wide_nul(&format!("RustWin OS — {title}"));
                // SAFETY: Valid NUL-terminated UTF-16 strings; already running on background thread.
                unsafe {
                    let _ = MessageBoxW(
                        0,
                        msg_w.as_ptr(),
                        warn_cap_w.as_ptr(),
                        MB_OK | MB_ICONWARNING | MB_SETFOREGROUND | MB_TOPMOST,
                    );
                }
            }
        });
    if spawned.is_err() {
        REBOOT_PROMPT_OPEN.store(false, Ordering::Release);
    }
}

/// Immediately posts `WM_CLOSE` to the active tray window so `NIM_DELETE` removes the tray icon
/// without waiting for the main governor loop cleanup.
pub fn close_active_tray_window() {
    let h = ACTIVE_TRAY_HWND.load(Ordering::SeqCst);
    if h != 0 {
        // SAFETY: Valid tray HWND owned by this process; asynchronous `WM_CLOSE` triggers `NIM_DELETE`.
        unsafe {
            let _ = PostMessageW(h, WM_CLOSE, 0, 0);
        }
    }
}

struct TrayState {
    hwnd: isize,
    hwnd_cell: Arc<AtomicIsize>,
    hicon: isize,
    owned_icon: bool,
    taskbar_created_msg: u32,
    retry_left: AtomicU32,
    shutdown_flag: &'static AtomicBool,
}

impl TrayState {
    fn add_icon(&self) -> bool {
        let mut nid: NotifyIconDataW = unsafe { zeroed() };
        nid.cb_size = size_of::<NotifyIconDataW>() as u32;
        nid.hwnd = self.hwnd;
        nid.u_id = 1;
        nid.u_flags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        nid.u_callback_message = WM_APP_TRAY;
        nid.h_icon = self.hicon;
        let tip = format!("RustWin OS v{} — Zero-VRAM Governor", env!("CARGO_PKG_VERSION"));
        for (i, ch) in tip.encode_utf16().take(127).enumerate() {
            nid.sz_tip[i] = ch;
        }
        unsafe { Shell_NotifyIconW(NIM_ADD, &nid) != 0 }
    }

    fn ensure_icon_with_retry(&self) {
        if self.add_icon() {
            self.retry_left.store(0, Ordering::Release);
            unsafe {
                let _ = KillTimer(self.hwnd, TIMER_TRAY_RETRY);
            }
        } else {
            self.retry_left.store(MAX_TRAY_RETRIES, Ordering::Release);
            unsafe {
                let _ = SetTimer(self.hwnd, TIMER_TRAY_RETRY, 2000, null());
            }
        }
    }

    fn delete_icon(&self) {
        let mut nid: NotifyIconDataW = unsafe { zeroed() };
        nid.cb_size = size_of::<NotifyIconDataW>() as u32;
        nid.hwnd = self.hwnd;
        nid.u_id = 1;
        unsafe {
            let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
        }
    }

    fn show_context_menu(&self) {
        let ru = is_ru_locale();
        let active_mode = read_active_mode();
        let night_on = read_night_enabled();
        let win_native = is_windows_native_theme(&read_active_ui_theme());
        let entries = build_tray_menu_items(ru, &active_mode, night_on, win_native);
        unsafe {
            let hmenu = CreatePopupMenu();
            if hmenu == 0 {
                return;
            }
            for entry in entries {
                match entry {
                    TrayMenuEntry::Separator => {
                        let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, null());
                    }
                    TrayMenuEntry::Item { id, text, checked } => {
                        let w = to_wide_nul(text);
                        let flags = if checked { MF_STRING | MF_CHECKED } else { MF_STRING };
                        let _ = AppendMenuW(hmenu, flags, id, w.as_ptr());
                    }
                }
            }

            let mut pt = Point::default();
            let _ = GetCursorPos(&mut pt);
            let _ = SetForegroundWindow(self.hwnd);
            let _ = TrackPopupMenu(
                hmenu,
                TPM_RIGHTBUTTON | TPM_BOTTOMALIGN,
                pt.x,
                pt.y,
                0,
                self.hwnd,
                null(),
            );
            // KB135788: force task switch after TrackPopupMenu so clicking outside dismisses cleanly.
            let _ = PostMessageW(self.hwnd, WM_NULL, 0, 0);
            let _ = DestroyMenu(hmenu);
        }
    }
}

fn request_tray_shutdown(shutdown_flag: &AtomicBool) {
    shutdown_flag.store(true, Ordering::SeqCst);
    crate::notify_shutdown_wake();
}

unsafe extern "system" fn tray_wnd_proc(hwnd: isize, msg: u32, wp: usize, lp: isize) -> isize {
    // Use shared `&TrayState` (all mutated fields are atomics) so modal `TrackPopupMenu` and
    // synchronous `DestroyWindow` re-entrancy never create aliasing `&mut TrayState` UB.
    let ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const TrayState };
    if ptr.is_null() {
        return unsafe { DefWindowProcW(hwnd, msg, wp, lp) };
    }
    let st = unsafe { &*ptr };
    if st.taskbar_created_msg != 0 && msg == st.taskbar_created_msg {
        if st.shutdown_flag.load(Ordering::SeqCst) {
            st.delete_icon();
            let _ = unsafe { DestroyWindow(hwnd) };
            return 0;
        }
        st.delete_icon();
        st.ensure_icon_with_retry();
        return 0;
    }
    match msg {
        WM_TIMER if wp == TIMER_TRAY_RETRY => {
            if st.shutdown_flag.load(Ordering::SeqCst) {
                st.delete_icon();
                let _ = unsafe { DestroyWindow(hwnd) };
                return 0;
            }
            if st.add_icon() || st.retry_left.fetch_sub(1, Ordering::AcqRel) <= 1 {
                st.retry_left.store(0, Ordering::Release);
                unsafe {
                    let _ = KillTimer(hwnd, TIMER_TRAY_RETRY);
                }
            }
            0
        }
        WM_APP_TRAY => {
            let ev = lp & 0xFFFF;
            if should_open_hub_on_tray_event(ev) {
                spawn_sibling_medium("rustwin-hub.exe", &[], false);
            } else if ev == WM_RBUTTONUP || ev == WM_CONTEXTMENU {
                st.show_context_menu();
            }
            0
        }
        WM_COMMAND => {
            let id = wp & 0xFFFF;
            match id {
                CMD_OPEN_DOCTOR => spawn_sibling_medium("rustwin-hub.exe", &["--doctor"], false),
                CMD_RAM_RESCUE => crate::trigger_tray_ram_rescue(),
                CMD_REBOOT_PC => confirm_and_reboot_pc_async(),
                CMD_OPEN_PALETTE => spawn_sibling_medium("rustwin-palette.exe", &[], false),
                CMD_OPEN_QS => spawn_sibling_medium("rustwin-bar.exe", &["--toggle-qs"], false),
                CMD_OPEN_CLIP => spawn_sibling_medium("rustwin-palette.exe", &["--clip"], false),
                CMD_OPEN_PAD => spawn_sibling_medium("rustwin-pad.exe", &[], false),
                CMD_OPEN_HUB => spawn_sibling_medium("rustwin-hub.exe", &[], false),
                CMD_OPEN_AUDIO => spawn_sibling_medium("rustwin-hub.exe", &["--audio"], false),
                CMD_OPEN_SETTINGS => spawn_sibling_medium("rustwin-hub.exe", &["--settings"], false),
                CMD_OPEN_ABOUT => spawn_sibling_medium("rustwin-hub.exe", &["--about"], false),
                CMD_CHECK_UPDATES => {
                    spawn_sibling_medium("rustwin-hub.exe", &["--about", "--check-updates"], false)
                }
                CMD_TOGGLE_WIN_THEME => {
                    let args = next_toggled_look_args(&read_active_ui_theme());
                    spawn_sibling_medium("rustwin.exe", &args, true);
                }
                CMD_TOGGLE_NIGHT => spawn_sibling_medium("rustwin.exe", &["night", "toggle"], true),
                CMD_TOGGLE_MIC => spawn_sibling_medium("rustwin.exe", &["audio", "mic", "toggle"], true),
                CMD_TOGGLE_AUDIO => spawn_sibling_medium("rustwin.exe", &["audio", "toggle"], true),
                CMD_MODE_WORKSTATION => spawn_sibling_medium("rustwin.exe", &["mode", "workstation"], true),
                CMD_MODE_COMPUTE => spawn_sibling_medium("rustwin.exe", &["mode", "compute"], true),
                CMD_MODE_GAMING => spawn_sibling_medium("rustwin.exe", &["mode", "gaming"], true),
                CMD_MODE_STOCK => spawn_sibling_medium("rustwin.exe", &["mode", "stock"], true),
                _ => {}
            }
            0
        }
        WM_POWERBROADCAST => {
            if wp == PBT_APMRESUMEAUTOMATIC || wp == PBT_APMRESUMESUSPEND {
                // Re-apply Night Light comfort ramp after Sleep/Modern Standby if enabled
                spawn_sibling_medium("rustwin.exe", &["night", "reapply"], true);
            }
            1
        }
        WM_CLOSE => {
            request_tray_shutdown(st.shutdown_flag);
            st.delete_icon();
            unsafe {
                if DestroyWindow(hwnd) == 0 {
                    PostQuitMessage(0);
                }
            }
            0
        }
        WM_DESTROY => {
            unsafe {
                let _ = KillTimer(hwnd, TIMER_TRAY_RETRY);
            }
            let _ = ACTIVE_TRAY_HWND.compare_exchange(hwnd, 0, Ordering::SeqCst, Ordering::SeqCst);
            st.hwnd_cell.store(0, Ordering::SeqCst);
            st.delete_icon();
            if st.owned_icon && st.hicon != 0 {
                unsafe {
                    let _ = DestroyIcon(st.hicon);
                }
            }
            unsafe {
                let _ = SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                PostQuitMessage(0);
            }
            0
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wp, lp) },
    }
}

pub struct TrayIconGuard {
    hwnd: Arc<AtomicIsize>,
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl TrayIconGuard {
    pub fn spawn(shutdown_flag: &'static AtomicBool) -> Self {
        let hwnd_cell = Arc::new(AtomicIsize::new(0));
        let stop_cell = Arc::new(AtomicBool::new(false));
        let hwnd_bg = Arc::clone(&hwnd_cell);
        let stop_bg = Arc::clone(&stop_cell);
        let join = std::thread::Builder::new()
            .name("rustwind-tray-icon".into())
            .spawn(move || {
                if stop_bg.load(Ordering::SeqCst) {
                    return;
                }
                let hinst = unsafe { GetModuleHandleW(null()) };
                let cls = to_wide_nul("RustWinTrayIconHost");
                let wc = WndClassExW {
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
                    lpsz_class_name: cls.as_ptr(),
                    h_icon_sm: 0,
                };
                unsafe {
                    let _ = RegisterClassExW(&wc);
                }
                let title = to_wide_nul("RustWin OS Tray");
                let hwnd = unsafe {
                    CreateWindowExW(
                        0,
                        cls.as_ptr(),
                        title.as_ptr(),
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        hinst,
                        null(),
                    )
                };
                if hwnd == 0 {
                    return;
                }
                hwnd_bg.store(hwnd, Ordering::SeqCst);
                ACTIVE_TRAY_HWND.store(hwnd, Ordering::SeqCst);

                let (hicon, owned_icon) = if let Some(ico) =
                    rustwin_vram::window_identity::resolve_os_icon_path()
                {
                    let w = to_wide_nul(&ico.to_string_lossy());
                    let sm_cx = unsafe { GetSystemMetrics(SM_CXSMICON) }.max(16);
                    let sm_cy = unsafe { GetSystemMetrics(SM_CYSMICON) }.max(16);
                    let h = unsafe {
                        LoadImageW(0, w.as_ptr(), IMAGE_ICON, sm_cx, sm_cy, LR_LOADFROMFILE)
                    };
                    if h != 0 {
                        (h, true)
                    } else {
                        let h2 = unsafe {
                            LoadImageW(0, w.as_ptr(), IMAGE_ICON, 0, 0, LR_LOADFROMFILE | LR_DEFAULTSIZE)
                        };
                        if h2 != 0 {
                            (h2, true)
                        } else {
                            (unsafe { LoadIconW(0, IDI_APPLICATION as *const u16) }, false)
                        }
                    }
                } else {
                    (unsafe { LoadIconW(0, IDI_APPLICATION as *const u16) }, false)
                };

                let tbc_w = to_wide_nul("TaskbarCreated");
                let tbc = unsafe { RegisterWindowMessageW(tbc_w.as_ptr()) };
                if tbc != 0 {
                    // Allow Explorer (Medium-IL) to deliver `TaskbarCreated` across UIPI when
                    // `rustwind` runs elevated. Strictly ONLY `TaskbarCreated` — NEVER `WM_CLOSE`/`WM_COMMAND`.
                    unsafe {
                        let _ = ChangeWindowMessageFilterEx(hwnd, tbc, MSGFLT_ALLOW, null_mut());
                    }
                }

                let state = Box::new(TrayState {
                    hwnd,
                    hwnd_cell: Arc::clone(&hwnd_bg),
                    hicon,
                    owned_icon,
                    taskbar_created_msg: tbc,
                    retry_left: AtomicU32::new(0),
                    shutdown_flag,
                });
                let ptr: *mut TrayState = Box::into_raw(state);
                unsafe {
                    let _ = SetWindowLongPtrW(hwnd, GWLP_USERDATA, ptr as isize);
                    if stop_bg.load(Ordering::SeqCst) || shutdown_flag.load(Ordering::SeqCst) {
                        (*ptr).delete_icon();
                        let _ = DestroyWindow(hwnd);
                    } else {
                        (*ptr).ensure_icon_with_retry();
                    }
                }

                if stop_bg.load(Ordering::SeqCst) || shutdown_flag.load(Ordering::SeqCst) {
                    unsafe {
                        (*ptr).delete_icon();
                        let _ = DestroyWindow(hwnd);
                    }
                }

                let mut msg: Msg = unsafe { zeroed() };
                unsafe {
                    while GetMessageW(&mut msg, 0, 0, 0) > 0 {
                        let _ = TranslateMessage(&msg);
                        let _ = DispatchMessageW(&msg);
                    }
                    let _ = SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                    drop(Box::from_raw(ptr));
                }
                let _ = ACTIVE_TRAY_HWND.compare_exchange(hwnd, 0, Ordering::SeqCst, Ordering::SeqCst);
                hwnd_bg.store(0, Ordering::SeqCst);
            })
            .ok();
        Self {
            hwnd: hwnd_cell,
            stop: stop_cell,
            join,
        }
    }
}

impl Drop for TrayIconGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let h = self.hwnd.load(Ordering::SeqCst);
        if h != 0 {
            unsafe {
                let _ = PostMessageW(h, WM_CLOSE, 0, 0);
            }
        }
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tray_win64_abi_sizes_match_sdk() {
        assert_eq!(size_of::<Guid>(), 16);
        assert_eq!(size_of::<NotifyIconDataW>(), 976);
        assert_eq!(size_of::<WndClassExW>(), 80);
        assert_eq!(size_of::<Msg>(), 48);
    }

    #[test]
    fn tray_wm_close_sets_shutdown_flag_and_exits_message_loop() {
        static TEST_SHUTDOWN: AtomicBool = AtomicBool::new(false);
        TEST_SHUTDOWN.store(false, Ordering::SeqCst);
        let hwnd_cell = Arc::new(AtomicIsize::new(0));
        let hwnd_bg = Arc::clone(&hwnd_cell);

        let handle = std::thread::spawn(move || unsafe {
            let hinst = GetModuleHandleW(null());
            let cls = to_wide_nul("RustWinTrayWmCloseTest");
            let wc = WndClassExW {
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
                lpsz_class_name: cls.as_ptr(),
                h_icon_sm: 0,
            };
            let _ = RegisterClassExW(&wc);
            let title = to_wide_nul("RustWin Tray WM_CLOSE Test");
            let hwnd = CreateWindowExW(
                0,
                cls.as_ptr(),
                title.as_ptr(),
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                hinst,
                null(),
            );
            assert_ne!(hwnd, 0);
            hwnd_bg.store(hwnd, Ordering::SeqCst);

            let state = Box::new(TrayState {
                hwnd,
                hwnd_cell: Arc::clone(&hwnd_bg),
                hicon: 0,
                owned_icon: false,
                taskbar_created_msg: 0,
                retry_left: AtomicU32::new(0),
                shutdown_flag: &TEST_SHUTDOWN,
            });
            let ptr = Box::into_raw(state);
            let _ = SetWindowLongPtrW(hwnd, GWLP_USERDATA, ptr as isize);
            assert_ne!(PostMessageW(hwnd, WM_CLOSE, 0, 0), 0);

            let mut msg: Msg = zeroed();
            while GetMessageW(&mut msg, 0, 0, 0) > 0 {
                let _ = TranslateMessage(&msg);
                let _ = DispatchMessageW(&msg);
            }
            let _ = SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            drop(Box::from_raw(ptr));
        });

        handle
            .join()
            .expect("tray test thread should exit cleanly after WM_CLOSE");
        assert!(
            TEST_SHUTDOWN.load(Ordering::SeqCst),
            "WM_CLOSE on tray window must set SHUTDOWN_REQUESTED"
        );
        assert_eq!(hwnd_cell.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn tray_menu_omits_exit_and_wires_emergency_rescue_at_top() {
        assert_eq!(MSGFLT_ALLOW, 1);
        for ru in [true, false] {
            let items = build_tray_menu_items(ru, "workstation", true, false);
            assert!(
                !matches!(items.last(), Some(TrayMenuEntry::Separator)),
                "tray menu must not end with a trailing separator"
            );
            let mut ids = Vec::new();
            for entry in &items {
                if let TrayMenuEntry::Item { id, text, .. } = entry {
                    assert_ne!(*id, 1099, "CMD_EXIT (1099) must be removed from tray menu");
                    assert!(
                        !text.contains("Выход из RustWin") && !text.contains("Exit RustWin"),
                        "Exit RustWin item must not appear in tray menu: {text}"
                    );
                    ids.push(*id);
                }
            }
            let unique: std::collections::HashSet<usize> = ids.iter().copied().collect();
            assert_eq!(unique.len(), ids.len(), "tray menu command IDs must be unique");

            // Emergency rescue items must appear right at the top of the tray menu
            assert_eq!(ids[0], CMD_OPEN_DOCTOR);
            assert_eq!(ids[1], CMD_RAM_RESCUE);
            assert_eq!(ids[2], CMD_REBOOT_PC);
            assert_eq!(items[3], TrayMenuEntry::Separator);
        }

        let tbc_w = to_wide_nul("TaskbarCreated");
        let tbc = unsafe { RegisterWindowMessageW(tbc_w.as_ptr()) };
        assert_ne!(tbc, 0, "RegisterWindowMessageW(\"TaskbarCreated\") must return non-zero");
    }

    #[test]
    fn tray_theme_toggle_parses_comfort_toml_and_flips_between_classic_and_full_look() {
        assert_eq!(
            parse_comfort_ui_theme("night_enabled = false\nui_theme = \"system\" # active\n"),
            "system"
        );
        assert_eq!(parse_comfort_ui_theme("ui_theme = 'Windows'\n"), "windows");
        assert_eq!(parse_comfort_ui_theme("night_enabled = true\n"), "solar-forge");

        assert!(is_windows_native_theme("system"));
        assert!(is_windows_native_theme("native"));
        assert!(is_windows_native_theme("WINDOWS"));
        assert!(!is_windows_native_theme("solar-forge"));
        assert!(!is_windows_native_theme("nebula-glass"));

        assert_eq!(next_toggled_look_args("system"), ["look", "full"]);
        assert_eq!(next_toggled_look_args("native"), ["look", "full"]);
        assert_eq!(next_toggled_look_args("windows"), ["look", "full"]);
        assert_eq!(next_toggled_look_args("solar-forge"), ["look", "classic"]);
        assert_eq!(next_toggled_look_args("daylight-studio"), ["look", "classic"]);
        assert_eq!(next_toggled_look_args("nebula-glass"), ["look", "classic"]);

        // Single-click opens Hub; double-click MUST NOT spawn a duplicate Hub window!
        assert!(should_open_hub_on_tray_event(WM_LBUTTONUP));
        assert!(!should_open_hub_on_tray_event(WM_LBUTTONDBLCLK));
        assert!(!should_open_hub_on_tray_event(WM_RBUTTONUP));
    }
}
