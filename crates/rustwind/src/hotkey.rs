//! Global Win32 Hotkey Hub inside `rustwind.exe` — zero keyboard hooks, zero input latency.
//!
//! Supports 4 profiles via `hotkeys_profile` in `rustwin-os.toml` + live IPC reload (`hotkey.reload`):
//! - `auto` (default): always resolves to **`safe`** (`9` active clean-Core bindings: `Win+Alt+<key>` & `Ctrl+Alt+End`,
//!   plus optional `ai-ecosystem` bindings when enabled) — ZERO `Ctrl+Alt+Arrows` / `F1–F6` / `AltGr` / `Ctrl+Shift+Space` theft.
//! - `safe`: explicit `AltGr`-free + IDE-free safe profile.
//! - `classic`: opt-in legacy `Ctrl+Alt+...` bindings (including tiling & virtual desktop chords).
//! - `off`: unregisters all global hotkeys cleanly (0 binds).

use std::ffi::{OsStr, c_void};
use std::mem::zeroed;
use std::os::windows::ffi::OsStrExt;
use std::path::PathBuf;
use std::ptr::null;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use crate::tiler::{TileTarget, tile_foreground};

const MOD_ALT: u32 = 0x0001;
const MOD_CONTROL: u32 = 0x0002;
const MOD_SHIFT: u32 = 0x0004;
const MOD_WIN: u32 = 0x0008;
const MOD_NOREPEAT: u32 = 0x4000;

const VK_ESCAPE: u32 = 0x1B;
const VK_SPACE: u32 = 0x20;
const VK_END: u32 = 0x23;
const VK_LEFT: u32 = 0x25;
const VK_UP: u32 = 0x26;
const VK_RIGHT: u32 = 0x27;
const VK_DOWN: u32 = 0x28;
const VK_SNAPSHOT: u32 = 0x2C;
const VK_1: u32 = 0x31;
const VK_2: u32 = 0x32;
const VK_3: u32 = 0x33;
const VK_4: u32 = 0x34;
const VK_5: u32 = 0x35;
const VK_6: u32 = 0x36;
const VK_A: u32 = 0x41;
const VK_F: u32 = 0x46;
#[cfg(feature = "ai-ecosystem")]
const VK_H: u32 = 0x48;
const VK_I: u32 = 0x49;
const VK_J: u32 = 0x4A;
#[cfg(test)]
const VK_K: u32 = 0x4B;
const VK_M: u32 = 0x4D;
const VK_N: u32 = 0x4E;
const VK_O: u32 = 0x4F;
const VK_P: u32 = 0x50;
const VK_Q: u32 = 0x51;
#[cfg(any(test, feature = "ai-ecosystem"))]
const VK_R: u32 = 0x52;
const VK_S: u32 = 0x53;
const VK_T: u32 = 0x54;
const VK_U: u32 = 0x55;
const VK_V: u32 = 0x56;
const VK_W: u32 = 0x57;
const VK_X: u32 = 0x58;
const VK_F1: u32 = 0x70;
const VK_F2: u32 = 0x71;
const VK_F3: u32 = 0x72;
const VK_F4: u32 = 0x73;
const VK_F5: u32 = 0x74;
const VK_F6: u32 = 0x75;
const VK_OEM_3: u32 = 0xC0;

const HOTKEY_TASKMGR_END: i32 = 1;
const HOTKEY_TASKMGR_T: i32 = 2;
const HOTKEY_PALETTE: i32 = 3;
const HOTKEY_WINDOW_SWITCHER: i32 = 5;
const HOTKEY_CLIPBOARD_PICKER: i32 = 6;
const HOTKEY_AI_HUB: i32 = 7;
const HOTKEY_AI_PALETTE: i32 = 8;
const HOTKEY_QUICK_SETTINGS: i32 = 9;
const HOTKEY_TILE_LEFT: i32 = 10;
const HOTKEY_TILE_RIGHT: i32 = 11;
const HOTKEY_TILE_MAX: i32 = 12;
const HOTKEY_TILE_CENTER: i32 = 13;
const HOTKEY_TILE_TL: i32 = 14;
const HOTKEY_TILE_TR: i32 = 15;
const HOTKEY_TILE_BL: i32 = 16;
const HOTKEY_TILE_BR: i32 = 17;
const HOTKEY_MIC_MUTE: i32 = 18;
const HOTKEY_DND_TOGGLE: i32 = 19;
const HOTKEY_DESK_1: i32 = 20;
const HOTKEY_DESK_2: i32 = 21;
const HOTKEY_DESK_3: i32 = 22;
const HOTKEY_DESK_4: i32 = 23;
const HOTKEY_DESK_5: i32 = 24;
const HOTKEY_DESK_6: i32 = 25;
const HOTKEY_DESK_MOVE_1: i32 = 26;
const HOTKEY_DESK_MOVE_2: i32 = 27;
const HOTKEY_DESK_MOVE_3: i32 = 28;
const HOTKEY_DESK_MOVE_4: i32 = 29;
const HOTKEY_DESK_MOVE_5: i32 = 30;
const HOTKEY_DESK_MOVE_6: i32 = 31;
const HOTKEY_DESK_PIN: i32 = 32;
const HOTKEY_OCR_SNIP: i32 = 33;
#[cfg(feature = "ai-ecosystem")]
const HOTKEY_VOICE_PTT: i32 = 34;
#[cfg(feature = "ai-ecosystem")]
const HOTKEY_ASK_MEI: i32 = 35;
const HOTKEY_PIN_TOPMOST: i32 = 36;
const HOTKEY_SAME_APP_CYCLE: i32 = 37;
const HOTKEY_PLAIN_PASTE: i32 = 38;
const HOTKEY_SCRATCHPAD: i32 = 39;
const HOTKEY_SNIP_PRIMARY: i32 = 40;
const HOTKEY_SNIP_FALLBACK: i32 = 41;
const HOTKEY_SNIP_PRTSC: i32 = 42;
pub(crate) const HK_PANIC_CLASSIC: i32 = 43;
const HOTKEY_DIALOG_JUMP: i32 = 44;
pub(crate) const PANIC_CLASSIC_MODS: u32 = MOD_CONTROL | MOD_WIN | MOD_NOREPEAT;
pub(crate) const PANIC_CLASSIC_VK: u32 = VK_ESCAPE;

const ERROR_HOTKEY_ALREADY_REGISTERED: u32 = 1409;

const HWND_MESSAGE: isize = -3;

const WM_HOTKEY: u32 = 0x0312;
const WM_QUIT: u32 = 0x0012;
const WM_APP_RELOAD: u32 = 0x8010;
const PM_NOREMOVE: u32 = 0x0000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum HotkeyProfile {
    Auto = 0,
    Safe = 1,
    Classic = 2,
    Off = 3,
}

impl HotkeyProfile {
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "safe" | "altgr" | "altgr-safe" => Self::Safe,
            "classic" | "legacy" => Self::Classic,
            "off" | "none" | "disabled" => Self::Off,
            _ => Self::Auto,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Safe => "safe",
            Self::Classic => "classic",
            Self::Off => "off",
        }
    }

    pub fn effective(self, _altgr_detected: bool) -> Self {
        match self {
            // Doctrine v6.0 Law 1: Auto always defaults to SAFE (`Win+Alt+<key>`) so we never
            // silently hijack 34 IDE/AltGr shortcuts just because `rustyfiles.exe` is installed.
            Self::Auto => Self::Safe,
            other => other,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HotkeyModuleFlags {
    pub snip_annotate: bool,
    pub snip_ctrl_shift_s: bool,
    pub palette_hotkeys: bool,
    pub ai_ecosystem: bool,
}

impl Default for HotkeyModuleFlags {
    fn default() -> Self {
        Self {
            snip_annotate: true,
            snip_ctrl_shift_s: false,
            palette_hotkeys: true,
            ai_ecosystem: false,
        }
    }
}

/// Filters profile hotkey bindings by live module toggles (`snip_annotate`, `snip_ctrl_shift_s`,
/// `palette_hotkeys`, `ai_ecosystem`).
pub fn filter_bindings_for_modules(
    bindings: Vec<(i32, &'static str, u32, u32)>,
    flags: HotkeyModuleFlags,
) -> Vec<(i32, &'static str, u32, u32)> {
    bindings
        .into_iter()
        .filter(|(id, _, _, _)| {
            if !flags.snip_annotate
                && matches!(
                    *id,
                    HOTKEY_SNIP_PRIMARY | HOTKEY_SNIP_FALLBACK | HOTKEY_SNIP_PRTSC
                )
            {
                return false;
            }
            if !flags.snip_ctrl_shift_s && *id == HOTKEY_SNIP_PRIMARY {
                return false;
            }
            if !flags.palette_hotkeys
                && matches!(
                    *id,
                    HOTKEY_PALETTE
                        | HOTKEY_WINDOW_SWITCHER
                        | HOTKEY_OCR_SNIP
                        | HOTKEY_SCRATCHPAD
                        | HOTKEY_DIALOG_JUMP
                )
            {
                return false;
            }
            if !flags.ai_ecosystem {
                #[cfg(feature = "ai-ecosystem")]
                if matches!(
                    *id,
                    HOTKEY_ASK_MEI | HOTKEY_VOICE_PTT | HOTKEY_AI_HUB | HOTKEY_AI_PALETTE
                ) {
                    return false;
                }
                #[cfg(not(feature = "ai-ecosystem"))]
                if matches!(*id, HOTKEY_AI_HUB | HOTKEY_AI_PALETTE) {
                    return false;
                }
            }
            true
        })
        .collect()
}

/// Builds the exact hotkey binding table for the effective profile (`Safe`, `Classic`, or `Off`).
pub fn build_bindings(effective: HotkeyProfile) -> Vec<(i32, &'static str, u32, u32)> {
    let ctrl_alt = MOD_CONTROL | MOD_ALT | MOD_NOREPEAT;
    let ctrl_shift = MOD_CONTROL | MOD_SHIFT | MOD_NOREPEAT;
    let ctrl_shift_alt = MOD_CONTROL | MOD_SHIFT | MOD_ALT | MOD_NOREPEAT;
    let win_alt = MOD_WIN | MOD_ALT | MOD_NOREPEAT;
    let win_ctrl = MOD_WIN | MOD_CONTROL | MOD_NOREPEAT;
    let win_ctrl_alt = MOD_WIN | MOD_CONTROL | MOD_ALT | MOD_NOREPEAT;
    let win_shift_alt = MOD_WIN | MOD_SHIFT | MOD_ALT | MOD_NOREPEAT;

    match effective {
        HotkeyProfile::Off => Vec::new(),
        HotkeyProfile::Safe | HotkeyProfile::Auto => {
            vec![
                // Doctrine v6.0 Law 1: SAFE profile binds ONLY live-verified Win+Alt / PowerToys chords + Ctrl+Alt+End
                // plus the dedicated global Snip Editor chord `Ctrl+Shift+S` (+ `Win+Shift+Alt+S` fallback).
                // ZERO AltGr theft, ZERO Ctrl+Shift+Space, ZERO Ctrl+Alt+Arrows/F1..F6, ZERO Xbox Game Bar
                // (Win+Alt+T/W/M/R/G/B), Win11 Calendar (Win+Alt+D), or Win11 Mic Mute (Win+Alt+K) collisions!
                (HOTKEY_TASKMGR_END, "Ctrl+Alt+End (TaskMgr)", ctrl_alt, VK_END),
                (HOTKEY_TASKMGR_T, "Win+Alt+X (TaskMgr)", win_alt, VK_X),
                (HOTKEY_PALETTE, "Win+Alt+Space (Palette)", win_alt, VK_SPACE),
                (HOTKEY_WINDOW_SWITCHER, "Win+Alt+S (Windows)", win_alt, VK_S),
                (HOTKEY_CLIPBOARD_PICKER, "Win+Alt+V (Clipboard)", win_alt, VK_V),
                (HOTKEY_AI_HUB, "Win+Alt+A (AI Hub)", win_alt, VK_A),
                (HOTKEY_AI_PALETTE, "Win+Alt+I (AI Palette)", win_alt, VK_I),
                (HOTKEY_QUICK_SETTINGS, "Win+Alt+Q (Quick Settings)", win_alt, VK_Q),
                (HOTKEY_MIC_MUTE, "Win+Alt+U (Mic Mute)", win_alt, VK_U),
                (HOTKEY_DND_TOGGLE, "Win+Alt+N (DND)", win_alt, VK_N),
                (HOTKEY_OCR_SNIP, "Win+Alt+O (Screen OCR)", win_alt, VK_O),
                (HOTKEY_PIN_TOPMOST, "Win+Ctrl+T (Pin Topmost)", win_ctrl, VK_T),
                (HOTKEY_SAME_APP_CYCLE, "Win+Alt+` (Same-App Cycle)", win_alt, VK_OEM_3),
                (HOTKEY_PLAIN_PASTE, "Win+Ctrl+Alt+V (Plain Paste)", win_ctrl_alt, VK_V),
                (HOTKEY_SCRATCHPAD, "Win+Alt+J (Scratchpad)", win_alt, VK_J),
                (HOTKEY_DIALOG_JUMP, "Win+Alt+F (Dialog Jump)", win_alt, VK_F),
                (HOTKEY_SNIP_PRIMARY, "Ctrl+Shift+S (Snip Editor)", ctrl_shift, VK_S),
                (HOTKEY_SNIP_FALLBACK, "Win+Shift+Alt+S (Snip Editor)", win_shift_alt, VK_S),
                #[cfg(feature = "ai-ecosystem")]
                (HOTKEY_VOICE_PTT, "Win+Alt+H (Voice PTT)", win_alt, VK_H),
                #[cfg(feature = "ai-ecosystem")]
                (HOTKEY_ASK_MEI, "Win+Shift+Alt+M (Ask Mei)", win_shift_alt, VK_M),
            ]
        }
        HotkeyProfile::Classic => vec![
            (HOTKEY_TASKMGR_END, "Ctrl+Alt+End (TaskMgr)", ctrl_alt, VK_END),
            (HOTKEY_TASKMGR_T, "Ctrl+Alt+T (TaskMgr)", ctrl_alt, VK_T),
            (HOTKEY_PALETTE, "Ctrl+Shift+Space (Palette)", ctrl_shift, VK_SPACE),
            (HOTKEY_WINDOW_SWITCHER, "Ctrl+Alt+W (Windows)", ctrl_alt, VK_W),
            (HOTKEY_CLIPBOARD_PICKER, "Ctrl+Alt+V (Clipboard)", ctrl_alt, VK_V),
            (HOTKEY_AI_HUB, "Ctrl+Alt+A (AI Hub)", ctrl_alt, VK_A),
            (HOTKEY_AI_PALETTE, "Ctrl+Alt+I (AI Palette)", ctrl_alt, VK_I),
            (HOTKEY_QUICK_SETTINGS, "Ctrl+Alt+Q (Quick Settings)", ctrl_alt, VK_Q),
            (HOTKEY_TILE_LEFT, "Ctrl+Alt+Left (Tile L)", ctrl_alt, VK_LEFT),
            (HOTKEY_TILE_RIGHT, "Ctrl+Alt+Right (Tile R)", ctrl_alt, VK_RIGHT),
            (HOTKEY_TILE_MAX, "Ctrl+Alt+Up (Tile Max)", ctrl_alt, VK_UP),
            (HOTKEY_TILE_CENTER, "Ctrl+Alt+Down (Tile Ctr)", ctrl_alt, VK_DOWN),
            (HOTKEY_TILE_TL, "Ctrl+Alt+1 (Tile TL)", ctrl_alt, VK_1),
            (HOTKEY_TILE_TR, "Ctrl+Alt+2 (Tile TR)", ctrl_alt, VK_2),
            (HOTKEY_TILE_BL, "Ctrl+Alt+3 (Tile BL)", ctrl_alt, VK_3),
            (HOTKEY_TILE_BR, "Ctrl+Alt+4 (Tile BR)", ctrl_alt, VK_4),
            (HOTKEY_MIC_MUTE, "Ctrl+Alt+M (Mic Mute)", ctrl_alt, VK_M),
            (HOTKEY_DND_TOGGLE, "Ctrl+Alt+N (DND)", ctrl_alt, VK_N),
            (HOTKEY_DESK_1, "Ctrl+Alt+F1 (Desk 1)", ctrl_alt, VK_F1),
            (HOTKEY_DESK_2, "Ctrl+Alt+F2 (Desk 2)", ctrl_alt, VK_F2),
            (HOTKEY_DESK_3, "Ctrl+Alt+F3 (Desk 3)", ctrl_alt, VK_F3),
            (HOTKEY_DESK_4, "Ctrl+Alt+F4 (Desk 4)", ctrl_alt, VK_F4),
            (HOTKEY_DESK_5, "Ctrl+Alt+F5 (Desk 5)", ctrl_alt, VK_F5),
            (HOTKEY_DESK_6, "Ctrl+Alt+F6 (Desk 6)", ctrl_alt, VK_F6),
            (HOTKEY_DESK_MOVE_1, "Ctrl+Shift+Alt+1 (Move D1)", ctrl_shift_alt, VK_1),
            (HOTKEY_DESK_MOVE_2, "Ctrl+Shift+Alt+2 (Move D2)", ctrl_shift_alt, VK_2),
            (HOTKEY_DESK_MOVE_3, "Ctrl+Shift+Alt+3 (Move D3)", ctrl_shift_alt, VK_3),
            (HOTKEY_DESK_MOVE_4, "Ctrl+Shift+Alt+4 (Move D4)", ctrl_shift_alt, VK_4),
            (HOTKEY_DESK_MOVE_5, "Ctrl+Shift+Alt+5 (Move D5)", ctrl_shift_alt, VK_5),
            (HOTKEY_DESK_MOVE_6, "Ctrl+Shift+Alt+6 (Move D6)", ctrl_shift_alt, VK_6),
            (HOTKEY_DESK_PIN, "Ctrl+Alt+P (Pin Window)", ctrl_alt, VK_P),
            (HOTKEY_OCR_SNIP, "Ctrl+Alt+O (Screen OCR)", ctrl_alt, VK_O),
            (HOTKEY_PIN_TOPMOST, "Win+Ctrl+T (Pin Topmost)", win_ctrl, VK_T),
            (HOTKEY_SAME_APP_CYCLE, "Win+Alt+` (Same-App Cycle)", win_alt, VK_OEM_3),
            (HOTKEY_PLAIN_PASTE, "Win+Ctrl+Alt+V (Plain Paste)", win_ctrl_alt, VK_V),
            (HOTKEY_SCRATCHPAD, "Win+Alt+J (Scratchpad)", win_alt, VK_J),
            (HOTKEY_DIALOG_JUMP, "Win+Alt+F (Dialog Jump)", win_alt, VK_F),
            (HOTKEY_SNIP_PRIMARY, "Ctrl+Shift+S (Snip Editor)", ctrl_shift, VK_S),
            (HOTKEY_SNIP_FALLBACK, "Win+Shift+Alt+S (Snip Editor)", win_shift_alt, VK_S),
            #[cfg(feature = "ai-ecosystem")]
            (HOTKEY_VOICE_PTT, "Ctrl+Alt+R (Voice PTT)", ctrl_alt, VK_R),
            #[cfg(feature = "ai-ecosystem")]
            (HOTKEY_ASK_MEI, "Ctrl+Shift+Alt+M (Ask Mei)", ctrl_shift_alt, VK_M),
        ],
    }
}

#[repr(C)]
pub(crate) struct Point {
    x: i32,
    y: i32,
}

#[repr(C)]
pub(crate) struct Msg {
    pub(crate) hwnd: isize,
    pub(crate) message: u32,
    pub(crate) wparam: usize,
    pub(crate) lparam: isize,
    pub(crate) time: u32,
    pub(crate) pt: Point,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentThreadId() -> u32;
    fn GetLastError() -> u32;
    fn GetModuleHandleW(lpModuleName: *const u16) -> isize;
}

#[link(name = "user32")]
unsafe extern "system" {
    fn RegisterHotKey(hWnd: isize, id: i32, fsModifiers: u32, vk: u32) -> i32;
    fn UnregisterHotKey(hWnd: isize, id: i32) -> i32;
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
    fn DestroyWindow(hWnd: isize) -> i32;
    fn PeekMessageW(
        lpMsg: *mut Msg,
        hWnd: isize,
        wMsgFilterMin: u32,
        wMsgFilterMax: u32,
        wRemoveMsg: u32,
    ) -> i32;
    fn GetMessageW(lpMsg: *mut Msg, hWnd: isize, wMsgFilterMin: u32, wMsgFilterMax: u32) -> i32;
    fn PostThreadMessageW(idThread: u32, msg: u32, wParam: usize, lParam: isize) -> i32;
}

fn create_clip_owner_window() -> isize {
    let cls: Vec<u16> = OsStr::new("STATIC").encode_wide().chain(Some(0)).collect();
    let title: Vec<u16> = OsStr::new("RustWinClipOwner")
        .encode_wide()
        .chain(Some(0))
        .collect();
    unsafe {
        let hinst = GetModuleHandleW(null());
        CreateWindowExW(
            0,
            cls.as_ptr(),
            title.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            HWND_MESSAGE,
            0,
            hinst,
            null(),
        )
    }
}

fn resolve_sibling_exe(name: &str) -> PathBuf {
    rustwin_vram::paths::sibling_exe(name)
}

fn spawn_helper(exe_name: &str, args: &[&str], hidden: bool) {
    let exe = resolve_sibling_exe(exe_name);
    let _ = rustwin_vram::nt_basis::spawn_medium_integrity(&exe, args, hidden);
}

#[derive(Clone)]
struct HotkeyEntry {
    id: i32,
    label: &'static str,
    ok: bool,
    err: u32,
}

#[derive(Clone)]
struct HotkeySnapshot {
    generation: u64,
    configured: HotkeyProfile,
    effective: HotkeyProfile,
    altgr_detected: bool,
    snip_annotate: bool,
    snip_ctrl_shift_s: bool,
    palette_hotkeys: bool,
    registered_count: usize,
    failed_count: usize,
    conflicts: Vec<String>,
    entries: Vec<HotkeyEntry>,
}

impl Default for HotkeySnapshot {
    fn default() -> Self {
        Self {
            generation: 0,
            configured: HotkeyProfile::Auto,
            effective: HotkeyProfile::Auto,
            altgr_detected: false,
            snip_annotate: true,
            snip_ctrl_shift_s: false,
            palette_hotkeys: true,
            registered_count: 0,
            failed_count: 0,
            conflicts: Vec::new(),
            entries: Vec::new(),
        }
    }
}

struct HotkeyRuntimeState {
    snap: Mutex<HotkeySnapshot>,
    cv: Condvar,
}

impl Default for HotkeyRuntimeState {
    fn default() -> Self {
        Self {
            snap: Mutex::new(HotkeySnapshot::default()),
            cv: Condvar::new(),
        }
    }
}

pub struct HotkeyGuard {
    tid: Mutex<Option<u32>>,
    state: Arc<HotkeyRuntimeState>,
    handle: Mutex<Option<JoinHandle<()>>>,
}

fn collision_fallbacks(id: i32) -> &'static [(&'static str, u32, u32)] {
    match id {
        HOTKEY_PIN_TOPMOST => &[
            ("Win+Alt+T (Pin Topmost)", MOD_WIN | MOD_ALT | MOD_NOREPEAT, VK_T),
            (
                "Win+Shift+Alt+T (Pin Topmost)",
                MOD_WIN | MOD_SHIFT | MOD_ALT | MOD_NOREPEAT,
                VK_T,
            ),
        ],
        _ => &[],
    }
}

/// Registers `(id, label, mods, vk)` and automatically falls back on Win32 `1409`
/// (`ERROR_HOTKEY_ALREADY_REGISTERED`) to collision-free alternates (e.g. `Win+Ctrl+T` -> `Win+Alt+T`).
fn register_hotkey_with_fallback<F>(
    id: i32,
    label: &'static str,
    mods: u32,
    vk: u32,
    mut try_reg: F,
) -> (&'static str, bool, u32)
where
    F: FnMut(i32, u32, u32) -> Result<(), u32>,
{
    match try_reg(id, mods, vk) {
        Ok(()) => (label, true, 0),
        Err(err) => {
            if err == ERROR_HOTKEY_ALREADY_REGISTERED {
                for &(fb_label, fb_mods, fb_vk) in collision_fallbacks(id) {
                    if try_reg(id, fb_mods, fb_vk).is_ok() {
                        return (fb_label, true, 0);
                    }
                }
            }
            (label, false, err)
        }
    }
}

fn write_hotkey_status_file(
    profile: HotkeyProfile,
    altgr: bool,
    lines: &[String],
    optional_notes: &[String],
) {
    let dir = rustwin_vram::paths::daemon_state_dir();
    let path = dir.join("hotkey-status.tsv");
    let tmp = dir.join(format!("hotkey-status.{}.tsv.tmp", std::process::id()));
    if !rustwin_vram::paths::has_no_reparse_in_chain(&path)
        || !rustwin_vram::paths::has_no_reparse_in_chain(&tmp)
    {
        return;
    }
    let _ = std::fs::create_dir_all(&dir);
    let mut body = format!(
        "# profile={}\taltgr_detected={altgr}\n# id\tlabel\tok\terr\n",
        profile.as_str()
    );
    for l in lines {
        body.push_str(l);
        body.push('\n');
    }
    for note in optional_notes {
        body.push_str(note);
        body.push('\n');
    }
    if std::fs::write(&tmp, body).is_ok() && std::fs::rename(&tmp, &path).is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
}

unsafe fn apply_profile_bindings(
    prev_registered: &mut Vec<i32>,
    osd_queue: &rustwin_vram::ipc::OsdRingQueue,
    rt: &HotkeyRuntimeState,
    notify_conflicts: bool,
) {
    for id in prev_registered.drain(..) {
        unsafe {
            let _ = UnregisterHotKey(0, id);
        }
    }
    let manifest = crate::read_effective_manifest_config(&rustwin_vram::data_dir());
    let configured = HotkeyProfile::parse(&manifest.hotkeys_profile);
    let altgr = rustwin_vram::os_native::detect_altgr_keyboard_layout();
    let effective = configured.effective(altgr);

    let module_flags = HotkeyModuleFlags {
        snip_annotate: manifest.snip_annotate,
        snip_ctrl_shift_s: manifest.snip_ctrl_shift_s,
        palette_hotkeys: manifest.palette_hotkeys,
        ai_ecosystem: manifest.ai_ecosystem,
    };
    let bindings = filter_bindings_for_modules(build_bindings(effective), module_flags);
    let mut status_lines = Vec::with_capacity(bindings.len() + 2);
    let mut optional_notes = Vec::new();
    let mut entries = Vec::with_capacity(bindings.len() + 2);
    let mut failed_labels: Vec<String> = Vec::new();

    for (id, label, mods, vk) in bindings {
        let (actual_label, ok, err) =
            register_hotkey_with_fallback(id, label, mods, vk, |rid, rmods, rvk| unsafe {
                if RegisterHotKey(0, rid, rmods, rvk) != 0 {
                    Ok(())
                } else {
                    Err(GetLastError())
                }
            });
        if ok {
            prev_registered.push(id);
            status_lines.push(format!("{id}\t{actual_label}\t1\t0"));
        } else {
            status_lines.push(format!("{id}\t{actual_label}\t0\t{err}"));
            failed_labels.push(actual_label.to_string());
        }
        entries.push(HotkeyEntry {
            id,
            label: actual_label,
            ok,
            err,
        });
    }

    // Best-effort bare PrintScreen capture binding (non-fatal if Windows Snipping Tool or another app holds it)
    if effective != HotkeyProfile::Off {
        if module_flags.snip_annotate {
            if unsafe { RegisterHotKey(0, HOTKEY_SNIP_PRTSC, MOD_NOREPEAT, VK_SNAPSHOT) } != 0 {
                prev_registered.push(HOTKEY_SNIP_PRTSC);
                let lbl = "PrintScreen (Snip Editor)";
                status_lines.push(format!("{HOTKEY_SNIP_PRTSC}\t{lbl}\t1\t0"));
                entries.push(HotkeyEntry {
                    id: HOTKEY_SNIP_PRTSC,
                    label: lbl,
                    ok: true,
                    err: 0,
                });
            } else {
                let err = unsafe { GetLastError() };
                optional_notes.push(format!(
                    "# optional_skipped={HOTKEY_SNIP_PRTSC}\tPrintScreen (Snip Editor)\terr={err}"
                ));
            }
        }

        // Best-effort Panic Rescue hotkey (`Ctrl+Win+Esc`): instantly restores stock Windows 11 look
        // (`look_mode = "classic"`). Silently skipped if the OS refuses registration — never fails startup.
        if unsafe { RegisterHotKey(0, HK_PANIC_CLASSIC, PANIC_CLASSIC_MODS, PANIC_CLASSIC_VK) } != 0
        {
            prev_registered.push(HK_PANIC_CLASSIC);
            let lbl = "Ctrl+Win+Esc (Classic Rescue)";
            status_lines.push(format!("{HK_PANIC_CLASSIC}\t{lbl}\t1\t0"));
            entries.push(HotkeyEntry {
                id: HK_PANIC_CLASSIC,
                label: lbl,
                ok: true,
                err: 0,
            });
        } else {
            let err = unsafe { GetLastError() };
            optional_notes.push(format!(
                "# optional_skipped={HK_PANIC_CLASSIC}\tCtrl+Win+Esc (Classic Rescue)\terr={err}"
            ));
        }
    }

    if let Ok(mut g) = rt.snap.lock() {
        g.generation = g.generation.wrapping_add(1);
        g.configured = configured;
        g.effective = effective;
        g.altgr_detected = altgr;
        g.snip_annotate = module_flags.snip_annotate && effective != HotkeyProfile::Off;
        g.snip_ctrl_shift_s = module_flags.snip_annotate
            && module_flags.snip_ctrl_shift_s
            && effective != HotkeyProfile::Off;
        g.palette_hotkeys = module_flags.palette_hotkeys && effective != HotkeyProfile::Off;
        g.registered_count = prev_registered.len();
        g.failed_count = failed_labels.len();
        g.conflicts = failed_labels.clone();
        g.entries = entries;
        rt.cv.notify_all();
    }

    write_hotkey_status_file(effective, altgr, &status_lines, &optional_notes);
    if notify_conflicts && !failed_labels.is_empty() {
        let mut summary = failed_labels.join(", ");
        if summary.chars().count() > 96 {
            summary = summary.chars().take(95).collect::<String>() + "…";
        }
        osd_queue.push(rustwin_vram::ipc::OsdEvent {
            title: format!("КОНФЛИКТ ХОТКЕЕВ ({})", failed_labels.len()),
            value: summary,
            pct: 100,
            tone: "amber".into(),
        });
    }
}

impl HotkeyGuard {
    pub fn spawn(
        osd_queue: Arc<rustwin_vram::ipc::OsdRingQueue>,
        win_ops: Arc<crate::win_ops::WinOpsState>,
        anticheat_flag: &'static AtomicBool,
        on_pins_changed: Arc<dyn Fn(u32) + Send + Sync>,
        on_panic_classic: Arc<dyn Fn() + Send + Sync>,
    ) -> Arc<Self> {
        let (tx, rx) = mpsc::sync_channel::<Option<u32>>(1);
        let state = Arc::new(HotkeyRuntimeState::default());
        let rt_clone = Arc::clone(&state);

        let handle = std::thread::Builder::new()
            .name("rustwind-hotkey".into())
            .spawn(move || unsafe {
                let mut msg: Msg = zeroed();
                let _ = PeekMessageW(&mut msg, 0, 0, 0, PM_NOREMOVE);
                let clip_owner_hwnd = create_clip_owner_window();
                // Publish TID immediately after message queue creation so Drop/reload never deadlock
                let _ = tx.send(Some(GetCurrentThreadId()));

                let mut registered: Vec<i32> = Vec::with_capacity(48);
                apply_profile_bindings(&mut registered, &osd_queue, &rt_clone, true);

                while GetMessageW(&mut msg, 0, 0, 0) > 0 {
                    if msg.message == WM_APP_RELOAD {
                        apply_profile_bindings(&mut registered, &osd_queue, &rt_clone, false);
                        continue;
                    }
                    if msg.message == WM_HOTKEY {
                        match msg.wparam as i32 {
                            HOTKEY_TASKMGR_END | HOTKEY_TASKMGR_T => {
                                if resolve_sibling_exe("rustwin-hub.exe").is_file() {
                                    spawn_helper("rustwin-hub.exe", &["--tab", "processes"], false);
                                } else {
                                    spawn_helper("rustwin.exe", &["taskmgr"], true);
                                }
                            }
                            HOTKEY_PALETTE => {
                                spawn_helper("rustwin-palette.exe", &[], false);
                            }
                            HOTKEY_WINDOW_SWITCHER => {
                                spawn_helper("rustwin-palette.exe", &["--windows"], false);
                            }
                            HOTKEY_CLIPBOARD_PICKER => {
                                spawn_helper("rustwin-palette.exe", &["--clip"], false);
                            }
                            HOTKEY_AI_HUB => {
                                spawn_helper("rustwin.exe", &["ai-ui"], true);
                            }
                            HOTKEY_AI_PALETTE => {
                                spawn_helper("rustwin-palette.exe", &["--ai"], false);
                            }
                            HOTKEY_QUICK_SETTINGS => {
                                spawn_helper("rustwin-bar.exe", &["--toggle-qs"], false);
                            }
                            HOTKEY_TILE_LEFT => { let _ = tile_foreground(TileTarget::Left); }
                            HOTKEY_TILE_RIGHT => { let _ = tile_foreground(TileTarget::Right); }
                            HOTKEY_TILE_MAX => { let _ = tile_foreground(TileTarget::MaxToggle); }
                            HOTKEY_TILE_CENTER => { let _ = tile_foreground(TileTarget::Center); }
                            HOTKEY_TILE_TL => { let _ = tile_foreground(TileTarget::TopLeft); }
                            HOTKEY_TILE_TR => { let _ = tile_foreground(TileTarget::TopRight); }
                            HOTKEY_TILE_BL => { let _ = tile_foreground(TileTarget::BottomLeft); }
                            HOTKEY_TILE_BR => { let _ = tile_foreground(TileTarget::BottomRight); }
                            HOTKEY_MIC_MUTE => {
                                spawn_helper("rustwin.exe", &["audio", "mic", "toggle"], true);
                            }
                            HOTKEY_DND_TOGGLE => {
                                spawn_helper("rustwin.exe", &["notify", "dnd", "toggle"], true);
                            }
                            id @ (HOTKEY_DESK_1..=HOTKEY_DESK_6) => {
                                let desk = (id - HOTKEY_DESK_1 + 1) as u8;
                                if rustwin_vram::vdesk::switch_desktop(desk).is_ok() {
                                    osd_queue.push(rustwin_vram::ipc::OsdEvent {
                                        title: format!("СТОЛ {desk}"),
                                        value: rustwin_vram::vdesk::desktop_name(desk).into(),
                                        pct: (desk as u32 * 100) / 6,
                                        tone: "cyan".into(),
                                    });
                                }
                            }
                            id @ (HOTKEY_DESK_MOVE_1..=HOTKEY_DESK_MOVE_6) => {
                                let desk = (id - HOTKEY_DESK_MOVE_1 + 1) as u8;
                                if rustwin_vram::vdesk::move_foreground_to_desktop(desk) == Ok(true) {
                                    osd_queue.push(rustwin_vram::ipc::OsdEvent {
                                        title: format!("ОКНО → СТОЛ {desk}"),
                                        value: rustwin_vram::vdesk::desktop_name(desk).into(),
                                        pct: (desk as u32 * 100) / 6,
                                        tone: "amber".into(),
                                    });
                                }
                            }
                            HOTKEY_DESK_PIN => {
                                if let Ok(pinned) = rustwin_vram::vdesk::toggle_pin_foreground() {
                                    osd_queue.push(rustwin_vram::ipc::OsdEvent {
                                        title: "ЗАКРЕПЛЕНИЕ ОКНА".into(),
                                        value: if pinned { "НА ВСЕХ СТОЛАХ".into() } else { "ОТКРЕПЛЕНО".into() },
                                        pct: if pinned { 100 } else { 0 },
                                        tone: if pinned { "green".into() } else { "amber".into() },
                                    });
                                }
                            }
                            HOTKEY_OCR_SNIP => spawn_helper("rustwin-palette.exe", &["--ocr"], false),
                            HOTKEY_DIALOG_JUMP => {
                                let fg = rustwin_vram::dialog_jump::foreground_window_hwnd();
                                let fg_s = fg.to_string();
                                spawn_helper(
                                    "rustwin-palette.exe",
                                    &["--dialog-jump", &fg_s],
                                    false,
                                );
                            }
                            HOTKEY_PIN_TOPMOST => {
                                let _ = win_ops.toggle_pin_foreground(
                                    anticheat_flag.load(Ordering::Acquire),
                                    &osd_queue,
                                );
                                on_pins_changed(win_ops.pinned_count());
                            }
                            HOTKEY_SAME_APP_CYCLE => {
                                let _ = win_ops.cycle_same_app_foreground();
                            }
                            HOTKEY_PLAIN_PASTE => {
                                win_ops.paste_plain_text(
                                    clip_owner_hwnd,
                                    anticheat_flag.load(Ordering::Acquire),
                                    &osd_queue,
                                );
                            }
                            HOTKEY_SCRATCHPAD => {
                                spawn_helper("rustwin-palette.exe", &["--note"], false);
                            }
                            HOTKEY_SNIP_PRIMARY | HOTKEY_SNIP_FALLBACK | HOTKEY_SNIP_PRTSC => {
                                spawn_helper("rustwin-palette.exe", &["--snip"], false);
                            }
                            HK_PANIC_CLASSIC => {
                                on_panic_classic();
                            }
                            #[cfg(feature = "ai-ecosystem")]
                            HOTKEY_VOICE_PTT => spawn_helper("rustwin.exe", &["voice", "listen", "5"], true),
                            #[cfg(feature = "ai-ecosystem")]
                            HOTKEY_ASK_MEI => {
                                if let Some(native_mei) = rustwin_vram::paths::resolve_mei_exe() {
                                    let _ = rustwin_vram::nt_basis::spawn_medium_integrity(
                                        &native_mei,
                                        &["--quick", "--autostart-core"],
                                        false,
                                    );
                                } else {
                                    spawn_helper("rustwin.exe", &["ask-mei"], true);
                                }
                                osd_queue.push(rustwin_vram::ipc::OsdEvent {
                                    title: "MEI".into(),
                                    value: "NATIVE 0-VRAM".into(),
                                    pct: 100,
                                    tone: "cyan".into(),
                                });
                            }
                            _ => {}
                        }
                    }
                }
                for id in registered {
                    let _ = UnregisterHotKey(0, id);
                }
                if clip_owner_hwnd != 0 {
                    let _ = DestroyWindow(clip_owner_hwnd);
                }
            })
            .ok();

        let tid = if handle.is_some() {
            rx.recv_timeout(Duration::from_secs(2)).ok().flatten()
        } else {
            None
        };
        Arc::new(Self {
            tid: Mutex::new(tid),
            state,
            handle: Mutex::new(handle),
        })
    }

    /// Triggers a synchronized live unregister + re-register of hotkeys from `rustwin-os.toml`.
    pub fn reload(&self) {
        let prev_gen = self
            .state
            .snap
            .lock()
            .map_or(0, |g| g.generation);
        let tid = self.tid.lock().ok().and_then(|g| *g);
        let Some(id) = tid else {
            return;
        };
        unsafe {
            let _ = PostThreadMessageW(id, WM_APP_RELOAD, 0, 0);
        }
        if let Ok(mut g) = self.state.snap.lock() {
            let deadline = std::time::Instant::now() + Duration::from_millis(800);
            while g.generation == prev_gen {
                let Some(rem) = deadline.checked_duration_since(std::time::Instant::now()) else {
                    break;
                };
                match self.state.cv.wait_timeout(g, rem) {
                    Ok((guard, _)) => g = guard,
                    Err(_) => break,
                }
            }
        }
    }

    pub fn status_json(&self) -> String {
        let s = self
            .state
            .snap
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        let conflicts_json: Vec<String> = s
            .conflicts
            .iter()
            .map(|c| format!("\"{}\"", rustwin_vram::json_escape(c)))
            .collect();
        let entries_json: Vec<String> = s
            .entries
            .iter()
            .map(|e| {
                format!(
                    "{{\"id\":{},\"label\":\"{}\",\"ok\":{},\"err\":{}}}",
                    e.id,
                    rustwin_vram::json_escape(e.label),
                    e.ok,
                    e.err
                )
            })
            .collect();
        format!(
            "{{\"ok\":true,\"configured\":\"{}\",\"effective\":\"{}\",\"altgr_detected\":{},\"snip_annotate\":{},\"snip_ctrl_shift_s\":{},\"palette_hotkeys\":{},\"registered\":{},\"failed\":{},\"conflicts\":[{}],\"entries\":[{}]}}",
            s.configured.as_str(),
            s.effective.as_str(),
            s.altgr_detected,
            s.snip_annotate,
            s.snip_ctrl_shift_s,
            s.palette_hotkeys,
            s.registered_count,
            s.failed_count,
            conflicts_json.join(","),
            entries_json.join(","),
        )
    }
}

impl Drop for HotkeyGuard {
    fn drop(&mut self) {
        if let Ok(mut g) = self.tid.lock()
            && let Some(id) = g.take()
        {
            unsafe {
                let _ = PostThreadMessageW(id, WM_QUIT, 0, 0);
            }
        }
        if let Ok(mut h) = self.handle.lock()
            && let Some(join) = h.take()
        {
            let _ = join.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_profile_never_binds_ctrl_alt_letters_or_ctrl_shift_space() {
        let safe = build_bindings(HotkeyProfile::Safe);
        let expected_len = if cfg!(feature = "ai-ecosystem") { 20 } else { 18 };
        assert_eq!(safe.len(), expected_len);
        let ctrl_alt = MOD_CONTROL | MOD_ALT | MOD_NOREPEAT;
        let ctrl_shift = MOD_CONTROL | MOD_SHIFT | MOD_NOREPEAT;
        let ctrl_shift_alt = MOD_CONTROL | MOD_SHIFT | MOD_ALT | MOD_NOREPEAT;
        let win_alt = MOD_WIN | MOD_ALT | MOD_NOREPEAT;
        let win_ctrl = MOD_WIN | MOD_CONTROL | MOD_NOREPEAT;
        let win_ctrl_alt = MOD_WIN | MOD_CONTROL | MOD_ALT | MOD_NOREPEAT;
        let win_shift_alt = MOD_WIN | MOD_SHIFT | MOD_ALT | MOD_NOREPEAT;

        let mut seen_chords = std::collections::HashSet::new();
        let mut seen_ids = std::collections::HashSet::new();
        for &(id, label, mods, vk) in &safe {
            assert!(
                seen_ids.insert(id),
                "Safe profile contains duplicate hotkey id {id}: {label}"
            );
            assert!(
                seen_chords.insert((mods, vk)),
                "Safe profile contains colliding chord ({mods:#x}, {vk:#x}): {label}"
            );
            let is_letter_or_digit = (0x30..=0x39).contains(&vk) || (0x41..=0x5A).contains(&vk);
            let is_arrow_or_fn = matches!(vk, VK_LEFT | VK_RIGHT | VK_UP | VK_DOWN | VK_F1..=VK_F6);
            assert!(
                !((mods == ctrl_alt || mods == ctrl_shift_alt) && (is_letter_or_digit || is_arrow_or_fn)),
                "Safe profile must NOT steal AltGr/IDE Ctrl+Alt bindings: {label}"
            );
            assert!(
                !(mods == ctrl_shift && vk == VK_SPACE),
                "Safe profile must NOT steal IDE Ctrl+Shift+Space: {label}"
            );
            // Regression: Xbox Game Bar (T/W/M/R/G/B), Win11 Calendar (D), and Win11 Mic Mute (K)
            // reserve Win+Alt+<key> -> error 1409.
            assert!(
                !(mods == win_alt && matches!(vk, VK_T | VK_W | VK_M | VK_R | VK_K | 0x47 | 0x42 | 0x44)),
                "Safe profile must NOT collide with Windows 11 / Xbox Game Bar Win+Alt chords: {label}"
            );
        }
        // Verify exact daily superpower chords + Ctrl+Shift+S primary Snip Editor + Win+Alt+N DND
        assert!(safe.iter().any(|&(id, _, m, v)| id == HOTKEY_PIN_TOPMOST && m == win_ctrl && v == VK_T));
        assert!(safe.iter().any(|&(id, _, m, v)| id == HOTKEY_SAME_APP_CYCLE && m == win_alt && v == VK_OEM_3));
        assert!(safe.iter().any(|&(id, _, m, v)| id == HOTKEY_PLAIN_PASTE && m == win_ctrl_alt && v == VK_V));
        assert!(safe.iter().any(|&(id, _, m, v)| id == HOTKEY_SCRATCHPAD && m == win_alt && v == VK_J));
        assert!(safe.iter().any(|&(id, _, m, v)| id == HOTKEY_DIALOG_JUMP && m == win_alt && v == VK_F));
        assert!(safe.iter().any(|&(id, _, m, v)| id == HOTKEY_SNIP_PRIMARY && m == ctrl_shift && v == VK_S));
        assert!(safe.iter().any(|&(id, _, m, v)| id == HOTKEY_SNIP_FALLBACK && m == win_shift_alt && v == VK_S));
        assert_eq!(
            safe.iter().filter(|&&(_, _, m, v)| m == win_alt && v == VK_N).count(),
            1,
            "Win+Alt+N must remain uniquely bound to DND toggle"
        );
        assert!(build_bindings(HotkeyProfile::Off).is_empty());
        assert_eq!(HotkeyProfile::Auto.effective(true), HotkeyProfile::Safe);
        assert_eq!(HotkeyProfile::Auto.effective(false), HotkeyProfile::Safe);
        assert_eq!(HotkeyProfile::Classic.effective(false), HotkeyProfile::Classic);
    }

    #[test]
    fn pin_topmost_falls_back_to_win_alt_t_on_error_1409() {
        let win_ctrl = MOD_WIN | MOD_CONTROL | MOD_NOREPEAT;
        let win_alt = MOD_WIN | MOD_ALT | MOD_NOREPEAT;
        let mut attempts = Vec::new();
        let (bound_label, ok, err) = register_hotkey_with_fallback(
            HOTKEY_PIN_TOPMOST,
            "Win+Ctrl+T (Pin Topmost)",
            win_ctrl,
            VK_T,
            |_id, m, v| {
                attempts.push((m, v));
                if m == win_ctrl {
                    Err(ERROR_HOTKEY_ALREADY_REGISTERED)
                } else if m == win_alt && v == VK_T {
                    Ok(())
                } else {
                    Err(ERROR_HOTKEY_ALREADY_REGISTERED)
                }
            },
        );
        assert!(ok);
        assert_eq!(err, 0);
        assert_eq!(bound_label, "Win+Alt+T (Pin Topmost)");
        assert_eq!(attempts, vec![(win_ctrl, VK_T), (win_alt, VK_T)]);
    }

    #[test]
    fn panic_classic_hotkey_id_and_chord_are_unique_and_non_colliding() {
        assert_eq!(PANIC_CLASSIC_MODS, MOD_CONTROL | MOD_WIN | MOD_NOREPEAT);
        assert_eq!(PANIC_CLASSIC_VK, 0x1B);
        assert_ne!(HK_PANIC_CLASSIC, HOTKEY_SNIP_PRTSC);

        for profile in [HotkeyProfile::Safe, HotkeyProfile::Classic] {
            let binds = build_bindings(profile);
            assert!(
                binds.iter().all(|&(id, _, _, _)| id != HK_PANIC_CLASSIC),
                "HK_PANIC_CLASSIC id must not collide with {:?} bindings",
                profile
            );
            assert!(
                binds
                    .iter()
                    .all(|&(_, _, mods, vk)| !(mods == PANIC_CLASSIC_MODS && vk == PANIC_CLASSIC_VK)),
                "Ctrl+Win+Esc must not collide with {:?} chords",
                profile
            );
        }
    }

    #[test]
    fn snip_annotate_and_palette_hotkeys_toggles_gate_exact_bindings() {
        // Default keeps Ctrl+Shift+S free for Save As across all apps; opt-in via snip_ctrl_shift_s=true.
        assert!(!HotkeyModuleFlags::default().snip_ctrl_shift_s);
        for profile in [HotkeyProfile::Safe, HotkeyProfile::Classic] {
            let all = filter_bindings_for_modules(
                build_bindings(profile),
                HotkeyModuleFlags {
                    snip_annotate: true,
                    snip_ctrl_shift_s: true,
                    palette_hotkeys: true,
                    ai_ecosystem: false,
                },
            );
            assert!(all.iter().any(|&(id, _, _, _)| id == HOTKEY_SNIP_PRIMARY));
            assert!(all.iter().any(|&(id, _, _, _)| id == HOTKEY_SNIP_FALLBACK));
            assert!(all.iter().any(|&(id, _, _, _)| id == HOTKEY_PALETTE));
            assert!(all.iter().any(|&(id, _, _, _)| id == HOTKEY_WINDOW_SWITCHER));
            assert!(all.iter().any(|&(id, _, _, _)| id == HOTKEY_OCR_SNIP));
            assert!(all.iter().any(|&(id, _, _, _)| id == HOTKEY_SCRATCHPAD));

            // Opting out of Ctrl+Shift+S removes HOTKEY_SNIP_PRIMARY while keeping Win+Shift+Alt+S!
            let no_ctrl_shift_s = filter_bindings_for_modules(
                build_bindings(profile),
                HotkeyModuleFlags {
                    snip_annotate: true,
                    snip_ctrl_shift_s: false,
                    palette_hotkeys: true,
                    ai_ecosystem: false,
                },
            );
            assert!(no_ctrl_shift_s.iter().all(|&(id, _, _, _)| id != HOTKEY_SNIP_PRIMARY));
            assert!(no_ctrl_shift_s.iter().any(|&(id, _, _, _)| id == HOTKEY_SNIP_FALLBACK));

            let no_snip = filter_bindings_for_modules(
                build_bindings(profile),
                HotkeyModuleFlags {
                    snip_annotate: false,
                    snip_ctrl_shift_s: true,
                    palette_hotkeys: true,
                    ai_ecosystem: false,
                },
            );
            assert!(no_snip.iter().all(|&(id, _, _, _)| {
                !matches!(id, HOTKEY_SNIP_PRIMARY | HOTKEY_SNIP_FALLBACK | HOTKEY_SNIP_PRTSC)
            }));
            assert!(no_snip.iter().any(|&(id, _, _, _)| id == HOTKEY_PALETTE));
            assert!(no_snip.iter().any(|&(id, _, _, _)| id == HOTKEY_TASKMGR_END));

            let no_palette = filter_bindings_for_modules(
                build_bindings(profile),
                HotkeyModuleFlags {
                    snip_annotate: true,
                    snip_ctrl_shift_s: true,
                    palette_hotkeys: false,
                    ai_ecosystem: false,
                },
            );
            assert!(no_palette.iter().all(|&(id, _, _, _)| {
                !matches!(
                    id,
                    HOTKEY_PALETTE
                        | HOTKEY_WINDOW_SWITCHER
                        | HOTKEY_OCR_SNIP
                        | HOTKEY_SCRATCHPAD
                        | HOTKEY_DIALOG_JUMP
                )
            }));
            assert!(no_palette.iter().any(|&(id, _, _, _)| id == HOTKEY_SNIP_PRIMARY));
            assert!(no_palette.iter().any(|&(id, _, _, _)| id == HOTKEY_TASKMGR_END));
        }
    }
}
