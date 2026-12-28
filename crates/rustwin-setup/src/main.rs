// SPDX-License-Identifier: Apache-2.0
//! `rustwin-setup` — Native Zero-VRAM Win32 GUI 3-Screen Wizard Installer & 0-Diff Uninstaller for RustWin OS.
//!
//! Security & Reliability Invariants:
//! - Strictly separates **User Scope** (`%LOCALAPPDATA%\RustWin`, strictly Medium-IL — REFUSES
//!   elevated execution to prevent Medium->High IL hijacking) from **Machine Scope**
//!   (`%ProgramFiles%\RustWin`, strictly Admin-only).
//! - Fail-closed NTFS junction / reparse-point guard (`FILE_ATTRIBUTE_REPARSE_POINT`) checked on
//!   target root, ancestors, subdirectories, manifest entries, and binaries before every write,
//!   delete, or launch.
//! - Graceful `WM_CLOSE` before `TerminateProcess`; NEVER kills `rustwin-pad.exe` (aborts cleanly
//!   if an unsaved RustWin Pad window remains open).
//! - Owned file manifest (`installed-manifest.txt`) guarantees 0-diff removal of RustWin files
//!   without ever blanket-deleting foreign user files (`remove_dir` only, never `remove_dir_all`).
//! - Zero High-IL -> Medium-IL LPE on Machine-Scope uninstall: delegates `mode stock`, `look classic`,
//!   and `mcp-setup --uninstall` strictly through `spawn_medium_integrity_wait_timeout`.
//! - Non-blocking background `std::thread` execution for Install / Uninstall / Restore Windows.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod bundle;
mod render;
mod replace;

use std::cell::RefCell;
use std::collections::HashSet;
use std::ffi::{OsStr, OsString, c_void};
use std::fs;
use std::io::ErrorKind;
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::MetadataExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::ptr::{null, null_mut};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustwin_vram::suite_catalog::{self, PaidIncumbents, SuitePack};

use crate::render::{DEFAULT_H_DIP, DEFAULT_W_DIP, Rect, compute_packs_viewport, dip};

const SETUP_CLASS: &str = "RustWinSetupWndClass";
pub(crate) const VERSION: &str = env!("CARGO_PKG_VERSION");
const MANIFEST_FILE: &str = "installed-manifest.txt";
const SUPERVISOR_TASK_NAME: &str = "RustWin OS Core Supervisor";
const MB_OK: u32 = 0x0000_0000;
const MB_YESNO: u32 = 0x0000_0004;
const MB_YESNOCANCEL: u32 = 0x0000_0003;
const MB_ICONQUESTION: u32 = 0x0000_0020;
const IDCANCEL: i32 = 2;
const MB_ICONERROR: u32 = 0x0000_0010;
const MB_ICONWARNING: u32 = 0x0000_0030;
const MB_DEFBUTTON2: u32 = 0x0000_0100;
const IDYES: i32 = 6;

const CORE_BINS: &[&str] = &[
    "rustwin.exe",
    "rustwind.exe",
    "rustwin-bar.exe",
    "rustwin-hub.exe",
    "rustwin-palette.exe",
    "rustwin-pad.exe",
    "rustwin-mcp.exe",
];

const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
const INVALID_HANDLE_VALUE: isize = -1;
const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
const PROCESS_TERMINATE: u32 = 0x0001;
const SYNCHRONIZE: u32 = 0x0010_0000;
const WAIT_OBJECT_0: u32 = 0;
const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_DIR_NOT_EMPTY: i32 = 145;

const HKEY_CURRENT_USER: isize = -2147483647isize;
const HKEY_LOCAL_MACHINE: isize = -2147483646isize;
const KEY_READ: u32 = 0x20019;
const KEY_SET_VALUE: u32 = 0x0002;
const KEY_WRITE: u32 = 0x20006;
const KEY_WOW64_64KEY: u32 = 0x0100;
const REG_SZ: u32 = 1;
const REG_EXPAND_SZ: u32 = 2;
const REG_DWORD: u32 = 4;
const ATTACH_PARENT_PROCESS: u32 = 0xFFFF_FFFF;
const HWND_BROADCAST: isize = 0xFFFF;
const WM_DESTROY: u32 = 0x0002;
const WM_SIZE: u32 = 0x0005;
const WM_PAINT: u32 = 0x000F;
const WM_CLOSE: u32 = 0x0010;
const WM_ERASEBKGND: u32 = 0x0014;
const WM_SETTINGCHANGE: u32 = 0x001A;
const WM_SETCURSOR: u32 = 0x0020;
const WM_DISPLAYCHANGE: u32 = 0x007E;
const WM_SETICON: u32 = 0x0080;
const WM_KEYDOWN: u32 = 0x0100;
const WM_MOUSEMOVE: u32 = 0x0200;
const WM_LBUTTONDOWN: u32 = 0x0201;
const WM_LBUTTONUP: u32 = 0x0202;
const WM_MOUSEWHEEL: u32 = 0x020A;
const WM_CAPTURECHANGED: u32 = 0x0215;
const WM_DPICHANGED: u32 = 0x02E0;
const WM_APP_SETUP_PROGRESS: u32 = 0x8010;
const WM_APP_SETUP_DONE: u32 = 0x8011;

const HTCLIENT: isize = 1;
const MK_LBUTTON: usize = 0x0001;

const VK_RETURN: usize = 0x0D;
const VK_ESCAPE: usize = 0x1B;
const VK_PRIOR: usize = 0x21;
const VK_NEXT: usize = 0x22;
const VK_UP: usize = 0x26;
const VK_DOWN: usize = 0x28;

const SMTO_ABORTIFHUNG: u32 = 0x0002;
const COINIT_APARTMENTTHREADED: u32 = 0x2;
const CLSCTX_INPROC_SERVER: u32 = 0x1;
const SW_SHOWNORMAL: i32 = 1;
const SW_SHOW: i32 = 5;
const SWP_NOSIZE: u32 = 0x0001;
const SWP_NOMOVE: u32 = 0x0002;
const SWP_NOZORDER: u32 = 0x0004;
const SWP_NOACTIVATE: u32 = 0x0010;
const SWP_FRAMECHANGED: u32 = 0x0020;

const WS_OVERLAPPED: u32 = 0x0000_0000;
const WS_CAPTION: u32 = 0x00C0_0000;
const WS_SYSMENU: u32 = 0x0008_0000;
const WS_MINIMIZEBOX: u32 = 0x0002_0000;
const CS_HREDRAW: u32 = 0x0002;
const CS_VREDRAW: u32 = 0x0001;
const IDC_ARROW: usize = 32512;
const IDC_HAND: usize = 32649;
const IMAGE_ICON: u32 = 1;
const LR_LOADFROMFILE: u32 = 0x0010;
const LR_DEFAULTSIZE: u32 = 0x0040;
const DWMWA_USE_IMMERSIVE_DARK_MODE_BEFORE_20H1: u32 = 19;
const DWMWA_USE_IMMERSIVE_DARK_MODE: u32 = 20;
const DWMWA_WINDOW_CORNER_PREFERENCE: u32 = 33;
const DWMWCP_ROUND: u32 = 2;
const SPI_GETWORKAREA: u32 = 0x0030;
const GWLP_USERDATA: i32 = -21;
const NULL_BRUSH: i32 = 5;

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
struct PaintStruct {
    hdc: isize,
    f_erase: i32,
    rc_paint: Rect,
    f_restore: i32,
    f_inc_update: i32,
    rgb_reserved: [u8; 32],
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
struct ProcessEntry32W {
    dw_size: u32,
    cnt_usage: u32,
    th32_process_id: u32,
    th32_default_heap_id: usize,
    th32_module_id: u32,
    cnt_threads: u32,
    th32_parent_process_id: u32,
    pc_pri_class_base: i32,
    dw_flags: u32,
    sz_exe_file: [u16; 260],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

const CLSID_SHELL_LINK: Guid = Guid {
    data1: 0x0002_1401,
    data2: 0x0000,
    data3: 0x0000,
    data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
};
const IID_I_SHELL_LINK_W: Guid = Guid {
    data1: 0x0002_14F9,
    data2: 0x0000,
    data3: 0x0000,
    data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
};
const IID_I_PERSIST_FILE: Guid = Guid {
    data1: 0x0000_010B,
    data2: 0x0000,
    data3: 0x0000,
    data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
};
const FOLDERID_LOCAL_APPDATA: Guid = Guid {
    data1: 0xF1B3_2785,
    data2: 0x6FBA,
    data3: 0x4FCF,
    data4: [0x9D, 0x55, 0x7B, 0x8E, 0x7F, 0x15, 0x70, 0x91],
};
const FOLDERID_PROGRAM_FILES: Guid = Guid {
    data1: 0x905E_63B6,
    data2: 0xC1BF,
    data3: 0x494E,
    data4: [0xB2, 0x9C, 0x65, 0xB7, 0x32, 0xD3, 0xD2, 0x1A],
};
const FOLDERID_PROGRAM_DATA: Guid = Guid {
    data1: 0x62AB_5D82,
    data2: 0xFDC1,
    data3: 0x4DC3,
    data4: [0xA9, 0xDD, 0x07, 0x0D, 0x1D, 0x49, 0x5D, 0x97],
};
const FOLDERID_PROGRAMS: Guid = Guid {
    data1: 0xA77F_5D77,
    data2: 0x2E2B,
    data3: 0x44C3,
    data4: [0xA6, 0xA2, 0xAB, 0xA6, 0x01, 0x05, 0x4A, 0x51],
};
const FOLDERID_COMMON_PROGRAMS: Guid = Guid {
    data1: 0x0139_D44E,
    data2: 0x6AFE,
    data3: 0x49F2,
    data4: [0x86, 0x90, 0x3D, 0xAF, 0xCA, 0xE6, 0xFF, 0xB8],
};
const FOLDERID_STARTUP: Guid = Guid {
    data1: 0xB97D_20BB,
    data2: 0xF46A,
    data3: 0x4C97,
    data4: [0xBA, 0x10, 0x5E, 0x36, 0x08, 0x43, 0x08, 0x54],
};

type EnumWindowsProc = unsafe extern "system" fn(hwnd: isize, lparam: isize) -> i32;

const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn SetDefaultDllDirectories(directory_flags: u32) -> i32;
    fn GetModuleHandleW(name: *const u16) -> isize;
    fn GetUserDefaultUILanguage() -> u16;
    fn GetSystemDirectoryW(buf: *mut u16, size: u32) -> u32;
    fn AttachConsole(pid: u32) -> i32;
    fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> isize;
    fn Process32FirstW(snap: isize, entry: *mut ProcessEntry32W) -> i32;
    fn Process32NextW(snap: isize, entry: *mut ProcessEntry32W) -> i32;
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> isize;
    fn QueryFullProcessImageNameW(h: isize, flags: u32, buf: *mut u16, len: *mut u32) -> i32;
    fn TerminateProcess(h: isize, code: u32) -> i32;
    fn WaitForSingleObject(h: isize, ms: u32) -> u32;
    fn CloseHandle(h: isize) -> i32;
}

#[link(name = "ole32")]
unsafe extern "system" {
    fn CoInitializeEx(reserved: *mut c_void, coinit: u32) -> i32;
    fn CoUninitialize();
    fn CoTaskMemFree(pv: *mut c_void);
    fn CoCreateInstance(
        rclsid: *const Guid,
        outer: *mut c_void,
        ctx: u32,
        riid: *const Guid,
        ppv: *mut *mut c_void,
    ) -> i32;
}

#[link(name = "shell32")]
unsafe extern "system" {
    fn SHGetKnownFolderPath(rfid: *const Guid, flags: u32, token: isize, out: *mut *mut u16) -> i32;
    fn ShellExecuteW(
        hwnd: isize,
        verb: *const u16,
        file: *const u16,
        params: *const u16,
        dir: *const u16,
        show: i32,
    ) -> isize;
}

#[link(name = "user32")]
unsafe extern "system" {
    fn SetProcessDpiAwarenessContext(ctx: isize) -> i32;
    fn GetDpiForSystem() -> u32;
    fn GetDpiForWindow(hwnd: isize) -> u32;
    fn AdjustWindowRectExForDpi(
        lp_rect: *mut Rect,
        dw_style: u32,
        b_menu: i32,
        dw_ex_style: u32,
        dpi: u32,
    ) -> i32;
    fn SystemParametersInfoW(action: u32, param: u32, pv: *mut c_void, winini: u32) -> i32;
    fn LoadCursorW(hinst: isize, name: *const u16) -> isize;
    fn SetCursor(hcursor: isize) -> isize;
    fn SetCapture(hwnd: isize) -> isize;
    fn ReleaseCapture() -> i32;
    fn GetCursorPos(pt: *mut Point) -> i32;
    fn ScreenToClient(hwnd: isize, pt: *mut Point) -> i32;
    fn LoadImageW(hinst: isize, name: *const u16, ty: u32, cx: i32, cy: i32, fl: u32) -> isize;
    fn SendMessageW(hwnd: isize, msg: u32, wp: usize, lp: isize) -> isize;
    fn PostMessageW(hwnd: isize, msg: u32, wp: usize, lp: isize) -> i32;
    fn SendMessageTimeoutW(
        hwnd: isize,
        msg: u32,
        wp: usize,
        lp: isize,
        flags: u32,
        timeout: u32,
        res: *mut usize,
    ) -> isize;
    fn EnumWindows(cb: EnumWindowsProc, lparam: isize) -> i32;
    fn GetWindowThreadProcessId(hwnd: isize, pid: *mut u32) -> u32;
    fn IsWindowVisible(hwnd: isize) -> i32;
    fn IsWindowEnabled(hwnd: isize) -> i32;
    fn MessageBoxW(hwnd: isize, text: *const u16, caption: *const u16, utype: u32) -> i32;
    fn SetWindowPos(hwnd: isize, after: isize, x: i32, y: i32, cx: i32, cy: i32, flags: u32) -> i32;
    fn ShowWindow(hwnd: isize, cmd: i32) -> i32;
    fn DestroyWindow(hwnd: isize) -> i32;
    fn RegisterClassExW(wc: *const WndClassExW) -> u16;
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
    fn PostQuitMessage(code: i32);
    fn BeginPaint(hwnd: isize, ps: *mut PaintStruct) -> isize;
    fn EndPaint(hwnd: isize, ps: *const PaintStruct) -> i32;
    fn InvalidateRect(hwnd: isize, rc: *const Rect, erase: i32) -> i32;
    fn GetClientRect(hwnd: isize, rc: *mut Rect) -> i32;
    fn SetWindowLongPtrW(hwnd: isize, idx: i32, val: isize) -> isize;
    fn GetWindowLongPtrW(hwnd: isize, idx: i32) -> isize;
}

#[link(name = "gdi32")]
unsafe extern "system" {
    fn GetStockObject(idx: i32) -> isize;
}

#[link(name = "dwmapi")]
unsafe extern "system" {
    fn DwmSetWindowAttribute(hwnd: isize, attr: u32, val: *const c_void, cb: u32) -> i32;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn RegCreateKeyExW(
        h_key: isize,
        sub: *const u16,
        res: u32,
        cls: *const u16,
        opts: u32,
        sam: u32,
        sec: *const c_void,
        out: *mut isize,
        disp: *mut u32,
    ) -> u32;
    fn RegOpenKeyExW(h_key: isize, sub: *const u16, opts: u32, sam: u32, out: *mut isize) -> u32;
    fn RegQueryValueExW(
        h_key: isize,
        name: *const u16,
        res: *const u32,
        ty: *mut u32,
        data: *mut u8,
        cb: *mut u32,
    ) -> u32;
    fn RegSetValueExW(
        h_key: isize,
        name: *const u16,
        res: u32,
        ty: u32,
        data: *const u8,
        cb: u32,
    ) -> u32;
    fn RegDeleteValueW(h_key: isize, name: *const u16) -> u32;
    fn RegDeleteTreeW(h_key: isize, sub: *const u16) -> u32;
    fn RegCloseKey(h_key: isize) -> u32;
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

fn show_error_messagebox(hwnd: isize, ru: bool, msg: &str) {
    let title = to_wide_nul(if ru {
        "Ошибка RustWin OS Setup"
    } else {
        "RustWin OS Setup Error"
    });
    let body = to_wide_nul(msg);
    // SAFETY: `title` and `body` are NUL-terminated UTF-16 buffers valid for the call.
    unsafe {
        let _ = MessageBoxW(hwnd, body.as_ptr(), title.as_ptr(), MB_OK | MB_ICONERROR);
    }
}

/// Native confirmation dialog (`MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2`) before destructive GUI actions.
/// Caller MUST NOT hold any `RefCell<SetupApp>` borrow while invoking this modal dialog.
fn confirm_destructive_action(hwnd: isize, ru: bool, kind: AsyncJobKind) -> bool {
    let (title_s, body_s) = match (kind, ru) {
        (AsyncJobKind::Uninstall, true) => (
            "Подтверждение удаления RustWin OS",
            "Полностью удалить RustWin OS и вернуть стандартные настройки Windows?\n\nВаши личные файлы и установленные программы не будут затронуты.",
        ),
        (AsyncJobKind::Uninstall, false) => (
            "Confirm RustWin OS Uninstall",
            "Completely uninstall RustWin OS and restore standard Windows settings?\n\nYour personal files and applications will not be touched.",
        ),
        (AsyncJobKind::RestoreWindows, true) => (
            "Восстановление стандартного вида Windows",
            "Вернуть стандартный режим и внешний вид Windows?\n\nRustWin OS останется установленным — его можно снова включить в любой момент.",
        ),
        (AsyncJobKind::RestoreWindows, false) => (
            "Restore Standard Windows Look",
            "Restore standard Windows mode and visual look?\n\nRustWin OS will remain installed and can be re-enabled anytime.",
        ),
        (AsyncJobKind::Install, _) => return true,
    };
    let title = to_wide_nul(title_s);
    let body = to_wide_nul(body_s);
    // SAFETY: `title` and `body` are NUL-terminated UTF-16 buffers valid for the call.
    let rc = unsafe {
        MessageBoxW(
            hwnd,
            body.as_ptr(),
            title.as_ptr(),
            MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2,
        )
    };
    rc == IDYES
}

/// Single-read in-memory snapshot of `current_exe()` used for optional `--expect-sha256`
/// constant-time verification, embedded bundle extraction, and self-copy stub installation
/// (zero TOCTOU re-reads of `current_exe()` from disk).
struct SelfImage {
    path: PathBuf,
    bytes: Vec<u8>,
    expect_sha256: Option<[u8; 32]>,
}

fn load_and_verify_self_image(expect_sha256: Option<[u8; 32]>) -> Result<SelfImage, String> {
    let path = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let bytes = fs::read(&path).map_err(|e| format!("read installer exe: {e}"))?;
    if let Some(ref expected) = expect_sha256 {
        bundle::verify_sha256_bytes(&bytes, expected)?;
    }
    Ok(SelfImage {
        path,
        bytes,
        expect_sha256,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InstallScope {
    User,
    Machine,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SetupLook {
    Classic,
    Hybrid,
    Full,
}

impl SetupLook {
    fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "classic" | "windows" | "native" => Ok(Self::Classic),
            "hybrid" | "windows-plus" | "windows-visual" | "win-native" => Ok(Self::Hybrid),
            "full" | "rustwin" | "cosmic" => Ok(Self::Full),
            other => Err(format!(
                "invalid --look '{other}' (expected 'classic', 'hybrid', or 'full')"
            )),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Classic => "classic",
            Self::Hybrid => "hybrid",
            Self::Full => "full",
        }
    }

    pub(crate) fn enables_wings(self) -> bool {
        matches!(self, Self::Hybrid | Self::Full)
    }

    fn look_cli_args(self) -> &'static [&'static str] {
        match self {
            Self::Classic => &["look", "classic", "--no-theme"],
            Self::Hybrid => &["look", "hybrid", "--no-theme"],
            Self::Full => &["look", "full"],
        }
    }
}

fn known_folder_path(folder_id: &Guid) -> Option<PathBuf> {
    let mut ptr: *mut u16 = null_mut();
    // SAFETY: `SHGetKnownFolderPath` allocates a NUL-terminated UTF-16 string freed via `CoTaskMemFree`
    // even if the HRESULT indicates failure whenever `ptr` is non-null.
    let hr = unsafe { SHGetKnownFolderPath(folder_id, 0, 0, &mut ptr) };
    if ptr.is_null() {
        return None;
    }
    let path = if hr >= 0 {
        unsafe {
            let mut len = 0usize;
            while *ptr.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(ptr, len);
            let p = PathBuf::from(OsString::from_wide(slice));
            CoTaskMemFree(ptr.cast());
            Some(p)
        }
    } else {
        unsafe { CoTaskMemFree(ptr.cast()) };
        None
    };
    path.filter(|p| p.is_absolute())
}

fn program_data_rustwin_dir() -> PathBuf {
    known_folder_path(&FOLDERID_PROGRAM_DATA)
        .unwrap_or_else(|| {
            PathBuf::from(format!(
                "{}:\\ProgramData",
                rustwin_vram::paths::system_drive_letter()
            ))
        })
        .join("RustWin")
}

fn system32_dir() -> PathBuf {
    let mut buf = [0u16; 260];
    let n = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if n > 0 && n < buf.len() {
        let p = PathBuf::from(OsString::from_wide(&buf[..n]));
        if p.is_absolute() {
            return p;
        }
    }
    PathBuf::from(format!(
        "{}:\\Windows\\System32",
        rustwin_vram::paths::system_drive_letter()
    ))
}

fn same_file_path(a: &Path, b: &Path) -> bool {
    let norm = |p: &Path| {
        let can = fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
        can.to_string_lossy()
            .trim_start_matches(r"\\?\")
            .trim_end_matches(['\\', '/'])
            .to_lowercase()
    };
    norm(a) == norm(b)
}

fn validate_target_dir(target: &Path) -> Result<(), String> {
    if !target.is_absolute() {
        return Err(format!("Refusing non-absolute target dir: {}", target.display()));
    }
    if target.file_name().and_then(|n| n.to_str()) != Some("RustWin") {
        return Err(format!("Refusing unexpected target dir name: {}", target.display()));
    }
    if target.parent().is_none() || target.parent().and_then(Path::parent).is_none() {
        return Err(format!("Refusing root-level target dir: {}", target.display()));
    }
    if !is_safe_non_reparse_path(target) {
        return Err(format!("Refusing reparse point path: {}", target.display()));
    }
    Ok(())
}

impl InstallScope {
    fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "user" => Ok(Self::User),
            "machine" => Ok(Self::Machine),
            other => Err(format!("invalid --scope '{other}' (expected 'user' or 'machine')")),
        }
    }

    fn target_dir(self) -> PathBuf {
        match self {
            Self::User => known_folder_path(&FOLDERID_LOCAL_APPDATA)
                .map(|p| p.join("RustWin"))
                .unwrap_or_else(rustwin_vram::paths::local_appdata_root),
            Self::Machine => known_folder_path(&FOLDERID_PROGRAM_FILES)
                .unwrap_or_else(|| {
                    PathBuf::from(format!(
                        "{}:\\Program Files",
                        rustwin_vram::paths::system_drive_letter()
                    ))
                })
                .join("RustWin"),
        }
    }

    fn hive(self) -> isize {
        match self {
            Self::User => HKEY_CURRENT_USER,
            Self::Machine => HKEY_LOCAL_MACHINE,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Machine => "machine",
        }
    }
}

/// Fail-closed NTFS junction / symlink guard: rejects `FILE_ATTRIBUTE_REPARSE_POINT` on `path`
/// and all existing ancestors, and treats non-NotFound metadata errors as unsafe.
pub fn is_safe_non_reparse_path(path: &Path) -> bool {
    let mut cur = Some(path);
    while let Some(p) = cur {
        if p.parent().is_none() {
            break;
        }
        match fs::symlink_metadata(p) {
            Ok(meta) => {
                if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                    return false;
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(_) => return false,
        }
        cur = p.parent();
    }
    true
}

fn validate_scope_elevation(scope: InstallScope, elevated: bool) -> Result<(), String> {
    match (scope, elevated) {
        (InstallScope::Machine, false) => {
            Err("Machine scope (%ProgramFiles%\\RustWin) requires Administrator rights".into())
        }
        (InstallScope::User, true) => Err(
            "Refusing elevated operation on user-writable %LOCALAPPDATA%\\RustWin (run unelevated for User scope, or choose Machine scope)".into(),
        ),
        _ => Ok(()),
    }
}

fn find_source_dir(explicit: Option<&Path>) -> Result<PathBuf, String> {
    if let Some(p) = explicit {
        if p.join("rustwin.exe").is_file() {
            return Ok(p.to_path_buf());
        }
        return Err(format!("Source dir missing rustwin.exe: {}", p.display()));
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
        && dir.join("rustwin.exe").is_file()
    {
        return Ok(dir.to_path_buf());
    }
    Err(
        "rustwin.exe not found next to rustwin-setup.exe — extract the full ZIP archive first (Right-click -> Extract All) and run rustwin-setup.exe from the extracted folder"
            .into(),
    )
}

// ---------------- Graceful Process Shutdown (`WM_CLOSE` before `TerminateProcess`) ----------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StopPolicy {
    /// `rustwin-pad.exe` — NEVER call `TerminateProcess`; user may have unsaved documents open!
    GracefulOnlyRefuseKill,
    /// Background daemons/helpers — try `WM_CLOSE` first, fall back to `TerminateProcess`.
    GracefulThenTerminate,
}

fn is_rustwin_target_bin(exe_name_lower: &str) -> bool {
    matches!(
        exe_name_lower,
        "rustwin.exe"
            | "rustwind.exe"
            | "rustwin-bar.exe"
            | "rustwin-hub.exe"
            | "rustwin-palette.exe"
            | "rustwin-pad.exe"
            | "rustwin-mcp.exe"
            | "rustwin-setup.exe"
            | "rustyfiles.exe"
            | "rustyfiles-shellguard.exe"
    )
}

fn process_stop_policy(exe_name_lower: &str) -> StopPolicy {
    if exe_name_lower == "rustwin-pad.exe" {
        StopPolicy::GracefulOnlyRefuseKill
    } else {
        StopPolicy::GracefulThenTerminate
    }
}

fn pad_open_error(ru: bool) -> String {
    if ru {
        "Пожалуйста, сохраните и закройте RustWin Pad перед установкой или удалением, чтобы не потерять несохранённые данные."
            .into()
    } else {
        "Please save and close RustWin Pad before installing or uninstalling so unsaved data is not lost."
            .into()
    }
}

/// Evaluates processes still alive after the `WM_CLOSE` grace window.
/// Returns `Err` if `rustwin-pad.exe` is still running (refuses terminating user editor data!);
/// otherwise returns the indices of background processes allowed to be terminated.
fn evaluate_post_graceful_survivors(survivors: &[(usize, &str)], ru: bool) -> Result<Vec<usize>, String> {
    if survivors
        .iter()
        .any(|(_, name)| process_stop_policy(name) == StopPolicy::GracefulOnlyRefuseKill)
    {
        return Err(pad_open_error(ru));
    }
    Ok(survivors.iter().map(|(idx, _)| *idx).collect())
}

struct TargetProc {
    pid: u32,
    exe_name: String,
    handle: isize,
    policy: StopPolicy,
}

impl Drop for TargetProc {
    fn drop(&mut self) {
        if self.handle != 0 {
            unsafe {
                let _ = CloseHandle(self.handle);
            }
            self.handle = 0;
        }
    }
}

unsafe extern "system" fn enum_close_windows_cb(hwnd: isize, lparam: isize) -> i32 {
    if lparam == 0 {
        return 0;
    }
    // SAFETY: `lparam` points to a live `Vec<u32>` on the caller's stack for the duration of `EnumWindows`.
    let pids = unsafe { &*(lparam as *const Vec<u32>) };
    let mut pid = 0u32;
    unsafe {
        let _ = GetWindowThreadProcessId(hwnd, &mut pid);
    }
    if pid != 0 && pids.contains(&pid) {
        unsafe {
            let _ = PostMessageW(hwnd, WM_CLOSE, 0, 0);
        }
    }
    1
}

struct ModalCheckState<'a> {
    pids: &'a [u32],
    has_disabled_visible: bool,
}

unsafe extern "system" fn enum_disabled_visible_cb(hwnd: isize, lparam: isize) -> i32 {
    if lparam == 0 {
        return 0;
    }
    // SAFETY: `lparam` points to a live `ModalCheckState` on the caller's stack for the duration of `EnumWindows`.
    let st = unsafe { &mut *(lparam as *mut ModalCheckState<'_>) };
    let mut pid = 0u32;
    unsafe {
        let _ = GetWindowThreadProcessId(hwnd, &mut pid);
    }
    if pid != 0
        && st.pids.contains(&pid)
        && unsafe { IsWindowVisible(hwnd) != 0 && IsWindowEnabled(hwnd) == 0 }
    {
        st.has_disabled_visible = true;
        return 0;
    }
    1
}

fn any_pid_has_disabled_visible_window(pids: &[u32]) -> bool {
    if pids.is_empty() {
        return false;
    }
    let mut st = ModalCheckState {
        pids,
        has_disabled_visible: false,
    };
    unsafe {
        let _ = EnumWindows(enum_disabled_visible_cb, (&raw mut st) as isize);
    }
    st.has_disabled_visible
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct RunningSnapshot {
    daemon: bool,
    bar: bool,
    hub: bool,
}

impl RunningSnapshot {
    fn any_running(self) -> bool {
        self.daemon || self.bar || self.hub
    }
}

fn normalized_dir_prefix(p: &Path) -> String {
    let mut s = p
        .to_string_lossy()
        .trim_start_matches(r"\\?\")
        .to_lowercase();
    if !s.ends_with('\\') {
        s.push('\\');
    }
    s
}

fn collect_target_procs(target: &Path, filter: impl Fn(&str) -> bool) -> Vec<TargetProc> {
    let prefix_raw = normalized_dir_prefix(target);
    let prefix_can = fs::canonicalize(target)
        .map(|c| normalized_dir_prefix(&c))
        .unwrap_or_else(|_| prefix_raw.clone());
    let self_pid = std::process::id();
    let mut procs: Vec<TargetProc> = Vec::new();

    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap != INVALID_HANDLE_VALUE && snap != 0 {
            let mut pe: ProcessEntry32W = zeroed();
            pe.dw_size = size_of::<ProcessEntry32W>() as u32;
            if Process32FirstW(snap, &mut pe) != 0 {
                loop {
                    let pid = pe.th32_process_id;
                    let nul = pe
                        .sz_exe_file
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(pe.sz_exe_file.len());
                    let exe_name = String::from_utf16_lossy(&pe.sz_exe_file[..nul]).to_ascii_lowercase();
                    // Security (Fable P1-6): filter strictly by RustWin executable name BEFORE calling
                    // OpenProcess so setup NEVER opens handles on games, anti-cheats, or user apps.
                    if pid > 4 && pid != self_pid && is_rustwin_target_bin(&exe_name) && filter(&exe_name) {
                        let policy = process_stop_policy(&exe_name);
                        let access = match policy {
                            // Never even request PROCESS_TERMINATE on `rustwin-pad.exe`.
                            StopPolicy::GracefulOnlyRefuseKill => {
                                PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE
                            }
                            StopPolicy::GracefulThenTerminate => {
                                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | SYNCHRONIZE
                            }
                        };
                        let h = OpenProcess(access, 0, pid);
                        if h != 0 {
                            let mut buf = [0u16; 512];
                            let mut len = buf.len() as u32;
                            let mut matched = false;
                            if QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len) != 0
                                && len > 0
                            {
                                let full = String::from_utf16_lossy(&buf[..len as usize])
                                    .trim_start_matches(r"\\?\")
                                    .to_lowercase();
                                if full.starts_with(&prefix_raw) || full.starts_with(&prefix_can) {
                                    procs.push(TargetProc {
                                        pid,
                                        exe_name,
                                        handle: h,
                                        policy,
                                    });
                                    matched = true;
                                }
                            }
                            if !matched {
                                let _ = CloseHandle(h);
                            }
                        }
                    }
                    if Process32NextW(snap, &mut pe) == 0 {
                        break;
                    }
                }
            }
            let _ = CloseHandle(snap);
        }
    }
    procs
}

fn snapshot_running_components(target: &Path) -> RunningSnapshot {
    let prefix_raw = normalized_dir_prefix(target);
    let prefix_can = fs::canonicalize(target)
        .map(|c| normalized_dir_prefix(&c))
        .unwrap_or_else(|_| prefix_raw.clone());
    let self_pid = std::process::id();
    let mut out = RunningSnapshot::default();

    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap != INVALID_HANDLE_VALUE && snap != 0 {
            let mut pe: ProcessEntry32W = zeroed();
            pe.dw_size = size_of::<ProcessEntry32W>() as u32;
            if Process32FirstW(snap, &mut pe) != 0 {
                loop {
                    let pid = pe.th32_process_id;
                    let nul = pe
                        .sz_exe_file
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(pe.sz_exe_file.len());
                    let exe_name = String::from_utf16_lossy(&pe.sz_exe_file[..nul]).to_ascii_lowercase();
                    if pid > 4
                        && pid != self_pid
                        && matches!(
                            exe_name.as_str(),
                            "rustwind.exe" | "rustwin-bar.exe" | "rustwin-hub.exe"
                        )
                    {
                        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
                        if h != 0 {
                            let mut buf = [0u16; 512];
                            let mut len = buf.len() as u32;
                            if QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len) != 0
                                && len > 0
                            {
                                let full = String::from_utf16_lossy(&buf[..len as usize])
                                    .trim_start_matches(r"\\?\")
                                    .to_lowercase();
                                if full.starts_with(&prefix_raw) || full.starts_with(&prefix_can) {
                                    match exe_name.as_str() {
                                        "rustwind.exe" => out.daemon = true,
                                        "rustwin-bar.exe" => out.bar = true,
                                        "rustwin-hub.exe" => out.hub = true,
                                        _ => {}
                                    }
                                }
                            }
                            let _ = CloseHandle(h);
                        }
                    }
                    if Process32NextW(snap, &mut pe) == 0 {
                        break;
                    }
                }
            }
            let _ = CloseHandle(snap);
        }
    }
    out
}

/// P0-4: Asks `rustwin-pad.exe` to close FIRST before touching Hub, Bar, or Daemon.
/// Never kills Pad and imposes NO 2.5s kill timeout while the user is deciding in a Save dialog.
/// In `--quiet` mode, aborts cleanly if Pad does not exit within 3 seconds.
fn request_close_pad_first(target: &Path, quiet: bool, ru: bool) -> Result<(), String> {
    let pads = collect_target_procs(target, |name| name == "rustwin-pad.exe");
    if pads.is_empty() {
        return Ok(());
    }
    let pad_pids: Vec<u32> = pads.iter().map(|p| p.pid).collect();
    unsafe {
        let _ = EnumWindows(enum_close_windows_cb, (&raw const pad_pids) as isize);
    }

    let started = Instant::now();
    let max_wait = if quiet {
        Duration::from_secs(3)
    } else {
        Duration::from_secs(300)
    };
    let mut saw_modal = false;
    let mut enabled_since: Option<Instant> = None;

    loop {
        let alive_pids: Vec<u32> = pads
            .iter()
            .filter(|p| unsafe { WaitForSingleObject(p.handle, 0) } != WAIT_OBJECT_0)
            .map(|p| p.pid)
            .collect();
        if alive_pids.is_empty() {
            return Ok(());
        }
        let elapsed = started.elapsed();
        if elapsed >= max_wait {
            return Err(pad_open_error(ru));
        }
        if !quiet {
            if any_pid_has_disabled_visible_window(&alive_pids) {
                saw_modal = true;
                enabled_since = None;
            } else if saw_modal {
                let since = *enabled_since.get_or_insert_with(Instant::now);
                // Bridges MessageBoxW -> GetSaveFileNameW handoff while detecting user Cancel cleanly.
                if since.elapsed() >= Duration::from_millis(1500) {
                    return Err(pad_open_error(ru));
                }
            } else if elapsed >= Duration::from_secs(8) {
                return Err(pad_open_error(ru));
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// P0-3 + P1-1: Stops `rustwind.exe` FIRST via named-pipe IPC (`daemon.stop`), waiting up to 8 seconds
/// for clean exit so the daemon flushes journals and does NOT respawn `rustwin-bar.exe` mid-upgrade.
fn stop_daemon_first(target: &Path) {
    let daemons = collect_target_procs(target, |name| name == "rustwind.exe");
    if daemons.is_empty() {
        return;
    }
    let _ = rustwin_vram::ipc::stop_daemon_via_ipc();
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        let any_alive = daemons
            .iter()
            .any(|p| unsafe { WaitForSingleObject(p.handle, 0) } != WAIT_OBJECT_0);
        if !any_alive {
            return;
        }
        if Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    // Fallback after 8s clean IPC grace: WM_CLOSE -> brief wait -> TerminateProcess.
    let pids: Vec<u32> = daemons.iter().map(|p| p.pid).collect();
    unsafe {
        let _ = EnumWindows(enum_close_windows_cb, (&raw const pids) as isize);
    }
    for p in &daemons {
        unsafe {
            let _ = WaitForSingleObject(p.handle, 500);
        }
    }
    for p in &daemons {
        if unsafe { WaitForSingleObject(p.handle, 0) } != WAIT_OBJECT_0 {
            unsafe {
                let _ = TerminateProcess(p.handle, 0);
                let _ = WaitForSingleObject(p.handle, 500);
            }
        }
    }
}

/// Stops remaining RustWin processes (`rustwin-bar`, `rustwin-hub`, `rustwin-palette`, `rustwin-mcp`, etc.)
/// after `rustwind.exe` has exited. Still strictly refuses killing `rustwin-pad.exe`.
fn stop_remaining_target_processes(target: &Path, ru: bool) -> Result<(), String> {
    let procs = collect_target_procs(target, |_| true);
    if procs.is_empty() {
        return Ok(());
    }

    // 1. Send graceful WM_CLOSE to all top-level windows belonging to matching PIDs.
    let pids: Vec<u32> = procs.iter().map(|p| p.pid).collect();
    unsafe {
        let _ = EnumWindows(enum_close_windows_cb, (&raw const pids) as isize);
    }

    // 2. Wait up to 2500 ms total for clean exit.
    let deadline = Instant::now() + Duration::from_millis(2500);
    for p in &procs {
        let rem = deadline.saturating_duration_since(Instant::now()).as_millis() as u32;
        unsafe {
            let _ = WaitForSingleObject(p.handle, rem);
        }
    }

    // 3. Identify survivors; refuse to terminate `rustwin-pad.exe`!
    let mut survivors: Vec<(usize, &str)> = Vec::new();
    for (idx, p) in procs.iter().enumerate() {
        let alive = unsafe { WaitForSingleObject(p.handle, 0) } != WAIT_OBJECT_0;
        if alive {
            survivors.push((idx, p.exe_name.as_str()));
        }
    }
    let kill_indices = evaluate_post_graceful_survivors(&survivors, ru)?;

    // 4. Fall back to TerminateProcess only for background daemons/helpers that didn't exit.
    for idx in kill_indices {
        let p = &procs[idx];
        if p.policy == StopPolicy::GracefulThenTerminate {
            unsafe {
                let _ = TerminateProcess(p.handle, 0);
                let _ = WaitForSingleObject(p.handle, 500);
            }
        }
    }
    Ok(())
}

/// Stops `rustwind.exe` first via IPC (up to 8s wait), then all remaining RustWin helpers.
fn stop_non_pad_processes(target: &Path, ru: bool) -> Result<(), String> {
    stop_daemon_first(target);
    stop_remaining_target_processes(target, ru)
}

// ---------------- Supervisor Task & Upgrade Preservation Policies ----------------

fn supervisor_task_exists() -> bool {
    let schtasks = system32_dir().join("schtasks.exe");
    Command::new(&schtasks)
        .args(["/Query", "/TN", SUPERVISOR_TASK_NAME])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .is_ok_and(|s| s.success())
}

fn start_supervisor_task() -> bool {
    let schtasks = system32_dir().join("schtasks.exe");
    Command::new(&schtasks)
        .args(["/Run", "/TN", SUPERVISOR_TASK_NAME])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .is_ok_and(|s| s.success())
}

fn delete_supervisor_task_best_effort() {
    let schtasks = system32_dir().join("schtasks.exe");
    let _ = Command::new(&schtasks)
        .args(["/Delete", "/TN", SUPERVISOR_TASK_NAME, "/F"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .status();
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DaemonPingReply {
    pid: u32,
    version: String,
}

fn parse_daemon_ping_reply(resp: &str) -> Option<DaemonPingReply> {
    if rustwin_vram::ipc::ipc_get_bool(resp, "ok") != Some(true) {
        return None;
    }
    let pid = rustwin_vram::ipc::ipc_get_u32(resp, "pid").filter(|&p| p > 0)?;
    let version = rustwin_vram::ipc::ipc_get_str(resp, "version").unwrap_or_default();
    Some(DaemonPingReply { pid, version })
}

fn ping_matches_expectation(reply: &DaemonPingReply, expected_version: Option<&str>) -> bool {
    if reply.pid == 0 {
        return false;
    }
    match expected_version {
        Some(ver) => reply.version == ver,
        None => true,
    }
}

fn probe_daemon_ping(expected_version: Option<&str>) -> Option<DaemonPingReply> {
    let resp = rustwin_vram::ipc::send_request("{\"cmd\":\"ping\"}", 250).ok()?;
    let reply = parse_daemon_ping_reply(&resp)?;
    ping_matches_expectation(&reply, expected_version).then_some(reply)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DaemonLaunchStrategy {
    /// Machine scope with `RustWin OS Core Supervisor`: strictly start via `schtasks /Run`
    /// under `IgnoreNew` retry loop; NEVER fall back to spawning a duplicate Medium-IL daemon.
    SupervisorTask,
    /// User scope while Machine Supervisor task already exists on the PC: refuse spawning a
    /// conflicting second Medium-IL daemon.
    RefuseDuplicateWithSupervisor,
    /// Direct Medium-IL launch (`rustwind.exe`) when no Supervisor task exists.
    DirectMediumIl,
}

fn select_daemon_launch_strategy(
    scope: InstallScope,
    has_supervisor_task: bool,
) -> DaemonLaunchStrategy {
    if has_supervisor_task {
        if scope == InstallScope::Machine {
            DaemonLaunchStrategy::SupervisorTask
        } else {
            DaemonLaunchStrategy::RefuseDuplicateWithSupervisor
        }
    } else {
        DaemonLaunchStrategy::DirectMediumIl
    }
}

/// Starts `rustwind.exe` using the scope-appropriate launch strategy and actively verifies over
/// named-pipe IPC (`{"cmd":"ping"}`) that a live daemon (`"ok":true`, `pid > 0`, and matching
/// `expected_version` on upgrade) came online.
///
/// Hard invariant (Opus N1): NEVER spawns a Medium-IL daemon when `RustWin OS Core Supervisor`
/// task exists, and NEVER changes Task Scheduler `IgnoreNew` to `StopExisting`.
fn start_and_verify_daemon(
    scope: InstallScope,
    target: &Path,
    expected_version: Option<&str>,
) -> Result<DaemonPingReply, String> {
    let has_supervisor = supervisor_task_exists();
    match select_daemon_launch_strategy(scope, has_supervisor) {
        DaemonLaunchStrategy::SupervisorTask => {
            // Keep Task Scheduler `IgnoreNew`: retry `schtasks /Run` periodically while polling
            // `ping` every ~400ms up to 20s so Task Scheduler teardown lag never leaves daemon down.
            let deadline = Instant::now() + Duration::from_secs(20);
            let mut last_run_kick = Instant::now()
                .checked_sub(Duration::from_secs(10))
                .unwrap_or_else(Instant::now);
            loop {
                if let Some(reply) = probe_daemon_ping(expected_version) {
                    return Ok(reply);
                }
                if Instant::now() >= deadline {
                    break;
                }
                if last_run_kick.elapsed() >= Duration::from_millis(800) {
                    let _ = start_supervisor_task();
                    last_run_kick = Instant::now();
                }
                std::thread::sleep(Duration::from_millis(400));
            }
            Err(match expected_version {
                Some(ver) => format!(
                    "Scheduled task '{SUPERVISOR_TASK_NAME}' did not bring rustwind v{ver} online within 20s"
                ),
                None => format!(
                    "Scheduled task '{SUPERVISOR_TASK_NAME}' did not respond to IPC ping within 20s"
                ),
            })
        }
        DaemonLaunchStrategy::RefuseDuplicateWithSupervisor => {
            if let Some(reply) = probe_daemon_ping(None) {
                return Ok(reply);
            }
            Err(format!(
                "Refusing to spawn a second Medium-IL rustwind.exe while '{SUPERVISOR_TASK_NAME}' scheduled task exists"
            ))
        }
        DaemonLaunchStrategy::DirectMediumIl => {
            if let Some(reply) = probe_daemon_ping(expected_version) {
                return Ok(reply);
            }
            let daemon = target.join("rustwind.exe");
            if !daemon.is_file() || !is_safe_non_reparse_path(&daemon) {
                return Err(format!(
                    "Missing or unsafe rustwind.exe at {}",
                    daemon.display()
                ));
            }
            let _ = rustwin_vram::nt_basis::spawn_medium_integrity(&daemon, &[], true);
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                if let Some(reply) = probe_daemon_ping(expected_version) {
                    return Ok(reply);
                }
                if Instant::now() >= deadline {
                    break;
                }
                std::thread::sleep(Duration::from_millis(400));
            }
            Err(match expected_version {
                Some(ver) => format!("rustwind.exe v{ver} did not respond to IPC ping within 10s"),
                None => "rustwind.exe did not respond to IPC ping within 10s".into(),
            })
        }
    }
}

fn relaunch_running_snapshot(scope: InstallScope, target: &Path, snap: RunningSnapshot) {
    if snap.daemon {
        // Rollback recovery: accept any live `"ok":true` ping (`expected_version = None`) so the
        // restored previous daemon version is verified back online cleanly.
        let _ = start_and_verify_daemon(scope, target, None);
    }
    if snap.bar {
        let bar = target.join("rustwin-bar.exe");
        if bar.is_file() && is_safe_non_reparse_path(&bar) {
            let _ = rustwin_vram::nt_basis::spawn_medium_integrity(&bar, &[], true);
        }
    }
    if snap.hub {
        let hub = target.join("rustwin-hub.exe");
        if hub.is_file() && is_safe_non_reparse_path(&hub) {
            let _ = rustwin_vram::nt_basis::spawn_medium_integrity(&hub, &[], false);
        }
    }
}

/// Detects whether `target` already holds an existing RustWin installation (in-place upgrade).
fn detect_is_upgrade(target: &Path) -> bool {
    target.join(MANIFEST_FILE).is_file()
        || target.join("manifest.json").is_file()
        || target.join("rustwind.exe").is_file()
        || target.join("rustwin.exe").is_file()
}

/// Resolves whether setup should mutate the active visual look during install/upgrade:
/// - Fresh install: defaults to `Classic` unless `--look` was specified.
/// - Upgrade: `None` preserves existing look & theme; `Some(l)` applies the explicitly requested look.
fn resolve_look_action(is_upgrade: bool, explicit_look: Option<SetupLook>) -> Option<SetupLook> {
    if is_upgrade {
        explicit_look
    } else {
        Some(explicit_look.unwrap_or(SetupLook::Classic))
    }
}

/// Resolves whether setup should mutate the Run autostart registry key during install/upgrade:
/// - Fresh install: defaults to `true` unless `--no-autostart` was specified.
/// - Upgrade: `None` preserves existing Run/task autostart state.
/// - Machine scope with existing `RustWin OS Core Supervisor` task: returns `Some(false)` to
///   actively remove any stale `HKLM\...\Run\RustWinOS` entry so two daemons never run together.
fn resolve_autostart_action(
    is_upgrade: bool,
    explicit_autostart: Option<bool>,
    scope: InstallScope,
    has_supervisor_task: bool,
) -> Option<bool> {
    if scope == InstallScope::Machine && has_supervisor_task {
        return Some(false);
    }
    if is_upgrade {
        explicit_autostart
    } else {
        Some(explicit_autostart.unwrap_or(true))
    }
}

/// Determines which components to launch after install/upgrade:
/// `(start_daemon, start_bar, launch_hub, launch_onboarding)`.
/// On upgrade, every component that was running before upgrade is restarted even under `--quiet`,
/// and `--onboarding` is NEVER passed. Fresh `--install --quiet` stays clean (no background spawns).
/// Interactive (`!quiet`) installs with `Hybrid` or `Full` launch `rustwin-bar.exe` cleanly.
#[allow(clippy::too_many_arguments)]
fn resolve_post_install_launches(
    is_upgrade: bool,
    quiet: bool,
    start_daemon_req: bool,
    launch_hub_req: bool,
    launch_onboarding_req: bool,
    look_action: Option<SetupLook>,
    effective_look: SetupLook,
    before: RunningSnapshot,
) -> (bool, bool, bool, bool) {
    let start_daemon = if is_upgrade {
        start_daemon_req || before.daemon
    } else {
        start_daemon_req
    };
    let wants_bar_for_look = !quiet && start_daemon_req && effective_look.enables_wings();
    let start_bar = if is_upgrade {
        (before.bar && look_action != Some(SetupLook::Classic)) || wants_bar_for_look
    } else {
        wants_bar_for_look
    };
    let launch_hub = if is_upgrade {
        launch_hub_req || before.hub
    } else {
        launch_hub_req
    };
    let launch_onboarding = !is_upgrade && !quiet && launch_onboarding_req;
    (start_daemon, start_bar, launch_hub, launch_onboarding)
}

fn parse_look_from_toml(raw: &str) -> Option<SetupLook> {
    for line in raw.lines() {
        let t = line.split('#').next().unwrap_or("").trim();
        if t.starts_with('[') && t.ends_with(']') {
            break;
        }
        if let Some((k, v)) = t.split_once('=')
            && k.trim() == "look_mode"
        {
            return SetupLook::parse(v.trim().trim_matches('"').trim_matches('\'')).ok();
        }
    }
    None
}

fn read_existing_look(scope: InstallScope, target: &Path) -> Option<SetupLook> {
    let primary = target.join("data").join("rustwin-os.toml");
    if primary.is_file()
        && is_safe_non_reparse_path(&primary)
        && let Ok(raw) = fs::read_to_string(&primary)
        && let Some(l) = parse_look_from_toml(&raw)
    {
        return Some(l);
    }
    if scope == InstallScope::Machine && rustwin_vram::nt_basis::is_confirmed_unprivileged() {
        let user_m = InstallScope::User
            .target_dir()
            .join("data")
            .join("rustwin-os.toml");
        if user_m.is_file()
            && is_safe_non_reparse_path(&user_m)
            && let Ok(raw) = fs::read_to_string(&user_m)
        {
            return parse_look_from_toml(&raw);
        }
    }
    None
}

fn upsert_toml_root_kv(raw: &str, key: &str, value_toml: &str) -> String {
    let mut out_lines: Vec<String> = Vec::new();
    let mut in_section = false;
    let mut replaced = false;
    let new_line = format!("{key} = {value_toml}");

    for line in raw.lines() {
        let code = line.split('#').next().unwrap_or("").trim();
        if !in_section && code.starts_with('[') && code.ends_with(']') {
            if !replaced {
                out_lines.push(new_line.clone());
                replaced = true;
            }
            in_section = true;
            out_lines.push(line.to_string());
            continue;
        }
        if !in_section
            && let Some((k, _)) = code.split_once('=')
            && k.trim() == key
        {
            if !replaced {
                out_lines.push(new_line.clone());
                replaced = true;
            }
            continue;
        }
        out_lines.push(line.to_string());
    }
    if !replaced {
        out_lines.push(new_line);
    }
    let mut out = out_lines.join("\n");
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

/// Atomically persists the Machine-scope default look manifest under Admin-owned `<target>\data\rustwin-os.toml`.
fn write_machine_look_manifest(data_dir: &Path, look: SetupLook) -> Result<(), String> {
    let path = data_dir.join("rustwin-os.toml");
    if !is_safe_non_reparse_path(&path) {
        return Err(format!("Refusing reparse manifest path: {}", path.display()));
    }
    let existing = fs::read_to_string(&path).unwrap_or_default();
    let enabled = if look.enables_wings() { "true" } else { "false" };
    let s1 = upsert_toml_root_kv(&existing, "look_mode", &format!("\"{}\"", look.as_str()));
    let s2 = upsert_toml_root_kv(&s1, "active_border", enabled);
    let updated = upsert_toml_root_kv(&s2, "stage_a_floating_wings", enabled);

    let tmp = data_dir.join(format!("rustwin-os.{}.toml.tmp", std::process::id()));
    if !is_safe_non_reparse_path(&tmp) {
        return Err(format!("Refusing reparse manifest tmp: {}", tmp.display()));
    }
    fs::write(&tmp, updated.as_bytes()).map_err(|e| format!("write manifest tmp: {e}"))?;
    if fs::rename(&tmp, &path).is_err() {
        let _ = fs::remove_file(&path);
        if let Err(e) = fs::rename(&tmp, &path) {
            let _ = fs::remove_file(&tmp);
            return Err(format!("replace rustwin-os.toml: {e}"));
        }
    }
    Ok(())
}

fn is_autostart_enabled_in_registry(scope: InstallScope) -> bool {
    let sub = to_wide_nul(r"Software\Microsoft\Windows\CurrentVersion\Run");
    let mut hkey: isize = 0;
    let rc = unsafe {
        RegOpenKeyExW(
            scope.hive(),
            sub.as_ptr(),
            0,
            KEY_READ | KEY_WOW64_64KEY,
            &mut hkey,
        )
    };
    if rc != 0 || hkey == 0 {
        return false;
    }
    let mut found = false;
    for name in ["RustWinOS", "RustWinDaemon"] {
        let wn = to_wide_nul(name);
        let mut ty = 0u32;
        let mut cb = 0u32;
        if unsafe { RegQueryValueExW(hkey, wn.as_ptr(), null(), &mut ty, null_mut(), &mut cb) } == 0
            && cb > 2
        {
            found = true;
            break;
        }
    }
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    found
}

// ---------------- Owned File Manifest & Safe 0-Diff Cleanup ----------------

fn normalize_manifest_rel(rel: &str) -> String {
    rel.trim().replace('/', "\\")
}

/// Validates and writes a sorted, case-insensitively deduplicated `installed-manifest.txt`.
fn write_installed_manifest(target: &Path, rel_paths: &[String]) -> Result<usize, String> {
    if !is_safe_non_reparse_path(target) {
        return Err(format!("Refusing reparse target dir: {}", target.display()));
    }
    let mut seen: HashSet<String> = HashSet::with_capacity(rel_paths.len());
    let mut clean: Vec<String> = Vec::with_capacity(rel_paths.len());
    for raw in rel_paths {
        let norm = normalize_manifest_rel(raw);
        if norm.is_empty() {
            continue;
        }
        if !bundle::is_safe_bundle_rel_path(&norm) {
            return Err(format!("Refusing unsafe manifest relative path: {norm}"));
        }
        if seen.insert(norm.to_ascii_lowercase()) {
            clean.push(norm);
        }
    }
    clean.sort_by_key(|a| a.to_ascii_lowercase());

    let mut body = String::from("# RustWin OS Owned Files Manifest (auto-generated by rustwin-setup)\n");
    for rel in &clean {
        body.push_str(rel);
        body.push('\n');
    }

    let manifest_path = target.join(MANIFEST_FILE);
    let tmp_path = target.join(format!("{MANIFEST_FILE}.{}.tmp", std::process::id()));
    if !is_safe_non_reparse_path(&manifest_path) || !is_safe_non_reparse_path(&tmp_path) {
        return Err(format!(
            "Refusing reparse manifest path: {}",
            manifest_path.display()
        ));
    }
    fs::write(&tmp_path, body.as_bytes()).map_err(|e| format!("write manifest tmp: {e}"))?;
    if fs::rename(&tmp_path, &manifest_path).is_err() {
        let _ = fs::remove_file(&manifest_path);
        if let Err(e) = fs::rename(&tmp_path, &manifest_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("replace {MANIFEST_FILE}: {e}"));
        }
    }
    Ok(clean.len())
}

/// Parses `installed-manifest.txt` fail-closed: rejects traversal, absolute paths, ADS, or DOS names.
fn parse_installed_manifest(raw: &str) -> Result<Vec<String>, String> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let norm = normalize_manifest_rel(trimmed);
        if !bundle::is_safe_bundle_rel_path(&norm) {
            return Err(format!("Rejected unsafe path in {MANIFEST_FILE}: {trimmed}"));
        }
        if seen.insert(norm.to_ascii_lowercase()) {
            out.push(norm);
        }
    }
    Ok(out)
}

fn is_known_rustwin_data_file(name_lower: &str) -> bool {
    name_lower.starts_with("rustwin-")
        || name_lower.starts_with("rustwind")
        || matches!(
            name_lower,
            "display-comfort.toml"
                | "pending-packs.txt"
                | "settings.toml"
                | "hub-lang.txt"
                | "hotkey-status.tsv"
                | "governed-pids.tsv"
                | "notify-policy.tsv"
                | "notifications.tsv"
                | "osd-trigger.tsv"
                | "persistence-baseline.tsv"
                | "workspace-profile.txt"
                | "vdesk-state.tsv"
                | "wpn-cursor.txt"
                | "last-clean.tsv"
                | "trim-transactions.tsv"
                | "winlogon-shell-backup.txt"
                | "benchmark-card.md"
                | "nvme-smart-report.txt"
                | "settings-catalogue.tsv"
                | "folder_history.json"
                | "semantic-cache.bin"
                | "semantic-embed.pid"
                | "intent-embed-cache.bin"
                | "micro-ai-cpu.pid"
                | "voice-worker.pid"
                | "ishenbe-daemon.token.json"
                | "onboarding-done.txt"
                | "onboarding-done"
                | "onboarding.done"
        )
}

fn is_dir_not_empty(err: &std::io::Error) -> bool {
    err.kind() == ErrorKind::DirectoryNotEmpty || err.raw_os_error() == Some(ERROR_DIR_NOT_EMPTY)
}

fn remove_empty_dir_safe(dir: &Path) -> Result<(), String> {
    if !dir.exists() {
        return Ok(());
    }
    if !is_safe_non_reparse_path(dir) {
        return Err(format!("Refusing reparse dir during cleanup: {}", dir.display()));
    }
    match fs::remove_dir(dir) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound || is_dir_not_empty(&e) => Ok(()),
        Err(e) => Err(format!("remove empty dir {}: {e}", dir.display())),
    }
}

/// Removes ONLY RustWin-owned files inside `target` (never blanket `remove_dir_all` over unknown user files).
/// Returns `(self_inside_target, preserved_unknown_entries)`.
fn remove_owned_target_contents(
    target: &Path,
    self_exe: Option<&Path>,
    keep_data: bool,
) -> Result<(bool, usize), String> {
    if !target.exists() {
        return Ok((false, 0));
    }
    if !is_safe_non_reparse_path(target) {
        return Err(format!("Refusing reparse target dir: {}", target.display()));
    }

    let mut owned: Vec<String> = Vec::new();
    let manifest_path = target.join(MANIFEST_FILE);
    if manifest_path.exists() {
        if !is_safe_non_reparse_path(&manifest_path) {
            return Err(format!(
                "Refusing reparse manifest file: {}",
                manifest_path.display()
            ));
        }
        let raw = fs::read_to_string(&manifest_path)
            .map_err(|e| format!("read {MANIFEST_FILE}: {e}"))?;
        owned.extend(parse_installed_manifest(&raw)?);
    } else {
        // Legacy fallback when uninstalling an older installation without `installed-manifest.txt`
        for bin in CORE_BINS {
            owned.push((*bin).to_string());
        }
        owned.push("LICENSE".into());
        owned.push("THIRD_PARTY_LICENSES.md".into());
        for asset in [
            r"themes\cosmic-carbon\rustwin-os.ico",
            r"themes\cosmic-carbon\hero.jpg",
            r"themes\cosmic-carbon\theme.toml",
            r"themes\cosmic-carbon\rustwin-os-icon.png",
        ] {
            owned.push(asset.into());
        }
        let fonts_dir = target.join("themes").join("cosmic-carbon").join("fonts");
        if fonts_dir.is_dir() {
            if !is_safe_non_reparse_path(&fonts_dir) {
                return Err(format!("Refusing reparse fonts dir: {}", fonts_dir.display()));
            }
            if let Ok(rd) = fs::read_dir(&fonts_dir) {
                for entry in rd.flatten() {
                    let p = entry.path();
                    if p.is_file()
                        && let Some(name) = p.file_name().and_then(|n| n.to_str())
                    {
                        let lower = name.to_ascii_lowercase();
                        if lower.ends_with(".ttf")
                            || lower.ends_with(".otf")
                            || lower == "ofl_notice.txt"
                        {
                            owned.push(format!(r"themes\cosmic-carbon\fonts\{name}"));
                        }
                    }
                }
            }
        }
    }

    // Always include setup stub, manifest itself, and atomic `.prev` rollback backups of CORE_BINS
    owned.push(MANIFEST_FILE.into());
    owned.push("rustwin-setup.exe".into());
    for bin in CORE_BINS {
        owned.push(format!("{bin}.prev"));
    }

    // Add known RustWin runtime state files inside `target\data` (never deletes arbitrary user files)
    let data_dir = target.join("data");
    if !keep_data && data_dir.is_dir() {
        if !is_safe_non_reparse_path(&data_dir) {
            return Err(format!("Refusing reparse data dir: {}", data_dir.display()));
        }
        if let Ok(rd) = fs::read_dir(&data_dir) {
            for entry in rd.flatten() {
                let p = entry.path();
                if p.is_file()
                    && let Some(name) = p.file_name().and_then(|n| n.to_str())
                    && is_known_rustwin_data_file(&name.to_ascii_lowercase())
                {
                    owned.push(format!(r"data\{name}"));
                }
            }
        }
        let crashes_dir = data_dir.join("crashes");
        if crashes_dir.is_dir() {
            if !is_safe_non_reparse_path(&crashes_dir) {
                return Err(format!(
                    "Refusing reparse crashes dir: {}",
                    crashes_dir.display()
                ));
            }
            if let Ok(rd) = fs::read_dir(&crashes_dir) {
                for entry in rd.flatten() {
                    let p = entry.path();
                    if p.is_file()
                        && let Some(name) = p.file_name().and_then(|n| n.to_str())
                    {
                        let lower = name.to_ascii_lowercase();
                        if lower.ends_with(".log") || lower.ends_with(".dmp") {
                            owned.push(format!(r"data\crashes\{name}"));
                        }
                    }
                }
            }
        }
        let data_theme = data_dir.join("themes").join("cosmic-carbon");
        if data_theme.is_dir() {
            if !is_safe_non_reparse_path(&data_theme) {
                return Err(format!(
                    "Refusing reparse data theme dir: {}",
                    data_theme.display()
                ));
            }
            for f in ["theme.toml", "hero.jpg", "rustwin-os.ico"] {
                owned.push(format!(r"data\themes\cosmic-carbon\{f}"));
            }
        }
    }

    let mut seen: HashSet<String> = HashSet::with_capacity(owned.len());
    let mut self_inside_target = false;
    for raw_rel in owned {
        let rel = normalize_manifest_rel(&raw_rel);
        if !seen.insert(rel.to_ascii_lowercase()) {
            continue;
        }
        if !bundle::is_safe_bundle_rel_path(&rel) {
            return Err(format!("Refusing unsafe uninstall path: {rel}"));
        }
        let full = target.join(&rel);
        if !is_safe_non_reparse_path(&full) {
            return Err(format!("Refusing reparse point file: {}", full.display()));
        }
        if self_exe.is_some_and(|s| same_file_path(s, &full)) {
            self_inside_target = true;
            continue;
        }
        if full.exists() {
            if full.is_dir() {
                remove_empty_dir_safe(&full)?;
            } else {
                fs::remove_file(&full).map_err(|e| format!("remove {}: {e}", full.display()))?;
            }
        }
    }

    // Clean owned updater staging artifacts (`Staging\update-*\RustWin-Setup-*.exe`) before removing
    // empty directories so User-scope uninstall after a 1-click update stays strictly 0-diff.
    let staging_dir = target.join("Staging");
    if staging_dir.is_dir() && is_safe_non_reparse_path(&staging_dir) {
        if let Ok(rd) = fs::read_dir(&staging_dir) {
            for entry in rd.flatten() {
                let sub = entry.path();
                let name = entry.file_name();
                let name_s = name.to_string_lossy();
                if sub.is_dir()
                    && name_s.starts_with("update-")
                    && is_safe_non_reparse_path(&sub)
                {
                    if let Ok(sub_rd) = fs::read_dir(&sub) {
                        for fe in sub_rd.flatten() {
                            let fp = fe.path();
                            let fn_low = fe.file_name().to_string_lossy().to_ascii_lowercase();
                            if fp.is_file()
                                && fn_low.starts_with("rustwin-setup-")
                                && fn_low.ends_with(".exe")
                                && is_safe_non_reparse_path(&fp)
                                && !self_exe.is_some_and(|s| same_file_path(s, &fp))
                            {
                                let _ = fs::remove_file(&fp);
                            }
                        }
                    }
                    let _ = remove_empty_dir_safe(&sub);
                }
            }
        }
        let _ = remove_empty_dir_safe(&staging_dir);
    }

    // Remove empty RustWin directories bottom-up (NEVER blanket `remove_dir_all`!).
    for rel_dir in [
        "Staging",
        r"data\themes\cosmic-carbon\fonts",
        r"data\themes\cosmic-carbon",
        r"data\themes",
        r"data\crashes",
        r"data\startup-disabled",
        "data",
        r"themes\cosmic-carbon\fonts",
        r"themes\cosmic-carbon",
        "themes",
    ] {
        remove_empty_dir_safe(&target.join(rel_dir))?;
    }

    // Count remaining non-owned entries (excluding `self_exe` if running from inside target).
    let mut preserved = 0usize;
    if let Ok(rd) = fs::read_dir(target) {
        for entry in rd.flatten() {
            let p = entry.path();
            if self_exe.is_some_and(|s| same_file_path(s, &p)) {
                self_inside_target = true;
                continue;
            }
            preserved += 1;
        }
    }
    if !self_inside_target && preserved == 0 {
        remove_empty_dir_safe(target)?;
    }

    Ok((self_inside_target, preserved))
}

/// Cleans ONLY known RustWin state files + empty directories inside `%ProgramData%\RustWin`
/// (guarded by `is_safe_non_reparse_path`; never calls `remove_dir_all`).
fn clean_program_data_rustwin(pd_root: &Path, keep_journal: bool) -> Result<(), String> {
    if !pd_root.exists() {
        return Ok(());
    }
    if !is_safe_non_reparse_path(pd_root) {
        return Err(format!(
            "Refusing reparse ProgramData path: {}",
            pd_root.display()
        ));
    }

    let elev_dir = pd_root.join("elevated");
    if elev_dir.is_dir() {
        if !is_safe_non_reparse_path(&elev_dir) {
            return Err(format!("Refusing reparse dir: {}", elev_dir.display()));
        }
        // The journal is the only record of prior values: keep it while anything it lists may still be
        // applied (restore failed, or it holds changes `restore-machine` does not revert).
        let journal = elev_dir.join("rustwin-journal.jsonl");
        let keep_journal = keep_journal
            || fs::read_to_string(&journal).is_ok_and(|raw| {
                rustwin_vram::journal::parse_journal_jsonl(&raw)
                    .iter()
                    .any(|e| e.subsystem != "debloat")
            });
        if let Ok(rd) = fs::read_dir(&elev_dir) {
            for entry in rd.flatten() {
                let p = entry.path();
                if p.is_file()
                    && is_safe_non_reparse_path(&p)
                    && let Some(name) = p.file_name().and_then(|n| n.to_str())
                    && is_known_rustwin_data_file(&name.to_ascii_lowercase())
                    && !(keep_journal && name.to_ascii_lowercase().starts_with("rustwin-journal"))
                {
                    let _ = fs::remove_file(&p);
                }
            }
        }
        remove_empty_dir_safe(&elev_dir)?;
    }

    let crash_dir = pd_root.join("crashes");
    if crash_dir.is_dir() {
        if !is_safe_non_reparse_path(&crash_dir) {
            return Err(format!("Refusing reparse dir: {}", crash_dir.display()));
        }
        if let Ok(rd) = fs::read_dir(&crash_dir) {
            for entry in rd.flatten() {
                let p = entry.path();
                if p.is_file()
                    && is_safe_non_reparse_path(&p)
                    && let Some(name) = p.file_name().and_then(|n| n.to_str())
                {
                    let lower = name.to_ascii_lowercase();
                    if lower.ends_with(".log") || lower.ends_with(".dmp") {
                        let _ = fs::remove_file(&p);
                    }
                }
            }
        }
        remove_empty_dir_safe(&crash_dir)?;
    }

    remove_empty_dir_safe(&pd_root.join("recovery"))?;

    if let Ok(rd) = fs::read_dir(pd_root) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_file()
                && is_safe_non_reparse_path(&p)
                && let Some(name) = p.file_name().and_then(|n| n.to_str())
                && is_known_rustwin_data_file(&name.to_ascii_lowercase())
            {
                let _ = fs::remove_file(&p);
            }
        }
    }

    remove_empty_dir_safe(pd_root)?;
    Ok(())
}

// ---------------- Registry, Shortcuts, PATH & Hub Launch Args ----------------

fn reg_set_sz(hkey: isize, name: &str, val: &str) -> Result<(), String> {
    let wn = to_wide_nul(name);
    let wv = to_wide_nul(val);
    let rc = unsafe {
        RegSetValueExW(
            hkey,
            wn.as_ptr(),
            0,
            REG_SZ,
            wv.as_ptr().cast(),
            (wv.len() * 2) as u32,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(format!("RegSetValueExW({name}) failed: {rc}"))
    }
}

fn reg_set_dword(hkey: isize, name: &str, val: u32) -> Result<(), String> {
    let wn = to_wide_nul(name);
    let bytes = val.to_le_bytes();
    let rc = unsafe { RegSetValueExW(hkey, wn.as_ptr(), 0, REG_DWORD, bytes.as_ptr(), 4) };
    if rc == 0 {
        Ok(())
    } else {
        Err(format!("RegSetValueExW({name}) failed: {rc}"))
    }
}

fn register_arp(scope: InstallScope, target_dir: &Path, total_bytes: u64) -> Result<(), String> {
    let sub = to_wide_nul(r"Software\Microsoft\Windows\CurrentVersion\Uninstall\RustWinOS");
    let mut hkey: isize = 0;
    let mut disp = 0u32;
    let rc = unsafe {
        RegCreateKeyExW(
            scope.hive(),
            sub.as_ptr(),
            0,
            null(),
            0,
            KEY_WRITE | KEY_WOW64_64KEY,
            null(),
            &mut hkey,
            &mut disp,
        )
    };
    if rc != 0 || hkey == 0 {
        return Err(format!("RegCreateKeyExW(ARP) failed: {rc}"));
    }
    let setup_dst = target_dir.join("rustwin-setup.exe");
    let uninst_cmd = format!("\"{}\" --uninstall --scope {}", setup_dst.display(), scope.as_str());
    let quiet_cmd = format!("{uninst_cmd} --quiet");
    let res = (|| {
        reg_set_sz(hkey, "DisplayName", "RustWin OS (Stage A Core)")?;
        reg_set_sz(hkey, "DisplayVersion", VERSION)?;
        reg_set_sz(hkey, "Publisher", "Ishenbe / RustWin OS")?;
        reg_set_sz(hkey, "InstallLocation", &target_dir.to_string_lossy())?;
        reg_set_sz(hkey, "UninstallString", &uninst_cmd)?;
        reg_set_sz(hkey, "QuietUninstallString", &quiet_cmd)?;
        let ico = target_dir.join("themes").join("cosmic-carbon").join("rustwin-os.ico");
        if ico.is_file() {
            reg_set_sz(hkey, "DisplayIcon", &ico.to_string_lossy())?;
        }
        reg_set_dword(hkey, "EstimatedSize", (total_bytes / 1024).max(1) as u32)?;
        reg_set_dword(hkey, "NoModify", 1)?;
        reg_set_dword(hkey, "NoRepair", 1)?;
        Ok(())
    })();
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    res
}

fn unregister_arp(scope: InstallScope) -> Result<(), String> {
    let sub = to_wide_nul(r"Software\Microsoft\Windows\CurrentVersion\Uninstall\RustWinOS");
    let rc = unsafe { RegDeleteTreeW(scope.hive(), sub.as_ptr()) };
    if rc == 0 || rc == ERROR_FILE_NOT_FOUND {
        Ok(())
    } else {
        Err(format!("RegDeleteTreeW(ARP) failed: {rc}"))
    }
}

fn set_autostart(scope: InstallScope, target_dir: &Path, enable: bool) -> Result<(), String> {
    let sub = to_wide_nul(r"Software\Microsoft\Windows\CurrentVersion\Run");
    let mut hkey: isize = 0;
    let rc = unsafe {
        RegOpenKeyExW(
            scope.hive(),
            sub.as_ptr(),
            0,
            KEY_SET_VALUE | KEY_WOW64_64KEY,
            &mut hkey,
        )
    };
    if rc == ERROR_FILE_NOT_FOUND && !enable {
        return Ok(());
    }
    if rc != 0 || hkey == 0 {
        return Err(format!("RegOpenKeyExW(Run) failed: {rc}"));
    }
    let res = if enable {
        let cmd = format!("\"{}\"", target_dir.join("rustwind.exe").display());
        reg_set_sz(hkey, "RustWinOS", &cmd)
    } else {
        let mut err: Option<String> = None;
        for name in ["RustWinOS", "RustWinDaemon"] {
            let wn = to_wide_nul(name);
            let drc = unsafe { RegDeleteValueW(hkey, wn.as_ptr()) };
            if drc != 0 && drc != ERROR_FILE_NOT_FOUND && err.is_none() {
                err = Some(format!("RegDeleteValueW(Run\\{name}) failed: {drc}"));
            }
        }
        match err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    };
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    res
}

fn start_menu_lnk_path(scope: InstallScope) -> Option<PathBuf> {
    let programs = match scope {
        InstallScope::User => known_folder_path(&FOLDERID_PROGRAMS)?,
        InstallScope::Machine => known_folder_path(&FOLDERID_COMMON_PROGRAMS)?,
    };
    Some(programs.join("RustWin OS Hub.lnk"))
}

/// Creates a native Windows Start Menu `.lnk` shortcut via COM `IShellLinkW` + `IPersistFile` (0 PowerShell).
fn create_start_menu_shortcut(scope: InstallScope, target_dir: &Path) -> Result<(), String> {
    let Some(lnk_path) = start_menu_lnk_path(scope) else {
        return Ok(());
    };
    if let Some(parent) = lnk_path.parent() {
        if !is_safe_non_reparse_path(parent) {
            return Err(format!("Refusing reparse Start Menu dir: {}", parent.display()));
        }
        let _ = fs::create_dir_all(parent);
    }
    if !is_safe_non_reparse_path(&lnk_path) {
        return Err(format!("Refusing reparse shortcut: {}", lnk_path.display()));
    }
    let exe_w = to_wide_nul(&target_dir.join("rustwin-hub.exe").to_string_lossy());
    let dir_w = to_wide_nul(&target_dir.to_string_lossy());
    let desc_w = to_wide_nul("RustWin OS — Zero-VRAM Task Manager, Audio Mixer & Settings Hub");
    let ico = target_dir.join("themes").join("cosmic-carbon").join("rustwin-os.ico");
    let ico_w = ico.is_file().then(|| to_wide_nul(&ico.to_string_lossy()));
    let lnk_w = to_wide_nul(&lnk_path.to_string_lossy());

    type QiFn = unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32;
    type ReleaseFn = unsafe extern "system" fn(*mut c_void) -> u32;
    type SetStrFn = unsafe extern "system" fn(*mut c_void, *const u16) -> i32;
    type SetIconFn = unsafe extern "system" fn(*mut c_void, *const u16, i32) -> i32;
    type SaveFn = unsafe extern "system" fn(*mut c_void, *const u16, i32) -> i32;

    unsafe {
        let hr_co = CoInitializeEx(null_mut(), COINIT_APARTMENTTHREADED);
        let need_uninit = hr_co == 0 || hr_co == 1;
        let mut sl_ptr: *mut c_void = null_mut();
        let hr = CoCreateInstance(
            &CLSID_SHELL_LINK,
            null_mut(),
            CLSCTX_INPROC_SERVER,
            &IID_I_SHELL_LINK_W,
            &mut sl_ptr,
        );
        if hr < 0 || sl_ptr.is_null() {
            if need_uninit {
                CoUninitialize();
            }
            return Err(format!("CoCreateInstance(IShellLinkW) failed: 0x{hr:08X}"));
        }
        let vtbl = *(sl_ptr as *const *const *const c_void);
        let qi: QiFn = std::mem::transmute(*vtbl.add(0));
        let release: ReleaseFn = std::mem::transmute(*vtbl.add(2));
        let set_desc: SetStrFn = std::mem::transmute(*vtbl.add(7));
        let set_workdir: SetStrFn = std::mem::transmute(*vtbl.add(9));
        let set_icon: SetIconFn = std::mem::transmute(*vtbl.add(17));
        let set_path: SetStrFn = std::mem::transmute(*vtbl.add(20));

        let mut res = Ok(());
        if set_path(sl_ptr, exe_w.as_ptr()) < 0
            || set_workdir(sl_ptr, dir_w.as_ptr()) < 0
            || set_desc(sl_ptr, desc_w.as_ptr()) < 0
        {
            res = Err("IShellLinkW setter failed".into());
        } else {
            if let Some(ref iw) = ico_w {
                let _ = set_icon(sl_ptr, iw.as_ptr(), 0);
            }
            let mut pf_ptr: *mut c_void = null_mut();
            let hr_pf = qi(sl_ptr, &IID_I_PERSIST_FILE, &mut pf_ptr);
            if hr_pf >= 0 && !pf_ptr.is_null() {
                let pf_vtbl = *(pf_ptr as *const *const *const c_void);
                let pf_release: ReleaseFn = std::mem::transmute(*pf_vtbl.add(2));
                let pf_save: SaveFn = std::mem::transmute(*pf_vtbl.add(6));
                let hr_s = pf_save(pf_ptr, lnk_w.as_ptr(), 1);
                if hr_s < 0 {
                    res = Err(format!("IPersistFile::Save failed: 0x{hr_s:08X}"));
                }
                let _ = pf_release(pf_ptr);
            } else {
                res = Err(format!("QueryInterface(IPersistFile) failed: 0x{hr_pf:08X}"));
            }
        }
        let _ = release(sl_ptr);
        if need_uninit {
            CoUninitialize();
        }
        res
    }
}

fn remove_start_menu_shortcut(scope: InstallScope) {
    if let Some(lnk) = start_menu_lnk_path(scope)
        && lnk.is_file()
        && is_safe_non_reparse_path(&lnk)
    {
        let _ = fs::remove_file(&lnk);
    }
}

fn update_path_string(current: &str, entry: &str, add: bool) -> (String, bool) {
    let norm = entry.trim().trim_end_matches(['\\', '/']).to_ascii_lowercase();
    let mut parts: Vec<String> = current
        .split(';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    let had = parts
        .iter()
        .any(|p| p.trim_end_matches(['\\', '/']).to_ascii_lowercase() == norm);
    if add {
        if had {
            return (current.to_string(), false);
        }
        parts.push(entry.trim().to_string());
        (parts.join(";"), true)
    } else {
        if !had {
            return (current.to_string(), false);
        }
        parts.retain(|p| p.trim_end_matches(['\\', '/']).to_ascii_lowercase() != norm);
        (parts.join(";"), true)
    }
}

fn sync_env_path(scope: InstallScope, target_dir: &Path, add: bool) -> Result<(), String> {
    let sub_str = match scope {
        InstallScope::User => "Environment",
        InstallScope::Machine => r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
    };
    let sub = to_wide_nul(sub_str);
    let mut hkey: isize = 0;
    let rc = unsafe {
        RegOpenKeyExW(
            scope.hive(),
            sub.as_ptr(),
            0,
            KEY_READ | KEY_SET_VALUE | KEY_WOW64_64KEY,
            &mut hkey,
        )
    };
    if rc != 0 || hkey == 0 {
        return Err(format!("RegOpenKeyExW(Environment) failed: {rc}"));
    }

    let val_name = to_wide_nul("Path");
    let mut ty = 0u32;
    let mut cb = 0u32;
    let qrc = unsafe {
        RegQueryValueExW(
            hkey,
            val_name.as_ptr(),
            null(),
            &mut ty,
            null_mut(),
            &mut cb,
        )
    };
    let current = if qrc == ERROR_FILE_NOT_FOUND || (qrc == 0 && cb < 2) {
        String::new()
    } else if qrc == 0 {
        if ty != REG_SZ && ty != REG_EXPAND_SZ {
            unsafe {
                let _ = RegCloseKey(hkey);
            }
            return Err(format!("Refusing to overwrite non-string Path value (type={ty})"));
        }
        let mut buf = vec![0u16; (cb as usize).div_ceil(2)];
        let mut cb2 = (buf.len() * 2) as u32;
        let qrc2 = unsafe {
            RegQueryValueExW(
                hkey,
                val_name.as_ptr(),
                null(),
                &mut ty,
                buf.as_mut_ptr().cast(),
                &mut cb2,
            )
        };
        if qrc2 != 0 {
            unsafe {
                let _ = RegCloseKey(hkey);
            }
            return Err(format!("RegQueryValueExW(Path read) failed fail-closed: {qrc2}"));
        }
        let n = (cb2 as usize / 2).min(buf.len());
        let end = buf[..n].iter().position(|&c| c == 0).unwrap_or(n);
        String::from_utf16_lossy(&buf[..end])
    } else {
        unsafe {
            let _ = RegCloseKey(hkey);
        }
        return Err(format!("RegQueryValueExW(Path size) failed fail-closed: {qrc}"));
    };

    let target_s = target_dir.to_string_lossy();
    let (next, changed) = update_path_string(&current, &target_s, add);
    let mut res = Ok(());
    if changed {
        let wval = to_wide_nul(&next);
        let save_ty = if ty == REG_SZ || ty == REG_EXPAND_SZ {
            ty
        } else {
            REG_EXPAND_SZ
        };
        let wrc = unsafe {
            RegSetValueExW(
                hkey,
                val_name.as_ptr(),
                0,
                save_ty,
                wval.as_ptr().cast(),
                (wval.len() * 2) as u32,
            )
        };
        if wrc != 0 {
            res = Err(format!("RegSetValueExW(Path) failed: {wrc}"));
        } else {
            let env_w = to_wide_nul("Environment");
            let mut out_res = 0usize;
            unsafe {
                let _ = SendMessageTimeoutW(
                    HWND_BROADCAST,
                    WM_SETTINGCHANGE,
                    0,
                    env_w.as_ptr() as isize,
                    SMTO_ABORTIFHUNG,
                    300,
                    &mut out_res,
                );
            }
        }
    }
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    res
}

/// Builds validated launch arguments for `rustwin-hub.exe`:
/// - On upgrade (`is_upgrade == true`): ALWAYS passes `--updated` (and NEVER `--onboarding`),
///   combined with `--apply-packs --packs id1,id2,...` if allowlisted apps were selected.
/// - On fresh install (`is_upgrade == false`):
///   - Non-empty allowlisted `selected_apps` -> `["--apply-packs", "--packs", "id1,id2,..."]`
///   - Empty `selected_apps` & `launch_onboarding` -> `["--onboarding"]`
///   - Otherwise `[]`.
pub fn build_hub_launch_args(
    selected_apps: &[String],
    launch_onboarding: bool,
    is_upgrade: bool,
) -> Vec<String> {
    let mut dedup: Vec<&'static str> = Vec::with_capacity(selected_apps.len());
    for raw in selected_apps {
        if let Some(app) = suite_catalog::find_app_by_id(raw.trim())
            && !dedup.contains(&app.id)
        {
            dedup.push(app.id);
        }
    }
    let mut args = Vec::new();
    if !dedup.is_empty() {
        args.push("--apply-packs".to_string());
        args.push("--packs".to_string());
        args.push(dedup.join(","));
        if is_upgrade {
            args.push("--updated".to_string());
        }
    } else if is_upgrade {
        args.push("--updated".to_string());
    } else if launch_onboarding {
        args.push("--onboarding".to_string());
    }
    args
}

/// Parses `--packs id1,id2` supporting both `SuitePack` slugs and individual `SuiteApp::id` slugs.
/// Fails closed on unknown tokens.
fn parse_packs_csv(csv: &str) -> Result<HashSet<&'static str>, String> {
    let mut sel: HashSet<&'static str> = HashSet::new();
    for tok in csv.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(pack) = SuitePack::parse(tok) {
            suite_catalog::toggle_pack_defaults(&mut sel, pack, true);
        } else if let Some(app) = suite_catalog::find_app_by_id(tok) {
            if !sel.contains(app.id) {
                suite_catalog::toggle_selection_with_radio(&mut sel, app.id);
            }
        } else {
            return Err(format!("unknown --packs entry '{tok}'"));
        }
    }
    Ok(sel)
}

fn ordered_selected_app_ids(selected: &HashSet<&'static str>) -> Vec<String> {
    suite_catalog::SUITE_CATALOG
        .iter()
        .filter(|app| selected.contains(app.id))
        .map(|app| app.id.to_string())
        .collect()
}

/// Toggles a pack on Screen 2 using incumbent-aware `smart_pack_defaults`:
/// - If any app in `pack` is currently selected, clears all apps belonging to `pack`.
/// - Otherwise selects `smart_pack_defaults(pack, incumbents)` while respecting `exclusive_group`.
fn apply_smart_pack_toggle(
    selected: &mut HashSet<&'static str>,
    pack: SuitePack,
    incumbents: &PaidIncumbents,
) {
    let any_sel = suite_catalog::apps_in_pack(pack).any(|a| selected.contains(a.id));
    if any_sel {
        for app in suite_catalog::apps_in_pack(pack) {
            selected.remove(app.id);
        }
    } else {
        for app_id in suite_catalog::smart_pack_defaults(pack, incumbents) {
            if let Some(app) = suite_catalog::find_app_by_id(app_id) {
                if let Some(group) = app.exclusive_group {
                    for peer in suite_catalog::SUITE_CATALOG {
                        if peer.exclusive_group == Some(group) {
                            selected.remove(peer.id);
                        }
                    }
                }
                selected.insert(app.id);
            }
        }
    }
}

/// Restores any legacy `.lnk` files previously parked in `data\startup-disabled\` before cleanup.
/// Security: strictly User-scope / confirmed unprivileged only, resolving Startup via `SHGetKnownFolderPath`.
fn restore_legacy_disabled_startup(scope: InstallScope, target_data: &Path) {
    if scope != InstallScope::User || !rustwin_vram::nt_basis::is_confirmed_unprivileged() {
        return;
    }
    let parked = target_data.join("startup-disabled");
    if !parked.is_dir() || !is_safe_non_reparse_path(&parked) {
        return;
    }
    let Some(startup_dir) = known_folder_path(&FOLDERID_STARTUP) else {
        return;
    };
    if !startup_dir.is_dir() || !is_safe_non_reparse_path(&startup_dir) {
        return;
    }
    if let Ok(rd) = fs::read_dir(&parked) {
        for e in rd.flatten() {
            let src = e.path();
            if src.is_file()
                && is_safe_non_reparse_path(&src)
                && let Some(name) = src.file_name()
            {
                let dst = startup_dir.join(name);
                if !dst.exists()
                    && is_safe_non_reparse_path(&dst)
                    && fs::rename(&src, &dst).is_err()
                {
                    let _ = fs::copy(&src, &dst);
                }
            }
        }
    }
}

fn copy_dir_safe(src: &Path, dst: &Path, rel_prefix: &str) -> Result<(Vec<String>, u64), String> {
    let mut copied = Vec::new();
    let mut bytes = 0u64;
    if !src.is_dir() {
        return Ok((copied, bytes));
    }
    if !is_safe_non_reparse_path(dst) {
        return Err(format!("Refusing reparse point dir: {}", dst.display()));
    }
    fs::create_dir_all(dst).map_err(|e| format!("mkdir {}: {e}", dst.display()))?;
    let rd = fs::read_dir(src).map_err(|e| format!("read_dir {}: {e}", src.display()))?;
    let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    entries.sort();
    for p in entries {
        if p.is_file()
            && !p.extension().is_some_and(|e| e.eq_ignore_ascii_case("woff2"))
            && let Some(name) = p.file_name().and_then(|n| n.to_str())
        {
            let out = dst.join(name);
            if !is_safe_non_reparse_path(&out) {
                return Err(format!("Refusing reparse point file: {}", out.display()));
            }
            fs::copy(&p, &out).map_err(|e| format!("copy {}: {e}", out.display()))?;
            bytes += fs::metadata(&out).map_or(0, |m| m.len());
            copied.push(format!(r"{rel_prefix}\{name}"));
        }
    }
    Ok((copied, bytes))
}

fn pack_standalone_bundle(
    self_image: &SelfImage,
    src_dir: &Path,
    out_exe: &Path,
) -> Result<String, String> {
    if !is_safe_non_reparse_path(out_exe) {
        return Err(format!("Refusing reparse output path: {}", out_exe.display()));
    }
    let stub_bytes = &self_image.bytes;
    if bundle::parse_embedded_bundle_bytes(stub_bytes)?.is_some() {
        return Err("Refusing to double-pack an already bundled rustwin-setup.exe".into());
    }

    let mut files: Vec<bundle::BundleFile> = Vec::new();
    for bin in CORE_BINS {
        let p = src_dir.join(bin);
        if !p.is_file() {
            return Err(format!("Missing binary for bundle: {}", p.display()));
        }
        let bytes = fs::read(&p).map_err(|e| format!("read {bin}: {e}"))?;
        files.push(bundle::BundleFile {
            rel_path: (*bin).to_string(),
            bytes,
        });
    }

    let mut found_theme = false;
    let mut found_lic = false;
    let mut found_tpl = false;
    for base in [
        Some(src_dir),
        src_dir.parent(),
        src_dir.parent().and_then(Path::parent),
    ]
    .into_iter()
    .flatten()
    {
        if !found_theme {
            let theme_root = base.join("themes").join("cosmic-carbon");
            if theme_root.is_dir() {
                found_theme = true;
                let fonts_dir = theme_root.join("fonts");
                if let Ok(rd) = fs::read_dir(&fonts_dir) {
                    let mut font_paths: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
                    font_paths.sort();
                    for p in font_paths {
                        if p.is_file()
                            && !p.extension().is_some_and(|x| x.eq_ignore_ascii_case("woff2"))
                            && let Some(name) = p.file_name().and_then(|n| n.to_str())
                        {
                            let bytes = fs::read(&p).map_err(|err| format!("read font {name}: {err}"))?;
                            files.push(bundle::BundleFile {
                                rel_path: format!(r"themes\cosmic-carbon\fonts\{name}"),
                                bytes,
                            });
                        }
                    }
                }
                for asset in ["rustwin-os.ico", "hero.jpg", "theme.toml"] {
                    let p = theme_root.join(asset);
                    if p.is_file() {
                        let bytes = fs::read(&p).map_err(|err| format!("read {asset}: {err}"))?;
                        files.push(bundle::BundleFile {
                            rel_path: format!(r"themes\cosmic-carbon\{asset}"),
                            bytes,
                        });
                    }
                }
            }
        }
        if !found_lic {
            let p = base.join("LICENSE");
            if p.is_file() {
                found_lic = true;
                files.push(bundle::BundleFile {
                    rel_path: "LICENSE".into(),
                    bytes: fs::read(&p).map_err(|err| format!("read LICENSE: {err}"))?,
                });
            }
        }
        if !found_tpl {
            let p = base.join("THIRD_PARTY_LICENSES.md");
            if p.is_file() {
                found_tpl = true;
                files.push(bundle::BundleFile {
                    rel_path: "THIRD_PARTY_LICENSES.md".into(),
                    bytes: fs::read(&p)
                        .map_err(|err| format!("read THIRD_PARTY_LICENSES.md: {err}"))?,
                });
            }
        }
    }

    let packed = bundle::append_bundle_to_stub(stub_bytes, &files)?;
    if let Some(parent) = out_exe.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }
    let tmp = out_exe.with_extension(format!("{}.tmp", std::process::id()));
    if !is_safe_non_reparse_path(&tmp) {
        return Err(format!("Refusing reparse tmp path: {}", tmp.display()));
    }
    fs::write(&tmp, &packed).map_err(|e| format!("write bundle tmp: {e}"))?;
    if fs::rename(&tmp, out_exe).is_err() {
        let _ = fs::remove_file(out_exe);
        if let Err(e) = fs::rename(&tmp, out_exe) {
            let _ = fs::remove_file(&tmp);
            return Err(format!("replace bundle exe: {e}"));
        }
    }
    Ok(format!(
        "Packed 1-file installer ({} files, {:.2} MB) -> {}",
        files.len(),
        packed.len() as f64 / (1024.0 * 1024.0),
        out_exe.display()
    ))
}

fn rollback_core_backups(target: &Path, backed_up: &[String]) {
    for rel in backed_up {
        let dst = target.join(rel);
        let prev = target.join(format!("{rel}.prev"));
        if prev.is_file() && is_safe_non_reparse_path(&prev) && is_safe_non_reparse_path(&dst) {
            let _ = fs::remove_file(&dst);
            let _ = fs::rename(&prev, &dst);
        }
    }
}

fn run_cli_user_isolated(cli: &Path, target: &Path, data_dir: &Path, args: &[&str]) {
    let _ = Command::new(cli)
        .args(args)
        .env("RUSTWIN_HOME", target)
        .env("RUSTWIN_DATA_DIR", data_dir)
        .env_remove("RUSTYFILES_CONFIG_DIR")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .status();
}

#[derive(Clone, Debug)]
pub(crate) struct InstallReport {
    pub file_count: usize,
    pub total_bytes: u64,
    pub target_dir: PathBuf,
    pub look: SetupLook,
    pub scope: InstallScope,
    pub selected_apps: Vec<String>,
    pub selected_est_mb: u32,
    pub is_upgrade: bool,
    /// `false` when the daemon was requested but did not answer.
    pub daemon_ok: bool,
    /// Outcome of the opt-in replacement steps; `None` when not requested.
    pub apps_removed: Option<bool>,
    pub file_manager_set: Option<bool>,
}

#[derive(Clone)]
struct InstallRequest {
    self_image: Arc<SelfImage>,
    scope: InstallScope,
    explicit_src: Option<PathBuf>,
    autostart: Option<bool>,
    look: Option<SetupLook>,
    selected_apps: Vec<String>,
    remove_apps: bool,
    file_manager: bool,
    start_daemon: bool,
    launch_hub_immediately: bool,
    launch_onboarding: bool,
    quiet: bool,
    ru: bool,
    /// Re-register everything as on a first install and drop a leftover per-user copy.
    reinstall: bool,
    /// The unelevated launcher saw a per-user install (invisible to another admin account).
    user_install_seen: bool,
}

/// True for the installed copy of setup itself. The updater's `Staging` subfolder does not count.
fn runs_from_install_dir(exe: &Path) -> bool {
    exe.parent().is_some_and(|parent| {
        [InstallScope::User, InstallScope::Machine]
            .iter()
            .any(|scope| {
                parent
                    .to_string_lossy()
                    .eq_ignore_ascii_case(&scope.target_dir().to_string_lossy())
            })
    })
}

fn pad_association_exists() -> bool {
    Command::new(system32_dir().join("reg.exe"))
        .args(["query", r"HKCU\Software\Classes\RustWinPad.File\shell\open\command"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .is_ok_and(|s| s.success())
}

/// Removes the per-user copy once the machine install is in place. Settings, Windows changes and
/// opt-in replacements stay, because the new install keeps using them.
fn remove_old_user_copy(self_exe: &Path, user_target: &Path) -> bool {
    replace::run_user_cli(
        InstallScope::Machine,
        self_exe,
        user_target,
        &["--uninstall", "--scope", "user", "--quiet", "--reinstall"],
        120_000,
    ) == Some(0)
}

/// The elevated supervisor task is (re)created on a fresh install, and on an update that already
/// had it or the older Run-key autostart. A user who turned autostart off keeps it off.
fn should_register_supervisor(
    scope: InstallScope,
    quiet: bool,
    autostart: Option<bool>,
    is_upgrade: bool,
    had_autostart: bool,
) -> bool {
    scope == InstallScope::Machine
        && !quiet
        && autostart != Some(false)
        && (!is_upgrade || had_autostart)
}

fn run_install<F>(req: &InstallRequest, mut on_progress: F) -> Result<InstallReport, String>
where
    F: FnMut(u8, &str, &str),
{
    on_progress(5, "Проверка прав и целостности путей...", "Checking permissions and path safety...");
    let elevated = rustwin_vram::nt_basis::is_process_elevated();
    validate_scope_elevation(req.scope, elevated)?;

    // P0-1: Verify optional `--expect-sha256` against the single in-memory `self_image.bytes`
    // buffer BEFORE touching disk or stopping any process.
    if let Some(ref expected) = req.self_image.expect_sha256 {
        bundle::verify_sha256_bytes(&req.self_image.bytes, expected)?;
    }

    // Starts PowerShell, so ask once and only when the answer matters.
    let another_user = req.scope == InstallScope::Machine
        && (req.reinstall && req.user_install_seen
            || !req.quiet && (req.remove_apps || req.file_manager))
        && replace::elevated_as_another_user();
    // The second test needs no PowerShell, so it still holds when the account query fails.
    if req.reinstall
        && req.user_install_seen
        && (another_user || !detect_is_upgrade(&InstallScope::User.target_dir()))
    {
        return Err(if req.ru {
            "Найдена установка «только для меня», а права администратора введены от другой учётной записи. Запустите установщик из учётной записи администратора.".into()
        } else {
            "A per-user install exists, but Administrator rights came from another account. Run setup from an administrator account.".into()
        });
    }

    let target = req.scope.target_dir();
    validate_target_dir(&target)?;
    let is_upgrade = detect_is_upgrade(&target);

    // P0-1: Extract embedded bundle from the SAME single in-memory `self_image.bytes` buffer (0 re-reads).
    let embedded = if req.explicit_src.is_none() {
        bundle::parse_embedded_bundle_bytes(&req.self_image.bytes)?
    } else {
        None
    };

    if let Some(ref b) = embedded {
        for bin in CORE_BINS {
            if !b.files.iter().any(|f| f.rel_path.eq_ignore_ascii_case(bin)) {
                return Err(format!("Embedded bundle missing required core binary: {bin}"));
            }
        }
    }

    let src_dir_opt = if embedded.is_none() {
        let src = find_source_dir(req.explicit_src.as_deref())?;
        for bin in CORE_BINS {
            if !src.join(bin).is_file() {
                return Err(format!("Missing binary in source folder: {bin}"));
            }
        }
        Some(src)
    } else {
        None
    };

    // P0-2: Snapshot WHICH RustWin components were running BEFORE stopping anything.
    let running_before = snapshot_running_components(&target);

    // P0-4: Ask `rustwin-pad.exe` FIRST before closing Hub, Bar, or Daemon (no 2.5s kill timeout).
    on_progress(
        12,
        "Проверка открытых окон RustWin Pad...",
        "Checking open RustWin Pad windows...",
    );
    request_close_pad_first(&target, req.quiet, req.ru)?;

    // A reinstall for all users first removes a per-user copy (settings stay), so there are never
    // two installs. If the new one then fails, running setup again finishes the job.
    let user_target = InstallScope::User.target_dir();
    let old_copy = req.reinstall
        && req.scope == InstallScope::Machine
        && !another_user
        && detect_is_upgrade(&user_target);
    let mcp_was_registered = old_copy
        && rustwin_vram::mcp_setup::detect_ai_clients()
            .iter()
            .any(|c| c.already_registered);
    let pad_was_associated = old_copy && pad_association_exists();
    if old_copy {
        request_close_pad_first(&user_target, req.quiet, req.ru)?;
    }

    // P0-3 + P1-1: Stop `rustwind.exe` FIRST via IPC (up to 8s wait), then stop remaining processes.
    on_progress(
        18,
        "Мягкая остановка фоновой службы и окон RustWin...",
        "Gracefully stopping RustWin background service and windows...",
    );
    let mut backed_up_bins: Vec<String> = Vec::new();
    let res = (|| -> Result<InstallReport, String> {
        stop_non_pad_processes(&target, req.ru)?;
        if old_copy {
            on_progress(24, "Удаление старой копии...", "Removing the old copy...");
            stop_non_pad_processes(&user_target, req.ru)?;
            if !remove_old_user_copy(&req.self_image.path, &user_target) {
                return Err(if req.ru {
                    "Не удалось убрать копию «только для меня», установка не начата.".into()
                } else {
                    "Could not remove the per-user copy; nothing was installed.".into()
                });
            }
        }

        let data_dir = target.join("data");
        if !is_safe_non_reparse_path(&data_dir) {
            return Err(format!("Refusing reparse point data dir: {}", data_dir.display()));
        }
        fs::create_dir_all(&data_dir).map_err(|e| format!("mkdir data failed: {e}"))?;

        // P1-1: Second stop pass right before renaming/writing new files (closes bar-respawn window).
        stop_non_pad_processes(&target, req.ru)?;

        on_progress(36, "Копирование бинарников и ресурсов темы...", "Copying binaries and theme assets...");
        let mut total_bytes = 0u64;
        let mut installed_rel_paths: Vec<String> = Vec::new();
        let mut embedded_stub_copy: Option<(usize, bool)> = None;

        if let Some(bundle_data) = embedded {
            embedded_stub_copy = Some((bundle_data.stub_len, bundle_data.is_signed));
            for entry in &bundle_data.files {
                if !bundle::is_safe_bundle_rel_path(&entry.rel_path) {
                    return Err(format!("Rejected unsafe bundle path: {}", entry.rel_path));
                }
                let dst = target.join(&entry.rel_path);
                if let Some(parent) = dst.parent() {
                    if !is_safe_non_reparse_path(parent) {
                        return Err(format!("Refusing reparse dir: {}", parent.display()));
                    }
                    fs::create_dir_all(parent)
                        .map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
                }
                if !is_safe_non_reparse_path(&dst) {
                    return Err(format!("Refusing reparse file: {}", dst.display()));
                }
                if CORE_BINS.iter().any(|&b| b.eq_ignore_ascii_case(&entry.rel_path)) && dst.is_file() {
                    let prev = target.join(format!("{}.prev", entry.rel_path));
                    if !is_safe_non_reparse_path(&prev) {
                        return Err(format!("Refusing reparse backup: {}", prev.display()));
                    }
                    let _ = fs::remove_file(&prev);
                    fs::rename(&dst, &prev)
                        .map_err(|e| format!("backup {} failed: {e}", entry.rel_path))?;
                    backed_up_bins.push(entry.rel_path.clone());
                }
                fs::write(&dst, &entry.bytes)
                    .map_err(|e| format!("write {} failed: {e}", entry.rel_path))?;
                total_bytes += entry.bytes.len() as u64;
                installed_rel_paths.push(entry.rel_path.clone());
            }
        } else if let Some(src) = src_dir_opt {
            for bin in CORE_BINS {
                let s = src.join(bin);
                let d = target.join(bin);
                if same_file_path(&s, &d) {
                    total_bytes += fs::metadata(&d).map_or(0, |m| m.len());
                    installed_rel_paths.push((*bin).to_string());
                    continue;
                }
                let prev = target.join(format!("{bin}.prev"));
                if !is_safe_non_reparse_path(&d) || !is_safe_non_reparse_path(&prev) {
                    return Err(format!("Refusing reparse point binary: {}", d.display()));
                }
                if d.is_file() {
                    let _ = fs::remove_file(&prev);
                    fs::rename(&d, &prev).map_err(|e| format!("backup {bin} failed: {e}"))?;
                    backed_up_bins.push((*bin).to_string());
                }
                fs::copy(&s, &d).map_err(|e| format!("copy {bin} failed: {e}"))?;
                total_bytes += fs::metadata(&d).map_or(0, |m| m.len());
                installed_rel_paths.push((*bin).to_string());
            }

            // Copy bundled fonts + OFL_NOTICE.txt, icon, hero.jpg, theme.toml, LICENSE & THIRD_PARTY_LICENSES.md
            let mut found_theme = false;
            let mut found_lic = false;
            let mut found_tpl = false;
            for base in [
                Some(src.as_path()),
                src.parent(),
                src.parent().and_then(Path::parent),
            ]
            .into_iter()
            .flatten()
            {
                if !found_theme {
                    let theme_root = base.join("themes").join("cosmic-carbon");
                    if theme_root.is_dir() {
                        found_theme = true;
                        let dst_theme = target.join("themes").join("cosmic-carbon");
                        let (font_rels, font_bytes) = copy_dir_safe(
                            &theme_root.join("fonts"),
                            &dst_theme.join("fonts"),
                            r"themes\cosmic-carbon\fonts",
                        )?;
                        installed_rel_paths.extend(font_rels);
                        total_bytes += font_bytes;

                        for asset in ["rustwin-os.ico", "hero.jpg", "theme.toml"] {
                            let src_a = theme_root.join(asset);
                            if src_a.is_file() {
                                let dst_a = dst_theme.join(asset);
                                if is_safe_non_reparse_path(&dst_a) {
                                    let _ = fs::create_dir_all(&dst_theme);
                                    if fs::copy(&src_a, &dst_a).is_ok() {
                                        total_bytes += fs::metadata(&dst_a).map_or(0, |m| m.len());
                                        installed_rel_paths.push(format!(r"themes\cosmic-carbon\{asset}"));
                                    }
                                }
                            }
                        }
                    }
                }
                if !found_lic {
                    let src_doc = base.join("LICENSE");
                    if src_doc.is_file() {
                        found_lic = true;
                        let dst_doc = target.join("LICENSE");
                        if is_safe_non_reparse_path(&dst_doc) && fs::copy(&src_doc, &dst_doc).is_ok() {
                            total_bytes += fs::metadata(&dst_doc).map_or(0, |m| m.len());
                            installed_rel_paths.push("LICENSE".into());
                        }
                    }
                }
                if !found_tpl {
                    let src_doc = base.join("THIRD_PARTY_LICENSES.md");
                    if src_doc.is_file() {
                        found_tpl = true;
                        let dst_doc = target.join("THIRD_PARTY_LICENSES.md");
                        if is_safe_non_reparse_path(&dst_doc) && fs::copy(&src_doc, &dst_doc).is_ok() {
                            total_bytes += fs::metadata(&dst_doc).map_or(0, |m| m.len());
                            installed_rel_paths.push("THIRD_PARTY_LICENSES.md".into());
                        }
                    }
                }
            }
        }

        // P0-1: Write the self-copy installer stub directly from the SAME single in-memory
        // `self_image.bytes` buffer (zero second/third disk reads of `current_exe()`).
        let dst_setup = target.join("rustwin-setup.exe");
        if !is_safe_non_reparse_path(&dst_setup) {
            return Err(format!("Refusing reparse point: {}", dst_setup.display()));
        }
        if !same_file_path(&req.self_image.path, &dst_setup) {
            let bytes_to_write: &[u8] = match embedded_stub_copy {
                Some((stub_len, false))
                    if stub_len > 0 && stub_len <= req.self_image.bytes.len() =>
                {
                    &req.self_image.bytes[..stub_len]
                }
                _ => &req.self_image.bytes,
            };
            fs::write(&dst_setup, bytes_to_write)
                .map_err(|e| format!("write rustwin-setup.exe failed: {e}"))?;
        }
        total_bytes += fs::metadata(&dst_setup).map_or(0, |m| m.len());
        installed_rel_paths.push("rustwin-setup.exe".into());

        on_progress(58, "Запись манифеста установленных файлов...", "Writing owned file manifest...");
        let file_count = write_installed_manifest(&target, &installed_rel_paths)?;

        on_progress(70, "Регистрация в Windows (ярлык, PATH, автозапуск)...", "Registering in Windows (shortcut, PATH, autostart)...");
        register_arp(req.scope, &target, total_bytes)?;
        let _ = create_start_menu_shortcut(req.scope, &target);
        let _ = sync_env_path(req.scope, &target, true);

        // P0-2 + P1-2: Preserve existing autostart on upgrade when unspecified, and never create a
        // duplicate `HKLM\...\Run` entry when `RustWin OS Core Supervisor` scheduled task exists.
        let had_autostart = is_upgrade
            && (supervisor_task_exists() || is_autostart_enabled_in_registry(req.scope));
        if should_register_supervisor(
            req.scope,
            req.quiet,
            req.autostart,
            is_upgrade && !req.reinstall,
            had_autostart,
        ) {
            let _ = replace::register_supervisor_task(&target);
        }
        if req.scope == InstallScope::Machine && req.autostart == Some(false) {
            delete_supervisor_task_best_effort();
        }
        let has_supervisor = req.scope == InstallScope::Machine && supervisor_task_exists();
        if let Some(enable_auto) =
            resolve_autostart_action(is_upgrade, req.autostart, req.scope, has_supervisor)
        {
            set_autostart(req.scope, &target, enable_auto)?;
        }

        // P0-2: Preserve existing look and theme on upgrade when `--look` was not explicitly passed.
        let look_action = resolve_look_action(is_upgrade, req.look);
        if let Some(target_look) = look_action {
            on_progress(
                82,
                match target_look {
                    SetupLook::Classic => "Применение вида: Привычный Windows (classic)...",
                    SetupLook::Hybrid => "Применение вида: Визуал Windows · Всё наше (hybrid)...",
                    SetupLook::Full => "Применение вида: Полный RustWin OS (full)...",
                },
                match target_look {
                    SetupLook::Classic => "Applying look: Familiar Windows (classic)...",
                    SetupLook::Hybrid => "Applying look: Windows Look · All RustWin (hybrid)...",
                    SetupLook::Full => "Applying look: Full RustWin OS (full)...",
                },
            );
            let cli = target.join("rustwin.exe");
            let look_args = target_look.look_cli_args();
            // Silent/unattended Machine-scope installs (WinGet / MSI / CI `--quiet`) persist the
            // requested look into `data\rustwin-os.toml` and skip cross-token `seclogon` spawns
            // (interactive installs apply immediately in the user's desktop session).
            if cli.is_file() && is_safe_non_reparse_path(&cli) {
                if req.scope == InstallScope::Machine {
                    let _ = write_machine_look_manifest(&data_dir, target_look);
                    if !req.quiet {
                        let _ = rustwin_vram::nt_basis::spawn_medium_integrity_wait_timeout(
                            &cli,
                            look_args,
                            true,
                            8000,
                        );
                    }
                } else {
                    run_cli_user_isolated(&cli, &target, &data_dir, look_args);
                }
            }
        } else {
            on_progress(
                82,
                "Сохранение текущих настроек вида и темы...",
                "Preserving existing look and theme settings...",
            );
        }

        let cli = target.join("rustwin.exe");
        if !req.selected_apps.is_empty() {
            if req.scope == InstallScope::User && rustwin_vram::nt_basis::is_confirmed_unprivileged() {
                let _ = suite_catalog::write_pending_packs_to(
                    &data_dir.join("pending-packs.txt"),
                    &req.selected_apps,
                );
            } else {
                // Elevated setup must not write into the user profile itself; the Medium-IL CLI
                // queues the selection so it survives closing setup without opening Hub.
                let csv = req.selected_apps.join(",");
                let _ = replace::run_user_cli(req.scope, &cli, &target, &["queue-packs", &csv], 30_000);
            }
        }

        let mut apps_removed = None;
        let mut file_manager_set = None;
        let wrong_account = another_user && (req.remove_apps || req.file_manager);
        if wrong_account {
            apps_removed = req.remove_apps.then_some(false);
            file_manager_set = req.file_manager.then_some(false);
        }
        if req.remove_apps && !wrong_account {
            on_progress(86, "Удаление встроенных приложений Microsoft...", "Removing Microsoft inbox apps...");
            apps_removed = Some(
                replace::run_user_cli(req.scope, &cli, &target, &["inbox-apps", "remove", "--apply"], 600_000)
                    == Some(0),
            );
        }
        if req.file_manager && !wrong_account {
            on_progress(89, "Скачивание и установка файлового менеджера RustyFiles...", "Downloading and installing the RustyFiles file manager...");
            file_manager_set = Some(
                replace::run_user_cli(req.scope, &cli, &target, &["filemanager", "install", "--apply"], 900_000)
                    == Some(0),
            );
        }

        let reported_look = look_action
            .or_else(|| read_existing_look(req.scope, &target))
            .unwrap_or(SetupLook::Classic);

        // P0-2 + P1-2: Restart every previously-running component on upgrade (even under `--quiet`),
        // start elevated supervisor task on Machine scope when present (verified via IPC ping),
        // launch `rustwin-bar.exe` cleanly for interactive `Hybrid` / `Full` installs,
        // and pass `--updated` (NEVER `--onboarding`) when relaunching Hub after an upgrade.
        let (start_daemon, start_bar, launch_hub, effective_onboarding) =
            resolve_post_install_launches(
                is_upgrade,
                req.quiet,
                req.start_daemon,
                req.launch_hub_immediately,
                req.launch_onboarding,
                look_action,
                reported_look,
                running_before,
            );

        let mut daemon_ok = true;
        if start_daemon {
            on_progress(
                92,
                "Запуск и проверка фоновой службы RustWin...",
                "Starting and verifying RustWin background service...",
            );
            let expected_ver = is_upgrade.then_some(VERSION);
            if let Err(err) = start_and_verify_daemon(req.scope, &target, expected_ver) {
                if is_upgrade {
                    return Err(err);
                }
                // On a fresh install (ARP/PATH already registered), treat a slow first ping as a
                // non-fatal warning rather than rolling back a cleanly installed system.
                daemon_ok = false;
                on_progress(
                    95,
                    "Служба запускается в фоне...",
                    "Background service is still starting...",
                );
            }
        }
        if start_bar {
            let bar = target.join("rustwin-bar.exe");
            if bar.is_file() && is_safe_non_reparse_path(&bar) {
                let _ = rustwin_vram::nt_basis::spawn_medium_integrity(&bar, &[], true);
            }
        }
        if launch_hub {
            let hub = target.join("rustwin-hub.exe");
            if hub.is_file() && is_safe_non_reparse_path(&hub) {
                let hub_args_owned =
                    build_hub_launch_args(&req.selected_apps, effective_onboarding, is_upgrade);
                let hub_args_ref: Vec<&str> = hub_args_owned.iter().map(String::as_str).collect();
                let _ = rustwin_vram::nt_basis::spawn_medium_integrity(&hub, &hub_args_ref, false);
            }
        }

        if old_copy {
            // Associations and AI clients pointed at the removed per-user folder.
            if pad_was_associated {
                let _ = replace::run_user_cli(req.scope, &cli, &target, &["pad", "--register"], 60_000);
            }
            if mcp_was_registered {
                let _ = replace::run_user_cli(req.scope, &cli, &target, &["mcp-setup", "--apply", "--registered-only"], 60_000);
            }
        }

        let sel_refs: Vec<&str> = req.selected_apps.iter().map(String::as_str).collect();
        let selected_est_mb = suite_catalog::estimate_total_mb(&sel_refs);
        on_progress(100, "Готово!", "Complete!");
        Ok(InstallReport {
            file_count,
            total_bytes,
            target_dir: target.clone(),
            look: reported_look,
            scope: req.scope,
            selected_apps: req.selected_apps.clone(),
            selected_est_mb,
            is_upgrade,
            daemon_ok,
            apps_removed,
            file_manager_set,
        })
    })();

    if res.is_err() {
        // Stop any newly-spawned process holding locks before restoring `.prev` backups,
        // then relaunch the previous working daemon with verified IPC ping recovery.
        let _ = stop_non_pad_processes(&target, req.ru);
        rollback_core_backups(&target, &backed_up_bins);
        if running_before.any_running() {
            relaunch_running_snapshot(req.scope, &target, running_before);
        }
    }
    res
}

/// Stops an uninstall before anything is deleted when `rustwin restore` did not succeed, so the
/// rollback snapshots survive for another attempt.
fn require_restored(code: Option<u32>, force: bool, ru: bool) -> Result<(), String> {
    if force || code == Some(0) {
        return Ok(());
    }
    Err(if ru {
        "Удаление остановлено, ничего не стёрто: `rustwin restore` не смог вернуть настройки Windows. Запустите `rustwin restore`, посмотрите ошибку и повторите (или `rustwin-setup --uninstall --force`).".into()
    } else {
        "Uninstall stopped, nothing was deleted: `rustwin restore` could not restore Windows settings. Run `rustwin restore` to see the error, then retry (or `rustwin-setup --uninstall --force`).".into()
    })
}

fn run_uninstall<F>(
    scope: InstallScope,
    ru: bool,
    quiet: bool,
    force: bool,
    // Replacing this copy with another one: remove files and registrations only, keep settings,
    // Windows changes, opt-in replacements and MCP entries.
    for_reinstall: bool,
    mut on_progress: F,
) -> Result<(String, bool), String>
where
    F: FnMut(u8, &str, &str),
{
    on_progress(8, "Проверка области установки...", "Validating uninstall scope...");
    let elevated = rustwin_vram::nt_basis::is_process_elevated();
    validate_scope_elevation(scope, elevated)?;

    let target = scope.target_dir();
    validate_target_dir(&target)?;
    // Beside a machine install, the per-user data folder and Windows changes belong to it.
    let for_reinstall = for_reinstall
        || (scope == InstallScope::User && detect_is_upgrade(&InstallScope::Machine.target_dir()));

    // Snapshot running components BEFORE stopping anything so failure recovery can restore them.
    let running_before = snapshot_running_components(&target);

    // Step 1 (P0-4): Ask `rustwin-pad.exe` FIRST before mutating state or stopping Hub/Bar/Daemon!
    on_progress(
        18,
        "Проверка открытых окон RustWin Pad...",
        "Checking open RustWin Pad windows...",
    );
    request_close_pad_first(&target, quiet, ru)?;

    let res = (|| -> Result<(String, bool), String> {
        // Step 2 (P0-3): Run `<install_dir>\rustwin.exe restore` WHILE `rustwind.exe` is still alive
        // so hidden virtual-desktop windows, throttled processes, AND `.txt` Pad associations are cleanly restored!
        on_progress(
            36,
            "Восстановление окон, ассоциаций и режима Windows (rustwin restore)...",
            "Restoring windows, file associations & stock Windows state (rustwin restore)...",
        );
        let cli = target.join("rustwin.exe");
        let target_data = target.join("data");
        match scope {
            _ if for_reinstall => {}
            InstallScope::Machine => {
                // Security: NEVER call Medium-IL user-profile mutations directly from elevated High-IL!
                // During silent unattended Machine-scope uninstall (`--quiet`) when no daemon is running
                // (e.g. headless CI / WinGet cleanup), skip cross-token `seclogon` spawns to avoid
                // hanging on non-interactive runner sessions. Interactive uninstalls and any live
                // daemon session always run `rustwin restore` while `rustwind` is still alive.
                if (!quiet || running_before.daemon)
                    && cli.is_file()
                    && is_safe_non_reparse_path(&cli)
                {
                    // The elevated daemon rejects a Medium-IL stop request, which would fail the
                    // restore below, so this elevated process stops it first.
                    stop_non_pad_processes(&target, ru)?;
                    let code = replace::run_user_cli(scope, &cli, &target, &["restore"], 60_000);
                    // A silent uninstall on a headless runner may be unable to start the
                    // user-level process at all; only a real failure stops it.
                    if !(quiet && code.is_none()) {
                        require_restored(code, force, ru)?;
                    }
                    let _ = rustwin_vram::nt_basis::spawn_medium_integrity_wait_timeout(
                        &cli,
                        &["look", "classic"],
                        true,
                        5000,
                    );
                    let _ = rustwin_vram::nt_basis::spawn_medium_integrity_wait_timeout(
                        &cli,
                        &["mcp-setup", "--uninstall"],
                        true,
                        5000,
                    );
                }
            }
            InstallScope::User => {
                if cli.is_file() && is_safe_non_reparse_path(&cli) {
                    let code = replace::run_user_cli(scope, &cli, &target, &["restore"], 60_000);
                    require_restored(code, force, ru)?;
                    run_cli_user_isolated(&cli, &target, &target_data, &["look", "classic"]);
                }
                if rustwin_vram::nt_basis::is_confirmed_unprivileged() {
                    let _ = rustwin_vram::mcp_setup::unregister_rustwin_mcp(false);
                }
            }
        }

        // Undo the opt-in replacements. Their journal lives outside the install directory, so a
        // failure here is reported but stays retryable and does not block the uninstall.
        let mut replacements_left = false;
        if !for_reinstall
            && (!quiet || running_before.daemon)
            && cli.is_file()
            && is_safe_non_reparse_path(&cli)
        {
            for args in [["inbox-apps", "restore", "--apply"], ["filemanager", "restore", "--apply"]] {
                replacements_left |= replace::run_user_cli(scope, &cli, &target, &args, 600_000) != Some(0);
            }
        }

        // Step 3 (P0-3 + P1-1): Stop daemon FIRST via IPC (up to 8s wait) and stop remaining processes.
        on_progress(
            54,
            "Мягкая остановка rustwind и оставшихся процессов...",
            "Gracefully stopping rustwind and remaining processes...",
        );
        stop_non_pad_processes(&target, ru)?;

        // Step 4 (P1-6): Delete `RustWin OS Core Supervisor` scheduled task (best-effort),
        // Run keys, ProgramData, Start Menu shortcut, PATH, ARP, and owned install files.
        on_progress(
            68,
            "Очистка планировщика, автозапуска, ярлыков, PATH и ARP...",
            "Removing supervisor task, autostart, Start Menu shortcut, PATH & ARP...",
        );
        if !(for_reinstall && scope == InstallScope::User) {
            delete_supervisor_task_best_effort();
        }
        let mut machine_left = false;
        if scope == InstallScope::Machine {
            if !for_reinstall && cli.is_file() && is_safe_non_reparse_path(&cli) {
                machine_left = !replace::restore_machine_policies(&cli);
            }
            let _ = clean_program_data_rustwin(&program_data_rustwin_dir(), machine_left);
        }
        if !for_reinstall {
            restore_legacy_disabled_startup(scope, &target_data);
        }
        set_autostart(scope, &target, false)?;
        remove_start_menu_shortcut(scope);
        let _ = sync_env_path(scope, &target, false);
        unregister_arp(scope)?;

        // Second stop pass right before removing files (closes any mid-uninstall respawn window).
        stop_non_pad_processes(&target, ru)?;

        on_progress(
            86,
            "Удаление файлов RustWin по манифесту (0-diff)...",
            "Removing owned RustWin files from manifest (0-diff)...",
        );
        let self_exe = std::env::current_exe().ok();
        let (self_inside_target, preserved) =
            remove_owned_target_contents(&target, self_exe.as_deref(), for_reinstall)?;

        if self_inside_target
            && !for_reinstall
            && let Some(ref s) = self_exe
        {
            let sys32 = system32_dir();
            let cmd_exe = sys32.join("cmd.exe");
            let ping_exe = sys32.join("ping.exe");
            let p_str = ping_exe.to_string_lossy();
            let s_str = s.to_string_lossy();
            let t_str = target.to_string_lossy();
            let safe_cmd_arg = |v: &str| {
                !v.is_empty()
                    && !v
                        .chars()
                        .any(|c| matches!(c, '"' | '%' | '!' | '^' | '\r' | '\n'))
            };
            if safe_cmd_arg(&p_str) && safe_cmd_arg(&s_str) && safe_cmd_arg(&t_str) {
                // Security: `/D /V:OFF` disables HKCU `Command Processor\AutoRun` (prevents Medium->High IL LPE)
                // and disables delayed `!var!` expansion during elevated Machine-scope ARP self-cleanup.
                let raw_args = format!(
                    "/D /V:OFF /C \"\"{p_str}\" 127.0.0.1 -n 3 >NUL & del /F /Q \"{s_str}\" >NUL 2>&1 & rmdir \"{t_str}\" >NUL 2>&1\""
                );
                let _ = Command::new(&cmd_exe)
                    .current_dir(&sys32)
                    .raw_arg(&raw_args)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .creation_flags(CREATE_NO_WINDOW)
                    .spawn();
            }
        }

        on_progress(100, "Удаление завершено!", "Uninstall complete!");
        let msg = if preserved > 0 {
            if ru {
                format!(
                    "RustWin OS ({}) удалён (0-diff Stock). Сохранено сторонних пользовательских файлов в папке: {preserved}.",
                    scope.as_str()
                )
            } else {
                format!(
                    "Uninstalled ({}) cleanly -> 0-diff Stock state ({preserved} non-RustWin user file(s) preserved).",
                    scope.as_str()
                )
            }
        } else if ru {
            format!(
                "RustWin OS ({}) полностью удалён -> чистое 0-diff состояние Stock Windows.",
                scope.as_str()
            )
        } else {
            format!("Uninstalled ({}) cleanly -> 0-diff Stock state", scope.as_str())
        };
        let msg = if machine_left {
            let note = if ru {
                "Внимание: часть системных политик не откачена, журнал сохранён в ProgramData\\RustWin\\elevated."
            } else {
                "Warning: some machine-wide policies were not reverted; the journal is kept in ProgramData\\RustWin\\elevated."
            };
            format!("{msg} {note}")
        } else {
            msg
        };
        let msg = if replacements_left {
            let note = if ru {
                "Внимание: часть приложений Microsoft или файловый менеджер не восстановлены (верните их из Microsoft Store / «Приложения»)."
            } else {
                "Warning: some Microsoft apps or the file manager were not restored (use Microsoft Store / Installed apps)."
            };
            format!("{msg} {note}")
        } else {
            msg
        };
        Ok((msg, self_inside_target))
    })();

    if res.is_err() && running_before.any_running() {
        relaunch_running_snapshot(scope, &target, running_before);
    }
    res
}

fn run_restore_windows<F>(
    scope: InstallScope,
    source_dir: Option<&Path>,
    ru: bool,
    mut on_progress: F,
) -> Result<String, String>
where
    F: FnMut(u8, &str, &str),
{
    on_progress(15, "Поиск установленного rustwin.exe...", "Locating rustwin.exe...");
    let elevated = rustwin_vram::nt_basis::is_process_elevated();
    validate_scope_elevation(scope, elevated)?;

    let target = scope.target_dir();
    let target_cli = target.join("rustwin.exe");
    let cli = if target_cli.is_file() && is_safe_non_reparse_path(&target_cli) {
        target_cli
    } else if !elevated {
        let src = find_source_dir(source_dir)?;
        let cand = src.join("rustwin.exe");
        if cand.is_file() && is_safe_non_reparse_path(&cand) {
            cand
        } else {
            return Err(if ru {
                "Не найден rustwin.exe для восстановления Windows.".into()
            } else {
                "rustwin.exe not found to restore Windows state.".into()
            });
        }
    } else {
        return Err(if ru {
            "В %ProgramFiles%\\RustWin не найден rustwin.exe.".into()
        } else {
            "rustwin.exe not found in %ProgramFiles%\\RustWin.".into()
        });
    };

    on_progress(45, "Выполнение rustwin mode stock...", "Running rustwin mode stock...");
    let mut failed: Vec<&str> = Vec::new();
    let steps: [(&str, &[&str]); 4] = [
        ("mode stock", &["mode", "stock"]),
        ("look classic", &["look", "classic"]),
        ("inbox-apps restore", &["inbox-apps", "restore", "--apply"]),
        ("filemanager restore", &["filemanager", "restore", "--apply"]),
    ];
    for (i, (name, args)) in steps.iter().enumerate() {
        on_progress(45 + 12 * i as u8, "Возврат настроек Windows...", "Restoring Windows settings...");
        if replace::run_user_cli(scope, &cli, &target, args, 600_000) != Some(0) {
            failed.push(name);
        }
    }
    if !failed.is_empty() {
        let list = failed.join(", ");
        return Err(if ru {
            format!("Восстановлено не всё, не выполнились шаги: {list}. Повторите или запустите их через rustwin.exe.")
        } else {
            format!("Not everything was restored, failed steps: {list}. Retry or run them with rustwin.exe.")
        });
    }

    on_progress(100, "Готово!", "Complete!");
    Ok(if ru {
        "Стандартный режим и внешний вид Windows восстановлены (rustwin mode stock + rustwin look classic). RustWin OS остаётся установленным."
            .into()
    } else {
        "Standard Windows mode and visual look restored (rustwin mode stock + rustwin look classic). RustWin OS remains installed."
            .into()
    })
}

// ---------------- Native Zero-VRAM 3-Screen Wizard State & Event Loop ----------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum SetupScreen {
    Main,
    Packs,
    Progress,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum AsyncJobKind {
    Install,
    Uninstall,
    RestoreWindows,
}

#[derive(Clone, Debug)]
pub(crate) enum JobOutcome {
    Installed(InstallReport),
    Uninstalled { msg: String, self_inside: bool },
    Restored(String),
    Failed(String),
}

struct SharedProgress {
    percent: u8,
    step_ru: String,
    step_en: String,
    done: Option<JobOutcome>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum BtnAction {
    ToggleLang,
    SelectLook(SetupLook),
    ScopeUser,
    ScopeMachine,
    ToggleAutoStart,
    ToggleRemoveApps,
    ToggleFileManager,
    OpenPacks,
    BackToMain,
    TogglePack(SuitePack),
    ExpandPack(SuitePack),
    ToggleApp(&'static str),
    ClearPacks,
    ScrollTrackClick,
    DoInstall,
    DoRestoreWindows,
    DoUninstall,
    LaunchHubAndClose,
    CloseSetup,
}

pub(crate) struct Hit {
    pub rc: Rect,
    pub act: BtnAction,
}

pub(crate) struct SetupApp {
    pub dpi: u32,
    pub w: i32,
    pub h: i32,
    pub ru: bool,
    pub screen: SetupScreen,
    pub look: SetupLook,
    pub scope: InstallScope,
    pub autostart: bool,
    /// Explicit user choice; when `None` only the Full look preselects the replacement.
    pub remove_apps_choice: Option<bool>,
    pub file_manager_choice: Option<bool>,
    reinstall: bool,
    user_install_seen: bool,
    pub launch_onboarding: bool,
    pub elevated: bool,
    pub source_dir: Option<PathBuf>,
    pub selected_apps: HashSet<&'static str>,
    pub(crate) paid_incumbents: PaidIncumbents,
    pub expanded_packs: HashSet<SuitePack>,
    pub pack_scroll_y: i32,
    pub pack_max_scroll: i32,
    pub busy: bool,
    pub active_job: AsyncJobKind,
    pub progress_pct: u8,
    pub progress_step_ru: String,
    pub progress_step_en: String,
    pub job_outcome: Option<JobOutcome>,
    pub shared_progress: Arc<Mutex<SharedProgress>>,
    pub status: String,
    pub status_err: bool,
    pub hover: (i32, i32),
    pub pressed_act: Option<BtnAction>,
    pub dragging_scrollbar: bool,
    pub scrollbar_drag_offset: i32,
    pub scrollbar_thumb_rc: Rect,
    pub hits: Vec<Hit>,
    look_user_changed: bool,
    autostart_user_changed: bool,
    self_image: Arc<SelfImage>,
}

enum ClickEffect {
    None,
    ElevateMachine {
        source_dir: Option<PathBuf>,
        look: Option<SetupLook>,
        autostart: Option<bool>,
        expect_sha256: Option<[u8; 32]>,
        ru: bool,
        selected_apps: Vec<String>,
        remove_apps: Option<bool>,
        file_manager: Option<bool>,
        reinstall: bool,
        user_install_seen: bool,
    },
    StartInstall(InstallRequest),
    ConfirmUninstall {
        scope: InstallScope,
        ru: bool,
    },
    ConfirmRestore {
        scope: InstallScope,
        source_dir: Option<PathBuf>,
        ru: bool,
    },
    LaunchHubAndClose {
        target_dir: PathBuf,
        selected_apps: Vec<String>,
        launch_onboarding: bool,
        is_upgrade: bool,
    },
    CloseWindow,
}

impl SetupApp {
    #[allow(clippy::too_many_arguments)]
    fn new(
        dpi: u32,
        w: i32,
        h: i32,
        ru: bool,
        scope: InstallScope,
        look: SetupLook,
        autostart: bool,
        look_user_changed: bool,
        autostart_user_changed: bool,
        elevated: bool,
        source_dir: Option<PathBuf>,
        selected_apps: HashSet<&'static str>,
        paid_incumbents: PaidIncumbents,
        self_image: Arc<SelfImage>,
    ) -> Self {
        Self {
            dpi: dpi.max(96),
            w: w.max(1),
            h: h.max(1),
            ru,
            screen: SetupScreen::Main,
            look,
            scope,
            autostart,
            remove_apps_choice: None,
            file_manager_choice: None,
            launch_onboarding: true,
            reinstall: false,
            user_install_seen: false,
            elevated,
            source_dir,
            selected_apps,
            paid_incumbents,
            expanded_packs: HashSet::new(),
            pack_scroll_y: 0,
            pack_max_scroll: 0,
            busy: false,
            active_job: AsyncJobKind::Install,
            progress_pct: 0,
            progress_step_ru: String::new(),
            progress_step_en: String::new(),
            job_outcome: None,
            shared_progress: Arc::new(Mutex::new(SharedProgress {
                percent: 0,
                step_ru: String::new(),
                step_en: String::new(),
                done: None,
            })),
            status: String::new(),
            status_err: false,
            hover: (-1, -1),
            pressed_act: None,
            dragging_scrollbar: false,
            scrollbar_drag_offset: 0,
            scrollbar_thumb_rc: Rect::default(),
            hits: Vec::with_capacity(64),
            look_user_changed,
            autostart_user_changed,
            self_image,
        }
    }

    pub(crate) fn remove_apps(&self) -> bool {
        // Removing apps deletes their local data, so it is always an explicit tick.
        self.remove_apps_choice.unwrap_or(false)
    }

    pub(crate) fn file_manager(&self) -> bool {
        self.file_manager_choice.unwrap_or(self.look == SetupLook::Full)
    }

    pub(crate) fn t<'a>(&self, ru: &'a str, en: &'a str) -> &'a str {
        if self.ru { ru } else { en }
    }

    fn scroll_to_thumb_y(&mut self, desired_thumb_top: i32) {
        let (_, sb) = compute_packs_viewport(self.w, self.h, self.dpi);
        if sb.height() <= 0 || self.pack_max_scroll <= 0 {
            return;
        }
        let thumb_h = self
            .scrollbar_thumb_rc
            .height()
            .clamp(dip(self.dpi, 26), sb.height());
        let travel = (sb.height() - thumb_h).max(1);
        let frac = ((desired_thumb_top - sb.top) as f64 / travel as f64).clamp(0.0, 1.0);
        self.pack_scroll_y = (frac * self.pack_max_scroll as f64).round() as i32;
    }

    fn click(&mut self, act: BtnAction, click_y: i32) -> ClickEffect {
        match act {
            BtnAction::ToggleLang => self.ru = !self.ru,
            BtnAction::SelectLook(l) => {
                if !self.busy {
                    self.look = l;
                    self.look_user_changed = true;
                }
            }
            BtnAction::ScopeUser => {
                if self.elevated {
                    self.status = self
                        .t(
                            "Для установки «Только для меня» запустите без прав Администратора",
                            "Run setup without Administrator rights for 'Only for me' install",
                        )
                        .into();
                    self.status_err = true;
                } else {
                    self.scope = InstallScope::User;
                    self.status.clear();
                }
            }
            BtnAction::ScopeMachine => {
                if !self.elevated {
                    return ClickEffect::ElevateMachine {
                        source_dir: self.source_dir.clone(),
                        look: self.look_user_changed.then_some(self.look),
                        autostart: self.autostart_user_changed.then_some(self.autostart),
                        expect_sha256: self.self_image.expect_sha256,
                        ru: self.ru,
                        selected_apps: ordered_selected_app_ids(&self.selected_apps),
                        remove_apps: self.remove_apps_choice,
                        file_manager: self.file_manager_choice,
                        reinstall: self.reinstall,
                        user_install_seen: self.user_install_seen,
                    };
                } else {
                    self.scope = InstallScope::Machine;
                    self.status.clear();
                }
            }
            BtnAction::ToggleAutoStart => {
                self.autostart = !self.autostart;
                self.autostart_user_changed = true;
            }
            BtnAction::ToggleRemoveApps => {
                self.remove_apps_choice = Some(!self.remove_apps());
            }
            BtnAction::ToggleFileManager => {
                self.file_manager_choice = Some(!self.file_manager());
            }
            BtnAction::OpenPacks => {
                if !self.busy {
                    self.screen = SetupScreen::Packs;
                }
            }
            BtnAction::BackToMain => {
                if !self.busy {
                    self.screen = SetupScreen::Main;
                    self.dragging_scrollbar = false;
                }
            }
            BtnAction::TogglePack(pack) => {
                apply_smart_pack_toggle(&mut self.selected_apps, pack, &self.paid_incumbents);
            }
            BtnAction::ExpandPack(pack) => {
                if !self.expanded_packs.remove(&pack) {
                    self.expanded_packs.insert(pack);
                }
            }
            BtnAction::ToggleApp(app_id) => {
                suite_catalog::toggle_selection_with_radio(&mut self.selected_apps, app_id);
            }
            BtnAction::ClearPacks => {
                self.selected_apps.clear();
            }
            BtnAction::ScrollTrackClick => {
                let half = self.scrollbar_thumb_rc.height() / 2;
                self.scroll_to_thumb_y(click_y - half);
            }
            BtnAction::DoInstall => {
                if self.busy {
                    return ClickEffect::None;
                }
                let selected_apps = ordered_selected_app_ids(&self.selected_apps);
                self.begin_async_job(
                    AsyncJobKind::Install,
                    "Подготовка установки...",
                    "Preparing installation...",
                );
                return ClickEffect::StartInstall(InstallRequest {
                    self_image: self.self_image.clone(),
                    scope: self.scope,
                    explicit_src: self.source_dir.clone(),
                    autostart: self.autostart_user_changed.then_some(self.autostart),
                    look: self.look_user_changed.then_some(self.look),
                    selected_apps,
                    remove_apps: self.remove_apps(),
                    file_manager: self.file_manager(),
                    start_daemon: true,
                    launch_hub_immediately: false,
                    launch_onboarding: self.launch_onboarding && !self.reinstall,
                    quiet: false,
                    ru: self.ru,
                    reinstall: self.reinstall,
                    user_install_seen: self.user_install_seen,
                });
            }
            BtnAction::DoRestoreWindows => {
                if self.busy {
                    return ClickEffect::None;
                }
                return ClickEffect::ConfirmRestore {
                    scope: self.scope,
                    source_dir: self.source_dir.clone(),
                    ru: self.ru,
                };
            }
            BtnAction::DoUninstall => {
                if self.busy {
                    return ClickEffect::None;
                }
                return ClickEffect::ConfirmUninstall {
                    scope: self.scope,
                    ru: self.ru,
                };
            }
            BtnAction::LaunchHubAndClose => {
                let (target_dir, selected_apps, is_upgrade) = match self.job_outcome {
                    Some(JobOutcome::Installed(ref rep)) => (
                        rep.target_dir.clone(),
                        rep.selected_apps.clone(),
                        rep.is_upgrade,
                    ),
                    _ => (
                        self.scope.target_dir(),
                        ordered_selected_app_ids(&self.selected_apps),
                        false,
                    ),
                };
                return ClickEffect::LaunchHubAndClose {
                    target_dir,
                    selected_apps,
                    launch_onboarding: self.launch_onboarding && !is_upgrade,
                    is_upgrade,
                };
            }
            BtnAction::CloseSetup => {
                if !self.busy {
                    return ClickEffect::CloseWindow;
                }
            }
        }
        ClickEffect::None
    }

    fn begin_async_job(&mut self, kind: AsyncJobKind, ru: &str, en: &str) {
        self.busy = true;
        self.active_job = kind;
        self.screen = SetupScreen::Progress;
        self.progress_pct = 5;
        self.progress_step_ru = ru.to_string();
        self.progress_step_en = en.to_string();
        self.job_outcome = None;
        self.status.clear();
        self.status_err = false;
        if let Ok(mut guard) = self.shared_progress.lock() {
            guard.percent = 5;
            guard.step_ru = ru.to_string();
            guard.step_en = en.to_string();
            guard.done = None;
        }
    }
}

fn spawn_worker_thread<F>(hwnd: isize, shared: Arc<Mutex<SharedProgress>>, work: F)
where
    F: FnOnce(&mut dyn FnMut(u8, &str, &str)) -> JobOutcome + Send + 'static,
{
    std::thread::spawn(move || {
        let mut report_progress = |pct: u8, ru: &str, en: &str| {
            if let Ok(mut g) = shared.lock() {
                g.percent = pct;
                g.step_ru = ru.to_string();
                g.step_en = en.to_string();
            }
            unsafe {
                let _ = PostMessageW(hwnd, WM_APP_SETUP_PROGRESS, usize::from(pct), 0);
            }
        };
        let outcome = work(&mut report_progress);
        if let Ok(mut g) = shared.lock() {
            g.percent = 100;
            g.done = Some(outcome);
        }
        unsafe {
            let _ = PostMessageW(hwnd, WM_APP_SETUP_DONE, 0, 0);
        }
    });
}

fn handle_click_effect(hwnd: isize, cell: &RefCell<SetupApp>, eff: ClickEffect) {
    match eff {
        ClickEffect::None => {}
        ClickEffect::CloseWindow => unsafe {
            let _ = DestroyWindow(hwnd);
        },
        ClickEffect::LaunchHubAndClose {
            target_dir,
            selected_apps,
            launch_onboarding,
            is_upgrade,
        } => {
            let hub = target_dir.join("rustwin-hub.exe");
            if hub.is_file() && is_safe_non_reparse_path(&hub) {
                let owned = build_hub_launch_args(&selected_apps, launch_onboarding, is_upgrade);
                let refs: Vec<&str> = owned.iter().map(String::as_str).collect();
                let _ = rustwin_vram::nt_basis::spawn_medium_integrity(&hub, &refs, false);
            }
            unsafe {
                let _ = DestroyWindow(hwnd);
            }
        }
        ClickEffect::StartInstall(req) => {
            let shared = cell.borrow().shared_progress.clone();
            spawn_worker_thread(hwnd, shared, move |prog| match run_install(&req, prog) {
                Ok(rep) => JobOutcome::Installed(rep),
                Err(e) => JobOutcome::Failed(e),
            });
        }
        ClickEffect::ConfirmUninstall { scope, ru } => {
            // SAFETY: `RefCell<SetupApp>` is NOT borrowed while modal `MessageBoxW` runs.
            if !confirm_destructive_action(hwnd, ru, AsyncJobKind::Uninstall) {
                return;
            }
            let shared = {
                let Ok(mut app) = cell.try_borrow_mut() else {
                    return;
                };
                if app.busy {
                    return;
                }
                app.begin_async_job(
                    AsyncJobKind::Uninstall,
                    "Подготовка полного удаления...",
                    "Preparing full uninstall...",
                );
                app.shared_progress.clone()
            };
            unsafe {
                let _ = InvalidateRect(hwnd, null(), 0);
            }
            spawn_worker_thread(hwnd, shared, move |prog| {
                match run_uninstall(scope, ru, false, false, false, prog) {
                    Ok((msg, self_inside)) => JobOutcome::Uninstalled { msg, self_inside },
                    Err(e) => JobOutcome::Failed(e),
                }
            });
        }
        ClickEffect::ConfirmRestore {
            scope,
            source_dir,
            ru,
        } => {
            // SAFETY: `RefCell<SetupApp>` is NOT borrowed while modal `MessageBoxW` runs.
            if !confirm_destructive_action(hwnd, ru, AsyncJobKind::RestoreWindows) {
                return;
            }
            let shared = {
                let Ok(mut app) = cell.try_borrow_mut() else {
                    return;
                };
                if app.busy {
                    return;
                }
                app.begin_async_job(
                    AsyncJobKind::RestoreWindows,
                    "Восстановление стандартного вида Windows...",
                    "Restoring standard Windows state...",
                );
                app.shared_progress.clone()
            };
            unsafe {
                let _ = InvalidateRect(hwnd, null(), 0);
            }
            spawn_worker_thread(hwnd, shared, move |prog| {
                match run_restore_windows(scope, source_dir.as_deref(), ru, prog) {
                    Ok(msg) => JobOutcome::Restored(msg),
                    Err(e) => JobOutcome::Failed(e),
                }
            });
        }
        ClickEffect::ElevateMachine {
            source_dir,
            look,
            autostart,
            expect_sha256,
            ru,
            selected_apps,
            remove_apps,
            file_manager,
            reinstall,
            user_install_seen,
        } => {
            let launched = if let Ok(exe) = std::env::current_exe() {
                let verb = to_wide_nul("runas");
                let file = to_wide_nul(&exe.to_string_lossy());
                let mut params_s = format!(
                    "--scope machine --lang {}",
                    if ru { "ru" } else { "en" }
                );
                if let Some(l) = look {
                    params_s.push_str(" --look ");
                    params_s.push_str(l.as_str());
                }
                if let Some(a) = autostart {
                    params_s.push_str(if a { " --autostart" } else { " --no-autostart" });
                }
                if let Some(on) = remove_apps {
                    params_s.push_str(if on { " --remove-apps" } else { " --keep-apps" });
                }
                if let Some(on) = file_manager {
                    params_s.push_str(if on { " --file-manager" } else { " --keep-explorer" });
                }
                params_s.push_str(if reinstall { " --reinstall" } else { " --update-only" });
                if user_install_seen {
                    params_s.push_str(" --has-user-install");
                }
                if let Some(ref digest) = expect_sha256 {
                    params_s.push_str(" --expect-sha256 ");
                    params_s.push_str(&bundle::format_sha256_hex(digest));
                }
                if !selected_apps.is_empty() {
                    params_s.push_str(" --packs ");
                    params_s.push_str(&selected_apps.join(","));
                }
                if let Some(ref src) = source_dir {
                    params_s.push_str(" --source ");
                    params_s.push_str(&rustwin_vram::nt_basis::quote_win32_arg(&src.to_string_lossy()));
                }
                let params = to_wide_nul(&params_s);
                // SAFETY: `RefCell<SetupApp>` is NOT borrowed during modal UAC `ShellExecuteW`.
                unsafe {
                    ShellExecuteW(
                        0,
                        verb.as_ptr(),
                        file.as_ptr(),
                        params.as_ptr(),
                        null(),
                        SW_SHOWNORMAL,
                    ) > 32
                }
            } else {
                false
            };
            if launched {
                unsafe {
                    let _ = DestroyWindow(hwnd);
                }
            } else if let Ok(mut app) = cell.try_borrow_mut() {
                app.status = app
                    .t(
                        "Для установки для всех пользователей подтвердите запрос Администратора (UAC)",
                        "Approve the Administrator (UAC) prompt to install for all users",
                    )
                    .into();
                app.status_err = true;
            }
        }
    }
}

unsafe extern "system" fn wnd_proc(hwnd: isize, msg: u32, wp: usize, lp: isize) -> isize {
    let ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const RefCell<SetupApp> };
    if ptr.is_null() {
        return unsafe { DefWindowProcW(hwnd, msg, wp, lp) };
    }
    // SAFETY: `ptr` points to a live `Box<RefCell<SetupApp>>` owned by `main` until after the message loop exits,
    // and we never hold a `RefMut` borrow across any Win32 API that can synchronously re-enter `wnd_proc`.
    let cell = unsafe { &*ptr };
    match msg {
        WM_ERASEBKGND => 1,
        WM_SIZE => {
            if let Ok(mut app) = cell.try_borrow_mut() {
                app.w = (lp & 0xFFFF) as i16 as i32;
                app.h = ((lp >> 16) & 0xFFFF) as i16 as i32;
            }
            unsafe {
                let _ = InvalidateRect(hwnd, null(), 0);
            }
            0
        }
        WM_SETCURSOR => {
            let hit_test = (lp & 0xFFFF) as i16 as isize;
            if hit_test == HTCLIENT {
                let mut pt = Point::default();
                let over_interactive =
                    unsafe { GetCursorPos(&mut pt) != 0 && ScreenToClient(hwnd, &mut pt) != 0 }
                        && cell.try_borrow().is_ok_and(|app| {
                            app.dragging_scrollbar
                                || app.hits.iter().any(|h| h.rc.contains(pt.x, pt.y))
                        });
                let cur_id = if over_interactive { IDC_HAND } else { IDC_ARROW };
                unsafe {
                    let hcur = LoadCursorW(0, cur_id as *const u16);
                    if hcur != 0 {
                        let _ = SetCursor(hcur);
                    }
                }
                return 1;
            }
            unsafe { DefWindowProcW(hwnd, msg, wp, lp) }
        }
        WM_MOUSEMOVE => {
            let x = (lp & 0xFFFF) as i16 as i32;
            let y = ((lp >> 16) & 0xFFFF) as i16 as i32;
            let mut need_release = false;
            if let Ok(mut app) = cell.try_borrow_mut() {
                app.hover = (x, y);
                if app.dragging_scrollbar {
                    if (wp & MK_LBUTTON) == 0 {
                        app.dragging_scrollbar = false;
                        need_release = true;
                    } else {
                        let offset = app.scrollbar_drag_offset;
                        app.scroll_to_thumb_y(y - offset);
                    }
                }
            }
            if need_release {
                unsafe {
                    let _ = ReleaseCapture();
                }
            }
            unsafe {
                let _ = InvalidateRect(hwnd, null(), 0);
            }
            0
        }
        WM_MOUSEWHEEL => {
            let delta = ((wp >> 16) as u16 as i16) as i32;
            if let Ok(mut app) = cell.try_borrow_mut()
                && app.screen == SetupScreen::Packs
                && app.pack_max_scroll > 0
            {
                let step = dip(app.dpi, 54);
                let next = app.pack_scroll_y - (delta * step / 120);
                app.pack_scroll_y = next.clamp(0, app.pack_max_scroll);
            }
            unsafe {
                let _ = InvalidateRect(hwnd, null(), 0);
            }
            0
        }
        WM_LBUTTONDOWN => {
            let x = (lp & 0xFFFF) as i16 as i32;
            let y = ((lp >> 16) & 0xFFFF) as i16 as i32;
            let mut want_capture = false;
            let mut repaint = false;
            if let Ok(mut app) = cell.try_borrow_mut() {
                app.hover = (x, y);
                let hit_opt = app
                    .hits
                    .iter()
                    .rev()
                    .find(|h| h.rc.contains(x, y))
                    .map(|h| h.act);
                if hit_opt == Some(BtnAction::ScrollTrackClick)
                    && app.screen == SetupScreen::Packs
                    && app.pack_max_scroll > 0
                {
                    app.dragging_scrollbar = true;
                    app.pressed_act = None;
                    let thumb = app.scrollbar_thumb_rc;
                    if thumb.height() > 0 && y >= thumb.top && y < thumb.bottom {
                        app.scrollbar_drag_offset = y - thumb.top;
                    } else {
                        let half = thumb.height() / 2;
                        app.scrollbar_drag_offset = half;
                        app.scroll_to_thumb_y(y - half);
                    }
                    want_capture = true;
                    repaint = true;
                } else if let Some(act) = hit_opt {
                    app.pressed_act = Some(act);
                    want_capture = true;
                    repaint = true;
                } else {
                    app.pressed_act = None;
                }
            }
            if want_capture {
                unsafe {
                    let _ = SetCapture(hwnd);
                }
            }
            if repaint {
                unsafe {
                    let _ = InvalidateRect(hwnd, null(), 0);
                }
            }
            0
        }
        WM_LBUTTONUP => {
            let x = (lp & 0xFFFF) as i16 as i32;
            let y = ((lp >> 16) & 0xFFFF) as i16 as i32;
            let mut had_capture = false;
            let effect = if let Ok(mut app) = cell.try_borrow_mut() {
                app.hover = (x, y);
                if app.dragging_scrollbar {
                    app.dragging_scrollbar = false;
                    had_capture = true;
                    None
                } else if let Some(pressed) = app.pressed_act.take() {
                    had_capture = true;
                    let still_inside = app
                        .hits
                        .iter()
                        .rev()
                        .find(|h| h.rc.contains(x, y))
                        .is_some_and(|h| h.act == pressed);
                    if still_inside {
                        Some(app.click(pressed, y))
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            };
            if had_capture {
                unsafe {
                    let _ = ReleaseCapture();
                }
            }
            if let Some(eff) = effect {
                handle_click_effect(hwnd, cell, eff);
            }
            unsafe {
                let _ = InvalidateRect(hwnd, null(), 0);
            }
            0
        }
        WM_CAPTURECHANGED => {
            if let Ok(mut app) = cell.try_borrow_mut() {
                app.dragging_scrollbar = false;
                app.pressed_act = None;
            }
            unsafe {
                let _ = InvalidateRect(hwnd, null(), 0);
            }
            0
        }
        WM_APP_SETUP_PROGRESS => {
            if let Ok(mut app) = cell.try_borrow_mut() {
                let snap = app
                    .shared_progress
                    .lock()
                    .ok()
                    .map(|g| (g.percent, g.step_ru.clone(), g.step_en.clone()));
                if let Some((pct, ru, en)) = snap {
                    app.progress_pct = pct;
                    app.progress_step_ru = ru;
                    app.progress_step_en = en;
                }
            }
            unsafe {
                let _ = InvalidateRect(hwnd, null(), 0);
            }
            0
        }
        WM_APP_SETUP_DONE => {
            let mut close_now = false;
            let mut failed_modal: Option<(bool, String)> = None;
            if let Ok(mut app) = cell.try_borrow_mut() {
                app.busy = false;
                let done_opt = app.shared_progress.lock().ok().and_then(|mut g| g.done.take());
                if let Some(outcome) = done_opt {
                    if let JobOutcome::Uninstalled { self_inside: true, .. } = outcome {
                        close_now = true;
                    } else if let JobOutcome::Failed(ref err) = outcome {
                        failed_modal = Some((app.ru, err.clone()));
                    }
                    app.job_outcome = Some(outcome);
                }
            }
            if close_now {
                unsafe {
                    let _ = DestroyWindow(hwnd);
                }
            } else {
                unsafe {
                    let _ = InvalidateRect(hwnd, null(), 0);
                }
                if let Some((ru, err)) = failed_modal {
                    // SAFETY: `RefCell<SetupApp>` borrow has already been released above.
                    show_error_messagebox(hwnd, ru, &err);
                }
            }
            0
        }
        WM_DPICHANGED => {
            if let Ok(mut app) = cell.try_borrow_mut() {
                app.dpi = ((wp & 0xFFFF) as u32).max(96);
            }
            if lp != 0 {
                let suggested = unsafe { *(lp as *const Rect) };
                unsafe {
                    let _ = SetWindowPos(
                        hwnd,
                        0,
                        suggested.left,
                        suggested.top,
                        suggested.width(),
                        suggested.height(),
                        SWP_NOZORDER | SWP_NOACTIVATE,
                    );
                }
            }
            unsafe {
                let _ = InvalidateRect(hwnd, null(), 0);
            }
            0
        }
        WM_DISPLAYCHANGE => {
            unsafe {
                let _ = InvalidateRect(hwnd, null(), 0);
            }
            0
        }
        WM_KEYDOWN => {
            if wp == VK_ESCAPE {
                let (busy, on_packs) = cell
                    .try_borrow()
                    .map_or((false, false), |a| (a.busy, a.screen == SetupScreen::Packs));
                if !busy {
                    if on_packs {
                        if let Ok(mut app) = cell.try_borrow_mut() {
                            app.screen = SetupScreen::Main;
                            app.pressed_act = None;
                            app.dragging_scrollbar = false;
                        }
                        unsafe {
                            let _ = InvalidateRect(hwnd, null(), 0);
                        }
                    } else {
                        unsafe {
                            let _ = DestroyWindow(hwnd);
                        }
                    }
                }
            } else if wp == VK_RETURN {
                let eff = if let Ok(mut app) = cell.try_borrow_mut() {
                    if !app.busy && matches!(app.screen, SetupScreen::Main | SetupScreen::Packs) {
                        Some(app.click(BtnAction::DoInstall, 0))
                    } else {
                        None
                    }
                } else {
                    None
                };
                if let Some(e) = eff {
                    handle_click_effect(hwnd, cell, e);
                }
                unsafe {
                    let _ = InvalidateRect(hwnd, null(), 0);
                }
            } else if matches!(wp, VK_UP | VK_DOWN | VK_PRIOR | VK_NEXT) {
                if let Ok(mut app) = cell.try_borrow_mut()
                    && app.screen == SetupScreen::Packs
                    && app.pack_max_scroll > 0
                {
                    let delta = match wp {
                        VK_UP => -dip(app.dpi, 48),
                        VK_DOWN => dip(app.dpi, 48),
                        VK_PRIOR => -dip(app.dpi, 220),
                        VK_NEXT => dip(app.dpi, 220),
                        _ => 0,
                    };
                    app.pack_scroll_y = (app.pack_scroll_y + delta).clamp(0, app.pack_max_scroll);
                }
                unsafe {
                    let _ = InvalidateRect(hwnd, null(), 0);
                }
            }
            0
        }
        WM_CLOSE => {
            let busy = cell.try_borrow().is_ok_and(|a| a.busy);
            if !busy {
                unsafe {
                    let _ = DestroyWindow(hwnd);
                }
            }
            0
        }
        WM_PAINT => {
            let mut ps: PaintStruct = unsafe { zeroed() };
            let hdc = unsafe { BeginPaint(hwnd, &mut ps) };
            if hdc != 0
                && let Ok(mut app) = cell.try_borrow_mut()
            {
                render::paint_app(&mut app, hdc);
            }
            unsafe {
                let _ = EndPaint(hwnd, &ps);
            }
            0
        }
        WM_DESTROY => {
            unsafe {
                let _ = SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                PostQuitMessage(0);
            }
            0
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wp, lp) },
    }
}

/// Constructs a realistic pre-populated `SetupApp` for headless `--test-render-setup` verification.
fn build_test_render_app(
    screen_name: &str,
    dpi: u32,
    ru: bool,
    look: SetupLook,
) -> Result<SetupApp, String> {
    let dpi = dpi.clamp(96, 288);
    let w = dip(dpi, DEFAULT_W_DIP);
    let h = dip(dpi, DEFAULT_H_DIP);
    let dummy_self = Arc::new(SelfImage {
        path: PathBuf::from("rustwin-setup.exe"),
        bytes: Vec::new(),
        expect_sha256: None,
    });
    let mut app = SetupApp::new(
        dpi,
        w,
        h,
        ru,
        InstallScope::User,
        look,
        true,
        false,
        false,
        false,
        None,
        HashSet::new(),
        PaidIncumbents::default(),
        dummy_self,
    );
    match screen_name.trim().to_ascii_lowercase().as_str() {
        "screen1" | "s1" | "main" => {
            app.screen = SetupScreen::Main;
        }
        "screen2" | "s2" | "packs" => {
            app.screen = SetupScreen::Packs;
            app.expanded_packs.insert(SuitePack::CodingHeavy);
            suite_catalog::toggle_selection_with_radio(&mut app.selected_apps, "vs2022_bt");
            suite_catalog::toggle_selection_with_radio(&mut app.selected_apps, "podman_desktop");
            suite_catalog::toggle_selection_with_radio(&mut app.selected_apps, "cmake");
        }
        "screen2-office" => {
            app.screen = SetupScreen::Packs;
            app.expanded_packs.insert(SuitePack::Office);
            apply_smart_pack_toggle(
                &mut app.selected_apps,
                SuitePack::Office,
                &app.paid_incumbents,
            );
        }
        "screen2-incumbent" => {
            app.screen = SetupScreen::Packs;
            app.paid_incumbents = PaidIncumbents {
                has_ms_office: true,
                has_adobe_acrobat: true,
                ..PaidIncumbents::default()
            };
            app.expanded_packs.insert(SuitePack::Office);
            apply_smart_pack_toggle(
                &mut app.selected_apps,
                SuitePack::Office,
                &app.paid_incumbents,
            );
        }
        "screen3" | "s3" | "diff" | "progress" => {
            app.screen = SetupScreen::Progress;
            app.busy = false;
            let sel = vec![
                "vs2022_bt".to_string(),
                "podman_desktop".to_string(),
                "onlyoffice".to_string(),
            ];
            let sel_refs: Vec<&str> = sel.iter().map(String::as_str).collect();
            let est_mb = suite_catalog::estimate_total_mb(&sel_refs);
            app.job_outcome = Some(JobOutcome::Installed(InstallReport {
                file_count: 17,
                total_bytes: 5_540_000,
                target_dir: PathBuf::from(r"%LOCALAPPDATA%\RustWin"),
                look,
                scope: InstallScope::User,
                selected_apps: sel,
                selected_est_mb: est_mb,
                is_upgrade: false,
                daemon_ok: true,
                apps_removed: None,
                file_manager_set: None,
            }));
        }
        other => {
            return Err(format!(
                "unknown screen '{other}' (expected screen1, screen2, or screen3)"
            ));
        }
    }
    Ok(app)
}

/// Restarts this setup through the UAC prompt with `--scope machine`. Returns `false` when the
/// prompt is declined.
fn relaunch_elevated(args: &[String]) -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let mut params = String::from("--scope machine");
    for arg in args {
        params.push(' ');
        params.push_str(&rustwin_vram::nt_basis::quote_win32_arg(arg));
    }
    let verb = to_wide_nul("runas");
    let file = to_wide_nul(&exe.to_string_lossy());
    let params = to_wide_nul(&params);
    // SAFETY: all strings are NUL-terminated and live for the duration of the call.
    unsafe {
        ShellExecuteW(0, verb.as_ptr(), file.as_ptr(), params.as_ptr(), null(), SW_SHOWNORMAL) > 32
    }
}

fn ask_full_reinstall(ru: bool) -> i32 {
    let (title, body) = if ru {
        (
            "RustWin уже установлен",
            "Сделать полную переустановку? (рекомендуется)\n\nДа — остановить все службы RustWin, заново поставить файлы и зарегистрировать их с правами администратора, убрать лишнюю копию «только для меня». Настройки и заметки сохраняются.\n\nНет — только обновить файлы.",
        )
    } else {
        (
            "RustWin is already installed",
            "Do a full reinstall? (recommended)\n\nYes: stop all RustWin services, lay the files down again, register them with Administrator rights and remove a leftover per-user copy. Settings and notes are kept.\n\nNo: only update the files.",
        )
    };
    let title = to_wide_nul(title);
    let body = to_wide_nul(body);
    // SAFETY: both strings are NUL-terminated and outlive the modal call.
    unsafe { MessageBoxW(0, body.as_ptr(), title.as_ptr(), MB_YESNOCANCEL | MB_ICONQUESTION) }
}

/// Drops `--scope <value>` so an elevated relaunch can choose the machine scope.
fn strip_scope_args(args: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len());
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == "--scope" {
            let _ = iter.next();
        } else {
            out.push(arg.clone());
        }
    }
    out
}

fn cli_usage_err(msg: &str) -> ! {
    unsafe {
        let _ = AttachConsole(ATTACH_PARENT_PROCESS);
    }
    eprintln!("rustwin-setup argument error: {msg}");
    std::process::exit(2);
}

fn default_ui_is_ru() -> bool {
    let lid = unsafe { GetUserDefaultUILanguage() } & 0x03FF;
    matches!(lid, 0x19 | 0x22 | 0x23 | 0x3F | 0x40)
}

fn main() {
    // Hardens ALL runtime/delay-loaded DLL lookups (including `shell32` delay-loads like
    // `windows.storage`, `propsys`, `profapi`, `uxtheme`) to `%SystemRoot%\System32` only.
    unsafe {
        let _ = SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    }
    rustwin_vram::crash_guard::install("rustwin-setup");
    let args: Vec<String> = std::env::args().skip(1).collect();
    let elevated = rustwin_vram::nt_basis::is_process_elevated();
    let mut scope_explicit: Option<InstallScope> = None;
    let mut source_dir: Option<PathBuf> = None;
    let mut autostart_explicit: Option<bool> = None;
    let mut look_explicit: Option<SetupLook> = None;
    let mut expect_sha256: Option<[u8; 32]> = None;
    let mut selected_apps: HashSet<&'static str> = HashSet::new();
    let mut quiet = false;
    let mut force = false;
    let mut remove_apps: Option<bool> = None;
    let mut file_manager: Option<bool> = None;
    let mut do_install = false;
    let mut reinstall = false;
    let mut update_only = false;
    let mut user_install_seen = false;
    let mut do_uninstall = false;
    let mut pack_bundle: Option<(PathBuf, PathBuf)> = None;
    let mut test_render: Option<(String, PathBuf)> = None;
    let mut lang_override: Option<bool> = None;
    let mut dpi_override: Option<u32> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--install" => do_install = true,
            "--reinstall" => reinstall = true,
            "--update-only" => update_only = true,
            "--has-user-install" => user_install_seen = true,
            "--uninstall" => do_uninstall = true,
            "--pack-bundle" => {
                let (Some(s), Some(o)) = (args.get(i + 1), args.get(i + 2)) else {
                    cli_usage_err("--pack-bundle requires <src_dir> <out_exe>");
                };
                pack_bundle = Some((PathBuf::from(s), PathBuf::from(o)));
                i += 3;
                continue;
            }
            "--test-render-setup" => {
                let (Some(sc), Some(out)) = (args.get(i + 1), args.get(i + 2)) else {
                    cli_usage_err("--test-render-setup requires <screen1|screen2|screen3> <out.png>");
                };
                test_render = Some((sc.clone(), PathBuf::from(out)));
                i += 3;
                continue;
            }
            "--quiet" | "/S" => quiet = true,
            "--force" => force = true,
            "--remove-apps" => remove_apps = Some(true),
            "--keep-apps" => remove_apps = Some(false),
            "--file-manager" => file_manager = Some(true),
            "--keep-explorer" => file_manager = Some(false),
            "--autostart" => autostart_explicit = Some(true),
            "--no-autostart" => autostart_explicit = Some(false),
            "--look" => {
                let Some(v) = args.get(i + 1) else {
                    cli_usage_err("--look requires <classic|hybrid|full>");
                };
                match SetupLook::parse(v) {
                    Ok(l) => look_explicit = Some(l),
                    Err(e) => cli_usage_err(&e),
                }
                i += 2;
                continue;
            }
            "--expect-sha256" => {
                let Some(h) = args.get(i + 1) else {
                    cli_usage_err("--expect-sha256 requires a 64-character hex SHA-256 digest");
                };
                match bundle::parse_sha256_hex(h) {
                    Ok(d) => expect_sha256 = Some(d),
                    Err(e) => cli_usage_err(&format!("--expect-sha256: {e}")),
                }
                i += 2;
                continue;
            }
            "--packs" => {
                let Some(v) = args.get(i + 1) else {
                    cli_usage_err("--packs requires <id1,id2,...>");
                };
                match parse_packs_csv(v) {
                    Ok(set) => selected_apps = set,
                    Err(e) => cli_usage_err(&e),
                }
                i += 2;
                continue;
            }
            "--lang" => {
                let Some(l) = args.get(i + 1) else {
                    cli_usage_err("--lang requires <ru|en>");
                };
                lang_override = Some(l.eq_ignore_ascii_case("ru"));
                i += 2;
                continue;
            }
            "--dpi" => {
                let Some(d) = args.get(i + 1) else {
                    cli_usage_err("--dpi requires <96..288>");
                };
                match d.parse::<u32>() {
                    Ok(v) if (96..=288).contains(&v) => dpi_override = Some(v),
                    _ => cli_usage_err("--dpi must be an integer between 96 and 288"),
                }
                i += 2;
                continue;
            }
            "--scope" => {
                let Some(s) = args.get(i + 1) else {
                    cli_usage_err("--scope requires <user|machine>");
                };
                match InstallScope::parse(s) {
                    Ok(sc) => scope_explicit = Some(sc),
                    Err(e) => cli_usage_err(&e),
                }
                i += 2;
                continue;
            }
            "--source" => {
                let Some(s) = args.get(i + 1) else {
                    cli_usage_err("--source requires <dir>");
                };
                source_dir = Some(PathBuf::from(s));
                i += 2;
                continue;
            }
            other => cli_usage_err(&format!("unknown argument '{other}'")),
        }
        i += 1;
    }

    let ui_ru = lang_override.unwrap_or_else(default_ui_is_ru);

    if let Some((screen_name, out_png)) = test_render {
        unsafe {
            let _ = AttachConsole(ATTACH_PARENT_PROCESS);
            let _ = SetProcessDpiAwarenessContext(-4isize);
        }
        if expect_sha256.is_some()
            && let Err(e) = load_and_verify_self_image(expect_sha256)
        {
            eprintln!("rustwin-setup --expect-sha256 error: {e}");
            std::process::exit(1);
        }
        let dpi = dpi_override.unwrap_or(96);
        let render_look = look_explicit.unwrap_or(SetupLook::Classic);
        let code = match build_test_render_app(
            &screen_name,
            dpi,
            lang_override.unwrap_or(true),
            render_look,
        )
        .and_then(|mut app| render::render_app_to_png(&mut app, &out_png))
        {
            Ok(()) => {
                println!(
                    "Rendered {screen_name} ({}x{} @ {dpi} DPI) -> {}",
                    dip(dpi, DEFAULT_W_DIP),
                    dip(dpi, DEFAULT_H_DIP),
                    out_png.display()
                );
                0
            }
            Err(e) => {
                eprintln!("rustwin-setup --test-render-setup error: {e}");
                1
            }
        };
        std::process::exit(code);
    }

    // P0-1: Read `current_exe()` ONCE into a single in-memory buffer and fail closed immediately
    // on `--expect-sha256` mismatch BEFORE writing any file or stopping any process.
    let self_image = match load_and_verify_self_image(expect_sha256) {
        Ok(img) => Arc::new(img),
        Err(e) => {
            unsafe {
                let _ = AttachConsole(ATTACH_PARENT_PROCESS);
            }
            eprintln!("rustwin-setup integrity error: {e}");
            if !quiet {
                show_error_messagebox(0, ui_ru, &e);
            }
            std::process::exit(1);
        }
    };

    let scope = scope_explicit.unwrap_or(if elevated {
        InstallScope::Machine
    } else {
        InstallScope::User
    });

    if let Some((src_dir, out_exe)) = pack_bundle {
        unsafe {
            let _ = AttachConsole(ATTACH_PARENT_PROCESS);
        }
        let code = match pack_standalone_bundle(&self_image, &src_dir, &out_exe) {
            Ok(msg) => {
                println!("{msg}");
                0
            }
            Err(e) => {
                eprintln!("rustwin-setup --pack-bundle error: {e}");
                1
            }
        };
        std::process::exit(code);
    }

    if do_install {
        unsafe {
            let _ = AttachConsole(ATTACH_PARENT_PROCESS);
        }
        let req = InstallRequest {
            self_image,
            scope,
            explicit_src: source_dir,
            autostart: autostart_explicit,
            look: look_explicit,
            selected_apps: ordered_selected_app_ids(&selected_apps),
            remove_apps: remove_apps.unwrap_or(false),
            file_manager: file_manager.unwrap_or(false),
            start_daemon: !quiet,
            launch_hub_immediately: !quiet,
            launch_onboarding: !quiet,
            quiet,
            ru: ui_ru,
            reinstall,
            user_install_seen: user_install_seen
                || detect_is_upgrade(&InstallScope::User.target_dir()),
        };
        let code = match run_install(&req, |_, _, _| {}) {
            Ok(rep) => {
                // Unattended callers must see that a requested replacement did not happen.
                let replace_failed =
                    rep.apps_removed == Some(false) || rep.file_manager_set == Some(false);
                if !quiet {
                    println!(
                        "Installed v{VERSION} ({} files, {:.2} MB, look={}) -> {}",
                        rep.file_count,
                        rep.total_bytes as f64 / (1024.0 * 1024.0),
                        rep.look.as_str(),
                        rep.target_dir.display()
                    );
                }
                if replace_failed { 3 } else { 0 }
            }
            Err(e) => {
                eprintln!("rustwin-setup --install error: {e}");
                if !quiet {
                    show_error_messagebox(0, ui_ru, &e);
                }
                1
            }
        };
        std::process::exit(code);
    }

    if do_uninstall {
        unsafe {
            let _ = AttachConsole(ATTACH_PARENT_PROCESS);
        }
        let code = match run_uninstall(scope, ui_ru, quiet, force, reinstall, |_, _, _| {}) {
            Ok((msg, _)) => {
                if !quiet {
                    println!("{msg}");
                }
                0
            }
            Err(e) => {
                eprintln!("rustwin-setup --uninstall error: {e}");
                if !quiet {
                    show_error_messagebox(0, ui_ru, &e);
                }
                1
            }
        };
        std::process::exit(code);
    }

    // Over an existing install, offer to start from scratch: an in-place update only swaps files.
    let mut args = args;
    let has_user_install = detect_is_upgrade(&InstallScope::User.target_dir());
    let has_existing = has_user_install || detect_is_upgrade(&InstallScope::Machine.target_dir());
    let from_install_dir = runs_from_install_dir(&self_image.path);
    if has_user_install && !user_install_seen {
        user_install_seen = true;
        args.push("--has-user-install".into());
    }
    if !reinstall && !update_only && has_existing && !from_install_dir {
        match ask_full_reinstall(ui_ru) {
            IDCANCEL => return,
            IDYES => {
                reinstall = true;
                args.push("--reinstall".into());
                // A full reinstall picks the install type again, with Administrator rights.
                if !elevated {
                    if relaunch_elevated(&strip_scope_args(&args)) {
                        return;
                    }
                    // Declined UAC: a per-user copy beside a machine install would leave both.
                    if detect_is_upgrade(&InstallScope::Machine.target_dir()) {
                        show_error_messagebox(0, ui_ru, if ui_ru {
                            "Полная переустановка отменена: без прав администратора нельзя заменить установленный RustWin."
                        } else {
                            "Full reinstall cancelled: replacing the installed RustWin needs Administrator rights."
                        });
                        return;
                    }
                }
            }
            // Remembered so an elevated relaunch does not ask again.
            _ => {
                args.push("--update-only".into());
            }
        }
    }

    // A double-clicked setup asks for Administrator rights so the daemon can run elevated.
    // An existing per-user install is upgraded in place, and a declined prompt installs per user.
    if !elevated
        && scope_explicit.is_none()
        && !reinstall
        && !detect_is_upgrade(&InstallScope::User.target_dir())
        && relaunch_elevated(&args)
    {
        return;
    }
    // Without Administrator rights a machine install cannot be updated, and continuing would
    // add a second, per-user copy beside it.
    if !elevated
        && detect_is_upgrade(&InstallScope::Machine.target_dir())
        && !detect_is_upgrade(&InstallScope::User.target_dir())
    {
        if scope_explicit.is_none() || !relaunch_elevated(&strip_scope_args(&args)) {
            show_error_messagebox(0, ui_ru, if ui_ru {
                "RustWin установлен для всех пользователей: для изменения нужны права администратора."
            } else {
                "RustWin is installed for all users: changing it needs Administrator rights."
            });
        }
        return;
    }

    unsafe {
        let _ = SetProcessDpiAwarenessContext(-4isize);
    }
    let hinst = unsafe { GetModuleHandleW(null()) };
    let cls_w = to_wide_nul(SETUP_CLASS);
    let title_w = to_wide_nul(&format!("RustWin OS Setup v{VERSION}"));
    let wc = WndClassExW {
        cb_size: size_of::<WndClassExW>() as u32,
        style: CS_HREDRAW | CS_VREDRAW,
        lpfn_wnd_proc: wnd_proc,
        cb_cls_extra: 0,
        cb_wnd_extra: 0,
        h_instance: hinst,
        h_icon: 0,
        h_cursor: unsafe { LoadCursorW(0, IDC_ARROW as *const u16) },
        hbr_background: unsafe { GetStockObject(NULL_BRUSH) },
        lpsz_menu_name: null(),
        lpsz_class_name: cls_w.as_ptr(),
        h_icon_sm: 0,
    };
    unsafe {
        let _ = RegisterClassExW(&wc);
    }

    let mut work = Rect::new(0, 0, 1920, 1080);
    unsafe {
        let _ = SystemParametersInfoW(SPI_GETWORKAREA, 0, (&raw mut work).cast(), 0);
    }
    let sys_dpi = unsafe { GetDpiForSystem() }.max(96);
    let style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;
    let mut win_rc = Rect::new(0, 0, dip(sys_dpi, DEFAULT_W_DIP), dip(sys_dpi, DEFAULT_H_DIP));
    unsafe {
        let _ = AdjustWindowRectExForDpi(&mut win_rc, style, 0, 0, sys_dpi);
    }
    let max_w = (work.width() * 94 / 100).max(640);
    let max_h = (work.height() * 94 / 100).max(480);
    let init_w = win_rc.width().clamp(640, max_w);
    let init_h = win_rc.height().clamp(480, max_h);
    let init_x = work.left + (work.width() - init_w) / 2;
    let init_y = work.top + (work.height() - init_h) / 2;

    let hwnd = unsafe {
        CreateWindowExW(
            0,
            cls_w.as_ptr(),
            title_w.as_ptr(),
            style,
            init_x,
            init_y,
            init_w,
            init_h,
            0,
            0,
            hinst,
            null(),
        )
    };
    if hwnd == 0 {
        return;
    }

    unsafe {
        let dark: i32 = 1;
        let hr = DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            (&raw const dark).cast(),
            4,
        );
        if hr < 0 {
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWA_USE_IMMERSIVE_DARK_MODE_BEFORE_20H1,
                (&raw const dark).cast(),
                4,
            );
        }
        let corner = DWMWCP_ROUND;
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_WINDOW_CORNER_PREFERENCE,
            (&raw const corner).cast(),
            4,
        );
        let _ = SetWindowPos(
            hwnd,
            0,
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_FRAMECHANGED,
        );
        if let Some(ico) = rustwin_vram::window_identity::resolve_os_icon_path() {
            let wico = to_wide_nul(&ico.to_string_lossy());
            let hico = LoadImageW(
                0,
                wico.as_ptr(),
                IMAGE_ICON,
                0,
                0,
                LR_LOADFROMFILE | LR_DEFAULTSIZE,
            );
            if hico != 0 {
                let _ = SendMessageW(hwnd, WM_SETICON, 0, hico);
                let _ = SendMessageW(hwnd, WM_SETICON, 1, hico);
            }
        }
    }

    let dpi = unsafe { GetDpiForWindow(hwnd) }.max(96);
    let mut cr = Rect::default();
    unsafe {
        let _ = GetClientRect(hwnd, &mut cr);
    }

    // A reinstall for all users takes its starting choices from the per-user copy it replaces.
    let existing_scope = if reinstall && !detect_is_upgrade(&scope.target_dir()) && has_user_install {
        InstallScope::User
    } else {
        scope
    };
    let existing_target = existing_scope.target_dir();
    let existing_upgrade = detect_is_upgrade(&existing_target);
    let initial_look = look_explicit
        .or_else(|| {
            existing_upgrade
                .then(|| read_existing_look(existing_scope, &existing_target))
                .flatten()
        })
        .unwrap_or(SetupLook::Classic);
    let initial_autostart = autostart_explicit
        .or_else(|| {
            existing_upgrade.then(|| {
                is_autostart_enabled_in_registry(existing_scope)
                    || (existing_scope == InstallScope::Machine && supervisor_task_exists())
            })
        })
        .unwrap_or(true);

    let paid_incumbents = suite_catalog::detect_paid_incumbents();

    let mut setup_app = SetupApp::new(
        dpi,
        cr.width(),
        cr.height(),
        ui_ru,
        scope,
        initial_look,
        initial_autostart,
        look_explicit.is_some(),
        autostart_explicit.is_some(),
        elevated,
        source_dir,
        selected_apps,
        paid_incumbents,
        self_image,
    );
    // An update never preselects a replacement the user did not ask for.
    setup_app.remove_apps_choice = remove_apps.or(existing_upgrade.then_some(false));
    setup_app.file_manager_choice = file_manager.or(existing_upgrade.then_some(false));
    setup_app.reinstall = reinstall;
    setup_app.user_install_seen = user_install_seen;
    if reinstall {
        // Apply exactly what the wizard shows, even where it came from the old copy.
        setup_app.look_user_changed = true;
        setup_app.autostart_user_changed = true;
    }
    let app = Box::new(RefCell::new(setup_app));

    let app_ptr: *const RefCell<SetupApp> = &*app;
    unsafe {
        let _ = SetWindowLongPtrW(hwnd, GWLP_USERDATA, app_ptr as isize);
        let _ = ShowWindow(hwnd, SW_SHOW);
        let _ = InvalidateRect(hwnd, null(), 0);
    }

    let mut msg: Msg = unsafe { zeroed() };
    unsafe {
        while GetMessageW(&mut msg, 0, 0, 0) > 0 {
            let _ = TranslateMessage(&msg);
            let _ = DispatchMessageW(&msg);
        }
        let _ = SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
    }
    drop(app);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    fn make_temp_dir(tag: &str) -> PathBuf {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "rustwin-setup-test-{}-{}-{seq}",
            tag,
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn setup_win64_structs_elevation_and_reparse_guard_work() {
        assert_eq!(size_of::<Rect>(), 16);
        assert_eq!(size_of::<Msg>(), 48);
        assert_eq!(size_of::<PaintStruct>(), 72);
        assert_eq!(size_of::<WndClassExW>(), 80);
        assert_eq!(size_of::<Guid>(), 16);

        assert_eq!(InstallScope::parse("user"), Ok(InstallScope::User));
        assert_eq!(InstallScope::parse("machine"), Ok(InstallScope::Machine));
        assert!(InstallScope::parse("bogus").is_err());

        assert_eq!(SetupLook::parse("classic"), Ok(SetupLook::Classic));
        assert_eq!(SetupLook::parse("windows"), Ok(SetupLook::Classic));
        assert_eq!(SetupLook::parse("native"), Ok(SetupLook::Classic));
        assert_eq!(SetupLook::parse("hybrid"), Ok(SetupLook::Hybrid));
        assert_eq!(SetupLook::parse("windows-plus"), Ok(SetupLook::Hybrid));
        assert_eq!(SetupLook::parse("windows-visual"), Ok(SetupLook::Hybrid));
        assert_eq!(SetupLook::parse("win-native"), Ok(SetupLook::Hybrid));
        assert_eq!(SetupLook::parse("  HYBRID  "), Ok(SetupLook::Hybrid));
        assert_eq!(SetupLook::parse("full"), Ok(SetupLook::Full));
        assert_eq!(SetupLook::parse("rustwin"), Ok(SetupLook::Full));
        assert_eq!(SetupLook::parse("cosmic"), Ok(SetupLook::Full));
        assert!(SetupLook::parse("neon").is_err());

        assert_eq!(SetupLook::Classic.as_str(), "classic");
        assert_eq!(SetupLook::Hybrid.as_str(), "hybrid");
        assert_eq!(SetupLook::Full.as_str(), "full");

        assert_eq!(
            SetupLook::Classic.look_cli_args(),
            &["look", "classic", "--no-theme"]
        );
        assert_eq!(
            SetupLook::Hybrid.look_cli_args(),
            &["look", "hybrid", "--no-theme"]
        );
        assert_eq!(SetupLook::Full.look_cli_args(), &["look", "full"]);
        assert!(!SetupLook::Classic.enables_wings());
        assert!(SetupLook::Hybrid.enables_wings());
        assert!(SetupLook::Full.enables_wings());

        // Strict LPE separation: User requires unelevated, Machine requires elevated
        assert!(validate_scope_elevation(InstallScope::User, false).is_ok());
        assert!(validate_scope_elevation(InstallScope::User, true).is_err());
        assert!(validate_scope_elevation(InstallScope::Machine, true).is_ok());
        assert!(validate_scope_elevation(InstallScope::Machine, false).is_err());
        assert!(is_safe_non_reparse_path(Path::new(r"C:\Windows\System32")));
    }

    #[test]
    fn path_sync_adds_deduplicates_and_removes_cleanly() {
        let base = r"C:\Windows\System32;C:\Users\Alex\bin";
        let target = r"C:\Users\Alex\AppData\Local\RustWin";
        let (added, ch1) = update_path_string(base, target, true);
        assert!(ch1);
        assert!(added.ends_with(target));
        let (dup, ch2) = update_path_string(&added, &format!("{target}\\"), true);
        assert!(!ch2);
        assert_eq!(dup, added);
        let (removed, ch3) = update_path_string(&added, target, false);
        assert!(ch3);
        assert_eq!(removed, base);
    }

    #[test]
    fn installed_manifest_roundtrip_rejects_traversal_and_preserves_foreign_user_files() {
        let dir = make_temp_dir("manifest");
        let target = dir.join("RustWin");
        fs::create_dir_all(target.join(r"themes\cosmic-carbon\fonts")).unwrap();
        fs::create_dir_all(target.join("data")).unwrap();

        // Write valid manifest with duplicates & slash normalization
        let rels = vec![
            "rustwin.exe".to_string(),
            "RUSTWIN.EXE".to_string(),
            "themes/cosmic-carbon/hero.jpg".to_string(),
            r"themes\cosmic-carbon\fonts\OFL_NOTICE.txt".to_string(),
            "LICENSE".to_string(),
        ];
        let count = write_installed_manifest(&target, &rels).expect("write manifest");
        assert_eq!(count, 4);

        let raw = fs::read_to_string(target.join(MANIFEST_FILE)).unwrap();
        let parsed = parse_installed_manifest(&raw).expect("parse manifest");
        assert_eq!(parsed.len(), 4);
        assert!(parsed.contains(&r"themes\cosmic-carbon\hero.jpg".to_string()));

        // Fail-closed rejection of traversal, absolute path, ADS, and DOS reserved names
        assert!(parse_installed_manifest("rustwin.exe\n..\\evil.exe\n").is_err());
        assert!(parse_installed_manifest("C:\\Windows\\System32\\cmd.exe\n").is_err());
        assert!(parse_installed_manifest("data\\file.txt:ads\n").is_err());
        assert!(parse_installed_manifest("data\\NUL.txt\n").is_err());
        assert!(write_installed_manifest(&target, &["..\\escape.exe".into()]).is_err());

        // Populate owned files + known RustWin data files + a FOREIGN user file!
        fs::write(target.join("rustwin.exe"), b"bin").unwrap();
        fs::write(target.join(r"themes\cosmic-carbon\hero.jpg"), b"jpg").unwrap();
        fs::write(target.join(r"themes\cosmic-carbon\fonts\OFL_NOTICE.txt"), b"ofl").unwrap();
        fs::write(target.join("LICENSE"), b"Apache-2.0").unwrap();
        fs::write(target.join("rustwin.exe.prev"), b"prev").unwrap();
        fs::write(target.join(r"data\rustwin-os.toml"), b"mode = \"stock\"").unwrap();
        fs::write(target.join(r"data\display-comfort.toml"), b"ui_theme = \"system\"").unwrap();
        fs::write(target.join("user-precious-notes.txt"), b"DO NOT DELETE").unwrap();

        let (self_in, preserved) =
            remove_owned_target_contents(&target, None, false).expect("owned cleanup");
        assert!(!self_in);
        assert_eq!(preserved, 1);
        // Owned files & empty RustWin subdirs MUST be deleted
        assert!(!target.join("rustwin.exe").exists());
        assert!(!target.join("rustwin.exe.prev").exists());
        assert!(!target.join(r"themes\cosmic-carbon\hero.jpg").exists());
        assert!(!target.join("themes").exists());
        assert!(!target.join("data").exists());
        assert!(!target.join(MANIFEST_FILE).exists());
        // Foreign user file MUST survive untouched!
        assert!(target.join("user-precious-notes.txt").is_file());

        // Removing the foreign file and running cleanup again removes `target` cleanly (0-diff)
        fs::remove_file(target.join("user-precious-notes.txt")).unwrap();
        let (_, preserved2) = remove_owned_target_contents(&target, None, false).expect("empty cleanup");
        assert_eq!(preserved2, 0);
        assert!(!target.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn program_data_cleanup_removes_known_state_and_preserves_unknown() {
        let dir = make_temp_dir("progdata");
        let pd = dir.join("RustWin");
        fs::create_dir_all(pd.join("elevated")).unwrap();
        fs::create_dir_all(pd.join("crashes")).unwrap();
        fs::write(pd.join(r"elevated\rustwind.pid"), b"1234").unwrap();
        fs::write(pd.join(r"elevated\rustwin-journal.jsonl"), b"{}").unwrap();
        fs::write(pd.join(r"crashes\rustwin-setup.log"), b"ok").unwrap();
        fs::write(pd.join("persistence-baseline.tsv"), b"x").unwrap();

        clean_program_data_rustwin(&pd, false).expect("clean program data");
        assert!(!pd.exists());

        // With unknown file inside, preserves unknown file instead of blanket remove_dir_all
        fs::create_dir_all(&pd).unwrap();
        fs::write(pd.join("custom-admin-note.txt"), b"keep").unwrap();
        fs::write(pd.join("persistence-baseline.tsv"), b"remove").unwrap();
        clean_program_data_rustwin(&pd, false).expect("clean with foreign");
        assert!(pd.join("custom-admin-note.txt").is_file());
        assert!(!pd.join("persistence-baseline.tsv").exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn build_hub_launch_args_handles_packs_csv_onboarding_updated_and_unknown_ids() {
        // Fresh install: packs selected -> --apply-packs --packs <csv> (deduplicated & allowlisted)
        let args = build_hub_launch_args(
            &[
                "git".into(),
                "vs2022_bt".into(),
                "git".into(),
                "evil_injected_pkg && calc".into(),
            ],
            true,
            false,
        );
        assert_eq!(args, vec!["--apply-packs", "--packs", "git,vs2022_bt"]);

        // Fresh install: empty packs + launch_onboarding = true -> --onboarding
        let args_ob = build_hub_launch_args(&[], true, false);
        assert_eq!(args_ob, vec!["--onboarding"]);

        // Fresh install: only unknown IDs + launch_onboarding = true -> falls back safely to --onboarding
        let args_unknown = build_hub_launch_args(&["bogus_pkg".into()], true, false);
        assert_eq!(args_unknown, vec!["--onboarding"]);

        // Fresh install: empty packs + launch_onboarding = false -> empty args
        let args_none = build_hub_launch_args(&[], false, false);
        assert!(args_none.is_empty());

        // Upgrade: ALWAYS passes --updated and NEVER --onboarding (even if launch_onboarding=true!)
        let args_upd = build_hub_launch_args(&[], true, true);
        assert_eq!(args_upd, vec!["--updated"]);
        assert!(!args_upd.iter().any(|a| a == "--onboarding"));

        // Upgrade + packs: passes --apply-packs --packs ... --updated (NEVER --onboarding)
        let args_upd_packs = build_hub_launch_args(&["git".into()], true, true);
        assert_eq!(args_upd_packs, vec!["--apply-packs", "--packs", "git", "--updated"]);

        // CLI --packs parser supports both pack slugs and app IDs, enforcing radio groups
        let parsed = parse_packs_csv("coding_lite,vs2022_bt,vs2022_community").unwrap();
        assert!(parsed.contains("git"));
        assert!(parsed.contains("vs2022_community"));
        assert!(!parsed.contains("vs2022_bt"));
        assert!(parse_packs_csv("git,not_in_catalog").is_err());
    }

    #[test]
    fn daemon_ping_parser_and_supervisor_launch_strategy_enforce_invariants() {
        // Valid ping reply
        let rep = parse_daemon_ping_reply(r#"{"ok":true,"pong":true,"pid":4242,"version":"2.2.0"}"#)
            .expect("valid ping");
        assert_eq!(rep.pid, 4242);
        assert_eq!(rep.version, "2.2.0");
        assert!(ping_matches_expectation(&rep, Some("2.2.0")));
        assert!(!ping_matches_expectation(&rep, Some("2.1.1")));
        assert!(ping_matches_expectation(&rep, None));

        // Invalid/error/zero-pid ping replies rejected fail-closed
        assert!(parse_daemon_ping_reply(r#"{"ok":false,"pid":4242,"version":"2.2.0"}"#).is_none());
        assert!(parse_daemon_ping_reply(r#"{"ok":true,"pid":0,"version":"2.2.0"}"#).is_none());
        assert!(parse_daemon_ping_reply("not json").is_none());

        // Opus N1: NEVER spawn Medium-IL daemon when Supervisor task exists
        assert_eq!(
            select_daemon_launch_strategy(InstallScope::Machine, true),
            DaemonLaunchStrategy::SupervisorTask
        );
        assert_eq!(
            select_daemon_launch_strategy(InstallScope::User, true),
            DaemonLaunchStrategy::RefuseDuplicateWithSupervisor
        );
        assert_eq!(
            select_daemon_launch_strategy(InstallScope::User, false),
            DaemonLaunchStrategy::DirectMediumIl
        );
        assert_eq!(
            select_daemon_launch_strategy(InstallScope::Machine, false),
            DaemonLaunchStrategy::DirectMediumIl
        );
    }

    #[test]
    fn stop_target_processes_policy_refuses_killing_rustwin_pad() {
        // Strict binary name allowlist before OpenProcess
        assert!(is_rustwin_target_bin("rustwin-pad.exe"));
        assert!(is_rustwin_target_bin("rustwind.exe"));
        assert!(is_rustwin_target_bin("rustwin-hub.exe"));
        assert!(!is_rustwin_target_bin("notepad.exe"));
        assert!(!is_rustwin_target_bin("explorer.exe"));
        assert!(!is_rustwin_target_bin("valorant.exe"));

        // Policy distinction
        assert_eq!(
            process_stop_policy("rustwin-pad.exe"),
            StopPolicy::GracefulOnlyRefuseKill
        );
        assert_eq!(
            process_stop_policy("rustwind.exe"),
            StopPolicy::GracefulThenTerminate
        );
        assert_eq!(
            process_stop_policy("rustwin-hub.exe"),
            StopPolicy::GracefulThenTerminate
        );

        // If rustwin-pad.exe exited cleanly after WM_CLOSE -> empty survivors -> Ok
        assert_eq!(evaluate_post_graceful_survivors(&[], false), Ok(vec![]));

        // If background helpers remain -> allowed to terminate
        assert_eq!(
            evaluate_post_graceful_survivors(&[(0, "rustwind.exe"), (1, "rustwin-bar.exe")], false),
            Ok(vec![0, 1])
        );

        // If rustwin-pad.exe is STILL running -> MUST refuse termination (both EN & RU)!
        let err_en = evaluate_post_graceful_survivors(
            &[(0, "rustwind.exe"), (1, "rustwin-pad.exe")],
            false,
        )
        .unwrap_err();
        assert!(err_en.contains("RustWin Pad"));

        let err_ru = evaluate_post_graceful_survivors(&[(0, "rustwin-pad.exe")], true).unwrap_err();
        assert!(err_ru.contains("RustWin Pad"));
    }

    #[test]
    fn all_three_screens_layout_bounds_and_disjoint_hit_rects_at_96_and_216_dpi() {
        for dpi in [96u32, 144u32, 173u32, 216u32] {
            for ru in [true, false] {
                for screen_name in ["screen1", "screen2", "screen3"] {
                    let mut app =
                        build_test_render_app(screen_name, dpi, ru, SetupLook::Classic).unwrap();
                    let dib = render::OffscreenDib::new(0, app.w, app.h).expect("dib");
                    render::paint_app_into_dc(&mut app, dib.hdc());

                    assert!(
                        !app.hits.is_empty(),
                        "expected interactive hit rects on {screen_name} @ {dpi} DPI"
                    );
                    let bounds = Rect::new(0, 0, app.w, app.h);
                    for (i, hit) in app.hits.iter().enumerate() {
                        assert!(
                            hit.rc.width() > 0 && hit.rc.height() > 0,
                            "degenerate hit rect #{i} ({:?}) on {screen_name} @ {dpi} DPI",
                            hit.act
                        );
                        assert!(
                            hit.rc.left >= bounds.left
                                && hit.rc.top >= bounds.top
                                && hit.rc.right <= bounds.right
                                && hit.rc.bottom <= bounds.bottom,
                            "hit rect #{i} ({:?}) {:?} escapes viewport {:?} on {screen_name} @ {dpi} DPI",
                            hit.act,
                            hit.rc,
                            bounds
                        );
                        for (j, other) in app.hits.iter().enumerate().skip(i + 1) {
                            assert!(
                                hit.rc.intersect(other.rc).is_none(),
                                "overlapping hit rects #{i} ({:?} {:?}) & #{j} ({:?} {:?}) on {screen_name} @ {dpi} DPI",
                                hit.act,
                                hit.rc,
                                other.act,
                                other.rc
                            );
                        }
                    }

                    // Screen-specific contract assertions
                    match screen_name {
                        "screen1" => {
                            assert!(app.hits.iter().any(|h| h.act == BtnAction::SelectLook(SetupLook::Classic)));
                            assert!(app.hits.iter().any(|h| h.act == BtnAction::SelectLook(SetupLook::Hybrid)));
                            assert!(app.hits.iter().any(|h| h.act == BtnAction::SelectLook(SetupLook::Full)));
                            assert!(app.hits.iter().any(|h| h.act == BtnAction::OpenPacks));
                            assert!(app.hits.iter().any(|h| h.act == BtnAction::DoInstall));
                            assert!(app.hits.iter().any(|h| h.act == BtnAction::DoRestoreWindows));
                            assert!(app.hits.iter().any(|h| h.act == BtnAction::DoUninstall));
                            assert!(app.autostart, "GUI autostart must default to true");
                            assert_eq!(app.look, SetupLook::Classic, "Classic look must be default");
                        }
                        "screen2" => {
                            let back_count = app
                                .hits
                                .iter()
                                .filter(|h| h.act == BtnAction::BackToMain)
                                .count();
                            assert_eq!(back_count, 1, "Screen 2 must have exactly one Back button");
                            assert!(app.hits.iter().any(|h| h.act == BtnAction::ClearPacks));
                            assert!(app.hits.iter().any(|h| h.act == BtnAction::DoInstall));
                            assert!(app.hits.iter().any(|h| h.act == BtnAction::ToggleApp("vs2022_bt")));
                            assert!(app.pack_max_scroll > 0);
                            assert!(app.scrollbar_thumb_rc.height() > 0);
                        }
                        "screen3" => {
                            assert!(app.hits.iter().any(|h| h.act == BtnAction::LaunchHubAndClose));
                            assert!(app.hits.iter().any(|h| h.act == BtnAction::CloseSetup));
                        }
                        _ => unreachable!(),
                    }
                }
            }
        }
    }

    #[test]
    fn wizard_click_state_machine_and_radio_groups_work_cleanly() {
        let mut app = build_test_render_app("screen1", 96, true, SetupLook::Classic).unwrap();
        assert_eq!(app.screen, SetupScreen::Main);
        assert_eq!(app.look, SetupLook::Classic);
        assert!(app.autostart);

        // Switch look Classic -> Hybrid -> Full and open Packs screen
        app.click(BtnAction::SelectLook(SetupLook::Hybrid), 0);
        assert_eq!(app.look, SetupLook::Hybrid);
        assert!(app.look_user_changed);
        app.click(BtnAction::SelectLook(SetupLook::Full), 0);
        assert_eq!(app.look, SetupLook::Full);
        app.click(BtnAction::OpenPacks, 0);
        assert_eq!(app.screen, SetupScreen::Packs);

        // Master pack toggle enables CodingHeavy defaults, then toggles off cleanly
        app.click(BtnAction::TogglePack(SuitePack::CodingHeavy), 0);
        assert!(app.selected_apps.contains("vs2022_bt"));
        // Radio exclusion switches vs2022_bt -> vs2022_community cleanly
        app.click(BtnAction::ToggleApp("vs2022_community"), 0);
        assert!(app.selected_apps.contains("vs2022_community"));
        assert!(!app.selected_apps.contains("vs2022_bt"));

        // Clear all and navigate back to Screen 1
        app.click(BtnAction::ClearPacks, 0);
        assert!(app.selected_apps.is_empty());
        app.click(BtnAction::BackToMain, 0);
        assert_eq!(app.screen, SetupScreen::Main);

        // Destructive actions return confirmation effects before starting background jobs
        assert!(matches!(
            app.click(BtnAction::DoUninstall, 0),
            ClickEffect::ConfirmUninstall { .. }
        ));
        assert!(!app.busy, "DoUninstall must wait for confirmation before entering busy state");
        assert!(matches!(
            app.click(BtnAction::DoRestoreWindows, 0),
            ClickEffect::ConfirmRestore { .. }
        ));
        assert!(!app.busy, "DoRestoreWindows must wait for confirmation before entering busy state");

        // Scrollbar thumb dragging updates scroll offset smoothly and clamps cleanly
        let mut s2 = build_test_render_app("screen2", 96, true, SetupLook::Classic).unwrap();
        let dib = render::OffscreenDib::new(0, s2.w, s2.h).expect("dib");
        render::paint_app_into_dc(&mut s2, dib.hdc());
        assert!(s2.pack_max_scroll > 0);
        let (_, sb) = compute_packs_viewport(s2.w, s2.h, s2.dpi);
        s2.scroll_to_thumb_y(sb.bottom);
        assert_eq!(s2.pack_scroll_y, s2.pack_max_scroll);
        s2.scroll_to_thumb_y(sb.top - 50);
        assert_eq!(s2.pack_scroll_y, 0);

        // Busy guard blocks double-click DoInstall / DoUninstall / DoRestoreWindows
        app.busy = true;
        assert!(matches!(app.click(BtnAction::DoInstall, 0), ClickEffect::None));
        assert!(matches!(app.click(BtnAction::DoUninstall, 0), ClickEffect::None));
        assert!(matches!(app.click(BtnAction::DoRestoreWindows, 0), ClickEffect::None));
    }

    #[test]
    fn upgrade_policy_preserves_look_autostart_supervisor_and_restarts_running_components() {
        // 1. detect_is_upgrade catches installed-manifest.txt, manifest.json, rustwind.exe, rustwin.exe
        let dir = make_temp_dir("upgrade-detect");
        assert!(!detect_is_upgrade(&dir));
        fs::write(dir.join("rustwind.exe"), b"bin").unwrap();
        assert!(detect_is_upgrade(&dir));
        fs::remove_file(dir.join("rustwind.exe")).unwrap();
        fs::write(dir.join("manifest.json"), b"{}").unwrap();
        assert!(detect_is_upgrade(&dir));
        fs::remove_file(dir.join("manifest.json")).unwrap();
        fs::write(dir.join(MANIFEST_FILE), b"rustwin.exe\n").unwrap();
        assert!(detect_is_upgrade(&dir));
        let _ = fs::remove_dir_all(&dir);

        // 2. Look preservation on upgrade vs fresh default (including Hybrid!)
        assert_eq!(resolve_look_action(false, None), Some(SetupLook::Classic));
        assert_eq!(resolve_look_action(false, Some(SetupLook::Hybrid)), Some(SetupLook::Hybrid));
        assert_eq!(resolve_look_action(false, Some(SetupLook::Full)), Some(SetupLook::Full));
        assert_eq!(resolve_look_action(true, None), None);
        assert_eq!(resolve_look_action(true, Some(SetupLook::Classic)), Some(SetupLook::Classic));
        assert_eq!(resolve_look_action(true, Some(SetupLook::Hybrid)), Some(SetupLook::Hybrid));

        // 3. Autostart preservation + P1-2/N4 supervisor stale-Run cleanup
        assert_eq!(resolve_autostart_action(false, None, InstallScope::User, false), Some(true));
        assert_eq!(resolve_autostart_action(false, Some(false), InstallScope::Machine, false), Some(false));
        assert_eq!(resolve_autostart_action(true, None, InstallScope::User, false), None);
        assert_eq!(resolve_autostart_action(true, None, InstallScope::Machine, true), Some(false));
        assert_eq!(resolve_autostart_action(true, Some(true), InstallScope::Machine, true), Some(false));
        assert_eq!(resolve_autostart_action(false, None, InstallScope::Machine, true), Some(false));
        assert_eq!(resolve_autostart_action(true, Some(false), InstallScope::Machine, true), Some(false));

        // 4. Post-install launch matrix: quiet fresh stays clean; interactive Hybrid & Full launch bar;
        //    quiet upgrade restarts running components; onboarding is NEVER launched on upgrade!
        let none_running = RunningSnapshot::default();
        assert_eq!(
            resolve_post_install_launches(
                false,
                true,
                false,
                false,
                false,
                Some(SetupLook::Hybrid),
                SetupLook::Hybrid,
                none_running,
            ),
            (false, false, false, false)
        );
        assert_eq!(
            resolve_post_install_launches(
                false,
                false,
                true,
                true,
                true,
                Some(SetupLook::Classic),
                SetupLook::Classic,
                none_running,
            ),
            (true, false, true, true)
        );
        assert_eq!(
            resolve_post_install_launches(
                false,
                false,
                true,
                false,
                true,
                Some(SetupLook::Hybrid),
                SetupLook::Hybrid,
                none_running,
            ),
            (true, true, false, true)
        );
        assert_eq!(
            resolve_post_install_launches(
                false,
                false,
                true,
                false,
                true,
                Some(SetupLook::Full),
                SetupLook::Full,
                none_running,
            ),
            (true, true, false, true)
        );
        let running = RunningSnapshot { daemon: true, bar: true, hub: true };
        assert_eq!(
            resolve_post_install_launches(
                true,
                true,
                false,
                false,
                false,
                None,
                SetupLook::Hybrid,
                running,
            ),
            (true, true, true, false)
        );
        assert_eq!(
            resolve_post_install_launches(
                true,
                false,
                true,
                true,
                true,
                None,
                SetupLook::Classic,
                none_running,
            ),
            (true, false, true, false)
        );
        // Switching explicitly to Classic during upgrade must not relaunch old bar
        assert_eq!(
            resolve_post_install_launches(
                true,
                true,
                false,
                false,
                false,
                Some(SetupLook::Classic),
                SetupLook::Classic,
                running,
            ),
            (true, false, true, false)
        );

        // 5. Machine look manifest roundtrip preserves existing keys and parses back cleanly (Hybrid + Full)
        let mdir = make_temp_dir("look-manifest");
        fs::write(mdir.join("rustwin-os.toml"), "mode = \"gaming\"\n[custom]\nfoo = 1\n").unwrap();
        write_machine_look_manifest(&mdir, SetupLook::Hybrid).expect("write hybrid manifest");
        let raw_hybrid = fs::read_to_string(mdir.join("rustwin-os.toml")).unwrap();
        assert!(raw_hybrid.contains("mode = \"gaming\""));
        assert!(raw_hybrid.contains("foo = 1"));
        assert!(raw_hybrid.contains("look_mode = \"hybrid\""));
        assert!(raw_hybrid.contains("active_border = true"));
        assert!(raw_hybrid.contains("stage_a_floating_wings = true"));
        assert_eq!(parse_look_from_toml(&raw_hybrid), Some(SetupLook::Hybrid));

        write_machine_look_manifest(&mdir, SetupLook::Full).expect("write full manifest");
        let raw = fs::read_to_string(mdir.join("rustwin-os.toml")).unwrap();
        assert!(raw.contains("mode = \"gaming\""));
        assert!(raw.contains("foo = 1"));
        assert_eq!(parse_look_from_toml(&raw), Some(SetupLook::Full));
        let _ = fs::remove_dir_all(&mdir);
    }

    #[test]
    fn hybrid_look_screen3_renders_cleanly_at_all_dpis() {
        for dpi in [96u32, 144u32, 173u32] {
            for ru in [true, false] {
                let mut s1 = build_test_render_app("screen1", dpi, ru, SetupLook::Hybrid).unwrap();
                let dib1 = render::OffscreenDib::new(0, s1.w, s1.h).expect("dib s1");
                render::paint_app_into_dc(&mut s1, dib1.hdc());
                assert_eq!(s1.look, SetupLook::Hybrid);

                let mut s3 = build_test_render_app("screen3", dpi, ru, SetupLook::Hybrid).unwrap();
                let dib3 = render::OffscreenDib::new(0, s3.w, s3.h).expect("dib s3");
                render::paint_app_into_dc(&mut s3, dib3.hdc());
                assert!(s3.hits.iter().any(|h| h.act == BtnAction::LaunchHubAndClose));
            }
        }
    }

    #[test]
    fn toggle_pack_office_respects_ms_office_incumbent_and_allows_manual_override() {
        // 1. Clean machine (`has_ms_office == false`): TogglePack(Office) includes ONLYOFFICE
        let mut clean_app = build_test_render_app("screen1", 96, true, SetupLook::Classic).unwrap();
        assert_eq!(
            clean_app.paid_incumbents,
            PaidIncumbents::default(),
            "build_test_render_app must stay synthetic & privacy-clean"
        );
        clean_app.click(BtnAction::OpenPacks, 0);
        clean_app.click(BtnAction::TogglePack(SuitePack::Office), 0);
        assert!(
            clean_app.selected_apps.contains("onlyoffice"),
            "TogglePack(Office) must include onlyoffice when has_ms_office == false"
        );
        assert!(clean_app.selected_apps.contains("sumatrapdf"));
        assert!(clean_app.selected_apps.contains("everything"));

        // Toggling off clears the pack cleanly
        clean_app.click(BtnAction::TogglePack(SuitePack::Office), 0);
        assert!(!clean_app.selected_apps.contains("onlyoffice"));
        assert!(!clean_app.selected_apps.contains("sumatrapdf"));

        // 2. Machine with MS Office (`has_ms_office == true`): TogglePack(Office) excludes ONLYOFFICE
        let mut office_app = build_test_render_app("screen1", 96, true, SetupLook::Classic).unwrap();
        office_app.paid_incumbents = PaidIncumbents {
            has_ms_office: true,
            ..PaidIncumbents::default()
        };
        office_app.click(BtnAction::OpenPacks, 0);
        office_app.click(BtnAction::TogglePack(SuitePack::Office), 0);
        assert!(
            !office_app.selected_apps.contains("onlyoffice"),
            "TogglePack(Office) must exclude onlyoffice when has_ms_office == true"
        );
        assert!(office_app.selected_apps.contains("sumatrapdf"));
        assert!(office_app.selected_apps.contains("everything"));

        // User can STILL manually check ONLYOFFICE anytime even when MS Office is detected
        office_app.click(BtnAction::ToggleApp("onlyoffice"), 0);
        assert!(office_app.selected_apps.contains("onlyoffice"));

        // Toggling Office pack off removes both auto-selected and manually selected Office apps
        office_app.click(BtnAction::TogglePack(SuitePack::Office), 0);
        assert!(!office_app.selected_apps.contains("onlyoffice"));
        assert!(!office_app.selected_apps.contains("everything"));

        // 3. All commercial incumbents detected -> skips Photoshop/Acrobat/WinRAR replacements too
        let mut all_inc = build_test_render_app("screen1", 96, false, SetupLook::Classic).unwrap();
        all_inc.paid_incumbents = PaidIncumbents {
            has_ms_office: true,
            has_adobe_photoshop: true,
            has_adobe_acrobat: true,
            has_winrar_or_7zip: true,
            has_visual_studio: true,
        };
        all_inc.click(BtnAction::TogglePack(SuitePack::Office), 0);
        assert!(!all_inc.selected_apps.contains("onlyoffice"));
        assert!(!all_inc.selected_apps.contains("sumatrapdf"));
        assert!(!all_inc.selected_apps.contains("pdf24"));
        assert!(all_inc.selected_apps.contains("everything"));

        all_inc.click(BtnAction::TogglePack(SuitePack::Creative), 0);
        assert!(!all_inc.selected_apps.contains("gimp3"));
        assert!(!all_inc.selected_apps.contains("krita"));
        assert!(all_inc.selected_apps.contains("mpv"));

        all_inc.click(BtnAction::TogglePack(SuitePack::PrivacyBase), 0);
        assert!(!all_inc.selected_apps.contains("nanazip"));
        assert!(all_inc.selected_apps.contains("localsend"));
    }

    #[test]
    fn screen2_incumbent_variants_render_disjoint_hits_at_all_dpis() {
        for dpi in [96u32, 144u32, 173u32, 216u32] {
            for ru in [true, false] {
                for name in ["screen2-office", "screen2-incumbent"] {
                    let mut app = build_test_render_app(name, dpi, ru, SetupLook::Classic).unwrap();
                    let dib = render::OffscreenDib::new(0, app.w, app.h).expect("dib");
                    render::paint_app_into_dc(&mut app, dib.hdc());
                    let bounds = Rect::new(0, 0, app.w, app.h);
                    for (i, hit) in app.hits.iter().enumerate() {
                        assert!(
                            hit.rc.left >= bounds.left
                                && hit.rc.top >= bounds.top
                                && hit.rc.right <= bounds.right
                                && hit.rc.bottom <= bounds.bottom,
                            "hit #{i} out of bounds on {name} @ {dpi} DPI"
                        );
                        for (j, other) in app.hits.iter().enumerate().skip(i + 1) {
                            assert!(
                                hit.rc.intersect(other.rc).is_none(),
                                "overlapping hits #{i} & #{j} on {name} @ {dpi} DPI"
                            );
                        }
                    }
                    assert!(app.hits.iter().any(|h| h.act == BtnAction::ToggleApp("onlyoffice")));
                }
            }
        }
    }

    #[test]
    fn supervisor_task_survives_updates_and_respects_disabled_autostart() {
        let m = InstallScope::Machine;
        assert!(should_register_supervisor(m, false, None, false, false));
        assert!(should_register_supervisor(m, false, None, true, true));
        assert!(!should_register_supervisor(m, false, None, true, false));
        assert!(!should_register_supervisor(m, false, Some(false), true, true));
        assert!(!should_register_supervisor(m, true, None, false, false));
        assert!(!should_register_supervisor(InstallScope::User, false, None, false, false));
    }

    #[test]
    fn only_the_installed_copy_counts_as_running_from_the_install_folder() {
        let user = InstallScope::User.target_dir();
        assert!(runs_from_install_dir(&user.join("rustwin-setup.exe")));
        assert!(!runs_from_install_dir(&user.join(r"Staging\update-1\RustWin-Setup.exe")));
        assert!(!runs_from_install_dir(Path::new(r"C:\Users\a\Downloads\setup.exe")));
    }

    #[test]
    fn replacing_a_copy_keeps_its_data_folder() {
        let dir = std::env::temp_dir().join(format!("rw-keepdata-{}", std::process::id()));
        let _ = fs::create_dir_all(dir.join("data"));
        fs::write(dir.join(MANIFEST_FILE), "rustwin.exe\n").unwrap();
        fs::write(dir.join("rustwin.exe"), b"x").unwrap();
        fs::write(dir.join(r"data\rustwin-os.toml"), "look_mode = \"full\"\n").unwrap();
        remove_owned_target_contents(&dir, None, true).unwrap();
        assert!(!dir.join("rustwin.exe").exists());
        assert!(dir.join(r"data\rustwin-os.toml").exists());
        remove_owned_target_contents(&dir, None, false).unwrap();
        assert!(!dir.join(r"data\rustwin-os.toml").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn elevated_relaunch_drops_the_old_scope() {
        let args: Vec<String> = ["--scope", "user", "--reinstall", "--scope"]
            .map(String::from)
            .to_vec();
        assert_eq!(strip_scope_args(&args), vec!["--reinstall".to_string()]);
    }
}
