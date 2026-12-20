//! `rustwin-setup` — Native Zero-VRAM Win32 GUI Installer & 0-Diff Uninstaller for RustWin OS.
//!
//! Security & Reliability Invariants:
//! - Strictly separates **User Scope** (`%LOCALAPPDATA%\RustWin`, strictly Medium-IL — REFUSES
//!   elevated execution to prevent Medium→High IL hijacking) from **Machine Scope**
//!   (`%ProgramFiles%\RustWin`, strictly Admin-only).
//! - Fail-closed NTFS junction / reparse-point guard (`FILE_ATTRIBUTE_REPARSE_POINT`) checked on
//!   target root, ancestors, subdirectories, and binaries before every write or launch.
//! - Isolated uninstall env (`RUSTWIN_HOME` + `RUSTWIN_DATA_DIR`, strips `RUSTYFILES_CONFIG_DIR`)
//!   so uninstalling one copy can NEVER touch another RustWin installation on the same PC.
//! - Stops running processes owned by the target directory before deleting files, propagates real
//!   uninstall/registry errors (never masks failures with exit 0), registers ARP `UninstallString`
//!   + `QuietUninstallString` + `DisplayIcon`, and schedules clean self-removal on ARP uninstall.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod bundle;

use std::cell::RefCell;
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

const SETUP_CLASS: &str = "RustWinSetupWndClass";
const VERSION: &str = env!("CARGO_PKG_VERSION");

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
const ERROR_FILE_NOT_FOUND: u32 = 2;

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
const WM_SETTINGCHANGE: u32 = 0x001A;
const WM_DISPLAYCHANGE: u32 = 0x007E;
const WM_KEYDOWN: u32 = 0x0100;
const WM_DPICHANGED: u32 = 0x02E0;
const VK_RETURN: usize = 0x0D;
const VK_ESCAPE: usize = 0x1B;
const SMTO_ABORTIFHUNG: u32 = 0x0002;
const COINIT_APARTMENTTHREADED: u32 = 0x2;
const CLSCTX_INPROC_SERVER: u32 = 0x1;
const SW_SHOWNORMAL: i32 = 1;
const SWP_NOZORDER: u32 = 0x0004;
const SWP_NOACTIVATE: u32 = 0x0010;

const WM_DESTROY: u32 = 0x0002;
const WM_SIZE: u32 = 0x0005;
const WM_PAINT: u32 = 0x000F;
const WM_ERASEBKGND: u32 = 0x0014;
const WM_SETICON: u32 = 0x0080;
const WM_MOUSEMOVE: u32 = 0x0200;
const WM_LBUTTONDOWN: u32 = 0x0201;

const WS_OVERLAPPED: u32 = 0x0000_0000;
const WS_CAPTION: u32 = 0x00C0_0000;
const WS_SYSMENU: u32 = 0x0008_0000;
const WS_MINIMIZEBOX: u32 = 0x0002_0000;
const WS_VISIBLE: u32 = 0x1000_0000;
const CS_HREDRAW: u32 = 0x0002;
const CS_VREDRAW: u32 = 0x0001;
const IDC_ARROW: usize = 32512;
const IMAGE_ICON: u32 = 1;
const LR_LOADFROMFILE: u32 = 0x0010;
const LR_DEFAULTSIZE: u32 = 0x0040;
const DWMWA_USE_IMMERSIVE_DARK_MODE: u32 = 20;
const DWMWA_WINDOW_CORNER_PREFERENCE: u32 = 33;
const DWMWCP_ROUND: u32 = 2;
const SPI_GETWORKAREA: u32 = 0x0030;
const GWLP_USERDATA: i32 = -21;

const DC_BRUSH: i32 = 18;
const DC_PEN: i32 = 19;
const NULL_BRUSH: i32 = 5;
const TRANSPARENT: i32 = 1;
const SRCCOPY: u32 = 0x00CC_0020;
const CLEARTYPE_QUALITY: u32 = 5;
const DT_LEFT: u32 = 0x0000;
const DT_CENTER: u32 = 0x0001;
const DT_VCENTER: u32 = 0x0004;
const DT_SINGLELINE: u32 = 0x0020;
const DT_END_ELLIPSIS: u32 = 0x8000;
const DT_NOPREFIX: u32 = 0x0800;

const fn rgb(r: u8, g: u8, b: u8) -> u32 {
    (r as u32) | ((g as u32) << 8) | ((b as u32) << 16)
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Rect {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
}

impl Rect {
    fn new(x: i32, y: i32, w: i32, h: i32) -> Self {
        Self {
            left: x,
            top: y,
            right: x + w,
            bottom: y + h,
        }
    }
    fn width(self) -> i32 {
        (self.right - self.left).max(0)
    }
    fn height(self) -> i32 {
        (self.bottom - self.top).max(0)
    }
    fn contains(self, x: i32, y: i32) -> bool {
        x >= self.left && x < self.right && y >= self.top && y < self.bottom
    }
}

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

#[link(name = "kernel32")]
unsafe extern "system" {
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
    fn GetDpiForWindow(hwnd: isize) -> u32;
    fn SystemParametersInfoW(action: u32, param: u32, pv: *mut c_void, winini: u32) -> i32;
    fn LoadCursorW(hinst: isize, name: *const u16) -> isize;
    fn LoadImageW(hinst: isize, name: *const u16, ty: u32, cx: i32, cy: i32, fl: u32) -> isize;
    fn SendMessageW(hwnd: isize, msg: u32, wp: usize, lp: isize) -> isize;
    fn SendMessageTimeoutW(
        hwnd: isize,
        msg: u32,
        wp: usize,
        lp: isize,
        flags: u32,
        timeout: u32,
        res: *mut usize,
    ) -> isize;
    fn SetWindowPos(hwnd: isize, after: isize, x: i32, y: i32, cx: i32, cy: i32, flags: u32) -> i32;
    fn DestroyWindow(hwnd: isize) -> i32;
    fn RegisterClassExW(wc: *const WndClassExW) -> u16;
    fn CreateWindowExW(
        ex: u32, cls: *const u16, title: *const u16, style: u32,
        x: i32, y: i32, w: i32, h: i32, parent: isize, menu: isize, hinst: isize, param: *const c_void,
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
    fn DrawTextW(hdc: isize, text: *const u16, len: i32, rc: *mut Rect, fmt: u32) -> i32;
    fn FillRect(hdc: isize, rc: *const Rect, brush: isize) -> i32;
}

#[link(name = "gdi32")]
unsafe extern "system" {
    fn CreateCompatibleDC(hdc: isize) -> isize;
    fn CreateCompatibleBitmap(hdc: isize, w: i32, h: i32) -> isize;
    fn SelectObject(hdc: isize, obj: isize) -> isize;
    fn DeleteObject(obj: isize) -> i32;
    fn DeleteDC(hdc: isize) -> i32;
    fn BitBlt(dst: isize, x: i32, y: i32, w: i32, h: i32, src: isize, sx: i32, sy: i32, rop: u32) -> i32;
    fn GetStockObject(idx: i32) -> isize;
    fn SetDCBrushColor(hdc: isize, color: u32) -> u32;
    fn SetDCPenColor(hdc: isize, color: u32) -> u32;
    fn RoundRect(hdc: isize, l: i32, t: i32, r: i32, b: i32, rw: i32, rh: i32) -> i32;
    fn SetBkMode(hdc: isize, mode: i32) -> i32;
    fn SetTextColor(hdc: isize, color: u32) -> u32;
    fn CreateFontW(
        h: i32, w: i32, esc: i32, ori: i32, wt: i32, it: u32, un: u32, st: u32,
        cs: u32, op: u32, cp: u32, q: u32, pf: u32, face: *const u16,
    ) -> isize;
}

#[link(name = "dwmapi")]
unsafe extern "system" {
    fn DwmSetWindowAttribute(hwnd: isize, attr: u32, val: *const c_void, cb: u32) -> i32;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn RegCreateKeyExW(
        h_key: isize, sub: *const u16, res: u32, cls: *const u16, opts: u32, sam: u32,
        sec: *const c_void, out: *mut isize, disp: *mut u32,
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
    fn RegSetValueExW(h_key: isize, name: *const u16, res: u32, ty: u32, data: *const u8, cb: u32) -> u32;
    fn RegDeleteValueW(h_key: isize, name: *const u16) -> u32;
    fn RegDeleteTreeW(h_key: isize, sub: *const u16) -> u32;
    fn RegCloseKey(h_key: isize) -> u32;
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InstallScope {
    User,
    Machine,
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
        // Stop at drive root (e.g. `C:\`)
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

fn stop_target_processes(target: &Path) {
    let mut prefix = target.to_string_lossy().to_lowercase();
    if !prefix.ends_with('\\') {
        prefix.push('\\');
    }
    let self_pid = std::process::id();
    let mut handles: Vec<isize> = Vec::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap != INVALID_HANDLE_VALUE && snap != 0 {
            let mut pe: ProcessEntry32W = zeroed();
            pe.dw_size = size_of::<ProcessEntry32W>() as u32;
            if Process32FirstW(snap, &mut pe) != 0 {
                loop {
                    let pid = pe.th32_process_id;
                    let nul = pe.sz_exe_file.iter().position(|&c| c == 0).unwrap_or(pe.sz_exe_file.len());
                    let exe_name = String::from_utf16_lossy(&pe.sz_exe_file[..nul]).to_ascii_lowercase();
                    // Security (Fable P1-6): filter strictly by RustWin executable name BEFORE calling
                    // OpenProcess so setup NEVER opens PROCESS_TERMINATE on games, anti-cheats, or user apps!
                    let is_rustwin_bin = matches!(
                        exe_name.as_str(),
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
                    );
                    if pid > 4 && pid != self_pid && is_rustwin_bin {
                        // Single handle closes the PID-reuse race between path query and termination.
                        let h = OpenProcess(
                            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | SYNCHRONIZE,
                            0,
                            pid,
                        );
                        if h != 0 {
                            let mut buf = [0u16; 512];
                            let mut len = buf.len() as u32;
                            let mut keep = false;
                            if QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len) != 0 && len > 0 {
                                let full = String::from_utf16_lossy(&buf[..len as usize]).to_lowercase();
                                if full.starts_with(&prefix) {
                                    let _ = TerminateProcess(h, 0);
                                    handles.push(h);
                                    keep = true;
                                }
                            }
                            if !keep {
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
        for h in handles {
            let _ = WaitForSingleObject(h, 500);
            let _ = CloseHandle(h);
        }
    }
}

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
        let hr_co = CoInitializeEx(std::ptr::null_mut(), COINIT_APARTMENTTHREADED);
        let need_uninit = hr_co == 0 || hr_co == 1;
        let mut sl_ptr: *mut c_void = std::ptr::null_mut();
        let hr = CoCreateInstance(
            &CLSID_SHELL_LINK,
            std::ptr::null_mut(),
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
            let mut pf_ptr: *mut c_void = std::ptr::null_mut();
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
            std::ptr::null_mut(),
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
        let save_ty = if ty == REG_SZ || ty == REG_EXPAND_SZ { ty } else { REG_EXPAND_SZ };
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

/// Restores any legacy `.lnk` files previously parked in `data\startup-disabled\` before deleting `data\`.
/// Security: strictly User-scope / confirmed unprivileged only, resolving Startup via `SHGetKnownFolderPath`
/// (never trusts `%APPDATA%` or writes into Medium-IL user directories from an elevated High-IL process).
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
                if !dst.exists() && is_safe_non_reparse_path(&dst) && fs::rename(&src, &dst).is_err() {
                    let _ = fs::copy(&src, &dst);
                }
            }
        }
    }
}

fn copy_dir_safe(src: &Path, dst: &Path) -> Result<(), String> {
    if !src.is_dir() {
        return Ok(());
    }
    if !is_safe_non_reparse_path(dst) {
        return Err(format!("Refusing reparse point dir: {}", dst.display()));
    }
    fs::create_dir_all(dst).map_err(|e| format!("mkdir {}: {e}", dst.display()))?;
    let rd = fs::read_dir(src).map_err(|e| format!("read_dir {}: {e}", src.display()))?;
    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_file()
            && !p.extension().is_some_and(|e| e.eq_ignore_ascii_case("woff2"))
            && let Some(name) = p.file_name()
        {
            let out = dst.join(name);
            if !is_safe_non_reparse_path(&out) {
                return Err(format!("Refusing reparse point file: {}", out.display()));
            }
            fs::copy(&p, &out).map_err(|e| format!("copy {}: {e}", out.display()))?;
        }
    }
    Ok(())
}

fn pack_standalone_bundle(src_dir: &Path, out_exe: &Path) -> Result<String, String> {
    if !is_safe_non_reparse_path(out_exe) {
        return Err(format!("Refusing reparse output path: {}", out_exe.display()));
    }
    let self_exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let stub_bytes = fs::read(&self_exe).map_err(|e| format!("read stub: {e}"))?;
    if bundle::parse_embedded_bundle_bytes(&stub_bytes)?.is_some() {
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
                let ico = theme_root.join("rustwin-os.ico");
                if ico.is_file() {
                    let bytes = fs::read(&ico).map_err(|err| format!("read ico: {err}"))?;
                    files.push(bundle::BundleFile {
                        rel_path: r"themes\cosmic-carbon\rustwin-os.ico".into(),
                        bytes,
                    });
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
                    bytes: fs::read(&p).map_err(|err| format!("read THIRD_PARTY_LICENSES.md: {err}"))?,
                });
            }
        }
    }

    let packed = bundle::append_bundle_to_stub(&stub_bytes, &files)?;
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

fn run_install(
    scope: InstallScope,
    explicit_src: Option<&Path>,
    autostart: bool,
    launch_onboarding: bool,
) -> Result<String, String> {
    let elevated = rustwin_vram::nt_basis::is_process_elevated();
    validate_scope_elevation(scope, elevated)?;

    let target = scope.target_dir();
    validate_target_dir(&target)?;
    let self_exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let embedded = if explicit_src.is_none() {
        bundle::read_embedded_bundle(&self_exe)?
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
        let src = find_source_dir(explicit_src)?;
        for bin in CORE_BINS {
            if !src.join(bin).is_file() {
                return Err(format!("Missing binary in source folder: {bin}"));
            }
        }
        Some(src)
    } else {
        None
    };

    stop_target_processes(&target);
    let data_dir = target.join("data");
    if !is_safe_non_reparse_path(&data_dir) {
        return Err(format!("Refusing reparse point data dir: {}", data_dir.display()));
    }
    fs::create_dir_all(&data_dir).map_err(|e| format!("mkdir data failed: {e}"))?;

    let mut total_bytes = 0u64;
    let mut backed_up_bins: Vec<String> = Vec::new();
    let mut embedded_stub_copy: Option<(usize, bool)> = None;
    if let Some(bundle_data) = embedded {
        embedded_stub_copy = Some((bundle_data.stub_len, bundle_data.is_signed));
        // 1-file self-extracting payload path (already SHA-256 verified before decompression)
        for entry in &bundle_data.files {
            if !bundle::is_safe_bundle_rel_path(&entry.rel_path) {
                rollback_core_backups(&target, &backed_up_bins);
                return Err(format!("Rejected unsafe bundle path: {}", entry.rel_path));
            }
            let dst = target.join(&entry.rel_path);
            if let Some(parent) = dst.parent() {
                if !is_safe_non_reparse_path(parent) {
                    rollback_core_backups(&target, &backed_up_bins);
                    return Err(format!("Refusing reparse dir: {}", parent.display()));
                }
                if let Err(e) = fs::create_dir_all(parent) {
                    rollback_core_backups(&target, &backed_up_bins);
                    return Err(format!("mkdir {}: {e}", parent.display()));
                }
            }
            if !is_safe_non_reparse_path(&dst) {
                rollback_core_backups(&target, &backed_up_bins);
                return Err(format!("Refusing reparse file: {}", dst.display()));
            }
            if CORE_BINS.iter().any(|&b| b.eq_ignore_ascii_case(&entry.rel_path)) && dst.is_file() {
                let prev = target.join(format!("{}.prev", entry.rel_path));
                if !is_safe_non_reparse_path(&prev) {
                    rollback_core_backups(&target, &backed_up_bins);
                    return Err(format!("Refusing reparse backup: {}", prev.display()));
                }
                let _ = fs::remove_file(&prev);
                if let Err(e) = fs::rename(&dst, &prev) {
                    rollback_core_backups(&target, &backed_up_bins);
                    return Err(format!("backup {} failed: {e}", entry.rel_path));
                }
                backed_up_bins.push(entry.rel_path.clone());
            }
            if let Err(e) = fs::write(&dst, &entry.bytes) {
                rollback_core_backups(&target, &backed_up_bins);
                return Err(format!("write {} failed: {e}", entry.rel_path));
            }
            total_bytes += entry.bytes.len() as u64;
        }
    } else if let Some(src) = src_dir_opt {
        // Atomic .prev backup + copy all core binaries
        for bin in CORE_BINS {
            let s = src.join(bin);
            let d = target.join(bin);
            if same_file_path(&s, &d) {
                total_bytes += fs::metadata(&d).map_or(0, |m| m.len());
                continue;
            }
            let prev = target.join(format!("{bin}.prev"));
            if !is_safe_non_reparse_path(&d) || !is_safe_non_reparse_path(&prev) {
                rollback_core_backups(&target, &backed_up_bins);
                return Err(format!("Refusing reparse point binary: {}", d.display()));
            }
            if d.is_file() {
                let _ = fs::remove_file(&prev);
                if let Err(e) = fs::rename(&d, &prev) {
                    rollback_core_backups(&target, &backed_up_bins);
                    return Err(format!("backup {bin} failed: {e}"));
                }
                backed_up_bins.push((*bin).to_string());
            }
            if let Err(e) = fs::copy(&s, &d) {
                rollback_core_backups(&target, &backed_up_bins);
                return Err(format!("copy {bin} failed: {e}"));
            }
            total_bytes += fs::metadata(&d).map_or(0, |m| m.len());
        }

        // Copy bundled fonts + OFL_NOTICE.txt, icon, LICENSE & THIRD_PARTY_LICENSES.md (first match wins)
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
                    copy_dir_safe(&theme_root.join("fonts"), &dst_theme.join("fonts"))?;
                    let ico = theme_root.join("rustwin-os.ico");
                    if ico.is_file() {
                        let dst_ico = dst_theme.join("rustwin-os.ico");
                        if is_safe_non_reparse_path(&dst_ico) {
                            let _ = fs::create_dir_all(&dst_theme);
                            let _ = fs::copy(&ico, &dst_ico);
                        }
                    }
                }
            }
            if !found_lic {
                let src_doc = base.join("LICENSE");
                if src_doc.is_file() {
                    found_lic = true;
                    let dst_doc = target.join("LICENSE");
                    if is_safe_non_reparse_path(&dst_doc) {
                        let _ = fs::copy(&src_doc, &dst_doc);
                    }
                }
            }
            if !found_tpl {
                let src_doc = base.join("THIRD_PARTY_LICENSES.md");
                if src_doc.is_file() {
                    found_tpl = true;
                    let dst_doc = target.join("THIRD_PARTY_LICENSES.md");
                    if is_safe_non_reparse_path(&dst_doc) {
                        let _ = fs::copy(&src_doc, &dst_doc);
                    }
                }
            }
        }
    }

    let dst_setup = target.join("rustwin-setup.exe");
    if !is_safe_non_reparse_path(&dst_setup) {
        return Err(format!("Refusing reparse point: {}", dst_setup.display()));
    }
    if !same_file_path(&self_exe, &dst_setup) {
        // Unsigned 1-file bundles strip the 3 MiB payload when installing the uninstaller stub;
        // Authenticode-signed bundles preserve full bytes so the digital signature remains intact.
        match embedded_stub_copy {
            Some((stub_len, false)) => {
                let full = fs::read(&self_exe).map_err(|e| format!("read self stub failed: {e}"))?;
                if stub_len > 0 && stub_len <= full.len() {
                    fs::write(&dst_setup, &full[..stub_len])
                        .map_err(|e| format!("write rustwin-setup.exe stub failed: {e}"))?;
                } else {
                    fs::copy(&self_exe, &dst_setup)
                        .map_err(|e| format!("copy rustwin-setup.exe failed: {e}"))?;
                }
            }
            _ => {
                fs::copy(&self_exe, &dst_setup)
                    .map_err(|e| format!("copy rustwin-setup.exe failed: {e}"))?;
            }
        }
    }
    total_bytes += fs::metadata(&dst_setup).map_or(0, |m| m.len());

    register_arp(scope, &target, total_bytes)?;
    let _ = create_start_menu_shortcut(scope, &target);
    let _ = sync_env_path(scope, &target, true);
    if autostart {
        set_autostart(scope, &target, true)?;
    }

    if launch_onboarding {
        let daemon = target.join("rustwind.exe");
        if daemon.is_file() && is_safe_non_reparse_path(&daemon) {
            let _ = rustwin_vram::nt_basis::spawn_medium_integrity(&daemon, &[], true);
        }
        let hub = target.join("rustwin-hub.exe");
        if hub.is_file() && is_safe_non_reparse_path(&hub) {
            let _ = rustwin_vram::nt_basis::spawn_medium_integrity(&hub, &["--onboarding"], false);
        }
    }

    Ok(format!(
        "Installed v{VERSION} ({:.2} MB) -> {}",
        total_bytes as f64 / (1024.0 * 1024.0),
        target.display()
    ))
}

fn run_uninstall(scope: InstallScope) -> Result<(String, bool), String> {
    let elevated = rustwin_vram::nt_basis::is_process_elevated();
    validate_scope_elevation(scope, elevated)?;

    let target = scope.target_dir();
    validate_target_dir(&target)?;

    // Isolate target env strictly so uninstalling one copy NEVER mutates another RustWin install!
    let cli = target.join("rustwin.exe");
    let target_data = target.join("data");
    if cli.is_file()
        && target_data.join("rustwin-os.toml").is_file()
        && is_safe_non_reparse_path(&cli)
    {
        let _ = Command::new(&cli)
            .args(["mode", "stock"])
            .env("RUSTWIN_HOME", &target)
            .env("RUSTWIN_DATA_DIR", &target_data)
            .env_remove("RUSTYFILES_CONFIG_DIR")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .status();
    }

    stop_target_processes(&target);
    let _ = rustwin_vram::mcp_setup::unregister_rustwin_mcp(false);
    restore_legacy_disabled_startup(scope, &target_data);
    set_autostart(scope, &target, false)?;
    remove_start_menu_shortcut(scope);
    let _ = sync_env_path(scope, &target, false);
    unregister_arp(scope)?;

    let self_exe = std::env::current_exe().ok();
    let mut self_inside_target = false;
    if target.is_dir() {
        let rd = fs::read_dir(&target).map_err(|e| format!("read_dir failed: {e}"))?;
        for entry in rd.flatten() {
            let p = entry.path();
            if self_exe.as_ref().is_some_and(|s| same_file_path(s, &p)) {
                self_inside_target = true;
                continue;
            }
            if !is_safe_non_reparse_path(&p) {
                return Err(format!("Refusing to traverse reparse point: {}", p.display()));
            }
            if p.is_dir() {
                fs::remove_dir_all(&p).map_err(|e| format!("remove dir {}: {e}", p.display()))?;
            } else {
                fs::remove_file(&p).map_err(|e| format!("remove file {}: {e}", p.display()))?;
            }
        }
        if self_inside_target {
            // Schedule delayed self-cleanup via full System32\cmd.exe + full System32\ping.exe,
            // with CWD pinned to System32 so target dir is not locked and no CWD/PATH binary hijack is possible.
            if let Some(ref s) = self_exe {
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
        } else {
            fs::remove_dir(&target).map_err(|e| format!("remove {}: {e}", target.display()))?;
        }
    }

    Ok((
        format!("Uninstalled ({}) cleanly -> 0-diff Stock state", scope.as_str()),
        self_inside_target,
    ))
}

// ---------------- Native Zero-VRAM Win32 GUI ----------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum BtnAction {
    ToggleLang,
    ScopeUser,
    ScopeMachine,
    ToggleAutoStart,
    ToggleLaunchOnboarding,
    DoInstall,
    DoUninstall,
}

struct Hit {
    rc: Rect,
    act: BtnAction,
}

struct SetupApp {
    dpi: u32,
    w: i32,
    h: i32,
    ru: bool,
    scope: InstallScope,
    autostart: bool,
    launch_onboarding: bool,
    elevated: bool,
    source_dir: Option<PathBuf>,
    status: String,
    status_err: bool,
    hover: (i32, i32),
    hits: Vec<Hit>,
}

enum ClickEffect {
    None,
    ElevateMachine(Option<PathBuf>),
    CloseWindow,
}

impl SetupApp {
    fn dip(&self, v: i32) -> i32 {
        (v as i64 * self.dpi as i64 / 96) as i32
    }

    fn t<'a>(&self, ru: &'a str, en: &'a str) -> &'a str {
        if self.ru { ru } else { en }
    }

    fn paint(&mut self, screen_hdc: isize) {
        let w = self.w.max(1);
        let h = self.h.max(1);
        self.hits.clear();

        let bg = rgb(10, 13, 18);
        let surface = rgb(18, 23, 31);
        let pill = rgb(26, 33, 44);
        let hover = rgb(33, 42, 56);
        let sel = rgb(42, 34, 20);
        let border = rgb(44, 54, 72);
        let text = rgb(244, 247, 250);
        let muted = rgb(156, 170, 190);
        let accent = rgb(245, 166, 35);
        let ink = rgb(11, 14, 20);
        let green = rgb(56, 224, 140);
        let coral = rgb(244, 93, 76);

        unsafe {
            let dc = CreateCompatibleDC(screen_hdc);
            let bmp = CreateCompatibleBitmap(screen_hdc, w, h);
            let old = SelectObject(dc, bmp);
            SetBkMode(dc, TRANSPARENT);
            let _ = SelectObject(dc, GetStockObject(DC_BRUSH));
            let _ = SelectObject(dc, GetStockObject(DC_PEN));

            let f_title = make_font("Segoe UI", self.dip(20), 700);
            let f_sub = make_font("Segoe UI", self.dip(14), 600);
            let f_body = make_font("Segoe UI", self.dip(13), 400);
            let f_mono = make_font("Consolas", self.dip(12), 500);

            fill_solid(dc, Rect::new(0, 0, w, h), bg);

            let pad = self.dip(20);
            let hdr_h = self.dip(62);
            fill_solid(dc, Rect::new(0, 0, w, hdr_h), surface);
            fill_solid(dc, Rect::new(0, hdr_h - 1, w, 1), border);
            draw_round(dc, Rect::new(pad, self.dip(25), self.dip(11), self.dip(11)), accent, accent, self.dip(10));
            draw_txt(
                dc,
                f_title,
                text,
                &format!("RUSTWIN OS · SETUP v{VERSION}"),
                Rect::new(pad + self.dip(18), 0, w - self.dip(120), hdr_h),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE,
            );
            let lang_rc = Rect::new(w - pad - self.dip(46), self.dip(16), self.dip(46), self.dip(30));
            self.btn(dc, f_mono, lang_rc, if self.ru { "RU" } else { "EN" }, pill, hover, border, accent, accent, BtnAction::ToggleLang);

            let mut y = hdr_h + self.dip(16);
            draw_txt(
                dc,
                f_sub,
                muted,
                self.t(
                    "Stage A Core (~5 МБ, 0.0 MiB VRAM, 0 телеметрии, Explorer не затрагивается)",
                    "Stage A Core (~5 MB, 0.0 MiB VRAM, 0 telemetry, Explorer stays untouched)",
                ),
                Rect::new(pad, y, w - pad * 2, self.dip(20)),
                DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            y += self.dip(30);

            let gap = self.dip(12);
            let cw = (w - pad * 2 - gap) / 2;
            let ch = self.dip(84);
            let u_rc = Rect::new(pad, y, cw, ch);
            let m_rc = Rect::new(pad + cw + gap, y, cw, ch);

            for (rc, sc, title, desc, act) in [
                (
                    u_rc,
                    InstallScope::User,
                    self.t("Текущий пользователь (Рекомендуется)", "Current User (Recommended)"),
                    "%LOCALAPPDATA%\\RustWin · Medium IL",
                    BtnAction::ScopeUser,
                ),
                (
                    m_rc,
                    InstallScope::Machine,
                    self.t("Весь компьютер (Admin ACL)", "All Users (Admin ACL)"),
                    "%ProgramFiles%\\RustWin · Elevated",
                    BtnAction::ScopeMachine,
                ),
            ] {
                let active = self.scope == sc;
                let hov = rc.contains(self.hover.0, self.hover.1);
                draw_round(
                    dc,
                    rc,
                    if active { sel } else if hov { hover } else { surface },
                    if active { accent } else { border },
                    self.dip(10),
                );
                draw_txt(dc, f_sub, if active { accent } else { text }, title, Rect::new(rc.left + self.dip(14), rc.top + self.dip(14), rc.width() - self.dip(24), self.dip(22)), DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS);
                draw_txt(dc, f_mono, muted, desc, Rect::new(rc.left + self.dip(14), rc.top + self.dip(44), rc.width() - self.dip(24), self.dip(20)), DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS);
                self.hits.push(Hit { rc, act });
            }
            y += ch + self.dip(16);

            for (checked, label, act) in [
                (
                    self.autostart,
                    self.t("Запускать фоновый движок rustwind при входе в Windows", "Start rustwind background governor at Windows logon"),
                    BtnAction::ToggleAutoStart,
                ),
                (
                    self.launch_onboarding,
                    self.t("Открыть мастер первого запуска после установки", "Open First-Run Setup Wizard after installation"),
                    BtnAction::ToggleLaunchOnboarding,
                ),
            ] {
                let rrc = Rect::new(pad, y, w - pad * 2, self.dip(36));
                let hov = rrc.contains(self.hover.0, self.hover.1);
                draw_round(dc, rrc, if hov { hover } else { surface }, border, self.dip(8));
                let box_rc = Rect::new(rrc.left + self.dip(12), rrc.top + self.dip(10), self.dip(16), self.dip(16));
                draw_round(dc, box_rc, if checked { accent } else { bg }, if checked { accent } else { border }, self.dip(4));
                if checked {
                    draw_txt(dc, f_mono, ink, "x", box_rc, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
                }
                draw_txt(dc, f_body, text, label, Rect::new(box_rc.right + self.dip(10), rrc.top, rrc.width() - self.dip(44), rrc.height()), DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
                self.hits.push(Hit { rc: rrc, act });
                y += self.dip(44);
            }

            y += self.dip(6);
            let path_rc = Rect::new(pad, y, w - pad * 2, self.dip(34));
            draw_round(dc, path_rc, surface, border, self.dip(8));
            let target_s = format!("{}: {}", self.t("Папка", "Target"), self.scope.target_dir().display());
            draw_txt(dc, f_mono, muted, &target_s, Rect::new(path_rc.left + self.dip(12), path_rc.top, path_rc.width() - self.dip(24), path_rc.height()), DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

            let st_y = h - self.dip(98);
            if !self.status.is_empty() {
                draw_txt(
                    dc,
                    f_body,
                    if self.status_err { coral } else { green },
                    &self.status,
                    Rect::new(pad, st_y, w - pad * 2, self.dip(24)),
                    DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                );
            }

            let btn_y = h - self.dip(64);
            let btn_h = self.dip(44);
            let inst_w = (w - pad * 2 - gap) * 62 / 100;
            let unin_w = (w - pad * 2 - gap) - inst_w;
            let inst_rc = Rect::new(pad, btn_y, inst_w, btn_h);
            let unin_rc = Rect::new(inst_rc.right + gap, btn_y, unin_w, btn_h);
            self.btn(dc, f_sub, inst_rc, self.t("Установить / Обновить RustWin OS", "Install / Update RustWin OS"), accent, accent, accent, text, ink, BtnAction::DoInstall);
            self.btn(dc, f_sub, unin_rc, self.t("Удалить (0-diff)", "Uninstall (0-diff)"), pill, hover, border, coral, coral, BtnAction::DoUninstall);

            let _ = BitBlt(screen_hdc, 0, 0, w, h, dc, 0, 0, SRCCOPY);
            let _ = DeleteObject(f_title);
            let _ = DeleteObject(f_sub);
            let _ = DeleteObject(f_body);
            let _ = DeleteObject(f_mono);
            let _ = SelectObject(dc, old);
            let _ = DeleteObject(bmp);
            let _ = DeleteDC(dc);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn btn(
        &mut self,
        hdc: isize,
        font: isize,
        rc: Rect,
        label: &str,
        bg: u32,
        hov_bg: u32,
        border: u32,
        hov_border: u32,
        fg: u32,
        act: BtnAction,
    ) {
        let h = rc.contains(self.hover.0, self.hover.1);
        draw_round(hdc, rc, if h { hov_bg } else { bg }, if h { hov_border } else { border }, self.dip(9));
        draw_txt(hdc, font, fg, label, rc, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        self.hits.push(Hit { rc, act });
    }

    fn click(&mut self, act: BtnAction) -> ClickEffect {
        match act {
            BtnAction::ToggleLang => self.ru = !self.ru,
            BtnAction::ScopeUser => {
                if self.elevated {
                    self.status = self
                        .t(
                            "Для %LOCALAPPDATA% запустите без прав Администратора (защита от LPE)",
                            "Run unelevated for %LOCALAPPDATA% User install (LPE protection)",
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
                    return ClickEffect::ElevateMachine(self.source_dir.clone());
                } else {
                    self.scope = InstallScope::Machine;
                    self.status.clear();
                }
            }
            BtnAction::ToggleAutoStart => self.autostart = !self.autostart,
            BtnAction::ToggleLaunchOnboarding => self.launch_onboarding = !self.launch_onboarding,
            BtnAction::DoInstall => {
                match run_install(
                    self.scope,
                    self.source_dir.as_deref(),
                    self.autostart,
                    self.launch_onboarding,
                ) {
                    Ok(m) => {
                        self.status = m;
                        self.status_err = false;
                    }
                    Err(e) => {
                        self.status = e;
                        self.status_err = true;
                    }
                }
            }
            BtnAction::DoUninstall => match run_uninstall(self.scope) {
                Ok((m, self_inside)) => {
                    self.status = m;
                    self.status_err = false;
                    if self_inside {
                        return ClickEffect::CloseWindow;
                    }
                }
                Err(e) => {
                    self.status = e;
                    self.status_err = true;
                }
            },
        }
        ClickEffect::None
    }
}

fn handle_click_effect(hwnd: isize, cell: &RefCell<SetupApp>, eff: ClickEffect) {
    match eff {
        ClickEffect::None => {}
        ClickEffect::CloseWindow => unsafe {
            let _ = DestroyWindow(hwnd);
        },
        ClickEffect::ElevateMachine(src_opt) => {
            let launched = if let Ok(exe) = std::env::current_exe() {
                let verb = to_wide_nul("runas");
                let file = to_wide_nul(&exe.to_string_lossy());
                let mut params_s = String::from("--scope machine");
                if let Some(ref src) = src_opt {
                    params_s.push_str(" --source ");
                    params_s.push_str(&rustwin_vram::nt_basis::quote_win32_arg(&src.to_string_lossy()));
                }
                let params = to_wide_nul(&params_s);
                // SAFETY: `RefCell<SetupApp>` is NOT borrowed during modal UAC `ShellExecuteW`.
                unsafe {
                    ShellExecuteW(0, verb.as_ptr(), file.as_ptr(), params.as_ptr(), null(), SW_SHOWNORMAL) > 32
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
                        "Для %ProgramFiles% подтвердите UAC или запустите от Администратора",
                        "Approve UAC prompt or run setup as Administrator for %ProgramFiles%",
                    )
                    .into();
                app.status_err = true;
            }
        }
    }
}

fn fill_solid(hdc: isize, rc: Rect, col: u32) {
    unsafe {
        let br = GetStockObject(DC_BRUSH);
        let _ = SetDCBrushColor(hdc, col);
        let _ = FillRect(hdc, &rc, br);
    }
}

fn draw_round(hdc: isize, rc: Rect, fill: u32, border: u32, r: i32) {
    unsafe {
        let _ = SetDCBrushColor(hdc, fill);
        let _ = SetDCPenColor(hdc, border);
        let _ = RoundRect(hdc, rc.left, rc.top, rc.right, rc.bottom, r, r);
    }
}

fn make_font(face: &str, px: i32, wt: i32) -> isize {
    let w = to_wide_nul(face);
    unsafe { CreateFontW(-px, 0, 0, 0, wt, 0, 0, 0, 1, 0, 0, CLEARTYPE_QUALITY, 0, w.as_ptr()) }
}

fn draw_txt(hdc: isize, font: isize, col: u32, text: &str, mut rc: Rect, flags: u32) {
    if text.is_empty() {
        return;
    }
    let w: Vec<u16> = text.encode_utf16().chain(Some(0)).collect();
    unsafe {
        let old = SelectObject(hdc, font);
        let _ = SetTextColor(hdc, col);
        let _ = DrawTextW(hdc, w.as_ptr(), (w.len() - 1) as i32, &mut rc, flags | DT_NOPREFIX);
        let _ = SelectObject(hdc, old);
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
        WM_MOUSEMOVE => {
            if let Ok(mut app) = cell.try_borrow_mut() {
                app.hover = ((lp & 0xFFFF) as i16 as i32, ((lp >> 16) & 0xFFFF) as i16 as i32);
            }
            unsafe {
                let _ = InvalidateRect(hwnd, null(), 0);
            }
            0
        }
        WM_LBUTTONDOWN => {
            let x = (lp & 0xFFFF) as i16 as i32;
            let y = ((lp >> 16) & 0xFFFF) as i16 as i32;
            let effect = if let Ok(mut app) = cell.try_borrow_mut() {
                app.hits
                    .iter()
                    .rev()
                    .find(|h| h.rc.contains(x, y))
                    .map(|h| h.act)
                    .map(|act| app.click(act))
            } else {
                None
            };
            if let Some(eff) = effect {
                handle_click_effect(hwnd, cell, eff);
                unsafe {
                    let _ = InvalidateRect(hwnd, null(), 0);
                }
            }
            0
        }
        WM_DPICHANGED => {
            if let Ok(mut app) = cell.try_borrow_mut() {
                app.dpi = ((wp & 0xFFFF) as u32).max(96);
            }
            // Borrow dropped before `SetWindowPos`, which synchronously dispatches `WM_SIZE`.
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
                unsafe {
                    let _ = DestroyWindow(hwnd);
                }
            } else if wp == VK_RETURN {
                let eff = if let Ok(mut app) = cell.try_borrow_mut() {
                    Some(app.click(BtnAction::DoInstall))
                } else {
                    None
                };
                if let Some(e) = eff {
                    handle_click_effect(hwnd, cell, e);
                }
                unsafe {
                    let _ = InvalidateRect(hwnd, null(), 0);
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
                app.paint(hdc);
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

fn cli_usage_err(msg: &str) -> ! {
    unsafe {
        let _ = AttachConsole(ATTACH_PARENT_PROCESS);
    }
    eprintln!("rustwin-setup argument error: {msg}");
    std::process::exit(2);
}

fn main() {
    rustwin_vram::crash_guard::install("rustwin-setup");
    let args: Vec<String> = std::env::args().skip(1).collect();
    let elevated = rustwin_vram::nt_basis::is_process_elevated();
    let mut scope_explicit: Option<InstallScope> = None;
    let mut source_dir: Option<PathBuf> = None;
    let mut autostart = false;
    let mut quiet = false;
    let mut do_install = false;
    let mut do_uninstall = false;
    let mut pack_bundle: Option<(PathBuf, PathBuf)> = None;
    let mut lang_override: Option<bool> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--install" => do_install = true,
            "--uninstall" => do_uninstall = true,
            "--pack-bundle" => {
                let (Some(s), Some(o)) = (args.get(i + 1), args.get(i + 2)) else {
                    cli_usage_err("--pack-bundle requires <src_dir> <out_exe>");
                };
                pack_bundle = Some((PathBuf::from(s), PathBuf::from(o)));
                i += 3;
                continue;
            }
            "--quiet" | "/S" => quiet = true,
            "--autostart" => autostart = true,
            "--lang" => {
                let Some(l) = args.get(i + 1) else {
                    cli_usage_err("--lang requires <ru|en>");
                };
                lang_override = Some(l.eq_ignore_ascii_case("ru"));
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

    let scope = scope_explicit.unwrap_or(if elevated {
        InstallScope::Machine
    } else {
        InstallScope::User
    });

    if let Some((src_dir, out_exe)) = pack_bundle {
        unsafe {
            let _ = AttachConsole(ATTACH_PARENT_PROCESS);
        }
        let code = match pack_standalone_bundle(&src_dir, &out_exe) {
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
        let code = match run_install(scope, source_dir.as_deref(), autostart, !quiet) {
            Ok(msg) => {
                if !quiet {
                    println!("{msg}");
                }
                0
            }
            Err(e) => {
                eprintln!("rustwin-setup --install error: {e}");
                1
            }
        };
        std::process::exit(code);
    }
    if do_uninstall {
        unsafe {
            let _ = AttachConsole(ATTACH_PARENT_PROCESS);
        }
        let code = match run_uninstall(scope) {
            Ok((msg, _)) => {
                if !quiet {
                    println!("{msg}");
                }
                0
            }
            Err(e) => {
                eprintln!("rustwin-setup --uninstall error: {e}");
                1
            }
        };
        std::process::exit(code);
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
    let init_w = ((work.width() * 34) / 100).clamp(640, 1180);
    let init_h = ((work.height() * 44) / 100).clamp(470, 840);
    let init_x = work.left + (work.width() - init_w) / 2;
    let init_y = work.top + (work.height() - init_h) / 2;

    let hwnd = unsafe {
        CreateWindowExW(
            0,
            cls_w.as_ptr(),
            title_w.as_ptr(),
            WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_VISIBLE,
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
        let _ = DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, (&raw const dark).cast(), 4);
        let corner = DWMWCP_ROUND;
        let _ = DwmSetWindowAttribute(hwnd, DWMWA_WINDOW_CORNER_PREFERENCE, (&raw const corner).cast(), 4);
        if let Some(ico) = rustwin_vram::window_identity::resolve_os_icon_path() {
            let wico = to_wide_nul(&ico.to_string_lossy());
            let hico = LoadImageW(0, wico.as_ptr(), IMAGE_ICON, 0, 0, LR_LOADFROMFILE | LR_DEFAULTSIZE);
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
    let lid = unsafe { GetUserDefaultUILanguage() } & 0x03FF;
    let default_ru = matches!(lid, 0x19 | 0x22 | 0x23 | 0x3F | 0x40);

    let app = Box::new(RefCell::new(SetupApp {
        dpi,
        w: cr.width(),
        h: cr.height(),
        ru: lang_override.unwrap_or(default_ru),
        scope,
        autostart,
        launch_onboarding: true,
        elevated,
        source_dir,
        status: String::new(),
        status_err: false,
        hover: (-1, -1),
        hits: Vec::with_capacity(16),
    }));

    let app_ptr: *const RefCell<SetupApp> = &*app;
    unsafe {
        let _ = SetWindowLongPtrW(hwnd, GWLP_USERDATA, app_ptr as isize);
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

    #[test]
    fn setup_win64_structs_elevation_and_reparse_guard_work() {
        assert_eq!(size_of::<Rect>(), 16);
        assert_eq!(size_of::<Msg>(), 48);
        assert_eq!(size_of::<PaintStruct>(), 72);
        assert_eq!(size_of::<WndClassExW>(), 80);
        assert_eq!(InstallScope::parse("user"), Ok(InstallScope::User));
        assert_eq!(InstallScope::parse("machine"), Ok(InstallScope::Machine));
        assert!(InstallScope::parse("bogus").is_err());
        // Strict LPE separation: User requires unelevated, Machine requires elevated
        assert!(validate_scope_elevation(InstallScope::User, false).is_ok());
        assert!(validate_scope_elevation(InstallScope::User, true).is_err());
        assert!(validate_scope_elevation(InstallScope::Machine, true).is_ok());
        assert!(validate_scope_elevation(InstallScope::Machine, false).is_err());
        assert!(is_safe_non_reparse_path(Path::new(r"C:\Windows\System32")));
        assert_eq!(size_of::<Guid>(), 16);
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
}
