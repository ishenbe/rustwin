//! Pure-Win32 COM Window Identity & Brand Icon Stamper for RustWin OS.
//!
//! Solves Chromium `--app` taskbar/dock grouping collisions (e.g. Brave Browser vs RustWin OS
//! Control Center) at the OS shell layer:
//! - Stamps `PKEY_AppUserModel_ID = "Ishenbe._crx_rustwin_os"` via `SHGetPropertyStoreForWindow`
//!   so both Windows Explorer Taskbar and the Stage-B `rustyfiles` dock classify RustWin OS as an
//!   independent app (`is_web_app()` returns true, never colliding with `brave.exe`).
//! - Sets `RelaunchCommand`, `RelaunchDisplayNameResource`, and `RelaunchIconResource` pointing
//!   to `rustwin-os.ico`.
//! - Applies `WM_SETICON` (`ICON_BIG` & `ICON_SMALL`) using cached `HICON` handles (zero GDI leaks).

use std::collections::HashMap;
use std::ffi::{OsStr, c_void};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use std::sync::OnceLock;
use std::time::Instant;

pub const RUSTWIN_OS_AUMID: &str = "Ishenbe._crx_rustwin_os";
pub const RUSTWIN_OS_DISPLAY_NAME: &str = "RustWin OS";

const COINIT_APARTMENTTHREADED: u32 = 0x2;
const VT_LPWSTR: u16 = 31;
const IMAGE_ICON: u32 = 1;
const LR_LOADFROMFILE: u32 = 0x0010;
const WM_SETICON: u32 = 0x0080;
const ICON_SMALL: usize = 0;
const ICON_BIG: usize = 1;
const SMTO_ABORTIFHUNG: u32 = 0x0002;
const SW_RESTORE: i32 = 9;

#[repr(C)]
#[derive(Clone, Copy)]
struct Guid {
    d1: u32,
    d2: u16,
    d3: u16,
    d4: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct PropertyKey {
    fmtid: Guid,
    pid: u32,
}

/// 64-bit Win32 `PROPVARIANT` layout (`24` bytes) for `[in]` `VT_LPWSTR` calls.
#[repr(C)]
struct PropVariantLpwstr {
    vt: u16,
    reserved1: u16,
    reserved2: u16,
    reserved3: u16,
    pwsz_val: *const u16,
    _pad: u64,
}

#[repr(C)]
struct IPropertyStoreVtbl {
    query_interface: usize,
    add_ref: usize,
    release: unsafe extern "system" fn(*mut IPropertyStore) -> u32,
    get_count: usize,
    get_at: usize,
    get_value: usize,
    set_value: unsafe extern "system" fn(
        *mut IPropertyStore,
        *const PropertyKey,
        *const PropVariantLpwstr,
    ) -> i32,
    commit: unsafe extern "system" fn(*mut IPropertyStore) -> i32,
}

#[repr(C)]
struct IPropertyStore {
    vtbl: *const IPropertyStoreVtbl,
}

const IID_IPROPERTYSTORE: Guid = Guid {
    d1: 0x886d_8eeb,
    d2: 0x8cf2,
    d3: 0x4446,
    d4: [0x8d, 0x02, 0xcd, 0xba, 0x1d, 0xbd, 0xcf, 0x99],
};

const FMTID_APPUSERMODEL: Guid = Guid {
    d1: 0x9f4c_2855,
    d2: 0x9f79,
    d3: 0x4b39,
    d4: [0xa8, 0xd0, 0xe1, 0xd4, 0x2d, 0xe1, 0xd5, 0xf3],
};

const PKEY_APPUSERMODEL_RELAUNCH_COMMAND: PropertyKey = PropertyKey {
    fmtid: FMTID_APPUSERMODEL,
    pid: 2,
};
const PKEY_APPUSERMODEL_RELAUNCH_ICON: PropertyKey = PropertyKey {
    fmtid: FMTID_APPUSERMODEL,
    pid: 3,
};
const PKEY_APPUSERMODEL_RELAUNCH_DISPLAY_NAME: PropertyKey = PropertyKey {
    fmtid: FMTID_APPUSERMODEL,
    pid: 4,
};
const PKEY_APPUSERMODEL_ID: PropertyKey = PropertyKey {
    fmtid: FMTID_APPUSERMODEL,
    pid: 5,
};

#[link(name = "ole32")]
unsafe extern "system" {
    fn CoInitializeEx(pvReserved: *mut c_void, dwCoInit: u32) -> i32;
    fn CoUninitialize();
}

struct ComStaGuard(bool);
impl ComStaGuard {
    fn enter() -> Self {
        let hr = unsafe { CoInitializeEx(null_mut(), COINIT_APARTMENTTHREADED) };
        // S_OK (0) or S_FALSE (1) increments the thread COM init count and requires CoUninitialize.
        Self(hr == 0 || hr == 1)
    }
}
impl Drop for ComStaGuard {
    fn drop(&mut self) {
        if self.0 {
            unsafe { CoUninitialize() };
        }
    }
}

#[link(name = "shell32")]
unsafe extern "system" {
    fn SHGetPropertyStoreForWindow(
        hwnd: isize,
        riid: *const Guid,
        ppv: *mut *mut IPropertyStore,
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
    fn GetWindowTextLengthW(hWnd: isize) -> i32;
    fn GetWindowTextW(hWnd: isize, lpString: *mut u16, nMaxCount: i32) -> i32;
    fn GetClassNameW(hWnd: isize, lpClassName: *mut u16, nMaxCount: i32) -> i32;
    fn LoadImageW(
        hInst: isize,
        name: *const u16,
        imgType: u32,
        cx: i32,
        cy: i32,
        fuLoad: u32,
    ) -> isize;
    fn SendMessageTimeoutW(
        hWnd: isize,
        msg: u32,
        wParam: usize,
        lParam: isize,
        fuFlags: u32,
        uTimeout: u32,
        lpdwResult: *mut usize,
    ) -> isize;
    fn ShowWindow(hWnd: isize, nCmdShow: i32) -> i32;
    fn SetForegroundWindow(hWnd: isize) -> i32;
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

/// Resolves the live `rustwin-os.ico` path across installed and development directories.
pub fn resolve_os_icon_path() -> Option<PathBuf> {
    let data = crate::paths::data_dir();
    let candidates = [
        data.join("rustwin-os.ico"),
        data.join(r"themes\cosmic-carbon\rustwin-os.ico"),
        crate::paths::install_dir().join(r"themes\cosmic-carbon\rustwin-os.ico"),
    ];
    candidates.into_iter().find(|p| p.is_file())
}

/// Resolves the live `rustwin-os-icon.png` path for branding.
pub fn resolve_os_png_path() -> Option<PathBuf> {
    let data = crate::paths::data_dir();
    let candidates = [
        data.join(r"themes\cosmic-carbon\rustwin-os-icon.png"),
        crate::paths::install_dir().join(r"themes\cosmic-carbon\rustwin-os-icon.png"),
    ];
    candidates.into_iter().find(|p| p.is_file())
}

/// Returns `true` ONLY for dedicated RustWin OS app windows (never regular browser tabs).
pub fn is_rustwin_hud_title(title: &str) -> bool {
    let t = title.trim();
    if !(t.starts_with("RustWin OS") || t.starts_with("RustWin Live Desktop Studio")) {
        return false;
    }
    let lower = t.to_ascii_lowercase();
    !(lower.ends_with(" - brave")
        || lower.ends_with(" - google chrome")
        || lower.ends_with(" - microsoft edge")
        || lower.ends_with(" - mozilla firefox"))
}

fn cached_icons() -> (isize, isize) {
    static ICONS: OnceLock<(isize, isize)> = OnceLock::new();
    *ICONS.get_or_init(|| {
        let Some(path) = resolve_os_icon_path() else {
            return (0, 0);
        };
        let wide = to_wide_nul(&path.to_string_lossy());
        // SAFETY: Valid NUL-terminated path, process-lifetime cached HICONs (loaded once, never leaked).
        unsafe {
            let big = LoadImageW(0, wide.as_ptr(), IMAGE_ICON, 64, 64, LR_LOADFROMFILE);
            let small = LoadImageW(0, wide.as_ptr(), IMAGE_ICON, 16, 16, LR_LOADFROMFILE);
            (big, small)
        }
    })
}

fn read_window_title(hwnd: isize) -> String {
    unsafe {
        let len = GetWindowTextLengthW(hwnd);
        if len <= 0 || len > 512 {
            return String::new();
        }
        let mut buf = vec![0u16; len as usize + 1];
        let got = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
        if got <= 0 {
            return String::new();
        }
        String::from_utf16_lossy(&buf[..got as usize])
    }
}

fn is_chromium_app_class(hwnd: isize) -> bool {
    unsafe {
        let mut buf = [0u16; 64];
        let got = GetClassNameW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
        if got <= 0 {
            return false;
        }
        String::from_utf16_lossy(&buf[..got as usize]) == "Chrome_WidgetWin_1"
    }
}

unsafe extern "system" fn collect_hud_cb(hwnd: isize, lparam: isize) -> i32 {
    unsafe {
        if IsWindowVisible(hwnd) == 0 || !is_chromium_app_class(hwnd) {
            return 1;
        }
        let title = read_window_title(hwnd);
        if is_rustwin_hud_title(&title) {
            let out = &mut *(lparam as *mut Vec<isize>);
            out.push(hwnd);
        }
        1
    }
}

pub fn find_rustwin_hud_windows() -> Vec<isize> {
    let mut hwnds: Vec<isize> = Vec::new();
    unsafe {
        let _ = EnumWindows(collect_hud_cb, (&raw mut hwnds) as isize);
    }
    hwnds
}

/// Focuses an existing visible RustWin Control Center window if present (excluding Live Desktop Studio).
pub fn focus_existing_hud_window() -> bool {
    let hwnds = find_rustwin_hud_windows();
    let Some(&hwnd) = hwnds.iter().find(|&&h| {
        let t = read_window_title(h);
        !t.contains("Desktop Studio") && !t.contains("Живой рабочий стол")
    }) else {
        return false;
    };
    unsafe {
        if IsIconic(hwnd) != 0 {
            let _ = ShowWindow(hwnd, SW_RESTORE);
        }
        let _ = SetForegroundWindow(hwnd);
    }
    true
}

fn set_store_str(store: *mut IPropertyStore, key: &PropertyKey, value: &str) -> bool {
    let wide = to_wide_nul(value);
    let pv = PropVariantLpwstr {
        vt: VT_LPWSTR,
        reserved1: 0,
        reserved2: 0,
        reserved3: 0,
        pwsz_val: wide.as_ptr(),
        _pad: 0,
    };
    // SAFETY: `store` is a valid non-null COM `IPropertyStore`; `pv` is an `[in]` REFPROPVARIANT
    // valid for the duration of `SetValue` (COM copies the string and never frees caller `[in]` memory).
    unsafe { ((*(*store).vtbl).set_value)(store, key, &pv) >= 0 }
}

/// Stamps one HWND with RustWin OS Shell AppUserModelID + Relaunch metadata + custom Ishenbe icon.
pub fn stamp_window_identity(hwnd: isize, relaunch_exe: &Path) -> bool {
    let mut ok = false;
    let _com = ComStaGuard::enter();
    // SAFETY: Balanced COM STA guard + `SHGetPropertyStoreForWindow` + `SendMessageTimeoutW`.
    unsafe {
        let mut store: *mut IPropertyStore = null_mut();
        if SHGetPropertyStoreForWindow(hwnd, &IID_IPROPERTYSTORE, &mut store) >= 0
            && !store.is_null()
        {
            let cmd = format!("\"{}\" taskmgr", relaunch_exe.display());
            let id_ok = set_store_str(store, &PKEY_APPUSERMODEL_ID, RUSTWIN_OS_AUMID);
            let _ = set_store_str(store, &PKEY_APPUSERMODEL_RELAUNCH_COMMAND, &cmd);
            let _ = set_store_str(
                store,
                &PKEY_APPUSERMODEL_RELAUNCH_DISPLAY_NAME,
                RUSTWIN_OS_DISPLAY_NAME,
            );
            if let Some(ico) = resolve_os_icon_path() {
                let ico_res = format!("{},0", ico.display());
                let _ = set_store_str(store, &PKEY_APPUSERMODEL_RELAUNCH_ICON, &ico_res);
            }
            let committed = ((*(*store).vtbl).commit)(store) >= 0;
            let _ = ((*(*store).vtbl).release)(store);
            ok = id_ok && committed;
        }

        let (big, small) = cached_icons();
        let mut res = 0usize;
        if big != 0 {
            let _ = SendMessageTimeoutW(
                hwnd,
                WM_SETICON,
                ICON_BIG,
                big,
                SMTO_ABORTIFHUNG,
                200,
                &mut res,
            );
        }
        if small != 0 {
            let _ = SendMessageTimeoutW(
                hwnd,
                WM_SETICON,
                ICON_SMALL,
                small,
                SMTO_ABORTIFHUNG,
                200,
                &mut res,
            );
        }
    }
    ok
}

/// Stamps all visible RustWin OS HUD windows, re-verifying each window once after 2s in case
/// Chromium updates its own shell properties immediately after window creation.
pub fn stamp_all_rustwin_hud_windows(
    tracker: &mut HashMap<isize, (u8, Instant)>,
    relaunch_exe: &Path,
) -> usize {
    tracker.retain(|&h, _| unsafe { IsWindow(h) != 0 });
    let now = Instant::now();
    let mut stamped_now = 0usize;
    for hwnd in find_rustwin_hud_windows() {
        let should_stamp = match tracker.get(&hwnd) {
            None => true,
            Some((count, last)) if *count < 2 && now.duration_since(*last).as_secs() >= 2 => true,
            Some((_, last)) if now.duration_since(*last).as_secs() >= 20 => true,
            _ => false,
        };
        if should_stamp {
            if stamp_window_identity(hwnd, relaunch_exe) {
                stamped_now += 1;
            }
            let entry = tracker.entry(hwnd).or_insert((0, now));
            entry.0 = entry.0.saturating_add(1);
            entry.1 = now;
        }
    }
    stamped_now
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::size_of;

    #[test]
    fn win64_com_structs_match_exact_abi_sizes() {
        assert_eq!(size_of::<Guid>(), 16);
        assert_eq!(size_of::<PropertyKey>(), 20);
        assert_eq!(size_of::<PropVariantLpwstr>(), 24);
    }

    #[test]
    fn hud_title_filter_matches_app_windows_and_excludes_browser_tabs() {
        assert!(is_rustwin_hud_title("RustWin OS — Центр управления"));
        assert!(is_rustwin_hud_title("RustWin Live Desktop Studio — Cosmic Carbon + Solar Neon"));
        assert!(!is_rustwin_hud_title("RustWin OS — Центр управления - Brave"));
        assert!(!is_rustwin_hud_title("RustWin OS — Google Chrome - Google Chrome"));
        assert!(!is_rustwin_hud_title("New Tab - Brave"));
        assert!(!is_rustwin_hud_title(""));
    }

    #[test]
    fn aumid_carries_crx_marker_to_prevent_brave_dock_collision() {
        assert!(RUSTWIN_OS_AUMID.to_ascii_lowercase().contains("._crx_"));
    }
}
