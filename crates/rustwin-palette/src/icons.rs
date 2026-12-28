//! Async zero-crate, zero-VRAM Win32 row icon loader for `rustwin-palette`.
//!
//! Fetches real native shell icons (`SHGetFileInfoW(SHGFI_LARGEICON)`) for apps/shortcuts/folders
//! and window icons (`WM_GETICON` / `GCLP_HICON` + `CopyIcon` with exe fallback) for open windows
//! on a dedicated STA worker thread (`palette-icons`) so `WM_PAINT` and typing never block.

use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::path::PathBuf;
use std::ptr::null_mut;
use std::sync::{Arc, Mutex, mpsc};

use crate::items::{ItemAction, PaletteItem, to_wide_nul};

pub const WM_APP_ICON_READY: u32 = 0x8012;

const COINIT_APARTMENTTHREADED: u32 = 0x2;
const RPC_E_CHANGED_MODE: i32 = 0x8001_0106u32 as i32;

const SHGFI_ICON: u32 = 0x0000_0100;
const SHGFI_LARGEICON: u32 = 0x0000_0000;
const DI_NORMAL: u32 = 0x0003;

const WM_GETICON: u32 = 0x007F;
const ICON_BIG: usize = 1;
const ICON_SMALL2: usize = 2;
const SMTO_BLOCK: u32 = 0x0001;
const SMTO_ABORTIFHUNG: u32 = 0x0002;
const GCLP_HICON: i32 = -14;
const GCLP_HICONSM: i32 = -34;
const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

#[repr(C)]
struct ShFileInfoW {
    h_icon: isize,
    i_icon: i32,
    dw_attributes: u32,
    sz_display_name: [u16; 260],
    sz_type_name: [u16; 80],
}

#[link(name = "ole32")]
unsafe extern "system" {
    fn CoInitializeEx(pv_reserved: *mut c_void, dw_co_init: u32) -> i32;
    fn CoUninitialize();
}

#[link(name = "shell32")]
unsafe extern "system" {
    fn SHGetFileInfoW(
        psz_path: *const u16,
        dw_file_attributes: u32,
        psfi: *mut ShFileInfoW,
        cb_file_info: u32,
        u_flags: u32,
    ) -> usize;
}

#[link(name = "user32")]
unsafe extern "system" {
    fn DrawIconEx(
        hdc: isize,
        x_left: i32,
        y_top: i32,
        h_icon: isize,
        cx_width: i32,
        cy_width: i32,
        istep: u32,
        hbr_flicker_free: isize,
        di_flags: u32,
    ) -> i32;
    fn DestroyIcon(h_icon: isize) -> i32;
    fn CopyIcon(h_icon: isize) -> isize;
    fn SendMessageTimeoutW(
        hwnd: isize,
        msg: u32,
        wparam: usize,
        lparam: isize,
        fu_flags: u32,
        u_timeout: u32,
        lpdw_result: *mut usize,
    ) -> isize;
    fn GetClassLongPtrW(hwnd: isize, n_index: i32) -> isize;
    fn GetWindowThreadProcessId(hwnd: isize, pid: *mut u32) -> u32;
    fn PostMessageW(hwnd: isize, msg: u32, wparam: usize, lparam: isize) -> i32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> isize;
    fn QueryFullProcessImageNameW(hproc: isize, flags: u32, name: *mut u16, size: *mut u32) -> i32;
    fn CloseHandle(h: isize) -> i32;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IconRequest {
    Path { key: String, path: PathBuf },
    Window { key: String, hwnd: isize },
}

impl IconRequest {
    pub fn key(&self) -> &str {
        match self {
            Self::Path { key, .. } | Self::Window { key, .. } => key,
        }
    }
}

/// Maps a `PaletteItem`'s action to its cache key & icon source (`None` = use text badge pill).
pub fn icon_request_of_action(action: &ItemAction) -> Option<IconRequest> {
    match action {
        ItemAction::ShellOpen(p)
        | ItemAction::ShellOpenElevated(p)
        | ItemAction::OpenFolder(p)
        | ItemAction::JumpFileDialog { dir: p, .. } => {
            let key = p.to_string_lossy().to_ascii_lowercase();
            (!key.is_empty()).then(|| IconRequest::Path { key, path: p.clone() })
        }
        ItemAction::FocusWindow(h) if *h != 0 => Some(IconRequest::Window {
            key: format!("hwnd:{h}"),
            hwnd: *h,
        }),
        _ => None,
    }
}

fn load_path_icon(path: &std::path::Path) -> isize {
    let w = to_wide_nul(&path.to_string_lossy());
    let mut sfi: ShFileInfoW = unsafe { zeroed() };
    let ok = unsafe {
        SHGetFileInfoW(
            w.as_ptr(),
            0,
            &mut sfi,
            size_of::<ShFileInfoW>() as u32,
            SHGFI_ICON | SHGFI_LARGEICON,
        )
    };
    if ok != 0 { sfi.h_icon } else { 0 }
}

fn load_window_icon(hwnd: isize) -> isize {
    unsafe {
        let ask = |kind: usize| -> isize {
            let mut out = 0usize;
            let ok = SendMessageTimeoutW(
                hwnd,
                WM_GETICON,
                kind,
                0,
                SMTO_ABORTIFHUNG | SMTO_BLOCK,
                60,
                &mut out,
            );
            if ok != 0 { out as isize } else { 0 }
        };
        let raw = [
            ask(ICON_BIG),
            ask(ICON_SMALL2),
            GetClassLongPtrW(hwnd, GCLP_HICON),
            GetClassLongPtrW(hwnd, GCLP_HICONSM),
        ]
        .into_iter()
        .find(|&h| h != 0);
        if let Some(foreign) = raw {
            // CopyIcon so we own the returned HICON and NEVER destroy a foreign window's icon!
            let owned = CopyIcon(foreign);
            if owned != 0 {
                return owned;
            }
        }
        // Fallback: process executable path -> shell icon
        let mut pid = 0u32;
        let _ = GetWindowThreadProcessId(hwnd, &mut pid);
        if pid <= 4 {
            return 0;
        }
        let hproc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if hproc == 0 {
            return 0;
        }
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(hproc, 0, buf.as_mut_ptr(), &mut len) != 0;
        let _ = CloseHandle(hproc);
        if !ok || len == 0 {
            return 0;
        }
        let exe = PathBuf::from(String::from_utf16_lossy(&buf[..len as usize]));
        load_path_icon(&exe)
    }
}

pub struct PaletteIconStore {
    icons: HashMap<String, isize>,
    requested: HashSet<String>,
    ready: Arc<Mutex<Vec<(String, isize)>>>,
    tx: Option<mpsc::Sender<(isize, IconRequest)>>,
}

impl PaletteIconStore {
    pub fn new() -> Self {
        let (tx, rx) = mpsc::channel::<(isize, IconRequest)>();
        let ready: Arc<Mutex<Vec<(String, isize)>>> = Arc::new(Mutex::new(Vec::with_capacity(16)));
        let worker_ready = Arc::clone(&ready);
        let _ = std::thread::Builder::new()
            .name("palette-icons".into())
            .spawn(move || {
                let hr = unsafe { CoInitializeEx(null_mut(), COINIT_APARTMENTTHREADED) };
                let com_owned = hr >= 0 && hr != RPC_E_CHANGED_MODE;
                while let Ok((target_hwnd, req)) = rx.recv() {
                    let (key, hicon) = match req {
                        IconRequest::Path { key, path } => (key, load_path_icon(&path)),
                        IconRequest::Window { key, hwnd } => (key, load_window_icon(hwnd)),
                    };
                    if hicon == 0 {
                        continue;
                    }
                    // Queue safely into Arc<Mutex<Vec>> instead of smuggling raw pointers via lparam!
                    if let Ok(mut q) = worker_ready.lock() {
                        q.push((key, hicon));
                    } else {
                        unsafe {
                            let _ = DestroyIcon(hicon);
                        }
                        continue;
                    }
                    let _ = unsafe { PostMessageW(target_hwnd, WM_APP_ICON_READY, 0, 0) };
                }
                if com_owned {
                    unsafe { CoUninitialize() };
                }
            });
        Self {
            icons: HashMap::with_capacity(64),
            requested: HashSet::with_capacity(64),
            ready,
            tx: Some(tx),
        }
    }

    /// Requests icons only for the currently visible rows (never called from `WM_PAINT`).
    pub fn request_visible(&mut self, hwnd: isize, items: &[PaletteItem]) {
        if hwnd == 0 {
            return;
        }
        let Some(ref tx) = self.tx else {
            return;
        };
        for item in items {
            let Some(req) = icon_request_of_action(&item.action) else {
                continue;
            };
            let key = req.key().to_string();
            if self.icons.contains_key(&key) || !self.requested.insert(key) {
                continue;
            }
            let _ = tx.send((hwnd, req));
        }
    }

    /// Drains all completed icon handles queued by the worker thread (ignores untrusted `lparam`).
    pub fn accept_ready(&mut self) -> bool {
        let batch = match self.ready.lock() {
            Ok(mut q) => std::mem::take(&mut *q),
            Err(_) => return false,
        };
        if batch.is_empty() {
            return false;
        }
        let mut changed = false;
        for (key, hicon) in batch {
            if hicon == 0 {
                continue;
            }
            if let Some(old) = self.icons.insert(key, hicon)
                && old != 0
            {
                unsafe {
                    let _ = DestroyIcon(old);
                }
            }
            changed = true;
        }
        changed
    }

    /// Draws the cached native icon for `action` centered in `(cx, cy)` at `size × size` px.
    pub fn draw(&self, hdc: isize, action: &ItemAction, x: i32, y: i32, size: i32) -> bool {
        let Some(req) = icon_request_of_action(action) else {
            return false;
        };
        let Some(&h) = self.icons.get(req.key()) else {
            return false;
        };
        if h == 0 {
            return false;
        }
        unsafe { DrawIconEx(hdc, x, y, h, size, size, 0, 0, DI_NORMAL) != 0 }
    }

    pub fn shutdown(&mut self) {
        self.tx = None;
        if let Ok(mut q) = self.ready.lock() {
            for (_, h) in q.drain(..) {
                if h != 0 {
                    unsafe {
                        let _ = DestroyIcon(h);
                    }
                }
            }
        }
        for (_, h) in self.icons.drain() {
            if h != 0 {
                unsafe {
                    let _ = DestroyIcon(h);
                }
            }
        }
        self.requested.clear();
    }
}

impl Drop for PaletteIconStore {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shfileinfo_abi_is_696_bytes() {
        assert_eq!(size_of::<ShFileInfoW>(), 696);
    }

    #[test]
    fn icon_key_of_action_maps_files_and_windows() {
        let p = PathBuf::from(r"C:\Games\Steam\steam.exe");
        assert_eq!(
            icon_request_of_action(&ItemAction::ShellOpen(p.clone())),
            Some(IconRequest::Path { key: r"c:\games\steam\steam.exe".into(), path: p.clone() })
        );
        assert_eq!(
            icon_request_of_action(&ItemAction::FocusWindow(0x1234)),
            Some(IconRequest::Window { key: "hwnd:4660".into(), hwnd: 0x1234 })
        );
        assert_eq!(icon_request_of_action(&ItemAction::LockWorkstation), None);
        assert_eq!(icon_request_of_action(&ItemAction::CopyText("42".into())), None);
    }

    #[test]
    fn explorer_exe_has_an_icon() {
        let hr = unsafe { CoInitializeEx(null_mut(), COINIT_APARTMENTTHREADED) };
        let com_owned = hr >= 0 && hr != RPC_E_CHANGED_MODE;
        let h = load_path_icon(std::path::Path::new(r"C:\Windows\explorer.exe"));
        assert_ne!(h, 0, "C:\\Windows\\explorer.exe must resolve to a native HICON");
        unsafe {
            let _ = DestroyIcon(h);
            if com_owned {
                CoUninitialize();
            }
        }
    }
}
