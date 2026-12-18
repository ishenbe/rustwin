//! Zero-crate Win32 DPI-aware process & brand icon cache for `rustwin-hub`.
//!
//! - Uses `SHGetFileInfoW` (`SHGFI_LARGEICON` when drawn >20 px, `SHGFI_SMALLICON` otherwise)
//!   so icons stay crisp at 175%–225% DPI instead of upscaling blurry 16 px bitmaps.
//! - Never permanently caches failed lookups: misses retry after `RETRY_AFTER` (10 s).
//! - Falls back to `SHGFI_USEFILEATTRIBUTES` (`FILE_ATTRIBUTE_NORMAL`) when `exe_path` is empty
//!   for protected/ACL-restricted processes so rows get a clean Windows executable icon instead
//!   of a grey dot.
//! - Guarantees `DestroyIcon` cleanup on `Drop`.

use std::collections::HashMap;
use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::ptr::null_mut;
use std::time::{Duration, Instant};

use crate::data::to_wide_nul;

const COINIT_APARTMENTTHREADED: u32 = 0x2;
const RPC_E_CHANGED_MODE: i32 = 0x8001_0106u32 as i32;

const SHGFI_ICON: u32 = 0x0000_0100;
const SHGFI_LARGEICON: u32 = 0x0000_0000;
const SHGFI_SMALLICON: u32 = 0x0000_0001;
const SHGFI_USEFILEATTRIBUTES: u32 = 0x0000_0010;
const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;
const DI_NORMAL: u32 = 0x0003;
const IMAGE_ICON: u32 = 1;
const LR_LOADFROMFILE: u32 = 0x0010;
const MAX_CACHED_ICONS: usize = 320;
const NEGATIVE_RETRY_TTL: Duration = Duration::from_secs(10);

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
    fn LoadImageW(
        hinst: isize,
        name: *const u16,
        img_type: u32,
        cx: i32,
        cy: i32,
        flags: u32,
    ) -> isize;
}

/// Safe STA COM initializer for the Hub UI thread (`SHGetFileInfoW` requires COM initialized).
/// Properly ignores `RPC_E_CHANGED_MODE` and only calls `CoUninitialize` if this guard owns init.
pub struct ComStaGuard {
    owned: bool,
}

impl ComStaGuard {
    pub fn init() -> Self {
        let hr = unsafe { CoInitializeEx(null_mut(), COINIT_APARTMENTTHREADED) };
        Self { owned: hr >= 0 && hr != RPC_E_CHANGED_MODE }
    }
}

impl Drop for ComStaGuard {
    fn drop(&mut self) {
        if self.owned {
            unsafe { CoUninitialize() };
        }
    }
}

pub(crate) fn should_retry_cached_icon(hicon: isize, age: Duration) -> bool {
    hicon == 0 && age >= NEGATIVE_RETRY_TTL
}

#[derive(Default)]
pub struct IconCache {
    by_key: HashMap<(String, bool), (isize, Instant)>,
    brand_icon: isize,
    brand_px: i32,
    brand_attempted: bool,
}

impl IconCache {
    /// Returns cached `HICON` (or `0` if unavailable) for a process executable path at DPI-aware size.
    pub fn get_for_exe(&mut self, exe_path: &str, size: i32) -> isize {
        if exe_path.is_empty() {
            return 0;
        }
        let want_large = size > 20;
        let key = (exe_path.to_ascii_lowercase(), want_large);
        if let Some(&(h, at)) = self.by_key.get(&key)
            && !should_retry_cached_icon(h, at.elapsed())
        {
            return h;
        }
        if self.by_key.len() >= MAX_CACHED_ICONS {
            self.clear_process_icons();
        }
        let w = to_wide_nul(exe_path);
        let mut sfi: ShFileInfoW = unsafe { zeroed() };
        let size_flag = if want_large { SHGFI_LARGEICON } else { SHGFI_SMALLICON };
        let ok = unsafe {
            SHGetFileInfoW(
                w.as_ptr(),
                0,
                &mut sfi,
                size_of::<ShFileInfoW>() as u32,
                SHGFI_ICON | size_flag,
            )
        };
        let h = if ok != 0 { sfi.h_icon } else { 0 };
        if let Some((old, _)) = self.by_key.insert(key, (h, Instant::now()))
            && old != 0
            && old != h
        {
            unsafe {
                let _ = DestroyIcon(old);
            }
        }
        h
    }

    /// Fallback shell file-type icon (`SHGFI_USEFILEATTRIBUTES`) when `exe_path` is empty
    /// (e.g. protected/system processes where `OpenProcess` is denied).
    fn get_fallback_image_icon(&mut self, image_name: &str, size: i32) -> isize {
        let want_large = size > 20;
        let trimmed = image_name.trim();
        // Kernel/system names without an extension ("System", "Registry") must probe ".exe", not blank doc icon.
        let probe = if trimmed.is_empty() || !trimmed.contains('.') {
            "app.exe"
        } else {
            trimmed
        };
        let key = (format!("fallback:{}", probe.to_ascii_lowercase()), want_large);
        if let Some(&(h, at)) = self.by_key.get(&key)
            && !should_retry_cached_icon(h, at.elapsed())
        {
            return h;
        }
        if self.by_key.len() >= MAX_CACHED_ICONS {
            self.clear_process_icons();
        }
        let w = to_wide_nul(probe);
        let mut sfi: ShFileInfoW = unsafe { zeroed() };
        let size_flag = if want_large { SHGFI_LARGEICON } else { SHGFI_SMALLICON };
        let ok = unsafe {
            SHGetFileInfoW(
                w.as_ptr(),
                FILE_ATTRIBUTE_NORMAL,
                &mut sfi,
                size_of::<ShFileInfoW>() as u32,
                SHGFI_ICON | size_flag | SHGFI_USEFILEATTRIBUTES,
            )
        };
        let h = if ok != 0 { sfi.h_icon } else { 0 };
        if let Some((old, _)) = self.by_key.insert(key, (h, Instant::now()))
            && old != 0
            && old != h
        {
            unsafe {
                let _ = DestroyIcon(old);
            }
        }
        h
    }

    pub fn draw_exe_or_fallback_icon(
        &mut self,
        hdc: isize,
        exe_path: &str,
        image_name: &str,
        x: i32,
        y: i32,
        size: i32,
    ) -> bool {
        let h = if !exe_path.is_empty() {
            let direct = self.get_for_exe(exe_path, size);
            if direct != 0 {
                direct
            } else {
                self.get_fallback_image_icon(image_name, size)
            }
        } else {
            self.get_fallback_image_icon(image_name, size)
        };
        if h == 0 {
            return false;
        }
        unsafe { DrawIconEx(hdc, x, y, h, size, size, 0, 0, DI_NORMAL) != 0 }
    }

    pub fn draw_brand_icon(&mut self, hdc: isize, x: i32, y: i32, size: i32) -> bool {
        let sz = size.max(16);
        if !self.brand_attempted || self.brand_px != sz {
            if self.brand_icon != 0 {
                unsafe {
                    let _ = DestroyIcon(self.brand_icon);
                }
                self.brand_icon = 0;
            }
            self.brand_px = sz;
            self.brand_attempted = true;
            if let Some(ico) = rustwin_vram::window_identity::resolve_os_icon_path() {
                let w = to_wide_nul(&ico.to_string_lossy());
                self.brand_icon =
                    unsafe { LoadImageW(0, w.as_ptr(), IMAGE_ICON, sz, sz, LR_LOADFROMFILE) };
            }
        }
        if self.brand_icon == 0 {
            return false;
        }
        unsafe { DrawIconEx(hdc, x, y, self.brand_icon, sz, sz, 0, 0, DI_NORMAL) != 0 }
    }

    fn clear_process_icons(&mut self) {
        for (_, (h, _)) in self.by_key.drain() {
            if h != 0 {
                unsafe {
                    let _ = DestroyIcon(h);
                }
            }
        }
    }
}

impl Drop for IconCache {
    fn drop(&mut self) {
        self.clear_process_icons();
        if self.brand_icon != 0 {
            unsafe {
                let _ = DestroyIcon(self.brand_icon);
            }
            self.brand_icon = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn should_retry_negative_icon_entries_after_ttl() {
        assert!(!should_retry_cached_icon(0, Duration::from_secs(2)));
        assert!(should_retry_cached_icon(0, Duration::from_secs(10)));
        assert!(should_retry_cached_icon(0, Duration::from_secs(15)));
        assert!(!should_retry_cached_icon(0x1234, Duration::from_secs(999)));
    }
}
