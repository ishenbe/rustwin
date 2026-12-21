//! Zero-crate Win32 DPI-aware process & brand icon cache for `rustwin-hub`.
//!
//! - Live Hub UI runs `SHGetFileInfoW` strictly off the UI thread via a single bounded,
//!   deduplicated background worker (`IconCache::new_async`), posting `WM_APP_ICONS_READY`
//!   in batches so `WM_PAINT` NEVER blocks on shell/disk I/O.
//! - Headless `--test-render` uses `IconCache::default()` (zero background threads, clean
//!   synchronous lookup) so offscreen PNG rendering never hangs.
//! - Uses `SHGFI_LARGEICON` when drawn >20 px, `SHGFI_SMALLICON` otherwise so icons stay crisp
//!   at 175%–225% DPI instead of upscaling blurry 16 px bitmaps.
//! - Never permanently caches failed lookups: misses retry after `NEGATIVE_RETRY_TTL` (10 s).
//! - Falls back to `SHGFI_USEFILEATTRIBUTES` (`FILE_ATTRIBUTE_NORMAL`) when `exe_path` is empty
//!   for protected/ACL-restricted processes so rows get a clean Windows executable icon instead
//!   of a grey dot.
//! - Guarantees `DestroyIcon` cleanup on `Drop` for both cached and un-drained worker handles.

use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::ptr::null_mut;
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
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
const MAX_PENDING_QUEUE: usize = 128;
const ICON_NOTIFY_BATCH: usize = 8;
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
    fn PostMessageW(hwnd: isize, msg: u32, wp: usize, lp: isize) -> i32;
}

/// Safe STA COM initializer for the Hub UI / icon worker threads (`SHGetFileInfoW` requires COM initialized).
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

fn fallback_probe_name(image_name: &str) -> &str {
    let trimmed = image_name.trim();
    // Kernel/system names without an extension ("System", "Registry") must probe ".exe", not blank doc icon.
    if trimmed.is_empty() || !trimmed.contains('.') {
        "app.exe"
    } else {
        trimmed
    }
}

fn sh_get_icon(path: &str, want_large: bool, use_file_attributes: bool) -> isize {
    let w = to_wide_nul(path);
    let mut sfi: ShFileInfoW = unsafe { zeroed() };
    let size_flag = if want_large { SHGFI_LARGEICON } else { SHGFI_SMALLICON };
    let (attrs, flags) = if use_file_attributes {
        (FILE_ATTRIBUTE_NORMAL, SHGFI_ICON | size_flag | SHGFI_USEFILEATTRIBUTES)
    } else {
        (0, SHGFI_ICON | size_flag)
    };
    let ok = unsafe {
        SHGetFileInfoW(
            w.as_ptr(),
            attrs,
            &mut sfi,
            size_of::<ShFileInfoW>() as u32,
            flags,
        )
    };
    if ok != 0 { sfi.h_icon } else { 0 }
}

type IconKey = (String, bool);

struct IconRequest {
    key: IconKey,
    raw_path: String,
    use_file_attributes: bool,
    fallback_probe: Option<String>,
}

#[derive(Default)]
struct IconWorkerState {
    queue: VecDeque<IconRequest>,
    in_flight: HashSet<IconKey>,
    ready: Vec<(IconKey, isize)>,
    stop: bool,
}

impl IconWorkerState {
    fn try_enqueue(&mut self, req: IconRequest) -> bool {
        if self.stop
            || self.queue.len() >= MAX_PENDING_QUEUE
            || !self.in_flight.insert(req.key.clone())
        {
            return false;
        }
        self.queue.push_back(req);
        true
    }

    fn drain_ready(&mut self) -> Vec<(IconKey, isize)> {
        let items = std::mem::take(&mut self.ready);
        for (key, _) in &items {
            self.in_flight.remove(key);
        }
        items
    }
}

struct AsyncIconWorker {
    state: Arc<(Mutex<IconWorkerState>, Condvar)>,
    handle: Option<JoinHandle<()>>,
}

impl AsyncIconWorker {
    fn spawn(hwnd: isize, ready_msg: u32) -> Self {
        let state = Arc::new((Mutex::new(IconWorkerState::default()), Condvar::new()));
        let bg = Arc::clone(&state);
        let handle = std::thread::Builder::new()
            .name("rustwin-hub-icons".into())
            .spawn(move || {
                let _com = ComStaGuard::init();
                loop {
                    let mut batch: Vec<IconRequest> = Vec::with_capacity(ICON_NOTIFY_BATCH);
                    {
                        let Ok(mut g) = bg.0.lock() else {
                            break;
                        };
                        while !g.stop && g.queue.is_empty() {
                            g = match bg.1.wait(g) {
                                Ok(guard) => guard,
                                Err(_) => return,
                            };
                        }
                        if g.stop {
                            break;
                        }
                        for _ in 0..ICON_NOTIFY_BATCH {
                            if let Some(req) = g.queue.pop_front() {
                                batch.push(req);
                            } else {
                                break;
                            }
                        }
                    }

                    let mut resolved: Vec<(IconKey, isize)> = Vec::with_capacity(batch.len());
                    for req in batch {
                        let mut h = sh_get_icon(&req.raw_path, req.key.1, req.use_file_attributes);
                        if h == 0
                            && let Some(ref probe) = req.fallback_probe
                        {
                            h = sh_get_icon(probe, req.key.1, true);
                        }
                        resolved.push((req.key, h));
                    }

                    if !resolved.is_empty() {
                        let mut stopped = false;
                        if let Ok(mut g) = bg.0.lock() {
                            if g.stop {
                                stopped = true;
                            } else {
                                g.ready.append(&mut resolved);
                            }
                        } else {
                            stopped = true;
                        }
                        if stopped {
                            for (_, h) in resolved {
                                if h != 0 {
                                    unsafe {
                                        let _ = DestroyIcon(h);
                                    }
                                }
                            }
                            break;
                        }
                        if hwnd != 0 && ready_msg != 0 {
                            unsafe {
                                let _ = PostMessageW(hwnd, ready_msg, 0, 0);
                            }
                        }
                    }
                }
            })
            .ok();
        Self { state, handle }
    }

    fn enqueue(&self, req: IconRequest) {
        if let Ok(mut g) = self.state.0.lock()
            && g.try_enqueue(req)
        {
            self.state.1.notify_one();
        }
    }

    fn drain_ready(&self) -> Vec<(IconKey, isize)> {
        self.state
            .0
            .lock()
            .map_or_else(|_| Vec::new(), |mut g| g.drain_ready())
    }

    fn signal_stop(&self) {
        if let Ok(mut g) = self.state.0.lock() {
            g.stop = true;
            g.queue.clear();
            self.state.1.notify_all();
        }
    }
}

impl Drop for AsyncIconWorker {
    fn drop(&mut self) {
        self.signal_stop();
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        if let Ok(mut g) = self.state.0.lock() {
            for (_, hicon) in g.ready.drain(..) {
                if hicon != 0 {
                    unsafe {
                        let _ = DestroyIcon(hicon);
                    }
                }
            }
            g.in_flight.clear();
        }
    }
}

#[derive(Default)]
pub struct IconCache {
    by_key: HashMap<IconKey, (isize, Instant)>,
    brand_icon: isize,
    brand_px: i32,
    brand_attempted: bool,
    worker: Option<AsyncIconWorker>,
}

impl IconCache {
    /// Creates an async icon cache for the live Hub window so `WM_PAINT` never runs synchronous
    /// `SHGetFileInfoW`. When `hwnd == 0` (e.g. headless `--test-render`), stays inert/synchronous.
    pub fn new_async(hwnd: isize, ready_msg: u32) -> Self {
        if hwnd == 0 {
            return Self::default();
        }
        Self {
            by_key: HashMap::new(),
            brand_icon: 0,
            brand_px: 0,
            brand_attempted: false,
            worker: Some(AsyncIconWorker::spawn(hwnd, ready_msg)),
        }
    }

    /// Signals the background icon worker to stop (call from `WM_DESTROY` for instant clean exit).
    pub fn signal_stop(&self) {
        if let Some(ref w) = self.worker {
            w.signal_stop();
        }
    }

    /// Drains all icons resolved off-thread into the UI cache. Returns `true` if any entry updated.
    pub fn drain_ready(&mut self) -> bool {
        let Some(ref w) = self.worker else {
            return false;
        };
        let items = w.drain_ready();
        if items.is_empty() {
            return false;
        }
        let now = Instant::now();
        for (key, h) in items {
            if self.by_key.len() >= MAX_CACHED_ICONS && !self.by_key.contains_key(&key) {
                self.clear_process_icons();
            }
            if let Some((old, _)) = self.by_key.insert(key, (h, now))
                && old != 0
                && old != h
            {
                unsafe {
                    let _ = DestroyIcon(old);
                }
            }
        }
        true
    }

    /// Synchronous lookup used strictly in headless `--test-render` mode (`worker.is_none()`).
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
        let h = sh_get_icon(exe_path, want_large, false);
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
    /// (synchronous path for `--test-render` mode only).
    fn get_fallback_image_icon(&mut self, image_name: &str, size: i32) -> isize {
        let want_large = size > 20;
        let probe = fallback_probe_name(image_name);
        let key = (format!("fallback:{}", probe.to_ascii_lowercase()), want_large);
        if let Some(&(h, at)) = self.by_key.get(&key)
            && !should_retry_cached_icon(h, at.elapsed())
        {
            return h;
        }
        if self.by_key.len() >= MAX_CACHED_ICONS {
            self.clear_process_icons();
        }
        let h = sh_get_icon(probe, want_large, true);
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

    /// Draws a process executable icon at `(x, y, size)`.
    ///
    /// In live async mode (`worker.is_some()`), NEVER calls synchronous `SHGetFileInfoW`:
    /// cache hits paint immediately via `DrawIconEx`; cache misses enqueue an async lookup and
    /// return `false` so the caller renders the instant vector fallback with zero scroll stutter.
    pub fn draw_exe_or_fallback_icon(
        &mut self,
        hdc: isize,
        exe_path: &str,
        image_name: &str,
        x: i32,
        y: i32,
        size: i32,
    ) -> bool {
        if let Some(ref worker) = self.worker {
            let want_large = size > 20;
            let probe = fallback_probe_name(image_name);
            let (key, use_file_attributes, raw_path, fallback_probe) = if !exe_path.is_empty() {
                (
                    (exe_path.to_ascii_lowercase(), want_large),
                    false,
                    exe_path,
                    Some(probe),
                )
            } else {
                (
                    (format!("fallback:{}", probe.to_ascii_lowercase()), want_large),
                    true,
                    probe,
                    None,
                )
            };

            if let Some(&(h, at)) = self.by_key.get(&key) {
                if h != 0 {
                    return unsafe { DrawIconEx(hdc, x, y, h, size, size, 0, 0, DI_NORMAL) != 0 };
                }
                if !should_retry_cached_icon(0, at.elapsed()) {
                    return false;
                }
            }
            worker.enqueue(IconRequest {
                key,
                raw_path: raw_path.to_string(),
                use_file_attributes,
                fallback_probe: fallback_probe.map(ToString::to_string),
            });
            return false;
        }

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
        // Drop worker first so background thread stops & cleans up pending handles cleanly.
        self.worker = None;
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

    #[test]
    fn async_icon_queue_deduplicates_bounds_and_releases_in_flight_on_drain() {
        let mut st = IconWorkerState::default();
        let mk = |name: &str| IconRequest {
            key: (name.to_string(), false),
            raw_path: name.to_string(),
            use_file_attributes: false,
            fallback_probe: None,
        };

        assert!(st.try_enqueue(mk("c:\\app\\a.exe")));
        // Duplicate while in-flight is deduplicated
        assert!(!st.try_enqueue(mk("c:\\app\\a.exe")));
        assert_eq!(st.queue.len(), 1);

        // Enforce MAX_PENDING_QUEUE cap cleanly
        for i in 1..=(MAX_PENDING_QUEUE + 16) {
            let _ = st.try_enqueue(mk(&format!("c:\\app\\p{i}.exe")));
        }
        assert_eq!(st.queue.len(), MAX_PENDING_QUEUE);

        // Simulating worker completion + drain removes key from in_flight so future retries work
        st.queue.clear();
        st.ready.push((("c:\\app\\a.exe".to_string(), false), 0));
        let drained = st.drain_ready();
        assert_eq!(drained.len(), 1);
        assert!(st.try_enqueue(mk("c:\\app\\a.exe")));
    }
}
