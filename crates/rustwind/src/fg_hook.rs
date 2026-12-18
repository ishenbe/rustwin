//! Event-Driven `< 1 ms` NT Foreground Scheduler Hook (`SetWinEventHook(EVENT_SYSTEM_FOREGROUND)`).
//!
//! Replaces 5-second polling lag with sub-millisecond WinEvent notification (out-of-context,
//! 0 DLL injection, 0 keyboard hooks): the instant Windows switches foreground focus to any window,
//! any `GOV_*` throttling flags previously applied by `rustwind` to that exact `(pid, ctime)` are
//! undone immediately and reported back to `GovernorState` via `drain_promoted()` so state stays
//! 100% synchronized and custom affinities on non-quarantined processes are never touched.

use std::collections::HashMap;
use std::mem::zeroed;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use rustwin_vram::gpu_prio::{
    GpuSchedulingPriority, process_creation_time, set_gpu_priority, set_process_eco_qos,
};
use rustwin_vram::journal::{
    GOV_ECO_QOS, GOV_ECORE_AFF, GOV_GPU_IDLE, GOV_LOW_IO, GOV_LOW_PAGE_PRIO,
};
use rustwin_vram::nt_basis::{PagePriority, set_process_page_priority};

use crate::cpu_sched::{IoPriority, set_process_affinity, set_process_io_priority};
use crate::hotkey::Msg;

const EVENT_SYSTEM_FOREGROUND: u32 = 0x0003;
const WINEVENT_OUTOFCONTEXT: u32 = 0x0000;
const WINEVENT_SKIPOWNPROCESS: u32 = 0x0002;
const PM_NOREMOVE: u32 = 0x0000;
const WM_QUIT: u32 = 0x0012;

#[link(name = "user32")]
unsafe extern "system" {
    fn SetWinEventHook(
        event_min: u32,
        event_max: u32,
        hmod_win_event_proc: isize,
        pfn_win_event_proc: unsafe extern "system" fn(isize, u32, isize, i32, i32, u32, u32),
        id_process: u32,
        id_thread: u32,
        dw_flags: u32,
    ) -> isize;
    fn UnhookWinEvent(h_win_event_hook: isize) -> i32;
    fn GetWindowThreadProcessId(hwnd: isize, lpdw_process_id: *mut u32) -> u32;
    fn PeekMessageW(
        lp_msg: *mut Msg,
        hwnd: isize,
        w_msg_filter_min: u32,
        w_msg_filter_max: u32,
        w_remove_msg: u32,
    ) -> i32;
    fn GetMessageW(lp_msg: *mut Msg, hwnd: isize, w_msg_filter_min: u32, w_msg_filter_max: u32) -> i32;
    fn TranslateMessage(lp_msg: *const Msg) -> i32;
    fn DispatchMessageW(lp_msg: *const Msg) -> isize;
    fn PostThreadMessageW(id_thread: u32, msg: u32, w_param: usize, l_param: isize) -> i32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentThreadId() -> u32;
}

/// Shared registry of `(pid, creation_time) -> GOV_* flags` currently quarantined by `rustwind`
/// plus a `promoted` drain queue so `GovernorState` stays strictly synchronized.
#[derive(Default)]
pub struct FgSchedulerShared {
    pub active: AtomicBool,
    pub is_hybrid: AtomicBool,
    pub full_mask: AtomicUsize,
    pub switches_total: AtomicU64,
    pub instant_promotions: AtomicU64,
    pub last_promote_us: AtomicU64,
    pub last_fg_pid: AtomicU32,
    quarantined_count: AtomicUsize,
    quarantined: Mutex<HashMap<(u32, u64), u32>>,
    promoted: Mutex<Vec<(u32, u64)>>,
}

impl FgSchedulerShared {
    pub fn new(is_hybrid: bool, full_mask: usize) -> Self {
        Self {
            active: AtomicBool::new(true),
            is_hybrid: AtomicBool::new(is_hybrid),
            full_mask: AtomicUsize::new(full_mask),
            switches_total: AtomicU64::new(0),
            instant_promotions: AtomicU64::new(0),
            last_promote_us: AtomicU64::new(0),
            last_fg_pid: AtomicU32::new(0),
            quarantined_count: AtomicUsize::new(0),
            quarantined: Mutex::new(HashMap::new()),
            promoted: Mutex::new(Vec::new()),
        }
    }

    pub fn sync_quarantined(&self, entries: impl IntoIterator<Item = ((u32, u64), u32)>) {
        if let Ok(mut g) = self.quarantined.lock() {
            g.clear();
            g.extend(entries);
            self.quarantined_count.store(g.len(), Ordering::Release);
        }
    }

    pub fn has_quarantined_pid(&self, pid: u32) -> bool {
        if self.quarantined_count.load(Ordering::Acquire) == 0 {
            return false;
        }
        self.quarantined
            .lock()
            .map(|g| g.keys().any(|&(p, _)| p == pid))
            .unwrap_or(false)
    }

    pub fn take_quarantined(&self, key: (u32, u64)) -> Option<u32> {
        let flags = {
            let mut g = self.quarantined.lock().ok()?;
            let f = g.remove(&key)?;
            self.quarantined_count.store(g.len(), Ordering::Release);
            f
        };
        if let Ok(mut p) = self.promoted.lock()
            && p.len() < 256
        {
            p.push(key);
        }
        Some(flags)
    }

    pub fn drain_promoted(&self) -> Vec<(u32, u64)> {
        self.promoted
            .lock()
            .map(|mut p| std::mem::take(&mut *p))
            .unwrap_or_default()
    }

    pub fn clear_quarantined(&self) {
        if let Ok(mut g) = self.quarantined.lock() {
            g.clear();
            self.quarantined_count.store(0, Ordering::Release);
        }
        if let Ok(mut p) = self.promoted.lock() {
            p.clear();
        }
    }
}

static HOOK_SHARED: OnceLock<Arc<FgSchedulerShared>> = OnceLock::new();

unsafe extern "system" fn fg_event_cb(
    _hook: isize,
    event: u32,
    hwnd: isize,
    _id_object: i32,
    _id_child: i32,
    _event_thread: u32,
    _event_time: u32,
) {
    if event != EVENT_SYSTEM_FOREGROUND || hwnd == 0 {
        return;
    }
    let Some(shared) = HOOK_SHARED.get() else {
        return;
    };
    if !shared.active.load(Ordering::Acquire) {
        return;
    }

    let mut pid = 0u32;
    // SAFETY: `GetWindowThreadProcessId` writes to a valid stack `u32`.
    unsafe {
        let _ = GetWindowThreadProcessId(hwnd, &mut pid);
    }
    if pid <= 4 || pid == std::process::id() {
        return;
    }
    let prev = shared.last_fg_pid.swap(pid, Ordering::AcqRel);
    if prev == pid {
        return;
    }
    shared.switches_total.fetch_add(1, Ordering::Relaxed);

    // Fast-path: never call `OpenProcess` on normal/game foreground switches unless this PID
    // is actually in our active quarantine set (zero kernel handles on non-governed processes).
    if !shared.has_quarantined_pid(pid) {
        return;
    }

    let t0 = Instant::now();
    // Only undo the exact `GOV_*` flags we ourselves applied to this exact `(pid, ctime)`!
    if let Some(ctime) = process_creation_time(pid)
        && let Some(flags) = shared.take_quarantined((pid, ctime))
    {
        if (flags & GOV_ECO_QOS) != 0 {
            let _ = set_process_eco_qos(pid, false);
        }
        if (flags & GOV_GPU_IDLE) != 0 {
            let _ = set_gpu_priority(pid, GpuSchedulingPriority::Normal);
        }
        if (flags & GOV_LOW_IO) != 0 {
            let _ = set_process_io_priority(pid, IoPriority::Normal);
        }
        if (flags & GOV_LOW_PAGE_PRIO) != 0 {
            let _ = set_process_page_priority(pid, PagePriority::Normal);
        }
        if (flags & GOV_ECORE_AFF) != 0 && shared.is_hybrid.load(Ordering::Acquire) {
            let mask = shared.full_mask.load(Ordering::Acquire);
            if mask != 0 {
                let _ = set_process_affinity(pid, mask);
            }
        }
        shared.instant_promotions.fetch_add(1, Ordering::Relaxed);
    }
    let elapsed_us = t0.elapsed().as_micros().min(u128::from(u64::MAX)) as u64;
    shared.last_promote_us.store(elapsed_us, Ordering::Relaxed);
}

pub struct FgHookGuard {
    tid: Option<u32>,
    handle: Option<JoinHandle<()>>,
    pub shared: Arc<FgSchedulerShared>,
}

impl FgHookGuard {
    pub fn spawn(is_hybrid: bool, full_mask: usize) -> Self {
        let shared = HOOK_SHARED
            .get_or_init(|| Arc::new(FgSchedulerShared::new(is_hybrid, full_mask)))
            .clone();
        shared.is_hybrid.store(is_hybrid, Ordering::Release);
        shared.full_mask.store(full_mask, Ordering::Release);
        shared.active.store(true, Ordering::Release);

        let (tx, rx) = mpsc::sync_channel::<Option<u32>>(1);
        let handle = std::thread::Builder::new()
            .name("rustwind-fg-hook".into())
            .spawn(move || unsafe {
                let mut msg: Msg = zeroed();
                let _ = PeekMessageW(&mut msg, 0, 0, 0, PM_NOREMOVE);
                let hook = SetWinEventHook(
                    EVENT_SYSTEM_FOREGROUND,
                    EVENT_SYSTEM_FOREGROUND,
                    0,
                    fg_event_cb,
                    0,
                    0,
                    WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS,
                );
                if hook == 0 {
                    let _ = tx.send(None);
                    return;
                }
                let _ = tx.send(Some(GetCurrentThreadId()));
                while GetMessageW(&mut msg, 0, 0, 0) > 0 {
                    let _ = TranslateMessage(&msg);
                    let _ = DispatchMessageW(&msg);
                }
                let _ = UnhookWinEvent(hook);
            })
            .ok();

        let tid = if handle.is_some() {
            rx.recv_timeout(Duration::from_secs(2)).ok().flatten()
        } else {
            None
        };
        Self { tid, handle, shared }
    }

    pub fn set_active(&self, on: bool) {
        self.shared.active.store(on, Ordering::Release);
        if !on {
            self.shared.clear_quarantined();
        }
    }
}

impl Drop for FgHookGuard {
    fn drop(&mut self) {
        self.shared.active.store(false, Ordering::Release);
        if let Some(tid) = self.tid.take() {
            unsafe {
                let _ = PostThreadMessageW(tid, WM_QUIT, 0, 0);
            }
        }
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fg_hook_tracks_exact_gov_flags_and_drains_promoted_keys() {
        let g = FgHookGuard::spawn(true, 0x000F_FFFF);
        g.shared
            .sync_quarantined([((12345, 999), GOV_ECO_QOS | GOV_LOW_PAGE_PRIO)]);
        assert_eq!(
            g.shared.take_quarantined((12345, 999)),
            Some(GOV_ECO_QOS | GOV_LOW_PAGE_PRIO)
        );
        assert_eq!(g.shared.take_quarantined((12345, 999)), None);
        assert_eq!(g.shared.drain_promoted(), vec![(12345, 999)]);
        assert!(g.shared.drain_promoted().is_empty());
        g.set_active(false);
        drop(g);
    }
}
