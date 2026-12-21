//! Dedicated Non-Blocking Background Hardware Worker (`hw_worker.rs`) for `rustwin-bar`.
//!
//! Moves ALL blocking Win32 COM (WASAPI `IAudioEndpointVolume`, `IPolicyConfig`), I2C DDC/CI
//! (`dxva2.dll` 50–150 ms monitor transactions), Bluetooth (`BluetoothAPIs.dll`), and VPN
//! (`rasapi32.dll`/`iphlpapi.dll`) probes completely off the Win32 UI message loop.
//!
//! - UI thread reads `HwWorker::snapshot()` in < 1 µs (`0` COM/DDC stalls, 144 Hz slider drags).
//! - Rapid slider drags coalesce into atomic latest-target slots (`pending_ddc`, `pending_vol_target`,
//!   `pending_vol_delta`) so queued I2C writes can never lag behind user input.

use std::collections::HashMap;
use std::mem::size_of;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::comfort::{
    cycle_next_audio_output, list_audio_outputs, query_ddc_brightness, set_audio_output_by_id,
    set_ddc_brightness,
};
use crate::telemetry::{AudioInfo, WasapiSession};

const NO_ERROR: u32 = 0;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const IF_OPER_STATUS_CONNECTED: u32 = 4;
const IF_OPER_STATUS_OPERATIONAL: u32 = 5;
const MAX_IF_TABLE_BYTES: usize = 4 * 1024 * 1024;

/// Exact Win32 `MIB_IFROW` ABI (`ifmib.h`, 860 bytes, 4-byte aligned).
#[repr(C)]
#[derive(Clone, Copy)]
struct MibIfRow {
    wsz_name: [u16; 256],
    dw_index: u32,
    dw_type: u32,
    dw_mtu: u32,
    dw_speed: u32,
    dw_phys_addr_len: u32,
    b_phys_addr: [u8; 8],
    dw_admin_status: u32,
    dw_oper_status: u32,
    dw_last_change: u32,
    dw_in_octets: u32,
    dw_in_ucast_pkts: u32,
    dw_in_nucast_pkts: u32,
    dw_in_discards: u32,
    dw_in_errors: u32,
    dw_in_unknown_protos: u32,
    dw_out_octets: u32,
    dw_out_ucast_pkts: u32,
    dw_out_nucast_pkts: u32,
    dw_out_discards: u32,
    dw_out_errors: u32,
    dw_out_qlen: u32,
    dw_descr_len: u32,
    b_descr: [u8; 256],
}

#[link(name = "iphlpapi")]
unsafe extern "system" {
    fn GetIfTable(pIfTable: *mut u8, pdwSize: *mut u32, bOrder: i32) -> u32;
}

/// Computes `(down_kbps, up_kbps)` from per-interface 32-bit `MIB_IFROW` octet snapshots
/// using wrap-safe `wrapping_sub` over `elapsed_secs`.
pub fn compute_net_delta_kbps(
    prev: &HashMap<u32, (u32, u32)>,
    cur: &HashMap<u32, (u32, u32)>,
    elapsed_secs: f64,
) -> (f64, f64) {
    if !elapsed_secs.is_finite() || elapsed_secs <= 0.05 {
        return (0.0, 0.0);
    }
    let mut rx_bytes = 0u64;
    let mut tx_bytes = 0u64;
    for (idx, &(cur_in, cur_out)) in cur {
        if let Some(&(prev_in, prev_out)) = prev.get(idx) {
            rx_bytes = rx_bytes.saturating_add(u64::from(cur_in.wrapping_sub(prev_in)));
            tx_bytes = tx_bytes.saturating_add(u64::from(cur_out.wrapping_sub(prev_out)));
        }
    }
    let down = (rx_bytes as f64 / 1024.0) / elapsed_secs;
    let up = (tx_bytes as f64 / 1024.0) / elapsed_secs;
    (down, up)
}

/// Formats a KiB/s throughput figure cleanly (`0 KB/s`, `48.5 KB/s`, `512 KB/s`, `1.2 MB/s`).
pub fn format_rate_kbps(kbps: f64) -> String {
    if !kbps.is_finite() || kbps < 0.05 {
        "0 KB/s".into()
    } else if kbps >= 1024.0 {
        format!("{:.1} MB/s", kbps / 1024.0)
    } else if kbps >= 100.0 {
        format!("{:.0} KB/s", kbps)
    } else {
        format!("{:.1} KB/s", kbps)
    }
}

/// Formats live bidirectional speed for the Quick Settings connectivity header: `↓ 1.2 MB/s · ↑ 307 KB/s`.
pub fn format_net_speed(down_kbps: f64, up_kbps: f64) -> String {
    format!(
        "↓ {} · ↑ {}",
        format_rate_kbps(down_kbps),
        format_rate_kbps(up_kbps)
    )
}

/// Compact Bar wing pill readout shown ONLY while network traffic is active (`>= 10 KB/s`).
pub fn format_net_speed_compact(down_kbps: f64, up_kbps: f64) -> Option<String> {
    let d = if down_kbps.is_finite() { down_kbps.max(0.0) } else { 0.0 };
    let u = if up_kbps.is_finite() { up_kbps.max(0.0) } else { 0.0 };
    if d < 10.0 && u < 10.0 {
        return None;
    }
    let fmt_short = |k: f64| -> String {
        if k >= 1024.0 {
            format!("{:.1}M", k / 1024.0)
        } else {
            format!("{:.0}K", k)
        }
    };
    Some(format!("↓{} ↑{}", fmt_short(d), fmt_short(u)))
}

struct NetSpeedSampler {
    buf_u32: Vec<u32>,
    prev: HashMap<u32, (u32, u32)>,
    last_at: Option<Instant>,
}

impl NetSpeedSampler {
    fn new() -> Self {
        Self {
            buf_u32: vec![0u32; 4096], // 16 KiB aligned buffer reused across ticks
            prev: HashMap::with_capacity(16),
            last_at: None,
        }
    }

    fn read_non_loopback_octets(&mut self) -> Option<HashMap<u32, (u32, u32)>> {
        for _ in 0..2 {
            let mut size = (self.buf_u32.len() * 4) as u32;
            let rc = unsafe { GetIfTable(self.buf_u32.as_mut_ptr().cast::<u8>(), &mut size, 0) };
            if rc == ERROR_INSUFFICIENT_BUFFER {
                let want = (size as usize).min(MAX_IF_TABLE_BYTES);
                if want < 4 {
                    return None;
                }
                self.buf_u32.resize(want.div_ceil(4), 0);
                continue;
            }
            if rc != NO_ERROR {
                return None;
            }
            let total_bytes = (self.buf_u32.len() * 4).min(size as usize);
            if total_bytes < 4 {
                return None;
            }
            let num_entries = self.buf_u32[0] as usize;
            let row_sz = size_of::<MibIfRow>();
            let max_rows = (total_bytes - 4) / row_sz;
            let count = num_entries.min(max_rows);
            let mut cur = HashMap::with_capacity(count);
            // SAFETY: `buf_u32` is 4-byte aligned, `MibIfRow` has 4-byte alignment (`size == 860`),
            // and `4 + count * row_sz <= total_bytes <= buf_u32.len() * 4`.
            let base = unsafe { self.buf_u32.as_ptr().cast::<u8>().add(4) };
            for i in 0..count {
                let row = unsafe { std::ptr::read_unaligned(base.add(i * row_sz).cast::<MibIfRow>()) };
                // Restrict to physical LAN/Wi-Fi/WWAN interface types (6=Ethernet, 71=Wi-Fi,
                // 243/244=WWAN) and skip NDIS filter/QoS/WFP/virtual/vSwitch rows that double-count
                // traffic alongside the underlying NIC.
                if !matches!(row.dw_type, 6 | 71 | 243 | 244) {
                    continue;
                }
                if row.dw_oper_status != IF_OPER_STATUS_OPERATIONAL
                    && row.dw_oper_status != IF_OPER_STATUS_CONNECTED
                {
                    continue;
                }
                let descr_len = (row.dw_descr_len as usize).min(row.b_descr.len());
                let descr = String::from_utf8_lossy(&row.b_descr[..descr_len]).to_ascii_lowercase();
                if descr.contains("filter")
                    || descr.contains("qos ")
                    || descr.contains("wfp ")
                    || descr.contains("lightweight")
                    || descr.contains("vethernet")
                    || descr.contains("hyper-v")
                    || descr.contains("virtual")
                    || descr.contains("wan miniport")
                    || descr.contains("loopback")
                    || descr.contains("teredo")
                    || descr.contains("isatap")
                {
                    continue;
                }
                cur.insert(row.dw_index, (row.dw_in_octets, row.dw_out_octets));
            }
            return Some(cur);
        }
        None
    }

    fn sample(&mut self) -> (f64, f64) {
        let now = Instant::now();
        let Some(cur) = self.read_non_loopback_octets() else {
            return (0.0, 0.0);
        };
        let rates = match self.last_at {
            Some(prev_t) => {
                let dt = now.saturating_duration_since(prev_t).as_secs_f64();
                compute_net_delta_kbps(&self.prev, &cur, dt)
            }
            None => (0.0, 0.0),
        };
        self.prev = cur;
        self.last_at = Some(now);
        rates
    }
}

#[derive(Debug, Clone)]
pub struct HwSnapshot {
    pub audio: AudioInfo,
    pub mic_muted: Option<bool>,
    pub audio_device_name: String,
    pub audio_outputs: Vec<(String, String, bool)>,
    pub ddc_brightness: Option<u32>,
    pub bt_available: bool,
    pub bt_connected: usize,
    pub bt_label: String,
    pub vpn_active: bool,
    pub vpn_count: usize,
    pub vpn_label: String,
    pub net_down_kbps: f64,
    pub net_up_kbps: f64,
}

impl Default for HwSnapshot {
    fn default() -> Self {
        Self {
            audio: AudioInfo::default(),
            mic_muted: None,
            audio_device_name: if rustwin_vram::paths::is_ui_russian() {
                "Динамики"
            } else {
                "Speakers"
            }
            .into(),
            audio_outputs: Vec::new(),
            ddc_brightness: None,
            bt_available: false,
            bt_connected: 0,
            bt_label: "BT: --".into(),
            vpn_active: false,
            vpn_count: 0,
            vpn_label: "VPN: --".into(),
            net_down_kbps: 0.0,
            net_up_kbps: 0.0,
        }
    }
}

struct HwShared {
    snap: Mutex<HwSnapshot>,
    wake_mu: Mutex<()>,
    wake_cv: Condvar,
    stop: AtomicBool,
    qs_visible: AtomicBool,
    pending_ddc: AtomicI32,        // -1 = none, 0..=100 = latest target
    pending_vol_target: AtomicI32, // -1 = none, 0..=100 = latest target
    pending_vol_delta: AtomicI32,  // accumulated wheel delta
    pending_mute_toggle: AtomicBool,
    pending_mic_mute_toggle: AtomicBool,
    pending_cycle_output: AtomicBool,
    pending_select_output: Mutex<Option<(String, String)>>,
    pending_refresh_fast: AtomicBool,
    bar_stop_requested: AtomicBool,
    cycle_toast: Mutex<Option<String>>,
}

impl HwShared {
    fn notify(&self) {
        let _g = self.wake_mu.lock().unwrap_or_else(|e| e.into_inner());
        self.wake_cv.notify_one();
    }
}

pub struct HwWorker {
    shared: Arc<HwShared>,
    handle: Option<JoinHandle<()>>,
}

fn summarize_bt_vpn(ru: bool) -> (bool, usize, String, bool, usize, String) {
    let bt = rustwin_vram::os_native::query_bluetooth_snapshot();
    let bt_conn = bt.devices.iter().filter(|d| d.connected).count();
    let bt_lbl = if !bt.available {
        if ru { "BT: нет".into() } else { "BT: N/A".into() }
    } else if bt_conn > 0 {
        if ru { format!("BT: {bt_conn} подкл.") } else { format!("BT: {bt_conn} on") }
    } else if ru {
        format!("BT: ВКЛ ({})", bt.devices.len())
    } else {
        format!("BT: ON ({})", bt.devices.len())
    };

    let vpns = rustwin_vram::os_native::list_vpn_profiles();
    let vpn_active_n = vpns.iter().filter(|v| v.connected).count();
    let vpn_lbl = if vpn_active_n > 0 {
        let first = vpns
            .iter()
            .find(|v| v.connected)
            .map(|v| v.name.chars().take(10).collect::<String>())
            .unwrap_or_else(|| if ru { "ВКЛ".into() } else { "ON".into() });
        format!("VPN: {first}")
    } else if !vpns.is_empty() {
        if ru { format!("VPN: выкл ({})", vpns.len()) } else { format!("VPN: off ({})", vpns.len()) }
    } else if ru {
        "VPN: выкл".into()
    } else {
        "VPN: off".into()
    };

    (
        bt.available,
        bt_conn,
        bt_lbl,
        vpn_active_n > 0,
        vpns.len(),
        vpn_lbl,
    )
}

impl HwWorker {
    pub fn spawn() -> Arc<Self> {
        let shared = Arc::new(HwShared {
            snap: Mutex::new(HwSnapshot::default()),
            wake_mu: Mutex::new(()),
            wake_cv: Condvar::new(),
            stop: AtomicBool::new(false),
            qs_visible: AtomicBool::new(false),
            pending_ddc: AtomicI32::new(-1),
            pending_vol_target: AtomicI32::new(-1),
            pending_vol_delta: AtomicI32::new(0),
            pending_mute_toggle: AtomicBool::new(false),
            pending_mic_mute_toggle: AtomicBool::new(false),
            pending_cycle_output: AtomicBool::new(false),
            pending_select_output: Mutex::new(None),
            pending_refresh_fast: AtomicBool::new(false),
            bar_stop_requested: AtomicBool::new(false),
            cycle_toast: Mutex::new(None),
        });

        let bg = Arc::clone(&shared);
        let handle = thread::Builder::new()
            .name("rustwin-bar-hw".into())
            .spawn(move || {
                // Single persistent COM WASAPI session for the lifetime of this worker (0 CoCreateInstance/s!)
                let mut wasapi = WasapiSession::new();
                let ru = rustwin_vram::paths::is_ui_russian();
                let init_audio = wasapi.query_audio();
                let init_mic = wasapi.query_mic_muted();
                let init_outputs = list_audio_outputs();
                let init_dev = init_outputs
                    .iter()
                    .find(|(_, _, d)| *d)
                    .map(|(_, n, _)| n.clone())
                    .unwrap_or_else(|| if ru { "Вывод звука".into() } else { "Audio Output".into() });
                let init_ddc = query_ddc_brightness();
                let (bt_av, bt_c, bt_l, vpn_act, vpn_n, vpn_l) = summarize_bt_vpn(ru);
                if let Ok(mut s) = bg.snap.lock() {
                    s.audio = init_audio;
                    s.mic_muted = init_mic;
                    s.audio_device_name = init_dev;
                    s.audio_outputs = init_outputs;
                    s.ddc_brightness = init_ddc;
                    s.bt_available = bt_av;
                    s.bt_connected = bt_c;
                    s.bt_label = bt_l;
                    s.vpn_active = vpn_act;
                    s.vpn_count = vpn_n;
                    s.vpn_label = vpn_l;
                }

                let mut last_slow = Instant::now();
                let mut last_stop_poll = Instant::now();
                let mut last_audio_poll = Instant::now();
                let mut net_sampler = NetSpeedSampler::new();
                let _ = net_sampler.sample(); // Establish initial non-loopback octet baseline
                let mut last_net_poll = Instant::now();

                while !bg.stop.load(Ordering::Acquire) {
                    // 1. Apply coalesced pending commands immediately (always newest target only)
                    if bg.pending_mute_toggle.swap(false, Ordering::AcqRel) {
                        let a = wasapi.toggle_mute();
                        if let Ok(mut s) = bg.snap.lock() {
                            s.audio = a;
                        }
                    }

                    if bg.pending_mic_mute_toggle.swap(false, Ordering::AcqRel) {
                        let m = wasapi.toggle_mic_mute();
                        if let Ok(mut s) = bg.snap.lock() {
                            s.mic_muted = m;
                        }
                    }

                    let v_target = bg.pending_vol_target.swap(-1, Ordering::AcqRel);
                    if v_target >= 0 {
                        let cur = wasapi.query_audio();
                        let delta = v_target.clamp(0, 100) - (cur.volume_pct as i32);
                        let a = if delta != 0 || (cur.muted && v_target > 0) {
                            wasapi.adjust_volume(delta)
                        } else {
                            cur
                        };
                        if let Ok(mut s) = bg.snap.lock() {
                            s.audio = a;
                        }
                    }

                    let v_delta = bg.pending_vol_delta.swap(0, Ordering::AcqRel);
                    if v_delta != 0 {
                        let a = wasapi.adjust_volume(v_delta);
                        if let Ok(mut s) = bg.snap.lock() {
                            s.audio = a;
                        }
                    }

                    let sel_out = bg
                        .pending_select_output
                        .lock()
                        .ok()
                        .and_then(|mut g| g.take());
                    if let Some((target_id, target_name)) = sel_out
                        && set_audio_output_by_id(&target_id)
                    {
                        wasapi.rebind_render();
                        let a = wasapi.query_audio();
                        let outputs = list_audio_outputs();
                        if let Ok(mut s) = bg.snap.lock() {
                            s.audio_device_name = target_name.clone();
                            s.audio_outputs = outputs;
                            s.audio = a;
                        }
                        if let Ok(mut t) = bg.cycle_toast.lock() {
                            *t = Some(target_name);
                        }
                    }

                    if bg.pending_cycle_output.swap(false, Ordering::AcqRel)
                        && let Some(next_name) = cycle_next_audio_output()
                    {
                        wasapi.rebind_render();
                        let a = wasapi.query_audio();
                        let outputs = list_audio_outputs();
                        if let Ok(mut s) = bg.snap.lock() {
                            s.audio_device_name = next_name.clone();
                            s.audio_outputs = outputs;
                            s.audio = a;
                        }
                        if let Ok(mut t) = bg.cycle_toast.lock() {
                            *t = Some(next_name);
                        }
                    }

                    let ddc_target = bg.pending_ddc.swap(-1, Ordering::AcqRel);
                    if ddc_target >= 0 {
                        let pct = ddc_target.clamp(0, 100) as u32;
                        if set_ddc_brightness(pct)
                            && let Ok(mut s) = bg.snap.lock()
                        {
                            s.ddc_brightness = Some(pct);
                        }
                    }

                    // 2. Refresh audio (250 ms when QS open, 500 ms idle) and gate heavy BT/VPN/device-store
                    //    enumeration strictly on QS open (`qs_vis`) or explicit `fast_req`!
                    let qs_vis = bg.qs_visible.load(Ordering::Acquire);
                    let fast_req = bg.pending_refresh_fast.swap(false, Ordering::AcqRel);
                    let audio_period = if qs_vis {
                        Duration::from_millis(250)
                    } else {
                        Duration::from_millis(500)
                    };
                    if fast_req || last_audio_poll.elapsed() >= audio_period {
                        last_audio_poll = Instant::now();
                        let a = wasapi.query_audio();
                        let mic = if qs_vis || fast_req {
                            wasapi.query_mic_muted()
                        } else {
                            None
                        };
                        if let Ok(mut s) = bg.snap.lock() {
                            s.audio = a;
                            if qs_vis || fast_req {
                                s.mic_muted = mic;
                            }
                        }
                    }
                    if fast_req || last_stop_poll.elapsed() >= Duration::from_secs(2) {
                        last_stop_poll = Instant::now();
                        if rustwin_vram::ipc::send_request("{\"cmd\":\"bar.should_stop\"}", 30)
                            .is_ok_and(|r| r.contains("\"stop\":true"))
                        {
                            bg.bar_stop_requested.store(true, Ordering::Release);
                        }
                    }
                    if last_net_poll.elapsed() >= Duration::from_secs(1)
                        || (fast_req && last_net_poll.elapsed() >= Duration::from_millis(350))
                    {
                        last_net_poll = Instant::now();
                        let (down_kbps, up_kbps) = net_sampler.sample();
                        if let Ok(mut s) = bg.snap.lock() {
                            s.net_down_kbps = down_kbps;
                            s.net_up_kbps = up_kbps;
                        }
                    }
                    if fast_req || (qs_vis && last_slow.elapsed() >= Duration::from_secs(5)) {
                        last_slow = Instant::now();
                        let ru_now = rustwin_vram::paths::is_ui_russian();
                        let outputs = list_audio_outputs();
                        let dev = outputs
                            .iter()
                            .find(|(_, _, d)| *d)
                            .map(|(_, n, _)| n.clone())
                            .unwrap_or_else(|| if ru_now { "Вывод звука".into() } else { "Audio Output".into() });
                        // Query DDC/CI only on startup or explicit Quick-Settings open (`fast_req`)
                        let ddc = if fast_req { query_ddc_brightness() } else { None };
                        let (bt_av, bt_c, bt_l, vpn_act, vpn_n, vpn_l) = summarize_bt_vpn(ru_now);
                        if let Ok(mut s) = bg.snap.lock() {
                            s.audio_device_name = dev;
                            s.audio_outputs = outputs;
                            if ddc.is_some() {
                                s.ddc_brightness = ddc;
                            }
                            s.bt_available = bt_av;
                            s.bt_connected = bt_c;
                            s.bt_label = bt_l;
                            s.vpn_active = vpn_act;
                            s.vpn_count = vpn_n;
                            s.vpn_label = vpn_l;
                        }
                    }

                    // 3. Sleep efficiently until woken by command or next poll tick.
                    let g = bg.wake_mu.lock().unwrap_or_else(|e| e.into_inner());
                    let has_sel = bg.pending_select_output.lock().ok().is_some_and(|x| x.is_some());
                    if !bg.stop.load(Ordering::Acquire)
                        && bg.pending_ddc.load(Ordering::Acquire) < 0
                        && bg.pending_vol_target.load(Ordering::Acquire) < 0
                        && bg.pending_vol_delta.load(Ordering::Acquire) == 0
                        && !bg.pending_mute_toggle.load(Ordering::Acquire)
                        && !bg.pending_mic_mute_toggle.load(Ordering::Acquire)
                        && !bg.pending_cycle_output.load(Ordering::Acquire)
                        && !has_sel
                        && !bg.pending_refresh_fast.load(Ordering::Acquire)
                    {
                        let _ = bg.wake_cv.wait_timeout(g, audio_period);
                    }
                }
            })
            .ok();

        Arc::new(Self { shared, handle })
    }

    pub fn snapshot(&self) -> HwSnapshot {
        self.shared
            .snap
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn set_brightness_async(&self, pct: u32) {
        let clamped = pct.min(100) as i32;
        self.shared.pending_ddc.store(clamped, Ordering::Release);
        if let Ok(mut s) = self.shared.snap.lock()
            && s.ddc_brightness.is_some()
        {
            s.ddc_brightness = Some(clamped as u32);
        }
        self.shared.notify();
    }

    pub fn set_volume_async(&self, pct: u32) {
        let clamped = pct.min(100) as i32;
        self.shared
            .pending_vol_target
            .store(clamped, Ordering::Release);
        if let Ok(mut s) = self.shared.snap.lock() {
            s.audio.volume_pct = clamped as u32;
            if clamped > 0 {
                s.audio.muted = false;
            }
        }
        self.shared.notify();
    }

    pub fn adjust_volume_async(&self, delta: i32) {
        if delta == 0 {
            return;
        }
        self.shared
            .pending_vol_delta
            .fetch_add(delta, Ordering::AcqRel);
        if let Ok(mut s) = self.shared.snap.lock()
            && s.audio.available
        {
            s.audio.volume_pct = (s.audio.volume_pct as i32 + delta).clamp(0, 100) as u32;
            if delta > 0 {
                s.audio.muted = false;
            }
        }
        self.shared.notify();
    }

    pub fn toggle_mute_async(&self) {
        self.shared
            .pending_mute_toggle
            .store(true, Ordering::Release);
        if let Ok(mut s) = self.shared.snap.lock()
            && s.audio.available
        {
            s.audio.muted = !s.audio.muted;
        }
        self.shared.notify();
    }

    pub fn toggle_mic_mute_async(&self) {
        self.shared
            .pending_mic_mute_toggle
            .store(true, Ordering::Release);
        if let Ok(mut s) = self.shared.snap.lock()
            && let Some(m) = s.mic_muted
        {
            s.mic_muted = Some(!m);
        }
        self.shared.notify();
    }

    pub fn select_audio_output_async(&self, id: String, name: String) {
        if let Ok(mut g) = self.shared.pending_select_output.lock() {
            *g = Some((id, name.clone()));
        }
        if let Ok(mut s) = self.shared.snap.lock() {
            s.audio_device_name = name;
        }
        self.shared.notify();
    }

    pub fn set_qs_visible(&self, visible: bool) {
        self.shared.qs_visible.store(visible, Ordering::Release);
        if visible {
            self.request_fast_refresh();
        }
    }

    pub fn cycle_audio_output_async(&self) {
        self.shared
            .pending_cycle_output
            .store(true, Ordering::Release);
        self.shared.notify();
    }

    pub fn request_fast_refresh(&self) {
        self.shared
            .pending_refresh_fast
            .store(true, Ordering::Release);
        self.shared.notify();
    }

    pub fn take_bar_stop_requested(&self) -> bool {
        self.shared
            .bar_stop_requested
            .swap(false, Ordering::AcqRel)
    }

    pub fn take_cycle_toast(&self) -> Option<String> {
        self.shared
            .cycle_toast
            .lock()
            .ok()
            .and_then(|mut g| g.take())
    }

    pub fn shutdown(&self) {
        self.shared.stop.store(true, Ordering::Release);
        self.shared.notify();
    }
}

impl Drop for HwWorker {
    fn drop(&mut self) {
        self.shutdown();
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coalesces_ddc_and_volume_targets_cleanly() {
        let shared = HwShared {
            snap: Mutex::new(HwSnapshot::default()),
            wake_mu: Mutex::new(()),
            wake_cv: Condvar::new(),
            stop: AtomicBool::new(true),
            qs_visible: AtomicBool::new(false),
            pending_ddc: AtomicI32::new(-1),
            pending_vol_target: AtomicI32::new(-1),
            pending_vol_delta: AtomicI32::new(0),
            pending_mute_toggle: AtomicBool::new(false),
            pending_mic_mute_toggle: AtomicBool::new(false),
            pending_cycle_output: AtomicBool::new(false),
            pending_select_output: Mutex::new(None),
            pending_refresh_fast: AtomicBool::new(false),
            bar_stop_requested: AtomicBool::new(false),
            cycle_toast: Mutex::new(None),
        };
        let w = HwWorker {
            shared: Arc::new(shared),
            handle: None,
        };
        w.set_brightness_async(25);
        w.set_brightness_async(78);
        assert_eq!(w.shared.pending_ddc.load(Ordering::Acquire), 78);
        w.adjust_volume_async(5);
        w.adjust_volume_async(5);
        assert_eq!(w.shared.pending_vol_delta.load(Ordering::Acquire), 10);
    }

    #[test]
    fn mib_if_row_abi_net_delta_wrap_and_formatting_are_exact() {
        assert_eq!(size_of::<MibIfRow>(), 860);
        assert_eq!(std::mem::align_of::<MibIfRow>(), 4);

        let mut prev = HashMap::new();
        prev.insert(1u32, (u32::MAX - 1023, 1000u32));
        let mut cur = HashMap::new();
        // 32-bit wraparound: +2048 bytes down (2.0 KB/s over 1s), +512000 bytes up (500.0 KB/s over 1s)
        cur.insert(1u32, (1024u32, 1000u32 + 512_000));
        // Newly added interface must not cause a huge bogus spike
        cur.insert(2u32, (999_999_999, 999_999_999));

        let (down, up) = compute_net_delta_kbps(&prev, &cur, 1.0);
        assert!((down - 2.0).abs() < 0.05, "down={down}");
        assert!((up - 500.0).abs() < 0.05, "up={up}");

        assert_eq!(format_rate_kbps(0.0), "0 KB/s");
        assert_eq!(format_rate_kbps(42.34), "42.3 KB/s");
        assert_eq!(format_rate_kbps(307.2), "307 KB/s");
        assert_eq!(format_rate_kbps(1228.8), "1.2 MB/s");
        assert_eq!(format_net_speed(1228.8, 307.2), "↓ 1.2 MB/s · ↑ 307 KB/s");
        assert_eq!(format_net_speed(1228.8, 2048.0), "↓ 1.2 MB/s · ↑ 2.0 MB/s");

        assert_eq!(format_net_speed_compact(0.0, 2.0), None);
        assert_eq!(
            format_net_speed_compact(1228.8, 307.2).as_deref(),
            Some("↓1.2M ↑307K")
        );

        // Live Windows GetIfTable smoke check (must not crash or fail ABI bounds)
        let mut sampler = NetSpeedSampler::new();
        let (d0, u0) = sampler.sample();
        assert_eq!((d0, u0), (0.0, 0.0));
    }
}
