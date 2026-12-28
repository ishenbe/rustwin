//! Native OS Utilities Panel (`System -> Инструменты / Tools`) for `rustwin-hub` (0.0 MiB VRAM).
//!
//! Self-contained scrollable bilingual Win32 GDI UI module wiring Wave-1 & Wave-2 native Rust utilities
//! across 3 sub-modes:
//! - `System`: File Locksmith (`rstrtmgr.dll`) + POSIX Unlink, Mic/Cam Privacy ConsentStore,
//!   Power/Awake/Color Picker/UEFI BIOS/WinRE/Pending Reboot/CBS.log, Hung Window Radar
//! - `FsPrivacy`: Lossless Metadata Stripper, Honest Shredder, Windows Traces, USB Security Guard (`privacy_panel`)
//! - `Diagnostics`: RAMMap + Working-Set Trim, ICMP Ping/DNS/`hosts`, Deep 7-Surface Autoruns & Env

use std::sync::{Arc, Mutex};

use rustwin_vram::env_autoruns::{AutorunRisk, DeepAutorunEntry, EnvScope, EnvVarEntry};
use rustwin_vram::fonts_core::FontEntry;
use rustwin_vram::fs_privacy::{TraceCategory, UsbSecurityPosture};
use rustwin_vram::locksmith::FileLockHolder;
use rustwin_vram::minidump_ram::RamCompositionSnapshot;
use rustwin_vram::net_diag::{HostsEntry, NetworkPulse, PingSummary};
use rustwin_vram::os_native::{BluetoothSnapshot, VpnProfile, WifiNetwork};
use rustwin_vram::power_tools::{AwakeGuard, CbsFaultSummary, PendingRebootReport};
use rustwin_vram::privacy_ports::{PrivacyAccessEntry, PrivacyDevice, PrivacySnapshot};
use rustwin_vram::radar::HungWindowInfo;

use crate::data::is_protected_process;
use crate::gdi::{
    PixelCanvas, Rect, draw_info_icon, draw_round_box, draw_scrollbar, draw_text,
    draw_top_specular, measure_text_width,
};
use crate::i18n::{Lang, tr};
use crate::theme::{Palette, contrasting_ink};
use crate::tooltips::{TipKey, TipZone, clip_tips_to_rect};
use crate::{
    DT_CENTER, DT_END_ELLIPSIS, DT_LEFT, DT_RIGHT, DT_SINGLELINE, DT_VCENTER, HitAction, HitZone,
    clip_hits_to_rect,
};

#[link(name = "gdi32")]
unsafe extern "system" {
    fn CreateRectRgn(x1: i32, y1: i32, x2: i32, y2: i32) -> isize;
    fn SelectClipRgn(hdc: isize, hrgn: isize) -> i32;
    fn DeleteObject(obj: isize) -> i32;
}

/// Active sub-mode inside `System -> Инструменты / Tools`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ToolsSection {
    #[default]
    System,
    FsPrivacy,
    Diagnostics,
    Connectivity,
}

/// Read-only live OS utilities snapshot collected off-thread (or synchronously in `--test-render`).
#[derive(Debug, Clone, Default)]
pub(crate) struct ToolsSnapshot {
    pub privacy: PrivacySnapshot,
    pub is_uefi: bool,
    pub pending_reboot: Option<PendingRebootReport>,
    pub cbs: Option<CbsFaultSummary>,
    pub hung_windows: Vec<HungWindowInfo>,
}

/// Read-only live snapshot for `Файлы и USB` / `Files & USB`.
#[derive(Debug, Clone, Default)]
pub(crate) struct FsPrivacySnapshot {
    pub traces: Vec<TraceCategory>,
    pub usb_posture: Option<UsbSecurityPosture>,
}

/// Read-only live snapshot for `RAM, Сеть и Автозапуск` / `RAM, Net & Autoruns`.
#[derive(Debug, Clone, Default)]
pub(crate) struct DiagnosticsSnapshot {
    pub ram: Option<RamCompositionSnapshot>,
    pub net_pulse: Option<NetworkPulse>,
    pub hosts: Vec<HostsEntry>,
    pub hosts_error: Option<String>,
    pub autoruns: Vec<DeepAutorunEntry>,
    pub env_user_count: usize,
    pub env_sys_count: usize,
}

/// Read-only live snapshot for `Сеть, Env и Шрифты` / `Network, Env & Fonts`.
#[derive(Debug, Clone, Default)]
pub(crate) struct ConnectivitySnapshot {
    pub wifi: Vec<WifiNetwork>,
    pub wifi_error: Option<String>,
    pub bt: BluetoothSnapshot,
    pub vpns: Vec<VpnProfile>,
    pub env_user: Vec<EnvVarEntry>,
    pub env_sys: Vec<EnvVarEntry>,
    pub fonts: Vec<FontEntry>,
}

/// Collects live read-only Wi-Fi, Bluetooth, VPN, Env Vars, and installed Fonts snapshot.
pub(crate) fn collect_connectivity_snapshot() -> ConnectivitySnapshot {
    let (wifi, wifi_error) = match rustwin_vram::os_native::list_wifi_networks() {
        Ok(list) => (list, None),
        Err(e) => (Vec::new(), Some(e)),
    };
    let bt = rustwin_vram::os_native::query_bluetooth_snapshot();
    let vpns = rustwin_vram::os_native::list_vpn_profiles();
    let env_user = rustwin_vram::env_autoruns::list_env_vars(EnvScope::User);
    let env_sys = rustwin_vram::env_autoruns::list_env_vars(EnvScope::System);
    let fonts = rustwin_vram::fonts_core::list_fonts(false);
    ConnectivitySnapshot {
        wifi,
        wifi_error,
        bt,
        vpns,
        env_user,
        env_sys,
        fonts,
    }
}

/// Collects a full live snapshot of Privacy ConsentStore, Firmware/PendingReboot/CBS, and Hung Windows.
pub(crate) fn collect_tools_snapshot() -> ToolsSnapshot {
    ToolsSnapshot {
        privacy: rustwin_vram::privacy_ports::scan_privacy_access(),
        is_uefi: rustwin_vram::power_tools::is_uefi_firmware(),
        pending_reboot: Some(rustwin_vram::power_tools::inspect_pending_reboot()),
        cbs: Some(rustwin_vram::power_tools::inspect_cbs_log_faults(128 * 1024)),
        hung_windows: rustwin_vram::radar::scan_hung_windows(250),
    }
}

/// Collects a full live read-only snapshot of Windows filesystem traces and Disk/USB security posture.
pub(crate) fn collect_fs_privacy_snapshot() -> FsPrivacySnapshot {
    FsPrivacySnapshot {
        traces: rustwin_vram::fs_privacy::scan_windows_fs_traces(),
        usb_posture: Some(rustwin_vram::fs_privacy::scan_disk_and_usb_security()),
    }
}

/// Collects a full live read-only snapshot of RAMMap composition, optional ICMP pulse, `hosts`,
/// deep 7-surface Autoruns, and User/System environment variable counts.
pub(crate) fn collect_diagnostics_snapshot(include_pulse: bool) -> DiagnosticsSnapshot {
    let ram = Some(rustwin_vram::minidump_ram::collect_ram_composition());
    let (hosts, hosts_error) = match rustwin_vram::net_diag::read_hosts_file() {
        Ok(entries) => (entries, None),
        Err(e) => (Vec::new(), Some(e)),
    };
    let net_pulse = if include_pulse {
        Some(rustwin_vram::net_diag::quick_network_pulse())
    } else {
        None
    };
    let autoruns = rustwin_vram::env_autoruns::scan_deep_autoruns();
    let env_user_count = rustwin_vram::env_autoruns::list_env_vars(EnvScope::User).len();
    let env_sys_count = rustwin_vram::env_autoruns::list_env_vars(EnvScope::System).len();
    DiagnosticsSnapshot {
        ram,
        net_pulse,
        hosts,
        hosts_error,
        autoruns,
        env_user_count,
        env_sys_count,
    }
}

/// Nested user actions emitted by hit zones inside `tools_panel` and `privacy_panel`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ToolsAction {
    SetSection(ToolsSection),
    Refresh,
    LaunchColorPicker,
    PastePath,
    CheckLocks,
    RequestPosixDelete,
    KillLockHolder {
        pid: u32,
        name: String,
    },
    ToggleGlobalPrivacy {
        device: PrivacyDevice,
        allow: bool,
    },
    ToggleAppPrivacy {
        device: PrivacyDevice,
        app_key: String,
        allow: bool,
    },
    ToggleAwake,
    TurnMonitorsOff,
    RequestRebootFirmware {
        uefi: bool,
    },
    CloseHungWindow {
        hwnd: usize,
        process_name: String,
        pid: u32,
    },
    FsPastePath,
    FsSanitizePath,
    RequestShredFile,
    RequestCleanFsTraces,
    ToggleUsbAutorun,
    RequestToggleUsbWriteProtect,
    CleanRemovableDrive(char),
    RequestSanitizeVolume(char),
    EjectRemovableDrive(char),
    TrimWorkingSets,
    RunNetPulse,
    FlushDns,
    ToggleHostsLine {
        line_no: usize,
        enable: bool,
    },
    WifiScan,
    WifiConnect(String),
    WifiDisconnect,
    BtSetDiscoverable(bool),
    VpnToggle {
        name: String,
        connect: bool,
    },
    EnvSetScope(EnvScope),
    CopyEnvValue {
        name: String,
        value: String,
    },
    FontsOpenFolder {
        user: bool,
    },
    FontsInstallPick,
    FontUninstall(String),
}

type LocksmithResultSlot = Arc<Mutex<Option<Result<Vec<FileLockHolder>, String>>>>;
/// `(message, is_err, clear_target_path)` result payload for Filesystem Privacy background operations.
pub(crate) type FsOpResultSlot = Arc<Mutex<Option<(String, bool, bool)>>>;

/// Self-contained UI & background-worker state for `SystemSubTab::Tools`.
pub(crate) struct ToolsState {
    pub section: ToolsSection,
    pub snapshot: ToolsSnapshot,
    pub loading: bool,
    pub loaded: bool,
    pub bg_snapshot: Arc<Mutex<Option<ToolsSnapshot>>>,
    pub fs_snapshot: FsPrivacySnapshot,
    pub fs_loading: bool,
    pub fs_loaded: bool,
    pub fs_bg: Arc<Mutex<Option<FsPrivacySnapshot>>>,
    pub fs_target_path: String,
    pub fs_last_result: Option<(String, bool)>,
    pub fs_busy: bool,
    pub fs_op_bg: FsOpResultSlot,
    pub diag_snapshot: DiagnosticsSnapshot,
    pub diag_loading: bool,
    pub diag_loaded: bool,
    pub diag_bg: Arc<Mutex<Option<DiagnosticsSnapshot>>>,
    pub conn_snapshot: ConnectivitySnapshot,
    pub conn_loading: bool,
    pub conn_loaded: bool,
    pub conn_bg: Arc<Mutex<Option<ConnectivitySnapshot>>>,
    pub env_scope: EnvScope,
    pub net_pulse_bg: Arc<Mutex<Option<NetworkPulse>>>,
    pub ram_trimming: bool,
    pub net_pinging: bool,
    pub locksmith_path: String,
    pub locksmith_checked: bool,
    pub locksmith_scanning: bool,
    pub locksmith_error: Option<String>,
    pub locksmith_holders: Vec<FileLockHolder>,
    pub locksmith_bg: LocksmithResultSlot,
    pub awake_guard: Option<AwakeGuard>,
    pub scroll: i32,
    pub max_scroll: i32,
}

impl Default for ToolsState {
    fn default() -> Self {
        Self {
            section: ToolsSection::System,
            snapshot: ToolsSnapshot::default(),
            loading: false,
            loaded: false,
            bg_snapshot: Arc::new(Mutex::new(None)),
            fs_snapshot: FsPrivacySnapshot::default(),
            fs_loading: false,
            fs_loaded: false,
            fs_bg: Arc::new(Mutex::new(None)),
            fs_target_path: String::new(),
            fs_last_result: None,
            fs_busy: false,
            fs_op_bg: Arc::new(Mutex::new(None)),
            diag_snapshot: DiagnosticsSnapshot::default(),
            diag_loading: false,
            diag_loaded: false,
            diag_bg: Arc::new(Mutex::new(None)),
            conn_snapshot: ConnectivitySnapshot::default(),
            conn_loading: false,
            conn_loaded: false,
            conn_bg: Arc::new(Mutex::new(None)),
            env_scope: EnvScope::User,
            net_pulse_bg: Arc::new(Mutex::new(None)),
            ram_trimming: false,
            net_pinging: false,
            locksmith_path: String::new(),
            locksmith_checked: false,
            locksmith_scanning: false,
            locksmith_error: None,
            locksmith_holders: Vec::new(),
            locksmith_bg: Arc::new(Mutex::new(None)),
            awake_guard: None,
            scroll: 0,
            max_scroll: 0,
        }
    }
}

impl ToolsState {
    pub fn with_snapshot(snapshot: ToolsSnapshot) -> Self {
        Self {
            section: ToolsSection::System,
            snapshot,
            loaded: true,
            ..Self::default()
        }
    }

    pub fn with_fs_privacy(fs_snapshot: FsPrivacySnapshot) -> Self {
        Self {
            section: ToolsSection::FsPrivacy,
            fs_snapshot,
            fs_loaded: true,
            ..Self::default()
        }
    }

    pub fn with_diagnostics(diag_snapshot: DiagnosticsSnapshot) -> Self {
        Self {
            section: ToolsSection::Diagnostics,
            diag_snapshot,
            diag_loaded: true,
            ..Self::default()
        }
    }

    pub fn with_connectivity(conn_snapshot: ConnectivitySnapshot) -> Self {
        Self {
            section: ToolsSection::Connectivity,
            conn_snapshot,
            conn_loaded: true,
            ..Self::default()
        }
    }

    pub fn is_awake(&self) -> bool {
        self.awake_guard.is_some()
    }

    pub fn is_active_section_loading(&self) -> bool {
        match self.section {
            ToolsSection::System => self.loading,
            ToolsSection::FsPrivacy => self.fs_loading,
            ToolsSection::Diagnostics => self.diag_loading,
            ToolsSection::Connectivity => self.conn_loading,
        }
    }

    pub fn set_locksmith_path(&mut self, raw: &str) {
        let cleaned = normalize_pasted_path(raw);
        self.locksmith_path = cleaned;
        self.locksmith_checked = false;
        self.locksmith_error = None;
        self.locksmith_holders.clear();
    }

    pub fn paste_from_clipboard(&mut self, owner_hwnd: isize) -> Option<String> {
        let raw = rustwin_vram::clipboard_io::read_clipboard_text(owner_hwnd, 1024)?;
        let cleaned = normalize_pasted_path(&raw);
        if cleaned.is_empty() {
            return None;
        }
        self.set_locksmith_path(&cleaned);
        Some(cleaned)
    }

    pub fn set_fs_target_path(&mut self, raw: &str) {
        self.fs_target_path = normalize_pasted_path(raw);
    }

    pub fn paste_fs_path_from_clipboard(&mut self, owner_hwnd: isize) -> Option<String> {
        let raw = rustwin_vram::clipboard_io::read_clipboard_text(owner_hwnd, 1024)?;
        let cleaned = normalize_pasted_path(&raw);
        if cleaned.is_empty() {
            return None;
        }
        self.set_fs_target_path(&cleaned);
        Some(cleaned)
    }

    pub fn toggle_awake(&mut self) -> Result<bool, String> {
        if self.awake_guard.is_some() {
            self.awake_guard = None;
            Ok(false)
        } else {
            let guard = rustwin_vram::power_tools::acquire_awake(true, "RustWin Hub Awake")?;
            self.awake_guard = Some(guard);
            Ok(true)
        }
    }

    pub fn clear_locksmith_results_after_delete(&mut self) {
        self.locksmith_path.clear();
        self.locksmith_holders.clear();
        self.locksmith_error = None;
        self.locksmith_checked = false;
        self.locksmith_scanning = false;
    }
}

/// Normalizes a pasted or dropped Windows path (first non-empty line, strips wrapping quotes).
pub(crate) fn normalize_pasted_path(raw: &str) -> String {
    let first_line = raw
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("");
    let unquoted = first_line
        .trim_matches('"')
        .trim_matches('\'')
        .trim();
    unquoted.chars().take(320).collect()
}

#[inline]
pub(crate) fn dip(dpi: u32, v: i32) -> i32 {
    (v as i64 * dpi as i64 / 96) as i32
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn draw_hit_btn(
    hdc: isize,
    font: isize,
    p: &Palette,
    dpi: u32,
    hover_pt: (i32, i32),
    rc: Rect,
    label: &str,
    bg: u32,
    fg: u32,
    action: Option<HitAction>,
    hits: &mut Vec<HitZone>,
) {
    let interactive = action.is_some();
    let hov = interactive && rc.contains(hover_pt.0, hover_pt.1);
    let fill = if hov && bg == p.pill_bg { p.hover } else { bg };
    let border = if hov { p.accent } else { p.border };
    draw_round_box(hdc, rc, fill, border, dip(dpi, 8));
    let pad_x = dip(dpi, 6);
    let txt_rc = Rect::new(
        rc.left + pad_x,
        rc.top,
        (rc.width() - pad_x * 2).max(12),
        rc.height(),
    );
    draw_text(
        hdc,
        font,
        fg,
        label,
        txt_rc,
        DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
    );
    if let Some(act) = action {
        hits.push(HitZone {
            rect: rc,
            action: act,
        });
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn draw_action_btn(
    hdc: isize,
    font: isize,
    p: &Palette,
    dpi: u32,
    hover_pt: (i32, i32),
    rc: Rect,
    label: &str,
    bg: u32,
    fg: u32,
    action: Option<ToolsAction>,
    hits: &mut Vec<HitZone>,
) {
    draw_hit_btn(
        hdc,
        font,
        p,
        dpi,
        hover_pt,
        rc,
        label,
        bg,
        fg,
        action.map(HitAction::Tools),
        hits,
    );
}

/// Deduplicated ConsentStore row collapsing repeated Win32 paths (e.g. 4x `Discord.exe`) into 1 row.
#[derive(Debug, Clone)]
pub(crate) struct DedupPrivacyEntry {
    pub entry: PrivacyAccessEntry,
    pub duplicate_count: usize,
}

/// Deduplicates `ConsentStore` entries by `(device, display_name.to_ascii_lowercase())`.
/// Keeps the live active row (preferring `!stale_active_hint`), otherwise an explicit allow/deny row,
/// otherwise the first observed entry.
pub(crate) fn deduplicate_privacy_entries(entries: &[PrivacyAccessEntry]) -> Vec<DedupPrivacyEntry> {
    let mut out: Vec<DedupPrivacyEntry> = Vec::new();
    let score = |e: &PrivacyAccessEntry| -> u8 {
        if e.active_now && !e.stale_active_hint {
            4
        } else if e.active_now {
            3
        } else if e.allowed.is_some() {
            2
        } else {
            1
        }
    };
    for e in entries {
        let key_name = e.display_name.trim().to_ascii_lowercase();
        if let Some(existing) = out.iter_mut().find(|d| {
            d.entry.device == e.device
                && d.entry.display_name.trim().to_ascii_lowercase() == key_name
        }) {
            existing.duplicate_count += 1;
            if score(e) > score(&existing.entry) {
                existing.entry = e.clone();
            }
        } else {
            out.push(DedupPrivacyEntry {
                entry: e.clone(),
                duplicate_count: 1,
            });
        }
    }
    out
}

/// Draws a card title followed by a crisp geometric `14 DIP` info circle inside a `24×24 DIP` tip target.
#[allow(clippy::too_many_arguments)]
pub(crate) fn draw_heading_with_tip(
    hdc: isize,
    canvas: PixelCanvas,
    font: isize,
    p: &Palette,
    dpi: u32,
    hover_pt: (i32, i32),
    x: i32,
    y: i32,
    max_w: i32,
    h: i32,
    title: &str,
    tip_key: TipKey,
    tips: &mut Vec<TipZone>,
) {
    let icon_zone = dip(dpi, 24);
    let icon_gap = dip(dpi, 4);
    let text_max = (max_w - icon_zone - icon_gap).max(60);
    let measured = measure_text_width(hdc, font, title).min(text_max);
    draw_text(
        hdc,
        font,
        p.text,
        title,
        Rect::new(x, y, text_max, h),
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
    );
    let ix = x + measured + icon_gap;
    if ix + icon_zone <= x + max_w + dip(dpi, 4) {
        let irc = Rect::new(ix, y + (h - icon_zone) / 2, icon_zone, icon_zone);
        let hov = irc.contains(hover_pt.0, hover_pt.1);
        draw_info_icon(
            hdc,
            canvas,
            irc.left + icon_zone / 2,
            irc.top + icon_zone / 2,
            dip(dpi, 7).max(5),
            hov,
            p,
        );
        tips.push(TipZone {
            rect: irc,
            key: tip_key,
            is_icon: true,
        });
    }
}

/// Renders the `System -> Tools` ("Инструменты") panel with a pinned 3-pill sub-mode header strip
/// and a scrollable body for `System`, `FsPrivacy`, or `Diagnostics` at 0.0 MiB GPU VRAM.
#[allow(clippy::too_many_arguments)]
pub(crate) fn paint(
    state: &mut ToolsState,
    hdc: isize,
    canvas: PixelCanvas,
    area: Rect,
    p: &Palette,
    f_sub: isize,
    f_body: isize,
    f_small: isize,
    f_mono_s: isize,
    dpi: u32,
    lang: Lang,
    hover_pt: (i32, i32),
    hits: &mut Vec<HitZone>,
    tips: &mut Vec<TipZone>,
) {
    let gap = dip(dpi, 10);
    let pad = dip(dpi, 10);
    let rad = dip(dpi, 10);
    let hdr_h = dip(dpi, 44);

    // ---- Pinned 0. Header Strip with 3 Sub-Mode Pills + Awake Badge + Refresh ----
    let strip_rc = Rect::new(area.left, area.top, area.width(), hdr_h);
    draw_round_box(hdc, strip_rc, p.surface, p.border, rad);
    draw_top_specular(hdc, strip_rc, p.specular, rad);

    let ref_w = dip(dpi, 104);
    let ref_rc = Rect::new(
        strip_rc.right - pad - ref_w,
        strip_rc.top + (hdr_h - dip(dpi, 28)) / 2,
        ref_w,
        dip(dpi, 28),
    );
    draw_action_btn(
        hdc,
        f_small,
        p,
        dpi,
        hover_pt,
        ref_rc,
        if state.is_active_section_loading() {
            tr(lang, "Скан...", "Scanning...")
        } else {
            tr(lang, "Обновить", "Refresh")
        },
        p.pill_bg,
        p.cyan,
        Some(ToolsAction::Refresh),
        hits,
    );

    let awake_badge_w = if state.is_awake() { dip(dpi, 118) } else { 0 };
    if state.is_awake() {
        let ab_rc = Rect::new(
            ref_rc.left - dip(dpi, 8) - awake_badge_w,
            strip_rc.top + (hdr_h - dip(dpi, 22)) / 2,
            awake_badge_w,
            dip(dpi, 22),
        );
        draw_round_box(hdc, ab_rc, p.green, p.green, dip(dpi, 6));
        draw_text(
            hdc,
            f_mono_s,
            contrasting_ink(p.green),
            tr(lang, "НЕ СПАТЬ: ВКЛ", "AWAKE: ON"),
            ab_rc,
            DT_CENTER | DT_VCENTER | DT_SINGLELINE,
        );
    }

    let right_limit = if awake_badge_w > 0 {
        ref_rc.left - dip(dpi, 16) - awake_badge_w
    } else {
        ref_rc.left - dip(dpi, 10)
    };
    let pills = [
        (
            ToolsSection::System,
            tr(lang, "Система и Защита", "System & Privacy"),
        ),
        (ToolsSection::FsPrivacy, tr(lang, "Файлы и USB", "Files & USB")),
        (
            ToolsSection::Diagnostics,
            tr(lang, "RAM и Автозапуск", "RAM & Autoruns"),
        ),
        (
            ToolsSection::Connectivity,
            tr(lang, "Сеть, Env и Шрифты", "Net, Env & Fonts"),
        ),
    ];
    let pill_gap = dip(dpi, 6);
    let pill_h = dip(dpi, 28);
    let pill_y = strip_rc.top + (hdr_h - pill_h) / 2;
    let avail_w = (right_limit - (strip_rc.left + pad)).max(180);
    let mut widths = [0i32; 4];
    for (i, (_, lbl)) in pills.iter().enumerate() {
        widths[i] = (measure_text_width(hdc, f_small, lbl) + dip(dpi, 22)).max(dip(dpi, 84));
    }
    let total_pills_w: i32 = widths.iter().sum::<i32>() + pill_gap * 3;
    if total_pills_w > avail_w {
        let usable = (avail_w - pill_gap * 3).max(120);
        let sum_raw: i32 = widths.iter().sum::<i32>().max(1);
        for w in &mut widths {
            *w = ((*w as i64 * usable as i64) / sum_raw as i64).max(40) as i32;
        }
    }
    let mut px = strip_rc.left + pad;
    for (i, (sec, lbl)) in pills.iter().enumerate() {
        let active = state.section == *sec;
        let prc = Rect::new(px, pill_y, widths[i], pill_h);
        draw_action_btn(
            hdc,
            f_small,
            p,
            dpi,
            hover_pt,
            prc,
            lbl,
            if active { p.accent } else { p.pill_bg },
            if active {
                contrasting_ink(p.accent)
            } else {
                p.text
            },
            Some(ToolsAction::SetSection(*sec)),
            hits,
        );
        px = prc.right + pill_gap;
    }

    let cards_top = strip_rc.bottom + gap;
    let cards_area = Rect::new(
        area.left,
        cards_top,
        area.width(),
        (area.bottom - cards_top).max(120),
    );

    let clipped_canvas = canvas.clipped(cards_area);
    match state.section {
        ToolsSection::System => {
            paint_system_cards(
                state, hdc, clipped_canvas, cards_area, p, f_sub, f_body, f_small, f_mono_s, dpi, lang,
                hover_pt, hits, tips,
            );
        }
        ToolsSection::FsPrivacy => {
            crate::privacy_panel::paint(
                state, hdc, clipped_canvas, cards_area, p, f_sub, f_body, f_small, f_mono_s, dpi, lang,
                hover_pt, hits, tips,
            );
        }
        ToolsSection::Diagnostics => {
            paint_diagnostics_cards(
                state, hdc, clipped_canvas, cards_area, p, f_sub, f_body, f_small, f_mono_s, dpi, lang,
                hover_pt, hits, tips,
            );
        }
        ToolsSection::Connectivity => {
            paint_connectivity_cards(
                state, hdc, clipped_canvas, cards_area, p, f_sub, f_body, f_small, f_mono_s, dpi, lang,
                hover_pt, hits, tips,
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn paint_connectivity_cards(
    state: &mut ToolsState,
    hdc: isize,
    canvas: PixelCanvas,
    area: Rect,
    p: &Palette,
    f_sub: isize,
    f_body: isize,
    f_small: isize,
    f_mono_s: isize,
    dpi: u32,
    lang: Lang,
    hover_pt: (i32, i32),
    hits: &mut Vec<HitZone>,
    tips: &mut Vec<TipZone>,
) {
    let gap = dip(dpi, 10);
    let pad = dip(dpi, 12);
    let rad = dip(dpi, 10);
    let row_h = dip(dpi, 28);
    let row_gap = dip(dpi, 4);

    let wifi_rows = state.conn_snapshot.wifi.len().min(6);
    let wifi_body = if wifi_rows > 0 {
        wifi_rows as i32 * (row_h + row_gap)
    } else {
        dip(dpi, 28)
    };
    let wifi_h = dip(dpi, 54) + wifi_body + pad;

    let bt_devs = state.conn_snapshot.bt.devices.len().min(6);
    let bt_body = if bt_devs > 0 {
        bt_devs as i32 * (row_h + row_gap)
    } else {
        dip(dpi, 28)
    };
    let bt_h = dip(dpi, 54) + bt_body + pad;

    let vpn_rows = state.conn_snapshot.vpns.len().min(6);
    let vpn_body = if vpn_rows > 0 {
        vpn_rows as i32 * (row_h + row_gap)
    } else {
        dip(dpi, 28)
    };
    let vpn_h = dip(dpi, 54) + vpn_body + pad;

    let active_envs = match state.env_scope {
        EnvScope::User => &state.conn_snapshot.env_user,
        EnvScope::System => &state.conn_snapshot.env_sys,
    };
    let env_rows = active_envs.len().min(10);
    let env_body = if env_rows > 0 {
        env_rows as i32 * (row_h + row_gap)
    } else {
        dip(dpi, 28)
    };
    let env_h = dip(dpi, 54) + env_body + pad;

    let user_fonts: Vec<&FontEntry> = state
        .conn_snapshot
        .fonts
        .iter()
        .filter(|f| f.scope == "user")
        .collect();
    let sys_fonts_count = state.conn_snapshot.fonts.len().saturating_sub(user_fonts.len());
    let mut font_display: Vec<&FontEntry> = user_fonts.iter().copied().take(8).collect();
    if font_display.len() < 10 {
        let rem = 10 - font_display.len();
        font_display.extend(
            state
                .conn_snapshot
                .fonts
                .iter()
                .filter(|f| f.scope == "system")
                .take(rem),
        );
    }
    let font_rows = font_display.len();
    let font_body = if font_rows > 0 {
        font_rows as i32 * (row_h + row_gap)
    } else {
        dip(dpi, 28)
    };
    let font_h = dip(dpi, 56) + font_body + pad;

    let total_nat_h = wifi_h + gap + bt_h + gap + vpn_h + gap + env_h + gap + font_h + dip(dpi, 12);
    let max_scroll = (total_nat_h - area.height()).max(0);
    state.max_scroll = max_scroll;
    state.scroll = state.scroll.clamp(0, max_scroll);

    let sb_reserve = if max_scroll > 0 { dip(dpi, 10) } else { 0 };
    let content_w = (area.width() - sb_reserve).max(200);
    let clip_rc = Rect::new(area.left, area.top, content_w, area.height());
    let hits_start = hits.len();
    let tips_start = tips.len();
    let clip_rgn = unsafe { CreateRectRgn(clip_rc.left, clip_rc.top, clip_rc.right, clip_rc.bottom) };
    if clip_rgn != 0 {
        unsafe {
            let _ = SelectClipRgn(hdc, clip_rgn);
        }
    }

    let mut cy = area.top - state.scroll;

    // ── Card 1: Wi-Fi (wlanapi.dll) ───────────────────────────────────────────
    let wifi_rc = Rect::new(area.left, cy, content_w, wifi_h);
    draw_round_box(hdc, wifi_rc, p.surface, p.border, rad);
    draw_top_specular(hdc, wifi_rc, p.specular, rad);
    let _ = canvas;
    let btn_h = dip(dpi, 26);
    let scan_w = dip(dpi, 104);
    let disc_w = dip(dpi, 104);
    let scan_rc = Rect::new(wifi_rc.right - pad - scan_w, wifi_rc.top + dip(dpi, 10), scan_w, btn_h);
    let disc_rc = Rect::new(scan_rc.left - dip(dpi, 6) - disc_w, scan_rc.top, disc_w, btn_h);
    draw_action_btn(
        hdc,
        f_small,
        p,
        dpi,
        hover_pt,
        scan_rc,
        tr(lang, "Сканировать", "Scan Wi-Fi"),
        p.accent,
        contrasting_ink(p.accent),
        Some(ToolsAction::WifiScan),
        hits,
    );
    draw_action_btn(
        hdc,
        f_small,
        p,
        dpi,
        hover_pt,
        disc_rc,
        tr(lang, "Отключить", "Disconnect"),
        p.pill_bg,
        p.text,
        Some(ToolsAction::WifiDisconnect),
        hits,
    );
    draw_text(
        hdc,
        f_sub,
        p.text,
        tr(lang, "Wi-Fi сети (нативный wlanapi.dll)", "Wi-Fi Networks (native wlanapi.dll)"),
        Rect::new(wifi_rc.left + pad, wifi_rc.top + dip(dpi, 10), (disc_rc.left - wifi_rc.left - pad * 2).max(0), dip(dpi, 22)),
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
    );
    let mut ry = wifi_rc.top + dip(dpi, 46);
    if wifi_rows == 0 {
        let msg = state.conn_snapshot.wifi_error.as_deref().unwrap_or(tr(
            lang,
            "Wi-Fi адаптер отсутствует или сети не найдены (ПК на Ethernet)",
            "No Wi-Fi adapter or networks found (Ethernet workstation)",
        ));
        draw_text(
            hdc,
            f_small,
            p.muted,
            msg,
            Rect::new(wifi_rc.left + pad, ry, content_w - pad * 2, dip(dpi, 24)),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
    } else {
        for net in state.conn_snapshot.wifi.iter().take(6) {
            let rrc = Rect::new(wifi_rc.left + pad, ry, content_w - pad * 2, row_h);
            draw_round_box(hdc, rrc, p.surface_alt, p.border, dip(dpi, 6));
            let act_w = dip(dpi, 96);
            let act_rc = Rect::new(rrc.right - act_w - dip(dpi, 4), rrc.top + dip(dpi, 2), act_w, row_h - dip(dpi, 4));
            if net.connected {
                draw_round_box(hdc, act_rc, p.green, p.green, dip(dpi, 5));
                draw_text(
                    hdc,
                    f_mono_s,
                    contrasting_ink(p.green),
                    tr(lang, "ПОДКЛЮЧЁН", "CONNECTED"),
                    act_rc,
                    DT_CENTER | DT_VCENTER | DT_SINGLELINE,
                );
            } else if !net.profile_name.is_empty() {
                draw_action_btn(
                    hdc,
                    f_small,
                    p,
                    dpi,
                    hover_pt,
                    act_rc,
                    tr(lang, "Подключить", "Connect"),
                    p.pill_bg,
                    p.text,
                    Some(ToolsAction::WifiConnect(net.profile_name.clone())),
                    hits,
                );
            } else {
                draw_text(
                    hdc,
                    f_mono_s,
                    p.muted,
                    tr(lang, "Нет профиля", "Unsaved"),
                    act_rc,
                    DT_CENTER | DT_VCENTER | DT_SINGLELINE,
                );
            }
            let sec = if net.secured { "WPA" } else { "OPEN" };
            let line = format!("{}  ·  {}%  ·  {sec}", net.ssid, net.signal_pct);
            draw_text(
                hdc,
                f_body,
                p.text,
                &line,
                Rect::new(rrc.left + dip(dpi, 10), rrc.top, act_rc.left - rrc.left - dip(dpi, 16), row_h),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            ry += row_h + row_gap;
        }
    }
    cy += wifi_h + gap;

    // ── Card 2: Bluetooth (BluetoothAPIs.dll) ─────────────────────────────────
    let bt_rc = Rect::new(area.left, cy, content_w, bt_h);
    draw_round_box(hdc, bt_rc, p.surface, p.border, rad);
    draw_top_specular(hdc, bt_rc, p.specular, rad);
    let any_disc = state.conn_snapshot.bt.radios.iter().any(|r| r.discoverable);
    let disc_btn_w = dip(dpi, 152);
    let bt_btn_rc = Rect::new(bt_rc.right - pad - disc_btn_w, bt_rc.top + dip(dpi, 10), disc_btn_w, btn_h);
    if state.conn_snapshot.bt.available {
        draw_action_btn(
            hdc,
            f_small,
            p,
            dpi,
            hover_pt,
            bt_btn_rc,
            if any_disc {
                tr(lang, "Видимость: ВКЛ", "Discoverable: ON")
            } else {
                tr(lang, "Видимость: ВЫКЛ", "Discoverable: OFF")
            },
            if any_disc { p.green } else { p.pill_bg },
            if any_disc { contrasting_ink(p.green) } else { p.text },
            Some(ToolsAction::BtSetDiscoverable(!any_disc)),
            hits,
        );
    }
    let radio_summary = if let Some(r) = state.conn_snapshot.bt.radios.first() {
        format!("Bluetooth · {} ({})", r.name, r.address)
    } else if state.conn_snapshot.bt.available {
        tr(lang, "Bluetooth (адаптер активен)", "Bluetooth (radio active)").to_string()
    } else {
        tr(lang, "Bluetooth (адаптер не обнаружен)", "Bluetooth (no radio detected)").to_string()
    };
    draw_text(
        hdc,
        f_sub,
        p.text,
        &radio_summary,
        Rect::new(bt_rc.left + pad, bt_rc.top + dip(dpi, 10), (bt_btn_rc.left - bt_rc.left - pad * 2).max(0), dip(dpi, 22)),
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
    );
    let mut bry = bt_rc.top + dip(dpi, 46);
    if bt_devs == 0 {
        draw_text(
            hdc,
            f_small,
            p.muted,
            tr(lang, "Сопряжённых Bluetooth-устройств не найдено", "No paired Bluetooth devices found"),
            Rect::new(bt_rc.left + pad, bry, content_w - pad * 2, dip(dpi, 24)),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
    } else {
        for dev in state.conn_snapshot.bt.devices.iter().take(6) {
            let rrc = Rect::new(bt_rc.left + pad, bry, content_w - pad * 2, row_h);
            draw_round_box(hdc, rrc, p.surface_alt, p.border, dip(dpi, 6));
            let badge_w = dip(dpi, 94);
            let brc = Rect::new(rrc.right - badge_w - dip(dpi, 4), rrc.top + dip(dpi, 3), badge_w, row_h - dip(dpi, 6));
            let bcol = if dev.connected { p.green } else { p.pill_bg };
            draw_round_box(hdc, brc, bcol, p.border, dip(dpi, 5));
            draw_text(
                hdc,
                f_mono_s,
                if dev.connected { contrasting_ink(p.green) } else { p.muted },
                if dev.connected { tr(lang, "АКТИВНО", "CONNECTED") } else { tr(lang, "СОПРЯЖЕНО", "PAIRED") },
                brc,
                DT_CENTER | DT_VCENTER | DT_SINGLELINE,
            );
            let line = format!("{}  ·  {}  ·  {}", dev.name, dev.category, dev.address);
            draw_text(
                hdc,
                f_body,
                p.text,
                &line,
                Rect::new(rrc.left + dip(dpi, 10), rrc.top, brc.left - rrc.left - dip(dpi, 16), row_h),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            bry += row_h + row_gap;
        }
    }
    cy += bt_h + gap;

    // ── Card 3: VPN (rasapi32.dll) ────────────────────────────────────────────
    let vpn_rc = Rect::new(area.left, cy, content_w, vpn_h);
    draw_round_box(hdc, vpn_rc, p.surface, p.border, rad);
    draw_top_specular(hdc, vpn_rc, p.specular, rad);
    draw_text(
        hdc,
        f_sub,
        p.text,
        tr(lang, "VPN профили (нативный rasapi32.dll)", "VPN Profiles (native rasapi32.dll)"),
        Rect::new(vpn_rc.left + pad, vpn_rc.top + dip(dpi, 10), content_w - pad * 2, dip(dpi, 22)),
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
    );
    let mut vry = vpn_rc.top + dip(dpi, 46);
    if vpn_rows == 0 {
        draw_text(
            hdc,
            f_small,
            p.muted,
            tr(lang, "VPN-подключения RAS/TUN не настроены", "No RAS/TUN VPN profiles configured"),
            Rect::new(vpn_rc.left + pad, vry, content_w - pad * 2, dip(dpi, 24)),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
    } else {
        for vpn in state.conn_snapshot.vpns.iter().take(6) {
            let rrc = Rect::new(vpn_rc.left + pad, vry, content_w - pad * 2, row_h);
            draw_round_box(hdc, rrc, p.surface_alt, p.border, dip(dpi, 6));
            let act_w = dip(dpi, 108);
            let act_rc = Rect::new(rrc.right - act_w - dip(dpi, 4), rrc.top + dip(dpi, 2), act_w, row_h - dip(dpi, 4));
            if vpn.kind == "ras" {
                draw_action_btn(
                    hdc,
                    f_small,
                    p,
                    dpi,
                    hover_pt,
                    act_rc,
                    if vpn.connected {
                        tr(lang, "Отключить", "Disconnect")
                    } else {
                        tr(lang, "Подключить", "Connect")
                    },
                    if vpn.connected { p.coral } else { p.accent },
                    contrasting_ink(if vpn.connected { p.coral } else { p.accent }),
                    Some(ToolsAction::VpnToggle {
                        name: vpn.name.clone(),
                        connect: !vpn.connected,
                    }),
                    hits,
                );
            } else {
                draw_text(
                    hdc,
                    f_mono_s,
                    if vpn.connected { p.green } else { p.muted },
                    if vpn.connected { "TUN UP" } else { "TUN" },
                    act_rc,
                    DT_CENTER | DT_VCENTER | DT_SINGLELINE,
                );
            }
            let line = format!("{}  ·  {} ({})", vpn.name, vpn.kind.to_ascii_uppercase(), vpn.device);
            draw_text(
                hdc,
                f_body,
                p.text,
                &line,
                Rect::new(rrc.left + dip(dpi, 10), rrc.top, act_rc.left - rrc.left - dip(dpi, 16), row_h),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            vry += row_h + row_gap;
        }
    }
    cy += vpn_h + gap;

    // ── Card 4: Environment Variables (HKCU / HKLM) ───────────────────────────
    let env_rc = Rect::new(area.left, cy, content_w, env_h);
    draw_round_box(hdc, env_rc, p.surface, p.border, rad);
    draw_top_specular(hdc, env_rc, p.specular, rad);
    let scope_w = dip(dpi, 94);
    let sys_btn = Rect::new(env_rc.right - pad - scope_w, env_rc.top + dip(dpi, 10), scope_w, btn_h);
    let usr_btn = Rect::new(sys_btn.left - dip(dpi, 6) - scope_w, sys_btn.top, scope_w, btn_h);
    draw_action_btn(
        hdc,
        f_small,
        p,
        dpi,
        hover_pt,
        usr_btn,
        &format!("User ({})", state.conn_snapshot.env_user.len()),
        if state.env_scope == EnvScope::User { p.accent } else { p.pill_bg },
        if state.env_scope == EnvScope::User { contrasting_ink(p.accent) } else { p.text },
        Some(ToolsAction::EnvSetScope(EnvScope::User)),
        hits,
    );
    draw_action_btn(
        hdc,
        f_small,
        p,
        dpi,
        hover_pt,
        sys_btn,
        &format!("System ({})", state.conn_snapshot.env_sys.len()),
        if state.env_scope == EnvScope::System { p.accent } else { p.pill_bg },
        if state.env_scope == EnvScope::System { contrasting_ink(p.accent) } else { p.text },
        Some(ToolsAction::EnvSetScope(EnvScope::System)),
        hits,
    );
    let env_hdr = if active_envs.len() > 10 {
        let extra = active_envs.len() - 10;
        if lang == Lang::Ru {
            format!("Переменные среды (показано 10 из {}, +{extra} ещё)", active_envs.len())
        } else {
            format!("Environment Variables (showing 10 of {}, +{extra} more)", active_envs.len())
        }
    } else {
        tr(lang, "Переменные среды (PATH / Environment)", "Environment Variables (PATH / Env)")
            .to_string()
    };
    draw_text(
        hdc,
        f_sub,
        p.text,
        &env_hdr,
        Rect::new(env_rc.left + pad, env_rc.top + dip(dpi, 10), (usr_btn.left - env_rc.left - pad * 2).max(0), dip(dpi, 22)),
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
    );
    let mut ery = env_rc.top + dip(dpi, 46);
    if env_rows == 0 {
        draw_text(
            hdc,
            f_small,
            p.muted,
            tr(lang, "Переменные не найдены", "No environment variables found"),
            Rect::new(env_rc.left + pad, ery, content_w - pad * 2, dip(dpi, 24)),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
    } else {
        for ev in active_envs.iter().take(10) {
            let rrc = Rect::new(env_rc.left + pad, ery, content_w - pad * 2, row_h);
            draw_round_box(hdc, rrc, p.surface_alt, p.border, dip(dpi, 6));
            let copy_w = dip(dpi, 112);
            let crc = Rect::new(rrc.right - copy_w - dip(dpi, 4), rrc.top + dip(dpi, 2), copy_w, row_h - dip(dpi, 4));
            draw_action_btn(
                hdc,
                f_small,
                p,
                dpi,
                hover_pt,
                crc,
                tr(lang, "Копировать", "Copy"),
                p.pill_bg,
                p.text,
                Some(ToolsAction::CopyEnvValue {
                    name: ev.name.clone(),
                    value: ev.value.clone(),
                }),
                hits,
            );
            let name_w = dip(dpi, 210).min(((crc.left - rrc.left) / 3).max(60));
            draw_text(
                hdc,
                f_mono_s,
                p.cyan,
                &ev.name,
                Rect::new(rrc.left + dip(dpi, 10), rrc.top, name_w, row_h),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            draw_text(
                hdc,
                f_mono_s,
                p.muted,
                &ev.value,
                Rect::new(rrc.left + dip(dpi, 16) + name_w, rrc.top, (crc.left - rrc.left - name_w - dip(dpi, 22)).max(60), row_h),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            ery += row_h + row_gap;
        }
    }
    cy += env_h + gap;

    // ── Card 5: Installed Fonts (System + User + COM Installer) ───────────────
    let font_rc = Rect::new(area.left, cy, content_w, font_h);
    draw_round_box(hdc, font_rc, p.surface, p.border, rad);
    draw_top_specular(hdc, font_rc, p.specular, rad);
    let inst_w = dip(dpi, 132);
    let open_w = dip(dpi, 118);
    let inst_rc = Rect::new(font_rc.right - pad - inst_w, font_rc.top + dip(dpi, 10), inst_w, btn_h);
    let open_rc = Rect::new(inst_rc.left - dip(dpi, 6) - open_w, inst_rc.top, open_w, btn_h);
    draw_action_btn(
        hdc,
        f_small,
        p,
        dpi,
        hover_pt,
        inst_rc,
        tr(lang, "+ Установить шрифт", "+ Install Font"),
        p.accent,
        contrasting_ink(p.accent),
        Some(ToolsAction::FontsInstallPick),
        hits,
    );
    draw_action_btn(
        hdc,
        f_small,
        p,
        dpi,
        hover_pt,
        open_rc,
        tr(lang, "Папка шрифтов", "Fonts Folder"),
        p.pill_bg,
        p.text,
        Some(ToolsAction::FontsOpenFolder { user: false }),
        hits,
    );
    let font_extra = state.conn_snapshot.fonts.len().saturating_sub(font_rows);
    let font_hdr = if lang == Lang::Ru {
        if font_extra > 0 {
            format!(
                "Шрифты Windows ({} всего: {} сист., {} польз. · +{font_extra} ещё)",
                state.conn_snapshot.fonts.len(),
                sys_fonts_count,
                user_fonts.len()
            )
        } else {
            format!(
                "Шрифты Windows ({} всего: {} сист., {} польз.)",
                state.conn_snapshot.fonts.len(),
                sys_fonts_count,
                user_fonts.len()
            )
        }
    } else if font_extra > 0 {
        format!(
            "Windows Fonts ({} total: {} system, {} user · +{font_extra} more)",
            state.conn_snapshot.fonts.len(),
            sys_fonts_count,
            user_fonts.len()
        )
    } else {
        format!(
            "Windows Fonts ({} total: {} system, {} user)",
            state.conn_snapshot.fonts.len(),
            sys_fonts_count,
            user_fonts.len()
        )
    };
    draw_text(
        hdc,
        f_sub,
        p.text,
        &font_hdr,
        Rect::new(font_rc.left + pad, font_rc.top + dip(dpi, 10), (open_rc.left - font_rc.left - pad * 2).max(0), dip(dpi, 22)),
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
    );
    let mut fry = font_rc.top + dip(dpi, 48);
    if font_rows == 0 {
        draw_text(
            hdc,
            f_small,
            p.muted,
            tr(lang, "Шрифты ещё не просканированы", "Fonts not scanned yet"),
            Rect::new(font_rc.left + pad, fry, content_w - pad * 2, dip(dpi, 24)),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
    } else {
        for fe in font_display {
            let rrc = Rect::new(font_rc.left + pad, fry, content_w - pad * 2, row_h);
            draw_round_box(hdc, rrc, p.surface_alt, p.border, dip(dpi, 6));
            let act_w = dip(dpi, 84);
            let act_rc = Rect::new(rrc.right - act_w - dip(dpi, 4), rrc.top + dip(dpi, 2), act_w, row_h - dip(dpi, 4));
            if fe.scope == "user" {
                draw_action_btn(
                    hdc,
                    f_small,
                    p,
                    dpi,
                    hover_pt,
                    act_rc,
                    tr(lang, "Удалить", "Remove"),
                    p.coral,
                    contrasting_ink(p.coral),
                    Some(ToolsAction::FontUninstall(fe.name.clone())),
                    hits,
                );
            } else {
                draw_text(
                    hdc,
                    f_mono_s,
                    p.muted,
                    "SYSTEM",
                    act_rc,
                    DT_CENTER | DT_VCENTER | DT_SINGLELINE,
                );
            }
            let kb = (fe.bytes / 1024).max(1);
            let badge = if fe.scope == "user" { "USR" } else { "SYS" };
            let line = format!("[{badge}] {}  ·  {kb} KiB", fe.name);
            draw_text(
                hdc,
                f_body,
                p.text,
                &line,
                Rect::new(rrc.left + dip(dpi, 10), rrc.top, act_rc.left - rrc.left - dip(dpi, 16), row_h),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            fry += row_h + row_gap;
        }
    }

    clip_hits_to_rect(hits, hits_start, clip_rc);
    clip_tips_to_rect(tips, tips_start, clip_rc);
    if clip_rgn != 0 {
        unsafe {
            let _ = SelectClipRgn(hdc, 0);
            let _ = DeleteObject(clip_rgn);
        }
    }
    if max_scroll > 0 {
        let sb_x = area.right - dip(dpi, 6);
        draw_scrollbar(
            hdc,
            Rect::new(sb_x, area.top, dip(dpi, 4), area.height()),
            state.scroll as usize,
            area.height() as usize,
            total_nat_h as usize,
            p.track,
            p.border,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn paint_system_cards(
    state: &mut ToolsState,
    hdc: isize,
    canvas: PixelCanvas,
    area: Rect,
    p: &Palette,
    f_sub: isize,
    f_body: isize,
    f_small: isize,
    f_mono_s: isize,
    dpi: u32,
    lang: Lang,
    hover_pt: (i32, i32),
    hits: &mut Vec<HitZone>,
    tips: &mut Vec<TipZone>,
) {
    let gap = dip(dpi, 10);
    let pad = dip(dpi, 12);
    let rad = dip(dpi, 10);
    let row_h = dip(dpi, 28);
    let row_gap = dip(dpi, 4);

    // Responsive File Locksmith stacking when narrow (< 526 DIP)
    let stack_locksmith = area.width() < dip(dpi, 526);
    let lock_extra_h = if stack_locksmith { dip(dpi, 36) } else { 0 };
    let lock_rows_n = state.locksmith_holders.len().min(4);
    let lock_body_h = if lock_rows_n > 0 {
        (lock_rows_n as i32) * row_h + ((lock_rows_n as i32) - 1) * row_gap
    } else {
        dip(dpi, 24)
    };
    let card1_h = dip(dpi, 76) + lock_extra_h + lock_body_h + dip(dpi, 10);

    let dedup_priv = deduplicate_privacy_entries(&state.snapshot.privacy.entries);
    let priv_rows_n = dedup_priv.len().min(5);
    let priv_extra_more_h = if dedup_priv.len() > 5 { dip(dpi, 20) } else { 0 };
    let priv_body_h = if priv_rows_n > 0 {
        (priv_rows_n as i32) * row_h + ((priv_rows_n as i32) - 1) * row_gap
    } else {
        dip(dpi, 24)
    };
    let card2_h = dip(dpi, 46) + priv_body_h + priv_extra_more_h + dip(dpi, 10);

    let card3_h = dip(dpi, 122);

    let hung_rows_n = state.snapshot.hung_windows.len().min(4);
    let hung_body_h = if hung_rows_n > 0 {
        (hung_rows_n as i32) * row_h + ((hung_rows_n as i32) - 1) * row_gap
    } else {
        dip(dpi, 24)
    };
    let card4_h = dip(dpi, 42) + hung_body_h + dip(dpi, 10);

    let total_nat_h = card1_h + gap + card2_h + gap + card3_h + gap + card4_h + dip(dpi, 4);
    let max_scroll = (total_nat_h - area.height()).max(0);
    state.max_scroll = max_scroll;
    state.scroll = state.scroll.clamp(0, max_scroll);

    let sb_gutter = if max_scroll > 0 { dip(dpi, 10) } else { 0 };
    let clip_rc = Rect::new(
        area.left,
        area.top,
        (area.width() - sb_gutter).max(200),
        area.height(),
    );
    let clip_rgn = unsafe { CreateRectRgn(clip_rc.left, clip_rc.top, clip_rc.right, clip_rc.bottom) };
    if clip_rgn != 0 {
        unsafe {
            let _ = SelectClipRgn(hdc, clip_rgn);
        }
    }
    let hits_start = hits.len();
    let tips_start = tips.len();
    let mut cur_y = area.top - state.scroll;

    // ---- Card 1: File Locksmith + Force Delete ----
    let c1_rc = Rect::new(clip_rc.left, cur_y, clip_rc.width(), card1_h);
    draw_round_box(hdc, c1_rc, p.surface, p.border, rad);
    draw_top_specular(hdc, c1_rc, p.specular, rad);

    let c1_hint = if state.locksmith_holders.len() > 4 {
        format!(
            "{}: {} (+{})",
            tr(lang, "блокировок", "locks"),
            state.locksmith_holders.len(),
            state.locksmith_holders.len() - 4
        )
    } else {
        tr(
            lang,
            "Перетащите файл в окно или нажмите Ctrl+V",
            "Drag & Drop a file here or press Ctrl+V",
        )
        .to_string()
    };
    let c1_hint_w = (measure_text_width(hdc, f_mono_s, &c1_hint) + dip(dpi, 12))
        .min((c1_rc.width() * 44) / 100);
    draw_text(
        hdc,
        f_mono_s,
        p.muted,
        &c1_hint,
        Rect::new(
            c1_rc.right - pad - c1_hint_w,
            c1_rc.top + dip(dpi, 8),
            c1_hint_w,
            dip(dpi, 20),
        ),
        DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
    );
    draw_heading_with_tip(
        hdc,
        canvas,
        f_sub,
        p,
        dpi,
        hover_pt,
        c1_rc.left + pad,
        c1_rc.top + dip(dpi, 8),
        (c1_rc.width() - pad * 2 - c1_hint_w - dip(dpi, 10)).max(120),
        dip(dpi, 20),
        tr(lang, "Кто держит файл", "File Locksmith"),
        TipKey::FileLocksmith,
        tips,
    );

    // Path input box + 3 action buttons (stacks below input when narrow < 526 DIP)
    let row1_y = c1_rc.top + dip(dpi, 34);
    let row1_h = dip(dpi, 30);
    let btn_gap = dip(dpi, 6);
    let has_path = !state.locksmith_path.trim().is_empty();

    let (input_rc, paste_rc, check_rc, posix_rc) = if stack_locksmith {
        let in_rc = Rect::new(c1_rc.left + pad, row1_y, c1_rc.width() - pad * 2, row1_h);
        let by = row1_y + row1_h + dip(dpi, 6);
        let bw = (c1_rc.width() - pad * 2 - btn_gap * 2) / 3;
        (
            in_rc,
            Rect::new(c1_rc.left + pad, by, bw, row1_h),
            Rect::new(c1_rc.left + pad + bw + btn_gap, by, bw, row1_h),
            Rect::new(
                c1_rc.left + pad + (bw + btn_gap) * 2,
                by,
                c1_rc.right - pad - (c1_rc.left + pad + (bw + btn_gap) * 2),
                row1_h,
            ),
        )
    } else {
        let posix_w = dip(dpi, 138);
        let check_w = dip(dpi, 112);
        let paste_w = dip(dpi, 90);
        let prc = Rect::new(c1_rc.right - pad - posix_w, row1_y, posix_w, row1_h);
        let crc = Rect::new(prc.left - btn_gap - check_w, row1_y, check_w, row1_h);
        let pastec = Rect::new(crc.left - btn_gap - paste_w, row1_y, paste_w, row1_h);
        let in_w = (pastec.left - c1_rc.left - pad - dip(dpi, 8)).max(dip(dpi, 140));
        (Rect::new(c1_rc.left + pad, row1_y, in_w, row1_h), pastec, crc, prc)
    };
    draw_round_box(
        hdc,
        input_rc,
        p.track,
        if has_path { p.accent } else { p.border },
        dip(dpi, 7),
    );
    let path_display = if state.locksmith_path.is_empty() {
        tr(
            lang,
            "Путь к файлу (введите, Ctrl+V или перетащите файл)...",
            "File path (type, Ctrl+V, or drag & drop a file)...",
        )
        .to_string()
    } else {
        format!("{}|", state.locksmith_path)
    };
    draw_text(
        hdc,
        f_mono_s,
        if state.locksmith_path.is_empty() {
            p.muted
        } else {
            p.text
        },
        &path_display,
        Rect::new(
            input_rc.left + dip(dpi, 10),
            input_rc.top,
            (input_rc.width() - dip(dpi, 16)).max(40),
            row1_h,
        ),
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
    );

    draw_action_btn(
        hdc,
        f_small,
        p,
        dpi,
        hover_pt,
        paste_rc,
        tr(lang, "Вставить", "Paste"),
        p.pill_bg,
        p.cyan,
        Some(ToolsAction::PastePath),
        hits,
    );
    draw_action_btn(
        hdc,
        f_small,
        p,
        dpi,
        hover_pt,
        check_rc,
        if state.locksmith_scanning {
            tr(lang, "Поиск...", "Checking...")
        } else {
            tr(lang, "Проверить", "Check Locks")
        },
        if has_path && !state.locksmith_scanning {
            p.accent
        } else {
            p.pill_bg
        },
        if has_path && !state.locksmith_scanning {
            p.accent_ink
        } else {
            p.muted
        },
        if has_path && !state.locksmith_scanning {
            Some(ToolsAction::CheckLocks)
        } else {
            None
        },
        hits,
    );
    draw_action_btn(
        hdc,
        f_small,
        p,
        dpi,
        hover_pt,
        posix_rc,
        tr(lang, "Принуд. удалить", "Force Delete"),
        if has_path { p.coral } else { p.track },
        if has_path {
            contrasting_ink(p.coral)
        } else {
            p.muted
        },
        if has_path {
            Some(ToolsAction::RequestPosixDelete)
        } else {
            None
        },
        hits,
    );
    tips.push(TipZone {
        rect: posix_rc,
        key: TipKey::PosixDelete,
        is_icon: false,
    });

    // Card 1 results area
    let res_y = c1_rc.top + dip(dpi, 72) + lock_extra_h;
    let inner_w = c1_rc.width() - pad * 2;
    if state.locksmith_scanning {
        draw_text(
            hdc,
            f_small,
            p.cyan,
            tr(
                lang,
                "Проверка открытых дескрипторов через Restart Manager (rstrtmgr.dll)...",
                "Inspecting open file locks via Restart Manager (rstrtmgr.dll)...",
            ),
            Rect::new(c1_rc.left + pad, res_y, inner_w, dip(dpi, 22)),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
    } else if let Some(ref err) = state.locksmith_error {
        draw_text(
            hdc,
            f_small,
            p.coral,
            err,
            Rect::new(c1_rc.left + pad, res_y, inner_w, dip(dpi, 22)),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
    } else if !state.locksmith_holders.is_empty() {
        let self_pid = std::process::id();
        let kill_w = dip(dpi, 110);
        for (i, h) in state.locksmith_holders.iter().take(4).enumerate() {
            let ry = res_y + (i as i32) * (row_h + row_gap);
            let rrc = Rect::new(c1_rc.left + pad, ry, inner_w, row_h);
            draw_round_box(hdc, rrc, p.surface_alt, p.border, dip(dpi, 6));

            let proc_name = if h.app_name.trim().is_empty() {
                format!("PID {}", h.pid)
            } else {
                h.app_name.clone()
            };
            let prot = is_protected_process(h.pid, self_pid, &proc_name);
            let btn_rc = Rect::new(
                rrc.right - dip(dpi, 4) - kill_w,
                rrc.top + dip(dpi, 3),
                kill_w,
                row_h - dip(dpi, 6),
            );
            let svc_suffix = if h.service_name.is_empty() {
                String::new()
            } else {
                format!(" · {}", h.service_name)
            };
            let row_lbl = format!("{} (PID {}) [{}]{svc_suffix}", proc_name, h.pid, h.app_type);
            draw_text(
                hdc,
                f_mono_s,
                p.text,
                &row_lbl,
                Rect::new(
                    rrc.left + dip(dpi, 10),
                    rrc.top,
                    (btn_rc.left - rrc.left - dip(dpi, 16)).max(80),
                    row_h,
                ),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            if prot {
                draw_action_btn(
                    hdc,
                    f_mono_s,
                    p,
                    dpi,
                    hover_pt,
                    btn_rc,
                    tr(lang, "Защищён", "Protected"),
                    p.track,
                    p.muted,
                    None,
                    hits,
                );
            } else {
                draw_action_btn(
                    hdc,
                    f_small,
                    p,
                    dpi,
                    hover_pt,
                    btn_rc,
                    tr(lang, "Закрыть PID", "End PID"),
                    p.coral,
                    contrasting_ink(p.coral),
                    Some(ToolsAction::KillLockHolder {
                        pid: h.pid,
                        name: proc_name,
                    }),
                    hits,
                );
            }
        }
    } else if state.locksmith_checked {
        draw_text(
            hdc,
            f_small,
            p.green,
            tr(
                lang,
                "Файл свободен — блокировок не найдено",
                "No locks detected — file is free",
            ),
            Rect::new(c1_rc.left + pad, res_y, inner_w, dip(dpi, 22)),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
    } else {
        draw_text(
            hdc,
            f_small,
            p.muted,
            tr(
                lang,
                "Укажите локальный путь или перетащите файл, чтобы узнать, какой процесс его держит",
                "Enter a local path or drop a file to identify holding processes or POSIX-unlink it",
            ),
            Rect::new(c1_rc.left + pad, res_y, inner_w, dip(dpi, 22)),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
    }
    cur_y += card1_h + gap;

    // ---- Card 2: Privacy — Microphone & Camera ----
    let c2_rc = Rect::new(clip_rc.left, cur_y, clip_rc.width(), card2_h);
    draw_round_box(hdc, c2_rc, p.surface, p.border, rad);
    draw_top_specular(hdc, c2_rc, p.specular, rad);

    let cam_pill_w = dip(dpi, 148);
    let mic_pill_w = dip(dpi, 166);
    let pill_h = dip(dpi, 26);
    let pill_y = c2_rc.top + dip(dpi, 9);
    let cam_rc = Rect::new(c2_rc.right - pad - cam_pill_w, pill_y, cam_pill_w, pill_h);
    let mic_rc = Rect::new(cam_rc.left - dip(dpi, 8) - mic_pill_w, pill_y, mic_pill_w, pill_h);

    let mic_state = state.snapshot.privacy.mic_global_allowed;
    let cam_state = state.snapshot.privacy.cam_global_allowed;

    let (mic_lbl, mic_bg, mic_fg, mic_act) = match mic_state {
        Some(true) => (
            tr(lang, "Микрофон: РАЗР", "Mic: ALLOW"),
            p.safety_green_bg,
            p.safety_green_fg,
            Some(ToolsAction::ToggleGlobalPrivacy {
                device: PrivacyDevice::Microphone,
                allow: false,
            }),
        ),
        Some(false) => (
            tr(lang, "Микрофон: ЗАПР", "Mic: DENY"),
            p.coral,
            contrasting_ink(p.coral),
            Some(ToolsAction::ToggleGlobalPrivacy {
                device: PrivacyDevice::Microphone,
                allow: true,
            }),
        ),
        None => (
            tr(lang, "Микрофон: Н/Д", "Mic: N/A"),
            p.track,
            p.muted,
            None,
        ),
    };
    let (cam_lbl, cam_bg, cam_fg, cam_act) = match cam_state {
        Some(true) => (
            tr(lang, "Камера: РАЗР", "Cam: ALLOW"),
            p.safety_green_bg,
            p.safety_green_fg,
            Some(ToolsAction::ToggleGlobalPrivacy {
                device: PrivacyDevice::Webcam,
                allow: false,
            }),
        ),
        Some(false) => (
            tr(lang, "Камера: ЗАПР", "Cam: DENY"),
            p.coral,
            contrasting_ink(p.coral),
            Some(ToolsAction::ToggleGlobalPrivacy {
                device: PrivacyDevice::Webcam,
                allow: true,
            }),
        ),
        None => (
            tr(lang, "Камера: Н/Д", "Cam: N/A"),
            p.track,
            p.muted,
            None,
        ),
    };

    draw_action_btn(
        hdc,
        f_small,
        p,
        dpi,
        hover_pt,
        mic_rc,
        mic_lbl,
        mic_bg,
        mic_fg,
        mic_act,
        hits,
    );
    draw_action_btn(
        hdc,
        f_small,
        p,
        dpi,
        hover_pt,
        cam_rc,
        cam_lbl,
        cam_bg,
        cam_fg,
        cam_act,
        hits,
    );

    draw_heading_with_tip(
        hdc,
        canvas,
        f_sub,
        p,
        dpi,
        hover_pt,
        c2_rc.left + pad,
        c2_rc.top + dip(dpi, 10),
        (mic_rc.left - c2_rc.left - pad - dip(dpi, 10)).max(120),
        dip(dpi, 22),
        tr(lang, "Доступ к микрофону и камере", "Microphone & Camera Access"),
        TipKey::ConsentStore,
        tips,
    );

    let priv_y = c2_rc.top + dip(dpi, 44);
    if dedup_priv.is_empty() {
        draw_text(
            hdc,
            f_small,
            p.muted,
            if state.loading {
                tr(
                    lang,
                    "Проверка доступа приложений к микрофону и камере...",
                    "Scanning microphone & camera access records...",
                )
            } else {
                tr(
                    lang,
                    "Записей доступа приложений к микрофону и камере не найдено",
                    "No microphone or camera application access records found",
                )
            },
            Rect::new(c2_rc.left + pad, priv_y, inner_w, dip(dpi, 22)),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
    } else {
        let dev_badge_w = dip(dpi, 48);
        let live_badge_w = dip(dpi, 48);
        let toggle_w = dip(dpi, 114);
        for (i, dedup) in dedup_priv.iter().take(5).enumerate() {
            let entry = &dedup.entry;
            let ry = priv_y + (i as i32) * (row_h + row_gap);
            let rrc = Rect::new(c2_rc.left + pad, ry, inner_w, row_h);
            draw_round_box(hdc, rrc, p.surface_alt, p.border, dip(dpi, 6));

            let (dev_tag, dev_col) = match entry.device {
                PrivacyDevice::Microphone => ("[MIC]", p.cyan),
                PrivacyDevice::Webcam => ("[CAM]", p.violet),
            };
            let badge_rc = Rect::new(
                rrc.left + dip(dpi, 6),
                rrc.top + (row_h - dip(dpi, 18)) / 2,
                dev_badge_w,
                dip(dpi, 18),
            );
            draw_round_box(hdc, badge_rc, p.track, dev_col, dip(dpi, 4));
            draw_text(
                hdc,
                f_mono_s,
                dev_col,
                dev_tag,
                badge_rc,
                DT_CENTER | DT_VCENTER | DT_SINGLELINE,
            );

            let mut name_x = badge_rc.right + dip(dpi, 8);
            if entry.active_now {
                let live_bg = if entry.stale_active_hint {
                    p.warm
                } else {
                    p.coral
                };
                let live_rc = Rect::new(
                    name_x,
                    rrc.top + (row_h - dip(dpi, 18)) / 2,
                    live_badge_w,
                    dip(dpi, 18),
                );
                draw_round_box(hdc, live_rc, live_bg, live_bg, dip(dpi, 4));
                draw_text(
                    hdc,
                    f_mono_s,
                    contrasting_ink(live_bg),
                    if entry.stale_active_hint { "LIVE*" } else { "LIVE" },
                    live_rc,
                    DT_CENTER | DT_VCENTER | DT_SINGLELINE,
                );
                name_x = live_rc.right + dip(dpi, 8);
            }

            let btn_rc = Rect::new(
                rrc.right - dip(dpi, 4) - toggle_w,
                rrc.top + dip(dpi, 3),
                toggle_w,
                row_h - dip(dpi, 6),
            );
            let (btn_lbl, btn_bg, btn_fg, row_act) = match entry.allowed {
                Some(true) => (
                    tr(lang, "Разрешено", "Allowed"),
                    p.safety_green_bg,
                    p.safety_green_fg,
                    Some(ToolsAction::ToggleAppPrivacy {
                        device: entry.device,
                        app_key: entry.app_key.clone(),
                        allow: false,
                    }),
                ),
                Some(false) => (
                    tr(lang, "Запрещено", "Denied"),
                    p.coral,
                    contrasting_ink(p.coral),
                    Some(ToolsAction::ToggleAppPrivacy {
                        device: entry.device,
                        app_key: entry.app_key.clone(),
                        allow: true,
                    }),
                ),
                None => (
                    tr(lang, "По умолч.", "Default"),
                    p.track,
                    p.muted,
                    None,
                ),
            };
            draw_action_btn(
                hdc,
                f_small,
                p,
                dpi,
                hover_pt,
                btn_rc,
                btn_lbl,
                btn_bg,
                btn_fg,
                row_act,
                hits,
            );

            let dup_suffix = if dedup.duplicate_count > 1 {
                format!(" ×{}", dedup.duplicate_count)
            } else {
                String::new()
            };
            let app_label = if entry.non_packaged {
                format!("{} (Win32){dup_suffix}", entry.display_name)
            } else {
                format!("{}{dup_suffix}", entry.display_name)
            };
            draw_text(
                hdc,
                f_small,
                p.text,
                &app_label,
                Rect::new(
                    name_x,
                    rrc.top,
                    (btn_rc.left - name_x - dip(dpi, 10)).max(80),
                    row_h,
                ),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
        }
        if dedup_priv.len() > 5 {
            let more_y = priv_y + 5 * (row_h + row_gap);
            let more_txt = format!(
                "{}: {} (+{} {})",
                tr(lang, "Всего уникальных приложений", "Total unique apps"),
                dedup_priv.len(),
                dedup_priv.len() - 5,
                tr(lang, "скрыто", "more"),
            );
            draw_text(
                hdc,
                f_mono_s,
                p.muted,
                &more_txt,
                Rect::new(c2_rc.left + pad, more_y, inner_w, dip(dpi, 18)),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
        }
    }
    cur_y += card2_h + gap;

    // ---- Card 3: Power, Keep Awake, UEFI BIOS / WinRE & Servicing ----
    let c3_rc = Rect::new(clip_rc.left, cur_y, clip_rc.width(), card3_h);
    draw_round_box(hdc, c3_rc, p.surface, p.border, rad);
    draw_top_specular(hdc, c3_rc, p.specular, rad);

    draw_heading_with_tip(
        hdc,
        canvas,
        f_sub,
        p,
        dpi,
        hover_pt,
        c3_rc.left + pad,
        c3_rc.top + dip(dpi, 8),
        inner_w,
        dip(dpi, 20),
        tr(lang, "Питание, Не спать и загрузка", "Power, Keep Awake & Firmware"),
        TipKey::Awake,
        tips,
    );

    // Row 1: 5 action buttons (including 1-click Color Picker -> rustwin-palette --color)
    let p_btn_y = c3_rc.top + dip(dpi, 34);
    let p_btn_h = dip(dpi, 30);
    let p_gap = dip(dpi, 8);
    let p_btn_w = (inner_w - p_gap * 4) / 5;

    let b1 = Rect::new(c3_rc.left + pad, p_btn_y, p_btn_w, p_btn_h);
    let b2 = Rect::new(b1.right + p_gap, p_btn_y, p_btn_w, p_btn_h);
    let b3 = Rect::new(b2.right + p_gap, p_btn_y, p_btn_w, p_btn_h);
    let b4 = Rect::new(b3.right + p_gap, p_btn_y, p_btn_w, p_btn_h);
    let b5 = Rect::new(
        b4.right + p_gap,
        p_btn_y,
        c3_rc.right - pad - (b4.right + p_gap),
        p_btn_h,
    );

    let awake_on = state.is_awake();
    draw_action_btn(
        hdc,
        f_small,
        p,
        dpi,
        hover_pt,
        b1,
        if awake_on {
            tr(lang, "Не спать: ВКЛ", "Awake: ON")
        } else {
            tr(lang, "Не спать: ВЫКЛ", "Awake: OFF")
        },
        if awake_on { p.green } else { p.pill_bg },
        if awake_on {
            contrasting_ink(p.green)
        } else {
            p.text
        },
        Some(ToolsAction::ToggleAwake),
        hits,
    );
    draw_action_btn(
        hdc,
        f_small,
        p,
        dpi,
        hover_pt,
        b2,
        tr(lang, "Погасить экраны", "Monitors Off"),
        p.pill_bg,
        p.cyan,
        Some(ToolsAction::TurnMonitorsOff),
        hits,
    );
    draw_action_btn(
        hdc,
        f_small,
        p,
        dpi,
        hover_pt,
        b3,
        tr(lang, "Пипетка цвета", "Color Picker"),
        p.pill_bg,
        p.violet,
        Some(ToolsAction::LaunchColorPicker),
        hits,
    );
    let uefi_ok = state.snapshot.is_uefi;
    draw_action_btn(
        hdc,
        f_small,
        p,
        dpi,
        hover_pt,
        b4,
        tr(lang, "В UEFI BIOS", "UEFI BIOS"),
        if uefi_ok { p.pill_bg } else { p.track },
        if uefi_ok { p.warm } else { p.muted },
        if uefi_ok {
            Some(ToolsAction::RequestRebootFirmware { uefi: true })
        } else {
            None
        },
        hits,
    );
    draw_action_btn(
        hdc,
        f_small,
        p,
        dpi,
        hover_pt,
        b5,
        tr(lang, "В WinRE", "WinRE"),
        p.pill_bg,
        p.warm,
        Some(ToolsAction::RequestRebootFirmware { uefi: false }),
        hits,
    );
    tips.push(TipZone { rect: b1, key: TipKey::Awake, is_icon: false });
    tips.push(TipZone { rect: b4, key: TipKey::UefiBios, is_icon: false });
    tips.push(TipZone { rect: b5, key: TipKey::WinRe, is_icon: false });

    // Row 2: PendingRebootReport live status line
    let st1_y = c3_rc.top + dip(dpi, 71);
    let st_h = dip(dpi, 20);
    let (reboot_txt, reboot_col) = match &state.snapshot.pending_reboot {
        None => (
            tr(
                lang,
                "Проверка статуса перезагрузки...",
                "Checking pending reboot status...",
            )
            .to_string(),
            p.muted,
        ),
        Some(rep) if !rep.reboot_required => (
            tr(
                lang,
                "Перезагрузка не требуется (CBS / Windows Update / WinSxS чисто)",
                "No pending reboot (CBS / Windows Update / WinSxS clean)",
            )
            .to_string(),
            p.green,
        ),
        Some(rep) => {
            let summary = rep.reasons.join("; ");
            (
                format!(
                    "{}: {summary}",
                    tr(lang, "Требуется перезагрузка", "Reboot required")
                ),
                p.warm,
            )
        }
    };
    draw_text(
        hdc,
        f_small,
        reboot_col,
        &reboot_txt,
        Rect::new(c3_rc.left + pad, st1_y, inner_w, st_h),
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
    );

    // Row 3: CBS.log fault badge + first decoded fault explanation
    let st2_y = c3_rc.top + dip(dpi, 95);
    match &state.snapshot.cbs {
        None => {
            draw_text(
                hdc,
                f_mono_s,
                p.muted,
                tr(lang, "CBS.log: сканирование...", "CBS.log: scanning..."),
                Rect::new(c3_rc.left + pad, st2_y, inner_w, st_h),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
        }
        Some(cbs) if cbs.faults.is_empty() => {
            let badge_txt = if cbs.log_exists {
                tr(lang, "CBS.log: чисто", "CBS.log: clean")
            } else {
                tr(lang, "CBS.log: не найден", "CBS.log: absent")
            };
            let bw = (measure_text_width(hdc, f_mono_s, badge_txt) + dip(dpi, 14)).max(dip(dpi, 112));
            let brc = Rect::new(c3_rc.left + pad, st2_y, bw, st_h);
            draw_round_box(hdc, brc, p.track, p.green, dip(dpi, 5));
            draw_text(
                hdc,
                f_mono_s,
                p.green,
                badge_txt,
                brc,
                DT_CENTER | DT_VCENTER | DT_SINGLELINE,
            );
        }
        Some(cbs) => {
            let badge_txt = format!(
                "CBS.log: {} {}",
                cbs.faults.len(),
                tr(lang, "ошиб.", "faults")
            );
            let bw = (measure_text_width(hdc, f_mono_s, &badge_txt) + dip(dpi, 14)).max(dip(dpi, 118));
            let brc = Rect::new(c3_rc.left + pad, st2_y, bw, st_h);
            draw_round_box(hdc, brc, p.coral, p.coral, dip(dpi, 5));
            draw_text(
                hdc,
                f_mono_s,
                contrasting_ink(p.coral),
                &badge_txt,
                brc,
                DT_CENTER | DT_VCENTER | DT_SINGLELINE,
            );

            if let Some(first) = cbs.faults.first() {
                let expl = match lang {
                    Lang::Ru => first.explanation_ru,
                    Lang::En => first.explanation_en,
                };
                let detail = match &first.code {
                    Some(code) => format!("{code} — {expl}"),
                    None => expl.to_string(),
                };
                let dx = brc.right + dip(dpi, 8);
                draw_text(
                    hdc,
                    f_small,
                    p.text,
                    &detail,
                    Rect::new(dx, st2_y, (c3_rc.right - pad - dx).max(100), st_h),
                    DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                );
            }
        }
    }
    cur_y += card3_h + gap;

    // ---- Card 4: Hung Windows Radar ----
    let c4_rc = Rect::new(clip_rc.left, cur_y, clip_rc.width(), card4_h);
    draw_round_box(hdc, c4_rc, p.surface, p.border, rad);
    draw_top_specular(hdc, c4_rc, p.specular, rad);

    let hung_count = state.snapshot.hung_windows.len();
    let count_lbl = if hung_count == 0 {
        tr(lang, "0 зависших", "0 hung").to_string()
    } else {
        format!("{hung_count} {}", tr(lang, "зависло", "hung"))
    };
    let count_w = (measure_text_width(hdc, f_mono_s, &count_lbl) + dip(dpi, 16)).max(dip(dpi, 88));
    let count_rc = Rect::new(
        c4_rc.right - pad - count_w,
        c4_rc.top + dip(dpi, 8),
        count_w,
        dip(dpi, 20),
    );
    let count_col = if hung_count == 0 { p.green } else { p.coral };
    draw_round_box(hdc, count_rc, p.track, count_col, dip(dpi, 5));
    draw_text(
        hdc,
        f_mono_s,
        count_col,
        &count_lbl,
        count_rc,
        DT_CENTER | DT_VCENTER | DT_SINGLELINE,
    );
    draw_heading_with_tip(
        hdc,
        canvas,
        f_sub,
        p,
        dpi,
        hover_pt,
        c4_rc.left + pad,
        c4_rc.top + dip(dpi, 8),
        (count_rc.left - c4_rc.left - pad - dip(dpi, 10)).max(120),
        dip(dpi, 20),
        tr(lang, "Зависшие окна", "Hung Windows"),
        TipKey::HungRadar,
        tips,
    );

    let hung_y = c4_rc.top + dip(dpi, 36);
    if state.snapshot.hung_windows.is_empty() {
        draw_text(
            hdc,
            f_body,
            p.green,
            tr(
                lang,
                "Зависших окон не обнаружено",
                "No hung windows detected",
            ),
            Rect::new(c4_rc.left + pad, hung_y, inner_w, dip(dpi, 22)),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
    } else {
        let close_w = dip(dpi, 104);
        for (i, hw) in state.snapshot.hung_windows.iter().take(4).enumerate() {
            let ry = hung_y + (i as i32) * (row_h + row_gap);
            let rrc = Rect::new(c4_rc.left + pad, ry, inner_w, row_h);
            draw_round_box(hdc, rrc, p.surface_alt, p.border, dip(dpi, 6));

            let btn_rc = Rect::new(
                rrc.right - dip(dpi, 4) - close_w,
                rrc.top + dip(dpi, 3),
                close_w,
                row_h - dip(dpi, 6),
            );
            let title_part = if hw.title.trim().is_empty() {
                tr(lang, "<без заголовка>", "<untitled>")
            } else {
                hw.title.as_str()
            };
            let row_lbl = format!("{} ({}) — {title_part}", hw.process_name, hw.pid);
            draw_text(
                hdc,
                f_mono_s,
                p.text,
                &row_lbl,
                Rect::new(
                    rrc.left + dip(dpi, 10),
                    rrc.top,
                    (btn_rc.left - rrc.left - dip(dpi, 16)).max(80),
                    row_h,
                ),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            if hw.is_critical_system {
                draw_action_btn(
                    hdc,
                    f_mono_s,
                    p,
                    dpi,
                    hover_pt,
                    btn_rc,
                    tr(lang, "Ядро", "System"),
                    p.track,
                    p.muted,
                    None,
                    hits,
                );
            } else {
                draw_action_btn(
                    hdc,
                    f_mono_s,
                    p,
                    dpi,
                    hover_pt,
                    btn_rc,
                    "WM_CLOSE",
                    p.warm,
                    contrasting_ink(p.warm),
                    Some(ToolsAction::CloseHungWindow {
                        hwnd: hw.hwnd,
                        process_name: hw.process_name.clone(),
                        pid: hw.pid,
                    }),
                    hits,
                );
            }
        }
    }

    // Restore clip region and clip scrolled hit & tip zones strictly to viewport
    clip_hits_to_rect(hits, hits_start, clip_rc);
    clip_tips_to_rect(tips, tips_start, clip_rc);
    if clip_rgn != 0 {
        unsafe {
            let _ = SelectClipRgn(hdc, 0);
            let _ = DeleteObject(clip_rgn);
        }
    }
    if max_scroll > 0 {
        let sb_x = area.right - dip(dpi, 6);
        draw_scrollbar(
            hdc,
            Rect::new(sb_x, area.top, dip(dpi, 4), area.height()),
            state.scroll as usize,
            area.height() as usize,
            total_nat_h as usize,
            p.track,
            p.border,
        );
    }
}

fn format_ping_pill(
    label_ip: &str,
    res: Option<&Result<PingSummary, String>>,
    p: &Palette,
    lang: Lang,
) -> (String, u32) {
    match res {
        None => (format!("{label_ip}: —"), p.muted),
        Some(Ok(sum)) => {
            if let Some(avg) = sum.avg_ms {
                let ms = avg.round() as u32;
                let col = if ms < 80 { p.green } else { p.warm };
                (format!("{label_ip}: {ms} ms"), col)
            } else if let Some(min_ms) = sum.min_ms {
                let col = if min_ms < 80 { p.green } else { p.warm };
                (format!("{label_ip}: {min_ms} ms"), col)
            } else {
                (
                    format!("{label_ip}: {}", tr(lang, "таймаут", "timeout")),
                    p.coral,
                )
            }
        }
        Some(Err(_)) => (
            format!("{label_ip}: {}", tr(lang, "ошибка", "error")),
            p.coral,
        ),
    }
}

/// Renders the scrollable `RAM, Сеть и Автозапуск` / `RAM, Net & Autoruns` diagnostics section.
#[allow(clippy::too_many_arguments)]
fn paint_diagnostics_cards(
    state: &mut ToolsState,
    hdc: isize,
    canvas: PixelCanvas,
    area: Rect,
    p: &Palette,
    f_sub: isize,
    _f_body: isize,
    f_small: isize,
    f_mono_s: isize,
    dpi: u32,
    lang: Lang,
    hover_pt: (i32, i32),
    hits: &mut Vec<HitZone>,
    tips: &mut Vec<TipZone>,
) {
    let gap = dip(dpi, 10);
    let pad = dip(dpi, 12);
    let rad = dip(dpi, 10);
    let row_gap = dip(dpi, 4);

    // Pre-calculate exact heights for all 3 cards.
    let ram_has_consumers = state
        .diag_snapshot
        .ram
        .as_ref()
        .is_some_and(|r| !r.top_consumers.is_empty());
    let ram_cons_rows = state
        .diag_snapshot
        .ram
        .as_ref()
        .map_or(0, |r| r.top_consumers.len().min(4).div_ceil(2));
    let cons_row_h = dip(dpi, 24);
    let ram_cons_h = if ram_has_consumers {
        (ram_cons_rows as i32) * cons_row_h + ((ram_cons_rows as i32) - 1) * row_gap
    } else {
        dip(dpi, 22)
    };
    let card1_h = dip(dpi, 86) + ram_cons_h + dip(dpi, 8);

    let hosts_rows_n = state.diag_snapshot.hosts.len().min(4);
    let hosts_row_h = dip(dpi, 24);
    let hosts_body_h = if hosts_rows_n > 0 {
        (hosts_rows_n as i32) * hosts_row_h + ((hosts_rows_n as i32) - 1) * row_gap
    } else {
        dip(dpi, 24)
    };
    let card2_h = dip(dpi, 70) + hosts_body_h + dip(dpi, 8);

    let auto_rows_n = state.diag_snapshot.autoruns.len().min(5);
    let auto_row_h = dip(dpi, 24);
    let auto_body_h = if auto_rows_n > 0 {
        (auto_rows_n as i32) * auto_row_h + ((auto_rows_n as i32) - 1) * row_gap
    } else {
        dip(dpi, 24)
    };
    let card3_h = dip(dpi, 56) + auto_body_h + dip(dpi, 8);

    let total_nat_h = card1_h + gap + card2_h + gap + card3_h + dip(dpi, 2);
    let max_scroll = (total_nat_h - area.height()).max(0);
    state.max_scroll = max_scroll;
    state.scroll = state.scroll.clamp(0, max_scroll);

    let sb_gutter = if max_scroll > 0 { dip(dpi, 10) } else { 0 };
    let clip_rc = Rect::new(
        area.left,
        area.top,
        (area.width() - sb_gutter).max(200),
        area.height(),
    );
    let clip_rgn = unsafe { CreateRectRgn(clip_rc.left, clip_rc.top, clip_rc.right, clip_rc.bottom) };
    if clip_rgn != 0 {
        unsafe {
            let _ = SelectClipRgn(hdc, clip_rgn);
        }
    }
    let hits_start = hits.len();
    let tips_start = tips.len();
    let mut cur_y = area.top - state.scroll;
    let inner_w = clip_rc.width() - pad * 2;

    // ---- Card 1: RAMMap Composition & Working-Set Trim ----
    let c1_rc = Rect::new(clip_rc.left, cur_y, clip_rc.width(), card1_h);
    draw_round_box(hdc, c1_rc, p.surface, p.border, rad);
    draw_top_specular(hdc, c1_rc, p.specular, rad);

    let standby_lbl = tr(lang, "Очистить кэш памяти", "Clear Memory Cache");
    let trim_lbl = if state.ram_trimming {
        tr(lang, "Сжатие RAM...", "Trimming RAM...")
    } else {
        tr(lang, "Сжать фоновую RAM", "Trim Background RAM")
    };
    let standby_w =
        (measure_text_width(hdc, f_small, standby_lbl) + dip(dpi, 20)).max(dip(dpi, 118));
    let trim_w = (measure_text_width(hdc, f_small, trim_lbl) + dip(dpi, 22)).max(dip(dpi, 152));
    let c1_btn_y = c1_rc.top + dip(dpi, 8);
    let c1_btn_h = dip(dpi, 26);

    let standby_rc = Rect::new(c1_rc.right - pad - standby_w, c1_btn_y, standby_w, c1_btn_h);
    let trim_rc = Rect::new(
        standby_rc.left - dip(dpi, 6) - trim_w,
        c1_btn_y,
        trim_w,
        c1_btn_h,
    );

    draw_action_btn(
        hdc,
        f_small,
        p,
        dpi,
        hover_pt,
        trim_rc,
        trim_lbl,
        if state.ram_trimming { p.pill_bg } else { p.accent },
        if state.ram_trimming {
            p.muted
        } else {
            contrasting_ink(p.accent)
        },
        if state.ram_trimming {
            None
        } else {
            Some(ToolsAction::TrimWorkingSets)
        },
        hits,
    );
    draw_hit_btn(
        hdc,
        f_small,
        p,
        dpi,
        hover_pt,
        standby_rc,
        standby_lbl,
        p.pill_bg,
        p.cyan,
        Some(HitAction::PurgeStandby),
        hits,
    );
    tips.push(TipZone {
        rect: standby_rc,
        key: TipKey::StandbyRam,
        is_icon: false,
    });

    draw_heading_with_tip(
        hdc,
        canvas,
        f_sub,
        p,
        dpi,
        hover_pt,
        c1_rc.left + pad,
        c1_rc.top + dip(dpi, 9),
        (trim_rc.left - c1_rc.left - pad - dip(dpi, 10)).max(120),
        dip(dpi, 22),
        tr(lang, "Состав памяти и кэш RAM", "Memory Composition & Working Sets"),
        TipKey::StandbyRam,
        tips,
    );

    // 4-tile KPI metrics strip
    let kpi_y = c1_rc.top + dip(dpi, 40);
    let kpi_h = dip(dpi, 40);
    let kpi_gap = dip(dpi, 8);
    let kpi_w = (inner_w - kpi_gap * 3) / 4;

    if let Some(ref ram) = state.diag_snapshot.ram {
        let tiles = [
            (
                tr(lang, "Занято / Всего", "In Use / Total"),
                format!("{:.0} / {:.0} MiB", ram.in_use_phys_mib, ram.total_phys_mib),
                p.text,
            ),
            (
                "Standby · Modified",
                format!("{:.0} · {:.0} MiB", ram.standby_mib, ram.modified_mib),
                p.cyan,
            ),
            (
                tr(lang, "Ядро Paged / NonPaged", "Kernel Paged / NonPaged"),
                format!(
                    "{:.0} / {:.0} MiB",
                    ram.kernel_paged_mib, ram.kernel_nonpaged_mib
                ),
                p.violet,
            ),
            (
                tr(lang, "Commit · Хендлов", "Commit · Handles"),
                format!(
                    "{:.0}/{:.0} MiB · {}",
                    ram.commit_total_mib, ram.commit_limit_mib, ram.handle_count
                ),
                p.warm,
            ),
        ];
        for (i, (k_lbl, k_val, v_col)) in tiles.iter().enumerate() {
            let tx = c1_rc.left + pad + (i as i32) * (kpi_w + kpi_gap);
            let tw = if i == 3 {
                c1_rc.right - pad - tx
            } else {
                kpi_w
            };
            let trc = Rect::new(tx, kpi_y, tw, kpi_h);
            draw_round_box(hdc, trc, p.surface_alt, p.border, dip(dpi, 6));
            draw_text(
                hdc,
                f_mono_s,
                p.muted,
                k_lbl,
                Rect::new(
                    trc.left + dip(dpi, 8),
                    trc.top + dip(dpi, 3),
                    (trc.width() - dip(dpi, 16)).max(40),
                    dip(dpi, 15),
                ),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            draw_text(
                hdc,
                f_mono_s,
                *v_col,
                k_val,
                Rect::new(
                    trc.left + dip(dpi, 8),
                    trc.top + dip(dpi, 19),
                    (trc.width() - dip(dpi, 16)).max(40),
                    dip(dpi, 17),
                ),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
        }

        // Top 4 RAM consumers in a clean 2x2 grid
        let cons_y = c1_rc.top + dip(dpi, 86);
        let col_gap = dip(dpi, 8);
        let half_w = (inner_w - col_gap) / 2;
        if ram.top_consumers.is_empty() {
            draw_text(
                hdc,
                f_small,
                p.muted,
                tr(lang, "Нет данных о потребителях RAM", "No RAM consumer data"),
                Rect::new(c1_rc.left + pad, cons_y, inner_w, dip(dpi, 22)),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE,
            );
        } else {
            let val_w = dip(dpi, 84);
            for (idx, c) in ram.top_consumers.iter().take(4).enumerate() {
                let row = (idx / 2) as i32;
                let col = (idx % 2) as i32;
                let cx = c1_rc.left + pad + col * (half_w + col_gap);
                let cw = if col == 1 {
                    c1_rc.right - pad - cx
                } else {
                    half_w
                };
                let cy = cons_y + row * (cons_row_h + row_gap);
                let crc = Rect::new(cx, cy, cw, cons_row_h);
                draw_round_box(hdc, crc, p.track, p.border, dip(dpi, 5));

                let name_lbl = format!("{}. {} (PID {})", idx + 1, c.name, c.pid);
                let ws_lbl = format!("{:.0} MiB", c.working_set_mib);
                draw_text(
                    hdc,
                    f_mono_s,
                    p.text,
                    &name_lbl,
                    Rect::new(
                        crc.left + dip(dpi, 8),
                        crc.top,
                        (crc.width() - val_w - dip(dpi, 18)).max(60),
                        cons_row_h,
                    ),
                    DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                );
                draw_text(
                    hdc,
                    f_mono_s,
                    p.cyan,
                    &ws_lbl,
                    Rect::new(crc.right - dip(dpi, 8) - val_w, crc.top, val_w, cons_row_h),
                    DT_RIGHT | DT_VCENTER | DT_SINGLELINE,
                );
            }
        }
    } else {
        draw_text(
            hdc,
            f_small,
            p.muted,
            if state.diag_loading {
                tr(
                    lang,
                    "Сбор карты памяти (K32GetPerformanceInfo + NtQuerySystemInformation)...",
                    "Collecting RAMMap composition (K32GetPerformanceInfo + NtQuerySystemInformation)...",
                )
            } else {
                tr(lang, "Нажмите «Обновить» для сбора карты RAM", "Click Refresh to collect RAMMap")
            },
            Rect::new(c1_rc.left + pad, kpi_y, inner_w, dip(dpi, 24)),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
    }
    cur_y += card1_h + gap;

    // ---- Card 2: Network — ICMP Ping, DNS & hosts ----
    let c2_rc = Rect::new(clip_rc.left, cur_y, clip_rc.width(), card2_h);
    draw_round_box(hdc, c2_rc, p.surface, p.border, rad);
    draw_top_specular(hdc, c2_rc, p.specular, rad);

    let dns_lbl = tr(lang, "Сбросить DNS", "Flush DNS");
    let ping_lbl = if state.net_pinging {
        tr(lang, "Пинг...", "Pinging...")
    } else {
        tr(lang, "Пинг 1.1.1.1 / 8.8.8.8", "Ping 1.1.1.1 / 8.8.8.8")
    };
    let dns_w = (measure_text_width(hdc, f_small, dns_lbl) + dip(dpi, 20)).max(dip(dpi, 108));
    let ping_w = (measure_text_width(hdc, f_small, ping_lbl) + dip(dpi, 22)).max(dip(dpi, 162));
    let c2_btn_y = c2_rc.top + dip(dpi, 8);
    let c2_btn_h = dip(dpi, 26);

    let dns_rc = Rect::new(c2_rc.right - pad - dns_w, c2_btn_y, dns_w, c2_btn_h);
    let ping_rc = Rect::new(
        dns_rc.left - dip(dpi, 6) - ping_w,
        c2_btn_y,
        ping_w,
        c2_btn_h,
    );

    draw_action_btn(
        hdc,
        f_small,
        p,
        dpi,
        hover_pt,
        ping_rc,
        ping_lbl,
        if state.net_pinging { p.pill_bg } else { p.accent },
        if state.net_pinging {
            p.muted
        } else {
            contrasting_ink(p.accent)
        },
        if state.net_pinging {
            None
        } else {
            Some(ToolsAction::RunNetPulse)
        },
        hits,
    );
    draw_action_btn(
        hdc,
        f_small,
        p,
        dpi,
        hover_pt,
        dns_rc,
        dns_lbl,
        p.pill_bg,
        p.cyan,
        Some(ToolsAction::FlushDns),
        hits,
    );

    draw_text(
        hdc,
        f_sub,
        p.text,
        tr(
            lang,
            "Сеть: ICMP Ping, DNS и файл hosts",
            "Network: ICMP Ping, DNS & hosts File",
        ),
        Rect::new(
            c2_rc.left + pad,
            c2_rc.top + dip(dpi, 9),
            (ping_rc.left - c2_rc.left - pad - dip(dpi, 10)).max(120),
            dip(dpi, 22),
        ),
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
    );

    // Live NetworkPulse pills + hosts count
    let pulse_y = c2_rc.top + dip(dpi, 40);
    let pulse_h = dip(dpi, 24);
    let (cf_txt, cf_col) = format_ping_pill(
        "1.1.1.1",
        state.diag_snapshot.net_pulse.as_ref().map(|np| &np.cloudflare),
        p,
        lang,
    );
    let (gg_txt, gg_col) = format_ping_pill(
        "8.8.8.8",
        state.diag_snapshot.net_pulse.as_ref().map(|np| &np.google),
        p,
        lang,
    );
    let cf_w = (measure_text_width(hdc, f_mono_s, &cf_txt) + dip(dpi, 18)).max(dip(dpi, 126));
    let gg_w = (measure_text_width(hdc, f_mono_s, &gg_txt) + dip(dpi, 18)).max(dip(dpi, 126));
    let cf_rc = Rect::new(c2_rc.left + pad, pulse_y, cf_w, pulse_h);
    let gg_rc = Rect::new(cf_rc.right + dip(dpi, 8), pulse_y, gg_w, pulse_h);

    draw_round_box(hdc, cf_rc, p.track, cf_col, dip(dpi, 5));
    draw_text(
        hdc,
        f_mono_s,
        cf_col,
        &cf_txt,
        cf_rc,
        DT_CENTER | DT_VCENTER | DT_SINGLELINE,
    );
    draw_round_box(hdc, gg_rc, p.track, gg_col, dip(dpi, 5));
    draw_text(
        hdc,
        f_mono_s,
        gg_col,
        &gg_txt,
        gg_rc,
        DT_CENTER | DT_VCENTER | DT_SINGLELINE,
    );

    let hosts_meta = format!(
        "hosts: {} {} · iphlpapi.dll + dnsapi.dll",
        state.diag_snapshot.hosts.len(),
        tr(lang, "зап.", "entries"),
    );
    let meta_x = gg_rc.right + dip(dpi, 12);
    if c2_rc.right - pad - meta_x > dip(dpi, 80) {
        draw_text(
            hdc,
            f_mono_s,
            p.muted,
            &hosts_meta,
            Rect::new(meta_x, pulse_y, c2_rc.right - pad - meta_x, pulse_h),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
    }

    // Compact hosts list (up to 4 entries with 1-click toggle)
    let hosts_y = c2_rc.top + dip(dpi, 70);
    if let Some(ref err) = state.diag_snapshot.hosts_error {
        draw_text(
            hdc,
            f_small,
            p.coral,
            err,
            Rect::new(c2_rc.left + pad, hosts_y, inner_w, dip(dpi, 22)),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
    } else if state.diag_snapshot.hosts.is_empty() {
        draw_text(
            hdc,
            f_small,
            p.muted,
            tr(
                lang,
                "Файл hosts не содержит пользовательских записей (только комментарии)",
                "No toggleable mappings in hosts file (comments only)",
            ),
            Rect::new(c2_rc.left + pad, hosts_y, inner_w, dip(dpi, 22)),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
    } else {
        let tog_w = dip(dpi, 62);
        let line_tag_w = dip(dpi, 52);
        // Surface active (enabled) hosts entries first while preserving file line order.
        let mut display_hosts: Vec<&HostsEntry> = state
            .diag_snapshot
            .hosts
            .iter()
            .filter(|e| e.enabled)
            .take(4)
            .collect();
        if display_hosts.len() < 4 {
            for e in state.diag_snapshot.hosts.iter().filter(|e| !e.enabled) {
                if display_hosts.len() >= 4 {
                    break;
                }
                display_hosts.push(e);
            }
        }
        for (i, entry) in display_hosts.into_iter().enumerate() {
            let ry = hosts_y + (i as i32) * (hosts_row_h + row_gap);
            let rrc = Rect::new(c2_rc.left + pad, ry, inner_w, hosts_row_h);
            draw_round_box(hdc, rrc, p.surface_alt, p.border, dip(dpi, 6));

            let btn_rc = Rect::new(
                rrc.left + dip(dpi, 4),
                rrc.top + dip(dpi, 2),
                tog_w,
                hosts_row_h - dip(dpi, 4),
            );
            let (lbl, bg, fg) = if entry.enabled {
                (
                    tr(lang, "ВКЛ", "ON"),
                    p.green,
                    contrasting_ink(p.green),
                )
            } else {
                (tr(lang, "ВЫКЛ", "OFF"), p.track, p.muted)
            };
            draw_action_btn(
                hdc,
                f_mono_s,
                p,
                dpi,
                hover_pt,
                btn_rc,
                lbl,
                bg,
                fg,
                Some(ToolsAction::ToggleHostsLine {
                    line_no: entry.line_no,
                    enable: !entry.enabled,
                }),
                hits,
            );

            let cmt = if entry.comment.is_empty() {
                String::new()
            } else {
                format!("  # {}", entry.comment)
            };
            let mapping = format!("{} -> {}{cmt}", entry.ip, entry.hostnames.join(" "));
            let map_x = btn_rc.right + dip(dpi, 10);
            draw_text(
                hdc,
                f_mono_s,
                if entry.enabled { p.text } else { p.muted },
                &mapping,
                Rect::new(
                    map_x,
                    rrc.top,
                    (rrc.right - line_tag_w - dip(dpi, 14) - map_x).max(80),
                    hosts_row_h,
                ),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            let ln_tag = format!("L{}", entry.line_no);
            draw_text(
                hdc,
                f_mono_s,
                p.muted,
                &ln_tag,
                Rect::new(
                    rrc.right - dip(dpi, 8) - line_tag_w,
                    rrc.top,
                    line_tag_w,
                    hosts_row_h,
                ),
                DT_RIGHT | DT_VCENTER | DT_SINGLELINE,
            );
        }
    }
    cur_y += card2_h + gap;

    // ---- Card 3: Deep Autoruns (7 Surfaces) & Environment Variables ----
    let c3_rc = Rect::new(clip_rc.left, cur_y, clip_rc.width(), card3_h);
    draw_round_box(hdc, c3_rc, p.surface, p.border, rad);
    draw_top_specular(hdc, c3_rc, p.specular, rad);

    let env_badge = format!(
        "Env: HKCU {} / HKLM {}",
        state.diag_snapshot.env_user_count, state.diag_snapshot.env_sys_count
    );
    let env_w = (measure_text_width(hdc, f_mono_s, &env_badge) + dip(dpi, 16)).max(dip(dpi, 150));
    let env_rc = Rect::new(
        c3_rc.right - pad - env_w,
        c3_rc.top + dip(dpi, 8),
        env_w,
        dip(dpi, 22),
    );
    draw_round_box(hdc, env_rc, p.track, p.border, dip(dpi, 5));
    draw_text(
        hdc,
        f_mono_s,
        p.cyan,
        &env_badge,
        env_rc,
        DT_CENTER | DT_VCENTER | DT_SINGLELINE,
    );

    draw_text(
        hdc,
        f_sub,
        p.text,
        tr(
            lang,
            "Глубокий Autoruns (7 поверхностей) и Переменные среды",
            "Deep Autoruns (7 Surfaces) & Environment Variables",
        ),
        Rect::new(
            c3_rc.left + pad,
            c3_rc.top + dip(dpi, 9),
            (env_rc.left - c3_rc.left - pad - dip(dpi, 10)).max(120),
            dip(dpi, 20),
        ),
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
    );

    let total_ar = state.diag_snapshot.autoruns.len();
    let susp_ar = state
        .diag_snapshot
        .autoruns
        .iter()
        .filter(|e| e.risk == AutorunRisk::Suspicious)
        .count();
    let warn_ar = state
        .diag_snapshot
        .autoruns
        .iter()
        .filter(|e| e.risk == AutorunRisk::Warning)
        .count();
    let sum_col = if susp_ar > 0 {
        p.coral
    } else if warn_ar > 0 {
        p.warm
    } else {
        p.green
    };
    let ar_summary = match lang {
        Lang::Ru => format!(
            "Autoruns: {total_ar} всего · Подозрительных: {susp_ar} · Внимание: {warn_ar}"
        ),
        Lang::En => format!(
            "Autoruns: {total_ar} total · Suspicious: {susp_ar} · Warning: {warn_ar}"
        ),
    };
    draw_text(
        hdc,
        f_mono_s,
        sum_col,
        &ar_summary,
        Rect::new(c3_rc.left + pad, c3_rc.top + dip(dpi, 33), inner_w, dip(dpi, 20)),
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
    );

    let ar_y = c3_rc.top + dip(dpi, 56);
    if state.diag_snapshot.autoruns.is_empty() {
        draw_text(
            hdc,
            f_small,
            p.muted,
            if state.diag_loading {
                tr(
                    lang,
                    "Сканирование 7 поверхностей автозапуска (Run, IFEO, Winlogon, AppInit, Startup)...",
                    "Scanning 7 autorun persistence surfaces (Run, IFEO, Winlogon, AppInit, Startup)...",
                )
            } else {
                tr(lang, "Записей автозапуска не найдено", "No autorun entries found")
            },
            Rect::new(c3_rc.left + pad, ar_y, inner_w, dip(dpi, 22)),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
    } else {
        let risk_w = dip(dpi, 48);
        let surf_w = dip(dpi, 128);
        let name_w = dip(dpi, 180).min((inner_w * 24) / 100);
        for (i, entry) in state.diag_snapshot.autoruns.iter().take(5).enumerate() {
            let ry = ar_y + (i as i32) * (auto_row_h + row_gap);
            let rrc = Rect::new(c3_rc.left + pad, ry, inner_w, auto_row_h);
            draw_round_box(hdc, rrc, p.surface_alt, p.border, dip(dpi, 6));

            let badge_rc = Rect::new(
                rrc.left + dip(dpi, 5),
                rrc.top + (auto_row_h - dip(dpi, 18)) / 2,
                risk_w,
                dip(dpi, 18),
            );
            let (tag, b_bg, b_bd, b_fg) = match entry.risk {
                AutorunRisk::Suspicious => ("RISK", p.coral, p.coral, contrasting_ink(p.coral)),
                AutorunRisk::Warning => ("WARN", p.warm, p.warm, contrasting_ink(p.warm)),
                AutorunRisk::Clean => ("OK", p.track, p.green, p.green),
            };
            draw_round_box(hdc, badge_rc, b_bg, b_bd, dip(dpi, 4));
            draw_text(
                hdc,
                f_mono_s,
                b_fg,
                tag,
                badge_rc,
                DT_CENTER | DT_VCENTER | DT_SINGLELINE,
            );

            let sx = badge_rc.right + dip(dpi, 8);
            draw_text(
                hdc,
                f_mono_s,
                p.cyan,
                &entry.surface,
                Rect::new(sx, rrc.top, surf_w, auto_row_h),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );

            let nx = sx + surf_w + dip(dpi, 8);
            draw_text(
                hdc,
                f_small,
                p.text,
                &entry.name,
                Rect::new(nx, rrc.top, name_w, auto_row_h),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );

            let rx = nx + name_w + dip(dpi, 8);
            let (reason_txt, reason_col) = if !entry.risk_reason.is_empty() {
                let col = match entry.risk {
                    AutorunRisk::Suspicious => p.coral,
                    AutorunRisk::Warning => p.warm,
                    AutorunRisk::Clean => p.muted,
                };
                (entry.risk_reason.as_str(), col)
            } else if !entry.extracted_exe.is_empty() {
                (entry.extracted_exe.as_str(), p.muted)
            } else {
                (entry.command.as_str(), p.muted)
            };
            draw_text(
                hdc,
                f_mono_s,
                reason_col,
                reason_txt,
                Rect::new(
                    rx,
                    rrc.top,
                    (rrc.right - rx - dip(dpi, 8)).max(60),
                    auto_row_h,
                ),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
        }
    }

    // Restore clip region and clip scrolled hit & tip zones strictly to viewport
    clip_hits_to_rect(hits, hits_start, clip_rc);
    clip_tips_to_rect(tips, tips_start, clip_rc);
    if clip_rgn != 0 {
        unsafe {
            let _ = SelectClipRgn(hdc, 0);
            let _ = DeleteObject(clip_rgn);
        }
    }
    if max_scroll > 0 {
        let sb_x = area.right - dip(dpi, 6);
        draw_scrollbar(
            hdc,
            Rect::new(sb_x, area.top, dip(dpi, 4), area.height()),
            state.scroll as usize,
            area.height() as usize,
            total_nat_h as usize,
            p.track,
            p.border,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn consent_store_deduplication_collapses_duplicate_win32_apps_keeping_live() {
        let mk = |key: &str, name: &str, dev: PrivacyDevice, active: bool, allowed: Option<bool>| {
            PrivacyAccessEntry {
                device: dev,
                app_key: key.into(),
                display_name: name.into(),
                full_path_or_id: key.into(),
                non_packaged: true,
                allowed,
                active_now: active,
                stale_active_hint: false,
                last_used_unix_secs: None,
            }
        };
        let entries = vec![
            mk("k1", "Discord.exe", PrivacyDevice::Microphone, false, Some(true)),
            mk("k2", "discord.exe", PrivacyDevice::Microphone, true, Some(true)),
            mk("k3", "Discord.exe", PrivacyDevice::Microphone, false, None),
            mk("k4", "Discord.exe", PrivacyDevice::Microphone, false, Some(true)),
            mk("k5", "Discord.exe", PrivacyDevice::Webcam, false, Some(false)),
            mk("k6", "OBS64.exe", PrivacyDevice::Microphone, false, Some(true)),
        ];
        let deduped = deduplicate_privacy_entries(&entries);
        assert_eq!(deduped.len(), 3);
        assert_eq!(deduped[0].entry.display_name, "discord.exe");
        assert!(deduped[0].entry.active_now);
        assert_eq!(deduped[0].duplicate_count, 4);
        assert_eq!(deduped[1].entry.device, PrivacyDevice::Webcam);
        assert_eq!(deduped[1].duplicate_count, 1);
        assert_eq!(deduped[2].entry.display_name, "OBS64.exe");
    }

    #[test]
    fn normalize_pasted_path_strips_quotes_and_extra_lines() {
        assert_eq!(
            normalize_pasted_path("  \"C:\\Temp\\demo.log\" \r\nsecond line"),
            r"C:\Temp\demo.log"
        );
        assert_eq!(
            normalize_pasted_path("\n\n  'D:\\Work\\sample.bin'  "),
            r"D:\Work\sample.bin"
        );
        assert_eq!(normalize_pasted_path("   \r\n  "), "");
    }

    #[test]
    fn tools_state_awake_toggle_and_drop_cleanup_work() {
        let mut st = ToolsState::default();
        assert!(!st.is_awake());
        let on = st.toggle_awake().expect("acquire awake");
        assert!(on);
        assert!(st.is_awake());
        let off = st.toggle_awake().expect("release awake");
        assert!(!off);
        assert!(!st.is_awake());
    }
}
