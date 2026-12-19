//! `rustwin` — unified native Rust CLI for the RustWin Windows 11 performance & diagnostics suite.

#[cfg(feature = "ai-ecosystem")]
mod ai_bridge;
mod basis;
mod benchmark;
#[cfg(feature = "ai-ecosystem")]
mod browser;
mod calc;
mod clip;
mod crashes;
mod daemon;
mod display;
mod doctor_guard;
mod drift;
mod fixes;
mod hardware;
mod health;
#[cfg(feature = "ai-ecosystem")]
mod micro_ai;
mod net;
mod notify;
mod ocr;
mod os_mode;
mod pad_assoc;
mod power;
mod security;
#[cfg(feature = "ai-ecosystem")]
mod semantic;
mod services;
mod settings_os;
mod shell_boot;
mod space;
mod startup;
mod sys;
mod taskmgr;
mod theme_os;
mod trim;
mod ui;
#[cfg(feature = "ai-ecosystem")]
mod voice;
mod vram;

use std::fs;
use std::path::PathBuf;
use std::process::Command;

const USAGE: &str = concat!(
    "RustWin OS v",
    env!("CARGO_PKG_VERSION"),
    " — Modular Native Rust Operating Environment on Windows 11\n\n\
USAGE:
  rustwin status                         Show disks, GPU/VRAM split, IPC bus, hotkeys, journal, daemon & shell
  rustwin basis [--json|--export-script|--purge-standby|--timer <high|stock|auto>]
                                         Audit & transform Windows NT Kernel Basis (safe opt-in IFEO resmon/sndvol, 0.5ms timer, CUBIC TCP, Standby RAM)
  rustwin doctor [--audit|--heal]        OS health, 5-state Sacred Guardrails (--audit Handle Ledger, --heal HKCU repair)
  rustwin trim [--dry-run [--json]|--apply|--undo [<tx-id>]|--status]
                                         Zero-regret HKCU-only suggestions trim with fsynced transactional undo
  rustwin win unpin-all                  Emergency IPC rescue: unpin all stuck windows via rustwind
  rustwin apply [--dry-run]              Declarative OS provisioning from rustwin-os.toml (idempotent + journaled)
  rustwin journal                        Inspect transactional append-only OS change journal (rustwin-journal.jsonl)
  rustwin power [status|lock|sleep|hibernate|signout|reboot|shutdown] [--confirm]
                                         Show power plan + RAM consumers OR execute native OS power actions
  rustwin wifi [list|scan|connect <ssid>|disconnect]
                                         Native Win32 WLAN Wi-Fi scanner & profile connector (wlanapi.dll)
  rustwin bt [status|list|discoverable <on|off>]
                                         Native Win32 Bluetooth radios & devices (BluetoothAPIs.dll)
  rustwin vpn [status|list|connect <name>|disconnect [name]]
                                         Native Win32 RAS VPN + WireGuard/TUN adapter manager (rasapi32.dll)
  rustwin kbd [status|alt-tab <on|off>|win-key <on|off>]
                                         Opt-in WH_KEYBOARD_LL Alt+Tab & solo-Win hooks (OFF by default)
  rustwin usb [list|eject <letter>]      Native Win32 Safe USB Eject (FSCTL_LOCK/DISMOUNT + IOCTL_STORAGE_EJECT)
  rustwin apps [list|search <q>|install <id>|uninstall <name>]
                                         Native Uninstall Registry apps browser + winget package manager
  rustwin bar [start|stop|status|qs]     Control zero-VRAM unified bottom taskbar wings & Quick Settings
  rustwin desk [status|switch <1..6>|move <1..6>|pin|show-all]
                                         Instant 6-workspace Virtual Desktops (0 explorer.exe, atomic recovery)
  rustwin palette [--windows|--clip|--ai] Open zero-VRAM Cosmic Carbon Command Palette / DWM Switcher / AI Launcher
  rustwin tile <left|right|max|center|tl|tr|bl|br> Snap focused window cleanly inside Stage B work area
  rustwin taskmgr [--cli|--top N] | eco|normal|boost|kill <pid>
                                         Open Cosmic Carbon Task Manager GUI (or --cli / process controls)
  rustwin services [--export-script]     3-Tier Windows Services & Tasks audit + reversible migration script
  rustwin security [--json]              Read-only Windows Security / Defender & WFP Firewall posture audit
  rustwin desktop                        Open native RustWin Hub Settings (themes, comfort & display)
  rustwin health [--fix-script]          NVMe SMART, InnoGrit/HMB BSOD sentinel & opt-in APST fix script
  rustwin vram [status|top|fit <model.gguf>|policy|warp|trim|occlusion|diet|display|run-warp|restore]
                                         Desktop VRAM Governor + 0-crate GGUF \"Will It Fit?\" VRAM checker
  rustwin lease <status|runtimes|yield|acquire|renew|release> [--json]
                                         Open gpu-lease/1 cross-runtime VRAM broker & Ollama/ComfyUI yield adapters
  rustwin run --lease [--priority game|compute] [--yield-ai] -- <cmd> [args...]
                                         Run any game or LLM inside a Win32 Job Object with live gpu-lease/1 heartbeat
  rustwin mode [workstation|compute|gaming|stock] Show or switch declarative OS mode (rustwin-os.toml)
  rustwin theme [--apply|--rollback]     Apply or rollback OS-wide Cosmic Carbon (wallpaper, DWM, Terminal)
  rustwin shell [--enable-primary|--disable-primary|--status] Set RustWin as primary Winlogon Shell (Stage B)
  rustwin daemon <start|stop|status|install-startup|uninstall-startup> Control always-on EcoQoS+VRAM+IPC daemon
  rustwin crashes [--days N]             Aggregate AppCrash, AppHang, GPU TDR, KP41, and BSOD events
  rustwin space [path] [--top N]         Parallel multithreaded folder size analyzer
  rustwin clean [--apply]                Audit (or safely clean with --apply) user caches on C:
  rustwin display [--optimize]           Inspect ClearType/UI delays (or apply snappy HKCU tweaks)
  rustwin fix [--audit|--apply|--rollback] Audit, apply, or rollback verified HKCU Windows 11 fixes
  rustwin benchmark [--json <path>]      Run automated n=3 median benchmark suite
  rustwin prove --process <exe> [--presentmon-a a.csv --presentmon-b b.csv ...] [--out card.md] [--json card.json]
                                         Self-falsifying Gate G3 receipt (0-VRAM, IPC, Handle Ledger, >=4 PresentMon pairs)
  rustwin bench [--card [path]]          Run paired ABAB scan card & export Markdown receipt
  rustwin update [--check|--verify <file> <sha256>] Print SHA-256 hashes or verify release checksum (0 telemetry)
  rustwin ui                             Open native 0-VRAM RustWin Hub (legacy :8777 HTTP server removed)
  rustwin net [--ports]                  Probe public anycast TCP:443 latency or live iphlpapi TCP/UDP sockets
  rustwin startup                        Audit HKCU/HKLM/WOW6432Node Run, Startup folders & Logon Tasks
  rustwin pad [file] | --register | --unregister Launch RustWin Pad or bind/unbind HKCU text extensions
  rustwin calc \"<expression>\"          Scientific, programmer (hex/bin/bitwise) & byte-unit calculator
  rustwin clip [list|search <q>|copy <idx>|clear] Searchable clipboard history (password-manager safe)
  rustwin audio [status|devices|output <idx>|mixer|vol <0..100>|mute|unmute|app <pid> ...] Native WASAPI audio
  rustwin brightness [status|set <0..100>] Hardware monitor brightness via DDC/CI (dxva2)
  rustwin night [status|on|off|auto on|off|<0..100>] Hardware LUT Night Light (6500K -> 3000K) across ALL monitors
  rustwin style [system|solar-forge|nebula-glass|orbital-cockpit|luminous-studio|daylight-studio] [unbounded|exo2|manrope|geologica]
                                         Switch RustWin visual theme & font pack across all surfaces
  rustwin ocr [snip|window|screen|region x,y,w,h|status] [--lang ru|en-US]
                                         Instant Native WinRT Screen OCR (<70 ms, 0 extra weights, 0 VRAM)
  rustwin notify [list|sync|status|clear|dnd <on|off|toggle>] Zero-VRAM OS Notification Center & WPN Toast Interceptor
  rustwin tray [status|list|refresh|click <id> [left|right]] Cooperative Stage-B System Tray Host & Shell_TrayWnd Bridge
  rustwin settings [power|display|net]   Native OS Settings Hub (Power Plans, Display Hz, Mics, Network Adapters)
  rustwin drift [--heal]                 Windows Update Drift Guard (12 critical OS invariants + HKCU auto-heal)
  rustwin arc <pack|unpack|list|test>    Run the pure-Rust multithreaded archiver directly
  rustwin restore                        1-click rollback to stock Windows Explorer & HKCU defaults
  (Optional --features ai-ecosystem adds: ai, ai-ui, ask, search, sem, voice, intent, browser)
"
);

fn cmd_status() {
    println!("=== RustWin System Status ===");

    println!("\n[Disks]");
    for d in sys::query_disks() {
        let warn = if d.free_gb() < 5.0 { "  <-- LOW SPACE!" } else { "" };
        println!(
            "  {}:  {:>6.2} GB free / {:>6.1} GB total ({:>4.1}% used){warn}",
            d.letter,
            d.free_gb(),
            d.total_gb(),
            d.used_pct()
        );
    }

    println!("\n[GPU & Desktop VRAM Governor]");
    let snap = rustwin_vram::telemetry::collect_vram_snapshot();
    let vram_prof = rustwin_vram::policy::read_active_vram_profile();
    if let Some(ref adp) = snap.adapter {
        let pct = snap.vram_pct();
        let mode = if pct >= 75 || snap.has_active_compute_or_lease() {
            "CPU WARP (0 VRAM) + 1 video helper [VRAM >= 75% or compute active]"
        } else {
            "GPU Hardware + 4x NVDEC video helpers [VRAM < 75%]"
        };
        println!("  GPU:          {}", adp.name);
        println!(
            "  VRAM:         {} / {} MiB ({pct}% | WDDM Budget {} MiB)",
            snap.used_mib(),
            adp.dedicated_total_mib,
            adp.wddm_budget_mib
        );
        println!(
            "  VRAM Split:   Desktop {:.1} MiB (DWM/CSRSS {:.1} + Shell {:.1} + Apps {:.1}) | Compute {:.1} MiB",
            snap.desktop_total_mib(),
            snap.compositor_local_bytes as f64 / (1024.0 * 1024.0),
            snap.shell_local_bytes as f64 / (1024.0 * 1024.0),
            snap.desktop_local_bytes as f64 / (1024.0 * 1024.0),
            snap.compute_total_mib()
        );
        println!(
            "  VRAM Profile: {} | Renderer: {mode}",
            vram_prof.as_str().to_uppercase()
        );
    } else if let Some(g) = sys::query_gpu() {
        let pct = g.vram_pct();
        println!("  GPU:  {}", g.name);
        println!("  VRAM: {} / {} MiB ({pct}%, util {}%)", g.used_mib, g.total_mib, g.util_pct);
    } else {
        println!("  GPU:  DXGI & nvidia-smi unavailable");
    }

    println!("\n[RustWin Shell & Config]");
    let win_e = sys::reg_query_value(
        r"HKCU\Software\Classes\CLSID\{52205fd8-5dfb-447d-801a-d0b52f2e83e1}\shell\opennewwindow\command",
        None,
    )
    .unwrap_or_else(|| "Windows Explorer (stock)".into());
    let cfg_dir = std::env::var("RUSTYFILES_CONFIG_DIR").unwrap_or_else(|_| "(not set in current shell)".into());
    let bing = sys::reg_query_value(
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Search",
        Some("BingSearchEnabled"),
    )
    .unwrap_or_else(|| "default".into());
    let sync_ads = sys::reg_query_value(
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
        Some("ShowSyncProviderNotifications"),
    )
    .unwrap_or_else(|| "default".into());

    println!("  Win+E handler:     {win_e}");
    println!("  Config dir (env):  {cfg_dir}");
    println!("  OS Mode:           {}", os_mode::read_active_mode().as_str());
    println!(
        "  OS Daemon:         {}",
        daemon::read_running_pid().map_or_else(|| "STOPPED".into(), |p| format!("RUNNING (PID {p})"))
    );
    let ipc_t0 = std::time::Instant::now();
    let ipc_ok = rustwin_vram::ipc::send_request("{\"cmd\":\"ping\"}", 80)
        .is_ok_and(|r| r.contains("\"pong\":true"));
    println!(
        "  Named-Pipe Bus:    {}",
        if ipc_ok {
            format!("ONLINE ({} | {:.2} ms)", rustwin_vram::ipc::OS_PIPE_NAME, ipc_t0.elapsed().as_secs_f64() * 1000.0)
        } else {
            format!("OFFLINE ({})", rustwin_vram::ipc::OS_PIPE_NAME)
        }
    );
    let (hk_ok, hk_fail, hk_conflicts) = read_hotkey_status_summary();
    if hk_ok + hk_fail > 0 {
        println!(
            "  Global Hotkeys:    {hk_ok}/{} registered{}",
            hk_ok + hk_fail,
            if hk_conflicts.is_empty() {
                String::new()
            } else {
                format!(" (CONFLICTS: {})", hk_conflicts.join(", "))
            }
        );
    }
    let jsum = rustwin_vram::journal::summarize_journal();
    println!("  Change Journal:    {} transactional record(s) ({})", jsum.total_entries, rustwin_vram::journal::journal_path().display());
    let toast_j = notify::toast_interceptor_status_json();
    let toast_active = toast_j.contains("\"active\":true");
    let toast_db = toast_j.contains("\"db_found\":true");
    let toast_cursor = rustwin_vram::ipc::ipc_get_u32(&toast_j, "last_wpn_id").unwrap_or(0);
    let toast_n = rustwin_vram::ipc::ipc_get_u32(&toast_j, "intercepted_total").unwrap_or(0);
    println!(
        "  WPN Toast Intercept: {}",
        if toast_active {
            format!("ACTIVE (winsqlite3-wpn-wal | cursor #{toast_cursor} | {toast_n} intercepted)")
        } else if toast_db {
            format!("STANDBY (wpndatabase.db ready | cursor #{toast_cursor})")
        } else {
            "UNAVAILABLE (wpndatabase.db not found)".into()
        }
    );
    let tray_j = notify::tray_status_json();
    let basis_audit = rustwin_vram::nt_basis::audit_nt_basis();
    println!(
        "  NT OS Basis:       {}/{} invariants | timer {:.3} ms",
        basis_audit.applied_count,
        basis_audit.total_count,
        basis_audit.timer.current_ms()
    );
    let tray_mode = rustwin_vram::ipc::ipc_get_str(&tray_j, "mode").unwrap_or_else(|| "offline".into());
    let tray_exe = rustwin_vram::ipc::ipc_get_str(&tray_j, "owner_exe").unwrap_or_default();
    let tray_pid = rustwin_vram::ipc::ipc_get_u32(&tray_j, "owner_pid").unwrap_or(0);
    println!(
        "  System Tray Host:  {} ({}, PID {})",
        tray_mode,
        if tray_exe.is_empty() { "none" } else { &tray_exe },
        tray_pid
    );
    println!(
        "  Primary Shell:     {}",
        shell_boot::current_user_shell().unwrap_or_else(|| "Windows explorer.exe (Stage A beside)".into())
    );
    println!("  Install Root:      {}", rustwin_vram::paths::install_dir().display());
    println!("  BingSearchEnabled: {bing}");
    println!("  Explorer SyncAds:  {sync_ads}");
}

fn parse_hotkey_status_tsv(raw: &str) -> (usize, usize, Vec<String>) {
    let mut ok = 0usize;
    let mut fail = 0usize;
    let mut conflicts = Vec::new();
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = t.split('\t').collect();
        if parts.len() >= 4 {
            if parts[2] == "1" {
                ok += 1;
            } else {
                fail += 1;
                conflicts.push(parts[1].to_string());
            }
        }
    }
    (ok, fail, conflicts)
}

fn read_hotkey_status_summary() -> (usize, usize, Vec<String>) {
    // Primary path: live daemon IPC `"hotkey.status"` (eliminates elevated vs non-elevated path split-brain!)
    if let Some(live) = rustwin_vram::ipc::query_hotkey_status_via_ipc()
        && live.registered + live.failed > 0
    {
        return (live.registered, live.failed, live.conflicts);
    }
    // Fallback: read newest `hotkey-status.tsv` from either `%ProgramData%\RustWin\elevated` or `data_dir()`
    let Some(raw) = rustwin_vram::paths::read_daemon_state_file("hotkey-status.tsv") else {
        return (0, 0, Vec::new());
    };
    parse_hotkey_status_tsv(&raw)
}

fn cmd_doctor() -> i32 {
    println!("=== RustWin OS v{} Doctor ===", env!("CARGO_PKG_VERSION"));
    let mut warns = 0u32;
    let mut unknowns = 0u32;
    let check = |ok: bool, label: &str, detail: String, warns: &mut u32| {
        if ok {
            println!("  [PASS] {:<24} {}", label, detail);
        } else {
            *warns += 1;
            println!("  [WARN] {:<24} {}", label, detail);
        }
    };

    let shell = shell_boot::current_user_shell();
    let is_stage_b = shell
        .as_deref()
        .is_some_and(|s| s.to_ascii_lowercase().contains("rustyfiles"));
    if is_stage_b {
        check(
            true,
            "Primary Shell (Stage B)",
            shell.as_deref().unwrap_or("rustyfiles").to_string(),
            &mut warns,
        );
    } else {
        check(
            true,
            "OS Mode (Stage A)",
            "Windows Explorer (safe non-admin overlay mode)".into(),
            &mut warns,
        );
    }

    let d_pid = daemon::read_running_pid();
    check(
        d_pid.is_some(),
        "rustwind Daemon",
        d_pid.map_or_else(|| "STOPPED".into(), |p| format!("RUNNING (PID {p}, Hotkeys + P-Core Shield)")),
        &mut warns,
    );

    let ipc_t0 = std::time::Instant::now();
    let ipc_ok = rustwin_vram::ipc::send_request("{\"cmd\":\"ping\"}", 80)
        .is_ok_and(|r| r.contains("\"pong\":true"));
    check(
        ipc_ok,
        "IPC Control Bus",
        if ipc_ok {
            format!("ONLINE ({} | {:.2} ms)", rustwin_vram::ipc::OS_PIPE_NAME, ipc_t0.elapsed().as_secs_f64() * 1000.0)
        } else {
            format!("OFFLINE ({})", rustwin_vram::ipc::OS_PIPE_NAME)
        },
        &mut warns,
    );

    let (hk_ok, hk_fail, hk_conflicts) = read_hotkey_status_summary();
    check(
        hk_ok > 0 && hk_fail == 0,
        "Global Hotkeys",
        if hk_ok + hk_fail == 0 {
            "No status recorded (start rustwind)".into()
        } else if hk_fail == 0 {
            format!("{hk_ok}/{hk_ok} registered cleanly")
        } else {
            format!("{hk_ok}/{} registered; conflicts: {}", hk_ok + hk_fail, hk_conflicts.join(", "))
        },
        &mut warns,
    );

    let hub_exe = rustwin_vram::paths::sibling_exe("rustwin-hub.exe");
    let hub_ok = hub_exe.is_file();
    check(
        hub_ok,
        "Native Hub UI",
        if hub_ok {
            "0-VRAM Win32 rustwin-hub.exe present (legacy :8777 HTTP server removed)".into()
        } else {
            format!("Missing {}", hub_exe.display())
        },
        &mut warns,
    );

    let hmb = health::read_hmb_policy_label();
    check(
        !is_stage_b || hmb.starts_with('2') || hmb.starts_with('0'),
        "NVMe HmbAllocationPolicy",
        hmb,
        &mut warns,
    );

    let snap = rustwin_vram::telemetry::collect_vram_snapshot();
    let free_vram = snap.total_mib().saturating_sub(snap.used_mib());
    let desktop_vram = snap.desktop_total_mib();
    let compute_vram = snap.compute_total_mib();
    let vram_pct = snap.vram_pct();
    let vram_threshold = os_mode::read_vram_threshold_pct();
    let vram_healthy = evaluate_vram_health(snap.total_mib(), free_vram, vram_pct, vram_threshold);
    let vram_detail = format!(
        "{free_vram} / {} MiB free ({vram_pct}% used, threshold {vram_threshold}% | Desktop {desktop_vram:.1} MiB | Compute {compute_vram:.1} MiB)",
        snap.total_mib()
    );
    let gpu_label = snap
        .adapter
        .as_ref()
        .map_or("GPU VRAM".to_string(), |a| format!("VRAM ({})", a.name));
    check(vram_healthy, &gpu_label, vram_detail, &mut warns);

    let c_free = sys::query_disks()
        .into_iter()
        .find(|d| d.letter == 'C')
        .map_or(0.0, |d| d.free_gb());
    check(
        c_free >= 15.0,
        "System Drive C: Free",
        format!("{c_free:.2} GB free"),
        &mut warns,
    );

    let bin_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(PathBuf::from))
        .unwrap_or_else(rustwin_vram::paths::install_dir);
    let install_root = rustwin_vram::paths::install_dir();
    let same_bin_dir = paths_eq_win(&bin_dir, &install_root);
    let core_bins = [
        rustwin_vram::paths::sibling_exe("rustwin.exe"),
        rustwin_vram::paths::sibling_exe("rustwind.exe"),
        rustwin_vram::paths::sibling_exe("rustwin-pad.exe"),
        rustwin_vram::paths::sibling_exe("rustwin-palette.exe"),
        rustwin_vram::paths::sibling_exe("rustwin-bar.exe"),
        rustwin_vram::paths::sibling_exe("rustwin-hub.exe"),
    ];
    let present = core_bins.iter().filter(|p| p.is_file()).count();
    let bins_detail = if same_bin_dir {
        format!("{present}/{} present in {}", core_bins.len(), bin_dir.display())
    } else {
        format!(
            "{present}/{} present in {} (DIFFERS from install_dir {})",
            core_bins.len(),
            bin_dir.display(),
            install_root.display()
        )
    };
    check(
        present == core_bins.len() && same_bin_dir,
        "Core Native Binaries",
        bins_detail,
        &mut warns,
    );

    let jsum = rustwin_vram::journal::summarize_journal();
    let j_ok = rustwin_vram::data_dir().is_dir();
    check(
        j_ok,
        "OS Change Journal",
        format!("{} HKCU record(s) (HKLM scripts store JSON backups separately)", jsum.total_entries),
        &mut warns,
    );

    let toast_j = notify::toast_interceptor_status_json();
    let toast_active = toast_j.contains("\"active\":true");
    let toast_db = toast_j.contains("\"db_found\":true");
    let wpn_state = rustwin_vram::nt_basis::wpn_services_state();
    let toast_cursor = rustwin_vram::ipc::ipc_get_u32(&toast_j, "last_wpn_id").unwrap_or(0);
    let toast_n = rustwin_vram::ipc::ipc_get_u32(&toast_j, "intercepted_total").unwrap_or(0);
    match wpn_state {
        Some(true) => check(
            true,
            "WPN Toast Interceptor",
            if toast_active && toast_db {
                format!("ACTIVE (opt-in winsqlite3 read-only | WPN enabled | cursor #{toast_cursor} | {toast_n} intercepted)")
            } else {
                "STANDBY (opt-in OFF by default; WPN services healthy)".into()
            },
            &mut warns,
        ),
        Some(false) => check(
            false,
            "WPN Toast Interceptor",
            "BLOCKED: WpnService/WpnUserService Disabled (Start=4) — notifications will die after reboot!".into(),
            &mut warns,
        ),
        None => {
            unknowns += 1;
            println!(
                "  [UNKNOWN] {:<23} WpnService/WpnUserService Start DWORD unreadable or absent",
                "WPN Toast Interceptor"
            );
        }
    }

    let tray_owner = rustwin_vram::tray_host::probe_shell_tray_owner();
    let tray_j = notify::tray_status_json();
    let basis_audit = rustwin_vram::nt_basis::audit_nt_basis();
    let basis_ok = !is_stage_b || basis_audit.applied_count == basis_audit.total_count;
    check(
        basis_ok,
        "Windows NT OS Basis",
        if is_stage_b {
            format!(
                "{}/{} invariants active | NT timer {:.3} ms (run `rustwin basis`)",
                basis_audit.applied_count,
                basis_audit.total_count,
                basis_audit.timer.current_ms()
            )
        } else {
            format!(
                "Stage A user-space ({}/{} optional HKLM invariants | NT timer {:.3} ms)",
                basis_audit.applied_count,
                basis_audit.total_count,
                basis_audit.timer.current_ms()
            )
        },
        &mut warns,
    );
    let tray_mode = rustwin_vram::ipc::ipc_get_str(&tray_j, "mode").unwrap_or_else(|| "offline".into());
    check(
        tray_owner.is_some(),
        "System Tray (Shell_Tray)",
        match tray_owner.as_ref() {
            Some(o) => format!(
                "{tray_mode} -> {} (PID {}, HWND 0x{:X})",
                if o.exe.is_empty() { "unknown" } else { &o.exe },
                o.pid,
                o.hwnd
            ),
            None => "No Shell_TrayWnd host active".into(),
        },
        &mut warns,
    );

    // === Daily-Driver Invariant Contract ===
    // 1. Desktop Writable Guard
    let env_cfg = sys::reg_query_value(r"HKCU\Environment", Some("RUSTYFILES_CONFIG_DIR"));
    let env_cover = sys::reg_query_value(r"HKCU\Environment", Some("RUSTYFILES_COVER_REAL_DESKTOP"));
    let env_desk = sys::reg_query_value(r"HKCU\Environment", Some("RUSTYFILES_DESKTOP_DIR"));
    let desk_guard_ok = evaluate_desktop_guard(
        env_cfg.as_deref(),
        env_cover.as_deref(),
        env_desk.as_deref(),
    );
    let desk_detail = if env_cfg.as_deref().is_none_or(|s| s.trim().is_empty()) {
        "OK (RUSTYFILES_CONFIG_DIR unset)".into()
    } else if desk_guard_ok {
        "OK (RUSTYFILES_CONFIG_DIR guarded by COVER_REAL_DESKTOP/DESKTOP_DIR)".into()
    } else {
        "RUSTYFILES_CONFIG_DIR set without RUSTYFILES_COVER_REAL_DESKTOP=1 or RUSTYFILES_DESKTOP_DIR (run `rustwin doctor --heal`)".into()
    };
    check(desk_guard_ok, "Desktop Writable Guard", desk_detail, &mut warns);

    // 2. .txt / RustWin Pad / ShellNew / IFEO Integrity
    let pad_cmd = sys::reg_query_value(pad_assoc::PROG_ID_CMD_KEY, None);
    let app_cmd = sys::reg_query_value(pad_assoc::APP_CMD_KEY, None);
    let shell_new_ok = sys::reg_key_exists(pad_assoc::TXT_SHELL_NEW_KEY)
        || sys::reg_key_exists(r"HKLM\SOFTWARE\Classes\.txt\ShellNew");
    let ifeo_np_key = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\notepad.exe";
    let ifeo_dbg = sys::reg_query_value(ifeo_np_key, Some("Debugger"));
    let ifeo_uf = sys::reg_query_value(ifeo_np_key, Some("UseFilter"));
    let (pad_ifeo_ok, pad_ifeo_detail) = evaluate_pad_and_ifeo_integrity(
        pad_cmd.as_deref(),
        app_cmd.as_deref(),
        shell_new_ok,
        ifeo_dbg.as_deref(),
        ifeo_uf.as_deref(),
    );
    check(pad_ifeo_ok, "Txt/Pad/ShellNew/IFEO", pad_ifeo_detail, &mut warns);

    // 3. 4K GPU / WARP Sanity (mode-aware: Lean shell helpers allowed in Workstation/Gaming)
    let active_mode = os_mode::read_active_mode();
    let warp_entries = rustwin_vram::policy::list_warp_apps();
    let managed_warp_total = warp_entries
        .iter()
        .filter(|e| e.rustwin_managed && e.behaviors.to_ascii_lowercase().contains("forcewarp=1"))
        .count();
    let unexpected_warp = unexpected_managed_warp_apps(active_mode, &warp_entries);
    let rf_renderer = sys::reg_query_value(r"HKCU\Environment", Some("RUSTYFILES_RENDERER"));
    let wv2_args = sys::reg_query_value(r"HKCU\Environment", Some("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS"));
    let (warp_ok, warp_issues) = evaluate_warp_sanity(
        active_mode,
        snap.total_mib(),
        vram_pct,
        &unexpected_warp,
        rf_renderer.as_deref(),
        wv2_args.as_deref(),
    );
    let warp_detail = if warp_ok {
        format!(
            "OK (mode={}, VRAM {vram_pct}%, managed ForceWARP={managed_warp_total}, unexpected=0)",
            active_mode.as_str()
        )
    } else {
        format!(
            "Forced software rendering while VRAM is {vram_pct}% in {} mode: {} (run `rustwin doctor --heal`)",
            active_mode.as_str(),
            warp_issues.join("; ")
        )
    };
    check(warp_ok, "4K GPU / WARP Sanity", warp_detail, &mut warns);

    // 4. Modern Alt+Tab Check
    let alt_tab_raw = sys::reg_query_value(
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer",
        Some("AltTabSettings"),
    );
    let alt_tab_classic = parse_reg_dword_str(alt_tab_raw.as_deref()) == Some(1);
    check(
        !alt_tab_classic,
        "Modern Alt+Tab",
        if alt_tab_classic {
            "AltTabSettings=1 (classic XP Alt+Tab forced; run `rustwin doctor --heal`)".into()
        } else {
            "OK (modern Windows 11 Alt+Tab)".into()
        },
        &mut warns,
    );

    // 5. Stage B Shell Liveness / Orphan Check (resolves decoupled Winlogon\Shell path)
    if is_stage_b {
        let guard_exe = resolve_stage_b_guard_exe(
            shell.as_deref(),
            rustwin_vram::paths::sibling_exe("rustyfiles-shellguard.exe"),
        );
        let guard_file_ok = guard_exe.is_file();
        let guard_name = guard_exe
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("rustyfiles-shellguard.exe");
        let procs = rustwin_vram::telemetry::list_processes_with_parent();
        let guard_running = procs.iter().any(|(_, _, name)| {
            name.eq_ignore_ascii_case(guard_name)
                || name.eq_ignore_ascii_case("rustyfiles-shellguard.exe")
        });
        let vis_pids = visible_window_pids();
        let tray_rf_pid = tray_owner
            .as_ref()
            .filter(|o| o.exe.eq_ignore_ascii_case("rustyfiles.exe"))
            .map(|o| o.pid);
        let (rf_total, rf_orphans) =
            find_headless_rustyfiles_orphans(&procs, &vis_pids, tray_rf_pid);
        let (liveness_ok, detail) = evaluate_stage_b_liveness(
            &guard_exe,
            guard_file_ok,
            guard_running,
            rf_total,
            &rf_orphans,
        );
        check(liveness_ok, "Stage B Shell Liveness", detail, &mut warns);
    }

    let guard_sum = doctor_guard::print_sacred_guards(&doctor_guard::collect_sacred_guards());
    warns += guard_sum.warns;
    let fails = guard_sum.fails;
    unknowns += guard_sum.unknowns;

    println!("\nSummary: {warns} warning(s), {fails} fail(s), {unknowns} unknown(s).");
    if warns == 0 && fails == 0 && unknowns == 0 { 0 } else { 1 }
}

fn parse_reg_dword_str(raw: Option<&str>) -> Option<u32> {
    let t = raw?.trim();
    t.strip_prefix("0x")
        .or_else(|| t.strip_prefix("0X"))
        .and_then(|h| u32::from_str_radix(h, 16).ok())
        .or_else(|| t.parse::<u32>().ok())
}

fn paths_eq_win(a: &std::path::Path, b: &std::path::Path) -> bool {
    let norm = |p: &std::path::Path| {
        p.to_string_lossy()
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_ascii_lowercase()
    };
    norm(a) == norm(b)
}

fn evaluate_vram_health(total_mib: u64, free_mib: u64, vram_pct: u32, threshold_pct: u32) -> bool {
    total_mib > 0 && vram_pct < threshold_pct && free_mib >= 2048
}

fn evaluate_desktop_guard(
    cfg_dir: Option<&str>,
    cover_real: Option<&str>,
    desktop_dir: Option<&str>,
) -> bool {
    match cfg_dir.map(str::trim).filter(|s| !s.is_empty()) {
        None => true,
        Some(_) => {
            cover_real.is_some_and(|v| v.trim() == "1")
                || desktop_dir.is_some_and(|v| !v.trim().is_empty())
        }
    }
}

fn evaluate_pad_and_ifeo_integrity(
    pad_cmd: Option<&str>,
    app_cmd: Option<&str>,
    shell_new_exists: bool,
    ifeo_debugger: Option<&str>,
    ifeo_use_filter: Option<&str>,
) -> (bool, String) {
    let mut issues = Vec::new();
    let check_cmd = |label: &str, cmd: Option<&str>, issues: &mut Vec<String>| {
        if let Some(raw) = cmd {
            match pad_assoc::extract_exe_from_command(raw) {
                Some(exe) if std::path::Path::new(&exe).is_file() => {}
                Some(exe) => issues.push(format!("{label} target missing: {exe}")),
                None => issues.push(format!("{label} command unparseable: {raw}")),
            }
        }
    };
    check_cmd("RustWinPad.File", pad_cmd, &mut issues);
    check_cmd("Applications\\rustwin-pad.exe", app_cmd, &mut issues);
    if pad_cmd.is_some() && app_cmd.is_none() {
        issues.push("Applications\\rustwin-pad.exe open command missing".into());
    } else if app_cmd.is_some() && pad_cmd.is_none() {
        issues.push("RustWinPad.File open command missing".into());
    }
    if !shell_new_exists {
        issues.push(".txt\\ShellNew missing in HKLM and HKCU".into());
    }
    if let Some(dbg) = ifeo_debugger.map(str::trim).filter(|s| !s.is_empty()) {
        let uf = parse_reg_dword_str(ifeo_use_filter);
        if uf.unwrap_or(0) == 0 {
            issues.push(format!(
                "HKLM IFEO\\notepad.exe Debugger='{dbg}' with UseFilter={} (UWP Notepad conflict; run Admin restore-os-basis.ps1)",
                uf.map_or_else(|| "absent".into(), |v| v.to_string())
            ));
        }
    }
    if issues.is_empty() {
        let status = if pad_cmd.is_some() {
            "OK (RustWin Pad targets valid, .txt\\ShellNew present, no IFEO hijack)"
        } else {
            "OK (RustWin Pad not registered, .txt\\ShellNew present, no IFEO hijack)"
        };
        (true, status.into())
    } else {
        (false, issues.join("; "))
    }
}

fn is_lean_warp_shell_app(exe: &str) -> bool {
    let base = rustwin_vram::exe_basename_lower(exe);
    rustwin_vram::LEAN_WARP_SHELL_APPS
        .iter()
        .any(|&a| rustwin_vram::exe_basename_lower(a) == base)
}

fn unexpected_managed_warp_apps(
    mode: os_mode::OsMode,
    entries: &[rustwin_vram::policy::WarpAppEntry],
) -> Vec<String> {
    if mode == os_mode::OsMode::Compute {
        return Vec::new();
    }
    entries
        .iter()
        .filter(|e| e.rustwin_managed && e.behaviors.to_ascii_lowercase().contains("forcewarp=1"))
        .filter(|e| mode == os_mode::OsMode::Stock || !is_lean_warp_shell_app(&e.exe))
        .map(|e| e.exe.clone())
        .collect()
}

fn desired_managed_warp_apps_for_mode(
    mode: os_mode::OsMode,
    entries: &[rustwin_vram::policy::WarpAppEntry],
) -> Vec<String> {
    if mode == os_mode::OsMode::Stock {
        return Vec::new();
    }
    entries
        .iter()
        .filter(|e| {
            e.rustwin_managed
                && e.behaviors.to_ascii_lowercase().contains("forcewarp=1")
                && (mode == os_mode::OsMode::Compute || is_lean_warp_shell_app(&e.exe))
                && !rustwin_vram::is_warp_forbidden(&e.exe)
        })
        .map(|e| e.exe.clone())
        .collect()
}

fn evaluate_warp_sanity(
    mode: os_mode::OsMode,
    total_mib: u64,
    vram_pct: u32,
    unexpected_warp_apps: &[String],
    rf_renderer: Option<&str>,
    wv2_args: Option<&str>,
) -> (bool, Vec<String>) {
    let mut issues = Vec::new();
    if !unexpected_warp_apps.is_empty() {
        issues.push(format!(
            "{} unexpected managed ForceWARP=1 app(s): {}",
            unexpected_warp_apps.len(),
            unexpected_warp_apps.join(", ")
        ));
    }
    if rf_renderer.is_some_and(|v| v.trim().eq_ignore_ascii_case("cpu")) {
        issues.push("RUSTYFILES_RENDERER=cpu".into());
    }
    if wv2_args.is_some_and(|v| v.to_ascii_lowercase().contains("--use-angle=warp")) {
        issues.push("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS=--use-angle=warp".into());
    }
    let ok = mode == os_mode::OsMode::Compute
        || total_mib == 0
        || vram_pct >= 35
        || issues.is_empty();
    (ok, issues)
}

fn resolve_stage_b_guard_exe(shell_cmd: Option<&str>, fallback_sibling: PathBuf) -> PathBuf {
    if let Some(cmd) = shell_cmd
        && let Some(exe) = pad_assoc::extract_exe_from_command(cmd)
    {
        let p = PathBuf::from(exe);
        if p.is_absolute() {
            return p;
        }
    }
    fallback_sibling
}

fn evaluate_stage_b_liveness(
    guard_exe: &std::path::Path,
    guard_file_ok: bool,
    guard_running: bool,
    rf_total: usize,
    rf_orphans: &[u32],
) -> (bool, String) {
    let mut issues = Vec::new();
    if !guard_file_ok {
        issues.push(format!("missing guard {}", guard_exe.display()));
    }
    if !guard_running {
        issues.push("shellguard not running".into());
    }
    if rf_total == 0 {
        issues.push("no rustyfiles.exe running (Stage B shell dead)".into());
    } else if !rf_orphans.is_empty() {
        issues.push(format!(
            "{rf_total} rustyfiles.exe running with headless orphan PID(s) {:?}",
            rf_orphans
        ));
    }
    if issues.is_empty() {
        (
            true,
            format!(
                "shellguard running ({}) | rustyfiles.exe instances={rf_total} | headless orphans=0",
                guard_exe.display()
            ),
        )
    } else {
        (false, issues.join("; "))
    }
}

fn strip_warp_angle_flag(raw: &str) -> Option<String> {
    let kept: Vec<&str> = raw
        .split_whitespace()
        .filter(|tok| !tok.eq_ignore_ascii_case("--use-angle=warp"))
        .collect();
    if kept.is_empty() {
        None
    } else {
        Some(kept.join(" "))
    }
}

fn find_headless_rustyfiles_orphans(
    procs: &[(u32, u32, String)],
    visible_pids: &std::collections::HashSet<u32>,
    tray_owner_pid: Option<u32>,
) -> (usize, Vec<u32>) {
    let rf_pids: Vec<u32> = procs
        .iter()
        .filter(|(_, _, name)| name.eq_ignore_ascii_case("rustyfiles.exe"))
        .map(|(pid, _, _)| *pid)
        .collect();
    if rf_pids.len() <= 1 {
        return (rf_pids.len(), Vec::new());
    }
    let mut orphans: Vec<u32> = rf_pids
        .iter()
        .copied()
        .filter(|pid| !visible_pids.contains(pid) && Some(*pid) != tray_owner_pid)
        .collect();
    orphans.sort_unstable();
    (rf_pids.len(), orphans)
}

fn visible_window_pids() -> std::collections::HashSet<u32> {
    #[link(name = "user32")]
    unsafe extern "system" {
        fn EnumWindows(
            lpEnumFunc: unsafe extern "system" fn(isize, isize) -> i32,
            lParam: isize,
        ) -> i32;
        fn IsWindowVisible(hWnd: isize) -> i32;
        fn GetWindowThreadProcessId(hWnd: isize, lpdwProcessId: *mut u32) -> u32;
    }

    unsafe extern "system" fn cb(hwnd: isize, lparam: isize) -> i32 {
        unsafe {
            if IsWindowVisible(hwnd) != 0 {
                let mut pid = 0u32;
                let _ = GetWindowThreadProcessId(hwnd, &mut pid);
                if pid != 0 {
                    let set = &mut *(lparam as *mut std::collections::HashSet<u32>);
                    set.insert(pid);
                }
            }
        }
        1
    }

    let mut set = std::collections::HashSet::new();
    // SAFETY: `set` stays alive on the stack for the entire synchronous `EnumWindows` call.
    unsafe {
        let _ = EnumWindows(cb, (&raw mut set) as isize);
    }
    set
}

fn broadcast_env_change() {
    use std::os::windows::ffi::OsStrExt;
    const HWND_BROADCAST: isize = 0xFFFF;
    const WM_SETTINGCHANGE: u32 = 0x001A;
    const SMTO_ABORTIFHUNG: u32 = 0x0002;
    #[link(name = "user32")]
    unsafe extern "system" {
        fn SendMessageTimeoutW(
            hWnd: isize,
            Msg: u32,
            wParam: usize,
            lParam: isize,
            fuFlags: u32,
            uTimeout: u32,
            lpdwResult: *mut usize,
        ) -> isize;
    }
    let env_w: Vec<u16> = std::ffi::OsStr::new("Environment")
        .encode_wide()
        .chain(Some(0))
        .collect();
    let mut res = 0usize;
    // SAFETY: Valid NUL-terminated UTF-16 string live across synchronous timeout call.
    unsafe {
        let _ = SendMessageTimeoutW(
            HWND_BROADCAST,
            WM_SETTINGCHANGE,
            0,
            env_w.as_ptr() as isize,
            SMTO_ABORTIFHUNG,
            500,
            &mut res,
        );
    }
}

fn cmd_doctor_heal() -> i32 {
    println!("=== RustWin Doctor Safe HKCU Self-Repair ===");
    let mut repaired = 0u32;
    let mut failed = 0u32;
    let mut env_changed = false;

    // 1. Clear forced classic XP AltTabSettings=1
    let explorer_key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer";
    let alt_tab = sys::reg_query_value(explorer_key, Some("AltTabSettings"));
    if parse_reg_dword_str(alt_tab.as_deref()) == Some(1) {
        let _ = rustwin_vram::journal::record_before_mutation(
            "doctor_heal",
            "clear_classic_alttab",
            explorer_key,
            "AltTabSettings",
            "1",
            "(absent)",
        );
        match sys::run_silent_result("reg.exe", &["delete", explorer_key, "/v", "AltTabSettings", "/f"]) {
            Ok(_) => {
                println!("  [HEAL] Removed HKCU AltTabSettings=1 (modern Windows 11 Alt+Tab restored)");
                repaired += 1;
            }
            Err(e) => {
                eprintln!("  [ERR] Failed removing AltTabSettings: {e}");
                failed += 1;
            }
        }
    }

    // 2. Clear stale CPU/WARP env vars & unexpected managed ForceWARP entries outside compute mode
    let active_mode = os_mode::read_active_mode();
    if active_mode != os_mode::OsMode::Compute {
        let warp_entries = rustwin_vram::policy::list_warp_apps();
        let unexpected = unexpected_managed_warp_apps(active_mode, &warp_entries);
        if !unexpected.is_empty() {
            let kept = desired_managed_warp_apps_for_mode(active_mode, &warp_entries);
            let kept_refs: Vec<&str> = kept.iter().map(String::as_str).collect();
            let _ = rustwin_vram::journal::record_before_mutation(
                "doctor_heal",
                "reconcile_managed_warp_apps",
                r"HKCU\Software\Microsoft\Direct3D",
                "RustWinManaged",
                &unexpected.join(","),
                if kept.is_empty() { "(cleared)" } else { "lean-shell-only" },
            );
            match rustwin_vram::policy::sync_managed_warp_apps(&kept_refs) {
                Ok(_) => {
                    println!(
                        "  [HEAL] Removed {} unexpected managed ForceWARP=1 app(s) in {} mode: {}",
                        unexpected.len(),
                        active_mode.as_str(),
                        unexpected.join(", ")
                    );
                    repaired += 1;
                }
                Err(e) => {
                    eprintln!("  [ERR] Failed reconciling managed ForceWARP apps: {e}");
                    failed += 1;
                }
            }
        }
        if let Some(rf_ren) = sys::reg_query_value(r"HKCU\Environment", Some("RUSTYFILES_RENDERER"))
            && rf_ren.trim().eq_ignore_ascii_case("cpu")
        {
            let _ = rustwin_vram::journal::record_before_mutation(
                "doctor_heal",
                "clear_rustyfiles_cpu",
                r"HKCU\Environment",
                "RUSTYFILES_RENDERER",
                &rf_ren,
                "(absent)",
            );
            match sys::run_silent_result("reg.exe", &["delete", r"HKCU\Environment", "/v", "RUSTYFILES_RENDERER", "/f"]) {
                Ok(_) => {
                    println!("  [HEAL] Removed stale HKCU\\Environment\\RUSTYFILES_RENDERER=cpu");
                    repaired += 1;
                    env_changed = true;
                }
                Err(e) => {
                    eprintln!("  [ERR] Failed removing RUSTYFILES_RENDERER: {e}");
                    failed += 1;
                }
            }
        }
        if let Some(wv2) = sys::reg_query_value(
            r"HKCU\Environment",
            Some("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS"),
        ) && wv2.to_ascii_lowercase().contains("--use-angle=warp")
        {
            let next = strip_warp_angle_flag(&wv2);
            let _ = rustwin_vram::journal::record_before_mutation(
                "doctor_heal",
                "clear_wv2_warp",
                r"HKCU\Environment",
                "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS",
                &wv2,
                next.as_deref().unwrap_or("(absent)"),
            );
            let res = match next.as_deref() {
                None => sys::run_silent_result(
                    "reg.exe",
                    &["delete", r"HKCU\Environment", "/v", "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS", "/f"],
                ),
                Some(rem) => sys::run_silent_result(
                    "reg.exe",
                    &["add", r"HKCU\Environment", "/v", "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS", "/t", "REG_SZ", "/d", rem, "/f"],
                ),
            };
            match res {
                Ok(_) => {
                    println!("  [HEAL] Cleared --use-angle=warp from HKCU\\Environment\\WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS");
                    repaired += 1;
                    env_changed = true;
                }
                Err(e) => {
                    eprintln!("  [ERR] Failed updating WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS: {e}");
                    failed += 1;
                }
            }
        }
    }

    // 3. Repair stale RustWinPad.File / Applications\rustwin-pad.exe and missing .txt\ShellNew
    let pad_cmd = sys::reg_query_value(pad_assoc::PROG_ID_CMD_KEY, None);
    let app_cmd = sys::reg_query_value(pad_assoc::APP_CMD_KEY, None);
    let shell_new_ok = sys::reg_key_exists(pad_assoc::TXT_SHELL_NEW_KEY)
        || sys::reg_key_exists(r"HKLM\SOFTWARE\Classes\.txt\ShellNew");
    let pad_cmd_stale = pad_cmd
        .as_deref()
        .is_some_and(|raw| !pad_assoc::extract_exe_from_command(raw).is_some_and(|p| std::path::Path::new(&p).is_file()));
    let app_cmd_stale = app_cmd
        .as_deref()
        .is_some_and(|raw| !pad_assoc::extract_exe_from_command(raw).is_some_and(|p| std::path::Path::new(&p).is_file()));
    let pad_companion_mismatch = pad_cmd.is_some() != app_cmd.is_some();

    if pad_cmd_stale || app_cmd_stale || pad_companion_mismatch {
        if rustwin_vram::paths::sibling_exe("rustwin-pad.exe").is_file() {
            if pad_assoc::register_associations() == 0 {
                println!("  [HEAL] Repaired RustWin Pad associations & .txt\\ShellNew");
                repaired += 1;
            } else {
                failed += 1;
            }
        } else {
            eprintln!("  [WARN] Cannot repair RustWin Pad associations: rustwin-pad.exe not found next to rustwin.exe");
            failed += 1;
        }
    } else if !shell_new_ok {
        match pad_assoc::ensure_txt_shell_new() {
            Ok(()) => {
                pad_assoc::notify_assoc_changed();
                println!("  [HEAL] Created HKCU\\Software\\Classes\\.txt\\ShellNew (NullFile)");
                repaired += 1;
            }
            Err(e) => {
                eprintln!("  [ERR] Failed creating .txt\\ShellNew: {e}");
                failed += 1;
            }
        }
    }

    // 4. Desktop writable guard: set RUSTYFILES_COVER_REAL_DESKTOP=1 when RUSTYFILES_CONFIG_DIR is set without guard
    let env_cfg = sys::reg_query_value(r"HKCU\Environment", Some("RUSTYFILES_CONFIG_DIR"));
    let env_cover = sys::reg_query_value(r"HKCU\Environment", Some("RUSTYFILES_COVER_REAL_DESKTOP"));
    let env_desk = sys::reg_query_value(r"HKCU\Environment", Some("RUSTYFILES_DESKTOP_DIR"));
    if !evaluate_desktop_guard(env_cfg.as_deref(), env_cover.as_deref(), env_desk.as_deref()) {
        let _ = rustwin_vram::journal::record_before_mutation(
            "doctor_heal",
            "set_cover_real_desktop",
            r"HKCU\Environment",
            "RUSTYFILES_COVER_REAL_DESKTOP",
            env_cover.as_deref().unwrap_or("(absent)"),
            "1",
        );
        match sys::run_silent_result(
            "reg.exe",
            &["add", r"HKCU\Environment", "/v", "RUSTYFILES_COVER_REAL_DESKTOP", "/t", "REG_SZ", "/d", "1", "/f"],
        ) {
            Ok(_) => {
                println!("  [HEAL] Set HKCU\\Environment\\RUSTYFILES_COVER_REAL_DESKTOP=1");
                repaired += 1;
                env_changed = true;
            }
            Err(e) => {
                eprintln!("  [ERR] Failed setting RUSTYFILES_COVER_REAL_DESKTOP: {e}");
                failed += 1;
            }
        }
    }

    if env_changed {
        broadcast_env_change();
    }
    if repaired == 0 && failed == 0 {
        println!("  [OK] No HKCU daily-driver drift needed repair.");
    } else {
        println!("  [INFO] Repaired: {repaired} | Failed: {failed}");
    }
    println!();
    let doc_rc = cmd_doctor();
    if failed > 0 { 1 } else { doc_rc }
}

fn cmd_doctor_audit() -> i32 {
    println!("=== RustWin Anti-Cheat & Process Handle Ledger (Session Audit) ===");
    println!("  Kernel Driver Loaded:        NO (pure user-mode Win32/NT)");
    println!("  DLL Injection APIs Linked:   NO (0 WriteProcessMemory / CreateRemoteThread calls)");
    println!("  Target Policy:               Explicit desktop/compute allowlist only (0 games, 0 anti-cheats)");
    let ledger_rc = match rustwin_vram::ipc::send_request("{\"cmd\":\"audit.handles\"}", 250) {
        Ok(resp) if resp.contains("\"ok\":true") => {
            let get = |k: &str| rustwin_vram::ipc::ipc_get_u32(&resp, k);
            if let Some(ac_opened) = get("anticheat_handles_opened") {
                println!("  Daemon IPC Status:           ONLINE (\\\\.\\pipe\\rustwin-os)");
                println!("  OpenProcess(SET_INFO):       {} allowlisted call(s)", get("open_set_info").unwrap_or(0));
                println!("  OpenProcess(QUERY_LIMITED):  {} read-only call(s)", get("open_query_only").unwrap_or(0));
                println!("  OpenProcess(TERMINATE):      {} Stage-B XAML reap call(s)", get("open_terminate").unwrap_or(0));
                println!("  WDDM GPU Priority Writes:    {}", get("gpu_prio_writes").unwrap_or(0));
                println!("  CPU EcoQoS Writes:           {}", get("eco_qos_writes").unwrap_or(0));
                println!("  Working-Set Trims:           {}", get("working_set_trims").unwrap_or(0));
                println!("  Blocked System PIDs (<=4):   {}", get("blocked_system_pids").unwrap_or(0));
                println!("  Anti-Cheat Auto-Pauses:      {}", get("anticheat_pauses").unwrap_or(0));
                println!("  Anti-Cheat Handles Blocked:  {}", get("anticheat_handles_blocked").unwrap_or(0));
                println!(
                    "  Anti-Cheat Handles Opened:   {ac_opened} (vgc / EAC / BattlEye / FACEIT / EA-AC / ACE)"
                );
                i32::from(ac_opened > 0)
            } else {
                println!("  Daemon IPC Status:           ONLINE (missing Handle Ledger schema -> UNVERIFIED)");
                println!("  Anti-Cheat Handles Opened:   UNVERIFIED");
                1
            }
        }
        Ok(_) => {
            println!("  Daemon IPC Status:           ONLINE (daemon predates Handle Ledger -> UNVERIFIED)");
            println!("  Anti-Cheat Handles Opened:   UNVERIFIED (upgrade/restart rustwind)");
            1
        }
        Err(_) => {
            println!("  Daemon IPC Status:           OFFLINE (start rustwind to inspect live session ledger)");
            println!("  Anti-Cheat Handles Opened:   UNVERIFIED (daemon offline)");
            1
        }
    };
    let guard_sum = doctor_guard::print_sacred_guards(&doctor_guard::collect_sacred_guards());
    println!(
        "\nSacred Guardrails: {} warning(s), {} fail(s), {} unknown(s).",
        guard_sum.warns, guard_sum.fails, guard_sum.unknowns
    );
    i32::from(ledger_rc != 0 || guard_sum.fails > 0 || guard_sum.unknowns > 0)
}

fn cmd_win(rest: &[String]) -> i32 {
    match rest.first().map(String::as_str) {
        Some("unpin-all") => {
            match rustwin_vram::ipc::send_request("{\"cmd\":\"win.unpin_all\"}", 500) {
                Ok(r) if r.contains("\"ok\":true") => {
                    let count = rustwin_vram::ipc::ipc_get_u32(&r, "unpinned")
                        .or_else(|| rustwin_vram::ipc::ipc_get_u32(&r, "count"))
                        .or_else(|| rustwin_vram::ipc::ipc_get_u32(&r, "restored"));
                    match count {
                        Some(n) => println!("OK: Unpinned {n} window(s)"),
                        None => {
                            let msg = rustwin_vram::ipc::ipc_get_str(&r, "msg")
                                .unwrap_or_else(|| "Unpin-all request accepted".into());
                            println!("OK: {msg}");
                        }
                    }
                    0
                }
                Ok(r) => {
                    let err = rustwin_vram::ipc::ipc_get_str(&r, "error").unwrap_or(r);
                    eprintln!("ERROR: {err}");
                    1
                }
                Err(e) => {
                    eprintln!("ERROR: rustwind IPC unavailable: {e}");
                    1
                }
            }
        }
        _ => {
            eprintln!("Usage: rustwin win unpin-all");
            2
        }
    }
}

fn cmd_palette(rest: &[String]) -> i32 {
    let exe = rustwin_vram::paths::sibling_exe("rustwin-palette.exe");
    if !exe.is_file() {
        eprintln!("ERROR: rustwin-palette.exe not found at {}", exe.display());
        return 1;
    }
    match Command::new(&exe)
        .args(rest)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
    {
        Ok(_) => 0,
        Err(e) => {
            eprintln!("ERROR launching rustwin-palette.exe: {e}");
            1
        }
    }
}

fn cmd_bar(rest: &[String]) -> i32 {
    let exe = rustwin_vram::paths::sibling_exe("rustwin-bar.exe");
    if !exe.is_file() {
        eprintln!("ERROR: rustwin-bar.exe not found at {}", exe.display());
        return 1;
    }
    match rest.first().map(String::as_str).unwrap_or("start") {
        "qs" | "quick-settings" => match Command::new(&exe)
            .arg("--toggle-qs")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
        {
            Ok(_) => {
                println!("OK: Toggled RustWin Quick Settings Control Center");
                0
            }
            Err(e) => {
                eprintln!("ERROR toggling quick settings: {e}");
                1
            }
        },
        "stop" => {
            let _ = rustwin_vram::ipc::signal_bar_stop_via_ipc();
            let _ = Command::new(&exe)
                .arg("--stop")
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
            println!("OK: Sent stop signal to RustWin Bottom Taskbar Wings");
            0
        }
        "status" => {
            match Command::new(&exe).arg("--once-json").output() {
                Ok(out) => {
                    println!("{}", String::from_utf8_lossy(&out.stdout).trim());
                    0
                }
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    1
                }
            }
        }
        _ => {
            let _ = rustwin_vram::ipc::send_request("{\"cmd\":\"bar.start\"}", 80);
            match Command::new(&exe)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
            {
                Ok(_) => {
                    println!("OK: Started RustWin Unified Bottom Taskbar Wings (0.0 MiB VRAM)");
                    0
                }
                Err(e) => {
                    eprintln!("ERROR launching rustwin-bar.exe: {e}");
                    1
                }
            }
        }
    }
}

fn cmd_tile(rest: &[String]) -> i32 {
    let target = rest.first().map(String::as_str).unwrap_or("center");
    let exe = rustwin_vram::paths::sibling_exe("rustwind.exe");
    if !exe.is_file() {
        eprintln!("ERROR: rustwind.exe not found at {}", exe.display());
        return 1;
    }
    match Command::new(&exe)
        .args(["--tile", target])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
    {
        Ok(s) if s.success() => 0,
        Ok(s) => s.code().unwrap_or(1),
        Err(e) => {
            eprintln!("ERROR running rustwind --tile: {e}");
            1
        }
    }
}

fn cmd_desk(rest: &[String]) -> i32 {
    use rustwin_vram::vdesk;
    match rest.first().map(String::as_str).unwrap_or("status") {
        "switch" | "go" => {
            let Some(n) = rest.get(1).and_then(|s| s.parse::<u8>().ok()) else {
                eprintln!("Usage: rustwin desk switch <1..6>");
                return 2;
            };
            match vdesk::switch_desktop(n) {
                Ok((id, shown, hidden)) => {
                    let name = vdesk::desktop_name(id);
                    hardware::write_osd_trigger(
                        &format!("СТОЛ {id}"),
                        name,
                        (id as u32 * 100) / vdesk::DESKTOP_COUNT as u32,
                        "cyan",
                    );
                    println!("OK: Desktop {id} ({name}) active (shown {shown}, hidden {hidden})");
                    0
                }
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    1
                }
            }
        }
        "move" | "send" => {
            let Some(n) = rest.get(1).and_then(|s| s.parse::<u8>().ok()) else {
                eprintln!("Usage: rustwin desk move <1..6>");
                return 2;
            };
            match vdesk::move_foreground_to_desktop(n) {
                Ok(true) => {
                    let name = vdesk::desktop_name(n);
                    hardware::write_osd_trigger(
                        &format!("ОКНО → СТОЛ {n}"),
                        name,
                        (n as u32 * 100) / vdesk::DESKTOP_COUNT as u32,
                        "amber",
                    );
                    println!("OK: Moved focused window to desktop {n} ({name})");
                    0
                }
                Ok(false) => {
                    println!("INFO: Focused window is a protected shell surface (skipped)");
                    0
                }
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    1
                }
            }
        }
        "pin" => match vdesk::toggle_pin_foreground() {
            Ok(pinned) => {
                hardware::write_osd_trigger(
                    "ОКНО",
                    if pinned { "ЗАКРЕПЛЕНО НА ВСЕХ СТОЛАХ" } else { "ОТКРЕПЛЕНО" },
                    if pinned { 100 } else { 0 },
                    if pinned { "green" } else { "cyan" },
                );
                println!("OK: Window sticky pin -> {}", if pinned { "ON" } else { "OFF" });
                0
            }
            Err(e) => {
                eprintln!("ERROR: {e}");
                1
            }
        },
        "show-all" | "restore" => {
            let n = vdesk::restore_all_desktop_windows();
            hardware::write_osd_trigger("ВСЕ ОКНА", &format!("ВОЗВРАЩЕНО: {n}"), 100, "green");
            println!("OK: Restored {n} hidden virtual-desktop window(s); active desktop reset to 1");
            0
        }
        _ => {
            let (active, counts) = vdesk::desktop_summary();
            println!("=== RustWin OS Virtual Desktops (Active: {active} — {}) ===", vdesk::desktop_name(active));
            for i in 1..=vdesk::DESKTOP_COUNT {
                let mark = if i == active { "*" } else { " " };
                println!("  {mark} [{i}] {:<12} {} window(s)", vdesk::desktop_name(i), counts[(i - 1) as usize]);
            }
            0
        }
    }
}

fn cmd_power_os(rest: &[String]) -> i32 {
    use rustwin_vram::os_native::{PowerAction, execute_power_action};
    let Some(first) = rest.first().map(String::as_str) else {
        power::print_power_report();
        return 0;
    };
    if matches!(first, "status" | "plan" | "report") {
        power::print_power_report();
        return 0;
    }
    let Some(act) = PowerAction::parse(first) else {
        eprintln!("Unknown power action '{first}' (expected: status|lock|sleep|hibernate|signout|reboot|shutdown)");
        return 2;
    };
    let confirmed = rest.iter().any(|a| a == "--confirm" || a == "--yes" || a == "-y");
    if matches!(act, PowerAction::SignOut | PowerAction::Reboot | PowerAction::Shutdown) && !confirmed {
        eprintln!(
            "REFUSED (safety gate): `rustwin power {}` requires explicit `--confirm` flag.",
            act.as_str()
        );
        return 2;
    }
    let _ = rustwin_vram::journal::record_before_mutation(
        "power",
        act.as_str(),
        "os-session",
        "action",
        "running",
        act.as_str(),
    );
    match execute_power_action(act) {
        Ok(msg) => {
            println!("OK: {msg}");
            0
        }
        Err(e) => {
            eprintln!("ERROR: {e}");
            1
        }
    }
}

fn cmd_wifi(rest: &[String]) -> i32 {
    use rustwin_vram::os_native::{
        list_wifi_networks, wifi_connect_profile, wifi_disconnect_all, wifi_trigger_scan,
    };
    match rest.first().map(String::as_str).unwrap_or("list") {
        "scan" => match wifi_trigger_scan() {
            Ok(()) => {
                println!("OK: Wi-Fi scan triggered");
                0
            }
            Err(e) => {
                eprintln!("ERROR: {e}");
                1
            }
        },
        "connect" => {
            let ssid = rest[1..].join(" ");
            if ssid.trim().is_empty() {
                eprintln!("Usage: rustwin wifi connect <ssid-or-profile>");
                return 2;
            }
            match wifi_connect_profile(&ssid) {
                Ok(m) => {
                    println!("OK: {m}");
                    0
                }
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    1
                }
            }
        }
        "disconnect" => match wifi_disconnect_all() {
            Ok(m) => {
                println!("OK: {m}");
                0
            }
            Err(e) => {
                eprintln!("ERROR: {e}");
                1
            }
        },
        _ => match list_wifi_networks() {
            Ok(nets) => {
                println!("=== RustWin Native Wi-Fi ({} networks) ===", nets.len());
                for n in nets {
                    let conn = if n.connected { "CONNECTED" } else { "         " };
                    let sec = if n.secured { "WPA/SEC" } else { "OPEN   " };
                    println!("  [{conn}] {:>3}%  {sec}  {:<28} ({})", n.signal_pct, n.ssid, n.interface_desc);
                }
                0
            }
            Err(e) => {
                println!("Wi-Fi: {e}");
                0
            }
        },
    }
}

fn cmd_usb(rest: &[String]) -> i32 {
    use rustwin_vram::os_native::{eject_usb_drive, list_removable_usb_drives};
    match rest.first().map(String::as_str).unwrap_or("list") {
        "eject" | "remove" => {
            let Some(ch) = rest.get(1).and_then(|s| s.trim().chars().next()) else {
                eprintln!("Usage: rustwin usb eject <drive-letter>");
                return 2;
            };
            match eject_usb_drive(ch) {
                Ok(m) => {
                    hardware::write_osd_trigger("USB", &format!("{}: ИЗВЛЕЧЁН", ch.to_ascii_uppercase()), 100, "green");
                    println!("OK: {m}");
                    0
                }
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    1
                }
            }
        }
        _ => {
            let drives = list_removable_usb_drives();
            println!("=== RustWin Removable USB Drives ({}) ===", drives.len());
            if drives.is_empty() {
                println!("  (no removable USB drives mounted)");
            }
            for d in drives {
                println!(
                    "  {}:  {:<22} {:<6}  {:>6.1} / {:>6.1} GB free",
                    d.letter, d.label, d.fs_name, d.free_gb, d.total_gb
                );
            }
            0
        }
    }
}

fn cmd_apps(rest: &[String]) -> i32 {
    use rustwin_vram::os_native::list_installed_apps;
    match rest.first().map(String::as_str).unwrap_or("list") {
        "install" => {
            let pkg = rest[1..].join(" ");
            let trimmed = pkg.trim();
            if trimmed.is_empty() || trimmed.starts_with('-') {
                eprintln!("Usage: rustwin apps install <winget-id>");
                return 2;
            }
            match Command::new("winget.exe")
                .args(["install", "--id", trimmed, "-e", "--accept-package-agreements", "--accept-source-agreements"])
                .status()
            {
                Ok(s) => s.code().unwrap_or(1),
                Err(e) => {
                    eprintln!("ERROR launching winget: {e}");
                    1
                }
            }
        }
        "uninstall" | "remove" => {
            let pkg = rest[1..].join(" ");
            let trimmed = pkg.trim();
            if trimmed.is_empty() || trimmed.starts_with('-') {
                eprintln!("Usage: rustwin apps uninstall <name-or-id>");
                return 2;
            }
            match Command::new("winget.exe")
                .args(["uninstall", "--name", trimmed])
                .status()
            {
                Ok(s) => s.code().unwrap_or(1),
                Err(e) => {
                    eprintln!("ERROR launching winget: {e}");
                    1
                }
            }
        }
        sub => {
            let filter = if matches!(sub, "search" | "find" | "list") {
                rest[1..].join(" ").to_ascii_lowercase()
            } else {
                rest.join(" ").to_ascii_lowercase()
            };
            let apps: Vec<_> = list_installed_apps()
                .into_iter()
                .filter(|a| {
                    filter.is_empty()
                        || a.name.to_ascii_lowercase().contains(&filter)
                        || a.publisher.to_ascii_lowercase().contains(&filter)
                })
                .collect();
            println!("=== RustWin Installed Apps ({}) ===", apps.len());
            for a in apps.iter().take(60) {
                println!(
                    "  [{:<4}] {:<44} {:<16} {:>7.1} MB  {}",
                    a.scope,
                    a.name.chars().take(44).collect::<String>(),
                    a.version.chars().take(16).collect::<String>(),
                    a.size_mb,
                    a.publisher.chars().take(24).collect::<String>()
                );
            }
            if apps.len() > 60 {
                println!("  ... and {} more (use `rustwin apps search <query>` to filter)", apps.len() - 60);
            }
            0
        }
    }
}

fn cmd_journal() -> i32 {
    let entries = rustwin_vram::journal::read_journal();
    let sum = rustwin_vram::journal::summarize_journal();
    println!(
        "=== RustWin OS Transactional Change Journal ({} entries) ===",
        sum.total_entries
    );
    println!("  File: {}", rustwin_vram::journal::journal_path().display());
    if !sum.subsystems.is_empty() {
        let parts: Vec<String> = sum
            .subsystems
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        println!("  Subsystems: {}", parts.join(" · "));
    }
    if entries.is_empty() {
        println!("  (no recorded mutations yet)");
        return 0;
    }
    println!("\n[Latest {} records]", entries.len().min(15));
    for e in entries.iter().rev().take(15) {
        println!(
            "  ts={} [{}] {} {} : {} -> {}",
            e.ts_unix, e.subsystem, e.op, e.target, e.before_val, e.after_val
        );
    }
    0
}

fn cmd_apply(rest: &[String]) -> i32 {
    let dry_run = rest.iter().any(|a| a == "--dry-run" || a == "-n");
    let manifest = os_mode::manifest_path();
    let mode = os_mode::read_active_mode();
    let raw = fs::read_to_string(&manifest).unwrap_or_default();
    let bar_wanted = !raw.lines().any(|l| {
        l.split_once('=')
            .is_some_and(|(k, v)| k.trim() == "top_bar" && v.trim().eq_ignore_ascii_case("false"))
    });
    let drift_before = drift::audit_drift();
    println!(
        "=== RustWin Declarative OS Apply ({}) ===",
        if dry_run { "DRY-RUN" } else { "LIVE" }
    );
    println!("  Manifest:  {}", manifest.display());
    println!("  OS Mode:   {} | Bottom Bar: {}", mode.as_str(), bar_wanted);
    println!(
        "  Invariants before: {}/{} OK (HKCU drift={}, HKLM drift={})",
        drift_before.passed, drift_before.total, drift_before.drifted_hkcu, drift_before.drifted_hklm
    );
    if dry_run {
        println!("  Plan:");
        println!("    1. Enforce OS mode '{}' + VRAM profile", mode.as_str());
        if mode != os_mode::OsMode::Stock {
            println!("    2. Apply verified HKCU fixes ({} drifted)", drift_before.drifted_hkcu);
            println!("    3. Ensure OS theme, rustwind daemon & bottom taskbar wings={bar_wanted}");
        } else {
            println!("    2. Stock mode: keep daemon/bar stopped and VRAM profile stock");
        }
        println!("    4. Re-audit 12 Windows Update Drift invariants");
        return 0;
    }

    let _ = rustwin_vram::journal::record_before_mutation(
        "apply",
        "converge",
        &manifest.display().to_string(),
        "mode",
        mode.as_str(),
        mode.as_str(),
    );
    let mut exit_code = 0;
    if os_mode::switch_mode(mode) != 0 {
        exit_code = 1;
    }
    if mode != os_mode::OsMode::Stock {
        let (applied, failed) = fixes::apply_all();
        println!("  [OK] HKCU fixes converged: {applied} applied, {failed} failed");
        if failed > 0 {
            exit_code = 1;
        }
        if daemon::read_running_pid().is_none() {
            let _ = daemon::start_daemon();
        }
        if bar_wanted {
            let _ = cmd_bar(&["start".into()]);
        } else {
            let _ = cmd_bar(&["stop".into()]);
        }
    } else {
        let _ = cmd_bar(&["stop".into()]);
    }
    let drift_after = drift::audit_drift();
    println!(
        "  [DONE] Invariants after: {}/{} OK (HKCU drift={}, HKLM drift={})",
        drift_after.passed, drift_after.total, drift_after.drifted_hkcu, drift_after.drifted_hklm
    );
    exit_code
}

fn cmd_bt(rest: &[String]) -> i32 {
    match rest.first().map(String::as_str).unwrap_or("status") {
        "discoverable" => {
            let on = match rest.get(1).map(|s| s.to_ascii_lowercase()).as_deref() {
                Some("on" | "1" | "true") => true,
                Some("off" | "0" | "false") => false,
                _ => {
                    eprintln!("Usage: rustwin bt discoverable <on|off>");
                    return 2;
                }
            };
            match rustwin_vram::os_native::set_bluetooth_discoverable(on) {
                Ok(n) => {
                    println!(
                        "OK: Bluetooth discovery {} on {n} radio(s)",
                        if on { "ENABLED" } else { "DISABLED" }
                    );
                    0
                }
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    1
                }
            }
        }
        _ => {
            let snap = rustwin_vram::os_native::query_bluetooth_snapshot();
            println!("=== RustWin Native Bluetooth (BluetoothAPIs.dll) ===");
            if !snap.available {
                println!("  No active Bluetooth radio adapter detected.");
                return 0;
            }
            for r in &snap.radios {
                println!(
                    "  Radio: {} [{}] | connectable={} discoverable={}",
                    r.name, r.address, r.connectable, r.discoverable
                );
            }
            if snap.devices.is_empty() {
                println!("  Paired devices: (none)");
            } else {
                println!("  Devices ({}):", snap.devices.len());
                for d in &snap.devices {
                    let st = if d.connected { "CONNECTED" } else { "paired" };
                    println!(
                        "    [{:<9}] {:<24} ({:<10}) {}",
                        st, d.name, d.category, d.address
                    );
                }
            }
            0
        }
    }
}

fn cmd_vpn(rest: &[String]) -> i32 {
    match rest.first().map(String::as_str).unwrap_or("status") {
        "connect" => {
            let name = rest[1..].join(" ");
            if name.trim().is_empty() {
                eprintln!("Usage: rustwin vpn connect <profile-name>");
                return 2;
            }
            match rustwin_vram::os_native::connect_ras_vpn(&name) {
                Ok(msg) => {
                    println!("OK: {msg}");
                    0
                }
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    1
                }
            }
        }
        "disconnect" => {
            let name = rest[1..].join(" ");
            match rustwin_vram::os_native::disconnect_ras_vpn(&name) {
                Ok(msg) => {
                    println!("OK: {msg}");
                    0
                }
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    1
                }
            }
        }
        _ => {
            let profiles = rustwin_vram::os_native::list_vpn_profiles();
            println!("=== RustWin Native VPN (rasapi32.dll + TUN/WireGuard) ===");
            if profiles.is_empty() {
                println!("  No Windows RAS VPN profiles or active TUN VPN adapters detected.");
                return 0;
            }
            for p in &profiles {
                let st = if p.connected { "ACTIVE" } else { "idle" };
                println!(
                    "  [{:<6}] [{:<3}] {:<24} {}",
                    st,
                    p.kind.to_uppercase(),
                    p.name,
                    p.device
                );
            }
            0
        }
    }
}

fn cmd_kbd(rest: &[String]) -> i32 {
    match rest.first().map(String::as_str).unwrap_or("status") {
        "alt-tab" => {
            let on = match rest.get(1).map(|s| s.to_ascii_lowercase()).as_deref() {
                Some("on" | "1" | "true") => true,
                Some("off" | "0" | "false") => false,
                _ => {
                    eprintln!("Usage: rustwin kbd alt-tab <on|off>");
                    return 2;
                }
            };
            match os_mode::set_kbd_hook_flag(Some(on), None) {
                Ok((at, wk)) => {
                    println!("OK: Alt+Tab hook={} | Win-key hook={}", at, wk);
                    0
                }
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    1
                }
            }
        }
        "win-key" | "win" => {
            let on = match rest.get(1).map(|s| s.to_ascii_lowercase()).as_deref() {
                Some("on" | "1" | "true") => true,
                Some("off" | "0" | "false") => false,
                _ => {
                    eprintln!("Usage: rustwin kbd win-key <on|off>");
                    return 2;
                }
            };
            match os_mode::set_kbd_hook_flag(None, Some(on)) {
                Ok((at, wk)) => {
                    println!("OK: Alt+Tab hook={} | Win-key hook={}", at, wk);
                    0
                }
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    1
                }
            }
        }
        _ => {
            let (at, wk) = os_mode::read_kbd_hook_flags();
            let live = rustwin_vram::ipc::send_request("{\"cmd\":\"kbd.status\"}", 100).ok();
            let active = live.as_deref().is_some_and(|s| s.contains("\"hook_active\":true"));
            println!("=== RustWin Opt-In Low-Level Keyboard Hooks (WH_KEYBOARD_LL) ===");
            println!("  Hook Attached:     {}", if active { "YES" } else { "NO (0 ns overhead)" });
            println!("  Intercept Alt+Tab: {} (default: false -> opens DWM Switcher)", at);
            println!("  Intercept Win Tap: {} (default: false -> opens Palette; Win+E/R/L untouched)", wk);
            0
        }
    }
}

fn cmd_tray(rest: &[String]) -> i32 {
    match rest.first().map(String::as_str).unwrap_or("status") {
        "refresh" | "broadcast" => {
            let ok = match rustwin_vram::ipc::send_request("{\"cmd\":\"tray.refresh\"}", 250) {
                Ok(r) if r.contains("\"ok\":true") => true,
                _ => rustwin_vram::tray_host::broadcast_taskbar_created(),
            };
            if ok {
                println!("OK: Broadcasted TaskbarCreated to all running tray apps");
                0
            } else {
                eprintln!("ERROR: Failed to broadcast TaskbarCreated");
                1
            }
        }
        "click" => {
            let Some(id) = rest.get(1).and_then(|s| s.parse::<u32>().ok()).filter(|&n| n > 0) else {
                eprintln!("Usage: rustwin tray click <id> [left|right]");
                return 2;
            };
            let btn = rest
                .get(2)
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_else(|| "left".into());
            if btn != "left" && btn != "right" {
                eprintln!("Usage: rustwin tray click <id> [left|right]");
                return 2;
            }
            let req = format!("{{\"cmd\":\"tray.click\",\"id\":{id},\"button\":\"{btn}\"}}");
            match rustwin_vram::ipc::send_request(&req, 350) {
                Ok(r) if r.contains("\"ok\":true") => {
                    let msg = rustwin_vram::ipc::ipc_get_str(&r, "msg").unwrap_or_else(|| "OK".into());
                    println!("OK: {msg}");
                    0
                }
                Ok(r) => {
                    let err = rustwin_vram::ipc::ipc_get_str(&r, "error").unwrap_or(r);
                    eprintln!("ERROR: {err}");
                    1
                }
                Err(e) => {
                    eprintln!("ERROR: rustwind IPC unavailable: {e}");
                    1
                }
            }
        }
        _ => {
            let j = notify::tray_status_json();
            let mode = rustwin_vram::ipc::ipc_get_str(&j, "mode").unwrap_or_else(|| "offline".into());
            let exe = rustwin_vram::ipc::ipc_get_str(&j, "owner_exe").unwrap_or_default();
            let pid = rustwin_vram::ipc::ipc_get_u32(&j, "owner_pid").unwrap_or(0);
            let balloons = rustwin_vram::ipc::ipc_get_u32(&j, "balloons_intercepted").unwrap_or(0);
            let live_owner = rustwin_vram::tray_host::probe_shell_tray_owner();
            println!("=== RustWin Cooperative System Tray Host ===");
            println!("  Mode:          {mode}");
            println!(
                "  Shell_TrayWnd: {} (PID {}, HWND 0x{:X})",
                if exe.is_empty() { "none" } else { &exe },
                pid,
                live_owner.as_ref().map_or(0, |o| o.hwnd)
            );
            println!("  NIF_INFO Balloons Intercepted: {balloons}");
            if mode == "delegated" {
                println!("  Cooperation:   Zero-collision mode — tray icons are rendered live by {exe} without Shell_TrayWnd conflict.");
                println!("  Tip:           Run `rustwin tray refresh` to broadcast TaskbarCreated to re-register any missing tray icons.");
            } else {
                println!("  Raw Snapshot:  {j}");
            }
            0
        }
    }
}

fn cmd_restore() -> i32 {
    println!("=== RustWin Restore ===");
    let mut exit_code = 0;
    let restored_wins = rustwin_vram::vdesk::restore_all_desktop_windows();
    if restored_wins > 0 {
        println!("  [OK] Unhid {restored_wins} virtual-desktop window(s)");
    }
    let _ = hardware::set_night_light(false, 0);
    let _ = rustwin_vram::ipc::signal_bar_stop_via_ipc();
    let _ = cmd_bar(&["stop".into()]);
    let _ = daemon::stop_daemon();
    let _ = daemon::uninstall_startup();
    if shell_boot::disable_primary_shell() != 0 {
        exit_code = 1;
    }
    let _ = theme_os::rollback_os_theme();
    let _ = pad_assoc::unregister_associations();
    if vram::restore_all() != 0 {
        exit_code = 1;
    }
    let rf = rustwin_vram::paths::sibling_exe("rustyfiles.exe");
    if rf.is_file() {
        let status = Command::new(&rf).arg("--unset-default").status();
        match status {
            Ok(s) if s.success() => println!("  [OK] Default file manager restored to Windows Explorer"),
            _ => {
                eprintln!("  [ERR] Failed to run rustyfiles --unset-default");
                exit_code = 1;
            }
        }
    }
    display::restore_display_defaults();
    let (rolled, failed) = fixes::rollback_all();
    let _ = os_mode::switch_mode(os_mode::OsMode::Stock);
    if failed > 0 {
        eprintln!("  [WARN] Rolled back {rolled} HKCU fixes ({failed} had errors).");
        exit_code = 1;
    } else {
        println!("  [OK] Rolled back {rolled} HKCU Windows 11 fixes + display defaults.");
        println!("  Note: MenuShowDelay/TaskbarAnimations take full effect after Explorer restart or sign-out.");
    }
    if exit_code == 0 {
        rustwin_vram::journal::archive_journal_after_restore();
        println!("  [OK] Archived transactional OS change journal cleanly.");
    }
    exit_code
}

fn main() {
    rustwin_vram::paths::migrate_legacy_rustyfiles_clipboard_if_present();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        print!("{USAGE}");
        return;
    };
    if cmd == "--ifeo" {
        let target = args.get(1).map(String::as_str).unwrap_or("");
        let tail = if args.len() > 2 { &args[2..] } else { &[] };
        std::process::exit(basis::dispatch_ifeo(target, tail));
    }
    let rest = &args[1..];
    let code = match cmd {
        "status" => {
            cmd_status();
            0
        }
        "basis" => basis::cmd_basis(rest),
        "doctor" => {
            if rest.iter().any(|a| a == "--audit" || a == "--handles") {
                cmd_doctor_audit()
            } else if rest.iter().any(|a| a == "--heal") {
                cmd_doctor_heal()
            } else {
                cmd_doctor()
            }
        }
        "apply" => cmd_apply(rest),
        "journal" => cmd_journal(),
        "wifi" => cmd_wifi(rest),
        "bt" | "bluetooth" => cmd_bt(rest),
        "vpn" => cmd_vpn(rest),
        "kbd" | "keyboard" => cmd_kbd(rest),
        "usb" => cmd_usb(rest),
        "apps" => cmd_apps(rest),
        "bar" => cmd_bar(rest),
        "desk" => cmd_desk(rest),
        "palette" => cmd_palette(rest),
        "tile" => cmd_tile(rest),
        "vram" => vram::run_vram_cmd(rest),
        "lease" => vram::run_lease_cmd(rest),
        "run" => vram::run_leased_process_cmd(rest),
        "mode" => match rest.first().map(String::as_str) {
            Some(arg) => match os_mode::OsMode::parse(arg) {
                Some(m) => os_mode::switch_mode(m),
                None => {
                    eprintln!("Unknown mode '{arg}' (expected: workstation, compute, gaming, stock)");
                    2
                }
            },
            None => {
                os_mode::print_mode_status();
                0
            }
        },
        "theme" => {
            if rest.iter().any(|a| a == "--apply") {
                theme_os::apply_os_theme()
            } else if rest.iter().any(|a| a == "--rollback") {
                theme_os::rollback_os_theme()
            } else {
                theme_os::print_theme_status();
                0
            }
        }
        "shell" => {
            if rest.iter().any(|a| a == "--enable-primary") {
                shell_boot::enable_primary_shell()
            } else if rest.iter().any(|a| a == "--disable-primary") {
                shell_boot::disable_primary_shell()
            } else {
                shell_boot::print_shell_status();
                0
            }
        }
        "daemon" => match rest.first().map(String::as_str) {
            Some("start") => daemon::start_daemon(),
            Some("stop") => daemon::stop_daemon(),
            Some("install-startup") => daemon::install_startup(),
            Some("uninstall-startup") => daemon::uninstall_startup(),
            Some("status") | None => {
                daemon::print_daemon_status();
                0
            }
            Some(other) => {
                eprintln!("Unknown daemon command: {other}");
                2
            }
        },
        "crashes" => {
            let mut days = 7u32;
            if let Some(pos) = rest.iter().position(|a| a == "--days")
                && let Some(v) = rest.get(pos + 1).and_then(|s| s.parse::<u32>().ok())
            {
                days = v.clamp(1, 365);
            }
            crashes::print_crash_report(days)
        }
        "space" => {
            let mut target = PathBuf::from(
                std::env::var("USERPROFILE").unwrap_or_else(|_| ".".into()),
            );
            let mut top = 15usize;
            let mut i = 0;
            while i < rest.len() {
                if rest[i] == "--top" {
                    if let Some(v) = rest.get(i + 1).and_then(|s| s.parse::<usize>().ok()) {
                        top = v.clamp(1, 100);
                    }
                    i += 2;
                } else if !rest[i].starts_with('-') {
                    target = PathBuf::from(&rest[i]);
                    i += 1;
                } else {
                    i += 1;
                }
            }
            space::print_space_report(&target, top);
            0
        }
        "clean" => {
            let apply = rest.iter().any(|a| a == "--apply");
            let quiet = rest.iter().any(|a| a == "--quiet" || a == "-q");
            let _ = space::run_clean_with_opts(apply, quiet);
            0
        }
        "display" => {
            if rest.iter().any(|a| a == "--optimize") {
                display::apply_display_optimizations();
            } else {
                display::print_display_status();
            }
            0
        }
        "fix" => {
            if rest.iter().any(|a| a == "--apply") {
                let (ok, fail) = fixes::apply_all();
                println!("Applied {ok} verified HKCU Windows 11 fixes (failed: {fail}).\n");
                fixes::print_audit_report();
                i32::from(fail > 0)
            } else if rest.iter().any(|a| a == "--rollback") {
                let (rolled, fail) = fixes::rollback_all();
                println!("Rolled back {rolled} HKCU Windows 11 fixes (failed: {fail}).\n");
                fixes::print_audit_report();
                i32::from(fail > 0)
            } else {
                fixes::print_audit_report();
                0
            }
        }
        "benchmark" => {
            let json_path = rest
                .iter()
                .position(|a| a == "--json")
                .and_then(|i| rest.get(i + 1))
                .map(PathBuf::from);
            benchmark::run_benchmark(json_path.as_deref())
        }
        "prove" => benchmark::run_prove_cmd(rest),
        "bench" => {
            let card_path = rest
                .iter()
                .position(|a| a == "--card")
                .and_then(|i| rest.get(i + 1))
                .filter(|s| !s.starts_with('-'))
                .map(PathBuf::from);
            benchmark::run_bench_card(card_path.as_deref())
        }
        "update" => benchmark::run_update_cmd(rest),
        "ui" => {
            let port = rest
                .iter()
                .position(|a| a == "--port")
                .and_then(|i| rest.get(i + 1))
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(8777);
            let no_open = rest.iter().any(|a| a == "--no-open");
            ui::serve(port, !no_open)
        }
        "net" => {
            if rest.iter().any(|a| a == "--ports" || a == "--live" || a == "ports") {
                net::print_net_ports_report();
            } else {
                net::print_net_report();
            }
            0
        }
        "startup" => {
            if rest.iter().any(|a| a == "--ui") {
                ui::launch_startup_window(8777)
            } else {
                startup::print_startup_report();
                0
            }
        }
        "hub" => {
            let tab = match rest.first().map(String::as_str).unwrap_or("processes") {
                "apps" | "programs" | "uninstall" | "appwiz" => "apps",
                "notifications" | "notifs" | "notif" => "notifications",
                "audio" | "mixer" => "audio",
                "settings" | "prefs" | "control" => "settings",
                "startup" | "autostart" => "startup",
                "system" | "basis" | "health" => "system",
                "about" | "hotkeys" => "about",
                _ => "processes",
            };
            if ui::launch_native_hub(tab) {
                0
            } else {
                eprintln!("ERROR: rustwin-hub.exe not found next to rustwin.exe.");
                1
            }
        }
        "power" => cmd_power_os(rest),
        "taskmgr" => match rest.first().map(String::as_str) {
            Some(act @ ("eco" | "normal" | "boost")) => match rest.get(1).and_then(|s| s.parse::<u32>().ok()) {
                Some(pid) => match taskmgr::set_pid_mode(pid, act) {
                    Ok(msg) => {
                        println!("OK: {msg}");
                        0
                    }
                    Err(e) => {
                        eprintln!("ERROR: {e}");
                        1
                    }
                },
                None => {
                    eprintln!("Usage: rustwin taskmgr {act} <pid>");
                    2
                }
            },
            Some("kill") => match rest.get(1).and_then(|s| s.parse::<u32>().ok()) {
                Some(pid) => match taskmgr::kill_pid(pid) {
                    Ok(msg) => {
                        println!("OK: {msg}");
                        0
                    }
                    Err(e) => {
                        eprintln!("ERROR: {e}");
                        1
                    }
                },
                None => {
                    eprintln!("Usage: rustwin taskmgr kill <pid>");
                    2
                }
            },
            _ => {
                if rest.iter().any(|a| a == "--cli" || a == "--top") {
                    let top = rest
                        .iter()
                        .position(|a| a == "--top")
                        .and_then(|i| rest.get(i + 1))
                        .and_then(|s| s.parse::<usize>().ok())
                        .unwrap_or(20)
                        .clamp(5, 100);
                    taskmgr::print_cli_top(top);
                    0
                } else {
                    ui::launch_taskmgr_window(8777)
                }
            }
        },
        "ai" => {
            #[cfg(feature = "ai-ecosystem")]
            {
                ai_bridge::run_ai_cmd(rest)
            }
            #[cfg(not(feature = "ai-ecosystem"))]
            {
                let _ = rest;
                eprintln!("rustwin ai: requires the opt-in `ai-ecosystem` Cargo feature (Doctrine v6.0 Law 6).");
                2
            }
        }
        "ai-ui" => {
            #[cfg(feature = "ai-ecosystem")]
            {
                ui::launch_ai_hub_window(8777)
            }
            #[cfg(not(feature = "ai-ecosystem"))]
            {
                eprintln!("rustwin ai-ui: requires the opt-in `ai-ecosystem` Cargo feature.");
                2
            }
        }
        "ask-mei" => {
            #[cfg(feature = "ai-ecosystem")]
            {
                ui::launch_ask_mei_window(8777)
            }
            #[cfg(not(feature = "ai-ecosystem"))]
            {
                eprintln!("rustwin ask-mei: requires the opt-in `ai-ecosystem` Cargo feature.");
                2
            }
        }
        "services" => services::run_services_cmd(rest),
        "security" => security::run_security_cmd(rest),
        "browser" => {
            #[cfg(feature = "ai-ecosystem")]
            {
                browser::run_browser_cmd(rest)
            }
            #[cfg(not(feature = "ai-ecosystem"))]
            {
                let _ = rest;
                eprintln!("rustwin browser: requires the opt-in `ai-ecosystem` Cargo feature (Doctrine v6.0 Law 6).");
                2
            }
        }
        "desktop" => ui::launch_desktop_studio_window(8777),
        "pad" => pad_assoc::run_pad_cmd(rest),
        "calc" => calc::run_calc_cmd(rest),
        "clip" => clip::run_clip_cmd(rest),
        "audio" => hardware::run_audio_cmd(rest),
        "brightness" => hardware::run_brightness_cmd(rest),
        "night" => hardware::run_night_cmd(rest),
        "hardware" => {
            println!("{}", hardware::hardware_json());
            0
        }
        "style" => {
            let cur = hardware::get_night_light();
            match rest.first().map(String::as_str) {
                None | Some("status") => {
                    println!("=== RustWin OS Visual Style ===\n  Theme: {}\n  Font:  {}", cur.ui_theme, cur.ui_font);
                    0
                }
                Some(theme) => {
                    let font = rest.get(1).map(String::as_str).unwrap_or(&cur.ui_font);
                    match hardware::set_ui_theme(theme, font) {
                        Ok((t, f)) => {
                            println!("OK: RustWin OS style -> theme={t}, font={f}");
                            0
                        }
                        Err(e) => {
                            eprintln!("ERROR: {e}");
                            1
                        }
                    }
                }
            }
        }
        "ask" => {
            #[cfg(feature = "ai-ecosystem")]
            {
                micro_ai::run_ask_cmd(rest)
            }
            #[cfg(not(feature = "ai-ecosystem"))]
            {
                let _ = rest;
                eprintln!("rustwin ask: requires the opt-in `ai-ecosystem` Cargo feature (Doctrine v6.0 Law 6).");
                2
            }
        }
        "search" => {
            #[cfg(feature = "ai-ecosystem")]
            {
                let q = rest.join(" ");
                let hits = micro_ai::hybrid_os_search(&q, 12);
                println!("=== RustWin Hybrid RRF Search ({} hits) ===", hits.len());
                for h in hits {
                    println!("  [{}] {} — {}", h.kind, h.title, h.detail);
                }
                0
            }
            #[cfg(not(feature = "ai-ecosystem"))]
            {
                let _ = rest;
                eprintln!("rustwin search: requires the opt-in `ai-ecosystem` Cargo feature (Doctrine v6.0 Law 6).");
                2
            }
        }
        "notify" => match rest.first().map(String::as_str) {
            Some("sync") => {
                let j = notify::sync_windows_toasts_json();
                if j.contains("\"ok\":true") {
                    let new_n = rustwin_vram::ipc::ipc_get_u32(&j, "new").unwrap_or(0);
                    let sup_n = rustwin_vram::ipc::ipc_get_u32(&j, "suppressed").unwrap_or(0);
                    let last_id = rustwin_vram::ipc::ipc_get_u32(&j, "last_wpn_id").unwrap_or(0);
                    println!("OK: Synced Windows 11 Toasts — new={new_n}, suppressed={sup_n}, cursor=#{last_id}");
                    0
                } else {
                    let err = rustwin_vram::ipc::ipc_get_str(&j, "error").unwrap_or(j);
                    eprintln!("ERROR: {err}");
                    1
                }
            }
            Some("status") => {
                let j = notify::toast_interceptor_status_json();
                let active = j.contains("\"active\":true");
                let db = j.contains("\"db_found\":true");
                let cursor = rustwin_vram::ipc::ipc_get_u32(&j, "last_wpn_id").unwrap_or(0);
                let total = rustwin_vram::ipc::ipc_get_u32(&j, "intercepted_total").unwrap_or(0);
                let sup = rustwin_vram::ipc::ipc_get_u32(&j, "suppressed_total").unwrap_or(0);
                let last_app = rustwin_vram::ipc::ipc_get_str(&j, "last_app").unwrap_or_default();
                let cfg = notify::load_policy();
                println!("=== RustWin WPN Toast Interceptor ===");
                println!("  Engine:      winsqlite3-wpn-wal (System32 read-only, 0 VRAM)");
                println!("  Watcher:     {} | wpndatabase.db: {}", if active { "ACTIVE" } else { "STANDBY" }, if db { "FOUND" } else { "MISSING" });
                println!("  Global DND:  {} | Per-App Rules: {}", if cfg.dnd { "ON" } else { "OFF" }, cfg.sources.len());
                println!("  Cursor:      #{cursor} | Intercepted: {total} | Suppressed: {sup}");
                if !last_app.is_empty() {
                    println!("  Last App:    {last_app}");
                }
                0
            }
            Some("clear") => match notify::clear_notifications() {
                Ok(()) => {
                    println!("OK: Notification history cleared");
                    0
                }
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    1
                }
            },
            Some("dnd") => {
                let res = match rest.get(1).map(String::as_str) {
                    Some("on") | Some("1") => notify::set_dnd(true),
                    Some("off") | Some("0") => notify::set_dnd(false),
                    _ => notify::toggle_dnd(),
                };
                match res {
                    Ok(on) => {
                        println!("OK: Do Not Disturb -> {}", if on { "ON" } else { "OFF" });
                        0
                    }
                    Err(e) => {
                        eprintln!("ERROR: {e}");
                        1
                    }
                }
            }
            _ => {
                let items = notify::list_notifications(20);
                println!("=== RustWin OS Notification Center ({}) ===", items.len());
                for n in items {
                    println!("  #{} [{}] [{}] {}: {}", n.id, n.severity.to_uppercase(), n.source, n.title, n.detail);
                }
                0
            }
        },
        "tray" => cmd_tray(rest),
        "trim" => trim::run_trim_cmd(rest),
        "win" => cmd_win(rest),
        "settings" => settings_os::run_settings_cmd(rest),
        "settings-ui" => ui::launch_settings_window(8777),
        "intent" => {
            #[cfg(feature = "ai-ecosystem")]
            {
                voice::run_intent_cmd(rest)
            }
            #[cfg(not(feature = "ai-ecosystem"))]
            {
                let _ = rest;
                eprintln!("rustwin intent: requires the opt-in `ai-ecosystem` Cargo feature (Doctrine v6.0 Law 6).");
                2
            }
        }
        "drift" => drift::run_drift_cmd(rest),
        "ocr" => ocr::run_ocr_cmd(rest),
        "sem" | "semantic" => {
            #[cfg(feature = "ai-ecosystem")]
            {
                semantic::run_sem_cmd(rest)
            }
            #[cfg(not(feature = "ai-ecosystem"))]
            {
                let _ = rest;
                eprintln!("rustwin sem: requires the opt-in `ai-ecosystem` Cargo feature (Doctrine v6.0 Law 6).");
                2
            }
        }
        "voice" => {
            #[cfg(feature = "ai-ecosystem")]
            {
                voice::run_voice_cmd(rest)
            }
            #[cfg(not(feature = "ai-ecosystem"))]
            {
                let _ = rest;
                eprintln!("rustwin voice: requires the opt-in `ai-ecosystem` Cargo feature (Doctrine v6.0 Law 6).");
                2
            }
        }
        "health" => health::run_health_cmd(rest),
        "arc" => {
            // Direct exec of rustyfiles.exe (no cmd.exe shell injection!)
            let tmp = rustwin_vram::paths::tmp_dir();
            let _ = fs::create_dir_all(&tmp);
            let rf = rustwin_vram::paths::sibling_exe("rustyfiles.exe");
            let status = Command::new(&rf)
                .arg("archive")
                .args(rest)
                .env("TEMP", &tmp)
                .env("TMP", &tmp)
                .status();
            match status {
                Ok(s) => s.code().unwrap_or(1),
                Err(e) => {
                    eprintln!("ERROR launching rustyfiles archive: {e}");
                    1
                }
            }
        }
        "restore" => cmd_restore(),
        "-V" | "--version" | "version" => {
            println!("rustwin {}", env!("CARGO_PKG_VERSION"));
            0
        }
        "-h" | "--help" | "help" => {
            print!("{USAGE}");
            0
        }
        other => {
            eprintln!("Unknown command: {other}\n\n{USAGE}");
            2
        }
    };
    std::process::exit(code);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn vram_health_uses_threshold_and_free_floor() {
        assert!(evaluate_vram_health(16311, 11000, 32, 85));
        assert!(!evaluate_vram_health(16311, 2000, 88, 85));
        assert!(!evaluate_vram_health(16311, 1500, 80, 85));
        assert!(!evaluate_vram_health(0, 0, 0, 85));
    }

    #[test]
    fn desktop_writable_guard_requires_opt_in_when_config_dir_set() {
        assert!(evaluate_desktop_guard(None, None, None));
        assert!(evaluate_desktop_guard(Some(""), None, None));
        assert!(!evaluate_desktop_guard(Some(r"C:\RustWin\data"), None, None));
        assert!(!evaluate_desktop_guard(Some(r"C:\RustWin\data"), Some("0"), Some("  ")));
        assert!(evaluate_desktop_guard(Some(r"C:\RustWin\data"), Some("1"), None));
        assert!(evaluate_desktop_guard(Some(r"C:\RustWin\data"), None, Some(r"D:\Desktop")));
    }

    #[test]
    fn pad_and_ifeo_integrity_detects_missing_shell_new_and_uwp_conflict() {
        let existing_exe = std::env::current_exe().unwrap();
        let cmd = pad_assoc::format_open_command(&existing_exe.to_string_lossy());
        let (ok, _) = evaluate_pad_and_ifeo_integrity(Some(&cmd), Some(&cmd), true, None, None);
        assert!(ok);

        let (ok_missing, msg) = evaluate_pad_and_ifeo_integrity(
            Some(r#""C:\__nonexistent_rustwin__\rustwin-pad.exe" "%1""#),
            Some(&cmd),
            false,
            Some(r#""C:\Program Files\RustWin\rustwind.exe" --ifeo notepad"#),
            Some("0x0"),
        );
        assert!(!ok_missing);
        assert!(msg.contains("missing"));
        assert!(msg.contains(".txt\\ShellNew"));
        assert!(msg.contains("UseFilter=0"));

        // UseFilter=1 does not trigger the UWP Notepad conflict warning
        let (ok_uf1, _) = evaluate_pad_and_ifeo_integrity(
            None,
            None,
            true,
            Some("dummy.exe"),
            Some("0x1"),
        );
        assert!(ok_uf1);
    }

    #[test]
    fn warp_sanity_is_mode_aware_and_allows_lean_shell_apps() {
        let mk = |exe: &str, managed: bool| rustwin_vram::policy::WarpAppEntry {
            subkey: "Application0".into(),
            exe: exe.into(),
            behaviors: "ForceWARP=1".into(),
            rustwin_managed: managed,
        };
        let entries = vec![
            mk("SearchHost.exe", true),
            mk("msedgewebview2.exe", true),
            mk("brave.exe", true),
            mk("user_custom.exe", false),
        ];

        // Workstation/Gaming: only interactive apps outside LEAN_WARP_SHELL_APPS are unexpected
        let ws_unexp = unexpected_managed_warp_apps(os_mode::OsMode::Workstation, &entries);
        assert_eq!(ws_unexp, vec!["brave.exe"]);
        let ws_kept = desired_managed_warp_apps_for_mode(os_mode::OsMode::Workstation, &entries);
        assert_eq!(ws_kept, vec!["SearchHost.exe", "msedgewebview2.exe"]);

        let lean_only = vec![mk("SearchHost.exe", true), mk("msedgewebview2.exe", true)];
        assert!(unexpected_managed_warp_apps(os_mode::OsMode::Workstation, &lean_only).is_empty());
        assert!(unexpected_managed_warp_apps(os_mode::OsMode::Gaming, &lean_only).is_empty());

        // Workstation with only Lean shell apps and clean env passes at VRAM < 35%
        assert!(evaluate_warp_sanity(os_mode::OsMode::Workstation, 16311, 15, &[], None, None).0);

        // Stock: ANY managed ForceWARP=1 entry is unexpected and cleared
        let stock_unexp = unexpected_managed_warp_apps(os_mode::OsMode::Stock, &lean_only);
        assert_eq!(stock_unexp, vec!["SearchHost.exe", "msedgewebview2.exe"]);
        assert!(desired_managed_warp_apps_for_mode(os_mode::OsMode::Stock, &lean_only).is_empty());

        let (ok, issues) = evaluate_warp_sanity(
            os_mode::OsMode::Workstation,
            16311,
            20,
            &ws_unexp,
            Some("cpu"),
            Some("--use-angle=warp"),
        );
        assert!(!ok);
        assert_eq!(issues.len(), 3);
        assert!(issues[0].contains("brave.exe"));

        // Compute mode allows all ForceWARP entries & env overrides; high VRAM >= 35% passes
        assert!(
            evaluate_warp_sanity(
                os_mode::OsMode::Compute,
                16311,
                20,
                &ws_unexp,
                Some("cpu"),
                Some("--use-angle=warp"),
            )
            .0
        );
        assert!(
            evaluate_warp_sanity(
                os_mode::OsMode::Workstation,
                16311,
                50,
                &ws_unexp,
                Some("cpu"),
                Some("--use-angle=warp"),
            )
            .0
        );
    }

    #[test]
    fn stage_b_liveness_resolves_decoupled_guard_and_fails_when_dead() {
        let fallback = PathBuf::from(r"C:\Program Files\RustWin\rustyfiles-shellguard.exe");
        let decoupled = resolve_stage_b_guard_exe(
            Some(r#""D:\CustomShell\rustyfiles-shellguard.exe" --watch"#),
            fallback.clone(),
        );
        assert_eq!(decoupled, PathBuf::from(r"D:\CustomShell\rustyfiles-shellguard.exe"));
        assert_eq!(
            resolve_stage_b_guard_exe(Some("rustyfiles-shellguard.exe"), fallback.clone()),
            fallback
        );

        // Healthy Stage B
        let (ok, _) = evaluate_stage_b_liveness(&decoupled, true, true, 1, &[]);
        assert!(ok);

        // Dead shell (0 rustyfiles.exe) must FAIL, not return OK
        let (dead_ok, dead_msg) = evaluate_stage_b_liveness(&decoupled, true, true, 0, &[]);
        assert!(!dead_ok);
        assert!(dead_msg.contains("no rustyfiles.exe running"));

        // Missing or stopped guard must FAIL
        let (no_guard_ok, no_guard_msg) = evaluate_stage_b_liveness(&decoupled, false, false, 1, &[]);
        assert!(!no_guard_ok);
        assert!(no_guard_msg.contains("missing guard"));
        assert!(no_guard_msg.contains("shellguard not running"));

        // Headless orphan must FAIL
        let (orphan_ok, orphan_msg) = evaluate_stage_b_liveness(&decoupled, true, true, 2, &[300]);
        assert!(!orphan_ok);
        assert!(orphan_msg.contains("300"));
    }

    #[test]
    fn strip_warp_angle_flag_preserves_other_flags() {
        assert_eq!(strip_warp_angle_flag("--use-angle=warp"), None);
        assert_eq!(
            strip_warp_angle_flag("--disable-gpu-vsync --use-angle=warp --lang=en").as_deref(),
            Some("--disable-gpu-vsync --lang=en")
        );
    }

    #[test]
    fn headless_orphan_detector_flags_only_extra_headless_instances() {
        let mut vis = HashSet::new();
        vis.insert(100);
        let one = vec![(100, 1, "rustyfiles.exe".to_string())];
        assert_eq!(find_headless_rustyfiles_orphans(&one, &HashSet::new(), None), (1, vec![]));

        let two_vis = vec![
            (100, 1, "rustyfiles.exe".to_string()),
            (200, 1, "rustyfiles.exe".to_string()),
        ];
        vis.insert(200);
        assert_eq!(find_headless_rustyfiles_orphans(&two_vis, &vis, None), (2, vec![]));

        let two_one_orphan = vec![
            (100, 1, "rustyfiles.exe".to_string()),
            (300, 1, "rustyfiles.exe".to_string()),
        ];
        assert_eq!(find_headless_rustyfiles_orphans(&two_one_orphan, &vis, Some(100)), (2, vec![300]));
    }

    #[test]
    fn win_path_equality_ignores_case_slashes_and_trailing_slash() {
        assert!(paths_eq_win(
            std::path::Path::new(r"C:\Program Files\RustWin\"),
            std::path::Path::new("c:/program files/rustwin")
        ));
        assert!(!paths_eq_win(
            std::path::Path::new(r"C:\Program Files\RustWin"),
            std::path::Path::new(r"C:\CustomTools\AltInstall\bin")
        ));
    }

    #[test]
    fn hotkey_status_tsv_parser_counts_ok_and_ignores_optional_comments() {
        let raw = "# profile=safe\taltgr_detected=false\n# id\tlabel\tok\terr\n1\tCtrl+Alt+End (TaskMgr)\t1\t0\n40\tCtrl+Shift+S (Snip Editor)\t1\t0\n36\tWin+Alt+T (Pin Topmost)\t1\t0\n# optional_skipped=42\tPrintScreen (Snip Editor)\terr=1409\n9\tWin+Alt+Q (Quick Settings)\t0\t1409\n";
        let (ok, fail, conflicts) = parse_hotkey_status_tsv(raw);
        assert_eq!(ok, 3);
        assert_eq!(fail, 1);
        assert_eq!(conflicts, vec!["Win+Alt+Q (Quick Settings)"]);
    }
}
