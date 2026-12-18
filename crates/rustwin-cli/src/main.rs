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
                                         Audit & transform Windows NT Kernel Basis (IFEO taskmgr/notepad, 0.5ms timer, BBR2, Standby RAM)
  rustwin doctor [--audit]               Fast OS health & invariant check (--audit prints Anti-Cheat Handle Ledger)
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
  rustwin style [solar-forge|nebula-glass|orbital-cockpit|luminous-studio|daylight-studio] [unbounded|exo2|manrope|geologica]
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

fn read_hotkey_status_summary() -> (usize, usize, Vec<String>) {
    let path = rustwin_vram::paths::data_dir().join("hotkey-status.tsv");
    let Ok(raw) = fs::read_to_string(path) else {
        return (0, 0, Vec::new());
    };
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

fn cmd_doctor() -> i32 {
    println!("=== RustWin OS v{} Doctor ===", env!("CARGO_PKG_VERSION"));
    let mut warns = 0u32;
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
            shell.unwrap_or_else(|| "rustyfiles".into()),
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
    let vram_healthy = desktop_vram <= 1500.0 && (free_vram >= 2048 || compute_vram >= 2048.0);
    let vram_detail = if compute_vram >= 128.0 {
        format!(
            "Desktop {desktop_vram:.1} MiB OK | Compute {compute_vram:.1} MiB active | Free {free_vram} / {} MiB",
            snap.total_mib()
        )
    } else {
        format!(
            "{free_vram} / {} MiB free (Desktop {desktop_vram:.1} MiB)",
            snap.total_mib()
        )
    };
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

    let core_bins = [
        rustwin_vram::paths::sibling_exe("rustwin.exe"),
        rustwin_vram::paths::sibling_exe("rustwind.exe"),
        rustwin_vram::paths::sibling_exe("rustwin-pad.exe"),
        rustwin_vram::paths::sibling_exe("rustwin-palette.exe"),
        rustwin_vram::paths::sibling_exe("rustwin-bar.exe"),
        rustwin_vram::paths::sibling_exe("rustwin-hub.exe"),
    ];
    let present = core_bins.iter().filter(|p| p.is_file()).count();
    check(
        present == core_bins.len(),
        "Core Native Binaries",
        format!("{present}/{} present in {}", core_bins.len(), rustwin_vram::paths::install_dir().display()),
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
    let wpn_svcs_ok = rustwin_vram::nt_basis::wpn_services_enabled();
    let toast_cursor = rustwin_vram::ipc::ipc_get_u32(&toast_j, "last_wpn_id").unwrap_or(0);
    let toast_n = rustwin_vram::ipc::ipc_get_u32(&toast_j, "intercepted_total").unwrap_or(0);
    check(
        wpn_svcs_ok,
        "WPN Toast Interceptor",
        if !wpn_svcs_ok {
            "BLOCKED: WpnService/WpnUserService Disabled (Start=4) — notifications will die after reboot!".into()
        } else if toast_active && toast_db {
            format!("ACTIVE (opt-in winsqlite3 read-only | WPN enabled | cursor #{toast_cursor} | {toast_n} intercepted)")
        } else {
            "STANDBY (opt-in OFF by default; WPN services healthy)".into()
        },
        &mut warns,
    );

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
        match tray_owner {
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

    println!("\nSummary: {} warning(s).", warns);
    if warns == 0 { 0 } else { 1 }
}

fn cmd_doctor_audit() -> i32 {
    println!("=== RustWin Anti-Cheat & Process Handle Ledger (Session Audit) ===");
    println!("  Kernel Driver Loaded:        NO (pure user-mode Win32/NT)");
    println!("  DLL Injection APIs Linked:   NO (0 WriteProcessMemory / CreateRemoteThread calls)");
    println!("  Target Policy:               Explicit desktop/compute allowlist only (0 games, 0 anti-cheats)");
    match rustwin_vram::ipc::send_request("{\"cmd\":\"audit.handles\"}", 250) {
        Ok(resp) if resp.contains("\"ok\":true") => {
            let get = |k: &str| rustwin_vram::ipc::ipc_get_u32(&resp, k);
            let Some(ac_opened) = get("anticheat_handles_opened") else {
                println!("  Daemon IPC Status:           ONLINE (missing Handle Ledger schema -> UNVERIFIED)");
                println!("  Anti-Cheat Handles Opened:   UNVERIFIED");
                return 1;
            };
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
        }
        Ok(_) => {
            println!("  Daemon IPC Status:           ONLINE (predates Wave 4A Handle Ledger -> UNVERIFIED)");
            println!("  Anti-Cheat Handles Opened:   UNVERIFIED (deploy/restart Wave 4A rustwind)");
            1
        }
        Err(_) => {
            println!("  Daemon IPC Status:           OFFLINE (start rustwind to inspect live session ledger)");
            println!("  Anti-Cheat Handles Opened:   UNVERIFIED (daemon offline)");
            1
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
