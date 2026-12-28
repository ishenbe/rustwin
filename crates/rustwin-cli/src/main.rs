//! `rustwin` — unified native Rust CLI for the RustWin Windows 11 performance & diagnostics suite.

#[cfg(feature = "ai-ecosystem")]
mod ai_bridge;
mod atlas_cmd;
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
mod fonts;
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
mod settings_file;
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
  rustwin look [status|classic|hybrid|full] [--no-theme] Switch visual shell look (classic Windows, Windows Look + Full RustWin, or Full RustWin OS)
  rustwin theme [--apply|--rollback]     Apply or rollback OS-wide Cosmic Carbon (wallpaper, DWM, Terminal)
  rustwin shell [--enable-primary|--disable-primary|--status] Set RustWin as primary Winlogon Shell (Stage B)
  rustwin daemon <start|stop|status|install-startup|uninstall-startup> Control always-on EcoQoS+VRAM+IPC daemon
  rustwin crashes [--days N]             Aggregate AppCrash, AppHang, GPU TDR, KP41, and BSOD events
  rustwin space [path] [--top N]         Parallel multithreaded folder size analyzer
  rustwin clean [--apply]                Audit (or safely clean with --apply) user caches on C:
  rustwin display [list|brightness <i> <0..100>|input <i> <code|0x..>|layout-save|layout-restore [--apply]] [--optimize] [--json]
                                         DDC/CI monitor control, window layout lock & ClearType/UI status
  rustwin fix [--card <input|gpu_ram|store|wu|audio|net|wsl|gaming>] [--apply] [--json] | [--audit|--rollback]
                                         Win11 Self-Healing Doctor triage/repair (dry-run default) & HKCU fixes
  rustwin ram-rescue [--json]            Emergency RAM/Standby/working-set rescue (rustwind IPC or local GpuWarpRam fallback)
  rustwin locksmith <path> [--delete-posix --apply] [--json]
                                         Native Restart Manager file lock finder (0 OpenProcess) & POSIX unlink
  rustwin smart [--json]                 Pure Win32 NVMe SMART health, SSD/TRIM capability, dirty bit & NTFS TRIM policy
  rustwin port [num] [--kill] [--pid <pid>] [--json]
                                         IPv4/IPv6 listening port owner lookup & safe guarded port-owner killer
  rustwin privacy [status|mic|cam] [--allow|--deny] [--app <key>] [--json]
                                         Camera/Mic HKCU ConsentStore monitor & reversible Allow/Deny toggle
  rustwin awake [mins] [--until-pid <pid>] [--display]
                                         Kernel PowerRequest keep-awake (timer or until PID exits; optional --display)
  rustwin monitor-off [--delay <ms>]     Instant display power-off via SC_MONITORPOWER (default 350 ms grace delay)
  rustwin reboot-bios [--confirm]        Safe confirmed reboot directly into UEFI firmware setup (Admin + UEFI)
  rustwin reboot-winre [--confirm]       Safe confirmed reboot into Windows Recovery Environment (Admin)
  rustwin pending-reboot [--cbs] [--json] Pending-reboot registry/WinSxS audit & CBS.log HRESULT fault decoder
  rustwin minidump [--max <N>] [--json]  Pure-Rust Windows BSOD Minidump (.dmp) stop-code & faulting .sys analyzer
  rustwin rammap [--trim] [--min-mb <N>] [--json] Native RAMMap composition (Standby/Modified/Kernel) & safe working-set trim
  rustwin ping <host> [--count <1..8>] [--timeout <ms>] [--json] Native iphlpapi ICMPv4 ping (0 subprocesses)
  rustwin dns <domain> [--type A|AAAA|CNAME|TXT|MX] [--json] Native dnsapi DNS lookup (bypasses cache)
  rustwin dns-flush [--json]             Flush Windows DNS resolver cache via dnsapi.dll
  rustwin hosts [list|enable <line>|disable <line>|add <ip> <host> [comment]] [--json] Read or safely edit Windows hosts file
  rustwin autoruns [--json]              Read-only 7-surface deep Windows autoruns audit (Run, IFEO, Winlogon, AppInit, Startup)
  rustwin env [list [user|system]|set <name> <val> [--expand]|delete <name>] [--json] User/System environment variable manager
  rustwin color-pick [--sample] [--json] Launch 11x11 0-VRAM Color Picker Loupe (or --sample live pixel under cursor)
  rustwin fs-clean <path> [--apply] [--json] Lossless JPEG/PNG EXIF/ADS stripper or folder/USB tracking cleaner (dry-run default)
  rustwin fs-inspect <path> [--json]     Read-only file ADS, JPEG/PNG metadata & PDF/OOXML/video container inspector
  rustwin fs-traces [--clean <all|id1,id2>] [--apply] [--json] Audit or clean 8 Windows Explorer/USB privacy trace categories
  rustwin shred <path> [--confirm] [--json] Honest media-aware CSPRNG file shredder (refuses without --confirm / system paths)
  rustwin usb-guard [status|autorun <block|allow>|readonly <on|off>|eject <letter>] [--json] USB AutoRun/WriteProtect guard & safe eject
  rustwin volume-audit <drive> --after YYYY-MM-DD [--max <N>] [--json]
                                         Read-only post-cutoff volume & $Recycle.Bin audit (USN + SSD status)
  rustwin volume-purge <drive> --after YYYY-MM-DD [--confirm] [--usn] [--mft-scrub <N>] [--trim] [--wipe-free-space] [--json]
                                         Confirmed post-cutoff volume purge + optional USN/MFT/TRIM/cipher (refuses OS drive)
  rustwin volume-sanitize <drive> [--confirm] [--usn|--no-usn] [--mft-scrub <N>] [--trim|--no-trim] [--wipe-free-space] [--json]
                                         Non-destructive volume privacy sanitization (ADS, USN, MFT scrub, TRIM; refuses OS drive)
  rustwin usn <drive> [status|delete --confirm] [--json]
                                         Native NTFS $UsnJrnl status query or confirmed deletion (refuses OS drive)
  rustwin sovereignty [status|hkcu <on|off>|hklm --wu-no-drivers=<on|off> --block-kfm=<on|off>] [--json]
                                         Win7 Sovereignty & Clarity preset (HKCU UI + admin-gated HKLM policies)
  rustwin path-audit [--clean --apply] [--json]
                                         Audit/clean HKCU PATH (REG_EXPAND_SZ, dead/duplicate entries, backups)
  rustwin breakers [--json]              Hardware circuit breakers (VRAM/Commit/Disk) & cfgmgr32 problem devices
  rustwin sandbox [status|wsb-xml <folder> [--net] [--vgpu]|run <exe> [args...]] [--json]
                                         Zero-capability Win32 AppContainer sandbox & Windows Sandbox .wsb generator
  rustwin undo [list|verify|rollback <receipt_id>] [--json]
                                         Inspect, SHA-256 verify, or atomically rollback ai-receipt/1 undo journal
  rustwin atlas [status|check-family|oracle|audit|record|verify-chain|export] [--json]
                                         Native zero-crate Verification Atlas (atlas/1): cross-vendor guard, Lean 4/Z3/cargo oracles & hash-chained ledger
  rustwin build [file|dir] [-o out.exe] [--release] [--run] [--doctor] [--init [dir]] [--json]
                                         Native zero-CMake C/C++/Rust .exe builder (auto MSVC+SDK/Clang/GCC/rustc, no vcvars64/CMake)
  rustwin hash <file> [--verify <hex>] [--json]
                                         Streaming 64 KiB FIPS 180-4 SHA-256 file hash & constant-time verify
  rustwin du [dir] [--top N] [--json]    Bounded pure-Rust recursive folder size analyzer (skips reparse points)
  rustwin find <pattern> [dir] [--text] [--ext rs,cpp] [--max N] [--json]
                                         Fast pure-Rust file-name & UTF-8 text search (skips .git/target/node_modules)
  rustwin dev <uuid|b64enc|b64dec|hex|json> [input] [--json]
                                         Offline pure-Rust dev tools (CSPRNG UUID v4, Base64, Hex, RFC 8259 JSON)
  rustwin radar [hung [--timeout <ms>]|top [--limit <n>]|close <hwnd>] [--json]
                                         Read-only NT process radar, <500ms hung-window scanner & graceful WM_CLOSE
  rustwin mcp-setup [status|--apply|--uninstall|--print-rules] [--exe <path>] [--json]
                                         Auto-detect & safely register/unregister rustwin-mcp.exe in AI clients
  rustwin unattend [--preset workstation|gaming|minimal] [--user <name>] [--locale <en-US|ru-RU>] [--out <path>] [--json]
                                         Generate clean Windows 11 autounattend.xml (interactive disk, 0 keys/bypasses)
  rustwin debloat [audit|apply|rollback] [--preset minimal|gaming|privacy] [--apply] [--json]
                                         Declarative reversible debloat profiles (dry-run by default; Defender/VBS/WU intact)
  rustwin inbox-apps [list|remove|restore] [--apply]
                                         Remove Microsoft inbox apps for this user (dry-run by default, restorable)
  rustwin filemanager [status|install|restore] [--apply]
                                         Install RustyFiles as the default file manager, or hand folders back to Explorer
  rustwin benchmark [--json <path>]      Run automated n=3 median benchmark suite
  rustwin prove --process <exe> [--presentmon-a a.csv --presentmon-b b.csv ...] [--out card.md] [--json card.json]
                                         Self-falsifying Gate G3 receipt (0-VRAM, IPC, Handle Ledger, >=4 PresentMon pairs)
  rustwin bench [--card [path]]          Run paired ABAB scan card & export Markdown receipt
  rustwin update [--check|--check-online|--apply [--dry-run] [--wizard] [--quiet] [--scope <user|machine>]|--verify <file> <sha256>] [--json]
                                         Offline SHA-256 check/verify or opt-in 1-click SHA-256 verified update (0 telemetry)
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
  rustwin drift [--heal|--persistence|--json|--save-baseline|--fix-hkcu]
                                         Windows Update Drift Guard + Declarative Persistence Baseline (Run/IFEO)
  rustwin autopilot [status|on|off] [--json]
                                         Zero-Config VRAM Autopilot (auto-yield local AI runtimes for games)
  rustwin profile [status|apply <workstation|gaming|local-ai|focus>|export <file>|import <file>] [--json]
                                         Contextual Workspace Profiles & declarative portable TOML config
  rustwin security-status [--json]       Read-only Registry/SCM security hygiene snapshot (Firewall, Defender, SmartScreen, CFA, ASR)
  rustwin arc <pack|unpack|list|test>    Run the pure-Rust multithreaded archiver directly
  rustwin pkg [inspect|list|extract] <file.pkg> [out_dir] [--json]
                                         Zero-dependency Apple XAR (.pkg) inspector, lister & safe extractor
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
    let mut fails = 0u32;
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
        !is_stage_b
            || !rustwin_vram::nt_basis::is_windows_11_24h2_or_newer()
            || hmb.starts_with('2')
            || hmb.starts_with('0'),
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

    let all_disks = sys::query_disks();
    let c_free = all_disks
        .iter()
        .find(|d| d.letter == 'C')
        .map_or(0.0, |d| d.free_gb());
    check(
        c_free >= 15.0,
        "System Drive C: Free",
        format!("{c_free:.2} GB free"),
        &mut warns,
    );
    // Physical-disk saturation check for the system SSD/NVMe (grouped by physical DiskNumber via
    // IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS and deduplicated by volume GUID, ignoring virtual cloud
    // mounts and `subst` aliases; QLC NVMe pSLC cache collapses >= 85% full -> >30s stalls).
    if let Some(hd) = rustwin_vram::nt_basis::query_system_physical_disk_headroom() {
        let free_gb = hd.free_bytes as f64 / (1024.0 * 1024.0 * 1024.0);
        let tot_gb = hd.total_bytes as f64 / (1024.0 * 1024.0 * 1024.0);
        let disk_tag = hd
            .disk_number
            .map_or_else(String::new, |n| format!("Disk{n} "));
        let qlc_ok = hd.used_pct < 85.0;
        let detail = if qlc_ok {
            format!(
                "{disk_tag}{:.1}% used ({free_gb:.1} / {tot_gb:.1} GB free across {})",
                hd.used_pct,
                hd.letters.join("/")
            )
        } else {
            format!(
                "{disk_tag}{:.1}% used ({free_gb:.1} / {tot_gb:.1} GB free across {}) — QLC NVMe pSLC cache collapse risk (>30s stalls); bring usage below 80%",
                hd.used_pct,
                hd.letters.join("/")
            )
        };
        check(qlc_ok, "Fixed Storage Headroom", detail, &mut warns);
    }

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

    // 6. Live ForegroundLockTimeout check (> 200_000 ms => [FAIL], healed by `--heal`)
    let fg_lock_ms = rustwin_vram::nt_basis::query_foreground_lock_timeout_ms();
    match evaluate_foreground_lock_timeout(fg_lock_ms) {
        DoctorCheckLevel::Pass(detail) => println!("  [PASS] {:<24} {}", "ForegroundLockTimeout", detail),
        DoctorCheckLevel::Fail(detail) => {
            fails += 1;
            println!("  [FAIL] {:<24} {}", "ForegroundLockTimeout", detail);
        }
        DoctorCheckLevel::Unknown(detail) => {
            unknowns += 1;
            println!("  [UNKNOWN] {:<21} {}", "ForegroundLockTimeout", detail);
        }
        DoctorCheckLevel::Warn(detail) => {
            warns += 1;
            println!("  [WARN] {:<24} {}", "ForegroundLockTimeout", detail);
        }
    }

    // 7. Live Medium-IL Token & DACL Audit over running RustWin UI + Stage B shell processes
    let live_procs = rustwin_vram::telemetry::list_processes_with_parent();
    let mut audited: Vec<rustwin_vram::nt_basis::ProcessTokenAudit> = Vec::new();
    let mut unreadable_procs: Vec<(u32, String)> = Vec::new();
    for (pid, _, name) in &live_procs {
        if !is_medium_il_audited_proc(name) {
            continue;
        }
        match rustwin_vram::nt_basis::audit_process_token_dacl(*pid, name) {
            Some(a) => audited.push(a),
            None => unreadable_procs.push((*pid, name.clone())),
        }
    }
    match evaluate_medium_il_token_audits(&audited, &unreadable_procs) {
        DoctorCheckLevel::Pass(detail) => println!("  [PASS] {:<24} {}", "Medium-IL Token/DACL", detail),
        DoctorCheckLevel::Fail(detail) => {
            fails += 1;
            println!("  [FAIL] {:<24} {}", "Medium-IL Token/DACL", detail);
        }
        DoctorCheckLevel::Warn(detail) => {
            warns += 1;
            println!("  [WARN] {:<24} {}", "Medium-IL Token/DACL", detail);
        }
        DoctorCheckLevel::Unknown(detail) => {
            unknowns += 1;
            println!("  [UNKNOWN] {:<21} {}", "Medium-IL Token/DACL", detail);
        }
    }

    // 8. Secondary Logon (`seclogon`) availability for elevated -> Medium-IL spawns
    match evaluate_seclogon_service(rustwin_vram::nt_basis::read_service_start("seclogon")) {
        DoctorCheckLevel::Pass(detail) => println!("  [PASS] {:<24} {}", "Secondary Logon", detail),
        DoctorCheckLevel::Warn(detail) => {
            warns += 1;
            println!("  [WARN] {:<24} {}", "Secondary Logon", detail);
        }
        DoctorCheckLevel::Fail(detail) => {
            fails += 1;
            println!("  [FAIL] {:<24} {}", "Secondary Logon", detail);
        }
        DoctorCheckLevel::Unknown(detail) => {
            unknowns += 1;
            println!("  [UNKNOWN] {:<21} {}", "Secondary Logon", detail);
        }
    }

    // 9. Stale `*.prev-*` rollback binary clutter in install dir / Stage B shell dir (> 3 => [WARN])
    let mut prev_scan_dirs = vec![install_root.clone(), bin_dir.clone()];
    for donor in rustwin_vram::nt_basis::parse_stage_b_shell_donor_paths_from_registry() {
        if let Some(parent) = std::path::Path::new(&donor).parent() {
            prev_scan_dirs.push(parent.to_path_buf());
        }
    }
    let stale_prev_count = count_stale_prev_files(&prev_scan_dirs);
    check(
        stale_prev_count <= 3,
        "Stale *.prev-* Binaries",
        if stale_prev_count > 3 {
            format!("{stale_prev_count} stale *.prev-* file(s) found (>3 threshold; clean install/shell dir)")
        } else {
            format!("OK ({stale_prev_count} stale *.prev-* file(s))")
        },
        &mut warns,
    );

    let guard_sum = doctor_guard::print_sacred_guards(&doctor_guard::collect_sacred_guards());
    warns += guard_sum.warns;
    fails += guard_sum.fails;
    unknowns += guard_sum.unknowns;

    println!("\nSummary: {warns} warning(s), {fails} fail(s), {unknowns} unknown(s).");
    if warns == 0 && fails == 0 && unknowns == 0 { 0 } else { 1 }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum DoctorCheckLevel {
    Pass(String),
    Warn(String),
    Fail(String),
    Unknown(String),
}

fn evaluate_foreground_lock_timeout(ms: Option<u32>) -> DoctorCheckLevel {
    match ms {
        Some(v) if v > 200_000 => DoctorCheckLevel::Fail(format!(
            "{v} ms (> 200000 ms focus lockout; run `rustwin doctor --heal`)"
        )),
        Some(v) => DoctorCheckLevel::Pass(format!("OK ({v} ms)")),
        None => DoctorCheckLevel::Unknown("SPI_GETFOREGROUNDLOCKTIMEOUT unreadable".into()),
    }
}

fn is_medium_il_audited_proc(name: &str) -> bool {
    let base = rustwin_vram::exe_basename_lower(name);
    matches!(
        base.as_str(),
        "rustwin-bar.exe"
            | "rustwin-hub.exe"
            | "rustwin-palette.exe"
            | "rustwin-pad.exe"
            | "rustyfiles-shellguard.exe"
            | "rustyfiles.exe"
    )
}

fn evaluate_medium_il_token_audits(
    audits: &[rustwin_vram::nt_basis::ProcessTokenAudit],
    unreadable: &[(u32, String)],
) -> DoctorCheckLevel {
    let mut bad = Vec::new();
    for a in audits {
        if a.elevated || !a.owner_is_user || !a.user_in_default_dacl {
            bad.push(format!(
                "{} (PID {}): elevated={}, owner_is_user={}, user_in_default_dacl={}",
                a.name, a.pid, a.elevated, a.owner_is_user, a.user_in_default_dacl
            ));
        }
    }
    if !bad.is_empty() {
        return DoctorCheckLevel::Fail(format!(
            "{} UI/shell token violation(s): {}",
            bad.len(),
            bad.join("; ")
        ));
    }
    if !unreadable.is_empty() {
        let list: Vec<String> = unreadable
            .iter()
            .map(|(pid, name)| format!("{name} (PID {pid})"))
            .collect();
        return DoctorCheckLevel::Warn(format!(
            "{} audited cleanly; {} unreadable (possibly elevated): {}",
            audits.len(),
            unreadable.len(),
            list.join(", ")
        ));
    }
    if audits.is_empty() {
        DoctorCheckLevel::Pass("OK (0 RustWin UI / Stage B shell processes running)".into())
    } else {
        DoctorCheckLevel::Pass(format!(
            "OK ({}/{} Medium-IL with TokenOwner=User & User in DefaultDacl)",
            audits.len(),
            audits.len()
        ))
    }
}

fn evaluate_seclogon_service(start: Option<u32>) -> DoctorCheckLevel {
    match start {
        Some(4) => DoctorCheckLevel::Warn(
            "DISABLED (Start=4) — Medium-IL spawns from elevated rustwind (CreateProcessWithTokenW) require seclogon"
                .into(),
        ),
        Some(v) => DoctorCheckLevel::Pass(format!(
            "OK (Start={v}; Secondary Logon available for Medium-IL spawns)"
        )),
        None => DoctorCheckLevel::Unknown("HKLM\\Services\\seclogon Start DWORD unreadable".into()),
    }
}

fn count_stale_prev_files(dirs: &[PathBuf]) -> usize {
    let mut seen_dirs = std::collections::HashSet::new();
    let mut count = 0usize;
    for dir in dirs {
        let norm = dir
            .to_string_lossy()
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_ascii_lowercase();
        if norm.is_empty() || !seen_dirs.insert(norm) {
            continue;
        }
        let Ok(rd) = std::fs::read_dir(dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let fname = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if fname.contains(".prev-") && entry.path().is_file() {
                count += 1;
            }
        }
    }
    count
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

    // 5. Reset abnormal SPI_GETFOREGROUNDLOCKTIMEOUT (> 200_000 ms, e.g. 2147483647) to 0 ms
    if let Some(fg_ms) = rustwin_vram::nt_basis::query_foreground_lock_timeout_ms()
        && fg_ms > 200_000
    {
        let _ = rustwin_vram::journal::record_before_mutation(
            "doctor_heal",
            "reset_foreground_lock_timeout",
            r"HKCU\Control Panel\Desktop",
            "ForegroundLockTimeout",
            &fg_ms.to_string(),
            "0",
        );
        if rustwin_vram::nt_basis::reset_foreground_lock_timeout_ms(0) {
            println!(
                "  [HEAL] Reset SPI_SETFOREGROUNDLOCKTIMEOUT ({fg_ms} ms -> 0 ms)"
            );
            repaired += 1;
        } else {
            eprintln!("  [ERR] Failed resetting SPI_SETFOREGROUNDLOCKTIMEOUT ({fg_ms} ms -> 0 ms)");
            failed += 1;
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

fn resolve_safe_winget_or_warn() -> Option<PathBuf> {
    if let Some(exe) = rustwin_vram::suite_catalog::find_safe_winget_exe() {
        return Some(exe);
    }
    eprintln!("ERROR: WinGet (winget.exe) was not found in WindowsApps on this Windows 10/11 system.");
    eprintln!("Install or update Microsoft 'App Installer' from the Microsoft Store (or https://aka.ms/getwinget), then retry.");
    None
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
            let Some(winget_exe) = resolve_safe_winget_or_warn() else {
                return 1;
            };
            match Command::new(&winget_exe)
                .args(["install", "--id", trimmed, "-e", "--accept-package-agreements", "--accept-source-agreements"])
                .status()
            {
                Ok(s) => s.code().unwrap_or(1),
                Err(e) => {
                    eprintln!("ERROR launching winget ({}): {e}", winget_exe.display());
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
            let Some(winget_exe) = resolve_safe_winget_or_warn() else {
                return 1;
            };
            match Command::new(&winget_exe)
                .args(["uninstall", "--name", trimmed])
                .status()
            {
                Ok(s) => s.code().unwrap_or(1),
                Err(e) => {
                    eprintln!("ERROR launching winget ({}): {e}", winget_exe.display());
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

#[derive(Debug, Clone, PartialEq, Eq)]
struct RestoreOutcome {
    exit_code: i32,
    should_archive_journal: bool,
    failed_steps: Vec<&'static str>,
}

fn restore_code_to_result(step: &str, code: i32) -> Result<(), String> {
    if code == 0 {
        Ok(())
    } else {
        Err(format!("{step} exited with code {code}"))
    }
}

fn aggregate_restore_steps(steps: &[(&'static str, Result<(), String>)]) -> RestoreOutcome {
    let mut failed_steps = Vec::new();
    for (name, res) in steps {
        if res.is_err() {
            failed_steps.push(*name);
        }
    }
    let all_ok = failed_steps.is_empty();
    RestoreOutcome {
        exit_code: i32::from(!all_ok),
        should_archive_journal: all_ok,
        failed_steps,
    }
}

/// Internal (used by setup): queues Dream Suite app IDs for the next Hub launch.
fn cmd_queue_packs(args: &[String]) -> i32 {
    let ids: Vec<String> = args
        .iter()
        .flat_map(|a| a.split(','))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if ids.is_empty() {
        eprintln!("Usage: rustwin queue-packs <app-id>[,<app-id>...]");
        return 2;
    }
    let path = rustwin_vram::suite_catalog::pending_packs_path();
    match rustwin_vram::suite_catalog::write_pending_packs_to(&path, &ids) {
        Ok(_) => 0,
        Err(e) => {
            eprintln!("ERROR: {e}");
            1
        }
    }
}

fn restore_trim() -> Result<(), String> {
    let rep = trim::undo_all_trim()?;
    if rep.restored + rep.conflicts > 0 {
        println!(
            "  [OK] Undid trim: {} value(s) restored, {} changed by you since and left alone",
            rep.restored, rep.conflicts
        );
    }
    if rep.errors > 0 {
        return Err(format!("{} trim value(s) could not be restored", rep.errors));
    }
    Ok(())
}

fn restore_debloat() -> Result<(), String> {
    let rep = rustwin_vram::unattend::restore_journaled_debloat();
    if rep.restored > 0 {
        println!("  [OK] Undid debloat: {} policy value(s) restored", rep.restored);
    }
    // Not a failure: a non-elevated restore can never write HKLM, and failing here would
    // permanently block the uninstall. Say exactly what stayed.
    for target in &rep.admin_left {
        println!("  [WARN] Still applied (needs Administrator): {target}");
    }
    if rep.errors.is_empty() {
        Ok(())
    } else {
        Err(rep.errors.join("; "))
    }
}

/// Removes RustWin-owned HKLM IFEO `Debugger` redirects (`taskmgr.exe`, `resmon.exe`,
/// `SndVol.exe`, `notepad.exe`) across both 64-bit and `WOW6432Node` views.
/// Never touches third-party debuggers; when non-elevated, reports remaining keys in `admin_left`.
fn cleanup_rustwin_ifeo_debuggers() -> (usize, Vec<String>, Vec<String>) {
    let elevated = rustwin_vram::nt_basis::is_process_elevated();
    let mut removed = 0usize;
    let mut admin_left = Vec::new();
    let mut errors = Vec::new();
    for root in [
        r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
        r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
    ] {
        for exe in ["taskmgr.exe", "resmon.exe", "SndVol.exe", "notepad.exe"] {
            let key = format!(r"{root}\{exe}");
            let Some(dbg) = sys::reg_query_value(&key, Some("Debugger")) else {
                continue;
            };
            if !dbg.to_ascii_lowercase().contains("rustwin") {
                continue;
            }
            if !elevated {
                admin_left.push(format!("{key}\\Debugger"));
                continue;
            }
            match sys::run_silent_result("reg.exe", &["delete", &key, "/v", "Debugger", "/f"]) {
                Ok(_) => removed += 1,
                Err(e) => errors.push(format!("{key}\\Debugger: {e}")),
            }
        }
    }
    (removed, admin_left, errors)
}

/// Internal (used by an elevated uninstall): reverts the policies recorded by elevated runs.
fn cmd_restore_machine() -> i32 {
    let rep = rustwin_vram::unattend::restore_journaled_debloat();
    let (ifeo_removed, ifeo_admin_left, ifeo_errors) = cleanup_rustwin_ifeo_debuggers();
    if ifeo_removed > 0 {
        println!("  [OK] Removed {ifeo_removed} RustWin IFEO Debugger redirect(s)");
    }
    for line in rep
        .admin_left
        .iter()
        .map(|t| (*t).to_string())
        .chain(rep.errors.clone())
        .chain(ifeo_admin_left.iter().cloned())
        .chain(ifeo_errors.iter().cloned())
    {
        eprintln!("  [WARN] Still applied: {line}");
    }
    i32::from(
        !rep.admin_left.is_empty()
            || !rep.errors.is_empty()
            || !ifeo_admin_left.is_empty()
            || !ifeo_errors.is_empty(),
    )
}

fn cmd_restore() -> i32 {
    println!("=== RustWin Restore ===");
    let restored_wins = rustwin_vram::vdesk::restore_all_desktop_windows();
    if restored_wins > 0 {
        println!("  [OK] Unhid {restored_wins} virtual-desktop window(s)");
    }
    let _ = hardware::set_night_light(false, 0);
    let _ = rustwin_vram::ipc::signal_bar_stop_via_ipc();

    let mut steps: Vec<(&'static str, Result<(), String>)> = Vec::with_capacity(10);

    let bar_res = if rustwin_vram::paths::sibling_exe("rustwin-bar.exe").is_file() {
        restore_code_to_result("bar_stop", cmd_bar(&["stop".into()]))
    } else {
        Ok(())
    };
    steps.push(("bar_stop", bar_res));

    steps.push((
        "stop_daemon",
        restore_code_to_result("stop_daemon", daemon::stop_daemon()),
    ));
    steps.push((
        "uninstall_startup",
        restore_code_to_result("uninstall_startup", daemon::uninstall_startup()),
    ));
    steps.push((
        "disable_primary_shell",
        restore_code_to_result("disable_primary_shell", shell_boot::disable_primary_shell()),
    ));
    // Before the stock-default rollbacks below, which would otherwise look like a user change.
    steps.push(("trim_undo", restore_trim()));
    steps.push(("debloat_undo", restore_debloat()));

    steps.push((
        "rollback_os_theme",
        restore_code_to_result("rollback_os_theme", theme_os::rollback_os_theme()),
    ));
    steps.push((
        "unregister_associations",
        restore_code_to_result("unregister_associations", pad_assoc::unregister_associations()),
    ));
    steps.push((
        "vram_restore",
        restore_code_to_result("vram_restore", vram::restore_all()),
    ));

    let (ifeo_removed, ifeo_admin_left, ifeo_errors) = cleanup_rustwin_ifeo_debuggers();
    if ifeo_removed > 0 {
        println!("  [OK] Removed {ifeo_removed} RustWin IFEO Debugger redirect(s)");
    }
    for key in &ifeo_admin_left {
        println!("  [WARN] Still applied (needs Administrator): {key}");
    }
    let ifeo_res = if ifeo_errors.is_empty() {
        Ok(())
    } else {
        Err(ifeo_errors.join("; "))
    };
    steps.push(("ifeo_cleanup", ifeo_res));

    // Directly clean RustyFiles Open/Save COM dialog CLSIDs in HKCU whenever they point at
    // `rustyfiles_dialog.dll` (works even if elevated or if an older RustyFiles lacks `--disable-dialogs`).
    let mut dialog_clsids_removed = 0usize;
    for clsid in [
        "{DC1C5A9C-E88A-4dde-A5A1-60F82A20AEF7}",
        "{C0B4E2F3-BA21-4773-8DBA-335EC946EB8B}",
    ] {
        let inproc = format!(r"HKCU\Software\Classes\CLSID\{clsid}\InprocServer32");
        if let Some(dll) = sys::reg_query_value(&inproc, None)
            && dll.trim().to_ascii_lowercase().ends_with("rustyfiles_dialog.dll")
        {
            let clsid_key = format!(r"HKCU\Software\Classes\CLSID\{clsid}");
            if sys::run_silent_result("reg.exe", &["delete", &clsid_key, "/f"]).is_ok() {
                dialog_clsids_removed += 1;
            }
        }
    }
    if dialog_clsids_removed > 0 {
        println!(
            "  [OK] Unregistered {dialog_clsids_removed} RustyFiles HKCU Open/Save COM dialog CLSID(s)"
        );
    }

    let rf = rustwin_vram::paths::resolve_rustyfiles_exe();
    let rf_res = if let Some(rf) = rf {
        match Command::new(&rf).arg("--unset-default").status() {
            Ok(s) if s.success() => {
                println!("  [OK] Default file manager restored to Windows Explorer");
                Ok(())
            }
            Ok(s) => {
                let msg = format!("rustyfiles --unset-default exited with {:?}", s.code());
                eprintln!("  [ERR] {msg}");
                Err(msg)
            }
            Err(e) => {
                let msg = format!("Failed to run rustyfiles --unset-default: {e}");
                eprintln!("  [ERR] {msg}");
                Err(msg)
            }
        }
    } else if rustwin_vram::paths::discover_rustyfiles_exe_readonly().is_some()
        && !rustwin_vram::paths::is_confirmed_unprivileged()
    {
        println!(
            "  [WARN] RustyFiles default file manager unset skipped while elevated (LPE guard); re-run `rustyfiles.exe --unset-default` from a non-elevated prompt if needed."
        );
        Ok(())
    } else {
        Ok(())
    };
    steps.push(("rustyfiles_unset_default", rf_res));

    display::restore_display_defaults();
    let (rolled, failed) = fixes::rollback_all();
    let fixes_res = if failed > 0 {
        let msg = format!("Rolled back {rolled} HKCU fixes ({failed} had errors)");
        eprintln!("  [WARN] {msg}.");
        Err(msg)
    } else {
        println!("  [OK] Rolled back {rolled} HKCU Windows 11 fixes + display defaults.");
        println!("  Note: MenuShowDelay/TaskbarAnimations take full effect after Explorer restart or sign-out.");
        Ok(())
    };
    steps.push(("fixes_rollback", fixes_res));

    steps.push((
        "switch_mode",
        restore_code_to_result("switch_mode", os_mode::switch_mode(os_mode::OsMode::Stock)),
    ));

    for (name, res) in &steps {
        if let Err(err) = res {
            eprintln!("  [ERR] Restore sub-step '{name}' failed: {err}");
        }
    }

    let outcome = aggregate_restore_steps(&steps);
    if outcome.should_archive_journal {
        rustwin_vram::journal::archive_journal_after_restore();
        println!("  [OK] Archived transactional OS change journal cleanly.");
    } else {
        eprintln!(
            "  [WARN] Preserved transactional OS change journal because {} restore sub-step(s) failed: {}",
            outcome.failed_steps.len(),
            outcome.failed_steps.join(", ")
        );
    }
    outcome.exit_code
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
        "queue-packs" => cmd_queue_packs(rest),
        "restore-machine" => cmd_restore_machine(),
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
        "look" => os_mode::run_look_cmd(rest),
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
                0
            } else if rest.is_empty() {
                display::print_display_status();
                cmd_display_v2(&["list".to_string()])
            } else {
                cmd_display_v2(rest)
            }
        }
        "fix" => {
            let has_card = rest
                .iter()
                .any(|a| a == "--card" || a.starts_with("--card="));
            let want_json = rest.iter().any(|a| a == "--json");
            let want_apply = rest.iter().any(|a| a == "--apply");
            if rest.iter().any(|a| a == "--rollback") {
                let (rolled, fail) = fixes::rollback_all();
                println!("Rolled back {rolled} HKCU Windows 11 fixes (failed: {fail}).\n");
                fixes::print_audit_report();
                i32::from(fail > 0)
            } else if rest.iter().any(|a| a == "--audit") {
                fixes::print_audit_report();
                0
            } else if want_apply && !has_card && !want_json {
                let (ok, fail) = fixes::apply_all();
                println!("Applied {ok} verified HKCU Windows 11 fixes (failed: {fail}).\n");
                fixes::print_audit_report();
                i32::from(fail > 0)
            } else {
                cmd_fix_v2(rest)
            }
        }
        "locksmith" => cmd_locksmith(rest),
        "smart" => cmd_smart(rest),
        "port" | "ports" => cmd_port(rest),
        "privacy" => cmd_privacy(rest),
        "awake" => cmd_awake(rest),
        "monitor-off" => cmd_monitor_off(rest),
        "reboot-bios" => cmd_reboot_bios(rest),
        "reboot-winre" => cmd_reboot_winre(rest),
        "pending-reboot" => cmd_pending_reboot(rest),
        "minidump" => cmd_minidump(rest),
        "rammap" => cmd_rammap(rest),
        "ram-rescue" => cmd_ram_rescue(rest),
        "ping" => cmd_ping(rest),
        "dns" => cmd_dns(rest),
        "dns-flush" => cmd_dns_flush(rest),
        "hosts" => cmd_hosts(rest),
        "autoruns" => cmd_autoruns(rest),
        "env" => cmd_env(rest),
        "color-pick" => cmd_color_pick(rest),
        "fs-clean" => cmd_fs_clean(rest),
        "fs-inspect" => cmd_fs_inspect(rest),
        "fs-traces" => cmd_fs_traces(rest),
        "shred" => cmd_shred(rest),
        "usb-guard" => cmd_usb_guard(rest),
        "volume-audit" => cmd_volume_audit(rest),
        "volume-purge" => cmd_volume_purge(rest),
        "volume-sanitize" => cmd_volume_sanitize(rest),
        "usn" => cmd_usn(rest),
        "sovereignty" => cmd_sovereignty(rest),
        "path-audit" => cmd_path_audit(rest),
        "breakers" => cmd_breakers(rest),
        "sandbox" => cmd_sandbox(rest),
        "undo" => cmd_undo(rest),
        "atlas" => atlas_cmd::cmd_atlas(rest),
        "build" => cmd_build(rest),
        "hash" => cmd_hash(rest),
        "du" => cmd_du(rest),
        "find" => cmd_find(rest),
        "dev" => cmd_dev(rest),
        "radar" => cmd_radar(rest),
        "mcp-setup" => cmd_mcp_setup(rest),
        "unattend" => cmd_unattend(rest),
        "debloat" => cmd_debloat(rest),
        "inbox-apps" => cmd_inbox_apps(rest),
        "filemanager" => cmd_filemanager(rest),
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
            let tab = resolve_hub_tab(rest.first().map(String::as_str));
            if ui::launch_native_hub(tab) {
                0
            } else {
                eprintln!("ERROR: rustwin-hub.exe not found next to rustwin.exe.");
                1
            }
        }
        "optimize-disk" | "disk-trim" => {
            let mut target = "ALL".to_string();
            let mut trim_only = false;
            for arg in rest {
                if arg == "--trim-only" || arg == "--retrim" {
                    trim_only = true;
                } else if !arg.starts_with('-') {
                    target = arg.clone();
                }
            }
            let norm = if target.eq_ignore_ascii_case("all") {
                Some("ALL".to_string())
            } else {
                let t = target.trim().trim_end_matches(['\\', '/']);
                let b = t.as_bytes();
                if b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
                    Some(format!("{}:", (b[0] as char).to_ascii_uppercase()))
                } else {
                    None
                }
            };
            let Some(norm) = norm else {
                eprintln!("ERROR: invalid drive target '{target}' (expected e.g. 'C:' or 'all')");
                std::process::exit(2);
            };
            let op = if trim_only { "/L" } else { "/O" };
            let defrag = std::path::PathBuf::from(
                std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()),
            )
            .join("System32")
            .join("defrag.exe");
            let args: Vec<&str> = if norm == "ALL" {
                vec!["/C", op]
            } else {
                vec![norm.as_str(), op]
            };
            match std::process::Command::new(&defrag).args(&args).status() {
                Ok(st) if st.success() => {
                    println!("OK: disk optimization / TRIM completed ({} {op})", norm);
                    0
                }
                Ok(st) => {
                    eprintln!("ERROR: defrag.exe exited with {:?} (requires Administrator privileges)", st.code());
                    1
                }
                Err(e) => {
                    eprintln!("ERROR: failed to launch {}: {e}", defrag.display());
                    1
                }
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
        "clip" => {
            if matches!(rest.first().map(String::as_str), Some("ui" | "picker" | "--ui")) {
                let pal = rustwin_vram::paths::sibling_exe("rustwin-palette.exe");
                if pal.is_file() {
                    if !rustwin_vram::paths::is_confirmed_unprivileged() {
                        let _ = rustwin_vram::nt_basis::spawn_medium_integrity(
                            &pal,
                            &["--clip"],
                            false,
                        );
                    } else {
                        let _ = std::process::Command::new(&pal)
                            .arg("--clip")
                            .stdin(std::process::Stdio::null())
                            .stdout(std::process::Stdio::null())
                            .stderr(std::process::Stdio::null())
                            .spawn();
                    }
                    0
                } else {
                    clip::run_clip_cmd(&[])
                }
            } else {
                clip::run_clip_cmd(rest)
            }
        }
        "audio" => hardware::run_audio_cmd(rest),
        "brightness" => hardware::run_brightness_cmd(rest),
        "night" => hardware::run_night_cmd(rest),
        "fonts" => fonts::run_fonts_cmd(rest),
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
        "drift" => {
            let v11_flags = rest.iter().any(|a| {
                matches!(
                    a.as_str(),
                    "--persistence" | "--json" | "--save-baseline" | "--fix-hkcu"
                )
            });
            if v11_flags {
                cmd_drift_v11(rest)
            } else {
                drift::run_drift_cmd(rest)
            }
        }
        "autopilot" => cmd_autopilot(rest),
        "profile" => cmd_profile(rest),
        "security-status" => cmd_security_status(rest),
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
        "arc" => cmd_arc(rest),
        "pkg" => cmd_pkg(rest),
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

fn cmd_drift_v11(args: &[String]) -> i32 {
    let want_json = args.iter().any(|a| a == "--json");
    let want_save = args.iter().any(|a| a == "--save-baseline");
    let want_fix = args.iter().any(|a| a == "--fix-hkcu");
    let want_ru = args.iter().any(|a| a == "--ru");

    if want_save {
        let local_path = rustwin_vram::drift::persistence_baseline_path()
            .display()
            .to_string();
        match rustwin_vram::ipc::save_drift_baseline_via_ipc() {
            Ok((n, ipc_path)) => {
                // Keep local baseline in sync if elevated rustwind uses a different data_dir.
                if !ipc_path.eq_ignore_ascii_case(&local_path) {
                    let _ = rustwin_vram::drift::save_persistence_baseline();
                }
                let shown = if ipc_path.is_empty() { local_path } else { ipc_path };
                if want_json {
                    println!(
                        "{{\"ok\":true,\"saved_entries\":{n},\"path\":\"{}\",\"transport\":\"ipc\"}}",
                        rustwin_vram::json_escape(&shown)
                    );
                } else {
                    println!("OK: saved persistence baseline via rustwind ({n} Run/IFEO entries -> {shown})");
                }
                return 0;
            }
            Err(_) => {
                return match rustwin_vram::drift::save_persistence_baseline() {
                    Ok(n) => {
                        if want_json {
                            println!(
                                "{{\"ok\":true,\"saved_entries\":{n},\"path\":\"{}\",\"transport\":\"local\"}}",
                                rustwin_vram::json_escape(&local_path)
                            );
                        } else {
                            println!(
                                "OK: saved persistence baseline ({n} Run/IFEO entries -> {local_path})"
                            );
                        }
                        0
                    }
                    Err(e) => {
                        if want_json {
                            println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(&e));
                        } else {
                            eprintln!("ERROR: {e}");
                        }
                        1
                    }
                };
            }
        }
    }

    if want_fix {
        match rustwin_vram::drift::remediate_hkcu_drift() {
            Ok(fixed) => {
                let rep = rustwin_vram::drift::scan_drift();
                if want_json {
                    println!("{}", rep.to_json());
                } else {
                    println!("OK: remediated {fixed} HKCU policy drift key(s) (journaled).");
                    print!("{}", rep.format_human(want_ru));
                }
                return 0;
            }
            Err(e) => {
                if want_json {
                    println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(&e));
                } else {
                    eprintln!("ERROR: {e}");
                }
                return 1;
            }
        }
    }

    if want_json {
        if let Ok(live_json) = rustwin_vram::ipc::query_drift_status_via_ipc()
            && live_json.contains("\"ok\":true")
        {
            println!("{live_json}");
        } else {
            println!("{}", rustwin_vram::drift::scan_drift().to_json());
        }
        return 0;
    }

    if let Ok(live_json) = rustwin_vram::ipc::query_drift_status_via_ipc()
        && let Some((formatted, has_issues)) =
            rustwin_vram::drift::format_drift_json_human(&live_json, want_ru)
    {
        print!("{formatted}");
        return if has_issues { 1 } else { 0 };
    }

    let rep = rustwin_vram::drift::scan_drift();
    print!("{}", rep.format_human(want_ru));
    if rep.policy_drifted > 0 || !rep.new_persistence.is_empty() || rep.baseline_error.is_some() {
        1
    } else {
        0
    }
}

fn cmd_autopilot(args: &[String]) -> i32 {
    let want_json = args.iter().any(|a| a == "--json");
    let sub = args
        .iter()
        .find(|a| !a.starts_with('-'))
        .map(String::as_str)
        .unwrap_or("status");

    match sub {
        "on" | "enable" | "true" | "1" | "off" | "disable" | "false" | "0" => {
            let enable = matches!(sub, "on" | "enable" | "true" | "1");
            match rustwin_vram::ipc::set_autopilot_via_ipc(enable) {
                Ok(st) => {
                    if want_json {
                        println!(
                            "{{\"ok\":true,\"enabled\":{},\"yields_total\":{},\"last_game\":\"{}\",\"active_runtimes\":{},\"transport\":\"ipc\"}}",
                            st.enabled,
                            st.yields_total,
                            rustwin_vram::json_escape(&st.last_game),
                            st.active_runtimes
                        );
                    } else {
                        println!(
                            "OK: VRAM Autopilot -> {} (persisted to rustwin-os.toml; active AI runtimes: {}, yields: {})",
                            if st.enabled { "ON" } else { "OFF" },
                            st.active_runtimes,
                            st.yields_total
                        );
                    }
                    0
                }
                Err(_) => match rustwin_vram::policy::set_vram_autopilot_enabled(enable) {
                    Ok(()) => {
                        if want_json {
                            println!(
                                "{{\"ok\":true,\"enabled\":{},\"yields_total\":0,\"last_game\":\"\",\"active_runtimes\":0,\"transport\":\"toml\"}}",
                                enable
                            );
                        } else {
                            println!(
                                "OK: VRAM Autopilot -> {} (persisted to rustwin-os.toml; rustwind offline)",
                                if enable { "ON" } else { "OFF" }
                            );
                        }
                        0
                    }
                    Err(e) => {
                        if want_json {
                            println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(&e));
                        } else {
                            eprintln!("ERROR: {e}");
                        }
                        1
                    }
                },
            }
        }
        "status" => match rustwin_vram::ipc::query_autopilot_status_via_ipc() {
            Ok(st) => {
                if want_json {
                    println!(
                        "{{\"ok\":true,\"enabled\":{},\"yields_total\":{},\"last_game\":\"{}\",\"active_runtimes\":{},\"daemon_online\":true}}",
                        st.enabled,
                        st.yields_total,
                        rustwin_vram::json_escape(&st.last_game),
                        st.active_runtimes
                    );
                } else {
                    println!("=== RustWin Zero-Config VRAM Autopilot ===");
                    println!("  State:           {}", if st.enabled { "ON" } else { "OFF" });
                    println!("  Daemon IPC:      ONLINE");
                    println!("  Active Runtimes: {}", st.active_runtimes);
                    println!("  Yields Total:    {}", st.yields_total);
                    println!(
                        "  Last Game:       {}",
                        if st.last_game.is_empty() { "-" } else { &st.last_game }
                    );
                }
                0
            }
            Err(_) => {
                let enabled = rustwin_vram::policy::read_vram_autopilot_enabled();
                let active_runtimes = rustwin_vram::ai_adapters::discover_local_ai_runtimes()
                    .into_iter()
                    .filter(|r| r.online)
                    .count();
                if want_json {
                    println!(
                        "{{\"ok\":true,\"enabled\":{},\"yields_total\":0,\"last_game\":\"\",\"active_runtimes\":{},\"daemon_online\":false}}",
                        enabled, active_runtimes
                    );
                } else {
                    println!("=== RustWin Zero-Config VRAM Autopilot ===");
                    println!("  State:           {}", if enabled { "ON" } else { "OFF" });
                    println!("  Daemon IPC:      OFFLINE (reading rustwin-os.toml)");
                    println!("  Active Runtimes: {active_runtimes}");
                }
                0
            }
        },
        other => {
            eprintln!("Usage: rustwin autopilot [status|on|off] [--json] (unknown: {other})");
            2
        }
    }
}

fn cmd_profile(args: &[String]) -> i32 {
    let want_json = args.iter().any(|a| a == "--json");
    let want_ru = args.iter().any(|a| a == "--ru");
    let pos: Vec<&str> = args
        .iter()
        .filter(|a| !a.starts_with('-'))
        .map(String::as_str)
        .collect();
    let sub = pos.first().copied().unwrap_or("status");

    match sub {
        "status" => match rustwin_vram::ipc::query_profile_status_via_ipc() {
            Ok(st) => {
                if want_json {
                    println!(
                        "{{\"ok\":true,\"profile\":\"{}\",\"os_mode\":\"{}\",\"power_plan\":\"{}\",\"dnd\":{},\"vram_autopilot\":{},\"protect_comm_media\":{},\"daemon_online\":true}}",
                        rustwin_vram::json_escape(&st.profile),
                        rustwin_vram::json_escape(&st.os_mode),
                        rustwin_vram::json_escape(&st.power_plan),
                        st.dnd,
                        st.vram_autopilot,
                        st.protect_comm_media,
                    );
                } else {
                    let display = rustwin_vram::profiles::WorkspaceProfileId::parse(&st.profile)
                        .map_or(st.profile.as_str(), |id| id.display_name(want_ru));
                    println!("=== RustWin Contextual Workspace Profile ===");
                    println!("  Active Profile:     {} ({})", st.profile, display);
                    println!("  OS Mode:            {}", st.os_mode);
                    println!("  Power Plan:         {}", st.power_plan);
                    println!("  Do Not Disturb:     {}", if st.dnd { "ON" } else { "OFF" });
                    println!(
                        "  VRAM Autopilot:     {}",
                        if st.vram_autopilot { "ON" } else { "OFF" }
                    );
                    println!(
                        "  Protect Comm/Media: {}",
                        if st.protect_comm_media { "YES" } else { "NO" }
                    );
                    println!("  Daemon IPC:         ONLINE");
                }
                0
            }
            Err(_) => {
                let id = rustwin_vram::profiles::read_active_workspace_profile();
                let spec = id.spec();
                if want_json {
                    println!(
                        "{{\"ok\":true,\"profile\":\"{}\",\"os_mode\":\"{}\",\"power_plan\":\"{}\",\"dnd\":{},\"vram_autopilot\":{},\"protect_comm_media\":{},\"daemon_online\":false}}",
                        spec.id.as_str(),
                        spec.os_mode,
                        spec.power_plan,
                        spec.dnd,
                        spec.vram_autopilot,
                        spec.protect_comm_media,
                    );
                } else {
                    println!("=== RustWin Contextual Workspace Profile ===");
                    println!(
                        "  Active Profile:     {} ({})",
                        spec.id.as_str(),
                        id.display_name(want_ru)
                    );
                    println!("  OS Mode:            {}", spec.os_mode);
                    println!("  Power Plan:         {}", spec.power_plan);
                    println!("  Do Not Disturb:     {}", if spec.dnd { "ON" } else { "OFF" });
                    println!(
                        "  VRAM Autopilot:     {}",
                        if spec.vram_autopilot { "ON" } else { "OFF" }
                    );
                    println!(
                        "  Protect Comm/Media: {}",
                        if spec.protect_comm_media { "YES" } else { "NO" }
                    );
                    println!("  Daemon IPC:         OFFLINE (reading local profile state)");
                }
                0
            }
        },
        "apply" => {
            let Some(raw_name) = pos.get(1).copied() else {
                eprintln!(
                    "Usage: rustwin profile apply <workstation|gaming|local-ai|focus> [--json]"
                );
                return 2;
            };
            let Some(id) = rustwin_vram::profiles::WorkspaceProfileId::parse(raw_name) else {
                if want_json {
                    println!(
                        "{{\"ok\":false,\"error\":\"unknown profile: {}\"}}",
                        rustwin_vram::json_escape(raw_name)
                    );
                } else {
                    eprintln!(
                        "Unknown workspace profile '{raw_name}'. Valid: workstation, gaming, local-ai, focus"
                    );
                }
                return 2;
            };
            match rustwin_vram::ipc::apply_profile_via_ipc(id.as_str()) {
                Ok(st) => {
                    if want_json {
                        println!(
                            "{{\"ok\":true,\"profile\":\"{}\",\"os_mode\":\"{}\",\"power_plan\":\"{}\",\"dnd\":{},\"vram_autopilot\":{},\"protect_comm_media\":{},\"detail\":\"{}\",\"transport\":\"ipc\"}}",
                            rustwin_vram::json_escape(&st.profile),
                            rustwin_vram::json_escape(&st.os_mode),
                            rustwin_vram::json_escape(&st.power_plan),
                            st.dnd,
                            st.vram_autopilot,
                            st.protect_comm_media,
                            rustwin_vram::json_escape(&st.detail),
                        );
                    } else {
                        println!(
                            "OK: {} (via rustwind IPC)",
                            if st.detail.is_empty() {
                                format!("Applied profile '{}'", st.profile)
                            } else {
                                st.detail
                            }
                        );
                    }
                    0
                }
                Err(_) => match rustwin_vram::profiles::apply_workspace_profile(id) {
                    Ok(detail) => {
                        let spec = id.spec();
                        if want_json {
                            println!(
                                "{{\"ok\":true,\"profile\":\"{}\",\"os_mode\":\"{}\",\"power_plan\":\"{}\",\"dnd\":{},\"vram_autopilot\":{},\"protect_comm_media\":{},\"detail\":\"{}\",\"transport\":\"local\"}}",
                                spec.id.as_str(),
                                spec.os_mode,
                                spec.power_plan,
                                spec.dnd,
                                spec.vram_autopilot,
                                spec.protect_comm_media,
                                rustwin_vram::json_escape(&detail),
                            );
                        } else {
                            println!("OK: {detail}");
                        }
                        0
                    }
                    Err(e) => {
                        if want_json {
                            println!(
                                "{{\"ok\":false,\"error\":\"{}\"}}",
                                rustwin_vram::json_escape(&e)
                            );
                        } else {
                            eprintln!("ERROR: {e}");
                        }
                        1
                    }
                },
            }
        }
        "export" => {
            let Some(file) = pos.get(1).copied() else {
                eprintln!("Usage: rustwin profile export <file.toml> [--json]");
                return 2;
            };
            let path = std::path::Path::new(file);
            let (profile, transport) = match rustwin_vram::ipc::query_profile_status_via_ipc()
                .ok()
                .and_then(|st| rustwin_vram::profiles::WorkspaceProfileId::parse(&st.profile))
            {
                Some(id) => (id, "ipc"),
                None => (rustwin_vram::profiles::read_active_workspace_profile(), "local"),
            };
            let autopilot = match rustwin_vram::ipc::query_autopilot_status_via_ipc() {
                Ok(st) => st.enabled,
                Err(_) => rustwin_vram::policy::read_vram_autopilot_enabled(),
            };
            match rustwin_vram::profiles::export_workstation_toml_values(path, profile, autopilot) {
                Ok(()) => {
                    if want_json {
                        println!(
                            "{{\"ok\":true,\"exported\":\"{}\",\"profile\":\"{}\",\"gpu_lease_auto_yield\":{},\"transport\":\"{}\"}}",
                            rustwin_vram::json_escape(&path.display().to_string()),
                            profile.as_str(),
                            autopilot,
                            transport,
                        );
                    } else {
                        println!(
                            "OK: exported portable workstation config (profile={}, gpu_lease_auto_yield={}, source={}) -> {}",
                            profile.as_str(),
                            autopilot,
                            transport,
                            path.display()
                        );
                    }
                    0
                }
                Err(e) => {
                    if want_json {
                        println!(
                            "{{\"ok\":false,\"error\":\"{}\"}}",
                            rustwin_vram::json_escape(&e)
                        );
                    } else {
                        eprintln!("ERROR: {e}");
                    }
                    1
                }
            }
        }
        "import" => {
            let Some(file) = pos.get(1).copied() else {
                eprintln!("Usage: rustwin profile import <file.toml> [--json]");
                return 2;
            };
            let path = std::path::Path::new(file);
            let (profile, autopilot) =
                match rustwin_vram::profiles::read_and_parse_workstation_toml(path) {
                    Ok(parsed) => parsed,
                    Err(e) => {
                        if want_json {
                            println!(
                                "{{\"ok\":false,\"error\":\"{}\"}}",
                                rustwin_vram::json_escape(&e)
                            );
                        } else {
                            eprintln!("ERROR: {e}");
                        }
                        return 1;
                    }
                };
            match rustwin_vram::ipc::apply_profile_via_ipc(profile.as_str()) {
                Ok(st) => {
                    let auto_res = if st.vram_autopilot != autopilot {
                        rustwin_vram::ipc::set_autopilot_via_ipc(autopilot).map(|_| ())
                    } else {
                        Ok(())
                    };
                    match auto_res {
                        Ok(()) => {
                            let detail = format!(
                                "Imported {} -> {}; policy.gpu_lease_auto_yield={autopilot}",
                                path.display(),
                                if st.detail.is_empty() {
                                    format!("profile '{}'", st.profile)
                                } else {
                                    st.detail
                                }
                            );
                            if want_json {
                                println!(
                                    "{{\"ok\":true,\"profile\":\"{}\",\"gpu_lease_auto_yield\":{},\"detail\":\"{}\",\"transport\":\"ipc\"}}",
                                    profile.as_str(),
                                    autopilot,
                                    rustwin_vram::json_escape(&detail),
                                );
                            } else {
                                println!("OK: {detail} (via rustwind IPC)");
                            }
                            0
                        }
                        Err(e) => {
                            if want_json {
                                println!(
                                    "{{\"ok\":false,\"error\":\"{}\"}}",
                                    rustwin_vram::json_escape(&e)
                                );
                            } else {
                                eprintln!("ERROR: {e}");
                            }
                            1
                        }
                    }
                }
                Err(_) => match rustwin_vram::profiles::apply_workspace_profile(profile) {
                    Ok(applied) => {
                        if rustwin_vram::policy::read_vram_autopilot_enabled() != autopilot
                            && let Err(e) = rustwin_vram::policy::set_vram_autopilot_enabled(autopilot)
                        {
                            if want_json {
                                println!(
                                    "{{\"ok\":false,\"error\":\"{}\"}}",
                                    rustwin_vram::json_escape(&e)
                                );
                            } else {
                                eprintln!("ERROR: {e}");
                            }
                            return 1;
                        }
                        let detail = format!(
                            "Imported {} -> {applied}; policy.gpu_lease_auto_yield={autopilot}",
                            path.display()
                        );
                        if want_json {
                            println!(
                                "{{\"ok\":true,\"profile\":\"{}\",\"gpu_lease_auto_yield\":{},\"detail\":\"{}\",\"transport\":\"local\"}}",
                                profile.as_str(),
                                autopilot,
                                rustwin_vram::json_escape(&detail),
                            );
                        } else {
                            println!("OK: {detail}");
                        }
                        0
                    }
                    Err(e) => {
                        if want_json {
                            println!(
                                "{{\"ok\":false,\"error\":\"{}\"}}",
                                rustwin_vram::json_escape(&e)
                            );
                        } else {
                            eprintln!("ERROR: {e}");
                        }
                        1
                    }
                },
            }
        }
        other => {
            eprintln!(
                "Usage: rustwin profile [status|apply <workstation|gaming|local-ai|focus>|export <file>|import <file>] [--json] (unknown: {other})"
            );
            2
        }
    }
}

fn cmd_security_status(args: &[String]) -> i32 {
    let want_json = args.iter().any(|a| a == "--json");
    let want_ru = args.iter().any(|a| a == "--ru");
    let st = rustwin_vram::profiles::read_security_hygiene();
    if want_json {
        println!("{}", st.to_json());
    } else {
        print!("{}", st.format_human(want_ru));
    }
    0
}

fn parse_doctor_card_id(raw: &str) -> Option<rustwin_vram::doctor::DoctorCardId> {
    let norm = raw.trim().to_ascii_lowercase();
    if norm == "net" {
        return Some(rustwin_vram::doctor::DoctorCardId::NetworkDnsSmb);
    }
    rustwin_vram::doctor::DoctorCardId::parse(&norm)
}

fn parse_dec_or_hex_u32(raw: &str) -> Option<u32> {
    let t = raw.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<u32>().ok()
    }
}

fn parse_on_off_bool(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "on" | "true" | "1" | "enable" | "yes" => Some(true),
        "off" | "false" | "0" | "disable" | "no" => Some(false),
        _ => None,
    }
}

fn extract_flag_value<'a>(args: &'a [String], flag: &str) -> Result<Option<&'a str>, String> {
    let prefix = format!("{flag}=");
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if let Some(val) = a.strip_prefix(&prefix) {
            if val.is_empty() {
                return Err(format!("missing value for {flag}"));
            }
            return Ok(Some(val));
        }
        if a == flag {
            return match args.get(i + 1) {
                Some(v) if !v.starts_with('-') => Ok(Some(v.as_str())),
                _ => Err(format!("missing value for {flag}")),
            };
        }
        i += 1;
    }
    Ok(None)
}

fn json_string_array(items: &[String]) -> String {
    let inner: Vec<String> = items
        .iter()
        .map(|s| format!("\"{}\"", rustwin_vram::json_escape(s)))
        .collect();
    format!("[{}]", inner.join(","))
}

fn print_doctor_triage_card(t: &rustwin_vram::doctor::DoctorTriage) {
    let badge = match t.status.as_str() {
        "ok" => "OK",
        "warn" => "WARN",
        _ => "ERR",
    };
    let admin = if t.requires_admin { " [admin]" } else { "" };
    println!("  [{badge:<4}] {:<18} {} — {}{admin}", t.id.as_str(), t.title_en, t.summary);
    for d in &t.details {
        println!("         detail: {d}");
    }
    for step in &t.dry_run_plan {
        println!("         plan:   {step}");
    }
}

fn cmd_ram_rescue(args: &[String]) -> i32 {
    let want_json = args.iter().any(|a| a == "--json");
    if let Ok(reply) = rustwin_vram::ipc::send_request("{\"cmd\":\"ram.emergency_rescue\"}", 15_000)
        && rustwin_vram::ipc::ipc_get_bool(&reply, "ok") == Some(true)
    {
        if want_json {
            println!("{reply}");
        } else {
            let freed = rustwin_vram::ipc::ipc_get_u64(&reply, "freed_mib").unwrap_or(0);
            let trimmed = rustwin_vram::ipc::ipc_get_u64(&reply, "trimmed_procs").unwrap_or(0);
            let ram_pct = rustwin_vram::ipc::ipc_get_u64(&reply, "ram_pct").unwrap_or(0);
            let commit_pct = rustwin_vram::ipc::ipc_get_u64(&reply, "commit_pct").unwrap_or(0);
            println!("=== RustWin Emergency RAM Rescue (OK) ===");
            println!("  Freed:         +{freed} MiB");
            println!("  Trimmed procs: {trimmed}");
            println!("  RAM / Commit:  {ram_pct}% / {commit_pct}%");
        }
        return 0;
    }

    let res = rustwin_vram::doctor::repair_card(rustwin_vram::doctor::DoctorCardId::GpuWarpRam, false);
    if want_json {
        println!("{}", res.to_json());
    } else {
        println!(
            "=== RustWin Emergency RAM Rescue ({}) ===",
            if res.ok { "OK" } else { "FAILED" }
        );
        println!("  Message: {}", res.message);
        for act in &res.actions_taken {
            println!("  Action:  {act}");
        }
    }
    if res.ok { 0 } else { 1 }
}

fn cmd_fix_v2(args: &[String]) -> i32 {
    let want_json = args.iter().any(|a| a == "--json");
    let want_apply = args.iter().any(|a| a == "--apply");
    let card_raw = match extract_flag_value(args, "--card") {
        Ok(v) => v,
        Err(e) => {
            if want_json {
                println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(&e));
            } else {
                eprintln!("ERROR: {e}\nUsage: rustwin fix [--card <input|gpu_ram|store|wu|audio|net|wsl|gaming>] [--apply] [--json]");
            }
            return 2;
        }
    };

    if let Some(raw_id) = card_raw {
        let Some(id) = parse_doctor_card_id(raw_id) else {
            let msg = format!(
                "unknown doctor card '{raw_id}' (expected: input, gpu_ram, store, wu, audio, net, wsl, gaming)"
            );
            if want_json {
                println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(&msg));
            } else {
                eprintln!("ERROR: {msg}");
            }
            return 2;
        };

        if want_apply {
            let res = rustwin_vram::doctor::repair_card(id, false);
            if want_json {
                println!("{}", res.to_json());
            } else {
                println!(
                    "=== RustWin Self-Healing Repair: {} ({}) ===",
                    res.card_id,
                    if res.ok { "OK" } else { "FAILED" }
                );
                println!("  Message: {}", res.message);
                for act in &res.actions_taken {
                    println!("  Action:  {act}");
                }
                for bak in &res.backup_paths {
                    println!("  Backup:  {bak}");
                }
            }
            return if res.ok { 0 } else { 1 };
        }

        let triage = rustwin_vram::doctor::triage_card(id);
        if want_json {
            println!("{}", triage.to_json());
        } else {
            println!("=== RustWin Self-Healing Doctor Triage (dry-run) ===");
            print_doctor_triage_card(&triage);
            println!("\n  Dry-run only. Pass `--card {raw_id} --apply` to execute.");
        }
        return 0;
    }

    if want_apply {
        let msg = "--apply requires --card <input|gpu_ram|store|wu|audio|net|wsl|gaming>";
        if want_json {
            println!("{{\"ok\":false,\"error\":\"{msg}\"}}");
        } else {
            eprintln!("ERROR: {msg}");
        }
        return 2;
    }

    let cards = rustwin_vram::doctor::triage_all();
    if want_json {
        println!("{}", rustwin_vram::doctor::triage_list_to_json(&cards));
    } else {
        println!("=== RustWin v2.0 Self-Healing Doctor Triage (dry-run, {} cards) ===", cards.len());
        for c in &cards {
            print_doctor_triage_card(c);
        }
        println!("\n  Dry-run only. Run `rustwin fix --card <input|gpu_ram|store|wu|audio|net|wsl|gaming> --apply` to repair a card.");
    }
    0
}

fn cmd_display_v2(args: &[String]) -> i32 {
    let want_json = args.iter().any(|a| a == "--json");
    let want_apply = args.iter().any(|a| a == "--apply");
    let pos: Vec<&str> = args
        .iter()
        .filter(|a| !a.starts_with('-'))
        .map(String::as_str)
        .collect();
    let sub = pos.first().copied().unwrap_or("list");

    match sub {
        "list" => {
            let mons = rustwin_vram::display::list_physical_monitors();
            if want_json {
                println!("{}", rustwin_vram::display::monitors_to_json(&mons));
            } else {
                println!("=== RustWin Physical Monitors (DDC/CI) ===");
                if mons.is_empty() {
                    println!("  No physical monitors enumerated.");
                } else {
                    for m in &mons {
                        let br = match (m.brightness, m.max_brightness) {
                            (Some(cur), Some(max)) => format!("{cur}/{max}"),
                            (Some(cur), None) => format!("{cur}"),
                            _ => "n/a".into(),
                        };
                        let inp = m
                            .input_source
                            .map_or_else(|| "n/a".into(), |v| format!("0x{v:02X} ({v})"));
                        println!(
                            "  #{}  {}  [{}]  DDC={}  brightness={}  input={}",
                            m.index,
                            m.device_name,
                            m.description,
                            if m.ddc_supported { "yes" } else { "no" },
                            br,
                            inp
                        );
                    }
                }
            }
            0
        }
        "brightness" => {
            let (Some(idx_s), Some(pct_s)) = (pos.get(1).copied(), pos.get(2).copied()) else {
                let msg = "Usage: rustwin display brightness <index> <0..100> [--json]";
                if want_json {
                    println!("{{\"ok\":false,\"error\":\"{msg}\"}}");
                } else {
                    eprintln!("{msg}");
                }
                return 2;
            };
            let (Some(idx), Some(pct)) = (idx_s.parse::<usize>().ok(), pct_s.parse::<u32>().ok()) else {
                let msg = format!("invalid brightness arguments: index='{idx_s}', percent='{pct_s}'");
                if want_json {
                    println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(&msg));
                } else {
                    eprintln!("ERROR: {msg}");
                }
                return 2;
            };
            if pct > 100 {
                let msg = format!("brightness percent {pct} out of range (expected 0..=100)");
                if want_json {
                    println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(&msg));
                } else {
                    eprintln!("ERROR: {msg}");
                }
                return 2;
            }
            match rustwin_vram::display::set_monitor_brightness(idx, pct) {
                Ok(actual) => {
                    if want_json {
                        println!("{{\"ok\":true,\"index\":{idx},\"brightness\":{actual}}}");
                    } else {
                        println!("OK: monitor #{idx} brightness -> {actual}%");
                    }
                    0
                }
                Err(e) => {
                    if want_json {
                        println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(&e));
                    } else {
                        eprintln!("ERROR: {e}");
                    }
                    1
                }
            }
        }
        "input" => {
            let (Some(idx_s), Some(code_s)) = (pos.get(1).copied(), pos.get(2).copied()) else {
                let msg = "Usage: rustwin display input <index> <code_dec_or_hex> [--json]";
                if want_json {
                    println!("{{\"ok\":false,\"error\":\"{msg}\"}}");
                } else {
                    eprintln!("{msg}");
                }
                return 2;
            };
            let (Some(idx), Some(code)) = (idx_s.parse::<usize>().ok(), parse_dec_or_hex_u32(code_s)) else {
                let msg = format!("invalid input arguments: index='{idx_s}', code='{code_s}'");
                if want_json {
                    println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(&msg));
                } else {
                    eprintln!("ERROR: {msg}");
                }
                return 2;
            };
            match rustwin_vram::display::set_monitor_input(idx, code) {
                Ok(()) => {
                    if want_json {
                        println!("{{\"ok\":true,\"index\":{idx},\"input_code\":{code}}}");
                    } else {
                        println!("OK: monitor #{idx} input -> 0x{code:02X} ({code})");
                    }
                    0
                }
                Err(e) => {
                    if want_json {
                        println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(&e));
                    } else {
                        eprintln!("ERROR: {e}");
                    }
                    1
                }
            }
        }
        "layout-save" => match rustwin_vram::display::save_window_layout_snapshot() {
            Ok(count) => {
                let path = rustwin_vram::display::window_layout_snapshot_path();
                if want_json {
                    println!(
                        "{{\"ok\":true,\"saved_windows\":{count},\"path\":\"{}\"}}",
                        rustwin_vram::json_escape(&path.display().to_string())
                    );
                } else {
                    println!("OK: saved {count} window(s) -> {}", path.display());
                }
                0
            }
            Err(e) => {
                if want_json {
                    println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(&e));
                } else {
                    eprintln!("ERROR: {e}");
                }
                1
            }
        },
        "layout-restore" => {
            let dry_run = !want_apply;
            match rustwin_vram::display::restore_window_layout_snapshot(dry_run) {
                Ok((restored, skipped)) => {
                    if want_json {
                        println!(
                            "{{\"ok\":true,\"dry_run\":{dry_run},\"restored\":{restored},\"skipped\":{skipped}}}"
                        );
                    } else {
                        let mode = if dry_run { "dry-run" } else { "applied" };
                        println!("OK: window layout restore ({mode}): matched/restored={restored}, skipped={skipped}");
                        if dry_run {
                            println!("  Dry-run only. Pass `--apply` to reposition windows.");
                        }
                    }
                    0
                }
                Err(e) => {
                    if want_json {
                        println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(&e));
                    } else {
                        eprintln!("ERROR: {e}");
                    }
                    1
                }
            }
        }
        other => {
            let msg = format!(
                "Usage: rustwin display [list|brightness <i> <0..100>|input <i> <code|0x..>|layout-save|layout-restore [--apply]] [--json] (unknown: {other})"
            );
            if want_json {
                println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(&msg));
            } else {
                eprintln!("{msg}");
            }
            2
        }
    }
}

fn cmd_locksmith(args: &[String]) -> i32 {
    let want_json = args.iter().any(|a| a == "--json");
    let want_delete = args.iter().any(|a| a == "--delete-posix");
    let want_apply = args.iter().any(|a| a == "--apply");
    let target = args.iter().find(|a| !a.starts_with('-')).map(String::as_str);

    let Some(raw_path) = target else {
        let msg = "Usage: rustwin locksmith <path> [--delete-posix --apply] [--json]";
        if want_json {
            println!("{{\"ok\":false,\"error\":\"{msg}\"}}");
        } else {
            eprintln!("{msg}");
        }
        return 2;
    };

    let path = std::path::Path::new(raw_path);
    let holders = match rustwin_vram::locksmith::find_file_locks(path) {
        Ok(h) => h,
        Err(e) => {
            if want_json {
                println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(&e));
            } else {
                eprintln!("ERROR: {e}");
            }
            return 1;
        }
    };

    let dry_run = !(want_delete && want_apply);
    let (deleted, delete_err) = if want_delete && want_apply {
        match rustwin_vram::locksmith::delete_file_posix(path) {
            Ok(()) => (true, None),
            Err(e) => (false, Some(e)),
        }
    } else {
        (false, None)
    };

    let ok = delete_err.is_none();
    if want_json {
        let err_json = match &delete_err {
            Some(e) => format!("\"{}\"", rustwin_vram::json_escape(e)),
            None => "null".to_string(),
        };
        println!(
            "{{\"ok\":{ok},\"path\":\"{}\",\"holders\":{},\"delete_requested\":{want_delete},\"dry_run\":{dry_run},\"deleted\":{deleted},\"delete_error\":{err_json}}}",
            rustwin_vram::json_escape(raw_path),
            rustwin_vram::locksmith::holders_to_json(&holders),
        );
    } else {
        println!("=== RustWin File Locksmith (Restart Manager, 0 OpenProcess) ===");
        println!("  Target:  {raw_path}");
        println!("  Locks:   {} holder(s)", holders.len());
        for h in &holders {
            if h.service_name.is_empty() {
                println!("    PID {:<6} [{}] {}", h.pid, h.app_type, h.app_name);
            } else {
                println!(
                    "    PID {:<6} [{}] {} (service: {})",
                    h.pid, h.app_type, h.app_name, h.service_name
                );
            }
        }
        if want_delete && want_apply {
            if let Some(e) = &delete_err {
                eprintln!("  ERROR: POSIX unlink failed: {e}");
            } else {
                println!("  OK: POSIX-semantics unlink succeeded.");
            }
        } else if want_delete {
            println!("  [DRY-RUN] POSIX unlink skipped (pass BOTH `--delete-posix` and `--apply` to delete).");
        }
    }
    if ok { 0 } else { 1 }
}

fn cmd_sovereignty(args: &[String]) -> i32 {
    let want_json = args.iter().any(|a| a == "--json");
    let want_dry_run = args.iter().any(|a| a == "--dry-run");
    let mut pos: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "--wu-no-drivers" || a == "--block-kfm" {
            i += 2;
            continue;
        }
        if !a.starts_with('-') {
            pos.push(a.as_str());
        }
        i += 1;
    }
    let sub = pos.first().copied().unwrap_or("status");

    match sub {
        "status" => {
            let st = rustwin_vram::doctor::read_sovereignty_status();
            if want_json {
                println!("{}", st.to_json());
            } else {
                println!("=== RustWin Win7 Sovereignty & Clarity Status ===");
                println!(
                    "  WU Drivers Blocked (HKLM):    {}",
                    if st.wu_drivers_blocked { "ON" } else { "OFF" }
                );
                println!(
                    "  OneDrive KFM Blocked (HKLM):  {}",
                    if st.onedrive_kfm_blocked { "ON" } else { "OFF" }
                );
                println!(
                    "  Always Show Scrollbars (HKCU):{}",
                    if st.always_show_scrollbars { " ON" } else { " OFF" }
                );
                println!(
                    "  Instant Animations (HKCU):    {}",
                    if st.instant_animations { "ON" } else { "OFF" }
                );
                println!(
                    "  Accent Titlebars (HKCU):      {}",
                    if st.accent_titlebars { "ON" } else { "OFF" }
                );
            }
            0
        }
        "hkcu" => {
            let Some(val_s) = pos.get(1).copied() else {
                let msg = "Usage: rustwin sovereignty hkcu <on|off> [--json]";
                if want_json {
                    println!("{{\"ok\":false,\"error\":\"{msg}\"}}");
                } else {
                    eprintln!("{msg}");
                }
                return 2;
            };
            let Some(enable) = parse_on_off_bool(val_s) else {
                let msg = format!("invalid value '{val_s}' (expected: on|off)");
                if want_json {
                    println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(&msg));
                } else {
                    eprintln!("ERROR: {msg}");
                }
                return 2;
            };
            if want_dry_run {
                let planned = vec![
                    format!("DynamicScrollbars={}", if enable { 0 } else { 1 }),
                    format!("MinAnimate={}", if enable { "0" } else { "1" }),
                    format!("ColorPrevalence={}", if enable { 1 } else { 0 }),
                ];
                if want_json {
                    println!(
                        "{{\"ok\":true,\"scope\":\"hkcu\",\"dry_run\":true,\"enabled\":{enable},\"actions\":{}}}",
                        json_string_array(&planned)
                    );
                } else {
                    println!("DRY-RUN: sovereignty hkcu {} -> {}", if enable { "ON" } else { "OFF" }, planned.join(", "));
                }
                return 0;
            }
            match rustwin_vram::doctor::apply_sovereignty_hkcu(enable) {
                Ok(actions) => {
                    if want_json {
                        println!(
                            "{{\"ok\":true,\"scope\":\"hkcu\",\"dry_run\":false,\"enabled\":{enable},\"actions\":{}}}",
                            json_string_array(&actions)
                        );
                    } else {
                        println!(
                            "OK: Win7 Clarity HKCU preset -> {} ({})",
                            if enable { "ON" } else { "OFF" },
                            actions.join(", ")
                        );
                    }
                    0
                }
                Err(e) => {
                    if want_json {
                        println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(&e));
                    } else {
                        eprintln!("ERROR: {e}");
                    }
                    1
                }
            }
        }
        "hklm" => {
            let wu_raw = match extract_flag_value(args, "--wu-no-drivers") {
                Ok(v) => v,
                Err(e) => {
                    if want_json {
                        println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(&e));
                    } else {
                        eprintln!("ERROR: {e}");
                    }
                    return 2;
                }
            };
            let kfm_raw = match extract_flag_value(args, "--block-kfm") {
                Ok(v) => v,
                Err(e) => {
                    if want_json {
                        println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(&e));
                    } else {
                        eprintln!("ERROR: {e}");
                    }
                    return 2;
                }
            };
            if wu_raw.is_none() && kfm_raw.is_none() {
                let msg = "Usage: rustwin sovereignty hklm --wu-no-drivers=<on|off> --block-kfm=<on|off> [--json]";
                if want_json {
                    println!("{{\"ok\":false,\"error\":\"{msg}\"}}");
                } else {
                    eprintln!("{msg}");
                }
                return 2;
            }
            let cur = rustwin_vram::doctor::read_sovereignty_status();
            let wu_no_drivers = match wu_raw {
                Some(v) => match parse_on_off_bool(v) {
                    Some(b) => b,
                    None => {
                        let msg = format!("invalid --wu-no-drivers value '{v}' (expected: on|off)");
                        if want_json {
                            println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(&msg));
                        } else {
                            eprintln!("ERROR: {msg}");
                        }
                        return 2;
                    }
                },
                None => cur.wu_drivers_blocked,
            };
            let block_kfm = match kfm_raw {
                Some(v) => match parse_on_off_bool(v) {
                    Some(b) => b,
                    None => {
                        let msg = format!("invalid --block-kfm value '{v}' (expected: on|off)");
                        if want_json {
                            println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(&msg));
                        } else {
                            eprintln!("ERROR: {msg}");
                        }
                        return 2;
                    }
                },
                None => cur.onedrive_kfm_blocked,
            };

            if want_dry_run {
                let planned = vec![
                    format!("ExcludeWUDriversInQualityUpdate={}", u32::from(wu_no_drivers)),
                    format!("KFMBlockOptIn={}", u32::from(block_kfm)),
                ];
                if want_json {
                    println!(
                        "{{\"ok\":true,\"scope\":\"hklm\",\"dry_run\":true,\"wu_no_drivers\":{wu_no_drivers},\"block_kfm\":{block_kfm},\"actions\":{}}}",
                        json_string_array(&planned)
                    );
                } else {
                    println!("DRY-RUN: sovereignty hklm -> {}", planned.join(", "));
                }
                return 0;
            }

            match rustwin_vram::doctor::apply_sovereignty_hklm(wu_no_drivers, block_kfm) {
                Ok(actions) => {
                    if want_json {
                        println!(
                            "{{\"ok\":true,\"scope\":\"hklm\",\"dry_run\":false,\"wu_no_drivers\":{wu_no_drivers},\"block_kfm\":{block_kfm},\"actions\":{}}}",
                            json_string_array(&actions)
                        );
                    } else {
                        println!("OK: HKLM Sovereignty policies applied ({})", actions.join(", "));
                    }
                    0
                }
                Err(e) => {
                    if want_json {
                        println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(&e));
                    } else {
                        eprintln!("ERROR: {e}");
                    }
                    1
                }
            }
        }
        other => {
            let msg = format!(
                "Usage: rustwin sovereignty [status|hkcu <on|off>|hklm --wu-no-drivers=<on|off> --block-kfm=<on|off>] [--json] (unknown: {other})"
            );
            if want_json {
                println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(&msg));
            } else {
                eprintln!("{msg}");
            }
            2
        }
    }
}

fn cmd_path_audit(args: &[String]) -> i32 {
    let want_json = args.iter().any(|a| a == "--json");
    let want_clean = args.iter().any(|a| a == "--clean");
    let want_apply = args.iter().any(|a| a == "--apply");

    if want_clean {
        let dry_run = !want_apply;
        match rustwin_vram::doctor::clean_user_path(dry_run) {
            Ok((audit, backup)) => {
                if want_json {
                    let bak_json = match &backup {
                        Some(p) => format!("\"{}\"", rustwin_vram::json_escape(p)),
                        None => "null".to_string(),
                    };
                    println!(
                        "{{\"ok\":true,\"dry_run\":{dry_run},\"backup_path\":{bak_json},\"audit\":{}}}",
                        audit.to_json()
                    );
                } else {
                    let mode = if dry_run { "dry-run" } else { "applied" };
                    println!("=== RustWin User PATH Clean ({mode}) ===");
                    println!(
                        "  Resulting Length: raw={} chars, expanded={} chars",
                        audit.raw_len, audit.expanded_len
                    );
                    println!("  Kept Entries:     {}", audit.entries.len());
                    if let Some(bak) = backup {
                        println!("  Backup:           {bak}");
                    }
                    if dry_run {
                        println!("  Dry-run only. Pass `--clean --apply` to write HKCU\\Environment\\Path.");
                    }
                }
                0
            }
            Err(e) => {
                if want_json {
                    println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(&e));
                } else {
                    eprintln!("ERROR: {e}");
                }
                1
            }
        }
    } else {
        let audit = rustwin_vram::doctor::audit_user_path();
        if want_json {
            println!("{}", audit.to_json());
        } else {
            println!("=== RustWin User PATH Audit (HKCU\\Environment\\Path) ===");
            println!(
                "  Length:       raw={} chars, expanded={} chars (warn>2047={}, danger>4095={})",
                audit.raw_len, audit.expanded_len, audit.over_2047_warn, audit.over_4095_danger
            );
            println!("  Entries:      {}", audit.entries.len());
            println!("  Dead dirs:    {}", audit.dead_entries.len());
            for d in &audit.dead_entries {
                println!("    [DEAD] {d}");
            }
            println!("  Duplicates:   {}", audit.duplicate_entries.len());
            for d in &audit.duplicate_entries {
                println!("    [DUP]  {d}");
            }
            if !audit.dead_entries.is_empty() || !audit.duplicate_entries.is_empty() {
                println!("  Tip: Run `rustwin path-audit --clean` (dry-run) or `--clean --apply` to clean with backup.");
            }
        }
        0
    }
}

fn cmd_breakers(args: &[String]) -> i32 {
    let want_json = args.iter().any(|a| a == "--json");
    let snap = rustwin_vram::doctor::read_circuit_breakers();
    let devs = rustwin_vram::doctor::scan_problem_devices();

    if want_json {
        println!(
            "{{\"ok\":true,\"breakers\":{},\"problem_devices\":{}}}",
            snap.to_json(),
            rustwin_vram::doctor::problem_devices_to_json(&devs),
        );
    } else {
        println!("=== RustWin Hardware Circuit Breakers & Problem Devices ===");
        println!(
            "  VRAM:          {:>5.1}% (shared {:.1} MiB) [{}]",
            snap.vram_pct,
            snap.shared_vram_mib,
            if snap.vram_tripped { "TRIPPED" } else { "OK" }
        );
        println!(
            "  Commit:        {:>5.1}% [{}]",
            snap.commit_pct,
            if snap.commit_tripped { "TRIPPED" } else { "OK" }
        );
        println!(
            "  System Drive:  {:>5.2} GB free [{}]",
            snap.system_drive_free_gb,
            if snap.disk_tripped { "TRIPPED" } else { "OK" }
        );
        println!("  Advice:        {}", snap.recommendation);
        println!("  PnP Problems:  {} device(s)", devs.len());
        for d in &devs {
            println!("    [CODE {:>2}] {}", d.problem_code, d.instance_id);
        }
    }
    0
}

fn parse_dec_or_hex_usize(raw: &str) -> Option<usize> {
    let t = raw.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        usize::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<usize>().ok()
    }
}

fn parse_sandbox_run_args(args: &[String], run_idx: usize) -> (bool, Option<String>, Vec<String>) {
    let mut want_json = args[..run_idx].iter().any(|a| a == "--json");
    let mut exe: Option<String> = None;
    let mut child_args: Vec<String> = Vec::new();
    let mut passthrough = false;

    for a in &args[(run_idx + 1)..] {
        if !passthrough && a == "--" {
            passthrough = true;
            continue;
        }
        if !passthrough && a == "--json" {
            want_json = true;
            continue;
        }
        if exe.is_none() {
            exe = Some(a.clone());
        } else {
            child_args.push(a.clone());
        }
    }
    (want_json, exe, child_args)
}

fn cmd_sandbox(args: &[String]) -> i32 {
    if let Some(run_idx) = args.iter().position(|a| a == "run") {
        let (want_json, exe_opt, child_args) = parse_sandbox_run_args(args, run_idx);
        let Some(exe) = exe_opt else {
            let msg = "Usage: rustwin sandbox run <exe> [args...] [--json]";
            if want_json {
                println!("{{\"ok\":false,\"error\":\"{msg}\"}}");
            } else {
                eprintln!("{msg}");
            }
            return 2;
        };

        let spec = rustwin_vram::sandbox::AppContainerSpec {
            profile_name: "RustWin.AgentSandbox".to_string(),
            exe_path: PathBuf::from(&exe),
            args: child_args,
            work_dir: None,
            timeout_ms: 15_000,
            memory_limit_mb: 512,
        };
        let res = rustwin_vram::sandbox::run_in_appcontainer(&spec);
        if want_json {
            let code_json = res
                .exit_code
                .map_or_else(|| "null".to_string(), |c| c.to_string());
            println!(
                "{{\"ok\":{},\"exit_code\":{code_json},\"timed_out\":{},\"enforcement\":\"{}\",\"stdout\":\"{}\",\"stderr\":\"{}\",\"note\":\"{}\"}}",
                res.ok,
                res.timed_out,
                rustwin_vram::json_escape(res.enforcement),
                rustwin_vram::json_escape(&res.stdout),
                rustwin_vram::json_escape(&res.stderr),
                rustwin_vram::json_escape(&res.note),
            );
        } else {
            println!("=== RustWin AppContainer Sandbox Run ===");
            println!("  Enforcement: {}", res.enforcement);
            println!("  Profile:     RustWin.AgentSandbox (0 capabilities, 15s, 512 MiB)");
            println!("  Status:      {} ({})", if res.ok { "OK" } else { "FAILED" }, res.note);
            if let Some(code) = res.exit_code {
                println!("  Exit Code:   {code}");
            }
            if !res.stdout.is_empty() {
                println!("--- stdout ---\n{}", res.stdout.trim_end());
            }
            if !res.stderr.is_empty() {
                eprintln!("--- stderr ---\n{}", res.stderr.trim_end());
            }
        }
        return if res.ok { 0 } else { 1 };
    }

    let want_json = args.iter().any(|a| a == "--json");
    let pos: Vec<&str> = args
        .iter()
        .filter(|a| !a.starts_with('-'))
        .map(String::as_str)
        .collect();
    let sub = pos.first().copied().unwrap_or("status");

    match sub {
        "status" => {
            let wsb = rustwin_vram::sandbox::is_windows_sandbox_available();
            if want_json {
                println!(
                    "{{\"ok\":true,\"windows_sandbox_available\":{wsb},\"appcontainer_ready\":true,\"default_profile\":\"RustWin.AgentSandbox\",\"default_timeout_ms\":15000,\"default_memory_limit_mb\":512}}"
                );
            } else {
                println!("=== RustWin Sandbox Capabilities ===");
                println!("  AppContainer:    READY (0 capabilities, Job Object KILL_ON_JOB_CLOSE + 512 MiB)");
                println!("  Default Profile: RustWin.AgentSandbox (timeout 15000 ms)");
                println!(
                    "  Windows Sandbox: {}",
                    if wsb { "AVAILABLE (wsb.exe / WindowsSandbox.exe found)" } else { "UNAVAILABLE (not installed)" }
                );
            }
            0
        }
        "wsb-xml" => {
            let Some(folder) = pos.get(1).copied() else {
                let msg = "Usage: rustwin sandbox wsb-xml <folder> [--net] [--vgpu] [--json]";
                if want_json {
                    println!("{{\"ok\":false,\"error\":\"{msg}\"}}");
                } else {
                    eprintln!("{msg}");
                }
                return 2;
            };
            let net = args.iter().any(|a| a == "--net");
            let vgpu = args.iter().any(|a| a == "--vgpu");
            match rustwin_vram::sandbox::render_wsb_honeypot_xml(
                std::path::Path::new(folder),
                net,
                vgpu,
            ) {
                Ok(xml) => {
                    if want_json {
                        println!(
                            "{{\"ok\":true,\"folder\":\"{}\",\"networking\":{net},\"vgpu\":{vgpu},\"xml\":\"{}\"}}",
                            rustwin_vram::json_escape(folder),
                            rustwin_vram::json_escape(&xml),
                        );
                    } else {
                        print!("{xml}");
                    }
                    0
                }
                Err(e) => {
                    if want_json {
                        println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(&e));
                    } else {
                        eprintln!("ERROR: {e}");
                    }
                    1
                }
            }
        }
        other => {
            let msg = format!(
                "Usage: rustwin sandbox [status|wsb-xml <folder> [--net] [--vgpu]|run <exe> [args...]] [--json] (unknown: {other})"
            );
            if want_json {
                println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(&msg));
            } else {
                eprintln!("{msg}");
            }
            2
        }
    }
}

fn undo_receipt_to_json(r: &rustwin_vram::undo::UndoReceipt) -> String {
    let opt_str = |o: Option<&str>| match o {
        Some(s) => format!("\"{}\"", rustwin_vram::json_escape(s)),
        None => "null".to_string(),
    };
    format!(
        "{{\"protocol\":\"{}\",\"receipt_id\":\"{}\",\"timestamp_unix\":{},\"lease_id\":{},\"taint_source\":\"{}\",\"op\":\"{}\",\"target_path\":\"{}\",\"existed_before\":{},\"before_sha256\":{},\"after_sha256\":{},\"backup_path\":{},\"prev_chain_hash\":\"{}\",\"entry_hash\":\"{}\"}}",
        rustwin_vram::json_escape(r.protocol),
        rustwin_vram::json_escape(&r.receipt_id),
        r.timestamp_unix,
        r.lease_id,
        rustwin_vram::json_escape(&r.taint_source),
        rustwin_vram::json_escape(&r.op),
        rustwin_vram::json_escape(&r.target_path),
        r.existed_before,
        opt_str(r.before_sha256.as_deref()),
        opt_str(r.after_sha256.as_deref()),
        opt_str(r.backup_path.as_deref()),
        rustwin_vram::json_escape(&r.prev_chain_hash),
        rustwin_vram::json_escape(&r.entry_hash),
    )
}

fn cmd_undo(args: &[String]) -> i32 {
    let want_json = args.iter().any(|a| a == "--json");
    let root = rustwin_vram::paths::local_appdata_root().join("ai-undo");
    let mut pos: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "--limit" {
            i += 2;
            continue;
        }
        if !a.starts_with('-') {
            pos.push(a.as_str());
        }
        i += 1;
    }
    let sub = pos.first().copied().unwrap_or("list");

    match sub {
        "list" => {
            let limit = match extract_flag_value(args, "--limit") {
                Ok(Some(v)) => match v.parse::<usize>() {
                    Ok(n) => n.clamp(1, 500),
                    Err(_) => {
                        let msg = format!("invalid --limit value '{v}'");
                        if want_json {
                            println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(&msg));
                        } else {
                            eprintln!("ERROR: {msg}");
                        }
                        return 2;
                    }
                },
                Ok(None) => 20,
                Err(e) => {
                    if want_json {
                        println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(&e));
                    } else {
                        eprintln!("ERROR: {e}");
                    }
                    return 2;
                }
            };
            let receipts = rustwin_vram::undo::list_recent_receipts(&root, limit);
            if want_json {
                let items: Vec<String> = receipts.iter().map(undo_receipt_to_json).collect();
                println!(
                    "{{\"ok\":true,\"root\":\"{}\",\"count\":{},\"receipts\":[{}]}}",
                    rustwin_vram::json_escape(&root.display().to_string()),
                    receipts.len(),
                    items.join(",")
                );
            } else {
                println!(
                    "=== RustWin AI Undo Journal (ai-receipt/1, {} recent) ===",
                    receipts.len()
                );
                println!("  Root: {}", root.display());
                if receipts.is_empty() {
                    println!("  No undo receipts recorded.");
                } else {
                    for r in &receipts {
                        println!(
                            "  {}  [{}]  lease={}  taint={}  target={}",
                            r.receipt_id, r.op, r.lease_id, r.taint_source, r.target_path
                        );
                    }
                }
            }
            0
        }
        "verify" => match rustwin_vram::undo::verify_journal_chain(&root) {
            Ok(count) => {
                if want_json {
                    println!(
                        "{{\"ok\":true,\"root\":\"{}\",\"verified_entries\":{count}}}",
                        rustwin_vram::json_escape(&root.display().to_string())
                    );
                } else {
                    println!(
                        "OK: ai-receipt/1 SHA-256 hash chain verified ({count} entries) in {}",
                        root.display()
                    );
                }
                0
            }
            Err(e) => {
                if want_json {
                    println!(
                        "{{\"ok\":false,\"root\":\"{}\",\"error\":\"{}\"}}",
                        rustwin_vram::json_escape(&root.display().to_string()),
                        rustwin_vram::json_escape(&e)
                    );
                } else {
                    eprintln!("ERROR: undo journal verification failed: {e}");
                }
                1
            }
        },
        "rollback" => {
            let Some(receipt_id) = pos.get(1).copied() else {
                let msg = "Usage: rustwin undo rollback <receipt_id> [--json]";
                if want_json {
                    println!("{{\"ok\":false,\"error\":\"{msg}\"}}");
                } else {
                    eprintln!("{msg}");
                }
                return 2;
            };
            match rustwin_vram::undo::undo_receipt_by_id(&root, receipt_id) {
                Ok(msg) => {
                    if want_json {
                        println!(
                            "{{\"ok\":true,\"receipt_id\":\"{}\",\"message\":\"{}\"}}",
                            rustwin_vram::json_escape(receipt_id),
                            rustwin_vram::json_escape(&msg)
                        );
                    } else {
                        println!("OK: {msg}");
                    }
                    0
                }
                Err(e) => {
                    if want_json {
                        println!(
                            "{{\"ok\":false,\"receipt_id\":\"{}\",\"error\":\"{}\"}}",
                            rustwin_vram::json_escape(receipt_id),
                            rustwin_vram::json_escape(&e)
                        );
                    } else {
                        eprintln!("ERROR: {e}");
                    }
                    1
                }
            }
        }
        other => {
            let msg = format!(
                "Usage: rustwin undo [list|verify|rollback <receipt_id>] [--json] (unknown: {other})"
            );
            if want_json {
                println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(&msg));
            } else {
                eprintln!("{msg}");
            }
            2
        }
    }
}

fn cmd_radar(args: &[String]) -> i32 {
    let want_json = args.iter().any(|a| a == "--json");
    let mut pos: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "--timeout" || a == "--limit" {
            i += 2;
            continue;
        }
        if !a.starts_with('-') {
            pos.push(a.as_str());
        }
        i += 1;
    }
    let sub = pos.first().copied().unwrap_or("hung");

    match sub {
        "hung" => {
            let timeout_ms = match extract_flag_value(args, "--timeout") {
                Ok(Some(v)) => match v.parse::<u32>() {
                    Ok(ms) => ms.clamp(50, 500),
                    Err(_) => {
                        let msg = format!("invalid --timeout value '{v}' (expected integer ms)");
                        if want_json {
                            println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(&msg));
                        } else {
                            eprintln!("ERROR: {msg}");
                        }
                        return 2;
                    }
                },
                Ok(None) => 250,
                Err(e) => {
                    if want_json {
                        println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(&e));
                    } else {
                        eprintln!("ERROR: {e}");
                    }
                    return 2;
                }
            };
            let hung = rustwin_vram::radar::scan_hung_windows(timeout_ms);
            if want_json {
                println!(
                    "{{\"ok\":true,\"timeout_ms\":{timeout_ms},\"count\":{},\"hung_windows\":{}}}",
                    hung.len(),
                    rustwin_vram::radar::hung_windows_to_json(&hung)
                );
            } else {
                println!(
                    "=== RustWin Hung Window Radar (timeout {timeout_ms} ms, {} hung) ===",
                    hung.len()
                );
                if hung.is_empty() {
                    println!("  No unresponsive top-level windows detected.");
                } else {
                    for w in &hung {
                        let crit = if w.is_critical_system { " [CRITICAL]" } else { "" };
                        println!(
                            "  HWND 0x{:X}  PID {:<6}  {}{} — \"{}\"",
                            w.hwnd, w.pid, w.process_name, crit, w.title
                        );
                    }
                }
            }
            0
        }
        "top" => {
            let limit = match extract_flag_value(args, "--limit") {
                Ok(Some(v)) => match v.parse::<usize>() {
                    Ok(n) => n.clamp(1, 200),
                    Err(_) => {
                        let msg = format!("invalid --limit value '{v}' (expected positive integer)");
                        if want_json {
                            println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(&msg));
                        } else {
                            eprintln!("ERROR: {msg}");
                        }
                        return 2;
                    }
                },
                Ok(None) => 15,
                Err(e) => {
                    if want_json {
                        println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(&e));
                    } else {
                        eprintln!("ERROR: {e}");
                    }
                    return 2;
                }
            };
            match rustwin_vram::radar::snapshot_processes_nt() {
                Ok(mut procs) => {
                    let total = procs.len();
                    procs.sort_by(|a, b| b.working_set_mib.total_cmp(&a.working_set_mib));
                    procs.truncate(limit);
                    if want_json {
                        let items: Vec<String> = procs
                            .iter()
                            .map(rustwin_vram::radar::ProcTelemetry::to_json)
                            .collect();
                        println!(
                            "{{\"ok\":true,\"total_processes\":{total},\"limit\":{limit},\"processes\":[{}]}}",
                            items.join(",")
                        );
                    } else {
                        println!(
                            "=== RustWin NT Process Radar (top {} of {} by Working Set) ===",
                            procs.len(),
                            total
                        );
                        println!(
                            "  {:>6}  {:>9}  {:>9}  {:>7}  {:>4}  Process",
                            "PID", "WS MiB", "Priv MiB", "Handles", "Thr"
                        );
                        for p in &procs {
                            println!(
                                "  {:>6}  {:>9.1}  {:>9.1}  {:>7}  {:>4}  {}",
                                p.pid,
                                p.working_set_mib,
                                p.private_mib,
                                p.handle_count,
                                p.thread_count,
                                p.name
                            );
                        }
                    }
                    0
                }
                Err(e) => {
                    if want_json {
                        println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(&e));
                    } else {
                        eprintln!("ERROR: {e}");
                    }
                    1
                }
            }
        }
        "close" => {
            let Some(hwnd_s) = pos.get(1).copied() else {
                let msg = "Usage: rustwin radar close <hwnd> [--json]";
                if want_json {
                    println!("{{\"ok\":false,\"error\":\"{msg}\"}}");
                } else {
                    eprintln!("{msg}");
                }
                return 2;
            };
            let Some(hwnd) = parse_dec_or_hex_usize(hwnd_s) else {
                let msg = format!("invalid HWND '{hwnd_s}' (expected decimal or 0x hex)");
                if want_json {
                    println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(&msg));
                } else {
                    eprintln!("ERROR: {msg}");
                }
                return 2;
            };
            let posted = rustwin_vram::radar::request_graceful_close(hwnd);
            if posted {
                if want_json {
                    println!("{{\"ok\":true,\"hwnd\":{hwnd},\"posted\":true}}");
                } else {
                    println!("OK: posted WM_CLOSE to HWND 0x{hwnd:X} ({hwnd})");
                }
                0
            } else {
                let msg = "PostMessageW(WM_CLOSE) failed or invalid HWND";
                if want_json {
                    println!("{{\"ok\":false,\"hwnd\":{hwnd},\"posted\":false,\"error\":\"{msg}\"}}");
                } else {
                    eprintln!("ERROR: {msg} (HWND 0x{hwnd:X})");
                }
                1
            }
        }
        other => {
            let msg = format!(
                "Usage: rustwin radar [hung [--timeout <ms>]|top [--limit <n>]|close <hwnd>] [--json] (unknown: {other})"
            );
            if want_json {
                println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(&msg));
            } else {
                eprintln!("{msg}");
            }
            2
        }
    }
}

fn cmd_mcp_setup(rest: &[String]) -> i32 {
    let want_json = rest.iter().any(|a| a == "--json");
    let want_apply = rest.iter().any(|a| a == "--apply");
    let want_uninstall = rest.iter().any(|a| a == "--uninstall");
    let want_print_rules = rest.iter().any(|a| a == "--print-rules");
    let want_dry_run = rest.iter().any(|a| a == "--dry-run");
    let registered_only = rest.iter().any(|a| a == "--registered-only");

    let exe_override = match extract_flag_value(rest, "--exe") {
        Ok(v) => v.map(PathBuf::from),
        Err(e) => {
            if want_json {
                println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(&e));
            } else {
                eprintln!("ERROR: {e}");
            }
            return 2;
        }
    };

    // Collect positional subcommand (skipping flag values for --exe)
    let mut pos: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < rest.len() {
        let a = &rest[i];
        if a == "--exe" {
            i += 2;
            continue;
        }
        if !a.starts_with('-') {
            pos.push(a.as_str());
        } else if !matches!(
            a.as_str(),
            "--json" | "--apply" | "--uninstall" | "--print-rules" | "--dry-run" | "--registered-only"
        ) && !a.starts_with("--exe=")
        {
            let msg = format!(
                "Usage: rustwin mcp-setup [status|--apply|--uninstall|--print-rules] [--exe <path>] [--json] (unknown flag: {a})"
            );
            if want_json {
                println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(&msg));
            } else {
                eprintln!("{msg}");
            }
            return 2;
        }
        i += 1;
    }

    if want_print_rules {
        let rules = rustwin_vram::mcp_setup::standard_agent_rules_snippet();
        if want_json {
            println!("{{\"ok\":true,\"rules\":\"{}\"}}", rustwin_vram::json_escape(rules));
        } else {
            print!("{rules}");
        }
        return 0;
    }

    if want_uninstall {
        return match rustwin_vram::mcp_setup::unregister_rustwin_mcp(want_dry_run) {
            Ok(actions) => {
                if want_json {
                    let items: Vec<String> = actions
                        .iter()
                        .map(|s| format!("\"{}\"", rustwin_vram::json_escape(s)))
                        .collect();
                    println!(
                        "{{\"ok\":true,\"action\":\"uninstall\",\"dry_run\":{want_dry_run},\"actions\":[{}]}}",
                        items.join(",")
                    );
                } else if actions.is_empty() {
                    println!("No registered 'rustwin' MCP entries found.");
                } else {
                    for a in &actions {
                        println!("  {a}");
                    }
                }
                0
            }
            Err(e) => {
                if want_json {
                    println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(&e));
                } else {
                    eprintln!("ERROR: {e}");
                }
                1
            }
        };
    }

    if want_apply {
        let mcp_exe = exe_override.unwrap_or_else(|| rustwin_vram::paths::sibling_exe("rustwin-mcp.exe"));
        let register = if registered_only {
            rustwin_vram::mcp_setup::update_registered_rustwin_mcp
        } else {
            rustwin_vram::mcp_setup::register_rustwin_mcp
        };
        return match register(&mcp_exe, want_dry_run) {
            Ok(actions) => {
                if want_json {
                    let items: Vec<String> = actions
                        .iter()
                        .map(|s| format!("\"{}\"", rustwin_vram::json_escape(s)))
                        .collect();
                    println!(
                        "{{\"ok\":true,\"action\":\"apply\",\"dry_run\":{want_dry_run},\"mcp_exe\":\"{}\",\"actions\":[{}]}}",
                        rustwin_vram::json_escape(&mcp_exe.to_string_lossy()),
                        items.join(",")
                    );
                } else if actions.is_empty() {
                    println!("All detected AI clients are already registered (or none detected).");
                } else {
                    for a in &actions {
                        println!("  {a}");
                    }
                }
                0
            }
            Err(e) => {
                if want_json {
                    println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(&e));
                } else {
                    eprintln!("ERROR: {e}");
                }
                1
            }
        };
    }

    if let Some(&sub) = pos.first()
        && sub != "status"
    {
        let msg = format!(
            "Usage: rustwin mcp-setup [status|--apply|--uninstall|--print-rules] [--exe <path>] [--json] (unknown: {sub})"
        );
        if want_json {
            println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(&msg));
        } else {
            eprintln!("{msg}");
        }
        return 2;
    }

    let mcp_exe = exe_override.unwrap_or_else(|| rustwin_vram::paths::sibling_exe("rustwin-mcp.exe"));
    let clients = rustwin_vram::mcp_setup::detect_ai_clients();
    if want_json {
        let items: Vec<String> = clients
            .iter()
            .map(rustwin_vram::mcp_setup::DetectedClient::to_json)
            .collect();
        println!(
            "{{\"ok\":true,\"mcp_exe\":\"{}\",\"mcp_exe_exists\":{},\"clients\":[{}]}}",
            rustwin_vram::json_escape(&mcp_exe.to_string_lossy()),
            mcp_exe.is_file(),
            items.join(",")
        );
    } else {
        println!("=== RustWin MCP Ecosystem Setup ===");
        println!(
            "  MCP Binary: {} ({})",
            mcp_exe.display(),
            if mcp_exe.is_file() { "FOUND" } else { "MISSING" }
        );
        for c in &clients {
            let state = if !c.detected {
                "not installed"
            } else if c.already_registered {
                "REGISTERED"
            } else {
                "detected (not registered)"
            };
            println!(
                "  {:<15} {:<26} {}",
                c.display_name,
                state,
                c.config_path.display()
            );
        }
        println!("\nRun `rustwin mcp-setup --apply` to register, `--uninstall` to remove, or `--print-rules` for AGENTS.md.");
    }
    0
}

fn cmd_unattend(args: &[String]) -> i32 {
    use rustwin_vram::unattend::{
        UnattendOptions, UnattendPreset, generate_autounattend_xml, write_autounattend_xml,
    };

    let mut preset = UnattendPreset::Workstation;
    let mut username = "User".to_string();
    let mut locale = "en-US".to_string();
    let mut computer_name: Option<String> = None;
    let mut timezone_override: Option<String> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut want_json = false;

    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "--json" => want_json = true,
            "--preset" => {
                let Some(val) = args.get(i + 1) else {
                    let msg = "Missing value for --preset (expected workstation|gaming|minimal)";
                    if want_json {
                        println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(msg));
                    } else {
                        eprintln!("{msg}");
                    }
                    return 2;
                };
                let Some(p) = UnattendPreset::parse(val) else {
                    let msg = format!("Unknown --preset '{val}' (expected workstation|gaming|minimal)");
                    if want_json {
                        println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(&msg));
                    } else {
                        eprintln!("{msg}");
                    }
                    return 2;
                };
                preset = p;
                i += 1;
            }
            "--user" => {
                let Some(val) = args.get(i + 1) else {
                    let msg = "Missing value for --user";
                    if want_json {
                        println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(msg));
                    } else {
                        eprintln!("{msg}");
                    }
                    return 2;
                };
                username = val.clone();
                i += 1;
            }
            "--locale" => {
                let Some(val) = args.get(i + 1) else {
                    let msg = "Missing value for --locale (e.g. en-US or ru-RU)";
                    if want_json {
                        println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(msg));
                    } else {
                        eprintln!("{msg}");
                    }
                    return 2;
                };
                locale = val.clone();
                i += 1;
            }
            "--computer" => {
                let Some(val) = args.get(i + 1) else {
                    let msg = "Missing value for --computer";
                    if want_json {
                        println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(msg));
                    } else {
                        eprintln!("{msg}");
                    }
                    return 2;
                };
                computer_name = Some(val.clone());
                i += 1;
            }
            "--timezone" => {
                let Some(val) = args.get(i + 1) else {
                    let msg = "Missing value for --timezone";
                    if want_json {
                        println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(msg));
                    } else {
                        eprintln!("{msg}");
                    }
                    return 2;
                };
                timezone_override = Some(val.clone());
                i += 1;
            }
            "--out" => {
                let Some(val) = args.get(i + 1) else {
                    let msg = "Missing value for --out <path>";
                    if want_json {
                        println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(msg));
                    } else {
                        eprintln!("{msg}");
                    }
                    return 2;
                };
                out_path = Some(PathBuf::from(val));
                i += 1;
            }
            other => {
                let msg = format!(
                    "Usage: rustwin unattend [--preset workstation|gaming|minimal] [--user <name>] [--locale <en-US|ru-RU>] [--out <path>] [--json] (unknown: {other})"
                );
                if want_json {
                    println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(&msg));
                } else {
                    eprintln!("{msg}");
                }
                return 2;
            }
        }
        i += 1;
    }

    let mut opts = UnattendOptions::for_preset(preset, username, locale);
    opts.computer_name = computer_name;
    if let Some(tz) = timezone_override {
        opts.timezone = tz;
    }

    if let Some(path) = out_path {
        match write_autounattend_xml(&path, &opts) {
            Ok(bytes) => {
                if want_json {
                    println!(
                        "{{\"ok\":true,\"preset\":\"{}\",\"username\":\"{}\",\"locale\":\"{}\",\"path\":\"{}\",\"bytes\":{bytes}}}",
                        opts.preset.as_str(),
                        rustwin_vram::json_escape(&opts.username),
                        rustwin_vram::json_escape(&opts.locale),
                        rustwin_vram::json_escape(&path.to_string_lossy())
                    );
                } else {
                    println!(
                        "Wrote clean autounattend.xml ({bytes} bytes, preset={}) -> {}",
                        opts.preset.as_str(),
                        path.display()
                    );
                }
                0
            }
            Err(e) => {
                if want_json {
                    println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(&e));
                } else {
                    eprintln!("ERROR: {e}");
                }
                1
            }
        }
    } else {
        match generate_autounattend_xml(&opts) {
            Ok(xml) => {
                if want_json {
                    println!(
                        "{{\"ok\":true,\"preset\":\"{}\",\"username\":\"{}\",\"locale\":\"{}\",\"xml\":\"{}\"}}",
                        opts.preset.as_str(),
                        rustwin_vram::json_escape(&opts.username),
                        rustwin_vram::json_escape(&opts.locale),
                        rustwin_vram::json_escape(&xml)
                    );
                } else {
                    print!("{xml}");
                }
                0
            }
            Err(e) => {
                if want_json {
                    println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(&e));
                } else {
                    eprintln!("ERROR: {e}");
                }
                1
            }
        }
    }
}

/// Splits `<action> [--apply]`; any other argument is a usage error.
fn parse_action_apply<'a>(args: &'a [String], default: &'a str) -> Option<(&'a str, bool)> {
    let apply = args.iter().any(|a| a == "--apply");
    let mut rest = args.iter().filter(|a| *a != "--apply");
    let action = rest.next().map_or(default, String::as_str);
    rest.next().is_none().then_some((action, apply))
}

fn print_app_report(verb: &str, result: Result<rustwin_vram::replace_windows::AppReport, String>) -> i32 {
    match result {
        Ok(rep) => {
            for name in &rep.done {
                println!("{verb}: {name}");
            }
            for name in &rep.failed {
                println!("FAILED: {name}");
            }
            println!("{} {verb}, {} failed", rep.done.len(), rep.failed.len());
            i32::from(!rep.failed.is_empty())
        }
        Err(e) => {
            eprintln!("rustwin inbox-apps: {e}");
            1
        }
    }
}

fn cmd_inbox_apps(args: &[String]) -> i32 {
    use rustwin_vram::replace_windows as rw;
    match parse_action_apply(args, "list") {
        Some(("list", _)) | Some(("remove", false)) => match rw::installed_inbox_apps() {
            Ok(apps) => {
                for a in &apps {
                    println!("{}", a.name);
                }
                println!(
                    "{} removable Microsoft apps installed. `rustwin inbox-apps remove --apply` removes them for this user.",
                    apps.len()
                );
                0
            }
            Err(e) => {
                eprintln!("rustwin inbox-apps: {e}");
                1
            }
        },
        Some(("remove", true)) => print_app_report("removed", rw::remove_inbox_apps()),
        Some(("restore", true)) => print_app_report("restored", rw::restore_inbox_apps()),
        Some(("restore", false)) => {
            println!("Add --apply to reinstall the apps RustWin removed.");
            0
        }
        _ => {
            eprintln!("Usage: rustwin inbox-apps [list|remove|restore] [--apply]");
            2
        }
    }
}

fn refuse_elevated_file_manager(apply: bool) -> bool {
    let refused = apply && !rustwin_vram::paths::is_confirmed_unprivileged();
    if refused {
        eprintln!("ERROR: run this from a normal (non-Administrator) terminal: it starts programs from your profile.");
    }
    refused
}

fn cmd_filemanager(args: &[String]) -> i32 {
    use rustwin_vram::replace_windows as rw;
    match parse_action_apply(args, "status") {
        Some((action, apply)) if action != "status" && refuse_elevated_file_manager(apply) => 1,
        Some(("status", _)) => {
            println!(
                "installed: {}, default for folders: {}",
                rw::file_manager_exe().is_some(),
                rw::file_manager_is_default()
            );
            0
        }
        Some(("install", false)) => {
            println!(
                "Would download RustyFiles {} from {} (SHA-256 pinned) and install it for this user. Add --apply.",
                rw::FILE_MANAGER_VERSION,
                rw::FILE_MANAGER_URL
            );
            0
        }
        Some(("install", true)) => match rw::install_file_manager() {
            Ok(true) => {
                println!("RustyFiles is now the default file manager.");
                0
            }
            Ok(false) => {
                println!("RustyFiles is installed but another handler still opens folders; switch it on in RustyFiles Home.");
                3
            }
            Err(e) => {
                eprintln!("rustwin filemanager: {e}");
                1
            }
        },
        Some(("restore", true)) => match rw::restore_file_manager() {
            Ok(removed) => {
                println!(
                    "{}",
                    if removed {
                        "RustyFiles removed; Explorer opens folders again."
                    } else {
                        "RustWin did not install a file manager; nothing changed."
                    }
                );
                0
            }
            Err(e) => {
                eprintln!("rustwin filemanager: {e}");
                1
            }
        },
        Some(("restore", false)) => {
            println!("Add --apply to uninstall the file manager RustWin installed.");
            0
        }
        _ => {
            eprintln!("Usage: rustwin filemanager [status|install|restore] [--apply]");
            2
        }
    }
}

fn cmd_debloat(args: &[String]) -> i32 {
    use rustwin_vram::unattend::{
        DebloatItem, DebloatPreset, apply_debloat_preset, audit_debloat_preset,
        rollback_debloat_hkcu,
    };

    let mut action = "audit";
    let mut preset = DebloatPreset::Minimal;
    let mut live_apply = false;
    let mut want_json = false;

    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "audit" | "apply" | "rollback" => action = a,
            "--apply" => live_apply = true,
            "--dry-run" => live_apply = false,
            "--json" => want_json = true,
            "--preset" => {
                let Some(val) = args.get(i + 1) else {
                    let msg = "Missing value for --preset (expected minimal|gaming|privacy)";
                    if want_json {
                        println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(msg));
                    } else {
                        eprintln!("{msg}");
                    }
                    return 2;
                };
                let Some(p) = DebloatPreset::parse(val) else {
                    let msg = format!("Unknown --preset '{val}' (expected minimal|gaming|privacy)");
                    if want_json {
                        println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(&msg));
                    } else {
                        eprintln!("{msg}");
                    }
                    return 2;
                };
                preset = p;
                i += 1;
            }
            other => {
                let msg = format!(
                    "Usage: rustwin debloat [audit|apply|rollback] [--preset minimal|gaming|privacy] [--apply] [--json] (unknown: {other})"
                );
                if want_json {
                    println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(&msg));
                } else {
                    eprintln!("{msg}");
                }
                return 2;
            }
        }
        i += 1;
    }

    let dry_run = !live_apply;
    match action {
        "audit" => {
            let items = audit_debloat_preset(preset);
            let applied_cnt = items.iter().filter(|it| it.applied).count();
            if want_json {
                let json_items: Vec<String> = items.iter().map(DebloatItem::to_json).collect();
                println!(
                    "{{\"ok\":true,\"action\":\"audit\",\"preset\":\"{}\",\"applied\":{applied_cnt},\"total\":{},\"items\":[{}]}}",
                    preset.as_str(),
                    items.len(),
                    json_items.join(",")
                );
            } else {
                println!(
                    "=== RustWin Reversible Debloat Audit (preset: {}, {applied_cnt}/{} applied) ===",
                    preset.as_str(),
                    items.len()
                );
                for it in &items {
                    let state = if it.applied { "APPLIED" } else { "PENDING" };
                    println!(
                        "  [{state:<7}] [{:<4}] {:<28} -> {} = {}",
                        it.scope, it.id, it.target, it.desired_value
                    );
                }
                println!(
                    "\nRun `rustwin debloat apply --preset {}` (dry-run) or add `--apply` to commit.",
                    preset.as_str()
                );
            }
            0
        }
        "apply" => match apply_debloat_preset(preset, dry_run) {
            Ok(actions) => {
                if want_json {
                    let arr: Vec<String> = actions
                        .iter()
                        .map(|s| format!("\"{}\"", rustwin_vram::json_escape(s)))
                        .collect();
                    println!(
                        "{{\"ok\":true,\"action\":\"apply\",\"preset\":\"{}\",\"dry_run\":{dry_run},\"actions\":[{}]}}",
                        preset.as_str(),
                        arr.join(",")
                    );
                } else {
                    println!(
                        "=== RustWin Debloat Apply (preset: {}, {}) ===",
                        preset.as_str(),
                        if dry_run { "DRY-RUN" } else { "LIVE" }
                    );
                    for a in &actions {
                        println!("  {a}");
                    }
                    if dry_run {
                        println!("\nPass `--apply` to commit these reversible policies.");
                    }
                }
                0
            }
            Err(e) => {
                if want_json {
                    println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(&e));
                } else {
                    eprintln!("ERROR: {e}");
                }
                1
            }
        },
        "rollback" => match rollback_debloat_hkcu(dry_run) {
            Ok(actions) => {
                if want_json {
                    let arr: Vec<String> = actions
                        .iter()
                        .map(|s| format!("\"{}\"", rustwin_vram::json_escape(s)))
                        .collect();
                    println!(
                        "{{\"ok\":true,\"action\":\"rollback\",\"dry_run\":{dry_run},\"actions\":[{}]}}",
                        arr.join(",")
                    );
                } else {
                    println!(
                        "=== RustWin Debloat HKCU Rollback ({}) ===",
                        if dry_run { "DRY-RUN" } else { "LIVE" }
                    );
                    for a in &actions {
                        println!("  {a}");
                    }
                    if dry_run {
                        println!("\nPass `--apply` to execute HKCU rollback.");
                    }
                }
                0
            }
            Err(e) => {
                if want_json {
                    println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(&e));
                } else {
                    eprintln!("ERROR: {e}");
                }
                1
            }
        },
        _ => 2,
    }
}

fn json_opt_u32(v: Option<u32>) -> String {
    v.map_or_else(|| "null".to_string(), |n| n.to_string())
}

fn json_opt_i64(v: Option<i64>) -> String {
    v.map_or_else(|| "null".to_string(), |n| n.to_string())
}

fn json_opt_bool(v: Option<bool>) -> &'static str {
    match v {
        Some(true) => "true",
        Some(false) => "false",
        None => "null",
    }
}

fn json_opt_str(v: Option<&str>) -> String {
    match v {
        Some(s) => format!("\"{}\"", rustwin_vram::json_escape(s)),
        None => "null".to_string(),
    }
}

fn format_smart_health_json(
    vols: &[rustwin_vram::storage_smart::VolumeStorageHealth],
    trim: &rustwin_vram::storage_smart::TrimPolicyStatus,
) -> String {
    let vol_items: Vec<String> = vols
        .iter()
        .map(|v| {
            let smart_json = match v.smart {
                Some(s) => format!(
                    "{{\"critical_warning\":{},\"temp_celsius\":{},\"available_spare_pct\":{},\"available_spare_threshold_pct\":{},\"percentage_used\":{},\"power_on_hours\":{},\"unsafe_shutdowns\":{},\"media_errors\":{},\"error_log_entries\":{}}}",
                    s.critical_warning,
                    s.temp_celsius,
                    s.available_spare_pct,
                    s.available_spare_threshold_pct,
                    s.percentage_used,
                    s.power_on_hours,
                    s.unsafe_shutdowns,
                    s.media_errors,
                    s.error_log_entries
                ),
                None => "null".to_string(),
            };
            format!(
                "{{\"letter\":\"{}\",\"physical_drive\":{},\"partition_number\":{},\"is_ssd\":{},\"trim_supported\":{},\"volume_dirty\":{},\"model\":\"{}\",\"bus_type\":\"{}\",\"smart\":{smart_json}}}",
                rustwin_vram::json_escape(&v.letter),
                json_opt_u32(v.physical_drive),
                json_opt_u32(v.partition_number),
                json_opt_bool(v.is_ssd),
                json_opt_bool(v.trim_supported),
                json_opt_bool(v.volume_dirty),
                rustwin_vram::json_escape(&v.model),
                rustwin_vram::json_escape(&v.bus_type),
            )
        })
        .collect();
    format!(
        "{{\"ok\":true,\"trim_effectively_enabled\":{},\"ntfs_disable_delete_notify\":{},\"volumes\":[{}]}}",
        trim.trim_effectively_enabled,
        json_opt_u32(trim.ntfs_disable_delete_notify),
        vol_items.join(",")
    )
}

fn cmd_smart(args: &[String]) -> i32 {
    let mut want_json = false;
    for a in args {
        match a.as_str() {
            "--json" => want_json = true,
            other => {
                let msg = format!("Usage: rustwin smart [--json] (unknown: {other})");
                if want_json {
                    println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(&msg));
                } else {
                    eprintln!("{msg}");
                }
                return 2;
            }
        }
    }

    let (vols, trim) = rustwin_vram::storage_smart::query_all_fixed_volumes_health();
    if want_json {
        println!("{}", format_smart_health_json(&vols, &trim));
    } else {
        print!(
            "{}",
            rustwin_vram::storage_smart::format_health_report_text(&vols, &trim)
        );
    }
    0
}

fn format_ports_json(entries: &[rustwin_vram::privacy_ports::PortOwnerEntry]) -> String {
    let items: Vec<String> = entries
        .iter()
        .map(|e| {
            format!(
                "{{\"proto\":\"{}\",\"ip_version\":{},\"local_addr\":\"{}\",\"local_port\":{},\"state\":\"{}\",\"pid\":{},\"process_name\":\"{}\",\"protected\":{}}}",
                rustwin_vram::json_escape(e.proto),
                e.ip_version,
                rustwin_vram::json_escape(&e.local_addr),
                e.local_port,
                rustwin_vram::json_escape(e.state),
                e.pid,
                rustwin_vram::json_escape(&e.process_name),
                e.protected
            )
        })
        .collect();
    format!("[{}]", items.join(","))
}

fn cmd_port(args: &[String]) -> i32 {
    let want_json = args.iter().any(|a| a == "--json");
    let mut want_kill = false;
    let mut filter_port: Option<u16> = None;
    let mut target_pid: Option<u32> = None;

    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--json" {
            i += 1;
            continue;
        }
        if a == "--kill" {
            want_kill = true;
            i += 1;
            continue;
        }
        if let Some(val) = a.strip_prefix("--pid=") {
            match val.parse::<u32>() {
                Ok(p) => target_pid = Some(p),
                Err(_) => {
                    let msg = format!("invalid --pid value '{val}' (expected integer PID)");
                    if want_json {
                        println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(&msg));
                    } else {
                        eprintln!("ERROR: {msg}");
                    }
                    return 2;
                }
            }
            i += 1;
            continue;
        }
        if a == "--pid" {
            let Some(val) = args.get(i + 1) else {
                let msg = "missing value for --pid <pid>";
                if want_json {
                    println!("{{\"ok\":false,\"error\":\"{msg}\"}}");
                } else {
                    eprintln!("ERROR: {msg}");
                }
                return 2;
            };
            match val.parse::<u32>() {
                Ok(p) => target_pid = Some(p),
                Err(_) => {
                    let msg = format!("invalid --pid value '{val}' (expected integer PID)");
                    if want_json {
                        println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(&msg));
                    } else {
                        eprintln!("ERROR: {msg}");
                    }
                    return 2;
                }
            }
            i += 2;
            continue;
        }
        if a.starts_with('-') {
            let msg = format!(
                "Usage: rustwin port [num] [--kill] [--pid <pid>] [--json] (unknown flag: {a})"
            );
            if want_json {
                println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(&msg));
            } else {
                eprintln!("{msg}");
            }
            return 2;
        }
        if filter_port.is_none() {
            match a.parse::<u16>() {
                Ok(p) => filter_port = Some(p),
                Err(_) => {
                    let msg = format!("invalid port number '{a}' (expected 0..=65535)");
                    if want_json {
                        println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(&msg));
                    } else {
                        eprintln!("ERROR: {msg}");
                    }
                    return 2;
                }
            }
        } else {
            let msg = format!(
                "Usage: rustwin port [num] [--kill] [--pid <pid>] [--json] (unexpected argument: {a})"
            );
            if want_json {
                println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(&msg));
            } else {
                eprintln!("{msg}");
            }
            return 2;
        }
        i += 1;
    }

    if want_kill {
        if let Some(pid) = target_pid {
            return match rustwin_vram::privacy_ports::kill_port_owner_pid(pid, filter_port) {
                Ok(msg) => {
                    if want_json {
                        println!(
                            "{{\"ok\":true,\"pid\":{pid},\"port\":{},\"message\":\"{}\"}}",
                            json_opt_u32(filter_port.map(u32::from)),
                            rustwin_vram::json_escape(&msg)
                        );
                    } else {
                        println!("OK: {msg}");
                    }
                    0
                }
                Err(e) => {
                    if want_json {
                        println!(
                            "{{\"ok\":false,\"pid\":{pid},\"port\":{},\"error\":\"{}\"}}",
                            json_opt_u32(filter_port.map(u32::from)),
                            rustwin_vram::json_escape(&e)
                        );
                    } else {
                        eprintln!("ERROR: {e}");
                    }
                    1
                }
            };
        }

        let Some(port) = filter_port else {
            let msg = "refusing --kill without <port> or --pid <pid> (Usage: rustwin port [num] --kill [--pid <pid>])";
            if want_json {
                println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(msg));
            } else {
                eprintln!("ERROR: {msg}");
            }
            return 2;
        };

        let owners = rustwin_vram::privacy_ports::list_listening_ports(Some(port));
        if owners.is_empty() {
            let msg = format!("no listening process found on port {port}");
            if want_json {
                println!("{{\"ok\":false,\"port\":{port},\"error\":\"{}\"}}", rustwin_vram::json_escape(&msg));
            } else {
                eprintln!("ERROR: {msg}");
            }
            return 1;
        }

        let mut killable_pids: Vec<u32> = Vec::new();
        let mut protected_desc: Vec<String> = Vec::new();
        for entry in &owners {
            if entry.protected {
                let desc = format!("{} (PID {})", entry.process_name, entry.pid);
                if !protected_desc.contains(&desc) {
                    protected_desc.push(desc);
                }
            } else if !killable_pids.contains(&entry.pid) {
                killable_pids.push(entry.pid);
            }
        }

        if killable_pids.is_empty() {
            let msg = format!(
                "refusing to terminate protected process(es) owning port {port}: {}",
                protected_desc.join(", ")
            );
            if want_json {
                println!("{{\"ok\":false,\"port\":{port},\"error\":\"{}\"}}", rustwin_vram::json_escape(&msg));
            } else {
                eprintln!("ERROR: {msg}");
            }
            return 1;
        }

        let mut any_err = false;
        let mut results_json: Vec<String> = Vec::new();
        for pid in killable_pids {
            match rustwin_vram::privacy_ports::kill_port_owner_pid(pid, Some(port)) {
                Ok(msg) => {
                    if want_json {
                        results_json.push(format!(
                            "{{\"ok\":true,\"pid\":{pid},\"message\":\"{}\"}}",
                            rustwin_vram::json_escape(&msg)
                        ));
                    } else {
                        println!("OK: {msg}");
                    }
                }
                Err(e) => {
                    any_err = true;
                    if want_json {
                        results_json.push(format!(
                            "{{\"ok\":false,\"pid\":{pid},\"error\":\"{}\"}}",
                            rustwin_vram::json_escape(&e)
                        ));
                    } else {
                        eprintln!("ERROR: {e}");
                    }
                }
            }
        }
        if want_json {
            println!(
                "{{\"ok\":{},\"port\":{port},\"skipped_protected\":{},\"results\":[{}]}}",
                !any_err,
                json_string_array(&protected_desc),
                results_json.join(",")
            );
        } else if !protected_desc.is_empty() {
            println!("NOTE: skipped protected owner(s) on port {port}: {}", protected_desc.join(", "));
        }
        return i32::from(any_err);
    }

    let mut entries = rustwin_vram::privacy_ports::list_listening_ports(filter_port);
    if let Some(pid) = target_pid {
        entries.retain(|e| e.pid == pid);
    }

    if want_json {
        println!("{}", format_ports_json(&entries));
    } else if entries.is_empty() {
        match (filter_port, target_pid) {
            (Some(p), Some(pid)) => println!("No listening endpoints found on port {p} for PID {pid}."),
            (Some(p), None) => println!("No listening endpoints found on port {p}."),
            (None, Some(pid)) => println!("No listening endpoints found for PID {pid}."),
            (None, None) => println!("No listening endpoints found."),
        }
    } else {
        println!(
            "{:<5}  {:<4}  {:<30} {:<7} {:<26} PROTECTED",
            "PROTO", "VER", "LOCAL", "PID", "PROCESS"
        );
        for e in &entries {
            let local = format!("{}:{}", e.local_addr, e.local_port);
            let ver = if e.ip_version == 6 { "IPv6" } else { "IPv4" };
            let prot = if e.protected { "yes" } else { "no" };
            println!(
                "{:<5}  {:<4}  {:<30} {:<7} {:<26} {}",
                e.proto, ver, local, e.pid, e.process_name, prot
            );
        }
    }
    0
}

fn format_privacy_snapshot_json(snap: &rustwin_vram::privacy_ports::PrivacySnapshot) -> String {
    let entries_json: Vec<String> = snap
        .entries
        .iter()
        .map(|e| {
            format!(
                "{{\"device\":\"{}\",\"app_key\":\"{}\",\"display_name\":\"{}\",\"full_path_or_id\":\"{}\",\"non_packaged\":{},\"allowed\":{},\"active_now\":{},\"stale_active_hint\":{},\"last_used_unix_secs\":{}}}",
                rustwin_vram::json_escape(e.device.as_str()),
                rustwin_vram::json_escape(&e.app_key),
                rustwin_vram::json_escape(&e.display_name),
                rustwin_vram::json_escape(&e.full_path_or_id),
                e.non_packaged,
                json_opt_bool(e.allowed),
                e.active_now,
                e.stale_active_hint,
                json_opt_i64(e.last_used_unix_secs),
            )
        })
        .collect();
    format!(
        "{{\"ok\":true,\"mic_global_allowed\":{},\"cam_global_allowed\":{},\"entries\":[{}]}}",
        json_opt_bool(snap.mic_global_allowed),
        json_opt_bool(snap.cam_global_allowed),
        entries_json.join(",")
    )
}

fn cmd_privacy(args: &[String]) -> i32 {
    use rustwin_vram::privacy_ports::{
        PrivacyDevice, scan_privacy_access, set_app_privacy_consent, set_global_privacy_consent,
    };

    let want_json = args.iter().any(|a| a == "--json");
    let mut want_allow = false;
    let mut want_deny = false;
    let mut app_key: Option<String> = None;
    let mut pos: Vec<&str> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--json" {
            i += 1;
            continue;
        }
        if a == "--allow" {
            want_allow = true;
            i += 1;
            continue;
        }
        if a == "--deny" {
            want_deny = true;
            i += 1;
            continue;
        }
        if let Some(val) = a.strip_prefix("--app=") {
            if val.is_empty() {
                let msg = "missing value for --app <key>";
                if want_json {
                    println!("{{\"ok\":false,\"error\":\"{msg}\"}}");
                } else {
                    eprintln!("ERROR: {msg}");
                }
                return 2;
            }
            app_key = Some(val.to_string());
            i += 1;
            continue;
        }
        if a == "--app" {
            let Some(val) = args.get(i + 1) else {
                let msg = "missing value for --app <key>";
                if want_json {
                    println!("{{\"ok\":false,\"error\":\"{msg}\"}}");
                } else {
                    eprintln!("ERROR: {msg}");
                }
                return 2;
            };
            app_key = Some(val.clone());
            i += 2;
            continue;
        }
        if a.starts_with('-') {
            let msg = format!(
                "Usage: rustwin privacy [status|mic|cam] [--allow|--deny] [--app <key>] [--json] (unknown flag: {a})"
            );
            if want_json {
                println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(&msg));
            } else {
                eprintln!("{msg}");
            }
            return 2;
        }
        pos.push(a);
        i += 1;
    }

    if want_allow && want_deny {
        let msg = "cannot specify both --allow and --deny";
        if want_json {
            println!("{{\"ok\":false,\"error\":\"{msg}\"}}");
        } else {
            eprintln!("ERROR: {msg}");
        }
        return 2;
    }
    if pos.len() > 1 {
        let msg = format!(
            "Usage: rustwin privacy [status|mic|cam] [--allow|--deny] [--app <key>] [--json] (unexpected argument: {})",
            pos[1]
        );
        if want_json {
            println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(&msg));
        } else {
            eprintln!("{msg}");
        }
        return 2;
    }

    let sub = pos.first().copied().unwrap_or("status");
    match sub {
        "status" => {
            if want_allow || want_deny || app_key.is_some() {
                let msg = "use `rustwin privacy <mic|cam> <--allow|--deny> [--app <key>]` to change consent";
                if want_json {
                    println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(msg));
                } else {
                    eprintln!("ERROR: {msg}");
                }
                return 2;
            }
            let snap = scan_privacy_access();
            if want_json {
                println!("{}", format_privacy_snapshot_json(&snap));
            } else {
                let consent_label = |v: Option<bool>| match v {
                    Some(true) => "Allow",
                    Some(false) => "Deny",
                    None => "unknown",
                };
                let active_live = snap
                    .entries
                    .iter()
                    .filter(|e| e.active_now && !e.stale_active_hint)
                    .count();
                let active_stale = snap.entries.iter().filter(|e| e.stale_active_hint).count();
                println!("=== RustWin Camera & Microphone Privacy (HKCU ConsentStore) ===");
                println!("  Microphone global: {}", consent_label(snap.mic_global_allowed));
                println!("  Camera global:     {}", consent_label(snap.cam_global_allowed));
                println!(
                    "  Entries:           {} total ({} active, {} stale >24h)",
                    snap.entries.len(),
                    active_live,
                    active_stale
                );
                if !snap.entries.is_empty() {
                    println!();
                    println!(
                        "  {:<10}  {:<18}  {:<7}  {:<28}  KEY",
                        "DEVICE", "STATE", "CONSENT", "APP"
                    );
                    for e in &snap.entries {
                        let state = if e.stale_active_hint {
                            "ACTIVE(stale>24h)"
                        } else if e.active_now {
                            "ACTIVE"
                        } else if e.last_used_unix_secs.is_some() {
                            "recent"
                        } else {
                            "idle"
                        };
                        let consent = match e.allowed {
                            Some(true) => "Allow",
                            Some(false) => "Deny",
                            None => "inherit",
                        };
                        println!(
                            "  {:<10}  {:<18}  {:<7}  {:<28}  {}",
                            e.device.as_str(),
                            state,
                            consent,
                            e.display_name,
                            e.app_key
                        );
                    }
                }
            }
            0
        }
        "mic" | "microphone" | "cam" | "camera" | "webcam" => {
            let dev = if matches!(sub, "mic" | "microphone") {
                PrivacyDevice::Microphone
            } else {
                PrivacyDevice::Webcam
            };
            if !want_allow && !want_deny {
                let msg = format!(
                    "Usage: rustwin privacy {} <--allow|--deny> [--app <key>] [--json]",
                    if dev == PrivacyDevice::Microphone { "mic" } else { "cam" }
                );
                if want_json {
                    println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(&msg));
                } else {
                    eprintln!("{msg}");
                }
                return 2;
            }
            let allow = want_allow;
            let res = match app_key.as_deref() {
                Some(key) => set_app_privacy_consent(dev, key, allow),
                None => set_global_privacy_consent(dev, allow),
            };
            match res {
                Ok(msg) => {
                    if want_json {
                        println!(
                            "{{\"ok\":true,\"device\":\"{}\",\"scope\":\"{}\",\"app_key\":{},\"allow\":{allow},\"message\":\"{}\"}}",
                            dev.as_str(),
                            if app_key.is_some() { "app" } else { "global" },
                            json_opt_str(app_key.as_deref()),
                            rustwin_vram::json_escape(&msg)
                        );
                    } else {
                        println!("OK: {msg}");
                    }
                    0
                }
                Err(e) => {
                    if want_json {
                        println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(&e));
                    } else {
                        eprintln!("ERROR: {e}");
                    }
                    1
                }
            }
        }
        other => {
            let msg = format!(
                "Usage: rustwin privacy [status|mic|cam] [--allow|--deny] [--app <key>] [--json] (unknown: {other})"
            );
            if want_json {
                println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(&msg));
            } else {
                eprintln!("{msg}");
            }
            2
        }
    }
}

fn cmd_awake(args: &[String]) -> i32 {
    let mut mins: Option<u32> = None;
    let mut until_pid: Option<u32> = None;
    let mut keep_display = false;

    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--display" {
            keep_display = true;
            i += 1;
            continue;
        }
        if let Some(val) = a.strip_prefix("--until-pid=") {
            match val.parse::<u32>() {
                Ok(p) => until_pid = Some(p),
                Err(_) => {
                    eprintln!("ERROR: invalid --until-pid value '{val}' (expected positive integer PID)");
                    return 2;
                }
            }
            i += 1;
            continue;
        }
        if a == "--until-pid" {
            let Some(val) = args.get(i + 1) else {
                eprintln!("ERROR: missing value for --until-pid <pid>");
                return 2;
            };
            match val.parse::<u32>() {
                Ok(p) => until_pid = Some(p),
                Err(_) => {
                    eprintln!("ERROR: invalid --until-pid value '{val}' (expected positive integer PID)");
                    return 2;
                }
            }
            i += 2;
            continue;
        }
        if a.starts_with('-') {
            eprintln!("Usage: rustwin awake [mins] [--until-pid <pid>] [--display] (unknown flag: {a})");
            return 2;
        }
        if mins.is_none() {
            match a.parse::<u32>() {
                Ok(m) => mins = Some(m),
                Err(_) => {
                    eprintln!("ERROR: invalid minutes value '{a}' (expected non-negative integer)");
                    return 2;
                }
            }
        } else {
            eprintln!("Usage: rustwin awake [mins] [--until-pid <pid>] [--display] (unexpected argument: {a})");
            return 2;
        }
        i += 1;
    }

    let scope = if keep_display { "system+display" } else { "system" };
    let target_desc = match (mins, until_pid) {
        (Some(m), Some(p)) => format!("{m} min or until PID {p} exits"),
        (Some(m), None) => format!("{m} min"),
        (None, Some(p)) => format!("until PID {p} exits"),
        (None, None) => "indefinite (Ctrl+C to stop)".to_string(),
    };
    println!("RustWin Awake ({scope}): keeping awake — {target_desc}");

    match rustwin_vram::power_tools::run_awake_blocking(mins, until_pid, keep_display) {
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

fn cmd_monitor_off(args: &[String]) -> i32 {
    let mut delay: Option<u32> = None;
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if let Some(val) = a.strip_prefix("--delay=") {
            match val.parse::<u32>() {
                Ok(ms) => delay = Some(ms),
                Err(_) => {
                    eprintln!("ERROR: invalid --delay value '{val}' (expected integer ms)");
                    return 2;
                }
            }
            i += 1;
            continue;
        }
        if a == "--delay" {
            let Some(val) = args.get(i + 1) else {
                eprintln!("ERROR: missing value for --delay <ms>");
                return 2;
            };
            match val.parse::<u32>() {
                Ok(ms) => delay = Some(ms),
                Err(_) => {
                    eprintln!("ERROR: invalid --delay value '{val}' (expected integer ms)");
                    return 2;
                }
            }
            i += 2;
            continue;
        }
        eprintln!("Usage: rustwin monitor-off [--delay <ms>] (unknown: {a})");
        return 2;
    }

    let delay_ms = delay.unwrap_or(350);
    match rustwin_vram::power_tools::turn_monitors_off(delay_ms) {
        Ok(()) => {
            println!("OK: monitor power-off requested (delay {delay_ms} ms).");
            0
        }
        Err(e) => {
            eprintln!("ERROR: {e}");
            1
        }
    }
}

fn cmd_reboot_bios(args: &[String]) -> i32 {
    let mut confirmed = false;
    let mut want_json = false;
    for a in args {
        match a.as_str() {
            "--confirm" => confirmed = true,
            "--json" => want_json = true,
            other => {
                let msg = format!("Usage: rustwin reboot-bios [--confirm] [--json] (unknown: {other})");
                if want_json {
                    println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(&msg));
                } else {
                    eprintln!("{msg}");
                }
                return 2;
            }
        }
    }

    match rustwin_vram::power_tools::reboot_to_uefi_bios(confirmed) {
        Ok(msg) => {
            if want_json {
                println!("{{\"ok\":true,\"message\":\"{}\"}}", rustwin_vram::json_escape(&msg));
            } else {
                println!("OK: {msg}");
            }
            0
        }
        Err(e) => {
            if !confirmed {
                let msg = format!("{e} Pass `--confirm` to reboot into UEFI BIOS firmware setup.");
                if want_json {
                    println!(
                        "{{\"ok\":false,\"confirmed\":false,\"error\":\"{}\"}}",
                        rustwin_vram::json_escape(&msg)
                    );
                } else {
                    eprintln!("REFUSED: {msg}");
                }
                2
            } else {
                if want_json {
                    println!("{{\"ok\":false,\"confirmed\":true,\"error\":\"{}\"}}", rustwin_vram::json_escape(&e));
                } else {
                    eprintln!("ERROR: {e}");
                }
                1
            }
        }
    }
}

fn cmd_reboot_winre(args: &[String]) -> i32 {
    let mut confirmed = false;
    let mut want_json = false;
    for a in args {
        match a.as_str() {
            "--confirm" => confirmed = true,
            "--json" => want_json = true,
            other => {
                let msg = format!("Usage: rustwin reboot-winre [--confirm] [--json] (unknown: {other})");
                if want_json {
                    println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(&msg));
                } else {
                    eprintln!("{msg}");
                }
                return 2;
            }
        }
    }

    match rustwin_vram::power_tools::reboot_to_winre(confirmed) {
        Ok(msg) => {
            if want_json {
                println!("{{\"ok\":true,\"message\":\"{}\"}}", rustwin_vram::json_escape(&msg));
            } else {
                println!("OK: {msg}");
            }
            0
        }
        Err(e) => {
            if !confirmed {
                let msg = format!("{e} Pass `--confirm` to reboot into Windows Recovery Environment (WinRE).");
                if want_json {
                    println!(
                        "{{\"ok\":false,\"confirmed\":false,\"error\":\"{}\"}}",
                        rustwin_vram::json_escape(&msg)
                    );
                } else {
                    eprintln!("REFUSED: {msg}");
                }
                2
            } else {
                if want_json {
                    println!("{{\"ok\":false,\"confirmed\":true,\"error\":\"{}\"}}", rustwin_vram::json_escape(&e));
                } else {
                    eprintln!("ERROR: {e}");
                }
                1
            }
        }
    }
}

fn format_pending_reboot_json(
    report: &rustwin_vram::power_tools::PendingRebootReport,
    cbs: &rustwin_vram::power_tools::CbsFaultSummary,
) -> String {
    let fault_items: Vec<String> = cbs
        .faults
        .iter()
        .map(|f| {
            format!(
                "{{\"line\":\"{}\",\"code\":{},\"explanation_ru\":\"{}\",\"explanation_en\":\"{}\"}}",
                rustwin_vram::json_escape(&f.line),
                json_opt_str(f.code.as_deref()),
                rustwin_vram::json_escape(f.explanation_ru),
                rustwin_vram::json_escape(f.explanation_en),
            )
        })
        .collect();
    format!(
        "{{\"ok\":true,\"reboot_required\":{},\"cbs_reboot_pending\":{},\"cbs_packages_pending\":{},\"wu_reboot_required\":{},\"pending_file_renames_count\":{},\"computer_name_changed\":{},\"winsxs_pending_xml\":{},\"reasons\":{},\"cbs\":{{\"log_exists\":{},\"scanned_bytes\":{},\"fault_count\":{},\"faults\":[{}]}}}}",
        report.reboot_required,
        report.cbs_reboot_pending,
        report.cbs_packages_pending,
        report.wu_reboot_required,
        report.pending_file_renames_count,
        report.computer_name_changed,
        report.winsxs_pending_xml,
        json_string_array(&report.reasons),
        cbs.log_exists,
        cbs.scanned_bytes,
        cbs.faults.len(),
        fault_items.join(",")
    )
}

fn cmd_pending_reboot(args: &[String]) -> i32 {
    let mut show_all_cbs = false;
    let mut want_json = false;
    for a in args {
        match a.as_str() {
            "--cbs" => show_all_cbs = true,
            "--json" => want_json = true,
            other => {
                let msg = format!("Usage: rustwin pending-reboot [--cbs] [--json] (unknown: {other})");
                if want_json {
                    println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(&msg));
                } else {
                    eprintln!("{msg}");
                }
                return 2;
            }
        }
    }

    let report = rustwin_vram::power_tools::inspect_pending_reboot();
    let cbs = rustwin_vram::power_tools::inspect_cbs_log_faults(512 * 1024);

    if want_json {
        println!("{}", format_pending_reboot_json(&report, &cbs));
    } else {
        let yn = |b: bool| if b { "yes" } else { "no" };
        println!("=== RustWin Pending Reboot & Servicing Diagnostics ===");
        println!(
            "  Reboot Required:            {}",
            if report.reboot_required { "YES" } else { "NO" }
        );
        println!("  CBS RebootPending:          {}", yn(report.cbs_reboot_pending));
        println!("  CBS PackagesPending:        {}", yn(report.cbs_packages_pending));
        println!("  Windows Update RebootReq:   {}", yn(report.wu_reboot_required));
        println!("  PendingFileRenameOps:       {}", report.pending_file_renames_count);
        println!("  ComputerName Changed:       {}", yn(report.computer_name_changed));
        println!(
            "  WinSxS pending.xml:         {}",
            if report.winsxs_pending_xml { "present" } else { "absent" }
        );
        if report.reasons.is_empty() {
            println!("  Pending Reasons:            none");
        } else {
            println!("  Pending Reasons:");
            for r in &report.reasons {
                println!("    - {r}");
            }
        }

        println!();
        println!(
            "  CBS.log:                    {} (scanned {} bytes)",
            if cbs.log_exists { "FOUND" } else { "NOT FOUND" },
            cbs.scanned_bytes
        );
        println!("  CBS Servicing Faults:       {}", cbs.faults.len());
        let limit = if show_all_cbs {
            cbs.faults.len()
        } else {
            cbs.faults.len().min(10)
        };
        for f in cbs.faults.iter().take(limit) {
            let tag = f.code.as_deref().unwrap_or("CBS/CSI");
            println!("    [{tag}] {}", f.explanation_en);
            println!("             RU: {}", f.explanation_ru);
            println!("             LOG: {}", f.line);
        }
        if !show_all_cbs && cbs.faults.len() > limit {
            println!(
                "    ... and {} more fault(s); pass `--cbs` to display all.",
                cbs.faults.len() - limit
            );
        }
    }
    0
}

// ============================================================================
// Wave-2 Native Commands: Minidump/RAMMap, Net Diag, Autoruns/Env/Color, FS Privacy
// ============================================================================

fn resolve_hub_tab(arg: Option<&str>) -> &'static str {
    match arg.unwrap_or("processes") {
        "apps" | "programs" | "uninstall" | "appwiz" => "apps",
        "notifications" | "notifs" | "notif" => "notifications",
        "audio" | "mixer" => "audio",
        "settings" | "prefs" | "control" => "settings",
        "startup" | "autostart" => "startup",
        "system" | "basis" | "health" => "system",
        "services" | "service" => "services",
        "netdisk" | "disks" | "disk" | "trim" | "defrag" | "optimize" | "smart" | "ports" => "netdisk",
        "tools" | "locksmith" | "privacy" | "awake" | "hung" => "tools",
        "crashes" | "bsod" | "minidump" => "crashes",
        "privacy-fs" | "usb" | "metadata" | "shred" | "fs-privacy" => "privacy-fs",
        "diag" | "rammap" | "hosts" | "autoruns" => "diag",
        "connectivity" | "wifi" | "wi-fi" | "bluetooth" | "bt" | "vpn" | "env" | "fonts" | "font" => "connectivity",
        "doctor" => "doctor",
        "about" | "hotkeys" => "about",
        _ => "processes",
    }
}

fn format_bytes_human(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.2} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

fn parse_ping_count(raw: &str) -> Result<u32, String> {
    let n = raw
        .trim()
        .parse::<u32>()
        .map_err(|_| format!("invalid --count value '{raw}' (expected integer 1..=8)"))?;
    if !(1..=8).contains(&n) {
        return Err(format!("--count {n} out of range (expected 1..=8)"));
    }
    Ok(n)
}

fn parse_drive_letter_arg(raw: &str) -> Option<char> {
    let trimmed = raw.trim().trim_end_matches(['\\', '/']);
    let cleaned = trimmed.strip_suffix(':').unwrap_or(trimmed);
    let mut chars = cleaned.chars();
    let ch = chars.next()?;
    if chars.next().is_none() && ch.is_ascii_alphabetic() {
        Some(ch.to_ascii_uppercase())
    } else {
        None
    }
}

fn parse_env_scope_arg(raw: &str) -> Option<Option<rustwin_vram::env_autoruns::EnvScope>> {
    use rustwin_vram::env_autoruns::EnvScope;
    match raw.trim().to_ascii_lowercase().as_str() {
        "user" | "hkcu" => Some(Some(EnvScope::User)),
        "system" | "machine" | "hklm" => Some(Some(EnvScope::System)),
        "all" | "both" => Some(None),
        _ => None,
    }
}

const ALL_TRACE_CATEGORY_IDS: &[&str] = &[
    "recent_links",
    "jump_lists",
    "thumb_cache",
    "explorer_mru",
    "downloads_motw",
    "shellbags",
    "mount_points",
    "recent_docs_mru",
];

#[derive(Debug, Clone, PartialEq, Eq)]
struct VolumeAuditCliArgs {
    drive: char,
    after_ymd: String,
    max_hits: usize,
    want_json: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct VolumePurgeCliArgs {
    drive: char,
    after_ymd: String,
    confirmed: bool,
    opts: rustwin_vram::fs_privacy::VolumePurgeOptions,
    want_json: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct VolumeSanitizeCliArgs {
    drive: char,
    confirmed: bool,
    opts: rustwin_vram::fs_privacy::VolumePurgeOptions,
    want_json: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UsnCliAction {
    Status,
    Delete,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct UsnCliArgs {
    drive: char,
    action: UsnCliAction,
    confirmed: bool,
    want_json: bool,
}

fn resolve_cli_local_path(raw: &str) -> PathBuf {
    if raw.starts_with(r"\\") || raw.starts_with("//") || raw.starts_with(r"\??\") {
        PathBuf::from(raw)
    } else {
        let p = PathBuf::from(raw);
        if p.is_absolute() {
            p
        } else {
            match std::env::current_dir() {
                Ok(cwd) => cwd.join(p),
                Err(_) => p,
            }
        }
    }
}

fn parse_mft_scrub_count(raw: &str) -> Result<usize, String> {
    raw.trim()
        .parse::<usize>()
        .map_err(|_| format!("invalid --mft-scrub value '{raw}' (expected non-negative integer)"))
}

fn parse_volume_audit_args(args: &[String]) -> Result<VolumeAuditCliArgs, String> {
    const USAGE_LINE: &str =
        "Usage: rustwin volume-audit <drive> --after YYYY-MM-DD [--max <N>] [--json]";
    let mut want_json = false;
    let mut drive: Option<char> = None;
    let mut after_ymd: Option<String> = None;
    let mut max_hits: usize = 200;

    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--json" {
            want_json = true;
            i += 1;
            continue;
        }
        if let Some(val) = a.strip_prefix("--after=") {
            after_ymd = Some(val.trim().to_string());
            i += 1;
            continue;
        }
        if a == "--after" {
            let Some(val) = args.get(i + 1) else {
                return Err(format!("missing value for --after YYYY-MM-DD ({USAGE_LINE})"));
            };
            after_ymd = Some(val.trim().to_string());
            i += 2;
            continue;
        }
        if let Some(val) = a.strip_prefix("--max=") {
            let n = val
                .trim()
                .parse::<usize>()
                .map_err(|_| format!("invalid --max value '{val}' (expected integer >= 1)"))?;
            if n == 0 {
                return Err("--max must be >= 1".into());
            }
            max_hits = n;
            i += 1;
            continue;
        }
        if a == "--max" {
            let Some(val) = args.get(i + 1) else {
                return Err(format!("missing value for --max <N> ({USAGE_LINE})"));
            };
            let n = val
                .trim()
                .parse::<usize>()
                .map_err(|_| format!("invalid --max value '{val}' (expected integer >= 1)"))?;
            if n == 0 {
                return Err("--max must be >= 1".into());
            }
            max_hits = n;
            i += 2;
            continue;
        }
        if a.starts_with('-') {
            return Err(format!("{USAGE_LINE} (unknown flag: {a})"));
        }
        if drive.is_none() {
            let Some(ch) = parse_drive_letter_arg(a) else {
                return Err(format!(
                    "invalid drive letter '{a}' (expected e.g. F, F:, or F:\\)"
                ));
            };
            drive = Some(ch);
            i += 1;
        } else {
            return Err(format!("{USAGE_LINE} (unexpected argument: {a})"));
        }
    }

    let Some(drive) = drive else {
        return Err(USAGE_LINE.into());
    };
    let Some(after_ymd) = after_ymd else {
        return Err(format!("missing required --after YYYY-MM-DD ({USAGE_LINE})"));
    };
    rustwin_vram::fs_privacy::parse_ymd_date(&after_ymd)?;

    Ok(VolumeAuditCliArgs {
        drive,
        after_ymd,
        max_hits,
        want_json,
    })
}

fn parse_volume_purge_args(args: &[String]) -> Result<VolumePurgeCliArgs, String> {
    const USAGE_LINE: &str = "Usage: rustwin volume-purge <drive> --after YYYY-MM-DD [--confirm] [--usn] [--mft-scrub <N>] [--trim] [--wipe-free-space] [--json]";
    let mut want_json = false;
    let mut confirmed = false;
    let mut drive: Option<char> = None;
    let mut after_ymd: Option<String> = None;
    let mut opts = rustwin_vram::fs_privacy::VolumePurgeOptions::default();

    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "--json" => {
                want_json = true;
                i += 1;
            }
            "--confirm" => {
                confirmed = true;
                i += 1;
            }
            "--usn" => {
                opts.delete_usn = true;
                i += 1;
            }
            "--no-usn" => {
                opts.delete_usn = false;
                i += 1;
            }
            "--trim" => {
                opts.run_trim = true;
                i += 1;
            }
            "--no-trim" => {
                opts.run_trim = false;
                i += 1;
            }
            "--wipe-free-space" => {
                opts.wipe_free_space = true;
                i += 1;
            }
            "--after" => {
                let Some(val) = args.get(i + 1) else {
                    return Err(format!("missing value for --after YYYY-MM-DD ({USAGE_LINE})"));
                };
                after_ymd = Some(val.trim().to_string());
                i += 2;
            }
            "--mft-scrub" => {
                let Some(val) = args.get(i + 1) else {
                    return Err(format!("missing value for --mft-scrub <N> ({USAGE_LINE})"));
                };
                opts.scrub_mft_slots = parse_mft_scrub_count(val)?;
                i += 2;
            }
            _ if a.starts_with("--after=") => {
                after_ymd = Some(a.trim_start_matches("--after=").trim().to_string());
                i += 1;
            }
            _ if a.starts_with("--mft-scrub=") => {
                opts.scrub_mft_slots = parse_mft_scrub_count(a.trim_start_matches("--mft-scrub="))?;
                i += 1;
            }
            _ if a.starts_with('-') => {
                return Err(format!("{USAGE_LINE} (unknown flag: {a})"));
            }
            _ => {
                if drive.is_none() {
                    let Some(ch) = parse_drive_letter_arg(a) else {
                        return Err(format!(
                            "invalid drive letter '{a}' (expected e.g. F, F:, or F:\\)"
                        ));
                    };
                    drive = Some(ch);
                    i += 1;
                } else {
                    return Err(format!("{USAGE_LINE} (unexpected argument: {a})"));
                }
            }
        }
    }

    let Some(drive) = drive else {
        return Err(USAGE_LINE.into());
    };
    let Some(after_ymd) = after_ymd else {
        return Err(format!("missing required --after YYYY-MM-DD ({USAGE_LINE})"));
    };
    rustwin_vram::fs_privacy::parse_ymd_date(&after_ymd)?;

    Ok(VolumePurgeCliArgs {
        drive,
        after_ymd,
        confirmed,
        opts,
        want_json,
    })
}

fn parse_volume_sanitize_args(args: &[String]) -> Result<VolumeSanitizeCliArgs, String> {
    const USAGE_LINE: &str = "Usage: rustwin volume-sanitize <drive> [--confirm] [--usn|--no-usn] [--mft-scrub <N>] [--trim|--no-trim] [--wipe-free-space] [--json]";
    let mut want_json = false;
    let mut confirmed = false;
    let mut drive: Option<char> = None;
    let mut opts = rustwin_vram::fs_privacy::VolumePurgeOptions {
        delete_usn: true,
        scrub_mft_slots: 4096,
        run_trim: true,
        wipe_free_space: false,
    };

    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "--json" => {
                want_json = true;
                i += 1;
            }
            "--confirm" => {
                confirmed = true;
                i += 1;
            }
            "--usn" => {
                opts.delete_usn = true;
                i += 1;
            }
            "--no-usn" => {
                opts.delete_usn = false;
                i += 1;
            }
            "--trim" => {
                opts.run_trim = true;
                i += 1;
            }
            "--no-trim" => {
                opts.run_trim = false;
                i += 1;
            }
            "--wipe-free-space" => {
                opts.wipe_free_space = true;
                i += 1;
            }
            "--mft-scrub" => {
                let Some(val) = args.get(i + 1) else {
                    return Err(format!("missing value for --mft-scrub <N> ({USAGE_LINE})"));
                };
                opts.scrub_mft_slots = parse_mft_scrub_count(val)?;
                i += 2;
            }
            _ if a.starts_with("--mft-scrub=") => {
                opts.scrub_mft_slots = parse_mft_scrub_count(a.trim_start_matches("--mft-scrub="))?;
                i += 1;
            }
            _ if a.starts_with('-') => {
                return Err(format!("{USAGE_LINE} (unknown flag: {a})"));
            }
            _ => {
                if drive.is_none() {
                    let Some(ch) = parse_drive_letter_arg(a) else {
                        return Err(format!(
                            "invalid drive letter '{a}' (expected e.g. F, F:, or F:\\)"
                        ));
                    };
                    drive = Some(ch);
                    i += 1;
                } else {
                    return Err(format!("{USAGE_LINE} (unexpected argument: {a})"));
                }
            }
        }
    }

    let Some(drive) = drive else {
        return Err(USAGE_LINE.into());
    };

    Ok(VolumeSanitizeCliArgs {
        drive,
        confirmed,
        opts,
        want_json,
    })
}

fn parse_usn_args(args: &[String]) -> Result<UsnCliArgs, String> {
    const USAGE_LINE: &str = "Usage: rustwin usn <drive> [status|delete --confirm] [--json]";
    let mut want_json = false;
    let mut confirmed = false;
    let mut pos: Vec<&str> = Vec::new();

    for a in args {
        match a.as_str() {
            "--json" => want_json = true,
            "--confirm" => confirmed = true,
            s if s.starts_with('-') => {
                return Err(format!("{USAGE_LINE} (unknown flag: {s})"));
            }
            s => pos.push(s),
        }
    }

    let Some(raw_drive) = pos.first().copied() else {
        return Err(USAGE_LINE.into());
    };
    let Some(drive) = parse_drive_letter_arg(raw_drive) else {
        return Err(format!(
            "invalid drive letter '{raw_drive}' (expected e.g. F, F:, or F:\\)"
        ));
    };
    if pos.len() > 2 {
        return Err(format!("{USAGE_LINE} (unexpected argument: {})", pos[2]));
    }
    let action = match pos.get(1).copied().unwrap_or("status").to_ascii_lowercase().as_str() {
        "status" => {
            if confirmed {
                return Err(format!("{USAGE_LINE} (--confirm is only valid with `delete`)"));
            }
            UsnCliAction::Status
        }
        "delete" => UsnCliAction::Delete,
        other => {
            return Err(format!("{USAGE_LINE} (unknown action: {other})"));
        }
    };

    Ok(UsnCliArgs {
        drive,
        action,
        confirmed,
        want_json,
    })
}

fn parse_trace_clean_ids(spec: &str) -> Result<Vec<String>, String> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err("missing category list for --clean (expected 'all' or comma-separated IDs)".into());
    }
    if trimmed.eq_ignore_ascii_case("all") {
        return Ok(ALL_TRACE_CATEGORY_IDS.iter().map(|s| (*s).to_string()).collect());
    }
    let ids: Vec<String> = trimmed
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    if ids.is_empty() {
        return Err("empty category list for --clean (expected 'all' or comma-separated IDs)".into());
    }
    Ok(ids)
}

fn emit_cli_error(want_json: bool, msg: &str) {
    if want_json {
        println!("{{\"ok\":false,\"error\":\"{}\"}}", rustwin_vram::json_escape(msg));
    } else {
        eprintln!("ERROR: {msg}");
    }
}

fn format_ram_trim_json(
    snap: &rustwin_vram::minidump_ram::RamCompositionSnapshot,
    trim: &rustwin_vram::minidump_ram::WorkingSetTrimSummary,
    min_mb: f64,
) -> String {
    let ram_json = rustwin_vram::minidump_ram::format_ram_composition_json(snap);
    let min_safe = if min_mb.is_finite() { min_mb } else { 40.0 };
    let reclaimed_safe = if trim.reclaimed_mib.is_finite() { trim.reclaimed_mib } else { 0.0 };
    format!(
        "{{\"ok\":true,\"ram\":{ram_json},\"trim\":{{\"min_mb\":{min_safe:.2},\"trimmed_processes\":{},\"skipped_protected\":{},\"failed_access\":{},\"reclaimed_mib\":{reclaimed_safe:.2}}}}}",
        trim.trimmed_processes, trim.skipped_protected, trim.failed_access,
    )
}

fn format_fs_clean_preview_json(
    path: &std::path::Path,
    format: &str,
    streams: &[rustwin_vram::fs_privacy::FileStreamInfo],
) -> String {
    let image_applicable = matches!(format, "jpeg" | "png");
    let zone_count = streams.iter().filter(|s| s.is_zone_identifier).count();
    let stream_items: Vec<String> = streams
        .iter()
        .map(|s| {
            format!(
                "{{\"name\":\"{}\",\"size_bytes\":{},\"is_zone_identifier\":{}}}",
                rustwin_vram::json_escape(&s.name),
                s.size_bytes,
                s.is_zone_identifier,
            )
        })
        .collect();
    format!(
        "{{\"ok\":true,\"dry_run\":true,\"kind\":\"file\",\"path\":\"{}\",\"format\":\"{}\",\"image_metadata_applicable\":{image_applicable},\"ads_count\":{},\"zone_identifier_count\":{zone_count},\"streams\":[{}]}}",
        rustwin_vram::json_escape(&path.to_string_lossy()),
        rustwin_vram::json_escape(format),
        streams.len(),
        stream_items.join(","),
    )
}

fn format_folder_clean_json(
    path: &std::path::Path,
    dry_run: bool,
    zone_count: usize,
    clutter_count: usize,
) -> String {
    format!(
        "{{\"ok\":true,\"dry_run\":{dry_run},\"kind\":\"directory\",\"path\":\"{}\",\"zone_identifier_streams\":{zone_count},\"clutter_files\":{clutter_count}}}",
        rustwin_vram::json_escape(&path.to_string_lossy()),
    )
}

fn format_trace_clean_json(
    dry_run: bool,
    res: &rustwin_vram::fs_privacy::TraceCleanResult,
) -> String {
    format!(
        "{{\"ok\":true,\"dry_run\":{dry_run},\"cleaned_items\":{},\"reclaimed_bytes\":{},\"skipped_locked\":{},\"notes\":{}}}",
        res.cleaned_items,
        res.reclaimed_bytes,
        res.skipped_locked,
        json_string_array(&res.notes),
    )
}

fn cmd_minidump(args: &[String]) -> i32 {
    let want_json = args.iter().any(|a| a == "--json");
    let mut max_dumps: Option<usize> = None;

    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--json" {
            i += 1;
            continue;
        }
        if let Some(val) = a.strip_prefix("--max=") {
            match val.parse::<usize>() {
                Ok(n) => max_dumps = Some(n),
                Err(_) => {
                    emit_cli_error(want_json, &format!("invalid --max value '{val}' (expected non-negative integer)"));
                    return 2;
                }
            }
            i += 1;
            continue;
        }
        if a == "--max" {
            let Some(val) = args.get(i + 1) else {
                emit_cli_error(want_json, "missing value for --max <N>");
                return 2;
            };
            match val.parse::<usize>() {
                Ok(n) => max_dumps = Some(n),
                Err(_) => {
                    emit_cli_error(want_json, &format!("invalid --max value '{val}' (expected non-negative integer)"));
                    return 2;
                }
            }
            i += 2;
            continue;
        }
        emit_cli_error(want_json, &format!("Usage: rustwin minidump [--max <N>] [--json] (unknown: {a})"));
        return 2;
    }

    let dumps = rustwin_vram::minidump_ram::scan_system_minidumps(max_dumps.unwrap_or(10));
    if want_json {
        println!("{}", rustwin_vram::minidump_ram::format_minidumps_json(&dumps));
        return 0;
    }

    println!("=== RustWin BSOD Minidump Analyzer ({} dump(s)) ===", dumps.len());
    if dumps.is_empty() {
        println!("  No readable Windows BSOD minidumps found in %SystemRoot%\\Minidump.");
        return 0;
    }
    for (idx, d) in dumps.iter().enumerate() {
        let faulting = d.faulting_module.as_deref().unwrap_or("unknown");
        println!(
            "\n  [{}] {} ({}) | OS {}.{}.{} | unix={} | modules={}",
            idx + 1,
            d.file_name,
            format_bytes_human(d.file_size_bytes),
            d.os_major,
            d.os_minor,
            d.os_build,
            d.timestamp_unix,
            d.module_count
        );
        println!(
            "      Bugcheck: 0x{:08X} ({}) @ 0x{:016X}",
            d.exception_code, d.bugcheck_name, d.exception_address
        );
        println!("      Module:   {faulting}");
        println!("      EN:       {}", d.explanation_en);
        println!("      RU:       {}", d.explanation_ru);
    }
    0
}

fn cmd_rammap(args: &[String]) -> i32 {
    let want_json = args.iter().any(|a| a == "--json");
    let mut want_trim = false;
    let mut min_mb: Option<f64> = None;

    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--json" {
            i += 1;
            continue;
        }
        if a == "--trim" {
            want_trim = true;
            i += 1;
            continue;
        }
        if let Some(val) = a.strip_prefix("--min-mb=") {
            match val.parse::<f64>() {
                Ok(n) if n.is_finite() && n > 0.0 => min_mb = Some(n),
                _ => {
                    emit_cli_error(want_json, &format!("invalid --min-mb value '{val}' (expected positive number)"));
                    return 2;
                }
            }
            i += 1;
            continue;
        }
        if a == "--min-mb" {
            let Some(val) = args.get(i + 1) else {
                emit_cli_error(want_json, "missing value for --min-mb <N>");
                return 2;
            };
            match val.parse::<f64>() {
                Ok(n) if n.is_finite() && n > 0.0 => min_mb = Some(n),
                _ => {
                    emit_cli_error(want_json, &format!("invalid --min-mb value '{val}' (expected positive number)"));
                    return 2;
                }
            }
            i += 2;
            continue;
        }
        emit_cli_error(want_json, &format!("Usage: rustwin rammap [--trim] [--min-mb <N>] [--json] (unknown: {a})"));
        return 2;
    }

    let snap = rustwin_vram::minidump_ram::collect_ram_composition();
    let trim_threshold = min_mb.unwrap_or(40.0);
    let trim_summary = if want_trim {
        match rustwin_vram::minidump_ram::trim_background_working_sets(trim_threshold) {
            Ok(summary) => Some(summary),
            Err(e) => {
                emit_cli_error(want_json, &e);
                return 1;
            }
        }
    } else {
        None
    };

    if want_json {
        if let Some(ref trim) = trim_summary {
            println!("{}", format_ram_trim_json(&snap, trim, trim_threshold));
        } else {
            println!("{}", rustwin_vram::minidump_ram::format_ram_composition_json(&snap));
        }
        return 0;
    }

    println!("=== RustWin Native RAMMap Composition ===");
    println!(
        "  Physical RAM:   {:.1} MiB in use / {:.1} MiB total ({:.1} MiB available)",
        snap.in_use_phys_mib, snap.total_phys_mib, snap.avail_phys_mib
    );
    println!(
        "  Memory Lists:   Standby {:.1} MiB | Modified {:.1} MiB | Free+Zero {:.1} MiB",
        snap.standby_mib, snap.modified_mib, snap.free_zero_mib
    );
    println!(
        "  Kernel & Cache: System Cache {:.1} MiB | Paged {:.1} MiB | NonPaged {:.1} MiB",
        snap.system_cache_mib, snap.kernel_paged_mib, snap.kernel_nonpaged_mib
    );
    println!(
        "  Commit Charge:  {:.1} / {:.1} MiB (peak {:.1} MiB)",
        snap.commit_total_mib, snap.commit_limit_mib, snap.commit_peak_mib
    );
    println!(
        "  OS Counters:    {} processes | {} threads | {} handles",
        snap.process_count, snap.thread_count, snap.handle_count
    );

    if !snap.top_consumers.is_empty() {
        println!("\n  Top RAM Consumers:");
        println!("  {:<7}  {:>11}  {:>11}  PROCESS", "PID", "WORKSET MiB", "PRIVATE MiB");
        for c in &snap.top_consumers {
            println!(
                "  {:<7}  {:>11.1}  {:>11.1}  {}",
                c.pid, c.working_set_mib, c.private_mib, c.name
            );
        }
    }

    if let Some(trim) = trim_summary {
        println!(
            "\n  Working-Set Trim (threshold >= {trim_threshold:.1} MiB): trimmed {} process(es), reclaimed {:.2} MiB (skipped protected: {}, failed/access-denied: {})",
            trim.trimmed_processes, trim.reclaimed_mib, trim.skipped_protected, trim.failed_access
        );
    }
    0
}

fn cmd_ping(args: &[String]) -> i32 {
    let want_json = args.iter().any(|a| a == "--json");
    let mut host: Option<String> = None;
    let mut count: u32 = 4;
    let mut timeout_ms: u32 = 1000;

    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--json" {
            i += 1;
            continue;
        }
        if let Some(val) = a.strip_prefix("--count=") {
            match parse_ping_count(val) {
                Ok(n) => count = n,
                Err(e) => {
                    emit_cli_error(want_json, &e);
                    return 2;
                }
            }
            i += 1;
            continue;
        }
        if a == "--count" {
            let Some(val) = args.get(i + 1) else {
                emit_cli_error(want_json, "missing value for --count <1..8>");
                return 2;
            };
            match parse_ping_count(val) {
                Ok(n) => count = n,
                Err(e) => {
                    emit_cli_error(want_json, &e);
                    return 2;
                }
            }
            i += 2;
            continue;
        }
        if let Some(val) = a.strip_prefix("--timeout=") {
            match val.parse::<u32>() {
                Ok(ms) if ms > 0 => timeout_ms = ms,
                _ => {
                    emit_cli_error(want_json, &format!("invalid --timeout value '{val}' (expected positive integer ms)"));
                    return 2;
                }
            }
            i += 1;
            continue;
        }
        if a == "--timeout" {
            let Some(val) = args.get(i + 1) else {
                emit_cli_error(want_json, "missing value for --timeout <ms>");
                return 2;
            };
            match val.parse::<u32>() {
                Ok(ms) if ms > 0 => timeout_ms = ms,
                _ => {
                    emit_cli_error(want_json, &format!("invalid --timeout value '{val}' (expected positive integer ms)"));
                    return 2;
                }
            }
            i += 2;
            continue;
        }
        if a.starts_with('-') {
            emit_cli_error(
                want_json,
                &format!("Usage: rustwin ping <host> [--count <1..8>] [--timeout <ms>] [--json] (unknown flag: {a})"),
            );
            return 2;
        }
        if host.is_none() {
            host = Some(a.to_string());
        } else {
            emit_cli_error(
                want_json,
                &format!("Usage: rustwin ping <host> [--count <1..8>] [--timeout <ms>] [--json] (unexpected argument: {a})"),
            );
            return 2;
        }
        i += 1;
    }

    let Some(target) = host else {
        emit_cli_error(want_json, "Usage: rustwin ping <host> [--count <1..8>] [--timeout <ms>] [--json]");
        return 2;
    };

    match rustwin_vram::net_diag::ping_host(&target, count, timeout_ms) {
        Ok(summary) => {
            if want_json {
                println!("{}", rustwin_vram::net_diag::ping_to_json(&summary));
            } else {
                println!(
                    "Pinging {} [{}] ({} probe(s), timeout {} ms):",
                    summary.target,
                    summary.resolved_ip,
                    summary.sent,
                    timeout_ms.clamp(200, 5000)
                );
                for p in &summary.probes {
                    if let Some(rtt) = p.rtt_ms {
                        let ttl_s = p.ttl.map_or_else(|| "?".to_string(), |t| t.to_string());
                        println!(
                            "  seq={:<2} reply from {}  rtt={} ms  ttl={}  [{}]",
                            p.seq, summary.resolved_ip, rtt, ttl_s, p.status_label
                        );
                    } else {
                        println!(
                            "  seq={:<2} {} (status={})",
                            p.seq, p.status_label, p.status
                        );
                    }
                }
                let min_s = summary.min_ms.map_or_else(|| "n/a".into(), |v| format!("{v} ms"));
                let avg_s = summary.avg_ms.map_or_else(|| "n/a".into(), |v| format!("{v:.2} ms"));
                let max_s = summary.max_ms.map_or_else(|| "n/a".into(), |v| format!("{v} ms"));
                println!(
                    "Summary: sent={}, received={}, loss={:.1}%, min={min_s}, avg={avg_s}, max={max_s}",
                    summary.sent, summary.received, summary.loss_pct
                );
            }
            0
        }
        Err(e) => {
            emit_cli_error(want_json, &e);
            1
        }
    }
}

fn cmd_dns(args: &[String]) -> i32 {
    use rustwin_vram::net_diag::DnsRecordKind;

    let want_json = args.iter().any(|a| a == "--json");
    let mut domain: Option<String> = None;
    let mut kind = DnsRecordKind::A;

    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--json" {
            i += 1;
            continue;
        }
        if let Some(val) = a.strip_prefix("--type=") {
            match DnsRecordKind::parse(val) {
                Some(k) => kind = k,
                None => {
                    emit_cli_error(want_json, &format!("invalid --type '{val}' (expected A|AAAA|CNAME|TXT|MX)"));
                    return 2;
                }
            }
            i += 1;
            continue;
        }
        if a == "--type" {
            let Some(val) = args.get(i + 1) else {
                emit_cli_error(want_json, "missing value for --type <A|AAAA|CNAME|TXT|MX>");
                return 2;
            };
            match DnsRecordKind::parse(val) {
                Some(k) => kind = k,
                None => {
                    emit_cli_error(want_json, &format!("invalid --type '{val}' (expected A|AAAA|CNAME|TXT|MX)"));
                    return 2;
                }
            }
            i += 2;
            continue;
        }
        if a.starts_with('-') {
            emit_cli_error(
                want_json,
                &format!("Usage: rustwin dns <domain> [--type A|AAAA|CNAME|TXT|MX] [--json] (unknown flag: {a})"),
            );
            return 2;
        }
        if domain.is_none() {
            domain = Some(a.to_string());
        } else {
            emit_cli_error(
                want_json,
                &format!("Usage: rustwin dns <domain> [--type A|AAAA|CNAME|TXT|MX] [--json] (unexpected argument: {a})"),
            );
            return 2;
        }
        i += 1;
    }

    let Some(dom) = domain else {
        emit_cli_error(want_json, "Usage: rustwin dns <domain> [--type A|AAAA|CNAME|TXT|MX] [--json]");
        return 2;
    };

    match rustwin_vram::net_diag::dns_lookup(&dom, kind) {
        Ok(records) => {
            if want_json {
                println!("{}", rustwin_vram::net_diag::dns_records_to_json(&records));
            } else {
                println!(
                    "=== RustWin Native DNS Lookup: {} ({}, {} record(s)) ===",
                    dom,
                    kind.as_str(),
                    records.len()
                );
                if records.is_empty() {
                    println!("  No {} records returned.", kind.as_str());
                } else {
                    println!("  {:<6}  {:>7}  {:<28}  VALUE", "TYPE", "TTL(s)", "NAME");
                    for r in &records {
                        println!("  {:<6}  {:>7}  {:<28}  {}", r.kind, r.ttl_secs, r.name, r.value);
                    }
                }
            }
            0
        }
        Err(e) => {
            emit_cli_error(want_json, &e);
            1
        }
    }
}

fn cmd_dns_flush(args: &[String]) -> i32 {
    let want_json = args.iter().any(|a| a == "--json");
    for a in args {
        if a != "--json" {
            emit_cli_error(want_json, &format!("Usage: rustwin dns-flush [--json] (unknown: {a})"));
            return 2;
        }
    }

    match rustwin_vram::net_diag::flush_dns_cache() {
        Ok(msg) => {
            if want_json {
                println!("{{\"ok\":true,\"message\":\"{}\"}}", rustwin_vram::json_escape(&msg));
            } else {
                println!("OK: {msg}");
            }
            0
        }
        Err(e) => {
            emit_cli_error(want_json, &e);
            1
        }
    }
}

fn cmd_hosts(args: &[String]) -> i32 {
    let want_json = args.iter().any(|a| a == "--json");
    let mut pos: Vec<&str> = Vec::new();
    for a in args {
        if a == "--json" {
            continue;
        }
        if a.starts_with('-') && pos.is_empty() {
            emit_cli_error(
                want_json,
                &format!("Usage: rustwin hosts [list|enable <line>|disable <line>|add <ip> <host> [comment]] [--json] (unknown: {a})"),
            );
            return 2;
        }
        pos.push(a.as_str());
    }

    let sub = pos.first().copied().unwrap_or("list");
    match sub {
        "list" => {
            if pos.len() > 1 {
                emit_cli_error(want_json, "Usage: rustwin hosts list [--json]");
                return 2;
            }
            match rustwin_vram::net_diag::read_hosts_file() {
                Ok(entries) => {
                    if want_json {
                        println!("{}", rustwin_vram::net_diag::hosts_entries_to_json(&entries));
                    } else {
                        println!(
                            "=== RustWin Hosts File: {} ({} entry/entries) ===",
                            rustwin_vram::net_diag::hosts_file_path().display(),
                            entries.len()
                        );
                        if entries.is_empty() {
                            println!("  No active or commented host mappings found.");
                        } else {
                            println!("  {:<5}  {:<5}  {:<18}  {:<30}  COMMENT", "LINE", "STATE", "IP", "HOSTNAMES");
                            for e in &entries {
                                let state = if e.enabled { "ON" } else { "OFF" };
                                println!(
                                    "  {:<5}  {:<5}  {:<18}  {:<30}  {}",
                                    e.line_no,
                                    state,
                                    e.ip,
                                    e.hostnames.join(", "),
                                    e.comment
                                );
                            }
                        }
                    }
                    0
                }
                Err(e) => {
                    emit_cli_error(want_json, &e);
                    1
                }
            }
        }
        "enable" | "disable" => {
            if pos.len() != 2 {
                emit_cli_error(want_json, &format!("Usage: rustwin hosts {sub} <line> [--json]"));
                return 2;
            }
            let Ok(line_no) = pos[1].parse::<usize>() else {
                emit_cli_error(want_json, &format!("invalid line number '{}' (expected positive integer)", pos[1]));
                return 2;
            };
            if line_no == 0 {
                emit_cli_error(want_json, "line number must be >= 1 (1-based)");
                return 2;
            }
            let enable = sub == "enable";
            match rustwin_vram::net_diag::set_hosts_entry_enabled(line_no, enable) {
                Ok(msg) => {
                    if want_json {
                        println!("{{\"ok\":true,\"line\":{line_no},\"enabled\":{enable},\"message\":\"{}\"}}", rustwin_vram::json_escape(&msg));
                    } else {
                        println!("OK: {msg}");
                    }
                    0
                }
                Err(e) => {
                    emit_cli_error(want_json, &e);
                    1
                }
            }
        }
        "add" => {
            if pos.len() < 3 {
                emit_cli_error(want_json, "Usage: rustwin hosts add <ip> <host> [comment] [--json]");
                return 2;
            }
            let ip = pos[1];
            let hostname = pos[2];
            let comment = if pos.len() > 3 { pos[3..].join(" ") } else { String::new() };
            match rustwin_vram::net_diag::add_hosts_entry(ip, hostname, &comment) {
                Ok(msg) => {
                    if want_json {
                        println!(
                            "{{\"ok\":true,\"ip\":\"{}\",\"host\":\"{}\",\"message\":\"{}\"}}",
                            rustwin_vram::json_escape(ip),
                            rustwin_vram::json_escape(hostname),
                            rustwin_vram::json_escape(&msg)
                        );
                    } else {
                        println!("OK: {msg}");
                    }
                    0
                }
                Err(e) => {
                    emit_cli_error(want_json, &e);
                    1
                }
            }
        }
        other => {
            emit_cli_error(
                want_json,
                &format!("Usage: rustwin hosts [list|enable <line>|disable <line>|add <ip> <host> [comment]] [--json] (unknown: {other})"),
            );
            2
        }
    }
}

fn cmd_autoruns(args: &[String]) -> i32 {
    use rustwin_vram::env_autoruns::AutorunRisk;

    let want_json = args.iter().any(|a| a == "--json");
    for a in args {
        if a != "--json" {
            emit_cli_error(want_json, &format!("Usage: rustwin autoruns [--json] (unknown: {a})"));
            return 2;
        }
    }

    let entries = rustwin_vram::env_autoruns::scan_deep_autoruns();
    if want_json {
        println!("{}", rustwin_vram::env_autoruns::autoruns_to_json(&entries));
        return 0;
    }

    let suspicious = entries.iter().filter(|e| e.risk == AutorunRisk::Suspicious).count();
    let warning = entries.iter().filter(|e| e.risk == AutorunRisk::Warning).count();
    let clean = entries.iter().filter(|e| e.risk == AutorunRisk::Clean).count();
    println!(
        "=== RustWin Deep 7-Surface Autoruns Audit ({} entries: {} suspicious, {} warning, {} clean) ===",
        entries.len(),
        suspicious,
        warning,
        clean
    );
    if entries.is_empty() {
        println!("  No autorun entries discovered.");
        return 0;
    }
    println!("  {:<10}  {:<18}  {:<6}  {:<24}  TARGET / REASON", "RISK", "SURFACE", "EXISTS", "NAME");
    for e in &entries {
        let risk_tag = match e.risk {
            AutorunRisk::Suspicious => "SUSPICIOUS",
            AutorunRisk::Warning => "WARNING",
            AutorunRisk::Clean => "CLEAN",
        };
        let exists = match e.target_exists {
            Some(true) => "yes",
            Some(false) => "NO",
            None => "n/a",
        };
        let target = if e.extracted_exe.is_empty() {
            e.command.as_str()
        } else {
            e.extracted_exe.as_str()
        };
        if e.risk_reason.is_empty() {
            println!("  {:<10}  {:<18}  {:<6}  {:<24}  {}", risk_tag, e.surface, exists, e.name, target);
        } else {
            println!(
                "  {:<10}  {:<18}  {:<6}  {:<24}  {} [{}]",
                risk_tag, e.surface, exists, e.name, target, e.risk_reason
            );
        }
    }
    0
}

fn cmd_env(args: &[String]) -> i32 {
    use rustwin_vram::env_autoruns::{EnvScope, delete_user_env_var, env_vars_to_json, list_env_vars, set_user_env_var};

    let want_json = args.iter().any(|a| a == "--json");
    let mut expand_sz = false;
    let mut pos: Vec<&str> = Vec::new();
    for a in args {
        match a.as_str() {
            "--json" => continue,
            "--expand" => {
                expand_sz = true;
                continue;
            }
            s if s.starts_with('-') && (pos.is_empty() || pos[0] != "set" || pos.len() != 2) => {
                emit_cli_error(
                    want_json,
                    &format!("Usage: rustwin env [list [user|system]|set <name> <val> [--expand]|delete <name>] [--json] (unknown flag: {s})"),
                );
                return 2;
            }
            s => pos.push(s),
        }
    }

    let sub = pos.first().copied().unwrap_or("list");
    match sub {
        "list" => {
            if expand_sz || pos.len() > 2 {
                emit_cli_error(want_json, "Usage: rustwin env list [user|system] [--json]");
                return 2;
            }
            let scope_opt = match pos.get(1).copied() {
                None => None,
                Some(raw) => match parse_env_scope_arg(raw) {
                    Some(sc) => sc,
                    None => {
                        emit_cli_error(want_json, &format!("unknown env scope '{raw}' (expected user|system)"));
                        return 2;
                    }
                },
            };
            let entries = match scope_opt {
                Some(sc) => list_env_vars(sc),
                None => {
                    let mut all = list_env_vars(EnvScope::User);
                    all.extend(list_env_vars(EnvScope::System));
                    all
                }
            };
            if want_json {
                println!("{}", env_vars_to_json(&entries));
            } else {
                let scope_label = match scope_opt {
                    Some(sc) => sc.as_str(),
                    None => "user+system",
                };
                println!(
                    "=== RustWin Environment Variables ({scope_label}, {} entries) ===",
                    entries.len()
                );
                println!("  {:<6}  {:<10}  {:<28}  VALUE", "SCOPE", "TYPE", "NAME");
                for e in &entries {
                    let kind = if e.expand_sz { "EXPAND_SZ" } else { "REG_SZ" };
                    println!("  {:<6}  {:<10}  {:<28}  {}", e.scope.as_str(), kind, e.name, e.value);
                }
            }
            0
        }
        "set" => {
            if pos.len() != 3 {
                emit_cli_error(want_json, "Usage: rustwin env set <name> <val> [--expand] [--json]");
                return 2;
            }
            let name = pos[1];
            let value = pos[2];
            match set_user_env_var(name, value, expand_sz) {
                Ok(msg) => {
                    if want_json {
                        println!(
                            "{{\"ok\":true,\"name\":\"{}\",\"expand_sz\":{expand_sz},\"message\":\"{}\"}}",
                            rustwin_vram::json_escape(name),
                            rustwin_vram::json_escape(&msg)
                        );
                    } else {
                        println!("OK: {msg}");
                    }
                    0
                }
                Err(e) => {
                    emit_cli_error(want_json, &e);
                    1
                }
            }
        }
        "delete" => {
            if expand_sz || pos.len() != 2 {
                emit_cli_error(want_json, "Usage: rustwin env delete <name> [--json]");
                return 2;
            }
            let name = pos[1];
            match delete_user_env_var(name) {
                Ok(msg) => {
                    if want_json {
                        println!(
                            "{{\"ok\":true,\"name\":\"{}\",\"message\":\"{}\"}}",
                            rustwin_vram::json_escape(name),
                            rustwin_vram::json_escape(&msg)
                        );
                    } else {
                        println!("OK: {msg}");
                    }
                    0
                }
                Err(e) => {
                    emit_cli_error(want_json, &e);
                    1
                }
            }
        }
        other => {
            emit_cli_error(
                want_json,
                &format!("Usage: rustwin env [list [user|system]|set <name> <val> [--expand]|delete <name>] [--json] (unknown: {other})"),
            );
            2
        }
    }
}

fn cmd_color_pick(args: &[String]) -> i32 {
    let want_json = args.iter().any(|a| a == "--json");
    let mut sample_only = false;
    for a in args {
        match a.as_str() {
            "--json" => {}
            "--sample" => sample_only = true,
            other => {
                emit_cli_error(want_json, &format!("Usage: rustwin color-pick [--sample] [--json] (unknown: {other})"));
                return 2;
            }
        }
    }

    if sample_only {
        return match rustwin_vram::env_autoruns::sample_cursor_color() {
            Ok(color) => {
                if want_json {
                    println!("{}", rustwin_vram::env_autoruns::sampled_color_to_json(&color));
                } else {
                    println!(
                        "Cursor ({}, {}): {} / {} / {} / COLORREF {}",
                        color.x,
                        color.y,
                        color.hex(),
                        color.rgb_css(),
                        color.hsl_css(),
                        color.colorref_hex()
                    );
                }
                0
            }
            Err(e) => {
                emit_cli_error(want_json, &e);
                1
            }
        };
    }

    let exe = rustwin_vram::paths::sibling_exe("rustwin-palette.exe");
    if !exe.is_file() {
        emit_cli_error(want_json, &format!("rustwin-palette.exe not found at {}", exe.display()));
        return 1;
    }
    match Command::new(&exe)
        .arg("--color")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
    {
        Ok(_) => {
            if want_json {
                println!(
                    "{{\"ok\":true,\"launched\":\"{}\",\"mode\":\"color\"}}",
                    rustwin_vram::json_escape(&exe.to_string_lossy())
                );
            } else {
                println!("OK: launched 11x11 Color Picker Loupe (rustwin-palette.exe --color)");
            }
            0
        }
        Err(e) => {
            emit_cli_error(want_json, &format!("failed to launch rustwin-palette.exe --color: {e}"));
            1
        }
    }
}

fn cmd_fs_clean(args: &[String]) -> i32 {
    let want_json = args.iter().any(|a| a == "--json");
    let mut apply = false;
    let mut target_arg: Option<String> = None;

    for a in args {
        match a.as_str() {
            "--json" => {}
            "--apply" => apply = true,
            "--dry-run" => apply = false,
            s if s.starts_with('-') => {
                emit_cli_error(want_json, &format!("Usage: rustwin fs-clean <path> [--apply] [--json] (unknown flag: {s})"));
                return 2;
            }
            s => {
                if target_arg.is_none() {
                    target_arg = Some(s.to_string());
                } else {
                    emit_cli_error(want_json, &format!("Usage: rustwin fs-clean <path> [--apply] [--json] (unexpected argument: {s})"));
                    return 2;
                }
            }
        }
    }

    let Some(raw_target) = target_arg else {
        emit_cli_error(want_json, "Usage: rustwin fs-clean <path> [--apply] [--json]");
        return 2;
    };

    let target_path = if raw_target.starts_with(r"\\")
        || raw_target.starts_with("//")
        || raw_target.starts_with(r"\??\")
    {
        PathBuf::from(&raw_target)
    } else {
        let p = PathBuf::from(&raw_target);
        if p.is_absolute() {
            p
        } else {
            match std::env::current_dir() {
                Ok(cwd) => cwd.join(p),
                Err(_) => p,
            }
        }
    };

    let meta = match fs::symlink_metadata(&target_path) {
        Ok(m) => m,
        Err(e) => {
            emit_cli_error(want_json, &format!("failed to stat '{}': {e}", target_path.display()));
            return 1;
        }
    };
    if meta.file_type().is_symlink() {
        emit_cli_error(want_json, &format!("refusing fs-clean on symlink '{}'", target_path.display()));
        return 1;
    }

    if meta.is_dir() {
        let dry_run = !apply;
        return match rustwin_vram::fs_privacy::sanitize_folder_tracking(&target_path, 10_000, dry_run) {
            Ok((zone_count, clutter_count)) => {
                if want_json {
                    println!("{}", format_folder_clean_json(&target_path, dry_run, zone_count, clutter_count));
                } else {
                    let mode = if dry_run { "DRY-RUN" } else { "APPLIED" };
                    println!("=== RustWin Folder / USB Tracking Sanitizer ({mode}) ===");
                    println!("  Target:                 {}", target_path.display());
                    println!("  Zone.Identifier ADS:    {zone_count}");
                    println!("  Clutter (Thumbs/.DS):   {clutter_count}");
                    if dry_run {
                        println!("  Pass `--apply` to remove detected Zone.Identifier streams and clutter files.");
                    }
                }
                0
            }
            Err(e) => {
                emit_cli_error(want_json, &e);
                1
            }
        };
    }

    if !meta.is_file() {
        emit_cli_error(want_json, &format!("target '{}' is neither a regular file nor a directory", target_path.display()));
        return 1;
    }

    if !apply {
        let ext_lower = target_path
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase)
            .unwrap_or_default();
        let format = match ext_lower.as_str() {
            "jpg" | "jpeg" => "jpeg",
            "png" => "png",
            _ => "other",
        };
        return match rustwin_vram::fs_privacy::list_alternate_streams(&target_path) {
            Ok(streams) => {
                if want_json {
                    println!("{}", format_fs_clean_preview_json(&target_path, format, &streams));
                } else {
                    let zone_n = streams.iter().filter(|s| s.is_zone_identifier).count();
                    println!("=== RustWin File Metadata & ADS Preview (DRY-RUN) ===");
                    println!("  File:          {}", target_path.display());
                    println!(
                        "  Image Strip:   {}",
                        match format {
                            "jpeg" => "JPEG (APP1/EXIF/GPS/XMP, APP12, APP13, COM would be stripped losslessly)",
                            "png" => "PNG (tEXt, zTXt, iTXt, eXIf, tIME, pHYs would be stripped losslessly)",
                            _ => "not JPEG/PNG (ADS-only cleanup)",
                        }
                    );
                    println!("  NTFS ADS:      {} stream(s) ({} Zone.Identifier)", streams.len(), zone_n);
                    for s in &streams {
                        println!(
                            "    - {} ({} bytes{})",
                            s.name,
                            s.size_bytes,
                            if s.is_zone_identifier { ", MOTW" } else { "" }
                        );
                    }
                    println!("  Pass `--apply` to strip metadata and alternate data streams.");
                }
                0
            }
            Err(e) => {
                emit_cli_error(want_json, &e);
                1
            }
        };
    }

    match rustwin_vram::fs_privacy::sanitize_file_metadata(&target_path) {
        Ok(report) => {
            if want_json {
                println!("{}", rustwin_vram::fs_privacy::metadata_report_to_json(&report));
            } else {
                let saved = report.bytes_before.saturating_sub(report.bytes_after);
                println!("=== RustWin File Metadata & ADS Sanitized ===");
                println!("  File:              {}", report.file_path);
                println!("  Format:            {}", report.format);
                println!("  Stripped Segments: {}", report.stripped_segments);
                println!("  ADS Removed:       {}", report.ads_removed);
                println!(
                    "  Size:              {} -> {} (saved {})",
                    format_bytes_human(report.bytes_before),
                    format_bytes_human(report.bytes_after),
                    format_bytes_human(saved)
                );
            }
            0
        }
        Err(e) => {
            emit_cli_error(want_json, &e);
            1
        }
    }
}

fn cmd_fs_traces(args: &[String]) -> i32 {
    let want_json = args.iter().any(|a| a == "--json");
    let mut clean_spec: Option<String> = None;
    let mut apply = false;

    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--json" {
            i += 1;
            continue;
        }
        if a == "--apply" {
            apply = true;
            i += 1;
            continue;
        }
        if a == "--dry-run" {
            apply = false;
            i += 1;
            continue;
        }
        if let Some(val) = a.strip_prefix("--clean=") {
            clean_spec = Some(val.to_string());
            i += 1;
            continue;
        }
        if a == "--clean" {
            let Some(val) = args.get(i + 1) else {
                emit_cli_error(want_json, "missing value for --clean <all|id1,id2>");
                return 2;
            };
            clean_spec = Some(val.clone());
            i += 2;
            continue;
        }
        emit_cli_error(
            want_json,
            &format!("Usage: rustwin fs-traces [--clean <all|id1,id2>] [--apply] [--json] (unknown: {a})"),
        );
        return 2;
    }

    if let Some(spec) = clean_spec {
        let ids = match parse_trace_clean_ids(&spec) {
            Ok(v) => v,
            Err(e) => {
                emit_cli_error(want_json, &e);
                return 2;
            }
        };
        let id_refs: Vec<&str> = ids.iter().map(String::as_str).collect();
        let dry_run = !apply;
        return match rustwin_vram::fs_privacy::clean_windows_fs_traces(&id_refs, dry_run) {
            Ok(res) => {
                if want_json {
                    println!("{}", format_trace_clean_json(dry_run, &res));
                } else {
                    let mode = if dry_run { "DRY-RUN" } else { "APPLIED" };
                    println!("=== RustWin Windows Privacy Traces Clean ({mode}) ===");
                    println!(
                        "  Items: {} | Reclaimed: {} | Skipped/Locked: {}",
                        res.cleaned_items,
                        format_bytes_human(res.reclaimed_bytes),
                        res.skipped_locked
                    );
                    for note in &res.notes {
                        println!("  - {note}");
                    }
                    if dry_run {
                        println!("  Pass `--apply` to execute trace cleanup.");
                    }
                }
                0
            }
            Err(e) => {
                emit_cli_error(want_json, &e);
                if e.starts_with("unknown privacy trace category") { 2 } else { 1 }
            }
        };
    }

    let cats = rustwin_vram::fs_privacy::scan_windows_fs_traces();
    if want_json {
        println!("{}", rustwin_vram::fs_privacy::traces_to_json(&cats));
        return 0;
    }

    let total_items: usize = cats.iter().map(|c| c.item_count).sum();
    let total_bytes: u64 = cats.iter().map(|c| c.total_bytes).sum();
    println!(
        "=== RustWin Windows Explorer & FS Privacy Traces ({} items, {}) ===",
        total_items,
        format_bytes_human(total_bytes)
    );
    println!("  {:<16}  {:>7}  {:>11}  CATEGORY / DETAIL", "ID", "COUNT", "SIZE");
    for c in &cats {
        println!(
            "  {:<16}  {:>7}  {:>11}  {} — {}",
            c.id,
            c.item_count,
            format_bytes_human(c.total_bytes),
            c.title_en,
            c.detail
        );
    }
    println!("\n  Dry-run cleanup: rustwin fs-traces --clean all (add `--apply` to commit).");
    0
}

fn cmd_shred(args: &[String]) -> i32 {
    let want_json = args.iter().any(|a| a == "--json");
    let mut confirmed = false;
    let mut target: Option<String> = None;

    for a in args {
        match a.as_str() {
            "--json" => {}
            "--confirm" => confirmed = true,
            s if s.starts_with('-') => {
                emit_cli_error(want_json, &format!("Usage: rustwin shred <path> [--confirm] [--json] (unknown flag: {s})"));
                return 2;
            }
            s => {
                if target.is_none() {
                    target = Some(s.to_string());
                } else {
                    emit_cli_error(want_json, &format!("Usage: rustwin shred <path> [--confirm] [--json] (unexpected argument: {s})"));
                    return 2;
                }
            }
        }
    }

    let Some(path_str) = target else {
        emit_cli_error(want_json, "Usage: rustwin shred <path> [--confirm] [--json]");
        return 2;
    };

    match rustwin_vram::fs_privacy::shred_file_honest(std::path::Path::new(&path_str), confirmed) {
        Ok(report) => {
            if want_json {
                println!("{}", rustwin_vram::fs_privacy::shred_report_to_json(&report));
            } else {
                let media = match report.media_is_ssd {
                    Some(true) => "SSD/NVMe",
                    Some(false) => "HDD",
                    None => "Unknown",
                };
                println!(
                    "OK: Shredded '{}' ({} overwritten with CSPRNG, media={media})",
                    report.path,
                    format_bytes_human(report.bytes_overwritten)
                );
                println!("  EN: {}", report.honest_note_en);
                println!("  RU: {}", report.honest_note_ru);
            }
            0
        }
        Err(e) => {
            if !confirmed {
                let msg = format!("{e}. Pass `--confirm` to permanently overwrite and unlink this file.");
                if want_json {
                    println!(
                        "{{\"ok\":false,\"confirmed\":false,\"error\":\"{}\"}}",
                        rustwin_vram::json_escape(&msg)
                    );
                } else {
                    eprintln!("REFUSED: {msg}");
                }
                2
            } else {
                if want_json {
                    println!(
                        "{{\"ok\":false,\"confirmed\":true,\"error\":\"{}\"}}",
                        rustwin_vram::json_escape(&e)
                    );
                } else {
                    eprintln!("ERROR: {e}");
                }
                1
            }
        }
    }
}

fn cmd_usb_guard(args: &[String]) -> i32 {
    let want_json = args.iter().any(|a| a == "--json");
    let mut pos: Vec<&str> = Vec::new();
    for a in args {
        if a == "--json" {
            continue;
        }
        if a.starts_with('-') {
            emit_cli_error(
                want_json,
                &format!("Usage: rustwin usb-guard [status|autorun <block|allow>|readonly <on|off>|eject <letter>] [--json] (unknown flag: {a})"),
            );
            return 2;
        }
        pos.push(a.as_str());
    }

    let sub = pos.first().copied().unwrap_or("status");
    match sub {
        "status" => {
            if pos.len() > 1 {
                emit_cli_error(want_json, "Usage: rustwin usb-guard status [--json]");
                return 2;
            }
            let posture = rustwin_vram::fs_privacy::scan_disk_and_usb_security();
            if want_json {
                println!("{}", rustwin_vram::fs_privacy::usb_security_to_json(&posture));
                return 0;
            }
            let yn = |b: bool| if b { "yes" } else { "no" };
            println!("=== RustWin USB & Disk Security Guard ===");
            println!("  AutoRun Blocked (HKCU): {}", yn(posture.autorun_blocked_hkcu));
            println!("  AutoRun Blocked (HKLM): {}", yn(posture.autorun_blocked_hklm));
            println!(
                "  USB Write-Protect:      {}",
                if posture.usb_write_protect { "ON (read-only)" } else { "OFF (read/write)" }
            );
            println!("  USBSTOR Driver Enabled: {}", yn(posture.usbstor_enabled));
            println!("  USB Device History:     {} device(s)", posture.usb_history_count);
            println!("\n  Mounted Drives ({}):", posture.drives.len());
            println!(
                "  {:<5}  {:<15}  {:<8}  {:<7}  {:<5}  {:<3}  {:<11}  {:>15}  LABEL",
                "DRIVE", "KIND", "BUS", "FS", "MEDIA", "RO", "BITLOCKER", "FREE / TOTAL"
            );
            for d in &posture.drives {
                let media = match d.is_ssd {
                    Some(true) => "SSD",
                    Some(false) => "HDD",
                    None => "?",
                };
                let bus = if d.bus_type.is_empty() {
                    "Unknown"
                } else {
                    d.bus_type.as_str()
                };
                let ro = if d.read_only_volume { "yes" } else { "no" };
                let cap = if d.total_gb > 0.0 {
                    format!("{:.1}/{:.1} GB", d.free_gb, d.total_gb)
                } else {
                    "-".to_string()
                };
                println!(
                    "  {:<5}  {:<15}  {:<8}  {:<7}  {:<5}  {:<3}  {:<11}  {:>15}  {}",
                    d.letter, d.drive_kind, bus, d.filesystem, media, ro, d.bitlocker_status, cap, d.label
                );
            }
            0
        }
        "autorun" => {
            if pos.len() != 2 {
                emit_cli_error(want_json, "Usage: rustwin usb-guard autorun <block|allow> [--json]");
                return 2;
            }
            let block = match pos[1].to_ascii_lowercase().as_str() {
                "block" => true,
                "allow" => false,
                other => {
                    emit_cli_error(want_json, &format!("invalid autorun mode '{other}' (expected block|allow)"));
                    return 2;
                }
            };
            match rustwin_vram::fs_privacy::set_usb_autorun_guard(block) {
                Ok(msg) => {
                    if want_json {
                        println!("{{\"ok\":true,\"autorun_blocked\":{block},\"message\":\"{}\"}}", rustwin_vram::json_escape(&msg));
                    } else {
                        println!("OK: {msg}");
                    }
                    0
                }
                Err(e) => {
                    emit_cli_error(want_json, &e);
                    1
                }
            }
        }
        "readonly" => {
            if pos.len() != 2 {
                emit_cli_error(want_json, "Usage: rustwin usb-guard readonly <on|off> [--json]");
                return 2;
            }
            let read_only = match pos[1].to_ascii_lowercase().as_str() {
                "on" => true,
                "off" => false,
                other => {
                    emit_cli_error(want_json, &format!("invalid readonly mode '{other}' (expected on|off)"));
                    return 2;
                }
            };
            match rustwin_vram::fs_privacy::set_usb_write_protect(read_only) {
                Ok(msg) => {
                    if want_json {
                        println!("{{\"ok\":true,\"usb_write_protect\":{read_only},\"message\":\"{}\"}}", rustwin_vram::json_escape(&msg));
                    } else {
                        println!("OK: {msg}");
                    }
                    0
                }
                Err(e) => {
                    emit_cli_error(want_json, &e);
                    1
                }
            }
        }
        "eject" => {
            if pos.len() != 2 {
                emit_cli_error(want_json, "Usage: rustwin usb-guard eject <letter> [--json]");
                return 2;
            }
            let Some(letter) = parse_drive_letter_arg(pos[1]) else {
                emit_cli_error(want_json, &format!("invalid drive letter '{}' (expected e.g. F or F:)", pos[1]));
                return 2;
            };
            match rustwin_vram::fs_privacy::safe_eject_removable_drive(letter) {
                Ok(msg) => {
                    if want_json {
                        println!("{{\"ok\":true,\"drive\":\"{letter}:\",\"message\":\"{}\"}}", rustwin_vram::json_escape(&msg));
                    } else {
                        println!("OK: {msg}");
                    }
                    0
                }
                Err(e) => {
                    emit_cli_error(want_json, &e);
                    1
                }
            }
        }
        other => {
            emit_cli_error(
                want_json,
                &format!("Usage: rustwin usb-guard [status|autorun <block|allow>|readonly <on|off>|eject <letter>] [--json] (unknown: {other})"),
            );
            2
        }
    }
}

fn cmd_fs_inspect(args: &[String]) -> i32 {
    let want_json = args.iter().any(|a| a == "--json");
    let mut target_arg: Option<String> = None;

    for a in args {
        match a.as_str() {
            "--json" => {}
            s if s.starts_with('-') => {
                emit_cli_error(
                    want_json,
                    &format!("Usage: rustwin fs-inspect <path> [--json] (unknown flag: {s})"),
                );
                return 2;
            }
            s => {
                if target_arg.is_none() {
                    target_arg = Some(s.to_string());
                } else {
                    emit_cli_error(
                        want_json,
                        &format!("Usage: rustwin fs-inspect <path> [--json] (unexpected argument: {s})"),
                    );
                    return 2;
                }
            }
        }
    }

    let Some(raw_target) = target_arg else {
        emit_cli_error(want_json, "Usage: rustwin fs-inspect <path> [--json]");
        return 2;
    };

    let target_path = resolve_cli_local_path(&raw_target);
    match rustwin_vram::fs_privacy::inspect_file_privacy(&target_path) {
        Ok(info) => {
            if want_json {
                println!("{}", rustwin_vram::fs_privacy::file_inspection_to_json(&info));
            } else {
                let zone_n = info.ads_streams.iter().filter(|s| s.is_zone_identifier).count();
                println!("=== RustWin File Privacy Inspection (Read-Only) ===");
                println!("  File:                {}", info.path);
                println!("  Format:              {}", info.format);
                println!("  Strippable Segments: {}", info.strippable_segments);
                println!(
                    "  NTFS ADS Streams:    {} ({} Zone.Identifier)",
                    info.ads_streams.len(),
                    zone_n
                );
                for s in &info.ads_streams {
                    println!(
                        "    - {} ({} bytes{})",
                        s.name,
                        s.size_bytes,
                        if s.is_zone_identifier { ", MOTW" } else { "" }
                    );
                }
                if !info.container_warning_en.is_empty() || !info.container_warning_ru.is_empty() {
                    println!("  Container Warning (EN): {}", info.container_warning_en);
                    println!("  Container Warning (RU): {}", info.container_warning_ru);
                }
            }
            0
        }
        Err(e) => {
            emit_cli_error(want_json, &e);
            1
        }
    }
}

fn cmd_volume_audit(args: &[String]) -> i32 {
    let want_json = args.iter().any(|a| a == "--json");
    let parsed = match parse_volume_audit_args(args) {
        Ok(p) => p,
        Err(e) => {
            emit_cli_error(want_json, &e);
            return 2;
        }
    };

    match rustwin_vram::fs_privacy::scan_volume_after_date(
        parsed.drive,
        &parsed.after_ymd,
        parsed.max_hits,
    ) {
        Ok(report) => {
            if parsed.want_json {
                println!("{}", rustwin_vram::fs_privacy::volume_cutoff_to_json(&report));
            } else {
                let usn_label = match report.usn_active {
                    Some(true) => "ACTIVE",
                    Some(false) => "INACTIVE",
                    None => "UNKNOWN (requires Admin)",
                };
                let media_label = match report.media_is_ssd {
                    Some(true) => "SSD",
                    Some(false) => "HDD",
                    None => "Unknown",
                };
                println!(
                    "=== RustWin Volume Date-Cutoff Audit ({} after {}) ===",
                    report.drive, report.cutoff_ymd
                );
                println!(
                    "  Media: {} | NTFS $UsnJrnl: {} | Total Hit Size: {}",
                    media_label,
                    usn_label,
                    format_bytes_human(report.total_hit_bytes)
                );
                println!("\n  Post-Cutoff Items ({}):", report.hits.len());
                if report.hits.is_empty() {
                    println!("    (none)");
                } else {
                    println!(
                        "    {:<4}  {:<10}  {:<10}  {:>11}  PATH",
                        "TYPE", "CREATED", "MODIFIED", "SIZE"
                    );
                    for h in &report.hits {
                        println!(
                            "    {:<4}  {:<10}  {:<10}  {:>11}  {}",
                            if h.is_dir { "DIR" } else { "FILE" },
                            h.created_ymd,
                            h.modified_ymd,
                            format_bytes_human(h.size_bytes),
                            h.path
                        );
                    }
                }
                println!(
                    "\n  $Recycle.Bin Post-Cutoff Hits ({}):",
                    report.recycle_bin_hits.len()
                );
                if report.recycle_bin_hits.is_empty() {
                    println!("    (none)");
                } else {
                    println!(
                        "    {:<4}  {:<10}  {:<10}  {:>11}  PATH",
                        "TYPE", "CREATED", "MODIFIED", "SIZE"
                    );
                    for h in &report.recycle_bin_hits {
                        println!(
                            "    {:<4}  {:<10}  {:<10}  {:>11}  {}",
                            if h.is_dir { "DIR" } else { "FILE" },
                            h.created_ymd,
                            h.modified_ymd,
                            format_bytes_human(h.size_bytes),
                            h.path
                        );
                    }
                }
            }
            0
        }
        Err(e) => {
            emit_cli_error(parsed.want_json, &e);
            1
        }
    }
}

fn cmd_volume_purge(args: &[String]) -> i32 {
    let want_json = args.iter().any(|a| a == "--json");
    let parsed = match parse_volume_purge_args(args) {
        Ok(p) => p,
        Err(e) => {
            emit_cli_error(want_json, &e);
            return 2;
        }
    };

    match rustwin_vram::fs_privacy::purge_volume_after_date(
        parsed.drive,
        &parsed.after_ymd,
        parsed.opts,
        parsed.confirmed,
    ) {
        Ok(report) => {
            if parsed.want_json {
                println!("{}", rustwin_vram::fs_privacy::volume_purge_to_json(&report));
            } else {
                println!(
                    "=== RustWin Volume Date-Cutoff Purge ({} after {}) ===",
                    report.drive, report.cutoff_ymd
                );
                println!("  Removed Items:           {}", report.removed_items);
                println!("  Removed $Recycle.Bin:    {}", report.removed_recycle_entries);
                println!(
                    "  Bytes Removed:           {}",
                    format_bytes_human(report.bytes_removed)
                );
                println!(
                    "  NTFS $UsnJrnl Deleted:   {}",
                    if report.usn_deleted { "yes" } else { "no" }
                );
                println!("  MFT Slots Scrubbed:      {}", report.mft_slots_scrubbed);
                println!(
                    "  SSD TRIM Executed:       {}",
                    if report.trim_executed { "yes" } else { "no" }
                );
                println!(
                    "  Free Space Wiped:        {}",
                    if report.free_space_wiped { "yes" } else { "no" }
                );
                println!("  Honest Note (EN): {}", report.honest_note_en);
                println!("  Honest Note (RU): {}", report.honest_note_ru);
            }
            0
        }
        Err(e) => {
            if !parsed.confirmed {
                let preview = format!(
                    "rustwin volume-audit {}: --after {}",
                    parsed.drive, parsed.after_ymd
                );
                let msg = format!(
                    "{e}. Preview targets first with `{preview}`, then re-run with `--confirm` to permanently purge post-cutoff items."
                );
                if parsed.want_json {
                    println!(
                        "{{\"ok\":false,\"confirmed\":false,\"drive\":\"{}:\",\"cutoff_ymd\":\"{}\",\"preview_cmd\":\"{}\",\"error\":\"{}\"}}",
                        parsed.drive,
                        rustwin_vram::json_escape(&parsed.after_ymd),
                        rustwin_vram::json_escape(&preview),
                        rustwin_vram::json_escape(&msg)
                    );
                } else {
                    eprintln!("REFUSED: {msg}");
                }
                2
            } else {
                if parsed.want_json {
                    println!(
                        "{{\"ok\":false,\"confirmed\":true,\"drive\":\"{}:\",\"cutoff_ymd\":\"{}\",\"error\":\"{}\"}}",
                        parsed.drive,
                        rustwin_vram::json_escape(&parsed.after_ymd),
                        rustwin_vram::json_escape(&e)
                    );
                } else {
                    eprintln!("ERROR: {e}");
                }
                1
            }
        }
    }
}

fn cmd_volume_sanitize(args: &[String]) -> i32 {
    let want_json = args.iter().any(|a| a == "--json");
    let parsed = match parse_volume_sanitize_args(args) {
        Ok(p) => p,
        Err(e) => {
            emit_cli_error(want_json, &e);
            return 2;
        }
    };

    match rustwin_vram::fs_privacy::sanitize_volume_privacy(
        parsed.drive,
        parsed.opts,
        parsed.confirmed,
    ) {
        Ok(report) => {
            if parsed.want_json {
                println!("{}", rustwin_vram::fs_privacy::volume_purge_to_json(&report));
            } else {
                println!(
                    "=== RustWin Volume Privacy Sanitization ({}) ===",
                    report.drive
                );
                println!("  ADS / Clutter Removed:   {}", report.removed_items);
                println!(
                    "  NTFS $UsnJrnl Deleted:   {}",
                    if report.usn_deleted { "yes" } else { "no" }
                );
                println!("  MFT Slots Scrubbed:      {}", report.mft_slots_scrubbed);
                println!(
                    "  SSD TRIM Executed:       {}",
                    if report.trim_executed { "yes" } else { "no" }
                );
                println!(
                    "  Free Space Wiped:        {}",
                    if report.free_space_wiped { "yes" } else { "no" }
                );
                println!("  Honest Note (EN): {}", report.honest_note_en);
                println!("  Honest Note (RU): {}", report.honest_note_ru);
            }
            0
        }
        Err(e) => {
            if !parsed.confirmed {
                let msg = format!(
                    "{e}. Planned non-destructive sanitization on {}: (usn={}, mft_scrub={}, trim={}, wipe_free_space={}). Pass `--confirm` to execute.",
                    parsed.drive,
                    parsed.opts.delete_usn,
                    parsed.opts.scrub_mft_slots,
                    parsed.opts.run_trim,
                    parsed.opts.wipe_free_space
                );
                if parsed.want_json {
                    println!(
                        "{{\"ok\":false,\"confirmed\":false,\"drive\":\"{}:\",\"delete_usn\":{},\"scrub_mft_slots\":{},\"run_trim\":{},\"wipe_free_space\":{},\"error\":\"{}\"}}",
                        parsed.drive,
                        parsed.opts.delete_usn,
                        parsed.opts.scrub_mft_slots,
                        parsed.opts.run_trim,
                        parsed.opts.wipe_free_space,
                        rustwin_vram::json_escape(&msg)
                    );
                } else {
                    eprintln!("REFUSED: {msg}");
                }
                2
            } else {
                if parsed.want_json {
                    println!(
                        "{{\"ok\":false,\"confirmed\":true,\"drive\":\"{}:\",\"error\":\"{}\"}}",
                        parsed.drive,
                        rustwin_vram::json_escape(&e)
                    );
                } else {
                    eprintln!("ERROR: {e}");
                }
                1
            }
        }
    }
}

fn cmd_usn(args: &[String]) -> i32 {
    let want_json = args.iter().any(|a| a == "--json");
    let parsed = match parse_usn_args(args) {
        Ok(p) => p,
        Err(e) => {
            emit_cli_error(want_json, &e);
            return 2;
        }
    };

    match parsed.action {
        UsnCliAction::Status => match rustwin_vram::fs_privacy::query_usn_journal(parsed.drive) {
            Ok(status) => {
                if parsed.want_json {
                    println!("{}", rustwin_vram::fs_privacy::usn_status_to_json(&status));
                } else {
                    println!("=== RustWin NTFS $UsnJrnl Status ({}) ===", status.drive);
                    println!("  Active:      {}", if status.active { "YES" } else { "NO" });
                    if status.active {
                        println!("  Journal ID:  0x{:016X}", status.journal_id);
                        println!("  Max Size:    {}", format_bytes_human(status.max_size_bytes));
                        println!("  Next USN:    {}", status.next_usn);
                    }
                    println!("  Note:        {}", status.note);
                }
                0
            }
            Err(e) => {
                emit_cli_error(parsed.want_json, &e);
                1
            }
        },
        UsnCliAction::Delete => {
            match rustwin_vram::fs_privacy::delete_usn_journal(parsed.drive, parsed.confirmed) {
                Ok(msg) => {
                    if parsed.want_json {
                        println!(
                            "{{\"ok\":true,\"drive\":\"{}:\",\"message\":\"{}\"}}",
                            parsed.drive,
                            rustwin_vram::json_escape(&msg)
                        );
                    } else {
                        println!("OK: {msg}");
                    }
                    0
                }
                Err(e) => {
                    if !parsed.confirmed {
                        let msg = format!(
                            "{e}. Pass `--confirm` to delete NTFS $UsnJrnl on {}:. Check status first with `rustwin usn {}: status`.",
                            parsed.drive, parsed.drive
                        );
                        if parsed.want_json {
                            println!(
                                "{{\"ok\":false,\"confirmed\":false,\"drive\":\"{}:\",\"error\":\"{}\"}}",
                                parsed.drive,
                                rustwin_vram::json_escape(&msg)
                            );
                        } else {
                            eprintln!("REFUSED: {msg}");
                        }
                        2
                    } else {
                        if parsed.want_json {
                            println!(
                                "{{\"ok\":false,\"confirmed\":true,\"drive\":\"{}:\",\"error\":\"{}\"}}",
                                parsed.drive,
                                rustwin_vram::json_escape(&e)
                            );
                        } else {
                            eprintln!("ERROR: {e}");
                        }
                        1
                    }
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum BuildCliAction {
    Doctor,
    Init(PathBuf),
    Compile {
        input: PathBuf,
        output: Option<PathBuf>,
        release: bool,
        run: bool,
        static_crt: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct BuildCliArgs {
    action: BuildCliAction,
    want_json: bool,
}

fn parse_build_args(args: &[String]) -> Result<BuildCliArgs, String> {
    let mut want_json = false;
    let mut doctor = false;
    let mut init = false;
    let mut init_dir: Option<PathBuf> = None;
    let mut release = false;
    let mut run = false;
    let mut static_crt = true;
    let mut output: Option<PathBuf> = None;
    let mut positional: Option<PathBuf> = None;

    let mut i = 0usize;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "--json" => {
                want_json = true;
                i += 1;
            }
            "--doctor" => {
                doctor = true;
                i += 1;
            }
            "--release" | "-r" => {
                release = true;
                i += 1;
            }
            "--run" => {
                run = true;
                i += 1;
            }
            "--dynamic-crt" => {
                static_crt = false;
                i += 1;
            }
            "--static-crt" => {
                static_crt = true;
                i += 1;
            }
            "--init" => {
                init = true;
                if let Some(next) = args.get(i + 1)
                    && !next.starts_with('-')
                {
                    if init_dir.is_some() {
                        return Err("--init accepts at most one directory path".into());
                    }
                    init_dir = Some(PathBuf::from(next));
                    i += 2;
                } else {
                    i += 1;
                }
            }
            "-o" | "--out" | "--output" => {
                let Some(val) = args.get(i + 1) else {
                    return Err("missing value for -o <out.exe>".into());
                };
                if val.trim().is_empty() || val.starts_with('-') {
                    return Err(format!("invalid output path '{val}' for -o"));
                }
                output = Some(PathBuf::from(val));
                i += 2;
            }
            _ => {
                if let Some(val) = a.strip_prefix("--init=") {
                    init = true;
                    let trimmed = val.trim();
                    if !trimmed.is_empty() {
                        if init_dir.is_some() {
                            return Err("--init accepts at most one directory path".into());
                        }
                        init_dir = Some(PathBuf::from(trimmed));
                    }
                    i += 1;
                } else if let Some(val) = a
                    .strip_prefix("-o=")
                    .or_else(|| a.strip_prefix("--out="))
                    .or_else(|| a.strip_prefix("--output="))
                {
                    let trimmed = val.trim();
                    if trimmed.is_empty() {
                        return Err("missing value for -o=<out.exe>".into());
                    }
                    output = Some(PathBuf::from(trimmed));
                    i += 1;
                } else if a.starts_with('-') {
                    return Err(format!(
                        "Usage: rustwin build [file|dir] [-o out.exe] [--release] [--run] [--doctor] [--init [dir]] [--json] (unknown flag: {a})"
                    ));
                } else if positional.is_none() {
                    positional = Some(PathBuf::from(a));
                    i += 1;
                } else {
                    return Err(format!("unexpected extra argument '{a}'"));
                }
            }
        }
    }

    if doctor && init {
        return Err("cannot combine --doctor with --init".into());
    }
    if doctor {
        if output.is_some() || release || run || positional.is_some() {
            return Err("--doctor cannot be combined with build inputs or compile flags".into());
        }
        return Ok(BuildCliArgs {
            action: BuildCliAction::Doctor,
            want_json,
        });
    }
    if init {
        if output.is_some() || release || run {
            return Err("--init cannot be combined with -o, --release, or --run".into());
        }
        let dir = match (init_dir, positional) {
            (Some(_), Some(_)) => return Err("--init accepts at most one directory path".into()),
            (Some(d), None) | (None, Some(d)) => d,
            (None, None) => PathBuf::from("."),
        };
        return Ok(BuildCliArgs {
            action: BuildCliAction::Init(dir),
            want_json,
        });
    }

    Ok(BuildCliArgs {
        action: BuildCliAction::Compile {
            input: positional.unwrap_or_else(|| PathBuf::from(".")),
            output,
            release,
            run,
            static_crt,
        },
        want_json,
    })
}

fn cmd_build(args: &[String]) -> i32 {
    let want_json = args.iter().any(|a| a == "--json");
    let parsed = match parse_build_args(args) {
        Ok(p) => p,
        Err(e) => {
            emit_cli_error(want_json, &e);
            return 2;
        }
    };

    match parsed.action {
        BuildCliAction::Doctor => {
            let report = rustwin_vram::builder::detect_toolchains();
            if parsed.want_json {
                println!("{}", report.to_json());
            } else {
                println!("=== RustWin Native Zero-CMake Builder Doctor ===");
                println!("  Status:   {}", report.summary_line(false));
                if let Some(ref m) = report.msvc {
                    println!("  MSVC:     {} ({})", m.version, m.cl_exe.display());
                    println!("  Linker:   {}", m.link_exe.display());
                    println!(
                        "  WinSDK:   {} ({} include dirs, {} lib dirs)",
                        m.windows_sdk_version.as_deref().unwrap_or("MISSING"),
                        m.include_dirs.len(),
                        m.lib_dirs.len()
                    );
                } else {
                    println!("  MSVC:     not found");
                }
                let fmt_opt = |p: &Option<PathBuf>| {
                    p.as_ref()
                        .map_or_else(|| "not found".into(), |pb| pb.display().to_string())
                };
                println!("  clang++:  {}", fmt_opt(&report.clang_pp));
                println!("  clang:    {}", fmt_opt(&report.clang));
                println!("  g++:      {}", fmt_opt(&report.gpp));
                println!("  gcc:      {}", fmt_opt(&report.gcc));
                println!("  rustc:    {}", fmt_opt(&report.rustc));
                println!("  cargo:    {}", fmt_opt(&report.cargo));
                println!("  ninja:    {}", fmt_opt(&report.ninja));
                println!(
                    "  cmake:    {}",
                    report.cmake.as_ref().map_or_else(
                        || "not found (not needed for rustwin build)".into(),
                        |p| p.display().to_string()
                    )
                );
            }
            if report.has_c_cpp_compiler() || report.has_rust() {
                0
            } else {
                1
            }
        }
        BuildCliAction::Init(dir) => match rustwin_vram::builder::init_rustbuild_project(&dir) {
            Ok(manifest) => {
                if parsed.want_json {
                    println!(
                        "{{\"ok\":true,\"manifest\":\"{}\"}}",
                        rustwin_vram::json_escape(&manifest.to_string_lossy())
                    );
                } else {
                    println!(
                        "OK: initialized zero-CMake project at {}",
                        manifest.display()
                    );
                    println!(
                        "    Build & run with: rustwin build \"{}\" --release --run",
                        dir.display()
                    );
                }
                0
            }
            Err(e) => {
                emit_cli_error(parsed.want_json, &e);
                1
            }
        },
        BuildCliAction::Compile {
            input,
            output,
            release,
            run,
            static_crt,
        } => {
            let opts = rustwin_vram::builder::BuildOptions {
                input,
                output,
                release,
                run,
                static_crt,
            };
            match rustwin_vram::builder::run_build(&opts) {
                Ok(res) => {
                    if parsed.want_json {
                        println!("{}", res.to_json());
                    } else {
                        println!(
                            "OK: built {} ({}, {}, {} ms)",
                            res.output_exe.display(),
                            res.compiler_used,
                            res.language,
                            res.elapsed_ms
                        );
                        if !res.compiler_stderr.is_empty() {
                            eprintln!("{}", res.compiler_stderr);
                        }
                        if let Some(code) = res.run_exit_code {
                            if let Some(ref so) = res.run_stdout
                                && !so.is_empty()
                            {
                                print!("{so}");
                            }
                            if let Some(ref se) = res.run_stderr
                                && !se.is_empty()
                            {
                                eprint!("{se}");
                            }
                            println!("--- process exited with code {code} ---");
                        }
                    }
                    res.run_exit_code.unwrap_or(0)
                }
                Err(e) => {
                    emit_cli_error(parsed.want_json, &e);
                    1
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct HashCliArgs {
    file: PathBuf,
    verify: Option<String>,
    want_json: bool,
}

fn parse_hash_args(args: &[String]) -> Result<HashCliArgs, String> {
    let mut file: Option<PathBuf> = None;
    let mut verify: Option<String> = None;
    let mut want_json = false;
    let mut i = 0usize;

    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "--json" => {
                want_json = true;
                i += 1;
            }
            "--verify" | "-v" => {
                let Some(val) = args.get(i + 1) else {
                    return Err("missing value for --verify <sha256-hex>".into());
                };
                if val.trim().is_empty() || val.starts_with('-') {
                    return Err(format!("invalid SHA-256 value '{val}' for --verify"));
                }
                verify = Some(val.trim().to_string());
                i += 2;
            }
            _ => {
                if let Some(val) = a.strip_prefix("--verify=") {
                    let trimmed = val.trim();
                    if trimmed.is_empty() {
                        return Err("missing value for --verify=<sha256-hex>".into());
                    }
                    verify = Some(trimmed.to_string());
                    i += 1;
                } else if a.starts_with('-') {
                    return Err(format!(
                        "Usage: rustwin hash <file> [--verify <hex>] [--json] (unknown flag: {a})"
                    ));
                } else if file.is_none() {
                    file = Some(PathBuf::from(a));
                    i += 1;
                } else {
                    return Err(format!("unexpected extra argument '{a}'"));
                }
            }
        }
    }

    let Some(file) = file else {
        return Err("Usage: rustwin hash <file> [--verify <hex>] [--json]".into());
    };
    Ok(HashCliArgs {
        file,
        verify,
        want_json,
    })
}

fn cmd_hash(args: &[String]) -> i32 {
    let want_json = args.iter().any(|a| a == "--json");
    let parsed = match parse_hash_args(args) {
        Ok(p) => p,
        Err(e) => {
            emit_cli_error(want_json, &e);
            return 2;
        }
    };

    let (digest, bytes) = match rustwin_vram::native_tools::sha256_file_streaming(&parsed.file) {
        Ok(r) => r,
        Err(e) => {
            emit_cli_error(parsed.want_json, &e);
            return 1;
        }
    };

    if let Some(ref expected) = parsed.verify {
        let matched = match rustwin_vram::native_tools::sha256_verify_hex_ct(&digest, expected) {
            Ok(v) => v,
            Err(e) => {
                emit_cli_error(parsed.want_json, &e);
                return 2;
            }
        };
        if parsed.want_json {
            println!(
                "{}",
                rustwin_vram::native_tools::hash_result_to_json(
                    &parsed.file,
                    &digest,
                    bytes,
                    Some(expected),
                    Some(matched)
                )
            );
        } else if matched {
            println!(
                "MATCH  {digest}  {} ({})",
                parsed.file.display(),
                rustwin_vram::native_tools::format_bytes_human(bytes)
            );
        } else {
            eprintln!(
                "MISMATCH  {} ({})",
                parsed.file.display(),
                rustwin_vram::native_tools::format_bytes_human(bytes)
            );
            eprintln!("  actual:   {digest}");
            eprintln!("  expected: {}", expected.trim().to_ascii_lowercase());
        }
        return i32::from(!matched);
    }

    if parsed.want_json {
        println!(
            "{}",
            rustwin_vram::native_tools::hash_result_to_json(
                &parsed.file,
                &digest,
                bytes,
                None,
                None
            )
        );
    } else {
        println!(
            "{digest}  {} ({})",
            parsed.file.display(),
            rustwin_vram::native_tools::format_bytes_human(bytes)
        );
    }
    0
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DuCliArgs {
    dir: PathBuf,
    top: usize,
    want_json: bool,
}

fn parse_du_top(raw: &str) -> Result<usize, String> {
    let n = raw
        .trim()
        .parse::<usize>()
        .map_err(|_| format!("invalid --top value '{raw}' (expected integer 1..=10000)"))?;
    if !(1..=10_000).contains(&n) {
        return Err(format!("--top {n} out of range (expected 1..=10000)"));
    }
    Ok(n)
}

fn parse_du_args(args: &[String]) -> Result<DuCliArgs, String> {
    let mut dir: Option<PathBuf> = None;
    let mut top = 20usize;
    let mut want_json = false;
    let mut i = 0usize;

    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "--json" => {
                want_json = true;
                i += 1;
            }
            "--top" | "-n" => {
                let Some(val) = args.get(i + 1) else {
                    return Err("missing value for --top <N>".into());
                };
                top = parse_du_top(val)?;
                i += 2;
            }
            _ => {
                if let Some(val) = a.strip_prefix("--top=") {
                    top = parse_du_top(val)?;
                    i += 1;
                } else if a.starts_with('-') {
                    return Err(format!(
                        "Usage: rustwin du [dir] [--top N] [--json] (unknown flag: {a})"
                    ));
                } else if dir.is_none() {
                    dir = Some(PathBuf::from(a));
                    i += 1;
                } else {
                    return Err(format!("unexpected extra argument '{a}'"));
                }
            }
        }
    }

    Ok(DuCliArgs {
        dir: dir.unwrap_or_else(|| PathBuf::from(".")),
        top,
        want_json,
    })
}

fn cmd_du(args: &[String]) -> i32 {
    let want_json = args.iter().any(|a| a == "--json");
    let parsed = match parse_du_args(args) {
        Ok(p) => p,
        Err(e) => {
            emit_cli_error(want_json, &e);
            return 2;
        }
    };

    match rustwin_vram::native_tools::disk_usage_summary(&parsed.dir, parsed.top) {
        Ok(report) => {
            if parsed.want_json {
                println!("{}", report.to_json());
            } else {
                print!("{}", report.format_table());
            }
            0
        }
        Err(e) => {
            emit_cli_error(parsed.want_json, &e);
            1
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FindCliArgs {
    pattern: String,
    dir: PathBuf,
    search_text: bool,
    exts: Vec<String>,
    max_results: usize,
    want_json: bool,
}

fn parse_find_max(raw: &str) -> Result<usize, String> {
    let n = raw
        .trim()
        .parse::<usize>()
        .map_err(|_| format!("invalid --max value '{raw}' (expected integer 1..=100000)"))?;
    if !(1..=100_000).contains(&n) {
        return Err(format!("--max {n} out of range (expected 1..=100000)"));
    }
    Ok(n)
}

fn push_find_exts(raw: &str, exts: &mut Vec<String>) -> Result<(), String> {
    let before = exts.len();
    for part in raw.split(',') {
        let cleaned = part.trim().trim_start_matches('.').to_ascii_lowercase();
        if !cleaned.is_empty() {
            exts.push(cleaned);
        }
    }
    if exts.len() == before {
        return Err("empty extension list for --ext (e.g. --ext rs,cpp)".into());
    }
    Ok(())
}

fn parse_find_args(args: &[String]) -> Result<FindCliArgs, String> {
    let mut pattern: Option<String> = None;
    let mut dir: Option<PathBuf> = None;
    let mut search_text = false;
    let mut exts = Vec::new();
    let mut max_results = 200usize;
    let mut want_json = false;
    let mut i = 0usize;

    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "--json" => {
                want_json = true;
                i += 1;
            }
            "--text" => {
                search_text = true;
                i += 1;
            }
            "--ext" => {
                let Some(val) = args.get(i + 1) else {
                    return Err("missing value for --ext <rs,cpp>".into());
                };
                push_find_exts(val, &mut exts)?;
                i += 2;
            }
            "--max" => {
                let Some(val) = args.get(i + 1) else {
                    return Err("missing value for --max <N>".into());
                };
                max_results = parse_find_max(val)?;
                i += 2;
            }
            _ => {
                if let Some(val) = a.strip_prefix("--ext=") {
                    push_find_exts(val, &mut exts)?;
                    i += 1;
                } else if let Some(val) = a.strip_prefix("--max=") {
                    max_results = parse_find_max(val)?;
                    i += 1;
                } else if a.starts_with('-') {
                    return Err(format!(
                        "Usage: rustwin find <pattern> [dir] [--text] [--ext rs,cpp] [--max N] [--json] (unknown flag: {a})"
                    ));
                } else if pattern.is_none() {
                    if a.is_empty() {
                        return Err("search pattern must not be empty".into());
                    }
                    pattern = Some(a.to_string());
                    i += 1;
                } else if dir.is_none() {
                    dir = Some(PathBuf::from(a));
                    i += 1;
                } else {
                    return Err(format!("unexpected extra argument '{a}'"));
                }
            }
        }
    }

    let Some(pattern) = pattern else {
        return Err(
            "Usage: rustwin find <pattern> [dir] [--text] [--ext rs,cpp] [--max N] [--json]".into(),
        );
    };
    Ok(FindCliArgs {
        pattern,
        dir: dir.unwrap_or_else(|| PathBuf::from(".")),
        search_text,
        exts,
        max_results,
        want_json,
    })
}

fn cmd_find(args: &[String]) -> i32 {
    let want_json = args.iter().any(|a| a == "--json");
    let parsed = match parse_find_args(args) {
        Ok(p) => p,
        Err(e) => {
            emit_cli_error(want_json, &e);
            return 2;
        }
    };

    match rustwin_vram::native_tools::native_find(
        &parsed.dir,
        &parsed.pattern,
        parsed.search_text,
        &parsed.exts,
        parsed.max_results,
    ) {
        Ok(hits) => {
            if parsed.want_json {
                println!(
                    "{}",
                    rustwin_vram::native_tools::find_hits_to_json(
                        &parsed.dir,
                        &parsed.pattern,
                        parsed.search_text,
                        &hits
                    )
                );
            } else {
                for hit in &hits {
                    if let (Some(line), Some(preview)) = (hit.line, hit.preview.as_deref()) {
                        println!("{}:{line}: {preview}", hit.path.display());
                    } else {
                        println!("{}", hit.path.display());
                    }
                }
                println!("--- {} match(es) ---", hits.len());
            }
            0
        }
        Err(e) => {
            emit_cli_error(parsed.want_json, &e);
            1
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DevToolKind {
    Uuid,
    B64Enc,
    B64Dec,
    Hex,
    Json,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DevCliArgs {
    kind: DevToolKind,
    input: Option<String>,
    want_json: bool,
}

fn parse_dev_args(args: &[String]) -> Result<DevCliArgs, String> {
    let mut kind: Option<DevToolKind> = None;
    let mut input: Option<String> = None;
    let mut want_json = false;
    let mut after_sep = false;

    for a in args {
        if !after_sep {
            if a == "--" {
                after_sep = true;
                continue;
            }
            if a == "--json" {
                want_json = true;
                continue;
            }
            if a.starts_with("--") {
                return Err(format!(
                    "Usage: rustwin dev <uuid|b64enc|b64dec|hex|json> [input] [--json] (unknown flag: {a})"
                ));
            }
        }
        if kind.is_none() {
            kind = Some(match a.to_ascii_lowercase().as_str() {
                "uuid" | "uuid4" | "uuidv4" => DevToolKind::Uuid,
                "b64enc" | "base64-encode" => DevToolKind::B64Enc,
                "b64dec" | "base64-decode" => DevToolKind::B64Dec,
                "hex" | "hexenc" => DevToolKind::Hex,
                "json" | "json-pretty" => DevToolKind::Json,
                _ => {
                    return Err(format!(
                        "unknown dev tool '{a}' (expected uuid|b64enc|b64dec|hex|json)"
                    ));
                }
            });
        } else if input.is_none() {
            input = Some(a.clone());
        } else {
            return Err(format!("unexpected extra argument '{a}'"));
        }
    }

    let Some(kind) = kind else {
        return Err("Usage: rustwin dev <uuid|b64enc|b64dec|hex|json> [input] [--json]".into());
    };
    match kind {
        DevToolKind::Uuid => {
            if input.is_some() {
                return Err("`rustwin dev uuid` does not accept an input argument".into());
            }
        }
        DevToolKind::B64Enc | DevToolKind::B64Dec | DevToolKind::Hex | DevToolKind::Json => {
            if input.is_none() {
                return Err(
                    "missing <input> argument (pass a string or '-' to read stdin)".into(),
                );
            }
        }
    }

    Ok(DevCliArgs {
        kind,
        input,
        want_json,
    })
}

fn read_dev_input(raw: Option<String>) -> Result<String, String> {
    let val = raw.ok_or_else(|| "missing input argument".to_string())?;
    if val == "-" {
        use std::io::Read as _;
        let mut buf = String::new();
        std::io::stdin()
            .read_to_string(&mut buf)
            .map_err(|e| format!("failed to read stdin: {e}"))?;
        Ok(buf)
    } else {
        Ok(val)
    }
}

fn cmd_dev(args: &[String]) -> i32 {
    let want_json = args.iter().any(|a| a == "--json");
    let parsed = match parse_dev_args(args) {
        Ok(p) => p,
        Err(e) => {
            emit_cli_error(want_json, &e);
            return 2;
        }
    };

    match parsed.kind {
        DevToolKind::Uuid => {
            let uuid = rustwin_vram::native_tools::dev_tool_uuid_v4();
            if parsed.want_json {
                println!(
                    "{{\"ok\":true,\"tool\":\"uuid\",\"output\":\"{}\"}}",
                    rustwin_vram::json_escape(&uuid)
                );
            } else {
                println!("{uuid}");
            }
            0
        }
        DevToolKind::B64Enc => {
            let input = match read_dev_input(parsed.input) {
                Ok(v) => v,
                Err(e) => {
                    emit_cli_error(parsed.want_json, &e);
                    return 1;
                }
            };
            let encoded = rustwin_vram::native_tools::dev_base64_encode(input.as_bytes());
            if parsed.want_json {
                println!(
                    "{{\"ok\":true,\"tool\":\"b64enc\",\"output\":\"{}\"}}",
                    rustwin_vram::json_escape(&encoded)
                );
            } else {
                println!("{encoded}");
            }
            0
        }
        DevToolKind::B64Dec => {
            let input = match read_dev_input(parsed.input) {
                Ok(v) => v,
                Err(e) => {
                    emit_cli_error(parsed.want_json, &e);
                    return 1;
                }
            };
            match rustwin_vram::native_tools::dev_base64_decode(&input) {
                Ok(bytes) => {
                    let hex = rustwin_vram::native_tools::dev_hex_encode(&bytes);
                    match String::from_utf8(bytes) {
                        Ok(text) => {
                            if parsed.want_json {
                                println!(
                                    "{{\"ok\":true,\"tool\":\"b64dec\",\"utf8\":true,\"output\":\"{}\",\"hex\":\"{hex}\"}}",
                                    rustwin_vram::json_escape(&text)
                                );
                            } else {
                                println!("{text}");
                            }
                        }
                        Err(err) => {
                            let raw = err.into_bytes();
                            if parsed.want_json {
                                println!(
                                    "{{\"ok\":true,\"tool\":\"b64dec\",\"utf8\":false,\"bytes\":{},\"hex\":\"{hex}\"}}",
                                    raw.len()
                                );
                            } else {
                                println!("0x{hex} ({} non-UTF-8 bytes)", raw.len());
                            }
                        }
                    }
                    0
                }
                Err(e) => {
                    emit_cli_error(parsed.want_json, &e);
                    1
                }
            }
        }
        DevToolKind::Hex => {
            let input = match read_dev_input(parsed.input) {
                Ok(v) => v,
                Err(e) => {
                    emit_cli_error(parsed.want_json, &e);
                    return 1;
                }
            };
            let hex = rustwin_vram::native_tools::dev_hex_encode(input.as_bytes());
            if parsed.want_json {
                println!(
                    "{{\"ok\":true,\"tool\":\"hex\",\"output\":\"{hex}\"}}"
                );
            } else {
                println!("{hex}");
            }
            0
        }
        DevToolKind::Json => {
            let input = match read_dev_input(parsed.input) {
                Ok(v) => v,
                Err(e) => {
                    emit_cli_error(parsed.want_json, &e);
                    return 1;
                }
            };
            match rustwin_vram::native_tools::dev_json_pretty(&input) {
                Ok(pretty) => {
                    if parsed.want_json {
                        println!(
                            "{{\"ok\":true,\"tool\":\"json\",\"valid\":true,\"output\":\"{}\"}}",
                            rustwin_vram::json_escape(&pretty)
                        );
                    } else {
                        println!("{pretty}");
                    }
                    0
                }
                Err(e) => {
                    emit_cli_error(parsed.want_json, &e);
                    1
                }
            }
        }
    }
}

#[cfg(test)]
fn parse_reg_command_exe(reg_stdout: &str) -> Option<PathBuf> {
    for line in reg_stdout.lines() {
        let trimmed = line.trim();
        let val = if let Some(idx) = trimmed.find("REG_EXPAND_SZ") {
            let raw = trimmed[idx + "REG_EXPAND_SZ".len()..].trim();
            if raw.contains('%') {
                // Never pass unexpanded %VAR% tokens as literal paths.
                continue;
            }
            raw
        } else if let Some(idx) = trimmed.find("REG_SZ") {
            trimmed[idx + "REG_SZ".len()..].trim()
        } else {
            continue;
        };
        if val.is_empty() {
            continue;
        }
        let exe_str = if let Some(rest) = val.strip_prefix('"') {
            rest.split('"').next().unwrap_or("")
        } else {
            val.split_whitespace().next().unwrap_or("")
        };
        if exe_str.is_empty() || exe_str.starts_with(r"\\") || exe_str.starts_with("//") {
            continue;
        }
        let path = PathBuf::from(exe_str);
        if !path.is_absolute() {
            continue;
        }
        let is_rf = path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("rustyfiles.exe"));
        if is_rf {
            return Some(path);
        }
    }
    None
}

fn resolve_rustyfiles_arc_exe() -> Option<PathBuf> {
    rustwin_vram::paths::resolve_rustyfiles_exe()
}

fn arc_pkg_fallback_args(rest: &[String]) -> Option<Vec<String>> {
    let sub = rest.first()?.as_str();
    let pkg_sub = match sub {
        "list" => "list",
        "unpack" => "extract",
        _ => return None,
    };
    let archive = rest.get(1)?;
    if archive.starts_with('-') || !archive.to_ascii_lowercase().ends_with(".pkg") {
        return None;
    }
    if rest[2..].iter().any(|a| a.starts_with('-')) {
        return None;
    }
    let mut out = Vec::with_capacity(rest.len());
    out.push(pkg_sub.to_string());
    out.extend(rest[1..].iter().cloned());
    Some(out)
}

fn cmd_arc(rest: &[String]) -> i32 {
    if let Some(rf) = resolve_rustyfiles_arc_exe() {
        let tmp = rustwin_vram::paths::tmp_dir();
        let _ = fs::create_dir_all(&tmp);
        let status = Command::new(&rf)
            .arg("archive")
            .args(rest)
            .env("TEMP", &tmp)
            .env("TMP", &tmp)
            .status();
        return match status {
            Ok(s) => s.code().unwrap_or(1),
            Err(e) => {
                eprintln!("ERROR launching {} archive: {e}", rf.display());
                1
            }
        };
    }
    if let Some(pkg_args) = arc_pkg_fallback_args(rest) {
        return cmd_pkg(&pkg_args);
    }
    eprintln!(
        "rustwin arc: rustyfiles.exe not found (checked install dir, HKCU default file manager, and %LOCALAPPDATA%\\rustyfiles\\current).\n\
         Install RustyFiles via `rustwin filemanager install --apply`, or use `rustwin pkg <inspect|list|extract> <file.pkg>` for .pkg files."
    );
    1
}

fn pkg_default_extract_dir(archive: &std::path::Path) -> PathBuf {
    let stem_dir = archive.with_extension("");
    if stem_dir != archive && !stem_dir.as_os_str().is_empty() {
        stem_dir
    } else {
        let mut s = archive.as_os_str().to_os_string();
        s.push("_extracted");
        PathBuf::from(s)
    }
}

fn cmd_pkg(rest: &[String]) -> i32 {
    const PKG_USAGE: &str = "\
Usage:
  rustwin pkg [inspect] <file.pkg> [--json]
  rustwin pkg list <file.pkg> [--json]
  rustwin pkg extract <file.pkg> [out_dir] [--json]
";
    let mut want_json = false;
    let mut pos: Vec<&str> = Vec::new();
    for arg in rest {
        match arg.as_str() {
            "--json" => want_json = true,
            "-h" | "--help" | "help" => {
                print!("{PKG_USAGE}");
                return 0;
            }
            a if a.starts_with('-') => {
                let msg = format!("unknown flag '{a}'");
                if want_json {
                    println!(
                        "{{\"ok\":false,\"error\":\"{}\"}}",
                        rustwin_vram::json_escape(&msg)
                    );
                } else {
                    eprintln!("ERROR: {msg}\n\n{PKG_USAGE}");
                }
                return 2;
            }
            a => pos.push(a),
        }
    }
    if pos.is_empty() {
        print!("{PKG_USAGE}");
        return 0;
    }

    let (sub, file_arg, out_arg) = match pos[0] {
        "inspect" | "info" | "list" | "ls" | "extract" | "unpack" | "x" => {
            let Some(f) = pos.get(1).copied() else {
                eprintln!("ERROR: missing <file.pkg>\n\n{PKG_USAGE}");
                return 2;
            };
            let max_args = if matches!(pos[0], "extract" | "unpack" | "x") { 3 } else { 2 };
            if pos.len() > max_args {
                eprintln!("ERROR: too many positional arguments\n\n{PKG_USAGE}");
                return 2;
            }
            (pos[0], f, pos.get(2).copied())
        }
        f => {
            if pos.len() > 1 {
                eprintln!("ERROR: unexpected argument '{}'\n\n{PKG_USAGE}", pos[1]);
                return 2;
            }
            ("inspect", f, None)
        }
    };
    let path = std::path::Path::new(file_arg);

    match sub {
        "inspect" | "info" => match rustwin_vram::pkg_xar::inspect_pkg_file(path) {
            Ok(info) => {
                if want_json {
                    let body = info.to_json();
                    let inner = body.strip_prefix('{').unwrap_or(&body);
                    println!("{{\"ok\":true,{inner}");
                } else {
                    println!("File:        {}", info.path);
                    println!("Size:        {} bytes", info.file_bytes);
                    println!("Kind:        {} (magic: {})", info.kind.as_str(), info.magic_hex);
                    println!("Description: {}", info.kind.description());
                    println!(
                        "Extractable: {}",
                        if info.kind.can_extract_natively() {
                            "yes (native zero-crate Apple XAR)"
                        } else {
                            "no"
                        }
                    );
                    if let (Some(n), Some(bytes)) = (info.entry_count, info.total_uncompressed_bytes) {
                        println!("Entries:     {n} ({bytes} bytes uncompressed)");
                    }
                }
                0
            }
            Err(e) => {
                if want_json {
                    println!(
                        "{{\"ok\":false,\"error\":\"{}\"}}",
                        rustwin_vram::json_escape(&e)
                    );
                } else {
                    eprintln!("ERROR: {e}");
                }
                1
            }
        },
        "list" | "ls" => {
            let info = match rustwin_vram::pkg_xar::inspect_pkg_header(path) {
                Ok(i) => i,
                Err(e) => {
                    if want_json {
                        println!(
                            "{{\"ok\":false,\"error\":\"{}\"}}",
                            rustwin_vram::json_escape(&e)
                        );
                    } else {
                        eprintln!("ERROR: {e}");
                    }
                    return 1;
                }
            };
            if !info.kind.can_extract_natively() {
                let msg = format!(
                    "Unsupported .pkg container '{}': {}",
                    info.kind.as_str(),
                    info.kind.description()
                );
                if want_json {
                    println!(
                        "{{\"ok\":false,\"inspection\":{},\"error\":\"{}\"}}",
                        info.to_json(),
                        rustwin_vram::json_escape(&msg)
                    );
                } else {
                    eprintln!("ERROR: {msg}");
                }
                return 1;
            }
            match rustwin_vram::pkg_xar::list_xar_file(path) {
                Ok(entries) => {
                    if want_json {
                        let items: Vec<String> = entries.iter().map(|e| e.to_json()).collect();
                        println!(
                            "{{\"ok\":true,\"path\":\"{}\",\"count\":{},\"entries\":[{}]}}",
                            rustwin_vram::json_escape(&path.display().to_string()),
                            entries.len(),
                            items.join(",")
                        );
                    } else {
                        for e in &entries {
                            let kind = if e.is_dir { "DIR " } else { "FILE" };
                            println!("{kind} {:>10}  {}", e.size, e.path);
                        }
                        println!("Total: {} entries", entries.len());
                    }
                    0
                }
                Err(e) => {
                    if want_json {
                        println!(
                            "{{\"ok\":false,\"error\":\"{}\"}}",
                            rustwin_vram::json_escape(&e)
                        );
                    } else {
                        eprintln!("ERROR: {e}");
                    }
                    1
                }
            }
        }
        "extract" | "unpack" | "x" => {
            let out_dir = out_arg
                .map(PathBuf::from)
                .unwrap_or_else(|| pkg_default_extract_dir(path));
            match rustwin_vram::pkg_xar::extract_xar_file(
                path,
                &out_dir,
                rustwin_vram::pkg_xar::DEFAULT_MAX_EXTRACT_BYTES,
            ) {
                Ok(rep) => {
                    if want_json {
                        println!(
                            "{{\"ok\":true,\"dest\":\"{}\",\"report\":{}}}",
                            rustwin_vram::json_escape(&out_dir.display().to_string()),
                            rep.to_json()
                        );
                    } else {
                        println!(
                            "OK: extracted {} files, {} dirs ({} bytes, {} skipped) -> {}",
                            rep.files_extracted,
                            rep.dirs_created,
                            rep.bytes_written,
                            rep.skipped_unsupported,
                            out_dir.display()
                        );
                    }
                    0
                }
                Err(e) => {
                    if want_json {
                        println!(
                            "{{\"ok\":false,\"error\":\"{}\"}}",
                            rustwin_vram::json_escape(&e)
                        );
                    } else {
                        eprintln!("ERROR: {e}");
                    }
                    1
                }
            }
        }
        _ => {
            eprintln!("ERROR: unknown pkg action '{sub}'\n\n{PKG_USAGE}");
            2
        }
    }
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
            mk("StartMenuExperienceHost.exe", true),
            mk("msedgewebview2.exe", true),
            mk("brave.exe", true),
            mk("user_custom.exe", false),
        ];

        // Workstation/Gaming: apps outside LEAN_WARP_SHELL_APPS (including shared WebView2 & browsers) are unexpected
        let ws_unexp = unexpected_managed_warp_apps(os_mode::OsMode::Workstation, &entries);
        assert_eq!(ws_unexp, vec!["msedgewebview2.exe", "brave.exe"]);
        let ws_kept = desired_managed_warp_apps_for_mode(os_mode::OsMode::Workstation, &entries);
        assert_eq!(ws_kept, vec!["SearchHost.exe", "StartMenuExperienceHost.exe"]);

        let lean_only = vec![
            mk("SearchHost.exe", true),
            mk("StartMenuExperienceHost.exe", true),
        ];
        assert!(unexpected_managed_warp_apps(os_mode::OsMode::Workstation, &lean_only).is_empty());
        assert!(unexpected_managed_warp_apps(os_mode::OsMode::Gaming, &lean_only).is_empty());

        // Workstation with only Lean shell apps and clean env passes at VRAM < 35%
        assert!(evaluate_warp_sanity(os_mode::OsMode::Workstation, 16311, 15, &[], None, None).0);

        // Stock: ANY managed ForceWARP=1 entry is unexpected and cleared
        let stock_unexp = unexpected_managed_warp_apps(os_mode::OsMode::Stock, &lean_only);
        assert_eq!(stock_unexp, vec!["SearchHost.exe", "StartMenuExperienceHost.exe"]);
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

    #[test]
    fn v2_cli_parsers_handle_cards_hex_and_flags() {
        use rustwin_vram::doctor::DoctorCardId;
        assert_eq!(parse_doctor_card_id("input"), Some(DoctorCardId::KeyboardInput));
        assert_eq!(parse_doctor_card_id("kbd"), Some(DoctorCardId::KeyboardInput));
        assert_eq!(parse_doctor_card_id("gpu_ram"), Some(DoctorCardId::GpuWarpRam));
        assert_eq!(parse_doctor_card_id("ram"), Some(DoctorCardId::GpuWarpRam));
        assert_eq!(parse_doctor_card_id("store"), Some(DoctorCardId::StoreWinGet));
        assert_eq!(parse_doctor_card_id("wu"), Some(DoctorCardId::WindowsUpdate));
        assert_eq!(parse_doctor_card_id("audio"), Some(DoctorCardId::AudioBtSpooler));
        assert_eq!(parse_doctor_card_id("net"), Some(DoctorCardId::NetworkDnsSmb));
        assert_eq!(parse_doctor_card_id("wsl"), Some(DoctorCardId::WslVmmem));
        assert_eq!(parse_doctor_card_id("gaming"), Some(DoctorCardId::GamingFocus));
        assert_eq!(parse_doctor_card_id("invalid"), None);

        assert_eq!(parse_dec_or_hex_u32("17"), Some(17));
        assert_eq!(parse_dec_or_hex_u32("0x11"), Some(0x11));
        assert_eq!(parse_dec_or_hex_u32("0X0f"), Some(0x0F));
        assert_eq!(parse_dec_or_hex_u32("xyz"), None);

        assert_eq!(parse_on_off_bool("on"), Some(true));
        assert_eq!(parse_on_off_bool("OFF"), Some(false));
        assert_eq!(parse_on_off_bool("maybe"), None);

        let args = vec![
            "--wu-no-drivers=on".to_string(),
            "--card".to_string(),
            "net".to_string(),
        ];
        assert_eq!(extract_flag_value(&args, "--wu-no-drivers").unwrap(), Some("on"));
        assert_eq!(extract_flag_value(&args, "--card").unwrap(), Some("net"));
        assert_eq!(extract_flag_value(&args, "--block-kfm").unwrap(), None);
        let missing = vec!["--card".to_string()];
        assert!(extract_flag_value(&missing, "--card").is_err());

        assert_eq!(parse_dec_or_hex_usize("12345"), Some(12345));
        assert_eq!(parse_dec_or_hex_usize("0x1A2B"), Some(0x1A2B));
        assert_eq!(parse_dec_or_hex_usize("bad"), None);

        let sb_args = vec![
            "run".to_string(),
            r"C:\Windows\System32\cmd.exe".to_string(),
            "/C".to_string(),
            "echo".to_string(),
            "hi".to_string(),
            "--json".to_string(),
        ];
        let (want_json, exe, child_args) = parse_sandbox_run_args(&sb_args, 0);
        assert!(want_json);
        assert_eq!(exe.as_deref(), Some(r"C:\Windows\System32\cmd.exe"));
        assert_eq!(child_args, vec!["/C", "echo", "hi"]);
    }

    #[test]
    fn wave1_json_formatters_emit_expected_fields() {
        use rustwin_vram::power_tools::{CbsFaultEntry, CbsFaultSummary, PendingRebootReport};
        use rustwin_vram::privacy_ports::{PortOwnerEntry, PrivacyAccessEntry, PrivacyDevice, PrivacySnapshot};
        use rustwin_vram::storage_smart::{NvmeSmartHealth, TrimPolicyStatus, VolumeStorageHealth};

        let vols = vec![VolumeStorageHealth {
            letter: "C:".into(),
            physical_drive: Some(0),
            partition_number: Some(3),
            is_ssd: Some(true),
            trim_supported: Some(true),
            volume_dirty: Some(false),
            model: "NVMe \"Test\"".into(),
            bus_type: "NVMe".into(),
            smart: Some(NvmeSmartHealth {
                critical_warning: 0,
                temp_celsius: 39,
                available_spare_pct: 100,
                available_spare_threshold_pct: 10,
                percentage_used: 2,
                power_on_hours: 1200,
                unsafe_shutdowns: 5,
                media_errors: 0,
                error_log_entries: 0,
            }),
        }];
        let trim = TrimPolicyStatus {
            ntfs_disable_delete_notify: Some(0),
            trim_effectively_enabled: true,
        };
        let smart_j = format_smart_health_json(&vols, &trim);
        assert!(smart_j.contains("\"trim_effectively_enabled\":true"));
        assert!(smart_j.contains("\"ntfs_disable_delete_notify\":0"));
        assert!(smart_j.contains("\"model\":\"NVMe \\\"Test\\\"\""));
        assert!(smart_j.contains("\"temp_celsius\":39"));

        let ports = vec![PortOwnerEntry {
            proto: "TCP",
            ip_version: 4,
            local_addr: "127.0.0.1".into(),
            local_port: 3000,
            state: "LISTEN",
            pid: 4242,
            process_name: "node.exe".into(),
            protected: false,
        }];
        let ports_j = format_ports_json(&ports);
        assert!(ports_j.starts_with('[') && ports_j.ends_with(']'));
        assert!(ports_j.contains("\"local_port\":3000"));
        assert!(ports_j.contains("\"protected\":false"));

        let priv_snap = PrivacySnapshot {
            mic_global_allowed: Some(true),
            cam_global_allowed: Some(false),
            entries: vec![PrivacyAccessEntry {
                device: PrivacyDevice::Microphone,
                app_key: r"NonPackaged\C:#demo.exe".into(),
                display_name: "demo.exe".into(),
                full_path_or_id: r"C:\demo.exe".into(),
                non_packaged: true,
                allowed: Some(true),
                active_now: true,
                stale_active_hint: false,
                last_used_unix_secs: Some(1_700_000_000),
            }],
        };
        let priv_j = format_privacy_snapshot_json(&priv_snap);
        assert!(priv_j.contains("\"mic_global_allowed\":true"));
        assert!(priv_j.contains("\"cam_global_allowed\":false"));
        assert!(priv_j.contains("\"display_name\":\"demo.exe\""));

        let pending = PendingRebootReport {
            reboot_required: true,
            cbs_reboot_pending: true,
            cbs_packages_pending: false,
            wu_reboot_required: false,
            pending_file_renames_count: 2,
            computer_name_changed: false,
            winsxs_pending_xml: false,
            reasons: vec!["CBS RebootPending registry key is present".into()],
        };
        let cbs = CbsFaultSummary {
            log_exists: true,
            scanned_bytes: 1024,
            faults: vec![CbsFaultEntry {
                line: "Error 0x800f081f".into(),
                code: Some("0x800f081f".into()),
                explanation_ru: "RU",
                explanation_en: "EN",
            }],
        };
        let pend_j = format_pending_reboot_json(&pending, &cbs);
        assert!(pend_j.contains("\"reboot_required\":true"));
        assert!(pend_j.contains("\"fault_count\":1"));
        assert!(pend_j.contains("\"code\":\"0x800f081f\""));
    }

    #[test]
    fn wave2_cli_parsers_hub_tabs_and_json_helpers() {
        use rustwin_vram::env_autoruns::EnvScope;
        use rustwin_vram::fs_privacy::{FileStreamInfo, TraceCleanResult};
        use rustwin_vram::minidump_ram::{RamCompositionSnapshot, WorkingSetTrimSummary};

        // Wave-2 hub tab routing
        assert_eq!(resolve_hub_tab(Some("crashes")), "crashes");
        assert_eq!(resolve_hub_tab(Some("bsod")), "crashes");
        assert_eq!(resolve_hub_tab(Some("minidump")), "crashes");
        assert_eq!(resolve_hub_tab(Some("privacy-fs")), "privacy-fs");
        assert_eq!(resolve_hub_tab(Some("usb")), "privacy-fs");
        assert_eq!(resolve_hub_tab(Some("metadata")), "privacy-fs");
        assert_eq!(resolve_hub_tab(Some("shred")), "privacy-fs");
        assert_eq!(resolve_hub_tab(Some("fs-privacy")), "privacy-fs");
        assert_eq!(resolve_hub_tab(Some("diag")), "diag");
        assert_eq!(resolve_hub_tab(Some("rammap")), "diag");
        assert_eq!(resolve_hub_tab(Some("hosts")), "diag");
        assert_eq!(resolve_hub_tab(Some("autoruns")), "diag");
        assert_eq!(resolve_hub_tab(None), "processes");

        // Ping count bounds
        assert_eq!(parse_ping_count("1").unwrap(), 1);
        assert_eq!(parse_ping_count("8").unwrap(), 8);
        assert!(parse_ping_count("0").is_err());
        assert!(parse_ping_count("9").is_err());
        assert!(parse_ping_count("abc").is_err());

        // Drive letter parser
        assert_eq!(parse_drive_letter_arg("f"), Some('F'));
        assert_eq!(parse_drive_letter_arg("F:"), Some('F'));
        assert_eq!(parse_drive_letter_arg(r"e:\"), Some('E'));
        assert_eq!(parse_drive_letter_arg(""), None);
        assert_eq!(parse_drive_letter_arg("1:"), None);
        assert_eq!(parse_drive_letter_arg("CD:"), None);

        // Env scope parser
        assert_eq!(parse_env_scope_arg("user"), Some(Some(EnvScope::User)));
        assert_eq!(parse_env_scope_arg("SYSTEM"), Some(Some(EnvScope::System)));
        assert_eq!(parse_env_scope_arg("all"), Some(None));
        assert_eq!(parse_env_scope_arg("bogus"), None);

        // FS traces --clean parser (all 8 categories including Wave 2.5 ShellBags/MountPoints2/RecentDocs)
        let all_ids = parse_trace_clean_ids("all").unwrap();
        assert_eq!(all_ids.len(), 8);
        assert!(all_ids.iter().any(|id| id == "shellbags"));
        assert!(all_ids.iter().any(|id| id == "mount_points"));
        assert!(all_ids.iter().any(|id| id == "recent_docs_mru"));
        assert_eq!(
            parse_trace_clean_ids("recent_links, explorer_mru").unwrap(),
            vec!["recent_links", "explorer_mru"]
        );
        assert!(parse_trace_clean_ids(" , ").is_err());

        // JSON helpers
        let snap = RamCompositionSnapshot {
            total_phys_mib: 32768.0,
            avail_phys_mib: 16384.0,
            in_use_phys_mib: 16384.0,
            standby_mib: 4096.0,
            modified_mib: 512.0,
            free_zero_mib: 12288.0,
            system_cache_mib: 1024.0,
            kernel_paged_mib: 512.0,
            kernel_nonpaged_mib: 256.0,
            commit_total_mib: 18000.0,
            commit_limit_mib: 36000.0,
            commit_peak_mib: 20000.0,
            handle_count: 100_000,
            process_count: 150,
            thread_count: 2500,
            top_consumers: Vec::new(),
        };
        let trim = WorkingSetTrimSummary {
            trimmed_processes: 3,
            skipped_protected: 12,
            failed_access: 1,
            reclaimed_mib: 128.5,
        };
        let ram_trim_j = format_ram_trim_json(&snap, &trim, 40.0);
        assert!(ram_trim_j.contains("\"reclaimed_mib\":128.50"));
        assert!(ram_trim_j.contains("\"trimmed_processes\":3"));

        let prev_j = format_fs_clean_preview_json(
            std::path::Path::new(r"C:\Temp\sample.jpg"),
            "jpeg",
            &[FileStreamInfo {
                name: ":Zone.Identifier:$DATA".into(),
                size_bytes: 28,
                is_zone_identifier: true,
            }],
        );
        assert!(prev_j.contains("\"dry_run\":true"));
        assert!(prev_j.contains("\"image_metadata_applicable\":true"));
        assert!(prev_j.contains("\"zone_identifier_count\":1"));

        let dir_j = format_folder_clean_json(std::path::Path::new(r"F:\"), true, 2, 1);
        assert!(dir_j.contains("\"kind\":\"directory\""));
        assert!(dir_j.contains("\"zone_identifier_streams\":2"));
        assert!(dir_j.contains("\"clutter_files\":1"));

        let trace_j = format_trace_clean_json(
            true,
            &TraceCleanResult {
                cleaned_items: 4,
                reclaimed_bytes: 2048,
                skipped_locked: 1,
                notes: vec!["recent_links: 4 would remove, 1 skipped".into()],
            },
        );
        assert!(trace_j.contains("\"dry_run\":true"));
        assert!(trace_j.contains("\"cleaned_items\":4"));
        assert!(trace_j.contains("\"reclaimed_bytes\":2048"));
    }

    #[test]
    fn wave25_high_confidentiality_cli_parsers() {
        let s = |v: &[&str]| v.iter().map(|x| (*x).to_string()).collect::<Vec<String>>();

        // volume-audit parser
        let audit_default = parse_volume_audit_args(&s(&["f:", "--after", "2026-08-31"])).unwrap();
        assert_eq!(audit_default.drive, 'F');
        assert_eq!(audit_default.after_ymd, "2026-08-31");
        assert_eq!(audit_default.max_hits, 200);
        assert!(!audit_default.want_json);

        let audit_custom =
            parse_volume_audit_args(&s(&["--after=2026-08-31", r"F:\", "--max=50", "--json"]))
                .unwrap();
        assert_eq!(audit_custom.drive, 'F');
        assert_eq!(audit_custom.max_hits, 50);
        assert!(audit_custom.want_json);

        assert!(parse_volume_audit_args(&s(&["F:"])).is_err());
        assert!(parse_volume_audit_args(&s(&["F:", "--after", "2026-02-29"])).is_err());
        assert!(parse_volume_audit_args(&s(&["F:", "--after", "2026-08-31", "--max", "0"])).is_err());
        assert!(parse_volume_audit_args(&s(&["12:", "--after", "2026-08-31"])).is_err());

        // volume-purge parser
        let purge_dry = parse_volume_purge_args(&s(&["F", "--after", "2026-08-31"])).unwrap();
        assert_eq!(purge_dry.drive, 'F');
        assert!(!purge_dry.confirmed);
        assert!(!purge_dry.opts.delete_usn);
        assert_eq!(purge_dry.opts.scrub_mft_slots, 0);
        assert!(!purge_dry.opts.run_trim);
        assert!(!purge_dry.opts.wipe_free_space);

        let purge_full = parse_volume_purge_args(&s(&[
            "F:",
            "--after=2026-08-31",
            "--confirm",
            "--usn",
            "--mft-scrub",
            "2048",
            "--trim",
            "--wipe-free-space",
            "--json",
        ]))
        .unwrap();
        assert!(purge_full.confirmed);
        assert!(purge_full.opts.delete_usn);
        assert_eq!(purge_full.opts.scrub_mft_slots, 2048);
        assert!(purge_full.opts.run_trim);
        assert!(purge_full.opts.wipe_free_space);
        assert!(purge_full.want_json);
        assert!(parse_volume_purge_args(&s(&["F:", "--after", "2026-08-31", "--mft-scrub", "nan"])).is_err());

        // volume-sanitize parser (defaults: usn=true, mft=4096, trim=true, wipe=false)
        let san_def = parse_volume_sanitize_args(&s(&["F:"])).unwrap();
        assert_eq!(san_def.drive, 'F');
        assert!(!san_def.confirmed);
        assert!(san_def.opts.delete_usn);
        assert_eq!(san_def.opts.scrub_mft_slots, 4096);
        assert!(san_def.opts.run_trim);
        assert!(!san_def.opts.wipe_free_space);

        let san_override = parse_volume_sanitize_args(&s(&[
            "F:",
            "--confirm",
            "--no-usn",
            "--mft-scrub=0",
            "--no-trim",
            "--wipe-free-space",
            "--json",
        ]))
        .unwrap();
        assert!(san_override.confirmed);
        assert!(!san_override.opts.delete_usn);
        assert_eq!(san_override.opts.scrub_mft_slots, 0);
        assert!(!san_override.opts.run_trim);
        assert!(san_override.opts.wipe_free_space);
        assert!(san_override.want_json);
        assert!(parse_volume_sanitize_args(&s(&["--confirm"])).is_err());

        // usn parser
        let usn_def = parse_usn_args(&s(&["F:"])).unwrap();
        assert_eq!(usn_def.drive, 'F');
        assert_eq!(usn_def.action, UsnCliAction::Status);
        assert!(!usn_def.confirmed);

        let usn_del_no_confirm = parse_usn_args(&s(&["f", "delete", "--json"])).unwrap();
        assert_eq!(usn_del_no_confirm.drive, 'F');
        assert_eq!(usn_del_no_confirm.action, UsnCliAction::Delete);
        assert!(!usn_del_no_confirm.confirmed);
        assert!(usn_del_no_confirm.want_json);

        let usn_del_ok = parse_usn_args(&s(&["F:", "delete", "--confirm"])).unwrap();
        assert_eq!(usn_del_ok.action, UsnCliAction::Delete);
        assert!(usn_del_ok.confirmed);

        assert!(parse_usn_args(&s(&["F:", "status", "--confirm"])).is_err());
        assert!(parse_usn_args(&s(&["F:", "bogus"])).is_err());
        assert!(parse_usn_args(&s(&[])).is_err());
    }

    #[test]
    fn restore_outcome_aggregates_all_substeps_and_guards_journal_archive() {
        // 1. All steps Ok (including "nothing to undo / already stock" returning code 0) -> exit 0 & archive journal!
        let all_ok = [
            ("stop_daemon", restore_code_to_result("stop_daemon", 0)),
            ("uninstall_startup", restore_code_to_result("uninstall_startup", 0)),
            ("rollback_os_theme", restore_code_to_result("rollback_os_theme", 0)),
            ("unregister_associations", restore_code_to_result("unregister_associations", 0)),
            ("switch_mode", restore_code_to_result("switch_mode", 0)),
        ];
        let ok_out = aggregate_restore_steps(&all_ok);
        assert_eq!(ok_out.exit_code, 0);
        assert!(ok_out.should_archive_journal);
        assert!(ok_out.failed_steps.is_empty());

        // 2. Any single failing sub-step -> non-zero exit code & journal MUST NOT be archived!
        for failing in [
            "stop_daemon",
            "uninstall_startup",
            "rollback_os_theme",
            "unregister_associations",
            "switch_mode",
        ] {
            let steps: Vec<(&'static str, Result<(), String>)> = [
                "stop_daemon",
                "uninstall_startup",
                "rollback_os_theme",
                "unregister_associations",
                "switch_mode",
            ]
            .into_iter()
            .map(|name| {
                let code = if name == failing { 1 } else { 0 };
                (name, restore_code_to_result(name, code))
            })
            .collect();
            let out = aggregate_restore_steps(&steps);
            assert_ne!(out.exit_code, 0, "expected non-zero exit when {failing} fails");
            assert!(
                !out.should_archive_journal,
                "journal must NOT be archived when {failing} fails"
            );
            assert_eq!(out.failed_steps, vec![failing]);
        }

        // 3. Multiple failing sub-steps are all recorded.
        let multi = [
            ("stop_daemon", restore_code_to_result("stop_daemon", 1)),
            ("uninstall_startup", restore_code_to_result("uninstall_startup", 0)),
            ("rollback_os_theme", restore_code_to_result("rollback_os_theme", 1)),
            ("switch_mode", restore_code_to_result("switch_mode", 2)),
        ];
        let multi_out = aggregate_restore_steps(&multi);
        assert_eq!(multi_out.exit_code, 1);
        assert!(!multi_out.should_archive_journal);
        assert_eq!(
            multi_out.failed_steps,
            vec!["stop_daemon", "rollback_os_theme", "switch_mode"]
        );
    }

    #[test]
    fn build_cli_arg_parser_handles_compile_doctor_init_and_errors() {
        let s = |v: &[&str]| v.iter().map(|x| (*x).to_string()).collect::<Vec<String>>();

        // Default build in current dir
        let def = parse_build_args(&s(&[])).unwrap();
        assert!(!def.want_json);
        assert_eq!(
            def.action,
            BuildCliAction::Compile {
                input: PathBuf::from("."),
                output: None,
                release: false,
                run: false,
                static_crt: true,
            }
        );

        // Compile single file with -o, --release, --run, --json
        let comp = parse_build_args(&s(&[
            "hello.cpp",
            "-o",
            "hello.exe",
            "--release",
            "--run",
            "--json",
        ]))
        .unwrap();
        assert!(comp.want_json);
        assert_eq!(
            comp.action,
            BuildCliAction::Compile {
                input: PathBuf::from("hello.cpp"),
                output: Some(PathBuf::from("hello.exe")),
                release: true,
                run: true,
                static_crt: true,
            }
        );

        // Equals syntax for output & dynamic CRT
        let eq = parse_build_args(&s(&["main.rs", "-o=bin/app.exe", "--dynamic-crt"])).unwrap();
        assert_eq!(
            eq.action,
            BuildCliAction::Compile {
                input: PathBuf::from("main.rs"),
                output: Some(PathBuf::from("bin/app.exe")),
                release: false,
                run: false,
                static_crt: false,
            }
        );

        // Doctor mode
        let doc = parse_build_args(&s(&["--doctor", "--json"])).unwrap();
        assert_eq!(doc.action, BuildCliAction::Doctor);
        assert!(doc.want_json);

        // Init modes (default '.', space arg, equals arg)
        assert_eq!(
            parse_build_args(&s(&["--init"])).unwrap().action,
            BuildCliAction::Init(PathBuf::from("."))
        );
        assert_eq!(
            parse_build_args(&s(&["--init", "my_app"])).unwrap().action,
            BuildCliAction::Init(PathBuf::from("my_app"))
        );
        assert_eq!(
            parse_build_args(&s(&["--init=demo_proj", "--json"]))
                .unwrap()
                .action,
            BuildCliAction::Init(PathBuf::from("demo_proj"))
        );

        // Invalid combinations & missing values fail closed
        assert!(parse_build_args(&s(&["--doctor", "--init"])).is_err());
        assert!(parse_build_args(&s(&["--doctor", "--release"])).is_err());
        assert!(parse_build_args(&s(&["--init", "--release"])).is_err());
        assert!(parse_build_args(&s(&["hello.cpp", "-o"])).is_err());
        assert!(parse_build_args(&s(&["hello.cpp", "--bogus"])).is_err());
        assert!(parse_build_args(&s(&["a.cpp", "b.cpp"])).is_err());
    }

    #[test]
    fn native_tools_cli_parsers_handle_hash_du_find_and_dev() {
        let s = |v: &[&str]| v.iter().map(|x| (*x).to_string()).collect::<Vec<String>>();

        // hash parser
        let h_basic = parse_hash_args(&s(&["sample.bin"])).unwrap();
        assert_eq!(h_basic.file, PathBuf::from("sample.bin"));
        assert_eq!(h_basic.verify, None);
        assert!(!h_basic.want_json);

        let h_ver = parse_hash_args(&s(&["sample.bin", "--verify", "abcd", "--json"])).unwrap();
        assert_eq!(h_ver.verify.as_deref(), Some("abcd"));
        assert!(h_ver.want_json);

        let h_eq = parse_hash_args(&s(&["--verify=deadbeef", "a.txt"])).unwrap();
        assert_eq!(h_eq.verify.as_deref(), Some("deadbeef"));
        assert_eq!(h_eq.file, PathBuf::from("a.txt"));

        assert!(parse_hash_args(&s(&[])).is_err());
        assert!(parse_hash_args(&s(&["a.txt", "--verify"])).is_err());
        assert!(parse_hash_args(&s(&["a.txt", "b.txt"])).is_err());
        assert!(parse_hash_args(&s(&["a.txt", "--unknown"])).is_err());

        // du parser
        let du_def = parse_du_args(&s(&[])).unwrap();
        assert_eq!(du_def.dir, PathBuf::from("."));
        assert_eq!(du_def.top, 20);
        assert!(!du_def.want_json);

        let du_custom = parse_du_args(&s(&["src", "--top", "5", "--json"])).unwrap();
        assert_eq!(du_custom.dir, PathBuf::from("src"));
        assert_eq!(du_custom.top, 5);
        assert!(du_custom.want_json);

        assert_eq!(parse_du_args(&s(&["--top=12"])).unwrap().top, 12);
        assert!(parse_du_args(&s(&["--top", "0"])).is_err());
        assert!(parse_du_args(&s(&["--top", "nan"])).is_err());
        assert!(parse_du_args(&s(&["a", "b"])).is_err());

        // find parser
        let f_basic = parse_find_args(&s(&["needle"])).unwrap();
        assert_eq!(f_basic.pattern, "needle");
        assert_eq!(f_basic.dir, PathBuf::from("."));
        assert!(!f_basic.search_text);
        assert!(f_basic.exts.is_empty());
        assert_eq!(f_basic.max_results, 200);

        let f_full = parse_find_args(&s(&[
            "needle",
            "crates",
            "--text",
            "--ext",
            ".rs,CPP",
            "--max=42",
            "--json",
        ]))
        .unwrap();
        assert_eq!(f_full.pattern, "needle");
        assert_eq!(f_full.dir, PathBuf::from("crates"));
        assert!(f_full.search_text);
        assert_eq!(f_full.exts, vec!["rs", "cpp"]);
        assert_eq!(f_full.max_results, 42);
        assert!(f_full.want_json);

        assert!(parse_find_args(&s(&[])).is_err());
        assert!(parse_find_args(&s(&["q", "--max", "0"])).is_err());
        assert!(parse_find_args(&s(&["q", "--ext", " , "])).is_err());
        assert!(parse_find_args(&s(&["q", "d1", "d2"])).is_err());

        // dev parser
        let d_uuid = parse_dev_args(&s(&["uuid", "--json"])).unwrap();
        assert_eq!(d_uuid.kind, DevToolKind::Uuid);
        assert_eq!(d_uuid.input, None);
        assert!(d_uuid.want_json);

        let d_b64 = parse_dev_args(&s(&["b64enc", "hello world"])).unwrap();
        assert_eq!(d_b64.kind, DevToolKind::B64Enc);
        assert_eq!(d_b64.input.as_deref(), Some("hello world"));

        let d_dec = parse_dev_args(&s(&["b64dec", "aGVsbG8="])).unwrap();
        assert_eq!(d_dec.kind, DevToolKind::B64Dec);

        let d_hex = parse_dev_args(&s(&["hex", "abc"])).unwrap();
        assert_eq!(d_hex.kind, DevToolKind::Hex);

        let d_json = parse_dev_args(&s(&["json", r#"{"a":1}"#])).unwrap();
        assert_eq!(d_json.kind, DevToolKind::Json);

        let d_neg = parse_dev_args(&s(&["json", "--", "-42"])).unwrap();
        assert_eq!(d_neg.input.as_deref(), Some("-42"));

        assert!(parse_dev_args(&s(&[])).is_err());
        assert!(parse_dev_args(&s(&["uuid", "extra"])).is_err());
        assert!(parse_dev_args(&s(&["b64enc"])).is_err());
        assert!(parse_dev_args(&s(&["unknown", "x"])).is_err());
        assert!(parse_dev_args(&s(&["hex", "a", "--bogus"])).is_err());
    }

    #[test]
    fn cli_doctor_hardening_checks_foreground_lock_tokens_seclogon_and_stale_prev() {
        // 1. ForegroundLockTimeout (> 200_000 => Fail)
        assert!(matches!(
            evaluate_foreground_lock_timeout(Some(0)),
            DoctorCheckLevel::Pass(_)
        ));
        assert!(matches!(
            evaluate_foreground_lock_timeout(Some(200_000)),
            DoctorCheckLevel::Pass(_)
        ));
        assert!(matches!(
            evaluate_foreground_lock_timeout(Some(200_001)),
            DoctorCheckLevel::Fail(_)
        ));
        assert!(matches!(
            evaluate_foreground_lock_timeout(Some(2_147_483_647)),
            DoctorCheckLevel::Fail(_)
        ));
        assert!(matches!(
            evaluate_foreground_lock_timeout(None),
            DoctorCheckLevel::Unknown(_)
        ));

        // 2. Medium-IL audited process list & token/DACL evaluator
        for p in [
            "rustwin-bar.exe",
            "rustwin-hub.exe",
            "rustwin-palette.exe",
            "rustwin-pad.exe",
            "rustyfiles-shellguard.exe",
            "rustyfiles.exe",
        ] {
            assert!(is_medium_il_audited_proc(p), "must audit {p}");
        }
        assert!(!is_medium_il_audited_proc("rustwind.exe"));
        assert!(!is_medium_il_audited_proc("notepad.exe"));

        let clean = vec![rustwin_vram::nt_basis::ProcessTokenAudit {
            pid: 100,
            name: "rustwin-bar.exe".into(),
            elevated: false,
            owner_is_user: true,
            user_in_default_dacl: true,
        }];
        assert!(matches!(
            evaluate_medium_il_token_audits(&clean, &[]),
            DoctorCheckLevel::Pass(_)
        ));
        let bad_elev = vec![rustwin_vram::nt_basis::ProcessTokenAudit {
            pid: 101,
            name: "rustwin-hub.exe".into(),
            elevated: true,
            owner_is_user: true,
            user_in_default_dacl: true,
        }];
        assert!(matches!(
            evaluate_medium_il_token_audits(&bad_elev, &[]),
            DoctorCheckLevel::Fail(_)
        ));
        let bad_owner = vec![rustwin_vram::nt_basis::ProcessTokenAudit {
            pid: 102,
            name: "rustwin-pad.exe".into(),
            elevated: false,
            owner_is_user: false,
            user_in_default_dacl: true,
        }];
        assert!(matches!(
            evaluate_medium_il_token_audits(&bad_owner, &[]),
            DoctorCheckLevel::Fail(_)
        ));
        let bad_dacl = vec![rustwin_vram::nt_basis::ProcessTokenAudit {
            pid: 103,
            name: "rustyfiles.exe".into(),
            elevated: false,
            owner_is_user: true,
            user_in_default_dacl: false,
        }];
        assert!(matches!(
            evaluate_medium_il_token_audits(&bad_dacl, &[]),
            DoctorCheckLevel::Fail(_)
        ));

        // 3. seclogon disabled => Warn, manual/auto => Pass
        assert!(matches!(evaluate_seclogon_service(Some(4)), DoctorCheckLevel::Warn(_)));
        assert!(matches!(evaluate_seclogon_service(Some(3)), DoctorCheckLevel::Pass(_)));
        assert!(matches!(evaluate_seclogon_service(Some(2)), DoctorCheckLevel::Pass(_)));
        assert!(matches!(evaluate_seclogon_service(None), DoctorCheckLevel::Unknown(_)));

        // 4. Stale *.prev-* file counter deduplicates dirs and counts accurately
        let tmp = std::env::temp_dir().join(format!("rustwin-prev-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).expect("mkdir");
        for i in 0..4 {
            std::fs::write(tmp.join(format!("rustwin-hub.exe.prev-{i}")), b"x").expect("write");
        }
        std::fs::write(tmp.join("rustwin-hub.exe"), b"x").expect("write");
        assert_eq!(count_stale_prev_files(&[tmp.clone(), tmp.clone()]), 4);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn arc_reg_command_parser_accepts_local_rustyfiles_and_rejects_hostile_paths() {
        let reg_quoted = "\r\nHKEY_CURRENT_USER\\Software\\Classes\\Folder\\shell\\open\\command\r\n    (Default)    REG_SZ    \"C:\\Apps\\RustyFiles\\rustyfiles.exe\" \"%1\"\r\n";
        assert_eq!(
            parse_reg_command_exe(reg_quoted),
            Some(PathBuf::from(r"C:\Apps\RustyFiles\rustyfiles.exe"))
        );

        let reg_unquoted = "    (Default)    REG_SZ    C:\\Users\\Alice\\AppData\\Local\\rustyfiles\\current\\rustyfiles.exe %1\r\n";
        assert_eq!(
            parse_reg_command_exe(reg_unquoted),
            Some(PathBuf::from(
                r"C:\Users\Alice\AppData\Local\rustyfiles\current\rustyfiles.exe"
            ))
        );

        // Non-rustyfiles handler rejected
        let reg_other = "    (Default)    REG_SZ    \"C:\\Windows\\explorer.exe\" \"%1\"\r\n";
        assert_eq!(parse_reg_command_exe(reg_other), None);

        // UNC / network share path rejected (no SMB hijack)
        let reg_unc = "    (Default)    REG_SZ    \"\\\\evil\\share\\rustyfiles.exe\" \"%1\"\r\n";
        assert_eq!(parse_reg_command_exe(reg_unc), None);

        // Relative path rejected
        let reg_rel = "    (Default)    REG_SZ    rustyfiles.exe \"%1\"\r\n";
        assert_eq!(parse_reg_command_exe(reg_rel), None);

        // Empty / garbage rejected
        assert_eq!(parse_reg_command_exe(""), None);
    }

    #[test]
    fn pkg_default_dir_and_arc_fallback_helpers() {
        assert_eq!(
            pkg_default_extract_dir(std::path::Path::new(r"C:\dl\sample.pkg")),
            PathBuf::from(r"C:\dl\sample")
        );
        assert_eq!(
            pkg_default_extract_dir(std::path::Path::new(r"C:\dl\noext")),
            PathBuf::from(r"C:\dl\noext_extracted")
        );

        let s = |xs: &[&str]| xs.iter().map(|x| (*x).to_string()).collect::<Vec<_>>();
        assert_eq!(
            arc_pkg_fallback_args(&s(&["list", r"C:\tmp\app.PKG"])),
            Some(s(&["list", r"C:\tmp\app.PKG"]))
        );
        assert_eq!(
            arc_pkg_fallback_args(&s(&["unpack", "app.pkg", "out_dir"])),
            Some(s(&["extract", "app.pkg", "out_dir"]))
        );
        assert_eq!(
            arc_pkg_fallback_args(&s(&["pack", "a.zip", "src"])),
            None
        );
        assert_eq!(
            arc_pkg_fallback_args(&s(&["list", "a.zip"])),
            None
        );
        assert_eq!(
            arc_pkg_fallback_args(&s(&["unpack", "a.pkg", "--password", "pw"])),
            None
        );
        // Unexpanded REG_EXPAND_SZ must be rejected
        assert_eq!(
            parse_reg_command_exe("    (Default)    REG_EXPAND_SZ    \"%LOCALAPPDATA%\\rustyfiles\\rustyfiles.exe\" \"%1\""),
            None
        );
    }
}
