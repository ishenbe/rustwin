//! `rustwin vram` — Full Desktop VRAM Containment CLI (macOS App Nap + Linux llvmpipe/DRM -> Windows 11).

use std::process::Command;
use std::time::Duration;

use rustwin_vram::display_mode::{
    current_display_mode, restore_display_mode, saved_display_snapshot, set_display_preset,
};
use rustwin_vram::gpu_prio::{
    GpuSchedulingPriority, get_gpu_priority, set_gpu_priority, set_process_eco_qos,
    trim_process_working_set,
};
use rustwin_vram::occlusion::{
    find_windowless_explorer_zombies, foreground_pid, minimize_window_noactivate,
    reclaim_windowless_explorer_zombies, scan_window_occlusion,
};
use rustwin_vram::policy::{
    add_managed_warp_app, apply_dwm_diet, apply_vram_profile, audit_vram_policy, list_warp_apps,
    remove_managed_warp_app, rollback_dwm_diet, rollback_vram_policy, sync_managed_warp_apps,
};
use rustwin_vram::telemetry::{collect_vram_snapshot, list_processes_with_parent};
use rustwin_vram::{
    VramProfile, exe_basename_lower, is_compute_app, should_govern_when_background,
};

use crate::daemon;

const VRAM_USAGE: &str = "\
RustWin Desktop VRAM Governor (`rustwin vram`) — macOS + Linux Techniques in Pure Win32/WDDM Rust

USAGE:
  rustwin vram [status]                  Full VRAM breakdown (Compute vs Desktop/DWM/Shell), policy & occlusion
  rustwin vram top [--limit N]           Live per-PID physical Local VRAM + evicted Shared RAM + GPU priority
  rustwin vram policy <lean|compute|stock> Apply declarative WARP offload + DWM diet + Chromium HKCU policies
  rustwin vram warp list                 List HKCU Direct3D ForceWARP=1 per-app offload entries
  rustwin vram warp add <app.exe>        Route a non-critical app to Microsoft Basic Render Driver (0 MiB VRAM)
  rustwin vram warp remove <app.exe>     Remove an app from RustWin ForceWARP offload
  rustwin vram warp clear                Remove all RustWin-managed ForceWARP entries (preserves user entries)
  rustwin vram trim [--no-minimize] [--reclaim-explorer-zombies]
                                         Live trim: D3DKMT GPU IDLE + EcoQoS + minimize >=99.5%-occluded hogs
  rustwin vram occlusion                 Inspect exact 2D Z-order occlusion % of all visible top-level windows
  rustwin vram diet [--apply|--rollback] Apply or rollback reversible HKCU DWM Compositor Diet only
  rustwin vram display [status|1080p|720p|4k|restore]
                                         Opt-in pure-Rust resolution scaling with atomic snapshot restore
  rustwin vram fit <model.gguf> [--ctx N] [--kv fp16|q8|q4] [--json]
                                         Zero-crate GGUF header parser & live GPU VRAM \"Will It Fit?\" checker
  rustwin vram run-warp <exe> [args...]  Launch any Chromium/Qt/WebView2/RustyFiles app on CPU WARP (0 VRAM)
  rustwin vram restore                   1-click full rollback (HKCU VRAM policy + display resolution)
";

pub struct TrimReport {
    pub before_used_mib: u64,
    pub after_used_mib: u64,
    pub before_desktop_mib: f64,
    pub after_desktop_mib: f64,
    pub gpu_demoted: usize,
    pub gpu_boosted: usize,
    pub ws_trimmed: usize,
    pub windows_minimized: usize,
    pub explorer_zombies_reclaimed: usize,
}

/// Executes an immediate live VRAM/GPU-priority/occlusion trim pass with measured before/after delta.
/// Only boosts compute processes actually holding >= 128 MiB VRAM, and skips permanent priority
/// demotion if `rustwind` daemon is not running (unless explicitly governed by daemon).
pub fn run_live_trim(minimize_occluded: bool, reclaim_zombies: bool) -> TrimReport {
    let before = collect_vram_snapshot();
    let fg_pid = foreground_pid();
    let procs = list_processes_with_parent();
    let fg_exe = procs
        .iter()
        .find(|(pid, _, _)| *pid == fg_pid)
        .map(|(_, _, name)| exe_basename_lower(name));
    let daemon_running = daemon::read_running_pid().is_some();

    let vram_by_pid: std::collections::HashMap<u32, u64> = before
        .processes
        .iter()
        .map(|p| (p.pid, p.local_bytes))
        .collect();

    let mut gpu_demoted = 0usize;
    let mut gpu_boosted = 0usize;
    let mut ws_trimmed = 0usize;

    for (pid, _, name) in &procs {
        if is_compute_app(name) {
            let holding_vram = vram_by_pid
                .get(pid)
                .is_some_and(|&b| b >= 128 * 1024 * 1024);
            if holding_vram && set_gpu_priority(*pid, GpuSchedulingPriority::High) {
                gpu_boosted += 1;
            }
            continue;
        }
        if !should_govern_when_background(name) {
            continue;
        }
        let is_focused = fg_exe
            .as_deref()
            .is_some_and(|fg| fg == exe_basename_lower(name));
        if is_focused {
            continue;
        }
        if daemon_running {
            let _ = set_process_eco_qos(*pid, true);
            if set_gpu_priority(*pid, GpuSchedulingPriority::Idle) {
                gpu_demoted += 1;
            }
        }
        if trim_process_working_set(*pid) {
            ws_trimmed += 1;
        }
    }

    let mut windows_minimized = 0usize;
    if minimize_occluded {
        for w in scan_window_occlusion() {
            if w.fully_occluded && w.eligible_hog && !w.is_iconic && !w.is_foreground
                && minimize_window_noactivate(w.hwnd)
            {
                windows_minimized += 1;
                let _ = trim_process_working_set(w.pid);
            }
        }
    }

    let explorer_zombies_reclaimed = if reclaim_zombies {
        reclaim_windowless_explorer_zombies().len()
    } else {
        0
    };

    if windows_minimized > 0 || explorer_zombies_reclaimed > 0 {
        std::thread::sleep(Duration::from_millis(1200));
    }
    let after = collect_vram_snapshot();

    TrimReport {
        before_used_mib: before.used_mib(),
        after_used_mib: after.used_mib(),
        before_desktop_mib: before.desktop_total_mib(),
        after_desktop_mib: after.desktop_total_mib(),
        gpu_demoted,
        gpu_boosted,
        ws_trimmed,
        windows_minimized,
        explorer_zombies_reclaimed,
    }
}

pub fn restore_all() -> i32 {
    let mut err = 0;
    match rollback_vram_policy() {
        Ok(rep) => println!(
            "  [OK] Rolled back VRAM HKCU policy & ForceWARP ({} registry keys restored from snapshot)",
            rep.dwm_keys_set
        ),
        Err(e) => {
            eprintln!("  [ERR] VRAM policy rollback failed: {e}");
            err = 1;
        }
    }
    if saved_display_snapshot().is_some() {
        match restore_display_mode() {
            Ok(m) => println!("  [OK] Restored primary display -> {}x{} @ {} Hz", m.width, m.height, m.hz),
            Err(e) => {
                eprintln!("  [ERR] Display restore failed: {e}");
                err = 1;
            }
        }
    }
    err
}

fn print_top_table(limit: usize) {
    let snap = collect_vram_snapshot();
    println!("=== RustWin Live Per-Process VRAM (PDH Local Resident vs Evicted Shared) ===");
    if let Some(ref adp) = snap.adapter {
        println!(
            "  Adapter: {} | Used: {} / {} MiB ({}%) | WDDM Budget: {} MiB | WARP: {}",
            adp.name,
            snap.used_mib(),
            adp.dedicated_total_mib,
            snap.vram_pct(),
            adp.wddm_budget_mib,
            if adp.has_warp_adapter { "AVAILABLE" } else { "absent" }
        );
    }
    println!(
        "\n{:<7} {:<28} {:<11} {:>10} {:>10} {:<12}",
        "PID", "PROCESS", "CATEGORY", "LOCAL MiB", "SHARED MiB", "GPU PRIO"
    );
    println!("{}", "-".repeat(84));
    for p in snap.processes.iter().take(limit) {
        let short: String = p.name.chars().take(28).collect();
        let prio = get_gpu_priority(p.pid).map_or("--", |g| g.as_str());
        println!(
            "{:<7} {:<28} {:<11} {:>10.1} {:>10.1} {:<12}",
            p.pid,
            short,
            p.category.as_str(),
            p.local_mib(),
            p.shared_mib(),
            prio
        );
    }
}

pub fn print_vram_status() {
    let snap = collect_vram_snapshot();
    let audit = audit_vram_policy();
    let wins = scan_window_occlusion();
    let occluded_hogs = wins
        .iter()
        .filter(|w| w.fully_occluded && w.eligible_hog && !w.is_iconic)
        .count();
    let zombies = find_windowless_explorer_zombies();

    println!("=== RustWin Desktop VRAM Governor Status ===");
    match snap.adapter {
        Some(ref adp) => {
            println!("  GPU Adapter:    {} (hw adapters: {}, WARP: {})",
                adp.name,
                adp.hardware_adapter_count,
                if adp.has_warp_adapter { "READY" } else { "absent" }
            );
            println!(
                "  Total VRAM:     {} / {} MiB ({}% used) | WDDM Budget: {} MiB | AvailRes: {} MiB",
                snap.used_mib(),
                adp.dedicated_total_mib,
                snap.vram_pct(),
                adp.wddm_budget_mib,
                adp.available_for_reservation_mib
            );
        }
        None => println!("  GPU Adapter:    DXGI query unavailable"),
    }

    println!(
        "  VRAM Split:     Compute {:.1} MiB | Desktop Total {:.1} MiB (Compositor {:.1} + Shell {:.1} + Apps {:.1}) | Other {:.1} MiB",
        snap.compute_total_mib(),
        snap.desktop_total_mib(),
        snap.compositor_local_bytes as f64 / (1024.0 * 1024.0),
        snap.shell_local_bytes as f64 / (1024.0 * 1024.0),
        snap.desktop_local_bytes as f64 / (1024.0 * 1024.0),
        snap.other_local_bytes as f64 / (1024.0 * 1024.0),
    );
    if !snap.active_leases.is_empty() || !snap.gpu_owners.is_empty() {
        println!(
            "  GPU Leases:     leases=[{}] gpu_owners=[{}]",
            snap.active_leases.join(", "),
            snap.gpu_owners.join(", ")
        );
    } else {
        println!("  GPU Leases:     none active");
    }

    println!("\n[Containment Policy (macOS + Linux -> Win11 HKCU)]");
    println!("  Active Profile:           {}", audit.active_profile.as_str().to_uppercase());
    println!(
        "  Direct3D ForceWARP=1:     {} RustWin-managed apps ({} user-owned preserved)",
        audit.managed_warp_apps.len(),
        audit.user_warp_apps.len()
    );
    println!(
        "  DWM Compositor Diet:      TransparencyOff={} HibernateThumbsOff={} AeroPeekOff={} PreviewDesktopOff={} MinAnimateOff={}",
        audit.transparency_off,
        audit.hibernate_thumbs_off,
        audit.aero_peek_off,
        audit.preview_desktop_off,
        audit.min_animate_off
    );
    println!(
        "  Browser / WebView2:       BraveMemorySaver={} BraveHwAccelOff={} WebView2WarpEnv={}",
        audit.brave_memory_saver, audit.brave_hw_accel_off, audit.webview2_warp_env
    );

    println!("\n[Window Occlusion & Shell Hygiene]");
    println!("  Occluded hog windows (>=99.5%): {occluded_hogs}");
    println!("  Explorer /factory zombies: {} {:?}", zombies.len(), zombies);
    if let Some(m) = current_display_mode() {
        let snap_tag = saved_display_snapshot()
            .map(|s| format!(" (snapshot saved: {}x{}@{}Hz)", s.width, s.height, s.hz))
            .unwrap_or_default();
        println!("  Primary Display:           {}x{} @ {} Hz{snap_tag}", m.width, m.height, m.hz);
    }

    println!("\n[Top 10 Physical Resident VRAM Consumers (PDH Local Usage)]");
    println!(
        "{:<7} {:<28} {:<11} {:>10} {:>10} {:<12}",
        "PID", "PROCESS", "CATEGORY", "LOCAL MiB", "SHARED MiB", "GPU PRIO"
    );
    println!("{}", "-".repeat(84));
    for p in snap.processes.iter().take(10) {
        let short: String = p.name.chars().take(28).collect();
        let prio = get_gpu_priority(p.pid).map_or("--", |g| g.as_str());
        println!(
            "{:<7} {:<28} {:<11} {:>10.1} {:>10.1} {:<12}",
            p.pid,
            short,
            p.category.as_str(),
            p.local_mib(),
            p.shared_mib(),
            prio
        );
    }
}

fn print_occlusion_table() {
    let wins = scan_window_occlusion();
    println!("=== RustWin 2D Z-Order Window Occlusion Map (macOS App Nap Engine) ===");
    println!(
        "{:<7} {:<22} {:>7} {:<7} {:<5} {:<4} TITLE",
        "PID", "EXE", "OCCL%", "STATE", "HOG", "FG"
    );
    println!("{}", "-".repeat(92));
    for w in wins {
        let state = if w.is_iconic {
            "ICONIC"
        } else if w.fully_occluded {
            "HIDDEN"
        } else {
            "VIS"
        };
        let exe_s: String = w.exe_name.chars().take(22).collect();
        let title_s: String = w.title.chars().take(42).collect();
        println!(
            "{:<7} {:<22} {:>6.1}% {:<7} {:<5} {:<4} {title_s}",
            w.pid,
            exe_s,
            w.occluded_pct,
            state,
            if w.eligible_hog { "yes" } else { "-" },
            if w.is_foreground { "FG" } else { "-" },
        );
    }
}

fn run_on_warp(args: &[String]) -> i32 {
    let Some(exe) = args.first() else {
        eprintln!("Usage: rustwin vram run-warp <exe> [args...]");
        return 2;
    };
    let lower = exe_basename_lower(exe);
    let is_chromium = matches!(
        lower.as_str(),
        "brave.exe" | "chrome.exe" | "msedge.exe" | "discord.exe" | "electron.exe" | "spotify.exe"
    );
    let mut cmd = Command::new(exe);
    if is_chromium {
        cmd.arg("--use-angle=warp");
    }
    cmd.args(&args[1..])
        .env("RUSTYFILES_RENDERER", "cpu")
        .env("QT_OPENGL", "software")
        .env("QT_QUICK_BACKEND", "software")
        .env("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS", "--use-angle=warp");
    match cmd.spawn() {
        Ok(child) => {
            println!(
                "OK spawned '{}' on CPU WARP / software rendering (PID {})",
                exe,
                child.id()
            );
            0
        }
        Err(e) => {
            eprintln!("ERROR launching '{exe}': {e}");
            1
        }
    }
}

pub fn run_vram_cmd(args: &[String]) -> i32 {
    let sub = args.first().map(String::as_str).unwrap_or("status");
    let rest = if args.is_empty() { &[][..] } else { &args[1..] };

    match sub {
        "status" => {
            print_vram_status();
            0
        }
        "top" => {
            let limit = rest
                .iter()
                .position(|a| a == "--limit")
                .and_then(|i| rest.get(i + 1))
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(20)
                .clamp(1, 100);
            print_top_table(limit);
            0
        }
        "policy" => match rest.first().and_then(|s| VramProfile::parse(s)) {
            Some(prof) => match apply_vram_profile(prof) {
                Ok(rep) => {
                    println!(
                        "OK applied VRAM containment profile -> {}",
                        rep.profile.as_str().to_uppercase()
                    );
                    println!(
                        "  ForceWARP apps: {} | DWM keys: {} | Browser policies: {} | Env vars: {}",
                        rep.warp_apps_configured,
                        rep.dwm_keys_set,
                        rep.browser_policies_set,
                        rep.env_vars_updated
                    );
                    if rep.profile != VramProfile::Stock {
                        println!(
                            "  Note: ForceWARP=1 and Chromium policies apply cleanly as targeted apps launch/relaunch."
                        );
                    }
                    0
                }
                Err(e) => {
                    eprintln!("ERROR applying VRAM policy: {e}");
                    1
                }
            },
            None => {
                eprintln!("Usage: rustwin vram policy <lean|compute|stock>");
                2
            }
        },
        "warp" => match rest.first().map(String::as_str).unwrap_or("list") {
            "list" => {
                let apps = list_warp_apps();
                println!("=== Direct3D ForceWARP=1 Offload Table ({} entries) ===", apps.len());
                for a in apps {
                    let owner = if a.rustwin_managed { "rustwin" } else { "user" };
                    println!("  {:<15} [{owner:<7}] {:<30} ({})", a.subkey, a.exe, a.behaviors);
                }
                0
            }
            "add" => match rest.get(1) {
                Some(exe) => match add_managed_warp_app(exe) {
                    Ok(n) => {
                        println!("OK added '{exe}' to ForceWARP offload ({n} managed apps active)");
                        0
                    }
                    Err(e) => {
                        eprintln!("ERROR: {e}");
                        1
                    }
                },
                None => {
                    eprintln!("Usage: rustwin vram warp add <app.exe>");
                    2
                }
            },
            "remove" => match rest.get(1) {
                Some(exe) => match remove_managed_warp_app(exe) {
                    Ok(n) => {
                        println!("OK removed '{exe}' from ForceWARP offload ({n} managed apps remain)");
                        0
                    }
                    Err(e) => {
                        eprintln!("ERROR: {e}");
                        1
                    }
                },
                None => {
                    eprintln!("Usage: rustwin vram warp remove <app.exe>");
                    2
                }
            },
            "clear" => match sync_managed_warp_apps(&[]) {
                Ok(_) => {
                    println!("OK cleared all RustWin-managed ForceWARP entries (user entries preserved)");
                    0
                }
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    1
                }
            },
            other => {
                eprintln!("Unknown warp subcommand '{other}' (expected: list, add, remove, clear)");
                2
            }
        },
        "trim" => {
            let minimize = !rest.iter().any(|a| a == "--no-minimize");
            let reclaim_zombies = rest.iter().any(|a| a == "--reclaim-explorer-zombies");
            let rep = run_live_trim(minimize, reclaim_zombies);
            let delta_total = rep.after_used_mib as i64 - rep.before_used_mib as i64;
            let delta_desktop = rep.after_desktop_mib - rep.before_desktop_mib;
            println!("=== RustWin Live VRAM Trim Result ===");
            println!(
                "  Total GPU VRAM:    {} -> {} MiB ({:+} MiB)",
                rep.before_used_mib, rep.after_used_mib, delta_total
            );
            println!(
                "  Desktop VRAM:      {:.1} -> {:.1} MiB ({:+.1} MiB)",
                rep.before_desktop_mib, rep.after_desktop_mib, delta_desktop
            );
            println!(
                "  Actions:           GPU IDLE demoted={} | Compute HIGH boosted={} | WS trimmed={} | Occluded minimized={} | Explorer zombies reclaimed={}",
                rep.gpu_demoted,
                rep.gpu_boosted,
                rep.ws_trimmed,
                rep.windows_minimized,
                rep.explorer_zombies_reclaimed
            );
            0
        }
        "occlusion" => {
            print_occlusion_table();
            0
        }
        "diet" => {
            if rest.iter().any(|a| a == "--rollback") {
                match rollback_dwm_diet() {
                    Ok(n) => {
                        println!("OK rolled back {n} DWM Compositor Diet HKCU keys from snapshot (ForceWARP & browser policies preserved).");
                        0
                    }
                    Err(e) => {
                        eprintln!("ERROR: {e}");
                        1
                    }
                }
            } else if rest.iter().any(|a| a == "--apply") {
                match apply_dwm_diet() {
                    Ok(n) => {
                        println!("OK applied reversible HKCU DWM Compositor Diet ({n} keys).");
                        0
                    }
                    Err(e) => {
                        eprintln!("ERROR: {e}");
                        1
                    }
                }
            } else {
                let a = audit_vram_policy();
                println!(
                    "DWM Diet: TransparencyOff={} HibernateThumbsOff={} AeroPeekOff={} PreviewDesktopOff={} MinAnimateOff={}",
                    a.transparency_off,
                    a.hibernate_thumbs_off,
                    a.aero_peek_off,
                    a.preview_desktop_off,
                    a.min_animate_off
                );
                0
            }
        }
        "display" => match rest.first().map(String::as_str).unwrap_or("status") {
            "status" => {
                if let Some(m) = current_display_mode() {
                    println!("Primary display: {}x{} @ {} Hz", m.width, m.height, m.hz);
                }
                if let Some(s) = saved_display_snapshot() {
                    println!("Saved snapshot:  {}x{} @ {} Hz", s.width, s.height, s.hz);
                }
                0
            }
            "restore" => match restore_display_mode() {
                Ok(m) => {
                    println!("OK restored display -> {}x{} @ {} Hz", m.width, m.height, m.hz);
                    0
                }
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    1
                }
            },
            preset => match set_display_preset(preset) {
                Ok(m) => {
                    println!("OK switched display -> {}x{} @ {} Hz (use `rustwin vram display restore` to revert)", m.width, m.height, m.hz);
                    0
                }
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    1
                }
            },
        },
        "fit" => run_gguf_fit_cmd(rest),
        "run-warp" => run_on_warp(rest),
        "restore" => restore_all(),
        "-h" | "--help" | "help" => {
            print!("{VRAM_USAGE}");
            0
        }
        other => {
            eprintln!("Unknown vram subcommand: {other}\n\n{VRAM_USAGE}");
            2
        }
    }
}

/// Zero-crate GGUF "Will It Fit?" live VRAM checker (`rustwin vram fit <model.gguf> [--ctx 8192] [--kv fp16|q8|q4] [--json]`).
pub fn run_gguf_fit_cmd(args: &[String]) -> i32 {
    let mut model_path: Option<std::path::PathBuf> = None;
    let mut ctx_tokens: u32 = 8192;
    let mut kv_quant = rustwin_vram::gguf::KvQuant::Fp16;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--ctx" | "-c" => {
                if let Some(v) = args.get(i + 1).and_then(|s| s.parse::<u32>().ok()) {
                    ctx_tokens = v.clamp(256, 2_097_152);
                    i += 2;
                } else {
                    eprintln!("ERROR: --ctx requires a positive integer token count");
                    return 2;
                }
            }
            "--kv" => {
                if let Some(q) = args.get(i + 1).and_then(|s| rustwin_vram::gguf::KvQuant::parse(s)) {
                    kv_quant = q;
                    i += 2;
                } else {
                    eprintln!("ERROR: --kv expects fp16, q8, or q4");
                    return 2;
                }
            }
            "--json" => {
                as_json = true;
                i += 1;
            }
            "-h" | "--help" => {
                println!("Usage: rustwin vram fit <model.gguf> [--ctx 8192] [--kv fp16|q8|q4] [--json]");
                return 0;
            }
            other if !other.starts_with("--") && model_path.is_none() => {
                model_path = Some(std::path::PathBuf::from(other));
                i += 1;
            }
            _ => i += 1,
        }
    }

    let Some(path) = model_path else {
        eprintln!("Usage: rustwin vram fit <model.gguf> [--ctx 8192] [--kv fp16|q8|q4] [--json]");
        return 2;
    };

    match rustwin_vram::gguf::check_gguf_fit_live_cli(&path, ctx_tokens, kv_quant) {
        Ok(rep) => {
            if as_json {
                println!("{}", rep.to_json());
                return 0;
            }
            println!("=== RustWin GGUF Live VRAM Fit Check (0 crates, header-only) ===");
            println!(
                "  Model:        {} ({}, arch={}, shards={})",
                rep.model.name, rep.model.quant_label, rep.model.architecture, rep.model.shard_count
            );
            println!(
                "  Topology:     {} layers | n_embd={} | heads={} (KV={} GQA) | train_ctx={}",
                rep.model.n_layers,
                rep.model.n_embd,
                rep.model.n_head,
                rep.model.n_head_kv,
                rep.model.train_context_len
            );
            println!(
                "  Memory Need:  {:.1} MiB ({:.2} GiB) = weights {:.1} + KV@{} ({}) {:.1} + runtime est {:.1}",
                rep.total_required_mib,
                rep.total_required_mib / 1024.0,
                rep.weights_mib,
                rep.context_tokens,
                rep.kv_quant.as_str(),
                rep.kv_cache_mib,
                rep.runtime_overhead_mib
            );
            println!(
                "  Live GPU:     {} | used {} / {} MiB | free {} MiB (+{:.0} MiB desktop reclaimable)",
                rep.gpu_name,
                rep.gpu_used_mib,
                rep.gpu_total_mib,
                rep.gpu_free_mib,
                rep.reclaimable_desktop_mib
            );
            if !rep.reclaim_candidates.is_empty() {
                let top: Vec<String> = rep
                    .reclaim_candidates
                    .iter()
                    .map(|c| format!("{} ({:.0} MiB)", c.name, c.vram_mib))
                    .collect();
                println!("  Desktop Hogs: {}", top.join(", "));
            }
            println!("  Verdict:      [{}] {}", rep.verdict.as_str(), rep.summary);
            0
        }
        Err(e) => {
            eprintln!("ERROR inspecting GGUF {}: {e}", path.display());
            1
        }
    }
}

/// Open `gpu-lease/1` CLI (`rustwin lease <status|runtimes|acquire|renew|release|yield>`).
pub fn run_lease_cmd(args: &[String]) -> i32 {
    let sub = args.first().map(String::as_str).unwrap_or("status");
    let rest = if args.len() > 1 { &args[1..] } else { &[] };
    let as_json = rest.iter().any(|a| a == "--json");

    match sub {
        "status" => match rustwin_vram::ipc::send_request("{\"cmd\":\"gpu.lease.status\"}", 350) {
            Ok(resp) if rustwin_vram::ipc::ipc_get_bool(&resp, "ok") == Some(true) => {
                if as_json {
                    println!("{resp}");
                } else {
                    let gpu = rustwin_vram::ipc::ipc_get_str(&resp, "gpu_name").unwrap_or_else(|| "Unknown GPU".into());
                    let used = rustwin_vram::ipc::ipc_get_u64(&resp, "used_vram_mib").unwrap_or(0);
                    let free = rustwin_vram::ipc::ipc_get_u64(&resp, "free_vram_mib").unwrap_or(0);
                    let total = rustwin_vram::ipc::ipc_get_u64(&resp, "total_vram_mib").unwrap_or(0);
                    let active = rustwin_vram::ipc::ipc_get_u64(&resp, "active_count").unwrap_or(0);
                    let yield_act = rustwin_vram::ipc::ipc_get_bool(&resp, "yield_active") == Some(true);
                    let resume_ok = rustwin_vram::ipc::ipc_get_bool(&resp, "clear_to_resume") == Some(true);
                    println!("=== RustWin Open GPU Lease Broker (gpu-lease/1) ===");
                    println!("  GPU:             {gpu} ({used}/{total} MiB used, {free} MiB free)");
                    println!("  Active Leases:   {active} | Yield Active: {yield_act} | Clear To Resume: {resume_ok}");
                    println!("  Raw JSON:        {resp}");
                }
                0
            }
            Ok(resp) => {
                eprintln!("Daemon online but predates gpu-lease/1 ({resp})");
                1
            }
            Err(_) => {
                eprintln!("rustwind daemon offline — start `rustwind` to use live gpu-lease/1 broker.");
                1
            }
        },
        "runtimes" => {
            let list = rustwin_vram::ai_adapters::discover_local_ai_runtimes();
            if as_json {
                let items: Vec<String> = list
                    .iter()
                    .map(rustwin_vram::ai_adapters::LocalAiRuntimeStatus::to_json)
                    .collect();
                println!("{{\"ok\":true,\"protocol\":\"gpu-lease/1\",\"runtimes\":[{}]}}", items.join(","));
                return 0;
            }
            println!("=== Local Loopback AI Runtimes (127.0.0.1 only) ===");
            for rt in list {
                let state = if rt.online { "ONLINE" } else { "offline" };
                let models = if rt.loaded_models.is_empty() {
                    "-".into()
                } else {
                    rt.loaded_models.join(", ")
                };
                println!(
                    "  {:<13} :{:<5} {:<7} | models={} | vram={} MiB | http_unload={}",
                    rt.runtime, rt.port, state, models, rt.reported_vram_mib, rt.supports_http_unload
                );
            }
            0
        }
        "yield" => {
            let dry_run = rest.iter().any(|a| a == "--dry-run");
            let actions = rustwin_vram::ai_adapters::yield_local_ai_runtimes(dry_run);
            if as_json {
                let items: Vec<String> = actions
                    .iter()
                    .map(rustwin_vram::ai_adapters::RuntimeYieldAction::to_json)
                    .collect();
                println!("{{\"ok\":true,\"protocol\":\"gpu-lease/1\",\"dry_run\":{dry_run},\"actions\":[{}]}}", items.join(","));
                return 0;
            }
            println!(
                "=== RustWin Cooperative AI VRAM Yield ({}) ===",
                if dry_run { "DRY-RUN" } else { "LIVE" }
            );
            if actions.is_empty() {
                println!("  No local AI runtimes detected on 127.0.0.1 (:11434/:8188/:1234/:8080).");
            }
            for a in actions {
                println!(
                    "  [{}] {:<12} {:<24} {}",
                    if a.ok { "OK" } else { "ERR" },
                    a.runtime,
                    a.target,
                    a.detail
                );
            }
            0
        }
        "acquire" => {
            let arg_val = |flag: &str| -> Option<String> {
                rest.iter().position(|a| a == flag).and_then(|i| rest.get(i + 1)).cloned()
            };
            let holder = arg_val("--name").unwrap_or_else(|| "cli".into());
            let prio = arg_val("--priority").unwrap_or_else(|| "compute".into());
            let vram_mb: u64 = arg_val("--vram-mb").and_then(|v| v.parse().ok()).unwrap_or(0);
            let ttl: u64 = arg_val("--ttl").and_then(|v| v.parse().ok()).unwrap_or(60);
            let yield_ai = rest.iter().any(|a| a == "--yield-ai");
            // One-shot CLI acquire sets `manual:true` (TTL-only lease) so it survives after
            // this short-lived CLI process exits and can be renewed/released cleanly.
            let req = format!(
                "{{\"cmd\":\"gpu.lease.acquire\",\"holder\":\"{}\",\"manual\":true,\"priority\":\"{}\",\"requested_mib\":{vram_mb},\"ttl_secs\":{ttl},\"yield_ai\":{yield_ai}}}",
                rustwin_vram::json_escape(&holder),
                rustwin_vram::json_escape(&prio),
            );
            match rustwin_vram::ipc::send_request(&req, 350) {
                Ok(resp) => {
                    println!("{resp}");
                    i32::from(rustwin_vram::ipc::ipc_get_bool(&resp, "ok") != Some(true))
                }
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    1
                }
            }
        }
        "renew" => {
            let Some(lid) = rest.first().and_then(|s| s.parse::<u64>().ok()) else {
                eprintln!("Usage: rustwin lease renew <lease_id> [ttl_secs]");
                return 2;
            };
            let ttl = rest.get(1).and_then(|s| s.parse::<u64>().ok()).unwrap_or(60);
            let req = format!("{{\"cmd\":\"gpu.lease.renew\",\"lease_id\":{lid},\"ttl_secs\":{ttl}}}");
            match rustwin_vram::ipc::send_request(&req, 350) {
                Ok(resp) => {
                    println!("{resp}");
                    i32::from(rustwin_vram::ipc::ipc_get_bool(&resp, "ok") != Some(true))
                }
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    1
                }
            }
        }
        "release" => {
            let Some(lid) = rest.first().and_then(|s| s.parse::<u64>().ok()) else {
                eprintln!("Usage: rustwin lease release <lease_id>");
                return 2;
            };
            let req = format!("{{\"cmd\":\"gpu.lease.release\",\"lease_id\":{lid}}}");
            match rustwin_vram::ipc::send_request(&req, 350) {
                Ok(resp) => {
                    println!("{resp}");
                    i32::from(rustwin_vram::ipc::ipc_get_bool(&resp, "ok") != Some(true))
                }
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    1
                }
            }
        }
        _ => {
            println!("Usage: rustwin lease <status|runtimes|yield [--dry-run]|acquire [--name N --priority compute|interactive|game --vram-mb M --ttl S --yield-ai]|renew <id> [ttl]|release <id>> [--json]");
            0
        }
    }
}

/// Win32 Job Object GPU-leased process runner (`rustwin run --lease [opts] -- <cmd> [args...]`).
pub fn run_leased_process_cmd(args: &[String]) -> i32 {
    let mut holder: Option<String> = None;
    let mut priority = rustwin_vram::gpu_lease::LeasePriority::Compute;
    let mut requested_mib: u64 = 0;
    let mut ttl_secs: u64 = 60;
    let mut yield_ai = false;
    let mut cmd_start: Option<usize> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--" => {
                cmd_start = Some(i + 1);
                break;
            }
            "--lease" => i += 1,
            "--yield-ai" => {
                yield_ai = true;
                i += 1;
            }
            "--name" => {
                if let Some(v) = args.get(i + 1) {
                    holder = Some(v.clone());
                    i += 2;
                } else {
                    eprintln!("ERROR: --name requires a value");
                    return 2;
                }
            }
            "--priority" => {
                if let Some(v) = args.get(i + 1) {
                    priority = rustwin_vram::gpu_lease::LeasePriority::parse(v);
                    i += 2;
                } else {
                    eprintln!("ERROR: --priority requires background|compute|interactive|game");
                    return 2;
                }
            }
            "--vram-mb" => {
                if let Some(v) = args.get(i + 1).and_then(|s| s.parse::<u64>().ok()) {
                    requested_mib = v;
                    i += 2;
                } else {
                    eprintln!("ERROR: --vram-mb requires a number");
                    return 2;
                }
            }
            "--ttl" => {
                if let Some(v) = args.get(i + 1).and_then(|s| s.parse::<u64>().ok()) {
                    ttl_secs = v;
                    i += 2;
                } else {
                    eprintln!("ERROR: --ttl requires seconds (5..=3600)");
                    return 2;
                }
            }
            "-h" | "--help" => {
                println!("Usage: rustwin run --lease [--name <holder>] [--priority background|compute|interactive|game] [--vram-mb N] [--ttl 60] [--yield-ai] -- <cmd> [args...]");
                return 0;
            }
            _ => {
                cmd_start = Some(i);
                break;
            }
        }
    }

    let Some(start) = cmd_start.filter(|&idx| idx < args.len()) else {
        eprintln!("Usage: rustwin run --lease [--name <holder>] [--priority game|compute] [--vram-mb N] [--yield-ai] -- <cmd> [args...]");
        return 2;
    };
    let program = args[start].clone();
    let child_args = args[start + 1..].to_vec();
    let holder_name = holder.unwrap_or_else(|| {
        std::path::Path::new(&program)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| program.clone())
    });

    let cfg = rustwin_vram::job_runner::LeaseRunConfig {
        holder: holder_name,
        priority,
        requested_mib,
        ttl_secs,
        yield_ai_before_start: yield_ai,
        program,
        args: child_args,
    };
    match rustwin_vram::job_runner::run_with_gpu_lease(&cfg) {
        Ok(out) => {
            if !out.assigned_to_job {
                eprintln!("[rustwin run] warning: child was not attached to Win32 Job Object (orphan kill-on-close inactive)");
            }
            if out.yield_requested_during_run {
                eprintln!("[rustwin run] notice: gpu-lease/1 yield was requested during this run by a higher-priority GPU workload");
            }
            out.exit_code
        }
        Err(e) => {
            eprintln!("ERROR: {e}");
            1
        }
    }
}
