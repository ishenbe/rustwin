//! `rustwin ai` — Native AI-Native OS Bridge for AI Universe (`hub-rs`), AI-OS, Mei v2/v6.5,
//! Local `llama-server` Inference Fleet, Ishenbe Browser MCP, and Shared Workstation GPU Leases.
//!
//! Strict workstation safety contracts:
//! - Strictly READ-ONLY against external AI agent repos and workstation GPU lease/owner directories.
//! - Never calls `gpu_mode.ps1 normal` and never creates/deletes `.owner` files.
//! - Honors external `EDITOR.owner` absolute GPU priority: refuses to launch full GPU Mei
//!   or run aggressive GPU compute prep when an active editor owner lock exists.
//! - Uses fast loopback-only (`127.0.0.1`) TCP/HTTP probes (`<= 220 ms` timeout) so HUD telemetry
//!   stays sub-second even when all AI services are offline.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

use crate::browser;
use crate::os_mode::{self, OsMode};
use crate::sys::{CREATE_NO_WINDOW, json_escape};
use crate::vram;
use rustwin_vram::paths;
use rustwin_vram::telemetry::{collect_vram_snapshot, read_workstation_gpu_leases};

pub const AI_UNIVERSE_PORT: u16 = 8780;
pub const AI_OS_DAEMON_PORT: u16 = 8765;
pub const AI_OS_UI_PORT: u16 = 8770;
pub const MEI_WEBUI_PORT: u16 = 28770;
pub const ISHENBE_DAEMON_PORT: u16 = 9333;

pub fn resolve_ai_universe_exe() -> Option<PathBuf> {
    paths::resolve_asset_path(
        "ai_universe_exe",
        "RUSTWIN_AI_UNIVERSE_EXE",
        &["AI Universe.exe"],
        &[],
        false,
    )
}

fn resolve_ai_os_start_script() -> Option<PathBuf> {
    paths::resolve_asset_path(
        "ai_os_start_script",
        "RUSTWIN_AI_OS_START_SCRIPT",
        &[],
        &[],
        false,
    )
}

fn resolve_ai_os_ui_dir() -> Option<PathBuf> {
    paths::resolve_asset_path(
        "ai_os_ui_dir",
        "RUSTWIN_AI_OS_UI_DIR",
        &[],
        &[],
        true,
    )
}

fn resolve_mei_v2_python() -> Option<PathBuf> {
    paths::resolve_asset_path(
        "mei_v2_python",
        "RUSTWIN_MEI_V2_PYTHON",
        &[],
        &[],
        false,
    )
}

fn ishenbe_daemon_token_path() -> PathBuf {
    paths::data_dir().join("ishenbe-daemon.token.json")
}

fn ishenbe_state_dir() -> PathBuf {
    paths::data_dir().join("ishenbe-state")
}

pub const BERRY_DFLASH_MIN_FREE_MIB: u64 = 12_800;
pub const BERRY_SOLO_MIN_FREE_MIB: u64 = 11_400;
pub const LFM3_CASCADE_MIN_FREE_MIB: u64 = 5_760;
pub const LLM_12B_Q4_MIN_FREE_MIB: u64 = 7_500;

#[derive(Debug, Clone)]
pub struct ServiceProbe {
    pub id: &'static str,
    pub label: &'static str,
    pub port: u16,
    pub installed: bool,
    pub online: bool,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct LlamaNode {
    pub role: &'static str,
    pub model_hint: &'static str,
    pub port: u16,
    pub gpu_vram: &'static str,
    pub online: bool,
}

#[derive(Debug, Clone)]
pub struct AiEcosystemSnapshot {
    pub gpu_name: String,
    pub total_vram_mib: u64,
    pub used_vram_mib: u64,
    pub free_vram_mib: u64,
    pub desktop_vram_mib: f64,
    pub compute_vram_mib: f64,
    pub gpu_owner_locked: bool,
    pub active_leases: Vec<String>,
    pub ready_berry_dflash: bool,
    pub ready_berry_solo: bool,
    pub ready_lfm3_cascade: bool,
    pub ready_llm_12b: bool,
    pub services: Vec<ServiceProbe>,
    pub llama_nodes: Vec<LlamaNode>,
    pub ishenbe_ready: bool,
}

/// Fast loopback-only HTTP GET probe with strict timeout & 8 KB body cap.
fn probe_local_http(port: u16, path: &str) -> Option<String> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(140)).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(220)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(140)));
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nUser-Agent: RustWin-AI-Bridge/0.9\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).ok()?;
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 1024];
    while buf.len() < 8192 {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(_) => break,
        }
    }
    let text = String::from_utf8_lossy(&buf);
    let first_line = text.lines().next().unwrap_or("");
    if !first_line.contains(" 200 ") {
        return None;
    }
    let body = text
        .split_once("\r\n\r\n")
        .map_or("", |(_, b)| b.trim())
        .to_string();
    Some(body)
}

fn probe_local_tcp(port: u16) -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    TcpStream::connect_timeout(&addr, Duration::from_millis(90)).is_ok()
}

fn post_local_empty(port: u16, path: &str) -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(160)) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(250)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(160)));
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    if stream.write_all(req.as_bytes()).is_err() {
        return false;
    }
    let mut head = [0u8; 128];
    let n = stream.read(&mut head).unwrap_or(0);
    let s = String::from_utf8_lossy(&head[..n]);
    s.contains(" 200 ") || s.contains(" 204 ")
}

fn summarize_json_hint(body: &str, keys: &[&str]) -> String {
    let mut out = Vec::new();
    for k in keys {
        let needle = format!("\"{k}\":");
        if let Some(pos) = body.find(&needle) {
            let rest = body[pos + needle.len()..].trim_start();
            let val: String = if let Some(after_q) = rest.strip_prefix('"') {
                after_q.chars().take_while(|&c| c != '"').take(28).collect()
            } else {
                rest.chars()
                    .take_while(|c| !matches!(c, ',' | '}' | ']' | '\r' | '\n'))
                    .take(20)
                    .collect()
            };
            if !val.is_empty() {
                out.push(format!("{k}={val}"));
            }
        }
    }
    if out.is_empty() {
        "HTTP 200 OK".into()
    } else {
        out.join(" · ")
    }
}

/// Returns `(gpu_owners, quiet_leases)` from `<data_dir>\gpu-owners\*.owner` and
/// `<data_dir>\gpu-leases\*.json` (or `RUSTWIN_GPU_*_DIR`, strictly read-only).
pub fn active_gpu_blockers() -> (Vec<String>, Vec<String>) {
    let (quiet_leases, gpu_owners) = read_workstation_gpu_leases();
    (gpu_owners, quiet_leases)
}

pub fn collect_ai_snapshot() -> AiEcosystemSnapshot {
    let snap = collect_vram_snapshot();
    let gpu_owner_locked = !snap.gpu_owners.is_empty();

    let (gpu_name, total_vram_mib, used_vram_mib) = match snap.adapter {
        Some(ref a) => (
            a.name.clone(),
            a.dedicated_total_mib,
            snap.used_mib(),
        ),
        None => ("No DXGI GPU".into(), 0, 0),
    };
    let free_vram_mib = total_vram_mib.saturating_sub(used_vram_mib);

    let llama_specs: [(&str, &str, u16, &str); 8] = [
        ("Mei BerryLM-OS", "Primary 6.5 (11.4-12.8 GiB)", 28094, "GPU ~12 GB"),
        ("Mei LFM3 Router", "d1-2B Cascade Router", 28091, "GPU ~1.6 GB"),
        ("Mei LFM3 Exec", "LFM3-1.7B Cascade Exec", 28092, "GPU ~1.5 GB"),
        ("Mei LFM3 Eye", "LFM3-VL-2B Vision", 28093, "GPU/CPU ~2.0 GB"),
        ("Mei Work (Legacy)", "Qwen3.5-9B / eco_4b", 28081, "GPU ~3.4-7.5 GB"),
        ("Mei Deep Tier", "Qwen4-35B-A3B / Inkling", 28084, "GPU/Hybrid"),
        ("Mei Embeddings", "CPU-only (-ngl 0)", 28083, "0 MiB VRAM"),
        ("Local 12B LLM", "12B-IT Q4", 8091, "GPU ~7.0 GB"),
    ];

    // Probe all 13 local loopback endpoints in parallel so total latency stays <= 250 ms.
    let (uni_body, aios_body, aios_ui_up, mei_body, ishenbe_up, llama_online) = std::thread::scope(|s| {
        let h_uni = s.spawn(|| probe_local_http(AI_UNIVERSE_PORT, "/api/health"));
        let h_aios = s.spawn(|| probe_local_http(AI_OS_DAEMON_PORT, "/api/health"));
        let h_ui = s.spawn(|| probe_local_tcp(AI_OS_UI_PORT));
        let h_mei = s.spawn(|| {
            if rustwin_vram::mei_bridge::is_mei_pipe_online() {
                Some(rustwin_vram::mei_bridge::fetch_status_json())
            } else {
                probe_local_http(MEI_WEBUI_PORT, "/api/status")
            }
        });
        let h_ish = s.spawn(|| probe_local_tcp(ISHENBE_DAEMON_PORT));
        let h_llms: Vec<_> = llama_specs
            .iter()
            .map(|(_, _, port, _)| {
                let p = *port;
                s.spawn(move || probe_local_http(p, "/health").is_some())
            })
            .collect();
        let llm_states: Vec<bool> = h_llms
            .into_iter()
            .map(|h| h.join().unwrap_or(false))
            .collect();
        (
            h_uni.join().ok().flatten(),
            h_aios.join().ok().flatten(),
            h_ui.join().unwrap_or(false),
            h_mei.join().ok().flatten(),
            h_ish.join().unwrap_or(false),
            llm_states,
        )
    });

    let uni_probe = ServiceProbe {
        id: "ai_universe",
        label: "AI Universe (hub-rs)",
        port: AI_UNIVERSE_PORT,
        installed: resolve_ai_universe_exe().is_some(),
        online: uni_body.is_some(),
        detail: uni_body
            .as_deref()
            .map_or_else(|| "Offline".into(), |b| summarize_json_hint(b, &["version", "active_jobs", "voice_ready"])),
    };

    let aios_probe = ServiceProbe {
        id: "ai_os",
        label: "AI-OS Daemon (FastAPI)",
        port: AI_OS_DAEMON_PORT,
        installed: resolve_ai_os_start_script().is_some(),
        online: aios_body.is_some(),
        detail: aios_body
            .as_deref()
            .map_or_else(|| "Offline".into(), |b| summarize_json_hint(b, &["status", "version", "uptime_s"])),
    };

    let aios_ui_probe = ServiceProbe {
        id: "ai_os_ui",
        label: "AI-OS Dashboard (Next.js)",
        port: AI_OS_UI_PORT,
        installed: resolve_ai_os_ui_dir().is_some(),
        online: aios_ui_up,
        detail: if aios_ui_up {
            format!("Listening on http://127.0.0.1:{AI_OS_UI_PORT}")
        } else {
            "Offline".into()
        },
    };

    let mei_probe = ServiceProbe {
        id: "mei_v2",
        label: "Mei v2/v6.5 Control Center",
        port: MEI_WEBUI_PORT,
        installed: resolve_mei_v2_python().is_some(),
        online: mei_body.is_some(),
        detail: mei_body
            .as_deref()
            .map_or_else(|| "Offline".into(), |b| summarize_json_hint(b, &["intake_paused", "claimed_by_owner", "free_vram_mib"])),
    };

    let ishenbe_ready = browser::find_ishenbe_exe().is_some();
    let ishenbe_probe = ServiceProbe {
        id: "ishenbe_daemon",
        label: "Ishenbe Browser MCP Daemon",
        port: ISHENBE_DAEMON_PORT,
        installed: ishenbe_ready,
        online: ishenbe_up,
        detail: if ishenbe_up {
            format!("Loopback MCP pool on :{ISHENBE_DAEMON_PORT}")
        } else {
            "Offline (--fast-path --block-assets)".into()
        },
    };

    let llama_nodes = llama_specs
        .into_iter()
        .zip(llama_online)
        .map(|((role, model_hint, port, gpu_vram), online)| LlamaNode {
            role,
            model_hint,
            port,
            gpu_vram,
            online,
        })
        .collect();

    let mut active_leases = Vec::with_capacity(snap.active_leases.len() + snap.gpu_owners.len());
    for o in &snap.gpu_owners {
        active_leases.push(format!("OWNER:{o}"));
    }
    active_leases.extend(snap.active_leases.iter().cloned());

    let gpu_free_for_ai = !gpu_owner_locked && snap.active_leases.is_empty();
    AiEcosystemSnapshot {
        gpu_name,
        total_vram_mib,
        used_vram_mib,
        free_vram_mib,
        desktop_vram_mib: snap.desktop_total_mib(),
        compute_vram_mib: snap.compute_total_mib(),
        gpu_owner_locked,
        active_leases,
        ready_berry_dflash: gpu_free_for_ai && free_vram_mib >= BERRY_DFLASH_MIN_FREE_MIB,
        ready_berry_solo: gpu_free_for_ai && free_vram_mib >= BERRY_SOLO_MIN_FREE_MIB,
        ready_lfm3_cascade: gpu_free_for_ai && free_vram_mib >= LFM3_CASCADE_MIN_FREE_MIB,
        ready_llm_12b: gpu_free_for_ai && free_vram_mib >= LLM_12B_Q4_MIN_FREE_MIB,
        services: vec![uni_probe, aios_probe, aios_ui_probe, mei_probe, ishenbe_probe],
        llama_nodes,
        ishenbe_ready,
    }
}

/// Prepares the shared workstation GPU for heavy local LLM inference (Mei / local llama-server)
/// without violating any active editor owner lock or foreign GPU lease.
pub fn prepare_gpu_for_inference() -> Result<String, String> {
    let (owners, leases) = active_gpu_blockers();
    if !owners.is_empty() {
        return Err(format!(
            "Blocked: GPU owner lock active ({}). Active priority editor owns the GPU on this workstation.",
            owners.join(", ")
        ));
    }
    if !leases.is_empty() {
        return Err(format!(
            "Blocked: active workstation GPU lease present ({}). Release it first before mutating GPU compute mode.",
            leases.join(", ")
        ));
    }
    if os_mode::switch_mode(OsMode::Compute) != 0 {
        return Err("Failed to switch RustWin OS mode to COMPUTE".into());
    }
    let rep = vram::run_live_trim(true, false);
    let snap = collect_vram_snapshot();
    let free = snap
        .adapter
        .as_ref()
        .map_or(0, |a| a.dedicated_total_mib.saturating_sub(snap.used_mib()));
    let tier = if free >= BERRY_DFLASH_MIN_FREE_MIB {
        "BerryLM-OS + dflash READY"
    } else if free >= BERRY_SOLO_MIN_FREE_MIB {
        "BerryLM-OS solo READY"
    } else if free >= LFM3_CASCADE_MIN_FREE_MIB {
        "LFM3 Cascade READY"
    } else {
        "Tight VRAM (check running GPU apps)"
    };
    Ok(format!(
        "Switched to COMPUTE + trimmed desktop ({:.1} -> {:.1} MiB, demoted {} procs). Free VRAM: {} MiB -> {tier}",
        rep.before_desktop_mib, rep.after_desktop_mib, rep.gpu_demoted, free
    ))
}

pub fn launch_ai_universe() -> Result<String, String> {
    if probe_local_tcp(AI_UNIVERSE_PORT) && post_local_empty(AI_UNIVERSE_PORT, "/api/window/focus") {
        return Ok("Focused running AI Universe window (:8780)".into());
    }
    let Some(exe) = resolve_ai_universe_exe() else {
        return Err("AI Universe executable not found (set RUSTWIN_AI_UNIVERSE_EXE or ai_universe_exe in rustwin-os.toml)".into());
    };
    let mut cmd = Command::new(&exe);
    if let Some(dir) = exe.parent() {
        cmd.current_dir(dir);
    }
    cmd.spawn()
        .map_err(|e| format!("spawn AI Universe: {e}"))?;
    Ok("Launched AI Universe (hub-rs :8780)".into())
}

pub fn launch_ai_os() -> Result<String, String> {
    if probe_local_http(AI_OS_DAEMON_PORT, "/api/health").is_some() {
        return Ok("AI-OS daemon (:8765) is already running".into());
    }
    let Some(script) = resolve_ai_os_start_script() else {
        return Err("AI-OS start script not found (set RUSTWIN_AI_OS_START_SCRIPT)".into());
    };
    let mut cmd = Command::new("powershell.exe");
    cmd.args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"])
        .arg(&script)
        .creation_flags(CREATE_NO_WINDOW);
    if let Some(root) = script.parent().and_then(|p| p.parent()) {
        cmd.current_dir(root);
    }
    cmd.spawn()
        .map_err(|e| format!("start AI-OS: {e}"))?;
    Ok("Starting AI-OS daemon (:8765) & Next.js UI (:8770)".into())
}

pub fn launch_ishenbe_daemon() -> Result<String, String> {
    if probe_local_tcp(ISHENBE_DAEMON_PORT) {
        return Ok(format!("Ishenbe Browser MCP daemon (:{ISHENBE_DAEMON_PORT}) is already running"));
    }
    let Some(exe) = browser::find_ishenbe_exe() else {
        return Err("ishenbe-browser.exe not found (set RUSTWIN_ISHENBE_BROWSER_EXE)".into());
    };
    let tmp_dir = browser::ishenbe_tmp_dir();
    let state_dir = ishenbe_state_dir();
    let token_path = ishenbe_daemon_token_path();
    let _ = std::fs::create_dir_all(&tmp_dir);
    let _ = std::fs::create_dir_all(&state_dir);
    let port_s = ISHENBE_DAEMON_PORT.to_string();
    Command::new(&exe)
        .args(["daemon", "--port", &port_s, "--token-file"])
        .arg(&token_path)
        .args(["--browser", "brave", "--gpu-mode", "auto", "--profile-root"])
        .arg(&tmp_dir)
        .arg("--state-dir")
        .arg(&state_dir)
        .args(["--fast-path", "--block-assets", "--workers", "2"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map_err(|e| format!("spawn ishenbe-browser daemon: {e}"))?;
    Ok(format!("Started Ishenbe Browser MCP daemon (:{ISHENBE_DAEMON_PORT}, Brave + 0-VRAM auto)"))
}

pub fn launch_mei(profile: &str) -> Result<String, String> {
    let Some(mei_py) = resolve_mei_v2_python() else {
        return Err("Mei v2 venv not found (set RUSTWIN_MEI_V2_PYTHON)".into());
    };
    let wants_gpu = !matches!(profile.to_ascii_lowercase().as_str(), "webui" | "pipe" | "app" | "native");
    if wants_gpu {
        let (owners, leases) = active_gpu_blockers();
        if !owners.is_empty() {
            return Err(format!(
                "Blocked: GPU owner lock active ({}). Launch `mei pipe` (0 VRAM) or wait for priority editor to close.",
                owners.join(", ")
            ));
        }
        if !leases.is_empty() {
            return Err(format!(
                "Blocked: active workstation GPU lease present ({}). Launch `mei pipe` (0 VRAM) or release the lease first.",
                leases.join(", ")
            ));
        }
    }
    let args: Vec<&str> = match profile.to_ascii_lowercase().as_str() {
        "pipe" | "app" | "native" => vec!["-m", "mei.cli", "app", "--daemon-only", "--no-llm", "--no-avatar", "--no-voice"],
        "webui" => vec!["-m", "mei", "webui"],
        "headless" => vec!["-m", "mei", "run", "--no-voice", "--no-avatar", "--no-hotkeys", "--no-http"],
        "run" | "full" => vec!["-m", "mei", "run", "--no-http"],
        other => return Err(format!("Unknown Mei launch profile {other:?} (use pipe|webui|headless|run)")),
    };
    let mut cmd = Command::new(&mei_py);
    cmd.args(&args).creation_flags(CREATE_NO_WINDOW);
    if let Some(root) = mei_py.parent().and_then(|p| p.parent()).and_then(|p| p.parent()) {
        cmd.current_dir(root);
    }
    cmd.spawn()
        .map_err(|e| format!("spawn Mei v2 ({profile}): {e}"))?;
    Ok(format!("Launched Mei v2 ({profile}) -> Named Pipe \\\\.\\pipe\\mei-core"))
}

pub fn ai_json() -> String {
    let s = collect_ai_snapshot();
    let leases_json: Vec<String> = s
        .active_leases
        .iter()
        .map(|l| format!("\"{}\"", json_escape(l)))
        .collect();
    let svcs_json: Vec<String> = s
        .services
        .iter()
        .map(|x| {
            format!(
                "{{\"id\":\"{}\",\"label\":\"{}\",\"port\":{},\"installed\":{},\"online\":{},\"detail\":\"{}\"}}",
                x.id,
                json_escape(x.label),
                x.port,
                x.installed,
                x.online,
                json_escape(&x.detail)
            )
        })
        .collect();
    let llama_json: Vec<String> = s
        .llama_nodes
        .iter()
        .map(|n| {
            format!(
                "{{\"role\":\"{}\",\"model\":\"{}\",\"port\":{},\"vram\":\"{}\",\"online\":{}}}",
                json_escape(n.role),
                json_escape(n.model_hint),
                n.port,
                json_escape(n.gpu_vram),
                n.online
            )
        })
        .collect();

    format!(
        "{{\"gpu_name\":\"{}\",\"total_vram_mib\":{},\"used_vram_mib\":{},\"free_vram_mib\":{},\"desktop_vram_mib\":{:.1},\"compute_vram_mib\":{:.1},\"gpu_owner_locked\":{},\"active_leases\":[{}],\"ready\":{{\"berry_dflash\":{},\"berry_solo\":{},\"lfm3_cascade\":{},\"llm_12b\":{}}},\"ishenbe_ready\":{},\"services\":[{}],\"llama_nodes\":[{}]}}",
        json_escape(&s.gpu_name),
        s.total_vram_mib,
        s.used_vram_mib,
        s.free_vram_mib,
        s.desktop_vram_mib,
        s.compute_vram_mib,
        s.gpu_owner_locked,
        leases_json.join(","),
        s.ready_berry_dflash,
        s.ready_berry_solo,
        s.ready_lfm3_cascade,
        s.ready_llm_12b,
        s.ishenbe_ready,
        svcs_json.join(","),
        llama_json.join(",")
    )
}

pub fn run_ai_cmd(args: &[String]) -> i32 {
    if args.iter().any(|a| a == "--json") {
        println!("{}", ai_json());
        return 0;
    }
    match args.first().map(String::as_str) {
        Some("prepare-gpu") => match prepare_gpu_for_inference() {
            Ok(msg) => {
                println!("  [OK] {msg}");
                0
            }
            Err(e) => {
                eprintln!("  [BLOCKED] {e}");
                1
            }
        },
        Some("launch") => match args.get(1).map(String::as_str) {
            Some("universe") => match launch_ai_universe() {
                Ok(m) => {
                    println!("  [OK] {m}");
                    0
                }
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    1
                }
            },
            Some("aios") => match launch_ai_os() {
                Ok(m) => {
                    println!("  [OK] {m}");
                    0
                }
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    1
                }
            },
            Some("ishenbe-daemon") | Some("ishenbe") => match launch_ishenbe_daemon() {
                Ok(m) => {
                    println!("  [OK] {m}");
                    0
                }
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    1
                }
            },
            Some("mei") => {
                let prof = args.get(2).map_or("webui", String::as_str);
                match launch_mei(prof) {
                    Ok(m) => {
                        println!("  [OK] {m}");
                        0
                    }
                    Err(e) => {
                        eprintln!("ERROR: {e}");
                        1
                    }
                }
            }
            _ => {
                eprintln!("Usage: rustwin ai launch <universe|aios|ishenbe-daemon|mei [webui|headless|run]>");
                2
            }
        },
        _ => {
            let s = collect_ai_snapshot();
            println!("=== RustWin AI-Native OS Bridge (AI Universe · AI-OS · Mei v2 · {}) ===", s.gpu_name);
            println!(
                "  GPU Headroom:  {} | Free {} / {} MiB (Desktop {:.1} MiB | Compute {:.1} MiB)",
                s.gpu_name, s.free_vram_mib, s.total_vram_mib, s.desktop_vram_mib, s.compute_vram_mib
            );
            println!(
                "  GPU Leases:    {}",
                if s.active_leases.is_empty() {
                    "NONE (GPU available)".into()
                } else {
                    s.active_leases.join(", ")
                }
            );
            println!(
                "  Inference Fit: BerryLM+dflash={} | BerryLM solo={} | LFM3 Cascade={} | 12B-Q4={}",
                if s.ready_berry_dflash { "READY" } else { "NO" },
                if s.ready_berry_solo { "READY" } else { "NO" },
                if s.ready_lfm3_cascade { "READY" } else { "NO" },
                if s.ready_llm_12b { "READY" } else { "NO" }
            );
            println!("\n[AI Control Planes]");
            for sv in &s.services {
                let st = if sv.online {
                    "ONLINE "
                } else if sv.installed {
                    "OFFLINE"
                } else {
                    "MISSING"
                };
                println!("  [{st}] {:<28} :{:<5}  {}", sv.label, sv.port, sv.detail);
            }
            let online_llms: Vec<_> = s.llama_nodes.iter().filter(|n| n.online).collect();
            println!(
                "\n[Local llama-server Fleet: {} / {} active]",
                online_llms.len(),
                s.llama_nodes.len()
            );
            for n in &s.llama_nodes {
                let st = if n.online { "LIVE" } else { "idle" };
                println!("  [{st}] :{:<5}  {:<20}  {:<28} ({})", n.port, n.role, n.model_hint, n.gpu_vram);
            }
            println!("\nCommands: `rustwin ai prepare-gpu` | `rustwin ai launch universe|aios|ishenbe-daemon|mei [webui|headless|run]`");
            0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summarizes_json_keys_cleanly() {
        let body = r#"{"status":"ok","version":"3.3.0","uptime_s":42,"extra":true}"#;
        let s = summarize_json_hint(body, &["status", "version", "uptime_s"]);
        assert_eq!(s, "status=ok · version=3.3.0 · uptime_s=42");
    }

    #[test]
    fn vram_tier_thresholds_are_strictly_ordered() {
        const {
            assert!(BERRY_DFLASH_MIN_FREE_MIB > BERRY_SOLO_MIN_FREE_MIB);
            assert!(BERRY_SOLO_MIN_FREE_MIB > LLM_12B_Q4_MIN_FREE_MIB);
            assert!(LLM_12B_Q4_MIN_FREE_MIB > LFM3_CASCADE_MIN_FREE_MIB);
        }
    }
}
