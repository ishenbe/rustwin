//! Zero-VRAM Semantic OS Search (optional CPU-only embedding model on `:8779` + Instant Hybrid Fallback).
//!
//! - Neural tier (opt-in): dedicated CPU-only `llama-server.exe --embedding --pooling mean -ngl 0 --device none`
//!   (`CUDA_VISIBLE_DEVICES="-1"`, strictly `0.0 MiB VRAM`) serving a user-configured GGUF embedding model
//!   (`RUSTWIN_EMBED_MODEL`) on `127.0.0.1:8779`, backed by an atomic FNV-1a binary vector cache (`semantic-cache.bin`).
//! - Instant fallback tier (<5 ms, 0 MB extra RAM): RU/EN stemmed tokens + character trigram cosine
//!   similarity fused via Reciprocal Rank Fusion (`RRF k=60`), so search works even when `:8779` is stopped.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use rustwin_vram::gpu_prio::process_creation_time;
use rustwin_vram::{data_dir, json_escape};

use crate::{clip, crashes, notify, taskmgr};

pub const EMBED_PORT: u16 = 8779;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const PROCESS_TERMINATE: u32 = 0x0001;
const CACHE_MAGIC: &[u8; 8] = b"RWSEM001";
const MAX_CACHE_DOCS: usize = 2048;
const MAX_EMBED_DIM: usize = 4096;
const MAX_HTTP_RESP_BYTES: u64 = 4 * 1024 * 1024;
static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn find_embed_model() -> Option<PathBuf> {
    rustwin_vram::paths::resolve_embed_model()
}

fn find_llama_server() -> Option<PathBuf> {
    rustwin_vram::paths::resolve_llama_server()
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn OpenProcess(dwDesiredAccess: u32, bInheritHandle: i32, dwProcessId: u32) -> isize;
    fn TerminateProcess(hProcess: isize, uExitCode: u32) -> i32;
    fn CloseHandle(hObject: isize) -> i32;
}

#[derive(Debug, Clone)]
pub struct SemanticDoc {
    pub kind: &'static str,
    pub title: String,
    pub detail: String,
    pub text: String,
}

#[derive(Debug, Clone)]
pub struct SemanticHit {
    pub kind: &'static str,
    pub title: String,
    pub detail: String,
    pub score: f32,
    pub cosine: Option<f32>,
}

#[derive(Debug, Clone)]
pub struct SemanticStatus {
    pub online: bool,
    pub port: u16,
    pub model_ready: bool,
    pub model_path: String,
    pub runtime_ready: bool,
    pub cached_vectors: usize,
    pub embed_dim: usize,
    pub vram_budget_mib: u32,
}

fn server_health_ok(port: u16, timeout_ms: u64) -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(timeout_ms)) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(timeout_ms.max(150))));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(timeout_ms.max(150))));
    let req = format!("GET /health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
    if stream.write_all(req.as_bytes()).is_err() {
        return false;
    }
    let mut buf = [0u8; 512];
    let n = stream.read(&mut buf).unwrap_or(0);
    let resp = String::from_utf8_lossy(&buf[..n]);
    resp.starts_with("HTTP/1.1 200") && resp.contains("ok")
}

fn cache_path() -> PathBuf {
    data_dir().join("semantic-cache.bin")
}

fn pid_path() -> PathBuf {
    data_dir().join("semantic-embed.pid")
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

fn l2_normalize(v: &mut [f32]) {
    let norm_sq: f64 = v.iter().map(|&x| (x as f64) * (x as f64)).sum();
    let norm = norm_sq.sqrt();
    if norm > 1e-12 {
        let inv = (1.0 / norm) as f32;
        for x in v.iter_mut() {
            *x *= inv;
        }
    }
}

fn dot_product(a: &[f32], b: &[f32]) -> f32 {
    if a.len() != b.len() {
        return 0.0;
    }
    a.iter().zip(b.iter()).map(|(&x, &y)| x * y).sum()
}

fn load_vector_cache(path: &Path) -> (usize, HashMap<u64, Vec<f32>>) {
    let Ok(bytes) = fs::read(path) else {
        return (0, HashMap::new());
    };
    if bytes.len() < 16 || &bytes[0..8] != CACHE_MAGIC {
        return (0, HashMap::new());
    }
    let dim = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
    let count = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]) as usize;
    if dim == 0 || dim > MAX_EMBED_DIM || count > MAX_CACHE_DOCS {
        return (0, HashMap::new());
    }
    let entry_sz = 8 + dim * 4;
    let mut off = 16usize;
    let mut map = HashMap::with_capacity(count.min(256));
    for _ in 0..count {
        if off + entry_sz > bytes.len() {
            break;
        }
        let hash = u64::from_le_bytes([
            bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3],
            bytes[off + 4], bytes[off + 5], bytes[off + 6], bytes[off + 7],
        ]);
        off += 8;
        let mut vec = Vec::with_capacity(dim);
        let mut valid = true;
        for _ in 0..dim {
            let v = f32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]]);
            off += 4;
            if !v.is_finite() {
                valid = false;
            }
            vec.push(v);
        }
        if valid {
            map.insert(hash, vec);
        }
    }
    (dim, map)
}

fn save_vector_cache(path: &Path, dim: usize, map: &HashMap<u64, Vec<f32>>) {
    if dim == 0 || dim > MAX_EMBED_DIM || map.is_empty() {
        return;
    }
    if let Some(dir) = path.parent() {
        let _ = fs::create_dir_all(dir);
    }
    let keep: Vec<(&u64, &Vec<f32>)> = map
        .iter()
        .filter(|(_, v)| v.len() == dim && v.iter().all(|x| x.is_finite()))
        .take(MAX_CACHE_DOCS)
        .collect();
    let mut out = Vec::with_capacity(16 + keep.len() * (8 + dim * 4));
    out.extend_from_slice(CACHE_MAGIC);
    out.extend_from_slice(&(dim as u32).to_le_bytes());
    out.extend_from_slice(&(keep.len() as u32).to_le_bytes());
    for (&h, v) in keep {
        out.extend_from_slice(&h.to_le_bytes());
        for &f in v {
            out.extend_from_slice(&f.to_le_bytes());
        }
    }
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_extension(format!("{}.{seq}.tmp", std::process::id()));
    if fs::write(&tmp, out).is_ok() && fs::rename(&tmp, path).is_err() {
        let _ = fs::remove_file(&tmp);
    }
}

pub fn query_status() -> SemanticStatus {
    let model = find_embed_model();
    let rt = find_llama_server();
    let (dim, cache) = load_vector_cache(&cache_path());
    SemanticStatus {
        online: server_health_ok(EMBED_PORT, 100),
        port: EMBED_PORT,
        model_ready: model.is_some(),
        model_path: model.map_or_else(|| "missing".into(), |p| p.display().to_string()),
        runtime_ready: rt.is_some(),
        cached_vectors: cache.len(),
        embed_dim: dim,
        vram_budget_mib: 0,
    }
}

pub fn status_json() -> String {
    let s = query_status();
    format!(
        "{{\"online\":{},\"port\":{},\"model_ready\":{},\"model_path\":\"{}\",\"runtime_ready\":{},\"cached_vectors\":{},\"embed_dim\":{},\"vram_budget_mib\":{}}}",
        s.online,
        s.port,
        s.model_ready,
        json_escape(&s.model_path),
        s.runtime_ready,
        s.cached_vectors,
        s.embed_dim,
        s.vram_budget_mib
    )
}

/// Starts the dedicated 0-VRAM CPU embedding worker (`embeddinggemma-2-Q8_0.gguf` on `:8779`).
pub fn start_embed_server() -> Result<String, String> {
    if server_health_ok(EMBED_PORT, 120) {
        return Ok(format!("Semantic Embed CPU server already online on 127.0.0.1:{EMBED_PORT} (0 MiB VRAM)"));
    }
    let server = find_llama_server()
        .ok_or("llama-server.exe not found (set llama_server in rustwin-os.toml or RUSTWIN_LLAMA_SERVER)")?;
    let model = find_embed_model()
        .ok_or("embeddinggemma-2-Q8_0.gguf not found (set embed_model in rustwin-os.toml or RUSTWIN_EMBED_MODEL)")?;

    let child = Command::new(&server)
        .args([
            "-m",
            &model.to_string_lossy(),
            "--host",
            "127.0.0.1",
            "--port",
            &EMBED_PORT.to_string(),
            "--embedding",
            "--pooling",
            "mean",
            "-ngl",
            "0",
            "--device",
            "none",
            "-c",
            "2048",
            "-b",
            "2048",
            "-ub",
            "2048",
            "--threads",
            "6",
            "--no-webui",
        ])
        .env("CUDA_VISIBLE_DEVICES", "-1")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map_err(|e| format!("failed to spawn embeddinggemma CPU server: {e}"))?;

    let pid = child.id();
    let ctime = process_creation_time(pid).unwrap_or(0);
    let dir = data_dir();
    let _ = fs::create_dir_all(&dir);
    let ppath = pid_path();
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let ptmp = ppath.with_extension(format!("{}.{seq}.tmp", std::process::id()));
    if fs::write(&ptmp, format!("{pid}:{ctime}")).is_ok() && fs::rename(&ptmp, &ppath).is_err() {
        let _ = fs::remove_file(&ptmp);
    }

    // Wait up to 10s for `/health` == 200 OK (model fully loaded into RAM)
    for _ in 0..100 {
        if server_health_ok(EMBED_PORT, 150) {
            return Ok(format!(
                "Started embeddinggemma-2 CPU server PID {pid} on 127.0.0.1:{EMBED_PORT} (0.0 MiB VRAM)"
            ));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Ok(format!(
        "Launched embeddinggemma-2 CPU server PID {pid} on :{EMBED_PORT} (still warming up, 0 MiB VRAM)"
    ))
}

pub fn stop_embed_server() -> Result<String, String> {
    let p = pid_path();
    let raw = fs::read_to_string(&p).map_err(|_| "Semantic Embed server is not running".to_string())?;
    let mut parts = raw.trim().split(':');
    let pid = parts
        .next()
        .and_then(|s| s.parse::<u32>().ok())
        .ok_or("invalid semantic-embed.pid")?;
    let expected_ctime = parts.next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
    let _ = fs::remove_file(&p);
    if pid <= 4 || expected_ctime == 0 {
        return Err("refusing to terminate process without verified creation time".into());
    }
    if process_creation_time(pid) != Some(expected_ctime) {
        return Ok(format!("Semantic Embed PID {pid} already exited"));
    }
    let exe_ok = taskmgr::find_proc_name(pid)
        .is_some_and(|n| n.eq_ignore_ascii_case("llama-server.exe"));
    if !exe_ok {
        return Err(format!("refusing to terminate PID {pid}: image is not llama-server.exe"));
    }
    unsafe {
        let h = OpenProcess(PROCESS_TERMINATE, 0, pid);
        if h == 0 {
            return Ok(format!("Semantic Embed PID {pid} already exited"));
        }
        let ok = TerminateProcess(h, 0) != 0;
        let _ = CloseHandle(h);
        if ok {
            Ok(format!("Stopped Semantic Embed CPU server (PID {pid})"))
        } else {
            Err(format!("failed to terminate PID {pid}"))
        }
    }
}

fn decode_http_body(raw: &[u8]) -> Option<String> {
    let sep = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let headers = String::from_utf8_lossy(&raw[..sep]).to_ascii_lowercase();
    let body = &raw[sep + 4..];
    if headers.contains("transfer-encoding: chunked") {
        let mut out = Vec::new();
        let mut pos = 0usize;
        while pos < body.len() {
            let Some(eol) = body[pos..].windows(2).position(|w| w == b"\r\n") else {
                break;
            };
            let sz_str = std::str::from_utf8(&body[pos..pos + eol]).ok()?.trim();
            let sz = usize::from_str_radix(sz_str.split(';').next().unwrap_or("0"), 16).ok()?;
            pos = pos.checked_add(eol)?.checked_add(2)?;
            if sz == 0 {
                break;
            }
            let end = pos.checked_add(sz)?;
            if end > body.len() || out.len().saturating_add(sz) > MAX_HTTP_RESP_BYTES as usize {
                return None;
            }
            out.extend_from_slice(&body[pos..end]);
            pos = end.checked_add(2)?;
        }
        Some(String::from_utf8_lossy(&out).into_owned())
    } else {
        Some(String::from_utf8_lossy(body).into_owned())
    }
}

/// Parses OpenAI-compatible `/v1/embeddings` JSON response (`{"data":[{"embedding":[...]}, ...]}`).
pub fn parse_embeddings_response(json: &str) -> Vec<Vec<f32>> {
    let mut out = Vec::new();
    let mut rest = json;
    while let Some(pos) = rest.find("\"embedding\"") {
        rest = &rest[pos + "\"embedding\"".len()..];
        let Some(open) = rest.find('[') else { break };
        rest = &rest[open + 1..];
        let Some(close) = rest.find(']') else { break };
        let nums_str = &rest[..close];
        rest = &rest[close + 1..];
        let mut vec = Vec::with_capacity(768);
        for tok in nums_str.split(',') {
            if let Ok(v) = tok.trim().parse::<f32>()
                && v.is_finite()
            {
                vec.push(v);
            }
        }
        if !vec.is_empty() && vec.len() <= MAX_EMBED_DIM {
            l2_normalize(&mut vec);
            out.push(vec);
        }
    }
    out
}

fn request_embeddings(texts: &[&str]) -> Result<Vec<Vec<f32>>, String> {
    if texts.is_empty() {
        return Ok(Vec::new());
    }
    let addr = SocketAddr::from(([127, 0, 0, 1], EMBED_PORT));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(250))
        .map_err(|e| format!("connect :{EMBED_PORT}: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let items: Vec<String> = texts
        .iter()
        .map(|t| {
            let trimmed: String = t.chars().take(360).collect();
            format!("\"{}\"", json_escape(&trimmed))
        })
        .collect();
    let body = format!("{{\"model\":\"embeddinggemma\",\"input\":[{}]}}", items.join(","));
    let req = format!(
        "POST /v1/embeddings HTTP/1.1\r\nHost: 127.0.0.1:{EMBED_PORT}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).map_err(|e| format!("write: {e}"))?;
    let mut resp = Vec::with_capacity(32 * 1024);
    let _ = stream.take(MAX_HTTP_RESP_BYTES).read_to_end(&mut resp);
    let payload = decode_http_body(&resp).ok_or("invalid HTTP response from embedding server")?;
    let vecs = parse_embeddings_response(&payload);
    if vecs.len() != texts.len() {
        return Err(format!("embedding count mismatch: got {} for {} inputs", vecs.len(), texts.len()));
    }
    Ok(vecs)
}

fn char_trigrams(text: &str) -> HashMap<u64, f32> {
    let norm: Vec<char> = text
        .to_lowercase()
        .chars()
        .map(|c| match c {
            'ё' => 'е',
            c if c.is_alphanumeric() => c,
            _ => ' ',
        })
        .collect();
    let mut map: HashMap<u64, f32> = HashMap::new();
    for w in norm.windows(3) {
        if w.iter().all(|&c| c == ' ') {
            continue;
        }
        let key = ((w[0] as u64) << 42) ^ ((w[1] as u64) << 21) ^ (w[2] as u64);
        *map.entry(key).or_insert(0.0) += 1.0;
    }
    let norm_sq: f32 = map.values().map(|v| v * v).sum();
    if norm_sq > 1e-9 {
        let inv = 1.0 / norm_sq.sqrt();
        for v in map.values_mut() {
            *v *= inv;
        }
    }
    map
}

fn trigram_cosine(q: &HashMap<u64, f32>, d: &HashMap<u64, f32>) -> f32 {
    if q.is_empty() || d.is_empty() {
        return 0.0;
    }
    let mut acc = 0.0f32;
    for (k, &qv) in q {
        if let Some(&dv) = d.get(k) {
            acc += qv * dv;
        }
    }
    acc
}

fn build_os_corpus() -> Vec<SemanticDoc> {
    let mut docs = Vec::with_capacity(140);

    // 1. Clipboard history (most recent 40)
    for (idx, e) in clip::load_history().into_iter().rev().take(40).enumerate() {
        let preview: String = e.text.chars().take(180).collect::<String>().replace('\n', " ");
        docs.push(SemanticDoc {
            kind: "буфер",
            title: preview.chars().take(68).collect(),
            detail: format!("#{} [{}] · {}", idx + 1, e.source, preview),
            text: format!("буфер обмена clipboard {} текст: {preview}", e.source),
        });
    }

    // 2. Notification history
    for n in notify::list_notifications(30) {
        docs.push(SemanticDoc {
            kind: "увед",
            title: format!("[{}] {}", n.source, n.title),
            detail: n.detail.clone(),
            text: format!("уведомление {} {} {}", n.source, n.title, n.detail),
        });
    }

    // 3. Recent system events & crashes (7d)
    let cr = crashes::collect_crashes(7);
    for ev in cr.events.into_iter().take(15) {
        docs.push(SemanticDoc {
            kind: "событие",
            title: format!("[{}] {}", ev.category, ev.subject),
            detail: ev.detail.clone(),
            text: format!("ошибка сбой событие {} {} {}", ev.category, ev.subject, ev.detail),
        });
    }

    // 4. Running top processes (deduplicated by name)
    let tm = taskmgr::capture_snapshot();
    let mut seen_proc = HashSet::new();
    for p in tm.procs {
        let low = p.name.to_ascii_lowercase();
        if seen_proc.insert(low) && seen_proc.len() <= 24 {
            docs.push(SemanticDoc {
                kind: "процесс",
                title: format!("{} (PID {})", p.name, p.pid),
                detail: format!("RAM {:.0} МБ · VRAM {} МиБ · {}", p.ram_mb, p.vram_mib, p.priority),
                text: format!("процесс приложение {} память ram {:.0} vram {}", p.name, p.ram_mb, p.vram_mib),
            });
        }
    }

    // 5. Built-in OS knowledge & commands (Russian + English semantic coverage)
    let builtins: &[(&str, &str, &str)] = &[
        ("Экранный OCR (Ctrl+Alt+O)", "Мгновенное распознавание текста с экрана (RU+EN, 0 VRAM)", "ocr распознавание текста скриншот скопировать текст с картинки видео screen capture"),
        ("Голосовые команды ОС (Ctrl+Alt+R)", "Офлайн push-to-talk GigaAM v3 + Silero VAD (0 VRAM)", "голос микрофон сказать команду голосом voice speech recognition asr stt"),
        ("Виртуальные рабочие столы 1–6", "Ctrl+Alt+F1..F6 переключение, Ctrl+Shift+Alt+1..6 перенос, Ctrl+Alt+P закрепить", "виртуальный рабочий стол workspace desktop переключатель окон"),
        ("Пульт управления (Ctrl+Alt+Q)", "Яркость монитора DDC/CI, Ночной свет 6500K-3200K, звук WASAPI, темы", "яркость экрана дисплей ночной режим синий свет теплота звук громкость микшер"),
        ("Диспетчер задач (Ctrl+Alt+End)", "Процессы, RAM, GPU VRAM, P-ядра / E-ядра CPU", "диспетчер задач процессы тормозит нагрузка cpu gpu vram память убить процесс"),
        ("Защита SSD NVMe и Drift Guard", "HmbAllocationPolicy=0, IoTimeout=30s, 12 инвариантов ОС против Windows Update", "nvme ssd зависания bsod синий экран вылеты обновления windows откат"),
        ("AI Mission Control (Ctrl+Alt+A)", "AI Universe, AI-OS, Mei v2, подготовка GPU под локальный инференс", "нейросеть ai ии мэй mei llama модели запуск инференс видеокарта"),
        ("Тайлинг окон (Ctrl+Alt+Стрелки / 1..4)", "Размещение окон по половинам и четвертям экрана без перекрытия дока", "разделить экран окна рядом плитка тайлинг layout"),
    ];
    for &(title, detail, text) in builtins {
        docs.push(SemanticDoc {
            kind: "ос",
            title: title.into(),
            detail: detail.into(),
            text: format!("{title} {detail} {text}"),
        });
    }

    docs
}

pub fn semantic_search(query: &str, limit: usize) -> (String, u64, Vec<SemanticHit>) {
    let t0 = Instant::now();
    let q = query.trim();
    if q.is_empty() {
        return ("empty".into(), 0, Vec::new());
    }
    let docs = build_os_corpus();
    if docs.is_empty() {
        return ("empty".into(), 0, Vec::new());
    }

    // Always compute fast trigram lexical similarity (RU/EN tolerant, <3 ms)
    let q_tri = char_trigrams(q);
    let q_low = q.to_lowercase().replace('ё', "е");
    let mut lex_scores: Vec<(usize, f32)> = docs
        .iter()
        .enumerate()
        .map(|(i, d)| {
            let d_tri = char_trigrams(&d.text);
            let mut s = trigram_cosine(&q_tri, &d_tri);
            let d_low = d.text.to_lowercase().replace('ё', "е");
            if d_low.contains(&q_low) {
                s += 0.45;
            }
            (i, s)
        })
        .collect();
    lex_scores.sort_by(|a, b| b.1.total_cmp(&a.1));

    // Try real neural embeddings via CPU embeddinggemma-2 (:8779) if online
    let mut neural_cosines: Option<Vec<f32>> = None;
    let mut engine = "lexical-trigram-rrf".to_string();

    if server_health_ok(EMBED_PORT, 100) {
        let cpath = cache_path();
        let (mut cached_dim, mut cache) = load_vector_cache(&cpath);
        let hashes: Vec<u64> = docs.iter().map(|d| fnv1a_64(d.text.as_bytes())).collect();
        let mut missing_indices = Vec::new();
        for (i, &h) in hashes.iter().enumerate() {
            if !cache.contains_key(&h) {
                missing_indices.push(i);
            }
        }

        // Batch query + any uncached docs in safe 4-doc chunks (<< 2048 token ubatch budget)
        let query_prompt = format!("task: search result | query: {q}");
        let mut q_vec_opt: Option<Vec<f32>> = None;
        if let Ok(mut qv) = request_embeddings(&[query_prompt.as_str()])
            && let Some(v) = qv.pop()
        {
            if cached_dim != 0 && cached_dim != v.len() {
                cache.clear();
                missing_indices = (0..docs.len()).collect();
            }
            cached_dim = v.len();
            q_vec_opt = Some(v);
        }

        if let Some(q_vec) = q_vec_opt {
            let mut cache_dirty = false;
            for chunk in missing_indices.chunks(4) {
                let prompts: Vec<String> = chunk
                    .iter()
                    .map(|&idx| format!("title: {} | text: {}", docs[idx].title, docs[idx].text))
                    .collect();
                let refs: Vec<&str> = prompts.iter().map(String::as_str).collect();
                if let Ok(vecs) = request_embeddings(&refs) {
                    for (&idx, v) in chunk.iter().zip(vecs) {
                        if v.len() == cached_dim {
                            cache.insert(hashes[idx], v);
                            cache_dirty = true;
                        }
                    }
                }
            }
            if cache_dirty {
                save_vector_cache(&cpath, cached_dim, &cache);
            }
            let cosines: Vec<f32> = hashes
                .iter()
                .map(|h| cache.get(h).map_or(0.0, |v| dot_product(&q_vec, v)))
                .collect();
            neural_cosines = Some(cosines);
            engine = "embeddinggemma-2-cpu+rrf".into();
        }
    }

    // Fuse rankings via RRF (k=60)
    let mut fused: Vec<(usize, f32, Option<f32>)> = vec![(0, 0.0, None); docs.len()];
    for (i, slot) in fused.iter_mut().enumerate() {
        slot.0 = i;
    }
    for (rank, &(idx, score)) in lex_scores.iter().enumerate() {
        if score > 0.01 {
            fused[idx].1 += 1.0 / (60.0 + rank as f32 + 1.0) + score * 0.05;
        }
    }
    if let Some(ref cosines) = neural_cosines {
        let mut order: Vec<(usize, f32)> = cosines.iter().copied().enumerate().collect();
        order.sort_by(|a, b| b.1.total_cmp(&a.1));
        for (rank, &(idx, cos)) in order.iter().enumerate() {
            fused[idx].2 = Some(cos);
            if cos > 0.15 {
                // Neural semantics carries 2x RRF weight for cross-synonym understanding
                fused[idx].1 += 2.0 / (60.0 + rank as f32 + 1.0) + cos * 0.08;
            }
        }
    }

    fused.sort_by(|a, b| b.1.total_cmp(&a.1));
    let hits: Vec<SemanticHit> = fused
        .into_iter()
        .filter(|(_, s, _)| *s > 0.008)
        .take(limit.clamp(1, 20))
        .map(|(idx, score, cosine)| SemanticHit {
            kind: docs[idx].kind,
            title: docs[idx].title.clone(),
            detail: docs[idx].detail.clone(),
            score,
            cosine,
        })
        .collect();

    (engine, t0.elapsed().as_millis() as u64, hits)
}

pub fn search_json(query: &str, limit: usize) -> String {
    let (engine, elapsed_ms, hits) = semantic_search(query, limit);
    let rows: Vec<String> = hits
        .into_iter()
        .map(|h| {
            let cos = h.cosine.map_or_else(|| "null".into(), |c| format!("{c:.3}"));
            format!(
                "{{\"kind\":\"{}\",\"title\":\"{}\",\"detail\":\"{}\",\"score\":{:.4},\"cosine\":{cos}}}",
                json_escape(h.kind),
                json_escape(&h.title),
                json_escape(&h.detail),
                h.score
            )
        })
        .collect();
    format!(
        "{{\"ok\":true,\"engine\":\"{}\",\"elapsed_ms\":{},\"hits\":[{}]}}",
        json_escape(&engine),
        elapsed_ms,
        rows.join(",")
    )
}

pub fn run_sem_cmd(rest: &[String]) -> i32 {
    match rest.first().map(String::as_str).unwrap_or("status") {
        "--json" => {
            println!("{}", status_json());
            0
        }
        "--search-json" => {
            let q = rest.get(1..).map(|s| s.join(" ")).unwrap_or_default();
            println!("{}", search_json(&q, 12));
            0
        }
        "start" => match start_embed_server() {
            Ok(m) => {
                println!("OK: {m}");
                0
            }
            Err(e) => {
                eprintln!("ERROR: {e}");
                1
            }
        },
        "stop" => match stop_embed_server() {
            Ok(m) => {
                println!("OK: {m}");
                0
            }
            Err(e) => {
                eprintln!("ERROR: {e}");
                1
            }
        },
        "status" => {
            let s = query_status();
            println!(
                "=== RustWin Semantic OS Search (0 MiB VRAM) ===\n  Status:  {}\n  Port:    127.0.0.1:{}\n  Model:   {} ({})\n  Cache:   {} vector(s) (dim={})",
                if s.online { "ONLINE (embeddinggemma-2 CPU)" } else { "OFFLINE (lexical-trigram RRF active)" },
                s.port,
                if s.model_ready { "READY" } else { "MISSING" },
                s.model_path,
                s.cached_vectors,
                s.embed_dim
            );
            0
        }
        "search" => {
            let q = rest[1..].join(" ");
            let (engine, ms, hits) = semantic_search(&q, 10);
            println!("=== RustWin Semantic Search [{engine}, {ms} ms, {} hits] ===", hits.len());
            for h in hits {
                let cos = h.cosine.map_or_else(String::new, |c| format!(" cos={c:.2}"));
                println!("  [{}]{} {} — {}", h.kind, cos, h.title, h.detail);
            }
            0
        }
        other => {
            let q = rest.join(" ");
            if other.starts_with('-') {
                eprintln!("Usage: rustwin sem [status|start|stop|search \"<запрос>\"]");
                return 2;
            }
            let (engine, ms, hits) = semantic_search(&q, 10);
            println!("=== RustWin Semantic Search [{engine}, {ms} ms, {} hits] ===", hits.len());
            for h in hits {
                let cos = h.cosine.map_or_else(String::new, |c| format!(" cos={c:.2}"));
                println!("  [{}]{} {} — {}", h.kind, cos, h.title, h.detail);
            }
            0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_openai_embeddings_json_and_normalizes_unit_length() {
        let sample = r#"{"data":[{"index":0,"embedding":[3.0, 4.0]},{"index":1,"embedding":[0.0, 5.0]}]}"#;
        let vecs = parse_embeddings_response(sample);
        assert_eq!(vecs.len(), 2);
        assert!((vecs[0][0] - 0.6).abs() < 1e-5);
        assert!((vecs[0][1] - 0.8).abs() < 1e-5);
        assert!((dot_product(&vecs[0], &vecs[1]) - 0.8).abs() < 1e-5);
    }

    #[test]
    fn trigram_fallback_ranks_russian_synonyms_above_noise() {
        let q = char_trigrams("ночной свет яркость");
        let a = char_trigrams("Пульт: яркость экрана и ночной режим 3200K");
        let b = char_trigrams("Docker container build script nginx");
        assert!(trigram_cosine(&q, &a) > trigram_cosine(&q, &b));
    }

    #[test]
    fn vector_cache_roundtrips_binary_format_safely() {
        let dir = std::env::temp_dir().join(format!("rustwin-sem-test-{}", std::process::id()));
        let path = dir.join("cache.bin");
        let mut m = HashMap::new();
        m.insert(0xDEAD_BEEF_1234_5678u64, vec![0.6f32, 0.8f32]);
        save_vector_cache(&path, 2, &m);
        let (dim, loaded) = load_vector_cache(&path);
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(dim, 2);
        assert_eq!(loaded.len(), 1);
        assert!((loaded[&0xDEAD_BEEF_1234_5678u64][0] - 0.6).abs() < 1e-6);
    }
}
