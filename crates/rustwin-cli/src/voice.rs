//! Zero-VRAM Offline Voice OS Commands (`winmm.dll` 16 kHz RAM capture + Silero VAD + GigaAM v3 INT8 ONNX).
//!
//! Privacy & hardware invariants:
//! - Strictly `0.0 MiB VRAM` (`CUDA_VISIBLE_DEVICES="-1"`, `CPUExecutionProvider` only).
//! - Strictly 0 bytes of user speech written to disk: PCM audio lives in RAM, streams over
//!   authenticated loopback (`127.0.0.1:8781` with per-launch token), and is zeroed immediately after.
//! - Voice command router only dispatches explicit allowlisted OS controls (never arbitrary shell execution).

use std::ffi::OsStr;
use std::fs;
use std::io::{Read, Write};
use std::mem::{size_of, zeroed};
use std::net::{SocketAddr, TcpStream};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering, fence};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustwin_vram::gpu_prio::process_creation_time;
use rustwin_vram::intent::{
    HardwareOp, IntentRisk, IntentTarget, RelAction, ResolvedIntent, build_catalog,
    is_valid_existing_folder, resolve_smart, response_to_json,
};
use rustwin_vram::{data_dir, json_escape, vdesk};

use crate::{hardware, micro_ai, notify, ocr, os_mode, taskmgr, ui, vram};

pub const VOICE_PORT: u16 = 8781;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const PROCESS_TERMINATE: u32 = 0x0001;
const MAX_VOICE_RESP_BYTES: u64 = 64 * 1024;
const ERROR_ALREADY_EXISTS: u32 = 183;
const SW_SHOWNORMAL: i32 = 1;
static VOICE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

const WAVE_FORMAT_PCM: u16 = 1;
const WAVE_MAPPER: u32 = 0xFFFF_FFFF;
const CALLBACK_EVENT: u32 = 0x0005_0000;
const WHDR_DONE: u32 = 0x0000_0001;
const SAMPLE_RATE: u32 = 16_000;
const CHUNK_SAMPLES: usize = 1_600; // 100 ms @ 16 kHz

const WORKER_SCRIPT: &str = r#"# RustWin OS v0.19.0 Offline CPU Voice Worker (Silero VAD + GigaAM v3 INT8 ONNX, 0 MiB VRAM)
import hmac, http.server, json, os, sys, time
os.environ["CUDA_VISIBLE_DEVICES"] = "-1"
os.environ["ORT_DISABLE_ALL_GPU"] = "1"
import numpy as np
import onnxruntime as ort
import onnx_asr

PORT = int(sys.argv[1])
VAD_PATH = sys.argv[2]
ASR_DIR = sys.argv[3]
TOKEN = os.environ.pop("RUSTWIN_VOICE_TOKEN", "")
if not TOKEN:
    sys.exit(2)

vad_sess = None
if os.path.isfile(VAD_PATH):
    opts = ort.SessionOptions()
    opts.intra_op_num_threads = 2
    opts.inter_op_num_threads = 1
    vad_sess = ort.InferenceSession(VAD_PATH, sess_options=opts, providers=["CPUExecutionProvider"])

asr_model = onnx_asr.load_model(
    "gigaam-v3-e2e-rnnt",
    path=ASR_DIR,
    quantization="int8",
    providers=["CPUExecutionProvider"],
)

def silero_trim(audio_f32: np.ndarray):
    if vad_sess is None or len(audio_f32) < 512:
        return audio_f32, 1.0
    try:
        state = np.zeros((2, 1, 128), dtype=np.float32)
        sr = np.array(16000, dtype=np.int64)
        ctx = np.zeros(64, dtype=np.float32)
        speech_idx = []
        n_chunks = len(audio_f32) // 512
        for i in range(n_chunks):
            chunk = audio_f32[i * 512:(i + 1) * 512]
            inp = np.concatenate([ctx, chunk])[None, :]
            ctx = chunk[-64:]
            out, state = vad_sess.run(None, {"input": inp, "state": state, "sr": sr})
            if float(out[0, 0]) >= 0.35:
                speech_idx.append(i)
        if not speech_idx:
            return np.zeros(0, dtype=np.float32), 0.0
        s0 = max(0, (speech_idx[0] - 3) * 512)
        s1 = min(len(audio_f32), (speech_idx[-1] + 5) * 512)
        return audio_f32[s0:s1], round(len(speech_idx) / max(1, n_chunks), 3)
    except Exception:
        return audio_f32, 1.0

class Handler(http.server.BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(10.0)
    def log_message(self, fmt, *args):
        return
    def _send(self, code, obj):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def _auth_ok(self):
        host = (self.headers.get("Host") or "").lower()
        if host != f"127.0.0.1:{PORT}" or self.headers.get("Origin"):
            return False
        tok = self.headers.get("X-RustWin-Voice-Token") or ""
        return hmac.compare_digest(tok, TOKEN)
    def do_GET(self):
        host = (self.headers.get("Host") or "").lower()
        if self.path == "/health" and host == f"127.0.0.1:{PORT}" and not self.headers.get("Origin"):
            self._send(200, {"ok": True, "engine": "gigaam-v3-int8+silero-vad", "vram_mib": 0.0})
        else:
            self._send(404, {"ok": False})
    def do_POST(self):
        if self.path != "/transcribe" or not self._auth_ok():
            self._send(403, {"ok": False, "error": "forbidden"})
            return
        try:
            n = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            self._send(400, {"ok": False, "error": "bad content-length"})
            return
        if n <= 0 or n > 1_000_000:
            self._send(400, {"ok": False, "error": "invalid pcm length"})
            return
        raw = self.rfile.read(n)
        t0 = time.perf_counter()
        pcm = np.frombuffer(raw[: (len(raw) // 2) * 2], dtype=np.int16).astype(np.float32) / 32768.0
        trimmed, ratio = silero_trim(pcm)
        text = ""
        if len(trimmed) >= 2400:
            text = str(asr_model.recognize(trimmed, sample_rate=16000)).strip()
        elapsed_ms = int((time.perf_counter() - t0) * 1000)
        self._send(200, {"ok": True, "text": text, "speech_ratio": ratio, "elapsed_ms": elapsed_ms, "vram_mib": 0.0})

srv = http.server.ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
srv.serve_forever()
"#;

/// Exact Win32 `WAVEFORMATEX` ABI (18 bytes packed).
#[repr(C, packed)]
struct WaveFormatEx {
    w_format_tag: u16,
    n_channels: u16,
    n_samples_per_sec: u32,
    n_avg_bytes_per_sec: u32,
    n_block_align: u16,
    w_bits_per_sample: u16,
    cb_size: u16,
}

/// Exact Win64 `WAVEHDR` ABI (48 bytes).
#[repr(C)]
struct WaveHdr {
    lp_data: *mut u8,
    dw_buffer_length: u32,
    dw_bytes_recorded: u32,
    dw_user: usize,
    dw_flags: u32,
    dw_loops: u32,
    lp_next: usize,
    reserved: usize,
}

#[link(name = "winmm")]
unsafe extern "system" {
    fn waveInOpen(
        phwi: *mut isize,
        uDeviceID: u32,
        pwfx: *const WaveFormatEx,
        dwCallback: usize,
        dwInstance: usize,
        fdwOpen: u32,
    ) -> u32;
    fn waveInPrepareHeader(hwi: isize, pwh: *mut WaveHdr, cbwh: u32) -> u32;
    fn waveInUnprepareHeader(hwi: isize, pwh: *mut WaveHdr, cbwh: u32) -> u32;
    fn waveInAddBuffer(hwi: isize, pwh: *mut WaveHdr, cbwh: u32) -> u32;
    fn waveInStart(hwi: isize) -> u32;
    fn waveInReset(hwi: isize) -> u32;
    fn waveInClose(hwi: isize) -> u32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn OpenProcess(dwDesiredAccess: u32, bInheritHandle: i32, dwProcessId: u32) -> isize;
    fn TerminateProcess(hProcess: isize, uExitCode: u32) -> i32;
    fn CloseHandle(hObject: isize) -> i32;
    fn CreateEventW(
        lpEventAttributes: *const std::ffi::c_void,
        bManualReset: i32,
        bInitialState: i32,
        lpName: *const u16,
    ) -> isize;
    fn CreateMutexW(
        lpMutexAttributes: *const std::ffi::c_void,
        bInitialOwner: i32,
        lpName: *const u16,
    ) -> isize;
    fn ReleaseMutex(hMutex: isize) -> i32;
    fn GetLastError() -> u32;
    fn WaitForSingleObject(hHandle: isize, dwMilliseconds: u32) -> u32;
}

#[link(name = "shell32")]
unsafe extern "system" {
    fn ShellExecuteW(
        hwnd: isize,
        lpOperation: *const u16,
        lpFile: *const u16,
        lpParameters: *const u16,
        lpDirectory: *const u16,
        nShowCmd: i32,
    ) -> isize;
}

#[link(name = "bcrypt")]
unsafe extern "system" {
    fn BCryptGenRandom(hAlgorithm: isize, pbBuffer: *mut u8, cbBuffer: u32, dwFlags: u32) -> i32;
}

const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;

#[derive(Debug, Clone)]
pub struct VoiceStatus {
    pub online: bool,
    pub port: u16,
    pub python_ready: bool,
    pub gigaam_ready: bool,
    pub vad_ready: bool,
    pub vram_budget_mib: u32,
}

#[derive(Debug, Clone)]
pub struct VoiceCommandOutcome {
    pub transcript: String,
    pub action: String,
    pub detail: String,
    pub executed: bool,
    pub elapsed_ms: u64,
}

fn find_python() -> Option<PathBuf> {
    rustwin_vram::paths::resolve_voice_python()
}

fn find_gigaam_dir() -> Option<PathBuf> {
    let dir = rustwin_vram::paths::resolve_gigaam_dir()?;
    (dir.join("v3_e2e_rnnt_encoder.int8.onnx").is_file()
        && dir.join("v3_e2e_rnnt_decoder.int8.onnx").is_file()
        && dir.join("v3_e2e_rnnt_joint.int8.onnx").is_file())
    .then_some(dir)
}

fn gigaam_ready() -> bool {
    find_gigaam_dir().is_some()
}

fn vad_ready() -> bool {
    rustwin_vram::paths::resolve_silero_vad().is_some()
}

fn port_alive(port: u16, timeout_ms: u64) -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    TcpStream::connect_timeout(&addr, Duration::from_millis(timeout_ms)).is_ok()
}

fn worker_pid_path() -> PathBuf {
    data_dir().join("voice-worker.pid")
}

fn worker_script_path() -> PathBuf {
    data_dir().join("rustwin-voice-worker.py")
}

fn generate_token() -> String {
    let mut bytes = [0u8; 16];
    let ok = unsafe { BCryptGenRandom(0, bytes.as_mut_ptr(), bytes.len() as u32, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0 };
    if !ok {
        let ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = ((ns >> ((i % 8) * 8)) as u8) ^ (std::process::id() as u8).wrapping_add(i as u8 * 37);
        }
    }
    let mut s = String::with_capacity(32);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn read_worker_meta() -> Option<(u32, u64, String)> {
    let raw = fs::read_to_string(worker_pid_path()).ok()?;
    let mut parts = raw.trim().split(':');
    let pid = parts.next()?.parse::<u32>().ok()?;
    let ctime = parts.next()?.parse::<u64>().ok()?;
    let token = parts.next()?.to_string();
    if token.is_empty() { None } else { Some((pid, ctime, token)) }
}

pub fn query_status() -> VoiceStatus {
    VoiceStatus {
        online: port_alive(VOICE_PORT, 60),
        port: VOICE_PORT,
        python_ready: find_python().is_some(),
        gigaam_ready: gigaam_ready(),
        vad_ready: vad_ready(),
        vram_budget_mib: 0,
    }
}

pub fn status_json() -> String {
    let s = query_status();
    format!(
        "{{\"online\":{},\"port\":{},\"python_ready\":{},\"gigaam_ready\":{},\"vad_ready\":{},\"vram_budget_mib\":{}}}",
        s.online, s.port, s.python_ready, s.gigaam_ready, s.vad_ready, s.vram_budget_mib
    )
}

pub fn start_voice_worker() -> Result<String, String> {
    if port_alive(VOICE_PORT, 80) && read_worker_meta().is_some() {
        return Ok(format!("Voice CPU worker already online on 127.0.0.1:{VOICE_PORT} (0 MiB VRAM)"));
    }
    let py = find_python().ok_or("CPU ONNX Python runtime not found (set voice_python in rustwin-os.toml or RUSTWIN_VOICE_PYTHON)")?;
    let gigaam_dir = find_gigaam_dir()
        .ok_or("GigaAM v3 INT8 ONNX missing (set gigaam_dir in rustwin-os.toml or RUSTWIN_GIGAAM_DIR)")?;
    let vad_path_s = rustwin_vram::paths::resolve_silero_vad()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let gigaam_dir_s = gigaam_dir.to_string_lossy().into_owned();
    let dir = data_dir();
    let _ = fs::create_dir_all(&dir);
    let script = worker_script_path();
    let need_write = fs::read_to_string(&script).map_or(true, |cur| cur != WORKER_SCRIPT);
    if need_write {
        let tmp = script.with_extension(format!("{}.tmp", std::process::id()));
        fs::write(&tmp, WORKER_SCRIPT).map_err(|e| format!("write voice worker: {e}"))?;
        if let Err(e) = fs::rename(&tmp, &script) {
            let _ = fs::remove_file(&tmp);
            return Err(format!("replace voice worker: {e}"));
        }
    }
    let token = generate_token();
    let script_s = script.to_string_lossy().into_owned();
    let port_s = VOICE_PORT.to_string();
    let child = Command::new(&py)
        .args([
            script_s.as_str(),
            port_s.as_str(),
            vad_path_s.as_str(),
            gigaam_dir_s.as_str(),
        ])
        .env("RUSTWIN_VOICE_TOKEN", &token)
        .env("CUDA_VISIBLE_DEVICES", "-1")
        .env("PYTHONIOENCODING", "utf-8")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map_err(|e| format!("spawn voice worker: {e}"))?;

    let pid = child.id();
    let ctime = process_creation_time(pid).unwrap_or(0);
    let ppath = worker_pid_path();
    let seq = VOICE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let ptmp = ppath.with_extension(format!("{}.{seq}.tmp", std::process::id()));
    if fs::write(&ptmp, format!("{pid}:{ctime}:{token}")).is_ok() && fs::rename(&ptmp, &ppath).is_err() {
        let _ = fs::remove_file(&ptmp);
    }

    for _ in 0..100 {
        if port_alive(VOICE_PORT, 80) {
            return Ok(format!(
                "Started GigaAM v3 + Silero VAD CPU worker PID {pid} on :{VOICE_PORT} (0.0 MiB VRAM)"
            ));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Ok(format!("Launched Voice CPU worker PID {pid} on :{VOICE_PORT} (loading ONNX weights...)"))
}

pub fn stop_voice_worker() -> Result<String, String> {
    let Some((pid, expected_ctime, _)) = read_worker_meta() else {
        return Err("Voice CPU worker is not running".into());
    };
    let _ = fs::remove_file(worker_pid_path());
    if pid <= 4 || expected_ctime == 0 {
        return Err("refusing to terminate process without verified creation time".into());
    }
    if process_creation_time(pid) != Some(expected_ctime) {
        return Ok(format!("Voice worker PID {pid} already exited"));
    }
    let exe_ok = taskmgr::find_proc_name(pid)
        .is_some_and(|n| n.eq_ignore_ascii_case("python.exe") || n.eq_ignore_ascii_case("pythonw.exe"));
    if !exe_ok {
        return Err(format!("refusing to terminate PID {pid}: image is not python.exe"));
    }
    unsafe {
        let h = OpenProcess(PROCESS_TERMINATE, 0, pid);
        if h == 0 {
            return Ok(format!("Voice worker PID {pid} already exited"));
        }
        let ok = TerminateProcess(h, 0) != 0;
        let _ = CloseHandle(h);
        if ok {
            Ok(format!("Stopped Voice CPU worker (PID {pid})"))
        } else {
            Err(format!("failed to terminate PID {pid}"))
        }
    }
}

fn secure_zero_bytes(buf: &mut [u8]) {
    for slot in buf.iter_mut() {
        unsafe {
            std::ptr::write_volatile(slot, 0);
        }
    }
    fence(Ordering::SeqCst);
}

struct ZeroOnDrop(Vec<u8>);
impl Drop for ZeroOnDrop {
    fn drop(&mut self) {
        secure_zero_bytes(&mut self.0);
    }
}

/// Captures 16 kHz mono signed-16-bit PCM directly in RAM via `winmm.dll` (zero disk writes).
/// Uses `CALLBACK_EVENT` + `WaitForSingleObject` + volatile flag/Acquire fence for race-free capture.
pub fn record_mic_pcm16_ram(max_secs: f32) -> Result<Vec<i16>, String> {
    let max_chunks = ((max_secs.clamp(1.0, 12.0) * 10.0) as usize).max(10);
    let wfx = WaveFormatEx {
        w_format_tag: WAVE_FORMAT_PCM,
        n_channels: 1,
        n_samples_per_sec: SAMPLE_RATE,
        n_avg_bytes_per_sec: SAMPLE_RATE * 2,
        n_block_align: 2,
        w_bits_per_sample: 16,
        cb_size: 0,
    };

    unsafe {
        let ev = CreateEventW(std::ptr::null(), 0, 0, std::ptr::null());
        if ev == 0 {
            return Err("CreateEventW for audio capture failed".into());
        }
        let mut hwi: isize = 0;
        let rc = waveInOpen(&mut hwi, WAVE_MAPPER, &wfx, ev as usize, 0, CALLBACK_EVENT);
        if rc != 0 || hwi == 0 {
            let _ = CloseHandle(ev);
            return Err(format!("microphone open failed (winmm err={rc})"));
        }

        let mut bufs: [Vec<u8>; 4] = [
            vec![0u8; CHUNK_SAMPLES * 2],
            vec![0u8; CHUNK_SAMPLES * 2],
            vec![0u8; CHUNK_SAMPLES * 2],
            vec![0u8; CHUNK_SAMPLES * 2],
        ];
        let mut hdrs: [WaveHdr; 4] = [zeroed(), zeroed(), zeroed(), zeroed()];
        let mut prepared = 0usize;
        let mut init_err: Option<String> = None;
        for i in 0..4 {
            hdrs[i].lp_data = bufs[i].as_mut_ptr();
            hdrs[i].dw_buffer_length = bufs[i].len() as u32;
            let rc_p = waveInPrepareHeader(hwi, &mut hdrs[i], size_of::<WaveHdr>() as u32);
            if rc_p != 0 {
                init_err = Some(format!("waveInPrepareHeader failed (err={rc_p})"));
                break;
            }
            prepared += 1;
            let rc_a = waveInAddBuffer(hwi, &mut hdrs[i], size_of::<WaveHdr>() as u32);
            if rc_a != 0 {
                init_err = Some(format!("waveInAddBuffer failed (err={rc_a})"));
                break;
            }
        }
        if init_err.is_none() {
            let rc_s = waveInStart(hwi);
            if rc_s != 0 {
                init_err = Some(format!("waveInStart failed (err={rc_s})"));
            }
        }
        if let Some(err) = init_err {
            let _ = waveInReset(hwi);
            for hdr in hdrs.iter_mut().take(prepared) {
                let _ = waveInUnprepareHeader(hwi, hdr, size_of::<WaveHdr>() as u32);
            }
            for b in &mut bufs {
                secure_zero_bytes(b);
            }
            let _ = waveInClose(hwi);
            let _ = CloseHandle(ev);
            return Err(err);
        }

        let mut recorded: Vec<i16> = Vec::with_capacity(max_chunks * CHUNK_SAMPLES);
        let mut chunks_seen = 0usize;
        let mut heard_speech = false;
        let mut silent_chunks = 0usize;
        let mut next_idx = 0usize;
        let deadline = Instant::now() + Duration::from_secs_f32(max_secs.clamp(1.0, 12.0) + 1.0);

        while chunks_seen < max_chunks && Instant::now() < deadline {
            let flags = std::ptr::read_volatile(&raw const hdrs[next_idx].dw_flags);
            if (flags & WHDR_DONE) == 0 {
                let _ = WaitForSingleObject(ev, 50);
                continue;
            }
            fence(Ordering::Acquire);
            let nbytes = (std::ptr::read_volatile(&raw const hdrs[next_idx].dw_bytes_recorded) as usize)
                .min(bufs[next_idx].len());
            let mut sum_sq = 0.0f64;
            let mut n_samp = 0usize;
            for pair in bufs[next_idx][..nbytes].as_chunks::<2>().0 {
                let s = i16::from_le_bytes([pair[0], pair[1]]);
                recorded.push(s);
                let f = s as f64 / 32768.0;
                sum_sq += f * f;
                n_samp += 1;
            }
            let rms = if n_samp > 0 { (sum_sq / n_samp as f64).sqrt() } else { 0.0 };
            if rms >= 0.014 {
                heard_speech = true;
                silent_chunks = 0;
            } else if heard_speech {
                silent_chunks += 1;
            }

            std::ptr::write_volatile(&raw mut hdrs[next_idx].dw_flags, flags & !WHDR_DONE);
            std::ptr::write_volatile(&raw mut hdrs[next_idx].dw_bytes_recorded, 0);
            let _ = waveInAddBuffer(hwi, &mut hdrs[next_idx], size_of::<WaveHdr>() as u32);
            next_idx = (next_idx + 1) % 4;
            chunks_seen += 1;

            if heard_speech && silent_chunks >= 11 {
                break;
            }
        }

        let _ = waveInReset(hwi);
        for i in 0..4 {
            let _ = waveInUnprepareHeader(hwi, &mut hdrs[i], size_of::<WaveHdr>() as u32);
            secure_zero_bytes(&mut bufs[i]);
        }
        let _ = waveInClose(hwi);
        let _ = CloseHandle(ev);
        Ok(recorded)
    }
}

fn extract_json_string_field(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let pos = json.find(&needle)?;
    let rest = &json[pos + needle.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    if !after.starts_with('"') {
        return None;
    }
    let mut out = String::new();
    let mut chars = after[1..].chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(out),
            '\\' => match chars.next() {
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('u') => {
                    let hex: String = chars.by_ref().take(4).collect();
                    if let Ok(code) = u32::from_str_radix(&hex, 16)
                        && let Some(ch) = char::from_u32(code)
                    {
                        out.push(ch);
                    }
                }
                Some(o) => out.push(o),
                None => break,
            },
            o => out.push(o),
        }
    }
    Some(out)
}

/// Sends raw PCM16 16 kHz audio over authenticated loopback to `:8781` and returns transcript.
pub fn transcribe_pcm16(samples: &[i16]) -> Result<(String, u64), String> {
    if samples.is_empty() {
        return Ok((String::new(), 0));
    }
    if !port_alive(VOICE_PORT, 60) {
        let _ = start_voice_worker()?;
    }
    let (_, _, token) = read_worker_meta().ok_or("voice worker token missing — restart voice worker")?;
    let mut raw_bytes = ZeroOnDrop(Vec::with_capacity(samples.len() * 2));
    for &s in samples {
        raw_bytes.0.extend_from_slice(&s.to_le_bytes());
    }

    let t0 = Instant::now();
    let addr = SocketAddr::from(([127, 0, 0, 1], VOICE_PORT));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2))
        .map_err(|e| format!("connect voice worker :{VOICE_PORT}: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let header = format!(
        "POST /transcribe HTTP/1.1\r\nHost: 127.0.0.1:{VOICE_PORT}\r\nX-RustWin-Voice-Token: {token}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        raw_bytes.0.len()
    );
    stream.write_all(header.as_bytes()).map_err(|e| format!("write header: {e}"))?;
    stream.write_all(&raw_bytes.0).map_err(|e| format!("write pcm: {e}"))?;
    drop(raw_bytes);

    let mut resp = Vec::with_capacity(2048);
    let _ = stream.take(MAX_VOICE_RESP_BYTES).read_to_end(&mut resp);
    let sep = resp.windows(4).position(|w| w == b"\r\n\r\n").ok_or("malformed voice worker HTTP response")?;
    let body = String::from_utf8_lossy(&resp[sep + 4..]);
    if !body.contains("\"ok\": true") && !body.contains("\"ok\":true") {
        return Err(format!("voice worker error: {}", body.trim()));
    }
    let text = extract_json_string_field(&body, "text").unwrap_or_default();
    Ok((text.trim().to_string(), t0.elapsed().as_millis() as u64))
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

fn shell_open_uri_or_path(target: &str) -> bool {
    let op = to_wide_nul("open");
    let t = to_wide_nul(target);
    unsafe {
        (ShellExecuteW(
            0,
            op.as_ptr(),
            t.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        ) as usize)
            > 32
    }
}

fn open_verified_folder(path: &Path) -> bool {
    if !is_valid_existing_folder(path) {
        return false;
    }
    let rf = rustwin_vram::paths::sibling_exe("rustyfiles.exe");
    if rf.is_file()
        && Command::new(&rf)
            .arg(path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .is_ok()
    {
        return true;
    }
    shell_open_uri_or_path(&path.to_string_lossy())
}

/// Executes a resolved catalog intent safely (allowlisted actions & verified real folders only).
pub fn execute_resolved_intent(
    clean_transcript: &str,
    hit: &ResolvedIntent,
    dry_run: bool,
    t0: Instant,
) -> VoiceCommandOutcome {
    if hit.item.risk == IntentRisk::Confirm {
        if !dry_run {
            hardware::write_osd_trigger(
                "ГОЛОС · ПОДТВЕРДИТЕ",
                &hit.item.title.chars().take(32).collect::<String>(),
                100,
                "amber",
            );
        }
        return VoiceCommandOutcome {
            transcript: clean_transcript.into(),
            action: format!("confirm.{}", hit.item.id),
            detail: format!("Требуется ручное подтверждение: {}", hit.item.title),
            executed: false,
            elapsed_ms: t0.elapsed().as_millis() as u64,
        };
    }

    match &hit.item.target {
        IntentTarget::Hardware(op) => match op {
            HardwareOp::DesktopSwitch => {
                let Some(n) = hit.value.filter(|&d| (1..=6).contains(&d)) else {
                    return VoiceCommandOutcome {
                        transcript: clean_transcript.into(),
                        action: "desk.need_number".into(),
                        detail: "Уточните номер рабочего стола (от 1 до 6)".into(),
                        executed: false,
                        elapsed_ms: t0.elapsed().as_millis() as u64,
                    };
                };
                let id = n as u8;
                let name = vdesk::desktop_name(id);
                let ok = if dry_run {
                    true
                } else {
                    let res = vdesk::switch_desktop(id).is_ok();
                    if res {
                        hardware::write_osd_trigger(
                            &format!("ГОЛОС · СТОЛ {id}"),
                            name,
                            (id as u32 * 100) / 6,
                            "cyan",
                        );
                    }
                    res
                };
                VoiceCommandOutcome {
                    transcript: clean_transcript.into(),
                    action: format!("desk.switch.{id}"),
                    detail: format!("Переключено на рабочий стол {id} ({name})"),
                    executed: ok,
                    elapsed_ms: t0.elapsed().as_millis() as u64,
                }
            }
            HardwareOp::NightLight => {
                let off = hit.rel == Some(RelAction::Off) || hit.value == Some(0);
                let target_pct = if off {
                    0
                } else if let Some(v) = hit.value {
                    v.clamp(10, 100)
                } else if hit.rel == Some(RelAction::Up) {
                    let cur = if dry_run { 40 } else {
                        let st = hardware::get_night_light();
                        if st.enabled { st.strength } else { 30 }
                    };
                    (cur + 15).clamp(15, 100)
                } else if hit.rel == Some(RelAction::Down) {
                    let cur = if dry_run { 50 } else { hardware::get_night_light().strength };
                    cur.saturating_sub(15).max(10)
                } else {
                    50
                };
                let ok = if dry_run {
                    true
                } else {
                    let res = hardware::set_night_light(!off, target_pct).is_ok();
                    if res {
                        let lbl = if off {
                            "ВЫКЛ".to_string()
                        } else {
                            format!("{target_pct}%")
                        };
                        hardware::write_osd_trigger("ГОЛОС · НОЧНОЙ СВЕТ", &lbl, target_pct, "warm");
                    }
                    res
                };
                VoiceCommandOutcome {
                    transcript: clean_transcript.into(),
                    action: if off {
                        "night.off".into()
                    } else {
                        format!("night.{target_pct}")
                    },
                    detail: if off {
                        "Ночной свет выключен".into()
                    } else {
                        format!("Ночной свет -> {target_pct}%")
                    },
                    executed: ok,
                    elapsed_ms: t0.elapsed().as_millis() as u64,
                }
            }
            HardwareOp::Brightness => {
                let target_pct = if let Some(v) = hit.value {
                    v.min(100)
                } else if hit.rel == Some(RelAction::Down) {
                    let cur: u32 = if dry_run {
                        70
                    } else {
                        hardware::query_monitors_brightness()
                            .first()
                            .map_or(70, |m| m.pct)
                    };
                    cur.saturating_sub(15).max(5)
                } else if hit.rel == Some(RelAction::Up) {
                    let cur: u32 = if dry_run {
                        70
                    } else {
                        hardware::query_monitors_brightness()
                            .first()
                            .map_or(70, |m| m.pct)
                    };
                    (cur + 15).min(100)
                } else {
                    return VoiceCommandOutcome {
                        transcript: clean_transcript.into(),
                        action: "brightness.need_value".into(),
                        detail: "Уточните яркость (например: «яркость 60» или «экран темнее»)".into(),
                        executed: false,
                        elapsed_ms: t0.elapsed().as_millis() as u64,
                    };
                };
                let ok = if dry_run {
                    true
                } else {
                    let res = hardware::set_all_monitors_brightness(target_pct).is_ok();
                    if res {
                        hardware::write_osd_trigger(
                            "ГОЛОС · ЯРКОСТЬ",
                            &format!("{target_pct}%"),
                            target_pct,
                            "amber",
                        );
                    }
                    res
                };
                VoiceCommandOutcome {
                    transcript: clean_transcript.into(),
                    action: format!("brightness.{target_pct}"),
                    detail: format!("Яркость монитора -> {target_pct}%"),
                    executed: ok,
                    elapsed_ms: t0.elapsed().as_millis() as u64,
                }
            }
            HardwareOp::MicMute => {
                let ok = if dry_run {
                    true
                } else {
                    let res = match hit.rel {
                        Some(RelAction::Off) => hardware::set_mic_mute(true),
                        Some(RelAction::On) => hardware::set_mic_mute(false),
                        _ => hardware::toggle_mic_mute(),
                    };
                    if let Ok(m) = res {
                        hardware::write_osd_trigger(
                            "ГОЛОС · МИКРОФОН",
                            if m.muted { "ВЫКЛ" } else { "ВКЛ" },
                            if m.muted { 0 } else { m.volume_pct },
                            if m.muted { "coral" } else { "green" },
                        );
                        true
                    } else {
                        false
                    }
                };
                VoiceCommandOutcome {
                    transcript: clean_transcript.into(),
                    action: "mic.toggle".into(),
                    detail: "Состояние микрофона обновлено".into(),
                    executed: ok,
                    elapsed_ms: t0.elapsed().as_millis() as u64,
                }
            }
            HardwareOp::Volume => {
                if hit.rel == Some(RelAction::Off) || hit.value == Some(0) {
                    let ok = dry_run || hardware::set_master_mute(true).is_ok();
                    if !dry_run && ok {
                        hardware::write_osd_trigger("ГОЛОС · ЗВУК", "MUTE", 0, "coral");
                    }
                    return VoiceCommandOutcome {
                        transcript: clean_transcript.into(),
                        action: "audio.mute".into(),
                        detail: "Звук выключен (MUTE)".into(),
                        executed: ok,
                        elapsed_ms: t0.elapsed().as_millis() as u64,
                    };
                }
                if let Some(pct) = hit.value {
                    let p = pct.min(100);
                    let ok = dry_run || hardware::set_master_volume(p).is_ok();
                    if !dry_run && ok {
                        hardware::write_osd_trigger("ГОЛОС · ЗВУК", &format!("{p}%"), p, "cyan");
                    }
                    return VoiceCommandOutcome {
                        transcript: clean_transcript.into(),
                        action: format!("audio.vol.{p}"),
                        detail: format!("Громкость -> {p}%"),
                        executed: ok,
                        elapsed_ms: t0.elapsed().as_millis() as u64,
                    };
                }
                if hit.rel == Some(RelAction::Down) {
                    let cur = if dry_run {
                        50
                    } else {
                        hardware::get_audio_state().map_or(50, |a| a.volume_pct)
                    };
                    let next = cur.saturating_sub(15).max(5);
                    let ok = dry_run || hardware::set_master_volume(next).is_ok();
                    if !dry_run && ok {
                        hardware::write_osd_trigger("ГОЛОС · ЗВУК ТИШЕ", &format!("{next}%"), next, "cyan");
                    }
                    return VoiceCommandOutcome {
                        transcript: clean_transcript.into(),
                        action: format!("audio.down.{next}"),
                        detail: format!("Звук тише -> {next}%"),
                        executed: ok,
                        elapsed_ms: t0.elapsed().as_millis() as u64,
                    };
                }
                if hit.rel == Some(RelAction::Up) {
                    let cur = if dry_run {
                        50
                    } else {
                        hardware::get_audio_state().map_or(50, |a| a.volume_pct)
                    };
                    let next = (cur + 15).min(100);
                    let ok = dry_run || hardware::set_master_volume(next).is_ok();
                    if !dry_run && ok {
                        hardware::write_osd_trigger("ГОЛОС · ЗВУК ГРОМЧЕ", &format!("{next}%"), next, "cyan");
                    }
                    return VoiceCommandOutcome {
                        transcript: clean_transcript.into(),
                        action: format!("audio.up.{next}"),
                        detail: format!("Звук громче -> {next}%"),
                        executed: ok,
                        elapsed_ms: t0.elapsed().as_millis() as u64,
                    };
                }
                let ok = dry_run || hardware::set_master_mute(false).is_ok();
                if !dry_run && ok {
                    hardware::write_osd_trigger("ГОЛОС · ЗВУК", "ВКЛ", 100, "green");
                }
                VoiceCommandOutcome {
                    transcript: clean_transcript.into(),
                    action: "audio.unmute".into(),
                    detail: "Звук включён".into(),
                    executed: ok,
                    elapsed_ms: t0.elapsed().as_millis() as u64,
                }
            }
            HardwareOp::Dnd => {
                let ok = if dry_run {
                    true
                } else {
                    let res = match hit.rel {
                        Some(RelAction::On) => notify::set_dnd(true),
                        Some(RelAction::Off) => notify::set_dnd(false),
                        _ => notify::toggle_dnd(),
                    };
                    if let Ok(on) = res {
                        hardware::write_osd_trigger(
                            "ГОЛОС · ТИХИЙ РЕЖИМ",
                            if on { "ВКЛ" } else { "ВЫКЛ" },
                            if on { 100 } else { 0 },
                            if on { "warm" } else { "green" },
                        );
                        true
                    } else {
                        false
                    }
                };
                VoiceCommandOutcome {
                    transcript: clean_transcript.into(),
                    action: "notify.dnd".into(),
                    detail: "Режим «Не беспокоить» обновлён".into(),
                    executed: ok,
                    elapsed_ms: t0.elapsed().as_millis() as u64,
                }
            }
            HardwareOp::LockWorkstation => VoiceCommandOutcome {
                transcript: clean_transcript.into(),
                action: "confirm.hw.lock".into(),
                detail: "Блокировка ПК требует ручного подтверждения".into(),
                executed: false,
                elapsed_ms: t0.elapsed().as_millis() as u64,
            },
        },
        IntentTarget::Uri(uri) | IntentTarget::ControlPanel(uri) => {
            let ok = dry_run || shell_open_uri_or_path(uri);
            if !dry_run && ok {
                hardware::write_osd_trigger(
                    &format!("{} · НАСТРОЙКИ", hit.tier),
                    &hit.item.title.chars().take(34).collect::<String>(),
                    100,
                    "cyan",
                );
            }
            VoiceCommandOutcome {
                transcript: clean_transcript.into(),
                action: format!("open.setting.{}", hit.item.id),
                detail: format!("Открыто: {} ({uri})", hit.item.title),
                executed: ok,
                elapsed_ms: t0.elapsed().as_millis() as u64,
            }
        }
        IntentTarget::Folder(path) => {
            let ok = dry_run || open_verified_folder(path);
            if !dry_run && ok {
                hardware::write_osd_trigger(
                    &format!("{} · ПАПКА", hit.tier),
                    &hit.item.title.chars().take(34).collect::<String>(),
                    100,
                    "green",
                );
            }
            VoiceCommandOutcome {
                transcript: clean_transcript.into(),
                action: format!("open.folder.{}", hit.item.id),
                detail: format!("Открыта папка: {}", path.display()),
                executed: ok,
                elapsed_ms: t0.elapsed().as_millis() as u64,
            }
        }
        IntentTarget::RustwinCmd(args) => {
            let (act, ok, detail) = match args.first().map(String::as_str) {
                Some("taskmgr") => (
                    "open.taskmgr".to_string(),
                    dry_run || ui::launch_taskmgr_window(8777) == 0,
                    "Открыт диспетчер задач RustWin".to_string(),
                ),
                Some("ai-ui") => (
                    "open.ai".to_string(),
                    dry_run || ui::launch_ai_hub_window(8777) == 0,
                    "Открыт AI Mission Control".to_string(),
                ),
                Some("settings-ui") => (
                    "open.settings_ui".to_string(),
                    dry_run || ui::launch_settings_window(8777) == 0,
                    "Открыт Центр настроек RustWin OS".to_string(),
                ),
                Some("desktop") => (
                    "open.desktop".to_string(),
                    dry_run || ui::launch_desktop_studio_window(8777) == 0,
                    "Открыта студия рабочего стола RustWin".to_string(),
                ),
                Some("ocr") => (
                    "ocr.snip".to_string(),
                    dry_run || ocr::launch_interactive_snip(None).is_ok(),
                    "Запущено выделение текста с экрана (OCR)".to_string(),
                ),
                Some("vram") => {
                    let ok = if dry_run {
                        true
                    } else {
                        let _ = vram::run_live_trim(true, false);
                        hardware::write_osd_trigger("ГОЛОС · VRAM TRIM", "ОЧИЩЕНО", 100, "cyan");
                        true
                    };
                    ("vram.trim".to_string(), ok, "Выполнена очистка десктопной VRAM".to_string())
                }
                Some("mode") => {
                    let m_str = args.get(1).map(String::as_str).unwrap_or("workstation");
                    if let Some(m) = os_mode::OsMode::parse(m_str) {
                        let ok = dry_run || os_mode::switch_mode(m) == 0;
                        if !dry_run && ok {
                            hardware::write_osd_trigger(
                                "ГОЛОС · РЕЖИМ ОС",
                                &m.as_str().to_uppercase(),
                                100,
                                "cyan",
                            );
                        }
                        (
                            format!("mode.{}", m.as_str()),
                            ok,
                            format!("Активирован режим ОС: {}", m.as_str()),
                        )
                    } else {
                        ("mode.invalid".to_string(), false, "Неизвестный режим ОС".to_string())
                    }
                }
                _ => (
                    format!("cmd.{}", hit.item.id),
                    false,
                    format!("Неподдерживаемая команда: {}", hit.item.title),
                ),
            };
            VoiceCommandOutcome {
                transcript: clean_transcript.into(),
                action: act,
                detail,
                executed: ok,
                elapsed_ms: t0.elapsed().as_millis() as u64,
            }
        }
    }
}

/// Unified 0-VRAM fuzzy Voice & Intent command router (shared catalog with `rustwin-palette`).
/// Never writes speech to disk or overwrites the Windows clipboard!
pub fn execute_voice_command(transcript: &str, dry_run: bool) -> VoiceCommandOutcome {
    let t0 = Instant::now();
    let clean = transcript.trim();
    if clean.is_empty() {
        return VoiceCommandOutcome {
            transcript: String::new(),
            action: "none".into(),
            detail: "Речь не распознана".into(),
            executed: false,
            elapsed_ms: 0,
        };
    }

    let catalog = build_catalog();
    let resp = resolve_smart(
        clean,
        &catalog,
        !dry_run,
        Duration::from_millis(2400),
        5,
    );
    if let Some(best) = resp.matches.first()
        && (best.score >= 165 || best.tier != "T0")
    {
        return execute_resolved_intent(clean, best, dry_run, t0);
    }

    // Privacy-safe fallback: NEVER overwrite Windows clipboard (which clip_watch persists to disk)!
    let reply = micro_ai::ask(clean, false);
    if !dry_run {
        let preview: String = reply
            .answer
            .lines()
            .next()
            .unwrap_or("Команда не распознана")
            .chars()
            .take(36)
            .collect();
        hardware::write_osd_trigger("ГОЛОС · ИНФО", &preview, 100, "amber");
    }
    VoiceCommandOutcome {
        transcript: clean.into(),
        action: "micro_ai.fastpath".into(),
        detail: reply.answer,
        executed: false,
        elapsed_ms: t0.elapsed().as_millis() as u64,
    }
}

struct ListeningGuard {
    mutex_handle: isize,
}

impl Drop for ListeningGuard {
    fn drop(&mut self) {
        if self.mutex_handle != 0 {
            unsafe {
                let _ = ReleaseMutex(self.mutex_handle);
                let _ = CloseHandle(self.mutex_handle);
            }
        }
    }
}

fn acquire_voice_listen_lock() -> Result<ListeningGuard, String> {
    let name = to_wide_nul("Local\\RustWinVoiceListenLock");
    unsafe {
        let h = CreateMutexW(std::ptr::null(), 1, name.as_ptr());
        if h == 0 {
            return Err("не удалось создать блокировку микрофона".into());
        }
        if GetLastError() == ERROR_ALREADY_EXISTS {
            let _ = CloseHandle(h);
            return Err("микрофон уже слушает команду".into());
        }
        Ok(ListeningGuard { mutex_handle: h })
    }
}

fn secure_zero_pcm(pcm: &mut [i16]) {
    for slot in pcm.iter_mut() {
        unsafe {
            std::ptr::write_volatile(slot, 0);
        }
    }
    fence(Ordering::SeqCst);
}

pub fn listen_and_transcribe(max_secs: f32) -> Result<(String, u64), String> {
    let _listen_guard = acquire_voice_listen_lock()?;
    hardware::write_osd_trigger("ГОЛОС · СЛУШАЮ", "ГОВОРИТЕ КОМАНДУ (0 VRAM)", 100, "cyan");
    let mut pcm = record_mic_pcm16_ram(max_secs)?;
    hardware::write_osd_trigger("ГОЛОС · РАСПОЗНАЮ", "GigaAM v3 CPU...", 50, "amber");
    let tr = transcribe_pcm16(&pcm);
    secure_zero_pcm(&mut pcm);
    tr
}

/// CLI entry point for `rustwin intent [--json] [--exec] [--no-llm] <query...>`.
pub fn run_intent_cmd(rest: &[String]) -> i32 {
    let mut as_json = false;
    let mut exec_top = false;
    let mut allow_llm = true;
    let mut q_parts = Vec::new();
    for arg in rest {
        match arg.as_str() {
            "--json" => as_json = true,
            "--exec" | "-x" => exec_top = true,
            "--no-llm" | "--t0" => allow_llm = false,
            _ => q_parts.push(arg.as_str()),
        }
    }
    let query = q_parts.join(" ");
    if query.trim().is_empty() {
        eprintln!("Usage: rustwin intent [--json] [--exec] [--no-llm] <fuzzy setting or folder query>");
        return 2;
    }
    let catalog = build_catalog();
    let resp = resolve_smart(
        &query,
        &catalog,
        allow_llm,
        Duration::from_millis(2400),
        8,
    );
    if exec_top {
        if let Some(top) = resp.matches.first() {
            let outcome = execute_resolved_intent(&query, top, false, Instant::now());
            if as_json {
                println!("{}", outcome_json(&outcome));
            } else {
                println!(
                    "[{} · {} ms] {} -> {}",
                    resp.engine, resp.elapsed_ms, outcome.action, outcome.detail
                );
            }
            return i32::from(!outcome.executed);
        }
        if as_json {
            println!("{}", response_to_json(&resp));
        } else {
            println!("No matching setting or folder for '{query}'.");
        }
        return 1;
    }

    if as_json {
        println!("{}", response_to_json(&resp));
    } else {
        println!(
            "=== RustWin Smart Intent ({}, {} ms, 0.0 MiB VRAM) ===",
            resp.engine, resp.elapsed_ms
        );
        for (i, m) in resp.matches.iter().enumerate() {
            let extra = match (m.value, m.rel) {
                (Some(v), Some(r)) => format!(" [val={v}, rel={}]", r.as_str()),
                (Some(v), None) => format!(" [val={v}]"),
                (None, Some(r)) => format!(" [rel={}]", r.as_str()),
                (None, None) => String::new(),
            };
            println!(
                "  {}. [{}|{}] {} (score={}){}\n     {}",
                i + 1,
                m.tier,
                m.item.kind.badge(),
                m.item.title,
                m.score,
                extra,
                m.item.subtitle
            );
        }
    }
    0
}

pub fn listen_and_execute(max_secs: f32) -> Result<VoiceCommandOutcome, String> {
    let (text, asr_ms) = listen_and_transcribe(max_secs)?;
    if text.is_empty() {
        hardware::write_osd_trigger("ГОЛОС", "ТИШИНА / НЕ РАСПОЗНАНО", 0, "amber");
        return Ok(VoiceCommandOutcome {
            transcript: String::new(),
            action: "silence".into(),
            detail: "Silero VAD не обнаружил речи".into(),
            executed: false,
            elapsed_ms: asr_ms,
        });
    }
    let mut out = execute_voice_command(&text, false);
    out.elapsed_ms += asr_ms;
    Ok(out)
}

pub fn outcome_json(o: &VoiceCommandOutcome) -> String {
    format!(
        "{{\"ok\":true,\"transcript\":\"{}\",\"action\":\"{}\",\"detail\":\"{}\",\"executed\":{},\"elapsed_ms\":{}}}",
        json_escape(&o.transcript),
        json_escape(&o.action),
        json_escape(&o.detail),
        o.executed,
        o.elapsed_ms
    )
}

pub fn run_voice_cmd(rest: &[String]) -> i32 {
    match rest.first().map(String::as_str).unwrap_or("status") {
        "--json" => {
            println!("{}", status_json());
            0
        }
        "start" => match start_voice_worker() {
            Ok(m) => {
                println!("OK: {m}");
                0
            }
            Err(e) => {
                eprintln!("ERROR: {e}");
                1
            }
        },
        "stop" => match stop_voice_worker() {
            Ok(m) => {
                println!("OK: {m}");
                0
            }
            Err(e) => {
                eprintln!("ERROR: {e}");
                1
            }
        },
        "listen" | "ptt" => {
            let secs = rest
                .get(1)
                .and_then(|s| s.parse::<f32>().ok())
                .unwrap_or(5.0);
            match listen_and_execute(secs) {
                Ok(o) => {
                    println!("Transcript: {}\nAction:     {} ({} ms)\nDetail:     {}", o.transcript, o.action, o.elapsed_ms, o.detail);
                    0
                }
                Err(e) => {
                    hardware::write_osd_trigger("ГОЛОС ОШИБКА", &e.chars().take(36).collect::<String>(), 0, "coral");
                    eprintln!("ERROR: {e}");
                    1
                }
            }
        }
        "say" | "exec" => {
            let phrase = rest[1..].join(" ");
            let o = execute_voice_command(&phrase, false);
            println!("Transcript: {}\nAction:     {}\nDetail:     {}", o.transcript, o.action, o.detail);
            0
        }
        "status" => {
            let s = query_status();
            let giga_s = find_gigaam_dir()
                .map_or_else(|| "not configured".into(), |p| p.display().to_string());
            let vad_s = rustwin_vram::paths::resolve_silero_vad()
                .map_or_else(|| "not configured".into(), |p| p.display().to_string());
            println!(
                "=== RustWin Offline Voice OS (0 MiB VRAM) ===\n  Worker:  {} (127.0.0.1:{})\n  ASR:     {} ({})\n  VAD:     {} ({})\n  Hotkey:  Ctrl+Alt+R (Push-to-Talk, 0 bytes audio on disk)",
                if s.online { "ONLINE (GigaAM v3 INT8 + Silero VAD)" } else { "OFFLINE (starts on demand)" },
                s.port,
                if s.gigaam_ready { "READY" } else { "MISSING" },
                giga_s,
                if s.vad_ready { "READY" } else { "MISSING" },
                vad_s
            );
            0
        }
        other => {
            eprintln!("Unknown voice command '{other}' (expected: status, start, stop, listen, say \"...\")");
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn winmm_wave_struct_sizes_match_win64_abi() {
        assert_eq!(size_of::<WaveFormatEx>(), 18);
        assert_eq!(size_of::<WaveHdr>(), 48);
    }

    #[test]
    fn voice_router_maps_russian_and_english_commands_deterministically() {
        let d = execute_voice_command("переключи на стол 3", true);
        assert_eq!(d.action, "desk.switch.3");
        assert!(d.executed);

        let n = execute_voice_command("включи ночной свет пятьдесят пять процентов", true);
        assert_eq!(n.action, "night.55");

        let n2 = execute_voice_command("устали глаза сделай экран теплее на 60", true);
        assert_eq!(n2.action, "night.60");

        let m = execute_voice_command("режим вычислений", true);
        assert_eq!(m.action, "mode.compute");

        let v = execute_voice_command("выключи звук", true);
        assert_eq!(v.action, "audio.mute");

        // Regression test: "потише" MUST lower volume, NEVER mute!
        let q = execute_voice_command("сделай звук чуть потише", true);
        assert!(q.action.starts_with("audio.down."), "got {}", q.action);
        assert!(q.executed);

        let hz = execute_voice_command("где поменять герцовку монитора", true);
        assert_eq!(hz.action, "open.setting.setting.display_hz");
        assert!(hz.executed);

        let bt = execute_voice_command("подключить беспроводные наушники", true);
        assert_eq!(bt.action, "open.setting.setting.bluetooth");

        let o = execute_voice_command("распознай текст с экрана", true);
        assert_eq!(o.action, "ocr.snip");

        // Confirm-risk action ("заблокируй компьютер") MUST NOT blindly execute from voice!
        let lk = execute_voice_command("заблокировать компьютер", true);
        assert!(!lk.executed);
        assert!(lk.action.starts_with("confirm."));
    }
}
