//! Zero-crate GGUF v2/v3 binary header parser & live GPU VRAM Fit Check (`rustwin vram fit`).
//!
//! Reads ONLY the GGUF metadata header (typically < 1 ms, skipping large tokenizer/array payloads
//! via `Seek` with strict safety caps against malformed files), computes exact GQA KV-cache +
//! weights + runtime buffer memory requirements, and compares them against live DXGI VRAM &
//! reclaimable desktop processes to answer **"Will it fit on my GPU right now?"** (including exact
//! `-ngl <K>/<n_layers>` partial offload guidance when needed).

use std::fs::{self, File};
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::{Component, Path, Prefix};

use crate::paths::has_no_reparse_in_chain;
use crate::telemetry::{VramSnapshot, collect_vram_snapshot};
use crate::{json_escape, should_govern_when_background};

const GGUF_MAGIC: &[u8; 4] = b"GGUF";
const MAX_KV_COUNT: u64 = 4096;
const MAX_KEY_LEN: u64 = 256;
const MAX_INTS_COLLECTED: usize = 64;
const MAX_STRING_LEN: u64 = 1024 * 1024;
const MAX_ARRAY_LEN: u64 = 2_000_000;
const MAX_NESTING_DEPTH: u8 = 4;
const MAX_HEADER_BYTES_SCANNED: u64 = 32 * 1024 * 1024;

/// Supported KV-cache quantization precision for VRAM estimation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KvQuant {
    Fp16,
    Q8_0,
    Q4_0,
}

impl KvQuant {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "fp16" | "f16" | "bf16" => Some(Self::Fp16),
            "q8" | "q8_0" => Some(Self::Q8_0),
            "q4" | "q4_0" => Some(Self::Q4_0),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Fp16 => "fp16",
            Self::Q8_0 => "q8_0",
            Self::Q4_0 => "q4_0",
        }
    }

    /// Average bytes per KV-cache element including block scale overhead.
    pub fn bytes_per_elem(self) -> f64 {
        match self {
            Self::Fp16 => 2.0,
            Self::Q8_0 => 1.0625, // 34 bytes per 32 elements
            Self::Q4_0 => 0.5625, // 18 bytes per 32 elements
        }
    }
}

/// Parsed architectural metadata from a GGUF v2/v3 file header.
#[derive(Debug, Clone, PartialEq)]
pub struct GgufModelInfo {
    pub path: String,
    pub gguf_version: u32,
    pub tensor_count: u64,
    pub architecture: String,
    pub name: String,
    pub quant_label: String,
    pub shard_count: u32,
    pub total_weight_bytes: u64,
    pub n_layers: u32,
    /// Number of physical layers that actually allocate token-scaling attention KV cache.
    /// Equal to `n_layers` for standard transformers; smaller for hybrid linear-attention/SSM/Dory2 models.
    pub kv_layer_count: u32,
    /// Exact sum of KV heads across all attention layers (handles heterogeneous per-layer KV head arrays).
    pub total_kv_heads_across_layers: u64,
    /// Looped-depth recurrence count (1 for standard models; e.g. 4 for NVIDIA Dory2.0 with last-loop KV cache).
    pub recurrent_loops: u32,
    /// Fixed per-sequence recurrent/SSM/linear-attention state bytes (constant w.r.t. context length).
    pub recurrent_state_bytes: u64,
    pub n_embd: u32,
    pub n_head: u32,
    pub n_head_kv: u32,
    pub head_dim_k: u32,
    pub head_dim_v: u32,
    pub train_context_len: u32,
}

impl GgufModelInfo {
    pub fn weights_mib(&self) -> f64 {
        self.total_weight_bytes as f64 / (1024.0 * 1024.0)
    }

    /// Fixed-size recurrent / linear-attention (e.g. Gated DeltaProduct, Mamba/SSM) state footprint in MiB.
    pub fn recurrent_state_mib(&self) -> f64 {
        self.recurrent_state_bytes as f64 / (1024.0 * 1024.0)
    }

    /// Exact GQA / hybrid attention KV-cache footprint in MiB for `ctx_tokens` and `kv_quant`.
    /// For looped hybrids with last-loop KV caching (e.g. NVIDIA Dory2.0), KV scales only with
    /// physical full-attention layers (`total_kv_heads_across_layers`) and stays invariant to `recurrent_loops`.
    pub fn kv_cache_mib(&self, ctx_tokens: u32, kv_quant: KvQuant) -> f64 {
        if ctx_tokens == 0 {
            return 0.0;
        }
        let total_kv_heads = if self.total_kv_heads_across_layers > 0 {
            self.total_kv_heads_across_layers
        } else if self.n_layers > 0 && self.n_head_kv > 0 {
            let eff_layers = if self.kv_layer_count > 0 {
                self.kv_layer_count
            } else {
                self.n_layers
            };
            u64::from(eff_layers).saturating_mul(u64::from(self.n_head_kv))
        } else {
            return 0.0;
        };
        let k_dim = u64::from(self.head_dim_k.max(1));
        let v_dim = u64::from(self.head_dim_v.max(1));
        let total_elems = total_kv_heads
            .saturating_mul(u64::from(ctx_tokens))
            .saturating_mul(k_dim.saturating_add(v_dim));
        (total_elems as f64 * kv_quant.bytes_per_elem()) / (1024.0 * 1024.0)
    }

    /// Conservative CUDA/Vulkan compute scratch + CUDA context overhead estimate in MiB.
    pub fn runtime_overhead_mib(&self) -> f64 {
        let w = self.weights_mib();
        (w * 0.06 + 320.0).clamp(384.0, 2048.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FitVerdict {
    FitsNow,
    FitsAfterReclaim,
    PartialOffload,
    TelemetryUnavailable,
    NoGpu,
}

impl FitVerdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::FitsNow => "FITS_NOW",
            Self::FitsAfterReclaim => "FITS_AFTER_RECLAIM",
            Self::PartialOffload => "PARTIAL_OFFLOAD",
            Self::TelemetryUnavailable => "TELEMETRY_UNAVAILABLE",
            Self::NoGpu => "NO_GPU",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ReclaimCandidate {
    pub name: String,
    pub pid: u32,
    pub vram_mib: f64,
}

#[derive(Debug, Clone)]
pub struct GgufFitReport {
    pub model: GgufModelInfo,
    pub context_tokens: u32,
    pub kv_quant: KvQuant,
    pub weights_mib: f64,
    pub kv_cache_mib: f64,
    pub recurrent_state_mib: f64,
    pub runtime_overhead_mib: f64,
    pub total_required_mib: f64,
    pub gpu_name: String,
    pub gpu_total_mib: u64,
    pub gpu_used_mib: u64,
    pub gpu_free_mib: u64,
    pub reclaimable_desktop_mib: f64,
    pub reclaim_candidates: Vec<ReclaimCandidate>,
    pub verdict: FitVerdict,
    pub recommended_ngl: u32,
    pub summary: String,
}

impl GgufFitReport {
    pub fn to_json(&self) -> String {
        let cands: Vec<String> = self
            .reclaim_candidates
            .iter()
            .map(|c| {
                format!(
                    "{{\"name\":\"{}\",\"pid\":{},\"vram_mib\":{:.1}}}",
                    json_escape(&c.name),
                    c.pid,
                    c.vram_mib
                )
            })
            .collect();
        format!(
            "{{\"ok\":true,\"verdict\":\"{}\",\"summary\":\"{}\",\"model\":{{\"name\":\"{}\",\"architecture\":\"{}\",\"quant\":\"{}\",\"shards\":{},\"layers\":{},\"kv_layers\":{},\"recurrent_loops\":{},\"n_embd\":{},\"n_head\":{},\"n_head_kv\":{},\"train_ctx\":{}}},\"context_tokens\":{},\"kv_quant\":\"{}\",\"weights_mib\":{:.1},\"kv_cache_mib\":{:.1},\"recurrent_state_mib\":{:.1},\"runtime_overhead_mib\":{:.1},\"total_required_mib\":{:.1},\"gpu_name\":\"{}\",\"gpu_total_mib\":{},\"gpu_used_mib\":{},\"gpu_free_mib\":{},\"reclaimable_desktop_mib\":{:.1},\"recommended_ngl\":{},\"reclaim_candidates\":[{}]}}",
            self.verdict.as_str(),
            json_escape(&self.summary),
            json_escape(&self.model.name),
            json_escape(&self.model.architecture),
            json_escape(&self.model.quant_label),
            self.model.shard_count,
            self.model.n_layers,
            self.model.kv_layer_count,
            self.model.recurrent_loops,
            self.model.n_embd,
            self.model.n_head,
            self.model.n_head_kv,
            self.model.train_context_len,
            self.context_tokens,
            self.kv_quant.as_str(),
            self.weights_mib,
            self.kv_cache_mib,
            self.recurrent_state_mib,
            self.runtime_overhead_mib,
            self.total_required_mib,
            json_escape(&self.gpu_name),
            self.gpu_total_mib,
            self.gpu_used_mib,
            self.gpu_free_mib,
            self.reclaimable_desktop_mib,
            self.recommended_ngl,
            cands.join(","),
        )
    }
}

fn read_u32_le<R: Read>(r: &mut R) -> Result<u32, String> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b).map_err(|e| format!("unexpected EOF (u32): {e}"))?;
    Ok(u32::from_le_bytes(b))
}

fn read_u64_le<R: Read>(r: &mut R) -> Result<u64, String> {
    let mut b = [0u8; 8];
    r.read_exact(&mut b).map_err(|e| format!("unexpected EOF (u64): {e}"))?;
    Ok(u64::from_le_bytes(b))
}

fn sanitize_label(s: &str, max_chars: usize) -> String {
    s.chars()
        .filter(|c| !c.is_control())
        .take(max_chars)
        .collect::<String>()
        .trim()
        .to_string()
}

struct HeaderGuard {
    file_len: u64,
    scanned: u64,
}

impl HeaderGuard {
    fn account(&mut self, n: u64) -> Result<(), String> {
        self.scanned = self.scanned.saturating_add(n);
        if self.scanned > MAX_HEADER_BYTES_SCANNED {
            return Err(format!(
                "GGUF header exceeds safety scan budget ({MAX_HEADER_BYTES_SCANNED} bytes)"
            ));
        }
        Ok(())
    }
}

fn read_gguf_string_capped<R: Read + Seek>(
    r: &mut R,
    g: &mut HeaderGuard,
    keep_max: u64,
) -> Result<Option<String>, String> {
    let len = read_u64_le(r)?;
    g.account(8)?;
    if len > MAX_STRING_LEN {
        return Err(format!("GGUF string exceeds safety cap ({len} > {MAX_STRING_LEN})"));
    }
    if len > keep_max {
        skip_bytes(r, len, g)?;
        return Ok(None);
    }
    g.account(len)?;
    let mut buf = vec![0u8; len as usize];
    r.read_exact(&mut buf).map_err(|e| format!("unexpected EOF (string): {e}"))?;
    Ok(Some(String::from_utf8_lossy(&buf).into_owned()))
}

fn skip_bytes<R: Read + Seek>(r: &mut R, mut n: u64, g: &mut HeaderGuard) -> Result<(), String> {
    if n == 0 {
        return Ok(());
    }
    // Performance: drain small skips (<= 8 KiB) straight from BufReader RAM without syscall refill;
    // for larger skips verify end position stays <= file_len so truncated files fail closed.
    if n <= 8192 {
        g.account(n)?;
        let mut scratch = [0u8; 1024];
        while n > 0 {
            let chunk = (n as usize).min(scratch.len());
            r.read_exact(&mut scratch[..chunk])
                .map_err(|e| format!("GGUF skip read EOF: {e}"))?;
            n -= chunk as u64;
        }
        return Ok(());
    }
    let cur = r.stream_position().map_err(|e| format!("GGUF tell failed: {e}"))?;
    let end = cur.checked_add(n).ok_or("GGUF skip offset overflow")?;
    if end > g.file_len {
        return Err(format!("GGUF truncated (seek {end} > file_len {})", g.file_len));
    }
    // Charge 64 KiB per buffer-flushing seek so hostile multi-GB files cannot cause 512 MiB read amplification.
    g.account(65_536)?;
    let offset = i64::try_from(n).map_err(|_| "GGUF skip offset overflow")?;
    r.seek(SeekFrom::Current(offset))
        .map_err(|e| format!("GGUF seek failed: {e}"))?;
    Ok(())
}

fn fixed_scalar_size(vtype: u32) -> Option<u64> {
    match vtype {
        0 | 1 | 7 => Some(1),  // UINT8, INT8, BOOL
        2 | 3 => Some(2),      // UINT16, INT16
        4..=6 => Some(4),  // UINT32, INT32, FLOAT32
        10..=12 => Some(8), // UINT64, INT64, FLOAT64
        _ => None,
    }
}

fn skip_gguf_value<R: Read + Seek>(
    r: &mut R,
    vtype: u32,
    depth: u8,
    g: &mut HeaderGuard,
) -> Result<(), String> {
    if depth > MAX_NESTING_DEPTH {
        return Err("GGUF array nesting exceeds safety depth".into());
    }
    if let Some(sz) = fixed_scalar_size(vtype) {
        return skip_bytes(r, sz, g);
    }
    match vtype {
        8 => {
            let len = read_u64_le(r)?;
            g.account(8)?;
            if len > MAX_STRING_LEN {
                return Err(format!("GGUF string exceeds safety cap ({len})"));
            }
            skip_bytes(r, len, g)
        }
        9 => {
            let elem_type = read_u32_le(r)?;
            let count = read_u64_le(r)?;
            g.account(12)?;
            if count > MAX_ARRAY_LEN {
                return Err(format!("GGUF array exceeds safety cap ({count} > {MAX_ARRAY_LEN})"));
            }
            if let Some(elem_sz) = fixed_scalar_size(elem_type) {
                let total = count
                    .checked_mul(elem_sz)
                    .ok_or("GGUF array byte size overflow")?;
                return skip_bytes(r, total, g);
            }
            for _ in 0..count {
                skip_gguf_value(r, elem_type, depth + 1, g)?;
            }
            Ok(())
        }
        other => Err(format!("unknown GGUF metadata value type {other}")),
    }
}

/// Tri-state result so a consumed negative signed scalar is NEVER double-skipped (Fable P1).
enum ScalarRead {
    Uint(u64),
    ConsumedNonUint,
    NotScalar,
}

fn read_u64_scalar<R: Read>(r: &mut R, vtype: u32, g: &mut HeaderGuard) -> Result<ScalarRead, String> {
    let res = match vtype {
        0 => {
            let mut b = [0u8; 1];
            r.read_exact(&mut b).map_err(|e| format!("EOF u8: {e}"))?;
            g.account(1)?;
            ScalarRead::Uint(u64::from(b[0]))
        }
        1 => {
            let mut b = [0u8; 1];
            r.read_exact(&mut b).map_err(|e| format!("EOF i8: {e}"))?;
            g.account(1)?;
            u64::try_from(i8::from_le_bytes(b)).map_or(ScalarRead::ConsumedNonUint, ScalarRead::Uint)
        }
        2 => {
            let mut b = [0u8; 2];
            r.read_exact(&mut b).map_err(|e| format!("EOF u16: {e}"))?;
            g.account(2)?;
            ScalarRead::Uint(u64::from(u16::from_le_bytes(b)))
        }
        3 => {
            let mut b = [0u8; 2];
            r.read_exact(&mut b).map_err(|e| format!("EOF i16: {e}"))?;
            g.account(2)?;
            u64::try_from(i16::from_le_bytes(b)).map_or(ScalarRead::ConsumedNonUint, ScalarRead::Uint)
        }
        4 => {
            g.account(4)?;
            ScalarRead::Uint(u64::from(read_u32_le(r)?))
        }
        5 => {
            let mut b = [0u8; 4];
            r.read_exact(&mut b).map_err(|e| format!("EOF i32: {e}"))?;
            g.account(4)?;
            u64::try_from(i32::from_le_bytes(b)).map_or(ScalarRead::ConsumedNonUint, ScalarRead::Uint)
        }
        10 => {
            g.account(8)?;
            ScalarRead::Uint(read_u64_le(r)?)
        }
        11 => {
            let mut b = [0u8; 8];
            r.read_exact(&mut b).map_err(|e| format!("EOF i64: {e}"))?;
            g.account(8)?;
            u64::try_from(i64::from_le_bytes(b)).map_or(ScalarRead::ConsumedNonUint, ScalarRead::Uint)
        }
        _ => ScalarRead::NotScalar,
    };
    Ok(res)
}

/// Reads a GGUF `ARRAY` (`vtype == 9`) of integer scalars up to `max_keep` elements (used for
/// per-layer hybrid KV head arrays such as `dory2.attention.head_count_kv`, `nemotron_h`, `jamba`, `lfm2`).
/// Negative signed elements clamp to 0 without desyncing the stream; oversized arrays fail closed or skip safely.
fn read_u64_array_capped<R: Read + Seek>(
    r: &mut R,
    g: &mut HeaderGuard,
    max_keep: usize,
) -> Result<Option<Vec<u64>>, String> {
    let elem_type = read_u32_le(r)?;
    let count = read_u64_le(r)?;
    g.account(12)?;
    if count > MAX_ARRAY_LEN {
        return Err(format!(
            "GGUF array exceeds safety cap ({count} > {MAX_ARRAY_LEN})"
        ));
    }
    let Some(elem_sz) = fixed_scalar_size(elem_type) else {
        for _ in 0..count {
            skip_gguf_value(r, elem_type, 1, g)?;
        }
        return Ok(None);
    };
    let is_int_type = matches!(elem_type, 0..=5 | 10 | 11);
    if !is_int_type || count == 0 || count > max_keep as u64 {
        let total = count
            .checked_mul(elem_sz)
            .ok_or("GGUF array byte size overflow")?;
        skip_bytes(r, total, g)?;
        return Ok(None);
    }
    let mut out = Vec::with_capacity(count as usize);
    for _ in 0..count {
        match read_u64_scalar(r, elem_type, g)? {
            ScalarRead::Uint(v) => out.push(v),
            ScalarRead::ConsumedNonUint => out.push(0),
            ScalarRead::NotScalar => {
                return Err(format!("unexpected non-scalar GGUF array element type {elem_type}"));
            }
        }
    }
    Ok(Some(out))
}

fn file_type_label(ft: u32) -> &'static str {
    match ft {
        0 => "F32",
        1 => "F16",
        2 => "Q4_0",
        3 => "Q4_1",
        7 => "Q8_0",
        8 => "Q5_0",
        9 => "Q5_1",
        10 => "Q2_K",
        11 => "Q3_K_S",
        12 => "Q3_K_M",
        13 => "Q3_K_L",
        14 => "Q4_K_S",
        15 => "Q4_K_M",
        16 => "Q5_K_S",
        17 => "Q5_K_M",
        18 => "Q6_K",
        19 => "IQ2_XXS",
        20 => "IQ2_XS",
        21 => "Q2_K_S",
        22 => "IQ3_XS",
        23 => "IQ3_XXS",
        24 => "IQ1_S",
        25 => "IQ4_NL",
        26 => "IQ3_S",
        27 => "IQ3_M",
        28 => "IQ2_S",
        29 => "IQ2_M",
        30 => "IQ4_XS",
        31 => "IQ1_M",
        32 => "BF16",
        _ => "GGUF",
    }
}

/// Detects split GGUF shards (`model-00001-of-00004.gguf`) and sums total weight bytes across all present shards.
fn sum_gguf_shard_bytes(path: &Path) -> Result<(u32, u64), String> {
    let meta = fs::metadata(path).map_err(|e| format!("stat {}: {e}", path.display()))?;
    let single_size = meta.len();
    let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
        return Ok((1, single_size));
    };
    let Some(parent) = path.parent() else {
        return Ok((1, single_size));
    };
    let lower = fname.to_ascii_lowercase();
    if let Some(of_pos) = lower.rfind("-of-")
        && let Some(ext_pos) = lower[of_pos..].find(".gguf")
        && of_pos >= 6
    {
        let total_str = &fname[of_pos + 4..of_pos + ext_pos];
        if let Ok(total_shards) = total_str.parse::<u32>()
            && (2..=64).contains(&total_shards)
            && fname.as_bytes().get(of_pos - 6) == Some(&b'-')
        {
            let prefix = &fname[..of_pos - 5];
            let suffix = &fname[of_pos..];
            let mut sum = 0u64;
            let mut found = 0u32;
            for idx in 1..=total_shards {
                let cand = parent.join(format!("{prefix}{idx:05}{suffix}"));
                if has_no_reparse_in_chain(&cand)
                    && let Ok(m) = fs::metadata(&cand)
                {
                    sum = sum.saturating_add(m.len());
                    found += 1;
                }
            }
            if found > 0 {
                return Ok((found, sum));
            }
        }
    }
    Ok((1, single_size))
}

/// Parses GGUF v2/v3 metadata header from any seekable reader (unit-testable without disk files).
pub fn parse_gguf_header_reader<R: Read + Seek>(
    reader: &mut R,
    display_path: &str,
    shard_count: u32,
    total_weight_bytes: u64,
) -> Result<GgufModelInfo, String> {
    let file_len = reader
        .seek(SeekFrom::End(0))
        .map_err(|e| format!("GGUF seek end failed: {e}"))?;
    reader
        .seek(SeekFrom::Start(0))
        .map_err(|e| format!("GGUF seek start failed: {e}"))?;
    let mut guard = HeaderGuard { file_len, scanned: 0 };

    let mut magic = [0u8; 4];
    reader
        .read_exact(&mut magic)
        .map_err(|e| format!("failed to read GGUF magic: {e}"))?;
    if &magic != GGUF_MAGIC {
        return Err("not a valid GGUF file (missing 'GGUF' magic header)".into());
    }
    let version = read_u32_le(reader)?;
    if !(2..=3).contains(&version) {
        return Err(format!("unsupported GGUF version {version} (expected 2 or 3)"));
    }
    let tensor_count = read_u64_le(reader)?;
    let kv_count = read_u64_le(reader)?;
    guard.account(24)?;
    if kv_count > MAX_KV_COUNT {
        return Err(format!("GGUF kv_count exceeds safety cap ({kv_count} > {MAX_KV_COUNT})"));
    }

    let mut arch = String::new();
    let mut name = String::new();
    let mut file_type: Option<u32> = None;
    let mut ints: Vec<(String, u64)> = Vec::new();
    let mut kv_heads_per_layer: Option<(String, Vec<u64>)> = None;

    for _ in 0..kv_count {
        let key_opt = read_gguf_string_capped(reader, &mut guard, MAX_KEY_LEN)?;
        let vtype = read_u32_le(reader)?;
        guard.account(4)?;
        let Some(key) = key_opt else {
            skip_gguf_value(reader, vtype, 0, &mut guard)?;
            continue;
        };

        if key == "general.architecture" && vtype == 8 {
            if let Some(s) = read_gguf_string_capped(reader, &mut guard, 128)? {
                arch = sanitize_label(&s, 64);
            }
            continue;
        }
        if key == "general.name" && vtype == 8 {
            if let Some(s) = read_gguf_string_capped(reader, &mut guard, 256)? {
                name = sanitize_label(&s, 128);
            }
            continue;
        }
        if key == "general.file_type" {
            match read_u64_scalar(reader, vtype, &mut guard)? {
                ScalarRead::Uint(v) => {
                    file_type = Some(v.min(u64::from(u32::MAX)) as u32);
                    continue;
                }
                ScalarRead::ConsumedNonUint => continue,
                ScalarRead::NotScalar => {
                    skip_gguf_value(reader, vtype, 0, &mut guard)?;
                    continue;
                }
            }
        }
        if key.ends_with(".attention.head_count_kv") && vtype == 9 {
            if let Some(arr) = read_u64_array_capped(reader, &mut guard, 512)? {
                kv_heads_per_layer = Some((key, arr));
            }
            continue;
        }
        let want_int = key.ends_with(".block_count")
            || key.ends_with(".embedding_length")
            || key.ends_with(".attention.head_count")
            || key.ends_with(".attention.head_count_kv")
            || key.ends_with(".attention.key_length")
            || key.ends_with(".attention.value_length")
            || key.ends_with(".context_length")
            || key.ends_with(".recurrent_loops")
            || key.ends_with(".n_recurrent_loops")
            || key.ends_with(".loop_count")
            || key.ends_with(".recurrent_layers")
            || key.ends_with(".n_recurrent_layers")
            || key.ends_with(".full_attention_layers")
            || key.ends_with(".linear_attention_layers")
            || key.ends_with(".linear_num_value_heads")
            || key.ends_with(".linear_value_head_dim")
            || key.ends_with(".linear_key_head_dim")
            || key.ends_with(".linear_conv_kernel_dim")
            || key.ends_with(".ssm.conv_kernel")
            || key.ends_with(".ssm.state_size")
            || key.ends_with(".ssm.inner_size")
            || key.ends_with(".ssm.group_count")
            || key.ends_with(".ssm.time_step_rank");
        if want_int {
            match read_u64_scalar(reader, vtype, &mut guard)? {
                ScalarRead::Uint(v) => {
                    if ints.len() < MAX_INTS_COLLECTED {
                        ints.push((key, v));
                    }
                    continue;
                }
                ScalarRead::ConsumedNonUint => continue,
                ScalarRead::NotScalar => {
                    skip_gguf_value(reader, vtype, 0, &mut guard)?;
                    continue;
                }
            }
        }
        skip_gguf_value(reader, vtype, 0, &mut guard)?;
    }

    let lookup = |suffix: &str| -> u32 {
        let exact = format!("{arch}.{suffix}");
        ints.iter()
            .find(|(k, _)| k == &exact)
            .or_else(|| ints.iter().find(|(k, _)| k.ends_with(&format!(".{suffix}"))))
            .map_or(0, |(_, v)| (*v).min(u64::from(u32::MAX)) as u32)
    };

    let n_layers = lookup("block_count");
    let n_embd = lookup("embedding_length");
    let n_head = lookup("attention.head_count");
    let (n_head_kv, kv_layer_count, total_kv_heads_across_layers) =
        if let Some((_, ref arr)) = kv_heads_per_layer {
            let mut active_layers = 0u32;
            let mut sum_heads = 0u64;
            let mut max_heads = 0u64;
            for &h in arr {
                if h > 0 {
                    active_layers = active_layers.saturating_add(1);
                    sum_heads = sum_heads.saturating_add(h);
                    if h > max_heads {
                        max_heads = h;
                    }
                }
            }
            (
                max_heads.min(u64::from(u32::MAX)) as u32,
                active_layers,
                sum_heads,
            )
        } else {
            let scalar_kv = match lookup("attention.head_count_kv") {
                0 => n_head,
                v => v,
            };
            let explicit_full = lookup("full_attention_layers");
            let eff_kv_layers = if explicit_full > 0 && explicit_full <= n_layers {
                explicit_full
            } else {
                n_layers
            };
            (
                scalar_kv,
                eff_kv_layers,
                u64::from(eff_kv_layers).saturating_mul(u64::from(scalar_kv)),
            )
        };
    let default_head_dim = if n_head > 0 && n_embd > 0 {
        n_embd / n_head
    } else {
        128
    };
    let head_dim_k = match lookup("attention.key_length") {
        0 => default_head_dim,
        v => v,
    };
    let head_dim_v = match lookup("attention.value_length") {
        0 => head_dim_k,
        v => v,
    };
    let train_context_len = lookup("context_length");

    // Looped hybrid depth (e.g., NVIDIA Dory2.0: 1..4 recurrent loops with last-loop KV caching).
    let recurrent_loops = lookup("recurrent_loops")
        .max(lookup("n_recurrent_loops"))
        .max(lookup("loop_count"))
        .max(1);

    // Fixed per-sequence recurrent state (constant w.r.t. context length) for Gated DeltaProduct (GDP)
    // and Mamba/SSM hybrid layers. Computed in FP32 (4 B/elem) to match llama.cpp recurrent state buffers.
    let lin_v_heads = lookup("linear_num_value_heads");
    let lin_v_dim = lookup("linear_value_head_dim");
    let lin_k_dim = lookup("linear_key_head_dim");
    let lin_conv_k = lookup("linear_conv_kernel_dim").max(lookup("ssm.conv_kernel"));
    let ssm_state = lookup("ssm.state_size");
    let ssm_inner = lookup("ssm.inner_size");
    let non_kv_layers = n_layers.saturating_sub(kv_layer_count);
    let lin_layers_explicit = lookup("linear_attention_layers");
    let recurrent_state_bytes = if lin_v_heads > 0 && lin_v_dim > 0 && lin_k_dim > 0 {
        // GDP/linear-attention recurrent matrix state S: H_v * d_k * d_v + short conv state H_v * d_v * (conv_k - 1).
        let eff_lin_layers = if lin_layers_explicit > 0 {
            lin_layers_explicit.min(n_layers)
        } else if non_kv_layers > 0 {
            // Hybrid blocks with interleaved MLP layers (e.g. Dory2.0: ~half of non-KV layers are linear attention)
            // or pure linear-attention non-KV layers: use exact non_kv_layers upper bound if no explicit count.
            non_kv_layers
        } else {
            0
        };
        let state_elems = u64::from(lin_v_heads)
            .saturating_mul(u64::from(lin_k_dim))
            .saturating_mul(u64::from(lin_v_dim));
        let conv_elems = u64::from(lin_v_heads)
            .saturating_mul(u64::from(lin_v_dim))
            .saturating_mul(u64::from(lin_conv_k.saturating_sub(1)));
        u64::from(eff_lin_layers)
            .saturating_mul(state_elems.saturating_add(conv_elems))
            .saturating_mul(4)
    } else if ssm_state > 0 && ssm_inner > 0 {
        let eff_ssm_layers = if lin_layers_explicit > 0 {
            lin_layers_explicit.min(n_layers)
        } else if non_kv_layers > 0 {
            non_kv_layers
        } else {
            n_layers
        };
        let state_elems = u64::from(ssm_inner).saturating_mul(u64::from(ssm_state));
        let conv_elems =
            u64::from(ssm_inner).saturating_mul(u64::from(lin_conv_k.saturating_sub(1)));
        u64::from(eff_ssm_layers)
            .saturating_mul(state_elems.saturating_add(conv_elems))
            .saturating_mul(4)
    } else {
        0
    };

    if arch.is_empty() {
        arch = "unknown".into();
    }
    if name.is_empty() {
        name = Path::new(display_path)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "model.gguf".into());
    }

    Ok(GgufModelInfo {
        path: display_path.to_string(),
        gguf_version: version,
        tensor_count,
        architecture: arch,
        name,
        quant_label: file_type.map_or("GGUF", file_type_label).into(),
        shard_count,
        total_weight_bytes,
        n_layers,
        kv_layer_count,
        total_kv_heads_across_layers,
        recurrent_loops,
        recurrent_state_bytes,
        n_embd,
        n_head,
        n_head_kv,
        head_dim_k,
        head_dim_v,
        train_context_len,
    })
}

/// Validates that `path` is a strict local Windows drive file path (`^[A-Za-z]:[\\/]...`) with
/// zero UNC network shares, zero NT/device namespaces (`\\?\`, `\\.\`, `\??\`), zero relative or
/// parent-traversal (`..`) segments, zero NTFS Alternate Data Streams, and zero NTFS reparse
/// points / junctions in its existing path chain. All syntactic checks run BEFORE touching the OS
/// filesystem so hostile UNC paths never trigger outbound SMB authentication.
pub fn validate_local_gguf_path(path: &Path) -> Result<(), String> {
    let raw = path
        .to_str()
        .ok_or_else(|| "GGUF path must be valid UTF-8".to_string())?;
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err("GGUF path is empty or contains embedded NUL".into());
    }
    let b = trimmed.as_bytes();
    if b.len() >= 2 && (b[0] == b'\\' || b[0] == b'/') && (b[1] == b'\\' || b[1] == b'/') {
        if b.len() >= 4 && (b[2] == b'.' || b[2] == b'?') && (b[3] == b'\\' || b[3] == b'/') {
            return Err(format!(
                "refusing NT/device namespace path for GGUF inspection: {raw}"
            ));
        }
        return Err(format!(
            "refusing UNC network path for GGUF inspection: {raw}"
        ));
    }
    if b.len() >= 4
        && (b[0] == b'\\' || b[0] == b'/')
        && b[1] == b'?'
        && b[2] == b'?'
        && (b[3] == b'\\' || b[3] == b'/')
    {
        return Err(format!(
            "refusing NT object namespace path for GGUF inspection: {raw}"
        ));
    }
    if b.len() < 3
        || !b[0].is_ascii_alphabetic()
        || b[1] != b':'
        || (b[2] != b'\\' && b[2] != b'/')
    {
        return Err(format!(
            "GGUF path must be an absolute local drive path (e.g. C:\\...): {raw}"
        ));
    }
    if b[2..].contains(&b':') {
        return Err(format!(
            "refusing NTFS Alternate Data Stream path for GGUF inspection: {raw}"
        ));
    }
    let mut comps = path.components();
    match comps.next() {
        Some(Component::Prefix(pref)) if matches!(pref.kind(), Prefix::Disk(_)) => {}
        _ => {
            return Err(format!(
                "GGUF path must use a standard local disk drive prefix: {raw}"
            ));
        }
    }
    for comp in comps {
        if matches!(comp, Component::ParentDir) {
            return Err(format!(
                "refusing parent-directory traversal ('..') in GGUF path: {raw}"
            ));
        }
    }
    if !has_no_reparse_in_chain(path) {
        return Err(format!(
            "refusing GGUF path containing NTFS reparse point / symlink: {raw}"
        ));
    }
    Ok(())
}

/// Rejects UNC (`\\server\share`), NT device (`\\?\`, `\\.\`, `\??\`), and NTFS ADS paths
/// BEFORE any filesystem access, while permitting relative paths and local symlinks for interactive
/// human CLI usage (e.g., `rustwin vram fit model.gguf` or Hugging Face cache symlinks).
pub fn validate_cli_gguf_path(path: &Path) -> Result<std::path::PathBuf, String> {
    let raw = path.to_string_lossy();
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("GGUF path must not be empty".into());
    }
    let b = trimmed.as_bytes();
    if b.len() >= 2 && (b[0] == b'\\' || b[0] == b'/') && (b[1] == b'\\' || b[1] == b'/') {
        return Err(format!(
            "refusing UNC or NT device path for GGUF inspection: {raw}"
        ));
    }
    if b.len() >= 4
        && (b[0] == b'\\' || b[0] == b'/')
        && b[1] == b'?'
        && b[2] == b'?'
        && (b[3] == b'\\' || b[3] == b'/')
    {
        return Err(format!(
            "refusing NT object namespace path for GGUF inspection: {raw}"
        ));
    }
    let colon_check = if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        &b[2..]
    } else {
        b
    };
    if colon_check.contains(&b':') {
        return Err(format!(
            "refusing NTFS Alternate Data Stream path for GGUF inspection: {raw}"
        ));
    }
    let abs = std::path::absolute(Path::new(trimmed))
        .map_err(|e| format!("failed to resolve GGUF path '{raw}': {e}"))?;
    let abs_raw = abs.to_string_lossy();
    let ab = abs_raw.as_bytes();
    if ab.len() >= 2 && (ab[0] == b'\\' || ab[0] == b'/') && (ab[1] == b'\\' || ab[1] == b'/') {
        return Err(format!(
            "refusing UNC or NT device resolved path for GGUF inspection: {abs_raw}"
        ));
    }
    Ok(abs)
}

/// Parses a GGUF file on disk (header-only, < 1 ms) using strict MCP-grade path validation.
pub fn inspect_gguf_file(path: &Path) -> Result<GgufModelInfo, String> {
    validate_local_gguf_path(path)?;
    inspect_gguf_file_unchecked(path)
}

/// Parses a GGUF file on disk for interactive CLI usage (resolves relative paths and permits
/// local symlinked model caches while still blocking UNC, NT device, and NTFS ADS paths).
pub fn inspect_gguf_file_cli(path: &Path) -> Result<GgufModelInfo, String> {
    let abs = validate_cli_gguf_path(path)?;
    inspect_gguf_file_unchecked(&abs)
}

fn inspect_gguf_file_unchecked(path: &Path) -> Result<GgufModelInfo, String> {
    let (shards, total_bytes) = sum_gguf_shard_bytes(path)?;
    let f = File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut reader = BufReader::with_capacity(64 * 1024, f);
    parse_gguf_header_reader(&mut reader, &path.to_string_lossy(), shards, total_bytes)
}

/// Evaluates whether `model` fits into `vram` at `context_tokens` + `kv_quant`.
pub fn evaluate_gguf_fit(
    model: GgufModelInfo,
    vram: &VramSnapshot,
    context_tokens: u32,
    kv_quant: KvQuant,
) -> GgufFitReport {
    let weights_mib = model.weights_mib();
    let kv_cache_mib = model.kv_cache_mib(context_tokens, kv_quant);
    let recurrent_state_mib = model.recurrent_state_mib();
    let runtime_overhead_mib = model.runtime_overhead_mib();
    let total_required_mib = weights_mib + kv_cache_mib + recurrent_state_mib + runtime_overhead_mib;

    let Some(adapter) = vram.adapter.as_ref() else {
        return GgufFitReport {
            summary: format!(
                "No DXGI GPU detected — requires {:.1} MiB ({:.2} GiB) for {} @ ctx {}",
                total_required_mib,
                total_required_mib / 1024.0,
                model.name,
                context_tokens
            ),
            model,
            context_tokens,
            kv_quant,
            weights_mib,
            kv_cache_mib,
            recurrent_state_mib,
            runtime_overhead_mib,
            total_required_mib,
            gpu_name: "No DXGI GPU".into(),
            gpu_total_mib: 0,
            gpu_used_mib: 0,
            gpu_free_mib: 0,
            reclaimable_desktop_mib: 0.0,
            reclaim_candidates: Vec::new(),
            verdict: FitVerdict::NoGpu,
            recommended_ngl: 0,
        };
    };

    let gpu_total_mib = vram.total_mib();
    let gpu_used_mib = vram.used_mib();
    // Fail closed if BOTH adapter PDH usage and per-process local VRAM telemetry returned 0 (Fable P1).
    if vram.used_mib() == 0 {
        return GgufFitReport {
            summary: format!(
                "Live GPU VRAM usage telemetry unavailable — model needs {:.2} GiB @ ctx {context_tokens} ({})",
                total_required_mib / 1024.0,
                kv_quant.as_str()
            ),
            model,
            context_tokens,
            kv_quant,
            weights_mib,
            kv_cache_mib,
            recurrent_state_mib,
            runtime_overhead_mib,
            total_required_mib,
            gpu_name: adapter.name.clone(),
            gpu_total_mib,
            gpu_used_mib: 0,
            gpu_free_mib: 0,
            reclaimable_desktop_mib: 0.0,
            reclaim_candidates: Vec::new(),
            verdict: FitVerdict::TelemetryUnavailable,
            recommended_ngl: 0,
        };
    }
    let gpu_free_mib = gpu_total_mib.saturating_sub(gpu_used_mib);

    let mut reclaim_candidates: Vec<ReclaimCandidate> = vram
        .processes
        .iter()
        .filter(|p| should_govern_when_background(&p.name) && p.local_bytes >= 32 * 1024 * 1024)
        .map(|p| ReclaimCandidate {
            name: p.name.clone(),
            pid: p.pid,
            vram_mib: p.local_bytes as f64 / (1024.0 * 1024.0),
        })
        .collect();
    reclaim_candidates.sort_by(|a, b| b.vram_mib.total_cmp(&a.vram_mib));
    let reclaimable_raw: f64 = reclaim_candidates.iter().map(|c| c.vram_mib).sum();
    let reclaimable_desktop_mib = if reclaimable_raw > 0.0 { reclaimable_raw } else { 0.0 };
    reclaim_candidates.truncate(5);

    let free_f = gpu_free_mib as f64;
    let free_after_reclaim = free_f + reclaimable_desktop_mib;
    let total_layers = model.n_layers.max(1);

    // Reserve 256 MiB safety margin for DWM/compositor so WDDM never triggers shared-RAM eviction cliff.
    let usable_now = (free_f - 256.0).max(0.0);
    let usable_after = (free_after_reclaim - 256.0).max(0.0);

    let (verdict, recommended_ngl, summary) = if usable_now >= total_required_mib {
        let headroom = usable_now - total_required_mib;
        (
            FitVerdict::FitsNow,
            total_layers.saturating_add(1),
            format!(
                "FITS 100% ON GPU NOW (-ngl 99 -c {context_tokens}): needs {:.1} GiB, free {:.1} GiB (+{:.0} MiB headroom)",
                total_required_mib / 1024.0,
                free_f / 1024.0,
                headroom
            ),
        )
    } else if usable_after >= total_required_mib {
        let deficit = total_required_mib - usable_now;
        let top_hint = reclaim_candidates
            .iter()
            .take(2)
            .map(|c| format!("{} ({:.0} MiB)", c.name, c.vram_mib))
            .collect::<Vec<_>>()
            .join(" + ");
        (
            FitVerdict::FitsAfterReclaim,
            total_layers.saturating_add(1),
            format!(
                "FITS AFTER RECLAIMING {:.0} MiB: free desktop VRAM ({top_hint}) or run `rustwin vram trim` -> then -ngl 99",
                deficit
            ),
        )
    } else {
        // Compute safe partial offload strictly against `usable_now` (never assume desktop hogs are already closed — Fable P1).
        let budget_for_layers = (usable_now - runtime_overhead_mib).max(0.0);
        let per_layer_mib =
            ((weights_mib + kv_cache_mib + recurrent_state_mib) / f64::from(total_layers)).max(1.0);
        let ngl = ((budget_for_layers / per_layer_mib).floor() as u32).min(total_layers);
        let tip = match kv_quant {
            KvQuant::Fp16 => "try --kv q8 or lower --ctx",
            KvQuant::Q8_0 => "try --kv q4 or lower --ctx",
            KvQuant::Q4_0 => "try lower --ctx or free GPU compute VRAM",
        };
        (
            FitVerdict::PartialOffload,
            ngl,
            format!(
                "PARTIAL GPU OFFLOAD (-ngl {ngl}/{total_layers}): needs {:.2} GiB @ ctx {context_tokens} ({}), GPU usable now {:.2} GiB — {tip}",
                total_required_mib / 1024.0,
                kv_quant.as_str(),
                usable_now / 1024.0
            ),
        )
    };

    GgufFitReport {
        model,
        context_tokens,
        kv_quant,
        weights_mib,
        kv_cache_mib,
        recurrent_state_mib,
        runtime_overhead_mib,
        total_required_mib,
        gpu_name: adapter.name.clone(),
        gpu_total_mib,
        gpu_used_mib,
        gpu_free_mib,
        reclaimable_desktop_mib,
        reclaim_candidates,
        verdict,
        recommended_ngl,
        summary,
    }
}

/// End-to-end live GGUF fit check against the current machine's live DXGI VRAM snapshot (strict MCP validation).
pub fn check_gguf_fit_live(
    path: &Path,
    context_tokens: u32,
    kv_quant: KvQuant,
) -> Result<GgufFitReport, String> {
    let model = inspect_gguf_file(path)?;
    let vram = collect_vram_snapshot();
    Ok(evaluate_gguf_fit(model, &vram, context_tokens, kv_quant))
}

/// Interactive CLI live GGUF fit check: resolves relative paths and allows local model-cache symlinks
/// while still blocking UNC/NT-device/ADS paths before any filesystem access.
pub fn check_gguf_fit_live_cli(
    path: &Path,
    context_tokens: u32,
    kv_quant: KvQuant,
) -> Result<GgufFitReport, String> {
    let model = inspect_gguf_file_cli(path)?;
    let vram = collect_vram_snapshot();
    Ok(evaluate_gguf_fit(model, &vram, context_tokens, kv_quant))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::telemetry::{AdapterSummary, ProcVramEntry};
    use crate::ProcCategory;
    use std::io::Cursor;

    fn push_str(buf: &mut Vec<u8>, s: &str) {
        buf.extend_from_slice(&(s.len() as u64).to_le_bytes());
        buf.extend_from_slice(s.as_bytes());
    }

    fn build_test_gguf_v3() -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(b"GGUF");
        buf.extend_from_slice(&3u32.to_le_bytes()); // version 3
        buf.extend_from_slice(&291u64.to_le_bytes()); // tensor_count
        buf.extend_from_slice(&9u64.to_le_bytes()); // kv_count

        // 1. general.architecture = "llama"
        push_str(&mut buf, "general.architecture");
        buf.extend_from_slice(&8u32.to_le_bytes());
        push_str(&mut buf, "llama");

        // 2. general.name = "Llama-3.1-8B-Instruct"
        push_str(&mut buf, "general.name");
        buf.extend_from_slice(&8u32.to_le_bytes());
        push_str(&mut buf, "Llama-3.1-8B-Instruct");

        // 3. general.file_type = 15 (Q4_K_M)
        push_str(&mut buf, "general.file_type");
        buf.extend_from_slice(&4u32.to_le_bytes());
        buf.extend_from_slice(&15u32.to_le_bytes());

        // 4. tokenizer.ggml.tokens = STRING array (tests skipping string arrays cleanly!)
        push_str(&mut buf, "tokenizer.ggml.tokens");
        buf.extend_from_slice(&9u32.to_le_bytes()); // ARRAY
        buf.extend_from_slice(&8u32.to_le_bytes()); // STRING elem
        buf.extend_from_slice(&2u64.to_le_bytes()); // count=2
        push_str(&mut buf, "<bos>");
        push_str(&mut buf, "hello");

        // 5. llama.block_count = 32
        push_str(&mut buf, "llama.block_count");
        buf.extend_from_slice(&4u32.to_le_bytes());
        buf.extend_from_slice(&32u32.to_le_bytes());

        // 6. llama.embedding_length = 4096
        push_str(&mut buf, "llama.embedding_length");
        buf.extend_from_slice(&4u32.to_le_bytes());
        buf.extend_from_slice(&4096u32.to_le_bytes());

        // 7. llama.attention.head_count = 32
        push_str(&mut buf, "llama.attention.head_count");
        buf.extend_from_slice(&4u32.to_le_bytes());
        buf.extend_from_slice(&32u32.to_le_bytes());

        // 8. llama.attention.head_count_kv = 8 (4x GQA)
        push_str(&mut buf, "llama.attention.head_count_kv");
        buf.extend_from_slice(&4u32.to_le_bytes());
        buf.extend_from_slice(&8u32.to_le_bytes());

        // 9. llama.context_length = 131072
        push_str(&mut buf, "llama.context_length");
        buf.extend_from_slice(&4u32.to_le_bytes());
        buf.extend_from_slice(&131072u32.to_le_bytes());

        buf
    }

    fn mock_vram(total_mib: u64, used_mib: u64, desktop_hogs: Vec<(&str, u64)>) -> VramSnapshot {
        let mut processes = Vec::new();
        for (idx, (name, mib)) in desktop_hogs.into_iter().enumerate() {
            processes.push(ProcVramEntry {
                pid: 1000 + idx as u32,
                name: name.into(),
                category: ProcCategory::DesktopHog,
                local_bytes: mib * 1024 * 1024,
                shared_bytes: 0,
            });
        }
        VramSnapshot {
            adapter: Some(AdapterSummary {
                name: "Test GPU 16GB".into(),
                luid_high: 0,
                luid_low: 1,
                dedicated_total_mib: total_mib,
                wddm_budget_mib: total_mib,
                available_for_reservation_mib: total_mib,
                has_warp_adapter: true,
                hardware_adapter_count: 1,
            }),
            adapter_dedicated_bytes: used_mib * 1024 * 1024,
            desktop_local_bytes: 0,
            compositor_local_bytes: 0,
            shell_local_bytes: 0,
            compute_local_bytes: 0,
            other_local_bytes: 0,
            processes,
            active_leases: Vec::new(),
            gpu_owners: Vec::new(),
        }
    }

    #[test]
    fn parses_gguf_v3_gqa_kv_and_computes_all_three_fit_verdicts() {
        let bytes = build_test_gguf_v3();
        let mut cur = Cursor::new(bytes);
        let weight_bytes = 4900u64 * 1024 * 1024; // 4.9 GiB Q4_K_M 8B model
        let info = parse_gguf_header_reader(&mut cur, "llama3-8b.gguf", 1, weight_bytes)
            .expect("GGUF v3 header must parse cleanly");
        assert_eq!(info.architecture, "llama");
        assert_eq!(info.quant_label, "Q4_K_M");
        assert_eq!(info.n_layers, 32);
        assert_eq!(info.n_head, 32);
        assert_eq!(info.n_head_kv, 8);
        assert_eq!(info.head_dim_k, 128);

        // Exact GQA KV cache @ 8192 ctx fp16: 32 * 8192 * 8 * (128+128) * 2 B = 1,073,741,824 B = 1024.0 MiB!
        assert!((info.kv_cache_mib(8192, KvQuant::Fp16) - 1024.0).abs() < 0.01);
        // Q8_0 KV is ~53% of FP16
        assert!((info.kv_cache_mib(8192, KvQuant::Q8_0) - 544.0).abs() < 0.1);

        // Case 1: Plenty of free VRAM -> FITS_NOW
        let r1 = evaluate_gguf_fit(info.clone(), &mock_vram(16384, 4000, vec![]), 8192, KvQuant::Fp16);
        assert_eq!(r1.verdict, FitVerdict::FitsNow);
        assert!(r1.recommended_ngl >= 32);

        // Case 2: Tight free VRAM, but closing Brave (1500 MiB) makes it fit -> FITS_AFTER_RECLAIM
        let r2 = evaluate_gguf_fit(
            info.clone(),
            &mock_vram(16384, 10500, vec![("brave.exe", 1500)]),
            8192,
            KvQuant::Fp16,
        );
        assert_eq!(r2.verdict, FitVerdict::FitsAfterReclaim);
        assert_eq!(r2.reclaim_candidates[0].name, "brave.exe");

        // Case 3: Small 6 GiB GPU -> PARTIAL_OFFLOAD with concrete ngl < 32
        let r3 = evaluate_gguf_fit(info, &mock_vram(6144, 1500, vec![]), 8192, KvQuant::Fp16);
        assert_eq!(r3.verdict, FitVerdict::PartialOffload);
        assert!(r3.recommended_ngl > 0 && r3.recommended_ngl < 32);
    }

    #[test]
    fn rejects_invalid_magic_malformed_caps_truncated_and_handles_negative_scalar() {
        let mut bad = Cursor::new(b"NOT_GGUF_DATA".to_vec());
        assert!(parse_gguf_header_reader(&mut bad, "bad.gguf", 1, 100).is_err());

        // Hostile kv_count > MAX_KV_COUNT must fail closed without allocating
        let mut hostile = Vec::new();
        hostile.extend_from_slice(b"GGUF");
        hostile.extend_from_slice(&3u32.to_le_bytes());
        hostile.extend_from_slice(&0u64.to_le_bytes());
        hostile.extend_from_slice(&999_999u64.to_le_bytes());
        let mut cur = Cursor::new(hostile);
        assert!(parse_gguf_header_reader(&mut cur, "hostile.gguf", 1, 100).is_err());

        // Negative signed i32 on a matched key must NOT desync stream for the next key (Fable P1)
        let mut neg = Vec::new();
        neg.extend_from_slice(b"GGUF");
        neg.extend_from_slice(&3u32.to_le_bytes());
        neg.extend_from_slice(&1u64.to_le_bytes());
        neg.extend_from_slice(&2u64.to_le_bytes());
        push_str(&mut neg, "llama.context_length");
        neg.extend_from_slice(&5u32.to_le_bytes()); // INT32
        neg.extend_from_slice(&(-1i32).to_le_bytes());
        push_str(&mut neg, "llama.block_count");
        neg.extend_from_slice(&4u32.to_le_bytes()); // UINT32
        neg.extend_from_slice(&24u32.to_le_bytes());
        let mut cur_neg = Cursor::new(neg);
        let parsed = parse_gguf_header_reader(&mut cur_neg, "neg.gguf", 1, 1024).unwrap();
        assert_eq!(parsed.n_layers, 24);
        assert_eq!(parsed.train_context_len, 0);

        // Truncated seek past EOF must fail closed
        let mut trunc = Vec::new();
        trunc.extend_from_slice(b"GGUF");
        trunc.extend_from_slice(&3u32.to_le_bytes());
        trunc.extend_from_slice(&1u64.to_le_bytes());
        trunc.extend_from_slice(&1u64.to_le_bytes());
        push_str(&mut trunc, "big.blob");
        trunc.extend_from_slice(&8u32.to_le_bytes()); // STRING
        trunc.extend_from_slice(&65536u64.to_le_bytes()); // claims 64 KiB, 0 bytes follow!
        let mut cur_trunc = Cursor::new(trunc);
        assert!(parse_gguf_header_reader(&mut cur_trunc, "trunc.gguf", 1, 100).is_err());

        // Fail-closed TelemetryUnavailable when adapter dedicated + local process VRAM both read 0
        // (even if shared_bytes processes exist!).
        let bytes = build_test_gguf_v3();
        let mut cur_ok = Cursor::new(bytes);
        let fake_model = parse_gguf_header_reader(&mut cur_ok, "demo.gguf", 1, 4 * 1024 * 1024 * 1024).unwrap();
        let mut empty_vram = mock_vram(16050, 0, vec![]);
        empty_vram.processes.push(ProcVramEntry {
            pid: 1234,
            name: "shared_only.exe".into(),
            category: ProcCategory::DesktopHog,
            local_bytes: 0,
            shared_bytes: 64 * 1024 * 1024,
        });
        let unavail = evaluate_gguf_fit(fake_model, &empty_vram, 8192, KvQuant::Fp16);
        assert_eq!(unavail.verdict, FitVerdict::TelemetryUnavailable);
    }

    #[test]
    fn rejects_unc_device_relative_traversal_and_ads_paths_before_open() {
        let start = std::time::Instant::now();
        for bad in [
            r"\\attacker\share\model.gguf",
            "//attacker/share/model.gguf",
            r"\\?\C:\Models\model.gguf",
            r"\\?\UNC\attacker\share\model.gguf",
            r"\\.\PhysicalDrive0",
            r"\??\C:\Models\model.gguf",
            r"relative\model.gguf",
            "model.gguf",
            r"C:relative.gguf",
            r"C:\Models\..\secret.gguf",
            r"C:\Models\model.gguf:ads",
            "",
        ] {
            let err = inspect_gguf_file(Path::new(bad))
                .expect_err(&format!("expected hostile GGUF path to be rejected: {bad}"));
            assert!(
                !err.starts_with("stat ") && !err.starts_with("open "),
                "path '{bad}' must be rejected BEFORE any filesystem stat/open, got: {err}"
            );
        }
        // Proof that \\attacker\share\model.gguf never triggered an outbound SMB connection attempt.
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "UNC rejection took {:?} — possible filesystem/SMB access!",
            start.elapsed()
        );
        // CLI helper resolves relative paths cleanly while still rejecting UNC/device/ADS!
        assert!(validate_cli_gguf_path(Path::new("model.gguf")).is_ok());
        assert!(validate_cli_gguf_path(Path::new(r"models\llama.gguf")).is_ok());
        for bad_cli in [
            r"\\attacker\share\model.gguf",
            r"\\?\C:\Models\model.gguf",
            r"\\.\PhysicalDrive0",
            r"\??\C:\Models\model.gguf",
            r"model.gguf:ads",
        ] {
            assert!(
                validate_cli_gguf_path(Path::new(bad_cli)).is_err(),
                "CLI validator must still reject {bad_cli}"
            );
        }
    }

    #[test]
    fn parses_dory2_looped_hybrid_kv_array_and_fixed_gdp_state() {
        // Exact NVIDIA Nemotron-Labs Dory2.0 4B geometry from config.json:
        // 52 physical layers: ONLY 6 full_attention (indices 5,12,19,26,33,42 with 8 KV heads),
        // 20 linear_attention (Gated DeltaProduct), 26 MLP, 4 recurrent loops (last-loop KV caching).
        let mut buf = Vec::new();
        buf.extend_from_slice(b"GGUF");
        buf.extend_from_slice(&3u32.to_le_bytes());
        buf.extend_from_slice(&774u64.to_le_bytes());
        buf.extend_from_slice(&14u64.to_le_bytes()); // kv_count

        let push_u32 = |b: &mut Vec<u8>, k: &str, v: u32| {
            push_str(b, k);
            b.extend_from_slice(&4u32.to_le_bytes());
            b.extend_from_slice(&v.to_le_bytes());
        };

        push_str(&mut buf, "general.architecture");
        buf.extend_from_slice(&8u32.to_le_bytes());
        push_str(&mut buf, "dory2");

        push_str(&mut buf, "general.name");
        buf.extend_from_slice(&8u32.to_le_bytes());
        push_str(&mut buf, "NVIDIA-Nemotron-Labs-Dory2.0-4B");

        push_u32(&mut buf, "general.file_type", 15); // Q4_K_M
        push_u32(&mut buf, "dory2.block_count", 52);
        push_u32(&mut buf, "dory2.embedding_length", 3072);
        push_u32(&mut buf, "dory2.attention.head_count", 24);
        push_u32(&mut buf, "dory2.attention.key_length", 128);
        push_u32(&mut buf, "dory2.context_length", 262144);
        push_u32(&mut buf, "dory2.n_recurrent_loops", 4);
        push_u32(&mut buf, "dory2.linear_attention_layers", 20);
        push_u32(&mut buf, "dory2.linear_num_value_heads", 96);
        push_u32(&mut buf, "dory2.linear_value_head_dim", 32);
        push_u32(&mut buf, "dory2.linear_key_head_dim", 64);

        // Per-layer head_count_kv array: 52 entries, ONLY 6 full-attention layers have 8 KV heads!
        push_str(&mut buf, "dory2.attention.head_count_kv");
        buf.extend_from_slice(&9u32.to_le_bytes()); // ARRAY
        buf.extend_from_slice(&4u32.to_le_bytes()); // UINT32
        buf.extend_from_slice(&52u64.to_le_bytes());
        let full_attn = [5usize, 12, 19, 26, 33, 42];
        for idx in 0..52 {
            let v: u32 = if full_attn.contains(&idx) { 8 } else { 0 };
            buf.extend_from_slice(&v.to_le_bytes());
        }

        let mut cur = Cursor::new(buf);
        let weight_bytes = 2750u64 * 1024 * 1024; // ~2.7 GiB Q4_K_M
        let info = parse_gguf_header_reader(&mut cur, "dory2-4b-q4km.gguf", 1, weight_bytes)
            .expect("Dory2.0 looped hybrid GGUF must parse cleanly");

        assert_eq!(info.architecture, "dory2");
        assert_eq!(info.n_layers, 52);
        assert_eq!(info.kv_layer_count, 6);
        assert_eq!(info.total_kv_heads_across_layers, 48); // 6 * 8
        assert_eq!(info.recurrent_loops, 4);

        // Exact 6-layer FP16 KV @ 65536 ctx: 6 * 65536 * 8 * (128+128) * 2 B = 1536.0 MiB
        // (invariant to n_recurrent_loops=4 via last-loop KV cache; 8.67x smaller than naive 52-layer 13312 MiB!)
        let kv_64k = info.kv_cache_mib(65536, KvQuant::Fp16);
        assert!((kv_64k - 1536.0).abs() < 0.01, "got kv_64k={kv_64k}");

        // Fixed GDP recurrent state: 20 * 96 * 64 * 32 * 4 B = 15.0 MiB regardless of ctx!
        assert!((info.recurrent_state_mib() - 15.0).abs() < 0.01);

        let rep = evaluate_gguf_fit(info, &mock_vram(16384, 4500, vec![]), 65536, KvQuant::Fp16);
        assert_eq!(rep.verdict, FitVerdict::FitsNow);
        let js = rep.to_json();
        assert!(js.contains("\"kv_layers\":6"));
        assert!(js.contains("\"recurrent_loops\":4"));
        assert!(js.contains("\"recurrent_state_mib\":15.0"));
    }

    #[test]
    fn hybrid_kv_array_handles_negative_i32_and_rejects_oversized_hostile_array() {
        // Adversarial 1: signed i32 array containing negative entries must clamp negatives to 0 without desync
        let mut buf = Vec::new();
        buf.extend_from_slice(b"GGUF");
        buf.extend_from_slice(&3u32.to_le_bytes());
        buf.extend_from_slice(&1u64.to_le_bytes());
        buf.extend_from_slice(&3u64.to_le_bytes());
        push_str(&mut buf, "general.architecture");
        buf.extend_from_slice(&8u32.to_le_bytes());
        push_str(&mut buf, "dory2");
        push_str(&mut buf, "dory2.attention.head_count_kv");
        buf.extend_from_slice(&9u32.to_le_bytes()); // ARRAY
        buf.extend_from_slice(&5u32.to_le_bytes()); // INT32
        buf.extend_from_slice(&3u64.to_le_bytes());
        buf.extend_from_slice(&(-1i32).to_le_bytes());
        buf.extend_from_slice(&4i32.to_le_bytes());
        buf.extend_from_slice(&0i32.to_le_bytes());
        push_str(&mut buf, "dory2.block_count");
        buf.extend_from_slice(&4u32.to_le_bytes());
        buf.extend_from_slice(&3u32.to_le_bytes());

        let mut cur = Cursor::new(buf);
        let parsed = parse_gguf_header_reader(&mut cur, "neg-arr.gguf", 1, 1024).unwrap();
        assert_eq!(parsed.n_layers, 3);
        assert_eq!(parsed.kv_layer_count, 1);
        assert_eq!(parsed.total_kv_heads_across_layers, 4);

        // Adversarial 2: hostile array count > MAX_ARRAY_LEN must fail closed without OOM
        let mut bad = Vec::new();
        bad.extend_from_slice(b"GGUF");
        bad.extend_from_slice(&3u32.to_le_bytes());
        bad.extend_from_slice(&1u64.to_le_bytes());
        bad.extend_from_slice(&1u64.to_le_bytes());
        push_str(&mut bad, "dory2.attention.head_count_kv");
        bad.extend_from_slice(&9u32.to_le_bytes()); // ARRAY
        bad.extend_from_slice(&4u32.to_le_bytes()); // UINT32
        bad.extend_from_slice(&(MAX_ARRAY_LEN + 1).to_le_bytes());
        let mut cur_bad = Cursor::new(bad);
        assert!(parse_gguf_header_reader(&mut cur_bad, "oom-arr.gguf", 1, 1024).is_err());
    }
}
