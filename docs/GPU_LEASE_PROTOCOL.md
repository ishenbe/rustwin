# `gpu-lease/1` — Open Local GPU VRAM Arbitration Protocol

> **One GPU. Game and run local AI without the fight.**
> Transport: local-only Win32 Named Pipe `\\.\pipe\rustwin-os` (explicit SDDL DACL: current user SID, Administrators, SYSTEM; zero TCP listeners).

---

## 1. Why `gpu-lease/1` Exists

On Windows 11 single-GPU workstations (8–24 GB VRAM), launching a 3D game while Ollama, ComfyUI, LM Studio, or `llama-server` holds dedicated VRAM causes WDDM VidMm to silently evict pages into PCIe shared system memory (`Non Local Usage`), triggering severe FPS drops and multi-second stutters.

`gpu-lease/1` provides a **zero-driver, zero-injection, cooperative** arbitration bus so games, AI runtimes, and launchers coordinate dedicated VRAM cleanly before eviction happens.

---

## 2. Priority Tiers & Lifecycle Rules

| Priority | Numeric | Typical Holder | Behavior |
|---|---:|---|---|
| `background` | `10` | Indexing, embeddings, batch jobs | Yields to all higher tiers |
| `compute` | `50` | Ollama, llama.cpp, ComfyUI, PyTorch | Yields to `interactive` / `game` |
| `interactive` | `80` | 3D viewport, Unreal Editor, Blender | Preempts `compute` & `background` |
| `game` | `100` | Foreground 3D games | Preempts all lower tiers |

### Invariants
1. **Bounded TTL (`5..=3600s`):** Every lease expires automatically if a client crashes.
2. **Kernel-Verified Owner & Dead-PID Cleanup (`(caller.pid, ctime)`):** Process-bound leases bind strictly to `GetNamedPipeClientProcessId` (ignoring untrusted PID fields), enforce owner checks on `renew`/`release` (max 8 active leases per owner), and automatically reclaim exited PIDs whenever anti-cheat is inactive. Short-lived CLI calls may pass `"manual":true` for a TTL-only manual lease (shared cap of 8 global manual leases).
3. **20-Second Anti-Flap Hysteresis:** After a `game` or `interactive` holder releases (or exits foreground), `clear_to_resume` remains `false` for 20 seconds and new `compute`/`background` acquires return `granted: false, yield_requested: true` during cooldown so Alt-Tabbing never thrashes model reload/unload cycles.
4. **Opt-In Auto-Yield & Coalesced Execution:** Automatic Ollama/ComfyUI eviction on foreground game launch is strictly **OFF by default** (`gpu_lease_auto_yield = false` in `rustwin-os.toml`). All yield paths share a single coalescing guard and enforce hard wall-clock deadlines (2s per loopback HTTP request, 5s total).
5. **Loopback-Only Adapters:** All local runtime HTTP adapters connect strictly to hardcoded `127.0.0.1` (`Ollama :11434`, `ComfyUI :8188`, `LM Studio :1234`, `llama-server :8080`).

---

## 3. Wire Protocol (Line-Delimited JSON over `\\.\pipe\rustwin-os`)

### `gpu.lease.status`
```json
// Request
{"cmd":"gpu.lease.status"}

// Response
{
  "ok": true,
  "protocol": "gpu-lease/1",
  "gpu_name": "NVIDIA GeForce RTX ...",
  "used_vram_mib": 4120,
  "free_vram_mib": 11930,
  "total_vram_mib": 16050,
  "non_local_mib": 0,
  "foreground_game": null,
  "yield_active": false,
  "clear_to_resume": true,
  "yield_events_total": 0,
  "active_count": 1,
  "leases": [
    {
      "lease_id": 1,
      "holder": "llama-server",
      "pid": 14820,
      "priority": "compute",
      "priority_num": 50,
      "requested_mib": 6144,
      "ttl_secs": 60,
      "acquired_at": 1797600000,
      "expires_at": 1797600060,
      "yield_requested": false,
      "yield_reason": ""
    }
  ]
}
```

### `gpu.lease.acquire`
```json
// Request (process-bound to verified pipe caller PID; add "manual":true for one-shot CLI TTL-only lease)
{"cmd":"gpu.lease.acquire","holder":"dota2.exe","priority":"game","requested_mib":8192,"ttl_secs":120,"yield_ai":true}

// Response
{"ok":true,"protocol":"gpu-lease/1","lease_id":2,"granted":true,"yield_requested":false,"yield_reason":"","preempted_count":1,"expires_at":1797600120}
```

### `gpu.lease.renew`
Long-running AI servers/scripts poll `renew` every `ttl / 3` seconds and cooperatively unload VRAM the instant `"yield_requested": true` appears:
```json
// Request
{"cmd":"gpu.lease.renew","lease_id":1,"ttl_secs":60}

// Response
{"ok":true,"found":true,"yield_requested":true,"yield_reason":"preempted_by:dota2.exe(game)","expires_at":1797600150}
```

### `gpu.lease.release`
```json
{"cmd":"gpu.lease.release","lease_id":2}
```

### `gpu.lease.yield`
Cooperatively flushes VRAM across running loopback AI runtimes (`Ollama /api/generate keep_alive:0`, `ComfyUI /free`):
```json
{"cmd":"gpu.lease.yield","dry_run":false}
```

---

## 4. CLI & Win32 Job Object Runner Examples

```powershell
# 1. Check live GPU VRAM & whether a GGUF model fits RIGHT NOW (header-only, 0 crates):
rustwin vram fit C:\Models\Qwen2.5-14B-Instruct-Q4_K_M.gguf --ctx 8192 --kv fp16

# 2. Discover local loopback AI runtimes (Ollama :11434, ComfyUI :8188, LM Studio :1234, llama-server :8080):
rustwin lease runtimes

# 3. Cooperatively unload cached Ollama / ComfyUI models from VRAM before gaming (dry-run first):
rustwin lease yield --dry-run
rustwin lease yield

# 4. Run a game or training job inside a Win32 Job Object (KILL_ON_JOB_CLOSE) with live gpu-lease/1 heartbeat:
rustwin run --lease --priority game --yield-ai -- "C:\Games\MyGame.exe"
rustwin run --lease --priority compute --vram-mb 8192 -- llama-server.exe -m model.gguf -ngl 99
```
