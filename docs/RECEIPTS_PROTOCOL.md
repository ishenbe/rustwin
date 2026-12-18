# RustWin Paired ABAB Receipts Protocol (`v1.0` — Pre-Registered Before Runs)

> **Scientific Honesty Rule:** Thresholds in this document are fixed **before** running benchmarks. A failed threshold is recorded verbatim as **FAIL** and never shifted after the fact. Any claim in `README.md` MUST trace directly to an attached receipt generated under this protocol.

---

## 1. Measurement Design (Paired Interleaved ABAB)

All head-to-head comparisons run **interleaved ABAB** (`>= 4` pairs = `>= 8` runs, after `>= 1` warm-up per arm) in the same power plan, display mode, and thermal envelope:

- **Arm A (Baseline):** Stock Windows 11 with **Windows Game Mode ON**, `rustwind` stopped (`rustwin mode stock`), zero RustWin hooks or priority overrides.
- **Arm B (Candidate):** RustWin `rustwind` active in `workstation` (or `gaming`) mode with default opt-in settings (`high_res_timer = false`, `clipboard_history = false`, `auto_minimize_occluded = false`, `auto_standby_purge = false`).

### Run Validity Guards (Automatic Invalidation)
A receipt is marked **`INVALID`** and MUST NOT be published if ANY of the following occurred during the measurement window:
1. Windows System Event Log recorded any **`stornvme` Event ID 129** (NVMe bus reset), **Kernel-Power Event ID 41**, **GPU TDR (Event ID 4101)**, or **BugCheck**.
2. Thermal throttling (> 88°C GPU or CPU power limit change) or AC/Battery power state transition occurred mid-run.
3. Foreground game or background compute process crashed or changed model/settings between Arm A and Arm B.

---

## 2. Pre-Registered Acceptance Thresholds (Go / No-Go Gate G3)

| Benchmark | Metric | Baseline | Pass Threshold (No Regression) | Claim Threshold ("Improves") |
|---|---|---|---|---|
| **Game + Background Local LLM** (e.g., 3D game foreground + `llama-server` / Ollama background, `n >= 4` pairs) | Game 1%-low FPS (PresentMon CSV `msBetweenPresents` p99) | Stock Win11 + Game Mode ON | Median change `>= -2.0%` | Median gain `>= +5.0%` AND non-overlapping IQR/spread |
| **Game + Background Local LLM** | Compute generation speed (`tokens/s`) | Stock Win11 + Game Mode ON | Median change `>= -2.0%` when compute is foreground | Zero VRAM eviction cliff (`Non Local Usage` flat during game yield) |
| **Daemon Idle Footprint** (`rustwind.exe` over 10 min) | CPU% & Private Working Set | N/A | Avg CPU `<= 0.1%`, Private RAM `<= 8.0 MiB`, `0` DXGI polls on DC battery | Reported verbatim |
| **Native UI Footprint** (`rustwin-hub.exe`) | Dedicated GPU VRAM & Private RAM | N/A | Dedicated VRAM **`0.0 MiB`**, Private RAM `<= 12.0 MiB` | Reported verbatim |
| **Cold Start Latency** (`n >= 20` runs per binary) | Median & IQR (ms) | N/A | `rustwin-palette <= 20 ms`, `rustwin-pad <= 50 ms`, IPC ping `<= 2.0 ms` | Reported verbatim |
| **Anti-Cheat Handle Ledger** | `rustwin doctor --audit` | N/A | **`0`** handles opened to games or anti-cheat processes (`vgc` / `EAC` / `BattlEye` / `FACEIT` / `EA-AC` / `ACE`) | Required for GA |

If **Game 1%-low FPS** meets No-Regression (`>= -2.0%`) but does NOT reach `+5.0%`, RustWin **still ships**, and the headline claim strictly states **VRAM visibility, zero-VRAM control plane, cooperative AI/game coexistence, and 0-diff reversibility** (never claiming "+FPS" without proof).

---

## 3. Hardware Matrix (Required Before `v1.0.0` GA)

Minimum **3 distinct physical machines**:
1. **Desktop NVIDIA GPU** (e.g. RTX 40/50 series, Windows 11 24H2, HAGS ON).
2. **Laptop Hybrid / Optimus GPU** (tested on both AC and DC battery for `D3cold` sleep).
3. **AMD or Intel GPU** (verifies DXGI / WDDM path without NVML).

---

## 4. Generating a Verifiable Receipt

```powershell
# 1. Built-in paired ABAB + idle + IPC + Handle Ledger + event-log validity receipt:
rustwin prove --out receipt.md --json receipt.json

# 2. With >= 4 paired PresentMon CSV arms (A = stock, B = RustWin) isolated to a single game exe:
rustwin prove --process game.exe `
  --presentmon-a a1.csv --presentmon-b b1.csv `
  --presentmon-a a2.csv --presentmon-b b2.csv `
  --presentmon-a a3.csv --presentmon-b b3.csv `
  --presentmon-a a4.csv --presentmon-b b4.csv `
  --out game-receipt.md --json game-receipt.json
```

Raw CSV, JSON, and Markdown receipt files are stored together in `receipts/` (never hand-edited).
