# Ishenbe OS — Doctrine 3.1 (Unified `Apache-2.0` Architecture)

> **"Five independent `Apache-2.0`/permissive products forming one zero-VRAM, agent-native Windows 11 computing environment — where gaming, live voice translation, design, ML training, and autonomous AI agents amplify each other under user sovereignty."**

*Ratified by the Cross-Vendor Council (Gemini Big Council, Claude Opus, Claude Fable, Claude Sonnet, OpenAI Codex, and 44 Helium field-intelligence scouts).*

---

## 1. The 3 Supreme Constitutional Laws (Opus + Codex)

1. **Law of Independence & Versioned Contracts:** Every product runs in its own process, builds and ships independently, and communicates ONLY over versioned contracts (`gpu-lease/1`, `cap-lease/1`, `ai-receipt/1`, MCP) via Win32 Named Pipes (`\\.\pipe\rustwin-os`, `\\.\pipe\mei-core`). Zero shared DLLs, zero shared mutable DBs. Protocol `/2` always coexists with `/1`; unknown capabilities fail closed.
2. **Law of Single Resource Authority (RustWin Owns Arbitration):** Only `RustWin` (`rustwind`) allocates and preempts GPU/RAM/CPU leases using real `gpu-lease/1` priority tiers:
   1. **Live Voice Call (`Helio` — `Interactive=80` / `Game=100`, MMCSS audio)** — hard latency budget, 0 bytes speech on disk.
   2. **Interactive Game (`Game=100`)** — frame-time deadline, zero DLL injection / zero overlays.
   3. **Interactive Design / Desktop (`Interactive=80`)** — responsive foreground UI.
   4. **Local Inference & ML Training (`Compute=50`)** — must checkpoint and yield within `<= 2 s`.
   5. **Background Agents (`Mei v2` / `Ishenbe Browser` tabs — `Background=10`)** — run strictly on free headroom; yield automatically on pressure.
   Every preemption is logged in `ai-receipt/1`.
3. **Law of Removability (Anti-Monolith Criterion):** A unified OS is a system where **any** of the 5 products can be killed (`kill -9`) or uninstalled and the remaining 4 still pass their smoke tests. If removing one product breaks another, it is a release blocker.

---

## 2. The 5-Product Ecosystem & Synergy Matrix (`100% Apache-2.0 / Permissive`)

*Strict License Mandate:* Everything written or bundled by us is strictly **`Apache-2.0`** (permissive companions `MIT`/`BSD-2/3`/`Unlicense`/`SIL OFL 1.1` allowed with preserved notices; **ZERO GPL, AGPL, LGPL, unRAR, or proprietary binaries** ever linked or bundled).

| Product | Layer | License | Role & Primary Bus |
|---|---|---|---|
| **`RustWin`** (Clean Core repo) | **Layer 0 (Clean Core)** | `Apache-2.0` (0 external crates, `0.0 MiB` UI VRAM) | `\\.\pipe\rustwin-os`: `gpu-lease/1`, `cap-lease/1` + **native AppContainer Sandbox**, `ai-receipt/1` OS-Level AI Undo, `atlas/1` Verification Atlas, 18-tool `rustwin-mcp`, Anomaly Radar + Hung Window Killer, 1-Click Win11 Doctor, DDC/CI + Layout Lock, File Locksmith. |
| **`RustyFiles`** | **Layer 2 (Opt-In Shell)** | `MIT` (permissive, separate process) | Fast MFT File Explorer, Taskbar/Tray, Snip Editor, Timer, Dropover Shelf. Never injects into `explorer.exe`. |
| **`Mei v2`** (Personal Agent repo) | **Layer 3 (Personal Agent)** | `Apache-2.0` (`0.0 MiB` VRAM `Mei.exe`) | `\\.\pipe\mei-core`: voice, memory, 2D avatar, `desktop.*` UIA hands, background `/queue` + receipts. Voice input is tagged `TaintSource::Voice`. |
| **`Helio`** (`CallTranslator`) | **Layer 3 (Live Voice Bridge)** | `MIT` / permissive (`Apache-2.0` bus) | Full-duplex local RU↔EN WASAPI/AEC3 translation (0 bytes speech on disk, `zeroize()`). Takes top audio/GPU priority during calls. |
| **`Ishenbe Browser`** | **Layer 3 (Agent Browser)** | `MIT` / permissive (`Apache-2.0` bus) | Opt-in browser; freezes background tabs on `gpu-lease/1` `yield_requested`; web tools pass strictly through Layer-0 Taint Broker (`TaintSource::Web`). |

**Flagship Cross-Product Synergy ("End-to-End Intent Execution"):**
> *"Translate this call in the browser, extract decisions, and save them into my project."*
> `Ishenbe Browser` supplies context (`TaintSource::Web`) → `Helio` translates live with protected audio/GPU priority → `Mei v2` synthesizes decisions → `RustyFiles` / `ai-receipt/1` commits with diff preview & 1-click Undo → `RustWin` arbitrates VRAM, AppContainer boundaries, and capability leases throughout.

---

## 3. Security Firewalls & Honest Formal Verification (`Amazon Kani`)

1. **OS-Enforced Capability Leases (`cap-lease/1`):** A lease without an OS boundary is theater. Inside our pure-Rust **`Apache-2.0` AppContainer** (`CapabilityCount = 0`, explicit `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`, Job Object `KILL_ON_JOB_CLOSE`), enforcement is `OsEnforcedAppContainer`. Outside AppContainer, leases are honestly labeled `Advisory`.
2. **CaMeL Taint Red Line:** `TaintSource::{Voice, Web, Document, ExternalMcp}` can NEVER authorize a mutating effect (`ReversibleFs`, `ReversibleRegistry`, `ProcessControl`, `IrreversibleExternal`). `IrreversibleExternal` ALWAYS requires explicit out-of-band human confirmation.
3. **OS-Level AI `Diff / Receipt / Undo` (`ai-receipt/1`):** Every AI file mutation supports read-only diff preview before commit, appends a SHA-256 hash-chained receipt (`ai-undo-journal.jsonl`), snapshots prior bytes inside `ai-undo/snapshots/`, and supports 1-click atomic rollback.
4. **Immutable Control Plane Guard:** Blocks UNC, device/NT paths, relative paths, NTFS ADS (`::$DATA`), trailing `.`/` `, 8.3 short names (via nearest-existing-ancestor canonicalization), `AppData\Local\RustWin`, `ProgramData\RustWin`, `Program Files\RustWin`, `System32`, `\Run`, `.git\hooks`.
5. **Honest Amazon Kani Scope (`.github/workflows/formal-verify.yml`):**
   - **Proves** (within bounded CBMC unwind on sequential pure Rust): 0 panics/overflows/OOB in DDC/CI brightness scaling (`display.rs`), Taint-Barrier & Read-Only & Control-Plane Guard invariants (`rustwin-mcp/src/security.rs`), `cap-lease/1` TTL/revocation/voice-taint/irreversible-gate state machine (`lease.rs`), and `atlas/1` cross-vendor separation / concrete mechanical oracle / SHA-256 hex digest validator (`atlas.rs`).
   - **Does NOT prove:** Win32 kernel/FFI behavior, multithreaded races, or host OS compromise. Always state exact proved properties — never claim "proven 100% secure".

---

## 4. Native Rust App Replacements & Creative / ML / Dev Layers

- **Layer 0 (`0.0 MiB` VRAM, 0 external crates):** `rustwin-hub` (TaskMgr + VRAM, WASAPI Mixer, Doctor v2, Net/Disk/Crashes/Drift), `rustwin-pad` (RichEdit), `rustwin-palette`, `rustwin-bar`, `rustwind`, `rustwin-mcp`.
- **Layer 1 Out-of-Process Permissive Packs (zero GPL/AGPL/LGPL):**
  - **Photo Viewer:** Native Win32 WIC (`Apache-2.0`, `0.0 MiB` VRAM; `<15 ms` `[gate]`).
  - **PDF View/Edit:** `PDFium` (`Apache-2.0`/BSD-3) + `QPDF` (`Apache-2.0`) in isolated worker.
  - **Archives:** Native `bsdtar`/`libarchive` (`BSD-2`, no GPL/unRAR modules).
  - **Terminal Helper Drawer:** Native GDI ConPTY slide-out (`Ctrl+/`, Explain + `-WhatIf` preview).
- **Local Inference & ML Training (16 GB RTX 5060 Ti):**
  - Inference: 0-crate `gguf` header VRAM fit check + `gpu-lease/1` + `llama.cpp` (`MIT`).
  - Linux ML Training: `WSL2 Ubuntu 24.04` on a spacious fast volume (`sparseVhd=true`, `autoMemoryReclaim=gradual`) + native `dockerd` (`systemd`, zero Docker Desktop) + `ext4` datasets + `drop_caches` between jobs.
  - Python & Dev: `uv` / `uvx` / PEP 723 (`Apache-2.0/MIT`, cache on fast data volume) + `zig cc` (`MIT`) + ReFS Dev Drive + `LongPathsEnabled=1` + Safe `PATH`.

---

## 5. Doctrine Ishen 3.0 — Frontier Mastery, Cross-Vendor Arbitration & Formal Verification (`atlas/1`)

1. **Frontier Leadership (Strict `Ship-Lock` / Arbitrary Freezes Removed):** Aim for world-class #1 quality in every direction without artificial 85% freezes or arbitrary 2-iteration polish caps. Replace stagnant tweaking with anti-stagnation: if 2 iterations fail to improve the measured metric or artifact, switch mechanism and hunt counterexamples.
2. **Native Verification Atlas (`atlas/1`, `rustwin atlas` + `rustwin-mcp`):**
   - **No model family verifies itself:** `Anthropic` != `OpenAI` != `Google` != `LocalOpenAI` (`SAME_VENDOR_FORBIDDEN`, enforced by zero-crate RustWin core and symbolically proved in Kani Proof Suite 4).
   - **Neutral mechanical referee above LLM prose:** allowlisted `.verify-oracle.toml` / native `Lean 4` (with nested-comment anti-`sorry`/anti-`axiom` scanner), `Z3`/`SymPy`/`Hypothesis`, `cargo test`/`check`, and Amazon Kani proofs.
   - **Tamper-evident Dead-End Ledger:** SHA-256 hash-chained `.atlas/entries.jsonl` + atomic `docs/VERIFICATION_ATLAS.md` preserving every `REFUTED` and `DEAD_END` hypothesis.
3. **Every Milestone Ships Independently:** Done = external user can install, run, and verify 0-diff uninstall cleanly.
4. **Hard Automated CI Gates:**
   - **G1:** `0` `source =` in `Cargo.lock`, `1` `fn OpenProcess(` (`gpu_prio.rs:148`), `Apache-2.0` license consistency across code/docs/manifests.
   - **G2:** `/Brepro` deterministic builds + `SHA256SUMS.txt` (+ SignPath / Authenticode signing when ready).
   - **G6:** `0` ecosystem strings in Clean Core release EXEs (ASCII + UTF-16LE).
   - **Kani CI:** All 12 formal proofs green on `ubuntu-latest` (DDC/CI, `cap-lease/1`, MCP Firewalls, `atlas/1`).
   - **0-Diff E2E:** `Install -> Verify -> Uninstall` leaving 0 orphan files, keys, tasks, or processes.
   - **Multi-Repo Release BOM:** Separate manifest pinning exact git tags + SHA-256 of all 5 products; a red satellite is excluded without blocking Core.
