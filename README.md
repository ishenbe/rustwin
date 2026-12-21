<div align="center">

# ⚡ RustWin OS (`v2.0.0`)

### **One GPU. Games, Local AI, and Autonomous Agents on Windows 10 & 11 — Without the Fight.**

**Zero-VRAM (`0.0 MiB`) · Zero External Crates (`0`) · Pure Win32/Rust · `Apache-2.0` · 15-Tool Local MCP Server · Native AppContainer Sandbox · OS-Level AI `Undo` · 8 Amazon Kani Proofs**

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-orange.svg)](LICENSE)
[![External Crates: 0](https://img.shields.io/badge/External%20Crates-0-brightgreen.svg)](Cargo.lock)
[![UI VRAM: 0.0 MiB](https://img.shields.io/badge/UI%20VRAM-0.0%20MiB-blue.svg)](#the-8-zero-vram-native-binaries)
[![CI & 0-Diff Gate](https://github.com/ishenbe/rustwin/actions/workflows/ci.yml/badge.svg)](https://github.com/ishenbe/rustwin/actions/workflows/ci.yml)
[![Amazon Kani Proofs](https://github.com/ishenbe/rustwin/actions/workflows/formal-verify.yml/badge.svg)](https://github.com/ishenbe/rustwin/actions/workflows/formal-verify.yml)

<br/>

<img src="assets/screenshots/hub-settings.png" alt="RustWin OS 0-VRAM Native Control Panel" width="49%" />
<img src="assets/screenshots/snip-editor.png" alt="RustWin OS ShareX-Grade Native Rust Snip Editor" width="49%" />

</div>

---

## Why RustWin Exists

Modern Windows 11 workstations run **games, 3D engines, local LLMs, and 3–5 autonomous AI agents on a single GPU** — while stock Windows burns hundreds of megabytes of VRAM on WebView2/XAML UIs, hides who locked a file, silently overwrites GPU drivers, and gives AI agents either *zero* safe OS tools or *dangerous* unconstrained shell access.

**RustWin OS is not a fragile tweak script and not another Electron/PowerToys clone.**  
It is a **zero-dependency, pure-Win32 Rust control plane** (`0` external crates in `Cargo.lock`, `0.0 MiB` UI VRAM, `0` kernel drivers, `0` DLL injection, `0` telemetry) designed from the ground up for **two users at once**:

- **For Humans:** Instant `<15 ms` native Win32 control panel, per-process VRAM Task Manager, WASAPI audio mixer, ShareX-grade Snip & OCR editor, DDC/CI monitor brightness + window layout lock, File Locksmith (`lsof`), Hung Window Killer, and a **1-Click Windows 11 Self-Healing Doctor**.
- **For AI Agents (Claude, Codex, Cursor, Antigravity, local agents):** A **15-tool zero-crate MCP server (`rustwin-mcp.exe`)**, **OS-enforced Win32 AppContainer sandboxing**, **HMAC-authenticated Capability Leases (`cap-lease/1`)**, **cross-runtime GPU arbitration (`gpu-lease/1`)**, and **`git diff` + `git log` + 1-click `Undo` for AI actions on Windows (`ai-receipt/1`)**.

---

## How RustWin Compares

| Capability | Stock Windows 11 | PowerToys / Debloaters | **RustWin OS `v2.0.0`** |
|---|---|---|---|
| **UI GPU VRAM footprint** | 150–400+ MiB (WebView2/WinUI) | 100–500+ MiB (.NET / XAML) | **`0.0 MiB` (Pure Win32 GDI)** |
| **External dependencies** | Proprietary stack | Hundreds of NuGet/NPM packages | **`0` external crates (`Cargo.lock`)** |
| **Game vs Local LLM GPU arbitration** | None (WDDM spillover / TDR) | None | **Open `gpu-lease/1` + 0-crate GGUF fit check** |
| **Native MCP Server for AI Agents** | None / cloud-tied | None | **15 typed tools (`rustwin-mcp.exe`) + `mcp-setup`** |
| **OS-Enforced AI Sandbox & Undo** | None | None | **Win32 AppContainer (`0` caps) + SHA-256 `ai-receipt/1` Undo** |
| **Formal Mathematical Verification** | None | None | **8 Amazon Kani CBMC proofs in CI** |
| **Anti-Cheat & Defender Safety** | Stock | Debloaters break Defender/WU; hooks flag AC | **0 DLL injection, 0 kernel drivers, 1 audited `OpenProcess`** |
| **Clean Uninstall** | — | Often irreversible | **Automated CI-tested `0-diff` Rollback** |

---

## What's Inside `v2.0.0`

### 1. 🤖 Agent-Native OS Control Plane (`rustwin-mcp.exe`)
- **15 Typed JSON-RPC 2.0 MCP Tools** with progressive discovery (`rustwin_search_tools`), uniform `dry_run: true` default, bounded stdin framing, and FIPS 180-4 SHA-256 manifest pinning (`--print-manifest`).
- **Native Win32 AppContainer Sandbox (`rustwin sandbox run` / `rustwin_sandbox_run`):** Zero-capability OS-enforced isolation (`CapabilityCount = 0`, explicit `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`, Job Object `KILL_ON_JOB_CLOSE`) — works on **every Windows 11 edition (including Home)** with zero GPL dependencies. Also generates zero-escape `wsb.exe` Honeypot configs for Pro/Enterprise.
- **OS-Level AI `Diff / Receipt / Undo` (`rustwin undo` / `rustwin_ai_undo`, `ai-receipt/1`):** Preview exact file diffs before commit, log every change in a SHA-256 hash-chained append-only JSONL journal, and roll back any AI edit byte-for-byte in 1 click.
- **Broker Capability Leases (`cap-lease/1`):** HMAC-SHA256 short-lived leases with TTL, revocation, honest `OsEnforcedAppContainer` vs `Advisory` labeling, CaMeL Red Line (`TaintSource::{Voice, Web, Document, ExternalMcp}` can never invoke mutating tools), and explicit human confirmation for `IrreversibleExternal` actions.
- **1-Command AI Client Wiring (`rustwin mcp-setup --apply`):** Auto-detects installed Claude Desktop, Claude Code, OpenAI Codex, Cursor, Antigravity, and Mei v2 configs, backs them up, and cleanly removes only `"rustwin"` on `--uninstall`.

### 2. 🩺 1-Click Windows 11 Self-Healing Doctor & Hardware Superpowers
- **6 Reversible Self-Healing Cards (`Hub → System → Doctor v2` / `rustwin fix`):**
  1. **MS Store & WinGet** eternal "Starting download..." repair (snapshots 6 core services, renames corrupt caches to `.bak`, resets Store/WinGet).
  2. **Windows Update** safe triage & cache reset (never kills active `TiWorker.exe` or deletes `pending.xml`).
  3. **Audio, Bluetooth & Print Spooler** post-wake recovery (never disables `BTAGService` or deletes `spool\PRINTERS` itself).
  4. **Network, DNS & SMB** doctor + adapter/NRPT audit.
  5. **WSL2 / `Vmmem`** atomic `.wslconfig` memory guardrails.
  6. **Gaming Focus** (disables Game DVR while preserving Game Bar for AMD X3D, MPO/VRR audit, DirectX Shader Cache cleanup).
- **Hardware Circuit-Breakers & Real-Time Anomaly Radar (`rustwin radar` / `rustwin breakers`):** `0 OpenProcess` (`NtQuerySystemInformation(5)`), EWMA RAM/Handle/CPU spike detection isolated by `(pid, create_time)`, `<500 ms` Hung Window Detector (`IsHungAppWindow`/`SendMessageTimeoutW`) with `HWND_BROADCAST` & critical-system guards, and `cfgmgr32.dll` Problem Devices badge.
- **Daily Win7 / macOS Superpowers:**
  - **Monitor Layout Lock + DDC/CI (`rustwin display`):** Hardware brightness/input switching (`Dxva2`) + EDID window layout snapshot/restore after DisplayPort sleep.
  - **Native File Locksmith (`rustwin locksmith`):** `rstrtmgr.dll` (`0 OpenProcess`) shows who locked a file + fast `FILE_DISPOSITION_POSIX_SEMANTICS` delete.
  - **Win7 Sovereignty & Safe Live `PATH` Editor (`rustwin sovereignty` / `rustwin path-audit`):** Protects against silent WU driver overwrites & OneDrive KFM, enforces Windows' 4095-char `PATH` guard while preserving `REG_EXPAND_SZ`, plus 1-click classic `.cpl` launchers.

### 3. 🎮 GPU Arbitration, 8-Tab Hub & ShareX-Grade Snip Editor
- **Open `gpu-lease/1` Cross-Runtime VRAM Broker (`\\.\pipe\rustwin-os`):** Arbitrates one GPU across 3D games, live voice calls, and local AI servers (Ollama `:11434`, ComfyUI `:8188`, LM Studio `:1234`, `llama-server :8080`) + **0-crate GGUF v2/v3 live VRAM Fit Checker** (`rustwin vram fit <model.gguf>`).
- **8-Tab Zero-VRAM Native Hub (`rustwin-hub.exe`):** Per-process VRAM Task Manager, Installed Apps + 27-app Curated FOSS Dream Suite, Notifications & DND, WASAPI Audio/Mic Mixer, Control Panel (NVML GPU, 15s auto-revert Hz, DDC/CI, Night Light, Workspace Profiles + TOML), Startup Manager, System Control Center (Drift Guard, Security Hygiene, Services, Tasks, Per-Process Net/Firewall, DriverStore Prune, Crashes, Doctor v2), and About.
- **ShareX-Grade Native Rust Snip Editor (`Ctrl+Shift+S`):** 0-VRAM capture, hover window snap, 9×9 pixel loupe + `#RRGGBB`, full annotation toolbar, Pin to Screen, `<70 ms` WinRT OCR, Color Picker, and DPAPI-encrypted Clipboard History.

---

## Quick Start (Windows 10 22H2+ & Windows 11 x64)

```powershell
# Option 1: 1-File Standalone Installer (no ZIP, no Admin required, 0-diff uninstall)
# Download RustWin-Setup-v2.0.0-win64.exe from GitHub Releases and double-click.

# Option 2: Build from source in ~25 seconds (0 external crates!)
cargo build --release --workspace --locked
.\target\release\rustwin-setup.exe

# Wire all 15 RustWin MCP tools into Claude Code / Codex / Cursor / Antigravity in 1 command:
rustwin mcp-setup --apply
```

### Windows 10 x64 Compatibility
- **Core Compatibility (~95%):** All 8 pure-Win32 binaries (`rustwin-hub`, `rustwind`, `rustwin-mcp`, `rustwin-palette`, `rustwin-bar`, `rustwin-pad`, `rustwin`, `rustwin-setup`) use standard Win10-compatible Win32 APIs (`DXGI`, `PDH`, `WASAPI`, `Dxva2` DDC/CI, `rstrtmgr.dll`, `cfgmgr32.dll`, `userenv.dll` AppContainer, `Job Objects`, `Named Pipes`).
- **Graceful Degradation:** Win11-only cosmetics (`DWMWA_BORDER_COLOR` Build 22000+) and full Win11 `EcoQoS` degrade cleanly on Windows 10 without crashes.
- **Honest Note:** Automated CI runs on `windows-latest` (Windows Server / Win11); Windows 10 22H2+ is best-effort community-tested.

> **Code Signing Note:** Community builds are currently unsigned while open-source Authenticode signing is being provisioned ([CODE_SIGNING_POLICY.md](CODE_SIGNING_POLICY.md)). Verify every binary against `SHA256SUMS.txt` (`rustwin update --verify <file> <sha256>`) or compile directly from source with **0 external crates**.

---

## The 8 Zero-VRAM Native Binaries (`Apache-2.0`)

| Binary | UI VRAM | Role |
|---|---:|---|
| `rustwin-hub.exe` | **0.0 MiB** | 8-Tab Native Win32 Workstation Hub (TaskMgr+VRAM, Apps/Dream Suite, Notifs, WASAPI Mixer, Control Panel, Startup, System + Doctor v2, About) |
| `rustwind.exe` | **0.0 MiB** | Background VRAM & P/E-Core Governor, `gpu-lease/1` Named-Pipe Broker, Anti-Cheat Safe Engine (single audited `OpenProcess`), Tray & Safe Hotkeys |
| `rustwin-mcp.exe` | **0.0 MiB** | 15-Tool Zero-Crate MCP Server (`stdio` JSON-RPC 2.0, Taint-Barrier, Immutable Control Plane Guard, AppContainer, AI Undo, Doctor, Radar, `--print-manifest`) |
| `rustwin-palette.exe` | **0.0 MiB** | ShareX-Grade Snip & Annotate Editor (`--snip`), Command Palette, DWM Window Switcher, DPAPI Clipboard, WinRT OCR, GGUF Fit |
| `rustwin-bar.exe` | **0.0 MiB** | Floating OSD & Quick Settings Flyout (`\\.\LCD` + DDC/CI + Night Light + Audio Switcher + Mic Mute, 6 WCAG themes) |
| `rustwin-pad.exe` | **0.0 MiB** | Instant Win32 Plain-Text Notepad Replacement (RichEdit, O(1) cursor telemetry, UTF-8/UTF-16 & LF/CRLF toggle) |
| `rustwin.exe` | **0.0 MiB** | Unified Native CLI (`doctor`, `fix`, `display`, `locksmith`, `sandbox`, `undo`, `radar`, `mcp-setup`, `lease`, `vram fit`, `profile`, `drift`, `sovereignty`, `path-audit`, `breakers`, `prove`) |
| `rustwin-setup.exe` | **0.0 MiB** | 1-File Self-Extracting LZMS + SHA-256 Installer & Guaranteed `0-diff` Uninstaller (bundles `rustwin-mcp.exe` and cleans MCP registrations on uninstall) |

---

## Formal Verification & Engineering Honesty (`Verified` vs. `Not Verified`)

- **Amazon Kani Formal Verification (`.github/workflows/formal-verify.yml`):** 8 bounded symbolic CBMC proofs run in CI on `ubuntu-latest`:
  - `crates/rustwin-mcp/kani_verify.rs` (3 proofs): Taint-Barrier fail-closed allowlist, Read-Only mode mutation denial, and Immutable Control Plane Guard blocking UNC/device/relative/NTFS-ADS paths with 0 panics.
  - `crates/rustwin-vram/src/lease.rs` (4 proofs): `cap-lease/1` expired lease denial, revoked lease denial, untrusted taint (`Voice`/`Web`/`Document`/`ExternalMcp`) mutating denial, and `IrreversibleExternal` human-confirmation gate.
  - `crates/rustwin-vram/src/display.rs` (1 proof): DDC/CI brightness scaling (`0..=u32::MAX`) overflow-freedom and `[0..=100]` / `[0..=max]` bounds.
  - **Honest Scope:** Kani proves sequential pure-Rust policy logic and arithmetic invariants within bounded CBMC unwind — it does **not** prove Win32 kernel/FFI behavior, multithreaded races, or host OS compromise.
- **Verified Automatically:** `cargo clippy --workspace --all-targets --locked -- -D warnings` (`0` warnings), `431` Core / `449` all-features tests, Gate G1 (`0` external crates, `1` audited `OpenProcess` in `gpu_prio.rs`), Gate G2 (`/Brepro` bit-for-bit reproducibility), Gate G6 (`0` leaked ecosystem strings/paths), live Win32 AppContainer execution, live `rustwin-mcp` stdio JSON-RPC against `\\.\pipe\rustwin-os`, and automated CI 0-diff install/uninstall E2E.
- **Not Verified in CI:** Hardware-specific monitor DDC/CI firmware quirks and live `wsb.exe` Windows Sandbox launch (Pro/Enterprise only; unavailable on Windows Home).

---

## Architecture & Docs
- [docs/DOCTRINE_V3_AGENT_OS.md](docs/DOCTRINE_V3_AGENT_OS.md) — Unified `Apache-2.0` Doctrine 3.1 (`RustWin` + `RustyFiles` + `Mei v2` + `Helio` + `Ishenbe Browser`)
- [docs/GPU_LEASE_PROTOCOL.md](docs/GPU_LEASE_PROTOCOL.md) — Open `gpu-lease/1` cross-runtime VRAM arbitration protocol
- [docs/RECEIPTS_PROTOCOL.md](docs/RECEIPTS_PROTOCOL.md) — Pre-registered paired ABAB benchmark protocol (`rustwin prove`)
- [SECURITY.md](SECURITY.md) · [CODE_SIGNING_POLICY.md](CODE_SIGNING_POLICY.md) · [CHANGELOG.md](CHANGELOG.md) · [llms.txt](llms.txt) · [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md)
