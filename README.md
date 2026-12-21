<div align="center">

# ⚡ RustWin OS (`v2.2.0`)

### **1-Click Windows 10 & 11 Control Plane — Keep Familiar Windows or Unlock Full RustWin OS, with 0.0 MiB UI VRAM & Native AI Agent Safety.**

**`0.0 MiB` UI VRAM · `0` External Crates · Static CRT (`0` `VCRUNTIME140.dll`) · `Apache-2.0` · 18-Tool Local MCP Server · 14 Amazon Kani Proofs · Native `atlas/1` Verification · Unified Modules & Plugins Hub · 91 Optional WinGet Packages**

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-orange.svg)](LICENSE)
[![External Crates: 0](https://img.shields.io/badge/External%20Crates-0-brightgreen.svg)](Cargo.lock)
[![UI VRAM: 0.0 MiB](https://img.shields.io/badge/UI%20VRAM-0.0%20MiB-blue.svg)](#the-8-zero-vram-native-binaries)
[![CI & 0-Diff Gate](https://github.com/ishenbe/rustwin/actions/workflows/ci.yml/badge.svg)](https://github.com/ishenbe/rustwin/actions/workflows/ci.yml)
[![Amazon Kani Proofs](https://github.com/ishenbe/rustwin/actions/workflows/formal-verify.yml/badge.svg)](https://github.com/ishenbe/rustwin/actions/workflows/formal-verify.yml)

<br/>

<img src="assets/screenshots/setup-wizard.png" alt="RustWin OS 1-Click Dual-Look Setup Wizard (Familiar Windows vs Full RustWin OS)" width="49%" />
<img src="assets/screenshots/hub-settings.png" alt="RustWin OS 0-VRAM Native Control Panel & Dual-Look Switcher" width="49%" />
<br/>
<img src="assets/screenshots/hub-packs.png" alt="RustWin OS 6-Pack Curated WinGet App Store (91 Verified Packages)" width="49%" />
<img src="assets/screenshots/hub-privacy.png" alt="RustWin OS High-Confidentiality FS Privacy & USB Security Guard" width="49%" />

</div>

---

## Why RustWin Exists

Modern Windows 10/11 workstations juggle **games, IDEs/compilers, local LLMs, and autonomous AI agents on a single GPU** — while stock Windows burns hundreds of megabytes of VRAM on WebView2/XAML UIs, scatters essential system tools across 15 legacy menus, hides who locked a file, and leaves AI agents with either *zero* safe OS tools or *dangerous* raw shell access.

**RustWin OS is not a fragile registry tweak script and not another Electron/PowerToys wrapper.**  
It is a **zero-dependency, pure-Win32 Rust control plane** (`0` external crates in `Cargo.lock`, `0.0 MiB` UI VRAM, `+crt-static` zero-DLL clean-PC binaries, `0` kernel drivers, `0` DLL injection, `0` telemetry) built with **three clear doors**:

1. **Familiar Windows by Default (`Dual-Look`):** Start with your exact Windows taskbar and system theme untouched while RustWin quietly optimizes VRAM, P/E-cores, IDE/compiler protection, and hardware tools — or flip live to **Full RustWin OS** (floating telemetry wings + Solar Forge + active border) with a **15-second auto-revert safety timer** and instant **`Ctrl+Win+Esc`** panic rescue.
2. **All-in-One Native Workstation & Privacy Suite:** Instant `<15 ms` Control Panel, per-process VRAM Task Manager, WASAPI audio mixer, ShareX-grade Snip & OCR editor, **91 optional curated WinGet apps across 6 packs** (Visual Studio 2022/2026 & C++ Build Tools, Office/PDF, Creative/3D, Gaming/HW, Privacy — all unchecked by default), **1-Click Self-Healing Doctor**, **NVMe SMART/TRIM**, **BSOD Minidump & RAMMap**, and **High-Confidentiality FS/USB SSD Privacy Guard**.
3. **Agent-Native Control Plane (`rustwin-mcp.exe` + `atlas/1`):** **18 typed JSON-RPC 2.0 MCP tools**, **OS-enforced Win32 AppContainer sandboxing**, **HMAC Capability Leases (`cap-lease/1`)**, **cross-runtime GPU arbitration (`gpu-lease/1`)**, **OS-level AI `Diff / Undo` (`ai-receipt/1`)**, and **native `atlas/1` cross-vendor formal verification** (Lean 4 / Z3 / Cargo).

---

## How RustWin Compares

| Capability | Stock Windows 11 | PowerToys / Debloaters | **RustWin OS `v2.2.0`** |
|---|---|---|---|
| **UI GPU VRAM footprint** | 150–400+ MiB (WebView2/WinUI) | 100–500+ MiB (.NET / XAML) | **`0.0 MiB` (Pure Win32 GDI)** |
| **External dependencies & CRT** | Proprietary stack | Hundreds of NuGet/NPM packages + VC++ Redist | **`0` external crates · `+crt-static` (`0` `VCRUNTIME140.dll`)** |
| **Desktop visual safety** | Stock only | Permanent shell hacks / overlays | **Dual-Look (`Familiar` default / `Full`), 15s revert, `Ctrl+Win+Esc`** |
| **Dev/IDE & Local AI protection** | None (EcoQoS / WDDM spillover) | None | **37 IDEs/compilers shielded · `gpu-lease/1` · 0-crate GGUF fit** |
| **Native MCP Server for AI Agents** | None / cloud-tied | None | **18 typed tools (`rustwin-mcp.exe`) + `atlas/1` + `mcp-setup`** |
| **OS-Enforced AI Sandbox & Undo** | None | None | **Win32 AppContainer (`0` caps) + SHA-256 `ai-receipt/1` Undo** |
| **Formal Mathematical Verification** | None | None | **14 Amazon Kani CBMC proofs (4 suites) in CI** |
| **Anti-Cheat & Defender Safety** | Stock | Debloaters break Defender/WU; hooks flag AC | **0 DLL injection, 0 kernel drivers, 1 audited `OpenProcess`** |
| **Clean Uninstall** | — | Often irreversible / leaves junk | **Owned-manifest `0-diff` Rollback + in-setup `Restore Windows`** |

---

## What's Inside `v2.1.1`

### 1. 🪟 1-Click Dual-Look Installer & 6 Optional Software Packs (`rustwin-setup.exe`)
- **Visual Look Picker on Screen 1:** Choose **Familiar Windows** (default — zero taskbar/theme changes) or **Full RustWin OS** (floating telemetry wings, Solar Forge dark theme, active window border), switchable live anytime in Hub (`15s` auto-revert guard) or CLI (`rustwin look classic|full`), with instant **`Ctrl+Win+Esc`** panic rollback.
- **91 Verified WinGet Packages Across 6 Optional Packs (All Unchecked by Default):**
  1. **Coding Lite (15 apps):** Git, GitHub CLI, Windows Terminal, PowerShell 7, VS Code / VSCodium (radio pair), Zed, Python `uv`, Rustup, Node.js LTS, `ripgrep`/`fd`/`bat`, DevToys.
  2. **Coding Heavy & Visual Studio (13 apps):** **Visual Studio 2022 Build Tools (C++ workload `--override`) / Visual Studio 2022 Community / Visual Studio 2026 Community** (radio group), JetBrains Toolbox, CMake, Ninja, LLVM, .NET SDK, Podman/Docker, DBeaver.
  3. **Office, PDF & Notes (15 apps):** ONLYOFFICE / LibreOffice (radio pair), SumatraPDF, PDF24, PDF Arranger, Obsidian / Joplin / Logseq (radio group), Betterbird, Everything, Crow Translate, Typst, calibre.
  4. **Creative, Photo, Video, 3D & Audio (17 apps):** GIMP 3, Krita, Paint.NET, PhotoCraft (Rust+wgpu), RapidRAW, darktable, Inkscape, Blender, Kdenlive, LosslessCut, HandBrake, OBS Studio, Tenacity, FFmpeg, mpv / VLC (radio pair).
  5. **Gaming, Monitoring & Hardware (14 apps):** HWiNFO, MSI Afterburner, FanControl, LatencyMon, CrystalDiskInfo, DisplayCAL, Steam, Heroic, Playnite, Discord / Vesktop, Sunshine / Moonlight.
  6. **Privacy & Essentials (17 apps):** NanaZip, LocalSend, KeePassXC, Bitwarden, Mullvad / WireGuard, simplewall, GlassWire-free WFP, qBittorrent, UniGetUI, WinDirStat, Krokiet, Handy (offline Whisper), Snappy Driver Installer Origin.
- **Transparent & Safe Installation:** Every app lists its license, estimated size, what it replaces, and `⚠` notices (proprietary/telemetry/large GB); installs run sequentially in **Medium-IL** inside `rustwin-hub --apply-packs` with already-installed detection (`0x8A15002B`/`0x8A150061`) and retry-failed.
- **Honest 0-Diff Uninstall & Rescue:** Tracks owned files in `installed-manifest.txt` (never deletes user files), sends graceful `WM_CLOSE` (never force-kills unsaved `rustwin-pad.exe`), performs Medium-IL user rollback from Machine scope, cleans `%ProgramData%\RustWin`, and ships an in-setup **`Restore Windows`** rescue button.

### 2. 🔒 Native OS Utilities, IDE Shield & High-Confidentiality FS/USB Privacy (Waves 1–2.5)
- **IDE, Compiler & Creative Shield + Auto-Scenes v0:** Protects **37** compilers, IDEs, language servers, and creative engines (`devenv.exe`, `code.exe`, `cl.exe`, `rustc.exe`, `cargo.exe`, `msbuild.exe`, `idea64.exe`, `zed.exe`, `blender.exe`, etc.) from throttling/ForceWARP while keeping `msedgewebview2.exe` out of aggressive global throttling and never protecting telemetry (`vctip.exe`). **Build Scene** auto-acquires a sleep-preventing `AwakeGuard` while compiling; **Call Scene** suppresses non-critical OSD banners while a real mic is active.
- **System & Hardware Tools (`Hub → System → Tools` & `Net/Disk`):** NVMe/SATA SMART health, wear/temp & native **TRIM (`Optimize-Volume`)**; Stay Awake (`SetThreadExecutionState`) & Display Off; Camera/Mic live privacy audit & IPv4/IPv6 Port Killer (`GetExtendedTcpTable`); BSOD Minidump `MDMP` stack/driver parser; RAMMap & Working Set trim (`K32EmptyWorkingSet`); native ICMP Ping (`IcmpSendEcho`), DNS query/flush (`DnsQuery_W`), and `hosts` editor; 7-surface Deep Autoruns & live `PATH`/Env editor.
- **High-Confidentiality FS Privacy & USB SSD Guard (`Hub → System → Tools → Files & USB` / `rustwin privacy`):**
  - Lossless JPEG EXIF/GPS, PNG chunk, and NTFS ADS `:Zone.Identifier` metadata stripper (+ PDF/Office/MP4 container inspector).
  - **8 Non-Elevated Windows FS Trace Categories:** Recent `.lnk`, Jump Lists, Explorer Thumbnail Cache, Search/Run MRU, MOTW `:Zone.Identifier`, `ShellBags` (`BagMRU`), `MountPoints2`, and `RecentDocs`.
  - Honest media-aware `BCryptGenRandom` file shredder (explicit SSD wear-leveling honesty + TRIM warning), USB AutoRun block + Read-Only toggle, true `BusType == USB` external **USB SSD** detection, native NTFS USN Journal (`FSCTL_QUERY/DELETE_USN_JOURNAL`), and date-cutoff volume audit/purge (`rustwin privacy volume-audit <drive> --after YYYY-MM-DD`).

### 3. 🤖 Agent-Native OS Control Plane (`rustwin-mcp.exe`) & Native `atlas/1` Verification
- **18 Typed JSON-RPC 2.0 MCP Tools** with progressive discovery (`rustwin_search_tools`), uniform `dry_run: true` default, bounded stdin framing, and FIPS 180-4 SHA-256 manifest pinning (`--print-manifest`).
- **Native `atlas/1` Verification Protocol (`crates/rustwin-vram/src/atlas.rs`, `rustwin atlas`):** Zero-crate cross-vendor verification (`Anthropic != OpenAI != Google != LocalOpenAI`), 17-field SHA-256 hash-chained `.atlas/entries.jsonl` -> `docs/VERIFICATION_ATLAS.md`, allowlisted formal/mechanical oracles under Win32 Job Object (`KILL_ON_JOB_CLOSE`), and a fail-closed Lean 4 anti-cheat scanner (`sorry`/`axiom`/`native_decide`/local imports).
- **Native Win32 AppContainer Sandbox (`rustwin sandbox run` / `rustwin_sandbox_run`):** Zero-capability OS-enforced isolation (`CapabilityCount = 0`, explicit `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`, Job Object `KILL_ON_JOB_CLOSE`) — works on every Windows 10/11 edition including Home, plus zero-escape `wsb.exe` Honeypot configs for Pro/Enterprise.
- **OS-Level AI `Diff / Receipt / Undo` (`ai-receipt/1`) & Broker Capability Leases (`cap-lease/1`):** Preview exact file diffs, hash-chain every mutation, roll back byte-for-byte in 1 click, enforce CaMeL taint barriers (`Voice`/`Web`/`Document`/`ExternalMcp` cannot invoke mutating tools), and wire Claude/Codex/Cursor/Antigravity in one command (`rustwin mcp-setup --apply`).
- **1-Click Windows 11 Self-Healing Doctor (`rustwin fix`) & Hardware Superpowers:** 6 reversible repair cards (MS Store/WinGet, Windows Update, Audio/BT/Spooler, Network/DNS/SMB, dynamic `[experimental]` `.wslconfig` RAM guardrails, Gaming Focus), `0 OpenProcess` EWMA Anomaly Radar & `<500 ms` Hung Window Killer, Monitor Layout Lock + DDC/CI, Native File Locksmith (`rstrtmgr.dll`), and Win7 Sovereignty.

---

## Quick Start (Windows 10 22H2+ & Windows 11 x64)

```powershell
# Option 1: 1-File Standalone Installer (no ZIP, no VC++ Redist, no Admin required, 0-diff uninstall)
# Download RustWin-Setup-v2.1.1-win64.exe from GitHub Releases and double-click.

# Option 2: Fast Opt-In 1-Click Update (0 background telemetry · HTTPS + SHA-256 verified):
rustwin update --check-online
rustwin update --apply
# (or open RustWin Hub -> About -> "Check for Updates" -> "Update in 1 Click")

# Option 3: Build from source in ~25 seconds (0 external crates!)
cargo build --release --workspace --locked
.\target\release\rustwin-setup.exe

# Switch visual look anytime (or press Ctrl+Win+Esc for instant Familiar Windows rescue):
rustwin look classic
rustwin look full

# Wire all 18 RustWin MCP tools into Claude Code / Codex / Cursor / Antigravity in 1 command:
rustwin mcp-setup --apply
```

### Windows 10 x64 Compatibility (22H2 Build `19045+`)
- **Verified Zero Win11-Only PE Imports:** All 8 pure-Win32 `+crt-static` binaries (`0` `VCRUNTIME140.dll` imports, `0` Win11-only DLL/symbol imports in IAT) run cleanly on Windows 10 22H2+ (`10.0.19045.0+`) and Windows 11 (`RtlGetVersion` build gating).
- **Native Win10 Adaptations Built In:** Top/Left/Right taskbar workarea & wing anchoring (`Shell_TrayWnd`/`Shell_SecondaryTrayWnd`), square 90° active borders + 1px GDI popup rims on `< 22000`, `Segoe UI` / `Consolas` font fallbacks, pre-show dark titlebar (`DWMWA 20 -> 19`), Win10 `SearchApp.exe` + `InputApp\TextInputHost.exe` + `OverlayTestMode=5` MPO + `ShellFeedsTaskbarViewMode=2` + `LxssManager` protection + kernel BSOD `PAGEDU64` parsing + WinGet `< 1.4` flag gating.
- **Automated CI Coverage:** In addition to `windows-latest`, CI runs a dedicated parallel `win10-compat-smoke` job on **`windows-2022` (NT 10.0 Build `20348 < 22000`, Windows 10 kernel/UI/DWM codebase)** verifying full workspace tests, `+crt-static` Gate G7, CLI smoke, and live offscreen GDI rendering of Hub & Setup. *(Note: `windows-2022` proves non-Win11 NT kernel/DWM compatibility; consumer Windows 10 22H2 interactive desktop audio/Store flows remain best-effort community-tested.)*

> **Code Signing Note:** Community builds are currently unsigned while open-source Authenticode signing (SignPath Foundation) is being provisioned ([CODE_SIGNING_POLICY.md](CODE_SIGNING_POLICY.md)). Verify every binary against `SHA256SUMS.txt` (`rustwin update --verify <file> <sha256>`) or compile directly from source with **0 external crates**.

---

## The 8 Zero-VRAM Native Binaries (`Apache-2.0` · `+crt-static`)

| Binary | UI VRAM | Role |
|---|---:|---|
| `rustwin-setup.exe` | **0.0 MiB** | 1-File Dual-Look Setup Wizard (Familiar Windows vs Full RustWin OS), 6 Optional WinGet Packs, In-Setup `Restore Windows`, Owned-Manifest `0-diff` Uninstaller |
| `rustwin-hub.exe` | **0.0 MiB** | 8-Tab Native Win32 Workstation Hub (TaskMgr+VRAM, Apps & 91-Package 6-Pack Store + `--apply-packs` Queue, Notifs, WASAPI Mixer, Control Panel + Dual-Look 15s Revert, Startup, System + Doctor v2 + Tools & FS/USB Privacy, About) |
| `rustwind.exe` | **0.0 MiB** | Background VRAM & P/E-Core Governor, 37-App IDE/Compiler Shield, Auto-Scenes v0 (`build`/`call`), `gpu-lease/1` Pipe Broker, Anti-Cheat Safe Engine (single audited `OpenProcess`), `Ctrl+Win+Esc` Panic Rescue |
| `rustwin-mcp.exe` | **0.0 MiB** | 18-Tool Zero-Crate MCP Server (`stdio` JSON-RPC 2.0, Taint-Barrier, Immutable Control Plane Guard, AppContainer, AI Undo, Doctor, Radar, `atlas/1` Verification, `--print-manifest`) |
| `rustwin-palette.exe` | **0.0 MiB** | ShareX-Grade Snip & Annotate Editor (`--snip`, `Ctrl+Shift+S`), Command Palette, DWM Window Switcher, DPAPI Clipboard, WinRT OCR, GGUF Fit |
| `rustwin-bar.exe` | **0.0 MiB** | Dual-Look Aware Floating OSD & Quick Settings Flyout (`\\.\LCD` + DDC/CI + Night Light + Audio Switcher + Awake/Display-Off, 6 WCAG themes) |
| `rustwin-pad.exe` | **0.0 MiB** | Instant Win32 Plain-Text Notepad Replacement (RichEdit, O(1) cursor telemetry, UTF-8/UTF-16 & LF/CRLF toggle; protected from force-kill during updates) |
| `rustwin.exe` | **0.0 MiB** | Unified Native CLI (`look`, `update`, `doctor`, `fix`, `privacy`, `atlas`, `display`, `locksmith`, `sandbox`, `undo`, `radar`, `mcp-setup`, `lease`, `vram fit`, `profile`, `drift`, `sovereignty`, `path-audit`, `breakers`, `prove`) |

---

## Formal Verification & Engineering Honesty (`Verified` vs. `Not Verified`)

- **Amazon Kani Formal Verification (`.github/workflows/formal-verify.yml`):** **14 bounded symbolic CBMC proofs** across 4 suites run in CI on `ubuntu-latest`:
  - `crates/rustwin-mcp/kani_verify.rs` (5 proofs): Taint-Barrier fail-closed allowlist (including omitted taint = untrusted), Read-Only mode mutation denial, and Immutable Control Plane Guard blocking UNC/device/relative/NTFS-ADS/Startup/`.claude*`/`RustWin\plugins` paths with 0 panics.
  - `crates/rustwin-vram/src/lease.rs` (4 proofs): `cap-lease/1` expired lease denial, revoked lease denial, untrusted taint (`Voice`/`Web`/`Document`/`ExternalMcp`) mutating denial, and `IrreversibleExternal` human-confirmation gate.
  - `crates/rustwin-vram/src/display.rs` (1 proof): DDC/CI brightness scaling (`0..=u32::MAX`) overflow-freedom and `[0..=100]` / `[0..=max]` bounds.
  - `crates/rustwin-vram/src/atlas.rs` (4 proofs): `atlas/1` strict cross-vendor family separation (`Anthropic != OpenAI != Google != LocalOpenAI`), ambiguous model-name rejection, Lean 4 fail-closed anti-cheat proof scanner, and SHA-256 hash-chain tamper detection.
  - **Honest Scope:** Kani proves sequential pure-Rust policy logic and arithmetic invariants within bounded CBMC unwind — it does **not** prove Win32 kernel/FFI behavior, multithreaded races, or host OS compromise.
- **Verified Automatically:** `cargo clippy --workspace --all-targets --locked -- -D warnings` (`0` warnings, default + `--all-features`), **601 Core / 619 all-features** workspace tests, Gate G1 (`0` external crates, `1` audited `OpenProcess` in `gpu_prio.rs`), Gate G2 (`/Brepro` bit-for-bit reproducibility), Gate G6 (`0` leaked ecosystem strings/paths across all 8 EXEs), **Gate G7 (`0` `VCRUNTIME140.dll` imports via `+crt-static` + PE LoadConfig `DependentLoadFlags == 0x0800`)**, **`win10-compat-smoke` (`windows-2022` NT Build `20348 < 22000`, full tests + Gate G7 + live CLI & Hub/Setup GDI PNG renders)**, live Win32 AppContainer execution, live `rustwin-mcp` stdio JSON-RPC, and automated CI `0-diff` install → upgrade → uninstall E2E.
- **Not Verified in CI:** Hardware-specific monitor DDC/CI firmware quirks, live third-party WinGet network downloads inside CI runners, and `wsb.exe` Windows Sandbox launch (Pro/Enterprise only; unavailable on Windows Home).

---

## Architecture & Docs
- [docs/DOCTRINE_V3_AGENT_OS.md](docs/DOCTRINE_V3_AGENT_OS.md) — Doctrine «Ishen 3.0» (`atlas/1` + unified `Apache-2.0` Agent OS architecture)
- [docs/VERIFICATION_ATLAS.md](docs/VERIFICATION_ATLAS.md) — Live hash-chained Verification Atlas (`atlas/1`)
- [docs/GPU_LEASE_PROTOCOL.md](docs/GPU_LEASE_PROTOCOL.md) — Open `gpu-lease/1` cross-runtime VRAM arbitration protocol
- [docs/RECEIPTS_PROTOCOL.md](docs/RECEIPTS_PROTOCOL.md) — Pre-registered paired ABAB benchmark protocol (`rustwin prove`)
- [SECURITY.md](SECURITY.md) · [CODE_SIGNING_POLICY.md](CODE_SIGNING_POLICY.md) · [CHANGELOG.md](CHANGELOG.md) · [llms.txt](llms.txt) · [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md)
