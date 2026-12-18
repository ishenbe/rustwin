# RustWin — One GPU. Game and Run Local AI Without the Fight. (`v0.8.0-alpha.1`)

> **Early Public Alpha (`v0.8.0-alpha.1`) · Zero-VRAM, zero-dependency Windows 11 GPU workstation control plane · `3.01 MiB` 1-file offline installer (`RustWin-Setup-v0.8.0-alpha.1-win64.exe`, LZMS + SHA-256, `/Brepro` reproducible) · `3.04 MiB` portable ZIP (7 EXEs = `4.41 MiB`) · 0 external Rust crates · 0.0 MiB UI VRAM · 0 telemetry · 0-diff Rollback.**

> **Alpha Status Note:** RustWin `v0.8.0-alpha.1` is published early to share working code and history openly. Core binaries, unit/ABI suites (186 Core / 204 `--all-features`), reproducible `/Brepro` builds, and local GPU arbitration (`gpu-lease/1`, `vram fit`, `run --lease`) are tested on live Windows 11 hardware, while multi-machine paired benchmarks (`rustwin prove`), clean-VM screenshots, and Authenticode code signing remain on the [ROADMAP.md](ROADMAP.md) path toward `v1.0.0`.

RustWin gives Windows 11 GPU workstations a tiny, auditable native Win32 control plane — Task Manager with per-process VRAM, per-app WASAPI audio/mic mixer, Startup Manager, game-aware WDDM GPU priority & Hybrid P/E-core EcoQoS governor, open `gpu-lease/1` cross-runtime VRAM broker, zero-crate GGUF live VRAM fit checker, instant app launcher, and a verifiable Anti-Cheat Handle Ledger — with **zero kernel drivers**, **zero DLL injection**, and **zero Administrator rights required** in default Stage A alongside Windows Explorer.

---

## Quick Install (Windows 11 x64)

1. **Recommended — 1-File Standalone Installer (`3.01 MiB`):** Download `RustWin-Setup-v0.8.0-alpha.1-win64.exe` from [Releases](https://github.com/ishenbe/rustwin/releases) and double-click it (no ZIP extraction, no Admin required for `%LOCALAPPDATA%\RustWin`, Authenticode-compatible LZMS + SHA-256 payload, stripped `421.0 KiB` uninstaller stub).
2. **Portable Archive (`3.04 MiB`):** Extract `RustWin-Core-v0.8.0-alpha.1-win64.zip` (**Right-click → Extract All**), then run `rustwin-setup.exe` or use the binaries directly.
3. **Verify Integrity:** Compare against `SHA256SUMS.txt` or run `rustwin update --verify <file> <sha256>`.

> **Alpha Signing Note:** `v0.8.0-alpha.1` builds are currently unsigned while we apply for free open-source Authenticode signing via the SignPath Foundation (see [CODE_SIGNING_POLICY.md](CODE_SIGNING_POLICY.md)). Windows SmartScreen may show *"Unknown publisher"* on unsigned alpha downloads. You can verify hashes in `SHA256SUMS.txt` or build directly from source in ~30 s with **0 external crates**. See [SECURITY.md](SECURITY.md).

---

## Core Modules (`Stage A Core`, MIT License)

| Binary | Exact Size | GPU VRAM | Purpose |
|---|---:|---:|---|
| `rustwin-hub.exe` | 659.0 KiB | **0.0 MiB** | Native Win32 Task Manager (low memory footprint, matched Win11 DWM chrome, 32bpp AA gradient sparklines, 16×16 process icons with resilient fallback, alpha heat cells, Process Details bar, Tree/Flat, Disk KB/s, Right-Click menu), **Per-App WASAPI Audio + Mic Mixer with live peak meters & Multi-Output Switcher**, Phone-Style Settings (5 WCAG-checked themes incl. `Daylight Studio`, `RU/EN`), Searchable Startup Manager (Run + StartupFolder + UWP + async XML `TaskScheduler`), NT Basis, First-Run Onboarding & 2-column `<kbd>` Hotkeys/About |
| `rustwind.exe` | 676.5 KiB | **0.0 MiB** | Background Desktop VRAM & Hybrid Intel P/E-Core Governor (with declarative `extra_hogs`/`extra_compute`/`extra_protected` in `rustwin-os.toml`), **Open `gpu-lease/1` Named-Pipe Broker**, DPI-aware Native **Windows System Tray icon** (`Shell_NotifyIconW` + `TaskbarCreated` auto-restore), **Game-Aware 100% GPU Scheduling**, **Anti-Cheat Safe Engine** (`vgc`/`EAC`/`BattlEye`/`FACEIT` auto-pause, single audited `OpenProcess` gateway), Battery/Optimus `D3cold` Guard, `WM_POWERBROADCAST` sleep recovery, and `9` default clean-Core `SAFE` Hotkeys (Game-Bar/IDE/AltGr-safe) |
| `rustwin-bar.exe` | 513.5 KiB | **0.0 MiB** | Floating OSD, Quick Settings Flyout (`\\.\LCD` laptop brightness + DDC/CI + Night Light `6500K–3000K`, native audio output picker menu, Mic Mute pill, 5 themes incl. `Daylight Studio`, persistent COM WASAPI session, 100% `RefCell` WndProcs), optional Stage B Cooperative Bottom Wings (off by default in Stage A) |
| `rustwin-palette.exe` | 723.5 KiB | **0.0 MiB** | Instant App-First Command Palette (multi-source app discovery incl. `App Paths`/`Uninstall`/Steam/`.url`, async native Win32 `SHGetFileInfoW` icons, 100% `RefCell` WndProcs incl. OCR snip), DWM Window Switcher, Secret-Safe DPAPI Clipboard Picker (auto-paste `Enter` + `Shift+Enter` copy + `Ctrl+P` pin + `Del`), zero-UI-I/O GGUF fit action, unit converter & RU/EN calculator, Native WinRT Screen OCR, `Daylight Studio` light mode |
| `rustwin-pad.exe` | 260.0 KiB | **0.0 MiB** | Fast Win32 Notepad replacement (plain-text RichEdit mode, O(1) cursor/line telemetry, O(N) Replace All, UTF-8/BOM/UTF-16 & LF/CRLF clickable toggle, `Ctrl+F`/`Ctrl+H`/`Ctrl+G`/`Ctrl+W`/`Ctrl+Wheel`/`F5`, HiDPI `WM_DPICHANGED`, 5 synced themes) |
| `rustwin.exe` | 1.23 MiB | **0.0 MiB** | Unified pure-native CLI (`doctor --audit`, `prove`, `lease`, `run --lease`, `vram fit`, `status`, `bench --card`, `update --check/--verify`, `drift`, `vram`, `audio`, `night`, `brightness`, `clean`) — legacy `:8777` HTTP server removed; optional ecosystem adapters quarantined behind `--features ai-ecosystem` |
| `rustwin-setup.exe` | 421.0 KiB (`3.01 MiB` bundled) | **0.0 MiB** | Native Win32 GUI & 1-File Self-Extracting LZMS+SHA-256 Installer (`%LOCALAPPDATA%\RustWin` no-Admin OR `%ProgramFiles%\RustWin` with UAC `runas` + `SHGetKnownFolderPath` + `!REPARSE_POINT` guard), native COM Start Menu shortcut, `PATH` sync, ARP registration, auto-starts `rustwind` + Onboarding, 0-diff Uninstaller |

---

## Built-in Safety & Reliability Guarantees

- **Stage A by Default (0 Admin):** Runs cleanly alongside Windows Explorer; `rustwin doctor` is Stage-A-aware. Optional Stage B (`explorer.exe = 0`) and optional `--features ai-ecosystem` integrations are strictly opt-in.
- **Anti-Cheat Invariants & Handle Ledger:** Zero DLL injection APIs, zero kernel drivers; every `OpenProcess` call in `rustwind` and `rustwin-vram` routes through one audited gateway (`crates/rustwin-vram/src/gpu_prio.rs::audited_open_process`, verifiable live via `rustwin doctor --audit`); automatically pauses hooks, working-set trimming, and Standby Purge while Vanguard / EAC / BattlEye / FACEIT / EA AntiCheat / GameGuard / XIGNCODE3 / ACE is active.
- **Privacy & Honesty by Default:** Clipboard history & pins (`clipboard_history`, encrypted on disk with Win32 DPAPI `CryptProtectData` + volatile plaintext zeroing before `LocalFree`), WPN toast monitoring (`wpn_toast_monitor`), 0.5 ms kernel timer (`high_res_timer`), Standby List relief (`auto_standby_purge`), scheduled cache cleanup (`auto_clean`), automatic AI VRAM yield (`gpu_lease_auto_yield`), and occluded window minimization (`auto_minimize_occluded`) are all **OFF by default** (strictly opt-in). Zero background telemetry, zero Defender/Update policy tampering, zero arbitrary drive-root scanning.
- **Laptop & European Keyboard Friendly:** Auto-disables GPU polling on battery (`D3cold` friendly), controls built-in laptop panels via `\\.\LCD`, and defaults to `9` clean-Core `SAFE` (`Win+Alt` + `Ctrl+Alt+End`) hotkeys with zero Xbox Game Bar, IDE, or `AltGr` collisions.
- **Open `gpu-lease/1` Cross-Runtime VRAM Arbitration & Atomic Job Runner:** Coordinate games and local AI runtimes over the local SDDL-hardened named pipe ([docs/GPU_LEASE_PROTOCOL.md](docs/GPU_LEASE_PROTOCOL.md)) with `rustwin lease status|runtimes|yield` (strictly `127.0.0.1` loopback adapters for Ollama `keep_alive:0` & ComfyUI `/free` with hard `2s`/`5s` wall-clock deadlines) and `rustwin run --lease` (`CreateProcessW(CREATE_SUSPENDED)` -> `AssignProcessToJobObject(KILL_ON_JOB_CLOSE)` -> `ResumeThread` with live lease heartbeat and clean Ctrl+C handling).
- **Zero-Crate GGUF "Will It Fit?" Live VRAM Checker:** Run `rustwin vram fit <model.gguf> --ctx 8192 --kv fp16|q8|q4` (or enter a local `.gguf` path in `rustwin-palette`) to parse the GGUF v2/v3 header without reading model weights, compute GQA KV-cache + weights against live DXGI free & reclaimable desktop VRAM, and get an exact `-ngl` recommendation.
- **Self-Falsifying Proof Harness (`rustwin prove`):** Pre-registered paired ABAB protocol ([docs/RECEIPTS_PROTOCOL.md](docs/RECEIPTS_PROTOCOL.md)) enforcing `--process <exe>` isolation, `N >= 4` pairs, non-overlapping IQR `IMPROVES` gate, event-log validity (`stornvme 129` / `KP41` / `GPU TDR`), 0-VRAM check, and live Handle Ledger export.
- **True 0-Diff Rollback:** `rustwin mode stock` or `rustwin-setup.exe --uninstall` cleanly removes binaries, ARP entry, Start Menu `.lnk`, `PATH`, and autostart keys without deleting user Startup shortcuts.

---

## How This Was Built (Transparency)

RustWin is engineered with AI-assisted coding workflows backed by hard, deterministic verification gates rather than unreviewed generation: every change must pass `cargo clippy --workspace --all-targets --locked -- -D warnings`, dual-feature unit/ABI suites (186 clean Core / 204 `--all-features`), 100% `RefCell` non-aliasing `WndProc` discipline, Gate G1/G2/G6 reproducibility & binary hygiene checks, automated CI 0-diff install/uninstall verification, and independent clean-context security/architecture reviews ([DOCTRINE.md](DOCTRINE.md)). Paired multi-machine game+LLM ABAB receipts are pre-registered in [docs/RECEIPTS_PROTOCOL.md](docs/RECEIPTS_PROTOCOL.md) as a mandatory Go/No-Go gate before `v1.0.0`.

---

## Build from Source (Windows 11 x64, Rust 1.88+)

```powershell
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo build --release --workspace --locked
.\target\release\rustwin-setup.exe
```

See [DOCTRINE.md](DOCTRINE.md), [docs/GPU_LEASE_PROTOCOL.md](docs/GPU_LEASE_PROTOCOL.md), [docs/RECEIPTS_PROTOCOL.md](docs/RECEIPTS_PROTOCOL.md), [CODE_SIGNING_POLICY.md](CODE_SIGNING_POLICY.md), [llms.txt](llms.txt), [CONTRIBUTING.md](CONTRIBUTING.md), [CHANGELOG.md](CHANGELOG.md), [SECURITY.md](SECURITY.md), [ROADMAP.md](ROADMAP.md), and [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md) (MIT + SIL OFL 1.1 bundled fonts).
