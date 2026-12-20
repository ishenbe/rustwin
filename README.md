# RustWin OS — Zero-VRAM Windows 11 Workstation Control Plane & Native Subsystem Replacement (`v1.0.0`)

> **Public Release `v1.0.0` · 0.0 MiB UI VRAM · 0 external Rust crates · Pure Win32/GDI/COM · 1-file offline LZMS + SHA-256 installer (`/Brepro` reproducible) · 0 kernel drivers · 0 telemetry · 0-diff Rollback.**

<p align="center">
  <img src="assets/screenshots/hub-settings.png" alt="RustWin OS 0-VRAM Native Control Panel" width="49%" />
  <img src="assets/screenshots/snip-editor.png" alt="RustWin OS ShareX-Grade Native Rust Snip Editor" width="49%" />
</p>

**RustWin OS is NOT a thin tweak script.** It is a pure-Win32, zero-dependency, **0.0 MiB UI VRAM** Windows 11 Workstation Control Plane & Native Subsystem Replacement that runs cleanly alongside Windows Explorer in Stage A (zero Administrator rights required by default) and replaces slow WebView2/XAML/Electron desktop utilities with instant, auditable native Rust binaries:

- **8-Tab Zero-VRAM Native Hub (`rustwin-hub.exe`):**
  1. **Task Manager & Processes:** Tree/Flat view, per-process VRAM & GPU engine telemetry, Disk KB/s, 32bpp AA sparklines, 16×16 process icons, right-click EcoQoS/Boost/Kill controls.
  2. **Installed Apps & Components (`appwiz.cpl` replacement):** Native Uninstall registry browser, search, and clean uninstaller launch without opening legacy Control Panel or UWP Settings.
  3. **Per-App Notifications Center:** Read-only WPN toast reader (`wpndatabase.db`), System-toast filter, per-app mute rules, and unified Do Not Disturb (DND).
  4. **Per-App WASAPI Audio & Mic Mixer:** Live peak meters, per-process volume/mute, instant multi-output switcher, and microphone mute control.
  5. **Native Control Panel:** Live NVML GPU watts/clocks/temp telemetry, **15-second auto-revert Display Hz switcher**, DDC/CI & `\\.\LCD` laptop brightness, Hardware LUT Night Light (`6500K–3000K`), Power Plan switcher, Bluetooth radios/devices, Network DNS & adapters, and **6 WCAG-checked themes** including Windows `System` accent + `Daylight Studio` light mode (`RU/EN`).
  6. **Startup Manager:** Unified view of `HKCU`/`HKLM` Run, Startup folders, UWP startup tasks, and async XML `TaskScheduler` logon entries.
  7. **System Control Center:** **Overview & Cache Cleaner + Native SCM Services Manager + Scheduled Tasks Viewer + Native `wevtapi.dll` Event/Crash Viewer** (AppCrash, AppHang, GPU TDR, KP41, BSOD).
  8. **Hotkeys & About:** 2-column `<kbd>` shortcut cheat sheet, onboarding, and version/integrity overview.
- **ShareX-Grade Native Rust Snip & Annotate Editor (`rustwin-palette.exe --snip`, `Ctrl+Shift+S`):**
  0.0 MiB VRAM region/window capture with window hover auto-snap, **9×9 pixel magnifier loupe + `#RRGGBB` live color readout**, full annotation toolbar (**Arrow, Line, Rect, Ellipse, Pen, Highlighter, Blur, RU+EN Text, Numbered Steps** + `Shift` angle/aspect snap), instant `Copy+PNG` save, `--delay` timer, **Pin to Screen**, **Native WinRT OCR** (`<70 ms`, 0 extra weights), **Color Picker**, and **Scratchpad** — alongside the App-First Command Palette, DWM Window Switcher, DPAPI-encrypted Clipboard History, calculator/unit converter, and zero-UI-I/O GGUF fit action.
- **System Core & GPU Control Plane (`rustwind.exe`, `rustwin.exe`, `rustwin-bar.exe`):**
  Open `gpu-lease/1` cross-runtime VRAM broker (Ollama / ComfyUI / LM Studio / `llama-server` loopback yield adapters), 0-crate GGUF v2/v3 live VRAM Fit Checker (`rustwin vram fit`), Hybrid Intel P-Core Shield & WDDM GPU priority (**respecting active comm/media apps in `workstation` mode**), NT 1.0 ms / 0.5 ms kernel timer & Standby RAM trimmer, safe opt-in IFEO (`resmon` → Hub Processes, `sndvol` → Hub Audio; never hijacking `taskmgr.exe` or `msconfig.exe` by default), and 100% rollback-safe OS Basis.

---

## Quick Install (Windows 11 x64)

1. **Recommended — 1-File Standalone Installer:** Download `RustWin-Setup-v1.0.0-win64.exe` from [Releases](https://github.com/ishenbe/rustwin/releases) and double-click it (no ZIP extraction, no Admin required for `%LOCALAPPDATA%\RustWin`, Authenticode-compatible LZMS + SHA-256 payload, built-in 0-diff uninstaller).
2. **Portable Archive:** Extract `RustWin-Core-v1.0.0-win64.zip` (**Right-click → Extract All**), then run `rustwin-setup.exe` or use the binaries directly.
3. **Verify Integrity:** Compare against `SHA256SUMS.txt` or run `rustwin update --verify <file> <sha256>`.

> **Code Signing Note:** Community builds are currently unsigned while open-source Authenticode signing is being provisioned (see [CODE_SIGNING_POLICY.md](CODE_SIGNING_POLICY.md)). Windows SmartScreen may show *"Unknown publisher"* on unsigned downloads. Verify hashes in `SHA256SUMS.txt` or build directly from source in ~30 s with **0 external crates**. See [SECURITY.md](SECURITY.md).

---

## Core Modules (`Stage A Core`, MIT License)

| Binary | GPU VRAM | Purpose |
|---|---:|---|
| `rustwin-hub.exe` | **0.0 MiB** | 8-Tab Native Win32 Workstation Hub: Task Manager (per-process VRAM/GPU/Disk/Tree/Flat), Installed Apps (`appwiz.cpl` replacement), Per-App Notifications Center & DND, Per-App WASAPI Audio/Mic Mixer, Native Control Panel (NVML GPU, 15s auto-revert Hz, DDC/CI & `\\.\LCD` brightness, Night Light, Power Plan, Bluetooth, Network DNS, 6 themes incl. `System`), Startup Manager, System Control Center (Overview/Cleaner + SCM Services + Scheduled Tasks + `wevtapi.dll` Event/Crash Viewer), Hotkeys/About |
| `rustwind.exe` | **0.0 MiB** | Background Desktop VRAM & Hybrid Intel P/E-Core Governor (`workstation` mode protects active comm/media apps; declarative `extra_hogs`/`extra_compute`/`extra_protected` in `rustwin-os.toml`), **Open `gpu-lease/1` Named-Pipe Broker**, DPI-aware System Tray icon (`Shell_NotifyIconW` + `TaskbarCreated` auto-restore), **Game-Aware 100% GPU Scheduling**, **Anti-Cheat Safe Engine** (`vgc`/`EAC`/`BattlEye`/`FACEIT` auto-pause, single audited `OpenProcess` gateway), Battery/Optimus `D3cold` Guard, `WM_POWERBROADCAST` sleep recovery, and `SAFE` default hotkeys |
| `rustwin-palette.exe` | **0.0 MiB** | **ShareX-Grade Native Snip & Annotate Editor** (`--snip`, `Ctrl+Shift+S`: hover auto-snap, 9×9 magnifier loupe + `#RRGGBB`, Arrow/Line/Rect/Ellipse/Pen/Highlighter/Blur/RU+EN Text/Steps + `Shift` snap, `Copy+PNG`, `--delay`, Pin to Screen, WinRT OCR, Color Picker, Scratchpad) + App-First Command Palette, DWM Window Switcher, Secret-Safe DPAPI Clipboard Picker, zero-UI-I/O GGUF fit action, unit converter & RU/EN calculator |
| `rustwin-bar.exe` | **0.0 MiB** | Floating OSD & Quick Settings Flyout (`\\.\LCD` laptop brightness + DDC/CI + Night Light `6500K–3000K`, native audio output picker menu, Mic Mute pill, BT/VPN routed directly to `rustwin-hub.exe --tab settings`, 6 themes incl. `System` & `Daylight Studio`, persistent COM WASAPI session, 100% `RefCell` WndProcs), optional Stage B Cooperative Bottom Wings (off by default in Stage A) |
| `rustwin-pad.exe` | **0.0 MiB** | Fast Win32 Notepad replacement (plain-text RichEdit mode, O(1) cursor/line telemetry, O(N) Replace All, UTF-8/BOM/UTF-16 & LF/CRLF clickable toggle, `Ctrl+F`/`Ctrl+H`/`Ctrl+G`/`Ctrl+W`/`Ctrl+Wheel`/`F5`, HiDPI `WM_DPICHANGED`, 6 synced themes) |
| `rustwin.exe` | **0.0 MiB** | Unified pure-native CLI (`--version`, `doctor --audit`, `prove`, `lease`, `run --lease`, `vram fit`, `basis`, `--ifeo resmon\|sndvol`, `status`, `bench --card`, `update --check/--verify`, `drift`, `vram`, `audio`, `night`, `brightness`, `services`, `clean`, `restore`) — legacy `:8777` HTTP server removed; optional integrations quarantined behind `--features ai-ecosystem` |
| `rustwin-setup.exe` | **0.0 MiB** | Native Win32 GUI & 1-File Self-Extracting LZMS+SHA-256 Installer (`%LOCALAPPDATA%\RustWin` no-Admin OR `%ProgramFiles%\RustWin` with UAC `runas` + `SHGetKnownFolderPath` + `!REPARSE_POINT` guard), native COM Start Menu shortcut, `PATH` sync, ARP registration, auto-starts `rustwind` + Onboarding, 0-diff Uninstaller |

---

## Built-in Safety & Reliability Guarantees

- **Stage A by Default (0 Admin):** Runs cleanly alongside Windows Explorer; `rustwin doctor` is Stage-A-aware. Optional Stage B (`explorer.exe = 0`) and optional `--features ai-ecosystem` integrations are strictly opt-in.
- **Anti-Cheat Invariants & Handle Ledger:** Zero DLL injection APIs, zero kernel drivers; every `OpenProcess` call in `rustwind` and `rustwin-vram` routes through one audited gateway (`crates/rustwin-vram/src/gpu_prio.rs::audited_open_process`, verifiable live via `rustwin doctor --audit`); automatically pauses hooks, working-set trimming, and Standby Purge while Vanguard / EAC / BattlEye / FACEIT / EA AntiCheat / GameGuard / XIGNCODE3 / ACE is active.
- **Safe Opt-In IFEO (`--ifeo resmon | sndvol`):** Optional loader redirects route `resmon.exe` → `rustwin-hub.exe --tab processes` and `SndVol.exe` → `rustwin-hub.exe --tab audio` (stripping legacy `-f`/`-t`/`-r`/`-p` flags) at clean Medium Integrity via `spawn_medium_integrity`. `apply-os-basis.ps1` stays conservative and **never** hijacks `taskmgr.exe`, `msconfig.exe`, or `notepad.exe` by default.
- **Privacy & Honesty by Default:** Clipboard history & pins (`clipboard_history`, encrypted on disk with Win32 DPAPI `CryptProtectData` + volatile plaintext zeroing before `LocalFree`), WPN toast monitoring (`wpn_toast_monitor`), high-res kernel timer (`high_res_timer`), Standby List relief (`auto_standby_purge`), scheduled cache cleanup (`auto_clean`), automatic AI VRAM yield (`gpu_lease_auto_yield`), and occluded window minimization (`auto_minimize_occluded`) are all **OFF by default** (strictly opt-in). Zero background telemetry, zero Defender/Update policy tampering, zero arbitrary drive-root scanning.
- **Laptop & European Keyboard Friendly:** Auto-disables GPU polling on battery (`D3cold` friendly), controls built-in laptop panels via `\\.\LCD`, and defaults to clean-Core `SAFE` (`Win+Alt` + `Ctrl+Alt+End`) hotkeys with zero Xbox Game Bar, IDE, or `AltGr` collisions.
- **Open `gpu-lease/1` Cross-Runtime VRAM Arbitration & Atomic Job Runner:** Coordinate games and local AI runtimes over the local SDDL-hardened named pipe ([docs/GPU_LEASE_PROTOCOL.md](docs/GPU_LEASE_PROTOCOL.md)) with `rustwin lease status|runtimes|yield` (strictly `127.0.0.1` loopback adapters for Ollama `keep_alive:0` & ComfyUI `/free` with hard `2s`/`5s` wall-clock deadlines) and `rustwin run --lease` (`CreateProcessW(CREATE_SUSPENDED)` -> `AssignProcessToJobObject(KILL_ON_JOB_CLOSE)` -> `ResumeThread` with live lease heartbeat and clean Ctrl+C handling).
- **Zero-Crate GGUF "Will It Fit?" Live VRAM Checker:** Run `rustwin vram fit <model.gguf> --ctx 8192 --kv fp16|q8|q4` (or enter a local `.gguf` path in `rustwin-palette`) to parse the GGUF v2/v3 header without reading model weights, compute GQA KV-cache + weights against live DXGI free & reclaimable desktop VRAM, and get an exact `-ngl` recommendation.
- **Self-Falsifying Proof Harness (`rustwin prove`):** Pre-registered paired ABAB protocol ([docs/RECEIPTS_PROTOCOL.md](docs/RECEIPTS_PROTOCOL.md)) enforcing `--process <exe>` isolation, `N >= 4` pairs, non-overlapping IQR `IMPROVES` gate, event-log validity (`stornvme 129` / `KP41` / `GPU TDR`), 0-VRAM check, and live Handle Ledger export.
- **True 0-Diff Rollback:** `rustwin mode stock`, `restore-os-basis.ps1`, or `rustwin-setup.exe --uninstall` cleanly restores stock Windows state and removes binaries, ARP entry, Start Menu `.lnk`, `PATH`, and autostart keys without deleting user Startup shortcuts.

---

## How This Was Built (Transparency)

RustWin is engineered with AI-assisted coding workflows backed by hard, deterministic verification gates rather than unreviewed generation: every change must pass `cargo clippy --workspace --all-targets --locked -- -D warnings`, dual-feature unit/ABI suites, 100% `RefCell` non-aliasing `WndProc` discipline, Gate G1/G2/G6 reproducibility & binary hygiene checks, automated CI 0-diff install/uninstall verification, and independent clean-context security/architecture reviews ([DOCTRINE.md](DOCTRINE.md)). Paired multi-machine game+LLM ABAB receipts are pre-registered in [docs/RECEIPTS_PROTOCOL.md](docs/RECEIPTS_PROTOCOL.md) as a mandatory Go/No-Go gate before `v1.0.0`.

---

## Build from Source (Windows 11 x64, Rust 1.88+)

```powershell
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo build --release --workspace --locked
.\target\release\rustwin-setup.exe
```

See [DOCTRINE.md](DOCTRINE.md), [docs/GPU_LEASE_PROTOCOL.md](docs/GPU_LEASE_PROTOCOL.md), [docs/RECEIPTS_PROTOCOL.md](docs/RECEIPTS_PROTOCOL.md), [CODE_SIGNING_POLICY.md](CODE_SIGNING_POLICY.md), [llms.txt](llms.txt), [CONTRIBUTING.md](CONTRIBUTING.md), [CHANGELOG.md](CHANGELOG.md), [SECURITY.md](SECURITY.md), [ROADMAP.md](ROADMAP.md), and [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md) (MIT + SIL OFL 1.1 bundled fonts).
