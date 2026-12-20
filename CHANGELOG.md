# Changelog

All notable changes to **RustWin** are documented in this file.

## [2.0.0] - 2026-12-21

> **Status:** Major `Apache-2.0` Agent-Native OS Control Plane release (`0` external crates, `0.0 MiB` UI VRAM, `1` audited `OpenProcess` gateway, 8 Amazon Kani formal verification proofs in CI).

### Added
- **License Relicensed to `Apache-2.0`** across `Cargo.toml`, `LICENSE`, `THIRD_PARTY_LICENSES.md`, WinGet manifests, and `rustwin-hub` About.
- **Zero-Crate Agent-Native MCP Server (`rustwin-mcp.exe`):** 15 typed JSON-RPC 2.0 tools (`rustwin_search_tools`, `rustwin_gpu_status`, `rustwin_gpu_lease`, `rustwin_gguf_fit`, `rustwin_drift_security`, `rustwin_profile`, `rustwin_autopilot`, `rustwin_policy_check`, `rustwin_circuit_breakers`, `rustwin_doctor`, `rustwin_display_control`, `rustwin_file_locksmith`, `rustwin_sandbox_run`, `rustwin_ai_undo`, `rustwin_radar_hung`), fail-closed Taint-Barrier, Immutable Control Plane Guard, uniform `dry_run: true` default, bounded stdin reader, and FIPS 180-4 SHA-256 `--print-manifest`.
- **Native Win32 AppContainer Sandbox (`sandbox.rs`, `rustwin sandbox`):** Zero-capability `SECURITY_CAPABILITIES`, explicit `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`, Job Object `KILL_ON_JOB_CLOSE`, strict local-path & reparse guards, plus `wsb.exe` zero-escape Honeypot XML generator.
- **Broker-Issued Capability Leases (`cap-lease/1`, `lease.rs`):** HMAC-SHA256 authenticated short-lived leases with TTL, revocation, `OsEnforcedAppContainer` vs `Advisory` labeling, `TaintSource::Voice/Web/Document/ExternalMcp` CaMeL Red Line, and `IrreversibleExternal` human confirmation gate.
- **OS-Level AI `Diff / Receipt / Undo` Journal (`ai-receipt/1`, `undo.rs`, `rustwin undo`):** Read-only diff preview, SHA-256 hash-chained append-only JSONL journal, and 1-click atomic byte-for-byte rollback.
- **Real-Time Anomaly Radar & `<500 ms` Hung Window Killer (`radar.rs`, `rustwin radar`):** `0 OpenProcess` (`NtQuerySystemInformation(5)`), EWMA anomaly detection with `(pid, create_time)` isolation, `IsHungAppWindow`/`SendMessageTimeoutW` detection with `HWND_BROADCAST` & critical-system process guards.
- **1-Click Windows 11 Self-Healing Doctor (`doctor.rs`, `Hub → Система → Доктор v2`, `rustwin fix`):** 6 reversible repair cards (MS Store/WinGet, Windows Update, Audio/BT/Spooler, Network/DNS/SMB, WSL2/Vmmem, Gaming Focus), Hardware Circuit-Breakers, `cfgmgr32.dll` Problem Devices badge, Win7 Sovereignty preset, Safe Live `PATH` Editor (4095-char guard + `REG_EXPAND_SZ`), and Classic `.cpl` launcher.
- **Monitor Layout Lock + DDC/CI (`display.rs`, `rustwin display`) & Native File Locksmith (`locksmith.rs`, `rstrtmgr.dll`, `0 OpenProcess`, `rustwin locksmith`) + POSIX-semantics delete.**
- **Out-of-the-Box AI Client Auto-Registration (`mcp_setup.rs`, `rustwin mcp-setup`)** + `rustwin-mcp.exe` bundled in `rustwin-setup.exe` with 0-diff `--uninstall`.
- **Amazon Kani Formal Verification CI (`.github/workflows/formal-verify.yml`):** 8 bounded CBMC proofs across `rustwin-mcp/src/security.rs`, `rustwin-vram/src/lease.rs`, and `rustwin-vram/src/display.rs`.
- **Doctrine 3.1 (`docs/DOCTRINE_V3_AGENT_OS.md`):** Unified 5-product `Apache-2.0`/permissive architecture.

---

## [1.0.0] - 2026-12-20

> **Status:** First stable `v1.0.0` release. All 8 native Zero-VRAM Hub modules, ShareX-grade Snip & Annotate editor (`Ctrl+Shift+S`), safe opt-in IFEO (`resmon` / `sndvol`), `gpu-lease/1` VRAM broker, 0-crate GGUF VRAM checker, and automated 1-file CI/CD Release + 0-diff Install/Uninstall E2E pipeline are verified and ready.

### Added & Polished
- **Bounded IPC Wait Timeout (`10 s`):** Added `spawn_medium_integrity_wait_timeout` in `rustwin-vram/src/nt_basis.rs` and switched `rustwind`'s `night.toggle` IPC handler from `INFINITE` to a strict `10_000 ms` deadline so daemon IPC cannot stall indefinitely.
- **Visual Showcase in `README.md`:** Added crisp, losslessly compressed (`46 KB` & `70 KB`) 0-VRAM English renders of the Native Control Panel and ShareX-grade Snip Editor (`assets/screenshots/`).
- **Release Packaging Sync:** Bumped workspace and `packaging/winget/*.yaml` manifests to `1.0.0`; `ci.yml` automatically builds `/Brepro` reproducible binaries, verifies Gate G1/G2/G6 + 0-diff Install/Uninstall E2E, and attaches `RustWin-Setup-v1.0.0-win64.exe`, `RustWin-Core-v1.0.0-win64.zip`, and `SHA256SUMS.txt` upon GitHub Release publication.

## [0.9.0] - 2026-12-19

> **Status:** Major workstation release (`0.9.0`). Expands RustWin from a GPU/VRAM control plane into a complete **0.0 MiB UI VRAM, 0-external-crate Windows 11 Workstation Control Plane & Native Subsystem Replacement** with an 8-tab Native Hub, ShareX-grade Snip & Annotate editor, safe opt-in IFEO redirects, and unified native settings routing.

### Added
- **8-Tab Zero-VRAM Native Hub (`rustwin-hub.exe`):**
  - **Installed Apps & Components (`appwiz.cpl` replacement):** Native Uninstall registry browser with search and clean uninstall launch.
  - **Per-App Notifications Center:** Read-only WPN toast reader (`wpndatabase.db`), System-toast filter, per-app mute rules, and unified DND toggle.
  - **System Control Center Sub-Views:** Overview & Cache Cleaner + **Native SCM Services Manager** + **Scheduled Tasks Viewer** + **Native `wevtapi.dll` Event/Crash Viewer** (AppCrash, AppHang, GPU TDR, KP41, BSOD).
  - **Expanded Native Control Panel:** Live NVML GPU watts/clocks/temp telemetry, **15-second auto-revert Display Hz switcher**, DDC/CI & `\\.\LCD` brightness, Hardware LUT Night Light, Power Plan switcher, Bluetooth radios/devices, Network DNS, and **6 WCAG-checked themes** including Windows `System` accent.
- **ShareX-Grade Native Rust Snip & Annotate Editor (`rustwin-palette.exe --snip`, `Ctrl+Shift+S`):**
  - 0.0 MiB VRAM screen/window capture with hover auto-snap, 9×9 pixel magnifier loupe + `#RRGGBB` live readout, full annotation tools (Arrow, Line, Rect, Ellipse, Pen, Highlighter, Blur, RU+EN Text, Numbered Steps + `Shift` snap), instant `Copy+PNG`, `--delay` capture timer, Pin to Screen, Native WinRT OCR, Color Picker, and Scratchpad.
- **Safe Opt-In IFEO Targets (`rustwin.exe --ifeo resmon | sndvol`):**
  - Added `resmon` (`resmon.exe` → `rustwin-hub.exe --tab processes`) and `sndvol` (`SndVol.exe` → `rustwin-hub.exe --tab audio`, stripping legacy `-f`/`-t`/`-r`/`-p` flags and numeric coordinate parameters) at clean Medium Integrity via `spawn_medium_integrity`, alongside existing opt-in `taskmgr` and `notepad`.
  - `apply-os-basis.ps1` remains strictly conservative (never hijacking `taskmgr.exe`, `msconfig.exe`, or `notepad.exe` by default).
- **CLI Version Command (`rustwin --version` / `-V` / `version`):** Reports `env!("CARGO_PKG_VERSION")` directly from the workspace manifest.

### Changed & Fixed
- **Native Hub Routing Instead of `ms-settings:` Exits:**
  - `rustwin-bar.exe` Quick Settings Bluetooth and VPN tiles now route directly to `rustwin-hub.exe --tab settings` first, falling back to `ms-settings:` only when `rustwin-hub.exe` is missing.
  - `rustwin-vram` Wi-Fi connection guidance (`os_native.rs`) now points users to `rustwin-hub.exe --tab settings` first (falling back to `ms-settings:network-wifi` only if `rustwin-hub.exe` is absent).
- **Workstation Mode Comm/Media Protection:** P-Core Shield & WDDM GPU priority respect active communication and media applications in `workstation` mode.
- **CLI Usage & Service Documentation Accuracy:** Updated `rustwin basis` help text to reflect safe opt-in IFEO (`resmon`/`sndvol`) and CUBIC TCP defaults, and clarified `WpnService`/`WpnUserService` preservation notes for Windows 11 24H2 unpackaged Win32 read-only `wpndatabase.db` access.

### Security & Reliability Hardening
- Maintained **0 external Rust crates** in `Cargo.lock` and **0.0 MiB UI VRAM** across all native Win32 surfaces.
- Preserved single audited `OpenProcess` gateway invariant (`crates/rustwin-vram/src/gpu_prio.rs`) across `rustwind` and `rustwin-vram`.
- Enforced strict `RefCell` non-aliasing discipline across all `WndProc` handlers (no borrow held across re-entrant Win32 calls).

## [0.8.0-alpha.1] — Initial Public Alpha

> **Status:** Early public alpha (`0.8.0-alpha.1`). Core architecture, zero-dependency build, security gates, and local GPU arbitration are working and tested on real Windows 11 hardware, but builds are currently unsigned and multi-machine paired benchmarks (`rustwin prove`) are still pending before `v1.0.0`.

### Added
- **Open Cross-Runtime GPU Lease Protocol (`gpu-lease/1`):** Local SDDL-hardened named pipe broker (`\\.\pipe\rustwin-os`, [docs/GPU_LEASE_PROTOCOL.md](docs/GPU_LEASE_PROTOCOL.md)) with priority preemption (`background < compute < interactive < game`), 20-second monotonic anti-flap cooldown, kernel-verified `(caller.pid, ctime)` ownership, uniform 8-lease/owner quota, and coalesced yield execution.
- **Strictly Loopback (`127.0.0.1`) Cooperative AI Runtime Adapters:** `rustwin lease runtimes` and `rustwin lease yield [--dry-run]` supporting Ollama (`:11434`, `keep_alive: 0`), ComfyUI (`:8188`, `/system_stats` verified before `/free`), LM Studio (`:1234`), and `llama-server` (`:8080`) with hard `2s` per-request / `5s` total wall-clock deadlines and byte-level chunked HTTP decoding. Auto-yield on game launch is strictly opt-in OFF by default (`gpu_lease_auto_yield = false`).
- **Atomic Win32 Job Object Process Runner (`rustwin run --lease`):** Spawns games, LLM servers, or training jobs via `CreateProcessW(..., CREATE_SUSPENDED)` -> `AssignProcessToJobObject(KILL_ON_JOB_CLOSE)` -> `ResumeThread` (0 `OpenProcess` calls, zero grandchild escape race), maintains live lease heartbeats, and handles Ctrl+C cleanly.
- **Zero-Crate GGUF v2/v3 Live VRAM "Will It Fit?" Checker (`rustwin vram fit`):** Header-only GGUF parser with strict bounds (256 B key cap, 32 MiB read budget, EOF & negative-scalar guards), GQA KV-cache estimator (`fp16` / `q8` / `q4`), live DXGI free & reclaimable desktop VRAM verdict (`FITS_NOW` / `FITS_AFTER_RECLAIM` / `PARTIAL_OFFLOAD` / `DOES_NOT_FIT` / `TELEMETRY_UNAVAILABLE`), and zero-UI-I/O Command Palette integration.
- **1-File Standalone Offline Installer (`RustWin-Setup-v0.8.0-alpha.1-win64.exe`):** Native Windows `Cabinet.dll` LZMS compression + deterministic sorted packing + pure-Rust FIPS 180-4 SHA-256 verification + PE `IMAGE_DIRECTORY_ENTRY_SECURITY` overlay support, User (`%LOCALAPPDATA%\RustWin`, no Admin) and Machine (`%ProgramFiles%\RustWin`, Admin) scopes, Start Menu `.lnk` via COM `IShellLinkW`, `PATH` sync, ARP registration, and 0-diff uninstall.
- **Native Win32 PE Resources (`.rsrc`):** Embedded icon, `VS_VERSION_INFO` (with `VS_FF_PRERELEASE` flag on alpha/rc builds), and Win11 `asInvoker` + `PerMonitorV2` manifest across all 7 binaries with zero external crates.
- **RustWin Hub (`rustwin-hub.exe`, 0.0 MiB VRAM):** Native Win32 Task Manager (Tree/Flat, per-process VRAM, Disk KB/s, 60s AA sparklines, 16×16 icons), Per-App WASAPI Audio + Mic Mixer & Output Switcher, Phone-Style Settings (5 WCAG-checked themes incl. `Daylight Studio`, `RU/EN`, DDC/CI & `\\.\LCD` brightness, Night Light `6500K–3000K`), Startup Manager (`Run`, `StartupFolder`, UWP, async XML `TaskScheduler`), Onboarding, and `F1` Hotkeys/About tab.
- **Background Control Plane (`rustwind.exe`):** Desktop VRAM & Hybrid Intel P/E-core governor (with declarative `extra_hogs` / `extra_compute` / `extra_protected` in `rustwin-os.toml`), Game-Aware 100% GPU yield, Anti-Cheat Safe Engine (`vgc`/`EAC`/`BattlEye`/`FACEIT` auto-pause + single audited `OpenProcess` gateway & live Handle Ledger), Native System Tray (`Shell_NotifyIconW` + `TaskbarCreated` auto-restore), Battery/Optimus `D3cold` guard, and `SAFE` default hotkeys (9 active bindings in clean Core).
- **Zero-VRAM Companions:** `rustwin-bar.exe` (OSD + Quick Settings Flyout), `rustwin-palette.exe` (App-First Command Palette, DWM Window Switcher, DPAPI-encrypted Clipboard Picker, calculator/unit converter, 40 ms Native WinRT Screen OCR), `rustwin-pad.exe` (fast UTF-8/UTF-16/CRLF Notepad), and `rustwin.exe` CLI (`doctor --audit`, `prove`, `lease`, `run --lease`, `vram fit`, `status`, `bench --card`, `update --check/--verify`, `drift`, `audio`, `night`, `brightness`, `clean`).

### Security & Hardening
- Zero external Rust crates in `Cargo.lock` (workspace crates only); reproducible `/Brepro` builds with full source/sysroot/userprofile `--remap-path-prefix` scrubbing.
- Strict privilege separation (`SHGetKnownFolderPath`, `GetSystemDirectoryW`, Admin-only `%ProgramData%\RustWin\elevated`, `!FILE_ATTRIBUTE_REPARSE_POINT` fail-closed guards, `LOAD_LIBRARY_SEARCH_SYSTEM32`-only dynamic DLL loads).
- Privacy & folklore controls strictly opt-in OFF by default (`clipboard_history` with Win32 DPAPI + volatile zeroing, `wpn_toast_monitor`, `high_res_timer`, `auto_standby_purge`, `auto_clean`, `gpu_lease_auto_yield`, `auto_minimize_occluded`).
- Legacy `:8777` HTTP server removed permanently; optional personal ecosystem integrations quarantined behind `--features ai-ecosystem` (OFF by default; 0 leaked strings verified by CI Gate G6).
