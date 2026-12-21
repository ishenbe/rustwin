# RustWin Roadmap (`v2.3.0` & Beyond)

> **Core Principle:** RustWin never patches `ntoskrnl.exe`, loads zero kernel drivers, injects zero DLLs, and never disables Windows Defender or Windows Update. It provides an auditable, zero-dependency, pure-Win32 control plane (`0.0 MiB` process-dedicated UI VRAM; DWM still composites windows) for Windows 10 (22H2+) & Windows 11 workstations with guaranteed `0-diff` rollback.

---

## Shipped Through `v2.3.0` (Current Release)

- [x] **Zero-Dependency, Pure-Win32 Core (8 Native EXEs, `0` external crates, `+crt-static`, `Apache-2.0`):**
  - `rustwin-hub.exe`: 8-tab native Win32 Workstation Hub — Task Manager (Tree/Flat, per-process VRAM, Disk KB/s, sparklines, real Win32 icons), **Unified Plugins & Modules Hub (`Hub → Plugins`)** with 8 live module toggles, Medium-IL SHA-256-pinned Safe Local Plugins, and 91 optional curated WinGet packages across 6 packs, Per-App Notifications, WASAPI Audio & Mic Mixer, Control Panel (Dual-Look `15s` auto-revert, 6 WCAG themes, RU/EN, DDC/CI & `\\.\LCD`, Night Light, plain-language hover tooltips everywhere), Startup, System (Self-Healing Doctor v2, NVMe SMART/TRIM, BSOD `PAGEDU64`/`MDMP` parser, RAMMap, ICMP/DNS/`hosts`, Deep Autoruns, High-Confidentiality FS/USB Privacy Guard), and About (opt-in 1-click updater).
  - `rustwind.exe`: Background VRAM & Hybrid P/E-Core EcoQoS Governor, 37-app IDE/Compiler Shield, Anti-Stutter GPU-Starvation Shield, Auto-Scenes v0 (`build`/`call`), Anti-Cheat Safe Engine (single audited `OpenProcess`), Single-Daemon-Per-Session elevated takeover, Native System Tray, Battery/`D3cold` guard, `SAFE` hotkeys, and `Ctrl+Win+Esc` Panic Rescue.
  - `rustwin-bar.exe`: Dual-Look aware push-driven OSD & Quick Settings flyout (`\\.\LCD` + DDC/CI brightness, Night Light, audio output picker, mic mute, Awake/Display-Off).
  - `rustwin-palette.exe`: Command Palette (app + file search & countdown timer), ShareX-grade Snip & Annotate editor (`Ctrl+Shift+S`), DWM Window Switcher, DPAPI-encrypted Clipboard Picker, WinRT OCR, and zero-UI-I/O GGUF Fit action.
  - `rustwin-mcp.exe`: 18-tool local stdio JSON-RPC 2.0 MCP server with fail-closed Taint-Barrier, Immutable Control Plane Guard, Win32 AppContainer Sandbox (`CapabilityCount = 0`), HMAC Capability Leases (`cap-lease/1`), OS-level AI `Diff / Receipt / Undo` (`ai-receipt/1`), and `atlas/1` verification.
  - `rustwin-pad.exe`, `rustwin-setup.exe` (1-file LZMS + SHA-256 Dual-Look installer, in-setup `Restore Windows`, owned-manifest `0-diff` uninstall), and `rustwin.exe` (unified native CLI + opt-in HTTPS/SHA-256 updater).
- [x] **Open `gpu-lease/1` Cross-Runtime VRAM Arbitration & 0-Crate GGUF Fit Checker:**
  - SDDL-hardened named pipe (`\\.\pipe\rustwin-os`, [docs/GPU_LEASE_PROTOCOL.md](docs/GPU_LEASE_PROTOCOL.md)), priority preemption, kernel-verified `(caller.pid, ctime)` ownership, strictly loopback (`127.0.0.1`) cooperative local AI adapters, atomic `JobObject` runner (`rustwin run --lease`), and header-only GGUF v2/v3 live DXGI VRAM fit checker (`rustwin vram fit`).
- [x] **Windows 10 (22H2+) & Windows 11 Compatibility, Formal Proofs & Automated CI Gates:**
  - Gate G1 (`0` external crates, `1` audited `OpenProcess`, denylist), Gate G2 (`/Brepro` bit-for-bit reproducibility on `rustwind.exe`), Gate G6 (binary hygiene across all 8 EXEs), Gate G7 (`+crt-static` + PE LoadConfig `DependentLoadFlags == 0x0800`), **15 Amazon Kani CBMC proofs** across 4 suites, parallel `win10-compat-smoke` CI job (`windows-2022`, NT Build `20348 < 22000`), and automated `0-diff` install → upgrade → uninstall E2E.
- [x] **Self-Falsifying Proof Harness (`rustwin prove`):** Pre-registered paired ABAB benchmark protocol ([docs/RECEIPTS_PROTOCOL.md](docs/RECEIPTS_PROTOCOL.md)).

---

## Upcoming Milestones (`v2.3.x` & Beyond)

- [ ] **Authenticode Code Signing (SignPath Foundation):** Complete pending SignPath Foundation OSS onboarding to sign CI-built official releases and remove Windows SmartScreen *"Unknown publisher"* prompts ([CODE_SIGNING_POLICY.md](CODE_SIGNING_POLICY.md)).
- [ ] **WinGet Public Submission (`Ishenbe.RustWin`):** Submit verified manifests (`packaging/winget/Ishenbe.RustWin*.yaml`) to `microsoft/winget-pkgs` with release SHA-256 verification once signing is active.
- [ ] **Multi-Machine Paired ABAB Receipts (`rustwin prove`):** Publish reproducible paired game + local-LLM measurements across NVIDIA, AMD, and Intel GPUs + Optimus laptops on battery (zero unverified performance claims).
- [ ] **Consumer Windows 10 22H2 Hardware Verification:** Expand real-hardware community testing across desktop audio routing, monitor DDC/CI firmware quirks, and WinGet edge cases beyond `windows-2022` CI smoke coverage.
- [ ] **Optional Pure-Rust Outbound WFP Firewall Companion:** Low-memory, zero-telemetry Windows Filtering Platform per-process rule daemon (`Apache-2.0`, strictly opt-in).
- [ ] **Legacy Stage B Surface Retirement:** Clean up remaining unused experimental Stage B duplicate UI paths while keeping Stage A default (`Familiar Windows` / `Full RustWin OS`) lean and audited.
