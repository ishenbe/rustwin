# RustWin Roadmap (`v0.8.0-alpha.1` → `v1.0.0`)

> **Core Principle:** RustWin never patches `ntoskrnl.exe`, loads zero kernel drivers, injects zero DLLs, and never disables Windows Defender or Windows Update. It provides an auditable, zero-dependency, zero-VRAM native Win32 control plane for Windows 11 GPU workstations with guaranteed 0-diff rollback.

---

## Completed in `v0.8.0-alpha.1` (Current Alpha)

- [x] **Zero-Dependency, Zero-VRAM Core (`0` external crates, `0.0 MiB` UI VRAM, `4.41 MiB` total across 7 EXEs):**
  - `rustwin-hub.exe` (`659.0 KiB`): Native Win32 Task Manager (Tree/Flat, per-process VRAM, Disk KB/s, 60s AA sparklines, 16×16 icons), Per-App WASAPI Audio + Mic Mixer & Multi-Output Switcher, Settings (5 WCAG-checked themes incl. `Daylight Studio`, `RU/EN`, DDC/CI & `\\.\LCD` laptop brightness, Night Light `6500K–3000K`), Startup Manager, Onboarding, and `F1` Hotkeys/About.
  - `rustwind.exe` (`676.5 KiB`): Desktop VRAM & Hybrid Intel P/E-Core EcoQoS Governor (with declarative `extra_hogs` / `extra_compute` / `extra_protected` in `rustwin-os.toml`), Game-Aware 100% GPU yield, Anti-Cheat Safe Engine (`vgc`/EAC/BattlEye/FACEIT auto-pause + single audited `OpenProcess` gateway & Handle Ledger), Native System Tray, Battery/`D3cold` guard, and `9` default clean-Core `SAFE` hotkeys.
  - `rustwin-bar.exe` (`513.5 KiB`), `rustwin-palette.exe` (`723.5 KiB` — App-First Command Palette, DWM Window Switcher, DPAPI-encrypted Clipboard Picker, WinRT Screen OCR, zero-UI-I/O GGUF Fit action), `rustwin-pad.exe` (`260.0 KiB`), and `rustwin.exe` (`1.23 MiB` unified CLI).
- [x] **Open `gpu-lease/1` Cross-Runtime VRAM Arbitration & Atomic Job Runner:**
  - Local SDDL-hardened named pipe (`\\.\pipe\rustwin-os`, [docs/GPU_LEASE_PROTOCOL.md](docs/GPU_LEASE_PROTOCOL.md)) with priority preemption, 20s monotonic anti-flap cooldown, kernel-verified `(caller.pid, ctime)` ownership, and uniform 8-lease/owner quota.
  - Strictly loopback (`127.0.0.1`) cooperative AI runtime adapters (`Ollama :11434`, `ComfyUI :8188`, `LM Studio :1234`, `llama-server :8080`) with hard `2s`/`5s` wall-clock deadlines and byte-level chunked HTTP decode.
  - Atomic `CreateProcessW(CREATE_SUSPENDED)` → `AssignProcessToJobObject(KILL_ON_JOB_CLOSE)` → `ResumeThread` runner (`rustwin run --lease`) with clean Ctrl+C shutdown and lease release.
- [x] **Zero-Crate GGUF v2/v3 Live VRAM Fit Checker (`rustwin vram fit`):** Header-only parser with strict safety caps, GQA KV-cache estimator, live DXGI free & reclaimable VRAM verdict, and concrete `-ngl` recommendation.
- [x] **1-File Offline Installer (`3.01 MiB` LZMS + SHA-256), `/Brepro` Reproducible Builds & CI Gates:** Automated Gate G1 (0 external crates, 1 `OpenProcess`, denylist), Gate G2 (bit-for-bit reproducibility), Gate G6 (0 leaked local/ecosystem strings), and live `windows-latest` 0-diff install → verify → uninstall E2E verification.
- [x] **Self-Falsifying Proof Harness (`rustwin prove`):** Pre-registered paired ABAB protocol ([docs/RECEIPTS_PROTOCOL.md](docs/RECEIPTS_PROTOCOL.md)).

---

## Next Milestones (`v0.9.0-beta` → `v1.0.0`)

- [ ] **Multi-Machine Paired ABAB Receipts (`rustwin prove`):** Publish reproducible paired game + local-LLM measurements across NVIDIA, AMD, and Intel GPUs + Optimus laptops on battery (zero unverified performance claims).
- [ ] **Clean-VM Visual Showcase:** Capture fresh `100%` and `175%` DPI screenshots on a clean Windows 11 VM (Dark Solar Forge + Daylight Studio Light) for `README.md`.
- [ ] **Authenticode Code Signing:** Provision open-source Authenticode + RFC 3161 timestamping (SignPath Foundation / Azure Trusted Signing) to eliminate SmartScreen *"Unknown publisher"* prompts on `v1.0.0`.
- [ ] **WinGet Public Submission (`Ishenbe.RustWin`):** Submit signed `v1.0.0` manifests (`packaging/winget/Ishenbe.RustWin*.yaml`) to `microsoft/winget-pkgs` with release SHA-256 verification.
- [ ] **Stage B Cleanup (Optional Shell Parity):** Retire remaining experimental Stage B duplicate UI surfaces once full external shell parity gates ([DOCTRINE.md](DOCTRINE.md) Law 4) are verified.
