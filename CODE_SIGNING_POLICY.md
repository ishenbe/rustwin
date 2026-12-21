# Code Signing Policy

This policy defines how official Windows binaries of **RustWin** (`https://github.com/ishenbe/rustwin`) are built, verified, and signed.

## Status & Signing Service
- **Current status (`v2.3.0`):** Official release binaries are currently **unsigned** while free open-source Authenticode signing via the **SignPath Foundation** (`https://signpath.org/open-source`) is **applied / pending onboarding**. All official release artifacts are compiled cleanly on unmodified public GitHub Actions `windows-latest` runners.
- **Planned OSS signing service:** Once SignPath Foundation onboarding is approved and completed, free open-source code signing certificates will be issued by the **SignPath Foundation** and delivered through [SignPath.io](https://signpath.io).
- **Pre-install & updater verification:** Until signing is active, Windows SmartScreen may display an *"Unknown publisher"* warning. Every release ships with `SHA256SUMS.txt` verifiable before installation via native PowerShell:
  ```powershell
  Get-FileHash .\RustWin-Setup-v2.3.0-win64.exe -Algorithm SHA256
  ```
  as well as offline via `rustwin update --verify <file> <sha256>`, and verified automatically (fail-closed) by the opt-in manual updater (`rustwin update --check-online` / `--apply` or Hub `About -> Check for Updates`).

## What Will Be Signed
Signing applies strictly to official **Stage A Clean Core** binaries built from tagged commits in `https://github.com/ishenbe/rustwin` (**0 external Rust crates** in `Cargo.lock`, **Apache-2.0** license, static VC++ CRT `+crt-static`):
- `RustWin-Setup-v*-win64.exe` (1-file self-extracting LZMS + SHA-256 installer)
- All **8** core executables: `rustwin.exe`, `rustwind.exe`, `rustwin-bar.exe`, `rustwin-hub.exe`, `rustwin-palette.exe`, `rustwin-pad.exe`, `rustwin-setup.exe`, `rustwin-mcp.exe`

Unrelated third-party tools, closed-source components, and experimental external shells are never submitted under this signing identity.

## Build Provenance & Security Gates
All official release artifacts are compiled exclusively on unmodified public GitHub Actions `windows-latest` runners (`.github/workflows/ci.yml`), never uploaded from local developer machines. Every release build must pass:
1. **Gate G1:** 0 external crates in `Cargo.lock`, exactly 1 audited `OpenProcess` gateway (`crates/rustwin-vram/src/gpu_prio.rs`), 0 denylist hits.
2. **Gate G2:** Bit-for-bit reproducible `/Brepro` rebuild verification in CI on `rustwind.exe`.
3. **Gate G6:** Binary hygiene scan confirming 0 leaked local paths or disabled opt-in strings across all 8 EXEs.
4. **Gate G7:** Static CRT & DLL-planting guard confirming 0 dynamic `VCRUNTIME140` imports (`-C target-feature=+crt-static`) and PE LoadConfig `DependentLoadFlags == 0x0800` across all 8 EXEs.
5. **0-Diff E2E Gate:** Automated silent install → upgrade → CLI verify → 0-diff uninstall on `windows-latest`.
6. **Non-Win11 Smoke Gate:** Parallel `win10-compat-smoke` job on `windows-2022` (NT Build `20348 < 22000`) verifying workspace tests, Gate G7, CLI/MCP smoke, and offscreen GDI renders.

## Team Roles & Accountability
- **Committers, Reviewers & Approvers:** `@ishenbe` (project owner/maintainer; MFA enforced on GitHub and SignPath).
- Once SignPath onboarding completes, all signing requests will require explicit maintainer approval tied to a public tagged commit and a green GitHub Actions run.

## Privacy Policy
This program will not transfer any information to other networked systems unless specifically requested by the user or the person installing or operating it.

- Zero background telemetry, zero analytics, zero automatic background update phone-home. Network requests to `https://api.github.com` / `https://github.com` / `*.githubusercontent.com` occur strictly on explicit manual user action (`rustwin update --check-online` / `--apply`, clicking **Check for Updates** in RustWin Hub, or selecting **Check for Updates...** in the tray menu).
- Optional local AI runtime adapters (`rustwin lease yield`) and local MCP server (`rustwin-mcp.exe`) operate strictly over local stdio or hardcoded `127.0.0.1` loopback addresses only.

## Reporting Issues
To report a security vulnerability or suspected binary tampering, use GitHub Private Vulnerability Reporting on `https://github.com/ishenbe/rustwin` (see [SECURITY.md](SECURITY.md)) or open an issue at `https://github.com/ishenbe/rustwin/issues`.
