# Code Signing Policy

This policy defines how official Windows binaries of **RustWin** (`https://github.com/ishenbe/rustwin`) are built, verified, and signed.

## Status & Signing Service
- **Current status (`v0.8.0-alpha.1`):** Binaries are currently **unsigned** while our open-source application is submitted to the **SignPath Foundation** (`https://signpath.org/open-source`).
- **Target free OSS signing service:** Once approved, free code signing will be provided by [SignPath.io](https://signpath.io), with certificates issued by the **SignPath Foundation**.
- Every release ships with `SHA256SUMS.txt` verifiable offline via `rustwin update --verify <file> <sha256>`.

## What Gets Signed
Signing applies strictly to official **Stage A Clean Core** binaries built from tagged commits in `https://github.com/ishenbe/rustwin` (**0 external Rust crates** in `Cargo.lock`, MIT license):
- `RustWin-Setup-v*-win64.exe` (1-file self-extracting LZMS + SHA-256 installer)
- `rustwin.exe`, `rustwind.exe`, `rustwin-bar.exe`, `rustwin-hub.exe`, `rustwin-palette.exe`, `rustwin-pad.exe`, `rustwin-setup.exe`

Unrelated third-party tools, closed-source components, and experimental external shells are never submitted under this signing identity.

## Build Provenance & Security Gates
All official release artifacts are compiled exclusively on unmodified public GitHub Actions `windows-latest` runners (`.github/workflows/ci.yml`), never uploaded from local developer machines. Every release build must pass:
1. **Gate G1:** 0 external crates in `Cargo.lock`, exactly 1 audited `OpenProcess` gateway (`crates/rustwin-vram/src/gpu_prio.rs`), 0 denylist hits.
2. **Gate G2:** Bit-for-bit reproducible `/Brepro` rebuild verification on `rustwind.exe`.
3. **Gate G6:** Binary hygiene scan confirming 0 leaked local paths or disabled opt-in strings across all 7 EXEs.
4. **0-Diff E2E Gate:** Automated silent install → CLI verify → 0-diff uninstall on `windows-latest`.

## Team Roles & Accountability
- **Committers, Reviewers & Approvers:** `@ishenbe` (project owner/maintainer; MFA enforced on GitHub and SignPath).
- All signing requests require explicit maintainer approval tied to a public tagged commit and a green GitHub Actions run.

## Privacy Policy
This program will not transfer any information to other networked systems unless specifically requested by the user or the person installing or operating it.

- Zero background telemetry, zero analytics, zero automatic update phone-home.
- Optional local AI runtime adapters (`rustwin lease yield`) connect strictly to hardcoded `127.0.0.1` loopback addresses only.

## Reporting Issues
To report a security vulnerability or suspected binary tampering, use GitHub Private Vulnerability Reporting on `https://github.com/ishenbe/rustwin` (see [SECURITY.md](SECURITY.md)) or open an issue at `https://github.com/ishenbe/rustwin/issues`.
