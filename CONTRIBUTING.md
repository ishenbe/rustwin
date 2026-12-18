# Contributing to RustWin

Thank you for helping make **RustWin** faster, safer, and verifiable on real Windows 11 GPU workstations.

## Ground Rules (Read `DOCTRINE.md` First)
1. **Zero external Rust crates in Core:** `Cargo.lock` must contain workspace crates only. All Win32/NT/DXGI/COM/DPAPI calls stay self-contained and auditable.
2. **0.0 MiB UI VRAM:** Core GUI surfaces use Win32 GDI + 32bpp DIBs only (no D3D/WebView2/Electron in Core).
3. **Zero kernel drivers, zero DLL injection, zero Defender/Update tampering:** Never add `WriteProcessMemory`, `CreateRemoteThread`, kernel drivers, or Defender/Appx debloat scripts.
4. **Non-aliasing `WndProc`:** Keep window state inside `RefCell` / atomics and drop borrows before any re-entrant Win32 call (`DestroyWindow`, `ShowWindow`, `TrackPopupMenu`, `DefWindowProcW`).
5. **Prove every performance claim:** Performance PRs must follow [docs/RECEIPTS_PROTOCOL.md](docs/RECEIPTS_PROTOCOL.md) (interleaved ABAB `n >= 4`, thresholds fixed before runs, raw receipts attached).

## Local Checks Before Opening a PR
```powershell
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --locked
cargo test --workspace --all-features --locked
```

## Reporting Bugs
Please attach the output of:
```powershell
rustwin doctor
rustwin doctor --audit
```
and note your Windows 11 build (`winver`), GPU model, display DPI, and whether you run Stage A (default) or Stage B.
