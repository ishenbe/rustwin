# Security Policy

## Scope & Threat Model

RustWin OS (`Stage A Core`) is a native Win32/NT Windows 11 desktop utility suite built with **zero external Rust crates**, **zero kernel drivers**, and **zero telemetry**.

### Core Security Invariants
1. **Strict Privilege Separation (LPE Protection):**
   - **User Scope (`%LOCALAPPDATA%\RustWin`):** Runs strictly at Medium Integrity (no Administrator rights). `rustwin-setup.exe` fail-closed refuses to install or uninstall into user-writable `%LOCALAPPDATA%` when running elevated.
   - **Machine Scope (`%ProgramFiles%\RustWin`):** Requires Administrator elevation (High IL) and resolves system folders via Win32 `SHGetKnownFolderPath` + `GetSystemDirectoryW` rather than untrusted environment variables.
   - When elevated, `rustwin-vram` ignores user-writable `RUSTWIN_HOME` / `RUSTYFILES_CONFIG_DIR` overrides and redirects elevated crash dumps to `%ProgramData%\RustWin\crashes`.
2. **NTFS Junction & Reparse-Point Defense:**
   - Every install, uninstall, backup, and crash-log write verifies `!FILE_ATTRIBUTE_REPARSE_POINT` fail-closed on target paths and parent directories.
3. **Local-Only IPC (`\\.\pipe\rustwin-os`):**
   - Named pipe uses an explicit SDDL DACL restricted to the current user SID, Administrators, and SYSTEM (`0` network listeners — legacy `:8777` HTTP web UI permanently removed).
   - Unprivileged Medium-IL clients cannot issue privileged control commands (such as `daemon.stop`) to an elevated daemon.
4. **Anti-Cheat Design Invariants & Single Audited Handle Ledger:**
   - RustWin links zero DLL-injection APIs (`WriteProcessMemory`, `CreateRemoteThread`) and loads zero kernel drivers.
   - Every `OpenProcess` call in `rustwind` and `rustwin-vram` routes through one audited gateway (`crates/rustwin-vram/src/gpu_prio.rs::audited_open_process`) — zero other `OpenProcess` FFI imports exist in the daemon or core library. Mutating handles (`PROCESS_SET_INFORMATION` / `SET_QUOTA` / `TERMINATE`) are refused on known anti-cheat processes before calling `OpenProcess`, verified on opened handles via `QueryFullProcessImageNameW`, and live counters are exposed via `rustwin doctor --audit` (which returns `UNVERIFIED` / exit 1 if the daemon is offline or outdated).
   - When Vanguard (`vgc`), Easy Anti-Cheat, BattlEye (`BEService` / `BEService_x64`), FACEIT, EA AntiCheat, GameGuard, XIGNCODE3, or ACE is detected, `rustwind` automatically pauses optional hooks, working-set trimming, and Standby List purging.
5. **Privacy by Default, System32 DLL Hardening & DPAPI Encryption:**
   - Clipboard history & pins (`clipboard_history`), WPN toast monitoring (`wpn_toast_monitor`), 0.5 ms kernel timer (`high_res_timer`), Standby List relief (`auto_standby_purge`), and scheduled cache cleanup (`auto_clean`) are all **OFF by default** (strictly opt-in). When clipboard history/pins are used, records are encrypted to the current Windows user SID via Win32 DPAPI (`crypt32.dll`, `CryptProtectData`) with volatile buffer zeroing before `LocalFree`, and legacy plaintext `.tsv` files are migrated & removed on daemon startup.
   - Dynamic system DLL loads (`nvml.dll`, `combase.dll`, `msftedit.dll`, `dbghelp.dll`, `winsqlite3.dll`) strictly enforce `LOAD_LIBRARY_SEARCH_SYSTEM32` without trusting `%ProgramFiles%` or other environment variables.
   - RustWin never scans arbitrary fixed-drive roots (`X:\Tools`) for executables and never modifies Windows Defender or Windows Update policies.
6. **1-File Installer Integrity (`RWPK0001`):**
   - `RustWin-Setup-v*-win64.exe` verifies a pure-Rust FIPS 180-4 SHA-256 digest of its LZMS payload before decompression, enforces strict path-traversal / DOS-device / zip-bomb caps, and parses PE `IMAGE_DIRECTORY_ENTRY_SECURITY` so payloads remain valid after Authenticode signing.

## Code Signing & SmartScreen Status

Public `v0.8.0-alpha.1` alpha builds are unsigned while open-source Authenticode signing is being evaluated for future `v1.0` releases. Windows SmartScreen may show *"Unknown publisher"* on unsigned alpha downloads. You can always:
- Verify binary hashes against `SHA256SUMS.txt` (`rustwin update --verify <file> <sha256>`), or
- Build directly from source in ~30 seconds with `cargo build --release --workspace --locked` (**0 external crates**).

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.
- Use GitHub **Private Vulnerability Reporting** (Security → Advisories → *Report a vulnerability*) on `https://github.com/ishenbe/rustwin`.
- Include reproduction steps, Windows 11 build number, privilege level (Medium IL vs Admin), and affected file/line if known.
- Target acknowledgement: within 48 hours.
