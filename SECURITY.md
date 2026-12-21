# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `2.3.x` | ✅ Yes |
| `2.2.x` | ✅ Yes |
| `< 2.2.0` | ❌ No (upgrade to latest `2.3.x`) |

## Scope & Threat Model

**RustWin OS (`Stage A Core`, Apache-2.0)** is a native Win32/NT control plane for Windows 10 (22H2+) and Windows 11 built with **0 external Rust crates**, **0 kernel drivers**, **0 dynamic VC++ CRT imports (`+crt-static`)**, and **0 telemetry**.

### Core Security & Privacy Guarantees
1. **Zero-Telemetry Guarantee:**
   - Zero analytics, zero background network beacons, zero automatic update phone-home, and zero network listeners.
   - Network requests to `api.github.com` / `github.com` / `*.githubusercontent.com` occur strictly on explicit user-triggered update checks (`rustwin update --check-online` / `--apply` or Hub/tray update actions).
   - Local IPC (`\\.\pipe\rustwin-os`) is restricted via an explicit SDDL DACL to the current user SID, Administrators, and SYSTEM. Optional local AI adapters (`rustwin lease yield`) connect only to hardcoded `127.0.0.1`, and `rustwin-mcp.exe` operates strictly over local stdio JSON-RPC.
   - Opt-in features (`clipboard_history`, `wpn_toast_monitor`, `high_res_timer`, `auto_standby_purge`, `auto_clean`) are OFF by default; clipboard records are encrypted to the current user SID via Win32 DPAPI with volatile zeroization before free.
2. **Single Audited `OpenProcess` Surface (CI Gate G1):**
   - RustWin links zero DLL-injection APIs (`WriteProcessMemory`, `CreateRemoteThread`) and loads zero kernel drivers.
   - Exactly **1** `OpenProcess` FFI gateway exists across `rustwind` and `rustwin-vram` (`crates/rustwin-vram/src/gpu_prio.rs::audited_open_process`), enforced structurally by CI Gate G1.
   - Mutating handles (`PROCESS_SET_INFORMATION` / `SET_QUOTA` / `TERMINATE`) are blocked on anti-cheat processes before opening, cross-checked via `QueryFullProcessImageNameW`, and auditable live with `rustwin doctor --audit`.
3. **Privilege Separation, Reparse-Point Defense, Plugins & System32 Hardening:**
   - User-scope installs (`%LOCALAPPDATA%\RustWin`) run at Medium IL; elevated `rustwin-setup.exe` refuses `--scope user` fail-closed.
   - Safe Local Plugins (`%LOCALAPPDATA%\RustWin\plugins\*.toml`) are Medium-IL only (disabled when elevated), OFF by default with SHA-256 consent pinning, restricted to local executables without shell/script execution, and protected from MCP writes by `ImmutableControlPlaneGuard`.
   - Every install, uninstall, backup, and log write checks `!FILE_ATTRIBUTE_REPARSE_POINT` fail-closed across the path chain.
   - All 8 release binaries enforce PE LoadConfig `DependentLoadFlags == 0x0800` (`LOAD_LIBRARY_SEARCH_SYSTEM32`, verified by CI Gate G7) and dynamic system DLL loads enforce `LOAD_LIBRARY_SEARCH_SYSTEM32`.
   - `RustWin-Setup-v*-win64.exe` verifies an embedded FIPS 180-4 SHA-256 digest before LZMS extraction and can be verified before installation using native PowerShell `Get-FileHash .\RustWin-Setup-v2.3.0-win64.exe -Algorithm SHA256` against `SHA256SUMS.txt` (or `rustwin update --verify <file> <sha256>`).

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.
- Use GitHub **Private Vulnerability Reporting** (`Security` -> `Advisories` -> `Report a vulnerability`) on `https://github.com/ishenbe/rustwin`.
- Include reproduction steps, Windows 10/11 build (`winver`), privilege level (Medium IL vs Administrator), RustWin version, and affected file/line if known.
- Target initial acknowledgement: within **48 hours**.
