# Changelog

All notable changes to **RustWin** are documented in this file.

## [Unreleased]

## [2.4.2] - 2027-01-01

### Added
- **Elevated `Alt+Tab` UIPI Bridge (`rustwind`):** Bridges `Alt+Tab` / `Alt+\`` chords cleanly when an elevated (High-IL) window such as Administrator PowerShell or Task Manager has foreground, preventing Windows UIPI from splitting input between native Windows Task Switching and a Medium-IL dock switcher. Uses session-scoped named-pipe verification anchored to the live `RustyfilesDockSystem` PID (`SECURITY_ANONYMOUS` SQOS, 200 ms overlapped I/O + `CancelIoEx`, `AllowSetForegroundWindow`), strict `(pid, bridge_id, ev_seq)` FIFO framing, zero-DWM zero-alloc fullscreen stand-down inside `WH_KEYBOARD_LL`, 1-second GPUI UI heartbeat fail-open, `kbd.bridge_close` local-close synchronization, hook-stream `Ctrl`/`Shift`/`AltGr` tracking, and secure-desktop stuck-key recovery.
- **Stage-A Dock Survival Watchdog & Stuck-AutoHide Taskbar Rescue (`rustwind`):** Monitors the Stage-A `RustyfilesDockSystem` window, performs bounded crash recovery with graceful fallback to the Windows taskbar, and rescues stuck Windows taskbar AutoHide state cleanly (suspended automatically during `stock` mode, anti-cheat, or maintenance).

### Changed & Fixed
- **Snip & Annotate 4K Performance & Hotkey Safety (`rustwin-palette`, `rustwin-vram`, `rustwind`, `rustwin-hub`):**
  - Permanently removed `Ctrl+Shift+S` from Snip & Annotate so Save As works universally across all applications (`PrintScreen` / `Win+Shift+Alt+S` remain active).
  - Replaced `BitBlt(SRCCOPY | CAPTUREBLT)` with plain `SRCCOPY` + `GdiFlush()` in `winrt_ocr::capture_screen_bgra`, avoiding cold DWM readback stalls on 4K displays, deferred legacy clipboard migration past `--snip` startup, and switched `snip_editor` to cached dimmed surfaces + clipped dirty-rect compositing and faster CRC32/Adler32 PNG export.
- **Handle Ledger Compliance (`rustwind`):** Routed `kbd_hook.rs` process elevation and image checks through the single audited `gpu_prio::audited_open_process` gateway (preserving CI Gate G1's 1-`OpenProcess` invariant).

> Verified by full workspace unit tests (760 default / 779 `--all-features`), strict `clippy -D warnings`, reproducible `/Brepro` release build & Gates G1/G2/G6/G7, multi-round independent clean-context diff audits, and live elevated-console `Alt+Tab` verification on Windows 11. Clean-machine CI E2E and `windows-2022` smoke are verified on GitHub Actions.

## [2.4.1] - 2026-12-28

### Added
- **NVMe Anti-Freeze Storage Guard (`rustwind`):** 3-layer storage stall resilience for workstations on QLC NVMe SSDs: non-blocking `AsyncTelemetryWriter` with live disk-stall detection (`current_disk_stall_ms()`), Stage-1 proactive `IoPriority::VeryLow` + `PagePriority::VeryLow` clamping for runaway background writers (`>= 25 MiB/s`, or `>= 8 MiB/s` under disk latency/pressure), and Stage-2 4-second single-handle verified pause via an independent zero-disk-I/O high-priority `ResumeWatchdog` (guaranteed resume on foreground transition, `panic::set_hook`, `Ctrl+C`, `WM_ENDSESSION`, and RAM-only `REG_OPTION_VOLATILE` startup recovery).
- **Physical-Disk Storage Headroom Check (`rustwin doctor`, `rustwind`):** Deduplicates local NTFS volumes by volume GUID (`GetVolumeNameForVolumeMountPointW`) and groups partitions by physical `DiskNumber` (`IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS`), warning at `>= 85%` physical SSD usage (QLC pSLC cache collapse risk) without being masked by virtual cloud drives or `subst` aliases.

### Fixed
- **Mouse Hook Isolation (`rustwin-bar`):** Moved `WH_MOUSE_LL` onto a dedicated `THREAD_PRIORITY_HIGHEST` zero-disk-I/O thread with clean `JoinHandle` teardown, `SeqCst` handshake, automatic retry after UAC/secure desktop, and full `UnhookWindowsHookEx` whenever RustyFiles Dock, fullscreen apps, or `stock` mode are active — preventing disk stalls from freezing the system mouse cursor.
- **Interactive Doctor `KeyboardInput` / `ForegroundLockTimeout` Repair (`rustwin-hub`, `rustwin-vram`):** Non-admin `KeyboardInput` repairs now execute directly inside interactive Medium-IL `rustwin-hub` (instead of background elevated `rustwind` where Win32k ignores `SPI_SETFOREGROUNDLOCKTIMEOUT`); when `TextInputManagementService` requires elevation, Hub first resets and journals `ForegroundLockTimeout` locally before elevated service recovery; `reset_foreground_lock_timeout_ms(ms)` now enforces exact read-back equality (`after == ms`, fail-closed).
- **Handle Ledger & Anti-Cheat Hardening (`gpu_prio`):** Enforced unconditional post-open `QueryFullProcessImageNameW` verification on every mutating `audited_open_process` call (closing PID-reuse TOCTOU) and accounted `PROCESS_SUSPEND_RESUME` under mutating handles.

> Verified by unit tests (743 default / 762 `--all-features`), strict `clippy -D warnings`, reproducible release build & Gates G1/G2/G6/G7, live `rustwin doctor`, and 2 rounds of independent clean-context diff audit. Live Stage-2 pause under an induced NVMe stall and clean-machine CI E2E are verified on CI / post-deploy.

## [2.4.0] - 2026-12-28

### Added
- **Full Reinstall & Settings Bundle:** Setup offers a full reinstall over an existing copy (stops RustWin processes, replaces binaries, registers the elevated service, cleans leftover per-user installs while keeping settings). Settings can be exported to and imported from one file (`rustwin settings export|import`, Hub About page).
- **Native Taskbar Context Menu (`rustwin-bar`):** Right-clicking empty Windows taskbar glass (`Shell_TrayWnd` / `Shell_SecondaryTrayWnd`) or empty bar wings opens a native Win32 RustWin menu (Task Manager, System Settings, Network/VPN/BT/Fonts, Audio, Doctor, Quick Settings, Theme Toggle, plus opt-in Windows Taskbar Settings), using a lock-free `WH_MOUSE_LL` that subtracts Start, app icons, Widgets, tray icons, and visible wings.
- **Hub Connectivity, Env Vars & Native Font Manager (`rustwin-hub`, `rustwin fonts`):** Added the `Net, Env & Fonts` Tools section (`--tab connectivity|wifi|bluetooth|vpn|fonts|env`) with native `wlanapi.dll` Wi-Fi, Bluetooth, RAS/TUN VPN, User/System environment variables, and COM `IFileOpenDialog` font installation (`rustwin fonts list|open|install|uninstall`).
- **Quick Settings Native BT / VPN / Wi-Fi Menus (`rustwin-bar`):** Native `TrackPopupMenu` flyouts for Bluetooth discoverability/devices, RAS VPN connect/disconnect, and Wi-Fi profiles directly from Quick Settings, plus everyday service pills on the left wing (virtual desktops moved to opt-in toggle).
- **Zero-Injection `#32770` File Dialog Quick-Jump (`Win+Alt+F`):** Navigate standard Open/Save dialogs (including Win10/11 `IFileSaveDialog` `FloatNotifySink` edit boxes) to recent/bookmarked folders from `rustwin-palette` without DLL injection.
- **Native Rust RustyFiles Theme Sync (`rustwin look`):** Pure-Rust theme/preset sync (`os_mode.rs`) with Medium-IL worker delegation, mutex + reparse-point checks, and legacy `.json` preset migration, replacing the PowerShell `theme-sync-hook.ps1`.
- **Archive/PKG Inspector & Dead-AppX Healing:** Pure-Rust XAR/`.pkg` inspector (`pkg_xar.rs`), `rustwin pad --register --heal-dead-appx` recovery for broken Windows Notepad/Paint/Photos AppX associations, and 16+ Settings intents routed to native RustWin Hub / Palette tabs.
- **GGUF / VRAM Diagnostics & MCP Setup Improvements:** Expanded GGUF model fit parser (`gguf.rs`) and `rustwin mcp-setup` safety checks.

### Changed & Fixed
- In-app updates open the setup window instead of replacing files silently (updating from `2.4.0-beta.4` or older still uses the old silent path; run the downloaded installer once).
- Hardened `Gate G6` binary hygiene scan in CI to case-insensitive ASCII checks across all 8 clean Core EXEs.
- Fixed cold-start `System -> Services` scan in Hub, non-blocking Medium-IL GUI launch for `rustwin fonts open` / `rustwin clip ui`, and `144 DPI` Russian button layout in Hub Tools.

> Verified by unit tests (738 default / 757 `--all-features`), strict `clippy -D warnings`, Gates G1/G2/G6/G7, 144 DPI offscreen GDI renders, and dual independent code audits. Clean-machine full reinstall E2E and live interactive hotkeys are verified on CI / post-deploy.

## [2.4.0-beta.4] - 2026-12-25 (Public Beta)

- App removal is opt-in and says that app data is deleted; Mail and Calendar is no longer removed (it cannot be reinstalled).
- Elevated steps use a fixed PowerShell module path and lock down the daemon state folders; uninstall reverts machine-wide debloat policies.
- Uninstall of an all-users install stops the elevated service itself; restore no longer deletes a shell setting RustWin did not write; the Windows Update repair restarts the services it stopped.

> Verified by unit tests and CI only. The UAC prompt, inbox-app removal and the RustyFiles download have not yet been run end to end on a clean machine.

- `rustwin restore` now also undoes `rustwin trim` and journaled `rustwin debloat` values.
- Apps selected in setup are queued for machine-wide installs too.
- README: stated when Standby purge, the 15-second auto-revert and theme sync actually apply.

### Added
- Installer options to remove Microsoft inbox apps (per user, journaled) and to install RustyFiles as the default file manager; CLI `rustwin inbox-apps` and `rustwin filemanager`.
- A double-clicked installer asks for Administrator rights; an all-users install registers the elevated supervisor task.

### Fixed
- Uninstall no longer deletes rollback snapshots when `rustwin restore` fails (`--force` overrides).
- "Restore Windows" reports failed steps instead of always reporting success.
- The done screen no longer claims the background service was verified when it did not answer.

## [2.4.0-beta.3] - 2026-12-22 (Public Beta)

> **Status:** **Public Beta (`v2.4.0-beta.3`).** Major emergency resilience release: adds an automatic **2-Stage RAM & Commit OOM Survival Guard** in `rustwind` (prevents `dwm.exe 0xc00001ad` freezes), **2 zero-admin Emergency Doctor v2 cards** (**Keyboard/Input Rescue** & **GPU/WARP/RAM Rescue**), seamless **1-click Medium-IL repairs** via elevated `rustwind` IPC + automatic UAC fallback, **never-block Windows reboot** across Hub/Bar/Pad, prominent **Mic** status next to Volume, and removes accidental **"Exit RustWin"** from the System Tray menu.

### Added & Fixed
- **Automatic Emergency RAM / Commit Survival Guard (`nt_basis.rs`, `rustwind/src/main.rs`, `rustwin-cli`):**
  - Added `query_commit_memory_status()` (`ullAvailPageFile` / `ullTotalPageFile` + physical RAM) and a 2-stage automatic guard (`Stage1Relief` at >=90% commit / >=92% RAM; `Stage2Survival` at >=95% commit / <1024 MiB commit / <768 MiB RAM) that purges Standby & Modified lists, yields active local AI `gpu-lease/1` leases, trims allowlisted background browser/Electron/WebView2 working sets, emits urgent OSD warnings, and exposes `rustwin ram-rescue` + `"ram.emergency_rescue"` IPC.
- **Zero-Admin Emergency Doctor v2 & Medium-IL Click Fixes (`doctor.rs`, `rustwind`, `rustwin-hub`, `subsystems.rs`):**
  - Added **`Keyboard, Input & Focus Rescue` (`input`)** (releases stuck Shift/Ctrl/Alt/Win modifiers via `SendInput`, resets FilterKeys/StickyKeys, restarts `ctfmon.exe`, clears classic `AltTabSettings=1`, reloads `rustwind` hotkeys) and **`GPU / WARP & Emergency RAM` (`gpu_ram`)** at the top of Doctor v2 (8 cards total).
  - Routed `doctor.repair`, `ram.emergency_rescue`, `sys.set_dns`, and `sys.power_reboot` over strictly-allowlisted elevated `rustwind` IPC with automatic 1-click UAC `runas` fallback when Supervisor is User-scope — eliminating *"Administrator required"* dead-ends from Medium-IL Hub.
  - Added `look_sync_in_flight` click debounce on `QuickToggleWinTheme` / `switch_look_mode` so rapid theme clicks never queue competing processes.
- **Never-Block Reboot, Tray Hardening & Prominent Mic Controls (`rustwin-pad`, `rustwin-hub`, `rustwin-bar`, `tray_icon.rs`, `os_native.rs`, `rustwin-palette`):**
  - `rustwin-pad` atomically auto-saves unsaved text to `%LOCALAPPDATA%\RustWin\data\pad-recovery.txt` on `WM_QUERYENDSESSION` and always returns `1`; Hub & Bar explicitly handle `WM_QUERYENDSESSION => 1`; `os_native::execute_power_action` adds `System32\shutdown.exe /r /t 0 /f` fallback.
  - Removed accidental **"Exit RustWin"** (`CMD_EXIT`) from System Tray menu (stop intentionally via Task Manager `Ctrl+Alt+Del` or `rustwin daemon stop`); added mouse-only **Emergency Doctor & Keyboard Fix**, **Emergency RAM Rescue**, and **Restart PC...** at the top of the tray menu.
  - Added prominent **Mic** status buttons right next to Volume in `rustwin-bar` wings & Quick Settings, 1-click **`RAM`** rescue in Quick Settings, and `>fix-keyboard` / `>ram-rescue` / `>reboot` in Command Palette.

---

## [2.4.0-beta.2] - 2026-12-22 (Public Beta)

> **Status:** **Public Beta (`v2.4.0-beta.2`).** Upgrades the 1-click **Original Windows ↔ RustWin** switch so Windows DWM accent/titlebars, wallpaper, desktop panels, classic Windows Shell Stock Icons (`SHGetStockIconInfo`), and companion file managers all transform together in 1 click.

### Fixed & Improved
- **True Full-System Original Windows Restoration (`theme_os.rs`, `os_mode.rs`, `win_visual.rs`, `doctor.rs`):**
  - `rollback_os_theme()` now automatically cleans up residual Solar Forge amber DWM accents (`0xFF289AD9` / `0xFF23A6F5` / `0xFF35ADF6`) and `cosmic-carbon\hero.jpg` wallpaper **even when `rustwin-theme-snapshot.tsv` is absent**, resetting DWM to authentic Windows 10/11 Blue `#0078D4` with neutral titlebars (`ColorPrevalence = 0`) and broadcasting `WM_SETTINGCHANGE` (`ImmersiveColorSet`, `WindowsThemeElement`) to refresh all open windows immediately.
  - Guarded `apply_sovereignty_hkcu` so `DWM\ColorPrevalence` stays `0` whenever an amber accent is active (no harsh orange titlebars on standard Windows dialogs).
  - Added **`rustwin look toggle`** and a safe, non-reparse, Medium-IL companion theme sync hook (`%LOCALAPPDATA%\RustWin\theme-sync-hook.ps1`) so external file managers and desktop panels switch in lockstep with RustWin.
- **Full 1-Click Look Toggle & Classic Windows Shell Stock Icons (`rustwin-hub`, `rustwin-bar`, `rustwind`, `rustwin-palette`):**
  - Wired Hub header **`Windows Look` / `RustWin Look`**, System Tray, and Command Palette **`>theme`** to trigger full `rustwin look classic ↔ full` transitions (with `WM_APP_LOOK_SYNC_DONE` + `WM_RELOAD_LOOK` live repaint across Hub, wings, and Quick Settings).
  - Added 6 cached classic Windows Shell Stock Icons (`SIID_DESKTOPPC`, `SIID_APPLICATION`, `SIID_AUDIOFILES`, `SIID_SHIELD`, `SIID_DRIVEFIXED`, `SIID_DRIVEREMOVE`) and crisp `6px/4px` Fluent panel geometry across Hub & Quick Settings in Windows Native mode (`0.0 MiB` UI VRAM).

---

## [2.4.0-beta.1] - 2026-12-22 (Public Beta)

> **Status:** **Public Beta (`v2.4.0-beta.1`).** Adds built-in zero-dependency pure-Rust everyday developer & power utilities (`rustwin build` zero-CMake `.exe` compiler, `hash`, `du`, `find`, `dev`), **1-click instant `Windows ↔ RustWin` theme switching** (Hub header, System Tray, Command Palette `>theme`), **unmissable always-recheck Updates** (Hub header, Palette `>update`, Quick Settings `↻ Update`), **14 built-in RustWin modules + core tools in Custom Plugins & Installed**, **`1/5..5/5` necessity ratings & plain-language descriptions across all 91 catalog apps**, and **smart MS Office / Adobe / WinRAR / VS incumbent detection** in Hub & Setup Screen 2.

### Added
- **Built-In Native Pure-Rust Everyday Tools (`crates/rustwin-vram/src/{builder.rs, native_tools.rs}`, `rustwin-cli`):**
  - **`rustwin build [file|dir] [-o out.exe] [--release] [--run] [--doctor] [--init] [--json]`:** Zero-CMake native `.exe` builder auto-discovering MSVC `cl.exe` + exact `INCLUDE`/`LIB` + Windows SDK (no `vcvars64.bat`, no CMake!), `clang++`, `g++`, and `rustc`/`cargo`; supports single `.c`/`.cpp`/`.rs` files, `Cargo.toml`, and safe declarative `rustbuild.toml` manifests.
  - **`rustwin hash <file> [--verify <hex>]`:** Streaming 64 KiB FIPS 180-4 SHA-256 checksum & constant-time verification.
  - **`rustwin du [dir] [--top N]`:** Bounded non-reparse folder disk-usage breakdown (native CLI `WinDirStat`).
  - **`rustwin find <pattern> [dir] [--text] [--ext ...]`:** Fast native non-reparse file & UTF-8 text search.
  - **`rustwin dev <uuid|b64enc|b64dec|hex|json>`:** CSPRNG UUID v4 (`BCryptGenRandom`), RFC 4648 Base64, hex, and RFC 8259 JSON validator/formatter.
- **1-Click Instant `Windows ↔ RustWin` Theme Toggle & Unmissable In-App Updates:**
  - Added 1-click **`Windows UI` ↔ `RustWin UI`** toggle pill right in the **Hub top header** (remembers last RustWin theme, syncs `rustwin-bar` via `WM_RELOAD_LOOK`), **System Tray menu**, and **Command Palette (`>theme`)**.
  - Added **`>update`** and **`>build`** commands in **Command Palette (`Win+Alt+Space`)**, **`↻ Update`** pill in **Quick Settings (`Win+Alt+Q`)**, accent-styled **`↻ Updates`** / **`Update → vX.Y.Z`** CTA in Hub header, and fixed `HeaderUpdates` to ALWAYS trigger a fresh live check even when previously `UpToDate`.
- **Upgraded Plugins Hub & Smart MS Office / Adobe / WinRAR Detection (`suite_catalog.rs`, `rustwin-hub`, `rustwin-setup`):**
  - Added `recommendation: 1..=5` (`5/5 Essential` .. `1/5 Niche`) and plain-language *"What it's for"* descriptions across all **91** catalog apps; downgraded `Kitware.CMake` to **`2/5 Situational`** pointing to built-in zero-CMake `rustwin build`.
  - Added fast read-only **`detect_paid_incumbents()`** & **`smart_pack_defaults()`** in both **Hub Catalog** and **Setup Screen 2**: if Microsoft Office / Adobe Photoshop / Adobe Acrobat / WinRAR / 7-Zip / Visual Studio is already installed, replacements are politely marked *"optional switch"* and NOT auto-checked; if missing, free defaults (`ONLYOFFICE`, `SumatraPDF`, `NanaZip`, `GIMP 3`) are cleanly recommended in 1 click.
  - Expanded **`Built-in RustWin Modules`** from 8 → **14** modules with `1/5..5/5` necessity pills (57 bilingual tooltips total), added all 8 core RustWin tools at the top of **`Custom Plugins`** (visible even when elevated), and pinned RustWin OS Core components at the top of **`Installed`**.

---

## [2.3.1] - 2026-12-22

> **Status:** Authentic **Windows Native Visual Mode (`Windows + All RustWin` / `hybrid`)**, **3-Card Setup Wizard**, and **Hub Startup Snap-Back Fix**. Keeps your exact Windows 10/11 Light/Dark theme, live DWM Accent Color, native Windows Shell Stock Icons, taskbar, and wallpaper 100% untouched — while optionally turning ALL RustWin widgets, active border, and tools ON.

### Added
- **Shared Authentic Windows Visual Module (`crates/rustwin-vram/src/win_visual.rs`):**
  - 0 external crates, 0.0 MiB UI VRAM, Win10 22H2+ & Win11 compatible: reads live `AppsUseLightTheme` / `SystemUsesLightTheme` (`#202020`/`#2B2B2B` Fluent Dark vs `#F3F3F3`/`#FFFFFF` Fluent Light), live `HKCU\...\DWM\AccentColor` / `ColorizationColor` with automatic WCAG `>= 4.6:1` Dark/Light contrast adaptation, and official Windows Shell Stock Icons (`SHGetStockIconInfo`, RAII `OwnedStockIcon`).
- **3rd Desktop Visual Mode — `Windows + All RustWin` (`LookMode::Hybrid` / `rustwin look hybrid`):**
  - Added directly to **Screen 1 of `rustwin-setup.exe`** (3 balanced side-by-side cards: `Familiar Windows`, `Windows + All RustWin`, `Full RustWin OS`, zero truncation across 96/144/173/216 DPI in RU & EN), **`Hub → Control`** (3-way look selector + bilingual `TipKey::LookHybrid` tooltip), **`rustwin look [status|classic|hybrid|full]`**, and **`rustwind`** manifest/overlay/ping JSON.
  - Preserves Windows taskbar, wallpaper, desktop/Explorer icons, Light/Dark setting, and Windows Terminal untouched while enabling floating telemetry wings (in live Windows Fluent colors & `SIID_DESKTOPPC` icon), active window border (in live Windows DWM accent), Quick Settings, Push-OSD, Palette, Snip, Hub, Governor, and MCP.
- **True `Windows` (`System`) Theme Across All 5 GUI Binaries (`rustwin-hub`, `rustwin-bar`, `rustwin-palette`, `rustwin-pad`):**
  - Replaced hardcoded Solar Forge amber in `rustwin-hub/src/theme.rs` `UiTheme::System`, added `UiTheme::System` to `rustwin-bar` (wings, Quick Settings, Push-OSD, Active Window Border) and `rustwin-pad`, upgraded `rustwin-palette` (including `>style system`, Snip Editor toolbar, and Scratchpad) to track live Windows Light/Dark + DWM accent + native `Segoe UI`, wired live `WM_SETTINGCHANGE` / `WM_DWMCOLORIZATIONCOLORCHANGED` refresh, and rendered native `SIID_DESKTOPPC` in Hub header & Bar Left Wing.

### Fixed
- **Fixed `Hub → Startup` 1-Second Snap-Back Bug (`crates/rustwin-hub/src/{main.rs, data.rs}`):**
  - Root cause: `SharedWorkerData.startup` held a frozen startup `Vec<StartupRow>` cloned over `self.startup` on every 1-second `WM_APP_DATA` tick, wiping freshly toggled/deleted rows within 1 second. Converted `SharedWorkerData.startup` to `Option<Vec<StartupRow>>` consumed once via `.take()`, cleared pending stale snapshots on `WM_APP_SUBSYSTEM_DONE (19)`, added a monotonic `generation` guard to `ScheduledTaskCache` so older in-flight `schtasks /Query` threads cannot overwrite newer toggles, added live post-toggle Task Scheduler XML verification, and surfaced real `schtasks.exe` stderr on rejection.
- **Plain-Language GitHub Storefront (`README.md`, `llms.txt`):** Replaced opaque `"Dual-Look"` jargon with clear plain-language descriptions of all 3 Desktop Visual Modes.

---

## [2.3.0] - 2026-12-22

> **Status:** Major Quality, Performance, Hardware Compatibility & Security Release (`v2.3.0`). Driven by a 6-angle adversarial review covering GitHub adoption, latency/zero-idle churn, everyday UX, MCP/plugin security, AMD/Intel/UMA/laptop hardware, and CI/test coverage — shipping **15 Amazon Kani symbolic proofs**, **push-driven OSD & zero-polling keyboard hook**, **instant Show-First Command Palette with file search & countdown timers**, **async Hub icon extraction**, **EXE SHA-256-pinned local plugins**, and **multi-adapter/UMA GPU & idle anti-cheat tray helper fixes**.

### Added
- **Command Palette Instant Startup, Local File Search, Frequency Learning & Countdown Timer (`rustwin-palette`):**
  - Show-First-Fill-After startup (`rustwin-palette-loader` thread + `WM_APP_ITEMS_READY`) so the palette paints immediately with zero launch hitch.
  - Bounded, non-reparse local file search across `Desktop`, `Documents`, and `Downloads` (depth 2, max 400 recent files) + usage frequency ranking (`palette-freq.tsv`).
  - Inline countdown timer (`timer 10m tea` / `таймер 5м чай`) via `--timer-run`, signaling `Local\RustWinOsdEvent` to surface instant OSD banners on completion.
- **Upgraded Snip & Annotate Editor (`rustwin-palette/src/snip_editor.rs`):**
  - Real `S/M/L` text font sizing (`16/24/36 px`), UTF-16 surrogate-safe inline text editing (512 chars, `Ctrl+V` paste, caret navigation, `Delete`, `Shift+Enter` multiline), click-to-select and delete placed annotations in Select mode, clean `PNG` save without overwriting clipboard, and right-click delay cycle (`3s → 5s → 10s`).
- **Push-Driven OSD & Live Network Throughput (`rustwin-bar`, `rustwin-vram/src/ipc.rs`):**
  - Cross-IL named event `Local\RustWinOsdEvent` (`OsdPushWatcher`) replaces tight pipe polling in `rustwin-bar` (eliminating 500k+ daily pipe spawns), paired with FNV-1a dirty-only wing repaints and live `GetIfTable` `↓ / ↑` network throughput in Quick Settings & Right Wing.
- **15th Amazon Kani Symbolic Proof & Expanded MCP / Plugin Security (`rustwin-mcp`, `rustwin-vram`):**
  - Closed all client-config and persistence bypasses in `ImmutableControlPlaneGuard` (`~/.claude.json`, `.cursor`, `.codex`, `.mei`, `.vscode`, `.cargo`, `.git/config`, `microsoft.powershell_profile.ps1`, `profile.ps1`, `plugins-consent.tsv`) verified by the **15th Amazon Kani CBMC proof** (`prove_client_configs_and_persistence_holes_always_protected`).
  - Added streaming target `.exe` SHA-256 pinning (`exe_sha256` in 4-column `plugins-consent.tsv`, re-verified before spawn), hardened LOLBin/8.3 short-path denylist (`GetLongPathNameW`), added `+ Create Example` plugin template (`example_calc.toml`, disabled by default) with full command/SHA-256 confirmation dialog in Hub.
  - Added `validate_local_gguf_path` rejecting UNC (`\\...`), NT device (`\\?\`, `\\.\`), relative, `..`, ADS, and reparse paths before OS open; blocked unsandboxed `python-script` over MCP `atlas_oracle`; expanded `rustwin mcp-setup` to 9 AI clients (`CLAUDE_CONFIG_DIR`, stale-path repair, Windsurf, VS Code, Gemini CLI, inline/dotted TOML).
- **Live Anti-Cheat Pause Telemetry & Secondary `rustwin-pad` Save-As Chord:**
  - Exposed `"anti_cheat_paused_by"` in `rustwind` IPC (`ping`/`status`/`os.snapshot`) and added a calm amber status banner on Hub Control & Processes.
  - Added `Ctrl+Alt+S` secondary Save As shortcut in `rustwin-pad` alongside `Ctrl+Shift+S`, plus opt-out `snip_ctrl_shift_s = false` in `rustwin-os.toml` (keeping `Ctrl+Shift+S` enabled by default).

### Improved & Fixed
- **Hub P0 Fix & Zero-Freeze UI Responsiveness (`rustwin-hub`):**
  - Fixed broken Snip button (`rustwin-snip.exe` → `rustwin-palette.exe --snip`, enforced by an 8-EXE allowlist unit test).
  - Moved icon extraction to a single STA background worker (`rustwin-hub-icons`, zero synchronous `SHGetFileInfoW` in `WM_PAINT`), removed the 100 ms worker startup sleep, staged process snapshots first, stopped DDC/CI probes on `WM_ACTIVATE`, moved `schtasks /Change`, Onboarding `ensure_rustwind_running()`, and `PurgeStandby` off the UI thread, cached theme file mtimes, wired `Ctrl+F` search focus + `Ctrl+V` paste, and added privacy-clean `--test-render system-tools-privacy-demo` & `settings-clean` screenshot modes.
- **OS Engine, Anti-Cheat, Multi-Adapter/UMA & Laptop Hardware (`rustwind`, `telemetry.rs`, `policy.rs`, `power_tools.rs`, `kbd_hook.rs`):**
  - Separated idle anti-cheat tray helpers (`vgtray.exe`, `riotclientservices.exe`, `faceitservice.exe`) from active protected games so Valorant/FACEIT installations do not permanently stall the governor.
  - Excluded browsers, IDEs, chat, and OBS from `>= 256 MiB` game detection and required `SHQueryUserNotificationState` fullscreen/game signals; switched interactive hog dampening from hard CPU affinity pinning to EcoQoS (`BELOW_NORMAL_PRIORITY_CLASS`, restored cleanly on focus); replaced 250 ms polling in `kbd_hook.rs` with blocking `recv()`/`Condvar` (`0` idle wakeups/s).
  - Added multi-adapter DXGI enumeration + true UMA detection (including 4 GB carve-out AMD 780M/890M/Strix Halo & Intel Arc iGPUs) with `ForceWARP` disabled on UMA-only systems, kept lightweight 5 s VRAM refresh on battery, added HDR guard to daemon Night Light fallback, cached manifest paths in `ManifestCache`, and added `PowerRequestExecutionRequired` to `AwakeGuard` for Modern Standby laptops.
- **MCP Interop Ergonomics, `rustwin restore`, Scripts, CI & Storefront Docs:**
  - Upgraded `rustwin-mcp` to 3-state `TaintVerdict` (allowing read-only `dry_run: true` with omitted taint while keeping all live `dry_run: false` mutations fail-closed), emitted `lease_id`/`broker_mac` and sandbox stdout/stderr directly in `content[0].text`, added `broker_mac`/`lease_id` to tool schemas, disambiguated `gpu_lease_id`, added `ReversibleRegistry` to default effects with fail-closed `INVALID_EFFECT`, and fixed `--help`.
  - Fixed `rustwin restore` to aggregate all sub-step exit codes, archive the journal only on full success, and exit non-zero on real failure.
  - Replaced Windows PowerShell 5.1 `Start-Process -Wait` descendant-tree hangs with `[System.Diagnostics.Process]::Start` + `WaitForExit(120000)` in `scripts/install-rustwin.ps1` and `scripts/uninstall-rustwin.ps1`.
  - Pinned `kani-verifier --version 0.68.0` in `.github/workflows/formal-verify.yml`, added `--all-features` workspace tests to `win10-compat-smoke` and `rustwin.exe restore` smoke check in `ci.yml`.
  - Rebuilt `README.md` hero with direct installer CTA, SmartScreen + pre-install `Get-FileHash` walkthrough, honest `0.0 MiB` process-dedicated UI VRAM phrasing, privacy-clean screenshots, and synced `SECURITY.md`, `CODE_SIGNING_POLICY.md`, `THIRD_PARTY_LICENSES.md`, `CONTRIBUTING.md`, `ROADMAP.md`, `DOCTRINE.md`, `llms.txt`, WinGet manifests, and GitHub issue forms.

---

## [2.2.0] - 2026-12-22

> **Status:** Major Usability, Design & Reliability Polish Release (`v2.2.0`). Streamlined `0.0 MiB VRAM` native UI with WCAG `>= 5.10:1` contrast and **instant plain-language hover tooltips everywhere**, **1-Click Auto-Restarting Updates** (persistent header `↻ Updates` pill + tray menu + verified single-daemon takeover with zero ghost tray icons), **Unified Modules & Safe Local Plugins Hub**, and **14 Amazon Kani symbolic proofs**.

### Added
- **Rich Zero-Flicker Hover Tooltips Everywhere (`tooltips.rs`, `rustwin-hub`, `rustwin-bar`, `rustwin-palette`, `rustwin-setup`):**
  - 49 bilingual RU/EN plain-language tooltips with geometric `ⓘ` indicators (zero font-dependent glyph boxes on Win10), 150 ms row hover / instant `ⓘ` hover, click-to-pin, viewport flip/clamping, and honest 4-tier safety badges (`Reversible`, `Admin / Backup`, `Irreversible`, `Info`).
  - Added hover tooltips to Snip Editor toolbar icons (with `"S"`/`"M"`/`"L"` stroke labels & `"3s"` delay hint), Quick Settings flyout bottom hint bar, and Setup Screens 1–2.
- **Unified Plugins & Modules Hub (`Hub → Plugins`, `crates/rustwin-vram/src/plugins.rs`):**
  - **RustWin Modules (8 cards):** live 1-click `40×22` toggle switches for built-in modules (`Snip & Annotate`, `Command Palette & Clipboard`, `Floating Bar & Quick Settings`, `Active Window Border`, `RustWin Pad`, `GPU Anti-Stutter Shield`) plus live `MCP Server` setup and `Privacy & USB` launcher, synced directly with `rustwind` via IPC.
  - **Upgraded 91-App WinGet Catalog:** cached off-thread installed detection (including MSIX `WindowsApps`, WinGet Links, `.cargo/bin`, `.local/bin`, and `PATH`), localized Russian `"replaces"` labels, status filters (`All | Missing | Installed | FOSS`), 48-char Unicode search with `×` clear, true 1-click Install, and running queue `Cancel`.
  - **Safe Local Plugins (`%LOCALAPPDATA%\RustWin\plugins\*.toml`):** 0 external crates, Medium-IL only (disabled when elevated), absolute local `.exe` + args array only (zero shells/scripts/DLLs/URLs/hotkeys), OFF-by-default SHA-256 consent pinning (auto-locks on edit), and protected by `rustwin-mcp` `ImmutableControlPlaneGuard` (**14th Amazon Kani proof**).
- **1-Click Update Check & Full Automatic Restart:**
  - Persistent `↻ Updates` pill in the Hub top header (amber dot only when an update exists; strictly 100% opt-in, zero background phone-home), **`Check for Updates...`** in the system tray menu (`rustwin-hub --about --check-updates`), and a dismissible green `--updated` post-restart banner in Hub.
  - **Single-Daemon-Per-Session Takeover (`rustwind`):** Admin/SYSTEM-only `Local\RustWinDaemonElevatedSession` marker prevents duplicate elevated + Medium-IL daemons and duplicate tray icons; elevated startup gracefully closes any pre-existing Medium-IL daemon via `WM_CLOSE` before binding pipe/tray/hotkeys.
  - **Verified Auto-Restart (`rustwin-setup`, `rustwin-cli`):** retries `schtasks /Run` + verifies live IPC `ping` (`ok: true`, `pid > 0`, matching version) for up to 20 s on upgrade and rollback, never spawning a duplicate Medium-IL daemon when the Supervisor task exists.

### Improved & Fixed
- **Visual Design Overhaul (`rustwin-hub`, `rustwin-setup`, `rustwin-bar`):**
  - Fixed `RoundRect` ellipse diameter (`2 * radius`) across Hub and Setup, adopted WCAG `>= 5.10:1` Dark & Light tokens, removed the redundant Control Panel jump bar, rebuilt `Control` (`Панель`) as a clean 2×2 bento grid with `40×22` pill switches and 16 DIP circular slider thumbs, and made `Install in 1 Click` Setup's sole primary CTA with native confirmation dialogs on `Uninstall` and `Restore Windows`.
- **Safe Per-User Settings Bridge (`paths.rs`, `rustwind`):**
  - Elevated `rustwind` and tray now watch and overlay 13 strictly allowlisted non-privileged user preference keys from `%LOCALAPPDATA%\RustWin\data\rustwin-os.toml` (`<= 1 s` reaction) and `hub-lang.txt`, fixing Machine-scope config split-brain across reboots.
- **Tray, IPC, Performance, DPI & Everyday Ergonomics:**
  - Added `ChangeWindowMessageFilterEx(TaskbarCreated, MSGFLT_ALLOW)` in `tray_icon.rs` so Explorer restarts recreate the elevated tray icon cleanly, plus immediate `NIM_DELETE` on shutdown.
  - Removed the `3000 ms` IPC client timeout floor in `ipc.rs` so short `40–150 ms` UI polls never stall Bar/Hub.
  - Fixed `rustwin-pad` accidental right-35% status bar `CRLF/LF` click trap, added full RU/EN localization, clickable shortcut hints, and fixed `Ctrl+H` Replace caret placement.
  - Fixed Quick Settings `BT`/`VPN` pills to open `ms-settings:bluetooth`/`network-vpn`, throttled Night Light drag gamma updates + deferred disk writes to mouse-up, fixed `WM_DPICHANGED` `SetWindowPos` in Quick Settings & Palette, fixed OSD compact clipping (`400×64`), deduplicated `ConsentStore` (`Discord.exe ×63` -> 1 row), fixed `USB AutoRun` HKLM-blocked state, disabled Night Light slider under HDR, unified `DND` sync, localized all remaining RU/EN strings across `privacy_panel`, `bar`, `osd`, `palette`, `scratchpad`, and `pad`, and fixed `Hub` DPI-aware initial window sizing & `HICON` cleanup.

---

## [2.1.1] - 2026-12-22

> **Status:** Full **Windows 10 (22H2 Build 19045+) Compatibility Pass** + **Opt-In 1-Click Fast Updater (`winhttp.dll` + SHA-256)** + live **`windows-2022` (NT Build `20348 < 22000`) CI verification job**.

### Added
- **Opt-In 1-Click Fast Updater (`updater.rs`, `rustwin update --check-online / --apply`, `Hub → About → Fast Updates`):**
  - **0 external crates, 0 background telemetry:** native `winhttp.dll` HTTPS client (TLS 1.2/1.3 with Win10 Schannel fallback, automatic/default system proxy, strict host allowlist `api.github.com` / `github.com` / `*.githubusercontent.com`, manual redirect validation max 5 hops).
  - **Mandatory Fail-Closed SHA-256 + Anti-TOCTOU Launch Chain:** downloads `SHA256SUMS.txt` + tag-bound `RustWin-Setup-{tag}-win64.exe` into a protected-DACL staging directory (`%LOCALAPPDATA%\RustWin\Staging`, `D:P` SYSTEM/Administrators/Owner only), verifies constant-time FIPS 180-4 SHA-256 and PE `"MZ"` header through a live `FILE_SHARE_READ` handle held across launch (`VerifiedUpdateArtifact`), passes `--expect-sha256` to `rustwin-setup.exe` (single in-memory self-read & verify), detects `Portable` installs and elevated-Hub/User-scope mismatches, and watches for early installer exit codes.
  - Preserves 100% offline behavior for `rustwin update --check` and `rustwin update --verify`.
- **Real Windows 10-Kernel CI Job (`win10-compat-smoke` on `windows-2022`, NT Build `20348 < 22000`):**
  - Verifies full workspace unit tests, `+crt-static` Gate G7, live CLI smoke, and offscreen Hub/Setup GDI rendering on a non-Win11 kernel/DWM codebase in parallel with `windows-latest`.
- **Kernel BSOD `PAGEDU64` Parser (`minidump_ram.rs`):**
  - Parses real `%SystemRoot%\Minidump\*.dmp` x64 kernel BSOD headers (`BugCheckCode` decoding + parameters + OS build) alongside user-mode `MDMP` minidumps.

### Hardened (Cross-Vendor Adversarial Audit — Claude Opus 5.6)
- **DLL-Planting Protection & CI Supply-Chain Pinning:** Added `-C link-arg=/DEPENDENTLOADFLAG:0x800` across `.cargo/config.toml` and CI `RUSTFLAGS` with a PE LoadConfig gate asserting `DependentLoadFlags == 0x0800` on all 8 EXEs; pinned all GitHub Actions in `ci.yml` and `formal-verify.yml` by exact 40-char commit SHA.
- **Upgrade Preservation & Clean Shutdown (`rustwin-setup`, `rustwind`, `rustwin-pad`):**
  - Upgrades now preserve existing `look` mode, theme, and autostart state, skip `--onboarding`, restart all previously running RustWin processes (even under `--quiet` / `winget upgrade`), and reuse an existing `RustWin OS Core Supervisor` scheduled task without creating a duplicate `HKLM Run` daemon.
  - `rustwind` now handles `WM_CLOSE` cleanly (setting `SHUTDOWN_REQUESTED` immediately); `rustwin-setup` asks unsaved `rustwin-pad.exe` FIRST (without a 2.5 s timeout), stops `rustwind` gracefully via IPC (up to 8 s) before closing remaining processes + runs a second stop pass, surfaces visible `MessageBoxW` errors + relaunch recovery on failure, and runs `rustwin restore` while `rustwind` is alive during uninstall (+ deletes the `Supervisor` task).
  - `rustwin-pad` handles `WM_QUERYENDSESSION` with `ShutdownBlockReasonCreate` to prevent losing unsaved edits on reboot/logoff.
- **Anti-Stutter GPU-Starvation Shield (`rustwind`):**
  - Removed bogus whole-GPU vs per-process DXGI budget trigger; added true adapter VRAM hysteresis (`>= 90%` enter, `<= 82%` exit), multi-process Chromium/Electron GPU-child PID resolution (only showing `"UI -> GPU HIGH"` when a real PID is boosted), proper `gpu_boosted` cleanup for hog-listed apps, and clean starvation reset on battery.
- **Security, Accuracy & Integrity (`rustwin-mcp`, `undo.rs`, `minidump_ram.rs`, `drift.rs`, `scratchpad.rs`):**
  - `rustwin-mcp` defaults omitted `taint` to fail-closed Untrusted on mutating calls, blocks Startup folders & `.claude` configs in `ImmutableControlPlaneGuard` (13th Amazon Kani proof!), enforces `ReversibleFs` lease on `delete_posix`, and blocks in-band self-minting leases unless `--allow-self-lease` is passed.
  - AI Undo (`undo.rs`) checks current on-disk file against `after_sha256` before rollback so newer user edits are never overwritten; `minidump_ram.rs` + Hub honestly show `"Needs Administrator"` on `Access Denied` instead of green `"0 dumps"`; `drift.rs` restores Win11 KB5027303 `PrintScreenKeyForSnippingEnabled` absent-as-ON semantics (`>= 22000`); linear O(N) UTF-8 JSON parsing; `scratchpad.rs` refuses to close on save failure or overwrite non-UTF-8 files.

### Fixed (Full Windows 10 22H2 Compatibility Audit)
- **Win10 Top / Left / Right Taskbar Protection (`os_native.rs`, `rustwin-bar/src/main.rs`, `dock_slots.rs`):**
  - `release_top_workarea_all_monitors()` and `release_legacy_top_workarea()` now detect visible top-docked `Shell_TrayWnd` / `Shell_SecondaryTrayWnd` and never wipe `rc_work.top` behind a Win10 Top taskbar.
  - `dock_slots.rs` uses full `MonitorInfo.rc_work` (`left`, `top`, `right`, `bottom`) so Stage-A wings never overlap Win10 Left/Right/Top taskbars.
- **Win10 Visual Polish (`nt_basis::windows_build_number()` via unshimmed `RtlGetVersion`):**
  - OS-aware font fallbacks (`Segoe UI` / `Consolas` on Win10 instead of missing Win11 `Segoe UI Variable Text` / `Cascadia Mono`), square 90° `ActiveWindowBorder` corners on Win10, 1px GDI perimeter rims on borderless `WS_POPUP` windows when `DWMWA_BORDER_COLOR (34)` is unavailable, hidden-create + `DWMWA_USE_IMMERSIVE_DARK_MODE (20 -> 19)` + `SWP_FRAMECHANGED` before `ShowWindow` (eliminating Win10 white-titlebar flash), and `"EDIT"` fallback in `scratchpad.rs`.
- **Win10 OS Internals & CLI Accuracy:**
  - Probed Win10's `SystemApps\MicrosoftWindows.Client.CBS_*\InputApp\TextInputHost.exe` in `doctor_guard.rs`; added Win10 `SearchApp.exe` to governed/WARP/reap lists without writing dead Win11 `ForceWARP` keys; checked Win10 `OverlayTestMode=5` MPO in `doctor.rs`; gated `GlobalTimerResolutionRequests`, `explorer-classic-context`, `TaskbarDa` (using Win10 `ShellFeedsTaskbarViewMode=2`), Win11 24H2 HMB warnings, and `windowsai.recall_off` by true `RtlGetVersion` build; fixed `DynamicScrollbars` key to `HKCU\Control Panel\Accessibility`; read `NonPackaged\Value` desktop mic/cam kill-switch; added `LxssManager` to Protected services; added `NVME_NAMESPACE_ALL` fallback in `storage_smart.rs`; added WinGet `< 1.4` `--disable-interactivity` gating and safe `find_safe_winget_exe()` in `rustwin apps`; updated WinGet locale with `windows-10`.

---

## [2.1.0] - 2026-12-21

> **Status:** Major User-Ready Release (`v2.1.0`). Adds the **1-Click Dual-Look Setup Wizard** (`Familiar Windows` default vs `Full RustWin OS`), **91 optional curated WinGet apps across 6 packs** (including Visual Studio 2022/2026), **Static CRT (`+crt-static`, `0` `VCRUNTIME140.dll`)**, **37-app IDE/Compiler Shield**, **Auto-Scenes v0**, **Waves 1–2.5 Native OS & High-Confidentiality FS/USB Privacy Tools**, and **native `atlas/1` cross-vendor verification** (**18 MCP tools**, **12 Amazon Kani proofs**).

### Added
- **1-Click Dual-Look Setup Wizard (`rustwin-setup.exe`):**
  - Side-by-side interactive visual look picker on Screen 1 (**Familiar Windows** [default] vs **Full RustWin OS**), optional 6-pack selector on Screen 2 (all unchecked by default), live async progress + **Before/After Diff Fingerprint** on Screen 3, and in-setup **`Restore Windows`** rescue button.
  - Packs `themes/cosmic-carbon/hero.jpg` in 1-file standalone bundles, writes `installed-manifest.txt` for strict owned-file `0-diff` uninstall, performs Medium-IL user rollback from Machine scope, cleans `%ProgramData%\RustWin`, and sends graceful `WM_CLOSE` (never force-killing unsaved `rustwin-pad.exe`).
- **Unified 6-Pack Curated WinGet Catalog (`suite_catalog.rs`, `rustwin-hub --apply-packs`):**
  - **91 verified official WinGet packages** across 6 packs: **Coding Lite**, **Coding Heavy** (Visual Studio 2022 Build Tools with C++ `--override`, VS 2022 Community, VS 2026 Community, JetBrains Toolbox, CMake/Ninja/LLVM/.NET/Podman), **Office & PDF**, **Creative & 3D**, **Gaming & Hardware**, and **Privacy & Essentials**.
  - Radio-group mutual exclusion (ONLYOFFICE/LibreOffice, VS Code/VSCodium, Obsidian/Joplin/Logseq, VS editions, mpv/VLC), license/size/`⚠` warning pills, and sequential Medium-IL background install queue (`0x8A15002B`/`0x8A150061` already-installed handling + Retry Failed).
- **Live Dual-Look Mode, `Ctrl+Win+Esc` Panic Rescue, Anti-Stutter GPU Shield & Auto-Scenes v0:**
  - `rustwin look [status|classic|full] [--no-theme] [--json]` + live Hub switcher with **15-second auto-revert confirmation** when entering `Full` mode and instant **`Ctrl+Win+Esc`** panic rescue in `rustwind`.
  - **Anti-Stutter GPU-Starvation Shield:** When discrete VRAM hits `>= 90%` or exceeds the WDDM budget in `workstation` mode, `rustwind` immediately yields background compute to WDDM `BELOW_NORMAL` (never starving DWM/compositor at `HIGH`) and boosts the active interactive foreground UI window to WDDM `HIGH` (`< 1 ms`, zero restarts, clean restore when focus changes or VRAM clears).
  - **Auto-Scenes v0:** Build Scene auto-acquires `AwakeGuard` while compiling (`cl.exe`, `rustc.exe`, `cargo.exe`, `msbuild.exe`, etc.); Call Scene suppresses non-critical OSD banners during active mic usage.
- **IDE, Compiler & Creative Shield + `.wslconfig` Fix:**
  - Protected **37** IDEs, compilers, language servers, and creative tools in `PROTECTED_NEVER_THROTTLE` & `WARP_FORBIDDEN_LIST` (zero editors in `COMPUTE_PRIORITY_APPS`, zero telemetry `vctip.exe`), removed `msedgewebview2.exe` from aggressive global throttling, and fixed `.wslconfig` to place `autoMemoryReclaim=gradual` strictly under `[experimental]` with dynamic `clamp(35% RAM, 2GB..16GB)`.
- **Waves 1–2.5 Native OS Utilities & High-Confidentiality FS/USB Guard:**
  - `storage_smart.rs` (NVMe/SATA SMART health + native TRIM), `power_tools.rs` (Stay Awake + Display Off), `privacy_ports.rs` (Camera/Mic live audit + IPv4/IPv6 Port Killer), `minidump_ram.rs` (BSOD `MDMP` parser + RAMMap / `K32EmptyWorkingSet`), `net_diag.rs` (native ICMP Ping, `DnsQuery_W`, DNS flush, `hosts`), `env_autoruns.rs` (7-surface Deep Autoruns & Env editor), and `fs_privacy.rs` (lossless JPEG/PNG/ADS metadata stripper, 8 Windows FS trace categories incl. `ShellBags`/`MountPoints2`/`RecentDocs`, honest media-aware `BCryptGenRandom` shredder, USB AutoRun/Read-Only + external USB SSD detection, NTFS USN Journal management, and date-cutoff volume audit/purge).
- **Native `atlas/1` Verification Protocol (`atlas.rs`, `rustwin atlas`, +3 MCP Tools, +4 Kani Proofs):**
  - Added `rustwin_atlas_status`, `rustwin_atlas_oracle`, and `rustwin_atlas_record` (**18 MCP tools total**), Kani Proof Suite 4 (**12 CBMC proofs total**), `.verify-oracle.toml`, `.atlas/entries.jsonl`, and `docs/VERIFICATION_ATLAS.md`.
- **Static CRT (`+crt-static`) & Gate G7 + Legal PE Hygiene:**
  - Enabled `-C target-feature=+crt-static` across `.cargo/config.toml` and `ci.yml` with **Gate G7** verifying `0` `VCRUNTIME140.dll` imports across all 8 release EXEs; added `crates/rustwin-mcp/build.rs`; updated PE `LegalCopyright` to `Apache-2.0 License - Ishenbe`; added GitHub issue templates & refreshed real English HiDPI screenshots.

---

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
