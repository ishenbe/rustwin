<div align="center">

# RustWin OS (`v2.4.2`)

Lightweight Windows 10 & 11 control plane — choose **Familiar Windows**, **Windows Look + All RustWin Tools** (native Windows icons, colors & wallpaper with every RustWin feature ON), or **Full RustWin OS**, with `0.0 MiB` process-dedicated UI VRAM, zero external dependencies, built-in native Rust tools (`build`, `hash`, `du`, `find`, `dev`), and 1-click rollback.

[![Download Latest Installer](https://img.shields.io/badge/Download-RustWin--Setup--v2.4.2--win64.exe_(~6_MB)-F6AD35?style=for-the-badge)](https://github.com/ishenbe/rustwin/releases/latest)

Windows 10 (22H2+) & Windows 11 · No Admin required (User scope) · Apache-2.0 · 0 telemetry

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-orange.svg)](LICENSE)
[![External Crates: 0](https://img.shields.io/badge/External%20Crates-0-brightgreen.svg)](Cargo.lock)
[![CI & 0-Diff Gate](https://github.com/ishenbe/rustwin/actions/workflows/ci.yml/badge.svg)](https://github.com/ishenbe/rustwin/actions/workflows/ci.yml)
[![Amazon Kani Proofs](https://github.com/ishenbe/rustwin/actions/workflows/formal-verify.yml/badge.svg)](https://github.com/ishenbe/rustwin/actions/workflows/formal-verify.yml)

> **Release `v2.4.2`:** covered by unit tests and CI. The full reinstall, the Administrator prompt, Microsoft app removal and the RustyFiles download have not yet been run end to end on a clean machine. Every build passes strict CI, `0-diff` uninstall, and `15/15` Amazon Kani proofs.

<br/>

<img src="assets/screenshots/setup-wizard.png" alt="RustWin OS 1-Click Setup Wizard — 3 Desktop Visual Modes (Familiar Windows, Windows + All RustWin, Full RustWin OS)" width="49%" />
<img src="assets/screenshots/hub-settings.png" alt="RustWin OS Control Panel in Authentic Windows Native Theme — Live DWM Accent, 3 Visual Modes & Hover Tooltips" width="49%" />
<br/>
<img src="assets/screenshots/hub-packs.png" alt="RustWin OS Unified Plugins & Built-in Modules Hub" width="49%" />
<img src="assets/screenshots/hub-privacy.png" alt="RustWin OS High-Confidentiality Filesystem Privacy & USB Guard" width="49%" />

</div>

---

## Optional: replace stock Windows pieces

Both options are checkboxes in the installer, never preselected on an update. RustyFiles is preselected for a fresh **Full RustWin OS** install. App removal is always off until you tick it, because removing an app also deletes its local data, which restoring does not bring back.

| Option | What it does | Undo |
| --- | --- | --- |
| Remove Microsoft apps | Removes a fixed list of inbox apps (Clipchamp, News, Teams, new Outlook and similar) for your account only. Store, winget, WebView2, Notepad, Calculator, Photos, Xbox and MS Office are never touched. | `rustwin inbox-apps restore --apply` (an app that is no longer on disk must be reinstalled from the Store) |
| RustyFiles over Explorer | Downloads [RustyFiles](https://github.com/gelenmedya/rustyfiles) 1.3.4 (MIT, SHA-256 pinned) from its own release and makes it the default for folders. The taskbar, Start and desktop stay Windows. | `rustwin filemanager restore --apply` |

Unattended: `rustwin-setup.exe --install --quiet --remove-apps --file-manager`. A silent install does not start the background service; it starts at the next sign-in.

`rustwin restore` (also run by uninstall) undoes `rustwin trim` and the per-user part of `rustwin debloat`. Machine-wide debloat policies need an elevated `rustwin restore`; it lists any it could not revert.

A double-clicked installer asks for Administrator rights and installs for all users. If you decline the prompt, it installs for your account only, and the background service then runs without elevation.

## Why RustWin Exists

Modern Windows 10 & 11 workstations juggle **games, IDEs/compilers, local LLMs, and AI agents on a single GPU** — while built-in tools are scattered across legacy menus, desktop UI frameworks pull in heavy runtimes, and AI agents are often left with either *zero* OS-aware tools or *unbounded* shell access.

**RustWin OS** is a **pure-Win32 Rust control plane** (`0` external crates in `Cargo.lock`, `0.0 MiB` process-dedicated UI VRAM via GDI — Windows DWM still composites windows as normal, `+crt-static` zero-DLL binaries, `0` kernel drivers, `0` DLL injection, `0` telemetry) built around **three clear doors**:

1. **3 Desktop Visual Modes (Switchable Anytime — Pick in Installer or `Hub → Control`):**
   - **Familiar Windows (`classic`, default):** Keeps your exact Windows taskbar, icons, wallpaper, and Light/Dark theme untouched with zero overlays; RustWin speeds up GPU/RAM/CPU quietly in the background and every RustWin window adapts to your live Windows Light/Dark Fluent palette, DWM accent color, and native Windows stock icons (`SHGetStockIconInfo`).
   - **Windows Look + All RustWin (`hybrid`):** Keeps your exact Windows icons, colors, Light/Dark mode, taskbar, and wallpaper **100% Windows** — while turning **ALL RustWin features ON** (floating telemetry wings & active window border rendered in your live Windows Fluent colors & DWM accent, Quick Settings `Win+Alt+Q`, Push-OSD, Command Palette, Snip & Annotate, Hub, GPU/VRAM governor, and 18-tool MCP server).
   - **Full RustWin OS (`full`):** Custom Solar Forge dark theme, Cosmic Carbon wallpaper, floating widgets, and warm amber window border — over the normal Windows taskbar, Start menu and desktop, which it does not replace. Switching to it from the Hub starts a **15-second auto-revert timer** (the installer applies it without one); **`Ctrl+Win+Esc`** returns to Familiar Windows while the background service runs.
2. **All-in-One Native Workstation & Privacy Suite:** Control Panel with **plain-language hover tooltips everywhere**, per-process VRAM Task Manager, per-app WASAPI audio/mic mixer, **Unified Modules & Safe Local Plugins Hub (`Hub → Plugins`)** with 91 optional curated WinGet apps (all unchecked by default), **Command Palette with file search, countdown timer, Snip & Annotate, and WinRT OCR**, **push-driven OSD**, 1-Click Self-Healing Doctor, NVMe SMART/TRIM, BSOD parser, and High-Confidentiality FS/USB Privacy Guard.
3. **Agent-Native Local Control Plane (`rustwin-mcp.exe`):** **18 typed JSON-RPC 2.0 MCP tools** over local stdio, **OS-enforced Win32 AppContainer sandbox** (`CapabilityCount = 0`), **HMAC Capability Leases (`cap-lease/1`)**, **cross-runtime GPU arbitration (`gpu-lease/1`)**, **OS-level AI `Diff / Receipt / Undo` (`ai-receipt/1`)**, and **`atlas/1` mechanical verification**.

---

## Quick Start (Windows 10 22H2+ & Windows 11 x64)

### 1. Download & Verify Before Installing

1. Download **`RustWin-Setup-v2.4.2-win64.exe`** and **`SHA256SUMS.txt`** from the [v2.4.2 release page](https://github.com/ishenbe/rustwin/releases/tag/v2.4.2) (no ZIP extraction, no VC++ Redistributable, no Admin required for User scope).
2. Verify the installer SHA-256 hash using built-in Windows PowerShell **before** running it:

```powershell
Get-FileHash .\RustWin-Setup-v2.4.2-win64.exe -Algorithm SHA256
```

Compare the printed hash against the `RustWin-Setup-v2.4.2-win64.exe` line in `SHA256SUMS.txt`.

> **Windows SmartScreen Notice:** Community binaries are currently unsigned while free open-source Authenticode signing via the **SignPath Foundation** is pending onboarding ([CODE_SIGNING_POLICY.md](CODE_SIGNING_POLICY.md)). After verifying the SHA-256 hash above, if SmartScreen shows *"Windows protected your PC"*, click **More info → Run anyway** — or compile directly from source with **0 external crates**.

3. Double-click `RustWin-Setup-v2.4.2-win64.exe` and pick one of the 3 visual modes: **Familiar Windows** (default), **Windows + All RustWin**, or **Full RustWin OS**.

### 2. Everyday CLI Shortcuts

```powershell
# Switch visual mode anytime (or press Ctrl+Win+Esc for instant Familiar Windows rescue):
rustwin look classic   # Native Windows look, zero overlays, background engine
rustwin look hybrid    # Native Windows icons/colors/wallpaper + ALL RustWin widgets & border
rustwin look full      # Full Solar Forge RustWin OS look

# Register all 18 local RustWin MCP tools into Claude Code / Codex / Cursor / VS Code / Gemini / Antigravity:
rustwin mcp-setup --apply
```

### 3. Build from Source (`0` External Crates)

```powershell
cargo build --release --workspace --locked
.\target\release\rustwin-setup.exe
```

### Updating an Existing Install

Updates are **100% opt-in** with zero background phone-home. Network requests occur only when you explicitly check or apply an update (HTTPS via native `winhttp.dll`, host-allowlisted to GitHub, fail-closed SHA-256 verification, and single-daemon automatic restart):

```powershell
rustwin update --check-online
rustwin update --apply
```

Or click the **`↻ Updates`** pill in the RustWin Hub header (`Hub → About → Check for Updates`) or **`Check for Updates...`** in the system tray menu.

---

## How RustWin Compares (By Mechanism)

| Capability | Stock Windows 10/11 | Microsoft PowerToys | Third-Party Debloat Scripts | **RustWin OS `v2.4.2`** |
|---|---|---|---|---|
| **UI rendering & GPU VRAM** | WebView2 / WinUI / XAML surfaces | .NET / WinUI 3 / XAML | CLI / PowerShell scripts | **`0.0 MiB` process-dedicated UI VRAM** (Pure Win32 GDI + 32bpp DIBs; DWM still composites windows) |
| **Runtime & dependency chain** | Proprietary OS stack | .NET runtime, WinAppSDK & NuGet packages | External scripts / registry files | **`0` external Rust crates** (`Cargo.lock`), `+crt-static` (`0` `VCRUNTIME140.dll`), `DependentLoadFlags = 0x0800` |
| **Desktop visual safety** | Stock shell only | Modular utilities; stock shell untouched | Often strip shell/Appx permanently | **3 Visual Modes** (`Familiar` / `Windows + All RustWin` / `Full`), live Windows Light/Dark + DWM accent, `Ctrl+Win+Esc`, owned-manifest `0-diff` uninstall |
| **IDE / Local AI GPU arbitration** | Basic per-app GPU preference | Not in scope | Not in scope | **37 IDEs/compilers shielded**, `gpu-lease/1` named-pipe broker, 0-crate GGUF VRAM fit checker |
| **Local AI agent safety & MCP** | No zero-crate local MCP server | Not in scope | Not in scope | **18 typed MCP tools**, Win32 AppContainer (`0` caps), SHA-256 `ai-receipt/1` Undo |
| **Anti-cheat & Defender hygiene** | Stock OS | Stock OS; user-mode utilities | Often disable Defender or Windows Update | **`0` kernel drivers, `0` DLL injection, `1` audited `OpenProcess`**; Defender & WU untouched |
| **Formal proofs & CI reproducibility** | Closed source | Open source, standard CI | Typically unverified | **15 Amazon Kani CBMC proofs**, `/Brepro` Gate G2 (`rustwind.exe`), automated `0-diff` E2E |

---

## What's New & Highlights in `v2.4.2`

**New in 2.4.2:** Elevated (High-IL → Medium-IL) `Alt+Tab` UIPI bridge for seamless switching from Administrator windows without Windows switcher collisions (with `SECURITY_ANONYMOUS` SQOS, 200 ms overlapped I/O, zero-DWM fullscreen stand-down, and 1 s UI heartbeat fail-open), Stage-A dock survival watchdog & stuck-AutoHide taskbar rescue, 4K Snip & Annotate zero-stall capture/compositing, and freed `Ctrl+Shift+S` for Save As across all apps. Builds on **2.4.1** (3-layer NVMe Anti-Freeze Storage Guard, isolated zero-disk-I/O `WH_MOUSE_LL`, interactive Doctor repair, physical-disk QLC diagnostics) and **2.4.0** (full reinstall, settings export/import, native taskbar context menu, Connectivity/Env/Fonts Hub, `#32770` Quick-Jump, pure-Rust theme sync). Full notes: [CHANGELOG](CHANGELOG.md). The sections below describe the beta.3 foundation it builds on.

- **Automatic Emergency RAM / Commit Survival Guard (`rustwind` + `rustwin ram-rescue`):**
  - Continuously monitors both **Physical RAM %** and **Windows Commit Charge (`ullAvailPageFile`)** every ~2s (`0` `OpenProcess` calls while healthy) to stop `dwm.exe` out-of-memory crashes (`0xc00001ad`) before the desktop freezes: purges Standby/Modified lists (only when the service runs elevated, i.e. installed for all users), yields active local AI leases (`gpu-lease/1`), trims background browser/Electron/WebView2 working sets (strictly protecting foreground window, shell, games & anti-cheats), and triggers urgent OSD alerts.
- **Zero-Admin Emergency Doctor v2 (`8` Cards) & Seamless 1-Click Repairs from Medium-IL Hub:**
  - Added 2 new zero-admin emergency cards right at the top of **`Hub → System → Doctor`**: **Keyboard, Input & Focus Rescue (`input`)** (releases stuck Alt/Ctrl/Shift/Win modifiers via `SendInput`, resets FilterKeys/StickyKeys, restarts `ctfmon.exe` & `TextInputHost`, re-arms hotkeys) and **GPU / WARP & Emergency RAM (`gpu_ram`)** (clears stuck `--use-angle=warp` & triggers immediate RAM rescue).
  - All Doctor repairs, DNS presets, Standby/RAM rescue, and Reboot now route cleanly through the already-elevated **`rustwind.exe` Supervisor IPC** (strictly allowlisted, with automatic 1-click UAC `runas` fallback when Supervisor is User-scope) — eliminating *"Administrator required"* dead-ends during emergencies!
- **Never-Block Reboot, Cleaner Tray & Mic Status:**
  - `rustwin-pad` atomically auto-saves unsaved text to `%LOCALAPPDATA%\RustWin\data\pad-recovery.txt` on `WM_QUERYENDSESSION` and always returns `1` (never blocks Windows restart); `rustwin-hub` & `rustwin-bar` handle `WM_QUERYENDSESSION => 1` cleanly; `os_native` adds `shutdown.exe /r /t 0 /f` fallback if `ExitWindowsEx` fails.
  - Removed accidental **"Exit RustWin"** from the System Tray menu (stop intentionally via Task Manager `Ctrl+Alt+Del` or `rustwin daemon stop`), added mouse-only **Emergency Doctor / Keyboard Fix**, **Emergency RAM Rescue**, and **Restart PC...** right at the top of the Tray menu, and promoted the **Microphone** status pill next to Volume in `rustwin-bar` & Quick Settings.

- **True Full-System 1-Click `Original Windows ↔ RustWin` Switch (Colors, Panels, Classic Stock Icons, Wallpaper & File Explorer Sync):**
  - Clicking **`Windows Look` / `RustWin Look`** in the **Hub header**, **System Tray**, or **Command Palette (`>theme`)** — or running **`rustwin look toggle`** — now switches the **entire desktop look** (`classic ↔ full`), restores authentic **Windows 10/11 Blue `#0078D4` DWM accent**, neutral titlebars (`ColorPrevalence = 0`, even when prior snapshots were missing!), and stock Windows wallpaper with live `WM_SETTINGCHANGE` broadcast across all open apps.
  - Renders **6 cached classic Windows Shell Stock Icons** (`SHGetStockIconInfo`: Desktop PC, Application, Audio, Shield, Fixed/Removable Drives) and crisp `6px/4px` Windows Fluent panel geometry across Hub & Quick Settings in Windows Native mode (`0.0 MiB` UI VRAM).
  - Supports a safe, user-owned local companion hook (`%LOCALAPPDATA%\RustWin\theme-sync-hook.ps1`, de-elevated to Medium IL) so external file managers and desktop panels can follow the switch. RustWin does not ship this script: without one, only Windows itself and RustWin windows change.

- **Built-In Native Pure-Rust Everyday Tools (`rustwin build`, `hash`, `du`, `find`, `dev` — 0 External Crates):**
  - **`rustwin build` (Zero-CMake `.exe` Builder):** auto-discovers MSVC (`cl.exe` + exact `INCLUDE`/`LIB` + Windows SDK without `vcvars64.bat`), `clang++`, `g++`, and `rustc`/`cargo` — compiles `.c`/`.cpp`/`.rs` files or simple `rustbuild.toml` projects straight into standalone `.exe` binaries with zero CMake needed (`--doctor`, `--init`, `--release`, `--run`). `Kitware.CMake` in the optional catalog is downgraded to `2/5 Situational` (only for external C++ repos with `CMakeLists.txt`).
  - **`rustwin hash`, `du`, `find`, `dev`:** built-in streaming FIPS 180-4 SHA-256 verifier, bounded non-reparse disk-usage analyzer (`WinDirStat` CLI), fast file & text search (`fd`/`rg` fallback), and offline UUID v4 (`BCryptGenRandom`), Base64, hex & RFC 8259 JSON formatter.
- **1-Click Instant `Windows ↔ RustWin` Theme Toggle & Unmissable Updates Everywhere:**
  - Dedicated 1-click **`Windows UI` / `RustWin UI`** pill directly in the **Hub top header**, **System Tray**, and **Command Palette (`>theme`)** — flips live in `< 10 ms` between authentic Windows Light/Dark + DWM Accent and your last RustWin theme (Solar Forge / Nebula / etc.).
  - Upgraded **`↻ Updates`** in Hub header (clear accent border, bold **`Update → vX.Y.Z`** pill when available, ALWAYS re-checks GitHub on click even from `UpToDate`), plus **`>update`** & **`>build`** in Command Palette (`Win+Alt+Space`) and **`↻ Update`** in Quick Settings (`Win+Alt+Q`).
- **Upgraded Plugins Hub (`14` Built-In Modules, `1/5..5/5` Ratings & Smart MS Office / Adobe / WinRAR Detection):**
  - Expanded **`Built-in RustWin Modules`** from 8 → **14** real built-in tools (adding Zero-CMake Builder, Native CLI Tools, Doctor v2, NVMe SMART/TRIM, AppContainer Sandbox & AI Undo, and Anomaly Radar/Locksmith/BSOD), pinned all 8 core RustWin tools at the top of **`Custom Plugins`** and **`Installed`**.
  - Added honest **`5/5 Essential` .. `1/5 Niche`** recommendation scores and plain-language *"What it's for"* descriptions across all **91** catalog apps, plus smart commercial-incumbent detection (`detect_paid_incumbents`) in both Hub and Setup Screen 2: if Microsoft Office / Adobe / WinRAR is already installed, RustWin politely marks free alternatives as *"optional switch"* instead of pre-checking them; if missing, recommends our free default in 1 click!
- **Includes Everything from `v2.3.1`:** Authentic Windows Fluent Dark/Light + live DWM Accent + native `SHGetStockIconInfo` icons across all 5 GUI binaries, 3-Card Setup Wizard (`Familiar Windows` · `Windows + All RustWin` · `Full RustWin OS`), `Hub → Startup` snap-back fix, 15 Amazon Kani proofs, and full Windows 10 (22H2+) & Windows 11 support.

<details>
<summary><strong>The 8 Zero-VRAM Native Binaries (Apache-2.0 · +crt-static · 0 external crates)</strong></summary>

*Every binary uses pure Win32 GDI (`0.0 MiB` process-dedicated UI VRAM; Windows DWM still composites windows).*

| Binary | Process UI VRAM | Role |
|---|---:|---|
| `rustwin-setup.exe` | **0.0 MiB** | 1-File 3-Mode Setup Wizard (`Familiar Windows` · `Windows + All RustWin` · `Full RustWin OS`), 6 optional WinGet packs, in-setup `Restore Windows`, owned-manifest `0-diff` uninstaller |
| `rustwin-hub.exe` | **0.0 MiB** | 8-Tab Native Win32 Hub (TaskMgr+VRAM, **Plugins** — 8 built-in module toggles, Safe Local Plugins & 91-Package 6-Pack Store, Notifications, WASAPI Mixer, Control Panel with 3 visual modes, live Windows Light/Dark + DWM accent & 50 hover tooltips, Startup, System + Doctor v2 + FS/USB Privacy, About + Updater) |
| `rustwind.exe` | **0.0 MiB** | Background VRAM & P/E-Core Governor, 37-App IDE/Compiler Shield, Anti-Stutter GPU-Starvation Shield, Auto-Scenes v0 (`build`/`call`), `gpu-lease/1` Pipe Broker, Single-Daemon-Per-Session takeover, single audited `OpenProcess`, `Ctrl+Win+Esc` Panic Rescue |
| `rustwin-mcp.exe` | **0.0 MiB** | 18-Tool Zero-Crate MCP Server (`stdio` JSON-RPC 2.0, Taint-Barrier, Immutable Control Plane Guard, AppContainer, AI Undo, Doctor, Radar, `atlas/1` verification, `--print-manifest`) |
| `rustwin-palette.exe` | **0.0 MiB** | Command Palette (app + file search & countdown timer), ShareX-grade Snip & Annotate Editor (`--snip`, `Ctrl+Shift+S`), DWM Window Switcher, DPAPI Clipboard, WinRT OCR, GGUF Fit |
| `rustwin-bar.exe` | **0.0 MiB** | Dual-Look aware push-driven OSD & Quick Settings Flyout (`\\.\LCD` + DDC/CI + Night Light + Audio Switcher + Awake/Display-Off, 6 WCAG themes) |
| `rustwin-pad.exe` | **0.0 MiB** | Plain-Text Win32 Notepad Replacement (RichEdit, O(1) cursor telemetry, UTF-8/UTF-16 & LF/CRLF toggle, `WM_QUERYENDSESSION` unsaved-data guard) |
| `rustwin.exe` | **0.0 MiB** | Unified Native CLI (`look`, `update`, `doctor`, `fix`, `privacy`, `atlas`, `display`, `locksmith`, `sandbox`, `undo`, `radar`, `mcp-setup`, `lease`, `vram fit`, `profile`, `drift`, `sovereignty`, `path-audit`, `breakers`, `prove`) |

</details>

<details>
<summary><strong>6 Optional Curated WinGet Packs (91 Verified Packages — All Unchecked by Default)</strong></summary>

Every package displays its license, estimated size, what it replaces, and `⚠` notices (proprietary/telemetry/large size). Installations run sequentially in **Medium-IL** inside `rustwin-hub --apply-packs` with already-installed detection (`0x8A15002B`/`0x8A150061`), cancel support, and retry-failed.

1. **Coding Lite (15 apps):** Git, GitHub CLI, Windows Terminal, PowerShell 7, VS Code / VSCodium (radio pair), Zed, Python `uv`, Rustup, Node.js LTS, `ripgrep`/`fd`/`bat`, DevToys.
2. **Coding Heavy & Visual Studio (13 apps):** Visual Studio 2022 Build Tools (C++ workload `--override`) / Visual Studio 2022 Community / Visual Studio 2026 Community (radio group), JetBrains Toolbox, CMake, Ninja, LLVM, .NET SDK, Podman/Docker, DBeaver.
3. **Office, PDF & Notes (15 apps):** ONLYOFFICE / LibreOffice (radio pair), SumatraPDF, PDF24, PDF Arranger, Obsidian / Joplin / Logseq (radio group), Betterbird, Everything, Crow Translate, Typst, calibre.
4. **Creative, Photo, Video, 3D & Audio (17 apps):** GIMP 3, Krita, Paint.NET, PhotoCraft, RapidRAW, darktable, Inkscape, Blender, Kdenlive, LosslessCut, HandBrake, OBS Studio, Tenacity, FFmpeg, mpv / VLC (radio pair).
5. **Gaming, Monitoring & Hardware (14 apps):** HWiNFO, MSI Afterburner, FanControl, LatencyMon, CrystalDiskInfo, DisplayCAL, Steam, Heroic, Playnite, Discord / Vesktop, Sunshine / Moonlight.
6. **Privacy & Essentials (17 apps):** NanaZip, LocalSend, KeePassXC, Bitwarden, Mullvad / WireGuard, simplewall, qBittorrent, UniGetUI, WinDirStat, Krokiet, Handy (offline Whisper), Snappy Driver Installer Origin.

</details>

<details>
<summary><strong>Native OS Utilities, IDE Shield, Agent Safety & High-Confidentiality FS/USB Privacy</strong></summary>

- **IDE, Compiler & Creative Shield + Auto-Scenes v0:** Protects **37** compilers, IDEs, language servers, and creative engines (`devenv.exe`, `code.exe`, `cl.exe`, `rustc.exe`, `cargo.exe`, `msbuild.exe`, `idea64.exe`, `zed.exe`, `blender.exe`, etc.) from throttling/ForceWARP while never protecting telemetry (`vctip.exe`). **Build Scene** auto-acquires a sleep-preventing `AwakeGuard` while compiling; **Call Scene** suppresses non-critical OSD banners while a microphone is active.
- **System, Hardware & Self-Healing Doctor (`Hub → System` / `rustwin fix`):** 6 reversible repair cards (MS Store/WinGet, Windows Update, Audio/BT/Spooler, Network/DNS/SMB, dynamic `[experimental]` `.wslconfig` RAM guardrails, Gaming Focus); NVMe/SATA SMART health, wear/temp & native **TRIM (`Optimize-Volume`)**; Stay Awake & Display Off; Camera/Mic live audit & IPv4/IPv6 Port Killer (`GetExtendedTcpTable`); kernel `PAGEDU64` & user-mode `MDMP` BSOD parser; RAMMap & Working Set trim; native ICMP Ping (`IcmpSendEcho`), DNS query/flush (`DnsQuery_W`), and `hosts` editor; 7-surface Deep Autoruns & live `PATH`/Env editor; Monitor Layout Lock + DDC/CI; Native File Locksmith (`rstrtmgr.dll`); `0 OpenProcess` EWMA Anomaly Radar & Hung Window Killer (`IsHungAppWindow` / `SendMessageTimeoutW`).
- **High-Confidentiality FS Privacy & USB SSD Guard (`Hub → System → Tools → Files & USB` / `rustwin privacy`):**
  - Lossless JPEG EXIF/GPS, PNG chunk, and NTFS ADS `:Zone.Identifier` metadata stripper (+ PDF/Office/MP4 container inspector).
  - **8 Non-Elevated Windows FS Trace Categories:** Recent `.lnk`, Jump Lists, Explorer Thumbnail Cache, Search/Run MRU, MOTW `:Zone.Identifier`, `ShellBags` (`BagMRU`), `MountPoints2`, and `RecentDocs`.
  - Honest media-aware `BCryptGenRandom` file shredder (explicit SSD wear-leveling caveat + TRIM warning), USB AutoRun block + Read-Only toggle, true `BusType == USB` external USB SSD detection, native NTFS USN Journal (`FSCTL_QUERY/DELETE_USN_JOURNAL`), and date-cutoff volume audit/purge (`rustwin privacy volume-audit <drive> --after YYYY-MM-DD`).
- **Agent-Native Control Plane (`rustwin-mcp.exe`):**
  - **18 Typed JSON-RPC 2.0 MCP Tools** with progressive discovery (`rustwin_search_tools`), uniform `dry_run: true` default, bounded stdin framing, fail-closed omitted-taint handling, and FIPS 180-4 SHA-256 manifest pinning (`--print-manifest`).
  - **Win32 AppContainer Sandbox (`rustwin sandbox run` / `rustwin_sandbox_run`):** `CapabilityCount = 0`, explicit `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`, Job Object `KILL_ON_JOB_CLOSE` (works on all Windows 10/11 editions including Home), plus zero-escape `wsb.exe` Honeypot configs for Pro/Enterprise.
  - **OS-Level AI `Diff / Receipt / Undo` (`ai-receipt/1`) & Capability Leases (`cap-lease/1`):** Read-only diff preview, SHA-256 hash-chained journal, stale-edit conflict check before byte-for-byte rollback, and CaMeL taint barriers (`Voice`/`Web`/`Document`/`ExternalMcp` cannot invoke mutating tools).

</details>

<details>
<summary><strong>Windows 10 (22H2 Build 19045+) Technical Compatibility & CI Coverage</strong></summary>

- **Zero Win11-Only PE Imports:** All 8 pure-Win32 `+crt-static` binaries (`0` `VCRUNTIME140.dll` imports, `0` Win11-only DLL/symbol imports in IAT) run on Windows 10 22H2+ (`10.0.19045.0+`) and Windows 11 using unshimmed `RtlGetVersion` build gating.
- **Native Win10 Adaptations:** Top/Left/Right taskbar workarea & wing anchoring (`Shell_TrayWnd`/`Shell_SecondaryTrayWnd`), square 90° active borders + 1px GDI popup rims on `< 22000`, `Segoe UI` / `Consolas` font fallbacks, pre-show dark titlebar (`DWMWA 20 → 19`), Win10 `SearchApp.exe` + `InputApp\TextInputHost.exe` + `OverlayTestMode=5` MPO + `ShellFeedsTaskbarViewMode=2` + `LxssManager` protection + kernel BSOD `PAGEDU64` parsing + WinGet `< 1.4` flag gating.
- **CI Smoke Coverage:** Alongside `windows-latest`, CI runs a dedicated `win10-compat-smoke` job on **`windows-2022` (NT 10.0 Build `20348 < 22000`, Windows 10 kernel/UI/DWM codebase)** verifying full workspace tests, `+crt-static` Gate G7, CLI smoke, and live offscreen GDI PNG renders of Hub & Setup. *(Note: `windows-2022` proves non-Win11 NT kernel/DWM compatibility; consumer Windows 10 22H2 interactive audio/Store flows remain community-tested.)*

</details>

---

## Formal Verification & Engineering Honesty (`Verified` vs. `Not Verified`)

- **Verified Automatically in CI:**
  - **Amazon Kani Formal Verification (`.github/workflows/formal-verify.yml`):** **15 bounded symbolic CBMC proofs** across 4 suites on `ubuntu-latest`:
    - `crates/rustwin-mcp/kani_verify.rs` + `src/security.rs` (6 proofs): Taint-Barrier fail-closed allowlist (including omitted taint = untrusted), Read-Only mode mutation denial, and Immutable Control Plane Guard blocking UNC/device/relative/NTFS-ADS/Startup/PowerShell profiles/`.claude*`/`.cursor`/`.codex`/`.vscode`/`.cargo`/`.git/config`/`plugins-consent.tsv`/`RustWin\plugins` paths with 0 panics.
    - `crates/rustwin-vram/src/lease.rs` (4 proofs): `cap-lease/1` expired lease denial, revoked lease denial, untrusted taint (`Voice`/`Web`/`Document`/`ExternalMcp`) mutating denial, and `IrreversibleExternal` human-confirmation gate.
    - `crates/rustwin-vram/src/display.rs` (1 proof): DDC/CI brightness scaling (`0..=u32::MAX`) overflow-freedom and `[0..=100]` / `[0..=max]` bounds.
    - `crates/rustwin-vram/src/atlas.rs` (4 proofs): `atlas/1` strict cross-vendor family separation (`Anthropic != OpenAI != Google != LocalOpenAI`), ambiguous model-name rejection, Lean 4 fail-closed anti-cheat proof scanner, and SHA-256 hash-chain tamper detection.
    - *Honest Kani Scope:* Kani proves sequential pure-Rust policy logic and arithmetic invariants within bounded CBMC unwind — it does **not** prove Win32 kernel/FFI behavior, multithreaded races, or host OS compromise.
  - **Build, Lint & Security Gates (`.github/workflows/ci.yml`):** `cargo clippy --workspace --all-targets --locked -- -D warnings` (`0` warnings, default + `--all-features`), full workspace unit & ABI test suite (`600+` tests, default + `--all-features`), **Gate G1** (`0` external crates, `1` audited `OpenProcess` in `gpu_prio.rs`, denylist), **Gate G2** (`/Brepro` bit-for-bit reproducibility verified in CI on `rustwind.exe`), **Gate G6** (`0` leaked local paths or disabled opt-in strings across all 8 EXEs), **Gate G7** (`0` `VCRUNTIME140.dll` imports via `+crt-static` + PE LoadConfig `DependentLoadFlags == 0x0800` across all 8 EXEs), **`win10-compat-smoke`** (`windows-2022` Build `20348 < 22000`), and automated **`0-diff` install → upgrade → uninstall E2E**.
- **Not Verified in CI:**
  - Authenticode code signatures (SignPath Foundation OSS onboarding is pending; verify `SHA256SUMS.txt` before running).
  - Hardware-specific monitor DDC/CI firmware quirks, consumer Windows 10 22H2 interactive audio/Store flows, live third-party WinGet network downloads inside CI runners, and `wsb.exe` Windows Sandbox launch (Pro/Enterprise only; unavailable on Windows Home).

---

## Documentation

- [docs/GPU_LEASE_PROTOCOL.md](docs/GPU_LEASE_PROTOCOL.md) — Open `gpu-lease/1` cross-runtime VRAM arbitration protocol
- [docs/RECEIPTS_PROTOCOL.md](docs/RECEIPTS_PROTOCOL.md) — Pre-registered paired ABAB benchmark protocol (`rustwin prove`)
- [docs/SECURITY_ZERO_TELEMETRY.md](docs/SECURITY_ZERO_TELEMETRY.md) — Zero-telemetry offline Windows security architecture
- [SECURITY.md](SECURITY.md) · [CODE_SIGNING_POLICY.md](CODE_SIGNING_POLICY.md) · [CHANGELOG.md](CHANGELOG.md) · [ROADMAP.md](ROADMAP.md) · [CONTRIBUTING.md](CONTRIBUTING.md) · [llms.txt](llms.txt) · [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md)
