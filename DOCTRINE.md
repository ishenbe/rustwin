# RustWin OS — Architecture Doctrine v6.1 (Zero-VRAM Daily-Driver Standard)

> **Current Status (`v2.3.0`):** Defines the production **RustWin OS Core** — a pure-Win32, zero-dependency control plane for **Windows 10 (22H2+) & Windows 11** workstations — and the **7 Laws** every change must pass before reaching users.
>
> **Evidence tags:** **[code]** verified in source at this revision · **[ci]** enforced automatically in GitHub Actions · **[gate]** pre-registered threshold, not a claim · **[gap]** open work item. Untagged performance numbers are forbidden in this file.

---

## 0. Scope, Identity & Retired Legacy Claims

- **Product formula:** Native pure-Win32 control plane for Windows 10 (22H2+) & Windows 11 workstations — Task Manager + per-process VRAM, per-app WASAPI mixer, Unified Plugins & Modules Hub, VRAM/GPU/IDE governor, instant Command Palette + Snip/OCR, High-Confidentiality FS/USB Privacy tools, and 18-tool local MCP server. **Not** an OS rewrite and **not** a compulsory Explorer replacement.
- **RustWin Core (`v2.3.0`):** **8** pure-Rust Win32 binaries + 1 shared library (`rustwin-vram`), **0 external crates [code][ci]**, **`0.0 MiB` process-dedicated UI VRAM** (Win32 GDI + 32bpp DIBs; Windows DWM still composites windows), **`+crt-static`** (`0` `VCRUNTIME140.dll`) + PE LoadConfig `DependentLoadFlags == 0x0800` **[ci]**, **0 Admin** default User-scope install. Runs in **Stage A** beside `explorer.exe`. Never patches `ntoskrnl.exe`, loads no driver, injects no DLL, writes no foreign process memory.
- **Optional Stage B external shell host:** Out-of-core and experimental only; never required by Core and gated behind Law 4 parity checks.

| Retired legacy claim | Current `v2.3.0` truth |
|---|---|
| Browser Control Center `:8777/taskmgr` as the Task Manager | Native `rustwin-hub.exe`; `:8777` HTTP server & `dashboard.html` **permanently removed** [code] |
| `explorer.exe = 0` as the core product | **Stage A** (`explorer.exe` alive, **Familiar Windows** default or **Full RustWin OS** opt-in) is default; Stage B is experimental |
| Single palette / Win11-only UI assumptions | 6 WCAG-checked themes + Win10 (`< 22000`) & Win11 (`>= 22000`) `RtlGetVersion` build gating [code][ci] |
| Unpaired VRAM/latency numbers as achieved SLOs | Removed as claims; performance targets live only as **[gate]** until proven via paired ABAB |
| External AI assistant stacks & cloud agents inside Core | Quarantined out of Core; Core exposes local stdio `rustwin-mcp.exe` and `gpu-lease/1` only [code] |
| Destructive service-disable & Store-app debloaters | Forbidden; service audits stay reversible, never disable `WbioSrvc`/`SysMain`/`Xbl*` or touch Defender/WU |

---

## 1. System Inventory (`v2.3.0`)

| Binary | Role |
|---|---|
| `rustwin-hub.exe` | 8-tab native Win32 Hub: TaskMgr+VRAM, **Plugins** (8 built-in module toggles, Safe Local Plugins, 91-app WinGet catalog), Notifications, WASAPI Mixer, Control Panel (Dual-Look `15s` revert, 6 WCAG themes, RU/EN, hover tooltips), Startup, System (Doctor v2, Hardware/Net/Disk, FS/USB Privacy), About + opt-in updater |
| `rustwind.exe` | Always-on governor: EcoQoS + WDDM GPU priority, 37-app IDE/Compiler Shield, Anti-Stutter GPU-Starvation Shield, Auto-Scenes v0, anti-cheat pause (`1` audited `OpenProcess`), single-daemon elevated takeover, tray icon, `SAFE` hotkeys, `Ctrl+Win+Esc` panic rescue, battery/`D3cold` guard [code] |
| `rustwin-bar.exe` | Dual-Look aware push-driven OSD + Quick Settings flyout (`\\.\LCD` + DDC/CI brightness, Night Light `6500–3000 K`, output picker, mic mute, Awake/Display-Off) |
| `rustwin-palette.exe` | Native Command Palette (app + file search & countdown timer), ShareX-grade Snip & Annotate editor, DWM Window Switcher, DPAPI Clipboard, WinRT OCR, GGUF Fit |
| `rustwin-mcp.exe` | 18-tool local stdio JSON-RPC 2.0 MCP server (Taint-Barrier, Immutable Control Plane Guard, AppContainer sandbox, `cap-lease/1`, `ai-receipt/1` Undo, `atlas/1`) |
| `rustwin-pad.exe` | Frozen plain-text Win32 RichEdit notepad (UTF-8/UTF-16, LF/CRLF, find/replace, `WM_QUERYENDSESSION` unsaved-data guard) |
| `rustwin.exe` | Unified native CLI (`look`, `update`, `doctor`, `fix`, `privacy`, `atlas`, `display`, `locksmith`, `sandbox`, `undo`, `radar`, `mcp-setup`, `lease`, `vram fit`, `profile`, `drift`, `prove`) [code] |
| `rustwin-setup.exe` | 1-file LZMS + SHA-256 Dual-Look installer, 6 optional WinGet packs, in-setup `Restore Windows`, owned-manifest `0-diff` uninstaller |

- **Build [code][ci]:** Rust edition 2024, `rust-version = 1.88`; release `opt-level = "s"`, `lto = "fat"`, `codegen-units = 1`, `strip = true`, `panic = "abort"`, `+crt-static`, `/DEPENDENTLOADFLAG:0x800`. Every `crates/*/Cargo.toml` depends only on path crate `rustwin-vram` → **0 external crates**.
- **Themes [code]:** 6 WCAG-checked themes (`SolarForge`, `NebulaGlass`, `OrbitalCockpit`, `LuminousStudio`, `DaylightStudio` light, and Windows `System` accent), shared across Core GUI surfaces.
- **Hotkeys [code]:** `SAFE` profile by default (zero `Ctrl+Alt+Arrows` / `F1–F6` / `AltGr` / `Ctrl+Shift+Space` theft); `Ctrl+Win+Esc` triggers immediate Familiar Windows panic rescue.

---

## 2. Architecture (`v2.3.0`)

```text
Stage B (opt-in)   Optional external shell host (outside Core; enabled only after Law 4 parity gates pass)
────────────────────────────────────────────────────────────────────────────────────────────────────
RustWin Core       Surfaces  rustwin-hub · rustwin-palette · rustwin-bar · rustwin-pad
Stage A default    Control   rustwind (governor · SAFE hotkeys · tray · anti-cheat pause · gpu-lease/1)
0 Admin, 0 crates  Agent     rustwin-mcp (18 local stdio tools · AppContainer · cap-lease/1 · ai-receipt/1)
0.0 MiB UI VRAM    Tooling   rustwin (CLI + opt-in HTTPS/SHA-256 updater) · rustwin-setup (0-diff installer)
                   Shared    rustwin-vram (gpu_prio · policy · ipc · nt_basis · plugins · privacy · atlas)
────────────────────────────────────────────────────────────────────────────────────────────────────
Windows 10 / 11    explorer.exe (Stage A shell) · NT kernel · WDDM/DXGI · NTFS · Defender · Update
(22H2+ / 19045+)   untouched: no kernel patch, no driver, no DLL injection
```

IPC = local SDDL-hardened named pipe (`\\.\pipe\rustwin-os`, [docs/GPU_LEASE_PROTOCOL.md](docs/GPU_LEASE_PROTOCOL.md)) + atomic state files. Zero background network calls [code].

---

## 3. The 7 Non-Negotiable Daily-Driver Laws

### Law 1 — Single Control Plane & Zero Duplication
Every user intent has **one owner per stage**. Non-owners may feed data over local IPC only — never draw competing surfaces, hijack hotkeys, or spawn browser-hosted dashboards. Elevated + Medium-IL sessions enforce **Single-Daemon-Per-Session** mutex takeover so duplicate tray icons or conflicting governors never coexist [code].

### Law 2 — App-First Instant Search
1. **Multi-source app discovery:** Start Menu `.lnk` (dedicated cap ≥600), non-HTTP `.url` game shortcuts, Steam/App Paths/Uninstall registry entries, running windows, and local file search.
2. **Executable suffix hint & noise suppression:** Strip trailing `.exe`/`.lnk` before matching stems; launchables receive positive bias while noise extensions (`.dll .pdb .log .tmp` etc.) are penalized unless explicitly typed.
3. **Locale:** RU↔EN keyboard layout swap (`ыеуфь` → `steam`), `ё→е`.
4. **Latency [gate]:** app-tier first paint ≤ 20 ms warm; file tier appends below without reordering under cursor.

### Law 3 — Native Windows Icon Parity
Never permanently cache transient icon misses (`E_PENDING`, timeouts, failed `SHGetFileInfoW`). Use async Win32 icon extraction (`CopyIcon`, never destroying foreign `HICON`s), DPI-appropriate icon sizes, and `SHGFI_USEFILEATTRIBUTES` fallbacks when `OpenProcess` is denied [code].

### Law 4 — Stage A Default, Dual-Look Safe, Stage B Parity-Gated
Stage A (`explorer.exe` alive, **Familiar Windows** default, 0 Admin, `SAFE` hotkeys) is the only default. Switching to **Full RustWin OS** enforces a 15-second auto-revert confirmation and `Ctrl+Win+Esc` panic rescue [code]. Any external Stage B shell remains experimental until Tray/Overflow, Fullscreen yield, Multi-Monitor hot-plug/DPI, Icons, and `<= 2.0 s` crash recovery **[gate]** pass.

### Law 5 — Game, IDE & Compute GPU Coexistence
- **`0.0 MiB` process-dedicated UI VRAM [code]:** Core surfaces use Win32 GDI + 32bpp DIBs only (no D3D/WebView2 device).
- **WDDM priority & IDE Shield [code]:** 37 IDEs/compilers/creative engines are shielded from throttling; Anti-Stutter GPU-Starvation Shield protects interactive UI under discrete VRAM pressure (`>= 90%` enter, `<= 82%` exit); foreground games take priority over background compute; `(pid, creation_time)` defeats PID reuse.
- **Anti-cheat & laptop safe [code]:** Single audited `OpenProcess` gateway blocks mutating handles on anti-cheat processes (`vgc`/EAC/BattlEye/FACEIT); on battery, high-res timers & GPU polling stop (`D3cold` friendly).
- **Gate:** Paired ABAB per governor change (`rustwin prove`); regression on game 1%-low FPS or compute throughput = fail **[gate]**.

### Law 6 — Honest Own / Integrate / Drop Matrix

| Class | Subsystem | Disposition |
|---|---|---|
| **Own** | VRAM / GPU / IDE governor (`rustwind`), 8-tab Hub (`rustwin-hub`), Palette + Snip/OCR (`rustwin-palette`), push-driven Bar/OSD (`rustwin-bar`), 18-tool local MCP (`rustwin-mcp`), CLI + 0-diff Setup (`rustwin`, `rustwin-setup`) | Core Stage A control plane (`Apache-2.0`, 0 external crates) |
| **Own (frozen)** | `rustwin-pad`, `rustwind` snap tiler | Maintenance only; no file-association takeover |
| **Integrate** | 91 optional WinGet packages (`Hub → Plugins`) & Medium-IL SHA-256-pinned Safe Local Plugins | Opt-in user choice only; never bundled into Core EXEs |
| **Drop / Retire** | Remaining unused experimental Stage B duplicate UI hooks *(already removed: `:8777` web UI, `dashboard.html`, `notify.rs` panel)* | Retire cleanly without touching Stage A stability |
| **Never** | Kernel drivers, DLL injection, `ntoskrnl` patches, UAC bypass, blind service/Defender/Appx debloaters | Strictly forbidden |

### Law 7 — Hard Engineering & Verification Gates
1. `cargo clippy --workspace --all-targets --locked -- -D warnings` = 0 and workspace tests = 100% (default + `--all-features`) **[ci]**.
2. **Gate G1 (`0` external crates, `1` `OpenProcess`, denylist)**, **Gate G2 (`/Brepro` bit-for-bit `rustwind.exe`)**, **Gate G6 (binary hygiene)**, and **Gate G7 (`+crt-static` + `DependentLoadFlags == 0x0800`)** across all 8 EXEs **[ci]**.
3. **15 Amazon Kani CBMC proofs** across 4 suites (`ubuntu-latest`) + **`win10-compat-smoke`** (`windows-2022`, Build `< 22000`) **[ci]**.
4. **Non-aliasing `WndProc`:** `RefCell`/atomics across 100% of Core GUI surfaces [code].
5. **Paired ABAB benchmarks:** `n >= 4` interleaved pairs, fixed thresholds, raw receipts ([docs/RECEIPTS_PROTOCOL.md](docs/RECEIPTS_PROTOCOL.md)) **[gate]**.
6. **0-diff rollback:** automated install → upgrade → uninstall E2E leaving 0 leaked files, shortcuts, PATH entries, or registry keys **[ci]**.

---

## 4. Compliance Ledger (`v2.3.0`)

| Law | Status | Notes / Open Work |
|---|---|---|
| 1 Single control plane | **[met in Stage A]** | `:8777` web UI & `notify.rs` deleted; Single-Daemon-Per-Session takeover live [code]; legacy Stage B cleanup queued [gap] |
| 2 App-first search | **[met in code]** | Multi-source app + file search, `.exe`/`.lnk` hint, noise penalty, RU↔EN swap in `rustwin-palette` [code] |
| 3 Icon parity | **[met in code]** | Async Win32 icons (`CopyIcon`), retry TTL, DPI sizing, STA COM, `SHGFI_USEFILEATTRIBUTES` fallback [code] |
| 4 Stage A / Dual-Look | **[met in code][ci]** | Familiar Windows default, `15s` auto-revert, `Ctrl+Win+Esc`, Win10+Win11 `RtlGetVersion` gating; Stage B remains opt-in [gap] |
| 5 GPU coexistence | **[met in code]** | 37-app IDE shield, Anti-Stutter hysteresis, anti-cheat safe gateway [code]; multi-machine paired ABAB publication open [gap] |
| 6 Own / Integrate / Drop | **[met in Core]** | Unified Plugins Hub (8 modules + Safe Local Plugins + 91 optional WinGet apps); zero GPL/debloater bundling [code] |
| 7 Hard gates | **[met in CI]** | Gates G1/G2/G6/G7, 15 Kani proofs, `win10-compat-smoke`, `0-diff` E2E green [ci]; SignPath OSS signing pending onboarding [gap] |

---

## 5. Change Control
- **Code beats docs.** Any mismatch between `DOCTRINE.md` and source code is a bug to fix in the same change.
- **Release Discipline (`v2.3.x`):** Preserve all 7 Laws, complete pending SignPath Foundation signing, and publish multi-machine paired ABAB receipts (`rustwin prove`) before making throughput/FPS claims.
- Every edit tags new numbers (`[code]` / `[ci]` / `[gate]` / `[gap]`), updates §4, and keeps this file ≤ 220 lines.

See [ROADMAP.md](ROADMAP.md), [SECURITY.md](SECURITY.md), [CODE_SIGNING_POLICY.md](CODE_SIGNING_POLICY.md), [CHANGELOG.md](CHANGELOG.md), [docs/GPU_LEASE_PROTOCOL.md](docs/GPU_LEASE_PROTOCOL.md).
