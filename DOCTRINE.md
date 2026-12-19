# RustWin OS — Architecture Doctrine v6.0 (Zero-VRAM Daily-Driver Standard)

> **Supersedes v5.0 in full.** v5.0 described a 7-layer "NT-userland OS replacement" that drifted far from the code (17+ contradictions found in independent clean-context audits). v6.0 defines the actual product — a **native zero-VRAM GPU-workstation control plane** — and the **7 Laws** every change must pass before it reaches a daily driver.
>
> **Evidence tags:** **[code]** verified in source at this revision · **[release]** `v0.8.0-alpha.1` release artifact figure · **[gate]** pre-registered threshold, not a claim · **[gap]** law not yet met (blocking work item). Untagged performance numbers are forbidden in this file.

---

## 0. Scope, Identity & Retired v5.0 Claims

- **Product formula:** Native zero-VRAM control plane for Windows 11 GPU workstations — Task Manager, per-app WASAPI mixer, Startup manager, VRAM/GPU governor, instant app launcher, and reversible audit journal. **Not** an OS rewrite and **not** a compulsory Explorer replacement.
- **RustWin Core:** 7 pure-Rust Win32 binaries + 1 shared library (`rustwin-vram`), **0 external crates [code]**, **0.0 MiB dedicated UI VRAM** (GDI + 32bpp DIB), **0 Admin** user-scope install. Runs in **Stage A** beside `explorer.exe`. Never patches `ntoskrnl.exe`, loads no driver, injects no DLL, writes no foreign process memory.
- **Optional Stage B companion (`rustyfiles`):** external file manager / shell host outside Core (GPUI-rendered, external crates, MFT name index, opt-in Stage B host).

| Retired v5.0 claim | v6.0 truth |
|---|---|
| Browser Control Center `:8777/taskmgr` as the Task Manager | Native `rustwin-hub.exe`; `:8777` HTTP server & `dashboard.html` **permanently removed** [code] |
| `explorer.exe = 0` as the core product | **Stage A** (`explorer.exe` alive) is the only default; **Stage B** is experimental, opt-in, parity-gated (Law 4) |
| `border-radius: 0` dogma, single palette, "23 unique SVG icons" | 5 WCAG-checked themes + Win11 DWM rounded surfaces (`DWMWCP_ROUND`); SVGs were web-only |
| Desktop VRAM `2,715 → 1,136 MiB`, `<=15 ms` Alt+Tab, `<=2.0 s` fallback as achieved SLOs | Never proven under paired ABAB → removed as claims; survivors live only as **[gate]** |
| Layer 6 Micro-AI (e5 / siglip2 / Qwen3 / whisper) & Mei/AI Universe inside Core | Not Core; quarantined for extraction into optional local-IPC plugin (`rustwin-ai`) |
| Tier A service-disable & Store-app deletion ("Removed Notepad/Calc/ScreenSketch") | Audit only; scripts generated strictly from `SERVICE_CATALOG` (zero UI/script drift), never disable `WbioSrvc`/`SysMain`/`Xbl*` |
| RustWin replaces every stock app (Calc / Clip / Photos / PDF / Media / Net) | Superseded by the Own / Integrate / Drop matrix (Law 6) |

---

## 1. System Inventory (`v0.8.0-alpha.1`)

| Binary | Role |
|---|---|
| `rustwin-hub.exe` | Native Task Manager (tree/flat, disk KB/s, sparklines), per-app WASAPI audio + mic mixer, Startup manager (Run / StartupFolder / UWP / Tasks), Settings (5 themes, RU/EN), onboarding |
| `rustwind.exe` | Always-on governor: EcoQoS + WDDM GPU priority, game-aware yield, anti-cheat pause, tray icon, `SAFE` hotkey router, battery / `D3cold` guard; tiler + `kbd_hook` opt-in (OFF by default) [code] |
| `rustwin-bar.exe` | OSD + Quick Settings flyout (`\\.\LCD` + DDC/CI brightness, Night Light `6500–3000 K`, output picker, mic mute), Stage B wings |
| `rustwin-palette.exe` | Native app/window/clipboard/calc/OCR launcher with real Win32 icons & multi-source app discovery |
| `rustwin-pad.exe` | Frozen plain-text notepad (RichEdit, UTF-8/BOM/UTF-16, LF/CRLF, find/replace — no new features) |
| `rustwin.exe` | CLI (`doctor`, `status`, `bench`, `update --check/--verify`, `drift`, `vram`, `audio`, `hardware`, `clean`) — pure native CLI, `:8777` HTTP server removed [code] |
| `rustwin-setup.exe` | GUI user-scope installer / 0-diff uninstaller; 1-file Cabinet LZMS + SHA-256 bundle |

- **Build [code]:** Rust edition 2024, `rust-version = 1.88`; release `opt-level = "s"`, `lto = "fat"`, `codegen-units = 1`, `strip`, `panic = "abort"`. Every `crates/*/Cargo.toml` depends only on path crate `rustwin-vram` → **0 external crates**.
- **Themes [code]:** `SolarForge` (default), `NebulaGlass`, `OrbitalCockpit`, `LuminousStudio`, `DaylightStudio` (light, accent `#B45309`, 5.02:1 [release]), shared by Hub, Bar, Palette, Pad.
- **Hotkeys [code]:** `SAFE` profile (`9` active bindings in clean Core default: `Win+Alt+<key>` + `Ctrl+Alt+End`; `11`–`13` with opt-in `ai-ecosystem`; zero `Ctrl+Alt+Arrows` / `F1–F6` / `AltGr` / `Ctrl+Shift+Space` theft).

---

## 2. Architecture (as built)

```text
Stage B (opt-in)   rustyfiles shell host (dock · tray strip/overflow · notifications · control centre)
                   GPUI + external crates, outside Core; enabled only after Law 4 gates pass
────────────────────────────────────────────────────────────────────────────────────────────────────
RustWin Core       Surfaces  rustwin-palette · rustwin-hub · rustwin-bar · rustwin-pad
Stage A default    Control   rustwind: governor · SAFE hotkey router · tray icon · anti-cheat pause
0 Admin, 0 crates  Tooling   rustwin (CLI, diagnostics) · rustwin-setup (install, 0-diff uninstall)
0.0 MiB UI VRAM    Shared    rustwin-vram: gpu_prio · policy · ipc · nt_basis · crash_guard · os_native
────────────────────────────────────────────────────────────────────────────────────────────────────
Windows 11         explorer.exe (Stage A shell) · NT kernel · WDDM/DXGI · NTFS · Defender · Update
                   untouched: no kernel patch, no driver, no DLL injection
```

IPC = local SDDL-hardened named pipe (`\\.\pipe\rustwin-os`, [docs/GPU_LEASE_PROTOCOL.md](docs/GPU_LEASE_PROTOCOL.md)) + atomic state files. Zero background network calls [code].

---

## 3. The 7 Non-Negotiable Daily-Driver Laws

### Law 1 — Single Control Plane & Zero Duplication
**Origin bugs [code]:** two competing launchers; three notification surfaces (`wpn_toast` + `notify.rs` + rustyfiles + Action Center); two quick-settings panels; two bottom bands (`rustwin-bar` wings + rustyfiles dock); silent `:8777` web fallback; `Auto` hotkey profile silently jumping to `Classic` (34 IDE-breaking bindings).
**Rule.** Every user intent has **one owner per stage**. Non-owners may feed data over local IPC only — never draw a competing surface, hijack hotkeys, or spawn browser-hosted dashboards.

| Intent | Stage A owner | Stage B owner | Non-owners must |
|---|---|---|---|
| Find / launch apps & files | `rustwin-palette` | `rustwin-palette` (or rustyfiles QS with Law 2 parity) | One hotkey owner; no duplicate `Alt+Space` theft [gap] |
| Window switching | native `Alt+Tab` + palette `Win+Alt+S` | same | `kbd_hook` Alt+Tab / solo-Win intercept stays opt-in |
| Quick settings | Win11 Quick Settings + `rustwin-bar` (DDC/CI, `\\.\LCD`, Night Light, output, mic) | rustyfiles control centre | Wi-Fi/BT/VPN = read-only status + `ms-settings:`; hide duplicate flyout in Stage B [gap] |
| Notifications | Windows Action Center + toasts | rustyfiles notification center | `notify.rs` Win32 panel **deleted** [code]; `wpn_toast` = event source only |
| Taskbar / tray | `explorer.exe` | rustyfiles dock | Retire `rustwin-bar` Stage B wings once dock shows VRAM/°C [gap] |
| Global hotkeys | `rustwind` (`SAFE` default) | same | Never silently downgrade `Auto` → `Classic`; no silent web fallback |

### Law 2 — App-First Instant Search
**Origin bug:** typing `steam.exe` returned `.dll`/`.log` rows and never found Steam when installed outside Start Menu `.lnk` folders.
**Rule.**
1. **Multi-source app discovery:** Start Menu `.lnk` (dedicated cap ≥600, never crowded by curated actions) + non-HTTP `.url` game shortcuts (`steam://`, `com.epicgames.launcher://`) + `HKCU\Software\Valve\Steam\SteamExe` + `App Paths` (`HKCU`/`HKLM`) + `Uninstall` (`DisplayIcon` excluding `unins*`/`setup*`/`Windows\Installer`) + `shell:AppsFolder` (in rustyfiles) + running windows.
2. **Executable suffix hint:** strip trailing `.exe`/`.lnk` before matching app names/stems (`steam.exe` → `steam`), and keep `exe` stem in `search_blob`.
3. **Class-first ranking & noise suppression:** launchables (`.exe`/`.lnk`/`.appref-ms`/`.msc`/`.url`) receive positive bias (`+240` exact stem / `+60` partial); noise extensions (`.dll .sys .mui .ocx .drv .pdb .lib .obj .exp .ilk .rlib .rmeta .manifest .cat .log .tmp .etl .dmp .bak .cache .vdf .acf`) receive `-450` penalty UNLESS the user explicitly typed that extension.
4. **Locale:** RU↔EN keyboard layout swap (`ыеуфь` → `steam`), `ё→е`.
5. **Latency [gate]:** app-tier first paint ≤ 20 ms warm; file tier appends below without reordering under cursor.

**Gate.** Automated tests: `steam.exe` & `steam` → Steam #1; top-7 files for `steam` have 0 `NOISE` rows when launchables match; `steam.dll` explicit query still finds `steam.dll`.

### Law 3 — 100% Native Windows Icon Parity
**Origin bugs [code]:** `rustwin-palette` drew zero icons (text pills only); `rustwin-hub` stretched 16 px `SHGFI_SMALLICON`, cached `0` misses until 256-wipe, and showed grey dots on empty `exe_path`; `rustyfiles` cached non-urgent misses as `Slot::Failed` forever, skipped `E_PENDING` retry in `thumbs.rs`, and put all `shell:AppsFolder\*` icons in one `thumb_limit` root `""` (`STUCK_LIMIT = 2` starved every app icon).
**Rule.**
1. **Never permanently cache a transient failure.** `E_PENDING`, timeouts, `RootLeft`, and failed `SHGetFileInfoW` retry with bounded backoff (`8×25 ms` for `E_PENDING`; 4 retries in `image_cache`; 10 s TTL in `rustwin-hub`).
2. **Isolated timeout roots:** each `shell:AppsFolder\<id>` uses its own `thumb_limit` root (with a global cap on concurrent hung shell threads) so 2 hung UWP apps never starve other app icons.
3. **Real native icons on every surface:**
   - `rustwin-palette`: async worker thread (`COINIT_APARTMENTTHREADED`) fetching `SHGFI_ICON | SHGFI_LARGEICON` for files/shortcuts/folders and `WM_GETICON`/`GCLP_HICON` + `CopyIcon` (never destroying foreign HICONs!) for open windows; rendered via GDI `DrawIconEx` (0 VRAM).
   - `rustwin-hub`: DPI-appropriate extraction (`SHGFI_LARGEICON` when `size > 20`), `SHGFI_USEFILEATTRIBUTES` fallback on image name when `OpenProcess` is denied, larger path buffer (`1024` + dynamic fallback), proper `CoInitializeEx` (`RPC_E_CHANGED_MODE` safe).
   - `rustyfiles`: `E_PENDING` retry in `thumbs.rs`, retryable `shell_icon` failures in `image_cache.rs`, per-item `shell:` root in `thumb_limit.rs`, monochrome HICON + >260 char path support in `dock/icons.rs`.

**Gate.** Screenshot check across Hub, Palette, and Quick Search: ≥7/8 visible App/Window rows show real icons within ≤300 ms, 0.0 MiB Core VRAM growth.

### Law 4 — Stage A Default, Stage B Parity-Gated
**Rule.** Stage A (`explorer.exe` running, 0 Admin, `SAFE` hotkeys) is the default. Stage B (`rustyfiles` shell host) is explicitly experimental and opt-in only after all 5 gates pass on the target machine; on unstable storage (NVMe Event 129 > 0/week) stay on Stage A.

| Gate | Pass criterion [gate] |
|---|---|
| Tray / Overflow | All native tray icons present (incl. overflow); L/R/double click & menus forwarded; `TaskbarCreated` recovery |
| Fullscreen | Exclusive & borderless games + video: all bands yield cleanly (z-order, input, zero flicker) |
| Multi-Monitor | Per-monitor work area survives hot-plug, mixed DPI, sleep/resume, primary swap |
| Icons | Law 3 parity on dock, tray, and quick search |
| Recovery | Shell crash/hang → `explorer.exe` restored ≤ 2.0 s (`n ≥ 5`); `rustwin mode stock` & Safe Mode verified |

**Layout rule:** every insertion into a dock band (e.g. `ai_pills`) must ship a hit-rect parity test (`draw rect == hit rect`) at 100%, 175%, and 225% DPI.

### Law 5 — Game & Compute 100% GPU Coexistence
- **0.0 MiB UI VRAM [code]:** Core surfaces use GDI + 32bpp DIB only (no D3D device). Companion GPUI VRAM (`rustyfiles`) is accounted separately.
- **Game-aware WDDM priority [code]:** compute (`python`, `llama-*`, `UnrealEditor`, `blender`) with ≥128 MiB VRAM gets `GPU HIGH`. When a foreground 3D game holds ≥256 MiB or `mode = gaming`, background compute yields `HIGH → NORMAL` (never `IDLE`). Unfocused desktop hogs get `IDLE` + EcoQoS and restore on focus. `(pid, creation_time)` defeats PID reuse.
- **No surprise window hiding:** daemon background auto-minimizing of occluded windows is strictly opt-in via explicit `auto_minimize_occluded = true` (preserved on manifest rewrite, never forced by `mode = compute`; manual one-shot CLI `vram trim` commands stay explicit user actions).
- **Anti-cheat & laptop safe [code]:** hooks/trim pause while `vgc`/EAC/BattlEye/FACEIT run; on battery, 0.5 ms timer & GPU polling stop (`D3cold` friendly).
- **Storage & NIC hygiene:** no TCP/registry "optimizers"; never disable Pagefile or Memory Compression; QLC NVMe tuning is opt-in exported script only.

**Gate.** Paired ABAB per governor change: game 1%-low FPS and compute tokens/s, governor ON vs OFF; regression on either side = fail.

### Law 6 — Honest Own / Integrate / Drop Matrix

| Class | Subsystem | Disposition |
|---|---|---|
| **Own** | VRAM / GPU / CPU governor + modes (`rustwind`) | Crown jewel — beats stock Win11 and paid tools |
| **Own** | Native Task Manager + WASAPI mixer + Startup + Settings (`rustwin-hub`) | Crown jewel — replaces TaskMgr + EarTrumpet + Autoruns-lite in ~659 KiB [release], 0 VRAM |
| **Own** | Unified zero-VRAM launcher + switcher + secret-safe clip + transforms + capture overlay (OCR/Pin/Color) + `--note` scratchpad (`rustwin-palette`) | Single launcher (Law 1), must pass Laws 2 + 3 |
| **Own** | Brightness (`\\.\LCD` / DDC/CI), Night Light, OSD (`rustwin-bar`) | Only controls stock Windows lacks |
| **Own (frozen)** | `rustwin-pad`, `rustwind` snap tiler | Maintenance only; zero new features in `rustwin-pad`, no file-association takeover |
| **Own** | `rustwin` CLI (`doctor/status/bench/vram/drift/trim/restore`) + `rustwin-setup` | Zero-diff reversible tooling with Sacred Windows Guardrails (`trim` strictly HKCU-only) |
| **Integrate** | `rustyfiles` (file manager, MFT index, opt-in Stage B), System Informer, Autoruns, Everything, Simplewall, ShareX / Snipping Tool | Detect & launch/query via clean local IPC; never bundle GPL-3 or re-implement |
| **Drop / Retire** | `vdesk.rs` (`SW_HIDE` desktops), `tray_host.rs` standalone, Stage B `rustwin-bar` wings, `ai_pills` hardcoded paths *(already retired: `:8777` Web Control Center, `dashboard.html`, `notify.rs` panel)* | Remove remaining Stage B duplicates in focused PRs after parity checks |
| **Quarantine** | Optional AI modules (`micro_ai`, `voice`, `semantic`, `ai_bridge`, `browser`) & local personal scripts | **Quarantined [code]:** gated behind opt-in `ai-ecosystem` Cargo feature (OFF by default in clean public Core); local scripts gitignored |
| **Never** | Kernel drivers, DLL injection, `ntoskrnl` patches, UAC bypass, blind service/Appx debloaters, own firewall/PDF/media/photo clones | Strictly forbidden |

### Law 7 — Hard Engineering & Verification Gates
1. `cargo clippy --workspace --all-targets --locked -- -D warnings` = 0 and `cargo test --workspace --locked` = 100%.
2. **0 external crates in Core:** `[dependencies]` path-only; `Cargo.lock` contains workspace crates only.
3. **Single source of truth for system scripts:** `migrate-windows-services.ps1` is generated directly from `SERVICE_CATALOG` (zero UI/script divergence); `WbioSrvc`, `SysMain`, and `Xbl*` are never set `Disabled` by default.
4. **Paired ABAB benchmarks:** ≥4 interleaved pairs, same power/thermal state, median + spread, pre-registered thresholds.
5. **Non-aliasing WndProc:** window state in `RefCell`/`Cell`/atomics; never hold borrow across re-entrant Win32 calls. **100% of Core GUI surfaces** — Hub, Setup, Pad, Palette (`main` + `ocr_snip`), Bar (`main` + `border` + `osd` + `quick_settings`) and Tray (`&TrayState` + atomics) — comply [code].
6. **Real visual verification:** screenshots of changed surfaces at 100% and ≥175% DPI; Daylight Studio contrast ≥4.5:1; hit-rect parity per Law 4.
7. **Regression test per fixed bug** + **clean-context independent review** before release.
8. **0-diff rollback:** install → uninstall file + registry diff = 0; `rustwin mode stock` restores every governor-touched process.

---

## 4. Compliance Ledger (`v0.8.0-alpha.1` → v6.0 audit)

| Law | Status | Open / Blocking work |
|---|---|---|
| 1 Single control plane | **[partial]** | `SAFE` (`9` Core IDE-safe bindings, 0 arrows/F-keys), `:8777` web UI + `dashboard.html` + `notify.rs` panel **deleted** [code]; Stage B duplicate wings/QS scheduled for retirement |
| 2 App-first search | **[P0+P1 met in code]** | rustyfiles (`.exe`/`.lnk` hint, `LAUNCH`/`NOISE` bias, per-path `installed.rs`, AUMID display-name dedupe) + palette (`strip_exec_suffix`, non-UNC `registered_programs`, `.url` ShellOpen icons, 600 cap, exact/acronym ranking) tested; future: resident palette + MFT pipe |
| 3 Icon parity | **[P0+P1 met in code]** | palette async Win32 icons (`CopyIcon` + `Arc<Mutex>`, `.url` icons, screenshot verified), hub retry TTL + DPI size + `.exe` fallback + STA COM, tray `SM_CXSMICON` DPI, rustyfiles `FailedAt` retry + `E_PENDING` + per-item `shell:` root + monochrome HICON; future: Hub UWP AUMID |
| 4 Stage A / B | Stage A **met** [release]; Stage B **experimental** | 5 Stage B parity gates pending; hit-rect test adopted for `ai_pills` |
| 5 GPU coexistence | **met in code** | `auto_minimize_occluded` strictly opt-in (`false` in all modes incl. `compute`) [code]; first paired ABAB game/compute capture pending |
| 6 Own / Integrate / Drop | **[partial]** | `:8777` web UI, `dashboard.html` (3,210 lines), `notify.rs` panel, and `services.rs` Appx removal **deleted** [code]; personal AI/browser CLI modules gated behind opt-in `ai-ecosystem` feature (OFF by default) [code]; `vdesk.rs` / Stage B wings retirement queued |
| 7 Hard gates | **[met in code]** | `services.rs` + `drift.rs` single-source-of-truth (`Auto->Manual` only, zero Appx/GameDVR HKLM mutation), **100% `RefCell` WndProc** across Hub/Setup/Pad/Palette/Bar, `0` clippy warnings in clean Core & `--all-features` [code]; paired ABAB game/compute capture queued |

---

## 5. Change Control
- **Code beats docs.** Any mismatch between `DOCTRINE.md` and code is a bug to fix in the same change.
- **Alpha Discipline (`0.8.x → 1.0`):** stabilize Law 1–7 gaps, run multi-machine paired ABAB receipts (`rustwin prove`), and ship signed binaries before `v1.0.0`.
- Every edit tags new numbers (`[code]` / `[release]` / `[gate]` / `[gap]`), updates §4, and keeps this file ≤ 220 lines.

See [ROADMAP.md](ROADMAP.md), [SECURITY.md](SECURITY.md), [CHANGELOG.md](CHANGELOG.md), [docs/GPU_LEASE_PROTOCOL.md](docs/GPU_LEASE_PROTOCOL.md).
