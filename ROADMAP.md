# RustWin — Master Roadmap (`v0.8.0-alpha.1 → v1.0`: От инженерной альфы к стабильному релизу)

> **Принцип архитектуры:** Мы **не ломаем** ядро Windows NT (`ntoskrnl.exe`, драйверы CUDA/WDDM/NVMe, NTFS, Win32 ABI), чтобы на 100% сохранить нативную скорость и совместимость с **играми (включая EAC / Vanguard / BattlEye), Unreal Engine 5, PyTorch CUDA, Docker, WSL2 и ноутбуками**. Вместо этого RustWin **последовательно и обратимо** заменяет медленный пользовательский слой Windows на нативные zero-telemetry Rust-модули (`MIT`, `0` внешних крейтов, `0.0 MiB` VRAM, мгновенный 0-diff откат).

---

## Что уже работает вживую (`v0.2 – v0.19`)
- [x] **Этапы 1–4 (`v0.16–v0.19`):** `rustwind.exe` (Named-Pipe IPC, 33 хоткея, P/E-планировщик, 6 виртуальных столов `vdesk`, DWM-превью `Alt+Tab`, WPN Toast Interceptor), `rustwin-bar.exe` (объединённые нижние крылья + Quick Settings), `rustwin-hub.exe` (нативный 0-VRAM Win32 Диспетчер задач + Настройки + Автозагрузка + Система), `rustwin-pad.exe` (`<60 мс`), `rustwin-palette.exe` + 40 мс 0-VRAM Screen OCR, `rustyfiles.exe` (`View -> Extra Large / Large / Medium / Small Icons`), авто-очистка кэшей по возрасту.

---

## Вердикт Совета Критиков (4 независимых аудитора) — Граница `v1.0.0 Public Release`

Чтобы незнакомый пользователь с GitHub / Reddit / HN мог скачать RustWin, не бояться сломать Windows 11 и остаться на нём каждый день:
1. **`v1.0.0 Core` (`< 5 MB`, 100% MIT, 1 репозиторий, Stage A по умолчанию):** работает даже под **обычным non-admin пользователем** без IFEO, без `Winlogon\Shell`, без `Set-MpPreference` и без самописных даунлоадеров.
2. **Топ-3 киллер-фичи v1.0:** (а) **1-Click Desktop VRAM Reclamation & App Nap** (`-1.0..1.8 GB` idle VRAM), (б) **Sub-50 ms Zero-VRAM Native Hub (`~550 KB`, 60s sparklines + Per-App WASAPI Mixer + Startup + Hardware)**, (в) **Atomic Journaled Tweaks + Live Paired Before/After Receipt + 0-Diff Rollback + 0 Telemetry**.
3. **Вынесено в отдельные пакеты / post-1.0 (`v1.1+`):** Stage B (`rustyfiles` 84 MB `explorer.exe = 0`) → отдельный `RustWin-Shell-Experimental`; личный Layer 6 AI Bridge (`Mei`/`AI-OS`/`Ishenbe`) → opt-in профиль; клоны WizTree, ShareX-аннотатор, FancyZones-оверлей, WFP-редактор и кастомный Module Manager (вместо него — системный `winget`).

---

## Этап 5.0 + 5.1 (`v0.20.0` — Выполнено): Портативность, Anti-Cheat/Laptop Защита и Модульный `rustwin-hub`
- **Безопасность и ноль хардкода под 1 ПК (обязательные гейты Совета):**
  - [x] Динамический CPU (`ProcessorNameString`), любые диски (`GetLogicalDrives` + `DRIVE_FIXED`, ноль зависаний на SMB), `%SystemDrive%` и `%ProgramData%`, полное удаление привязки к одному ПК и локальных путей из ядра.
  - [x] Security fix: `resolve_asset_path()` и `simplewall_exe_path()` игнорируют user-writable TOML/env при `is_process_elevated()`.
  - [x] **Anti-Cheat Safe Engine (`rustwind`):** инвертированный `opt_out_eco_qos` (**0** вызовов `OpenProcess(SET_INFO)` к чужим/игровым PID!) + автодетектор `vgc`/`EAC`/`BattlEye`/`FACEIT` (авто-пауза `WH_KEYBOARD_LL`, `EmptyWorkingSet`, Standby Purge, Occlusion).
  - [x] **Laptop / Battery / iGPU / Multi-Vendor GPU Guard:** `GetSystemPowerStatus` (на батарее авто-OFF 0.5 мс таймера и опроса NVML/DXGI → 0 пробуждений `D3cold`), iGPU/UMA защита от ложного `100% VRAM`, скрытие `0°C` без датчика, удаление 5-с polling DDC/CI в `hw_worker.rs`, защита `WbioSrvc` (Windows Hello) и `Xbl*` (Game Pass / AMD X3D V-Cache) в Tier B, поддержка >64 потоков (`GroupCount > 1`) в `cpu_sched.rs`.
- **Модульный `rustwin-hub.exe` v0.20 (0.0 MiB VRAM):**
  - [x] Разбиение монолита на модули (`main`, `gdi`, `i18n`, `theme`, `data`, `onboarding`), zero-alloc GDI (`DC_BRUSH`/`DC_PEN`, кэш `HBITMAP`/`HFONT`, реальные `Onest` + `JetBrains Mono` шрифты!).
  - [x] Живые **60-секундные sparkline-графики** (CPU / RAM / VRAM) на KPI-карточках + фикс 1-го тика `CpuDeltaTracker`.
  - [x] Полноценные Win32-механики: `WM_GETMINMAXINFO` (`880×580` DIP), `WM_MOUSEMOVE` hover-diff + `WM_MOUSELEAVE`, `WM_CAPTURECHANGED`, `ChangeWindowMessageFilterEx(WM_COPYDATA)`, скроллбар, `VK_DOWN` скролл, inline-подтверждение `Kill`/`Delete`, честный статус `DDC/CI не поддерживается`.
  - [x] **Билингвальность `RU / EN`** прямо в шапке + дневная светлая тема **`Daylight Studio`** (5-я тема) с нативной светлой шапкой Win11.

---

## Этап 5.2 (`v0.21.0` — Выполнено): Безопасные хоткеи, HDR/Laptop LCD, Stage A Cleanliness и Первый запуск
- [x] **Safe Hotkeys (`auto` / `safe` / `classic` / `off`):** автодетект европейских `AltGr`-раскладок (`GetKeyboardLayoutList`), отказ от `Ctrl+Alt+<буква/цифра>` и `Ctrl+Shift+Space` (IDE) в режиме `SAFE`, живая перезагрузка через IPC `hotkey.reload` + выбор прямо в `rustwin-hub`.
- [x] **Ноутбучная яркость (`\\.\LCD` IOCTL, 0 WMI)** + **HDR/ACM Guard** (`QueryDisplayConfig` + `DisplayConfigGetDeviceInfo`: защита HDR/ACM-экранов от `SetDeviceGammaRamp` с честным статусом в UI).
- [x] **Stage A Cleanliness:** в Stage A `rustwin-bar` больше не рисует плавающие окна поверх панели задач Explorer по умолчанию (`stage_a_floating_wings = false`), `drift.rs` адаптирован под Stage A, Tier B Xbox (`Manual`/`Disabled`) и `%SystemDrive%`.
- [x] **First-Run Onboarding Wizard (`rustwin-hub --onboarding`):** живой скан CPU/GPU/VRAM/HDR/AltGr → выбор темы (5 тем) и хоткеев → явная гарантия безопасности + 1-клик запуск Stage A или Stock-откат.
- [x] **Portable Stage A Installer & 0-Diff Uninstaller:** единый нативный `rustwin-setup.exe` (`--scope user` в `%LOCALAPPDATA%\RustWin` без Admin или `--scope machine` в `%ProgramFiles%\RustWin` с ARP-регистрацией и `.prev`-бэкапом), [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).

---

## Этап 5.3 (`v0.8.0-alpha.1` — Выполнено): 1-File LZMS Установщик, `gpu-lease/1`, GGUF Fit, Job Runner, WASAPI Микшер, `SECURITY.md` и CI
- [x] **Per-App WASAPI аудиомикшер + выбор устройства вывода прямо в `rustwin-hub`** (`crates/rustwin-hub/src/audio.rs`, прямой COM `< 1 мс`, 0 спавнов `rustwin.exe`, вкладка `ЗВУК / AUDIO`, `Ctrl+1..6`).
- [x] **Нативный GUI-установщик `rustwin-setup.exe` (`~3.0 MiB` 1-file бандл, `0.0 MiB VRAM`):** User (`%LOCALAPPDATA%\RustWin`, без Admin) vs Machine (`%ProgramFiles%\RustWin`, Admin-ACL + `!REPARSE_POINT` guard), запись в **Приложения Windows (ARP)**, атомарный `.prev`-бэкап, встроенный 0-diff деинсталлятор (`--install` / `--uninstall` / `--quiet`).
- [x] **Открытый локальный протокол `gpu-lease/1` + loopback AI-адаптеры + Win32 `CREATE_SUSPENDED` Job Object runner (`rustwin run --lease`) + 0-crate GGUF v2/v3 «Will It Fit?» (`rustwin vram fit`).**
- [x] **Парный ABAB-бенчмарк (`rustwin prove` + `rustwin bench --card`)** + opt-in проверка целостности **SHA-256 (`rustwin update --check / --verify`)** без фоновых сетевых запросов.
- [x] **Манифесты `winget`** (`packaging/winget/Ishenbe.RustWin.*.yaml`), **GitHub Actions CI** с автоматическим **0-diff `install → verify → uninstall` гейтом** (`.github/workflows/ci.yml`), [README.md](README.md) и [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).

---

## Этап 5.4 (`v0.9 → v1.0.0`): Доверие, Code Signing, Парные замеры и Стабильный релиз
- [ ] **Свежие скриншоты на чистой Windows 11 VM** (100% и 175% DPI, Dark Solar Forge + Daylight Studio) и парные ABAB-замеры `rustwin prove` на нескольких GPU.
- [ ] **Жёсткий гейт Code Signing** (Authenticode + RFC3161 timestamp, SignPath OSS / Azure Trusted Signing) — чистый проход SmartScreen / Smart App Control.
- [ ] **PR в `microsoft/winget-pkgs`** с подписанным `v1.0.0` и реальным `SHA-256`.
- [ ] **Финальная матрица тестов на чистой VM Windows 11** (ноутбук Optimus на батарее, AMD/Intel GPU, 2 монитора, HDR, EAC/Vanguard).
