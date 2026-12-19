//! Fast Native Win32 «Уведомления» (`HKCU` PushNotifications & Per-App Notification Senders).
//!
//! Pure Win32 `advapi32` — zero external crates, zero PowerShell, instant registry reads/writes.

use std::ffi::c_void;
use std::fs;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};

use crate::data::{expand_env_strings, parse_dnd_policy, to_wide_nul};

const HKEY_CURRENT_USER: isize = -2147483647isize;
const KEY_READ: u32 = 0x20019;
const KEY_SET_VALUE: u32 = 0x0002;
const KEY_WOW64_64KEY: u32 = 0x0100;
const REG_SZ: u32 = 1;
const REG_EXPAND_SZ: u32 = 2;
const REG_DWORD: u32 = 4;
const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_MORE_DATA: u32 = 234;

const PUSH_NOTIFS_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\PushNotifications";
const NOTIF_SETTINGS_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Notifications\Settings";
const GLOBAL_SOUND_VALUE: &str = "NOC_GLOBAL_SETTING_ALLOW_NOTIFICATION_SOUND";
const SAVED_SOUND_VALUE: &str = "RustWinSavedSoundFile";

#[repr(C)]
struct FileTime {
    low: u32,
    high: u32,
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn RegOpenKeyExW(
        h_key: isize,
        sub_key: *const u16,
        opts: u32,
        sam: u32,
        result: *mut isize,
    ) -> u32;
    fn RegCreateKeyExW(
        h_key: isize,
        sub_key: *const u16,
        reserved: u32,
        class: *const u16,
        options: u32,
        sam: u32,
        security: *const c_void,
        result: *mut isize,
        disposition: *mut u32,
    ) -> u32;
    fn RegEnumKeyExW(
        h_key: isize,
        index: u32,
        name: *mut u16,
        cch_name: *mut u32,
        reserved: *mut u32,
        class: *mut u16,
        cch_class: *mut u32,
        last_write: *mut FileTime,
    ) -> u32;
    fn RegQueryValueExW(
        h_key: isize,
        value_name: *const u16,
        reserved: *mut u32,
        val_type: *mut u32,
        data: *mut u8,
        cb_data: *mut u32,
    ) -> u32;
    fn RegSetValueExW(
        h_key: isize,
        value_name: *const u16,
        reserved: u32,
        val_type: u32,
        data: *const u8,
        cb_data: u32,
    ) -> u32;
    fn RegDeleteValueW(h_key: isize, value_name: *const u16) -> u32;
    fn RegCloseKey(h_key: isize) -> u32;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotifAppRow {
    pub app_id: String,
    pub display_name: String,
    pub enabled: bool,
    pub sound_enabled: bool,
    pub has_custom_sound: bool,
}

#[derive(Debug, Clone)]
pub struct NotifState {
    pub banners_enabled: bool,
    pub global_sound: bool,
    pub apps: Vec<NotifAppRow>,
}

impl Default for NotifState {
    fn default() -> Self {
        Self {
            banners_enabled: true,
            global_sound: true,
            apps: Vec::new(),
        }
    }
}

/// Strictly validates a per-app Notification Settings subkey name.
/// Allows MSIX `/`, rejects `\`, `..`, NUL, control characters, empty strings, and `> 255` UTF-16 code units.
pub fn validate_app_id(app_id: &str) -> Result<(), String> {
    if app_id.trim().is_empty() {
        return Err("App ID must not be empty".into());
    }
    if app_id.encode_utf16().count() > 255 {
        return Err("App ID exceeds 255 UTF-16 code units".into());
    }
    if app_id.contains('\\') || app_id.contains("..") {
        return Err("App ID contains forbidden path separator or traversal".into());
    }
    if app_id.chars().any(|c| c == '\0' || c.is_control()) {
        return Err("App ID contains forbidden control or NUL characters".into());
    }
    Ok(())
}

/// Returns `true` for internal Windows system toast plumbing senders (e.g. `Windows.SystemToast.*`)
/// that are hidden by default until the user enables the "System" / "Системные" filter pill.
pub fn is_system_toast_app(app_id: &str) -> bool {
    let low = app_id.trim().to_ascii_lowercase();
    low.starts_with("windows.systemtoast.")
        || low == "windows.systemtoast"
        || low.starts_with("windows.system.")
}

fn strip_trailing_store_hash(s: &str) -> &str {
    if let Some((head, tail)) = s.rsplit_once('_')
        && !head.is_empty()
        && tail.len() == 13
        && tail
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        return head;
    }
    s
}

/// Inserts a space between an uppercase acronym prefix and a following TitleCase word
/// (e.g. `"MSICenter"` -> `"MSI Center"`, `"HPSmart"` -> `"HP Smart"`), while keeping
/// normal brand CamelCase intact (`"WhatsAppDesktop"`, `"SecHealthUI"`, `"OneDrive"`).
fn humanize_display_token(s: &str) -> String {
    let cleaned = strip_trailing_store_hash(s).trim();
    if cleaned.is_empty() {
        return String::new();
    }
    let chars: Vec<char> = cleaned.chars().collect();
    let mut out = String::with_capacity(cleaned.len() + 4);
    for (i, &ch) in chars.iter().enumerate() {
        if ch == '_' && i > 0 && i + 1 < chars.len() {
            if !out.ends_with(' ') {
                out.push(' ');
            }
            continue;
        }
        if i >= 2
            && ch.is_ascii_uppercase()
            && chars[i - 1].is_ascii_uppercase()
            && chars[i - 2].is_ascii_uppercase()
            && chars.get(i + 1).is_some_and(char::is_ascii_lowercase)
            && !out.ends_with(' ')
        {
            out.push(' ');
        }
        out.push(ch);
    }
    out
}

/// Extracts a clean, human-readable label from a Windows AUMID, package family name, or executable path.
pub fn friendly_app_label(app_id: &str) -> String {
    let raw = app_id.trim();
    if raw.is_empty() {
        return String::new();
    }

    // 1. Executable path (or GUID-prefixed KnownFolder path like `{1AC14E77-...}\app.exe`)
    if raw.to_ascii_lowercase().ends_with(".exe")
        || raw.contains('\\')
        || (raw.starts_with('{') && raw.contains("}\\"))
    {
        let base = raw.rsplit(['\\', '/']).next().unwrap_or(raw);
        let stem = base
            .strip_suffix(".exe")
            .or_else(|| base.strip_suffix(".EXE"))
            .unwrap_or(base)
            .trim();
        if !stem.is_empty() {
            return stem.to_string();
        }
    }

    // 2. MSIX / UWP AUMID (`PackageName_publisherHash!EntryPoint`)
    if let Some((pkg_part, _entry)) = raw.split_once('!') {
        let pkg = pkg_part.split('_').next().unwrap_or(pkg_part).trim();
        if !pkg.is_empty() {
            let cleaned = strip_common_vendor_prefix(pkg);
            let chosen = if !cleaned.is_empty() { cleaned } else { pkg };
            let human = humanize_display_token(chosen);
            if !human.is_empty() {
                return human;
            }
            return chosen.to_string();
        }
    }

    // 3. System toast / Store package family name / dotted reverse-DNS identifiers
    let without_hash = strip_trailing_store_hash(raw);
    if without_hash.contains('.') {
        let stripped = strip_common_vendor_prefix(without_hash);
        if let Some(last) = stripped.rsplit('.').next()
            && !last.is_empty()
            && last.len() >= 2
        {
            return humanize_display_token(last);
        }
        if !stripped.is_empty() {
            return humanize_display_token(stripped);
        }
    }

    humanize_display_token(without_hash)
}

fn is_store_publisher_prefix(head: &str) -> bool {
    let bytes = head.as_bytes();
    if bytes.len() < 4 {
        return false;
    }
    // 1. Leading hex hash like `5319275A`, `B9ECED6F`, `AD2F1837`
    if bytes.iter().all(|b| b.is_ascii_hexdigit()) {
        return true;
    }
    // 2. Leading `^\d+[A-Z0-9-]+` Store publisher prefix like `9426MICRO-STARINTERNATION`
    if bytes[0].is_ascii_digit()
        && bytes
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'-')
    {
        return true;
    }
    // 3. Leading 4+ digit Partner Center publisher ID like `22094SynapticsIncorporate`
    let leading_digits = bytes.iter().take_while(|b| b.is_ascii_digit()).count();
    leading_digits >= 4
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
}

fn strip_common_vendor_prefix(s: &str) -> &str {
    for prefix in [
        "Windows.SystemToast.",
        "Microsoft.Windows.",
        "Microsoft.",
        "com.squirrel.",
        "org.",
        "com.",
    ] {
        if let Some(rest) = s.strip_prefix(prefix)
            && !rest.is_empty()
        {
            return rest;
        }
    }
    if let Some((head, tail)) = s.split_once('.')
        && !tail.is_empty()
        && is_store_publisher_prefix(head)
    {
        return tail;
    }
    s
}

fn reg_read_dword(hkey: isize, value_name: &str) -> Option<u32> {
    let wname = to_wide_nul(value_name);
    let mut ty = 0u32;
    let mut val = 0u32;
    let mut cb = 4u32;
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            wname.as_ptr(),
            null_mut(),
            &mut ty,
            (&raw mut val).cast(),
            &mut cb,
        )
    };
    (rc == 0 && ty == REG_DWORD && cb == 4).then_some(val)
}

fn decode_utf16_bytes(buf: &[u8]) -> String {
    let u16s: Vec<u16> = buf
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .take_while(|&w| w != 0)
        .collect();
    String::from_utf16_lossy(&u16s)
}

/// Returns `Some(string)` when the REG_SZ / REG_EXPAND_SZ value exists (even if empty `""`), `None` if absent.
fn reg_read_opt_string(hkey: isize, value_name: &str) -> Option<String> {
    let wname = to_wide_nul(value_name);
    let mut ty = 0u32;
    let mut stack_buf = [0u8; 512];
    let mut cb = stack_buf.len() as u32;
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            wname.as_ptr(),
            null_mut(),
            &mut ty,
            stack_buf.as_mut_ptr(),
            &mut cb,
        )
    };
    if rc == 0 && (ty == REG_SZ || ty == REG_EXPAND_SZ) {
        let decoded = decode_utf16_bytes(&stack_buf[..(cb as usize).min(stack_buf.len())]);
        return Some(if ty == REG_EXPAND_SZ {
            expand_env_strings(&decoded)
        } else {
            decoded
        });
    }
    if rc == ERROR_MORE_DATA && cb > 0 && cb <= 65_536 {
        let mut heap = vec![0u8; cb as usize];
        let mut cb2 = cb;
        let rc2 = unsafe {
            RegQueryValueExW(
                hkey,
                wname.as_ptr(),
                null_mut(),
                &mut ty,
                heap.as_mut_ptr(),
                &mut cb2,
            )
        };
        if rc2 == 0 && (ty == REG_SZ || ty == REG_EXPAND_SZ) {
            let decoded = decode_utf16_bytes(&heap[..(cb2 as usize).min(heap.len())]);
            return Some(if ty == REG_EXPAND_SZ {
                expand_env_strings(&decoded)
            } else {
                decoded
            });
        }
    }
    None
}

fn reg_write_dword(subkey: &str, value_name: &str, val: u32) -> Result<(), String> {
    let wsub = to_wide_nul(subkey);
    let mut hkey: isize = 0;
    let mut disp = 0u32;
    let rc = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            wsub.as_ptr(),
            0,
            null(),
            0,
            KEY_SET_VALUE | KEY_READ | KEY_WOW64_64KEY,
            null(),
            &mut hkey,
            &mut disp,
        )
    };
    if rc != 0 || hkey == 0 {
        return Err(format!("Registry open/create failed for `{subkey}` (code {rc})"));
    }
    let wval = to_wide_nul(value_name);
    let wrc = unsafe {
        RegSetValueExW(
            hkey,
            wval.as_ptr(),
            0,
            REG_DWORD,
            (&raw const val).cast(),
            4,
        )
    };
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    if wrc == 0 {
        Ok(())
    } else {
        Err(format!("Registry write failed for `{value_name}` (code {wrc})"))
    }
}

fn reg_write_sz_on_handle(hkey: isize, value_name: &str, value: &str) -> Result<(), String> {
    let wname = to_wide_nul(value_name);
    let wide = to_wide_nul(value);
    let bytes: Vec<u8> = wide.iter().flat_map(|w| w.to_le_bytes()).collect();
    let rc = unsafe {
        RegSetValueExW(
            hkey,
            wname.as_ptr(),
            0,
            REG_SZ,
            bytes.as_ptr(),
            bytes.len() as u32,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(format!("Registry string write failed for `{value_name}` (code {rc})"))
    }
}

fn reg_delete_value_on_handle(hkey: isize, value_name: &str) -> Result<(), String> {
    let wname = to_wide_nul(value_name);
    let rc = unsafe { RegDeleteValueW(hkey, wname.as_ptr()) };
    if rc == 0 || rc == ERROR_FILE_NOT_FOUND {
        Ok(())
    } else {
        Err(format!("Registry value delete failed for `{value_name}` (code {rc})"))
    }
}

/// Reads `HKCU\...\PushNotifications\ToastEnabled` (`true` = banners enabled, `false` = Windows DND).
pub fn read_global_banners() -> bool {
    let wpush = to_wide_nul(PUSH_NOTIFS_KEY);
    let mut hpush: isize = 0;
    if unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            wpush.as_ptr(),
            0,
            KEY_READ | KEY_WOW64_64KEY,
            &mut hpush,
        )
    } == 0
        && hpush != 0
    {
        let enabled = reg_read_dword(hpush, "ToastEnabled").unwrap_or(1) != 0;
        unsafe {
            let _ = RegCloseKey(hpush);
        }
        return enabled;
    }
    true
}

/// Unifies RustWin `notify-policy.tsv` (`dnd`) and Windows `PushNotifications\ToastEnabled`:
/// DND is active if EITHER RustWin policy DND is ON or Windows `ToastEnabled == 0`.
#[inline]
pub fn combine_unified_dnd(policy_dnd: bool, win_banners_enabled: bool) -> bool {
    policy_dnd || !win_banners_enabled
}

/// Updates or inserts the `dnd\t<true|false>` line in `notify-policy.tsv` while preserving
/// all comments and `source\t...` rows intact.
pub fn update_dnd_policy_content(raw: &str, dnd_on: bool) -> String {
    let dnd_line = format!("dnd\t{dnd_on}");
    if raw.trim().is_empty() {
        return format!("# RustWin OS Per-App Notification & Mute Policy\n{dnd_line}\n");
    }
    let mut out_lines: Vec<String> = Vec::new();
    let mut replaced = false;
    for line in raw.lines() {
        let is_dnd = line
            .trim()
            .split('\t')
            .next()
            .is_some_and(|k| k.eq_ignore_ascii_case("dnd"));
        if is_dnd {
            if !replaced {
                out_lines.push(dnd_line.clone());
                replaced = true;
            }
        } else {
            out_lines.push(line.to_string());
        }
    }
    if !replaced {
        let insert_at = out_lines
            .iter()
            .take_while(|l| l.trim().is_empty() || l.trim_start().starts_with('#'))
            .count();
        out_lines.insert(insert_at, dnd_line);
    }
    let mut res = out_lines.join("\n");
    res.push('\n');
    res
}

fn read_dnd_policy_file() -> bool {
    let raw = fs::read_to_string(rustwin_vram::data_dir().join("notify-policy.tsv"))
        .unwrap_or_default();
    parse_dnd_policy(&raw)
}

/// Atomically persists `dnd\ttrue|false` in `data_dir()/notify-policy.tsv`.
pub fn write_dnd_policy_file(dnd_on: bool) -> Result<(), String> {
    static TMP_SEQ: AtomicU64 = AtomicU64::new(1);
    let dir = rustwin_vram::data_dir();
    fs::create_dir_all(&dir).map_err(|e| format!("create data dir: {e}"))?;
    let path = dir.join("notify-policy.tsv");
    let raw = fs::read_to_string(&path).unwrap_or_default();
    let updated = update_dnd_policy_content(&raw, dnd_on);
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!("notify-policy.{}.{seq}.tmp", std::process::id()));
    fs::write(&tmp, updated).map_err(|e| format!("write notify-policy.tsv: {e}"))?;
    if let Err(e) = fs::rename(&tmp, &path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("replace notify-policy.tsv: {e}"));
    }
    Ok(())
}

/// Unified DND writer: updates BOTH Windows `HKCU\...\PushNotifications\ToastEnabled`
/// (`0` when DND on, `1` when off) AND `data_dir()/notify-policy.tsv` atomically.
pub fn set_unified_dnd(dnd_on: bool) -> Result<(), String> {
    let reg_res = set_global_banners(!dnd_on);
    let file_res = write_dnd_policy_file(dnd_on);
    match (reg_res, file_res) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(e1), Err(e2)) => Err(format!("{e1}; {e2}")),
        (Err(e), Ok(())) | (Ok(()), Err(e)) => Err(e),
    }
}

/// Reads unified global DND / banner state, global notification sound setting, and all `HKCU` app senders.
pub fn collect_notif_state() -> NotifState {
    let mut state = NotifState::default();

    // 1. Unified DND state (`PushNotifications\ToastEnabled` + `notify-policy.tsv`)
    let win_banners = read_global_banners();
    let policy_dnd = read_dnd_policy_file();
    state.banners_enabled = !combine_unified_dnd(policy_dnd, win_banners);

    // 2. Global sound + Per-app subkeys under `Notifications\Settings`
    let wset = to_wide_nul(NOTIF_SETTINGS_KEY);
    let mut hset: isize = 0;
    if unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            wset.as_ptr(),
            0,
            KEY_READ | KEY_WOW64_64KEY,
            &mut hset,
        )
    } != 0
        || hset == 0
    {
        return state;
    }

    state.global_sound = reg_read_dword(hset, GLOBAL_SOUND_VALUE).unwrap_or(1) != 0;

    let mut idx = 0u32;
    loop {
        let mut name_buf = [0u16; 260];
        let mut name_len = name_buf.len() as u32;
        let rc = unsafe {
            RegEnumKeyExW(
                hset,
                idx,
                name_buf.as_mut_ptr(),
                &mut name_len,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
            )
        };
        if rc != 0 {
            break;
        }
        idx += 1;

        let app_id = String::from_utf16_lossy(&name_buf[..name_len as usize]);
        if validate_app_id(&app_id).is_err() {
            continue;
        }
        let wapp = to_wide_nul(&app_id);
        let mut happ: isize = 0;
        if unsafe { RegOpenKeyExW(hset, wapp.as_ptr(), 0, KEY_READ | KEY_WOW64_64KEY, &mut happ) }
            != 0
            || happ == 0
        {
            continue;
        }

        let enabled = reg_read_dword(happ, "Enabled").unwrap_or(1) != 0;
        let sound_file = reg_read_opt_string(happ, "SoundFile");
        let saved_sound = reg_read_opt_string(happ, SAVED_SOUND_VALUE);
        let (sound_enabled, has_custom_sound) = match sound_file {
            None => (true, false),
            Some(ref s) if s.is_empty() => (
                false,
                saved_sound.as_ref().is_some_and(|sv| !sv.is_empty()),
            ),
            Some(_) => (true, true),
        };

        unsafe {
            let _ = RegCloseKey(happ);
        }

        state.apps.push(NotifAppRow {
            display_name: friendly_app_label(&app_id),
            app_id,
            enabled,
            sound_enabled,
            has_custom_sound,
        });
    }

    unsafe {
        let _ = RegCloseKey(hset);
    }

    state.apps.sort_by(|a, b| {
        a.display_name
            .to_lowercase()
            .cmp(&b.display_name.to_lowercase())
            .then_with(|| a.app_id.to_lowercase().cmp(&b.app_id.to_lowercase()))
    });
    state
}

/// Writes `HKCU\...\PushNotifications\ToastEnabled` (`1` = banners on, `0` = DND).
pub fn set_global_banners(enabled: bool) -> Result<(), String> {
    reg_write_dword(PUSH_NOTIFS_KEY, "ToastEnabled", u32::from(enabled))
}

/// Writes `HKCU\...\Notifications\Settings\NOC_GLOBAL_SETTING_ALLOW_NOTIFICATION_SOUND`.
pub fn set_global_sound(enabled: bool) -> Result<(), String> {
    reg_write_dword(NOTIF_SETTINGS_KEY, GLOBAL_SOUND_VALUE, u32::from(enabled))
}

/// Writes per-app `Enabled` DWORD (`1` or `0`) under `Notifications\Settings\<app_id>`.
pub fn set_app_enabled(app_id: &str, enabled: bool) -> Result<(), String> {
    validate_app_id(app_id)?;
    let subkey = format!(r"{NOTIF_SETTINGS_KEY}\{app_id}");
    reg_write_dword(&subkey, "Enabled", u32::from(enabled))
}

struct RegKeyGuard(isize);

impl Drop for RegKeyGuard {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }
}

/// Sets per-app notification sound cleanly while preserving any user custom `SoundFile`:
/// - When muting (`false`): backs up non-empty `SoundFile` into `RustWinSavedSoundFile`, then writes `SoundFile = ""`.
/// - When unmuting (`true`): restores `RustWinSavedSoundFile` (and deletes backup), or deletes `SoundFile`.
pub fn set_app_sound(app_id: &str, enabled: bool) -> Result<(), String> {
    validate_app_id(app_id)?;
    let subkey = format!(r"{NOTIF_SETTINGS_KEY}\{app_id}");
    let wsub = to_wide_nul(&subkey);
    let mut hkey: isize = 0;
    let mut disp = 0u32;
    let rc = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            wsub.as_ptr(),
            0,
            null(),
            0,
            KEY_SET_VALUE | KEY_READ | KEY_WOW64_64KEY,
            null(),
            &mut hkey,
            &mut disp,
        )
    };
    if rc != 0 || hkey == 0 {
        return Err(format!("Registry open/create failed for `{app_id}` (code {rc})"));
    }
    let _guard = RegKeyGuard(hkey);

    if !enabled {
        // Backup existing non-empty SoundFile before muting
        if let Some(existing) = reg_read_opt_string(hkey, "SoundFile")
            && !existing.is_empty()
        {
            reg_write_sz_on_handle(hkey, SAVED_SOUND_VALUE, &existing)?;
        }
        reg_write_sz_on_handle(hkey, "SoundFile", "")
    } else if let Some(saved) = reg_read_opt_string(hkey, SAVED_SOUND_VALUE)
        && !saved.is_empty()
    {
        reg_write_sz_on_handle(hkey, "SoundFile", &saved)?;
        reg_delete_value_on_handle(hkey, SAVED_SOUND_VALUE)
    } else {
        reg_delete_value_on_handle(hkey, "SoundFile")?;
        reg_delete_value_on_handle(hkey, SAVED_SOUND_VALUE)
    }
}

/// Re-enables all apps with `Enabled == 0` OR muted sound (`SoundFile == ""`), restoring BOTH
/// `Enabled = 1` AND `SoundEnabled = 1`. Returns count of apps restored.
pub fn unmute_all_apps() -> Result<usize, String> {
    let state = collect_notif_state();
    let mut count = 0usize;
    for app in &state.apps {
        let mut changed = false;
        if !app.enabled {
            set_app_enabled(&app.app_id, true)?;
            changed = true;
        }
        if !app.sound_enabled {
            set_app_sound(&app.app_id, true)?;
            changed = true;
        }
        if changed {
            count += 1;
        }
    }
    Ok(count)
}

#[derive(Debug, Clone)]
pub enum NotifJobKind {
    Refresh,
    SetUnifiedDnd(bool),
    SetGlobalSound(bool),
    SetAppEnabled { app_id: String, enabled: bool },
    SetAppSound { app_id: String, enabled: bool },
    UnmuteAll,
}

#[derive(Debug, Clone)]
pub struct NotifCompletion {
    pub generation: u64,
    pub state: Option<NotifState>,
    pub error: Option<String>,
}

/// Single-threaded serialized notification worker with an `AtomicU64` generation guard.
/// Prevents overlapping registry writes and ensures stale snapshots never overwrite newer user clicks.
pub struct NotifWriteQueue {
    generation: Arc<AtomicU64>,
    in_flight: Arc<AtomicUsize>,
    tx: Option<mpsc::Sender<(u64, NotifJobKind)>>,
    result_slot: Arc<Mutex<Option<NotifCompletion>>>,
}

impl NotifWriteQueue {
    /// Inert queue for offscreen `--test-render` mode (spawns zero background threads).
    pub fn inert() -> Self {
        Self {
            generation: Arc::new(AtomicU64::new(0)),
            in_flight: Arc::new(AtomicUsize::new(0)),
            tx: None,
            result_slot: Arc::new(Mutex::new(None)),
        }
    }

    /// Spawns a single serialized FIFO worker thread that runs registry/policy mutations and scans.
    pub fn spawn<F>(notify_ui: F) -> Self
    where
        F: Fn(bool) + Send + 'static,
    {
        let generation = Arc::new(AtomicU64::new(0));
        let in_flight = Arc::new(AtomicUsize::new(0));
        let result_slot = Arc::new(Mutex::new(None));
        let (tx, rx) = mpsc::channel::<(u64, NotifJobKind)>();

        let gen_bg = Arc::clone(&generation);
        let flight_bg = Arc::clone(&in_flight);
        let slot_bg = Arc::clone(&result_slot);
        let _ = std::thread::Builder::new()
            .name("rustwin-hub-notifs-queue".into())
            .spawn(move || {
                while let Ok((job_gen, kind)) = rx.recv() {
                    let err = match kind {
                        NotifJobKind::Refresh => None,
                        NotifJobKind::SetUnifiedDnd(dnd_on) => set_unified_dnd(dnd_on).err(),
                        NotifJobKind::SetGlobalSound(enabled) => set_global_sound(enabled).err(),
                        NotifJobKind::SetAppEnabled { app_id, enabled } => {
                            set_app_enabled(&app_id, enabled).err()
                        }
                        NotifJobKind::SetAppSound { app_id, enabled } => {
                            set_app_sound(&app_id, enabled).err()
                        }
                        NotifJobKind::UnmuteAll => unmute_all_apps().map(|_| ()).err(),
                    };
                    let is_latest = gen_bg.load(Ordering::Acquire) == job_gen;
                    let has_err = err.is_some();
                    if is_latest || has_err {
                        let fresh = if is_latest {
                            Some(collect_notif_state())
                        } else {
                            None
                        };
                        if let Ok(mut g) = slot_bg.lock() {
                            *g = Some(NotifCompletion {
                                generation: job_gen,
                                state: fresh,
                                error: err,
                            });
                        }
                        notify_ui(has_err);
                    }
                    flight_bg.fetch_sub(1, Ordering::AcqRel);
                }
            });

        Self {
            generation,
            in_flight,
            tx: Some(tx),
            result_slot,
        }
    }

    /// Bumps the `AtomicU64` generation and enqueues a serialized job onto the FIFO worker.
    pub fn enqueue(&self, kind: NotifJobKind) -> u64 {
        let next_gen = self.generation.fetch_add(1, Ordering::AcqRel) + 1;
        if let Some(ref tx) = self.tx {
            self.in_flight.fetch_add(1, Ordering::AcqRel);
            if tx.send((next_gen, kind)).is_err() {
                self.in_flight.fetch_sub(1, Ordering::AcqRel);
            }
        }
        next_gen
    }

    pub fn current_generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    pub fn is_busy(&self) -> bool {
        self.in_flight.load(Ordering::Acquire) > 0
    }

    pub fn take_completion(&self) -> Option<NotifCompletion> {
        self.result_slot.lock().ok().and_then(|mut g| g.take())
    }
}

/// Generation guard check: returns `true` only when `snapshot_gen` matches the latest issued generation.
#[inline]
pub fn is_generation_current(snapshot_gen: u64, latest_gen: u64) -> bool {
    snapshot_gen == latest_gen
}

/// Serializes notification settings diagnostic summary (`--dump-notifs-json`) with zero external crates.
pub fn notifs_to_dump_json(state: &NotifState, elapsed_ms: u64) -> String {
    let muted_count = state
        .apps
        .iter()
        .filter(|a| !a.enabled || !a.sound_enabled)
        .count();
    let top: Vec<String> = state
        .apps
        .iter()
        .take(10)
        .map(|a| {
            format!(
                "{{\"app_id\":\"{}\",\"display_name\":\"{}\",\"enabled\":{},\"sound_enabled\":{},\"has_custom_sound\":{}}}",
                rustwin_vram::json_escape(&a.app_id),
                rustwin_vram::json_escape(&a.display_name),
                a.enabled,
                a.sound_enabled,
                a.has_custom_sound
            )
        })
        .collect();
    format!(
        "{{\"ok\":true,\"banners_enabled\":{},\"global_sound\":{},\"app_count\":{},\"muted_count\":{},\"elapsed_ms\":{},\"top_apps\":[{}]}}",
        state.banners_enabled,
        state.global_sound,
        state.apps.len(),
        muted_count,
        elapsed_ms,
        top.join(",")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_app_id_enforces_strict_boundary_and_allows_msix_slash() {
        assert!(validate_app_id("Microsoft.Windows.SecHealthUI_cw5n1h2txyewy!SecHealthUI").is_ok());
        assert!(validate_app_id("Vendor.App_12345abc!App/Channel").is_ok());
        assert!(validate_app_id("com.squirrel.Discord.Discord").is_ok());

        assert!(validate_app_id("").is_err());
        assert!(validate_app_id("   ").is_err());
        assert!(validate_app_id(r"bad\subkey").is_err());
        assert!(validate_app_id("..").is_err());
        assert!(validate_app_id("foo..bar").is_err());
        assert!(validate_app_id("bad\0nul").is_err());
        assert!(validate_app_id("bad\nctrl").is_err());

        let ok_255 = "a".repeat(255);
        let bad_256 = "a".repeat(256);
        assert!(validate_app_id(&ok_255).is_ok());
        assert!(validate_app_id(&bad_256).is_err());
    }

    #[test]
    fn friendly_app_label_extracts_clean_names_from_aumid_and_paths() {
        assert_eq!(
            friendly_app_label("Microsoft.Windows.SecHealthUI_cw5n1h2txyewy!SecHealthUI"),
            "SecHealthUI"
        );
        assert_eq!(
            friendly_app_label("5319275A.WhatsAppDesktop_cv1g1gvanyjgm!App"),
            "WhatsAppDesktop"
        );
        assert_eq!(
            friendly_app_label("9426MICRO-STARINTERNATION.MSICenter"),
            "MSI Center"
        );
        assert_eq!(
            friendly_app_label("9426MICRO-STARINTERNATION.MSICenter_kzh8wxcdkgue8!App"),
            "MSI Center"
        );
        assert_eq!(
            friendly_app_label("9426MICRO-STARINTERNATION.MSICenter_kzh8wxcdkgue8"),
            "MSI Center"
        );
        assert_eq!(
            friendly_app_label("22094SynapticsIncorporate.SmartAudio3_1234567890abc!App"),
            "SmartAudio3"
        );
        assert_eq!(
            friendly_app_label("AD2F1837.HPSmart_v10z8vjag6ke6!App"),
            "HP Smart"
        );
        assert_eq!(
            friendly_app_label("com.squirrel.Discord.Discord"),
            "Discord"
        );
        assert_eq!(
            friendly_app_label(r"C:\Program Files\Sample App\Messenger.exe"),
            "Messenger"
        );
        assert_eq!(
            friendly_app_label("Windows.SystemToast.SecurityAndMaintenance"),
            "SecurityAndMaintenance"
        );
    }

    #[test]
    fn system_toast_filter_identifies_internal_windows_senders_only() {
        assert!(is_system_toast_app("Windows.SystemToast.SecurityAndMaintenance"));
        assert!(is_system_toast_app("Windows.SystemToast.AutoPlay"));
        assert!(is_system_toast_app("windows.systemtoast.bthquickpair"));
        assert!(!is_system_toast_app("5319275A.WhatsAppDesktop_cv1g1gvanyjgm!App"));
        assert!(!is_system_toast_app("9426MICRO-STARINTERNATION.MSICenter_kzh8wxcdkgue8!App"));
        assert!(!is_system_toast_app("Microsoft.Windows.SecHealthUI_cw5n1h2txyewy!SecHealthUI"));
    }

    #[test]
    fn dnd_sync_unifies_policy_tsv_and_windows_toast_enabled() {
        assert!(!combine_unified_dnd(false, true));
        assert!(combine_unified_dnd(true, true));
        assert!(combine_unified_dnd(false, false));
        assert!(combine_unified_dnd(true, false));

        let created = update_dnd_policy_content("", true);
        assert!(parse_dnd_policy(&created));
        assert!(created.contains("dnd\ttrue\n"));

        let existing = "# Header\ndnd\tfalse\nsource\tdiscord.exe\ttrue\t35\tcompact\n";
        let turned_on = update_dnd_policy_content(existing, true);
        assert!(parse_dnd_policy(&turned_on));
        assert!(turned_on.contains("source\tdiscord.exe\ttrue\t35\tcompact"));

        let turned_off = update_dnd_policy_content(&turned_on, false);
        assert!(!parse_dnd_policy(&turned_off));
        assert!(turned_off.contains("source\tdiscord.exe\ttrue\t35\tcompact"));

        let no_dnd_line = "# Header\nsource\tslack.exe\tfalse\t100\tnormal\n";
        let inserted = update_dnd_policy_content(no_dnd_line, true);
        assert!(parse_dnd_policy(&inserted));
        assert!(inserted.contains("source\tslack.exe\tfalse\t100\tnormal"));
    }

    #[test]
    fn notif_generation_guard_rejects_stale_snapshots() {
        let q = NotifWriteQueue::inert();
        let g1 = q.enqueue(NotifJobKind::Refresh);
        let g2 = q.enqueue(NotifJobKind::SetUnifiedDnd(true));
        assert_eq!(g1, 1);
        assert_eq!(g2, 2);
        assert!(!is_generation_current(g1, q.current_generation()));
        assert!(is_generation_current(g2, q.current_generation()));
    }

    #[test]
    fn live_read_only_notif_state_runs_without_panic() {
        let state = collect_notif_state();
        let json = notifs_to_dump_json(&state, 4);
        assert!(json.starts_with("{\"ok\":true,\"banners_enabled\":"));
    }
}
