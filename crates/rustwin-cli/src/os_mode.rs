//! Declarative OS State, Mode Profiles (`rustwin mode <workstation|compute|gaming|stock>`),
//! and Visual Shell Look (`rustwin look [status|classic|hybrid|full|toggle] [--no-theme] [--json]`).

use std::ffi::OsString;
use std::fs;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::{fixes, hardware, theme_os};
use rustwin_vram::VramProfile;
use rustwin_vram::display_mode::{restore_display_mode, saved_display_snapshot};
use rustwin_vram::policy::apply_vram_profile;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LookMode {
    Classic,
    Hybrid,
    Full,
}

impl LookMode {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "classic" | "windows" | "native" => Some(Self::Classic),
            "hybrid" | "windows-plus" | "windows-visual" | "win-native" => Some(Self::Hybrid),
            "full" | "rustwin" | "cosmic" => Some(Self::Full),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Classic => "classic",
            Self::Hybrid => "hybrid",
            Self::Full => "full",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Classic => "Classic Windows",
            Self::Hybrid => "Windows Look · Full RustWin",
            Self::Full => "Full RustWin OS",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LookStatus {
    pub look_mode: LookMode,
    pub active_border: bool,
    pub stage_a_floating_wings: bool,
    pub ui_theme: String,
    pub manifest: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LookAction {
    Status,
    Set(LookMode),
    Toggle,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LookCliArgs {
    pub action: LookAction,
    pub no_theme: bool,
    pub want_json: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OsMode {
    Workstation,
    Compute,
    Gaming,
    Stock,
}

impl OsMode {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "workstation" | "dev" | "default" => Some(Self::Workstation),
            "compute" | "ai" | "gpu-reserve" => Some(Self::Compute),
            "gaming" | "game" => Some(Self::Gaming),
            "stock" | "safe" => Some(Self::Stock),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Workstation => "workstation",
            Self::Compute => "compute",
            Self::Gaming => "gaming",
            Self::Stock => "stock",
        }
    }
}

pub fn manifest_path() -> PathBuf {
    rustwin_vram::paths::data_dir().join("rustwin-os.toml")
}

pub fn read_active_mode() -> OsMode {
    let Ok(text) = fs::read_to_string(manifest_path()) else {
        return OsMode::Workstation;
    };
    for line in text.lines() {
        let t = line.split('#').next().unwrap_or("").trim();
        if t.starts_with('[') && t.ends_with(']') {
            break;
        }
        if let Some((k, v)) = t.split_once('=')
            && k.trim() == "mode"
            && let Some(m) = OsMode::parse(v.trim().trim_matches('"').trim_matches('\''))
        {
            return m;
        }
    }
    OsMode::Workstation
}

fn read_existing_bool_key(raw: &str, key_name: &str) -> Option<bool> {
    for line in raw.lines() {
        let t = line.split('#').next().unwrap_or("").trim();
        if t.starts_with('[') && t.ends_with(']') {
            break;
        }
        if let Some((k, v)) = t.split_once('=')
            && k.trim() == key_name
        {
            let val = v.trim().trim_matches('"');
            if val.eq_ignore_ascii_case("true") {
                return Some(true);
            }
            if val.eq_ignore_ascii_case("false") {
                return Some(false);
            }
        }
    }
    None
}

/// Inserts or updates a root-level TOML key (`key = value_toml`) before any `[section]` block,
/// preserving comments, `mode = "..."`, custom keys, and section blocks without duplicating keys.
pub fn upsert_toml_kv(raw: &str, key: &str, value_toml: &str) -> String {
    let mut out_lines: Vec<String> = Vec::new();
    let mut in_section = false;
    let mut replaced = false;
    let new_line = format!("{key} = {value_toml}");

    for line in raw.lines() {
        let code = line.split('#').next().unwrap_or("").trim();
        if !in_section && code.starts_with('[') && code.ends_with(']') {
            if !replaced {
                out_lines.push(new_line.clone());
                replaced = true;
            }
            in_section = true;
            out_lines.push(line.to_string());
            continue;
        }
        if !in_section
            && let Some((k, _)) = code.split_once('=')
            && k.trim() == key
        {
            if !replaced {
                out_lines.push(new_line.clone());
                replaced = true;
            }
            continue;
        }
        out_lines.push(line.to_string());
    }

    if !replaced {
        out_lines.push(new_line);
    }

    let mut out = out_lines.join("\n");
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

fn parse_look_mode_key(raw: &str) -> Option<LookMode> {
    for line in raw.lines() {
        let t = line.split('#').next().unwrap_or("").trim();
        if t.starts_with('[') && t.ends_with(']') {
            break;
        }
        if let Some((k, v)) = t.split_once('=')
            && k.trim() == "look_mode"
        {
            return LookMode::parse(v.trim().trim_matches('"').trim_matches('\''));
        }
    }
    None
}

fn read_look_mode_from_toml(raw: &str) -> LookMode {
    if let Some(explicit) = parse_look_mode_key(raw) {
        return explicit;
    }
    let ab = read_existing_bool_key(raw, "active_border").unwrap_or(true);
    let wings = read_existing_bool_key(raw, "stage_a_floating_wings").unwrap_or(false);
    if ab && wings {
        LookMode::Full
    } else {
        LookMode::Classic
    }
}

pub fn apply_look_to_manifest_str(existing: &str, look: LookMode) -> String {
    let enabled = match look {
        LookMode::Classic => "false",
        LookMode::Hybrid | LookMode::Full => "true",
    };
    let look_val = format!("\"{}\"", look.as_str());
    let s1 = upsert_toml_kv(existing, "look_mode", &look_val);
    let s2 = upsert_toml_kv(&s1, "active_border", enabled);
    upsert_toml_kv(&s2, "stage_a_floating_wings", enabled)
}

fn target_ui_theme_for_look(look: LookMode, current_theme: &str) -> String {
    match look {
        LookMode::Classic | LookMode::Hybrid => "system".to_string(),
        LookMode::Full => {
            let cur = current_theme.trim().to_ascii_lowercase();
            if matches!(
                cur.as_str(),
                "solar-forge" | "nebula-glass" | "orbital-cockpit" | "luminous-studio"
            ) {
                cur
            } else {
                "solar-forge".to_string()
            }
        }
    }
}

fn write_manifest_atomic(path: &Path, content: &str) -> Result<(), String> {
    if !rustwin_vram::paths::has_no_reparse_in_chain(path) {
        return Err(format!(
            "refusing to write manifest through reparse point: {}",
            path.display()
        ));
    }
    if let Some(p) = path.parent() {
        fs::create_dir_all(p).map_err(|e| format!("create manifest dir: {e}"))?;
    }
    let tmp = path.with_extension(format!("{}.toml.tmp", std::process::id()));
    if !rustwin_vram::paths::has_no_reparse_in_chain(&tmp) {
        return Err(format!(
            "refusing to write temp manifest through reparse point: {}",
            tmp.display()
        ));
    }
    fs::write(&tmp, content).map_err(|e| format!("write manifest tmp: {e}"))?;
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("replace manifest: {e}"));
    }
    Ok(())
}

fn signal_daemon_reload() -> bool {
    let kbd_ok = rustwin_vram::ipc::send_request("{\"cmd\":\"kbd.reload\"}", 150).is_ok();
    let hk_ok = rustwin_vram::ipc::send_request("{\"cmd\":\"hotkey.reload\"}", 150).is_ok();
    kbd_ok || hk_ok
}

pub fn read_look_status() -> LookStatus {
    let path = manifest_path();
    let raw = fs::read_to_string(&path).unwrap_or_default();
    let look_mode = read_look_mode_from_toml(&raw);
    let active_border = match look_mode {
        LookMode::Classic => false,
        LookMode::Hybrid | LookMode::Full => {
            read_existing_bool_key(&raw, "active_border").unwrap_or(true)
        }
    };
    let stage_a_floating_wings = match look_mode {
        LookMode::Classic => false,
        LookMode::Hybrid | LookMode::Full => {
            read_existing_bool_key(&raw, "stage_a_floating_wings").unwrap_or(true)
        }
    };
    let ui_theme = hardware::get_night_light().ui_theme;
    LookStatus {
        look_mode,
        active_border,
        stage_a_floating_wings,
        ui_theme,
        manifest: path,
    }
}

fn format_look_result_json(ok: bool, st: &LookStatus) -> String {
    format!(
        "{{\"ok\":{},\"look_mode\":\"{}\",\"active_border\":{},\"stage_a_floating_wings\":{},\"ui_theme\":\"{}\",\"manifest\":\"{}\"}}",
        ok,
        st.look_mode.as_str(),
        st.active_border,
        st.stage_a_floating_wings,
        rustwin_vram::json_escape(&st.ui_theme),
        rustwin_vram::json_escape(&st.manifest.display().to_string()),
    )
}

pub fn format_look_status_json(st: &LookStatus) -> String {
    format_look_result_json(true, st)
}

/// Computes the toggle destination for `rustwin look toggle`:
/// - When currently in Windows Native (`Classic`, or `Hybrid` with `ui_theme == "system"`),
///   switches to `LookMode::Full`.
/// - Otherwise (`Full`, or any non-`system` theme), switches to `LookMode::Classic`.
pub fn toggle_target_look(st: &LookStatus) -> LookMode {
    let is_windows_native = st.look_mode == LookMode::Classic
        || (st.look_mode == LookMode::Hybrid && st.ui_theme.trim().eq_ignore_ascii_case("system"));
    if is_windows_native {
        LookMode::Full
    } else {
        LookMode::Classic
    }
}

fn local_theme_sync_hook_path() -> PathBuf {
    rustwin_vram::paths::local_appdata_root().join("theme-sync-hook.ps1")
}

fn system32_powershell_exe() -> PathBuf {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetSystemDirectoryW(lpBuffer: *mut u16, uSize: u32) -> u32;
    }
    let mut buf = [0u16; 260];
    // SAFETY: `buf` is valid writable UTF-16 storage of length `buf.len()`.
    let n = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    let sys32 = if n > 0 && n < buf.len() {
        let p = PathBuf::from(OsString::from_wide(&buf[..n]));
        if p.is_absolute() {
            p
        } else {
            PathBuf::from(format!(
                "{}:\\Windows\\System32",
                rustwin_vram::paths::system_drive_letter()
            ))
        }
    } else {
        PathBuf::from(format!(
            "{}:\\Windows\\System32",
            rustwin_vram::paths::system_drive_letter()
        ))
    };
    sys32.join(r"WindowsPowerShell\v1.0\powershell.exe")
}

/// Maps `(look, ui_theme)` to the companion hook `-Mode` argument (`"windows"` vs `"rustwin"`).
pub fn theme_sync_hook_mode(look: LookMode, ui_theme: &str) -> &'static str {
    if matches!(look, LookMode::Classic | LookMode::Hybrid)
        && ui_theme.trim().eq_ignore_ascii_case("system")
    {
        "windows"
    } else {
        "rustwin"
    }
}

/// Builds the PowerShell argv for invoking the optional local `theme-sync-hook.ps1`.
pub fn build_theme_sync_hook_args(hook_path: &Path, look: LookMode, ui_theme: &str) -> Vec<String> {
    let mode = theme_sync_hook_mode(look, ui_theme);
    vec![
        "-NoProfile".into(),
        "-NonInteractive".into(),
        "-WindowStyle".into(),
        "Hidden".into(),
        "-ExecutionPolicy".into(),
        "Bypass".into(),
        "-File".into(),
        hook_path.to_string_lossy().into_owned(),
        "-Mode".into(),
        mode.into(),
        "-Look".into(),
        look.as_str().into(),
        "-Theme".into(),
        ui_theme.trim().into(),
    ]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ThemeSyncHookOutcome {
    Absent,
    RejectedUnsafe,
    ExecutedOk,
    FailedOrTimedOut,
}

fn classify_hook_exit_code(code: Option<u32>) -> ThemeSyncHookOutcome {
    match code {
        Some(0) => ThemeSyncHookOutcome::ExecutedOk,
        _ => ThemeSyncHookOutcome::FailedOrTimedOut,
    }
}

fn run_local_theme_sync_hook_detailed(look: LookMode, ui_theme: &str) -> ThemeSyncHookOutcome {
    let hook = local_theme_sync_hook_path();
    if fs::symlink_metadata(&hook).is_err() {
        return ThemeSyncHookOutcome::Absent;
    }
    if !rustwin_vram::paths::has_no_reparse_in_chain(&hook)
        || !rustwin_vram::paths::is_safe_local_path(&hook, false)
        || !hook.is_file()
    {
        return ThemeSyncHookOutcome::RejectedUnsafe;
    }
    let ps_exe = system32_powershell_exe();
    if !ps_exe.is_file() || !rustwin_vram::paths::is_safe_local_path(&ps_exe, false) {
        return ThemeSyncHookOutcome::FailedOrTimedOut;
    }
    let args = build_theme_sync_hook_args(&hook, look, ui_theme);
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    if !rustwin_vram::paths::is_confirmed_unprivileged() {
        // Security invariant: NEVER execute a user-writable script at High IL!
        // Capture child exit code via GetExitCodeProcess so non-zero/timeout NEVER reports ExecutedOk.
        return classify_hook_exit_code(rustwin_vram::nt_basis::spawn_medium_integrity_wait_exit(
            &ps_exe,
            &arg_refs,
            true,
            8000,
        ));
    }
    let Ok(mut child) = Command::new(&ps_exe)
        .args(&arg_refs)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(crate::sys::CREATE_NO_WINDOW)
        .spawn()
    else {
        return ThemeSyncHookOutcome::FailedOrTimedOut;
    };
    let deadline = Instant::now() + Duration::from_millis(8000);
    loop {
        match child.try_wait() {
            Ok(Some(st)) => {
                return if st.success() {
                    ThemeSyncHookOutcome::ExecutedOk
                } else {
                    ThemeSyncHookOutcome::FailedOrTimedOut
                };
            }
            Err(_) => return ThemeSyncHookOutcome::FailedOrTimedOut,
            Ok(None) if Instant::now() >= deadline => {
                return ThemeSyncHookOutcome::FailedOrTimedOut;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NativeThemeSyncOutcome {
    NotInstalled,
    AlreadyCurrent,
    SyncedOk,
    RejectedUnsafe,
    Failed,
}

const RF_MANAGED_THEME_KEYS: &[&str] = &[
    "theme",
    "theme_folder",
    "backdrop",
    "windows_file_explorer_theme",
    "explorer_metrics",
    "icon_theme",
    "dock_bar_app_theme",
    "dock_corner_radius",
    "dock_opaque",
    "dock_backdrop_always",
    "dock_enabled",
    "shell_hide_taskbar",
    "shell_taskbar_fully_hidden",
];

fn count_toml_bracket_delta(line: &str) -> i32 {
    let mut delta = 0i32;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for ch in line.chars() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        if ch == '#' {
            break;
        }
        match ch {
            '"' => in_double = true,
            '\'' => in_single = true,
            '[' => delta += 1,
            ']' => delta -= 1,
            _ => {}
        }
    }
    delta
}

fn line_matches_top_level_key(line: &str, key: &str) -> bool {
    let trimmed = line.trim_start();
    if let Some(rest) = trimmed.strip_prefix(key) {
        rest.trim_start().starts_with('=')
    } else {
        false
    }
}

fn get_rf_toml_top_level_raw(lines: &[String], key: &str) -> Option<String> {
    let mut depth = 0i32;
    for (i, ln) in lines.iter().enumerate() {
        if depth == 0 && ln.trim_start().starts_with('[') {
            break;
        }
        if depth == 0 && line_matches_top_level_key(ln, key) {
            let first_val = ln.split_once('=')?.1.trim().to_string();
            let mut parts = vec![first_val];
            let mut val_depth = count_toml_bracket_delta(ln);
            let mut end = i;
            while val_depth > 0 && end + 1 < lines.len() {
                end += 1;
                parts.push(lines[end].clone());
                val_depth += count_toml_bracket_delta(&lines[end]);
            }
            return Some(parts.join("\n"));
        }
        depth = (depth + count_toml_bracket_delta(ln)).max(0);
    }
    None
}

fn set_rf_toml_top_level_key(lines: &mut Vec<String>, key: &str, raw_value: &str) {
    let val_lines: Vec<String> = raw_value.lines().map(ToString::to_string).collect();
    let first_line = format!(
        "{key} = {}",
        val_lines.first().map(String::as_str).unwrap_or("")
    );
    let mut replaced = false;
    let mut first_table_idx: Option<usize> = None;
    let mut depth = 0i32;
    let mut i = 0usize;
    while i < lines.len() {
        if depth == 0 && first_table_idx.is_none() && lines[i].trim_start().starts_with('[') {
            first_table_idx = Some(i);
            break;
        }
        if depth == 0 && line_matches_top_level_key(&lines[i], key) {
            let mut end = i;
            let mut val_depth = count_toml_bracket_delta(&lines[i]);
            while val_depth > 0 && end + 1 < lines.len() {
                end += 1;
                val_depth += count_toml_bracket_delta(&lines[end]);
            }
            if end > i {
                lines.drain((i + 1)..=end);
            }
            if !replaced {
                lines[i] = first_line.clone();
                for (vi, extra) in val_lines.iter().skip(1).enumerate() {
                    lines.insert(i + 1 + vi, extra.clone());
                }
                replaced = true;
                i += val_lines.len().max(1);
                continue;
            } else {
                lines.remove(i);
                continue;
            }
        }
        depth = (depth + count_toml_bracket_delta(&lines[i])).max(0);
        i += 1;
    }
    if !replaced {
        let insert_at = first_table_idx.unwrap_or(lines.len());
        lines.insert(insert_at, first_line);
        for (vi, extra) in val_lines.iter().skip(1).enumerate() {
            lines.insert(insert_at + 1 + vi, extra.clone());
        }
    }
}

fn parse_preset_kv(raw: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = t.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            if RF_MANAGED_THEME_KEYS.contains(&key) && !val.is_empty() {
                out.push((key.to_string(), val.to_string()));
            }
        }
    }
    out
}

/// Parses a legacy flat JSON object written by `theme-sync-hook.ps1` (`rustyfiles-rustwin-preset.json`)
/// into `key = raw_toml_value` lines compatible with `parse_preset_kv`. Pure 0-crate char scanner.
fn parse_legacy_preset_json_to_kv(raw: &str) -> Option<String> {
    fn next_json_str(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) -> Option<String> {
        while let Some(&c) = chars.peek() {
            if c == '"' {
                chars.next();
                break;
            }
            chars.next();
        }
        let mut s = String::new();
        while let Some(c) = chars.next() {
            if c == '"' {
                return Some(s);
            }
            if c == '\\' {
                match chars.next() {
                    Some('\\') => s.push('\\'),
                    Some('"') => s.push('"'),
                    Some('/') => s.push('/'),
                    Some('n') => s.push('\n'),
                    Some('r') => s.push('\r'),
                    Some('t') => s.push('\t'),
                    Some(other) => s.push(other),
                    None => return None,
                }
            } else {
                s.push(c);
            }
        }
        None
    }
    let mut lines = Vec::new();
    let mut chars = raw.chars().peekable();
    while chars.peek().is_some() {
        let Some(key) = next_json_str(&mut chars) else {
            break;
        };
        // Expect `:` between key and string value
        let mut found_colon = false;
        while let Some(&c) = chars.peek() {
            if c == ':' {
                chars.next();
                found_colon = true;
                break;
            }
            if c.is_whitespace() {
                chars.next();
            } else {
                break;
            }
        }
        if !found_colon {
            continue;
        }
        while let Some(&c) = chars.peek() {
            if c.is_whitespace() {
                chars.next();
            } else {
                break;
            }
        }
        if chars.peek() == Some(&'"')
            && let Some(val) = next_json_str(&mut chars)
        {
            let k = key.trim();
            let v = val.trim();
            if RF_MANAGED_THEME_KEYS.contains(&k) && !v.is_empty() && !v.contains(['\r', '\n']) {
                lines.push(format!("{k} = {v}"));
            }
        }
    }
    (!lines.is_empty()).then(|| {
        let mut out = lines.join("\n");
        out.push('\n');
        out
    })
}

/// Applies `"windows"` or `"rustwin"` visual mode to a RustyFiles `settings.toml` string,
/// returning `(updated_toml, optional_saved_preset_kv)`. Pure & unit-tested.
fn apply_rustyfiles_theme_mode_toml(
    raw_toml: &str,
    mode: &str,
    saved_preset_raw: Option<&str>,
    is_shellguard_shell: bool,
) -> (String, Option<String>) {
    let mut lines: Vec<String> = raw_toml.lines().map(ToString::to_string).collect();
    if mode == "windows" {
        let mut snap_lines = Vec::new();
        for &k in RF_MANAGED_THEME_KEYS {
            if let Some(v) = get_rf_toml_top_level_raw(&lines, k)
                && !v.contains('\n')
            {
                snap_lines.push(format!("{k} = {v}"));
            }
        }
        let preset_out = (!snap_lines.is_empty()).then(|| {
            let mut s = snap_lines.join("\n");
            s.push('\n');
            s
        });
        for (k, v) in [
            ("theme", "\"system\""),
            ("theme_folder", "\"\""),
            ("backdrop", "\"mica\""),
            ("windows_file_explorer_theme", "true"),
            ("explorer_metrics", "true"),
            ("icon_theme", "\"windows\""),
            ("dock_bar_app_theme", "false"),
            ("dock_corner_radius", "0"),
            ("dock_opaque", "true"),
            ("dock_backdrop_always", "true"),
        ] {
            set_rf_toml_top_level_key(&mut lines, k, v);
        }
        if !is_shellguard_shell {
            for (k, v) in [
                ("dock_enabled", "false"),
                ("shell_hide_taskbar", "false"),
                ("shell_taskbar_fully_hidden", "false"),
            ] {
                set_rf_toml_top_level_key(&mut lines, k, v);
            }
        }
        let mut out = lines.join("\n");
        if !out.ends_with('\n') {
            out.push('\n');
        }
        (out, preset_out)
    } else {
        let defaults: &[(&str, &str)] = &[
            ("theme", "\"black\""),
            ("theme_folder", "\"cosmic-carbon\""),
            ("backdrop", "\"glass\""),
            ("windows_file_explorer_theme", "false"),
            ("explorer_metrics", "false"),
            ("icon_theme", "\"windows\""),
            ("dock_bar_app_theme", "true"),
            ("dock_corner_radius", "0"),
            ("dock_opaque", "true"),
            ("dock_backdrop_always", "true"),
            ("dock_enabled", "true"),
            ("shell_hide_taskbar", "true"),
            ("shell_taskbar_fully_hidden", "true"),
        ];
        let saved = saved_preset_raw.map(parse_preset_kv).unwrap_or_default();
        for &(k, def_v) in defaults {
            let saved_v = saved.iter().find(|(sk, _)| sk == k).map(|(_, sv)| sv.as_str());
            if is_shellguard_shell
                && matches!(
                    k,
                    "dock_enabled" | "shell_hide_taskbar" | "shell_taskbar_fully_hidden"
                )
                && saved_v.is_none()
            {
                continue;
            }
            set_rf_toml_top_level_key(&mut lines, k, saved_v.unwrap_or(def_v));
        }
        let mut out = lines.join("\n");
        if !out.ends_with('\n') {
            out.push('\n');
        }
        (out, None)
    }
}

fn atomic_replace_text(path: &Path, text: &str) -> Result<(), String> {
    use std::io::Write;
    use std::os::windows::ffi::OsStrExt;
    const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
    const MOVEFILE_WRITE_THROUGH: u32 = 0x8;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn MoveFileExW(existing: *const u16, new: *const u16, flags: u32) -> i32;
    }
    if !rustwin_vram::paths::has_no_reparse_in_chain(path) {
        return Err(format!("refusing reparse target path: {}", path.display()));
    }
    let parent = path
        .parent()
        .ok_or_else(|| format!("target path has no parent: {}", path.display()))?;
    if !rustwin_vram::paths::has_no_reparse_in_chain(parent) {
        return Err(format!("refusing reparse parent dir: {}", parent.display()));
    }
    fs::create_dir_all(parent).map_err(|e| format!("create_dir_all failed: {e}"))?;
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let stem = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".into());
    let tmp = parent.join(format!("{stem}.rw-sync.{}.{nonce:x}.tmp", std::process::id()));
    if !rustwin_vram::paths::has_no_reparse_in_chain(&tmp) {
        return Err(format!("refusing reparse tmp path: {}", tmp.display()));
    }
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(|e| format!("create_new tmp failed: {e}"))?;
    if let Err(e) = f.write_all(text.as_bytes()).and_then(|()| f.sync_all()) {
        drop(f);
        let _ = fs::remove_file(&tmp);
        return Err(format!("write tmp failed: {e}"));
    }
    drop(f);
    let src_w: Vec<u16> = tmp.as_os_str().encode_wide().chain(Some(0)).collect();
    let dst_w: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let ok = unsafe {
        MoveFileExW(
            src_w.as_ptr(),
            dst_w.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok == 0 {
        let _ = fs::remove_file(&tmp);
        return Err(format!("MoveFileExW failed for {}", path.display()));
    }
    Ok(())
}

struct NativeSyncMutex(isize);
impl NativeSyncMutex {
    fn acquire(name: &str, timeout_ms: u32) -> Option<Self> {
        use std::os::windows::ffi::OsStrExt;
        const WAIT_OBJECT_0: u32 = 0;
        const WAIT_ABANDONED: u32 = 0x80;
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn CreateMutexW(attrs: *const std::ffi::c_void, initial_owner: i32, name: *const u16) -> isize;
            fn WaitForSingleObject(handle: isize, ms: u32) -> u32;
            fn CloseHandle(handle: isize) -> i32;
        }
        let w: Vec<u16> = std::ffi::OsStr::new(name).encode_wide().chain(Some(0)).collect();
        let h = unsafe { CreateMutexW(std::ptr::null(), 0, w.as_ptr()) };
        if h == 0 {
            return None;
        }
        let wr = unsafe { WaitForSingleObject(h, timeout_ms) };
        if wr == WAIT_OBJECT_0 || wr == WAIT_ABANDONED {
            Some(Self(h))
        } else {
            unsafe {
                let _ = CloseHandle(h);
            }
            None
        }
    }
}
impl Drop for NativeSyncMutex {
    fn drop(&mut self) {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn ReleaseMutex(handle: isize) -> i32;
            fn CloseHandle(handle: isize) -> i32;
        }
        unsafe {
            let _ = ReleaseMutex(self.0);
            let _ = CloseHandle(self.0);
        }
    }
}

fn is_shellguard_winlogon_shell() -> bool {
    use std::os::windows::ffi::OsStrExt;
    const HKEY_CURRENT_USER: isize = -2147483647i32 as isize;
    const KEY_READ: u32 = 0x0002_0019;
    const REG_SZ: u32 = 1;
    const REG_EXPAND_SZ: u32 = 2;
    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn RegOpenKeyExW(
            hKey: isize,
            lpSubKey: *const u16,
            ulOptions: u32,
            samDesired: u32,
            phkResult: *mut isize,
        ) -> i32;
        fn RegQueryValueExW(
            hKey: isize,
            lpValueName: *const u16,
            lpReserved: *mut u32,
            lpType: *mut u32,
            lpData: *mut u8,
            lpcbData: *mut u32,
        ) -> i32;
        fn RegCloseKey(hKey: isize) -> i32;
    }
    let sub: Vec<u16> = std::ffi::OsStr::new(r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon")
        .encode_wide()
        .chain(Some(0))
        .collect();
    let val: Vec<u16> = std::ffi::OsStr::new("Shell")
        .encode_wide()
        .chain(Some(0))
        .collect();
    let mut hk: isize = 0;
    if unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, sub.as_ptr(), 0, KEY_READ, &raw mut hk) } != 0 {
        return false;
    }
    let mut ty = 0u32;
    let mut buf = [0u8; 1024];
    let mut len = buf.len() as u32;
    let rc = unsafe {
        RegQueryValueExW(
            hk,
            val.as_ptr(),
            std::ptr::null_mut(),
            &raw mut ty,
            buf.as_mut_ptr(),
            &raw mut len,
        )
    };
    unsafe {
        let _ = RegCloseKey(hk);
    }
    if rc != 0 || (ty != REG_SZ && ty != REG_EXPAND_SZ) || len < 2 {
        return false;
    }
    let units: Vec<u16> = buf[..(len as usize) & !1]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|&u| u != 0)
        .collect();
    String::from_utf16_lossy(&units)
        .to_ascii_lowercase()
        .contains("rustyfiles-shellguard")
}

/// Executes native RustyFiles theme sync strictly at Medium IL (`mode` = `"windows"` | `"rustwin"`).
/// Acquires the cross-process named mutex BEFORE reparse/path validation so no TOCTOU window exists,
/// stores visual-mode markers strictly in `per_user_data_dir()` (preventing Admin vs User split-brain),
/// and migrates any legacy `rustyfiles-rustwin-preset.json` written by `theme-sync-hook.ps1`.
fn sync_rustyfiles_theme_native_medium_il(mode: &str) -> NativeThemeSyncOutcome {
    if !rustwin_vram::paths::is_confirmed_unprivileged() {
        return NativeThemeSyncOutcome::RejectedUnsafe;
    }
    let Some(_guard) = NativeSyncMutex::acquire(r"Local\RustWinThemeSyncNative", 8000) else {
        return NativeThemeSyncOutcome::Failed;
    };
    let settings_path = rustwin_vram::paths::discover_rustyfiles_data_dirs()
        .into_iter()
        .map(|d| d.join("settings.toml"))
        .find(|p| p.is_file());
    let Some(settings_path) = settings_path else {
        return NativeThemeSyncOutcome::NotInstalled;
    };
    if !rustwin_vram::paths::has_no_reparse_in_chain(&settings_path)
        || !rustwin_vram::paths::is_safe_local_path(&settings_path, false)
    {
        return NativeThemeSyncOutcome::RejectedUnsafe;
    }
    let Some(state_dir) = rustwin_vram::paths::per_user_data_dir() else {
        return NativeThemeSyncOutcome::RejectedUnsafe;
    };
    let mode_marker = state_dir.join("rustyfiles-visual-mode.txt");
    let preset_file = state_dir.join("rustyfiles-rustwin-preset.toml");
    let legacy_preset_json = state_dir.join("rustyfiles-rustwin-preset.json");
    let current_marker = fs::read_to_string(&mode_marker)
        .ok()
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    if current_marker == mode {
        return NativeThemeSyncOutcome::AlreadyCurrent;
    }
    let Ok(raw_toml) = fs::read_to_string(&settings_path) else {
        return NativeThemeSyncOutcome::Failed;
    };
    let saved_preset = fs::read_to_string(&preset_file).ok().or_else(|| {
        fs::read_to_string(&legacy_preset_json)
            .ok()
            .and_then(|j| parse_legacy_preset_json_to_kv(&j))
    });
    let is_shellguard = is_shellguard_winlogon_shell();
    let (updated_toml, new_preset) =
        apply_rustyfiles_theme_mode_toml(&raw_toml, mode, saved_preset.as_deref(), is_shellguard);
    if let Some(preset_txt) = new_preset
        && (current_marker != "windows" || (!preset_file.is_file() && !legacy_preset_json.is_file()))
    {
        let _ = atomic_replace_text(&preset_file, &preset_txt);
    }
    if atomic_replace_text(&settings_path, &updated_toml).is_err() {
        return NativeThemeSyncOutcome::Failed;
    }
    let _ = atomic_replace_text(&mode_marker, &format!("{mode}\n"));

    if let Some(rf_exe) = rustwin_vram::paths::discover_rustyfiles_exe_readonly()
        && rustwin_vram::paths::has_no_reparse_in_chain(&rf_exe)
        && rustwin_vram::paths::is_safe_local_path(&rf_exe, false)
        && let Ok(mut child) = Command::new(&rf_exe)
            .arg("--reload-settings")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(crate::sys::CREATE_NO_WINDOW)
            .spawn()
    {
        let deadline = Instant::now() + Duration::from_millis(4000);
        while Instant::now() < deadline {
            if child.try_wait().ok().flatten().is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    NativeThemeSyncOutcome::SyncedOk
}

/// Pure-Rust native companion theme sync for RustyFiles (replaces `theme-sync-hook.ps1`
/// PowerShell spawn). When called from an elevated process, de-elevates the entire sync
/// to a Medium-IL `rustwin.exe look --sync-rf-theme <mode>` child so Administrator never
/// writes directly into user-writable RustyFiles directories.
fn sync_rustyfiles_theme_native(look: LookMode, ui_theme: &str) -> NativeThemeSyncOutcome {
    let mode = theme_sync_hook_mode(look, ui_theme);
    if !rustwin_vram::paths::is_confirmed_unprivileged() {
        let Ok(self_exe) = std::env::current_exe() else {
            return NativeThemeSyncOutcome::Failed;
        };
        if !rustwin_vram::paths::has_no_reparse_in_chain(&self_exe)
            || !rustwin_vram::paths::is_safe_local_path(&self_exe, false)
        {
            return NativeThemeSyncOutcome::RejectedUnsafe;
        }
        return match rustwin_vram::nt_basis::spawn_medium_integrity_wait_exit(
            &self_exe,
            &["look", "--sync-rf-theme", mode],
            true,
            8000,
        ) {
            Some(0) => NativeThemeSyncOutcome::SyncedOk,
            Some(4) => NativeThemeSyncOutcome::NotInstalled,
            Some(5) => NativeThemeSyncOutcome::RejectedUnsafe,
            _ => NativeThemeSyncOutcome::Failed,
        };
    }
    sync_rustyfiles_theme_native_medium_il(mode)
}

fn run_local_theme_sync_hook_with_quiet(look: LookMode, ui_theme: &str, quiet: bool) -> bool {
    // Wave 3: pure-Rust native RustyFiles theme sync runs first (0 PowerShell spawns, ~5 ms).
    match sync_rustyfiles_theme_native(look, ui_theme) {
        NativeThemeSyncOutcome::SyncedOk => {
            if !quiet {
                println!(
                    "  [OK] Synced RustyFiles theme natively in Rust (mode={})",
                    theme_sync_hook_mode(look, ui_theme)
                );
            }
            return true;
        }
        NativeThemeSyncOutcome::AlreadyCurrent => {
            return true;
        }
        NativeThemeSyncOutcome::RejectedUnsafe => {
            eprintln!("  [WARN] Skipped native RustyFiles theme sync (unsafe path or reparse point)");
            // Fail closed: NEVER fall through to PowerShell hook after a reparse/safety rejection!
            return false;
        }
        NativeThemeSyncOutcome::NotInstalled | NativeThemeSyncOutcome::Failed => {}
    }

    match run_local_theme_sync_hook_detailed(look, ui_theme) {
        ThemeSyncHookOutcome::Absent => false,
        ThemeSyncHookOutcome::ExecutedOk => {
            if !quiet {
                println!(
                    "  [OK] Executed local theme-sync-hook.ps1 (mode={})",
                    theme_sync_hook_mode(look, ui_theme)
                );
            }
            true
        }
        ThemeSyncHookOutcome::RejectedUnsafe => {
            eprintln!("  [WARN] Skipped local theme-sync-hook.ps1 (unsafe path or reparse point)");
            false
        }
        ThemeSyncHookOutcome::FailedOrTimedOut => {
            eprintln!("  [WARN] Local theme-sync-hook.ps1 exited non-zero or timed out (non-fatal)");
            false
        }
    }
}

/// Runs optional per-user `%LOCALAPPDATA%\RustWin\theme-sync-hook.ps1` after a look switch.
/// Validates local non-reparse paths strictly and de-elevates to Medium IL if caller is elevated.
/// Non-fatal when absent, slow, or non-zero exit.
pub fn run_local_theme_sync_hook(look: LookMode, ui_theme: &str) -> bool {
    run_local_theme_sync_hook_with_quiet(look, ui_theme, false)
}

pub fn print_look_status(want_json: bool) {
    let st = read_look_status();
    if want_json {
        println!("{}", format_look_status_json(&st));
        return;
    }
    println!("=== RustWin OS Look Mode ===");
    println!("  look_mode:              {} ({})", st.look_mode.as_str(), st.look_mode.label());
    println!("  active_border:          {}", st.active_border);
    println!("  stage_a_floating_wings: {}", st.stage_a_floating_wings);
    println!("  ui_theme:               {}", st.ui_theme);
    println!("  manifest:               {}", st.manifest.display());
}

pub fn parse_look_args(rest: &[String]) -> Result<LookCliArgs, String> {
    let mut action: Option<LookAction> = None;
    let mut no_theme = false;
    let mut want_json = false;

    for arg in rest {
        match arg.as_str() {
            "--no-theme" => no_theme = true,
            "--json" => want_json = true,
            flag if flag.starts_with('-') => {
                return Err(format!(
                    "Unknown flag '{flag}' (usage: rustwin look [status|classic|hybrid|full|toggle] [--no-theme] [--json])"
                ));
            }
            pos => {
                if action.is_some() {
                    return Err(format!(
                        "Unexpected argument '{pos}' (usage: rustwin look [status|classic|hybrid|full|toggle] [--no-theme] [--json])"
                    ));
                }
                if pos.eq_ignore_ascii_case("status") {
                    action = Some(LookAction::Status);
                } else if pos.eq_ignore_ascii_case("toggle") {
                    action = Some(LookAction::Toggle);
                } else if let Some(m) = LookMode::parse(pos) {
                    action = Some(LookAction::Set(m));
                } else {
                    return Err(format!(
                        "Unknown look mode '{pos}' (expected: status, classic, hybrid, full, toggle)"
                    ));
                }
            }
        }
    }

    Ok(LookCliArgs {
        action: action.unwrap_or(LookAction::Status),
        no_theme,
        want_json,
    })
}

pub fn switch_look_mode(look: LookMode, no_theme: bool) -> i32 {
    switch_look_mode_inner(look, no_theme, false)
}

fn switch_look_mode_inner(look: LookMode, no_theme: bool, quiet: bool) -> i32 {
    let prev = read_look_status();
    if let Err(e) = rustwin_vram::journal::record_before_mutation(
        "os_look",
        "switch_look_mode",
        "rustwin-os.toml",
        "LOOK_MODE",
        prev.look_mode.as_str(),
        look.as_str(),
    ) {
        eprintln!("  [ERR] Failed to write pre-mutation change journal (aborted fail-closed): {e}");
        return 1;
    }

    if !quiet {
        println!(
            "=== Switching RustWin OS Look -> {} ({}) ===",
            look.as_str().to_uppercase(),
            look.label()
        );
    }
    let mut exit_code = 0;

    let path = manifest_path();
    let existing = match fs::read_to_string(&path) {
        Ok(raw) if !raw.trim().is_empty() => raw,
        _ => format_manifest_preserving(OsMode::Workstation, None, None, None, None, None, ""),
    };
    let updated = apply_look_to_manifest_str(&existing, look);
    if let Err(e) = write_manifest_atomic(&path, &updated) {
        eprintln!("  [ERR] Failed to save rustwin-os.toml: {e}");
        return 1;
    }
    let enabled = matches!(look, LookMode::Hybrid | LookMode::Full);
    if !quiet {
        println!(
            "  [OK] Updated {} (look_mode=\"{}\", active_border={}, stage_a_floating_wings={})",
            path.display(),
            look.as_str(),
            enabled,
            enabled
        );
    }

    let cur_comfort = hardware::get_night_light();
    let next_theme = target_ui_theme_for_look(look, &cur_comfort.ui_theme);
    match hardware::set_ui_theme(&next_theme, &cur_comfort.ui_font) {
        Ok((t, f)) => {
            if !quiet {
                println!("  [OK] Persisted Hub/Bar UI theme -> ui_theme=\"{t}\", ui_font=\"{f}\"");
            }
        }
        Err(e) => {
            eprintln!("  [ERR] Failed to persist ui_theme in display-comfort.toml: {e}");
            exit_code = 1;
        }
    }

    if no_theme {
        if !quiet {
            println!("  [SKIP] OS wallpaper/DWM theme step skipped (--no-theme)");
        }
    } else {
        match look {
            LookMode::Classic | LookMode::Hybrid => {
                let rc = if quiet {
                    theme_os::rollback_os_theme_quiet()
                } else {
                    theme_os::rollback_os_theme()
                };
                if rc != 0 {
                    exit_code = 1;
                }
            }
            LookMode::Full => {
                if theme_os::has_hero_wallpaper() {
                    let rc = if quiet {
                        theme_os::apply_os_theme_quiet()
                    } else {
                        theme_os::apply_os_theme()
                    };
                    if rc != 0 {
                        exit_code = 1;
                    }
                } else if !quiet {
                    println!(
                        "  [SKIP] themes/cosmic-carbon/hero.jpg not found (OS wallpaper/DWM apply skipped gracefully)"
                    );
                }
            }
        }
    }

    if signal_daemon_reload() {
        if !quiet {
            println!("  [OK] Signaled rustwind IPC reload (wings/borders policy synced)");
        }
    } else if !quiet {
        println!("  [INFO] rustwind daemon offline (settings will apply on next start)");
    }

    if quiet {
        let _ = run_local_theme_sync_hook_with_quiet(look, &next_theme, true);
    } else {
        let _ = run_local_theme_sync_hook(look, &next_theme);
    }

    exit_code
}

pub fn run_look_cmd(rest: &[String]) -> i32 {
    if rest.first().map(String::as_str) == Some("--sync-rf-theme") {
        let mode = match rest.get(1).map(String::as_str) {
            Some("windows") => "windows",
            Some("rustwin") => "rustwin",
            _ => {
                eprintln!("Usage: rustwin look --sync-rf-theme <windows|rustwin>");
                return 2;
            }
        };
        return match sync_rustyfiles_theme_native_medium_il(mode) {
            NativeThemeSyncOutcome::SyncedOk | NativeThemeSyncOutcome::AlreadyCurrent => 0,
            NativeThemeSyncOutcome::NotInstalled => 4,
            NativeThemeSyncOutcome::RejectedUnsafe => 5,
            NativeThemeSyncOutcome::Failed => 1,
        };
    }
    let args = match parse_look_args(rest) {
        Ok(a) => a,
        Err(msg) => {
            eprintln!("{msg}");
            return 2;
        }
    };
    match args.action {
        LookAction::Status => {
            print_look_status(args.want_json);
            0
        }
        LookAction::Set(mode) => {
            if args.want_json {
                let code = switch_look_mode_inner(mode, args.no_theme, true);
                let st = read_look_status();
                println!("{}", format_look_result_json(code == 0, &st));
                code
            } else {
                switch_look_mode(mode, args.no_theme)
            }
        }
        LookAction::Toggle => {
            let cur = read_look_status();
            let target = toggle_target_look(&cur);
            if args.want_json {
                let code = switch_look_mode_inner(target, args.no_theme, true);
                let st = read_look_status();
                println!("{}", format_look_result_json(code == 0, &st));
                code
            } else {
                switch_look_mode(target, args.no_theme)
            }
        }
    }
}

fn parse_vram_threshold_pct(raw: &str) -> Option<u32> {
    for line in raw.lines() {
        let t = line.split('#').next().unwrap_or("").trim();
        if let Some((k, v)) = t.split_once('=')
            && k.trim() == "vram_threshold_pct"
            && let Ok(n) = v.trim().trim_matches('"').parse::<u32>()
        {
            return Some(n.clamp(1, 100));
        }
    }
    None
}

pub fn read_vram_threshold_pct() -> u32 {
    let Ok(text) = fs::read_to_string(manifest_path()) else {
        return 85;
    };
    parse_vram_threshold_pct(&text).unwrap_or(85)
}

const MANAGED_MANIFEST_KEYS: &[&str] = &[
    "mode",
    "renderer_policy",
    "eco_qos_background",
    "eco_qos_aggressive",
    "auto_minimize_occluded",
    "auto_standby_purge",
    "c_drive_guard_gb",
    "vram_threshold_pct",
    "active_border",
    "top_bar",
    "reap_legacy_xaml",
    "intercept_alt_tab",
    "intercept_win_key",
];

fn extract_extra_manifest_lines(existing: &str) -> Vec<String> {
    let mut extras = Vec::new();
    let mut in_section = false;
    for line in existing.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with('[') {
            in_section = true;
            extras.push(line.to_string());
            continue;
        }
        if in_section {
            extras.push(line.to_string());
            continue;
        }
        let clean = trimmed.split('#').next().unwrap_or("").trim();
        if let Some((k, _)) = clean.split_once('=') {
            let key = k.trim();
            if !MANAGED_MANIFEST_KEYS.iter().any(|&m| m.eq_ignore_ascii_case(key)) {
                extras.push(line.to_string());
            }
        }
    }
    extras
}

fn format_manifest_preserving(
    mode: OsMode,
    active_border: Option<bool>,
    top_bar: Option<bool>,
    reap_legacy_xaml: Option<bool>,
    intercept_alt_tab: Option<bool>,
    intercept_win_key: Option<bool>,
    existing: &str,
) -> String {
    let auto_min = read_existing_bool_key(existing, "auto_minimize_occluded").unwrap_or(false);
    let auto_standby_purge = read_existing_bool_key(existing, "auto_standby_purge").unwrap_or(false);
    let mut content = format_manifest_with_auto_min(
        mode,
        active_border,
        top_bar,
        reap_legacy_xaml,
        intercept_alt_tab,
        intercept_win_key,
        auto_min,
        auto_standby_purge,
    );
    for extra in extract_extra_manifest_lines(existing) {
        content.push_str(&extra);
        content.push('\n');
    }
    content
}

#[cfg(test)]
fn format_manifest(
    mode: OsMode,
    active_border: Option<bool>,
    top_bar: Option<bool>,
    reap_legacy_xaml: Option<bool>,
    intercept_alt_tab: Option<bool>,
    intercept_win_key: Option<bool>,
) -> String {
    format_manifest_with_auto_min(
        mode,
        active_border,
        top_bar,
        reap_legacy_xaml,
        intercept_alt_tab,
        intercept_win_key,
        false,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
fn format_manifest_with_auto_min(
    mode: OsMode,
    active_border: Option<bool>,
    top_bar: Option<bool>,
    reap_legacy_xaml: Option<bool>,
    intercept_alt_tab: Option<bool>,
    intercept_win_key: Option<bool>,
    auto_min: bool,
    auto_standby_purge: bool,
) -> String {
    let eco_aggressive = matches!(mode, OsMode::Compute | OsMode::Gaming);
    let renderer_policy = match mode {
        OsMode::Compute => "cpu",
        OsMode::Workstation | OsMode::Gaming => "auto",
        OsMode::Stock => "stock",
    };
    let mut content = format!(
        "# RustWin OS Declarative State Manifest\nmode = \"{}\"\nrenderer_policy = \"{}\"\neco_qos_background = true\neco_qos_aggressive = {}\nauto_minimize_occluded = {}\nauto_standby_purge = {}\nc_drive_guard_gb = 6.0\nvram_threshold_pct = 85\n",
        mode.as_str(),
        renderer_policy,
        eco_aggressive,
        auto_min,
        auto_standby_purge
    );
    if let Some(ab) = active_border {
        content.push_str(&format!("active_border = {ab}\n"));
    }
    if let Some(tb) = top_bar {
        content.push_str(&format!("top_bar = {tb}\n"));
    }
    let rlx = reap_legacy_xaml.unwrap_or(false);
    content.push_str(&format!("reap_legacy_xaml = {rlx}\n"));
    if let Some(at) = intercept_alt_tab {
        content.push_str(&format!("intercept_alt_tab = {at}\n"));
    }
    if let Some(wk) = intercept_win_key {
        content.push_str(&format!("intercept_win_key = {wk}\n"));
    }
    content
}

/// Returns `true` when `intercept_alt_tab` / `intercept_win_key` are governed by the
/// Admin-protected machine manifest under `%ProgramFiles%` (so an unprivileged write to
/// `%LOCALAPPDATA%\RustWin\data\rustwin-os.toml` would be silently ignored by elevated `rustwind`).
pub fn kbd_hooks_require_elevation() -> bool {
    rustwin_vram::paths::is_confirmed_unprivileged()
        && rustwin_vram::paths::is_machine_program_files_install()
}

fn effective_kbd_manifest_path() -> PathBuf {
    if rustwin_vram::paths::is_machine_program_files_install() {
        return rustwin_vram::paths::install_dir()
            .join("data")
            .join("rustwin-os.toml");
    }
    manifest_path()
}

pub fn read_kbd_hook_flags() -> (bool, bool) {
    let existing = fs::read_to_string(effective_kbd_manifest_path())
        .or_else(|_| fs::read_to_string(manifest_path()))
        .unwrap_or_default();
    (
        read_existing_bool_key(&existing, "intercept_alt_tab").unwrap_or(false),
        read_existing_bool_key(&existing, "intercept_win_key").unwrap_or(false),
    )
}

pub fn set_kbd_hook_flag(alt_tab: Option<bool>, win_key: Option<bool>) -> Result<(bool, bool), String> {
    if kbd_hooks_require_elevation() {
        return Err(
            "Keyboard hook flags (`intercept_alt_tab` / `intercept_win_key`) live in the Admin-protected machine manifest under Program Files (ignored in per-user overlay for security). Re-run from an Elevated (Administrator) PowerShell prompt."
                .to_string(),
        );
    }
    let path = manifest_path();
    if let Some(p) = path.parent() {
        let _ = fs::create_dir_all(p);
    }
    let existing = fs::read_to_string(&path).unwrap_or_default();
    let mode = read_active_mode();
    let active_border = read_existing_bool_key(&existing, "active_border");
    let top_bar = read_existing_bool_key(&existing, "top_bar");
    let reap_legacy_xaml = read_existing_bool_key(&existing, "reap_legacy_xaml");
    let prev_at = read_existing_bool_key(&existing, "intercept_alt_tab").unwrap_or(false);
    let prev_wk = read_existing_bool_key(&existing, "intercept_win_key").unwrap_or(false);
    let next_at = alt_tab.unwrap_or(prev_at);
    let next_wk = win_key.unwrap_or(prev_wk);
    // Fail-closed transactional change journal BEFORE mutating rustwin-os.toml (covers CLI + HTTP API).
    rustwin_vram::journal::record_before_mutation(
        "kbd_hook",
        "set_flags",
        "rustwin-os.toml",
        "intercept_alt_tab,intercept_win_key",
        &format!("{prev_at},{prev_wk}"),
        &format!("{next_at},{next_wk}"),
    )
    .map_err(|e| format!("failed to write pre-mutation change journal (aborted): {e}"))?;
    let content = format_manifest_preserving(
        mode,
        active_border,
        top_bar,
        reap_legacy_xaml,
        Some(next_at),
        Some(next_wk),
        &existing,
    );
    write_manifest_atomic(&path, &content)?;
    let _ = rustwin_vram::ipc::send_request("{\"cmd\":\"kbd.reload\"}", 150);
    Ok((next_at, next_wk))
}

pub fn write_manifest(mode: OsMode) -> Result<(), String> {
    let path = manifest_path();
    let existing = fs::read_to_string(&path).unwrap_or_default();
    let active_border = read_existing_bool_key(&existing, "active_border");
    let top_bar = read_existing_bool_key(&existing, "top_bar");
    let reap_legacy_xaml = read_existing_bool_key(&existing, "reap_legacy_xaml");
    let intercept_alt_tab = read_existing_bool_key(&existing, "intercept_alt_tab");
    let intercept_win_key = read_existing_bool_key(&existing, "intercept_win_key");
    let content = format_manifest_preserving(
        mode,
        active_border,
        top_bar,
        reap_legacy_xaml,
        intercept_alt_tab,
        intercept_win_key,
        &existing,
    );
    write_manifest_atomic(&path, &content)
}

pub fn switch_mode(mode: OsMode) -> i32 {
    let prev_mode = read_active_mode();
    if let Err(e) = rustwin_vram::journal::record_before_mutation(
        "os_mode",
        "switch_mode",
        "rustwin-os.toml",
        "MODE",
        prev_mode.as_str(),
        mode.as_str(),
    ) {
        if mode == OsMode::Stock {
            // Hardened Stock rollback (e.g. Machine-scope uninstall / emergency recovery):
            // warn when journal cannot be appended, but NEVER abort restoring Stock Windows!
            eprintln!("  [WARN] Pre-mutation change journal unavailable during stock rollback (continuing): {e}");
        } else {
            eprintln!("  [ERR] Failed to write pre-mutation change journal (aborted fail-closed): {e}");
            return 1;
        }
    }
    println!("=== Switching RustWin OS Mode -> {} ===", mode.as_str().to_uppercase());
    let mut exit_code = 0;
    // NOTE: `apply_vram_profile()` snapshots original HKCU values (including RUSTYFILES_RENDERER)
    // BEFORE mutating them — never pre-mutate HKCU\Environment prior to calling apply_vram_profile().
    match mode {
        OsMode::Workstation => {
            match apply_vram_profile(VramProfile::Lean) {
                Ok(r) => println!(
                    "  [OK] VRAM Profile -> LEAN ({} shell/WebView2 apps on WARP, Chromium Memory Saver ON, DWM Diet ON)",
                    r.warp_apps_configured
                ),
                Err(e) => {
                    eprintln!("  [ERR] VRAM Lean profile: {e}");
                    exit_code = 1;
                }
            }
            let (ok, fail) = fixes::apply_all();
            if fail > 0 {
                exit_code = 1;
            }
            println!("  [OK] Shell renderer restored from snapshot (GPU hardware accel by default; opt-in WARP for WebView2/shell helpers in Lean)");
            println!("  [OK] HKCU OS fixes verified ({ok} applied, {fail} failed)");
        }
        OsMode::Compute => {
            match apply_vram_profile(VramProfile::Compute) {
                Ok(r) => {
                    println!(
                        "  [OK] VRAM Profile -> COMPUTE ({} desktop/shell/browser apps routed to ForceWARP, DWM Diet ON, Chromium GPU accel OFF, WebView2 WARP ON)",
                        r.warp_apps_configured
                    );
                    println!(
                        "  [OK] Browser/WebView2 software offload active (user shell RUSTYFILES_RENDERER preserved; not forced to cpu)"
                    );
                }
                Err(e) => {
                    eprintln!("  [ERR] VRAM Compute profile: {e}");
                    exit_code = 1;
                }
            }
            println!("  [OK] Aggressive EcoQoS + WDDM IDLE GPU prio enabled (occluded-window auto-minimize stays opt-in OFF)");
        }
        OsMode::Gaming => {
            let (ok, fail) = fixes::apply_all();
            if fail > 0 {
                exit_code = 1;
            }
            if let Err(e) = apply_vram_profile(VramProfile::Lean) {
                eprintln!("  [ERR] VRAM Lean profile: {e}");
                exit_code = 1;
            }
            println!("  [OK] GameDVR off ({ok} fixes, {fail} failed), shell/WebView2 on WARP, aggressive background EcoQoS enabled");
        }
        OsMode::Stock => {
            if let Err(e) = apply_vram_profile(VramProfile::Stock) {
                eprintln!("  [ERR] VRAM rollback failed: {e}");
                exit_code = 1;
            }
            if saved_display_snapshot().is_some()
                && let Err(e) = restore_display_mode()
            {
                eprintln!("  [ERR] Display restore failed: {e}");
                exit_code = 1;
            }
            if theme_os::rollback_os_theme() != 0 {
                exit_code = 1;
            }
            let (rolled, fail) = fixes::rollback_all();
            if fail > 0 {
                exit_code = 1;
            }
            println!("  [OK] Rolled back {rolled} HKCU fixes (failed: {fail}), VRAM ForceWARP/DWM policy, & OS theme snapshot");
        }
    }
    if let Err(e) = write_manifest(mode) {
        eprintln!("  [ERR] Failed to save rustwin-os.toml: {e}");
        if mode == OsMode::Stock {
            let _ = rustwin_vram::ipc::signal_bar_stop_via_ipc();
            let _ = signal_daemon_reload();
        }
        return 1;
    }
    if mode == OsMode::Stock {
        let _ = rustwin_vram::ipc::signal_bar_stop_via_ipc();
        let _ = signal_daemon_reload();
    } else {
        let _ = rustwin_vram::ipc::send_request("{\"cmd\":\"kbd.reload\"}", 150);
    }
    println!("  [OK] Saved declarative manifest -> {}", manifest_path().display());
    exit_code
}

pub fn print_mode_status() {
    let mode = read_active_mode();
    println!("=== RustWin OS Declarative Mode ===");
    println!("  Active mode: {}", mode.as_str());
    println!("  Manifest:    {}", manifest_path().display());
    if let Ok(text) = fs::read_to_string(manifest_path()) {
        for line in text.lines() {
            if !line.trim().is_empty() && !line.starts_with('#') {
                println!("    {line}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_mode_aliases() {
        assert_eq!(OsMode::parse("workstation"), Some(OsMode::Workstation));
        assert_eq!(OsMode::parse("AI"), Some(OsMode::Compute));
        assert_eq!(OsMode::parse("compute"), Some(OsMode::Compute));
        assert_eq!(OsMode::parse("gaming"), Some(OsMode::Gaming));
        assert_eq!(OsMode::parse("stock"), Some(OsMode::Stock));
        assert_eq!(OsMode::parse("unknown"), None);
    }

    #[test]
    fn manifest_roundtrip_preserves_border_top_bar_and_reaper_preferences() {
        let prev = "# RustWin OS\nmode = \"workstation\"\nactive_border = false\ntop_bar = true\nreap_legacy_xaml = false\n";
        let ab = read_existing_bool_key(prev, "active_border");
        let tb = read_existing_bool_key(prev, "top_bar");
        let rlx = read_existing_bool_key(prev, "reap_legacy_xaml");
        assert_eq!(ab, Some(false));
        assert_eq!(tb, Some(true));
        assert_eq!(rlx, Some(false));

        let next = format_manifest(OsMode::Compute, ab, tb, rlx, Some(true), Some(false));
        assert!(next.contains("mode = \"compute\""));
        assert_eq!(read_existing_bool_key(&next, "active_border"), Some(false));
        assert_eq!(read_existing_bool_key(&next, "top_bar"), Some(true));
        assert_eq!(read_existing_bool_key(&next, "reap_legacy_xaml"), Some(false));
        assert_eq!(read_existing_bool_key(&next, "intercept_alt_tab"), Some(true));
        assert_eq!(read_existing_bool_key(&next, "intercept_win_key"), Some(false));
    }

    #[test]
    fn manifest_preserving_keeps_hotkeys_profile_and_custom_keys() {
        let prev = "# RustWin OS\nmode = \"workstation\"\nauto_minimize_occluded = true\nactive_border = true\nhotkeys_profile = \"safe\"\nstage_a_floating_wings = true\n[ai]\nendpoint = \"http://127.0.0.1:8780\"\n";
        let next = format_manifest_preserving(
            OsMode::Gaming,
            Some(true),
            Some(false),
            Some(true),
            Some(false),
            Some(false),
            prev,
        );
        assert!(next.contains("mode = \"gaming\""));
        assert_eq!(read_existing_bool_key(&next, "auto_minimize_occluded"), Some(true));
        assert!(next.contains("hotkeys_profile = \"safe\""));
        assert!(next.contains("stage_a_floating_wings = true"));
        assert!(next.contains("endpoint = \"http://127.0.0.1:8780\""));

        // Default Compute manifest without explicit opt-in must keep safety flags false and threshold 85
        let fresh = format_manifest_preserving(OsMode::Compute, None, None, None, None, None, "");
        assert_eq!(read_existing_bool_key(&fresh, "auto_minimize_occluded"), Some(false));
        assert_eq!(read_existing_bool_key(&fresh, "auto_standby_purge"), Some(false));
        assert_eq!(read_existing_bool_key(&fresh, "reap_legacy_xaml"), Some(false));
        assert_eq!(parse_vram_threshold_pct(&fresh), Some(85));

        for m in [OsMode::Workstation, OsMode::Gaming, OsMode::Compute] {
            let generated = format_manifest_preserving(m, None, None, None, None, None, "");
            assert_eq!(parse_vram_threshold_pct(&generated), Some(85));
            assert_eq!(read_existing_bool_key(&generated, "reap_legacy_xaml"), Some(false));
            assert_eq!(read_existing_bool_key(&generated, "auto_standby_purge"), Some(false));
        }
    }

    #[test]
    fn parses_look_mode_aliases_and_defaults() {
        assert_eq!(LookMode::parse("classic"), Some(LookMode::Classic));
        assert_eq!(LookMode::parse("CLASSIC"), Some(LookMode::Classic));
        assert_eq!(LookMode::parse("windows"), Some(LookMode::Classic));
        assert_eq!(LookMode::parse("native"), Some(LookMode::Classic));
        assert_eq!(LookMode::parse("full"), Some(LookMode::Full));
        assert_eq!(LookMode::parse("FULL"), Some(LookMode::Full));
        assert_eq!(LookMode::parse("rustwin"), Some(LookMode::Full));
        assert_eq!(LookMode::parse("cosmic"), Some(LookMode::Full));
        assert_eq!(LookMode::parse("unknown"), None);
        assert_eq!(LookMode::parse(""), None);

        // Inference when explicit look_mode key is absent
        assert_eq!(read_look_mode_from_toml("mode = \"workstation\"\n"), LookMode::Classic);
        assert_eq!(
            read_look_mode_from_toml("active_border = false\nstage_a_floating_wings = false\n"),
            LookMode::Classic
        );
        assert_eq!(
            read_look_mode_from_toml("active_border = true\nstage_a_floating_wings = true\n"),
            LookMode::Full
        );
        // Explicit key wins over individual flags and ignores keys inside [section]
        assert_eq!(
            read_look_mode_from_toml("look_mode = \"classic\"\n[extra]\nlook_mode = \"full\"\n"),
            LookMode::Classic
        );
    }

    #[test]
    fn upsert_toml_kv_roundtrips_look_mode_without_clobbering_mode_or_other_lines() {
        let base = concat!(
            "# RustWin OS Declarative State Manifest\n",
            "# look_mode = \"commented\"\n",
            "mode = \"compute\"\n",
            "renderer_policy = \"cpu\"\n",
            "active_border = true\n",
            "hotkeys_profile = \"safe\"\n",
            "[ai]\n",
            "endpoint = \"http://127.0.0.1:8780\"\n",
            "mode = \"nested-untouched\"\n",
            "look_mode = \"section-untouched\"\n",
        );

        let classic = apply_look_to_manifest_str(base, LookMode::Classic);
        assert_eq!(parse_look_mode_key(&classic), Some(LookMode::Classic));
        assert_eq!(read_existing_bool_key(&classic, "active_border"), Some(false));
        assert_eq!(read_existing_bool_key(&classic, "stage_a_floating_wings"), Some(false));
        assert!(classic.contains("# look_mode = \"commented\""));
        assert!(classic.contains("mode = \"compute\""));
        assert!(classic.contains("renderer_policy = \"cpu\""));
        assert!(classic.contains("hotkeys_profile = \"safe\""));
        assert!(classic.contains("[ai]\nendpoint = \"http://127.0.0.1:8780\"\nmode = \"nested-untouched\"\nlook_mode = \"section-untouched\""));

        let full = apply_look_to_manifest_str(&classic, LookMode::Full);
        assert_eq!(parse_look_mode_key(&full), Some(LookMode::Full));
        assert_eq!(read_existing_bool_key(&full, "active_border"), Some(true));
        assert_eq!(read_existing_bool_key(&full, "stage_a_floating_wings"), Some(true));
        assert!(full.contains("mode = \"compute\""));
        assert!(full.contains("hotkeys_profile = \"safe\""));
        assert!(full.contains("look_mode = \"section-untouched\""));
        assert_eq!(full.matches("active_border =").count(), 1);
        assert_eq!(full.matches("stage_a_floating_wings =").count(), 1);

        let classic_again = apply_look_to_manifest_str(&full, LookMode::Classic);
        assert_eq!(classic_again, classic, "classic -> full -> classic must round-trip cleanly");

        // Direct upsert_toml_kv deduplicates duplicate root keys without touching mode
        let dup = "mode = \"gaming\"\nlook_mode = \"classic\"\nlook_mode = \"full\"\n";
        let deduped = upsert_toml_kv(dup, "look_mode", "\"classic\"");
        assert_eq!(deduped, "mode = \"gaming\"\nlook_mode = \"classic\"\n");

        // Survives format_manifest_preserving across OS mode changes
        let after_mode = format_manifest_preserving(
            OsMode::Gaming,
            read_existing_bool_key(&classic, "active_border"),
            None,
            None,
            None,
            None,
            &classic,
        );
        assert!(after_mode.contains("mode = \"gaming\""));
        assert_eq!(parse_look_mode_key(&after_mode), Some(LookMode::Classic));
        assert_eq!(read_existing_bool_key(&after_mode, "active_border"), Some(false));
        assert_eq!(read_existing_bool_key(&after_mode, "stage_a_floating_wings"), Some(false));
        assert!(after_mode.contains("mode = \"nested-untouched\""));
    }

    #[test]
    fn target_ui_theme_and_look_cli_arg_parsing() {
        assert_eq!(target_ui_theme_for_look(LookMode::Classic, "solar-forge"), "system");
        assert_eq!(target_ui_theme_for_look(LookMode::Classic, "nebula-glass"), "system");
        assert_eq!(target_ui_theme_for_look(LookMode::Full, "system"), "solar-forge");
        assert_eq!(target_ui_theme_for_look(LookMode::Full, "daylight-studio"), "solar-forge");
        assert_eq!(target_ui_theme_for_look(LookMode::Full, "nebula-glass"), "nebula-glass");
        assert_eq!(target_ui_theme_for_look(LookMode::Full, "orbital-cockpit"), "orbital-cockpit");

        let s = |v: &[&str]| v.iter().map(|x| (*x).to_string()).collect::<Vec<String>>();
        assert_eq!(
            parse_look_args(&s(&[])).unwrap(),
            LookCliArgs { action: LookAction::Status, no_theme: false, want_json: false }
        );
        assert_eq!(
            parse_look_args(&s(&["status", "--json"])).unwrap(),
            LookCliArgs { action: LookAction::Status, no_theme: false, want_json: true }
        );
        assert_eq!(
            parse_look_args(&s(&["--json"])).unwrap(),
            LookCliArgs { action: LookAction::Status, no_theme: false, want_json: true }
        );
        assert_eq!(
            parse_look_args(&s(&["classic", "--no-theme"])).unwrap(),
            LookCliArgs { action: LookAction::Set(LookMode::Classic), no_theme: true, want_json: false }
        );
        assert_eq!(
            parse_look_args(&s(&["--no-theme", "full"])).unwrap(),
            LookCliArgs { action: LookAction::Set(LookMode::Full), no_theme: true, want_json: false }
        );
        assert!(parse_look_args(&s(&["bogus"])).is_err());
        assert!(parse_look_args(&s(&["--unknown"])).is_err());
        assert!(parse_look_args(&s(&["classic", "full"])).is_err());

        let j = format_look_status_json(&LookStatus {
            look_mode: LookMode::Classic,
            active_border: false,
            stage_a_floating_wings: false,
            ui_theme: "system".into(),
            manifest: PathBuf::from(r"C:\Users\Test\AppData\Local\RustWin\data\rustwin-os.toml"),
        });
        assert!(j.contains("\"ok\":true"));
        assert!(j.contains("\"look_mode\":\"classic\""));
        assert!(j.contains("\"active_border\":false"));
        assert!(j.contains("\"stage_a_floating_wings\":false"));
        assert!(j.contains("\"ui_theme\":\"system\""));
    }

    #[test]
    fn hybrid_look_mode_aliases_manifest_and_system_theme() {
        for alias in ["hybrid", "HYBRID", "windows-plus", "windows-visual", "win-native"] {
            assert_eq!(LookMode::parse(alias), Some(LookMode::Hybrid));
        }
        assert_eq!(LookMode::Hybrid.as_str(), "hybrid");
        assert_eq!(LookMode::Hybrid.label(), "Windows Look · Full RustWin");
        assert_eq!(target_ui_theme_for_look(LookMode::Hybrid, "solar-forge"), "system");
        assert_eq!(target_ui_theme_for_look(LookMode::Hybrid, "nebula-glass"), "system");

        let base = "mode = \"workstation\"\nactive_border = false\nstage_a_floating_wings = false\n[ai]\nlook_mode = \"untouched\"\n";
        let hybrid = apply_look_to_manifest_str(base, LookMode::Hybrid);
        assert_eq!(parse_look_mode_key(&hybrid), Some(LookMode::Hybrid));
        assert_eq!(read_look_mode_from_toml(&hybrid), LookMode::Hybrid);
        assert_eq!(read_existing_bool_key(&hybrid, "active_border"), Some(true));
        assert_eq!(read_existing_bool_key(&hybrid, "stage_a_floating_wings"), Some(true));
        assert!(hybrid.contains("[ai]\nlook_mode = \"untouched\""));

        let s = |v: &[&str]| v.iter().map(|x| (*x).to_string()).collect::<Vec<String>>();
        assert_eq!(
            parse_look_args(&s(&["hybrid"])).unwrap(),
            LookCliArgs { action: LookAction::Set(LookMode::Hybrid), no_theme: false, want_json: false }
        );
        assert_eq!(
            parse_look_args(&s(&["windows-visual", "--no-theme"])).unwrap(),
            LookCliArgs { action: LookAction::Set(LookMode::Hybrid), no_theme: true, want_json: false }
        );

        let j = format_look_status_json(&LookStatus {
            look_mode: LookMode::Hybrid,
            active_border: true,
            stage_a_floating_wings: true,
            ui_theme: "system".into(),
            manifest: PathBuf::from(r"C:\Users\Test\AppData\Local\RustWin\data\rustwin-os.toml"),
        });
        assert!(j.contains("\"look_mode\":\"hybrid\""));
        assert!(j.contains("\"active_border\":true"));
        assert!(j.contains("\"stage_a_floating_wings\":true"));
        assert!(j.contains("\"ui_theme\":\"system\""));
    }

    #[test]
    fn look_toggle_cli_parsing_target_selection_and_hook_args() {
        let s = |v: &[&str]| v.iter().map(|x| (*x).to_string()).collect::<Vec<String>>();

        assert_eq!(
            parse_look_args(&s(&["toggle"])).unwrap(),
            LookCliArgs {
                action: LookAction::Toggle,
                no_theme: false,
                want_json: false,
            }
        );
        assert_eq!(
            parse_look_args(&s(&["TOGGLE", "--no-theme", "--json"])).unwrap(),
            LookCliArgs {
                action: LookAction::Toggle,
                no_theme: true,
                want_json: true,
            }
        );
        assert!(parse_look_args(&s(&["toggle", "full"])).is_err());

        let mk = |look_mode: LookMode, ui_theme: &str| LookStatus {
            look_mode,
            active_border: look_mode != LookMode::Classic,
            stage_a_floating_wings: look_mode != LookMode::Classic,
            ui_theme: ui_theme.into(),
            manifest: PathBuf::from(r"C:\ProgramData\Test\rustwin-os.toml"),
        };

        // Windows Native -> Full RustWin
        assert_eq!(toggle_target_look(&mk(LookMode::Classic, "system")), LookMode::Full);
        assert_eq!(toggle_target_look(&mk(LookMode::Classic, "solar-forge")), LookMode::Full);
        assert_eq!(toggle_target_look(&mk(LookMode::Hybrid, "system")), LookMode::Full);
        assert_eq!(toggle_target_look(&mk(LookMode::Hybrid, "SYSTEM")), LookMode::Full);

        // Full or non-system Hybrid -> Classic Windows
        assert_eq!(toggle_target_look(&mk(LookMode::Full, "solar-forge")), LookMode::Classic);
        assert_eq!(toggle_target_look(&mk(LookMode::Full, "nebula-glass")), LookMode::Classic);
        assert_eq!(toggle_target_look(&mk(LookMode::Full, "system")), LookMode::Classic);
        assert_eq!(toggle_target_look(&mk(LookMode::Hybrid, "solar-forge")), LookMode::Classic);

        // Hook mode and argv formatting
        assert_eq!(theme_sync_hook_mode(LookMode::Classic, "system"), "windows");
        assert_eq!(theme_sync_hook_mode(LookMode::Hybrid, "system"), "windows");
        assert_eq!(theme_sync_hook_mode(LookMode::Hybrid, "solar-forge"), "rustwin");
        assert_eq!(theme_sync_hook_mode(LookMode::Full, "solar-forge"), "rustwin");
        assert_eq!(theme_sync_hook_mode(LookMode::Full, "system"), "rustwin");

        let hook_path = PathBuf::from(r"C:\TestRoot\RustWin\theme-sync-hook.ps1");
        let win_args = build_theme_sync_hook_args(&hook_path, LookMode::Classic, "system");
        assert_eq!(
            win_args,
            vec![
                "-NoProfile",
                "-NonInteractive",
                "-WindowStyle",
                "Hidden",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                r"C:\TestRoot\RustWin\theme-sync-hook.ps1",
                "-Mode",
                "windows",
                "-Look",
                "classic",
                "-Theme",
                "system",
            ]
        );
        let rw_args = build_theme_sync_hook_args(&hook_path, LookMode::Full, "solar-forge");
        assert_eq!(
            rw_args,
            vec![
                "-NoProfile",
                "-NonInteractive",
                "-WindowStyle",
                "Hidden",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                r"C:\TestRoot\RustWin\theme-sync-hook.ps1",
                "-Mode",
                "rustwin",
                "-Look",
                "full",
                "-Theme",
                "solar-forge",
            ]
        );

        let ps = system32_powershell_exe();
        assert!(ps.is_absolute());
        assert!(
            ps.to_string_lossy()
                .to_ascii_lowercase()
                .ends_with(r"\windowspowershell\v1.0\powershell.exe")
        );

        // Hook exit code classification: ONLY exit code 0 counts as ExecutedOk!
        assert_eq!(classify_hook_exit_code(Some(0)), ThemeSyncHookOutcome::ExecutedOk);
        assert_eq!(classify_hook_exit_code(Some(1)), ThemeSyncHookOutcome::FailedOrTimedOut);
        assert_eq!(classify_hook_exit_code(Some(259)), ThemeSyncHookOutcome::FailedOrTimedOut);
        assert_eq!(classify_hook_exit_code(None), ThemeSyncHookOutcome::FailedOrTimedOut);
    }

    #[test]
    fn native_rustyfiles_theme_sync_roundtrips_and_preserves_multiline_arrays_and_tables() {
        let initial = concat!(
            "theme = \"midnight\"\n",
            "theme = \"duplicate-must-dedup\"\n",
            "theme_folder = \"custom-nebula\"\n",
            "backdrop = \"glass\"\n",
            "pinned = [\n",
            "  \"C:\\\\Work\",\n",
            "  \"D:\\\\Projects\",\n",
            "]\n",
            "dock_enabled = true\n",
            "[window]\n",
            "theme = \"table-untouched\"\n",
        );

        // RustWin -> Windows (normal mode, not shellguard)
        let (win_toml, preset) = apply_rustyfiles_theme_mode_toml(initial, "windows", None, false);
        assert_eq!(
            win_toml
                .lines()
                .filter(|l| l.trim_start().starts_with("theme ="))
                .count(),
            2,
            "one root + one [window] key"
        );
        assert!(win_toml.contains("theme = \"system\""));
        assert!(win_toml.contains("windows_file_explorer_theme = true"));
        assert!(win_toml.contains("dock_enabled = false"));
        assert!(win_toml.contains("\"D:\\\\Projects\""));
        assert!(win_toml.contains("[window]\ntheme = \"table-untouched\""));
        let preset_str = preset.expect("preset captured before switching to windows");
        assert!(preset_str.contains("theme = \"midnight\""));
        assert!(preset_str.contains("theme_folder = \"custom-nebula\""));

        // Windows -> RustWin restores captured user preset cleanly
        let (back_toml, _) =
            apply_rustyfiles_theme_mode_toml(&win_toml, "rustwin", Some(&preset_str), false);
        assert!(back_toml.contains("theme = \"midnight\""));
        assert!(back_toml.contains("theme_folder = \"custom-nebula\""));
        assert!(back_toml.contains("windows_file_explorer_theme = false"));
        assert!(back_toml.contains("dock_enabled = true"));
        assert!(back_toml.contains("[window]\ntheme = \"table-untouched\""));

        // Shellguard mode must NOT turn off dock_enabled when switching to windows look
        let (sg_toml, _) = apply_rustyfiles_theme_mode_toml(initial, "windows", None, true);
        assert!(sg_toml.contains("theme = \"system\""));
        assert!(sg_toml.contains("dock_enabled = true"));

        // Legacy JSON preset written by theme-sync-hook.ps1 migrates cleanly into KV lines
        let legacy_json = r#"{
            "theme": "\"black\"",
            "theme_folder": "\"cosmic-carbon\"",
            "windows_file_explorer_theme": "false",
            "ignored_key": "\"nope\""
        }"#;
        let migrated = parse_legacy_preset_json_to_kv(legacy_json).expect("legacy json parses");
        assert!(migrated.contains("theme = \"black\""));
        assert!(migrated.contains("theme_folder = \"cosmic-carbon\""));
        assert!(migrated.contains("windows_file_explorer_theme = false"));
        assert!(!migrated.contains("ignored_key"));
    }
}
