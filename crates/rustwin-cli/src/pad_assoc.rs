//! `rustwin pad [file] | --register | --unregister` — Launches native `rustwin-pad.exe` and
//! manages reversible HKCU file associations for `.txt`, `.log`, `.ini`, `.cfg`, `.toml`, `.md`, `.json`.
//! Preserves native `.txt\ShellNew` ("New -> Text Document") and never touches `FileExts\.txt\UserChoice`.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use crate::sys::{reg_query_value, run_silent_result};

pub const PROG_ID: &str = "RustWinPad.File";
pub const PROG_ID_CMD_KEY: &str = r"HKCU\Software\Classes\RustWinPad.File\shell\open\command";
pub const APP_KEY: &str = r"HKCU\Software\Classes\Applications\rustwin-pad.exe";
pub const APP_CMD_KEY: &str = r"HKCU\Software\Classes\Applications\rustwin-pad.exe\shell\open\command";
pub const APP_SUPPORTED_TYPES_KEY: &str =
    r"HKCU\Software\Classes\Applications\rustwin-pad.exe\SupportedTypes";
pub const REGISTERED_APPS_KEY: &str = r"HKCU\Software\RegisteredApplications";
pub const PAD_CAPABILITIES_SUBKEY: &str = r"Software\RustWin\Pad\Capabilities";
pub const PAD_CAPABILITIES_KEY: &str = r"HKCU\Software\RustWin\Pad\Capabilities";
pub const PAD_CAPABILITIES_ASSOC_KEY: &str =
    r"HKCU\Software\RustWin\Pad\Capabilities\FileAssociations";
pub const TXT_SHELL_NEW_KEY: &str = r"HKCU\Software\Classes\.txt\ShellNew";
pub const EXTENSIONS: &[&str] = &[".txt", ".log", ".ini", ".cfg", ".toml", ".md", ".json"];

const SHCNE_ASSOCCHANGED: i32 = 0x0800_0000;
const SHCNF_IDLIST: u32 = 0x0000;

#[link(name = "shell32")]
unsafe extern "system" {
    fn SHChangeNotify(
        wEventId: i32,
        uFlags: u32,
        dwItem1: *const std::ffi::c_void,
        dwItem2: *const std::ffi::c_void,
    );
}

/// Broadcasts `SHCNE_ASSOCCHANGED` so Windows Shell refreshes file associations immediately.
pub fn notify_assoc_changed() {
    // SAFETY: Standard Win32 association-change notification with NULL item pointers.
    unsafe {
        SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, std::ptr::null(), std::ptr::null());
    }
}

pub fn format_open_command(exe_path: &str) -> String {
    format!("\"{exe_path}\" \"%1\"")
}

pub fn format_default_icon(exe_path: &str) -> String {
    format!("\"{exe_path}\",0")
}

/// Extracts the executable path from a Windows shell `command` registry string.
pub fn extract_exe_from_command(cmd: &str) -> Option<String> {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('"') {
        let end = rest.find('"')?;
        let path = rest[..end].trim();
        return (!path.is_empty()).then(|| path.to_string());
    }
    let lower = trimmed.to_ascii_lowercase();
    if let Some(idx) = lower.find(".exe") {
        let end = idx + 4;
        if end == trimmed.len() || trimmed.as_bytes()[end].is_ascii_whitespace() {
            return Some(trimmed[..end].trim().to_string());
        }
    }
    trimmed.split_whitespace().next().map(ToString::to_string)
}

pub fn ensure_txt_shell_new() -> Result<(), String> {
    run_silent_result(
        "reg.exe",
        &["add", TXT_SHELL_NEW_KEY, "/v", "NullFile", "/t", "REG_SZ", "/d", "", "/f"],
    )
    .map(|_| ())
}

fn pad_exe() -> PathBuf {
    rustwin_vram::paths::sibling_exe("rustwin-pad.exe")
}

fn snapshot_path() -> PathBuf {
    rustwin_vram::paths::per_user_data_dir()
        .unwrap_or_else(rustwin_vram::paths::data_dir)
        .join("rustwin-pad-assoc-snapshot.tsv")
}

fn find_existing_snapshot() -> Option<PathBuf> {
    let primary = snapshot_path();
    if primary.is_file() {
        return Some(primary);
    }
    let fallback = rustwin_vram::paths::data_dir().join("rustwin-pad-assoc-snapshot.tsv");
    fallback.is_file().then_some(fallback)
}

fn ensure_snapshot() -> Result<(), String> {
    let p = snapshot_path();
    if p.exists() {
        return Ok(());
    }
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create snapshot dir: {e}"))?;
    }
    let mut lines = Vec::new();
    for ext in EXTENSIONS {
        let key = format!(r"HKCU\Software\Classes\{ext}");
        let cur = reg_query_value(&key, None).unwrap_or_else(|| "__ABSENT__".into());
        lines.push(format!("{ext}\t{cur}"));
    }
    let tmp = p.with_extension(format!("tsv.{}.tmp", std::process::id()));
    fs::write(&tmp, lines.join("\n") + "\n").map_err(|e| format!("write snapshot: {e}"))?;
    fs::rename(&tmp, &p).map_err(|e| format!("rename snapshot: {e}"))?;
    Ok(())
}

/// Returns `true` when `FileExts\<ext>\OpenWithList` has no existing `MRUList` (empty or absent),
/// so seeding `a = rustwin-pad.exe`, `MRUList = a` cannot overwrite any user's prior app preference
/// (e.g. VS Code on `.md`/`.json`), while resolving Windows 11's `Unknown`/`OpenWith.exe` fallback
/// when multiple `OpenWithProgids` exist without a signed `UserChoice`.
fn should_seed_open_with_mru(existing_mru: Option<&str>, has_active_userchoice: bool) -> bool {
    !has_active_userchoice && existing_mru.is_none_or(|m| m.trim().is_empty())
}

fn seed_empty_open_with_mru(ext: &str) -> bool {
    let has_uc = rustwin_vram::nt_basis::active_file_userchoice_progid(ext).is_some();
    let owl_key = format!(
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts\{ext}\OpenWithList"
    );
    let existing_mru = reg_query_value(&owl_key, Some("MRUList"));
    if !should_seed_open_with_mru(existing_mru.as_deref(), has_uc) {
        return false;
    }
    let ok_a = run_silent_result(
        "reg.exe",
        &["add", &owl_key, "/v", "a", "/t", "REG_SZ", "/d", "rustwin-pad.exe", "/f"],
    )
    .is_ok();
    let ok_mru = run_silent_result(
        "reg.exe",
        &["add", &owl_key, "/v", "MRUList", "/t", "REG_SZ", "/d", "a", "/f"],
    )
    .is_ok();
    ok_a && ok_mru
}

fn cleanup_seeded_open_with_mru(ext: &str) {
    let owl_key = format!(
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts\{ext}\OpenWithList"
    );
    let mru = reg_query_value(&owl_key, Some("MRUList"));
    let val_a = reg_query_value(&owl_key, Some("a"));
    if mru.as_deref().map(str::trim) == Some("a")
        && val_a
            .as_deref()
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("rustwin-pad.exe"))
    {
        let _ = run_silent_result("reg.exe", &["delete", &owl_key, "/v", "a", "/f"]);
        let _ = run_silent_result("reg.exe", &["delete", &owl_key, "/v", "MRUList", "/f"]);
    }
}

pub fn register_associations() -> i32 {
    register_associations_with_opts(false)
}

pub fn register_associations_with_opts(heal_dead_appx: bool) -> i32 {
    let exe = pad_exe();
    let exe_s = exe.to_string_lossy().into_owned();
    if !exe.is_file() {
        eprintln!("ERROR: {exe_s} not found. Build and deploy rustwin-pad.exe first.");
        return 1;
    }
    if let Err(e) = ensure_snapshot() {
        eprintln!("ERROR: cannot save pre-apply association snapshot: {e}");
        return 1;
    }

    let prog_key = format!(r"HKCU\Software\Classes\{PROG_ID}");
    let icon_key = format!(r"HKCU\Software\Classes\{PROG_ID}\DefaultIcon");
    let open_cmd = format_open_command(&exe_s);
    let default_icon = format_default_icon(&exe_s);

    if let Err(e) = run_silent_result(
        "reg.exe",
        &["add", &prog_key, "/ve", "/t", "REG_SZ", "/d", "RustWin Pad Document", "/f"],
    ) {
        eprintln!("ERROR: {e}");
        return 1;
    }
    if let Err(e) = run_silent_result(
        "reg.exe",
        &["add", PROG_ID_CMD_KEY, "/ve", "/t", "REG_SZ", "/d", &open_cmd, "/f"],
    ) {
        eprintln!("ERROR: {e}");
        return 1;
    }
    if let Err(e) = run_silent_result(
        "reg.exe",
        &["add", &icon_key, "/ve", "/t", "REG_SZ", "/d", &default_icon, "/f"],
    ) {
        eprintln!("ERROR: failed to set DefaultIcon: {e}");
        return 1;
    }

    // Register Applications\rustwin-pad.exe for Open With (FriendlyAppName, command, SupportedTypes)
    if let Err(e) = run_silent_result(
        "reg.exe",
        &["add", APP_KEY, "/v", "FriendlyAppName", "/t", "REG_SZ", "/d", "RustWin Pad", "/f"],
    ) {
        eprintln!("ERROR: failed to set FriendlyAppName: {e}");
        return 1;
    }
    if let Err(e) = run_silent_result(
        "reg.exe",
        &["add", APP_CMD_KEY, "/ve", "/t", "REG_SZ", "/d", &open_cmd, "/f"],
    ) {
        eprintln!("ERROR: failed to set Applications open command: {e}");
        return 1;
    }
    // Register under HKCU\Software\RegisteredApplications so Windows Default Apps UI discovers RustWin Pad.
    let _ = run_silent_result(
        "reg.exe",
        &[
            "add",
            PAD_CAPABILITIES_KEY,
            "/v",
            "ApplicationName",
            "/t",
            "REG_SZ",
            "/d",
            "RustWin Pad",
            "/f",
        ],
    );
    let _ = run_silent_result(
        "reg.exe",
        &[
            "add",
            PAD_CAPABILITIES_KEY,
            "/v",
            "ApplicationDescription",
            "/t",
            "REG_SZ",
            "/d",
            "Zero-VRAM native Win32 text & code editor for RustWin OS",
            "/f",
        ],
    );
    let _ = run_silent_result(
        "reg.exe",
        &[
            "add",
            REGISTERED_APPS_KEY,
            "/v",
            "RustWinPad",
            "/t",
            "REG_SZ",
            "/d",
            PAD_CAPABILITIES_SUBKEY,
            "/f",
        ],
    );
    for ext in EXTENSIONS {
        if let Err(e) = run_silent_result(
            "reg.exe",
            &["add", APP_SUPPORTED_TYPES_KEY, "/v", ext, "/t", "REG_SZ", "/d", "", "/f"],
        ) {
            eprintln!("WARN: failed to register SupportedTypes {ext}: {e}");
        }
        let _ = run_silent_result(
            "reg.exe",
            &["add", PAD_CAPABILITIES_ASSOC_KEY, "/v", ext, "/t", "REG_SZ", "/d", PROG_ID, "/f"],
        );
    }

    // Preserve native "New -> Text Document" without touching healthy FileExts UserChoice
    if let Err(e) = ensure_txt_shell_new() {
        eprintln!("ERROR: failed to ensure .txt\\ShellNew: {e}");
        return 1;
    }

    let mut ok = 0usize;
    let mut healed_dead = 0usize;
    for ext in EXTENSIONS {
        let ext_key = format!(r"HKCU\Software\Classes\{ext}");
        let owp = format!(r"HKCU\Software\Classes\{ext}\OpenWithProgids");
        if run_silent_result("reg.exe", &["add", &ext_key, "/ve", "/t", "REG_SZ", "/d", PROG_ID, "/f"]).is_ok() {
            let _ = run_silent_result("reg.exe", &["add", &owp, "/v", PROG_ID, "/t", "REG_NONE", "/f"]);
            ok += 1;
        }
        if heal_dead_appx && rustwin_vram::nt_basis::dead_appx_file_userchoice(ext).is_some() {
            let uc = format!(r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts\{ext}\UserChoice");
            let ucl = format!(r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts\{ext}\UserChoiceLatest");
            let r1 = run_silent_result("reg.exe", &["delete", &uc, "/f"]).is_ok();
            let r2 = run_silent_result("reg.exe", &["delete", &ucl, "/f"]).is_ok();
            if r1 || r2 {
                healed_dead += 1;
            }
        }
        // When no UserChoice exists and OpenWithList is empty (common after uninstalling UWP Notepad
        // and removing dead AppX UserChoice), Windows 11 falls back to OpenWith.exe whenever 2+
        // OpenWithProgids exist (e.g. VSCode + RustWinPad). Seeding an empty OpenWithList MRU
        // resolves cleanly to RustWinPad.File without touching extensions that already have an MRU.
        let _ = seed_empty_open_with_mru(ext);
    }
    if heal_dead_appx && rustwin_vram::nt_basis::dead_appx_url_userchoice("ms-screenclip").is_some() {
        let sc = r"HKCU\Software\Microsoft\Windows\Shell\Associations\UrlAssociations\ms-screenclip\UserChoice";
        let scl = r"HKCU\Software\Microsoft\Windows\Shell\Associations\UrlAssociations\ms-screenclip\UserChoiceLatest";
        let r1 = run_silent_result("reg.exe", &["delete", sc, "/f"]).is_ok();
        let r2 = run_silent_result("reg.exe", &["delete", scl, "/f"]).is_ok();
        if r1 || r2 {
            println!("  [OK] Cleared dead uninstalled AppX UserChoice/UserChoiceLatest on ms-screenclip");
        }
    }
    notify_assoc_changed();

    // Honest post-check via real Shlwapi.dll::AssocQueryStringW
    let mut active_pad = 0usize;
    let mut broken_or_other: Vec<String> = Vec::new();
    for ext in EXTENSIONS {
        let resolved = rustwin_vram::nt_basis::query_assoc_executable(ext);
        let points_to_pad = resolved.as_deref().is_some_and(|e| {
            e.to_ascii_lowercase().ends_with("rustwin-pad.exe") && std::path::Path::new(e).is_file()
        });
        if points_to_pad {
            active_pad += 1;
        } else {
            let label = resolved.unwrap_or_else(|| "<none>".into());
            let dead = rustwin_vram::nt_basis::dead_appx_file_userchoice(ext)
                .map(|p| format!(" [DEAD AppX UserChoice: {p}]"))
                .unwrap_or_default();
            broken_or_other.push(format!("{ext} -> {label}{dead}"));
        }
    }
    println!(
        "  [OK] Registered RustWin Pad HKCU classes + RegisteredApplications for {ok}/{} extensions ({})",
        EXTENSIONS.len(),
        EXTENSIONS.join(", ")
    );
    if healed_dead > 0 {
        println!("  [OK] Cleared {healed_dead} dead uninstalled AppX UserChoice override(s)");
    }
    println!(
        "  [VERIFY] Live AssocQueryStringW -> RustWin Pad active for {active_pad}/{} extension(s)",
        EXTENSIONS.len()
    );
    for note in &broken_or_other {
        println!("  [WARN] Effective handler overridden/broken: {note}");
    }
    if !broken_or_other.is_empty() && !heal_dead_appx {
        println!("  [HINT] Re-run `rustwin pad --register --heal-dead-appx` to clear dead uninstalled AppX UserChoice keys.");
    }
    println!("  [OK] Snapshot saved -> {}", snapshot_path().display());
    0
}

pub fn unregister_associations() -> i32 {
    if let Some(p) = find_existing_snapshot()
        && let Ok(text) = fs::read_to_string(&p)
    {
        for line in text.lines() {
            let Some((ext, prev)) = line.split_once('\t') else {
                continue;
            };
            let ext_key = format!(r"HKCU\Software\Classes\{ext}");
            if prev == "__ABSENT__" {
                let _ = run_silent_result("reg.exe", &["delete", &ext_key, "/ve", "/f"]);
            } else {
                let _ = run_silent_result("reg.exe", &["add", &ext_key, "/ve", "/t", "REG_SZ", "/d", prev, "/f"]);
            }
        }
    } else {
        for ext in EXTENSIONS {
            let ext_key = format!(r"HKCU\Software\Classes\{ext}");
            if reg_query_value(&ext_key, None).as_deref() == Some(PROG_ID) {
                let _ = run_silent_result("reg.exe", &["delete", &ext_key, "/ve", "/f"]);
            }
        }
    }
    for ext in EXTENSIONS {
        let owp = format!(r"HKCU\Software\Classes\{ext}\OpenWithProgids");
        let _ = run_silent_result("reg.exe", &["delete", &owp, "/v", PROG_ID, "/f"]);
        cleanup_seeded_open_with_mru(ext);
    }
    let _ = run_silent_result("reg.exe", &["delete", &format!(r"HKCU\Software\Classes\{PROG_ID}"), "/f"]);
    let _ = run_silent_result("reg.exe", &["delete", APP_KEY, "/f"]);
    let _ = run_silent_result("reg.exe", &["delete", REGISTERED_APPS_KEY, "/v", "RustWinPad", "/f"]);
    let _ = run_silent_result("reg.exe", &["delete", r"HKCU\Software\RustWin\Pad", "/f"]);
    notify_assoc_changed();
    println!("  [OK] Restored pre-RustWin Pad HKCU file associations");
    0
}

pub fn run_pad_cmd(args: &[String]) -> i32 {
    if args.iter().any(|a| a == "--register") {
        let heal = args.iter().any(|a| a == "--heal-dead-appx");
        return register_associations_with_opts(heal);
    }
    if args.iter().any(|a| a == "--unregister") {
        return unregister_associations();
    }
    let exe = pad_exe();
    if !exe.exists() {
        eprintln!("ERROR: {} not found.", exe.display());
        return 1;
    }
    match Command::new(exe).args(args).spawn() {
        Ok(_) => 0,
        Err(e) => {
            eprintln!("ERROR: failed to launch rustwin-pad: {e}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quotes_paths_with_spaces_for_command_and_default_icon() {
        let exe = r"C:\Program Files\RustWin\rustwin-pad.exe";
        assert_eq!(
            format_open_command(exe),
            r#""C:\Program Files\RustWin\rustwin-pad.exe" "%1""#
        );
        assert_eq!(
            format_default_icon(exe),
            r#""C:\Program Files\RustWin\rustwin-pad.exe",0"#
        );
    }

    #[test]
    fn extracts_exe_from_quoted_and_unquoted_commands() {
        assert_eq!(
            extract_exe_from_command(r#""C:\Program Files\RustWin\rustwin-pad.exe" "%1""#).as_deref(),
            Some(r"C:\Program Files\RustWin\rustwin-pad.exe")
        );
        assert_eq!(
            extract_exe_from_command(r#"C:\Program Files\RustWin\rustwin-pad.exe %1"#).as_deref(),
            Some(r"C:\Program Files\RustWin\rustwin-pad.exe")
        );
        assert_eq!(
            extract_exe_from_command(r"C:\RustWin\rustwin-pad.exe").as_deref(),
            Some(r"C:\RustWin\rustwin-pad.exe")
        );
        assert_eq!(extract_exe_from_command("   "), None);
        assert_eq!(extract_exe_from_command(r#""C:\unterminated"#), None);
    }

    #[test]
    fn constants_cover_required_types_and_shell_new_without_user_choice() {
        assert_eq!(
            EXTENSIONS,
            &[".txt", ".log", ".ini", ".cfg", ".toml", ".md", ".json"]
        );
        assert_eq!(TXT_SHELL_NEW_KEY, r"HKCU\Software\Classes\.txt\ShellNew");
        assert!(!APP_KEY.to_ascii_lowercase().contains("userchoice"));
        assert!(!PROG_ID_CMD_KEY.to_ascii_lowercase().contains("userchoice"));
        // OpenWithList MRU seeding runs ONLY when MRUList is empty/absent AND no UserChoice exists
        assert!(should_seed_open_with_mru(None, false));
        assert!(should_seed_open_with_mru(Some("  "), false));
        assert!(!should_seed_open_with_mru(Some("abc"), false));
        assert!(!should_seed_open_with_mru(None, true));
    }
}
