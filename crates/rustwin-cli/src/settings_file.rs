//! `rustwin settings export|import`: the portable settings as one file, with an optional
//! file dialog for the Hub buttons.

use std::path::PathBuf;

use rustwin_vram::file_dialog::{FileDialogSpec, FileFilter, pick_open_file, pick_save_file};
use rustwin_vram::{paths, settings_bundle};

#[link(name = "user32")]
unsafe extern "system" {
    fn MessageBoxW(hwnd: isize, text: *const u16, caption: *const u16, utype: u32) -> i32;
}

const MB_ICONERROR: u32 = 0x10;
const MB_ICONINFORMATION: u32 = 0x40;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

fn pick_file(save: bool) -> Option<PathBuf> {
    let filters = [
        FileFilter {
            name: "RustWin settings (*.txt)",
            spec: "*.txt",
        },
        FileFilter {
            name: "All files (*.*)",
            spec: "*.*",
        },
    ];
    let spec = FileDialogSpec {
        owner_hwnd: 0,
        title: if save {
            "Export RustWin Settings"
        } else {
            "Import RustWin Settings"
        },
        filters: &filters,
        default_ext: Some("txt"),
        initial_file_name: save.then_some("rustwin-settings.txt"),
        initial_dir: None,
    };
    if save {
        pick_save_file(&spec)
    } else {
        pick_open_file(&spec)
    }
}

fn message(text: &str, icon: u32) {
    let text = wide(text);
    let title = wide("RustWin");
    // SAFETY: both strings are NUL-terminated and outlive the modal call.
    unsafe {
        let _ = MessageBoxW(0, text.as_ptr(), title.as_ptr(), icon);
    }
}

fn export_dirs() -> Vec<PathBuf> {
    let mut dirs = vec![paths::data_dir()];
    dirs.extend(paths::per_user_data_dir());
    dirs.push(paths::install_dir().join("data"));
    dirs
}

/// Re-applies the imported look so the desktop matches the settings right away.
fn apply_imported_look() {
    let Ok(raw) = std::fs::read_to_string(paths::data_dir().join("rustwin-os.toml")) else {
        return;
    };
    let look = raw.lines().find_map(|l| {
        let (k, v) = l.split_once('=')?;
        (k.trim() == "look_mode").then(|| v.trim().trim_matches('"').to_string())
    });
    let args: &[&str] = match look.as_deref() {
        Some("classic") => &["look", "classic", "--no-theme"],
        Some("hybrid") => &["look", "hybrid", "--no-theme"],
        Some("full") => &["look", "full"],
        _ => return,
    };
    if let Ok(exe) = std::env::current_exe() {
        let _ = std::process::Command::new(exe)
            .args(args)
            .stdout(std::process::Stdio::null())
            .status();
    }
}

/// `args` is what follows `settings export` / `settings import`: a path, or `--dialog`.
pub fn run(export: bool, args: &[String]) -> i32 {
    let dialog = args.first().is_some_and(|a| a == "--dialog");
    let file = if dialog {
        match pick_file(export) {
            Some(f) => f,
            None => return 0,
        }
    } else {
        let Some(f) = args.first() else {
            eprintln!("Usage: rustwin settings export|import <file> | --dialog");
            return 2;
        };
        PathBuf::from(f)
    };
    let result = if export {
        settings_bundle::export_from(&export_dirs(), &file)
    } else if rustwin_vram::nt_basis::is_confirmed_unprivileged() {
        settings_bundle::import_into(&paths::data_dir(), &file)
    } else {
        Err("run the import without Administrator rights".into())
    };
    match result {
        Ok(n) => {
            if !export {
                apply_imported_look();
                // `look` resets the UI theme, so write the imported choices once more.
                if let Err(e) = settings_bundle::import_into(&paths::data_dir(), &file) {
                    eprintln!("ERROR: {e}");
                    if dialog {
                        message(&e, MB_ICONERROR);
                    }
                    return 1;
                }
            }
            let text = if export {
                format!("Настройки сохранены ({n}) / Settings exported:\n{}", file.display())
            } else {
                format!(
                    "Настройки загружены ({n}). Перезапустите RustWin Hub. / Settings imported, restart RustWin Hub."
                )
            };
            println!("{text}");
            if dialog {
                message(&text, MB_ICONINFORMATION);
            }
            0
        }
        Err(e) => {
            eprintln!("ERROR: {e}");
            if dialog {
                message(&e, MB_ICONERROR);
            }
            1
        }
    }
}
