//! `rustwin fonts` — CLI wrapper around `rustwin_vram::fonts_core` (0 external crates).

use std::path::Path;

use crate::sys::json_escape;
use rustwin_vram::fonts_core::{
    install_user_font, list_fonts, open_fonts_folder, system_fonts_dir, uninstall_user_font,
    user_fonts_dir,
};

pub fn run_fonts_cmd(args: &[String]) -> i32 {
    let json = args.iter().any(|a| a == "--json");
    let user_flag = args.iter().any(|a| a == "--user");
    let pos: Vec<&str> = args
        .iter()
        .map(String::as_str)
        .filter(|a| !a.starts_with("--"))
        .collect();
    match pos.first().copied() {
        None | Some("list") => {
            let entries = list_fonts(user_flag);
            let sys_dir = system_fonts_dir();
            let usr_dir = user_fonts_dir();
            if json {
                let items: Vec<String> = entries
                    .iter()
                    .map(|e| {
                        format!(
                            "{{\"name\":\"{}\",\"scope\":\"{}\",\"bytes\":{},\"path\":\"{}\"}}",
                            json_escape(&e.name),
                            e.scope,
                            e.bytes,
                            json_escape(&e.path.display().to_string())
                        )
                    })
                    .collect();
                println!(
                    "{{\"system_dir\":\"{}\",\"user_dir\":\"{}\",\"count\":{},\"fonts\":[{}]}}",
                    json_escape(&sys_dir.display().to_string()),
                    json_escape(
                        &usr_dir
                            .as_ref()
                            .map(|p| p.display().to_string())
                            .unwrap_or_default()
                    ),
                    entries.len(),
                    items.join(",")
                );
            } else {
                let sys_n = entries.iter().filter(|e| e.scope == "system").count();
                let usr_n = entries.iter().filter(|e| e.scope == "user").count();
                println!(
                    "=== RustWin Fonts ({} total: {} system, {} user) ===",
                    entries.len(),
                    sys_n,
                    usr_n
                );
                println!("  System folder: {}", sys_dir.display());
                if let Some(u) = usr_dir {
                    println!("  User folder:   {}", u.display());
                }
                for e in entries.iter().take(40) {
                    println!("  [{:<6}] {:<40} {:>9} B", e.scope, e.name, e.bytes);
                }
                if entries.len() > 40 {
                    println!(
                        "  ... and {} more (use `--json` for full list)",
                        entries.len() - 40
                    );
                }
            }
            0
        }
        Some("open") => match open_fonts_folder(user_flag) {
            Ok(dir) => {
                if json {
                    println!(
                        "{{\"ok\":true,\"opened\":\"{}\"}}",
                        json_escape(&dir.display().to_string())
                    );
                } else {
                    println!("OK: Opened Fonts folder -> {}", dir.display());
                }
                0
            }
            Err(e) => {
                eprintln!("ERROR: {e}");
                1
            }
        },
        Some("install") => match pos.get(1) {
            Some(p) => match install_user_font(Path::new(p)) {
                Ok(dest) => {
                    if json {
                        println!(
                            "{{\"ok\":true,\"installed\":\"{}\"}}",
                            json_escape(&dest.display().to_string())
                        );
                    } else {
                        println!("OK: Installed user font -> {}", dest.display());
                    }
                    0
                }
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    1
                }
            },
            None => {
                eprintln!("Usage: rustwin fonts install <file.ttf|.otf|.ttc|.otc|.fon> [--json]");
                2
            }
        },
        Some("uninstall") => match pos.get(1) {
            Some(name) => match uninstall_user_font(name) {
                Ok(removed) => {
                    if json {
                        println!(
                            "{{\"ok\":true,\"removed\":\"{}\"}}",
                            json_escape(&removed.display().to_string())
                        );
                    } else {
                        println!("OK: Removed user font -> {}", removed.display());
                    }
                    0
                }
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    1
                }
            },
            None => {
                eprintln!("Usage: rustwin fonts uninstall <filename.ttf> [--json]");
                2
            }
        },
        Some(other) => {
            eprintln!(
                "Usage: rustwin fonts [list [--user] [--json] | open [--user] | install <file> | uninstall <filename>] (got '{other}')"
            );
            2
        }
    }
}
