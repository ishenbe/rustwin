//! Native Zero-VRAM Screen OCR CLI & API wrapper (`rustwin ocr`).
//!
//! Uses `rustwin_vram::winrt_ocr` (pure WinRT `Windows.Media.Ocr`, ~40-70 ms, 0 extra weights,
//! 0 MiB VRAM) and launches `rustwin-palette.exe --ocr` for interactive crosshair region snipping.

use std::process::{Command, Stdio};

use rustwin_vram::json_escape;
use rustwin_vram::winrt_ocr::{
    OcrOutput, copy_text_to_clipboard, ocr_foreground_window, ocr_full_screen, ocr_screen_region,
    probe_ocr_engine,
};

use crate::hardware;

pub fn ocr_status_json() -> String {
    match probe_ocr_engine(None) {
        Ok((lang, max_dim)) => format!(
            "{{\"available\":true,\"default_lang\":\"{}\",\"max_dimension\":{},\"vram_mib\":0.0}}",
            json_escape(&lang),
            max_dim
        ),
        Err(e) => format!(
            "{{\"available\":false,\"error\":\"{}\",\"vram_mib\":0.0}}",
            json_escape(&e)
        ),
    }
}

pub fn ocr_output_to_json(out: &OcrOutput, copied: bool) -> String {
    format!(
        "{{\"ok\":true,\"lang\":\"{}\",\"width\":{},\"height\":{},\"elapsed_ms\":{},\"lines\":{},\"chars\":{},\"copied\":{},\"text\":\"{}\"}}",
        json_escape(&out.lang),
        out.width,
        out.height,
        out.elapsed_ms,
        out.lines.len(),
        out.text.chars().count(),
        copied,
        json_escape(&out.text)
    )
}

pub fn launch_interactive_snip(lang: Option<&str>) -> Result<(), String> {
    let pal = rustwin_vram::paths::sibling_exe("rustwin-palette.exe");
    if !pal.is_file() {
        return Err(format!("rustwin-palette.exe missing at {}", pal.display()));
    }
    let mut cmd = Command::new(&pal);
    cmd.arg("--ocr");
    if let Some(l) = lang {
        cmd.args(["--lang", l]);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("spawn OCR snip: {e}"))?;
    Ok(())
}

fn parse_rect(spec: &str) -> Option<(i32, i32, u32, u32)> {
    let parts: Vec<&str> = spec.split(',').collect();
    if parts.len() != 4 {
        return None;
    }
    let x = parts[0].trim().parse::<i32>().ok()?;
    let y = parts[1].trim().parse::<i32>().ok()?;
    let w = parts[2].trim().parse::<u32>().ok()?;
    let h = parts[3].trim().parse::<u32>().ok()?;
    Some((x, y, w, h))
}

pub fn run_ocr_cmd(rest: &[String]) -> i32 {
    let lang = rest
        .iter()
        .position(|a| a == "--lang")
        .and_then(|i| rest.get(i + 1))
        .map(String::as_str);
    let no_copy = rest.iter().any(|a| a == "--no-copy");
    let as_json = rest.iter().any(|a| a == "--json");

    let sub = rest
        .first()
        .map(String::as_str)
        .filter(|s| !s.starts_with('-'))
        .unwrap_or("snip");

    match sub {
        "status" => {
            if as_json {
                println!("{}", ocr_status_json());
            } else {
                match probe_ocr_engine(lang) {
                    Ok((l, max_dim)) => {
                        println!("=== RustWin Native WinRT OCR ===\n  Engine:  Windows.Media.Ocr ({l}, 0 MiB VRAM)\n  MaxDim:  {max_dim} px (auto-scales 4K)");
                    }
                    Err(e) => {
                        eprintln!("ERROR: {e}");
                        return 1;
                    }
                }
            }
            0
        }
        "snip" => match launch_interactive_snip(lang) {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("ERROR: {e}");
                1
            }
        },
        "window" | "screen" | "region" => {
            let res = match sub {
                "window" => ocr_foreground_window(lang),
                "screen" => ocr_full_screen(lang),
                _ => {
                    let Some(spec) = rest.get(1) else {
                        eprintln!("Usage: rustwin ocr region x,y,w,h [--lang ru|en-US] [--json]");
                        return 2;
                    };
                    let Some((x, y, w, h)) = parse_rect(spec) else {
                        eprintln!("Invalid rect '{spec}' (expected x,y,w,h)");
                        return 2;
                    };
                    ocr_screen_region(x, y, w, h, lang)
                }
            };
            match res {
                Ok(out) => {
                    let trimmed = out.text.trim();
                    let copied = !no_copy && !trimmed.is_empty() && copy_text_to_clipboard(trimmed).is_ok();
                    if copied {
                        let chars = trimmed.chars().count();
                        let preview: String = trimmed.chars().take(34).collect::<String>().replace('\n', " ");
                        hardware::write_osd_trigger(
                            &format!("OCR · {chars} СИМВ. ({} МС)", out.elapsed_ms),
                            &preview,
                            100,
                            "green",
                        );
                    }
                    if as_json {
                        println!("{}", ocr_output_to_json(&out, copied));
                    } else {
                        println!(
                            "=== RustWin OCR ({}, {}x{}, {} ms, {} lines{}) ===\n{}",
                            out.lang,
                            out.width,
                            out.height,
                            out.elapsed_ms,
                            out.lines.len(),
                            if copied { ", copied" } else { "" },
                            out.text
                        );
                    }
                    0
                }
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    1
                }
            }
        }
        other => {
            eprintln!("Unknown ocr subcommand '{other}' (expected: snip, window, screen, region, status)");
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ocr_region_rect() {
        assert_eq!(parse_rect("10,20,300,150"), Some((10, 20, 300, 150)));
        assert_eq!(parse_rect("bad"), None);
    }
}
