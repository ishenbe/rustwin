//! Help, Active Hotkeys (<kbd> 2-Column Reference) & About View for `rustwin-hub` (F1 / Ctrl+8).

use crate::data::{SettingsState, read_hotkey_bindings};
use crate::gdi::{Rect, draw_round_box, draw_scrollbar, draw_text, draw_top_specular};
use crate::i18n::{Lang, tr};
use crate::theme::Palette;
use crate::{DT_CENTER, DT_END_ELLIPSIS, DT_LEFT, DT_SINGLELINE, DT_VCENTER, HitAction, HitZone};

pub(crate) struct AboutCtx<'a> {
    pub hdc: isize,
    pub area: Rect,
    pub p: &'a Palette,
    pub dpi: u32,
    pub lang: Lang,
    pub ipc_online: bool,
    pub settings: &'a SettingsState,
    pub scroll: &'a mut usize,
    pub hover_pt: (i32, i32),
    pub f_title: isize,
    pub f_body: isize,
    pub f_small: isize,
    pub f_mono_s: isize,
    pub hits: &'a mut Vec<HitZone>,
}

fn dip(dpi: u32, v: i32) -> i32 {
    (v as i64 * dpi as i64 / 96) as i32
}

fn split_chord_and_desc(id: &str, raw_chord: &str, lang: Lang) -> (String, String) {
    let (key_part, tag_part) = if let Some((k, rest)) = raw_chord.split_once(" (") {
        (k.trim(), rest.trim_end_matches(')').trim())
    } else {
        (raw_chord.trim(), "")
    };
    let tag_low = tag_part.to_ascii_lowercase();
    let id_low = id.to_ascii_lowercase();
    let desc: &str = match tag_low.as_str() {
        "taskmgr" => tr(lang, "Диспетчер задач RustWin Hub", "RustWin Hub Task Manager"),
        "palette" => tr(lang, "Командная палитра (приложения, калькулятор)", "Command Palette (apps, math, actions)"),
        "windows" => tr(lang, "Переключатель окон (живое DWM превью)", "Window Switcher (live DWM preview)"),
        "clipboard" => tr(lang, "История буфера обмена (вставка и пины)", "Clipboard History (paste & pins)"),
        "ai hub" => tr(lang, "Центр управления ИИ (AI Hub)", "AI Hub & Local Inference Control"),
        "ai palette" => tr(lang, "ИИ-палитра и команды ассистента", "AI Actions & Assistant Palette"),
        "quick settings" => tr(lang, "Быстрый пульт (звук, яркость, ночь, мик)", "Quick Settings (audio, night, mic)"),
        "tile l" => tr(lang, "Тайлинг: левая половина экрана", "Tile active window — Left Half"),
        "tile r" => tr(lang, "Тайлинг: правая половина экрана", "Tile active window — Right Half"),
        "tile max" => tr(lang, "Развернуть / тайлинг вверх", "Maximize / Tile Window Up"),
        "tile ctr" => tr(lang, "Центрировать окно (78% × 84%)", "Center active window (78% × 84%)"),
        "tile tl" => tr(lang, "Тайлинг: верхний левый угол", "Tile active window — Top-Left"),
        "tile tr" => tr(lang, "Тайлинг: верхний правый угол", "Tile active window — Top-Right"),
        "tile bl" => tr(lang, "Тайлинг: нижний левый угол", "Tile active window — Bottom-Left"),
        "tile br" => tr(lang, "Тайлинг: нижний правый угол", "Tile active window — Bottom-Right"),
        "mic mute" => tr(lang, "Выключить / включить микрофон", "Toggle Microphone Mute"),
        "dnd" => tr(lang, "Режим «Не беспокоить» (DND)", "Toggle Do Not Disturb (DND)"),
        "desk 1" => tr(lang, "Виртуальный рабочий стол 1", "Virtual Desktop 1"),
        "desk 2" => tr(lang, "Виртуальный рабочий стол 2", "Virtual Desktop 2"),
        "desk 3" => tr(lang, "Виртуальный рабочий стол 3", "Virtual Desktop 3"),
        "desk 4" => tr(lang, "Виртуальный рабочий стол 4", "Virtual Desktop 4"),
        "desk 5" => tr(lang, "Виртуальный рабочий стол 5", "Virtual Desktop 5"),
        "desk 6" => tr(lang, "Виртуальный рабочий стол 6", "Virtual Desktop 6"),
        "move d1" => tr(lang, "Перенести окно на стол 1", "Move window to Desktop 1"),
        "move d2" => tr(lang, "Перенести окно на стол 2", "Move window to Desktop 2"),
        "move d3" => tr(lang, "Перенести окно на стол 3", "Move window to Desktop 3"),
        "move d4" => tr(lang, "Перенести окно на стол 4", "Move window to Desktop 4"),
        "move d5" => tr(lang, "Перенести окно на стол 5", "Move window to Desktop 5"),
        "move d6" => tr(lang, "Перенести окно на стол 6", "Move window to Desktop 6"),
        "pin window" => tr(lang, "Закрепить окно на всех столах", "Pin window across all desktops"),
        "pin topmost" => tr(
            lang,
            "Закрепить окно поверх всех (Win+Ctrl+T / Win+Alt+T)",
            "Pin / Unpin Window Always on Top",
        ),
        "same-app cycle" => tr(
            lang,
            "Переключение окон текущего приложения",
            "Cycle windows of the same app",
        ),
        "plain paste" => tr(
            lang,
            "Вставка без форматирования (Plain Text)",
            "Paste as Plain Text (strip formatting)",
        ),
        "scratchpad" => tr(lang, "Быстрые заметки (Scratchpad)", "Quick Scratchpad Notes"),
        "snip & annotate" | "snip editor" | "snip" => tr(
            lang,
            "Снимок области и редактор аннотаций",
            "Snip & Annotate Editor",
        ),
        "screen ocr" => tr(lang, "Скриншот области с OCR текста", "Screen Region OCR Capture"),
        "voice ptt" => tr(lang, "Голосовой ввод (Push-to-Talk)", "Voice Command (Push-to-Talk)"),
        "ask mei" => tr(lang, "Спросить локального AI-ассистента", "Ask Local AI Assistant"),
        _ => match id_low.as_str() {
            "taskmgr" | "hub" => tr(lang, "Диспетчер задач RustWin Hub", "RustWin Hub Task Manager"),
            "palette" | "launcher" => tr(lang, "Командная палитра RustWin", "Command Palette (apps, math, actions)"),
            "windows" | "switcher" => tr(lang, "Переключатель окон (DWM превью)", "Window Switcher (live DWM preview)"),
            "clip" | "clipboard" => tr(lang, "История буфера обмена", "Clipboard History (paste & pins)"),
            "qs" | "quick_settings" => tr(lang, "Быстрый пульт (звук, яркость, ночь)", "Quick Settings (audio, night, mic)"),
            "snip_editor" | "snip_annotate" => tr(
                lang,
                "Снимок области и редактор аннотаций",
                "Snip & Annotate Editor",
            ),
            "ocr" | "snip" => tr(lang, "Скриншот области с OCR", "Screen Region OCR Capture"),
            "pin_topmost" => tr(
                lang,
                "Закрепить окно поверх всех (Always on Top)",
                "Pin / Unpin Window Always on Top",
            ),
            "scratchpad" => tr(lang, "Быстрые заметки (Scratchpad)", "Quick Scratchpad Notes"),
            "plain_paste" => tr(
                lang,
                "Вставка без форматирования (Plain Text)",
                "Paste as Plain Text (strip formatting)",
            ),
            "same_app" => tr(
                lang,
                "Переключение окон текущего приложения",
                "Cycle windows of the same app",
            ),
            "mic" | "mic_mute" => tr(lang, "Выключить / включить микрофон", "Toggle Microphone Mute"),
            "dnd" => tr(lang, "Режим «Не беспокоить» (DND)", "Toggle Do Not Disturb (DND)"),
            "tile_left" => tr(lang, "Тайлинг: левая / правая половина", "Tile active window Left / Right"),
            "tile_down" => tr(lang, "Тайлинг: развернуть / центр", "Maximize / Center active window"),
            "desk_1" => tr(lang, "Виртуальные рабочие столы 1..6", "Switch Virtual Desktops 1..6"),
            "hub_tabs" => tr(
                lang,
                "Вкладки Hub (Ctrl+1..8), Tab, F5",
                "Hub tabs (Ctrl+1..8), Tab & Refresh",
            ),
            "hub_nav" => tr(lang, "Навигация вкладок, поиск, справка Hub", "Hub tabs, refresh, copy & help"),
            _ if !tag_part.is_empty() => tag_part,
            _ => id,
        },
    };
    (key_part.to_string(), desc.to_string())
}

fn augment_shortcut_docs(bindings: &mut Vec<(String, String, bool)>, profile_off: bool) {
    if bindings.is_empty() && !profile_off {
        *bindings = vec![
            ("taskmgr".into(), "Ctrl+Alt+End (TaskMgr)".into(), true),
            ("taskmgr".into(), "Win+Alt+X (TaskMgr)".into(), true),
            ("palette".into(), "Win+Alt+Space (Palette)".into(), true),
            ("windows".into(), "Win+Alt+S (Windows)".into(), true),
            ("clip".into(), "Win+Alt+V (Clipboard)".into(), true),
            ("qs".into(), "Win+Alt+Q (Quick Settings)".into(), true),
            ("snip_editor".into(), "Ctrl+Shift+S (Snip & Annotate)".into(), true),
            ("ocr".into(), "Win+Alt+O (Screen OCR)".into(), true),
            ("pin_topmost".into(), "Win+Ctrl+T / Win+Alt+T (Pin Topmost)".into(), true),
            ("scratchpad".into(), "Win+Alt+J (Scratchpad)".into(), true),
            ("plain_paste".into(), "Win+Ctrl+Alt+V (Plain Paste)".into(), true),
            ("same_app".into(), "Win+Alt+` (Same-App Cycle)".into(), true),
            ("mic".into(), "Win+Alt+U (Mic Mute)".into(), true),
            ("dnd".into(), "Win+Alt+N (DND)".into(), true),
            ("hub_tabs".into(), "Ctrl+1..8 / Tab / F5".into(), true),
            ("hub_nav".into(), "F1 / Ctrl+C / Del".into(), true),
        ];
        return;
    }

    let has_needle = |list: &[(String, String, bool)], needle: &str| {
        list.iter().any(|(id, ch, _)| {
            id.to_ascii_lowercase().contains(needle) || ch.to_ascii_lowercase().contains(needle)
        })
    };

    if !profile_off {
        if !has_needle(bindings, "snip") && !has_needle(bindings, "ctrl+shift+s") {
            bindings.push(("snip_editor".into(), "Ctrl+Shift+S (Snip & Annotate)".into(), true));
        }
        if !has_needle(bindings, "pin topmost") {
            bindings.push((
                "pin_topmost".into(),
                "Win+Ctrl+T / Win+Alt+T (Pin Topmost)".into(),
                true,
            ));
        }
        if !has_needle(bindings, "scratchpad") {
            bindings.push(("scratchpad".into(), "Win+Alt+J (Scratchpad)".into(), true));
        }
        if !has_needle(bindings, "plain paste") {
            bindings.push(("plain_paste".into(), "Win+Ctrl+Alt+V (Plain Paste)".into(), true));
        }
    }
    if !has_needle(bindings, "ctrl+1..8") {
        bindings.push(("hub_tabs".into(), "Ctrl+1..8 / Tab / F5".into(), true));
    }
    if !has_needle(bindings, "f1 / ctrl+c") {
        bindings.push(("hub_nav".into(), "F1 / Ctrl+C / Del".into(), true));
    }
}

pub(crate) fn paint_about(ctx: &mut AboutCtx<'_>) {
    let hdc = ctx.hdc;
    let p = ctx.p;
    let dpi = ctx.dpi;
    let lang = ctx.lang;
    let area = ctx.area;
    let gap = dip(dpi, 12);
    let ip = dip(dpi, 18);

    // 1. Top Card: Version, License, Safety Guarantees & Diagnostics Paths
    let top_h = dip(dpi, 198);
    let top_rc = Rect::new(area.left, area.top, area.width(), top_h);
    draw_round_box(hdc, top_rc, p.surface, p.border, dip(dpi, 12));
    draw_top_specular(hdc, top_rc, p.specular, dip(dpi, 12));

    let elevated = rustwin_vram::nt_basis::is_process_elevated();
    let ipc_ok = ctx.ipc_online;
    let version = env!("CARGO_PKG_VERSION");

    let mut y = top_rc.top + dip(dpi, 14);
    draw_text(
        hdc,
        ctx.f_title,
        p.text,
        &format!(
            "RustWin OS v{version} · {}",
            tr(lang, "Справка, хоткеи и лицензия", "About, Hotkeys & License")
        ),
        Rect::new(top_rc.left + ip, y, top_rc.width() - ip * 2 - dip(dpi, 200), dip(dpi, 24)),
        DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
    );

    // Crash logs folder button
    let btn_rc = Rect::new(
        top_rc.right - ip - dip(dpi, 188),
        y - dip(dpi, 2),
        dip(dpi, 188),
        dip(dpi, 28),
    );
    let hov = btn_rc.contains(ctx.hover_pt.0, ctx.hover_pt.1);
    draw_round_box(
        hdc,
        btn_rc,
        if hov { p.hover } else { p.pill_bg },
        if hov { p.accent } else { p.border },
        dip(dpi, 8),
    );
    draw_text(
        hdc,
        ctx.f_small,
        p.cyan,
        tr(lang, "Папка логов / крашей", "Open Crash / Data Dir"),
        btn_rc,
        DT_CENTER | DT_VCENTER | DT_SINGLELINE,
    );
    ctx.hits.push(HitZone {
        rect: btn_rc,
        action: HitAction::OpenDataDir,
    });
    y += dip(dpi, 32);

    let info_rows = [
        (
            tr(lang, "Лицензия и стек:", "License & Stack:"),
            "Apache-2.0 + SIL OFL 1.1 · Pure Rust + Win32 (0 external crates, 0 telemetry, 0.0 MiB VRAM)".to_string(),
        ),
        (
            tr(lang, "Статус демона и прав:", "Daemon & Privilege:"),
            format!(
                "rustwind IPC: {} · {} · {}: {}",
                if ipc_ok { "ONLINE" } else { "OFFLINE" },
                if elevated { "Administrator (High-IL)" } else { "User (Medium-IL, Safe)" },
                tr(lang, "Режим", "Mode"),
                ctx.settings.os_mode.to_uppercase()
            ),
        ),
        (
            tr(lang, "Папка установки:", "Install Directory:"),
            rustwin_vram::paths::install_dir().display().to_string(),
        ),
        (
            tr(lang, "Локальные логи / дамп:", "Crash & Journal Dir:"),
            rustwin_vram::crash_guard::crash_dir().display().to_string(),
        ),
        (
            tr(lang, "Нативные модули ОС:", "Native OS Modules:"),
            tr(
                lang,
                "Службы · Задачи · Сеть/Брандмауэр · DriverStore · Контроль дрейфа · Профили + Автопилот VRAM",
                "Services · Tasks · Net/Firewall · DriverStore · Drift Guard · Workspace Profiles + VRAM Autopilot",
            )
            .to_string(),
        ),
        (
            tr(lang, "Обновления (0 телеметрии):", "Updates (0 Telemetry):"),
            "CLI: rustwin update --check · rustwin update --verify <zip> <sha256> · winget upgrade Ishenbe.RustWin".to_string(),
        ),
    ];

    for (k, v) in info_rows {
        draw_text(
            hdc,
            ctx.f_small,
            p.muted,
            k,
            Rect::new(top_rc.left + ip, y, dip(dpi, 185), dip(dpi, 22)),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );
        draw_text(
            hdc,
            ctx.f_mono_s,
            p.text,
            &v,
            Rect::new(
                top_rc.left + ip + dip(dpi, 190),
                y,
                top_rc.width() - ip * 2 - dip(dpi, 194),
                dip(dpi, 22),
            ),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        y += dip(dpi, 24);
    }

    // 2. Bottom Card: 2-Column <kbd> Hotkeys Reference with Human Descriptions
    let hk_top = top_rc.bottom + gap;
    let hk_h = (area.bottom - hk_top).max(140);
    let hk_rc = Rect::new(area.left, hk_top, area.width(), hk_h);
    draw_round_box(hdc, hk_rc, p.surface, p.border, dip(dpi, 12));
    draw_top_specular(hdc, hk_rc, p.specular, dip(dpi, 12));

    let mut bindings = read_hotkey_bindings();
    let profile_off = std::fs::read_to_string(rustwin_vram::data_dir().join("hotkey-status.tsv"))
        .ok()
        .is_some_and(|raw| raw.lines().any(|l| l.contains("profile=off")));
    augment_shortcut_docs(&mut bindings, profile_off);

    let list_top = hk_rc.top + dip(dpi, 44);
    let list_h = (hk_rc.bottom - list_top - dip(dpi, 12)).max(60);
    let row_h = dip(dpi, 34);
    let vis_rows = (list_h / row_h).max(1) as usize;
    let total_pairs = bindings.len().div_ceil(2);
    let max_sc = total_pairs.saturating_sub(vis_rows);
    if *ctx.scroll > max_sc {
        *ctx.scroll = max_sc;
    }

    let scroll_hint = if total_pairs > vis_rows {
        format!(
            " · {}",
            tr(lang, "прокрутка колёсиком ↓", "scroll for more ↓")
        )
    } else {
        String::new()
    };
    draw_text(
        hdc,
        ctx.f_title,
        p.text,
        &format!(
            "{} ({} · {}: {}{})",
            tr(lang, "Активные горячие клавиши", "Active Global Hotkeys"),
            bindings.len(),
            tr(lang, "профиль", "profile"),
            ctx.settings.hotkeys_profile.to_uppercase(),
            scroll_hint
        ),
        Rect::new(hk_rc.left + ip, hk_rc.top + dip(dpi, 12), hk_rc.width() - ip * 2, dip(dpi, 24)),
        DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
    );
    let inner_w = hk_rc.width() - ip * 2 - dip(dpi, 14);
    let col_gap = dip(dpi, 14);
    let col_w = (inner_w - col_gap) / 2;

    for vr in 0..vis_rows {
        let pair_idx = *ctx.scroll + vr;
        if pair_idx >= total_pairs {
            break;
        }
        let ry = list_top + vr as i32 * row_h;
        for col in 0..2usize {
            let idx = pair_idx * 2 + col;
            let Some((id, chord, ok)) = bindings.get(idx) else {
                continue;
            };
            let cx = hk_rc.left + ip + (col as i32) * (col_w + col_gap);
            let rrc = Rect::new(cx, ry, col_w, row_h - dip(dpi, 4));
            if vr % 2 == 1 {
                draw_round_box(hdc, rrc, p.surface_alt, p.surface_alt, dip(dpi, 6));
            }
            let (key_chord, desc) = split_chord_and_desc(id, chord, lang);
            // <kbd> keycap chip (sized to fit Win+Ctrl+T / Win+Alt+T and Ctrl+1..8 / Tab / F5 cleanly)
            let kbd_w = dip(dpi, 162).min((col_w * 48) / 100);
            let kbd_h = dip(dpi, 22);
            let kbd_rc = Rect::new(
                rrc.left + dip(dpi, 6),
                rrc.top + (rrc.height() - kbd_h) / 2,
                kbd_w,
                kbd_h,
            );
            draw_round_box(hdc, kbd_rc, p.track, if *ok { p.border } else { p.coral }, dip(dpi, 5));
            draw_text(
                hdc,
                ctx.f_mono_s,
                if *ok { p.accent } else { p.coral },
                &key_chord,
                kbd_rc,
                DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );

            // Status dot on right
            let dot_sz = dip(dpi, 7).max(5);
            let dot_rc = Rect::new(
                rrc.right - dip(dpi, 12) - dot_sz,
                rrc.top + (rrc.height() - dot_sz) / 2,
                dot_sz,
                dot_sz,
            );
            let scol = if *ok { p.green } else { p.coral };
            draw_round_box(hdc, dot_rc, scol, scol, dot_sz);

            // Action description
            let dx = kbd_rc.right + dip(dpi, 8);
            let dw = (dot_rc.left - dx - dip(dpi, 6)).max(40);
            let desc_font = if col_w < dip(dpi, 460) { ctx.f_small } else { ctx.f_body };
            draw_text(
                hdc,
                desc_font,
                p.text,
                &desc,
                Rect::new(dx, rrc.top, dw, rrc.height()),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
        }
    }

    let sb_rc = Rect::new(hk_rc.right - dip(dpi, 12), list_top, dip(dpi, 6), list_h);
    draw_scrollbar(hdc, sb_rc, *ctx.scroll, vis_rows, total_pairs, p.track, p.muted);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hotkey_parser_splits_keycap_and_maps_all_descriptions() {
        let (k1, d1) = split_chord_and_desc("6", "Ctrl+Alt+V (Clipboard)", Lang::En);
        assert_eq!(k1, "Ctrl+Alt+V");
        assert!(d1.contains("Clipboard"));
        let (k2, d2) = split_chord_and_desc("18", "Ctrl+Alt+M (Mic Mute)", Lang::Ru);
        assert_eq!(k2, "Ctrl+Alt+M");
        assert!(d2.contains("микрофон"));
        let (k3, d3) = split_chord_and_desc("14", "Ctrl+Alt+1 (Tile TL)", Lang::En);
        assert_eq!(k3, "Ctrl+Alt+1");
        assert!(d3.contains("Top-Left"));

        let (k4, d4) = split_chord_and_desc("snip_editor", "Ctrl+Shift+S (Snip & Annotate)", Lang::En);
        assert_eq!(k4, "Ctrl+Shift+S");
        assert!(d4.contains("Snip & Annotate"));

        let (k5, d5) = split_chord_and_desc("36", "Win+Ctrl+T (Pin Topmost)", Lang::Ru);
        assert_eq!(k5, "Win+Ctrl+T");
        assert!(d5.contains("поверх всех"));

        let (k6, d6) = split_chord_and_desc("39", "Win+Alt+J (Scratchpad)", Lang::En);
        assert_eq!(k6, "Win+Alt+J");
        assert!(d6.contains("Scratchpad"));

        let (k7, d7) = split_chord_and_desc("38", "Win+Ctrl+Alt+V (Plain Paste)", Lang::En);
        assert_eq!(k7, "Win+Ctrl+Alt+V");
        assert!(d7.contains("Plain Text"));

        let mut docs = Vec::new();
        augment_shortcut_docs(&mut docs, false);
        assert!(docs.iter().any(|(_, c, _)| c.contains("Ctrl+1..8")));
        assert!(docs.iter().any(|(_, c, _)| c.contains("Ctrl+Shift+S")));
        assert!(docs.iter().any(|(_, c, _)| c.contains("Win+Ctrl+T") && c.contains("Win+Alt+T")));
        assert!(docs.iter().any(|(_, c, _)| c.contains("Scratchpad")));
        assert!(docs.iter().any(|(_, c, _)| c.contains("Plain Paste")));
    }
}
