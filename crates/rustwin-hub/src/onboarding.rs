//! Native Zero-VRAM First-Run Onboarding Wizard for `rustwin-hub` (`0.0 MiB VRAM`, RU / EN).
//!
//! Guides first-time users through:
//! 1. Live Hardware, VRAM, HDR/ACM, and European AltGr Keyboard Audit
//! 2. Instant Theme (4 Dark + `Daylight Studio`) & Safe Hotkey Profile selection
//! 3. Transparent 1-Click Safe Start (`Stage A — Workstation` vs `Stock Explore Only`) with Rollback

use crate::data::{SettingsState, SystemSnapshot};
use crate::gdi::{Rect, draw_round_box, draw_text, draw_top_specular};
use crate::i18n::{Lang, tr};
use crate::theme::{Palette, UiTheme};
use crate::{HitAction, HitZone};

const DT_LEFT: u32 = 0x0000;
const DT_CENTER: u32 = 0x0001;
const DT_RIGHT: u32 = 0x0002;
const DT_VCENTER: u32 = 0x0004;
const DT_SINGLELINE: u32 = 0x0020;
const DT_END_ELLIPSIS: u32 = 0x8000;

pub struct OnboardingCtx<'a> {
    pub hdc: isize,
    pub area: Rect,
    pub p: &'a Palette,
    pub dpi: u32,
    pub lang: Lang,
    pub theme: UiTheme,
    pub hover_pt: (i32, i32),
    pub snap: Option<&'a SystemSnapshot>,
    pub settings: &'a SettingsState,
    pub f_title: isize,
    pub f_sub: isize,
    pub f_body: isize,
    pub f_small: isize,
    pub f_kpi: isize,
    pub f_mono_s: isize,
    pub hits: &'a mut Vec<HitZone>,
}

fn dip(dpi: u32, v: i32) -> i32 {
    (v as i64 * dpi as i64 / 96) as i32
}

pub fn paint_onboarding(ctx: &mut OnboardingCtx<'_>) {
    let hdc = ctx.hdc;
    let p = ctx.p;
    let d = |v: i32| dip(ctx.dpi, v);
    let lang = ctx.lang;
    let area = ctx.area;
    let gap = d(14);
    let ip = d(18);

    // 1. Hero Banner
    let hero_h = d(78);
    let hero_rc = Rect::new(area.left, area.top, area.width(), hero_h);
    draw_round_box(hdc, hero_rc, p.surface, p.accent, d(12));
    draw_top_specular(hdc, hero_rc, p.specular, d(12));
    draw_text(
        hdc,
        ctx.f_kpi,
        p.text,
        tr(
            lang,
            "Добро пожаловать в RustWin OS",
            "Welcome to RustWin OS",
        ),
        Rect::new(hero_rc.left + ip, hero_rc.top + d(12), hero_rc.width() - d(320), d(28)),
        DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
    );
    draw_text(
        hdc,
        ctx.f_body,
        p.muted,
        tr(
            lang,
            "Нативный ускоритель Windows 11 · 0.0 MiB VRAM · 0 телеметрии · мгновенный откат в Stock",
            "Native Windows 11 companion · 0.0 MiB VRAM · 0 telemetry · instant 1-click Stock rollback",
        ),
        Rect::new(hero_rc.left + ip, hero_rc.top + d(45), hero_rc.width() - ip * 2, d(22)),
        DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
    );
    let badge_w = d(248);
    let badge_rc = Rect::new(hero_rc.right - ip - badge_w, hero_rc.top + d(14), badge_w, d(26));
    draw_round_box(hdc, badge_rc, p.selected, p.accent, d(8));
    draw_text(
        hdc,
        ctx.f_mono_s,
        p.accent,
        "STAGE A · ANTI-CHEAT SAFE",
        badge_rc,
        DT_CENTER | DT_VCENTER | DT_SINGLELINE,
    );

    // 2. Two Middle Cards: Left = Live Hardware & VRAM Scan, Right = Theme & Safe Hotkeys
    let bot_h = d(116);
    let mid_top = hero_rc.bottom + gap;
    let mid_h = (area.bottom - bot_h - gap - mid_top).max(d(220));
    let col_w = (area.width() - gap) / 2;

    // ---- LEFT CARD: Live System Scan ----
    let left_rc = Rect::new(area.left, mid_top, col_w, mid_h);
    draw_round_box(hdc, left_rc, p.surface, p.border, d(12));
    draw_top_specular(hdc, left_rc, p.specular, d(12));
    let mut ly = left_rc.top + d(16);
    draw_text(
        hdc,
        ctx.f_title,
        p.text,
        tr(lang, "1. Живая диагностика вашего ПК", "1. Live Hardware & Safety Scan"),
        Rect::new(left_rc.left + ip, ly, col_w - ip * 2, d(24)),
        DT_LEFT | DT_SINGLELINE,
    );
    ly += d(34);

    let (cpu_val, gpu_val, vram_val, ram_val) = if let Some(sn) = ctx.snap {
        let gb = tr(lang, "ГБ", "GB");
        (
            sn.cpu_name.clone(),
            sn.vram_adapter
                .replace("NVIDIA GeForce ", "")
                .replace("AMD Radeon ", ""),
            format!(
                "{:.1} / {:.1} {gb} ({:.0}%)",
                sn.vram_used_mb / 1024.0,
                sn.vram_total_mb / 1024.0,
                if sn.vram_total_mb > 0.0 {
                    sn.vram_used_mb / sn.vram_total_mb * 100.0
                } else {
                    0.0
                }
            ),
            format!("{:.1} / {:.0} {gb}", sn.ram_used_gb, sn.ram_total_gb),
        )
    } else {
        let s = tr(lang, "Сканирование...", "Scanning...").to_string();
        (s.clone(), s.clone(), s.clone(), s)
    };

    let hdr_val = if ctx.settings.hdr_active {
        tr(lang, "HDR/ACM активен (гамма защищена)", "HDR/ACM active (gamma protected)")
    } else {
        tr(lang, "SDR (Ночной свет готов)", "SDR (Night Light ready)")
    };
    let kbd_val = if ctx.settings.altgr_detected {
        tr(lang, "Найден AltGr → рекомендуется SAFE", "AltGr detected → SAFE auto-selected")
    } else {
        tr(lang, "US / RU (без конфликтов AltGr)", "US / RU (no AltGr conflicts)")
    };

    let rows: [(&str, String, u32); 6] = [
        (tr(lang, "Процессор", "Processor"), cpu_val, p.text),
        (tr(lang, "Видеокарта", "Graphics"), gpu_val, p.cyan),
        (tr(lang, "Текущая VRAM", "Live VRAM"), vram_val, p.violet),
        (tr(lang, "Память ОЗУ", "System RAM"), ram_val, p.accent),
        (tr(lang, "Дисплей / HDR", "Display / HDR"), hdr_val.into(), p.green),
        (
            tr(lang, "Клавиатура", "Keyboard"),
            kbd_val.into(),
            if ctx.settings.altgr_detected { p.warm } else { p.green },
        ),
    ];

    let row_h = ((left_rc.bottom - ly - d(14)) / 6).clamp(d(26), d(38));
    for (i, (k, v, col)) in rows.iter().enumerate() {
        let ry = ly + i as i32 * row_h;
        if ry + row_h > left_rc.bottom - d(6) {
            break;
        }
        let rrc = Rect::new(left_rc.left + d(10), ry, col_w - d(20), row_h - d(4));
        if i % 2 == 0 {
            draw_round_box(hdc, rrc, p.surface_alt, p.surface_alt, d(6));
        }
        let kw = d(126);
        draw_text(
            hdc,
            ctx.f_small,
            p.muted,
            k,
            Rect::new(rrc.left + d(10), rrc.top, kw, rrc.height()),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );
        draw_text(
            hdc,
            ctx.f_mono_s,
            *col,
            v,
            Rect::new(rrc.left + kw + d(12), rrc.top, (rrc.width() - kw - d(22)).max(60), rrc.height()),
            DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
    }

    // ---- RIGHT CARD: Look + Safe Hotkeys ----
    let right_x = area.left + col_w + gap;
    let right_rc = Rect::new(right_x, mid_top, col_w, mid_h);
    draw_round_box(hdc, right_rc, p.surface, p.border, d(12));
    draw_top_specular(hdc, right_rc, p.specular, d(12));
    let mut ry = right_rc.top + d(16);
    draw_text(
        hdc,
        ctx.f_title,
        p.text,
        tr(lang, "2. Тема и безопасные хоткеи", "2. Theme & Safe Hotkeys"),
        Rect::new(right_x + ip, ry, col_w - ip * 2, d(24)),
        DT_LEFT | DT_SINGLELINE,
    );
    ry += d(34);

    // 5 Themes (3 + 2)
    let th_h = d(36);
    let row1_w = (col_w - ip * 2 - d(16)) / 3;
    let row2_w = (col_w - ip * 2 - d(10)) / 2;
    for (i, t) in UiTheme::ALL.iter().enumerate() {
        let rc = if i < 3 {
            Rect::new(right_x + ip + i as i32 * (row1_w + d(8)), ry, row1_w, th_h)
        } else {
            Rect::new(right_x + ip + (i - 3) as i32 * (row2_w + d(10)), ry + th_h + d(8), row2_w, th_h)
        };
        let active = ctx.theme == *t;
        let hov = rc.contains(ctx.hover_pt.0, ctx.hover_pt.1);
        let tp = t.palette();
        draw_round_box(
            hdc,
            rc,
            if active { p.selected } else if hov { p.hover } else { p.pill_bg },
            if active { tp.accent } else { p.border },
            d(8),
        );
        draw_round_box(
            hdc,
            Rect::new(rc.left + d(10), rc.top + d(10), d(16), d(16)),
            tp.bg,
            tp.accent,
            d(8),
        );
        draw_round_box(
            hdc,
            Rect::new(rc.left + d(14), rc.top + d(14), d(8), d(8)),
            tp.accent,
            tp.accent,
            d(4),
        );
        draw_text(
            hdc,
            ctx.f_body,
            p.text,
            t.title(),
            Rect::new(rc.left + d(32), rc.top, rc.width() - d(38), th_h),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        ctx.hits.push(HitZone {
            rect: rc,
            action: HitAction::SetTheme(*t),
        });
    }
    ry += (th_h + d(8)) * 2 + d(14);

    draw_text(
        hdc,
        ctx.f_sub,
        p.muted,
        tr(lang, "Профиль глобальных горячих клавиш", "Global Hotkey Profile"),
        Rect::new(right_x + ip, ry, col_w - ip * 2, d(20)),
        DT_LEFT | DT_SINGLELINE,
    );
    ry += d(26);

    let hk_modes = [
        ("auto", "AUTO", tr(lang, "Авто-защита AltGr", "Auto AltGr guard")),
        ("safe", "SAFE (Win+Alt)", tr(lang, "0 конфликтов IDE/AltGr", "0 IDE/AltGr conflicts")),
        ("classic", "CLASSIC", tr(lang, "Ctrl+Alt+... (US/RU)", "Ctrl+Alt+... (US/RU)")),
        ("off", "OFF", tr(lang, "Без глобальных биндов", "No global hotkeys")),
    ];
    let hk_h = d(46);
    for (i, (id, title, desc)) in hk_modes.iter().enumerate() {
        let c = (i % 2) as i32;
        let r = (i / 2) as i32;
        let rc = Rect::new(
            right_x + ip + c * (row2_w + d(10)),
            ry + r * (hk_h + d(8)),
            row2_w,
            hk_h,
        );
        let active = ctx.settings.hotkeys_profile.eq_ignore_ascii_case(id);
        let hov = rc.contains(ctx.hover_pt.0, ctx.hover_pt.1);
        draw_round_box(
            hdc,
            rc,
            if active { p.selected } else if hov { p.hover } else { p.pill_bg },
            if active { p.accent } else { p.border },
            d(9),
        );
        draw_text(
            hdc,
            ctx.f_sub,
            if active { p.accent } else { p.text },
            title,
            Rect::new(rc.left + d(12), rc.top + d(6), rc.width() - d(18), d(18)),
            DT_LEFT | DT_SINGLELINE,
        );
        draw_text(
            hdc,
            ctx.f_small,
            p.muted,
            desc,
            Rect::new(rc.left + d(12), rc.top + d(25), rc.width() - d(18), d(16)),
            DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        ctx.hits.push(HitZone {
            rect: rc,
            action: HitAction::SetHotkeyProfile(id),
        });
    }

    // 3. Bottom Safety Commitment & CTA Bar
    let bot_rc = Rect::new(area.left, area.bottom - bot_h, area.width(), bot_h);
    draw_round_box(hdc, bot_rc, p.surface, p.border, d(12));
    draw_top_specular(hdc, bot_rc, p.specular, d(12));
    draw_text(
        hdc,
        ctx.f_sub,
        p.green,
        tr(
            lang,
            "3. Гарантия безопасности: 0 системных файлов Windows не меняется · Explorer не заменяется · откат в 1 клик",
            "3. Zero-Risk Guarantee: 0 Windows system files touched · Explorer stays intact · 1-click Stock rollback anytime",
        ),
        Rect::new(bot_rc.left + ip, bot_rc.top + d(14), bot_rc.width() - ip * 2, d(22)),
        DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
    );

    let btn_y = bot_rc.top + d(50);
    let btn_h = d(46);
    let pri_w = d(340).min((bot_rc.width() - ip * 2 - d(14)) * 60 / 100);
    let sec_w = d(270).min((bot_rc.width() - ip * 2 - d(14)) * 40 / 100);
    let pri_rc = Rect::new(bot_rc.left + ip, btn_y, pri_w, btn_h);
    let sec_rc = Rect::new(pri_rc.right + d(14), btn_y, sec_w, btn_h);

    let pri_hov = pri_rc.contains(ctx.hover_pt.0, ctx.hover_pt.1);
    draw_round_box(hdc, pri_rc, p.accent, if pri_hov { p.text } else { p.accent }, d(10));
    draw_text(
        hdc,
        ctx.f_sub,
        p.accent_ink,
        tr(
            lang,
            "Запустить RustWin (Stage A — Workstation)",
            "Start RustWin (Stage A — Workstation)",
        ),
        pri_rc,
        DT_CENTER | DT_VCENTER | DT_SINGLELINE,
    );
    ctx.hits.push(HitZone {
        rect: pri_rc,
        action: HitAction::FinishOnboardingApply,
    });

    let sec_hov = sec_rc.contains(ctx.hover_pt.0, ctx.hover_pt.1);
    draw_round_box(
        hdc,
        sec_rc,
        if sec_hov { p.hover } else { p.pill_bg },
        if sec_hov { p.accent } else { p.border },
        d(10),
    );
    draw_text(
        hdc,
        ctx.f_sub,
        p.text,
        tr(lang, "Только просмотр (режим Stock)", "Explore Only (Stock Mode)"),
        sec_rc,
        DT_CENTER | DT_VCENTER | DT_SINGLELINE,
    );
    ctx.hits.push(HitZone {
        rect: sec_rc,
        action: HitAction::FinishOnboardingStock,
    });
}
