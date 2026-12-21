//! Native Zero-VRAM First-Run Onboarding Wizard for `rustwin-hub` (`0.0 MiB VRAM`, RU / EN).
//!
//! Guides first-time users through:
//! 1. Live Hardware, VRAM, HDR/ACM, and European AltGr Keyboard Audit
//! 2. Instant Theme (System + 4 Dark + `Daylight Studio`) & Safe Hotkey Profile selection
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

/// Computes the 2×3 theme card grid rectangles strictly inside `card_rc` for all 6 themes.
pub fn onboarding_theme_grid_rects(card_rc: Rect, start_y: i32, dpi: u32, count: usize) -> Vec<Rect> {
    let d = |v: i32| dip(dpi, v);
    let ip = d(16);
    let gap_x = d(8);
    let gap_y = d(6);
    let th_h = d(34);
    let inner_w = (card_rc.width() - ip * 2).max(d(120));
    let cell_w = ((inner_w - gap_x * 2) / 3).max(d(40));
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let col = (i % 3) as i32;
        let row = (i / 3) as i32;
        let x = card_rc.left + ip + col * (cell_w + gap_x);
        let y = start_y + row * (th_h + gap_y);
        out.push(Rect::new(x, y, cell_w, th_h));
    }
    out
}

pub fn paint_onboarding(ctx: &mut OnboardingCtx<'_>) {
    let hdc = ctx.hdc;
    let p = ctx.p;
    let d = |v: i32| dip(ctx.dpi, v);
    let lang = ctx.lang;
    let area = ctx.area;
    let gap = d(12);
    let ip = d(16);

    // 1. Hero Banner
    let hero_h = d(74);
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
        Rect::new(hero_rc.left + ip, hero_rc.top + d(10), hero_rc.width() - d(290), d(28)),
        DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
    );
    draw_text(
        hdc,
        ctx.f_body,
        p.muted,
        tr(
            lang,
            "Нативный ускоритель Windows 10/11 · 0.0 MiB VRAM · 0 телеметрии · мгновенный откат в Stock",
            "Native Windows 10/11 companion · 0.0 MiB VRAM · 0 telemetry · instant 1-click Stock rollback",
        ),
        Rect::new(hero_rc.left + ip, hero_rc.top + d(42), hero_rc.width() - ip * 2, d(22)),
        DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
    );
    let badge_w = d(244);
    let badge_rc = Rect::new(hero_rc.right - ip - badge_w, hero_rc.top + d(12), badge_w, d(26));
    draw_round_box(hdc, badge_rc, p.selected, p.accent, d(8));
    draw_text(
        hdc,
        ctx.f_mono_s,
        p.accent,
        "STAGE A · ANTI-CHEAT SAFE",
        badge_rc,
        DT_CENTER | DT_VCENTER | DT_SINGLELINE,
    );

    // 2. Two Middle Cards: Left = Live Hardware & VRAM Scan, Right = Theme (2×3) & Safe Hotkeys
    let bot_h = d(108);
    let mid_top = hero_rc.bottom + gap;
    let mid_h = (area.bottom - bot_h - gap - mid_top).max(d(220));
    let col_w = (area.width() - gap) / 2;

    // ---- LEFT CARD: Live System Scan ----
    let left_rc = Rect::new(area.left, mid_top, col_w, mid_h);
    draw_round_box(hdc, left_rc, p.surface, p.border, d(12));
    draw_top_specular(hdc, left_rc, p.specular, d(12));
    let mut ly = left_rc.top + d(12);
    draw_text(
        hdc,
        ctx.f_title,
        p.text,
        tr(lang, "1. Живая диагностика вашего ПК", "1. Live Hardware & Safety Scan"),
        Rect::new(left_rc.left + ip, ly, col_w - ip * 2, d(24)),
        DT_LEFT | DT_SINGLELINE,
    );
    ly += d(28);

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

    // ---- RIGHT CARD: Look (2×3 Theme Grid) + Dual-Look Mode + Safe Hotkeys ----
    let right_x = area.left + col_w + gap;
    let right_rc = Rect::new(right_x, mid_top, col_w, mid_h);
    draw_round_box(hdc, right_rc, p.surface, p.border, d(12));
    draw_top_specular(hdc, right_rc, p.specular, d(12));
    let mut ry = right_rc.top + d(12);
    draw_text(
        hdc,
        ctx.f_title,
        p.text,
        tr(lang, "2. Тема, вид и безопасные хоткеи", "2. Theme, Look & Safe Hotkeys"),
        Rect::new(right_x + ip, ry, col_w - ip * 2, d(24)),
        DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
    );
    ry += d(28);

    // 6 Themes in a clean 2×3 grid strictly inside `right_rc`
    let theme_rects = onboarding_theme_grid_rects(right_rc, ry, ctx.dpi, UiTheme::ALL.len());
    let mut theme_bottom = ry;
    for (t, rc) in UiTheme::ALL.iter().zip(theme_rects) {
        theme_bottom = theme_bottom.max(rc.bottom);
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
        let sw_sz = d(14).max(10);
        let sw_y = rc.top + (rc.height() - sw_sz) / 2;
        draw_round_box(
            hdc,
            Rect::new(rc.left + d(8), sw_y, sw_sz, sw_sz),
            tp.bg,
            tp.accent,
            sw_sz / 2,
        );
        let in_sz = (sw_sz / 2).max(4);
        let in_off = (sw_sz - in_sz) / 2;
        draw_round_box(
            hdc,
            Rect::new(rc.left + d(8) + in_off, sw_y + in_off, in_sz, in_sz),
            tp.accent,
            tp.accent,
            in_sz / 2,
        );
        let txt_x = rc.left + d(8) + sw_sz + d(6);
        draw_text(
            hdc,
            ctx.f_small,
            p.text,
            t.title(),
            Rect::new(txt_x, rc.top, (rc.right - txt_x - d(6)).max(24), rc.height()),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        ctx.hits.push(HitZone {
            rect: rc,
            action: HitAction::SetTheme(*t),
        });
    }
    let compact_card = right_rc.bottom - theme_bottom < d(210);
    ry = theme_bottom + if compact_card { d(8) } else { d(12) };

    // Compact Dual-Look Choice (Familiar Windows vs Full RustWin OS)
    let look_lbl_h = if compact_card { d(16) } else { d(18) };
    draw_text(
        hdc,
        ctx.f_sub,
        p.muted,
        tr(lang, "Внешний вид Windows (Dual-Look)", "Desktop Look Mode"),
        Rect::new(right_x + ip, ry, col_w - ip * 2, look_lbl_h),
        DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
    );
    ry += look_lbl_h + d(4);

    let look_col_w = (col_w - ip * 2 - d(10)) / 2;
    let look_h = if compact_card { d(46) } else { d(54) };
    let look_opts = [
        (
            "classic",
            tr(lang, "Привычный Windows", "Familiar Windows"),
            tr(lang, "Стандартная панель, 0 виджетов", "Standard taskbar, 0 overlays"),
        ),
        (
            "full",
            tr(lang, "Полный RustWin OS", "Full RustWin OS"),
            tr(lang, "Виджеты + тема · Ctrl+Win+Esc", "Widgets + theme · Ctrl+Win+Esc"),
        ),
    ];
    for (i, (id, title, desc)) in look_opts.iter().enumerate() {
        let rc = Rect::new(
            right_x + ip + i as i32 * (look_col_w + d(10)),
            ry,
            look_col_w,
            look_h,
        );
        let active = ctx.settings.look_mode.eq_ignore_ascii_case(id);
        let hov = rc.contains(ctx.hover_pt.0, ctx.hover_pt.1);
        draw_round_box(
            hdc,
            rc,
            if active { p.selected } else if hov { p.hover } else { p.pill_bg },
            if active { p.accent } else { p.border },
            d(9),
        );
        let title_h = (look_h / 2).max(d(18));
        draw_text(
            hdc,
            ctx.f_sub,
            if active { p.accent } else { p.text },
            title,
            Rect::new(rc.left + d(10), rc.top + d(3), rc.width() - d(16), title_h),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        draw_text(
            hdc,
            ctx.f_small,
            p.muted,
            desc,
            Rect::new(
                rc.left + d(10),
                rc.top + title_h,
                rc.width() - d(16),
                (rc.height() - title_h - d(4)).max(d(14)),
            ),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        ctx.hits.push(HitZone {
            rect: rc,
            action: HitAction::SetLookMode(id),
        });
    }
    ry += look_h + if compact_card { d(8) } else { d(12) };

    draw_text(
        hdc,
        ctx.f_sub,
        p.muted,
        tr(lang, "Профиль глобальных горячих клавиш", "Global Hotkey Profile"),
        Rect::new(right_x + ip, ry, col_w - ip * 2, d(18)),
        DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
    );
    ry += d(20);

    let hk_modes = [
        ("auto", "AUTO", tr(lang, "Авто-защита AltGr", "Auto AltGr guard")),
        ("safe", "SAFE (Win+Alt)", tr(lang, "0 конфликтов IDE/AltGr", "0 IDE/AltGr conflicts")),
        ("classic", "CLASSIC", tr(lang, "Ctrl+Alt+... (US/RU)", "Ctrl+Alt+... (US/RU)")),
        ("off", "OFF", tr(lang, "Без глобальных биндов", "No global hotkeys")),
    ];
    let avail_hk_h = (right_rc.bottom - ry - d(8)).max(d(26));
    if avail_hk_h < d(78) {
        // Compact 1×4 pill strip for minimum 880×580 DIP window height (0 overflow!)
        let hk_w = (col_w - ip * 2 - d(18)) / 4;
        let pill_h = avail_hk_h.clamp(d(26), d(36));
        for (i, (id, _, _)) in hk_modes.iter().enumerate() {
            let short_lbl = match *id {
                "safe" => "SAFE",
                "classic" => "CLASSIC",
                "off" => "OFF",
                _ => "AUTO",
            };
            let rc = Rect::new(right_x + ip + i as i32 * (hk_w + d(6)), ry, hk_w, pill_h);
            let active = ctx.settings.hotkeys_profile.eq_ignore_ascii_case(id);
            let hov = rc.contains(ctx.hover_pt.0, ctx.hover_pt.1);
            draw_round_box(
                hdc,
                rc,
                if active { p.selected } else if hov { p.hover } else { p.pill_bg },
                if active { p.accent } else { p.border },
                d(8),
            );
            draw_text(
                hdc,
                ctx.f_mono_s,
                if active { p.accent } else { p.text },
                short_lbl,
                rc,
                DT_CENTER | DT_VCENTER | DT_SINGLELINE,
            );
            ctx.hits.push(HitZone {
                rect: rc,
                action: HitAction::SetHotkeyProfile(id),
            });
        }
    } else {
        let hk_col_w = (col_w - ip * 2 - d(10)) / 2;
        let hk_gap = d(6);
        let hk_h = ((avail_hk_h - hk_gap) / 2).clamp(d(34), d(46));
        for (i, (id, title, desc)) in hk_modes.iter().enumerate() {
            let c = (i % 2) as i32;
            let r = (i / 2) as i32;
            let rc = Rect::new(
                right_x + ip + c * (hk_col_w + d(10)),
                ry + r * (hk_h + hk_gap),
                hk_col_w,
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
            let title_h = (hk_h / 2).max(d(16));
            draw_text(
                hdc,
                ctx.f_sub,
                if active { p.accent } else { p.text },
                title,
                Rect::new(rc.left + d(10), rc.top + d(3), rc.width() - d(16), title_h),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            draw_text(
                hdc,
                ctx.f_small,
                p.muted,
                desc,
                Rect::new(
                    rc.left + d(10),
                    rc.top + title_h + d(1),
                    rc.width() - d(16),
                    (rc.height() - title_h - d(4)).max(d(14)),
                ),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            ctx.hits.push(HitZone {
                rect: rc,
                action: HitAction::SetHotkeyProfile(id),
            });
        }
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
        Rect::new(bot_rc.left + ip, bot_rc.top + d(12), bot_rc.width() - ip * 2, d(22)),
        DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
    );

    let btn_y = bot_rc.top + d(46);
    let btn_h = d(44);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn onboarding_six_theme_grid_fits_strictly_inside_card_at_96_and_216_dpi() {
        for dpi in [96u32, 144, 168, 216] {
            let d = |v: i32| dip(dpi, v);
            // Minimum window size: 880×580 DIP
            let content_w = d(880 - 28);
            let content_h = d(580 - 54 - 28 - 20);
            let gap = d(12);
            let col_w = (content_w - gap) / 2;
            let mid_top = d(74) + gap;
            let mid_h = (content_h - d(108) - gap - mid_top).max(d(220));
            let card_rc = Rect::new(col_w + gap, mid_top, col_w, mid_h);
            let start_y = card_rc.top + d(40);

            let rects = onboarding_theme_grid_rects(card_rc, start_y, dpi, UiTheme::ALL.len());
            assert_eq!(rects.len(), 6);

            // Exactly 2 rows × 3 columns, strictly inside card_rc with zero overlap
            assert_eq!(rects[0].top, rects[1].top);
            assert_eq!(rects[1].top, rects[2].top);
            assert_eq!(rects[3].top, rects[4].top);
            assert_eq!(rects[4].top, rects[5].top);
            assert!(rects[3].top > rects[0].bottom);

            for (idx, r) in rects.iter().enumerate() {
                assert!(
                    r.left >= card_rc.left && r.right <= card_rc.right,
                    "dpi {dpi} theme #{idx} overflowed horizontally: {:?} vs {:?}",
                    (r.left, r.right),
                    (card_rc.left, card_rc.right)
                );
                assert!(
                    r.top >= card_rc.top && r.bottom <= card_rc.bottom,
                    "dpi {dpi} theme #{idx} overflowed vertically: {:?} vs {:?}",
                    (r.top, r.bottom),
                    (card_rc.top, card_rc.bottom)
                );
                assert!(r.width() > 0 && r.height() > 0);
            }
            for i in 0..rects.len() {
                for j in (i + 1)..rects.len() {
                    let a = rects[i];
                    let b = rects[j];
                    let overlaps =
                        a.left < b.right && b.left < a.right && a.top < b.bottom && b.top < a.bottom;
                    assert!(!overlaps, "dpi {dpi} theme #{i} and #{j} overlap");
                }
            }
        }
    }
}
