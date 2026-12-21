//! Filesystem Privacy, Lossless Metadata Stripper, Honest Shredder & USB Security Guard Panel
//! (`System -> Инструменты / Tools -> Файлы и USB / Files & USB`) for `rustwin-hub` (0.0 MiB VRAM).
//!
//! Self-contained scrollable bilingual Win32 GDI UI renderer wrapping `rustwin_vram::fs_privacy`:
//! 1. Lossless JPEG/PNG/ADS Metadata Stripper, Container Inspector (PDF/OOXML/MP4) & Honest File Shredder
//! 2. Windows Explorer / Filesystem Privacy Traces Audit & Cleanup (all 8 HKCU + User categories)
//! 3. Disks & Removable USB Security Guard (UASP USB SSD/HDD badge, AutoRun, WriteProtect, Clean, NTFS Scrub, Eject)

use rustwin_vram::fs_privacy::{DiskSecurityEntry, TraceCategory, UsbSecurityPosture};

use crate::gdi::{
    PixelCanvas, Rect, draw_round_box, draw_scrollbar, draw_text, draw_top_specular,
    measure_text_width,
};
use crate::i18n::{Lang, format_size_bilingual, tr};
use crate::theme::{Palette, contrasting_ink};
use crate::tools_panel::{ToolsAction, ToolsState, dip, draw_action_btn, draw_heading_with_tip};
use crate::tooltips::{TipKey, TipZone, clip_tips_to_rect};
use crate::{
    DT_CENTER, DT_END_ELLIPSIS, DT_LEFT, DT_SINGLELINE, DT_VCENTER, HitZone, clip_hits_to_rect,
};

const DT_WORDBREAK: u32 = 0x0010;

#[link(name = "gdi32")]
unsafe extern "system" {
    fn CreateRectRgn(x1: i32, y1: i32, x2: i32, y2: i32) -> isize;
    fn SelectClipRgn(hdc: isize, hrgn: isize) -> i32;
    fn DeleteObject(obj: isize) -> i32;
}

fn localized_drive_kind(kind: &str, lang: Lang) -> &str {
    match kind {
        "USB SSD" => "USB SSD",
        "USB HDD" => "USB HDD",
        "Removable (USB)" => tr(lang, "Съёмн. USB", "Removable USB"),
        "Fixed" => tr(lang, "Внутр.", "Fixed"),
        "Network" => tr(lang, "Сеть", "Network"),
        "CD-ROM" => "CD-ROM",
        "RAM Disk" => "RAM Disk",
        other => other,
    }
}

fn localized_bitlocker(status: &str, lang: Lang) -> &str {
    match status {
        "Protected" => tr(lang, "Защищён", "Protected"),
        "Unprotected" => tr(lang, "Отключён", "Unprotected"),
        _ => tr(lang, "Н/Д", "Unknown"),
    }
}

/// Orders up to 8 drives for display, always surfacing plugged-in removable / USB drives first
/// so external USB SSDs/flash drives and their direct actions remain immediately visible.
fn select_display_drives(drives: &[DiskSecurityEntry]) -> Vec<&DiskSecurityEntry> {
    let mut out: Vec<&DiskSecurityEntry> = drives.iter().filter(|d| d.is_removable).collect();
    for d in drives {
        if !d.is_removable {
            out.push(d);
        }
    }
    out.truncate(8);
    out
}

fn extract_uints(s: &str) -> Vec<usize> {
    let mut out = Vec::new();
    let mut cur: Option<usize> = None;
    for b in s.bytes() {
        if b.is_ascii_digit() {
            let d = (b - b'0') as usize;
            cur = Some(cur.unwrap_or(0).saturating_mul(10).saturating_add(d));
        } else if let Some(n) = cur.take() {
            out.push(n);
        }
    }
    if let Some(n) = cur {
        out.push(n);
    }
    out
}

/// Formats `TraceCategory::detail` cleanly in Russian when `lang == Lang::Ru`, preserving every exact count.
pub(crate) fn localize_trace_detail(cat: &TraceCategory, lang: Lang) -> String {
    if lang == Lang::En {
        return cat.detail.clone();
    }
    let nums = extract_uints(&cat.detail);
    match cat.id {
        "recent_links" | "recent" => format!("{} ярлыков .lnk в папке Recent", cat.item_count),
        "jump_lists" => {
            let a = nums.first().copied().unwrap_or(0);
            let c = nums.get(1).copied().unwrap_or(0);
            format!("Авто-списки: {a}, пользовательские: {c}")
        }
        "thumb_cache" => format!("{} файлов кэша эскизов (thumbcache)", cat.item_count),
        "explorer_mru" => {
            format!(
                "{} записей истории поиска, путей и диалогов (MRU)",
                cat.item_count
            )
        }
        "downloads_motw" => {
            format!(
                "{} файлов с меткой загрузки из сети (Zone.Identifier)",
                cat.item_count
            )
        }
        "shellbags" => {
            if nums.len() >= 4 {
                format!(
                    "BagMRU: {} разд. / {} знач., Bags: {} разд. / {} знач.",
                    nums[0], nums[1], nums[2], nums[3]
                )
            } else {
                format!("{} записей истории папок ShellBags", cat.item_count)
            }
        }
        "mount_points" => {
            format!(
                "{} записей подключённых дисков и USB (MountPoints2)",
                cat.item_count
            )
        }
        "recent_docs_mru" | "recent_docs" => {
            if nums.len() >= 2 {
                format!("RecentDocs: {} подразделов / {} значений", nums[0], nums[1])
            } else {
                format!("{} записей недавних документов (RecentDocs)", cat.item_count)
            }
        }
        _ => cat
            .detail
            .replace("files", "файлов")
            .replace("entries", "записей")
            .replace("subkeys", "подразделов")
            .replace("keys", "разделов")
            .replace("values", "значений"),
    }
}

/// Builds a 100% synthetic, privacy-clean `FsPrivacySnapshot` for public documentation screenshots
/// (`--test-render system-tools-privacy-demo`) containing ZERO real machine drives, cloud mounts,
/// personal user paths, or unprotected BitLocker states.
pub(crate) fn build_demo_fs_privacy_snapshot() -> crate::tools_panel::FsPrivacySnapshot {
    crate::tools_panel::FsPrivacySnapshot {
        traces: vec![
            TraceCategory {
                id: "recent_links",
                title_ru: "Ярлыки Recent (.lnk)",
                title_en: "Recent Shortcuts (.lnk)",
                item_count: 14,
                total_bytes: 18_432,
                detail: "14 .lnk shortcuts in Recent".into(),
            },
            TraceCategory {
                id: "jump_lists",
                title_ru: "Списки переходов (Jump Lists)",
                title_en: "Jump Lists (Auto/Custom)",
                item_count: 6,
                total_bytes: 196_608,
                detail: "AutomaticDestinations: 4, CustomDestinations: 2".into(),
            },
            TraceCategory {
                id: "thumb_cache",
                title_ru: "Кэш эскизов Explorer",
                title_en: "Explorer Thumbnail Cache",
                item_count: 8,
                total_bytes: 12_582_912,
                detail: "8 thumbcache files".into(),
            },
            TraceCategory {
                id: "explorer_mru",
                title_ru: "История поиска и путей (MRU)",
                title_en: "Explorer Search & Path MRU",
                item_count: 9,
                total_bytes: 0,
                detail: "9 RunMRU / TypedPaths / WordWheelQuery entries".into(),
            },
            TraceCategory {
                id: "downloads_motw",
                title_ru: "Метки загрузок (Zone.Identifier)",
                title_en: "Downloads Mark-of-the-Web",
                item_count: 5,
                total_bytes: 2_048,
                detail: "5 files with Zone.Identifier ADS".into(),
            },
            TraceCategory {
                id: "shellbags",
                title_ru: "История папок (ShellBags)",
                title_en: "Folder History (ShellBags)",
                item_count: 12,
                total_bytes: 0,
                detail: "BagMRU: 4 keys / 5 values, Bags: 1 keys / 2 values".into(),
            },
            TraceCategory {
                id: "mount_points",
                title_ru: "История дисков (MountPoints2)",
                title_en: "Mounted Volumes (MountPoints2)",
                item_count: 3,
                total_bytes: 0,
                detail: "3 MountPoints2 entries".into(),
            },
            TraceCategory {
                id: "recent_docs",
                title_ru: "Недавние документы (RecentDocs)",
                title_en: "Recent Documents (RecentDocs)",
                item_count: 11,
                total_bytes: 0,
                detail: "RecentDocs: 3 subkeys / 8 values".into(),
            },
        ],
        usb_posture: Some(UsbSecurityPosture {
            autorun_blocked_hkcu: true,
            autorun_blocked_hklm: false,
            usb_write_protect: false,
            usbstor_enabled: true,
            usb_history_count: 2,
            drives: vec![
                DiskSecurityEntry {
                    letter: "C:".into(),
                    drive_kind: "Fixed".into(),
                    is_removable: false,
                    label: "Windows".into(),
                    filesystem: "NTFS".into(),
                    total_gb: 500.0,
                    free_gb: 316.0,
                    read_only_volume: false,
                    is_ssd: Some(true),
                    bitlocker_status: "Protected".into(),
                    bus_type: "NVMe".into(),
                },
                DiskSecurityEntry {
                    letter: "E:".into(),
                    drive_kind: "Removable (USB)".into(),
                    is_removable: true,
                    label: "USB Drive".into(),
                    filesystem: "exFAT".into(),
                    total_gb: 64.0,
                    free_gb: 50.0,
                    read_only_volume: false,
                    is_ssd: None,
                    bitlocker_status: "Protected".into(),
                    bus_type: "USB".into(),
                },
            ],
        }),
    }
}

/// Renders the scrollable `Файлы и USB` / `Files & USB` section inside `cards_area` at 0.0 MiB VRAM.
#[allow(clippy::too_many_arguments)]
pub(crate) fn paint(
    state: &mut ToolsState,
    hdc: isize,
    canvas: PixelCanvas,
    area: Rect,
    p: &Palette,
    f_sub: isize,
    _f_body: isize,
    f_small: isize,
    f_mono_s: isize,
    dpi: u32,
    lang: Lang,
    hover_pt: (i32, i32),
    hits: &mut Vec<HitZone>,
    tips: &mut Vec<TipZone>,
) {
    let gap = dip(dpi, 8);
    let pad = dip(dpi, 12);
    let rad = dip(dpi, 10);
    let row_h = dip(dpi, 26);
    let row_gap = dip(dpi, 4);

    // Pre-calculate exact natural height of all 3 cards so scrolling & clipping match pixel-for-pixel.
    let res_banner_h = match state.fs_last_result.as_ref() {
        Some((msg, _)) if msg.chars().count() > 140 => dip(dpi, 64),
        Some(_) => dip(dpi, 42),
        None => dip(dpi, 20),
    };
    let card1_h = dip(dpi, 68) + res_banner_h + dip(dpi, 6);

    let trace_rows_n = state.fs_snapshot.traces.len();
    let trace_body_h = if trace_rows_n > 0 {
        (trace_rows_n as i32) * row_h + ((trace_rows_n as i32) - 1) * row_gap
    } else {
        dip(dpi, 24)
    };
    let card2_h = dip(dpi, 40) + trace_body_h + dip(dpi, 8);

    let display_drives: Vec<DiskSecurityEntry> = state
        .fs_snapshot
        .usb_posture
        .as_ref()
        .map(|u| select_display_drives(&u.drives).into_iter().cloned().collect())
        .unwrap_or_default();
    let has_removable = state
        .fs_snapshot
        .usb_posture
        .as_ref()
        .is_some_and(|u| u.drives.iter().any(|d| d.is_removable));
    let drive_row_h = dip(dpi, 28);
    let drives_body_h = if display_drives.is_empty() {
        dip(dpi, 24)
    } else {
        let n = display_drives.len() as i32;
        n * drive_row_h + (n - 1) * row_gap
    };
    let no_usb_hint_h = if state.fs_snapshot.usb_posture.is_some() && !has_removable {
        dip(dpi, 22)
    } else {
        0
    };
    let card3_h = dip(dpi, 68) + drives_body_h + no_usb_hint_h + dip(dpi, 8);

    let total_nat_h = card1_h + gap + card2_h + gap + card3_h + dip(dpi, 2);
    let max_scroll = (total_nat_h - area.height()).max(0);
    state.max_scroll = max_scroll;
    state.scroll = state.scroll.clamp(0, max_scroll);

    let sb_gutter = if max_scroll > 0 { dip(dpi, 10) } else { 0 };
    let clip_rc = Rect::new(
        area.left,
        area.top,
        (area.width() - sb_gutter).max(200),
        area.height(),
    );
    let clip_rgn = unsafe { CreateRectRgn(clip_rc.left, clip_rc.top, clip_rc.right, clip_rc.bottom) };
    if clip_rgn != 0 {
        unsafe {
            let _ = SelectClipRgn(hdc, clip_rgn);
        }
    }
    let hits_start = hits.len();
    let tips_start = tips.len();
    let mut cur_y = area.top - state.scroll;
    let inner_w = clip_rc.width() - pad * 2;

    // ---- Card 1: Metadata Stripper & Honest File Shredder ----
    let c1_rc = Rect::new(clip_rc.left, cur_y, clip_rc.width(), card1_h);
    draw_round_box(hdc, c1_rc, p.surface, p.border, rad);
    draw_top_specular(hdc, c1_rc, p.specular, rad);

    let c1_hint = tr(
        lang,
        "EXIF / GPS / PNG / ADS · PDF/Office/MP4",
        "EXIF / GPS / PNG / ADS · PDF/Office/MP4",
    );
    let c1_hint_w = (measure_text_width(hdc, f_mono_s, c1_hint) + dip(dpi, 10))
        .min((c1_rc.width() * 44) / 100);
    draw_text(
        hdc,
        f_mono_s,
        p.muted,
        c1_hint,
        Rect::new(
            c1_rc.right - pad - c1_hint_w,
            c1_rc.top + dip(dpi, 8),
            c1_hint_w,
            dip(dpi, 20),
        ),
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
    );
    draw_heading_with_tip(
        hdc,
        canvas,
        f_sub,
        p,
        dpi,
        hover_pt,
        c1_rc.left + pad,
        c1_rc.top + dip(dpi, 8),
        (c1_rc.width() - pad * 2 - c1_hint_w - dip(dpi, 10)).max(120),
        dip(dpi, 20),
        tr(lang, "Очистка метаданных и Шредер файлов", "Metadata Stripper & File Shredder"),
        TipKey::MetadataStrip,
        tips,
    );

    let row1_y = c1_rc.top + dip(dpi, 32);
    let row1_h = dip(dpi, 30);
    let btn_gap = dip(dpi, 6);
    let has_path = !state.fs_target_path.trim().is_empty();
    let busy = state.fs_busy;

    let shred_lbl = tr(lang, "Шредер", "Shred");
    let strip_lbl = if busy {
        tr(lang, "Очистка...", "Working...")
    } else {
        tr(lang, "Убрать метаданные", "Strip Metadata")
    };
    let paste_lbl = tr(lang, "Вставить", "Paste");

    let shred_w = (measure_text_width(hdc, f_small, shred_lbl) + dip(dpi, 22)).max(dip(dpi, 86));
    let strip_w = (measure_text_width(hdc, f_small, strip_lbl) + dip(dpi, 22)).max(dip(dpi, 138));
    let paste_w = (measure_text_width(hdc, f_small, paste_lbl) + dip(dpi, 20)).max(dip(dpi, 84));

    let shred_rc = Rect::new(c1_rc.right - pad - shred_w, row1_y, shred_w, row1_h);
    let strip_rc = Rect::new(shred_rc.left - btn_gap - strip_w, row1_y, strip_w, row1_h);
    let paste_rc = Rect::new(strip_rc.left - btn_gap - paste_w, row1_y, paste_w, row1_h);

    let input_w = (paste_rc.left - c1_rc.left - pad - dip(dpi, 8)).max(dip(dpi, 140));
    let input_rc = Rect::new(c1_rc.left + pad, row1_y, input_w, row1_h);
    draw_round_box(
        hdc,
        input_rc,
        p.track,
        if has_path { p.accent } else { p.border },
        dip(dpi, 7),
    );
    let path_display = if state.fs_target_path.is_empty() {
        tr(
            lang,
            "Файл, фото или папка/USB (введите, Ctrl+V или перетащите)...",
            "File, photo, or folder/USB (type, Ctrl+V, or drag & drop)...",
        )
        .to_string()
    } else {
        format!("{}|", state.fs_target_path)
    };
    draw_text(
        hdc,
        f_mono_s,
        if state.fs_target_path.is_empty() {
            p.muted
        } else {
            p.text
        },
        &path_display,
        Rect::new(
            input_rc.left + dip(dpi, 10),
            input_rc.top,
            (input_rc.width() - dip(dpi, 16)).max(40),
            row1_h,
        ),
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
    );

    draw_action_btn(
        hdc,
        f_small,
        p,
        dpi,
        hover_pt,
        paste_rc,
        paste_lbl,
        p.pill_bg,
        p.cyan,
        Some(ToolsAction::FsPastePath),
        hits,
    );
    draw_action_btn(
        hdc,
        f_small,
        p,
        dpi,
        hover_pt,
        strip_rc,
        strip_lbl,
        if has_path && !busy {
            p.accent
        } else {
            p.pill_bg
        },
        if has_path && !busy {
            contrasting_ink(p.accent)
        } else {
            p.muted
        },
        if has_path && !busy {
            Some(ToolsAction::FsSanitizePath)
        } else {
            None
        },
        hits,
    );
    draw_action_btn(
        hdc,
        f_small,
        p,
        dpi,
        hover_pt,
        shred_rc,
        shred_lbl,
        if has_path && !busy { p.coral } else { p.track },
        if has_path && !busy {
            contrasting_ink(p.coral)
        } else {
            p.muted
        },
        if has_path && !busy {
            Some(ToolsAction::RequestShredFile)
        } else {
            None
        },
        hits,
    );
    tips.push(TipZone { rect: strip_rc, key: TipKey::MetadataStrip, is_icon: false });
    tips.push(TipZone { rect: shred_rc, key: TipKey::FileShredder, is_icon: false });

    let res_y = c1_rc.top + dip(dpi, 68);
    if let Some((ref msg, is_err)) = state.fs_last_result {
        let banner_rc = Rect::new(c1_rc.left + pad, res_y, inner_w, res_banner_h);
        let col = if is_err { p.coral } else { p.green };
        draw_round_box(hdc, banner_rc, p.track, col, dip(dpi, 6));
        draw_text(
            hdc,
            f_small,
            if is_err { p.coral } else { p.text },
            msg,
            Rect::new(
                banner_rc.left + dip(dpi, 10),
                banner_rc.top + dip(dpi, 4),
                (banner_rc.width() - dip(dpi, 20)).max(80),
                (banner_rc.height() - dip(dpi, 8)).max(16),
            ),
            DT_LEFT | DT_WORDBREAK | DT_END_ELLIPSIS,
        );
    } else {
        draw_text(
            hdc,
            f_small,
            p.muted,
            tr(
                lang,
                "Файл: без потерь EXIF/GPS/PNG и ADS (+предупреждение PDF/Office/MP4) · Папка/USB: Zone.Id, Thumbs.db, .DS_Store · Шредер: CSPRNG + SSD/TRIM",
                "File: lossless EXIF/GPS/PNG & ADS (+PDF/Office/MP4 warning) · Folder/USB: Zone.Id, Thumbs.db, .DS_Store · Shred: CSPRNG + SSD/TRIM",
            ),
            Rect::new(c1_rc.left + pad, res_y, inner_w, dip(dpi, 20)),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
    }
    cur_y += card1_h + gap;

    // ---- Card 2: Windows Explorer / Filesystem Privacy Traces ----
    let c2_rc = Rect::new(clip_rc.left, cur_y, clip_rc.width(), card2_h);
    draw_round_box(hdc, c2_rc, p.surface, p.border, rad);
    draw_top_specular(hdc, c2_rc, p.specular, rad);

    let total_trace_items: usize = state.fs_snapshot.traces.iter().map(|c| c.item_count).sum();
    let total_trace_bytes: u64 = state.fs_snapshot.traces.iter().map(|c| c.total_bytes).sum();

    let clean_lbl = tr(lang, "Очистить все следы", "Clean All Traces");
    let clean_w = (measure_text_width(hdc, f_small, clean_lbl) + dip(dpi, 22)).max(dip(dpi, 152));
    let clean_rc = Rect::new(
        c2_rc.right - pad - clean_w,
        c2_rc.top + dip(dpi, 8),
        clean_w,
        dip(dpi, 26),
    );
    let can_clean = total_trace_items > 0 && !state.fs_loading && !busy;
    draw_action_btn(
        hdc,
        f_small,
        p,
        dpi,
        hover_pt,
        clean_rc,
        clean_lbl,
        if can_clean { p.warm } else { p.track },
        if can_clean {
            contrasting_ink(p.warm)
        } else {
            p.muted
        },
        if can_clean {
            Some(ToolsAction::RequestCleanFsTraces)
        } else {
            None
        },
        hits,
    );

    let sum_txt = format!(
        "{total_trace_items} {} · {}",
        tr(lang, "эл.", "items"),
        format_size_bilingual(total_trace_bytes, lang)
    );
    let sum_w = (measure_text_width(hdc, f_mono_s, &sum_txt) + dip(dpi, 16)).max(dip(dpi, 108));
    let sum_rc = Rect::new(
        clean_rc.left - dip(dpi, 8) - sum_w,
        c2_rc.top + dip(dpi, 10),
        sum_w,
        dip(dpi, 22),
    );
    let sum_col = if total_trace_items > 0 { p.warm } else { p.green };
    draw_round_box(hdc, sum_rc, p.track, sum_col, dip(dpi, 5));
    draw_text(
        hdc,
        f_mono_s,
        sum_col,
        &sum_txt,
        sum_rc,
        DT_CENTER | DT_VCENTER | DT_SINGLELINE,
    );

    draw_heading_with_tip(
        hdc,
        canvas,
        f_sub,
        p,
        dpi,
        hover_pt,
        c2_rc.left + pad,
        c2_rc.top + dip(dpi, 10),
        (sum_rc.left - c2_rc.left - pad - dip(dpi, 10)).max(120),
        dip(dpi, 22),
        tr(lang, "Следы Windows в файловой системе", "Windows Filesystem Traces"),
        TipKey::FsTraces,
        tips,
    );

    let trace_y = c2_rc.top + dip(dpi, 40);
    if state.fs_snapshot.traces.is_empty() {
        draw_text(
            hdc,
            f_small,
            p.muted,
            if state.fs_loading {
                tr(
                    lang,
                    "Аудит 8 категорий следов Explorer (Recent, Jump Lists, Thumbcache, MRU, MOTW, ShellBags, MountPoints2, RecentDocs)...",
                    "Auditing 8 Explorer trace categories (Recent, Jump Lists, Thumbcache, MRU, MOTW, ShellBags, MountPoints2, RecentDocs)...",
                )
            } else {
                tr(lang, "Нажмите «Обновить» для сканирования следов", "Click Refresh to scan traces")
            },
            Rect::new(c2_rc.left + pad, trace_y, inner_w, dip(dpi, 22)),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
    } else {
        let title_col_w = dip(dpi, 330).min((inner_w * 36) / 100);
        let stat_col_w = dip(dpi, 148);
        for (i, cat) in state.fs_snapshot.traces.iter().enumerate() {
            let ry = trace_y + (i as i32) * (row_h + row_gap);
            let rrc = Rect::new(c2_rc.left + pad, ry, inner_w, row_h);
            draw_round_box(hdc, rrc, p.surface_alt, p.border, dip(dpi, 6));

            let cat_title = match lang {
                Lang::Ru => cat.title_ru,
                Lang::En => cat.title_en,
            };
            draw_text(
                hdc,
                f_small,
                p.text,
                cat_title,
                Rect::new(rrc.left + dip(dpi, 10), rrc.top, title_col_w, row_h),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );

            let nonzero = cat.item_count > 0;
            let badge_col = if nonzero { p.warm } else { p.green };
            let stat_rc = Rect::new(
                rrc.left + dip(dpi, 14) + title_col_w,
                rrc.top + (row_h - dip(dpi, 18)) / 2,
                stat_col_w,
                dip(dpi, 18),
            );
            let stat_lbl = format!(
                "{} · {}",
                cat.item_count,
                format_size_bilingual(cat.total_bytes, lang)
            );
            draw_round_box(hdc, stat_rc, p.track, badge_col, dip(dpi, 4));
            draw_text(
                hdc,
                f_mono_s,
                badge_col,
                &stat_lbl,
                Rect::new(
                    stat_rc.left + dip(dpi, 4),
                    stat_rc.top,
                    (stat_rc.width() - dip(dpi, 8)).max(24),
                    stat_rc.height(),
                ),
                DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );

            let detail_x = stat_rc.right + dip(dpi, 10);
            let detail_localized = localize_trace_detail(cat, lang);
            draw_text(
                hdc,
                f_mono_s,
                p.muted,
                &detail_localized,
                Rect::new(
                    detail_x,
                    rrc.top,
                    (rrc.right - detail_x - dip(dpi, 8)).max(60),
                    row_h,
                ),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
        }
    }
    cur_y += card2_h + gap;

    // ---- Card 3: Disks & Removable USB Security Guard ----
    let c3_rc = Rect::new(clip_rc.left, cur_y, clip_rc.width(), card3_h);
    draw_round_box(hdc, c3_rc, p.surface, p.border, rad);
    draw_top_specular(hdc, c3_rc, p.specular, rad);

    let (ar_hkcu, ar_hklm, wp_on, usbstor_on, usb_hist) = state
        .fs_snapshot
        .usb_posture
        .as_ref()
        .map_or((false, false, false, true, 0), |u| {
            (
                u.autorun_blocked_hkcu,
                u.autorun_blocked_hklm,
                u.usb_write_protect,
                u.usbstor_enabled,
                u.usb_history_count,
            )
        });

    let usbstor_badge = format!(
        "USBSTOR: {} · {}: {usb_hist}",
        if usbstor_on {
            tr(lang, "ВКЛ", "ON")
        } else {
            tr(lang, "БЛОК", "BLOCK")
        },
        tr(lang, "История USB", "USB History"),
    );
    let usbstor_w = (measure_text_width(hdc, f_mono_s, &usbstor_badge) + dip(dpi, 16))
        .min((c3_rc.width() * 44) / 100);
    let usbstor_rc = Rect::new(
        c3_rc.right - pad - usbstor_w,
        c3_rc.top + dip(dpi, 8),
        usbstor_w,
        dip(dpi, 22),
    );
    draw_round_box(
        hdc,
        usbstor_rc,
        p.track,
        if usbstor_on { p.border } else { p.cyan },
        dip(dpi, 5),
    );
    draw_text(
        hdc,
        f_mono_s,
        if usbstor_on { p.muted } else { p.cyan },
        &usbstor_badge,
        Rect::new(
            usbstor_rc.left + dip(dpi, 6),
            usbstor_rc.top,
            (usbstor_rc.width() - dip(dpi, 12)).max(40),
            usbstor_rc.height(),
        ),
        DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
    );

    draw_heading_with_tip(
        hdc,
        canvas,
        f_sub,
        p,
        dpi,
        hover_pt,
        c3_rc.left + pad,
        c3_rc.top + dip(dpi, 9),
        (usbstor_rc.left - c3_rc.left - pad - dip(dpi, 10)).max(120),
        dip(dpi, 20),
        tr(lang, "Безопасность дисков и USB", "Disks & Removable USB Guard"),
        TipKey::UsbAutorun,
        tips,
    );

    // Controls bar: AutoRun USB toggle (honest HKLM policy state) + USB Read-Only toggle
    let ctrl_y = c3_rc.top + dip(dpi, 36);
    let ctrl_h = dip(dpi, 26);
    let ar_policy_locked = ar_hklm && !ar_hkcu;
    let ar_blocked = ar_hkcu || ar_hklm;
    let (ar_lbl, ar_bg, ar_fg, ar_act) = if ar_policy_locked {
        (
            tr(lang, "AutoRun USB: Блок (политика ПК)", "USB AutoRun: Blocked (PC policy)"),
            p.safety_green_bg,
            p.safety_green_fg,
            None,
        )
    } else if ar_blocked {
        (
            tr(lang, "AutoRun USB: БЛОК", "USB AutoRun: BLOCK"),
            p.safety_green_bg,
            p.safety_green_fg,
            Some(ToolsAction::ToggleUsbAutorun),
        )
    } else {
        (
            tr(lang, "AutoRun USB: РАЗР", "USB AutoRun: ALLOW"),
            p.warm,
            contrasting_ink(p.warm),
            Some(ToolsAction::ToggleUsbAutorun),
        )
    };
    let wp_lbl = if wp_on {
        tr(lang, "USB Только чтение: ВКЛ", "USB Read-Only: ON")
    } else {
        tr(lang, "USB Только чтение: ВЫКЛ", "USB Read-Only: OFF")
    };
    let ar_w = (measure_text_width(hdc, f_small, ar_lbl) + dip(dpi, 22)).max(dip(dpi, 160));
    let wp_w = (measure_text_width(hdc, f_small, wp_lbl) + dip(dpi, 22)).max(dip(dpi, 186));
    let ar_rc = Rect::new(c3_rc.left + pad, ctrl_y, ar_w, ctrl_h);
    let wp_rc = Rect::new(ar_rc.right + dip(dpi, 8), ctrl_y, wp_w, ctrl_h);

    draw_action_btn(
        hdc,
        f_small,
        p,
        dpi,
        hover_pt,
        ar_rc,
        ar_lbl,
        ar_bg,
        ar_fg,
        ar_act,
        hits,
    );
    draw_action_btn(
        hdc,
        f_small,
        p,
        dpi,
        hover_pt,
        wp_rc,
        wp_lbl,
        if wp_on { p.cyan } else { p.pill_bg },
        if wp_on { contrasting_ink(p.cyan) } else { p.text },
        Some(ToolsAction::RequestToggleUsbWriteProtect),
        hits,
    );
    tips.push(TipZone { rect: ar_rc, key: TipKey::UsbAutorun, is_icon: false });
    tips.push(TipZone { rect: wp_rc, key: TipKey::UsbReadOnly, is_icon: false });

    let note_x = wp_rc.right + dip(dpi, 10);
    if c3_rc.right - pad - note_x >= dip(dpi, 120) {
        draw_text(
            hdc,
            f_mono_s,
            p.muted,
            tr(
                lang,
                "AutoRun: HKCU (без UAC) · Только чтение: HKLM (Админ)",
                "AutoRun: HKCU (no UAC) · Read-Only: HKLM (Admin)",
            ),
            Rect::new(note_x, ctrl_y, c3_rc.right - pad - note_x, ctrl_h),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
    }

    // Drives list
    let drv_y = c3_rc.top + dip(dpi, 68);
    if display_drives.is_empty() {
        draw_text(
            hdc,
            f_small,
            p.muted,
            if state.fs_loading {
                tr(lang, "Опрос логических дисков и USB...", "Scanning logical drives & USB...")
            } else {
                tr(lang, "Логических дисков не обнаружено", "No logical drives detected")
            },
            Rect::new(c3_rc.left + pad, drv_y, inner_w, dip(dpi, 22)),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
    } else {
        let clean_usb_lbl = tr(lang, "Почистить USB", "Clean USB");
        let scrub_ntfs_lbl = tr(lang, "Очистить журнал NTFS", "Scrub NTFS Journal");
        let eject_lbl = tr(lang, "Извлечь", "Eject");
        let clean_usb_w =
            (measure_text_width(hdc, f_small, clean_usb_lbl) + dip(dpi, 18)).max(dip(dpi, 96));
        let scrub_ntfs_w =
            (measure_text_width(hdc, f_small, scrub_ntfs_lbl) + dip(dpi, 18)).max(dip(dpi, 134));
        let eject_w =
            (measure_text_width(hdc, f_small, eject_lbl) + dip(dpi, 18)).max(dip(dpi, 74));
        let letter_w = dip(dpi, 34);
        let kind_col_w = (display_drives
            .iter()
            .map(|d| measure_text_width(hdc, f_mono_s, localized_drive_kind(&d.drive_kind, lang)))
            .max()
            .unwrap_or(0)
            + dip(dpi, 14))
        .clamp(dip(dpi, 64), dip(dpi, 118));

        for (i, d) in display_drives.iter().enumerate() {
            let ry = drv_y + (i as i32) * (drive_row_h + row_gap);
            let rrc = Rect::new(c3_rc.left + pad, ry, inner_w, drive_row_h);
            draw_round_box(
                hdc,
                rrc,
                p.surface_alt,
                if d.is_removable { p.cyan } else { p.border },
                dip(dpi, 6),
            );

            let chip_y = rrc.top + (drive_row_h - dip(dpi, 20)) / 2;
            let chip_rc = Rect::new(rrc.left + dip(dpi, 5), chip_y, letter_w, dip(dpi, 20));
            let chip_col = if d.is_removable { p.cyan } else { p.accent };
            draw_round_box(hdc, chip_rc, p.track, chip_col, dip(dpi, 4));
            draw_text(
                hdc,
                f_mono_s,
                chip_col,
                &d.letter,
                chip_rc,
                DT_CENTER | DT_VCENTER | DT_SINGLELINE,
            );

            let kind_lbl = localized_drive_kind(&d.drive_kind, lang);
            let kind_rc = Rect::new(
                chip_rc.right + dip(dpi, 6),
                chip_y,
                kind_col_w,
                dip(dpi, 20),
            );
            let (kind_bg, kind_bd, kind_fg) = if d.is_removable {
                if d.drive_kind == "USB SSD" {
                    (p.cyan, p.cyan, contrasting_ink(p.cyan))
                } else {
                    (p.warm, p.warm, contrasting_ink(p.warm))
                }
            } else {
                (p.track, p.border, p.muted)
            };
            draw_round_box(hdc, kind_rc, kind_bg, kind_bd, dip(dpi, 4));
            draw_text(
                hdc,
                f_mono_s,
                kind_fg,
                kind_lbl,
                Rect::new(
                    kind_rc.left + dip(dpi, 4),
                    kind_rc.top,
                    (kind_rc.width() - dip(dpi, 8)).max(24),
                    kind_rc.height(),
                ),
                DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );

            let mut text_right = rrc.right - dip(dpi, 8);
            if d.is_removable
                && let Some(letter_ch) = d.letter.chars().next()
            {
                let btn_y = rrc.top + dip(dpi, 3);
                let btn_h = drive_row_h - dip(dpi, 6);
                let eject_rc = Rect::new(rrc.right - dip(dpi, 5) - eject_w, btn_y, eject_w, btn_h);
                let scrub_rc = Rect::new(
                    eject_rc.left - dip(dpi, 6) - scrub_ntfs_w,
                    btn_y,
                    scrub_ntfs_w,
                    btn_h,
                );
                let clean_rc = Rect::new(
                    scrub_rc.left - dip(dpi, 6) - clean_usb_w,
                    btn_y,
                    clean_usb_w,
                    btn_h,
                );
                draw_action_btn(
                    hdc,
                    f_small,
                    p,
                    dpi,
                    hover_pt,
                    clean_rc,
                    clean_usb_lbl,
                    p.pill_bg,
                    if !busy { p.cyan } else { p.muted },
                    (!busy).then_some(ToolsAction::CleanRemovableDrive(letter_ch)),
                    hits,
                );
                draw_action_btn(
                    hdc,
                    f_small,
                    p,
                    dpi,
                    hover_pt,
                    scrub_rc,
                    scrub_ntfs_lbl,
                    p.pill_bg,
                    if !busy { p.warm } else { p.muted },
                    (!busy).then_some(ToolsAction::RequestSanitizeVolume(letter_ch)),
                    hits,
                );
                tips.push(TipZone { rect: scrub_rc, key: TipKey::NtfsScrub, is_icon: false });
                draw_action_btn(
                    hdc,
                    f_small,
                    p,
                    dpi,
                    hover_pt,
                    eject_rc,
                    eject_lbl,
                    if !busy { p.warm } else { p.track },
                    if !busy {
                        contrasting_ink(p.warm)
                    } else {
                        p.muted
                    },
                    (!busy).then_some(ToolsAction::EjectRemovableDrive(letter_ch)),
                    hits,
                );
                text_right = clean_rc.left - dip(dpi, 8);
            }

            let kind_has_media = matches!(d.drive_kind.as_str(), "USB SSD" | "USB HDD");
            let fs_tag = if d.filesystem.is_empty() {
                "—"
            } else {
                d.filesystem.as_str()
            };
            let cap_str = if d.total_gb > 0.01 {
                let used = (d.total_gb - d.free_gb).max(0.0);
                format!("{used:.0}/{:.0} {}", d.total_gb, tr(lang, "ГБ", "GB"))
            } else {
                "—".to_string()
            };
            let mut parts: Vec<String> = Vec::with_capacity(6);
            if !d.label.trim().is_empty() {
                parts.push(format!("[{}]", d.label.trim()));
            }
            parts.push(fs_tag.to_string());
            if !kind_has_media {
                match d.is_ssd {
                    Some(true) => parts.push("SSD".to_string()),
                    Some(false) => parts.push("HDD".to_string()),
                    None => {}
                }
            }
            parts.push(cap_str);
            parts.push(format!(
                "BitLocker: {}",
                localized_bitlocker(&d.bitlocker_status, lang)
            ));
            if d.read_only_volume {
                parts.push("RO".to_string());
            }
            let info_line = parts.join(" · ");
            let txt_x = kind_rc.right + dip(dpi, 8);
            draw_text(
                hdc,
                f_mono_s,
                p.text,
                &info_line,
                Rect::new(txt_x, rrc.top, (text_right - txt_x).max(60), drive_row_h),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
        }

        if no_usb_hint_h > 0 {
            let hint_y = drv_y + drives_body_h + dip(dpi, 4);
            draw_text(
                hdc,
                f_small,
                p.muted,
                tr(
                    lang,
                    "Подключите флешку / USB SSD для очистки метаданных, санитации NTFS и безопасного извлечения",
                    "Connect a USB flash drive or USB SSD for metadata cleanup, NTFS scrub, and safe eject",
                ),
                Rect::new(c3_rc.left + pad, hint_y, inner_w, dip(dpi, 20)),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
        }
    }

    // Restore clip region and clip scrolled hit & tip zones strictly to viewport
    clip_hits_to_rect(hits, hits_start, clip_rc);
    clip_tips_to_rect(tips, tips_start, clip_rc);
    if clip_rgn != 0 {
        unsafe {
            let _ = SelectClipRgn(hdc, 0);
            let _ = DeleteObject(clip_rgn);
        }
    }
    if max_scroll > 0 {
        let sb_x = area.right - dip(dpi, 6);
        draw_scrollbar(
            hdc,
            Rect::new(sb_x, area.top, dip(dpi, 4), area.height()),
            state.scroll as usize,
            area.height() as usize,
            total_nat_h as usize,
            p.track,
            p.border,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn localize_trace_detail_translates_all_eight_categories_to_russian() {
        let sample = |id: &'static str, count: usize, detail: &str| TraceCategory {
            id,
            title_ru: "",
            title_en: "",
            item_count: count,
            total_bytes: 0,
            detail: detail.into(),
        };
        assert_eq!(
            localize_trace_detail(&sample("recent", 12, "12 .lnk shortcuts in Recent"), Lang::Ru),
            "12 ярлыков .lnk в папке Recent"
        );
        assert_eq!(
            localize_trace_detail(
                &sample("jump_lists", 7, "AutomaticDestinations: 5, CustomDestinations: 2"),
                Lang::Ru
            ),
            "Авто-списки: 5, пользовательские: 2"
        );
        assert_eq!(
            localize_trace_detail(
                &sample("shellbags", 15, "BagMRU: 4 keys / 6 values, Bags: 2 keys / 3 values"),
                Lang::Ru
            ),
            "BagMRU: 4 разд. / 6 знач., Bags: 2 разд. / 3 знач."
        );
        assert_eq!(
            localize_trace_detail(
                &sample("recent_docs", 9, "RecentDocs: 3 subkeys / 6 values"),
                Lang::Ru
            ),
            "RecentDocs: 3 подразделов / 6 значений"
        );
        assert_eq!(
            localize_trace_detail(&sample("recent", 12, "12 .lnk shortcuts in Recent"), Lang::En),
            "12 .lnk shortcuts in Recent"
        );
    }

    fn mk_drive(letter: &str, drive_kind: &str, is_removable: bool) -> DiskSecurityEntry {
        DiskSecurityEntry {
            letter: letter.to_string(),
            drive_kind: drive_kind.to_string(),
            is_removable,
            label: String::new(),
            filesystem: "NTFS".to_string(),
            total_gb: 500.0,
            free_gb: 200.0,
            read_only_volume: false,
            is_ssd: Some(true),
            bitlocker_status: "Unknown".to_string(),
            bus_type: if is_removable { "USB" } else { "NVMe" }.to_string(),
        }
    }

    #[test]
    fn localized_drive_kind_handles_usb_ssd_hdd_and_fixed() {
        assert_eq!(localized_drive_kind("USB SSD", Lang::Ru), "USB SSD");
        assert_eq!(localized_drive_kind("USB SSD", Lang::En), "USB SSD");
        assert_eq!(localized_drive_kind("USB HDD", Lang::Ru), "USB HDD");
        assert_eq!(localized_drive_kind("Removable (USB)", Lang::Ru), "Съёмн. USB");
        assert_eq!(localized_drive_kind("Removable (USB)", Lang::En), "Removable USB");
        assert_eq!(localized_drive_kind("Fixed", Lang::Ru), "Внутр.");
        assert_eq!(localized_drive_kind("Fixed", Lang::En), "Fixed");
    }

    #[test]
    fn select_display_drives_places_removable_usb_ssd_first() {
        let drives = vec![
            mk_drive("C:", "Fixed", false),
            mk_drive("D:", "Fixed", false),
            mk_drive("E:", "Fixed", false),
            mk_drive("F:", "USB SSD", true),
            mk_drive("G:", "Network", false),
        ];
        let ordered = select_display_drives(&drives);
        assert_eq!(ordered.len(), 5);
        assert_eq!(ordered[0].letter, "F:");
        assert_eq!(ordered[0].drive_kind, "USB SSD");
        assert!(ordered[0].is_removable);
        assert_eq!(ordered[1].letter, "C:");
    }

    #[test]
    fn demo_fs_privacy_snapshot_is_100_percent_synthetic_and_privacy_clean() {
        let demo = build_demo_fs_privacy_snapshot();
        assert_eq!(demo.traces.len(), 8);
        let posture = demo.usb_posture.as_ref().expect("demo posture must be present");
        assert!(posture.autorun_blocked_hkcu);
        assert_eq!(posture.drives.len(), 2);

        let c_drive = posture.drives.iter().find(|d| d.letter == "C:").expect("C: drive");
        assert_eq!(c_drive.label, "Windows");
        assert_eq!(c_drive.filesystem, "NTFS");
        assert_eq!(c_drive.is_ssd, Some(true));
        assert_eq!(c_drive.bitlocker_status, "Protected");
        assert!(((c_drive.total_gb - c_drive.free_gb) - 184.0).abs() < 0.01);

        let usb = posture.drives.iter().find(|d| d.letter == "E:").expect("E: USB drive");
        assert!(usb.is_removable);
        assert_eq!(usb.label, "USB Drive");
        assert_eq!(usb.filesystem, "exFAT");
        assert!(((usb.total_gb - usb.free_gb) - 14.0).abs() < 0.01);

        let serialized = format!("{demo:?}").to_ascii_lowercase();
        for forbidden in [
            "google drive",
            "unprotected",
            "administrator",
            "users\\",
            "onedrive",
            "dropbox",
        ] {
            assert!(
                !serialized.contains(forbidden),
                "demo privacy snapshot must never contain personal/sensitive marker `{forbidden}`"
            );
        }
    }
}
