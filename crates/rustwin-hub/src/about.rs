//! Help, Fast Opt-In Updates, Active Hotkeys (<kbd> 2-Column Reference) & About View for `rustwin-hub` (F1 / Ctrl+8).

use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::data::{SettingsState, read_hotkey_bindings};
use crate::gdi::{
    Rect, draw_round_box, draw_scrollbar, draw_text, draw_top_specular, measure_text_width,
};
use crate::i18n::{Lang, format_size_bilingual, tr};
use crate::theme::{Palette, contrasting_ink};
use crate::{DT_CENTER, DT_END_ELLIPSIS, DT_LEFT, DT_RIGHT, DT_SINGLELINE, DT_VCENTER, HitAction, HitZone};
use rustwin_vram::updater::{ReleaseInfo, UpdateScope, validate_allowed_update_url};

/// Opt-in UI state machine for 1-click GitHub Releases updates.
/// Defaults to [`UpdateUiState::Idle`] — ZERO network requests occur until the user clicks.
#[derive(Debug, Clone, Default)]
pub(crate) enum UpdateUiState {
    #[default]
    Idle,
    Checking,
    UpToDate {
        latest: String,
    },
    Available(ReleaseInfo),
    Downloading {
        done: u64,
        total: u64,
        stage: String,
    },
    Launched {
        tag: String,
        sha256_short: String,
    },
    Error(String),
}

pub(crate) struct AboutCtx<'a> {
    pub hdc: isize,
    pub area: Rect,
    pub p: &'a Palette,
    pub dpi: u32,
    pub lang: Lang,
    pub ipc_online: bool,
    pub settings: &'a SettingsState,
    pub update_state: &'a UpdateUiState,
    pub install_scope: UpdateScope,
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

/// Normalizes a release version/tag string into a canonical `vX.Y.Z` badge without double `vv`.
pub(crate) fn format_version_tag(raw: &str) -> String {
    let trimmed = raw.trim();
    let core = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    if core.is_empty() {
        "v?".into()
    } else {
        format!("v{core}")
    }
}

/// Returns a short lowercase prefix (12 hex chars) of a verified SHA-256 digest for UI display.
pub(crate) fn short_sha256(hex: &str) -> String {
    let clean: String = hex
        .trim()
        .chars()
        .filter(char::is_ascii_hexdigit)
        .take(12)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if clean.is_empty() {
        "unknown".into()
    } else {
        clean
    }
}

/// Computes bounded `[0.0, 1.0]` download progress fraction, or `None` when total size is unknown.
pub(crate) fn compute_download_progress(done: u64, total: u64) -> Option<f32> {
    if total == 0 {
        return None;
    }
    let frac = (done.min(total) as f64) / (total as f64);
    Some(frac.clamp(0.0, 1.0) as f32)
}

/// Computes bounded integer download percentage (`0..=100`), or `None` when total size is unknown.
pub(crate) fn download_progress_pct(done: u64, total: u64) -> Option<u32> {
    compute_download_progress(done, total).map(|f| (f * 100.0).round().clamp(0.0, 100.0) as u32)
}

/// Strips control characters, collapses whitespace, and safely truncates single-line UI strings.
pub(crate) fn sanitize_single_line(raw: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut prev_space = true;
    let mut count = 0usize;
    let mut truncated = false;
    for ch in raw.chars() {
        let normalized = if ch.is_control() || ch.is_whitespace() {
            ' '
        } else {
            ch
        };
        if normalized == ' ' {
            if !prev_space {
                if count >= max_chars {
                    truncated = true;
                    break;
                }
                out.push(' ');
                count += 1;
                prev_space = true;
            }
        } else {
            if count >= max_chars {
                truncated = true;
                break;
            }
            out.push(normalized);
            count += 1;
            prev_space = false;
        }
    }
    while out.ends_with(' ') {
        out.pop();
    }
    if truncated {
        if out.chars().count() >= max_chars && max_chars > 1 {
            out.pop();
            while out.ends_with(' ') {
                out.pop();
            }
        }
        out.push('…');
    }
    out
}

/// Converts multi-line Markdown release notes into a concise, safe single-line summary.
pub(crate) fn sanitize_release_notes_line(raw: &str, max_chars: usize) -> String {
    let mut parts: Vec<String> = Vec::new();
    for line in raw.lines() {
        let cleaned = line
            .trim()
            .trim_start_matches(['#', '-', '*', '>', '•', ' '])
            .replace(['`', '\r', '\t'], "");
        let single = sanitize_single_line(&cleaned, max_chars);
        if !single.is_empty() {
            parts.push(single);
            if parts.len() >= 3 {
                break;
            }
        }
    }
    sanitize_single_line(&parts.join(" · "), max_chars)
}

/// Maps `rustwin_vram::updater` progress stage strings to clean bilingual RU/EN status text.
pub(crate) fn localize_update_stage(stage: &str, lang: Lang) -> String {
    let low = stage.trim().to_ascii_lowercase();
    if low.contains("sha256sums") {
        tr(lang, "Загрузка SHA256SUMS.txt...", "Downloading SHA256SUMS.txt...").into()
    } else if low.contains("verifying") {
        tr(lang, "Проверка SHA-256...", "Verifying SHA-256...").into()
    } else if low == "verified" {
        tr(lang, "SHA-256 проверен", "SHA-256 verified").into()
    } else if low.contains("launching") {
        tr(lang, "Перезапуск RustWin...", "Restarting RustWin...").into()
    } else if low.contains("downloading") {
        tr(lang, "Скачивание установщика...", "Downloading installer...").into()
    } else {
        let clean = sanitize_single_line(stage, 80);
        if clean.is_empty() {
            tr(lang, "Загрузка...", "Downloading...").into()
        } else {
            clean
        }
    }
}

/// Strictly validates a browser-openable release page URL using `rustwin_vram::updater::validate_allowed_update_url`.
/// Only exact `https://github.com/ishenbe/rustwin/releases/...` pages are accepted.
pub(crate) fn validate_release_page_url(url: &str) -> Result<String, String> {
    let trimmed = url.trim();
    let (host, _) = validate_allowed_update_url(trimmed)?;
    if host != "github.com" {
        return Err(format!(
            "release page URL must target github.com, rejected host '{host}'"
        ));
    }
    Ok(trimmed.to_string())
}

/// Builds and strictly validates the canonical GitHub release tag URL
/// (`https://github.com/ishenbe/rustwin/releases/tag/<tag>`) for portable installs.
pub(crate) fn portable_release_tag_url(tag: &str) -> Result<String, String> {
    let clean = tag.trim();
    if clean.is_empty()
        || clean.contains(['/', '\\', '?', '#', ' ', '\t', '\r', '\n'])
        || rustwin_vram::updater::parse_semver(clean).is_none()
    {
        return Err(format!("invalid release tag '{clean}'"));
    }
    validate_release_page_url(&format!(
        "https://github.com/ishenbe/rustwin/releases/tag/{clean}"
    ))
}

/// Resolves the primary CTA label and [`HitAction`] when a new release is available.
/// Portable installs never invoke [`HitAction::ApplyUpdateNow`] (which would install a duplicate copy);
/// instead they open the validated GitHub release page via [`HitAction::OpenUpdateUrl`] (`ShellExecuteW`).
pub(crate) fn available_primary_cta(scope: UpdateScope, lang: Lang) -> (&'static str, HitAction) {
    match scope {
        UpdateScope::Portable => (
            tr(lang, "Портативная — открыть релиз", "Portable — Open Release Page"),
            HitAction::OpenUpdateUrl,
        ),
        UpdateScope::User | UpdateScope::Machine => (
            tr(lang, "Обновить и перезапустить", "Update & Restart"),
            HitAction::ApplyUpdateNow,
        ),
    }
}

struct CachedAboutPaths {
    install_dir: String,
    crash_dir: String,
}

fn cached_about_paths() -> &'static CachedAboutPaths {
    static CACHE: OnceLock<CachedAboutPaths> = OnceLock::new();
    CACHE.get_or_init(|| CachedAboutPaths {
        install_dir: rustwin_vram::paths::install_dir().display().to_string(),
        crash_dir: rustwin_vram::crash_guard::crash_dir().display().to_string(),
    })
}

struct CachedHotkeyProbe {
    profile_key: String,
    loaded_at: Instant,
    bindings: Vec<(String, String, bool)>,
}

const HOTKEY_PROBE_CACHE_TTL: Duration = Duration::from_secs(15);

fn load_hotkey_probe_once(hotkeys_profile: &str) -> Vec<(String, String, bool)> {
    let mut bindings = read_hotkey_bindings();
    let profile_off = hotkeys_profile.eq_ignore_ascii_case("off")
        || (bindings.is_empty()
            && std::fs::read_to_string(rustwin_vram::data_dir().join("hotkey-status.tsv"))
                .ok()
                .is_some_and(|raw| raw.lines().any(|l| l.contains("profile=off"))));
    augment_shortcut_docs(&mut bindings, profile_off);
    bindings
}

/// Returns cached hotkey documentation rows so `WM_PAINT` never reads `hotkey-status.tsv`
/// repeatedly on hover, scroll, or window redraws. Refreshes only on first paint, profile change,
/// or after `HOTKEY_PROBE_CACHE_TTL`.
fn cached_hotkey_bindings(hotkeys_profile: &str) -> Vec<(String, String, bool)> {
    static CACHE: OnceLock<Mutex<Option<CachedHotkeyProbe>>> = OnceLock::new();
    let lock = CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(mut guard) = lock.lock() {
        if let Some(entry) = guard.as_ref()
            && entry.profile_key.eq_ignore_ascii_case(hotkeys_profile)
            && entry.loaded_at.elapsed() < HOTKEY_PROBE_CACHE_TTL
        {
            return entry.bindings.clone();
        }
        let fresh = load_hotkey_probe_once(hotkeys_profile);
        *guard = Some(CachedHotkeyProbe {
            profile_key: hotkeys_profile.to_string(),
            loaded_at: Instant::now(),
            bindings: fresh.clone(),
        });
        return fresh;
    }
    load_hotkey_probe_once(hotkeys_profile)
}

fn privacy_guarantee_text(lang: Lang) -> &'static str {
    tr(
        lang,
        "0 фоновой телеметрии · HTTPS + проверка SHA-256 · проверка только по кнопке",
        "0 background telemetry · HTTPS + SHA-256 verified · manual check only",
    )
}

fn scope_label(scope: UpdateScope, lang: Lang) -> &'static str {
    match scope {
        UpdateScope::User => tr(lang, "Пользователь (без UAC)", "User (no UAC)"),
        UpdateScope::Machine => tr(lang, "Система (Program Files / UAC)", "Machine (Program Files / UAC)"),
        UpdateScope::Portable => tr(lang, "Портативная (открыть релиз)", "Portable (manual release)"),
    }
}

/// Formats the primary status headline for any [`UpdateUiState`] variant.
pub(crate) fn format_update_headline(state: &UpdateUiState, lang: Lang) -> String {
    match state {
        UpdateUiState::Idle => privacy_guarantee_text(lang).into(),
        UpdateUiState::Checking => tr(
            lang,
            "Проверка GitHub Releases...",
            "Checking GitHub Releases...",
        )
        .into(),
        UpdateUiState::UpToDate { latest } => {
            let tag = format_version_tag(latest);
            if lang == Lang::Ru {
                format!("Установлена последняя версия ({tag})")
            } else {
                format!("You are up to date ({tag})")
            }
        }
        UpdateUiState::Available(info) => {
            let tag = format_version_tag(if info.latest_tag.is_empty() {
                &info.latest_version
            } else {
                &info.latest_tag
            });
            if info.setup_asset_size > 0 {
                let sz = format_size_bilingual(info.setup_asset_size, lang);
                if lang == Lang::Ru {
                    format!("Доступна новая версия {tag} (~{sz})")
                } else {
                    format!("New version {tag} available (~{sz})")
                }
            } else if lang == Lang::Ru {
                format!("Доступна новая версия {tag}")
            } else {
                format!("New version {tag} available")
            }
        }
        UpdateUiState::Downloading { done, total, stage } => {
            let st = localize_update_stage(stage, lang);
            if *total > 0 && *done > 0 {
                let pct = download_progress_pct(*done, *total).unwrap_or(0);
                format!(
                    "{st} · {pct}% ({} / {})",
                    format_size_bilingual(*done, lang),
                    format_size_bilingual(*total, lang)
                )
            } else {
                st
            }
        }
        UpdateUiState::Launched { tag, .. } => {
            let vtag = format_version_tag(tag);
            if lang == Lang::Ru {
                format!("Обновление {vtag} проверено (SHA-256 OK) и запущено")
            } else {
                format!("Update {vtag} verified (SHA-256 OK) and launched")
            }
        }
        UpdateUiState::Error(err) => {
            let clean = sanitize_single_line(err, 150);
            let msg = if clean.is_empty() {
                tr(lang, "неизвестная ошибка сети или проверки", "unknown network or verification error")
            } else {
                clean.as_str()
            };
            if lang == Lang::Ru {
                format!("Ошибка обновления: {msg}")
            } else {
                format!("Update error: {msg}")
            }
        }
    }
}

/// Formats the compact right-side progress indicator during [`UpdateUiState::Downloading`].
pub(crate) fn format_update_progress_badge(done: u64, total: u64, lang: Lang) -> String {
    if let Some(pct) = download_progress_pct(done, total) {
        format!(
            "{pct}% · {} / {}",
            format_size_bilingual(done, lang),
            format_size_bilingual(total, lang)
        )
    } else if done > 0 {
        format_size_bilingual(done, lang)
    } else {
        tr(lang, "Подготовка...", "Preparing...").into()
    }
}

/// Returns a footer toast `(message, is_err)` for terminal updater state transitions.
pub(crate) fn format_update_toast(state: &UpdateUiState, lang: Lang) -> Option<(String, bool)> {
    match state {
        UpdateUiState::UpToDate { .. }
        | UpdateUiState::Available(_)
        | UpdateUiState::Launched { .. } => Some((format_update_headline(state, lang), false)),
        UpdateUiState::Error(_) => Some((format_update_headline(state, lang), true)),
        UpdateUiState::Idle | UpdateUiState::Checking | UpdateUiState::Downloading { .. } => None,
    }
}

struct AboutBtnStyle {
    bg: u32,
    hover_bg: u32,
    border: u32,
    hover_border: u32,
    fg: u32,
}

fn draw_about_btn(
    ctx: &mut AboutCtx<'_>,
    rc: Rect,
    label: &str,
    style: AboutBtnStyle,
    action: HitAction,
) {
    let hov = rc.contains(ctx.hover_pt.0, ctx.hover_pt.1);
    draw_round_box(
        ctx.hdc,
        rc,
        if hov { style.hover_bg } else { style.bg },
        if hov { style.hover_border } else { style.border },
        dip(ctx.dpi, 8),
    );
    let pad_x = dip(ctx.dpi, 6);
    let txt_rc = Rect::new(
        rc.left + pad_x,
        rc.top,
        (rc.width() - pad_x * 2).max(16),
        rc.height(),
    );
    draw_text(
        ctx.hdc,
        ctx.f_small,
        style.fg,
        label,
        txt_rc,
        DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
    );
    ctx.hits.push(HitZone { rect: rc, action });
}

fn draw_status_pill(ctx: &AboutCtx<'_>, rc: Rect, label: &str, border: u32, fg: u32) {
    draw_round_box(ctx.hdc, rc, ctx.p.track, border, dip(ctx.dpi, 8));
    draw_text(
        ctx.hdc,
        ctx.f_mono_s,
        fg,
        label,
        rc,
        DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
    );
}

fn paint_updater_card(ctx: &mut AboutCtx<'_>, top: i32, version: &str) -> Rect {
    let hdc = ctx.hdc;
    let p = ctx.p;
    let dpi = ctx.dpi;
    let lang = ctx.lang;
    let ip = dip(dpi, 18);

    let upd_h = match ctx.update_state {
        UpdateUiState::Available(_) => dip(dpi, 122),
        UpdateUiState::Downloading { .. } => dip(dpi, 114),
        UpdateUiState::Idle
        | UpdateUiState::Checking
        | UpdateUiState::UpToDate { .. }
        | UpdateUiState::Launched { .. }
        | UpdateUiState::Error(_) => dip(dpi, 102),
    };
    let upd_rc = Rect::new(ctx.area.left, top, ctx.area.width(), upd_h);

    let (card_bg, card_border, rail_col) = match ctx.update_state {
        UpdateUiState::Available(_) => (p.selected, p.warm, Some(p.warm)),
        UpdateUiState::Downloading { .. } => (p.surface, p.warm, Some(p.warm)),
        UpdateUiState::UpToDate { .. } | UpdateUiState::Launched { .. } => {
            (p.surface, p.green, Some(p.green))
        }
        UpdateUiState::Error(_) => (p.surface, p.coral, Some(p.coral)),
        UpdateUiState::Idle | UpdateUiState::Checking => (p.surface, p.border, None),
    };

    draw_round_box(hdc, upd_rc, card_bg, card_border, dip(dpi, 12));
    if rail_col.is_none() {
        draw_top_specular(hdc, upd_rc, p.specular, dip(dpi, 12));
    }
    if let Some(rc_col) = rail_col {
        let rail = Rect::new(
            upd_rc.left + dip(dpi, 4),
            upd_rc.top + dip(dpi, 10),
            dip(dpi, 4).max(3),
            upd_h - dip(dpi, 20),
        );
        draw_round_box(hdc, rail, rc_col, rc_col, dip(dpi, 2));
    }

    // Row 1: Card Title + Right-Aligned Controls (right edge reserved first -> zero overlap!)
    let hdr_y = upd_rc.top + dip(dpi, 12);
    let btn_h = dip(dpi, 28);
    let mut right_edge = upd_rc.right - ip;

    match ctx.update_state {
        UpdateUiState::Idle => {
            let lbl = tr(lang, "Проверить обновления", "Check for Updates");
            let bw = (measure_text_width(hdc, ctx.f_small, lbl) + dip(dpi, 26))
                .max(dip(dpi, 152));
            let brc = Rect::new(right_edge - bw, hdr_y, bw, btn_h);
            draw_about_btn(
                ctx,
                brc,
                lbl,
                AboutBtnStyle {
                    bg: p.pill_bg,
                    hover_bg: p.hover,
                    border: p.accent,
                    hover_border: p.accent,
                    fg: p.accent,
                },
                HitAction::CheckUpdatesOnline,
            );
            right_edge = brc.left - dip(dpi, 10);
        }
        UpdateUiState::Checking => {
            let lbl = tr(lang, "Проверка...", "Checking...");
            let pw = (measure_text_width(hdc, ctx.f_mono_s, lbl) + dip(dpi, 22))
                .max(dip(dpi, 104));
            let prc = Rect::new(right_edge - pw, hdr_y, pw, btn_h);
            draw_status_pill(ctx, prc, lbl, p.border, p.accent);
            right_edge = prc.left - dip(dpi, 10);
        }
        UpdateUiState::UpToDate { .. } => {
            let lbl = tr(lang, "Проверить снова", "Check Again");
            let bw = (measure_text_width(hdc, ctx.f_small, lbl) + dip(dpi, 24))
                .max(dip(dpi, 128));
            let brc = Rect::new(right_edge - bw, hdr_y, bw, btn_h);
            draw_about_btn(
                ctx,
                brc,
                lbl,
                AboutBtnStyle {
                    bg: p.pill_bg,
                    hover_bg: p.hover,
                    border: p.border,
                    hover_border: p.accent,
                    fg: p.text,
                },
                HitAction::CheckUpdatesOnline,
            );
            right_edge = brc.left - dip(dpi, 10);
        }
        UpdateUiState::Available(_) => {
            let (cta_lbl, cta_action) = available_primary_cta(ctx.install_scope, lang);
            if ctx.install_scope == UpdateScope::Portable {
                // Portable mode: single primary action opens the validated GitHub release page
                // (`ShellExecuteW` via `HitAction::OpenUpdateUrl`) instead of installing a duplicate copy.
                let bw = (measure_text_width(hdc, ctx.f_small, cta_lbl) + dip(dpi, 26))
                    .max(dip(dpi, 196));
                let brc = Rect::new(right_edge - bw, hdr_y, bw, btn_h);
                draw_about_btn(
                    ctx,
                    brc,
                    cta_lbl,
                    AboutBtnStyle {
                        bg: p.warm,
                        hover_bg: p.accent,
                        border: p.warm,
                        hover_border: p.text,
                        fg: contrasting_ink(p.warm),
                    },
                    cta_action,
                );
                right_edge = brc.left - dip(dpi, 10);
            } else {
                let gh_lbl = tr(lang, "Открыть GitHub", "Open GitHub");
                let gh_w = (measure_text_width(hdc, ctx.f_small, gh_lbl) + dip(dpi, 22))
                    .max(dip(dpi, 118));
                let gh_rc = Rect::new(right_edge - gh_w, hdr_y, gh_w, btn_h);
                draw_about_btn(
                    ctx,
                    gh_rc,
                    gh_lbl,
                    AboutBtnStyle {
                        bg: p.pill_bg,
                        hover_bg: p.hover,
                        border: p.border,
                        hover_border: p.accent,
                        fg: p.cyan,
                    },
                    HitAction::OpenUpdateUrl,
                );
                right_edge = gh_rc.left - dip(dpi, 8);

                let upd_w = (measure_text_width(hdc, ctx.f_small, cta_lbl) + dip(dpi, 26))
                    .max(dip(dpi, 184));
                let u_rc = Rect::new(right_edge - upd_w, hdr_y, upd_w, btn_h);
                draw_about_btn(
                    ctx,
                    u_rc,
                    cta_lbl,
                    AboutBtnStyle {
                        bg: p.accent,
                        hover_bg: p.warm,
                        border: p.accent,
                        hover_border: p.text,
                        fg: p.accent_ink,
                    },
                    cta_action,
                );
                right_edge = u_rc.left - dip(dpi, 10);
            }
        }
        UpdateUiState::Downloading { done, total, .. } => {
            let badge = format_update_progress_badge(*done, *total, lang);
            let bw = (measure_text_width(hdc, ctx.f_mono_s, &badge) + dip(dpi, 12))
                .max(dip(dpi, 120));
            let brc = Rect::new(right_edge - bw, hdr_y, bw, btn_h);
            draw_text(
                hdc,
                ctx.f_mono_s,
                p.warm,
                &badge,
                brc,
                DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            right_edge = brc.left - dip(dpi, 10);
        }
        UpdateUiState::Launched { .. } => {
            let lbl = "SHA-256 OK";
            let pw = (measure_text_width(hdc, ctx.f_mono_s, lbl) + dip(dpi, 22))
                .max(dip(dpi, 96));
            let prc = Rect::new(right_edge - pw, hdr_y, pw, btn_h);
            draw_status_pill(ctx, prc, lbl, p.green, p.green);
            right_edge = prc.left - dip(dpi, 10);
        }
        UpdateUiState::Error(_) => {
            let lbl = tr(lang, "Повторить", "Retry");
            let bw = (measure_text_width(hdc, ctx.f_small, lbl) + dip(dpi, 26))
                .max(dip(dpi, 98));
            let brc = Rect::new(right_edge - bw, hdr_y, bw, btn_h);
            draw_about_btn(
                ctx,
                brc,
                lbl,
                AboutBtnStyle {
                    bg: p.pill_bg,
                    hover_bg: p.hover,
                    border: p.coral,
                    hover_border: p.coral,
                    fg: p.coral,
                },
                HitAction::CheckUpdatesOnline,
            );
            right_edge = brc.left - dip(dpi, 10);
        }
    }

    let title_w = (right_edge - (upd_rc.left + ip)).max(dip(dpi, 120));
    draw_text(
        hdc,
        ctx.f_title,
        p.text,
        tr(lang, "Быстрые обновления (по желанию)", "Fast Updates (Opt-In)"),
        Rect::new(upd_rc.left + ip, hdr_y, title_w, btn_h),
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
    );

    let full_w = (upd_rc.width() - ip * 2).max(dip(dpi, 120));
    let headline = format_update_headline(ctx.update_state, lang);

    match ctx.update_state {
        UpdateUiState::Idle => {
            draw_text(
                hdc,
                ctx.f_small,
                p.muted,
                &headline,
                Rect::new(upd_rc.left + ip, upd_rc.top + dip(dpi, 46), full_w, dip(dpi, 20)),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            let cli_hint = if ctx.install_scope == UpdateScope::Portable {
                "rustwin update --check-online"
            } else {
                "rustwin update --check-online / --apply"
            };
            let sub_cli = format!(
                "{}: v{version} · {}: {} · CLI: {cli_hint}",
                tr(lang, "Текущая", "Current"),
                tr(lang, "Установка", "Scope"),
                scope_label(ctx.install_scope, lang),
            );
            draw_text(
                hdc,
                ctx.f_mono_s,
                p.muted,
                &sub_cli,
                Rect::new(upd_rc.left + ip, upd_rc.top + dip(dpi, 70), full_w, dip(dpi, 20)),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
        }
        UpdateUiState::Checking => {
            draw_text(
                hdc,
                ctx.f_body,
                p.accent,
                &headline,
                Rect::new(upd_rc.left + ip, upd_rc.top + dip(dpi, 45), full_w, dip(dpi, 22)),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            draw_text(
                hdc,
                ctx.f_small,
                p.muted,
                privacy_guarantee_text(lang),
                Rect::new(upd_rc.left + ip, upd_rc.top + dip(dpi, 70), full_w, dip(dpi, 20)),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
        }
        UpdateUiState::UpToDate { .. } => {
            draw_text(
                hdc,
                ctx.f_body,
                p.green,
                &headline,
                Rect::new(upd_rc.left + ip, upd_rc.top + dip(dpi, 45), full_w, dip(dpi, 22)),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            draw_text(
                hdc,
                ctx.f_small,
                p.muted,
                privacy_guarantee_text(lang),
                Rect::new(upd_rc.left + ip, upd_rc.top + dip(dpi, 70), full_w, dip(dpi, 20)),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
        }
        UpdateUiState::Available(info) => {
            draw_text(
                hdc,
                ctx.f_body,
                p.warm,
                &headline,
                Rect::new(upd_rc.left + ip, upd_rc.top + dip(dpi, 44), full_w, dip(dpi, 22)),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            let notes = sanitize_release_notes_line(&info.notes_summary, 150);
            let notes_line = if ctx.install_scope == UpdateScope::Portable && notes.is_empty() {
                let rel_url = portable_release_tag_url(&info.latest_tag)
                    .unwrap_or_else(|_| info.html_url.clone());
                format!(
                    "{}: {} · {rel_url}",
                    tr(lang, "Установка", "Scope"),
                    scope_label(ctx.install_scope, lang),
                )
            } else if notes.is_empty() {
                format!(
                    "{}: {} · {}: {}",
                    tr(lang, "Пакет", "Installer"),
                    info.setup_asset_name,
                    tr(lang, "Установка", "Scope"),
                    scope_label(ctx.install_scope, lang),
                )
            } else {
                notes
            };
            draw_text(
                hdc,
                ctx.f_small,
                p.text,
                &notes_line,
                Rect::new(upd_rc.left + ip, upd_rc.top + dip(dpi, 68), full_w, dip(dpi, 20)),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            draw_text(
                hdc,
                ctx.f_small,
                p.muted,
                privacy_guarantee_text(lang),
                Rect::new(upd_rc.left + ip, upd_rc.top + dip(dpi, 91), full_w, dip(dpi, 20)),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
        }
        UpdateUiState::Downloading { done, total, stage } => {
            let low = stage.to_ascii_lowercase();
            let step_trail = if low.contains("launching") {
                tr(
                    lang,
                    "1. Скачивание ✓  →  2. Проверка SHA-256 ✓  →  3. Перезапуск RustWin...",
                    "1. Download ✓  →  2. SHA-256 Verify ✓  →  3. Restarting RustWin...",
                )
            } else if low.contains("verif") || low == "verified" {
                tr(
                    lang,
                    "1. Скачивание ✓  →  2. Проверка SHA-256...  →  3. Перезапуск RustWin",
                    "1. Download ✓  →  2. SHA-256 Verify...  →  3. Restart RustWin",
                )
            } else {
                tr(
                    lang,
                    "1. Скачивание...  →  2. Проверка SHA-256  →  3. Перезапуск RustWin",
                    "1. Download...  →  2. SHA-256 Verify  →  3. Restart RustWin",
                )
            };
            draw_text(
                hdc,
                ctx.f_small,
                p.text,
                &headline,
                Rect::new(upd_rc.left + ip, upd_rc.top + dip(dpi, 43), full_w, dip(dpi, 20)),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            let bar_h = dip(dpi, 10).max(6);
            let bar_rc = Rect::new(upd_rc.left + ip, upd_rc.top + dip(dpi, 68), full_w, bar_h);
            draw_round_box(hdc, bar_rc, p.track, p.border, bar_h / 2);
            if let Some(frac) = compute_download_progress(*done, *total) {
                let raw_w = ((bar_rc.width() as f32) * frac).round() as i32;
                if raw_w > 0 {
                    let fill_w = raw_w.clamp(bar_h, bar_rc.width());
                    draw_round_box(
                        hdc,
                        Rect::new(bar_rc.left, bar_rc.top, fill_w, bar_h),
                        p.accent,
                        p.accent,
                        bar_h / 2,
                    );
                }
            } else {
                let ind_w = (bar_rc.width() / 5).clamp(bar_h * 2, bar_rc.width());
                draw_round_box(
                    hdc,
                    Rect::new(bar_rc.left, bar_rc.top, ind_w, bar_h),
                    p.accent,
                    p.accent,
                    bar_h / 2,
                );
            }
            draw_text(
                hdc,
                ctx.f_mono_s,
                p.muted,
                step_trail,
                Rect::new(upd_rc.left + ip, upd_rc.top + dip(dpi, 85), full_w, dip(dpi, 20)),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
        }
        UpdateUiState::Launched { sha256_short, .. } => {
            draw_text(
                hdc,
                ctx.f_body,
                p.green,
                &headline,
                Rect::new(upd_rc.left + ip, upd_rc.top + dip(dpi, 45), full_w, dip(dpi, 22)),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            let detail = format!(
                "SHA-256: {}… · {}",
                short_sha256(sha256_short),
                privacy_guarantee_text(lang),
            );
            draw_text(
                hdc,
                ctx.f_mono_s,
                p.muted,
                &detail,
                Rect::new(upd_rc.left + ip, upd_rc.top + dip(dpi, 70), full_w, dip(dpi, 20)),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
        }
        UpdateUiState::Error(_) => {
            draw_text(
                hdc,
                ctx.f_small,
                p.coral,
                &headline,
                Rect::new(upd_rc.left + ip, upd_rc.top + dip(dpi, 46), full_w, dip(dpi, 20)),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            draw_text(
                hdc,
                ctx.f_small,
                p.muted,
                privacy_guarantee_text(lang),
                Rect::new(upd_rc.left + ip, upd_rc.top + dip(dpi, 70), full_w, dip(dpi, 20)),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
        }
    }

    upd_rc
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
            ("snip_editor".into(), "PrintScreen / Win+Shift+Alt+S (Snip & Annotate)".into(), true),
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
        if !has_needle(bindings, "snip") {
            bindings.push(("snip_editor".into(), "PrintScreen / Win+Shift+Alt+S (Snip & Annotate)".into(), true));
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
    let gap = dip(dpi, 10);
    let ip = dip(dpi, 18);

    // 1. Top Card: Version, License, Safety Guarantees & Diagnostics Paths
    let top_h = dip(dpi, 174);
    let top_rc = Rect::new(area.left, area.top, area.width(), top_h);
    draw_round_box(hdc, top_rc, p.surface, p.border, dip(dpi, 12));
    draw_top_specular(hdc, top_rc, p.specular, dip(dpi, 12));

    let elevated = rustwin_vram::nt_basis::is_process_elevated();
    let ipc_ok = ctx.ipc_online;
    let version = env!("CARGO_PKG_VERSION");

    let mut y = top_rc.top + dip(dpi, 12);
    let log_btn_lbl = tr(lang, "Папка логов / крашей", "Open Crash / Data Dir");
    let log_btn_w = (measure_text_width(hdc, ctx.f_small, log_btn_lbl) + dip(dpi, 24))
        .max(dip(dpi, 176));
    let btn_rc = Rect::new(
        top_rc.right - ip - log_btn_w,
        y,
        log_btn_w,
        dip(dpi, 28),
    );
    draw_about_btn(
        ctx,
        btn_rc,
        log_btn_lbl,
        AboutBtnStyle {
            bg: p.pill_bg,
            hover_bg: p.hover,
            border: p.border,
            hover_border: p.accent,
            fg: p.cyan,
        },
        HitAction::OpenDataDir,
    );
    let mut settings_left = btn_rc.left;
    for (label, action) in [
        (tr(lang, "Импорт настроек", "Import settings"), HitAction::ImportSettings),
        (tr(lang, "Экспорт настроек", "Export settings"), HitAction::ExportSettings),
    ] {
        let w = measure_text_width(hdc, ctx.f_small, label) + dip(dpi, 24);
        let rc = Rect::new(settings_left - dip(dpi, 8) - w, y, w, dip(dpi, 28));
        draw_about_btn(
            ctx,
            rc,
            label,
            AboutBtnStyle {
                bg: p.pill_bg,
                hover_bg: p.hover,
                border: p.border,
                hover_border: p.accent,
                fg: p.cyan,
            },
            action,
        );
        settings_left = rc.left;
    }
    draw_text(
        hdc,
        ctx.f_title,
        p.text,
        &format!(
            "RustWin OS v{version} · {}",
            tr(lang, "Справка, хоткеи и лицензия", "About, Hotkeys & License")
        ),
        Rect::new(
            top_rc.left + ip,
            y,
            (settings_left - (top_rc.left + ip) - dip(dpi, 12)).max(dip(dpi, 120)),
            dip(dpi, 28),
        ),
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
    );

    y += dip(dpi, 34);

    let cached_paths = cached_about_paths();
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
            cached_paths.install_dir.clone(),
        ),
        (
            tr(lang, "Локальные логи / дамп:", "Crash & Journal Dir:"),
            cached_paths.crash_dir.clone(),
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
    ];

    let lbl_w = dip(dpi, 192);
    let val_x = top_rc.left + ip + lbl_w + dip(dpi, 6);
    let val_w = (top_rc.right - ip - val_x).max(dip(dpi, 120));
    for (k, v) in info_rows {
        draw_text(
            hdc,
            ctx.f_small,
            p.muted,
            k,
            Rect::new(top_rc.left + ip, y, lbl_w, dip(dpi, 22)),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        draw_text(
            hdc,
            ctx.f_mono_s,
            p.text,
            &v,
            Rect::new(val_x, y, val_w, dip(dpi, 22)),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        y += dip(dpi, 24);
    }

    // 2. Middle Card: Opt-In 1-Click Fast Updater (0 background telemetry, HTTPS + SHA-256)
    let upd_rc = paint_updater_card(ctx, top_rc.bottom + gap, version);

    // 3. Bottom Card: 2-Column <kbd> Hotkeys Reference with Human Descriptions
    let hk_top = upd_rc.bottom + gap;
    let hk_h = (area.bottom - hk_top).max(dip(dpi, 140));
    let hk_rc = Rect::new(area.left, hk_top, area.width(), hk_h);
    draw_round_box(hdc, hk_rc, p.surface, p.border, dip(dpi, 12));
    draw_top_specular(hdc, hk_rc, p.specular, dip(dpi, 12));

    let bindings = cached_hotkey_bindings(&ctx.settings.hotkeys_profile);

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

        let (k4, d4) = split_chord_and_desc("snip_editor", "PrintScreen / Win+Shift+Alt+S (Snip & Annotate)", Lang::En);
        assert_eq!(k4, "PrintScreen / Win+Shift+Alt+S");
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
        assert!(docs.iter().any(|(_, c, _)| c.contains("PrintScreen / Win+Shift+Alt+S")));
        assert!(docs.iter().all(|(_, c, _)| !c.contains("Ctrl+Shift+S")));
        assert!(docs.iter().any(|(_, c, _)| c.contains("Win+Ctrl+T") && c.contains("Win+Alt+T")));
        assert!(docs.iter().any(|(_, c, _)| c.contains("Scratchpad")));
        assert!(docs.iter().any(|(_, c, _)| c.contains("Plain Paste")));
    }

    fn sample_release_info() -> ReleaseInfo {
        ReleaseInfo {
            current_version: "2.1.0".into(),
            latest_tag: "v2.2.0".into(),
            latest_version: "2.2.0".into(),
            update_available: true,
            html_url: "https://github.com/ishenbe/rustwin/releases/tag/v2.2.0".into(),
            setup_asset_name: "RustWin-Setup-v2.2.0-win64.exe".into(),
            setup_asset_url: "https://github.com/ishenbe/rustwin/releases/download/v2.2.0/RustWin-Setup-v2.2.0-win64.exe".into(),
            setup_asset_size: 5_976_883,
            checksums_asset_url: "https://github.com/ishenbe/rustwin/releases/download/v2.2.0/SHA256SUMS.txt".into(),
            notes_summary: "## Release Highlights\n- Faster Win32 startup\n- Verified SHA-256 updater".into(),
        }
    }

    #[test]
    fn update_ui_state_default_is_idle_and_formats_all_states_bilingually() {
        let idle = UpdateUiState::default();
        assert!(matches!(idle, UpdateUiState::Idle));
        assert!(format_update_headline(&idle, Lang::Ru).contains("0 фоновой телеметрии"));
        assert!(format_update_headline(&idle, Lang::En).contains("0 background telemetry"));
        assert!(format_update_toast(&idle, Lang::En).is_none());

        let checking = UpdateUiState::Checking;
        assert_eq!(
            format_update_headline(&checking, Lang::Ru),
            "Проверка GitHub Releases..."
        );
        assert_eq!(
            format_update_headline(&checking, Lang::En),
            "Checking GitHub Releases..."
        );
        assert!(format_update_toast(&checking, Lang::Ru).is_none());

        let up_to_date = UpdateUiState::UpToDate {
            latest: "v2.1.0".into(),
        };
        assert_eq!(
            format_update_headline(&up_to_date, Lang::Ru),
            "Установлена последняя версия (v2.1.0)"
        );
        assert_eq!(
            format_update_headline(&up_to_date, Lang::En),
            "You are up to date (v2.1.0)"
        );
        assert_eq!(
            format_update_toast(&up_to_date, Lang::En),
            Some(("You are up to date (v2.1.0)".into(), false))
        );

        let avail = UpdateUiState::Available(sample_release_info());
        let ru_avail = format_update_headline(&avail, Lang::Ru);
        let en_avail = format_update_headline(&avail, Lang::En);
        assert!(ru_avail.contains("Доступна новая версия v2.2.0") && ru_avail.contains("5.7 МБ"));
        assert!(en_avail.contains("New version v2.2.0 available") && en_avail.contains("5.7 MB"));
        assert_eq!(format_update_toast(&avail, Lang::Ru).map(|t| t.1), Some(false));

        let dl = UpdateUiState::Downloading {
            done: 2_988_442,
            total: 5_976_883,
            stage: "Downloading installer...".into(),
        };
        let ru_dl = format_update_headline(&dl, Lang::Ru);
        let en_dl = format_update_headline(&dl, Lang::En);
        assert!(ru_dl.contains("Скачивание установщика...") && ru_dl.contains("50%"));
        assert!(en_dl.contains("Downloading installer...") && en_dl.contains("50%"));
        assert!(format_update_toast(&dl, Lang::En).is_none());

        let dl_verify = UpdateUiState::Downloading {
            done: 5_976_883,
            total: 5_976_883,
            stage: "Verifying SHA-256...".into(),
        };
        assert!(format_update_headline(&dl_verify, Lang::Ru).contains("Проверка SHA-256..."));

        let launched = UpdateUiState::Launched {
            tag: "2.2.0".into(),
            sha256_short: "ABCDEF0123456789".into(),
        };
        assert_eq!(
            format_update_headline(&launched, Lang::Ru),
            "Обновление v2.2.0 проверено (SHA-256 OK) и запущено"
        );
        assert_eq!(
            format_update_headline(&launched, Lang::En),
            "Update v2.2.0 verified (SHA-256 OK) and launched"
        );
        assert_eq!(format_update_toast(&launched, Lang::En).map(|t| t.1), Some(false));

        let err = UpdateUiState::Error("timeout\r\nconnecting\tto api.github.com".into());
        let ru_err = format_update_headline(&err, Lang::Ru);
        let en_err = format_update_headline(&err, Lang::En);
        assert_eq!(ru_err, "Ошибка обновления: timeout connecting to api.github.com");
        assert_eq!(en_err, "Update error: timeout connecting to api.github.com");
        assert_eq!(format_update_toast(&err, Lang::En).map(|t| t.1), Some(true));
    }

    #[test]
    fn download_progress_handles_zero_partial_overflow_and_complete() {
        assert_eq!(compute_download_progress(0, 0), None);
        assert_eq!(compute_download_progress(1024, 0), None);
        assert_eq!(download_progress_pct(0, 0), None);
        assert_eq!(format_update_progress_badge(0, 0, Lang::En), "Preparing...");
        assert_eq!(format_update_progress_badge(2048, 0, Lang::En), "2 KB");

        assert_eq!(compute_download_progress(0, 1000), Some(0.0));
        assert_eq!(download_progress_pct(0, 1000), Some(0));

        assert_eq!(download_progress_pct(250, 1000), Some(25));
        assert_eq!(download_progress_pct(500, 1000), Some(50));
        assert_eq!(download_progress_pct(1000, 1000), Some(100));
        // Over-reported bytes clamp cleanly at 1.0 / 100%
        assert_eq!(compute_download_progress(1500, 1000), Some(1.0));
        assert_eq!(download_progress_pct(1500, 1000), Some(100));

        let badge = format_update_progress_badge(2_988_442, 5_976_883, Lang::Ru);
        assert!(badge.starts_with("50% · ") && badge.contains("МБ"));
    }

    #[test]
    fn release_page_url_validation_allows_only_official_github_releases() {
        assert!(
            validate_release_page_url("https://github.com/ishenbe/rustwin/releases/tag/v2.2.0")
                .is_ok()
        );
        assert!(
            validate_release_page_url("https://github.com/ishenbe/rustwin/releases/latest").is_ok()
        );
        // Reject non-HTTPS, non-github.com hosts, wrong repo, traversal, userinfo, non-443 port, fragments
        for bad in [
            "",
            "http://github.com/ishenbe/rustwin/releases/tag/v2.2.0",
            "https://api.github.com/repos/ishenbe/rustwin/releases/latest",
            "https://github.com/evil/rustwin/releases/tag/v2.2.0",
            "https://evil.example/ishenbe/rustwin/releases/tag/v2.2.0",
            "https://user@github.com/ishenbe/rustwin/releases/tag/v2.2.0",
            "https://github.com:8443/ishenbe/rustwin/releases/tag/v2.2.0",
            "https://github.com/ishenbe/rustwin/releases/../blob/main/README.md",
            "https://github.com/ishenbe/rustwin/releases/tag/v2.2.0#frag",
            "javascript:alert(1)",
            "file:///C:/Windows/System32/cmd.exe",
        ] {
            assert!(
                validate_release_page_url(bad).is_err(),
                "URL must be rejected: {bad}"
            );
        }
    }

    #[test]
    fn version_tag_sha256_and_release_notes_sanitization() {
        assert_eq!(format_version_tag("2.2.0"), "v2.2.0");
        assert_eq!(format_version_tag("v2.2.0"), "v2.2.0");
        assert_eq!(format_version_tag("V2.2.0"), "v2.2.0");
        assert_eq!(format_version_tag("  "), "v?");

        assert_eq!(short_sha256("A1B2C3D4E5F699990000"), "a1b2c3d4e5f6");
        assert_eq!(short_sha256("not-hex!"), "e");
        assert_eq!(short_sha256("   "), "unknown");

        let notes = sanitize_release_notes_line(
            "## What's New\n- `rustwin-hub` 1-click updater\n* Verified SHA-256\n- Fourth line ignored",
            120,
        );
        assert_eq!(
            notes,
            "What's New · rustwin-hub 1-click updater · Verified SHA-256"
        );
        let short = sanitize_single_line("abcdefghij", 6);
        assert_eq!(short, "abcde…");
    }

    #[test]
    fn portable_scope_uses_release_page_cta_and_validates_tag_url() {
        let (lbl_en, act_en) = available_primary_cta(UpdateScope::Portable, Lang::En);
        assert_eq!(lbl_en, "Portable — Open Release Page");
        assert!(matches!(act_en, HitAction::OpenUpdateUrl));

        let (lbl_ru, act_ru) = available_primary_cta(UpdateScope::Portable, Lang::Ru);
        assert_eq!(lbl_ru, "Портативная — открыть релиз");
        assert!(matches!(act_ru, HitAction::OpenUpdateUrl));

        let (lbl_user_en, act_user) = available_primary_cta(UpdateScope::User, Lang::En);
        assert_eq!(lbl_user_en, "Update & Restart");
        assert!(matches!(act_user, HitAction::ApplyUpdateNow));
        let (lbl_mach_ru, act_mach) = available_primary_cta(UpdateScope::Machine, Lang::Ru);
        assert_eq!(lbl_mach_ru, "Обновить и перезапустить");
        assert!(matches!(act_mach, HitAction::ApplyUpdateNow));

        assert_eq!(
            portable_release_tag_url("v2.2.0").unwrap(),
            "https://github.com/ishenbe/rustwin/releases/tag/v2.2.0"
        );
        assert!(portable_release_tag_url("../evil").is_err());
        assert!(portable_release_tag_url("v2.2.0?q=1").is_err());
        assert!(portable_release_tag_url("not-a-tag").is_err());
        assert!(scope_label(UpdateScope::Portable, Lang::En).contains("Portable"));
        assert!(scope_label(UpdateScope::Portable, Lang::Ru).contains("Портативная"));

        // Cached probes must be stable across repeat calls without panicking.
        let p1 = cached_about_paths();
        let p2 = cached_about_paths();
        assert_eq!(p1.install_dir, p2.install_dir);
        assert_eq!(p1.crash_dir, p2.crash_dir);
        let h1 = cached_hotkey_bindings("auto");
        let h2 = cached_hotkey_bindings("auto");
        assert_eq!(h1, h2);
    }
}
