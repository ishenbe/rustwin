// SPDX-License-Identifier: Apache-2.0
//! Unified Dream Suite App Store & Background Pack Install Queue for `rustwin-hub`.
//!
//! Powered directly by `rustwin_vram::suite_catalog` (single source of truth shared with
//! `rustwin-setup`):
//! - 0 external crates, 0 bundled installers, 0 telemetry.
//! - Strictly static allowlisted catalog of verified official WinGet packages across 6 packs.
//! - Sequential Medium-IL background pack install queue with live progress tracking,
//!   graceful WinGet-unavailable handling, retry-failed support, and fail-closed validation.

use std::collections::HashSet;

pub use rustwin_vram::suite_catalog::{
    SUITE_CATALOG, SuiteApp, SuitePack, WingetInstallOutcome, apps_in_pack,
    detect_installed_catalog_ids, estimate_total_mb, find_app_by_id, find_app_by_winget_id,
    find_safe_winget_exe, format_est_size, install_suite_app_winget, take_pending_packs,
    uninstall_suite_app_winget,
};
#[cfg(test)]
use rustwin_vram::suite_catalog::matches_installed_entry;

use crate::apps::InstalledApp;
use crate::i18n::{Lang, tr};

/// Concise bilingual filter pill label for the 6-pack bar inside `Apps -> Dream Suite`.
pub fn pack_pill_label(pack: Option<SuitePack>, lang: Lang) -> &'static str {
    match pack {
        None => tr(lang, "Все", "All"),
        Some(SuitePack::CodingLite) => tr(lang, "Код (Лёгкий)", "Coding Lite"),
        Some(SuitePack::CodingHeavy) => tr(lang, "Код (Тяжёлый/VS)", "Coding Heavy"),
        Some(SuitePack::Office) => tr(lang, "Офис", "Office"),
        Some(SuitePack::Creative) => tr(lang, "Креатив", "Creative"),
        Some(SuitePack::GamingHw) => tr(lang, "Игры и Железо", "Gaming & HW"),
        Some(SuitePack::PrivacyBase) => tr(lang, "Приватность", "Privacy"),
    }
}

/// Bilingual WinGet-unavailable message displayed in the Pack Queue banner and toasts.
pub fn winget_unavailable_banner(lang: Lang) -> &'static str {
    tr(
        lang,
        "WinGet (App Installer) не найден — установите App Installer из Microsoft Store или запускайте приложения вручную",
        "WinGet (App Installer) not found — install App Installer from Microsoft Store or run apps manually",
    )
}

/// Computes cached catalog installation IDs from Hub's loaded `InstalledApp` list (intended off-thread).
pub fn compute_installed_catalog_ids(installed_apps: &[InstalledApp]) -> HashSet<&'static str> {
    let pairs: Vec<(String, String)> = installed_apps
        .iter()
        .map(|a| (a.display_name.clone(), a.key_name.clone()))
        .collect();
    detect_installed_catalog_ids(&pairs)
}

/// Fast O(pack) version of [`remaining_pack_defaults`] using the pre-computed off-thread cache.
pub fn remaining_pack_defaults_cached(
    pack: SuitePack,
    installed_ids: &HashSet<&'static str>,
) -> (Vec<&'static str>, u32) {
    let ids: Vec<&'static str> = apps_in_pack(pack)
        .filter(|app| app.default_in_pack && !installed_ids.contains(app.id))
        .map(|app| app.id)
        .collect();
    let mb = estimate_total_mb(&ids);
    (ids, mb)
}

/// Checks whether a catalog app is already present in Hub's loaded `InstalledApp` registry list.
#[cfg(test)]
pub fn is_suite_app_installed(app: &SuiteApp, installed_apps: &[InstalledApp]) -> bool {
    installed_apps
        .iter()
        .any(|inst| matches_installed_entry(app, &inst.display_name, &inst.key_name))
}

/// Strictly looks up an allowlisted catalog app by slug (`SuiteApp::id`) or exact WinGet ID.
pub fn lookup_catalog_app(id_or_winget: &str) -> Option<&'static SuiteApp> {
    find_app_by_id(id_or_winget).or_else(|| find_app_by_winget_id(id_or_winget))
}

/// Validates and deduplicates comma-separated app IDs strictly against `find_app_by_id`.
pub fn parse_allowlisted_pack_csv(csv: &str) -> Vec<&'static str> {
    let mut out = Vec::new();
    let mut seen: HashSet<&'static str> = HashSet::new();
    for tok in csv.split(',') {
        let trimmed = tok.trim();
        if let Some(app) = find_app_by_id(trimmed)
            && seen.insert(app.id)
        {
            out.push(app.id);
        }
    }
    out
}

/// Merges strictly allowlisted app IDs from CLI `--packs` and on-disk `pending-packs.txt`,
/// dropping any unknown IDs fail-closed and preserving deduplicated order.
pub fn merge_allowlisted_pack_ids(cli_ids: &[String], pending_ids: &[String]) -> Vec<&'static str> {
    let mut out = Vec::new();
    let mut seen: HashSet<&'static str> = HashSet::new();
    for raw in cli_ids.iter().chain(pending_ids.iter()) {
        for id in parse_allowlisted_pack_csv(raw) {
            if seen.insert(id) {
                out.push(id);
            }
        }
    }
    out
}

/// Returns the `default_in_pack` app IDs of `pack` that are not yet installed, plus their total MiB.
#[cfg(test)]
pub fn remaining_pack_defaults(
    pack: SuitePack,
    installed_apps: &[InstalledApp],
) -> (Vec<&'static str>, u32) {
    let ids: Vec<&'static str> = apps_in_pack(pack)
        .filter(|app| app.default_in_pack && !is_suite_app_installed(app, installed_apps))
        .map(|app| app.id)
        .collect();
    let mb = estimate_total_mb(&ids);
    (ids, mb)
}

/// Runs a single allowlisted `winget install` or `uninstall` off-thread via `rustwin_vram::suite_catalog`.
pub fn run_winget_single_action(app_id: &str, install: bool, lang: Lang) -> Result<String, String> {
    let Some(app) = lookup_catalog_app(app_id) else {
        return Err(tr(
            lang,
            "Отклонено: пакет не входит в проверенный каталог Dream Suite",
            "Rejected: package ID is not in the curated Dream Suite allowlist",
        )
        .into());
    };
    if install {
        match install_suite_app_winget(app) {
            WingetInstallOutcome::Installed => Ok(format!(
                "{}: {}",
                tr(lang, "Установлено через WinGet", "Installed via WinGet"),
                app.name
            )),
            WingetInstallOutcome::AlreadyInstalled => Ok(format!(
                "{}: {}",
                tr(lang, "Уже установлено", "Already installed"),
                app.name
            )),
            WingetInstallOutcome::WingetUnavailable => Err(winget_unavailable_banner(lang).into()),
            WingetInstallOutcome::Failed(err) => Err(format!("WinGet ({}): {err}", app.name)),
        }
    } else {
        uninstall_suite_app_winget(app).map(|()| {
            format!(
                "{}: {}",
                tr(lang, "Удалено через WinGet", "Uninstalled via WinGet"),
                app.name
            )
        })
    }
}

// ---------------------------------------------------------------------------
// Sequential Background Pack Install Queue State
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PackItemStatus {
    Pending,
    Installing,
    Done,
    Skipped,
    Failed(String),
}

#[derive(Debug, Clone)]
pub struct PackQueueItem {
    pub app: &'static SuiteApp,
    pub status: PackItemStatus,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PackQueueCounts {
    pub total: usize,
    pub done: usize,
    pub skipped: usize,
    pub failed: usize,
    pub pending: usize,
    pub installing: usize,
}

impl PackQueueCounts {
    /// Count of apps resolved successfully (`done + skipped`).
    pub const fn resolved_ok(self) -> usize {
        self.done + self.skipped
    }
}

#[derive(Debug, Clone, Default)]
pub struct PackQueueState {
    pub items: Vec<PackQueueItem>,
    pub running: bool,
    pub cancel_requested: bool,
    pub winget_unavailable: bool,
    pub visible: bool,
}

impl PackQueueState {
    /// Enqueues strictly allowlisted app IDs into the queue.
    /// Already-`Pending`/`Installing` items are not duplicated; previously `Failed` items
    /// are reset to `Pending` so retries reuse the same row cleanly.
    /// Returns the number of newly queued or requeued items.
    pub fn enqueue_ids(&mut self, ids: &[&'static str]) -> usize {
        let mut added = 0usize;
        for &id in ids {
            let Some(app) = find_app_by_id(id) else {
                continue;
            };
            if let Some(existing) = self.items.iter_mut().find(|it| it.app.id == app.id) {
                match existing.status {
                    PackItemStatus::Pending | PackItemStatus::Installing => {}
                    PackItemStatus::Failed(_) | PackItemStatus::Done | PackItemStatus::Skipped => {
                        existing.status = PackItemStatus::Pending;
                        added += 1;
                    }
                }
            } else {
                self.items.push(PackQueueItem {
                    app,
                    status: PackItemStatus::Pending,
                });
                added += 1;
            }
        }
        if added > 0 {
            self.visible = true;
            self.winget_unavailable = false;
            self.cancel_requested = false;
        }
        added
    }

    /// Cancels all remaining `Pending` items in the queue cleanly (in-flight item finishes safely).
    pub fn cancel_pending(&mut self) -> usize {
        self.cancel_requested = true;
        let mut cancelled = 0usize;
        for it in &mut self.items {
            if it.status == PackItemStatus::Pending {
                it.status = PackItemStatus::Skipped;
                cancelled += 1;
            }
        }
        cancelled
    }

    pub fn counts(&self) -> PackQueueCounts {
        let mut c = PackQueueCounts {
            total: self.items.len(),
            ..PackQueueCounts::default()
        };
        for it in &self.items {
            match it.status {
                PackItemStatus::Pending => c.pending += 1,
                PackItemStatus::Installing => c.installing += 1,
                PackItemStatus::Done => c.done += 1,
                PackItemStatus::Skipped => c.skipped += 1,
                PackItemStatus::Failed(_) => c.failed += 1,
            }
        }
        c
    }

    pub fn current_installing(&self) -> Option<&'static SuiteApp> {
        self.items
            .iter()
            .find(|it| it.status == PackItemStatus::Installing)
            .map(|it| it.app)
    }

    pub fn item_status(&self, app_id: &str) -> Option<&PackItemStatus> {
        self.items
            .iter()
            .find(|it| it.app.id == app_id)
            .map(|it| &it.status)
    }

    pub fn failed_ids(&self) -> Vec<&'static str> {
        self.items
            .iter()
            .filter(|it| matches!(it.status, PackItemStatus::Failed(_)))
            .map(|it| it.app.id)
            .collect()
    }

    pub fn first_failure_summary(&self) -> Option<(&'static str, &str)> {
        self.items.iter().find_map(|it| match &it.status {
            PackItemStatus::Failed(err) => Some((it.app.name, err.as_str())),
            _ => None,
        })
    }

    pub fn next_pending_index(&self) -> Option<usize> {
        self.items
            .iter()
            .position(|it| it.status == PackItemStatus::Pending)
    }

    pub fn dismiss(&mut self) {
        if !self.running {
            self.visible = false;
            self.winget_unavailable = false;
            self.cancel_requested = false;
            self.items.clear();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustwin_vram::suite_catalog::{pack_default_ids, pack_default_mb};

    #[test]
    fn unified_catalog_has_all_six_packs_and_allowlist_validation() {
        assert_eq!(SuitePack::all().len(), 6);
        assert!(SUITE_CATALOG.len() >= 85);
        for &pack in SuitePack::all() {
            assert!(apps_in_pack(pack).count() >= 4);
            assert!(!pack_default_ids(pack).is_empty());
            assert!(pack_default_mb(pack) > 0);
            assert!(!pack_pill_label(Some(pack), Lang::Ru).is_empty());
            assert!(!pack_pill_label(Some(pack), Lang::En).is_empty());
        }
        assert!(lookup_catalog_app("vs2022_bt").is_some());
        assert!(lookup_catalog_app("GIMP.GIMP.3").is_some());
        assert!(lookup_catalog_app("Evil.Malware").is_none());
        let err = run_winget_single_action("Arbitrary.Package.Id", true, Lang::En).unwrap_err();
        assert!(err.contains("allowlist"));
    }

    #[test]
    fn csv_and_pending_merge_enforces_strict_allowlist_and_dedup() {
        let parsed = parse_allowlisted_pack_csv(" git , Evil.Malware , vs2022_bt , git , ");
        assert_eq!(parsed, vec!["git", "vs2022_bt"]);

        let merged = merge_allowlisted_pack_ids(
            &["git,vscode".into(), "bad_slug && calc".into()],
            &["vscode".into(), "onlyoffice".into(), "unknown".into()],
        );
        assert_eq!(merged, vec!["git", "vscode", "onlyoffice"]);
    }

    #[test]
    fn pack_queue_state_tracks_counts_retries_and_dismiss_safely() {
        let mut q = PackQueueState::default();
        assert_eq!(q.enqueue_ids(&["git", "vscode", "git", "evil_pkg"]), 2);
        assert!(q.visible);
        assert_eq!(q.counts().total, 2);
        assert_eq!(q.counts().pending, 2);

        q.running = true;
        q.items[0].status = PackItemStatus::Done;
        q.items[1].status = PackItemStatus::Failed("network timeout".into());
        assert_eq!(q.counts().done, 1);
        assert_eq!(q.counts().failed, 1);
        assert_eq!(q.failed_ids(), vec!["vscode"]);

        // Cannot dismiss while running
        q.dismiss();
        assert!(q.visible);
        assert_eq!(q.items.len(), 2);

        // Retry resets failed item to Pending without duplicating
        q.running = false;
        let failed = q.failed_ids();
        assert_eq!(q.enqueue_ids(&failed), 1);
        assert_eq!(q.items.len(), 2);
        assert_eq!(q.items[1].status, PackItemStatus::Pending);

        q.dismiss();
        assert!(!q.visible);
        assert!(q.items.is_empty());

        // Cancel pending items marks pending as skipped and sets cancel_requested
        assert_eq!(q.enqueue_ids(&["git", "vscode", "onlyoffice"]), 3);
        q.items[0].status = PackItemStatus::Installing;
        assert_eq!(q.cancel_pending(), 2);
        assert!(q.cancel_requested);
        assert_eq!(q.next_pending_index(), None);
        assert_eq!(q.counts().skipped, 2);
        assert_eq!(q.counts().installing, 1);

        // Cached pack defaults matches non-cached filter
        let mut cached = HashSet::new();
        cached.insert("git");
        let (rem_ids, _) = remaining_pack_defaults_cached(SuitePack::CodingLite, &cached);
        assert!(!rem_ids.contains(&"git"));
        assert!(!rem_ids.is_empty());
    }

    #[test]
    fn installed_app_matching_avoids_short_name_false_positives() {
        let zed = find_app_by_id("zed").unwrap();
        let fake_apps = vec![InstalledApp {
            key_name: "CustomizedTool".into(),
            display_name: "Customized Audio Suite".into(),
            publisher: "Demo".into(),
            version: "1.0".into(),
            install_date: String::new(),
            estimated_size_kb: 1024,
            install_location: String::new(),
            uninstall_string: String::new(),
            quiet_uninstall_string: String::new(),
            is_user_scope: true,
        }];
        assert!(!is_suite_app_installed(zed, &fake_apps));

        let real_apps = vec![InstalledApp {
            key_name: "Zed".into(),
            display_name: "Zed".into(),
            publisher: "Zed Industries".into(),
            version: "0.180".into(),
            install_date: String::new(),
            estimated_size_kb: 204_800,
            install_location: String::new(),
            uninstall_string: String::new(),
            quiet_uninstall_string: String::new(),
            is_user_scope: true,
        }];
        assert!(is_suite_app_installed(zed, &real_apps));
        let cached_ids = compute_installed_catalog_ids(&real_apps);
        assert!(cached_ids.contains("zed"));
        let (reg_only_rem, _) = remaining_pack_defaults(SuitePack::CodingLite, &real_apps);
        let (cached_rem, _) = remaining_pack_defaults_cached(SuitePack::CodingLite, &cached_ids);
        // `detect_installed_catalog_ids` is a superset of registry-only detection (also detects PATH/MSIX tools)
        assert!(cached_rem.iter().all(|id| reg_only_rem.contains(id)));
        assert!(!cached_rem.contains(&"zed"));
    }
}
