//! Bilingual RU / EN localization and language persistence for `rustwin-hub`.
//! Zero external dependencies, instant runtime switch persisted in `data_dir()/hub-lang.txt`.

use std::fs;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    Ru,
    En,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetUserDefaultUILanguage() -> u16;
}

impl Lang {
    pub fn load() -> Self {
        if let Ok(raw) = fs::read_to_string(rustwin_vram::data_dir().join("hub-lang.txt")) {
            return match raw.trim().to_ascii_lowercase().as_str() {
                "en" | "en-us" => Self::En,
                "ru" | "ru-ru" => Self::Ru,
                _ => Self::detect_system(),
            };
        }
        Self::detect_system()
    }

    pub fn detect_system() -> Self {
        let lid = unsafe { GetUserDefaultUILanguage() } & 0x03FF;
        // 0x19 = LANG_RUSSIAN, 0x22 = UKRAINIAN, 0x23 = BELARUSIAN, 0x3F = KAZAKH, 0x40 = KYRGYZ
        if matches!(lid, 0x19 | 0x22 | 0x23 | 0x3F | 0x40) {
            Self::Ru
        } else {
            Self::En
        }
    }

    pub fn toggle(self) -> Self {
        match self {
            Self::Ru => Self::En,
            Self::En => Self::Ru,
        }
    }

    pub fn save(self) {
        let p = rustwin_vram::data_dir().join("hub-lang.txt");
        if let Some(dir) = p.parent() {
            let _ = fs::create_dir_all(dir);
        }
        let tmp = p.with_extension(format!("{}.tmp", std::process::id()));
        if fs::write(&tmp, self.code()).is_ok() && fs::rename(&tmp, &p).is_err() {
            let _ = fs::remove_file(&tmp);
        }
    }

    pub fn code(self) -> &'static str {
        match self {
            Self::Ru => "ru",
            Self::En => "en",
        }
    }

    pub fn badge(self) -> &'static str {
        match self {
            Self::Ru => "RU",
            Self::En => "EN",
        }
    }
}

/// Zero-allocation bilingual selector.
#[inline]
pub const fn tr(lang: Lang, ru: &'static str, en: &'static str) -> &'static str {
    match lang {
        Lang::Ru => ru,
        Lang::En => en,
    }
}

/// Formats byte counts cleanly in bilingual RU/EN units (`GB`/`ГБ`, `MB`/`МБ`, `KB`/`КБ`).
pub fn format_size_bilingual(bytes: u64, lang: Lang) -> String {
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const KIB: f64 = 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} {}", b / GIB, tr(lang, "ГБ", "GB"))
    } else if b >= MIB {
        format!("{:.1} {}", b / MIB, tr(lang, "МБ", "MB"))
    } else if b >= KIB {
        format!("{:.0} {}", b / KIB, tr(lang, "КБ", "KB"))
    } else {
        format!("{bytes} {}", tr(lang, "Б", "B"))
    }
}

/// Formats KiB counts cleanly in bilingual RU/EN units (`ГБ`/`GB`, `МБ`/`MB`, `КБ`/`KB`), or `—` when zero.
pub fn format_kb_bilingual(kb: u64, lang: Lang) -> String {
    if kb == 0 {
        return "—".into();
    }
    format_size_bilingual(kb.saturating_mul(1024), lang)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcPriority {
    Eco,
    Below,
    Normal,
    Above,
    High,
}

impl ProcPriority {
    pub fn label(self, lang: Lang) -> &'static str {
        match (self, lang) {
            (Self::Eco, Lang::Ru) => "Эко",
            (Self::Eco, Lang::En) => "Eco",
            (Self::Below, Lang::Ru) => "Ниже",
            (Self::Below, Lang::En) => "Below",
            (Self::Normal, Lang::Ru) => "Норм",
            (Self::Normal, Lang::En) => "Norm",
            (Self::Above, Lang::Ru) => "Выше",
            (Self::Above, Lang::En) => "Above",
            (Self::High, Lang::Ru) => "Высок",
            (Self::High, Lang::En) => "High",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lang_toggle_and_priority_labels_work() {
        assert_eq!(Lang::Ru.toggle(), Lang::En);
        assert_eq!(Lang::En.toggle(), Lang::Ru);
        assert_eq!(tr(Lang::Ru, "Процессы", "Processes"), "Процессы");
        assert_eq!(tr(Lang::En, "Процессы", "Processes"), "Processes");
        assert_eq!(ProcPriority::Eco.label(Lang::En), "Eco");
        assert_eq!(ProcPriority::Eco.label(Lang::Ru), "Эко");
    }
}
