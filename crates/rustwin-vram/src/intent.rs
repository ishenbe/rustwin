//! Unified 0-VRAM Fuzzy Settings, Folders & OS Intent Resolver (`rustwin_vram::intent`).
//!
//! Single source of truth shared across Search (`rustwin-palette` `Ctrl+Shift+Space`),
//! Voice (`rustwin-cli` `Ctrl+Alt+R`), CLI (`rustwin intent`), and HUD (`/api/intent/resolve`).
//!
//! # Zero-Hallucination Three-Tier Architecture
//! - **T0 (Lexical / Deterministic, `<2 ms`, synchronous):** `ё→е`, bidirectional `йцукен↔qwerty`
//!   keyboard layout recovery, RU→EN transliteration, Damerau-Levenshtein typo tolerance,
//!   curated RU/EN conversational synonyms, accurate RU/EN numeral & relative-delta parsing.
//! - **T1 (Optional CPU Dense Embeddings, `~31 ms`, `0.0 MiB VRAM`):** `embeddinggemma-2-Q8_0`
//!   on `127.0.0.1:8779` over pre-embedded static catalog descriptions (RRF fusion with T0).
//! - **T2 (Optional Tiny CPU LLM Reranker, `~480 ms`, `0.0 MiB VRAM`):** `LFM3-1.7B-SuperQuant-v2-3bpw`
//!   on `127.0.0.1:8778` constrained by strict **GBNF grammar** over `<= 12` closed shortlist IDs
//!   (`a1..a12 | none`). The LLM can NEVER fabricate paths, URIs, or shell commands.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::{data_dir, json_escape};

pub const TINY_LLM_PORT: u16 = 8778;
pub const EMBED_PORT: u16 = 8779;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntentKind {
    Setting,
    Folder,
    OsAction,
}

impl IntentKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Setting => "setting",
            Self::Folder => "folder",
            Self::OsAction => "os_action",
        }
    }

    pub fn badge(self) -> &'static str {
        match self {
            Self::Setting => "НАСТР",
            Self::Folder => "ПАПКА",
            Self::OsAction => "ОС",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntentRisk {
    Safe,
    Confirm,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParamKind {
    None,
    Percent,
    Desktop,
    Toggle,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelAction {
    Up,
    Down,
    On,
    Off,
}

impl RelAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Up => "up",
            Self::Down => "down",
            Self::On => "on",
            Self::Off => "off",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "up" => Some(Self::Up),
            "down" => Some(Self::Down),
            "on" => Some(Self::On),
            "off" => Some(Self::Off),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HardwareOp {
    Volume,
    Brightness,
    NightLight,
    MicMute,
    Dnd,
    DesktopSwitch,
    LockWorkstation,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IntentTarget {
    Uri(String),
    ControlPanel(String),
    Folder(PathBuf),
    RustwinCmd(Vec<String>),
    Hardware(HardwareOp),
}

#[derive(Debug, Clone)]
pub struct IntentItem {
    pub id: String,
    pub kind: IntentKind,
    pub title: String,
    pub subtitle: String,
    pub keywords: String,
    pub param_kind: ParamKind,
    pub risk: IntentRisk,
    pub priority: i32,
    pub target: IntentTarget,
}

#[derive(Debug, Clone)]
pub struct ResolvedIntent {
    pub item: IntentItem,
    pub score: i32,
    pub value: Option<u32>,
    pub rel: Option<RelAction>,
    pub tier: &'static str,
}

#[derive(Debug, Clone)]
pub struct ResolveResponse {
    pub query: String,
    pub engine: String,
    pub elapsed_ms: u64,
    pub llm_used: bool,
    pub embed_used: bool,
    pub matches: Vec<ResolvedIntent>,
}

// ---------------- Normalization, Layout Recovery, Translit & Numerals ----------------

/// Lowercase + `ё -> е`, normalizing punctuation to spaces for robust token matching.
pub fn normalize_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        for lc in ch.to_lowercase() {
            let mapped = if lc == 'ё' { 'е' } else { lc };
            if mapped.is_alphanumeric() || matches!(mapped, ':' | '-' | '_' | '\\' | '/') {
                out.push(mapped);
            } else {
                out.push(' ');
            }
        }
    }
    out
}

/// Bidirectional `йцукен <-> qwerty` keyboard layout swap (handles wrong-layout typing!).
pub fn swap_keyboard_layout(s: &str) -> String {
    const EN: &str = "qwertyuiop[]asdfghjkl;'zxcvbnm,.`";
    const RU: &[char] = &[
        'й', 'ц', 'у', 'к', 'е', 'н', 'г', 'ш', 'щ', 'з', 'х', 'ъ', 'ф', 'ы', 'в', 'а', 'п',
        'р', 'о', 'л', 'д', 'ж', 'э', 'я', 'ч', 'с', 'м', 'и', 'т', 'ь', 'б', 'ю', 'ё',
    ];
    let en_chars: Vec<char> = EN.chars().collect();
    let has_cyr = s.chars().any(|c| ('а'..='я').contains(&c) || ('А'..='Я').contains(&c) || matches!(c, 'ё' | 'Ё'));
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        let low = ch.to_lowercase().next().unwrap_or(ch);
        if has_cyr {
            if let Some(pos) = RU.iter().position(|&r| r == low) {
                out.push(en_chars[pos]);
            } else {
                out.push(low);
            }
        } else if let Some(pos) = en_chars.iter().position(|&e| e == low) {
            out.push(RU[pos]);
        } else {
            out.push(low);
        }
    }
    out
}

/// Phonetic Russian -> Latin transliteration (e.g. `инджури -> indzhuri`, `раствин -> rastvin`).
pub fn translit_ru_to_en(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        let low = ch.to_lowercase().next().unwrap_or(ch);
        let mapped = match low {
            'а' => "a",
            'б' => "b",
            'в' => "v",
            'г' => "g",
            'д' => "d",
            'е' | 'ё' | 'э' => "e",
            'ж' => "zh",
            'з' => "z",
            'и' | 'й' | 'ы' => "i",
            'к' => "k",
            'л' => "l",
            'м' => "m",
            'н' => "n",
            'о' => "o",
            'п' => "p",
            'р' => "r",
            'с' => "s",
            'т' => "t",
            'у' => "u",
            'ф' => "f",
            'х' => "h",
            'ц' => "ts",
            'ч' => "ch",
            'ш' => "sh",
            'щ' => "shch",
            'ю' => "yu",
            'я' => "ya",
            'ь' | 'ъ' => "",
            _ => {
                out.push(low);
                continue;
            }
        };
        out.push_str(mapped);
    }
    out
}

/// Accurate Russian + English number parser covering `0`, `1..19`, `20..100`, compounds
/// (e.g. `"пятьдесят пять"` -> `55`, `"четырнадцать"` -> `14`, `"ноль"` -> `0`), and ASCII digits.
pub fn parse_ru_en_number(s: &str) -> Option<u32> {
    // 1. Direct ASCII digits first (ignore tokens like "3d" / "5g" / "24h2" if immediately followed by letter?
    // Actually accept "60%", "60", "55проц", reject "ue5" where preceded by letter!)
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i].is_ascii_digit() {
            let prev_is_alpha = i > 0 && chars[i - 1].is_alphabetic();
            let start = i;
            while i < chars.len() && chars[i].is_ascii_digit() {
                i += 1;
            }
            if !prev_is_alpha {
                let slice: String = chars[start..i].iter().collect();
                if let Ok(v) = slice.parse::<u32>() {
                    return Some(v);
                }
            }
        } else {
            i += 1;
        }
    }

    // 2. Spoken RU/EN numerals (order matters: check 11..19 and 20..90 BEFORE 1..9!)
    let norm = normalize_text(s);
    let mut total = 0u32;
    let mut matched = false;
    for tok in norm.split_whitespace() {
        let val = match tok {
            "ноль" | "нуль" | "нолик" | "zero" => Some(0),
            "сто" | "сотня" | "сотку" | "максимум" | "hundred" => Some(100),
            t if t.starts_with("девяност") || t == "ninety" => Some(90),
            t if t.starts_with("восемьдесят") || t == "eighty" => Some(80),
            t if t.starts_with("семьдесят") || t == "seventy" => Some(70),
            t if t.starts_with("шестьдесят") || t == "sixty" => Some(60),
            t if t.starts_with("пятьдесят") || t.starts_with("полтин") || t == "fifty" => Some(50),
            t if t.starts_with("сорок") || t == "forty" => Some(40),
            t if t.starts_with("тридцат") || t == "thirty" => Some(30),
            t if t.starts_with("двадцат") || t == "twenty" => Some(20),
            t if t.starts_with("девятнадцат") || t == "nineteen" => Some(19),
            t if t.starts_with("восемнадцат") || t == "eighteen" => Some(18),
            t if t.starts_with("семнадцат") || t == "seventeen" => Some(17),
            t if t.starts_with("шестнадцат") || t == "sixteen" => Some(16),
            t if t.starts_with("пятнадцат") || t == "fifteen" => Some(15),
            t if t.starts_with("четырнадцат") || t == "fourteen" => Some(14),
            t if t.starts_with("тринадцат") || t == "thirteen" => Some(13),
            t if t.starts_with("двенадцат") || t == "twelve" => Some(12),
            t if t.starts_with("одиннадцат") || t == "eleven" => Some(11),
            t if t.starts_with("десят") || t == "ten" => Some(10),
            t if t == "один" || t == "одну" || t.starts_with("перв") || t == "one" || t == "first" => Some(1),
            t if t == "два" || t == "две" || t.starts_with("втор") || t == "two" || t == "second" => Some(2),
            t if t == "три" || t.starts_with("трет") || t == "three" || t == "third" => Some(3),
            t if t == "четыре" || t.starts_with("четверт") || t == "four" || t == "fourth" => Some(4),
            t if t == "пять" || t.starts_with("пят") && !t.starts_with("пятн") || t == "five" || t == "fifth" => Some(5),
            t if t == "шесть" || t.starts_with("шест") && !t.starts_with("шестн") || t == "six" || t == "sixth" => Some(6),
            t if t == "семь" || t.starts_with("седьм") || t == "seven" => Some(7),
            t if t == "восемь" || t.starts_with("восьм") || t == "eight" => Some(8),
            t if t == "девять" || t.starts_with("девят") && !t.starts_with("девятн") && !t.starts_with("девян") || t == "nine" => Some(9),
            _ => None,
        };
        if let Some(v) = val {
            if v == 0 && !matched {
                return Some(0);
            }
            total = total.saturating_add(v);
            matched = true;
        } else if matched {
            break;
        }
    }
    if matched { Some(total) } else { None }
}

/// Deterministic relative/toggle cue parser.
/// Critically distinguishes `"потише"` / `"тише"` -> `Down` from `"выключи звук"` / `"без звука"` -> `Off`!
pub fn parse_relative_cue(s: &str) -> Option<RelAction> {
    let norm = normalize_text(s);
    let toks: Vec<&str> = norm.split_whitespace().collect();
    let joined = format!(" {} ", toks.join(" "));

    // Guard Russian/English negations BEFORE matching raw "выкл"/"вкл" substrings!
    if joined.contains(" не выкл")
        || joined.contains(" не откл")
        || joined.contains(" не заглуш")
        || joined.contains(" dont turn off")
        || joined.contains(" don t turn off")
        || joined.contains(" do not turn off")
    {
        return Some(RelAction::On);
    }
    if joined.contains(" не вкл")
        || joined.contains(" dont turn on")
        || joined.contains(" don t turn on")
        || joined.contains(" do not turn on")
    {
        return Some(RelAction::Off);
    }

    // Explicit OFF / MUTE first (but NOT "потише"/"тише"!)
    if joined.contains(" выкл")
        || joined.contains(" откл")
        || joined.contains(" без звук")
        || joined.contains(" убери звук")
        || joined.contains(" заглуш")
        || joined.contains(" мьют")
        || joined.contains(" mute")
        || joined.contains(" off ")
        || joined.contains(" disable")
    {
        return Some(RelAction::Off);
    }

    // Relative DOWN (step down: quieter, dimmer, cooler)
    if joined.contains(" потише")
        || joined.contains(" тише")
        || joined.contains(" убав")
        || joined.contains(" уменьш")
        || joined.contains(" сниз")
        || joined.contains(" поменьше")
        || joined.contains(" темнее")
        || joined.contains(" потемнее")
        || joined.contains(" приглуш")
        || joined.contains(" холоднее")
        || joined.contains(" quieter")
        || joined.contains(" dimmer")
        || joined.contains(" darker")
        || joined.contains(" lower")
        || joined.contains(" down ")
    {
        return Some(RelAction::Down);
    }

    // Relative UP (step up: louder, brighter, warmer)
    if joined.contains(" погромче")
        || joined.contains(" громче")
        || joined.contains(" прибав")
        || joined.contains(" увелич")
        || joined.contains(" повыс")
        || joined.contains(" побольше")
        || joined.contains(" светлее")
        || joined.contains(" посветлее")
        || joined.contains(" ярче")
        || joined.contains(" поярче")
        || joined.contains(" теплее")
        || joined.contains(" потеплее")
        || joined.contains(" louder")
        || joined.contains(" brighter")
        || joined.contains(" warmer")
        || joined.contains(" up ")
    {
        return Some(RelAction::Up);
    }

    // Explicit ON / UNMUTE
    if joined.contains(" вкл")
        || joined.contains(" верни звук")
        || joined.contains(" unmute")
        || joined.contains(" enable")
        || joined.contains(" on ")
    {
        return Some(RelAction::On);
    }

    None
}

/// Fast Damerau-Levenshtein bounded edit distance check (`<= max_dist`, max 2).
fn damerau_within(a: &[char], b: &[char], max_dist: usize) -> bool {
    let n = a.len();
    let m = b.len();
    if n.abs_diff(m) > max_dist {
        return false;
    }
    if n == 0 || m == 0 {
        return n.max(m) <= max_dist;
    }
    if n > 32 || m > 32 {
        return false;
    }
    let mut d = [[0usize; 34]; 34];
    for (i, row) in d.iter_mut().enumerate().take(n + 1) {
        row[0] = i;
    }
    for (j, slot) in d[0].iter_mut().enumerate().take(m + 1) {
        *slot = j;
    }
    for i in 1..=n {
        let mut row_min = usize::MAX;
        for j in 1..=m {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            let mut val = (d[i - 1][j] + 1)
                .min(d[i][j - 1] + 1)
                .min(d[i - 1][j - 1] + cost);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                val = val.min(d[i - 2][j - 2] + 1);
            }
            d[i][j] = val;
            if val < row_min {
                row_min = val;
            }
        }
        if row_min > max_dist {
            return false;
        }
    }
    d[n][m] <= max_dist
}

/// Trivial Russian/English light stemmer: strips common short inflection endings for words >= 5 chars.
fn light_stem(tok: &str) -> &str {
    let chars = tok.chars().count();
    if chars < 5 {
        return tok;
    }
    for suf in [
        "ами", "ями", "ого", "его", "ому", "ему", "ыми", "ими", "ость", "ение", "ание",
        "ов", "ев", "ей", "ой", "ый", "ий", "ая", "яя", "ое", "ее", "ые", "ие", "ом", "ем",
        "ам", "ям", "ах", "ях", "ть", "ся", "ing", "ed", "es",
    ] {
        if let Some(stem) = tok.strip_suffix(suf)
            && stem.chars().count() >= 3
        {
            return stem;
        }
    }
    // Single trailing Russian vowel/case ending for words >= 6 chars
    if chars >= 6
        && let Some((idx, last)) = tok.char_indices().last()
        && matches!(last, 'а' | 'я' | 'у' | 'ю' | 'е' | 'и' | 'ы' | 'о' | 's')
    {
        return &tok[..idx];
    }
    tok
}

const STOP_WORDS: &[&str] = &[
    "открой", "открыть", "покажи", "показать", "найди", "найти", "включи", "включить",
    "выключи", "выключить", "сделай", "сделать", "поменяй", "поменять", "измени", "изменить",
    "настрой", "настроить", "переключи", "переключить", "запусти", "запустить", "где", "куда",
    "как", "что", "мне", "мой", "моя", "мои", "на", "в", "во", "с", "со", "по", "для", "про",
    "к", "ко", "из", "от", "до", "и", "или", "чуть", "немного", "пожалуйста", "плиз", "тут",
    "open", "show", "find", "please", "the", "a", "an", "to", "for", "my", "me", "in", "on", "of",
    "папка", "папку", "папке", "папки", "папок", "директория", "директорию", "folder",
    "процентов", "процент", "процента", "percent",
];

fn is_stop_word(tok: &str) -> bool {
    tok.chars().count() <= 1
        || tok.chars().all(|c| c.is_ascii_digit())
        || STOP_WORDS.contains(&tok)
}

// ---------------- Single-Source-of-Truth Catalog Builder ----------------

fn curated_settings_and_actions() -> Vec<IntentItem> {
    let mut items = Vec::with_capacity(112);
    let mut push = |id: &str,
                    kind: IntentKind,
                    title: &str,
                    subtitle: &str,
                    keywords: &str,
                    param_kind: ParamKind,
                    risk: IntentRisk,
                    priority: i32,
                    target: IntentTarget| {
        items.push(IntentItem {
            id: id.into(),
            kind,
            title: title.into(),
            subtitle: subtitle.into(),
            keywords: keywords.into(),
            param_kind,
            risk,
            priority,
            target,
        });
    };

    // --- Core RustWin Parameterized Hardware & OS Actions ---
    push(
        "hw.volume",
        IntentKind::Setting,
        "Громкость звука (WASAPI)",
        "Регулировка громкости, тише/громче, выключить звук",
        "звук громкость аудио динамики тише потише громче погромче убавить прибавить без звука выключить звук мьют mute volume sound audio speaker",
        ParamKind::Percent,
        IntentRisk::Safe,
        45,
        IntentTarget::Hardware(HardwareOp::Volume),
    );
    push(
        "hw.brightness",
        IntentKind::Setting,
        "Яркость монитора (DDC/CI)",
        "Аппаратная подсветка монитора, темнее/светлее",
        "яркость подсветка монитора темнее потемнее светлее поярче ярче экран темнее слепит brightness monitor dim backlight",
        ParamKind::Percent,
        IntentRisk::Safe,
        45,
        IntentTarget::Hardware(HardwareOp::Brightness),
    );
    push(
        "hw.night_light",
        IntentKind::Setting,
        "Ночной свет и фильтр синего",
        "Тёплый оттенок экрана для защиты глаз (Кельвины)",
        "ночной свет ночной режим теплый экран теплее потеплее холоднее похолоднее прохладнее помягче мягче фильтр синего устали глаза болят глаза глаза режет защита глаз желтый экран night light warm cooler blue light eyes",
        ParamKind::Percent,
        IntentRisk::Safe,
        45,
        IntentTarget::Hardware(HardwareOp::NightLight),
    );
    push(
        "hw.mic",
        IntentKind::Setting,
        "Микрофон (Вкл / Мьют)",
        "Быстрое отключение и включение микрофона WASAPI",
        "микрофон мик заглушить микрофон выключить микрофон включить микрофон mic microphone mute",
        ParamKind::Toggle,
        IntentRisk::Safe,
        40,
        IntentTarget::Hardware(HardwareOp::MicMute),
    );
    push(
        "hw.dnd",
        IntentKind::Setting,
        "Режим «Не беспокоить» (Тихий режим)",
        "Отключение всплывающих уведомлений RustWin",
        "не беспокоить тихий режим отключить уведомления заглушить уведомления фокус dnd do not disturb quiet notifications",
        ParamKind::Toggle,
        IntentRisk::Safe,
        35,
        IntentTarget::Hardware(HardwareOp::Dnd),
    );
    push(
        "hw.desk",
        IntentKind::OsAction,
        "Переключить рабочий стол (1–6)",
        "Виртуальные рабочие столы RustWin (Ctrl+Alt+F1..F6)",
        "рабочий стол виртуальный стол столы переключить стол воркспейс десктоп desktop workspace virtual desk",
        ParamKind::Desktop,
        IntentRisk::Safe,
        40,
        IntentTarget::Hardware(HardwareOp::DesktopSwitch),
    );
    push(
        "os.taskmgr",
        IntentKind::OsAction,
        "Диспетчер задач RustWin",
        "Процессы, CPU, RAM, VRAM RTX, что тормозит ПК",
        "диспетчер задач процессы что тормозит комп жрет память нагрузка процессора озу видеопамяти зависло убить процесс task manager taskmgr cpu ram memory slow",
        ParamKind::None,
        IntentRisk::Safe,
        45,
        IntentTarget::RustwinCmd(vec!["taskmgr".into()]),
    );
    #[cfg(feature = "ai-ecosystem")]
    push(
        "os.ai_hub",
        IntentKind::OsAction,
        "AI Mission Control (Мэй · AI Universe)",
        "Управление локальными LLM, агентами и видеопамятью GPU",
        "нейросети мэй аи хаб модели локальный ии агенты видеопамять ai hub mission control mei universe llm",
        ParamKind::None,
        IntentRisk::Safe,
        40,
        IntentTarget::RustwinCmd(vec!["ai-ui".into()]),
    );
    push(
        "os.settings_ui",
        IntentKind::Setting,
        "Центр настроек RustWin OS",
        "Темы, шрифты, службы, защита, NVMe, VRAM, настройки ОС",
        "настройки раствин параметры ос темы оформление шрифты службы оптимизация rustwin settings control center",
        ParamKind::None,
        IntentRisk::Safe,
        40,
        IntentTarget::RustwinCmd(vec!["settings-ui".into()]),
    );
    push(
        "os.ocr",
        IntentKind::OsAction,
        "Распознать текст с экрана (OCR)",
        "Выделить область экрана и скопировать текст (0 VRAM)",
        "распознать текст скопировать текст с экрана скриншот текста скан экрана ocr snip text extract",
        ParamKind::None,
        IntentRisk::Safe,
        35,
        IntentTarget::RustwinCmd(vec!["ocr".into(), "snip".into()]),
    );
    push(
        "os.vram_trim",
        IntentKind::OsAction,
        "Освободить видеопамять RTX (VRAM Trim)",
        "Сбросить фоновую VRAM браузеров и оболочки для AI / UE5",
        "освободи видеокарту очистить vram мало видеопамяти видеокарта занята разгрузить gpu vram trim free gpu",
        ParamKind::None,
        IntentRisk::Safe,
        35,
        IntentTarget::RustwinCmd(vec!["vram".into(), "trim".into()]),
    );
    push(
        "os.disk_optimize",
        IntentKind::OsAction,
        "TRIM и оптимизация дисков (SSD / HDD)",
        "Выполнить ReTrim для SSD/NVMe или оптимизацию дисков в RustWin Hub",
        "trim трим оптимизация дисков оптимизировать диск дефрагментация ssd nvme hdd defrag retrim dfrgui optimize drives",
        ParamKind::None,
        IntentRisk::Safe,
        36,
        IntentTarget::RustwinCmd(vec!["hub".into(), "netdisk".into()]),
    );
    push(
        "os.mode_compute",
        IntentKind::OsAction,
        "Режим ОС: Вычисления (Compute / AI)",
        "Максимум свободной VRAM и приоритет P-ядер для нейросетей",
        "режим вычислений компьютерный режим режим нейросетей режим ии compute mode ai mode",
        ParamKind::None,
        IntentRisk::Safe,
        30,
        IntentTarget::RustwinCmd(vec!["mode".into(), "compute".into()]),
    );
    push(
        "os.mode_gaming",
        IntentKind::OsAction,
        "Режим ОС: Игровой (Gaming)",
        "Минимальная задержка и приоритет для игр / UE5",
        "игровой режим режим игр гейминг gaming mode game mode",
        ParamKind::None,
        IntentRisk::Safe,
        30,
        IntentTarget::RustwinCmd(vec!["mode".into(), "gaming".into()]),
    );
    push(
        "os.mode_workstation",
        IntentKind::OsAction,
        "Режим ОС: Рабочая станция (Workstation)",
        "Сбалансированный повседневный режим RustWin OS",
        "рабочий режим обычный режим рабочая станция workstation mode normal mode",
        ParamKind::None,
        IntentRisk::Safe,
        30,
        IntentTarget::RustwinCmd(vec!["mode".into(), "workstation".into()]),
    );
    push(
        "os.desktop_studio",
        IntentKind::Setting,
        "Живой рабочий стол (Обои и виджеты)",
        "Космический фон, настройка рабочего стола RustWin",
        "обои живой рабочий стол фон экрана виджеты wallpaper desktop studio background",
        ParamKind::None,
        IntentRisk::Safe,
        28,
        IntentTarget::RustwinCmd(vec!["desktop".into()]),
    );
    push(
        "hw.lock",
        IntentKind::OsAction,
        "Заблокировать компьютер",
        "Мгновенная блокировка сеанса Windows (Lock)",
        "заблокировать пк компьютер экран блокировки отойти lock workstation screen",
        ParamKind::None,
        IntentRisk::Confirm,
        20,
        IntentTarget::Hardware(HardwareOp::LockWorkstation),
    );
    push(
        "os.wifi_native",
        IntentKind::OsAction,
        "Wi-Fi сети (нативный RustWin WLAN)",
        "Список и подключение к Wi-Fi без Windows Settings (wlanapi)",
        "вайфай вай фай сети беспроводная сеть интернет подключиться wifi wlan network",
        ParamKind::None,
        IntentRisk::Safe,
        35,
        IntentTarget::RustwinCmd(vec!["settings-ui".into()]),
    );
    push(
        "os.usb_eject",
        IntentKind::OsAction,
        "Безопасное извлечение USB-диска",
        "Проверить и безопасно извлечь флешку / внешний USB",
        "извлечь флешку флэшку usb накопитель безопасно вынуть диск eject usb flash drive",
        ParamKind::None,
        IntentRisk::Safe,
        35,
        IntentTarget::RustwinCmd(vec!["settings-ui".into()]),
    );
    push(
        "os.installed_apps",
        IntentKind::Setting,
        "Установленные программы и winget",
        "Список всех установленных приложений Windows (нативный реестр)",
        "установленные программы приложения удалить программу деинсталяция installed apps uninstall winget",
        ParamKind::None,
        IntentRisk::Safe,
        30,
        IntentTarget::RustwinCmd(vec!["hub".into(), "apps".into()]),
    );
    push(
        "os.bt_status",
        IntentKind::OsAction,
        "Bluetooth устройства и радиоадаптер (нативный)",
        "Показать статус Bluetooth и сопряжённых устройств без Settings (BluetoothAPIs.dll)",
        "блютуз блютус bluetooth адаптер сопряжённые устройства наушники мышь bt status",
        ParamKind::None,
        IntentRisk::Safe,
        30,
        IntentTarget::RustwinCmd(vec!["bt".into(), "status".into()]),
    );
    push(
        "os.vpn_status",
        IntentKind::OsAction,
        "Статус VPN-подключений и туннелей (RAS + WireGuard)",
        #[cfg(feature = "ai-ecosystem")]
        "Список Windows RAS VPN профилей и активных TUN/Ishen VPN адаптеров",
        #[cfg(not(feature = "ai-ecosystem"))]
        "Список Windows RAS VPN профилей и активных WireGuard/TUN адаптеров",
        #[cfg(feature = "ai-ecosystem")]
        "впн vpn туннель wireguard ishen vpn подключение статус rasapi",
        #[cfg(not(feature = "ai-ecosystem"))]
        "впн vpn туннель wireguard tun подключение статус rasapi",
        ParamKind::None,
        IntentRisk::Safe,
        30,
        IntentTarget::RustwinCmd(vec!["vpn".into(), "status".into()]),
    );
    push(
        "os.kbd_hooks",
        IntentKind::OsAction,
        "Перехват клавиш Alt+Tab и Win (опционально)",
        "Настроить перехват настоящего Alt+Tab и одиночного нажатия Win в RustWin",
        "перехват альт таб alt tab клавиша win старт меню клавиатурный хук kbd hooks",
        ParamKind::None,
        IntentRisk::Safe,
        28,
        IntentTarget::RustwinCmd(vec!["settings-ui".into()]),
    );
    push(
        "os.toast_sync",
        IntentKind::OsAction,
        "Синхронизировать Windows Toast уведомления",
        "Перехватить новые уведомления приложений Windows 11 из WPN (0 VRAM)",
        "уведомления тосты windows toast sync перехват телеграмм дискорд синхронизация уведомлений wpn",
        ParamKind::None,
        IntentRisk::Safe,
        30,
        IntentTarget::RustwinCmd(vec!["notify".into(), "sync".into()]),
    );
    push(
        "os.tray_refresh",
        IntentKind::OsAction,
        "Обновить иконки системного трея (TaskbarCreated)",
        "Перерегистрировать значки трея приложений в активном Shell_TrayWnd",
        "системный трей иконки трея обновить трей taskbarcreated shell tray icons refresh",
        ParamKind::None,
        IntentRisk::Safe,
        28,
        IntentTarget::RustwinCmd(vec!["tray".into(), "refresh".into()]),
    );
    push(
        "os.power_sleep",
        IntentKind::OsAction,
        "Спящий режим (Sleep)",
        "Перевести ПК в сон (требует подтверждения)",
        "спящий режим сон усыпить комп спать sleep suspend",
        ParamKind::None,
        IntentRisk::Confirm,
        20,
        IntentTarget::RustwinCmd(vec!["power".into(), "sleep".into()]),
    );
    push(
        "os.power_reboot",
        IntentKind::OsAction,
        "Перезагрузить компьютер (Reboot)",
        "Восстановит окна столов и перезагрузит ПК (требует подтверждения)",
        "перезагрузить комп компа пк перезагрузка ребут рестарт reboot restart pc",
        ParamKind::None,
        IntentRisk::Confirm,
        25,
        IntentTarget::RustwinCmd(vec!["power".into(), "reboot".into()]),
    );
    push(
        "os.power_shutdown",
        IntentKind::OsAction,
        "Выключить компьютер (Shutdown)",
        "Восстановит окна столов и выключит ПК (требует подтверждения)",
        "выключить комп компа пк выключение завершение работы shutdown power off",
        ParamKind::None,
        IntentRisk::Confirm,
        25,
        IntentTarget::RustwinCmd(vec!["power".into(), "shutdown".into()]),
    );

    push(
        "hub.clean",
        IntentKind::OsAction,
        "Очистка кэша и мусора (RustWin Hub)",
        "Безопасный визуальный очиститель %TEMP%, кэша шейдеров, браузеров и корзины",
        "очистка кэша почистить мусор очистить диск кэш корзина временные файлы cache clean junk cleaner temp",
        ParamKind::None,
        IntentRisk::Safe,
        36,
        IntentTarget::RustwinCmd(vec!["hub".into(), "system".into()]),
    );
    push(
        "hub.apps",
        IntentKind::Setting,
        "Программы и компоненты — удаление программ (RustWin Hub)",
        "Нативный список установленных программ, размер, поиск и безопасное удаление",
        "программы и компоненты удаление программ удалить программу деинсталляция программы установленные программы programs and features uninstall appwiz",
        ParamKind::None,
        IntentRisk::Safe,
        42,
        IntentTarget::RustwinCmd(vec!["hub".into(), "apps".into()]),
    );
    push(
        "hub.settings",
        IntentKind::Setting,
        "Панель управления (RustWin Hub)",
        "Нативная Панель управления: программы, уведомления, звук, дисплей, режимы и темы",
        "панель управления классическая панель управления control panel control.exe",
        ParamKind::None,
        IntentRisk::Safe,
        42,
        IntentTarget::RustwinCmd(vec!["hub".into(), "settings".into()]),
    );
    push(
        "hub.notifications",
        IntentKind::Setting,
        "Уведомления и «Не беспокоить» (RustWin Hub)",
        "Нативное управление баннерами, звуками и уведомлениями всех приложений",
        "уведомления настройки уведомлений оповещения всплывающие сообщения пуши notifications notification settings alerts toasts",
        ParamKind::None,
        IntentRisk::Safe,
        42,
        IntentTarget::RustwinCmd(vec!["hub".into(), "notifications".into()]),
    );

    // --- Wave-1 Native Rust Utilities & Hidden Gems ---
    push(
        "os.hub_tools",
        IntentKind::OsAction,
        "Инструменты RustWin (Утилиты ОС)",
        "Набор системных утилит и быстрых инструментов RustWin Hub",
        "инструменты раствин утилиты системные утилиты tools utilities rustwin tools",
        ParamKind::None,
        IntentRisk::Safe,
        34,
        IntentTarget::RustwinCmd(vec!["hub".into(), "tools".into()]),
    );
    push(
        "os.locksmith",
        IntentKind::OsAction,
        "Кто держит файл (File Locksmith)",
        "Найти процесс, блокирующий файл, и разблокировать удаление",
        "кто держит файл занят файл файл занят не удаляется разблокировать блокировка файла locksmith file locked",
        ParamKind::None,
        IntentRisk::Safe,
        40,
        IntentTarget::RustwinCmd(vec!["hub".into(), "tools".into()]),
    );
    push(
        "os.port_killer",
        IntentKind::OsAction,
        "Кто занял порт и Port Killer (TCP/UDP)",
        "Список открытых портов и безопасное освобождение занятого порта",
        "кто занял порт порты убить порт занятый порт освободить порт port killer listening ports localhost 3000 8080",
        ParamKind::None,
        IntentRisk::Safe,
        40,
        IntentTarget::RustwinCmd(vec!["hub".into(), "netdisk".into()]),
    );
    push(
        "os.nvme_smart",
        IntentKind::OsAction,
        "Здоровье SSD и NVMe SMART",
        "Температура, износ, ресурс и ошибки NVMe/SSD накопителей",
        "смарт диска здоровье ssd температура ssd износ диска ресурс диска nvme smart disk health",
        ParamKind::None,
        IntentRisk::Safe,
        40,
        IntentTarget::RustwinCmd(vec!["hub".into(), "netdisk".into()]),
    );
    push(
        "os.privacy_cam_mic",
        IntentKind::Setting,
        "Приватность: камера и микрофон (ConsentStore)",
        "Показать кто использует микрофон или веб-камеру и запретить доступ",
        "кто использует микрофон кто использует камеру приватность камера микрофон отключить камеру mic camera privacy",
        ParamKind::None,
        IntentRisk::Safe,
        38,
        IntentTarget::RustwinCmd(vec!["hub".into(), "tools".into()]),
    );
    push(
        "os.monitor_off",
        IntentKind::OsAction,
        "Погасить монитор · Выключить мониторы и экран",
        "Мгновенно перевести все мониторы в энергосберегающий режим",
        "погасить монитор выключить экран погасить экран выключи мониторы monitor off screen off display off",
        ParamKind::None,
        IntentRisk::Safe,
        42,
        IntentTarget::RustwinCmd(vec!["monitor-off".into()]),
    );
    push(
        "os.awake",
        IntentKind::OsAction,
        "Не засыпать — Awake (Кофеин)",
        "Удерживать систему от перехода в сон (PowerRequest)",
        "не засыпать не спать кофеин без сна awake keep awake stay awake caffeine",
        ParamKind::None,
        IntentRisk::Safe,
        40,
        IntentTarget::RustwinCmd(vec!["hub".into(), "tools".into()]),
    );
    push(
        "os.reboot_bios",
        IntentKind::OsAction,
        "Перезагрузка в BIOS / UEFI и WinRE",
        "Безопасная подтверждённая перезагрузка в UEFI Firmware или среду восстановления",
        "перезагрузка в биос войти в bios uefi bios winre reboot to bios",
        ParamKind::None,
        IntentRisk::Confirm,
        38,
        IntentTarget::RustwinCmd(vec!["hub".into(), "tools".into()]),
    );
    push(
        "os.pending_reboot",
        IntentKind::OsAction,
        "Нужна ли перезагрузка и ошибки CBS.log",
        "Проверка флагов перезагрузки Windows и расшифровка ошибок обновлений",
        "нужна ли перезагрузка pending reboot cbs log ошибки обновлений",
        ParamKind::None,
        IntentRisk::Safe,
        38,
        IntentTarget::RustwinCmd(vec!["hub".into(), "tools".into()]),
    );
    push(
        "os.hung_windows",
        IntentKind::OsAction,
        "Зависшие окна (Не отвечает)",
        "Найти и мягко закрыть зависшие окна приложений",
        "зависшие окна не отвечает окно закрыть зависшее hung windows unresponsive window",
        ParamKind::None,
        IntentRisk::Safe,
        40,
        IntentTarget::RustwinCmd(vec!["hub".into(), "tools".into()]),
    );

    // --- Wave-2 Native Privacy, Diagnostics & Visual Tools ---
    push(
        "os.fs_privacy",
        IntentKind::OsAction,
        "Приватность файлов и очистка метаданных (EXIF / GPS / ADS)",
        "Удалить EXIF/GPS из фото, Zone.Identifier и следы Windows Explorer",
        "очистить метаданные убрать exif удалить gps приватность файлов следы windows zone identifier strip metadata fs privacy",
        ParamKind::None,
        IntentRisk::Safe,
        40,
        IntentTarget::RustwinCmd(vec!["hub".into(), "privacy-fs".into()]),
    );
    push(
        "os.usb_guard",
        IntentKind::OsAction,
        "Защита USB и флешек (USB Guard · AutoRun · Read-Only)",
        "Блокировка AutoRun, режим только-чтение для USB и безопасное извлечение",
        "безопасность usb защита флешки заблокировать autorun флешка только чтение безопасное извлечение usb guard usb read only",
        ParamKind::None,
        IntentRisk::Safe,
        40,
        IntentTarget::RustwinCmd(vec!["hub".into(), "privacy-fs".into()]),
    );
    push(
        "os.shred_file",
        IntentKind::OsAction,
        "Шредер файлов — надёжное уничтожение (Shred File)",
        "Перезапись CSPRNG и безвозвратное удаление файла с честной пометкой SSD/HDD",
        "шредер файла надежно удалить файл уничтожить файл безвозвратно shred file secure delete",
        ParamKind::None,
        IntentRisk::Confirm,
        40,
        IntentTarget::RustwinCmd(vec!["hub".into(), "privacy-fs".into()]),
    );
    push(
        "os.shellbags_clean",
        IntentKind::OsAction,
        "Очистка ShellBags, MountPoints2 и истории USB (RecentDocs)",
        "Аудит и очистка истории папок Explorer, подключённых флешек и RecentDocs",
        "shellbags mountpoints2 история папок следы флешек очистить историю usb recentdocs folder history usb traces",
        ParamKind::None,
        IntentRisk::Safe,
        40,
        IntentTarget::RustwinCmd(vec!["hub".into(), "privacy-fs".into()]),
    );
    push(
        "os.volume_sanitize",
        IntentKind::OsAction,
        "Санитация диска — сброс USN, очистка MFT и TRIM",
        "Удалить NTFS $UsnJrnl, перезаписать слоты MFT, выполнить TRIM или очистку свободного места",
        "санитация диска сбросить usn очистить mft usn journal sanitize usb wipe free space",
        ParamKind::None,
        IntentRisk::Confirm,
        40,
        IntentTarget::RustwinCmd(vec!["hub".into(), "privacy-fs".into()]),
    );
    push(
        "os.volume_date_audit",
        IntentKind::OsAction,
        "Аудит и очистка диска по дате (файлы после даты)",
        "Найти файлы и записи $Recycle.Bin после указанной даты с предпросмотром до очистки",
        "файлы после даты аудит диска по дате очистить диск после даты volume audit date",
        ParamKind::None,
        IntentRisk::Safe,
        40,
        IntentTarget::RustwinCmd(vec!["hub".into(), "privacy-fs".into()]),
    );
    push(
        "os.rammap",
        IntentKind::OsAction,
        "RAMMap — состав памяти ОЗУ и сжатие RAM",
        "Физическая память, Standby/Modified, пулы ядра и очистка рабочих наборов",
        "rammap состав памяти сжать ram очистить рабочие наборы trim working set memory map",
        ParamKind::None,
        IntentRisk::Safe,
        40,
        IntentTarget::RustwinCmd(vec!["hub".into(), "diag".into()]),
    );
    push(
        "os.minidump",
        IntentKind::OsAction,
        "Анализ BSOD и дампов сбоев (Minidump)",
        "Разбор синего экрана Windows, стоп-кодов и сбойного драйвера .sys",
        "дампы bsod синий экран minidump анализ bsod краш дамп blue screen dump",
        ParamKind::None,
        IntentRisk::Safe,
        40,
        IntentTarget::RustwinCmd(vec!["hub".into(), "crashes".into()]),
    );
    push(
        "os.dns_flush",
        IntentKind::OsAction,
        "Сбросить кэш DNS (Flush DNS)",
        "Мгновенная очистка системного DNS-кэша через dnsapi.dll (0 подпроцессов)",
        "сбросить dns очистить кэш dns flush dns ipconfig flushdns",
        ParamKind::None,
        IntentRisk::Safe,
        40,
        IntentTarget::RustwinCmd(vec!["dns-flush".into()]),
    );
    push(
        "os.hosts_file",
        IntentKind::OsAction,
        "Файл hosts, Ping и DNS-диагностика (Hosts / Ping)",
        "Редактор системного hosts, нативный ICMP ping и DNS-запросы",
        "файл hosts редактировать hosts пинг ping dns hosts file",
        ParamKind::None,
        IntentRisk::Safe,
        38,
        IntentTarget::RustwinCmd(vec!["hub".into(), "diag".into()]),
    );
    push(
        "os.deep_autoruns",
        IntentKind::OsAction,
        "Глубокий автозапуск (Autoruns) и переменные среды (Env)",
        "Аудит 7 поверхностей автозапуска (Run, IFEO, Winlogon) и редактор переменных среды",
        "глубокий автозапуск autoruns переменные среды env vars environment ifeo",
        ParamKind::None,
        IntentRisk::Safe,
        40,
        IntentTarget::RustwinCmd(vec!["hub".into(), "diag".into()]),
    );
    push(
        "os.color_picker",
        IntentKind::OsAction,
        "Пипетка цвета с экрана (Color Picker / HEX)",
        "Лупа 11×11 без VRAM: взять цвет с экрана в HEX, RGB, HSL и COLORREF",
        "пипетка цвета взять цвет с экрана определить цвет color picker eyedropper hex цвет",
        ParamKind::None,
        IntentRisk::Safe,
        40,
        IntentTarget::RustwinCmd(vec!["color-pick".into()]),
    );
    push(
        "setting.services",
        IntentKind::Setting,
        "Службы Windows (RustWin Hub · Services)",
        "Управление и перезапуск системных служб Windows без services.msc",
        "службы сервисы службы windows перезапуск служб services services.msc",
        ParamKind::None,
        IntentRisk::Safe,
        30,
        IntentTarget::RustwinCmd(vec!["hub".into(), "services".into()]),
    );
    push(
        "setting.diskmgmt",
        IntentKind::Setting,
        "Управление дисками (diskmgmt.msc)",
        "Разделы, буквы томов, инициализация SSD и NVMe",
        "управление дисками разделы дисков разметка диска тома disk management diskmgmt diskmgmt.msc",
        ParamKind::None,
        IntentRisk::Safe,
        30,
        IntentTarget::ControlPanel("diskmgmt.msc".into()),
    );
    push(
        "setting.taskschd",
        IntentKind::Setting,
        "Планировщик заданий (taskschd.msc)",
        "Расписание фоновых задач и триггеров Windows",
        "планировщик заданий задачи по расписанию триггеры task scheduler taskschd taskschd.msc",
        ParamKind::None,
        IntentRisk::Safe,
        30,
        IntentTarget::ControlPanel("taskschd.msc".into()),
    );
    push(
        "setting.nvidia",
        IntentKind::Setting,
        "Панель NVIDIA / Настройки GPU",
        "Настройки видеокарты NVIDIA GeForce RTX, 3D-параметры и дисплей",
        "нвидиа нвидия nvidia geforce rtx драйвер видеокарты панель nvidia gpu control panel",
        ParamKind::None,
        IntentRisk::Safe,
        30,
        IntentTarget::ControlPanel("nvcplui.exe".into()),
    );

    // --- Curated Windows 11 Settings (`ms-settings:` & Control Panel) ---
    let win_settings: &[(&str, &str, &str, &str, bool)] = &[
        (
            "setting.display",
            "Настройки экрана и дисплея (Разрешение, масштаб, мониторы)",
            "ms-settings:display",
            "экран дисплей монитор разрешение масштаб dpi два монитора второй экран ориентация display screen resolution scale monitors",
            false,
        ),
        (
            "setting.display_hz",
            "Частота обновления экрана (Герцовка Hz, расширенный дисплей)",
            "ms-settings:display-advanced",
            "герцовка герцы частота обновления экрана монитора hz 60 120 144 165 240 плавность refresh rate advanced display",
            false,
        ),
        (
            "setting.graphics",
            "Настройки графики и выбора видеокарты для приложений",
            "ms-settings:display-advancedgraphics",
            "графика видеокарта выбор gpu аппаратное ускорение hags планирование графики graphics gpu preference",
            false,
        ),
        (
            "setting.hdr",
            "Настройки HDR и цветопередачи экрана",
            "ms-settings:display-advancedgraphics-default",
            "hdr авто hdr цвета дисплея широкий динамический диапазон",
            false,
        ),
        (
            "setting.sound",
            "Настройки звука, устройств вывода и ввода",
            "ms-settings:sound",
            "звук аудио устройства вывода колонки наушники микрофон выбор динамиков выход звука sound audio output input devices",
            false,
        ),
        (
            "setting.sound_mixer",
            "Микшер громкости приложений",
            "ms-settings:apps-volume",
            "микшер громкости звук отдельных программ приложения тише громче volume mixer per app sound",
            false,
        ),
        (
            "setting.sound_classic",
            "Классическая панель звука (mmsys.cpl)",
            "mmsys.cpl",
            "старая панель звука воспроизведение запись свойства динамиков частота дискретизации mmsys",
            true,
        ),
        (
            "setting.bluetooth",
            "Bluetooth и беспроводные устройства (Наушники, колонки, геймпад)",
            "ms-settings:bluetooth",
            "блютуз блютус bluetooth подключить беспроводные наушники колонка геймпад джойстик клавиатура мышь сопряжение устройства headphones wireless devices",
            false,
        ),
        (
            "setting.wifi",
            "Wi-Fi и беспроводные сети",
            "ms-settings:network-wifi",
            "вайфай вай фай wifi wi-fi беспроводная сеть роутер интернет подключиться к сети wireless network",
            false,
        ),
        (
            "setting.ethernet",
            "Ethernet и проводная сеть (IP, DNS)",
            "ms-settings:network-ethernet",
            "ethernet кабель проводной интернет сеть dns ip адрес сетевое подключение lan",
            false,
        ),
        (
            "setting.network_status",
            "Сеть и интернет (Общие настройки, сброс сети)",
            "ms-settings:network-status",
            "сеть интернет нет интернета проблемы с сетью сетевые настройки network internet",
            false,
        ),
        (
            "setting.vpn",
            "Настройки VPN подключений",
            "ms-settings:network-vpn",
            "впн vpn туннель прокси обход приватная сеть",
            false,
        ),
        (
            "setting.proxy",
            "Настройки прокси-сервера",
            "ms-settings:network-proxy",
            "прокси proxy сервер http socks",
            false,
        ),
        (
            "setting.ncpa",
            "Сетевые подключения и адаптеры (ncpa.cpl)",
            "ncpa.cpl",
            "сетевые подключения сетевые адаптеры подключения сетевая карта ethernet wifi network connections ncpa",
            true,
        ),
        (
            "setting.apps",
            "Установленные приложения и удаление программ",
            "ms-settings:appsfeatures",
            "удалить программу приложения список программ деинсталляция софт apps uninstall programs features",
            false,
        ),
        (
            "setting.default_apps",
            "Приложения по умолчанию (Браузер, файлы)",
            "ms-settings:defaultapps",
            "приложения по умолчанию ассоциации файлов открыть с помощью браузер по умолчанию default apps",
            false,
        ),
        (
            "setting.startup",
            "Автозагрузка программ при старте Windows",
            "ms-settings:startupapps",
            "автозагрузка автозапуск программы при старте включении компа startup apps boot",
            false,
        ),
        (
            "setting.storage",
            "Память и хранилище дисков (Очистка места)",
            "ms-settings:storagesense",
            "место на диске мало места хранилище очистка диска временные файлы storage disk space cleanup",
            false,
        ),
        (
            "setting.disks",
            "Диски и тома (NVMe, SSD, разделы)",
            "ms-settings:disks-volumes",
            "диски тома разделы накопители ssd nvme hdd disks volumes",
            false,
        ),
        (
            "setting.power",
            "Питание, сон и отключение экрана",
            "ms-settings:powersleep",
            "питание сон спящий режим отключение экрана энергопотребление батарея power sleep screen timeout",
            false,
        ),
        (
            "setting.power_classic",
            "Схемы электропитания (powercfg.cpl)",
            "powercfg.cpl",
            "схема питания высокая производительность электропитание план питания powercfg power plan",
            true,
        ),
        (
            "setting.language",
            "Язык системы и раскладка клавиатуры",
            "ms-settings:regionlanguage",
            "язык раскладка клавиатуры русский английский переключение языка язык ввода language keyboard layout region",
            false,
        ),
        (
            "setting.typing",
            "Ввод текста и автоисправление клавиатуры",
            "ms-settings:typing",
            "ввод печать орфография автоисправление клавиатура typing keyboard",
            false,
        ),
        (
            "setting.mouse",
            "Настройки мыши (Скорость курсора, колёсико)",
            "ms-settings:mousetouchpad",
            "мышь мышка курсор скорость мыши чувствительность прокрутка колесико тачпад mouse cursor pointer scroll",
            false,
        ),
        (
            "setting.mouse_classic",
            "Классические свойства мыши (Ускорение, main.cpl)",
            "main.cpl",
            "ускорение мыши повышенная точность указателя двойной клик main.cpl mouse properties",
            true,
        ),
        (
            "setting.time",
            "Дата, время и часовой пояс",
            "ms-settings:dateandtime",
            "время дата часы часовой пояс синхронизация времени time date clock timezone",
            false,
        ),
        (
            "setting.update",
            "Центр обновления Windows",
            "ms-settings:windowsupdate",
            "обновления виндовс апдейт windows update patch",
            false,
        ),
        (
            "setting.security",
            "Безопасность Windows и Защитник",
            "ms-settings:windowsdefender",
            "безопасность антивирус защитник дефендер вирусы security defender antivirus",
            false,
        ),
        (
            "setting.firewall",
            "Брандмауэр Windows (firewall.cpl)",
            "firewall.cpl",
            "брандмауэр фаервол файрвол порты сеть защита firewall",
            true,
        ),
        (
            "setting.privacy_mic",
            "Приватность: доступ приложений к микрофону",
            "ms-settings:privacy-microphone",
            "доступ к микрофону не работает микрофон разрешения приватность privacy microphone permission",
            false,
        ),
        (
            "setting.privacy_cam",
            "Приватность: доступ приложений к веб-камере",
            "ms-settings:privacy-webcam",
            "веб камера доступ к камере не работает камера приватность privacy camera webcam",
            false,
        ),
        (
            "setting.personalize",
            "Персонализация, обои и темы Windows",
            "ms-settings:personalization",
            "персонализация оформление тема обои рабочий стол personalization theme",
            false,
        ),
        (
            "setting.colors",
            "Цвета и тёмная / светлая тема Windows",
            "ms-settings:colors",
            "цвета темная тема светлая тема прозрачность акцент colors dark mode light mode",
            false,
        ),
        (
            "setting.fonts",
            "Шрифты Windows (C:\\Windows\\Fonts — установка и просмотр)",
            "C:\\Windows\\Fonts",
            "шрифты установить шрифт fonts typography c:\\windows\\fonts",
            false,
        ),
        (
            "setting.clipboard",
            "Настройки буфера обмена Windows",
            "ms-settings:clipboard",
            "буфер обмена история копирования clipboard",
            false,
        ),
        (
            "setting.multitasking",
            "Многозадачность и привязка окон (Snap)",
            "ms-settings:multitasking",
            "многозадачность привязка окон snap alt tab multitasking",
            false,
        ),
        (
            "setting.printers",
            "Принтеры и сканеры",
            "ms-settings:printers",
            "принтер печать сканер pdf printers scanners",
            false,
        ),
        (
            "setting.usb",
            "Настройки USB устройств",
            "ms-settings:usb",
            "usb юсб флешка флешки порты",
            false,
        ),
        (
            "setting.about",
            "О системе (Характеристики ПК, имя, Windows)",
            "ms-settings:about",
            "о системе характеристики пк процессор озу версия виндовс железо about system specs pc",
            false,
        ),
        (
            "setting.env",
            "Переменные среды и свойства системы (sysdm.cpl)",
            "sysdm.cpl",
            "переменные среды path env файл подкачки свойства системы sysdm environment variables",
            true,
        ),
        (
            "setting.devmgmt",
            "Диспетчер устройств и драйверы (devmgmt.msc)",
            "devmgmt.msc",
            "диспетчер устройств драйверы оборудование железо device manager drivers devmgmt",
            true,
        ),
        (
            "setting.recovery",
            "Восстановление Windows и сброс системы",
            "ms-settings:recovery",
            "восстановление сброс переустановка безопасный режим recovery reset",
            false,
        ),
        (
            "setting.gaming",
            "Игровой режим Windows (Game Mode)",
            "ms-settings:gaming-gamemode",
            "игровой режим windows game mode игры оптимизация",
            false,
        ),
        (
            "setting.accounts",
            "Учётные записи и вход (Пароль, PIN)",
            "ms-settings:signinoptions",
            "пароль пин вход учетная запись пользователь аккаунт password pin account signin",
            false,
        ),
        (
            "setting.accessibility",
            "Специальные возможности (Лупа, контраст, субтитры)",
            "ms-settings:easeofaccess-display",
            "специальные возможности размер текста курсор лупа accessibility ease of access",
            false,
        ),
    ];

    for &(id, title, uri, kw, is_cpl) in win_settings {
        let native_target = match id {
            "setting.sound" | "setting.sound_mixer" => {
                Some(IntentTarget::RustwinCmd(vec!["hub".into(), "audio".into()]))
            }
            "setting.bluetooth" => {
                Some(IntentTarget::RustwinCmd(vec!["hub".into(), "bluetooth".into()]))
            }
            "setting.wifi" => Some(IntentTarget::RustwinCmd(vec!["hub".into(), "wifi".into()])),
            "setting.vpn" => Some(IntentTarget::RustwinCmd(vec!["hub".into(), "vpn".into()])),
            "setting.apps" => Some(IntentTarget::RustwinCmd(vec!["hub".into(), "apps".into()])),
            "setting.startup" => {
                Some(IntentTarget::RustwinCmd(vec!["hub".into(), "startup".into()]))
            }
            "setting.storage" | "setting.disks" => {
                Some(IntentTarget::RustwinCmd(vec!["hub".into(), "netdisk".into()]))
            }
            "setting.privacy_mic" | "setting.privacy_cam" => {
                Some(IntentTarget::RustwinCmd(vec!["hub".into(), "tools".into()]))
            }
            "setting.personalize" | "setting.colors" => {
                Some(IntentTarget::RustwinCmd(vec!["hub".into(), "settings".into()]))
            }
            "setting.fonts" => Some(IntentTarget::RustwinCmd(vec!["hub".into(), "fonts".into()])),
            "setting.env" => Some(IntentTarget::RustwinCmd(vec!["hub".into(), "env".into()])),
            "setting.usb" => Some(IntentTarget::RustwinCmd(vec!["hub".into(), "usb".into()])),
            "setting.clipboard" => Some(IntentTarget::RustwinCmd(vec!["clip".into(), "ui".into()])),
            _ => None,
        };
        let target = if let Some(nt) = native_target {
            nt
        } else if is_cpl {
            IntentTarget::ControlPanel(uri.into())
        } else {
            IntentTarget::Uri(uri.into())
        };
        push(
            id,
            IntentKind::Setting,
            title,
            uri,
            kw,
            ParamKind::None,
            IntentRisk::Safe,
            24,
            target,
        );
    }

    // Load additional real Windows 11 settings from `settings-catalogue.tsv` (deduped by URI,
    // including the original ms-settings:* URIs of items now routed natively to RustWin Hub).
    let mut seen_uris: HashSet<String> = items
        .iter()
        .filter_map(|it| match &it.target {
            IntentTarget::Uri(u) => Some(u.to_ascii_lowercase()),
            _ => None,
        })
        .collect();
    for &(_, _, uri, _, _) in win_settings {
        seen_uris.insert(uri.to_ascii_lowercase());
    }
    let cat_tsv = crate::paths::discover_rustyfiles_data_dirs()
        .into_iter()
        .map(|d| d.join("settings-catalogue.tsv"))
        .find(|p| p.is_file())
        .unwrap_or_else(|| data_dir().join("settings-catalogue.tsv"));
    if let Ok(raw) = fs::read_to_string(cat_tsv) {
        let mut added = 0usize;
        for line in raw.lines().skip(1) {
            if added >= 250 {
                break;
            }
            let cols: Vec<&str> = line.split('\t').collect();
            if cols.len() < 4 {
                continue;
            }
            let title = cols[0].trim();
            let category = cols[1].trim();
            let action = cols[2].trim();
            let kw = cols[3].trim();
            if let Some(uri) = action.strip_prefix("page:") {
                let uri_clean = uri.trim();
                let uri_l = uri_clean.to_ascii_lowercase();
                let uri_safe = uri_l.starts_with("ms-settings:")
                    && uri_clean.len() <= 96
                    && uri_clean
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '-' | '_' | '/'));
                if uri_safe && seen_uris.insert(uri_l) && !title.is_empty() {
                    let safe_id = format!("setting.tsv.{added}");
                    items.push(IntentItem {
                        id: safe_id,
                        kind: IntentKind::Setting,
                        title: format!("{title} ({category})"),
                        subtitle: uri_clean.into(),
                        keywords: format!("{title} {category} {kw}"),
                        param_kind: ParamKind::None,
                        risk: IntentRisk::Safe,
                        priority: 8,
                        target: IntentTarget::Uri(uri_clean.into()),
                    });
                    added += 1;
                }
            }
        }
    }

    items
}

/// Curated contextual descriptions for Ishenbe ecosystem & common workspace folders (ONLY attached when path exists!).
fn known_project_description(folder_name_lower: &str) -> Option<(&'static str, &'static str)> {
    match folder_name_lower {
        "rustwin" => Some((
            "RustWin — native Windows 11 control plane in Rust",
            "раствин кастомная ос оболочка панель задач поиск rustwin os",
        )),
        #[cfg(feature = "ai-ecosystem")]
        "mei" => Some((
            "Mei — local AI assistant",
            "мэй ассистент помощник модели gguf mei assistant models",
        )),
        #[cfg(feature = "ai-ecosystem")]
        "ishenbe-browser" => Some((
            "Ishenbe Browser — Chromium browser with agent controls",
            "ишенбе браузер кастомный браузер browser",
        )),
        _ => None,
    }
}

fn discover_real_folders() -> Vec<IntentItem> {
    let mut out = Vec::with_capacity(96);
    let mut seen: HashSet<String> = HashSet::new();

    let mut add_folder = |id: String, title: String, path: PathBuf, kw: String, priority: i32| {
        if !path.is_dir() {
            return;
        }
        let key = path.to_string_lossy().to_ascii_lowercase();
        if !seen.insert(key) {
            return;
        }
        let sub = path.to_string_lossy().into_owned();
        out.push(IntentItem {
            id,
            kind: IntentKind::Folder,
            title,
            subtitle: sub,
            keywords: kw,
            param_kind: ParamKind::None,
            risk: IntentRisk::Safe,
            priority,
            target: IntentTarget::Folder(path),
        });
    };

    // 1. User Known Folders
    if let Ok(profile) = std::env::var("USERPROFILE") {
        let base = PathBuf::from(&profile);
        let known: &[(&str, &str, &str, &str)] = &[
            (
                "folder.downloads",
                "Downloads",
                "Папка: Загрузки (Downloads — скачанные файлы из браузера)",
                "загрузки скачанные файлы куда сохранились падают из браузера скачалось загруженные интернет downloads",
            ),
            (
                "folder.desktop",
                "Desktop",
                "Папка: Рабочий стол (Desktop)",
                "папка рабочий стол файлы на рабочем столе desktop",
            ),
            (
                "folder.documents",
                "Documents",
                "Папка: Документы (Documents)",
                "документы файлы ворд текст отчеты пдф documents docs",
            ),
            (
                "folder.pictures",
                "Pictures",
                "Папка: Изображения (Pictures)",
                "картинки изображения фото фотографии галерея pictures images photos",
            ),
            (
                "folder.screenshots",
                r"Pictures\Screenshots",
                "Папка: Скриншоты (Screenshots)",
                "скриншоты снимки экрана скрины screenshots captures",
            ),
            (
                "folder.videos",
                "Videos",
                "Папка: Видео (Videos)",
                "видео ролики фильмы записи экрана videos movies",
            ),
            (
                "folder.music",
                "Music",
                "Папка: Музыка (Music)",
                "музыка аудио треки песни звуки music audio",
            ),
        ];
        for &(id, rel, title, kw) in known {
            add_folder(id.into(), title.into(), base.join(rel), kw.into(), 38);
        }
    }
    if let Ok(appdata) = std::env::var("APPDATA") {
        add_folder(
            "folder.appdata".into(),
            "Папка: AppData (Roaming)".into(),
            PathBuf::from(appdata),
            "appdata roaming конфиги настройки программ данные приложений".into(),
            20,
        );
    }
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        add_folder(
            "folder.localappdata".into(),
            "Папка: AppData (Local)".into(),
            PathBuf::from(local),
            "localappdata local кэш программ локальные данные".into(),
            18,
        );
    }

    // 2. Recent folders from `folder_history.json` (verified `is_dir()`, filters mojibake!)
    let hist_path = crate::paths::discover_rustyfiles_data_dirs()
        .into_iter()
        .map(|d| d.join("folder_history.json"))
        .find(|p| p.is_file())
        .unwrap_or_else(|| data_dir().join("folder_history.json"));
    if let Ok(raw) = fs::read_to_string(hist_path) {
        for (idx, p_str) in extract_json_paths(&raw).into_iter().take(25).enumerate() {
            let pb = PathBuf::from(&p_str);
            if pb.is_dir() {
                let name = pb
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| p_str.clone());
                let name_l = name.to_ascii_lowercase();
                let extra = known_project_description(&name_l)
                    .map_or("", |(_, kw)| kw);
                add_folder(
                    format!("folder.recent.{idx}"),
                    format!("Папка: {name} (Недавняя)"),
                    pb,
                    format!("папка недавняя {name} {} {extra}", translit_ru_to_en(&name)),
                    30,
                );
            }
        }
    }

    // 3. Real project / top-level folders across local drives (D:\, E:\, F:\)
    let skip_names: HashSet<&str> = [
        "$recycle.bin",
        "system volume information",
        "recovery",
        "windows",
        "program files",
        "program files (x86)",
        "programdata",
        "perflogs",
        "msocache",
        "config.msi",
        "documents and settings",
        "pagefile.sys",
        "swapfile.sys",
    ]
    .into_iter()
    .collect();

    let mut discovered_n = 0usize;
    for drive in ['D', 'E', 'F'] {
        let root = PathBuf::from(format!("{drive}:\\"));
        let Ok(rd) = fs::read_dir(&root) else {
            continue;
        };
        let mut entries: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        entries.sort();

        for path in entries {
            if discovered_n >= 90 {
                break;
            }
            let Some(name_os) = path.file_name() else {
                continue;
            };
            let name = name_os.to_string_lossy().into_owned();
            let name_l = name.to_ascii_lowercase();
            if name.starts_with('.') || name.starts_with('$') || skip_names.contains(name_l.as_str()) {
                continue;
            }
            let (title, kw, prio) = if let Some((desc, extra_kw)) = known_project_description(&name_l) {
                (
                    format!("Папка: {desc}"),
                    format!("{name} {extra_kw} {}", translit_ru_to_en(&name)),
                    34,
                )
            } else {
                (
                    format!("Папка: {name} ({drive}:\\)"),
                    format!("{name} {}", translit_ru_to_en(&name)),
                    16,
                )
            };
            add_folder(format!("folder.{drive}.{discovered_n}"), title, path.clone(), kw, prio);
            discovered_n += 1;

            // Check common nested workspace roots (e.g. `Projects\*`, `Tools\*`)
            if matches!(name_l.as_str(), "pipeline" | "tools" | "projects")
                && let Ok(sub_rd) = fs::read_dir(&path)
            {
                for sub_entry in sub_rd.flatten().take(12) {
                    let sp = sub_entry.path();
                    if !sp.is_dir() {
                        continue;
                    }
                    let sname = sp
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    let sname_l = sname.to_ascii_lowercase();
                    if sname.is_empty() || sname.starts_with('.') {
                        continue;
                    }
                    let (stitle, skw, sprio) = if let Some((d, ekw)) = known_project_description(&sname_l) {
                        (
                            format!("Папка: {d}"),
                            format!("{sname} {ekw} {}", translit_ru_to_en(&sname)),
                            32,
                        )
                    } else {
                        (
                            format!("Папка: {name}\\{sname}"),
                            format!("{name} {sname} {}", translit_ru_to_en(&sname)),
                            14,
                        )
                    };
                    add_folder(format!("folder.{drive}.sub.{discovered_n}"), stitle, sp, skw, sprio);
                    discovered_n += 1;
                }
            }
        }
    }

    out
}

/// Extracts string values that look like Windows directory paths (`C:\...`, `D:\...`) from JSON.
/// Pure char-iterator parser with `\uXXXX` decoding (impossible to panic on multibyte UTF-8 escapes!).
fn extract_json_paths(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch != '"' {
            continue;
        }
        let mut s = String::new();
        while let Some(c) = chars.next() {
            if c == '"' {
                break;
            }
            if c == '\\' {
                match chars.next() {
                    Some('\\') => s.push('\\'),
                    Some('"') => s.push('"'),
                    Some('/') => s.push('/'),
                    Some('n') => s.push('\n'),
                    Some('r') => s.push('\r'),
                    Some('t') => s.push('\t'),
                    Some('u') => {
                        let mut hex = String::with_capacity(4);
                        for _ in 0..4 {
                            if let Some(h) = chars.next() {
                                hex.push(h);
                            }
                        }
                        if hex.len() == 4
                            && let Ok(code) = u32::from_str_radix(&hex, 16)
                            && let Some(dec) = char::from_u32(code)
                        {
                            s.push(dec);
                        }
                    }
                    Some(other) => s.push(other),
                    None => break,
                }
            } else {
                s.push(c);
            }
        }
        let b = s.as_bytes();
        if b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'\\' | b'/') {
            out.push(s);
        }
    }
    out
}

/// Builds the full live catalog (curated Settings + OS Actions + verified Real Folders).
pub fn build_catalog() -> Vec<IntentItem> {
    let mut items = curated_settings_and_actions();
    items.extend(discover_real_folders());
    items
}

// ---------------- T0: Fast Deterministic Fuzzy Matcher (<2 ms) ----------------

fn score_single_variant(q_norm: &str, item: &IntentItem, title_norm: &str, kw_norm: &str, sub_norm: &str) -> i32 {
    let all_toks: Vec<&str> = q_norm.split_whitespace().collect();
    if all_toks.is_empty() {
        return 0;
    }
    let content_toks: Vec<&str> = all_toks.iter().copied().filter(|t| !is_stop_word(t)).collect();
    let tokens = if content_toks.is_empty() { &all_toks } else { &content_toks };

    let title_words: Vec<&str> = title_norm.split_whitespace().collect();
    let kw_words: Vec<&str> = kw_norm.split_whitespace().collect();
    let sub_words: Vec<&str> = sub_norm.split_whitespace().collect();

    let mut sum = 0i32;
    let mut matched_count = 0usize;

    // Exact phrase bonus
    let compact_q = tokens.join(" ");
    if tokens.len() >= 2 && (title_norm.contains(&compact_q) || kw_norm.contains(&compact_q)) {
        sum += 240;
    }

    for &tok in tokens {
        let stem = light_stem(tok);
        let tok_chars: Vec<char> = tok.chars().collect();
        let max_typo = if tok_chars.len() >= 6 {
            2
        } else if tok_chars.len() >= 4 {
            1
        } else {
            0
        };

        let mut best_tok = 0i32;

        // 1. Exact word match in title / keywords / subtitle
        if title_words.contains(&tok) {
            best_tok = 340;
        } else if kw_words.contains(&tok) {
            best_tok = 300;
        } else if sub_words.contains(&tok) {
            best_tok = 260;
        } else if title_words.iter().any(|w| w.starts_with(tok) || (stem.len() >= 3 && w.starts_with(stem))) {
            best_tok = 250;
        } else if kw_words.iter().any(|w| w.starts_with(tok) || (stem.len() >= 3 && w.starts_with(stem))) {
            best_tok = 220;
        } else if title_norm.contains(tok) || (stem.chars().count() >= 4 && title_norm.contains(stem)) {
            best_tok = 190;
        } else if kw_norm.contains(tok) || (stem.chars().count() >= 4 && kw_norm.contains(stem)) {
            best_tok = 175;
        } else if sub_norm.contains(tok) {
            best_tok = 155;
        } else if max_typo > 0 {
            // Damerau-Levenshtein typo tolerance against title & keyword words
            let hit_title = title_words.iter().any(|w| {
                let wc: Vec<char> = w.chars().collect();
                damerau_within(&tok_chars, &wc, max_typo)
            });
            if hit_title {
                best_tok = 150;
            } else {
                let hit_kw = kw_words.iter().any(|w| {
                    let wc: Vec<char> = w.chars().collect();
                    damerau_within(&tok_chars, &wc, max_typo)
                });
                if hit_kw {
                    best_tok = 135;
                }
            }
        }

        if best_tok > 0 {
            matched_count += 1;
            sum += best_tok;
        }
    }

    if matched_count == 0 {
        return 0;
    }

    // Coverage ratio bonus so matching 2/2 tokens strongly beats matching 1/3!
    let coverage = (matched_count * 100) / tokens.len();
    let mut final_score = (sum * (coverage as i32 + 40)) / 140;

    // Gentle category cue boost (user explicitly says "папка" -> favor Folder, "настройк" -> Setting)
    let asks_folder = q_norm.contains("папк")
        || q_norm.contains("директор")
        || q_norm.contains("folder")
        || q_norm.contains("каталог")
        || q_norm.contains("куда сохран")
        || q_norm.contains("где леж");
    let asks_setting = q_norm.contains("настро")
        || q_norm.contains("параметр")
        || q_norm.contains("setting")
        || q_norm.contains("помен");
    if asks_folder && item.kind == IntentKind::Folder {
        final_score += 90;
    } else if asks_setting && item.kind == IntentKind::Setting {
        final_score += 50;
    }

    // Small bounded priority tie-breaker (max 45, never overrides a real match difference)
    final_score + item.priority
}

/// Fast synchronous T0 lexical resolver (`<2 ms`, 0 network, 0 VRAM).
pub fn resolve_t0(query: &str, catalog: &[IntentItem], limit: usize) -> Vec<ResolvedIntent> {
    let trimmed = query.trim();
    if trimmed.is_empty() || catalog.is_empty() {
        return Vec::new();
    }

    let q_main = normalize_text(trimmed);
    let q_layout = normalize_text(&swap_keyboard_layout(trimmed));
    let q_translit = normalize_text(&translit_ru_to_en(trimmed));
    let parsed_num = parse_ru_en_number(trimmed);
    let parsed_rel = parse_relative_cue(trimmed);

    let mut scored: Vec<(i32, usize)> = Vec::with_capacity(32);
    for (idx, item) in catalog.iter().enumerate() {
        let t_norm = normalize_text(&item.title);
        let k_norm = normalize_text(&item.keywords);
        let s_norm = normalize_text(&item.subtitle);

        let mut best = score_single_variant(&q_main, item, &t_norm, &k_norm, &s_norm);
        if q_layout != q_main {
            let s2 = score_single_variant(&q_layout, item, &t_norm, &k_norm, &s_norm);
            best = best.max((s2 * 95) / 100);
        }
        if q_translit != q_main {
            let s3 = score_single_variant(&q_translit, item, &t_norm, &k_norm, &s_norm);
            best = best.max((s3 * 92) / 100);
        }

        if best >= 95 {
            scored.push((best, idx));
        }
    }

    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    scored
        .into_iter()
        .take(limit)
        .map(|(score, idx)| {
            let item = catalog[idx].clone();
            let (value, rel) = sanitize_params_for_item(&item, parsed_num, parsed_rel);
            ResolvedIntent {
                item,
                score,
                value,
                rel,
                tier: "T0",
            }
        })
        .collect()
}

/// Validates extracted numeric / relative parameters strictly against the chosen item's schema.
/// Prevents hallucinated numbers (e.g. `val: 5` on folder `"a5"`) from ever leaking through.
pub fn sanitize_params_for_item(
    item: &IntentItem,
    num: Option<u32>,
    rel: Option<RelAction>,
) -> (Option<u32>, Option<RelAction>) {
    match item.param_kind {
        ParamKind::None => (None, None),
        ParamKind::Percent => (num.map(|v| v.min(100)), rel),
        ParamKind::Desktop => {
            let valid_d = num.filter(|&d| (1..=6).contains(&d));
            (valid_d, None)
        }
        ParamKind::Toggle => (None, rel.filter(|r| matches!(r, RelAction::On | RelAction::Off))),
    }
}

// ---------------- T1 (embeddinggemma-2 :8779) + T2 (LFM3 GBNF :8778) ----------------

const MAX_HTTP_BODY_BYTES: usize = 4 * 1024 * 1024;

/// Decodes an HTTP/1.1 `Transfer-Encoding: chunked` body with checked arithmetic and a hard cap.
fn decode_chunked_body(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(raw.len().min(65536));
    let mut pos = 0usize;
    while pos < raw.len() {
        let Some(rel_crlf) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Err("truncated chunked size line".into());
        };
        let size_line = std::str::from_utf8(&raw[pos..pos + rel_crlf])
            .map_err(|_| "non-utf8 chunk size".to_string())?;
        let hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex, 16)
            .map_err(|_| format!("invalid chunk hex '{hex}'"))?;
        pos = pos
            .checked_add(rel_crlf + 2)
            .ok_or_else(|| "chunk offset overflow".to_string())?;
        if chunk_len == 0 {
            return Ok(out);
        }
        let end = pos
            .checked_add(chunk_len)
            .ok_or_else(|| "chunk length overflow".to_string())?;
        if end > raw.len() {
            return Err("truncated chunk payload".into());
        }
        if out.len().saturating_add(chunk_len) > MAX_HTTP_BODY_BYTES {
            return Err("chunked body exceeds 4 MiB cap".into());
        }
        out.extend_from_slice(&raw[pos..end]);
        pos = end
            .checked_add(2)
            .ok_or_else(|| "chunk trailer overflow".to_string())?;
        if pos > raw.len() || &raw[end..pos] != b"\r\n" {
            return Err("missing chunk CRLF terminator".into());
        }
    }
    Ok(out)
}

fn http_post_json(port: u16, path: &str, body: &str, timeout: Duration) -> Result<String, String> {
    let deadline = Instant::now() + timeout;
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let conn_to = timeout.min(Duration::from_millis(120));
    let mut stream = TcpStream::connect_timeout(&addr, conn_to)
        .map_err(|e| format!("connect :{port}: {e}"))?;
    let _ = stream.set_write_timeout(Some(timeout.min(Duration::from_millis(300))));

    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write :{port}: {e}"))?;

    let mut raw = Vec::with_capacity(4096);
    let mut buf = [0u8; 4096];
    while raw.len() < MAX_HTTP_BODY_BYTES {
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
            return Err(format!("timeout :{port}"));
        };
        if rem.is_zero() {
            return Err(format!("timeout :{port}"));
        }
        let _ = stream.set_read_timeout(Some(rem));
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let take = n.min(MAX_HTTP_BODY_BYTES.saturating_sub(raw.len()));
                raw.extend_from_slice(&buf[..take]);
            }
            Err(e) if raw.is_empty() => return Err(format!("read :{port}: {e}")),
            Err(e) => return Err(format!("partial read :{port}: {e}")),
        }
    }
    let Some(hdr_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err("invalid HTTP response".into());
    };
    let head = String::from_utf8_lossy(&raw[..hdr_end]);
    let status = head.lines().next().unwrap_or("");
    if !status.contains(" 200 ") {
        return Err(format!("HTTP {status}"));
    }
    let is_chunked = head.lines().any(|l| {
        l.to_ascii_lowercase().starts_with("transfer-encoding:")
            && l.to_ascii_lowercase().contains("chunked")
    });
    let body_bytes = &raw[hdr_end + 4..];
    if is_chunked {
        let decoded = decode_chunked_body(body_bytes)?;
        Ok(String::from_utf8_lossy(&decoded).into_owned())
    } else {
        Ok(String::from_utf8_lossy(body_bytes).into_owned())
    }
}

pub fn probe_port_health(port: u16) -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(80)) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(180)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(120)));
    let req = format!("GET /health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
    if stream.write_all(req.as_bytes()).is_err() {
        return false;
    }
    let mut buf = [0u8; 256];
    let n = stream.read(&mut buf).unwrap_or(0);
    String::from_utf8_lossy(&buf[..n]).contains(" 200 ")
}

fn parse_embedding_vectors(json: &str) -> Vec<Vec<f32>> {
    let mut out = Vec::new();
    let mut rest = json;
    while let Some(pos) = rest.find("\"embedding\"") {
        rest = &rest[pos + "\"embedding\"".len()..];
        let Some(open) = rest.find('[') else {
            break;
        };
        rest = &rest[open + 1..];
        let Some(close) = rest.find(']') else {
            break;
        };
        let mut vec = Vec::with_capacity(768);
        let mut valid = true;
        for tok in rest[..close].split(',') {
            let t = tok.trim();
            if t.is_empty() {
                continue;
            }
            match t.parse::<f32>() {
                Ok(v) if v.is_finite() => vec.push(v),
                _ => {
                    valid = false;
                    break;
                }
            }
        }
        if valid && !vec.is_empty() {
            // L2-normalize once so cosine similarity is a pure dot product
            let norm = vec.iter().map(|x| x * x).sum::<f32>().sqrt();
            if norm.is_finite() && norm > 1e-8 {
                for x in &mut vec {
                    *x /= norm;
                }
                out.push(vec);
            }
        }
        rest = &rest[close + 1..];
    }
    out
}

fn dot_sim(a: &[f32], b: &[f32]) -> Option<f32> {
    if a.is_empty() || a.len() != b.len() {
        return None;
    }
    let s: f32 = a.iter().zip(b.iter()).map(|(x, y)| x * y).sum();
    s.is_finite().then_some(s)
}

struct EmbedCache {
    sig: u64,
    vecs: Vec<(String, Vec<f32>)>,
}

static CATALOG_EMBED_CACHE: OnceLock<Mutex<Option<EmbedCache>>> = OnceLock::new();

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

fn catalog_embed_sig(subset: &[&IntentItem]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for it in subset {
        h ^= fnv1a_64(it.id.as_bytes());
        h = h.wrapping_mul(0x0100_0000_01b3);
        h ^= fnv1a_64(it.title.as_bytes());
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

fn embed_cache_path() -> PathBuf {
    data_dir().join("intent-embed-cache.bin")
}

fn load_disk_embed_cache(expected_sig: u64) -> Option<Vec<(String, Vec<f32>)>> {
    let raw = fs::read(embed_cache_path()).ok()?;
    if raw.len() < 20 || &raw[0..4] != b"RWI1" {
        return None;
    }
    let sig = u64::from_le_bytes(raw[4..12].try_into().ok()?);
    if sig != expected_sig {
        return None;
    }
    let count = u32::from_le_bytes(raw[12..16].try_into().ok()?) as usize;
    let dim = u32::from_le_bytes(raw[16..20].try_into().ok()?) as usize;
    if count == 0 || count > 512 || dim == 0 || dim > 4096 {
        return None;
    }
    let mut pos = 20usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        if pos + 2 > raw.len() {
            return None;
        }
        let id_len = u16::from_le_bytes([raw[pos], raw[pos + 1]]) as usize;
        pos += 2;
        if pos + id_len > raw.len() {
            return None;
        }
        let id = std::str::from_utf8(&raw[pos..pos + id_len]).ok()?.to_string();
        pos += id_len;
        let vec_bytes = dim.checked_mul(4)?;
        if pos + vec_bytes > raw.len() {
            return None;
        }
        let mut vec = Vec::with_capacity(dim);
        for chunk in raw[pos..pos + vec_bytes].as_chunks::<4>().0 {
            let v = f32::from_le_bytes(*chunk);
            if !v.is_finite() {
                return None;
            }
            vec.push(v);
        }
        pos += vec_bytes;
        out.push((id, vec));
    }
    Some(out)
}

fn save_disk_embed_cache(sig: u64, vecs: &[(String, Vec<f32>)]) {
    let Some((_, first_v)) = vecs.first() else {
        return;
    };
    let dim = first_v.len();
    if dim == 0 || vecs.iter().any(|(_, v)| v.len() != dim) {
        return;
    }
    let mut buf = Vec::with_capacity(20 + vecs.len() * (32 + dim * 4));
    buf.extend_from_slice(b"RWI1");
    buf.extend_from_slice(&sig.to_le_bytes());
    buf.extend_from_slice(&(vecs.len() as u32).to_le_bytes());
    buf.extend_from_slice(&(dim as u32).to_le_bytes());
    for (id, v) in vecs {
        let id_b = id.as_bytes();
        let len = id_b.len().min(u16::MAX as usize) as u16;
        buf.extend_from_slice(&len.to_le_bytes());
        buf.extend_from_slice(&id_b[..len as usize]);
        for &x in v {
            buf.extend_from_slice(&x.to_le_bytes());
        }
    }
    let path = embed_cache_path();
    if let Some(dir) = path.parent() {
        let _ = fs::create_dir_all(dir);
    }
    let tmp = path.with_extension(format!("{}.tmp", std::process::id()));
    if fs::write(&tmp, &buf).is_ok() {
        let _ = fs::rename(&tmp, &path);
    }
}

fn ensure_catalog_embeddings(catalog: &[IntentItem], deadline: Instant) -> Option<Vec<(String, Vec<f32>)>> {
    let subset: Vec<&IntentItem> = catalog.iter().filter(|it| it.priority >= 14).take(120).collect();
    if subset.is_empty() {
        return None;
    }
    let sig = catalog_embed_sig(&subset);

    let lock = CATALOG_EMBED_CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(guard) = lock.lock()
        && let Some(ref cached) = *guard
        && cached.sig == sig
    {
        return Some(cached.vecs.clone());
    }

    if let Some(disk_vecs) = load_disk_embed_cache(sig) {
        if let Ok(mut guard) = lock.lock() {
            *guard = Some(EmbedCache {
                sig,
                vecs: disk_vecs.clone(),
            });
        }
        return Some(disk_vecs);
    }

    if Instant::now() >= deadline || !probe_port_health(EMBED_PORT) {
        return None;
    }

    let mut vecs = Vec::with_capacity(subset.len());
    for chunk in subset.chunks(8) {
        let rem = deadline.checked_duration_since(Instant::now())?;
        if rem < Duration::from_millis(80) {
            return None;
        }
        let arr: Vec<String> = chunk
            .iter()
            .map(|it| {
                let text = format!("title: {} | text: {} {}", it.title, it.keywords, it.subtitle);
                format!("\"{}\"", json_escape(&text))
            })
            .collect();
        let body = format!("{{\"input\":[{}]}}", arr.join(","));
        let resp = http_post_json(EMBED_PORT, "/v1/embeddings", &body, rem).ok()?;
        let parsed = parse_embedding_vectors(&resp);
        if parsed.len() != chunk.len() {
            return None;
        }
        for (it, v) in chunk.iter().zip(parsed) {
            vecs.push((it.id.clone(), v));
        }
    }

    save_disk_embed_cache(sig, &vecs);
    if let Ok(mut guard) = lock.lock() {
        *guard = Some(EmbedCache {
            sig,
            vecs: vecs.clone(),
        });
    }
    Some(vecs)
}

fn query_t1_embeddings(query: &str, catalog: &[IntentItem], timeout: Duration) -> Option<Vec<(String, f32)>> {
    let deadline = Instant::now() + timeout;
    let cached = ensure_catalog_embeddings(catalog, deadline)?;
    let rem = deadline.checked_duration_since(Instant::now())?;
    if rem < Duration::from_millis(50) {
        return None;
    }
    let q_doc = format!("task: search result | query: {}", query.trim());
    let body = format!("{{\"input\":\"{}\"}}", json_escape(&q_doc));
    let resp = http_post_json(EMBED_PORT, "/v1/embeddings", &body, rem).ok()?;
    let qv = parse_embedding_vectors(&resp).into_iter().next()?;
    let mut ranked: Vec<(String, f32)> = cached
        .into_iter()
        .filter_map(|(id, dv)| dot_sim(&qv, &dv).map(|s| (id, s)))
        .collect();
    ranked.sort_by(|a, b| b.1.total_cmp(&a.1));
    ranked.truncate(12);
    Some(ranked)
}

/// Builds a strict GBNF grammar allowing ONLY `a1..aN | none` + bounded `val` + `rel`.
pub fn build_shortlist_gbnf(count: usize) -> String {
    let n = count.clamp(1, 12);
    let mut ids = Vec::with_capacity(n + 1);
    for i in 1..=n {
        ids.push(format!("\"a{i}\""));
    }
    ids.push("\"none\"".into());
    format!(
        "root ::= \"{{\\\"pick\\\":\\\"\" id \"\\\",\\\"val\\\":\" val \",\\\"rel\\\":\" rel \"}}\"\n\
         id ::= {}\n\
         val ::= \"null\" | [0-9] | [1-9][0-9] | \"100\"\n\
         rel ::= \"null\" | \"\\\"up\\\"\" | \"\\\"down\\\"\" | \"\\\"on\\\"\" | \"\\\"off\\\"\"\n",
        ids.join(" | ")
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GbnfPick {
    pub pick_index: Option<usize>, // 0-based index into shortlist (`a1` -> Some(0))
    pub val: Option<u32>,
    pub rel: Option<RelAction>,
}

/// Parses and validates the GBNF-constrained JSON emitted by the Tiny CPU LLM.
pub fn parse_gbnf_pick(raw: &str, shortlist_len: usize) -> Option<GbnfPick> {
    let pick_str = extract_json_str(raw, "pick")?;
    let pick_index = if pick_str == "none" {
        None
    } else {
        let num_s = pick_str.strip_prefix('a')?;
        let idx1 = num_s.parse::<usize>().ok()?;
        if idx1 >= 1 && idx1 <= shortlist_len {
            Some(idx1 - 1)
        } else {
            return None;
        }
    };

    let val = extract_json_u32(raw, "val").map(|v| v.min(100));
    let rel = extract_json_str(raw, "rel").and_then(|s| RelAction::parse(&s));
    Some(GbnfPick {
        pick_index,
        val,
        rel,
    })
}

fn extract_json_str(json: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\":");
    let pos = json.find(&pat)? + pat.len();
    let rest = json[pos..].trim_start();
    let body = rest.strip_prefix('"')?;
    let end = body.find('"')?;
    Some(body[..end].to_string())
}

fn extract_json_u32(json: &str, key: &str) -> Option<u32> {
    let pat = format!("\"{key}\":");
    let pos = json.find(&pat)? + pat.len();
    let rest = json[pos..].trim_start();
    if rest.starts_with("null") {
        return None;
    }
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<u32>().ok()
}

fn extract_openai_message_content(json: &str) -> Option<String> {
    let key = "\"content\":";
    let pos = json.find(key)? + key.len();
    let rest = json[pos..].trim_start();
    let body = rest.strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = body.chars();
    while let Some(ch) = chars.next() {
        if ch == '"' {
            return Some(out);
        }
        if ch == '\\' {
            match chars.next()? {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                'n' => out.push('\n'),
                'r' => {}
                't' => out.push('\t'),
                other => out.push(other),
            }
        } else {
            out.push(ch);
        }
    }
    None
}

fn query_t2_tiny_llm(
    query: &str,
    shortlist: &[&IntentItem],
    timeout: Duration,
) -> Option<GbnfPick> {
    if shortlist.is_empty() || !probe_port_health(TINY_LLM_PORT) {
        return None;
    }
    let slice = &shortlist[..shortlist.len().min(8)];
    let mut lines = String::with_capacity(512);
    for (idx, it) in slice.iter().enumerate() {
        lines.push_str(&format!("a{}: {}\n", idx + 1, it.title));
    }
    // Keep system prompt 100% STATIC so llama.cpp reuses its KV cache (`cache_prompt: true`),
    // and keep the dynamic shortlist ultra-compact (<= 8 titles) for ~850 ms CPU latency!
    let sys_prompt = "Ты роутер команд ОС RustWin. Из списка a1..a8 выбери один ID (или none), val (0..100 или null), rel (up/down/on/off или null).";
    let user_msg = format!("Список:\n{lines}Запрос: {}", query.trim());
    let grammar = build_shortlist_gbnf(slice.len());
    let payload = format!(
        "{{\"model\":\"local\",\"temperature\":0.0,\"max_tokens\":24,\"cache_prompt\":true,\
         \"grammar\":\"{}\",\"chat_template_kwargs\":{{\"enable_thinking\":false}},\
         \"messages\":[{{\"role\":\"system\",\"content\":\"{}\"}},{{\"role\":\"user\",\"content\":\"{}\"}}]}}",
        json_escape(&grammar),
        json_escape(sys_prompt),
        json_escape(&user_msg)
    );
    let resp = http_post_json(TINY_LLM_PORT, "/v1/chat/completions", &payload, timeout).ok()?;
    let content = extract_openai_message_content(&resp)?;
    parse_gbnf_pick(content.trim(), slice.len())
}

/// Full 3-tier resolver (`T0 <2ms` -> optional `T1 embeddinggemma-2 :8779 ~31ms` -> optional
/// `T2 LFM3-1.7B-3bpw GBNF :8778 ~480ms`). Never fails or blocks when AI servers are offline!
pub fn resolve_smart(
    query: &str,
    catalog: &[IntentItem],
    allow_llm: bool,
    llm_timeout: Duration,
    limit: usize,
) -> ResolveResponse {
    let t0 = Instant::now();
    let trimmed = query.trim();
    if trimmed.is_empty() || catalog.is_empty() {
        return ResolveResponse {
            query: trimmed.into(),
            engine: "T0".into(),
            elapsed_ms: 0,
            llm_used: false,
            embed_used: false,
            matches: Vec::new(),
        };
    }

    let by_id: HashMap<&str, usize> = catalog
        .iter()
        .enumerate()
        .map(|(i, it)| (it.id.as_str(), i))
        .collect();

    let det_num = parse_ru_en_number(trimmed);
    let det_rel = parse_relative_cue(trimmed);

    // 1. Always run T0 (<2 ms)
    let mut results = resolve_t0(trimmed, catalog, limit.max(12));
    let mut embed_used = false;
    let mut llm_used = false;

    // Decide whether semantic / LLM escalation helps
    let top1_score = results.first().map_or(0, |r| r.score);
    let top2_score = results.get(1).map_or(0, |r| r.score);
    let ambiguous = top1_score < 360 || (top1_score - top2_score) < 60;
    let natural_phrase = trimmed.chars().count() >= 5;

    // 2. Optional T1 Dense Embeddings (`:8779`, ~31 ms, 0 VRAM)
    if allow_llm && natural_phrase && (ambiguous || results.len() < 4)
        && let Some(t1_hits) = query_t1_embeddings(trimmed, catalog, Duration::from_millis(300))
    {
        embed_used = true;
        // Reciprocal Rank Fusion between T0 and T1
        let mut rrf: HashMap<usize, i32> = HashMap::new();
        for (rank, r) in results.iter().enumerate() {
            if let Some(&idx) = by_id.get(r.item.id.as_str()) {
                *rrf.entry(idx).or_insert(0) += 600 / (rank as i32 + 2) + (r.score / 2);
            }
        }
        for (rank, (id, sim)) in t1_hits.iter().enumerate() {
            if *sim >= 0.52
                && let Some(&idx) = by_id.get(id.as_str())
            {
                let bonus = ((sim * 420.0) as i32) + 520 / (rank as i32 + 2);
                *rrf.entry(idx).or_insert(0) += bonus;
            }
        }
        let mut fused: Vec<(i32, usize)> = rrf.into_iter().map(|(i, s)| (s, i)).collect();
        fused.sort_by_key(|a| std::cmp::Reverse(a.0));
        results = fused
            .into_iter()
            .take(limit.max(12))
            .map(|(score, idx)| {
                let item = catalog[idx].clone();
                let (value, rel) = sanitize_params_for_item(&item, det_num, det_rel);
                ResolvedIntent {
                    item,
                    score,
                    value,
                    rel,
                    tier: "T1",
                }
            })
            .collect();
    }

    // 3. Optional T2 Tiny-LLM GBNF Reranker (`:8778`, ~850 ms, 0 VRAM)
    // Run when query is natural language & (ambiguous OR multi-word weak lexical hit OR '?' prefix)
    let word_count = trimmed.split_whitespace().count();
    let score_gate = if word_count >= 3 { 540 } else { 420 };
    let needs_t2 = allow_llm
        && natural_phrase
        && (trimmed.starts_with('?') || top1_score < score_gate || results.is_empty());

    if needs_t2 {
        // Build closed shortlist of <= 8 real catalog items (0 hallucinations possible, ~850ms CPU!)
        let mut shortlist_idxs: Vec<usize> = Vec::with_capacity(8);
        let mut seen_idx: HashSet<usize> = HashSet::new();
        for r in results.iter().take(4) {
            if let Some(&idx) = by_id.get(r.item.id.as_str())
                && seen_idx.insert(idx)
            {
                shortlist_idxs.push(idx);
            }
        }
        // Always include diverse high-value core settings & user/project folders in the remaining
        // slots up to 8 so zero-keyword colloquial queries ("подсоединить уши без проводов",
        // "куда падают файлы из браузера") ALWAYS have the true target in the closed shortlist!
        let norm_q = normalize_text(trimmed);
        let prefers_folders = norm_q.contains("папк")
            || norm_q.contains("файл")
            || norm_q.contains("куда")
            || norm_q.contains("проект")
            || norm_q.contains("игр");
        let core_ids: &[&str] = if prefers_folders {
            &[
                "folder.downloads",
                "folder.documents",
                "folder.desktop",
                "setting.bluetooth",
                "hw.night_light",
                "hw.volume",
                "os.taskmgr",
                "setting.display_hz",
            ]
        } else {
            &[
                "setting.bluetooth",
                "hw.night_light",
                "hw.brightness",
                "hw.volume",
                "setting.display_hz",
                "setting.wifi",
                "folder.downloads",
                "os.taskmgr",
            ]
        };
        for &cid in core_ids {
            if shortlist_idxs.len() >= 8 {
                break;
            }
            if let Some(&idx) = by_id.get(cid)
                && seen_idx.insert(idx)
            {
                shortlist_idxs.push(idx);
            }
        }
        if shortlist_idxs.len() < 8 {
            for (i, it) in catalog.iter().enumerate() {
                if shortlist_idxs.len() >= 8 {
                    break;
                }
                if it.priority >= 30 && seen_idx.insert(i) {
                    shortlist_idxs.push(i);
                }
            }
        }

        let shortlist_refs: Vec<&IntentItem> = shortlist_idxs.iter().map(|&i| &catalog[i]).collect();
        if let Some(pick) = query_t2_tiny_llm(trimmed.trim_start_matches('?').trim(), &shortlist_refs, llm_timeout) {
            llm_used = true;
            if let Some(local_i) = pick.pick_index {
                let picked_item = shortlist_refs[local_i].clone();
                // Prefer deterministic numeral & directional cue parsers so a tiny quantized model
                // can NEVER invert brightness/volume ("помягче" -> brightness UP) or echo list IDs!
                let effective_num = det_num.or(if query_has_numeric_hint(trimmed) { pick.val } else { None });
                let effective_rel = det_rel.or(pick.rel.filter(|r| matches!(r, RelAction::On | RelAction::Off)));
                let (value, rel) = sanitize_params_for_item(&picked_item, effective_num, effective_rel);
                let promoted = ResolvedIntent {
                    item: picked_item.clone(),
                    score: 950,
                    value,
                    rel,
                    tier: "T2-AI",
                };
                results.retain(|r| r.item.id != picked_item.id);
                results.insert(0, promoted);
            }
        }
    }

    results.truncate(limit);
    #[cfg(feature = "ai-ecosystem")]
    let engine = match (llm_used, embed_used) {
        (true, true) => "T0+T1+T2(LFM3-GBNF)",
        (true, false) => "T0+T2(LFM3-GBNF)",
        (false, true) => "T0+T1(EmbeddingGemma)",
        (false, false) => "T0(Lexical)",
    };
    #[cfg(not(feature = "ai-ecosystem"))]
    let engine = match (llm_used, embed_used) {
        (true, true) => "T0+T1+T2(LocalAI)",
        (true, false) => "T0+T2(LocalAI)",
        (false, true) => "T0+T1(Semantic)",
        (false, false) => "T0(Lexical)",
    };

    ResolveResponse {
        query: trimmed.into(),
        engine: engine.into(),
        elapsed_ms: t0.elapsed().as_millis() as u64,
        llm_used,
        embed_used,
        matches: results,
    }
}

fn query_has_numeric_hint(q: &str) -> bool {
    q.chars().any(|c| c.is_ascii_digit()) || parse_ru_en_number(q).is_some()
}

/// Formats a `ResolveResponse` as clean JSON (for CLI `--json` and HUD `/api/intent/resolve`).
pub fn response_to_json(resp: &ResolveResponse) -> String {
    let items: Vec<String> = resp
        .matches
        .iter()
        .map(|m| {
            let val_s = m.value.map_or_else(|| "null".into(), |v| v.to_string());
            let rel_s = m
                .rel
                .map_or_else(|| "null".into(), |r| format!("\"{}\"", r.as_str()));
            let target_s = match &m.item.target {
                IntentTarget::Uri(u) => u.clone(),
                IntentTarget::ControlPanel(c) => c.clone(),
                IntentTarget::Folder(p) => p.to_string_lossy().into_owned(),
                IntentTarget::RustwinCmd(a) => format!("rustwin {}", a.join(" ")),
                IntentTarget::Hardware(op) => format!("hw:{op:?}"),
            };
            format!(
                "{{\"id\":\"{}\",\"kind\":\"{}\",\"badge\":\"{}\",\"title\":\"{}\",\"subtitle\":\"{}\",\"target\":\"{}\",\"score\":{},\"tier\":\"{}\",\"val\":{},\"rel\":{}}}",
                json_escape(&m.item.id),
                m.item.kind.as_str(),
                m.item.kind.badge(),
                json_escape(&m.item.title),
                json_escape(&m.item.subtitle),
                json_escape(&target_s),
                m.score,
                m.tier,
                val_s,
                rel_s
            )
        })
        .collect();
    format!(
        "{{\"ok\":true,\"query\":\"{}\",\"engine\":\"{}\",\"elapsed_ms\":{},\"llm_used\":{},\"embed_used\":{},\"matches\":[{}]}}",
        json_escape(&resp.query),
        json_escape(&resp.engine),
        resp.elapsed_ms,
        resp.llm_used,
        resp.embed_used,
        items.join(",")
    )
}

/// Checks if a real folder path still exists right before opening (TOCTOU guard).
pub fn is_valid_existing_folder(path: &Path) -> bool {
    path.is_absolute() && path.is_dir()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_catalog() -> Vec<IntentItem> {
        let mut cat = curated_settings_and_actions();
        cat.push(IntentItem {
            id: "folder.downloads".into(),
            kind: IntentKind::Folder,
            title: "Папка: Загрузки (Downloads)".into(),
            subtitle: r"C:\Users\Test\Downloads".into(),
            keywords: "загрузки скачанные файлы куда сохранились скачалось downloads".into(),
            param_kind: ParamKind::None,
            risk: IntentRisk::Safe,
            priority: 38,
            target: IntentTarget::Folder(PathBuf::from(r"C:\Users\Test\Downloads")),
        });
        cat.push(IntentItem {
            id: "folder.sample_game".into(),
            kind: IntentKind::Folder,
            title: "Папка: SampleGame — 3D игра проект".into(),
            subtitle: r"C:\Projects\SampleGame".into(),
            keywords: "папка проект игра хоррор 3д движок samplegame game".into(),
            param_kind: ParamKind::None,
            risk: IntentRisk::Safe,
            priority: 34,
            target: IntentTarget::Folder(PathBuf::from(r"C:\Projects\SampleGame")),
        });
        cat
    }

    #[test]
    fn parses_all_russian_and_english_numerals_including_teens_and_zero() {
        assert_eq!(parse_ru_en_number("ноль процентов"), Some(0));
        assert_eq!(parse_ru_en_number("одиннадцать"), Some(11));
        assert_eq!(parse_ru_en_number("двенадцать"), Some(12));
        assert_eq!(parse_ru_en_number("четырнадцать"), Some(14));
        assert_eq!(parse_ru_en_number("девятнадцать"), Some(19));
        assert_eq!(parse_ru_en_number("пятьдесят пять процентов"), Some(55));
        assert_eq!(parse_ru_en_number("сделай 60%"), Some(60));
        assert_eq!(parse_ru_en_number("игра на ue5"), None); // digit glued after letters ignored!
    }

    #[test]
    fn distinguishes_quieter_from_mute() {
        assert_eq!(parse_relative_cue("сделай звук чуть потише"), Some(RelAction::Down));
        assert_eq!(parse_relative_cue("звук тише"), Some(RelAction::Down));
        assert_eq!(parse_relative_cue("выключи звук"), Some(RelAction::Off));
        assert_eq!(parse_relative_cue("не выключай ночной свет"), Some(RelAction::On));
        assert_eq!(parse_relative_cue("не включай ночной свет"), Some(RelAction::Off));
        assert_eq!(parse_relative_cue("без звука"), Some(RelAction::Off));
        assert_eq!(parse_relative_cue("экран теплее"), Some(RelAction::Up));
        assert_eq!(parse_relative_cue("сделай потемнее"), Some(RelAction::Down));
        assert_eq!(parse_relative_cue("включи ночной свет"), Some(RelAction::On));
    }

    #[test]
    fn layout_swap_recovers_wrong_keyboard_layout() {
        assert_eq!(swap_keyboard_layout("lbcgtnxth"), "диспетчер");
        assert_eq!(swap_keyboard_layout("hfcrkflrf"), "раскладка");
        assert_eq!(swap_keyboard_layout("идууещщер"), "bleetooth");
        assert_eq!(swap_keyboard_layout("цшаш"), "wifi");
    }

    #[test]
    fn t0_resolves_vague_russian_settings_folders_typos_and_wrong_layout() {
        let cat = test_catalog();

        let r1 = resolve_t0("где поменять герцовку монитора", &cat, 5);
        assert_eq!(r1[0].item.id, "setting.display_hz");

        let r2 = resolve_t0("устали глаза сделай экран теплее на 60", &cat, 5);
        assert_eq!(r2[0].item.id, "hw.night_light");
        assert_eq!(r2[0].value, Some(60));
        assert_eq!(r2[0].rel, Some(RelAction::Up));

        let r3 = resolve_t0("открой папку с игрой хоррором", &cat, 5);
        assert_eq!(r3[0].item.id, "folder.sample_game");

        let r4 = resolve_t0("куда сохранились скачанные файлы", &cat, 5);
        assert_eq!(r4[0].item.id, "folder.downloads");

        let r5 = resolve_t0("подключить беспроводные наушники", &cat, 5);
        assert_eq!(r5[0].item.id, "setting.bluetooth");

        let r6 = resolve_t0("сделай звук чуть потише", &cat, 5);
        assert_eq!(r6[0].item.id, "hw.volume");
        assert_eq!(r6[0].rel, Some(RelAction::Down));

        let r7 = resolve_t0("что тормозит комп и жрет память", &cat, 5);
        assert_eq!(r7[0].item.id, "os.taskmgr");

        // Wrong keyboard layout (`lbcgtnxth` = `диспетчер`)
        let r8 = resolve_t0("lbcgtnxth", &cat, 5);
        assert_eq!(r8[0].item.id, "os.taskmgr");

        // Typo (`блютусз` / `диспетчир`)
        let r9 = resolve_t0("диспетчир задач", &cat, 5);
        assert_eq!(r9[0].item.id, "os.taskmgr");

        // `ё` normalization
        let r10 = resolve_t0("тёмная тема", &cat, 5);
        assert_eq!(r10[0].item.id, "setting.colors");

        // Regression test (Round 15 blocker #5): "сделай экран холоднее" MUST route to NightLight!
        let r11 = resolve_t0("сделай экран холоднее", &cat, 5);
        assert_eq!(r11[0].item.id, "hw.night_light");
        assert_eq!(r11[0].rel, Some(RelAction::Down));
    }

    #[test]
    fn json_path_extractor_and_chunked_decoder_handle_multibyte_and_malformed_safely() {
        // Regression test (Round 15 blocker #3): multibyte escape `"\я"` and `\uXXXX` MUST NOT panic!
        let paths = extract_json_paths(r#"["C:\\\я_weird", "C:\\\u0418\u0433\u0440\u0430", "C:\\Projects\\Workspace"]"#);
        assert_eq!(paths.len(), 3);
        assert_eq!(paths[1], "C:\\Игра");
        assert_eq!(paths[2], "C:\\Projects\\Workspace");

        // Regression test (Round 15 blocker #4): chunked HTTP decoding & non-finite vector rejection
        let chunked = b"7\r\n{\"pick\"\r\nB\r\n:\"a1\",\"val\"\r\n0\r\n\r\n";
        let dec = decode_chunked_body(chunked).unwrap();
        assert_eq!(String::from_utf8(dec).unwrap(), "{\"pick\":\"a1\",\"val\"");
        assert!(decode_chunked_body(b"ZZZZ\r\nabc\r\n").is_err());

        let vecs = parse_embedding_vectors(r#"{"embedding":[1.0, NaN]},{"embedding":[3.0, 4.0]}"#);
        assert_eq!(vecs.len(), 1);
        assert!(dot_sim(&[1.0, 0.0], &[1.0]).is_none());
        assert_eq!(parse_relative_cue("don't turn off night light"), Some(RelAction::On));
    }

    #[test]
    fn t0_resolves_russian_control_panel_and_cleaner_intents() {
        let cat = test_catalog();
        let check = |query: &str, expected_id: &str| {
            let hits = resolve_t0(query, &cat, 5);
            assert!(
                !hits.is_empty() && hits[0].item.id == expected_id,
                "query '{query}' expected top intent '{expected_id}', got {:?}",
                hits.first().map(|h| (&h.item.id, h.score))
            );
        };
        check("программы и компоненты", "hub.apps");
        check("удаление программ", "hub.apps");
        check("programs and features", "hub.apps");
        check("панель управления", "hub.settings");
        check("control panel", "hub.settings");
        check("уведомления", "hub.notifications");
        check("настройки уведомлений", "hub.notifications");
        check("notifications", "hub.notifications");
        assert_eq!(
            resolve_t0("программы и компоненты", &cat, 1)[0].item.target,
            IntentTarget::RustwinCmd(vec!["hub".into(), "apps".into()])
        );
        assert_eq!(
            resolve_t0("панель управления", &cat, 1)[0].item.target,
            IntentTarget::RustwinCmd(vec!["hub".into(), "settings".into()])
        );
        assert_eq!(
            resolve_t0("уведомления", &cat, 1)[0].item.target,
            IntentTarget::RustwinCmd(vec!["hub".into(), "notifications".into()])
        );
        check("службы", "setting.services");
        check("управление дисками", "setting.diskmgmt");
        check("планировщик заданий", "setting.taskschd");
        check("диспетчер устройств", "setting.devmgmt");
        check("сетевые подключения", "setting.ncpa");
        check("нвидиа", "setting.nvidia");
        check("nvidia", "setting.nvidia");
        check("очистка кэша", "hub.clean");
        check("почистить мусор", "hub.clean");
    }

    #[test]
    fn gbnf_parser_rejects_out_of_bounds_and_sanitizes_spurious_folder_numbers() {
        let g = build_shortlist_gbnf(5);
        assert!(g.contains("\"a5\""));
        assert!(!g.contains("\"a6\""));

        let ok = parse_gbnf_pick(r#"{"pick":"a5","val":5,"rel":"on"}"#, 5).unwrap();
        assert_eq!(ok.pick_index, Some(4));
        assert_eq!(ok.val, Some(5));

        // Out-of-bounds pick ("a9" when shortlist has 5) MUST be rejected!
        assert!(parse_gbnf_pick(r#"{"pick":"a9","val":null,"rel":null}"#, 5).is_none());
        // None pick is valid
        let none = parse_gbnf_pick(r#"{"pick":"none","val":null,"rel":null}"#, 5).unwrap();
        assert_eq!(none.pick_index, None);

        // Sanitizer strips spurious LLM `val: 5` and `rel: on` when item is a Folder!
        let cat = test_catalog();
        let folder = cat.iter().find(|i| i.id == "folder.sample_game").unwrap();
        assert_eq!(sanitize_params_for_item(folder, Some(5), Some(RelAction::On)), (None, None));
    }

    #[test]
    fn t0_resolves_wave1_native_utility_intents() {
        let cat = test_catalog();
        let check = |query: &str, expected_id: &str, expected_cmd: &[&str], expected_risk: IntentRisk| {
            let hits = resolve_t0(query, &cat, 5);
            assert!(
                !hits.is_empty() && hits[0].item.id == expected_id,
                "query '{query}' expected top intent '{expected_id}', got {:?}",
                hits.iter().take(3).map(|h| (&h.item.id, h.score)).collect::<Vec<_>>()
            );
            let expected_vec: Vec<String> = expected_cmd.iter().map(|s| (*s).to_string()).collect();
            assert_eq!(
                hits[0].item.target,
                IntentTarget::RustwinCmd(expected_vec),
                "wrong target for '{query}' -> '{expected_id}'"
            );
            assert_eq!(
                hits[0].item.risk, expected_risk,
                "wrong risk for '{query}' -> '{expected_id}'"
            );
        };

        // 1. Hub Tools
        check("инструменты раствин", "os.hub_tools", &["hub", "tools"], IntentRisk::Safe);
        check("tools utilities", "os.hub_tools", &["hub", "tools"], IntentRisk::Safe);

        // 2. File Locksmith
        check("кто держит файл", "os.locksmith", &["hub", "tools"], IntentRisk::Safe);
        check("файл не удаляется разблокировать", "os.locksmith", &["hub", "tools"], IntentRisk::Safe);
        check("locksmith file locked", "os.locksmith", &["hub", "tools"], IntentRisk::Safe);

        // 3. Port Killer
        check("кто занял порт", "os.port_killer", &["hub", "netdisk"], IntentRisk::Safe);
        check("убить порт", "os.port_killer", &["hub", "netdisk"], IntentRisk::Safe);
        check("port killer localhost 3000", "os.port_killer", &["hub", "netdisk"], IntentRisk::Safe);

        // 4. NVMe SMART
        check("смарт диска", "os.nvme_smart", &["hub", "netdisk"], IntentRisk::Safe);
        check("температура ssd износ диска", "os.nvme_smart", &["hub", "netdisk"], IntentRisk::Safe);
        check("nvme smart disk health", "os.nvme_smart", &["hub", "netdisk"], IntentRisk::Safe);

        // 5. Privacy Camera & Mic
        check("кто использует микрофон", "os.privacy_cam_mic", &["hub", "tools"], IntentRisk::Safe);
        check("кто использует камеру", "os.privacy_cam_mic", &["hub", "tools"], IntentRisk::Safe);
        check("отключить камеру", "os.privacy_cam_mic", &["hub", "tools"], IntentRisk::Safe);
        check("mic camera privacy", "os.privacy_cam_mic", &["hub", "tools"], IntentRisk::Safe);

        // 6. Monitor Off
        check("погасить монитор", "os.monitor_off", &["monitor-off"], IntentRisk::Safe);
        check("выключить экран", "os.monitor_off", &["monitor-off"], IntentRisk::Safe);
        check("выключи мониторы", "os.monitor_off", &["monitor-off"], IntentRisk::Safe);
        check("monitor off", "os.monitor_off", &["monitor-off"], IntentRisk::Safe);
        check("screen off", "os.monitor_off", &["monitor-off"], IntentRisk::Safe);

        // 7. Awake / Caffeine
        check("не засыпать", "os.awake", &["hub", "tools"], IntentRisk::Safe);
        check("не спать кофеин", "os.awake", &["hub", "tools"], IntentRisk::Safe);
        check("keep awake caffeine", "os.awake", &["hub", "tools"], IntentRisk::Safe);

        // 8. Reboot to BIOS / UEFI / WinRE (Confirm risk)
        check("перезагрузка в биос", "os.reboot_bios", &["hub", "tools"], IntentRisk::Confirm);
        check("войти в bios", "os.reboot_bios", &["hub", "tools"], IntentRisk::Confirm);
        check("reboot to bios", "os.reboot_bios", &["hub", "tools"], IntentRisk::Confirm);

        // 9. Pending Reboot & CBS.log
        check("нужна ли перезагрузка", "os.pending_reboot", &["hub", "tools"], IntentRisk::Safe);
        check("pending reboot cbs log", "os.pending_reboot", &["hub", "tools"], IntentRisk::Safe);
        check("ошибки обновлений", "os.pending_reboot", &["hub", "tools"], IntentRisk::Safe);

        // 10. Hung Windows
        check("зависшие окна", "os.hung_windows", &["hub", "tools"], IntentRisk::Safe);
        check("не отвечает окно", "os.hung_windows", &["hub", "tools"], IntentRisk::Safe);
        check("hung windows", "os.hung_windows", &["hub", "tools"], IntentRisk::Safe);
    }

    #[test]
    fn t0_resolves_wave2_privacy_and_diag_intents() {
        let cat = test_catalog();
        let check = |query: &str, expected_id: &str, expected_cmd: &[&str], expected_risk: IntentRisk| {
            let hits = resolve_t0(query, &cat, 5);
            assert!(
                !hits.is_empty() && hits[0].item.id == expected_id,
                "query '{query}' expected top intent '{expected_id}', got {:?}",
                hits.iter().take(3).map(|h| (&h.item.id, h.score)).collect::<Vec<_>>()
            );
            let expected_vec: Vec<String> = expected_cmd.iter().map(|s| (*s).to_string()).collect();
            assert_eq!(
                hits[0].item.target,
                IntentTarget::RustwinCmd(expected_vec),
                "wrong target for '{query}' -> '{expected_id}'"
            );
            assert_eq!(
                hits[0].item.risk, expected_risk,
                "wrong risk for '{query}' -> '{expected_id}'"
            );
        };

        // 1. FS Privacy & Metadata Stripper
        check("очистить метаданные", "os.fs_privacy", &["hub", "privacy-fs"], IntentRisk::Safe);
        check("убрать exif удалить gps", "os.fs_privacy", &["hub", "privacy-fs"], IntentRisk::Safe);
        check("strip metadata fs privacy", "os.fs_privacy", &["hub", "privacy-fs"], IntentRisk::Safe);

        // 2. USB Guard
        check("безопасность usb защита флешки", "os.usb_guard", &["hub", "privacy-fs"], IntentRisk::Safe);
        check("заблокировать autorun флешка только чтение", "os.usb_guard", &["hub", "privacy-fs"], IntentRisk::Safe);
        check("usb guard usb read only", "os.usb_guard", &["hub", "privacy-fs"], IntentRisk::Safe);

        // 3. Honest File Shredder (Confirm risk)
        check("шредер файла", "os.shred_file", &["hub", "privacy-fs"], IntentRisk::Confirm);
        check("надежно удалить файл безвозвратно", "os.shred_file", &["hub", "privacy-fs"], IntentRisk::Confirm);
        check("shred file secure delete", "os.shred_file", &["hub", "privacy-fs"], IntentRisk::Confirm);

        // 4. RAMMap & Working-Set Trim
        check("состав памяти сжать ram", "os.rammap", &["hub", "diag"], IntentRisk::Safe);
        check("rammap очистить рабочие наборы", "os.rammap", &["hub", "diag"], IntentRisk::Safe);
        check("trim working set memory map", "os.rammap", &["hub", "diag"], IntentRisk::Safe);

        // 5. BSOD Minidump Analyzer
        check("дампы bsod синий экран", "os.minidump", &["hub", "crashes"], IntentRisk::Safe);
        check("анализ bsod краш дамп", "os.minidump", &["hub", "crashes"], IntentRisk::Safe);
        check("minidump blue screen dump", "os.minidump", &["hub", "crashes"], IntentRisk::Safe);

        // 6. Native DNS Flush
        check("сбросить dns", "os.dns_flush", &["dns-flush"], IntentRisk::Safe);
        check("очистить кэш dns", "os.dns_flush", &["dns-flush"], IntentRisk::Safe);
        check("flush dns ipconfig flushdns", "os.dns_flush", &["dns-flush"], IntentRisk::Safe);

        // 7. Hosts & Ping / DNS Diagnostics
        check("файл hosts", "os.hosts_file", &["hub", "diag"], IntentRisk::Safe);
        check("редактировать hosts пинг", "os.hosts_file", &["hub", "diag"], IntentRisk::Safe);
        check("hosts file ping", "os.hosts_file", &["hub", "diag"], IntentRisk::Safe);

        // 8. Deep Autoruns & Environment Variables
        check("глубокий автозапуск", "os.deep_autoruns", &["hub", "diag"], IntentRisk::Safe);
        check("переменные среды autoruns", "os.deep_autoruns", &["hub", "diag"], IntentRisk::Safe);
        check("autoruns env vars ifeo", "os.deep_autoruns", &["hub", "diag"], IntentRisk::Safe);

        // 9. Zero-VRAM Color Picker
        check("пипетка цвета", "os.color_picker", &["color-pick"], IntentRisk::Safe);
        check("взять цвет с экрана", "os.color_picker", &["color-pick"], IntentRisk::Safe);
        check("color picker eyedropper", "os.color_picker", &["color-pick"], IntentRisk::Safe);
    }

    #[test]
    fn t0_resolves_wave25_confidentiality_intents() {
        let cat = test_catalog();
        let check = |query: &str, expected_id: &str, expected_cmd: &[&str], expected_risk: IntentRisk| {
            let hits = resolve_t0(query, &cat, 5);
            assert!(
                !hits.is_empty() && hits[0].item.id == expected_id,
                "query '{query}' expected top intent '{expected_id}', got {:?}",
                hits.iter().take(3).map(|h| (&h.item.id, h.score)).collect::<Vec<_>>()
            );
            let expected_vec: Vec<String> = expected_cmd.iter().map(|s| (*s).to_string()).collect();
            assert_eq!(
                hits[0].item.target,
                IntentTarget::RustwinCmd(expected_vec),
                "wrong target for '{query}' -> '{expected_id}'"
            );
            assert_eq!(
                hits[0].item.risk, expected_risk,
                "wrong risk for '{query}' -> '{expected_id}'"
            );
        };

        // 1. ShellBags, MountPoints2 & USB/RecentDocs trace cleanup
        check("история папок следы флешек", "os.shellbags_clean", &["hub", "privacy-fs"], IntentRisk::Safe);
        check("очистить историю usb", "os.shellbags_clean", &["hub", "privacy-fs"], IntentRisk::Safe);
        check("shellbags mountpoints2 recentdocs", "os.shellbags_clean", &["hub", "privacy-fs"], IntentRisk::Safe);

        // 2. Volume sanitization (USN / MFT / free space)
        check("санитация диска сбросить usn", "os.volume_sanitize", &["hub", "privacy-fs"], IntentRisk::Confirm);
        check("очистить mft usn journal", "os.volume_sanitize", &["hub", "privacy-fs"], IntentRisk::Confirm);
        check("sanitize usb wipe free space", "os.volume_sanitize", &["hub", "privacy-fs"], IntentRisk::Confirm);

        // 3. Date-cutoff volume audit & cleanup
        check("файлы после даты", "os.volume_date_audit", &["hub", "privacy-fs"], IntentRisk::Safe);
        check("аудит диска по дате", "os.volume_date_audit", &["hub", "privacy-fs"], IntentRisk::Safe);
        check("очистить диск после даты", "os.volume_date_audit", &["hub", "privacy-fs"], IntentRisk::Safe);
        check("volume audit date", "os.volume_date_audit", &["hub", "privacy-fs"], IntentRisk::Safe);
    }
}
