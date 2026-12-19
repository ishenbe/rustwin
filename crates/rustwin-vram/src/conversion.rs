//! Deterministic, zero-dependency unit, data-size, number-base, and aspect-ratio converter.
//!
//! Enforces strict IEC (binary, 1024-based: KiB/MiB/GiB/TiB) vs SI (decimal, 1000-based:
//! KB/MB/GB/TB) semantics, and surfaces BOTH readings whenever the user enters an ambiguous
//! lowercase/colloquial size unit (`16gb to mib`, `16 gb to mb`, `16 гб в мб`).

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConversionResult {
    /// Human-readable display string shown in the palette row.
    pub display: String,
    /// Primary value placed into the clipboard when the user presses Enter.
    pub copy_value: String,
    /// Short category tag (`"DATA"`, `"TEMP"`, `"LENGTH"`, `"MASS"`, `"BASE"`, `"RATIO"`).
    pub category: &'static str,
    /// Optional supplemental hint for the subtitle.
    pub detail: String,
}

/// Evaluates a user query for a deterministic conversion (data size, temperature, length,
/// mass, number base, or aspect ratio). Returns `None` for non-conversion inputs so filenames
/// (`7-zip`, `foo.psd`), search phrases, and invalid numbers never trigger false positives.
pub fn evaluate(input: &str) -> Option<ConversionResult> {
    let trimmed = input.trim();
    if trimmed.is_empty() || trimmed.len() > 160 {
        return None;
    }

    // 1. Standalone prefixed integer literals (`0xff`, `0b101010`, `0o755`)
    if let Some(res) = try_standalone_radix(trimmed) {
        return Some(res);
    }

    // 2. Aspect ratio (`2560x1440 ratio`, `3440×1440 ratio`, `ratio 3840x2160`)
    if let Some(res) = try_aspect_ratio(trimmed) {
        return Some(res);
    }

    // 3. Explicit `<lhs> to|in|в <rhs>` conversions (preserve original casing for SI vs ambiguous!)
    let (lhs_raw, rhs_raw) = split_conversion_connector(trimmed)?;
    if lhs_raw.is_empty() || rhs_raw.is_empty() {
        return None;
    }

    // 3a. Number base conversions (`255 to hex`, `255 to bin`, `0xff to bin`)
    if let Some(res) = try_radix_conversion(lhs_raw, rhs_raw) {
        return Some(res);
    }

    // 3b. Parse `<number> <src_unit>` preserving `<src_unit>` original casing
    let (val, num_display, src_raw) = split_number_and_unit(lhs_raw)?;
    if !val.is_finite() {
        return None;
    }
    let dst_raw = rhs_raw.trim();
    if dst_raw.is_empty() || dst_raw.contains(char::is_whitespace) {
        return None;
    }

    // 3c. Data sizes (strict SI vs IEC + dual reading on ambiguous lowercase)
    if let Some(res) = try_data_size(val, &num_display, src_raw, dst_raw) {
        return Some(res);
    }

    // 3d. Temperature
    if let Some(res) = try_temperature(val, src_raw, dst_raw) {
        return Some(res);
    }

    // 3e. Length
    if let Some(res) = try_length(val, src_raw, dst_raw) {
        return Some(res);
    }

    // 3f. Mass
    if let Some(res) = try_mass(val, src_raw, dst_raw) {
        return Some(res);
    }

    None
}

/// Formats a finite numeric conversion result cleanly:
/// - Exact integers (`|v.fract()| < 1e-9`) render without a decimal point (no `-0`).
/// - Standard values (`|v| >= 0.01`) round to 2 decimal places with trailing zeros trimmed
///   (`15258.7890625` -> `"15258.79"`, `37.77777` -> `"37.78"`, `32.0` -> `"32"`).
/// - Very small non-zero values (`0 < |v| < 0.01`) keep up to 6 decimal places so tiny
///   conversions (`1 KiB to MiB`) do not collapse to `"0"`.
pub fn format_number(v: f64) -> String {
    if !v.is_finite() {
        return String::new();
    }
    let v = if v.abs() < 1e-12 { 0.0 } else { v };
    if v.fract().abs() < 1e-9 && v.abs() < 1e15 {
        return format!("{}", v.round() as i64);
    }
    let rounded2 = (v * 100.0).round() / 100.0;
    if (v - rounded2).abs() < 1e-9 && rounded2.fract().abs() < 1e-9 && rounded2.abs() < 1e15 {
        return format!("{}", rounded2.round() as i64);
    }
    if v.abs() >= 0.01 {
        let s = format!("{v:.2}");
        s.trim_end_matches('0').trim_end_matches('.').to_string()
    } else {
        let s = format!("{v:.6}");
        let trimmed = s.trim_end_matches('0').trim_end_matches('.');
        if trimmed == "-0" || trimmed.is_empty() {
            "0".to_string()
        } else {
            trimmed.to_string()
        }
    }
}

/// Splits on ASCII-case-insensitive `" to "`, `" in "`, or Cyrillic `" в "` while preserving
/// exact original casing of both halves.
fn split_conversion_connector(s: &str) -> Option<(&str, &str)> {
    // Try ASCII connectors using ASCII-only case-insensitive byte matching so UTF-8 offsets match 1:1
    for sep in [" to ", " in "] {
        if let Some(idx) = find_ascii_case_insensitive(s, sep) {
            return Some((s[..idx].trim(), s[idx + sep.len()..].trim()));
        }
    }
    for sep in [" в ", " В "] {
        if let Some(idx) = s.find(sep) {
            return Some((s[..idx].trim(), s[idx + sep.len()..].trim()));
        }
    }
    None
}

fn find_ascii_case_insensitive(haystack: &str, needle: &str) -> Option<usize> {
    let hb = haystack.as_bytes();
    let nb = needle.as_bytes();
    if nb.is_empty() || nb.len() > hb.len() {
        return None;
    }
    for i in 0..=(hb.len() - nb.len()) {
        if hb[i..i + nb.len()]
            .iter()
            .zip(nb.iter())
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
            && haystack.is_char_boundary(i)
            && haystack.is_char_boundary(i + nb.len())
        {
            return Some(i);
        }
    }
    None
}

/// Parses `<number><optional whitespace><unit>` from `lhs`.
/// Supports optional leading sign, underscores as digit separators, and comma decimal separator.
fn split_number_and_unit(lhs: &str) -> Option<(f64, String, &str)> {
    let s = lhs.trim();
    if s.is_empty() {
        return None;
    }
    let bytes = s.as_bytes();
    let mut i = 0usize;
    if matches!(bytes.first(), Some(b'+' | b'-')) {
        i += 1;
    }
    let mut saw_digit = false;
    let mut saw_sep = false;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_digit() {
            saw_digit = true;
            i += 1;
        } else if (b == b'.' || b == b',') && !saw_sep {
            saw_sep = true;
            i += 1;
        } else if b == b'_' && saw_digit {
            i += 1;
        } else {
            break;
        }
    }
    if !saw_digit || i >= bytes.len() {
        return None;
    }
    let num_slice = &s[..i];
    let unit_slice = s[i..].trim();
    if unit_slice.is_empty() || unit_slice.contains(char::is_whitespace) {
        return None;
    }
    let normalized_num = num_slice.replace(',', ".").replace('_', "");
    let val: f64 = normalized_num.parse().ok()?;
    if !val.is_finite() {
        return None;
    }
    Some((val, format_number(val), unit_slice))
}

// ============================================================================
// 1. DATA SIZES (Strict IEC vs SI + dual reading on ambiguous lowercase)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DataScale {
    Byte,
    Kilo,
    Mega,
    Giga,
    Tera,
    Peta,
}

impl DataScale {
    fn si_bytes(self) -> f64 {
        match self {
            Self::Byte => 1.0,
            Self::Kilo => 1e3,
            Self::Mega => 1e6,
            Self::Giga => 1e9,
            Self::Tera => 1e12,
            Self::Peta => 1e15,
        }
    }

    fn iec_bytes(self) -> f64 {
        match self {
            Self::Byte => 1.0,
            Self::Kilo => 1024.0,
            Self::Mega => 1024.0 * 1024.0,
            Self::Giga => 1024.0 * 1024.0 * 1024.0,
            Self::Tera => 1024.0 * 1024.0 * 1024.0 * 1024.0,
            Self::Peta => 1024.0 * 1024.0 * 1024.0 * 1024.0 * 1024.0,
        }
    }

    fn si_label(self) -> &'static str {
        match self {
            Self::Byte => "B",
            Self::Kilo => "KB",
            Self::Mega => "MB",
            Self::Giga => "GB",
            Self::Tera => "TB",
            Self::Peta => "PB",
        }
    }

    fn iec_label(self) -> &'static str {
        match self {
            Self::Byte => "B",
            Self::Kilo => "KiB",
            Self::Mega => "MiB",
            Self::Giga => "GiB",
            Self::Tera => "TiB",
            Self::Peta => "PiB",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DataStandard {
    ExactSi,
    ExactIec,
    Ambiguous,
}

#[derive(Debug, Clone, Copy)]
struct DataUnit {
    scale: DataScale,
    standard: DataStandard,
}

fn parse_data_unit(raw: &str) -> Option<DataUnit> {
    let trimmed = raw.trim();
    let lower = trimmed.to_lowercase();
    match lower.as_str() {
        "b" | "byte" | "bytes" | "б" | "байт" => Some(DataUnit {
            scale: DataScale::Byte,
            standard: DataStandard::ExactSi,
        }),
        "kib" | "киб" => Some(DataUnit {
            scale: DataScale::Kilo,
            standard: DataStandard::ExactIec,
        }),
        "mib" | "миб" => Some(DataUnit {
            scale: DataScale::Mega,
            standard: DataStandard::ExactIec,
        }),
        "gib" | "гиб" => Some(DataUnit {
            scale: DataScale::Giga,
            standard: DataStandard::ExactIec,
        }),
        "tib" | "тиб" => Some(DataUnit {
            scale: DataScale::Tera,
            standard: DataStandard::ExactIec,
        }),
        "pib" | "пиб" => Some(DataUnit {
            scale: DataScale::Peta,
            standard: DataStandard::ExactIec,
        }),
        "kb" | "кб" => Some(DataUnit {
            scale: DataScale::Kilo,
            standard: classify_si_or_ambiguous(trimmed),
        }),
        "mb" | "мб" => Some(DataUnit {
            scale: DataScale::Mega,
            standard: classify_si_or_ambiguous(trimmed),
        }),
        "gb" | "гб" => Some(DataUnit {
            scale: DataScale::Giga,
            standard: classify_si_or_ambiguous(trimmed),
        }),
        "tb" | "тб" => Some(DataUnit {
            scale: DataScale::Tera,
            standard: classify_si_or_ambiguous(trimmed),
        }),
        "pb" | "пб" => Some(DataUnit {
            scale: DataScale::Peta,
            standard: classify_si_or_ambiguous(trimmed),
        }),
        _ => None,
    }
}

/// Canonical uppercase SI notation (`kB`, `KB`, `MB`, `GB`, `TB`, `PB`, `ГБ`, ...) is treated as
/// explicit SI (decimal 10^3). Lowercase colloquial notation (`gb`, `mb`, `гб`, ...) is treated
/// as ambiguous so both SI and IEC interpretations are shown side-by-side.
fn classify_si_or_ambiguous(raw: &str) -> DataStandard {
    let last = raw.chars().last();
    if matches!(last, Some('B' | 'Б')) {
        DataStandard::ExactSi
    } else {
        DataStandard::Ambiguous
    }
}

fn try_data_size(
    val: f64,
    num_display: &str,
    src_raw: &str,
    dst_raw: &str,
) -> Option<ConversionResult> {
    if val < 0.0 {
        return None;
    }
    let src = parse_data_unit(src_raw)?;
    let dst = parse_data_unit(dst_raw)?;

    let src_ambig = src.standard == DataStandard::Ambiguous && src.scale != DataScale::Byte;
    let dst_ambig = dst.standard == DataStandard::Ambiguous && dst.scale != DataScale::Byte;

    if !src_ambig && !dst_ambig {
        let src_bytes = match src.standard {
            DataStandard::ExactIec => src.scale.iec_bytes(),
            _ => src.scale.si_bytes(),
        };
        let dst_bytes = match dst.standard {
            DataStandard::ExactIec => dst.scale.iec_bytes(),
            _ => dst.scale.si_bytes(),
        };
        let res = (val * src_bytes) / dst_bytes;
        if !res.is_finite() {
            return None;
        }
        let dst_lbl = match dst.standard {
            DataStandard::ExactIec => dst.scale.iec_label(),
            _ => dst.scale.si_label(),
        };
        let formatted = format_number(res);
        let detail = if src.standard == DataStandard::ExactIec || dst.standard == DataStandard::ExactIec
        {
            "IEC binary (1024) / SI decimal (1000)".to_string()
        } else {
            "SI decimal (1000)".to_string()
        };
        return Some(ConversionResult {
            display: format!("{formatted} {dst_lbl}"),
            copy_value: formatted,
            category: "DATA",
            detail,
        });
    }

    // At least one side is ambiguous lowercase (`16gb to mib`, `16 gb to mb`, `16 GiB to mb`):
    // Show BOTH SI (decimal 1000) and IEC (binary 1024) readings unambiguously!
    let si_src_bytes = if src.standard == DataStandard::ExactIec {
        src.scale.iec_bytes()
    } else {
        src.scale.si_bytes()
    };
    let si_src_lbl = if src.standard == DataStandard::ExactIec {
        src.scale.iec_label()
    } else {
        src.scale.si_label()
    };
    let si_dst_bytes = if dst.standard == DataStandard::ExactIec {
        dst.scale.iec_bytes()
    } else {
        dst.scale.si_bytes()
    };
    let si_dst_lbl = if dst.standard == DataStandard::ExactIec {
        dst.scale.iec_label()
    } else {
        dst.scale.si_label()
    };

    let iec_src_bytes = if src.standard == DataStandard::ExactSi {
        src.scale.si_bytes()
    } else {
        src.scale.iec_bytes()
    };
    let iec_src_lbl = if src.standard == DataStandard::ExactSi {
        src.scale.si_label()
    } else {
        src.scale.iec_label()
    };
    let iec_dst_bytes = if dst.standard == DataStandard::ExactSi {
        dst.scale.si_bytes()
    } else {
        dst.scale.iec_bytes()
    };
    let iec_dst_lbl = if dst.standard == DataStandard::ExactSi {
        dst.scale.si_label()
    } else {
        dst.scale.iec_label()
    };

    let res_si = (val * si_src_bytes) / si_dst_bytes;
    let res_iec = (val * iec_src_bytes) / iec_dst_bytes;
    if !res_si.is_finite() || !res_iec.is_finite() {
        return None;
    }

    let fmt_si = format_number(res_si);
    let fmt_iec = format_number(res_iec);

    Some(ConversionResult {
        display: format!(
            "{num_display} {si_src_lbl} = {fmt_si} {si_dst_lbl} · {num_display} {iec_src_lbl} = {fmt_iec} {iec_dst_lbl}"
        ),
        copy_value: fmt_si,
        category: "DATA",
        detail: "SI (1000) · IEC (1024)".to_string(),
    })
}

// ============================================================================
// 2. TEMPERATURE
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TempUnit {
    Celsius,
    Fahrenheit,
    Kelvin,
}

fn parse_temp_unit(raw: &str) -> Option<TempUnit> {
    match raw.trim().to_lowercase().as_str() {
        "c" | "°c" | "celsius" | "цельсий" => Some(TempUnit::Celsius),
        "f" | "°f" | "fahrenheit" | "фаренгейт" => Some(TempUnit::Fahrenheit),
        "k" | "kelvin" | "кельвин" => Some(TempUnit::Kelvin),
        _ => None,
    }
}

fn try_temperature(val: f64, src_raw: &str, dst_raw: &str) -> Option<ConversionResult> {
    let src = parse_temp_unit(src_raw)?;
    let dst = parse_temp_unit(dst_raw)?;
    let celsius = match src {
        TempUnit::Celsius => val,
        TempUnit::Fahrenheit => (val - 32.0) * 5.0 / 9.0,
        TempUnit::Kelvin => val - 273.15,
    };
    let (res, label) = match dst {
        TempUnit::Celsius => (celsius, "°C"),
        TempUnit::Fahrenheit => (celsius * 9.0 / 5.0 + 32.0, "°F"),
        TempUnit::Kelvin => (celsius + 273.15, "K"),
    };
    if !res.is_finite() {
        return None;
    }
    let formatted = format_number(res);
    Some(ConversionResult {
        display: format!("{formatted} {label}"),
        copy_value: formatted,
        category: "TEMP",
        detail: String::new(),
    })
}

// ============================================================================
// 3. LENGTH & MASS
// ============================================================================

fn parse_length_unit(raw: &str) -> Option<(f64, &'static str)> {
    match raw.trim().to_lowercase().as_str() {
        "mm" | "мм" => Some((0.001, "mm")),
        "cm" | "см" => Some((0.01, "cm")),
        "m" | "м" | "meter" | "meters" => Some((1.0, "m")),
        "km" | "км" | "kilometer" | "kilometers" => Some((1000.0, "km")),
        "in" | "inch" | "inches" | "дюйм" => Some((0.0254, "in")),
        "ft" | "foot" | "feet" | "фут" => Some((0.3048, "ft")),
        "yd" | "yard" | "yards" => Some((0.9144, "yd")),
        "mi" | "mile" | "miles" | "миль" => Some((1609.344, "mi")),
        _ => None,
    }
}

fn try_length(val: f64, src_raw: &str, dst_raw: &str) -> Option<ConversionResult> {
    let (src_m, _) = parse_length_unit(src_raw)?;
    let (dst_m, dst_label) = parse_length_unit(dst_raw)?;
    let res = (val * src_m) / dst_m;
    if !res.is_finite() {
        return None;
    }
    let formatted = format_number(res);
    Some(ConversionResult {
        display: format!("{formatted} {dst_label}"),
        copy_value: formatted,
        category: "LENGTH",
        detail: String::new(),
    })
}

fn parse_mass_unit(raw: &str) -> Option<(f64, &'static str)> {
    match raw.trim().to_lowercase().as_str() {
        "mg" | "мг" => Some((0.000_001, "mg")),
        "g" | "г" | "gram" | "grams" => Some((0.001, "g")),
        "kg" | "кг" | "kilogram" | "kilograms" => Some((1.0, "kg")),
        "oz" | "ounce" | "ounces" => Some((0.028_349_523_125, "oz")),
        "lb" | "lbs" | "pound" | "pounds" | "фунт" => Some((0.453_592_37, "lb")),
        _ => None,
    }
}

fn try_mass(val: f64, src_raw: &str, dst_raw: &str) -> Option<ConversionResult> {
    let (src_kg, _) = parse_mass_unit(src_raw)?;
    let (dst_kg, dst_label) = parse_mass_unit(dst_raw)?;
    let res = (val * src_kg) / dst_kg;
    if !res.is_finite() {
        return None;
    }
    let formatted = format_number(res);
    Some(ConversionResult {
        display: format!("{formatted} {dst_label}"),
        copy_value: formatted,
        category: "MASS",
        detail: String::new(),
    })
}

// ============================================================================
// 4. NUMBER BASES (0xff -> 255, 0b101010 -> 42, 255 to hex -> 0xFF, 255 to bin)
// ============================================================================

fn parse_prefixed_u128(s: &str) -> Option<(u128, u32)> {
    let t = s.trim();
    let (radix, rest) = if let Some(r) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        (16, r)
    } else if let Some(r) = t.strip_prefix("0b").or_else(|| t.strip_prefix("0B")) {
        (2, r)
    } else {
        let r = t.strip_prefix("0o").or_else(|| t.strip_prefix("0O"))?;
        (8, r)
    };
    if rest.is_empty() || rest.contains(char::is_whitespace) {
        return None;
    }
    let cleaned: String = rest.chars().filter(|&c| c != '_').collect();
    if cleaned.is_empty() {
        return None;
    }
    let val = u128::from_str_radix(&cleaned, radix).ok()?;
    Some((val, radix))
}

fn parse_any_int_u128(s: &str) -> Option<u128> {
    if let Some((v, _)) = parse_prefixed_u128(s) {
        return Some(v);
    }
    let t = s.trim();
    if t.is_empty() || !t.bytes().all(|b| b.is_ascii_digit() || b == b'_') {
        return None;
    }
    let cleaned: String = t.chars().filter(|&c| c != '_').collect();
    if cleaned.is_empty() {
        return None;
    }
    cleaned.parse::<u128>().ok()
}

fn try_standalone_radix(s: &str) -> Option<ConversionResult> {
    let (val, radix) = parse_prefixed_u128(s)?;
    let dec = val.to_string();
    let detail = match radix {
        16 => format!("0b{val:b} · 0o{val:o}"),
        2 => format!("0x{val:X} · 0o{val:o}"),
        8 => format!("0x{val:X} · 0b{val:b}"),
        _ => String::new(),
    };
    Some(ConversionResult {
        display: dec.clone(),
        copy_value: dec,
        category: "BASE",
        detail,
    })
}

fn try_radix_conversion(lhs: &str, rhs: &str) -> Option<ConversionResult> {
    let target = match rhs.trim().to_ascii_lowercase().as_str() {
        "hex" | "hexadecimal" | "16" => "hex",
        "bin" | "binary" | "2" => "bin",
        "oct" | "octal" | "8" => "oct",
        "dec" | "decimal" | "10" => "dec",
        _ => return None,
    };
    let val = parse_any_int_u128(lhs)?;
    let out = match target {
        "hex" => format!("0x{val:X}"),
        "bin" => format!("0b{val:b}"),
        "oct" => format!("0o{val:o}"),
        "dec" => val.to_string(),
        _ => return None,
    };
    let detail = match target {
        "hex" => format!("dec {val} · 0b{val:b}"),
        "bin" => format!("dec {val} · 0x{val:X}"),
        "oct" => format!("dec {val} · 0x{val:X}"),
        "dec" => format!("0x{val:X} · 0b{val:b}"),
        _ => String::new(),
    };
    Some(ConversionResult {
        display: out.clone(),
        copy_value: out,
        category: "BASE",
        detail,
    })
}

// ============================================================================
// 5. ASPECT RATIOS (`2560x1440 ratio` -> `16:9`, `3440x1440 ratio` -> `43:18 (21:9)`)
// ============================================================================

fn gcd_u64(mut a: u64, mut b: u64) -> u64 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a
}

fn common_aspect_alias(rw: u64, rh: u64) -> Option<&'static str> {
    const COMMON: &[(u64, u64, &str, f64)] = &[
        (21, 9, "21:9", 0.08),
        (32, 9, "32:9", 0.06),
        (16, 9, "16:9", 0.02),
        (16, 10, "16:10", 0.02),
        (4, 3, "4:3", 0.02),
        (3, 2, "3:2", 0.02),
    ];
    let ratio = rw as f64 / rh as f64;
    for &(cw, ch, label, tol) in COMMON {
        if rw == cw && rh == ch {
            return None;
        }
        let target = cw as f64 / ch as f64;
        if (ratio - target).abs() <= tol {
            return Some(label);
        }
    }
    None
}

fn try_aspect_ratio(s: &str) -> Option<ConversionResult> {
    let lower = s.trim().to_lowercase();
    let dims = if let Some(rest) = lower
        .strip_suffix(" ratio")
        .or_else(|| lower.strip_suffix(" aspect"))
        .or_else(|| lower.strip_suffix(" aspect ratio"))
        .or_else(|| lower.strip_suffix(" соотношение"))
        .or_else(|| lower.strip_suffix(" пропорции"))
    {
        rest.trim()
    } else {
        let rest = lower
            .strip_prefix("ratio ")
            .or_else(|| lower.strip_prefix("aspect "))
            .or_else(|| lower.strip_prefix("aspect ratio "))?;
        rest.trim()
    };

    let (ws, hs) = dims
        .split_once('x')
        .or_else(|| dims.split_once('×'))
        .or_else(|| dims.split_once(':'))?;
    let w: u64 = ws.trim().parse().ok()?;
    let h: u64 = hs.trim().parse().ok()?;
    if w == 0 || h == 0 || w > 1_000_000 || h > 1_000_000 {
        return None;
    }
    let g = gcd_u64(w, h);
    let rw = w / g;
    let rh = h / g;
    let exact = format!("{rw}:{rh}");
    let display = if let Some(alias) = common_aspect_alias(rw, rh) {
        format!("{exact} ({alias})")
    } else {
        exact.clone()
    };
    let dec = format_number(w as f64 / h as f64);
    Some(ConversionResult {
        display,
        copy_value: exact,
        category: "RATIO",
        detail: format!("{w}×{h} · {dec}:1"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_sizes_exact_si_vs_iec_and_dual_ambiguous() {
        // Exact SI -> IEC
        let r1 = evaluate("16 GB to MiB").expect("16 GB to MiB");
        assert_eq!(r1.display, "15258.79 MiB");
        assert_eq!(r1.copy_value, "15258.79");
        assert_eq!(r1.category, "DATA");

        // Exact IEC -> IEC
        let r2 = evaluate("16 GiB to MiB").expect("16 GiB to MiB");
        assert_eq!(r2.display, "16384 MiB");
        assert_eq!(r2.copy_value, "16384");

        // Exact SI -> SI
        let r3 = evaluate("16 GB to MB").expect("16 GB to MB");
        assert_eq!(r3.display, "16000 MB");
        assert_eq!(r3.copy_value, "16000");

        // Ambiguous lowercase shows BOTH readings!
        let r4 = evaluate("16gb to mib").expect("16gb to mib");
        assert_eq!(r4.display, "16 GB = 15258.79 MiB · 16 GiB = 16384 MiB");
        assert_eq!(r4.copy_value, "15258.79");

        let r5 = evaluate("16gb in mib").expect("16gb in mib");
        assert_eq!(r5.display, "16 GB = 15258.79 MiB · 16 GiB = 16384 MiB");
        assert_eq!(r5.copy_value, "15258.79");

        let r6 = evaluate("16 gb to mb").expect("16 gb to mb");
        assert_eq!(r6.display, "16 GB = 16000 MB · 16 GiB = 16384 MiB");
        assert_eq!(r6.copy_value, "16000");

        // Russian lowercase ambiguous
        let r7 = evaluate("1 тб в гиБ").expect("1 тб в гиБ");
        assert!(r7.display.contains("TB") && r7.display.contains("TiB"));
    }

    #[test]
    fn temperature_conversions_and_decimal_commas() {
        let r1 = evaluate("100 f to c").expect("100 f to c");
        assert_eq!(r1.display, "37.78 °C");
        assert_eq!(r1.copy_value, "37.78");

        let r2 = evaluate("0 c to f").expect("0 c to f");
        assert_eq!(r2.display, "32 °F");
        assert_eq!(r2.copy_value, "32");

        let r3 = evaluate("300 k to c").expect("300 k to c");
        assert_eq!(r3.display, "26.85 °C");
        assert_eq!(r3.copy_value, "26.85");

        let r4 = evaluate("-40 c to f").expect("-40 c to f");
        assert_eq!(r4.display, "-40 °F");

        let r5 = evaluate("36,6 c to f").expect("comma decimal");
        assert_eq!(r5.display, "97.88 °F");
    }

    #[test]
    fn length_and_mass_conversions() {
        assert_eq!(evaluate("5 km to mi").unwrap().display, "3.11 mi");
        assert_eq!(evaluate("100 cm to in").unwrap().display, "39.37 in");
        assert_eq!(evaluate("6 ft to m").unwrap().display, "1.83 m");
        assert_eq!(evaluate("25.4 mm to in").unwrap().display, "1 in");
        assert_eq!(evaluate("25,4 мм в in").unwrap().display, "1 in");
        assert_eq!(evaluate("100 kg to lb").unwrap().display, "220.46 lb");
    }

    #[test]
    fn number_bases_and_overflow_safety() {
        assert_eq!(evaluate("0xff").unwrap().display, "255");
        assert_eq!(evaluate("0xff").unwrap().copy_value, "255");
        assert_eq!(evaluate("0b101010").unwrap().display, "42");
        assert_eq!(evaluate("255 to hex").unwrap().display, "0xFF");
        assert_eq!(evaluate("255 to bin").unwrap().display, "0b11111111");
        assert_eq!(evaluate("0xff to bin").unwrap().display, "0b11111111");
        assert_eq!(evaluate("0b101010 to hex").unwrap().display, "0x2A");
        assert_eq!(evaluate("0o755").unwrap().display, "493");
        // Overflow past u128::MAX returns None cleanly without panic
        assert_eq!(evaluate("0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"), None);
        assert_eq!(
            evaluate("999999999999999999999999999999999999999999 to hex"),
            None
        );
    }

    #[test]
    fn aspect_ratios_exact_and_marketing_aliases() {
        let r1 = evaluate("2560x1440 ratio").expect("2560x1440");
        assert_eq!(r1.display, "16:9");
        assert_eq!(r1.copy_value, "16:9");

        let r2 = evaluate("3840x2160 ratio").expect("3840x2160");
        assert_eq!(r2.display, "16:9");

        let r3 = evaluate("3440x1440 ratio").expect("3440x1440");
        assert_eq!(r3.display, "43:18 (21:9)");
        assert_eq!(r3.copy_value, "43:18");

        assert_eq!(evaluate("0x1080 ratio"), None);
    }

    #[test]
    fn zero_false_positives_on_filenames_and_junk() {
        for noise in [
            "7-zip",
            "foo.psd",
            "photo_1920x1080.png",
            "backup_16gb.tar",
            "0x",
            "0b",
            "0b102",
            "100 to",
            "to km",
            "-5 GB to MiB",
            "1e309 GB to B",
            "note to self",
            "go to bed",
            "in progress",
        ] {
            assert_eq!(
                evaluate(noise),
                None,
                "unexpected conversion match for '{noise}'"
            );
        }
    }
}
