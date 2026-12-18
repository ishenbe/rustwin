//! `rustwin calc "<expr>"` — Native Rust scientific, programmer & byte-unit expression evaluator
//! (replaces bloated UWP `Microsoft.WindowsCalculator` in CLI and Control Center HUD).

use crate::sys::json_escape;

#[derive(Debug, Clone)]
pub struct CalcResult {
    pub expr: String,
    pub value: f64,
    pub formatted: String,
    pub hex: Option<String>,
    pub bin: Option<String>,
    pub human_bytes: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Num(f64),
    Ident(String),
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    Caret,
    LParen,
    RParen,
    Comma,
    BitAnd,
    BitOr,
    Shl,
    Shr,
}

fn tokenize(input: &str) -> Result<Vec<Tok>, String> {
    let mut out = Vec::new();
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let ch = bytes[i] as char;
        if ch.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if ch == '0' && i + 1 < bytes.len() {
            let next = (bytes[i + 1] as char).to_ascii_lowercase();
            if matches!(next, 'x' | 'b' | 'o') {
                let radix = match next {
                    'x' => 16,
                    'b' => 2,
                    _ => 8,
                };
                i += 2;
                let start = i;
                while i < bytes.len() {
                    let c = bytes[i] as char;
                    if c == '_' || c.is_digit(radix) {
                        i += 1;
                    } else {
                        break;
                    }
                }
                let raw: String = input[start..i].chars().filter(|&c| c != '_').collect();
                if raw.is_empty() {
                    return Err("invalid base literal".into());
                }
                let v = i64::from_str_radix(&raw, radix)
                    .map_err(|_| format!("integer overflow in literal '{raw}'"))?;
                out.push(Tok::Num(v as f64));
                continue;
            }
        }
        if ch.is_ascii_digit() || (ch == '.' && i + 1 < bytes.len() && (bytes[i + 1] as char).is_ascii_digit()) {
            let start = i;
            let mut seen_dot = false;
            while i < bytes.len() {
                let c = bytes[i] as char;
                if c.is_ascii_digit() || c == '_' {
                    i += 1;
                } else if c == '.' && !seen_dot {
                    seen_dot = true;
                    i += 1;
                } else {
                    break;
                }
            }
            if i < bytes.len() && matches!(bytes[i] as char, 'e' | 'E') {
                let save = i;
                i += 1;
                if i < bytes.len() && matches!(bytes[i] as char, '+' | '-') {
                    i += 1;
                }
                let exp_start = i;
                while i < bytes.len() && (bytes[i] as char).is_ascii_digit() {
                    i += 1;
                }
                if i == exp_start {
                    i = save;
                }
            }
            let raw: String = input[start..i].chars().filter(|&c| c != '_').collect();
            let mut val: f64 = raw.parse().map_err(|_| format!("invalid number '{raw}'"))?;
            // Optional unit suffix immediately attached (e.g. 16gib, 512mb, 2h)
            let u_start = i;
            while i < bytes.len() && (bytes[i] as char).is_ascii_alphabetic() {
                i += 1;
            }
            if i > u_start {
                let unit = input[u_start..i].to_ascii_lowercase();
                if let Some(mult) = unit_multiplier(&unit) {
                    val *= mult;
                } else {
                    // Not a unit: rewind and insert implicit multiplication (e.g. `2pi`)
                    i = u_start;
                    out.push(Tok::Num(val));
                    out.push(Tok::Star);
                    continue;
                }
            }
            out.push(Tok::Num(val));
            continue;
        }
        if ch.is_ascii_alphabetic() || ch == '_' {
            let start = i;
            while i < bytes.len()
                && ((bytes[i] as char).is_ascii_alphanumeric() || bytes[i] == b'_')
            {
                i += 1;
            }
            out.push(Tok::Ident(input[start..i].to_ascii_lowercase()));
            continue;
        }
        if ch == '<' && i + 1 < bytes.len() && bytes[i + 1] == b'<' {
            out.push(Tok::Shl);
            i += 2;
            continue;
        }
        if ch == '>' && i + 1 < bytes.len() && bytes[i + 1] == b'>' {
            out.push(Tok::Shr);
            i += 2;
            continue;
        }
        let tok = match ch {
            '+' => Tok::Plus,
            '-' => Tok::Minus,
            '*' => Tok::Star,
            '/' => Tok::Slash,
            '%' => Tok::Percent,
            '^' => Tok::Caret,
            '(' => Tok::LParen,
            ')' => Tok::RParen,
            ',' => Tok::Comma,
            '&' => Tok::BitAnd,
            '|' => Tok::BitOr,
            _ => return Err(format!("unexpected character '{ch}'")),
        };
        out.push(tok);
        i += 1;
    }
    Ok(out)
}

fn unit_multiplier(unit: &str) -> Option<f64> {
    match unit {
        "b" => Some(1.0),
        "kb" => Some(1_000.0),
        "mb" => Some(1_000_000.0),
        "gb" => Some(1_000_000_000.0),
        "tb" => Some(1_000_000_000_000.0),
        "kib" => Some(1024.0),
        "mib" => Some(1024.0 * 1024.0),
        "gib" => Some(1024.0 * 1024.0 * 1024.0),
        "tib" => Some(1024.0 * 1024.0 * 1024.0 * 1024.0),
        "ms" => Some(0.001),
        "s" | "sec" => Some(1.0),
        "min" => Some(60.0),
        "h" | "hr" => Some(3600.0),
        _ => None,
    }
}

struct Parser<'a> {
    toks: &'a [Tok],
    pos: usize,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }

    fn next(&mut self) -> Option<Tok> {
        let t = self.toks.get(self.pos)?.clone();
        self.pos += 1;
        Some(t)
    }

    fn parse_expr(&mut self) -> Result<f64, String> {
        self.parse_bitor()
    }

    fn parse_bitor(&mut self) -> Result<f64, String> {
        let mut lhs = self.parse_bitand()?;
        while self.peek() == Some(&Tok::BitOr) {
            self.next();
            let rhs = self.parse_bitand()?;
            lhs = ((lhs as i64) | (rhs as i64)) as f64;
        }
        Ok(lhs)
    }

    fn parse_bitand(&mut self) -> Result<f64, String> {
        let mut lhs = self.parse_shift()?;
        while self.peek() == Some(&Tok::BitAnd) {
            self.next();
            let rhs = self.parse_shift()?;
            lhs = ((lhs as i64) & (rhs as i64)) as f64;
        }
        Ok(lhs)
    }

    fn parse_shift(&mut self) -> Result<f64, String> {
        let mut lhs = self.parse_add()?;
        loop {
            match self.peek() {
                Some(Tok::Shl) => {
                    self.next();
                    let rhs = self.parse_add()?;
                    let sh = (rhs as u32).min(63);
                    lhs = ((lhs as i64).wrapping_shl(sh)) as f64;
                }
                Some(Tok::Shr) => {
                    self.next();
                    let rhs = self.parse_add()?;
                    let sh = (rhs as u32).min(63);
                    lhs = ((lhs as i64).wrapping_shr(sh)) as f64;
                }
                _ => break,
            }
        }
        Ok(lhs)
    }

    fn parse_add(&mut self) -> Result<f64, String> {
        let mut lhs = self.parse_mul()?;
        loop {
            match self.peek() {
                Some(Tok::Plus) => {
                    self.next();
                    lhs += self.parse_mul()?;
                }
                Some(Tok::Minus) => {
                    self.next();
                    lhs -= self.parse_mul()?;
                }
                _ => break,
            }
        }
        Ok(lhs)
    }

    fn parse_mul(&mut self) -> Result<f64, String> {
        let mut lhs = self.parse_pow()?;
        loop {
            match self.peek() {
                Some(Tok::Star) => {
                    self.next();
                    lhs *= self.parse_pow()?;
                }
                Some(Tok::Slash) => {
                    self.next();
                    let rhs = self.parse_pow()?;
                    if rhs == 0.0 {
                        return Err("division by zero".into());
                    }
                    lhs /= rhs;
                }
                Some(Tok::Percent) => {
                    self.next();
                    let rhs = self.parse_pow()?;
                    if rhs == 0.0 {
                        return Err("modulo by zero".into());
                    }
                    lhs %= rhs;
                }
                _ => break,
            }
        }
        Ok(lhs)
    }

    fn parse_pow(&mut self) -> Result<f64, String> {
        let base = self.parse_unary()?;
        if self.peek() == Some(&Tok::Caret) {
            self.depth += 1;
            if self.depth > 64 {
                return Err("expression too deeply nested".into());
            }
            self.next();
            let exp = self.parse_pow();
            self.depth -= 1;
            return Ok(base.powf(exp?));
        }
        Ok(base)
    }

    fn parse_unary(&mut self) -> Result<f64, String> {
        self.depth += 1;
        if self.depth > 64 {
            return Err("expression too deeply nested".into());
        }
        let res = match self.peek() {
            Some(Tok::Plus) => {
                self.next();
                self.parse_unary()
            }
            Some(Tok::Minus) => {
                self.next();
                Ok(-self.parse_unary()?)
            }
            _ => self.parse_primary(),
        };
        self.depth -= 1;
        res
    }

    fn parse_primary(&mut self) -> Result<f64, String> {
        match self.next() {
            Some(Tok::Num(v)) => Ok(v),
            Some(Tok::LParen) => {
                let v = self.parse_expr()?;
                if self.next() != Some(Tok::RParen) {
                    return Err("missing closing ')'".into());
                }
                Ok(v)
            }
            Some(Tok::Ident(name)) => {
                if self.peek() == Some(&Tok::LParen) {
                    self.next();
                    let mut args = Vec::new();
                    if self.peek() != Some(&Tok::RParen) {
                        loop {
                            args.push(self.parse_expr()?);
                            if self.peek() == Some(&Tok::Comma) {
                                self.next();
                            } else {
                                break;
                            }
                        }
                    }
                    if self.next() != Some(Tok::RParen) {
                        return Err(format!("missing ')' in call to {name}"));
                    }
                    eval_func(&name, &args)
                } else {
                    match name.as_str() {
                        "pi" => Ok(std::f64::consts::PI),
                        "e" => Ok(std::f64::consts::E),
                        "tau" => Ok(std::f64::consts::TAU),
                        _ => Err(format!("unknown constant '{name}'")),
                    }
                }
            }
            Some(other) => Err(format!("unexpected token {other:?}")),
            None => Err("unexpected end of expression".into()),
        }
    }
}

fn eval_func(name: &str, args: &[f64]) -> Result<f64, String> {
    let require = |n: usize| -> Result<(), String> {
        if args.len() != n {
            Err(format!("{name}() expects {n} argument(s), got {}", args.len()))
        } else {
            Ok(())
        }
    };
    match name {
        "sqrt" => {
            require(1)?;
            Ok(args[0].sqrt())
        }
        "abs" => {
            require(1)?;
            Ok(args[0].abs())
        }
        "sin" => {
            require(1)?;
            Ok(args[0].sin())
        }
        "cos" => {
            require(1)?;
            Ok(args[0].cos())
        }
        "tan" => {
            require(1)?;
            Ok(args[0].tan())
        }
        "ln" => {
            require(1)?;
            Ok(args[0].ln())
        }
        "log10" => {
            require(1)?;
            Ok(args[0].log10())
        }
        "log2" => {
            require(1)?;
            Ok(args[0].log2())
        }
        "exp" => {
            require(1)?;
            Ok(args[0].exp())
        }
        "floor" => {
            require(1)?;
            Ok(args[0].floor())
        }
        "ceil" => {
            require(1)?;
            Ok(args[0].ceil())
        }
        "round" => {
            require(1)?;
            Ok(args[0].round())
        }
        "pow" => {
            require(2)?;
            Ok(args[0].powf(args[1]))
        }
        "min" => {
            require(2)?;
            Ok(args[0].min(args[1]))
        }
        "max" => {
            require(2)?;
            Ok(args[0].max(args[1]))
        }
        "clamp" => {
            require(3)?;
            if args[1].is_nan() || args[2].is_nan() || args[1] > args[2] {
                return Err("clamp(x, min, max) requires finite min <= max".into());
            }
            Ok(args[0].clamp(args[1], args[2]))
        }
        _ => Err(format!("unknown function '{name}'")),
    }
}

fn format_number(v: f64) -> String {
    if v == 0.0 {
        return "0".into();
    }
    if v.fract() == 0.0 && v.abs() < 1e15 {
        format!("{:.0}", v)
    } else {
        let s = format!("{v:.10}");
        let trimmed = s.trim_end_matches('0').trim_end_matches('.');
        if trimmed == "-0" {
            "0".into()
        } else {
            trimmed.into()
        }
    }
}

pub fn eval(expr: &str) -> Result<CalcResult, String> {
    let trimmed = expr.trim();
    if trimmed.is_empty() {
        return Err("empty expression".into());
    }
    let toks = tokenize(trimmed)?;
    let mut p = Parser { toks: &toks, pos: 0, depth: 0 };
    let val = p.parse_expr()?;
    if p.pos != toks.len() {
        return Err("trailing unexpected tokens".into());
    }
    if !val.is_finite() {
        return Err("result is not finite (NaN or Inf)".into());
    }
    let int_value = if val.fract() == 0.0 && val >= (i64::MIN as f64) && val < (i64::MAX as f64) {
        Some(val as i64)
    } else {
        None
    };
    let hex = int_value.map(|n| if n < 0 { format!("-0x{:X}", n.unsigned_abs()) } else { format!("0x{n:X}") });
    let bin = int_value.and_then(|n| {
        if n >= 0 && n <= u32::MAX as i64 {
            Some(format!("0b{n:b}"))
        } else {
            None
        }
    });
    let human_bytes = int_value.and_then(|n| {
        if n >= 1024 {
            Some(crate::sys::format_bytes(n as u64))
        } else {
            None
        }
    });
    Ok(CalcResult {
        expr: trimmed.to_string(),
        value: val,
        formatted: format_number(val),
        hex,
        bin,
        human_bytes,
    })
}

pub fn eval_json(expr: &str) -> String {
    match eval(expr) {
        Ok(r) => {
            let hex_j = r.hex.as_deref().map_or("null".into(), |s| format!("\"{}\"", json_escape(s)));
            let bin_j = r.bin.as_deref().map_or("null".into(), |s| format!("\"{}\"", json_escape(s)));
            let bytes_j = r.human_bytes.as_deref().map_or("null".into(), |s| format!("\"{}\"", json_escape(s)));
            format!(
                "{{\"ok\":true,\"expr\":\"{}\",\"formatted\":\"{}\",\"value\":{},\"hex\":{hex_j},\"bin\":{bin_j},\"human_bytes\":{bytes_j}}}",
                json_escape(&r.expr),
                json_escape(&r.formatted),
                r.value
            )
        }
        Err(e) => format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(&e)),
    }
}

pub fn run_calc_cmd(args: &[String]) -> i32 {
    let as_json = args.iter().any(|a| a == "--json");
    let expr_parts: Vec<&str> = args.iter().filter(|a| *a != "--json").map(String::as_str).collect();
    if expr_parts.is_empty() {
        eprintln!("Usage: rustwin calc [--json] \"<expression>\"");
        eprintln!("Examples: rustwin calc \"16gib - 2715mib\" | rustwin calc \"0xFF << 4\" | rustwin calc \"sqrt(2) * 100\"");
        return 2;
    }
    let expr = expr_parts.join(" ");
    if as_json {
        println!("{}", eval_json(&expr));
        return 0;
    }
    match eval(&expr) {
        Ok(r) => {
            println!("  Expr:   {}", r.expr);
            println!("  Result: {}", r.formatted);
            if let Some(ref h) = r.hex {
                println!("  Hex:    {h}");
            }
            if let Some(ref b) = r.bin {
                println!("  Bin:    {b}");
            }
            if let Some(ref hb) = r.human_bytes {
                println!("  Bytes:  {hb}");
            }
            0
        }
        Err(e) => {
            eprintln!("ERROR: {e}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evaluates_precedence_power_units_hex_and_functions() {
        assert_eq!(eval("2 + 3 * 4").unwrap().formatted, "14");
        assert_eq!(eval("2 ^ 3 ^ 2").unwrap().formatted, "512");
        assert_eq!(eval("0xFF & 0x0F").unwrap().hex.as_deref(), Some("0xF"));
        assert_eq!(eval("1 << 10").unwrap().formatted, "1024");
        assert_eq!(eval("16gib / 1mib").unwrap().formatted, "16384");
        assert_eq!(eval("sqrt(144) + log2(256)").unwrap().formatted, "20");
        assert_eq!(eval("clamp(150, 0, 100)").unwrap().formatted, "100");
        assert!(eval("clamp(5, 10, 2)").is_err());
        assert!(eval("clamp(1, sqrt(-1), 5)").is_err());
        assert_eq!(eval("-0").unwrap().formatted, "0");
        assert!(eval("1 / 0").is_err());
    }
}
