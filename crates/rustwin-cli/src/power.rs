//! Power plan & live top RAM process auditor (zero-overhead native `tasklist` + `powercfg`).

use std::collections::HashMap;

use crate::sys::run_silent;

fn parse_kb(field: &str) -> u64 {
    field
        .chars()
        .filter(char::is_ascii_digit)
        .collect::<String>()
        .parse::<u64>()
        .unwrap_or(0)
}

fn parse_tasklist_csv(csv: &str) -> Vec<(String, usize, u64)> {
    let mut by_name: HashMap<String, (usize, u64)> = HashMap::new();
    for line in csv.lines() {
        let cols: Vec<&str> = line.split("\",\"").map(|s| s.trim_matches('"')).collect();
        if cols.len() >= 5 {
            let name = cols[0].to_string();
            let kb = parse_kb(cols[4]);
            by_name
                .entry(name)
                .and_modify(|(cnt, sum)| {
                    *cnt += 1;
                    *sum += kb;
                })
                .or_insert((1, kb));
        }
    }
    let mut rows: Vec<(String, usize, u64)> = by_name
        .into_iter()
        .map(|(n, (c, kb))| (n, c, kb))
        .collect();
    rows.sort_by_key(|r| std::cmp::Reverse(r.2));
    rows
}

pub fn print_power_report() {
    println!("=== RustWin Power Plan & Top RAM Consumers ===");

    println!("\n[Active Power Plan]");
    if let Some(out) = run_silent("powercfg.exe", &["/getactivescheme"]) {
        println!("  {}", out.trim());
    }

    println!("\n[Top 12 RAM Consumers (grouped by process)]");
    if let Some(csv) = run_silent("tasklist.exe", &["/FO", "CSV", "/NH"]) {
        let rows = parse_tasklist_csv(&csv);
        let total_mb: f64 = rows.iter().map(|r| r.2 as f64).sum::<f64>() / 1024.0;
        println!("{:<32} {:>6}  {:>10}", "PROCESS", "PROCS", "RAM (MB)");
        println!("{}", "-".repeat(52));
        for (name, cnt, kb) in rows.into_iter().take(12) {
            let short: String = name.chars().take(32).collect();
            println!("{short:<32} {cnt:>6}  {:>10.1}", kb as f64 / 1024.0);
        }
        println!("\nTotal working set across all processes: {:.1} GB", total_mb / 1024.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groups_and_sorts_tasklist_csv() {
        let sample = "\"chrome.exe\",\"100\",\"Console\",\"1\",\"200,000 K\"\n\"chrome.exe\",\"101\",\"Console\",\"1\",\"300,000 K\"\n\"rustyfiles.exe\",\"200\",\"Console\",\"1\",\"88,000 K\"\n";
        let rows = parse_tasklist_csv(sample);
        assert_eq!(rows[0].0, "chrome.exe");
        assert_eq!(rows[0].1, 2);
        assert_eq!(rows[0].2, 500_000);
        assert_eq!(rows[1].0, "rustyfiles.exe");
    }
}
