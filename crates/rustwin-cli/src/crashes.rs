//! Fast Windows Event Log crash, hang, GPU TDR, and unexpected reboot diagnostics.
//! Uses `wevtutil.exe qe <Channel> /q:<XPath> /f:xml` with explicit Provider filters
//! and surfaces query errors instead of silently reporting zero events.

use std::collections::HashMap;

use crate::sys::run_silent_result;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrashEvent {
    pub category: &'static str,
    pub timestamp: String,
    pub subject: String,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct CrashReport {
    pub events: Vec<CrashEvent>,
    pub query_errors: Vec<String>,
}

fn extract_tag<'a>(xml: &'a str, open: &str, close: &str) -> Option<&'a str> {
    let start = xml.find(open)? + open.len();
    let end = xml[start..].find(close)? + start;
    Some(xml[start..end].trim())
}

fn extract_attr<'a>(xml: &'a str, attr_name: &str) -> Option<&'a str> {
    for quote in ['\'', '"'] {
        let needle = format!("{attr_name}={quote}");
        if let Some(pos) = xml.find(&needle) {
            let start = pos + needle.len();
            if let Some(end) = xml[start..].find(quote) {
                return Some(&xml[start..start + end]);
            }
        }
    }
    None
}

fn extract_event_data_items(xml: &str) -> Vec<String> {
    let mut items = Vec::new();
    let mut rest = xml;
    while let Some(pos) = rest.find("<Data") {
        let after = &rest[pos + 5..];
        // Ensure it's `<Data>` or `<Data ...>` or `<Data/>`
        let Some(first_ch) = after.chars().next() else { break };
        if !matches!(first_ch, '>' | ' ' | '/') {
            rest = after;
            continue;
        }
        let Some(gt) = after.find('>') else { break };
        // Self-closing `<Data/>` or `<Data Name='x'/>`
        if gt > 0 && after.as_bytes()[gt - 1] == b'/' {
            items.push(String::new());
            rest = &after[gt + 1..];
            continue;
        }
        let body = &after[gt + 1..];
        let Some(end) = body.find("</Data>") else { break };
        items.push(body[..end].trim().to_string());
        rest = &body[end + 7..];
    }
    items
}

pub fn parse_events_xml(xml: &str, category: &'static str) -> Vec<CrashEvent> {
    let mut out = Vec::new();
    for chunk in xml.split("<Event ").skip(1) {
        let ts = extract_attr(chunk, "SystemTime")
            .unwrap_or("unknown")
            .chars()
            .take(19)
            .collect::<String>()
            .replace('T', " ");
        let data = extract_event_data_items(chunk);
        let (subject, detail) = match category {
            "AppCrash" => {
                let app = data.first().filter(|s| !s.is_empty()).cloned().unwrap_or_else(|| "unknown.exe".into());
                let module = data.get(3).filter(|s| !s.is_empty()).cloned().unwrap_or_else(|| "unknown.dll".into());
                let code = data.get(6).cloned().unwrap_or_default();
                (app, format!("fault={module} code={code}"))
            }
            "AppHang" => {
                let app = data.first().filter(|s| !s.is_empty()).cloned().unwrap_or_else(|| "unknown.exe".into());
                let wait = data.get(4).cloned().unwrap_or_default();
                (app, format!("hang wait={wait}"))
            }
            "GpuTDR" => {
                let drv = data.first().filter(|s| !s.is_empty()).cloned().unwrap_or_else(|| "display-driver".into());
                (drv, "Display driver stopped responding and recovered (TDR 4101)".into())
            }
            "KernelPower" => (
                "Kernel-Power (ID 41)".into(),
                "Unexpected shutdown or hard reboot".into(),
            ),
            "BugCheck" => {
                let code = data.first().filter(|s| !s.is_empty()).cloned().unwrap_or_else(|| "BSOD".into());
                ("BugCheck (BSOD)".into(), format!("code={code}"))
            }
            "NvmeReset" => {
                let dev = data.first().filter(|s| !s.is_empty()).cloned().unwrap_or_else(|| "unknown".into());
                ("stornvme (ID 129)".into(), format!("NVMe reset issued on {dev}"))
            }
            _ => {
                let prov = extract_tag(chunk, "<Provider Name='", "'").unwrap_or("system");
                (prov.to_string(), data.join(" | "))
            }
        };
        out.push(CrashEvent { category, timestamp: ts, subject, detail });
    }
    out
}

pub fn collect_crashes(days: u32) -> CrashReport {
    let ms = u64::from(days).saturating_mul(86_400_000);
    let queries: [(&str, String, &'static str); 6] = [
        (
            "Application",
            format!(
                "*[System[Provider[@Name='Application Error'] and (EventID=1000) and TimeCreated[timediff(@SystemTime) <= {ms}]]]"
            ),
            "AppCrash",
        ),
        (
            "Application",
            format!(
                "*[System[Provider[@Name='Application Hang'] and (EventID=1002) and TimeCreated[timediff(@SystemTime) <= {ms}]]]"
            ),
            "AppHang",
        ),
        (
            "System",
            format!(
                "*[System[Provider[@Name='Display'] and (EventID=4101) and TimeCreated[timediff(@SystemTime) <= {ms}]]]"
            ),
            "GpuTDR",
        ),
        (
            "System",
            format!(
                "*[System[Provider[@Name='Microsoft-Windows-Kernel-Power'] and (EventID=41) and TimeCreated[timediff(@SystemTime) <= {ms}]]]"
            ),
            "KernelPower",
        ),
        (
            "System",
            format!(
                "*[System[Provider[@Name='Microsoft-Windows-WER-SystemErrorReporting'] and (EventID=1001) and TimeCreated[timediff(@SystemTime) <= {ms}]]]"
            ),
            "BugCheck",
        ),
        (
            "System",
            format!(
                "*[System[Provider[@Name='stornvme'] and (EventID=129) and TimeCreated[timediff(@SystemTime) <= {ms}]]]"
            ),
            "NvmeReset",
        ),
    ];

    let mut events = Vec::new();
    let mut query_errors = Vec::new();
    let results: Vec<(&'static str, &str, Result<String, String>)> = std::thread::scope(|s| {
        let handles: Vec<_> = queries
            .iter()
            .map(|(channel, xpath, cat)| {
                let ch = *channel;
                let c = *cat;
                let q_arg = format!("/q:{xpath}");
                let count_arg = if c == "NvmeReset" { "/c:250" } else { "/c:60" };
                s.spawn(move || {
                    let res = run_silent_result(
                        "wevtutil.exe",
                        &["qe", ch, &q_arg, "/f:xml", count_arg, "/rd:true"],
                    );
                    (c, ch, res)
                })
            })
            .collect();
        handles
            .into_iter()
            .filter_map(|h| h.join().ok())
            .collect()
    });
    for (cat, channel, res) in results {
        match res {
            Ok(xml) => events.extend(parse_events_xml(&xml, cat)),
            Err(err) => query_errors.push(format!("{cat} ({channel}): {err}")),
        }
    }
    events.sort_by(|a, b| b.timestamp.cmp(&a.timestamp));
    CrashReport { events, query_errors }
}

pub fn print_crash_report(days: u32) -> i32 {
    let report = collect_crashes(days);
    println!("=== RustWin Crash & Stability Report (last {days} days) ===");
    if !report.query_errors.is_empty() {
        eprintln!("WARNING: some Event Log queries failed:");
        for err in &report.query_errors {
            eprintln!("  - {err}");
        }
    }
    if report.events.is_empty() {
        if report.query_errors.is_empty() {
            println!("No AppCrash, AppHang, GPU TDR, Kernel-Power 41, or BSOD events found.");
            return 0;
        }
        return 1;
    }

    let mut grouped: HashMap<(&'static str, String), (usize, String, String)> = HashMap::new();
    for ev in &report.events {
        let key = (ev.category, ev.subject.clone());
        grouped
            .entry(key)
            .and_modify(|(cnt, latest, _)| {
                *cnt += 1;
                if ev.timestamp > *latest {
                    *latest = ev.timestamp.clone();
                }
            })
            .or_insert((1, ev.timestamp.clone(), ev.detail.clone()));
    }

    let mut rows: Vec<_> = grouped.into_iter().collect();
    rows.sort_by(|a, b| b.1.0.cmp(&a.1.0).then_with(|| b.1.1.cmp(&a.1.1)));

    println!("Total events: {} ({} unique sources)\n", report.events.len(), rows.len());
    println!("{:<12} {:>5}  {:<20}  {:<28}  DETAIL", "TYPE", "COUNT", "LATEST (UTC)", "APP / SOURCE");
    println!("{}", "-".repeat(98));
    for ((cat, subj), (cnt, latest, detail)) in rows.into_iter().take(20) {
        let short_subj: String = subj.chars().take(28).collect();
        let short_det: String = detail.chars().take(48).collect();
        println!("{cat:<12} {cnt:>5}  {latest:<20}  {short_subj:<28}  {short_det}");
    }
    i32::from(!report.query_errors.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_app_crash_gpu_tdr_self_closing_data_and_double_quotes() {
        let app_xml = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
          <System><TimeCreated SystemTime="2026-12-14T14:22:10.123Z"/></System>
          <EventData>
            <Data>UnrealEditor.exe</Data><Data/><Data>0</Data>
            <Data>nvwgf2umx.dll</Data><Data Name="ver"/><Data>0</Data><Data>c0000005</Data>
          </EventData>
        </Event>"#;
        let evs = parse_events_xml(app_xml, "AppCrash");
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].subject, "UnrealEditor.exe");
        assert_eq!(evs[0].timestamp, "2026-12-14 14:22:10");
        assert!(evs[0].detail.contains("nvwgf2umx.dll"));
        assert!(evs[0].detail.contains("c0000005"));

        let tdr_xml = r#"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
          <System><TimeCreated SystemTime='2026-12-13T10:00:00.000Z'/></System>
          <EventData><Data>nvlddmkm</Data></EventData>
        </Event>"#;
        let tdrs = parse_events_xml(tdr_xml, "GpuTDR");
        assert_eq!(tdrs.len(), 1);
        assert_eq!(tdrs[0].subject, "nvlddmkm");
    }
}
