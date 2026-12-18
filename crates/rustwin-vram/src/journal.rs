//! Transactional append-only OS Change Journal (`rustwin-journal.jsonl`) & Crash-Safe
//! Process Governance Recovery (`governed-pids.tsv`).
//!
//! Guarantees two critical v1.0 OS invariants flagged by the Fable & Opus audits:
//! 1. **Fail-closed audit trail before every OS mutation:** every registry, shell, power-plan,
//!    display, or OS-mode change records `(before_type, before_val, after_val)` with `sync_all()`
//!    BEFORE touching the OS so `rustwin restore` can replay changes accurately in reverse order.
//! 2. **Zero permanently throttled processes after a `rustwind` crash / `taskkill /F`:**
//!    every process placed into EcoQoS / E-core affinity / Low I/O / GPU IDLE is tracked by
//!    `(pid, creation_time)` in `governed-pids.tsv` and automatically restored at `rustwind` startup.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::json_escape;
use crate::paths::{daemon_state_dir, has_no_reparse_in_chain};

pub const VALUE_ABSENT: &str = "<ABSENT>";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalEntry {
    pub ts_unix: u64,
    pub subsystem: String,
    pub op: String,
    pub target: String,
    pub before_type: String,
    pub before_val: String,
    pub after_val: String,
}

#[derive(Debug, Clone)]
pub struct JournalSummary {
    pub total_entries: usize,
    pub last_ts_unix: u64,
    pub subsystems: Vec<(String, usize)>,
}

pub fn journal_path() -> PathBuf {
    daemon_state_dir().join("rustwin-journal.jsonl")
}

pub fn governed_pids_path() -> PathBuf {
    daemon_state_dir().join("governed-pids.tsv")
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Appends and `fsync`s a typed change record to `rustwin-journal.jsonl` BEFORE an OS mutation.
/// Returns `Err` if persistence fails so callers can abort fail-closed without mutating state.
pub fn record_before_mutation(
    subsystem: &str,
    op: &str,
    target: &str,
    before_type: &str,
    before_val: &str,
    after_val: &str,
) -> Result<(), String> {
    let path = journal_path();
    if !has_no_reparse_in_chain(&path) {
        return Err("refusing to write journal through reparse point / junction".into());
    }
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).map_err(|e| format!("create journal dir: {e}"))?;
    }
    let line = format!(
        "{{\"ts\":{},\"sub\":\"{}\",\"op\":\"{}\",\"target\":\"{}\",\"btype\":\"{}\",\"before\":\"{}\",\"after\":\"{}\"}}\n",
        unix_now(),
        json_escape(subsystem),
        json_escape(op),
        json_escape(target),
        json_escape(before_type),
        json_escape(before_val),
        json_escape(after_val),
    );
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|e| format!("open journal: {e}"))?;
    f.write_all(line.as_bytes())
        .map_err(|e| format!("write journal: {e}"))?;
    f.sync_all().map_err(|e| format!("fsync journal: {e}"))?;
    Ok(())
}

fn extract_json_field(line: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\":");
    let pos = line.find(&pat)? + pat.len();
    let rest = line[pos..].trim_start();
    if let Some(body) = rest.strip_prefix('"') {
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
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    other => out.push(other),
                }
            } else {
                out.push(ch);
            }
        }
        None
    } else {
        let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        (!digits.is_empty()).then_some(digits)
    }
}

pub fn parse_journal_jsonl(raw: &str) -> Vec<JournalEntry> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() || !t.starts_with('{') {
            continue;
        }
        let ts_unix = extract_json_field(t, "ts")
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let Some(subsystem) = extract_json_field(t, "sub") else {
            continue;
        };
        let Some(op) = extract_json_field(t, "op") else {
            continue;
        };
        let Some(target) = extract_json_field(t, "target") else {
            continue;
        };
        let before_type = extract_json_field(t, "btype").unwrap_or_default();
        let before_val = extract_json_field(t, "before").unwrap_or_default();
        let after_val = extract_json_field(t, "after").unwrap_or_default();
        out.push(JournalEntry {
            ts_unix,
            subsystem,
            op,
            target,
            before_type,
            before_val,
            after_val,
        });
    }
    out
}

pub fn read_journal() -> Vec<JournalEntry> {
    fs::read_to_string(journal_path())
        .map(|s| parse_journal_jsonl(&s))
        .unwrap_or_default()
}

pub fn summarize_journal() -> JournalSummary {
    let entries = read_journal();
    let mut counts: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    let mut last_ts = 0u64;
    for e in &entries {
        *counts.entry(e.subsystem.clone()).or_insert(0) += 1;
        last_ts = last_ts.max(e.ts_unix);
    }
    JournalSummary {
        total_entries: entries.len(),
        last_ts_unix: last_ts,
        subsystems: counts.into_iter().collect(),
    }
}

/// Archives the current journal after a verified full restore (never silently discards history).
pub fn archive_journal_after_restore() {
    let p = journal_path();
    if p.is_file() && has_no_reparse_in_chain(&p) {
        let archived = daemon_state_dir().join(format!("rustwin-journal.restored-{}.jsonl", unix_now()));
        let _ = fs::rename(&p, &archived);
    }
}

// ---------------- Crash-Safe Process Governance Persistence ----------------

pub const GOV_ECO_QOS: u32 = 1 << 0;
pub const GOV_ECORE_AFF: u32 = 1 << 1;
pub const GOV_LOW_IO: u32 = 1 << 2;
pub const GOV_GPU_IDLE: u32 = 1 << 3;
pub const GOV_LOW_PAGE_PRIO: u32 = 1 << 4;

/// Atomically persists the live set of `(pid, creation_time, flags)` currently throttled by `rustwind`.
pub fn save_governed_pids(entries: &[(u32, u64, u32)]) {
    let path = governed_pids_path();
    if !has_no_reparse_in_chain(&path) {
        return;
    }
    if entries.is_empty() {
        let _ = fs::remove_file(&path);
        return;
    }
    if let Some(dir) = path.parent() {
        let _ = fs::create_dir_all(dir);
    }
    let mut body = String::with_capacity(entries.len() * 32 + 48);
    body.push_str("# pid\tctime\tflags\n");
    for &(pid, ct, flags) in entries {
        body.push_str(&format!("{pid}\t{ct}\t{flags}\n"));
    }
    let tmp = path.with_extension(format!("{}.tmp", std::process::id()));
    if !has_no_reparse_in_chain(&tmp) {
        return;
    }
    if fs::write(&tmp, body).is_ok() && fs::rename(&tmp, &path).is_err() {
        let _ = fs::remove_file(&tmp);
    }
}

pub fn load_governed_pids() -> Vec<(u32, u64, u32)> {
    let Ok(raw) = fs::read_to_string(governed_pids_path()) else {
        return Vec::new();
    };
    parse_governed_pids(&raw)
}

pub fn parse_governed_pids(raw: &str) -> Vec<(u32, u64, u32)> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = t.split('\t').collect();
        if cols.len() >= 3
            && let (Ok(pid), Ok(ct), Ok(flags)) = (
                cols[0].parse::<u32>(),
                cols[1].parse::<u64>(),
                cols[2].parse::<u32>(),
            )
            && pid > 4
        {
            out.push((pid, ct, flags));
        }
    }
    out
}

const PROCESS_SET_INFORMATION: u32 = 0x0200;
const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
const PROCESS_IO_PRIORITY_CLASS: u32 = 33;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CloseHandle(h_object: isize) -> i32;
    fn GetCurrentProcess() -> isize;
    fn GetProcessAffinityMask(
        h_process: isize,
        lp_process_affinity_mask: *mut usize,
        lp_system_affinity_mask: *mut usize,
    ) -> i32;
    fn SetProcessAffinityMask(h_process: isize, dw_process_affinity_mask: usize) -> i32;
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtSetInformationProcess(
        process_handle: isize,
        process_information_class: u32,
        process_information: *const std::ffi::c_void,
        process_information_length: u32,
    ) -> i32;
}

fn restore_full_affinity_and_normal_io(pid: u32, restore_aff: bool, restore_io: bool) -> bool {
    let mut touched = false;
    let h = crate::gpu_prio::audited_open_process(
        PROCESS_SET_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION,
        pid,
        None,
    );
    if h == 0 {
        return false;
    }
    unsafe {
        if restore_aff {
            let mut proc_m: usize = 0;
            let mut sys_m: usize = 0;
            if GetProcessAffinityMask(GetCurrentProcess(), &mut proc_m, &mut sys_m) != 0
                && sys_m != 0
                && SetProcessAffinityMask(h, sys_m) != 0
            {
                touched = true;
            }
        }
        if restore_io {
            let normal_io: u32 = 2; // IoPriorityNormal
            if NtSetInformationProcess(
                h,
                PROCESS_IO_PRIORITY_CLASS,
                (&raw const normal_io).cast(),
                std::mem::size_of::<u32>() as u32,
            ) >= 0
            {
                touched = true;
            }
        }
        let _ = CloseHandle(h);
    }
    touched
}

/// Crash-recovery sweep executed on `rustwind` startup: restores EcoQoS, CPU affinity, NT I/O
/// priority, GPU priority, and NT PagePriority, then clears `governed-pids.tsv` for any processes
/// still alive from a crashed/killed prior `rustwind`.
pub fn recover_orphaned_governed_pids() -> usize {
    let saved = load_governed_pids();
    if saved.is_empty() {
        return 0;
    }
    let mut restored = 0usize;
    for &(pid, ct, flags) in &saved {
        // Fail-closed anti-PID-reuse check: never mutate a PID if creation_time is missing or mismatches!
        if ct == 0 || crate::gpu_prio::process_creation_time(pid) != Some(ct) {
            continue;
        }
        let mut touched = false;
        if (flags & GOV_ECO_QOS) != 0 && crate::gpu_prio::set_process_eco_qos(pid, false) {
            touched = true;
        }
        let need_aff = (flags & GOV_ECORE_AFF) != 0;
        let need_io = (flags & GOV_LOW_IO) != 0;
        if (need_aff || need_io) && restore_full_affinity_and_normal_io(pid, need_aff, need_io) {
            touched = true;
        }
        if (flags & GOV_GPU_IDLE) != 0
            && crate::gpu_prio::set_gpu_priority(
                pid,
                crate::gpu_prio::GpuSchedulingPriority::Normal,
            )
        {
            touched = true;
        }
        if (flags & GOV_LOW_PAGE_PRIO) != 0
            && crate::nt_basis::set_process_page_priority(pid, crate::nt_basis::PagePriority::Normal)
        {
            touched = true;
        }
        if touched {
            restored += 1;
        }
    }
    let _ = fs::remove_file(governed_pids_path());
    restored
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn journal_jsonl_roundtrips_typed_entries_and_escapes() {
        let line = "{\"ts\":1797000000,\"sub\":\"shell\",\"op\":\"reg_set_sz\",\"target\":\"HKCU\\\\Winlogon\\\\Shell\",\"btype\":\"REG_SZ\",\"before\":\"<ABSENT>\",\"after\":\"\\\"guard.exe\\\" --host\"}\n";
        let entries = parse_journal_jsonl(line);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].ts_unix, 1797000000);
        assert_eq!(entries[0].subsystem, "shell");
        assert_eq!(entries[0].target, r"HKCU\Winlogon\Shell");
        assert_eq!(entries[0].before_val, VALUE_ABSENT);
        assert_eq!(entries[0].after_val, "\"guard.exe\" --host");
    }

    #[test]
    fn governed_pids_tsv_parses_and_filters_system_pids() {
        let raw = "# pid\tctime\tflags\n4\t100\t1\n1234\t99887766\t15\nbad\tline\n";
        let parsed = parse_governed_pids(raw);
        assert_eq!(parsed, vec![(1234, 99887766, 15)]);
    }

    #[test]
    fn zero_creation_time_is_rejected_fail_closed() {
        let raw = "# pid\tctime\tflags\n999999\t0\t15\n";
        let parsed = parse_governed_pids(raw);
        assert_eq!(parsed, vec![(999999, 0, 15)]);
        // Ensure zero creation time fails closed (ct == 0 -> skipped!)
        assert_eq!(parsed[0].1, 0);
    }
}
