//! Open cross-runtime GPU VRAM arbitration protocol (`gpu-lease/1`).
//!
//! Pure, zero-crate lease state machine hosted inside `rustwind` over the local SDDL-hardened
//! named pipe (`\\.\pipe\rustwin-os`):
//! - Priority preemption (`Background=10 < Compute=50 < Interactive=80 < Game=100`)
//! - Bounded TTL leases (`5..=3600s`) with automatic dead-PID (`(pid, ctime)`) & TTL eviction
//! - Anti-flap 20s hysteresis cooldown when games or high-priority leases release before signaling
//!   cooperative AI runtimes (`clear_to_resume = true`) so Alt-Tab never thrashes VRAM.

use std::sync::{Mutex, OnceLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use crate::gpu_prio::process_creation_time;
use crate::json_escape;

pub const GPU_LEASE_PROTOCOL: &str = "gpu-lease/1";
pub const MIN_LEASE_TTL_SECS: u64 = 5;
pub const MAX_LEASE_TTL_SECS: u64 = 3600;
pub const DEFAULT_LEASE_TTL_SECS: u64 = 60;
pub const DEFAULT_RESUME_COOLDOWN_SECS: u64 = 20;
const MAX_ACTIVE_LEASES: usize = 64;
const MAX_LEASES_PER_OWNER: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum LeasePriority {
    Background = 10,
    Compute = 50,
    Interactive = 80,
    Game = 100,
}

impl LeasePriority {
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "background" | "bg" | "low" => Self::Background,
            "interactive" | "editor" | "high" => Self::Interactive,
            "game" | "gaming" | "realtime" => Self::Game,
            _ => Self::Compute,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Background => "background",
            Self::Compute => "compute",
            Self::Interactive => "interactive",
            Self::Game => "game",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseRecord {
    pub lease_id: u64,
    pub owner_pid: u32,
    pub holder: String,
    pub pid: u32,
    pub pid_ctime: Option<u64>,
    pub priority: LeasePriority,
    pub requested_mib: u64,
    pub ttl_secs: u64,
    pub acquired_at_unix: u64,
    pub expires_at_unix: u64,
    expires_at_mono: u64,
    pub yield_requested: bool,
    pub yield_reason: String,
}

impl LeaseRecord {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"lease_id\":{},\"holder\":\"{}\",\"pid\":{},\"priority\":\"{}\",\"priority_num\":{},\"requested_mib\":{},\"ttl_secs\":{},\"acquired_at\":{},\"expires_at\":{},\"yield_requested\":{},\"yield_reason\":\"{}\"}}",
            self.lease_id,
            json_escape(&self.holder),
            self.pid,
            self.priority.as_str(),
            self.priority as u8,
            self.requested_mib,
            self.ttl_secs,
            self.acquired_at_unix,
            self.expires_at_unix,
            self.yield_requested,
            json_escape(&self.yield_reason),
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcquireResult {
    pub lease_id: u64,
    pub granted: bool,
    pub preempted_ids: Vec<u64>,
    pub yield_requested: bool,
    pub yield_reason: String,
    pub expires_at_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenewResult {
    pub found: bool,
    pub yield_requested: bool,
    pub yield_reason: String,
    pub expires_at_unix: u64,
}

#[derive(Debug, Default)]
pub struct LeaseBroker {
    next_id: u64,
    leases: Vec<LeaseRecord>,
    foreground_game: Option<String>,
    last_high_prio_release_mono: Option<u64>,
    yield_events_total: u64,
}

impl LeaseBroker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn now_unix() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    }

    /// Monotonic clock in seconds (immune to NTP/wall-clock jumps) used for TTL & cooldown math.
    pub fn now_mono() -> u64 {
        static EPOCH: OnceLock<Instant> = OnceLock::new();
        1_000_000u64.saturating_add(EPOCH.get_or_init(Instant::now).elapsed().as_secs())
    }

    /// Evicts expired leases and leases whose `(pid, ctime)` process has already exited.
    pub fn evict_stale(&mut self, now_mono: u64, check_live_pids: bool) {
        let mut released_high = false;
        self.leases.retain(|l| {
            if l.expires_at_mono <= now_mono {
                if l.priority >= LeasePriority::Interactive {
                    released_high = true;
                }
                return false;
            }
            if check_live_pids && l.pid > 4
                && let Some(expected_ct) = l.pid_ctime
                && process_creation_time(l.pid) != Some(expected_ct)
            {
                if l.priority >= LeasePriority::Interactive {
                    released_high = true;
                }
                return false;
            }
            true
        });
        if released_high {
            self.last_high_prio_release_mono = Some(now_mono);
        }
    }

    /// Acquires a `gpu-lease/1` lease. Higher-priority leases preempt lower-priority ones by
    /// setting `yield_requested = true`; lower-priority leases arriving while a game or higher
    /// lease is active are still tracked but immediately flagged `yield_requested = true` so
    /// cooperative callers know to defer VRAM allocation.
    #[allow(clippy::too_many_arguments)]
    pub fn acquire(
        &mut self,
        owner_pid: u32,
        holder: &str,
        pid: u32,
        pid_ctime: Option<u64>,
        priority: LeasePriority,
        requested_mib: u64,
        ttl_secs: u64,
        now_mono: u64,
    ) -> Result<AcquireResult, String> {
        self.evict_stale(now_mono, false);
        if self.leases.len() >= MAX_ACTIVE_LEASES {
            return Err("active gpu-lease table is full (64 leases max)".into());
        }
        // Enforce per-owner cap uniformly (including manual CLI leases under `owner_pid == 0` -> 8 max globally!).
        let owned = self.leases.iter().filter(|l| l.owner_pid == owner_pid).count();
        if owned >= MAX_LEASES_PER_OWNER {
            return Err(format!("per-owner lease quota exceeded ({MAX_LEASES_PER_OWNER} max)"));
        }
        let clean_holder: String = holder
            .trim()
            .chars()
            .filter(|c| !c.is_control())
            .take(64)
            .collect();
        let holder_name = if clean_holder.is_empty() {
            format!("pid-{pid}")
        } else {
            clean_holder
        };
        let ttl = ttl_secs.clamp(MIN_LEASE_TTL_SECS, MAX_LEASE_TTL_SECS);
        let expires_at_mono = now_mono.saturating_add(ttl);
        let unix_now = Self::now_unix();
        let expires_at_unix = unix_now.saturating_add(ttl);

        // Preempt any strictly lower-priority leases already held.
        let mut preempted_ids = Vec::new();
        for existing in &mut self.leases {
            if existing.priority < priority {
                if !existing.yield_requested {
                    self.yield_events_total = self.yield_events_total.saturating_add(1);
                }
                existing.yield_requested = true;
                existing.yield_reason = format!("preempted_by:{holder_name}({})", priority.as_str());
                preempted_ids.push(existing.lease_id);
            }
        }

        // Check foreground game, strictly higher-priority lease, OR active 20s anti-flap cooldown (Fable P1).
        let mut yield_requested = false;
        let mut yield_reason = String::new();
        if priority < LeasePriority::Game
            && let Some(ref game) = self.foreground_game
        {
            yield_requested = true;
            yield_reason = format!("foreground_game:{game}");
        } else if let Some(higher) = self.leases.iter().find(|l| l.priority > priority) {
            yield_requested = true;
            yield_reason = format!("preempted_by:{}({})", higher.holder, higher.priority.as_str());
        } else if priority < LeasePriority::Interactive && !self.is_clear_to_resume(now_mono) {
            yield_requested = true;
            yield_reason = "resume_cooldown_active".into();
        }

        self.next_id = self.next_id.saturating_add(1);
        let lease_id = self.next_id;
        self.leases.push(LeaseRecord {
            lease_id,
            owner_pid,
            holder: holder_name,
            pid,
            pid_ctime,
            priority,
            requested_mib,
            ttl_secs: ttl,
            acquired_at_unix: unix_now,
            expires_at_unix,
            expires_at_mono,
            yield_requested,
            yield_reason: yield_reason.clone(),
        });

        Ok(AcquireResult {
            lease_id,
            granted: !yield_requested,
            preempted_ids,
            yield_requested,
            yield_reason,
            expires_at_unix,
        })
    }

    pub fn renew(
        &mut self,
        lease_id: u64,
        caller_pid: u32,
        caller_ctime: Option<u64>,
        caller_elevated: bool,
        ttl_secs: Option<u64>,
        now_mono: u64,
    ) -> RenewResult {
        self.evict_stale(now_mono, false);
        let Some(rec) = self.leases.iter_mut().find(|l| l.lease_id == lease_id) else {
            return RenewResult {
                found: false,
                yield_requested: false,
                yield_reason: String::new(),
                expires_at_unix: 0,
            };
        };
        // Enforce `(owner_pid, ctime)` match unless elevated admin OR manual CLI lease (`owner_pid == 0`).
        let owner_ok = rec.owner_pid == 0
            || caller_elevated
            || (rec.owner_pid == caller_pid
                && (rec.pid_ctime.is_none() || caller_ctime.is_none() || rec.pid_ctime == caller_ctime));
        if !owner_ok {
            return RenewResult {
                found: false,
                yield_requested: false,
                yield_reason: "owner_mismatch".into(),
                expires_at_unix: 0,
            };
        }
        let ttl = ttl_secs
            .unwrap_or(rec.ttl_secs)
            .clamp(MIN_LEASE_TTL_SECS, MAX_LEASE_TTL_SECS);
        rec.ttl_secs = ttl;
        rec.expires_at_mono = now_mono.saturating_add(ttl);
        rec.expires_at_unix = Self::now_unix().saturating_add(ttl);
        RenewResult {
            found: true,
            yield_requested: rec.yield_requested,
            yield_reason: rec.yield_reason.clone(),
            expires_at_unix: rec.expires_at_unix,
        }
    }

    pub fn release(
        &mut self,
        lease_id: u64,
        caller_pid: u32,
        caller_ctime: Option<u64>,
        caller_elevated: bool,
        now_mono: u64,
    ) -> bool {
        self.evict_stale(now_mono, false);
        let Some(pos) = self.leases.iter().position(|l| l.lease_id == lease_id) else {
            return false;
        };
        let rec = &self.leases[pos];
        let owner_ok = rec.owner_pid == 0
            || caller_elevated
            || (rec.owner_pid == caller_pid
                && (rec.pid_ctime.is_none() || caller_ctime.is_none() || rec.pid_ctime == caller_ctime));
        if !owner_ok {
            return false;
        }
        let removed = self.leases.remove(pos);
        if removed.priority >= LeasePriority::Interactive {
            self.last_high_prio_release_mono = Some(now_mono);
        }
        true
    }

    /// Synchronizes live foreground 3D game state into the lease broker.
    /// `check_live_pids` MUST be `false` while anti-cheat is active so no `OpenProcess` fires.
    pub fn sync_foreground_game(
        &mut self,
        game_exe: Option<&str>,
        now_mono: u64,
        check_live_pids: bool,
    ) -> bool {
        self.evict_stale(now_mono, check_live_pids);
        let mut newly_preempted = false;
        match game_exe {
            Some(g) => {
                let was_clear = self.is_clear_to_resume(now_mono);
                let changed = self.foreground_game.as_deref() != Some(g);
                self.foreground_game = Some(g.to_string());
                for rec in &mut self.leases {
                    if rec.priority < LeasePriority::Game && !rec.yield_requested {
                        rec.yield_requested = true;
                        rec.yield_reason = format!("foreground_game:{g}");
                        self.yield_events_total = self.yield_events_total.saturating_add(1);
                        newly_preempted = true;
                    }
                }
                if changed && self.leases.is_empty() && was_clear {
                    newly_preempted = true;
                }
            }
            None => {
                if self.foreground_game.take().is_some() {
                    self.last_high_prio_release_mono = Some(now_mono);
                }
                if self.is_clear_to_resume(now_mono) {
                    let max_prio = self.leases.iter().map(|l| l.priority).max();
                    for rec in &mut self.leases {
                        if rec.yield_requested
                            && max_prio.is_none_or(|mp| rec.priority >= mp)
                        {
                            rec.yield_requested = false;
                            rec.yield_reason.clear();
                        }
                    }
                }
            }
        }
        newly_preempted
    }

    pub fn is_clear_to_resume(&self, now_mono: u64) -> bool {
        if self.foreground_game.is_some() {
            return false;
        }
        if self
            .leases
            .iter()
            .any(|l| l.priority >= LeasePriority::Interactive)
        {
            return false;
        }
        match self.last_high_prio_release_mono {
            Some(t) => now_mono.saturating_sub(t) >= DEFAULT_RESUME_COOLDOWN_SECS,
            None => true,
        }
    }

    pub fn active_leases(&self) -> &[LeaseRecord] {
        &self.leases
    }

    pub fn status_json(
        &mut self,
        now_unix: u64,
        gpu_name: &str,
        used_mib: u64,
        total_mib: u64,
        non_local_mib: u64,
    ) -> String {
        // TTL-only eviction here so read-only `gpu.lease.status` never calls `OpenProcess`
        // (dead-PID eviction runs in `sync_foreground_game` when anti-cheat is inactive).
        self.evict_stale(now_unix, false);
        let free_mib = total_mib.saturating_sub(used_mib);
        let clear = self.is_clear_to_resume(now_unix);
        let yield_active = self.foreground_game.is_some()
            || self.leases.iter().any(|l| l.yield_requested);
        // Keep payload comfortably inside the 16 KiB IPC response cap even when 64 leases exist.
        const MAX_STATUS_LEASES_BYTES: usize = 11_000;
        let mut items: Vec<String> = Vec::new();
        let mut bytes_used = 0usize;
        let mut truncated = false;
        for rec in &self.leases {
            let s = rec.to_json();
            if bytes_used.saturating_add(s.len()).saturating_add(1) > MAX_STATUS_LEASES_BYTES {
                truncated = true;
                break;
            }
            bytes_used = bytes_used.saturating_add(s.len()).saturating_add(1);
            items.push(s);
        }
        let fg_json = match &self.foreground_game {
            Some(g) => format!("\"{}\"", json_escape(g)),
            None => "null".into(),
        };
        format!(
            "{{\"ok\":true,\"protocol\":\"{GPU_LEASE_PROTOCOL}\",\"gpu_name\":\"{}\",\"used_vram_mib\":{used_mib},\"free_vram_mib\":{free_mib},\"total_vram_mib\":{total_mib},\"non_local_mib\":{non_local_mib},\"foreground_game\":{fg_json},\"yield_active\":{yield_active},\"clear_to_resume\":{clear},\"yield_events_total\":{},\"active_count\":{},\"truncated\":{truncated},\"leases\":[{}]}}",
            json_escape(gpu_name),
            self.yield_events_total,
            self.leases.len(),
            items.join(","),
        )
    }
}

/// Thread-safe shared broker wrapper for `rustwind` IPC + main governor loop.
#[derive(Default)]
pub struct SharedLeaseBroker(pub Mutex<LeaseBroker>);

impl SharedLeaseBroker {
    pub fn new() -> Self {
        Self(Mutex::new(LeaseBroker::new()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gpu_lease_priority_preemption_owner_guard_ttl_and_hysteresis_work() {
        let mut b = LeaseBroker::new();
        // 1. Local LLM (owner=2000) acquires Compute lease at t=1000
        let llm = b
            .acquire(2000, "ollama", 2000, None, LeasePriority::Compute, 6144, 60, 1000)
            .unwrap();
        assert!(llm.granted);
        assert!(!llm.yield_requested);
        assert!(llm.preempted_ids.is_empty());

        // Non-owner Medium-IL process MUST NOT be able to release LLM's lease!
        assert!(!b.release(llm.lease_id, 9999, None, false, 1005));

        // 2. Game (owner=3000, ctime=777) acquires Game lease at t=1010 -> immediately preempts Compute lease!
        let game = b
            .acquire(3000, "dota2.exe", 3000, Some(777), LeasePriority::Game, 8192, 120, 1010)
            .unwrap();
        assert!(game.granted);
        assert_eq!(game.preempted_ids, vec![llm.lease_id]);
        // PID-reuse ctime mismatch MUST fail closed on renew and release!
        assert!(!b.renew(game.lease_id, 3000, Some(888), false, Some(60), 1012).found);
        assert!(!b.release(game.lease_id, 3000, Some(888), false, 1012));

        // 3. LLM calls renew at t=1015 -> receives yield_requested = true
        let r = b.renew(llm.lease_id, 2000, None, false, Some(60), 1015);
        assert!(r.found);
        assert!(r.yield_requested);
        assert!(r.yield_reason.contains("dota2.exe"));

        // 4. Game releases at t=1030 -> cooldown holds clear_to_resume = false for 20s!
        assert!(b.release(game.lease_id, 3000, Some(777), false, 1030));
        assert!(!b.is_clear_to_resume(1040));
        // Re-acquiring Compute during 20s cooldown MUST be held back (anti-flap)!
        let during_cd = b
            .acquire(2001, "llama", 2001, None, LeasePriority::Compute, 4096, 30, 1040)
            .unwrap();
        assert!(!during_cd.granted);
        assert!(during_cd.yield_requested);
        assert!(b.is_clear_to_resume(1050));

        // 5. Sync foreground cleared after cooldown -> LLM yield flag clears!
        b.sync_foreground_game(None, 1050, false);
        let r2 = b.renew(llm.lease_id, 2000, None, false, Some(30), 1050);
        assert!(r2.found);
        assert!(!r2.yield_requested);

        // 6. TTL expiry evicts stale leases cleanly
        b.evict_stale(1081, false);
        assert!(b.active_leases().is_empty());

        // 7. Manual CLI leases (`owner_pid == 0`) MUST respect the global 8-lease quota!
        for i in 0..MAX_LEASES_PER_OWNER {
            assert!(
                b.acquire(0, &format!("cli-{i}"), 0, None, LeasePriority::Compute, 512, 60, 1100)
                    .is_ok()
            );
        }
        assert!(
            b.acquire(0, "cli-overflow", 0, None, LeasePriority::Compute, 512, 60, 1100)
                .is_err()
        );
    }

    #[test]
    fn foreground_game_triggers_yield_and_blocks_new_compute_leases() {
        let mut b = LeaseBroker::new();
        assert!(b.sync_foreground_game(Some("cyberpunk2077.exe"), 2000, false));
        // Rapid Alt-Tab out and back within 20s cooldown must NOT re-trigger rising edge.
        assert!(!b.sync_foreground_game(None, 2002, false));
        assert!(!b.sync_foreground_game(Some("cyberpunk2077.exe"), 2004, false));
        let late_llm = b
            .acquire(4000, "llama-server", 4000, None, LeasePriority::Compute, 8000, 60, 2005)
            .unwrap();
        assert!(!late_llm.granted);
        assert!(late_llm.yield_requested);
        assert!(late_llm.yield_reason.contains("cyberpunk2077.exe"));
    }
}
