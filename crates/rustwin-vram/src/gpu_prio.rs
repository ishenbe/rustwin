//! WDDM GPU Scheduling Priority (`D3DKMTSetProcessSchedulingPriorityClass`),
//! Win32 CPU EcoQoS (`PROCESS_POWER_THROTTLING_EXECUTION_SPEED`), and RAM Working-Set Trim
//! (`K32EmptyWorkingSet`) with strict RAII handle guards.
//!
//! Empirically verified on Windows 11 24H2 (build 26100) without admin elevation:
//! `D3DKMTSetProcessSchedulingPriorityClass` returns `STATUS_SUCCESS (0x0)` for IDLE(0),
//! BELOW_NORMAL(1), NORMAL(2), ABOVE_NORMAL(3), and HIGH(4) both self and cross-process.

use std::ffi::c_void;
use std::mem::size_of;
use std::sync::atomic::{AtomicU64, Ordering};

static OPEN_SET_INFO_TOTAL: AtomicU64 = AtomicU64::new(0);
static OPEN_QUERY_ONLY_TOTAL: AtomicU64 = AtomicU64::new(0);
static OPEN_TERMINATE_TOTAL: AtomicU64 = AtomicU64::new(0);
static GPU_PRIO_WRITES: AtomicU64 = AtomicU64::new(0);
static ECO_QOS_WRITES: AtomicU64 = AtomicU64::new(0);
static WORKING_SET_TRIMS: AtomicU64 = AtomicU64::new(0);
static BLOCKED_SYSTEM_PIDS: AtomicU64 = AtomicU64::new(0);
static ANTICHEAT_PAUSES: AtomicU64 = AtomicU64::new(0);
static ANTICHEAT_HANDLES_OPENED: AtomicU64 = AtomicU64::new(0);
static ANTICHEAT_HANDLES_BLOCKED: AtomicU64 = AtomicU64::new(0);

/// Idle tray icons / launchers / background services associated with anti-cheat suites.
/// These often sit in the system tray all day while the user is NOT playing a protected game.
/// They remain strictly protected from `OpenProcess` mutations (via [`is_anticheat_exe_name`]),
/// but NEVER pause the whole governor, starvation shield, or hotkeys on their own.
pub fn is_anticheat_tray_helper(base_lower: &str) -> bool {
    matches!(
        base_lower,
        "vgtray.exe"
            | "riotclientservices.exe"
            | "faceitservice.exe"
            | "epicgameslauncher.exe"
    )
}

/// Active anti-cheat protected game executables whose presence proves a real protected
/// game session is currently running (e.g. Vanguard, EAC, BattlEye, FACEIT, EA AC, Ricochet).
pub fn is_anticheat_protected_game_exe(base_lower: &str) -> bool {
    matches!(
        base_lower,
        "valorant-win64-shipping.exe"
            | "valorant.exe"
            | "league of legends.exe"
            | "2xko-win64-shipping.exe"
            | "cs2.exe"
            | "fortniteclient-win64-shipping.exe"
            | "r5apex.exe"
            | "r5apex_dx12.exe"
            | "tslgame.exe"
            | "pubg.exe"
            | "cod.exe"
            | "modernwarfare.exe"
            | "blackops6.exe"
            | "escapefromtarkov.exe"
            | "escapefromtarkov_be.exe"
            | "helldivers2.exe"
            | "rustclient.exe"
            | "destiny2.exe"
            | "rainbowsix.exe"
            | "rainbowsix_be.exe"
            | "rainbowsix_vulkan.exe"
            | "dayz_x64.exe"
            | "dayz_be.exe"
            | "arma3_x64.exe"
            | "arma3battleye.exe"
            | "bf2042.exe"
            | "fc24.exe"
            | "fc25.exe"
            | "thefinals.exe"
            | "discovery.exe"
            | "deadbydaylight-win64-shipping.exe"
            | "lostark.exe"
            | "genshinimpact.exe"
            | "yuanshen.exe"
            | "starrail.exe"
            | "vrchat.exe"
            | "eldenring.exe"
    )
}

/// Session-scoped kernel anti-cheat user-mode helpers that only run while a protected game
/// session is active (as opposed to idle always-on tray helpers like `vgtray.exe`).
pub fn is_active_anticheat_session_helper(base_lower: &str) -> bool {
    matches!(
        base_lower,
        "easyanticheat.exe"
            | "easyanticheat_eos.exe"
            | "beservice.exe"
            | "beservice_x64.exe"
            | "eaanticheat.gameservice.exe"
            | "eaanticheat.gameservicelauncher.exe"
            | "gamemon.des"
            | "sguard64.exe"
            | "xxd-0.xem"
    )
}

/// Canonical untouchable anti-cheat process skip-list shared across `rustwind` and the Handle
/// Ledger. Every executable here (including idle tray helpers like `vgtray.exe` /
/// `riotclientservices.exe` / `faceitservice.exe`, kernel anti-cheat services, and protected
/// games) is ALWAYS refused mutating `OpenProcess` handles and NEVER throttled.
///
/// Note: kernel drivers (e.g. `bedaisy.sys`, `vgk.sys`) never appear as user-mode processes;
/// their user-mode services (`beservice.exe`, `beservice_x64.exe`, `vgc.exe`, etc.) are listed here.
pub fn is_anticheat_exe_name(base_lower: &str) -> bool {
    matches!(
        base_lower,
        "vgc.exe"
            | "vgtray.exe"
            | "easyanticheat.exe"
            | "easyanticheat_eos.exe"
            | "beservice.exe"
            | "beservice_x64.exe"
            | "faceitservice.exe"
            | "faceitclient.exe"
            | "riotclientservices.exe"
            | "eaanticheat.gameservice.exe"
            | "eaanticheat.gameservicelauncher.exe"
            | "gamemon.des"
            | "sguard64.exe"
            | "xxd-0.xem"
    ) || is_anticheat_protected_game_exe(base_lower)
}

/// Detects whether an **active** anti-cheat protected game session is currently running and
/// returns the triggering executable name (for honest `"anti_cheat_paused_by"` UI reporting).
///
/// Idle tray/launcher helpers (`vgtray.exe`, `riotclientservices.exe`, `faceitservice.exe`,
/// `epicgameslauncher.exe`) NEVER pause the governor on their own (they remain protected in
/// [`is_anticheat_exe_name`]). `faceitclient.exe` pauses only while a game is actively running.
pub fn detect_active_anticheat_session<'a, I>(
    proc_names: I,
    has_active_game: bool,
) -> Option<String>
where
    I: IntoIterator<Item = &'a str>,
{
    let mut active_helper: Option<String> = None;
    let mut faceit_client_seen = false;
    for raw in proc_names {
        let base = crate::exe_basename_lower(raw);
        if is_anticheat_protected_game_exe(&base) {
            return Some(base);
        }
        if active_helper.is_none() && is_active_anticheat_session_helper(&base) {
            active_helper = Some(base);
        } else if base == "faceitclient.exe" {
            faceit_client_seen = true;
        }
    }
    if active_helper.is_some() {
        return active_helper;
    }
    if has_active_game && faceit_client_seen {
        return Some("faceitclient.exe".to_string());
    }
    None
}

/// Verifiable session audit snapshot of EVERY `OpenProcess` & priority write issued by `rustwind`
/// and `rustwin-vram`. Exposed over local IPC (`audit.handles`) and `rustwin doctor --audit`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HandleLedgerSnapshot {
    pub open_set_info: u64,
    pub open_query_only: u64,
    pub open_terminate: u64,
    pub gpu_prio_writes: u64,
    pub eco_qos_writes: u64,
    pub working_set_trims: u64,
    pub blocked_system_pids: u64,
    pub anticheat_pauses: u64,
    pub anticheat_handles_opened: u64,
    pub anticheat_handles_blocked: u64,
}

pub fn handle_ledger_snapshot() -> HandleLedgerSnapshot {
    HandleLedgerSnapshot {
        open_set_info: OPEN_SET_INFO_TOTAL.load(Ordering::Relaxed),
        open_query_only: OPEN_QUERY_ONLY_TOTAL.load(Ordering::Relaxed),
        open_terminate: OPEN_TERMINATE_TOTAL.load(Ordering::Relaxed),
        gpu_prio_writes: GPU_PRIO_WRITES.load(Ordering::Relaxed),
        eco_qos_writes: ECO_QOS_WRITES.load(Ordering::Relaxed),
        working_set_trims: WORKING_SET_TRIMS.load(Ordering::Relaxed),
        blocked_system_pids: BLOCKED_SYSTEM_PIDS.load(Ordering::Relaxed),
        anticheat_pauses: ANTICHEAT_PAUSES.load(Ordering::Relaxed),
        anticheat_handles_opened: ANTICHEAT_HANDLES_OPENED.load(Ordering::Relaxed),
        anticheat_handles_blocked: ANTICHEAT_HANDLES_BLOCKED.load(Ordering::Relaxed),
    }
}

pub fn record_anticheat_pause() {
    ANTICHEAT_PAUSES.fetch_add(1, Ordering::Relaxed);
}

const INVALID_HANDLE_VALUE: isize = -1;
const PROCESS_TERMINATE: u32 = 0x0001;
const PROCESS_SET_INFORMATION: u32 = 0x0200;
const PROCESS_QUERY_INFORMATION: u32 = 0x0400;
const PROCESS_SET_QUOTA: u32 = 0x0100;
const PROCESS_SUSPEND_RESUME: u32 = 0x0800;

const NORMAL_PRIORITY_CLASS: u32 = 0x0000_0020;
const BELOW_NORMAL_PRIORITY_CLASS: u32 = 0x0000_4000;
const PROCESS_POWER_THROTTLING_INFO_CLASS: u32 = 4;
const PROCESS_POWER_THROTTLING_CURRENT_VERSION: u32 = 1;
const PROCESS_POWER_THROTTLING_EXECUTION_SPEED: u32 = 0x1;

/// WDDM `D3DKMT_SCHEDULINGPRIORITYCLASS` values (Linux DRM scheduler priority equivalent).
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GpuSchedulingPriority {
    Idle = 0,
    BelowNormal = 1,
    Normal = 2,
    AboveNormal = 3,
    High = 4,
    Realtime = 5,
}

impl GpuSchedulingPriority {
    pub fn from_raw(v: i32) -> Option<Self> {
        match v {
            0 => Some(Self::Idle),
            1 => Some(Self::BelowNormal),
            2 => Some(Self::Normal),
            3 => Some(Self::AboveNormal),
            4 => Some(Self::High),
            5 => Some(Self::Realtime),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "IDLE",
            Self::BelowNormal => "BELOW_NORMAL",
            Self::Normal => "NORMAL",
            Self::AboveNormal => "ABOVE_NORMAL",
            Self::High => "HIGH",
            Self::Realtime => "REALTIME",
        }
    }
}

#[repr(C)]
struct ProcessPowerThrottlingState {
    version: u32,
    control_mask: u32,
    state_mask: u32,
}

const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct FileTime {
    low: u32,
    high: u32,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn OpenProcess(dwDesiredAccess: u32, bInheritHandle: i32, dwProcessId: u32) -> isize;
    fn CloseHandle(hObject: isize) -> i32;
    fn SetPriorityClass(hProcess: isize, dwPriorityClass: u32) -> i32;
    fn SetProcessInformation(
        hProcess: isize,
        processInformationClass: u32,
        processInformation: *const c_void,
        processInformationSize: u32,
    ) -> i32;
    fn K32EmptyWorkingSet(hProcess: isize) -> i32;
    fn GetProcessTimes(
        hProcess: isize,
        lpCreationTime: *mut FileTime,
        lpExitTime: *mut FileTime,
        lpKernelTime: *mut FileTime,
        lpUserTime: *mut FileTime,
    ) -> i32;
    fn QueryFullProcessImageNameW(
        hProcess: isize,
        dwFlags: u32,
        lpExeName: *mut u16,
        lpdwSize: *mut u32,
    ) -> i32;
}

#[link(name = "gdi32")]
unsafe extern "system" {
    fn D3DKMTGetProcessSchedulingPriorityClass(hProcess: isize, priority: *mut i32) -> i32;
    fn D3DKMTSetProcessSchedulingPriorityClass(hProcess: isize, priority: i32) -> i32;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HandleLedgerBucket {
    Terminate,
    Mutating,
    QueryOnly,
}

fn classify_handle_ledger_bucket(access: u32) -> HandleLedgerBucket {
    if (access & PROCESS_TERMINATE) != 0 {
        HandleLedgerBucket::Terminate
    } else if (access & (PROCESS_SET_INFORMATION | PROCESS_SET_QUOTA | PROCESS_SUSPEND_RESUME)) != 0 {
        HandleLedgerBucket::Mutating
    } else {
        HandleLedgerBucket::QueryOnly
    }
}

/// Single audited `OpenProcess` gateway shared by `rustwind` and `rustwin-vram`.
///
/// Guarantees:
/// 1. Refuses System/Idle PIDs (`<= 4`) and records `blocked_system_pids`.
/// 2. Refuses any mutating handle (`SET_INFORMATION` / `SET_QUOTA` / `TERMINATE`) to known
///    anti-cheat executables BEFORE calling `OpenProcess` (and closes immediately on PID reuse).
/// 3. Records EVERY `OpenProcess` call into the live Handle Ledger (`open_set_info`,
///    `open_query_only`, `open_terminate`, and real `anticheat_handles_opened`).
pub fn audited_open_process(access: u32, pid: u32, known_exe_lower: Option<&str>) -> isize {
    if pid <= 4 {
        BLOCKED_SYSTEM_PIDS.fetch_add(1, Ordering::Relaxed);
        return 0;
    }
    let is_mut = (access
        & (PROCESS_SET_INFORMATION | PROCESS_SET_QUOTA | PROCESS_TERMINATE | PROCESS_SUSPEND_RESUME))
        != 0;
    if let Some(exe) = known_exe_lower
        && is_anticheat_exe_name(exe)
    {
        if is_mut {
            ANTICHEAT_HANDLES_BLOCKED.fetch_add(1, Ordering::Relaxed);
            return 0;
        }
        ANTICHEAT_HANDLES_OPENED.fetch_add(1, Ordering::Relaxed);
    }

    match classify_handle_ledger_bucket(access) {
        HandleLedgerBucket::Terminate => {
            OPEN_TERMINATE_TOTAL.fetch_add(1, Ordering::Relaxed);
        }
        HandleLedgerBucket::Mutating => {
            OPEN_SET_INFO_TOTAL.fetch_add(1, Ordering::Relaxed);
        }
        HandleLedgerBucket::QueryOnly => {
            OPEN_QUERY_ONLY_TOTAL.fetch_add(1, Ordering::Relaxed);
        }
    }

    // Security: for EVERY mutating open (even when the caller supplied `known_exe_lower` as a
    // fast-path pre-filter), ALWAYS OR in `PROCESS_QUERY_LIMITED_INFORMATION` and verify the
    // live image name on the opened handle itself — eliminating PID-reuse TOCTOU against
    // anti-cheat processes — and fail closed if the name query fails!
    let need_runtime_verify = is_mut
        || (known_exe_lower.is_none()
            && (access & (PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_QUERY_INFORMATION)) != 0);
    let open_access = if is_mut {
        access | PROCESS_QUERY_LIMITED_INFORMATION
    } else {
        access
    };

    // SAFETY: Standard Win32 OpenProcess; caller closes handle unconditionally (or via RAII wrapper).
    let h = unsafe { OpenProcess(open_access, 0, pid) };
    if h == 0 || h == INVALID_HANDLE_VALUE {
        return 0;
    }

    if need_runtime_verify {
        let mut buf = [0u16; 260];
        let mut len = buf.len() as u32;
        // SAFETY: `h` is a valid process handle with query access and `buf` is valid stack storage.
        let ok = unsafe { QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len) } != 0 && len > 0;
        if !ok {
            if is_mut {
                // Fail-closed: never return an unverified mutating handle!
                unsafe {
                    let _ = CloseHandle(h);
                }
                return 0;
            }
            return h;
        }
        let full = String::from_utf16_lossy(&buf[..(len as usize).min(buf.len())]);
        let base = full
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        if is_anticheat_exe_name(&base) {
            ANTICHEAT_HANDLES_OPENED.fetch_add(1, Ordering::Relaxed);
            if is_mut {
                ANTICHEAT_HANDLES_BLOCKED.fetch_add(1, Ordering::Relaxed);
                unsafe {
                    let _ = CloseHandle(h);
                }
                return 0;
            }
        }
    }
    h
}

struct ProcessHandle(isize);
impl ProcessHandle {
    fn open(access: u32, pid: u32) -> Option<Self> {
        let h = audited_open_process(access, pid, None);
        if h == 0 { None } else { Some(Self(h)) }
    }
}
impl Drop for ProcessHandle {
    fn drop(&mut self) {
        if self.0 != 0 && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: Valid process handle returned by OpenProcess.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

/// Queries the WDDM GPU scheduling priority class for a PID.
pub fn get_gpu_priority(pid: u32) -> Option<GpuSchedulingPriority> {
    // Empirically verified on Windows 11 24H2: dxgkrnl's D3DKMTGetProcessSchedulingPriorityClass
    // requires BOTH PROCESS_QUERY_INFORMATION | PROCESS_SET_INFORMATION (0x0600); 0x0400 returns 0xC0000022.
    let h = ProcessHandle::open(PROCESS_QUERY_INFORMATION | PROCESS_SET_INFORMATION, pid)?;
    let mut raw = -1i32;
    // SAFETY: `h.0` is a valid process handle and `raw` is a valid stack output pointer.
    let st = unsafe { D3DKMTGetProcessSchedulingPriorityClass(h.0, &mut raw) };
    if st == 0 {
        GpuSchedulingPriority::from_raw(raw)
    } else {
        None
    }
}

/// Sets the WDDM GPU scheduling priority class for a PID (`gdi32.dll`).
pub fn set_gpu_priority(pid: u32, prio: GpuSchedulingPriority) -> bool {
    let Some(h) = ProcessHandle::open(PROCESS_SET_INFORMATION, pid) else {
        return false;
    };
    // SAFETY: `h.0` is a valid process handle opened with PROCESS_SET_INFORMATION.
    let ok = unsafe { D3DKMTSetProcessSchedulingPriorityClass(h.0, prio as i32) == 0 };
    if ok {
        GPU_PRIO_WRITES.fetch_add(1, Ordering::Relaxed);
    }
    ok
}

/// Returns a stable `(pid, creation_time_100ns)` identity key for a **live** process
/// to defeat PID reuse races (returns `None` if the process has already exited even if
/// stale handles remain open).
pub fn process_creation_time(pid: u32) -> Option<u64> {
    let h = ProcessHandle::open(PROCESS_QUERY_LIMITED_INFORMATION, pid)?;
    let mut create = FileTime::default();
    let mut exit = FileTime::default();
    let mut kernel = FileTime::default();
    let mut user = FileTime::default();
    // SAFETY: `h.0` is a valid process handle and all 4 stack output pointers are valid.
    let ok = unsafe { GetProcessTimes(h.0, &mut create, &mut exit, &mut kernel, &mut user) };
    (ok != 0 && exit.low == 0 && exit.high == 0)
        .then_some((u64::from(create.high) << 32) | u64::from(create.low))
}

/// Applies Windows 11 Efficiency Mode (EcoQoS) + below-normal CPU priority (`enable_eco=true`),
/// or clears the power-throttling override back to OS default (`control_mask=0, state_mask=0`) + NORMAL priority.
pub fn set_process_eco_qos(pid: u32, enable_eco: bool) -> bool {
    let Some(h) = ProcessHandle::open(PROCESS_SET_INFORMATION, pid) else {
        return false;
    };
    let prio = if enable_eco {
        BELOW_NORMAL_PRIORITY_CLASS
    } else {
        NORMAL_PRIORITY_CLASS
    };
    let state = ProcessPowerThrottlingState {
        version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
        control_mask: if enable_eco {
            PROCESS_POWER_THROTTLING_EXECUTION_SPEED
        } else {
            0
        },
        state_mask: if enable_eco {
            PROCESS_POWER_THROTTLING_EXECUTION_SPEED
        } else {
            0
        },
    };
    // SAFETY: Valid handle + valid stack struct with matching `size_of`.
    let ok = unsafe {
        let p_ok = SetPriorityClass(h.0, prio) != 0;
        let t_ok = SetProcessInformation(
            h.0,
            PROCESS_POWER_THROTTLING_INFO_CLASS,
            (&raw const state).cast::<c_void>(),
            size_of::<ProcessPowerThrottlingState>() as u32,
        ) != 0;
        p_ok || t_ok
    };
    if ok {
        ECO_QOS_WRITES.fetch_add(1, Ordering::Relaxed);
    }
    ok
}

/// Gently trims idle CPU working set pages of a background process (`K32EmptyWorkingSet`),
/// preserving system RAM headroom for WDDM VidMm VRAM->GTT paging without data loss.
pub fn trim_process_working_set(pid: u32) -> bool {
    let Some(h) = ProcessHandle::open(PROCESS_QUERY_INFORMATION | PROCESS_SET_QUOTA, pid) else {
        return false;
    };
    // SAFETY: Valid process handle with PROCESS_QUERY_INFORMATION | PROCESS_SET_QUOTA.
    let ok = unsafe { K32EmptyWorkingSet(h.0) != 0 };
    if ok {
        WORKING_SET_TRIMS.fetch_add(1, Ordering::Relaxed);
    }
    ok
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn self_gpu_priority_roundtrip_succeeds() {
        let me = std::process::id();
        let orig = get_gpu_priority(me).unwrap_or(GpuSchedulingPriority::Normal);
        assert!(set_gpu_priority(me, GpuSchedulingPriority::BelowNormal));
        assert_eq!(get_gpu_priority(me), Some(GpuSchedulingPriority::BelowNormal));
        assert!(set_gpu_priority(me, orig));
        assert_eq!(get_gpu_priority(me), Some(orig));
    }

    #[test]
    fn refuses_system_pids() {
        let before = handle_ledger_snapshot();
        assert!(!set_gpu_priority(0, GpuSchedulingPriority::Idle));
        assert!(!set_gpu_priority(4, GpuSchedulingPriority::Idle));
        assert!(!set_process_eco_qos(4, true));
        assert!(!trim_process_working_set(4));
        let after = handle_ledger_snapshot();
        assert!(after.blocked_system_pids >= before.blocked_system_pids + 4);
    }

    #[test]
    fn audited_open_refuses_mutating_anticheat_and_counts_handles() {
        assert!(is_anticheat_exe_name("vgc.exe"));
        assert!(is_anticheat_exe_name("beservice_x64.exe"));
        assert!(!is_anticheat_exe_name("bedaisy.exe"));
        let before = handle_ledger_snapshot();
        // Mutating handle to a known anti-cheat process MUST be refused before OpenProcess.
        let h = audited_open_process(PROCESS_SET_INFORMATION, std::process::id(), Some("vgc.exe"));
        assert_eq!(h, 0);
        let after = handle_ledger_snapshot();
        assert_eq!(
            after.anticheat_handles_blocked,
            before.anticheat_handles_blocked + 1
        );
    }

    #[test]
    fn idle_tray_anticheat_helpers_do_not_pause_governor_while_real_games_do() {
        // Idle Vanguard / Riot / FACEIT / Epic helpers sitting in tray all day MUST NOT pause
        // the governor, yet MUST remain strictly untouchable in `is_anticheat_exe_name`.
        let idle_tray = [
            "explorer.exe",
            "vgtray.exe",
            "RiotClientServices.exe",
            "faceitservice.exe",
            "EpicGamesLauncher.exe",
            "vgc.exe",
            "faceitclient.exe",
        ];
        assert_eq!(detect_active_anticheat_session(idle_tray, false), None);
        assert!(is_anticheat_tray_helper("vgtray.exe"));
        assert!(is_anticheat_tray_helper("riotclientservices.exe"));
        assert!(is_anticheat_tray_helper("faceitservice.exe"));
        assert!(is_anticheat_tray_helper("epicgameslauncher.exe"));
        assert!(is_anticheat_exe_name("vgtray.exe"));
        assert!(is_anticheat_exe_name("riotclientservices.exe"));
        assert!(is_anticheat_exe_name("faceitservice.exe"));
        assert!(is_anticheat_exe_name("faceitclient.exe"));

        // Mutating OpenProcess to idle vgtray.exe is STILL blocked!
        let h = audited_open_process(PROCESS_SET_INFORMATION, std::process::id(), Some("vgtray.exe"));
        assert_eq!(h, 0);

        // Launching a real protected game pauses the governor and reports the game executable
        let valorant_session = [
            "explorer.exe",
            "vgtray.exe",
            "vgc.exe",
            "VALORANT-Win64-Shipping.exe",
        ];
        assert_eq!(
            detect_active_anticheat_session(valorant_session, true).as_deref(),
            Some("valorant-win64-shipping.exe")
        );

        let eac_session = ["explorer.exe", "EasyAntiCheat_EOS.exe"];
        assert_eq!(
            detect_active_anticheat_session(eac_session, false).as_deref(),
            Some("easyanticheat_eos.exe")
        );

        let be_session = ["explorer.exe", "BEService.exe"];
        assert_eq!(
            detect_active_anticheat_session(be_session, false).as_deref(),
            Some("beservice.exe")
        );

        // faceitclient.exe pauses only when an active game is running
        assert_eq!(
            detect_active_anticheat_session(["explorer.exe", "faceitclient.exe"], false),
            None
        );
        assert_eq!(
            detect_active_anticheat_session(["explorer.exe", "faceitclient.exe"], true).as_deref(),
            Some("faceitclient.exe")
        );

        // Non-kernel-AC game (Dota 2) does not falsely trigger anti-cheat pause
        assert_eq!(
            detect_active_anticheat_session(["explorer.exe", "vgtray.exe", "dota2.exe"], true),
            None
        );
    }

    #[test]
    fn suspend_resume_counts_as_mutating_ledger_and_blocks_anticheat() {
        assert_eq!(
            classify_handle_ledger_bucket(PROCESS_SUSPEND_RESUME),
            HandleLedgerBucket::Mutating
        );
        assert_eq!(
            classify_handle_ledger_bucket(PROCESS_SUSPEND_RESUME | PROCESS_QUERY_LIMITED_INFORMATION),
            HandleLedgerBucket::Mutating
        );
        assert_eq!(
            classify_handle_ledger_bucket(PROCESS_QUERY_LIMITED_INFORMATION),
            HandleLedgerBucket::QueryOnly
        );
        assert_eq!(
            classify_handle_ledger_bucket(PROCESS_TERMINATE),
            HandleLedgerBucket::Terminate
        );

        let self_pid = std::process::id();
        assert_eq!(
            audited_open_process(PROCESS_SUSPEND_RESUME, self_pid, Some("vgc.exe")),
            0,
            "PROCESS_SUSPEND_RESUME on anti-cheat exe must be blocked"
        );
        let before_mut = OPEN_SET_INFO_TOTAL.load(Ordering::Relaxed);
        let h = audited_open_process(PROCESS_SUSPEND_RESUME, self_pid, Some("self_test.exe"));
        if h != 0 {
            unsafe {
                let _ = CloseHandle(h);
            }
        }
        assert!(
            OPEN_SET_INFO_TOTAL.load(Ordering::Relaxed) > before_mut,
            "PROCESS_SUSPEND_RESUME must increment mutating Handle Ledger counter"
        );
    }
}
