// SPDX-License-Identifier: Apache-2.0
//! Native zero-dependency Windows Network Diagnostics (`net_diag.rs`).
//!
//! Apache-2.0, zero external crates (`std`-only), zero subprocesses (`ping.exe`, `nslookup.exe`,
//! `ipconfig.exe` are never invoked), Windows-only native implementation:
//! 1. **Native ICMP Ping (`ping_host`, `quick_network_pulse`):**
//!    Dynamically loads `iphlpapi.dll` strictly via
//!    `LoadLibraryExW(..., 0, LOAD_LIBRARY_SEARCH_SYSTEM32)` and invokes `IcmpCreateFile`,
//!    `IcmpSendEcho`, and `IcmpCloseHandle` with 8-byte aligned `Vec<u64>` reply buffers and
//!    RAII `Drop` cleanup guards.
//! 2. **Native DNS Lookup & Cache Flush (`dns_lookup`, `flush_dns_cache`):**
//!    Dynamically loads `dnsapi.dll` strictly via `LOAD_LIBRARY_SEARCH_SYSTEM32`, queries
//!    `DnsQuery_W` (`DNS_QUERY_BYPASS_CACHE`) for `A`, `AAAA`, `CNAME`, `TXT`, and `MX` records,
//!    walks `DNS_RECORDW` linked lists with RAII `DnsFree` cleanup, and flushes the OS resolver
//!    cache via `DnsFlushResolverCache`.
//! 3. **Safe `hosts` Reader & Journaled Editor (`hosts_file_path`, `read_hosts_file`,
//!    `set_hosts_entry_enabled`, `add_hosts_entry`):**
//!    Resolves `%SystemRoot%\System32\drivers\etc\hosts` via `GetSystemWindowsDirectoryW`
//!    (zero hardcoded drive or Windows path), enforces NTFS reparse-point checks via
//!    `crate::paths::has_no_reparse_in_chain`, requires Administrator elevation for writes,
//!    records mutations fail-closed in `crate::journal::record_before_mutation`, saves a
//!    timestamped backup under `crate::data_dir().join("backups")`, and writes safely with
//!    atomic temp+rename plus in-place overwrite fallback when the DNS Client service locks
//!    rename on `etc\hosts`.

#![cfg(windows)]

use std::ffi::{OsStr, c_void};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::mem::{offset_of, size_of};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::json_escape;

// ============================================================================
// Win32 constants, ABI structs & FFI declarations
// ============================================================================

const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;
const INVALID_HANDLE_VALUE: isize = -1;

// IP_STATUS codes from Windows SDK <IPExport.h>
const IP_SUCCESS: u32 = 0;
const IP_BUF_TOO_SMALL: u32 = 11_001;
const IP_DEST_NET_UNREACHABLE: u32 = 11_002;
const IP_DEST_HOST_UNREACHABLE: u32 = 11_003;
const IP_DEST_PROT_UNREACHABLE: u32 = 11_004;
const IP_DEST_PORT_UNREACHABLE: u32 = 11_005;
const IP_NO_RESOURCES: u32 = 11_006;
const IP_BAD_OPTION: u32 = 11_007;
const IP_HW_ERROR: u32 = 11_008;
const IP_PACKET_TOO_BIG: u32 = 11_009;
const IP_REQ_TIMED_OUT: u32 = 11_010;
const IP_BAD_REQ: u32 = 11_011;
const IP_BAD_ROUTE: u32 = 11_012;
const IP_TTL_EXPIRED_TRANSIT: u32 = 11_013;
const IP_TTL_EXPIRED_REASSEM: u32 = 11_014;
const IP_PARAM_PROBLEM: u32 = 11_015;
const IP_SOURCE_QUENCH: u32 = 11_016;
const IP_OPTION_TOO_BIG: u32 = 11_017;
const IP_BAD_DESTINATION: u32 = 11_018;
const IP_GENERAL_FAILURE: u32 = 11_050;

// DNS constants from Windows SDK <WinDNS.h> / <windnsdef.h>
const DNS_TYPE_A: u16 = 1;
const DNS_TYPE_CNAME: u16 = 5;
const DNS_TYPE_MX: u16 = 15;
const DNS_TYPE_TXT: u16 = 16;
const DNS_TYPE_AAAA: u16 = 28;

const DNS_QUERY_BYPASS_CACHE: u32 = 0x0000_0008;
const DNS_FREE_RECORD_LIST: u32 = 1;

const DNSREC_SECTION_MASK: u32 = 0x0000_0003;
const DNSREC_AUTHORITY: u32 = 0x0000_0002;
const DNSREC_ADDITIONAL: u32 = 0x0000_0003;

const DNS_INFO_NO_RECORDS: i32 = 9501;
const DNS_ERROR_RCODE_NAME_ERROR: i32 = 9003;
const DNS_ERROR_RCODE_SERVER_FAILURE: i32 = 9002;
const DNS_ERROR_RCODE_REFUSED: i32 = 9005;
const DNS_ERROR_NO_DNS_SERVERS: i32 = 9852;
const ERROR_TIMEOUT_WIN32: i32 = 1460;

const MAX_TARGET_LEN: usize = 253;
const MAX_DNS_RECORDS: usize = 512;
const MAX_WIDE_CSTR_UNITS: usize = 4096;
const MAX_TXT_STRINGS: usize = 256;

const PING_PAYLOAD: [u8; 32] = *b"rustwin-vram-icmp-echo-payload!!";

static FILE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Exact Win32 `IP_OPTION_INFORMATION` ABI (16 bytes on x64, 8 bytes on x86).
#[repr(C)]
#[derive(Clone, Copy)]
struct IpOptionInformation {
    ttl: u8,
    tos: u8,
    flags: u8,
    options_size: u8,
    options_data: *mut u8,
}

/// Exact Win32 `ICMP_ECHO_REPLY` ABI (40 bytes on x64, 28 bytes on x86).
#[repr(C)]
#[derive(Clone, Copy)]
struct IcmpEchoReply {
    address: u32,
    status: u32,
    round_trip_time: u32,
    data_size: u16,
    reserved: u16,
    data: *mut c_void,
    options: IpOptionInformation,
}

/// Exact Win32 `DNS_RECORDW` header ABI (`offset_of!(DnsRecordW, data) == 32` on x64).
///
/// Uses a zero-sized `[u64; 0]` anchor for `data` so reading the header never creates a reference
/// extending past short variable-length records allocated by `dnsapi.dll` (e.g., 36-byte `A` RRs).
#[repr(C)]
struct DnsRecordW {
    p_next: *const DnsRecordW,
    p_name: *const u16,
    w_type: u16,
    w_data_length: u16,
    flags: u32,
    dw_ttl: u32,
    dw_reserved: u32,
    data: [u64; 0],
}

/// Exact Win32 `DNS_MX_DATAW` ABI (`p_name_exchange` @ 0, `w_preference` @ 8 on x64).
#[repr(C)]
struct DnsMxDataW {
    p_name_exchange: *const u16,
    w_preference: u16,
    pad: u16,
}

/// Exact Win32 `DNS_TXT_DATAW` ABI (`dw_string_count` @ 0, `p_string_array` @ 8 on x64).
#[repr(C)]
struct DnsTxtDataW {
    dw_string_count: u32,
    p_string_array: [*const u16; 1],
}

type FnIcmpCreateFile = unsafe extern "system" fn() -> isize;
type FnIcmpCloseHandle = unsafe extern "system" fn(icmp_handle: isize) -> i32;
type FnIcmpSendEcho = unsafe extern "system" fn(
    icmp_handle: isize,
    destination_address: u32,
    request_data: *const c_void,
    request_size: u16,
    request_options: *const IpOptionInformation,
    reply_buffer: *mut c_void,
    reply_size: u32,
    timeout: u32,
) -> u32;

type FnDnsQueryW = unsafe extern "system" fn(
    psz_name: *const u16,
    w_type: u16,
    options: u32,
    p_extra: *mut c_void,
    pp_query_results: *mut *const DnsRecordW,
    p_reserved: *mut *mut c_void,
) -> i32;
type FnDnsFree = unsafe extern "system" fn(p_data: *mut c_void, free_type: u32);
type FnDnsFlushResolverCache = unsafe extern "system" fn() -> i32;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LoadLibraryExW(lp_lib_file_name: *const u16, h_file: isize, dw_flags: u32) -> isize;
    fn FreeLibrary(h_lib_module: isize) -> i32;
    fn GetProcAddress(h_module: isize, lp_proc_name: *const u8) -> *const c_void;
    fn GetSystemWindowsDirectoryW(lp_buffer: *mut u16, u_size: u32) -> u32;
    fn GetLastError() -> u32;
}

// ============================================================================
// RAII Win32 Resource Guards
// ============================================================================

/// RAII guard for a System32 DLL loaded strictly with `LOAD_LIBRARY_SEARCH_SYSTEM32`.
struct DllGuard(isize);

impl DllGuard {
    fn load_system32(dll_name: &str) -> Result<Self, String> {
        let wide = to_wide_nul(dll_name);
        // SAFETY: `wide` is NUL-terminated UTF-16; `LOAD_LIBRARY_SEARCH_SYSTEM32` restricts lookup
        // exclusively to `%SystemRoot%\System32`, preventing CWD/PATH DLL search-order hijacking.
        let module = unsafe { LoadLibraryExW(wide.as_ptr(), 0, LOAD_LIBRARY_SEARCH_SYSTEM32) };
        if module == 0 {
            let err = unsafe { GetLastError() };
            return Err(format!(
                "LoadLibraryExW({dll_name}, LOAD_LIBRARY_SEARCH_SYSTEM32) failed: Win32 error {err}"
            ));
        }
        Ok(Self(module))
    }

    fn proc_addr(&self, symbol_nul: &[u8]) -> Result<*const c_void, String> {
        debug_assert!(symbol_nul.ends_with(&[0]));
        // SAFETY: `self.0` is a valid loaded HMODULE and `symbol_nul` is NUL-terminated ASCII.
        let ptr = unsafe { GetProcAddress(self.0, symbol_nul.as_ptr()) };
        if ptr.is_null() {
            let err = unsafe { GetLastError() };
            let name = String::from_utf8_lossy(&symbol_nul[..symbol_nul.len().saturating_sub(1)]);
            return Err(format!("GetProcAddress({name}) failed: Win32 error {err}"));
        }
        Ok(ptr)
    }
}

impl Drop for DllGuard {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: `self.0` was returned by `LoadLibraryExW` and is owned exclusively by this guard.
            unsafe {
                let _ = FreeLibrary(self.0);
            }
        }
    }
}

/// RAII guard calling `IcmpCloseHandle` before `iphlpapi.dll` is unloaded.
struct IcmpHandleGuard<'a> {
    handle: isize,
    close_fn: FnIcmpCloseHandle,
    _dll: &'a DllGuard,
}

impl Drop for IcmpHandleGuard<'_> {
    fn drop(&mut self) {
        if self.handle != 0 && self.handle != INVALID_HANDLE_VALUE {
            // SAFETY: `self.handle` was returned by `IcmpCreateFile` and `_dll` keeps `iphlpapi.dll` loaded.
            unsafe {
                let _ = (self.close_fn)(self.handle);
            }
        }
    }
}

/// RAII guard calling `DnsFree(ptr, DnsFreeRecordList)` before `dnsapi.dll` is unloaded.
struct DnsRecordListGuard<'a> {
    ptr: *const DnsRecordW,
    free_fn: FnDnsFree,
    _dll: &'a DllGuard,
}

impl Drop for DnsRecordListGuard<'_> {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            // SAFETY: `self.ptr` was allocated by `DnsQuery_W` and `_dll` keeps `dnsapi.dll` loaded.
            unsafe {
                (self.free_fn)(self.ptr.cast_mut().cast::<c_void>(), DNS_FREE_RECORD_LIST);
            }
        }
    }
}

// ============================================================================
// Internal string / time / formatting helpers
// ============================================================================

fn to_wide_nul(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

/// Safely reads a NUL-terminated UTF-16 C string up to `max_units` code units.
unsafe fn read_wide_cstr(ptr: *const u16, max_units: usize) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while len < max_units {
        // SAFETY: Caller guarantees `ptr` points to a valid NUL-terminated UTF-16 string.
        let unit = unsafe { ptr.add(len).read() };
        if unit == 0 {
            break;
        }
        len += 1;
    }
    // SAFETY: `len` code units starting at `ptr` were just verified readable.
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    String::from_utf16_lossy(slice)
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn format_opt_u32_json(v: Option<u32>) -> String {
    v.map_or_else(|| "null".to_string(), |n| n.to_string())
}

fn format_opt_u8_json(v: Option<u8>) -> String {
    v.map_or_else(|| "null".to_string(), |n| n.to_string())
}

fn format_opt_f64_json(v: Option<f64>) -> String {
    match v {
        Some(n) if n.is_finite() => format!("{n:.2}"),
        _ => "null".to_string(),
    }
}

fn sanitize_f64(v: f64) -> f64 {
    if v.is_finite() { v } else { 0.0 }
}

fn validate_network_target(raw: &str, label: &str) -> Result<String, String> {
    if raw.chars().any(char::is_control) {
        return Err(format!("{label} contains forbidden control characters"));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("{label} must not be empty"));
    }
    if trimmed.len() > MAX_TARGET_LEN {
        return Err(format!("{label} exceeds maximum length of {MAX_TARGET_LEN} characters"));
    }
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!("{label} must not contain whitespace or control characters"));
    }
    Ok(trimmed.to_string())
}

// ============================================================================
// Part 1: Native ICMP Ping (`iphlpapi.dll`)
// ============================================================================

/// Result of a single ICMP echo probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PingProbe {
    pub seq: u32,
    pub rtt_ms: Option<u32>,
    pub ttl: Option<u8>,
    pub status: u32,
    pub status_label: &'static str,
}

impl PingProbe {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"seq\":{},\"rtt_ms\":{},\"ttl\":{},\"status\":{},\"status_label\":\"{}\"}}",
            self.seq,
            format_opt_u32_json(self.rtt_ms),
            format_opt_u8_json(self.ttl),
            self.status,
            json_escape(self.status_label),
        )
    }
}

/// Aggregated statistics and per-probe breakdown for an ICMP ping run.
#[derive(Debug, Clone, PartialEq)]
pub struct PingSummary {
    pub target: String,
    pub resolved_ip: String,
    pub sent: u32,
    pub received: u32,
    pub loss_pct: f64,
    pub min_ms: Option<u32>,
    pub avg_ms: Option<f64>,
    pub max_ms: Option<u32>,
    pub probes: Vec<PingProbe>,
}

impl PingSummary {
    pub fn to_json(&self) -> String {
        let probes_json: Vec<String> = self.probes.iter().map(PingProbe::to_json).collect();
        format!(
            "{{\"target\":\"{}\",\"resolved_ip\":\"{}\",\"sent\":{},\"received\":{},\"loss_pct\":{:.1},\"min_ms\":{},\"avg_ms\":{},\"max_ms\":{},\"probes\":[{}]}}",
            json_escape(&self.target),
            json_escape(&self.resolved_ip),
            self.sent,
            self.received,
            sanitize_f64(self.loss_pct),
            format_opt_u32_json(self.min_ms),
            format_opt_f64_json(self.avg_ms),
            format_opt_u32_json(self.max_ms),
            probes_json.join(","),
        )
    }
}

/// Dual-endpoint connectivity pulse against Cloudflare (`1.1.1.1`) and Google (`8.8.8.8`).
#[derive(Debug, Clone)]
pub struct NetworkPulse {
    pub cloudflare: Result<PingSummary, String>,
    pub google: Result<PingSummary, String>,
}

impl NetworkPulse {
    pub fn to_json(&self) -> String {
        let fmt_arm = |arm: &Result<PingSummary, String>| match arm {
            Ok(summary) => format!("{{\"ok\":true,\"summary\":{}}}", summary.to_json()),
            Err(err) => format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(err)),
        };
        format!(
            "{{\"cloudflare\":{},\"google\":{}}}",
            fmt_arm(&self.cloudflare),
            fmt_arm(&self.google),
        )
    }
}

fn ip_status_label(status: u32) -> &'static str {
    match status {
        IP_SUCCESS => "OK",
        IP_BUF_TOO_SMALL => "BUF_TOO_SMALL",
        IP_DEST_NET_UNREACHABLE => "DEST_NET_UNREACHABLE",
        IP_DEST_HOST_UNREACHABLE => "DEST_HOST_UNREACHABLE",
        IP_DEST_PROT_UNREACHABLE => "DEST_PROT_UNREACHABLE",
        IP_DEST_PORT_UNREACHABLE => "DEST_PORT_UNREACHABLE",
        IP_NO_RESOURCES => "NO_RESOURCES",
        IP_BAD_OPTION => "BAD_OPTION",
        IP_HW_ERROR => "HW_ERROR",
        IP_PACKET_TOO_BIG => "PACKET_TOO_BIG",
        IP_REQ_TIMED_OUT => "TIMED_OUT",
        IP_BAD_REQ => "BAD_REQ",
        IP_BAD_ROUTE => "BAD_ROUTE",
        IP_TTL_EXPIRED_TRANSIT => "TTL_EXPIRED",
        IP_TTL_EXPIRED_REASSEM => "TTL_EXPIRED_REASSEM",
        IP_PARAM_PROBLEM => "PARAM_PROBLEM",
        IP_SOURCE_QUENCH => "SOURCE_QUENCH",
        IP_OPTION_TOO_BIG => "OPTION_TOO_BIG",
        IP_BAD_DESTINATION => "BAD_DESTINATION",
        IP_GENERAL_FAILURE => "GENERAL_FAILURE",
        _ => "UNKNOWN",
    }
}

fn resolve_target_ipv4(target: &str) -> Result<Ipv4Addr, String> {
    if let Ok(ip) = Ipv4Addr::from_str(target) {
        return Ok(ip);
    }
    if Ipv6Addr::from_str(target).is_ok() {
        return Err(format!(
            "IPv6 literal '{target}' is not supported by IPv4 IcmpSendEcho"
        ));
    }

    // Prefer native dnsapi.dll A-record lookup first.
    if let Ok(records) = dns_lookup(target, DnsRecordKind::A) {
        for rec in records {
            if rec.kind == "A"
                && let Ok(ip) = Ipv4Addr::from_str(&rec.value)
            {
                return Ok(ip);
            }
        }
    }

    // Fallback to OS resolver via `std::net::ToSocketAddrs` (handles hosts file, NetBIOS, cached names).
    if let Ok(addrs) = (target, 0u16).to_socket_addrs() {
        for addr in addrs {
            if let SocketAddr::V4(v4) = addr {
                return Ok(*v4.ip());
            }
        }
    }

    Err(format!("could not resolve IPv4 address for '{target}'"))
}

/// Sends `count` (clamped `1..=8`) native ICMPv4 echo requests to `target` with per-probe timeout
/// `timeout_ms` (clamped `200..=5000`) using `iphlpapi.dll!IcmpSendEcho` (zero subprocesses).
pub fn ping_host(target: &str, count: u32, timeout_ms: u32) -> Result<PingSummary, String> {
    let clean_target = validate_network_target(target, "ping target")?;
    let resolved_v4 = resolve_target_ipv4(&clean_target)?;
    let dest_addr = u32::from_ne_bytes(resolved_v4.octets());

    let probe_count = count.clamp(1, 8);
    let timeout = timeout_ms.clamp(200, 5000);

    let dll = DllGuard::load_system32("iphlpapi.dll")?;
    let create_ptr = dll.proc_addr(b"IcmpCreateFile\0")?;
    let send_ptr = dll.proc_addr(b"IcmpSendEcho\0")?;
    let close_ptr = dll.proc_addr(b"IcmpCloseHandle\0")?;

    // SAFETY: Export signatures match documented Win32 `iphlpapi.dll` `WINAPI` (`system`) ABI.
    let (icmp_create_file, icmp_send_echo, icmp_close_handle) = unsafe {
        (
            std::mem::transmute::<*const c_void, FnIcmpCreateFile>(create_ptr),
            std::mem::transmute::<*const c_void, FnIcmpSendEcho>(send_ptr),
            std::mem::transmute::<*const c_void, FnIcmpCloseHandle>(close_ptr),
        )
    };

    // SAFETY: `IcmpCreateFile` takes no parameters and returns a handle or `INVALID_HANDLE_VALUE`.
    let handle = unsafe { icmp_create_file() };
    if handle == 0 || handle == INVALID_HANDLE_VALUE {
        let err = unsafe { GetLastError() };
        return Err(format!("IcmpCreateFile failed: Win32 error {err}"));
    }
    let icmp_guard = IcmpHandleGuard {
        handle,
        close_fn: icmp_close_handle,
        _dll: &dll,
    };

    // 8-byte aligned reply buffer sized for `ICMP_ECHO_REPLY` + 32-byte payload + 16-byte margin.
    let reply_min_bytes = size_of::<IcmpEchoReply>() + PING_PAYLOAD.len() + 16;
    let reply_u64_len = reply_min_bytes.div_ceil(size_of::<u64>());
    let mut reply_buf = vec![0u64; reply_u64_len];
    let reply_buf_bytes = u32::try_from(reply_buf.len() * size_of::<u64>())
        .map_err(|_| "ICMP reply buffer size overflow".to_string())?;
    let request_size = u16::try_from(PING_PAYLOAD.len())
        .map_err(|_| "ICMP payload size overflow".to_string())?;

    let mut probes = Vec::with_capacity(probe_count as usize);
    let mut received: u32 = 0;
    let mut min_ms: Option<u32> = None;
    let mut max_ms: Option<u32> = None;
    let mut sum_ms: u64 = 0;

    for seq in 1..=probe_count {
        reply_buf.fill(0);
        // SAFETY: `icmp_guard.handle` is valid; `PING_PAYLOAD` is readable for `request_size` bytes;
        // `reply_buf` is 8-byte aligned and writable for `reply_buf_bytes` bytes (>= sizeof(ICMP_ECHO_REPLY) + 32 + 16).
        let reply_count = unsafe {
            icmp_send_echo(
                icmp_guard.handle,
                dest_addr,
                PING_PAYLOAD.as_ptr().cast::<c_void>(),
                request_size,
                null(),
                reply_buf.as_mut_ptr().cast::<c_void>(),
                reply_buf_bytes,
                timeout,
            )
        };

        if reply_count > 0 {
            // SAFETY: `reply_buf` is 8-byte aligned (`Vec<u64>`) and sized >= `size_of::<IcmpEchoReply>()`.
            let reply = unsafe { reply_buf.as_ptr().cast::<IcmpEchoReply>().read() };
            let label = ip_status_label(reply.status);
            if reply.status == IP_SUCCESS {
                let rtt = reply.round_trip_time;
                received += 1;
                sum_ms += u64::from(rtt);
                min_ms = Some(min_ms.map_or(rtt, |m| m.min(rtt)));
                max_ms = Some(max_ms.map_or(rtt, |m| m.max(rtt)));
                probes.push(PingProbe {
                    seq,
                    rtt_ms: Some(rtt),
                    ttl: Some(reply.options.ttl),
                    status: reply.status,
                    status_label: label,
                });
            } else {
                probes.push(PingProbe {
                    seq,
                    rtt_ms: None,
                    ttl: None,
                    status: reply.status,
                    status_label: label,
                });
            }
        } else {
            let err = unsafe { GetLastError() };
            let status = if err != 0 { err } else { IP_GENERAL_FAILURE };
            probes.push(PingProbe {
                seq,
                rtt_ms: None,
                ttl: None,
                status,
                status_label: ip_status_label(status),
            });
        }
    }

    let loss_pct = (f64::from(probe_count.saturating_sub(received)) / f64::from(probe_count)) * 100.0;
    let avg_ms = if received > 0 {
        Some(sum_ms as f64 / f64::from(received))
    } else {
        None
    };

    Ok(PingSummary {
        target: clean_target,
        resolved_ip: resolved_v4.to_string(),
        sent: probe_count,
        received,
        loss_pct,
        min_ms,
        avg_ms,
        max_ms,
        probes,
    })
}

/// Runs parallel 2-probe ICMP checks (1000 ms timeout) against `1.1.1.1` (Cloudflare) and
/// `8.8.8.8` (Google) using `std::thread::scope`.
pub fn quick_network_pulse() -> NetworkPulse {
    std::thread::scope(|s| {
        let cf = s.spawn(|| ping_host("1.1.1.1", 2, 1000));
        let gg = s.spawn(|| ping_host("8.8.8.8", 2, 1000));
        NetworkPulse {
            cloudflare: cf
                .join()
                .unwrap_or_else(|_| Err("Cloudflare ping worker panicked".to_string())),
            google: gg
                .join()
                .unwrap_or_else(|_| Err("Google ping worker panicked".to_string())),
        }
    })
}

// ============================================================================
// Part 2: Native DNS Lookup & Cache Flush (`dnsapi.dll`)
// ============================================================================

/// Supported DNS resource record types for native `DnsQuery_W` queries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsRecordKind {
    A,
    Aaaa,
    Cname,
    Txt,
    Mx,
}

impl DnsRecordKind {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_uppercase().as_str() {
            "A" => Some(Self::A),
            "AAAA" => Some(Self::Aaaa),
            "CNAME" => Some(Self::Cname),
            "TXT" => Some(Self::Txt),
            "MX" => Some(Self::Mx),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::A => "A",
            Self::Aaaa => "AAAA",
            Self::Cname => "CNAME",
            Self::Txt => "TXT",
            Self::Mx => "MX",
        }
    }

    pub fn dns_type_code(&self) -> u16 {
        match self {
            Self::A => DNS_TYPE_A,
            Self::Aaaa => DNS_TYPE_AAAA,
            Self::Cname => DNS_TYPE_CNAME,
            Self::Txt => DNS_TYPE_TXT,
            Self::Mx => DNS_TYPE_MX,
        }
    }
}

/// Decoded DNS resource record returned by [`dns_lookup`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsRecordResult {
    pub name: String,
    pub kind: &'static str,
    pub ttl_secs: u32,
    pub value: String,
}

impl DnsRecordResult {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"name\":\"{}\",\"kind\":\"{}\",\"ttl_secs\":{},\"value\":\"{}\"}}",
            json_escape(&self.name),
            json_escape(self.kind),
            self.ttl_secs,
            json_escape(&self.value),
        )
    }
}

fn dns_status_message(code: i32) -> String {
    match code {
        DNS_ERROR_RCODE_NAME_ERROR => format!("NXDOMAIN (DNS status {code})"),
        DNS_ERROR_RCODE_SERVER_FAILURE => format!("SERVFAIL (DNS status {code})"),
        DNS_ERROR_RCODE_REFUSED => format!("REFUSED (DNS status {code})"),
        DNS_ERROR_NO_DNS_SERVERS => format!("NO_DNS_SERVERS (DNS status {code})"),
        ERROR_TIMEOUT_WIN32 => format!("TIMEOUT (Win32 error {code})"),
        other => format!("DNS/Win32 status {other}"),
    }
}

/// Decodes a single `DNS_RECORDW` node's data payload for supported record types.
///
/// # Safety
/// `rec` must point to a valid `DNS_RECORDW` allocated by `dnsapi.dll!DnsQuery_W`.
unsafe fn decode_dns_record(
    rec: *const DnsRecordW,
    fallback_name: &str,
) -> Option<DnsRecordResult> {
    // SAFETY: Caller guarantees `rec` is valid and non-null for the 32-byte `DNS_RECORDW` header.
    let hdr = unsafe { &*rec };
    let data_ptr = unsafe { rec.cast::<u8>().add(offset_of!(DnsRecordW, data)) };

    let (kind_str, value) = match hdr.w_type {
        DNS_TYPE_A => {
            // SAFETY: `DNS_TYPE_A` payload starts with 4-byte `IP4_ADDRESS` in network byte order.
            let octets = unsafe { data_ptr.cast::<[u8; 4]>().read_unaligned() };
            ("A", Ipv4Addr::from(octets).to_string())
        }
        DNS_TYPE_AAAA => {
            // SAFETY: `DNS_TYPE_AAAA` payload starts with 16-byte `IP6_ADDRESS` in network byte order.
            let octets = unsafe { data_ptr.cast::<[u8; 16]>().read_unaligned() };
            ("AAAA", Ipv6Addr::from(octets).to_string())
        }
        DNS_TYPE_CNAME => {
            // SAFETY: `DNS_TYPE_CNAME` (`DNS_PTR_DATAW`) stores `PWSTR pNameHost` at `Data + 0`.
            let host_ptr = unsafe { data_ptr.cast::<*const u16>().read() };
            let target = unsafe { read_wide_cstr(host_ptr, MAX_WIDE_CSTR_UNITS) };
            ("CNAME", target)
        }
        DNS_TYPE_MX => {
            // SAFETY: `DNS_MX_DATAW` stores `PWSTR pNameExchange` at +0 and `WORD wPreference` at +8 (x64).
            let exchange_ptr = unsafe { data_ptr.cast::<*const u16>().read() };
            let preference = unsafe {
                data_ptr
                    .add(offset_of!(DnsMxDataW, w_preference))
                    .cast::<u16>()
                    .read()
            };
            let exchange = unsafe { read_wide_cstr(exchange_ptr, MAX_WIDE_CSTR_UNITS) };
            ("MX", format!("{preference} {exchange}"))
        }
        DNS_TYPE_TXT => {
            // SAFETY: `DNS_TXT_DATAW` stores `DWORD dwStringCount` at +0 and `PWSTR pStringArray[]`
            // at `offset_of!(DnsTxtDataW, p_string_array)` (+8 on x64 due to 8-byte pointer alignment).
            let str_count = unsafe { data_ptr.cast::<u32>().read() } as usize;
            let capped = str_count.min(MAX_TXT_STRINGS);
            let arr_ptr = unsafe {
                data_ptr
                    .add(offset_of!(DnsTxtDataW, p_string_array))
                    .cast::<*const u16>()
            };
            let mut joined = String::new();
            for i in 0..capped {
                let s_ptr = unsafe { arr_ptr.add(i).read() };
                if !s_ptr.is_null() {
                    joined.push_str(&unsafe { read_wide_cstr(s_ptr, MAX_WIDE_CSTR_UNITS) });
                }
            }
            ("TXT", joined)
        }
        _ => return None,
    };

    let name = if hdr.p_name.is_null() {
        fallback_name.to_string()
    } else {
        unsafe { read_wide_cstr(hdr.p_name, MAX_WIDE_CSTR_UNITS) }
    };

    Some(DnsRecordResult {
        name,
        kind: kind_str,
        ttl_secs: hdr.dw_ttl,
        value,
    })
}

/// Queries live DNS records for `domain` via `dnsapi.dll!DnsQuery_W` (`DNS_QUERY_BYPASS_CACHE`),
/// freeing the returned record list unconditionally via RAII `DnsFree`.
pub fn dns_lookup(domain: &str, kind: DnsRecordKind) -> Result<Vec<DnsRecordResult>, String> {
    let clean_domain = validate_network_target(domain, "DNS domain")?;
    let wide_domain = to_wide_nul(&clean_domain);

    let dll = DllGuard::load_system32("dnsapi.dll")?;
    let query_ptr = dll.proc_addr(b"DnsQuery_W\0")?;
    let free_ptr = dll.proc_addr(b"DnsFree\0")?;

    // SAFETY: Export signatures match documented Win32 `dnsapi.dll` `WINAPI` (`system`) ABI.
    let (dns_query_w, dns_free) = unsafe {
        (
            std::mem::transmute::<*const c_void, FnDnsQueryW>(query_ptr),
            std::mem::transmute::<*const c_void, FnDnsFree>(free_ptr),
        )
    };

    let mut results_ptr: *const DnsRecordW = null();
    // SAFETY: `wide_domain` is NUL-terminated UTF-16; `results_ptr` receives the allocated list head.
    let status = unsafe {
        dns_query_w(
            wide_domain.as_ptr(),
            kind.dns_type_code(),
            DNS_QUERY_BYPASS_CACHE,
            null_mut(),
            &mut results_ptr,
            null_mut(),
        )
    };

    // Always bind `results_ptr` to RAII `DnsFree` immediately regardless of status code.
    let guard = DnsRecordListGuard {
        ptr: results_ptr,
        free_fn: dns_free,
        _dll: &dll,
    };

    if status == DNS_INFO_NO_RECORDS {
        return Ok(Vec::new());
    }
    if status != 0 {
        return Err(format!(
            "DnsQuery_W({clean_domain}, {}) failed: {}",
            kind.as_str(),
            dns_status_message(status)
        ));
    }

    let target_code = kind.dns_type_code();
    let mut out = Vec::new();
    let mut cur = guard.ptr;
    let mut steps = 0usize;

    while !cur.is_null() && steps < MAX_DNS_RECORDS {
        steps += 1;
        // SAFETY: `cur` is a node in the valid list returned by `DnsQuery_W` and owned by `guard`.
        let hdr = unsafe { &*cur };
        let section = hdr.flags & DNSREC_SECTION_MASK;
        let is_answer_or_local = section != DNSREC_AUTHORITY && section != DNSREC_ADDITIONAL;

        if is_answer_or_local
            && (hdr.w_type == target_code || hdr.w_type == DNS_TYPE_CNAME)
            && let Some(decoded) = unsafe { decode_dns_record(cur, &clean_domain) }
        {
            out.push(decoded);
        }
        cur = hdr.p_next;
    }

    Ok(out)
}

/// Flushes the Windows DNS client resolver cache via `dnsapi.dll!DnsFlushResolverCache`
/// (zero `ipconfig.exe` subprocesses), recording a best-effort journal entry beforehand.
pub fn flush_dns_cache() -> Result<String, String> {
    let _ = crate::journal::record_before_mutation(
        "network",
        "flush_dns_cache",
        "dnsapi",
        "DNS_FLUSH_RESOLVER_CACHE",
        "CACHED",
        "FLUSHED",
    );

    let dll = DllGuard::load_system32("dnsapi.dll")?;
    let flush_ptr = dll.proc_addr(b"DnsFlushResolverCache\0")?;
    // SAFETY: `DnsFlushResolverCache` takes no parameters and returns Win32 `BOOL` (`i32`).
    let dns_flush = unsafe { std::mem::transmute::<*const c_void, FnDnsFlushResolverCache>(flush_ptr) };

    let ok = unsafe { dns_flush() };
    if ok != 0 {
        Ok("DNS resolver cache flushed.".to_string())
    } else {
        let err = unsafe { GetLastError() };
        Err(format!("DnsFlushResolverCache failed: Win32 error {err}"))
    }
}

// ============================================================================
// Part 3: Safe `hosts` File Reader & Atomic Journaled Editor
// ============================================================================

/// Parsed IP-to-hostname mapping line from the Windows `hosts` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostsEntry {
    /// 1-based line number in the `hosts` file.
    pub line_no: usize,
    pub ip: String,
    pub hostnames: Vec<String>,
    pub comment: String,
    pub enabled: bool,
}

impl HostsEntry {
    pub fn to_json(&self) -> String {
        let hosts_json: Vec<String> = self
            .hostnames
            .iter()
            .map(|h| format!("\"{}\"", json_escape(h)))
            .collect();
        format!(
            "{{\"line_no\":{},\"ip\":\"{}\",\"hostnames\":[{}],\"comment\":\"{}\",\"enabled\":{}}}",
            self.line_no,
            json_escape(&self.ip),
            hosts_json.join(","),
            json_escape(&self.comment),
            self.enabled,
        )
    }
}

fn system_windows_dir() -> PathBuf {
    let mut buf = [0u16; 512];
    // SAFETY: `buf` is writable for `buf.len()` UTF-16 code units.
    let len = unsafe { GetSystemWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if len > 0 && len < buf.len() {
        return PathBuf::from(String::from_utf16_lossy(&buf[..len]));
    }
    if len >= buf.len() && len <= 32_768 {
        let mut big = vec![0u16; len + 1];
        // SAFETY: `big` is writable for `big.len()` UTF-16 code units.
        let len2 = unsafe { GetSystemWindowsDirectoryW(big.as_mut_ptr(), big.len() as u32) } as usize;
        if len2 > 0 && len2 < big.len() {
            return PathBuf::from(String::from_utf16_lossy(&big[..len2]));
        }
    }
    PathBuf::from(format!("{}:\\Windows", crate::paths::system_drive_letter()))
}

/// Resolves `%SystemRoot%\System32\drivers\etc\hosts` dynamically via `GetSystemWindowsDirectoryW`.
pub fn hosts_file_path() -> PathBuf {
    system_windows_dir()
        .join("System32")
        .join("drivers")
        .join("etc")
        .join("hosts")
}

/// Strict RFC 952/1123 hostname validation:
/// `[A-Za-z0-9.-]`, length `1..=253`, no leading/trailing `.` or `-`, no empty labels,
/// each label `1..=63` chars with no leading/trailing `-`, no whitespace/control/`#`.
fn is_valid_rfc_hostname(s: &str) -> bool {
    if s.is_empty() || s.len() > MAX_TARGET_LEN {
        return false;
    }
    if s.starts_with('.') || s.ends_with('.') || s.starts_with('-') || s.ends_with('-') {
        return false;
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return false;
    }
    for label in s.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return false;
        }
    }
    true
}

/// Strictly validates an IP address and RFC hostname for insertion into `hosts`.
///
/// Rejects whitespace, newlines, control characters, `#`, malformed IPs, and non-RFC hostnames.
pub fn validate_hosts_ip_and_host(ip: &str, hostname: &str) -> Result<(String, String), String> {
    if ip.is_empty()
        || ip
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '#')
    {
        return Err("IP address must not be empty or contain whitespace, control chars, or '#'".into());
    }
    let parsed_ip = IpAddr::from_str(ip).map_err(|_| format!("invalid IP address '{ip}'"))?;

    if hostname.is_empty()
        || hostname
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '#')
    {
        return Err("hostname must not be empty or contain whitespace, control chars, or '#'".into());
    }
    if !is_valid_rfc_hostname(hostname) {
        return Err(format!(
            "invalid RFC hostname '{hostname}' (allowed: [A-Za-z0-9.-], 1..=253 chars, no leading/trailing '.' or '-')"
        ));
    }

    Ok((parsed_ip.to_string(), hostname.to_string()))
}

fn parse_hosts_line(line_no: usize, raw_line: &str) -> Option<HostsEntry> {
    let line = if line_no == 1 {
        raw_line.strip_prefix('\u{feff}').unwrap_or(raw_line)
    } else {
        raw_line
    };
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }

    let (enabled, payload) = if let Some(after_hash) = trimmed.strip_prefix('#') {
        (false, after_hash)
    } else {
        (true, trimmed)
    };

    let (body, comment_raw) = match payload.find('#') {
        Some(idx) => (&payload[..idx], payload[idx + 1..].trim()),
        None => (payload, ""),
    };

    let mut tokens = body.split_ascii_whitespace();
    let ip_tok = tokens.next()?;
    let parsed_ip = IpAddr::from_str(ip_tok).ok()?;

    let hostnames: Vec<String> = tokens.map(str::to_string).collect();
    if hostnames.is_empty() {
        return None;
    }
    if !hostnames.iter().all(|h| is_valid_rfc_hostname(h)) {
        return None;
    }

    Some(HostsEntry {
        line_no,
        ip: parsed_ip.to_string(),
        hostnames,
        comment: comment_raw.to_string(),
        enabled,
    })
}

/// Pure parser for Windows `hosts` file text.
///
/// Recognizes both active entries (`127.0.0.1 myapp.local # dev`) and toggleable commented entries
/// (`# 127.0.0.1 myapp.local # dev`) while ignoring blank lines and prose comments.
pub fn parse_hosts_content(content: &str) -> Vec<HostsEntry> {
    let mut entries = Vec::new();
    for (idx, raw_line) in content.split_inclusive('\n').enumerate() {
        let body = raw_line
            .strip_suffix("\r\n")
            .or_else(|| raw_line.strip_suffix('\n'))
            .unwrap_or(raw_line);
        if let Some(entry) = parse_hosts_line(idx + 1, body) {
            entries.push(entry);
        }
    }
    entries
}

/// Pure line toggle for `hosts` text that preserves all other lines and exact line endings.
///
/// `line_no` is 1-based. Returns `Err` if `line_no` is out of range or points to a blank/prose line.
pub fn toggle_hosts_entry_in_text(
    content: &str,
    line_no: usize,
    enable: bool,
) -> Result<String, String> {
    if line_no == 0 {
        return Err("line_no must be >= 1 (1-based)".to_string());
    }

    let raw_lines: Vec<&str> = content.split_inclusive('\n').collect();
    if line_no > raw_lines.len() {
        return Err(format!(
            "line_no {line_no} out of range (hosts file has {} lines)",
            raw_lines.len()
        ));
    }

    let mut out = String::with_capacity(content.len() + 4);
    for (idx, raw_line) in raw_lines.iter().enumerate() {
        let cur_line_no = idx + 1;
        if cur_line_no != line_no {
            out.push_str(raw_line);
            continue;
        }

        let (body, ending) = if let Some(b) = raw_line.strip_suffix("\r\n") {
            (b, "\r\n")
        } else if let Some(b) = raw_line.strip_suffix('\n') {
            (b, "\n")
        } else {
            (*raw_line, "")
        };

        let entry = parse_hosts_line(cur_line_no, body)
            .ok_or_else(|| format!("line {line_no} is not a valid toggleable hosts entry"))?;

        if entry.enabled == enable {
            out.push_str(raw_line);
            continue;
        }

        let (bom, rest) = if cur_line_no == 1 {
            match body.strip_prefix('\u{feff}') {
                Some(r) => ("\u{feff}", r),
                None => ("", body),
            }
        } else {
            ("", body)
        };

        let trimmed_start = rest.trim_start();
        let leading_ws = &rest[..rest.len() - trimmed_start.len()];

        let toggled = if enable {
            let after_hash = trimmed_start
                .strip_prefix('#')
                .ok_or_else(|| format!("line {line_no} expected leading '#' to enable"))?;
            let uncommented = after_hash.trim_start_matches([' ', '\t']);
            format!("{bom}{leading_ws}{uncommented}")
        } else {
            format!("{bom}{leading_ws}# {trimmed_start}")
        };

        // Defensive post-condition: verify toggled line still parses cleanly with desired state.
        let reparsed = parse_hosts_line(cur_line_no, &toggled)
            .ok_or_else(|| format!("internal toggle invariant violated at line {line_no}"))?;
        if reparsed.enabled != enable {
            return Err(format!(
                "internal toggle state mismatch at line {line_no}"
            ));
        }

        out.push_str(&toggled);
        out.push_str(ending);
    }

    Ok(out)
}

fn append_hosts_entry_in_text(
    content: &str,
    ip: &str,
    hostname: &str,
    comment: &str,
) -> Result<(String, String), String> {
    let (clean_ip, clean_host) = validate_hosts_ip_and_host(ip, hostname)?;
    if comment.chars().any(char::is_control) {
        return Err("hosts comment must not contain control characters or newlines".to_string());
    }

    let trimmed_comment = comment.trim();
    let new_line = if trimmed_comment.is_empty() {
        format!("{clean_ip}\t{clean_host}")
    } else {
        format!("{clean_ip}\t{clean_host} # {trimmed_comment}")
    };

    let line_ending = if content.is_empty() || content.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };

    let mut updated = String::with_capacity(content.len() + new_line.len() + 4);
    updated.push_str(content);
    if !updated.is_empty() && !updated.ends_with('\n') {
        updated.push_str(line_ending);
    }
    updated.push_str(&new_line);
    updated.push_str(line_ending);

    Ok((updated, new_line))
}

/// Reads and parses `%SystemRoot%\System32\drivers\etc\hosts` after verifying that no NTFS
/// reparse points (symlinks/junctions) exist in its path chain.
pub fn read_hosts_file() -> Result<Vec<HostsEntry>, String> {
    let path = hosts_file_path();
    if !crate::paths::has_no_reparse_in_chain(&path) {
        return Err(format!(
            "refusing to read hosts file through reparse point / junction: {}",
            path.display()
        ));
    }
    let bytes =
        fs::read(&path).map_err(|e| format!("read hosts file {}: {e}", path.display()))?;
    let text = String::from_utf8_lossy(&bytes);
    Ok(parse_hosts_content(&text))
}

fn save_hosts_backup(current_content: &str) -> Result<PathBuf, String> {
    let backups_dir = crate::data_dir().join("backups");
    if !crate::paths::has_no_reparse_in_chain(&backups_dir) {
        return Err(format!(
            "refusing to write hosts backup through reparse point / junction: {}",
            backups_dir.display()
        ));
    }
    fs::create_dir_all(&backups_dir)
        .map_err(|e| format!("create backups dir {}: {e}", backups_dir.display()))?;

    let seq = FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let backup_path = backups_dir.join(format!(
        "hosts.{}.{}.{seq}.bak",
        unix_now_secs(),
        std::process::id()
    ));
    if !crate::paths::has_no_reparse_in_chain(&backup_path) {
        return Err(format!(
            "refusing to write hosts backup through reparse point / junction: {}",
            backup_path.display()
        ));
    }

    let mut f = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&backup_path)
        .map_err(|e| format!("create hosts backup {}: {e}", backup_path.display()))?;
    f.write_all(current_content.as_bytes())
        .map_err(|e| format!("write hosts backup {}: {e}", backup_path.display()))?;
    f.sync_all()
        .map_err(|e| format!("fsync hosts backup {}: {e}", backup_path.display()))?;
    Ok(backup_path)
}

/// Writes updated `hosts` content safely:
/// 1. Re-verifies `has_no_reparse_in_chain` on both `hosts` and the sibling temp file.
/// 2. Attempts atomic temp-file + `fs::rename` inside `etc\` first.
/// 3. If Windows DNS Client (`Dnscache`) or `etc\` DACLs deny rename/replace over `hosts`,
///    cleans up the temp file and falls back to an `fsync`-backed direct in-place write
///    (preserving the existing `hosts` file ACLs; a synced backup is already on disk).
fn write_hosts_file_safely(path: &Path, updated_content: &str) -> Result<(), String> {
    if !crate::paths::has_no_reparse_in_chain(path) {
        return Err(format!(
            "refusing to write hosts file through reparse point / junction: {}",
            path.display()
        ));
    }

    let seq = FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = path.with_file_name(format!(
        "hosts.rustwin.{}.{seq}.tmp",
        std::process::id()
    ));

    let atomic_result = if crate::paths::has_no_reparse_in_chain(&tmp_path) {
        OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp_path)
            .and_then(|mut f| {
                f.write_all(updated_content.as_bytes())?;
                f.sync_all()
            })
            .and_then(|()| fs::rename(&tmp_path, path))
    } else {
        Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "temp hosts path contains reparse point",
        ))
    };

    if atomic_result.is_ok() {
        return Ok(());
    }

    // Clean up any leftover temp file before falling back to direct in-place overwrite.
    let _ = fs::remove_file(&tmp_path);

    if !crate::paths::has_no_reparse_in_chain(path) {
        return Err(format!(
            "refusing fallback write through reparse point / junction: {}",
            path.display()
        ));
    }
    let mut f = OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(path)
        .map_err(|e| format!("open hosts file {} for write: {e}", path.display()))?;
    f.write_all(updated_content.as_bytes())
        .map_err(|e| format!("write hosts file {}: {e}", path.display()))?;
    f.sync_all()
        .map_err(|e| format!("fsync hosts file {}: {e}", path.display()))?;
    Ok(())
}

/// Enables or disables a single `hosts` entry by 1-based `line_no`.
///
/// Requires Administrator elevation, verifies zero reparse points, journals fail-closed before
/// mutation, saves a timestamped backup under `data_dir/backups`, and writes safely.
pub fn set_hosts_entry_enabled(line_no: usize, enable: bool) -> Result<String, String> {
    if !crate::nt_basis::is_process_elevated() {
        return Err(
            "Modifying the Windows hosts file requires Administrator privileges.".to_string(),
        );
    }

    let path = hosts_file_path();
    if !crate::paths::has_no_reparse_in_chain(&path) {
        return Err(format!(
            "refusing to modify hosts file through reparse point / junction: {}",
            path.display()
        ));
    }

    let current = fs::read_to_string(&path)
        .map_err(|e| format!("read hosts file {}: {e}", path.display()))?;
    let updated = toggle_hosts_entry_in_text(&current, line_no, enable)?;

    let before_state = if enable { "DISABLED" } else { "ENABLED" };
    let after_state = if enable { "ENABLED" } else { "DISABLED" };
    if updated == current {
        return Ok(format!(
            "Hosts line {line_no} is already {after_state}; no changes written."
        ));
    }
    let target_label = format!("{}#L{line_no}", path.display());

    crate::journal::record_before_mutation(
        "network",
        "set_hosts_entry_enabled",
        &target_label,
        "HOSTS_LINE",
        before_state,
        after_state,
    )?;

    let backup = save_hosts_backup(&current)?;
    write_hosts_file_safely(&path, &updated)?;

    Ok(format!(
        "Updated hosts line {line_no} -> {after_state} (backup: {})",
        backup.display()
    ))
}

/// Validates and appends a new `ip hostname [# comment]` entry to `%SystemRoot%\System32\drivers\etc\hosts`.
///
/// Requires Administrator elevation, verifies zero reparse points, journals fail-closed before
/// mutation, saves a timestamped backup under `data_dir/backups`, and writes safely.
pub fn add_hosts_entry(ip: &str, hostname: &str, comment: &str) -> Result<String, String> {
    let _ = validate_hosts_ip_and_host(ip, hostname)?;
    if comment.chars().any(char::is_control) {
        return Err("hosts comment must not contain control characters or newlines".to_string());
    }
    if !crate::nt_basis::is_process_elevated() {
        return Err(
            "Modifying the Windows hosts file requires Administrator privileges.".to_string(),
        );
    }

    let path = hosts_file_path();
    if !crate::paths::has_no_reparse_in_chain(&path) {
        return Err(format!(
            "refusing to modify hosts file through reparse point / junction: {}",
            path.display()
        ));
    }

    let current = fs::read_to_string(&path)
        .map_err(|e| format!("read hosts file {}: {e}", path.display()))?;
    let (updated, new_line) = append_hosts_entry_in_text(&current, ip, hostname, comment)?;

    let target_label = path.display().to_string();
    crate::journal::record_before_mutation(
        "network",
        "add_hosts_entry",
        &target_label,
        "HOSTS_APPEND",
        crate::journal::VALUE_ABSENT,
        &new_line,
    )?;

    let backup = save_hosts_backup(&current)?;
    write_hosts_file_safely(&path, &updated)?;

    Ok(format!(
        "Added hosts entry '{}' (backup: {})",
        new_line,
        backup.display()
    ))
}

// ============================================================================
// Hand-Written JSON Formatters
// ============================================================================

/// Serializes a [`PingSummary`] into a valid JSON object string.
pub fn ping_to_json(summary: &PingSummary) -> String {
    summary.to_json()
}

/// Serializes a slice of [`DnsRecordResult`] into a valid JSON array string.
pub fn dns_records_to_json(records: &[DnsRecordResult]) -> String {
    let items: Vec<String> = records.iter().map(DnsRecordResult::to_json).collect();
    format!("[{}]", items.join(","))
}

/// Serializes a slice of [`HostsEntry`] into a valid JSON array string.
pub fn hosts_entries_to_json(entries: &[HostsEntry]) -> String {
    let items: Vec<String> = entries.iter().map(HostsEntry::to_json).collect();
    format!("[{}]", items.join(","))
}

/// Serializes a [`NetworkPulse`] into a valid JSON object string.
pub fn network_pulse_to_json(pulse: &NetworkPulse) -> String {
    pulse.to_json()
}

// ============================================================================
// Unit & Live Smoke Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::align_of;

    #[test]
    fn win64_abi_sizes_and_offsets_match_sdk() {
        #[cfg(target_pointer_width = "64")]
        {
            assert_eq!(size_of::<IpOptionInformation>(), 16);
            assert_eq!(size_of::<IcmpEchoReply>(), 40);
            assert_eq!(align_of::<IcmpEchoReply>(), 8);
            assert_eq!(offset_of!(IcmpEchoReply, options), 24);

            assert_eq!(size_of::<DnsRecordW>(), 32);
            assert_eq!(align_of::<DnsRecordW>(), 8);
            assert_eq!(offset_of!(DnsRecordW, p_name), 8);
            assert_eq!(offset_of!(DnsRecordW, w_type), 16);
            assert_eq!(offset_of!(DnsRecordW, w_data_length), 18);
            assert_eq!(offset_of!(DnsRecordW, flags), 20);
            assert_eq!(offset_of!(DnsRecordW, dw_ttl), 24);
            assert_eq!(offset_of!(DnsRecordW, dw_reserved), 28);
            assert_eq!(offset_of!(DnsRecordW, data), 32);

            assert_eq!(offset_of!(DnsMxDataW, w_preference), 8);
            assert_eq!(offset_of!(DnsTxtDataW, p_string_array), 8);
        }

        assert_eq!(DnsRecordKind::parse("a"), Some(DnsRecordKind::A));
        assert_eq!(DnsRecordKind::parse(" AAAA "), Some(DnsRecordKind::Aaaa));
        assert_eq!(DnsRecordKind::parse("cname"), Some(DnsRecordKind::Cname));
        assert_eq!(DnsRecordKind::parse("txt"), Some(DnsRecordKind::Txt));
        assert_eq!(DnsRecordKind::parse("MX"), Some(DnsRecordKind::Mx));
        assert_eq!(DnsRecordKind::parse("SOA"), None);

        assert_eq!(DnsRecordKind::A.dns_type_code(), 1);
        assert_eq!(DnsRecordKind::Aaaa.dns_type_code(), 28);
        assert_eq!(DnsRecordKind::Cname.dns_type_code(), 5);
        assert_eq!(DnsRecordKind::Txt.dns_type_code(), 16);
        assert_eq!(DnsRecordKind::Mx.dns_type_code(), 15);
    }

    #[test]
    fn hosts_parse_toggle_roundtrip_and_validation() {
        let sample = concat!(
            "# Copyright (c) 1993-2009 Microsoft Corp.\r\n",
            "#\r\n",
            "# This is a prose comment line.\r\n",
            "127.0.0.1 myapp.local api.local # dev\r\n",
            "# 10.0.0.5 staging.internal # staging\r\n",
            "#\t::1\tlocalhost\r\n",
            "# 127.0.0.1 (not a hostname, prose)\r\n",
            "## 127.0.0.1 double-hash-ignored.local\r\n",
        );

        let entries = parse_hosts_content(sample);
        assert_eq!(entries.len(), 3);

        assert_eq!(entries[0].line_no, 4);
        assert_eq!(entries[0].ip, "127.0.0.1");
        assert_eq!(entries[0].hostnames, vec!["myapp.local", "api.local"]);
        assert_eq!(entries[0].comment, "dev");
        assert!(entries[0].enabled);

        assert_eq!(entries[1].line_no, 5);
        assert_eq!(entries[1].ip, "10.0.0.5");
        assert_eq!(entries[1].hostnames, vec!["staging.internal"]);
        assert_eq!(entries[1].comment, "staging");
        assert!(!entries[1].enabled);

        assert_eq!(entries[2].line_no, 6);
        assert_eq!(entries[2].ip, "::1");
        assert_eq!(entries[2].hostnames, vec!["localhost"]);
        assert_eq!(entries[2].comment, "");
        assert!(!entries[2].enabled);

        // Disable line 4, then re-enable it -> byte-for-byte identical round-trip!
        let disabled = toggle_hosts_entry_in_text(sample, 4, false).expect("disable line 4");
        assert!(disabled.contains("# 127.0.0.1 myapp.local api.local # dev\r\n"));
        assert!(disabled.starts_with("# Copyright (c) 1993-2009 Microsoft Corp.\r\n"));
        assert!(disabled.contains("# 127.0.0.1 (not a hostname, prose)\r\n"));

        let reenabled = toggle_hosts_entry_in_text(&disabled, 4, true).expect("re-enable line 4");
        assert_eq!(reenabled, sample);

        // Enable commented line 5 and verify CRLF + prose lines untouched.
        let enabled5 = toggle_hosts_entry_in_text(sample, 5, true).expect("enable line 5");
        assert!(enabled5.contains("10.0.0.5 staging.internal # staging\r\n"));
        assert!(enabled5.contains("# This is a prose comment line.\r\n"));
        let reparsed5 = parse_hosts_content(&enabled5);
        assert!(reparsed5[1].enabled);

        // Prose comment line & out-of-range lines must be rejected.
        assert!(toggle_hosts_entry_in_text(sample, 1, true).is_err());
        assert!(toggle_hosts_entry_in_text(sample, 7, true).is_err());
        assert!(toggle_hosts_entry_in_text(sample, 0, true).is_err());
        assert!(toggle_hosts_entry_in_text(sample, 99, true).is_err());

        // Strict IP & hostname validation checks.
        assert_eq!(
            validate_hosts_ip_and_host("127.0.0.1", "app-01.dev.local"),
            Ok(("127.0.0.1".to_string(), "app-01.dev.local".to_string()))
        );
        assert_eq!(
            validate_hosts_ip_and_host("::1", "localhost"),
            Ok(("::1".to_string(), "localhost".to_string()))
        );

        assert!(validate_hosts_ip_and_host("127.0.0.1\n", "ok.local").is_err());
        assert!(validate_hosts_ip_and_host("127.0.0.1 ", "ok.local").is_err());
        assert!(validate_hosts_ip_and_host("127.0.0.1#x", "ok.local").is_err());
        assert!(validate_hosts_ip_and_host("999.1.1.1", "ok.local").is_err());
        assert!(validate_hosts_ip_and_host("not-an-ip", "ok.local").is_err());

        assert!(validate_hosts_ip_and_host("127.0.0.1", "bad\nhost").is_err());
        assert!(validate_hosts_ip_and_host("127.0.0.1", "bad\rhost").is_err());
        assert!(validate_hosts_ip_and_host("127.0.0.1", "bad host").is_err());
        assert!(validate_hosts_ip_and_host("127.0.0.1", "bad#host").is_err());
        assert!(validate_hosts_ip_and_host("127.0.0.1", ".leading.dot").is_err());
        assert!(validate_hosts_ip_and_host("127.0.0.1", "trailing.dot.").is_err());
        assert!(validate_hosts_ip_and_host("127.0.0.1", "-leading-dash").is_err());
        assert!(validate_hosts_ip_and_host("127.0.0.1", "trailing-dash-").is_err());
        assert!(validate_hosts_ip_and_host("127.0.0.1", "empty..label").is_err());
        assert!(validate_hosts_ip_and_host("127.0.0.1", "").is_err());

        // Comment newline injection in append helper must be rejected.
        assert!(append_hosts_entry_in_text(sample, "127.0.0.1", "ok.local", "bad\n1.2.3.4 evil").is_err());
        let (appended, line) =
            append_hosts_entry_in_text(sample, "127.0.0.1", "ok.local", "dev note")
                .expect("append valid entry");
        assert_eq!(line, "127.0.0.1\tok.local # dev note");
        assert!(appended.ends_with("127.0.0.1\tok.local # dev note\r\n"));

        // JSON formatters smoke test.
        let hosts_json = hosts_entries_to_json(&entries);
        assert!(hosts_json.starts_with('['));
        assert!(hosts_json.contains("\"myapp.local\""));
    }

    #[test]
    fn live_ping_loopback_and_read_hosts_file_succeed() {
        let summary = ping_host("127.0.0.1", 2, 1000).expect("loopback ping must succeed");
        assert_eq!(summary.target, "127.0.0.1");
        assert_eq!(summary.resolved_ip, "127.0.0.1");
        assert_eq!(summary.sent, 2);
        assert!(
            summary.received >= 1,
            "expected >= 1 loopback reply, got summary: {summary:?}"
        );
        assert!(summary.min_ms.is_some());
        assert!(summary.avg_ms.is_some());
        assert!(summary.max_ms.is_some());
        let ok_probe = summary
            .probes
            .iter()
            .find(|p| p.status == IP_SUCCESS)
            .expect("at least one OK probe");
        assert_eq!(ok_probe.status_label, "OK");
        assert!(
            ok_probe.ttl.is_some_and(|ttl| ttl > 0),
            "expected positive TTL in ICMP_ECHO_REPLY on x64, got: {ok_probe:?}"
        );

        let json = ping_to_json(&summary);
        assert!(json.contains("\"resolved_ip\":\"127.0.0.1\""));
        assert!(json.contains("\"status_label\":\"OK\""));

        let hosts_path = hosts_file_path();
        assert!(
            hosts_path
                .to_string_lossy()
                .to_ascii_lowercase()
                .ends_with(r"\system32\drivers\etc\hosts"),
            "unexpected hosts path: {}",
            hosts_path.display()
        );
        let hosts_entries = read_hosts_file().expect("read_hosts_file must succeed");
        let _hosts_json = hosts_entries_to_json(&hosts_entries);
    }

    #[test]
    fn live_dns_lookup_smoke_never_panics() {
        let local_res = dns_lookup("localhost", DnsRecordKind::A);
        if let Ok(recs) = &local_res {
            let json = dns_records_to_json(recs);
            assert!(json.starts_with('[') && json.ends_with(']'));
        }

        let cf_res = dns_lookup("one.one.one.one", DnsRecordKind::A);
        if let Ok(recs) = &cf_res {
            let json = dns_records_to_json(recs);
            assert!(json.starts_with('[') && json.ends_with(']'));
            if let Some(a_rec) = recs.iter().find(|r| r.kind == "A") {
                assert!(
                    Ipv4Addr::from_str(&a_rec.value).is_ok(),
                    "decoded A record must be valid IPv4, got: {}",
                    a_rec.value
                );
            }
        }

        // Validation errors never invoke Win32 APIs or panic.
        assert!(dns_lookup("", DnsRecordKind::A).is_err());
        assert!(dns_lookup("bad domain.com", DnsRecordKind::A).is_err());
        assert!(dns_lookup("bad\ndomain.com", DnsRecordKind::A).is_err());
    }
}
