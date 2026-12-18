//! Network TCP reachability, Windows TCP stack audit, and zero-subprocess live
//! `iphlpapi.dll` TCP/UDP per-process connection & listening port monitor (<2 ms).

use std::collections::HashMap;
use std::ffi::c_void;
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use crate::sys::run_silent;
use crate::taskmgr::process_name_map;

const AF_INET: u32 = 2;
const TCP_TABLE_OWNER_PID_ALL: u32 = 5;
const UDP_TABLE_OWNER_PID: u32 = 1;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

#[repr(C)]
#[derive(Clone, Copy)]
struct MibTcpRowOwnerPid {
    dw_state: u32,
    dw_local_addr: u32,
    dw_local_port: u32,
    dw_remote_addr: u32,
    dw_remote_port: u32,
    dw_owning_pid: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct MibUdpRowOwnerPid {
    dw_local_addr: u32,
    dw_local_port: u32,
    dw_owning_pid: u32,
}

#[link(name = "iphlpapi")]
unsafe extern "system" {
    fn GetExtendedTcpTable(
        pTcpTable: *mut c_void,
        pdwSize: *mut u32,
        bOrder: i32,
        ulAf: u32,
        tableClass: u32,
        reserved: u32,
    ) -> u32;
    fn GetExtendedUdpTable(
        pUdpTable: *mut c_void,
        pdwSize: *mut u32,
        bOrder: i32,
        ulAf: u32,
        tableClass: u32,
        reserved: u32,
    ) -> u32;
}

fn decode_ipv4(raw: u32) -> Ipv4Addr {
    let b = raw.to_ne_bytes();
    Ipv4Addr::new(b[0], b[1], b[2], b[3])
}

fn decode_port(raw: u32) -> u16 {
    u16::from_be((raw & 0xFFFF) as u16)
}

fn tcp_state_name(state: u32) -> &'static str {
    match state {
        1 => "CLOSED",
        2 => "LISTEN",
        3 => "SYN_SENT",
        4 => "SYN_RCVD",
        5 => "ESTABLISHED",
        6 => "FIN_WAIT1",
        7 => "FIN_WAIT2",
        8 => "CLOSE_WAIT",
        9 => "CLOSING",
        10 => "LAST_ACK",
        11 => "TIME_WAIT",
        12 => "DELETE_TCB",
        _ => "UNKNOWN",
    }
}

#[derive(Debug, Clone)]
pub struct NetConnRow {
    pub proto: &'static str,
    pub pid: u32,
    pub process: String,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: String,
    pub remote_port: u16,
    pub state: &'static str,
    pub external: bool,
}

#[derive(Debug, Clone)]
pub struct NetSnapshot {
    pub total_tcp: usize,
    pub total_udp: usize,
    pub established: usize,
    pub listening: usize,
    pub time_wait: usize,
    pub close_wait: usize,
    pub ephemeral_warning: bool,
    pub top_holders: Vec<(u32, String, usize)>,
    pub rows: Vec<NetConnRow>,
}

fn query_tcp_rows(names: &HashMap<u32, String>) -> Vec<NetConnRow> {
    let mut size: u32 = 16 * 1024;
    let mut buf: Vec<u32> = Vec::new();
    let mut ok = false;
    for _ in 0..4 {
        let words = (size as usize).div_ceil(4);
        buf.resize(words, 0);
        let rc = unsafe {
            GetExtendedTcpTable(
                buf.as_mut_ptr().cast(),
                &mut size,
                1,
                AF_INET,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if rc == 0 {
            ok = true;
            break;
        }
        if rc == ERROR_INSUFFICIENT_BUFFER {
            size = size.saturating_add(4096);
            continue;
        }
        return Vec::new();
    }
    if !ok || buf.is_empty() {
        return Vec::new();
    }
    let count = buf[0] as usize;
    let row_words = std::mem::size_of::<MibTcpRowOwnerPid>() / 4; // 6 u32s
    let max_fit = buf.len().saturating_sub(1) / row_words;
    let n = count.min(max_fit);

    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let off = 1 + i * row_words;
        let state_id = buf[off];
        let l_ip = decode_ipv4(buf[off + 1]);
        let l_port = decode_port(buf[off + 2]);
        let r_ip = decode_ipv4(buf[off + 3]);
        let r_port = if state_id == 2 { 0 } else { decode_port(buf[off + 4]) };
        let pid = buf[off + 5];
        let process = names
            .get(&pid)
            .cloned()
            .unwrap_or_else(|| if pid == 0 { "System Idle".into() } else { format!("PID {pid}") });
        let external = state_id == 5 && !r_ip.is_loopback() && !r_ip.is_unspecified();
        out.push(NetConnRow {
            proto: "TCP",
            pid,
            process,
            local_addr: l_ip.to_string(),
            local_port: l_port,
            remote_addr: if state_id == 2 { "*".into() } else { r_ip.to_string() },
            remote_port: r_port,
            state: tcp_state_name(state_id),
            external,
        });
    }
    out
}

fn query_udp_rows(names: &HashMap<u32, String>) -> Vec<NetConnRow> {
    let mut size: u32 = 8 * 1024;
    let mut buf: Vec<u32> = Vec::new();
    let mut ok = false;
    for _ in 0..4 {
        let words = (size as usize).div_ceil(4);
        buf.resize(words, 0);
        let rc = unsafe {
            GetExtendedUdpTable(
                buf.as_mut_ptr().cast(),
                &mut size,
                1,
                AF_INET,
                UDP_TABLE_OWNER_PID,
                0,
            )
        };
        if rc == 0 {
            ok = true;
            break;
        }
        if rc == ERROR_INSUFFICIENT_BUFFER {
            size = size.saturating_add(4096);
            continue;
        }
        return Vec::new();
    }
    if !ok || buf.is_empty() {
        return Vec::new();
    }
    let count = buf[0] as usize;
    let row_words = std::mem::size_of::<MibUdpRowOwnerPid>() / 4; // 3 u32s
    let max_fit = buf.len().saturating_sub(1) / row_words;
    let n = count.min(max_fit);

    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let off = 1 + i * row_words;
        let l_ip = decode_ipv4(buf[off]);
        let l_port = decode_port(buf[off + 1]);
        let pid = buf[off + 2];
        let process = names
            .get(&pid)
            .cloned()
            .unwrap_or_else(|| if pid == 0 { "System".into() } else { format!("PID {pid}") });
        out.push(NetConnRow {
            proto: "UDP",
            pid,
            process,
            local_addr: l_ip.to_string(),
            local_port: l_port,
            remote_addr: "*".into(),
            remote_port: 0,
            state: "LISTEN",
            external: false,
        });
    }
    out
}

pub fn collect_net_snapshot(max_rows: usize) -> NetSnapshot {
    let names = process_name_map();
    let tcp = query_tcp_rows(&names);
    let udp = query_udp_rows(&names);

    let total_tcp = tcp.len();
    let total_udp = udp.len();
    let mut established = 0usize;
    let mut listening = 0usize;
    let mut time_wait = 0usize;
    let mut close_wait = 0usize;
    let mut by_pid: HashMap<u32, (String, usize)> = HashMap::new();

    for r in tcp.iter().chain(udp.iter()) {
        if r.proto == "TCP" {
            match r.state {
                "ESTABLISHED" => established += 1,
                "LISTEN" => listening += 1,
                "TIME_WAIT" => time_wait += 1,
                "CLOSE_WAIT" => close_wait += 1,
                _ => {}
            }
        }
        by_pid
            .entry(r.pid)
            .and_modify(|e| e.1 += 1)
            .or_insert_with(|| (r.process.clone(), 1));
    }

    let mut top_holders: Vec<(u32, String, usize)> = by_pid
        .into_iter()
        .map(|(pid, (name, cnt))| (pid, name, cnt))
        .collect();
    top_holders.sort_by_key(|a| std::cmp::Reverse(a.2));
    top_holders.truncate(10);

    // Prioritize external ESTABLISHED, then LISTEN (TCP/UDP), then local ESTABLISHED
    let mut rows: Vec<NetConnRow> = tcp
        .into_iter()
        .filter(|r| matches!(r.state, "ESTABLISHED" | "LISTEN" | "CLOSE_WAIT" | "SYN_SENT"))
        .chain(udp)
        .collect();
    rows.sort_by(|a, b| {
        let rank = |r: &NetConnRow| -> u8 {
            if r.external {
                0
            } else if r.proto == "TCP" && r.state == "LISTEN" {
                1
            } else if r.state == "ESTABLISHED" {
                2
            } else {
                3
            }
        };
        rank(a)
            .cmp(&rank(b))
            .then_with(|| a.local_port.cmp(&b.local_port))
            .then_with(|| a.pid.cmp(&b.pid))
    });
    rows.truncate(max_rows);

    let ephemeral_warning = (total_tcp + total_udp) >= 4000 || time_wait >= 2000;
    NetSnapshot {
        total_tcp,
        total_udp,
        established,
        listening,
        time_wait,
        close_wait,
        ephemeral_warning,
        top_holders,
        rows,
    }
}

fn probe_tcp_median_ms(addr: &str, tries: usize, timeout_ms: u64) -> Option<f64> {
    let sock: SocketAddr = addr.parse().ok()?;
    let timeout = Duration::from_millis(timeout_ms);
    let mut samples = Vec::with_capacity(tries);
    for _ in 0..tries {
        let t0 = Instant::now();
        if TcpStream::connect_timeout(&sock, timeout).is_ok() {
            samples.push(t0.elapsed().as_secs_f64() * 1000.0);
        }
    }
    if samples.is_empty() {
        return None;
    }
    samples.sort_by(f64::total_cmp);
    Some(samples[samples.len() / 2])
}

pub fn fastest_dns_probe() -> (String, f64) {
    let targets = [
        ("Quad9 9.9.9.9", "9.9.9.9:443"),
        ("Cloudflare 1.1.1.1", "1.1.1.1:443"),
        ("Google 8.8.8.8", "8.8.8.8:443"),
    ];
    let results: Vec<(&str, Option<f64>)> = std::thread::scope(|s| {
        let hs: Vec<_> = targets
            .iter()
            .map(|(label, addr)| {
                let l = *label;
                let a = *addr;
                s.spawn(move || (l, probe_tcp_median_ms(a, 1, 500)))
            })
            .collect();
        hs.into_iter().filter_map(|h| h.join().ok()).collect()
    });
    let mut best: Option<(&str, f64)> = None;
    for (label, ms_opt) in results {
        if let Some(ms) = ms_opt
            && best.is_none_or(|(_, b)| ms < b)
        {
            best = Some((label, ms));
        }
    }
    best.map_or_else(|| ("unreachable".into(), -1.0), |(n, m)| (n.to_string(), m))
}

pub fn print_net_ports_report() {
    let snap = collect_net_snapshot(40);
    println!("=== RustWin Live Network Connections & Listening Ports (iphlpapi native) ===");
    println!(
        "  TCP: {} (ESTABLISHED={} | LISTEN={} | TIME_WAIT={} | CLOSE_WAIT={}) | UDP: {}{}",
        snap.total_tcp,
        snap.established,
        snap.listening,
        snap.time_wait,
        snap.close_wait,
        snap.total_udp,
        if snap.ephemeral_warning { "  [!! EPHEMERAL PORT PRESSURE]" } else { "" }
    );
    println!("\n[Top Socket Holders]");
    for (pid, proc_name, cnt) in snap.top_holders.iter().take(6) {
        println!("  PID {:<6}  {:<26}  {:>4} sockets", pid, proc_name, cnt);
    }
    println!("\n{:<5} {:<7} {:<22} {:<22} {:<22} STATE", "PROTO", "PID", "PROCESS", "LOCAL", "REMOTE");
    println!("{}", "-".repeat(94));
    for r in &snap.rows {
        let local = format!("{}:{}", r.local_addr, r.local_port);
        let remote = if r.remote_port > 0 {
            format!("{}:{}", r.remote_addr, r.remote_port)
        } else {
            r.remote_addr.clone()
        };
        println!(
            "{:<5} {:<7} {:<22} {:<22} {:<22} {}",
            r.proto,
            r.pid,
            r.process.chars().take(21).collect::<String>(),
            local,
            remote,
            r.state
        );
    }
}

pub fn print_net_report() {
    println!("=== RustWin Network & Anycast TCP Latency Audit ===");

    println!("\n[Public Anycast TCP:443 Handshake (median of 3 probes)]");
    let targets = [
        ("Cloudflare 1.1.1.1", "1.1.1.1:443"),
        ("Google     8.8.8.8", "8.8.8.8:443"),
        ("Quad9      9.9.9.9", "9.9.9.9:443"),
        ("Cloudflare 1.0.0.1", "1.0.0.1:443"),
    ];
    let results: Vec<(&str, Option<f64>)> = std::thread::scope(|s| {
        let hs: Vec<_> = targets
            .iter()
            .map(|(label, addr)| {
                let l = *label;
                let a = *addr;
                s.spawn(move || (l, probe_tcp_median_ms(a, 3, 1200)))
            })
            .collect();
        hs.into_iter().filter_map(|h| h.join().ok()).collect()
    });
    let mut best: Option<(&str, f64)> = None;
    for (label, ms_opt) in results {
        match ms_opt {
            Some(ms) => {
                println!("  {label:<20}  {ms:>6.1} ms");
                if best.is_none_or(|(_, b)| ms < b) {
                    best = Some((label, ms));
                }
            }
            None => println!("  {label:<20}  unreachable / timeout"),
        }
    }
    if let Some((name, ms)) = best {
        println!("  Fastest endpoint: {name} ({ms:.1} ms)");
    }

    println!("\n[Windows TCP Global Parameters]");
    if let Some(out) = run_silent("netsh.exe", &["int", "tcp", "show", "global"]) {
        for line in out.lines() {
            let t = line.trim();
            if t.contains(':')
                && (t.contains("Auto-Tuning")
                    || t.contains("Congestion")
                    || t.contains("ECN")
                    || t.contains("Receive-Side Scaling")
                    || t.contains("Timestamps"))
            {
                println!("  {t}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iphlpapi_struct_sizes_and_byte_order_decoders_are_exact() {
        assert_eq!(std::mem::size_of::<MibTcpRowOwnerPid>(), 24);
        assert_eq!(std::mem::size_of::<MibUdpRowOwnerPid>(), 12);
        assert_eq!(decode_port(0x0000_5000), 80); // 80 = 0x0050 -> big-endian 0x5000
        assert_eq!(decode_port(0x0000_4922), 8777); // 8777 = 0x2249 -> big-endian 0x4922
        assert_eq!(decode_ipv4(u32::from_ne_bytes([127, 0, 0, 1])), Ipv4Addr::LOCALHOST);
        let snap = collect_net_snapshot(25);
        assert!(snap.total_tcp + snap.total_udp > 0);
    }
}
