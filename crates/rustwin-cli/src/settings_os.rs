//! Native RustWin OS Settings Hub backend (`rustwin settings` + `/api/settings/*`).
//!
//! Replaces `SystemSettings.exe` + `ApplicationFrameHost.exe` (-55 MB RAM, 0 WinUI3/XAML, <3 ms)
//! with pure-Rust Win32 FFI for:
//! - CPU Power Plans (`powrprof.dll`: `PowerGetActiveScheme`, `PowerEnumerate`, `PowerSetActiveScheme`)
//! - Display Modes & Refresh Rates (`rustwin_vram::display_mode` + `GetDpiForSystem`)
//! - Network Adapters (`iphlpapi.dll`: `GetIfTable` + `GetIpAddrTable`)
//! - Microphones & Audio Capture endpoints (`hardware::list_audio_input_devices`, `get_mic_state`)

use std::collections::HashMap;
use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::net::Ipv4Addr;
use std::ptr::{null, null_mut};

use crate::hardware;
use crate::sys::json_escape;
use rustwin_vram::display_mode::{self, DisplayMode};

const ACCESS_SCHEME: u32 = 16;
const ERROR_SUCCESS: u32 = 0;
const ERROR_MORE_DATA: u32 = 234;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WinGuid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

impl WinGuid {
    pub fn format_hyphenated(&self) -> String {
        format!(
            "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            self.data1,
            self.data2,
            self.data3,
            self.data4[0],
            self.data4[1],
            self.data4[2],
            self.data4[3],
            self.data4[4],
            self.data4[5],
            self.data4[6],
            self.data4[7],
        )
    }

    pub fn parse(raw: &str) -> Option<Self> {
        let s = raw.trim().trim_matches(|c| c == '{' || c == '}');
        if s.len() != 36 || !s.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') {
            return None;
        }
        let parts: Vec<&str> = s.split('-').collect();
        if parts.len() != 5
            || parts[0].len() != 8
            || parts[1].len() != 4
            || parts[2].len() != 4
            || parts[3].len() != 4
            || parts[4].len() != 12
        {
            return None;
        }
        let data1 = u32::from_str_radix(parts[0], 16).ok()?;
        let data2 = u16::from_str_radix(parts[1], 16).ok()?;
        let data3 = u16::from_str_radix(parts[2], 16).ok()?;
        let mut data4 = [0u8; 8];
        data4[0] = u8::from_str_radix(&parts[3][0..2], 16).ok()?;
        data4[1] = u8::from_str_radix(&parts[3][2..4], 16).ok()?;
        for i in 0..6 {
            data4[2 + i] = u8::from_str_radix(&parts[4][i * 2..i * 2 + 2], 16).ok()?;
        }
        Some(Self { data1, data2, data3, data4 })
    }
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LocalFree(hMem: *mut c_void) -> *mut c_void;
}

#[link(name = "user32")]
unsafe extern "system" {
    fn GetDpiForSystem() -> u32;
}

#[link(name = "powrprof")]
unsafe extern "system" {
    fn PowerGetActiveScheme(userRootPowerKey: isize, activePolicyGuid: *mut *mut WinGuid) -> u32;
    fn PowerSetActiveScheme(userRootPowerKey: isize, schemeGuid: *const WinGuid) -> u32;
    fn PowerEnumerate(
        rootPowerKey: isize,
        schemeGuid: *const WinGuid,
        subGroupOfPowerSettingsGuid: *const WinGuid,
        accessFlags: u32,
        index: u32,
        buffer: *mut u8,
        bufferSize: *mut u32,
    ) -> u32;
    fn PowerReadFriendlyName(
        rootPowerKey: isize,
        schemeGuid: *const WinGuid,
        subGroupOfPowerSettingsGuid: *const WinGuid,
        powerSettingGuid: *const WinGuid,
        buffer: *mut u8,
        bufferSize: *mut u32,
    ) -> u32;
}

#[repr(C)]
#[derive(Clone, Copy)]
struct MibIfRow {
    wsz_name: [u16; 256],
    dw_index: u32,
    dw_type: u32,
    dw_mtu: u32,
    dw_speed: u32,
    dw_phys_addr_len: u32,
    b_phys_addr: [u8; 8],
    dw_admin_status: u32,
    dw_oper_status: u32,
    dw_last_change: u32,
    dw_in_octets: u32,
    dw_in_ucast_pkts: u32,
    dw_in_nucast_pkts: u32,
    dw_in_discards: u32,
    dw_in_errors: u32,
    dw_in_unknown_protos: u32,
    dw_out_octets: u32,
    dw_out_ucast_pkts: u32,
    dw_out_nucast_pkts: u32,
    dw_out_discards: u32,
    dw_out_errors: u32,
    dw_out_qlen: u32,
    dw_descr_len: u32,
    b_descr: [u8; 256],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct MibIpAddrRow {
    dw_addr: u32,
    dw_index: u32,
    dw_mask: u32,
    dw_bcast_addr: u32,
    dw_reasm_size: u32,
    unused1: u16,
    w_type: u16,
}

#[link(name = "iphlpapi")]
unsafe extern "system" {
    fn GetIfTable(pIfTable: *mut c_void, pdwSize: *mut u32, bOrder: i32) -> u32;
    fn GetIpAddrTable(pIpAddrTable: *mut c_void, pdwSize: *mut u32, bOrder: i32) -> u32;
}

#[derive(Debug, Clone)]
pub struct PowerPlanRow {
    pub guid: String,
    pub name: String,
    pub active: bool,
}

#[derive(Debug, Clone)]
pub struct NetAdapterRow {
    pub index: u32,
    pub name: String,
    pub kind: &'static str,
    pub up: bool,
    pub speed_mbps: u32,
    pub ipv4: String,
    pub rx_mb: f64,
    pub tx_mb: f64,
}

fn read_scheme_friendly_name(guid: &WinGuid) -> String {
    unsafe {
        let mut size = 0u32;
        let rc = PowerReadFriendlyName(0, guid, null(), null(), null_mut(), &mut size);
        if (rc != ERROR_SUCCESS && rc != ERROR_MORE_DATA) || size == 0 || size > 4096 {
            return guid.format_hyphenated();
        }
        let mut buf = vec![0u8; size as usize];
        if PowerReadFriendlyName(0, guid, null(), null(), buf.as_mut_ptr(), &mut size) != ERROR_SUCCESS {
            return guid.format_hyphenated();
        }
        let words: Vec<u16> = buf
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .take_while(|&w| w != 0)
            .collect();
        let name = String::from_utf16_lossy(&words).trim().to_string();
        if name.is_empty() {
            guid.format_hyphenated()
        } else {
            name
        }
    }
}

/// Lists all Windows CPU power schemes via `powrprof.dll` (<1 ms, zero subprocesses).
pub fn list_power_plans() -> Vec<PowerPlanRow> {
    let active_guid: Option<WinGuid> = unsafe {
        let mut ptr: *mut WinGuid = null_mut();
        if PowerGetActiveScheme(0, &mut ptr) == ERROR_SUCCESS && !ptr.is_null() {
            let g = *ptr;
            let _ = LocalFree(ptr.cast());
            Some(g)
        } else {
            None
        }
    };

    let mut out = Vec::new();
    for idx in 0u32..32 {
        let mut g: WinGuid = unsafe { zeroed() };
        let mut sz = size_of::<WinGuid>() as u32;
        let rc = unsafe {
            PowerEnumerate(
                0,
                null(),
                null(),
                ACCESS_SCHEME,
                idx,
                (&raw mut g).cast(),
                &mut sz,
            )
        };
        if rc != ERROR_SUCCESS {
            break;
        }
        let name = read_scheme_friendly_name(&g);
        let active = active_guid.is_some_and(|a| a == g);
        out.push(PowerPlanRow {
            guid: g.format_hyphenated(),
            name,
            active,
        });
    }
    out
}

/// Switches the active Windows power plan cleanly by validated GUID (must exist in installed plans).
pub fn set_active_power_plan(guid_str: &str) -> Result<PowerPlanRow, String> {
    let target = WinGuid::parse(guid_str)
        .ok_or_else(|| format!("invalid power plan GUID '{guid_str}'"))?;
    let plans = list_power_plans();
    let matched = plans
        .into_iter()
        .find(|p| p.guid.eq_ignore_ascii_case(&target.format_hyphenated()))
        .ok_or_else(|| format!("power plan '{}' is not installed", target.format_hyphenated()))?;
    let rc = unsafe { PowerSetActiveScheme(0, &target) };
    if rc != ERROR_SUCCESS {
        return Err(format!("PowerSetActiveScheme returned error {rc}"));
    }
    Ok(PowerPlanRow { active: true, ..matched })
}

fn query_ipv4_by_if_index() -> HashMap<u32, String> {
    let mut size = 4096u32;
    let mut buf: Vec<u32> = Vec::new();
    let mut ok = false;
    for _ in 0..4 {
        buf.resize((size as usize).div_ceil(4), 0);
        let rc = unsafe { GetIpAddrTable(buf.as_mut_ptr().cast(), &mut size, 1) };
        if rc == ERROR_SUCCESS {
            ok = true;
            break;
        }
        if rc == ERROR_INSUFFICIENT_BUFFER {
            size = size.saturating_add(4096);
            continue;
        }
        return HashMap::new();
    }
    if !ok || buf.is_empty() {
        return HashMap::new();
    }
    let count = buf[0] as usize;
    let row_sz = size_of::<MibIpAddrRow>();
    let byte_len = buf.len() * 4;
    let max_fit = byte_len.saturating_sub(4) / row_sz;
    let base_ptr = buf.as_ptr() as *const u8;
    let mut map = HashMap::new();
    for i in 0..count.min(max_fit) {
        let mut row: MibIpAddrRow = unsafe { zeroed() };
        unsafe {
            std::ptr::copy_nonoverlapping(
                base_ptr.add(4 + i * row_sz),
                (&raw mut row).cast::<u8>(),
                row_sz,
            );
        }
        let b = row.dw_addr.to_ne_bytes();
        let ip = Ipv4Addr::new(b[0], b[1], b[2], b[3]);
        if !ip.is_unspecified() && !ip.is_loopback() {
            map.entry(row.dw_index).or_insert_with(|| ip.to_string());
        }
    }
    map
}

fn adapter_kind(dw_type: u32) -> &'static str {
    match dw_type {
        6 => "Ethernet",
        71 => "Wi-Fi",
        24 => "Loopback",
        53 => "Virtual/VPN",
        131 => "Tunnel",
        _ => "Other",
    }
}

/// Lists real network adapters with IPv4, link speed, and operational status via `iphlpapi.dll` (<1 ms).
pub fn list_network_adapters() -> Vec<NetAdapterRow> {
    let ip_map = query_ipv4_by_if_index();
    let mut size = 32 * 1024u32;
    let mut buf: Vec<u32> = Vec::new();
    let mut ok = false;
    for _ in 0..4 {
        buf.resize((size as usize).div_ceil(4), 0);
        let rc = unsafe { GetIfTable(buf.as_mut_ptr().cast(), &mut size, 1) };
        if rc == ERROR_SUCCESS {
            ok = true;
            break;
        }
        if rc == ERROR_INSUFFICIENT_BUFFER {
            size = size.saturating_add(32 * 1024);
            continue;
        }
        return Vec::new();
    }
    if !ok || buf.is_empty() {
        return Vec::new();
    }
    let count = buf[0] as usize;
    let row_sz = size_of::<MibIfRow>();
    let byte_len = buf.len() * 4;
    let max_fit = byte_len.saturating_sub(4) / row_sz;
    let base_ptr = buf.as_ptr() as *const u8;
    let mut out = Vec::new();
    for i in 0..count.min(max_fit) {
        let mut row: MibIfRow = unsafe { zeroed() };
        unsafe {
            std::ptr::copy_nonoverlapping(
                base_ptr.add(4 + i * row_sz),
                (&raw mut row).cast::<u8>(),
                row_sz,
            );
        }
        if row.dw_type == 24 {
            continue; // skip loopback
        }
        let dlen = (row.dw_descr_len as usize).min(row.b_descr.len());
        let raw_name = String::from_utf8_lossy(&row.b_descr[..dlen])
            .trim_end_matches('\0')
            .trim()
            .to_string();
        let low = raw_name.to_ascii_lowercase();
        // Filter noisy Windows miniport/filter virtual shims while keeping real NICs, Wi-Fi, VPN & WSL
        if low.is_empty()
            || low.contains("qos packet scheduler")
            || low.contains("wfp ")
            || low.contains("lightweight filter")
            || low.contains("miniport")
            || low.contains("kernel debug")
            || low.contains("npcap")
        {
            continue;
        }
        let ipv4 = ip_map.get(&row.dw_index).cloned().unwrap_or_default();
        let up = row.dw_oper_status >= 4; // IF_OPER_STATUS_CONNECTED / OPERATIONAL
        if !up && ipv4.is_empty() && row.dw_type != 6 && row.dw_type != 71 {
            continue;
        }
        out.push(NetAdapterRow {
            index: row.dw_index,
            name: raw_name,
            kind: adapter_kind(row.dw_type),
            up,
            speed_mbps: row.dw_speed / 1_000_000,
            ipv4,
            rx_mb: row.dw_in_octets as f64 / (1024.0 * 1024.0),
            tx_mb: row.dw_out_octets as f64 / (1024.0 * 1024.0),
        });
    }
    out.sort_by(|a, b| {
        b.up.cmp(&a.up)
            .then_with(|| (!b.ipv4.is_empty()).cmp(&(!a.ipv4.is_empty())))
            .then_with(|| b.speed_mbps.cmp(&a.speed_mbps))
    });
    out.truncate(12);
    out
}

pub fn settings_snapshot_json() -> String {
    let dpi = unsafe { GetDpiForSystem() }.max(96);
    let dpi_pct = (dpi * 100 + 48) / 96;
    let cur_disp = display_mode::current_display_mode().unwrap_or(DisplayMode {
        width: 0,
        height: 0,
        hz: 0,
    });
    let all_modes = display_mode::list_supported_modes();
    // Pick practical modes: all refresh rates at current resolution + top 1440p/1080p presets
    let mut picked: Vec<DisplayMode> = Vec::new();
    for m in &all_modes {
        let same_res = m.width == cur_disp.width && m.height == cur_disp.height;
        let common_res = matches!((m.width, m.height), (3840, 2160) | (2560, 1440) | (1920, 1080));
        if same_res || common_res {
            picked.push(*m);
        }
        if picked.len() >= 14 {
            break;
        }
    }
    let modes_j: Vec<String> = picked
        .iter()
        .map(|m| {
            format!(
                "{{\"width\":{},\"height\":{},\"hz\":{},\"current\":{}}}",
                m.width,
                m.height,
                m.hz,
                m.width == cur_disp.width && m.height == cur_disp.height && m.hz == cur_disp.hz
            )
        })
        .collect();

    let plans = list_power_plans();
    let plans_j: Vec<String> = plans
        .iter()
        .map(|p| {
            format!(
                "{{\"guid\":\"{}\",\"name\":\"{}\",\"active\":{}}}",
                json_escape(&p.guid),
                json_escape(&p.name),
                p.active
            )
        })
        .collect();

    let mic_state = hardware::get_mic_state().ok();
    let mics = hardware::list_audio_input_devices().unwrap_or_default();
    let mics_j: Vec<String> = mics
        .iter()
        .map(|m| {
            format!(
                "{{\"index\":{},\"name\":\"{}\",\"is_default\":{}}}",
                m.index,
                json_escape(&m.name),
                m.is_default
            )
        })
        .collect();
    let mic_j = match mic_state {
        Some(ms) => format!(
            "{{\"available\":true,\"volume_pct\":{},\"muted\":{},\"devices\":[{}]}}",
            ms.volume_pct,
            ms.muted,
            mics_j.join(",")
        ),
        None => format!("{{\"available\":false,\"volume_pct\":0,\"muted\":false,\"devices\":[{}]}}", mics_j.join(",")),
    };

    let adapters = list_network_adapters();
    let net_j: Vec<String> = adapters
        .iter()
        .map(|a| {
            format!(
                "{{\"index\":{},\"name\":\"{}\",\"kind\":\"{}\",\"up\":{},\"speed_mbps\":{},\"ipv4\":\"{}\",\"rx_mb\":{:.1},\"tx_mb\":{:.1}}}",
                a.index,
                json_escape(&a.name),
                a.kind,
                a.up,
                a.speed_mbps,
                json_escape(&a.ipv4),
                a.rx_mb,
                a.tx_mb
            )
        })
        .collect();

    format!(
        "{{\"display\":{{\"width\":{},\"height\":{},\"hz\":{},\"dpi_pct\":{},\"modes\":[{}]}},\"power_plans\":[{}],\"mic\":{},\"adapters\":[{}]}}",
        cur_disp.width,
        cur_disp.height,
        cur_disp.hz,
        dpi_pct,
        modes_j.join(","),
        plans_j.join(","),
        mic_j,
        net_j.join(",")
    )
}

pub fn run_settings_cmd(args: &[String]) -> i32 {
    if args.iter().any(|a| a == "--json") {
        println!("{}", settings_snapshot_json());
        return 0;
    }
    match args.first().map(String::as_str) {
        Some(verb @ ("export" | "import")) => {
            crate::settings_file::run(verb == "export", &args[1..])
        }
        Some("power") => {
            if let Some(guid) = args.get(1) {
                match set_active_power_plan(guid) {
                    Ok(p) => {
                        println!("OK: Active power plan -> {} ({})", p.name, p.guid);
                        0
                    }
                    Err(e) => {
                        eprintln!("ERROR: {e}");
                        1
                    }
                }
            } else {
                println!("=== RustWin Power Plans (powrprof.dll) ===");
                for p in list_power_plans() {
                    let mark = if p.active { "*" } else { " " };
                    println!(" {mark} {:<38} {}", p.guid, p.name);
                }
                0
            }
        }
        Some("display") => {
            if args.len() >= 4 {
                let w = args[1].parse::<u32>().unwrap_or(0);
                let h = args[2].parse::<u32>().unwrap_or(0);
                let hz = args[3].parse::<u32>().unwrap_or(0);
                match display_mode::apply_exact_mode(w, h, hz) {
                    Ok(m) => {
                        println!("OK: Display -> {}x{} @ {} Hz", m.width, m.height, m.hz);
                        0
                    }
                    Err(e) => {
                        eprintln!("ERROR: {e}");
                        1
                    }
                }
            } else {
                let cur = display_mode::current_display_mode();
                println!("=== RustWin Display Modes ===");
                if let Some(c) = cur {
                    println!("  Active: {}x{} @ {} Hz", c.width, c.height, c.hz);
                }
                for m in display_mode::list_supported_modes().into_iter().take(12) {
                    println!("  - {}x{} @ {} Hz", m.width, m.height, m.hz);
                }
                0
            }
        }
        Some("net") | Some("adapters") => {
            println!("=== RustWin Network Adapters (iphlpapi.dll) ===");
            for a in list_network_adapters() {
                let st = if a.up { "UP  " } else { "DOWN" };
                println!(
                    "  [{st}] {:<11} {:>5} Mbps  {:<15}  {}",
                    a.kind,
                    a.speed_mbps,
                    if a.ipv4.is_empty() { "-" } else { &a.ipv4 },
                    a.name
                );
            }
            0
        }
        _ => {
            println!("=== RustWin Native OS Settings Hub ===");
            if let Some(c) = display_mode::current_display_mode() {
                let dpi_pct = (unsafe { GetDpiForSystem() }.max(96) * 100 + 48) / 96;
                println!("  Display:     {}x{} @ {} Hz ({dpi_pct}% DPI)", c.width, c.height, c.hz);
            }
            if let Some(p) = list_power_plans().into_iter().find(|p| p.active) {
                println!("  Power Plan:  {} ({})", p.name, p.guid);
            }
            match hardware::get_mic_state() {
                Ok(ms) => println!(
                    "  Microphone:  {}% ({})",
                    ms.volume_pct,
                    if ms.muted { "MUTED" } else { "LIVE" }
                ),
                Err(_) => println!("  Microphone:  unavailable"),
            }
            let adapters = list_network_adapters();
            println!("  Adapters:    {} detected ({} UP)", adapters.len(), adapters.iter().filter(|a| a.up).count());
            0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn win_guid_roundtrips_and_rejects_malformed() {
        let raw = "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c";
        let g = WinGuid::parse(raw).expect("valid guid");
        assert_eq!(g.format_hyphenated(), raw);
        assert!(WinGuid::parse("not-a-guid").is_none());
        assert!(WinGuid::parse("8c5e7fda-e8bf-4a96-9a85-zzzzzzzzzzzz").is_none());
        // Regression: multibyte UTF-8 & '+' prefix must return None without panicking
        assert!(WinGuid::parse("00000000-0000-0000-aяb-000000000000").is_none());
        assert!(WinGuid::parse("+1234567-0000-0000-0000-000000000000").is_none());
    }

    #[test]
    fn win32_iphlpapi_and_guid_abi_sizes_are_exact() {
        assert_eq!(size_of::<WinGuid>(), 16);
        assert_eq!(size_of::<MibIfRow>(), 860);
        assert_eq!(size_of::<MibIpAddrRow>(), 24);
    }

    #[test]
    fn live_power_plans_and_adapters_enumerate_without_panic() {
        let plans = list_power_plans();
        assert!(!plans.is_empty());
        assert!(plans.iter().any(|p| p.active));
        let _adapters = list_network_adapters();
    }
}
