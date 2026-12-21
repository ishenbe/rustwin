// Licensed under the Apache License, Version 2.0.

//! Pure Win32 NVMe SMART Health, SSD/TRIM Capability, Volume Dirty Bit, and NTFS TRIM Policy
//! Telemetry (`0` external crates, `std`-only, strictly read-only).
//!
//! Strict invariants (Gates G1 & G6):
//! - Zero external crates (`std` only) and zero subprocesses.
//! - Zero process-opening FFI declarations.
//! - Zero hardcoded user or machine paths.
//! - 8-byte aligned `Vec<u64>` buffers for variable-length Win32 `DeviceIoControl` descriptors.
//! - All Win32 `HANDLE` and `HKEY` resources are released via RAII guards on every exit path.
//! - Graceful degradation (`None`) on access denied, non-elevated tokens, or non-NVMe storage.

#![cfg(windows)]

use std::collections::HashMap;
use std::ffi::{OsStr, c_void};
use std::fmt::Write as _;
use std::mem::{offset_of, size_of};
use std::os::windows::ffi::OsStrExt;
use std::ptr::{null, null_mut};

const INVALID_HANDLE_VALUE: isize = -1;
const GENERIC_READ: u32 = 0x8000_0000;
const FILE_SHARE_READ: u32 = 0x0000_0001;
const FILE_SHARE_WRITE: u32 = 0x0000_0002;
const OPEN_EXISTING: u32 = 3;
const DRIVE_FIXED: u32 = 3;
const DRIVE_NO_ROOT_DIR: u32 = 1;

const FILE_DEVICE_DISK: u32 = 0x0000_0007;
const IOCTL_STORAGE_GET_DEVICE_NUMBER: u32 = 0x002D_1080;
const IOCTL_STORAGE_QUERY_PROPERTY: u32 = 0x002D_1400;
const FSCTL_IS_VOLUME_DIRTY: u32 = 0x0009_0078;
const VOLUME_IS_DIRTY: u32 = 0x0000_0001;

const PROPERTY_STANDARD_QUERY: u32 = 0;
const STORAGE_DEVICE_PROPERTY: u32 = 0;
const STORAGE_DEVICE_SEEK_PENALTY_PROPERTY: u32 = 7;
const STORAGE_DEVICE_TRIM_PROPERTY: u32 = 8;
const STORAGE_ADAPTER_PROTOCOL_SPECIFIC_PROPERTY: u32 = 49;
const STORAGE_DEVICE_PROTOCOL_SPECIFIC_PROPERTY: u32 = 50;

const STORAGE_PROTOCOL_TYPE_NVME: u32 = 3;
const NVME_DATA_TYPE_LOG_PAGE: u32 = 2;
const NVME_LOG_PAGE_HEALTH_INFO: u32 = 0x02;
const NVME_NAMESPACE_ALL: u32 = 0xFFFF_FFFF;
const NVME_SMART_LOG_LEN: usize = 512;

const HKEY_LOCAL_MACHINE: isize = -2147483646isize;
const KEY_READ: u32 = 0x0002_0019;
const KEY_WOW64_64KEY: u32 = 0x0100;
const REG_DWORD: u32 = 4;
const ERROR_SUCCESS: u32 = 0;

/// Win32 `STORAGE_DEVICE_NUMBER` (`winioctl.h`, 12 bytes).
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct StorageDeviceNumber {
    device_type: u32,
    device_number: u32,
    partition_number: u32,
}

/// Win32 `STORAGE_PROPERTY_QUERY` (`winioctl.h`, 12 bytes; `AdditionalParameters` at offset 8).
#[repr(C)]
#[derive(Clone, Copy)]
struct StoragePropertyQuery {
    property_id: u32,
    query_type: u32,
    additional_parameters: [u8; 1],
}

/// First 8 bytes of `STORAGE_PROPERTY_QUERY` preceding `AdditionalParameters`.
#[repr(C)]
#[derive(Clone, Copy)]
struct StoragePropertyQueryHeader {
    property_id: u32,
    query_type: u32,
}

/// Win32 `DEVICE_SEEK_PENALTY_DESCRIPTOR` (`winioctl.h`, 12 bytes).
#[repr(C)]
#[derive(Clone, Copy, Default)]
#[allow(dead_code)]
struct DeviceSeekPenaltyDescriptor {
    version: u32,
    size: u32,
    incurs_seek_penalty: u8,
}

/// Win32 `DEVICE_TRIM_DESCRIPTOR` (`winioctl.h`, 12 bytes).
#[repr(C)]
#[derive(Clone, Copy, Default)]
#[allow(dead_code)]
struct DeviceTrimDescriptor {
    version: u32,
    size: u32,
    trim_enabled: u8,
}

/// Win32 `STORAGE_DEVICE_DESCRIPTOR` (`winioctl.h`, 40 bytes fixed header).
#[repr(C)]
#[derive(Clone, Copy, Default)]
#[allow(dead_code)]
struct StorageDeviceDescriptor {
    version: u32,
    size: u32,
    device_type: u8,
    device_type_modifier: u8,
    removable_media: u8,
    command_queueing: u8,
    vendor_id_offset: u32,
    product_id_offset: u32,
    product_revision_offset: u32,
    serial_number_offset: u32,
    bus_type: u32,
    raw_properties_length: u32,
    raw_device_properties: [u8; 1],
}

/// Win32 `STORAGE_PROTOCOL_SPECIFIC_DATA` (`winioctl.h`, 40 bytes).
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct StorageProtocolSpecificData {
    protocol_type: u32,
    data_type: u32,
    protocol_data_request_value: u32,
    protocol_data_request_sub_value: u32,
    protocol_data_offset: u32,
    protocol_data_length: u32,
    fixed_protocol_return_data: u32,
    protocol_data_request_sub_value2: u32,
    protocol_data_request_sub_value3: u32,
    protocol_data_request_sub_value4: u32,
}

/// Input prefix for protocol-specific `IOCTL_STORAGE_QUERY_PROPERTY` (48 bytes).
#[repr(C)]
#[derive(Clone, Copy)]
struct StorageProtocolQueryPrefix {
    header: StoragePropertyQueryHeader,
    protocol_specific_data: StorageProtocolSpecificData,
}

/// Win32 `STORAGE_PROTOCOL_DATA_DESCRIPTOR` (`winioctl.h`, 48 bytes).
#[repr(C)]
#[derive(Clone, Copy, Default)]
#[allow(dead_code)]
struct StorageProtocolDataDescriptor {
    version: u32,
    size: u32,
    protocol_specific_data: StorageProtocolSpecificData,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetLogicalDrives() -> u32;
    fn GetDriveTypeW(lp_root_path_name: *const u16) -> u32;
    fn CreateFileW(
        lp_file_name: *const u16,
        dw_desired_access: u32,
        dw_share_mode: u32,
        lp_security_attributes: *const c_void,
        dw_creation_disposition: u32,
        dw_flags_and_attributes: u32,
        h_template_file: isize,
    ) -> isize;
    fn DeviceIoControl(
        h_device: isize,
        dw_io_control_code: u32,
        lp_in_buffer: *const c_void,
        n_in_buffer_size: u32,
        lp_out_buffer: *mut c_void,
        n_out_buffer_size: u32,
        lp_bytes_returned: *mut u32,
        lp_overlapped: *mut c_void,
    ) -> i32;
    fn CloseHandle(h_object: isize) -> i32;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn RegOpenKeyExW(
        h_key: isize,
        lp_sub_key: *const u16,
        ul_options: u32,
        sam_desired: u32,
        phk_result: *mut isize,
    ) -> u32;
    fn RegQueryValueExW(
        h_key: isize,
        lp_value_name: *const u16,
        lp_reserved: *mut u32,
        lp_type: *mut u32,
        lp_data: *mut u8,
        lpcb_data: *mut u32,
    ) -> u32;
    fn RegCloseKey(h_key: isize) -> u32;
}

struct HandleGuard(isize);

impl Drop for HandleGuard {
    fn drop(&mut self) {
        if self.0 != 0 && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

struct RegKeyGuard(isize);

impl Drop for RegKeyGuard {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }
}

/// Decoded fields from the standard 512-byte NVMe SMART / Health Information Log Page (`0x02`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmeSmartHealth {
    pub critical_warning: u8,
    pub temp_celsius: i32,
    pub available_spare_pct: u8,
    pub available_spare_threshold_pct: u8,
    pub percentage_used: u8,
    pub power_on_hours: u64,
    pub unsafe_shutdowns: u64,
    pub media_errors: u64,
    pub error_log_entries: u64,
}

/// Storage health snapshot for a single Windows logical volume (e.g. `"C:"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumeStorageHealth {
    pub letter: String,
    pub physical_drive: Option<u32>,
    pub partition_number: Option<u32>,
    pub is_ssd: Option<bool>,
    pub trim_supported: Option<bool>,
    pub volume_dirty: Option<bool>,
    pub model: String,
    pub bus_type: String,
    pub smart: Option<NvmeSmartHealth>,
}

/// OS-level NTFS TRIM (`DisableDeleteNotify`) registry policy snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrimPolicyStatus {
    pub ntfs_disable_delete_notify: Option<u32>,
    pub trim_effectively_enabled: bool,
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

fn open_device_handle(device_path: &str, desired_access: u32) -> Option<HandleGuard> {
    let wide = to_wide_nul(device_path);
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            desired_access,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            null(),
            OPEN_EXISTING,
            0,
            0,
        )
    };
    if handle == 0 || handle == INVALID_HANDLE_VALUE {
        None
    } else {
        Some(HandleGuard(handle))
    }
}

fn read_u64_le(buf: &[u8], offset: usize) -> Option<u64> {
    let end = offset.checked_add(8)?;
    let bytes: [u8; 8] = buf.get(offset..end)?.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
}

fn bus_type_name(bus_type: u32) -> &'static str {
    match bus_type {
        0x01 => "SCSI",
        0x02 => "ATAPI",
        0x03 => "ATA",
        0x04 => "1394",
        0x05 => "SSA",
        0x06 => "Fibre",
        0x07 => "USB",
        0x08 => "RAID",
        0x09 => "iSCSI",
        0x0A => "SAS",
        0x0B => "SATA",
        0x0C => "SD",
        0x0D => "MMC",
        0x0E => "Virtual",
        0x0F => "FileBackedVirtual",
        0x10 => "StorageSpaces",
        0x11 => "NVMe",
        0x12 => "SCM",
        0x13 => "UFS",
        0x14 => "NVMe-oF",
        _ => "Unknown",
    }
}

fn extract_ascii_cstr(bytes: &[u8], offset: u32) -> String {
    if offset == 0 || offset == u32::MAX {
        return String::new();
    }
    let start = offset as usize;
    if start >= bytes.len() {
        return String::new();
    }
    let tail = &bytes[start..];
    let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
    let cleaned: String = tail[..end]
        .iter()
        .map(|&b| if b.is_ascii_graphic() || b == b' ' { b as char } else { ' ' })
        .collect();
    cleaned.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn read_hklm_dword(subkey: &str, value_name: &str) -> Option<u32> {
    let sk = to_wide_nul(subkey);
    let vn = to_wide_nul(value_name);
    let mut hkey: isize = 0;
    let open_rc = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            sk.as_ptr(),
            0,
            KEY_READ | KEY_WOW64_64KEY,
            &raw mut hkey,
        )
    };
    if open_rc != ERROR_SUCCESS || hkey == 0 {
        return None;
    }
    let _guard = RegKeyGuard(hkey);
    let mut val_type: u32 = 0;
    let mut val: u32 = 0;
    let mut cb_data: u32 = size_of::<u32>() as u32;
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            vn.as_ptr(),
            null_mut(),
            &raw mut val_type,
            (&raw mut val).cast::<u8>(),
            &raw mut cb_data,
        )
    };
    if rc == ERROR_SUCCESS && val_type == REG_DWORD && cb_data == size_of::<u32>() as u32 {
        Some(val)
    } else {
        None
    }
}

fn query_device_number(handle: isize) -> (Option<u32>, Option<u32>) {
    let mut sdn = StorageDeviceNumber::default();
    let mut returned: u32 = 0;
    let ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_STORAGE_GET_DEVICE_NUMBER,
            null(),
            0,
            (&raw mut sdn).cast::<c_void>(),
            size_of::<StorageDeviceNumber>() as u32,
            &raw mut returned,
            null_mut(),
        )
    } != 0;
    if !ok || (returned as usize) < size_of::<StorageDeviceNumber>() {
        return (None, None);
    }
    let physical_drive = if sdn.device_type == FILE_DEVICE_DISK && sdn.device_number != u32::MAX {
        Some(sdn.device_number)
    } else {
        None
    };
    let partition_number = if sdn.partition_number != u32::MAX {
        Some(sdn.partition_number)
    } else {
        None
    };
    (physical_drive, partition_number)
}

fn query_is_ssd(handle: isize) -> Option<bool> {
    let query = StoragePropertyQuery {
        property_id: STORAGE_DEVICE_SEEK_PENALTY_PROPERTY,
        query_type: PROPERTY_STANDARD_QUERY,
        additional_parameters: [0],
    };
    let mut desc = DeviceSeekPenaltyDescriptor::default();
    let mut returned: u32 = 0;
    let ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_STORAGE_QUERY_PROPERTY,
            (&raw const query).cast::<c_void>(),
            size_of::<StoragePropertyQuery>() as u32,
            (&raw mut desc).cast::<c_void>(),
            size_of::<DeviceSeekPenaltyDescriptor>() as u32,
            &raw mut returned,
            null_mut(),
        )
    } != 0;
    if ok && (returned as usize) >= size_of::<DeviceSeekPenaltyDescriptor>() {
        Some(desc.incurs_seek_penalty == 0)
    } else {
        None
    }
}

fn query_trim_supported(handle: isize) -> Option<bool> {
    let query = StoragePropertyQuery {
        property_id: STORAGE_DEVICE_TRIM_PROPERTY,
        query_type: PROPERTY_STANDARD_QUERY,
        additional_parameters: [0],
    };
    let mut desc = DeviceTrimDescriptor::default();
    let mut returned: u32 = 0;
    let ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_STORAGE_QUERY_PROPERTY,
            (&raw const query).cast::<c_void>(),
            size_of::<StoragePropertyQuery>() as u32,
            (&raw mut desc).cast::<c_void>(),
            size_of::<DeviceTrimDescriptor>() as u32,
            &raw mut returned,
            null_mut(),
        )
    } != 0;
    if ok && (returned as usize) >= size_of::<DeviceTrimDescriptor>() {
        Some(desc.trim_enabled != 0)
    } else {
        None
    }
}

fn query_device_model_and_bus(handle: isize) -> (String, String) {
    let query = StoragePropertyQuery {
        property_id: STORAGE_DEVICE_PROPERTY,
        query_type: PROPERTY_STANDARD_QUERY,
        additional_parameters: [0],
    };
    let mut buf = vec![0u64; 128]; // 1024 bytes, 8-byte aligned
    for attempt in 0..2 {
        let mut returned: u32 = 0;
        let buf_bytes_len = buf.len() * size_of::<u64>();
        let ok = unsafe {
            DeviceIoControl(
                handle,
                IOCTL_STORAGE_QUERY_PROPERTY,
                (&raw const query).cast::<c_void>(),
                size_of::<StoragePropertyQuery>() as u32,
                buf.as_mut_ptr().cast::<c_void>(),
                buf_bytes_len as u32,
                &raw mut returned,
                null_mut(),
            )
        } != 0;
        let valid_len = (returned as usize).min(buf_bytes_len);
        if !ok || valid_len < size_of::<StorageDeviceDescriptor>() {
            return (String::new(), "Unknown".to_string());
        }
        let desc = unsafe { std::ptr::read(buf.as_ptr().cast::<StorageDeviceDescriptor>()) };
        let needed = desc.size as usize;
        if attempt == 0 && needed > buf_bytes_len && needed <= 65_536 {
            buf.resize(needed.div_ceil(size_of::<u64>()), 0);
            continue;
        }
        let bytes = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), valid_len) };
        let vendor = extract_ascii_cstr(bytes, desc.vendor_id_offset);
        let product = extract_ascii_cstr(bytes, desc.product_id_offset);
        let model = match (vendor.is_empty(), product.is_empty()) {
            (false, false) => {
                if product
                    .to_ascii_lowercase()
                    .starts_with(&vendor.to_ascii_lowercase())
                {
                    product
                } else {
                    format!("{vendor} {product}")
                }
            }
            (true, false) => product,
            (false, true) => vendor,
            (true, true) => String::new(),
        };
        let bus_type = bus_type_name(desc.bus_type).to_string();
        return (model, bus_type);
    }
    (String::new(), "Unknown".to_string())
}

fn query_volume_dirty_on_handle(handle: isize) -> Option<bool> {
    let mut flags: u32 = 0;
    let mut returned: u32 = 0;
    let ok = unsafe {
        DeviceIoControl(
            handle,
            FSCTL_IS_VOLUME_DIRTY,
            null(),
            0,
            (&raw mut flags).cast::<c_void>(),
            size_of::<u32>() as u32,
            &raw mut returned,
            null_mut(),
        )
    } != 0;
    if ok && (returned as usize) >= size_of::<u32>() {
        Some((flags & VOLUME_IS_DIRTY) != 0)
    } else {
        None
    }
}

fn query_volume_dirty(volume_dev: &str, zero_access_handle: Option<isize>) -> Option<bool> {
    if let Some(h) = zero_access_handle
        && let Some(dirty) = query_volume_dirty_on_handle(h)
    {
        return Some(dirty);
    }
    let guard = open_device_handle(volume_dev, GENERIC_READ)?;
    query_volume_dirty_on_handle(guard.0)
}

/// Parses the standard 512-byte NVMe SMART / Health Information Log Page (`0x02`) per NVMe Base Spec.
///
/// Rejects slices shorter than 512 bytes or composite temperatures outside `150..=500` Kelvin.
pub fn parse_nvme_smart_log_page(log: &[u8]) -> Option<NvmeSmartHealth> {
    if log.len() < NVME_SMART_LOG_LEN {
        return None;
    }
    let critical_warning = log[0];
    let temp_kelvin = u16::from_le_bytes([log[1], log[2]]);
    if !(150..=500).contains(&temp_kelvin) {
        return None;
    }
    let temp_celsius = i32::from(temp_kelvin) - 273;
    let available_spare_pct = log[3];
    let available_spare_threshold_pct = log[4];
    let percentage_used = log[5];
    let power_on_hours = read_u64_le(log, 128)?;
    let unsafe_shutdowns = read_u64_le(log, 144)?;
    let media_errors = read_u64_le(log, 160)?;
    let error_log_entries = read_u64_le(log, 176)?;

    Some(NvmeSmartHealth {
        critical_warning,
        temp_celsius,
        available_spare_pct,
        available_spare_threshold_pct,
        percentage_used,
        power_on_hours,
        unsafe_shutdowns,
        media_errors,
        error_log_entries,
    })
}

/// Queries the NVMe SMART / Health Information Log Page (`0x02`) for `\\.\PhysicalDrive{disk_index}`.
///
/// Opens with `GENERIC_READ` first and falls back to `desired_access = 0` (which Windows 10/11
/// `stornvme.sys` permits for read-only health log queries even without elevation). Tries
/// `StorageAdapterProtocolSpecificProperty (49)` first and falls back to
/// `StorageDeviceProtocolSpecificProperty (50)`, probing `ProtocolDataRequestSubValue = 0` and
/// retrying with `NVME_NAMESPACE_ALL (0xFFFF_FFFF)` for stricter Windows 10 `stornvme.sys`
/// controllers. Returns `None` cleanly on access denied, non-NVMe drives, or unsupported controllers.
pub fn query_nvme_smart_for_physical_drive(disk_index: u32) -> Option<NvmeSmartHealth> {
    let dev_path = format!(r"\\.\PhysicalDrive{disk_index}");
    let handle = open_device_handle(&dev_path, GENERIC_READ)
        .or_else(|| open_device_handle(&dev_path, 0))?;

    let total_bytes = size_of::<StorageProtocolQueryPrefix>() + NVME_SMART_LOG_LEN;
    let qwords = total_bytes.div_ceil(size_of::<u64>());
    let mut in_buf = vec![0u64; qwords];
    let mut out_buf = vec![0u64; qwords];
    let buf_bytes_len = qwords * size_of::<u64>();
    let proto_base = offset_of!(StorageProtocolDataDescriptor, protocol_specific_data);

    for property_id in [
        STORAGE_ADAPTER_PROTOCOL_SPECIFIC_PROPERTY,
        STORAGE_DEVICE_PROTOCOL_SPECIFIC_PROPERTY,
    ] {
        for sub_value in [0u32, NVME_NAMESPACE_ALL] {
            in_buf.fill(0);
            out_buf.fill(0);

            let prefix = StorageProtocolQueryPrefix {
                header: StoragePropertyQueryHeader {
                    property_id,
                    query_type: PROPERTY_STANDARD_QUERY,
                },
                protocol_specific_data: StorageProtocolSpecificData {
                    protocol_type: STORAGE_PROTOCOL_TYPE_NVME,
                    data_type: NVME_DATA_TYPE_LOG_PAGE,
                    protocol_data_request_value: NVME_LOG_PAGE_HEALTH_INFO,
                    protocol_data_request_sub_value: sub_value,
                    protocol_data_offset: size_of::<StorageProtocolSpecificData>() as u32,
                    protocol_data_length: NVME_SMART_LOG_LEN as u32,
                    fixed_protocol_return_data: 0,
                    protocol_data_request_sub_value2: 0,
                    protocol_data_request_sub_value3: 0,
                    protocol_data_request_sub_value4: 0,
                },
            };
            unsafe {
                std::ptr::write(in_buf.as_mut_ptr().cast::<StorageProtocolQueryPrefix>(), prefix);
            }

            let mut returned: u32 = 0;
            let ok = unsafe {
                DeviceIoControl(
                    handle.0,
                    IOCTL_STORAGE_QUERY_PROPERTY,
                    in_buf.as_ptr().cast::<c_void>(),
                    buf_bytes_len as u32,
                    out_buf.as_mut_ptr().cast::<c_void>(),
                    buf_bytes_len as u32,
                    &raw mut returned,
                    null_mut(),
                )
            } != 0;

            let returned_len = returned as usize;
            if !ok
                || returned_len < size_of::<StorageProtocolDataDescriptor>()
                || returned_len > buf_bytes_len
            {
                continue;
            }

            let desc =
                unsafe { std::ptr::read(out_buf.as_ptr().cast::<StorageProtocolDataDescriptor>()) };
            let out_proto = desc.protocol_specific_data;
            if out_proto.protocol_type != STORAGE_PROTOCOL_TYPE_NVME
                || out_proto.data_type != NVME_DATA_TYPE_LOG_PAGE
            {
                continue;
            }
            let data_offset = out_proto.protocol_data_offset as usize;
            let data_len = out_proto.protocol_data_length as usize;
            if data_offset < size_of::<StorageProtocolSpecificData>()
                || data_len < NVME_SMART_LOG_LEN
            {
                continue;
            }
            let Some(payload_start) = proto_base.checked_add(data_offset) else {
                continue;
            };
            let Some(payload_end) = payload_start.checked_add(data_len) else {
                continue;
            };
            if payload_end > returned_len {
                continue;
            }

            let out_bytes =
                unsafe { std::slice::from_raw_parts(out_buf.as_ptr().cast::<u8>(), returned_len) };
            if let Some(health) = parse_nvme_smart_log_page(&out_bytes[payload_start..payload_end])
            {
                return Some(health);
            }
        }
    }

    None
}

/// Reads the OS-wide NTFS TRIM policy (`NtfsDisableDeleteNotify` / `DisableDeleteNotify`)
/// from `HKLM\SYSTEM\CurrentControlSet\Control\FileSystem` (read-only).
pub fn query_trim_policy() -> TrimPolicyStatus {
    const SUBKEY: &str = r"SYSTEM\CurrentControlSet\Control\FileSystem";
    let val = read_hklm_dword(SUBKEY, "NtfsDisableDeleteNotify")
        .or_else(|| read_hklm_dword(SUBKEY, "DisableDeleteNotify"));
    let trim_effectively_enabled = matches!(val, None | Some(0));
    TrimPolicyStatus {
        ntfs_disable_delete_notify: val,
        trim_effectively_enabled,
    }
}

fn query_drive_type(upper_letter: char) -> u32 {
    let root = format!("{upper_letter}:\\");
    let wide = to_wide_nul(&root);
    unsafe { GetDriveTypeW(wide.as_ptr()) }
}

fn query_volume_health_with_cache(
    upper_letter: char,
    smart_cache: &mut HashMap<u32, Option<NvmeSmartHealth>>,
) -> VolumeStorageHealth {
    let letter = format!("{upper_letter}:");
    let dev_path = format!(r"\\.\{upper_letter}:");
    let zero_handle = open_device_handle(&dev_path, 0);

    let (physical_drive, partition_number, is_ssd, trim_supported, model, bus_type) =
        if let Some(ref guard) = zero_handle {
            let (phys, part) = query_device_number(guard.0);
            let ssd = query_is_ssd(guard.0);
            let trim = query_trim_supported(guard.0);
            let (mdl, bus) = query_device_model_and_bus(guard.0);
            (phys, part, ssd, trim, mdl, bus)
        } else {
            (None, None, None, None, String::new(), "Unknown".to_string())
        };

    let volume_dirty = query_volume_dirty(&dev_path, zero_handle.as_ref().map(|g| g.0));

    let smart = physical_drive.and_then(|disk_idx| {
        *smart_cache
            .entry(disk_idx)
            .or_insert_with(|| query_nvme_smart_for_physical_drive(disk_idx))
    });

    VolumeStorageHealth {
        letter,
        physical_drive,
        partition_number,
        is_ssd,
        trim_supported,
        volume_dirty,
        model,
        bus_type,
        smart,
    }
}

/// Queries storage health metadata and NVMe SMART telemetry for a single volume letter (e.g. `'C'`).
///
/// Returns `None` if `letter` is not an ASCII alphabetic character or does not map to a present drive.
pub fn query_volume_health(letter: char) -> Option<VolumeStorageHealth> {
    if !letter.is_ascii_alphabetic() {
        return None;
    }
    let upper = letter.to_ascii_uppercase();
    let drive_type = query_drive_type(upper);
    if drive_type <= DRIVE_NO_ROOT_DIR {
        return None;
    }
    let mut cache = HashMap::new();
    Some(query_volume_health_with_cache(upper, &mut cache))
}

/// Queries all fixed logical volumes and the system NTFS TRIM policy.
///
/// NVMe SMART queries are deduplicated per physical drive index so multiple partitions on the
/// same disk only execute one physical-drive SMART IOCTL.
pub fn query_all_fixed_volumes_health() -> (Vec<VolumeStorageHealth>, TrimPolicyStatus) {
    let mask = unsafe { GetLogicalDrives() };
    let mut smart_cache: HashMap<u32, Option<NvmeSmartHealth>> = HashMap::new();
    let mut volumes = Vec::new();

    for bit in 0..26u32 {
        if (mask & (1u32 << bit)) == 0 {
            continue;
        }
        let letter = (b'A' + bit as u8) as char;
        if query_drive_type(letter) != DRIVE_FIXED {
            continue;
        }
        volumes.push(query_volume_health_with_cache(letter, &mut smart_cache));
    }

    let trim_policy = query_trim_policy();
    (volumes, trim_policy)
}

/// Formats a concise plain-text health report for fixed volumes and OS TRIM policy.
pub fn format_health_report_text(vols: &[VolumeStorageHealth], trim: &TrimPolicyStatus) -> String {
    let mut out = String::new();
    let policy_state = if trim.trim_effectively_enabled {
        "ENABLED"
    } else {
        "DISABLED"
    };
    let raw_val = match trim.ntfs_disable_delete_notify {
        Some(v) => v.to_string(),
        None => "unset (OS default=0)".to_string(),
    };
    let _ = writeln!(
        out,
        "NTFS TRIM Policy: {policy_state} (NtfsDisableDeleteNotify={raw_val})"
    );

    if vols.is_empty() {
        let _ = writeln!(out, "No fixed volumes detected.");
        return out;
    }

    for v in vols {
        let model = if v.model.is_empty() {
            "Unknown"
        } else {
            v.model.as_str()
        };
        let media = match v.is_ssd {
            Some(true) => "SSD",
            Some(false) => "HDD",
            None => "Unknown",
        };
        let trim_cap = match v.trim_supported {
            Some(true) => "yes",
            Some(false) => "no",
            None => "unknown",
        };
        let dirty = match v.volume_dirty {
            Some(true) => "DIRTY",
            Some(false) => "clean",
            None => "unknown",
        };
        let disk_str = match (v.physical_drive, v.partition_number) {
            (Some(d), Some(p)) => format!("PhysicalDrive{d} Part{p}"),
            (Some(d), None) => format!("PhysicalDrive{d}"),
            (None, _) => "PhysicalDrive?".to_string(),
        };
        let _ = writeln!(
            out,
            "{} [{}] {} ({}, {}, TRIM={}, dirty={})",
            v.letter, disk_str, model, v.bus_type, media, trim_cap, dirty
        );
        if let Some(s) = v.smart {
            let _ = writeln!(
                out,
                "   NVMe SMART: temp={}C, wear={}%, spare={}% (thresh {}%), power_on={}h, unsafe_shutdowns={}, media_errors={}, error_log={}, crit_warn=0x{:02X}",
                s.temp_celsius,
                s.percentage_used,
                s.available_spare_pct,
                s.available_spare_threshold_pct,
                s.power_on_hours,
                s.unsafe_shutdowns,
                s.media_errors,
                s.error_log_entries,
                s.critical_warning
            );
        } else {
            let _ = writeln!(
                out,
                "   NVMe SMART: unavailable (non-NVMe or requires elevation)"
            );
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_nvme_smart_log_page_decodes_nvme_spec_offsets() {
        let mut raw = [0u8; NVME_SMART_LOG_LEN];
        raw[0] = 0x04; // critical_warning
        let kelvin: u16 = 42 + 273; // 315 K -> 42 C
        raw[1..3].copy_from_slice(&kelvin.to_le_bytes());
        raw[3] = 100; // available_spare_pct
        raw[4] = 10; // available_spare_threshold_pct
        raw[5] = 3; // percentage_used (wear %)
        raw[128..136].copy_from_slice(&12_345u64.to_le_bytes()); // power_on_hours
        raw[144..152].copy_from_slice(&17u64.to_le_bytes()); // unsafe_shutdowns
        raw[160..168].copy_from_slice(&2u64.to_le_bytes()); // media_errors
        raw[176..184].copy_from_slice(&9u64.to_le_bytes()); // error_log_entries

        let parsed = parse_nvme_smart_log_page(&raw).expect("valid 512-byte SMART log");
        assert_eq!(parsed.critical_warning, 0x04);
        assert_eq!(parsed.temp_celsius, 42);
        assert_eq!(parsed.available_spare_pct, 100);
        assert_eq!(parsed.available_spare_threshold_pct, 10);
        assert_eq!(parsed.percentage_used, 3);
        assert_eq!(parsed.power_on_hours, 12_345);
        assert_eq!(parsed.unsafe_shutdowns, 17);
        assert_eq!(parsed.media_errors, 2);
        assert_eq!(parsed.error_log_entries, 9);

        // Short buffers must be rejected.
        assert!(parse_nvme_smart_log_page(&[]).is_none());
        assert!(parse_nvme_smart_log_page(&raw[..511]).is_none());

        // Out-of-range Kelvin temperatures must be rejected.
        let mut cold = raw;
        cold[1..3].copy_from_slice(&149u16.to_le_bytes());
        assert!(parse_nvme_smart_log_page(&cold).is_none());

        let mut zero_k = raw;
        zero_k[1..3].copy_from_slice(&0u16.to_le_bytes());
        assert!(parse_nvme_smart_log_page(&zero_k).is_none());

        let mut hot = raw;
        hot[1..3].copy_from_slice(&501u16.to_le_bytes());
        assert!(parse_nvme_smart_log_page(&hot).is_none());

        // Boundary Kelvin values (150 K and 500 K) are accepted.
        let mut min_k = raw;
        min_k[1..3].copy_from_slice(&150u16.to_le_bytes());
        assert_eq!(parse_nvme_smart_log_page(&min_k).unwrap().temp_celsius, -123);

        let mut max_k = raw;
        max_k[1..3].copy_from_slice(&500u16.to_le_bytes());
        assert_eq!(parse_nvme_smart_log_page(&max_k).unwrap().temp_celsius, 227);
    }

    #[test]
    fn storage_structs_match_win64_abi() {
        assert_eq!(size_of::<StorageDeviceNumber>(), 12);
        assert_eq!(size_of::<StoragePropertyQuery>(), 12);
        assert_eq!(size_of::<StoragePropertyQueryHeader>(), 8);
        assert_eq!(size_of::<DeviceSeekPenaltyDescriptor>(), 12);
        assert_eq!(size_of::<DeviceTrimDescriptor>(), 12);
        assert_eq!(size_of::<StorageDeviceDescriptor>(), 40);
        assert_eq!(size_of::<StorageProtocolSpecificData>(), 40);
        assert_eq!(size_of::<StorageProtocolQueryPrefix>(), 48);
        assert_eq!(size_of::<StorageProtocolDataDescriptor>(), 48);

        assert_eq!(offset_of!(StoragePropertyQuery, additional_parameters), 8);
        assert_eq!(offset_of!(StorageDeviceDescriptor, vendor_id_offset), 12);
        assert_eq!(offset_of!(StorageDeviceDescriptor, product_id_offset), 16);
        assert_eq!(offset_of!(StorageDeviceDescriptor, bus_type), 28);
        assert_eq!(
            offset_of!(StorageProtocolDataDescriptor, protocol_specific_data),
            8
        );
    }

    #[test]
    fn live_query_fixed_volumes_and_trim_policy_does_not_panic() {
        let (vols, trim) = query_all_fixed_volumes_health();
        assert!(!vols.is_empty(), "expected at least one fixed volume");

        for v in &vols {
            assert_eq!(v.letter.len(), 2);
            assert!(v.letter.ends_with(':'));
            assert!(!v.bus_type.is_empty());
            if let Some(s) = v.smart {
                assert!((-123..=227).contains(&s.temp_celsius));
            }
        }

        // Single-volume query agrees with the first discovered fixed volume.
        let first_char = vols[0].letter.chars().next().unwrap();
        let single = query_volume_health(first_char).expect("existing fixed volume");
        assert_eq!(single.letter, vols[0].letter);
        assert_eq!(single.physical_drive, vols[0].physical_drive);
        assert_eq!(single.bus_type, vols[0].bus_type);
        assert!(query_volume_health('!').is_none());

        let report = format_health_report_text(&vols, &trim);
        assert!(report.contains("NTFS TRIM Policy:"));
        assert!(report.contains(&vols[0].letter));
    }
}
