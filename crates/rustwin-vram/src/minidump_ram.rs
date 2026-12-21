// Licensed under the Apache License, Version 2.0.

//! Pure-Rust Windows BSOD Minidump (`MDMP`) Binary Parser, Native RAMMap Memory Composition,
//! and Audited Safe Working-Set Trim (`std`-only, 0 external crates, 0 subprocesses).
//!
//! Strict invariants (Gates G1 & G6):
//! - Zero external crates (`std` only) and zero subprocesses.
//! - Zero raw process-opening FFI declarations: process handles are acquired exclusively via
//!   `crate::gpu_prio::audited_open_process(...)` and closed via RAII `Drop` guards.
//! - Every dynamic DLL load uses `LoadLibraryExW(..., 0, LOAD_LIBRARY_SEARCH_SYSTEM32)` with
//!   RAII `FreeLibrary` release on `Drop`.
//! - Zero hardcoded user, drive, or machine paths (`%SystemRoot%\Minidump` is resolved via
//!   `GetSystemWindowsDirectoryW` and validated with `crate::paths::has_no_reparse_in_chain`).
//! - Bounds-checked pure-Rust `MDMP` parser with zero unsafe pointer casts and zero panics on
//!   truncated or malformed crash dump inputs.

#![cfg(windows)]

use std::collections::HashMap;
use std::ffi::{OsStr, OsString, c_void};
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::Read;
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::json_escape;
use crate::paths::has_no_reparse_in_chain;

// ---------------------------------------------------------------------------
// Win32 / Minidump constants & FFI
// ---------------------------------------------------------------------------

const INVALID_HANDLE_VALUE: isize = -1;
const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

const PROCESS_SET_QUOTA: u32 = 0x0100;
const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

const BYTES_PER_MIB: f64 = 1024.0 * 1024.0;
const DEFAULT_MIN_TRIM_WS_MIB: f64 = 40.0;

// Official Windows SDK `minidumpapiset.h` (`#include <pshpack4.h>`) binary layout constants:
const MINIDUMP_MAGIC: &[u8; 4] = b"MDMP";
const MINIDUMP_HEADER_SIZE: usize = 32;
const MINIDUMP_DIRECTORY_SIZE: usize = 12;
const MINIDUMP_MODULE_SIZE: usize = 108;

// Official Windows x64 kernel crash dump (`DUMP_HEADER64`, `ntdddump.h`) binary layout constants:
// Real `%SystemRoot%\Minidump\*.dmp` kernel BSOD dumps on Windows 10 & Windows 11 start with
// Signature `"PAGE"` (+0x00) + ValidDump `"DU64"` (+0x04).
const PAGEDU64_MAGIC: &[u8; 8] = b"PAGEDU64";
const PAGEDU64_MIN_HEADER_SIZE: usize = 0x100;
const PAGEDU64_MAJOR_VERSION_OFFSET: usize = 0x08;
const PAGEDU64_MINOR_BUILD_OFFSET: usize = 0x0C;
const PAGEDU64_BUGCHECK_CODE_OFFSET: usize = 0x38;
const PAGEDU64_PARAM1_OFFSET: usize = 0x40;
const PAGEDU64_EXCEPTION_ADDR_OFFSET: usize = 0xF10;
const PAGEDU64_SYSTEM_TIME_OFFSET: usize = 0xFA8;
const FILETIME_UNIX_EPOCH_TICKS: u64 = 116_444_736_000_000_000;
const TICKS_PER_SECOND: u64 = 10_000_000;
// `MINIDUMP_MODULE` (`#pragma pack(4)`):
//   +0  BaseOfImage:   u64
//   +8  SizeOfImage:   u32
//   +12 CheckSum:      u32
//   +16 TimeDateStamp: u32
//   +20 ModuleNameRva: u32
//   +24 VersionInfo:   VS_FIXEDFILEINFO (52 bytes)
//   +76 CvRecord:      MINIDUMP_LOCATION_DESCRIPTOR (8 bytes)
//   +84 MiscRecord:    MINIDUMP_LOCATION_DESCRIPTOR (8 bytes)
//   +92 Reserved0:     u64
//  +100 Reserved1:     u64
const MINIDUMP_MODULE_BASE_OFFSET: usize = 0;
const MINIDUMP_MODULE_SIZE_OFFSET: usize = 8;
const MINIDUMP_MODULE_NAME_RVA_OFFSET: usize = 20;

const STREAM_TYPE_MODULE_LIST: u32 = 4;
const STREAM_TYPE_EXCEPTION: u32 = 6;
const STREAM_TYPE_SYSTEM_INFO: u32 = 7;

const MAX_MINIDUMP_STREAMS: u32 = 4096;
const MAX_MINIDUMP_MODULES: u32 = 4096;
const MAX_MINIDUMP_STRING_BYTES: usize = 65_536;
const MAX_MINIDUMP_READ_BYTES: u64 = 4 * 1024 * 1024;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LoadLibraryExW(lp_lib_file_name: *const u16, h_file: isize, dw_flags: u32) -> isize;
    fn FreeLibrary(h_lib_module: isize) -> i32;
    fn GetProcAddress(h_module: isize, lp_proc_name: *const u8) -> *const c_void;
    fn CloseHandle(h_object: isize) -> i32;
    fn GetSystemWindowsDirectoryW(lp_buffer: *mut u16, u_size: u32) -> u32;
}

/// Exact Win32 `PERFORMANCE_INFORMATION` (`psapi.h`, 104 bytes on x64).
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct PerformanceInformation {
    cb: u32,
    commit_total: usize,
    commit_limit: usize,
    commit_peak: usize,
    physical_total: usize,
    physical_available: usize,
    system_cache: usize,
    kernel_total: usize,
    kernel_paged: usize,
    kernel_nonpaged: usize,
    page_size: usize,
    handle_count: u32,
    process_count: u32,
    thread_count: u32,
}

type FnGetPerformanceInfo =
    unsafe extern "system" fn(p_performance_information: *mut PerformanceInformation, cb: u32) -> i32;
type FnEmptyWorkingSet = unsafe extern "system" fn(h_process: isize) -> i32;

/// RAII wrapper around a dynamically loaded System32 DLL handle (`FreeLibrary` on `Drop`).
struct ModuleHandle(isize);

impl ModuleHandle {
    fn load_system32(dll_name: &str) -> Option<Self> {
        let wide: Vec<u16> = OsStr::new(dll_name).encode_wide().chain(Some(0)).collect();
        // SAFETY: `wide` is NUL-terminated UTF-16 and `LOAD_LIBRARY_SEARCH_SYSTEM32` pins search to System32.
        let h = unsafe { LoadLibraryExW(wide.as_ptr(), 0, LOAD_LIBRARY_SEARCH_SYSTEM32) };
        if h == 0 { None } else { Some(Self(h)) }
    }

    fn proc_addr(&self, symbol_nul: &[u8]) -> Option<*const c_void> {
        debug_assert!(symbol_nul.last() == Some(&0));
        // SAFETY: `self.0` is a live module handle and `symbol_nul` is NUL-terminated ASCII.
        let ptr = unsafe { GetProcAddress(self.0, symbol_nul.as_ptr()) };
        if ptr.is_null() { None } else { Some(ptr) }
    }
}

impl Drop for ModuleHandle {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: Valid module handle returned by `LoadLibraryExW`.
            unsafe {
                let _ = FreeLibrary(self.0);
            }
            self.0 = 0;
        }
    }
}

/// RAII wrapper around an audited process handle (`CloseHandle` on `Drop`).
struct ProcessHandle(isize);

impl ProcessHandle {
    fn open_audited(access: u32, pid: u32) -> Option<Self> {
        let h = crate::gpu_prio::audited_open_process(access, pid, None);
        if h == 0 || h == INVALID_HANDLE_VALUE {
            None
        } else {
            Some(Self(h))
        }
    }
}

impl Drop for ProcessHandle {
    fn drop(&mut self) {
        if self.0 != 0 && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: Valid process handle acquired via `audited_open_process`.
            unsafe {
                let _ = CloseHandle(self.0);
            }
            self.0 = 0;
        }
    }
}

// ---------------------------------------------------------------------------
// Part 1: Pure-Rust Windows BSOD Minidump (`MDMP`) Binary Parser
// ---------------------------------------------------------------------------

/// Parsed summary of a Windows crash minidump (`MDMP`) or kernel triage dump (`PAGEDU64`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MinidumpReport {
    pub file_name: String,
    pub file_size_bytes: u64,
    pub timestamp_unix: u32,
    pub os_major: u32,
    pub os_minor: u32,
    pub os_build: u32,
    pub exception_code: u32,
    pub exception_address: u64,
    /// `DUMP_HEADER64.BugCheckParameter1` for kernel `PAGEDU64` dumps (`None` for user-mode `MDMP`).
    /// Never conflated with `exception_address` because Parameter 1 is bugcheck-code specific.
    pub bugcheck_param1: Option<u64>,
    pub faulting_module: Option<String>,
    pub bugcheck_name: String,
    pub explanation_ru: String,
    pub explanation_en: String,
    pub module_count: usize,
}

/// Full scan report for `%SystemRoot%\Minidump`, preserving honest counts of dump files
/// (or the minidump directory itself) that could not be opened due to `PermissionDenied`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MinidumpScanReport {
    pub dumps: Vec<MinidumpReport>,
    pub access_denied_count: usize,
    pub dir_access_denied: bool,
}

/// Decodes the top 25 Windows 11 bugcheck (BSOD) & NTSTATUS exception codes into
/// `(SYMBOLIC_NAME, explanation_ru, explanation_en)`.
pub fn decode_bugcheck_code(code: u32) -> (&'static str, &'static str, &'static str) {
    match code {
        0x0000_000A => (
            "IRQL_NOT_LESS_OR_EQUAL",
            "Драйвер режима ядра обратился к выгружаемой или неверной памяти на слишком высоком IRQL.",
            "A kernel-mode driver accessed pageable or invalid memory at an overly high IRQL.",
        ),
        0x0000_001A => (
            "MEMORY_MANAGEMENT",
            "Критическая ошибка управления памятью Windows (часто указывает на дефектную ОЗУ, нестабильный XMP/EXPO или драйвер).",
            "Severe Windows memory management error (often indicates faulty RAM, unstable XMP/EXPO, or a driver bug).",
        ),
        0x0000_001E => (
            "KMODE_EXCEPTION_NOT_HANDLED",
            "Необработанное исключение в коде или драйвере режима ядра.",
            "A kernel-mode program or driver generated an exception that the error handler did not catch.",
        ),
        0x0000_0024 => (
            "NTFS_FILE_SYSTEM",
            "Сбой в драйвере файловой системы NTFS (повреждение тома, сбой диска или драйвера хранилища).",
            "A problem occurred in ntfs.sys (volume corruption, failing storage media, or storage driver issue).",
        ),
        0x0000_003B => (
            "SYSTEM_SERVICE_EXCEPTION",
            "Исключение при выполнении системного вызова ядра (часто графический драйвер или оверлей).",
            "An exception occurred while executing a kernel system service routine (often GPU driver or overlay).",
        ),
        0x0000_0050 => (
            "PAGE_FAULT_IN_NONPAGED_AREA",
            "Обращение к недействительной системной памяти в невыгружаемой области (драйвер, фильтр антивируса или ОЗУ).",
            "Invalid system memory was referenced in a nonpaged area (faulty driver, antivirus filter, or defective RAM).",
        ),
        0x0000_007A => (
            "KERNEL_DATA_INPAGE_ERROR",
            "Не удалось подгрузить страницу данных ядра из файла подкачки в ОЗУ (сбой SSD/NVMe, кабеля или контроллера).",
            "Requested kernel data page could not be read from the paging file into memory (failing SSD/NVMe or storage controller).",
        ),
        0x0000_007E => (
            "SYSTEM_THREAD_EXCEPTION_NOT_HANDLED",
            "Системный поток ядра вызвал необработанное исключение (часто несовместимый драйвер или прошивка).",
            "A system thread generated an exception that the error handler did not catch (often an incompatible driver or firmware).",
        ),
        0x0000_009F => (
            "DRIVER_POWER_STATE_FAILURE",
            "Драйвер оказался в несогласованном состоянии питания (зависание при сне, пробуждении или переключении PCIe/GPU).",
            "A driver is in an inconsistent or invalid power state (hang during sleep, resume, or PCIe/GPU power transition).",
        ),
        0x0000_00C2 => (
            "BAD_POOL_CALLER",
            "Поток ядра выполнил некорректный запрос к пулу памяти (двойное освобождение или битый указатель драйвера).",
            "The current kernel thread made a bad memory pool request (double free or corrupted pointer from a driver).",
        ),
        0x0000_00D1 => (
            "DRIVER_IRQL_NOT_LESS_OR_EQUAL",
            "Драйвер ядра обратился к выгружаемой памяти на повышенном IRQL (чаще всего сетевой, аудио или видеодрайвер).",
            "A kernel-mode driver attempted to access pageable memory at a process IRQL that was too high (often network, audio, or GPU driver).",
        ),
        0x0000_00EF => (
            "CRITICAL_PROCESS_DIED",
            "Критически важный системный процесс (csrss, wininit или lsass) неожиданно завершился.",
            "A critical Windows system process (such as csrss, wininit, or lsass) unexpectedly terminated.",
        ),
        0x0000_0101 => (
            "CLOCK_WATCHDOG_TIMEOUT",
            "Ожидаемое прерывание таймера на вторичном ядре CPU не получено (зависание процессора, разгон или андервольт).",
            "An expected clock interrupt on a secondary CPU core was not received in time (CPU hang or unstable overclock/undervolt).",
        ),
        0x0000_0109 => (
            "CRITICAL_STRUCTURE_CORRUPTION",
            "Ядро обнаружило повреждение критического кода или структуры данных (PatchGuard: драйвер, античит или битая ОЗУ).",
            "The kernel detected corruption of critical kernel code or data structures (faulty driver, anti-cheat, or defective RAM).",
        ),
        0x0000_0113 => (
            "VIDEO_DXGKRNL_FATAL_ERROR",
            "Критическая ошибка подсистемы DirectX Graphics Kernel (dxgkrnl.sys) при взаимодействии с видеодрайвером.",
            "The Microsoft DirectX Graphics Kernel subsystem (dxgkrnl.sys) detected a fatal violation in GPU driver state.",
        ),
        0x0000_0116 => (
            "VIDEO_TDR_FAILURE",
            "Видеодрайвер (например nvlddmkm.sys) перестал отвечать и не смог восстановиться после сброса TDR.",
            "Attempt to reset the display driver (e.g. nvlddmkm.sys) and recover from a GPU timeout (TDR) failed.",
        ),
        0x0000_0119 => (
            "VIDEO_SCHEDULER_INTERNAL_ERROR",
            "Планировщик видеокарты (WDDM Video Scheduler) зафиксировал фатальное нарушение очереди команд GPU.",
            "The WDDM video scheduler detected a fatal violation in GPU command queue submission or synchronization.",
        ),
        0x0000_0124 => (
            "WHEA_UNCORRECTABLE_ERROR",
            "Неисправимая аппаратная ошибка (CPU, кэш, PCIe, VRM или ОЗУ), зафиксированная подсистемой WHEA.",
            "A fatal uncorrectable hardware error (CPU, cache, PCIe, VRM, or memory) occurred and was reported by WHEA.",
        ),
        0x0000_0133 => (
            "DPC_WATCHDOG_VIOLATION",
            "Отложенный вызов процедуры (DPC) драйвера выполнялся слишком долго (часто NVMe, Wi-Fi, аудио или видеодрайвер).",
            "The DPC watchdog detected a long-running DPC or prolonged elevated IRQL (often NVMe, Wi-Fi, audio, or GPU driver).",
        ),
        0x0000_0139 => (
            "KERNEL_SECURITY_CHECK_FAILURE",
            "Ядро обнаружило повреждение критической структуры безопасности (переполнение буфера, список или стек).",
            "The kernel detected corruption of a critical security data structure (buffer overrun, corrupted list entry, or stack cookie failure).",
        ),
        0x0000_0154 => (
            "UNEXPECTED_STORE_EXCEPTION",
            "Компонент сжатой памяти и системного хранилища поймал неожиданное исключение (часто сбой SSD/NVMe или ОЗУ).",
            "The kernel memory compression store caught an unexpected exception (often failing SSD/NVMe or RAM).",
        ),
        0x0002_0001 => (
            "HYPERVISOR_ERROR",
            "Гипервизор Windows (Hyper-V / VBS / WSL2) столкнулся с фатальной ошибкой.",
            "The Windows hypervisor (Hyper-V / VBS / WSL2) encountered a fatal error.",
        ),
        0xC000_0005 => (
            "STATUS_ACCESS_VIOLATION",
            "Нарушение прав доступа к памяти (чтение или запись по недействительному или защищённому адресу).",
            "Memory access violation: instruction attempted to read or write an invalid or protected memory address.",
        ),
        0xC000_0006 => (
            "STATUS_IN_PAGE_ERROR",
            "Ошибка подгрузки страницы из образа или файла подкачки (повреждённый файл или сбой диска).",
            "In-page I/O error while faulting in a memory page from an executable or pagefile (corrupt file or failing disk).",
        ),
        0xC000_0409 => (
            "STATUS_STACK_BUFFER_OVERRUN",
            "Аварийное завершение fail-fast из-за переполнения стекового буфера или нарушения проверки /GS.",
            "Fail-fast exception triggered by a stack buffer overrun or security cookie check failure (/GS).",
        ),
        _ => (
            "UNKNOWN_BUGCHECK",
            "Неизвестный код остановки или исключения Windows (проверьте модуль сбоя и журнал событий).",
            "Unknown Windows bugcheck or NTSTATUS exception code (inspect the faulting module and event log).",
        ),
    }
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let s = bytes.get(offset..end)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64_le(bytes: &[u8], offset: usize) -> Option<u64> {
    let end = offset.checked_add(8)?;
    let s = bytes.get(offset..end)?;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn read_minidump_string(bytes: &[u8], rva: usize) -> Option<String> {
    if rva < MINIDUMP_HEADER_SIZE {
        return None;
    }
    let byte_len = read_u32_le(bytes, rva)? as usize;
    if byte_len == 0 || byte_len > MAX_MINIDUMP_STRING_BYTES || !byte_len.is_multiple_of(2) {
        return None;
    }
    let data_start = rva.checked_add(4)?;
    let data_end = data_start.checked_add(byte_len)?;
    let raw = bytes.get(data_start..data_end)?;
    let units: Vec<u16> = raw
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    let decoded = String::from_utf16_lossy(&units);
    let trimmed = decoded.trim_end_matches('\0').trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn extract_module_basename(full_path: &str) -> Option<String> {
    let base = full_path
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(full_path)
        .trim();
    if base.is_empty() {
        None
    } else {
        Some(base.to_string())
    }
}

fn filetime_to_unix_u32(ft: u64) -> u32 {
    if ft < FILETIME_UNIX_EPOCH_TICKS {
        return 0;
    }
    let secs = (ft - FILETIME_UNIX_EPOCH_TICKS) / TICKS_PER_SECOND;
    u32::try_from(secs).unwrap_or(0)
}

/// Strictly bounds-checked pure-Rust binary parser for Windows x64 kernel BSOD dumps (`PAGEDU64` /
/// `DUMP_HEADER64`, used by `%SystemRoot%\Minidump\*.dmp` on both Windows 10 and Windows 11).
fn parse_pagedu64_bytes(bytes: &[u8], file_name: &str) -> Result<MinidumpReport, String> {
    if bytes.len() < PAGEDU64_MIN_HEADER_SIZE {
        return Err(format!(
            "PAGEDU64 kernel dump header truncated: expected at least {PAGEDU64_MIN_HEADER_SIZE} bytes, got {}",
            bytes.len()
        ));
    }

    let major_version =
        read_u32_le(bytes, PAGEDU64_MAJOR_VERSION_OFFSET).ok_or("missing DUMP_HEADER64.MajorVersion")?;
    let minor_build =
        read_u32_le(bytes, PAGEDU64_MINOR_BUILD_OFFSET).ok_or("missing DUMP_HEADER64.MinorVersion")?;
    let bugcheck_code =
        read_u32_le(bytes, PAGEDU64_BUGCHECK_CODE_OFFSET).ok_or("missing DUMP_HEADER64.BugCheckCode")?;
    let param1 =
        read_u64_le(bytes, PAGEDU64_PARAM1_OFFSET).ok_or("missing DUMP_HEADER64.BugCheckParameter1")?;

    // Standard full 8192-byte DUMP_HEADER64 stores EXCEPTION_RECORD64.ExceptionAddress at +0xF10
    // and SystemTime (Windows FILETIME) at +0xFA8; read them only when safely in-bounds.
    // Do NOT mislabel `BugCheckParameter1` as `exception_address`: Parameter 1 is code-specific
    // and is exposed separately as `bugcheck_param1` ("BugCheck Param 1").
    let exception_address = read_u64_le(bytes, PAGEDU64_EXCEPTION_ADDR_OFFSET).unwrap_or(0);
    let timestamp_unix = read_u64_le(bytes, PAGEDU64_SYSTEM_TIME_OFFSET)
        .map(filetime_to_unix_u32)
        .unwrap_or(0);

    // In DUMP_HEADER64, MajorVersion is 15 (Free) or 12 (Checked) and MinorVersion is the OS build
    // (e.g. 19045 on Win10 22H2, 26100 on Win11 24H2). Normalize NT major/minor for Win10/11 builds.
    let (os_major, os_minor, os_build) = if minor_build >= 10_000 {
        (10, 0, minor_build)
    } else {
        (major_version, 0, minor_build)
    };

    let (bugcheck_name, explanation_ru, explanation_en) = decode_bugcheck_code(bugcheck_code);

    Ok(MinidumpReport {
        file_name: file_name.to_string(),
        file_size_bytes: bytes.len() as u64,
        timestamp_unix,
        os_major,
        os_minor,
        os_build,
        exception_code: bugcheck_code,
        exception_address,
        bugcheck_param1: Some(param1),
        faulting_module: None,
        bugcheck_name: bugcheck_name.to_string(),
        explanation_ru: explanation_ru.to_string(),
        explanation_en: explanation_en.to_string(),
        module_count: 0,
    })
}

/// Strictly bounds-checked pure-Rust binary parser for Windows crash dumps:
/// supports BOTH user-mode `MDMP` minidumps AND x64 kernel BSOD `PAGEDU64` dumps
/// (`%SystemRoot%\Minidump\*.dmp` on Windows 10 and Windows 11).
///
/// Uses zero `unsafe` pointer casts and never panics on truncated, malformed, or oversized inputs.
pub fn parse_minidump_bytes(bytes: &[u8], file_name: &str) -> Result<MinidumpReport, String> {
    if bytes.get(0..8) == Some(PAGEDU64_MAGIC.as_slice()) {
        return parse_pagedu64_bytes(bytes, file_name);
    }
    if bytes.len() < MINIDUMP_HEADER_SIZE {
        return Err(format!(
            "minidump header truncated: expected at least {MINIDUMP_HEADER_SIZE} bytes, got {}",
            bytes.len()
        ));
    }
    if bytes.get(0..4) != Some(MINIDUMP_MAGIC.as_slice()) {
        return Err("invalid minidump magic (expected MDMP or PAGEDU64)".to_string());
    }

    let number_of_streams = read_u32_le(bytes, 8).ok_or("missing number_of_streams")?;
    if number_of_streams > MAX_MINIDUMP_STREAMS {
        return Err(format!(
            "oversized minidump stream count: {number_of_streams} exceeds cap {MAX_MINIDUMP_STREAMS}"
        ));
    }
    let stream_directory_rva =
        read_u32_le(bytes, 12).ok_or("missing stream_directory_rva")? as usize;
    let timestamp_unix = read_u32_le(bytes, 20).ok_or("missing timestamp_unix")?;

    let dir_bytes = (number_of_streams as usize)
        .checked_mul(MINIDUMP_DIRECTORY_SIZE)
        .ok_or("stream directory size overflow")?;
    if number_of_streams > 0 && stream_directory_rva < MINIDUMP_HEADER_SIZE {
        return Err(format!(
            "corrupt stream_directory_rva {stream_directory_rva} overlaps header"
        ));
    }
    let dir_end = stream_directory_rva
        .checked_add(dir_bytes)
        .ok_or("stream directory RVA overflow")?;
    if dir_end > bytes.len() {
        return Err(format!(
            "truncated stream directory: need {dir_end} bytes, buffer has {}",
            bytes.len()
        ));
    }

    let mut sys_info_loc: Option<(usize, usize)> = None;
    let mut exception_loc: Option<(usize, usize)> = None;
    let mut module_list_loc: Option<(usize, usize)> = None;

    for i in 0..(number_of_streams as usize) {
        let entry_off = stream_directory_rva + i * MINIDUMP_DIRECTORY_SIZE;
        let stream_type = read_u32_le(bytes, entry_off).ok_or("truncated directory entry")?;
        let data_size = read_u32_le(bytes, entry_off + 4).ok_or("truncated directory size")? as usize;
        let rva = read_u32_le(bytes, entry_off + 8).ok_or("truncated directory rva")? as usize;

        match stream_type {
            STREAM_TYPE_SYSTEM_INFO => sys_info_loc = Some((rva, data_size)),
            STREAM_TYPE_EXCEPTION => exception_loc = Some((rva, data_size)),
            STREAM_TYPE_MODULE_LIST => module_list_loc = Some((rva, data_size)),
            _ => {}
        }
    }

    let mut os_major = 0u32;
    let mut os_minor = 0u32;
    let mut os_build = 0u32;
    if let Some((rva, data_size)) = sys_info_loc {
        let end = rva
            .checked_add(data_size)
            .ok_or("SystemInfoStream RVA overflow")?;
        if data_size < 20 || end > bytes.len() {
            return Err(format!(
                "truncated SystemInfoStream (rva={rva}, size={data_size}, len={})",
                bytes.len()
            ));
        }
        os_major = read_u32_le(bytes, rva + 8).ok_or("missing os_major")?;
        os_minor = read_u32_le(bytes, rva + 12).ok_or("missing os_minor")?;
        os_build = read_u32_le(bytes, rva + 16).ok_or("missing os_build")?;
    }

    let mut has_exception = false;
    let mut exception_code = 0u32;
    let mut exception_address = 0u64;
    if let Some((rva, data_size)) = exception_loc {
        let end = rva
            .checked_add(data_size)
            .ok_or("ExceptionStream RVA overflow")?;
        if data_size < 32 || end > bytes.len() {
            return Err(format!(
                "truncated ExceptionStream (rva={rva}, size={data_size}, len={})",
                bytes.len()
            ));
        }
        exception_code = read_u32_le(bytes, rva + 8).ok_or("missing exception_code")?;
        exception_address = read_u64_le(bytes, rva + 24).ok_or("missing exception_address")?;
        has_exception = true;
    }

    let mut module_count = 0usize;
    let mut faulting_module: Option<String> = None;
    if let Some((rva, data_size)) = module_list_loc {
        let end = rva
            .checked_add(data_size)
            .ok_or("ModuleListStream RVA overflow")?;
        if data_size < 4 || end > bytes.len() {
            return Err(format!(
                "truncated ModuleListStream (rva={rva}, size={data_size}, len={})",
                bytes.len()
            ));
        }
        let number_of_modules = read_u32_le(bytes, rva).ok_or("missing number_of_modules")?;
        if number_of_modules > MAX_MINIDUMP_MODULES {
            return Err(format!(
                "oversized minidump module count: {number_of_modules} exceeds cap {MAX_MINIDUMP_MODULES}"
            ));
        }
        let needed_bytes = (number_of_modules as usize)
            .checked_mul(MINIDUMP_MODULE_SIZE)
            .and_then(|n| n.checked_add(4))
            .ok_or("ModuleListStream size overflow")?;
        if needed_bytes > data_size {
            return Err(format!(
                "truncated ModuleListStream entries: need {needed_bytes} bytes, stream has {data_size}"
            ));
        }

        module_count = number_of_modules as usize;
        if has_exception {
            let list_base = rva + 4;
            for idx in 0..module_count {
                let mod_off = list_base + idx * MINIDUMP_MODULE_SIZE;
                let base = read_u64_le(bytes, mod_off + MINIDUMP_MODULE_BASE_OFFSET)
                    .ok_or("truncated module base")?;
                let img_size = u64::from(
                    read_u32_le(bytes, mod_off + MINIDUMP_MODULE_SIZE_OFFSET)
                        .ok_or("truncated module size")?,
                );
                if img_size > 0
                    && exception_address >= base
                    && (exception_address - base) < img_size
                {
                    let name_rva = read_u32_le(bytes, mod_off + MINIDUMP_MODULE_NAME_RVA_OFFSET)
                        .ok_or("truncated module_name_rva")? as usize;
                    if let Some(full_name) = read_minidump_string(bytes, name_rva) {
                        faulting_module = extract_module_basename(&full_name);
                    }
                    break;
                }
            }
        }
    }

    let (bugcheck_name, explanation_ru, explanation_en) = decode_bugcheck_code(exception_code);

    Ok(MinidumpReport {
        file_name: file_name.to_string(),
        file_size_bytes: bytes.len() as u64,
        timestamp_unix,
        os_major,
        os_minor,
        os_build,
        exception_code,
        exception_address,
        bugcheck_param1: None,
        faulting_module,
        bugcheck_name: bugcheck_name.to_string(),
        explanation_ru: explanation_ru.to_string(),
        explanation_en: explanation_en.to_string(),
        module_count,
    })
}

fn system_minidump_dir() -> Option<PathBuf> {
    let mut stack_buf = [0u16; 260];
    // SAFETY: `stack_buf` is valid writable UTF-16 storage of length `stack_buf.len()`.
    let len = unsafe { GetSystemWindowsDirectoryW(stack_buf.as_mut_ptr(), stack_buf.len() as u32) };
    if len == 0 {
        return None;
    }
    let dir_os = if (len as usize) < stack_buf.len() {
        OsString::from_wide(&stack_buf[..len as usize])
    } else {
        let mut heap_buf = vec![0u16; (len as usize).saturating_add(1)];
        // SAFETY: `heap_buf` has capacity for the full returned path plus trailing NUL.
        let len2 =
            unsafe { GetSystemWindowsDirectoryW(heap_buf.as_mut_ptr(), heap_buf.len() as u32) };
        if len2 == 0 || (len2 as usize) >= heap_buf.len() {
            return None;
        }
        OsString::from_wide(&heap_buf[..len2 as usize])
    };
    Some(PathBuf::from(dir_os).join("Minidump"))
}

enum RegularFileCheck {
    Regular(SystemTime, u64),
    PermissionDenied,
    Skip,
}

fn check_regular_non_reparse_file(path: &Path) -> RegularFileCheck {
    if !has_no_reparse_in_chain(path) {
        return RegularFileCheck::Skip;
    }
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            return RegularFileCheck::PermissionDenied;
        }
        Err(_) => return RegularFileCheck::Skip,
    };
    if meta.file_type().is_symlink()
        || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        || !meta.is_file()
    {
        return RegularFileCheck::Skip;
    }
    let modified = meta.modified().unwrap_or(UNIX_EPOCH);
    RegularFileCheck::Regular(modified, meta.len())
}

fn scan_minidumps_in_dir_with_opener<F>(
    dir: &Path,
    max_dumps: usize,
    mut open_dump: F,
) -> MinidumpScanReport
where
    F: FnMut(&Path) -> std::io::Result<File>,
{
    if max_dumps == 0 {
        return MinidumpScanReport::default();
    }
    if !has_no_reparse_in_chain(dir) {
        return MinidumpScanReport::default();
    }
    let rd = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            return MinidumpScanReport {
                dumps: Vec::new(),
                access_denied_count: 1,
                dir_access_denied: true,
            };
        }
        Err(_) => return MinidumpScanReport::default(),
    };

    let mut access_denied_count = 0usize;
    let mut candidates: Vec<(SystemTime, u64, String, PathBuf)> = Vec::new();
    for entry_res in rd {
        let entry = match entry_res {
            Ok(e) => e,
            Err(e) => {
                if e.kind() == std::io::ErrorKind::PermissionDenied {
                    access_denied_count += 1;
                }
                continue;
            }
        };
        let path = entry.path();
        if !path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("dmp"))
        {
            continue;
        }
        match check_regular_non_reparse_file(&path) {
            RegularFileCheck::Regular(modified, file_len) => {
                let file_name = entry.file_name().to_string_lossy().into_owned();
                candidates.push((modified, file_len, file_name, path));
            }
            RegularFileCheck::PermissionDenied => {
                access_denied_count += 1;
            }
            RegularFileCheck::Skip => {}
        }
    }

    candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.2.cmp(&a.2)));

    let mut reports = Vec::with_capacity(max_dumps.min(candidates.len()));
    for (modified, file_len, file_name, path) in candidates {
        if reports.len() >= max_dumps {
            break;
        }
        let file = match open_dump(&path) {
            Ok(f) => f,
            Err(e) => {
                if e.kind() == std::io::ErrorKind::PermissionDenied {
                    access_denied_count += 1;
                }
                continue;
            }
        };
        let initial_cap = (file_len.min(MAX_MINIDUMP_READ_BYTES)) as usize;
        let mut buf = Vec::with_capacity(initial_cap);
        if let Err(e) = file.take(MAX_MINIDUMP_READ_BYTES).read_to_end(&mut buf) {
            if e.kind() == std::io::ErrorKind::PermissionDenied {
                access_denied_count += 1;
            }
            continue;
        }
        if let Ok(mut report) = parse_minidump_bytes(&buf, &file_name) {
            report.file_size_bytes = file_len;
            if report.timestamp_unix == 0 {
                report.timestamp_unix = modified
                    .duration_since(UNIX_EPOCH)
                    .ok()
                    .and_then(|d| u32::try_from(d.as_secs()).ok())
                    .unwrap_or(0);
            }
            reports.push(report);
        }
    }

    MinidumpScanReport {
        dumps: reports,
        access_denied_count,
        dir_access_denied: false,
    }
}

/// Scans an arbitrary local directory for `.dmp` crash dumps (validating against reparse points)
/// and reports both parsed dumps and any `PermissionDenied` failures honestly.
pub fn scan_minidumps_in_dir(dir: &Path, max_dumps: usize) -> MinidumpScanReport {
    scan_minidumps_in_dir_with_opener(dir, max_dumps, |p| File::open(p))
}

/// Scans `%SystemRoot%\Minidump` (resolved dynamically via `GetSystemWindowsDirectoryW`),
/// validates the path chain against NTFS reparse points, reads up to `4 MiB` per `.dmp` file
/// sorted newest-first, and returns both parsed reports and the exact count of dumps (or
/// directory access) that failed with `PermissionDenied`.
pub fn scan_system_minidumps_report(max_dumps: usize) -> MinidumpScanReport {
    if max_dumps == 0 {
        return MinidumpScanReport::default();
    }
    let Some(dir) = system_minidump_dir() else {
        return MinidumpScanReport::default();
    };
    scan_minidumps_in_dir(&dir, max_dumps)
}

/// Scans `%SystemRoot%\Minidump` and returns up to `max_dumps` parsed `MDMP` or kernel `PAGEDU64`
/// reports. Callers needing honest visibility into non-elevated `PermissionDenied` counts should
/// prefer [`scan_system_minidumps_report`].
pub fn scan_system_minidumps(max_dumps: usize) -> Vec<MinidumpReport> {
    scan_system_minidumps_report(max_dumps).dumps
}

// ---------------------------------------------------------------------------
// Part 2: Native RAMMap Composition & Safe Working-Set Trim
// ---------------------------------------------------------------------------

/// Top RAM consumer process entry derived from `NtQuerySystemInformation(5)`.
#[derive(Debug, Clone, PartialEq)]
pub struct RamTopConsumer {
    pub pid: u32,
    pub name: String,
    pub working_set_mib: f64,
    pub private_mib: f64,
}

/// Native Windows RAMMap-equivalent physical, kernel, commit, and NT memory-list composition.
#[derive(Debug, Clone, PartialEq)]
pub struct RamCompositionSnapshot {
    pub total_phys_mib: f64,
    pub avail_phys_mib: f64,
    pub in_use_phys_mib: f64,
    pub standby_mib: f64,
    pub modified_mib: f64,
    pub free_zero_mib: f64,
    pub system_cache_mib: f64,
    pub kernel_paged_mib: f64,
    pub kernel_nonpaged_mib: f64,
    pub commit_total_mib: f64,
    pub commit_limit_mib: f64,
    pub commit_peak_mib: f64,
    pub handle_count: u32,
    pub process_count: u32,
    pub thread_count: u32,
    pub top_consumers: Vec<RamTopConsumer>,
}

/// Summary returned by [`trim_background_working_sets`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct WorkingSetTrimSummary {
    pub trimmed_processes: usize,
    pub skipped_protected: usize,
    pub failed_access: usize,
    pub reclaimed_mib: f64,
}

fn pages_to_mib(pages: usize, page_size: usize) -> f64 {
    let bytes = (pages as u128).saturating_mul(page_size as u128);
    (bytes as f64) / BYTES_PER_MIB
}

fn query_performance_info() -> Option<PerformanceInformation> {
    let try_load = |dll: &str, sym: &[u8]| -> Option<PerformanceInformation> {
        let module = ModuleHandle::load_system32(dll)?;
        let raw_fn = module.proc_addr(sym)?;
        // SAFETY: Symbol matches the exact Win32 `K32GetPerformanceInfo` / `GetPerformanceInfo` ABI.
        let get_perf: FnGetPerformanceInfo = unsafe { std::mem::transmute(raw_fn) };
        let mut info: PerformanceInformation = unsafe { zeroed() };
        info.cb = size_of::<PerformanceInformation>() as u32;
        // SAFETY: `info` is valid stack storage with `cb == size_of::<PerformanceInformation>()`.
        let ok = unsafe { get_perf(&mut info, info.cb) };
        (ok != 0 && info.page_size > 0).then_some(info)
    };

    try_load("kernel32.dll", b"K32GetPerformanceInfo\0")
        .or_else(|| try_load("psapi.dll", b"GetPerformanceInfo\0"))
}

/// Collects live Windows RAM composition combining dynamically loaded `K32GetPerformanceInfo`
/// (with `psapi.dll!GetPerformanceInfo` fallback), `crate::nt_basis::query_memory_lists()`,
/// and zero-handle process memory telemetry via `crate::radar::snapshot_processes_nt()`.
pub fn collect_ram_composition() -> RamCompositionSnapshot {
    let mem_lists = crate::nt_basis::query_memory_lists();
    let perf = query_performance_info();

    let (
        total_phys_mib,
        avail_phys_mib,
        system_cache_mib,
        kernel_paged_mib,
        kernel_nonpaged_mib,
        commit_total_mib,
        commit_limit_mib,
        commit_peak_mib,
        handle_count,
        process_count,
        thread_count,
    ) = if let Some(pi) = perf {
        let ps = pi.page_size;
        (
            pages_to_mib(pi.physical_total, ps),
            pages_to_mib(pi.physical_available, ps),
            pages_to_mib(pi.system_cache, ps),
            pages_to_mib(pi.kernel_paged, ps),
            pages_to_mib(pi.kernel_nonpaged, ps),
            pages_to_mib(pi.commit_total, ps),
            pages_to_mib(pi.commit_limit, ps),
            pages_to_mib(pi.commit_peak, ps),
            pi.handle_count,
            pi.process_count,
            pi.thread_count,
        )
    } else {
        (
            mem_lists.total_phys_mib as f64,
            mem_lists.avail_phys_mib as f64,
            0.0,
            0.0,
            0.0,
            0.0,
            0.0,
            0.0,
            0,
            0,
            0,
        )
    };

    let in_use_phys_mib = (total_phys_mib - avail_phys_mib).max(0.0);

    let mut procs = crate::radar::snapshot_processes_nt().unwrap_or_default();
    procs.retain(|p| p.pid != 0);
    procs.sort_by(|a, b| {
        b.working_set_mib
            .total_cmp(&a.working_set_mib)
            .then_with(|| a.pid.cmp(&b.pid))
    });
    let top_consumers: Vec<RamTopConsumer> = procs
        .into_iter()
        .take(10)
        .map(|p| RamTopConsumer {
            pid: p.pid,
            name: p.name,
            working_set_mib: p.working_set_mib,
            private_mib: p.private_mib,
        })
        .collect();

    RamCompositionSnapshot {
        total_phys_mib,
        avail_phys_mib,
        in_use_phys_mib,
        standby_mib: mem_lists.standby_mib as f64,
        modified_mib: mem_lists.modified_mib as f64,
        free_zero_mib: mem_lists.free_plus_zero_mib() as f64,
        system_cache_mib,
        kernel_paged_mib,
        kernel_nonpaged_mib,
        commit_total_mib,
        commit_limit_mib,
        commit_peak_mib,
        handle_count,
        process_count,
        thread_count,
        top_consumers,
    }
}

fn is_trim_protected(name: &str) -> bool {
    let base = crate::exe_basename_lower(name);
    crate::is_protected_app(&base)
        || crate::is_compute_app(&base)
        || crate::radar::is_critical_system_process(&base)
        || crate::gpu_prio::is_anticheat_exe_name(&base)
}

fn load_empty_working_set() -> Result<(ModuleHandle, FnEmptyWorkingSet), String> {
    let try_load = |dll: &str, sym: &[u8]| -> Option<(ModuleHandle, FnEmptyWorkingSet)> {
        let module = ModuleHandle::load_system32(dll)?;
        let raw_fn = module.proc_addr(sym)?;
        // SAFETY: Symbol matches the exact Win32 `K32EmptyWorkingSet` / `EmptyWorkingSet` ABI.
        let func: FnEmptyWorkingSet = unsafe { std::mem::transmute(raw_fn) };
        Some((module, func))
    };

    try_load("kernel32.dll", b"K32EmptyWorkingSet\0")
        .or_else(|| try_load("psapi.dll", b"EmptyWorkingSet\0"))
        .ok_or_else(|| "K32EmptyWorkingSet unavailable in kernel32.dll / psapi.dll".to_string())
}

/// Safely trims the working set of a single eligible user-mode process via dynamically loaded
/// `kernel32.dll!K32EmptyWorkingSet` and `crate::gpu_prio::audited_open_process(...)`.
///
/// Refuses system PIDs (`<= 4`), the current process PID, protected apps, compute/AI/3D apps,
/// critical system processes, and anti-cheat processes. Returns reclaimed working-set MiB
/// (floored at `0.0`).
pub fn trim_process_working_set(pid: u32) -> Result<f64, String> {
    if pid <= 4 {
        return Err(format!("refusing to trim system PID {pid}"));
    }
    if pid == std::process::id() {
        return Err(format!("refusing to trim current process PID {pid}"));
    }

    let before_procs = crate::radar::snapshot_processes_nt()?;
    let target = before_procs
        .into_iter()
        .find(|p| p.pid == pid)
        .ok_or_else(|| format!("process PID {pid} not found in live NT snapshot"))?;

    if is_trim_protected(&target.name) {
        return Err(format!(
            "refusing to trim protected or compute process '{}' (PID {pid})",
            target.name
        ));
    }

    let (_dll_guard, empty_ws) = load_empty_working_set()?;
    {
        let handle = ProcessHandle::open_audited(
            PROCESS_SET_QUOTA | PROCESS_QUERY_LIMITED_INFORMATION,
            pid,
        )
        .ok_or_else(|| format!("access denied or refused opening PID {pid}"))?;
        // SAFETY: `handle.0` is an audited handle with `PROCESS_SET_QUOTA | PROCESS_QUERY_LIMITED_INFORMATION`.
        let ok = unsafe { empty_ws(handle.0) };
        if ok == 0 {
            return Err(format!("K32EmptyWorkingSet failed for PID {pid}"));
        }
    }

    let after_procs = crate::radar::snapshot_processes_nt().unwrap_or_default();
    let reclaimed = after_procs
        .into_iter()
        .find(|p| p.pid == pid && p.create_time_100ns == target.create_time_100ns)
        .map_or(0.0, |after| (target.working_set_mib - after.working_set_mib).max(0.0));

    Ok(reclaimed)
}

/// Journals and trims working sets of all non-protected, non-compute background processes whose
/// working set exceeds `min_ws_mib` (defaults to `40.0` MiB when `<= 0.0` or non-finite).
pub fn trim_background_working_sets(min_ws_mib: f64) -> Result<WorkingSetTrimSummary, String> {
    let threshold_mib = if min_ws_mib.is_finite() && min_ws_mib > 0.0 {
        min_ws_mib
    } else {
        DEFAULT_MIN_TRIM_WS_MIB
    };

    crate::journal::record_before_mutation(
        "memory",
        "trim_working_sets",
        "user_processes",
        "EMPTY_WORKING_SET",
        "RESIDENT",
        "TRIMMED",
    )?;

    let (_dll_guard, empty_ws) = load_empty_working_set()?;
    let before_procs = crate::radar::snapshot_processes_nt()?;
    let self_pid = std::process::id();

    let mut trimmed_processes = 0usize;
    let mut skipped_protected = 0usize;
    let mut failed_access = 0usize;
    let mut trimmed_before: HashMap<(u32, i64), f64> = HashMap::new();

    for proc_info in &before_procs {
        if proc_info.pid <= 4 || proc_info.pid == self_pid || is_trim_protected(&proc_info.name) {
            skipped_protected += 1;
            continue;
        }
        if proc_info.working_set_mib < threshold_mib {
            continue;
        }
        let Some(handle) = ProcessHandle::open_audited(
            PROCESS_SET_QUOTA | PROCESS_QUERY_LIMITED_INFORMATION,
            proc_info.pid,
        ) else {
            failed_access += 1;
            continue;
        };
        // SAFETY: `handle.0` is a valid audited process handle with required working-set quota rights.
        let ok = unsafe { empty_ws(handle.0) };
        if ok != 0 {
            trimmed_processes += 1;
            trimmed_before.insert(
                (proc_info.pid, proc_info.create_time_100ns),
                proc_info.working_set_mib,
            );
        } else {
            failed_access += 1;
        }
    }

    let mut reclaimed_mib = 0.0f64;
    if !trimmed_before.is_empty() {
        let after_procs = crate::radar::snapshot_processes_nt().unwrap_or_default();
        let after_map: HashMap<(u32, i64), f64> = after_procs
            .into_iter()
            .map(|p| ((p.pid, p.create_time_100ns), p.working_set_mib))
            .collect();
        for (key, before_ws) in trimmed_before {
            if let Some(&after_ws) = after_map.get(&key) {
                reclaimed_mib += (before_ws - after_ws).max(0.0);
            }
        }
    }

    Ok(WorkingSetTrimSummary {
        trimmed_processes,
        skipped_protected,
        failed_access,
        reclaimed_mib,
    })
}

// ---------------------------------------------------------------------------
// Hand-Written JSON Formatters (zero serde)
// ---------------------------------------------------------------------------

fn sanitize_f64(v: f64) -> f64 {
    if v.is_finite() { v } else { 0.0 }
}

fn format_minidumps_json_inner(
    dumps: &[MinidumpReport],
    access_denied_count: usize,
    dir_access_denied: bool,
) -> String {
    let mut out = String::with_capacity(dumps.len() * 320 + 96);
    let _ = write!(
        out,
        "{{\"ok\":true,\"count\":{},\"access_denied_count\":{},\"dir_access_denied\":{},\"dumps\":[",
        dumps.len(),
        access_denied_count,
        dir_access_denied,
    );
    for (idx, d) in dumps.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let mod_json = match &d.faulting_module {
            Some(m) => format!("\"{}\"", json_escape(m)),
            None => "null".to_string(),
        };
        let (param1_json, param1_hex_json) = match d.bugcheck_param1 {
            Some(p1) => (p1.to_string(), format!("\"0x{p1:016X}\"")),
            None => ("null".to_string(), "null".to_string()),
        };
        let _ = write!(
            out,
            concat!(
                "{{\"file_name\":\"{}\",\"file_size_bytes\":{},\"timestamp_unix\":{},",
                "\"os_major\":{},\"os_minor\":{},\"os_build\":{},",
                "\"exception_code\":{},\"exception_code_hex\":\"0x{:08X}\",",
                "\"exception_address\":{},\"exception_address_hex\":\"0x{:016X}\",",
                "\"bugcheck_param1\":{},\"bugcheck_param1_hex\":{},\"bugcheck_param1_label\":\"BugCheck Param 1\",",
                "\"faulting_module\":{},\"bugcheck_name\":\"{}\",",
                "\"explanation_ru\":\"{}\",\"explanation_en\":\"{}\",",
                "\"module_count\":{}}}"
            ),
            json_escape(&d.file_name),
            d.file_size_bytes,
            d.timestamp_unix,
            d.os_major,
            d.os_minor,
            d.os_build,
            d.exception_code,
            d.exception_code,
            d.exception_address,
            d.exception_address,
            param1_json,
            param1_hex_json,
            mod_json,
            json_escape(&d.bugcheck_name),
            json_escape(&d.explanation_ru),
            json_escape(&d.explanation_en),
            d.module_count,
        );
    }
    out.push_str("]}");
    out
}

/// Formats a full [`MinidumpScanReport`] (including `access_denied_count`) into JSON.
pub fn format_minidump_scan_json(report: &MinidumpScanReport) -> String {
    format_minidumps_json_inner(
        &report.dumps,
        report.access_denied_count,
        report.dir_access_denied,
    )
}

/// Formats a slice of parsed [`MinidumpReport`] entries into JSON using `crate::json_escape`.
pub fn format_minidumps_json(dumps: &[MinidumpReport]) -> String {
    format_minidumps_json_inner(dumps, 0, false)
}

/// Formats a [`RamCompositionSnapshot`] into JSON using `crate::json_escape`.
pub fn format_ram_composition_json(snap: &RamCompositionSnapshot) -> String {
    let mut out = String::with_capacity(snap.top_consumers.len() * 96 + 384);
    let _ = write!(
        out,
        concat!(
            "{{\"ok\":true,\"total_phys_mib\":{:.2},\"avail_phys_mib\":{:.2},",
            "\"in_use_phys_mib\":{:.2},\"standby_mib\":{:.2},\"modified_mib\":{:.2},",
            "\"free_zero_mib\":{:.2},\"system_cache_mib\":{:.2},",
            "\"kernel_paged_mib\":{:.2},\"kernel_nonpaged_mib\":{:.2},",
            "\"commit_total_mib\":{:.2},\"commit_limit_mib\":{:.2},\"commit_peak_mib\":{:.2},",
            "\"handle_count\":{},\"process_count\":{},\"thread_count\":{},\"top_consumers\":["
        ),
        sanitize_f64(snap.total_phys_mib),
        sanitize_f64(snap.avail_phys_mib),
        sanitize_f64(snap.in_use_phys_mib),
        sanitize_f64(snap.standby_mib),
        sanitize_f64(snap.modified_mib),
        sanitize_f64(snap.free_zero_mib),
        sanitize_f64(snap.system_cache_mib),
        sanitize_f64(snap.kernel_paged_mib),
        sanitize_f64(snap.kernel_nonpaged_mib),
        sanitize_f64(snap.commit_total_mib),
        sanitize_f64(snap.commit_limit_mib),
        sanitize_f64(snap.commit_peak_mib),
        snap.handle_count,
        snap.process_count,
        snap.thread_count,
    );
    for (idx, c) in snap.top_consumers.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"pid\":{},\"name\":\"{}\",\"working_set_mib\":{:.2},\"private_mib\":{:.2}}}",
            c.pid,
            json_escape(&c.name),
            sanitize_f64(c.working_set_mib),
            sanitize_f64(c.private_mib),
        );
    }
    out.push_str("]}");
    out
}

// ---------------------------------------------------------------------------
// Unit & Smoke Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn push_minidump_string(buf: &mut Vec<u8>, text: &str) -> u32 {
        let rva = buf.len() as u32;
        let units: Vec<u16> = text.encode_utf16().collect();
        let byte_len = (units.len() * 2) as u32;
        buf.extend_from_slice(&byte_len.to_le_bytes());
        for u in units {
            buf.extend_from_slice(&u.to_le_bytes());
        }
        // Standard trailing UTF-16 NUL terminator outside `Length`.
        buf.extend_from_slice(&0u16.to_le_bytes());
        rva
    }

    fn build_synthetic_mdmp(
        timestamp_unix: u32,
        os_major: u32,
        os_minor: u32,
        os_build: u32,
        exception_code: u32,
        exception_address: u64,
        modules: &[(u64, u32, &str)],
    ) -> Vec<u8> {
        let stream_count: u32 = 3;
        let dir_rva: u32 = MINIDUMP_HEADER_SIZE as u32;
        let dir_size: usize = (stream_count as usize) * MINIDUMP_DIRECTORY_SIZE;

        let mut buf = vec![0u8; MINIDUMP_HEADER_SIZE + dir_size];
        // MINIDUMP_HEADER (32 bytes)
        buf[0..4].copy_from_slice(MINIDUMP_MAGIC);
        buf[4..8].copy_from_slice(&0x0000_A793u32.to_le_bytes());
        buf[8..12].copy_from_slice(&stream_count.to_le_bytes());
        buf[12..16].copy_from_slice(&dir_rva.to_le_bytes());
        buf[20..24].copy_from_slice(&timestamp_unix.to_le_bytes());

        // Write MINIDUMP_STRING entries first so we know their RVAs.
        let name_rvas: Vec<u32> = modules
            .iter()
            .map(|(_, _, path)| push_minidump_string(&mut buf, path))
            .collect();

        // Stream 4: ModuleListStream (intentionally placed before ExceptionStream to test order independence)
        let mod_rva = buf.len() as u32;
        buf.extend_from_slice(&(modules.len() as u32).to_le_bytes());
        for (idx, &(base, img_size, _)) in modules.iter().enumerate() {
            let mut entry = [0u8; MINIDUMP_MODULE_SIZE];
            entry[0..8].copy_from_slice(&base.to_le_bytes());
            entry[8..12].copy_from_slice(&img_size.to_le_bytes());
            entry[20..24].copy_from_slice(&name_rvas[idx].to_le_bytes());
            // Authentic VS_FIXEDFILEINFO.dwSignature at +24 to verify we read +20, not +24.
            entry[24..28].copy_from_slice(&0xFEEF_04BDu32.to_le_bytes());
            buf.extend_from_slice(&entry);
        }
        let mod_size = (buf.len() as u32) - mod_rva;

        // Stream 6: ExceptionStream (168 bytes)
        let exc_rva = buf.len() as u32;
        let mut exc = [0u8; 168];
        exc[0..4].copy_from_slice(&42u32.to_le_bytes()); // thread_id
        exc[8..12].copy_from_slice(&exception_code.to_le_bytes());
        exc[24..32].copy_from_slice(&exception_address.to_le_bytes());
        buf.extend_from_slice(&exc);
        let exc_size = exc.len() as u32;

        // Stream 7: SystemInfoStream (56 bytes)
        let sys_rva = buf.len() as u32;
        let mut sys = [0u8; 56];
        sys[0..2].copy_from_slice(&9u16.to_le_bytes()); // PROCESSOR_ARCHITECTURE_AMD64
        sys[8..12].copy_from_slice(&os_major.to_le_bytes());
        sys[12..16].copy_from_slice(&os_minor.to_le_bytes());
        sys[16..20].copy_from_slice(&os_build.to_le_bytes());
        buf.extend_from_slice(&sys);
        let sys_size = sys.len() as u32;

        // Populate MINIDUMP_DIRECTORY entries (12 bytes each).
        let entries = [
            (STREAM_TYPE_MODULE_LIST, mod_size, mod_rva),
            (STREAM_TYPE_EXCEPTION, exc_size, exc_rva),
            (STREAM_TYPE_SYSTEM_INFO, sys_size, sys_rva),
        ];
        for (i, (stype, sz, rva)) in entries.into_iter().enumerate() {
            let off = MINIDUMP_HEADER_SIZE + i * MINIDUMP_DIRECTORY_SIZE;
            buf[off..off + 4].copy_from_slice(&stype.to_le_bytes());
            buf[off + 4..off + 8].copy_from_slice(&sz.to_le_bytes());
            buf[off + 8..off + 12].copy_from_slice(&rva.to_le_bytes());
        }

        buf
    }

    #[test]
    fn parse_minidump_bytes_decodes_synthetic_mdmp_and_faulting_module() {
        let fault_addr = 0xFFFF_F804_1234_5678u64;
        let raw = build_synthetic_mdmp(
            1_735_689_600,
            10,
            0,
            26100,
            0x0000_0116,
            fault_addr,
            &[
                (
                    0xFFFF_F800_0000_0000,
                    0x0100_0000,
                    r"\SystemRoot\system32\ntoskrnl.exe",
                ),
                (
                    0xFFFF_F804_1200_0000,
                    0x0400_0000,
                    r"\SystemRoot\System32\DriverStore\FileRepository\nv_dispig.inf\nvlddmkm.sys",
                ),
            ],
        );

        let report = parse_minidump_bytes(&raw, "010126-12345-01.dmp")
            .expect("synthetic valid MDMP must parse");
        assert_eq!(report.file_name, "010126-12345-01.dmp");
        assert_eq!(report.file_size_bytes, raw.len() as u64);
        assert_eq!(report.timestamp_unix, 1_735_689_600);
        assert_eq!(report.os_major, 10);
        assert_eq!(report.os_minor, 0);
        assert_eq!(report.os_build, 26100);
        assert_eq!(report.exception_code, 0x0000_0116);
        assert_eq!(report.exception_address, fault_addr);
        assert_eq!(report.faulting_module.as_deref(), Some("nvlddmkm.sys"));
        assert_eq!(report.bugcheck_name, "VIDEO_TDR_FAILURE");
        assert!(!report.explanation_ru.is_empty());
        assert!(!report.explanation_en.is_empty());
        assert_eq!(report.module_count, 2);

        let json = format_minidumps_json(&[report]);
        assert!(json.contains("\"count\":1"));
        assert!(json.contains("\"faulting_module\":\"nvlddmkm.sys\""));
        assert!(json.contains("\"bugcheck_name\":\"VIDEO_TDR_FAILURE\""));
        assert!(json.contains("\"exception_code_hex\":\"0x00000116\""));
    }

    #[test]
    fn parse_minidump_bytes_rejects_truncated_corrupt_and_oversized_inputs() {
        assert!(parse_minidump_bytes(&[], "empty.dmp").is_err());
        assert!(parse_minidump_bytes(b"MDMP\x93\xA7\0\0", "short.dmp").is_err());

        let mut bad_magic = vec![0u8; 64];
        bad_magic[0..4].copy_from_slice(b"BAD!");
        assert!(parse_minidump_bytes(&bad_magic, "bad_magic.dmp").is_err());

        // Partial PAGE without DU64 and truncated PAGEDU64 headers must still fail closed.
        let mut partial_page = vec![0u8; 64];
        partial_page[0..4].copy_from_slice(b"PAGE");
        assert!(parse_minidump_bytes(&partial_page, "partial_page.dmp").is_err());
        assert!(parse_minidump_bytes(b"PAGEDU64", "short_pagedu64.dmp").is_err());
        let mut trunc_pagedu64 = vec![0u8; PAGEDU64_MIN_HEADER_SIZE - 1];
        trunc_pagedu64[0..8].copy_from_slice(PAGEDU64_MAGIC);
        assert!(parse_minidump_bytes(&trunc_pagedu64, "trunc_pagedu64.dmp").is_err());

        // Oversized stream count (> 4096)
        let mut oversized_streams = vec![0u8; 64];
        oversized_streams[0..4].copy_from_slice(MINIDUMP_MAGIC);
        oversized_streams[8..12].copy_from_slice(&4097u32.to_le_bytes());
        oversized_streams[12..16].copy_from_slice(&32u32.to_le_bytes());
        assert!(parse_minidump_bytes(&oversized_streams, "too_many_streams.dmp").is_err());

        // Stream directory RVA past EOF
        let mut bad_rva = vec![0u8; 64];
        bad_rva[0..4].copy_from_slice(MINIDUMP_MAGIC);
        bad_rva[8..12].copy_from_slice(&1u32.to_le_bytes());
        bad_rva[12..16].copy_from_slice(&0xFFFF_0000u32.to_le_bytes());
        assert!(parse_minidump_bytes(&bad_rva, "bad_rva.dmp").is_err());

        // Stream directory overlapping header
        let mut overlap = vec![0u8; 64];
        overlap[0..4].copy_from_slice(MINIDUMP_MAGIC);
        overlap[8..12].copy_from_slice(&1u32.to_le_bytes());
        overlap[12..16].copy_from_slice(&16u32.to_le_bytes());
        assert!(parse_minidump_bytes(&overlap, "overlap.dmp").is_err());

        // Oversized module count inside ModuleListStream
        let mut huge_mods = vec![0u8; 64];
        huge_mods[0..4].copy_from_slice(MINIDUMP_MAGIC);
        huge_mods[8..12].copy_from_slice(&1u32.to_le_bytes());
        huge_mods[12..16].copy_from_slice(&32u32.to_le_bytes());
        huge_mods[32..36].copy_from_slice(&STREAM_TYPE_MODULE_LIST.to_le_bytes());
        huge_mods[36..40].copy_from_slice(&4u32.to_le_bytes());
        huge_mods[40..44].copy_from_slice(&48u32.to_le_bytes());
        huge_mods[48..52].copy_from_slice(&5000u32.to_le_bytes());
        assert!(parse_minidump_bytes(&huge_mods, "huge_mods.dmp").is_err());

        // Truncated valid dump right in the middle of streams must return Err, never panic.
        let valid = build_synthetic_mdmp(
            1_700_000_000,
            10,
            0,
            26100,
            0x0000_000A,
            0xFFFF_F800_0000_1000,
            &[(0xFFFF_F800_0000_0000, 0x10_0000, r"\SystemRoot\ntoskrnl.exe")],
        );
        for cut in [0, 4, 31, 40, 80, valid.len() - 10] {
            let _ = parse_minidump_bytes(&valid[..cut], "trunc.dmp");
        }
        assert!(parse_minidump_bytes(&valid[..valid.len() - 10], "trunc.dmp").is_err());
    }

    #[test]
    fn parse_minidump_bytes_decodes_kernel_pagedu64_bsod_dumps() {
        // Full 8192-byte x64 Windows 10 22H2 kernel triage dump header (`DUMP_HEADER64`)
        let mut full_hdr = vec![0u8; 0x2000];
        full_hdr[0..8].copy_from_slice(PAGEDU64_MAGIC);
        full_hdr[0x08..0x0C].copy_from_slice(&15u32.to_le_bytes()); // Free build
        full_hdr[0x0C..0x10].copy_from_slice(&19045u32.to_le_bytes()); // Win10 22H2 build
        full_hdr[0x38..0x3C].copy_from_slice(&0x0000_00EFu32.to_le_bytes()); // CRITICAL_PROCESS_DIED
        full_hdr[0x40..0x48].copy_from_slice(&0xFFFF_AA00_0000_1234u64.to_le_bytes());
        full_hdr[0xF10..0xF18].copy_from_slice(&0xFFFF_F801_2345_6789u64.to_le_bytes()); // ExceptionAddress
        full_hdr[0xF98..0xF9C].copy_from_slice(&4u32.to_le_bytes()); // DUMP_TYPE_TRIAGE
        let unix_ts: u64 = 1_735_689_600;
        let ft: u64 = FILETIME_UNIX_EPOCH_TICKS + unix_ts * TICKS_PER_SECOND;
        full_hdr[0xFA8..0xFB0].copy_from_slice(&ft.to_le_bytes());

        let rep = parse_minidump_bytes(&full_hdr, "010226-9876-01.dmp")
            .expect("full PAGEDU64 kernel dump must parse");
        assert_eq!(rep.file_name, "010226-9876-01.dmp");
        assert_eq!(rep.file_size_bytes, 0x2000);
        assert_eq!(rep.timestamp_unix, unix_ts as u32);
        assert_eq!(rep.os_major, 10);
        assert_eq!(rep.os_minor, 0);
        assert_eq!(rep.os_build, 19045);
        assert_eq!(rep.exception_code, 0x0000_00EF);
        assert_eq!(rep.exception_address, 0xFFFF_F801_2345_6789);
        assert_eq!(rep.bugcheck_param1, Some(0xFFFF_AA00_0000_1234));
        assert_eq!(rep.bugcheck_name, "CRITICAL_PROCESS_DIED");
        assert_eq!(rep.faulting_module, None);
        assert!(!rep.explanation_ru.is_empty());
        assert!(!rep.explanation_en.is_empty());

        // Compact 256-byte PAGEDU64 header without optional 0xF10/0xFA8 fields must NOT
        // mislabel BugCheckParameter1 as `exception_address`; expose it strictly as `bugcheck_param1`.
        let mut compact = vec![0u8; PAGEDU64_MIN_HEADER_SIZE];
        compact[0..8].copy_from_slice(PAGEDU64_MAGIC);
        compact[0x08..0x0C].copy_from_slice(&15u32.to_le_bytes());
        compact[0x0C..0x10].copy_from_slice(&26100u32.to_le_bytes());
        compact[0x38..0x3C].copy_from_slice(&0x0000_0116u32.to_le_bytes()); // VIDEO_TDR_FAILURE
        compact[0x40..0x48].copy_from_slice(&0xFFFF_F804_DEAD_BEEFu64.to_le_bytes());

        let rep2 = parse_minidump_bytes(&compact, "010326-5555-01.dmp")
            .expect("compact PAGEDU64 kernel dump must parse");
        assert_eq!(rep2.os_major, 10);
        assert_eq!(rep2.os_build, 26100);
        assert_eq!(rep2.timestamp_unix, 0);
        assert_eq!(rep2.exception_code, 0x0000_0116);
        assert_eq!(
            rep2.exception_address, 0,
            "BugCheckParameter1 must not be mislabeled as exception_address"
        );
        assert_eq!(rep2.bugcheck_param1, Some(0xFFFF_F804_DEAD_BEEF));
        assert_eq!(rep2.bugcheck_name, "VIDEO_TDR_FAILURE");

        let json = format_minidumps_json(&[rep2]);
        assert!(json.contains("\"bugcheck_param1_label\":\"BugCheck Param 1\""));
        assert!(json.contains("\"bugcheck_param1_hex\":\"0xFFFFF804DEADBEEF\""));
        assert!(json.contains("\"exception_address\":0"));
    }

    #[test]
    fn scan_minidumps_tracks_permission_denied_count_honestly_and_emits_json() {
        let dir = std::env::temp_dir().join(format!(
            "rustwin_minidump_perm_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp minidump dir");

        let valid_raw = build_synthetic_mdmp(
            1_735_689_600,
            10,
            0,
            26100,
            0x0000_0116,
            0xFFFF_F804_1234_5678,
            &[(
                0xFFFF_F804_1200_0000,
                0x0400_0000,
                r"\SystemRoot\System32\nvlddmkm.sys",
            )],
        );
        let p_locked1 = dir.join("010126-1001-01.dmp");
        let p_locked2 = dir.join("010126-1002-01.dmp");
        let p_readable = dir.join("010126-1003-01.dmp");
        let p_ignored = dir.join("readme.txt");
        fs::write(&p_locked1, &valid_raw).expect("write locked1");
        fs::write(&p_locked2, &valid_raw).expect("write locked2");
        fs::write(&p_readable, &valid_raw).expect("write readable");
        fs::write(&p_ignored, b"not a dump").expect("write ignored");

        // All .dmp files fail with PermissionDenied -> dumps empty, access_denied_count == 3.
        let all_denied = scan_minidumps_in_dir_with_opener(&dir, 5, |_| {
            Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
        });
        assert!(all_denied.dumps.is_empty());
        assert_eq!(all_denied.access_denied_count, 3);
        assert!(!all_denied.dir_access_denied);
        let denied_json = format_minidump_scan_json(&all_denied);
        assert!(denied_json.contains("\"count\":0"));
        assert!(denied_json.contains("\"access_denied_count\":3"));

        // Mixed: 1 readable + 2 PermissionDenied -> 1 parsed dump, access_denied_count == 2.
        let mixed = scan_minidumps_in_dir_with_opener(&dir, 5, |path| {
            if path.file_name().and_then(|n| n.to_str()) == Some("010126-1003-01.dmp") {
                File::open(path)
            } else {
                Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
            }
        });
        assert_eq!(mixed.dumps.len(), 1);
        assert_eq!(mixed.dumps[0].file_name, "010126-1003-01.dmp");
        assert_eq!(mixed.access_denied_count, 2);
        let mixed_json = format_minidump_scan_json(&mixed);
        assert!(mixed_json.contains("\"count\":1"));
        assert!(mixed_json.contains("\"access_denied_count\":2"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn decode_bugcheck_code_covers_top_25_and_performance_info_layout() {
        let codes = [
            0x0000_000A,
            0x0000_001A,
            0x0000_001E,
            0x0000_0024,
            0x0000_003B,
            0x0000_0050,
            0x0000_007A,
            0x0000_007E,
            0x0000_009F,
            0x0000_00C2,
            0x0000_00D1,
            0x0000_00EF,
            0x0000_0101,
            0x0000_0109,
            0x0000_0113,
            0x0000_0116,
            0x0000_0119,
            0x0000_0124,
            0x0000_0133,
            0x0000_0139,
            0x0000_0154,
            0x0002_0001,
            0xC000_0005,
            0xC000_0006,
            0xC000_0409,
        ];
        assert_eq!(codes.len(), 25);
        for code in codes {
            let (name, ru, en) = decode_bugcheck_code(code);
            assert_ne!(name, "UNKNOWN_BUGCHECK", "code 0x{code:08X} must be mapped");
            assert!(!ru.is_empty(), "code 0x{code:08X} missing RU explanation");
            assert!(!en.is_empty(), "code 0x{code:08X} missing EN explanation");
        }
        assert_eq!(decode_bugcheck_code(0x0000_0116).0, "VIDEO_TDR_FAILURE");
        assert_eq!(
            decode_bugcheck_code(0x0000_0124).0,
            "WHEA_UNCORRECTABLE_ERROR"
        );
        assert_eq!(
            decode_bugcheck_code(0xC000_0005).0,
            "STATUS_ACCESS_VIOLATION"
        );
        assert_eq!(decode_bugcheck_code(0xDEAD_BEEF).0, "UNKNOWN_BUGCHECK");

        #[cfg(target_pointer_width = "64")]
        assert_eq!(size_of::<PerformanceInformation>(), 104);
    }

    #[test]
    fn live_ram_composition_minidump_scan_and_self_trim_refusal() {
        let snap = collect_ram_composition();
        assert!(
            snap.total_phys_mib > 1024.0,
            "expected > 1 GiB physical RAM, got {:.2}",
            snap.total_phys_mib
        );
        assert!(
            snap.commit_limit_mib > 0.0,
            "expected positive commit limit, got {:.2}",
            snap.commit_limit_mib
        );
        assert!(
            !snap.top_consumers.is_empty(),
            "expected live top RAM consumers from NtQuerySystemInformation(5)"
        );
        assert!(snap.top_consumers.len() <= 10);
        assert!(snap.handle_count > 0);
        assert!(snap.process_count > 0);
        assert!(snap.thread_count > 0);

        let ram_json = format_ram_composition_json(&snap);
        assert!(ram_json.contains("\"ok\":true"));
        assert!(ram_json.contains("\"total_phys_mib\":"));
        assert!(ram_json.contains("\"top_consumers\":["));

        // Must never panic regardless of folder presence or elevation.
        let dumps = scan_system_minidumps(5);
        assert!(dumps.len() <= 5);
        let dumps_json = format_minidumps_json(&dumps);
        assert!(dumps_json.contains("\"ok\":true"));

        // Self PID and system PIDs must be strictly refused.
        assert!(trim_process_working_set(std::process::id()).is_err());
        assert!(trim_process_working_set(0).is_err());
        assert!(trim_process_working_set(4).is_err());

        // Protected/compute/critical/anti-cheat guard check.
        assert!(is_trim_protected("dwm.exe"));
        assert!(is_trim_protected("csrss.exe"));
        assert!(is_trim_protected("llama-server.exe"));
        assert!(is_trim_protected("UnrealEditor.exe"));
        assert!(is_trim_protected("vgc.exe"));
        assert!(!is_trim_protected("notepad.exe"));
    }
}
