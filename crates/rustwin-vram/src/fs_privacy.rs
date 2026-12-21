// SPDX-License-Identifier: Apache-2.0
#![cfg(windows)]
//! Pure-Rust Windows Filesystem Privacy, Lossless Metadata Stripper, Honest Media-Aware
//! File Shredder, Native NTFS `$UsnJrnl` & Volume Cutoff Sanitizer, and Removable Disk / USB
//! Security Guard (`0` external crates, `std`-only).
//!
//! Strict invariants (Gates G1 & G6):
//! - Zero external crates (`std` only), zero hardcoded user/machine paths.
//! - Zero process-opening FFI declarations.
//! - Every dynamic DLL load uses `LoadLibraryExW(..., 0, LOAD_LIBRARY_SEARCH_SYSTEM32)`.
//! - Optional `defrag.exe` / `cipher.exe` volume TRIM & free-space helpers resolve strictly via
//!   `GetSystemDirectoryW` with validated single-letter drive targets.
//! - Every Win32 handle (`HANDLE`, `HKEY`, `FindClose`, `HMODULE`) and temporary scrub directory
//!   is released via RAII `Drop` guards.
//! - Fail-closed `crate::paths::has_no_reparse_in_chain` verification before every file read,
//!   write, rename, delete, shred, or NTFS ADS operation.
//!
//! Modules covered:
//! 1. **NTFS Alternate Data Streams, File Privacy Inspector & Lossless JPEG/PNG Metadata Stripper**:
//!    - Enumerates & strips `:Zone.Identifier:$DATA` and other non-default NTFS streams via
//!      dynamically loaded `kernel32.dll!FindFirstStreamW` / `FindNextStreamW`.
//!    - Pure-Rust byte-exact JPEG (`APP1`, `APP12`, `APP13`, `COM`) and PNG (`tEXt`, `zTXt`,
//!      `iTXt`, `eXIf`, `tIME`, `pHYs`) metadata strippers without re-encoding image data.
//!    - Read-only `inspect_file_privacy` with honest container warnings for PDF/OOXML/MP4/MKV/MOV.
//! 2. **Windows Explorer / Filesystem Privacy Traces Audit & Cleanup (8 HKCU + User Categories)**:
//!    - Non-elevated scan & journaled cleanup of Recent `.lnk`, Jump Lists, `thumbcache_*.db`,
//!      HKCU Explorer MRU keys, Downloads MOTW (`Zone.Identifier`), ShellBags (`BagMRU`/`Bags`),
//!      `MountPoints2`, and `RecentDocs`, plus bounded folder/USB tracking sanitization.
//! 3. **Honest Media-Aware Secure File Shredder**:
//!    - Strict forbidden-path guard, single-pass CSPRNG overwrite via `bcrypt.dll!BCryptGenRandom`,
//!      random MFT-name obfuscation rename, POSIX unlink (`crate::locksmith::delete_file_posix`),
//!      and honest HDD vs. SSD/NVMe wear-leveling reporting.
//! 4. **Removable Disks, Internal Drives & USB Security Guard**:
//!    - Non-elevated security posture audit with true UASP USB SSD/HDD (`BusType == USB`) detection,
//!      journaled HKCU AutoRun guard, elevated HKLM USB write-protect toggle, and safe
//!      lock/dismount/eject for `DRIVE_REMOVABLE` and USB-bus volumes.
//! 5. **Native NTFS `$UsnJrnl` Control, Date-Cutoff Volume Audit/Purge & MFT-Slot Scrub + TRIM**:
//!    - Native Win32 `FSCTL_QUERY_USN_JOURNAL` / `FSCTL_DELETE_USN_JOURNAL` (0 subprocesses).
//!    - Pure-Rust proleptic Gregorian calendar math + Win32 `FILETIME` local-date comparison for
//!      volume post-cutoff auditing & confirmed purge, MFT resident-slot scrubbing, and honest
//!      SSD FTL / `$LogFile` reporting.

use std::collections::{HashMap, HashSet};
use std::ffi::{OsStr, c_void};
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use crate::journal::{VALUE_ABSENT, record_before_mutation};
use crate::json_escape;
use crate::locksmith::delete_file_posix;
use crate::nt_basis::is_process_elevated;
use crate::paths::{has_no_reparse_in_chain, system_drive_letter, user_profile_dir};
use crate::storage_smart::{query_all_fixed_volumes_health, query_volume_health};

// ---------------------------------------------------------------------------
// Win32 constants & ABI structures
// ---------------------------------------------------------------------------

const INVALID_HANDLE_VALUE: isize = -1;
const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;

const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const FILE_SHARE_READ: u32 = 0x0000_0001;
const FILE_SHARE_WRITE: u32 = 0x0000_0002;
const OPEN_EXISTING: u32 = 3;

const FILE_ATTRIBUTE_READONLY: u32 = 0x0000_0001;
const FILE_ATTRIBUTE_HIDDEN: u32 = 0x0000_0002;
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const FILE_READ_ONLY_VOLUME: u32 = 0x0008_0000;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

const MOVEFILE_REPLACE_EXISTING: u32 = 0x0000_0001;
const MOVEFILE_WRITE_THROUGH: u32 = 0x0000_0008;

const FIND_STREAM_INFO_STANDARD: u32 = 0;

const ERROR_SUCCESS: u32 = 0;
const ERROR_INVALID_FUNCTION: u32 = 1;
const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_HANDLE_EOF: u32 = 38;
const ERROR_NOT_SUPPORTED: u32 = 50;
const ERROR_MORE_DATA: u32 = 234;
const ERROR_NO_MORE_ITEMS: u32 = 259;
const ERROR_JOURNAL_DELETE_IN_PROGRESS: u32 = 1178;
const ERROR_JOURNAL_NOT_ACTIVE: u32 = 1179;

const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;

const DRIVE_NO_ROOT_DIR: u32 = 1;
const DRIVE_REMOVABLE: u32 = 2;
const DRIVE_FIXED: u32 = 3;
const DRIVE_REMOTE: u32 = 4;
const DRIVE_CDROM: u32 = 5;
const DRIVE_RAMDISK: u32 = 6;

const FSCTL_LOCK_VOLUME: u32 = 0x0009_0018;
const FSCTL_DISMOUNT_VOLUME: u32 = 0x0009_0020;
const FSCTL_QUERY_USN_JOURNAL: u32 = 0x0009_00F4;
const FSCTL_DELETE_USN_JOURNAL: u32 = 0x0009_00F8;
const USN_DELETE_FLAG_DELETE: u32 = 0x0000_0001;
const USN_DELETE_FLAG_NOTIFY: u32 = 0x0000_0002;
const IOCTL_STORAGE_MEDIA_REMOVAL: u32 = 0x002D_4804;
const IOCTL_STORAGE_EJECT_MEDIA: u32 = 0x002D_4808;

// Win64 sign-extended predefined registry root handles.
const HKEY_CURRENT_USER: isize = -2147483647i32 as isize;
const HKEY_LOCAL_MACHINE: isize = -2147483646i32 as isize;
const DELETE_ACCESS: u32 = 0x0001_0000;
const KEY_READ: u32 = 0x0002_0019;
const KEY_SET_VALUE: u32 = 0x0000_0002;
const KEY_WOW64_64KEY: u32 = 0x0100;
const REG_DWORD: u32 = 4;

const MAX_METADATA_FILE_BYTES: u64 = 128 * 1024 * 1024;
const MAX_SHRED_FILE_BYTES: u64 = 512 * 1024 * 1024;
const MAX_PURGE_SHRED_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_DOWNLOADS_SCAN_FILES: usize = 2_000;
const MAX_FOLDER_SANITIZE_FILES: usize = 10_000;
const MAX_FOLDER_DEPTH: usize = 32;
const MAX_STREAMS_PER_FILE: usize = 4_096;
const MAX_REG_ENUM_ENTRIES: u32 = 4_096;
const MAX_REG_TREE_KEYS: usize = 16_384;
const MAX_REG_TREE_DEPTH: usize = 32;
const MAX_VOLUME_SCAN_ENTRIES: usize = 200_000;
const MAX_DIR_SIZE_WALK_ENTRIES: usize = 20_000;
const MAX_MFT_SCRUB_SLOTS: usize = 16_384;
const SHRED_CHUNK_BYTES: usize = 64 * 1024;

const FILETIME_TICKS_PER_DAY: u64 = 86_400 * 10_000_000;
const FILETIME_EPOCH_DAYS_TO_UNIX: i64 = 134_774;

const PNG_SIGNATURE: [u8; 8] = [137, 80, 78, 71, 13, 10, 26, 10];

const AUTORUN_POLICY_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer";
const AUTORUN_VALUE_NAME: &str = "NoDriveTypeAutoRun";
const STORAGE_POLICIES_SUBKEY: &str = r"SYSTEM\CurrentControlSet\Control\StorageDevicePolicies";
const USBSTOR_SERVICE_SUBKEY: &str = r"SYSTEM\CurrentControlSet\Services\USBSTOR";
const USBSTOR_ENUM_SUBKEY: &str = r"SYSTEM\CurrentControlSet\Enum\USBSTOR";

const EXPLORER_MRU_KEYS: &[&str] = &[
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU",
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths",
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\WordWheelQuery",
];
const OPEN_SAVE_PIDL_MRU_KEY: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\OpenSavePidlMRU";
const SHELLBAGS_PARENT_KEY: &str =
    r"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell";
const SHELLBAGS_BAGMRU_KEY: &str =
    r"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\BagMRU";
const SHELLBAGS_BAGS_KEY: &str =
    r"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\Bags";
const MOUNT_POINTS2_KEY: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2";
const EXPLORER_PARENT_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer";
const RECENT_DOCS_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs";

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Exact Win64 `WIN32_FIND_STREAM_DATA` layout (`fileapi.h`):
/// `LARGE_INTEGER StreamSize` (`i64`, 8 bytes) + `WCHAR cStreamName[MAX_PATH + 36]` (`[u16; 296]`, 592 bytes)
/// = `600` bytes total, `align_of == 8`.
#[repr(C)]
#[derive(Clone, Copy)]
struct Win32FindStreamData {
    stream_size: i64,
    c_stream_name: [u16; 296],
}

impl Default for Win32FindStreamData {
    fn default() -> Self {
        Self {
            stream_size: 0,
            c_stream_name: [0u16; 296],
        }
    }
}

/// Exact Win32 `PREVENT_MEDIA_REMOVAL` (`winioctl.h`, 1 byte).
#[repr(C)]
#[derive(Clone, Copy)]
struct PreventMediaRemoval {
    prevent_media_removal: u8,
}

/// Exact Win32 `FILETIME` (`minwindef.h`, 8 bytes).
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Win32FileTime {
    dw_low_date_time: u32,
    dw_high_date_time: u32,
}

/// Exact Win64 `USN_JOURNAL_DATA_V0` (`winioctl.h`, 56 bytes, `align_of == 8`).
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct UsnJournalDataV0 {
    usn_journal_id: u64,
    first_usn: i64,
    next_usn: i64,
    lowest_valid_usn: i64,
    max_usn: i64,
    maximum_size: u64,
    allocation_delta: u64,
}

/// Exact Win64 `DELETE_USN_JOURNAL_DATA` (`winioctl.h`, 16 bytes, `align_of == 8`).
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct DeleteUsnJournalData {
    usn_journal_id: u64,
    delete_flags: u32,
    _pad: u32,
}

// ---------------------------------------------------------------------------
// Win32 FFI declarations (exact signature parity across `rustwin-vram`)
// ---------------------------------------------------------------------------

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LoadLibraryExW(lpLibFileName: *const u16, hFile: isize, dwFlags: u32) -> isize;
    fn FreeLibrary(hLibModule: isize) -> i32;
    fn GetProcAddress(hModule: isize, lpProcName: *const u8) -> *const c_void;
    fn CreateFileW(
        lpFileName: *const u16,
        dwDesiredAccess: u32,
        dwShareMode: u32,
        lpSecurityAttributes: *const c_void,
        dwCreationDisposition: u32,
        dwFlagsAndAttributes: u32,
        hTemplateFile: isize,
    ) -> isize;
    fn DeviceIoControl(
        hDevice: isize,
        dwIoControlCode: u32,
        lpInBuffer: *const c_void,
        nInBufferSize: u32,
        lpOutBuffer: *mut c_void,
        nOutBufferSize: u32,
        lpBytesReturned: *mut u32,
        lpOverlapped: *mut c_void,
    ) -> i32;
    fn DeleteFileW(lpFileName: *const u16) -> i32;
    fn MoveFileExW(
        lpExistingFileName: *const u16,
        lpNewFileName: *const u16,
        dwFlags: u32,
    ) -> i32;
    fn FindClose(hFindFile: isize) -> i32;
    fn CloseHandle(hObject: isize) -> i32;
    fn GetLastError() -> u32;
    fn GetLogicalDrives() -> u32;
    fn GetDriveTypeW(lpRootPathName: *const u16) -> u32;
    fn GetVolumeInformationW(
        lpRootPathName: *const u16,
        lpVolumeNameBuffer: *mut u16,
        nVolumeNameSize: u32,
        lpVolumeSerialNumber: *mut u32,
        lpMaximumComponentLength: *mut u32,
        lpFileSystemFlags: *mut u32,
        lpFileSystemNameBuffer: *mut u16,
        nFileSystemNameSize: u32,
    ) -> i32;
    fn GetDiskFreeSpaceExW(
        lpDirectoryName: *const u16,
        lpFreeBytesAvailableToCaller: *mut u64,
        lpTotalNumberOfBytes: *mut u64,
        lpTotalNumberOfFreeBytes: *mut u64,
    ) -> i32;
    fn GetSystemDirectoryW(lpBuffer: *mut u16, uSize: u32) -> u32;
    fn GetSystemWindowsDirectoryW(lpBuffer: *mut u16, uSize: u32) -> u32;
    fn SetFileAttributesW(lpFileName: *const u16, dwFileAttributes: u32) -> i32;
    fn FileTimeToLocalFileTime(
        lpFileTime: *const Win32FileTime,
        lpLocalFileTime: *mut Win32FileTime,
    ) -> i32;
    fn GetFullPathNameW(
        lpFileName: *const u16,
        nBufferLength: u32,
        lpBuffer: *mut u16,
        lpFilePart: *mut *mut u16,
    ) -> u32;
    fn GetLongPathNameW(
        lpszShortPath: *const u16,
        lpszLongPath: *mut u16,
        cchBuffer: u32,
    ) -> u32;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn RegOpenKeyExW(
        hKey: isize,
        lpSubKey: *const u16,
        ulOptions: u32,
        samDesired: u32,
        phkResult: *mut isize,
    ) -> u32;
    fn RegCreateKeyExW(
        hKey: isize,
        lpSubKey: *const u16,
        reserved: u32,
        lpClass: *const u16,
        dwOptions: u32,
        samDesired: u32,
        lpSecurityAttributes: *const c_void,
        phkResult: *mut isize,
        lpdwDisposition: *mut u32,
    ) -> u32;
    fn RegQueryValueExW(
        hKey: isize,
        lpValueName: *const u16,
        lpReserved: *mut u32,
        lpType: *mut u32,
        lpData: *mut u8,
        lpcbData: *mut u32,
    ) -> u32;
    fn RegSetValueExW(
        hKey: isize,
        lpValueName: *const u16,
        reserved: u32,
        dwType: u32,
        lpData: *const u8,
        cbData: u32,
    ) -> u32;
    fn RegDeleteValueW(hKey: isize, lpValueName: *const u16) -> u32;
    fn RegDeleteTreeW(hKey: isize, lpSubKey: *const u16) -> u32;
    fn RegEnumKeyExW(
        hKey: isize,
        dwIndex: u32,
        lpName: *mut u16,
        lpcchName: *mut u32,
        lpReserved: *mut u32,
        lpClass: *mut u16,
        lpcchClass: *mut u32,
        lpftLastWriteTime: *mut u64,
    ) -> u32;
    fn RegEnumValueW(
        hKey: isize,
        dwIndex: u32,
        lpValueName: *mut u16,
        lpcchValueName: *mut u32,
        lpReserved: *mut u32,
        lpType: *mut u32,
        lpData: *mut u8,
        lpcbData: *mut u32,
    ) -> u32;
    fn RegCloseKey(hKey: isize) -> u32;
}

type FnFindFirstStreamW = unsafe extern "system" fn(
    lp_file_name: *const u16,
    info_level: u32,
    lp_find_stream_data: *mut Win32FindStreamData,
    dw_flags: u32,
) -> isize;

type FnFindNextStreamW = unsafe extern "system" fn(
    h_find_stream: isize,
    lp_find_stream_data: *mut Win32FindStreamData,
) -> i32;

type FnBCryptGenRandom = unsafe extern "system" fn(
    h_algorithm: *mut c_void,
    pb_buffer: *mut u8,
    cb_buffer: u32,
    dw_flags: u32,
) -> i32;

// ---------------------------------------------------------------------------
// RAII Win32 handle guards
// ---------------------------------------------------------------------------

struct ModuleGuard(isize);

impl Drop for ModuleGuard {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: Valid HMODULE obtained via `LoadLibraryExW` and owned by this guard.
            unsafe {
                let _ = FreeLibrary(self.0);
            }
        }
    }
}

struct HandleGuard(isize);

impl Drop for HandleGuard {
    fn drop(&mut self) {
        if self.0 != 0 && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: Valid Win32 HANDLE owned exclusively by this guard.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

struct FindHandleGuard(isize);

impl Drop for FindHandleGuard {
    fn drop(&mut self) {
        if self.0 != 0 && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: Valid search handle returned by `FindFirstStreamW` and owned by this guard.
            unsafe {
                let _ = FindClose(self.0);
            }
        }
    }
}

struct HKeyGuard(isize);

impl Drop for HKeyGuard {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: Valid HKEY returned by `RegOpenKeyExW` or `RegCreateKeyExW`.
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Shared internal helpers (UTF-16, DLL loading, path safety, CSPRNG, Registry)
// ---------------------------------------------------------------------------

fn to_wide_nul_str(s: &str) -> Result<Vec<u16>, String> {
    if s.is_empty() {
        return Err("empty string".into());
    }
    if s.contains('\0') {
        return Err("string contains embedded NUL".into());
    }
    Ok(OsStr::new(s).encode_wide().chain(Some(0)).collect())
}

fn to_wide_nul_os(s: &OsStr) -> Result<Vec<u16>, String> {
    let mut wide: Vec<u16> = s.encode_wide().collect();
    if wide.is_empty() {
        return Err("empty path".into());
    }
    if wide.contains(&0) {
        return Err("path contains embedded NUL".into());
    }
    wide.push(0);
    Ok(wide)
}

fn wide_buf_to_string(buf: &[u16]) -> String {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..len])
}

fn load_system32_module(dll_name: &str) -> Result<ModuleGuard, String> {
    let wide = to_wide_nul_str(dll_name)?;
    // SAFETY: `wide` is NUL-terminated UTF-16; `LOAD_LIBRARY_SEARCH_SYSTEM32` strictly
    // restricts DLL resolution to `%SystemRoot%\System32`.
    let hmod = unsafe { LoadLibraryExW(wide.as_ptr(), 0, LOAD_LIBRARY_SEARCH_SYSTEM32) };
    if hmod == 0 {
        // SAFETY: `GetLastError` is thread-local and always safe to call.
        let err = unsafe { GetLastError() };
        return Err(format!("LoadLibraryExW({dll_name}) failed: error {err}"));
    }
    Ok(ModuleGuard(hmod))
}

fn resolve_proc(module: &ModuleGuard, sym_nul: &[u8]) -> Result<*const c_void, String> {
    // SAFETY: `module.0` is a valid HMODULE and `sym_nul` is NUL-terminated ASCII.
    let ptr = unsafe { GetProcAddress(module.0, sym_nul.as_ptr()) };
    if ptr.is_null() {
        let name = String::from_utf8_lossy(sym_nul.strip_suffix(b"\0").unwrap_or(sym_nul));
        return Err(format!("GetProcAddress({name}) failed"));
    }
    Ok(ptr)
}

fn is_reparse_meta(meta: &fs::Metadata) -> bool {
    meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

fn check_local_drive_syntax(path: &Path, allow_drive_root: bool) -> Result<&str, String> {
    let raw = path
        .to_str()
        .ok_or_else(|| "path contains invalid UTF-8".to_string())?;
    if raw.contains('\0') {
        return Err("path contains embedded NUL".into());
    }
    if raw.starts_with(r"\\") || raw.starts_with(r"\??\") || raw.starts_with("//") {
        return Err("UNC, verbatim, and device namespace paths are rejected".into());
    }
    let bytes = raw.as_bytes();
    let min_len = if allow_drive_root { 3 } else { 4 };
    if bytes.len() < min_len {
        return Err("path must be an absolute local drive path".into());
    }
    if !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || !matches!(bytes[2], b'\\' | b'/') {
        return Err("path must start with an absolute local drive prefix (e.g. X:\\)".into());
    }
    if raw[2..].contains(':') {
        return Err("colon (:) outside drive prefix is rejected".into());
    }
    Ok(raw)
}

fn resolve_full_long_path(path: &Path) -> Result<PathBuf, String> {
    let wide = to_wide_nul_os(path.as_os_str())?;
    // SAFETY: `wide` is NUL-terminated UTF-16; probing required buffer length with null buffer.
    let needed = unsafe { GetFullPathNameW(wide.as_ptr(), 0, null_mut(), null_mut()) };
    if needed == 0 {
        // SAFETY: `GetLastError` is always safe to call.
        let err = unsafe { GetLastError() };
        return Err(format!("GetFullPathNameW failed: error {err}"));
    }
    let mut full_buf = vec![0u16; needed as usize + 1];
    // SAFETY: `full_buf` has capacity `full_buf.len()` UTF-16 code units.
    let written = unsafe {
        GetFullPathNameW(
            wide.as_ptr(),
            full_buf.len() as u32,
            full_buf.as_mut_ptr(),
            null_mut(),
        )
    };
    if written == 0 || (written as usize) >= full_buf.len() {
        // SAFETY: `GetLastError` is always safe to call.
        let err = unsafe { GetLastError() };
        return Err(format!("GetFullPathNameW read failed: error {err}"));
    }
    full_buf.truncate(written as usize + 1);
    full_buf[written as usize] = 0;

    // Expand 8.3 short names when the path (or an existing ancestor directory) exists on disk.
    // SAFETY: `full_buf` is NUL-terminated UTF-16; probing required buffer length.
    let long_needed = unsafe { GetLongPathNameW(full_buf.as_ptr(), null_mut(), 0) };
    if long_needed > 0 {
        let mut long_buf = vec![0u16; long_needed as usize + 1];
        // SAFETY: `long_buf` has capacity `long_buf.len()` UTF-16 code units.
        let long_written = unsafe {
            GetLongPathNameW(
                full_buf.as_ptr(),
                long_buf.as_mut_ptr(),
                long_buf.len() as u32,
            )
        };
        if long_written > 0 && (long_written as usize) < long_buf.len() {
            return Ok(PathBuf::from(String::from_utf16_lossy(
                &long_buf[..long_written as usize],
            )));
        }
    }

    // If the leaf does not exist yet, still expand 8.3 short names on the deepest existing ancestor
    // so e.g. `X:\PROGRA~1\nonexistent.txt` resolves to `X:\Program Files\nonexistent.txt`.
    let full_path = PathBuf::from(String::from_utf16_lossy(&full_buf[..written as usize]));
    let mut tail_parts: Vec<std::ffi::OsString> = Vec::new();
    let mut ancestor = full_path.as_path();
    while let (Some(parent), Some(name)) = (ancestor.parent(), ancestor.file_name()) {
        tail_parts.push(name.to_os_string());
        ancestor = parent;
        if let Ok(w_anc) = to_wide_nul_os(ancestor.as_os_str()) {
            // SAFETY: `w_anc` is NUL-terminated UTF-16; probing required buffer length.
            let anc_needed = unsafe { GetLongPathNameW(w_anc.as_ptr(), null_mut(), 0) };
            if anc_needed > 0 {
                let mut anc_buf = vec![0u16; anc_needed as usize + 1];
                // SAFETY: `anc_buf` has capacity `anc_buf.len()` UTF-16 code units.
                let anc_written = unsafe {
                    GetLongPathNameW(
                        w_anc.as_ptr(),
                        anc_buf.as_mut_ptr(),
                        anc_buf.len() as u32,
                    )
                };
                if anc_written > 0 && (anc_written as usize) < anc_buf.len() {
                    let mut expanded = PathBuf::from(String::from_utf16_lossy(
                        &anc_buf[..anc_written as usize],
                    ));
                    for part in tail_parts.into_iter().rev() {
                        expanded.push(part);
                    }
                    return Ok(expanded);
                }
            }
        }
    }

    Ok(full_path)
}

fn validate_existing_local_file(path: &Path) -> Result<(PathBuf, fs::Metadata), String> {
    let raw = check_local_drive_syntax(path, false)?;
    if raw.ends_with('\\') || raw.ends_with('/') {
        return Err("path points to a directory, not a regular file".into());
    }
    if !has_no_reparse_in_chain(path) {
        return Err("refusing file operation through reparse point / junction".into());
    }
    let resolved = resolve_full_long_path(path)?;
    check_local_drive_syntax(&resolved, false)?;
    if !has_no_reparse_in_chain(&resolved) {
        return Err("refusing file operation through resolved reparse point / junction".into());
    }
    let meta = fs::symlink_metadata(&resolved)
        .map_err(|e| format!("failed to stat target file: {e}"))?;
    if is_reparse_meta(&meta) {
        return Err("refusing operation on symlink or reparse point".into());
    }
    if !meta.is_file() {
        return Err("target path is not a regular file".into());
    }
    Ok((resolved, meta))
}

fn validate_existing_local_dir(dir: &Path) -> Result<PathBuf, String> {
    check_local_drive_syntax(dir, true)?;
    if !has_no_reparse_in_chain(dir) {
        return Err("refusing directory operation through reparse point / junction".into());
    }
    let resolved = resolve_full_long_path(dir)?;
    check_local_drive_syntax(&resolved, true)?;
    if !has_no_reparse_in_chain(&resolved) {
        return Err("refusing directory operation through resolved reparse point / junction".into());
    }
    let meta = fs::symlink_metadata(&resolved)
        .map_err(|e| format!("failed to stat target directory: {e}"))?;
    if is_reparse_meta(&meta) {
        return Err("refusing operation on symlink or junction directory".into());
    }
    if !meta.is_dir() {
        return Err("target path is not a directory".into());
    }
    Ok(resolved)
}

fn system_windows_dir() -> Option<PathBuf> {
    let mut buf = [0u16; 520];
    // SAFETY: `buf` is a writable UTF-16 buffer of length `buf.len()`.
    let len = unsafe { GetSystemWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
    if len == 0 || (len as usize) >= buf.len() {
        return None;
    }
    let s = String::from_utf16_lossy(&buf[..len as usize]);
    (!s.is_empty()).then(|| PathBuf::from(s))
}

/// Resolves an allowlisted Windows System32 executable (`defrag.exe` or `cipher.exe`) strictly
/// via `GetSystemDirectoryW` with zero hardcoded drive/directory literals and reparse validation.
fn system32_executable(exe_name: &str) -> Result<PathBuf, String> {
    if !matches!(exe_name, "defrag.exe" | "cipher.exe") {
        return Err(format!("refusing non-allowlisted system executable: '{exe_name}'"));
    }
    let mut buf = [0u16; 520];
    // SAFETY: `buf` is a writable UTF-16 buffer of length `buf.len()`.
    let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
    if len == 0 || (len as usize) >= buf.len() {
        return Err("GetSystemDirectoryW failed".into());
    }
    let sys32 = PathBuf::from(String::from_utf16_lossy(&buf[..len as usize]));
    let exe_path = sys32.join(exe_name);
    if !has_no_reparse_in_chain(&exe_path) {
        return Err(format!(
            "refusing to run system executable through reparse point: {}",
            exe_path.display()
        ));
    }
    let meta = fs::symlink_metadata(&exe_path)
        .map_err(|e| format!("system executable '{}' unavailable: {e}", exe_path.display()))?;
    if is_reparse_meta(&meta) || !meta.is_file() {
        return Err(format!(
            "system executable '{}' is not a regular file",
            exe_path.display()
        ));
    }
    Ok(exe_path)
}

fn clear_readonly_if_needed(path: &Path, meta: &fs::Metadata) {
    if (meta.file_attributes() & FILE_ATTRIBUTE_READONLY) != 0
        && has_no_reparse_in_chain(path)
        && let Ok(wide) = to_wide_nul_os(path.as_os_str())
    {
        let next_attrs = meta.file_attributes() & !FILE_ATTRIBUTE_READONLY;
        let attrs = if next_attrs == 0 {
            FILE_ATTRIBUTE_NORMAL
        } else {
            next_attrs
        };
        // SAFETY: `wide` is a validated NUL-terminated UTF-16 local path.
        unsafe {
            let _ = SetFileAttributesW(wide.as_ptr(), attrs);
        }
    }
}

fn remove_file_safe(path: &Path) -> Result<(), String> {
    if !has_no_reparse_in_chain(path) {
        return Err("refusing file delete through reparse point / junction".into());
    }
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("failed to stat file for removal: {e}"))?;
    if is_reparse_meta(&meta) {
        return fs::remove_file(path)
            .or_else(|_| fs::remove_dir(path))
            .map_err(|e| format!("failed to unlink reparse link: {e}"));
    }
    if !meta.is_file() {
        return Err("target is not a regular file".into());
    }
    clear_readonly_if_needed(path, &meta);
    delete_file_posix(path).or_else(|_| {
        fs::remove_file(path).map_err(|e| format!("remove_file failed: {e}"))
    })
}

/// Recursively deletes a local directory tree without ever following symlinks, junctions,
/// or mount points (reparse entries are unlinked directly without descending into targets).
fn remove_dir_tree_safe(root: &Path) -> Result<usize, String> {
    if !has_no_reparse_in_chain(root) {
        return Err("refusing directory tree delete through reparse point / junction".into());
    }
    let root_meta = fs::symlink_metadata(root)
        .map_err(|e| format!("failed to stat directory for removal: {e}"))?;
    if is_reparse_meta(&root_meta) {
        return Err("refusing to traverse reparse point root".into());
    }
    if !root_meta.is_dir() {
        return Err("target is not a directory".into());
    }

    let mut stack: Vec<(PathBuf, bool)> = vec![(root.to_path_buf(), false)];
    let mut removed_count = 0usize;

    while let Some((dir_path, ready_to_remove)) = stack.pop() {
        if ready_to_remove {
            if let Ok(meta) = fs::symlink_metadata(&dir_path) {
                clear_readonly_if_needed(&dir_path, &meta);
            }
            if fs::remove_dir(&dir_path).is_ok() {
                removed_count += 1;
            }
            continue;
        }
        if !has_no_reparse_in_chain(&dir_path) {
            continue;
        }
        stack.push((dir_path.clone(), true));

        let Ok(rd) = fs::read_dir(&dir_path) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if is_reparse_meta(&meta) {
                // Unlink the symlink/junction itself — NEVER descend into its target!
                if meta.is_dir() {
                    let _ = fs::remove_dir(&p);
                } else {
                    let _ = fs::remove_file(&p);
                }
                removed_count += 1;
                continue;
            }
            if meta.is_dir() {
                stack.push((p, false));
            } else {
                clear_readonly_if_needed(&p, &meta);
                if delete_file_posix(&p).is_ok() || fs::remove_file(&p).is_ok() {
                    removed_count += 1;
                }
            }
        }
    }

    if root.exists() {
        return Err(format!(
            "directory '{}' could not be completely removed (files may be in use)",
            root.display()
        ));
    }
    Ok(removed_count)
}

fn fill_csprng(buf: &mut [u8]) -> Result<(), String> {
    if buf.is_empty() {
        return Ok(());
    }
    let bcrypt = load_system32_module("bcrypt.dll")?;
    let proc_ptr = resolve_proc(&bcrypt, b"BCryptGenRandom\0")?;
    // SAFETY: `BCryptGenRandom` signature matches Windows CNG `bcrypt.h` ABI.
    let gen_random: FnBCryptGenRandom =
        unsafe { std::mem::transmute::<*const c_void, FnBCryptGenRandom>(proc_ptr) };

    for chunk in buf.chunks_mut(u32::MAX as usize) {
        // SAFETY: `null_mut()` algorithm handle is required with `BCRYPT_USE_SYSTEM_PREFERRED_RNG`;
        // `chunk` is a valid writable byte slice of length `chunk.len()`.
        let status = unsafe {
            gen_random(
                null_mut(),
                chunk.as_mut_ptr(),
                chunk.len() as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status < 0 {
            return Err(format!("BCryptGenRandom failed: NTSTATUS 0x{:08X}", status as u32));
        }
    }
    Ok(())
}

fn reg_open(root: isize, subkey: &str, sam: u32) -> Option<HKeyGuard> {
    let wide = to_wide_nul_str(subkey).ok()?;
    let mut hkey: isize = 0;
    // SAFETY: `wide` is NUL-terminated UTF-16; resulting HKEY is wrapped in `HKeyGuard`.
    let rc = unsafe { RegOpenKeyExW(root, wide.as_ptr(), 0, sam, &raw mut hkey) };
    (rc == ERROR_SUCCESS && hkey != 0).then_some(HKeyGuard(hkey))
}

fn reg_create(root: isize, subkey: &str, sam: u32) -> Result<HKeyGuard, String> {
    let wide = to_wide_nul_str(subkey)?;
    let mut hkey: isize = 0;
    let mut disp: u32 = 0;
    // SAFETY: `wide` is NUL-terminated UTF-16; resulting HKEY is wrapped in `HKeyGuard`.
    let rc = unsafe {
        RegCreateKeyExW(
            root,
            wide.as_ptr(),
            0,
            null(),
            0,
            sam,
            null(),
            &raw mut hkey,
            &raw mut disp,
        )
    };
    if rc != ERROR_SUCCESS || hkey == 0 {
        return Err(format!("RegCreateKeyExW({subkey}) failed: error {rc}"));
    }
    Ok(HKeyGuard(hkey))
}

fn reg_query_dword(root: isize, subkey: &str, value_name: &str) -> Option<u32> {
    let key = reg_open(root, subkey, KEY_READ | KEY_WOW64_64KEY)?;
    let vn = to_wide_nul_str(value_name).ok()?;
    let mut ty: u32 = 0;
    let mut val: u32 = 0;
    let mut cb: u32 = size_of::<u32>() as u32;
    // SAFETY: `key.0` is an open HKEY; `val` is a valid 4-byte output buffer.
    let rc = unsafe {
        RegQueryValueExW(
            key.0,
            vn.as_ptr(),
            null_mut(),
            &raw mut ty,
            (&raw mut val).cast::<u8>(),
            &raw mut cb,
        )
    };
    (rc == ERROR_SUCCESS && ty == REG_DWORD && cb == size_of::<u32>() as u32).then_some(val)
}

fn reg_set_dword(root: isize, subkey: &str, value_name: &str, value: u32) -> Result<(), String> {
    let key = reg_create(root, subkey, KEY_SET_VALUE | KEY_WOW64_64KEY)?;
    let vn = to_wide_nul_str(value_name)?;
    let bytes = value.to_le_bytes();
    // SAFETY: `key.0` is an open writable HKEY; `bytes` is a valid 4-byte `REG_DWORD` buffer.
    let rc = unsafe {
        RegSetValueExW(
            key.0,
            vn.as_ptr(),
            0,
            REG_DWORD,
            bytes.as_ptr(),
            bytes.len() as u32,
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(format!(
            "RegSetValueExW({subkey}\\{value_name}) failed: error {rc}"
        ));
    }
    Ok(())
}

fn reg_enum_subkeys(hkey: isize) -> Vec<String> {
    let mut out = Vec::new();
    let mut name_buf = [0u16; 512];
    for idx in 0..MAX_REG_ENUM_ENTRIES {
        let mut name_len = name_buf.len() as u32;
        // SAFETY: `hkey` is an open HKEY and `name_buf` holds `name_len` UTF-16 units.
        let rc = unsafe {
            RegEnumKeyExW(
                hkey,
                idx,
                name_buf.as_mut_ptr(),
                &raw mut name_len,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
            )
        };
        if rc == ERROR_NO_MORE_ITEMS {
            break;
        }
        if rc == ERROR_MORE_DATA {
            continue;
        }
        if rc != ERROR_SUCCESS {
            break;
        }
        let len = (name_len as usize).min(name_buf.len());
        if len > 0 {
            out.push(String::from_utf16_lossy(&name_buf[..len]));
        }
    }
    out
}

fn reg_enum_values(hkey: isize) -> Vec<(String, u64)> {
    let mut out = Vec::new();
    let mut name_buf = [0u16; 512];
    for idx in 0..MAX_REG_ENUM_ENTRIES {
        let mut name_len = name_buf.len() as u32;
        let mut data_len: u32 = 0;
        let mut val_type: u32 = 0;
        // SAFETY: `hkey` is an open HKEY; passing `null_mut()` for `lpData` queries `cbData` safely.
        let rc = unsafe {
            RegEnumValueW(
                hkey,
                idx,
                name_buf.as_mut_ptr(),
                &raw mut name_len,
                null_mut(),
                &raw mut val_type,
                null_mut(),
                &raw mut data_len,
            )
        };
        if rc == ERROR_NO_MORE_ITEMS {
            break;
        }
        if rc == ERROR_MORE_DATA {
            continue;
        }
        if rc != ERROR_SUCCESS {
            break;
        }
        let len = (name_len as usize).min(name_buf.len());
        out.push((String::from_utf16_lossy(&name_buf[..len]), u64::from(data_len)));
    }
    out
}

fn reg_count_tree(root: isize, subkey: &str) -> (usize, usize, u64) {
    let mut stack: Vec<(String, usize)> = vec![(subkey.to_string(), 0)];
    let mut subkeys_total = 0usize;
    let mut values_total = 0usize;
    let mut bytes_total = 0u64;
    let mut visited_keys = 0usize;

    while let Some((cur_key, depth)) = stack.pop() {
        if visited_keys >= MAX_REG_TREE_KEYS {
            break;
        }
        let Some(k) = reg_open(root, &cur_key, KEY_READ | KEY_WOW64_64KEY) else {
            continue;
        };
        visited_keys += 1;
        for (_name, cb) in reg_enum_values(k.0) {
            values_total += 1;
            bytes_total = bytes_total.saturating_add(cb);
        }
        let children = reg_enum_subkeys(k.0);
        subkeys_total += children.len();
        if depth < MAX_REG_TREE_DEPTH {
            for child in children {
                if visited_keys + stack.len() >= MAX_REG_TREE_KEYS {
                    break;
                }
                stack.push((format!(r"{cur_key}\{child}"), depth + 1));
            }
        }
    }

    (subkeys_total, values_total, bytes_total)
}

/// Strictly guarded `RegDeleteTreeW` on a direct child subkey under a verified HKCU parent key.
/// Returns `Ok(true)` if deleted, `Ok(false)` if absent, or `Err(win32_error)`.
fn reg_delete_hkcu_tree_guarded(parent_subkey: &str, child_name: &str) -> Result<bool, u32> {
    if parent_subkey.is_empty()
        || child_name.is_empty()
        || child_name.contains('\\')
        || child_name.contains('\0')
    {
        return Err(ERROR_INVALID_FUNCTION);
    }
    let Some(parent) = reg_open(
        HKEY_CURRENT_USER,
        parent_subkey,
        DELETE_ACCESS | KEY_READ | KEY_SET_VALUE | KEY_WOW64_64KEY,
    ) else {
        return Ok(false);
    };
    let Ok(wide_child) = to_wide_nul_str(child_name) else {
        return Err(ERROR_INVALID_FUNCTION);
    };
    // SAFETY: `parent.0` is an open HKCU key with `DELETE` access and `wide_child` is a verified
    // non-empty direct child subkey name (never empty/null, so `parent` itself is untouched).
    let rc = unsafe { RegDeleteTreeW(parent.0, wide_child.as_ptr()) };
    match rc {
        ERROR_SUCCESS => Ok(true),
        ERROR_FILE_NOT_FOUND => Ok(false),
        err => Err(err),
    }
}

fn roaming_appdata_dir() -> PathBuf {
    std::env::var("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| user_profile_dir().join("AppData").join("Roaming"))
}

fn local_appdata_dir() -> PathBuf {
    std::env::var("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| user_profile_dir().join("AppData").join("Local"))
}

fn downloads_dir() -> PathBuf {
    user_profile_dir().join("Downloads")
}

// ---------------------------------------------------------------------------
// Part 1: NTFS Alternate Data Streams & Lossless JPEG / PNG Metadata Stripper
// ---------------------------------------------------------------------------

/// Metadata for a single non-default NTFS Alternate Data Stream (ADS) attached to a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileStreamInfo {
    pub name: String,
    pub size_bytes: u64,
    pub is_zone_identifier: bool,
}

/// Summary report returned by [`sanitize_file_metadata`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataStripReport {
    pub file_path: String,
    pub format: &'static str,
    pub stripped_segments: usize,
    pub ads_removed: usize,
    pub bytes_before: u64,
    pub bytes_after: u64,
}

fn is_zone_identifier_stream_name(stream_name: &str) -> bool {
    stream_name.eq_ignore_ascii_case(":Zone.Identifier:$DATA")
        || stream_name
            .to_ascii_lowercase()
            .starts_with(":zone.identifier:")
}

/// Enumerates all non-default NTFS Alternate Data Streams on `path` (skipping `::$DATA`).
///
/// Validates an absolute local drive path with zero reparse points in its chain and loads
/// `FindFirstStreamW` / `FindNextStreamW` dynamically from `System32\kernel32.dll`.
/// Returns `Ok(Vec::new())` cleanly on volumes that do not support ADS (e.g. FAT32/exFAT).
pub fn list_alternate_streams(path: &Path) -> Result<Vec<FileStreamInfo>, String> {
    let (resolved, _meta) = validate_existing_local_file(path)?;
    let wide_path = to_wide_nul_os(resolved.as_os_str())?;

    let k32 = load_system32_module("kernel32.dll")?;
    let first_ptr = resolve_proc(&k32, b"FindFirstStreamW\0")?;
    let next_ptr = resolve_proc(&k32, b"FindNextStreamW\0")?;
    // SAFETY: Function pointer types match documented `fileapi.h` `FindFirstStreamW`/`FindNextStreamW` ABI.
    let find_first: FnFindFirstStreamW =
        unsafe { std::mem::transmute::<*const c_void, FnFindFirstStreamW>(first_ptr) };
    let find_next: FnFindNextStreamW =
        unsafe { std::mem::transmute::<*const c_void, FnFindNextStreamW>(next_ptr) };

    let mut data = Win32FindStreamData::default();
    // SAFETY: `wide_path` is NUL-terminated UTF-16 and `data` matches `WIN32_FIND_STREAM_DATA` (600B).
    let handle = unsafe {
        find_first(
            wide_path.as_ptr(),
            FIND_STREAM_INFO_STANDARD,
            &raw mut data,
            0,
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle == 0 {
        // SAFETY: `GetLastError` is always safe to call.
        let err = unsafe { GetLastError() };
        if matches!(
            err,
            ERROR_HANDLE_EOF | ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED
        ) {
            return Ok(Vec::new());
        }
        return Err(format!("FindFirstStreamW failed: error {err}"));
    }
    let _find_guard = FindHandleGuard(handle);

    let mut out = Vec::new();
    for _ in 0..MAX_STREAMS_PER_FILE {
        let name = wide_buf_to_string(&data.c_stream_name);
        if !name.is_empty() && !name.eq_ignore_ascii_case("::$DATA") {
            let size_bytes = u64::try_from(data.stream_size).unwrap_or(0);
            let is_zone_identifier = is_zone_identifier_stream_name(&name);
            out.push(FileStreamInfo {
                name,
                size_bytes,
                is_zone_identifier,
            });
        }

        data = Win32FindStreamData::default();
        // SAFETY: `handle` is an open search handle guarded by `_find_guard`.
        let ok = unsafe { find_next(handle, &raw mut data) };
        if ok == 0 {
            // SAFETY: `GetLastError` is always safe to call.
            let err = unsafe { GetLastError() };
            if err == ERROR_HANDLE_EOF {
                break;
            }
            return Err(format!("FindNextStreamW failed: error {err}"));
        }
    }

    Ok(out)
}

/// Removes NTFS Alternate Data Streams attached to `path` via `DeleteFileW`.
///
/// When `zone_id_only` is `true`, only `:Zone.Identifier:$DATA` (Mark-of-the-Web) streams are
/// deleted; otherwise all non-default alternate streams are removed. Returns the count removed.
pub fn strip_alternate_streams(path: &Path, zone_id_only: bool) -> Result<usize, String> {
    let (resolved, _meta) = validate_existing_local_file(path)?;
    let resolved_str = resolved
        .to_str()
        .ok_or_else(|| "resolved path contains invalid UTF-8".to_string())?;
    let streams = list_alternate_streams(&resolved)?;
    let mut removed = 0usize;

    for stream in streams {
        if zone_id_only && !stream.is_zone_identifier {
            continue;
        }
        if !stream.name.starts_with(':')
            || stream.name.contains('\\')
            || stream.name.contains('/')
            || stream.name.contains('\0')
            || stream.name.contains("..")
        {
            return Err(format!("refusing unsafe ADS stream name: {}", stream.name));
        }
        if !has_no_reparse_in_chain(&resolved) {
            return Err("refusing ADS delete through reparse point / junction".into());
        }
        let ads_full = format!("{resolved_str}{}", stream.name);
        let wide_ads = to_wide_nul_str(&ads_full)?;
        // SAFETY: `wide_ads` is a validated NUL-terminated UTF-16 `<file>:<stream>:$DATA` path.
        let ok = unsafe { DeleteFileW(wide_ads.as_ptr()) };
        if ok != 0 {
            removed += 1;
        } else {
            // SAFETY: `GetLastError` is always safe to call.
            let err = unsafe { GetLastError() };
            if err != ERROR_FILE_NOT_FOUND {
                return Err(format!(
                    "DeleteFileW({}) failed after removing {removed} stream(s): error {err}",
                    stream.name
                ));
            }
        }
    }

    Ok(removed)
}

/// Losslessly strips privacy-bearing metadata segments (`APP1`/EXIF/GPS/XMP, `APP12`, `APP13`/IPTC,
/// `COM`) from a JPEG byte buffer without re-encoding image data.
///
/// Preserves `SOI`, `APP0` (JFIF), `APP2` (ICC), `APP14` (Adobe), `DQT`, `DHT`, `SOF*`, `DRI`,
/// `SOS`, entropy-coded scan data, and `EOI` byte-for-byte. Rejects truncated or corrupt inputs.
pub fn strip_jpeg_metadata_bytes(input: &[u8]) -> Result<(Vec<u8>, usize), String> {
    if input.len() < 4 || input[0] != 0xFF || input[1] != 0xD8 {
        return Err("invalid JPEG: missing SOI (0xFF 0xD8) header".into());
    }

    let mut out = Vec::with_capacity(input.len());
    out.extend_from_slice(&[0xFF, 0xD8]);

    let mut pos = 2usize;
    let mut stripped = 0usize;
    let mut seen_sos = false;

    while pos < input.len() {
        if input[pos] != 0xFF {
            return Err(format!(
                "corrupt JPEG: expected 0xFF marker prefix at offset {pos}"
            ));
        }
        while pos < input.len() && input[pos] == 0xFF {
            pos += 1;
        }
        if pos >= input.len() {
            return Err("truncated JPEG: unexpected EOF after 0xFF marker prefix".into());
        }
        let marker = input[pos];
        pos += 1;

        match marker {
            0x00 => {
                return Err("corrupt JPEG: unexpected stuffed 0xFF00 outside scan data".into());
            }
            0xD8 => {
                return Err("corrupt JPEG: unexpected nested SOI marker".into());
            }
            0xD9 => {
                if !seen_sos {
                    return Err("corrupt JPEG: reached EOI before any SOS scan data".into());
                }
                out.extend_from_slice(&[0xFF, 0xD9]);
                return Ok((out, stripped));
            }
            0x01 | 0xD0..=0xD7 => {
                // Standalone zero-length marker (TEM / RST0..RST7).
                out.extend_from_slice(&[0xFF, marker]);
            }
            0xDA => {
                // Start of Scan (SOS): copy header + exact entropy-coded scan bytes untouched.
                let len_hi = *input
                    .get(pos)
                    .ok_or_else(|| "truncated JPEG: missing SOS length".to_string())?;
                let len_lo = *input
                    .get(pos + 1)
                    .ok_or_else(|| "truncated JPEG: missing SOS length".to_string())?;
                let seg_len = u16::from_be_bytes([len_hi, len_lo]) as usize;
                if seg_len < 2 {
                    return Err("corrupt JPEG: SOS segment length < 2".into());
                }
                let header_end = pos
                    .checked_add(seg_len)
                    .ok_or_else(|| "corrupt JPEG: SOS segment length overflow".to_string())?;
                if header_end > input.len() {
                    return Err("truncated JPEG: SOS header extends past EOF".into());
                }

                out.extend_from_slice(&[0xFF, 0xDA]);
                out.extend_from_slice(&input[pos..header_end]);
                pos = header_end;
                seen_sos = true;

                // Scan entropy-coded bytes verbatim until the next real (non-stuffed, non-RST) marker.
                let scan_start = pos;
                let mut hit_marker = false;
                while pos < input.len() {
                    if input[pos] != 0xFF {
                        pos += 1;
                        continue;
                    }
                    let ff_start = pos;
                    let next_byte = *input.get(pos + 1).ok_or_else(|| {
                        "truncated JPEG: unexpected EOF after 0xFF inside scan".to_string()
                    })?;
                    if next_byte == 0x00 {
                        // Stuffed literal 0xFF inside entropy stream.
                        pos += 2;
                        continue;
                    }
                    while pos < input.len() && input[pos] == 0xFF {
                        pos += 1;
                    }
                    if pos >= input.len() {
                        return Err(
                            "truncated JPEG: unexpected EOF after 0xFF fill inside scan".into(),
                        );
                    }
                    let m = input[pos];
                    if m == 0x00 || (0xD0..=0xD7).contains(&m) {
                        pos += 1;
                        continue;
                    }
                    out.extend_from_slice(&input[scan_start..ff_start]);
                    pos = ff_start;
                    hit_marker = true;
                    break;
                }
                if !hit_marker {
                    return Err("truncated JPEG: missing EOI (0xFF 0xD9) after scan data".into());
                }
            }
            _ => {
                // Variable-length segment: `[length: u16 BE][payload: length - 2]`.
                let len_hi = *input
                    .get(pos)
                    .ok_or_else(|| "truncated JPEG: missing segment length".to_string())?;
                let len_lo = *input
                    .get(pos + 1)
                    .ok_or_else(|| "truncated JPEG: missing segment length".to_string())?;
                let seg_len = u16::from_be_bytes([len_hi, len_lo]) as usize;
                if seg_len < 2 {
                    return Err(format!(
                        "corrupt JPEG: segment 0xFF{marker:02X} length < 2"
                    ));
                }
                let seg_end = pos
                    .checked_add(seg_len)
                    .ok_or_else(|| "corrupt JPEG: segment length overflow".to_string())?;
                if seg_end > input.len() {
                    return Err(format!(
                        "truncated JPEG: segment 0xFF{marker:02X} extends past EOF"
                    ));
                }

                // Strip EXIF/GPS/XMP (APP1=0xE1), Ducky (APP12=0xEC), IPTC/Photoshop (APP13=0xED),
                // and JPEG comments (COM=0xFE). Keep APP0/APP2/APP14/DQT/DHT/SOF*/DRI/etc.
                if matches!(marker, 0xE1 | 0xEC | 0xED | 0xFE) {
                    stripped += 1;
                } else {
                    out.extend_from_slice(&[0xFF, marker]);
                    out.extend_from_slice(&input[pos..seg_end]);
                }
                pos = seg_end;
            }
        }
    }

    Err("truncated JPEG: missing EOI (0xFF 0xD9) marker".into())
}

/// Losslessly strips metadata chunks (`tEXt`, `zTXt`, `iTXt`, `eXIf`, `tIME`, `pHYs`) from a PNG
/// byte buffer without decompressing or re-encoding image pixel data.
///
/// Preserves the 8-byte signature, critical chunks (`IHDR`, `PLTE`, `IDAT`, `IEND`), and
/// color/alpha chunks (`tRNS`, `sRGB`, `gAMA`, `cHRM`, `iCCP`, `bKGD`, `sBIT`).
/// Requires both `IHDR` and `IEND` chunks and rejects truncated or corrupt inputs cleanly.
pub fn strip_png_metadata_bytes(input: &[u8]) -> Result<(Vec<u8>, usize), String> {
    if input.len() < PNG_SIGNATURE.len() || input[..8] != PNG_SIGNATURE {
        return Err("invalid PNG: missing 8-byte PNG signature".into());
    }

    let mut out = Vec::with_capacity(input.len());
    out.extend_from_slice(&PNG_SIGNATURE);

    let mut pos = 8usize;
    let mut stripped = 0usize;
    let mut seen_ihdr = false;
    let mut seen_iend = false;

    while pos < input.len() {
        let header_end = pos
            .checked_add(8)
            .ok_or_else(|| "corrupt PNG: offset overflow".to_string())?;
        if header_end > input.len() {
            return Err("truncated PNG: incomplete chunk header".into());
        }

        let len_bytes: [u8; 4] = input[pos..pos + 4]
            .try_into()
            .map_err(|_| "truncated PNG: chunk length".to_string())?;
        let chunk_len = u32::from_be_bytes(len_bytes) as usize;
        let chunk_type = &input[pos + 4..pos + 8];
        if !chunk_type.iter().all(|b| b.is_ascii_alphabetic()) {
            return Err("corrupt PNG: invalid non-ASCII chunk type".into());
        }

        let chunk_end = header_end
            .checked_add(chunk_len)
            .and_then(|v| v.checked_add(4))
            .ok_or_else(|| "corrupt PNG: chunk size overflow".to_string())?;
        if chunk_end > input.len() {
            return Err("truncated PNG: chunk payload or CRC extends past EOF".into());
        }

        if !seen_ihdr {
            if chunk_type != b"IHDR" {
                return Err("corrupt PNG: first chunk is not IHDR".into());
            }
            seen_ihdr = true;
        }

        let is_metadata = matches!(
            chunk_type,
            b"tEXt" | b"zTXt" | b"iTXt" | b"eXIf" | b"tIME" | b"pHYs"
        );
        if is_metadata {
            stripped += 1;
        } else {
            out.extend_from_slice(&input[pos..chunk_end]);
        }

        pos = chunk_end;

        if chunk_type == b"IEND" {
            seen_iend = true;
            break;
        }
    }

    if !seen_ihdr || !seen_iend {
        return Err("corrupt PNG: missing required IHDR or IEND chunk".into());
    }

    Ok((out, stripped))
}

fn atomic_replace_file(target: &Path, data: &[u8]) -> Result<(), String> {
    let parent = target
        .parent()
        .ok_or_else(|| "target file has no parent directory".to_string())?;
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "target filename is not valid UTF-8".to_string())?;

    let pid = std::process::id();
    let mut tmp_path = parent.join(format!("{file_name}.{pid}.rwtmp"));
    let mut created_file = None;

    for attempt in 0..8u32 {
        if attempt > 0 {
            let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            tmp_path = parent.join(format!("{file_name}.{pid}.{seq}.rwtmp"));
        }
        if !has_no_reparse_in_chain(&tmp_path) {
            return Err("refusing to create atomic temp file through reparse point".into());
        }
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&tmp_path)
        {
            Ok(f) => {
                created_file = Some(f);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("create atomic temp file failed: {e}")),
        }
    }

    let mut tmp_file =
        created_file.ok_or_else(|| "failed to allocate unique atomic temp filename".to_string())?;

    if let Err(e) = tmp_file.write_all(data).and_then(|()| tmp_file.sync_all()) {
        drop(tmp_file);
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("write/fsync atomic temp file failed: {e}"));
    }
    drop(tmp_file);

    if !has_no_reparse_in_chain(target) || !has_no_reparse_in_chain(&tmp_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err("refusing atomic replace through reparse point / junction".into());
    }

    let wide_tmp = to_wide_nul_os(tmp_path.as_os_str())?;
    let wide_dst = to_wide_nul_os(target.as_os_str())?;
    // SAFETY: Both paths are NUL-terminated UTF-16 local paths verified reparse-free.
    let ok = unsafe {
        MoveFileExW(
            wide_tmp.as_ptr(),
            wide_dst.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok == 0 {
        // SAFETY: `GetLastError` is always safe to call.
        let err = unsafe { GetLastError() };
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("MoveFileExW atomic replace failed: error {err}"));
    }

    Ok(())
}

/// Strips NTFS Alternate Data Streams (`Zone.Identifier` and any other non-default streams)
/// and, for `.jpg`/`.jpeg`/`.png` files, losslessly strips EXIF/GPS/XMP/PNG metadata and
/// writes the cleaned file back atomically (`<file>.<pid>.rwtmp` + `sync_all` + `MoveFileExW`).
pub fn sanitize_file_metadata(path: &Path) -> Result<MetadataStripReport, String> {
    let (resolved, meta) = validate_existing_local_file(path)?;
    let bytes_before = meta.len();
    if bytes_before > MAX_METADATA_FILE_BYTES {
        return Err(format!(
            "refusing metadata sanitize on file > 128 MiB ({bytes_before} bytes)"
        ));
    }

    let resolved_str = resolved
        .to_str()
        .ok_or_else(|| "resolved path contains invalid UTF-8".to_string())?
        .to_string();

    let ads_removed = strip_alternate_streams(&resolved, false)?;

    let ext_lower = resolved
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();

    let format: &'static str = match ext_lower.as_str() {
        "jpg" | "jpeg" => "jpeg",
        "png" => "png",
        _ => "other",
    };

    if format == "other" {
        return Ok(MetadataStripReport {
            file_path: resolved_str,
            format,
            stripped_segments: 0,
            ads_removed,
            bytes_before,
            bytes_after: bytes_before,
        });
    }

    if !has_no_reparse_in_chain(&resolved) {
        return Err("refusing to read file through reparse point / junction".into());
    }
    let raw = fs::read(&resolved).map_err(|e| format!("failed to read image file: {e}"))?;
    let (cleaned, stripped_segments) = match format {
        "jpeg" => strip_jpeg_metadata_bytes(&raw)?,
        "png" => strip_png_metadata_bytes(&raw)?,
        _ => unreachable!(),
    };

    let bytes_after = if stripped_segments > 0 || (cleaned.len() as u64) != bytes_before {
        atomic_replace_file(&resolved, &cleaned)?;
        cleaned.len() as u64
    } else {
        bytes_before
    };

    Ok(MetadataStripReport {
        file_path: resolved_str,
        format,
        stripped_segments,
        ads_removed,
        bytes_before,
        bytes_after,
    })
}

/// Read-only privacy inspection summary returned by [`inspect_file_privacy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilePrivacyInspection {
    pub path: String,
    pub format: &'static str,
    pub ads_streams: Vec<FileStreamInfo>,
    pub strippable_segments: usize,
    pub container_warning_ru: String,
    pub container_warning_en: String,
}

/// Read-only inspection of a local file's privacy-bearing metadata without mutating the file:
/// enumerates NTFS Alternate Data Streams, counts strippable JPEG/PNG metadata segments, and
/// emits honest container-level metadata warnings for PDF, Office Open XML (`.docx`/`.xlsx`/`.pptx`),
/// and video containers (`.mp4`/`.mkv`/`.mov`).
pub fn inspect_file_privacy(path: &Path) -> Result<FilePrivacyInspection, String> {
    let (resolved, meta) = validate_existing_local_file(path)?;
    let resolved_str = resolved
        .to_str()
        .ok_or_else(|| "resolved path contains invalid UTF-8".to_string())?
        .to_string();

    let ads_streams = list_alternate_streams(&resolved)?;

    let ext_lower = resolved
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();

    let format: &'static str = match ext_lower.as_str() {
        "jpg" | "jpeg" => "jpeg",
        "png" => "png",
        "pdf" => "pdf",
        "docx" => "docx",
        "xlsx" => "xlsx",
        "pptx" => "pptx",
        "mp4" => "mp4",
        "mkv" => "mkv",
        "mov" => "mov",
        _ => "other",
    };

    let mut strippable_segments = 0usize;
    if matches!(format, "jpeg" | "png") && meta.len() <= MAX_METADATA_FILE_BYTES {
        if !has_no_reparse_in_chain(&resolved) {
            return Err("refusing to inspect file through reparse point / junction".into());
        }
        let raw = fs::read(&resolved).map_err(|e| format!("failed to read image file: {e}"))?;
        strippable_segments = match format {
            "jpeg" => strip_jpeg_metadata_bytes(&raw).map_or(0, |(_, n)| n),
            "png" => strip_png_metadata_bytes(&raw).map_or(0, |(_, n)| n),
            _ => 0,
        };
    }

    let (container_warning_ru, container_warning_en) = match format {
        "pdf" => (
            "PDF-контейнер может хранить метаданные Document Info / XMP (автор, программа, даты, история инкрементальных правок) помимо потоков NTFS ADS; встроенная очистка JPEG/PNG/ADS не модифицирует структуру PDF.".to_string(),
            "PDF containers can retain Document Info / XMP metadata (author, producer, timestamps, incremental revision history) beyond NTFS ADS streams; JPEG/PNG/ADS stripping does not rewrite PDF internals.".to_string(),
        ),
        "docx" | "xlsx" | "pptx" => (
            "Контейнер Office Open XML (DOCX/XLSX/PPTX) хранит docProps/core.xml, app.xml, авторов правок, комментарии и миниатюры помимо NTFS ADS; для полной очистки метаданных используйте инспектор документа или чистый экспорт.".to_string(),
            "Office Open XML containers (DOCX/XLSX/PPTX) store docProps/core.xml, app.xml, revision authors, comments, and thumbnails beyond NTFS ADS; use Document Inspector or a clean export to scrub container metadata.".to_string(),
        ),
        "mp4" | "mkv" | "mov" => (
            "Медиаконтейнер (MP4/MKV/MOV) может содержать атомы метаданных (moov/udta/meta, GPS, модель устройства, даты съёмки и кодер) помимо NTFS ADS; требуется перепаковка контейнера (например, ffmpeg -map_metadata -1).".to_string(),
            "Media containers (MP4/MKV/MOV) can retain container-level atoms (moov/udta/meta, GPS, device model, capture timestamps, encoder tags) beyond NTFS ADS; container remuxing (e.g. ffmpeg -map_metadata -1) is required.".to_string(),
        ),
        _ => (String::new(), String::new()),
    };

    Ok(FilePrivacyInspection {
        path: resolved_str,
        format,
        ads_streams,
        strippable_segments,
        container_warning_ru,
        container_warning_en,
    })
}

// ---------------------------------------------------------------------------
// Part 2: Windows Explorer / Filesystem Privacy Traces Audit & Cleanup
// ---------------------------------------------------------------------------

/// Read-only audit summary for one Windows Explorer / filesystem privacy trace category.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceCategory {
    pub id: &'static str,
    pub title_ru: &'static str,
    pub title_en: &'static str,
    pub item_count: usize,
    pub total_bytes: u64,
    pub detail: String,
}

/// Summary of trace cleanup execution (or `dry_run` preview).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TraceCleanResult {
    pub cleaned_items: usize,
    pub reclaimed_bytes: u64,
    pub skipped_locked: usize,
    pub notes: Vec<String>,
}

fn collect_matching_files_in_dir<F>(dir: &Path, predicate: F) -> Vec<(PathBuf, u64)>
where
    F: Fn(&str) -> bool,
{
    let mut out = Vec::new();
    if !dir.is_dir() || !has_no_reparse_in_chain(dir) {
        return out;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return out;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if is_reparse_meta(&meta) || !meta.is_file() || !has_no_reparse_in_chain(&p) {
            continue;
        }
        let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if predicate(name) {
            out.push((p, meta.len()));
        }
    }
    out
}

fn is_thumbcache_db(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    low.starts_with("thumbcache_") && low.ends_with(".db")
}

fn scan_explorer_mru_counts() -> (usize, u64, String) {
    let mut total_values = 0usize;
    let mut total_bytes = 0u64;
    let mut parts = Vec::with_capacity(4);

    for subkey in EXPLORER_MRU_KEYS {
        let label = subkey.rsplit('\\').next().unwrap_or(subkey);
        let mut count = 0usize;
        if let Some(key) = reg_open(HKEY_CURRENT_USER, subkey, KEY_READ | KEY_WOW64_64KEY) {
            for (_name, cb) in reg_enum_values(key.0) {
                count += 1;
                total_bytes = total_bytes.saturating_add(cb);
            }
        }
        total_values += count;
        parts.push(format!("{label}: {count}"));
    }

    let mut pidl_count = 0usize;
    if let Some(root) = reg_open(
        HKEY_CURRENT_USER,
        OPEN_SAVE_PIDL_MRU_KEY,
        KEY_READ | KEY_WOW64_64KEY,
    ) {
        for (_name, cb) in reg_enum_values(root.0) {
            pidl_count += 1;
            total_bytes = total_bytes.saturating_add(cb);
        }
        for sub in reg_enum_subkeys(root.0) {
            let full = format!(r"{OPEN_SAVE_PIDL_MRU_KEY}\{sub}");
            if let Some(child) = reg_open(HKEY_CURRENT_USER, &full, KEY_READ | KEY_WOW64_64KEY) {
                for (_name, cb) in reg_enum_values(child.0) {
                    pidl_count += 1;
                    total_bytes = total_bytes.saturating_add(cb);
                }
            }
        }
    }
    total_values += pidl_count;
    parts.push(format!("OpenSavePidlMRU: {pidl_count}"));

    (total_values, total_bytes, parts.join(", "))
}

fn scan_downloads_motw_files() -> Vec<(PathBuf, u64)> {
    let mut out = Vec::new();
    let dir = downloads_dir();
    if !dir.is_dir() || !has_no_reparse_in_chain(&dir) {
        return out;
    }
    let Ok(rd) = fs::read_dir(&dir) else {
        return out;
    };
    let mut checked = 0usize;
    for entry in rd.flatten() {
        if checked >= MAX_DOWNLOADS_SCAN_FILES {
            break;
        }
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if is_reparse_meta(&meta) || !meta.is_file() || !has_no_reparse_in_chain(&p) {
            continue;
        }
        checked += 1;
        if let Ok(streams) = list_alternate_streams(&p) {
            let motw_bytes: u64 = streams
                .iter()
                .filter(|s| s.is_zone_identifier)
                .map(|s| s.size_bytes)
                .sum();
            if streams.iter().any(|s| s.is_zone_identifier) {
                out.push((p, motw_bytes));
            }
        }
    }
    out
}

/// Performs a 100% read-only, non-elevated privacy trace audit across 8 Windows Explorer &
/// filesystem history categories.
pub fn scan_windows_fs_traces() -> Vec<TraceCategory> {
    let roaming = roaming_appdata_dir();
    let local = local_appdata_dir();

    // 1. Recent .lnk shortcuts
    let recent_dir = roaming.join("Microsoft").join("Windows").join("Recent");
    let recent_files = collect_matching_files_in_dir(&recent_dir, |name| {
        name.to_ascii_lowercase().ends_with(".lnk")
    });
    let recent_bytes: u64 = recent_files.iter().map(|(_, b)| *b).sum();

    // 2. Jump Lists (AutomaticDestinations + CustomDestinations)
    let auto_dest = recent_dir.join("AutomaticDestinations");
    let custom_dest = recent_dir.join("CustomDestinations");
    let mut jump_files = collect_matching_files_in_dir(&auto_dest, |_| true);
    let custom_files = collect_matching_files_in_dir(&custom_dest, |_| true);
    let auto_cnt = jump_files.len();
    let custom_cnt = custom_files.len();
    jump_files.extend(custom_files);
    let jump_bytes: u64 = jump_files.iter().map(|(_, b)| *b).sum();

    // 3. Thumbnail cache databases
    let explorer_dir = local.join("Microsoft").join("Windows").join("Explorer");
    let thumb_files = collect_matching_files_in_dir(&explorer_dir, is_thumbcache_db);
    let thumb_bytes: u64 = thumb_files.iter().map(|(_, b)| *b).sum();

    // 4. HKCU Explorer MRU history
    let (mru_count, mru_bytes, mru_detail) = scan_explorer_mru_counts();

    // 5. Downloads Zone.Identifier (MOTW) streams (top-level, bounded <= 2000 files)
    let motw_files = scan_downloads_motw_files();
    let motw_bytes: u64 = motw_files.iter().map(|(_, b)| *b).sum();

    // 6. ShellBags (BagMRU + Bags)
    let (bagmru_keys, bagmru_vals, bagmru_bytes) =
        reg_count_tree(HKEY_CURRENT_USER, SHELLBAGS_BAGMRU_KEY);
    let (bags_keys, bags_vals, bags_bytes) = reg_count_tree(HKEY_CURRENT_USER, SHELLBAGS_BAGS_KEY);
    let shellbags_count = bagmru_keys + bagmru_vals + bags_keys + bags_vals;
    let shellbags_bytes = bagmru_bytes.saturating_add(bags_bytes);

    // 7. MountPoints2 (mounted USB / volume GUIDs & drive letters)
    let mount_subkeys = reg_open(
        HKEY_CURRENT_USER,
        MOUNT_POINTS2_KEY,
        KEY_READ | KEY_WOW64_64KEY,
    )
    .map_or_else(Vec::new, |k| reg_enum_subkeys(k.0));
    let (_, _, mount_bytes) = reg_count_tree(HKEY_CURRENT_USER, MOUNT_POINTS2_KEY);

    // 8. RecentDocs MRU (HKCU)
    let (recent_docs_keys, recent_docs_vals, recent_docs_bytes) =
        reg_count_tree(HKEY_CURRENT_USER, RECENT_DOCS_KEY);
    let recent_docs_count = recent_docs_keys + recent_docs_vals;

    vec![
        TraceCategory {
            id: "recent_links",
            title_ru: "Недавние файлы (Recent .lnk)",
            title_en: "Recent Files (.lnk shortcuts)",
            item_count: recent_files.len(),
            total_bytes: recent_bytes,
            detail: format!("{} .lnk shortcuts in Recent", recent_files.len()),
        },
        TraceCategory {
            id: "jump_lists",
            title_ru: "Списки переходов (Jump Lists)",
            title_en: "App Jump Lists",
            item_count: jump_files.len(),
            total_bytes: jump_bytes,
            detail: format!("AutomaticDestinations: {auto_cnt}, CustomDestinations: {custom_cnt}"),
        },
        TraceCategory {
            id: "thumb_cache",
            title_ru: "Кэш эскизов Explorer (thumbcache)",
            title_en: "Explorer Thumbnail Cache",
            item_count: thumb_files.len(),
            total_bytes: thumb_bytes,
            detail: format!("{} thumbcache_*.db files", thumb_files.len()),
        },
        TraceCategory {
            id: "explorer_mru",
            title_ru: "История поиска и путей (Explorer MRU)",
            title_en: "Explorer Search & Path MRU (HKCU)",
            item_count: mru_count,
            total_bytes: mru_bytes,
            detail: mru_detail,
        },
        TraceCategory {
            id: "downloads_motw",
            title_ru: "Метки загрузки Zone.Identifier (Downloads)",
            title_en: "Downloads Zone.Identifier Tracking (MOTW)",
            item_count: motw_files.len(),
            total_bytes: motw_bytes,
            detail: format!(
                "{} files with :Zone.Identifier:$DATA (top-level scan <= {MAX_DOWNLOADS_SCAN_FILES})",
                motw_files.len()
            ),
        },
        TraceCategory {
            id: "shellbags",
            title_ru: "История папок ShellBags (BagMRU)",
            title_en: "Folder History ShellBags (BagMRU)",
            item_count: shellbags_count,
            total_bytes: shellbags_bytes,
            detail: format!(
                "BagMRU: {bagmru_keys} keys / {bagmru_vals} values, Bags: {bags_keys} keys / {bags_vals} values"
            ),
        },
        TraceCategory {
            id: "mount_points",
            title_ru: "История подключённых дисков (MountPoints2)",
            title_en: "Mounted Drive History (MountPoints2)",
            item_count: mount_subkeys.len(),
            total_bytes: mount_bytes,
            detail: format!(
                "{} mounted volume/USB GUID & drive letter entries in MountPoints2",
                mount_subkeys.len()
            ),
        },
        TraceCategory {
            id: "recent_docs_mru",
            title_ru: "История открытых документов (RecentDocs)",
            title_en: "Recent Documents History (RecentDocs)",
            item_count: recent_docs_count,
            total_bytes: recent_docs_bytes,
            detail: format!(
                "RecentDocs: {recent_docs_keys} subkeys / {recent_docs_vals} values"
            ),
        },
    ]
}

fn clean_file_list(
    files: &[(PathBuf, u64)],
    dry_run: bool,
    res: &mut TraceCleanResult,
) -> (usize, usize) {
    let mut removed = 0usize;
    let mut skipped = 0usize;
    for (p, sz) in files {
        if !has_no_reparse_in_chain(p) {
            skipped += 1;
            continue;
        }
        if dry_run {
            removed += 1;
            res.cleaned_items += 1;
            res.reclaimed_bytes = res.reclaimed_bytes.saturating_add(*sz);
        } else {
            match fs::remove_file(p) {
                Ok(()) => {
                    removed += 1;
                    res.cleaned_items += 1;
                    res.reclaimed_bytes = res.reclaimed_bytes.saturating_add(*sz);
                }
                Err(_) => {
                    skipped += 1;
                    res.skipped_locked += 1;
                }
            }
        }
    }
    (removed, skipped)
}

fn clean_hkcu_key_values(subkey: &str, dry_run: bool, res: &mut TraceCleanResult) -> usize {
    let sam = if dry_run {
        KEY_READ | KEY_WOW64_64KEY
    } else {
        KEY_READ | KEY_SET_VALUE | KEY_WOW64_64KEY
    };
    let Some(key) = reg_open(HKEY_CURRENT_USER, subkey, sam) else {
        return 0;
    };
    let values = reg_enum_values(key.0);
    let mut count = 0usize;
    for (name, cb) in values {
        if dry_run {
            count += 1;
            res.cleaned_items += 1;
            res.reclaimed_bytes = res.reclaimed_bytes.saturating_add(cb);
        } else {
            let wide_name: Vec<u16> = OsStr::new(&name).encode_wide().chain(Some(0)).collect();
            // SAFETY: `key.0` is opened with `KEY_SET_VALUE`; `wide_name` is NUL-terminated UTF-16.
            let rc = unsafe { RegDeleteValueW(key.0, wide_name.as_ptr()) };
            if rc == ERROR_SUCCESS {
                count += 1;
                res.cleaned_items += 1;
                res.reclaimed_bytes = res.reclaimed_bytes.saturating_add(cb);
            } else {
                res.skipped_locked += 1;
            }
        }
    }
    count
}

/// Cleans the requested Windows Explorer / filesystem privacy trace categories.
///
/// Valid category IDs: `"recent_links"`, `"jump_lists"`, `"thumb_cache"`, `"explorer_mru"`,
/// `"downloads_motw"`, `"shellbags"`, `"mount_points"`, `"recent_docs_mru"`.
/// Journals before mutation when `dry_run == false`. Skips locked files (e.g. active
/// `thumbcache_*.db`) gracefully without aborting.
pub fn clean_windows_fs_traces(
    category_ids: &[&str],
    dry_run: bool,
) -> Result<TraceCleanResult, String> {
    let mut unique_ids: Vec<&str> = Vec::new();
    let mut seen: HashSet<&str> = HashSet::new();
    for &id in category_ids {
        match id {
            "recent_links"
            | "jump_lists"
            | "thumb_cache"
            | "explorer_mru"
            | "downloads_motw"
            | "shellbags"
            | "mount_points"
            | "recent_docs_mru" => {
                if seen.insert(id) {
                    unique_ids.push(id);
                }
            }
            other => return Err(format!("unknown privacy trace category: '{other}'")),
        }
    }

    let mut res = TraceCleanResult::default();
    if unique_ids.is_empty() {
        return Ok(res);
    }

    if !dry_run {
        record_before_mutation(
            "fs_privacy",
            "clean_fs_traces",
            &unique_ids.join(","),
            "FS_TRACES",
            "present",
            "cleaned",
        )?;
    }

    let roaming = roaming_appdata_dir();
    let local = local_appdata_dir();
    let recent_dir = roaming.join("Microsoft").join("Windows").join("Recent");

    for id in unique_ids {
        match id {
            "recent_links" => {
                let files = collect_matching_files_in_dir(&recent_dir, |name| {
                    name.to_ascii_lowercase().ends_with(".lnk")
                });
                let (removed, skipped) = clean_file_list(&files, dry_run, &mut res);
                res.notes.push(format!(
                    "recent_links: {removed} {}, {skipped} skipped",
                    if dry_run { "would remove" } else { "removed" }
                ));
            }
            "jump_lists" => {
                let mut files = collect_matching_files_in_dir(
                    &recent_dir.join("AutomaticDestinations"),
                    |_| true,
                );
                files.extend(collect_matching_files_in_dir(
                    &recent_dir.join("CustomDestinations"),
                    |_| true,
                ));
                let (removed, skipped) = clean_file_list(&files, dry_run, &mut res);
                res.notes.push(format!(
                    "jump_lists: {removed} {}, {skipped} skipped",
                    if dry_run { "would remove" } else { "removed" }
                ));
            }
            "thumb_cache" => {
                let explorer_dir = local.join("Microsoft").join("Windows").join("Explorer");
                let files = collect_matching_files_in_dir(&explorer_dir, is_thumbcache_db);
                let (removed, skipped) = clean_file_list(&files, dry_run, &mut res);
                res.notes.push(format!(
                    "thumb_cache: {removed} {}, {skipped} locked/skipped",
                    if dry_run { "would remove" } else { "removed" }
                ));
            }
            "explorer_mru" => {
                let mut total = 0usize;
                for subkey in EXPLORER_MRU_KEYS {
                    total += clean_hkcu_key_values(subkey, dry_run, &mut res);
                }
                total += clean_hkcu_key_values(OPEN_SAVE_PIDL_MRU_KEY, dry_run, &mut res);
                let subkeys = reg_open(
                    HKEY_CURRENT_USER,
                    OPEN_SAVE_PIDL_MRU_KEY,
                    KEY_READ | KEY_WOW64_64KEY,
                )
                .map(|k| reg_enum_subkeys(k.0))
                .unwrap_or_default();
                for sub in subkeys {
                    let full = format!(r"{OPEN_SAVE_PIDL_MRU_KEY}\{sub}");
                    total += clean_hkcu_key_values(&full, dry_run, &mut res);
                }
                res.notes.push(format!(
                    "explorer_mru: {total} registry values {}",
                    if dry_run { "would clear" } else { "cleared" }
                ));
            }
            "downloads_motw" => {
                let motw_files = scan_downloads_motw_files();
                let mut stripped = 0usize;
                let mut skipped = 0usize;
                for (p, motw_bytes) in motw_files {
                    if !has_no_reparse_in_chain(&p) {
                        skipped += 1;
                        res.skipped_locked += 1;
                        continue;
                    }
                    if dry_run {
                        stripped += 1;
                        res.cleaned_items += 1;
                        res.reclaimed_bytes = res.reclaimed_bytes.saturating_add(motw_bytes);
                    } else {
                        match strip_alternate_streams(&p, true) {
                            Ok(n) if n > 0 => {
                                stripped += n;
                                res.cleaned_items += n;
                                res.reclaimed_bytes =
                                    res.reclaimed_bytes.saturating_add(motw_bytes);
                            }
                            Ok(_) => {}
                            Err(_) => {
                                skipped += 1;
                                res.skipped_locked += 1;
                            }
                        }
                    }
                }
                res.notes.push(format!(
                    "downloads_motw: {stripped} Zone.Identifier streams {}, {skipped} skipped (downloaded files untouched)",
                    if dry_run { "would strip" } else { "stripped" }
                ));
            }
            "shellbags" => {
                let (mru_k, mru_v, mru_b) =
                    reg_count_tree(HKEY_CURRENT_USER, SHELLBAGS_BAGMRU_KEY);
                let (bags_k, bags_v, bags_b) =
                    reg_count_tree(HKEY_CURRENT_USER, SHELLBAGS_BAGS_KEY);
                let mru_total = mru_k + mru_v;
                let bags_total = bags_k + bags_v;
                let mut cleared = 0usize;
                let mut skipped = 0usize;
                if dry_run {
                    cleared = mru_total + bags_total;
                    res.cleaned_items += cleared;
                    res.reclaimed_bytes = res
                        .reclaimed_bytes
                        .saturating_add(mru_b)
                        .saturating_add(bags_b);
                } else {
                    match reg_delete_hkcu_tree_guarded(SHELLBAGS_PARENT_KEY, "BagMRU") {
                        Ok(true) => {
                            let n = mru_total.max(1);
                            cleared += n;
                            res.cleaned_items += n;
                            res.reclaimed_bytes = res.reclaimed_bytes.saturating_add(mru_b);
                        }
                        Ok(false) => {}
                        Err(_) => {
                            skipped += 1;
                            res.skipped_locked += 1;
                        }
                    }
                    match reg_delete_hkcu_tree_guarded(SHELLBAGS_PARENT_KEY, "Bags") {
                        Ok(true) => {
                            let n = bags_total.max(1);
                            cleared += n;
                            res.cleaned_items += n;
                            res.reclaimed_bytes = res.reclaimed_bytes.saturating_add(bags_b);
                        }
                        Ok(false) => {}
                        Err(_) => {
                            skipped += 1;
                            res.skipped_locked += 1;
                        }
                    }
                }
                res.notes.push(format!(
                    "shellbags: {cleared} BagMRU/Bags entries {}, {skipped} skipped",
                    if dry_run { "would clear" } else { "cleared" }
                ));
            }
            "mount_points" => {
                let subkeys = reg_open(
                    HKEY_CURRENT_USER,
                    MOUNT_POINTS2_KEY,
                    KEY_READ | KEY_WOW64_64KEY,
                )
                .map_or_else(Vec::new, |k| reg_enum_subkeys(k.0));
                let mut cleared = 0usize;
                let mut skipped = 0usize;
                for sub in subkeys {
                    let full = format!(r"{MOUNT_POINTS2_KEY}\{sub}");
                    let (_, _, sub_bytes) = reg_count_tree(HKEY_CURRENT_USER, &full);
                    if dry_run {
                        cleared += 1;
                        res.cleaned_items += 1;
                        res.reclaimed_bytes = res.reclaimed_bytes.saturating_add(sub_bytes);
                    } else {
                        match reg_delete_hkcu_tree_guarded(MOUNT_POINTS2_KEY, &sub) {
                            Ok(true) => {
                                cleared += 1;
                                res.cleaned_items += 1;
                                res.reclaimed_bytes =
                                    res.reclaimed_bytes.saturating_add(sub_bytes);
                            }
                            Ok(false) => {}
                            Err(_) => {
                                skipped += 1;
                                res.skipped_locked += 1;
                            }
                        }
                    }
                }
                res.notes.push(format!(
                    "mount_points: {cleared} MountPoints2 volume entries {}, {skipped} skipped",
                    if dry_run { "would clear" } else { "cleared" }
                ));
            }
            "recent_docs_mru" => {
                let (rd_k, rd_v, rd_b) = reg_count_tree(HKEY_CURRENT_USER, RECENT_DOCS_KEY);
                let total = rd_k + rd_v;
                let mut cleared = 0usize;
                let mut skipped = 0usize;
                if dry_run {
                    cleared = total;
                    res.cleaned_items += cleared;
                    res.reclaimed_bytes = res.reclaimed_bytes.saturating_add(rd_b);
                } else {
                    match reg_delete_hkcu_tree_guarded(EXPLORER_PARENT_KEY, "RecentDocs") {
                        Ok(true) => {
                            let n = total.max(1);
                            cleared = n;
                            res.cleaned_items += n;
                            res.reclaimed_bytes = res.reclaimed_bytes.saturating_add(rd_b);
                        }
                        Ok(false) => {}
                        Err(_) => {
                            skipped += 1;
                            res.skipped_locked += 1;
                        }
                    }
                }
                res.notes.push(format!(
                    "recent_docs_mru: {cleared} RecentDocs entries {}, {skipped} skipped",
                    if dry_run { "would clear" } else { "cleared" }
                ));
            }
            _ => unreachable!(),
        }
    }

    Ok(res)
}

fn is_skipped_system_dir_name(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "system volume information"
            | "$recycle.bin"
            | "windows"
            | "program files"
            | "program files (x86)"
            | "programdata"
            | "recovery"
            | "config.msi"
            | "msocache"
            | "winsxs"
    )
}

/// Scans a local folder or removable USB volume (bounded to `max_files.min(10_000)`, skipping
/// reparse points and OS system directories) and reports or removes `:Zone.Identifier:$DATA`
/// ADS tracking streams plus `Thumbs.db` / `.DS_Store` metadata clutter.
///
/// Returns `(zone_identifier_streams, clutter_files)` found (when `dry_run == true`) or removed
/// (when `dry_run == false`).
pub fn sanitize_folder_tracking(
    dir: &Path,
    max_files: usize,
    dry_run: bool,
) -> Result<(usize, usize), String> {
    let root = validate_existing_local_dir(dir)?;
    let limit = max_files.min(MAX_FOLDER_SANITIZE_FILES);
    if limit == 0 {
        return Ok((0, 0));
    }

    let mut zone_count = 0usize;
    let mut clutter_count = 0usize;
    let mut visited_files = 0usize;
    let mut journaled = false;

    let mut stack: Vec<(PathBuf, usize)> = vec![(root.clone(), 0)];
    let root_label = root.to_string_lossy().into_owned();

    let mut ensure_journaled = || -> Result<(), String> {
        if !dry_run && !journaled {
            record_before_mutation(
                "fs_privacy",
                "sanitize_folder_tracking",
                &root_label,
                "FOLDER_TRACKING",
                "present",
                "sanitized",
            )?;
            journaled = true;
        }
        Ok(())
    };

    while let Some((cur_dir, depth)) = stack.pop() {
        if visited_files >= limit {
            break;
        }
        if !has_no_reparse_in_chain(&cur_dir) {
            continue;
        }
        let Ok(rd) = fs::read_dir(&cur_dir) else {
            continue;
        };

        for entry in rd.flatten() {
            if visited_files >= limit {
                break;
            }
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if is_reparse_meta(&meta) {
                continue;
            }
            let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
                continue;
            };

            if meta.is_dir() {
                if depth < MAX_FOLDER_DEPTH && !is_skipped_system_dir_name(name) {
                    stack.push((p, depth + 1));
                }
                continue;
            }
            if !meta.is_file() {
                continue;
            }
            visited_files += 1;

            if !has_no_reparse_in_chain(&p) {
                continue;
            }

            if name.eq_ignore_ascii_case("thumbs.db") || name.eq_ignore_ascii_case(".ds_store") {
                if dry_run {
                    clutter_count += 1;
                } else {
                    ensure_journaled()?;
                    if fs::remove_file(&p).is_ok() {
                        clutter_count += 1;
                    }
                }
                continue;
            }

            if let Ok(streams) = list_alternate_streams(&p) {
                let z_cnt = streams.iter().filter(|s| s.is_zone_identifier).count();
                if z_cnt > 0 {
                    if dry_run {
                        zone_count += z_cnt;
                    } else {
                        ensure_journaled()?;
                        if let Ok(removed) = strip_alternate_streams(&p, true) {
                            zone_count += removed;
                        }
                    }
                }
            }
        }
    }

    Ok((zone_count, clutter_count))
}

// ---------------------------------------------------------------------------
// Part 3: Honest Media-Aware Secure File Shredder (CSPRNG + POSIX Unlink)
// ---------------------------------------------------------------------------

/// Result of an honest media-aware file shred operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShredReport {
    pub path: String,
    pub bytes_overwritten: u64,
    pub media_is_ssd: Option<bool>,
    pub honest_note_ru: String,
    pub honest_note_en: String,
}

fn is_equal_or_under_dir(path: &Path, forbidden_dir: &Path) -> bool {
    let p = path
        .to_string_lossy()
        .trim_end_matches(['\\', '/'])
        .to_ascii_lowercase();
    let mut f = forbidden_dir
        .to_string_lossy()
        .trim_end_matches(['\\', '/'])
        .to_ascii_lowercase();
    if f.is_empty() {
        return false;
    }
    if p == f {
        return true;
    }
    f.push('\\');
    p.starts_with(&f)
}

fn collect_forbidden_shred_roots(target_drive: char) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let sys_drive = system_drive_letter();

    if let Some(win_dir) = system_windows_dir() {
        roots.push(win_dir);
    }
    for env_key in [
        "SystemRoot",
        "WINDIR",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramW6432",
        "ProgramData",
    ] {
        if let Ok(val) = std::env::var(env_key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                roots.push(PathBuf::from(trimmed));
            }
        }
    }
    if let Some(pf) = crate::crash_guard::known_program_files() {
        roots.push(pf);
    }
    if let Some(pd) = crate::crash_guard::known_program_data() {
        roots.push(pd);
    }

    // Also guard canonical OS root directories on both the system drive and the target volume.
    roots.push(PathBuf::from(format!("{sys_drive}:\\Windows")));
    for drive in [sys_drive, target_drive] {
        roots.push(PathBuf::from(format!("{drive}:\\Program Files")));
        roots.push(PathBuf::from(format!("{drive}:\\Program Files (x86)")));
        roots.push(PathBuf::from(format!("{drive}:\\ProgramData")));
        roots.push(PathBuf::from(format!(
            "{drive}:\\System Volume Information"
        )));
        roots.push(PathBuf::from(format!("{drive}:\\$Recycle.Bin")));
    }

    roots
}

/// Strictly validates whether `path` is allowed to be shredded.
///
/// Refuses relative paths, UNC/verbatim/device paths, NTFS ADS paths, reparse points in the
/// path chain, drive roots (`X:\`), directories, and anything inside `%SystemRoot%`,
/// `Program Files`, `Program Files (x86)`, `ProgramData`, `System Volume Information`, or
/// `$Recycle.Bin`.
pub fn is_forbidden_shred_path(path: &Path) -> Result<(), String> {
    let raw = check_local_drive_syntax(path, false)?;
    if raw.ends_with('\\') || raw.ends_with('/') {
        return Err("refusing to shred a directory path".into());
    }
    if !has_no_reparse_in_chain(path) {
        return Err("refusing to shred through reparse point / junction".into());
    }

    let resolved = resolve_full_long_path(path)?;
    let resolved_str = check_local_drive_syntax(&resolved, false)?;
    if resolved.parent().is_none() || resolved_str.trim_end_matches('\\').len() <= 2 {
        return Err("refusing to shred a drive root".into());
    }
    if !has_no_reparse_in_chain(&resolved) {
        return Err("refusing to shred through resolved reparse point / junction".into());
    }

    if let Ok(meta) = fs::symlink_metadata(&resolved) {
        if is_reparse_meta(&meta) {
            return Err("refusing to shred a symlink or reparse point".into());
        }
        if meta.is_dir() {
            return Err("refusing to shred a directory".into());
        }
    }

    let target_drive = resolved_str
        .chars()
        .next()
        .map_or_else(system_drive_letter, |c| c.to_ascii_uppercase());

    for forbidden in collect_forbidden_shred_roots(target_drive) {
        if is_equal_or_under_dir(&resolved, &forbidden) {
            return Err(format!(
                "refusing to shred protected system path under {}",
                forbidden.display()
            ));
        }
    }

    // Belt-and-suspenders check on individual path segments.
    for comp in resolved.components() {
        let seg = comp.as_os_str().to_string_lossy();
        if seg.eq_ignore_ascii_case("System Volume Information")
            || seg.eq_ignore_ascii_case("$Recycle.Bin")
        {
            return Err(format!("refusing to shred protected volume folder '{seg}'"));
        }
    }

    Ok(())
}

fn generate_obfuscated_sibling_path(target: &Path) -> Result<PathBuf, String> {
    let parent = target
        .parent()
        .ok_or_else(|| "target file has no parent directory".to_string())?;
    let mut rnd = [0u8; 16];
    fill_csprng(&mut rnd)?;
    let mut hex = String::with_capacity(32);
    for b in rnd {
        let _ = write!(hex, "{b:02x}");
    }
    Ok(parent.join(format!(".rwshred_{hex}.tmp")))
}

/// Internal core for CSPRNG single-pass overwrite, MFT-name obfuscation rename, and POSIX unlink.
/// Caller MUST validate `is_forbidden_shred_path`, `validate_existing_local_file`, and journal first.
fn shred_file_overwrite_and_unlink(resolved: &Path, file_len: u64) -> Result<u64, String> {
    if !has_no_reparse_in_chain(resolved) {
        return Err("refusing to open file for shred through reparse point / junction".into());
    }

    if let Ok(meta) = fs::symlink_metadata(resolved) {
        clear_readonly_if_needed(resolved, &meta);
    }

    // Overwrite entire file length with CSPRNG bytes in 64 KiB chunks.
    let mut file = OpenOptions::new()
        .write(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(resolved)
        .map_err(|e| format!("failed to open file for shredding: {e}"))?;

    let opened_meta = file
        .metadata()
        .map_err(|e| format!("failed to query opened file metadata: {e}"))?;
    if (opened_meta.file_attributes() & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY))
        != 0
    {
        return Err("refusing to overwrite opened handle: directory or reparse point".into());
    }

    file.seek(SeekFrom::Start(0))
        .map_err(|e| format!("seek to start failed: {e}"))?;

    let mut remaining = file_len;
    let mut chunk = vec![0u8; SHRED_CHUNK_BYTES];
    let mut overwritten = 0u64;
    while remaining > 0 {
        let to_write = (remaining as usize).min(chunk.len());
        fill_csprng(&mut chunk[..to_write])?;
        file.write_all(&chunk[..to_write])
            .map_err(|e| format!("CSPRNG overwrite failed after {overwritten} bytes: {e}"))?;
        overwritten += to_write as u64;
        remaining -= to_write as u64;
    }
    file.sync_all()
        .map_err(|e| format!("sync_all after CSPRNG overwrite failed: {e}"))?;
    drop(file);

    // Best-effort random sibling rename to obscure MFT filename entry before POSIX unlink.
    let mut unlink_target = resolved.to_path_buf();
    if let Ok(obfuscated) = generate_obfuscated_sibling_path(resolved)
        && has_no_reparse_in_chain(&obfuscated)
        && has_no_reparse_in_chain(resolved)
        && let (Ok(w_old), Ok(w_new)) = (
            to_wide_nul_os(resolved.as_os_str()),
            to_wide_nul_os(obfuscated.as_os_str()),
        )
    {
        // SAFETY: Both paths are verified local reparse-free NUL-terminated UTF-16 paths.
        if unsafe { MoveFileExW(w_old.as_ptr(), w_new.as_ptr(), MOVEFILE_WRITE_THROUGH) } != 0 {
            unlink_target = obfuscated;
        }
    }

    delete_file_posix(&unlink_target).or_else(|_| {
        fs::remove_file(&unlink_target).map_err(|e| format!("unlink shredded file failed: {e}"))
    })?;

    Ok(overwritten)
}

/// Performs an honest, media-aware secure file shred:
/// 1. Refuses cleanly when `confirmed == false`.
/// 2. Enforces [`is_forbidden_shred_path`], reparse-free chain, regular file, and `<= 512 MiB` cap.
/// 3. Detects HDD vs. SSD/NVMe via [`crate::storage_smart::query_volume_health`].
/// 4. Journals the operation (`"fs_privacy"`, `"shred_file"`) BEFORE mutating disk data.
/// 5. Overwrites the entire file in 64 KiB chunks using `bcrypt.dll!BCryptGenRandom` CSPRNG,
///    flushes with `sync_all()`, closes the handle, renames to a random filename in the same
///    directory to obscure the MFT entry, and unlinks via [`crate::locksmith::delete_file_posix`].
/// 6. Returns an honest RU/EN note explaining HDD physical overwrite vs. SSD/NVMe wear-leveling
///    (requiring SSD TRIM + BitLocker Full-Disk Encryption for physical erasure guarantees).
pub fn shred_file_honest(path: &Path, confirmed: bool) -> Result<ShredReport, String> {
    if !confirmed {
        return Err(
            "shred_file_honest refused: explicit confirmation (confirmed == true) is required"
                .into(),
        );
    }

    is_forbidden_shred_path(path)?;
    let (resolved, meta) = validate_existing_local_file(path)?;
    is_forbidden_shred_path(&resolved)?;

    let file_len = meta.len();
    if file_len > MAX_SHRED_FILE_BYTES {
        return Err(format!(
            "refusing to shred file larger than 512 MiB ({file_len} bytes)"
        ));
    }

    let resolved_str = resolved
        .to_str()
        .ok_or_else(|| "resolved path contains invalid UTF-8".to_string())?
        .to_string();
    let drive_letter = resolved_str
        .chars()
        .next()
        .map_or_else(system_drive_letter, |c| c.to_ascii_uppercase());
    let media_is_ssd = query_volume_health(drive_letter).and_then(|h| h.is_ssd);

    record_before_mutation(
        "fs_privacy",
        "shred_file",
        &resolved_str,
        "FILE",
        &format!("bytes={file_len}"),
        "SHREDDED",
    )?;

    let overwritten = shred_file_overwrite_and_unlink(&resolved, file_len)?;

    let (honest_note_ru, honest_note_en) = match media_is_ssd {
        Some(false) => (
            "Файл перезаписан 1 проходом CSPRNG (BCryptGenRandom), переименован и удалён через POSIX-unlink. На классическом HDD физические сектора перезаписаны (кроме ранее переназначенных дефектных секторов и теневых копий VSS).".to_string(),
            "File overwritten in 1 CSPRNG pass (BCryptGenRandom), renamed, and unlinked via POSIX semantics. On a spinning HDD physical sectors are overwritten (excluding previously remapped bad sectors and VSS shadow copies).".to_string(),
        ),
        Some(true) => (
            "Файл перезаписан 1 проходом CSPRNG и удалён, НО обнаружен SSD/NVMe: из-за wear-leveling флеш-памяти старые блоки могут оставаться в контроллере. Для гарантированного физического уничтожения данных на SSD требуются активный SSD TRIM и полнодисковое шифрование (BitLocker).".to_string(),
            "File overwritten in 1 CSPRNG pass and unlinked, BUT SSD/NVMe media was detected: flash wear-leveling may retain previous blocks inside the controller FTL. Guaranteed physical erasure on SSD requires active SSD TRIM and Full-Disk Encryption (BitLocker).".to_string(),
        ),
        None => (
            "Файл перезаписан 1 проходом CSPRNG, переименован и удалён. Тип накопителя (HDD/SSD) определить не удалось: на SSD/NVMe и флеш-накопителях wear-leveling требует активного SSD TRIM и полнодискового шифрования (BitLocker) для физической гарантии.".to_string(),
            "File overwritten in 1 CSPRNG pass, renamed, and unlinked. Storage media type (HDD/SSD) could not be determined: on SSD/NVMe or flash drives, wear-leveling requires active SSD TRIM and Full-Disk Encryption (BitLocker) for physical erasure guarantees.".to_string(),
        ),
    };

    Ok(ShredReport {
        path: resolved_str,
        bytes_overwritten: overwritten,
        media_is_ssd,
        honest_note_ru,
        honest_note_en,
    })
}

// ---------------------------------------------------------------------------
// Part 4: Removable Disks, Internal Drives & USB Security Guard
// ---------------------------------------------------------------------------

/// Per-volume security and media posture entry.
#[derive(Debug, Clone, PartialEq)]
pub struct DiskSecurityEntry {
    pub letter: String,
    pub drive_kind: String,
    pub is_removable: bool,
    pub label: String,
    pub filesystem: String,
    pub total_gb: f64,
    pub free_gb: f64,
    pub read_only_volume: bool,
    pub is_ssd: Option<bool>,
    pub bitlocker_status: String,
    pub bus_type: String,
}

/// System-wide USB & logical volume security posture snapshot.
#[derive(Debug, Clone, PartialEq)]
pub struct UsbSecurityPosture {
    pub autorun_blocked_hkcu: bool,
    pub autorun_blocked_hklm: bool,
    pub usb_write_protect: bool,
    pub usbstor_enabled: bool,
    pub usb_history_count: usize,
    pub drives: Vec<DiskSecurityEntry>,
}

fn autorun_mask_blocks_usb_and_fixed(mask: u32) -> bool {
    mask == 0xFF || (mask & (0x04 | 0x08)) == (0x04 | 0x08)
}

fn query_bitlocker_status_best_effort(letter: char, is_fixed: bool) -> String {
    let sys_drive = system_drive_letter();

    // Best-effort read-only check of Windows BitLocker status registry indicators.
    const BITLOCKER_STATUS_KEY: &str = r"SYSTEM\CurrentControlSet\Control\BitLockerStatus";
    let drive_key_colon = format!("{letter}:");
    let drive_key_plain = letter.to_string();

    for value_name in [drive_key_colon.as_str(), drive_key_plain.as_str()] {
        if let Some(v) = reg_query_dword(HKEY_LOCAL_MACHINE, BITLOCKER_STATUS_KEY, value_name) {
            return match v {
                1 => "Protected".to_string(),
                0 => "Unprotected".to_string(),
                _ => "Unknown".to_string(),
            };
        }
    }

    if is_fixed
        && letter.eq_ignore_ascii_case(&sys_drive)
        && let Some(v) = reg_query_dword(HKEY_LOCAL_MACHINE, BITLOCKER_STATUS_KEY, "BootStatus")
    {
        return match v {
            1 => "Protected".to_string(),
            0 => "Unprotected".to_string(),
            _ => "Unknown".to_string(),
        };
    }

    const FVE_STATUS_KEY: &str = r"SYSTEM\CurrentControlSet\Control\BitLocker\Status";
    if is_fixed
        && letter.eq_ignore_ascii_case(&sys_drive)
        && let Some(v) = reg_query_dword(HKEY_LOCAL_MACHINE, FVE_STATUS_KEY, "BootStatus")
    {
        return match v {
            1 => "Protected".to_string(),
            0 => "Unprotected".to_string(),
            _ => "Unknown".to_string(),
        };
    }

    "Unknown".to_string()
}

fn drive_kind_label(drive_type: u32) -> &'static str {
    match drive_type {
        DRIVE_FIXED => "Fixed",
        DRIVE_REMOVABLE => "Removable (USB)",
        DRIVE_CDROM => "CD-ROM",
        DRIVE_REMOTE => "Network",
        DRIVE_RAMDISK => "RAM Disk",
        _ => "Unknown",
    }
}

/// Performs a 100% read-only, non-elevated audit of USB security policies, USBSTOR device
/// history, and all mounted logical drives.
pub fn scan_disk_and_usb_security() -> UsbSecurityPosture {
    let autorun_blocked_hkcu =
        reg_query_dword(HKEY_CURRENT_USER, AUTORUN_POLICY_SUBKEY, AUTORUN_VALUE_NAME)
            .is_some_and(autorun_mask_blocks_usb_and_fixed);
    let autorun_blocked_hklm =
        reg_query_dword(HKEY_LOCAL_MACHINE, AUTORUN_POLICY_SUBKEY, AUTORUN_VALUE_NAME)
            .is_some_and(autorun_mask_blocks_usb_and_fixed);
    let usb_write_protect =
        reg_query_dword(HKEY_LOCAL_MACHINE, STORAGE_POLICIES_SUBKEY, "WriteProtect") == Some(1);
    let usbstor_enabled =
        reg_query_dword(HKEY_LOCAL_MACHINE, USBSTOR_SERVICE_SUBKEY, "Start") != Some(4);

    let usb_history_count = reg_open(
        HKEY_LOCAL_MACHINE,
        USBSTOR_ENUM_SUBKEY,
        KEY_READ | KEY_WOW64_64KEY,
    )
    .map_or(0, |k| reg_enum_subkeys(k.0).len());

    let (fixed_volumes, _trim_policy) = query_all_fixed_volumes_health();
    let fixed_health_by_letter: HashMap<char, crate::storage_smart::VolumeStorageHealth> =
        fixed_volumes
            .into_iter()
            .filter_map(|h| {
                h.letter
                    .chars()
                    .next()
                    .map(|ch| (ch.to_ascii_uppercase(), h))
            })
            .collect();
    let sys_drive = system_drive_letter();

    let mut drives = Vec::new();
    // SAFETY: `GetLogicalDrives` takes no pointers and returns a 26-bit volume bitmask.
    let mask = unsafe { GetLogicalDrives() };
    const BYTES_PER_GIB: f64 = 1024.0 * 1024.0 * 1024.0;

    for bit in 0..26u32 {
        if (mask & (1u32 << bit)) == 0 {
            continue;
        }
        let letter = (b'A' + bit as u8) as char;
        let root_str = format!("{letter}:\\");
        let Ok(wide_root) = to_wide_nul_str(&root_str) else {
            continue;
        };
        // SAFETY: `wide_root` is a valid NUL-terminated UTF-16 drive root path.
        let drive_type = unsafe { GetDriveTypeW(wide_root.as_ptr()) };
        let is_raw_removable = drive_type == DRIVE_REMOVABLE;
        let is_fixed = drive_type == DRIVE_FIXED;

        let mut label = String::new();
        let mut filesystem = String::new();
        let mut read_only_volume = false;
        let mut total_gb = 0.0f64;
        let mut free_gb = 0.0f64;

        // Avoid blocking probes on disconnected network shares or empty optical slots.
        if is_fixed || is_raw_removable || drive_type == DRIVE_RAMDISK {
            let mut vol_name = [0u16; 260];
            let mut fs_name = [0u16; 64];
            let mut fs_flags: u32 = 0;
            // SAFETY: Output buffers and flag pointer are valid writable allocations.
            let vol_ok = unsafe {
                GetVolumeInformationW(
                    wide_root.as_ptr(),
                    vol_name.as_mut_ptr(),
                    vol_name.len() as u32,
                    null_mut(),
                    null_mut(),
                    &raw mut fs_flags,
                    fs_name.as_mut_ptr(),
                    fs_name.len() as u32,
                )
            };
            if vol_ok != 0 {
                label = wide_buf_to_string(&vol_name);
                filesystem = wide_buf_to_string(&fs_name);
                read_only_volume = (fs_flags & FILE_READ_ONLY_VOLUME) != 0;
            }

            let mut free_avail: u64 = 0;
            let mut total_bytes: u64 = 0;
            let mut total_free: u64 = 0;
            // SAFETY: All output `u64` pointers are valid writable stack variables.
            let space_ok = unsafe {
                GetDiskFreeSpaceExW(
                    wide_root.as_ptr(),
                    &raw mut free_avail,
                    &raw mut total_bytes,
                    &raw mut total_free,
                )
            };
            if space_ok != 0 {
                total_gb = (total_bytes as f64) / BYTES_PER_GIB;
                free_gb = (free_avail as f64) / BYTES_PER_GIB;
            }
        }

        let health = if is_fixed {
            fixed_health_by_letter
                .get(&letter)
                .cloned()
                .or_else(|| query_volume_health(letter))
        } else if is_raw_removable {
            query_volume_health(letter)
        } else {
            None
        };

        let is_ssd = health.as_ref().and_then(|h| h.is_ssd);
        let bus_type = health
            .as_ref()
            .map_or_else(|| "Unknown".to_string(), |h| h.bus_type.clone());
        let is_usb_bus = bus_type.eq_ignore_ascii_case("USB") && letter != sys_drive;
        let is_removable = is_raw_removable || is_usb_bus;
        let drive_kind = if is_usb_bus {
            match is_ssd {
                Some(true) => "USB SSD",
                Some(false) => "USB HDD",
                None => "Removable (USB)",
            }
        } else {
            drive_kind_label(drive_type)
        };
        let bitlocker_status = query_bitlocker_status_best_effort(letter, is_fixed);

        drives.push(DiskSecurityEntry {
            letter: format!("{letter}:"),
            drive_kind: drive_kind.to_string(),
            is_removable,
            label,
            filesystem,
            total_gb,
            free_gb,
            read_only_volume,
            is_ssd,
            bitlocker_status,
            bus_type,
        });
    }

    UsbSecurityPosture {
        autorun_blocked_hkcu,
        autorun_blocked_hklm,
        usb_write_protect,
        usbstor_enabled,
        usb_history_count,
        drives,
    }
}

/// Enables or restores the HKCU AutoRun guard (`NoDriveTypeAutoRun` = `0xFF` when `block == true`,
/// or Windows default `0x91` when `block == false`). Works non-elevated and journals before writing.
pub fn set_usb_autorun_guard(block: bool) -> Result<String, String> {
    let before = reg_query_dword(HKEY_CURRENT_USER, AUTORUN_POLICY_SUBKEY, AUTORUN_VALUE_NAME);
    let before_str = before.map_or_else(|| VALUE_ABSENT.to_string(), |v| format!("0x{v:02X}"));
    let new_val: u32 = if block { 0xFF } else { 0x91 };
    let after_str = format!("0x{new_val:02X}");

    record_before_mutation(
        "fs_privacy",
        "set_usb_autorun_guard",
        &format!(r"HKCU\{AUTORUN_POLICY_SUBKEY}\{AUTORUN_VALUE_NAME}"),
        "REG_DWORD",
        &before_str,
        &after_str,
    )?;

    reg_set_dword(
        HKEY_CURRENT_USER,
        AUTORUN_POLICY_SUBKEY,
        AUTORUN_VALUE_NAME,
        new_val,
    )?;

    if block {
        Ok(format!(
            "HKCU AutoRun guard ENABLED (NoDriveTypeAutoRun={after_str})"
        ))
    } else {
        Ok(format!(
            "HKCU AutoRun guard restored to Windows default (NoDriveTypeAutoRun={after_str})"
        ))
    }
}

/// Enables or disables global USB mass-storage write protection via HKLM
/// `StorageDevicePolicies\WriteProtect` (`1` = read-only, `0` = writable).
/// Requires Administrator elevation and journals before writing.
pub fn set_usb_write_protect(read_only: bool) -> Result<String, String> {
    if !is_process_elevated() {
        return Err(
            "set_usb_write_protect requires Administrator elevation (writes HKLM)".into(),
        );
    }

    let before = reg_query_dword(HKEY_LOCAL_MACHINE, STORAGE_POLICIES_SUBKEY, "WriteProtect");
    let before_str = before.map_or_else(|| VALUE_ABSENT.to_string(), |v| v.to_string());
    let new_val: u32 = u32::from(read_only);

    record_before_mutation(
        "fs_privacy",
        "set_usb_write_protect",
        &format!(r"HKLM\{STORAGE_POLICIES_SUBKEY}\WriteProtect"),
        "REG_DWORD",
        &before_str,
        &new_val.to_string(),
    )?;

    reg_set_dword(
        HKEY_LOCAL_MACHINE,
        STORAGE_POLICIES_SUBKEY,
        "WriteProtect",
        new_val,
    )?;

    if read_only {
        Ok("USB Storage write-protection ENABLED (WriteProtect=1, read-only)".into())
    } else {
        Ok("USB Storage write-protection DISABLED (WriteProtect=0, read/write)".into())
    }
}

/// Safely locks, dismounts, unlocks media removal, and ejects a removable (`DRIVE_REMOVABLE`)
/// or external USB-bus (`DRIVE_FIXED` with `BusType == USB`, e.g. UASP USB SSD) volume via
/// native Win32 volume/storage IOCTLs. Unconditionally refuses the OS system drive and internal
/// non-USB fixed disks.
pub fn safe_eject_removable_drive(drive_letter: char) -> Result<String, String> {
    if !drive_letter.is_ascii_alphabetic() {
        return Err(format!("invalid drive letter: '{drive_letter}'"));
    }
    let upper = drive_letter.to_ascii_uppercase();
    if upper == system_drive_letter() {
        return Err(format!(
            "refusing to eject OS system drive {upper}: unconditionally"
        ));
    }
    let root_wide = to_wide_nul_str(&format!("{upper}:\\"))?;
    // SAFETY: `root_wide` is a NUL-terminated UTF-16 drive root path.
    let drive_type = unsafe { GetDriveTypeW(root_wide.as_ptr()) };
    let is_usb_fixed = drive_type == DRIVE_FIXED
        && query_volume_health(upper).is_some_and(|h| h.bus_type.eq_ignore_ascii_case("USB"));
    if drive_type != DRIVE_REMOVABLE && !is_usb_fixed {
        return Err(format!(
            "refusing to eject {upper}: — drive type is '{}' ({drive_type}), not DRIVE_REMOVABLE or USB-bus external drive",
            drive_kind_label(drive_type)
        ));
    }

    let dev_path = format!(r"\\.\{upper}:");
    let dev_wide = to_wide_nul_str(&dev_path)?;
    // SAFETY: `dev_wide` is a valid NUL-terminated UTF-16 volume device path; handle is RAII-guarded.
    let raw_handle = unsafe {
        CreateFileW(
            dev_wide.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            null(),
            OPEN_EXISTING,
            0,
            0,
        )
    };
    if raw_handle == INVALID_HANDLE_VALUE || raw_handle == 0 {
        // SAFETY: `GetLastError` is always safe to call.
        let err = unsafe { GetLastError() };
        return Err(format!("CreateFileW({dev_path}) failed: error {err}"));
    }
    let handle = HandleGuard(raw_handle);

    // 1. Lock volume (retry up to 3 attempts in case Explorer/AV briefly holds a handle).
    let mut locked = false;
    let mut last_lock_err = 0u32;
    for attempt in 0..3u32 {
        let mut returned: u32 = 0;
        // SAFETY: `handle.0` is an open volume handle; `FSCTL_LOCK_VOLUME` takes no buffers.
        let ok = unsafe {
            DeviceIoControl(
                handle.0,
                FSCTL_LOCK_VOLUME,
                null(),
                0,
                null_mut(),
                0,
                &raw mut returned,
                null_mut(),
            )
        };
        if ok != 0 {
            locked = true;
            break;
        }
        // SAFETY: `GetLastError` is always safe to call.
        last_lock_err = unsafe { GetLastError() };
        if attempt < 2 {
            std::thread::sleep(Duration::from_millis(250));
        }
    }
    if !locked {
        return Err(format!(
            "FSCTL_LOCK_VOLUME on {upper}: failed after 3 attempts (volume busy): error {last_lock_err}"
        ));
    }

    // 2. Dismount volume filesystem cleanly.
    let mut returned: u32 = 0;
    // SAFETY: `handle.0` is an open locked volume handle; `FSCTL_DISMOUNT_VOLUME` takes no buffers.
    let dismount_ok = unsafe {
        DeviceIoControl(
            handle.0,
            FSCTL_DISMOUNT_VOLUME,
            null(),
            0,
            null_mut(),
            0,
            &raw mut returned,
            null_mut(),
        )
    };
    if dismount_ok == 0 {
        // SAFETY: `GetLastError` is always safe to call.
        let err = unsafe { GetLastError() };
        return Err(format!("FSCTL_DISMOUNT_VOLUME on {upper}: failed: error {err}"));
    }

    // 3. Allow media removal (`PreventMediaRemoval = 0`). Some flash drives & UASP SSD bridges
    // do not implement mechanical locking and return `ERROR_INVALID_FUNCTION` / `ERROR_NOT_SUPPORTED`.
    let pmr = PreventMediaRemoval {
        prevent_media_removal: 0,
    };
    returned = 0;
    // SAFETY: `pmr` is a 1-byte `PREVENT_MEDIA_REMOVAL` struct matching `IOCTL_STORAGE_MEDIA_REMOVAL`.
    let removal_ok = unsafe {
        DeviceIoControl(
            handle.0,
            IOCTL_STORAGE_MEDIA_REMOVAL,
            (&raw const pmr).cast::<c_void>(),
            size_of::<PreventMediaRemoval>() as u32,
            null_mut(),
            0,
            &raw mut returned,
            null_mut(),
        )
    };
    if removal_ok == 0 {
        // SAFETY: `GetLastError` is always safe to call.
        let err = unsafe { GetLastError() };
        if !matches!(err, ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED) {
            return Err(format!(
                "IOCTL_STORAGE_MEDIA_REMOVAL on {upper}: failed: error {err}"
            ));
        }
    }

    // 4. Eject media. UASP USB SSD bridges commonly return `ERROR_INVALID_FUNCTION (1)` or
    // `ERROR_NOT_SUPPORTED (50)` after a clean `FSCTL_LOCK_VOLUME` + `FSCTL_DISMOUNT_VOLUME`;
    // treat clean dismount as success and report clearly.
    returned = 0;
    // SAFETY: `handle.0` is a dismounted removable/USB volume handle; `IOCTL_STORAGE_EJECT_MEDIA` takes no buffers.
    let eject_ok = unsafe {
        DeviceIoControl(
            handle.0,
            IOCTL_STORAGE_EJECT_MEDIA,
            null(),
            0,
            null_mut(),
            0,
            &raw mut returned,
            null_mut(),
        )
    };
    if eject_ok == 0 {
        // SAFETY: `GetLastError` is always safe to call.
        let err = unsafe { GetLastError() };
        if matches!(err, ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED) {
            drop(handle);
            return Ok(format!(
                "Volume {upper}: locked & dismounted cleanly (safe to unplug USB SSD)"
            ));
        }
        return Err(format!(
            "IOCTL_STORAGE_EJECT_MEDIA on {upper}: failed: error {err}"
        ));
    }

    drop(handle);
    Ok(format!(
        "Safely locked, dismounted, and ejected removable drive {upper}:"
    ))
}

// ---------------------------------------------------------------------------
// Part 5: Native NTFS `$UsnJrnl`, Date-Cutoff Volume Audit/Purge & MFT Scrub
// ---------------------------------------------------------------------------

/// Status snapshot of an NTFS volume's `$UsnJrnl` Change Journal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsnJournalStatus {
    pub drive: String,
    pub active: bool,
    pub journal_id: u64,
    pub max_size_bytes: u64,
    pub next_usn: i64,
    pub note: String,
}

/// Queries the NTFS `$UsnJrnl` Change Journal natively via `FSCTL_QUERY_USN_JOURNAL` (0 subprocesses).
///
/// Handles `ERROR_JOURNAL_NOT_ACTIVE (1179)` cleanly as `Ok(active: false)`. Returns an
/// informative elevation error on `ERROR_ACCESS_DENIED (5)`.
pub fn query_usn_journal(drive_letter: char) -> Result<UsnJournalStatus, String> {
    if !drive_letter.is_ascii_alphabetic() {
        return Err(format!("invalid drive letter: '{drive_letter}'"));
    }
    let upper = drive_letter.to_ascii_uppercase();
    let drive = format!("{upper}:");
    let root_wide = to_wide_nul_str(&format!("{upper}:\\"))?;
    // SAFETY: `root_wide` is a valid NUL-terminated UTF-16 drive root path.
    let drive_type = unsafe { GetDriveTypeW(root_wide.as_ptr()) };
    if drive_type <= DRIVE_NO_ROOT_DIR {
        return Err(format!("volume {drive} is not mounted"));
    }

    let dev_path = format!(r"\\.\{upper}:");
    let dev_wide = to_wide_nul_str(&dev_path)?;
    // SAFETY: `dev_wide` is a valid NUL-terminated UTF-16 volume path; handle is RAII-guarded.
    let raw_handle = unsafe {
        CreateFileW(
            dev_wide.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            null(),
            OPEN_EXISTING,
            0,
            0,
        )
    };
    if raw_handle == INVALID_HANDLE_VALUE || raw_handle == 0 {
        // SAFETY: `GetLastError` is always safe to call.
        let err = unsafe { GetLastError() };
        if err == ERROR_ACCESS_DENIED {
            return Err(format!(
                "USN journal query on {drive} requires Administrator elevation (ERROR_ACCESS_DENIED = 5)"
            ));
        }
        return Err(format!("CreateFileW({dev_path}) failed: error {err}"));
    }
    let handle = HandleGuard(raw_handle);

    let mut data = UsnJournalDataV0::default();
    let mut returned: u32 = 0;
    // SAFETY: `handle.0` is a valid volume handle and `data` matches `USN_JOURNAL_DATA_V0` (56B).
    let ok = unsafe {
        DeviceIoControl(
            handle.0,
            FSCTL_QUERY_USN_JOURNAL,
            null(),
            0,
            (&raw mut data).cast::<c_void>(),
            size_of::<UsnJournalDataV0>() as u32,
            &raw mut returned,
            null_mut(),
        )
    };
    if ok != 0 && (returned as usize) >= size_of::<UsnJournalDataV0>() {
        return Ok(UsnJournalStatus {
            drive,
            active: true,
            journal_id: data.usn_journal_id,
            max_size_bytes: data.maximum_size,
            next_usn: data.next_usn,
            note: format!(
                "Active NTFS $UsnJrnl (id=0x{:016X}, max={} MiB, next_usn={})",
                data.usn_journal_id,
                data.maximum_size / (1024 * 1024),
                data.next_usn
            ),
        });
    }

    // SAFETY: `GetLastError` is always safe to call.
    let err = unsafe { GetLastError() };
    match err {
        ERROR_JOURNAL_NOT_ACTIVE => Ok(UsnJournalStatus {
            drive,
            active: false,
            journal_id: 0,
            max_size_bytes: 0,
            next_usn: 0,
            note: "NTFS $UsnJrnl is not active on this volume".into(),
        }),
        ERROR_JOURNAL_DELETE_IN_PROGRESS => Ok(UsnJournalStatus {
            drive,
            active: false,
            journal_id: 0,
            max_size_bytes: 0,
            next_usn: 0,
            note: "NTFS $UsnJrnl deletion is already in progress".into(),
        }),
        ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED => Ok(UsnJournalStatus {
            drive,
            active: false,
            journal_id: 0,
            max_size_bytes: 0,
            next_usn: 0,
            note: "Volume filesystem does not support NTFS $UsnJrnl".into(),
        }),
        ERROR_ACCESS_DENIED => Err(format!(
            "USN journal query on {drive} requires Administrator elevation (ERROR_ACCESS_DENIED = 5)"
        )),
        other => Err(format!(
            "FSCTL_QUERY_USN_JOURNAL on {drive} failed: error {other}"
        )),
    }
}

/// Deletes the NTFS `$UsnJrnl` Change Journal natively via `FSCTL_DELETE_USN_JOURNAL` (0 subprocesses).
///
/// Requires `confirmed == true`, refuses the OS system drive unconditionally, requires
/// Administrator elevation, and journals the mutation before issuing the delete IOCTL.
pub fn delete_usn_journal(drive_letter: char, confirmed: bool) -> Result<String, String> {
    if !confirmed {
        return Err(
            "delete_usn_journal refused: explicit confirmation (confirmed == true) is required"
                .into(),
        );
    }
    if !drive_letter.is_ascii_alphabetic() {
        return Err(format!("invalid drive letter: '{drive_letter}'"));
    }
    let upper = drive_letter.to_ascii_uppercase();
    if upper == system_drive_letter() {
        return Err(format!(
            "refusing to delete NTFS $UsnJrnl on OS system drive {upper}:"
        ));
    }
    if !is_process_elevated() {
        return Err(
            "delete_usn_journal requires Administrator elevation (ERROR_ACCESS_DENIED)".into(),
        );
    }

    let status = query_usn_journal(upper)?;
    if !status.active {
        return Ok("USN journal already inactive".into());
    }

    record_before_mutation(
        "fs_privacy",
        "delete_usn_journal",
        &format!(r"{upper}:\$Extend\$UsnJrnl"),
        "USN_JOURNAL",
        &format!(
            "id=0x{:016X},next_usn={}",
            status.journal_id, status.next_usn
        ),
        "DELETED",
    )?;

    let dev_path = format!(r"\\.\{upper}:");
    let dev_wide = to_wide_nul_str(&dev_path)?;
    // SAFETY: `dev_wide` is a valid NUL-terminated UTF-16 volume path; handle is RAII-guarded.
    let raw_handle = unsafe {
        CreateFileW(
            dev_wide.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            null(),
            OPEN_EXISTING,
            0,
            0,
        )
    };
    if raw_handle == INVALID_HANDLE_VALUE || raw_handle == 0 {
        // SAFETY: `GetLastError` is always safe to call.
        let err = unsafe { GetLastError() };
        return Err(format!("CreateFileW({dev_path}) failed: error {err}"));
    }
    let handle = HandleGuard(raw_handle);

    let req = DeleteUsnJournalData {
        usn_journal_id: status.journal_id,
        delete_flags: USN_DELETE_FLAG_DELETE | USN_DELETE_FLAG_NOTIFY,
        _pad: 0,
    };
    let mut returned: u32 = 0;
    // SAFETY: `handle.0` is a valid volume handle and `req` matches `DELETE_USN_JOURNAL_DATA` (16B).
    let ok = unsafe {
        DeviceIoControl(
            handle.0,
            FSCTL_DELETE_USN_JOURNAL,
            (&raw const req).cast::<c_void>(),
            size_of::<DeleteUsnJournalData>() as u32,
            null_mut(),
            0,
            &raw mut returned,
            null_mut(),
        )
    };
    if ok != 0 {
        return Ok(format!(
            "Deleted NTFS $UsnJrnl on {upper}: (previous id=0x{:016X})",
            status.journal_id
        ));
    }

    // SAFETY: `GetLastError` is always safe to call.
    let err = unsafe { GetLastError() };
    if err == ERROR_JOURNAL_NOT_ACTIVE {
        return Ok("USN journal already inactive".into());
    }
    Err(format!(
        "FSCTL_DELETE_USN_JOURNAL on {upper}: failed: error {err}"
    ))
}

/// Howard Hinnant's proleptic Gregorian `days_from_civil`: returns days since `1970-01-01`.
fn days_from_civil(year: i32, month: u32, day: u32) -> i64 {
    let y = i64::from(year) - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

/// Howard Hinnant's proleptic Gregorian `civil_from_days`: converts days since `1970-01-01`.
fn civil_from_days(z: i64) -> (i32, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (year as i32, m as u32, d as u32)
}

/// Parses and strictly validates an ISO calendar date (`YYYY-MM-DD`), enforcing leap-year rules
/// and the Windows `FILETIME` minimum epoch (`1601-01-01`).
pub fn parse_ymd_date(ymd: &str) -> Result<(i32, u32, u32), String> {
    let b = ymd.as_bytes();
    if b.len() != 10
        || b[4] != b'-'
        || b[7] != b'-'
        || !b[0..4].iter().all(u8::is_ascii_digit)
        || !b[5..7].iter().all(u8::is_ascii_digit)
        || !b[8..10].iter().all(u8::is_ascii_digit)
    {
        return Err(format!(
            "invalid date '{ymd}': expected strict YYYY-MM-DD format"
        ));
    }
    let year: i32 = ymd[0..4]
        .parse()
        .map_err(|_| format!("invalid year in '{ymd}'"))?;
    let month: u32 = ymd[5..7]
        .parse()
        .map_err(|_| format!("invalid month in '{ymd}'"))?;
    let day: u32 = ymd[8..10]
        .parse()
        .map_err(|_| format!("invalid day in '{ymd}'"))?;

    if !(1601..=9999).contains(&year) {
        return Err(format!("year {year} out of supported Windows FILETIME range 1601..=9999"));
    }
    if !(1..=12).contains(&month) {
        return Err(format!("month {month} out of range 1..=12 in '{ymd}'"));
    }
    let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap {
                29
            } else {
                28
            }
        }
        _ => unreachable!(),
    };
    if day < 1 || day > max_day {
        return Err(format!(
            "day {day} out of range 1..={max_day} for {year:04}-{month:02}"
        ));
    }
    Ok((year, month, day))
}

fn filetime_utc_to_local_ticks(utc_ticks: u64) -> u64 {
    if utc_ticks == 0 {
        return 0;
    }
    let utc_ft = Win32FileTime {
        dw_low_date_time: utc_ticks as u32,
        dw_high_date_time: (utc_ticks >> 32) as u32,
    };
    let mut local_ft = Win32FileTime::default();
    // SAFETY: Both `utc_ft` and `local_ft` are valid stack `FILETIME` structs.
    let ok = unsafe { FileTimeToLocalFileTime(&raw const utc_ft, &raw mut local_ft) };
    if ok != 0 {
        (u64::from(local_ft.dw_high_date_time) << 32) | u64::from(local_ft.dw_low_date_time)
    } else {
        utc_ticks
    }
}

fn local_ticks_to_ymd(local_ticks: u64) -> String {
    let days_since_1601 = (local_ticks / FILETIME_TICKS_PER_DAY) as i64;
    let days_since_1970 = days_since_1601 - FILETIME_EPOCH_DAYS_TO_UNIX;
    let (y, m, d) = civil_from_days(days_since_1970);
    format!("{y:04}-{m:02}-{d:02}")
}

/// Returns local-time FILETIME ticks for `(cutoff_ymd + 1 day) 00:00:00.0000000` so any file
/// with `local_ticks >= threshold` is strictly after `cutoff_ymd 23:59:59.9999999` local time.
fn cutoff_next_day_local_ticks(year: i32, month: u32, day: u32) -> u64 {
    let days_since_1601 = days_from_civil(year, month, day) + FILETIME_EPOCH_DAYS_TO_UNIX;
    let next_day = (days_since_1601 + 1).max(0) as u64;
    next_day.saturating_mul(FILETIME_TICKS_PER_DAY)
}

/// Single file or collapsed directory entry created/modified strictly after a volume cutoff date.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumeCutoffHit {
    pub path: String,
    pub is_dir: bool,
    pub created_ymd: String,
    pub modified_ymd: String,
    pub size_bytes: u64,
}

/// Read-only audit report returned by [`scan_volume_after_date`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumeCutoffReport {
    pub drive: String,
    pub cutoff_ymd: String,
    pub hits: Vec<VolumeCutoffHit>,
    pub recycle_bin_hits: Vec<VolumeCutoffHit>,
    pub total_hit_bytes: u64,
    pub usn_active: Option<bool>,
    pub media_is_ssd: Option<bool>,
}

/// Configuration flags for [`sanitize_volume_privacy`] and [`purge_volume_after_date`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VolumePurgeOptions {
    pub delete_usn: bool,
    pub scrub_mft_slots: usize,
    pub run_trim: bool,
    pub wipe_free_space: bool,
}

/// Execution summary returned by [`sanitize_volume_privacy`] and [`purge_volume_after_date`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumePurgeReport {
    pub drive: String,
    pub cutoff_ymd: String,
    pub removed_items: usize,
    pub removed_recycle_entries: usize,
    pub bytes_removed: u64,
    pub usn_deleted: bool,
    pub mft_slots_scrubbed: usize,
    pub trim_executed: bool,
    pub free_space_wiped: bool,
    pub honest_note_ru: String,
    pub honest_note_en: String,
}

fn compute_dir_size_bounded(dir: &Path) -> u64 {
    let mut total = 0u64;
    let mut visited = 0usize;
    let mut stack: Vec<(PathBuf, usize)> = vec![(dir.to_path_buf(), 0)];

    while let Some((cur, depth)) = stack.pop() {
        if visited >= MAX_DIR_SIZE_WALK_ENTRIES {
            break;
        }
        if !has_no_reparse_in_chain(&cur) {
            continue;
        }
        let Ok(rd) = fs::read_dir(&cur) else {
            continue;
        };
        for entry in rd.flatten() {
            if visited >= MAX_DIR_SIZE_WALK_ENTRIES {
                break;
            }
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if is_reparse_meta(&meta) {
                continue;
            }
            visited += 1;
            if meta.is_dir() {
                if depth < MAX_FOLDER_DEPTH {
                    stack.push((p, depth + 1));
                }
            } else if meta.is_file() {
                total = total.saturating_add(meta.len());
            }
        }
    }
    total
}

fn make_cutoff_hit(
    path: &Path,
    is_dir: bool,
    created_local: u64,
    modified_local: u64,
    size_bytes: u64,
) -> VolumeCutoffHit {
    VolumeCutoffHit {
        path: path.to_string_lossy().into_owned(),
        is_dir,
        created_ymd: local_ticks_to_ymd(created_local),
        modified_ymd: local_ticks_to_ymd(modified_local),
        size_bytes,
    }
}

fn inspect_recycle_bin_after_cutoff(
    recycle_dir: &Path,
    cutoff_ticks: u64,
    max_hits: usize,
) -> Vec<VolumeCutoffHit> {
    let mut out = Vec::new();
    if max_hits == 0 || !has_no_reparse_in_chain(recycle_dir) {
        return out;
    }
    let Ok(rd) = fs::read_dir(recycle_dir) else {
        return out;
    };

    for entry in rd.flatten() {
        if out.len() >= max_hits {
            break;
        }
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if is_reparse_meta(&meta) || !has_no_reparse_in_chain(&p) {
            continue;
        }
        let created_local = filetime_utc_to_local_ticks(meta.creation_time());
        let modified_local = filetime_utc_to_local_ticks(meta.last_write_time());
        let created_after = created_local >= cutoff_ticks;
        let modified_after = modified_local >= cutoff_ticks;

        if meta.is_dir() {
            if created_after {
                let sz = compute_dir_size_bounded(&p);
                out.push(make_cutoff_hit(&p, true, created_local, modified_local, sz));
                continue;
            }
            match fs::read_dir(&p) {
                Ok(sub_rd) => {
                    for sub_entry in sub_rd.flatten() {
                        if out.len() >= max_hits {
                            break;
                        }
                        let sp = sub_entry.path();
                        let Ok(smeta) = fs::symlink_metadata(&sp) else {
                            continue;
                        };
                        if is_reparse_meta(&smeta) || !has_no_reparse_in_chain(&sp) {
                            continue;
                        }
                        let sc = filetime_utc_to_local_ticks(smeta.creation_time());
                        let sm = filetime_utc_to_local_ticks(smeta.last_write_time());
                        if sc >= cutoff_ticks || sm >= cutoff_ticks {
                            let sz = if smeta.is_dir() {
                                compute_dir_size_bounded(&sp)
                            } else {
                                smeta.len()
                            };
                            out.push(make_cutoff_hit(&sp, smeta.is_dir(), sc, sm, sz));
                        }
                    }
                }
                Err(_) if modified_after => {
                    // Unreadable foreign-SID folder whose last-write timestamp is post-cutoff.
                    out.push(make_cutoff_hit(&p, true, created_local, modified_local, 0));
                }
                Err(_) => {}
            }
        } else if meta.is_file() && (created_after || modified_after) {
            out.push(make_cutoff_hit(
                &p,
                false,
                created_local,
                modified_local,
                meta.len(),
            ));
        }
    }

    out.sort_by(|a, b| {
        a.path
            .to_ascii_lowercase()
            .cmp(&b.path.to_ascii_lowercase())
    });
    out
}

/// Core directory scanner shared by [`scan_volume_after_date`] and unit tests.
fn scan_dir_after_date_inner(
    root: &Path,
    cutoff_ymd: &str,
    max_hits: usize,
) -> Result<(Vec<VolumeCutoffHit>, Vec<VolumeCutoffHit>, u64), String> {
    let (year, month, day) = parse_ymd_date(cutoff_ymd)?;
    let cutoff_ticks = cutoff_next_day_local_ticks(year, month, day);
    let root_resolved = validate_existing_local_dir(root)?;
    let hit_cap = max_hits.min(50_000);

    let mut hits = Vec::new();
    let mut recycle_bin_hits = Vec::new();
    let mut older_dirs_to_walk: Vec<(PathBuf, usize)> = Vec::new();
    let mut visited_entries = 0usize;

    let top_rd = fs::read_dir(&root_resolved)
        .map_err(|e| format!("failed to read root '{}': {e}", root_resolved.display()))?;

    for entry in top_rd.flatten() {
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if is_reparse_meta(&meta) || !has_no_reparse_in_chain(&p) {
            continue;
        }
        let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
            continue;
        };

        if name.eq_ignore_ascii_case("System Volume Information") {
            continue;
        }
        if name.eq_ignore_ascii_case("$Recycle.Bin") && meta.is_dir() {
            recycle_bin_hits = inspect_recycle_bin_after_cutoff(&p, cutoff_ticks, hit_cap);
            continue;
        }

        if hits.len() >= hit_cap {
            continue;
        }
        visited_entries += 1;

        let created_local = filetime_utc_to_local_ticks(meta.creation_time());
        let modified_local = filetime_utc_to_local_ticks(meta.last_write_time());
        let created_after = created_local >= cutoff_ticks;
        let modified_after = modified_local >= cutoff_ticks;

        if meta.is_dir() {
            if created_after {
                // Entire top-level folder was created after cutoff: collapse into one dir hit.
                let sz = compute_dir_size_bounded(&p);
                hits.push(make_cutoff_hit(&p, true, created_local, modified_local, sz));
            } else {
                older_dirs_to_walk.push((p, 1));
            }
        } else if meta.is_file() && (created_after || modified_after) {
            hits.push(make_cutoff_hit(
                &p,
                false,
                created_local,
                modified_local,
                meta.len(),
            ));
        }
    }

    // Descend into older top-level directories to find individual post-cutoff files or subdirs.
    while let Some((cur_dir, depth)) = older_dirs_to_walk.pop() {
        if hits.len() >= hit_cap || visited_entries >= MAX_VOLUME_SCAN_ENTRIES {
            break;
        }
        if !has_no_reparse_in_chain(&cur_dir) {
            continue;
        }
        let Ok(rd) = fs::read_dir(&cur_dir) else {
            continue;
        };
        for entry in rd.flatten() {
            if hits.len() >= hit_cap || visited_entries >= MAX_VOLUME_SCAN_ENTRIES {
                break;
            }
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if is_reparse_meta(&meta) || !has_no_reparse_in_chain(&p) {
                continue;
            }
            visited_entries += 1;

            let created_local = filetime_utc_to_local_ticks(meta.creation_time());
            let modified_local = filetime_utc_to_local_ticks(meta.last_write_time());
            let created_after = created_local >= cutoff_ticks;
            let modified_after = modified_local >= cutoff_ticks;

            if meta.is_dir() {
                if created_after {
                    let sz = compute_dir_size_bounded(&p);
                    hits.push(make_cutoff_hit(&p, true, created_local, modified_local, sz));
                } else if depth < MAX_FOLDER_DEPTH {
                    older_dirs_to_walk.push((p, depth + 1));
                }
            } else if meta.is_file() && (created_after || modified_after) {
                hits.push(make_cutoff_hit(
                    &p,
                    false,
                    created_local,
                    modified_local,
                    meta.len(),
                ));
            }
        }
    }

    hits.sort_by(|a, b| {
        a.path
            .to_ascii_lowercase()
            .cmp(&b.path.to_ascii_lowercase())
    });

    let total_hit_bytes = hits
        .iter()
        .chain(recycle_bin_hits.iter())
        .fold(0u64, |acc, h| acc.saturating_add(h.size_bytes));

    Ok((hits, recycle_bin_hits, total_hit_bytes))
}

/// Read-only audit of a mounted Windows volume (`<X>:\`) reporting user files/folders and
/// `$Recycle.Bin` entries created or modified strictly after `cutoff_ymd` (`23:59:59` local time).
///
/// Top-level (and nested) directories created after `cutoff_ymd` are collapsed into single
/// directory hits with bounded recursive size; older directories are walked to report individual
/// post-cutoff files/subdirectories. Skips reparse points and `System Volume Information`.
pub fn scan_volume_after_date(
    drive_letter: char,
    cutoff_ymd: &str,
    max_hits: usize,
) -> Result<VolumeCutoffReport, String> {
    if !drive_letter.is_ascii_alphabetic() {
        return Err(format!("invalid drive letter: '{drive_letter}'"));
    }
    let upper = drive_letter.to_ascii_uppercase();
    let root_str = format!("{upper}:\\");
    let root_wide = to_wide_nul_str(&root_str)?;
    // SAFETY: `root_wide` is a valid NUL-terminated UTF-16 drive root path.
    let drive_type = unsafe { GetDriveTypeW(root_wide.as_ptr()) };
    if drive_type <= DRIVE_NO_ROOT_DIR {
        return Err(format!("volume {upper}: is not mounted"));
    }

    let (hits, recycle_bin_hits, total_hit_bytes) =
        scan_dir_after_date_inner(Path::new(&root_str), cutoff_ymd, max_hits)?;
    let usn_active = query_usn_journal(upper).ok().map(|s| s.active);
    let media_is_ssd = query_volume_health(upper).and_then(|h| h.is_ssd);

    Ok(VolumeCutoffReport {
        drive: format!("{upper}:"),
        cutoff_ymd: cutoff_ymd.to_string(),
        hits,
        recycle_bin_hits,
        total_hit_bytes,
        usn_active,
        media_is_ssd,
    })
}

/// RAII cleanup guard ensuring temporary MFT scrub files and hidden directory are always removed.
struct MftScrubDirGuard(PathBuf);

impl Drop for MftScrubDirGuard {
    fn drop(&mut self) {
        if self.0.exists() {
            let _ = remove_dir_tree_safe(&self.0);
        }
    }
}

/// Overwrites resident NTFS MFT attribute slots of recently deleted records on a non-system volume
/// by allocating `slot_count.clamp(1, 16_384)` simultaneous tiny resident files with CSPRNG
/// filenames and 128-byte CSPRNG payloads inside a temporary hidden directory, syncing, and
/// cleanly unlinking all files via an RAII `Drop` guard.
///
/// Unconditionally refuses the OS system drive.
pub fn scrub_volume_mft_slots(drive_letter: char, slot_count: usize) -> Result<usize, String> {
    if !drive_letter.is_ascii_alphabetic() {
        return Err(format!("invalid drive letter: '{drive_letter}'"));
    }
    let upper = drive_letter.to_ascii_uppercase();
    if upper == system_drive_letter() {
        return Err(format!(
            "refusing MFT-slot scrub on OS system drive {upper}:"
        ));
    }

    let root_str = format!("{upper}:\\");
    let root_wide = to_wide_nul_str(&root_str)?;
    // SAFETY: `root_wide` is a valid NUL-terminated UTF-16 drive root path.
    let drive_type = unsafe { GetDriveTypeW(root_wide.as_ptr()) };
    if !matches!(drive_type, DRIVE_FIXED | DRIVE_REMOVABLE | DRIVE_RAMDISK) {
        return Err(format!(
            "refusing MFT-slot scrub on {upper}: — unsupported drive type ({drive_type})"
        ));
    }

    let target_slots = slot_count.clamp(1, MAX_MFT_SCRUB_SLOTS);
    let pid = std::process::id();
    let mut scrub_dir = PathBuf::from(format!("{upper}:\\.rustwin_mft_scrub_{pid}"));
    let mut created_dir = false;
    for attempt in 0..8u32 {
        if attempt > 0 {
            let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            scrub_dir = PathBuf::from(format!("{upper}:\\.rustwin_mft_scrub_{pid}_{seq}"));
        }
        if !has_no_reparse_in_chain(&scrub_dir) {
            return Err("refusing MFT scrub directory creation through reparse point".into());
        }
        match fs::create_dir(&scrub_dir) {
            Ok(()) => {
                created_dir = true;
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("failed to create MFT scrub directory: {e}")),
        }
    }
    if !created_dir {
        return Err("failed to allocate unique MFT scrub temp directory".into());
    }

    let _dir_guard = MftScrubDirGuard(scrub_dir.clone());
    if let Ok(wide_dir) = to_wide_nul_os(scrub_dir.as_os_str()) {
        // SAFETY: `wide_dir` is a valid newly-created local directory path.
        unsafe {
            let _ = SetFileAttributesW(wide_dir.as_ptr(), FILE_ATTRIBUTE_HIDDEN);
        }
    }

    // Batch-fill CSPRNG entropy (16 bytes random filename + 128 bytes resident payload per slot).
    const NAME_BYTES: usize = 16;
    const PAYLOAD_BYTES: usize = 128;
    const SLOT_ENTROPY: usize = NAME_BYTES + PAYLOAD_BYTES;
    const BATCH_SLOTS: usize = 256;

    let mut entropy = vec![0u8; BATCH_SLOTS * SLOT_ENTROPY];
    let mut created_paths: Vec<PathBuf> = Vec::with_capacity(target_slots);
    let sync_stride = if target_slots <= 64 { 1 } else { 64 };
    let mut created = 0usize;
    let mut stopped_early = false;

    while created < target_slots && !stopped_early {
        let batch_n = (target_slots - created).min(BATCH_SLOTS);
        fill_csprng(&mut entropy[..batch_n * SLOT_ENTROPY])?;

        for i in 0..batch_n {
            let off = i * SLOT_ENTROPY;
            let name_rnd = &entropy[off..off + NAME_BYTES];
            let payload = &entropy[off + NAME_BYTES..off + SLOT_ENTROPY];

            let mut fname = String::with_capacity(NAME_BYTES * 2 + 4);
            for b in name_rnd {
                let _ = write!(fname, "{b:02x}");
            }
            fname.push_str(".tmp");

            let fpath = scrub_dir.join(&fname);
            if !has_no_reparse_in_chain(&fpath) {
                return Err("reparse point detected during MFT scrub".into());
            }

            let open_res = OpenOptions::new()
                .write(true)
                .create_new(true)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(&fpath);
            let mut file = match open_res {
                Ok(f) => f,
                Err(_) if created > 0 => {
                    // Stop cleanly if disk/MFT space runs out partway through; guard cleans up.
                    stopped_early = true;
                    break;
                }
                Err(e) => return Err(format!("failed to create MFT scrub file: {e}")),
            };

            if file.write_all(payload).is_err() {
                drop(file);
                let _ = fs::remove_file(&fpath);
                if created > 0 {
                    stopped_early = true;
                    break;
                }
                return Err("failed to write MFT scrub payload (volume may be full)".into());
            }

            created += 1;
            if created.is_multiple_of(sync_stride) || created == target_slots {
                let _ = file.sync_all();
            }
            drop(file);
            created_paths.push(fpath);
        }
    }

    // All `created` files existed simultaneously on disk, occupying distinct MFT records.
    // Now cleanly unlink every file; `_dir_guard` removes the hidden directory on Drop.
    for p in &created_paths {
        if has_no_reparse_in_chain(p) {
            let _ = delete_file_posix(p).or_else(|_| fs::remove_file(p));
        }
    }

    Ok(created)
}

fn run_volume_trim_defrag(drive_letter: char) -> Result<bool, String> {
    if !drive_letter.is_ascii_alphabetic() {
        return Err(format!("invalid drive letter: '{drive_letter}'"));
    }
    let upper = drive_letter.to_ascii_uppercase();
    if upper == system_drive_letter() {
        return Err(format!("refusing TRIM defrag on OS system drive {upper}:"));
    }
    if !is_process_elevated() {
        return Ok(false);
    }
    let defrag_exe = system32_executable("defrag.exe")?;
    let target = format!("{upper}:");
    let output = Command::new(&defrag_exe)
        .arg(&target)
        .arg("/L")
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("failed to spawn System32 defrag.exe: {e}"))?;
    Ok(output.status.success())
}

fn run_volume_cipher_wipe(drive_letter: char) -> Result<bool, String> {
    if !drive_letter.is_ascii_alphabetic() {
        return Err(format!("invalid drive letter: '{drive_letter}'"));
    }
    let upper = drive_letter.to_ascii_uppercase();
    if upper == system_drive_letter() {
        return Err(format!(
            "refusing free-space cipher wipe on OS system drive {upper}:"
        ));
    }
    let cipher_exe = system32_executable("cipher.exe")?;
    let arg = format!("/w:{upper}:\\");
    let output = Command::new(&cipher_exe)
        .arg(&arg)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("failed to spawn System32 cipher.exe: {e}"))?;
    Ok(output.status.success())
}

fn build_volume_honest_notes(
    upper: char,
    media_is_ssd: Option<bool>,
    usn_deleted: bool,
    mft_slots_scrubbed: usize,
    trim_executed: bool,
    free_space_wiped: bool,
    extra_skips: &[String],
) -> (String, String) {
    let media_ru = match media_is_ssd {
        Some(true) => "SSD/NVMe/USB-SSD",
        Some(false) => "HDD",
        None => "неизвестный тип носителя",
    };
    let media_en = match media_is_ssd {
        Some(true) => "SSD/NVMe/USB-SSD",
        Some(false) => "HDD",
        None => "unknown storage media",
    };
    let skip_ru = if extra_skips.is_empty() {
        String::new()
    } else {
        format!(" Пропущено/ограничено: {}.", extra_skips.join("; "))
    };
    let skip_en = if extra_skips.is_empty() {
        String::new()
    } else {
        format!(" Skipped/limited: {}.", extra_skips.join("; "))
    };

    let ru = format!(
        "Том {upper}: ({media_ru}): $UsnJrnl={}, MFT-слотов перезаписано={}, TRIM={}, cipher /w={}.{skip_ru} Честное ограничение: очистка на уровне файловой системы не гарантирует физическое уничтожение ранее перезаписанных страниц во флеш-контроллере (SSD FTL wear-leveling / over-provisioning) и кольцевого журнала транзакций NTFS $LogFile; для максимальной криптографической гарантии требуется полное форматирование / NVMe/ATA Secure Erase или BitLocker FDE.",
        if usn_deleted { "удалён" } else { "не удалялся" },
        mft_slots_scrubbed,
        if trim_executed { "выполнен" } else { "нет" },
        if free_space_wiped { "выполнен" } else { "нет" },
    );
    let en = format!(
        "Volume {upper}: ({media_en}): $UsnJrnl={}, MFT slots scrubbed={}, TRIM={}, cipher /w={}.{skip_en} Honest limitation: filesystem-level sanitization cannot guarantee physical erasure of retired flash pages inside an SSD FTL (wear-leveling / over-provisioning) or residual NTFS $LogFile transactional ring records; full format, hardware NVMe/ATA Secure Erase, or BitLocker FDE is required for physical-layer certainty.",
        if usn_deleted { "deleted" } else { "unchanged" },
        mft_slots_scrubbed,
        if trim_executed { "executed" } else { "no" },
        if free_space_wiped { "executed" } else { "no" },
    );
    (ru, en)
}

/// Non-destructive volume privacy sanitization for non-system volumes:
/// strips `:Zone.Identifier` ADS & desktop clutter (`Thumbs.db`/`.DS_Store`), optionally deletes
/// `$UsnJrnl`, scrubs freed resident MFT slots, runs `defrag.exe <X:> /L` (if SSD & elevated),
/// and optionally wipes unallocated free space via `cipher.exe /w:<X>:\`.
///
/// Refuses `!confirmed` and unconditionally refuses the OS system drive.
pub fn sanitize_volume_privacy(
    drive_letter: char,
    opts: VolumePurgeOptions,
    confirmed: bool,
) -> Result<VolumePurgeReport, String> {
    if !confirmed {
        return Err(
            "sanitize_volume_privacy refused: explicit confirmation (confirmed == true) is required"
                .into(),
        );
    }
    if !drive_letter.is_ascii_alphabetic() {
        return Err(format!("invalid drive letter: '{drive_letter}'"));
    }
    let upper = drive_letter.to_ascii_uppercase();
    if upper == system_drive_letter() {
        return Err(format!(
            "refusing volume privacy sanitization on OS system drive {upper}:"
        ));
    }

    let root_str = format!("{upper}:\\");
    let root_wide = to_wide_nul_str(&root_str)?;
    // SAFETY: `root_wide` is a valid NUL-terminated UTF-16 drive root path.
    let drive_type = unsafe { GetDriveTypeW(root_wide.as_ptr()) };
    if !matches!(drive_type, DRIVE_FIXED | DRIVE_REMOVABLE | DRIVE_RAMDISK) {
        return Err(format!(
            "refusing volume sanitization on {upper}: — unsupported drive type ({drive_type})"
        ));
    }

    record_before_mutation(
        "fs_privacy",
        "sanitize_volume_privacy",
        &root_str,
        "VOLUME_PRIVACY",
        "present",
        "sanitized",
    )?;

    let (ads_removed, clutter_removed) =
        sanitize_folder_tracking(Path::new(&root_str), MAX_FOLDER_SANITIZE_FILES, false)?;
    let media_is_ssd = query_volume_health(upper).and_then(|h| h.is_ssd);

    let mut usn_deleted = false;
    let mut mft_slots_scrubbed = 0usize;
    let mut trim_executed = false;
    let mut free_space_wiped = false;
    let mut skips = Vec::new();

    if opts.delete_usn {
        if is_process_elevated() {
            match delete_usn_journal(upper, true) {
                Ok(msg) => {
                    usn_deleted = msg.starts_with("Deleted NTFS $UsnJrnl");
                    if !usn_deleted {
                        skips.push(msg);
                    }
                }
                Err(e) => skips.push(format!("USN delete skipped ({e})")),
            }
        } else {
            skips.push("USN delete requires Administrator elevation".into());
        }
    }

    if opts.scrub_mft_slots > 0 {
        match scrub_volume_mft_slots(upper, opts.scrub_mft_slots) {
            Ok(n) => mft_slots_scrubbed = n,
            Err(e) => skips.push(format!("MFT scrub failed ({e})")),
        }
    }

    if opts.run_trim {
        if media_is_ssd == Some(true) && is_process_elevated() {
            match run_volume_trim_defrag(upper) {
                Ok(ok) => trim_executed = ok,
                Err(e) => skips.push(format!("TRIM defrag failed ({e})")),
            }
        } else if media_is_ssd != Some(true) {
            skips.push("TRIM skipped (volume not detected as SSD)".into());
        } else {
            skips.push("TRIM requires Administrator elevation".into());
        }
    }

    if opts.wipe_free_space && confirmed {
        match run_volume_cipher_wipe(upper) {
            Ok(ok) => free_space_wiped = ok,
            Err(e) => skips.push(format!("cipher /w failed ({e})")),
        }
    }

    let (honest_note_ru, honest_note_en) = build_volume_honest_notes(
        upper,
        media_is_ssd,
        usn_deleted,
        mft_slots_scrubbed,
        trim_executed,
        free_space_wiped,
        &skips,
    );

    Ok(VolumePurgeReport {
        drive: format!("{upper}:"),
        cutoff_ymd: String::new(),
        removed_items: ads_removed + clutter_removed,
        removed_recycle_entries: 0,
        bytes_removed: 0,
        usn_deleted,
        mft_slots_scrubbed,
        trim_executed,
        free_space_wiped,
        honest_note_ru,
        honest_note_en,
    })
}

/// Confirmed high-confidentiality purge of ONLY post-cutoff files/folders and post-cutoff
/// `$Recycle.Bin` entries on a non-system volume, followed by optional `$UsnJrnl` deletion,
/// MFT resident-slot scrubbing, SSD TRIM (`defrag.exe <X:> /L`), and free-space wipe
/// (`cipher.exe /w:<X>:\`).
///
/// Unconditionally refuses `!confirmed` and unconditionally refuses the OS system drive.
pub fn purge_volume_after_date(
    drive_letter: char,
    cutoff_ymd: &str,
    opts: VolumePurgeOptions,
    confirmed: bool,
) -> Result<VolumePurgeReport, String> {
    if !confirmed {
        return Err(
            "purge_volume_after_date refused: explicit confirmation (confirmed == true) is required"
                .into(),
        );
    }
    if !drive_letter.is_ascii_alphabetic() {
        return Err(format!("invalid drive letter: '{drive_letter}'"));
    }
    let upper = drive_letter.to_ascii_uppercase();
    if upper == system_drive_letter() {
        return Err(format!(
            "refusing post-cutoff volume purge on OS system drive {upper}:"
        ));
    }
    let _ = parse_ymd_date(cutoff_ymd)?;

    let root_str = format!("{upper}:\\");
    let root_wide = to_wide_nul_str(&root_str)?;
    // SAFETY: `root_wide` is a valid NUL-terminated UTF-16 drive root path.
    let drive_type = unsafe { GetDriveTypeW(root_wide.as_ptr()) };
    if !matches!(drive_type, DRIVE_FIXED | DRIVE_REMOVABLE | DRIVE_RAMDISK) {
        return Err(format!(
            "refusing volume purge on {upper}: — unsupported drive type ({drive_type})"
        ));
    }

    let scan = scan_volume_after_date(upper, cutoff_ymd, 50_000)?;

    record_before_mutation(
        "fs_privacy",
        "purge_volume_after_date",
        &root_str,
        "VOLUME_CUTOFF",
        &format!(
            "cutoff={cutoff_ymd},hits={},recycle={},bytes={}",
            scan.hits.len(),
            scan.recycle_bin_hits.len(),
            scan.total_hit_bytes
        ),
        "PURGED",
    )?;

    let expected_prefix = format!("{upper}:\\").to_ascii_lowercase();
    let mut removed_items = 0usize;
    let mut removed_recycle_entries = 0usize;
    let mut bytes_removed = 0u64;
    let mut skips = Vec::new();

    for hit in &scan.hits {
        let p = Path::new(&hit.path);
        let p_low = hit.path.to_ascii_lowercase();
        if !p_low.starts_with(&expected_prefix)
            || p_low.trim_end_matches('\\').len() <= 2
            || p_low.contains("\\system volume information")
        {
            continue;
        }
        if !has_no_reparse_in_chain(p) {
            skips.push(format!("skipped reparse chain: {}", hit.path));
            continue;
        }
        if hit.is_dir {
            match remove_dir_tree_safe(p) {
                Ok(_) => {
                    removed_items += 1;
                    bytes_removed = bytes_removed.saturating_add(hit.size_bytes);
                }
                Err(e) => skips.push(format!("dir remove error ({}): {e}", hit.path)),
            }
        } else if hit.size_bytes <= MAX_PURGE_SHRED_FILE_BYTES {
            let shredded = is_forbidden_shred_path(p)
                .and_then(|()| validate_existing_local_file(p))
                .and_then(|(resolved, meta)| shred_file_overwrite_and_unlink(&resolved, meta.len()));
            match shredded {
                Ok(n) => {
                    removed_items += 1;
                    bytes_removed = bytes_removed.saturating_add(n.max(hit.size_bytes));
                }
                Err(_) => match remove_file_safe(p) {
                    Ok(()) => {
                        removed_items += 1;
                        bytes_removed = bytes_removed.saturating_add(hit.size_bytes);
                    }
                    Err(e) => skips.push(format!("file remove error ({}): {e}", hit.path)),
                },
            }
        } else {
            match remove_file_safe(p) {
                Ok(()) => {
                    removed_items += 1;
                    bytes_removed = bytes_removed.saturating_add(hit.size_bytes);
                }
                Err(e) => skips.push(format!("large file remove error ({}): {e}", hit.path)),
            }
        }
    }

    let recycle_prefix = format!("{upper}:\\$recycle.bin\\").to_ascii_lowercase();
    for rhit in &scan.recycle_bin_hits {
        let p = Path::new(&rhit.path);
        let p_low = rhit.path.to_ascii_lowercase();
        if !p_low.starts_with(&recycle_prefix) || p_low.len() <= recycle_prefix.len() {
            continue;
        }
        if !has_no_reparse_in_chain(p) {
            continue;
        }
        let res = if rhit.is_dir {
            remove_dir_tree_safe(p).map(|_| ())
        } else {
            remove_file_safe(p)
        };
        match res {
            Ok(()) => {
                removed_recycle_entries += 1;
                bytes_removed = bytes_removed.saturating_add(rhit.size_bytes);
            }
            Err(e) => skips.push(format!("recycle remove error ({}): {e}", rhit.path)),
        }
    }

    let mut usn_deleted = false;
    let mut mft_slots_scrubbed = 0usize;
    let mut trim_executed = false;
    let mut free_space_wiped = false;

    if opts.delete_usn {
        if is_process_elevated() {
            match delete_usn_journal(upper, true) {
                Ok(msg) => {
                    usn_deleted = msg.starts_with("Deleted NTFS $UsnJrnl");
                    if !usn_deleted {
                        skips.push(msg);
                    }
                }
                Err(e) => skips.push(format!("USN delete skipped ({e})")),
            }
        } else {
            skips.push("USN delete requires Administrator elevation".into());
        }
    }

    if opts.scrub_mft_slots > 0 {
        match scrub_volume_mft_slots(upper, opts.scrub_mft_slots) {
            Ok(n) => mft_slots_scrubbed = n,
            Err(e) => skips.push(format!("MFT scrub failed ({e})")),
        }
    }

    if opts.run_trim {
        if scan.media_is_ssd == Some(true) && is_process_elevated() {
            match run_volume_trim_defrag(upper) {
                Ok(ok) => trim_executed = ok,
                Err(e) => skips.push(format!("TRIM defrag failed ({e})")),
            }
        } else if scan.media_is_ssd != Some(true) {
            skips.push("TRIM skipped (volume not detected as SSD)".into());
        } else {
            skips.push("TRIM requires Administrator elevation".into());
        }
    }

    if opts.wipe_free_space && confirmed {
        match run_volume_cipher_wipe(upper) {
            Ok(ok) => free_space_wiped = ok,
            Err(e) => skips.push(format!("cipher /w failed ({e})")),
        }
    }

    let (honest_note_ru, honest_note_en) = build_volume_honest_notes(
        upper,
        scan.media_is_ssd,
        usn_deleted,
        mft_slots_scrubbed,
        trim_executed,
        free_space_wiped,
        &skips,
    );

    Ok(VolumePurgeReport {
        drive: format!("{upper}:"),
        cutoff_ymd: cutoff_ymd.to_string(),
        removed_items,
        removed_recycle_entries,
        bytes_removed,
        usn_deleted,
        mft_slots_scrubbed,
        trim_executed,
        free_space_wiped,
        honest_note_ru,
        honest_note_en,
    })
}

// ---------------------------------------------------------------------------
// Hand-written JSON formatters (zero serde dependency)
// ---------------------------------------------------------------------------

fn opt_bool_json(v: Option<bool>) -> &'static str {
    match v {
        Some(true) => "true",
        Some(false) => "false",
        None => "null",
    }
}

fn finite_or_zero(v: f64) -> f64 {
    if v.is_finite() { v } else { 0.0 }
}

/// Serializes a slice of [`TraceCategory`] entries as a JSON array.
pub fn traces_to_json(categories: &[TraceCategory]) -> String {
    let mut out = String::with_capacity(categories.len() * 160 + 2);
    out.push('[');
    for (idx, c) in categories.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"id\":\"{}\",\"title_ru\":\"{}\",\"title_en\":\"{}\",\"item_count\":{},\"total_bytes\":{},\"detail\":\"{}\"}}",
            json_escape(c.id),
            json_escape(c.title_ru),
            json_escape(c.title_en),
            c.item_count,
            c.total_bytes,
            json_escape(&c.detail),
        );
    }
    out.push(']');
    out
}

/// Serializes a [`UsbSecurityPosture`] snapshot as a JSON object.
pub fn usb_security_to_json(posture: &UsbSecurityPosture) -> String {
    let mut out = String::with_capacity(posture.drives.len() * 200 + 200);
    let _ = write!(
        out,
        "{{\"autorun_blocked_hkcu\":{},\"autorun_blocked_hklm\":{},\"usb_write_protect\":{},\"usbstor_enabled\":{},\"usb_history_count\":{},\"drives\":[",
        posture.autorun_blocked_hkcu,
        posture.autorun_blocked_hklm,
        posture.usb_write_protect,
        posture.usbstor_enabled,
        posture.usb_history_count,
    );
    for (idx, d) in posture.drives.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"letter\":\"{}\",\"drive_kind\":\"{}\",\"is_removable\":{},\"label\":\"{}\",\"filesystem\":\"{}\",\"total_gb\":{:.2},\"free_gb\":{:.2},\"read_only_volume\":{},\"is_ssd\":{},\"bitlocker_status\":\"{}\",\"bus_type\":\"{}\"}}",
            json_escape(&d.letter),
            json_escape(&d.drive_kind),
            d.is_removable,
            json_escape(&d.label),
            json_escape(&d.filesystem),
            finite_or_zero(d.total_gb),
            finite_or_zero(d.free_gb),
            d.read_only_volume,
            opt_bool_json(d.is_ssd),
            json_escape(&d.bitlocker_status),
            json_escape(&d.bus_type),
        );
    }
    out.push_str("]}");
    out
}

/// Serializes a [`MetadataStripReport`] as a JSON object.
pub fn metadata_report_to_json(report: &MetadataStripReport) -> String {
    format!(
        "{{\"file_path\":\"{}\",\"format\":\"{}\",\"stripped_segments\":{},\"ads_removed\":{},\"bytes_before\":{},\"bytes_after\":{}}}",
        json_escape(&report.file_path),
        json_escape(report.format),
        report.stripped_segments,
        report.ads_removed,
        report.bytes_before,
        report.bytes_after,
    )
}

/// Serializes a [`ShredReport`] as a JSON object.
pub fn shred_report_to_json(report: &ShredReport) -> String {
    format!(
        "{{\"path\":\"{}\",\"bytes_overwritten\":{},\"media_is_ssd\":{},\"honest_note_ru\":\"{}\",\"honest_note_en\":\"{}\"}}",
        json_escape(&report.path),
        report.bytes_overwritten,
        opt_bool_json(report.media_is_ssd),
        json_escape(&report.honest_note_ru),
        json_escape(&report.honest_note_en),
    )
}

/// Serializes a [`UsnJournalStatus`] as a JSON object.
pub fn usn_status_to_json(status: &UsnJournalStatus) -> String {
    format!(
        "{{\"drive\":\"{}\",\"active\":{},\"journal_id\":{},\"max_size_bytes\":{},\"next_usn\":{},\"note\":\"{}\"}}",
        json_escape(&status.drive),
        status.active,
        status.journal_id,
        status.max_size_bytes,
        status.next_usn,
        json_escape(&status.note),
    )
}

fn write_cutoff_hits_json(out: &mut String, hits: &[VolumeCutoffHit]) {
    out.push('[');
    for (idx, h) in hits.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"path\":\"{}\",\"is_dir\":{},\"created_ymd\":\"{}\",\"modified_ymd\":\"{}\",\"size_bytes\":{}}}",
            json_escape(&h.path),
            h.is_dir,
            json_escape(&h.created_ymd),
            json_escape(&h.modified_ymd),
            h.size_bytes,
        );
    }
    out.push(']');
}

/// Serializes a [`VolumeCutoffReport`] as a JSON object.
pub fn volume_cutoff_to_json(report: &VolumeCutoffReport) -> String {
    let mut out = String::with_capacity(
        (report.hits.len() + report.recycle_bin_hits.len()) * 140 + 180,
    );
    let _ = write!(
        out,
        "{{\"drive\":\"{}\",\"cutoff_ymd\":\"{}\",\"hits\":",
        json_escape(&report.drive),
        json_escape(&report.cutoff_ymd),
    );
    write_cutoff_hits_json(&mut out, &report.hits);
    out.push_str(",\"recycle_bin_hits\":");
    write_cutoff_hits_json(&mut out, &report.recycle_bin_hits);
    let _ = write!(
        out,
        ",\"total_hit_bytes\":{},\"usn_active\":{},\"media_is_ssd\":{}}}",
        report.total_hit_bytes,
        opt_bool_json(report.usn_active),
        opt_bool_json(report.media_is_ssd),
    );
    out
}

/// Serializes a [`VolumePurgeReport`] as a JSON object.
pub fn volume_purge_to_json(report: &VolumePurgeReport) -> String {
    format!(
        "{{\"drive\":\"{}\",\"cutoff_ymd\":\"{}\",\"removed_items\":{},\"removed_recycle_entries\":{},\"bytes_removed\":{},\"usn_deleted\":{},\"mft_slots_scrubbed\":{},\"trim_executed\":{},\"free_space_wiped\":{},\"honest_note_ru\":\"{}\",\"honest_note_en\":\"{}\"}}",
        json_escape(&report.drive),
        json_escape(&report.cutoff_ymd),
        report.removed_items,
        report.removed_recycle_entries,
        report.bytes_removed,
        report.usn_deleted,
        report.mft_slots_scrubbed,
        report.trim_executed,
        report.free_space_wiped,
        json_escape(&report.honest_note_ru),
        json_escape(&report.honest_note_en),
    )
}

/// Serializes a [`FilePrivacyInspection`] as a JSON object.
pub fn file_inspection_to_json(info: &FilePrivacyInspection) -> String {
    let mut out = String::with_capacity(info.ads_streams.len() * 96 + 256);
    let _ = write!(
        out,
        "{{\"path\":\"{}\",\"format\":\"{}\",\"ads_streams\":[",
        json_escape(&info.path),
        json_escape(info.format),
    );
    for (idx, s) in info.ads_streams.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"name\":\"{}\",\"size_bytes\":{},\"is_zone_identifier\":{}}}",
            json_escape(&s.name),
            s.size_bytes,
            s.is_zone_identifier,
        );
    }
    let _ = write!(
        out,
        "],\"strippable_segments\":{},\"container_warning_ru\":\"{}\",\"container_warning_en\":\"{}\"}}",
        info.strippable_segments,
        json_escape(&info.container_warning_ru),
        json_escape(&info.container_warning_en),
    );
    out
}

// ---------------------------------------------------------------------------
// Unit & Live Smoke Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::align_of;

    fn build_jpeg_segment(marker: u8, payload: &[u8]) -> Vec<u8> {
        let len = (payload.len() + 2) as u16;
        let mut v = Vec::with_capacity(payload.len() + 4);
        v.push(0xFF);
        v.push(marker);
        v.extend_from_slice(&len.to_be_bytes());
        v.extend_from_slice(payload);
        v
    }

    fn build_png_chunk(chunk_type: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut v = Vec::with_capacity(payload.len() + 12);
        v.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        v.extend_from_slice(chunk_type);
        v.extend_from_slice(payload);
        // Synthetic placeholder CRC (4 bytes) — stripper preserves exact bytes of kept chunks.
        v.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        v
    }

    #[test]
    fn win32_find_stream_data_exact_abi_layout() {
        assert_eq!(size_of::<Win32FindStreamData>(), 600);
        assert_eq!(align_of::<Win32FindStreamData>(), 8);
        assert_eq!(size_of::<PreventMediaRemoval>(), 1);
        assert_eq!(size_of::<Win32FileTime>(), 8);
        assert_eq!(size_of::<UsnJournalDataV0>(), 56);
        assert_eq!(align_of::<UsnJournalDataV0>(), 8);
        assert_eq!(size_of::<DeleteUsnJournalData>(), 16);
        assert_eq!(align_of::<DeleteUsnJournalData>(), 8);
    }

    #[test]
    fn strip_jpeg_metadata_preserves_image_and_rejects_truncated() {
        let app0 = build_jpeg_segment(0xE0, b"JFIF\0\x01\x01\x00\x00\x01\x00\x01\x00\x00");
        let app1 = build_jpeg_segment(0xE1, b"Exif\0\0GPS_SECRET_COORDS_55.75_37.61");
        let app2 = build_jpeg_segment(0xE2, b"ICC_PROFILE\0\x01\x01sRGB");
        let app12 = build_jpeg_segment(0xEC, b"Ducky\0\x01");
        let app13 = build_jpeg_segment(0xED, b"Photoshop 3.0\0IPTC");
        let app14 = build_jpeg_segment(0xEE, b"Adobe\0\x64\x00\x00\x00\x00\x01");
        let com = build_jpeg_segment(0xFE, b"Secret camera comment");
        let dqt = build_jpeg_segment(0xDB, &[0x00, 0x10, 0x11, 0x12, 0x13]);
        let sof0 = build_jpeg_segment(0xC0, &[0x08, 0x00, 0x01, 0x00, 0x01, 0x01]);
        let dht = build_jpeg_segment(0xC4, &[0x00, 0x01, 0x02]);
        let sos = build_jpeg_segment(0xDA, &[0x01, 0x01, 0x00, 0x00, 0x3F, 0x00]);
        // Include stuffed 0xFF 0x00 and restart marker 0xFF 0xD0 inside entropy-coded data!
        let scan_bytes: &[u8] = &[0x12, 0x34, 0xFF, 0x00, 0x56, 0xFF, 0xD0, 0x78, 0x9A];

        let mut jpg = Vec::new();
        jpg.extend_from_slice(&[0xFF, 0xD8]);
        jpg.extend_from_slice(&app0);
        jpg.extend_from_slice(&app1);
        jpg.extend_from_slice(&app2);
        jpg.extend_from_slice(&app12);
        jpg.extend_from_slice(&app13);
        jpg.extend_from_slice(&app14);
        jpg.extend_from_slice(&com);
        jpg.extend_from_slice(&dqt);
        jpg.extend_from_slice(&sof0);
        jpg.extend_from_slice(&dht);
        jpg.extend_from_slice(&sos);
        jpg.extend_from_slice(scan_bytes);
        jpg.extend_from_slice(&[0xFF, 0xD9]);

        let (cleaned, stripped) = strip_jpeg_metadata_bytes(&jpg).expect("strip valid JPEG");
        assert_eq!(stripped, 4);

        let mut expected = Vec::new();
        expected.extend_from_slice(&[0xFF, 0xD8]);
        expected.extend_from_slice(&app0);
        expected.extend_from_slice(&app2);
        expected.extend_from_slice(&app14);
        expected.extend_from_slice(&dqt);
        expected.extend_from_slice(&sof0);
        expected.extend_from_slice(&dht);
        expected.extend_from_slice(&sos);
        expected.extend_from_slice(scan_bytes);
        expected.extend_from_slice(&[0xFF, 0xD9]);
        assert_eq!(cleaned, expected);

        // Progressive multi-scan JPEG preserves both scans byte-for-byte.
        let mut prog = Vec::new();
        prog.extend_from_slice(&[0xFF, 0xD8]);
        prog.extend_from_slice(&app1);
        prog.extend_from_slice(&sos);
        prog.extend_from_slice(&[0xAA, 0xBB]);
        prog.extend_from_slice(&dht);
        prog.extend_from_slice(&sos);
        prog.extend_from_slice(&[0xCC, 0xDD, 0xFF, 0xD9]);
        let (prog_clean, prog_stripped) =
            strip_jpeg_metadata_bytes(&prog).expect("strip progressive JPEG");
        assert_eq!(prog_stripped, 1);
        assert!(prog_clean.ends_with(&[0xCC, 0xDD, 0xFF, 0xD9]));

        // Truncated / corrupt inputs rejected cleanly without panic.
        assert!(strip_jpeg_metadata_bytes(&[]).is_err());
        assert!(strip_jpeg_metadata_bytes(&[0xFF, 0xD8]).is_err());
        assert!(strip_jpeg_metadata_bytes(&jpg[..jpg.len() - 2]).is_err());
        assert!(strip_jpeg_metadata_bytes(&[0xFF, 0xD8, 0xFF, 0xE1, 0x00, 0x10, 0x01]).is_err());
        assert!(strip_jpeg_metadata_bytes(&[0xFF, 0xD8, 0xFF, 0xD9]).is_err());
    }

    #[test]
    fn strip_png_metadata_preserves_image_and_rejects_corrupt() {
        let ihdr = build_png_chunk(b"IHDR", &[0; 13]);
        let srgb = build_png_chunk(b"sRGB", &[0]);
        let iccp = build_png_chunk(b"iCCP", b"sRGB\0\x00\x78\x9C");
        let text = build_png_chunk(b"tEXt", b"Author\0PrivateUser");
        let ztxt = build_png_chunk(b"zTXt", b"Comment\0\x00\x78\x9C");
        let itxt = build_png_chunk(b"iTXt", b"XML:com.adobe.xmp\0\0\0\0\0<xmp/>");
        let exif = build_png_chunk(b"eXIf", b"MM\0*GPS_DATA");
        let time = build_png_chunk(b"tIME", &[0x07, 0xEA, 12, 21, 14, 0, 0]);
        let phys = build_png_chunk(b"pHYs", &[0, 0, 0x0B, 0x13, 0, 0, 0x0B, 0x13, 1]);
        let idat = build_png_chunk(b"IDAT", &[0x78, 0x9C, 0x63, 0x00, 0x00]);
        let iend = build_png_chunk(b"IEND", &[]);

        let mut png = Vec::new();
        png.extend_from_slice(&PNG_SIGNATURE);
        png.extend_from_slice(&ihdr);
        png.extend_from_slice(&srgb);
        png.extend_from_slice(&iccp);
        png.extend_from_slice(&text);
        png.extend_from_slice(&ztxt);
        png.extend_from_slice(&itxt);
        png.extend_from_slice(&exif);
        png.extend_from_slice(&time);
        png.extend_from_slice(&phys);
        png.extend_from_slice(&idat);
        png.extend_from_slice(&iend);

        let (cleaned, stripped) = strip_png_metadata_bytes(&png).expect("strip valid PNG");
        assert_eq!(stripped, 6);

        let mut expected = Vec::new();
        expected.extend_from_slice(&PNG_SIGNATURE);
        expected.extend_from_slice(&ihdr);
        expected.extend_from_slice(&srgb);
        expected.extend_from_slice(&iccp);
        expected.extend_from_slice(&idat);
        expected.extend_from_slice(&iend);
        assert_eq!(cleaned, expected);

        // Corrupt / truncated inputs rejected cleanly without panic.
        assert!(strip_png_metadata_bytes(b"not a png").is_err());
        assert!(strip_png_metadata_bytes(&PNG_SIGNATURE).is_err());
        assert!(strip_png_metadata_bytes(&png[..png.len() - 5]).is_err());

        let mut missing_iend = Vec::new();
        missing_iend.extend_from_slice(&PNG_SIGNATURE);
        missing_iend.extend_from_slice(&ihdr);
        missing_iend.extend_from_slice(&idat);
        assert!(strip_png_metadata_bytes(&missing_iend).is_err());
    }

    #[test]
    fn forbidden_shred_guard_ads_roundtrip_and_honest_shred() {
        let sys_drive = system_drive_letter();
        let root_path = PathBuf::from(format!("{sys_drive}:\\"));
        assert!(is_forbidden_shred_path(&root_path).is_err());

        let sys_root =
            std::env::var("SystemRoot").unwrap_or_else(|_| format!("{sys_drive}:\\Windows"));
        let cmd_path = PathBuf::from(&sys_root).join("System32").join("cmd.exe");
        assert!(is_forbidden_shred_path(&cmd_path).is_err());
        assert!(
            is_forbidden_shred_path(&PathBuf::from(format!(
                "{sys_drive}:\\Program Files\\example.bin"
            )))
            .is_err()
        );
        assert!(
            is_forbidden_shred_path(&PathBuf::from(format!(
                "{sys_drive}:\\Program Files (x86)\\example.bin"
            )))
            .is_err()
        );
        assert!(
            is_forbidden_shred_path(&PathBuf::from(format!(
                "{sys_drive}:\\ProgramData\\example.bin"
            )))
            .is_err()
        );
        assert!(
            is_forbidden_shred_path(&PathBuf::from(format!(
                "{sys_drive}:\\System Volume Information\\tracking.log"
            )))
            .is_err()
        );
        assert!(
            is_forbidden_shred_path(&PathBuf::from(format!(
                "{sys_drive}:\\$Recycle.Bin\\S-1-5-21\\item.txt"
            )))
            .is_err()
        );
        assert!(is_forbidden_shred_path(Path::new(r"\\server\share\file.txt")).is_err());
        assert!(is_forbidden_shred_path(Path::new(r"\\.\PhysicalDrive0")).is_err());
        assert!(is_forbidden_shred_path(Path::new("relative_file.txt")).is_err());

        // Real round-trip in temp directory: ADS attach -> detect -> strip -> sanitize -> shred.
        let test_dir = std::env::temp_dir().join(format!(
            "rustwin-fs-privacy-test-{}",
            std::process::id()
        ));
        let _ = fs::create_dir_all(&test_dir);
        assert!(
            is_forbidden_shred_path(&test_dir).is_err(),
            "existing directories must be refused by is_forbidden_shred_path"
        );

        let file_path = test_dir.join("motw_shred_sample.jpg");
        let mut jpg = Vec::new();
        jpg.extend_from_slice(&[0xFF, 0xD8]);
        jpg.extend_from_slice(&build_jpeg_segment(0xE0, b"JFIF\0\x01\x01"));
        jpg.extend_from_slice(&build_jpeg_segment(0xE1, b"Exif\0\0TestMeta"));
        jpg.extend_from_slice(&build_jpeg_segment(0xDA, &[0x01, 0x01, 0x00]));
        jpg.extend_from_slice(&[0x42, 0x43, 0x44, 0xFF, 0xD9]);
        fs::write(&file_path, &jpg).expect("write temp JPEG sample");

        // Attach :Zone.Identifier NTFS ADS (verify round-trip on NTFS).
        let ads_str = format!("{}:Zone.Identifier", file_path.to_string_lossy());
        fs::write(&ads_str, b"[ZoneTransfer]\r\nZoneId=3\r\n")
            .expect("attach :Zone.Identifier ADS on NTFS temp dir");

        let streams = list_alternate_streams(&file_path).expect("list_alternate_streams");
        assert!(
            streams.iter().any(|s| s.is_zone_identifier),
            "expected Zone.Identifier stream in {streams:?}"
        );

        let removed = strip_alternate_streams(&file_path, true).expect("strip Zone.Identifier");
        assert_eq!(removed, 1);

        let after = list_alternate_streams(&file_path).expect("list after strip");
        assert!(!after.iter().any(|s| s.is_zone_identifier));

        // Re-attach Zone.Identifier and test sanitize_file_metadata (ADS + EXIF atomic strip).
        fs::write(&ads_str, b"[ZoneTransfer]\r\nZoneId=3\r\n").expect("re-attach ADS");
        let meta_report = sanitize_file_metadata(&file_path).expect("sanitize_file_metadata");
        assert_eq!(meta_report.format, "jpeg");
        assert_eq!(meta_report.ads_removed, 1);
        assert_eq!(meta_report.stripped_segments, 1);
        assert!(meta_report.bytes_after < meta_report.bytes_before);
        let meta_json = metadata_report_to_json(&meta_report);
        assert!(meta_json.contains("\"format\":\"jpeg\""));

        // Also test sanitize_file_metadata end-to-end on PNG + ADS.
        let png_path = test_dir.join("motw_sample.png");
        let mut png = Vec::new();
        png.extend_from_slice(&PNG_SIGNATURE);
        png.extend_from_slice(&build_png_chunk(b"IHDR", &[0; 13]));
        png.extend_from_slice(&build_png_chunk(b"tEXt", b"Software\0Secret"));
        png.extend_from_slice(&build_png_chunk(b"eXIf", b"EXIF_BYTES"));
        png.extend_from_slice(&build_png_chunk(b"IDAT", &[0x01, 0x02]));
        png.extend_from_slice(&build_png_chunk(b"IEND", &[]));
        fs::write(&png_path, &png).expect("write temp PNG sample");
        fs::write(
            format!("{}:Zone.Identifier", png_path.to_string_lossy()),
            b"[ZoneTransfer]\r\nZoneId=3\r\n",
        )
        .expect("attach PNG ADS");
        let png_report = sanitize_file_metadata(&png_path).expect("sanitize PNG");
        assert_eq!(png_report.format, "png");
        assert_eq!(png_report.ads_removed, 1);
        assert_eq!(png_report.stripped_segments, 2);
        assert!(png_report.bytes_after < png_report.bytes_before);

        // Test sanitize_folder_tracking (dry_run vs real) on temp folder.
        let usb_sim = test_dir.join("folder_track_sim");
        fs::create_dir_all(&usb_sim).expect("create folder_track_sim");
        let doc_file = usb_sim.join("notes.txt");
        fs::write(&doc_file, b"hello").expect("write notes.txt");
        fs::write(
            format!("{}:Zone.Identifier", doc_file.to_string_lossy()),
            b"[ZoneTransfer]\r\nZoneId=3\r\n",
        )
        .expect("attach doc ADS");
        fs::write(usb_sim.join("Thumbs.db"), b"thumb").expect("write Thumbs.db");
        fs::write(usb_sim.join(".DS_Store"), b"ds").expect("write .DS_Store");

        let (dry_ads, dry_clutter) =
            sanitize_folder_tracking(&usb_sim, 100, true).expect("folder sanitize dry_run");
        assert_eq!((dry_ads, dry_clutter), (1, 2));
        assert!(usb_sim.join("Thumbs.db").exists());

        let (real_ads, real_clutter) =
            sanitize_folder_tracking(&usb_sim, 100, false).expect("folder sanitize real");
        assert_eq!((real_ads, real_clutter), (1, 2));
        assert!(!usb_sim.join("Thumbs.db").exists());
        assert!(!usb_sim.join(".DS_Store").exists());
        assert!(doc_file.exists(), "regular file must remain after ADS strip");
        assert!(list_alternate_streams(&doc_file).expect("post-sanitize ADS").is_empty());

        // Refuse shredding when confirmed == false.
        assert!(shred_file_honest(&file_path, false).is_err());
        assert!(file_path.exists());

        // Real CSPRNG overwrite + rename + POSIX unlink when confirmed == true.
        let report = shred_file_honest(&file_path, true).expect("shred_file_honest");
        assert!(report.bytes_overwritten > 0);
        assert!(!report.honest_note_ru.is_empty());
        assert!(!report.honest_note_en.is_empty());
        assert!(!file_path.exists(), "shredded file must be unlinked");

        let shred_json = shred_report_to_json(&report);
        assert!(shred_json.contains("\"bytes_overwritten\":"));

        let _ = fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn live_smoke_scan_traces_and_usb_security() {
        let traces = scan_windows_fs_traces();
        assert_eq!(traces.len(), 8);
        assert_eq!(traces[0].id, "recent_links");
        assert_eq!(traces[1].id, "jump_lists");
        assert_eq!(traces[2].id, "thumb_cache");
        assert_eq!(traces[3].id, "explorer_mru");
        assert_eq!(traces[4].id, "downloads_motw");
        assert_eq!(traces[5].id, "shellbags");
        assert_eq!(traces[6].id, "mount_points");
        assert_eq!(traces[7].id, "recent_docs_mru");

        let traces_json = traces_to_json(&traces);
        assert!(traces_json.starts_with('[') && traces_json.ends_with(']'));
        assert!(traces_json.contains("\"downloads_motw\""));
        assert!(traces_json.contains("\"shellbags\""));
        assert!(traces_json.contains("\"mount_points\""));
        assert!(traces_json.contains("\"recent_docs_mru\""));

        // Dry-run trace clean across all 8 categories never mutates and succeeds cleanly.
        let dry = clean_windows_fs_traces(
            &[
                "recent_links",
                "jump_lists",
                "thumb_cache",
                "explorer_mru",
                "downloads_motw",
                "shellbags",
                "mount_points",
                "recent_docs_mru",
            ],
            true,
        )
        .expect("dry_run trace clean across all 8 categories");
        assert_eq!(dry.notes.len(), 8);
        assert!(clean_windows_fs_traces(&["nonexistent_cat"], true).is_err());

        // Live read-only USB & disk security posture audit.
        let posture = scan_disk_and_usb_security();
        assert!(
            !posture.drives.is_empty(),
            "expected at least one mounted logical drive"
        );
        let sys_letter = format!("{}:", system_drive_letter());
        assert!(
            posture
                .drives
                .iter()
                .any(|d| d.letter.eq_ignore_ascii_case(&sys_letter)),
            "expected system drive {sys_letter} in {:?}",
            posture.drives
        );
        for d in &posture.drives {
            assert!(!d.bus_type.is_empty(), "bus_type must be populated for {}", d.letter);
            if d.bus_type.eq_ignore_ascii_case("USB") && !d.letter.eq_ignore_ascii_case(&sys_letter)
            {
                assert!(
                    d.is_removable,
                    "external USB-bus drive {} must have is_removable == true (got {:?})",
                    d.letter, d
                );
                assert!(
                    matches!(
                        d.drive_kind.as_str(),
                        "USB SSD" | "USB HDD" | "Removable (USB)"
                    ),
                    "unexpected USB drive_kind for {}: {}",
                    d.letter,
                    d.drive_kind
                );
            }
        }

        let posture_json = usb_security_to_json(&posture);
        assert!(posture_json.contains("\"autorun_blocked_hkcu\":"));
        assert!(posture_json.contains("\"bus_type\":\""));
        assert!(posture_json.contains("\"drives\":["));

        // Refuses ejecting the fixed system drive.
        assert!(safe_eject_removable_drive(system_drive_letter()).is_err());
    }

    #[test]
    fn parse_ymd_date_and_calendar_math_roundtrip() {
        // Valid & leap dates.
        assert_eq!(parse_ymd_date("1601-01-01").expect("epoch min"), (1601, 1, 1));
        assert_eq!(parse_ymd_date("1970-01-01").expect("unix epoch"), (1970, 1, 1));
        assert_eq!(parse_ymd_date("2000-02-29").expect("400y leap"), (2000, 2, 29));
        assert_eq!(parse_ymd_date("2024-02-29").expect("4y leap"), (2024, 2, 29));
        assert_eq!(parse_ymd_date("2026-03-31").expect("normal"), (2026, 3, 31));
        assert_eq!(parse_ymd_date("2026-12-31").expect("year end"), (2026, 12, 31));

        // Invalid / non-leap / malformed dates rejected cleanly.
        assert!(parse_ymd_date("2023-02-29").is_err());
        assert!(parse_ymd_date("1900-02-29").is_err());
        assert!(parse_ymd_date("2026-04-31").is_err());
        assert!(parse_ymd_date("2026-00-10").is_err());
        assert!(parse_ymd_date("2026-13-01").is_err());
        assert!(parse_ymd_date("2026-01-00").is_err());
        assert!(parse_ymd_date("1600-12-31").is_err());
        assert!(parse_ymd_date("2026-3-31").is_err());
        assert!(parse_ymd_date("2026/03/31").is_err());
        assert!(parse_ymd_date("not-a-date").is_err());

        // Exact Howard Hinnant epoch & leap round-trip.
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(1601, 1, 1), -FILETIME_EPOCH_DAYS_TO_UNIX);
        for &(y, m, d) in &[
            (1601, 1, 1),
            (1969, 12, 31),
            (1970, 1, 1),
            (2000, 2, 29),
            (2024, 2, 29),
            (2026, 3, 31),
            (2026, 12, 21),
        ] {
            assert_eq!(civil_from_days(days_from_civil(y, m, d)), (y, m, d));
        }
    }

    #[test]
    fn volume_cutoff_scan_temp_dir_and_system_drive_refusals() {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn SetFileTime(
                hFile: isize,
                lpCreationTime: *const Win32FileTime,
                lpLastAccessTime: *const Win32FileTime,
                lpLastWriteTime: *const Win32FileTime,
            ) -> i32;
            fn LocalFileTimeToFileTime(
                lpLocalFileTime: *const Win32FileTime,
                lpFileTime: *mut Win32FileTime,
            ) -> i32;
        }
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        const FILE_WRITE_ATTRIBUTES: u32 = 0x0100;

        let set_local_ymd = |p: &Path, y: i32, m: u32, d: u32| {
            let days = (days_from_civil(y, m, d) + FILETIME_EPOCH_DAYS_TO_UNIX) as u64;
            let local_ticks = days * FILETIME_TICKS_PER_DAY + 12 * 3_600 * 10_000_000; // noon local
            let local_ft = Win32FileTime {
                dw_low_date_time: local_ticks as u32,
                dw_high_date_time: (local_ticks >> 32) as u32,
            };
            let mut utc_ft = Win32FileTime::default();
            let conv_ok = unsafe { LocalFileTimeToFileTime(&raw const local_ft, &raw mut utc_ft) };
            assert_ne!(conv_ok, 0);
            let wide = to_wide_nul_os(p.as_os_str()).expect("wide path");
            let h = unsafe {
                CreateFileW(
                    wide.as_ptr(),
                    FILE_WRITE_ATTRIBUTES,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    null(),
                    OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS,
                    0,
                )
            };
            assert!(h != 0 && h != INVALID_HANDLE_VALUE, "open for SetFileTime: {}", p.display());
            let _guard = HandleGuard(h);
            let ok = unsafe { SetFileTime(h, &raw const utc_ft, null(), &raw const utc_ft) };
            assert_ne!(ok, 0, "SetFileTime failed on {}", p.display());
        };

        // 1. System drive unconditional refusals + !confirmed refusals.
        let sys_drive = system_drive_letter();
        let default_opts = VolumePurgeOptions::default();
        assert!(delete_usn_journal(sys_drive, false).is_err());
        assert!(delete_usn_journal(sys_drive, true).is_err());
        assert!(scrub_volume_mft_slots(sys_drive, 16).is_err());
        assert!(sanitize_volume_privacy(sys_drive, default_opts, false).is_err());
        assert!(sanitize_volume_privacy(sys_drive, default_opts, true).is_err());
        assert!(purge_volume_after_date(sys_drive, "2026-03-31", default_opts, false).is_err());
        assert!(purge_volume_after_date(sys_drive, "2026-03-31", default_opts, true).is_err());
        assert!(run_volume_trim_defrag(sys_drive).is_err());
        assert!(run_volume_cipher_wipe(sys_drive).is_err());

        // 2. GetSystemDirectoryW allowlist verification.
        let defrag_exe = system32_executable("defrag.exe").expect("resolve System32 defrag.exe");
        assert!(defrag_exe.is_file());
        let cipher_exe = system32_executable("cipher.exe").expect("resolve System32 cipher.exe");
        assert!(cipher_exe.is_file());
        assert!(system32_executable("cmd.exe").is_err());

        // 3. Deterministic cutoff scanner test in synthetic temp root.
        let root = std::env::temp_dir().join(format!(
            "rustwin-cutoff-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).expect("create temp root");

        // Pre-cutoff top-level folder containing 1 pre-cutoff file + 1 post-cutoff file.
        let old_dir = root.join("Archive2025");
        fs::create_dir_all(&old_dir).expect("create old_dir");
        let old_file = old_dir.join("legacy.txt");
        let new_in_old = old_dir.join("added_april.txt");
        fs::write(&old_file, b"old data").expect("write old_file");
        fs::write(&new_in_old, b"new data in old folder").expect("write new_in_old");
        set_local_ymd(&old_file, 2025, 11, 15);
        set_local_ymd(&new_in_old, 2026, 4, 5);
        set_local_ymd(&old_dir, 2025, 11, 15);

        // Post-cutoff top-level folder (should collapse into 1 dir hit with child size sum!).
        let new_dir = root.join("DropBox2026");
        fs::create_dir_all(&new_dir).expect("create new_dir");
        let c1 = new_dir.join("a.bin");
        let c2 = new_dir.join("b.bin");
        fs::write(&c1, [1u8; 100]).expect("write c1");
        fs::write(&c2, [2u8; 250]).expect("write c2");
        set_local_ymd(&c1, 2026, 4, 10);
        set_local_ymd(&c2, 2026, 4, 11);
        set_local_ymd(&new_dir, 2026, 4, 10);

        // Simulated $Recycle.Bin with an old SID folder holding a post-cutoff deleted item.
        let recycle_sid = root.join("$Recycle.Bin").join("S-1-5-21-TEST");
        fs::create_dir_all(&recycle_sid).expect("create recycle_sid");
        let recycled_new = recycle_sid.join("$R1234.txt");
        let recycled_old = recycle_sid.join("$R0000.txt");
        fs::write(&recycled_new, b"recycled secret").expect("write recycled_new");
        fs::write(&recycled_old, b"old recycle").expect("write recycled_old");
        set_local_ymd(&recycled_new, 2026, 4, 12);
        set_local_ymd(&recycled_old, 2025, 8, 1);
        set_local_ymd(&recycle_sid, 2025, 8, 1);

        let (hits, recycle_hits, total_bytes) =
            scan_dir_after_date_inner(&root, "2026-03-31", 100).expect("scan_dir_after_date_inner");

        // Must find exactly 2 user hits: Archive2025\added_april.txt (file) & DropBox2026 (collapsed dir, 350 bytes).
        assert_eq!(hits.len(), 2, "unexpected user hits: {hits:?}");
        assert!(
            hits.iter().any(|h| !h.is_dir && h.path.ends_with("added_april.txt")),
            "expected added_april.txt in {hits:?}"
        );
        let dir_hit = hits
            .iter()
            .find(|h| h.is_dir && h.path.ends_with("DropBox2026"))
            .expect("expected collapsed DropBox2026 dir hit");
        assert_eq!(dir_hit.size_bytes, 350);

        // Must find exactly 1 post-cutoff recycle hit ($R1234.txt) and exclude $R0000.txt.
        assert_eq!(recycle_hits.len(), 1, "unexpected recycle hits: {recycle_hits:?}");
        assert!(recycle_hits[0].path.ends_with("$R1234.txt"));
        assert_eq!(
            total_bytes,
            350 + b"new data in old folder".len() as u64 + b"recycled secret".len() as u64
        );

        let _ = fs::remove_dir_all(&root);

        // 4. Live read-only scan_volume_after_date on any mounted external USB volume (non-destructive).
        let posture = scan_disk_and_usb_security();
        for d in &posture.drives {
            eprintln!(
                "[fs_privacy live drive] {} kind={} bus={} removable={} ssd={:?} fs={} {:.1}/{:.1} GiB",
                d.letter, d.drive_kind, d.bus_type, d.is_removable, d.is_ssd, d.filesystem, d.free_gb, d.total_gb
            );
            if d.bus_type.eq_ignore_ascii_case("USB")
                && let Some(ch) = d.letter.chars().next()
                && ch.to_ascii_uppercase() != sys_drive
            {
                let live_usb = scan_volume_after_date(ch, "2026-03-31", 100)
                    .expect("live read-only scan_volume_after_date on external USB drive");
                assert_eq!(live_usb.drive, d.letter);
                assert_eq!(live_usb.cutoff_ymd, "2026-03-31");
                eprintln!(
                    "[fs_privacy live cutoff] {} hits={} recycle_hits={} total_bytes={} usn_active={:?} media_is_ssd={:?}",
                    live_usb.drive,
                    live_usb.hits.len(),
                    live_usb.recycle_bin_hits.len(),
                    live_usb.total_hit_bytes,
                    live_usb.usn_active,
                    live_usb.media_is_ssd
                );
                let json = volume_cutoff_to_json(&live_usb);
                assert!(json.contains(&format!("\"drive\":\"{}\"", d.letter)));
                assert!(json.contains("\"recycle_bin_hits\":["));
            }
        }

        // 5. JSON formatter coverage for UsnJournalStatus & VolumePurgeReport.
        let sample_usn = UsnJournalStatus {
            drive: "X:".into(),
            active: false,
            journal_id: 0,
            max_size_bytes: 0,
            next_usn: 0,
            note: "inactive".into(),
        };
        assert!(usn_status_to_json(&sample_usn).contains("\"active\":false"));

        let sample_purge = VolumePurgeReport {
            drive: "X:".into(),
            cutoff_ymd: "2026-03-31".into(),
            removed_items: 2,
            removed_recycle_entries: 1,
            bytes_removed: 4096,
            usn_deleted: false,
            mft_slots_scrubbed: 128,
            trim_executed: false,
            free_space_wiped: false,
            honest_note_ru: "ru".into(),
            honest_note_en: "en".into(),
        };
        let purge_json = volume_purge_to_json(&sample_purge);
        assert!(purge_json.contains("\"mft_slots_scrubbed\":128"));
        assert!(purge_json.contains("\"removed_recycle_entries\":1"));
    }

    #[test]
    fn inspect_file_privacy_jpeg_png_and_container_warnings() {
        let test_dir = std::env::temp_dir().join(format!(
            "rustwin-inspect-privacy-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&test_dir);
        fs::create_dir_all(&test_dir).expect("create inspect test_dir");

        // 1. JPEG with EXIF + :Zone.Identifier ADS (must NOT mutate file!).
        let jpg_path = test_dir.join("photo.jpg");
        let mut jpg = Vec::new();
        jpg.extend_from_slice(&[0xFF, 0xD8]);
        jpg.extend_from_slice(&build_jpeg_segment(0xE0, b"JFIF\0\x01\x01"));
        jpg.extend_from_slice(&build_jpeg_segment(0xE1, b"Exif\0\0GPS_TAG"));
        jpg.extend_from_slice(&build_jpeg_segment(0xFE, b"CameraComment"));
        jpg.extend_from_slice(&build_jpeg_segment(0xDA, &[0x01, 0x01, 0x00]));
        jpg.extend_from_slice(&[0x11, 0x22, 0xFF, 0xD9]);
        fs::write(&jpg_path, &jpg).expect("write photo.jpg");
        fs::write(
            format!("{}:Zone.Identifier", jpg_path.to_string_lossy()),
            b"[ZoneTransfer]\r\nZoneId=3\r\n",
        )
        .expect("attach ADS");

        let jpg_info = inspect_file_privacy(&jpg_path).expect("inspect JPEG");
        assert_eq!(jpg_info.format, "jpeg");
        assert_eq!(jpg_info.strippable_segments, 2);
        assert!(jpg_info.ads_streams.iter().any(|s| s.is_zone_identifier));
        assert!(jpg_info.container_warning_ru.is_empty());
        assert!(jpg_info.container_warning_en.is_empty());
        assert_eq!(fs::read(&jpg_path).expect("read back JPEG"), jpg);
        let jpg_json = file_inspection_to_json(&jpg_info);
        assert!(jpg_json.contains("\"format\":\"jpeg\""));
        assert!(jpg_json.contains("\"strippable_segments\":2"));

        // 2. PNG with tEXt chunk (read-only verification).
        let png_path = test_dir.join("shot.png");
        let mut png = Vec::new();
        png.extend_from_slice(&PNG_SIGNATURE);
        png.extend_from_slice(&build_png_chunk(b"IHDR", &[0; 13]));
        png.extend_from_slice(&build_png_chunk(b"tEXt", b"Author\0Tester"));
        png.extend_from_slice(&build_png_chunk(b"IDAT", &[0x01, 0x02]));
        png.extend_from_slice(&build_png_chunk(b"IEND", &[]));
        fs::write(&png_path, &png).expect("write shot.png");

        let png_info = inspect_file_privacy(&png_path).expect("inspect PNG");
        assert_eq!(png_info.format, "png");
        assert_eq!(png_info.strippable_segments, 1);
        assert!(png_info.container_warning_ru.is_empty());
        assert_eq!(fs::read(&png_path).expect("read back PNG"), png);

        // 3. Honest container warnings for PDF, DOCX, and MP4.
        for (fname, expected_fmt) in [
            ("report.pdf", "pdf"),
            ("contract.docx", "docx"),
            ("clip.mp4", "mp4"),
        ] {
            let p = test_dir.join(fname);
            fs::write(&p, b"synthetic container bytes").expect("write container sample");
            let info = inspect_file_privacy(&p).expect("inspect container");
            assert_eq!(info.format, expected_fmt);
            assert_eq!(info.strippable_segments, 0);
            assert!(
                !info.container_warning_ru.is_empty(),
                "expected RU container warning for {fname}"
            );
            assert!(
                !info.container_warning_en.is_empty(),
                "expected EN container warning for {fname}"
            );
        }

        let _ = fs::remove_dir_all(&test_dir);
    }
}
