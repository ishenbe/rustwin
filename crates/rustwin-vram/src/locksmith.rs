//! Native File Locksmith (`rstrtmgr.dll`) and Fast POSIX-Semantics Unlink (`FileDispositionInfoEx`).
//!
//! - Zero external crates, zero `OpenProcess` calls (satisfies Gate G1).
//! - Dynamically loads `rstrtmgr.dll` with `LOAD_LIBRARY_SEARCH_SYSTEM32`.
//! - Uses RAII guards for Restart Manager sessions (`RmEndSession`) and Win32 handles so the
//!   64-session OS limit is never leaked even on early error returns.
//! - Uses 8-byte aligned `Vec<u64>` backing buffers for variable-length Win32 FFI arrays.
//! - Enforces `has_no_reparse_in_chain` before any file deletion.

use std::ffi::{CStr, OsStr, c_void};
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr::{null, null_mut};

use crate::json_escape;
use crate::paths::has_no_reparse_in_chain;

const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;
const ERROR_SUCCESS: u32 = 0;
const ERROR_MORE_DATA: u32 = 234;
const CCH_RM_SESSION_KEY: usize = 32;
const CCH_RM_MAX_APP_NAME: usize = 255;
const CCH_RM_MAX_SVC_NAME: usize = 63;

const INVALID_HANDLE_VALUE: isize = -1;
const DELETE_ACCESS: u32 = 0x0001_0000;
const FILE_SHARE_READ: u32 = 0x0000_0001;
const FILE_SHARE_WRITE: u32 = 0x0000_0002;
const FILE_SHARE_DELETE: u32 = 0x0000_0004;
const OPEN_EXISTING: u32 = 3;
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
const FILE_DISPOSITION_INFO_EX_CLASS: u32 = 21;
const FILE_DISPOSITION_DELETE: u32 = 0x0000_0001;
const FILE_DISPOSITION_POSIX_SEMANTICS: u32 = 0x0000_0002;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FileTime {
    dw_low_date_time: u32,
    dw_high_date_time: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct RmUniqueProcess {
    dw_process_id: u32,
    process_start_time: FileTime,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RmProcessInfo {
    process: RmUniqueProcess,
    str_app_name: [u16; CCH_RM_MAX_APP_NAME + 1],
    str_service_short_name: [u16; CCH_RM_MAX_SVC_NAME + 1],
    application_type: u32,
    app_status: u32,
    ts_session_id: u32,
    b_restartable: i32,
}

#[repr(C)]
struct FileDispositionInfoEx {
    flags: u32,
}

#[repr(C)]
#[derive(Default)]
struct ByHandleFileInformation {
    dw_file_attributes: u32,
    ft_creation_time: FileTime,
    ft_last_access_time: FileTime,
    ft_last_write_time: FileTime,
    dw_volume_serial_number: u32,
    n_file_size_high: u32,
    n_file_size_low: u32,
    n_number_of_links: u32,
    n_file_index_high: u32,
    n_file_index_low: u32,
}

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
    fn SetFileInformationByHandle(
        hFile: isize,
        fileInformationClass: u32,
        lpFileInformation: *const c_void,
        dwBufferSize: u32,
    ) -> i32;
    fn GetFileInformationByHandle(
        hFile: isize,
        lpFileInformation: *mut ByHandleFileInformation,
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
    fn CloseHandle(hObject: isize) -> i32;
    fn GetLastError() -> u32;
}

type RmStartSessionFn = unsafe extern "system" fn(*mut u32, u32, *mut u16) -> u32;
type RmEndSessionFn = unsafe extern "system" fn(u32) -> u32;
type RmRegisterResourcesFn = unsafe extern "system" fn(
    u32,
    u32,
    *const *const u16,
    u32,
    *const c_void,
    u32,
    *const *const u16,
) -> u32;
type RmGetListFn =
    unsafe extern "system" fn(u32, *mut u32, *mut u32, *mut RmProcessInfo, *mut u32) -> u32;

struct ModuleGuard(isize);

impl Drop for ModuleGuard {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe {
                FreeLibrary(self.0);
            }
        }
    }
}

struct HandleGuard(isize);

impl Drop for HandleGuard {
    fn drop(&mut self) {
        if self.0 != 0 && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

struct RmSessionGuard {
    handle: u32,
    end_fn: RmEndSessionFn,
}

impl Drop for RmSessionGuard {
    fn drop(&mut self) {
        unsafe {
            (self.end_fn)(self.handle);
        }
    }
}

fn to_wide_nul(s: &OsStr) -> Result<Vec<u16>, String> {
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

fn wide_to_string(buf: &[u16]) -> String {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..len])
}

fn rm_app_type_label(app_type: u32) -> &'static str {
    match app_type {
        0 => "unknown",
        1 => "main_window",
        2 => "other_window",
        3 => "service",
        4 => "explorer",
        5 => "console",
        1000 => "critical",
        _ => "other",
    }
}

/// A process or service holding an open lock on a file, discovered via Windows Restart Manager.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileLockHolder {
    pub pid: u32,
    pub app_name: String,
    pub service_name: String,
    pub app_type: String,
}

impl FileLockHolder {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"pid\":{},\"app_name\":\"{}\",\"service_name\":\"{}\",\"app_type\":\"{}\"}}",
            self.pid,
            json_escape(&self.app_name),
            json_escape(&self.service_name),
            json_escape(&self.app_type),
        )
    }
}

/// Formats a slice of `FileLockHolder` entries as a JSON array string.
pub fn holders_to_json(holders: &[FileLockHolder]) -> String {
    let items: Vec<String> = holders.iter().map(FileLockHolder::to_json).collect();
    format!("[{}]", items.join(","))
}

/// Queries Windows Restart Manager (`rstrtmgr.dll`) for processes holding locks on `path`.
/// Uses zero `OpenProcess` calls and guarantees `RmEndSession` cleanup via RAII.
pub fn find_file_locks(path: &Path) -> Result<Vec<FileLockHolder>, String> {
    let dll_name = to_wide_nul(OsStr::new("rstrtmgr.dll"))?;
    let hmod = unsafe { LoadLibraryExW(dll_name.as_ptr(), 0, LOAD_LIBRARY_SEARCH_SYSTEM32) };
    if hmod == 0 {
        let err = unsafe { GetLastError() };
        return Err(format!("LoadLibraryExW(rstrtmgr.dll) failed: error {err}"));
    }
    let _mod_guard = ModuleGuard(hmod);

    let load_sym = |name: &CStr| -> Result<*const c_void, String> {
        let p = unsafe { GetProcAddress(hmod, name.as_ptr().cast::<u8>()) };
        if p.is_null() {
            return Err(format!("GetProcAddress({}) failed", name.to_string_lossy()));
        }
        Ok(p)
    };

    let rm_start = unsafe {
        std::mem::transmute::<*const c_void, RmStartSessionFn>(load_sym(c"RmStartSession")?)
    };
    let rm_end = unsafe {
        std::mem::transmute::<*const c_void, RmEndSessionFn>(load_sym(c"RmEndSession")?)
    };
    let rm_register = unsafe {
        std::mem::transmute::<*const c_void, RmRegisterResourcesFn>(load_sym(
            c"RmRegisterResources",
        )?)
    };
    let rm_get_list = unsafe {
        std::mem::transmute::<*const c_void, RmGetListFn>(load_sym(c"RmGetList")?)
    };

    let mut session_handle: u32 = 0;
    let mut session_key = [0u16; CCH_RM_SESSION_KEY + 1];
    let rc = unsafe { rm_start(&mut session_handle, 0, session_key.as_mut_ptr()) };
    if rc != ERROR_SUCCESS {
        return Err(format!("RmStartSession failed: error {rc}"));
    }
    let _session_guard = RmSessionGuard {
        handle: session_handle,
        end_fn: rm_end,
    };

    let wide_path = to_wide_nul(path.as_os_str())?;
    let file_ptrs = [wide_path.as_ptr()];
    let rc = unsafe {
        rm_register(
            session_handle,
            1,
            file_ptrs.as_ptr(),
            0,
            null(),
            0,
            null(),
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(format!("RmRegisterResources failed: error {rc}"));
    }

    let mut needed: u32 = 0;
    let mut count: u32 = 0;
    let mut reboot_reasons: u32 = 0;

    // Initial probe with null buffer to learn how many RM_PROCESS_INFO slots are required.
    let mut rc = unsafe {
        rm_get_list(
            session_handle,
            &mut needed,
            &mut count,
            null_mut(),
            &mut reboot_reasons,
        )
    };

    if rc == ERROR_SUCCESS && needed == 0 {
        return Ok(Vec::new());
    }

    let mut aligned_buf: Vec<u64> = Vec::new();
    for _ in 0..8 {
        if rc != ERROR_MORE_DATA {
            break;
        }
        let alloc_count = (needed as usize).max(1);
        let bytes = alloc_count
            .checked_mul(size_of::<RmProcessInfo>())
            .ok_or_else(|| "RmProcessInfo buffer size overflow".to_string())?;
        let words = bytes.div_ceil(size_of::<u64>());
        aligned_buf.clear();
        aligned_buf.resize(words, 0u64);

        count = alloc_count as u32;
        needed = 0;
        rc = unsafe {
            rm_get_list(
                session_handle,
                &mut needed,
                &mut count,
                aligned_buf.as_mut_ptr().cast::<RmProcessInfo>(),
                &mut reboot_reasons,
            )
        };
    }

    if rc != ERROR_SUCCESS {
        return Err(format!("RmGetList failed: error {rc}"));
    }

    let actual = count as usize;
    let max_slots = (aligned_buf.len() * size_of::<u64>()) / size_of::<RmProcessInfo>();
    let n = actual.min(max_slots);
    let infos = unsafe {
        std::slice::from_raw_parts(aligned_buf.as_ptr().cast::<RmProcessInfo>(), n)
    };

    let mut out = Vec::with_capacity(n);
    for info in infos {
        out.push(FileLockHolder {
            pid: info.process.dw_process_id,
            app_name: wide_to_string(&info.str_app_name),
            service_name: wide_to_string(&info.str_service_short_name),
            app_type: rm_app_type_label(info.application_type).to_string(),
        });
    }
    Ok(out)
}

fn is_valid_local_drive_file_path(path: &Path) -> Result<(), String> {
    let raw = path
        .to_str()
        .ok_or_else(|| "path contains invalid UTF-8".to_string())?;
    let bytes = raw.as_bytes();
    if bytes.len() < 4 {
        return Err("path must be an absolute local drive file path".into());
    }
    if raw.starts_with(r"\\") || raw.starts_with(r"\??\") {
        return Err("UNC, verbatim, and device namespace paths are rejected".into());
    }
    if !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return Err("path must start with an absolute local drive prefix (e.g. C:\\)".into());
    }
    if raw[2..].contains(':') {
        return Err("NTFS alternate data stream (:) paths are rejected".into());
    }
    Ok(())
}

fn resolve_full_long_path(path: &Path) -> Result<std::path::PathBuf, String> {
    let wide = to_wide_nul(path.as_os_str())?;
    let needed = unsafe { GetFullPathNameW(wide.as_ptr(), 0, null_mut(), null_mut()) };
    if needed == 0 {
        let err = unsafe { GetLastError() };
        return Err(format!("GetFullPathNameW failed: error {err}"));
    }
    let mut full_buf = vec![0u16; needed as usize + 1];
    let written = unsafe {
        GetFullPathNameW(
            wide.as_ptr(),
            full_buf.len() as u32,
            full_buf.as_mut_ptr(),
            null_mut(),
        )
    };
    if written == 0 || written as usize >= full_buf.len() {
        let err = unsafe { GetLastError() };
        return Err(format!("GetFullPathNameW read failed: error {err}"));
    }
    full_buf.truncate(written as usize + 1);
    full_buf[written as usize] = 0;

    // Expand 8.3 short path segments if the path exists.
    let long_needed = unsafe { GetLongPathNameW(full_buf.as_ptr(), null_mut(), 0) };
    if long_needed > 0 {
        let mut long_buf = vec![0u16; long_needed as usize + 1];
        let long_written = unsafe {
            GetLongPathNameW(full_buf.as_ptr(), long_buf.as_mut_ptr(), long_buf.len() as u32)
        };
        if long_written > 0 && (long_written as usize) < long_buf.len() {
            return Ok(std::path::PathBuf::from(String::from_utf16_lossy(
                &long_buf[..long_written as usize],
            )));
        }
    }

    Ok(std::path::PathBuf::from(String::from_utf16_lossy(
        &full_buf[..written as usize],
    )))
}

/// Deletes a file using NTFS POSIX unlink semantics (`FileDispositionInfoEx` with
/// `FILE_DISPOSITION_DELETE | FILE_DISPOSITION_POSIX_SEMANTICS`), falling back cleanly to
/// `std::fs::remove_file` on non-NTFS volumes.
///
/// Security invariants:
/// - Requires an absolute local drive path (`^[A-Za-z]:\\`), rejecting relative, UNC,
///   device namespace (`\\.\`, `\??\`), and NTFS ADS (`:`) paths.
/// - Resolves full & long path (`GetFullPathNameW` + `GetLongPathNameW`) and checks
///   `has_no_reparse_in_chain` before opening.
/// - Verifies `GetFileInformationByHandle` attributes on the opened handle have neither
///   `FILE_ATTRIBUTE_REPARSE_POINT` nor `FILE_ATTRIBUTE_DIRECTORY` before unlinking.
pub fn delete_file_posix(path: &Path) -> Result<(), String> {
    is_valid_local_drive_file_path(path)?;
    if !has_no_reparse_in_chain(path) {
        return Err("refusing to delete file through reparse point / junction".into());
    }

    let resolved = resolve_full_long_path(path)?;
    is_valid_local_drive_file_path(&resolved)?;
    if !has_no_reparse_in_chain(&resolved) {
        return Err("refusing to delete resolved file through reparse point / junction".into());
    }

    let wide = to_wide_nul(resolved.as_os_str())?;
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            DELETE_ACCESS,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            0,
        )
    };

    if handle == INVALID_HANDLE_VALUE || handle == 0 {
        let err = unsafe { GetLastError() };
        return Err(format!("CreateFileW(DELETE) failed: error {err}"));
    }

    let info = FileDispositionInfoEx {
        flags: FILE_DISPOSITION_DELETE | FILE_DISPOSITION_POSIX_SEMANTICS,
    };
    let ok = {
        let _guard = HandleGuard(handle);
        let mut file_info = ByHandleFileInformation::default();
        if unsafe { GetFileInformationByHandle(handle, &mut file_info) } == 0 {
            let err = unsafe { GetLastError() };
            return Err(format!("GetFileInformationByHandle failed: error {err}"));
        }
        if (file_info.dw_file_attributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY))
            != 0
        {
            return Err(
                "refusing to unlink handle: target is a directory or reparse point".into(),
            );
        }
        unsafe {
            SetFileInformationByHandle(
                handle,
                FILE_DISPOSITION_INFO_EX_CLASS,
                (&raw const info).cast::<c_void>(),
                size_of::<FileDispositionInfoEx>() as u32,
            ) != 0
        }
    };

    if ok {
        return Ok(());
    }

    // Handle is closed here; fall back to standard remove_file (e.g. FAT32/exFAT/network FS).
    std::fs::remove_file(&resolved)
        .map_err(|e| format!("POSIX unlink & remove_file fallback failed: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{File, OpenOptions};
    use std::io::Write;
    use std::os::windows::fs::OpenOptionsExt;

    #[test]
    fn rm_process_info_layout_matches_windows_sdk() {
        assert_eq!(size_of::<RmUniqueProcess>(), 12);
        assert_eq!(size_of::<RmProcessInfo>(), 668);
        assert_eq!(rm_app_type_label(1), "main_window");
        assert_eq!(rm_app_type_label(3), "service");
        assert_eq!(rm_app_type_label(1000), "critical");
        assert_eq!(rm_app_type_label(999), "other");
    }

    #[test]
    fn holder_json_escapes_special_chars() {
        let h = FileLockHolder {
            pid: 4242,
            app_name: "App \"Quoted\"\\1".into(),
            service_name: "SvcA".into(),
            app_type: "console".into(),
        };
        let j = h.to_json();
        assert!(j.contains("\"pid\":4242"));
        assert!(j.contains("App \\\"Quoted\\\"\\\\1"));
        assert!(holders_to_json(&[h]).starts_with('['));
    }

    #[test]
    fn find_file_locks_reports_current_process_holding_file() {
        let dir = std::env::temp_dir().join(format!(
            "rustwin-locksmith-test-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let file_path = dir.join("locked.tmp");

        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .open(&file_path)
            .expect("create test file");
        f.write_all(b"locksmith test").expect("write test file");
        f.flush().expect("flush");

        let locks = find_file_locks(&file_path).expect("find_file_locks");
        let my_pid = std::process::id();
        assert!(
            locks.iter().any(|h| h.pid == my_pid),
            "expected current pid {my_pid} in locks: {locks:?}"
        );

        drop(f);
        delete_file_posix(&file_path).expect("delete_file_posix");
        assert!(!file_path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn delete_file_posix_unlinks_file_while_shared_handle_open() {
        let dir = std::env::temp_dir().join(format!(
            "rustwin-posix-unlink-test-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let file_path = dir.join("shared.tmp");

        let _holder = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .open(&file_path)
            .expect("open shared file");

        // On NTFS with POSIX semantics, the directory entry disappears immediately even while open.
        delete_file_posix(&file_path).expect("posix unlink while handle open");
        // Verify we can immediately create a fresh file at the same path without sharing violation.
        let _recreated = File::create(&file_path).expect("recreate at unlinked path");
        drop(_holder);
        drop(_recreated);
        let _ = std::fs::remove_file(&file_path);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn delete_file_posix_rejects_relative_unc_device_ads_and_directories() {
        assert_eq!(size_of::<ByHandleFileInformation>(), 52);
        assert!(delete_file_posix(Path::new("relative.txt")).is_err());
        assert!(delete_file_posix(Path::new(r"\\server\share\file.txt")).is_err());
        assert!(delete_file_posix(Path::new(r"\\.\PhysicalDrive0")).is_err());
        assert!(delete_file_posix(Path::new(r"\??\C:\Windows\win.ini")).is_err());
        assert!(delete_file_posix(Path::new(r"C:\Temp\file.txt:ads")).is_err());

        // Rejects directories even when passed with a valid local drive path.
        let dir = std::env::temp_dir().join(format!(
            "rustwin-posix-dir-reject-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&dir);
        assert!(delete_file_posix(&dir).is_err());
        assert!(dir.is_dir());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
