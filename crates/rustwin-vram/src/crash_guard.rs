//! Local zero-telemetry crash & SEH minidump guard (`<data_dir>\crashes\`).
//!
//! Captures both Rust panics and native Win32 SEH exceptions (e.g. FFI / COM faults)
//! into a small local `.log` + optional `MiniDumpWriteDump` `.dmp` so GUI-subsystem
//! binaries never die silently without diagnostics. Strictly local, never uploads.
//! Fail-closed against NTFS reparse points / symlink attacks and safe under High-IL Admin runs.

use std::ffi::{OsStr, OsString, c_void};
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_CRASH_FILES: usize = 12;
const EXCEPTION_CONTINUE_SEARCH: i32 = 0;
const GENERIC_WRITE: u32 = 0x4000_0000;
const CREATE_NEW: u32 = 1;
const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const INVALID_HANDLE_VALUE: isize = -1;
const MINI_DUMP_NORMAL: u32 = 0x0000_0000;
const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;

#[repr(C)]
struct ExceptionRecord {
    exception_code: u32,
    exception_flags: u32,
    exception_record: *const ExceptionRecord,
    exception_address: *const core::ffi::c_void,
    number_parameters: u32,
    exception_information: [usize; 15],
}

#[repr(C)]
struct ExceptionPointers {
    exception_record: *const ExceptionRecord,
    context_record: *const core::ffi::c_void,
}

// Windows SDK `minidumpapiset.h` wraps structs in `#include <pshpack4.h>` on both x86 and x64 -> 16 bytes.
#[repr(C, packed(4))]
struct MiniDumpExceptionInformation {
    thread_id: u32,
    exception_pointers: *const ExceptionPointers,
    client_pointers: i32,
}

type UnhandledFilterFn = unsafe extern "system" fn(*const ExceptionPointers) -> i32;
type MiniDumpWriteDumpFn = unsafe extern "system" fn(
    h_process: isize,
    process_id: u32,
    h_file: isize,
    dump_type: u32,
    exception_param: *const MiniDumpExceptionInformation,
    user_stream_param: *const core::ffi::c_void,
    callback_param: *const core::ffi::c_void,
) -> i32;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn SetUnhandledExceptionFilter(lpTopLevelExceptionFilter: UnhandledFilterFn) -> *const core::ffi::c_void;
    fn GetCurrentProcess() -> isize;
    fn GetCurrentProcessId() -> u32;
    fn GetCurrentThreadId() -> u32;
    fn LoadLibraryExW(lpLibFileName: *const u16, hFile: isize, dwFlags: u32) -> isize;
    fn FreeLibrary(hLibModule: isize) -> i32;
    fn GetProcAddress(hModule: isize, lpProcName: *const u8) -> *const core::ffi::c_void;
    fn CreateFileW(
        lpFileName: *const u16,
        dwDesiredAccess: u32,
        dwShareMode: u32,
        lpSecurityAttributes: *const core::ffi::c_void,
        dwCreationDisposition: u32,
        dwFlagsAndAttributes: u32,
        hTemplateFile: isize,
    ) -> isize;
    fn CloseHandle(hObject: isize) -> i32;
}

static APP_NAME: OnceLock<&'static str> = OnceLock::new();
static CRASH_DIR: OnceLock<PathBuf> = OnceLock::new();
static INSTALLED: AtomicBool = AtomicBool::new(false);
static IN_SEH: AtomicBool = AtomicBool::new(false);
static CRASH_SEQ: AtomicU32 = AtomicU32::new(1);

fn to_wide_nul(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

fn unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Fail-closed NTFS junction/symlink check on `path` and every existing ancestor.
fn is_safe_non_reparse_path(path: &Path) -> bool {
    let mut cur = Some(path);
    while let Some(p) = cur {
        if p.parent().is_none() {
            break;
        }
        match fs::symlink_metadata(p) {
            Ok(meta) => {
                if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                    return false;
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(_) => return false,
        }
        cur = p.parent();
    }
    true
}

fn is_managed_crash_artifact(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    name.starts_with("crash-") && (name.ends_with(".log") || name.ends_with(".dmp"))
}

#[repr(C)]
#[derive(Clone, Copy)]
struct KnownFolderGuid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

// Verified against Windows 11 SDK `10.0.26100.0\um\KnownFolders.h`
const FOLDERID_PROGRAM_DATA: KnownFolderGuid = KnownFolderGuid {
    data1: 0x62AB_5D82,
    data2: 0xFDC1,
    data3: 0x4DC3,
    data4: [0xA9, 0xDD, 0x07, 0x0D, 0x1D, 0x49, 0x5D, 0x97],
};
const FOLDERID_PROGRAM_FILES: KnownFolderGuid = KnownFolderGuid {
    data1: 0x905E_63B6,
    data2: 0xC1BF,
    data3: 0x494E,
    data4: [0xB2, 0x9C, 0x65, 0xB7, 0x32, 0xD3, 0xD2, 0x1A],
};

#[link(name = "shell32")]
unsafe extern "system" {
    fn SHGetKnownFolderPath(
        rfid: *const KnownFolderGuid,
        flags: u32,
        token: isize,
        out: *mut *mut u16,
    ) -> i32;
}

#[link(name = "ole32")]
unsafe extern "system" {
    fn CoTaskMemFree(pv: *mut c_void);
}

fn known_folder_path(id: &KnownFolderGuid) -> Option<PathBuf> {
    let mut ptr: *mut u16 = null_mut();
    // SAFETY: `SHGetKnownFolderPath` allocates a UTF-16 string that must be freed with `CoTaskMemFree` if non-null.
    let hr = unsafe { SHGetKnownFolderPath(id, 0, 0, &mut ptr) };
    if ptr.is_null() {
        return None;
    }
    let path = if hr >= 0 {
        unsafe {
            let mut len = 0usize;
            while *ptr.add(len) != 0 {
                len += 1;
            }
            let p = PathBuf::from(OsString::from_wide(std::slice::from_raw_parts(ptr, len)));
            CoTaskMemFree(ptr.cast());
            Some(p)
        }
    } else {
        unsafe { CoTaskMemFree(ptr.cast()) };
        None
    };
    path.filter(|p| p.is_absolute())
}

pub(crate) fn known_program_data() -> Option<PathBuf> {
    known_folder_path(&FOLDERID_PROGRAM_DATA)
}

pub(crate) fn known_program_files() -> Option<PathBuf> {
    known_folder_path(&FOLDERID_PROGRAM_FILES)
}

pub(crate) fn is_under_trusted_root(path: &Path, root: &Path) -> bool {
    let mut r = root.to_string_lossy().trim_end_matches(['\\', '/']).to_lowercase();
    let p = path.to_string_lossy().trim_end_matches(['\\', '/']).to_lowercase();
    if p == r {
        return true;
    }
    r.push('\\');
    p.starts_with(&r)
}

pub fn crash_dir() -> PathBuf {
    let base = crate::paths::data_dir();
    // High-IL Admin allowlist: ONLY allow writing/pruning crash artifacts under Admin-ACL
    // `%ProgramFiles%` or `%ProgramData%` (resolved via SHGetKnownFolderPath, never untrusted env).
    // Any other path (e.g. `%LOCALAPPDATA%`, `Downloads`, `Desktop`, `%TEMP%`) redirects to `%ProgramData%\RustWin\crashes`.
    if crate::nt_basis::is_process_elevated() {
        let pd = known_folder_path(&FOLDERID_PROGRAM_DATA).unwrap_or_else(|| {
            PathBuf::from(format!(
                "{}:\\ProgramData",
                crate::paths::system_drive_letter()
            ))
        });
        let pf = known_folder_path(&FOLDERID_PROGRAM_FILES).unwrap_or_else(|| {
            PathBuf::from(format!(
                "{}:\\Program Files",
                crate::paths::system_drive_letter()
            ))
        });
        if is_under_trusted_root(&base, &pf) || is_under_trusted_root(&base, &pd) {
            return base.join("crashes");
        }
        return pd.join("RustWin").join("crashes");
    }
    base.join("crashes")
}

fn prune_old_crashes(dir: &Path) {
    if !is_safe_non_reparse_path(dir) {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<(u64, PathBuf)> = rd
        .flatten()
        .filter_map(|e| {
            let p = e.path();
            if !is_managed_crash_artifact(&p) {
                return None;
            }
            let meta = fs::symlink_metadata(&p).ok()?;
            if meta.file_type().is_symlink()
                || !meta.is_file()
                || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            {
                return None;
            }
            let modified = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_secs());
            Some((modified, p))
        })
        .collect();
    if entries.len() <= MAX_CRASH_FILES {
        return;
    }
    entries.sort_by_key(|(t, _)| *t);
    let drop_n = entries.len().saturating_sub(MAX_CRASH_FILES);
    for (_, p) in entries.into_iter().take(drop_n) {
        let _ = fs::remove_file(p);
    }
}

pub fn format_crash_header(app: &str, kind: &str, detail: &str) -> String {
    format!(
        "RustWin OS Crash Report (local only, 0 telemetry)\n\
         version: {}\n\
         app:     {app}\n\
         pid:     {}\n\
         time:    {}\n\
         kind:    {kind}\n\
         detail:  {detail}\n",
        env!("CARGO_PKG_VERSION"),
        std::process::id(),
        unix_secs()
    )
}

fn write_crash_log(app: &str, kind: &str, detail: &str, prune_after: bool) -> Option<PathBuf> {
    let dir = CRASH_DIR.get().cloned().unwrap_or_else(crash_dir);
    if !is_safe_non_reparse_path(&dir) {
        return None;
    }
    let _ = fs::create_dir_all(&dir);
    if !is_safe_non_reparse_path(&dir) {
        return None;
    }
    let seq = CRASH_SEQ.fetch_add(1, Ordering::Relaxed);
    let path = dir.join(format!(
        "crash-{app}-{}-{}-{seq}.log",
        unix_secs(),
        std::process::id()
    ));
    if !is_safe_non_reparse_path(&path) {
        return None;
    }
    let body = format_crash_header(app, kind, detail);
    let res = if let Ok(mut f) = OpenOptions::new().create_new(true).write(true).open(&path) {
        let _ = f.write_all(body.as_bytes());
        let _ = f.flush();
        Some(path)
    } else {
        None
    };
    if prune_after {
        prune_old_crashes(&dir);
    }
    res
}

unsafe extern "system" fn seh_exception_filter(ep: *const ExceptionPointers) -> i32 {
    // Re-entrancy guard prevents concurrent threads from calling non-thread-safe MiniDumpWriteDump simultaneously.
    if IN_SEH.swap(true, Ordering::AcqRel) {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    let app = APP_NAME.get().copied().unwrap_or("rustwin");
    let (code, addr) = if !ep.is_null() {
        let rec = unsafe { (*ep).exception_record };
        if !rec.is_null() {
            unsafe { ((*rec).exception_code, (*rec).exception_address as usize) }
        } else {
            (0, 0)
        }
    } else {
        (0, 0)
    };
    let detail = format!("SEH exception 0x{code:08X} at 0x{addr:016X}");
    let _ = write_crash_log(app, "SEH_UNHANDLED", &detail, false);

    // Best-effort MiniDumpWriteDump via System32 dbghelp.dll with fail-closed CREATE_NEW + OPEN_REPARSE_POINT.
    if !ep.is_null()
        && let Some(dir) = CRASH_DIR.get()
        && is_safe_non_reparse_path(dir)
    {
        let _ = fs::create_dir_all(dir);
        let seq = CRASH_SEQ.fetch_add(1, Ordering::Relaxed);
        let dmp_path = dir.join(format!(
            "crash-{app}-{}-{}-{seq}.dmp",
            unix_secs(),
            unsafe { GetCurrentProcessId() }
        ));
        if is_safe_non_reparse_path(&dmp_path) {
            let dll = to_wide_nul("dbghelp.dll");
            let hmod = unsafe { LoadLibraryExW(dll.as_ptr(), 0, LOAD_LIBRARY_SEARCH_SYSTEM32) };
            if hmod != 0 {
                let proc = unsafe { GetProcAddress(hmod, c"MiniDumpWriteDump".as_ptr().cast()) };
                if !proc.is_null() {
                    let write_dump: MiniDumpWriteDumpFn = unsafe { std::mem::transmute(proc) };
                    let dmp_w = to_wide_nul(&dmp_path.to_string_lossy());
                    let hf = unsafe {
                        CreateFileW(
                            dmp_w.as_ptr(),
                            GENERIC_WRITE,
                            0,
                            null(),
                            CREATE_NEW,
                            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                            0,
                        )
                    };
                    if hf != 0 && hf != INVALID_HANDLE_VALUE {
                        let mei = MiniDumpExceptionInformation {
                            thread_id: unsafe { GetCurrentThreadId() },
                            exception_pointers: ep,
                            client_pointers: 0,
                        };
                        unsafe {
                            let _ = write_dump(
                                GetCurrentProcess(),
                                GetCurrentProcessId(),
                                hf,
                                MINI_DUMP_NORMAL,
                                &mei,
                                null(),
                                null(),
                            );
                            let _ = CloseHandle(hf);
                        }
                    }
                }
                unsafe {
                    let _ = FreeLibrary(hmod);
                }
            }
        }
    }
    EXCEPTION_CONTINUE_SEARCH
}

/// Installs local panic + Win32 SEH minidump capture for `app_name`. Strictly idempotent.
pub fn install(app_name: &'static str) {
    if INSTALLED.swap(true, Ordering::AcqRel) {
        return;
    }
    let dir = crash_dir();
    let _ = APP_NAME.set(app_name);
    let _ = CRASH_DIR.set(dir.clone());
    prune_old_crashes(&dir);

    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let loc = info
            .location()
            .map_or_else(|| "unknown".into(), |l| format!("{}:{}:{}", l.file(), l.line(), l.column()));
        let msg = if let Some(s) = info.payload().downcast_ref::<&str>() {
            (*s).to_string()
        } else if let Some(s) = info.payload().downcast_ref::<String>() {
            s.clone()
        } else {
            "non-string panic payload".into()
        };
        let _ = write_crash_log(app_name, "RUST_PANIC", &format!("{msg} @ {loc}"), true);
        prev(info);
    }));

    // SAFETY: `seh_exception_filter` is a valid `extern "system"` callback matching LPTOP_LEVEL_EXCEPTION_FILTER.
    unsafe {
        let _ = SetUnhandledExceptionFilter(seh_exception_filter);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crash_report_header_and_filter_guard_work() {
        let h = format_crash_header("rustwin-hub", "RUST_PANIC", "test detail");
        assert!(h.contains("app:     rustwin-hub"));
        assert!(h.contains("kind:    RUST_PANIC"));
        assert!(h.contains("detail:  test detail"));
        assert!(h.contains(env!("CARGO_PKG_VERSION")));
        assert!(crash_dir().ends_with("crashes"));
        // Verify exact Win64 pshpack4 ABI layout of MINIDUMP_EXCEPTION_INFORMATION
        assert_eq!(std::mem::size_of::<MiniDumpExceptionInformation>(), 16);
        assert_eq!(std::mem::offset_of!(MiniDumpExceptionInformation, thread_id), 0);
        assert_eq!(std::mem::offset_of!(MiniDumpExceptionInformation, exception_pointers), 4);
        assert_eq!(std::mem::offset_of!(MiniDumpExceptionInformation, client_pointers), 12);
        // Managed artifact filter must never touch arbitrary user files
        assert!(is_managed_crash_artifact(Path::new("crash-hub-123-4.log")));
        assert!(is_managed_crash_artifact(Path::new("crash-hub-123-4.dmp")));
        assert!(!is_managed_crash_artifact(Path::new("notes.txt")));
        assert!(!is_managed_crash_artifact(Path::new("rustwin.exe")));
    }
}
