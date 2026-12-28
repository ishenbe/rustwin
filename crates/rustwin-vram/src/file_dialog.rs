//! Zero-dependency native Win32 COM Common Item Dialog (`IFileOpenDialog` / `IFileSaveDialog`).
//!
//! Uses modern COM `CLSID_FileOpenDialog` / `CLSID_FileSaveDialog` (`ole32` + `shell32`) instead of
//! legacy `comdlg32::GetOpenFileNameW`/`GetSaveFileNameW`, so RustWin's own Open/Save flows
//! seamlessly adopt modern Windows 11 dialogs AND any registered `IFileDialog` COM handler such as
//! `rustyfiles_dialog.dll`.

use std::ffi::{OsString, c_void};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::ptr::null_mut;

/// File-type filter pair (`"Text Files (*.txt)"`, `"*.txt"`).
#[derive(Debug, Clone, Copy)]
pub struct FileFilter<'a> {
    pub name: &'a str,
    pub spec: &'a str,
}

/// Request options for [`pick_open_file`] / [`pick_save_file`].
#[derive(Debug, Clone)]
pub struct FileDialogSpec<'a> {
    pub owner_hwnd: isize,
    pub title: &'a str,
    pub filters: &'a [FileFilter<'a>],
    pub default_ext: Option<&'a str>,
    pub initial_file_name: Option<&'a str>,
    pub initial_dir: Option<&'a Path>,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

#[repr(C)]
struct ComDlgFilterSpec {
    psz_name: *const u16,
    psz_spec: *const u16,
}

// `{DC1C5A9C-E88A-4DDE-A5A1-60F82A20AEF7}`
const CLSID_FILE_OPEN_DIALOG: Guid = Guid {
    data1: 0xDC1C_5A9C,
    data2: 0xE88A,
    data3: 0x4DDE,
    data4: [0xA5, 0xA1, 0x60, 0xF8, 0x2A, 0x20, 0xAE, 0xF7],
};

// `{C0B4E2F3-BA21-4773-8DBA-335EC946EB8B}`
const CLSID_FILE_SAVE_DIALOG: Guid = Guid {
    data1: 0xC0B4_E2F3,
    data2: 0xBA21,
    data3: 0x4773,
    data4: [0x8D, 0xBA, 0x33, 0x5E, 0xC9, 0x46, 0xEB, 0x8B],
};

// `{D57C7288-D4AD-4768-BE02-9D969532D960}`
const IID_IFILE_OPEN_DIALOG: Guid = Guid {
    data1: 0xD57C_7288,
    data2: 0xD4AD,
    data3: 0x4768,
    data4: [0xBE, 0x02, 0x9D, 0x96, 0x95, 0x32, 0xD9, 0x60],
};

// `{84BCCD23-5FDE-4CDB-AEA4-AF64B83D78AB}`
const IID_IFILE_SAVE_DIALOG: Guid = Guid {
    data1: 0x84BC_CD23,
    data2: 0x5FDE,
    data3: 0x4CDB,
    data4: [0xAE, 0xA4, 0xAF, 0x64, 0xB8, 0x3D, 0x78, 0xAB],
};

// `{43826D1E-E718-42EE-BC55-A1E261C37BFE}`
const IID_ISHELL_ITEM: Guid = Guid {
    data1: 0x4382_6D1E,
    data2: 0xE718,
    data3: 0x42EE,
    data4: [0xBC, 0x55, 0xA1, 0xE2, 0x61, 0xC3, 0x7B, 0xFE],
};

const CLSCTX_INPROC_SERVER: u32 = 0x1;
const COINIT_APARTMENTTHREADED: u32 = 0x2;
const COINIT_DISABLE_OLE1DDE: u32 = 0x4;
const S_OK: i32 = 0;
const S_FALSE: i32 = 1;
const RPC_E_CHANGED_MODE: i32 = 0x8001_0106u32 as i32;
const HRESULT_CANCELLED: i32 = 0x8007_04C7u32 as i32;
const SIGDN_FILESYSPATH: u32 = 0x8005_8000;

const FOS_OVERWRITEPROMPT: u32 = 0x0000_0002;
const FOS_NOCHANGEDIR: u32 = 0x0000_0008;
const FOS_FORCEFILESYSTEM: u32 = 0x0000_0040;
const FOS_PATHMUSTEXIST: u32 = 0x0000_0800;
const FOS_FILEMUSTEXIST: u32 = 0x0000_1000;

#[repr(C)]
struct IUnknownVtbl {
    query_interface: unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32,
    add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
}

#[repr(C)]
struct IShellItemVtbl {
    base: IUnknownVtbl,
    bind_to_handler: *const c_void,
    get_parent: *const c_void,
    get_display_name: unsafe extern "system" fn(*mut c_void, u32, *mut *mut u16) -> i32,
}

#[repr(C)]
struct IFileDialogVtbl {
    base: IUnknownVtbl,
    show: unsafe extern "system" fn(*mut c_void, isize) -> i32,
    set_file_types: unsafe extern "system" fn(*mut c_void, u32, *const ComDlgFilterSpec) -> i32,
    set_file_type_index: unsafe extern "system" fn(*mut c_void, u32) -> i32,
    get_file_type_index: unsafe extern "system" fn(*mut c_void, *mut u32) -> i32,
    advise: *const c_void,
    unadvise: *const c_void,
    set_options: unsafe extern "system" fn(*mut c_void, u32) -> i32,
    get_options: unsafe extern "system" fn(*mut c_void, *mut u32) -> i32,
    set_default_folder: unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32,
    set_folder: unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32,
    get_folder: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32,
    get_current_selection: *const c_void,
    set_file_name: unsafe extern "system" fn(*mut c_void, *const u16) -> i32,
    get_file_name: unsafe extern "system" fn(*mut c_void, *mut *mut u16) -> i32,
    set_title: unsafe extern "system" fn(*mut c_void, *const u16) -> i32,
    set_ok_button_label: *const c_void,
    set_file_name_label: *const c_void,
    get_result: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32,
    add_place: *const c_void,
    set_default_extension: unsafe extern "system" fn(*mut c_void, *const u16) -> i32,
}

#[link(name = "ole32")]
unsafe extern "system" {
    fn CoInitializeEx(pv_reserved: *mut c_void, dw_co_init: u32) -> i32;
    fn CoUninitialize();
    fn CoCreateInstance(
        rclsid: *const Guid,
        p_unk_outer: *mut c_void,
        dw_cls_context: u32,
        riid: *const Guid,
        ppv: *mut *mut c_void,
    ) -> i32;
    fn CoTaskMemFree(pv: *mut c_void);
}

#[link(name = "shell32")]
unsafe extern "system" {
    fn SHCreateItemFromParsingName(
        psz_path: *const u16,
        pbc: *mut c_void,
        riid: *const Guid,
        ppv: *mut *mut c_void,
    ) -> i32;
}

enum ComInit {
    StaOwned,
    WrongModeMta,
}

struct ComGuard {
    should_uninit: bool,
}

impl ComGuard {
    fn try_init_sta() -> Result<(Self, ComInit), i32> {
        // SAFETY: Standard per-thread COM STA initialization.
        let hr = unsafe { CoInitializeEx(null_mut(), COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) };
        if hr == S_OK || hr == S_FALSE {
            Ok((Self { should_uninit: true }, ComInit::StaOwned))
        } else if hr == RPC_E_CHANGED_MODE {
            // Current thread is already MTA; Shell `IFileDialog` requires STA!
            Ok((Self { should_uninit: false }, ComInit::WrongModeMta))
        } else {
            Err(hr)
        }
    }
}

impl Drop for ComGuard {
    fn drop(&mut self) {
        if self.should_uninit {
            // SAFETY: Paired 1:1 with successful `CoInitializeEx` returning `S_OK` or `S_FALSE`.
            unsafe { CoUninitialize() };
        }
    }
}

struct ComPtr {
    raw: *mut c_void,
}

impl ComPtr {
    fn new(raw: *mut c_void) -> Option<Self> {
        (!raw.is_null()).then_some(Self { raw })
    }

    fn as_ptr(&self) -> *mut c_void {
        self.raw
    }

    unsafe fn vtbl<V>(&self) -> &V {
        // SAFETY: Valid COM interface pointer's first field is a pointer to its vtable.
        unsafe { &*(*(self.raw as *const *const V)) }
    }
}

impl Drop for ComPtr {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            // SAFETY: Every COM interface inherits `IUnknown` at vtable slots 0..2.
            unsafe {
                let vtbl = self.vtbl::<IUnknownVtbl>();
                (vtbl.release)(self.raw);
            }
            self.raw = null_mut();
        }
    }
}

fn wide_nul(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

fn wide_path_nul(p: &Path) -> Vec<u16> {
    p.as_os_str().encode_wide().chain(Some(0)).collect()
}

unsafe fn co_task_wstr_to_osstring(ptr: *mut u16) -> Option<OsString> {
    if ptr.is_null() {
        return None;
    }
    let mut len = 0usize;
    // SAFETY: Win32 COM task-allocated UTF-16 strings are NUL-terminated; bounded at 32768 chars.
    unsafe {
        while *ptr.add(len) != 0 && len < 32_768 {
            len += 1;
        }
        let s = OsString::from_wide(std::slice::from_raw_parts(ptr, len));
        CoTaskMemFree(ptr.cast());
        Some(s)
    }
}

fn shell_item_path(item: &ComPtr) -> Option<PathBuf> {
    let mut ptr: *mut u16 = null_mut();
    // SAFETY: `item` is an `IShellItem` COM pointer; `GetDisplayName` allocates via CoTaskMem.
    let hr = unsafe {
        let vtbl = item.vtbl::<IShellItemVtbl>();
        (vtbl.get_display_name)(item.as_ptr(), SIGDN_FILESYSPATH, &mut ptr)
    };
    if hr < 0 {
        if !ptr.is_null() {
            // SAFETY: Free any buffer if returned alongside failure.
            unsafe { CoTaskMemFree(ptr.cast()) };
        }
        return None;
    }
    // SAFETY: `ptr` was allocated by `IShellItem::GetDisplayName`.
    unsafe { co_task_wstr_to_osstring(ptr) }.map(PathBuf::from)
}

fn create_shell_item(dir: &Path) -> Option<ComPtr> {
    let w = wide_path_nul(dir);
    let mut raw: *mut c_void = null_mut();
    // SAFETY: `w` is NUL-terminated UTF-16; `SHCreateItemFromParsingName` writes an `IShellItem`.
    let hr = unsafe { SHCreateItemFromParsingName(w.as_ptr(), null_mut(), &IID_ISHELL_ITEM, &mut raw) };
    if hr >= 0 { ComPtr::new(raw) } else { None }
}

fn create_and_configure_dialog(save: bool, spec: &FileDialogSpec<'_>) -> Result<ComPtr, i32> {
    let clsid = if save { &CLSID_FILE_SAVE_DIALOG } else { &CLSID_FILE_OPEN_DIALOG };
    let iid = if save { &IID_IFILE_SAVE_DIALOG } else { &IID_IFILE_OPEN_DIALOG };
    let mut raw: *mut c_void = null_mut();
    // SAFETY: Valid CLSID/IID pair for Windows Common Item Dialog.
    let hr = unsafe { CoCreateInstance(clsid, null_mut(), CLSCTX_INPROC_SERVER, iid, &mut raw) };
    if hr < 0 {
        return Err(hr);
    }
    let dlg = ComPtr::new(raw).ok_or(-1)?;

    // SAFETY: `dlg` implements `IFileDialog` (base of both `IFileOpenDialog` and `IFileSaveDialog`).
    unsafe {
        let vtbl = dlg.vtbl::<IFileDialogVtbl>();
        let mut opts: u32 = 0;
        let _ = (vtbl.get_options)(dlg.as_ptr(), &mut opts);
        let add_opts = if save {
            FOS_OVERWRITEPROMPT | FOS_PATHMUSTEXIST | FOS_NOCHANGEDIR | FOS_FORCEFILESYSTEM
        } else {
            FOS_FILEMUSTEXIST | FOS_PATHMUSTEXIST | FOS_NOCHANGEDIR | FOS_FORCEFILESYSTEM
        };
        let _ = (vtbl.set_options)(dlg.as_ptr(), opts | add_opts);

        if !spec.title.is_empty() {
            let title_w = wide_nul(spec.title);
            let _ = (vtbl.set_title)(dlg.as_ptr(), title_w.as_ptr());
        }

        if !spec.filters.is_empty() {
            let owned: Vec<(Vec<u16>, Vec<u16>)> = spec
                .filters
                .iter()
                .map(|f| (wide_nul(f.name), wide_nul(f.spec)))
                .collect();
            let raw_specs: Vec<ComDlgFilterSpec> = owned
                .iter()
                .map(|(n, s)| ComDlgFilterSpec {
                    psz_name: n.as_ptr(),
                    psz_spec: s.as_ptr(),
                })
                .collect();
            let _ = (vtbl.set_file_types)(dlg.as_ptr(), raw_specs.len() as u32, raw_specs.as_ptr());
            let _ = (vtbl.set_file_type_index)(dlg.as_ptr(), 1);
        }

        if let Some(ext) = spec.default_ext.filter(|e| !e.is_empty()) {
            let ext_w = wide_nul(ext.trim_start_matches('.'));
            let _ = (vtbl.set_default_extension)(dlg.as_ptr(), ext_w.as_ptr());
        }

        if let Some(dir) = spec.initial_dir.filter(|d| d.is_dir())
            && let Some(item) = create_shell_item(dir)
        {
            let _ = (vtbl.set_folder)(dlg.as_ptr(), item.as_ptr());
        }

        if let Some(name) = spec.initial_file_name.filter(|n| !n.is_empty()) {
            let name_w = wide_nul(name);
            let _ = (vtbl.set_file_name)(dlg.as_ptr(), name_w.as_ptr());
        }
    }

    Ok(dlg)
}

fn run_dialog_on_current_sta(save: bool, spec: &FileDialogSpec<'_>) -> Option<PathBuf> {
    let dlg = create_and_configure_dialog(save, spec).ok()?;

    // SAFETY: `dlg` is a live `IFileDialog` created in STA; `Show` displays the modal dialog.
    let hr = unsafe {
        let vtbl = dlg.vtbl::<IFileDialogVtbl>();
        (vtbl.show)(dlg.as_ptr(), spec.owner_hwnd)
    };
    if hr == HRESULT_CANCELLED || hr < 0 {
        return None;
    }

    let mut item_raw: *mut c_void = null_mut();
    // SAFETY: After `Show` returns `S_OK`, `GetResult` returns the selected `IShellItem`.
    let hr_res = unsafe {
        let vtbl = dlg.vtbl::<IFileDialogVtbl>();
        (vtbl.get_result)(dlg.as_ptr(), &mut item_raw)
    };
    if hr_res < 0 {
        return None;
    }
    let item = ComPtr::new(item_raw)?;
    shell_item_path(&item)
}

fn run_dialog(save: bool, spec: &FileDialogSpec<'_>) -> Option<PathBuf> {
    let (_com, mode) = ComGuard::try_init_sta().ok()?;
    match mode {
        ComInit::StaOwned => run_dialog_on_current_sta(save, spec),
        ComInit::WrongModeMta => {
            // Caller thread is MTA: spin up a dedicated STA thread so `IFileDialog::Show` never
            // violates Windows Shell's STA requirement.
            let owner_hwnd = spec.owner_hwnd;
            let title = spec.title.to_string();
            let filters: Vec<(String, String)> = spec
                .filters
                .iter()
                .map(|f| (f.name.to_string(), f.spec.to_string()))
                .collect();
            let default_ext = spec.default_ext.map(str::to_string);
            let initial_file_name = spec.initial_file_name.map(str::to_string);
            let initial_dir = spec.initial_dir.map(Path::to_path_buf);
            std::thread::spawn(move || {
                let (_sta, sta_mode) = ComGuard::try_init_sta().ok()?;
                if !matches!(sta_mode, ComInit::StaOwned) {
                    return None;
                }
                let filter_refs: Vec<FileFilter<'_>> = filters
                    .iter()
                    .map(|(n, s)| FileFilter {
                        name: n.as_str(),
                        spec: s.as_str(),
                    })
                    .collect();
                let owned_spec = FileDialogSpec {
                    owner_hwnd,
                    title: &title,
                    filters: &filter_refs,
                    default_ext: default_ext.as_deref(),
                    initial_file_name: initial_file_name.as_deref(),
                    initial_dir: initial_dir.as_deref(),
                };
                run_dialog_on_current_sta(save, &owned_spec)
            })
            .join()
            .ok()
            .flatten()
        }
    }
}

/// Shows a modern Win32 COM `IFileOpenDialog` (routed through `rustyfiles_dialog.dll` when registered).
pub fn pick_open_file(spec: &FileDialogSpec<'_>) -> Option<PathBuf> {
    run_dialog(false, spec)
}

/// Shows a modern Win32 COM `IFileSaveDialog` (routed through `rustyfiles_dialog.dll` when registered).
pub fn pick_save_file(spec: &FileDialogSpec<'_>) -> Option<PathBuf> {
    run_dialog(true, spec)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn com_open_and_save_dialog_vtables_roundtrip_properties_without_showing_ui() {
        let (_com, mode) = ComGuard::try_init_sta().expect("STA COM init");
        assert!(matches!(mode, ComInit::StaOwned));
        let sys_dir = PathBuf::from(
            std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string()),
        );
        let filters = [
            FileFilter { name: "Text Files (*.txt)", spec: "*.txt" },
            FileFilter { name: "All Files (*.*)", spec: "*.*" },
        ];
        for save in [false, true] {
            let spec = FileDialogSpec {
                owner_hwnd: 0,
                title: "RustWin COM Dialog Self-Test",
                filters: &filters,
                default_ext: Some("txt"),
                initial_file_name: Some("selftest.txt"),
                initial_dir: Some(&sys_dir),
            };
            let dlg = create_and_configure_dialog(save, &spec)
                .expect("CoCreateInstance for IFileOpenDialog/IFileSaveDialog");

            // Mechanical oracle: verify GetFileName + GetFolder + GetOptions roundtrip cleanly!
            unsafe {
                let vtbl = dlg.vtbl::<IFileDialogVtbl>();

                let mut name_ptr: *mut u16 = null_mut();
                let hr_name = (vtbl.get_file_name)(dlg.as_ptr(), &mut name_ptr);
                assert!(hr_name >= 0, "GetFileName failed: 0x{:08X}", hr_name as u32);
                let got_name = co_task_wstr_to_osstring(name_ptr).expect("filename string");
                assert_eq!(got_name.to_string_lossy(), "selftest.txt");

                let mut folder_raw: *mut c_void = null_mut();
                let hr_dir = (vtbl.get_folder)(dlg.as_ptr(), &mut folder_raw);
                assert!(hr_dir >= 0, "GetFolder failed: 0x{:08X}", hr_dir as u32);
                let folder_item = ComPtr::new(folder_raw).expect("folder IShellItem");
                let got_dir = shell_item_path(&folder_item).expect("folder fs path");
                assert!(
                    got_dir.to_string_lossy().eq_ignore_ascii_case(&sys_dir.to_string_lossy()),
                    "GetFolder mismatch: got {}, expected {}",
                    got_dir.display(),
                    sys_dir.display()
                );

                let mut opts: u32 = 0;
                let hr_opts = (vtbl.get_options)(dlg.as_ptr(), &mut opts);
                assert!(hr_opts >= 0);
                assert_ne!(opts & FOS_FORCEFILESYSTEM, 0);
                assert_ne!(opts & FOS_NOCHANGEDIR, 0);
            }
        }
    }
}
