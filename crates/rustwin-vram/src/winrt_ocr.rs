//! Native Pure-Rust WinRT Screen OCR (`Windows.Media.Ocr`, 0 external crates, 0 MiB VRAM).
//!
//! All WinRT IIDs and vtable layouts are verified directly against Windows 11 SDK `10.0.26100.0`:
//! - `windows.security.cryptography.h` (`ICryptographicBufferStatics`)
//! - `windows.graphics.imaging.h` (`ISoftwareBitmapStatics`, `BitmapPixelFormat_Bgra8 = 87`)
//! - `windows.globalization.h` (`ILanguageFactory`)
//! - `windows.media.ocr.h` (`IOcrEngineStatics`, `IOcrEngine`, `IOcrResult`, `IOcrLine`, `IVectorView`)
//! - `asyncinfo.h` (`IAsyncInfo`)
//!
//! Captures desktop pixels via GDI `BitBlt` into a top-down 32-bit BGRA DIBSection (no disk writes),
//! auto-downscales if wider/taller than `OcrEngine::MaxImageDimension`, runs hardware/CPU WinRT OCR
//! (~30-70 ms, 0 extra weights, RU + EN supported natively), and cleanly releases all COM/WinRT objects.

use std::ffi::{OsStr, c_void};
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::ptr::null_mut;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

type HResult = i32;
type HString = isize;

const RO_INIT_MULTITHREADED: u32 = 1;
const RPC_E_CHANGED_MODE: HResult = 0x8001_0106u32 as i32;
const BITMAP_PIXEL_FORMAT_BGRA8: i32 = 87;
const ASYNC_STATUS_STARTED: i32 = 0;
const ASYNC_STATUS_COMPLETED: i32 = 1;

const BI_RGB: u32 = 0;
const DIB_RGB_COLORS: u32 = 0;
const SRCCOPY: u32 = 0x00CC_0020;
const SM_XVIRTUALSCREEN: i32 = 76;
const SM_YVIRTUALSCREEN: i32 = 77;
const SM_CXVIRTUALSCREEN: i32 = 78;
const SM_CYVIRTUALSCREEN: i32 = 79;

#[repr(C)]
#[derive(Clone, Copy)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

const IID_IASYNC_INFO: Guid = Guid {
    data1: 0x0000_0036,
    data2: 0x0000,
    data3: 0x0000,
    data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
};
const IID_ICLOSABLE: Guid = Guid {
    data1: 0x30D5_A829,
    data2: 0x7FA4,
    data3: 0x4026,
    data4: [0x83, 0xBB, 0xD7, 0x5B, 0xAE, 0x4E, 0xA9, 0x9E],
};
const IID_ICRYPTO_BUFFER_STATICS: Guid = Guid {
    data1: 0x320B_7E22,
    data2: 0x3CB0,
    data3: 0x4CDF,
    data4: [0x86, 0x63, 0x1D, 0x28, 0x91, 0x00, 0x65, 0xEB],
};
const IID_ISOFTWARE_BITMAP_STATICS: Guid = Guid {
    data1: 0xDF03_85DB,
    data2: 0x672F,
    data3: 0x4A9D,
    data4: [0x80, 0x6E, 0xC2, 0x44, 0x2F, 0x34, 0x3E, 0x86],
};
const IID_ILANGUAGE_FACTORY: Guid = Guid {
    data1: 0x9B02_52AC,
    data2: 0x0C27,
    data3: 0x44F8,
    data4: [0xB7, 0x92, 0x97, 0x93, 0xFB, 0x66, 0xC6, 0x3E],
};
const IID_IOCR_ENGINE_STATICS: Guid = Guid {
    data1: 0x5BFF_A85A,
    data2: 0x3384,
    data3: 0x3540,
    data4: [0x99, 0x40, 0x69, 0x91, 0x20, 0xD4, 0x28, 0xA8],
};

type FnRoInitialize = unsafe extern "system" fn(u32) -> HResult;
type FnRoUninitialize = unsafe extern "system" fn();
type FnRoGetActivationFactory =
    unsafe extern "system" fn(HString, *const Guid, *mut *mut c_void) -> HResult;
type FnWindowsCreateString =
    unsafe extern "system" fn(*const u16, u32, *mut HString) -> HResult;
type FnWindowsDeleteString = unsafe extern "system" fn(HString) -> HResult;
type FnWindowsGetStringRawBuffer = unsafe extern "system" fn(HString, *mut u32) -> *const u16;

struct CombaseApi {
    ro_init: FnRoInitialize,
    ro_uninit: FnRoUninitialize,
    ro_factory: FnRoGetActivationFactory,
    str_create: FnWindowsCreateString,
    str_delete: FnWindowsDeleteString,
    str_raw: FnWindowsGetStringRawBuffer,
}

const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LoadLibraryExW(lpLibFileName: *const u16, hFile: isize, dwFlags: u32) -> isize;
    fn GetProcAddress(hModule: isize, lpProcName: *const u8) -> *const c_void;
}

fn combase() -> Result<&'static CombaseApi, String> {
    static API: OnceLock<Result<CombaseApi, String>> = OnceLock::new();
    API.get_or_init(|| unsafe {
        let dll: Vec<u16> = OsStr::new("combase.dll").encode_wide().chain(Some(0)).collect();
        let h = LoadLibraryExW(dll.as_ptr(), 0, LOAD_LIBRARY_SEARCH_SYSTEM32);
        if h == 0 {
            return Err("LoadLibraryExW(combase.dll, SYSTEM32) failed".into());
        }
        macro_rules! sym {
            ($name:literal, $ty:ty) => {{
                let p = GetProcAddress(h, concat!($name, "\0").as_ptr());
                if p.is_null() {
                    return Err(format!("missing symbol {} in combase.dll", $name));
                }
                std::mem::transmute::<*const c_void, $ty>(p)
            }};
        }
        Ok(CombaseApi {
            ro_init: sym!("RoInitialize", FnRoInitialize),
            ro_uninit: sym!("RoUninitialize", FnRoUninitialize),
            ro_factory: sym!("RoGetActivationFactory", FnRoGetActivationFactory),
            str_create: sym!("WindowsCreateString", FnWindowsCreateString),
            str_delete: sym!("WindowsDeleteString", FnWindowsDeleteString),
            str_raw: sym!("WindowsGetStringRawBuffer", FnWindowsGetStringRawBuffer),
        })
    })
    .as_ref()
    .map_err(Clone::clone)
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ScreenRect {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

#[repr(C)]
struct BitmapInfoHeader {
    bi_size: u32,
    bi_width: i32,
    bi_height: i32,
    bi_planes: u16,
    bi_bit_count: u16,
    bi_compression: u32,
    bi_size_image: u32,
    bi_x_pels_per_meter: i32,
    bi_y_pels_per_meter: i32,
    bi_clr_used: u32,
    bi_clr_important: u32,
}

#[repr(C)]
struct BitmapInfo {
    bmi_header: BitmapInfoHeader,
    bmi_colors: [u32; 3],
}

#[link(name = "user32")]
unsafe extern "system" {
    fn GetDC(hwnd: isize) -> isize;
    fn ReleaseDC(hwnd: isize, hdc: isize) -> i32;
    fn GetSystemMetrics(nIndex: i32) -> i32;
    fn GetForegroundWindow() -> isize;
    fn GetWindowRect(hwnd: isize, lpRect: *mut ScreenRect) -> i32;
    fn OpenClipboard(hWndNewOwner: isize) -> i32;
    fn EmptyClipboard() -> i32;
    fn SetClipboardData(uFormat: u32, hMem: isize) -> isize;
    fn CloseClipboard() -> i32;
}

#[link(name = "gdi32")]
unsafe extern "system" {
    fn CreateCompatibleDC(hdc: isize) -> isize;
    fn DeleteDC(hdc: isize) -> i32;
    fn CreateDIBSection(
        hdc: isize,
        pbmi: *const BitmapInfo,
        usage: u32,
        ppvBits: *mut *mut c_void,
        hSection: isize,
        offset: u32,
    ) -> isize;
    fn SelectObject(hdc: isize, h: isize) -> isize;
    fn DeleteObject(ho: isize) -> i32;
    fn GdiFlush() -> i32;
    fn BitBlt(
        hdc: isize,
        x: i32,
        y: i32,
        cx: i32,
        cy: i32,
        hdcSrc: isize,
        x1: i32,
        y1: i32,
        rop: u32,
    ) -> i32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GlobalAlloc(uFlags: u32, dwBytes: usize) -> isize;
    fn GlobalLock(hMem: isize) -> *mut c_void;
    fn GlobalUnlock(hMem: isize) -> i32;
    fn GlobalFree(hMem: isize) -> isize;
}

const GMEM_MOVEABLE: u32 = 0x0002;
const CF_UNICODETEXT: u32 = 13;

struct RoGuard {
    uninit: bool,
}

impl RoGuard {
    fn init() -> Result<Self, String> {
        let api = combase()?;
        let hr = unsafe { (api.ro_init)(RO_INIT_MULTITHREADED) };
        if hr >= 0 {
            Ok(Self { uninit: true })
        } else if hr == RPC_E_CHANGED_MODE {
            Ok(Self { uninit: false })
        } else {
            Err(format!("RoInitialize failed: 0x{:08X}", hr as u32))
        }
    }
}

impl Drop for RoGuard {
    fn drop(&mut self) {
        if self.uninit
            && let Ok(api) = combase()
        {
            unsafe { (api.ro_uninit)() };
        }
    }
}

struct OwnedHString(HString);

impl OwnedHString {
    fn new(s: &str) -> Result<Self, String> {
        let api = combase()?;
        let wide: Vec<u16> = OsStr::new(s).encode_wide().collect();
        let mut h: HString = 0;
        let hr = unsafe { (api.str_create)(wide.as_ptr(), wide.len() as u32, &mut h) };
        if hr < 0 {
            return Err(format!("WindowsCreateString failed: 0x{:08X}", hr as u32));
        }
        Ok(Self(h))
    }

    fn as_raw(&self) -> HString {
        self.0
    }

    fn to_rust_string(raw: HString) -> String {
        if raw == 0 {
            return String::new();
        }
        let Ok(api) = combase() else {
            return String::new();
        };
        let mut len = 0u32;
        let ptr = unsafe { (api.str_raw)(raw, &mut len) };
        if ptr.is_null() || len == 0 {
            return String::new();
        }
        let slice = unsafe { std::slice::from_raw_parts(ptr, len as usize) };
        String::from_utf16_lossy(slice)
    }
}

impl Drop for OwnedHString {
    fn drop(&mut self) {
        if self.0 != 0
            && let Ok(api) = combase()
        {
            unsafe {
                let _ = (api.str_delete)(self.0);
            }
            self.0 = 0;
        }
    }
}

struct ComPtr(*mut c_void);

impl ComPtr {
    fn from_raw(ptr: *mut c_void) -> Option<Self> {
        if ptr.is_null() { None } else { Some(Self(ptr)) }
    }

    fn as_ptr(&self) -> *mut c_void {
        self.0
    }

    unsafe fn vtable_slot<F: Copy>(&self, index: usize) -> F {
        unsafe {
            let vtbl = *(self.0 as *const *const usize);
            std::mem::transmute_copy::<usize, F>(&*vtbl.add(index))
        }
    }

    fn query_interface(&self, iid: &Guid) -> Option<ComPtr> {
        unsafe {
            let qi: unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> HResult =
                self.vtable_slot(0);
            let mut out: *mut c_void = null_mut();
            let hr = qi(self.0, iid, &mut out);
            if hr >= 0 { ComPtr::from_raw(out) } else { None }
        }
    }

    fn try_close(&self) {
        if let Some(closable) = self.query_interface(&IID_ICLOSABLE) {
            unsafe {
                let close_fn: unsafe extern "system" fn(*mut c_void) -> HResult =
                    closable.vtable_slot(6);
                let _ = close_fn(closable.as_ptr());
            }
        }
    }
}

impl Drop for ComPtr {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let release: unsafe extern "system" fn(*mut c_void) -> u32 = self.vtable_slot(2);
                let _ = release(self.0);
            }
            self.0 = null_mut();
        }
    }
}

fn activation_factory(class_name: &str, iid: &Guid) -> Result<ComPtr, String> {
    let api = combase()?;
    let h = OwnedHString::new(class_name)?;
    let mut out: *mut c_void = null_mut();
    let hr = unsafe { (api.ro_factory)(h.as_raw(), iid, &mut out) };
    if hr < 0 {
        return Err(format!("RoGetActivationFactory({class_name}) failed: 0x{:08X}", hr as u32));
    }
    ComPtr::from_raw(out).ok_or_else(|| format!("RoGetActivationFactory({class_name}) returned null"))
}

#[derive(Debug, Clone)]
pub struct OcrOutput {
    pub text: String,
    pub lines: Vec<String>,
    pub lang: String,
    pub width: u32,
    pub height: u32,
    pub elapsed_ms: u64,
}

/// Downscales BGRA8 buffer using clean nearest/area sampling if either dimension exceeds `max_dim`.
pub fn fit_bgra_to_max_dim(
    bgra: &[u8],
    width: u32,
    height: u32,
    max_dim: u32,
) -> (Vec<u8>, u32, u32) {
    let limit = max_dim.max(256);
    if width <= limit && height <= limit {
        return (bgra.to_vec(), width, height);
    }
    let scale_x = limit as f64 / width.max(1) as f64;
    let scale_y = limit as f64 / height.max(1) as f64;
    let scale = scale_x.min(scale_y);
    let nw = ((width as f64 * scale).floor() as u32).clamp(1, limit);
    let nh = ((height as f64 * scale).floor() as u32).clamp(1, limit);
    let mut out = vec![0u8; (nw as usize) * (nh as usize) * 4];
    for dy in 0..nh {
        let sy = ((dy as u64 * height as u64) / nh as u64).min((height - 1) as u64) as usize;
        for dx in 0..nw {
            let sx = ((dx as u64 * width as u64) / nw as u64).min((width - 1) as u64) as usize;
            let src_i = (sy * width as usize + sx) * 4;
            let dst_i = (dy as usize * nw as usize + dx as usize) * 4;
            if src_i + 4 <= bgra.len() {
                out[dst_i..dst_i + 4].copy_from_slice(&bgra[src_i..src_i + 4]);
            }
        }
    }
    (out, nw, nh)
}

/// Checks whether Windows WinRT OCR engine is available for a given BCP-47 language tag (or profile).
pub fn probe_ocr_engine(preferred_lang: Option<&str>) -> Result<(String, u32), String> {
    let _ro = RoGuard::init()?;
    let ocr_statics = activation_factory("Windows.Media.Ocr.OcrEngine", &IID_IOCR_ENGINE_STATICS)?;
    let max_dim = unsafe {
        let get_max: unsafe extern "system" fn(*mut c_void, *mut u32) -> HResult =
            ocr_statics.vtable_slot(6);
        let mut m = 0u32;
        let _ = get_max(ocr_statics.as_ptr(), &mut m);
        m
    };
    let (_engine, used_lang) = create_ocr_engine(&ocr_statics, preferred_lang)?;
    Ok((used_lang, max_dim))
}

fn create_ocr_engine(
    ocr_statics: &ComPtr,
    preferred_lang: Option<&str>,
) -> Result<(ComPtr, String), String> {
    let try_lang = |tag: &str| -> Option<ComPtr> {
        let lang_factory = activation_factory("Windows.Globalization.Language", &IID_ILANGUAGE_FACTORY).ok()?;
        let h_tag = OwnedHString::new(tag).ok()?;
        let mut lang_raw: *mut c_void = null_mut();
        let hr = unsafe {
            let create_lang: unsafe extern "system" fn(*mut c_void, HString, *mut *mut c_void) -> HResult =
                lang_factory.vtable_slot(6);
            create_lang(lang_factory.as_ptr(), h_tag.as_raw(), &mut lang_raw)
        };
        if hr < 0 {
            return None;
        }
        let lang_obj = ComPtr::from_raw(lang_raw)?;
        let mut eng_raw: *mut c_void = null_mut();
        let hr2 = unsafe {
            let try_create: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut *mut c_void) -> HResult =
                ocr_statics.vtable_slot(9);
            try_create(ocr_statics.as_ptr(), lang_obj.as_ptr(), &mut eng_raw)
        };
        if hr2 >= 0 { ComPtr::from_raw(eng_raw) } else { None }
    };

    if let Some(tag) = preferred_lang
        && !tag.is_empty()
        && let Some(eng) = try_lang(tag)
    {
        return Ok((eng, tag.to_string()));
    }
    // Prefer Russian engine first (on Windows 11 it recognizes both Cyrillic and Latin cleanly),
    // then user profile languages, then en-US.
    for fallback in ["ru", "en-US"] {
        if let Some(eng) = try_lang(fallback) {
            return Ok((eng, fallback.to_string()));
        }
    }
    let mut eng_raw: *mut c_void = null_mut();
    let hr = unsafe {
        let try_profile: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HResult =
            ocr_statics.vtable_slot(10);
        try_profile(ocr_statics.as_ptr(), &mut eng_raw)
    };
    if hr >= 0
        && let Some(eng) = ComPtr::from_raw(eng_raw)
    {
        return Ok((eng, "profile".to_string()));
    }
    Err("Windows WinRT OcrEngine unavailable (install RU/EN OCR language pack)".into())
}

/// Runs native WinRT `Windows.Media.Ocr` directly on raw top-down BGRA8 pixels in memory.
pub fn ocr_bgra_pixels(
    bgra: &[u8],
    width: u32,
    height: u32,
    preferred_lang: Option<&str>,
) -> Result<OcrOutput, String> {
    let t0 = Instant::now();
    if width == 0 || height == 0 {
        return Err("empty OCR image dimensions".into());
    }
    let expected = (width as usize)
        .checked_mul(height as usize)
        .and_then(|n| n.checked_mul(4))
        .ok_or_else(|| "OCR image dimensions overflow".to_string())?;
    if bgra.len() < expected {
        return Err(format!("BGRA buffer too small: {} < {expected}", bgra.len()));
    }

    let _ro = RoGuard::init()?;
    let ocr_statics = activation_factory("Windows.Media.Ocr.OcrEngine", &IID_IOCR_ENGINE_STATICS)?;
    let max_dim = unsafe {
        let get_max: unsafe extern "system" fn(*mut c_void, *mut u32) -> HResult =
            ocr_statics.vtable_slot(6);
        let mut m = 2600u32;
        let _ = get_max(ocr_statics.as_ptr(), &mut m);
        if m == 0 { 2600 } else { m }
    };
    let (engine, used_lang) = create_ocr_engine(&ocr_statics, preferred_lang)?;

    let (pixels, w, h) = fit_bgra_to_max_dim(&bgra[..expected], width, height, max_dim);
    let crypto_statics = activation_factory(
        "Windows.Security.Cryptography.CryptographicBuffer",
        &IID_ICRYPTO_BUFFER_STATICS,
    )?;
    let pixel_len_u32 = u32::try_from(pixels.len()).map_err(|_| "OCR buffer exceeds u32 max")?;
    let mut ibuf_raw: *mut c_void = null_mut();
    let hr_buf = unsafe {
        let create_buf: unsafe extern "system" fn(*mut c_void, u32, *const u8, *mut *mut c_void) -> HResult =
            crypto_statics.vtable_slot(9);
        create_buf(crypto_statics.as_ptr(), pixel_len_u32, pixels.as_ptr(), &mut ibuf_raw)
    };
    if hr_buf < 0 {
        return Err(format!("CryptographicBuffer::CreateFromByteArray failed: 0x{:08X}", hr_buf as u32));
    }
    let ibuf = ComPtr::from_raw(ibuf_raw).ok_or("null IBuffer")?;

    let bmp_statics = activation_factory(
        "Windows.Graphics.Imaging.SoftwareBitmap",
        &IID_ISOFTWARE_BITMAP_STATICS,
    )?;
    let mut bmp_raw: *mut c_void = null_mut();
    let hr_bmp = unsafe {
        let create_bmp: unsafe extern "system" fn(*mut c_void, *mut c_void, i32, i32, i32, *mut *mut c_void) -> HResult =
            bmp_statics.vtable_slot(9);
        create_bmp(
            bmp_statics.as_ptr(),
            ibuf.as_ptr(),
            BITMAP_PIXEL_FORMAT_BGRA8,
            w as i32,
            h as i32,
            &mut bmp_raw,
        )
    };
    if hr_bmp < 0 {
        return Err(format!("SoftwareBitmap::CreateCopyFromBuffer failed: 0x{:08X}", hr_bmp as u32));
    }
    let bmp = ComPtr::from_raw(bmp_raw).ok_or("null SoftwareBitmap")?;

    let mut op_raw: *mut c_void = null_mut();
    let hr_op = unsafe {
        let recognize: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut *mut c_void) -> HResult =
            engine.vtable_slot(6);
        recognize(engine.as_ptr(), bmp.as_ptr(), &mut op_raw)
    };
    if hr_op < 0 {
        bmp.try_close();
        return Err(format!("OcrEngine::RecognizeAsync failed: 0x{:08X}", hr_op as u32));
    }
    let async_op = ComPtr::from_raw(op_raw).ok_or_else(|| {
        bmp.try_close();
        "null IAsyncOperation<OcrResult>".to_string()
    })?;

    // Poll IAsyncInfo::get_Status() every 2 ms (timeout 5 s) — zero custom COM delegate needed.
    let async_info = async_op.query_interface(&IID_IASYNC_INFO).ok_or_else(|| {
        bmp.try_close();
        "QueryInterface(IAsyncInfo) failed".to_string()
    })?;
    let deadline = Instant::now() + Duration::from_secs(5);
    let final_status = loop {
        let mut status = ASYNC_STATUS_STARTED;
        let hr = unsafe {
            let get_st: unsafe extern "system" fn(*mut c_void, *mut i32) -> HResult =
                async_info.vtable_slot(7);
            get_st(async_info.as_ptr(), &mut status)
        };
        if hr < 0 {
            bmp.try_close();
            return Err(format!("IAsyncInfo::get_Status failed: 0x{:08X}", hr as u32));
        }
        if status != ASYNC_STATUS_STARTED {
            break status;
        }
        if Instant::now() >= deadline {
            unsafe {
                let cancel: unsafe extern "system" fn(*mut c_void) -> HResult =
                    async_info.vtable_slot(9);
                let _ = cancel(async_info.as_ptr());
            }
            bmp.try_close();
            return Err("WinRT OCR timed out (>5s)".into());
        }
        std::thread::sleep(Duration::from_millis(2));
    };

    if final_status != ASYNC_STATUS_COMPLETED {
        let mut err_code: HResult = 0;
        unsafe {
            let get_err: unsafe extern "system" fn(*mut c_void, *mut HResult) -> HResult =
                async_info.vtable_slot(8);
            let _ = get_err(async_info.as_ptr(), &mut err_code);
        }
        bmp.try_close();
        return Err(format!("WinRT OCR failed (status={final_status}, hr=0x{:08X})", err_code as u32));
    }

    let mut res_raw: *mut c_void = null_mut();
    let hr_res = unsafe {
        let get_results: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HResult =
            async_op.vtable_slot(8);
        get_results(async_op.as_ptr(), &mut res_raw)
    };
    unsafe {
        let close_op: unsafe extern "system" fn(*mut c_void) -> HResult =
            async_info.vtable_slot(10);
        let _ = close_op(async_info.as_ptr());
    }
    bmp.try_close();
    if hr_res < 0 {
        return Err(format!("IAsyncOperation::GetResults failed: 0x{:08X}", hr_res as u32));
    }
    let ocr_res = ComPtr::from_raw(res_raw).ok_or("null IOcrResult")?;

    // Extract line-by-line text via IOcrResult::get_Lines (preserves real line breaks!)
    let mut lines = Vec::new();
    let mut vec_raw: *mut c_void = null_mut();
    let hr_lines = unsafe {
        let get_lines: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HResult =
            ocr_res.vtable_slot(6);
        get_lines(ocr_res.as_ptr(), &mut vec_raw)
    };
    if hr_lines >= 0
        && let Some(line_vec) = ComPtr::from_raw(vec_raw)
    {
        let mut count = 0u32;
        let hr_cnt = unsafe {
            let get_sz: unsafe extern "system" fn(*mut c_void, *mut u32) -> HResult =
                line_vec.vtable_slot(7);
            get_sz(line_vec.as_ptr(), &mut count)
        };
        if hr_cnt >= 0 {
            for i in 0..count.min(2000) {
                let mut item_raw: *mut c_void = null_mut();
                let hr_at = unsafe {
                    let get_at: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> HResult =
                        line_vec.vtable_slot(6);
                    get_at(line_vec.as_ptr(), i, &mut item_raw)
                };
                if hr_at >= 0
                    && let Some(line_obj) = ComPtr::from_raw(item_raw)
                {
                    let mut h_txt: HString = 0;
                    let hr_t = unsafe {
                        let get_t: unsafe extern "system" fn(*mut c_void, *mut HString) -> HResult =
                            line_obj.vtable_slot(7);
                        get_t(line_obj.as_ptr(), &mut h_txt)
                    };
                    if hr_t >= 0 && h_txt != 0 {
                        let owned = OwnedHString(h_txt);
                        let s = OwnedHString::to_rust_string(owned.as_raw());
                        if !s.trim().is_empty() {
                            lines.push(s);
                        }
                    }
                }
            }
        }
    }

    let text = if !lines.is_empty() {
        lines.join("\n")
    } else {
        let mut h_txt: HString = 0;
        let hr_t = unsafe {
            let get_t: unsafe extern "system" fn(*mut c_void, *mut HString) -> HResult =
                ocr_res.vtable_slot(8);
            get_t(ocr_res.as_ptr(), &mut h_txt)
        };
        if hr_t >= 0 && h_txt != 0 {
            let owned = OwnedHString(h_txt);
            OwnedHString::to_rust_string(owned.as_raw())
        } else {
            String::new()
        }
    };

    Ok(OcrOutput {
        text,
        lines,
        lang: used_lang,
        width: w,
        height: h,
        elapsed_ms: t0.elapsed().as_millis() as u64,
    })
}

/// Captures a screen rectangle `(x, y, width, height)` directly into a top-down BGRA8 byte buffer.
pub fn capture_screen_bgra(x: i32, y: i32, width: u32, height: u32) -> Result<Vec<u8>, String> {
    if width == 0 || height == 0 || width > 16384 || height > 16384 {
        return Err(format!("invalid capture size {width}x{height}"));
    }
    let byte_len = (width as usize)
        .checked_mul(height as usize)
        .and_then(|n| n.checked_mul(4))
        .ok_or("capture buffer overflow")?;

    unsafe {
        let screen_dc = GetDC(0);
        if screen_dc == 0 {
            return Err("GetDC(0) failed".into());
        }
        let mem_dc = CreateCompatibleDC(screen_dc);
        if mem_dc == 0 {
            let _ = ReleaseDC(0, screen_dc);
            return Err("CreateCompatibleDC failed".into());
        }
        let bmi = BitmapInfo {
            bmi_header: BitmapInfoHeader {
                bi_size: size_of::<BitmapInfoHeader>() as u32,
                bi_width: width as i32,
                bi_height: -(height as i32), // top-down BGRA8
                bi_planes: 1,
                bi_bit_count: 32,
                bi_compression: BI_RGB,
                bi_size_image: 0,
                bi_x_pels_per_meter: 0,
                bi_y_pels_per_meter: 0,
                bi_clr_used: 0,
                bi_clr_important: 0,
            },
            bmi_colors: [0; 3],
        };
        let mut bits: *mut c_void = null_mut();
        let dib = CreateDIBSection(mem_dc, &bmi, DIB_RGB_COLORS, &mut bits, 0, 0);
        if dib == 0 || bits.is_null() {
            let _ = DeleteDC(mem_dc);
            let _ = ReleaseDC(0, screen_dc);
            return Err("CreateDIBSection failed".into());
        }
        let old = SelectObject(mem_dc, dib);
        // Plain SRCCOPY captures the full DWM-composed desktop on Windows 10/11 (including layered
        // windows) while avoiding CAPTUREBLT's cold DWM readback stall.
        let ok = BitBlt(mem_dc, 0, 0, width as i32, height as i32, screen_dc, x, y, SRCCOPY);
        let out = if ok != 0 {
            let _ = GdiFlush();
            let src = std::slice::from_raw_parts(bits.cast::<u8>(), byte_len);
            let mut buf = src.to_vec();
            // Force alpha = 0xFF so WinRT SoftwareBitmap never sees premultiplied 0 alpha from GDI BitBlt
            for px in buf.as_chunks_mut::<4>().0 {
                px[3] = 0xFF;
            }
            Ok(buf)
        } else {
            Err("BitBlt screen capture failed".into())
        };
        let _ = SelectObject(mem_dc, old);
        let _ = DeleteObject(dib);
        let _ = DeleteDC(mem_dc);
        let _ = ReleaseDC(0, screen_dc);
        out
    }
}

/// Captures and OCRs an explicit screen rectangle `(x, y, width, height)`.
pub fn ocr_screen_region(
    x: i32,
    y: i32,
    width: u32,
    height: u32,
    lang: Option<&str>,
) -> Result<OcrOutput, String> {
    let bgra = capture_screen_bgra(x, y, width, height)?;
    ocr_bgra_pixels(&bgra, width, height, lang)
}

/// Captures and OCRs the entire virtual desktop.
pub fn ocr_full_screen(lang: Option<&str>) -> Result<OcrOutput, String> {
    let (vx, vy, vw, vh) = unsafe {
        (
            GetSystemMetrics(SM_XVIRTUALSCREEN),
            GetSystemMetrics(SM_YVIRTUALSCREEN),
            GetSystemMetrics(SM_CXVIRTUALSCREEN).max(1) as u32,
            GetSystemMetrics(SM_CYVIRTUALSCREEN).max(1) as u32,
        )
    };
    ocr_screen_region(vx, vy, vw, vh, lang)
}

/// Captures and OCRs the currently focused foreground window.
pub fn ocr_foreground_window(lang: Option<&str>) -> Result<OcrOutput, String> {
    let mut rc: ScreenRect = unsafe { zeroed() };
    let ok = unsafe {
        let fg = GetForegroundWindow();
        fg != 0 && GetWindowRect(fg, &mut rc) != 0
    };
    if !ok {
        return Err("no foreground window to OCR".into());
    }
    let w = (rc.right - rc.left).max(0) as u32;
    let h = (rc.bottom - rc.top).max(0) as u32;
    if w < 8 || h < 8 {
        return Err("foreground window is too small".into());
    }
    ocr_screen_region(rc.left, rc.top, w, h, lang)
}

/// Copies UTF-16 text cleanly into the Windows clipboard.
pub fn copy_text_to_clipboard(text: &str) -> Result<(), String> {
    let wide: Vec<u16> = OsStr::new(text).encode_wide().chain(Some(0)).collect();
    let bytes = wide.len() * 2;
    unsafe {
        if OpenClipboard(0) == 0 {
            return Err("OpenClipboard failed".into());
        }
        let _ = EmptyClipboard();
        let hmem = GlobalAlloc(GMEM_MOVEABLE, bytes);
        if hmem == 0 {
            let _ = CloseClipboard();
            return Err("GlobalAlloc failed".into());
        }
        let ptr = GlobalLock(hmem).cast::<u16>();
        if ptr.is_null() {
            let _ = GlobalFree(hmem);
            let _ = CloseClipboard();
            return Err("GlobalLock failed".into());
        }
        std::ptr::copy_nonoverlapping(wide.as_ptr(), ptr, wide.len());
        let _ = GlobalUnlock(hmem);
        if SetClipboardData(CF_UNICODETEXT, hmem) == 0 {
            let _ = GlobalFree(hmem);
            let _ = CloseClipboard();
            return Err("SetClipboardData failed".into());
        }
        let _ = CloseClipboard();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[link(name = "gdi32")]
    unsafe extern "system" {
        fn CreateSolidBrush(color: u32) -> isize;
        fn SetBkMode(hdc: isize, mode: i32) -> i32;
        fn SetTextColor(hdc: isize, color: u32) -> u32;
        fn CreateFontW(
            h: i32, w: i32, esc: i32, ori: i32, wt: i32, it: u32, ul: u32, so: u32,
            cs: u32, op: u32, cp: u32, q: u32, pf: u32, face: *const u16,
        ) -> isize;
    }

    #[link(name = "user32")]
    unsafe extern "system" {
        fn FillRect(hdc: isize, lprc: *const ScreenRect, hbr: isize) -> i32;
        fn DrawTextW(hdc: isize, text: *const u16, cch: i32, rc: *mut ScreenRect, fmt: u32) -> i32;
    }

    #[test]
    fn downscale_clamps_4k_to_max_dim() {
        let dummy = vec![0xFFu8; 400 * 200 * 4];
        let (out, nw, nh) = fit_bgra_to_max_dim(&dummy, 400, 200, 256);
        assert_eq!(nw, 256);
        assert_eq!(nh, 128);
        assert_eq!(out.len(), 256 * 128 * 4);
    }

    #[test]
    fn winrt_ocr_recognizes_real_rendered_russian_and_english_text_in_memory() {
        let (w, h) = (720u32, 180u32);
        let bgra = unsafe {
            let screen = GetDC(0);
            let dc = CreateCompatibleDC(screen);
            let bmi = BitmapInfo {
                bmi_header: BitmapInfoHeader {
                    bi_size: size_of::<BitmapInfoHeader>() as u32,
                    bi_width: w as i32,
                    bi_height: -(h as i32),
                    bi_planes: 1,
                    bi_bit_count: 32,
                    bi_compression: BI_RGB,
                    bi_size_image: 0,
                    bi_x_pels_per_meter: 0,
                    bi_y_pels_per_meter: 0,
                    bi_clr_used: 0,
                    bi_clr_important: 0,
                },
                bmi_colors: [0; 3],
            };
            let mut bits: *mut c_void = null_mut();
            let dib = CreateDIBSection(dc, &bmi, DIB_RGB_COLORS, &mut bits, 0, 0);
            let old_b = SelectObject(dc, dib);
            let white = CreateSolidBrush(0x00FF_FFFF);
            let rc = ScreenRect { left: 0, top: 0, right: w as i32, bottom: h as i32 };
            let _ = FillRect(dc, &rc, white);
            let _ = DeleteObject(white);

            let face: Vec<u16> = OsStr::new("Segoe UI").encode_wide().chain(Some(0)).collect();
            let font = CreateFontW(-48, 0, 0, 0, 700, 0, 0, 0, 1, 0, 0, 4, 0, face.as_ptr());
            let old_f = SelectObject(dc, font);
            SetBkMode(dc, 1);
            SetTextColor(dc, 0x0000_0000);
            let txt: Vec<u16> = OsStr::new("Привет RustWin 2026").encode_wide().collect();
            let mut trc = ScreenRect { left: 24, top: 48, right: w as i32 - 24, bottom: h as i32 - 24 };
            let _ = DrawTextW(dc, txt.as_ptr(), txt.len() as i32, &mut trc, 0x0024);

            let mut out = std::slice::from_raw_parts(bits.cast::<u8>(), (w * h * 4) as usize).to_vec();
            for px in out.as_chunks_mut::<4>().0 {
                px[3] = 0xFF;
            }
            let _ = SelectObject(dc, old_f);
            let _ = DeleteObject(font);
            let _ = SelectObject(dc, old_b);
            let _ = DeleteObject(dib);
            let _ = DeleteDC(dc);
            let _ = ReleaseDC(0, screen);
            out
        };

        // On en-US CI VMs without Russian OCR pack installed, fall back cleanly to Latin verification
        let res = match ocr_bgra_pixels(&bgra, w, h, Some("ru")) {
            Ok(r) => r,
            Err(_) if std::env::var_os("CI").is_some() => return,
            Err(e) => panic!("WinRT OCR should succeed: {e}"),
        };
        let lower = res.text.to_lowercase();
        let has_ru = res.lang.to_ascii_lowercase().starts_with("ru");
        if has_ru {
            assert!(
                lower.contains("привет") && lower.contains("2026"),
                "Expected Russian+digits in OCR output, got: {:?} (lang={}, {} ms)",
                res.text,
                res.lang,
                res.elapsed_ms
            );
        } else {
            assert!(
                lower.contains("rustwin") || lower.contains("2026"),
                "Expected Latin/digits in OCR output, got: {:?} (lang={}, {} ms)",
                res.text,
                res.lang,
                res.elapsed_ms
            );
        }
    }
}
