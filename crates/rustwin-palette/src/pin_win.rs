//! Zero-VRAM CleanShot / Snipaste Floating Screenshot Pin Window (`Win+Alt+O -> P` or `--pin-clip`).
//!
//! - Checked BGRA crop capped strictly at `<= 128 MiB` (`MAX_PIN_BYTES`); full-desktop capture
//!   buffers are dropped BEFORE creating the pin window.
//! - Dedicated `WS_POPUP` + `WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_LAYERED`
//!   GDI window (**NEVER `WS_EX_TRANSPARENT`**).
//! - Interactions: drag anywhere to move, wheel zooms `0.5x..3.0x`, `Ctrl+Wheel` adjusts opacity
//!   `64..=255`, double-click or `Esc` closes cleanly, right-click menu (`Copy Image`, `Run OCR`,
//!   `Save PNG/BMP`, `Close`).
//! - Automatically hides when a fullscreen game or anti-cheat process becomes active, and enforces
//!   a per-session `<= 4` active pin cap via named Win32 semaphore `Local\RustWinPinSlotSemaphore`.
//! - 100% Non-aliasing `WndProc`: `RefCell<PinState>` is NEVER borrowed across re-entrant Win32 calls.

use std::cell::RefCell;
use std::ffi::{OsStr, c_void};
use std::fs::File;
use std::io::Write;
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};

use rustwin_vram::clipboard_io::{
    read_clipboard_bitmap_bgra, write_clipboard_bitmap_bgra, write_clipboard_text,
};
use rustwin_vram::gpu_prio::is_anticheat_exe_name;
use rustwin_vram::ipc::push_osd_via_ipc;
use rustwin_vram::telemetry::list_processes_with_parent;
use rustwin_vram::winrt_ocr::ocr_bgra_pixels;

/// Maximum permitted memory footprint for a single pinned screenshot (128 MiB).
pub const MAX_PIN_BYTES: usize = 128 * 1024 * 1024;
const MAX_ACTIVE_PINS: i32 = 4;
const PIN_SEMAPHORE_NAME: &str = r"Local\RustWinPinSlotSemaphore";
const WINDOW_CLASS: &str = "RustWinPinWinClass";

const CS_HREDRAW: u32 = 0x0002;
const CS_VREDRAW: u32 = 0x0001;
const CS_DBLCLKS: u32 = 0x0008;
const WS_POPUP: u32 = 0x8000_0000;
const WS_EX_TOPMOST: u32 = 0x0000_0008;
const WS_EX_TOOLWINDOW: u32 = 0x0000_0080;
const WS_EX_LAYERED: u32 = 0x0008_0000;
const WS_EX_NOACTIVATE: u32 = 0x0800_0000;

const HWND_TOPMOST: isize = -1;
const SWP_NOSIZE: u32 = 0x0001;
const SWP_NOMOVE: u32 = 0x0002;
const SWP_NOZORDER: u32 = 0x0004;
const SWP_NOACTIVATE: u32 = 0x0010;
const SWP_SHOWWINDOW: u32 = 0x0040;

const SW_HIDE: i32 = 0;
const SW_SHOWNOACTIVATE: i32 = 4;
const LWA_ALPHA: u32 = 0x0000_0002;
const IDC_SIZEALL: usize = 32646;
const GWLP_USERDATA: i32 = -21;
const MONITOR_DEFAULTTONEAREST: u32 = 2;
const WAIT_OBJECT_0: u32 = 0;

const WM_DESTROY: u32 = 0x0002;
const WM_PAINT: u32 = 0x000F;
const WM_CLOSE: u32 = 0x0010;
const WM_ERASEBKGND: u32 = 0x0014;
const WM_MOUSEACTIVATE: u32 = 0x0021;
const WM_KEYDOWN: u32 = 0x0100;
const WM_TIMER: u32 = 0x0113;
const WM_MOUSEMOVE: u32 = 0x0200;
const WM_LBUTTONDOWN: u32 = 0x0201;
const WM_LBUTTONUP: u32 = 0x0202;
const WM_LBUTTONDBLCLK: u32 = 0x0203;
const WM_RBUTTONUP: u32 = 0x0205;
const WM_MOUSEWHEEL: u32 = 0x020A;
const WM_CAPTURECHANGED: u32 = 0x0215;

const MA_NOACTIVATE: isize = 3;
const VK_CONTROL: i32 = 0x11;
const VK_ESCAPE: usize = 0x1B;

const TIMER_SUPPRESS_CHECK: usize = 7;
const SUPPRESS_POLL_MS: u32 = 750;

const BI_RGB: u32 = 0;
const DIB_RGB_COLORS: u32 = 0;
const SRCCOPY: u32 = 0x00CC_0020;
const HALFTONE: i32 = 4;
const PS_SOLID: i32 = 0;
const NULL_BRUSH: i32 = 5;

const MF_STRING: u32 = 0x0000_0000;
const MF_SEPARATOR: u32 = 0x0000_0800;
const TPM_RIGHTBUTTON: u32 = 0x0002;
const TPM_RETURNCMD: u32 = 0x0100;

const CMD_COPY_IMAGE: usize = 1001;
const CMD_RUN_OCR: usize = 1002;
const CMD_SAVE_FILE: usize = 1003;
const CMD_CLOSE: usize = 1004;

const OFN_OVERWRITEPROMPT: u32 = 0x0000_0002;
const OFN_PATHMUSTEXIST: u32 = 0x0000_0800;
const OFN_NOCHANGEDIR: u32 = 0x0000_0008;

const QUNS_BUSY: i32 = 2;
const QUNS_RUNNING_D3D_FULL_SCREEN: i32 = 3;
const QUNS_PRESENTATION_MODE: i32 = 4;

const COL_RIM: u32 = 0x0023_A6F5; // Solar Amber 1px rim

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Point {
    x: i32,
    y: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Rect {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
}

#[repr(C)]
struct MonitorInfo {
    cb_size: u32,
    rc_monitor: Rect,
    rc_work: Rect,
    dw_flags: u32,
}

#[repr(C)]
struct PaintStruct {
    hdc: isize,
    f_erase: i32,
    rc_paint: Rect,
    f_restore: i32,
    f_inc_update: i32,
    rgb_reserved: [u8; 32],
}

#[repr(C)]
struct WndClassExW {
    cb_size: u32,
    style: u32,
    lpfn_wnd_proc: unsafe extern "system" fn(isize, u32, usize, isize) -> isize,
    cb_cls_extra: i32,
    cb_wnd_extra: i32,
    h_instance: isize,
    h_icon: isize,
    h_cursor: isize,
    hbr_background: isize,
    lpsz_menu_name: *const u16,
    lpsz_class_name: *const u16,
    h_icon_sm: isize,
}

#[repr(C)]
struct Msg {
    hwnd: isize,
    message: u32,
    wparam: usize,
    lparam: isize,
    time: u32,
    pt: Point,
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

#[repr(C)]
struct OpenFileNameW {
    l_struct_size: u32,
    hwnd_owner: isize,
    h_instance: isize,
    lpstr_filter: *const u16,
    lpstr_custom_filter: *mut u16,
    n_max_cust_filter: u32,
    n_filter_index: u32,
    lpstr_file: *mut u16,
    n_max_file: u32,
    lpstr_file_title: *mut u16,
    n_max_file_title: u32,
    lpstr_initial_dir: *const u16,
    lpstr_title: *const u16,
    flags: u32,
    n_file_offset: u16,
    n_file_extension: u16,
    lpstr_def_ext: *const u16,
    l_cust_data: isize,
    lpfn_hook: isize,
    lp_template_name: *const u16,
    pv_reserved: *mut c_void,
    dw_reserved: u32,
    flags_ex: u32,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetModuleHandleW(lpModuleName: *const u16) -> isize;
    fn CreateSemaphoreW(
        lpSemaphoreAttributes: *const c_void,
        lInitialCount: i32,
        lMaximumCount: i32,
        lpName: *const u16,
    ) -> isize;
    fn WaitForSingleObject(hHandle: isize, dwMilliseconds: u32) -> u32;
    fn ReleaseSemaphore(hSemaphore: isize, lReleaseCount: i32, lpPreviousCount: *mut i32) -> i32;
    fn CloseHandle(hObject: isize) -> i32;
}

#[link(name = "user32")]
unsafe extern "system" {
    fn SetProcessDpiAwarenessContext(value: isize) -> i32;
    fn RegisterClassExW(lpwcx: *const WndClassExW) -> u16;
    fn CreateWindowExW(
        dwExStyle: u32,
        lpClassName: *const u16,
        lpWindowName: *const u16,
        dwStyle: u32,
        x: i32,
        y: i32,
        nWidth: i32,
        nHeight: i32,
        hWndParent: isize,
        hMenu: isize,
        hInstance: isize,
        lpParam: *const c_void,
    ) -> isize;
    fn DefWindowProcW(hWnd: isize, msg: u32, wParam: usize, lParam: isize) -> isize;
    fn ShowWindow(hWnd: isize, nCmdShow: i32) -> i32;
    fn UpdateWindow(hWnd: isize) -> i32;
    fn DestroyWindow(hWnd: isize) -> i32;
    fn PostQuitMessage(nExitCode: i32);
    fn GetMessageW(lpMsg: *mut Msg, hWnd: isize, wMsgFilterMin: u32, wMsgFilterMax: u32) -> i32;
    fn TranslateMessage(lpMsg: *const Msg) -> i32;
    fn DispatchMessageW(lpMsg: *const Msg) -> isize;
    fn InvalidateRect(hWnd: isize, lpRect: *const Rect, bErase: i32) -> i32;
    fn BeginPaint(hWnd: isize, lpPaint: *mut PaintStruct) -> isize;
    fn EndPaint(hWnd: isize, lpPaint: *const PaintStruct) -> i32;
    fn LoadCursorW(hInstance: isize, lpCursorName: *const u16) -> isize;
    fn GetCursorPos(lpPoint: *mut Point) -> i32;
    fn MonitorFromPoint(pt: Point, dwFlags: u32) -> isize;
    fn MonitorFromWindow(hwnd: isize, dwFlags: u32) -> isize;
    fn GetMonitorInfoW(hMonitor: isize, lpmi: *mut MonitorInfo) -> i32;
    fn GetWindowRect(hWnd: isize, lpRect: *mut Rect) -> i32;
    fn GetClientRect(hWnd: isize, lpRect: *mut Rect) -> i32;
    fn SetWindowPos(
        hWnd: isize,
        hWndInsertAfter: isize,
        x: i32,
        y: i32,
        cx: i32,
        cy: i32,
        uFlags: u32,
    ) -> i32;
    fn SetLayeredWindowAttributes(hwnd: isize, crKey: u32, bAlpha: u8, dwFlags: u32) -> i32;
    fn SetWindowLongPtrW(hWnd: isize, nIndex: i32, dwNewLong: isize) -> isize;
    fn GetWindowLongPtrW(hWnd: isize, nIndex: i32) -> isize;
    fn SetForegroundWindow(hWnd: isize) -> i32;
    fn GetForegroundWindow() -> isize;
    fn GetShellWindow() -> isize;
    fn GetDesktopWindow() -> isize;
    fn GetClassNameW(hWnd: isize, lpClassName: *mut u16, nMaxCount: i32) -> i32;
    fn EnumWindows(lpEnumFunc: unsafe extern "system" fn(isize, isize) -> i32, lParam: isize) -> i32;
    fn SetCapture(hWnd: isize) -> isize;
    fn ReleaseCapture() -> i32;
    fn GetKeyState(nVirtKey: i32) -> i16;
    fn SetTimer(hWnd: isize, nIDEvent: usize, uElapse: u32, lpTimerFunc: *const c_void) -> usize;
    fn KillTimer(hWnd: isize, uIDEvent: usize) -> i32;
    fn CreatePopupMenu() -> isize;
    fn AppendMenuW(hMenu: isize, uFlags: u32, uIDNewItem: usize, lpNewItem: *const u16) -> i32;
    fn TrackPopupMenu(
        hMenu: isize,
        uFlags: u32,
        x: i32,
        y: i32,
        nReserved: i32,
        hWnd: isize,
        prcRect: *const Rect,
    ) -> i32;
    fn DestroyMenu(hMenu: isize) -> i32;
}

#[link(name = "gdi32")]
unsafe extern "system" {
    fn CreateCompatibleDC(hdc: isize) -> isize;
    fn DeleteDC(hdc: isize) -> i32;
    fn CreateCompatibleBitmap(hdc: isize, cx: i32, cy: i32) -> isize;
    fn SelectObject(hdc: isize, h: isize) -> isize;
    fn DeleteObject(ho: isize) -> i32;
    fn BitBlt(
        hdc: isize, x: i32, y: i32, cx: i32, cy: i32,
        hdcSrc: isize, x1: i32, y1: i32, rop: u32,
    ) -> i32;
    fn SetDIBitsToDevice(
        hdc: isize, xDest: i32, yDest: i32, w: u32, h: u32,
        xSrc: i32, ySrc: i32, startScan: u32, cLines: u32,
        lpvBits: *const c_void, lpbmi: *const BitmapInfo, colorUse: u32,
    ) -> i32;
    fn StretchDIBits(
        hdc: isize,
        xDest: i32, yDest: i32, destW: i32, destH: i32,
        xSrc: i32, ySrc: i32, srcW: i32, srcH: i32,
        lpBits: *const c_void, lpbmi: *const BitmapInfo, iUsage: u32, rop: u32,
    ) -> i32;
    fn SetStretchBltMode(hdc: isize, mode: i32) -> i32;
    fn SetBrushOrgEx(hdc: isize, x: i32, y: i32, lppt: *mut Point) -> i32;
    fn CreatePen(iStyle: i32, cWidth: i32, color: u32) -> isize;
    fn GetStockObject(i: i32) -> isize;
    fn Rectangle(hdc: isize, left: i32, top: i32, right: i32, bottom: i32) -> i32;
}

#[link(name = "shell32")]
unsafe extern "system" {
    fn SHQueryUserNotificationState(pquns: *mut i32) -> i32;
}

#[link(name = "comdlg32")]
unsafe extern "system" {
    fn GetSaveFileNameW(lpofn: *mut OpenFileNameW) -> i32;
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

/// Checked BGRA crop enforcing strict overflow protection and the `<= 128 MiB` pin memory cap.
pub fn checked_crop_bgra(
    src: &[u8],
    src_w: u32,
    src_h: u32,
    rx: u32,
    ry: u32,
    rw: u32,
    rh: u32,
) -> Option<(u32, u32, Vec<u8>)> {
    let src_expected = (src_w as usize)
        .checked_mul(src_h as usize)?
        .checked_mul(4)?;
    if src_expected == 0 || src.len() < src_expected {
        return None;
    }
    let x0 = rx.min(src_w);
    let y0 = ry.min(src_h);
    let cw = rw.min(src_w.saturating_sub(x0));
    let ch = rh.min(src_h.saturating_sub(y0));
    if cw == 0 || ch == 0 {
        return None;
    }
    let out_bytes = (cw as usize).checked_mul(ch as usize)?.checked_mul(4)?;
    if out_bytes > MAX_PIN_BYTES {
        return None;
    }
    let src_stride = (src_w as usize).checked_mul(4)?;
    let row_bytes = (cw as usize).checked_mul(4)?;
    let mut out = vec![0u8; out_bytes];
    for row in 0..ch as usize {
        let s0 = (y0 as usize + row)
            .checked_mul(src_stride)?
            .checked_add((x0 as usize).checked_mul(4)?)?;
        let s1 = s0.checked_add(row_bytes)?;
        let d0 = row * row_bytes;
        out[d0..d0 + row_bytes].copy_from_slice(&src[s0..s1]);
    }
    Some((cw, ch, out))
}

/// Counts live pin windows of class `RustWinPinWinClass` in the current desktop session.
fn count_live_pin_windows() -> usize {
    unsafe extern "system" fn cb(hwnd: isize, lparam: isize) -> i32 {
        unsafe {
            let mut buf = [0u16; 64];
            let n = GetClassNameW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
            if n > 0 {
                let cls = String::from_utf16_lossy(&buf[..n as usize]);
                if cls == WINDOW_CLASS {
                    *(lparam as *mut usize) += 1;
                }
            }
        }
        1
    }
    let mut count = 0usize;
    unsafe {
        let _ = EnumWindows(cb, (&raw mut count) as isize);
    }
    count
}

/// RAII slot guard enforcing `<= 4` active pin windows via named Win32 semaphore.
struct PinSlotGuard {
    sem: isize,
}

impl PinSlotGuard {
    fn acquire() -> Option<Self> {
        let live = count_live_pin_windows();
        if live >= MAX_ACTIVE_PINS as usize {
            return None;
        }
        let name = to_wide_nul(PIN_SEMAPHORE_NAME);
        unsafe {
            let sem = CreateSemaphoreW(null(), MAX_ACTIVE_PINS, MAX_ACTIVE_PINS, name.as_ptr());
            if sem == 0 {
                return None;
            }
            if WaitForSingleObject(sem, 0) == WAIT_OBJECT_0 {
                return Some(Self { sem });
            }
            // Self-heal if an earlier pin process terminated abnormally without releasing its slot
            if count_live_pin_windows() < MAX_ACTIVE_PINS as usize {
                let _ = ReleaseSemaphore(sem, 1, null_mut());
                if WaitForSingleObject(sem, 0) == WAIT_OBJECT_0 {
                    return Some(Self { sem });
                }
            }
            let _ = CloseHandle(sem);
            None
        }
    }
}

impl Drop for PinSlotGuard {
    fn drop(&mut self) {
        if self.sem != 0 {
            unsafe {
                let _ = ReleaseSemaphore(self.sem, 1, null_mut());
                let _ = CloseHandle(self.sem);
            }
            self.sem = 0;
        }
    }
}

/// Returns true if a fullscreen game, presentation mode, or active anti-cheat requires hiding pins.
fn should_suppress_pin(self_hwnd: isize) -> bool {
    // 1. Native Windows fullscreen D3D / presentation state
    let mut quns = 0i32;
    if unsafe { SHQueryUserNotificationState(&mut quns) } == 0
        && matches!(quns, QUNS_BUSY | QUNS_RUNNING_D3D_FULL_SCREEN | QUNS_PRESENTATION_MODE)
    {
        return true;
    }
    // 2. Borderless fullscreen foreground window check
    unsafe {
        let fg = GetForegroundWindow();
        if fg != 0 && fg != self_hwnd && fg != GetShellWindow() && fg != GetDesktopWindow() {
            let mut cls = [0u16; 64];
            let cn = GetClassNameW(fg, cls.as_mut_ptr(), cls.len() as i32);
            let cls_str = if cn > 0 {
                String::from_utf16_lossy(&cls[..cn as usize])
            } else {
                String::new()
            };
            if !matches!(
                cls_str.as_str(),
                "Progman" | "WorkerW" | "Shell_TrayWnd" | "Shell_SecondaryTrayWnd" | WINDOW_CLASS
            ) {
                let mut wrc = Rect::default();
                let hmon = MonitorFromWindow(fg, MONITOR_DEFAULTTONEAREST);
                let mut mi: MonitorInfo = zeroed();
                mi.cb_size = size_of::<MonitorInfo>() as u32;
                if hmon != 0
                    && GetWindowRect(fg, &mut wrc) != 0
                    && GetMonitorInfoW(hmon, &mut mi) != 0
                    && wrc.left <= mi.rc_monitor.left
                    && wrc.top <= mi.rc_monitor.top
                    && wrc.right >= mi.rc_monitor.right
                    && wrc.bottom >= mi.rc_monitor.bottom
                {
                    return true;
                }
            }
        }
    }
    // 3. Anti-cheat service process check (zero OpenProcess calls!)
    list_processes_with_parent()
        .iter()
        .any(|(_, _, name)| is_anticheat_exe_name(&name.to_ascii_lowercase()))
}

// ============================================================================
// PURE ZERO-CRATE PNG & BMP ENCODERS (FOR "Save PNG/BMP" MENU ACTION)
// ============================================================================

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn adler32(data: &[u8]) -> u32 {
    const MOD: u32 = 65521;
    let mut s1 = 1u32;
    let mut s2 = 0u32;
    for &b in data {
        s1 = (s1 + b as u32) % MOD;
        s2 = (s2 + s1) % MOD;
    }
    (s2 << 16) | s1
}

fn push_png_chunk(out: &mut Vec<u8>, tag: &[u8; 4], payload: &[u8]) {
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    let crc_start = out.len();
    out.extend_from_slice(tag);
    out.extend_from_slice(payload);
    let crc = crc32_ieee(&out[crc_start..]);
    out.extend_from_slice(&crc.to_be_bytes());
}

/// Encodes a top-down BGRA8 buffer into a valid standard RGBA8 PNG (RFC 1950/1951 stored deflate).
pub fn encode_bgra_to_png(width: u32, height: u32, bgra: &[u8]) -> Option<Vec<u8>> {
    let expected = (width as usize).checked_mul(height as usize)?.checked_mul(4)?;
    if expected == 0 || expected > MAX_PIN_BYTES || bgra.len() < expected {
        return None;
    }
    let row_bytes = (width as usize) * 4;
    let scanline_len = 1 + row_bytes;
    let raw_len = scanline_len.checked_mul(height as usize)?;
    let mut raw = Vec::with_capacity(raw_len);
    for y in 0..height as usize {
        raw.push(0u8); // filter type 0 (None)
        let row = &bgra[y * row_bytes..(y + 1) * row_bytes];
        for px in row.as_chunks::<4>().0 {
            raw.push(px[2]); // R
            raw.push(px[1]); // G
            raw.push(px[0]); // B
            raw.push(px[3]); // A
        }
    }

    // Build zlib stream with uncompressed deflate stored blocks (max 65535 bytes/block)
    let mut zlib = Vec::with_capacity(raw.len() + (raw.len() / 65535 + 1) * 5 + 6);
    zlib.push(0x78);
    zlib.push(0x01);
    let mut off = 0usize;
    while off < raw.len() {
        let take = (raw.len() - off).min(65535);
        let is_final = off + take >= raw.len();
        zlib.push(u8::from(is_final));
        let len16 = take as u16;
        zlib.extend_from_slice(&len16.to_le_bytes());
        zlib.extend_from_slice(&(!len16).to_le_bytes());
        zlib.extend_from_slice(&raw[off..off + take]);
        off += take;
    }
    zlib.extend_from_slice(&adler32(&raw).to_be_bytes());

    let mut png = Vec::with_capacity(zlib.len() + 64);
    png.extend_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]);
    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&height.to_be_bytes());
    ihdr[8] = 8; // bit depth
    ihdr[9] = 6; // RGBA
    push_png_chunk(&mut png, b"IHDR", &ihdr);
    push_png_chunk(&mut png, b"IDAT", &zlib);
    push_png_chunk(&mut png, b"IEND", &[]);
    Some(png)
}

/// Encodes a top-down BGRA8 buffer into a standard 32bpp Windows BMP file (`BITMAPFILEHEADER` + `CF_DIB`).
pub fn encode_bgra_to_bmp(width: u32, height: u32, bgra: &[u8]) -> Option<Vec<u8>> {
    let dib = rustwin_vram::clipboard_io::encode_bgra_to_dib(width, height, bgra)?;
    let file_size = 14usize.checked_add(dib.len())?;
    let mut bmp = Vec::with_capacity(file_size);
    bmp.extend_from_slice(b"BM");
    bmp.extend_from_slice(&(file_size as u32).to_le_bytes());
    bmp.extend_from_slice(&0u32.to_le_bytes());
    bmp.extend_from_slice(&54u32.to_le_bytes()); // pixel offset = 14 + 40
    bmp.extend_from_slice(&dib);
    Some(bmp)
}

fn save_pin_image_dialog(owner: isize, width: u32, height: u32, bgra: &[u8]) {
    let mut file_buf = vec![0u16; 520];
    let default_name = to_wide_nul("rustwin-pin.png");
    let copy_len = default_name.len().min(file_buf.len());
    file_buf[..copy_len].copy_from_slice(&default_name[..copy_len]);

    let filter: Vec<u16> = OsStr::new("PNG Image (*.png)\0*.png\0Bitmap (*.bmp)\0*.bmp\0\0")
        .encode_wide()
        .collect();
    let title = to_wide_nul("Save Pinned Screenshot");
    let def_ext = to_wide_nul("png");

    let mut ofn: OpenFileNameW = unsafe { zeroed() };
    ofn.l_struct_size = size_of::<OpenFileNameW>() as u32;
    ofn.hwnd_owner = owner;
    ofn.lpstr_filter = filter.as_ptr();
    ofn.n_filter_index = 1;
    ofn.lpstr_file = file_buf.as_mut_ptr();
    ofn.n_max_file = file_buf.len() as u32;
    ofn.lpstr_title = title.as_ptr();
    ofn.flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
    ofn.lpstr_def_ext = def_ext.as_ptr();

    if unsafe { GetSaveFileNameW(&mut ofn) } == 0 {
        return;
    }
    let nul_pos = file_buf.iter().position(|&c| c == 0).unwrap_or(file_buf.len());
    let path = PathBuf::from(std::ffi::OsString::from_wide(&file_buf[..nul_pos]));
    if path.as_os_str().is_empty() {
        return;
    }
    let is_bmp = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("bmp"));
    let data = if is_bmp {
        encode_bgra_to_bmp(width, height, bgra)
    } else {
        encode_bgra_to_png(width, height, bgra)
    };
    let Some(bytes) = data else {
        let _ = push_osd_via_ipc("PIN", "Image encode failed", 0, "coral");
        return;
    };
    if save_bytes_atomic(&path, &bytes).is_ok() {
        let label = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "saved".into());
        let _ = push_osd_via_ipc("PIN SAVED", &label, 100, "green");
    } else {
        let _ = push_osd_via_ipc("PIN", "Save failed", 0, "coral");
    }
}

fn save_bytes_atomic(target: &Path, data: &[u8]) -> Result<(), String> {
    let parent = target.parent().ok_or_else(|| "missing parent".to_string())?;
    let name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "pin".into());
    let tmp = parent.join(format!(".{name}.{}.tmp", std::process::id()));
    {
        let mut f = File::create(&tmp).map_err(|e| e.to_string())?;
        f.write_all(data).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    if let Err(e) = std::fs::rename(&tmp, target) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.to_string());
    }
    Ok(())
}

// ============================================================================
// PIN WINDOW STATE & NON-ALIASING WNDPROC
// ============================================================================

struct PinState {
    src_w: u32,
    src_h: u32,
    bgra: Vec<u8>,
    zoom: f32,
    alpha: u8,
    dragging: bool,
    drag_start_cursor: Point,
    drag_start_win: Point,
    suppressed: bool,
}

impl PinState {
    fn zoomed_dims(&self) -> (i32, i32) {
        let w = ((self.src_w as f32) * self.zoom).round().max(24.0) as i32;
        let h = ((self.src_h as f32) * self.zoom).round().max(24.0) as i32;
        (w, h)
    }
}

fn paint_pin(hwnd: isize, st: &PinState) {
    unsafe {
        let mut ps: PaintStruct = zeroed();
        let hdc = BeginPaint(hwnd, &mut ps);
        if hdc == 0 {
            return;
        }
        let mut rc = Rect::default();
        let _ = GetClientRect(hwnd, &mut rc);
        let cw = (rc.right - rc.left).max(1);
        let ch = (rc.bottom - rc.top).max(1);

        let mem = CreateCompatibleDC(hdc);
        let bmp = CreateCompatibleBitmap(hdc, cw, ch);
        let old_bmp = SelectObject(mem, bmp);

        let bmi = BitmapInfo {
            bmi_header: BitmapInfoHeader {
                bi_size: size_of::<BitmapInfoHeader>() as u32,
                bi_width: st.src_w as i32,
                bi_height: -(st.src_h as i32),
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

        if cw == st.src_w as i32 && ch == st.src_h as i32 {
            let _ = SetDIBitsToDevice(
                mem,
                0,
                0,
                st.src_w,
                st.src_h,
                0,
                0,
                0,
                st.src_h,
                st.bgra.as_ptr().cast(),
                &bmi,
                DIB_RGB_COLORS,
            );
        } else {
            let _ = SetStretchBltMode(mem, HALFTONE);
            let _ = SetBrushOrgEx(mem, 0, 0, null_mut());
            let _ = StretchDIBits(
                mem,
                0,
                0,
                cw,
                ch,
                0,
                0,
                st.src_w as i32,
                st.src_h as i32,
                st.bgra.as_ptr().cast(),
                &bmi,
                DIB_RGB_COLORS,
                SRCCOPY,
            );
        }

        // Crisp 1px Solar Amber rim border
        let pen = CreatePen(PS_SOLID, 1, COL_RIM);
        let old_p = SelectObject(mem, pen);
        let old_b = SelectObject(mem, GetStockObject(NULL_BRUSH));
        let _ = Rectangle(mem, 0, 0, cw, ch);
        let _ = SelectObject(mem, old_b);
        let _ = SelectObject(mem, old_p);
        let _ = DeleteObject(pen);

        let _ = BitBlt(hdc, 0, 0, cw, ch, mem, 0, 0, SRCCOPY);
        let _ = SelectObject(mem, old_bmp);
        let _ = DeleteObject(bmp);
        let _ = DeleteDC(mem);
        let _ = EndPaint(hwnd, &ps);
    }
}

unsafe extern "system" fn pin_wnd_proc(
    hwnd: isize,
    msg: u32,
    wparam: usize,
    lparam: isize,
) -> isize {
    unsafe {
        let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const RefCell<PinState>;
        if ptr.is_null() {
            return DefWindowProcW(hwnd, msg, wparam, lparam);
        }
        let cell = &*ptr;
        match msg {
            WM_ERASEBKGND => 1,
            WM_MOUSEACTIVATE => MA_NOACTIVATE,
            WM_PAINT => {
                if let Ok(st) = cell.try_borrow() {
                    paint_pin(hwnd, &st);
                } else {
                    let mut ps: PaintStruct = zeroed();
                    let _ = BeginPaint(hwnd, &mut ps);
                    let _ = EndPaint(hwnd, &ps);
                }
                0
            }
            WM_LBUTTONDOWN => {
                let mut cur = Point::default();
                let mut wrc = Rect::default();
                let _ = GetCursorPos(&mut cur);
                let _ = GetWindowRect(hwnd, &mut wrc);
                if let Ok(mut st) = cell.try_borrow_mut() {
                    st.dragging = true;
                    st.drag_start_cursor = cur;
                    st.drag_start_win = Point {
                        x: wrc.left,
                        y: wrc.top,
                    };
                }
                let _ = SetCapture(hwnd);
                0
            }
            WM_MOUSEMOVE => {
                let target_pos = if let Ok(st) = cell.try_borrow() {
                    if st.dragging {
                        let mut cur = Point::default();
                        let _ = GetCursorPos(&mut cur);
                        Some((
                            st.drag_start_win.x + (cur.x - st.drag_start_cursor.x),
                            st.drag_start_win.y + (cur.y - st.drag_start_cursor.y),
                        ))
                    } else {
                        None
                    }
                } else {
                    None
                };
                if let Some((nx, ny)) = target_pos {
                    let _ = SetWindowPos(
                        hwnd,
                        0,
                        nx,
                        ny,
                        0,
                        0,
                        SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE,
                    );
                }
                0
            }
            WM_LBUTTONUP => {
                if let Ok(mut st) = cell.try_borrow_mut() {
                    st.dragging = false;
                }
                let _ = ReleaseCapture();
                0
            }
            WM_CAPTURECHANGED => {
                if let Ok(mut st) = cell.try_borrow_mut() {
                    st.dragging = false;
                }
                0
            }
            WM_LBUTTONDBLCLK => {
                let _ = ReleaseCapture();
                let _ = DestroyWindow(hwnd);
                0
            }
            WM_KEYDOWN => {
                if wparam == VK_ESCAPE {
                    let _ = DestroyWindow(hwnd);
                }
                0
            }
            WM_MOUSEWHEEL => {
                let delta = ((wparam >> 16) & 0xFFFF) as i16;
                let ctrl = (GetKeyState(VK_CONTROL) as u16 & 0x8000) != 0;
                if ctrl {
                    let new_alpha = if let Ok(mut st) = cell.try_borrow_mut() {
                        let step: i16 = if delta > 0 { 16 } else { -16 };
                        st.alpha = (st.alpha as i16 + step).clamp(64, 255) as u8;
                        Some(st.alpha)
                    } else {
                        None
                    };
                    if let Some(a) = new_alpha {
                        let _ = SetLayeredWindowAttributes(hwnd, 0, a, LWA_ALPHA);
                    }
                } else {
                    let mut wrc = Rect::default();
                    let _ = GetWindowRect(hwnd, &mut wrc);
                    let resize = if let Ok(mut st) = cell.try_borrow_mut() {
                        let step = if delta > 0 { 0.1f32 } else { -0.1f32 };
                        let next_zoom = (st.zoom + step).clamp(0.5, 3.0);
                        if (next_zoom - st.zoom).abs() > 0.001 {
                            st.zoom = next_zoom;
                            let (nw, nh) = st.zoomed_dims();
                            let old_w = wrc.right - wrc.left;
                            let old_h = wrc.bottom - wrc.top;
                            let nx = wrc.left + (old_w - nw) / 2;
                            let ny = wrc.top + (old_h - nh) / 2;
                            Some((nx, ny, nw, nh))
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    if let Some((nx, ny, nw, nh)) = resize {
                        let _ = SetWindowPos(
                            hwnd,
                            0,
                            nx,
                            ny,
                            nw,
                            nh,
                            SWP_NOZORDER | SWP_NOACTIVATE,
                        );
                        let _ = InvalidateRect(hwnd, null(), 0);
                    }
                }
                0
            }
            WM_RBUTTONUP => {
                let mut pt = Point::default();
                let _ = GetCursorPos(&mut pt);
                let ru = rustwin_vram::paths::is_ui_russian();
                let hmenu = CreatePopupMenu();
                if hmenu != 0 {
                    let m_copy = to_wide_nul(if ru { "Копировать изображение" } else { "Copy Image" });
                    let m_ocr = to_wide_nul(if ru { "Распознать текст (OCR)" } else { "Run OCR" });
                    let m_save = to_wide_nul(if ru { "Сохранить PNG / BMP…" } else { "Save PNG / BMP…" });
                    let m_close = to_wide_nul(if ru { "Закрыть (Esc / Двойной клик)" } else { "Close (Esc / Double-click)" });
                    let _ = AppendMenuW(hmenu, MF_STRING, CMD_COPY_IMAGE, m_copy.as_ptr());
                    let _ = AppendMenuW(hmenu, MF_STRING, CMD_RUN_OCR, m_ocr.as_ptr());
                    let _ = AppendMenuW(hmenu, MF_STRING, CMD_SAVE_FILE, m_save.as_ptr());
                    let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, null());
                    let _ = AppendMenuW(hmenu, MF_STRING, CMD_CLOSE, m_close.as_ptr());

                    // Per Win32 TrackPopupMenu spec: foreground briefly so outside clicks dismiss cleanly
                    let _ = SetForegroundWindow(hwnd);
                    let cmd = TrackPopupMenu(
                        hmenu,
                        TPM_RETURNCMD | TPM_RIGHTBUTTON,
                        pt.x,
                        pt.y,
                        0,
                        hwnd,
                        null(),
                    ) as usize;
                    let _ = DestroyMenu(hmenu);

                    // Clone image data out of RefCell BEFORE any clipboard / dialog / OCR Win32 calls!
                    match cmd {
                        CMD_COPY_IMAGE => {
                            let snap = cell
                                .try_borrow()
                                .ok()
                                .map(|st| (st.src_w, st.src_h, st.bgra.clone()));
                            if let Some((w, h, px)) = snap
                                && write_clipboard_bitmap_bgra(hwnd, w, h, &px)
                            {
                                let _ = push_osd_via_ipc("PIN", "Image copied", 100, "green");
                            }
                        }
                        CMD_RUN_OCR => {
                            let snap = cell
                                .try_borrow()
                                .ok()
                                .map(|st| (st.src_w, st.src_h, st.bgra.clone()));
                            if let Some((w, h, px)) = snap {
                                match ocr_bgra_pixels(&px, w, h, None) {
                                    Ok(out) => {
                                        let trimmed = out.text.trim();
                                        if trimmed.is_empty() {
                                            let _ = push_osd_via_ipc("OCR", "No text found", 0, "amber");
                                        } else {
                                            let _ = write_clipboard_text(hwnd, trimmed);
                                            let chars = trimmed.chars().count();
                                            let lines = trimmed.lines().count().max(1);
                                            // Privacy invariant: NEVER send raw OCR text to OSD!
                                            let _ = push_osd_via_ipc(
                                                "OCR",
                                                &format!("{chars} chars · {lines} lines ({} ms)", out.elapsed_ms),
                                                100,
                                                "green",
                                            );
                                        }
                                    }
                                    Err(_) => {
                                        let _ = push_osd_via_ipc("OCR", "Recognition error", 0, "coral");
                                    }
                                }
                            }
                        }
                        CMD_SAVE_FILE => {
                            let snap = cell
                                .try_borrow()
                                .ok()
                                .map(|st| (st.src_w, st.src_h, st.bgra.clone()));
                            if let Some((w, h, px)) = snap {
                                save_pin_image_dialog(hwnd, w, h, &px);
                            }
                        }
                        CMD_CLOSE => {
                            let _ = DestroyWindow(hwnd);
                        }
                        _ => {}
                    }
                }
                0
            }
            WM_TIMER if wparam == TIMER_SUPPRESS_CHECK => {
                let want_hide = should_suppress_pin(hwnd);
                let transition = if let Ok(mut st) = cell.try_borrow_mut() {
                    if want_hide != st.suppressed {
                        st.suppressed = want_hide;
                        Some(want_hide)
                    } else {
                        None
                    }
                } else {
                    None
                };
                match transition {
                    Some(true) => {
                        let _ = ShowWindow(hwnd, SW_HIDE);
                    }
                    Some(false) => {
                        let _ = ShowWindow(hwnd, SW_SHOWNOACTIVATE);
                        let _ = SetWindowPos(
                            hwnd,
                            HWND_TOPMOST,
                            0,
                            0,
                            0,
                            0,
                            SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
                        );
                    }
                    None => {}
                }
                0
            }
            WM_CLOSE => {
                let _ = DestroyWindow(hwnd);
                0
            }
            WM_DESTROY => {
                let _ = KillTimer(hwnd, TIMER_SUPPRESS_CHECK);
                PostQuitMessage(0);
                0
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }
}

/// Opens a floating topmost GDI pin window displaying a cropped top-down BGRA8 image
/// at `(screen_x, screen_y)` (or centered on the cursor monitor if `None`).
pub fn run_pin_window(
    width: u32,
    height: u32,
    bgra: Vec<u8>,
    origin: Option<(i32, i32)>,
) {
    let Some(expected) = (width as usize)
        .checked_mul(height as usize)
        .and_then(|n| n.checked_mul(4))
    else {
        return;
    };
    if expected == 0 || expected > MAX_PIN_BYTES || bgra.len() < expected {
        let _ = push_osd_via_ipc("PIN", "Image exceeds 128 MiB limit", 0, "coral");
        return;
    }

    let Some(_slot_guard) = PinSlotGuard::acquire() else {
        let _ = push_osd_via_ipc("PIN", "Max 4 active pins reached", 0, "amber");
        return;
    };

    unsafe {
        let _ = SetProcessDpiAwarenessContext(-4isize);
        let cls_w = to_wide_nul(WINDOW_CLASS);
        let hinst = GetModuleHandleW(null());
        let wc = WndClassExW {
            cb_size: size_of::<WndClassExW>() as u32,
            style: CS_HREDRAW | CS_VREDRAW | CS_DBLCLKS,
            lpfn_wnd_proc: pin_wnd_proc,
            cb_cls_extra: 0,
            cb_wnd_extra: 0,
            h_instance: hinst,
            h_icon: 0,
            h_cursor: LoadCursorW(0, IDC_SIZEALL as *const u16),
            hbr_background: 0,
            lpsz_menu_name: null(),
            lpsz_class_name: cls_w.as_ptr(),
            h_icon_sm: 0,
        };
        let _ = RegisterClassExW(&wc);

        let (x, y) = if let Some((ox, oy)) = origin {
            (ox, oy)
        } else {
            let mut pt = Point::default();
            let _ = GetCursorPos(&mut pt);
            let hmon = MonitorFromPoint(pt, MONITOR_DEFAULTTONEAREST);
            let mut mi: MonitorInfo = zeroed();
            mi.cb_size = size_of::<MonitorInfo>() as u32;
            let work = if hmon != 0 && GetMonitorInfoW(hmon, &mut mi) != 0 {
                mi.rc_work
            } else {
                Rect { left: 0, top: 0, right: 1920, bottom: 1080 }
            };
            let cx = work.left + ((work.right - work.left) - width as i32) / 2;
            let cy = work.top + ((work.bottom - work.top) - height as i32) / 2;
            (cx, cy)
        };

        let title_w = to_wide_nul("RustWin Pin");
        // Strictly WS_POPUP + WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_LAYERED
        // NEVER WS_EX_TRANSPARENT!
        let hwnd = CreateWindowExW(
            WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_LAYERED,
            cls_w.as_ptr(),
            title_w.as_ptr(),
            WS_POPUP,
            x,
            y,
            width as i32,
            height as i32,
            0,
            0,
            hinst,
            null(),
        );
        if hwnd == 0 {
            return;
        }

        let _ = SetLayeredWindowAttributes(hwnd, 0, 255, LWA_ALPHA);

        let raw_state = Box::into_raw(Box::new(RefCell::new(PinState {
            src_w: width,
            src_h: height,
            bgra,
            zoom: 1.0,
            alpha: 255,
            dragging: false,
            drag_start_cursor: Point::default(),
            drag_start_win: Point::default(),
            suppressed: false,
        })));
        let _ = SetWindowLongPtrW(hwnd, GWLP_USERDATA, raw_state as isize);

        let _ = SetWindowPos(
            hwnd,
            HWND_TOPMOST,
            x,
            y,
            width as i32,
            height as i32,
            SWP_NOACTIVATE | SWP_SHOWWINDOW,
        );
        let _ = UpdateWindow(hwnd);
        let _ = SetTimer(hwnd, TIMER_SUPPRESS_CHECK, SUPPRESS_POLL_MS, null());

        let mut msg: Msg = zeroed();
        while GetMessageW(&mut msg, 0, 0, 0) > 0 {
            let _ = TranslateMessage(&msg);
            let _ = DispatchMessageW(&msg);
        }

        let _ = SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        let _ = Box::from_raw(raw_state);
    }
}

/// Reads an image from the clipboard (`CF_DIBV5` / `CF_DIB`) and pins it centered on screen (`--pin-clip`).
pub fn run_pin_from_clipboard() {
    let Some((w, h, bgra)) = read_clipboard_bitmap_bgra(0) else {
        let _ = push_osd_via_ipc("PIN", "No image in clipboard", 0, "amber");
        return;
    };
    run_pin_window(w, h, bgra, None);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checked_crop_validates_bounds_and_cap() {
        let mut src = vec![0u8; 4 * 4 * 4];
        let idx = (2 * 4 + 1) * 4;
        src[idx..idx + 4].copy_from_slice(&[11, 22, 33, 255]);
        let (cw, ch, crop) = checked_crop_bgra(&src, 4, 4, 1, 2, 2, 2).expect("valid crop");
        assert_eq!((cw, ch), (2, 2));
        assert_eq!(&crop[0..4], &[11, 22, 33, 255]);

        // Overflow / empty / truncated rejected cleanly
        assert!(checked_crop_bgra(&src, 4, 4, 0, 0, 0, 2).is_none());
        assert!(checked_crop_bgra(&src[..4], 4, 4, 0, 0, 2, 2).is_none());
        assert!(checked_crop_bgra(&src, u32::MAX, u32::MAX, 0, 0, 2, 2).is_none());
    }

    #[test]
    fn png_and_bmp_encoders_produce_valid_headers_and_checksums() {
        let bgra = vec![
            10, 20, 30, 255,   40, 50, 60, 255,
            70, 80, 90, 255,   100, 110, 120, 255,
        ];
        let png = encode_bgra_to_png(2, 2, &bgra).expect("png encode");
        assert_eq!(&png[0..8], &[137, 80, 78, 71, 13, 10, 26, 10]);
        assert_eq!(&png[12..16], b"IHDR");
        assert!(png.windows(4).any(|w| w == b"IDAT"));
        assert_eq!(&png[png.len() - 8..png.len() - 4], b"IEND");
        // Verify CRC32 of IEND (empty payload -> known IEEE CRC32 0xAE426082)
        assert_eq!(&png[png.len() - 4..], &0xAE42_6082u32.to_be_bytes());

        let bmp = encode_bgra_to_bmp(2, 2, &bgra).expect("bmp encode");
        assert_eq!(&bmp[0..2], b"BM");
        assert_eq!(bmp.len(), 14 + 40 + 16);
    }

    #[test]
    fn win64_pin_struct_sizes_match_sdk() {
        assert_eq!(size_of::<MonitorInfo>(), 40);
        assert_eq!(size_of::<WndClassExW>(), 80);
    }
}
