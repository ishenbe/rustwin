//! Safe, zero-dependency Win32 Clipboard I/O helper (`clipboard_io.rs`).
//!
//! Guarantees:
//! 1. Always pre-allocates and populates `GMEM_MOVEABLE` buffers BEFORE calling `EmptyClipboard()`
//!    so an allocation failure can NEVER leave the user's clipboard wiped.
//! 2. Always opens the clipboard with a real owner HWND (creating an ephemeral `HWND_MESSAGE`
//!    helper window via RAII if caller passes `0`), with bounded retry against transient locks.
//! 3. Automatically detects and preserves Windows password-manager / privacy exclusion markers
//!    (`ExcludeClipboardContentFromMonitorProcessing`, `Clipboard Viewer Ignore`,
//!    `CanIncludeInClipboardHistory = 0`, `CanUploadToCloudClipboard = 0`) fail-closed whenever
//!    rewriting clipboard text.
//! 4. Safely reads/writes `CF_DIB` / `CF_DIBV5` images into checked top-down BGRA8 buffers
//!    capped at `MAX_CLIP_IMAGE_BYTES` (128 MiB).

use std::ffi::{OsStr, c_void};
use std::os::windows::ffi::OsStrExt;
use std::ptr::null;
use std::thread;
use std::time::Duration;

const CF_DIB: u32 = 8;
const CF_UNICODETEXT: u32 = 13;
const CF_DIBV5: u32 = 17;
const GMEM_MOVEABLE: u32 = 0x0002;
const HWND_MESSAGE: isize = -3;

const BI_RGB: u32 = 0;
const BI_BITFIELDS: u32 = 3;

/// Hard memory ceiling (128 MiB) for decoded clipboard bitmaps to prevent OOM DoS.
pub const MAX_CLIP_IMAGE_BYTES: usize = 128 * 1024 * 1024;
const MAX_CLIP_DIM: u32 = 16_384;
const CLIP_RETRY_ATTEMPTS: usize = 10;
const CLIP_RETRY_DELAY_MS: u64 = 8;

#[link(name = "user32")]
unsafe extern "system" {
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
    fn DestroyWindow(hWnd: isize) -> i32;
    fn OpenClipboard(hWndNewOwner: isize) -> i32;
    fn CloseClipboard() -> i32;
    fn EmptyClipboard() -> i32;
    fn GetClipboardData(uFormat: u32) -> isize;
    fn SetClipboardData(uFormat: u32, hMem: isize) -> isize;
    fn IsClipboardFormatAvailable(format: u32) -> i32;
    fn RegisterClipboardFormatW(lpszFormat: *const u16) -> u32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GlobalAlloc(uFlags: u32, dwBytes: usize) -> isize;
    fn GlobalLock(hMem: isize) -> *mut c_void;
    fn GlobalUnlock(hMem: isize) -> i32;
    fn GlobalFree(hMem: isize) -> isize;
    fn GlobalSize(hMem: isize) -> usize;
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

/// RAII owner handle: uses caller's real HWND when non-zero, otherwise creates a zero-overhead
/// message-only (`HWND_MESSAGE`) owner window for the duration of the clipboard transaction.
struct ClipboardOwnerGuard {
    hwnd: isize,
    owned_temp: bool,
}

impl ClipboardOwnerGuard {
    fn acquire(owner: isize) -> Option<Self> {
        if owner != 0 {
            return Some(Self {
                hwnd: owner,
                owned_temp: false,
            });
        }
        let cls = to_wide_nul("STATIC");
        let title = to_wide_nul("RustWinClipOwner");
        // SAFETY: Standard built-in `"STATIC"` message-only window destroyed unconditionally on Drop.
        let hwnd = unsafe {
            CreateWindowExW(
                0,
                cls.as_ptr(),
                title.as_ptr(),
                0,
                0,
                0,
                0,
                0,
                HWND_MESSAGE,
                0,
                0,
                null(),
            )
        };
        if hwnd == 0 {
            None
        } else {
            Some(Self {
                hwnd,
                owned_temp: true,
            })
        }
    }
}

impl Drop for ClipboardOwnerGuard {
    fn drop(&mut self) {
        if self.owned_temp && self.hwnd != 0 {
            // SAFETY: Temporary helper window created by this guard.
            unsafe {
                let _ = DestroyWindow(self.hwnd);
            }
            self.hwnd = 0;
        }
    }
}

/// RAII guard for an open Win32 clipboard session (with bounded retry).
struct OpenClipboardGuard {
    _owner: ClipboardOwnerGuard,
}

impl OpenClipboardGuard {
    fn open(owner: isize) -> Option<Self> {
        let guard = ClipboardOwnerGuard::acquire(owner)?;
        for attempt in 0..CLIP_RETRY_ATTEMPTS {
            // SAFETY: `guard.hwnd` is a valid non-null HWND owned by this thread.
            if unsafe { OpenClipboard(guard.hwnd) } != 0 {
                return Some(Self { _owner: guard });
            }
            if attempt + 1 < CLIP_RETRY_ATTEMPTS {
                thread::sleep(Duration::from_millis(CLIP_RETRY_DELAY_MS));
            }
        }
        None
    }
}

impl Drop for OpenClipboardGuard {
    fn drop(&mut self) {
        // SAFETY: Only constructed after a matching successful `OpenClipboard`.
        unsafe {
            let _ = CloseClipboard();
        }
    }
}

/// RAII wrapper for a `GMEM_MOVEABLE` handle before ownership transfers to `SetClipboardData`.
struct GlobalMemGuard(isize);

impl GlobalMemGuard {
    fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let len = bytes.len().max(1);
        // SAFETY: Allocates moveable global memory and copies `bytes` while locked.
        unsafe {
            let h = GlobalAlloc(GMEM_MOVEABLE, len);
            if h == 0 {
                return None;
            }
            let ptr = GlobalLock(h).cast::<u8>();
            if ptr.is_null() {
                let _ = GlobalFree(h);
                return None;
            }
            if !bytes.is_empty() {
                std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, bytes.len());
            } else {
                *ptr = 0;
            }
            let _ = GlobalUnlock(h);
            Some(Self(h))
        }
    }

    fn from_u32(val: u32) -> Option<Self> {
        Self::from_bytes(&val.to_le_bytes())
    }

    /// Transfers ownership to the Win32 clipboard via `SetClipboardData`. If `SetClipboardData`
    /// fails, the memory remains owned by `self` and is freed automatically on Drop!
    fn commit(mut self, format: u32) -> bool {
        // SAFETY: Caller holds an open clipboard lock; `self.0` is a valid unlocked HGLOBAL.
        let ok = unsafe { SetClipboardData(format, self.0) != 0 };
        if ok {
            self.0 = 0; // Ownership transferred to Windows
        }
        ok
    }
}

impl Drop for GlobalMemGuard {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: Handle was never handed off to `SetClipboardData`.
            unsafe {
                let _ = GlobalFree(self.0);
            }
            self.0 = 0;
        }
    }
}

/// Password-manager / privacy clipboard exclusion markers detected on the clipboard.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ExclusionMarkers {
    pub exclude_monitor: bool,
    pub viewer_ignore: bool,
    pub block_history: bool,
    pub block_cloud: bool,
}

impl ExclusionMarkers {
    pub const ALL: Self = Self {
        exclude_monitor: true,
        viewer_ignore: true,
        block_history: true,
        block_cloud: true,
    };

    pub fn any(self) -> bool {
        self.exclude_monitor || self.viewer_ignore || self.block_history || self.block_cloud
    }
}

/// Fail-closed evaluator for Windows DWORD clipboard exclusion markers
/// (`CanIncludeInClipboardHistory`, `CanUploadToCloudClipboard`):
/// whenever the format is present on the clipboard, anything other than explicit `Some(1)`
/// (including `Some(0)`, `<4`-byte payloads, or a failed `GlobalLock` yielding `None`) is
/// treated as excluded (`true`).
pub fn is_dword_marker_excluded(format_available: bool, dword_value: Option<u32>) -> bool {
    format_available && dword_value != Some(1)
}

fn register_format(name: &str) -> u32 {
    let w = to_wide_nul(name);
    // SAFETY: NUL-terminated UTF-16 clipboard format name.
    unsafe { RegisterClipboardFormatW(w.as_ptr()) }
}

/// Reads an optional 4-byte DWORD value from an open clipboard format.
unsafe fn read_clipboard_dword_open(fmt: u32) -> Option<u32> {
    if fmt == 0 {
        return None;
    }
    unsafe {
        if IsClipboardFormatAvailable(fmt) == 0 {
            return None;
        }
        let h = GetClipboardData(fmt);
        if h == 0 || GlobalSize(h) < 4 {
            return None;
        }
        let ptr = GlobalLock(h).cast::<u8>();
        if ptr.is_null() {
            return None;
        }
        let slice = std::slice::from_raw_parts(ptr, 4);
        let val = u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]);
        let _ = GlobalUnlock(h);
        Some(val)
    }
}

/// Inspects the currently open clipboard for Windows password-manager exclusion markers
/// (strictly fail-closed for DWORD formats).
unsafe fn detect_exclusion_markers_open(
    fmt_exclude: u32,
    fmt_viewer_ignore: u32,
    fmt_history: u32,
    fmt_cloud: u32,
) -> ExclusionMarkers {
    unsafe {
        let is_avail = |fmt: u32| fmt != 0 && IsClipboardFormatAvailable(fmt) != 0;
        let exclude_monitor = is_avail(fmt_exclude);
        let viewer_ignore = is_avail(fmt_viewer_ignore);
        let history_avail = is_avail(fmt_history);
        let cloud_avail = is_avail(fmt_cloud);
        let block_history = is_dword_marker_excluded(
            history_avail,
            if history_avail {
                read_clipboard_dword_open(fmt_history)
            } else {
                None
            },
        );
        let block_cloud = is_dword_marker_excluded(
            cloud_avail,
            if cloud_avail {
                read_clipboard_dword_open(fmt_cloud)
            } else {
                None
            },
        );
        ExclusionMarkers {
            exclude_monitor,
            viewer_ignore,
            block_history,
            block_cloud,
        }
    }
}

/// Safely writes UTF-8 text to the Windows clipboard as `CF_UNICODETEXT`:
/// - Pre-allocates the UTF-16 `GMEM_MOVEABLE` buffer BEFORE calling `EmptyClipboard()`.
/// - Uses a real owner HWND (creating an ephemeral `HWND_MESSAGE` window when `owner == 0`) with retry.
/// - Automatically preserves existing password-manager exclusion markers fail-closed
///   (`ExcludeClipboardContentFromMonitorProcessing`, `Clipboard Viewer Ignore`,
///   `CanIncludeInClipboardHistory = 0`, `CanUploadToCloudClipboard = 0`).
pub fn write_clipboard_text(owner: isize, text: &str) -> bool {
    write_clipboard_text_impl(owner, text, false)
}

/// Safely writes sensitive text to the Windows clipboard while unconditionally applying all
/// Windows privacy / password-manager exclusion markers.
pub fn write_clipboard_text_sensitive(owner: isize, text: &str) -> bool {
    write_clipboard_text_impl(owner, text, true)
}

fn write_clipboard_text_impl(owner: isize, text: &str, force_exclude: bool) -> bool {
    let wide = to_wide_nul(text);
    let byte_len = match wide.len().checked_mul(2) {
        Some(n) => n,
        None => return false,
    };
    let mut raw = Vec::with_capacity(byte_len);
    for unit in &wide {
        raw.extend_from_slice(&unit.to_le_bytes());
    }

    // Step 1: Preallocate text HGLOBAL BEFORE touching/emptying clipboard!
    let Some(text_mem) = GlobalMemGuard::from_bytes(&raw) else {
        return false;
    };

    let fmt_exclude = register_format("ExcludeClipboardContentFromMonitorProcessing");
    let fmt_viewer_ignore = register_format("Clipboard Viewer Ignore");
    let fmt_history = register_format("CanIncludeInClipboardHistory");
    let fmt_cloud = register_format("CanUploadToCloudClipboard");

    // Step 2: Open clipboard with real owner HWND + bounded retry
    let Some(_clip) = OpenClipboardGuard::open(owner) else {
        return false;
    };

    // Step 3: Inspect existing password-manager markers BEFORE EmptyClipboard() (fail-closed)
    let markers = if force_exclude {
        ExclusionMarkers::ALL
    } else {
        // SAFETY: Clipboard is currently open on this thread.
        unsafe {
            detect_exclusion_markers_open(fmt_exclude, fmt_viewer_ignore, fmt_history, fmt_cloud)
        }
    };

    // Step 4: Preallocate marker handles BEFORE EmptyClipboard() so we NEVER wipe on OOM!
    let exclude_mem = if markers.exclude_monitor && fmt_exclude != 0 {
        match GlobalMemGuard::from_u32(1) {
            Some(m) => Some(m),
            None => return false,
        }
    } else {
        None
    };
    let viewer_ignore_mem = if markers.viewer_ignore && fmt_viewer_ignore != 0 {
        match GlobalMemGuard::from_u32(1) {
            Some(m) => Some(m),
            None => return false,
        }
    } else {
        None
    };
    let history_mem = if markers.block_history && fmt_history != 0 {
        match GlobalMemGuard::from_u32(0) {
            Some(m) => Some(m),
            None => return false,
        }
    } else {
        None
    };
    let cloud_mem = if markers.block_cloud && fmt_cloud != 0 {
        match GlobalMemGuard::from_u32(0) {
            Some(m) => Some(m),
            None => return false,
        }
    } else {
        None
    };

    // Step 5: Now atomically replace clipboard content
    // SAFETY: Clipboard is open with a valid non-null owner HWND.
    if unsafe { EmptyClipboard() } == 0 {
        return false;
    }
    if !text_mem.commit(CF_UNICODETEXT) {
        return false;
    }
    if let Some(m) = exclude_mem {
        let _ = m.commit(fmt_exclude);
    }
    if let Some(m) = viewer_ignore_mem {
        let _ = m.commit(fmt_viewer_ignore);
    }
    if let Some(m) = history_mem {
        let _ = m.commit(fmt_history);
    }
    if let Some(m) = cloud_mem {
        let _ = m.commit(fmt_cloud);
    }
    true
}

/// Safely reads `CF_UNICODETEXT` from the clipboard up to `max_chars` UTF-16 code units.
pub fn read_clipboard_text(owner: isize, max_chars: usize) -> Option<String> {
    let cap = max_chars.clamp(1, 1024 * 1024);
    let _clip = OpenClipboardGuard::open(owner)?;
    // SAFETY: Clipboard is open; memory is locked, copied to owned String, and unlocked before close.
    unsafe {
        let hmem = GetClipboardData(CF_UNICODETEXT);
        if hmem == 0 {
            return None;
        }
        let max_units = (GlobalSize(hmem) / 2).min(cap);
        if max_units == 0 {
            return None;
        }
        let ptr = GlobalLock(hmem).cast::<u16>();
        if ptr.is_null() {
            return None;
        }
        let mut len = 0usize;
        while len < max_units && *ptr.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(ptr, len);
        let text = String::from_utf16_lossy(slice);
        let _ = GlobalUnlock(hmem);
        Some(text)
    }
}

/// Reads a clipboard bitmap (`CF_DIBV5` or `CF_DIB`) safely into a top-down BGRA8 pixel buffer
/// `(width, height, bgra)`, enforcing strict bounds checking (`<= 128 MiB`, `<= 16384 px`).
pub fn read_clipboard_bitmap_bgra(owner: isize) -> Option<(u32, u32, Vec<u8>)> {
    let _clip = OpenClipboardGuard::open(owner)?;
    // SAFETY: Clipboard is open; `CF_DIBV5` / `CF_DIB` global memory is copied cleanly while locked.
    let raw = unsafe {
        let hmem = {
            let h5 = GetClipboardData(CF_DIBV5);
            if h5 != 0 {
                h5
            } else {
                GetClipboardData(CF_DIB)
            }
        };
        if hmem == 0 {
            return None;
        }
        let sz = GlobalSize(hmem);
        if !(40..=MAX_CLIP_IMAGE_BYTES + 4096).contains(&sz) {
            return None;
        }
        let ptr = GlobalLock(hmem).cast::<u8>();
        if ptr.is_null() {
            return None;
        }
        let slice = std::slice::from_raw_parts(ptr, sz);
        let buf = slice.to_vec();
        let _ = GlobalUnlock(hmem);
        buf
    };
    decode_dib_to_bgra(&raw)
}

/// Writes a top-down BGRA8 image to the clipboard as `CF_DIB` (preallocated BEFORE `EmptyClipboard`).
pub fn write_clipboard_bitmap_bgra(owner: isize, width: u32, height: u32, bgra: &[u8]) -> bool {
    let Some(dib) = encode_bgra_to_dib(width, height, bgra) else {
        return false;
    };
    let Some(mem) = GlobalMemGuard::from_bytes(&dib) else {
        return false;
    };
    let Some(_clip) = OpenClipboardGuard::open(owner) else {
        return false;
    };
    // SAFETY: Clipboard is open with a real owner HWND.
    if unsafe { EmptyClipboard() } == 0 {
        return false;
    }
    mem.commit(CF_DIB)
}

fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    let s = buf.get(off..off + 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let s = buf.get(off..off + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_i32_le(buf: &[u8], off: usize) -> Option<i32> {
    let s = buf.get(off..off + 4)?;
    Some(i32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn extract_masked_channel(px: u32, mask: u32) -> u8 {
    if mask == 0 {
        return 0;
    }
    let shift = mask.trailing_zeros();
    let shifted = (px & mask) >> shift;
    let bits = (mask >> shift).trailing_ones();
    if bits == 0 {
        return 0;
    }
    if bits == 8 {
        return (shifted & 0xFF) as u8;
    }
    let max_val = (1u64 << bits) - 1;
    (((shifted as u64) * 255 + (max_val / 2)) / max_val).min(255) as u8
}

/// Decodes raw `CF_DIB` or `CF_DIBV5` bytes (24bpp or 32bpp, `BI_RGB` or `BI_BITFIELDS`,
/// bottom-up or top-down) into a checked top-down BGRA8 buffer `(width, height, bgra)`.
pub fn decode_dib_to_bgra(dib: &[u8]) -> Option<(u32, u32, Vec<u8>)> {
    if dib.len() < 40 {
        return None;
    }
    let bi_size = read_u32_le(dib, 0)? as usize;
    if bi_size < 40 || bi_size > dib.len() {
        return None;
    }
    let bi_width = read_i32_le(dib, 4)?;
    let bi_height = read_i32_le(dib, 8)?;
    let bi_planes = read_u16_le(dib, 12)?;
    let bi_bit_count = read_u16_le(dib, 14)?;
    let bi_compression = read_u32_le(dib, 16)?;
    let bi_clr_used = read_u32_le(dib, 32)?;

    if bi_width <= 0 || bi_height == 0 || bi_planes != 1 {
        return None;
    }
    let width = bi_width as u32;
    let top_down = bi_height < 0;
    let height = bi_height.unsigned_abs();
    if width > MAX_CLIP_DIM || height > MAX_CLIP_DIM {
        return None;
    }
    let out_bytes = (width as usize)
        .checked_mul(height as usize)?
        .checked_mul(4)?;
    if out_bytes == 0 || out_bytes > MAX_CLIP_IMAGE_BYTES {
        return None;
    }

    if !matches!(bi_bit_count, 24 | 32) {
        return None;
    }
    if bi_compression != BI_RGB && !(bi_compression == BI_BITFIELDS && bi_bit_count == 32) {
        return None;
    }

    // Locate pixel array offset and optional bitfield masks
    let (pixel_offset, masks) = if bi_compression == BI_BITFIELDS {
        let r_mask = read_u32_le(dib, 40)?;
        let g_mask = read_u32_le(dib, 44)?;
        let b_mask = read_u32_le(dib, 48)?;
        let a_mask = if bi_size >= 56 {
            read_u32_le(dib, 52).unwrap_or(0)
        } else {
            0
        };
        let off = if bi_size == 40 {
            40usize.checked_add(12)?
        } else {
            bi_size
        };
        (off, Some((r_mask, g_mask, b_mask, a_mask)))
    } else {
        let pal_bytes = if bi_clr_used <= 256 {
            (bi_clr_used as usize).checked_mul(4)?
        } else {
            return None;
        };
        (bi_size.checked_add(pal_bytes)?, None)
    };

    let src_stride = match bi_bit_count {
        32 => (width as usize).checked_mul(4)?,
        24 => (width as usize)
            .checked_mul(3)?
            .checked_add(3)?
            & !3usize,
        _ => return None,
    };
    let required_src = src_stride.checked_mul(height as usize)?;
    let pixel_end = pixel_offset.checked_add(required_src)?;
    if pixel_end > dib.len() {
        return None;
    }

    let pixels = &dib[pixel_offset..pixel_end];
    let mut out = vec![0u8; out_bytes];
    let dst_stride = (width as usize) * 4;
    let mut any_nonzero_alpha = false;

    for dst_y in 0..height as usize {
        let src_y = if top_down {
            dst_y
        } else {
            (height as usize - 1) - dst_y
        };
        let src_row = &pixels[src_y * src_stride..(src_y + 1) * src_stride];
        let dst_row = &mut out[dst_y * dst_stride..(dst_y + 1) * dst_stride];

        match (bi_bit_count, masks) {
            (32, None) => {
                dst_row.copy_from_slice(&src_row[..dst_stride]);
                if !any_nonzero_alpha {
                    for px in dst_row.as_chunks::<4>().0 {
                        if px[3] != 0 {
                            any_nonzero_alpha = true;
                            break;
                        }
                    }
                }
            }
            (32, Some((rm, gm, bm, am))) => {
                for x in 0..width as usize {
                    let s = x * 4;
                    let word = u32::from_le_bytes([
                        src_row[s],
                        src_row[s + 1],
                        src_row[s + 2],
                        src_row[s + 3],
                    ]);
                    let r = extract_masked_channel(word, rm);
                    let g = extract_masked_channel(word, gm);
                    let b = extract_masked_channel(word, bm);
                    let a = if am != 0 {
                        let av = extract_masked_channel(word, am);
                        if av != 0 {
                            any_nonzero_alpha = true;
                        }
                        av
                    } else {
                        255
                    };
                    dst_row[s] = b;
                    dst_row[s + 1] = g;
                    dst_row[s + 2] = r;
                    dst_row[s + 3] = a;
                }
                if am == 0 {
                    any_nonzero_alpha = true;
                }
            }
            (24, _) => {
                for x in 0..width as usize {
                    let s = x * 3;
                    let d = x * 4;
                    dst_row[d] = src_row[s];
                    dst_row[d + 1] = src_row[s + 1];
                    dst_row[d + 2] = src_row[s + 2];
                    dst_row[d + 3] = 255;
                }
                any_nonzero_alpha = true;
            }
            _ => return None,
        }
    }

    // Standard Win32 GDI/PrintScreen 32bpp BI_RGB DIBs leave the unused 4th byte as 0; normalize
    // to fully opaque alpha = 255 when no non-zero alpha channel exists.
    if !any_nonzero_alpha {
        for px in out.as_chunks_mut::<4>().0 {
            px[3] = 255;
        }
    }

    Some((width, height, out))
}

/// Encodes a top-down BGRA8 image into a standard bottom-up 32bpp `CF_DIB` byte buffer.
pub fn encode_bgra_to_dib(width: u32, height: u32, bgra: &[u8]) -> Option<Vec<u8>> {
    if width == 0 || height == 0 || width > MAX_CLIP_DIM || height > MAX_CLIP_DIM {
        return None;
    }
    let pixel_bytes = (width as usize)
        .checked_mul(height as usize)?
        .checked_mul(4)?;
    if pixel_bytes > MAX_CLIP_IMAGE_BYTES || bgra.len() < pixel_bytes {
        return None;
    }
    let total = 40usize.checked_add(pixel_bytes)?;
    let mut out = Vec::with_capacity(total);
    // BITMAPINFOHEADER (40 bytes), positive biHeight => bottom-up DIB for maximum app compat
    out.extend_from_slice(&40u32.to_le_bytes()); // biSize
    out.extend_from_slice(&(width as i32).to_le_bytes()); // biWidth
    out.extend_from_slice(&(height as i32).to_le_bytes()); // biHeight (bottom-up)
    out.extend_from_slice(&1u16.to_le_bytes()); // biPlanes
    out.extend_from_slice(&32u16.to_le_bytes()); // biBitCount
    out.extend_from_slice(&BI_RGB.to_le_bytes()); // biCompression
    out.extend_from_slice(&(pixel_bytes as u32).to_le_bytes()); // biSizeImage
    out.extend_from_slice(&0i32.to_le_bytes()); // biXPelsPerMeter
    out.extend_from_slice(&0i32.to_le_bytes()); // biYPelsPerMeter
    out.extend_from_slice(&0u32.to_le_bytes()); // biClrUsed
    out.extend_from_slice(&0u32.to_le_bytes()); // biClrImportant

    let stride = (width as usize) * 4;
    for y in (0..height as usize).rev() {
        out.extend_from_slice(&bgra[y * stride..(y + 1) * stride]);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dib_32bpp_roundtrip_flips_bottom_up_to_top_down() {
        // 2x2 top-down BGRA: row 0 = red, green; row 1 = blue, white
        let src: Vec<u8> = vec![
            0, 0, 255, 255,   0, 255, 0, 255,
            255, 0, 0, 255,   255, 255, 255, 255,
        ];
        let dib = encode_bgra_to_dib(2, 2, &src).expect("encode dib");
        assert_eq!(dib.len(), 40 + 16);
        let (w, h, decoded) = decode_dib_to_bgra(&dib).expect("decode dib");
        assert_eq!((w, h), (2, 2));
        assert_eq!(decoded, src);
    }

    #[test]
    fn dib_24bpp_padded_stride_decodes_cleanly() {
        // 1x2 bottom-up 24bpp DIB: row stride = 4 bytes (3 bytes BGR + 1 pad byte)
        let mut dib = Vec::new();
        dib.extend_from_slice(&40u32.to_le_bytes());
        dib.extend_from_slice(&1i32.to_le_bytes());
        dib.extend_from_slice(&2i32.to_le_bytes());
        dib.extend_from_slice(&1u16.to_le_bytes());
        dib.extend_from_slice(&24u16.to_le_bytes());
        dib.extend_from_slice(&BI_RGB.to_le_bytes());
        dib.extend_from_slice(&8u32.to_le_bytes());
        dib.extend_from_slice(&[0u8; 16]);
        // Bottom row (y=1): B=10, G=20, R=30, pad=0
        dib.extend_from_slice(&[10, 20, 30, 0]);
        // Top row (y=0): B=40, G=50, R=60, pad=0
        dib.extend_from_slice(&[40, 50, 60, 0]);

        let (w, h, out) = decode_dib_to_bgra(&dib).expect("decode 24bpp");
        assert_eq!((w, h), (1, 2));
        assert_eq!(out, vec![40, 50, 60, 255, 10, 20, 30, 255]);
    }

    #[test]
    fn dibv5_bitfields_decodes_custom_channel_order() {
        // 1x1 top-down BITMAPV5HEADER (124 bytes) with RGBA byte order via BI_BITFIELDS
        let mut dib = vec![0u8; 124 + 4];
        dib[0..4].copy_from_slice(&124u32.to_le_bytes());
        dib[4..8].copy_from_slice(&1i32.to_le_bytes());
        dib[8..12].copy_from_slice(&(-1i32).to_le_bytes());
        dib[12..14].copy_from_slice(&1u16.to_le_bytes());
        dib[14..16].copy_from_slice(&32u16.to_le_bytes());
        dib[16..20].copy_from_slice(&BI_BITFIELDS.to_le_bytes());
        // Masks at 40..56: R=0x000000FF, G=0x0000FF00, B=0x00FF0000, A=0xFF000000
        dib[40..44].copy_from_slice(&0x0000_00FFu32.to_le_bytes());
        dib[44..48].copy_from_slice(&0x0000_FF00u32.to_le_bytes());
        dib[48..52].copy_from_slice(&0x00FF_0000u32.to_le_bytes());
        dib[52..56].copy_from_slice(&0xFF00_0000u32.to_le_bytes());
        // Pixel: R=0x11, G=0x22, B=0x33, A=0xFE
        dib[124..128].copy_from_slice(&[0x11, 0x22, 0x33, 0xFE]);

        let (w, h, out) = decode_dib_to_bgra(&dib).expect("decode dibv5");
        assert_eq!((w, h), (1, 1));
        assert_eq!(out, vec![0x33, 0x22, 0x11, 0xFE]); // BGRA
    }

    #[test]
    fn dib_decoder_rejects_truncated_and_oversized_inputs() {
        assert!(decode_dib_to_bgra(&[]).is_none());
        assert!(decode_dib_to_bgra(&[0u8; 39]).is_none());

        // Huge dimensions exceeding 128 MiB cap
        let mut huge = vec![0u8; 40];
        huge[0..4].copy_from_slice(&40u32.to_le_bytes());
        huge[4..8].copy_from_slice(&16000i32.to_le_bytes());
        huge[8..12].copy_from_slice(&16000i32.to_le_bytes());
        huge[12..14].copy_from_slice(&1u16.to_le_bytes());
        huge[14..16].copy_from_slice(&32u16.to_le_bytes());
        assert!(decode_dib_to_bgra(&huge).is_none());
    }

    #[test]
    fn ephemeral_owner_window_creates_and_destroys_cleanly() {
        let g = ClipboardOwnerGuard::acquire(0).expect("message-only owner window");
        assert_ne!(g.hwnd, 0);
        assert!(g.owned_temp);
        drop(g);
    }

    #[test]
    fn exclusion_marker_registration_and_viewer_ignore_succeed() {
        assert_ne!(register_format("ExcludeClipboardContentFromMonitorProcessing"), 0);
        assert_ne!(register_format("Clipboard Viewer Ignore"), 0);
        assert_ne!(register_format("CanIncludeInClipboardHistory"), 0);
        assert_ne!(register_format("CanUploadToCloudClipboard"), 0);

        const {
            assert!(ExclusionMarkers::ALL.viewer_ignore);
        }
        assert!(ExclusionMarkers::ALL.any());
        let viewer_only = ExclusionMarkers {
            viewer_ignore: true,
            ..Default::default()
        };
        assert!(viewer_only.any());
        assert!(!ExclusionMarkers::default().any());
    }

    #[test]
    fn dword_exclusion_marker_fails_closed_on_missing_or_short_payload() {
        // Format not present on clipboard -> not excluded
        assert!(!is_dword_marker_excluded(false, None));
        assert!(!is_dword_marker_excluded(false, Some(0)));
        assert!(!is_dword_marker_excluded(false, Some(1)));

        // Format present with explicit allow (1) -> not excluded
        assert!(!is_dword_marker_excluded(true, Some(1)));

        // Format present with explicit deny (0), unreadable (<4-byte / failed GlobalLock -> None),
        // or unexpected non-1 value -> MUST fail closed (excluded = true)!
        assert!(is_dword_marker_excluded(true, Some(0)));
        assert!(is_dword_marker_excluded(true, None));
        assert!(is_dword_marker_excluded(true, Some(2)));
    }
}
