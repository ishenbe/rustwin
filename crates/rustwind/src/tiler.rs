//! Pure-Rust Win32 Pixel-Exact Window Tiling & Snapping Engine (Stage A & Stage B).
//!
//! Uses `MonitorFromWindow` + `GetMonitorInfoW(rcWork)` (top of monitor is 100% free with
//! `rcWork.top == 0`, bottom respects the unified RustyFiles + `rustwin-bar` taskbar band) plus
//! `DwmGetWindowAttribute` (`DWMWA_EXTENDED_FRAME_BOUNDS`) to compensate for invisible Windows 11
//! DWM drop-shadow borders so tiled windows align cleanly with crisp 6 px Cosmic Carbon gaps.

use std::ffi::c_void;
use std::mem::{size_of, zeroed};

const GWL_STYLE: i32 = -16;
const WS_THICKFRAME: u32 = 0x0004_0000;
const WS_MAXIMIZE: u32 = 0x0100_0000;
const SW_MAXIMIZE: i32 = 3;
const SW_RESTORE: i32 = 9;
const MONITOR_DEFAULTTONEAREST: u32 = 2;
const DWMWA_EXTENDED_FRAME_BOUNDS: u32 = 9;
const SWP_NOZORDER: u32 = 0x0004;
const SWP_NOACTIVATE: u32 = 0x0010;
const GAP_PX: i32 = 6;

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rect {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

#[repr(C)]
struct MonitorInfo {
    cb_size: u32,
    rc_monitor: Rect,
    rc_work: Rect,
    dw_flags: u32,
}

#[link(name = "user32")]
unsafe extern "system" {
    fn GetForegroundWindow() -> isize;
    fn IsWindow(hWnd: isize) -> i32;
    fn IsIconic(hWnd: isize) -> i32;
    fn GetWindowLongW(hWnd: isize, nIndex: i32) -> i32;
    fn GetClassNameW(hWnd: isize, lpClassName: *mut u16, nMaxCount: i32) -> i32;
    fn GetWindowRect(hWnd: isize, lpRect: *mut Rect) -> i32;
    fn ShowWindow(hWnd: isize, nCmdShow: i32) -> i32;
    fn SetWindowPos(
        hWnd: isize,
        hWndInsertAfter: isize,
        x: i32,
        y: i32,
        cx: i32,
        cy: i32,
        uFlags: u32,
    ) -> i32;
    fn MonitorFromWindow(hwnd: isize, dwFlags: u32) -> isize;
    fn GetMonitorInfoW(hMonitor: isize, lpmi: *mut MonitorInfo) -> i32;
}

#[link(name = "dwmapi")]
unsafe extern "system" {
    fn DwmGetWindowAttribute(
        hwnd: isize,
        dwAttribute: u32,
        pvAttribute: *mut c_void,
        cbAttribute: u32,
    ) -> i32;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TileTarget {
    Left,
    Right,
    MaxToggle,
    Center,
    TopLeft,
    TopRight,
    BottomLeft,
    BottomRight,
}

/// Computes the target pixel rectangle inside `work` with `gap` spacing.
pub fn compute_tile_rect(work: Rect, target: TileTarget, gap: i32) -> Rect {
    let w = (work.right - work.left).max(320);
    let h = (work.bottom - work.top).max(240);
    let g = gap.clamp(0, 24);
    let half_w = (w - g * 3) / 2;
    let half_h = (h - g * 3) / 2;

    match target {
        TileTarget::Left => Rect {
            left: work.left + g,
            top: work.top + g,
            right: work.left + g + half_w,
            bottom: work.bottom - g,
        },
        TileTarget::Right => Rect {
            left: work.left + g * 2 + half_w,
            top: work.top + g,
            right: work.right - g,
            bottom: work.bottom - g,
        },
        TileTarget::Center => {
            let cw = ((w as f64) * 0.78).round() as i32;
            let ch = ((h as f64) * 0.84).round() as i32;
            let x0 = work.left + (w - cw) / 2;
            let y0 = work.top + (h - ch) / 2;
            Rect {
                left: x0,
                top: y0,
                right: x0 + cw,
                bottom: y0 + ch,
            }
        }
        TileTarget::TopLeft => Rect {
            left: work.left + g,
            top: work.top + g,
            right: work.left + g + half_w,
            bottom: work.top + g + half_h,
        },
        TileTarget::TopRight => Rect {
            left: work.left + g * 2 + half_w,
            top: work.top + g,
            right: work.right - g,
            bottom: work.top + g + half_h,
        },
        TileTarget::BottomLeft => Rect {
            left: work.left + g,
            top: work.top + g * 2 + half_h,
            right: work.left + g + half_w,
            bottom: work.bottom - g,
        },
        TileTarget::BottomRight => Rect {
            left: work.left + g * 2 + half_w,
            top: work.top + g * 2 + half_h,
            right: work.right - g,
            bottom: work.bottom - g,
        },
        TileTarget::MaxToggle => work,
    }
}

fn is_tileable_window(hwnd: isize) -> bool {
    if hwnd == 0 {
        return false;
    }
    unsafe {
        if IsWindow(hwnd) == 0 {
            return false;
        }
        let style = GetWindowLongW(hwnd, GWL_STYLE) as u32;
        if (style & WS_THICKFRAME) == 0 {
            return false;
        }
        let mut cls = [0u16; 64];
        let n = GetClassNameW(hwnd, cls.as_mut_ptr(), cls.len() as i32);
        if n > 0 {
            let name = String::from_utf16_lossy(&cls[..n as usize]);
            if matches!(
                name.as_str(),
                "Progman"
                    | "WorkerW"
                    | "Shell_TrayWnd"
                    | "RustWinBarRightClass"
        | "RustWinTopBarClass"
                    | "RustWinBarLeftClass"
                    | "RustWinPaletteClass"
            ) {
                return false;
            }
        }
        true
    }
}

/// Tiles the currently focused foreground window cleanly inside its monitor's work area.
pub fn tile_foreground(target: TileTarget) -> bool {
    unsafe {
        let hwnd = GetForegroundWindow();
        if !is_tileable_window(hwnd) {
            return false;
        }

        if target == TileTarget::MaxToggle {
            let style = GetWindowLongW(hwnd, GWL_STYLE) as u32;
            let cmd = if (style & WS_MAXIMIZE) != 0 {
                SW_RESTORE
            } else {
                SW_MAXIMIZE
            };
            let _ = ShowWindow(hwnd, cmd);
            return true;
        }

        // Restore maximized or minimized state first so SetWindowPos takes effect cleanly
        let style = GetWindowLongW(hwnd, GWL_STYLE) as u32;
        if (style & WS_MAXIMIZE) != 0 || IsIconic(hwnd) != 0 {
            let _ = ShowWindow(hwnd, SW_RESTORE);
        }

        let hmon = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
        if hmon == 0 {
            return false;
        }
        let mut mi: MonitorInfo = zeroed();
        mi.cb_size = size_of::<MonitorInfo>() as u32;
        if GetMonitorInfoW(hmon, &mut mi) == 0 {
            return false;
        }

        let desired = compute_tile_rect(mi.rc_work, target, GAP_PX);

        // Compensate for invisible Windows 11 DWM shadow borders (usually 7 px left/right/bottom)
        let mut win_rc: Rect = zeroed();
        let mut ext_rc: Rect = zeroed();
        let mut pad_l = 0;
        let mut pad_t = 0;
        let mut pad_r = 0;
        let mut pad_b = 0;
        if GetWindowRect(hwnd, &mut win_rc) != 0
            && DwmGetWindowAttribute(
                hwnd,
                DWMWA_EXTENDED_FRAME_BOUNDS,
                (&raw mut ext_rc).cast(),
                size_of::<Rect>() as u32,
            ) == 0
        {
            pad_l = (ext_rc.left - win_rc.left).clamp(0, 24);
            pad_t = (ext_rc.top - win_rc.top).clamp(0, 24);
            pad_r = (win_rc.right - ext_rc.right).clamp(0, 24);
            pad_b = (win_rc.bottom - ext_rc.bottom).clamp(0, 24);
        }

        let x = desired.left - pad_l;
        let y = desired.top - pad_t;
        let w = (desired.right - desired.left + pad_l + pad_r).max(200);
        let h = (desired.bottom - desired.top + pad_t + pad_b).max(160);
        SetWindowPos(hwnd, 0, x, y, w, h, SWP_NOZORDER | SWP_NOACTIVATE) != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_non_overlapping_halves_and_quadrants_with_zero_top_bar() {
        // 3840x2160 with 0px top bar (`work.top == 0`) and 83px unified bottom taskbar band
        let work = Rect { left: 0, top: 0, right: 3840, bottom: 2077 };
        let max_rc = compute_tile_rect(work, TileTarget::MaxToggle, 6);
        assert_eq!(max_rc.top, 0);
        assert_eq!(max_rc.bottom, 2077);
        assert_eq!(max_rc.left, 0);
        assert_eq!(max_rc.right, 3840);

        let l = compute_tile_rect(work, TileTarget::Left, 6);
        let r = compute_tile_rect(work, TileTarget::Right, 6);
        assert_eq!(l.top, 6);
        assert_eq!(l.bottom, 2071);
        assert!(l.right + 6 <= r.left);
        assert_eq!(r.right, 3834);

        let tl = compute_tile_rect(work, TileTarget::TopLeft, 6);
        let bl = compute_tile_rect(work, TileTarget::BottomLeft, 6);
        let tr = compute_tile_rect(work, TileTarget::TopRight, 6);
        let br = compute_tile_rect(work, TileTarget::BottomRight, 6);
        assert!(tl.bottom + 6 <= bl.top);
        assert!(tr.bottom + 6 <= br.top);
        assert!(tl.right + 6 <= tr.left);
        assert!(bl.right + 6 <= br.left);

        let c = compute_tile_rect(work, TileTarget::Center, 6);
        assert!(c.left > work.left && c.right < work.right);
        assert!(c.top > work.top && c.bottom < work.bottom);
    }

    #[test]
    fn monitor_info_win64_abi_size() {
        assert_eq!(size_of::<MonitorInfo>(), 40);
    }
}
