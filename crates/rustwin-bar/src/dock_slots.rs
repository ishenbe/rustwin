//! Dynamic Bottom Taskbar Gap Discovery for Cooperative `rustyfiles` + `rustwin-bar` Integration.
//!
//! Scans visible bottom-band `rustyfiles.exe` dock islands (`Left`, `Middle App Dock`, `Right Tray/Clock`)
//! and computes two collision-free horizontal slots inside the already-reserved bottom taskbar band:
//! - `left_slot`:  between Left Island and Middle App Dock (`Ishenbe · Desk 1..6 · ОКНА · AI`)
//! - `right_slot`: between Middle App Dock and Right Tray/Clock (`RTX VRAM · ТИХО/УВЕД · ПУЛЬТ`)
//!
//! Leaves the TOP of the screen 100% free (`WorkingArea.top == 0`).

use std::collections::HashMap;
use std::ffi::c_void;
use std::mem::zeroed;

const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
const SM_CXSCREEN: i32 = 0;
const SM_CYSCREEN: i32 = 1;
const SPI_GETWORKAREA: u32 = 0x0030;

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotRect {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

impl SlotRect {
    pub fn width(self) -> i32 {
        (self.right - self.left).max(0)
    }
    pub fn height(self) -> i32 {
        (self.bottom - self.top).max(0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BottomDockLayout {
    pub screen_w: i32,
    pub screen_h: i32,
    pub work_bottom: i32,
    pub left_slot: Option<SlotRect>,
    pub right_slot: Option<SlotRect>,
    pub dock_detected: bool,
    pub dock_visible: bool,
}

#[link(name = "user32")]
unsafe extern "system" {
    fn GetSystemMetrics(nIndex: i32) -> i32;
    fn SystemParametersInfoW(uiAction: u32, uiParam: u32, pvParam: *mut c_void, fWinIni: u32) -> i32;
    fn EnumWindows(
        lpEnumFunc: unsafe extern "system" fn(isize, isize) -> i32,
        lParam: isize,
    ) -> i32;
    fn IsWindowVisible(hWnd: isize) -> i32;
    fn GetWindowRect(hWnd: isize, lpRect: *mut SlotRect) -> i32;
    fn GetWindowThreadProcessId(hWnd: isize, lpdwProcessId: *mut u32) -> u32;
    fn GetClassNameW(hWnd: isize, lpClassName: *mut u16, nMaxCount: i32) -> i32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn OpenProcess(dwDesiredAccess: u32, bInheritHandle: i32, dwProcessId: u32) -> isize;
    fn CloseHandle(hObject: isize) -> i32;
    fn QueryFullProcessImageNameW(
        hProcess: isize,
        dwFlags: u32,
        lpExeName: *mut u16,
        lpdwSize: *mut u32,
    ) -> i32;
}

fn is_rustyfiles_pid(pid: u32) -> bool {
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h == 0 {
            return false;
        }
        let mut buf = [0u16; 512];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len);
        let _ = CloseHandle(h);
        if ok == 0 || len == 0 {
            return false;
        }
        let s = String::from_utf16_lossy(&buf[..len as usize]);
        s.rsplit(['\\', '/'])
            .next()
            .is_some_and(|n| n.eq_ignore_ascii_case("rustyfiles.exe"))
    }
}

/// Pure slot solver given screen dimensions, full workarea `work` (`SPI_GETWORKAREA` / `rc_work`),
/// DPI, and `(rect, visible)` bottom dock islands.
/// In Stage A (no `rustyfiles` dock detected), floating topmost wings stay hidden by default
/// (`stage_a_floating_wings = false`) so Explorer's taskbar and bottom app status bars are never overlapped.
pub fn solve_bottom_slots(
    sw: i32,
    sh: i32,
    work: SlotRect,
    dpi: i32,
    islands: &[(SlotRect, bool)],
    stage_a_floating_wings: bool,
) -> BottomDockLayout {
    let sc = |px: i32| (px * dpi.max(96) + 48) / 96;
    let work_left = work.left.clamp(0, sw);
    let work_right = work.right.clamp(work_left, sw);
    let work_top = work.top.clamp(0, sh);
    let work_bottom = work.bottom.clamp(work_top, sh);
    let work_w = (work_right - work_left).max(0);
    // Win10 allows Explorer's taskbar on Left, Right, or Top edges (leaving work.bottom == sh).
    let taskbar_non_bottom =
        work_bottom >= sh - sc(4) && (work_top > 0 || work_left > 0 || work_right < sw);

    let dock_band_top = if work_bottom > sh / 2 && work_bottom < sh - sc(24) {
        work_bottom
    } else {
        sh - sc(46)
    };
    let effective_work_bottom = if taskbar_non_bottom {
        work_bottom
    } else {
        dock_band_top
    };
    let band_h = (sh - dock_band_top).max(sc(34));
    // Start 1px below `dock_band_top` so rustyfiles's continuous 1px top hairline runs unbroken across all 3840px.
    let full_wing_top = (dock_band_top + 1).min(sh.saturating_sub(1));
    let full_wing_bot = sh;
    let fb_wing_h = if taskbar_non_bottom {
        sc(38)
    } else {
        sc(38).min(band_h - sc(6)).max(sc(28))
    };
    let gap = sc(2);

    // Classify islands sitting inside the bottom strip (ignoring full-screen desktop host & 1px corner patches)
    let mut left_end = 0i32;
    let mut right_start = sw;
    let mut mid: Option<(SlotRect, bool)> = None;
    let mut any_island_visible = false;

    for &(r, vis) in islands {
        let w = r.width();
        let h = r.height();
        if w < sc(40) || w > sw - sc(120) || h < sc(20) || h > sc(220) || r.bottom < sh - sc(16) {
            continue;
        }
        if vis {
            any_island_visible = true;
        }
        if r.left <= sc(24) && r.right < sw / 2 {
            left_end = left_end.max(r.right);
        } else if r.right >= sw - sc(24) && r.left > sw / 2 {
            right_start = right_start.min(r.left);
        } else if mid.is_none_or(|(cur, _)| w > cur.width()) {
            mid = Some((r, vis));
        }
    }

    if let Some((m, mid_vis)) = mid {
        let dock_visible = mid_vis || any_island_visible;
        if !dock_visible {
            return BottomDockLayout {
                screen_w: sw,
                screen_h: sh,
                work_bottom: dock_band_top,
                left_slot: None,
                right_slot: None,
                dock_detected: true,
                dock_visible: false,
            };
        }
        let min_wing_w = sc(120);
        let l0 = left_end + gap;
        let l1 = m.left - gap;
        let left_slot = (l1 - l0 >= min_wing_w).then_some(SlotRect {
            left: l0,
            top: full_wing_top,
            right: l1,
            bottom: full_wing_bot,
        });

        let r0 = m.right + gap;
        let r1 = right_start - gap;
        let right_slot = (r1 - r0 >= min_wing_w).then_some(SlotRect {
            left: r0,
            top: full_wing_top,
            right: r1,
            bottom: full_wing_bot,
        });

        return BottomDockLayout {
            screen_w: sw,
            screen_h: sh,
            work_bottom: dock_band_top,
            left_slot,
            right_slot,
            dock_detected: true,
            dock_visible: true,
        };
    }

    // Stage A (Explorer taskbar): stay completely non-intrusive unless user opts into floating wings!
    // Quick Settings (`Ctrl+Alt+Q` / `Win+Alt+Q`), Floating OSD, and Active Border keep working 100%.
    if !stage_a_floating_wings {
        return BottomDockLayout {
            screen_w: sw,
            screen_h: sh,
            work_bottom: effective_work_bottom,
            left_slot: None,
            right_slot: None,
            dock_detected: false,
            dock_visible: false,
        };
    }

    // Opt-in Stage A floating wings: compact pills anchored strictly inside `rc_work` so Win10
    // Left, Right, and Top taskbars are never overlapped and Top-taskbar mode leaves no phantom bottom gap.
    let fb_bot = (effective_work_bottom - sc(6)).max(work_top + fb_wing_h + sc(6));
    let fb_top = fb_bot - fb_wing_h;
    let margin = sc(12);
    let avail_w = (work_w - margin * 2).max(0);
    let left_w = sc(316).min(avail_w / 2).min(work_w / 3);
    let right_w = sc(250).min(avail_w / 2).min(work_w / 3);
    let left_slot = (left_w >= sc(80)).then_some(SlotRect {
        left: work_left + margin,
        top: fb_top,
        right: work_left + margin + left_w,
        bottom: fb_bot,
    });
    let right_slot = (right_w >= sc(80)).then_some(SlotRect {
        left: work_right - margin - right_w,
        top: fb_top,
        right: work_right - margin,
        bottom: fb_bot,
    });
    BottomDockLayout {
        screen_w: sw,
        screen_h: sh,
        work_bottom: effective_work_bottom,
        left_slot,
        right_slot,
        dock_detected: false,
        dock_visible: left_slot.is_some() || right_slot.is_some(),
    }
}

pub fn discover_bottom_dock_layout(dpi: i32, stage_a_floating_wings: bool) -> BottomDockLayout {
    struct Ctx {
        sw: i32,
        sh: i32,
        dpi: i32,
        self_pid: u32,
        pid_cache: HashMap<u32, bool>,
        islands: Vec<(SlotRect, bool)>,
    }
    unsafe extern "system" fn cb(hwnd: isize, lparam: isize) -> i32 {
        unsafe {
            let ctx = &mut *(lparam as *mut Ctx);
            // Fast geometry prefilter BEFORE any OpenProcess/QueryFullProcessImageNameW syscall:
            // `solve_bottom_slots` discards every window outside this exact bottom-band envelope,
            // so rejecting non-bottom HWNDs here cuts ~215 OpenProcess/pass down to ~1-3!
            let mut r: SlotRect = zeroed();
            if GetWindowRect(hwnd, &mut r) == 0 {
                return 1;
            }
            let sc = |px: i32| (px * ctx.dpi.max(96) + 48) / 96;
            let w = r.width();
            let h = r.height();
            if w < sc(40) || w > ctx.sw - sc(120) || h < sc(20) || h > sc(220) || r.bottom < ctx.sh - sc(16) {
                return 1;
            }
            let mut pid = 0u32;
            let _ = GetWindowThreadProcessId(hwnd, &mut pid);
            if pid <= 4 || pid == ctx.self_pid {
                return 1;
            }
            let is_rf = *ctx.pid_cache.entry(pid).or_insert_with(|| is_rustyfiles_pid(pid));
            if is_rf {
                // Skip full-band backdrop & corner helper windows so animating backdrops are never misclassified as islands.
                let mut cls = [0u16; 64];
                let clen = GetClassNameW(hwnd, cls.as_mut_ptr(), cls.len() as i32);
                if clen > 0 {
                    let cname = String::from_utf16_lossy(&cls[..clen as usize]);
                    if matches!(
                        cname.as_str(),
                        "rustyfiles.DockBackdropLayered"
                            | "rustyfiles.DockBackdropGlass"
                            | "rustyfiles.DockCorner"
                            | "rustyfiles.CornerPatch"
                    ) {
                        return 1;
                    }
                }
                let vis = IsWindowVisible(hwnd) != 0;
                ctx.islands.push((r, vis));
            }
            1
        }
    }

    let (sw, sh, work) = unsafe {
        let sw = GetSystemMetrics(SM_CXSCREEN).max(800);
        let sh = GetSystemMetrics(SM_CYSCREEN).max(600);
        let mut raw_work: SlotRect = zeroed();
        let work = if SystemParametersInfoW(SPI_GETWORKAREA, 0, (&raw mut raw_work).cast(), 0) != 0
            && raw_work.right > raw_work.left
            && raw_work.bottom > raw_work.top
        {
            raw_work
        } else {
            SlotRect { left: 0, top: 0, right: sw, bottom: sh - 80 }
        };
        (sw, sh, work)
    };
    let mut ctx = Ctx {
        sw,
        sh,
        dpi,
        self_pid: std::process::id(),
        pid_cache: HashMap::with_capacity(8),
        islands: Vec::with_capacity(6),
    };
    unsafe {
        let _ = EnumWindows(cb, (&raw mut ctx) as isize);
    }
    solve_bottom_slots(sw, sh, work, dpi, &ctx.islands, stage_a_floating_wings)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn solves_exact_4k_bottom_dock_gaps_without_overlap() {
        let work_4k = SlotRect { left: 0, top: 0, right: 3840, bottom: 2077 };
        let work_1080 = SlotRect { left: 0, top: 0, right: 1920, bottom: 1032 };
        let islands = [
            (SlotRect { left: 0, top: 2077, right: 447, bottom: 2172 }, true),
            (SlotRect { left: 1060, top: 1996, right: 2779, bottom: 2172 }, true),
            (SlotRect { left: 3316, top: 2077, right: 3840, bottom: 2172 }, true),
            // Fullscreen desktop host must be ignored
            (SlotRect { left: 0, top: 0, right: 3840, bottom: 2159 }, true),
        ];
        let lay = solve_bottom_slots(3840, 2160, work_4k, 168, &islands, false);
        assert!(lay.dock_detected && lay.dock_visible);
        let l = lay.left_slot.expect("left wing");
        let r = lay.right_slot.expect("right wing");
        assert!(l.left > 447 && l.right < 1060);
        assert!(r.left > 2779 && r.right < 3316);
        assert_eq!(l.top, 2078, "wing starts 1px below band_top to preserve continuous top hairline");
        assert_eq!(l.bottom, 2160, "wing must span full band bottom with zero 8px slit");
        assert_eq!(r.top, 2078);
        assert_eq!(r.bottom, 2160);
        assert!(r.left > 2779 && r.right < 3316);
        assert!(l.top >= 2077 && l.bottom <= 2160);
        assert!(r.top >= 2077 && r.bottom <= 2160);

        // When rustyfiles auto-hides all bottom islands, wings hide in lockstep instead of floating
        let hidden = [
            (SlotRect { left: 0, top: 2077, right: 447, bottom: 2172 }, false),
            (SlotRect { left: 1060, top: 1996, right: 2779, bottom: 2172 }, false),
            (SlotRect { left: 3316, top: 2077, right: 3840, bottom: 2172 }, false),
        ];
        let lay_hidden = solve_bottom_slots(3840, 2160, work_4k, 168, &hidden, false);
        assert!(lay_hidden.dock_detected && !lay_hidden.dock_visible);
        assert!(lay_hidden.left_slot.is_none() && lay_hidden.right_slot.is_none());

        // Stage A (Explorer, no rustyfiles): wings stay cleanly hidden by default, opt-in when enabled
        let stage_a_clean = solve_bottom_slots(1920, 1080, work_1080, 96, &[], false);
        assert!(!stage_a_clean.dock_detected && !stage_a_clean.dock_visible);
        assert!(stage_a_clean.left_slot.is_none() && stage_a_clean.right_slot.is_none());

        let stage_a_optin = solve_bottom_slots(1920, 1080, work_1080, 96, &[], true);
        assert!(!stage_a_optin.dock_detected && stage_a_optin.dock_visible);
        assert!(stage_a_optin.left_slot.is_some() && stage_a_optin.right_slot.is_some());
    }

    #[test]
    fn stage_a_wings_respect_win10_left_right_and_top_taskbars() {
        // Win10 Left taskbar (`work.left = 62`)
        let work_left = SlotRect { left: 62, top: 0, right: 1920, bottom: 1080 };
        let lay_left = solve_bottom_slots(1920, 1080, work_left, 96, &[], true);
        let ll = lay_left.left_slot.expect("left wing with left taskbar");
        let lr = lay_left.right_slot.expect("right wing with left taskbar");
        assert_eq!(ll.left, 62 + 12, "left wing must stay 12px clear of Win10 Left taskbar");
        assert!(ll.left >= work_left.left && ll.right < lr.left);
        assert_eq!(lr.right, 1920 - 12);
        assert_eq!(ll.bottom, 1080 - 6);
        assert_eq!(lr.bottom, 1080 - 6);

        // Win10 Right taskbar (`work.right = 1858`)
        let work_right = SlotRect { left: 0, top: 0, right: 1858, bottom: 1080 };
        let lay_right = solve_bottom_slots(1920, 1080, work_right, 96, &[], true);
        let rl = lay_right.left_slot.expect("left wing with right taskbar");
        let rr = lay_right.right_slot.expect("right wing with right taskbar");
        assert_eq!(rl.left, 12);
        assert_eq!(rr.right, 1858 - 12, "right wing must stay 12px clear of Win10 Right taskbar");
        assert!(rr.right <= work_right.right && rl.right < rr.left);
        assert_eq!(rr.bottom, 1080 - 6);

        // Win10 Top taskbar (`work.top = 40, work.bottom = 1080`)
        let work_top = SlotRect { left: 0, top: 40, right: 1920, bottom: 1080 };
        let lay_top = solve_bottom_slots(1920, 1080, work_top, 96, &[], true);
        let tl = lay_top.left_slot.expect("left wing with top taskbar");
        let tr = lay_top.right_slot.expect("right wing with top taskbar");
        assert!(tl.top >= work_top.top && tr.top >= work_top.top);
        assert_eq!(
            tl.bottom,
            1080 - 6,
            "top-taskbar layout must anchor cleanly at work.bottom - 6 without phantom sh - 46 gap"
        );
        assert_eq!(tr.bottom, 1080 - 6);
        assert_eq!(tl.left, 12);
        assert_eq!(tr.right, 1920 - 12);
    }
}
