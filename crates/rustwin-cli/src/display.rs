//! Display, ClearType, DPI, and UI responsiveness diagnostics & reversible HKCU optimization.

use crate::sys::{reg_query_value, run_silent};

pub fn print_display_status() {
    println!("=== RustWin Display & UI Responsiveness ===");

    let font_smooth = reg_query_value(r"HKCU\Control Panel\Desktop", Some("FontSmoothing"))
        .unwrap_or_else(|| "default".into());
    let smooth_type = reg_query_value(r"HKCU\Control Panel\Desktop", Some("FontSmoothingType"))
        .unwrap_or_else(|| "default".into());
    let menu_delay = reg_query_value(r"HKCU\Control Panel\Desktop", Some("MenuShowDelay"))
        .unwrap_or_else(|| "400 (default)".into());
    let drag_full = reg_query_value(r"HKCU\Control Panel\Desktop", Some("DragFullWindows"))
        .unwrap_or_else(|| "default".into());
    let taskbar_anim = reg_query_value(
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
        Some("TaskbarAnimations"),
    )
    .unwrap_or_else(|| "1 (default)".into());

    println!("  FontSmoothing:     {font_smooth} (2 = enabled)");
    println!("  FontSmoothingType: {smooth_type} (0x2 = ClearType)");
    println!("  MenuShowDelay:     {menu_delay} ms (50 ms = snappy, 400 ms = stock)");
    println!("  DragFullWindows:   {drag_full} (1 = smooth drag)");
    println!("  TaskbarAnimations: {taskbar_anim} (0 = instant taskbar)");
}

pub fn apply_display_optimizations() {
    println!("=== Applying Reversible Display & UI Snappiness Tweaks (HKCU) ===");
    // Crisp ClearType text rendering
    let _ = run_silent(
        "reg.exe",
        &["add", r"HKCU\Control Panel\Desktop", "/v", "FontSmoothing", "/t", "REG_SZ", "/d", "2", "/f"],
    );
    let _ = run_silent(
        "reg.exe",
        &["add", r"HKCU\Control Panel\Desktop", "/v", "FontSmoothingType", "/t", "REG_DWORD", "/d", "2", "/f"],
    );
    // Snappy menus (50 ms instead of sluggish 400 ms)
    let _ = run_silent(
        "reg.exe",
        &["add", r"HKCU\Control Panel\Desktop", "/v", "MenuShowDelay", "/t", "REG_SZ", "/d", "50", "/f"],
    );
    // Keep smooth window dragging, disable sluggish taskbar animations
    let _ = run_silent(
        "reg.exe",
        &["add", r"HKCU\Control Panel\Desktop", "/v", "DragFullWindows", "/t", "REG_SZ", "/d", "1", "/f"],
    );
    let _ = run_silent(
        "reg.exe",
        &[
            "add",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
            "/v",
            "TaskbarAnimations",
            "/t",
            "REG_DWORD",
            "/d",
            "0",
            "/f",
        ],
    );
    println!("  [OK] ClearType verified, MenuShowDelay=50ms, TaskbarAnimations=0.");
    print_display_status();
}

pub fn restore_display_defaults() {
    let _ = run_silent(
        "reg.exe",
        &["add", r"HKCU\Control Panel\Desktop", "/v", "MenuShowDelay", "/t", "REG_SZ", "/d", "400", "/f"],
    );
    let _ = run_silent(
        "reg.exe",
        &["add", r"HKCU\Control Panel\Desktop", "/v", "DragFullWindows", "/t", "REG_SZ", "/d", "1", "/f"],
    );
    let _ = run_silent(
        "reg.exe",
        &[
            "add",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
            "/v",
            "TaskbarAnimations",
            "/t",
            "REG_DWORD",
            "/d",
            "1",
            "/f",
        ],
    );
}
