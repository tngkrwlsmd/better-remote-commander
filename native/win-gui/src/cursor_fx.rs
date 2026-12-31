//! Visible cursor movement + click indicator helpers.
//!
//! When `showCursor` is on (the default; `BRC_GUI_SHOW_CURSOR=0` or `showCursor:false` turns it off
//! for benchmark mode) cursor movement glides along an eased path (~150 ms default) and the
//! persistent AI cursor overlay (`crate::overlay`) follows every injected coordinate with a click
//! pulse ring. When the overlay is not active (for example a single pulse without an active
//! session) `show_click_ripple` falls back to a short-lived click-through, topmost, non-activating
//! translucent ring window (`WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_TOPMOST |
//! WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE`) on its own thread for about 280 ms. Both ring windows
//! are 32-bit premultiplied-alpha layered surfaces rasterized by `crate::cursor_raster` and
//! uploaded with `UpdateLayeredWindow(ULW_ALPHA)` (smooth anti-aliased edges, real opacity).
//!
//! When the cursor is disabled, input injection stays a single instant `SendInput` jump with zero
//! extra work and no overlay window or thread is ever created, so benchmarks keep their speed.

/// Default cursor glide duration in milliseconds when the visible cursor is enabled.
pub const DEFAULT_GLIDE_MS: u32 = 150;
/// Upper bound accepted for `glideMs` / `BRC_GUI_CURSOR_GLIDE_MS`.
pub const MAX_GLIDE_MS: u32 = 1000;
/// Roughly one SendInput step every 12 ms while gliding.
pub const GLIDE_STEP_MS: u32 = 12;
/// Click ring lifetime in milliseconds (~280 ms cubic ease-out ripple).
pub const RIPPLE_TTL_MS: u64 = crate::cursor_raster::RIPPLE_TTL_MS;

/// Cubic ease-in-out on `t` clamped to `[0, 1]` (slow start, fast middle, slow arrival).
pub fn ease_in_out_cubic(t: f64) -> f64 {
    let t = t.clamp(0.0, 1.0);
    if t < 0.5 {
        4.0 * t * t * t
    } else {
        1.0 - (-2.0 * t + 2.0).powi(3) / 2.0
    }
}

/// Cursor position along an eased glide from `from` to `to` at `elapsed_ms` of `duration_ms`.
/// A zero duration (or elapsed beyond the duration) lands exactly on `to` for an instant jump.
pub fn glide_point(from: (i32, i32), to: (i32, i32), elapsed_ms: f64, duration_ms: f64) -> (i32, i32) {
    if duration_ms <= 0.0 || elapsed_ms >= duration_ms {
        return to;
    }
    if elapsed_ms <= 0.0 {
        return from;
    }
    let t = ease_in_out_cubic(elapsed_ms / duration_ms);
    let x = from.0 as f64 + (to.0 - from.0) as f64 * t;
    let y = from.1 as f64 + (to.1 - from.1) as f64 * t;
    (x.round() as i32, y.round() as i32)
}

/// Number of SendInput steps for a glide of `duration_ms` (at least 2 so there is a real path).
pub fn glide_step_count(duration_ms: u32) -> u32 {
    if duration_ms == 0 {
        return 0;
    }
    let planned = (duration_ms + GLIDE_STEP_MS - 1) / GLIDE_STEP_MS;
    planned.clamp(2, 64)
}

/// Flash a click ring at screen coordinates (physical pixels). Never blocks.
///
/// While the persistent AI cursor overlay is shown this drives its pulse ring; otherwise it falls
/// back to a short-lived ripple window on its own thread.
#[cfg(windows)]
pub fn show_click_ripple(x: i32, y: i32) {
    if crate::overlay::pulse(x, y) {
        return;
    }
    let _ = std::thread::Builder::new()
        .name("brc-cursor-ripple".into())
        .spawn(move || unsafe {
            if let Err(err) = overlay::run(x, y) {
                eprintln!("brc-gui-helper: click ripple overlay skipped: {}", err);
            }
        });
}

#[cfg(not(windows))]
pub fn show_click_ripple(x: i32, y: i32) {
    let _ = crate::overlay::pulse(x, y);
}

#[cfg(windows)]
mod overlay {
    use super::RIPPLE_TTL_MS;
    use crate::cursor_raster::{self, render_ripple_frame};
    use crate::layered::LayeredSurface;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Once, OnceLock};
    use std::thread;
    use std::time::{Duration, Instant};
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, WPARAM};
    use windows::Win32::Graphics::Gdi::{BeginPaint, EndPaint, HBRUSH, PAINTSTRUCT};
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::UI::HiDpi::GetDpiForSystem;
    use windows::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, PeekMessageW, RegisterClassExW, ShowWindow,
        TranslateMessage, HCURSOR, HICON, HTTRANSPARENT, MSG, PM_REMOVE, SW_SHOWNOACTIVATE, WNDCLASS_STYLES, WNDCLASSEXW,
        WS_EX_LAYERED, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW, WS_EX_TOPMOST, WS_EX_TRANSPARENT, WS_POPUP, WM_ERASEBKGND,
        WM_NCHITTEST, WM_PAINT,
    };

    static CLASS_ONCE: Once = Once::new();
    static CLASS_OK: AtomicBool = AtomicBool::new(false);
    static CLASS_NAME: OnceLock<&'static [u16]> = OnceLock::new();

    fn class_name() -> &'static [u16] {
        CLASS_NAME.get_or_init(|| Box::leak("BrcCursorRipple\0".encode_utf16().collect::<Vec<u16>>().into_boxed_slice()))
    }

    unsafe extern "system" fn wnd_proc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
        match msg {
            // Premultiplied-alpha layered window uploaded with UpdateLayeredWindow: nothing to
            // GDI-paint, just validate the update region.
            WM_PAINT => {
                let mut ps = PAINTSTRUCT::default();
                let _ = BeginPaint(hwnd, &mut ps);
                let _ = EndPaint(hwnd, &ps);
                LRESULT(0)
            }
            WM_ERASEBKGND => LRESULT(1),
            WM_NCHITTEST => LRESULT(HTTRANSPARENT as isize),
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }

    unsafe fn ensure_class(hinst: HINSTANCE) -> Result<(), String> {
        CLASS_ONCE.call_once(|| {
            let wc = WNDCLASSEXW {
                cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
                style: WNDCLASS_STYLES(0),
                lpfnWndProc: Some(wnd_proc),
                cbClsExtra: 0,
                cbWndExtra: 0,
                hInstance: hinst,
                hIcon: HICON::default(),
                hCursor: HCURSOR::default(),
                hbrBackground: HBRUSH::default(),
                lpszMenuName: PCWSTR::null(),
                lpszClassName: PCWSTR(class_name().as_ptr()),
                hIconSm: HICON::default(),
            };
            let atom = RegisterClassExW(&wc);
            CLASS_OK.store(atom != 0, Ordering::SeqCst);
        });
        if CLASS_OK.load(Ordering::SeqCst) {
            Ok(())
        } else {
            Err("RegisterClassExW failed".into())
        }
    }

    unsafe fn pump_messages() {
        let mut msg = MSG::default();
        while PeekMessageW(&mut msg, HWND::default(), 0, 0, PM_REMOVE).as_bool() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

    /// Create the layered ripple window, animate the silky premultiplied-alpha ring for ~280 ms
    /// (cubic ease-out expansion + fade), then destroy it on this thread.
    pub unsafe fn run(x: i32, y: i32) -> Result<(), String> {
        let hinst: HINSTANCE = GetModuleHandleW(PCWSTR::null()).map_err(|e| format!("GetModuleHandleW failed: {}", e))?.into();
        ensure_class(hinst)?;
        let dpi = GetDpiForSystem();
        let scale = if dpi > 0 { dpi as f32 / 96.0 } else { 1.0 };
        let (width, height, hx, hy) = cursor_raster::ripple_metrics(scale);
        let ex_style = WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE;
        let origin = (x - hx, y - hy);
        let hwnd = CreateWindowExW(
            ex_style,
            PCWSTR(class_name().as_ptr()),
            PCWSTR::null(),
            WS_POPUP,
            origin.0,
            origin.1,
            width as i32,
            height as i32,
            HWND::default(),
            None,
            hinst,
            None,
        )
        .map_err(|e| format!("CreateWindowExW failed: {}", e))?;
        let mut surface = match LayeredSurface::new(hwnd, width as i32, height as i32) {
            Ok(surface) => surface,
            Err(e) => {
                let _ = DestroyWindow(hwnd);
                return Err(e);
            }
        };
        // Upload the first ripple frame before showing so the window is never blank.
        let first = render_ripple_frame(scale, 0.02);
        let _ = surface.present(&first, origin);
        let _ = ShowWindow(hwnd, SW_SHOWNOACTIVATE);
        let started = Instant::now();
        while (started.elapsed().as_millis() as u64) < RIPPLE_TTL_MS {
            let progress = (started.elapsed().as_secs_f64() * 1000.0 / RIPPLE_TTL_MS as f64) as f32;
            let frame = render_ripple_frame(scale, progress.clamp(0.0, 1.0));
            let _ = surface.present(&frame, origin);
            pump_messages();
            thread::sleep(Duration::from_millis(12));
        }
        drop(surface);
        let _ = DestroyWindow(hwnd);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn easing_is_bounded_and_symmetric() {
        assert_eq!(ease_in_out_cubic(0.0), 0.0);
        assert_eq!(ease_in_out_cubic(1.0), 1.0);
        assert_eq!(ease_in_out_cubic(-1.0), 0.0);
        assert_eq!(ease_in_out_cubic(2.0), 1.0);
        assert!((ease_in_out_cubic(0.5) - 0.5).abs() < 1e-9);
        let mut last = 0.0;
        for step in 1..=20 {
            let value = ease_in_out_cubic(step as f64 / 20.0);
            assert!(value >= last, "easing must be monotonic ({value} < {last})");
            last = value;
        }
    }

    #[test]
    fn glide_point_interpolates_and_lands_exactly() {
        let from = (100, 200);
        let to = (500, 260);
        assert_eq!(glide_point(from, to, 0.0, 150.0), from);
        assert_eq!(glide_point(from, to, 150.0, 150.0), to);
        assert_eq!(glide_point(from, to, 999.0, 150.0), to);
        // Midpoint of a symmetric ease is the geometric midpoint.
        assert_eq!(glide_point(from, to, 75.0, 150.0), (300, 230));
        // Every sample stays inside the segment bounding box and progress never goes backwards.
        let mut prev = from;
        for step in 1..=15 {
            let point = glide_point(from, to, step as f64 * 10.0, 150.0);
            assert!(point.0 >= prev.0 && point.0 <= to.0);
            assert!(point.1 >= prev.1 && point.1 <= to.1);
            prev = point;
        }
    }

    #[test]
    fn zero_duration_glide_is_an_instant_jump() {
        let from = (10, 10);
        let to = (900, 700);
        assert_eq!(glide_point(from, to, 0.0, 0.0), to);
        assert_eq!(glide_step_count(0), 0);
        assert!(glide_step_count(DEFAULT_GLIDE_MS) >= 2);
        assert!(glide_step_count(60) >= 2);
        assert_eq!(glide_step_count(10_000), 64);
    }
}
