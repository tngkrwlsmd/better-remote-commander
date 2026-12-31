//! Persistent AI cursor overlay + top-center floating control bar.
//!
//! While a GUI control session is active (`interrupt_arm` … `interrupt_disarm`, or an action batch
//! with `showCursor` on) the helper shows two layered helper windows:
//!
//!   * a **persistent AI cursor**: a sleek rounded arrow (teal gradient `#22a59b` → `#16746d`,
//!     crisp white border, soft Gaussian drop shadow, subtle radial glow halo around the tip)
//!     that follows every injected `move` / `click` / `drag` / `scroll` coordinate (glide steps
//!     included) and stays visible between actions; a click plays a cubic ease-out expanding
//!     ripple ring (~280 ms). It is click-through (`WS_EX_TRANSPARENT`), never activates
//!     (`WS_EX_NOACTIVATE`) and never takes focus. The cursor window is a 32-bit premultiplied-
//!     alpha layered window (`UpdateLayeredWindow` + `ULW_ALPHA`), rasterized by the pure-Rust
//!     4× supersampled software renderer in `cursor_raster.rs` (no GDI color key, no jagged
//!     edges, real soft alpha).
//!   * a **control bar** anchored top-center of the primary monitor:
//!       active: `AI 제어 중 · Esc×2  [일시정지] [중단]`
//!       paused: `일시정지됨  [재개] [중단]`
//!     The bar is clickable only on its two buttons (`WM_NCHITTEST` returns `HTTRANSPARENT`
//!     everywhere else) and never activates (`WM_MOUSEACTIVATE` → `MA_NOACTIVATE`).
//!
//! Button actions (physical clicks only — the helper's own injected `SendInput` clicks carry
//! `input::INJECTED_EXTRA_INFO` and are ignored):
//!   * `[일시정지]` — `interrupt::pause()` (soft pause, separate from the hard stop), immediately
//!     releases every held key/button (`release_all`), hides the AI cursor, and leaves the bar in
//!     its paused layout. The running/next action answers `GUI_PAUSED`.
//!   * `[재개]` — `interrupt::resume()` (clears paused, bumps `resumeSeq`, re-seeds the physical
//!     mouse origin), re-shows the AI cursor at the current pointer and restores the active bar.
//!   * `[중단]` — the same hard stop as `Esc`×2 / physical mouse takeover
//!     (`reason: "user_button"`), from either the active or the paused state: releases inputs and
//!     hides cursor and bar.
//!
//! Both windows call `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` (best effort, Windows 10
//! 2004+; the error is ignored on older builds) so the helper's own DXGI/GDI screenshot never
//! contains the AI cursor or the bar, while a human watching the monitor or RDP session sees both.
//!
//! All drawing happens on one dedicated thread (`brc-overlay`) with a small message pump. The
//! OS-independent state machine (`OverlayState`) and the bar layout / hit-test (`bar_layout`,
//! `hit_test_bar`) are compiled and unit-tested on every OS.
use crate::cursor_raster;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::Instant;

use serde_json::{json, Value};

/// Click pulse ring lifetime in milliseconds (~280 ms cubic ease-out ripple).
pub const PULSE_TTL_MS: u64 = cursor_raster::RIPPLE_TTL_MS;

/// Which mode the floating bar is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BarState {
    Hidden,
    Active,
    Paused,
}

impl BarState {
    pub fn as_str(self) -> &'static str {
        match self {
            BarState::Hidden => "hidden",
            BarState::Active => "active",
            BarState::Paused => "paused",
        }
    }
}

/// A clickable button on the floating bar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BarButton {
    Pause,
    Resume,
    Stop,
}

impl BarButton {
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn as_str(self) -> &'static str {
        match self {
            BarButton::Pause => "pause",
            BarButton::Resume => "resume",
            BarButton::Stop => "stop",
        }
    }
}

/// Commands sent to the overlay thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverlayCommand {
    Show { x: i32, y: i32 },
    Move { x: i32, y: i32 },
    Pulse { x: i32, y: i32 },
    SetPaused(bool),
    Hide,
    Shutdown,
}

/// Monotonic process milliseconds for pulse animation (shared by all OSes).
pub fn now_ms() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_millis() as u64
}

// ---------------------------------------------------------------------------
// OS-independent state machine
// ---------------------------------------------------------------------------

/// Pure overlay state machine (unit-tested on every OS).
#[derive(Debug, Clone)]
pub struct OverlayState {
    active: bool,
    cursor_visible: bool,
    bar_state: BarState,
    exclude_from_capture: bool,
    position: (i32, i32),
    pulse_started_ms: Option<u64>,
}

impl OverlayState {
    pub const fn new() -> Self {
        Self {
            active: false,
            cursor_visible: false,
            bar_state: BarState::Hidden,
            exclude_from_capture: false,
            position: (0, 0),
            pulse_started_ms: None,
        }
    }

    pub fn is_active(&self) -> bool {
        self.active
    }

    pub fn cursor_visible(&self) -> bool {
        self.cursor_visible
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn bar_visible(&self) -> bool {
        self.bar_state != BarState::Hidden
    }

    pub fn bar_state(&self) -> BarState {
        self.bar_state
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn exclude_from_capture(&self) -> bool {
        self.exclude_from_capture
    }

    pub fn position(&self) -> (i32, i32) {
        self.position
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn pulse_active(&self) -> bool {
        self.pulse_started_ms.is_some()
    }

    /// Control session became active: show both the AI cursor and the active control bar.
    pub fn show(&mut self, x: i32, y: i32) {
        if !self.active {
            self.active = true;
            self.pulse_started_ms = None;
        }
        self.cursor_visible = true;
        self.bar_state = BarState::Active;
        self.position = (x, y);
    }

    /// Follow an injected pointer coordinate. Returns true when the position changed.
    pub fn move_to(&mut self, x: i32, y: i32) -> bool {
        if !self.active {
            return false;
        }
        let changed = self.position != (x, y);
        self.position = (x, y);
        changed
    }

    /// Flash the click pulse ring at the clicked point. Returns false when no overlay is active.
    pub fn pulse(&mut self, x: i32, y: i32, now_ms: u64) -> bool {
        if !self.active {
            return false;
        }
        self.position = (x, y);
        self.pulse_started_ms = Some(now_ms);
        true
    }

    /// `[일시정지]` hides the AI cursor and switches the bar to its paused layout;
    /// `[재개]` re-shows the AI cursor and restores the active bar.
    pub fn set_paused(&mut self, paused: bool) {
        if !self.active {
            return;
        }
        if paused {
            self.cursor_visible = false;
            self.bar_state = BarState::Paused;
            self.pulse_started_ms = None;
        } else {
            self.cursor_visible = true;
            self.bar_state = BarState::Active;
        }
    }

    pub fn hide(&mut self) {
        self.active = false;
        self.cursor_visible = false;
        self.bar_state = BarState::Hidden;
        self.exclude_from_capture = false;
        self.pulse_started_ms = None;
    }

    pub fn set_exclude_from_capture(&mut self, ok: bool) {
        self.exclude_from_capture = ok;
    }

    /// Normalised click ripple progress (`0.0..1.0`) at `now_ms`, or None when no ripple is
    /// running. The renderer turns this into the eased ring radius / fading alpha.
    pub fn pulse_progress(&self, now_ms: u64) -> Option<f32> {
        let started = self.pulse_started_ms?;
        if now_ms <= started {
            return Some(0.0);
        }
        let elapsed = now_ms - started;
        if elapsed >= PULSE_TTL_MS {
            return None;
        }
        Some((elapsed as f64 / PULSE_TTL_MS as f64) as f32)
    }

    /// Expanding click ring radius (logical px, cubic ease-out) at `now_ms`, or None when no
    /// pulse is running.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn pulse_radius(&self, now_ms: u64) -> Option<i32> {
        self.pulse_progress(now_ms).map(|t| cursor_raster::ripple_radius(t).round() as i32)
    }

    /// Drop an expired pulse. Returns true when a pulse was cleared.
    pub fn clear_expired_pulse(&mut self, now_ms: u64) -> bool {
        if let Some(started) = self.pulse_started_ms {
            if now_ms.saturating_sub(started) >= PULSE_TTL_MS {
                self.pulse_started_ms = None;
                return true;
            }
        }
        false
    }

    pub fn status_json(&self) -> Value {
        json!({
            "cursorVisible": self.cursor_visible,
            "controlBarVisible": self.bar_state != BarState::Hidden,
            "barState": self.bar_state.as_str(),
            "excludeFromCapture": self.exclude_from_capture,
        })
    }
}

impl Default for OverlayState {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Bar layout + hit-test (pure, logical 96-dpi pixels scaled by DPI)
// ---------------------------------------------------------------------------

/// Control bar geometry in device pixels. Button rects are `(x, y, width, height)` in client
/// coordinates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BarLayout {
    pub width: i32,
    pub height: i32,
    pub primary: (i32, i32, i32, i32),
    pub stop: (i32, i32, i32, i32),
    pub text: (i32, i32, i32, i32),
}

/// Lay out the bar for the active (`AI 제어 중 · Esc×2  [일시정지] [중단]`) or paused
/// (`일시정지됨  [재개] [중단]`) state at the given DPI scale.
pub fn bar_layout(paused: bool, scale: f64) -> BarLayout {
    let s = if scale.is_finite() && scale > 0.5 { scale } else { 1.0 };
    let px = |v: f64| (v * s).round() as i32;
    let height = px(40.0);
    let pad = px(8.0);
    let gap = px(6.0);
    let stop_w = px(52.0);
    let primary_w = if paused { px(56.0) } else { px(72.0) };
    let text_w = if paused { px(84.0) } else { px(152.0) };
    let width = pad + text_w + gap + primary_w + gap + stop_w + pad;
    let btn_y = pad;
    let btn_h = (height - pad * 2).max(1);
    let stop_x = width - pad - stop_w;
    let primary_x = stop_x - gap - primary_w;
    BarLayout {
        width,
        height,
        primary: (primary_x, btn_y, primary_w, btn_h),
        stop: (stop_x, btn_y, stop_w, btn_h),
        text: (pad, 0, text_w, height),
    }
}

/// Which button (if any) is at client point `(x, y)` for the given bar mode.
pub fn hit_test_bar(paused: bool, scale: f64, x: i32, y: i32) -> Option<BarButton> {
    let layout = bar_layout(paused, scale);
    let inside = |r: (i32, i32, i32, i32)| x >= r.0 && x < r.0 + r.2 && y >= r.1 && y < r.1 + r.3;
    if inside(layout.stop) {
        Some(BarButton::Stop)
    } else if inside(layout.primary) {
        Some(if paused { BarButton::Resume } else { BarButton::Pause })
    } else {
        None
    }
}

/// Label shown to the left of the buttons.
pub fn bar_label(paused: bool) -> &'static str {
    if paused {
        "일시정지됨"
    } else {
        "AI 제어 중 · Esc×2"
    }
}

/// Primary button caption (`[일시정지]` while active, `[재개]` while paused).
pub fn primary_caption(paused: bool) -> &'static str {
    if paused {
        "재개"
    } else {
        "일시정지"
    }
}

pub const STOP_CAPTION: &str = "중단";

// ---------------------------------------------------------------------------
// Process-wide controller
// ---------------------------------------------------------------------------

static ACTIVE: AtomicBool = AtomicBool::new(false);
static STATE: Mutex<OverlayState> = Mutex::new(OverlayState::new());

/// Screen-space interaction zone of the visible control bar. The interrupt mouse hook reads it on
/// every physical mouse sample (lock-free): a pointer inside the zone is aiming at the bar's
/// buttons, so it cancels any pending mouse takeover instead of stopping the run.
static BAR_ZONE_ON: AtomicBool = AtomicBool::new(false);
static BAR_ZONE_L: AtomicI32 = AtomicI32::new(0);
static BAR_ZONE_T: AtomicI32 = AtomicI32::new(0);
static BAR_ZONE_R: AtomicI32 = AtomicI32::new(0);
static BAR_ZONE_B: AtomicI32 = AtomicI32::new(0);

/// Screen-space bar interaction zone `(left, top, right, bottom)` while the bar is shown.
pub fn bar_zone() -> Option<(i32, i32, i32, i32)> {
    if !BAR_ZONE_ON.load(Ordering::SeqCst) {
        return None;
    }
    Some((
        BAR_ZONE_L.load(Ordering::SeqCst),
        BAR_ZONE_T.load(Ordering::SeqCst),
        BAR_ZONE_R.load(Ordering::SeqCst),
        BAR_ZONE_B.load(Ordering::SeqCst),
    ))
}

/// Publish (or clear) the control bar's screen rectangle for the mouse hook.
pub fn set_bar_zone(zone: Option<(i32, i32, i32, i32)>) {
    match zone {
        Some((left, top, right, bottom)) => {
            BAR_ZONE_L.store(left, Ordering::SeqCst);
            BAR_ZONE_T.store(top, Ordering::SeqCst);
            BAR_ZONE_R.store(right, Ordering::SeqCst);
            BAR_ZONE_B.store(bottom, Ordering::SeqCst);
            BAR_ZONE_ON.store(true, Ordering::SeqCst);
        }
        None => BAR_ZONE_ON.store(false, Ordering::SeqCst),
    }
}

fn lock_state() -> MutexGuard<'static, OverlayState> {
    STATE.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// True while the overlay is shown (cheap fast path checked on every injected mouse move).
pub fn is_active() -> bool {
    ACTIVE.load(Ordering::SeqCst)
}

/// Show the AI cursor at `(x, y)` and the active control bar.
pub fn show(x: i32, y: i32) {
    {
        let mut state = lock_state();
        state.show(x, y);
    }
    ACTIVE.store(true, Ordering::SeqCst);
    #[cfg(windows)]
    win::send(OverlayCommand::Show { x, y });
}

/// Hide the AI cursor and the control bar (and clear the overlay state).
pub fn hide() {
    let was_active = {
        let mut state = lock_state();
        let was = state.is_active();
        state.hide();
        was
    };
    ACTIVE.store(false, Ordering::SeqCst);
    set_bar_zone(None);
    #[cfg(windows)]
    if was_active {
        win::send(OverlayCommand::Hide);
    }
    #[cfg(not(windows))]
    let _ = was_active;
}

/// Move the AI cursor to the injected pointer coordinate (no-op while the overlay is hidden).
pub fn move_to(x: i32, y: i32) {
    if !is_active() {
        return;
    }
    let changed = lock_state().move_to(x, y);
    #[cfg(windows)]
    if changed {
        win::send(OverlayCommand::Move { x, y });
    }
    #[cfg(not(windows))]
    let _ = changed;
}

/// Flash the click pulse ring at `(x, y)`. Returns false when the overlay is not active.
pub fn pulse(x: i32, y: i32) -> bool {
    if !is_active() {
        return false;
    }
    let now = now_ms();
    let accepted = lock_state().pulse(x, y, now);
    #[cfg(windows)]
    if accepted {
        win::send(OverlayCommand::Pulse { x, y });
    }
    accepted
}

/// Pause (`true`) hides the AI cursor and switches the bar to `일시정지됨 [재개] [중단]`;
/// resume (`false`) re-shows the AI cursor and restores the active bar.
pub fn set_paused(paused: bool) {
    let active = {
        let mut state = lock_state();
        let active = state.is_active();
        state.set_paused(paused);
        active
    };
    if active {
        #[cfg(windows)]
        win::send(OverlayCommand::SetPaused(paused));
    }
}

/// Overlay status exposed in `status` / `options` / `interrupt_*` responses.
pub fn status_json() -> Value {
    lock_state().status_json()
}

/// Record whether `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` succeeded (Windows only).
pub fn set_exclude_from_capture(ok: bool) {
    lock_state().set_exclude_from_capture(ok);
}

/// Physical click on a control-bar button (called from the bar window proc on the overlay thread).
pub fn on_bar_button(button: BarButton) {
    // Reaching the bar with the mouse is a bar interaction, never a takeover.
    crate::interrupt::cancel_pending_mouse_takeover();
    match button {
        BarButton::Pause => {
            if crate::interrupt::pause() {
                // The local user takes over: release everything held right away, hide the AI
                // cursor and keep the bar in its paused layout for [재개] / [중단].
                let _ = crate::input::release_all();
                set_paused(true);
            }
        }
        BarButton::Resume => {
            crate::interrupt::resume();
            if crate::interrupt::is_triggered() {
                hide();
            } else if !crate::interrupt::is_paused() {
                // Hand control back to the AI: show the cursor again where the pointer currently is.
                let position = crate::input::cursor_position();
                set_paused(false);
                move_to(position.0, position.1);
            }
        }
        BarButton::Stop => {
            // Hard stop from either the active or the paused state, identical to Esc×2.
            crate::interrupt::trigger_user_button();
            let _ = crate::input::release_all();
            hide();
        }
    }
}

/// Destroy the overlay windows and stop the overlay thread (helper exit / disarm).
pub fn shutdown() {
    hide();
    #[cfg(windows)]
    win::shutdown_thread();
}

// ---------------------------------------------------------------------------
// Windows layered windows
// ---------------------------------------------------------------------------

#[cfg(windows)]
mod win {
    use super::{
        bar_label, bar_layout, hit_test_bar, primary_caption, BarState, OverlayCommand, STOP_CAPTION,
    };
    use crate::cursor_raster::{self, CursorRasterizer, Frame};
    use crate::layered::LayeredSurface;
    use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
    use std::sync::{Mutex, Once, OnceLock};
    use std::thread;
    use std::time::Duration;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{COLORREF, HINSTANCE, HWND, LPARAM, LRESULT, RECT, WPARAM};
    use windows::Win32::Graphics::Gdi::{
        BeginPaint, CreateFontW, CreatePen, CreateSolidBrush, DeleteObject, DrawTextW, EndPaint, FillRect, InvalidateRect,
        RoundRect, SelectObject, SetBkMode, SetTextColor, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_CHARSET, DEFAULT_PITCH,
        DT_CENTER, DT_LEFT, DT_NOPREFIX, DT_SINGLELINE, DT_VCENTER, DRAW_TEXT_FORMAT, FW_SEMIBOLD, HBRUSH, HDC, HGDIOBJ,
        OUT_DEFAULT_PRECIS, PAINTSTRUCT, PS_SOLID, TRANSPARENT,
    };
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::UI::HiDpi::GetDpiForSystem;
    use windows::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetClientRect, GetMessageExtraInfo, GetSystemMetrics,
        GetWindowRect,
        PeekMessageW, RegisterClassExW, SetLayeredWindowAttributes, SetWindowDisplayAffinity, SetWindowPos, ShowWindow,
        TranslateMessage, HCURSOR, HICON, HTCLIENT, HTTRANSPARENT, HWND_TOPMOST, LWA_COLORKEY, MA_NOACTIVATE, MSG, PM_REMOVE, SM_CXSCREEN,
        SWP_NOACTIVATE, SWP_NOSIZE, SW_HIDE, SW_SHOWNOACTIVATE, WDA_EXCLUDEFROMCAPTURE, WM_ERASEBKGND, WM_LBUTTONDOWN, WM_MOUSEMOVE,
        WM_MOUSEACTIVATE, WM_NCHITTEST, WM_PAINT, WNDCLASS_STYLES, WNDCLASSEXW, WS_EX_LAYERED, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW, WS_EX_TOPMOST,
        WS_EX_TRANSPARENT, WS_POPUP,
    };

    /// Color-key of the GDI-painted control bar (the cursor uses 32-bit premultiplied alpha).
    const KEY_COLOR: COLORREF = COLORREF(0x0003_0201);

    const fn rgb(r: u8, g: u8, b: u8) -> COLORREF {
        COLORREF((r as u32) | ((g as u32) << 8) | ((b as u32) << 16))
    }

    const WHITE: COLORREF = rgb(0xFF, 0xFF, 0xFF);
    const PILL_BG: COLORREF = rgb(0x16, 0x1B, 0x22);
    const PILL_BORDER: COLORREF = rgb(0x3D, 0x47, 0x55);
    const STOP_BG: COLORREF = rgb(0xC0, 0x39, 0x2B);
    const PAUSE_BG: COLORREF = rgb(0x1C, 0x8A, 0x82);

    thread_local! {
        static CURSOR_HWND: std::cell::Cell<isize> = const { std::cell::Cell::new(0) };
        static BAR_HWND: std::cell::Cell<isize> = const { std::cell::Cell::new(0) };
    }

    static CLASS_ONCE: Once = Once::new();
    static CLASS_OK: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    static CURSOR_CLASS: OnceLock<Vec<u16>> = OnceLock::new();
    static BAR_CLASS: OnceLock<Vec<u16>> = OnceLock::new();

    fn cursor_class() -> &'static [u16] {
        CURSOR_CLASS.get_or_init(|| "BrcAiCursorOverlay\0".encode_utf16().collect())
    }

    fn bar_class() -> &'static [u16] {
        BAR_CLASS.get_or_init(|| "BrcAiControlBar\0".encode_utf16().collect())
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn dpi_scale() -> f64 {
        let dpi = unsafe { GetDpiForSystem() };
        if dpi > 0 {
            dpi as f64 / 96.0
        } else {
            1.0
        }
    }

    // --- window procedures -------------------------------------------------

    unsafe extern "system" fn cursor_proc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
        match msg {
            // The cursor is a 32-bit premultiplied-alpha layered window uploaded with
            // UpdateLayeredWindow, so there is nothing to GDI-paint; just validate the region.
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

    unsafe extern "system" fn bar_proc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
        match msg {
            // Never take foreground focus from the app the AI is controlling.
            WM_MOUSEACTIVATE => LRESULT(MA_NOACTIVATE as isize),
            // Only the button rectangles are hit-testable; every other pixel passes clicks through.
            WM_NCHITTEST => {
                let sx = (lparam.0 & 0xFFFF) as u16 as i16 as i32;
                let sy = ((lparam.0 >> 16) & 0xFFFF) as u16 as i16 as i32;
                let mut rc = RECT::default();
                let _ = GetWindowRect(hwnd, &mut rc);
                let paused = super::lock_state().bar_state() == BarState::Paused;
                if hit_test_bar(paused, dpi_scale(), sx - rc.left, sy - rc.top).is_some() {
                    LRESULT(HTCLIENT as isize)
                } else {
                    LRESULT(HTTRANSPARENT as isize)
                }
            }
            WM_MOUSEMOVE => {
                // Hovering the bar cancels a deferred mouse takeover.
                crate::interrupt::cancel_pending_mouse_takeover();
                DefWindowProcW(hwnd, msg, wparam, lparam)
            }
            WM_LBUTTONDOWN => {
                // Our own injected SendInput clicks must never press a control-bar button.
                let injected_extra = GetMessageExtraInfo().0 as usize == crate::input::INJECTED_EXTRA_INFO;
                if !injected_extra && !crate::input::is_injecting() {
                    let cx = (lparam.0 & 0xFFFF) as u16 as i16 as i32;
                    let cy = ((lparam.0 >> 16) & 0xFFFF) as u16 as i16 as i32;
                    let paused = super::lock_state().bar_state() == BarState::Paused;
                    if let Some(button) = hit_test_bar(paused, dpi_scale(), cx, cy) {
                        super::on_bar_button(button);
                    }
                }
                LRESULT(0)
            }
            WM_PAINT => {
                paint_bar(hwnd);
                LRESULT(0)
            }
            WM_ERASEBKGND => LRESULT(1),
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }

    unsafe fn ensure_classes(hinst: HINSTANCE) -> Result<(), String> {
        CLASS_ONCE.call_once(|| {
            let cursor = WNDCLASSEXW {
                cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
                style: WNDCLASS_STYLES(0),
                lpfnWndProc: Some(cursor_proc),
                cbClsExtra: 0,
                cbWndExtra: 0,
                hInstance: hinst,
                hIcon: HICON::default(),
                hCursor: HCURSOR::default(),
                hbrBackground: HBRUSH::default(),
                lpszMenuName: PCWSTR::null(),
                lpszClassName: PCWSTR(cursor_class().as_ptr()),
                hIconSm: HICON::default(),
            };
            let bar = WNDCLASSEXW {
                lpfnWndProc: Some(bar_proc),
                lpszClassName: PCWSTR(bar_class().as_ptr()),
                ..cursor
            };
            let ok_cursor = RegisterClassExW(&cursor) != 0;
            let ok_bar = RegisterClassExW(&bar) != 0;
            CLASS_OK.store(ok_cursor && ok_bar, std::sync::atomic::Ordering::SeqCst);
        });
        if CLASS_OK.load(std::sync::atomic::Ordering::SeqCst) {
            Ok(())
        } else {
            Err("RegisterClassExW failed for the overlay windows".into())
        }
    }

    fn pump_messages() {
        let mut msg = MSG::default();
        unsafe {
            while PeekMessageW(&mut msg, HWND::default(), 0, 0, PM_REMOVE).as_bool() {
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    }

    // --- painting -----------------------------------------------------------

    unsafe fn fill_solid(hdc: HDC, rc: &RECT, color: COLORREF) {
        let brush = CreateSolidBrush(color);
        FillRect(hdc, rc, brush);
        let _ = DeleteObject(HGDIOBJ(brush.0));
    }

    unsafe fn draw_text(hdc: HDC, text: &str, rc: &mut RECT, format: DRAW_TEXT_FORMAT, color: COLORREF) {
        let mut buffer = wide(text);
        // DrawTextW takes the text slice without the trailing NUL.
        let len = buffer.len().saturating_sub(1);
        let text_slice = &mut buffer[..len];
        SetBkMode(hdc, TRANSPARENT);
        SetTextColor(hdc, color);
        let _ = DrawTextW(hdc, text_slice, rc as *mut RECT, format);
    }

    unsafe fn paint_button(hdc: HDC, rect: (i32, i32, i32, i32), caption: &str, fill: COLORREF, scale: f64) {
        let brush = CreateSolidBrush(fill);
        let pen = CreatePen(PS_SOLID, 1, fill);
        let old_brush = SelectObject(hdc, HGDIOBJ(brush.0));
        let old_pen = SelectObject(hdc, HGDIOBJ(pen.0));
        let radius = ((rect.3 as f64) * 0.45).round() as i32;
        let _ = RoundRect(hdc, rect.0, rect.1, rect.0 + rect.2, rect.1 + rect.3, radius * 2, radius * 2);
        let _ = scale;
        let mut text_rc = RECT { left: rect.0, top: rect.1, right: rect.0 + rect.2, bottom: rect.1 + rect.3 };
        let format = DRAW_TEXT_FORMAT(DT_CENTER.0 | DT_VCENTER.0 | DT_SINGLELINE.0 | DT_NOPREFIX.0);
        draw_text(hdc, caption, &mut text_rc, format, WHITE);
        SelectObject(hdc, old_pen);
        SelectObject(hdc, old_brush);
        let _ = DeleteObject(HGDIOBJ(pen.0));
        let _ = DeleteObject(HGDIOBJ(brush.0));
    }

    unsafe fn paint_bar(hwnd: HWND) {
        let paused = super::lock_state().bar_state() == BarState::Paused;
        let scale = dpi_scale();
        let layout = bar_layout(paused, scale);
        let mut ps = PAINTSTRUCT::default();
        let hdc = BeginPaint(hwnd, &mut ps);
        let mut rc = RECT::default();
        let _ = GetClientRect(hwnd, &mut rc);
        fill_solid(hdc, &rc, KEY_COLOR);

        // Rounded pill background.
        let pill_brush = CreateSolidBrush(PILL_BG);
        let pill_pen = CreatePen(PS_SOLID, 1, PILL_BORDER);
        let old_brush = SelectObject(hdc, HGDIOBJ(pill_brush.0));
        let old_pen = SelectObject(hdc, HGDIOBJ(pill_pen.0));
        let pill_radius = layout.height.max(2);
        let _ = RoundRect(hdc, 0, 0, layout.width, layout.height, pill_radius, pill_radius);

        // Label typography (Malgun Gothic covers the Korean captions on every Windows locale).
        let face = wide("Malgun Gothic");
        let font_height = -((12.5 * scale).round() as i32).max(10);
        let font = CreateFontW(
            font_height,
            0,
            0,
            0,
            FW_SEMIBOLD.0 as i32,
            0,
            0,
            0,
            DEFAULT_CHARSET.0 as u32,
            OUT_DEFAULT_PRECIS.0 as u32,
            CLIP_DEFAULT_PRECIS.0 as u32,
            CLEARTYPE_QUALITY.0 as u32,
            DEFAULT_PITCH.0 as u32,
            PCWSTR(face.as_ptr()),
        );
        let old_font = SelectObject(hdc, HGDIOBJ(font.0));

        let left_format = DRAW_TEXT_FORMAT(DT_LEFT.0 | DT_VCENTER.0 | DT_SINGLELINE.0 | DT_NOPREFIX.0);
        let mut text_rc = RECT {
            left: layout.text.0,
            top: layout.text.1,
            right: layout.text.0 + layout.text.2,
            bottom: layout.text.1 + layout.text.3,
        };
        draw_text(hdc, bar_label(paused), &mut text_rc, left_format, rgb(0xF2, 0xF4, 0xF7));

        paint_button(hdc, layout.primary, primary_caption(paused), PAUSE_BG, scale);
        paint_button(hdc, layout.stop, STOP_CAPTION, STOP_BG, scale);

        SelectObject(hdc, old_font);
        let _ = DeleteObject(HGDIOBJ(font.0));
        SelectObject(hdc, old_pen);
        SelectObject(hdc, old_brush);
        let _ = DeleteObject(HGDIOBJ(pill_pen.0));
        let _ = DeleteObject(HGDIOBJ(pill_brush.0));
        let _ = EndPaint(hwnd, &ps);
    }

    // --- overlay thread -----------------------------------------------------

    /// DPI scale used by the software cursor rasterizer.
    fn cursor_scale() -> f32 {
        dpi_scale() as f32
    }

    struct OverlayWindows {
        cursor: HWND,
        bar: HWND,
        cursor_shown: bool,
        bar_shown: bool,
        bar_paused: bool,
        /// Current cursor hotspot position in device pixels.
        cursor_position: (i32, i32),
        /// Pure-Rust rasterizer (cached idle frame) + 32-bit premultiplied layered surface for
        /// the current DPI scale; created lazily on first show.
        cursor_rasterizer: Option<CursorRasterizer>,
        cursor_surface: Option<LayeredSurface>,
        cursor_scale: f32,
        /// True while an animated ripple frame (not the idle base frame) is on screen.
        ripple_on_screen: bool,
    }

    impl OverlayWindows {
        unsafe fn create() -> Result<Self, String> {
            let hinst: HINSTANCE = GetModuleHandleW(PCWSTR::null()).map_err(|e| format!("GetModuleHandleW failed: {}", e))?.into();
            ensure_classes(hinst)?;
            let scale = cursor_scale();
            let (cursor_w, cursor_h, _, _) = cursor_raster::cursor_metrics(scale);
            let cursor_ex = WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE;
            let cursor = CreateWindowExW(
                cursor_ex,
                PCWSTR(cursor_class().as_ptr()),
                PCWSTR::null(),
                WS_POPUP,
                0,
                0,
                cursor_w as i32,
                cursor_h as i32,
                HWND::default(),
                None,
                hinst,
                None,
            )
            .map_err(|e| format!("CreateWindowExW(ai cursor) failed: {}", e))?;
            // The cursor window is a 32-bit premultiplied-alpha layered window: its pixels are
            // uploaded with UpdateLayeredWindow(ULW_ALPHA) from a DIBSection, so no GDI color
            // key (SetLayeredWindowAttributes) is used and soft alpha edges blend cleanly.
            let cursor_affinity = SetWindowDisplayAffinity(cursor, WDA_EXCLUDEFROMCAPTURE).is_ok();

            let bar_ex = WS_EX_LAYERED | WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE;
            let layout = bar_layout(false, dpi_scale());
            let bar = CreateWindowExW(
                bar_ex,
                PCWSTR(bar_class().as_ptr()),
                PCWSTR::null(),
                WS_POPUP,
                0,
                0,
                layout.width,
                layout.height,
                HWND::default(),
                None,
                hinst,
                None,
            )
            .map_err(|e| format!("CreateWindowExW(control bar) failed: {}", e))?;
            if let Err(e) = SetLayeredWindowAttributes(bar, KEY_COLOR, 0, LWA_COLORKEY) {
                let _ = DestroyWindow(bar);
                let _ = DestroyWindow(cursor);
                return Err(format!("SetLayeredWindowAttributes(bar) failed: {}", e));
            }
            let bar_affinity = SetWindowDisplayAffinity(bar, WDA_EXCLUDEFROMCAPTURE).is_ok();
            // Best effort: older Windows builds do not support WDA_EXCLUDEFROMCAPTURE (10 2004+).
            super::set_exclude_from_capture(cursor_affinity && bar_affinity);
            CURSOR_HWND.with(|c| c.set(cursor.0 as isize));
            BAR_HWND.with(|b| b.set(bar.0 as isize));
            Ok(Self {
                cursor,
                bar,
                cursor_shown: false,
                bar_shown: false,
                bar_paused: false,
                cursor_position: (0, 0),
                cursor_rasterizer: None,
                cursor_surface: None,
                cursor_scale: scale,
                ripple_on_screen: false,
            })
        }

        /// (Re)build the software rasterizer and premultiplied DIB surface when the DPI scale
        /// changes. Returns the hotspot offset (device px) inside the cursor frame.
        unsafe fn ensure_cursor_resources(&mut self) -> Result<(i32, i32), String> {
            let scale = cursor_scale();
            let rebuild = self.cursor_rasterizer.is_none()
                || self.cursor_surface.is_none()
                || (self.cursor_scale - scale).abs() > 1e-6;
            if rebuild {
                // Drop the old DIB surface first, then build the new rasterizer/surface.
                self.cursor_surface = None;
                self.cursor_rasterizer = None;
                let (w, h, hx, hy) = cursor_raster::cursor_metrics(scale);
                let rasterizer = CursorRasterizer::new(scale);
                let surface = LayeredSurface::new(self.cursor, w as i32, h as i32)?;
                self.cursor_rasterizer = Some(rasterizer);
                self.cursor_surface = Some(surface);
                self.cursor_scale = scale;
                Ok((hx, hy))
            } else {
                Ok(self.cursor_rasterizer.as_ref().map(|r| r.hotspot()).unwrap_or((0, 0)))
            }
        }

        /// Upload `frame` to the layered cursor window at the current cursor position.
        unsafe fn upload_cursor_frame(&mut self, frame: &Frame) -> Result<(), String> {
            let hotspot = self.cursor_rasterizer.as_ref().map(|r| r.hotspot()).unwrap_or((0, 0));
            let origin = (self.cursor_position.0 - hotspot.0, self.cursor_position.1 - hotspot.1);
            match self.cursor_surface.as_mut() {
                Some(surface) => surface.present(frame, origin),
                None => Err("cursor surface is not ready".into()),
            }
        }

        /// Show the idle cursor frame (no click ripple).
        unsafe fn present_idle_cursor(&mut self) -> Result<(), String> {
            let frame = match self.cursor_rasterizer.as_ref() {
                Some(rasterizer) => rasterizer.base_frame().clone(),
                None => return Err("cursor rasterizer is not ready".into()),
            };
            self.upload_cursor_frame(&frame)?;
            self.ripple_on_screen = false;
            Ok(())
        }

        /// Upload the cursor frame with the ripple at normalised progress `t` (`None` = idle).
        unsafe fn present_cursor(&mut self, ripple: Option<f32>) -> Result<(), String> {
            match (ripple, self.cursor_rasterizer.as_ref()) {
                (Some(t), Some(rasterizer)) => {
                    let frame = rasterizer.frame(Some(t));
                    self.upload_cursor_frame(&frame)?;
                    self.ripple_on_screen = true;
                    Ok(())
                }
                _ => self.present_idle_cursor(),
            }
        }

        unsafe fn place_bar(&mut self, paused: bool) {
            let scale = dpi_scale();
            let layout = bar_layout(paused, scale);
            let screen_w = GetSystemMetrics(SM_CXSCREEN).max(0);
            let x = ((screen_w - layout.width) / 2).max(0);
            let y = ((12.0 * scale).round()) as i32;
            let _ = SetWindowPos(self.bar, HWND_TOPMOST, x, y, layout.width, layout.height, SWP_NOACTIVATE);
            self.bar_paused = paused;
            let margin = (8.0 * scale).round() as i32;
            super::set_bar_zone(Some((x - margin, y - margin, x + layout.width + margin, y + layout.height + margin)));
            let _ = InvalidateRect(self.bar, None, true);
        }

        unsafe fn show(&mut self, x: i32, y: i32) -> Result<(), String> {
            self.cursor_position = (x, y);
            // Build + upload the idle frame before showing so the first visible frame is sharp.
            self.ensure_cursor_resources()?;
            self.present_idle_cursor()?;
            self.place_bar(false);
            if !self.bar_shown {
                let _ = ShowWindow(self.bar, SW_SHOWNOACTIVATE);
                self.bar_shown = true;
            }
            if !self.cursor_shown {
                let _ = ShowWindow(self.cursor, SW_SHOWNOACTIVATE);
                self.cursor_shown = true;
            }
            Ok(())
        }

        unsafe fn move_cursor(&mut self, x: i32, y: i32) {
            self.cursor_position = (x, y);
            if self.cursor_shown {
                // The layered surface content is unchanged; just move the window with it.
                if let Some(rasterizer) = self.cursor_rasterizer.as_ref() {
                    let (hx, hy) = rasterizer.hotspot();
                    let _ = SetWindowPos(self.cursor, HWND_TOPMOST, x - hx, y - hy, 0, 0, SWP_NOACTIVATE | SWP_NOSIZE);
                }
            } else if super::lock_state().cursor_visible() {
                if self.ensure_cursor_resources().is_ok() {
                    let _ = self.present_cursor(None);
                    if !self.cursor_shown {
                        let _ = ShowWindow(self.cursor, SW_SHOWNOACTIVATE);
                        self.cursor_shown = true;
                    }
                }
            }
        }

        unsafe fn pulse(&mut self, x: i32, y: i32) {
            self.cursor_position = (x, y);
            if !self.cursor_shown {
                return;
            }
            let progress = super::lock_state().pulse_progress(super::now_ms());
            let _ = self.present_cursor(progress);
        }

        unsafe fn set_paused(&mut self, paused: bool) {
            if paused {
                if self.cursor_shown {
                    let _ = ShowWindow(self.cursor, SW_HIDE);
                    self.cursor_shown = false;
                }
                self.ripple_on_screen = false;
                self.place_bar(true);
            } else {
                let position = super::lock_state().position();
                self.cursor_position = position;
                if self.ensure_cursor_resources().is_ok() {
                    let _ = self.present_cursor(None);
                }
                if !self.cursor_shown {
                    let _ = ShowWindow(self.cursor, SW_SHOWNOACTIVATE);
                    self.cursor_shown = true;
                }
                self.place_bar(false);
            }
        }

        unsafe fn hide(&mut self) {
            if self.cursor_shown {
                let _ = ShowWindow(self.cursor, SW_HIDE);
                self.cursor_shown = false;
            }
            if self.bar_shown {
                let _ = ShowWindow(self.bar, SW_HIDE);
                self.bar_shown = false;
            }
            self.ripple_on_screen = false;
            self.bar_paused = false;
            super::set_bar_zone(None);
        }

        /// Animate the click ripple (cubic ease-out expanding ring, fading alpha) while the
        /// cursor window is visible, then restore the idle cursor frame once it expires.
        unsafe fn tick(&mut self) {
            if !self.cursor_shown {
                return;
            }
            let now = super::now_ms();
            let (progress, expired) = {
                let mut state = super::lock_state();
                let progress = state.pulse_progress(now);
                let expired = state.clear_expired_pulse(now);
                (progress, expired)
            };
            if progress.is_some() {
                // Tick every ~8 ms while the ripple runs: re-upload the eased ripple frame.
                let _ = self.present_cursor(progress);
            } else if expired || self.ripple_on_screen {
                let _ = self.present_cursor(None);
            }
        }

        unsafe fn destroy(self) {
            super::set_bar_zone(None);
            let OverlayWindows { cursor, bar, cursor_surface, .. } = self;
            // Drop the premultiplied DIB surface before destroying its layered window.
            drop(cursor_surface);
            let _ = DestroyWindow(cursor);
            let _ = DestroyWindow(bar);
            CURSOR_HWND.with(|c| c.set(0));
            BAR_HWND.with(|b| b.set(0));
        }
    }

    static TX: OnceLock<Mutex<Option<Sender<OverlayCommand>>>> = OnceLock::new();

    fn sender() -> Option<Sender<OverlayCommand>> {
        let cell = TX.get_or_init(|| Mutex::new(None));
        let mut guard = cell.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.is_none() {
            let (tx, rx) = mpsc::channel::<OverlayCommand>();
            match thread::Builder::new().name("brc-overlay".into()).spawn(move || run_overlay(rx)) {
                Ok(_) => *guard = Some(tx),
                Err(error) => eprintln!("brc-gui-helper: overlay thread could not start: {}", error),
            }
        }
        guard.clone()
    }

    /// Queue a command for the overlay thread (starts the thread on first use).
    pub fn send(command: OverlayCommand) {
        if let Some(tx) = sender() {
            let _ = tx.send(command);
        }
    }

    /// Stop the overlay thread if it was ever started.
    pub fn shutdown_thread() {
        let Some(cell) = TX.get() else {
            return;
        };
        let guard = cell.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(tx) = guard.as_ref() {
            let _ = tx.send(OverlayCommand::Shutdown);
        }
    }

    fn apply(windows: &mut Option<OverlayWindows>, command: OverlayCommand) -> Result<(), String> {
        if command == OverlayCommand::Hide || command == OverlayCommand::Shutdown {
            if let Some(w) = windows.as_mut() {
                unsafe { w.hide() };
            }
            return Ok(());
        }
        if windows.is_none() {
            *windows = Some(unsafe { OverlayWindows::create()? });
        }
        let w = windows.as_mut().expect("overlay windows were just created");
        unsafe {
            match command {
                OverlayCommand::Show { x, y } => w.show(x, y)?,
                OverlayCommand::Move { x, y } => w.move_cursor(x, y),
                OverlayCommand::Pulse { x, y } => w.pulse(x, y),
                OverlayCommand::SetPaused(paused) => w.set_paused(paused),
                OverlayCommand::Hide | OverlayCommand::Shutdown => {}
            }
        }
        Ok(())
    }

    fn run_overlay(rx: Receiver<OverlayCommand>) {
        let mut windows: Option<OverlayWindows> = None;
        loop {
            let timeout = match windows.as_ref() {
                Some(w) if w.cursor_shown => Duration::from_millis(8),
                Some(_) => Duration::from_millis(30),
                None => Duration::from_millis(60),
            };
            match rx.recv_timeout(timeout) {
                Ok(OverlayCommand::Shutdown) | Err(RecvTimeoutError::Disconnected) => break,
                Ok(command) => {
                    if let Err(err) = apply(&mut windows, command) {
                        eprintln!("brc-gui-helper: overlay: {}", err);
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
            }
            let mut quit = false;
            loop {
                match rx.try_recv() {
                    Ok(OverlayCommand::Shutdown) => {
                        quit = true;
                        break;
                    }
                    Ok(command) => {
                        if let Err(err) = apply(&mut windows, command) {
                            eprintln!("brc-gui-helper: overlay: {}", err);
                        }
                    }
                    Err(_) => break,
                }
            }
            if quit {
                break;
            }
            pump_messages();
            if let Some(w) = windows.as_mut() {
                unsafe { w.tick() };
            }
        }
        if let Some(w) = windows.take() {
            unsafe { w.destroy() };
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn show_move_pause_resume_hide_state_machine() {
        let mut state = OverlayState::new();
        assert!(!state.is_active());
        assert_eq!(state.bar_state(), BarState::Hidden);
        // Moves before the overlay is shown are ignored.
        assert!(!state.move_to(10, 10));
        assert!(!state.pulse(10, 10, 0));

        state.show(100, 120);
        assert!(state.is_active());
        assert!(state.cursor_visible());
        assert!(state.bar_visible());
        assert_eq!(state.bar_state(), BarState::Active);
        assert_eq!(state.position(), (100, 120));
        assert!(state.move_to(200, 220));
        assert!(!state.move_to(200, 220));
        assert_eq!(state.position(), (200, 220));

        // [일시정지]: cursor hidden, bar stays visible in paused mode.
        state.set_paused(true);
        assert!(state.cursor_visible() == false);
        assert!(state.bar_visible());
        assert_eq!(state.bar_state(), BarState::Paused);
        assert!(state.move_to(300, 300)); // position is still tracked while paused
        assert_eq!(state.position(), (300, 300));

        // [재개]: cursor re-shown, active bar restored.
        state.set_paused(false);
        assert!(state.cursor_visible());
        assert_eq!(state.bar_state(), BarState::Active);

        // Hard stop / disarm hides everything.
        state.set_paused(true);
        state.hide();
        assert!(!state.is_active());
        assert!(!state.cursor_visible());
        assert!(!state.bar_visible());
        assert_eq!(state.bar_state(), BarState::Hidden);
        assert!(!state.exclude_from_capture());
        assert_eq!(state.bar_state().as_str(), "hidden");
    }

    #[test]
    fn pulse_ring_expands_and_expires() {
        let mut state = OverlayState::new();
        state.show(50, 60);
        assert_eq!(state.pulse_radius(1_000), None);
        assert_eq!(state.pulse_progress(1_000), None);
        assert!(state.pulse(51, 61, 1_000));
        assert_eq!(state.position(), (51, 61));
        let start = cursor_raster::RIPPLE_START_RADIUS;
        let end = cursor_raster::RIPPLE_END_RADIUS;
        let ttl = cursor_raster::RIPPLE_TTL_MS;
        assert_eq!(PULSE_TTL_MS, ttl);
        assert_eq!(state.pulse_progress(1_000), Some(0.0));
        assert_eq!(state.pulse_radius(1_000), Some(start.round() as i32));
        // Cubic ease-out: at half time the ring has already covered ~87% of its travel.
        assert_eq!(state.pulse_progress(1_000 + ttl / 2), Some(0.5));
        let mid = state.pulse_radius(1_000 + ttl / 2).unwrap();
        assert!(mid as f32 > start && (mid as f32) < end);
        assert!(mid as f32 >= start + 0.85 * (end - start));
        let late = state.pulse_radius(1_250).unwrap();
        assert!(late > mid);
        assert_eq!(state.pulse_radius(1_000 + ttl), None);
        assert_eq!(state.pulse_progress(1_000 + ttl), None);
        assert!(!state.clear_expired_pulse(1_200));
        assert!(state.clear_expired_pulse(1_300));
        assert!(!state.pulse_active());
        // Pause clears a running pulse; a hidden overlay ignores pulses completely.
        state.pulse(10, 10, 2_000);
        state.set_paused(true);
        assert!(!state.pulse_active());
        state.hide();
        assert!(!state.pulse(10, 10, 2_200));
    }

    #[test]
    fn status_json_exposes_overlay_fields() {
        let mut state = OverlayState::new();
        let hidden = state.status_json();
        assert_eq!(hidden["cursorVisible"], serde_json::json!(false));
        assert_eq!(hidden["controlBarVisible"], serde_json::json!(false));
        assert_eq!(hidden["barState"], serde_json::json!("hidden"));
        assert_eq!(hidden["excludeFromCapture"], serde_json::json!(false));

        state.show(1, 2);
        state.set_exclude_from_capture(true);
        let active = state.status_json();
        assert_eq!(active["cursorVisible"], serde_json::json!(true));
        assert_eq!(active["controlBarVisible"], serde_json::json!(true));
        assert_eq!(active["barState"], serde_json::json!("active"));
        assert_eq!(active["excludeFromCapture"], serde_json::json!(true));

        state.set_paused(true);
        let paused = state.status_json();
        assert_eq!(paused["cursorVisible"], serde_json::json!(false));
        assert_eq!(paused["controlBarVisible"], serde_json::json!(true));
        assert_eq!(paused["barState"], serde_json::json!("paused"));
    }

    #[test]
    fn bar_hit_test_maps_buttons_for_active_and_paused_layouts() {
        for scale in [1.0, 1.25, 1.5, 2.0] {
            let active = bar_layout(false, scale);
            let paused = bar_layout(true, scale);
            assert!(active.width > paused.width, "paused bar is narrower");
            assert!(active.height > 0 && active.primary.2 > 0 && active.stop.2 > 0);

            // Active: left button is [일시정지], right button is [중단].
            let pause_center = (active.primary.0 + active.primary.2 / 2, active.primary.1 + active.primary.3 / 2);
            let stop_center = (active.stop.0 + active.stop.2 / 2, active.stop.1 + active.stop.3 / 2);
            assert_eq!(hit_test_bar(false, scale, pause_center.0, pause_center.1), Some(BarButton::Pause));
            assert_eq!(hit_test_bar(false, scale, stop_center.0, stop_center.1), Some(BarButton::Stop));
            // Label area and edges pass clicks through to the app underneath.
            assert_eq!(hit_test_bar(false, scale, 2, 2), None);
            assert_eq!(hit_test_bar(false, scale, active.text.0 + 5, active.height / 2), None);
            assert_eq!(hit_test_bar(false, scale, active.width - 1, active.height - 1), None);

            // Paused: the left button becomes [재개], [중단] stays on the right.
            let resume_center = (paused.primary.0 + paused.primary.2 / 2, paused.primary.1 + paused.primary.3 / 2);
            let paused_stop = (paused.stop.0 + paused.stop.2 / 2, paused.stop.1 + paused.stop.3 / 2);
            assert_eq!(hit_test_bar(true, scale, resume_center.0, resume_center.1), Some(BarButton::Resume));
            assert_eq!(hit_test_bar(true, scale, paused_stop.0, paused_stop.1), Some(BarButton::Stop));
            assert_eq!(hit_test_bar(true, scale, 2, 2), None);
        }
        assert_eq!(bar_label(false), "AI 제어 중 · Esc×2");
        assert_eq!(bar_label(true), "일시정지됨");
        assert_eq!(primary_caption(false), "일시정지");
        assert_eq!(primary_caption(true), "재개");
        assert_eq!(STOP_CAPTION, "중단");
        assert_eq!(BarButton::Pause.as_str(), "pause");
        assert_eq!(BarButton::Resume.as_str(), "resume");
        assert_eq!(BarButton::Stop.as_str(), "stop");
    }
}
