//! Local user emergency interrupt / takeover.
//!
//! While a GUI control batch or session is active the helper installs low-level keyboard and mouse
//! hooks (`WH_KEYBOARD_LL` / `WH_MOUSE_LL`) on a dedicated watcher thread and removes them right
//! after. Physical input only — injected events (`LLKHF_INJECTED` / `LLMHF_INJECTED`) are ignored —
//! stops the agent immediately when either:
//!   * `Esc` is pressed twice within 1 second (the same held key's auto-repeat does not count), or
//!   * the physical mouse moves more than 12 px from where it was when the guard was armed.
//!
//! When triggered the global flag is set; the action executor aborts the current action/batch,
//! releases all held keys/buttons and reports the `GUI_USER_INTERRUPTED` error. The pure detection
//! state machine below compiles and is unit-tested on every OS.
//!
//! A second, *soft* state sits next to the hard stop: the local user can pause control from the
//! floating control bar (`[일시정지]` → `pause()`, `[재개]` → `resume()`). While paused the guard
//! hooks stay installed (so `[중단]` / Esc×2 / physical mouse still hard-stop) but any running or
//! next action answers `GUI_PAUSED` instead of touching the desktop. Resuming bumps `resumeSeq`
//! and re-seeds the physical mouse origin so the pointer the user moved while paused does not
//! immediately count as a takeover.
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

pub const ESC_WINDOW_MS: u64 = 1000;
pub const MOUSE_DEADZONE_PX: i32 = 12;
/// Grace before a physical mouse move becomes a hard stop while the floating control bar is
/// visible: it gives the local user time to reach the bar's `[일시정지]` / `[중단]` button with the
/// mouse (a bar button click or hovering the bar cancels the takeover).
pub const MOUSE_TAKEOVER_GRACE_MS: u64 = 600;
/// Upper bound on how long a continuously moving physical mouse can defer the takeover.
pub const MOUSE_TAKEOVER_MAX_DEFER_MS: u64 = 2000;
const VK_ESCAPE: u16 = 0x1B;

/// Milliseconds since the first call; monotonic and allocation-free for the hook callbacks.
fn now_ms() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_millis() as u64
}

/// Pure grace-window test: a deferred mouse takeover is due once `deadline_ms` (0 = none) passed.
pub fn mouse_takeover_due(deadline_ms: u64, now: u64) -> bool {
    deadline_ms != 0 && now >= deadline_ms
}

const REASON_NONE: u8 = 0;
const REASON_ESC_DOUBLE: u8 = 1;
const REASON_MOUSE_MOVE: u8 = 2;
const REASON_USER_BUTTON: u8 = 3;

static TRIGGERED: AtomicBool = AtomicBool::new(false);
static REASON: AtomicU8 = AtomicU8::new(REASON_NONE);
static ARMED: AtomicBool = AtomicBool::new(false);
static PAUSED: AtomicBool = AtomicBool::new(false);
static RESUME_SEQ: AtomicU32 = AtomicU32::new(0);
/// Deferred physical-mouse takeover: deadline (ms) and the first time it was deferred.
static PENDING_MOUSE_DEADLINE: AtomicU64 = AtomicU64::new(0);
static PENDING_MOUSE_STARTED: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InterruptReason {
    None,
    EscDouble,
    MouseMove,
    /// The local user pressed the floating control bar's `[중단]` button.
    UserButton,
}

impl InterruptReason {
    pub fn as_str(self) -> &'static str {
        match self {
            InterruptReason::None => "none",
            InterruptReason::EscDouble => "esc_double",
            InterruptReason::MouseMove => "mouse_move",
            InterruptReason::UserButton => "user_button",
        }
    }

    pub fn code(self) -> u8 {
        match self {
            InterruptReason::None => REASON_NONE,
            InterruptReason::EscDouble => REASON_ESC_DOUBLE,
            InterruptReason::MouseMove => REASON_MOUSE_MOVE,
            InterruptReason::UserButton => REASON_USER_BUTTON,
        }
    }

    fn from_code(code: u8) -> Self {
        match code {
            REASON_ESC_DOUBLE => InterruptReason::EscDouble,
            REASON_MOUSE_MOVE => InterruptReason::MouseMove,
            REASON_USER_BUTTON => InterruptReason::UserButton,
            _ => InterruptReason::None,
        }
    }
}

/// Pure detection logic for `Esc`×2 within the window and physical mouse movement past the deadzone.
#[derive(Debug, Clone)]
pub struct InterruptDetector {
    esc_window_ms: u64,
    deadzone_px: i32,
    esc_down: bool,
    last_esc_press_ms: Option<u64>,
    mouse_origin: Option<(i32, i32)>,
    reason: InterruptReason,
}

impl Default for InterruptDetector {
    fn default() -> Self {
        Self::new(ESC_WINDOW_MS, MOUSE_DEADZONE_PX)
    }
}

impl InterruptDetector {
    pub fn new(esc_window_ms: u64, deadzone_px: i32) -> Self {
        Self {
            esc_window_ms,
            deadzone_px: deadzone_px.max(0),
            esc_down: false,
            last_esc_press_ms: None,
            mouse_origin: None,
            reason: InterruptReason::None,
        }
    }

    pub fn triggered(&self) -> bool {
        self.reason != InterruptReason::None
    }

    /// Clear any trigger and Esc history. The mouse origin is left as configured by the caller.
    pub fn reset(&mut self) {
        self.esc_down = false;
        self.last_esc_press_ms = None;
        self.reason = InterruptReason::None;
    }

    /// Reset and set the physical mouse reference point captured when the guard was armed.
    pub fn reset_with_origin(&mut self, cursor: Option<(i32, i32)>) {
        self.reset();
        self.mouse_origin = cursor;
    }

    /// Move only the physical mouse reference point (keeps the Esc history untouched). Used while
    /// the pointer hovers the floating bar so aiming at its buttons never counts as a takeover.
    pub fn reseed_mouse_origin(&mut self, origin: (i32, i32)) {
        self.mouse_origin = Some(origin);
    }

    /// Feed one keyboard event. Only physical (non-injected) `Esc` presses count; the second
    /// distinct press within `esc_window_ms` of the first triggers. Held-key auto-repeat
    /// (`esc_down` until a key-up) is ignored.
    pub fn on_key(&mut self, vk: u16, key_down: bool, injected: bool, now_ms: u64) -> InterruptReason {
        if self.triggered() {
            return self.reason;
        }
        if injected || vk != VK_ESCAPE {
            return InterruptReason::None;
        }
        if !key_down {
            self.esc_down = false;
            return InterruptReason::None;
        }
        if self.esc_down {
            return InterruptReason::None;
        }
        self.esc_down = true;
        if let Some(previous) = self.last_esc_press_ms {
            if now_ms >= previous && now_ms - previous <= self.esc_window_ms {
                self.reason = InterruptReason::EscDouble;
                return self.reason;
            }
        }
        self.last_esc_press_ms = Some(now_ms);
        InterruptReason::None
    }

    /// Feed one mouse move sample (screen coordinates). Physical (non-injected) movement farther
    /// than the deadzone from the armed origin triggers; the first sample becomes the origin when
    /// none was captured at arm time. Injected moves from the agent itself are ignored.
    pub fn on_mouse_move(&mut self, x: i32, y: i32, injected: bool) -> InterruptReason {
        if self.triggered() {
            return self.reason;
        }
        if injected {
            return InterruptReason::None;
        }
        match self.mouse_origin {
            None => {
                self.mouse_origin = Some((x, y));
                InterruptReason::None
            }
            Some((ox, oy)) => {
                let dx = x as i64 - ox as i64;
                let dy = y as i64 - oy as i64;
                let limit = self.deadzone_px as i64;
                if dx * dx + dy * dy > limit * limit {
                    self.reason = InterruptReason::MouseMove;
                    self.reason
                } else {
                    InterruptReason::None
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Process-wide guard state and protocol status
// ---------------------------------------------------------------------------

pub fn is_triggered() -> bool {
    if TRIGGERED.load(Ordering::SeqCst) {
        return true;
    }
    let deadline = PENDING_MOUSE_DEADLINE.load(Ordering::SeqCst);
    if !mouse_takeover_due(deadline, now_ms()) {
        return false;
    }
    // The grace window elapsed without a bar interaction: the physical mouse move is a takeover.
    cancel_pending_mouse_takeover();
    mark_triggered(InterruptReason::MouseMove.code());
    TRIGGERED.load(Ordering::SeqCst)
}

/// Defer the physical-mouse takeover for a short grace window (refreshed while the user keeps
/// moving the mouse, capped at `MOUSE_TAKEOVER_MAX_DEFER_MS` from the first movement).
pub fn defer_mouse_takeover(now: u64) {
    let started = PENDING_MOUSE_STARTED.load(Ordering::SeqCst);
    if started == 0 {
        PENDING_MOUSE_STARTED.store(now.max(1), Ordering::SeqCst);
        PENDING_MOUSE_DEADLINE.store(now.max(1) + MOUSE_TAKEOVER_GRACE_MS, Ordering::SeqCst);
        return;
    }
    let cap = started + MOUSE_TAKEOVER_MAX_DEFER_MS;
    let extended = (now + MOUSE_TAKEOVER_GRACE_MS).min(cap);
    let current = PENDING_MOUSE_DEADLINE.load(Ordering::SeqCst);
    if extended > current {
        PENDING_MOUSE_DEADLINE.store(extended, Ordering::SeqCst);
    }
}

/// Cancel a deferred mouse takeover (bar button click / pointer over the bar / new arm).
pub fn cancel_pending_mouse_takeover() {
    PENDING_MOUSE_DEADLINE.store(0, Ordering::SeqCst);
    PENDING_MOUSE_STARTED.store(0, Ordering::SeqCst);
}

pub fn is_armed() -> bool {
    ARMED.load(Ordering::SeqCst)
}

/// True while the local user paused control from the floating bar (`[일시정지]`).
pub fn is_paused() -> bool {
    PAUSED.load(Ordering::SeqCst)
}

/// Monotonic counter incremented on every `[재개]` (resume).
pub fn resume_seq() -> u32 {
    RESUME_SEQ.load(Ordering::SeqCst)
}

pub fn reason() -> &'static str {
    InterruptReason::from_code(REASON.load(Ordering::SeqCst)).as_str()
}

/// Hard stop triggered by the control bar's `[중단]` button (same effect as Esc×2).
pub fn trigger_user_button() {
    mark_triggered(InterruptReason::UserButton.code());
}

/// Soft pause from the control bar's `[일시정지]`: stops injections without ending the session.
/// Returns false when nothing is armed or control was already hard-stopped.
pub fn pause() -> bool {
    if is_triggered() || !is_armed() {
        return false;
    }
    PAUSED.store(true, Ordering::SeqCst);
    true
}

/// Resume from `[재개]`: clears the pause, bumps `resumeSeq` and re-seeds the physical mouse
/// origin so pointer movement while paused never counts as a takeover. A hard stop wins.
pub fn resume() -> GuardStatus {
    let rt = lock_runtime();
    if is_triggered() || !PAUSED.load(Ordering::SeqCst) {
        return status_locked(&rt);
    }
    PAUSED.store(false, Ordering::SeqCst);
    RESUME_SEQ.fetch_add(1, Ordering::SeqCst);
    cancel_pending_mouse_takeover();
    if rt.armed {
        let origin = hooks::cursor_position();
        if let Ok(mut slot) = DETECTOR.lock() {
            if let Some(detector) = slot.as_mut() {
                detector.reset_with_origin(origin);
            }
        }
    }
    status_locked(&rt)
}

fn mark_triggered(code: u8) {
    let _ = REASON.compare_exchange(REASON_NONE, code, Ordering::SeqCst, Ordering::SeqCst);
    TRIGGERED.store(true, Ordering::SeqCst);
}

fn clear_triggered() {
    REASON.store(REASON_NONE, Ordering::SeqCst);
    TRIGGERED.store(false, Ordering::SeqCst);
    cancel_pending_mouse_takeover();
}

#[derive(Debug, Clone)]
pub struct GuardStatus {
    pub armed: bool,
    pub explicit: bool,
    pub triggered: bool,
    pub reason: &'static str,
    pub paused: bool,
    pub resume_seq: u32,
    pub available: bool,
    pub esc_window_ms: u64,
    pub deadzone_px: i32,
    pub note: Option<String>,
}

impl GuardStatus {
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "armed": self.armed,
            "explicit": self.explicit,
            "triggered": self.triggered,
            "reason": self.reason,
            "paused": self.paused,
            "resumeSeq": self.resume_seq,
            "available": self.available,
            "escWindowMs": self.esc_window_ms,
            "mouseDeadzonePx": self.deadzone_px,
            "note": self.note,
        })
    }
}

struct GuardRuntime {
    armed: bool,
    explicit: bool,
    available: bool,
    note: Option<String>,
    #[cfg(windows)]
    session: Option<hooks::HookSession>,
}

const fn initial_runtime() -> GuardRuntime {
    GuardRuntime {
        armed: false,
        explicit: false,
        available: true,
        note: None,
        #[cfg(windows)]
        session: None,
    }
}

static RUNTIME: Mutex<GuardRuntime> = Mutex::new(initial_runtime());
static DETECTOR: Mutex<Option<InterruptDetector>> = Mutex::new(None);

fn status_locked(rt: &GuardRuntime) -> GuardStatus {
    GuardStatus {
        armed: rt.armed,
        explicit: rt.explicit,
        triggered: is_triggered(),
        reason: reason(),
        paused: PAUSED.load(Ordering::SeqCst),
        resume_seq: RESUME_SEQ.load(Ordering::SeqCst),
        available: rt.available,
        esc_window_ms: ESC_WINDOW_MS,
        deadzone_px: MOUSE_DEADZONE_PX,
        note: rt.note.clone(),
    }
}

fn install_locked(rt: &mut GuardRuntime, explicit: bool) {
    clear_triggered();
    PAUSED.store(false, Ordering::SeqCst);
    let origin = hooks::cursor_position();
    if let Ok(mut slot) = DETECTOR.lock() {
        let mut detector = InterruptDetector::new(ESC_WINDOW_MS, MOUSE_DEADZONE_PX);
        detector.reset_with_origin(origin);
        *slot = Some(detector);
    }
    match hooks::install() {
        Ok(session) => {
            #[cfg(windows)]
            {
                rt.session = Some(session);
            }
            #[cfg(not(windows))]
            let _ = session;
            rt.armed = true;
            rt.explicit = explicit;
            rt.available = true;
            rt.note = None;
            ARMED.store(true, Ordering::SeqCst);
        }
        Err(message) => {
            rt.armed = false;
            rt.explicit = false;
            rt.available = false;
            rt.note = Some(message);
            ARMED.store(false, Ordering::SeqCst);
        }
    }
}

/// Auto-arm for the duration of a single action batch. No-op when an explicit guard is already armed.
pub fn arm_auto() -> GuardStatus {
    let mut rt = lock_runtime();
    if rt.armed {
        return status_locked(&rt);
    }
    install_locked(&mut rt, false);
    status_locked(&rt)
}

/// Explicit arm for a whole GUI control session (`interrupt_arm`); resets any previous trigger.
pub fn arm_explicit() -> GuardStatus {
    let mut rt = lock_runtime();
    if rt.armed {
        rt.explicit = true;
        clear_triggered();
        PAUSED.store(false, Ordering::SeqCst);
        let origin = hooks::cursor_position();
        if let Ok(mut slot) = DETECTOR.lock() {
            if let Some(detector) = slot.as_mut() {
                detector.reset_with_origin(origin);
            }
        }
        return status_locked(&rt);
    }
    install_locked(&mut rt, true);
    status_locked(&rt)
}

/// Remove the hooks and clear the armed state. A previous trigger reason stays reported until the
/// next arm resets it, so callers can read why the batch stopped.
pub fn disarm() -> GuardStatus {
    let mut rt = lock_runtime();
    if rt.armed {
        #[cfg(windows)]
        if let Some(session) = rt.session.take() {
            session.stop();
        }
        rt.armed = false;
        rt.explicit = false;
        ARMED.store(false, Ordering::SeqCst);
        PAUSED.store(false, Ordering::SeqCst);
        cancel_pending_mouse_takeover();
        if let Ok(mut slot) = DETECTOR.lock() {
            *slot = None;
        }
    }
    status_locked(&rt)
}

pub fn status() -> GuardStatus {
    let rt = lock_runtime();
    status_locked(&rt)
}

fn lock_runtime() -> std::sync::MutexGuard<'static, GuardRuntime> {
    RUNTIME.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[cfg(windows)]
mod hooks {
    use super::{mark_triggered, now_ms, InterruptReason, DETECTOR};
    use std::sync::mpsc;
    use std::thread::{self, JoinHandle};
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, POINT, WPARAM};
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::System::Threading::GetCurrentThreadId;
    use windows::Win32::UI::WindowsAndMessaging::{
        CallNextHookEx, DispatchMessageW, GetCursorPos, GetMessageW, PostThreadMessageW, SetWindowsHookExW,
        TranslateMessage, UnhookWindowsHookEx, KBDLLHOOKSTRUCT, LLKHF_INJECTED, LLKHF_LOWER_IL_INJECTED,
        LLMHF_INJECTED, LLMHF_LOWER_IL_INJECTED, MSLLHOOKSTRUCT, MSG, WH_KEYBOARD_LL, WH_MOUSE_LL, WM_KEYDOWN,
        WM_KEYUP, WM_MOUSEMOVE, WM_QUIT, WM_SYSKEYDOWN, WM_SYSKEYUP, HHOOK,
    };

    pub struct HookSession {
        thread_id: u32,
        join: Option<JoinHandle<()>>,
    }

    impl HookSession {
        pub fn stop(mut self) {
            unsafe {
                let _ = PostThreadMessageW(self.thread_id, WM_QUIT, WPARAM(0), LPARAM(0));
            }
            if let Some(join) = self.join.take() {
                let _ = join.join();
            }
        }
    }

    pub fn cursor_position() -> Option<(i32, i32)> {
        unsafe {
            let mut point = POINT::default();
            if GetCursorPos(&mut point).is_ok() {
                Some((point.x, point.y))
            } else {
                None
            }
        }
    }

    /// Install `WH_KEYBOARD_LL` + `WH_MOUSE_LL` on a dedicated watcher thread with a message loop.
    pub fn install() -> Result<HookSession, String> {
        let (tx, rx) = mpsc::channel::<Result<u32, String>>();
        let join = thread::Builder::new()
            .name("brc-interrupt-guard".into())
            .spawn(move || unsafe {
                let hinst: HINSTANCE = match GetModuleHandleW(PCWSTR::null()) {
                    Ok(module) => module.into(),
                    Err(error) => {
                        let _ = tx.send(Err(format!("GetModuleHandleW failed: {}", error)));
                        return;
                    }
                };
                let keyboard = match SetWindowsHookExW(WH_KEYBOARD_LL, Some(keyboard_hook), hinst, 0) {
                    Ok(hook) => hook,
                    Err(error) => {
                        let _ = tx.send(Err(format!("SetWindowsHookExW(WH_KEYBOARD_LL) failed: {}", error)));
                        return;
                    }
                };
                let mouse = match SetWindowsHookExW(WH_MOUSE_LL, Some(mouse_hook), hinst, 0) {
                    Ok(hook) => hook,
                    Err(error) => {
                        let _ = UnhookWindowsHookEx(keyboard);
                        let _ = tx.send(Err(format!("SetWindowsHookExW(WH_MOUSE_LL) failed: {}", error)));
                        return;
                    }
                };
                let thread_id = GetCurrentThreadId();
                if tx.send(Ok(thread_id)).is_err() {
                    let _ = UnhookWindowsHookEx(keyboard);
                    let _ = UnhookWindowsHookEx(mouse);
                    return;
                }
                let mut msg = MSG::default();
                loop {
                    let ret = GetMessageW(&mut msg, HWND::default(), 0, 0);
                    if ret.0 <= 0 {
                        break;
                    }
                    let _ = TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
                let _ = UnhookWindowsHookEx(keyboard);
                let _ = UnhookWindowsHookEx(mouse);
            })
            .map_err(|error| format!("could not start the interrupt watcher thread: {}", error))?;
        match rx.recv_timeout(std::time::Duration::from_secs(5)) {
            Ok(Ok(thread_id)) => Ok(HookSession { thread_id, join: Some(join) }),
            Ok(Err(message)) => {
                let _ = join.join();
                Err(message)
            }
            Err(_) => Err("the interrupt watcher thread did not confirm the hooks in time".into()),
        }
    }

    unsafe extern "system" fn keyboard_hook(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
        if code >= 0 {
            let message = wparam.0 as u32;
            let is_down = message == WM_KEYDOWN || message == WM_SYSKEYDOWN;
            let is_up = message == WM_KEYUP || message == WM_SYSKEYUP;
            if is_down || is_up {
                let kb = &*(lparam.0 as *const KBDLLHOOKSTRUCT);
                let injected = (kb.flags.0 & (LLKHF_INJECTED.0 | LLKHF_LOWER_IL_INJECTED.0)) != 0;
                let vk = kb.vkCode as u16;
                let now = now_ms();
                if let Ok(mut slot) = DETECTOR.lock() {
                    if let Some(detector) = slot.as_mut() {
                        let reason = detector.on_key(vk, is_down, injected, now);
                        if reason != InterruptReason::None {
                            mark_triggered(reason.code());
                        }
                    }
                }
            }
        }
        CallNextHookEx(HHOOK::default(), code, wparam, lparam)
    }

    unsafe extern "system" fn mouse_hook(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
        if code >= 0 && wparam.0 as u32 == WM_MOUSEMOVE && !super::is_paused() {
            let ms = &*(lparam.0 as *const MSLLHOOKSTRUCT);
            let injected = (ms.flags & (LLMHF_INJECTED | LLMHF_LOWER_IL_INJECTED)) != 0;
            if !injected {
                // Aiming at / hovering the floating bar's buttons is never a takeover: cancel any
                // pending takeover and let the mouse origin follow the pointer over the bar.
                if let Some((left, top, right, bottom)) = crate::overlay::bar_zone() {
                    if ms.pt.x >= left && ms.pt.x <= right && ms.pt.y >= top && ms.pt.y <= bottom {
                        super::cancel_pending_mouse_takeover();
                        if let Ok(mut slot) = DETECTOR.lock() {
                            if let Some(detector) = slot.as_mut() {
                                detector.reseed_mouse_origin((ms.pt.x, ms.pt.y));
                            }
                        }
                        return CallNextHookEx(HHOOK::default(), code, wparam, lparam);
                    }
                }
            }
            let mut reason = InterruptReason::None;
            if let Ok(mut slot) = DETECTOR.lock() {
                if let Some(detector) = slot.as_mut() {
                    reason = detector.on_mouse_move(ms.pt.x, ms.pt.y, injected);
                }
            }
            if reason == InterruptReason::MouseMove {
                if crate::overlay::is_active() && !super::is_triggered() {
                    // Bar visible: give the user a short grace window to reach its buttons.
                    super::defer_mouse_takeover(now_ms());
                } else {
                    mark_triggered(reason.code());
                }
            } else if reason != InterruptReason::None {
                mark_triggered(reason.code());
            }
        }
        CallNextHookEx(HHOOK::default(), code, wparam, lparam)
    }
}

#[cfg(not(windows))]
mod hooks {
    pub fn cursor_position() -> Option<(i32, i32)> {
        None
    }

    pub fn install() -> Result<(), String> {
        Err("the local interrupt guard (WH_KEYBOARD_LL / WH_MOUSE_LL) is available only in the Windows helper".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn double_escape_within_one_second_triggers() {
        let mut det = InterruptDetector::default();
        assert_eq!(det.on_key(VK_ESCAPE, true, false, 1_000), InterruptReason::None);
        assert_eq!(det.on_key(VK_ESCAPE, false, false, 1_050), InterruptReason::None);
        assert_eq!(det.on_key(VK_ESCAPE, true, false, 1_600), InterruptReason::EscDouble);
        assert!(det.triggered());
        assert_eq!(det.reason.as_str(), "esc_double");
    }

    #[test]
    fn double_escape_beyond_one_second_does_not_trigger_and_restarts_the_window() {
        let mut det = InterruptDetector::default();
        assert_eq!(det.on_key(VK_ESCAPE, true, false, 0), InterruptReason::None);
        assert_eq!(det.on_key(VK_ESCAPE, false, false, 50), InterruptReason::None);
        // 1001 ms after the first press: too late, so this press becomes the new first press.
        assert_eq!(det.on_key(VK_ESCAPE, true, false, 1_001), InterruptReason::None);
        assert!(!det.triggered());
        assert_eq!(det.on_key(VK_ESCAPE, false, false, 1_010), InterruptReason::None);
        assert_eq!(det.on_key(VK_ESCAPE, true, false, 2_001), InterruptReason::EscDouble);
    }

    #[test]
    fn held_escape_auto_repeat_and_injected_escape_are_ignored() {
        let mut det = InterruptDetector::default();
        // Key repeat sends repeated key-downs without a key-up: only the first counts.
        assert_eq!(det.on_key(VK_ESCAPE, true, false, 0), InterruptReason::None);
        assert_eq!(det.on_key(VK_ESCAPE, true, false, 100), InterruptReason::None);
        assert_eq!(det.on_key(VK_ESCAPE, true, false, 200), InterruptReason::None);
        assert!(!det.triggered());
        // Injected (SendInput) Esc events never trigger or reset the physical history.
        assert_eq!(det.on_key(VK_ESCAPE, false, true, 210), InterruptReason::None);
        assert_eq!(det.on_key(VK_ESCAPE, true, true, 220), InterruptReason::None);
        assert_eq!(det.on_key(VK_ESCAPE, true, true, 230), InterruptReason::None);
        assert!(!det.triggered());
        // Other keys do not matter.
        assert_eq!(det.on_key(0x41, true, false, 240), InterruptReason::None);
        assert_eq!(det.on_key(0x41, false, false, 250), InterruptReason::None);
        assert_eq!(det.on_key(VK_ESCAPE, false, false, 260), InterruptReason::None);
        assert_eq!(det.on_key(VK_ESCAPE, true, false, 300), InterruptReason::EscDouble);
    }

    #[test]
    fn physical_mouse_movement_past_deadzone_triggers() {
        let mut det = InterruptDetector::default();
        det.reset_with_origin(Some((100, 100)));
        assert_eq!(det.on_mouse_move(105, 100, false), InterruptReason::None);
        assert_eq!(det.on_mouse_move(112, 100, false), InterruptReason::None); // exactly 12 px: allowed
        assert_eq!(det.on_mouse_move(100, 112, false), InterruptReason::None);
        assert!(!det.triggered());
        assert_eq!(det.on_mouse_move(113, 100, false), InterruptReason::MouseMove);
        assert!(det.triggered());
        assert_eq!(det.reason.as_str(), "mouse_move");
    }

    #[test]
    fn injected_mouse_movement_and_small_bumps_do_not_trigger() {
        let mut det = InterruptDetector::default();
        det.reset_with_origin(Some((500, 400)));
        // The agent's own SendInput moves are injected and must be ignored entirely.
        assert_eq!(det.on_mouse_move(900, 700, true), InterruptReason::None);
        assert_eq!(det.on_mouse_move(10, 10, true), InterruptReason::None);
        assert!(!det.triggered());
        // Tiny physical hand bumps inside the deadzone stay safe.
        assert_eq!(det.on_mouse_move(506, 404, false), InterruptReason::None);
        assert_eq!(det.on_mouse_move(495, 394, false), InterruptReason::None);
        assert!(!det.triggered());
    }

    #[test]
    fn mouse_origin_can_be_seeded_by_the_first_physical_sample() {
        let mut det = InterruptDetector::default();
        det.reset();
        assert_eq!(det.on_mouse_move(300, 300, false), InterruptReason::None);
        assert_eq!(det.on_mouse_move(309, 300, false), InterruptReason::None);
        assert_eq!(det.on_mouse_move(320, 300, false), InterruptReason::MouseMove);
    }

    #[test]
    fn mouse_takeover_grace_window_is_pure_and_bounded() {
        assert!(!mouse_takeover_due(0, 10_000)); // no pending takeover
        assert!(!mouse_takeover_due(1_600, 1_599));
        assert!(mouse_takeover_due(1_600, 1_600)); // grace elapsed -> takeover due
        // reseed_mouse_origin only moves the mouse reference; Esc history is untouched.
        let mut det = InterruptDetector::default();
        det.reset_with_origin(Some((100, 100)));
        assert_eq!(det.on_key(VK_ESCAPE, true, false, 0), InterruptReason::None);
        assert_eq!(det.on_key(VK_ESCAPE, false, false, 50), InterruptReason::None);
        det.reseed_mouse_origin((500, 500));
        assert_eq!(det.on_mouse_move(505, 505, false), InterruptReason::None); // small move near bar
        assert_eq!(det.on_mouse_move(520, 500, false), InterruptReason::MouseMove);
        det.reset_with_origin(Some((10, 10)));
        det.reseed_mouse_origin((500, 500));
        assert_eq!(det.on_key(VK_ESCAPE, true, false, 900), InterruptReason::None);
        assert_eq!(det.on_key(VK_ESCAPE, false, false, 930), InterruptReason::None);
        assert_eq!(det.on_key(VK_ESCAPE, true, false, 1_200), InterruptReason::EscDouble);
    }

    #[test]
    fn disarm_tears_down_cleanly_and_pause_requires_an_armed_guard() {
        // On non-Windows the hook install fails (available:false); on Windows CI the hooks may or
        // may not install in the runner session. Either way disarm must settle the global state:
        // not armed, not explicit, not paused, and pause() must refuse once disarmed.
        let armed = arm_explicit();
        assert_eq!(armed.paused, false);
        assert_eq!(armed.resume_seq, 0);
        #[cfg(not(windows))]
        assert!(!armed.armed && !armed.available);
        let disarmed = disarm();
        assert!(!disarmed.armed);
        assert!(!disarmed.explicit);
        assert!(!disarmed.paused);
        assert!(!is_paused());
        assert!(!pause(), "pause() must be refused while no guard is armed");
        let resumed = resume();
        assert_eq!(resumed.paused, false);
        assert_eq!(resumed.resume_seq, 0, "a refused resume does not bump resumeSeq");
    }

    #[test]
    fn user_button_reason_round_trips() {
        assert_eq!(InterruptReason::UserButton.as_str(), "user_button");
        assert_eq!(InterruptReason::UserButton.code(), REASON_USER_BUTTON);
        assert_eq!(InterruptReason::from_code(REASON_USER_BUTTON), InterruptReason::UserButton);
        assert_eq!(InterruptReason::from_code(REASON_ESC_DOUBLE), InterruptReason::EscDouble);
        assert_eq!(InterruptReason::from_code(REASON_MOUSE_MOVE), InterruptReason::MouseMove);
        assert_eq!(InterruptReason::from_code(99), InterruptReason::None);
        let detected = InterruptDetector::default();
        assert_eq!(detected.triggered(), false);
    }

    #[test]
    fn reset_clears_a_previous_trigger_and_escape_history() {
        let mut det = InterruptDetector::default();
        assert_eq!(det.on_key(VK_ESCAPE, true, false, 0), InterruptReason::None);
        assert_eq!(det.on_key(VK_ESCAPE, false, false, 80), InterruptReason::None);
        assert_eq!(det.on_key(VK_ESCAPE, true, false, 300), InterruptReason::EscDouble);
        det.reset_with_origin(Some((10, 10)));
        assert!(!det.triggered());
        assert_eq!(det.reason, InterruptReason::None);
        // A single press right after reset is only a first press again.
        assert_eq!(det.on_key(VK_ESCAPE, true, false, 350), InterruptReason::None);
    }
}
