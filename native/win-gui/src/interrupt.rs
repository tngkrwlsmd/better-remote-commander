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
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::Mutex;

pub const ESC_WINDOW_MS: u64 = 1000;
pub const MOUSE_DEADZONE_PX: i32 = 12;
const VK_ESCAPE: u16 = 0x1B;

const REASON_NONE: u8 = 0;
const REASON_ESC_DOUBLE: u8 = 1;
const REASON_MOUSE_MOVE: u8 = 2;

static TRIGGERED: AtomicBool = AtomicBool::new(false);
static REASON: AtomicU8 = AtomicU8::new(REASON_NONE);
static ARMED: AtomicBool = AtomicBool::new(false);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InterruptReason {
    None,
    EscDouble,
    MouseMove,
}

impl InterruptReason {
    pub fn as_str(self) -> &'static str {
        match self {
            InterruptReason::None => "none",
            InterruptReason::EscDouble => "esc_double",
            InterruptReason::MouseMove => "mouse_move",
        }
    }

    pub fn code(self) -> u8 {
        match self {
            InterruptReason::None => REASON_NONE,
            InterruptReason::EscDouble => REASON_ESC_DOUBLE,
            InterruptReason::MouseMove => REASON_MOUSE_MOVE,
        }
    }

    fn from_code(code: u8) -> Self {
        match code {
            REASON_ESC_DOUBLE => InterruptReason::EscDouble,
            REASON_MOUSE_MOVE => InterruptReason::MouseMove,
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

    pub fn reason(&self) -> InterruptReason {
        self.reason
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
    TRIGGERED.load(Ordering::SeqCst)
}

pub fn is_armed() -> bool {
    ARMED.load(Ordering::SeqCst)
}

pub fn reason() -> &'static str {
    InterruptReason::from_code(REASON.load(Ordering::SeqCst)).as_str()
}

fn mark_triggered(code: u8) {
    let _ = REASON.compare_exchange(REASON_NONE, code, Ordering::SeqCst, Ordering::SeqCst);
    TRIGGERED.store(true, Ordering::SeqCst);
}

fn clear_triggered() {
    REASON.store(REASON_NONE, Ordering::SeqCst);
    TRIGGERED.store(false, Ordering::SeqCst);
}

#[derive(Debug, Clone)]
pub struct GuardStatus {
    pub armed: bool,
    pub explicit: bool,
    pub triggered: bool,
    pub reason: &'static str,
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
        available: rt.available,
        esc_window_ms: ESC_WINDOW_MS,
        deadzone_px: MOUSE_DEADZONE_PX,
        note: rt.note.clone(),
    }
}

fn install_locked(rt: &mut GuardRuntime, explicit: bool) {
    clear_triggered();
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
    use super::{mark_triggered, InterruptReason, DETECTOR};
    use std::sync::mpsc;
    use std::sync::OnceLock;
    use std::thread::{self, JoinHandle};
    use std::time::Instant;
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

    /// Milliseconds since the first call; monotonic and allocation-free for the hook callbacks.
    fn now_ms() -> u64 {
        static START: OnceLock<Instant> = OnceLock::new();
        START.get_or_init(Instant::now).elapsed().as_millis() as u64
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
        if code >= 0 && wparam.0 as u32 == WM_MOUSEMOVE {
            let ms = &*(lparam.0 as *const MSLLHOOKSTRUCT);
            let injected = (ms.flags & (LLMHF_INJECTED | LLMHF_LOWER_IL_INJECTED)) != 0;
            if let Ok(mut slot) = DETECTOR.lock() {
                if let Some(detector) = slot.as_mut() {
                    let reason = detector.on_mouse_move(ms.pt.x, ms.pt.y, injected);
                    if reason != InterruptReason::None {
                        mark_triggered(reason.code());
                    }
                }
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
        assert_eq!(det.reason().as_str(), "esc_double");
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
        assert_eq!(det.reason().as_str(), "mouse_move");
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
    fn reset_clears_a_previous_trigger_and_escape_history() {
        let mut det = InterruptDetector::default();
        assert_eq!(det.on_key(VK_ESCAPE, true, false, 0), InterruptReason::None);
        assert_eq!(det.on_key(VK_ESCAPE, false, false, 80), InterruptReason::None);
        assert_eq!(det.on_key(VK_ESCAPE, true, false, 300), InterruptReason::EscDouble);
        det.reset_with_origin(Some((10, 10)));
        assert!(!det.triggered());
        assert_eq!(det.reason(), InterruptReason::None);
        // A single press right after reset is only a first press again.
        assert_eq!(det.on_key(VK_ESCAPE, true, false, 350), InterruptReason::None);
    }
}
