//! Lightweight foreground window + UIA focused-element probe (`IsPassword` only; no tree walk).
use crate::rect::Rect;

/// Probe result for the foreground window and focused element.
#[derive(Debug, Clone, Default)]
pub struct ForegroundProbe {
    pub window_id: String,
    pub title: String,
    pub rect: Rect,
    pub pid: u32,
    pub is_password: bool,
    pub is_password_known: bool,
}

impl ForegroundProbe {
    /// Serialize the probe fields into `obj` (used by `probe`).
    pub fn write_into(&self, obj: &mut serde_json::Map<String, serde_json::Value>) {
        obj.insert("windowId".into(), serde_json::Value::String(self.window_id.clone()));
        obj.insert("windowTitle".into(), serde_json::Value::String(self.title.clone()));
        obj.insert("windowRect".into(), self.rect.to_json());
        obj.insert("pid".into(), serde_json::json!(self.pid));
        obj.insert("isPassword".into(), serde_json::Value::Bool(self.is_password));
        obj.insert("isPasswordKnown".into(), serde_json::Value::Bool(self.is_password_known));
    }
}

/// Screen size (physical pixels) + DPI scale + cursor position.
#[cfg(windows)]
pub fn screen_info() -> (u32, u32, f64, (i32, i32)) {
    use windows::Win32::Foundation::POINT;
    use windows::Win32::UI::HiDpi::GetDpiForSystem;
    use windows::Win32::UI::WindowsAndMessaging::{GetCursorPos, GetSystemMetrics, SM_CXSCREEN, SM_CYSCREEN};
    unsafe {
        let w = GetSystemMetrics(SM_CXSCREEN).max(0) as u32;
        let h = GetSystemMetrics(SM_CYSCREEN).max(0) as u32;
        let dpi = GetDpiForSystem();
        let scale = if dpi > 0 { dpi as f64 / 96.0 } else { 1.0 };
        let mut pt = POINT::default();
        let cursor = if GetCursorPos(&mut pt).is_ok() { (pt.x, pt.y) } else { (0, 0) };
        (w, h, scale, cursor)
    }
}

#[cfg(not(windows))]
pub fn screen_info() -> (u32, u32, f64, (i32, i32)) {
    (0, 0, 1.0, (0, 0))
}

#[cfg(windows)]
pub struct UiaProbe {
    automation: Option<windows::Win32::UI::Accessibility::IUIAutomation>,
    init_failed: bool,
}

#[cfg(windows)]
impl Default for UiaProbe {
    fn default() -> Self {
        Self { automation: None, init_failed: false }
    }
}

#[cfg(windows)]
impl UiaProbe {
    fn automation(&mut self) -> Option<&windows::Win32::UI::Accessibility::IUIAutomation> {
        if self.automation.is_none() && !self.init_failed {
            use windows::Win32::System::Com::{CoCreateInstance, CLSCTX_INPROC_SERVER};
            use windows::Win32::UI::Accessibility::{CUIAutomation, IUIAutomation};
            match unsafe { CoCreateInstance::<_, IUIAutomation>(&CUIAutomation, None, CLSCTX_INPROC_SERVER) } {
                Ok(a) => self.automation = Some(a),
                Err(_) => self.init_failed = true,
            }
        }
        self.automation.as_ref()
    }

    pub fn probe(&mut self) -> ForegroundProbe {
        use windows::Win32::Foundation::RECT;
        use windows::Win32::UI::Accessibility::UIA_IsPasswordPropertyId;
        use windows::Win32::UI::WindowsAndMessaging::{
            GetForegroundWindow, GetWindowRect, GetWindowTextLengthW, GetWindowTextW, GetWindowThreadProcessId,
        };

        let mut out = ForegroundProbe { window_id: "0".into(), rect: Rect { x: 0, y: 0, width: 0, height: 0 }, ..Default::default() };
        unsafe {
            let hwnd = GetForegroundWindow();
            if !hwnd.is_invalid() {
                out.window_id = format!("{}", hwnd.0 as isize as usize);
                let len = GetWindowTextLengthW(hwnd).max(0) as usize;
                if len > 0 {
                    let mut buf = vec![0u16; len + 1];
                    let copied = GetWindowTextW(hwnd, &mut buf).max(0) as usize;
                    out.title = String::from_utf16_lossy(&buf[..copied]);
                }
                let mut rc = RECT::default();
                if GetWindowRect(hwnd, &mut rc).is_ok() {
                    out.rect = Rect {
                        x: rc.left,
                        y: rc.top,
                        width: (rc.right - rc.left).max(0),
                        height: (rc.bottom - rc.top).max(0),
                    };
                }
                let mut pid: u32 = 0;
                GetWindowThreadProcessId(hwnd, Some(&mut pid));
                out.pid = pid;
            }
            // UIA focused element: IsPassword only (fast, no tree walk). Best effort.
            if let Some(automation) = self.automation() {
                if let Ok(element) = automation.GetFocusedElement() {
                    if let Ok(value) = element.GetCurrentPropertyValue(UIA_IsPasswordPropertyId) {
                        if let Some(flag) = variant_bool(&value) {
                            out.is_password = flag;
                            out.is_password_known = true;
                        }
                    }
                }
            }
        }
        out
    }
}

#[cfg(windows)]
fn variant_bool(value: &windows::core::VARIANT) -> Option<bool> {
    bool::try_from(value).ok()
}

#[cfg(windows)]
pub fn ensure_com() {
    use windows::Win32::System::Com::{CoInitializeEx, COINIT_MULTITHREADED};
    let _ = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
}

#[cfg(windows)]
pub fn set_dpi_awareness() {
    use windows::Win32::UI::HiDpi::{
        SetProcessDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
    };
    let ok = unsafe { SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) };
    if ok.is_err() {
        use windows::Win32::UI::WindowsAndMessaging::SetProcessDPIAware;
        let _ = unsafe { SetProcessDPIAware() };
    }
}

#[cfg(not(windows))]
#[derive(Default)]
pub struct UiaProbe;

#[cfg(not(windows))]
impl UiaProbe {
    pub fn probe(&mut self) -> ForegroundProbe {
        ForegroundProbe { window_id: "0".into(), rect: Rect { x: 0, y: 0, width: 0, height: 0 }, ..Default::default() }
    }
}

#[cfg(not(windows))]
pub fn ensure_com() {}

#[cfg(not(windows))]
pub fn set_dpi_awareness() {}
