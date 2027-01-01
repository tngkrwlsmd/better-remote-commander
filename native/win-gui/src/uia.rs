//! Lightweight foreground window + UIA focused-element probe (`IsPassword` only; no tree walk),
//! the `uia_find` local reflex search (visible, enabled controls by name / control type) and the
//! `uia_list` compact foreground control summary. Neither search ever reads or returns a control
//! value: password fields are only flagged (and masked in the summary).
use crate::protocol::HelperError;
use crate::rect::Rect;
use crate::reflex::{UiaListQuery, UiaMatch, UiaQuery, UiaSummary};
#[cfg(windows)]
use crate::reflex::{self, UiaNode};

/// Result of a `uia_find` search inside the active (foreground) window.
pub struct UiaFindResult {
    pub window_id: String,
    pub window_title: String,
    /// False when the request pinned `windowId` but the foreground window is a different one.
    pub window_matched: bool,
    pub matches: Vec<UiaMatch>,
    /// Number of UIA elements examined before filtering.
    pub visited: usize,
}

/// Result of a `uia_list` compact foreground control summary.
pub struct UiaListResult {
    pub window_id: String,
    pub window_title: String,
    /// False when the request pinned `windowId` but the foreground window is a different one.
    pub window_matched: bool,
    pub summary: UiaSummary,
    /// Number of UIA elements examined before filtering.
    pub visited: usize,
}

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
        use windows::Win32::UI::WindowsAndMessaging::{GetForegroundWindow, GetWindowRect, GetWindowThreadProcessId};

        let mut out = ForegroundProbe { window_id: "0".into(), rect: Rect { x: 0, y: 0, width: 0, height: 0 }, ..Default::default() };
        unsafe {
            let hwnd = GetForegroundWindow();
            if !hwnd.is_invalid() {
                let (window_id, title) = foreground_window_text(hwnd);
                out.window_id = window_id;
                out.title = title;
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
fn foreground_window_text(hwnd: windows::Win32::Foundation::HWND) -> (String, String) {
    use windows::Win32::UI::WindowsAndMessaging::{GetWindowTextLengthW, GetWindowTextW};
    let window_id = format!("{}", hwnd.0 as isize as usize);
    let mut title = String::new();
    unsafe {
        let len = GetWindowTextLengthW(hwnd).max(0) as usize;
        if len > 0 {
            let mut buf = vec![0u16; len + 1];
            let copied = GetWindowTextW(hwnd, &mut buf).max(0) as usize;
            title = String::from_utf16_lossy(&buf[..copied]);
        }
    }
    (window_id, title)
}

/// How many UIA descendants one `uia_find` search examines before filtering (bounds latency on
/// very large windows).
#[cfg(windows)]
const UIA_FIND_MAX_ELEMENTS: usize = 2000;

/// Collect visible/inspectable UIA nodes from one FindAll result (bounded element count).
/// Only the IsPassword flag is read; a control's Value is never requested.
#[cfg(windows)]
unsafe fn collect_nodes(
    found: &windows::Win32::UI::Accessibility::IUIAutomationElementArray,
) -> (Vec<UiaNode>, usize) {
    let count = found.Length().unwrap_or(0).max(0) as usize;
    let limit = count.min(UIA_FIND_MAX_ELEMENTS);
    let mut nodes: Vec<UiaNode> = Vec::with_capacity(limit.min(64));
    let mut visited = 0usize;
    for i in 0..limit {
        let Ok(element) = found.GetElement(i as i32) else { continue };
        visited += 1;
        let name = element.CurrentName().map(|text| text.to_string()).unwrap_or_default();
        let control_type = element
            .CurrentControlType()
            .map(|id| reflex::control_type_name(id.0).to_string())
            .unwrap_or_else(|_| "unknown".to_string());
        let rect = element.CurrentBoundingRectangle().unwrap_or_default();
        let enabled = element.CurrentIsEnabled().map(|flag| flag.as_bool()).unwrap_or(false);
        let offscreen = element.CurrentIsOffscreen().map(|flag| flag.as_bool()).unwrap_or(true);
        let is_password = element.CurrentIsPassword().map(|flag| flag.as_bool()).unwrap_or(false);
        nodes.push(UiaNode {
            name,
            control_type,
            x: rect.left,
            y: rect.top,
            width: (rect.right - rect.left).max(0),
            height: (rect.bottom - rect.top).max(0),
            enabled,
            offscreen,
            is_password,
        });
    }
    (nodes, visited)
}

#[cfg(windows)]
impl UiaProbe {
    /// Search visible, enabled UIA controls in the foreground window (never reads values).
    pub fn find(&mut self, query: &UiaQuery) -> Result<UiaFindResult, HelperError> {
        use windows::core::VARIANT;
        use windows::Win32::UI::Accessibility::{TreeScope_Descendants, UIA_ControlTypePropertyId};
        use windows::Win32::UI::WindowsAndMessaging::GetForegroundWindow;

        let hwnd = unsafe { GetForegroundWindow() };
        if hwnd.is_invalid() {
            return Err(HelperError::new("GUI_CAPTURE_FAILED", "no foreground window is available for a UIA search"));
        }
        let (window_id, window_title) = foreground_window_text(hwnd);
        if let Some(expected) = query.window_id.as_deref() {
            if expected != window_id {
                return Ok(UiaFindResult {
                    window_id,
                    window_title,
                    window_matched: false,
                    matches: Vec::new(),
                    visited: 0,
                });
            }
        }
        let automation = self.automation().ok_or_else(|| {
            HelperError::new("GUI_UNSUPPORTED", "Windows UI Automation is not available in this session")
        })?;
        unsafe {
            let root = automation
                .ElementFromHandle(hwnd)
                .map_err(|e| HelperError::new("GUI_CAPTURE_FAILED", format!("UIA ElementFromHandle failed: {}", e)))?;
            let condition = match query.control_type {
                Some(id) => automation
                    .CreatePropertyCondition(UIA_ControlTypePropertyId, &VARIANT::from(id))
                    .map_err(|e| HelperError::new("GUI_CAPTURE_FAILED", format!("UIA CreatePropertyCondition failed: {}", e)))?,
                None => automation
                    .CreateTrueCondition()
                    .map_err(|e| HelperError::new("GUI_CAPTURE_FAILED", format!("UIA CreateTrueCondition failed: {}", e)))?,
            };
            let found = root
                .FindAll(TreeScope_Descendants, &condition)
                .map_err(|e| HelperError::new("GUI_CAPTURE_FAILED", format!("UIA FindAll failed: {}", e)))?;
            let (nodes, visited) = collect_nodes(&found);
            let matches = reflex::match_uia_nodes(&nodes, query);
            Ok(UiaFindResult { window_id, window_title, window_matched: true, matches, visited })
        }
    }

    /// Bounding rectangles of every `IsPassword=true` control in the foreground window, for
    /// privacy-protected captures. Only the UIA IsPassword flag and the bounding rectangle are
    /// read: a control Value is never requested. Returns `(rects, scanned)` where `scanned` is
    /// false when UIA or the foreground window was unavailable.
    pub fn password_rects(&mut self) -> (Vec<Rect>, bool) {
        use windows::Win32::UI::Accessibility::TreeScope_Descendants;
        use windows::Win32::UI::WindowsAndMessaging::GetForegroundWindow;
        let hwnd = unsafe { GetForegroundWindow() };
        if hwnd.is_invalid() {
            return (Vec::new(), false);
        }
        let Some(automation) = self.automation() else {
            return (Vec::new(), false);
        };
        unsafe {
            let Ok(root) = automation.ElementFromHandle(hwnd) else {
                return (Vec::new(), false);
            };
            let Ok(condition) = automation.CreateTrueCondition() else {
                return (Vec::new(), false);
            };
            let Ok(found) = root.FindAll(TreeScope_Descendants, &condition) else {
                return (Vec::new(), false);
            };
            let count = found.Length().unwrap_or(0).max(0) as usize;
            let limit = count.min(UIA_FIND_MAX_ELEMENTS);
            let mut rects: Vec<Rect> = Vec::new();
            for i in 0..limit {
                let Ok(element) = found.GetElement(i as i32) else { continue };
                let is_password = element.CurrentIsPassword().map(|flag| flag.as_bool()).unwrap_or(false);
                if !is_password {
                    continue;
                }
                let rc = element.CurrentBoundingRectangle().unwrap_or_default();
                let width = (rc.right - rc.left).max(0);
                let height = (rc.bottom - rc.top).max(0);
                if width > 0 && height > 0 {
                    rects.push(Rect { x: rc.left, y: rc.top, width, height });
                }
            }
            (rects, true)
        }
    }

    /// Bounded, secret-safe summary of the foreground window's visible, enabled interactive
    /// controls (control type + name only; password fields masked; no Value is ever read).
    pub fn list(&mut self, query: &UiaListQuery) -> Result<UiaListResult, HelperError> {
        use windows::Win32::UI::Accessibility::TreeScope_Descendants;
        use windows::Win32::UI::WindowsAndMessaging::GetForegroundWindow;

        let hwnd = unsafe { GetForegroundWindow() };
        if hwnd.is_invalid() {
            return Err(HelperError::new("GUI_CAPTURE_FAILED", "no foreground window is available for a UIA control list"));
        }
        let (window_id, window_title) = foreground_window_text(hwnd);
        if let Some(expected) = query.window_id.as_deref() {
            if expected != window_id {
                return Ok(UiaListResult {
                    window_id,
                    window_title,
                    window_matched: false,
                    summary: UiaSummary { controls: Vec::new(), total: 0, truncated: false },
                    visited: 0,
                });
            }
        }
        let automation = self.automation().ok_or_else(|| {
            HelperError::new("GUI_UNSUPPORTED", "Windows UI Automation is not available in this session")
        })?;
        unsafe {
            let root = automation
                .ElementFromHandle(hwnd)
                .map_err(|e| HelperError::new("GUI_CAPTURE_FAILED", format!("UIA ElementFromHandle failed: {}", e)))?;
            let condition = automation
                .CreateTrueCondition()
                .map_err(|e| HelperError::new("GUI_CAPTURE_FAILED", format!("UIA CreateTrueCondition failed: {}", e)))?;
            let found = root
                .FindAll(TreeScope_Descendants, &condition)
                .map_err(|e| HelperError::new("GUI_CAPTURE_FAILED", format!("UIA FindAll failed: {}", e)))?;
            let (nodes, visited) = collect_nodes(&found);
            let summary = reflex::summarize_uia_nodes(&nodes, query);
            Ok(UiaListResult { window_id, window_title, window_matched: true, summary, visited })
        }
    }
}

#[cfg(not(windows))]
impl UiaProbe {
    pub fn find(&mut self, _query: &UiaQuery) -> Result<UiaFindResult, HelperError> {
        Err(HelperError::new("GUI_UNSUPPORTED", "UIA control search requires the Windows helper"))
    }

    pub fn list(&mut self, _query: &UiaListQuery) -> Result<UiaListResult, HelperError> {
        Err(HelperError::new("GUI_UNSUPPORTED", "UIA control listing requires the Windows helper"))
    }

    pub fn password_rects(&mut self) -> (Vec<Rect>, bool) {
        (Vec::new(), false)
    }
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

// ---------------------------------------------------------------------------
// Safe multi-window primitives: list_windows / focus_window / close_window
// ---------------------------------------------------------------------------

/// One visible top-level window reported by `list_windows` (never includes hidden/own windows).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowEntry {
    pub window_id: String,
    pub title: String,
    pub rect: Rect,
    pub is_foreground: bool,
    pub minimized: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowFocusResult {
    pub window_id: String,
    pub title: String,
    pub focused: bool,
    pub foreground_window_id: String,
    pub minimized: bool,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowCloseResult {
    pub window_id: String,
    pub title: String,
    pub posted: bool,
    pub reason: Option<String>,
}

/// Shell / desktop-system window classes that are never useful as app windows.
pub fn is_system_window_class(class_name: &str) -> bool {
    matches!(
        class_name,
        "Progman"
            | "WorkerW"
            | "Shell_TrayWnd"
            | "Shell_SecondaryTrayWnd"
            | "Windows.UI.Core.CoreWindow"
            | "ForegroundStaging"
            | "MultitaskingViewFrame"
            | "XamlExplorerHostIslandWindow"
            | "ApplicationFrameWindow_Hidden"
            | "TaskListThumbnailWnd"
    )
}

/// Parse a decimal window handle id (1-20 digits, non-zero). Shared by all window commands.
pub fn parse_window_id(value: &str) -> Option<usize> {
    if value.is_empty() || value.len() > 20 || !value.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let id: usize = value.parse().ok()?;
    if id == 0 {
        return None;
    }
    Some(id)
}

#[cfg(windows)]
pub fn list_windows() -> Vec<WindowEntry> {
    use windows::Win32::Foundation::{BOOL, HWND, LPARAM, TRUE};
    use windows::Win32::System::Threading::GetCurrentProcessId;
    use windows::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetClassNameW, GetForegroundWindow, GetWindowRect, GetWindowThreadProcessId,
        IsIconic, IsWindowVisible,
    };

    struct Collector {
        items: Vec<WindowEntry>,
        foreground: HWND,
        own_pid: u32,
    }

    unsafe extern "system" fn enum_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
        if lparam.0 == 0 {
            return TRUE;
        }
        let collector = &mut *(lparam.0 as *mut Collector);
        if collector.items.len() >= 64 {
            return TRUE;
        }
        if !IsWindowVisible(hwnd).as_bool() {
            return TRUE;
        }
        let mut pid: u32 = 0;
        GetWindowThreadProcessId(hwnd, Some(&mut pid));
        if pid == collector.own_pid {
            return TRUE;
        }
        let mut class_buf = [0u16; 256];
        let class_len = GetClassNameW(hwnd, &mut class_buf).max(0) as usize;
        let class_name = String::from_utf16_lossy(&class_buf[..class_len.min(255)]);
        if is_system_window_class(&class_name) {
            return TRUE;
        }
        let (window_id, title) = foreground_window_text(hwnd);
        let trimmed = title.trim();
        if trimmed.is_empty() {
            return TRUE;
        }
        let mut rc = windows::Win32::Foundation::RECT::default();
        if GetWindowRect(hwnd, &mut rc).is_err() {
            return TRUE;
        }
        let width = rc.right - rc.left;
        let height = rc.bottom - rc.top;
        if width <= 0 || height <= 0 {
            return TRUE;
        }
        let is_foreground = hwnd.0 == collector.foreground.0;
        collector.items.push(WindowEntry {
            window_id,
            title: trimmed.chars().take(200).collect(),
            rect: Rect { x: rc.left, y: rc.top, width, height },
            is_foreground,
            minimized: IsIconic(hwnd).as_bool(),
        });
        TRUE
    }

    let mut collector = Collector {
        items: Vec::new(),
        foreground: unsafe { GetForegroundWindow() },
        own_pid: unsafe { GetCurrentProcessId() },
    };
    unsafe {
        let _ = EnumWindows(Some(enum_proc), LPARAM((&mut collector as *mut Collector) as isize));
    }
    // Foreground window first, otherwise keep the enumerator's z-order.
    collector.items.sort_by_key(|item| if item.is_foreground { 0u8 } else { 1u8 });
    collector.items
}

#[cfg(not(windows))]
pub fn list_windows() -> Vec<WindowEntry> {
    Vec::new()
}

#[cfg(windows)]
pub fn focus_window(window_id: &str) -> WindowFocusResult {
    use windows::Win32::Foundation::{FALSE, TRUE};
    use windows::Win32::System::Threading::{AttachThreadInput, GetCurrentThreadId};
    use windows::Win32::UI::Input::KeyboardAndMouse::SetFocus;
    use windows::Win32::UI::WindowsAndMessaging::{
        BringWindowToTop, GetForegroundWindow, GetWindowThreadProcessId, IsIconic, IsWindow,
        IsWindowVisible, SetForegroundWindow, ShowWindow, SwitchToThisWindow, SW_RESTORE,
    };

    let mut out = WindowFocusResult {
        window_id: window_id.to_string(),
        title: String::new(),
        focused: false,
        foreground_window_id: "0".into(),
        minimized: false,
        reason: None,
    };
    let Some(id) = parse_window_id(window_id) else {
        out.reason = Some("invalid_window_id".into());
        return out;
    };
    let hwnd = windows::Win32::Foundation::HWND(id as *mut core::ffi::c_void);
    unsafe {
        if !IsWindow(hwnd).as_bool() {
            out.reason = Some("window_not_found".into());
            return out;
        }
        out.title = foreground_window_text(hwnd).1;
        if !IsWindowVisible(hwnd).as_bool() {
            out.reason = Some("window_not_visible".into());
            return out;
        }
        out.minimized = IsIconic(hwnd).as_bool();
        if out.minimized {
            let _ = ShowWindow(hwnd, SW_RESTORE);
        }
        if GetForegroundWindow().0 != hwnd.0 {
            let fg = GetForegroundWindow();
            let fg_thread = GetWindowThreadProcessId(fg, None);
            let cur_thread = GetCurrentThreadId();
            let attached = fg_thread != 0 && fg_thread != cur_thread
                && AttachThreadInput(cur_thread, fg_thread, TRUE).as_bool();
            let _ = BringWindowToTop(hwnd);
            let _ = SetForegroundWindow(hwnd);
            let _ = SetFocus(hwnd);
            if attached {
                let _ = AttachThreadInput(cur_thread, fg_thread, FALSE);
            }
            if GetForegroundWindow().0 != hwnd.0 {
                // Last-resort shell switch when the foreground lock refused SetForegroundWindow.
                SwitchToThisWindow(hwnd, TRUE);
            }
        }
        let fg = GetForegroundWindow();
        let (fg_id, _) = foreground_window_text(fg);
        out.foreground_window_id = fg_id;
        out.focused = fg.0 == hwnd.0;
        if !out.focused && out.reason.is_none() {
            out.reason = Some("foreground_not_granted".into());
        }
    }
    out
}

#[cfg(not(windows))]
pub fn focus_window(window_id: &str) -> WindowFocusResult {
    WindowFocusResult {
        window_id: window_id.to_string(),
        title: String::new(),
        focused: false,
        foreground_window_id: "0".into(),
        minimized: false,
        reason: Some("windows_only".into()),
    }
}

#[cfg(windows)]
pub fn close_window(window_id: &str) -> WindowCloseResult {
    use windows::Win32::Foundation::{HWND, LPARAM, WPARAM};
    use windows::Win32::UI::WindowsAndMessaging::{IsWindow, PostMessageW, WM_CLOSE};

    let mut out = WindowCloseResult { window_id: window_id.to_string(), title: String::new(), posted: false, reason: None };
    let Some(id) = parse_window_id(window_id) else {
        out.reason = Some("invalid_window_id".into());
        return out;
    };
    let hwnd = HWND(id as *mut core::ffi::c_void);
    unsafe {
        if !IsWindow(hwnd).as_bool() {
            out.reason = Some("window_not_found".into());
            return out;
        }
        out.title = foreground_window_text(hwnd).1;
        // Graceful WM_CLOSE (the window's own close handler runs; no Alt+F4 shortcut injection).
        match PostMessageW(hwnd, WM_CLOSE, WPARAM(0), LPARAM(0)) {
            Ok(()) => out.posted = true,
            Err(_) => out.reason = Some("post_message_failed".into()),
        }
    }
    out
}

#[cfg(not(windows))]
pub fn close_window(window_id: &str) -> WindowCloseResult {
    WindowCloseResult {
        window_id: window_id.to_string(),
        title: String::new(),
        posted: false,
        reason: Some("windows_only".into()),
    }
}

#[cfg(test)]
mod window_tests {
    use super::*;

    #[test]
    fn window_ids_and_system_classes_are_validated() {
        assert_eq!(parse_window_id("123456"), Some(123456));
        assert_eq!(parse_window_id("0"), None);
        assert_eq!(parse_window_id(""), None);
        assert_eq!(parse_window_id("abc"), None);
        assert_eq!(parse_window_id("123456789012345678901"), None);
        assert!(is_system_window_class("Progman"));
        assert!(is_system_window_class("Shell_TrayWnd"));
        assert!(!is_system_window_class("Chrome_WidgetWin_1"));
        assert!(!is_system_window_class("Notepad"));
    }

    #[cfg(not(windows))]
    #[test]
    fn non_windows_stubs_report_no_windows_and_refuse_window_actions() {
        assert!(list_windows().is_empty());
        let focus = focus_window("123");
        assert!(!focus.focused);
        assert_eq!(focus.reason.as_deref(), Some("windows_only"));
        let close = close_window("123");
        assert!(!close.posted);
        assert_eq!(close.reason.as_deref(), Some("windows_only"));
    }
}
