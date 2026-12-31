//! Interactive-session check: the helper must run in the logged-in user session (not session 0,
//! not a locked/secure desktop) to capture the screen or inject input.
use crate::protocol::HelperError;

#[derive(Debug, Clone)]
pub struct SessionInfo {
    pub session_id: u32,
    pub active_console_session_id: u32,
    pub interactive: bool,
    pub desktop_accessible: bool,
    pub reason: Option<String>,
}

impl SessionInfo {
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "sessionId": self.session_id,
            "activeConsoleSessionId": self.active_console_session_id,
            "interactive": self.interactive,
            "desktopAccessible": self.desktop_accessible,
            "reason": self.reason,
        })
    }

    /// Fail with `GUI_NEEDS_USER` unless capture and input can work on this desktop.
    pub fn ensure_interactive(&self) -> Result<(), HelperError> {
        if self.interactive && self.desktop_accessible {
            return Ok(());
        }
        Err(HelperError::new(
            "GUI_NEEDS_USER",
            self.reason.clone().unwrap_or_else(|| "The interactive desktop is not available.".into()),
        ))
    }
}

#[cfg(windows)]
pub fn check() -> SessionInfo {
    use windows::Win32::System::RemoteDesktop::{ProcessIdToSessionId, WTSGetActiveConsoleSessionId};
    use windows::Win32::System::StationsAndDesktops::{CloseDesktop, OpenInputDesktop};
    use windows::Win32::System::Threading::GetCurrentProcessId;

    let mut session_id: u32 = 0;
    unsafe {
        let _ = ProcessIdToSessionId(GetCurrentProcessId(), &mut session_id);
    }
    let active_console_session_id = unsafe { WTSGetActiveConsoleSessionId() };
    let interactive = session_id != 0 && (active_console_session_id == u32::MAX || session_id == active_console_session_id);
    let desktop_accessible = unsafe {
        use windows::Win32::System::StationsAndDesktops::{DESKTOP_ACCESS_FLAGS, DESKTOP_CONTROL_FLAGS};
        match OpenInputDesktop(DESKTOP_CONTROL_FLAGS(0), false, DESKTOP_ACCESS_FLAGS(0x0001)) {
            Ok(desk) => {
                let _ = CloseDesktop(desk);
                true
            }
            Err(_) => false,
        }
    };
    let reason = if session_id == 0 {
        Some("The helper is running in session 0 (non-interactive service session) and cannot capture or inject desktop input. Run the BRC agent in the logged-in user session.".to_string())
    } else if active_console_session_id != u32::MAX && session_id != active_console_session_id {
        Some(format!(
            "The helper session {} is not the active console session {}; no interactive desktop is available.",
            session_id, active_console_session_id
        ))
    } else if !desktop_accessible {
        Some("The interactive input desktop is not accessible (the session may be locked or on the secure desktop). Unlock the desktop and retry.".to_string())
    } else {
        None
    };
    SessionInfo { session_id, active_console_session_id, interactive, desktop_accessible, reason }
}

#[cfg(not(windows))]
pub fn check() -> SessionInfo {
    SessionInfo {
        session_id: 0,
        active_console_session_id: 0,
        interactive: false,
        desktop_accessible: false,
        reason: Some("The brc-gui-helper binary is a Windows-only component.".into()),
    }
}
