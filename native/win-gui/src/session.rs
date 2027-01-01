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

/// Decide whether the current session is an active interactive session.
///
/// `WTSGetActiveConsoleSessionId` only names the physical console session. When the user is
/// logged in through Remote Desktop, the interactive desktop lives in the RDP session while the
/// console sits at the logon screen, so the session's own connect state (`WTSActive`) is the
/// authoritative signal. The console comparison stays as a fallback when the state cannot be
/// queried.
pub(crate) fn classify_interactive(
    session_id: u32,
    active_console_session_id: u32,
    connect_state: Option<i32>,
    wts_active: i32,
) -> bool {
    if session_id == 0 {
        return false;
    }
    match connect_state {
        Some(state) => state == wts_active,
        None => active_console_session_id == u32::MAX || session_id == active_console_session_id,
    }
}

#[cfg(windows)]
pub fn check() -> SessionInfo {
    use windows::Win32::System::RemoteDesktop::{ProcessIdToSessionId, WTSActive, WTSGetActiveConsoleSessionId};
    use windows::Win32::System::StationsAndDesktops::{CloseDesktop, OpenInputDesktop};
    use windows::Win32::System::Threading::GetCurrentProcessId;

    let mut session_id: u32 = 0;
    unsafe {
        let _ = ProcessIdToSessionId(GetCurrentProcessId(), &mut session_id);
    }
    let active_console_session_id = unsafe { WTSGetActiveConsoleSessionId() };
    let connect_state = unsafe { query_connect_state(session_id) };
    let interactive = classify_interactive(session_id, active_console_session_id, connect_state, WTSActive.0);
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
    } else if !interactive {
        Some(match connect_state {
            Some(state) => format!(
                "The helper session {} is not an active interactive session (WTS connect state {}, expected WTSActive). Log on to an active desktop session (console or Remote Desktop) and retry.",
                session_id, state
            ),
            None => format!(
                "The helper session {} is not the active console session {} and its connect state could not be queried; no interactive desktop is available.",
                session_id, active_console_session_id
            ),
        })
    } else if !desktop_accessible {
        Some("The interactive input desktop is not accessible (the session may be locked or on the secure desktop). Unlock the desktop and retry.".to_string())
    } else {
        None
    };
    SessionInfo { session_id, active_console_session_id, interactive, desktop_accessible, reason }
}

/// Query the WTS connect state (`WTSConnectState`) of the given session on this machine.
#[cfg(windows)]
unsafe fn query_connect_state(session_id: u32) -> Option<i32> {
    use windows::core::PWSTR;
    use windows::Win32::System::RemoteDesktop::{WTSConnectState, WTSFreeMemory, WTSQuerySessionInformationW, WTS_CURRENT_SERVER_HANDLE};

    let mut buffer = PWSTR(std::ptr::null_mut());
    let mut bytes: u32 = 0;
    let queried = WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, session_id, WTSConnectState, &mut buffer, &mut bytes).is_ok();
    if buffer.0.is_null() {
        return None;
    }
    let state = if queried && bytes >= 4 { Some(*(buffer.0 as *const i32)) } else { None };
    WTSFreeMemory(buffer.0 as *mut core::ffi::c_void);
    state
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

#[cfg(test)]
mod tests {
    use super::classify_interactive;

    #[test]
    fn service_session_is_never_interactive() {
        assert!(!classify_interactive(0, 0, Some(0), 0));
        assert!(!classify_interactive(0, 2, None, 0));
    }

    #[test]
    fn active_rdp_session_is_interactive_even_when_console_differs() {
        // Session 2 is an active Remote Desktop session while the physical console is session 4.
        assert!(classify_interactive(2, 4, Some(0), 0));
    }

    #[test]
    fn disconnected_or_connected_session_is_not_interactive() {
        assert!(!classify_interactive(2, 4, Some(1), 0)); // WTSConnected (console at logon screen)
        assert!(!classify_interactive(2, 2, Some(4), 0)); // WTSDisconnected
    }

    #[test]
    fn console_session_fallback_when_state_unknown() {
        assert!(classify_interactive(4, 4, None, 0));
        assert!(classify_interactive(2, u32::MAX, None, 0));
        assert!(!classify_interactive(2, 4, None, 0));
    }
}
