//! SendInput action execution (scan-code keys, Unicode typing, mouse clicks/drag/wheel, release_all).
use crate::keys::parse_combo;
use crate::protocol::HelperError;
use serde_json::Value;

pub struct ActionOutcome {
    pub index: usize,
    pub ok: bool,
    pub ms: f64,
    pub error: Option<String>,
}

fn value_i64(v: &Value, key: &str) -> Option<i64> {
    v.get(key).and_then(|x| x.as_i64().or_else(|| x.as_f64().map(|f| f.round() as i64)))
}

fn value_str<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(|x| x.as_str())
}

/// Execute the request's actions sequentially. Never panics on malformed action objects.
pub fn execute_actions(actions: &[Value], screen: (u32, u32)) -> Vec<ActionOutcome> {
    let mut outcomes = Vec::with_capacity(actions.len());
    for (index, action) in actions.iter().enumerate() {
        let started = std::time::Instant::now();
        let result = perform(action, screen);
        outcomes.push(ActionOutcome {
            index,
            ok: result.is_ok(),
            ms: started.elapsed().as_secs_f64() * 1000.0,
            error: result.err(),
        });
    }
    outcomes
}

fn perform(action: &Value, screen: (u32, u32)) -> Result<(), String> {
    match value_str(action, "type").unwrap_or("") {
        "click" => {
            let x = value_i64(action, "x").ok_or("click requires x")? as i32;
            let y = value_i64(action, "y").ok_or("click requires y")? as i32;
            let button = value_str(action, "button").unwrap_or("left");
            win::mouse_click(x, y, button, screen)
        }
        "double_click" => {
            let x = value_i64(action, "x").ok_or("double_click requires x")? as i32;
            let y = value_i64(action, "y").ok_or("double_click requires y")? as i32;
            win::mouse_double_click(x, y, screen)
        }
        "move" => {
            let x = value_i64(action, "x").ok_or("move requires x")? as i32;
            let y = value_i64(action, "y").ok_or("move requires y")? as i32;
            win::mouse_move(x, y, screen)
        }
        "drag" => {
            let x1 = value_i64(action, "fromX").or_else(|| value_i64(action, "x1")).ok_or("drag requires fromX")? as i32;
            let y1 = value_i64(action, "fromY").or_else(|| value_i64(action, "y1")).ok_or("drag requires fromY")? as i32;
            let x2 = value_i64(action, "toX").or_else(|| value_i64(action, "x2")).ok_or("drag requires toX")? as i32;
            let y2 = value_i64(action, "toY").or_else(|| value_i64(action, "y2")).ok_or("drag requires toY")? as i32;
            win::mouse_drag(x1, y1, x2, y2, screen)
        }
        "scroll" => {
            let direction = value_str(action, "direction").unwrap_or("down");
            let amount = value_i64(action, "amount").unwrap_or(300).clamp(1, 10_000) as i32;
            let x = value_i64(action, "x").map(|v| v as i32);
            let y = value_i64(action, "y").map(|v| v as i32);
            win::mouse_scroll(direction, amount, x.zip(y), screen)
        }
        "type" => {
            let text = value_str(action, "text").ok_or("type requires text")?;
            if text.chars().count() > 10_000 {
                return Err("type text exceeds 10000 characters".into());
            }
            win::type_unicode(text)
        }
        "key" => {
            let combo = value_str(action, "keys").ok_or("key requires keys")?;
            let keys = parse_combo(combo)?;
            let pairs: Vec<(u16, bool)> = keys.iter().map(|k| (k.vk, k.extended)).collect();
            win::press_combo(&pairs)
        }
        "wait" => {
            let ms = value_i64(action, "ms").unwrap_or(0).clamp(0, 30_000) as u64;
            std::thread::sleep(std::time::Duration::from_millis(ms));
            Ok(())
        }
        other => Err(format!("unsupported action type '{}'", other.chars().take(32).collect::<String>())),
    }
}

pub fn release_all() -> Result<usize, HelperError> {
    win::release_all()
}

// Helper so `perform` reads cleanly for key combos.

#[cfg(windows)]
mod win {
    use super::*;
    use windows::Win32::UI::Input::KeyboardAndMouse::{
        MapVirtualKeyW, SendInput, INPUT, INPUT_0, KEYBDINPUT, KEYBD_EVENT_FLAGS,
        KEYEVENTF_EXTENDEDKEY, KEYEVENTF_KEYUP, KEYEVENTF_SCANCODE, KEYEVENTF_UNICODE, MAPVK_VK_TO_VSC,
        MOUSEEVENTF_ABSOLUTE, MOUSEEVENTF_HWHEEL, MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MIDDLEDOWN,
        MOUSEEVENTF_MIDDLEUP, MOUSEEVENTF_MOVE, MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP, MOUSEEVENTF_WHEEL,
        MOUSEINPUT, MOUSE_EVENT_FLAGS, VIRTUAL_KEY,
    };

    const INPUT_MOUSE_TYPE: u32 = 0;
    const INPUT_KEYBOARD_TYPE: u32 = 1;

    fn send(inputs: &[INPUT]) -> Result<(), String> {
        if inputs.is_empty() {
            return Ok(());
        }
        let sent = unsafe { SendInput(inputs, std::mem::size_of::<INPUT>() as i32) };
        if sent as usize != inputs.len() {
            let err = unsafe { windows::Win32::Foundation::GetLastError() };
            return Err(format!("SendInput sent {}/{} events (Win32 error {})", sent, inputs.len(), err.0));
        }
        Ok(())
    }

    fn send_chunked(inputs: &[INPUT]) -> Result<(), String> {
        for chunk in inputs.chunks(64) {
            send(chunk)?;
            if inputs.len() > 64 {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        }
        Ok(())
    }

    fn mouse_input(flags: u32, dx: i32, dy: i32, data: u32) -> INPUT {
        INPUT {
            r#type: windows::Win32::UI::Input::KeyboardAndMouse::INPUT_TYPE(INPUT_MOUSE_TYPE),
            Anonymous: INPUT_0 {
                mi: MOUSEINPUT {
                    dx,
                    dy,
                    mouseData: data,
                    dwFlags: MOUSE_EVENT_FLAGS(flags),
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        }
    }

    fn key_input(vk: u16, extended: bool, up: bool) -> INPUT {
        let scan = unsafe { MapVirtualKeyW(vk as u32, MAPVK_VK_TO_VSC) } as u16;
        let mut flags: u32 = 0;
        if extended {
            flags |= KEYEVENTF_EXTENDEDKEY.0;
        }
        if up {
            flags |= KEYEVENTF_KEYUP.0;
        }
        let (sent_vk, sent_scan) = if scan != 0 {
            flags |= KEYEVENTF_SCANCODE.0;
            (0u16, scan)
        } else {
            (vk, 0u16)
        };
        INPUT {
            r#type: windows::Win32::UI::Input::KeyboardAndMouse::INPUT_TYPE(INPUT_KEYBOARD_TYPE),
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: VIRTUAL_KEY(sent_vk),
                    wScan: sent_scan,
                    dwFlags: KEYBD_EVENT_FLAGS(flags),
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        }
    }

    fn unicode_input(unit: u16, up: bool) -> INPUT {
        let mut flags: u32 = KEYEVENTF_UNICODE.0;
        if up {
            flags |= KEYEVENTF_KEYUP.0;
        }
        INPUT {
            r#type: windows::Win32::UI::Input::KeyboardAndMouse::INPUT_TYPE(INPUT_KEYBOARD_TYPE),
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: VIRTUAL_KEY(0),
                    wScan: unit,
                    dwFlags: KEYBD_EVENT_FLAGS(flags),
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        }
    }

    fn absolute(x: i32, y: i32, screen: (u32, u32)) -> (i32, i32) {
        let w = screen.0.max(1) as i64;
        let h = screen.1.max(1) as i64;
        let nx = ((x as i64 * 65535) / (w - 1).max(1)).clamp(0, 65535) as i32;
        let ny = ((y as i64 * 65535) / (h - 1).max(1)).clamp(0, 65535) as i32;
        (nx, ny)
    }

    fn button_flags(button: &str) -> (u32, u32) {
        match button {
            "right" => (MOUSEEVENTF_RIGHTDOWN.0, MOUSEEVENTF_RIGHTUP.0),
            "middle" => (MOUSEEVENTF_MIDDLEDOWN.0, MOUSEEVENTF_MIDDLEUP.0),
            _ => (MOUSEEVENTF_LEFTDOWN.0, MOUSEEVENTF_LEFTUP.0),
        }
    }

    pub fn mouse_move(x: i32, y: i32, screen: (u32, u32)) -> Result<(), String> {
        let (nx, ny) = absolute(x, y, screen);
        send(&[mouse_input(MOUSEEVENTF_MOVE.0 | MOUSEEVENTF_ABSOLUTE.0, nx, ny, 0)])
    }

    pub fn mouse_click(x: i32, y: i32, button: &str, screen: (u32, u32)) -> Result<(), String> {
        let (nx, ny) = absolute(x, y, screen);
        let (down, up) = button_flags(button);
        send(&[
            mouse_input(MOUSEEVENTF_MOVE.0 | MOUSEEVENTF_ABSOLUTE.0, nx, ny, 0),
            mouse_input(down, 0, 0, 0),
            mouse_input(up, 0, 0, 0),
        ])
    }

    pub fn mouse_double_click(x: i32, y: i32, screen: (u32, u32)) -> Result<(), String> {
        let (nx, ny) = absolute(x, y, screen);
        send(&[
            mouse_input(MOUSEEVENTF_MOVE.0 | MOUSEEVENTF_ABSOLUTE.0, nx, ny, 0),
            mouse_input(MOUSEEVENTF_LEFTDOWN.0, 0, 0, 0),
            mouse_input(MOUSEEVENTF_LEFTUP.0, 0, 0, 0),
        ])?;
        std::thread::sleep(std::time::Duration::from_millis(35));
        send(&[
            mouse_input(MOUSEEVENTF_LEFTDOWN.0, 0, 0, 0),
            mouse_input(MOUSEEVENTF_LEFTUP.0, 0, 0, 0),
        ])
    }

    pub fn mouse_drag(x1: i32, y1: i32, x2: i32, y2: i32, screen: (u32, u32)) -> Result<(), String> {
        let (nx1, ny1) = absolute(x1, y1, screen);
        let (nx2, ny2) = absolute(x2, y2, screen);
        let result = (|| -> Result<(), String> {
            send(&[
                mouse_input(MOUSEEVENTF_MOVE.0 | MOUSEEVENTF_ABSOLUTE.0, nx1, ny1, 0),
                mouse_input(MOUSEEVENTF_LEFTDOWN.0, 0, 0, 0),
            ])?;
            let steps = 8;
            for step in 1..=steps {
                let nx = nx1 + ((nx2 - nx1) * step) / steps;
                let ny = ny1 + ((ny2 - ny1) * step) / steps;
                send(&[mouse_input(MOUSEEVENTF_MOVE.0 | MOUSEEVENTF_ABSOLUTE.0, nx, ny, 0)])?;
                std::thread::sleep(std::time::Duration::from_millis(8));
            }
            Ok(())
        })();
        // Always release the left button even when an intermediate move failed.
        let release = send(&[mouse_input(MOUSEEVENTF_LEFTUP.0, 0, 0, 0)]);
        result.and(release)
    }

    pub fn mouse_scroll(direction: &str, amount: i32, point: Option<(i32, i32)>, screen: (u32, u32)) -> Result<(), String> {
        if let Some((x, y)) = point {
            mouse_move(x, y, screen)?;
        }
        let (flags, delta) = match direction {
            "up" => (MOUSEEVENTF_WHEEL.0, amount),
            "down" => (MOUSEEVENTF_WHEEL.0, -amount),
            "right" => (MOUSEEVENTF_HWHEEL.0, amount),
            "left" => (MOUSEEVENTF_HWHEEL.0, -amount),
            other => return Err(format!("unknown scroll direction '{}'", other)),
        };
        send(&[mouse_input(flags, 0, 0, delta as u32)])
    }

    pub fn type_unicode(text: &str) -> Result<(), String> {
        let mut inputs: Vec<INPUT> = Vec::with_capacity(text.len() * 2);
        for unit in text.encode_utf16() {
            let unit = if unit == b'\n' as u16 { 0x0D } else { unit };
            inputs.push(unicode_input(unit, false));
            inputs.push(unicode_input(unit, true));
        }
        send_chunked(&inputs)
    }

    pub fn press_combo(keys: &[(u16, bool)]) -> Result<(), String> {
        if keys.is_empty() {
            return Err("empty key combination".into());
        }
        // A lone modifier toggles the key down and back up (hold is never left dangling).
        let mut inputs: Vec<INPUT> = Vec::with_capacity(keys.len() * 2);
        for &(vk, extended) in keys {
            inputs.push(key_input(vk, extended, false));
        }
        for &(vk, extended) in keys.iter().rev() {
            inputs.push(key_input(vk, extended, true));
        }
        send(&inputs)
    }

    pub fn release_all() -> Result<usize, HelperError> {
        let mut inputs: Vec<INPUT> = Vec::with_capacity(260);
        // Mouse buttons first so a dangling drag is released.
        inputs.push(mouse_input(MOUSEEVENTF_LEFTUP.0, 0, 0, 0));
        inputs.push(mouse_input(MOUSEEVENTF_RIGHTUP.0, 0, 0, 0));
        inputs.push(mouse_input(MOUSEEVENTF_MIDDLEUP.0, 0, 0, 0));
        // Keyboard sweep: a key-up for a key that is not down is a no-op. This also clears keys
        // held by a previous helper process that crashed mid-input.
        for vk in 0x08u16..=0xFE {
            if vk == 0x0A || vk == 0x0B || vk == 0x0C || vk == 0x0E || vk == 0x0F {
                continue;
            }
            let extended = (0x21..=0x28).contains(&vk)
                || matches!(vk, 0x2C | 0x2D | 0x2E | 0x5B | 0x5C | 0x5D | 0x90 | 0xA3 | 0xA5 | 0xBF);
            inputs.push(key_input(vk, extended, true));
        }
        let count = inputs.len();
        send_chunked(&inputs).map_err(|e| HelperError::new("GUI_ACTION_FAILED", e))?;
        Ok(count)
    }
}

#[cfg(not(windows))]
mod win {
    use super::*;

    fn unsupported<T>() -> Result<T, String> {
        Err("SendInput is only available in the Windows helper".into())
    }
    pub fn mouse_move(_x: i32, _y: i32, _screen: (u32, u32)) -> Result<(), String> { unsupported() }
    pub fn mouse_click(_x: i32, _y: i32, _button: &str, _screen: (u32, u32)) -> Result<(), String> { unsupported() }
    pub fn mouse_double_click(_x: i32, _y: i32, _screen: (u32, u32)) -> Result<(), String> { unsupported() }
    pub fn mouse_drag(_x1: i32, _y1: i32, _x2: i32, _y2: i32, _screen: (u32, u32)) -> Result<(), String> { unsupported() }
    pub fn mouse_scroll(_direction: &str, _amount: i32, _point: Option<(i32, i32)>, _screen: (u32, u32)) -> Result<(), String> { unsupported() }
    pub fn type_unicode(_text: &str) -> Result<(), String> { unsupported() }
    pub fn press_combo(_keys: &[(u16, bool)]) -> Result<(), String> { unsupported() }
    pub fn release_all() -> Result<usize, HelperError> {
        Err(HelperError::new("GUI_UNSUPPORTED", "SendInput requires the Windows helper"))
    }
}
