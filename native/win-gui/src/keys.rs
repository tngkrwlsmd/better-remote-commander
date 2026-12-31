//! Key-combination parsing for `SendInput` (pure; unit-tested on any host).
//!
//! Accepts the same combinations as the agent's action schema: `ctrl+c`, `enter`, `alt+f4`,
//! `shift+tab`, single characters (`a`, `1`, `-`) and named keys (`f5`, `pageup`, ...).

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyDef {
    pub vk: u16,
    pub extended: bool,
}

/// Look up one key token (already lower-cased and trimmed).
pub fn lookup_key(raw: &str) -> Option<KeyDef> {
    let name = raw.trim().to_ascii_lowercase();
    if name.is_empty() {
        return None;
    }
    let named: Option<(u16, bool)> = match name.as_str() {
        "enter" | "return" => Some((0x0D, false)),
        "esc" | "escape" => Some((0x1B, false)),
        "tab" => Some((0x09, false)),
        "space" | "spacebar" => Some((0x20, false)),
        "backspace" | "bs" => Some((0x08, false)),
        "delete" | "del" => Some((0x2E, true)),
        "insert" | "ins" => Some((0x2D, true)),
        "home" => Some((0x24, true)),
        "end" => Some((0x23, true)),
        "pageup" | "pgup" | "prior" => Some((0x21, true)),
        "pagedown" | "pgdn" | "next" => Some((0x22, true)),
        "up" | "arrowup" => Some((0x26, true)),
        "down" | "arrowdown" => Some((0x28, true)),
        "left" | "arrowleft" => Some((0x25, true)),
        "right" | "arrowright" => Some((0x27, true)),
        // Left-side VKs give the right scan codes for modifiers.
        "shift" | "lshift" => Some((0xA0, false)),
        "rshift" => Some((0xA1, false)),
        "ctrl" | "control" | "lctrl" | "lcontrol" => Some((0xA2, false)),
        "rctrl" | "rcontrol" => Some((0xA3, true)),
        "alt" | "option" | "lalt" | "lmenu" => Some((0xA4, false)),
        "ralt" | "altgr" | "rmenu" => Some((0xA5, true)),
        "meta" | "win" | "windows" | "super" | "cmd" | "command" | "lwin" => Some((0x5B, true)),
        "rwin" => Some((0x5C, true)),
        "capslock" | "caps" => Some((0x14, false)),
        "numlock" => Some((0x90, true)),
        "scrolllock" => Some((0x91, false)),
        "printscreen" | "prtsc" | "snapshot" | "print" => Some((0x2C, true)),
        "pause" | "break" => Some((0x13, false)),
        "apps" | "menu" | "contextmenu" => Some((0x5D, true)),
        "volumeup" | "volup" => Some((0xAF, true)),
        "volumedown" | "voldown" => Some((0xAE, true)),
        "volumemute" | "mute" => Some((0xAD, true)),
        "playpause" => Some((0xB3, true)),
        "nexttrack" => Some((0xB0, true)),
        "prevtrack" => Some((0xB1, true)),
        _ => None,
    };
    if let Some((vk, extended)) = named {
        return Some(KeyDef { vk, extended });
    }
    if name.len() == 1 {
        let ch = name.chars().next().unwrap();
        if ch.is_ascii_lowercase() {
            return Some(KeyDef { vk: ch.to_ascii_uppercase() as u16, extended: false });
        }
        if ch.is_ascii_digit() {
            return Some(KeyDef { vk: ch as u16, extended: false });
        }
        let (vk, extended) = match ch {
            '-' => (0xBD, false),
            '=' => (0xBB, false),
            '[' => (0xDB, false),
            ']' => (0xDD, false),
            '\\' => (0xDC, false),
            ';' => (0xBA, false),
            '\'' => (0xDE, false),
            ',' => (0xBC, false),
            '.' => (0xBE, false),
            '/' => (0xBF, true),
            '`' => (0xC0, false),
            _ => return None,
        };
        return Some(KeyDef { vk, extended });
    }
    if let Some(rest) = name.strip_prefix('f') {
        if let Ok(n) = rest.parse::<u16>() {
            if (1..=24).contains(&n) {
                return Some(KeyDef { vk: 0x70 + (n - 1), extended: false });
            }
        }
    }
    if let Some(rest) = name.strip_prefix("num") {
        if rest.len() == 1 {
            let d = rest.as_bytes()[0];
            if d.is_ascii_digit() {
                return Some(KeyDef { vk: 0x60 + (d - b'0') as u16, extended: false });
            }
        }
    }
    None
}

/// Parse `ctrl+alt+delete` into key definitions in press order (modifiers first as written).
pub fn parse_combo(combo: &str) -> Result<Vec<KeyDef>, String> {
    let mut keys = Vec::new();
    for part in combo.split('+') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        match lookup_key(trimmed) {
            Some(def) => keys.push(def),
            None => return Err(format!("unknown key name '{}'", trimmed.chars().take(24).collect::<String>())),
        }
    }
    if keys.is_empty() {
        return Err("empty key combination".into());
    }
    Ok(keys)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_common_combos() {
        let combo = parse_combo("ctrl+shift+s").unwrap();
        assert_eq!(combo.len(), 3);
        assert_eq!(combo[0].vk, 0xA2);
        assert_eq!(combo[1].vk, 0xA0);
        assert_eq!(combo[2].vk, b'S' as u16);

        let enter = parse_combo("enter").unwrap();
        assert_eq!(enter, vec![KeyDef { vk: 0x0D, extended: false }]);
        let f5 = parse_combo("f5").unwrap();
        assert_eq!(f5[0].vk, 0x74);
        let del = parse_combo("delete").unwrap();
        assert!(del[0].extended);
        assert_eq!(parse_combo("alt+f4").unwrap()[1].vk, 0x73);
    }

    #[test]
    fn rejects_unknown_and_empty() {
        assert!(parse_combo("notakey").is_err());
        assert!(parse_combo("").is_err());
        assert!(parse_combo("ctrl+").unwrap().len() == 1);
    }

    #[test]
    fn digit_and_punctuation_keys() {
        assert_eq!(parse_combo("1").unwrap()[0].vk, 0x31);
        assert_eq!(parse_combo("a").unwrap()[0].vk, 0x41);
        assert_eq!(parse_combo("-").unwrap()[0].vk, 0xBD);
        assert_eq!(parse_combo("num7").unwrap()[0].vk, 0x67);
    }
}
