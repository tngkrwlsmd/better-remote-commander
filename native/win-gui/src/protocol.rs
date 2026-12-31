//! Stdio binary framing shared with the TypeScript driver
//! (`packages/agent/src/runtime/gui-drivers/windows-native-driver.ts`).
//!
//! Request:  `[u32 LE header_len][UTF-8 JSON]`
//! Response: `[u32 LE header_len][UTF-8 JSON header][u8 hasPayload][payload bytes]`
//! The header carries `payloadBytes` so the client reads exactly that many bytes.
use std::io::{Read, Write};

pub const PROTOCOL_VERSION: u32 = 1;
pub const MAX_REQUEST_BYTES: usize = 1 << 20;
pub const MAX_PAYLOAD_BYTES: usize = 16 << 20;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelperError {
    pub code: &'static str,
    pub message: String,
}

impl HelperError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self { code, message: message.into() }
    }
}

impl std::fmt::Display for HelperError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for HelperError {}

/// Read one length-prefixed JSON request. Returns `Ok(None)` on clean EOF.
pub fn read_frame<R: Read>(reader: &mut R) -> std::io::Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    let mut got = 0usize;
    while got < 4 {
        match reader.read(&mut len_buf[got..]) {
            Ok(0) => {
                if got == 0 {
                    return Ok(None);
                }
                return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "truncated request length"));
            }
            Ok(n) => got += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_REQUEST_BYTES {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid request length"));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf)?;
    Ok(Some(buf))
}

/// Write one framed response: JSON header, hasPayload flag and optional payload bytes.
pub fn write_response<W: Write>(writer: &mut W, header: &serde_json::Value, payload: Option<&[u8]>) -> std::io::Result<()> {
    let json = serde_json::to_vec(header).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    if json.len() > MAX_REQUEST_BYTES {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "response header too large"));
    }
    if let Some(bytes) = payload {
        if bytes.len() > MAX_PAYLOAD_BYTES {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "payload too large"));
        }
    }
    writer.write_all(&(json.len() as u32).to_le_bytes())?;
    writer.write_all(&json)?;
    match payload {
        Some(bytes) if !bytes.is_empty() => {
            writer.write_all(&[1u8])?;
            writer.write_all(bytes)?;
        }
        _ => writer.write_all(&[0u8])?,
    }
    writer.flush()
}

pub fn error_header(code: &str, message: &str, extra: serde_json::Value) -> serde_json::Value {
    let mut obj = serde_json::Map::new();
    obj.insert("ok".into(), serde_json::Value::Bool(false));
    obj.insert("error".into(), serde_json::json!({ "code": code, "message": message }));
    if let serde_json::Value::Object(extra_obj) = extra {
        for (k, v) in extra_obj {
            obj.entry(k).or_insert(v);
        }
    }
    serde_json::Value::Object(obj)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn request_frame_roundtrip_and_eof() {
        let body = br#"{"cmd":"probe"}"#.to_vec();
        let mut wire = Vec::new();
        wire.extend_from_slice(&(body.len() as u32).to_le_bytes());
        wire.extend_from_slice(&body);
        let mut cursor = Cursor::new(wire);
        let got = read_frame(&mut cursor).unwrap().unwrap();
        assert_eq!(got, body);
        assert_eq!(read_frame(&mut cursor).unwrap(), None);
    }

    #[test]
    fn rejects_zero_or_oversized_length() {
        let mut zero = Cursor::new(0u32.to_le_bytes().to_vec());
        assert!(read_frame(&mut zero).is_err());
        let mut huge = Cursor::new(((MAX_REQUEST_BYTES + 1) as u32).to_le_bytes().to_vec());
        assert!(read_frame(&mut huge).is_err());
    }

    #[test]
    fn response_framing_with_and_without_payload() {
        let mut out = Vec::new();
        write_response(&mut out, &serde_json::json!({"ok":true}), Some(&[1, 2, 3])).unwrap();
        let hlen = u32::from_le_bytes(out[0..4].try_into().unwrap()) as usize;
        let header: serde_json::Value = serde_json::from_slice(&out[4..4 + hlen]).unwrap();
        assert_eq!(header["ok"], serde_json::Value::Bool(true));
        assert_eq!(out[4 + hlen], 1);
        assert_eq!(&out[4 + hlen + 1..], &[1, 2, 3]);

        let mut out = Vec::new();
        write_response(&mut out, &serde_json::json!({"ok":false}), None).unwrap();
        let hlen = u32::from_le_bytes(out[0..4].try_into().unwrap()) as usize;
        assert_eq!(out.len(), 4 + hlen + 1);
        assert_eq!(out[4 + hlen], 0);
    }
}
