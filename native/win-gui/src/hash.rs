//! Frame hashing shared with the agent's frame ids (`f_<first 16 hex of sha256>`).
use sha2::{Digest, Sha256};

pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push_str(&format!("{:02x}", byte));
    }
    out
}

pub fn frame_id(screen_hash: &str) -> String {
    let prefix: String = screen_hash.chars().take(16).collect();
    format!("f_{}", prefix)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_id_matches_agent_format() {
        let hash = sha256_hex(b"abc");
        assert_eq!(hash.len(), 64);
        assert_eq!(&hash[..16], "ba7816bf8f01cfea");
        assert_eq!(frame_id(&hash), "f_ba7816bf8f01cfea");
    }
}
