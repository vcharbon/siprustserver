//! Bytes as text in a serialized form: standard base64 (RFC 4648 §4,
//! padded), the one encoding a draft part and the document form of a
//! datagram carry.

use base64::Engine as _;

/// Standard base64 (RFC 4648 §4, padded) of `bytes`.
pub fn base64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// The bytes a standard base64 text encodes.
pub fn unbase64(text: &str) -> Result<Vec<u8>, String> {
    base64::engine::general_purpose::STANDARD.decode(text).map_err(|e| e.to_string())
}
