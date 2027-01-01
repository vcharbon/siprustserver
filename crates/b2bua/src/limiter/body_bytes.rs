//! What a call takes of the body of a release or refresh request.

use crate::limiter::LimiterHeld;

/// The body bytes a release of `key` takes, its separator included.
pub(super) fn release_bytes(key: &str) -> usize {
    json_bytes(key).saturating_add(1)
}

/// The most body bytes a refresh of `key` holding `held` takes: the key and the
/// ids, and the longest text of the fields around them.
pub(super) fn refresh_bytes(key: &str, held: &LimiterHeld) -> usize {
    const CALL: usize = r#"{"key":,"change":18446744073709551615,"entries":[]},"#.len();
    const ENTRY: usize = r#"{"id":,"limit":-9223372036854775808},"#.len();
    held.entries.iter().fold(json_bytes(key).saturating_add(CALL), |total, entry| {
        total.saturating_add(json_bytes(&entry.id)).saturating_add(ENTRY)
    })
}

/// The most bytes `text` takes as a JSON string (RFC 8259 §7).
fn json_bytes(text: &str) -> usize {
    text.bytes().fold(2, |total: usize, byte| {
        total.saturating_add(match byte {
            b'"' | b'\\' => 2,
            0..=0x1f => 6,
            _ => 1,
        })
    })
}

#[cfg(test)]
mod tests;
