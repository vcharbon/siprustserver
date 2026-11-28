//! `X-Probe-Signature`: what a liveness prober states, on an out-of-dialog
//! OPTIONS, to show it holds the key the probed node shares with it, so the
//! node takes that OPTIONS ahead of its other work and a stranger's behind it.
//!
//! ```text
//! X-Probe-Signature: q0Z9vR2c7mB1xA4tLw8uHg
//! ```
//!
//! The value is the signature of the request's Call-ID, base64url without
//! padding. This module only reads and writes the text; the signature is the
//! caller's to make and to check, over [`signed_fields`]. The signature names
//! the request, not an instant: a probe captured and sent again verifies
//! again.

use base64::Engine as _;

use crate::header::HeaderName;
use crate::types::SipRequest;

/// The wire name of the header.
pub const X_PROBE_SIGNATURE: &str = "X-Probe-Signature";

/// The most bytes a header value may hold.
pub const MAX_LEN: usize = 64;

/// The fixed first field every signature covers, so a signature made for
/// another statement under the same key never verifies as a probe's.
const DOMAIN: &[u8] = b"x-probe-signature/1";

/// The fields the signature of a probe whose Call-ID is `call_id` covers, in
/// order.
pub fn signed_fields(call_id: &str) -> [&[u8]; 2] {
    [DOMAIN, call_id.as_bytes()]
}

/// The header value carrying `signature`.
pub fn header_value(signature: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(signature)
}

/// The signature the first `X-Probe-Signature` of `req` carries; `None` when
/// absent, longer than [`MAX_LEN`] or not base64url. A later instance is never
/// read.
pub fn probe_signature(req: &SipRequest) -> Option<Vec<u8>> {
    let value = req.raw(HeaderName::from(X_PROBE_SIGNATURE)).next()?;
    let value = crate::whitespace::trim(value);
    if value.len() > MAX_LEN {
        return None;
    }
    base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(value).ok()
}

#[cfg(test)]
mod tests;
