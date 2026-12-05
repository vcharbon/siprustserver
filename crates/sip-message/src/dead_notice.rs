//! `X-Worker-Dead`: what a front proxy states, on an out-of-dialog OPTIONS to
//! a worker, about another worker its health view reads dead (ADR-0050 §3).
//!
//! ```text
//! X-Worker-Dead: b1; proxy=9f3a01c2d4e5b607; n=12; sig=Ab3…
//! ```
//!
//! The value names the dead worker's ordinal (a `token`, RFC 3261 §25.1), the
//! incarnation of the proxy process that tells it (16 hex digits), the
//! notice's number in that incarnation (decimal, rising with each notice it
//! tells), and the signature the proxy made of the three, base64url without
//! padding. No clock is stated: a reader orders the notices of one
//! incarnation by their numbers. This module only reads and writes the text;
//! the signature is the caller's to make and to check, over
//! [`DeadNotice::signed_fields`].

use base64::Engine as _;

use crate::char_class::is_token_char;
use crate::header::HeaderName;
use crate::types::SipRequest;

/// The wire name of the header.
pub const X_WORKER_DEAD: &str = "X-Worker-Dead";

/// The most bytes a header value may hold.
pub const MAX_LEN: usize = 256;

/// The fixed first field every signature covers, so a signature made for
/// another statement under the same key never verifies as a notice.
const DOMAIN: &[u8] = b"x-worker-dead/2";

/// A proxy's verdict that a worker is dead.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeadNotice {
    /// The ordinal of the worker read dead.
    pub ordinal: String,
    /// The incarnation of the proxy process telling it.
    pub proxy: u64,
    /// The notice's number among those `proxy` told: each later notice
    /// carries a higher one.
    pub seq: u64,
}

/// A notice as it arrived: the signature it carries, if any, still unchecked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceivedNotice {
    pub notice: DeadNotice,
    pub signature: Option<Vec<u8>>,
}

impl DeadNotice {
    /// The fields the signature covers, in order.
    pub fn signed_fields(&self) -> [Vec<u8>; 4] {
        [
            DOMAIN.to_vec(),
            self.ordinal.as_bytes().to_vec(),
            format!("{:016x}", self.proxy).into_bytes(),
            self.seq.to_string().into_bytes(),
        ]
    }

    /// The header value carrying the notice and `signature`; `None` when the
    /// ordinal is not a token or the value would exceed [`MAX_LEN`].
    pub fn header_value(&self, signature: &[u8]) -> Option<String> {
        if !is_ordinal(&self.ordinal) {
            return None;
        }
        let sig = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(signature);
        let value =
            format!("{}; proxy={:016x}; n={}; sig={sig}", self.ordinal, self.proxy, self.seq);
        (value.len() <= MAX_LEN).then_some(value)
    }

    /// Read one header value. `None` when it exceeds [`MAX_LEN`], names no
    /// token ordinal, or states no hex `proxy` or no decimal `n`; a `sig`
    /// that is not base64url reads as no signature. Parameter names are
    /// case-insensitive.
    pub fn parse(value: &str) -> Option<ReceivedNotice> {
        if value.len() > MAX_LEN {
            return None;
        }
        let mut parts = value.split(';');
        let ordinal = crate::whitespace::trim(parts.next()?);
        if !is_ordinal(ordinal) {
            return None;
        }
        let (mut proxy, mut seq, mut signature) = (None, None, None);
        for param in parts {
            let Some((name, val)) = param.split_once('=') else { continue };
            let (name, val) = (crate::whitespace::trim(name), crate::whitespace::trim(val));
            if name.eq_ignore_ascii_case("proxy") {
                proxy = u64::from_str_radix(val, 16).ok();
            } else if name.eq_ignore_ascii_case("n") {
                seq = val.parse::<u64>().ok();
            } else if name.eq_ignore_ascii_case("sig") {
                signature = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(val).ok();
            }
        }
        Some(ReceivedNotice {
            notice: DeadNotice { ordinal: ordinal.to_string(), proxy: proxy?, seq: seq? },
            signature,
        })
    }
}

/// Whether `ordinal` is a non-empty `token`.
fn is_ordinal(ordinal: &str) -> bool {
    !ordinal.is_empty() && ordinal.bytes().all(is_token_char)
}

/// The notice the first `X-Worker-Dead` of `req` carries; `None` when absent
/// or unreadable. A later instance is never read: a request states one
/// verdict.
pub fn dead_notice(req: &SipRequest) -> Option<ReceivedNotice> {
    req.raw(HeaderName::from(X_WORKER_DEAD)).next().and_then(DeadNotice::parse)
}

#[cfg(test)]
mod tests;
