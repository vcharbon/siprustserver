//! The relay envelope: a datagram relayed to the worker that holds its call,
//! with the worker it is for and the source it was received from, signed
//! under the cluster key.
//!
//! ```text
//! MAGIC | len(target) target | family ip port | signature (16) | datagram
//! ```
//!
//! `MAGIC` opens with a NUL byte, which opens no SIP message. The signature
//! covers a domain of its own, the target, the source and the datagram: an
//! envelope made for another worker, or one whose source or datagram was
//! changed, does not verify. A captured envelope sent again verifies again.

use std::net::{IpAddr, SocketAddr};

use sip_ids::{SigningKey, SIGNATURE_BYTES};
use sip_message::Bytes;

/// The first bytes of every envelope.
pub const MAGIC: &[u8] = b"\0RELAY/1\0";

/// The fixed first field every signature covers, so a signature made for
/// another statement under the same key never verifies as an envelope's.
const DOMAIN: &[u8] = b"relay-envelope/1";

/// What a received datagram is to the worker `target` names.
#[derive(Debug, PartialEq, Eq)]
pub enum Opened {
    /// No envelope: the datagram as it came.
    Plain,
    /// The datagram an envelope for this worker carried, received from
    /// `source`.
    Relayed { datagram: Bytes, source: SocketAddr },
    /// An envelope this worker does not take.
    Refused(Refusal),
}

/// Why an envelope is not taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// It does not read as an envelope.
    Malformed,
    /// It names another worker.
    NotForThisWorker,
    /// Its signature does not verify, or this worker holds no key.
    BadSignature,
}

/// The envelope relaying `datagram`, received from `source`, to the worker
/// `target`, signed under `key`; `None` for a target past 255 bytes.
pub fn seal(
    key: &SigningKey,
    target: &str,
    source: SocketAddr,
    datagram: &[u8],
) -> Option<Vec<u8>> {
    let target_len = u8::try_from(target.len()).ok()?;
    let source = source_bytes(source);
    let signature = key.sign(&signed(target.as_bytes(), &source, datagram));
    let mut out = Vec::with_capacity(
        MAGIC.len() + 1 + target.len() + source.len() + SIGNATURE_BYTES + datagram.len(),
    );
    out.extend_from_slice(MAGIC);
    out.push(target_len);
    out.extend_from_slice(target.as_bytes());
    out.extend_from_slice(&source);
    out.extend_from_slice(&signature);
    out.extend_from_slice(datagram);
    Some(out)
}

/// What `raw`, received by the worker `this`, is: plain, the datagram an
/// envelope for it carried, or an envelope refused. With no `key` every
/// envelope is refused.
pub fn open(key: Option<&SigningKey>, this: &str, raw: &Bytes) -> Opened {
    if !raw.starts_with(MAGIC) {
        return Opened::Plain;
    }
    let Some(parts) = Parts::read(raw) else { return Opened::Refused(Refusal::Malformed) };
    if parts.target != this.as_bytes() {
        return Opened::Refused(Refusal::NotForThisWorker);
    }
    let Some(datagram) = raw.get(parts.datagram_at..).map(Bytes::copy_from_slice) else {
        return Opened::Refused(Refusal::Malformed);
    };
    let fields = signed(parts.target, parts.source_bytes, &datagram);
    if !key.is_some_and(|key| key.verify(&fields, parts.signature)) {
        return Opened::Refused(Refusal::BadSignature);
    }
    Opened::Relayed { datagram, source: parts.source }
}

/// The fields a signature covers, in order.
fn signed<'a>(target: &'a [u8], source: &'a [u8], datagram: &'a [u8]) -> [&'a [u8]; 4] {
    [DOMAIN, target, source, datagram]
}

/// `source` as the envelope writes it: the family (4 or 6), the address, the
/// port big-endian.
fn source_bytes(source: SocketAddr) -> Vec<u8> {
    let mut out = Vec::with_capacity(19);
    match source.ip() {
        IpAddr::V4(ip) => {
            out.push(4);
            out.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            out.push(6);
            out.extend_from_slice(&ip.octets());
        }
    }
    out.extend_from_slice(&source.port().to_be_bytes());
    out
}

/// The fields of an envelope, borrowed from it.
struct Parts<'a> {
    target: &'a [u8],
    source: SocketAddr,
    source_bytes: &'a [u8],
    signature: &'a [u8],
    datagram_at: usize,
}

impl<'a> Parts<'a> {
    /// The fields of `raw`, an envelope by its magic; `None` when one runs
    /// past its end or the family is unknown.
    fn read(raw: &'a [u8]) -> Option<Self> {
        let mut at = MAGIC.len();
        let target_len = usize::from(*raw.get(at)?);
        at += 1;
        let target = raw.get(at..at + target_len)?;
        at += target.len();
        let source_at = at;
        let ip = match *raw.get(at)? {
            4 => {
                let octets: [u8; 4] = raw.get(at + 1..at + 5)?.try_into().ok()?;
                at += 5;
                IpAddr::from(octets)
            }
            6 => {
                let octets: [u8; 16] = raw.get(at + 1..at + 17)?.try_into().ok()?;
                at += 17;
                IpAddr::from(octets)
            }
            _ => return None,
        };
        let port = u16::from_be_bytes(raw.get(at..at + 2)?.try_into().ok()?);
        at += 2;
        let source_bytes = raw.get(source_at..at)?;
        let signature = raw.get(at..at + SIGNATURE_BYTES)?;
        at += SIGNATURE_BYTES;
        Some(Self {
            target,
            source: SocketAddr::new(ip, port),
            source_bytes,
            signature,
            datagram_at: at,
        })
    }
}

#[cfg(test)]
mod tests;
