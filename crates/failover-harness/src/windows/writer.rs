//! Which node wrote a captured message. Every copy of a call states the same
//! Contact (ADR-0055 §14), and a proxy relays both nodes' messages: the first
//! hop, not the message, names the node.

use std::net::SocketAddr;

use sip_message::header::SentBy;
use sip_message::{sniff, Method};
use sip_net_testkit::{CaptureIndex, Captured, RecordedSipEntry};

/// The sender of the first hop of the message the entry at index `i` of
/// `capture` carries. The hop before one is the last entry sent to its sender
/// before it that carries the same message, by `same`.
pub(super) fn first_sender(
    i: usize,
    capture: &CaptureIndex,
    same: impl Fn(&RecordedSipEntry, &Captured) -> bool,
) -> Option<SocketAddr> {
    let (mut at, mut from) = (i, capture.entry(i)?.from);
    while let Some((j, entry, _)) =
        capture.before(at).rev().find(|(_, e, m)| e.to == from && same(e, m))
    {
        (at, from) = (j, entry.from);
    }
    Some(from)
}

/// The node that wrote the request at index `i` of `capture`.
pub(super) fn request_writer(i: usize, capture: &CaptureIndex) -> Option<SocketAddr> {
    let request = RequestId::of(capture.entry(i)?, capture.message(i)?)?;
    first_sender(i, capture, |e, m| request.names(e, m))
}

/// The node that wrote the response `message`, at index `i` of `capture`.
pub(super) fn response_writer(
    i: usize,
    message: &Captured,
    capture: &CaptureIndex,
) -> Option<SocketAddr> {
    first_sender(i, capture, |_, m| {
        m.status() == message.status()
            && m.call_id == message.call_id
            && m.cseq == message.cseq
            && m.cseq_method == message.cseq_method
            && m.to_tag == message.to_tag
    })
}

/// A request on every hop it crosses and in every copy of it: its Call-ID,
/// CSeq and bottom Via, which no forwarder changes (RFC 3261 §16.6).
#[derive(PartialEq, Eq)]
pub(super) struct RequestId {
    call_id: String,
    cseq: (u32, Method),
    origin: (SentBy, String),
}

impl RequestId {
    /// The request `entry`, read as `message`, carries; `None` for a response
    /// and for a request whose bottom Via has no branch.
    pub(super) fn of(entry: &RecordedSipEntry, message: &Captured) -> Option<RequestId> {
        let method = message.method()?.clone();
        let origin = sniff::bottom_via(&entry.raw)?;
        Some(RequestId {
            call_id: message.call_id.clone(),
            cseq: (message.cseq, method),
            origin: (origin.sent_by, origin.branch?),
        })
    }

    /// Whether `entry`, read as `message`, carries this request.
    pub(super) fn names(&self, entry: &RecordedSipEntry, message: &Captured) -> bool {
        message.cseq == self.cseq.0 && RequestId::of(entry, message).as_ref() == Some(self)
    }
}
