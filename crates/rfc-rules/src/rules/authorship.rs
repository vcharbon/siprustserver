//! Whether the endpoint that sent a request is the one that wrote it, read off
//! its Via stack.

use sip_message::ip_literal::ip_host;
use sip_message::sniff;

use crate::wire::{endpoint_addr, Msg};

/// Whether the element that wrote a request is the endpoint that sent it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Authorship {
    /// The sender's Via stands alone: no element forwarded the request.
    Originated,
    /// The sender pushed its Via above another's (RFC 3261 §16.6 step 8).
    Forwarded,
    Unknown(&'static str),
}

/// Who wrote the request `msg`. A CANCEL and an ACK under one Via are
/// `Unknown`: a proxy originates its own (§9.1, §17.1.1.3).
pub(crate) fn authorship(msg: &Msg) -> Authorship {
    let Some(origin) = msg.head.as_deref().and_then(sniff::bottom_via) else {
        return Authorship::Unknown("no Via stack a reader accepts");
    };
    if origin.depth > 1 {
        return Authorship::Forwarded;
    }
    if msg.is_request("CANCEL") || msg.is_request("ACK") {
        return Authorship::Unknown("a proxy originates a CANCEL and an ACK with one Via too");
    }
    let sent_by = ip_host(origin.sent_by.as_borrowed().host());
    let source = endpoint_addr(&msg.src).map(|at| at.ip());
    match (sent_by, source) {
        (Some(via), Some(src)) if via.to_canonical() != src.to_canonical() => {
            Authorship::Unknown("the only Via names another address than the sender's")
        }
        _ => Authorship::Originated,
    }
}
