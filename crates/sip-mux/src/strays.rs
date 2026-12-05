//! What a mux does, beyond its defaults, with a request that reaches no known
//! dialog, each choice off until its user turns it on: delivered to the call
//! its key names ([`MuxCore::route_by_key`](super::MuxCore::route_by_key)),
//! or, where it reaches no call at all, refused as a UA that knows no such
//! call refuses it ([`MuxCore::refuse_uncorrelated`](super::MuxCore::refuse_uncorrelated)).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use sip_message::sniff::{response_to, to_tag};

use super::datagram::Datagram;
use super::late_answer::stateless_tag;

/// The choices one mux made for its strays, shared by its sockets.
#[derive(Default)]
pub(crate) struct Strays {
    by_key: AtomicBool,
    refused: AtomicBool,
}

impl Strays {
    /// Whether a request outside any dialog, of any method, on a Call-ID no
    /// dialog holds and no call released reaches the live call its key names.
    pub(crate) fn by_key(&self) -> bool {
        self.by_key.load(Ordering::Relaxed)
    }

    /// Whether a request that reaches no call is refused.
    pub(crate) fn refused(&self) -> bool {
        self.refused.load(Ordering::Relaxed)
    }

    pub(crate) fn route_by_key(&self) {
        self.by_key.store(true, Ordering::Relaxed);
    }

    pub(crate) fn refuse(&self) {
        self.refused.store(true, Ordering::Relaxed);
    }
}

/// Whether `d` is a request outside any dialog: no To tag (RFC 3261 §12.1),
/// and not an ACK, which belongs to the INVITE transaction or dialog it
/// acknowledges.
pub(crate) fn outside_dialog(d: &Datagram<'_>) -> bool {
    !d.is_response() && d.id().method != Some("ACK") && to_tag(d.raw()).is_empty()
}

/// The response of a UA that knows no call of `d`, built from `d` alone: a
/// `481` to a request whose To names a dialog (RFC 3261 §12.2.2), a `404` to
/// any other (§8.2.2.1), its To tagged as every retransmission of it is
/// (§8.2.6.2); none to an ACK, which draws no response (§17.1.1.3), to a
/// response, or to a request lacking a row a response copies.
pub(crate) fn refusal(d: &Datagram<'_>) -> Option<Arc<[u8]>> {
    if d.is_response() || d.id().method == Some("ACK") {
        return None;
    }
    let refused = if to_tag(d.raw()).is_empty() {
        response_to(d.raw(), 404, "Not Found", &stateless_tag(d))
    } else {
        response_to(d.raw(), 481, "Call/Transaction Does Not Exist", "")
    };
    refused.map(Into::into)
}
