//! The finals owed to an ended call's own requests (RFC 3261 §17.1.2.2,
//! Timer K): each endpoint keeps the transactions of the non-INVITE requests
//! its agent sent and hands them to the socket registry when it drops; a final
//! to one of them arriving after the call has gone is absorbed, as its client
//! transaction absorbs a retransmitted final. A final to any other request on
//! a released Call-ID names no transaction of the call: it stays a stray.
//!
//! Bounds: per dialog the last [`REQUESTS_HELD`] transactions, each a hashed
//! key; dropped with the endpoint, or for a released dialog when its hold
//! ([`RELEASE_HOLD`](super::RELEASE_HOLD)) expires.

use std::sync::Mutex;

use sip_message::exchange::TxnId;
use sip_message::sniff::Identity;

use super::datagram::{key_of, Datagram};

/// The request transactions one dialog holds at most: the last ones its agent
/// sent, room for a long train of PRACKs beside the dialog's other requests.
pub(in crate::mux) const REQUESTS_HELD: usize = 32;

/// The transaction `id` names, hashed.
fn txn_key(id: &Identity<'_>) -> Option<u64> {
    TxnId::of(id).map(key_of)
}

/// The non-INVITE request transactions one released dialog's agent sent.
pub(in crate::mux) struct HeldRequests(Vec<u64>);

impl HeldRequests {
    /// Whether `d` is a final to one of these requests.
    pub(in crate::mux) fn answers(&self, d: &Datagram<'_>) -> bool {
        d.final_status().is_some() && txn_key(d.id()).is_some_and(|txn| self.0.contains(&txn))
    }
}

/// An endpoint's sent request transactions, every dialog's (Call-ID, hashed),
/// in the order sent.
#[derive(Default)]
pub(in crate::mux) struct SentRequests(Mutex<Vec<(u64, u64)>>);

impl SentRequests {
    /// Hold the transaction of `d` when it is a request other than an INVITE
    /// or an ACK, once (its retransmissions share it), first dropping its
    /// dialog's oldest when the dialog already holds [`REQUESTS_HELD`].
    pub(in crate::mux) fn on_outbound(&self, d: &Datagram<'_>) {
        let id = d.id();
        let (Some(method), Some(cid), Some(txn)) = (id.method, id.call_id, txn_key(id)) else {
            return;
        };
        if matches!(method, "INVITE" | "ACK") {
            return;
        }
        let entry = (key_of(cid), txn);
        let mut held = self.0.lock().unwrap();
        if held.contains(&entry) {
            return;
        }
        if held.iter().filter(|(dialog, _)| *dialog == entry.0).count() == REQUESTS_HELD {
            let oldest = held.iter().position(|(dialog, _)| *dialog == entry.0);
            held.remove(oldest.expect("a held request"));
        }
        held.reserve_exact(1);
        held.push(entry);
    }

    /// The request transactions of dialog `call_id`, removed.
    pub(in crate::mux) fn take(&self, call_id: &str) -> Option<HeldRequests> {
        let dialog = key_of(call_id);
        let mut held = self.0.lock().unwrap();
        let taken: Vec<u64> =
            held.extract_if(.., |(d, _)| *d == dialog).map(|(_, txn)| txn).collect();
        (!taken.is_empty()).then_some(HeldRequests(taken))
    }
}
