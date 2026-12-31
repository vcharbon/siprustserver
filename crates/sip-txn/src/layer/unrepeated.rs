//! The answer to a request this layer or its consumer drops on a connection.
//! Over UDP the sender repeats it (RFC 3261 §17.1.2.2) and nothing is owed. On
//! a connection no copy comes: the request is refused, statelessly, at the end
//! of the turn; or, when its call was released, through its transaction once
//! [`T1`] passed with no answer, as what was queued behind the release still
//! answers. A muted Call-ID (ADR-0063 §3) stays silent on every transport.

use std::net::SocketAddr;

use sip_clock::{deadline, delay_queue};
use sip_message::generators::{generate_response, GenerateResponseOpts};
use sip_message::received::observed_source;
use sip_message::{Method, SipRequest, SipResponse};
use tokio::time::Instant;

use super::home::{HomeId, Homes};
use super::key::{ServerTxnId, ServerTxnKey};
use super::owner::Owner;
use super::reliable::Toward;
use super::txn::{Timer, TxnRef};
use crate::timers::{ms, T1};

/// Why a request is dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Dropped {
    /// No room is left where it goes.
    NoRoom,
    /// Its consumer discarded it: a BYE, a PRACK or a CANCEL only once what it
    /// ends is over.
    Discarded,
    /// The call it belongs to is over here.
    CallOver,
    /// Another authenticated peer holds the transaction it names.
    OfAnotherPeer,
}

impl Dropped {
    fn refusal(self, method: &Method) -> (u16, &'static str) {
        match (self, method) {
            (Dropped::CallOver, _)
            | (Dropped::Discarded, Method::Bye | Method::Prack | Method::Cancel)
            | (Dropped::OfAnotherPeer, Method::Cancel) => (481, "Call/Transaction Does Not Exist"),
            (Dropped::NoRoom, _) => (503, "Service Unavailable"),
            (Dropped::Discarded | Dropped::OfAnotherPeer, _) => (500, "Server Internal Error"),
        }
    }
}

impl Owner {
    /// Owe `req`, received on `home`, answered at `dest` and dropped as `why`
    /// says, its refusal, when it came on a connection.
    pub(super) fn owe_refusal(
        &mut self,
        req: &SipRequest,
        (dest, home): (Toward, HomeId),
        why: Dropped,
    ) {
        if !self.is_reliable(home) || req.method() == Method::Ack {
            return;
        }
        if let Some(refusal) = self.refusal_of(req, dest.address(), why) {
            let call_id = req.call_id().as_str().to_string();
            self.owed_sends.push_back((call_id, refusal.image().clone(), dest, home));
        }
    }

    /// [`owe_refusal`](Self::owe_refusal) for the request the server
    /// transaction `id` holds and leaves with.
    pub(super) fn owe_refusal_of(&mut self, id: ServerTxnId<'_>, why: Dropped) {
        if let Some((req, dest, home)) = self.unanswered_request(id) {
            self.owe_refusal(&req, (dest, home), why);
        }
    }

    /// The call of the unanswered server transaction `key`, opened on a
    /// connection, was released: it leaves the call's books and is refused at
    /// [`T1`] unless answered by then. `false` for one opened by datagram.
    pub(super) fn outlives_its_call(&mut self, key: &ServerTxnKey) -> bool {
        let Some(txn) = self.server(key.id()) else { return false };
        let (home, opened) = (txn.home, txn.created_at);
        if !self.is_reliable(home) {
            return false;
        }
        let call_ref = self.server_mut(key.id()).and_then(|t| t.call_ref.take());
        self.untrack_call_ref(&call_ref, TxnRef::Server(key.id()));
        let at = deadline::after(Instant::now(), ms(T1));
        delay_queue::insert_at(&mut self.timers, Timer::CallOver(key.clone(), opened), at);
        true
    }

    /// [`T1`] passed since the call of the transaction `key`, opened at
    /// `opened`, was released: its request draws 481 unless it was answered.
    pub(super) async fn fire_call_over(
        &mut self,
        homes: &Homes,
        key: &ServerTxnKey,
        opened: Instant,
    ) {
        if self.server(key.id()).is_none_or(|t| t.created_at != opened) {
            return;
        }
        let Some((req, dest, home)) = self.unanswered_request(key.id()) else { return };
        let src = dest.address();
        if let Some(refusal) = self.refusal_of(&req, src, Dropped::CallOver) {
            self.do_send_response((homes, home), refusal, src).await;
        }
    }

    fn unanswered_request(&self, id: ServerTxnId<'_>) -> Option<(SipRequest, Toward, HomeId)> {
        let txn = self.server(id)?;
        Some((txn.original_request.as_deref()?.clone(), txn.toward()?, txn.home))
    }

    fn refusal_of(&self, req: &SipRequest, src: SocketAddr, why: Dropped) -> Option<SipResponse> {
        let (status, reason) = why.refusal(req.method());
        let opts = GenerateResponseOpts {
            to_tag: Some(self.parse_refusals.tag_for(req)),
            incoming_source: Some(observed_source(src)),
            ..Default::default()
        };
        generate_response(req, status, reason, &opts).ok()
    }
}
