//! Every datagram the owner receives or sends, held to its Call-ID's message
//! budget with its authenticated peer, if any, on the home it arrives on or
//! leaves from (ADR-0063 §3, §4; ADR-0079): counted, or dropped under a mute.
//! The trip that mutes a Call-ID is counted, logged and told to the consumer on
//! the lossless path. A probe on the keepalive lane, the answer of any
//! out-of-dialog OPTIONS and the stateless 400 of a refused parse are outside
//! the budget.

use std::sync::atomic::Ordering::Relaxed;

use sip_message::{Method, SipMessage, SipRequest};
use sip_net::stream::{PeerName, TrustZone};
use tokio::time::Instant;

use crate::event::{CallIdBudgetTrip, TransactionEvent};

use super::call_id_budget::{counted_as, Admission, Whom};
use super::home::{HomeId, Homes};
use super::key::ServerTxnId;
use super::owner::Owner;
use super::reliable::{send_request_over, Toward};

/// What a datagram is counted under: its Call-ID, whom it comes from or goes to, and its
/// home.
pub(super) type Under<'a> = (&'a str, Whom<'a>, HomeId);

/// The way a datagram crosses the layer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Direction {
    In,
    Out,
}

impl Owner {
    /// Whether `message`, just received on `home`, may be dispatched: nothing
    /// under a muted Call-ID is. It counts under its Call-ID when it matches a
    /// transaction or draws an answer: every request but an ACK no server
    /// transaction of `home` holds and a probe on the keepalive lane, and a
    /// response a client transaction holds. What the consumer sends for a
    /// message counted on neither side counts as it leaves.
    pub(super) fn admits_inbound(&mut self, message: &SipMessage, home: HomeId) -> bool {
        let counted = match message {
            SipMessage::Request(req) if *req.method() == Method::Ack => {
                ServerTxnId::of_request(req).is_some_and(|id| self.server_on(id, home).is_some())
            }
            SipMessage::Request(req) => !self.rides_keepalive_lane(req),
            SipMessage::Response(resp) => {
                resp.top_via().branch().is_some_and(|branch| self.clients.contains_key(branch))
            }
        };
        let sender = self.sender.clone();
        let peer = sender.as_ref().map(|sender| &sender.name);
        let zone = self.zone.clone().filter(|_| matches!(message, SipMessage::Request(_)));
        let under = (message.call_id().as_str(), Whom::of(peer, zone.as_ref()), home);
        if counted {
            self.within_budget(under, Direction::In)
        } else {
            self.not_muted(under, Direction::In)
        }
    }

    /// Whether a request of `method`, out of dialog when `tagless`, opens no
    /// transaction here, and its answer leaves raw: an out-of-dialog OPTIONS
    /// under [`stateless_options`](crate::TransactionConfig).
    pub(super) fn answers_statelessly(&self, method: &Method, tagless: bool, home: HomeId) -> bool {
        !self.is_reliable(home) && self.is_stateless_options(method, tagless)
    }

    fn is_stateless_options(&self, method: &Method, tagless: bool) -> bool {
        self.stateless_options && *method == Method::Options && tagless
    }

    /// Whether `req` rides the keepalive lane: an out-of-dialog OPTIONS under
    /// [`stateless_options`](crate::TransactionConfig) that is a probe to the layer's
    /// [`keepalive_key`](crate::TransactionConfig) ([`crate::is_probe`]).
    pub(super) fn rides_keepalive_lane(&self, req: &SipRequest) -> bool {
        self.is_stateless_options(req.method(), req.to().tag().is_none())
            && crate::is_probe(req, self.keepalive_key.as_ref())
    }

    /// Send `buf` from `home` to `dest`, counted under `call_id` on `home`;
    /// nothing leaves under a Call-ID muted there.
    pub(super) async fn send_buffer(
        &mut self,
        (homes, home): (&Homes, HomeId),
        call_id: &str,
        buf: &[u8],
        dest: impl Into<Toward>,
    ) {
        let dest = dest.into();
        if self.within_budget((call_id, dest.whom(), home), Direction::Out) {
            self.send_uncounted((homes, home), buf, dest).await;
        }
    }

    /// Send `buf` from `home` to `dest` outside every budget: the 400
    /// refusing a parse, the answer of an out-of-dialog OPTIONS. A home the
    /// layer does not serve sends nothing and counts a send error.
    pub(super) async fn send_uncounted(
        &self,
        (homes, home): (&Homes, HomeId),
        buf: &[u8],
        dest: impl Into<Toward>,
    ) {
        let dest = dest.into();
        match homes.get(home) {
            Some(served) if served.is_over_streams() => {
                let sent = self.send_on_connection(served, buf, &dest).await;
                self.count_out(served, (buf, dest.peer()), &sent);
                self.metrics.count_send(sent)
            }
            Some(served) => {
                let hop = match dest {
                    Toward::Request(hop) => hop,
                    Toward::Answer { address, .. } => address.into(),
                };
                let sent = send_request_over(served.endpoint(), buf, &hop).await;
                self.count_out(served, (buf, None), &sent);
                self.metrics.count_send(sent)
            }
            None => self.metrics.count_unserved_send(),
        }
    }

    /// Count one datagram under `call_id` on `home` going `direction`;
    /// `false` when a mute drops it, the one that trips the budget included.
    fn within_budget(&mut self, under: Under<'_>, direction: Direction) -> bool {
        let (call_id, whom, home) = under;
        match self.budgets.of(home).admit(&counted_as(call_id, whom), Instant::now()) {
            Admission::Counted => true,
            Admission::Uncounted => {
                self.metrics.message_budget_uncounted.fetch_add(1, Relaxed);
                true
            }
            Admission::Muted => {
                self.count_muted(direction);
                false
            }
            Admission::Tripped(trip) => {
                let (peer, zone) = match whom {
                    Whom::Peer(peer) => (Some(peer.clone()), None),
                    Whom::In(zone) => (None, Some(zone.clone())),
                    Whom::Unknown => (None, None),
                };
                let call_id = call_id.to_string();
                let trip = CallIdBudgetTrip { call_id, peer, zone, ..trip };
                self.metrics.message_budget_trips.fetch_add(1, Relaxed);
                self.count_muted(direction);
                tracing::warn!(
                    call_id = %trip.call_id,
                    peer = trip.peer.as_ref().map(PeerName::as_str),
                    zone = trip.zone.as_ref().map(TrustZone::as_str),
                    home = trip.home.index(),
                    ?direction,
                    calls = ?trip.call_refs,
                    callers = ?trip.caller_tags,
                    "a Call-ID passed its message budget: muted"
                );
                self.emit_critical(TransactionEvent::CallIdBudgetTripped(trip));
                false
            }
        }
    }

    /// Whether a datagram under `call_id` on `home` going `direction`,
    /// outside the count, passes: `false` under a mute there, which it
    /// extends.
    pub(super) fn not_muted(&mut self, under: Under<'_>, direction: Direction) -> bool {
        let (call_id, whom, home) = under;
        if self.budgets.of(home).drops(&counted_as(call_id, whom), Instant::now()) {
            self.count_muted(direction);
            return false;
        }
        true
    }

    fn count_muted(&self, direction: Direction) {
        let counter = match direction {
            Direction::In => &self.metrics.muted_in,
            Direction::Out => &self.metrics.muted_out,
        };
        counter.fetch_add(1, Relaxed);
    }
}
