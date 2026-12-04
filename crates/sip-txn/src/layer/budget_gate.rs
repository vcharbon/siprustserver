//! Every datagram the owner receives or sends, held to its Call-ID's message
//! budget on the home it arrives on or leaves from (ADR-0063 §3, §4;
//! ADR-0076): counted, or dropped under a mute. The trip that
//! mutes a Call-ID is counted, logged and told to the consumer on the
//! lossless path. Out-of-dialog OPTIONS on the keepalive lane and the
//! stateless 400 of a refused parse are outside the budget.

use std::net::SocketAddr;
use std::sync::atomic::Ordering::Relaxed;

use sip_message::{Method, SipMessage};
use tokio::time::Instant;

use crate::event::TransactionEvent;

use super::call_id_budget::Admission;
use super::home::{HomeId, Homes};
use super::key::ServerTxnId;
use super::owner::Owner;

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
    /// transaction of `home` holds and an out-of-dialog OPTIONS on the
    /// keepalive lane, and a response a client transaction holds. What the
    /// consumer sends for a message counted on neither side counts as it
    /// leaves.
    pub(super) fn admits_inbound(&mut self, message: &SipMessage, home: HomeId) -> bool {
        let counted = match message {
            SipMessage::Request(req) if *req.method() == Method::Ack => {
                ServerTxnId::of_request(req).is_some_and(|id| self.server_on(id, home).is_some())
            }
            SipMessage::Request(req) => {
                !self.on_keepalive_lane(req.method(), req.to().tag().is_none())
            }
            SipMessage::Response(resp) => {
                resp.top_via().branch().is_some_and(|branch| self.clients.contains_key(branch))
            }
        };
        let counted_as = (message.call_id().as_str(), home);
        if counted {
            self.within_budget(counted_as, Direction::In)
        } else {
            self.not_muted(counted_as, Direction::In)
        }
    }

    /// Whether a request of `method`, out of dialog when `tagless`, rides
    /// the keepalive lane: an out-of-dialog OPTIONS the layer holds no
    /// transaction for, and its answer.
    pub(super) fn on_keepalive_lane(&self, method: &Method, tagless: bool) -> bool {
        self.stateless_options && *method == Method::Options && tagless
    }

    /// Send `buf` from `home` to `dest`, counted under `call_id` on `home`;
    /// nothing leaves under a Call-ID muted there.
    pub(super) async fn send_buffer(
        &mut self,
        (homes, home): (&Homes, HomeId),
        call_id: &str,
        buf: &[u8],
        dest: SocketAddr,
    ) {
        if self.within_budget((call_id, home), Direction::Out) {
            self.send_uncounted((homes, home), buf, dest).await;
        }
    }

    /// Send `buf` from `home` to `dest` outside every budget: the 400
    /// refusing a parse, an answer on the keepalive lane. A home the layer
    /// does not serve sends nothing and counts a send error.
    pub(super) async fn send_uncounted(
        &self,
        (homes, home): (&Homes, HomeId),
        buf: &[u8],
        dest: SocketAddr,
    ) {
        match homes.get(home) {
            Some(served) => self.metrics.count_send(served.endpoint().send_to(buf, dest).await),
            None => self.metrics.count_unserved_send(),
        }
    }

    /// Count one datagram under `call_id` on `home` going `direction`;
    /// `false` when a mute drops it, the one that trips the budget included.
    fn within_budget(&mut self, (call_id, home): (&str, HomeId), direction: Direction) -> bool {
        match self.budgets.of(home).admit(call_id, Instant::now()) {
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
                self.metrics.message_budget_trips.fetch_add(1, Relaxed);
                self.count_muted(direction);
                tracing::warn!(
                    call_id = %trip.call_id,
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
    pub(super) fn not_muted(
        &mut self,
        (call_id, home): (&str, HomeId),
        direction: Direction,
    ) -> bool {
        if self.budgets.of(home).drops(call_id, Instant::now()) {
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
