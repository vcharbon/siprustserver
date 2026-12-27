//! What a core answers instead of dropping where a message came on a connection: nobody
//! sends it again there, so its sender would wait for its own timer.
//!
//! - A request no worker takes, or that no link carries to its worker, draws a 503, and a
//!   CANCEL a 481; so does one the link had taken and gives back. A datagram is dropped all the same, for its next copy (ADR-0050 §5).
//! - A request of a worker that no connection to its peer carried draws the 503 of RFC
//!   3261 §16.9, which says that nobody was reached
//!   ([`Origin::Unreached`](sip_net::Origin::Unreached)): the worker tells it from a 503
//!   of the peer.
//!
//! An ACK and a response are counted and gone (ADR-0090 §4, §5).

use std::sync::Arc;

use sip_message::generators::{generate_response, GenerateResponseOpts};
use sip_message::header::Via;
use sip_message::received::response_destination;
use sip_message::{Bytes, Method, SipMessage, SipParser, SipRequest};
use sip_net::{framing_of, parse_datagram};
use tokio::sync::mpsc;

use crate::addr::ProxyAddr;
use crate::observability::metrics::{Direction, Face, MessageResult, NoTargetDrop};
use crate::trace::emit;

use super::connections::Whose;
use super::request::{Arrival, RouteOutcome};
use super::ProxyCore;

impl ProxyCore {
    /// Each message for the outside face from now on that no connection carries, or that
    /// is for a name with no address, where that face holds connections.
    pub(super) fn watch_unreached(&self) -> mpsc::UnboundedReceiver<Bytes> {
        let (told, unreached) = mpsc::unbounded_channel();
        let held = self.external.as_ref().filter(|face| face.endpoint.transport().is_reliable());
        if let Some(face) = held {
            let by_name = told.clone();
            face.named.tell_unsent(move |message| {
                let _ = by_name.send(Bytes::copy_from_slice(message));
            });
            face.endpoint.install_unreached_tap(Arc::new(move |message, _| {
                let _ = told.send(message);
            }));
        }
        unreached
    }

    /// Answer the worker whose request `message`, forwarded by this proxy, reached nobody.
    pub(in crate::core) async fn answer_unreached(&self, message: Bytes) {
        let parsed = parse_datagram(message, |raw| self.parser.parse_framed(raw, framing_of(true)));
        let Ok(Ok(SipMessage::Request(forwarded))) = parsed else { return };
        if *forwarded.method() == Method::Ack {
            return;
        }
        let as_sent = forwarded.thaw().pop_top::<Via>().ok().and_then(|draft| draft.freeze().ok());
        let Some(req) = as_sent else { return };
        self.tell_unreached(&req).await;
    }

    /// Answer the worker that sent `req`, which reached nobody.
    async fn tell_unreached(&self, req: &SipRequest) {
        let Some(worker) = response_destination(req.top_via()) else { return };
        let Ok(resp) = self.refusals.refuse(req, worker, self.now_ms()) else { return };
        self.metrics.record_reject("peer_unreached");
        self.send_response(resp.image(), worker, Face::Internal, &Whose::Unreached).await;
        self.metrics.record_message(Direction::Outbound, MessageResult::Responded);
        let call_id = req.call_id().as_str();
        emit::responded(&self.traces, call_id, self.trace_ms(), worker, resp.image());
    }

    /// Refuse to its sender `msg`, which the link of a worker says went nowhere: a request
    /// this proxy sent that worker, on the connection it came on, which the Via of this
    /// proxy names; or one of the worker, for an outside address not served here. An
    /// answer is counted and gone.
    pub(in crate::core) async fn refuse_given_back(&self, msg: SipMessage, arrival: Arrival<'_>) {
        let SipMessage::Request(forwarded) = msg else {
            return self.metrics.record_message(Direction::Outbound, MessageResult::Dropped);
        };
        let ours = forwarded.top_via().clone();
        let (host, port) = ours.host_port();
        if !self.is_self_addr(host, port) {
            if *forwarded.method() != Method::Ack {
                self.tell_unreached(&forwarded).await;
            }
            return;
        }
        let as_received = forwarded.thaw().pop_top::<Via>().ok();
        let Some(req) = as_received.and_then(|draft| draft.freeze().ok()) else { return };
        let Some(sender) = response_destination(req.top_via()) else { return };
        let refusal = match *req.method() {
            Method::Ack => return self.metrics.record_reject("ack_not_answered"),
            Method::Cancel => {
                let opts = GenerateResponseOpts {
                    to_tag: Some(self.refusals.to_tag(&req)),
                    ..Default::default()
                };
                generate_response(&req, 481, "Call/Transaction Does Not Exist", &opts)
            }
            _ => self.refusals.refuse(&req, sender, self.now_ms()),
        };
        let Ok(resp) = refusal else { return };
        let msg = SipMessage::Response(resp);
        let to = ProxyAddr::from(sender);
        let (whose, once_closed) =
            self.whose_response(&msg, arrival, (&ours, req.top_via()), (Face::External, &to));
        self.metrics.record_reject("worker_link_lost");
        let to = once_closed.unwrap_or(sender);
        self.send_response(msg.image(), to, Face::External, &whose).await;
        self.metrics.record_message(Direction::Outbound, MessageResult::Responded);
        let call_id = req.call_id().as_str();
        emit::responded(&self.traces, call_id, self.trace_ms(), to, msg.image());
    }

    /// `req`, which no worker alive takes: dropped and counted under `kind`, or refused
    /// where it came on a connection.
    pub(in crate::core) async fn without_target(
        &self,
        req: &SipRequest,
        arrival: Arrival<'_>,
        kind: NoTargetDrop,
    ) -> RouteOutcome {
        if arrival.on.is_none() || *req.method() == Method::Ack {
            return self.drop_without_target(kind);
        }
        self.refuse_undelivered(req, arrival, "no_target_available").await
    }

    /// `req`, which this proxy cannot write as it would leave: dropped, or answered 500
    /// where it came on a connection.
    pub(in crate::core) async fn unforwardable(
        &self,
        req: &SipRequest,
        arrival: Arrival<'_>,
    ) -> RouteOutcome {
        if arrival.on.is_none() {
            return self.drop_unforwardable();
        }
        let why = "Server Internal Error";
        self.reply_reject(req, arrival, 500, why, &[], "drop_unforwardable").await
    }

    /// Refuse `req`, which came on a connection and goes to no worker, counted under
    /// `metric`. Never a 481 but to a CANCEL: it would end the dialog of the request
    /// (RFC 3261 §12.2.1.2).
    pub(in crate::core) async fn refuse_undelivered(
        &self,
        req: &SipRequest,
        arrival: Arrival<'_>,
        metric: &str,
    ) -> RouteOutcome {
        match *req.method() {
            Method::Ack | Method::Cancel => {
                let gone = "Call/Transaction Does Not Exist";
                self.reply_reject(req, arrival, 481, gone, &[], metric).await
            }
            _ => self.refuse_new(req, arrival, metric).await,
        }
    }
}

#[cfg(test)]
#[path = "undelivered_tests.rs"]
mod tests;
