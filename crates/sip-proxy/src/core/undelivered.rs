//! What a core answers instead of dropping where a message came on a connection: nobody
//! sends it again there, so its sender would wait for its own timer.
//!
//! - A request no worker takes, or that no link carries to its worker, draws a 503, and a
//!   CANCEL a 481; so does one the link had taken and gives back. A datagram is dropped all
//!   the same, for its next copy (ADR-0050 §5).
//! - A request of a worker that no connection to its peer carried draws the 503 of RFC
//!   3261 §16.9, which says that nobody was reached
//!   ([`Origin::Unreached`](sip_net::Origin::Unreached)): the worker tells it from a 503
//!   of the peer. Where nobody answered, and the network may lead the outside address to
//!   another proxy, that one is given the message first, once ([`Origin::Elsewhere`]).
//!
//! An ACK and a response are counted and gone (ADR-0090 §4, §5).

use std::net::SocketAddr;
use std::sync::Arc;

use sip_message::generators::{generate_response, GenerateResponseOpts};
use sip_message::header::Via;
use sip_message::received::response_destination;
use sip_message::{Bytes, Method, SipMessage, SipParser, SipRequest};
use sip_net::{framing_of, parse_datagram, Handed, Origin, PeerAt, Recipient, Unsent};
use tokio::sync::mpsc;

use crate::addr::ProxyAddr;
use crate::observability::metrics::{Direction, Face, MessageResult, NoTargetDrop};
use crate::trace::emit;

use super::connections::Whose;
use super::request::{Arrival, RouteOutcome};
use super::ProxyCore;

/// A message for the outside face that no connection carried.
pub(super) struct Missed {
    pub message: Bytes,
    /// Whom another proxy would send it to, where one may reach them.
    pub elsewhere: Option<Handed>,
}

impl ProxyCore {
    /// Each message for the outside face from now on that no connection carries, or that
    /// is for a name with no address, where that face holds connections.
    pub(super) fn watch_unreached(&self) -> mpsc::UnboundedReceiver<Missed> {
        let (told, unreached) = mpsc::unbounded_channel();
        let _ = self.missed.set(told.clone());
        let held = self.external.as_ref().filter(|face| face.endpoint.transport().is_reliable());
        if let Some(face) = held {
            let by_name = told.clone();
            face.named.tell_unsent(move |message, peer| {
                let elsewhere = peer.map(|peer| Handed {
                    to: None,
                    peer: Some(peer.clone()),
                    or_on: Vec::new(),
                });
                let _ =
                    by_name.send(Missed { message: Bytes::copy_from_slice(message), elsewhere });
            });
            face.endpoint.install_unreached_tap(Arc::new(move |unsent| {
                let Unsent { message, to, peer, may_leave_elsewhere } = unsent;
                let elsewhere =
                    may_leave_elsewhere.then_some(Handed { to: Some(to), peer, or_on: Vec::new() });
                let _ = told.send(Missed { message, elsewhere });
            }));
        }
        unreached
    }

    /// Leaves `missed` to be treated in its turn ([`treat_missed`](Self::treat_missed)).
    pub(in crate::core) fn miss(&self, missed: Missed) {
        if let Some(told) = self.missed.get() {
            let _ = told.send(missed);
        }
    }

    /// Have another proxy send the message of a worker that `missed` tells of, once, or
    /// answer that worker that its request reached nobody; an ACK and an answer are
    /// counted and gone.
    pub(in crate::core) async fn treat_missed(&self, missed: Missed) {
        let Missed { message, elsewhere } = missed;
        let parsed =
            parse_datagram(message.clone(), |raw| self.parser.parse_framed(raw, framing_of(true)));
        let asked = match parsed {
            Ok(Ok(SipMessage::Request(forwarded))) => {
                let as_sent = forwarded.thaw().pop_top::<Via>().ok();
                as_sent.and_then(|draft| draft.freeze().ok())
            }
            _ => None,
        };
        if let Some(elsewhere) = elsewhere {
            let worker = asked.as_ref().and_then(|req| response_destination(req.top_via()));
            if self.hand_over(&message, worker, &elsewhere).await {
                return;
            }
        }
        match asked.filter(|req| *req.method() != Method::Ack) {
            Some(req) => self.tell_unreached(&req).await,
            None => self.metrics.record_message(Direction::Outbound, MessageResult::Dropped),
        }
    }

    /// Give `message`, as this proxy was to write it, to `worker`, or to any for an answer,
    /// for another proxy to write as it is: the network may lead the outside address there.
    /// `false` where the address was led here lately, or no link takes it.
    async fn hand_over(
        &self,
        message: &Bytes,
        worker: Option<SocketAddr>,
        elsewhere: &Handed,
    ) -> bool {
        let endpoint = self.endpoint_of(Face::Internal);
        let to = worker.unwrap_or_else(|| endpoint.local_addr());
        let origin = Origin::Elsewhere(elsewhere);
        self.sending();
        if endpoint.pass_on(message, to, origin, None).await.is_err() {
            return false;
        }
        self.metrics.record_face_egress(Face::Internal);
        self.metrics.record_message(Direction::Outbound, MessageResult::Forwarded);
        true
    }

    /// Write `message`, which another proxy could not send, where `handed` says, as it is: its
    /// Via names the outside address the two share, so the answer comes to whoever has it.
    pub(in crate::core) async fn write_handed(&self, message: Bytes, handed: Handed) {
        let peer = handed.peer.clone();
        let peer = peer.map(|name| PeerAt { name, last_at: None, or_on: handed.or_on.clone() });
        let (endpoint, to) = match &peer {
            Some(peer) => self.listener_for(peer, handed.to),
            None => (self.endpoint_of(Face::External), handed.to),
        };
        let Some(to) = to else {
            return self.miss(Missed { message, elsewhere: None });
        };
        let whose = Whose::For(Recipient::Handed(handed));
        self.sending();
        self.metrics.record_face_egress(Face::External);
        if whose.send(&**endpoint, &message, to).await.is_ok() {
            self.metrics.record_message(Direction::Outbound, MessageResult::Forwarded);
        }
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
