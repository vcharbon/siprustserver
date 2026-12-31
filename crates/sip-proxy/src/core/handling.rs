//! What the recv loop does of one message, behind a panic boundary (ADR-0051 §5): a panic there
//! costs that message, counted, and the loop goes on ([`PanicRun`] bounds how long). Where
//! nothing had left for it, its sender is told what it is owed
//! ([`refuse_panicked`](ProxyCore::refuse_panicked)): a second panic there is counted and leaves
//! it untold. What a handling cut short had written stays, as after a forward or an answer that
//! got lost: a memo of the hop its message would have taken, a refusal its next copy draws, a
//! token spent.
//!
//! [`PanicRun`]: super::panic_run::PanicRun

use std::any::Any;
use std::net::SocketAddr;
use std::panic::AssertUnwindSafe;
use std::sync::atomic::Ordering;

use futures_util::FutureExt;
use sip_message::{Bytes, Method, SipMessage, SipParseError, SipParser};
use sip_net::{framing_of, parse_datagram, ParserPanicked, UdpPacket};

use crate::observability::metrics::Face;

use super::connections::OnConnection;
use super::request::Arrival;
use super::undelivered::Missed;
use super::ProxyCore;

/// What a turn of the recv loop takes.
pub(super) enum Work {
    /// A message a face's socket received.
    Received(UdpPacket, Face),
    /// A message for the outside face that no connection carried.
    Missed(Missed),
}

/// How the handling of one message ended.
pub(super) enum Handled {
    /// A message of a call is routed, answered or dropped.
    Served,
    /// So is an OPTIONS or the answer to one, a message that does not parse, or one a
    /// connection or another proxy left undelivered.
    Taken,
    /// The handling unwound with this panic, on a message of `call`: `None` where none reads,
    /// and for an OPTIONS or the answer to one, which is of no call.
    Panicked { panic: Box<dyn Any + Send>, call: Option<String> },
}

/// What is kept of a [`Work`] while it is handled, for its end where that panics.
pub(super) struct Came {
    raw: Bytes,
    way: Way,
    /// `None` for a datagram, and on a proxy of one face, which answers by address.
    on: Option<OnConnection>,
}

/// How a message came to the loop.
#[derive(Clone, Copy)]
enum Way {
    /// From this source, on this face.
    In(SocketAddr, Face),
    /// From the link of a worker, there, which gives it back.
    Back(SocketAddr, Face),
    /// To leave by this proxy as it is, or having left for nobody.
    Out,
}

impl ProxyCore {
    pub(super) fn came(&self, work: &Work) -> Came {
        let (pkt, face) = match work {
            Work::Received(pkt, face) => (pkt, *face),
            Work::Missed(missed) => {
                return Came { raw: missed.message.clone(), way: Way::Out, on: None }
            }
        };
        let way = match pkt {
            UdpPacket { handed: Some(_), .. } => Way::Out,
            UdpPacket { unreached: true, .. } => Way::Back(pkt.src, face),
            _ => Way::In(pkt.src, face),
        };
        let over_connections = self.is_reliable(face) && self.external.is_some();
        let on = over_connections.then(|| OnConnection::of(pkt));
        Came { raw: pkt.raw.clone(), way, on }
    }

    fn is_reliable(&self, face: Face) -> bool {
        self.endpoint_of(face).transport().is_reliable()
    }

    /// Route the message of `work`, which came as `came` says, or answer or drop it: parsed
    /// once, a refused one answered or dropped (ADR-0054), one the parser panics on dropped
    /// and counted.
    pub(super) async fn handle(&self, work: Work, came: &Came) -> Handled {
        self.has_sent.store(false, Ordering::Relaxed);
        let (pkt, face) = match work {
            Work::Received(pkt, face) => (pkt, face),
            Work::Missed(missed) => {
                Box::pin(self.treat_missed(missed)).await;
                return Handled::Taken;
            }
        };
        let now_ms = self.now_ms();
        self.intake_age.record(now_ms.saturating_sub(pkt.arrival_ms));
        self.metrics.record_face_ingress(face);
        let UdpPacket { raw, src, parsed, unreached: is_given_back, handed, .. } = pkt;
        if let Some(handed) = handed {
            if is_given_back {
                self.miss(Missed { message: raw, elsewhere: None });
            } else {
                Box::pin(self.write_handed(raw, *handed)).await;
            }
            return Handled::Taken;
        }
        let arrival = Arrival { src, face, on: came.on.as_ref() };
        let framing = framing_of(self.is_reliable(face));
        let parsed = match parsed {
            Some(parsed) => *parsed,
            None => parse_datagram(raw.clone(), |b| self.parser.parse_framed(b, framing)),
        };
        let msg = match parsed {
            Ok(Ok(msg)) => msg,
            Ok(Err(error)) => {
                crate::refused_sample::sample(src, &error, &raw, now_ms);
                self.refuse_unparsed(&error, arrival).await;
                return Handled::Taken;
            }
            Err(ParserPanicked) => {
                self.metrics.record_parse_panic();
                return Handled::Taken;
            }
        };
        let serves_a_call = !is_given_back && !is_options(&msg);
        match msg {
            msg if is_given_back => self.refuse_given_back(msg, arrival).await,
            SipMessage::Request(_) => self.handle_request(msg, arrival).await,
            SipMessage::Response(resp) => self.handle_response(resp, arrival).await,
        }
        if serves_a_call {
            Handled::Served
        } else {
            Handled::Taken
        }
    }

    /// The end of the handling of what came as `came` says, which unwound with `panic`,
    /// counted: its sender is told, where nothing had left. The message is read again: the
    /// handling had taken the parsed one.
    pub(super) async fn panicked(&self, panic: Box<dyn Any + Send>, came: &Came) -> Handled {
        self.metrics.record_handling_panic();
        let read = self.read_again(came);
        let call = read.as_ref().and_then(call_of);
        if !self.has_sent.load(Ordering::Relaxed) {
            let told = AssertUnwindSafe(self.tell_panicked(read, came)).catch_unwind();
            if told.await.is_err() {
                self.metrics.record_handling_panic();
                tracing::error!("telling the sender of a message whose handling panicked panicked");
            }
        }
        Handled::Panicked { panic, call }
    }

    /// The call of the message that came as `came` says.
    pub(super) fn call_read_again(&self, came: &Came) -> Option<String> {
        self.read_again(came).as_ref().and_then(call_of)
    }

    fn read_again(&self, came: &Came) -> Option<Result<SipMessage, SipParseError>> {
        let is_reliable = match came.way {
            Way::In(_, face) | Way::Back(_, face) => self.is_reliable(face),
            Way::Out => true,
        };
        let framing = framing_of(is_reliable);
        parse_datagram(came.raw.clone(), |b| self.parser.parse_framed(b, framing)).ok()
    }

    /// Tell the sender of what came as `came` says, `read` again, that it went nowhere, as
    /// where nobody could be reached. A message that does not parse is dropped.
    async fn tell_panicked(&self, read: Option<Result<SipMessage, SipParseError>>, came: &Came) {
        let on = came.on.as_ref();
        match (came.way, read) {
            (Way::Out, _) => {
                self.treat_missed(Missed { message: came.raw.clone(), elsewhere: None }).await;
            }
            (Way::Back(src, face), Some(Ok(msg))) => {
                self.refuse_given_back(msg, Arrival { src, face, on }).await;
            }
            (Way::In(src, face), Some(Ok(SipMessage::Request(req)))) => {
                self.refuse_panicked(&req, Arrival { src, face, on }).await;
            }
            (Way::In(..) | Way::Back(..), _) => {}
        }
    }
}

/// The Call-ID of `read`, unless it is of no call.
fn call_of(read: &Result<SipMessage, SipParseError>) -> Option<String> {
    let call_id = match read {
        Ok(msg) if is_options(msg) => return None,
        Ok(SipMessage::Request(req)) => req.call_id(),
        Ok(SipMessage::Response(resp)) => resp.call_id(),
        Err(error) => error.partial()?.call_id(),
    };
    Some(call_id.as_str().to_owned())
}

/// Whether `msg` is an OPTIONS or the answer to one.
fn is_options(msg: &SipMessage) -> bool {
    match msg {
        SipMessage::Request(req) => *req.method() == Method::Options,
        SipMessage::Response(resp) => *resp.cseq().method() == Method::Options,
    }
}
