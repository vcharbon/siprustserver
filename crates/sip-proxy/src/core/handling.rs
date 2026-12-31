//! What the recv loop does of one message, behind a panic boundary (ADR-0051 §5): a panic there
//! costs that message, dropped unanswered and counted, and the loop goes on ([`PanicRun`] bounds
//! how long). What a handling cut short had written stays, as after a forward or an answer that
//! got lost: a memo of the hop its message would have taken, a refusal its next copy draws, a
//! token spent.
//!
//! [`PanicRun`]: super::panic_run::PanicRun

use std::any::Any;

use sip_message::{Bytes, Method, SipMessage, SipParser};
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
    /// The handling unwound with this panic, on a message of `call`, `None` where none reads.
    Panicked { panic: Box<dyn Any + Send>, call: Option<String> },
}

impl Work {
    /// The message's bytes, for [`ProxyCore::panicked`].
    pub(super) fn raw(&self) -> Bytes {
        match self {
            Self::Received(pkt, _) => pkt.raw.clone(),
            Self::Missed(missed) => missed.message.clone(),
        }
    }
}

impl ProxyCore {
    /// Route the message of `work`, or answer or drop it: parsed once, a refused one answered
    /// or dropped (ADR-0054), one the parser panics on dropped and counted.
    pub(super) async fn handle(&self, work: Work) -> Handled {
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
        let is_over_connections = self.endpoint_of(face).transport().is_reliable();
        let on = (is_over_connections && self.external.is_some()).then(|| OnConnection::of(&pkt));
        let UdpPacket { raw, src, parsed, unreached: is_given_back, handed, .. } = pkt;
        if let Some(handed) = handed {
            if is_given_back {
                self.miss(Missed { message: raw, elsewhere: None });
            } else {
                Box::pin(self.write_handed(raw, *handed)).await;
            }
            return Handled::Taken;
        }
        let arrival = Arrival { src, face, on: on.as_ref() };
        let framing = framing_of(is_over_connections);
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

    /// The end of the handling of `raw`, which unwound with `panic`, counted. Its Call-ID is
    /// read again: the handling had taken the parsed message.
    pub(super) fn panicked(&self, panic: Box<dyn Any + Send>, raw: Bytes) -> Handled {
        self.metrics.record_handling_panic();
        Handled::Panicked { panic, call: self.call_of(raw) }
    }

    fn call_of(&self, raw: Bytes) -> Option<String> {
        let parsed = parse_datagram(raw, |b| self.parser.parse_shared(b)).ok()?;
        let call_id = match &parsed {
            Ok(SipMessage::Request(req)) => req.call_id(),
            Ok(SipMessage::Response(resp)) => resp.call_id(),
            Err(error) => error.partial()?.call_id(),
        };
        Some(call_id.as_str().to_owned())
    }
}

/// Whether `msg` is an OPTIONS or the answer to one.
fn is_options(msg: &SipMessage) -> bool {
    match msg {
        SipMessage::Request(req) => *req.method() == Method::Options,
        SipMessage::Response(resp) => *resp.cseq().method() == Method::Options,
    }
}
