//! Feeding the per-leg message ring ([`call::MessageRing`]) from a turn: what
//! the transaction layer handed the call and what it sent on the call's
//! behalf for it, then what the turn itself puts on the wire. One entry per
//! distinct message, in handling order — a repeat the layer hands the TU
//! again, or a retained datagram re-sent, adds nothing. A UAS's periodic
//! re-sends of an unreliable provisional (RFC 3261 §13.3.1.1) are each a
//! message of their own and are recorded per copy: that is what the wire
//! shows. The liveness probe this stack originates and its answer are not
//! dialog history and are recorded on neither face. Every entry carries the
//! number of the turn recording it; the router seals the turn where its
//! record lands (`call::helpers::seal_turn`).
//!
//! The header values an entry keeps are read off the parsed message by
//! `sip-message` here, once; nothing downstream re-reads a datagram.

use call::helpers::{find_leg, find_relay, record_message};
use call::{Call, Dialog, DialogId, EntryHeader, MessageDirection, MessageEntry, Obligation};
use sip_message::capture::{captured_headers, CaptureLimits};
use sip_message::{HeaderName, Method, SipHeader, SipMessage, SipRequest, SipResponse};

use crate::config::B2buaConfig;
use crate::effects::{OutboundBody, OutboundSipEffect, Provenance};
use b2bua_sdk::event::CallEvent;

/// What the layer handed the call, as the turn read it.
pub struct Received<'a> {
    pub event: &'a CallEvent,
    /// A response answered a client transaction the layer holds.
    pub matched_client_txn: bool,
    /// The engine's verdict that the message is a reliable provisional it
    /// already recorded (RFC 3262 §3).
    pub repeat: bool,
    /// The obligation the received request retired: the executor's own
    /// verdict on whether an ACK is the first of its 2xx.
    pub discharged: Option<&'a Obligation>,
    /// The dialog the dialog gate resolved the message to.
    pub dialog: Option<&'a DialogId>,
}

/// The ring's configuration for one turn: the cap and the header names
/// resolved once. `None` while the ring is off, so an unconfigured stack pays
/// for nothing.
pub struct Ring {
    cap: usize,
    names: Vec<HeaderName>,
    /// The names an INVITE final response's entry captures.
    final_names: Vec<HeaderName>,
    /// The names whose lines an entry keeps ahead of the others'.
    served_first: Vec<HeaderName>,
    limits: CaptureLimits,
}

impl Ring {
    pub fn of(config: &B2buaConfig) -> Option<Self> {
        if config.cdr.message_ring == 0 {
            return None;
        }
        let resolve = |names: &[String]| -> Vec<HeaderName> {
            names.iter().map(|n| HeaderName::from(n.as_str())).collect()
        };
        let cdr = &config.cdr;
        Some(Self {
            cap: cdr.message_ring,
            names: resolve(&cdr.captured_headers),
            final_names: resolve(
                cdr.final_response_headers.as_deref().unwrap_or(&cdr.captured_headers),
            ),
            served_first: resolve(&cdr.served_first_headers),
            limits: cdr.capture_limits,
        })
    }

    /// Record what the layer handed the call on `leg_id` — the received
    /// message, or a CANCEL it answered itself — with the messages it sent
    /// autonomously for it: the 100 Trying every INVITE server transaction
    /// answers with, the hop-by-hop ACK of a non-2xx INVITE final on a client
    /// transaction it holds, the 200 and 487 a matched CANCEL draws (all three
    /// at the instant the event states, [`CallEvent::Cancelled::at_ms`]).
    pub fn received(&self, call: Call, leg_id: &str, received: Received<'_>, now_ms: i64) -> Call {
        let Received { event, matched_client_txn, repeat, discharged, dialog } = received;
        match event {
            CallEvent::Sip { message, .. } => {
                let named = dialog.and_then(|id| {
                    find_leg(&call, leg_id)?.dialogs.by_tags(&id.our_tag, &id.peer_tag)
                });
                if repeat
                    || repeated(&call, leg_id, message, discharged, named)
                    || probe_answer(message, named)
                {
                    return call;
                }
                match message.as_ref() {
                    SipMessage::Request(req) if req.method() == Method::Invite => {
                        self.invite_received(call, leg_id, req, now_ms)
                    }
                    SipMessage::Request(req) => {
                        self.record(call, leg_id, self.request_entry(req, now_ms))
                    }
                    SipMessage::Response(resp)
                        if matched_client_txn
                            && resp.status() >= 300
                            && resp.cseq().method() == Method::Invite =>
                    {
                        let call = self.record(call, leg_id, self.response_entry(resp, now_ms));
                        let ack = MessageEntry {
                            direction: MessageDirection::Authored,
                            method: Method::Ack.to_string(),
                            code: None,
                            headers: Vec::new(),
                            ..self.response_entry(resp, now_ms)
                        };
                        self.record(call, leg_id, ack)
                    }
                    SipMessage::Response(resp) => {
                        self.record(call, leg_id, self.response_entry(resp, now_ms))
                    }
                }
            }
            CallEvent::Cancelled {
                invite_cseq,
                in_dialog,
                headers,
                to_tag,
                from_tag,
                at_ms,
                ..
            } => {
                let cseq = invite_cseq.unwrap_or(0);
                // The CANCEL names the INVITE's dialog: the tag the INVITE
                // carried when it was in one, none when it was not; both
                // answers carry the tag the layer bound.
                let cancel_tag = if *in_dialog { to_tag.clone() } else { None };
                let cancel = MessageEntry {
                    seq: 0,
                    at_ms: *at_ms,
                    direction: MessageDirection::Received,
                    method: Method::Cancel.to_string(),
                    cseq,
                    code: None,
                    to_tag: cancel_tag,
                    from_tag: (!from_tag.is_empty()).then(|| from_tag.clone()),
                    decision_ordinal: 0,
                    headers: self.kept(headers, &self.names),
                    turn: 0,
                };
                let cancel_ok = MessageEntry {
                    direction: MessageDirection::Authored,
                    code: Some(200),
                    to_tag: to_tag.clone(),
                    headers: Vec::new(),
                    ..cancel.clone()
                };
                let terminated = MessageEntry {
                    direction: MessageDirection::Authored,
                    method: Method::Invite.to_string(),
                    code: Some(487),
                    to_tag: to_tag.clone(),
                    headers: Vec::new(),
                    ..cancel.clone()
                };
                let call = self.record(call, leg_id, cancel);
                let call = self.record(call, leg_id, cancel_ok);
                self.record(call, leg_id, terminated)
            }
            _ => call,
        }
    }

    /// Record an INVITE received on `leg_id` and the 100 Trying the
    /// transaction layer answered it with before the call saw it.
    pub fn invite_received(&self, call: Call, leg_id: &str, req: &SipRequest, now_ms: i64) -> Call {
        let call = self.record(call, leg_id, self.request_entry(req, now_ms));
        let trying = MessageEntry {
            direction: MessageDirection::Authored,
            code: Some(100),
            headers: Vec::new(),
            ..self.request_entry(req, now_ms)
        };
        self.record(call, leg_id, trying)
    }

    /// Record a request the router refused on the call's behalf without
    /// running the rules — one naming a dialog the leg does not hold, a
    /// CANCEL matching no transaction (RFC 3261 §12.2.2, §9.2) — with the
    /// answer it sent, if any (an ACK draws none).
    pub fn refused(
        &self,
        call: Call,
        leg_id: &str,
        req: &SipRequest,
        answer: Option<&SipResponse>,
        now_ms: i64,
    ) -> Call {
        let call = if req.method() == Method::Invite {
            self.invite_received(call, leg_id, req, now_ms)
        } else {
            self.record(call, leg_id, self.request_entry(req, now_ms))
        };
        match answer {
            Some(resp) => {
                let entry = MessageEntry {
                    direction: MessageDirection::Authored,
                    ..self.response_entry(resp, now_ms)
                };
                self.record(call, leg_id, entry)
            }
            None => call,
        }
    }

    /// Record what a turn puts on the wire, in emission order. A retained
    /// datagram's repeat is the message it repeats and adds nothing; an
    /// emission naming no leg belongs to no ring, and a liveness probe to
    /// none.
    pub fn sent(&self, call: Call, outbound: &[OutboundSipEffect], now_ms: i64) -> Call {
        outbound.iter().fold(call, |call, eff| {
            let Some(leg_id) = eff.leg_id.as_deref() else { return call };
            let direction = match eff.provenance {
                Provenance::Relayed => MessageDirection::Relayed,
                Provenance::Authored => MessageDirection::Authored,
                Provenance::Probe => return call,
            };
            let entry = match &eff.body {
                OutboundBody::Request(req) => self.request_entry(req, now_ms),
                OutboundBody::Response(resp) => self.response_entry(resp, now_ms),
                OutboundBody::Datagram(_) => return call,
            };
            self.record(call, leg_id, MessageEntry { direction, ..entry })
        })
    }

    fn record(&self, mut call: Call, leg_id: &str, entry: MessageEntry) -> Call {
        record_message(&mut call, leg_id, self.cap, entry);
        call
    }

    /// What an entry keeps of its message's header lines `headers`: those
    /// named in `names`, within the configured bounds.
    fn kept(&self, headers: &[SipHeader], names: &[HeaderName]) -> Vec<EntryHeader> {
        captured_headers(headers, names, &self.served_first, self.limits)
            .into_iter()
            .map(|h| EntryHeader { name: h.name, value: h.value, truncated: h.truncated })
            .collect()
    }

    /// A received request's entry; `seq` is assigned at the append.
    fn request_entry(&self, req: &SipRequest, now_ms: i64) -> MessageEntry {
        MessageEntry {
            seq: 0,
            at_ms: now_ms,
            direction: MessageDirection::Received,
            method: req.method().to_string(),
            cseq: req.cseq().seq(),
            code: None,
            to_tag: req.to().tag().map(str::to_string),
            from_tag: req.from().tag().map(str::to_string),
            decision_ordinal: 0,
            headers: self.kept(req.headers(), &self.names),
            turn: 0,
        }
    }

    /// A received response's entry; `seq` is assigned at the append. An
    /// INVITE final captures the final-response names, any other response
    /// the common ones.
    fn response_entry(&self, resp: &SipResponse, now_ms: i64) -> MessageEntry {
        let names = if resp.status() >= 200 && resp.cseq().method() == Method::Invite {
            &self.final_names
        } else {
            &self.names
        };
        MessageEntry {
            seq: 0,
            at_ms: now_ms,
            direction: MessageDirection::Received,
            method: resp.cseq().method().to_string(),
            cseq: resp.cseq().seq(),
            code: Some(resp.status()),
            to_tag: resp.to().tag().map(str::to_string),
            from_tag: resp.from().tag().map(str::to_string),
            decision_ordinal: 0,
            headers: self.kept(resp.headers(), names),
            turn: 0,
        }
    }
}

/// Whether the layer handed the TU a message it already handled: an ACK that
/// discharges no 2xx awaiting it while the ring already holds the peer's ACK
/// of that same (tag, CSeq) — a late first ACK after the ladder gave up is
/// still the first — or a copy of an INVITE 2xx the dialog already took, its
/// last INVITE's or an earlier one's (RFC 3261 §13.3.1.4) — the readings the
/// executor absorbs and re-ACKs by.
fn repeated(
    call: &Call,
    leg_id: &str,
    message: &SipMessage,
    discharged: Option<&Obligation>,
    named: Option<&Dialog>,
) -> bool {
    let Some(leg) = find_leg(call, leg_id) else { return false };
    match message {
        SipMessage::Request(req) => {
            req.method() == Method::Ack
                && discharged.is_none()
                && leg.messages.entries.iter().any(|e| {
                    e.direction == MessageDirection::Received
                        && e.method == Method::Ack.as_str()
                        && e.cseq == req.cseq().seq()
                        && e.to_tag.as_deref() == req.to().tag()
                })
        }
        SipMessage::Response(resp) => named.is_some_and(|d| {
            crate::rules::relay::copy_of_taken_2xx(leg, d, resp)
                || crate::rules::relay::copy_of_earlier_2xx(d, resp)
        }),
    }
}

/// Whether `message` answers the liveness probe this stack sent on `leg_id`:
/// a response to an OPTIONS no pending relay on the dialog it names (`named`)
/// accounts for — the reading the keepalive absorbs by. A relayed OPTIONS
/// leaves a pending request, so its answer is dialog history and is recorded.
fn probe_answer(message: &SipMessage, named: Option<&Dialog>) -> bool {
    let SipMessage::Response(resp) = message else { return false };
    if resp.cseq().method() != Method::Options {
        return false;
    }
    let cseq = i64::from(resp.cseq().seq());
    named.is_none_or(|d| find_relay(d, cseq).is_none())
}
