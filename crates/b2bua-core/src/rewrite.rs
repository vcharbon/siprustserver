//! The rewrite point in the landing pass (ADR-0078): each message a turn
//! sends to a leg of its call, its stated headers stamped, is handed to the
//! configuration's [`OutboundRewrite`], and the edits it answers are applied
//! to the message all or none (the module `apply`). The point is handed no retained
//! datagram's repeat (its bytes left once already), no request sent again
//! from its record as it left (`HandlerEffects::sent_as_left`: it passed the
//! point when it left), no message sent to no leg, to a leg the record does
//! not hold or to a media leg, no `100 Trying`, and no ACK of a non-2xx final
//! ([`crate::effects::OutboundTxnMode::HopAck`]). Every image the call
//! retains of a message the point changes is rebound to the message as it
//! leaves, so a repeat of it, and a request sent again from its record, carry
//! what the point left. A point that panics on a message leaves it as built,
//! noted [`PANICKED`].

mod apply;

pub use b2bua_sdk::rewrite::{
    Built, Edit, Noted, Outbound, OutboundRewrite, Provenance, Restating, Rewrite, Start,
    DISCARDED, PANICKED,
};

use call::message_kind::Face;
use call::{Call, Leg, LegKind};
use sip_message::{SipRequest, SipResponse};

use crate::config::B2buaConfig;
use crate::effects::{BufferedObservabilityEffect, HandlerResult, OutboundBody, OutboundSipEffect};
use crate::rules::stated_headers::{keeps_own_reason, sent_request, sent_response};

/// `result` with every message it sends handed to `config`'s rewrite point
/// and edited as it answers, each note on the turn's buffered effects. With
/// no point, `result` as it is.
pub fn rewrite_outbound(mut result: HandlerResult, config: &B2buaConfig) -> HandlerResult {
    let Some(point) = config.outbound_rewrite else { return result };
    let HandlerResult { call, effects } = &mut result;
    let mut noted = Vec::new();
    let as_left = &effects.sent_as_left;
    let handed = |e: &OutboundSipEffect| !e.is_hop_ack() && !sent_as_left(e, as_left);
    for effect in effects.outbound.iter_mut().filter(|e| handed(e)) {
        let Some(rewritten) = rewrite_effect(point, call, config, effect) else { continue };
        noted.extend(rewritten.notes);
        if let Some((was, now)) = rewritten.rebind {
            call::helpers::restate_retained(call, &was, &now);
        }
    }
    effects.buffered.extend(noted.into_iter().map(BufferedObservabilityEffect::RewriteNoted));
    result
}

/// Whether `effect` sends a request again from its record as it left: its
/// top-Via branch is among `as_left`.
fn sent_as_left(effect: &OutboundSipEffect, as_left: &[String]) -> bool {
    let OutboundBody::Request(req) = &effect.body else { return false };
    req.top_via().branch().is_some_and(|branch| as_left.iter().any(|b| b == branch))
}

/// `answer`, the stack's own answer sent on `leg_id` outside a turn's landing
/// pass, toward `destination`, handed to `config`'s rewrite point and edited
/// as the landing pass edits a message; the notes it made. Such an answer is
/// retained nowhere, so nothing is rebound.
pub fn rewrite_answer(
    call: &Call,
    config: &B2buaConfig,
    leg_id: &str,
    answer: &mut SipResponse,
    destination: &(String, u16),
) -> Vec<Noted> {
    let Some(point) = config.outbound_rewrite else { return Vec::new() };
    let Some(to) = Toward::leg(call, config, leg_id) else { return Vec::new() };
    let handed = Handed { provenance: Provenance::Authored, from_leg: None, destination };
    match to.response(point, &handed, answer) {
        Some(rewritten) => {
            if let Some(edited) = rewritten.message {
                *answer = edited;
            }
            rewritten.notes
        }
        None => Vec::new(),
    }
}

/// Whether the engine commits `edits` on `outbound`'s message: the judgement
/// the landing pass applies to what the point answers, its checks run on a
/// copy that is then dropped. A point that answers only what this commits
/// is never discarded. Pure, and bounded by the message and the edits.
pub fn commits(outbound: &Outbound<'_>, edits: &[Edit]) -> bool {
    match outbound.built {
        Built::Request(req) => applied_request(outbound, req, edits).is_ok(),
        Built::Response(resp) => applied_response(outbound, resp, edits).is_ok(),
    }
}

/// `req`, `outbound`'s message, with `edits` applied as `outbound` states
/// it is sent; `Ok(None)` where they leave it as it is.
fn applied_request(
    outbound: &Outbound<'_>,
    req: &SipRequest,
    edits: &[Edit],
) -> Result<Option<SipRequest>, apply::Discarded> {
    apply::request(req, edits, outbound.config, outbound.destination)
}

/// `resp`, `outbound`'s message, with `edits` applied as `outbound` states
/// it is sent and what it takes; `Ok(None)` where they leave it as it is.
fn applied_response(
    outbound: &Outbound<'_>,
    resp: &SipResponse,
    edits: &[Edit],
) -> Result<Option<SipResponse>, apply::Discarded> {
    apply::response(resp, edits, outbound.restating, outbound.config, outbound.destination)
}

/// What `point` answers for `outbound`; `None` where it panics. The catch
/// is sound as ADR-0051 §5's backstops are: the point reads only its input,
/// borrowed and unchanged, so its unwinding leaves no partial state, and the
/// message it was handed leaves as built (ADR-0078).
fn answered(point: OutboundRewrite, outbound: &Outbound<'_>) -> Option<Rewrite> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| point(outbound))).ok()
}

/// What handing one message to the point came to.
struct Rewritten<M> {
    /// The message as the point left it, where it changed.
    message: Option<M>,
    notes: Vec<Noted>,
}

/// What handing one effect to the point came to: its notes, and the image it
/// left as and the one it leaves as, where they differ.
struct EffectRewritten {
    notes: Vec<Noted>,
    rebind: Option<(Vec<u8>, Vec<u8>)>,
}

/// Hand `effect` to `point` and apply what it answers; `None` where the
/// point is not handed it.
fn rewrite_effect(
    point: OutboundRewrite,
    call: &Call,
    config: &B2buaConfig,
    effect: &mut OutboundSipEffect,
) -> Option<EffectRewritten> {
    let OutboundSipEffect { body, destination, leg_id, provenance, from_leg, .. } = effect;
    let to = Toward::leg(call, config, leg_id.as_deref()?)?;
    let handed = Handed { provenance: *provenance, from_leg: from_leg.as_deref(), destination };
    match body {
        OutboundBody::Request(req) => {
            let rewritten = to.request(point, &handed, req);
            Some(rebound(rewritten, req, |r| r.image().to_vec()))
        }
        OutboundBody::Response(resp) => {
            let rewritten = to.response(point, &handed, resp)?;
            Some(rebound(rewritten, resp, |r| r.image().to_vec()))
        }
        OutboundBody::Datagram(_) => None,
    }
}

/// `rewritten`'s message put in place of `message`, with the two images the
/// call's retained copies are rebound between.
fn rebound<M>(
    rewritten: Rewritten<M>,
    message: &mut M,
    image: impl Fn(&M) -> Vec<u8>,
) -> EffectRewritten {
    let rebind = rewritten.message.map(|edited| {
        let was = image(message);
        *message = edited;
        (was, image(message))
    });
    EffectRewritten { notes: rewritten.notes, rebind }
}

/// What a message is handed with besides the message and its leg.
struct Handed<'a> {
    provenance: Provenance,
    from_leg: Option<&'a str>,
    destination: &'a (String, u16),
}

/// The leg of the call a message goes to, as the point is handed it.
struct Toward<'a> {
    call: &'a Call,
    config: &'a B2buaConfig,
    leg: &'a Leg,
    kind: LegKind,
    face: Face,
}

impl<'a> Toward<'a> {
    /// The leg `leg_id` of `call`; `None` for a leg the record does not hold
    /// and for a media leg.
    fn leg(call: &'a Call, config: &'a B2buaConfig, leg_id: &str) -> Option<Self> {
        let leg = call::helpers::find_leg(call, leg_id)?;
        let kind = call::helpers::leg_kind(leg);
        let face = if kind == LegKind::A { Face::Originator } else { Face::Originated };
        (kind != LegKind::Media).then_some(Self { call, config, leg, kind, face })
    }

    fn noted(&self, notes: Vec<&'static str>, discarded: bool) -> Vec<Noted> {
        let discard = discarded.then_some(DISCARDED);
        notes.into_iter().chain(discard).map(|note| Noted { face: self.face, note }).collect()
    }

    /// The message left as built, the point having panicked on it.
    fn panicked<M>(&self) -> Rewritten<M> {
        Rewritten { message: None, notes: vec![Noted { face: self.face, note: PANICKED }] }
    }

    fn request(
        &self,
        point: OutboundRewrite,
        handed: &Handed<'_>,
        req: &SipRequest,
    ) -> Rewritten<SipRequest> {
        let sent = sent_request(req);
        let restating =
            Restating { reason_taken: true, lines_left: apply::lines_left(req, self.config) };
        let outbound = Outbound {
            call: self.call,
            config: self.config,
            leg: self.leg,
            face: self.face,
            sent,
            provenance: handed.provenance,
            from_leg: handed.from_leg,
            start: Start::Request { method: req.method(), request_uri: req.request_uri() },
            lines: req.headers(),
            restating,
            built: Built::Request(req),
            destination: handed.destination,
        };
        let Some(answer) = answered(point, &outbound) else { return self.panicked() };
        let applied = applied_request(&outbound, req, &answer.edits);
        let notes = self.noted(answer.notes, applied.is_err());
        Rewritten { notes, message: applied.ok().flatten() }
    }

    /// `None` for a `100 Trying`, which the point is not handed.
    fn response(
        &self,
        point: OutboundRewrite,
        handed: &Handed<'_>,
        resp: &SipResponse,
    ) -> Option<Rewritten<SipResponse>> {
        if resp.status() == 100 {
            return None;
        }
        let (sent, final_to_initial) = sent_response(self.call, self.kind, resp);
        let authored = handed.provenance == Provenance::Authored;
        let restating = Restating {
            reason_taken: !keeps_own_reason(resp, authored, final_to_initial),
            lines_left: None,
        };
        let outbound = Outbound {
            call: self.call,
            config: self.config,
            leg: self.leg,
            face: self.face,
            sent,
            provenance: handed.provenance,
            from_leg: handed.from_leg,
            start: Start::Response { status: resp.status(), reason: resp.reason() },
            lines: resp.headers(),
            restating,
            built: Built::Response(resp),
            destination: handed.destination,
        };
        let Some(answer) = answered(point, &outbound) else { return Some(self.panicked()) };
        let applied = applied_response(&outbound, resp, &answer.edits);
        let notes = self.noted(answer.notes, applied.is_err());
        Some(Rewritten { notes, message: applied.ok().flatten() })
    }
}

#[cfg(test)]
mod bound_tests;
#[cfg(test)]
mod carried_tests;
#[cfg(test)]
mod property_tests;
#[cfg(test)]
mod tests;
