//! A call's stated headers ([`call::features::StatedHeaders`]) on the messages
//! the stack sends. Each message takes the scopes that name it — every message
//! of a leg that is not a media leg, then the originator's finals to its initial
//! INVITE or the initial INVITE of an originated leg, then each statement whose
//! message kind names it on its face — the wider scope applied first and the
//! narrower one resolved against its result. A request without a To tag is the
//! dialog-creating INVITE, any other INVITE a re-INVITE; a response answers the
//! dialog-creating INVITE where it is sent on the originator's leg in the
//! CSeq of her initial INVITE. A header the stack,
//! the transaction or a negotiation binds is never restated, nor a capability
//! advertisement past its mint ([`sip_message::header::Restatement`]); such a
//! statement is reported where the call takes it in ([`super::kinds_held`]).
//! A leg with a set of its own takes it in place of the call's. `100 Trying`
//! and every message the transaction layer builds on its own (a CANCEL's
//! `200`, the `487` answering the cancelled INVITE, the release-time answer to
//! a pending INVITE) take none, save the BYE whose lines a seed hands that layer
//! (`on_bye_lines`), nor does the ACK of a non-2xx final, whether that layer or
//! a turn builds it ([`crate::effects::OutboundTxnMode::HopAck`]).
//!
//! A `Reason` states the cause of a rejection someone decided (RFC 3326), so on
//! a final this stack authors for the initial INVITE a stated one never replaces
//! the `Reason` the final carries, and never adds one to a 5xx: that is an
//! internal error, whichever path minted it (ADR-0022 X3).
//!
//! The stamp runs once, at the end of the turn, and a retained emission is the
//! message as it left: the stamp rebinds a retained copy of a message it changes.
//!
//! A statement the wire cannot carry whole — a name off `token`, a line
//! holding a CR, LF or NUL (ADR-0053) — is skipped: the message keeps the
//! lines of that name it carried, and the skip is handed back for the caller
//! to report as a model defect.

use call::features::{KindStatement, StatedHeaders};
use call::header_update::{HeaderUpdate, SipHeaderUpdates};
use call::message_kind::{Face, MessageKind, RequestKind, SentMessage, Statuses};
use call::{Call, LegKind};
use sip_message::draft::StartKind;
use sip_message::header::{HeaderName, Minted, Restatement};
use sip_message::write_check::{self, WriteRefusal};
use sip_message::{FirstIngressBound, Method, SipHeader, SipRequest, SipResponse};

use crate::config::B2buaConfig;
use crate::effects::{
    BufferedObservabilityEffect, HandlerResult, OutboundBody, OutboundSipEffect, Provenance,
};
use crate::rules::relay;

/// Stamp every outbound message of `result` with its call's stated headers,
/// rebinding any retained copy of a message the stamp changes. Each statement
/// skipped is reported once ([`BufferedObservabilityEffect::StatedTextSkipped`]).
pub fn stamp_outbound(
    mut result: HandlerResult,
    first_ingress: &FirstIngressBound,
) -> HandlerResult {
    let mut skipped: Vec<WriteRefusal> = Vec::new();
    for effect in &mut result.effects.outbound {
        let before = image(effect);
        for refusal in stamp(&result.call, effect, first_ingress) {
            if !skipped.contains(&refusal) {
                skipped.push(refusal);
            }
        }
        if let (Some(was), Some(now)) = (before, image(effect)) {
            if was != now {
                call::helpers::restate_retained(&mut result.call, &was, &now);
            }
        }
    }
    result.effects.buffered.extend(BufferedObservabilityEffect::skipped("stated header", skipped));
    result
}

/// The call's termination begins: a tentative set gives way to the one it
/// replaced, the per-leg sets staying.
pub fn withdraw_tentative(call: &mut Call) {
    let Some(stated) = call.features.as_mut().and_then(|f| f.stated_headers.as_mut()) else {
        return;
    };
    let Some(mut earlier) = stated.reverts_to.take().map(|b| *b) else {
        return;
    };
    earlier.legs = std::mem::take(&mut stated.legs);
    *stated = earlier;
}

/// The bytes `effect` leaves as, for a request or a response.
fn image(effect: &OutboundSipEffect) -> Option<Vec<u8>> {
    match &effect.body {
        OutboundBody::Request(r) => Some(r.image().to_vec()),
        OutboundBody::Response(r) => Some(r.image().to_vec()),
        OutboundBody::Datagram(_) => None,
    }
}

/// Stamp `effect` with what `call`'s stated headers state for it, handing
/// back the statements skipped; a new request's lines meet `first_ingress`
/// too. A retained datagram is left as it is, its bytes stamped before they
/// were retained, and so is the ACK of a non-2xx final (the module doc).
#[must_use]
pub fn stamp(
    call: &Call,
    effect: &mut OutboundSipEffect,
    first_ingress: &FirstIngressBound,
) -> Vec<WriteRefusal> {
    let mut skipped = Vec::new();
    let Some(leg_id) = effect.leg_id.as_deref().filter(|_| !effect.is_hop_ack()) else {
        return skipped;
    };
    match &mut effect.body {
        OutboundBody::Request(req) => {
            if let Some(stamped) = stamped_request(call, leg_id, req, first_ingress, &mut skipped) {
                *req = stamped;
            }
        }
        OutboundBody::Response(resp) => {
            let authored = effect.provenance == Provenance::Authored;
            if let Some(stamped) = stamped_response(call, leg_id, resp, authored, &mut skipped) {
                *resp = stamped;
            }
        }
        OutboundBody::Datagram(_) => {}
    }
    skipped
}

/// Stamp `resp`, the stack's own answer sent on `leg_id`, with what `call`'s
/// stated headers state for it, handing back the statements skipped.
#[must_use]
pub fn stamp_response(call: &Call, leg_id: &str, resp: &mut SipResponse) -> Vec<WriteRefusal> {
    let mut skipped = Vec::new();
    if let Some(stamped) = stamped_response(call, leg_id, resp, true, &mut skipped) {
        *resp = stamped;
    }
    skipped
}

/// Stamp `answer`, the stack's own answer to `req`, with what `call`'s stated
/// headers state for it on the leg `req` arrived on (the leg holding its
/// Call-ID), handing back the statements skipped.
#[must_use]
pub fn stamp_answer(call: &Call, req: &SipRequest, answer: &mut SipResponse) -> Vec<WriteRefusal> {
    match answering_leg(call, req) {
        Some(leg_id) => stamp_response(call, leg_id, answer),
        None => Vec::new(),
    }
}

/// `lines`, the ones past the dialog's own of a BYE to be sent on `leg_id`, with
/// what `call`'s stated headers state for that BYE; a statement the wire cannot
/// carry is skipped, and not handed back.
pub(crate) fn on_bye_lines(call: &Call, leg_id: &str, lines: Vec<SipHeader>) -> Vec<SipHeader> {
    let Some((stated, kind)) = reaching(call, leg_id) else { return lines };
    let mut sets = vec![&stated.every_message];
    sets.extend(of_kind(stated, kind, SentMessage::request(Method::Bye.as_str(), false)));
    let carried_of = |name: HeaderName| {
        let named = lines.iter().filter(|line| name.matches(line.name.as_str()));
        carried(named.map(|line| line.value.as_str()))
    };
    let stamped = restated(&sets, restatable, carried_of, || lines.clone(), None, &mut Vec::new());
    stamped.unwrap_or(lines)
}

/// The leg of `call` that `req` arrived on: the one holding its Call-ID.
pub fn answering_leg<'c>(call: &'c Call, req: &SipRequest) -> Option<&'c str> {
    let call_id = req.call_id().as_str();
    std::iter::once(&call.a_leg)
        .chain(call.b_legs.iter())
        .find(|l| l.call_id == call_id)
        .map(|l| l.leg_id.as_str())
}

/// The stated headers that reach `leg_id` — its own set, else the call's:
/// `None` for a media leg, a leg the call does not hold, or a call stating
/// none.
fn reaching<'a>(call: &'a Call, leg_id: &str) -> Option<(&'a StatedHeaders, LegKind)> {
    let stated = call.features.as_ref()?.stated_headers.as_ref()?;
    let leg = call::helpers::find_leg(call, leg_id)?;
    let kind = call::helpers::leg_kind(leg);
    (kind != LegKind::Media).then_some((stated.of_leg(leg_id), kind))
}

/// The statements of `stated`'s kinds that name `sent` on the face of a leg of
/// `kind`.
fn of_kind<'s>(
    stated: &'s StatedHeaders,
    kind: LegKind,
    sent: SentMessage<'s>,
) -> impl Iterator<Item = &'s SipHeaderUpdates> + 's {
    let face = if kind == LegKind::A { Face::Originator } else { Face::Originated };
    stated.of_kind(face, sent)
}

/// True iff `statement` can change a message the stack stamps: it states a
/// header the stamp restates ([`Restatement::Free`]; the others are stated
/// where the message is minted or never), and its kind names a message sent
/// on its face: a request of a method the stack sends inside a call
/// ([`super::kind_methods::names_sent`]), or a response, other than a
/// `100 Trying`, to a method the stack receives inside a call, ACK and CANCEL
/// excepted ([`super::kind_methods::names_answered`]): the answers it relays
/// and the ones it builds itself, a refusal of a method it carries in no
/// dialog included. A request other than an INVITE takes no provisional from
/// the stack.
pub fn can_stamp(statement: &KindStatement) -> bool {
    let sends_a_response = |to: &RequestKind, statuses: Statuses| {
        let trying_alone = statuses == Statuses::Code(100);
        let provisionals_only = !to.names_invites() && !statuses.names_a_final();
        super::kind_methods::names_answered(to) && !trying_alone && !provisionals_only
    };
    let named = match &statement.kind {
        MessageKind::Request(request) => super::kind_methods::names_sent(request),
        MessageKind::Response { to, statuses } => sends_a_response(to, *statuses),
    };
    let restates = statement.headers.keys().any(|name| restatable(name));
    restates && named && statement.kind.can_be_sent(statement.toward)
}

fn carried<'a>(lines: impl Iterator<Item = &'a str>) -> Vec<String> {
    lines.map(str::to_string).collect()
}

fn stamped_request(
    call: &Call,
    leg_id: &str,
    req: &SipRequest,
    first_ingress: &FirstIngressBound,
    skipped: &mut Vec<WriteRefusal>,
) -> Option<SipRequest> {
    let (stated, kind) = reaching(call, leg_id)?;
    stamped_on(call, leg_id, (stated, kind), req, first_ingress, skipped)
}

/// `effect`'s INVITE, built for the leg `leg_id` of `kind` the call is
/// about to originate and not yet holds, held to the bound on the lines of
/// a head its next hop reads it under ([`relay::head_bound`]) as the stamp
/// at the end of the turn leaves it: the lines the call's stated headers
/// add are counted with the ones the INVITE was built with. A media leg
/// takes no stamp. Past the bound the leg is not dialled, refused as
/// [`relay::held_to_first_ingress`] refuses it.
pub(crate) fn held_as_stamped(
    call: &Call,
    leg_id: &str,
    kind: LegKind,
    effect: &OutboundSipEffect,
    config: &B2buaConfig,
) -> Result<(), relay::UnreadableAddress> {
    let OutboundBody::Request(req) = &effect.body else { return Ok(()) };
    let Some(bound) = relay::head_bound(config) else { return Ok(()) };
    let stated = call.features.as_ref().and_then(|f| f.stated_headers.as_ref());
    let Some(stated) = stated.filter(|_| kind != LegKind::Media) else { return Ok(()) };
    let mut skipped = Vec::new();
    let reaching = (stated.of_leg(leg_id), kind);
    let stamped = stamped_on(call, leg_id, reaching, req, bound, &mut skipped);
    relay::held_to_first_ingress(stamped.as_ref().unwrap_or(req), Some(bound))
}

/// `req`, sent on the leg `leg_id` of `kind`, stamped with `stated`, the
/// statements that reach that leg; `None` where it states nothing for it.
fn stamped_on(
    call: &Call,
    leg_id: &str,
    (stated, kind): (&StatedHeaders, LegKind),
    req: &SipRequest,
    first_ingress: &FirstIngressBound,
    skipped: &mut Vec<WriteRefusal>,
) -> Option<SipRequest> {
    let sent = sent_request(req);
    let launched = kind != LegKind::A && sent.creates_dialog;
    let mut sets = vec![&stated.every_message];
    if launched {
        sets.push(&stated.launched_invite);
    }
    sets.extend(of_kind(stated, kind, sent));
    let bound = req.to().tag().is_none().then_some(first_ingress);
    restated(&sets, restatable, |name| carried(req.raw(name)), || req.thaw(), bound, skipped)?
        .freeze()
        .inspect_err(|e| unstamped(call, leg_id, e, skipped))
        .ok()
}

/// `authored`: the stack's own response, not a peer's relayed.
fn stamped_response(
    call: &Call,
    leg_id: &str,
    resp: &SipResponse,
    authored: bool,
    skipped: &mut Vec<WriteRefusal>,
) -> Option<SipResponse> {
    if resp.status() == 100 {
        return None;
    }
    let (stated, kind) = reaching(call, leg_id)?;
    let (sent, final_to_initial) = sent_response(call, kind, resp);
    let mut sets = vec![&stated.every_message];
    if final_to_initial {
        sets.push(&stated.originator_finals);
    }
    sets.extend(of_kind(stated, kind, sent));
    let own_reason = keeps_own_reason(resp, authored, final_to_initial);
    let takes = |name: &str| restatable(name) && !(own_reason && HeaderName::Reason.matches(name));
    restated(&sets, takes, |name| carried(resp.raw(name)), || resp.thaw(), None, skipped)?
        .freeze()
        .inspect_err(|e| unstamped(call, leg_id, e, skipped))
        .ok()
}

/// What `req`, a request the stack sends, is as a message kind reads it: an
/// INVITE with no To tag creates its dialog.
pub(crate) fn sent_request(req: &SipRequest) -> SentMessage<'_> {
    let creates_dialog = req.method() == Method::Invite && req.to().tag().is_none();
    SentMessage::request(req.method().as_str(), creates_dialog)
}

/// What `resp`, a response the stack sends on a leg of `kind`, is as a
/// message kind reads it, and whether it is a final to the originator's
/// initial INVITE: a response to INVITE sent on her leg in that INVITE's
/// CSeq answers it.
pub(crate) fn sent_response<'r>(
    call: &Call,
    kind: LegKind,
    resp: &'r SipResponse,
) -> (SentMessage<'r>, bool) {
    let to_initial = kind == LegKind::A
        && resp.cseq().method() == Method::Invite
        && resp.cseq().seq() == call.a_leg_invite.cseq;
    let sent = SentMessage::response(resp.status(), resp.cseq().method().as_str(), to_initial);
    (sent, to_initial && resp.status() >= 200)
}

/// Whether `resp` keeps the `Reason` it carries, or carries none: a final to
/// the originator's initial INVITE (`final_to_initial`) the stack authored
/// that is a 5xx or already states its cause (RFC 3326, ADR-0022 X3).
pub(crate) fn keeps_own_reason(resp: &SipResponse, authored: bool, final_to_initial: bool) -> bool {
    authored
        && final_to_initial
        && ((500..600).contains(&resp.status()) || resp.has(&HeaderName::Reason))
}

/// A restated message that does not freeze leaves as it was, unstated: every
/// line `restated` writes was checked, so the refusal is a defect, logged and
/// pushed onto `skipped`, where the turn counts it.
fn unstamped(
    call: &Call,
    leg_id: &str,
    e: &sip_message::draft::IncompleteDraft,
    skipped: &mut Vec<WriteRefusal>,
) {
    tracing::error!(
        call_ref = %call.call_ref,
        %leg_id,
        error = %e,
        "DEFECT: a restated message does not freeze; it leaves without the statements"
    );
    skipped.push(WriteRefusal {
        position: write_check::Position::HeaderLines,
        reason: format!("the restated message does not freeze: {e}"),
    });
}

/// `lines` once `update` is applied: a set's lines, none for a removal, an
/// add's lines where `lines` holds none.
fn applied(update: &HeaderUpdate, lines: Vec<String>) -> Vec<String> {
    match update {
        HeaderUpdate::Add(add) if lines.is_empty() => add.clone(),
        HeaderUpdate::Add(_) => lines,
        stated => stated.lines().to_vec(),
    }
}

/// Whether a message already built takes a statement of `name`: only a
/// [`Restatement::Free`] header is restated on one.
pub(crate) fn restatable(name: &str) -> bool {
    HeaderName::restatement_of(name) == Restatement::Free
}

/// The message's draft with `sets` applied in order — each set's statement of
/// a name resolved against what the sets before it left — or `None` where the
/// message already carries the result. Names compare case-insensitively;
/// `takes` names what the message takes a statement of, any other name
/// keeping its lines whatever is stated and drawing no refusal here,
/// `carried` reads the message's lines of a name, `thaw` opens its draft,
/// `first_ingress` the bound of a new request. A name whose resolved lines the
/// wire cannot carry whole, or that resolves to a second line of a
/// single-valued header, keeps its carried lines, its refusal pushed onto
/// `skipped`.
fn restated<D: Draft>(
    sets: &[&SipHeaderUpdates],
    takes: impl Fn(&str) -> bool,
    carried: impl Fn(HeaderName) -> Vec<String>,
    thaw: impl FnOnce() -> D,
    first_ingress: Option<&FirstIngressBound>,
    skipped: &mut Vec<WriteRefusal>,
) -> Option<D> {
    let mut names: Vec<&str> = Vec::new();
    for name in sets.iter().flat_map(|set| set.keys()) {
        if !names.iter().any(|n| n.eq_ignore_ascii_case(name)) {
            names.push(name);
        }
    }
    let mut edits: Vec<(HeaderName, Vec<String>)> = Vec::new();
    for name in names {
        if !takes(name) {
            continue;
        }
        let header = HeaderName::from(name);
        let start = carried(header.clone());
        let mut lines = start.clone();
        for set in sets {
            if let Some((_, update)) = set.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)) {
                lines = applied(update, lines);
            }
        }
        if lines == start {
            continue;
        }
        match write_check::header_lines(header.as_wire_str(), &lines, first_ingress) {
            Ok(()) => edits.push((header, lines)),
            Err(refusal) => skipped.push(refusal),
        }
    }
    if edits.is_empty() {
        return None;
    }
    let draft = edits.into_iter().fold(thaw(), |draft, (name, lines)| {
        let draft = draft.remove_all(&name);
        lines.into_iter().fold(draft, |d, line| d.push_line(name.clone(), line))
    });
    Some(draft)
}

/// The two draft operations a restatement needs, over a request or a response
/// draft, or the lines a message is yet to be built with.
trait Draft: Sized {
    fn remove_all(self, name: &HeaderName) -> Self;
    /// Append a line [`restated`] has already checked the wire carries whole.
    fn push_line(self, name: HeaderName, line: String) -> Self;
}

impl<S: StartKind> Draft for sip_message::draft::Draft<S> {
    fn remove_all(self, name: &HeaderName) -> Self {
        self.remove(name)
    }
    fn push_line(self, name: HeaderName, line: String) -> Self {
        self.push_raw(name, line)
    }
}

impl Draft for Vec<SipHeader> {
    fn remove_all(mut self, name: &HeaderName) -> Self {
        self.retain(|line| !name.matches(line.name.as_str()));
        self
    }
    fn push_line(mut self, name: HeaderName, line: String) -> Self {
        self.push(SipHeader { name: name.as_wire_str().into(), value: line.into() });
        self
    }
}

/// The INVITE `effect` mints on `leg` under `config`, with every add of
/// `adds` whose name it carries no line of; the leg's handles hold the
/// INVITE as it leaves. Hands back the adds skipped, each a line the wire
/// cannot carry whole. An INVITE whose adds take its head past the bound
/// its next hop reads it under ([`relay::PastBound::HeadLines`]) is not
/// dialled with them left out: the leg is refused, and `effect` and `leg`
/// are left as they were.
pub fn add_to_minted(
    leg: &mut call::Leg,
    effect: &mut OutboundSipEffect,
    adds: &[(String, Vec<String>)],
    config: &B2buaConfig,
) -> Result<Vec<WriteRefusal>, relay::UnreadableAddress> {
    let mut skipped = Vec::new();
    if adds.is_empty() {
        return Ok(skipped);
    }
    if let OutboundBody::Request(req) = &mut effect.body {
        let added = with_adds(req.clone(), adds, &config.parser_limits.first_ingress, &mut skipped);
        relay::held_to_first_ingress(&added, relay::head_bound(config))?;
        call::helpers::restate_leg_invite(leg, req.image(), added.image());
        *req = added;
    }
    Ok(skipped)
}

/// `req`, a new request, with every add of `adds` whose name it carries no
/// line of: the lines a builder states only where the built message lacks
/// the name, held to `first_ingress`. An add skipped is pushed onto
/// `skipped`, one of a header a built message does not take (any but a
/// [`Restatement::Free`] one) included.
pub fn with_adds(
    req: SipRequest,
    adds: &[(String, Vec<String>)],
    first_ingress: &FirstIngressBound,
    skipped: &mut Vec<WriteRefusal>,
) -> SipRequest {
    let untaken = |name: &str| !restatable(name) && !req.has(&HeaderName::from(name));
    skipped.extend(adds.iter().filter(|(name, _)| untaken(name)).map(|(name, _)| WriteRefusal {
        position: write_check::Position::HeaderName,
        reason: format!("{name} is added to no INVITE already built"),
    }));
    let set = as_adds(adds.iter());
    let bound = Some(first_ingress);
    restated(&[&set], restatable, |name| carried(req.raw(name)), || req.thaw(), bound, skipped)
        .and_then(|d| d.freeze().ok())
        .unwrap_or(req)
}

/// `resp`, a final of its status the stack mints, with every add of `adds`
/// the final takes ([`HeaderName::stated_at_mint`]) whose name it carries no
/// line of. An add of a header the final does not take, or one the wire
/// cannot carry whole, is skipped, its refusal pushed onto `skipped`.
pub fn response_with_adds(
    resp: SipResponse,
    adds: &[(String, Vec<String>)],
    skipped: &mut Vec<WriteRefusal>,
) -> SipResponse {
    let minted = Minted::Final(resp.status());
    let taken = adds.iter().filter(|(name, _)| match HeaderName::stated_at_mint(name, minted) {
        Ok(()) => true,
        Err(refusal) => {
            skipped.push(refusal);
            false
        }
    });
    let set = as_adds(taken);
    restated(&[&set], |_| true, |name| carried(resp.raw(name)), || resp.thaw(), None, skipped)
        .and_then(|d| d.freeze().ok())
        .unwrap_or(resp)
}

fn as_adds<'a>(adds: impl Iterator<Item = &'a (String, Vec<String>)>) -> SipHeaderUpdates {
    adds.map(|(n, l)| (n.clone(), HeaderUpdate::Add(l.clone()))).collect()
}

#[cfg(test)]
mod tests;
