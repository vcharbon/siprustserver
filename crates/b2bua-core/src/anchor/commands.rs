//! What an anchored call tells the shell: each far address and direction its
//! parties stated since the shell was last told, once, and the release of its
//! session when it ends ([`AnchorObligation`], ADR-0020 X7).

use call::{Call, CallModelState, LegState};

use super::{
    anchor_of, directions, early, session_name, session_owed, set_anchor, AnchorCommand,
    AnchorSide, AnchorSideId, CallAnchor, Direction, Far, FarKeys, FarSecurity, MediaBeforeAnswer,
    MediaSource, MediaSources, PartyAddress, PartyKey, Release, Statement, Told, Unaddressed,
};
use crate::effects::{BufferedObservabilityEffect, FireAndForgetEffect, HandlerEffects};
use crate::obligations::{Obligation, ObligationKind};

/// Tell the shell, through `effects`, each side of `call`'s anchor whose far
/// address or direction in effect it was not told yet, the
/// caller side's first, and note it told: an IP literal as
/// [`AnchorCommand::Far`], a domain as [`AnchorCommand::Unaddressed`], once
/// while the side names a domain, whatever its direction. The early dialogs
/// `call` no longer holds alive leave the table first. A call carrying no
/// grant, a side with no far address, and a side told already are left as
/// they are: a side is told only what changed. A side told closed is noted
/// in `effects` ([`BufferedObservabilityEffect::AnchorSideClosed`]). A call
/// that is ending, or whose caller's leg ended, tells nothing: its
/// session's release follows. Before the answer, once every leg the call
/// dialled has ended (its attempt failed, the failure not yet relayed nor
/// routed again), neither side is told anything: a call that goes on states
/// both at its next dial, its callee side closed, and one that ends
/// releases the session. Each side's source is the one `call`'s features
/// state for it (`FeatureActivations::media_sources`, stated where they
/// state none); a change of it alone is told too. Before the answer each
/// direction is bounded by what the features let cross then
/// (`FeatureActivations::media_before_answer`, both ways where they state
/// none). A secured side whose party moved is not told where under the keys
/// it has ([`super::renewal`]), and one not spoken to yet under them is told
/// before the other. Idempotent.
pub fn state_far_addresses(call: &mut Call, effects: &mut HandlerEffects) {
    if call.state != CallModelState::Active || call.a_leg.state() == LegState::Terminated {
        return;
    }
    let Some(mut anchor) = anchor_of(call) else { return };
    let mut changed = !anchor.answered && early::prune(&mut anchor, call);
    let failed = !anchor.answered && attempt_failed(call);
    let session = session_name(call);
    let mut sides = [AnchorSideId::Caller, AnchorSideId::Callee];
    let mut now = in_effect(&anchor, routing(call));
    if !anchor.newly_keyed(AnchorSideId::Caller) && anchor.newly_keyed(AnchorSideId::Callee) {
        sides.reverse();
        now.reverse();
    }
    for (id, now) in sides.into_iter().zip(now) {
        let Some(now) = now.filter(|now| !failed && !anchor.moves(id, now)) else { continue };
        let side = anchor.side_mut(id);
        let before = side.stated.replace(now);
        let security = match side.secured {
            Some(_) => FarSecurity::Secured(now.keys.map(FarKeys::from)),
            None => FarSecurity::Plain,
        };
        if before == Some(now) {
            continue;
        }
        changed = true;
        let nowhere = Told::closed(side.local).rtp();
        if let (Some(secured), Some(at)) = (&mut side.secured, now.rtp().or(nowhere)) {
            secured.speaks(now.keys, at);
        }
        if now == Told::closed(side.local) {
            effects.buffered.push(BufferedObservabilityEffect::AnchorSideClosed);
        }
        let command = match now.far {
            PartyAddress::At { rtp, rtcp } => AnchorCommand::Far(
                Far::new(session, id, rtp, rtcp, now.direction)
                    .with_source(now.source)
                    .with_security(security),
            ),
            PartyAddress::Named if before.is_some_and(|b| b.far == now.far) => continue,
            PartyAddress::Named => AnchorCommand::Unaddressed(Unaddressed::new(session, id)),
        };
        effects.fire_and_forget.push(FireAndForgetEffect::Anchor(command));
    }
    if changed {
        set_anchor(call, &anchor);
    }
}

/// Whether `call` dialled a leg and every leg it dialled has ended: its
/// attempt failed, and the call has not gone on to another.
fn attempt_failed(call: &Call) -> bool {
    !call.b_legs.is_empty() && call.b_legs.iter().all(|l| l.state() == LegState::Terminated)
}

/// What the features of the route last applied to `call` state of its media.
pub(super) fn routing(call: &Call) -> (MediaSources, MediaBeforeAnswer) {
    (media_sources(call), media_before_answer(call))
}

/// The media source of each side of `call`'s anchor: what the features of
/// the route last applied state, both [`MediaSource::Stated`] where they
/// state none. The core carries it to the relay and reads nothing else of
/// it.
fn media_sources(call: &Call) -> MediaSources {
    call.features.as_ref().and_then(|f| f.media_sources).unwrap_or_default()
}

/// Which way media may cross before the answer of `call`: what the features
/// of the route last applied state, both ways where they state none.
fn media_before_answer(call: &Call) -> MediaBeforeAnswer {
    call.features.as_ref().and_then(|f| f.media_before_answer).unwrap_or_default()
}

/// What the relay is to hold of each side of `anchor`, the caller side's
/// first; `None` for a side with no far address. Before the answer the
/// callee side's is the attached early dialog's ([`early::attached`]), else
/// what its party stated outside any early dialog; with neither, a side
/// told anything before is closed, never left on an ended dialog's address
/// once the call dials again ([`state_far_addresses`] tells the shell
/// nothing while every leg dialled has ended).
/// Before the answer both directions are narrowed by what may cross then,
/// `before_answer` and the attached dialog's `P-Early-Media`
/// ([`directions`]); a narrowed side keeps its party's address. A side
/// receives RTCP on its RTP
/// address once both parties state `a=rtcp-mux` (RFC 5761 §5.1.1). A side
/// whose party receives at an address of another family than the side's
/// own is closed: the relay cannot send there ([`Told::closed`]). A side
/// holding a party knows its source as `sources` states for it; a closed
/// side is stated.
pub(super) fn in_effect(
    anchor: &CallAnchor,
    (sources, before_answer): (MediaSources, MediaBeforeAnswer),
) -> [Option<Told>; 2] {
    let attached = (!anchor.answered).then(|| early::attached(anchor)).flatten();
    let caller = Party::of(&anchor.caller);
    let callee = match attached.and_then(|d| d.stated) {
        Some(stated) => Party::stating(stated),
        None if anchor.answered || anchor.callee.far.is_some() => Party::of(&anchor.callee),
        None => Party::unattached(anchor.callee.stated.is_some()),
    };
    let early_media = attached.and_then(|d| d.early_media);
    let allowed = directions::allowed(anchor.answered, early_media, before_answer);
    let [to_caller, to_callee] = directions::told(caller.direction, callee.direction, allowed);
    let muxed = caller.rtcp_mux && callee.rtcp_mux;
    [
        caller.told((to_caller, sources.caller), muxed, &anchor.caller),
        callee.told((to_callee, sources.callee), muxed, &anchor.callee),
    ]
}

/// What a side's party states, as the relay is to hold it; `closed`: the
/// side holds no party.
struct Party {
    far: Option<PartyAddress>,
    direction: Direction,
    rtcp_mux: bool,
    key: Option<PartyKey>,
    closed: bool,
}

impl Party {
    fn of(side: &AnchorSide) -> Self {
        Self {
            far: side.far,
            direction: side.direction,
            rtcp_mux: side.rtcp_mux,
            key: side.secured.as_ref().and_then(|secured| secured.in_use),
            closed: false,
        }
    }

    fn stating(stated: Statement) -> Self {
        Self {
            far: stated.far,
            direction: stated.direction,
            rtcp_mux: stated.rtcp_mux,
            key: stated.key,
            closed: false,
        }
    }

    /// The callee side before the answer with no early dialog attached:
    /// closed once `told_before`, else holding no party yet.
    fn unattached(told_before: bool) -> Self {
        Self {
            far: None,
            direction: Direction::Inactive,
            rtcp_mux: false,
            key: None,
            closed: told_before,
        }
    }

    /// The party told flowing `direction`, its source known by `source`, its
    /// RTCP on its RTP address where `muxed`, on `side`; closed where the side holds no party or its party's
    /// address is of another family. A secured side whose party has no key in
    /// effect is told nothing, and is closed once it was told anything.
    fn told(
        &self,
        (direction, source): (Direction, MediaSource),
        muxed: bool,
        side: &AnchorSide,
    ) -> Option<Told> {
        let local = side.local;
        if self.closed {
            return Some(Told::closed(local));
        }
        let far = match self.far? {
            PartyAddress::At { rtp, .. } if rtp.is_ipv4() != local.is_ipv4() => {
                return Some(Told::closed(local));
            }
            far if Told::closed(local).far == far => return Some(Told::closed(local)),
            PartyAddress::At { rtp, .. } if muxed => PartyAddress::At { rtp, rtcp: Some(rtp) },
            far => far,
        };
        let keys = match (&side.secured, far) {
            (Some(secured), PartyAddress::At { .. }) => {
                match self.key.and_then(|party| secured.told(party)) {
                    Some(keys) => Some(keys),
                    None => return side.stated.map(|_| Told::closed(local)),
                }
            }
            _ => None,
        };
        Some(Told { far, direction, source, keys })
    }
}

/// Kind `"anchor"`: a call whose record carries the anchor slot owes the
/// release of its relay session, by its name ([`session_name`]), once, at
/// its terminal. The slot alone makes it owed, from the creation write on,
/// whether the relay's grant reached the record or not: a session the relay
/// allocated for a turn that never landed is released all the same, and a
/// release of a name the relay never allocated frees nothing. A call
/// carrying no slot owes nothing. The shell that gives the worker a relay
/// registers it ([`crate::obligations::ObligationSet::with`]).
pub struct AnchorObligation;

impl ObligationKind for AnchorObligation {
    fn id(&self) -> &'static str {
        "anchor"
    }

    fn settle(&self, call: &Call, effects: &mut HandlerEffects) {
        if !session_owed(call) {
            return;
        }
        let release = Release::of(call);
        let released = effects.fire_and_forget.iter().any(|e| {
            matches!(e, FireAndForgetEffect::Anchor(AnchorCommand::Release(r)) if r.session == release.session)
        });
        if !released {
            let release = AnchorCommand::Release(release);
            effects.fire_and_forget.push(FireAndForgetEffect::Anchor(release));
        }
    }

    fn owed(&self, call: &Call) -> Vec<Obligation> {
        session_owed(call)
            .then(|| Obligation { kind: "anchor", key: session_name(call).to_string() })
            .into_iter()
            .collect()
    }
}

#[cfg(test)]
#[path = "commands/tests.rs"]
mod tests;
