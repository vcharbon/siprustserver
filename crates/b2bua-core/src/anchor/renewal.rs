//! When the relay's keys toward a side's party must be new. A relay counts
//! the packets it protects toward one address under one key, and starts
//! again at a new address: a second address under the same key would carry
//! other media under a keystream already used (RFC 3711 §9.1). A party the
//! call dials next must not hold the keys the one before it was offered.
//!
//! The renewal is owed by what a turn made of the call, and read off it
//! ([`renewal_owed`]): the shell lands no such turn. It has the relay renew
//! the side, puts the new keys in the call the turn started from
//! ([`renewed`]) and runs the turn again, so that every description the turn
//! sends states them. Where the relay renews none, a leg to dial is refused
//! ([`unrenewed`], `dial_refused`) and any other turn ends the call.
//!
//! Before the answer the forks of a callee share the keys his INVITE
//! offered: his side moves from one to the other under them.

use std::net::SocketAddr;

use call::{Call, CallModelState};

use super::commands::{in_effect, routing};
use super::{
    anchor_of, set_anchor, AnchorSide, AnchorSideId, CallAnchor, Direction, OurKey, SecuredSide,
    SideSecurity, Told,
};

/// The keys of a side to be renewed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Renewal {
    pub side: AnchorSideId,
    /// How the side is secured from then on.
    pub security: SideSecurity,
    pub cause: RenewalCause,
}

/// Why the keys of a side must be new.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RenewalCause {
    /// Its party moved to another address.
    Moved,
    /// The call dials another leg: the side's party is no longer the one its
    /// keys were offered.
    Dialled,
}

/// What of the call a turn starts from tells the renewal the turn owes.
pub struct TurnStart {
    dialled: usize,
    callee: AnchorSide,
    secured: bool,
}

impl TurnStart {
    /// The start of a turn on `call`; `None` where it carries no anchor, so
    /// its turns owe no renewal.
    pub fn of(call: &Call) -> Option<Self> {
        let anchor = anchor_of(call)?;
        let secured = anchor.is_secured();
        Some(Self { dialled: call.b_legs.len(), callee: anchor.callee, secured })
    }

    /// Whether a side is secured: any turn may owe a renewal. Else only one
    /// that applies a route and dials it does.
    pub fn is_secured(&self) -> bool {
        self.secured
    }
}

/// The renewal `after`, what a turn made of the call `before` was read off,
/// owes before anything of it leaves: the callee side's, where the turn
/// dialled a leg while the side had offered its keys to another, or is not
/// secured as the route applied states; else the first side whose party
/// receives at another address than the relay's key was told with. `None` for
/// a call that owes none, that carries no anchor or that is ending.
pub fn renewal_owed(before: &TurnStart, after: &Call) -> Option<Renewal> {
    let anchor = anchor_of(after)?;
    if after.state != CallModelState::Active {
        return None;
    }
    if after.b_legs.len() > before.dialled {
        let callee = &before.callee;
        let security = callee_security(after);
        let known = callee.secured.as_ref().is_some_and(|secured| !secured.offered_on.is_empty());
        if known || security.suites() != callee.security().suites() {
            let (side, cause) = (AnchorSideId::Callee, RenewalCause::Dialled);
            return Some(Renewal { side, security, cause });
        }
    }
    let sides = [AnchorSideId::Caller, AnchorSideId::Callee];
    let moved = |(side, now): (AnchorSideId, Option<Told>)| {
        let of = anchor.side(side);
        let moves = now.is_some_and(|now| anchor.moves(side, &now));
        moves.then(|| Renewal { side, security: of.security(), cause: RenewalCause::Moved })
    };
    sides.into_iter().zip(in_effect(&anchor, routing(after))).find_map(moved)
}

/// How the features of the route last applied secure the callee side of
/// `call`.
fn callee_security(call: &Call) -> SideSecurity {
    let security = call.features.as_ref().and_then(|features| features.media_security.as_ref());
    security.map_or(SideSecurity::Plain, |security| security.callee.clone())
}

/// `call` once the relay renewed `renewal`'s side under `ours`, none for a
/// plain one: both sides are to be told again, and a side renewed for a leg to dial
/// holds no party.
pub fn renewed(call: &mut Call, renewal: &Renewal, ours: Vec<OurKey>) {
    let Some(mut anchor) = anchor_of(call) else { return };
    anchor.caller.stated = None;
    anchor.callee.stated = None;
    let secured = renewal.security.suites().map(|_| SecuredSide::granted(ours));
    match renewal.cause {
        RenewalCause::Dialled => anchor.dials_anew(secured),
        RenewalCause::Moved => {
            let side = anchor.side_mut(renewal.side);
            let before = side.secured.take();
            side.secured = secured.zip(before).map(|(new, before)| SecuredSide {
                ours: new.ours,
                spoken: None,
                ..before
            });
        }
    }
    set_anchor(call, &anchor);
}

/// `call` whose callee side the relay did not renew for a leg to dial: it
/// holds no key to offer one, so every leg is refused (`dial_refused`).
pub fn unrenewed(call: &mut Call) {
    let Some(mut anchor) = anchor_of(call) else { return };
    anchor.dials_anew(Some(SecuredSide::granted(Vec::new())));
    set_anchor(call, &anchor);
}

/// Whether `call` may dial no leg: its callee side is to be secured and holds
/// no key to offer ([`unrenewed`]).
pub(crate) fn dial_refused(call: &Call) -> bool {
    let secured = anchor_of(call).and_then(|anchor| anchor.callee.secured);
    secured.is_some_and(|secured| secured.ours.is_empty())
}

impl AnchorSide {
    /// How the side is secured: under the suites of the keys it holds.
    fn security(&self) -> SideSecurity {
        match &self.secured {
            Some(secured) => {
                SideSecurity::Secured { suites: secured.ours.iter().map(|key| key.suite).collect() }
            }
            None => SideSecurity::Plain,
        }
    }
}

impl CallAnchor {
    /// Whether telling the relay `now` of `side` would have it speak at
    /// another address under a key it spoke under. Not before the answer on
    /// the callee side, whose forks share its keys.
    pub(super) fn moves(&self, side: AnchorSideId, now: &Told) -> bool {
        if side == AnchorSideId::Callee && !self.answered {
            return false;
        }
        let spoken = self.side(side).secured.as_ref().and_then(|secured| secured.spoken);
        let to = now.keys.and_then(|_| now.rtp());
        spoken.zip(to).is_some_and(|(spoken, to)| spoken.at != to)
    }

    /// Whether `side` is secured under keys no party was spoken to with.
    pub(super) fn newly_keyed(&self, side: AnchorSideId) -> bool {
        self.side(side).secured.as_ref().is_some_and(|secured| secured.spoken.is_none())
    }

    /// Where `side`'s party was last spoken to under the keys the side has.
    pub(super) fn spoken_at(&self, side: AnchorSideId) -> Option<SocketAddr> {
        Some(self.side(side).secured.as_ref()?.spoken?.at)
    }

    /// The callee side secured as `secured`, holding no party.
    fn dials_anew(&mut self, secured: Option<SecuredSide>) {
        let callee = &mut self.callee;
        callee.secured = secured;
        callee.far = None;
        callee.direction = Direction::SendRecv;
        callee.rtcp_mux = false;
        self.early.clear();
    }
}
