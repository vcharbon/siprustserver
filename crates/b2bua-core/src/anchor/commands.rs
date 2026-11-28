//! What an anchored call tells the shell: each far address its parties stated
//! since the shell was last told, once, and the release of its session when
//! it ends ([`AnchorObligation`], ADR-0020 X7).

use call::Call;

use super::{
    anchor_of, session_name, session_owed, set_anchor, AnchorCommand, AnchorSideId, PartyAddress,
};
use crate::effects::{FireAndForgetEffect, HandlerEffects};
use crate::obligations::{Obligation, ObligationKind};

/// Tell the shell, through `effects`, each far address of `call`'s anchor
/// not yet stated to it, the caller side's first, and note it stated: an IP
/// literal as [`AnchorCommand::Far`], a domain as
/// [`AnchorCommand::Unaddressed`]. A call carrying no grant, or none
/// unstated, is left as it is. Idempotent.
pub fn state_far_addresses(call: &mut Call, effects: &mut HandlerEffects) {
    let Some(mut anchor) = anchor_of(call) else { return };
    let mut told = false;
    for id in [AnchorSideId::Caller, AnchorSideId::Callee] {
        let session = session_name(call).to_string();
        let side = anchor.side_mut(id);
        let Some(far) = side.far.filter(|far| side.stated != Some(*far)) else { continue };
        side.stated = Some(far);
        told = true;
        let command = match far {
            PartyAddress::At(far) => AnchorCommand::Far { session, side: id, far },
            PartyAddress::Named => AnchorCommand::Unaddressed { session, side: id },
        };
        effects.fire_and_forget.push(FireAndForgetEffect::Anchor(command));
    }
    if told {
        set_anchor(call, &anchor);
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
        let release = AnchorCommand::Release { session: session_name(call).to_string() };
        let released = effects
            .fire_and_forget
            .iter()
            .any(|e| matches!(e, FireAndForgetEffect::Anchor(c) if *c == release));
        if !released {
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
