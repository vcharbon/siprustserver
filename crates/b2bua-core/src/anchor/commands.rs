//! What an anchored call tells the shell: each far address its parties stated
//! since the shell was last told, once, and the release of its session when
//! it ends ([`AnchorObligation`], ADR-0020 X7).

use call::Call;

use super::{anchor_of, set_anchor, AnchorCommand, AnchorSideId, PartyAddress};
use crate::effects::{FireAndForgetEffect, HandlerEffects};
use crate::obligations::{Obligation, ObligationKind};

/// Tell the shell, through `effects`, each far address of `call`'s anchor
/// not yet stated to it, the caller side's first, and note it stated: an IP
/// literal as [`AnchorCommand::Far`], a domain as
/// [`AnchorCommand::Unaddressed`]. A call carrying no anchor, or none
/// unstated, is left as it is. Idempotent.
pub fn state_far_addresses(call: &mut Call, effects: &mut HandlerEffects) {
    let Some(mut anchor) = anchor_of(call) else { return };
    let mut told = false;
    for id in [AnchorSideId::Caller, AnchorSideId::Callee] {
        let session = anchor.session.clone();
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

/// Kind `"anchor"`: a call carrying an anchor owes the release of its relay
/// session, once, at its terminal. A call carrying none owes nothing.
pub struct AnchorObligation;

impl ObligationKind for AnchorObligation {
    fn id(&self) -> &'static str {
        "anchor"
    }

    fn settle(&self, call: &Call, effects: &mut HandlerEffects) {
        let Some(anchor) = anchor_of(call) else { return };
        let release = AnchorCommand::Release { session: anchor.session };
        let owed = FireAndForgetEffect::Anchor(release.clone());
        let released = effects
            .fire_and_forget
            .iter()
            .any(|e| matches!(e, FireAndForgetEffect::Anchor(c) if *c == release));
        if !released {
            effects.fire_and_forget.push(owed);
        }
    }

    fn owed(&self, call: &Call) -> Vec<Obligation> {
        anchor_of(call)
            .map(|anchor| Obligation { kind: "anchor", key: anchor.session })
            .into_iter()
            .collect()
    }
}
