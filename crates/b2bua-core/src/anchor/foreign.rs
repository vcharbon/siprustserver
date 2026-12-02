//! An offer inside the dialog that the relay cannot carry: a re-INVITE or an
//! UPDATE stating its anchored stream at an address of another family than
//! the relay side facing its author ([`reach`](super::reach)). The core rule
//! `relay-foreign-family-offer` answers it 488 (RFC 3261 §21.4.26) in place
//! of the rule that would relay it, and the dialog goes on as it was (RFC
//! 3261 §14.2, RFC 3311 §5.2): no description crossed, so no side changes.
//! Registered last of the core rules, it yields to every other rule the
//! request matches (a glare, a dialog that ends, a peer not ready).

use b2bua_sdk::model::{
    Match, RuleAction, RuleContext, RuleDefinition, RuleHandleResult, CORE_LAYER,
};
use call::Direction;

use super::reach::out_of_reach;
use super::{granted_in, AnchorSideId};

/// The reason phrase of the 488 an offer of a foreign family gets.
pub const FOREIGN_FAMILY_REASON: &str = "Not Acceptable Here - no relay address of that family";

/// The rule that refuses an in-dialog offer of a foreign family: CORE,
/// overriding the rules that relay a re-INVITE or an UPDATE.
pub fn foreign_family_rules() -> Vec<RuleDefinition> {
    vec![RuleDefinition::core(
        "relay-foreign-family-offer",
        CORE_LAYER,
        &["relay-reinvite", "relay-update"],
        Match::request().methods(&["INVITE", "UPDATE"]).filter(offers_a_foreign_family),
        refuse,
    )]
}

/// Whether the event is an offer inside a dialog of an anchored call that
/// the relay side facing its author cannot carry.
fn offers_a_foreign_family(ctx: &RuleContext) -> bool {
    let Some(req) = ctx.request() else { return false };
    let Some(sdp) = req.sdp() else { return false };
    let Some(anchor) = granted_in(ctx.call.ext()) else { return false };
    req.to().tag().is_some() && out_of_reach(&anchor, authors_side(ctx.direction), sdp)
}

/// The relay side facing the author of a request that travels `direction`.
fn authors_side(direction: Direction) -> AnchorSideId {
    match direction {
        Direction::FromA => AnchorSideId::Caller,
        Direction::FromB => AnchorSideId::Callee,
    }
}

fn refuse(_ctx: &RuleContext) -> Option<RuleHandleResult> {
    Some(RuleHandleResult::new(vec![RuleAction::Respond {
        status: 488,
        reason: FOREIGN_FAMILY_REASON.into(),
        body: vec![],
        content_type: None,
    }]))
}

#[cfg(test)]
mod tests;
