//! A refusal one side's loss explains, relayed by the system in between to
//! another side as the failure of that side's request.

use super::facts::{Ident, LossFacts};
use super::Explanation;

/// A refusal whose own explanation is `refusal`, left its side at
/// `refusal_left_at`; another side's request left at `request_left_at` and
/// failed at `failed_at`, all three in one order. The refusal explains the
/// failure as far as it explains itself, where the request left before the
/// refusal did and failed after it: the relay could have carried the one into
/// the other. No RFC binds a relay's timing; this is causality alone.
pub fn relayed_refusal(
    refusal: Explanation,
    refusal_left_at: u64,
    (request_left_at, failed_at): (u64, u64),
) -> Explanation {
    if request_left_at < refusal_left_at && refusal_left_at < failed_at {
        refusal
    } else {
        Explanation::NotExplained
    }
}

/// **RFC 3264 §5-6, RFC 7092 §3: a back-to-back user agent's two legs agree
/// one session plan.** The plan the relay stated on the leg it took the call on
/// disagrees with `other`'s, the agreed answer of the one other leg the view
/// shows live at `judged_at`. Explained where a BYE on `other`'s dialog (its
/// Call-ID and both tags), from the relay toward that leg, was lost before
/// `judged_at`: the relay had released it, and the leg it bridged then is
/// another. A BYE to another fork of that Call-ID released no leg of the plan.
pub fn other_leg_released_over_a_loss(
    facts: &LossFacts,
    other: &Ident,
    judged_at: u64,
) -> Explanation {
    Explanation::told(facts.lost(&other.dst, &other.src, |d| {
        d.ident.is_request("BYE") && d.ident.dialog() == other.dialog() && d.at < judged_at
    }))
}

/// The same divergence, `other` being the agreed answer the one other leg sent
/// toward the relay: explained where a copy of it was lost and none reached
/// the relay before `rest_end`, the place the rest the plans were compared in
/// ended. The relay held no answer from that leg while the rest lasted, which
/// the view shows only for the loss (RFC 3261 §13.3.1.4: the answerer re-sends
/// its 2xx until the ACK).
pub fn other_leg_answer_unseen_over_a_loss(
    facts: &LossFacts,
    other: &Ident,
    rest_end: u64,
) -> Explanation {
    let copies = facts.copies_of(other);
    Explanation::told(copies.any_lost() && copies.first_taken().is_none_or(|t| t >= rest_end))
}
