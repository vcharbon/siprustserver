//! A refusal one side's loss explains, relayed by the system in between to
//! another side as the failure of that side's request.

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
