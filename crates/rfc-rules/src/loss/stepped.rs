//! A description's `sess-version` step over descriptions of its sender that
//! loss kept from the taker: the taker's view skips the versions it never
//! took.

use super::facts::{Datagram, Ident, LossFacts, Origin};
use super::Explanation;
use crate::rules::offer_answer::rides_a_session_step;

/// **RFC 3264 §8: `sess-version` counts every description its sender sent,
/// the ones its taker never took among them.** The taker's view holds `now`,
/// stating `origin`, placed at `places.1`, after its sender's description at
/// `prior_version`, placed at `places.0`. Explained where each version
/// strictly between the two is the [`Origin`] mark, on `origin`'s session,
/// of a copy lost toward the taker that:
/// - travelled from `now`'s sender to its taker, on `now`'s dialog;
/// - rides a message whose description steps a session (an `INVITE`, `ACK`,
///   `PRACK` or `UPDATE` request, provisional or 2xx);
/// - was lost before `places.1`;
/// - is of a message whose first copy its record states comes after
///   `places.0`: its sender sent it after the prior description, so every
///   copy of it, this one too, stands between the two.
pub fn stepped_over_lost_descriptions(
    facts: &LossFacts,
    now: &Ident,
    origin: &Origin,
    places: (u64, u64),
    prior_version: u64,
) -> Explanation {
    let (prior_at, now_at) = places;
    let dialog = now.dialog();
    let sent_after_prior =
        |d: &Datagram| facts.first_copy_at(&d.ident, d.side).is_some_and(|at| prior_at < at);
    let lost_between = |v: u64| {
        facts.lost(&now.src, &now.dst, |d| {
            d.marks.origin.as_ref().is_some_and(|o| o.version == v && o.session == origin.session)
                && rides_a_session_step(&d.ident.cseq_method, d.ident.status())
                && d.ident.dialog() == dialog
                && d.at < now_at
                && sent_after_prior(d)
        })
    };
    let skipped = prior_version.saturating_add(1)..origin.version;
    Explanation::told(!skipped.is_empty() && skipped.into_iter().all(lost_between))
}
