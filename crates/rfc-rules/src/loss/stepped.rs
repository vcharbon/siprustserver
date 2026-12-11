//! A description's `sess-version` step over descriptions of its sender that
//! loss kept from the taker: the taker's view skips the versions it never
//! took.

use super::facts::{Ident, LossFacts};
use super::Explanation;

/// **RFC 3264 §8: `sess-version` counts every description its sender sent,
/// the ones its taker never took among them.** The taker's view holds `now`
/// at `sess-version` `versions.1`, placed at `places.1`, after its sender's
/// description at `versions.0`, placed at `places.0`. Explained where each
/// version strictly between the two is stated by a copy lost toward the
/// taker at a place strictly between the two, of a message from `now`'s
/// sender to its taker on `now`'s dialog.
pub fn stepped_over_lost_descriptions(
    facts: &LossFacts,
    now: &Ident,
    places: (u64, u64),
    versions: (u64, u64),
) -> Explanation {
    let ((prior_at, now_at), (prior_version, version)) = (places, versions);
    let dialog = now.dialog();
    let lost_between = |v: u64| {
        facts.lost(&now.src, &now.dst, |d| {
            d.marks.sess_version == Some(v)
                && d.ident.dialog() == dialog
                && prior_at < d.at
                && d.at < now_at
        })
    };
    let skipped = prior_version.saturating_add(1)..version;
    Explanation::told(!skipped.is_empty() && skipped.into_iter().all(lost_between))
}
