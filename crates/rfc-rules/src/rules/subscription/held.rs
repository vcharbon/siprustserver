//! The family's rules that read which subscriptions a dialog carries
//! ([`SubscriptionReading`]): the notifier's first NOTIFY, its silence once a
//! subscription ended, and the subscriber's refusal of a NOTIFY naming none.
//!
//! **A party that relayed the request and passed its answer back** owes
//! nothing of its own: where the obligation's party took the request (a REFER,
//! a NOTIFY) and sent it on, on another Call-ID or toward another party, and
//! passed the far final back, the far party's answer is the one judged on the
//! far hop, and this occasion is `Undecidable`.

use crate::verdict::{
    Decision, Evidence, Finding, NotifyAfterEnd, NotifyUnsubscribed, RuleId, UnnotifiedSubscription,
};
use crate::wire::{Msg, WireView};

use super::super::subscription_reading::{End, SubscriptionReading};
use super::super::{Obligation, T1_64_US, T1_US};
use super::Marks;

/// "the charged party relayed the request and passed its answer back".
const RELAYED: &str = "the charged party relayed the request and passed its answer back";

/// **RFC 3515 §2.4.4, RFC 6665 §4.2.1.2 — an accepted REFER draws an immediate
/// NOTIFY.** The implicit subscription a REFER forms is reported at once: the
/// agent that accepted it sends a NOTIFY of the `refer` package on it, before
/// or after its 2xx.
///
/// The occasion is a REFER that opened a subscription and drew a 2xx; it is
/// charged to the 2xx's sender and owed to the REFER's sender. A NOTIFY naming
/// the subscription within 64·T1 of the 2xx, from either side of the 2xx,
/// meets it. A REFER its taker passed on is `Undecidable` while the far party
/// sent no NOTIFY on the onward subscription, or sent its first only after
/// the taker's own 64·T1 ran out and the taker passed it on within 64·T1 of
/// taking it: the far hop's occasion judges that party. A later REFER
/// answered by an id-less NOTIFY (RFC 3515 §2.4.6
/// broken) is `Undecidable`, as is an observation that stopped inside the
/// window.
pub struct ReferImmediateNotify;

impl Obligation for ReferImmediateNotify {
    fn eval(&self, wire: &WireView<'_>) -> Vec<Finding> {
        let seen = SubscriptionReading::of(wire.msgs);
        let mut out = Vec::new();
        for sub in seen.subscriptions.iter().filter(|s| s.is_refer()) {
            let (Some(accepted), None) = (sub.accepted, sub.end.filter(never_formed)) else {
                continue;
            };
            let ok = seen.msg(accepted);
            let finding = |decision| Finding {
                rule: RuleId::ReferImmediateNotify,
                emitter: ok.src.clone(),
                taker: ok.dst.clone(),
                cseq: ok.cseq,
                relayed: false,
                anchor: accepted,
                decision,
            };
            let due_us = ok.at_us + T1_64_US;
            if sub.first_notify.is_some_and(|n| seen.msg(n).at_us <= due_us) {
                out.push(finding(Decision::Compliant));
                continue;
            }
            let taken = sub.accepted_copy.unwrap_or(sub.request);
            let onward = seen.passed_on(taken).map(|onward| seen.first_copy(onward));
            let onward = onward.and_then(|o| seen.subscriptions.iter().find(|s| s.request == o));
            let far_first = onward.map(|s| s.first_notify.map(|n| seen.msg(n).at_us));
            let own_first = sub.first_notify.map(|n| seen.msg(n).at_us);
            let far_owes_it = far_first.is_some_and(|far| match far {
                None => true,
                Some(far) => far > due_us && relayed_on_arrival(far, own_first),
            });
            let undecidable = if far_owes_it {
                Some(RELAYED)
            } else if seen.ambiguously_notified(sub, due_us) {
                Some("an id-less NOTIFY may report it")
            } else if !wire.obs.absence_decidable(ok.at_us, T1_64_US) {
                Some("the observation stopped inside the window — truncation, not absence")
            } else {
                None
            };
            out.push(finding(match undecidable {
                Some(reason) => Decision::Undecidable(reason),
                None => {
                    Decision::Violated(Evidence::UnnotifiedSubscription(UnnotifiedSubscription {
                        unnotified_msg: accepted,
                        unnotified_hop: ok.hop,
                        unnotified_ts_us: ok.at_us,
                        refer_msg: sub.request,
                        status: ok.status().unwrap_or_default(),
                        window_us: wire.obs.last_us.saturating_sub(ok.at_us),
                    }))
                }
            }));
        }
        out.sort_by_key(|f| f.anchor);
        out
    }
}

fn never_formed(end: &End) -> bool {
    matches!(end, End::NeverFormed(_))
}

/// Whether a relay's first NOTIFY, sent at `own_us` if at all, passed on the
/// far party's first, taken at `far_us`, within 64·T1 of taking it.
fn relayed_on_arrival(far_us: u64, own_us: Option<u64>) -> bool {
    own_us.is_some_and(|own| own >= far_us && own <= far_us + T1_64_US)
}

/// **RFC 6665 §4.2.2, §4.1.3 — no NOTIFY on a subscription that ended.** Once
/// the notifier sent a NOTIFY stating `terminated`, or took a final to one of
/// its NOTIFYs on which §4.2.2 has it remove the subscription, it sends no
/// further NOTIFY on that subscription.
///
/// The occasion is one fresh NOTIFY with a readable Event; a retransmission is
/// the same act again and opens nothing. It names its subscription by the
/// dialog, package and `id`; where the view witnessed no request that opened
/// one, by those keys alone. Charges the sender, unless the NOTIFY carries
/// onward one it took. `Undecidable` where it has no `id` while a later REFER
/// on the dialog stood (it may belong to that one), or where it left within T1
/// of the ending final (it may have crossed it).
pub struct NoNotifyAfterTerminated;

impl Obligation for NoNotifyAfterTerminated {
    fn eval(&self, wire: &WireView<'_>) -> Vec<Finding> {
        let seen = SubscriptionReading::of(wire.msgs);
        let mut marks = Marks::of(wire.msgs);
        let mut out = Vec::new();
        for (at, msg) in wire.msgs.iter().enumerate() {
            let Some(mut named) = seen.named_by(at) else { continue };
            let ended = if seen.names_open(at) {
                None
            } else {
                named.find_map(|s| match s.end {
                    Some(End::Ended(end)) if end < at => Some(end),
                    _ => None,
                })
            };
            let ended = ended.or_else(|| seen.loosely_ended_before(at));
            let decision = match ended {
                None => Decision::Compliant,
                Some(_) if seen.ambiguous(at) => {
                    Decision::Undecidable("an id-less NOTIFY may belong to a later REFER")
                }
                Some(end) if crossed(seen.msg(end), msg) => {
                    Decision::Undecidable("the NOTIFY may have crossed the final that ended it")
                }
                Some(end) => Decision::Violated(Evidence::NotifyAfterEnd(NotifyAfterEnd {
                    after_end_msg: at,
                    after_end_hop: msg.hop,
                    after_end_ts_us: msg.at_us,
                    ended_msg: end,
                    ended_status: seen.msg(end).status().unwrap_or_default(),
                })),
            };
            out.push(marks.charge(RuleId::NoNotifyAfterTerminated, msg, at, decision));
        }
        out
    }
}

/// Whether `notify` left within T1 of `end`, a final that ended its
/// subscription: it may have been sent before the final reached its sender.
fn crossed(end: &Msg, notify: &Msg) -> bool {
    end.status().is_some() && notify.at_us < end.at_us + T1_US
}

/// **RFC 6665 §4.1.3 — a NOTIFY naming no subscription draws a 481.** A
/// subscriber that takes a NOTIFY matching none of its subscriptions "MUST
/// return a 481 (Subscription does not exist) response unless another 400-
/// or 500-class response is more appropriate".
///
/// The occasion is one fresh NOTIFY on a dialog a tagged answer showed (a
/// request on a dialog never shown is
/// [`UnknownDialog481`](crate::rules::dialog::UnknownDialog481)'s) that names
/// no subscription standing when it crossed: none was opened, it was never
/// formed, or it ended. Charges the taker of the copy that drew the first
/// final (a proxy's copies are one NOTIFY), owed to its sender: a 4xx
/// or 5xx final complies, a 2xx, 3xx or 6xx breaks it. `Undecidable` where the
/// view did not witness the dialog's creation, the taker sent no final, the
/// NOTIFY has no `id` while a later REFER on the dialog stood, the view holds
/// only a late retransmission of the taker's REFER or SUBSCRIBE answered
/// before the NOTIFY, or the taker relayed it and passed its answer back.
pub struct NotifyWithoutSubscription481;

impl Obligation for NotifyWithoutSubscription481 {
    fn eval(&self, wire: &WireView<'_>) -> Vec<Finding> {
        let seen = SubscriptionReading::of(wire.msgs);
        let mut out = Vec::new();
        for (at, msg) in wire.msgs.iter().enumerate() {
            let Some(mut named) = seen.named_by(at) else { continue };
            if seen.names_open(at) {
                continue;
            }
            let witnessed = seen.witnessed(msg);
            if witnessed && !seen.shown_before(at) {
                continue;
            }
            let ended = named.find_map(|s| s.end.map(|end| end.at()));
            let copy = seen.answered_copy(at);
            let taken = seen.msg(copy);
            let answered = seen.final_to(copy);
            let undecidable = if !witnessed {
                Some("the observation did not witness the dialog's creation")
            } else if seen.ambiguous(at) {
                Some("an id-less NOTIFY may belong to a later REFER")
            } else if seen.opened_unseen(at) {
                Some("the request that may have opened it is missing from the observation")
            } else if answered.is_none() {
                Some("the taker sent no final")
            } else if seen.passed_on(copy).is_some() {
                Some(RELAYED)
            } else {
                None
            };
            let decision = match (undecidable, answered.and_then(|f| seen.msg(f).status())) {
                (Some(reason), _) => Decision::Undecidable(reason),
                (None, None) => Decision::Undecidable("the taker sent no final"),
                (None, Some(status)) if (400..600).contains(&status) => Decision::Compliant,
                (None, Some(status)) => {
                    Decision::Violated(Evidence::NotifyUnsubscribed(NotifyUnsubscribed {
                        unsubscribed_msg: copy,
                        unsubscribed_hop: taken.hop,
                        unsubscribed_ts_us: taken.at_us,
                        answered_status: status,
                        ended_msg: ended,
                    }))
                }
            };
            out.push(Finding {
                rule: RuleId::NotifyWithoutSubscription481,
                emitter: taken.dst.clone(),
                taker: taken.src.clone(),
                cseq: taken.cseq,
                relayed: false,
                anchor: copy,
                decision,
            });
        }
        out
    }
}

#[cfg(test)]
mod tests;
