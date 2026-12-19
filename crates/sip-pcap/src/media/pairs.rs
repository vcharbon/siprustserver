//! The pairs of the elements that relay a call's media, read one answered
//! exchange at a time. At each step of the chain, whenever the exchanges
//! in force at its two hops replace the addresses on both sides, the
//! element between them relays: the address it states as the callee of
//! the near hop is paired with the one it states as the caller of the far
//! hop. A refused or unanswered offer pairs nothing.

use rtp_rules::{Description, Elements, Exchange, Session};

use super::chain::{steps, Link};
use super::sessions::Hops;

/// The pairs of the elements that relay the media of `chain`, whose hops
/// `hops` read: from the earlier of the element's two descriptions of its
/// first pair (a relay grants a session's two ports at once and relays
/// before the capture shows its second description), then from the
/// description that changes either.
pub(super) fn elements(hops: &Hops, chain: &[Link]) -> Elements {
    let mut elements = Elements::none();
    for (near, far) in steps(chain) {
        let (Some(near_session), Some(far_session)) = (hops.of(near), hops.of(far)) else {
            continue;
        };
        elements = step(
            elements,
            Hop { link: near, session: near_session },
            Hop { link: far, session: far_session },
        );
    }
    elements
}

/// One hop of a step and the session read there.
#[derive(Clone, Copy)]
struct Hop<'a> {
    link: &'a Link,
    session: &'a Session,
}

impl<'a> Hop<'a> {
    /// Its answered exchanges that hold both its ends, each with the
    /// instant its answer was sent, in that order: an element relays the
    /// dialog its offerer follows.
    fn held(self) -> Vec<(u64, &'a Exchange)> {
        let mut held: Vec<(u64, &Exchange)> = self
            .session
            .exchanges
            .iter()
            .filter(|e| e.holds_offerer())
            .filter_map(|e| e.answer().map(|a| (a.sent_ms, e)))
            .collect();
        held.sort_by_key(|(at, _)| *at);
        held
    }

    /// Its caller's and its callee's descriptions in `exchange`.
    fn sides(self, exchange: &'a Exchange) -> Option<(&'a Description, &'a Description)> {
        let answer = exchange.answer()?;
        let caller = self.link.caller.as_str();
        if exchange.offer.party == caller {
            Some((&exchange.offer, answer))
        } else if answer.party == caller {
            Some((answer, &exchange.offer))
        } else {
            None
        }
    }
}

/// The exchange of `held` in force at `at_ms`: the latest answered by then.
fn in_force<'a>(held: &[(u64, &'a Exchange)], at_ms: u64) -> Option<&'a Exchange> {
    held.iter().rev().find(|(from, _)| *from <= at_ms).map(|(_, e)| *e)
}

/// `elements` with the pairs of the element between `near` and `far`.
fn step(mut elements: Elements, near: Hop<'_>, far: Hop<'_>) -> Elements {
    let (near_held, far_held) = (near.held(), far.held());
    let mut instants: Vec<u64> = near_held.iter().chain(&far_held).map(|(at, _)| *at).collect();
    instants.sort_unstable();
    instants.dedup();
    let mut stated: Option<(&Description, &Description)> = None;
    for at_ms in instants {
        let (Some(near_exchange), Some(far_exchange)) =
            (in_force(&near_held, at_ms), in_force(&far_held, at_ms))
        else {
            continue;
        };
        let (Some((near_caller, toward_caller)), Some((toward_callee, far_callee))) =
            (near.sides(near_exchange), far.sides(far_exchange))
        else {
            continue;
        };
        if !replaced(toward_caller, far_callee) || !replaced(toward_callee, near_caller) {
            continue;
        }
        let (Some(a_rtp), Some(b_rtp)) = (toward_caller.rtp, toward_callee.rtp) else { continue };
        let same_as =
            |(a, b): (&Description, &Description)| a.rtp == Some(a_rtp) && b.rtp == Some(b_rtp);
        if a_rtp == b_rtp || stated.is_some_and(same_as) {
            continue;
        }
        let from_ms = match stated {
            None => toward_caller.sent_ms.min(toward_callee.sent_ms),
            Some((a, b)) => {
                let changed = [(a, toward_caller), (b, toward_callee)];
                let sent =
                    changed.iter().filter(|(was, is)| was.rtp != is.rtp).map(|(_, is)| is.sent_ms);
                sent.min().unwrap_or(at_ms)
            }
        };
        stated = Some((toward_caller, toward_callee));
        elements = elements.with_pair(a_rtp, b_rtp, from_ms);
        if let (Some(a_rtcp), Some(b_rtcp)) = (toward_caller.rtcp, toward_callee.rtcp) {
            if a_rtcp != a_rtp && b_rtcp != b_rtp && a_rtcp != b_rtcp {
                elements = elements.with_pair(a_rtcp, b_rtcp, from_ms);
            }
        }
    }
    elements
}

/// Whether `element`'s description states an address other than `party`'s,
/// both stating one: the element replaced it.
fn replaced(element: &Description, party: &Description) -> bool {
    element.rtp.is_some() && party.rtp.is_some() && element.rtp != party.rtp
}
