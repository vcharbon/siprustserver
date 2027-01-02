//! A call's hops in the order its initial INVITE crossed them: the hops
//! whose opening the capture shows, each step from one to the next a hop a
//! message may be copied on or an element may relay the media between.

use sip_message::{Method, SipMessage};

use crate::flow::{CallGroup, FlowLeg, HopId, LegId};

/// One hop of a call's chain: a leg's hop where an initial INVITE was
/// seen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Link {
    pub leg: LegId,
    pub hop: HopId,
    /// The capture instant of the first initial INVITE seen there.
    pub at_us: u64,
    /// That INVITE's From tag: the dialog end that called at this hop.
    pub caller: String,
}

/// A hop of a call: a leg and its hop.
pub(super) type HopKey = (LegId, HopId);

impl Link {
    pub(super) fn key(&self) -> HopKey {
        (self.leg, self.hop)
    }
}

/// The hops of `group`'s legs where an initial INVITE was seen, ordered by
/// its first one there.
pub(super) fn chain(legs: &[FlowLeg], group: &CallGroup) -> Vec<Link> {
    let mut links: Vec<Link> = Vec::new();
    for &leg in &group.legs {
        let Some(flow_leg) = legs.get(leg) else { continue };
        for m in &flow_leg.msgs {
            let SipMessage::Request(r) = &m.parsed else { continue };
            if r.method() != Method::Invite || r.to().tag().is_some() {
                continue;
            }
            if links.iter().any(|l| l.leg == leg && l.hop == m.hop) {
                continue;
            }
            let caller = r.from().tag().unwrap_or_default().to_string();
            links.push(Link { leg, hop: m.hop, at_us: m.ts_us, caller });
        }
    }
    links.sort_by_key(|l| l.at_us);
    links
}

/// The consecutive steps of `chain`, each from a hop to the next. Two
/// branches of a fork, or of a serial retry, follow each other there though
/// no message passes from one to the other. Where both state a description
/// and the element offers each a port of its own, that step reads as a
/// relay: it pairs the first callee with the element's port toward the
/// second, and the call's media is screened wrong.
pub(super) fn steps(chain: &[Link]) -> impl Iterator<Item = (&Link, &Link)> {
    chain.iter().zip(chain.iter().skip(1))
}
