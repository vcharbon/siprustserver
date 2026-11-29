//! A call's hops in the order its initial INVITE crossed them, and what
//! each step from one hop to the next did to the descriptions: carried them
//! unchanged (a proxy), or replaced the addresses on both sides (an element
//! that relays the media, whose two ports are then paired).

use std::net::SocketAddr;

use rtp_rules::Elements;
use sip_message::{Method, SipMessage};

use super::statement::{Author, Statement};
use crate::flow::{CallGroup, FlowLeg, HopId, LegId};

/// One hop of a call's chain: a leg's hop where an initial INVITE was
/// seen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Link {
    pub leg: LegId,
    pub hop: HopId,
    /// The capture instant of the first initial INVITE seen there.
    pub at_us: u64,
}

/// What one step of the chain, from a hop to the next, did to the
/// descriptions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Step {
    /// The same addresses stated on both sides: a copy of the hop before,
    /// as a proxy forwards it or an element that re-originates the call
    /// carries it.
    Copy,
    /// Both sides' addresses replaced: the element between the two hops
    /// relays the media.
    Relay,
    /// Anything else: a dialog of its own, no pair derived.
    Other,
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
            links.push(Link { leg, hop: m.hop, at_us: m.ts_us });
        }
    }
    links.sort_by_key(|l| l.at_us);
    links
}

/// The statements of `author` at `link`, in capture order.
fn by<'a>(
    statements: &'a [Statement],
    link: &'a Link,
    author: Author,
) -> impl Iterator<Item = &'a Statement> + 'a {
    statements
        .iter()
        .filter(move |s| s.leg == link.leg && s.hop == link.hop && s.author == Some(author))
}

/// The addresses the first statement of `author` at `link` states.
fn first(
    statements: &[Statement],
    link: &Link,
    author: Author,
) -> Option<(Option<SocketAddr>, Option<SocketAddr>)> {
    by(statements, link, author).next().map(|s| (s.stream.rtp, s.stream.rtcp))
}

/// What the step from `near` to `far`, the next hop of the chain, did:
/// a copy when each side's first statement states the same addresses at
/// both, whether the dialog is the same (a proxy) or another (an element
/// that re-originates the call and leaves its descriptions untouched); a
/// relay when the caller's side at `far` and the callee's side at `near`
/// both state addresses other than those of the side beyond them.
pub(super) fn step(statements: &[Statement], near: &Link, far: &Link) -> Step {
    let caller = (first(statements, near, Author::Caller), first(statements, far, Author::Caller));
    let callee = (first(statements, near, Author::Callee), first(statements, far, Author::Callee));
    if caller.0 == caller.1 && callee.0 == callee.1 {
        return Step::Copy;
    }
    let replaced = |(a, b): (Option<_>, Option<_>)| a.is_some() && b.is_some() && a != b;
    if replaced(caller) && replaced(callee) {
        Step::Relay
    } else {
        Step::Other
    }
}

/// The pairs of the elements that relay `chain`'s media: at each step that
/// is a [`Step::Relay`], the address the element states as the callee of
/// the near hop paired with the one it states as the caller of the far hop,
/// their RTCP addresses likewise: from the earlier of the first two such
/// statements, as a relay grants both ports of a session at once and
/// relays before the capture shows its second description, then again at
/// each later statement that changes either.
pub(super) fn elements(statements: &[Statement], chain: &[Link]) -> Elements {
    let mut elements = Elements::none();
    for (near, far) in chain.iter().zip(chain.iter().skip(1)) {
        if step(statements, near, far) != Step::Relay {
            continue;
        }
        let mut sides: Vec<(&Statement, bool)> = by(statements, near, Author::Callee)
            .map(|s| (s, true))
            .chain(by(statements, far, Author::Caller).map(|s| (s, false)))
            .collect();
        sides.sort_by_key(|(s, _)| s.at_us);
        let (mut toward_caller, mut toward_callee): (Option<&Statement>, Option<&Statement>) =
            (None, None);
        let mut stated: Option<(SocketAddr, SocketAddr)> = None;
        for (statement, near_side) in sides {
            if near_side {
                toward_caller = Some(statement);
            } else {
                toward_callee = Some(statement);
            }
            let (Some(a), Some(b)) = (toward_caller, toward_callee) else { continue };
            let (Some(a_rtp), Some(b_rtp)) = (a.stream.rtp, b.stream.rtp) else { continue };
            if a_rtp == b_rtp || stated == Some((a_rtp, b_rtp)) {
                continue;
            }
            let from_us = match stated {
                None => a.at_us.min(b.at_us),
                Some(_) => statement.at_us,
            };
            stated = Some((a_rtp, b_rtp));
            let from_ms = from_us / 1_000;
            elements = elements.with_pair(a_rtp, b_rtp, from_ms);
            if let (Some(a_rtcp), Some(b_rtcp)) = (a.stream.rtcp, b.stream.rtcp) {
                if a_rtcp != a_rtp && b_rtcp != b_rtp && a_rtcp != b_rtcp {
                    elements = elements.with_pair(a_rtcp, b_rtcp, from_ms);
                }
            }
        }
    }
    elements
}
