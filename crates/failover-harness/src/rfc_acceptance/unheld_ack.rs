//! The ACK of a refused INVITE from a worker that never sent it and holds
//! nothing of it: the INVITE dialled, or its dialog has ended. The worker builds
//! the ACK from the refusal alone (ADR-0055 §12), which states the hops past the
//! front proxy and not the rows that proxy routes itself by. The failover audit
//! records it as explained by [`PROMISE`], never gating, when those rows alone
//! differ. On a live dialog the worker holds the call, and its ACK is judged.

use sip_message::parser::custom::CustomParser;
use sip_message::{Method, SipMessage, SipParser};
use sip_net_testkit::{CaptureIndex, Captured};

/// The audit rule an ACK whose Route is not its INVITE's meets.
const RULE_ACK_ROUTE: &str = "ack-preserves-invite-route";

/// The promise that explains it, as the report names it.
pub(super) const PROMISE: &str = "ADR-0055 §12 (an ACK built from the refusal alone)";

/// Whether the finding of `rule` whose offending message is the 1-based
/// `offending` index into `capture` is the ACK of an INVITE that dialled, or
/// whose dialog saw a BYE before the ACK, that the ACK's sender never sent in
/// `whole`, the same entries under their senders' own names, and whose Route the
/// ACK's is but for the rows of the front proxy, one of them left.
pub(super) fn explained(
    rule: &str,
    offending: Option<usize>,
    capture: &CaptureIndex,
    whole: &CaptureIndex,
) -> bool {
    let i = offending.and_then(|i| i.checked_sub(1));
    rule == RULE_ACK_ROUTE && i.is_some_and(|i| acks_another_ones_invite(i, capture, whole))
}

fn acks_another_ones_invite(i: usize, capture: &CaptureIndex, whole: &CaptureIndex) -> bool {
    let Some(seq) = capture.entry(i).map(|e| e.seq) else { return false };
    let Some((at, ack, acking)) = whole.iter().find(|(_, e, _)| e.seq == seq) else {
        return false;
    };
    let branch = acking.txn.as_ref().map(|t| &t.branch);
    let mut invites = whole.before(at).filter(|(_, _, m)| {
        m.method() == Some(&Method::Invite)
            && m.call_id == acking.call_id
            && m.txn.as_ref().map(|t| &t.branch) == branch
    });
    let ended = |invite: &Captured| {
        whole.before(at).any(|(_, _, m)| m.method() == Some(&Method::Bye) && one_dialog(m, invite))
    };
    acking.method() == Some(&Method::Ack)
        && branch.is_some()
        && invites.all(|(_, e, m)| {
            e.from != ack.from
                && (m.to_tag.is_none() || ended(m))
                && same_hops_past_the_proxy(&e.raw, &ack.raw)
        })
}

/// Whether the ACK of image `ack` names the front proxy its Route starts at, then
/// the hops the INVITE of image `invite` names past the rows of that proxy.
fn same_hops_past_the_proxy(invite: &[u8], ack: &[u8]) -> bool {
    let (Some(invite), Some(ack)) = (routes(invite), routes(ack)) else { return false };
    let Some(((proxy, _), past)) = ack.split_first() else { return false };
    let own = invite.iter().take_while(|(hop, _)| hop == proxy).count();
    own > 0 && invite[own..] == *past
}

/// The Route rows of the request of image `raw`, each with the hop it names.
fn routes(raw: &[u8]) -> Option<Vec<((String, u16), String)>> {
    let SipMessage::Request(request) = CustomParser::built().parse(raw).ok()? else { return None };
    let routes = request.route_set().ok()?;
    Some(
        routes
            .iter()
            .map(|route| {
                let (host, port) = route.uri().next_hop();
                ((host.to_string(), port), route.to_string())
            })
            .collect(),
    )
}

/// Whether `a` and `b`, sent either way, belong to one dialog.
fn one_dialog(a: &Captured, b: &Captured) -> bool {
    a.call_id == b.call_id
        && ((&a.from_tag, &a.to_tag) == (&b.from_tag, &b.to_tag)
            || (&a.from_tag, &a.to_tag) == (&b.to_tag, &b.from_tag))
}
