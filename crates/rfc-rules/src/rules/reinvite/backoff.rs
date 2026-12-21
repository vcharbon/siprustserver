//! RFC 3261 §14.1 / RFC 3311 §5.3 — the back-off a 491 starts before its UAC
//! tries the re-INVITE or UPDATE again.

use std::collections::BTreeMap;

use crate::verdict::{Decision, Evidence, Finding, RetryInsideBackoff, RuleId};
use crate::wire::{Kind, Msg, WireView};

use super::super::correlation::Parties;
use super::super::Obligation;

/// The least wait of the UAC that owns the dialog's Call-ID: 2.1 s (§14.1).
pub const OWNER_BACKOFF_US: u64 = 2_100_000;

/// The resolution a gap is judged at: a capture stamps to the millisecond,
/// and a view orders messages tied in one millisecond by µs steps, which may
/// shorten a gap by up to this much less one µs.
const STAMP_US: u64 = 1_000;

/// **A UAC retries after a 491 once its back-off ran out.** On a 491 to its
/// re-INVITE or UPDATE the UAC waits 2.1 to 4 s when it owns the Call-ID
/// (it generated it: here, it opened the dialog-creating INVITE), 0 to 2 s
/// otherwise; both ends drawing at once from the same range would collide
/// again.
///
/// The occasion is the UAC's next request of the same method on the same
/// dialog after the 491 reached it, at a higher CSeq, carrying an offer if the
/// refused one did. Charges the owner whose retry leaves less than 2.1 s
/// after the 491, judged to the millisecond a capture stamps: 2.1 s itself is
/// in the range. A later retry, or a non-owner's at any time, is compliant: a
/// request later than the range cannot be told from a new attempt. Undecided where the vantage carried no
/// dialog-creating INVITE, or where the UAC took a request of that method on
/// another call between the 491 and the retry: a relay passing it on.
pub struct RetryAfter491BacksOff;

/// A 491 the UAC took: the view index, when, and whether the refused request
/// carried a description.
#[derive(Clone, Copy)]
struct Refusal {
    msg: usize,
    at_us: u64,
    cseq: u32,
    offered: bool,
}

/// One user agent's view of a dialog, tags unordered, and a method.
type Key<'a> = (&'a str, &'a str, &'a str, &'a str, String);

impl Obligation for RetryAfter491BacksOff {
    fn eval(&self, wire: &WireView<'_>) -> Vec<Finding> {
        let parties = Parties::of(wire.msgs);
        let mut opener: BTreeMap<&str, &str> = BTreeMap::new();
        let mut offered: BTreeMap<(&str, &str, u32), bool> = BTreeMap::new();
        let mut refused: BTreeMap<Key<'_>, Refusal> = BTreeMap::new();
        let mut out = Vec::new();
        for (mi, msg) in wire.msgs.iter().enumerate() {
            if msg.repeat {
                continue;
            }
            let call = msg.call_id.as_str();
            match &msg.kind {
                Kind::Request { method } => {
                    let sender = parties.agent(call, parties.sent_by(msg));
                    if method.eq_ignore_ascii_case("INVITE") && msg.to_tag.is_none() {
                        opener.entry(call).or_insert(sender);
                        continue;
                    }
                    if !retried(method) {
                        continue;
                    }
                    let offers = msg.sdp().is_some();
                    offered.insert((sender, call, msg.cseq), offers);
                    let Some(key) = key(&parties, msg, parties.sent_by(msg)) else { continue };
                    let Some(r) = refused.get(&key).copied() else { continue };
                    if msg.cseq <= r.cseq || (r.offered && !offers) {
                        continue;
                    }
                    refused.remove(&key);
                    let decision = judge(wire, &parties, &opener, sender, mi, r);
                    out.push(Finding {
                        rule: RuleId::RetryAfter491BacksOff,
                        emitter: msg.src.clone(),
                        taker: msg.dst.clone(),
                        cseq: msg.cseq,
                        relayed: false,
                        anchor: mi,
                        decision,
                    });
                }
                Kind::Response { status: 491 } if retried(&msg.cseq_method) => {
                    let uac = parties.agent(call, parties.took(msg));
                    let Some(key) = key(&parties, msg, parties.took(msg)) else { continue };
                    let was_offer = offered.get(&(uac, call, msg.cseq)).copied().unwrap_or(false);
                    let refusal =
                        Refusal { msg: mi, at_us: msg.at_us, cseq: msg.cseq, offered: was_offer };
                    refused.insert(key, refusal);
                }
                Kind::Response { .. } => {}
            }
        }
        out
    }
}

/// The verdict on the retry at `mi` the agent `uac` sent after the 491 `r`.
fn judge(
    wire: &WireView<'_>,
    parties: &Parties<'_>,
    opener: &BTreeMap<&str, &str>,
    uac: &str,
    mi: usize,
    r: Refusal,
) -> Decision {
    let msg = &wire.msgs[mi];
    let Some(&owner) = opener.get(msg.call_id.as_str()) else {
        return Decision::Undecidable("no dialog-creating INVITE at this vantage names the owner");
    };
    if relayed(wire, parties, mi, r.msg) {
        return Decision::Undecidable("the UAC took that request on another call: a relay");
    }
    let gap_us = msg.at_us.saturating_sub(r.at_us);
    if owner != uac || gap_us + STAMP_US > OWNER_BACKOFF_US {
        return Decision::Compliant;
    }
    Decision::Violated(Evidence::RetryInsideBackoff(RetryInsideBackoff {
        early_retry_msg: mi,
        early_retry_hop: msg.hop,
        early_retry_ts_us: msg.at_us,
        refusal_491_msg: r.msg,
        gap_us,
        floor_us: OWNER_BACKOFF_US,
    }))
}

/// Whether the UAC of the request at `mi` took a request of its method on
/// another call after the 491 at `since`: the request it passes on.
fn relayed(wire: &WireView<'_>, parties: &Parties<'_>, mi: usize, since: usize) -> bool {
    let msg = &wire.msgs[mi];
    let held = parties.held_on(&msg.call_id, &msg.src);
    wire.msgs[since..mi].iter().any(|m| {
        m.call_id != msg.call_id
            && m.status().is_none()
            && m.cseq_method.eq_ignore_ascii_case(&msg.cseq_method)
            && (m.dst == msg.src || held.contains(&m.dst.as_str()))
    })
}

/// The methods §14.1 and RFC 3311 §5.3 time a retry of.
fn retried(method: &str) -> bool {
    ["INVITE", "UPDATE"].iter().any(|m| method.eq_ignore_ascii_case(m))
}

/// The UAC's dialog and the method, tags unordered; `None` with a tag missing.
fn key<'m>(parties: &Parties<'m>, msg: &'m Msg, ep: &'m str) -> Option<Key<'m>> {
    let (Some(from), Some(to)) = super::tags(msg) else { return None };
    let (lo, hi) = if from <= to { (from, to) } else { (to, from) };
    let agent = parties.agent(&msg.call_id, ep);
    Some((agent, msg.call_id.as_str(), lo, hi, msg.cseq_method.to_ascii_uppercase()))
}
