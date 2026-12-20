//! RFC 3261 §17.1.1.2, §17.1.2.2; RFC 6026 §7.2 — a UAC stops re-sending a
//! request once it has processed a final to it.

use std::collections::BTreeMap;

use crate::verdict::{Decision, Evidence, Finding, RequestCopiedAfterFinal, RuleId};
use crate::wire::{Kind, Msg, WireView};

use super::super::branch::BranchName;
use super::super::cancel::keys::UacKey;
use super::super::cancel::uac::UacReading;
use super::super::sides::Sides;
use super::super::{Obligation, T1_US};

/// **RFC 3261 §17.1.1.2, §17.1.2.2; RFC 6026 §7.2 — a UAC sends no copy of a
/// request after it has processed a final to it.** A final ends the client
/// transaction's retransmissions: an INVITE transaction goes Completed or
/// Accepted and sends only ACKs, a non-INVITE one goes Completed and sends
/// nothing.
///
/// The occasion is a copy of a request (same sender, Call-ID, top-Via branch,
/// CSeq number and method) that left after a final to it reached the sender.
/// ACK and CANCEL are no occasion: an ACK re-passed on a repeated final belongs
/// to the INVITE transaction, and a CANCEL after the final is
/// `no-cancel-after-final`'s. A request on a new branch is a new transaction,
/// never a copy.
///
/// **A copy that may have crossed the final is never charged.** What shows
/// the sender had processed the final before the copy left:
/// - an INVITE: the sender's own ACK of that final, sent before the copy (as
///   [`NoCancelAfterFinal`](crate::rules::cancel::NoCancelAfterFinal) reads
///   it). Any copy before that ACK is compliant;
/// - any other request, which no ACK closes, and only on a stream recorded at
///   the sender's own socket
///   ([`Observation::recorded_at`](crate::wire::Observation::recorded_at)),
///   the one vantage that witnesses the final reaching it: a fresh request of
///   the sender's own on the Call-ID, on another branch and not an ACK, sent
///   between the final and the copy; or T1 elapsed between the final reaching
///   the sender and the copy leaving. A copy inside T1 with no such request is
///   undecidable: it may have crossed the final in flight or in the sender's
///   receive queue. Elsewhere (a capture's tap, the peer's socket) the final
///   seen may never have reached the sender, and the copy is undecidable.
///
/// A copy the sender took from another hop before passing it on is
/// undecidable: a hop is not a UAC.
///
/// Charges the sender. One finding per request: its first violating copy,
/// else its first undecidable one, else its first copy after the final.
pub struct RequestCopyAfterFinal;

impl Obligation for RequestCopyAfterFinal {
    fn eval(&self, wire: &WireView<'_>) -> Vec<Finding> {
        let seen = Reading::of(wire.msgs);
        let acks = UacReading::of(wire.msgs);
        let mut out = Vec::new();
        for (txn, sends) in &seen.sends {
            let Some(&final_mi) = seen.finals.get(txn) else { continue };
            let copies: Vec<usize> = sends.iter().copied().filter(|mi| *mi > final_mi).collect();
            let Some(&first_copy) = copies.first() else { continue };
            let decisions = copies
                .iter()
                .map(|&copy| (copy, seen.decide(txn, &acks, sends[0], final_mi, copy, wire)));
            let decisions: Vec<(usize, Decision)> = decisions.collect();
            let (anchor, decision) = decisions
                .iter()
                .find(|(_, d)| matches!(d, Decision::Violated(_)))
                .or_else(|| decisions.iter().find(|(_, d)| matches!(d, Decision::Undecidable(_))))
                .cloned()
                .unwrap_or((first_copy, Decision::Compliant));
            out.push(Finding {
                rule: RuleId::RequestCopyAfterFinal,
                emitter: txn.uac.to_string(),
                taker: wire.msgs[anchor].dst.clone(),
                cseq: txn.cseq,
                relayed: false,
                anchor,
                decision,
            });
        }
        out.sort_by_key(|f| f.anchor);
        out
    }
}

/// One request as its sender named it: who sent it over which hop, the call,
/// the top-Via branch, the CSeq number and the method, ASCII-uppercased.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Txn<'a> {
    uac: &'a str,
    hop: usize,
    call: &'a str,
    branch: BranchName<'a>,
    cseq: u32,
    method: String,
}

/// A request as a hop that took it would pass it on: the Call-ID, CSeq
/// number, method and From tag a forwarded copy keeps.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Carried<'a> {
    call: &'a str,
    cseq: u32,
    method: String,
    from_tag: Option<&'a str>,
}

/// What one view says about each request copy and the final it met.
#[derive(Default)]
struct Reading<'a> {
    /// Every send of each request but ACK and CANCEL, in view order.
    sends: BTreeMap<Txn<'a>, Vec<usize>>,
    /// The first final the sender took for each request.
    finals: BTreeMap<Txn<'a>, usize>,
    /// (taker, request) → the first message the taker took carrying it.
    taken: BTreeMap<(&'a str, Carried<'a>), usize>,
    /// (sender, Call-ID) → each fresh request it sent, with its branch: no
    /// repeat and no ACK.
    fresh: BTreeMap<(&'a str, &'a str), Vec<(usize, BranchName<'a>)>>,
}

impl<'a> Reading<'a> {
    fn of(msgs: &'a [Msg]) -> Self {
        let sides = Sides::of(msgs);
        let mut seen = Reading::default();
        for (mi, msg) in msgs.iter().enumerate() {
            let Some(branch) = msg.via_branch.as_deref().filter(|b| !b.is_empty()) else {
                continue;
            };
            let branch = BranchName(branch);
            match &msg.kind {
                Kind::Response { status } if *status >= 200 => {
                    let txn = Txn::of(sides.uac(msg), msg, branch, &msg.cseq_method);
                    seen.finals.entry(txn).or_insert(mi);
                }
                Kind::Response { .. } => {}
                Kind::Request { method } => seen.absorb_request(mi, msg, branch, method),
            }
        }
        seen
    }

    fn absorb_request(&mut self, mi: usize, msg: &'a Msg, branch: BranchName<'a>, method: &str) {
        let upper = method.to_ascii_uppercase();
        let carried = Carried {
            call: msg.call_id.as_str(),
            cseq: msg.cseq,
            method: upper.clone(),
            from_tag: msg.from_tag.as_deref(),
        };
        self.taken.entry((msg.dst.as_str(), carried)).or_insert(mi);
        if upper != "ACK" && !msg.repeat {
            let key = (msg.src.as_str(), msg.call_id.as_str());
            self.fresh.entry(key).or_default().push((mi, branch));
        }
        if upper != "ACK" && upper != "CANCEL" {
            let txn = Txn::of(msg.src.as_str(), msg, branch, method);
            self.sends.entry(txn).or_default().push(mi);
        }
    }

    /// Whether the sender passed on a request it took: one carrying the
    /// copy's Call-ID, CSeq, method and From tag reached it before `copy`.
    fn passed_on(&self, txn: &Txn<'a>, copy: usize, msgs: &'a [Msg]) -> bool {
        let carried = Carried {
            call: txn.call,
            cseq: txn.cseq,
            method: txn.method.clone(),
            from_tag: msgs[copy].from_tag.as_deref(),
        };
        self.taken.get(&(txn.uac, carried)).is_some_and(|took| *took < copy)
    }

    /// A fresh request the sender sent on the Call-ID, on another branch,
    /// between the final and the copy.
    fn later_request(&self, txn: &Txn<'a>, final_mi: usize, copy: usize) -> Option<usize> {
        self.fresh
            .get(&(txn.uac, txn.call))?
            .iter()
            .find(|(mi, branch)| *mi > final_mi && *mi < copy && *branch != txn.branch)
            .map(|(mi, _)| *mi)
    }

    /// The verdict on one copy that left after the final.
    fn decide(
        &self,
        txn: &Txn<'a>,
        acks: &UacReading<'a>,
        first: usize,
        final_mi: usize,
        copy: usize,
        wire: &WireView<'a>,
    ) -> Decision {
        if self.passed_on(txn, copy, wire.msgs) {
            return Decision::Undecidable(
                "the endpoint passed the request on (a hop is not a UAC)",
            );
        }
        let (fin, at) = (&wire.msgs[final_mi], wire.msgs[copy].at_us);
        let processed = if txn.method == "INVITE" {
            let key = UacKey { emitter: txn.uac, call_id: txn.call, branch: txn.branch };
            match acks.acked_final(&key, first, copy) {
                Some((_, ack)) => ("its ACK of the final", Some(ack.msg)),
                None => return Decision::Compliant,
            }
        } else if !wire.obs.recorded_at(txn.uac) {
            return Decision::Undecidable(
                "the vantage is not the sender's own socket: receipt of the final not witnessed",
            );
        } else if let Some(later) = self.later_request(txn, final_mi, copy) {
            ("a later request of its own", Some(later))
        } else if at.saturating_sub(fin.at_us) >= T1_US {
            ("T1 elapsed", None)
        } else {
            return Decision::Undecidable(
                "the copy left within T1 of the final: it may have crossed it",
            );
        };
        let copied = &wire.msgs[copy];
        Decision::Violated(Evidence::RequestCopiedAfterFinal(RequestCopiedAfterFinal {
            request_copy_msg: copy,
            request_copy_hop: copied.hop,
            request_copy_ts_us: at,
            copied_method: txn.method.clone(),
            copied_first_ts_us: wire.msgs[first].at_us,
            taken_final_msg: final_mi,
            taken_final_ts_us: fin.at_us,
            taken_final_status: fin.status().unwrap_or_default(),
            processed_by: processed.0.to_string(),
            processed_msg: processed.1,
            copied_since_final_us: at.saturating_sub(fin.at_us),
        }))
    }
}

impl<'a> Txn<'a> {
    fn of(uac: &'a str, msg: &'a Msg, branch: BranchName<'a>, method: &str) -> Self {
        Txn {
            uac,
            hop: msg.hop,
            call: msg.call_id.as_str(),
            branch,
            cseq: msg.cseq,
            method: method.to_ascii_uppercase(),
        }
    }
}

#[cfg(test)]
mod tests;
