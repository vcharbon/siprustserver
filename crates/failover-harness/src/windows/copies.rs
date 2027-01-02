//! The predicates of the windows two acting copies, or a copy and a dead
//! owner, open (ADR-0055 §11): a CANCEL of an INVITE another owner saw
//! answered, and a non-2xx after another owner's final to the same INVITE.

use std::net::SocketAddr;

use sip_message::Method;
use sip_net_testkit::{CaptureIndex, Captured};

use super::writer::response_writer;

/// The audit rule a caller's unACKed non-2xx INVITE final meets.
pub(super) const RULE_UNACKED_NON_2XX: &str = "unacked-invite-non-2xx-final";

/// The audit rule a BYE outside a confirmed dialog meets.
pub(super) const RULE_EARLY_BYE: &str = "no-bye-outside-or-early-dialog";

/// The audit rule a UAS answering 2xx an INVITE it took a CANCEL for meets.
pub(super) const RULE_NO_200_AFTER_CANCEL: &str = "no-200-after-cancel";

/// The audit rule a response to an INVITE meets that follows, at its taker,
/// another sender's final to it.
pub(super) const RULE_TAKEN_FINAL: &str = "taken-final-ends-invite-txn";

/// Whether the CANCEL at index `i` of `capture` names an INVITE an entry
/// before it, captured at or before `upto`, answered with a final.
pub(super) fn cancels_an_answered_invite(i: usize, capture: &CaptureIndex, upto: u64) -> bool {
    let Some(cancel) = capture.message(i).filter(|m| m.method().is_some()) else { return false };
    let ours = |resp: &Captured| {
        resp.status().is_some_and(|s| s >= 200) && resp.from_tag == cancel.from_tag
    };
    answered_before(capture, i, upto, cancel, None, ours)
}

/// Whether the final at index `i` of `capture` is a non-2xx to an INVITE
/// whose 2xx, sent to the same taker before it, another node wrote, one that
/// had answered the INVITE at or before `opened_at`, the kill, while its own
/// writer sent that taker no 2xx. The dead primary's 2xx may be captured just
/// after the kill it left at.
pub(super) fn non_2xx_after_the_dead_owners_2xx(
    i: usize,
    capture: &CaptureIndex,
    opened_at: u64,
) -> bool {
    let (Some(entry), Some(resp)) = (capture.entry(i), capture.message(i)) else { return false };
    if !is_invite_non_2xx(resp) {
        return false;
    }
    let node = response_writer(i, resp, capture);
    let same_invite = |r: &Captured| {
        r.status().is_some()
            && r.cseq_method == Method::Invite
            && r.cseq == resp.cseq
            && r.call_id == resp.call_id
    };
    let served_at_the_kill = |writer: SocketAddr| {
        capture.before(i).any(|(_, e, r)| e.seq <= opened_at && e.from == writer && same_invite(r))
    };
    let accepters: Vec<SocketAddr> = capture
        .before(i)
        .filter(|(_, e, r)| e.to == entry.to && same_invite(r))
        .filter(|(_, _, r)| r.status().is_some_and(|s| (200..300).contains(&s)))
        .filter_map(|(j, _, r)| response_writer(j, r, capture))
        .collect();
    accepters.iter().all(|writer| Some(*writer) != node)
        && accepters.into_iter().any(served_at_the_kill)
}

/// Whether the response at index `i` of `capture` is a provisional to an
/// INVITE after a final to it sent to the same taker.
pub(super) fn provisional_after_a_final(i: usize, capture: &CaptureIndex) -> bool {
    let (Some(entry), Some(resp)) = (capture.entry(i), capture.message(i)) else { return false };
    let finished = |r: &Captured| r.status().is_some_and(|s| s >= 200);
    resp.status().is_some_and(|s| (101..200).contains(&s))
        && resp.cseq_method == Method::Invite
        && answered_before(capture, i, u64::MAX, resp, Some(entry.to), finished)
}

/// Whether the final at index `i` of `capture` is a non-2xx to an INVITE
/// after another final to it: a 2xx, or a non-2xx of another status.
pub(super) fn non_2xx_after_another_final(i: usize, capture: &CaptureIndex) -> bool {
    let Some(resp) = capture.message(i) else { return false };
    let other = |r: &Captured| r.status().is_some_and(|s| s >= 200) && r.status() != resp.status();
    is_invite_non_2xx(resp) && answered_before(capture, i, u64::MAX, resp, None, other)
}

/// Whether the final at index `i` of `capture` is a second refusal to a caller
/// whose first INVITE of the call a refusal of another status completed at or
/// before `opened_at`, the kill, and who sent a CANCEL of it before `i`. A
/// caller any 2xx answered is none.
pub(super) fn second_refusal_of_a_refused_setup(
    i: usize,
    capture: &CaptureIndex,
    opened_at: u64,
) -> bool {
    let Some(resp) = capture.message(i).filter(|m| is_invite_non_2xx(m)) else { return false };
    let refused = |r: &Captured| is_invite_non_2xx(r) && r.status() != resp.status();
    let accepted = |r: &Captured| r.status().is_some_and(|s| (200..300).contains(&s));
    let of_the_setup = |m: &Captured, method: Method| {
        m.method() == Some(&method)
            && m.to_tag.is_none()
            && m.cseq == resp.cseq
            && m.call_id == resp.call_id
    };
    answered_before(capture, i, opened_at, resp, None, refused)
        && !answered_before(capture, i, u64::MAX, resp, None, accepted)
        && capture.before(i).any(|(_, _, m)| of_the_setup(m, Method::Invite))
        && capture.before(i).any(|(_, _, m)| of_the_setup(m, Method::Cancel))
}

/// Whether the BYE at index `i` of `capture` re-uses the CSeq number of
/// another BYE of its Call-ID captured before it, under another branch: two
/// copies each ended the dialog at one CSeq.
pub(super) fn second_bye_at_one_cseq(i: usize, capture: &CaptureIndex) -> bool {
    let not_judged = [Method::Ack, Method::Cancel];
    let Some(key) = capture.message(i).and_then(|m| m.request_txn(&not_judged)) else {
        return false;
    };
    key.method == Method::Bye
        && capture.before(i).any(|(_, _, m)| {
            m.request_txn(&not_judged).is_some_and(|other| {
                other.method == Method::Bye
                    && other.call_id == key.call_id
                    && other.cseq == key.cseq
                    && other.branch != key.branch
            })
        })
}

/// Whether `resp` is a non-2xx final to an INVITE.
fn is_invite_non_2xx(resp: &Captured) -> bool {
    resp.status().is_some_and(|s| s >= 300) && resp.cseq_method == Method::Invite
}

/// Whether an entry before index `i` of `capture`, captured at or before
/// `upto`, is a response to the INVITE `of` names (its Call-ID and CSeq
/// number), sent to `to` when it is stated, of which `also` holds.
fn answered_before(
    capture: &CaptureIndex,
    i: usize,
    upto: u64,
    of: &Captured,
    to: Option<SocketAddr>,
    also: impl Fn(&Captured) -> bool,
) -> bool {
    capture.before(i).filter(|(_, e, _)| e.seq <= upto && to.is_none_or(|to| e.to == to)).any(
        |(_, _, resp)| {
            resp.status().is_some()
                && resp.cseq_method == Method::Invite
                && resp.cseq == of.cseq
                && resp.call_id == of.call_id
                && also(resp)
        },
    )
}

#[cfg(test)]
mod tests {
    use super::super::trace::{Trace, COPY, DEAD};
    use super::*;

    #[test]
    fn a_copys_non_2xx_after_the_dead_owners_2xx_is_declared() {
        let mut trace = Trace::default();
        let [_, killed_at] = trace.answer(DEAD, 100);
        trace.answer(DEAD, 200);
        let hops = trace.answer(COPY, 487);
        let capture = trace.index();
        let declared =
            hops.map(|i| non_2xx_after_the_dead_owners_2xx(i, &capture, killed_at as u64));
        assert_eq!(declared, [true, true], "its 2xx captured as the kill falls");
    }

    #[test]
    fn a_nodes_non_2xx_after_its_own_2xx_keeps_the_finding() {
        let mut trace = Trace::default();
        let [_, killed_at] = trace.answer(COPY, 100);
        trace.answer(COPY, 200);
        let [_, refused] = trace.answer(COPY, 487);
        assert!(!non_2xx_after_the_dead_owners_2xx(refused, &trace.index(), killed_at as u64));
    }

    #[test]
    fn a_copy_that_repeated_the_dead_owners_2xx_then_refuses_keeps_the_finding() {
        let mut trace = Trace::default();
        trace.answer(DEAD, 100);
        let [_, killed_at] = trace.answer(DEAD, 200);
        trace.answer(COPY, 200);
        let [_, refused] = trace.answer(COPY, 487);
        assert!(!non_2xx_after_the_dead_owners_2xx(refused, &trace.index(), killed_at as u64));
    }

    #[test]
    fn a_node_that_had_not_served_the_invite_at_the_kill_keeps_the_finding() {
        let mut trace = Trace::default();
        let [_, killed_at] = trace.answer(COPY, 100);
        trace.answer(DEAD, 200);
        let [_, refused] = trace.answer(COPY, 487);
        assert!(!non_2xx_after_the_dead_owners_2xx(refused, &trace.index(), killed_at as u64));
    }

    #[test]
    fn a_copys_2xx_then_non_2xx_after_the_dead_owners_provisional_keeps_the_finding() {
        let mut trace = Trace::default();
        let [_, killed_at] = trace.answer(DEAD, 183);
        trace.answer(COPY, 200);
        let [_, refused] = trace.answer(COPY, 487);
        assert!(!non_2xx_after_the_dead_owners_2xx(refused, &trace.index(), killed_at as u64));
    }

    #[test]
    fn a_non_2xx_after_a_2xx_that_never_reached_its_taker_keeps_the_finding() {
        let mut trace = Trace::default();
        let killed_at = trace.answer_to_proxy(DEAD, 200) as u64;
        let [_, refused] = trace.answer(COPY, 487);
        assert!(!non_2xx_after_the_dead_owners_2xx(refused, &trace.index(), killed_at));
    }

    /// The caller's INVITE, its To followed by `to_tag`, and her CANCEL of it.
    fn cancelled(to_tag: &str) -> Trace {
        let mut trace = Trace::default();
        trace.peer_invites(to_tag);
        trace.peer_cancels(to_tag);
        trace
    }

    /// `trace`, then what `answered` adds to it: whether each hop of its last
    /// answer is a second refusal, for a kill at the entry it names.
    fn second_refusal(
        mut trace: Trace,
        answered: impl FnOnce(&mut Trace) -> (usize, [usize; 2]),
    ) -> [bool; 2] {
        let (killed_at, last) = answered(&mut trace);
        let capture = trace.index();
        last.map(|i| second_refusal_of_a_refused_setup(i, &capture, killed_at as u64))
    }

    #[test]
    fn a_copys_refusal_after_the_dead_owners_other_refusal_is_declared() {
        let declared = second_refusal(cancelled(""), |t| {
            let [_, killed_at] = t.answer(DEAD, 487);
            (killed_at, t.answer(COPY, 486))
        });
        assert_eq!(declared, [true, true]);
    }

    #[test]
    fn a_second_refusal_of_a_setup_she_never_cancelled_keeps_the_finding() {
        let mut invited = Trace::default();
        invited.peer_invites("");
        let declared = second_refusal(invited, |t| {
            let [_, killed_at] = t.answer(DEAD, 487);
            (killed_at, t.answer(COPY, 486))
        });
        assert_eq!(declared, [false, false]);
    }

    #[test]
    fn a_cancel_behind_the_second_refusal_keeps_the_finding() {
        let mut invited = Trace::default();
        invited.peer_invites("");
        let declared = second_refusal(invited, |t| {
            let [_, killed_at] = t.answer(DEAD, 487);
            let last = t.answer(COPY, 486);
            t.peer_cancels("");
            (killed_at, last)
        });
        assert_eq!(declared, [false, false]);
    }

    #[test]
    fn a_refusal_or_a_provisional_after_a_2xx_is_no_second_refusal() {
        for last in [180, 486] {
            let declared = second_refusal(cancelled(""), |t| {
                let [_, killed_at] = t.answer(DEAD, 200);
                (killed_at, t.answer(COPY, last))
            });
            assert_eq!(declared, [false, false], "{last}");
        }
    }

    #[test]
    fn a_2xx_or_a_provisional_after_a_refusal_is_no_second_refusal() {
        for last in [180, 200] {
            let declared = second_refusal(cancelled(""), |t| {
                let [_, killed_at] = t.answer(DEAD, 487);
                (killed_at, t.answer(COPY, last))
            });
            assert_eq!(declared, [false, false], "{last}");
        }
    }

    #[test]
    fn a_2xx_between_the_two_refusals_keeps_the_finding() {
        let declared = second_refusal(cancelled(""), |t| {
            let [_, killed_at] = t.answer(DEAD, 487);
            t.answer(COPY, 200);
            (killed_at, t.answer(COPY, 486))
        });
        assert_eq!(declared, [false, false]);
    }

    #[test]
    fn two_refusals_after_the_kill_keep_the_finding() {
        let declared = second_refusal(cancelled(""), |t| {
            let [_, killed_at] = t.answer(DEAD, 180);
            t.answer(COPY, 487);
            (killed_at, t.answer(COPY, 486))
        });
        assert_eq!(declared, [false, false]);
    }

    #[test]
    fn a_second_refusal_of_a_re_invite_keeps_the_finding() {
        let declared = second_refusal(cancelled(";tag=n1"), |t| {
            let [_, killed_at] = t.answer(DEAD, 487);
            (killed_at, t.answer(COPY, 486))
        });
        assert_eq!(declared, [false, false]);
    }
}
