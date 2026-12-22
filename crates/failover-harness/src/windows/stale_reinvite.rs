//! The predicate of `W-stale-resend-reinvite` (ADR-0055 §11): a copy, its
//! record behind the wire, re-INVITEs a party while the dead primary's
//! re-INVITE of her awaits its ACK (RFC 3261 §14.1).

use sip_message::Method;
use sip_net_testkit::{CaptureIndex, Captured};

use super::writer::{request_writer, RequestId};

/// The audit rule a re-INVITE over one in progress meets.
pub(super) const RULE_REINVITE_IN_PROGRESS: &str = "no-re-invite-while-invite-in-progress";

/// Whether the entry at index `i` of `capture` is an INVITE sent while others
/// of its dialog and direction were pending, each written by another node.
pub(super) fn over_another_nodes_pending_one(i: usize, capture: &CaptureIndex) -> bool {
    let (Some(entry), Some(invite)) = (capture.entry(i), capture.message(i)) else { return false };
    let Some(this) = RequestId::of(entry, invite).filter(|_| is_invite(invite)) else {
        return false;
    };
    let node = request_writer(i, capture);
    let mut pending = capture
        .before(i)
        .filter(|(_, _, m)| is_invite(m) && m.dialog() == invite.dialog())
        .filter(|(j, e, m)| !this.names(e, m) && !over(*j, m, i, capture))
        .map(|(j, _, _)| request_writer(j, capture))
        .peekable();
    pending.peek().is_some() && pending.all(|writer| writer != node)
}

fn is_invite(message: &Captured) -> bool {
    message.method() == Some(&Method::Invite)
}

/// Whether `invite`, at index `j` of `capture`, ended before index `i`: its
/// 2xx was ACKed, or it drew a non-2xx final.
fn over(j: usize, invite: &Captured, i: usize, capture: &CaptureIndex) -> bool {
    capture.after(j).take_while(|(k, _, _)| *k < i).any(|(_, _, m)| {
        let acked = m.method() == Some(&Method::Ack)
            && m.cseq == invite.cseq
            && m.dialog() == invite.dialog();
        acked || (m.txn == invite.txn && m.status().is_some_and(|s| s >= 300))
    })
}

#[cfg(test)]
mod tests {
    use super::super::trace::{Trace, COPY, DEAD};
    use super::*;

    fn invite(trace: &mut Trace, node: &str, cseq: u32) -> [usize; 2] {
        trace.request(node, "INVITE", cseq, "")
    }

    /// Whether each hop of `last` is declared.
    fn declared(trace: Trace, last: [usize; 2]) -> [bool; 2] {
        let capture = trace.index();
        last.map(|i| over_another_nodes_pending_one(i, &capture))
    }

    #[test]
    fn a_copys_reinvite_over_the_dead_owners_pending_one_is_declared() {
        for cseq in [3, 4] {
            let mut trace = Trace::default();
            invite(&mut trace, DEAD, 3);
            let copys = invite(&mut trace, COPY, cseq);
            assert_eq!(declared(trace, copys), [true, true], "numbered {cseq}");
        }
    }

    #[test]
    fn a_nodes_reinvite_over_its_own_pending_one_keeps_the_finding() {
        let mut trace = Trace::default();
        invite(&mut trace, DEAD, 3);
        trace.request(DEAD, "ACK", 3, "");
        invite(&mut trace, COPY, 4);
        let second = invite(&mut trace, COPY, 5);
        assert_eq!(declared(trace, second), [false, false], "the dead owner's was over");

        let mut trace = Trace::default();
        invite(&mut trace, DEAD, 3);
        invite(&mut trace, COPY, 4);
        let second = invite(&mut trace, COPY, 5);
        assert_eq!(declared(trace, second), [false, false], "beside the dead owner's");
    }

    #[test]
    fn a_reinvite_over_no_pending_one_is_not_the_windows() {
        let mut trace = Trace::default();
        invite(&mut trace, DEAD, 3);
        trace.request(DEAD, "ACK", 3, "");
        let copys = invite(&mut trace, COPY, 4);
        assert_eq!(declared(trace, copys), [false, false]);
    }
}
