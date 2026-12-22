//! The predicate of `W-stale-notify-after-terminated` (ADR-0055 §11): a copy
//! re-runs the transfer the dead primary finished and reports it on the
//! subscription the dead primary's NOTIFY ended (RFC 6665 §4.2.2).

use rfc_rules::rules::ENDING_FINALS;
use sip_message::sniff;
use sip_message::Method;
use sip_net_testkit::{CaptureIndex, Captured, DialogKey, RecordedSipEntry};

use super::writer::{request_writer, RequestId};

/// The audit rule a NOTIFY on an ended subscription meets.
pub(super) const RULE_AFTER_TERMINATED: &str = "no-notify-after-terminated";

/// Whether the entry at index `i` of `capture` is a NOTIFY on a subscription
/// that another node than its writer had ended with a NOTIFY stating
/// `terminated`, and that had not ended for its writer: no NOTIFY of its own
/// stated `terminated` or drew a final ending the subscription.
pub(super) fn on_a_subscription_another_node_ended(i: usize, capture: &CaptureIndex) -> bool {
    let (Some(entry), Some(message)) = (capture.entry(i), capture.message(i)) else { return false };
    let (Some(on), Some(this)) = (subscription(entry, message), RequestId::of(entry, message))
    else {
        return false;
    };
    let node = request_writer(i, capture);
    let mut ended_by_another = false;
    for (j, e, m) in capture.before(i) {
        if subscription(e, m).as_ref() != Some(&on) || this.names(e, m) {
            continue;
        }
        let terminated = states_terminated(e);
        if request_writer(j, capture) != node {
            ended_by_another |= terminated;
        } else if terminated || drew_an_ending_final(m, i, capture) {
            return false;
        }
    }
    ended_by_another
}

/// Whether `notify` drew, before index `i` of `capture`, a final on which its
/// notifier removes the subscription (RFC 6665 §4.2.2).
fn drew_an_ending_final(notify: &Captured, i: usize, capture: &CaptureIndex) -> bool {
    let ends = |r: &Captured| r.status().is_some_and(|s| ENDING_FINALS.contains(&s));
    capture.before(i).any(|(_, _, r)| r.txn.is_some() && r.txn == notify.txn && ends(r))
}

/// The subscription a NOTIFY names: its dialog, Event package and `id` (RFC
/// 6665 §8.2.1). `None` for any other message.
fn subscription(
    entry: &RecordedSipEntry,
    message: &Captured,
) -> Option<(DialogKey, String, Option<String>)> {
    message.method().filter(|m| **m == Method::Notify)?;
    let event = sniff::event(&entry.raw)?;
    let id = event.params().value("id").map(str::to_string);
    Some((message.dialog(), event.token().to_ascii_lowercase(), id))
}

fn states_terminated(entry: &RecordedSipEntry) -> bool {
    sniff::subscription_state(&entry.raw).is_some_and(|state| state.is("terminated"))
}

#[cfg(test)]
mod tests {
    use super::super::trace::{Trace, COPY, DEAD};
    use super::*;

    const ENDED: &str = "terminated;reason=noresource";

    /// The NOTIFY numbered `cseq` `node` writes on the subscription of the
    /// REFER numbered `refer`.
    fn notify(trace: &mut Trace, node: &str, cseq: u32, refer: &str, state: &str) -> [usize; 2] {
        let extra = format!("Event: refer;id={refer}\r\nSubscription-State: {state}\r\n");
        trace.request(node, "NOTIFY", cseq, &extra)
    }

    /// Whether each hop of `last` is declared.
    fn declared(trace: Trace, last: [usize; 2]) -> [bool; 2] {
        let capture = trace.index();
        last.map(|i| on_a_subscription_another_node_ended(i, &capture))
    }

    #[test]
    fn a_copys_notify_after_the_dead_owners_terminated_one_is_declared() {
        for state in [ENDED, "active;expires=60"] {
            let mut trace = Trace::default();
            notify(&mut trace, DEAD, 3, "2", ENDED);
            let copys = notify(&mut trace, COPY, 3, "2", state);
            assert_eq!(declared(trace, copys), [true, true], "at the dead owner's CSeq, {state}");
        }
    }

    #[test]
    fn a_nodes_notify_after_its_own_terminated_one_keeps_the_finding() {
        let mut trace = Trace::default();
        notify(&mut trace, DEAD, 3, "2", ENDED);
        let again = notify(&mut trace, DEAD, 4, "2", ENDED);
        assert_eq!(declared(trace, again), [false, false]);

        let mut trace = Trace::default();
        notify(&mut trace, DEAD, 3, "2", ENDED);
        notify(&mut trace, COPY, 3, "2", ENDED);
        let again = notify(&mut trace, COPY, 4, "2", ENDED);
        assert_eq!(declared(trace, again), [false, false], "the copy ended it too");
    }

    #[test]
    fn a_copys_notify_after_the_481_to_its_own_keeps_the_finding() {
        let mut trace = Trace::default();
        notify(&mut trace, DEAD, 3, "2", ENDED);
        notify(&mut trace, COPY, 4, "2", "active;expires=60");
        trace.peer_answers(COPY, "NOTIFY", 4, 481);
        let again = notify(&mut trace, COPY, 5, "2", ENDED);
        assert_eq!(declared(trace, again), [false, false]);
    }

    #[test]
    fn a_copys_notify_after_a_final_that_ends_nothing_is_declared() {
        let mut trace = Trace::default();
        notify(&mut trace, DEAD, 3, "2", ENDED);
        notify(&mut trace, COPY, 4, "2", "active;expires=60");
        trace.peer_answers(COPY, "NOTIFY", 4, 500);
        let again = notify(&mut trace, COPY, 5, "2", ENDED);
        assert_eq!(declared(trace, again), [true, true]);
    }

    #[test]
    fn the_end_of_another_subscription_keeps_the_finding() {
        let mut trace = Trace::default();
        notify(&mut trace, DEAD, 3, "2", "active;expires=60");
        notify(&mut trace, DEAD, 4, "1", ENDED);
        let copys = notify(&mut trace, COPY, 4, "2", ENDED);
        assert_eq!(declared(trace, copys), [false, false]);
    }
}
