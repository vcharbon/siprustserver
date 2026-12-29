//! The predicate of `W-off-possibly-confirmed-bye` (ADR-0055 §11): a copy
//! refuses a caller on evidence of a leg it never dialled (§4), holds her
//! dialog possibly confirmed, since the dead primary may have answered her,
//! and BYEs it at 64·T1. The primary that takes the call back meanwhile holds
//! her in its place, and sends that BYE.

use std::time::Duration;

use scenario_harness::rfc_timers::SIXTY_FOUR_T1;
use sip_message::Method;
use sip_net_testkit::{CaptureIndex, Captured};

use super::writer::response_writer;

/// Whether the entry at index `i` of `capture` is a BYE of a dialog whose
/// INVITE, sent by the BYE's target, a node had refused 64·T1 before it or
/// more, another node than that one having served it before.
pub(super) fn of_a_dialog_another_node_served(i: usize, capture: &CaptureIndex) -> bool {
    let (Some(entry), Some(bye)) = (capture.entry(i), capture.message(i)) else { return false };
    if bye.method() != Some(&Method::Bye) {
        return false;
    }
    let answers = |m: &Captured| {
        m.status().is_some()
            && m.cseq_method == Method::Invite
            && m.call_id == bye.call_id
            && m.from_tag == bye.to_tag
    };
    capture.before(i).filter(|(_, _, m)| answers(m) && m.status() >= Some(300)).any(
        |(refused_at, first_hop, refusal)| {
            let refuser = response_writer(refused_at, refusal, capture);
            let held_ms = entry.sent_ms.saturating_sub(first_hop.sent_ms);
            Duration::from_millis(held_ms) >= SIXTY_FOUR_T1
                && capture.before(refused_at).any(|(j, _, m)| {
                    answers(m)
                        && m.cseq == refusal.cseq
                        && response_writer(j, m, capture) != refuser
                })
        },
    )
}

#[cfg(test)]
mod tests {
    use super::super::trace::{Trace, COPY, DEAD};
    use super::*;

    /// Whether each hop of the BYE `node` writes 64·T1 after `answers`, each a
    /// node and the status it answers the caller's INVITE with, is declared.
    fn declared(answers: &[(&str, u16)], node: &str) -> [bool; 2] {
        declared_after(SIXTY_FOUR_T1, answers, node)
    }

    /// [`declared`], the BYE `wait` after the last answer.
    fn declared_after(wait: Duration, answers: &[(&str, u16)], node: &str) -> [bool; 2] {
        let mut trace = Trace::default();
        for (node, status) in answers {
            trace.answer(node, *status);
        }
        trace.pass(wait);
        let bye = trace.request(node, "BYE", 2, "");
        let capture = trace.index();
        bye.map(|i| of_a_dialog_another_node_served(i, &capture))
    }

    #[test]
    fn a_copys_bye_of_a_dialog_it_refused_after_the_dead_owner_served_it_is_declared() {
        assert_eq!(declared(&[(DEAD, 183), (COPY, 183), (COPY, 503)], COPY), [true, true]);
        assert_eq!(declared(&[(DEAD, 100), (COPY, 503)], COPY), [true, true]);
    }

    #[test]
    fn the_bye_of_the_primary_that_took_the_hold_back_is_declared() {
        assert_eq!(declared(&[(DEAD, 100), (COPY, 503)], DEAD), [true, true]);
    }

    #[test]
    fn a_bye_of_a_plain_early_dialog_keeps_the_finding() {
        assert_eq!(declared(&[(COPY, 100), (COPY, 183), (COPY, 503)], COPY), [false, false]);
        assert_eq!(declared(&[(DEAD, 183), (COPY, 183)], COPY), [false, false], "not refused");
        assert_eq!(declared(&[(DEAD, 183), (DEAD, 503)], COPY), [false, false], "by another");
    }

    #[test]
    fn a_bye_sooner_than_64_t1_after_the_refusal_keeps_the_finding() {
        for wait in [Duration::ZERO, SIXTY_FOUR_T1 - Duration::from_secs(1)] {
            let relayed = [(DEAD, 100), (COPY, 180), (COPY, 486)];
            assert_eq!(declared_after(wait, &relayed, COPY), [false, false], "{wait:?} after it");
        }
    }

    #[test]
    fn a_node_answering_after_the_refusal_alone_keeps_the_finding() {
        assert_eq!(declared(&[(COPY, 183), (COPY, 503), (DEAD, 183)], COPY), [false, false]);
    }
}
