//! The predicate of `W-off-possibly-confirmed-bye` (ADR-0055 §11): a copy
//! refuses a caller on evidence of a leg it never dialled (§4), holds her
//! dialog possibly confirmed, since the dead primary may have answered her,
//! and BYEs it at 64·T1.

use std::net::SocketAddr;

use sip_message::Method;
use sip_net_testkit::{CaptureIndex, Captured};

use super::writer::{first_sender, request_writer};

/// Whether the entry at index `i` of `capture` is a BYE whose writer had
/// refused the INVITE that opened its dialog, one the BYE's target sent and
/// another node had served before that refusal.
pub(super) fn of_a_dialog_another_node_served(i: usize, capture: &CaptureIndex) -> bool {
    let Some(bye) = capture.message(i).filter(|m| m.method() == Some(&Method::Bye)) else {
        return false;
    };
    let node = request_writer(i, capture);
    let answers = |m: &Captured| {
        m.status().is_some()
            && m.cseq_method == Method::Invite
            && m.call_id == bye.call_id
            && m.from_tag == bye.to_tag
    };
    let refusal = capture.before(i).find(|(j, _, m)| {
        answers(m) && m.status() >= Some(300) && response_writer(*j, m, capture) == node
    });
    let Some((refused_at, _, refusal)) = refusal else { return false };
    capture.before(refused_at).any(|(j, _, m)| {
        answers(m) && m.cseq == refusal.cseq && response_writer(j, m, capture) != node
    })
}

/// The node that wrote the response `message`, at index `i` of `capture`.
fn response_writer(i: usize, message: &Captured, capture: &CaptureIndex) -> Option<SocketAddr> {
    first_sender(i, capture, |_, m| {
        m.status() == message.status()
            && m.call_id == message.call_id
            && m.cseq == message.cseq
            && m.cseq_method == message.cseq_method
            && m.to_tag == message.to_tag
    })
}

#[cfg(test)]
mod tests {
    use super::super::trace::{Trace, COPY, DEAD};
    use super::*;

    /// Whether each hop of the BYE `node` writes after `answers`, each a node
    /// and the status it answers the caller's INVITE with, is declared.
    fn declared(answers: &[(&str, u16)], node: &str) -> [bool; 2] {
        let mut trace = Trace::default();
        for (node, status) in answers {
            trace.answer(node, *status);
        }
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
    fn a_bye_of_a_plain_early_dialog_keeps_the_finding() {
        assert_eq!(declared(&[(COPY, 100), (COPY, 183), (COPY, 503)], COPY), [false, false]);
        assert_eq!(declared(&[(DEAD, 183), (COPY, 183)], COPY), [false, false], "not refused");
        assert_eq!(declared(&[(DEAD, 183), (DEAD, 503)], COPY), [false, false], "by another");
    }

    #[test]
    fn a_node_answering_after_the_refusal_alone_keeps_the_finding() {
        assert_eq!(declared(&[(COPY, 183), (COPY, 503), (DEAD, 183)], COPY), [false, false]);
    }
}
