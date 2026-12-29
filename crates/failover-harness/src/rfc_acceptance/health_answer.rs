//! The answer to a copy of a health probe. A worker holds no transaction for an
//! out-of-dialog OPTIONS (ADR-0050 §2): it answers each copy with its health at
//! that instant, so two answers to one probe may differ. The failover audit records it as
//! explained by [`PROMISE`], never gating.

use sip_message::parser::custom::CustomParser;
use sip_message::sniff::{equal_except, Except};
use sip_message::worker_report::{readiness, X_INCARNATION, X_OVERLOAD, X_READINESS};
use sip_message::{Method, SipMessage, SipParser};
use sip_net_testkit::CaptureIndex;

/// The audit rule two copies of one message that differ meet.
const RULE_SAME_COPY: &str = "rung-byte-identical";

/// The promise that explains it, as the report names it.
pub(super) const PROMISE: &str = "ADR-0050 §2 (a worker's health as it answers)";

/// Whether the finding of `rule` whose offending message is the 1-based
/// `offending` index into `capture` is a worker's answer to a health probe, a
/// response to an OPTIONS that states its readiness, when all those of its
/// transaction are equal but for what the worker states about itself.
pub(super) fn explained(rule: &str, offending: Option<usize>, capture: &CaptureIndex) -> bool {
    let i = offending.and_then(|i| i.checked_sub(1));
    rule == RULE_SAME_COPY && i.is_some_and(|i| states_a_workers_health(i, capture))
}

fn states_a_workers_health(i: usize, capture: &CaptureIndex) -> bool {
    let answer = |i: usize| {
        let message = CustomParser::built().parse(&capture.entry(i)?.raw).ok()?;
        let SipMessage::Response(answer) = message else { return None };
        let of_a_probe = answer.cseq().method() == Method::Options && readiness(&answer).is_some();
        of_a_probe.then_some(answer)
    };
    let (Some(entry), Some(copy)) = (capture.entry(i), answer(i)) else { return false };
    let same_transaction = |j: usize| {
        answer(j).is_some_and(|first| {
            first.top_via().branch() == copy.top_via().branch() && first.call_id() == copy.call_id()
        })
    };
    let health = [X_READINESS, X_OVERLOAD, X_INCARNATION].map(Except::Header);
    let mut copies = capture
        .iter()
        .filter(|(j, e, _)| (e.from, e.to) == (entry.from, entry.to) && same_transaction(*j));
    copies.all(|(_, other, _)| equal_except(&other.raw, &entry.raw, &health))
}

#[cfg(test)]
mod tests {
    use sip_net_testkit::RecordedSipEntry;

    use super::*;

    const READY: &str = "X-Readiness: new=accept\r\n";

    fn entry(seq: u64, method: &str, rows: &str) -> RecordedSipEntry {
        let raw = format!(
            "SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP 127.0.0.1:5099;branch=z9hG4bK-p\r\n\
             From: <sip:proxy@x>;tag=p\r\nTo: <sip:w@x>;tag=w\r\nCall-ID: p1\r\n\
             CSeq: 1 {method}\r\n{rows}Content-Length: 0\r\n\r\n"
        );
        RecordedSipEntry {
            seq,
            from: "127.0.0.1:5091".parse().unwrap(),
            to: "127.0.0.1:5099".parse().unwrap(),
            raw: raw.into_bytes(),
            sent_ms: seq,
            received_ms: None,
            delivered: true,
            recv_note: None,
            reemit: None,
            from_lane: None,
            to_lane: None,
        }
    }

    #[test]
    fn a_health_answer_alone_may_differ_from_its_copy() {
        let judged = |rule, method, first: &str, copy: &str| {
            let two = vec![entry(1, method, first), entry(2, method, copy)];
            explained(rule, Some(2), &CaptureIndex::new(two))
        };
        let refusing = "X-Readiness: new=refuse; cause=overload\r\n";
        let other_row = format!("Allow: INVITE\r\n{refusing}");
        assert!(judged(RULE_SAME_COPY, "OPTIONS", READY, refusing));
        assert!(!judged(RULE_SAME_COPY, "OPTIONS", READY, &other_row), "another row differs");
        let three = vec![
            entry(1, "OPTIONS", READY),
            entry(2, "OPTIONS", refusing),
            entry(3, "OPTIONS", &other_row),
        ];
        assert!(!explained(RULE_SAME_COPY, Some(2), &CaptureIndex::new(three)), "a later copy's");
        assert!(!judged(RULE_SAME_COPY, "OPTIONS", "", "Allow: INVITE\r\n"), "no health stated");
        assert!(!judged(RULE_SAME_COPY, "INVITE", READY, refusing));
        assert!(!judged("ack-preserves-invite-route", "OPTIONS", READY, refusing));
    }
}
