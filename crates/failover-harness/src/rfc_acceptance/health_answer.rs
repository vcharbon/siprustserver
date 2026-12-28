//! The answer to a copy of a health probe. A worker holds no transaction for an
//! out-of-dialog OPTIONS (ADR-0050 §2): it answers each copy with its health at
//! that instant, so two answers to one probe may differ. The failover audit records it as
//! explained by [`PROMISE`], never gating.

use sip_message::parser::custom::CustomParser;
use sip_message::worker_report::readiness;
use sip_message::{Method, SipMessage, SipParser};
use sip_net_testkit::CaptureIndex;

/// The audit rule two copies of one message that differ meet.
const RULE_SAME_COPY: &str = "rung-byte-identical";

/// The promise that explains it, as the report names it.
pub(super) const PROMISE: &str = "ADR-0050 §2 (a worker's health as it answers)";

/// Whether the finding of `rule` whose offending message is the 1-based
/// `offending` index into `capture` is a worker's answer to a health probe: a
/// response to an OPTIONS that states its readiness.
pub(super) fn explained(rule: &str, offending: Option<usize>, capture: &CaptureIndex) -> bool {
    let i = offending.and_then(|i| i.checked_sub(1));
    rule == RULE_SAME_COPY && i.is_some_and(|i| states_a_workers_health(i, capture))
}

fn states_a_workers_health(i: usize, capture: &CaptureIndex) -> bool {
    let Some(entry) = capture.entry(i) else { return false };
    match CustomParser::new().parse(&entry.raw) {
        Ok(SipMessage::Response(answer)) => {
            answer.cseq().method() == Method::Options && readiness(&answer).is_some()
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use sip_net_testkit::RecordedSipEntry;

    use super::*;

    fn capture_of(method: &str, health: &str) -> CaptureIndex {
        let raw = format!(
            "SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP 127.0.0.1:5099;branch=z9hG4bK-p\r\n\
             From: <sip:proxy@x>;tag=p\r\nTo: <sip:w@x>;tag=w\r\nCall-ID: p1\r\n\
             CSeq: 1 {method}\r\n{health}Content-Length: 0\r\n\r\n"
        );
        CaptureIndex::new(vec![RecordedSipEntry {
            seq: 1,
            from: "127.0.0.1:5091".parse().unwrap(),
            to: "127.0.0.1:5099".parse().unwrap(),
            raw: raw.into_bytes(),
            sent_ms: 1,
            received_ms: None,
            delivered: true,
            recv_note: None,
            reemit: None,
            from_lane: None,
            to_lane: None,
        }])
    }

    #[test]
    fn a_health_answer_alone_may_differ_from_its_copy() {
        let states = "X-Readiness: new=refuse; cause=overload\r\n";
        let judged = |rule, method, health| explained(rule, Some(1), &capture_of(method, health));
        assert!(judged(RULE_SAME_COPY, "OPTIONS", states));
        assert!(!judged(RULE_SAME_COPY, "OPTIONS", ""), "a keepalive's answer states no readiness");
        assert!(!judged(RULE_SAME_COPY, "INVITE", states));
        assert!(!judged("ack-preserves-invite-route", "OPTIONS", states));
    }
}
