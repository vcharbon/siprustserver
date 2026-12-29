//! What a worker that outlives the incident owes a party promised nothing (ADR-0089 §4):
//! the final of each request it took. How the call goes on is not judged, only that
//! nothing is left behind (R3).

use std::collections::HashSet;

use sip_message::Method;
use sip_net_testkit::{CaptureIndex, Captured};

use super::parties;
use crate::cluster::Cluster;

/// The first request of a party that a worker of `cluster` took past `struck_ms` and
/// that drew no final, as the capture shows it.
pub(super) fn left_unanswered(cluster: &Cluster, struck_ms: u64) -> Option<String> {
    let capture = CaptureIndex::new(cluster.fh.sip_entries());
    left_in(&capture, &cluster.fh.worker_link_lanes(), struck_ms)
}

/// [`left_unanswered`] in `capture`, `workers` being the lanes of their links.
fn left_in(capture: &CaptureIndex, workers: &HashSet<String>, struck_ms: u64) -> Option<String> {
    let same = |one: &Captured, other: &Captured| {
        (&one.call_id, &one.from_tag, one.cseq, &one.cseq_method)
            == (&other.call_id, &other.from_tag, other.cseq, &other.cseq_method)
    };
    parties::addresses().into_iter().find_map(|(party, at)| {
        let mut asked = capture.iter().filter(|(_, e, m)| {
            e.from == at && m.method().is_some_and(|method| *method != Method::Ack)
        });
        let (_, _, left) = asked.find(|(_, _, request)| {
            let taken = capture.iter().any(|(_, e, m)| {
                let on_a_link = e.to_lane.as_deref().is_some_and(|lane| workers.contains(lane));
                on_a_link
                    && e.received_ms > Some(struck_ms)
                    && m.method().is_some()
                    && same(m, request)
            });
            let answered = capture.iter().any(|(_, e, m)| {
                e.to == at && m.status().is_some_and(|status| status >= 200) && same(m, request)
            });
            taken && !answered
        })?;
        Some(format!("R3: a worker took a {} of {party} and never answered it", left.cseq_method))
    })
}

#[cfg(test)]
mod tests {
    use sip_net_testkit::RecordedSipEntry;

    use super::super::parties::ALICE;
    use super::*;

    const WORKER: &str = "127.0.0.1:5091#tcp-5060";
    const PROXY: &str = "127.0.0.1:5080#tcp-5060";

    fn entry(first: &str, from: &str, lane: Option<&str>, at_ms: u64) -> RecordedSipEntry {
        let to = lane.unwrap_or(ALICE).split('#').next().unwrap();
        let raw = format!(
            "{first}\r\nMax-Forwards: 70\r\nVia: SIP/2.0/TCP {ALICE};branch=z9hG4bK-1\r\n\
             From: <sip:alice@x>;tag=a\r\nTo: <sip:bob@x>;tag=b\r\nCall-ID: c1\r\n\
             CSeq: 2 BYE\r\nContent-Length: 0\r\n\r\n"
        );
        RecordedSipEntry {
            seq: at_ms,
            from: from.parse().unwrap(),
            to: to.parse().unwrap(),
            raw: raw.into_bytes(),
            sent_ms: at_ms,
            received_ms: Some(at_ms),
            delivered: true,
            recv_note: None,
            reemit: None,
            from_lane: None,
            to_lane: lane.map(str::to_string),
        }
    }

    /// Alice's BYE, that came on `lane` at `at_ms`, answered `answer`: whether it is left,
    /// the incident being at 100 ms.
    fn is_left(lane: &str, at_ms: u64, answer: Option<&str>) -> bool {
        const BYE: &str = "BYE sip:bob@x SIP/2.0";
        const OUTSIDE: &str = "127.0.0.1:5060";
        let mut entries = vec![
            entry(BYE, ALICE, Some(OUTSIDE), at_ms),
            entry(BYE, "127.0.0.1:5080", Some(lane), at_ms),
        ];
        entries.extend(answer.map(|answer| entry(answer, OUTSIDE, None, at_ms + 1)));
        let workers = HashSet::from([WORKER.to_string()]);
        left_in(&CaptureIndex::new(entries), &workers, 100).is_some()
    }

    #[test]
    fn a_request_a_worker_took_past_the_incident_is_owed_a_final() {
        assert!(is_left(WORKER, 101, None));
        assert!(is_left(WORKER, 101, Some("SIP/2.0 100 Trying")));
        assert!(!is_left(WORKER, 101, Some("SIP/2.0 481 Gone")));
        assert!(!is_left(WORKER, 100, None), "the lost worker may have taken it");
        assert!(!is_left(PROXY, 101, None), "handed back to the proxy");
    }
}
