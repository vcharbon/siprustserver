//! The gap in a dialog's CSeqs that a request lost with its connection leaves
//! (ADR-0089 §2). Over UDP its sender repeats it; over a connection it is sent
//! once (RFC 3261 §17.1.2.2), so the next request of the dialog skips it, as a
//! UAS must take (§12.2.2). The failover audit records it as explained by
//! [`PROMISE`], never gating, when the capture holds the missing request: sent on
//! a link, and taken by nobody.

use sip_message::Method;
use sip_net_testkit::{CaptureIndex, Captured};

use crate::harness::connections::is_link_lane;
use crate::harness::RULE_CSEQ_IN_DIALOG_ORDER;

/// The promise that explains it, as the report names it.
pub(super) const PROMISE: &str = "ADR-0089 §2 (a request lost with its connection)";

/// Whether the finding of `rule` whose offending message is the 1-based
/// `offending` index into `capture` is a request that skips one CSeq of its
/// dialog, the request of that CSeq being lost on a link in `whole`, the capture
/// at every node.
pub(super) fn explained(
    rule: &str,
    offending: Option<usize>,
    capture: &CaptureIndex,
    whole: &CaptureIndex,
) -> bool {
    let i = offending.and_then(|i| i.checked_sub(1));
    rule == RULE_CSEQ_IN_DIALOG_ORDER && i.is_some_and(|i| skips_a_lost_one(i, capture, whole))
}

fn skips_a_lost_one(i: usize, capture: &CaptureIndex, whole: &CaptureIndex) -> bool {
    let (Some(entry), Some(next)) = (capture.entry(i), capture.message(i)) else { return false };
    let of_its_sender = |m: &Captured| {
        m.method().is_some_and(|method| *method != Method::Ack && *method != Method::Cancel)
            && (&m.call_id, &m.from_tag) == (&next.call_id, &next.from_tag)
    };
    let had = capture.before(i).filter(|(_, e, m)| e.to == entry.to && of_its_sender(m));
    let highest = had.map(|(_, _, m)| m.cseq).max().unwrap_or(0);
    let is_lost = |cseq: u32| {
        whole.iter().any(|(_, e, m)| {
            let on_a_link = e.from_lane.as_deref().is_some_and(is_link_lane);
            on_a_link && !e.delivered && m.cseq == cseq && of_its_sender(m)
        })
    };
    next.method().is_some() && highest + 2 == next.cseq && is_lost(highest + 1)
}

#[cfg(test)]
mod tests {
    use sip_net_testkit::RecordedSipEntry;

    use super::*;

    const BOB: &str = "127.0.0.1:5070";
    const LINK: Option<&str> = Some("127.0.0.1:5091#tcp-5060");

    fn request(seq: u64, cseq: u32, to: &str, lane: Option<&str>) -> RecordedSipEntry {
        let raw = format!(
            "INFO sip:bob@x SIP/2.0\r\nMax-Forwards: 70\r\n\
             Via: SIP/2.0/TCP 127.0.0.1:5091;branch=z9hG4bK-{cseq}\r\n\
             From: <sip:alice@x>;tag=a\r\nTo: <sip:bob@x>;tag=b\r\nCall-ID: c1\r\n\
             CSeq: {cseq} INFO\r\nContent-Length: 0\r\n\r\n"
        );
        RecordedSipEntry {
            seq,
            from: "127.0.0.1:5091".parse().unwrap(),
            to: to.parse().unwrap(),
            raw: raw.into_bytes(),
            sent_ms: seq,
            received_ms: None,
            delivered: lane.is_none(),
            recv_note: None,
            reemit: None,
            from_lane: lane.map(str::to_string),
            to_lane: None,
        }
    }

    /// Bob takes the requests of CSeqs 2 and `then`, the one of `lost` leaving on
    /// `lane` between them.
    fn is_explained(lost: u32, lane: Option<&str>, then: u32) -> bool {
        let seen = [request(1, 2, BOB, None), request(3, then, BOB, None)];
        let [first, last] = seen.clone();
        let whole = [first, request(2, lost, "127.0.0.1:5080", lane), last];
        let index = |entries: &[RecordedSipEntry]| CaptureIndex::new(entries.to_vec());
        explained(RULE_CSEQ_IN_DIALOG_ORDER, Some(2), &index(&seen), &index(&whole))
    }

    #[test]
    fn a_gap_is_explained_by_the_one_request_lost_in_it() {
        assert!(is_explained(3, LINK, 4));
        assert!(!is_explained(3, None, 4), "a request somebody took");
        assert!(!is_explained(3, Some("127.0.0.1:5091"), 4), "lost over datagrams: sent again");
        let of_a_pair = Some("127.0.0.1:5091#proxy-a");
        assert!(!is_explained(3, of_a_pair, 4), "a proxy that shares its address");
        assert!(!is_explained(3, LINK, 5), "two are missing");
        assert!(!is_explained(1, LINK, 4), "another is");
        assert!(!is_explained(3, LINK, 1), "an order no loss makes");
    }
}
