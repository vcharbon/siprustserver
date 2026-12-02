//! The predicate of `W-stall-cseq` (ADR-0055 §11): the stalled primary sends
//! requests on a dialog its backup never learns of; the copy that serves the
//! call after the kill sends its own at those CSeqs, each closed by the 481
//! the dialog's peer answers.

use sip_message::Method;
use sip_net_testkit::CaptureIndex;

/// The requests a CSeq re-use is not judged on: an ACK and a CANCEL carry
/// their INVITE's CSeq number.
const NOT_REUSED: [Method; 2] = [Method::Ack, Method::Cancel];

/// Whether the request at index `i` of `capture` shares the Call-ID and CSeq
/// number of a request under another top-Via branch captured after `opened_at`
/// and before it (its own upstream hop included), and a 481 to it follows.
///
/// It keys no direction, dialog, leg or hop and tells no re-use from a skip: the
/// 481 is the guard, since the peer holds no dialog for that request and its
/// CSeq order is moot. The 481 needs no branch: the stalled request is on a
/// dialog the peer holds and draws none. The upstream hop of a proxied request
/// has no earlier match, so its finding is left to the rows after it.
pub(super) fn reuses_a_stall_cseq(i: usize, capture: &CaptureIndex, opened_at: u64) -> bool {
    let Some(key) = capture.message(i).and_then(|m| m.request_txn(&NOT_REUSED)) else {
        return false;
    };
    let sent_during_the_stall =
        capture.before(i).filter(|(_, e, _)| e.seq > opened_at).any(|(_, _, m)| {
            m.request_txn(&NOT_REUSED).is_some_and(|other| {
                other.call_id == key.call_id && other.cseq == key.cseq && other.branch != key.branch
            })
        });
    let refused = capture.after(i).any(|(_, _, m)| {
        m.status() == Some(481)
            && m.call_id == key.call_id
            && m.cseq == key.cseq
            && m.cseq_method == key.method
    });
    sent_during_the_stall && refused
}

#[cfg(test)]
mod tests {
    use sip_net_testkit::RecordedSipEntry;

    use super::*;

    fn entry(seq: u64, raw: String) -> RecordedSipEntry {
        RecordedSipEntry {
            seq,
            from: "127.0.0.1:5080".parse().unwrap(),
            to: "127.0.0.1:5070".parse().unwrap(),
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

    fn request(method: &str, cseq: u32, branch: &str) -> String {
        format!(
            "{method} sip:b@x SIP/2.0\r\nContact: <sip:fixture@192.0.2.99>\r\nVia: SIP/2.0/UDP 127.0.0.1:5080;branch={branch}\r\n\
             From: <sip:a@x>;tag=a\r\nTo: <sip:b@x>;tag=b\r\nCall-ID: c1\r\n\
             CSeq: {cseq} {method}\r\nContent-Length: 0\r\n\r\n"
        )
    }

    fn response(status: u16, method: &str, cseq: u32, branch: &str) -> String {
        format!(
            "SIP/2.0 {status} Whatever\r\nContact: <sip:fixture@192.0.2.98>\r\nVia: SIP/2.0/UDP 127.0.0.1:5080;branch={branch}\r\n\
             From: <sip:a@x>;tag=a\r\nTo: <sip:b@x>;tag=b\r\nCall-ID: c1\r\n\
             CSeq: {cseq} {method}\r\nContent-Length: 0\r\n\r\n"
        )
    }

    #[test]
    fn a_cseq_the_stalled_primary_sent_drawing_a_481_is_declared() {
        let capture = CaptureIndex::new(vec![
            entry(5, request("BYE", 4, "z9hG4bK-dead")),
            entry(6, request("BYE", 4, "z9hG4bK-copy")),
            entry(7, response(481, "BYE", 4, "z9hG4bK-copy")),
        ]);
        assert!(reuses_a_stall_cseq(1, &capture, 4));
    }

    #[test]
    fn a_reuse_without_its_481_keeps_the_finding() {
        let capture = CaptureIndex::new(vec![
            entry(5, request("BYE", 4, "z9hG4bK-dead")),
            entry(6, request("BYE", 4, "z9hG4bK-copy")),
            entry(7, response(200, "BYE", 4, "z9hG4bK-copy")),
        ]);
        assert!(!reuses_a_stall_cseq(1, &capture, 4));
    }

    #[test]
    fn a_cseq_sent_before_the_stall_keeps_the_finding() {
        let capture = CaptureIndex::new(vec![
            entry(3, request("BYE", 4, "z9hG4bK-dead")),
            entry(6, request("BYE", 4, "z9hG4bK-copy")),
            entry(7, response(481, "BYE", 4, "z9hG4bK-copy")),
        ]);
        assert!(!reuses_a_stall_cseq(1, &capture, 4));
    }

    #[test]
    fn a_proxied_request_matches_its_own_upstream_hop() {
        let capture = CaptureIndex::new(vec![
            entry(6, request("BYE", 4, "z9hG4bK-copy")),
            entry(7, request("BYE", 4, "z9hG4bK-proxy")),
            entry(8, response(481, "BYE", 4, "z9hG4bK-proxy")),
        ]);
        assert!(!reuses_a_stall_cseq(0, &capture, 4));
        assert!(reuses_a_stall_cseq(1, &capture, 4));
    }
}
