//! The run-level fact the `W-stale-resend` rows read at `off` beside a node's
//! own resend (ADR-0055 §11): a party's repeat of a request (RFC 3261
//! §17.1.1.2, §17.1.2.2) reached a worker other than the one its first copy
//! reached, and that worker then sent a request of the same method on.

use std::collections::HashMap;
use std::net::SocketAddr;

use sip_message::Method;
use sip_net_testkit::{CaptureIndex, RecordedSipEntry, TxnKey};

/// Whether some request no worker sent, ACK and CANCEL aside, was delivered
/// to two of `workers`, the later of which sent a request of its method after
/// the copy it took.
pub(crate) fn relayed_by_another_worker(
    entries: &[RecordedSipEntry],
    workers: &[SocketAddr],
) -> bool {
    let capture = CaptureIndex::new(entries.to_vec());
    let mut first_reached: HashMap<TxnKey, SocketAddr> = HashMap::new();
    for (i, entry) in capture.entries().iter().enumerate() {
        let to_a_worker = entry.delivered && workers.contains(&entry.to);
        if !to_a_worker || workers.contains(&entry.from) {
            continue;
        }
        let Some(txn) =
            capture.message(i).and_then(|m| m.request_txn(&[Method::Ack, Method::Cancel]))
        else {
            continue;
        };
        let first = *first_reached.entry(txn.clone()).or_insert(entry.to);
        if first != entry.to && sends_after(&capture, entry.to, &txn.method, i) {
            return true;
        }
    }
    false
}

/// Whether `worker` sent a `method` request after capture index `after`.
fn sends_after(capture: &CaptureIndex, worker: SocketAddr, method: &Method, after: usize) -> bool {
    capture.entries().iter().enumerate().skip(after + 1).any(|(i, e)| {
        e.from == worker && capture.message(i).and_then(|m| m.method()) == Some(method)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROXY: &str = "127.0.0.1:5080";
    const B1: &str = "127.0.0.1:5091";
    const B2: &str = "127.0.0.1:5092";

    fn info(seq: u64, from: &str, to: &str, branch: &str, delivered: bool) -> RecordedSipEntry {
        let raw = format!(
            "INFO sip:bob@x SIP/2.0\r\nMax-Forwards: 70\r\nVia: SIP/2.0/UDP {from};branch=z9hG4bK-{branch}\r\n\
             From: <sip:alice@x>;tag=hers\r\nTo: <sip:bob@x>;tag=his\r\nCall-ID: c1\r\n\
             CSeq: 2 INFO\r\nContent-Length: 0\r\n\r\n"
        );
        RecordedSipEntry {
            seq,
            from: from.parse().unwrap(),
            to: to.parse().unwrap(),
            raw: raw.into_bytes(),
            sent_ms: seq,
            received_ms: None,
            delivered,
            recv_note: None,
            reemit: None,
            from_lane: None,
            to_lane: None,
        }
    }

    fn workers() -> Vec<SocketAddr> {
        vec![B1.parse().unwrap(), B2.parse().unwrap()]
    }

    #[test]
    fn a_repeat_the_other_worker_relays_is_one() {
        let entries = [
            info(1, PROXY, B1, "a", true),
            info(2, PROXY, B1, "a", false),
            info(3, PROXY, B2, "a", true),
            info(4, B2, PROXY, "w", true),
        ];
        assert!(relayed_by_another_worker(&entries, &workers()));
    }

    #[test]
    fn a_repeat_to_the_same_worker_a_lost_copy_or_no_relay_is_not() {
        let same_worker = [
            info(1, PROXY, B1, "a", true),
            info(2, PROXY, B1, "a", true),
            info(3, B1, PROXY, "w", true),
        ];
        assert!(!relayed_by_another_worker(&same_worker, &workers()));
        let lost = [
            info(1, PROXY, B1, "a", true),
            info(2, PROXY, B2, "a", false),
            info(3, B2, PROXY, "w", true),
        ];
        assert!(!relayed_by_another_worker(&lost, &workers()));
        let answered_alone = [info(1, PROXY, B1, "a", true), info(2, PROXY, B2, "a", true)];
        assert!(!relayed_by_another_worker(&answered_alone, &workers()));
    }

    #[test]
    fn a_workers_own_resend_to_the_other_worker_is_not_a_partys() {
        let entries = [
            info(1, B1, B2, "a", true),
            info(2, PROXY, B2, "a", true),
            info(3, B2, PROXY, "w", true),
        ];
        assert!(!relayed_by_another_worker(&entries, &workers()));
    }
}
