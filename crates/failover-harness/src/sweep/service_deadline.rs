//! A service deadline shorter than the takeover time may expire during an
//! unannounced kill (ADR-0055 §11): the service's timer runs on no node
//! between the kill and the takeover, and the answer it waited for may reach
//! the survivor only on its sender's next retransmission. A cell whose call
//! had such a deadline fall inside that span is not compared with the uncut
//! run; the call ends or continues cleanly, as every cell's rules judge.

use std::net::SocketAddr;
use std::time::Duration;

use sip_message::Method;
use sip_net_testkit::{CaptureIndex, RecordedSipEntry};

/// The longest interval between two retransmissions of a 2xx to an INVITE
/// (RFC 3261 §13.3.1.4, T2): the survivor hears the answer a dead worker
/// lost at most this long after it takes the call over.
const T2: Duration = Duration::from_secs(4);

/// Whether a deadline `after` an INVITE starting a dialog, sent by a worker
/// through `proxy` (its first send), fell inside [`struck_ms`, takeover + T2]:
/// the takeover is the first message a worker other than `struck` sent
/// through `proxy` from `struck_ms` on. `false` when no worker took over.
pub(super) fn expired_in_the_takeover(
    entries: Vec<RecordedSipEntry>,
    workers: &[SocketAddr],
    struck: SocketAddr,
    proxy: SocketAddr,
    struck_ms: u64,
    after: Duration,
) -> bool {
    let capture = CaptureIndex::new(entries);
    let from_a_worker = |e: &RecordedSipEntry| e.to == proxy && workers.contains(&e.from);
    let Some(takeover_ms) = capture
        .iter()
        .find(|(_, e, _)| from_a_worker(e) && e.from != struck && e.sent_ms >= struck_ms)
        .map(|(_, e, _)| e.sent_ms)
    else {
        return false;
    };
    let span = struck_ms..=takeover_ms.saturating_add(millis(T2));
    let mut armed = std::collections::HashSet::new();
    let expired = capture
        .iter()
        .filter(|(_, e, m)| {
            from_a_worker(e) && m.method() == Some(&Method::Invite) && m.to_tag.is_none()
        })
        .filter(|(_, _, m)| armed.insert(m.call_id.clone()))
        .any(|(_, e, _)| span.contains(&e.sent_ms.saturating_add(millis(after))));
    expired
}

/// `d` in whole milliseconds, saturating.
fn millis(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROXY: &str = "127.0.0.1:5080";
    const B1: &str = "127.0.0.1:5091";
    const B2: &str = "127.0.0.1:5092";
    const BOB: &str = "127.0.0.1:5070";
    const AFTER: Duration = Duration::from_secs(5);

    /// A `method` request `from` sent through the proxy at `sent_ms`.
    fn request(
        sent_ms: u64,
        from: &str,
        method: &str,
        call_id: &str,
        to_tag: &str,
    ) -> RecordedSipEntry {
        let raw = format!(
            "{method} sip:bob@x SIP/2.0\r\nMax-Forwards: 70\r\nVia: SIP/2.0/UDP {from};branch=z9hG4bK-{sent_ms}\r\n\
             From: <sip:alice@x>;tag=a\r\nTo: <sip:bob@x>{to_tag}\r\nCall-ID: {call_id}\r\n\
             CSeq: 1 {method}\r\nContent-Length: 0\r\n\r\n"
        );
        RecordedSipEntry {
            seq: sent_ms,
            from: from.parse().unwrap(),
            to: PROXY.parse().unwrap(),
            raw: raw.into_bytes(),
            sent_ms,
            received_ms: None,
            delivered: true,
            recv_note: None,
            reemit: None,
            from_lane: None,
            to_lane: None,
        }
    }

    const STRUCK_MS: u64 = 6_000;
    const TAKEOVER_MS: u64 = 9_000;

    fn judged(entries: Vec<RecordedSipEntry>) -> bool {
        let workers = [B1.parse().unwrap(), B2.parse().unwrap()];
        let (struck, proxy) = (B1.parse().unwrap(), PROXY.parse().unwrap());
        expired_in_the_takeover(entries, &workers, struck, proxy, STRUCK_MS, AFTER)
    }

    /// The primary B1 dials at `dialled_ms`, is killed at [`STRUCK_MS`], and
    /// the survivor B2 takes the call over at [`TAKEOVER_MS`], sending the
    /// INVITE again.
    fn dialled_at(dialled_ms: u64) -> Vec<RecordedSipEntry> {
        vec![
            request(dialled_ms, B1, "INVITE", "leg-2", ""),
            request(TAKEOVER_MS, B2, "INFO", "leg-1", ";tag=b"),
            request(TAKEOVER_MS + 1, B2, "INVITE", "leg-2", ""),
        ]
    }

    #[test]
    fn a_deadline_from_the_kill_to_the_takeover_plus_t2_expired_in_it() {
        assert!(judged(dialled_at(1_000)), "at the kill");
        assert!(judged(dialled_at(3_000)), "between the kill and the takeover");
        assert!(judged(dialled_at(8_000)), "at the takeover plus T2");
    }

    #[test]
    fn a_deadline_outside_that_span_did_not() {
        assert!(!judged(dialled_at(999)), "before the kill: the primary ran it");
        assert!(!judged(dialled_at(8_001)), "past the takeover plus T2");
    }

    #[test]
    fn only_the_first_send_of_an_invite_arms_a_deadline() {
        let mut entries = dialled_at(999);
        entries.insert(1, request(1_499, B1, "INVITE", "leg-2", ""));
        assert!(!judged(entries), "a retransmission arms nothing");
    }

    #[test]
    fn no_takeover_no_expiry() {
        assert!(!judged(vec![request(3_000, B1, "INVITE", "leg-2", "")]));
    }

    #[test]
    fn a_callee_s_invite_arms_nothing() {
        let entries = vec![
            request(3_000, BOB, "INVITE", "leg-3", ""),
            request(TAKEOVER_MS, B2, "INFO", "leg-1", ";tag=b"),
        ];
        assert!(!judged(entries));
    }
}
