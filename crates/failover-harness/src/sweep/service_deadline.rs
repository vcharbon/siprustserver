//! A service deadline shorter than the takeover time may expire during an
//! unannounced kill (ADR-0055 §11): the service's timer runs on no node
//! between the kill and the takeover, and the answer it waited for may reach
//! the survivor only on its sender's next retransmission. A cell whose call
//! had such a deadline fall inside that span is not compared with the uncut
//! run, and its parties may drop their goals: the call ends or continues
//! cleanly, as every other rule of the cell judges. A deadline armed at the
//! INVITE's first provisional is read from the INVITE, a few ms early.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::time::Duration;

use sip_message::Method;
use sip_net_testkit::{CaptureIndex, RecordedSipEntry};

use super::SweepShape;
use crate::cluster::Cluster;
use crate::incident::Incident;

/// The longest interval between two retransmissions of a 2xx to an INVITE
/// (RFC 3261 §13.3.1.4, T2): the survivor hears the answer a dead worker
/// lost at most this long after it takes the call over.
const T2: Duration = Duration::from_secs(4);

/// Whether `incident` may let a service deadline expire unserved: only an
/// unannounced kill leaves the call on no node until its detection.
pub(super) fn may_expire_in(incident: Incident) -> bool {
    incident == Incident::PrimaryKilledUnannounced
}

/// Whether one of `shape`'s deadlines expired in the takeover of the
/// primary at `primary`, struck at `struck_ms`, in `cluster`'s capture
/// ([`expired_in_the_takeover`]).
pub(super) fn any_expired(
    shape: &dyn SweepShape,
    cluster: &Cluster,
    primary: SocketAddr,
    struck_ms: u64,
) -> bool {
    let workers: Vec<_> = cluster.workers.iter().map(|w| w.sip_addr()).collect();
    let proxy = cluster.proxy.addr();
    shape.service_deadlines().into_iter().any(|after| {
        expired_in_the_takeover(
            cluster.fh.sip_entries(),
            &workers,
            primary,
            proxy,
            struck_ms,
            after,
        )
    })
}

/// Whether a deadline `after` an INVITE starting a dialog, sent by a worker
/// through `proxy` (its first send), fell inside [`struck_ms`, takeover + T2]
/// with no final answer to that INVITE taken by a worker before it: the
/// takeover is the first message a worker other than `struck` sent through
/// `proxy` from `struck_ms` on. An answer is taken at the first send of the
/// worker it was delivered to from then on, the turn that took it having
/// left; one whose worker died first ended nothing. `false` when no worker
/// took over.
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
    let mut answered: HashMap<&str, u64> = HashMap::new();
    for (_, e, m) in capture.iter() {
        let final_answer = m.status().is_some_and(|s| s >= 200) && m.cseq_method == Method::Invite;
        if !(final_answer && e.delivered && workers.contains(&e.to)) {
            continue;
        }
        let left = capture
            .iter()
            .find(|(_, s, _)| from_a_worker(s) && s.from == e.to && s.sent_ms >= e.sent_ms)
            .map(|(_, s, _)| s.sent_ms);
        if let Some(left) = left {
            let ended = answered.entry(m.call_id.as_str()).or_insert(left);
            *ended = (*ended).min(left);
        }
    }
    let mut armed = HashSet::new();
    let expired = capture
        .iter()
        .filter(|(_, e, m)| {
            from_a_worker(e) && m.method() == Some(&Method::Invite) && m.to_tag.is_none()
        })
        .filter(|(_, _, m)| armed.insert(m.call_id.as_str()))
        .any(|(_, e, m)| {
            let at = e.sent_ms.saturating_add(millis(after));
            let live = answered.get(m.call_id.as_str()).is_none_or(|&answer| answer > at);
            live && span.contains(&at)
        });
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

    /// The proxy's 200 to the INVITE of `call_id`, sent to B1 at `sent_ms`,
    /// `delivered` or lost with it.
    fn answer(sent_ms: u64, call_id: &str, delivered: bool) -> RecordedSipEntry {
        let raw = format!(
            "SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP {B1};branch=z9hG4bK-a\r\n\
             From: <sip:alice@x>;tag=a\r\nTo: <sip:bob@x>;tag=b\r\nCall-ID: {call_id}\r\n\
             CSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"
        );
        RecordedSipEntry {
            from: PROXY.parse().unwrap(),
            to: B1.parse().unwrap(),
            raw: raw.into_bytes(),
            delivered,
            ..request(sent_ms, B1, "INFO", call_id, "")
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
    fn a_deadline_its_answer_was_taken_before_never_expired() {
        let mut entries = dialled_at(3_000);
        entries.insert(1, answer(5_000, "leg-2", true));
        entries.insert(2, request(5_001, B1, "ACK", "leg-2", ";tag=b"));
        assert!(!judged(entries), "answered and acknowledged before the kill");
    }

    #[test]
    fn an_answer_the_worker_died_with_ended_nothing() {
        let mut entries = dialled_at(3_000);
        entries.insert(1, answer(5_000, "leg-2", true));
        assert!(judged(entries), "delivered, its turn never left");
        let mut entries = dialled_at(3_000);
        entries.insert(1, answer(5_000, "leg-2", false));
        entries.insert(2, request(5_001, B1, "INFO", "leg-1", ";tag=b"));
        assert!(judged(entries), "lost in transit");
    }

    #[test]
    fn only_an_unannounced_kill_lets_a_deadline_expire() {
        assert!(may_expire_in(Incident::PrimaryKilledUnannounced));
        for announced in
            [Incident::PrimaryKilled, Incident::PrimaryRebooted, Incident::BackupKilled]
        {
            assert!(!may_expire_in(announced), "{announced:?}");
        }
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
