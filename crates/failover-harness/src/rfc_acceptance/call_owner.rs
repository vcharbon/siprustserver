//! The response a front proxy sends past its Via, to one of the call's two
//! owners (ADR-0055 §8): the owner holding the transaction takes it, at the
//! address that owner has, whichever worker sent the request. The proxy and
//! the workers are one system on that hop; RFC 3261 §18.2.2 holds at its
//! border. The failover audit records it as explained by [`PROMISE`], never
//! gating.
//!
//! The owners are the two workers the cookie names on the Via the proxy
//! popped, read from the copy of the response the proxy took. Three responses
//! gate: one whose popped Via carries no cookie (the proxy then reads its own
//! Record-Route, which this does not), one sent to a worker that owns nothing
//! of the call, and one whose Via names no owner.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;

use sip_message::header::Via;
use sip_message::ip_literal::ip_host;
use sip_message::{CustomParser, SipMessage, SipParser};
use sip_net_testkit::{CaptureIndex, RecordedSipEntry};

/// Every SIP address each worker ordinal held during the run.
pub type WorkerAddrs = HashMap<String, HashSet<SocketAddr>>;

/// The audit rule a response sent past its Via meets.
const RULE_RESPONSE_DESTINATION: &str = "response-destination";

/// The cookie fields naming the call's primary and backup.
const OWNER_FIELDS: [&str; 2] = ["w_pri", "w_bak"];

/// The promise that explains it, as the report names it.
pub(super) const PROMISE: &str = "ADR-0055 §8 (a response goes to the call's owner)";

/// Whether the finding of `rule` whose offending message is the 1-based
/// `offending` index into `capture` is a response sent to an owner of its call
/// ([`sent_to_an_owner`]).
pub(super) fn explained(
    rule: &str,
    offending: Option<usize>,
    capture: &CaptureIndex,
    workers: &WorkerAddrs,
) -> bool {
    let i = offending.and_then(|i| i.checked_sub(1));
    rule == RULE_RESPONSE_DESTINATION && i.is_some_and(|i| sent_to_an_owner(i, capture, workers))
}

/// Whether the response at index `i` of `capture` is one its sender relayed,
/// its Via naming one owner of the call and its taker being an owner too, each
/// at any address of `workers` that owner held.
fn sent_to_an_owner(i: usize, capture: &CaptureIndex, workers: &WorkerAddrs) -> bool {
    let Some(sent) = capture.entry(i) else { return false };
    let vias = vias_of(sent);
    let Some(via_target) = vias.first().and_then(target_of) else { return false };
    let Some(popped) = popped_via(i, sent, &vias, capture) else { return false };
    let owners: Vec<&HashSet<SocketAddr>> = OWNER_FIELDS
        .iter()
        .filter_map(|field| workers.get(popped.param(field)?.as_str()?))
        .collect();
    let owned = |at: &SocketAddr| owners.iter().any(|addrs| addrs.contains(at));
    owned(&sent.to) && owned(&via_target)
}

/// The Via the sender of `sent`, the entry at `i`, popped before it relayed
/// the response: the top one of the last copy it took whose other Vias are
/// `vias`.
fn popped_via(
    i: usize,
    sent: &RecordedSipEntry,
    vias: &[Via],
    capture: &CaptureIndex,
) -> Option<Via> {
    let relayed = capture.message(i)?;
    capture
        .before(i)
        .rev()
        .filter(|(_, taken, m)| {
            taken.to == sent.from
                && m.status().is_some()
                && m.status() == relayed.status()
                && (&m.call_id, m.cseq, &m.cseq_method)
                    == (&relayed.call_id, relayed.cseq, &relayed.cseq_method)
        })
        .find_map(|(_, taken, _)| {
            let taken = vias_of(taken);
            let (popped, rest) = taken.split_first()?;
            (rest == vias).then(|| popped.clone())
        })
}

/// The Vias of the response `entry` carries, topmost first; none of a request
/// or an unreadable message.
fn vias_of(entry: &RecordedSipEntry) -> Vec<Via> {
    match CustomParser::new().parse(&entry.raw) {
        Ok(SipMessage::Response(resp)) => resp.via().iter().cloned().collect(),
        _ => Vec::new(),
    }
}

/// Where `via` sends a response, when it names an address.
fn target_of(via: &Via) -> Option<SocketAddr> {
    let (host, port) = via.response_target();
    Some(SocketAddr::new(ip_host(host)?, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALICE: &str = "127.0.0.1:5060";
    const BOB: &str = "127.0.0.1:5070";
    const PROXY: &str = "127.0.0.1:5080";
    const B1: &str = "127.0.0.1:5091";
    const B1_MOVED: &str = "127.0.2.1:5091";
    const B2: &str = "127.0.0.1:5092";
    const B3: &str = "127.0.0.1:5093";
    const COOKIE: &str = ";w_pri=b1;w_bak=b2";

    fn hop(seq: u64, from: &str, to: &str, vias: &[String]) -> RecordedSipEntry {
        let vias: String = vias.iter().map(|v| format!("Via: {v}\r\n")).collect();
        let raw = format!(
            "SIP/2.0 200 OK\r\n{vias}From: <sip:a@x>;tag=a\r\nTo: <sip:b@x>;tag=b\r\n\
             Call-ID: c1\r\nCSeq: 1 INVITE\r\nContact: <sip:b@{BOB}>\r\n\
             Content-Length: 0\r\n\r\n"
        );
        RecordedSipEntry {
            seq,
            from: from.parse().unwrap(),
            to: to.parse().unwrap(),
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

    /// Bob's 200 reaches the proxy, whose Via carries `cookie`, above the Via
    /// of `via`; the proxy relays it to `taker`.
    fn relayed(cookie: &str, via: &str, taker: &str) -> Vec<RecordedSipEntry> {
        let ours = format!("SIP/2.0/UDP {PROXY};branch=z9hG4bK-p{cookie}");
        let next = format!("SIP/2.0/UDP {via};branch=z9hG4bK-w");
        vec![hop(1, BOB, PROXY, &[ours, next.clone()]), hop(2, PROXY, taker, &[next])]
    }

    fn last_explained(entries: Vec<RecordedSipEntry>) -> bool {
        let at = |addrs: &[&str]| addrs.iter().map(|a| a.parse().unwrap()).collect();
        let workers = WorkerAddrs::from([
            ("b1".to_string(), at(&[B1, B1_MOVED])),
            ("b2".to_string(), at(&[B2])),
            ("b3".to_string(), at(&[B3])),
        ]);
        let offending = Some(entries.len());
        explained(RULE_RESPONSE_DESTINATION, offending, &CaptureIndex::new(entries), &workers)
    }

    #[test]
    fn a_response_sent_to_the_other_owner_is_explained() {
        assert!(last_explained(relayed(COOKIE, B1, B2)));
        assert!(last_explained(relayed(COOKIE, B2, B1)));
    }

    #[test]
    fn a_response_sent_to_an_owner_that_moved_is_explained() {
        assert!(last_explained(relayed(COOKIE, B1, B1_MOVED)));
        assert!(last_explained(relayed(COOKIE, B2, B1_MOVED)));
    }

    #[test]
    fn a_response_sent_to_a_worker_that_owns_nothing_of_the_call_is_not() {
        assert!(!last_explained(relayed(COOKIE, B1, B3)));
    }

    #[test]
    fn a_response_whose_via_names_no_owner_is_not() {
        assert!(!last_explained(relayed(COOKIE, ALICE, B1)));
        assert!(!last_explained(relayed(COOKIE, B3, B1)));
    }

    #[test]
    fn a_response_sent_to_a_party_outside_is_not() {
        assert!(!last_explained(relayed(COOKIE, B1, ALICE)));
    }

    #[test]
    fn a_response_whose_popped_via_names_no_owner_by_cookie_is_not() {
        assert!(!last_explained(relayed("", B1, B2)));
    }

    #[test]
    fn a_response_the_sender_took_no_copy_of_is_not() {
        let mut alone = relayed(COOKIE, B1, B2);
        alone.remove(0);
        assert!(!last_explained(alone));
    }
}
