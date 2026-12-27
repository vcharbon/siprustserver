//! The response a front proxy sends past its Via, to one of the call's two
//! owners (ADR-0055 §8). The proxy and the workers are one system on that hop;
//! RFC 3261 §18.2.2 holds at its border. The failover audit records it as
//! explained by [`PROMISE`], never gating, whether `response-destination` or
//! `rport-echo` meets it, in two cases:
//!
//! - the proxy did not hold the owner its Via names, `Alive` or `Slow` at that
//!   address, when it sent the response ([`ProxyReads`], in capture order);
//! - the response is an INVITE's, the Via the proxy popped carries the mark of
//!   a dialling INVITE, and it goes to the call's primary, or to the other
//!   owner while the proxy held the primary at no address.
//!
//! The owners are the two workers the cookie names on the Via the proxy
//! popped, read from the copy of the response the proxy took. Any other
//! response sent past its Via gates: past an owner that was there, one whose
//! popped Via carries no cookie (the proxy then reads its own Record-Route,
//! which this does not), one sent to a worker that owns nothing of the call,
//! and one whose Via names no owner.

use std::collections::HashSet;
use std::net::SocketAddr;

use sip_message::header::{Rport, Via};
use sip_message::ip_literal::ip_host;
use sip_message::{CustomParser, Method, SipMessage, SipParser};
use sip_net_testkit::{CaptureIndex, RecordedSipEntry};

use crate::proxy_reads::{ProxyReads, WorkerAddrs};

/// The audit rules a response sent past its Via meets: the second at a taker
/// that sent a copy of the other owner's request, on its branch, and takes the
/// response to that owner's copy, whose `rport` is that owner's port.
const RULE_RESPONSE_DESTINATION: &str = "response-destination";
const RULE_RPORT_ECHO: &str = "rport-echo";

/// The cookie fields naming the call's primary and backup.
const PRIMARY: &str = "w_pri";
const BACKUP: &str = "w_bak";

/// The mark beside the cookie on the Via of a leg's dialling INVITE.
const DIALLING: &str = "dl";

/// The promise that explains it, as the report names it.
pub(super) const PROMISE: &str = "ADR-0055 §8 (a response goes to the call's owner)";

/// What a run did that says which owner a response is for.
#[derive(Clone, Debug, Default)]
pub struct OwnerFacts {
    /// Every address each worker held.
    pub workers: WorkerAddrs,
    /// What each front proxy read of them.
    pub proxies: Vec<ProxyReads>,
}

/// Whether the finding of `rule` whose offending message is the 1-based
/// `offending` index into `capture` is a response sent to an owner of its call
/// in a case the module names.
pub(super) fn explained(
    rule: &str,
    offending: Option<usize>,
    capture: &CaptureIndex,
    facts: &OwnerFacts,
) -> bool {
    let Some(i) = offending.and_then(|i| i.checked_sub(1)) else { return false };
    let met = rule == RULE_RESPONSE_DESTINATION
        || (rule == RULE_RPORT_ECHO && carries_a_filled_rport(i, capture));
    met && sent_to_its_owner(i, capture, facts).unwrap_or(false)
}

/// Whether the top Via of the response at index `i` carries an `rport` its
/// server filled: one dropped or left empty is no owner's port.
fn carries_a_filled_rport(i: usize, capture: &CaptureIndex) -> bool {
    capture
        .entry(i)
        .and_then(|sent| vias_of(sent).first().and_then(Via::rport))
        .is_some_and(|rport| matches!(rport, Rport::Observed(_)))
}

/// Whether the response at index `i` of `capture` is one its sender, a front
/// proxy, relayed to an owner of its call in a case the module names; `None`
/// when it misses a part the cases read.
fn sent_to_its_owner(i: usize, capture: &CaptureIndex, facts: &OwnerFacts) -> Option<bool> {
    let sent = capture.entry(i)?;
    let proxy = facts.proxies.iter().find(|p| p.has_lane(&lane(&sent.from_lane, sent.from)))?;
    let vias = vias_of(sent);
    let named = target_of(vias.first()?)?;
    let popped = popped_via(i, &vias, capture, proxy)?;
    let addrs = |field: &str| facts.workers.get(popped.param(field)?.as_str()?);
    let (primary, backup) = (addrs(PRIMARY), addrs(BACKUP));
    let holds =
        |owner: Option<&HashSet<SocketAddr>>, at| owner.is_some_and(|held| held.contains(at));
    let owned = |at| holds(primary, at) || holds(backup, at);
    if named == sent.to || !owned(&named) || !owned(&sent.to) {
        return Some(false);
    }
    let gone = |at: &SocketAddr| proxy.unheld_at(at, sent.seq);
    let dialling = popped.param(DIALLING).is_some()
        && capture.message(i).is_some_and(|m| m.cseq_method == Method::Invite);
    Some(if dialling {
        holds(primary, &sent.to) || primary.is_some_and(|held| held.iter().all(gone))
    } else {
        gone(&named)
    })
}

/// The Via `proxy` popped before it relayed the response at `i`, whose Vias
/// are `vias`: the top one of the last copy it took whose other Vias are those.
fn popped_via(i: usize, vias: &[Via], capture: &CaptureIndex, proxy: &ProxyReads) -> Option<Via> {
    let relayed = capture.message(i)?;
    capture
        .before(i)
        .rev()
        .filter(|(_, taken, m)| {
            proxy.has_lane(&lane(&taken.to_lane, taken.to))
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

/// The lane of one end of an entry: the recorded one, else its bare address.
pub(super) fn lane(recorded: &Option<String>, at: SocketAddr) -> String {
    recorded.clone().unwrap_or_else(|| at.to_string())
}

/// The Vias of the response `entry` carries, topmost first; none of a request
/// or an unreadable message.
fn vias_of(entry: &RecordedSipEntry) -> Vec<Via> {
    match CustomParser::built().parse(&entry.raw) {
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
    const DIALLING_COOKIE: &str = ";w_pri=b1;w_bak=b2;dl=mark";

    fn addr(at: &str) -> SocketAddr {
        at.parse().unwrap()
    }

    fn hop(seq: u64, from: &str, to: &str, cseq: &str, vias: &[&str]) -> RecordedSipEntry {
        let vias: String = vias.iter().map(|v| format!("Via: SIP/2.0/UDP {v}\r\n")).collect();
        let raw = format!(
            "SIP/2.0 200 OK\r\n{vias}From: <sip:a@x>;tag=a\r\nTo: <sip:b@x>;tag=b\r\n\
             Call-ID: c1\r\nCSeq: {cseq}\r\nContact: <sip:b@{BOB}>\r\n\
             Content-Length: 0\r\n\r\n"
        );
        RecordedSipEntry {
            seq,
            from: addr(from),
            to: addr(to),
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

    /// Bob's 200 to `method` reaches the proxy, whose Via carries `cookie`,
    /// above the Via of `via`; the proxy relays it to `taker`, at `seq` 2.
    fn relayed_200(method: &str, cookie: &str, via: &str, taker: &str) -> Vec<RecordedSipEntry> {
        let cseq = format!("1 {method}");
        let ours = format!("{PROXY};branch=z9hG4bK-p{cookie}");
        let next = format!("{via};branch=z9hG4bK-w");
        vec![hop(1, BOB, PROXY, &cseq, &[&ours, &next]), hop(2, PROXY, taker, &cseq, &[&next])]
    }

    /// Whether the last of `entries` is explained when the proxy holds every
    /// worker address but `gone` from before the run on.
    fn last_explained(entries: Vec<RecordedSipEntry>, gone: &[&str]) -> bool {
        let mut proxy = ProxyReads::on([PROXY.to_string()]);
        for at in [B1, B1_MOVED, B2, B3] {
            proxy.read(addr(at), !gone.contains(&at), 0, 0);
        }
        explained_by(entries, proxy)
    }

    fn explained_by(entries: Vec<RecordedSipEntry>, proxy: ProxyReads) -> bool {
        rule_explained_by(RULE_RESPONSE_DESTINATION, entries, proxy)
    }

    fn rule_explained_by(rule: &str, entries: Vec<RecordedSipEntry>, proxy: ProxyReads) -> bool {
        let at = |addrs: &[&str]| addrs.iter().map(|a| addr(a)).collect();
        let workers = WorkerAddrs::from([
            ("b1".to_string(), at(&[B1, B1_MOVED])),
            ("b2".to_string(), at(&[B2])),
            ("b3".to_string(), at(&[B3])),
        ]);
        let facts = OwnerFacts { workers, proxies: vec![proxy] };
        let offending = Some(entries.len());
        explained(rule, offending, &CaptureIndex::new(entries), &facts)
    }

    #[test]
    fn a_response_sent_past_an_owner_the_proxy_does_not_hold_is_explained() {
        assert!(last_explained(relayed_200("BYE", COOKIE, B1, B2), &[B1]));
        assert!(last_explained(relayed_200("BYE", COOKIE, B2, B1), &[B2]));
        assert!(last_explained(relayed_200("BYE", COOKIE, B1, B1_MOVED), &[B1]), "it moved");
    }

    #[test]
    fn a_response_sent_past_an_owner_the_proxy_holds_is_not() {
        for method in ["BYE", "INVITE"] {
            assert!(!last_explained(relayed_200(method, COOKIE, B1, B2), &[]), "{method}");
            assert!(!last_explained(relayed_200(method, COOKIE, B2, B1), &[B1]), "{method}");
        }
    }

    #[test]
    fn only_an_owner_gone_when_the_response_was_sent_explains_it() {
        let read = |held: &[(bool, u64)]| {
            let mut proxy = ProxyReads::on([PROXY.to_string()]);
            let mut before = 0;
            for (held, now) in held {
                proxy.read(addr(B1), *held, before, *now);
                before = *now;
            }
            proxy
        };
        let sent = || relayed_200("BYE", COOKIE, B1, B2);
        assert!(!explained_by(sent(), read(&[(true, 2), (false, 3)])), "gone after it");
        assert!(!explained_by(sent(), read(&[(false, 0), (true, 1)])), "back before it");
        assert!(explained_by(sent(), read(&[(true, 1), (false, 3)])));
    }

    #[test]
    fn the_other_owners_port_echoed_to_the_taker_is_explained_and_no_other_echo() {
        let echoed = |rport: &str, taker: &str, gone: &str| {
            let via = format!("{B1};received=127.0.0.1{rport}");
            let mut proxy = ProxyReads::on([PROXY.to_string()]);
            proxy.read(addr(gone), false, 0, 0);
            rule_explained_by(RULE_RPORT_ECHO, relayed_200("BYE", COOKIE, &via, taker), proxy)
        };
        assert!(echoed(";rport=5091", B2, B1));
        assert!(!echoed(";rport=5091", B2, B2), "the owner it names is held");
        assert!(!echoed(";rport", B2, B1), "left empty");
        assert!(!echoed("", B2, B1), "dropped");
        assert!(!echoed(";rport=5092", B2, B2), "sent where its Via says");
    }

    #[test]
    fn a_dialling_invites_response_sent_to_the_primary_is_explained() {
        assert!(last_explained(relayed_200("INVITE", DIALLING_COOKIE, B2, B1), &[]));
        assert!(!last_explained(relayed_200("BYE", DIALLING_COOKIE, B2, B1), &[]), "not an INVITE");
    }

    #[test]
    fn a_dialling_invites_response_goes_to_the_other_owner_only_with_the_primary_gone() {
        let sent = || relayed_200("INVITE", DIALLING_COOKIE, B1, B2);
        assert!(!last_explained(sent(), &[]));
        assert!(!last_explained(sent(), &[B1]), "it is held where it moved");
        assert!(last_explained(sent(), &[B1, B1_MOVED]));
    }

    #[test]
    fn a_response_sent_to_a_worker_that_owns_nothing_of_the_call_is_not() {
        assert!(!last_explained(relayed_200("BYE", COOKIE, B1, B3), &[B1]));
    }

    #[test]
    fn a_response_whose_via_names_no_owner_is_not() {
        assert!(!last_explained(relayed_200("BYE", COOKIE, ALICE, B1), &[B1]));
        assert!(!last_explained(relayed_200("BYE", COOKIE, B3, B1), &[B3]));
    }

    #[test]
    fn a_response_sent_to_a_party_outside_is_not() {
        assert!(!last_explained(relayed_200("BYE", COOKIE, B1, ALICE), &[B1]));
    }

    #[test]
    fn a_response_whose_popped_via_names_no_owner_by_cookie_is_not() {
        assert!(!last_explained(relayed_200("BYE", "", B1, B2), &[B1]));
    }

    #[test]
    fn a_response_the_sender_took_no_copy_of_is_not() {
        let mut alone = relayed_200("BYE", COOKIE, B1, B2);
        alone.remove(0);
        assert!(!last_explained(alone, &[B1]));
    }

    /// The proxy takes two 200s of one CSeq, each on its own branch and with
    /// its own cookie: the Via it popped is the one above the Vias it sent.
    #[test]
    fn the_popped_via_is_the_one_of_the_copy_that_was_relayed() {
        let two_copies = |relayed_from: &str, other: &str| {
            let next = format!("{B1};branch=z9hG4bK-w");
            let relayed = format!("{PROXY};branch=z9hG4bK-p{relayed_from}");
            let later = format!("{PROXY};branch=z9hG4bK-q{other}");
            let beside = format!("{B1};branch=z9hG4bK-v");
            vec![
                hop(1, BOB, PROXY, "1 BYE", &[&relayed, &next]),
                hop(2, BOB, PROXY, "1 BYE", &[&later, &beside]),
                hop(3, PROXY, B2, "1 BYE", &[&next]),
            ]
        };
        assert!(last_explained(two_copies(COOKIE, ";w_pri=b1;w_bak=b3"), &[B1]));
        assert!(!last_explained(two_copies(";w_pri=b1;w_bak=b3", COOKIE), &[B1]));
    }
}
