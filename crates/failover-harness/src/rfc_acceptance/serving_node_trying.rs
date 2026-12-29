//! The extra 100 Trying a change of serving node explains (ADR-0070): a node
//! that takes an undecided call over, or back, sends the caller a 100 as it
//! asks the routing decision again, since it cannot tell whether the other
//! node's left; and a backup that relays an INVITE, initial or in-dialog, to
//! the call's primary (ADR-0047 D1) may have sent its 100 first, the primary
//! sending its own. Each node's server transaction sent one 100 (RFC 3261
//! §17.2.1) and the front proxy is stateless (§16.11), which §16.7 step 5
//! does not bind; the caller's `Proceeding` client transaction absorbs it
//! (§17.1.1.2). The failover audit records it as explained by [`PROMISE`],
//! never gating.

use std::net::SocketAddr;

use sip_message::Method;
use sip_net_testkit::{CaptureIndex, Captured};

use super::call_owner::lane;
use super::ServingChanges;
use crate::proxy_reads::ProxyReads;

/// The audit rule a caller taking more 100s than the INVITEs she sent meets.
const RULE_EXTRA_TRYING: &str = "proxy-100-trying-not-forwarded";

/// The promise that explains a caller's extra 100, as the report names it.
pub(super) const PROMISE: &str = "ADR-0055 §11 (a change of serving node)";

/// Whether the finding of `rule` whose offending message is the 1-based
/// `offending` index into `capture` is a caller's extra 100 a change of
/// serving node, read from `whole`, explains in a run that did what `run` states
/// ([`one_more_per_serving_node`]).
pub(super) fn explained(
    rule: &str,
    offending: Option<usize>,
    (capture, whole): (&CaptureIndex, &CaptureIndex),
    run: ServingChanges<'_>,
    proxies: &[ProxyReads],
) -> bool {
    let i = offending.and_then(|i| i.checked_sub(1));
    rule == RULE_EXTRA_TRYING
        && i.is_some_and(|i| one_more_per_serving_node(i, (capture, whole), run, proxies))
}

/// Whether the 100 Trying at index `i` of `capture`, sent by a hop to the
/// caller of an INVITE, is within the caller's budget once each change of the
/// node sending that INVITE's 100s to the hop counts one more: she takes at
/// most one 100 per INVITE she sent plus one per change of node, and at least
/// one change happened. The changes explain it in a run where a node relayed
/// a routed message, when a node sent a 100 of an INVITE the hop never sent
/// it, and, for an initial INVITE, in a run where a node asked a routing
/// decision again. A process started again at its address is another node.
/// The lanes of one of `proxies` are one hop, and `whole`, the capture at every
/// node, says which node sent it what.
fn one_more_per_serving_node(
    i: usize,
    (capture, whole): (&CaptureIndex, &CaptureIndex),
    run: ServingChanges<'_>,
    proxies: &[ProxyReads],
) -> bool {
    let (Some(entry), Some(trying)) = (capture.entry(i), capture.message(i)) else { return false };
    if trying.status() != Some(100) || trying.cseq_method != Method::Invite {
        return false;
    }
    let (caller, hop) = (entry.to, lane(&entry.from_lane, entry.from));
    let sides = |lane: &str| proxies.iter().any(|p| p.has_lane(lane) && p.has_lane(&hop));
    let is_hop = |lane: String| lane == hop || sides(&lane);
    let of_it = |m: &Captured| m.call_id == trying.call_id && m.cseq == trying.cseq;
    let invites: Vec<&Captured> = capture
        .iter()
        .filter(|(_, e, m)| e.from == caller && m.method() == Some(&Method::Invite) && of_it(m))
        .map(|(_, _, m)| m)
        .collect();
    if invites.is_empty() {
        return false;
    }
    let initial = invites.iter().all(|m| m.to_tag.is_none());
    let tryings = || whole.iter().filter(|(_, _, m)| m.status() == Some(100) && of_it(m));
    let incarnation = |(at, seq): (SocketAddr, u64)| {
        (
            at,
            run.restarts
                .iter()
                .filter(|(restarted, since)| *restarted == at && *since < seq)
                .count(),
        )
    };
    let forwarded_to = |node: SocketAddr| {
        whole.iter().any(|(_, e, m)| {
            is_hop(lane(&e.from_lane, e.from))
                && e.to == node
                && m.method() == Some(&Method::Invite)
                && of_it(m)
        })
    };
    let taken = tryings().filter(|(_, e, _)| e.to == caller).count();
    let senders: Vec<(SocketAddr, usize)> = tryings()
        .filter(|(_, e, _)| e.from != caller && is_hop(lane(&e.to_lane, e.to)))
        .map(|(_, e, _)| incarnation((e.from, e.seq)))
        .collect();
    let changes = senders.windows(2).filter(|pair| pair[0] != pair[1]).count();
    let relayed = run.relayed && senders.iter().any(|(node, _)| !forwarded_to(*node));
    (relayed || (run.reasked && initial)) && changes > 0 && taken <= invites.len() + changes
}

#[cfg(test)]
mod tests {
    use sip_net_testkit::RecordedSipEntry;

    use super::*;

    const ALICE: &str = "127.0.0.1:5060";
    const PROXY: &str = "127.0.0.1:5080";
    const B1: &str = "127.0.0.1:5091";
    const B2: &str = "127.0.0.1:5092";

    fn hop(seq: u64, from: &str, to: &str, raw: String) -> RecordedSipEntry {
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

    fn invite(seq: u64, from: &str, to: &str, to_tag: &str) -> RecordedSipEntry {
        let raw = format!(
            "INVITE sip:bob@x SIP/2.0\r\nMax-Forwards: 70\r\nVia: SIP/2.0/UDP {from};branch=z9hG4bK-a\r\n\
             From: <sip:alice@x>;tag=a\r\nTo: <sip:bob@x>{to_tag}\r\nCall-ID: c1\r\n\
             CSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"
        );
        hop(seq, from, to, raw)
    }

    fn trying(seq: u64, from: &str, to: &str) -> RecordedSipEntry {
        let raw = "SIP/2.0 100 Trying\r\nVia: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK-a\r\n\
                   From: <sip:alice@x>;tag=a\r\nTo: <sip:bob@x>\r\nCall-ID: c1\r\n\
                   CSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"
            .to_string();
        hop(seq, from, to, raw)
    }

    /// The INVITE through the proxy to `first`, its 100 back, and then the
    /// worker-side 100s of `then` each relayed to the caller.
    fn served(first: &str, then: &[&str], to_tag: &str) -> Vec<RecordedSipEntry> {
        let mut entries = vec![
            invite(1, ALICE, PROXY, to_tag),
            invite(2, PROXY, first, to_tag),
            trying(3, first, PROXY),
            trying(4, PROXY, ALICE),
        ];
        for (n, node) in then.iter().enumerate() {
            let seq = 10 + 2 * n as u64;
            entries.push(trying(seq, node, PROXY));
            entries.push(trying(seq + 1, PROXY, ALICE));
        }
        entries
    }

    const REASKED: ServingChanges<'_> =
        ServingChanges { reasked: true, relayed: false, restarts: &[] };
    const RELAYED: ServingChanges<'_> =
        ServingChanges { reasked: false, relayed: true, restarts: &[] };

    fn of_one_capture(
        i: usize,
        capture: &CaptureIndex,
        run: ServingChanges<'_>,
        proxies: &[ProxyReads],
    ) -> bool {
        one_more_per_serving_node(i, (capture, capture), run, proxies)
    }

    fn last_admitted(entries: Vec<RecordedSipEntry>, run: ServingChanges<'_>) -> bool {
        let i = entries.len() - 1;
        of_one_capture(i, &CaptureIndex::new(entries), run, &[])
    }

    /// [`served`], with the INVITE also forwarded by the proxy to each node
    /// of `then` before its 100: each node took it from the hop.
    fn forwarded(first: &str, then: &[&str], to_tag: &str) -> Vec<RecordedSipEntry> {
        let mut entries = served(first, then, to_tag);
        for (n, node) in then.iter().enumerate() {
            entries.push(invite(9 + 2 * n as u64, PROXY, node, to_tag));
        }
        entries.sort_by_key(|e| e.seq);
        entries
    }

    #[test]
    fn a_takeovers_100_is_admitted() {
        assert!(last_admitted(served(B2, &[B1], ""), REASKED));
    }

    #[test]
    fn a_takeover_then_a_reclaim_each_send_one() {
        assert!(last_admitted(served(B2, &[B1, B2], ""), REASKED));
    }

    #[test]
    fn a_second_100_from_the_same_node_is_not() {
        assert!(!last_admitted(served(B2, &[B2], ""), REASKED));
        assert!(!last_admitted(served(B2, &[B2], ";tag=b"), RELAYED));
    }

    #[test]
    fn a_100_from_the_process_started_again_at_the_address_is_admitted_once() {
        let restarts = [(B2.parse().unwrap(), 5)];
        let restarted = ServingChanges { restarts: &restarts, ..REASKED };
        assert!(last_admitted(served(B2, &[B2], ""), restarted));
        assert!(!last_admitted(served(B2, &[B2, B2], ""), restarted));
        let later = [(B2.parse().unwrap(), 50)];
        let not_yet = ServingChanges { restarts: &later, ..REASKED };
        assert!(!last_admitted(served(B2, &[B2], ""), not_yet));
    }

    /// The proxy sends from its outside address and takes its workers' on another.
    #[test]
    fn the_two_sides_of_a_proxy_are_one_hop() {
        const OUTSIDE: &str = "127.0.0.1:5081";
        let mut entries = served(B2, &[B1], "");
        for e in &mut entries {
            if e.to == ALICE.parse().unwrap() {
                e.from = OUTSIDE.parse().unwrap();
            }
        }
        let (i, capture) = (entries.len() - 1, CaptureIndex::new(entries));
        let both = [ProxyReads::on([PROXY.to_string(), OUTSIDE.to_string()])];
        let of_two = [PROXY, OUTSIDE].map(|lane| ProxyReads::on([lane.to_string()]));
        assert!(of_one_capture(i, &capture, REASKED, &both));
        assert!(!of_one_capture(i, &capture, REASKED, &of_two));
    }

    #[test]
    fn two_100s_from_the_node_taking_over_are_not() {
        assert!(!last_admitted(served(B2, &[B1, B1], ""), REASKED));
    }

    #[test]
    fn a_re_invites_extra_100_is_not_without_a_relay() {
        assert!(!last_admitted(served(B2, &[B1], ";tag=b"), REASKED));
    }

    #[test]
    fn no_change_is_admitted_in_a_run_that_did_neither() {
        assert!(!last_admitted(served(B2, &[B1], ""), ServingChanges::default()));
    }

    #[test]
    fn the_primarys_100_of_an_invite_relayed_to_it_is_admitted() {
        assert!(last_admitted(served(B2, &[B1], ";tag=b"), RELAYED));
        assert!(last_admitted(served(B2, &[B1], ""), RELAYED));
    }

    #[test]
    fn a_100_from_a_node_the_hop_sent_the_invite_is_no_relay() {
        assert!(!last_admitted(forwarded(B2, &[B1], ";tag=b"), RELAYED));
    }

    #[test]
    fn two_100s_from_the_primary_after_a_relay_are_not() {
        assert!(!last_admitted(served(B2, &[B1, B1], ";tag=b"), RELAYED));
    }
}
