//! The rules against the signalling read offers with their outcomes (RFC
//! 3264 §4, §8): a refused offer changes nothing; an answered one holds
//! from the instant each end knew it, the answerer at its answer's send,
//! the offerer at its delivery (§6.1, §7), and retires the address it
//! replaced then, past the grace (§8.3.1).

use std::collections::BTreeSet;
use std::net::SocketAddr;

use rtp_rules::{
    check, Description, Direction, Exchange, Instants, Options, Outcome, Report, Rule, Session,
    Signalling,
};
use rtp_trace::MediaTrace;
use rtp_wire::PayloadType;

use crate::records::{addr, formats, hand, records, Rtp, Sent, ALICE, BOB};

const ALICE_END: &str = "alice-tag";
const BOB_END: &str = "bob-tag";
const ALICE_MOVED: &str = "192.0.2.10:49180";

/// A description by `party` received at `rtp`, sent at `sent_ms` and
/// delivered a hop of 100 ms later.
fn described(
    party: &str,
    rtp: &str,
    sent_ms: u64,
    direction: Direction,
    pts: &[u8],
) -> Description {
    let rtp = addr(rtp);
    Description {
        party: party.to_string(),
        sent_ms,
        delivered_ms: Some(sent_ms + 100),
        rtp: Some(rtp),
        rtcp: Some(SocketAddr::new(rtp.ip(), rtp.port() + 1)),
        direction,
        payload_types: pts.iter().map(|p| PayloadType::new(*p).unwrap()).collect(),
    }
}

/// Alice's offer at 0 answered by bob at 200, then alice's re-offer at
/// 1000, its outcome `outcome`.
fn reoffered(reoffer: Description, outcome: Outcome) -> Signalling {
    let first = Exchange {
        offer: described(ALICE_END, ALICE, 0, Direction::SendRecv, &[0]),
        outcome: Outcome::Answered(described(BOB_END, BOB, 200, Direction::SendRecv, &[0])),
    };
    let second = Exchange { offer: reoffer, outcome };
    Signalling {
        sessions: vec![Session {
            exchanges: vec![first, second],
            ended: None,
            opening_unseen: false,
        }],
    }
}

/// Bob's refusal of the re-offer: sent at 1100, delivered at 1200.
fn refused() -> Outcome {
    Outcome::Refused(Instants { sent_ms: 1100, delivered_ms: Some(1200) })
}

/// Bob's packets `0..10` to `to` from 1500, 20 ms apart.
fn bob_sends(to: &str) -> Vec<Sent> {
    (0..10u16)
        .map(|k| {
            let at_ms = 1500 + 20 * u64::from(k);
            let fields = Rtp {
                ssrc: 0xb,
                seq: 1000 + k,
                timestamp: 8000 + 8 * u32::try_from(at_ms).unwrap(),
                payload_type: 0,
                marker: k == 0,
            };
            hand(at_ms, BOB, to, fields, 0xd5)
        })
        .collect()
}

fn checked(sent: Vec<Sent>, signalling: Signalling) -> Report {
    let options =
        Options { formats: formats(), signalling: Some(signalling), ..Options::assert_exact() };
    check(&MediaTrace::new(records(sent)), options)
}

/// The gating findings of `report`: rule, destination, count and fact.
fn failing(report: &Report) -> BTreeSet<(Rule, SocketAddr, u64, String)> {
    report.failing().map(|f| (f.rule(), f.to, f.count, f.fact.clone())).collect()
}

/// Alice's accepted re-offer moves her to 49180 at bob's answer (1100);
/// bob keeps sending to 49170.
#[test]
fn media_to_an_address_an_accepted_offer_replaced_fails_a_test() {
    let reoffer = described(ALICE_END, ALICE_MOVED, 1000, Direction::SendRecv, &[0]);
    let answer = described(BOB_END, BOB, 1100, Direction::SendRecv, &[0]);
    let report = checked(bob_sends(ALICE), reoffered(reoffer, Outcome::Answered(answer)));
    let stale = "to 192.0.2.10:49170, out of force since 1100 ms".to_string();
    assert_eq!(failing(&report), [(Rule::Address, addr(ALICE), 10, stale)].into());
}

#[test]
fn media_to_the_address_an_accepted_offer_stated_trips_no_rule() {
    let reoffer = described(ALICE_END, ALICE_MOVED, 1000, Direction::SendRecv, &[0]);
    let answer = described(BOB_END, BOB, 1100, Direction::SendRecv, &[0]);
    let report = checked(bob_sends(ALICE_MOVED), reoffered(reoffer, Outcome::Answered(answer)));
    assert_eq!(report.findings(), []);
}

/// Bob refuses alice's move and sends to the refused address anyway.
#[test]
fn media_to_the_address_a_refused_offer_stated_fails_a_test() {
    let reoffer = described(ALICE_END, ALICE_MOVED, 1000, Direction::SendRecv, &[0]);
    let report = checked(bob_sends(ALICE_MOVED), reoffered(reoffer, refused()));
    let never = "to 192.0.2.10:49180, which no accepted exchange put in force".to_string();
    assert_eq!(failing(&report), [(Rule::Address, addr(ALICE_MOVED), 10, never)].into());
}

/// Alice's hold (sendonly) is refused: the sendrecv session stands.
#[test]
fn media_after_a_refused_hold_trips_no_rule() {
    let reoffer = described(ALICE_END, ALICE, 1000, Direction::SendOnly, &[0]);
    let report = checked(bob_sends(ALICE), reoffered(reoffer, refused()));
    assert_eq!(report.findings(), []);
}

/// Alice's re-offer lists PCMA alone and is refused: bob keeps PCMU.
#[test]
fn media_after_a_refused_change_of_formats_trips_no_rule() {
    let reoffer = described(ALICE_END, ALICE, 1000, Direction::SendRecv, &[8]);
    let report = checked(bob_sends(ALICE), reoffered(reoffer, refused()));
    assert_eq!(report.findings(), []);
}

/// Alice's hold is never answered within the trace: it changes nothing.
#[test]
fn media_after_an_unanswered_hold_trips_no_rule() {
    let reoffer = described(ALICE_END, ALICE, 1000, Direction::SendOnly, &[0]);
    let report = checked(bob_sends(ALICE), reoffered(reoffer, Outcome::Pending));
    assert_eq!(report.findings(), []);
}
