//! A relay between two signalled sessions, as an anchored call has it:
//! alice's session with the relay's side A, the relay's side B's session
//! with bob. A packet the signalling entitled to be forwarded that the
//! relay keeps fails a test; one it was not entitled to (an unstated
//! source, one that reached the relay after the relay's end of its session
//! ended) is a note. The relay's copies are judged by rule 11 and their
//! destination, not by rules 9 and 10 again: a hold and a BYE through the
//! relay trip nothing on the paused clock's zero grace.

use std::net::SocketAddr;

use rtp_rules::{
    check, Description, Direction, Elements, Ending, Exchange, Instants, Options, Outcome, Report,
    Rule, Session, Signalling,
};
use rtp_trace::{Fate, MediaTrace};
use rtp_wire::PayloadType;

use crate::records::{addr, formats, hand, records, Rtp, Sent, ALICE, BOB};

const SIDE_A: &str = "203.0.113.1:30000";
const SIDE_B: &str = "203.0.113.1:30002";
const MALLORY: &str = "192.0.2.66:40000";

fn described(party: &str, rtp: &str, sent_ms: u64, direction: Direction) -> Description {
    let rtp = addr(rtp);
    Description {
        party: party.to_string(),
        sent_ms,
        delivered_ms: Some(sent_ms + 100),
        rtp: Some(rtp),
        rtcp: Some(SocketAddr::new(rtp.ip(), rtp.port() + 1)),
        direction,
        payload_types: vec![PayloadType::new(0).unwrap()],
    }
}

fn answered(offer: Description, answer: Description) -> Exchange {
    Exchange { offer, outcome: Outcome::Answered(answer) }
}

/// Alice's offer at 0 reaches the relay, which offers bob at 100; bob
/// answers at 200 and the relay answers alice at 300. With `hold`, alice
/// holds at 1000 and the relay passes it on; bob answers recvonly at 1200,
/// the relay alice at 1300. With `bye`, alice's BYE leaves at 2000 and the
/// relay's to bob at 2100.
fn anchored(hold: bool, bye: bool) -> Signalling {
    let mut alice_leg = vec![answered(
        described("alice", ALICE, 0, Direction::SendRecv),
        described("relay-a", SIDE_A, 300, Direction::SendRecv),
    )];
    let mut bob_leg = vec![answered(
        described("relay-b", SIDE_B, 100, Direction::SendRecv),
        described("bob", BOB, 200, Direction::SendRecv),
    )];
    if hold {
        alice_leg.push(answered(
            described("alice", ALICE, 1000, Direction::SendOnly),
            described("relay-a", SIDE_A, 1300, Direction::RecvOnly),
        ));
        bob_leg.push(answered(
            described("relay-b", SIDE_B, 1100, Direction::SendOnly),
            described("bob", BOB, 1200, Direction::RecvOnly),
        ));
    }
    let ending = |by: &str, sent_ms: u64| Ending {
        by: by.to_string(),
        at: Instants { sent_ms, delivered_ms: Some(sent_ms + 100) },
    };
    let alice_leg = Session { exchanges: alice_leg, ended: bye.then(|| ending("alice", 2000)) };
    let bob_leg = Session { exchanges: bob_leg, ended: bye.then(|| ending("relay-b", 2100)) };
    Signalling { sessions: vec![alice_leg, bob_leg] }
}

/// `from`'s packets to `to`, of `ssrc`, every 20 ms from `start_ms` before
/// `until_ms`, each timestamped at its send.
fn spurt(from: &str, to: &str, ssrc: u32, start_ms: u64, until_ms: u64) -> Vec<Sent> {
    (start_ms..until_ms)
        .step_by(20)
        .enumerate()
        .map(|(i, at_ms)| {
            let n = u16::try_from(i).unwrap();
            let fields = Rtp {
                ssrc,
                seq: 1000 + n,
                timestamp: 8000 + 8 * u32::try_from(at_ms).unwrap(),
                payload_type: 0,
                marker: n == 0,
            };
            hand(at_ms, from, to, fields, 0xd5)
        })
        .collect()
}

/// The relay's copy of each of `sent` that `forwards` keeps, out of `from`
/// toward `to`, as it reaches the relay a millisecond after its send.
fn relayed(sent: &[Sent], from: &str, to: &str, forwards: impl Fn(&Sent) -> bool) -> Vec<Sent> {
    sent.iter()
        .filter(|s| forwards(s))
        .map(|s| Sent {
            at_ms: s.at_ms + 1,
            from: addr(from),
            to: addr(to),
            bytes: s.bytes.clone(),
            fate: Fate::InFlight,
        })
        .collect()
}

fn checked(sent: Vec<Sent>, signalling: Signalling) -> Report {
    let options = Options {
        formats: formats(),
        signalling: Some(signalling),
        elements: Elements::none().with_pair(addr(SIDE_A), addr(SIDE_B), 0),
        ..Options::assert_exact()
    };
    check(&MediaTrace::new(records(sent)), options)
}

/// The gating findings of `report`: rule, source and count.
fn failing(report: &Report) -> Vec<(Rule, SocketAddr, u64)> {
    report.failing().map(|f| (f.rule(), f.from, f.count)).collect()
}

#[test]
fn a_relay_that_stops_forwarding_a_stated_source_fails_a_test() {
    let alice = spurt(ALICE, SIDE_A, 0xa, 500, 700);
    let out = relayed(&alice, SIDE_B, BOB, |s| s.at_ms < 600);
    let report = checked([alice, out].concat(), anchored(false, false));
    assert_eq!(failing(&report), [(Rule::PassThrough, addr(ALICE), 5)]);
}

/// Mallory's packets reach side A from an address no description states:
/// the relay keeps them, a note; her packets themselves fail the test.
#[test]
fn a_relay_that_keeps_an_unstated_sources_packets_is_noted() {
    let alice = spurt(ALICE, SIDE_A, 0xa, 500, 700);
    let out = relayed(&alice, SIDE_B, BOB, |_| true);
    let mallory = spurt(MALLORY, SIDE_A, 0xbad, 500, 600);
    let report = checked([alice, out, mallory].concat(), anchored(false, false));
    assert_eq!(failing(&report), [(Rule::Address, addr(MALLORY), 5)]);
}

/// Alice hangs up at 2000; the relay ends bob's leg at 2100. Bob sends
/// until the BYE reaches him at 2200; the relay forwards what reached it
/// by 2100 and keeps the rest, which reached it after its end of bob's
/// leg ended.
#[test]
fn the_packets_in_flight_at_a_bye_a_relay_keeps_trip_no_gating_rule() {
    let alice = spurt(ALICE, SIDE_A, 0xa, 500, 2000);
    let to_bob = relayed(&alice, SIDE_B, BOB, |_| true);
    let bob = spurt(BOB, SIDE_B, 0xb, 500, 2200);
    let to_alice = relayed(&bob, SIDE_A, ALICE, |s| s.at_ms < 2100);
    let report = checked([alice, to_bob, bob, to_alice].concat(), anchored(false, true));
    assert_eq!(failing(&report), []);
}

/// The relay forwards all bob sent before the BYE reached him, past its
/// end of alice's leg at 2100: its copies are not judged by rule 10.
#[test]
fn the_packets_in_flight_at_a_bye_a_relay_forwards_trip_no_gating_rule() {
    let alice = spurt(ALICE, SIDE_A, 0xa, 500, 2000);
    let to_bob = relayed(&alice, SIDE_B, BOB, |_| true);
    let bob = spurt(BOB, SIDE_B, 0xb, 500, 2200);
    let to_alice = relayed(&bob, SIDE_A, ALICE, |_| true);
    let report = checked([alice, to_bob, bob, to_alice].concat(), anchored(false, true));
    assert_eq!(failing(&report), []);
}

/// Bob stops with his answer to the hold at 1200: the relay's copies of
/// his last packets reach alice before the relay's answer to her.
#[test]
fn a_hold_through_a_relay_trips_no_rule() {
    let alice = spurt(ALICE, SIDE_A, 0xa, 500, 1500);
    let to_bob = relayed(&alice, SIDE_B, BOB, |_| true);
    let bob = spurt(BOB, SIDE_B, 0xb, 500, 1200);
    let to_alice = relayed(&bob, SIDE_A, ALICE, |_| true);
    let report = checked([alice, to_bob, bob, to_alice].concat(), anchored(true, false));
    assert_eq!(report.findings(), []);
}

/// Alice's hold reaches the relay at 1100: it stops forwarding bob to her
/// there, while bob's leg is still sendrecv until his answer at 1200. The
/// hold is under way on alice's leg: what the relay keeps meanwhile is not
/// owed.
#[test]
fn a_relay_that_applies_a_hold_at_its_offer_trips_no_gating_rule() {
    let alice = spurt(ALICE, SIDE_A, 0xa, 500, 1500);
    let to_bob = relayed(&alice, SIDE_B, BOB, |_| true);
    let bob = spurt(BOB, SIDE_B, 0xb, 500, 1200);
    let to_alice = relayed(&bob, SIDE_A, ALICE, |s| s.at_ms < 1100);
    let report = checked([alice, to_bob, bob, to_alice].concat(), anchored(true, false));
    assert_eq!(failing(&report), []);
}

/// Alice's BYE reaches the relay at 2100 and the relay stops forwarding to
/// her there; its own BYE to bob leaves at 2150. What bob sends meanwhile
/// is not owed: the relay's end of alice's leg has ended.
#[test]
fn a_relay_that_stops_at_the_bye_before_ending_the_far_leg_trips_no_gating_rule() {
    let mut signalling = anchored(false, true);
    signalling.sessions[1].ended = Some(Ending {
        by: "relay-b".to_string(),
        at: Instants { sent_ms: 2150, delivered_ms: Some(2250) },
    });
    let alice = spurt(ALICE, SIDE_A, 0xa, 500, 2000);
    let to_bob = relayed(&alice, SIDE_B, BOB, |_| true);
    let bob = spurt(BOB, SIDE_B, 0xb, 500, 2250);
    let to_alice = relayed(&bob, SIDE_A, ALICE, |s| s.at_ms < 2100);
    let report = checked([alice, to_bob, bob, to_alice].concat(), signalling);
    assert_eq!(failing(&report), []);
}
