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
    check, Description, Direction, Elements, Ending, Exchange, Finding, Instants, Kept, Kind,
    Opening, Options, Outcome, Purpose, Report, Rule, Session, Signalling, Tolerance,
};
use rtp_trace::{Fate, MediaTrace};
use rtp_wire::{PayloadType, Ssrc};

use crate::records::{addr, formats, hand, records, Rtp, Sent, ALICE, BOB};

const SIDE_A: &str = "203.0.113.1:30000";
const SIDE_B: &str = "203.0.113.1:30002";
const SIDE_A2: &str = "203.0.113.1:30004";
const MALLORY: &str = "192.0.2.66:40000";
const CAROL: &str = "192.0.2.30:49170";
const DAVE: &str = "198.51.100.40:5004";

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
    Exchange::offered(offer, Outcome::Answered(answer))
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
    let alice_leg = Session {
        exchanges: alice_leg,
        ended: bye.then(|| ending("alice", 2000)),
        opening_unseen: false,
    };
    let bob_leg = Session {
        exchanges: bob_leg,
        ended: bye.then(|| ending("relay-b", 2100)),
        opening_unseen: false,
    };
    Signalling { sessions: vec![alice_leg, bob_leg] }
}

/// `from`'s PCMU packets to `to`, of `ssrc`, every 20 ms from `start_ms`
/// before `until_ms`, each timestamped at its send.
fn spurt(from: &str, to: &str, ssrc: u32, start_ms: u64, until_ms: u64) -> Vec<Sent> {
    spurt_of(0, from, to, ssrc, (start_ms, until_ms))
}

/// [`spurt`] of payload type `payload_type`, from the first instant of
/// `span` before the second.
fn spurt_of(payload_type: u8, from: &str, to: &str, ssrc: u32, span: (u64, u64)) -> Vec<Sent> {
    (span.0..span.1)
        .step_by(20)
        .enumerate()
        .map(|(i, at_ms)| {
            let n = u16::try_from(i).unwrap();
            let fields = Rtp {
                ssrc,
                seq: 1000 + n,
                timestamp: 8000 + 8 * u32::try_from(at_ms).unwrap(),
                payload_type,
                marker: n == 0,
            };
            hand(at_ms, from, to, fields, 0xd5)
        })
        .collect()
}

/// `from`'s PCMU packets to `to`, of `ssrc`, every 20 ms inside each of
/// `spans`, one numbering from sequence 1000 across them, the first packet
/// of each span marked as a talkspurt's start.
fn talkspurts(from: &str, to: &str, ssrc: u32, spans: &[(u64, u64)]) -> Vec<Sent> {
    let instants = spans.iter().flat_map(|&(start, until)| {
        (start..until).step_by(20).map(move |at_ms| (at_ms, at_ms == start))
    });
    instants
        .enumerate()
        .map(|(i, (at_ms, marker))| {
            let fields = Rtp {
                ssrc,
                seq: 1000 + u16::try_from(i).unwrap(),
                timestamp: 8000 + 8 * u32::try_from(at_ms).unwrap(),
                payload_type: 0,
                marker,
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
    let elements = Elements::none().with_pair(addr(SIDE_A), addr(SIDE_B), 0);
    checked_through(sent, signalling, elements)
}

fn checked_through(sent: Vec<Sent>, signalling: Signalling, elements: Elements) -> Report {
    let options = Options {
        formats: formats(),
        signalling: Some(signalling),
        elements,
        ..Options::assert_exact()
    };
    check(&MediaTrace::new(records(sent)), options)
}

/// The gating findings of `report`: rule, the address charged, and count.
fn failing(report: &Report) -> Vec<(Rule, SocketAddr, u64)> {
    report.failing().map(|f| (f.rule(), f.charged(), f.count)).collect()
}

/// The relay keeps alice's packets from 600: not-forwarded, charged to the
/// relay's side A they reached, on alice's flow.
#[test]
fn a_relay_that_stops_forwarding_a_stated_source_fails_a_test() {
    let alice = spurt(ALICE, SIDE_A, 0xa, 500, 700);
    let out = relayed(&alice, SIDE_B, BOB, |s| s.at_ms < 600);
    let report = checked([alice, out].concat(), anchored(false, false));
    assert_eq!(failing(&report), [(Rule::PassThrough, addr(SIDE_A), 5)]);
    let kept: Vec<(SocketAddr, SocketAddr)> = report.failing().map(|f| (f.from, f.to)).collect();
    assert_eq!(kept, [(addr(ALICE), addr(SIDE_A))]);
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

/// A description sent at `sent_ms` and delivered a millisecond later, as the
/// relay's fabric carries media.
fn at_once(party: &str, rtp: &str, sent_ms: u64, direction: Direction) -> Description {
    Description { delivered_ms: Some(sent_ms + 1), ..described(party, rtp, sent_ms, direction) }
}

/// As [`anchored`], the relay answering each of alice's offers as bob's
/// answer reaches it, as it is told each side then: alice holds at 1000,
/// bob answers recvonly at 1100 and the relay answers her at 1101; alice
/// resumes at 1600, bob answers at 1700 and the relay answers her at 1701.
fn held_and_resumed() -> Signalling {
    let alice_leg = vec![
        answered(
            at_once("alice", ALICE, 0, Direction::SendRecv),
            at_once("relay-a", SIDE_A, 101, Direction::SendRecv),
        ),
        answered(
            at_once("alice", ALICE, 1000, Direction::SendOnly),
            at_once("relay-a", SIDE_A, 1101, Direction::RecvOnly),
        ),
        answered(
            at_once("alice", ALICE, 1600, Direction::SendRecv),
            at_once("relay-a", SIDE_A, 1701, Direction::SendRecv),
        ),
    ];
    let bob_leg = vec![
        answered(
            at_once("relay-b", SIDE_B, 1, Direction::SendRecv),
            at_once("bob", BOB, 100, Direction::SendRecv),
        ),
        answered(
            at_once("relay-b", SIDE_B, 1001, Direction::SendOnly),
            at_once("bob", BOB, 1100, Direction::RecvOnly),
        ),
        answered(
            at_once("relay-b", SIDE_B, 1601, Direction::SendRecv),
            at_once("bob", BOB, 1700, Direction::SendRecv),
        ),
    ];
    let leg = |exchanges| Session { exchanges, ended: None, opening_unseen: false };
    Signalling { sessions: vec![leg(alice_leg), leg(bob_leg)] }
}

/// Bob stops at his answer to the hold and sends again from his answer to
/// the resume, his numbering going on. The relay withholds his packet of
/// each answer's millisecond, which reaches it as the relay's end facing
/// alice is closed, at its answer to the hold or the millisecond before its
/// answer to the resume: the gap its copies to alice show is a note.
#[test]
fn a_gap_a_relay_leaves_withholding_toward_a_closed_direction_is_a_note() {
    let bob = talkspurts(BOB, SIDE_B, 0xb, &[(500, 1101), (1700, 2000)]);
    let edges = [1100, 1700];
    let to_alice = relayed(&bob, SIDE_A, ALICE, |s| !edges.contains(&s.at_ms));
    let report = checked([bob, to_alice].concat(), held_and_resumed());
    assert_eq!(failing(&report), []);
    let losses: Vec<(SocketAddr, SocketAddr, u64)> = report
        .findings()
        .iter()
        .filter(|f| f.kind == Kind::SequenceLoss)
        .map(|f| (f.from, f.to, f.count))
        .collect();
    assert_eq!(losses, [(addr(SIDE_A), addr(ALICE), 1)]);
}

/// Bob's packets either side of the hold leave him late, off the instants
/// their timestamps state, the packets around each as late as it. The relay
/// withholds what reaches it toward the closed direction and forwards the
/// rest at once: the step its copies show across the hold is bob's.
#[test]
fn a_step_across_a_hold_between_copies_as_far_apart_as_sent_is_the_senders() {
    let mut bob = talkspurts(BOB, SIDE_B, 0xb, &[(500, 1160), (1700, 2000)]);
    let first = bob.iter().position(|s| s.at_ms == 1700).unwrap();
    bob[first..].iter_mut().for_each(|s| s.at_ms += 9);
    let to_alice = relayed(&bob, SIDE_A, ALICE, |s| !(1100..=1700).contains(&s.at_ms));
    let report = checked([bob, to_alice].concat(), held_and_resumed());
    assert!(report.failing().all(|f| f.charged() == addr(BOB)), "{:#?}", report.findings());
}

/// The relay sends each packet after the resume on 9 ms after it took it,
/// where it took 1 ms before the hold: the step off the time is its own.
#[test]
fn a_step_across_a_hold_a_relay_makes_fails_a_test() {
    let bob = talkspurts(BOB, SIDE_B, 0xb, &[(500, 1100), (1720, 2000)]);
    let mut to_alice = relayed(&bob, SIDE_A, ALICE, |_| true);
    let resumed = to_alice.iter_mut().filter(|s| s.at_ms > 1700);
    resumed.for_each(|s| s.at_ms += 8);
    let report = checked([bob, to_alice].concat(), held_and_resumed());
    let steps = report.failing().filter(|f| f.kind == Kind::TimestampStep);
    assert_eq!(steps.map(Finding::charged).collect::<Vec<_>>(), [addr(SIDE_A)]);
}

/// Bob's packet after the resume overtakes the one before it. The relay
/// withheld his last ones of the hold: of the numbers its copies skip, some
/// it withheld and one bob had not sent, so the gap is a note.
#[test]
fn a_gap_of_numbers_withheld_and_not_sent_yet_is_a_note() {
    let mut bob = talkspurts(BOB, SIDE_B, 0xb, &[(500, 1160), (1720, 2000)]);
    let first = bob.iter().position(|s| s.at_ms == 1720).unwrap();
    bob[first].at_ms += 25;
    bob.sort_by_key(|s| s.at_ms);
    let to_alice = relayed(&bob, SIDE_A, ALICE, |s| !(1100..1700).contains(&s.at_ms));
    let report = checked([bob, to_alice].concat(), held_and_resumed());
    assert!(!gates_on_the_gap_to_alice(&report), "{:#?}", report.findings());
}

/// [`checked`] within the real clock's tolerance, its grace 200 ms.
fn checked_on_the_real_clock(sent: Vec<Sent>, signalling: Signalling) -> Report {
    let options = Options {
        formats: formats(),
        signalling: Some(signalling),
        elements: Elements::none().with_pair(addr(SIDE_A), addr(SIDE_B), 0),
        tolerance: Tolerance::CAPTURE,
        ..Options::assert_exact()
    };
    check(&MediaTrace::new(records(sent)), options)
}

/// Whether `report` gates on a gap in the relay's copies to alice.
fn gates_on_the_gap_to_alice(report: &Report) -> bool {
    report
        .failing()
        .any(|f| f.kind == Kind::SequenceGap && (f.from, f.to) == (addr(SIDE_A), addr(ALICE)))
}

/// Bob is silent through the hold and sends again from his answer to the
/// resume at 1700; the relay forwards none of his packets that reach it
/// before 1881, resuming 180 ms late. Those it kept reached it with the
/// direction open again: it lost what it owed, and the gap gates on the
/// real clock's tolerance as on the paused clock's, whatever its grace.
#[test]
fn a_gap_a_relay_leaves_resuming_late_gates_on_the_real_clock() {
    let bob = talkspurts(BOB, SIDE_B, 0xb, &[(500, 1000), (1700, 2400)]);
    let to_alice = relayed(&bob, SIDE_A, ALICE, |s| s.at_ms < 1000 || s.at_ms >= 1880);
    let sent = [bob, to_alice].concat();
    let real = checked_on_the_real_clock(sent.clone(), held_and_resumed());
    assert!(gates_on_the_gap_to_alice(&real), "{:#?}", real.findings());
    let paused = checked(sent, held_and_resumed());
    assert!(gates_on_the_gap_to_alice(&paused), "{:#?}", paused.findings());
}

/// The relay resumes one packet late: it keeps bob's packet that reaches it
/// at 1701, its answer to the resume's millisecond, and the next one at
/// 1721, twenty milliseconds into the open direction. The second explains
/// nothing, and the gap gates on both clocks.
#[test]
fn a_relay_that_resumes_one_packet_late_gates() {
    let bob = talkspurts(BOB, SIDE_B, 0xb, &[(500, 1000), (1700, 2400)]);
    let to_alice = relayed(&bob, SIDE_A, ALICE, |s| s.at_ms < 1000 || s.at_ms >= 1740);
    let sent = [bob, to_alice].concat();
    let paused = checked(sent.clone(), held_and_resumed());
    assert!(gates_on_the_gap_to_alice(&paused), "{:#?}", paused.findings());
    let real = checked_on_the_real_clock(sent, held_and_resumed());
    assert!(gates_on_the_gap_to_alice(&real), "{:#?}", real.findings());
}

/// Bob's packets run a millisecond past the grid, so the first after the
/// resume reaches the relay at 1702, the millisecond after its answer at
/// 1701. The relay keeps it: the direction was open at its arrival and the
/// millisecond before, and the gap gates on both clocks.
#[test]
fn a_packet_kept_the_millisecond_after_the_resume_answer_gates() {
    let mut bob = talkspurts(BOB, SIDE_B, 0xb, &[(500, 1000), (1700, 2400)]);
    for sent in &mut bob {
        sent.at_ms += 1;
    }
    let to_alice = relayed(&bob, SIDE_A, ALICE, |s| s.at_ms < 1000 || s.at_ms > 1701);
    let sent = [bob, to_alice].concat();
    let paused = checked(sent.clone(), held_and_resumed());
    assert!(gates_on_the_gap_to_alice(&paused), "{:#?}", paused.findings());
    let real = checked_on_the_real_clock(sent, held_and_resumed());
    assert!(gates_on_the_gap_to_alice(&real), "{:#?}", real.findings());
}

/// Bob sends throughout, against his `recvonly` answer through the hold; the
/// relay withholds what reaches it from its answer to the hold to the
/// millisecond before its answer to the resume. On the real clock's
/// tolerance too, only bob's breach gates, charged to him: the gap the
/// relay leaves is a note.
#[test]
fn a_gap_a_relay_leaves_withholding_through_a_hold_is_a_note_on_the_real_clock() {
    let bob = talkspurts(BOB, SIDE_B, 0xb, &[(500, 2400)]);
    let to_alice = relayed(&bob, SIDE_A, ALICE, |s| !(1100..1700).contains(&s.at_ms));
    let report = checked_on_the_real_clock([bob, to_alice].concat(), held_and_resumed());
    assert_eq!(failing(&report), [(Rule::Direction, addr(BOB), 20)], "{:#?}", report.findings());
    assert!(!gates_on_the_gap_to_alice(&report));
}

/// The relay keeps bob's packets from 600 to 640 of a call both ways open,
/// then forwards again: the gap in its copies to alice gates beside what it
/// kept.
#[test]
fn a_gap_a_relay_leaves_keeping_what_it_owes_fails_a_test() {
    let bob = spurt(BOB, SIDE_B, 0xb, 500, 800);
    let to_alice = relayed(&bob, SIDE_A, ALICE, |s| !(600..660).contains(&s.at_ms));
    let report = checked([bob, to_alice].concat(), anchored(false, false));
    let kinds: Vec<Kind> = report.failing().map(|f| f.kind).collect();
    assert_eq!(
        kinds,
        [Kind::PassThroughNotForwarded, Kind::SequenceGap],
        "{:?}",
        report.findings()
    );
}

/// [`checked`] as a test that measures its quality checks.
fn measured(sent: Vec<Sent>, signalling: Signalling) -> Report {
    let options = Options {
        purpose: Purpose::Measure,
        formats: formats(),
        signalling: Some(signalling),
        elements: Elements::none().with_pair(addr(SIDE_A), addr(SIDE_B), 0),
        ..Options::assert_exact()
    };
    check(&MediaTrace::new(records(sent)), options)
}

/// [`a_gap_a_relay_leaves_keeping_what_it_owes_fails_a_test`] where the
/// test measures its quality: what the relay kept is a note, the gap its
/// copies show a loss the kept packets explain, and the measure's figures
/// hold the three packets kept in the middle of bob's 15.
#[test]
fn what_a_relay_keeps_of_what_it_owes_is_measured_where_the_test_measures() {
    let bob = spurt(BOB, SIDE_B, 0xb, 500, 800);
    let to_alice = relayed(&bob, SIDE_A, ALICE, |s| !(600..660).contains(&s.at_ms));
    let report = measured([bob, to_alice].concat(), anchored(false, false));
    assert_eq!(report.failing().count(), 0, "{:#?}", report.findings());
    let kinds: Vec<Kind> = report.findings().iter().map(|f| f.kind).collect();
    assert_eq!(kinds, [Kind::PassThroughNotForwarded, Kind::SequenceLoss], "{kinds:?}");
    let figures = Kept { in_middle: 3, past_start: 15, longest: 3, ..Kept::default() };
    assert_eq!(report.kept(), [((addr(BOB), addr(SIDE_B), Some(Ssrc::new(0xb))), figures)]);
}

/// A relay that keeps every packet of bob's it owes: all is cut at the
/// start, nothing owed past it, each with the instant it reached the
/// relay, 1 ms after bob sent it.
#[test]
fn a_relay_that_keeps_a_whole_stream_measures_it_as_cut_at_the_start() {
    let bob = spurt(BOB, SIDE_B, 0xb, 500, 800);
    let report = measured(bob, anchored(false, false));
    assert_eq!(report.failing().count(), 0, "{:#?}", report.findings());
    let cut_arrived_ms = (501..801).step_by(20).collect();
    let figures = Kept { at_start: 15, cut_arrived_ms, ..Kept::default() };
    assert_eq!(report.kept(), [((addr(BOB), addr(SIDE_B), Some(Ssrc::new(0xb))), figures)]);
}

/// Two runs of kept packets, one then two, apart: the longest is two.
#[test]
fn the_longest_run_a_relay_keeps_is_the_longest_silence_it_made() {
    let bob = spurt(BOB, SIDE_B, 0xb, 500, 800);
    let kept = |s: &Sent| s.at_ms == 560 || (640..680).contains(&s.at_ms);
    let to_alice = relayed(&bob, SIDE_A, ALICE, |s| !kept(s));
    let report = measured([bob, to_alice].concat(), anchored(false, false));
    let figures = Kept { in_middle: 3, past_start: 15, longest: 2, ..Kept::default() };
    assert_eq!(report.kept(), [((addr(BOB), addr(SIDE_B), Some(Ssrc::new(0xb))), figures)]);
}

/// Bob skips two numbers himself, and the relay forwards all he sends:
/// where the test measures, his own gap still gates, charged to him; the
/// relay's faithful copies raise nothing.
#[test]
fn a_senders_own_gap_through_a_relay_gates_where_the_test_measures() {
    let mut bob = spurt(BOB, SIDE_B, 0xb, 500, 800);
    bob.drain(5..7);
    let to_alice = relayed(&bob, SIDE_A, ALICE, |_| true);
    let report = measured([bob, to_alice].concat(), anchored(false, false));
    assert_eq!(failing(&report), [(Rule::Sequence, addr(BOB), 1)], "{:#?}", report.findings());
    assert_eq!(report.kept(), []);
}

/// [`a_gap_a_relay_leaves_during_a_reoffer_that_closes_nothing_fails_a_test`]
/// where the test measures: the relay owed nothing of what it kept, so
/// nothing explains the gap, and it still gates.
#[test]
fn a_gap_a_relay_leaves_keeping_what_it_did_not_owe_gates_where_the_test_measures() {
    let bob = spurt(BOB, SIDE_B, 0xb, 500, 1400);
    let to_alice = relayed(&bob, SIDE_A, ALICE, |s| !(1020..=1100).contains(&s.at_ms));
    let options = Options {
        purpose: Purpose::Measure,
        formats: formats(),
        signalling: Some(refreshed()),
        elements: Elements::none().with_pair(addr(SIDE_A), addr(SIDE_B), 0),
        ..Options::assert_exact()
    };
    let report = check(&MediaTrace::new(records([bob, to_alice].concat())), options);
    assert_eq!(failing(&report), [(Rule::Sequence, addr(SIDE_A), 1)], "{:#?}", report.findings());
    assert_eq!(report.kept(), []);
}

/// [`held_and_resumed`]'s exchanges with every direction `sendrecv`: two
/// re-offers that close nothing.
fn refreshed() -> Signalling {
    let mut signalling = held_and_resumed();
    for exchange in signalling.sessions.iter_mut().flat_map(|s| s.exchanges.iter_mut()) {
        exchange.offer.direction = Direction::SendRecv;
        if let Outcome::Answered(answer) = &mut exchange.outcome {
            answer.direction = Direction::SendRecv;
        }
    }
    signalling
}

/// A re-offer that closes nothing is under way from 1000 to the relay's
/// answer at 1101; the relay keeps bob's packets that reach it meanwhile,
/// which it was not owed with the exchange under way, then forwards again:
/// the direction stayed open, so nothing explains the gap, and it gates.
#[test]
fn a_gap_a_relay_leaves_during_a_reoffer_that_closes_nothing_fails_a_test() {
    let bob = spurt(BOB, SIDE_B, 0xb, 500, 1400);
    let to_alice = relayed(&bob, SIDE_A, ALICE, |s| !(1020..=1100).contains(&s.at_ms));
    let report = checked([bob, to_alice].concat(), refreshed());
    assert_eq!(failing(&report), [(Rule::Sequence, addr(SIDE_A), 1)], "{:#?}", report.findings());
}

/// The relay applies alice's hold as her offer reaches it, before its own
/// answer closes the direction at 1101: what bob sends meanwhile is not
/// owed, with the exchange under way, but reached it with the direction
/// still open, and the gap it leaves gates once bob resumes.
#[test]
fn a_gap_a_relay_leaves_holding_before_the_answer_closes_the_direction_fails_a_test() {
    let bob = talkspurts(BOB, SIDE_B, 0xb, &[(500, 1101), (1700, 2000)]);
    let to_alice = relayed(&bob, SIDE_A, ALICE, |s| !(1001..=1700).contains(&s.at_ms));
    let report = checked([bob, to_alice].concat(), held_and_resumed());
    assert_eq!(failing(&report), [(Rule::Sequence, addr(SIDE_A), 1)], "{:#?}", report.findings());
}

/// Each finding of rule 11 on what the relay kept: kind, source and count.
fn kept(report: &Report) -> Vec<(Kind, SocketAddr, u64)> {
    let kept =
        |f: &&Finding| matches!(f.kind, Kind::PassThroughNotForwarded | Kind::PassThroughDropped);
    report.findings().iter().filter(kept).map(|f| (f.kind, f.from, f.count)).collect()
}

/// The relay answers alice recvonly, so its side A sends her nothing,
/// while bob's leg is sendrecv both ways: what bob sends is not owed
/// toward alice, and the relay keeps it.
#[test]
fn a_packet_toward_a_leg_whose_element_end_does_not_send_is_not_owed() {
    let mut signalling = anchored(false, false);
    signalling.sessions[0].exchanges[0] = answered(
        described("alice", ALICE, 0, Direction::SendRecv),
        described("relay-a", SIDE_A, 300, Direction::RecvOnly),
    );
    let alice = spurt(ALICE, SIDE_A, 0xa, 500, 700);
    let to_bob = relayed(&alice, SIDE_B, BOB, |_| true);
    let bob = spurt(BOB, SIDE_B, 0xb, 500, 700);
    let report = checked([alice, to_bob, bob].concat(), signalling);
    assert_eq!(failing(&report), []);
    assert_eq!(kept(&report), [(Kind::PassThroughDropped, addr(BOB), 10)]);
}

/// Alice re-offers on her leg at 1000, answered by the relay at 1300 and
/// known to her at 1400, while bob's leg stays settled; she stops sending
/// as the answer reaches her. What she sends meanwhile is not owed with
/// her leg's exchange under way, and the relay keeps it.
#[test]
fn a_packet_to_a_leg_with_an_exchange_under_way_is_not_owed() {
    let mut signalling = anchored(false, false);
    signalling.sessions[0].exchanges.push(answered(
        described("alice", ALICE, 1000, Direction::SendRecv),
        described("relay-a", SIDE_A, 1300, Direction::SendRecv),
    ));
    let alice = spurt(ALICE, SIDE_A, 0xa, 500, 1400);
    let to_bob = relayed(&alice, SIDE_B, BOB, |s| s.at_ms < 1000);
    let report = checked([alice, to_bob].concat(), signalling);
    assert_eq!(failing(&report), []);
    assert_eq!(kept(&report), [(Kind::PassThroughDropped, addr(ALICE), 20)]);
}

/// Alice sends payload type 8, which neither the relay's description nor
/// bob's lists, and the relay forwards it unchanged: the breach is hers,
/// charged once.
#[test]
fn a_partys_payload_type_through_a_relay_is_charged_to_her_once() {
    let alice = spurt_of(8, ALICE, SIDE_A, 0xa, (500, 600));
    let to_bob = relayed(&alice, SIDE_B, BOB, |_| true);
    let report = checked([alice, to_bob].concat(), anchored(false, false));
    assert_eq!(failing(&report), [(Rule::PayloadType, addr(ALICE), 5)]);
}

/// As [`anchored`], bob's answer at 200 `recvonly`, and a later answer to
/// the same offer at 2000, `sendrecv`, which opens an exchange of its own.
fn answered_again() -> Signalling {
    let mut signalling = anchored(false, false);
    let offer = described("relay-b", SIDE_B, 100, Direction::SendRecv);
    let early = described("bob", BOB, 200, Direction::RecvOnly);
    let again = Exchange {
        opening: Opening::Answer,
        ..answered(offer.clone(), described("bob", BOB, 2000, Direction::SendRecv))
    };
    signalling.sessions[1].exchanges = vec![answered(offer, early), again];
    signalling
}

/// Alice's packets reach the relay from 600 to 700, after bob's first
/// answer is known, and from 2000 to 2100, while the later answer is under
/// way; the relay keeps them all. The first were owed: a later answer opens
/// its exchange at its own send, not at its offer's.
#[test]
fn a_later_answer_to_an_offer_is_under_way_from_its_own_send() {
    let alice = talkspurts(ALICE, SIDE_A, 0xa, &[(600, 700), (2000, 2100)]);
    let report = checked(alice, answered_again());
    assert_eq!(failing(&report), [(Rule::PassThrough, addr(SIDE_A), 5)]);
    let owed_then_not = [
        (Kind::PassThroughNotForwarded, addr(ALICE), 5),
        (Kind::PassThroughDropped, addr(ALICE), 5),
    ];
    assert_eq!(kept(&report), owed_then_not);
}

/// As [`anchored`], carol answering the relay's offer on bob's leg first,
/// at 150, and bob later, at 200: bob's answer is the one in force for the
/// relay's side B from its delivery at 300.
fn answered_by_two() -> Signalling {
    let mut signalling = anchored(false, false);
    let offer = described("relay-b", SIDE_B, 100, Direction::SendRecv);
    let first = answered(offer.clone(), described("carol", CAROL, 150, Direction::SendRecv));
    let later = Exchange {
        opening: Opening::Answer,
        ..answered(offer, described("bob", BOB, 200, Direction::SendRecv))
    };
    signalling.sessions[1].exchanges = vec![first, later];
    signalling
}

/// Carol still sends once bob's answer is in force for side B; the relay
/// forwards bob's media and keeps hers. It owed hers nothing: her packets
/// reach side B from a peer not in force for it.
#[test]
fn a_packet_from_a_peer_not_in_force_for_the_relays_end_is_not_owed() {
    let bob = spurt(BOB, SIDE_B, 0xb, 600, 700);
    let to_alice = relayed(&bob, SIDE_A, ALICE, |_| true);
    let carol = spurt(CAROL, SIDE_B, 0xc, 600, 700);
    let report = checked([bob, to_alice, carol].concat(), answered_by_two());
    assert_eq!(failing(&report), [], "{:#?}", report.findings());
    assert_eq!(kept(&report), [(Kind::PassThroughDropped, addr(CAROL), 5)]);
}

/// Call 1 as [`anchored`] has it, and call 2: carol's leg with the relay's
/// side A2 from 900, and the relay's leg toward dave, on side B again, from
/// 1000.
fn two_calls_on_side_b() -> Signalling {
    let mut signalling = anchored(false, false);
    let leg = |offer, answer| Session {
        exchanges: vec![answered(offer, answer)],
        ended: None,
        opening_unseen: false,
    };
    signalling.sessions.push(leg(
        described("carol", CAROL, 900, Direction::SendRecv),
        described("relay-a2", SIDE_A2, 1200, Direction::SendRecv),
    ));
    signalling.sessions.push(leg(
        described("relay-b2", SIDE_B, 1000, Direction::SendRecv),
        described("dave", DAVE, 1100, Direction::SendRecv),
    ));
    signalling
}

/// The relay grants side B to call 2 at 1000, paired with side A2, while
/// call 1's leg toward bob still states it: dave's packets reach a port
/// two live sessions state at once, which fails the test whatever the
/// relay then does with them.
#[test]
fn a_port_two_live_sessions_state_at_once_fails_a_test() {
    let elements = Elements::none().with_pair(addr(SIDE_A), addr(SIDE_B), 0).with_pair(
        addr(SIDE_A2),
        addr(SIDE_B),
        1000,
    );
    let dave = spurt(DAVE, SIDE_B, 0xd, 1500, 1600);
    let to_carol = relayed(&dave, SIDE_A2, CAROL, |_| true);
    let report = checked_through([dave, to_carol].concat(), two_calls_on_side_b(), elements);
    let found: Vec<(Rule, SocketAddr, SocketAddr, String)> =
        report.failing().map(|f| (f.rule(), f.from, f.charged(), f.fact.clone())).collect();
    let shared = "203.0.113.1:30002 is stated at once by two live sessions".to_string();
    assert_eq!(found, [(Rule::PassThrough, addr(DAVE), addr(SIDE_B), shared)]);
}
