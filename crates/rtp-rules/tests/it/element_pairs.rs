//! Rule 11 through paired ports, and rule 4 on a path two sources share: a
//! copy leaves by the port paired with the one its packet reached. A copy
//! back to its source, one that reached another pair's port, and one out
//! of a port whose pair is not stated fail a test; so do two sources
//! interleaved on one path, which a change of source after the earlier one
//! stopped does not.

use std::collections::BTreeSet;
use std::net::SocketAddr;

use rtp_rules::{check, Elements, Options, Report, Rule};
use rtp_trace::{Fate, MediaTrace};

use crate::records::{addr, formats, hand, records, Rtp, Sent, ALICE, BOB};

const SIDE_A: &str = "203.0.113.1:30000";
const SIDE_B: &str = "203.0.113.1:30002";
const SIDE_A2: &str = "203.0.113.1:30004";
const SIDE_B2: &str = "203.0.113.1:30006";
const SIDE_B3: &str = "203.0.113.1:30008";
const CAROL: &str = "192.0.2.30:49170";

/// Packet `n` of `ssrc` sent at `at_ms`: sequence `1000 + n`, its
/// timestamp following the send instant at 8 kHz, the first marked.
fn packet(at_ms: u64, from: &str, to: &str, ssrc: u32, n: u16) -> Sent {
    let fields = Rtp {
        ssrc,
        seq: 1000 + n,
        timestamp: 8000 + 8 * u32::try_from(at_ms).unwrap(),
        payload_type: 0,
        marker: n == 0,
    };
    hand(at_ms, from, to, fields, 0xd5)
}

/// The element's copy of `sent`, from `from` to `to`, a millisecond after
/// it reached the element.
fn copy(sent: &Sent, from: &str, to: &str) -> Sent {
    Sent {
        at_ms: sent.at_ms + 1,
        from: addr(from),
        to: addr(to),
        bytes: sent.bytes.clone(),
        fate: Fate::InFlight,
    }
}

fn through(sent: Vec<Sent>, elements: Elements, options: Options) -> Report {
    let options = Options { formats: formats(), elements, ..options };
    check(&MediaTrace::new(records(sent)), options)
}

/// Side A and side B of one call, paired from the start.
fn one_call() -> Elements {
    Elements::none().with_pair(addr(SIDE_A), addr(SIDE_B), 0)
}

/// The gating findings of `report`: rule, source, SSRC and fact.
fn failing(report: &Report) -> BTreeSet<(Rule, SocketAddr, u32, String)> {
    report
        .failing()
        .map(|f| (f.rule(), f.from, f.ssrc.map_or(0, |s| s.get()), f.fact.clone()))
        .collect()
}

fn gate(rule: Rule, from: &str, ssrc: u32, fact: &str) -> (Rule, SocketAddr, u32, String) {
    (rule, addr(from), ssrc, fact.to_string())
}

/// The relay sends alice's packets back to her from side A and drops
/// bob's.
#[test]
fn a_copy_back_to_its_source_fails_a_test() {
    let mut sent = Vec::new();
    for k in 0..10u16 {
        let a = packet(20 * u64::from(k), ALICE, SIDE_A, 0xa, k);
        sent.push(copy(&a, SIDE_A, ALICE));
        sent.push(a);
        sent.push(packet(20 * u64::from(k) + 5, BOB, SIDE_B, 0xb, k));
    }
    let report = through(sent, one_call(), Options::assert_exact());
    let back = "sequence 1000 of SSRC 0x0000000a left 203.0.113.1:30000 back to its source";
    assert_eq!(failing(&report), [gate(Rule::PassThrough, SIDE_A, 0xa, back)].into());
}

/// Call 2's caller, carol, reaches side A2; her packets leave call 1's
/// side B toward bob, between alice's.
#[test]
fn a_copy_of_a_packet_another_pair_took_fails_a_test() {
    let mut sent = Vec::new();
    for k in 0..10u16 {
        let a = packet(20 * u64::from(k), ALICE, SIDE_A, 0xa, k);
        sent.push(copy(&a, SIDE_B, BOB));
        sent.push(a);
        let c = packet(20 * u64::from(k) + 7, CAROL, SIDE_A2, 0xc, k);
        sent.push(copy(&c, SIDE_B, BOB));
        sent.push(c);
    }
    let two_calls = one_call().with_pair(addr(SIDE_A2), addr(SIDE_B2), 0);
    let report = through(sent, two_calls, Options::assert_exact());
    let crossed = "sequence 1000 of SSRC 0x0000000c left 203.0.113.1:30002, having reached \
                   203.0.113.1:30004, paired then with 203.0.113.1:30006";
    let a_again = "SSRC 0x0000000a again after 0x0000000c, interleaved on one path";
    let c_again = "SSRC 0x0000000c again after 0x0000000a, interleaved on one path";
    let expected = [
        gate(Rule::PassThrough, SIDE_B, 0xc, crossed),
        gate(Rule::Ssrc, SIDE_B, 0xa, a_again),
        gate(Rule::Ssrc, SIDE_B, 0xc, c_again),
    ];
    assert_eq!(failing(&report), expected.into());
}

/// Side A is paired again with side B2 at 1000, as a relay reuses a port:
/// a packet that reached side A at 1500 leaves by side B2.
#[test]
fn a_pair_stated_later_holds_from_its_instant() {
    let elements = one_call().with_pair(addr(SIDE_A), addr(SIDE_B2), 1000);
    let early = packet(500, ALICE, SIDE_A, 0xa, 0);
    let late = packet(1500, ALICE, SIDE_A, 0xa, 1);
    let sent = vec![copy(&early, SIDE_B, BOB), early, copy(&late, SIDE_B2, BOB), late];
    let report = through(sent, elements, Options::assert_exact());
    assert_eq!(failing(&report), BTreeSet::new());
}

#[test]
fn a_copy_out_of_a_port_whose_pair_is_not_stated_fails_a_test_and_is_a_note_screening() {
    let elements = Elements::none().with_port(addr(SIDE_A)).with_port(addr(SIDE_B));
    let a = packet(0, ALICE, SIDE_A, 0xa, 0);
    let sent = vec![copy(&a, SIDE_B, BOB), a];
    let report = through(sent.clone(), elements.clone(), Options::assert_exact());
    let unpaired = "left 203.0.113.1:30002, whose pair is not stated";
    assert_eq!(failing(&report), [gate(Rule::PassThrough, SIDE_B, 0xa, unpaired)].into());
    let screened = through(sent, elements, Options::screen_capture());
    assert_eq!(failing(&screened), BTreeSet::new());
    assert!(screened.findings().iter().any(|f| f.fact == unpaired), "{:?}", screened.findings());
}

#[test]
fn two_sources_interleaved_on_one_path_fail_a_test_and_are_a_note_screening() {
    let mut sent = Vec::new();
    for k in 0..10u16 {
        sent.push(packet(20 * u64::from(k), ALICE, BOB, 0xa, k));
        sent.push(packet(20 * u64::from(k) + 10, ALICE, BOB, 0xb, k));
    }
    let report = through(sent.clone(), Elements::none(), Options::assert_exact());
    let a_again = "SSRC 0x0000000a again after 0x0000000b, interleaved on one path";
    let b_again = "SSRC 0x0000000b again after 0x0000000a, interleaved on one path";
    let expected = [gate(Rule::Ssrc, ALICE, 0xa, a_again), gate(Rule::Ssrc, ALICE, 0xb, b_again)];
    assert_eq!(failing(&report), expected.into());
    let screened = through(sent, Elements::none(), Options::screen_capture());
    assert_eq!(failing(&screened), BTreeSet::new());
}

/// Alice's source changes once the earlier one stopped: a note in a test.
#[test]
fn a_new_source_after_the_earlier_one_stopped_passes_a_test() {
    let mut sent: Vec<Sent> =
        (0..5u16).map(|k| packet(20 * u64::from(k), ALICE, BOB, 0xa, k)).collect();
    sent.extend((0..5u16).map(|k| packet(100 + 20 * u64::from(k), ALICE, BOB, 0xb, k + 40)));
    let report = through(sent, Elements::none(), Options::assert_exact());
    assert_eq!(failing(&report), BTreeSet::new());
    assert!(report.findings().iter().any(|f| f.rule() == Rule::Ssrc), "{:?}", report.findings());
}

/// Alice's sources take turns on one path, each talkspurt after the other
/// stopped: `0xa`, `0xb` a second later, `0xa` again, then `0xb` again.
#[test]
fn a_source_back_after_the_other_stopped_passes_a_test() {
    let spurt = |start_ms: u64, ssrc: u32, first: u16| {
        (0..5u16).map(move |k| packet(start_ms + 20 * u64::from(k), ALICE, BOB, ssrc, first + k))
    };
    let sent: Vec<Sent> =
        spurt(0, 0xa, 0).chain(spurt(1000, 0xb, 40)).chain(spurt(2000, 0xa, 5)).collect();
    let report = through(sent.clone(), Elements::none(), Options::assert_exact());
    assert_eq!(failing(&report), BTreeSet::new());
    assert!(report.findings().iter().any(|f| f.rule() == Rule::Ssrc), "{:?}", report.findings());
    let turns: Vec<Sent> = sent.into_iter().chain(spurt(3000, 0xb, 45)).collect();
    assert_eq!(
        failing(&through(turns, Elements::none(), Options::assert_exact())),
        BTreeSet::new()
    );
}

/// The relay sends alice's packets back to her from side B, the port
/// paired with the one they reached, and keeps bob's.
#[test]
fn a_copy_back_to_its_source_by_the_paired_port_fails_a_test() {
    let mut sent = Vec::new();
    for k in 0..10u16 {
        let a = packet(500 + 20 * u64::from(k), ALICE, SIDE_A, 0xa, k);
        sent.push(copy(&a, SIDE_B, ALICE));
        sent.push(a);
        sent.push(packet(505 + 20 * u64::from(k), BOB, SIDE_B, 0xb, k));
    }
    let report = through(sent, one_call(), Options::assert_exact());
    let back = "sequence 1000 of SSRC 0x0000000a left 203.0.113.1:30002 back to its source";
    assert_eq!(failing(&report), [gate(Rule::PassThrough, SIDE_B, 0xa, back)].into());
}

/// Call 2's caller, carol, reaches side A2, and the relay sends her
/// packets out of side B2, its pair, toward bob, whom side B of call 1
/// sends alice's to.
#[test]
fn a_copy_toward_a_party_of_another_pair_fails_a_test() {
    let mut sent = Vec::new();
    for k in 0..10u16 {
        let a = packet(500 + 20 * u64::from(k), ALICE, SIDE_A, 0xa, k);
        sent.push(copy(&a, SIDE_B, BOB));
        sent.push(a);
        let c = packet(507 + 20 * u64::from(k), CAROL, SIDE_A2, 0xc, k);
        sent.push(copy(&c, SIDE_B2, BOB));
        sent.push(c);
    }
    let two_calls = one_call().with_pair(addr(SIDE_A2), addr(SIDE_B2), 0);
    let report = through(sent, two_calls, Options::assert_exact());
    let toward = "sequence 1000 of SSRC 0x0000000c left 203.0.113.1:30006 toward \
                  198.51.100.20:5004, a party of 203.0.113.1:30002";
    assert_eq!(failing(&report), [gate(Rule::PassThrough, SIDE_B2, 0xc, toward)].into());
}

/// Side A is paired again with side B2 at 1000: side B's pair ends there,
/// and a packet that reached side A at 1500 may not leave by side B.
#[test]
fn a_copy_out_of_a_port_whose_partner_was_paired_again_fails_a_test() {
    let elements = one_call().with_pair(addr(SIDE_A), addr(SIDE_B2), 1000);
    let late = packet(1500, ALICE, SIDE_A, 0xa, 0);
    let sent = vec![copy(&late, SIDE_B, BOB), late];
    let report = through(sent, elements, Options::assert_exact());
    let crossed = "sequence 1000 of SSRC 0x0000000a left 203.0.113.1:30002, having reached \
                   203.0.113.1:30000, paired then with 203.0.113.1:30006";
    assert_eq!(failing(&report), [gate(Rule::PassThrough, SIDE_B, 0xa, crossed)].into());
}

/// The relay grants side B to a second session at 1000, paired with side
/// A2: side A's pair ends there. Bob's packets reaching side B at 1500
/// leave by side A toward alice.
#[test]
fn a_port_paired_again_ends_its_former_partners_pair() {
    let elements = one_call().with_pair(addr(SIDE_A2), addr(SIDE_B), 1000);
    let mut sent = Vec::new();
    for k in 0..5u16 {
        let b = packet(1500 + 20 * u64::from(k), BOB, SIDE_B, 0xb, k);
        sent.push(copy(&b, SIDE_A, ALICE));
        sent.push(b);
    }
    let report = through(sent, elements, Options::assert_exact());
    let crossed = "sequence 1000 of SSRC 0x0000000b left 203.0.113.1:30000, having reached \
                   203.0.113.1:30002, paired then with 203.0.113.1:30004";
    assert_eq!(failing(&report), [gate(Rule::PassThrough, SIDE_A, 0xb, crossed)].into());
    let forwarded: u64 = report.forwarding().iter().map(|(_, f)| f.forwarded).sum();
    assert_eq!(forwarded, 0, "{:?}", report.forwarding());
}

/// Alice skips sequence 1002 and the relay keeps 1001: her gap is hers,
/// and the gap out of the relay, 1003 after 1000, is another fact, the
/// relay's own.
#[test]
fn a_copy_raises_a_kind_its_packet_in_raised_when_its_fact_differs() {
    let mut sent = Vec::new();
    for (i, k) in [0u16, 1, 3, 4, 5].into_iter().enumerate() {
        let a = packet(500 + 20 * u64::try_from(i).unwrap(), ALICE, SIDE_A, 0xa, k);
        if k != 1 {
            sent.push(copy(&a, SIDE_B, BOB));
        }
        sent.push(a);
    }
    let report = through(sent, one_call(), Options::assert_exact());
    let expected = [
        gate(Rule::Sequence, ALICE, 0xa, "sequence 1003 after 1001"),
        gate(Rule::Sequence, SIDE_B, 0xa, "sequence 1003 after 1000"),
    ];
    assert_eq!(failing(&report), expected.into());
}

/// Alice's two sources take turns of two packets 20 ms apart, each turn
/// 5 ms after the other's last: each still sends, at its pace, when the
/// other returns.
#[test]
fn two_sources_taking_turns_within_their_pace_fail_a_test() {
    let turns = [(0, 0xa, 0), (25, 0xb, 0), (50, 0xa, 2), (75, 0xb, 2)];
    let sent: Vec<Sent> = turns
        .into_iter()
        .flat_map(|(start_ms, ssrc, first)| {
            (0..2u16)
                .map(move |k| packet(start_ms + 20 * u64::from(k), ALICE, BOB, ssrc, first + k))
        })
        .collect();
    let report = through(sent, Elements::none(), Options::assert_exact());
    let a_again = "SSRC 0x0000000a again after 0x0000000b, interleaved on one path";
    let b_again = "SSRC 0x0000000b again after 0x0000000a, interleaved on one path";
    let expected = [gate(Rule::Ssrc, ALICE, 0xa, a_again), gate(Rule::Ssrc, ALICE, 0xb, b_again)];
    assert_eq!(failing(&report), expected.into());
}

/// Bob sends to call 1's side B and has heard nothing yet; the relay sends
/// carol's packets of call 2 out of side B2 toward him.
#[test]
fn a_copy_toward_a_party_that_sends_to_another_port_fails_a_test() {
    let mut sent = Vec::new();
    for k in 0..5u16 {
        sent.push(packet(500 + 20 * u64::from(k), BOB, SIDE_B, 0xb, k));
        let c = packet(507 + 20 * u64::from(k), CAROL, SIDE_A2, 0xc, k);
        sent.push(copy(&c, SIDE_B2, BOB));
        sent.push(c);
    }
    let two_calls = one_call().with_pair(addr(SIDE_A2), addr(SIDE_B2), 0);
    let report = through(sent, two_calls, Options::assert_exact());
    let toward = "sequence 1000 of SSRC 0x0000000c left 203.0.113.1:30006 toward \
                  198.51.100.20:5004, a party of 203.0.113.1:30002";
    assert_eq!(failing(&report), [gate(Rule::PassThrough, SIDE_B2, 0xc, toward)].into());
}

/// Carol's packets reaching side B2 from 1500, which the relay sends out
/// of side A2 toward alice.
fn carol_to_alice_out_of_side_a2() -> Vec<Sent> {
    let mut sent = Vec::new();
    for k in 0..5u16 {
        let c = packet(1500 + 20 * u64::from(k), CAROL, SIDE_B2, 0xc, k);
        sent.push(copy(&c, SIDE_A2, ALICE));
        sent.push(c);
    }
    sent
}

/// Alice talked through call 1's side A until 80; call 2 pairs side A2
/// with side B2 at 1000, and alice is its party there: what she showed
/// side A before side A2's pair makes her no other port's party.
#[test]
fn a_party_of_a_port_before_the_copys_port_was_paired_passes() {
    let elements = one_call().with_pair(addr(SIDE_A2), addr(SIDE_B2), 1000);
    let mut sent = carol_to_alice_out_of_side_a2();
    for k in 0..5u16 {
        let a = packet(20 * u64::from(k), ALICE, SIDE_A, 0xa, k);
        sent.push(copy(&a, SIDE_B, BOB));
        sent.push(a);
    }
    let report = through(sent, elements, Options::assert_exact());
    assert_eq!(failing(&report), BTreeSet::new());
}

/// Alice sends to side A until 1080, after call 2 paired side A2 at 900;
/// side A is paired again at 1200: what alice showed side A before its
/// new pair makes her its party no more.
#[test]
fn a_party_of_a_port_paired_again_since_passes() {
    let elements = one_call().with_pair(addr(SIDE_A2), addr(SIDE_B2), 900).with_pair(
        addr(SIDE_A),
        addr(SIDE_B3),
        1200,
    );
    let mut sent = carol_to_alice_out_of_side_a2();
    for k in 0..5u16 {
        let a = packet(1000 + 20 * u64::from(k), ALICE, SIDE_A, 0xa, k);
        sent.push(copy(&a, SIDE_B, BOB));
        sent.push(a);
    }
    let report = through(sent, elements, Options::assert_exact());
    assert_eq!(failing(&report), BTreeSet::new());
}
