//! The 2xx ladder judged at its UAS: which copies are on time, what ends the
//! ladder, and what leaves it undecided.

use std::collections::BTreeMap;

use crate::verdict::{Decision, Evidence, Finding, TwoXxRungMissed};
use crate::wire::{Kind, Msg, Observation, WireView};

use super::super::super::Obligation;
use super::Uas2xxRetransmittedUntilAck;

const UAC: &str = "10.0.0.1:5060";
const UAS: &str = "10.0.0.2:5060";
const NEXT: &str = "10.0.0.3:5060";
const MS: u64 = 1_000;

fn msg(at_ms: u64, src: &str, dst: &str, kind: Kind, to_tag: Option<&str>) -> Msg {
    Msg {
        refused: false,
        at_us: at_ms * MS,
        src: src.to_string(),
        dst: dst.to_string(),
        hop: 0,
        repeat: false,
        kind,
        call_id: "c1".to_string(),
        cseq: 1,
        cseq_method: "INVITE".to_string(),
        via_branch: None,
        from_tag: Some("fa".to_string()),
        to_tag: to_tag.map(str::to_string),
        head: None,
        body: None,
    }
}

fn invite(at_ms: u64) -> Msg {
    msg(at_ms, UAC, UAS, Kind::Request { method: "INVITE".to_string() }, None)
}

fn ok(at_ms: u64) -> Msg {
    msg(at_ms, UAS, UAC, Kind::Response { status: 200 }, Some("tb"))
}

fn ack(at_ms: u64) -> Msg {
    msg(at_ms, UAC, UAS, Kind::Request { method: "ACK".to_string() }, Some("tb"))
}

fn bye(at_ms: u64, src: &str, dst: &str) -> Msg {
    let mut m = msg(at_ms, src, dst, Kind::Request { method: "BYE".to_string() }, Some("tb"));
    m.cseq_method = "BYE".to_string();
    m.cseq = 2;
    m
}

fn eval(msgs: &[Msg]) -> Vec<Finding> {
    let mut endpoint_last_us: BTreeMap<String, u64> = BTreeMap::new();
    let mut last_us = 0;
    for m in msgs {
        last_us = last_us.max(m.at_us);
        for ep in [&m.src, &m.dst] {
            let at = endpoint_last_us.entry(ep.clone()).or_default();
            *at = (*at).max(m.at_us);
        }
    }
    let obs = Observation { last_us, endpoint_last_us, closed: true, own_socket: None };
    Uas2xxRetransmittedUntilAck.eval(&WireView { msgs, obs: &obs })
}

/// The single finding on the UAS's 2xx.
fn verdict(msgs: &[Msg]) -> Decision {
    let found: Vec<Finding> = eval(msgs).into_iter().filter(|f| f.emitter == UAS).collect();
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].taker, UAC);
    found[0].decision.clone()
}

fn missed(msgs: &[Msg]) -> TwoXxRungMissed {
    match verdict(msgs) {
        Decision::Violated(Evidence::TwoXxRungMissed(m)) => m,
        other => panic!("expected a missed rung, got {other:?}"),
    }
}

/// An ACK before T1 owes no copy.
#[test]
fn an_ack_before_t1_owes_no_copy() {
    assert!(matches!(verdict(&[invite(0), ok(10), ack(300)]), Decision::Compliant));
}

/// Copies at T1, 2·T1 and 4·T1 apart, then the ACK: on time.
#[test]
fn copies_doubling_from_t1_until_the_ack_are_on_time() {
    let msgs = [invite(0), ok(0), ok(500), ok(1500), ok(3500), ack(4000)];
    assert!(matches!(verdict(&msgs), Decision::Compliant));
}

/// A 2xx sent once and ACKed two seconds later missed its first rung.
#[test]
fn a_2xx_sent_once_and_acked_late_is_charged() {
    let m = missed(&[invite(0), ok(0), ack(2000)]);
    assert_eq!(m.copies_on_time, 1);
    assert_eq!(m.last_copy_ts_us, 0);
    assert_eq!(m.interval_us, 500 * MS);
    assert_eq!(m.late_copy_ts_us, None);
    assert_eq!(m.ended_ts_us, Some(2000 * MS));
    assert_eq!(m.unrepeated_2xx_msg, 1);
}

/// A ladder that stalls after its first rung is charged at the second.
#[test]
fn a_late_second_copy_is_charged() {
    let m = missed(&[invite(0), ok(0), ok(500), ok(2600), ack(2700)]);
    assert_eq!(m.copies_on_time, 2);
    assert_eq!(m.last_copy_ts_us, 500 * MS);
    assert_eq!(m.interval_us, 1000 * MS);
    assert_eq!(m.late_copy_ts_us, Some(2600 * MS));
}

/// The ACK one tick after the rung was due ends the ladder in time, and the
/// next instant after that tick does not.
#[test]
fn an_ack_within_one_tick_of_the_due_rung_ends_it_in_time() {
    assert!(matches!(verdict(&[invite(0), ok(0), ack(510)]), Decision::Compliant));
    let m = missed(&[invite(0), ok(0), ack(511)]);
    assert_eq!(m.ended_ts_us, Some(511 * MS));
}

/// The interval stops doubling at T2.
#[test]
fn the_interval_stops_at_t2() {
    let on_time = [invite(0), ok(0), ok(500), ok(1500), ok(3500), ok(7500), ok(11500), ack(12000)];
    assert!(matches!(verdict(&on_time), Decision::Compliant));
    let m = missed(&[invite(0), ok(0), ok(500), ok(1500), ok(3500), ok(7500), ok(13000)]);
    assert_eq!(m.copies_on_time, 5);
    assert_eq!(m.interval_us, 4000 * MS);
}

/// No copy is owed at or past 64·T1: a ladder that ran its course and a BYE
/// after it is clean, however long the observation runs.
#[test]
fn no_copy_is_owed_past_64_t1() {
    let mut msgs = vec![invite(0), ok(0)];
    msgs.extend([500, 1500, 3500, 7500, 11500, 15500, 19500, 23500, 27500, 31500].map(ok));
    msgs.push(bye(40_000, UAS, UAC));
    assert!(matches!(verdict(&msgs), Decision::Compliant));
}

/// A BYE on the dialog, sent or taken, ends the ladder.
#[test]
fn a_bye_on_the_dialog_ends_the_ladder() {
    assert!(matches!(verdict(&[invite(0), ok(0), bye(300, UAS, UAC)]), Decision::Compliant));
    assert!(matches!(verdict(&[invite(0), ok(0), bye(300, UAC, UAS)]), Decision::Compliant));
}

/// An ACK naming another dialog, or sent by the UAS itself, ends nothing.
#[test]
fn an_ack_for_another_2xx_ends_nothing() {
    let mut other = ack(300);
    other.to_tag = Some("tc".to_string());
    let mut own = ack(300);
    own.src = UAS.to_string();
    own.dst = UAC.to_string();
    for stray in [other, own] {
        let m = missed(&[invite(0), ok(0), stray, ack(2000)]);
        assert_eq!(m.ended_ts_us, Some(2000 * MS));
    }
}

/// An extra copy, re-sent on an INVITE copy, is no fault.
#[test]
fn an_extra_copy_is_no_fault() {
    let msgs = [invite(0), ok(0), ok(200), ok(500), ok(1500), ack(2000)];
    assert!(matches!(verdict(&msgs), Decision::Compliant));
}

/// An observation that stops before the first rung was due is truncation.
#[test]
fn an_observation_ending_before_the_rung_is_due_is_undecidable() {
    assert!(matches!(verdict(&[invite(0), ok(0)]), Decision::Undecidable(_)));
    assert!(matches!(verdict(&[invite(0), ok(0), invite(505)]), Decision::Undecidable(_)));
}

/// A hop that took the 2xx on the same Call-ID and passed it on is not its
/// UAS, even when it sent it in the same instant it took it.
#[test]
fn a_2xx_passed_on_in_the_same_instant_is_undecidable() {
    let mut taken = ok(0);
    taken.src = NEXT.to_string();
    taken.dst = UAS.to_string();
    let msgs = [invite(0), taken, ok(0), ack(2000)];
    let found: Vec<Finding> = eval(&msgs).into_iter().filter(|f| f.emitter == UAS).collect();
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(matches!(found[0].decision, Decision::Undecidable(_)), "{found:?}");
}

/// A re-INVITE's 2xx owes the same ladder.
#[test]
fn a_reinvite_2xx_is_judged_alike() {
    let mut reinvite = invite(0);
    reinvite.to_tag = Some("tb".to_string());
    reinvite.cseq = 3;
    let mut answer = ok(0);
    answer.cseq = 3;
    let mut late = ack(2000);
    late.cseq = 3;
    assert!(matches!(verdict(&[reinvite, answer, late]), Decision::Violated(_)));
}
