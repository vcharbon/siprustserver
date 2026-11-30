//! Which finals fail a side's in-dialog requests, read off the call's wire facts.

use rfc_rules::loss::{Explanation, Fate};
use scenario_harness::LossRefusal;
use sip_clock::Clock;

use crate::loss_store::LossStore;
use crate::mux::{CopyTap, Datagram, Dir, Side};
use crate::outcome::wire::tests::{feed, lane, msg, side_tap, sut};
use crate::outcome::wire::{CallWire, WireFacts, WireFailure};

/// One copy of a datagram of a call under loss, as a side's mux endpoint and
/// the loss model meet it.
#[derive(Debug, Clone, Copy)]
enum Hop {
    /// The side sends it first, and the loss model gives it this fate.
    Sent(Fate),
    /// The side's retransmit engine re-sends it.
    Resent(Fate),
    /// It reaches the side.
    Taken,
    /// The loss model drops it on its way to the side.
    Lost,
}

/// Tell `events` to the call's wire tap and its loss-fact store `store` in
/// the order a mux endpoint tells them: its wire tap before its copy tap,
/// neither of a copy lost on its way in, only the store of a re-send.
fn tell(store: &LossStore, wire: &CallWire, events: &[(Side<'_>, Hop, Vec<u8>)]) {
    let tap = side_tap(wire);
    for (side, hop, raw) in events {
        let (lane, d) = (lane(*side), Datagram::sniff(raw));
        match *hop {
            Hop::Sent(fate) => {
                tap(*side, Dir::Out, &d);
                store.sent(&lane, &d, sut(), fate);
            }
            Hop::Resent(fate) => store.sent(&lane, &d, sut(), fate),
            Hop::Taken => {
                store.arrived(&lane, &d);
                tap(*side, Dir::In, &d);
                store.received(&lane, &d, sut(), Fate::Delivered);
            }
            Hop::Lost => {
                store.received(&lane, &d, sut(), Fate::Lost);
            }
        }
    }
}

/// The facts of `wire` once `events` crossed it and a loss-fact store of its
/// own.
fn under_loss(wire: &CallWire, events: &[(Side<'_>, Hop, Vec<u8>)]) -> WireFacts {
    let store = LossStore::new(true, Some(wire.clone()));
    tell(&store, wire, events);
    wire.facts()
}

/// Each of `failures` by its method and status, as a call under a loss-fact
/// store states them, their places apart.
fn named(failures: &[WireFailure]) -> Vec<(String, Option<u16>)> {
    failures.iter().map(|w| (w.method.clone(), w.code)).collect()
}

/// A 481 to an INFO the caller sent before the peer's BYE reached her answers
/// a request in flight when the dialog ended (RFC 3261 §15.1.2): no failure,
/// and the dialog is not read as gone. The same 481 with no BYE is one.
#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn a_481_crossing_a_bye_is_no_failure() {
    let setup = |cid: &str| {
        vec![
            (Side::Caller, Dir::Out, msg("INVITE sip:b@h SIP/2.0", cid, "1 INVITE", "", "")),
            (Side::Caller, Dir::In, msg("SIP/2.0 200 OK", cid, "1 INVITE", "t1", "")),
            (Side::Caller, Dir::Out, msg("ACK sip:b@h SIP/2.0", cid, "1 ACK", "t1", "")),
            (Side::Caller, Dir::Out, msg("INFO sip:b@h SIP/2.0", cid, "2 INFO", "t1", "")),
        ]
    };
    let mut crossed = setup("c9");
    crossed.extend([
        (Side::Caller, Dir::In, msg("BYE sip:a@h SIP/2.0", "c9", "7 BYE", "t1", "")),
        (Side::Caller, Dir::In, msg("SIP/2.0 481 No Dialog", "c9", "2 INFO", "t1", "")),
    ]);
    let f = feed(&CallWire::new(Clock::test_at(0)), &crossed);
    assert!(f.failures.is_empty(), "{:?}", f.failures);
    assert!(!f.saw_481);
    let mut alone = setup("c10");
    alone.push((Side::Caller, Dir::In, msg("SIP/2.0 481 No Dialog", "c10", "2 INFO", "t1", "")));
    let f = feed(&CallWire::new(Clock::test_at(0)), &alone);
    assert_eq!(
        f.failures,
        vec![WireFailure { at_ms: 0, method: "INFO".into(), code: Some(481), placed: None }]
    );
}

/// The facts of a call whose `side`, the caller or the callee leg, sends an
/// UPDATE on the early dialog a 183 to its initial INVITE opened, then takes
/// the UPDATE's 481 after the 486 to that INVITE reached the caller or left
/// the leg (`final_first`), or before it; the call sealed between the two
/// when `sealed`.
fn an_early_update_s_481(side: Side<'_>, final_first: bool, sealed: bool) -> WireFacts {
    let (opening, refusal, answer) = match side {
        Side::Caller => (
            vec![
                (Side::Caller, Dir::Out, msg("INVITE sip:b@h SIP/2.0", "c40", "1 INVITE", "", "")),
                (Side::Caller, Dir::In, msg("SIP/2.0 183 Progress", "c40", "1 INVITE", "t1", "")),
                (
                    Side::Caller,
                    Dir::Out,
                    msg("UPDATE sip:b@h SIP/2.0", "c40", "2 UPDATE", "t1", ""),
                ),
            ],
            (Side::Caller, Dir::In, msg("SIP/2.0 486 Busy Here", "c40", "1 INVITE", "t1", "")),
            (Side::Caller, Dir::In, msg("SIP/2.0 481 No Dialog", "c40", "2 UPDATE", "t1", "")),
        ),
        Side::Leg(_) => (
            vec![
                (side, Dir::In, msg("INVITE sip:q@h SIP/2.0", "b40", "1 INVITE", "", "")),
                (side, Dir::Out, msg("SIP/2.0 183 Progress", "b40", "1 INVITE", "q1", "")),
                (side, Dir::Out, msg("UPDATE sip:a@h SIP/2.0", "b40", "7 UPDATE", "q1", "")),
            ],
            (side, Dir::Out, msg("SIP/2.0 486 Busy Here", "b40", "1 INVITE", "q1", "")),
            (side, Dir::In, msg("SIP/2.0 481 No Dialog", "b40", "7 UPDATE", "q1", "")),
        ),
    };
    let wire = CallWire::new(Clock::test_at(0));
    feed(&wire, &opening);
    let (first, second) = if final_first { (refusal, answer) } else { (answer, refusal) };
    feed(&wire, &[first]);
    if sealed {
        wire.seal();
    }
    feed(&wire, &[second])
}

/// A 481 to a side's UPDATE on an early dialog, arriving after the non-2xx
/// final to its initial INVITE reached the caller or left the leg, refuses a
/// request that crossed the final ending every early dialog of the INVITE
/// (RFC 3261 §12.1.2, §12.2.2): no failure, and the dialog is not read as
/// gone, whether the call sealed at the final or not.
#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn a_481_after_the_setup_s_non_2xx_final_is_no_failure() {
    for sealed in [false, true] {
        let f = an_early_update_s_481(Side::Caller, true, sealed);
        assert!(f.failures.is_empty(), "caller, sealed {sealed}: {:?}", f.failures);
        assert!(!f.saw_481, "caller, sealed {sealed}");
        let f = an_early_update_s_481(Side::Leg("callee"), true, sealed);
        assert!(f.legs[0].failures.is_empty(), "leg, sealed {sealed}: {:?}", f.legs[0].failures);
    }
}

/// A 481 to a side's UPDATE on an early dialog that arrives before the
/// non-2xx final to its initial INVITE refuses a request on a dialog still
/// live at the side: a failure, the caller's and a leg's, and the caller
/// reads the dialog as gone.
#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn a_481_before_the_setup_s_final_stays_a_failure() {
    let failed = WireFailure { at_ms: 0, method: "UPDATE".into(), code: Some(481), placed: None };
    let f = an_early_update_s_481(Side::Caller, false, false);
    assert_eq!(f.failures, vec![failed.clone()]);
    assert!(f.saw_481);
    let f = an_early_update_s_481(Side::Leg("callee"), false, false);
    assert_eq!(f.legs[0].failures, vec![failed]);
}

/// A 407 to the caller's INVITE ends that INVITE's early dialogs only: her
/// UPDATE on an early dialog of the INVITE she sends again, answered 481,
/// stays a failure.
#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn a_481_on_the_retried_setup_s_early_dialog_stays_a_failure() {
    let f = feed(
        &CallWire::new(Clock::test_at(0)),
        &[
            (Side::Caller, Dir::Out, msg("INVITE sip:b@h SIP/2.0", "c41", "1 INVITE", "", "")),
            (Side::Caller, Dir::In, msg("SIP/2.0 407 Auth", "c41", "1 INVITE", "t0", "")),
            (Side::Caller, Dir::Out, msg("ACK sip:b@h SIP/2.0", "c41", "1 ACK", "t0", "")),
            (Side::Caller, Dir::Out, msg("INVITE sip:b@h SIP/2.0", "c41", "2 INVITE", "", "")),
            (Side::Caller, Dir::In, msg("SIP/2.0 183 Progress", "c41", "2 INVITE", "t1", "")),
            (Side::Caller, Dir::Out, msg("UPDATE sip:b@h SIP/2.0", "c41", "3 UPDATE", "t1", "")),
            (Side::Caller, Dir::In, msg("SIP/2.0 481 No Dialog", "c41", "3 UPDATE", "t1", "")),
        ],
    );
    assert_eq!(
        f.failures,
        vec![WireFailure { at_ms: 0, method: "UPDATE".into(), code: Some(481), placed: None }]
    );
    assert!(f.saw_481);
}

/// A 491 to a re-INVITE the side then re-sent is no failure: the retry's own
/// final judges it (RFC 3261 §14.1). A refusal never retried stays one.
#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn a_491_the_side_retried_is_no_failure() {
    let reinvite = |cseq: &str| msg("INVITE sip:b@h SIP/2.0", "c11", cseq, "t1", "");
    let f = feed(
        &CallWire::new(Clock::test_at(0)),
        &[
            (Side::Caller, Dir::Out, msg("INVITE sip:b@h SIP/2.0", "c11", "1 INVITE", "", "")),
            (Side::Caller, Dir::In, msg("SIP/2.0 200 OK", "c11", "1 INVITE", "t1", "")),
            (Side::Caller, Dir::Out, reinvite("2 INVITE")),
            (
                Side::Caller,
                Dir::In,
                msg("SIP/2.0 491 Request Pending", "c11", "2 INVITE", "t1", ""),
            ),
            (Side::Caller, Dir::Out, reinvite("3 INVITE")),
            (Side::Caller, Dir::In, msg("SIP/2.0 200 OK", "c11", "3 INVITE", "t1", "")),
            (Side::Caller, Dir::Out, reinvite("4 INVITE")),
            (Side::Caller, Dir::In, msg("SIP/2.0 488 Not Here", "c11", "4 INVITE", "t1", "")),
        ],
    );
    assert_eq!(
        f.failures,
        vec![WireFailure { at_ms: 0, method: "INVITE".into(), code: Some(488), placed: None }]
    );
}

/// A retry of a 491'd re-INVITE takes a CSeq above the refused one (RFC 3261
/// §12.2.1.1): a later re-INVITE numbered below it retries nothing, and the
/// 491 stays a failure.
#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn a_request_numbered_below_a_491_retries_nothing() {
    let reinvite = |cseq: &str| msg("INVITE sip:b@h SIP/2.0", "c21", cseq, "t1", "");
    let f = feed(
        &CallWire::new(Clock::test_at(0)),
        &[
            (Side::Caller, Dir::Out, msg("INVITE sip:b@h SIP/2.0", "c21", "1 INVITE", "", "")),
            (Side::Caller, Dir::In, msg("SIP/2.0 200 OK", "c21", "1 INVITE", "t1", "")),
            (Side::Caller, Dir::Out, reinvite("4 INVITE")),
            (Side::Caller, Dir::In, msg("SIP/2.0 491 Pending", "c21", "4 INVITE", "t1", "")),
            (Side::Caller, Dir::Out, reinvite("3 INVITE")),
            (Side::Caller, Dir::In, msg("SIP/2.0 200 OK", "c21", "3 INVITE", "t1", "")),
        ],
    );
    assert_eq!(
        f.failures,
        vec![WireFailure { at_ms: 0, method: "INVITE".into(), code: Some(491), placed: None }]
    );
}

/// The facts of `wire` once `events` crossed it and a loss-fact store of its
/// own that lost no copy: each event takes the next place in the store's
/// order, 0, 1, ….
fn under_a_store(wire: &CallWire, events: &[(Side<'_>, Dir, Vec<u8>)]) -> WireFacts {
    let hops: Vec<(Side<'_>, Hop, Vec<u8>)> = events
        .iter()
        .map(|(side, dir, raw)| {
            let hop = match dir {
                Dir::Out => Hop::Sent(Fate::Delivered),
                Dir::In => Hop::Taken,
            };
            (*side, hop, raw.clone())
        })
        .collect();
    under_loss(wire, &hops)
}

/// The refusal `code` of a `method` request the callee leg gave at `placed`,
/// excused by a loss.
fn callee_refusal(method: &str, code: u16, placed: u64) -> LossRefusal {
    let (leg, method) = (Some("callee".to_string()), method.to_string());
    LossRefusal { leg, method, code, explained: Explanation::Explained, placed }
}

/// A refusal a UA gave a request the call's losses explain, relayed to the
/// other side, is excused there when that side's request left before it and
/// failed after it: the caller's OPTIONS 500 goes, her INFO 488 stays, and
/// the dialog is no longer read as gone once its 481 went. The OPTIONS leaves
/// the caller at place 4 and its 500 the callee at 6; the PRACK leaves at 10
/// and its 481 at 12. The same refusals given after the caller's failures
/// arrived excuse nothing.
#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn an_excused_refusal_is_no_failure() {
    let (caller, callee) = (Side::Caller, Side::Leg("callee"));
    let relayed = |method: &str, cseq: &str, refusal: &str| {
        [
            (caller, Dir::Out, msg(&format!("{method} sip:b@h SIP/2.0"), "c12", cseq, "t1", "")),
            (callee, Dir::In, msg(&format!("{method} sip:q@h SIP/2.0"), "b12", cseq, "q1", "")),
            (callee, Dir::Out, msg(refusal, "b12", cseq, "q1", "")),
            (caller, Dir::In, msg(refusal, "c12", cseq, "t1", "")),
        ]
    };
    let mut events = vec![
        (caller, Dir::Out, msg("INVITE sip:b@h SIP/2.0", "c12", "1 INVITE", "", "")),
        (caller, Dir::In, msg("SIP/2.0 200 OK", "c12", "1 INVITE", "t1", "")),
        (callee, Dir::In, msg("INVITE sip:q@h SIP/2.0", "b12", "1 INVITE", "", "")),
        (callee, Dir::Out, msg("SIP/2.0 200 OK", "b12", "1 INVITE", "q1", "")),
    ];
    events.extend(relayed("OPTIONS", "2 OPTIONS", "SIP/2.0 500 Out Of Order"));
    events.extend([
        (caller, Dir::Out, msg("INFO sip:b@h SIP/2.0", "c12", "3 INFO", "t1", "")),
        (caller, Dir::In, msg("SIP/2.0 488 Not Here", "c12", "3 INFO", "t1", "")),
    ]);
    events.extend(relayed("PRACK", "4 PRACK", "SIP/2.0 481 No Dialog"));
    for (options_at, prack_at, excused) in [(6, 12, true), (14, 14, false)] {
        let wire = CallWire::new(Clock::test_at(0));
        assert!(under_a_store(&wire, &events).saw_481);
        let options = callee_refusal("OPTIONS", 500, options_at);
        wire.excuse(&[options, callee_refusal("PRACK", 481, prack_at)]);
        let f = wire.facts();
        let kept = [("OPTIONS", Some(500)), ("INFO", Some(488)), ("PRACK", Some(481))];
        let kept: Vec<_> = kept
            .into_iter()
            .filter(|(m, _)| !excused || *m == "INFO")
            .map(|(m, code)| (m.to_string(), code))
            .collect();
        assert_eq!(named(&f.failures), kept, "refused at {options_at}, {prack_at}");
        assert_eq!(f.saw_481, !excused);
    }
}

/// When the copies of the UPDATE a 500 refuses leave the caller, around the
/// INFO she sends next.
#[derive(Debug, Clone, Copy, PartialEq)]
enum UpdateCopies {
    /// Its first copy reaches the peer.
    Delivered,
    /// Its first copy is lost; the engine's re-send leaves after the INFO.
    ResentAfterInfo,
    /// Its first copy is lost; the engine's re-send leaves before the INFO.
    ResentBeforeInfo,
    /// Its first copy is lost; the engine's re-send is the very next copy
    /// after the INFO's.
    ResentNextAfterInfo,
}

/// A 500 to a request whose first copy the loss model dropped on its way
/// out, refused once a higher CSeq the side sent after it reached the peer
/// ahead of its re-send, is the peer's refusal of a CSeq going backwards
/// (RFC 3261 §12.2.2): no failure. With no copy dropped, or the re-send
/// leaving before the higher CSeq, the peer took the request first: the same
/// 500 is one. A re-send that is the very next copy after the higher CSeq's
/// still left after it.
#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn a_500_to_a_request_a_higher_cseq_overtook_after_a_loss_is_no_failure() {
    let run = |copies: UpdateCopies| {
        let update = msg("UPDATE sip:b@h SIP/2.0", "c13", "3 UPDATE", "t1", "");
        let first = match copies {
            UpdateCopies::Delivered => Fate::Delivered,
            _ => Fate::Lost,
        };
        let mut events = vec![
            (
                Side::Caller,
                Hop::Sent(Fate::Delivered),
                msg("INVITE sip:b@h SIP/2.0", "c13", "1 INVITE", "", ""),
            ),
            (Side::Caller, Hop::Taken, msg("SIP/2.0 200 OK", "c13", "1 INVITE", "t1", "")),
            (Side::Caller, Hop::Sent(first), update.clone()),
        ];
        let resent = (Side::Caller, Hop::Resent(Fate::Delivered), update);
        if copies == UpdateCopies::ResentBeforeInfo {
            events.push(resent.clone());
        }
        events.push((
            Side::Caller,
            Hop::Sent(Fate::Delivered),
            msg("INFO sip:b@h SIP/2.0", "c13", "4 INFO", "t1", ""),
        ));
        if copies == UpdateCopies::ResentNextAfterInfo {
            events.push(resent.clone());
        }
        events.push((Side::Caller, Hop::Taken, msg("SIP/2.0 200 OK", "c13", "4 INFO", "t1", "")));
        if copies == UpdateCopies::ResentAfterInfo {
            events.push(resent);
        }
        events.push((
            Side::Caller,
            Hop::Taken,
            msg("SIP/2.0 500 Out Of Order", "c13", "3 UPDATE", "t1", ""),
        ));
        named(&under_loss(&CallWire::new(Clock::test_at(0)), &events).failures)
    };
    let failed = vec![("UPDATE".to_string(), Some(500))];
    for copies in [UpdateCopies::ResentAfterInfo, UpdateCopies::ResentNextAfterInfo] {
        let overtaken = run(copies);
        assert!(overtaken.is_empty(), "{copies:?}: {overtaken:?}");
    }
    assert_eq!(run(UpdateCopies::Delivered), failed, "no copy dropped");
    assert_eq!(run(UpdateCopies::ResentBeforeInfo), failed, "the re-send left first");
}

/// A 487 to an INFO the caller sent, answered just before the BYE that ended
/// her dialog reached her, answers a request pending as the dialog ended
/// (RFC 3261 §15.1.2): excused once the call is over. With no BYE it stays.
#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn a_487_before_the_bye_that_ended_the_dialog_is_excused() {
    let run = |bye: bool| {
        let wire = CallWire::new(Clock::test_at(0));
        let mut events = vec![
            (Side::Caller, Dir::Out, msg("INVITE sip:b@h SIP/2.0", "c14", "1 INVITE", "", "")),
            (Side::Caller, Dir::In, msg("SIP/2.0 200 OK", "c14", "1 INVITE", "t1", "")),
            (Side::Caller, Dir::Out, msg("INFO sip:b@h SIP/2.0", "c14", "2 INFO", "t1", "")),
            (Side::Caller, Dir::In, msg("SIP/2.0 487 Terminated", "c14", "2 INFO", "t1", "")),
        ];
        if bye {
            events.push((
                Side::Caller,
                Dir::In,
                msg("BYE sip:a@h SIP/2.0", "c14", "9 BYE", "t1", ""),
            ));
        }
        feed(&wire, &events);
        wire.excuse(&[]);
        wire.facts().failures
    };
    assert!(run(true).is_empty(), "{:?}", run(true));
    assert_eq!(
        run(false),
        vec![WireFailure { at_ms: 0, method: "INFO".into(), code: Some(487), placed: None }]
    );
}

/// A 481 to a side's own BYE, with no other BYE on its dialog, says the
/// dialog was gone before the BYE: a failure, the caller's and a leg's.
#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn a_481_to_the_side_s_own_bye_stays_a_failure() {
    let wire = CallWire::new(Clock::test_at(0));
    let f = feed(
        &wire,
        &[
            (Side::Caller, Dir::Out, msg("INVITE sip:b@h SIP/2.0", "c15", "1 INVITE", "", "")),
            (Side::Caller, Dir::In, msg("SIP/2.0 200 OK", "c15", "1 INVITE", "t1", "")),
            (Side::Caller, Dir::Out, msg("ACK sip:b@h SIP/2.0", "c15", "1 ACK", "t1", "")),
            (
                Side::Leg("callee"),
                Dir::In,
                msg("INVITE sip:q@h SIP/2.0", "b15", "1 INVITE", "", ""),
            ),
            (Side::Leg("callee"), Dir::Out, msg("SIP/2.0 200 OK", "b15", "1 INVITE", "q1", "")),
            (Side::Caller, Dir::Out, msg("BYE sip:b@h SIP/2.0", "c15", "2 BYE", "t1", "")),
            (Side::Caller, Dir::In, msg("SIP/2.0 481 No Dialog", "c15", "2 BYE", "t1", "")),
            (Side::Leg("callee"), Dir::Out, msg("BYE sip:a@h SIP/2.0", "b15", "5 BYE", "q1", "")),
            (Side::Leg("callee"), Dir::In, msg("SIP/2.0 481 No Dialog", "b15", "5 BYE", "q1", "")),
        ],
    );
    let failed = WireFailure { at_ms: 0, method: "BYE".into(), code: Some(481), placed: None };
    assert_eq!(f.failures, vec![failed.clone()]);
    assert!(f.saw_481);
    assert_eq!(f.legs[0].failures, vec![failed]);
}

/// A 487 to an INFO, the BYE that ends the dialog coming 10 s later, answers
/// no request pending as the dialog ended: it stays a failure. The same 487
/// with the BYE in the same instant is excused.
#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn a_487_far_from_any_bye_stays_a_failure() {
    let wire = CallWire::new(Clock::test_at(0));
    feed(
        &wire,
        &[
            (Side::Caller, Dir::Out, msg("INVITE sip:b@h SIP/2.0", "c16", "1 INVITE", "", "")),
            (Side::Caller, Dir::In, msg("SIP/2.0 200 OK", "c16", "1 INVITE", "t1", "")),
            (Side::Caller, Dir::Out, msg("INFO sip:b@h SIP/2.0", "c16", "2 INFO", "t1", "")),
            (Side::Caller, Dir::In, msg("SIP/2.0 487 Terminated", "c16", "2 INFO", "t1", "")),
            (Side::Caller, Dir::Out, msg("INFO sip:b@h SIP/2.0", "c16", "3 INFO", "t1", "")),
            (Side::Caller, Dir::In, msg("SIP/2.0 200 OK", "c16", "3 INFO", "t1", "")),
        ],
    );
    tokio::time::advance(std::time::Duration::from_secs(10)).await;
    feed(
        &wire,
        &[
            (Side::Caller, Dir::Out, msg("BYE sip:b@h SIP/2.0", "c16", "4 BYE", "t1", "")),
            (Side::Caller, Dir::In, msg("SIP/2.0 200 OK", "c16", "4 BYE", "t1", "")),
        ],
    );
    wire.excuse(&[]);
    assert_eq!(
        wire.facts().failures,
        vec![WireFailure { at_ms: 0, method: "INFO".into(), code: Some(487), placed: None }]
    );
}

/// The INFO relayed to the callee leg, delivered (`Some(false)`), dropped on
/// its way to it (`Some(true)`), or never sent (`None`).
fn relayed_info(wire: &CallWire, lost: Option<bool>) {
    let info = msg("INFO sip:q@h SIP/2.0", "b18", "3 INFO", "q1", "");
    match lost {
        Some(true) => wire.lost(Side::Leg("callee"), Dir::In, &Datagram::sniff(&info)),
        Some(false) => {
            feed(wire, &[(Side::Leg("callee"), Dir::In, info)]);
        }
        None => {}
    }
}

/// The caller's INFO answered 487 as the callee leg ends by a BYE it
/// received in the same instant, `relayed` as [`relayed_info`] says.
async fn a_487_as_the_callee_leg_ends(relayed: Option<bool>) -> Vec<WireFailure> {
    let wire = CallWire::new(Clock::test_at(0));
    feed(
        &wire,
        &[
            (Side::Caller, Dir::Out, msg("INVITE sip:b@h SIP/2.0", "c18", "1 INVITE", "", "")),
            (
                Side::Leg("callee"),
                Dir::In,
                msg("INVITE sip:q@h SIP/2.0", "b18", "1 INVITE", "", ""),
            ),
            (Side::Leg("callee"), Dir::Out, msg("SIP/2.0 200 OK", "b18", "1 INVITE", "q1", "")),
            (Side::Caller, Dir::In, msg("SIP/2.0 200 OK", "c18", "1 INVITE", "t1", "")),
            (Side::Caller, Dir::Out, msg("INFO sip:b@h SIP/2.0", "c18", "2 INFO", "t1", "")),
        ],
    );
    relayed_info(&wire, relayed);
    feed(
        &wire,
        &[
            (Side::Caller, Dir::In, msg("SIP/2.0 487 Terminated", "c18", "2 INFO", "t1", "")),
            (Side::Leg("callee"), Dir::In, msg("BYE sip:q@h SIP/2.0", "b18", "2 BYE", "q1", "")),
        ],
    );
    wire.excuse(&[]);
    wire.facts().failures
}

/// A 487 is excused by another leg's BYE only when that leg was sent a
/// request of its method after the refused one left: delivered or dropped on
/// its way. A leg that was sent no INFO had no INFO of the caller pending.
#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn a_487_is_excused_only_by_a_leg_the_request_was_relayed_to() {
    assert!(a_487_as_the_callee_leg_ends(Some(false)).await.is_empty(), "delivered");
    assert!(a_487_as_the_callee_leg_ends(Some(true)).await.is_empty(), "dropped on its way");
    assert_eq!(
        a_487_as_the_callee_leg_ends(None).await,
        vec![WireFailure { at_ms: 0, method: "INFO".into(), code: Some(487), placed: None }],
        "the leg was sent no INFO"
    );
}

/// A 487 to the caller's INFO answers a request relayed toward a callee leg
/// a BYE ended (sent or received there) in the same instant: excused, while
/// the caller's own dialog lives on. The same BYE 10 s later ended no leg the
/// request was pending toward: the 487 stays a failure.
#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn a_487_as_another_leg_ends_is_excused_only_within_t2() {
    async fn run(leg_dir: Dir, later: bool) -> Vec<WireFailure> {
        let wire = CallWire::new(Clock::test_at(0));
        feed(
            &wire,
            &[
                (Side::Caller, Dir::Out, msg("INVITE sip:b@h SIP/2.0", "c18", "1 INVITE", "", "")),
                (
                    Side::Leg("callee"),
                    Dir::In,
                    msg("INVITE sip:q@h SIP/2.0", "b18", "1 INVITE", "", ""),
                ),
                (Side::Leg("callee"), Dir::Out, msg("SIP/2.0 200 OK", "b18", "1 INVITE", "q1", "")),
                (Side::Caller, Dir::In, msg("SIP/2.0 200 OK", "c18", "1 INVITE", "t1", "")),
                (Side::Caller, Dir::Out, msg("ACK sip:b@h SIP/2.0", "c18", "1 ACK", "t1", "")),
                (Side::Caller, Dir::Out, msg("INFO sip:b@h SIP/2.0", "c18", "2 INFO", "t1", "")),
                (
                    Side::Leg("callee"),
                    Dir::In,
                    msg("INFO sip:q@h SIP/2.0", "b18", "3 INFO", "q1", ""),
                ),
                (Side::Caller, Dir::In, msg("SIP/2.0 487 Terminated", "c18", "2 INFO", "t1", "")),
            ],
        );
        if later {
            tokio::time::advance(std::time::Duration::from_secs(10)).await;
        }
        let bye = msg("BYE sip:q@h SIP/2.0", "b18", "2 BYE", "q1", "");
        feed(&wire, &[(Side::Leg("callee"), leg_dir, bye)]);
        wire.excuse(&[]);
        wire.facts().failures
    }
    for dir in [Dir::In, Dir::Out] {
        assert!(run(dir, false).await.is_empty(), "{dir:?}: the leg's BYE in the same instant");
        assert_eq!(
            run(dir, true).await,
            vec![WireFailure { at_ms: 0, method: "INFO".into(), code: Some(487), placed: None }],
            "{dir:?}: the leg's BYE 10 s later"
        );
    }
}

/// When the loss model drops a copy of the peer's BYE on its way to the
/// caller, around her INFO and its 481.
#[derive(Debug, Clone, Copy, PartialEq)]
enum ByeLost {
    /// No copy is dropped.
    Never,
    /// Before the INFO leaves.
    BeforeInfo,
    /// After the INFO leaves, before its 481 arrives.
    BeforeTheRefusal,
    /// Before the INFO leaves, a BYE of another dialog of the call.
    OnAnotherDialog,
}

/// A 481 to the caller's INFO behind a copy of the peer's BYE on her dialog
/// the loss model dropped on its way to her, before the INFO left, refuses a
/// request the peer received once it had ended the dialog (RFC 3261
/// §12.2.2, §15.1.1): excused, and the dialog is not read as gone, whenever
/// the BYE's re-send arrives, and if none does. Dropped after the INFO left
/// and before the 481, the peer may have taken the INFO first: the call
/// cannot tell, and the drop still excuses it. With no copy dropped, or a
/// BYE of another dialog dropped, the 481 stays a failure.
#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn a_481_behind_a_lost_bye_of_the_peer_is_excused() {
    async fn run(lost: ByeLost, resent: Option<u64>) -> WireFacts {
        let wire = CallWire::new(Clock::test_at(0));
        let store = LossStore::new(true, Some(wire.clone()));
        let tag = if lost == ByeLost::OnAnotherDialog { "t2" } else { "t1" };
        let bye = msg("BYE sip:a@h SIP/2.0", "c20", "7 BYE", tag, "");
        let bye_lost = (Side::Caller, Hop::Lost, bye.clone());
        let mut events = vec![
            (
                Side::Caller,
                Hop::Sent(Fate::Delivered),
                msg("INVITE sip:b@h SIP/2.0", "c20", "1 INVITE", "", ""),
            ),
            (Side::Caller, Hop::Taken, msg("SIP/2.0 200 OK", "c20", "1 INVITE", "t1", "")),
            (
                Side::Caller,
                Hop::Sent(Fate::Delivered),
                msg("ACK sip:b@h SIP/2.0", "c20", "1 ACK", "t1", ""),
            ),
        ];
        if matches!(lost, ByeLost::BeforeInfo | ByeLost::OnAnotherDialog) {
            events.push(bye_lost.clone());
        }
        let info = msg("INFO sip:b@h SIP/2.0", "c20", "2 INFO", "t1", "");
        events.push((Side::Caller, Hop::Sent(Fate::Delivered), info));
        if lost == ByeLost::BeforeTheRefusal {
            events.push(bye_lost);
        }
        let refusal = msg("SIP/2.0 481 No Dialog", "c20", "2 INFO", "t1", "");
        events.push((Side::Caller, Hop::Taken, refusal));
        tell(&store, &wire, &events);
        if let Some(after) = resent {
            tokio::time::advance(std::time::Duration::from_secs(after)).await;
            tell(&store, &wire, &[(Side::Caller, Hop::Taken, bye)]);
        }
        wire.facts()
    }
    for (lost, resent) in [
        (ByeLost::BeforeInfo, Some(0)),
        (ByeLost::BeforeInfo, Some(10)),
        (ByeLost::BeforeInfo, None),
        (ByeLost::BeforeTheRefusal, Some(0)),
    ] {
        let f = run(lost, resent).await;
        assert!(f.failures.is_empty(), "{lost:?}, re-sent {resent:?}: {:?}", f.failures);
        assert!(!f.saw_481, "{lost:?}, re-sent {resent:?}");
    }
    let failed = vec![("INFO".to_string(), Some(481))];
    for lost in [ByeLost::Never, ByeLost::OnAnotherDialog] {
        let f = run(lost, Some(0)).await;
        assert_eq!(named(&f.failures), failed, "{lost:?}");
        assert!(f.saw_481, "{lost:?}");
    }
}

/// A 500 to a re-INVITE without a Retry-After asks for no retry (RFC 3261
/// §14.1): the side's next re-INVITE leaves it a failure. One carrying a
/// Retry-After, then retried, is no failure.
#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn a_500_without_retry_after_stays_a_failure_when_retried() {
    let run = |extra: &str| {
        let reinvite = |cseq: &str| msg("INVITE sip:b@h SIP/2.0", "c17", cseq, "t1", "");
        feed(
            &CallWire::new(Clock::test_at(0)),
            &[
                (Side::Caller, Dir::Out, msg("INVITE sip:b@h SIP/2.0", "c17", "1 INVITE", "", "")),
                (Side::Caller, Dir::In, msg("SIP/2.0 200 OK", "c17", "1 INVITE", "t1", "")),
                (Side::Caller, Dir::Out, reinvite("2 INVITE")),
                (Side::Caller, Dir::In, msg("SIP/2.0 500 Error", "c17", "2 INVITE", "t1", extra)),
                (Side::Caller, Dir::Out, reinvite("3 INVITE")),
                (Side::Caller, Dir::In, msg("SIP/2.0 200 OK", "c17", "3 INVITE", "t1", "")),
            ],
        )
        .failures
    };
    assert_eq!(
        run(""),
        vec![WireFailure { at_ms: 0, method: "INVITE".into(), code: Some(500), placed: None }]
    );
    assert_eq!(run("Retry-After: 2\r\n"), vec![]);
}

/// A 481 to an INFO the seal left pending is that request's failure only:
/// the excuse never reads the dialog gone from it.
#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn a_late_481_after_the_seal_never_reads_the_dialog_gone() {
    let wire = CallWire::new(Clock::test_at(0));
    feed(
        &wire,
        &[
            (Side::Caller, Dir::Out, msg("INVITE sip:b@h SIP/2.0", "c18", "1 INVITE", "", "")),
            (Side::Caller, Dir::In, msg("SIP/2.0 200 OK", "c18", "1 INVITE", "t1", "")),
            (Side::Caller, Dir::Out, msg("INFO sip:b@h SIP/2.0", "c18", "2 INFO", "t1", "")),
        ],
    );
    wire.seal();
    feed(&wire, &[(Side::Caller, Dir::In, msg("SIP/2.0 481 No", "c18", "2 INFO", "t1", ""))]);
    wire.excuse(&[]);
    let f = wire.facts();
    assert_eq!(
        f.failures,
        vec![WireFailure { at_ms: 0, method: "INFO".into(), code: Some(481), placed: None }]
    );
    assert!(!f.saw_481, "the seal's ending stands, never cut");
}

/// One refusal a UA gave excuses one failure of its method and status on
/// each other side, never one on its own side: the callee's OPTIONS 500
/// excuses one of the caller's two, none of its own leg's; the caller's
/// excuses the leg's. The three OPTIONS leave at places 4, 5 and 6, the
/// callee's 2xx goes again at 7, the refusal's place, and their 500s arrive
/// at 8, 9 and 10: each refusal is placed after every request left and
/// before any failed.
#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn a_refusal_excuses_one_failure_on_each_other_side() {
    let options = |side, cid: &str, cseq: &str, tag: &str| {
        (side, Dir::Out, msg("OPTIONS sip:b@h SIP/2.0", cid, cseq, tag, ""))
    };
    let refused = |side, cid: &str, cseq: &str, tag: &str| {
        (side, Dir::In, msg("SIP/2.0 500 Out Of Order", cid, cseq, tag, ""))
    };
    let callee = Side::Leg("callee");
    let mut events = vec![
        (Side::Caller, Dir::Out, msg("INVITE sip:b@h SIP/2.0", "c19", "1 INVITE", "", "")),
        (Side::Caller, Dir::In, msg("SIP/2.0 200 OK", "c19", "1 INVITE", "t1", "")),
        (callee, Dir::In, msg("INVITE sip:q@h SIP/2.0", "b19", "1 INVITE", "", "")),
        (callee, Dir::Out, msg("SIP/2.0 200 OK", "b19", "1 INVITE", "q1", "")),
    ];
    events.extend([
        options(Side::Caller, "c19", "2 OPTIONS", "t1"),
        options(Side::Caller, "c19", "3 OPTIONS", "t1"),
        options(callee, "b19", "2 OPTIONS", "q1"),
        (callee, Dir::Out, msg("SIP/2.0 200 OK", "b19", "1 INVITE", "q1", "")),
        refused(Side::Caller, "c19", "2 OPTIONS", "t1"),
        refused(Side::Caller, "c19", "3 OPTIONS", "t1"),
        refused(callee, "b19", "2 OPTIONS", "q1"),
    ]);
    let run = |by: Option<&str>| {
        let wire = CallWire::new(Clock::test_at(0));
        under_a_store(&wire, &events);
        let leg = by.map(str::to_string);
        wire.excuse(&[LossRefusal { leg, ..callee_refusal("OPTIONS", 500, 7) }]);
        let f = wire.facts();
        (f.failures.len(), f.legs[0].failures.len())
    };
    assert_eq!(run(Some("callee")), (1, 1));
    assert_eq!(run(None), (2, 0));
}

/// The caller's requests a 500 is read against, sent while her INFO awaits
/// its final, are kept only on a call whose loss model loses copies, and for
/// 64·T1: a lossless call keeps none; on a lossy one, the OPTIONS sent 40 s
/// before the next goes as that one is sent.
#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn a_side_keeps_its_overtakers_on_a_lossy_call_for_64_t1_only() {
    let sent = |first: &str, cseq: &str, to_tag: &str| {
        (Side::Caller, Hop::Sent(Fate::Delivered), msg(first, "c30", cseq, to_tag, ""))
    };
    for lossy in [true, false] {
        let wire = CallWire::new(Clock::test_at(0));
        let store = LossStore::new(lossy, Some(wire.clone()));
        let answer = msg("SIP/2.0 200 OK", "c30", "1 INVITE", "t1", "");
        tell(
            &store,
            &wire,
            &[
                sent("INVITE sip:b@h SIP/2.0", "1 INVITE", ""),
                (Side::Caller, Hop::Taken, answer),
                sent("INFO sip:b@h SIP/2.0", "2 INFO", "t1"),
                sent("OPTIONS sip:b@h SIP/2.0", "3 OPTIONS", "t1"),
            ],
        );
        tokio::time::advance(std::time::Duration::from_secs(40)).await;
        tell(&store, &wire, &[sent("OPTIONS sip:b@h SIP/2.0", "4 OPTIONS", "t1")]);
        let kept: Vec<u32> = wire.facts().finals.overtakers.iter().map(|o| o.cseq).collect();
        assert_eq!(kept, if lossy { vec![4] } else { vec![] }, "lossy {lossy}");
    }
}
