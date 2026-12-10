//! What a side's finals keep over a call: of the in-dialog requests it was
//! sent, each method's latest first copy and the numbers of the last 64·T1;
//! of its 487s, those of the last T2.

use scenario_harness::held::HeldBytes;
use sip_clock::Clock;

use crate::mux::{Dir, Side};
use crate::outcome::wire::tests::{feed, msg};
use crate::outcome::wire::{CallWire, WireFailure};

/// One datagram a side of the call crossed.
type Event = (Side<'static>, Dir, Vec<u8>);

/// A call answered on Call-ID `cid`: the caller's INVITE, then each callee
/// leg of `legs` (its role and Call-ID) invited and answering 200, then the
/// caller's 200 and her ACK.
fn answered_call(cid: &str, legs: &[(&'static str, &str)]) -> Vec<Event> {
    let mut events =
        vec![(Side::Caller, Dir::Out, msg("INVITE sip:b@h SIP/2.0", cid, "1 INVITE", "", ""))];
    for &(role, leg_cid) in legs {
        let leg = Side::Leg(role);
        events.extend([
            (leg, Dir::In, msg("INVITE sip:q@h SIP/2.0", leg_cid, "1 INVITE", "", "")),
            (leg, Dir::Out, msg("SIP/2.0 200 OK", leg_cid, "1 INVITE", "q1", "")),
            (leg, Dir::In, msg("ACK sip:q@h SIP/2.0", leg_cid, "1 ACK", "q1", "")),
        ]);
    }
    events.extend([
        (Side::Caller, Dir::In, msg("SIP/2.0 200 OK", cid, "1 INVITE", "t1", "")),
        (Side::Caller, Dir::Out, msg("ACK sip:b@h SIP/2.0", cid, "1 ACK", "t1", "")),
    ]);
    events
}

/// A copy of the INFO the callee leg was sent before the caller's own INFO
/// left, coming again 1 s or 30.5 s after hers, within 64·T1 of its first
/// copy, is a retransmission (RFC 3261 §17.1.2.2): no relay of hers, so her
/// 487 as that leg's BYE comes stays a failure.
#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn a_resent_request_to_a_leg_is_no_relay_of_a_later_one() {
    for (resent_after_ms, at_ms) in [(1_000, 2_000), (30_500, 31_500)] {
        let wire = CallWire::new(Clock::test_at(0));
        let leg_info = || {
            (Side::Leg("callee"), Dir::In, msg("INFO sip:q@h SIP/2.0", "b42", "3 INFO", "q1", ""))
        };
        let mut opening = answered_call("c42", &[("callee", "b42")]);
        opening.push(leg_info());
        feed(&wire, &opening);
        tokio::time::advance(std::time::Duration::from_secs(1)).await;
        feed(
            &wire,
            &[(Side::Caller, Dir::Out, msg("INFO sip:b@h SIP/2.0", "c42", "2 INFO", "t1", ""))],
        );
        tokio::time::advance(std::time::Duration::from_millis(resent_after_ms)).await;
        feed(
            &wire,
            &[
                leg_info(),
                (Side::Caller, Dir::In, msg("SIP/2.0 487 Terminated", "c42", "2 INFO", "t1", "")),
                (
                    Side::Leg("callee"),
                    Dir::In,
                    msg("BYE sip:q@h SIP/2.0", "b42", "2 BYE", "q1", ""),
                ),
            ],
        );
        wire.excuse(&[]);
        assert_eq!(
            wire.facts().failures,
            vec![WireFailure {
                at_ms,
                method: "INFO".into(),
                code: Some(487),
                placed: None,
                nth: Some(1)
            }],
            "resent after {resent_after_ms} ms"
        );
    }
}

/// The BYE of the leg the caller's INFO was relayed toward, then 1 s later
/// the BYE of a second leg that was sent no INFO: her 487 coming 1 s after
/// that answers the INFO the first BYE ended, within T2 of it, and is no
/// failure.
#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn a_487_is_excused_by_an_other_side_s_bye_before_a_later_one() {
    let wire = CallWire::new(Clock::test_at(0));
    let mut opening = answered_call("c44", &[("callee", "b44"), ("other", "d44")]);
    opening.extend([
        (Side::Caller, Dir::Out, msg("INFO sip:b@h SIP/2.0", "c44", "2 INFO", "t1", "")),
        (Side::Leg("callee"), Dir::In, msg("INFO sip:q@h SIP/2.0", "b44", "2 INFO", "q1", "")),
    ]);
    feed(&wire, &opening);
    for (role, cid) in [("callee", "b44"), ("other", "d44")] {
        tokio::time::advance(std::time::Duration::from_secs(1)).await;
        feed(
            &wire,
            &[(Side::Leg(role), Dir::In, msg("BYE sip:q@h SIP/2.0", cid, "3 BYE", "q1", ""))],
        );
    }
    tokio::time::advance(std::time::Duration::from_secs(1)).await;
    let f = feed(
        &wire,
        &[(Side::Caller, Dir::In, msg("SIP/2.0 487 Terminated", "c44", "2 INFO", "t1", ""))],
    );
    assert!(f.failures.is_empty(), "{:?}", f.failures);
}

/// The OPTIONS the system under test sends the caller every 30 s through a
/// long call, and the 487 each INFO of hers draws, leave the bytes her finals
/// hold flat: each OPTIONS' number is kept for 64·T1 only, each 487 for T2.
#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn a_side_s_finals_hold_flat_bytes_over_keepalives() {
    async fn keepalives(wire: &CallWire, cseqs: std::ops::Range<u32>) -> usize {
        for cseq in cseqs {
            let (options, info) = (format!("{cseq} OPTIONS"), format!("{cseq} INFO"));
            feed(
                wire,
                &[
                    (
                        Side::Caller,
                        Dir::In,
                        msg("OPTIONS sip:a@h SIP/2.0", "c43", &options, "t1", ""),
                    ),
                    (Side::Caller, Dir::Out, msg("SIP/2.0 200 OK", "c43", &options, "t1", "")),
                    (Side::Caller, Dir::Out, msg("INFO sip:b@h SIP/2.0", "c43", &info, "t1", "")),
                    (Side::Caller, Dir::In, msg("SIP/2.0 487 Terminated", "c43", &info, "t1", "")),
                ],
            );
            tokio::time::advance(std::time::Duration::from_secs(30)).await;
        }
        wire.facts().finals.held_bytes()
    }
    let wire = CallWire::new(Clock::test_at(0));
    feed(
        &wire,
        &[
            (Side::Caller, Dir::Out, msg("INVITE sip:b@h SIP/2.0", "c43", "1 INVITE", "", "")),
            (Side::Caller, Dir::In, msg("SIP/2.0 200 OK", "c43", "1 INVITE", "t1", "")),
            (Side::Caller, Dir::Out, msg("ACK sip:b@h SIP/2.0", "c43", "1 ACK", "t1", "")),
        ],
    );
    let after_ten = keepalives(&wire, 1..11).await;
    let after_a_hundred_more = keepalives(&wire, 11..111).await;
    assert_eq!(after_a_hundred_more, after_ten);
}
