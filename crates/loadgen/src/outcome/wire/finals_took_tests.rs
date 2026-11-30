//! What a side's finals keep over a call: of the in-dialog requests it was
//! sent, each method's latest first copy and the numbers of the last 64·T1;
//! of its 487s, those of the last T2.

use scenario_harness::held::HeldBytes;
use sip_clock::Clock;

use crate::mux::{Dir, Side};
use crate::outcome::wire::tests::{feed, msg};
use crate::outcome::wire::{CallWire, WireFailure};

/// A copy of the INFO the callee leg was sent before the caller's own INFO
/// left, coming again 1 s after it, is a retransmission (RFC 3261 §17.1.2.2):
/// no relay of hers, so her 487 as that leg's BYE comes stays a failure.
#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn a_resent_request_to_a_leg_is_no_relay_of_a_later_one() {
    let wire = CallWire::new(Clock::test_at(0));
    let leg_info =
        || (Side::Leg("callee"), Dir::In, msg("INFO sip:q@h SIP/2.0", "b42", "3 INFO", "q1", ""));
    feed(
        &wire,
        &[
            (Side::Caller, Dir::Out, msg("INVITE sip:b@h SIP/2.0", "c42", "1 INVITE", "", "")),
            (
                Side::Leg("callee"),
                Dir::In,
                msg("INVITE sip:q@h SIP/2.0", "b42", "1 INVITE", "", ""),
            ),
            (Side::Leg("callee"), Dir::Out, msg("SIP/2.0 200 OK", "b42", "1 INVITE", "q1", "")),
            (Side::Caller, Dir::In, msg("SIP/2.0 200 OK", "c42", "1 INVITE", "t1", "")),
            (Side::Caller, Dir::Out, msg("ACK sip:b@h SIP/2.0", "c42", "1 ACK", "t1", "")),
            leg_info(),
        ],
    );
    tokio::time::advance(std::time::Duration::from_secs(1)).await;
    feed(
        &wire,
        &[(Side::Caller, Dir::Out, msg("INFO sip:b@h SIP/2.0", "c42", "2 INFO", "t1", ""))],
    );
    tokio::time::advance(std::time::Duration::from_secs(1)).await;
    feed(
        &wire,
        &[
            leg_info(),
            (Side::Caller, Dir::In, msg("SIP/2.0 487 Terminated", "c42", "2 INFO", "t1", "")),
            (Side::Leg("callee"), Dir::In, msg("BYE sip:q@h SIP/2.0", "b42", "2 BYE", "q1", "")),
        ],
    );
    wire.excuse(&[]);
    assert_eq!(
        wire.facts().failures,
        vec![WireFailure { at_ms: 2_000, method: "INFO".into(), code: Some(487), placed: None }]
    );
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
