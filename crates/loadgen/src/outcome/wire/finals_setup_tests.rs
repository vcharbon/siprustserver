//! Which 481s to a side's requests on an early dialog fail it, against the
//! non-2xx final to the side's initial INVITE that ends that dialog (RFC 3261
//! §12.1.2, §12.2.2).

use sip_clock::Clock;

use crate::mux::{Datagram, Dir, Side};
use crate::outcome::wire::tests::{feed, msg};
use crate::outcome::wire::{CallWire, WireFacts, WireFailure};

/// One datagram a side of the call crossed.
type Event = (Side<'static>, Dir, Vec<u8>);

/// The callee leg of these calls.
const LEG: Side<'static> = Side::Leg("callee");

/// `side`, the caller or the callee leg, sends an UPDATE on the early dialog
/// a 183 to its initial INVITE opened.
fn an_early_update(side: Side<'static>) -> Vec<Event> {
    match side {
        Side::Caller => vec![
            (side, Dir::Out, msg("INVITE sip:b@h SIP/2.0", "c40", "1 INVITE", "", "")),
            (side, Dir::In, msg("SIP/2.0 183 Progress", "c40", "1 INVITE", "t1", "")),
            (side, Dir::Out, msg("UPDATE sip:b@h SIP/2.0", "c40", "2 UPDATE", "t1", "")),
        ],
        Side::Leg(_) => vec![
            (side, Dir::In, msg("INVITE sip:q@h SIP/2.0", "b40", "1 INVITE", "", "")),
            (side, Dir::Out, msg("SIP/2.0 183 Progress", "b40", "1 INVITE", "q1", "")),
            (side, Dir::Out, msg("UPDATE sip:a@h SIP/2.0", "b40", "7 UPDATE", "q1", "")),
        ],
    }
}

/// The final `status` to `side`'s initial INVITE, reaching the caller or
/// leaving the leg.
fn the_setup_final(side: Side<'static>, status: &str) -> Event {
    match side {
        Side::Caller => (side, Dir::In, msg(status, "c40", "1 INVITE", "t1", "")),
        Side::Leg(_) => (side, Dir::Out, msg(status, "b40", "1 INVITE", "q1", "")),
    }
}

/// The CANCEL of `side`'s initial INVITE, leaving the caller or reaching the
/// leg.
fn the_cancel(side: Side<'static>) -> Event {
    match side {
        Side::Caller => (side, Dir::Out, msg("CANCEL sip:b@h SIP/2.0", "c40", "1 CANCEL", "", "")),
        Side::Leg(_) => (side, Dir::In, msg("CANCEL sip:q@h SIP/2.0", "b40", "1 CANCEL", "", "")),
    }
}

/// The 481 to `side`'s early UPDATE.
fn the_update_s_481(side: Side<'static>) -> Event {
    match side {
        Side::Caller => (side, Dir::In, msg("SIP/2.0 481 No Dialog", "c40", "2 UPDATE", "t1", "")),
        Side::Leg(_) => (side, Dir::In, msg("SIP/2.0 481 No Dialog", "b40", "7 UPDATE", "q1", "")),
    }
}

/// The facts of a call that crossed `events`, sealed after the first
/// `sealed_after` of them when that is `Some`.
fn play(events: &[Event], sealed_after: Option<usize>) -> WireFacts {
    let wire = CallWire::new(Clock::test_at(0));
    let at = sealed_after.unwrap_or(events.len());
    feed(&wire, &events[..at]);
    if sealed_after.is_some() {
        wire.seal();
    }
    feed(&wire, &events[at..])
}

/// The failures of `side` in `f`.
fn failures_of(f: &WireFacts, side: Side<'_>) -> Vec<WireFailure> {
    match side {
        Side::Caller => f.failures.clone(),
        Side::Leg(_) => f.legs[0].failures.clone(),
    }
}

/// `side`'s early UPDATE, answered 481 after the 486 to its initial INVITE,
/// the call sealed at `sealed_after` events when that is `Some`.
fn a_481_after_the_486(side: Side<'static>, sealed_after: Option<usize>) -> WireFacts {
    let mut events = an_early_update(side);
    events.push(the_setup_final(side, "SIP/2.0 486 Busy Here"));
    events.push(the_update_s_481(side));
    play(&events, sealed_after)
}

/// A 481 to a side's UPDATE on an early dialog, arriving after the non-2xx
/// final to its initial INVITE reached the caller or left the leg, refuses a
/// request that crossed the final ending every early dialog of the INVITE
/// (RFC 3261 §12.1.2, §12.2.2): no failure, and the dialog is not read as
/// gone, whether the call sealed at the final or not.
#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn a_481_after_the_setup_s_non_2xx_final_is_no_failure() {
    for sealed_after in [None, Some(4)] {
        let f = a_481_after_the_486(Side::Caller, sealed_after);
        assert!(f.failures.is_empty(), "caller, sealed {sealed_after:?}: {:?}", f.failures);
        assert!(!f.saw_481, "caller, sealed {sealed_after:?}");
        let f = a_481_after_the_486(LEG, sealed_after);
        let failures = &f.legs[0].failures;
        assert!(failures.is_empty(), "leg, sealed {sealed_after:?}: {failures:?}");
    }
}

/// The caller's INFO that leaves her after the 487 to her cancelled INVITE
/// reached her socket and before her ACK of it crossed that 487: its 481 is
/// no failure (RFC 3261 §12.2.2). One she sends after that ACK names a dialog
/// she knows is over: a failure.
#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn a_request_that_crosses_the_setup_s_487_ends_with_her_ack_of_it() {
    let ack = || (Side::Caller, Dir::Out, msg("ACK sip:b@h SIP/2.0", "c40", "1 ACK", "t1", ""));
    let info = || (Side::Caller, Dir::Out, msg("INFO sip:b@h SIP/2.0", "c40", "2 INFO", "t1", ""));
    for (crossed, sent) in [(true, [info(), ack()]), (false, [ack(), info()])] {
        let mut events = vec![
            (Side::Caller, Dir::Out, msg("INVITE sip:b@h SIP/2.0", "c40", "1 INVITE", "", "")),
            (Side::Caller, Dir::In, msg("SIP/2.0 183 Progress", "c40", "1 INVITE", "t1", "")),
            the_cancel(Side::Caller),
            the_setup_final(Side::Caller, "SIP/2.0 487 Request Terminated"),
        ];
        events.extend(sent);
        let no_dialog = msg("SIP/2.0 481 No Dialog", "c40", "2 INFO", "t1", "");
        events.push((Side::Caller, Dir::In, no_dialog));
        let f = play(&events, None);
        assert_eq!((f.failures.is_empty(), !f.saw_481), (crossed, crossed), "{:?}", f.failures);
    }
}

/// The 487 to the caller's cancelled INVITE ended her early dialog at the
/// peer though the loss model dropped it on its way: the 481 to the BYE she
/// sends on is no failure (RFC 3261 §12.3, §12.2.2). A provisional so dropped
/// ended nothing: a failure.
#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn a_481_past_a_lost_487_to_the_setup_is_no_failure() {
    for (lost, ended) in [("SIP/2.0 487 Request Terminated", true), ("SIP/2.0 180 Ringing", false)]
    {
        let wire = CallWire::new(Clock::test_at(0));
        let sent =
            |line: &str, cseq: &str| (Side::Caller, Dir::Out, msg(line, "c40", cseq, "t1", ""));
        feed(
            &wire,
            &[
                (Side::Caller, Dir::Out, msg("INVITE sip:b@h SIP/2.0", "c40", "1 INVITE", "", "")),
                (Side::Caller, Dir::In, msg("SIP/2.0 183 Progress", "c40", "1 INVITE", "t1", "")),
                the_cancel(Side::Caller),
            ],
        );
        let (_, dir, raw) = the_setup_final(Side::Caller, lost);
        wire.lost(Side::Caller, dir, &Datagram::sniff(&raw));
        let refused = msg("SIP/2.0 481 No Dialog", "c40", "2 BYE", "t1", "");
        let f =
            feed(&wire, &[sent("BYE sip:b@h SIP/2.0", "2 BYE"), (Side::Caller, Dir::In, refused)]);
        assert_eq!((f.failures.is_empty(), !f.saw_481), (ended, ended), "{lost}: {:?}", f.failures);
    }
}

/// A 481 to a side's UPDATE on an early dialog that arrives before the
/// non-2xx final to its initial INVITE refuses a request on a dialog still
/// live at the side: a failure, the caller's and a leg's, and the caller
/// reads the dialog as gone.
#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn a_481_before_the_setup_s_final_stays_a_failure() {
    let failed = WireFailure {
        at_ms: 0,
        method: "UPDATE".into(),
        code: Some(481),
        placed: None,
        body: None,
    };
    for side in [Side::Caller, LEG] {
        let mut events = an_early_update(side);
        events.push(the_update_s_481(side));
        events.push(the_setup_final(side, "SIP/2.0 486 Busy Here"));
        let f = play(&events, None);
        assert_eq!(failures_of(&f, side), vec![failed.clone()], "{side:?}");
    }
    let mut events = an_early_update(Side::Caller);
    events.push(the_update_s_481(Side::Caller));
    assert!(play(&events, None).saw_481);
}

/// The verdict of a failed call seals its facts, then the generator's
/// teardown CANCELs the setup and its 487 reaches the caller or leaves the
/// leg: it still ends the early dialog the side's UPDATE awaits on, and that
/// UPDATE's 481 is no failure.
#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn a_481_after_the_teardown_s_487_is_no_failure() {
    for side in [Side::Caller, LEG] {
        let mut events = an_early_update(side);
        events.push(the_cancel(side));
        events.push(the_setup_final(side, "SIP/2.0 487 Request Terminated"));
        events.push(the_update_s_481(side));
        let f = play(&events, Some(3));
        assert_eq!(failures_of(&f, side), vec![], "{side:?}");
    }
}

/// A UAS that ends the early dialog with a non-2xx final to the INVITE
/// answers the request still pending on it 487, just before or after that
/// final (RFC 3261 §21.4.25): no failure, the caller's or a leg's. With no
/// such final, the 487 stays one.
#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn a_487_as_the_setup_s_non_2xx_final_ends_the_early_dialog_is_no_failure() {
    let the_update_s_487 = |side: Side<'static>| -> Event {
        let (call, cseq, tag) = match side {
            Side::Caller => ("c40", "2 UPDATE", "t1"),
            Side::Leg(_) => ("b40", "7 UPDATE", "q1"),
        };
        (side, Dir::In, msg("SIP/2.0 487 Request Terminated", call, cseq, tag, ""))
    };
    for side in [Side::Caller, LEG] {
        for final_first in [false, true] {
            let mut events = an_early_update(side);
            let ending = [the_update_s_487(side), the_setup_final(side, "SIP/2.0 480 Unavail")];
            events.extend(if final_first {
                ending.into_iter().rev().collect()
            } else {
                ending.to_vec()
            });
            let failures = failures_of(&play(&events, None), side);
            assert_eq!(failures, vec![], "{side:?}, final first: {final_first}");
        }
        let mut events = an_early_update(side);
        events.push(the_update_s_487(side));
        assert_eq!(failures_of(&play(&events, None), side).len(), 1, "{side:?}, no final");
    }
}

/// A 407 to the caller's INVITE ends the early dialog her UPDATE awaits its
/// final on: its 481, arriving after she sent the INVITE again, is no
/// failure.
#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn a_481_crossing_the_first_attempt_s_407_is_no_failure() {
    let mut events = an_early_update(Side::Caller);
    events.extend([
        the_setup_final(Side::Caller, "SIP/2.0 407 Auth"),
        (Side::Caller, Dir::Out, msg("ACK sip:b@h SIP/2.0", "c40", "1 ACK", "t1", "")),
        (Side::Caller, Dir::Out, msg("INVITE sip:b@h SIP/2.0", "c40", "3 INVITE", "", "")),
        the_update_s_481(Side::Caller),
    ]);
    let f = play(&events, None);
    assert!(f.failures.is_empty(), "{:?}", f.failures);
    assert!(!f.saw_481);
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
        vec![WireFailure {
            at_ms: 0,
            method: "UPDATE".into(),
            code: Some(481),
            placed: None,
            body: None
        }]
    );
    assert!(f.saw_481);
}

/// A leg that refused one INVITE and answered a second one of its role 200
/// ended only the early dialogs of the first: a 481 to its UPDATE on the
/// dialog the 200 confirmed stays a failure.
#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn a_481_on_a_leg_s_dialog_after_its_own_refusal_stays_a_failure() {
    let f = play(
        &[
            (LEG, Dir::In, msg("INVITE sip:q@h SIP/2.0", "b41", "1 INVITE", "", "")),
            (LEG, Dir::Out, msg("SIP/2.0 486 Busy Here", "b41", "1 INVITE", "q0", "")),
            (LEG, Dir::In, msg("ACK sip:q@h SIP/2.0", "b41", "1 ACK", "q0", "")),
            (LEG, Dir::In, msg("INVITE sip:q@h SIP/2.0", "b42", "1 INVITE", "", "")),
            (LEG, Dir::Out, msg("SIP/2.0 200 OK", "b42", "1 INVITE", "q1", "")),
            (LEG, Dir::In, msg("ACK sip:q@h SIP/2.0", "b42", "1 ACK", "q1", "")),
            (LEG, Dir::Out, msg("UPDATE sip:a@h SIP/2.0", "b42", "7 UPDATE", "q1", "")),
            (LEG, Dir::In, msg("SIP/2.0 481 No Dialog", "b42", "7 UPDATE", "q1", "")),
        ],
        None,
    );
    assert_eq!(
        f.legs[0].failures,
        vec![WireFailure {
            at_ms: 0,
            method: "UPDATE".into(),
            code: Some(481),
            placed: None,
            body: None
        }]
    );
}
