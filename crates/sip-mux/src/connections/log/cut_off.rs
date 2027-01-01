//! Which of a party's messages had no connection to go on, and which did, however soon that
//! connection ended or how late it came.

use super::*;

const PARTY: ([u8; 4], u16) = ([192, 0, 2, 1], 6000);
const SYSTEM: ([u8; 4], u16) = ([192, 0, 2, 9], 5060);

/// A party's connection, down from 1 s on for `down_ms`, and its message `b"lost"` that
/// waited on one that never opened.
async fn down_for(down_ms: u64) -> ConnectionLog {
    let log = ConnectionLog::new(Clock::test_at(0));
    let own = Whose { party: PARTY.into(), to: SYSTEM.into(), is_own: true };
    log.note(own, Happened::Opened);
    tokio::time::sleep(Duration::from_secs(1)).await;
    log.note(own, Happened::Closed);
    log.never_left(PARTY.into(), b"lost");
    tokio::time::sleep(Duration::from_millis(down_ms)).await;
    log.note(own, Happened::Opened);
    log
}

#[tokio::test(start_paused = true)]
async fn a_message_with_no_connection_to_go_on_is_told_from_one_that_had_one() {
    let (party, system, other) = (PARTY.into(), SYSTEM.into(), ([192, 0, 2, 9], 5061).into());
    for (down_ms, message, to, at_ms, is_cut_off, what) in [
        (3_000, &b"lost"[..], system, 2_000, true, "it never left"),
        (10, b"lost", system, 1_005, true, "it never left, in a moment's outage"),
        (3_000, b"held", system, 2_000, true, "it waited two seconds"),
        (3_000, b"held", system, 3_500, false, "it waited half a second"),
        (10, b"held", system, 1_005, false, "it waited a moment"),
        (3_000, b"held", system, 1_000, false, "it went as the connection ended"),
        (3_000, b"held", system, 900, false, "it went on the connection that ended"),
        (3_000, b"lost", system, 4_500, false, "it went on the next"),
        (3_000, b"lost", other, 2_000, false, "it went to another address"),
    ] {
        let log = down_for(down_ms).await;
        let met = log.had_no_connection((party, to), message, at_ms);
        assert_eq!(met.is_some(), is_cut_off, "{what}");
        assert!(met.is_none_or(|loss| loss.at_ms == 1_000 && loss.ended == Happened::Closed));
    }
}

/// A connection still down leaves what was sent since with none.
#[tokio::test(start_paused = true)]
async fn a_message_sent_while_the_connection_is_still_down_has_none() {
    let log = ConnectionLog::new(Clock::test_at(0));
    let own = Whose { party: PARTY.into(), to: SYSTEM.into(), is_own: true };
    log.note(own, Happened::Opened);
    log.note(own, Happened::Broken);
    let met = log.had_no_connection((own.party, own.to), b"waits", 10);
    assert_eq!(met.map(|loss| loss.again_after_ms), Some(None));
}
