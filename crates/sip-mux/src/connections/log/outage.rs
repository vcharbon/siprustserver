//! What a call is told of a connection that was down, wherever in the outage it fell, and
//! how that connection ended.

use std::time::Duration;

use super::*;

const PARTY: ([u8; 4], u16) = ([192, 0, 2, 1], 6000);
const SYSTEM: ([u8; 4], u16) = ([192, 0, 2, 9], 5060);

/// A party's connection, open from 0 ms, that the other end closed at 1 s and that opened
/// again at 4 s.
async fn closed_for_three_seconds() -> Arc<ConnectionLog> {
    let log = Arc::new(ConnectionLog::new(Clock::test_at(0)));
    let own = Whose { party: PARTY.into(), to: SYSTEM.into(), is_own: true };
    log.note(own, Happened::Opened);
    tokio::time::sleep(Duration::from_secs(1)).await;
    log.note(own, Happened::Closed);
    tokio::time::sleep(Duration::from_secs(3)).await;
    log.note(own, Happened::Opened);
    log
}

#[tokio::test(start_paused = true)]
async fn a_call_is_told_of_an_outage_it_had_an_instant_in_and_of_no_other() {
    let log = closed_for_three_seconds().await;
    let parties = PartyConnections::new(log, &[("alice", PARTY.into())]);
    for (since, until, told) in [
        (0, 999, 0),
        (500, 1_500, 1),
        (1_500, 3_500, 1),
        (3_000, 9_000, 1),
        (500, 9_000, 1),
        (4_001, 9_000, 0),
    ] {
        let ended = parties.ended(|_| true, since, until);
        let met: Vec<_> = ended.iter().map(|end| (end.at_ms, end.again_after_ms)).collect();
        assert_eq!(met, vec![(1_000, Some(3_000)); told], "{since} to {until}");
    }
}

#[tokio::test(start_paused = true)]
async fn an_outage_says_which_side_ended_the_connection() {
    let log = closed_for_three_seconds().await;
    let told = serde_json::to_value(log.losses()).expect("JSON");
    assert_eq!(told[0]["ended"], "closed", "{told}");
    let parties = PartyConnections::new(log, &[("alice", PARTY.into())]);
    let told = serde_json::to_value(parties.ended(|_| true, 0, 9_000)).expect("JSON");
    assert_eq!(told[0]["ended"], "closed", "{told}");
}
