use super::*;

use media_harness::player::Tape;

use crate::media::figures::tests::{addr, runs, sent_and_relayed, trace, ALICE, RELAY_A};
use crate::media::sockets::SocketRun;

const STRAY: &str = "127.0.0.2:40010";

/// [`runs`], a socket `stray` at [`STRAY`] beside Alice's.
fn beside(stranger: bool) -> Vec<LegRun> {
    let mut runs = runs(10_000);
    let further = SocketRun {
        name: "stray".into(),
        stranger,
        local: addr(STRAY),
        tape: Tape::default(),
        heard_events: Vec::new(),
        rebound: Vec::new(),
    };
    runs[0].further = vec![further];
    runs
}

#[test]
fn more_than_200_ms_sent_to_a_stranger_fails_and_to_the_party_s_own_further_socket_does_not() {
    let sent_stray = |packets: u16| {
        let mut records = sent_and_relayed(10, &[]);
        let stray = |seq: u16| (RELAY_A, STRAY, 0xB, seq, 300 + u64::from(seq) * 20);
        records.extend((0..packets).map(stray));
        trace(&records)
    };
    let diverted_to =
        |packets| Failure::MediaDiverted { leg: "A".into(), socket: "stray".into(), packets };
    let diverted = |packets, stranger| {
        diverted(&sent_stray(packets), &beside(stranger), ListenerQuality::DEFAULT)
    };
    assert_eq!(diverted(11, true), [diverted_to(11)]);
    assert_eq!(diverted(10, true), []);
    assert_eq!(diverted(11, false), []);
    assert_eq!(addr(ALICE), runs(0)[0].local);
}
