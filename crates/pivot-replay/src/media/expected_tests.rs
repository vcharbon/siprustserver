use super::*;

use media_harness::player::Tape;

use crate::media::figures::figures;
use crate::media::figures::peers;
use crate::media::figures::tests::{
    addr, document, heard_code, hearing, runs, runs_with_an_event, sent_and_relayed, trace,
    with_an_event, ALICE, RELAY_A,
};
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

/// The events lost of Alice's one, stated as digit 5, Bob hearing `heard`.
fn lost_hearing(heard: &[u8]) -> Vec<Failure> {
    let mut runs = runs_with_an_event();
    let mut document = document();
    runs[0].plan.plays[0].stream.telephone_events[0].digit = Some(5);
    let stated = runs[0].plan.plays[0].stream.telephone_events.clone();
    document.media.as_mut().unwrap().streams[0].telephone_events = stated;
    hearing(&mut runs, 1, heard.iter().map(|code| heard_code(0xA, *code, true)).collect());
    let peers = peers(&document);
    let figures = figures(&with_an_event(&[]), &runs, &peers, ListenerQuality::DEFAULT);
    digits_lost(&figures, &runs, &peers, &document)
}

#[test]
fn a_stated_digit_not_heard_or_heard_as_another_is_lost() {
    let lost = |heard| Failure::MediaEventLost {
        stream: 0,
        from_leg: "A".into(),
        event: 0,
        digit: 5,
        heard,
    };
    assert_eq!(lost_hearing(&[5]), []);
    assert_eq!(lost_hearing(&[]), [lost(None)]);
    assert_eq!(lost_hearing(&[1]), [lost(Some(1))]);
}
