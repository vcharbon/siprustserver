use super::*;

use rtp_wire::Ssrc;

/// `count` packets of payload type `pt` at RTP timestamp `timestamp`, from
/// sequence number `seq`, one every 20 ms from `at_ms`.
fn run_of(at_ms: u64, seq: u16, count: u16, pt: u8, timestamp: u32) -> Vec<SentPacket> {
    (0..count).map(|i| (at_ms + u64::from(i) * 20, (0xA, seq + i, timestamp), pt)).collect()
}

#[test]
fn an_event_is_a_run_of_one_timestamp_its_digit_the_script_s_where_each_sent_pairs_with_one_played()
{
    let packets: Vec<SentPacket> = [
        run_of(1_000, 0, 3, 0, 0),
        run_of(1_060, 3, 8, 101, 480),
        run_of(1_220, 11, 2, 0, 1_760),
        run_of(1_260, 13, 4, 101, 2_080),
    ]
    .concat();
    let heard = |_: u64, n: &Numbered| ![4, 6, 9].contains(&n.1);
    let events = sent_events(&packets, 101, &[1, 7], 1_000, heard);
    assert_eq!(
        events,
        [
            SentEvent { after_due_ms: 60, packets: 8, heard_packets: 5, digit: Some(1) },
            SentEvent { after_due_ms: 260, packets: 4, heard_packets: 4, digit: Some(7) },
        ]
    );
}

#[test]
fn an_event_states_no_digit_where_the_events_sent_are_not_those_the_script_played() {
    let packets = [run_of(0, 0, 3, 101, 0), run_of(60, 3, 3, 101, 480)].concat();
    let digits: Vec<Option<u8>> =
        sent_events(&packets, 101, &[1], 0, |_, _| true).iter().map(|event| event.digit).collect();
    assert_eq!(digits, [None, None], "two sent, one played");
    assert_eq!(sent_events(&run_of(0, 0, 3, 0, 0), 101, &[1], 0, |_, _| true), []);
}

#[test]
fn the_payload_types_are_those_sent_in_the_order_first_sent() {
    let packets = [run_of(0, 0, 2, 8, 0), run_of(40, 2, 2, 101, 320), run_of(80, 4, 2, 8, 640)];
    assert_eq!(payload_types(&packets.concat()), [8, 101]);
    assert_eq!(payload_types(&[]), Vec::<u8>::new());
}

#[test]
fn a_heard_event_states_a_digit_only_where_it_is_one_its_source_s_script_played() {
    let event = |ssrc: u32, code: u8, ended| HeardEvent {
        ssrc: Ssrc::new(ssrc),
        event: code,
        volume: 10,
        duration: 800,
        ended,
    };
    let played: PlayedDigits = [(0xA, vec![1, 4]), (0xB, Vec::new())].into();
    let heard =
        vec![event(0xA, 4, true), event(0xA, 7, true), event(0xB, 1, false), event(0xF, 1, true)];
    let flagged = |ended| HeardEventFigures { digit: None, ended, unexpected: true };
    assert_eq!(
        heard_events(heard, &played),
        [
            HeardEventFigures { digit: Some(4), ended: true, unexpected: false },
            flagged(true),
            flagged(false),
            flagged(true)
        ],
        "played 4 on 0xA; 7 never; nothing on 0xB; no endpoint played 0xF"
    );
}

#[test]
fn the_digits_played_are_those_of_each_play_s_script_under_the_source_its_player_gave_it() {
    let mut run = crate::media::figures::tests::runs_with_an_event().remove(0);
    let waited = Start::Waited { index: 0, due_ms: 0 };
    let unsourced = Start::Played {
        index: 0,
        due_ms: 0,
        waited_ms: 0,
        replaced: None,
        ssrc: None,
        withheld: 0,
    };
    run.starts.extend([waited, unsourced]);
    let played = played_digits([(&run.plan, run.starts.as_slice())]);
    assert_eq!(played, [(0xA, vec![script::EVENT_DIGIT])].into());
}
