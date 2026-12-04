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
fn a_heard_event_states_its_digit_only_from_a_source_an_endpoint_sent() {
    let event = |ssrc: u32, ended| HeardEvent {
        ssrc: Ssrc::new(ssrc),
        event: 5,
        volume: 10,
        duration: 800,
        ended,
    };
    let sent: BTreeSet<u32> = [0xA].into();
    assert_eq!(
        heard_events(&[event(0xA, true), event(0xF, false)], &sent),
        [
            HeardEventFigures { digit: Some(5), ended: true },
            HeardEventFigures { digit: None, ended: false }
        ]
    );
}
