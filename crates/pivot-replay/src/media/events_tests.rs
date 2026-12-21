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
    let events = sent_events(&packets, 101, (&planned(&[1, 7]), None), 1_000, heard);
    assert_eq!(
        events,
        [
            SentEvent {
                after_due_ms: 60,
                packets: 8,
                heard_packets: 5,
                nth: Some(0),
                digit: Some(1)
            },
            SentEvent {
                after_due_ms: 260,
                packets: 4,
                heard_packets: 4,
                nth: Some(1),
                digit: Some(7)
            },
        ]
    );
}

#[test]
fn an_event_states_no_digit_where_the_events_sent_are_not_those_the_script_played() {
    let packets = [run_of(0, 0, 3, 101, 0), run_of(60, 3, 3, 101, 480)].concat();
    let digits: Vec<Option<u8>> =
        sent_events(&packets, 101, (&planned(&[1]), None), 0, |_, _| true)
            .iter()
            .map(|event| event.digit)
            .collect();
    assert_eq!(digits, [None, None], "two sent, one played");
    assert_eq!(
        sent_events(&run_of(0, 0, 3, 0, 0), 101, (&planned(&[1]), None), 0, |_, _| true),
        []
    );
}

#[test]
fn the_payload_types_are_those_sent_in_the_order_first_sent() {
    let packets = [run_of(0, 0, 2, 8, 0), run_of(40, 2, 2, 101, 320), run_of(80, 4, 2, 8, 640)];
    assert_eq!(payload_types(&packets.concat()), [8, 101]);
    assert_eq!(payload_types(&[]), Vec::<u8>::new());
}

#[test]
fn a_heard_event_states_a_digit_only_where_an_event_its_source_sent_with_it_answers_it() {
    let event = |ssrc: u32, code: u8, ended| HeardEvent {
        ssrc: Ssrc::new(ssrc),
        event: code,
        volume: 10,
        at: std::time::Duration::ZERO,
        start: rtp_wire::Timestamp::new(0),
        duration: 800,
        ended,
    };
    let sent: SentDigits = [(0xA, vec![1, 4, 1]), (0xB, Vec::new())].into();
    let heard = [
        event(0xA, 4, true),
        event(0xA, 7, true),
        event(0xA, 4, true),
        event(0xA, 1, true),
        event(0xA, 1, false),
        event(0xA, 1, true),
        event(0xB, 1, false),
        event(0xF, 1, true),
    ];
    let answered = |digit| HeardEventFigures { digit: Some(digit), ended: true, unexpected: false };
    let flagged = |ended| HeardEventFigures { digit: None, ended, unexpected: true };
    assert_eq!(
        heard_events(&heard, &sent),
        [
            answered(4),
            flagged(true),
            flagged(true),
            answered(1),
            HeardEventFigures { digit: Some(1), ended: false, unexpected: false },
            flagged(true),
            flagged(false),
            flagged(true)
        ],
        "0xA sent 1, 4, 1: 7 never, a second 4 and a third 1 beyond; nothing on 0xB; none on 0xF"
    );
    assert_eq!(heard_events(&heard[..1], &sent), [answered(4)], "each listener its own count");
}

#[test]
fn in_order_on_the_leg_a_heard_event_takes_a_digit_sent_toward_it_whatever_its_source() {
    let event = |ssrc: u32, code: u8| HeardEvent {
        ssrc: Ssrc::new(ssrc),
        event: code,
        volume: 10,
        at: std::time::Duration::ZERO,
        start: rtp_wire::Timestamp::new(0),
        duration: 800,
        ended: true,
    };
    let answered = |digit| HeardEventFigures { digit: Some(digit), ended: true, unexpected: false };
    let flagged = HeardEventFigures { digit: None, ended: true, unexpected: true };
    let heard = [event(0x5eed, 4), event(0x5eed, 1), event(0x0bad, 1), event(0x0bad, 7)];
    assert_eq!(
        heard_in_order(&heard, &[1, 4, 1]),
        [answered(4), answered(1), answered(1), flagged.clone()],
        "a system's own sources carry the digits sent toward the leg; 7 was never sent"
    );
    let by_source: SentDigits = [(0xA, vec![1, 4, 1])].into();
    assert_eq!(heard_events(&heard[..1], &by_source), [flagged], "by source, none answers");
}

/// The events of `digits`, one second apart.
fn planned(digits: &[u8]) -> Vec<Planned> {
    (0..)
        .map(|nth| nth * 8000)
        .zip(digits)
        .map(|(after, digit)| Planned { after, digit: *digit })
        .collect()
}

#[test]
fn a_script_begun_at_a_known_timestamp_tells_which_of_its_events_a_path_lost() {
    let second = run_of(1000, 50, 8, 101, 9000);
    let events = sent_events(&second, 101, (&planned(&[1, 7]), Some(1000)), 0, |_, _| true);
    let told: Vec<_> = events.iter().map(|event| (event.nth, event.digit)).collect();
    assert_eq!(told, [(Some(1), Some(7))]);
}
