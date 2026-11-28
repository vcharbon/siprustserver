//! Rule 3 (RFC 3551 §4.1): the marker on the first packet after a silence,
//! on no packet inside a talkspurt. Both are notes: §4.1 says SHOULD.

use rtp_player_core::{Script, Verb};
use rtp_rules::{Kind, Level};

use crate::records::{asserted, hand, kinds, ms, only, played, talk, Rtp, ALICE, BOB};

#[test]
fn each_played_talkspurt_after_a_silence_carries_the_marker() {
    let script = Script::say(vec![0; 800])
        .then(Verb::Silence(ms(200)))
        .then(Verb::Say(vec![0; 800]))
        .then(Verb::Silence(ms(1000)))
        .then(Verb::Say(vec![0; 800]));
    let sent = played(script, ms(0), ALICE, BOB);
    let markers = crate::records::records(sent.clone())
        .iter()
        .filter(|r| r.seen.rtp().unwrap().marker)
        .count();
    assert_eq!(markers, 3, "the stream's start and each talkspurt's");
    assert_eq!(kinds(&asserted(sent)), []);
}

#[test]
fn a_talkspurt_after_a_silence_without_the_marker_is_a_note() {
    let mut sent = talk(0x3333, 5, 0);
    let mut after = Rtp::pcmu(0x3333, 15);
    after.seq = 1005;
    sent.push(hand(300, ALICE, BOB, after, 0xd5));
    let report = asserted(sent);
    let missing = only(&report);
    assert_eq!((missing.kind, missing.level), (Kind::MarkerMissing, Level::Advisory));
    assert_eq!(missing.fact, "sequence 1005 starts a talkspurt without the marker");
    assert_eq!(report.failing().count(), 0);
}

#[test]
fn the_marker_inside_a_talkspurt_is_a_note() {
    let mut sent = talk(0x3333, 6, 0);
    sent[4] = hand(80, ALICE, BOB, Rtp { marker: true, ..Rtp::pcmu(0x3333, 4) }, 0xd5);
    let report = asserted(sent);
    let inside = only(&report);
    assert_eq!((inside.kind, inside.level), (Kind::MarkerInTalkspurt, Level::Advisory));
    assert_eq!(inside.fact, "marker on sequence 1004, 160 ticks after the packet before");
}

/// Comfort noise (RFC 3389, payload type 13) between two talkspurts is
/// silence (RFC 3551 §4.1): the talkspurt after it carries the marker.
#[test]
fn comfort_noise_between_two_talkspurts_is_silence() {
    let mut sent = talk(0x3333, 5, 0);
    for (i, at) in [100u64, 300, 500].iter().enumerate() {
        let i = u16::try_from(i).unwrap();
        let fields = Rtp {
            ssrc: 0x3333,
            seq: 1005 + i,
            timestamp: 8000 + 8 * u32::try_from(*at).unwrap(),
            payload_type: 13,
            marker: false,
        };
        let mut cn = hand(*at, ALICE, BOB, fields, 0x40);
        cn.bytes.truncate(12 + 1);
        sent.push(cn);
    }
    let fields =
        Rtp { ssrc: 0x3333, seq: 1008, timestamp: 8000 + 8 * 520, payload_type: 0, marker: true };
    sent.push(hand(520, ALICE, BOB, fields, 0xd5));
    assert_eq!(kinds(&asserted(sent)), []);
}

/// A marker on every packet of a talkspurt: the first two teach the step,
/// and each after them is inside it.
#[test]
fn a_marker_on_every_packet_is_a_note() {
    let sent: Vec<_> = (0..10u16)
        .map(|k| {
            hand(20 * u64::from(k), ALICE, BOB, Rtp { marker: true, ..Rtp::pcmu(0x3333, k) }, 0xd5)
        })
        .collect();
    assert_eq!(kinds(&asserted(sent)), [(Kind::MarkerInTalkspurt, 8)]);
}
