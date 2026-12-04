//! Rule 2 (RFC 3550 §5.1; RFC 3551 §4.1, §6): the timestamp advances with
//! the send instant at the payload type's clock rate, within the
//! tolerance.

use rtp_player_core::{Script, Verb};
use rtp_rules::{check, Kind, Level, Options, Tolerance};
use rtp_trace::{Flow, MediaTrace};
use rtp_wire::Ssrc;

use crate::records::{
    addr, asserted, formats, hand, kinds, ms, only, played, records, screened, talk, Rtp, ALICE,
    BOB,
};

#[test]
fn a_played_clip_with_a_silence_steps_its_timestamp_with_time() {
    let script =
        Script::say(vec![0; 1600]).then(Verb::Silence(ms(300))).then(Verb::Say(vec![0; 1600]));
    let report = asserted(played(script, ms(0), ALICE, BOB));
    assert_eq!(kinds(&report), []);
}

#[test]
fn packets_of_20_ms_sent_every_30_ms_step_off_their_interval() {
    let mut sent = talk(0x2222, 4, 0);
    for (k, s) in sent.iter_mut().enumerate() {
        s.at_ms = 30 * u64::try_from(k).unwrap();
    }
    let report = asserted(sent);
    let step = only(&report);
    assert_eq!((step.kind, step.level, step.count), (Kind::TimestampStep, Level::Gate, 3));
    assert_eq!(step.fact, "timestamp step 160 over 30 ms at 8000 Hz, 240 expected");
}

/// Sends 3 ms early or late: off on the paused clock, within a capture's
/// tolerance.
#[test]
fn a_few_milliseconds_of_jitter_are_within_the_capture_tolerance_only() {
    let mut sent = talk(0x2222, 6, 0);
    for (k, s) in sent.iter_mut().enumerate() {
        s.at_ms += if k % 2 == 1 { 3 } else { 0 };
    }
    assert_eq!(kinds(&asserted(sent.clone())), [(Kind::TimestampStep, 5)]);
    assert_eq!(kinds(&screened(sent.clone())), []);
    let options = Options {
        tolerance: Tolerance { interval_ms: 3, ..Tolerance::EXACT },
        formats: formats(),
        ..Options::assert_exact()
    };
    assert_eq!(kinds(&check(&MediaTrace::new(records(sent)), options)), []);
}

#[test]
fn a_payload_type_of_no_known_clock_is_not_timed() {
    let mut sent = talk(0x2222, 4, 0);
    for s in &mut sent {
        s.bytes[1] = (s.bytes[1] & 0x80) | 96;
        s.at_ms *= 2;
    }
    assert_eq!(kinds(&asserted(sent)), []);
}

/// A flow's packet time is its timestamp step at its clock rate: 240 ticks
/// at 8000 Hz, 30 ms, whatever a 20 ms stream would say.
#[test]
fn a_flows_packet_time_is_its_timestamp_step_at_its_clock_rate() {
    let mut sent = talk(0x3333, 4, 0);
    for (k, s) in sent.iter_mut().enumerate() {
        let k = u16::try_from(k).unwrap();
        *s = hand(
            30 * u64::from(k),
            ALICE,
            BOB,
            Rtp { timestamp: 8000 + 240 * u32::from(k), ..Rtp::pcmu(0x3333, k) },
            0xd5,
        );
    }
    let report = asserted(sent);
    assert_eq!(kinds(&report), []);
    let flow = Flow { from: addr(ALICE), to: addr(BOB), ssrc: Ssrc::new(0x3333) };
    assert_eq!(report.packet_time(&flow), Some(ms(30)));
    let other = Flow { ssrc: Ssrc::new(0x4444), ..flow };
    assert_eq!(report.packet_time(&other), None);
}

/// A 20 ms stream whose last packet opens a talkspurt after 1 s of silence
/// (RFC 3551 §4.1: marker set, numbered in a row, its timestamp past the
/// silence): the pair the talkspurt opens states no packet time.
#[test]
fn a_talkspurt_after_a_silence_leaves_the_flows_packet_time_at_its_step() {
    let mut sent = talk(0x3333, 4, 0);
    let last = Rtp { timestamp: 8000 + 160 * 3 + 8000, marker: true, ..Rtp::pcmu(0x3333, 4) };
    sent.push(hand(60 + 1000, ALICE, BOB, last, 0xd5));
    let report = asserted(sent);
    let flow = Flow { from: addr(ALICE), to: addr(BOB), ssrc: Ssrc::new(0x3333) };
    assert_eq!(report.packet_time(&flow), Some(ms(20)));
}

/// A stream of 20 ms packets with one pair stepping 40 ms, unmarked: the
/// flow's packet time is the step most of its pairs state.
#[test]
fn a_flows_packet_time_is_the_step_most_of_its_pairs_state() {
    let mut sent = talk(0x3333, 6, 0);
    for (k, s) in sent.iter_mut().enumerate().skip(5) {
        let k = u16::try_from(k).unwrap();
        let late = Rtp { timestamp: 8000 + 160 * u32::from(k) + 160, ..Rtp::pcmu(0x3333, k) };
        *s = hand(20 * u64::from(k) + 20, ALICE, BOB, late, 0xd5);
    }
    let report = asserted(sent);
    let flow = Flow { from: addr(ALICE), to: addr(BOB), ssrc: Ssrc::new(0x3333) };
    assert_eq!(report.packet_time(&flow), Some(ms(20)));
}
