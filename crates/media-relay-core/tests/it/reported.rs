//! What a party says in RTCP of the media sent to it (RFC 3550 §6.4): counted on its
//! own side, of the sources the side sent it alone, each claim within bounds.

use media_relay_core::{
    Carried, Component, Crossing, Direction, DropReason, FarAddress, Place, Reported, Side,
};
use rtp_wire::rtcp::{
    write_receiver_report, write_sender_report, NtpTime, ReportBlock, SenderInfo,
};
use rtp_wire::{Ssrc, Timestamp};

use crate::relay::Relay;
use crate::support::{
    addr, at_ms, call, state, ALICE, ALICE_RTCP, BOB_STATED, BOB_STATED_RTCP, CAROL, MALLORY,
    SESSION,
};

const PCMU: u8 = 0;
const EVENTS: u8 = 101;
const ALICES: u32 = 0xa;
const BOBS: u32 = 0xb;
/// 10 ms of a clock of 8 kHz.
const TEN_MS: u32 = 80;

pub fn rtp(payload_type: u8, seq: u16, ssrc: u32) -> Vec<u8> {
    let mut packet = vec![0x80, payload_type];
    packet.extend(seq.to_be_bytes());
    packet.extend((160 * u32::from(seq)).to_be_bytes());
    packet.extend(ssrc.to_be_bytes());
    packet.resize(172, 0xd5);
    packet
}

/// On `ssrc`, heard up to `highest`: a quarter lost, 10 ms of jitter at 8 kHz, and no
/// sender report.
pub fn block(ssrc: u32, highest: u32) -> ReportBlock {
    ReportBlock {
        ssrc: Ssrc::new(ssrc),
        fraction_lost: 64,
        cumulative_lost: 9,
        extended_highest_seq: highest,
        jitter: TEN_MS,
        last_sr: 0,
        delay_since_last_sr: 0,
    }
}

/// `block` on the sender report whose NTP seconds were `sr`, `delay` in 65536ths of a
/// second after it came.
pub fn since(sr: u16, delay: u32, block: ReportBlock) -> ReportBlock {
    ReportBlock { last_sr: u32::from(sr) << 16, delay_since_last_sr: delay, ..block }
}

/// A receiver report of `blocks`.
pub fn rr(blocks: &[ReportBlock]) -> Vec<u8> {
    let mut room = vec![0; 1_000];
    let len = write_receiver_report(Ssrc::new(0x77), blocks, &mut room).unwrap();
    room.truncate(len);
    room
}

/// A sender report of `ssrc` at `seconds` of its clock, with `blocks`.
pub fn sr(ssrc: u32, seconds: u16, blocks: &[ReportBlock]) -> Vec<u8> {
    let sender = SenderInfo {
        ntp: NtpTime { seconds: 0x0101_0000 | u32::from(seconds), fraction: 0 },
        rtp_timestamp: Timestamp::new(0),
        packet_count: 1,
        octet_count: 160,
    };
    let mut room = vec![0; 1_000];
    let len = write_sender_report(Ssrc::new(ssrc), &sender, blocks, &mut room).unwrap();
    room.truncate(len);
    room
}

/// The figures of `samples` reports as [`block`] makes them.
const fn quarter_lost(samples: u64) -> Option<Reported> {
    Some(Reported { loss_percent: 25, jitter_ms: Some(10), round_trip_ms: None, samples })
}

/// The call of [`call`], and what crossed it.
struct Talk {
    relay: Relay,
}

impl Talk {
    /// Bob was sent Alice's first packet.
    fn heard_by_bob() -> Self {
        let mut talk = Self { relay: call().0 };
        talk.alice(&rtp(PCMU, 1, ALICES), 0);
        talk
    }

    fn at(&mut self, side: Side, on: Component, src: &str, datagram: &[u8], ms: u64) -> Crossing {
        let place = Place { session: SESSION, side, component: on };
        self.relay.media.cross(place, addr(src), datagram, &mut Vec::new(), at_ms(ms))
    }

    fn sent(&mut self, side: Side, on: Component, src: &str, datagram: &[u8], ms: u64) {
        let sent = self.at(side, on, src, datagram, ms);
        assert!(matches!(sent, Crossing::Send { carried: Carried::AsGiven, .. }), "{sent:?}");
    }

    fn alice(&mut self, datagram: &[u8], ms: u64) {
        self.sent(Side::A, Component::Rtp, ALICE, datagram, ms);
    }

    fn alice_reports(&mut self, report: &[u8], ms: u64) {
        self.sent(Side::A, Component::Rtcp, ALICE_RTCP, report, ms);
    }

    fn bob(&mut self, datagram: &[u8], ms: u64) {
        self.sent(Side::B, Component::Rtp, BOB_STATED, datagram, ms);
    }

    fn bob_reports(&mut self, report: &[u8], ms: u64) {
        self.sent(Side::B, Component::Rtcp, BOB_STATED_RTCP, report, ms);
    }

    fn told(&self, side: Side) -> Option<Reported> {
        self.relay.query(SESSION).unwrap().side(side).unwrap().statistics.reported()
    }
}

/// Bob answers Alice's sender report after half a second, then after a second, 40 and
/// 60 ms of path in all; Alice reports in her own on Bob's source.
#[test]
fn the_reports_of_each_party_are_told_on_its_own_side() {
    let mut talk = Talk::heard_by_bob();
    talk.bob(&rtp(PCMU, 1, BOBS), 0);
    let of_alice = ReportBlock { fraction_lost: 255, jitter: 20, ..block(BOBS, 1) };
    talk.alice_reports(&sr(ALICES, 7, &[of_alice]), 1_000);
    talk.bob_reports(&rr(&[since(7, 32_768, block(ALICES, 1))]), 1_540);
    let second = ReportBlock { fraction_lost: 26, jitter: 3 * TEN_MS, ..block(ALICES, 2) };
    talk.bob_reports(&sr(BOBS, 9, &[since(7, 65_536, second)]), 2_060);
    let by_bob =
        Reported { loss_percent: 18, jitter_ms: Some(20), round_trip_ms: Some(50), samples: 2 };
    assert_eq!(talk.told(Side::B), Some(by_bob));
    let by_alice =
        Reported { loss_percent: 100, jitter_ms: Some(3), round_trip_ms: None, samples: 1 };
    assert_eq!(talk.told(Side::A), Some(by_alice));
}

/// Bob's own source, one no one sent, and one withheld from him; and a stranger's word.
#[test]
fn a_report_counts_on_a_source_sent_to_its_party_alone() {
    let mut talk = Talk::heard_by_bob();
    talk.bob(&rtp(PCMU, 1, BOBS), 0);
    talk.bob_reports(&rr(&[block(BOBS, 1), block(0x77, 1), block(ALICES, 1)]), 10);
    let held = FarAddress::new(addr(BOB_STATED)).with_direction(Direction::SendOnly);
    state(&mut talk.relay, Side::B, held, at_ms(20)).unwrap();
    let withheld = talk.at(Side::A, Component::Rtp, ALICE, &rtp(PCMU, 1, 0xa2), 30);
    assert_eq!(withheld, Crossing::Drop(DropReason::Withheld));
    talk.bob_reports(&rr(&[block(0xa2, 1)]), 40);
    let forged = rr(&[block(ALICES, 2)]);
    let refused = talk.at(Side::B, Component::Rtcp, MALLORY, &forged, 50);
    assert_eq!(refused, Crossing::Drop(DropReason::StrictSource));
    assert_eq!(talk.told(Side::B), quarter_lost(1));
}

/// Each is forwarded as it came, and nothing of it counted, the whole report it
/// begins with included.
#[test]
fn a_malformed_report_changes_nothing() {
    let mut talk = Talk::heard_by_bob();
    talk.bob_reports(&rr(&[block(ALICES, 1)]), 10);
    let whole = rr(&[block(ALICES, 2)]);
    let mut cut_after = whole.clone();
    cut_after.extend(&whole[..20]);
    let mut stray_after = whole.clone();
    stray_after.push(0x80);
    let mut counts_two = whole.clone();
    counts_two[0] = 0x82;
    let mut no_reporter_after = whole.clone();
    no_reporter_after.extend([0x80, 201, 0, 0]);
    for malformed in [cut_after, stray_after, counts_two, no_reporter_after] {
        talk.bob_reports(&malformed, 20);
    }
    assert_eq!(talk.told(Side::B), quarter_lost(1));
}

/// A jitter past a second is in no mean, nor a round trip past 5 s, one shorter than
/// the delay it claims, or one on another sender report or on none; the loss beside each is.
#[test]
fn a_claim_past_its_bound_is_left_out() {
    let mut talk = Talk::heard_by_bob();
    talk.alice_reports(&sr(ALICES, 7, &[]), 1_000);
    let claims = [
        (1_030, 0, TEN_MS),
        (1_040, 0, u32::MAX),
        (1_050, 0, 8_001),
        (1_060, 65_536, TEN_MS),
        (1_070, u32::MAX, TEN_MS),
        (6_001, 0, TEN_MS),
    ];
    for (highest, (ms, delay, jitter)) in (1..).zip(claims) {
        let claim = ReportBlock { jitter, ..block(ALICES, highest) };
        talk.bob_reports(&rr(&[since(7, delay, claim)]), ms);
    }
    for (highest, other) in [(7, 8), (8, 0)] {
        talk.bob_reports(&rr(&[since(other, 0, block(ALICES, highest))]), 2_000);
    }
    talk.alice_reports(&sr(ALICES, 0, &[]), 6_100);
    talk.bob_reports(&rr(&[block(ALICES, 9)]), 6_130);
    let told =
        Reported { loss_percent: 25, jitter_ms: Some(10), round_trip_ms: Some(40), samples: 9 };
    assert_eq!(talk.told(Side::B), Some(told));
}

/// A report names the sender report before the last, which it crossed, then one older.
#[test]
fn a_report_that_crosses_a_sender_report_gives_the_round_trip_of_the_one_before() {
    let mut talk = Talk::heard_by_bob();
    talk.alice_reports(&sr(ALICES, 7, &[]), 1_000);
    talk.alice_reports(&sr(ALICES, 8, &[]), 2_000);
    talk.bob_reports(&rr(&[since(7, 63_488, block(ALICES, 1))]), 2_010);
    talk.alice_reports(&sr(ALICES, 9, &[]), 3_000);
    talk.bob_reports(&rr(&[since(7, 0, block(ALICES, 2))]), 3_010);
    let told = Reported { round_trip_ms: Some(41), ..quarter_lost(2).unwrap() };
    assert_eq!(talk.told(Side::B), Some(told));
}

/// A copy of a report, one on a source silent since, and the second block of one
/// compound.
#[test]
fn a_report_of_nothing_heard_since_the_last_is_not_counted() {
    let mut talk = Talk::heard_by_bob();
    let report = rr(&[block(ALICES, 1)]);
    let silent = ReportBlock { fraction_lost: 0, jitter: 0, ..block(ALICES, 1) };
    talk.bob_reports(&report, 10);
    talk.bob_reports(&report, 10);
    talk.bob_reports(&rr(&[silent]), 5_010);
    let twice = [block(ALICES, 2), ReportBlock { fraction_lost: 0, ..block(ALICES, 3) }];
    talk.bob_reports(&rr(&twice), 10_010);
    assert_eq!(talk.told(Side::B), quarter_lost(2));
}

/// The jitter of a source is read by the clock of the type sent last.
#[test]
fn a_jitter_on_no_known_clock_is_not_told() {
    let mut talk = Talk { relay: call().0 };
    talk.alice(&rtp(EVENTS, 1, ALICES), 0);
    talk.bob_reports(&rr(&[block(ALICES, 1)]), 10);
    let told = Reported { loss_percent: 25, jitter_ms: None, round_trip_ms: None, samples: 1 };
    assert_eq!(talk.told(Side::B), Some(told));
    talk.alice(&rtp(PCMU, 2, ALICES), 20);
    talk.bob_reports(&rr(&[block(ALICES, 2)]), 30);
    assert_eq!(talk.told(Side::B), quarter_lost(2));
}

/// Carol takes Bob's place: what he said stands, and she is believed on Alice's source
/// once it was sent to her. Put on hold, she is still Carol.
#[test]
fn another_party_is_believed_on_what_it_was_sent_itself() {
    let mut talk = Talk::heard_by_bob();
    talk.bob_reports(&rr(&[block(ALICES, 1)]), 10);
    let carol = FarAddress::new(addr(CAROL));
    state(&mut talk.relay, Side::B, carol, at_ms(20)).unwrap();
    talk.sent(Side::B, Component::Rtp, CAROL, &rr(&[block(ALICES, 2)]), 30);
    assert_eq!(talk.told(Side::B), quarter_lost(1));
    talk.alice(&rtp(PCMU, 2, ALICES), 40);
    let held = carol.with_direction(Direction::SendOnly);
    state(&mut talk.relay, Side::B, held, at_ms(50)).unwrap();
    talk.sent(Side::B, Component::Rtp, CAROL, &rr(&[block(ALICES, 2)]), 60);
    assert_eq!(talk.told(Side::B), quarter_lost(2));
}

/// Bob was sent two sources, Carol one of them.
#[test]
fn a_source_sent_to_the_party_before_is_none_of_the_next_ones() {
    let mut talk = Talk::heard_by_bob();
    talk.alice(&rtp(PCMU, 1, 0xa2), 0);
    state(&mut talk.relay, Side::B, FarAddress::new(addr(CAROL)), at_ms(20)).unwrap();
    talk.alice(&rtp(PCMU, 2, 0xa2), 30);
    talk.sent(Side::B, Component::Rtp, CAROL, &rr(&[block(ALICES, 1), block(0xa2, 2)]), 40);
    assert_eq!(talk.told(Side::B), quarter_lost(1));
}

/// A report made longer by a packet of another type (RFC 3550 §6.7), to 1,500 octets and
/// to one word more.
#[test]
fn a_compound_past_1500_octets_is_forwarded_and_not_read() {
    let mut talk = Talk::heard_by_bob();
    for (highest, len) in [(1, 1_500), (2, 1_504)] {
        let mut compound = rr(&[block(ALICES, highest)]);
        let words = ((len - compound.len()) / 4 - 1) as u16;
        compound.extend([0x80, 204]);
        compound.extend(words.to_be_bytes());
        compound.resize(len, 0);
        talk.bob_reports(&compound, 10);
        assert_eq!(talk.told(Side::B), quarter_lost(1), "{len} octets");
    }
}

/// Of nine sources, the second was sent longest ago as the ninth came.
#[test]
fn the_source_sent_longest_ago_gives_its_place() {
    let mut talk = Talk { relay: call().0 };
    for ssrc in (1..=8).chain([1, 9]) {
        talk.alice(&rtp(PCMU, 1, ssrc), 0);
    }
    talk.bob_reports(&rr(&[block(2, 1)]), 10);
    assert_eq!(talk.told(Side::B), None);
    talk.bob_reports(&rr(&[block(1, 1), block(9, 1)]), 20);
    assert_eq!(talk.told(Side::B), quarter_lost(2));
}

/// Of nine sources sent, the first gave its place to the last.
#[test]
fn the_last_8_sources_sent_are_told_of() {
    let mut talk = Talk { relay: call().0 };
    for ssrc in 1..=9 {
        talk.alice(&rtp(PCMU, 1, ssrc), 0);
        talk.alice(&rtp(PCMU, 2, ssrc), 0);
    }
    let blocks: Vec<_> = (1..=9).map(|ssrc| block(ssrc, 2)).collect();
    talk.bob_reports(&rr(&blocks), 10);
    assert_eq!(talk.told(Side::B), quarter_lost(8));
}
