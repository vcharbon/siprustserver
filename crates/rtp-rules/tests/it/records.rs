//! The records the tests check: the RTP player's packets for the compliant
//! side, hand-built packets for the rest, on RFC 5737 addresses.

use std::net::SocketAddr;
use std::time::Duration;

use rtp_player_core::{ReportConfig, RtcpStep, RtpStep, Script, Stream, StreamConfig};
use rtp_rules::{check, Finding, Formats, Kind, Options, Report};
use rtp_trace::{Fate, MediaRecord, MediaTrace, Seen};
use rtp_wire::{PayloadType, RtpHeader, Seq, Ssrc, Timestamp};

pub const ALICE: &str = "192.0.2.10:49170";
pub const ALICE_RTCP: &str = "192.0.2.10:49171";
pub const BOB: &str = "198.51.100.20:5004";
pub const BOB_RTCP: &str = "198.51.100.20:5005";
pub const SEED: u64 = 0x5eed_0041;
/// The telephone-event payload type the player sends events on.
pub const EVENTS: u8 = 101;

pub fn addr(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

pub fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

/// One packet on the wire: its send instant and its bytes.
#[derive(Debug, Clone)]
pub struct Sent {
    pub at_ms: u64,
    pub from: SocketAddr,
    pub to: SocketAddr,
    pub bytes: Vec<u8>,
    pub fate: Fate,
}

/// The packets a PCMU player seeded with `seed` sends from `from` to `to`
/// playing `script` from `start`, until the play holds or ends.
pub fn played(script: Script, start: Duration, from: &str, to: &str) -> Vec<Sent> {
    let mut stream = Stream::new(StreamConfig::default(), SEED, Duration::ZERO).unwrap();
    let play = stream.play(script, start);
    drive(&mut stream, play, start, from, to)
}

/// The packets `play` of `stream` sends from `now`, until it holds or ends.
pub fn drive(
    stream: &mut Stream,
    play: rtp_player_core::PlayId,
    from_instant: Duration,
    from: &str,
    to: &str,
) -> Vec<Sent> {
    let mut now = from_instant;
    let mut sent = Vec::new();
    for _ in 0..100_000 {
        match stream.next_rtp(now, play) {
            RtpStep::Send(packet) => sent.push(Sent {
                at_ms: u64::try_from(packet.at.as_millis()).unwrap(),
                from: addr(from),
                to: addr(to),
                bytes: packet.bytes,
                fate: Fate::InFlight,
            }),
            RtpStep::Wait(at) => now = at,
            RtpStep::Held | RtpStep::Done => return sent,
            RtpStep::Unwritable(e) => panic!("unwritable: {e}"),
            RtpStep::Withheld => {}
        }
    }
    panic!("the play never ended");
}

/// The RTCP reports a stream reporting every second sends from `from` to
/// `to` while it plays `script` from the origin: its RTP packets and its
/// reports, in send order.
pub fn reporting(script: Script, until: Duration, from: [&str; 2], to: [&str; 2]) -> Vec<Sent> {
    let config = StreamConfig {
        reports: Some(ReportConfig {
            interval: ms(1000),
            cname: "alice@192.0.2.10".into(),
            limit: None,
        }),
        ..StreamConfig::default()
    };
    let mut stream = Stream::new(config, SEED, Duration::ZERO).unwrap();
    let play = stream.play(script, Duration::ZERO);
    let mut out = drive(&mut stream, play, Duration::ZERO, from[0], to[0]);
    let mut now = Duration::ZERO;
    for _ in 0..1000 {
        match stream.next_rtcp(now, &[]) {
            RtcpStep::Send(bytes) => out.push(Sent {
                at_ms: u64::try_from(now.as_millis()).unwrap(),
                from: addr(from[1]),
                to: addr(to[1]),
                bytes,
                fate: Fate::InFlight,
            }),
            RtcpStep::Wait(at) if at <= until => now = at,
            RtcpStep::Wait(_) | RtcpStep::Off => break,
            RtcpStep::Unwritable(e) => panic!("unwritable: {e}"),
        }
    }
    out
}

/// A hand-built RTP packet's header fields.
#[derive(Debug, Clone, Copy)]
pub struct Rtp {
    pub ssrc: u32,
    pub seq: u16,
    pub timestamp: u32,
    pub payload_type: u8,
    pub marker: bool,
}

impl Rtp {
    /// PCMU packet `n` of a 20 ms stream of `ssrc` from sequence 1000 and
    /// timestamp 8000: sequence `1000 + n`, timestamp `8000 + 160 n`.
    pub fn pcmu(ssrc: u32, n: u16) -> Self {
        Self {
            ssrc,
            seq: 1000 + n,
            timestamp: 8000 + 160 * u32::from(n),
            payload_type: 0,
            marker: n == 0,
        }
    }
}

/// The bytes of `fields` carrying `payload`.
pub fn rtp_bytes(fields: Rtp, payload: &[u8]) -> Vec<u8> {
    let header = RtpHeader {
        marker: fields.marker,
        payload_type: PayloadType::new(fields.payload_type).unwrap(),
        seq: Seq::new(fields.seq),
        timestamp: Timestamp::new(fields.timestamp),
        ssrc: Ssrc::new(fields.ssrc),
        csrcs: &[],
        extension: None,
        padding: 0,
    };
    let mut buf = [0u8; 1500];
    let len = header.write(payload, &mut buf).unwrap();
    buf[..len].to_vec()
}

/// A hand-built packet of `fields` with a payload of 160 octets of `fill`,
/// sent at `at_ms` from `from` to `to`.
pub fn hand(at_ms: u64, from: &str, to: &str, fields: Rtp, fill: u8) -> Sent {
    Sent {
        at_ms,
        from: addr(from),
        to: addr(to),
        bytes: rtp_bytes(fields, &[fill; 160]),
        fate: Fate::InFlight,
    }
}

/// The 20 ms PCMU packets `0..n` of `ssrc` from alice to bob, packet `k`
/// sent at `start_ms + 20 k`.
pub fn talk(ssrc: u32, n: u16, start_ms: u64) -> Vec<Sent> {
    (0..n)
        .map(|k| hand(start_ms + 20 * u64::from(k), ALICE, BOB, Rtp::pcmu(ssrc, k), 0xd5))
        .collect()
}

/// The records of `sent`, merged in send order (a stable sort on the send
/// instant) and stamped two apart; a packet in flight is delivered one
/// stamp and one millisecond later, any other keeps its fate.
pub fn records(mut sent: Vec<Sent>) -> Vec<MediaRecord> {
    sent.sort_by_key(|s| s.at_ms);
    sent.iter()
        .enumerate()
        .map(|(i, s)| {
            let stamp = 2 * u64::try_from(i).unwrap();
            let fate = match s.fate {
                Fate::InFlight => Fate::Delivered { stamp: stamp + 1, at_ms: s.at_ms + 1 },
                other => other,
            };
            MediaRecord {
                stamp,
                at_ms: s.at_ms,
                from: s.from,
                to: s.to,
                seen: Seen::read(&s.bytes).expect("a media datagram"),
                fate,
            }
        })
        .collect()
}

/// The formats the tests read payload types by: RFC 3551's and the
/// player's telephone events.
pub fn formats() -> Formats {
    Formats::rfc3551().with_telephone_event(PayloadType::new(EVENTS).unwrap(), 8000)
}

/// `sent` asserted on the paused clock.
pub fn asserted(sent: Vec<Sent>) -> Report {
    check(
        &MediaTrace::new(records(sent)),
        Options { formats: formats(), ..Options::assert_exact() },
    )
}

/// `sent` screened as a capture.
pub fn screened(sent: Vec<Sent>) -> Report {
    check(
        &MediaTrace::new(records(sent)),
        Options { formats: formats(), ..Options::screen_capture() },
    )
}

/// The kinds of `report`'s findings, with their counts, in report order.
pub fn kinds(report: &Report) -> Vec<(Kind, u64)> {
    report.findings().iter().map(|f| (f.kind, f.count)).collect()
}

/// The one finding of `report`.
pub fn only(report: &Report) -> &Finding {
    match report.findings() {
        [one] => one,
        other => panic!("one finding expected: {other:#?}"),
    }
}
