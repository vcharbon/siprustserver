//! The datagrams and records the tests build: RTP and RTCP written by
//! `rtp-wire`, on RFC 5737 addresses.

use std::net::SocketAddr;

use rtp_trace::{Fate, MediaRecord, Seen};
use rtp_wire::rtcp::{write_cname, write_sender_report, NtpTime, SenderInfo};
use rtp_wire::{PayloadType, RtpHeader, Seq, Ssrc, Timestamp};

pub const ALICE: &str = "192.0.2.10:49170";
pub const BOB: &str = "198.51.100.20:5004";
pub const RELAY: &str = "203.0.113.1:30000";

pub fn addr(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

/// One RTP packet's header fields, for [`rtp`].
#[derive(Clone, Copy)]
pub struct Rtp {
    pub ssrc: u32,
    pub seq: u16,
    pub timestamp: u32,
    pub payload_type: u8,
    pub marker: bool,
    pub padding: u8,
}

impl Rtp {
    /// A PCMU packet of `ssrc` at sequence `seq`, timestamp `160 * seq`.
    pub fn pcmu(ssrc: u32, seq: u16) -> Self {
        Self {
            ssrc,
            seq,
            timestamp: 160 * u32::from(seq),
            payload_type: 0,
            marker: false,
            padding: 0,
        }
    }
}

/// The RTP datagram of `fields` carrying `payload`.
pub fn rtp(fields: Rtp, payload: &[u8]) -> Vec<u8> {
    let header = RtpHeader {
        marker: fields.marker,
        payload_type: PayloadType::new(fields.payload_type).unwrap(),
        seq: Seq::new(fields.seq),
        timestamp: Timestamp::new(fields.timestamp),
        ssrc: Ssrc::new(fields.ssrc),
        csrcs: &[],
        extension: None,
        padding: fields.padding,
    };
    let mut buf = [0u8; 1500];
    let len = header.write(payload, &mut buf).unwrap();
    buf[..len].to_vec()
}

/// A compound RTCP packet of `ssrc`: an SR with no report block, then an
/// SDES with its CNAME (RFC 3550 §6.1).
pub fn sender_report_and_cname(ssrc: u32) -> Vec<u8> {
    let sender = SenderInfo {
        ntp: NtpTime { seconds: 3_900_000_000, fraction: 0 },
        rtp_timestamp: Timestamp::new(160),
        packet_count: 1,
        octet_count: 160,
    };
    let mut buf = [0u8; 256];
    let sr = write_sender_report(Ssrc::new(ssrc), &sender, &[], &mut buf).unwrap();
    let sdes = write_cname(Ssrc::new(ssrc), "alice@192.0.2.10", &mut buf[sr..]).unwrap();
    buf[..sr + sdes].to_vec()
}

/// The record of `datagram` sent from `from` to `to` at `stamp` and
/// `at_ms`, with `fate`.
pub fn record(
    stamp: u64,
    at_ms: u64,
    from: &str,
    to: &str,
    datagram: &[u8],
    fate: Fate,
) -> MediaRecord {
    MediaRecord {
        stamp,
        at_ms,
        from: addr(from),
        to: addr(to),
        seen: Seen::read(datagram).expect("a media datagram"),
        fate,
    }
}

/// The delivered record of PCMU packet `seq` of `ssrc`, sent at `at_ms`
/// and stamped `stamp`, delivered one stamp and one millisecond later.
pub fn pcmu(stamp: u64, at_ms: u64, from: &str, to: &str, ssrc: u32, seq: u16) -> MediaRecord {
    let fate = Fate::Delivered { stamp: stamp + 1, at_ms: at_ms + 1 };
    record(stamp, at_ms, from, to, &rtp(Rtp::pcmu(ssrc, seq), &[0xd5; 160]), fate)
}
