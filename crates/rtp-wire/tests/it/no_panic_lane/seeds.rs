//! The lane's seeds: synthetic RTP and RTCP datagrams that reach every
//! reader's path to a value, and what the readers make of each.

use rtp_wire::rtcp::{
    write_bye, write_cname, write_receiver_report, write_sender_report, NtpTime, ReportBlock,
    SenderInfo,
};
use rtp_wire::{Demux, Extension, PayloadType, RtpHeader, Seq, Ssrc, TelephoneEvent, Timestamp};

/// A seed and what reading it unmutated gives: `rtp` and `events` are
/// checked of an RTP seed, `rtcp`, the packets, views and entries, of an
/// RTCP one.
pub struct Seed {
    pub name: &'static str,
    pub wire: Vec<u8>,
    pub demux: Demux,
    pub rtp: Option<(usize, usize)>,
    pub events: usize,
    pub rtcp: Option<(usize, usize, usize)>,
}

const SOURCE: Ssrc = Ssrc::new(0x5555_0001);

fn rtp(
    marker: bool,
    pt: u8,
    csrcs: &[Ssrc],
    extension: Option<Extension<'_>>,
    payload: &[u8],
) -> Vec<u8> {
    let header = RtpHeader {
        marker,
        payload_type: PayloadType::new(pt).expect("7 bits"),
        seq: Seq::new(65535),
        timestamp: Timestamp::new(0xffff_ff00),
        ssrc: SOURCE,
        csrcs,
        extension,
    };
    let mut buf = vec![0; 1500];
    let n = header.write(payload, &mut buf).expect("fits");
    buf.truncate(n);
    buf
}

fn block(ssrc: u32) -> ReportBlock {
    ReportBlock {
        ssrc: Ssrc::new(ssrc),
        fraction_lost: 25,
        cumulative_lost: -3,
        extended_highest_seq: 0x0002_fff0,
        jitter: 80,
        last_sr: 0x1234_5678,
        delay_since_last_sr: 0x0000_8000,
    }
}

fn rtcp(write: impl Fn(&mut Vec<u8>)) -> Vec<u8> {
    let mut d = Vec::new();
    write(&mut d);
    d
}

/// Appends what `w` writes into a fresh buffer to `d`.
fn append(d: &mut Vec<u8>, w: impl Fn(&mut [u8]) -> usize) {
    let mut buf = [0; 1500];
    let n = w(&mut buf);
    d.extend_from_slice(&buf[..n]);
}

pub fn all() -> Vec<Seed> {
    let mut padded = rtp(
        false,
        0,
        &[Ssrc::new(7), Ssrc::new(8)],
        Some(Extension { profile: 0xbede, body: &[0x10, 0xaa, 0, 0] }),
        &[0xd5; 160],
    );
    padded[0] |= 0x20;
    padded.extend_from_slice(&[0, 0, 3]);
    let event = TelephoneEvent { event: 5, end: true, volume: 10, duration: 800 };
    let sender = SenderInfo {
        ntp: NtpTime { seconds: 0x83aa_7e80, fraction: 0x4000_0000 },
        rtp_timestamp: Timestamp::new(8000),
        packet_count: 50,
        octet_count: 8000,
    };
    let mut app = vec![0x80 | 0x20 | 1, 204, 0, 3];
    app.extend_from_slice(&SOURCE.get().to_be_bytes());
    app.extend_from_slice(b"name");
    app.extend_from_slice(&[0, 0, 0, 4]);
    vec![
        Seed {
            name: "rtp-csrc-extension-padding",
            wire: padded,
            demux: Demux::Rtp,
            rtp: Some((2, 160)),
            events: 40,
            rtcp: None,
        },
        Seed {
            name: "rtp-telephone-event",
            wire: rtp(true, 101, &[], None, &event.to_bytes().expect("in range")),
            demux: Demux::Rtp,
            rtp: Some((0, 4)),
            events: 1,
            rtcp: None,
        },
        Seed {
            name: "rtcp-sr-sdes-bye",
            wire: rtcp(|d| {
                append(d, |b| {
                    write_sender_report(SOURCE, &sender, &[block(1), block(2)], b).expect("fits")
                });
                append(d, |b| write_cname(SOURCE, "user@192.0.2.1", b).expect("fits"));
                append(d, |b| write_bye(&[SOURCE], Some("done"), b).expect("fits"));
            }),
            demux: Demux::Rtcp,
            rtp: None,
            events: 0,
            rtcp: Some((3, 3, 5)),
        },
        Seed {
            name: "rtcp-rr-app-padded",
            wire: rtcp(|d| {
                append(d, |b| write_receiver_report(SOURCE, &[block(1)], b).expect("fits"));
                d.extend_from_slice(&app);
            }),
            demux: Demux::Rtcp,
            rtp: None,
            events: 0,
            rtcp: Some((2, 2, 1)),
        },
    ]
}
