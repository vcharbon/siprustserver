//! The lane's seeds: sessions whose packets reach both ends of each suite,
//! and key parameters of each form the reader tells apart.

use super::case::{Seen, NEW_KEY, STATED_AGAIN};

/// The steps of a session as [`packets`](super::case::packets) reads them, and
/// what the contexts make of them.
pub struct Session {
    pub name: &'static str,
    pub input: Vec<u8>,
    pub seen: Seen,
}

fn rtp(first: u8, seq: u16, after_the_ssrc: &[u8]) -> Vec<u8> {
    let mut packet = vec![first, 0];
    packet.extend(seq.to_be_bytes());
    packet.extend([0, 0, 0, 160, 0x55, 0x55, 0, 1]);
    packet.extend(after_the_ssrc);
    packet
}

/// The step of one packet.
fn sent(packet: &[u8]) -> Vec<u8> {
    let len = u16::try_from(packet.len()).expect("a short packet").to_be_bytes();
    [&[0], &len[..], packet].concat()
}

/// Packets over a wrap, one with a CSRC, an extension and padding, a repeated
/// number, and two RTCP packets: 5 of RTP are taken and 2 of RTCP.
///
/// An RTCP packet reads as RTP too, its type a payload type: each is
/// protected as both, the second one's number repeated.
fn over_a_wrap() -> Vec<Vec<u8>> {
    let packets = [
        rtp(0x80, 65534, &[0xd5; 160]),
        rtp(0x80, 0, &[0xd5; 160]),
        rtp(0xb1, 65535, &[0, 0, 0, 7, 0xbe, 0xde, 0, 1, 0x10, 0xaa, 0, 0, 1, 2, 3, 3]),
        rtp(0x80, 0, &[0xd4; 160]),
        rtp(0x80, 1, &[]),
        vec![0x80, 201, 0, 1, 0x55, 0x55, 0, 1, 0, 0, 0, 0],
        vec![0x81, 203, 0, 1, 0x55, 0x55, 0, 1],
    ];
    packets.iter().map(|packet| sent(packet)).collect()
}

/// A new key between two packets, one of them late; then the key before again,
/// refused; the key stated again with an MKI, and with a lifetime of 4 packets,
/// that serves one more; a key not held stated again, refused; and a third key.
fn over_new_keys() -> Vec<Vec<u8>> {
    let media = |seq| sent(&rtp(0x80, seq, &[0xd5; 20]));
    let report = || sent(&[0x80, 201, 0, 1, 0x55, 0x55, 0, 1]);
    vec![
        media(65_535),
        media(2),
        report(),
        vec![NEW_KEY, 8, 0],
        media(1),
        media(2),
        media(3),
        vec![NEW_KEY, 7, 0],
        vec![STATED_AGAIN, 8, 1],
        report(),
        vec![STATED_AGAIN, 8, 4 * 4],
        media(4),
        media(5),
        vec![STATED_AGAIN, 7, 0],
        vec![NEW_KEY, 9, 2],
        media(5),
        report(),
    ]
}

/// The sessions of each suite: one key without an MKI, one with, and several.
pub fn sessions() -> Vec<Session> {
    let one = || Seen { rtp: 5, rtcp: 2, keys: 0, stated: 0 };
    let several = || Seen { rtp: 6, rtcp: 3, keys: 2, stated: 2 };
    [
        ("aes-cm-hmac-sha1-80", 0, 0, over_a_wrap(), one()),
        ("aes-128-gcm", 1, 0, over_a_wrap(), one()),
        ("aes-256-gcm", 2, 0, over_a_wrap(), one()),
        ("aes-cm-hmac-sha1-80 with an MKI", 0, 1, over_a_wrap(), one()),
        ("aes-128-gcm with an MKI", 1, 1, over_a_wrap(), one()),
        ("aes-256-gcm with an MKI", 2, 1, over_a_wrap(), one()),
        ("aes-cm-hmac-sha1-80 over new keys", 0, 0, over_new_keys(), several()),
        ("aes-128-gcm over new keys", 1, 0, over_new_keys(), several()),
        ("aes-256-gcm over new keys", 2, 0, over_new_keys(), several()),
    ]
    .into_iter()
    .map(|(name, suite, stated, steps, seen)| {
        let input = [vec![suite, stated], steps.concat()].concat();
        Session { name, input, seen }
    })
    .collect()
}

/// Key parameters, and the suites, by their place in the crate's list, that
/// read them.
pub fn key_params() -> Vec<(&'static str, &'static [usize])> {
    vec![
        ("inline:d0RmdmcmVCspeEc3QGZiNWpVLFJhQX1cfHAwJSoj|2^20", &[0]),
        ("inline:AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHA== WSH=128 -NEW=1", &[1]),
        ("inline:AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKyw=|1000", &[2]),
        ("inline:d0RmdmcmVCspeEc3QGZiNWpVLFJhQX1cfHAwJSoj|2^20|1:4", &[0]),
        (
            "inline:d0RmdmcmVCspeEc3QGZiNWpVLFJhQX1cfHAwJSoj KDR=1 UNENCRYPTED_SRTP \
             UNENCRYPTED_SRTCP UNAUTHENTICATED_SRTP FEC_ORDER=SRTP_FEC FEC_KEY=inline:AAAA",
            &[],
        ),
    ]
}
