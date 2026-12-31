//! The lane's seeds: sessions whose packets reach both ends of each suite,
//! and key parameters of each form the reader tells apart.

/// Packets as [`packets`](super::case::packets) reads them, and how many of
/// each kind are protected and taken.
pub struct Session {
    pub name: &'static str,
    pub input: Vec<u8>,
    pub rtp: usize,
    pub rtcp: usize,
}

fn rtp(first: u8, seq: u16, after_the_ssrc: &[u8]) -> Vec<u8> {
    let mut packet = vec![first, 0];
    packet.extend(seq.to_be_bytes());
    packet.extend([0, 0, 0, 160, 0x55, 0x55, 0, 1]);
    packet.extend(after_the_ssrc);
    packet
}

fn session(pick: u8, packets: &[Vec<u8>]) -> Vec<u8> {
    let mut input = vec![pick];
    for packet in packets {
        input.extend(u16::try_from(packet.len()).expect("a short packet").to_be_bytes());
        input.extend(packet);
    }
    input
}

/// One session a suite, without an MKI and with one: packets over a wrap, one with a CSRC, an extension
/// and padding, a repeated number, and two RTCP packets.
///
/// An RTCP packet reads as RTP too, its type a payload type: each is
/// protected as both, the second one's number repeated.
pub fn sessions() -> Vec<Session> {
    let packets = [
        rtp(0x80, 65534, &[0xd5; 160]),
        rtp(0x80, 0, &[0xd5; 160]),
        rtp(0xb1, 65535, &[0, 0, 0, 7, 0xbe, 0xde, 0, 1, 0x10, 0xaa, 0, 0, 1, 2, 3, 3]),
        rtp(0x80, 0, &[0xd4; 160]),
        rtp(0x80, 1, &[]),
        vec![0x80, 201, 0, 1, 0x55, 0x55, 0, 1, 0, 0, 0, 0],
        vec![0x81, 203, 0, 1, 0x55, 0x55, 0, 1],
    ];
    [
        "aes-cm-hmac-sha1-80",
        "aes-128-gcm",
        "aes-256-gcm",
        "aes-cm-hmac-sha1-80 with an MKI",
        "aes-128-gcm with an MKI",
        "aes-256-gcm with an MKI",
    ]
    .into_iter()
    .zip(0..)
    .map(|(name, pick)| Session { name, input: session(pick, &packets), rtp: 5, rtcp: 2 })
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
