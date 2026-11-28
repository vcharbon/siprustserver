//! Any datagram through `Seen::read`: it answers, and what it keeps is what
//! `rtp-wire` reads of the same bytes. RTP when the header parses, with the
//! parsed fields and the hash of the payload; RTCP when every packet of the
//! compound reads, with their count and the hash of the whole; nothing
//! otherwise, which `Seen::of` keeps as unreadable with its length and the
//! hash of the whole.

use proptest::collection::vec;
use proptest::prelude::*;
use rtp_trace::{Packet, PayloadHash, Seen};
use rtp_wire::{demux, rtcp, Demux, RtpPacket};

/// Raw bytes, and bytes whose first octet says version 2 so that most
/// cases reach the RTP and RTCP readers.
fn datagram() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        1 => vec(any::<u8>(), 0..64),
        3 => (0u8..0x40, vec(any::<u8>(), 1..200)).prop_map(|(low, rest)| {
            [vec![0x80 | low], rest].concat()
        }),
    ]
}

proptest! {
    #[test]
    fn seen_keeps_what_rtp_wire_reads_of_any_datagram(d in datagram()) {
        let rtp = (demux(&d) == Demux::Rtp).then(|| RtpPacket::parse(&d).ok()).flatten();
        let walk: Option<Vec<_>> = (demux(&d) == Demux::Rtcp)
            .then(|| rtcp::packets(&d).collect::<Result<Vec<_>, _>>().ok())
            .flatten()
            .filter(|packets| !packets.is_empty());
        match Seen::read(&d) {
            Some(Seen { packet: Packet::Rtp(fields), hash }) => {
                let parsed = rtp.expect("RTP only when the header parses");
                prop_assert_eq!((fields.seq, fields.ssrc), (parsed.seq(), parsed.ssrc()));
                let len = u16::try_from(parsed.payload().len()).unwrap_or(u16::MAX);
                prop_assert_eq!(fields.payload_len, len);
                prop_assert_eq!(hash, PayloadHash::of(parsed.payload()));
            }
            Some(Seen { packet: Packet::Rtcp(fields), hash }) => {
                let packets = walk.expect("RTCP only when the whole compound reads");
                let count = u8::try_from(packets.len()).unwrap_or(u8::MAX);
                prop_assert_eq!(fields.packets, count);
                prop_assert_eq!(hash, PayloadHash::of(&d));
            }
            Some(unreadable) => prop_assert!(false, "read reads no unreadable: {unreadable:?}"),
            None => prop_assert!(rtp.is_none() && walk.is_none(), "{d:02x?}"),
        }
        let len = u16::try_from(d.len()).unwrap_or(u16::MAX);
        let unreadable = Seen { packet: Packet::Unreadable { len }, hash: PayloadHash::of(&d) };
        prop_assert_eq!(Seen::of(&d), Seen::read(&d).unwrap_or(unreadable));
    }
}
