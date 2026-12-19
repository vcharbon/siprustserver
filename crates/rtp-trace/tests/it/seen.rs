//! What a record keeps of a datagram: the RTP header fields and the hash of
//! the payload without its padding; the types, count and sender of an RTCP
//! compound and the hash of the whole; of any other datagram, its length
//! and the hash of the whole, as an unreadable one.

use rtp_trace::{MediaRecord, Packet, PayloadHash, Seen};
use rtp_wire::rtcp::write_bye;
use rtp_wire::{PayloadType, Seq, Ssrc, Timestamp};

use crate::packets::{rtp, sender_report_and_cname, Rtp};

#[test]
fn an_rtp_packet_keeps_its_header_fields_and_its_payload_length() {
    let fields = Rtp {
        ssrc: 0x1234_5678,
        seq: 65535,
        timestamp: 0xffff_ff00,
        payload_type: 8,
        marker: true,
        padding: 4,
    };
    let seen = Seen::read(&rtp(fields, &[1, 2, 3])).unwrap();
    let rtp = seen.rtp().unwrap();
    assert_eq!(rtp.ssrc, Ssrc::new(0x1234_5678));
    assert_eq!(rtp.seq, Seq::new(65535));
    assert_eq!(rtp.timestamp, Timestamp::new(0xffff_ff00));
    assert_eq!(rtp.payload_type, PayloadType::new(8).unwrap());
    assert!(rtp.marker);
    assert_eq!((rtp.payload_len, rtp.padding), (3, 4));
    assert_eq!(seen.ssrc(), Some(Ssrc::new(0x1234_5678)));
}

#[test]
fn the_rtp_hash_is_the_payloads_whatever_the_header_and_the_padding() {
    let payload = [0xd5; 160];
    let alice = Seen::read(&rtp(Rtp::pcmu(1, 7), &payload)).unwrap();
    let relayed = Rtp { ssrc: 2, seq: 900, marker: true, padding: 8, ..Rtp::pcmu(1, 7) };
    let relayed = Seen::read(&rtp(relayed, &payload)).unwrap();
    assert_eq!(alice.hash, relayed.hash);
    assert_eq!(alice.hash, PayloadHash::of(&payload));
    let other = Seen::read(&rtp(Rtp::pcmu(1, 7), &[0xd4; 160])).unwrap();
    assert_ne!(alice.hash, other.hash);
}

#[test]
fn a_compound_keeps_its_types_its_count_and_its_sender() {
    let datagram = sender_report_and_cname(0x0000_0b0b);
    let seen = Seen::read(&datagram).unwrap();
    let Packet::Rtcp(rtcp) = seen.packet else { panic!("an RTCP compound: {seen:?}") };
    assert_eq!(rtcp.first_type, 200);
    assert_eq!(rtcp.types.shared_port_types().collect::<Vec<_>>(), [200, 202]);
    assert!(rtcp.types.contains(202) && !rtcp.types.contains(201));
    assert!(!rtcp.types.has_other());
    assert_eq!(rtcp.packets, 2);
    assert_eq!(rtcp.sender, Some(Ssrc::new(0x0000_0b0b)));
    assert_eq!(seen.hash, PayloadHash::of(&datagram));
    assert!(seen.rtp().is_none());
}

#[test]
fn a_bye_alone_names_its_first_source_as_the_sender() {
    let mut buf = [0u8; 64];
    let len = write_bye(&[Ssrc::new(7), Ssrc::new(9)], Some("teardown"), &mut buf).unwrap();
    let seen = Seen::read(&buf[..len]).unwrap();
    let Packet::Rtcp(rtcp) = seen.packet else { panic!("an RTCP packet: {seen:?}") };
    assert_eq!((rtcp.first_type, rtcp.packets, rtcp.sender), (203, 1, Some(Ssrc::new(7))));
}

#[test]
fn a_packet_of_a_type_past_223_in_a_compound_is_noted_as_other() {
    let mut datagram = sender_report_and_cname(5);
    datagram.extend_from_slice(&[0x80, 230, 0, 0]);
    let Packet::Rtcp(rtcp) = Seen::read(&datagram).unwrap().packet else {
        panic!("an RTCP compound")
    };
    assert!(rtcp.types.has_other());
    assert!(!rtcp.types.contains(230));
    assert_eq!(rtcp.packets, 3);
}

#[test]
fn a_datagram_that_is_neither_rtp_nor_rtcp_is_not_media() {
    let sip = b"INVITE sip:bob@198.51.100.20 SIP/2.0\r\n\r\n".as_slice();
    let stun = [0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42].as_slice();
    let short_rtp = [0x80, 0x00, 0x00, 0x01, 0x00].as_slice();
    let rtcp_past_its_end = [0x80, 201, 0x00, 0x07, 0, 0, 0, 1].as_slice();
    let keepalive = b"\r\n\r\n".as_slice();
    for datagram in [sip, stun, short_rtp, rtcp_past_its_end, keepalive, &[]] {
        assert_eq!(Seen::read(datagram), None, "{datagram:02x?}");
        let len = u16::try_from(datagram.len()).unwrap();
        let unreadable =
            Seen { packet: Packet::Unreadable { len }, hash: PayloadHash::of(datagram) };
        assert_eq!(Seen::of(datagram), unreadable, "{datagram:02x?}");
    }
}

#[test]
fn of_a_media_datagram_is_what_read_reads() {
    let datagram = rtp(Rtp::pcmu(1, 7), &[1, 2, 3]);
    assert_eq!(Some(Seen::of(&datagram)), Seen::read(&datagram));
}

#[test]
fn a_record_is_136_bytes_whatever_its_payload() {
    assert_eq!(std::mem::size_of::<MediaRecord>(), 136);
}
