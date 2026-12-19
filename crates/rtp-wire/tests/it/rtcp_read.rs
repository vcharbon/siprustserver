//! Compound RTCP packets built by hand from the layouts of RFC 3550 §6.4 to
//! §6.7, read packet by packet and field by field, and each refusal of the
//! walk and of the views.

use rtp_wire::rtcp::{
    self, packet_type, NtpTime, ReportBlock, RtcpError, RtcpPacket, RtcpView, SdesItem,
    SdesItemKind,
};
use rtp_wire::{Ssrc, Timestamp};

fn be32(v: u32) -> [u8; 4] {
    v.to_be_bytes()
}

/// A packet: version 2, `count`, `packet_type`, and `body` with the length
/// field its words state; `padded` sets the P bit.
fn packet(count: u8, packet_type: u8, body: &[u8], padded: bool) -> Vec<u8> {
    let words = u16::try_from(body.len() / 4).expect("short body");
    let mut p = vec![0x80 | if padded { 0x20 } else { 0 } | count, packet_type];
    p.extend_from_slice(&words.to_be_bytes());
    p.extend_from_slice(body);
    p
}

fn walk(d: &[u8]) -> Vec<Result<RtcpPacket<'_>, RtcpError>> {
    rtcp::packets(d).collect()
}

fn view<'a>(item: &Result<RtcpPacket<'a>, RtcpError>) -> RtcpView<'a> {
    item.as_ref().expect("a packet").view().expect("a body")
}

/// SR (RFC 3550 §6.4.1) with one report block, SDES (§6.5) with a CNAME,
/// BYE (§6.6) with a reason: one compound packet (§6.1).
fn compound() -> Vec<u8> {
    let mut sr = Vec::new();
    for word in [0x1111_1111, 0x83aa_7e80, 0x8000_0000, 160, 5, 800] {
        sr.extend_from_slice(&be32(word));
    }
    sr.extend_from_slice(&be32(0x2222_2222));
    sr.extend_from_slice(&[0x40, 0xff, 0xff, 0xfe]);
    for word in [0x0001_0005, 12, 0x7e80_8000, 0x0001_0000] {
        sr.extend_from_slice(&be32(word));
    }
    let mut sdes = be32(0x1111_1111).to_vec();
    sdes.extend_from_slice(&[1, 14]);
    sdes.extend_from_slice(b"user@192.0.2.1");
    sdes.extend_from_slice(&[0, 0, 0, 0]);
    let mut bye = be32(0x1111_1111).to_vec();
    bye.extend_from_slice(&[4]);
    bye.extend_from_slice(b"done");
    bye.extend_from_slice(&[0, 0, 0]);
    [
        packet(1, packet_type::SR, &sr, false),
        packet(1, 202, &sdes, false),
        packet(1, 203, &bye, false),
    ]
    .concat()
}

#[test]
fn rfc3550_6_1_compound_sr_sdes_bye_walked_in_order() {
    let d = compound();
    let items = walk(&d);
    assert_eq!(items.len(), 3);
    let types: Vec<u8> =
        items.iter().map(|i| i.as_ref().expect("a packet").packet_type()).collect();
    assert_eq!(types, [200, 202, 203]);
    let lens: Vec<usize> =
        items.iter().map(|i| i.as_ref().expect("a packet").bytes().len()).collect();
    assert_eq!(lens, [52, 28, 16]);
    let rejoined: Vec<u8> =
        items.iter().flat_map(|i| i.as_ref().expect("a packet").bytes().to_vec()).collect();
    assert_eq!(rejoined, d);
}

/// RFC 3550 §6.4.1: the sender information and a report block, the
/// cumulative loss's 24 signed bits included.
#[test]
fn rfc3550_6_4_1_sender_report_fields() {
    let d = compound();
    let RtcpView::SenderReport(sr) = view(&walk(&d)[0]) else { panic!("an SR") };
    assert_eq!(sr.ssrc(), Ssrc::new(0x1111_1111));
    let sender = sr.sender();
    assert_eq!(sender.ntp, NtpTime { seconds: 0x83aa_7e80, fraction: 0x8000_0000 });
    assert_eq!(sender.ntp.middle(), 0x7e80_8000);
    assert_eq!(sender.rtp_timestamp, Timestamp::new(160));
    assert_eq!((sender.packet_count, sender.octet_count), (5, 800));
    let blocks: Vec<ReportBlock> = sr.reports().collect();
    assert_eq!(
        blocks,
        [ReportBlock {
            ssrc: Ssrc::new(0x2222_2222),
            fraction_lost: 0x40,
            cumulative_lost: -2,
            extended_highest_seq: 0x0001_0005,
            jitter: 12,
            last_sr: 0x7e80_8000,
            delay_since_last_sr: 0x0001_0000,
        }]
    );
    assert!(sr.extension().is_empty());
}

/// RFC 3550 §6.5.1: the chunk's CNAME, its list ended by null octets to the
/// next 32-bit boundary.
#[test]
fn rfc3550_6_5_1_sdes_cname() {
    let d = compound();
    let RtcpView::SourceDescription(sdes) = view(&walk(&d)[1]) else { panic!("an SDES") };
    let chunks: Vec<_> = sdes.chunks().collect();
    assert_eq!(chunks.len(), 1);
    assert_eq!(chunks[0].ssrc(), Ssrc::new(0x1111_1111));
    assert_eq!(chunks[0].cname(), Some(&b"user@192.0.2.1"[..]));
    assert_eq!(
        chunks[0].items().collect::<Vec<_>>(),
        [SdesItem { kind: SdesItemKind::Cname, value: b"user@192.0.2.1" }]
    );
}

/// RFC 3550 §6.6: the sources leaving and the reason's text, its null
/// padding left out.
#[test]
fn rfc3550_6_6_bye_with_a_reason() {
    let d = compound();
    let RtcpView::Goodbye(bye) = view(&walk(&d)[2]) else { panic!("a BYE") };
    assert_eq!(bye.sources().collect::<Vec<_>>(), [Ssrc::new(0x1111_1111)]);
    assert_eq!(bye.reason(), Some(&b"done"[..]));
}

/// RFC 3550 §6.5: chunks of several items each, every type kept; an item
/// list ending exactly on a word takes four null octets.
#[test]
fn rfc3550_6_5_sdes_of_two_chunks_and_several_items() {
    let mut body = be32(1).to_vec();
    body.extend_from_slice(&[2, 3, b'B', b'o', b'b', 1, 1, b'x', 9, 0, 0, 0]);
    body.extend_from_slice(&be32(2));
    body.extend_from_slice(&[8, 2, 1, b'p', 6, 2, b't', b'u', 0, 0, 0, 0]);
    let d = packet(2, 202, &body, false);
    let items = walk(&d);
    let RtcpView::SourceDescription(sdes) = view(&items[0]) else { panic!("an SDES") };
    let chunks: Vec<_> = sdes.chunks().collect();
    assert_eq!(chunks.iter().map(|c| c.ssrc().get()).collect::<Vec<_>>(), [1, 2]);
    assert_eq!(
        chunks[0].items().collect::<Vec<_>>(),
        [
            SdesItem { kind: SdesItemKind::Name, value: b"Bob" },
            SdesItem { kind: SdesItemKind::Cname, value: b"x" },
            SdesItem { kind: SdesItemKind::Other(9), value: b"" },
        ]
    );
    assert_eq!(chunks[0].cname(), Some(&b"x"[..]));
    assert_eq!(
        chunks[1].items().collect::<Vec<_>>(),
        [
            SdesItem { kind: SdesItemKind::Private, value: &[1, b'p'] },
            SdesItem { kind: SdesItemKind::Tool, value: b"tu" },
        ]
    );
    assert_eq!(chunks[1].cname(), None);
}

/// RFC 3550 §12.2: the SDES item types 1 to 8, and any other kept as its
/// code.
#[test]
fn rfc3550_12_2_sdes_item_types() {
    let mut body = be32(1).to_vec();
    for code in 1..=10 {
        body.extend_from_slice(&[code, 1, b'v']);
    }
    body.extend_from_slice(&[0, 0]);
    let d = packet(1, 202, &body, false);
    let items = walk(&d);
    let RtcpView::SourceDescription(sdes) = view(&items[0]) else { panic!("an SDES") };
    let kinds: Vec<SdesItemKind> =
        sdes.chunks().flat_map(|c| c.items().map(|i| i.kind).collect::<Vec<_>>()).collect();
    assert_eq!(kinds.iter().map(|k| k.code()).collect::<Vec<_>>(), (1..=10).collect::<Vec<u8>>());
    assert_eq!(
        kinds,
        [
            SdesItemKind::Cname,
            SdesItemKind::Name,
            SdesItemKind::Email,
            SdesItemKind::Phone,
            SdesItemKind::Location,
            SdesItemKind::Tool,
            SdesItemKind::Note,
            SdesItemKind::Private,
            SdesItemKind::Other(9),
            SdesItemKind::Other(10),
        ]
    );
}

/// RFC 3550 §6.4.2: an empty RR, and an RR's profile extension after its
/// blocks.
#[test]
fn rfc3550_6_4_2_receiver_reports() {
    let mut d = packet(0, 201, &be32(7), false);
    let mut body = be32(8).to_vec();
    body.extend_from_slice(&[0; 24]);
    body.extend_from_slice(&[0xab; 8]);
    d.extend_from_slice(&packet(1, 201, &body, false));
    let items = walk(&d);
    let RtcpView::ReceiverReport(empty) = view(&items[0]) else { panic!("an RR") };
    assert_eq!((empty.ssrc(), empty.reports().len()), (Ssrc::new(7), 0));
    let RtcpView::ReceiverReport(rr) = view(&items[1]) else { panic!("an RR") };
    assert_eq!(rr.reports().map(|b| b.ssrc.get()).collect::<Vec<_>>(), [0]);
    assert_eq!(rr.extension(), &[0xab; 8]);
}

/// RFC 3550 §6.7: APP, and any type not read, is its type, its subtype
/// count and its body.
#[test]
fn rfc3550_6_7_app_is_opaque() {
    let mut body = be32(9).to_vec();
    body.extend_from_slice(b"name");
    let d = packet(3, 204, &body, false);
    let items = walk(&d);
    let p = items[0].as_ref().expect("a packet");
    assert_eq!((p.packet_type(), p.count(), p.body()), (204, 3, &body[..]));
    assert_eq!(p.view(), Ok(RtcpView::Opaque));
    let fb = packet(1, 205, &[0; 8], false);
    assert_eq!(walk(&fb)[0].as_ref().map(RtcpPacket::view), Ok(Ok(RtcpView::Opaque)));
}

/// RFC 3550 §6.4.1: padding on the last packet, removed from its body.
#[test]
fn rfc3550_6_4_1_padding_removed_from_the_body() {
    let mut body = be32(7).to_vec();
    body.extend_from_slice(&[0, 0, 0, 4]);
    let d = packet(0, 201, &body, true);
    let items = walk(&d);
    let p = items[0].as_ref().expect("a packet");
    assert_eq!((p.body(), p.padding()), (&be32(7)[..], 4));
    assert_eq!(p.bytes(), &d[..]);
}

#[test]
fn an_empty_datagram_holds_no_packet() {
    assert!(walk(&[]).is_empty());
}

/// RFC 3550 appendix A.2: the lengths add up to the datagram's; bytes
/// short of a header after the last packet end the walk with an error.
#[test]
fn bytes_after_the_last_packet_end_the_walk() {
    let mut d = packet(0, 201, &be32(7), false);
    d.extend_from_slice(&[0x80, 201]);
    let items = walk(&d);
    assert_eq!(items.len(), 2);
    assert!(items[0].is_ok());
    assert_eq!(items[1], Err(RtcpError::ShortHeader { available: 2 }));
}

/// RFC 3550 §6.4.1: only version 2 is read; the walk ends at the first
/// packet of another version.
#[test]
fn a_version_other_than_2_ends_the_walk() {
    let mut d = packet(0, 201, &be32(7), false);
    d[0] = 0x40;
    d.extend_from_slice(&packet(0, 201, &be32(8), false));
    assert_eq!(walk(&d), [Err(RtcpError::Version(1))]);
}

#[test]
fn a_length_past_the_datagram_ends_the_walk() {
    let mut d = packet(0, 201, &be32(7), false);
    d[3] = 5;
    assert_eq!(walk(&d), [Err(RtcpError::PastEnd { words: 5, available: 4 })]);
}

#[test]
fn padding_counts_past_the_body_or_of_zero_end_the_walk() {
    let mut body = be32(7).to_vec();
    body.extend_from_slice(&[0, 0, 0, 12]);
    assert_eq!(
        walk(&packet(0, 201, &body, true)),
        [Err(RtcpError::PaddingPastEnd { count: 12, available: 8 })]
    );
    body[7] = 9;
    assert_eq!(walk(&packet(0, 201, &body, true)), [Err(RtcpError::PaddingNotWords(9))]);
    body[7] = 0;
    assert_eq!(walk(&packet(0, 201, &body, true)), [Err(RtcpError::PaddingZero)]);
    assert_eq!(walk(&packet(0, 201, &[], true)), [Err(RtcpError::PaddingCountMissing)]);
}

/// RFC 3550 §6.4.1: an RTCP padding count is a multiple of four.
#[test]
fn rfc3550_6_4_1_a_padding_count_not_a_multiple_of_four_ends_the_walk() {
    let d = [0xa0, 0xc9, 0x00, 0x02, 0, 0, 0, 1, 0, 0, 0, 1];
    assert_eq!(walk(&d), [Err(RtcpError::PaddingNotWords(1))]);
}

/// RFC 3550 §6.5: an SDES item list is padded to the next 32-bit boundary
/// with null octets only.
#[test]
fn rfc3550_6_5_sdes_chunk_padding_of_a_non_null_octet_is_refused() {
    let d = [0x81, 0xca, 0x00, 0x02, 0, 0, 0, 1, 1, 0, 0, 0xff];
    assert_eq!(walk(&d)[0].as_ref().map(RtcpPacket::view), Ok(Err(RtcpError::SdesPaddingNotNull)));
}

/// RFC 3550 §6.5: after the chunks the source count states, the body holds
/// null octets only.
#[test]
fn rfc3550_6_5_sdes_bytes_after_the_last_chunk_are_refused() {
    let d = [0x81, 0xca, 0x00, 0x03, 0, 0, 0, 1, 1, 1, b'a', 0, 0xde, 0xad, 0xbe, 0xef];
    assert_eq!(
        walk(&d)[0].as_ref().map(RtcpPacket::view),
        Ok(Err(RtcpError::TrailingBytes { packet_type: 202, available: 4 }))
    );
    let d = [0x80, 0xca, 0x00, 0x01, 0, 0, 0, 1];
    assert_eq!(
        walk(&d)[0].as_ref().map(RtcpPacket::view),
        Ok(Err(RtcpError::TrailingBytes { packet_type: 202, available: 4 }))
    );
}

/// RFC 3550 §6.5: null octets after the last chunk are read as padding.
#[test]
fn rfc3550_6_5_sdes_null_words_after_the_last_chunk_are_read() {
    let d = [0x81, 0xca, 0x00, 0x03, 0, 0, 0, 1, 1, 1, b'a', 0, 0, 0, 0, 0];
    let RtcpView::SourceDescription(sdes) = view(&walk(&d)[0]) else { panic!("an SDES") };
    let cnames: Vec<_> = sdes.chunks().map(|c| c.cname()).collect();
    assert_eq!(cnames, [Some(&b"a"[..])]);
}

/// RFC 3550 §6.6: a BYE reason that does not fill its last word is padded
/// with null octets only.
#[test]
fn rfc3550_6_6_bye_bytes_after_the_reason_are_refused() {
    let d = [0x81, 0xcb, 0x00, 0x02, 0, 0, 0, 1, 1, b'a', 0, 0xff];
    assert_eq!(
        walk(&d)[0].as_ref().map(RtcpPacket::view),
        Ok(Err(RtcpError::TrailingBytes { packet_type: 203, available: 2 }))
    );
}

/// RFC 3550 §6.6: null octets after a reason, to the end of the body, are
/// read as padding.
#[test]
fn rfc3550_6_6_bye_null_words_after_the_reason_are_read() {
    let d = [0x81, 0xcb, 0x00, 0x03, 0, 0, 0, 1, 1, b'a', 0, 0, 0, 0, 0, 0];
    let RtcpView::Goodbye(bye) = view(&walk(&d)[0]) else { panic!("a BYE") };
    assert_eq!(bye.reason(), Some(&b"a"[..]));
}

/// A body short of what its type states is refused by the view, and the
/// walk goes on to the next packet.
#[test]
fn a_short_body_is_refused_by_its_view_and_the_walk_goes_on() {
    let mut sr = vec![0; 24];
    let mut d = packet(1, 200, &sr, false);
    sr.truncate(20);
    d.extend_from_slice(&packet(0, 200, &sr, false));
    d.extend_from_slice(&packet(0, 201, &[], false));
    let items = walk(&d);
    let views: Vec<_> = items.iter().map(|i| i.as_ref().expect("a packet").view()).collect();
    assert_eq!(
        views,
        [
            Err(RtcpError::ReportsPastEnd { count: 1, available: 0 }),
            Err(RtcpError::ShortReport { packet_type: 200, available: 20 }),
            Err(RtcpError::ShortReport { packet_type: 201, available: 0 }),
        ]
    );
}

#[test]
fn sdes_refusals() {
    let sdes = |count: u8, items: &[u8]| {
        let mut body = be32(1).to_vec();
        body.extend_from_slice(items);
        let d = packet(count, 202, &body, false);
        let items = walk(&d);
        items[0].as_ref().expect("a packet").view().map(|_| ())
    };
    assert_eq!(sdes(1, &[1, 2, b'a', b'b']), Err(RtcpError::SdesUnterminated));
    assert_eq!(
        sdes(1, &[1, 9, b'a', b'b']),
        Err(RtcpError::SdesItemPastEnd { length: 9, available: 2 })
    );
    assert_eq!(sdes(2, &[1, 1, b'a', 0]), Err(RtcpError::SdesChunkPastEnd { available: 0 }));
    assert_eq!(sdes(1, &[1, 1, b'a', 0]), Ok(()));
}

#[test]
fn bye_refusals() {
    assert_eq!(
        walk(&packet(2, 203, &be32(1), false))[0].as_ref().map(RtcpPacket::view),
        Ok(Err(RtcpError::ByeSourcesPastEnd { count: 2, available: 4 }))
    );
    let mut body = be32(1).to_vec();
    body.extend_from_slice(&[10, b'a', b'b', b'c']);
    assert_eq!(
        walk(&packet(1, 203, &body, false))[0].as_ref().map(RtcpPacket::view),
        Ok(Err(RtcpError::ByeReasonPastEnd { length: 10, available: 3 }))
    );
    let d = packet(1, 203, &be32(1), false);
    let RtcpView::Goodbye(bye) = view(&walk(&d)[0]) else { panic!("a BYE") };
    assert_eq!(bye.reason(), None);
}
