//! RTP packets built by hand from the header layout of RFC 3550 §5.1 and
//! §5.3.1, read field by field, and each refusal of the reader.

use rtp_wire::{Extension, PayloadType, RtpError, RtpPacket, Ssrc};

/// A fixed header: V=2, the given first-octet flags and CSRC count, the
/// second octet, sequence 0x1234, timestamp 0xdeadbeef, SSRC 0x01020304.
fn fixed(first: u8, second: u8) -> Vec<u8> {
    vec![first, second, 0x12, 0x34, 0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04]
}

/// RFC 3550 §5.1: the 12-byte fixed header and a payload, every field at
/// its offset.
#[test]
fn rfc3550_5_1_fixed_header_fields() {
    let mut d = fixed(0x80, 0x00);
    d.extend_from_slice(&[0xd5, 0xd5, 0xd5]);
    let p = RtpPacket::parse(&d).expect("reads");
    assert!(!p.marker());
    assert_eq!(p.payload_type().get(), 0);
    assert_eq!(p.seq().get(), 0x1234);
    assert_eq!(p.timestamp().get(), 0xdead_beef);
    assert_eq!(p.ssrc(), Ssrc::new(0x0102_0304));
    assert_eq!(p.csrcs().len(), 0);
    assert_eq!(p.extension(), None);
    assert_eq!(p.payload(), &[0xd5, 0xd5, 0xd5]);
    assert_eq!(p.padding(), 0);
}

/// RFC 3550 §5.1: the marker bit over a dynamic payload type, and the CSRC
/// list the count states, in order.
#[test]
fn rfc3550_5_1_marker_and_csrc_list() {
    let mut d = fixed(0x82, 0x80 | 96);
    d.extend_from_slice(&[0, 0, 0, 7, 0xff, 0xff, 0xff, 0xfe, 0xaa]);
    let p = RtpPacket::parse(&d).expect("reads");
    assert!(p.marker());
    assert_eq!(p.payload_type().get(), 96);
    assert_eq!(p.csrcs().collect::<Vec<_>>(), [Ssrc::new(7), Ssrc::new(0xffff_fffe)]);
    assert_eq!(p.payload(), &[0xaa]);
}

/// RFC 3550 §5.3.1: the extension's profile word and its body, skipped by
/// its length in words; the payload starts after it.
#[test]
fn rfc3550_5_3_1_header_extension_skipped_by_length() {
    let mut d = fixed(0x90, 8);
    d.extend_from_slice(&[0xbe, 0xde, 0x00, 0x02, 1, 2, 3, 4, 5, 6, 7, 8, 0x42]);
    let p = RtpPacket::parse(&d).expect("reads");
    assert_eq!(p.extension(), Some(Extension { profile: 0xbede, body: &[1, 2, 3, 4, 5, 6, 7, 8] }));
    assert_eq!(p.payload(), &[0x42]);
}

/// RFC 3550 §5.3.1: an extension of zero words is its 4-byte header alone.
#[test]
fn rfc3550_5_3_1_empty_extension() {
    let mut d = fixed(0x90, 8);
    d.extend_from_slice(&[0x10, 0x00, 0x00, 0x00]);
    let p = RtpPacket::parse(&d).expect("reads");
    assert_eq!(p.extension(), Some(Extension { profile: 0x1000, body: &[] }));
    assert!(p.payload().is_empty());
}

/// RFC 3550 §5.1: the last octet counts the padding octets, itself
/// included; the payload ends before them.
#[test]
fn rfc3550_5_1_padding_removed() {
    let mut d = fixed(0xa0, 0);
    d.extend_from_slice(&[9, 9, 0, 0, 3]);
    let p = RtpPacket::parse(&d).expect("reads");
    assert_eq!(p.payload(), &[9, 9]);
    assert_eq!(p.padding(), 3);
}

/// A departure from RFC 3550 appendix A.1, which asks a padding count less
/// than the bytes after the header: a padding that takes them all is read,
/// the payload empty, since a padding-only packet is real traffic.
#[test]
fn padding_of_every_byte_after_the_header_is_read_beyond_rfc3550_a1() {
    let mut d = fixed(0xa0, 0);
    d.extend_from_slice(&[0, 0, 0, 4]);
    let p = RtpPacket::parse(&d).expect("reads");
    assert!(p.payload().is_empty());
    assert_eq!(p.padding(), 4);
    assert_eq!(p.header_len(), 12);
}

/// A departure from RFC 3550 appendix A.1, which asks an extension length
/// less than the bytes after the fixed header: an extension that ends the
/// datagram is read, the payload empty.
#[test]
fn an_extension_that_ends_the_datagram_is_read_beyond_rfc3550_a1() {
    let mut d = fixed(0x90, 0);
    d.extend_from_slice(&[0xbe, 0xde, 0x00, 0x01, 1, 2, 3, 4]);
    let p = RtpPacket::parse(&d).expect("reads");
    assert_eq!(p.extension(), Some(Extension { profile: 0xbede, body: &[1, 2, 3, 4] }));
    assert!(p.payload().is_empty());
    assert_eq!(p.header(), &d[..]);
}

/// RFC 3550 §5.1, §5.3.1: CSRCs, an extension and padding together; the
/// header, the payload and the padding add up to the datagram.
#[test]
fn rfc3550_5_csrc_extension_and_padding_together() {
    let mut d = fixed(0xb1, 0x80 | 111);
    d.extend_from_slice(&[0, 0, 0, 1]);
    d.extend_from_slice(&[0xbe, 0xde, 0, 1, 0x10, 0xaa, 0, 0]);
    d.extend_from_slice(&[1, 2, 3, 4, 5, 0, 2]);
    let p = RtpPacket::parse(&d).expect("reads");
    assert_eq!(p.csrcs().collect::<Vec<_>>(), [Ssrc::new(1)]);
    assert_eq!(p.extension().map(|e| e.body), Some(&[0x10, 0xaa, 0, 0][..]));
    assert_eq!(p.payload(), &[1, 2, 3, 4, 5]);
    assert_eq!(p.padding(), 2);
    assert_eq!(p.header_len(), 24);
    assert_eq!(p.header(), &d[..24]);
}

/// RFC 3550 §5.1: a payload type is 7 bits.
#[test]
fn a_payload_type_is_7_bits() {
    assert_eq!(PayloadType::new(127).map(PayloadType::get), Some(127));
    assert_eq!(PayloadType::new(0).map(PayloadType::get), Some(0));
    assert_eq!(PayloadType::new(128), None);
    assert_eq!(PayloadType::new(255), None);
}

#[test]
fn a_datagram_short_of_the_fixed_header_is_refused() {
    let d = fixed(0x80, 0);
    assert_eq!(RtpPacket::parse(&d[..11]), Err(RtpError::ShortHeader { len: 11 }));
    assert_eq!(RtpPacket::parse(&[]), Err(RtpError::ShortHeader { len: 0 }));
}

/// RFC 3550 §5.1: only version 2 is read.
#[test]
fn a_version_other_than_2_is_refused() {
    assert_eq!(RtpPacket::parse(&fixed(0x40, 0)), Err(RtpError::Version(1)));
    assert_eq!(RtpPacket::parse(&fixed(0x00, 0)), Err(RtpError::Version(0)));
    assert_eq!(RtpPacket::parse(&fixed(0xc0, 0)), Err(RtpError::Version(3)));
}

#[test]
fn a_csrc_count_past_the_end_is_refused() {
    let mut d = fixed(0x82, 0);
    d.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0]);
    assert_eq!(RtpPacket::parse(&d), Err(RtpError::CsrcPastEnd { count: 2, available: 7 }));
}

#[test]
fn an_extension_header_past_the_end_is_refused() {
    let mut d = fixed(0x90, 0);
    d.extend_from_slice(&[0xbe, 0xde, 0]);
    assert_eq!(RtpPacket::parse(&d), Err(RtpError::ExtensionHeaderPastEnd { available: 3 }));
}

#[test]
fn an_extension_longer_than_the_datagram_is_refused() {
    let mut d = fixed(0x90, 0);
    d.extend_from_slice(&[0xbe, 0xde, 0x00, 0x02, 1, 2, 3, 4, 5, 6, 7]);
    assert_eq!(RtpPacket::parse(&d), Err(RtpError::ExtensionPastEnd { words: 2, available: 7 }));
}

/// RFC 3550 §5.1, appendix A.1: a padding count past the bytes after the
/// header is invalid.
#[test]
fn padding_longer_than_the_payload_is_refused() {
    let mut d = fixed(0xa0, 0);
    d.extend_from_slice(&[1, 5]);
    assert_eq!(RtpPacket::parse(&d), Err(RtpError::PaddingPastEnd { count: 5, available: 2 }));
}

/// RFC 3550 §5.1: the count includes its own octet, so 0 is no count.
#[test]
fn a_padding_count_of_zero_is_refused() {
    let mut d = fixed(0xa0, 0);
    d.extend_from_slice(&[1, 2, 0]);
    assert_eq!(RtpPacket::parse(&d), Err(RtpError::PaddingZero));
}

#[test]
fn the_padding_bit_with_no_byte_after_the_header_is_refused() {
    assert_eq!(RtpPacket::parse(&fixed(0xa0, 0)), Err(RtpError::PaddingCountMissing));
}

/// The padding count is read after the extension: an extension that takes
/// the last byte leaves no count.
#[test]
fn padding_is_counted_after_the_extension() {
    let mut d = fixed(0xb0, 0);
    d.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 4]);
    assert_eq!(RtpPacket::parse(&d), Err(RtpError::PaddingCountMissing));
}

/// RFC 3711 §3.1: the padding count of a protected packet is encrypted, so
/// the opaque view keeps every byte after the header, whatever count the last
/// one would state, and reads the header as `parse` does.
#[test]
fn the_opaque_view_leaves_the_padding_in_the_payload() {
    for last in [0, 2, 200] {
        let mut d = fixed(0xb1, 0);
        d.extend_from_slice(&[0, 0, 0, 7, 0xbe, 0xde, 0, 1, 1, 2, 3, 4, 9, 9, last]);
        let p = RtpPacket::parse_opaque(&d).expect("reads");
        assert_eq!((p.header_len(), p.payload(), p.padding()), (24, &[9, 9, last][..], 0));
        assert_eq!((p.seq().get(), p.ssrc().get()), (0x1234, 0x0102_0304));
    }
    let mut short = fixed(0x82, 0);
    short.extend_from_slice(&[0; 7]);
    let past = RtpError::CsrcPastEnd { count: 2, available: 7 };
    assert_eq!(RtpPacket::parse_opaque(&short), Err(past));
}
