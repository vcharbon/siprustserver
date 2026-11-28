//! RTP told from RTCP on one port (RFC 5761 §4), by the version and the
//! second octet.

use proptest::collection::vec;
use proptest::prelude::*;
use rtp_wire::rtcp::{write_bye, write_cname, write_receiver_report};
use rtp_wire::{demux, Demux, PayloadType, RtpHeader, Seq, Ssrc, Timestamp};

/// RFC 5761 §4: the RTCP packet types of RFC 3550 are RTCP.
#[test]
fn rfc5761_4_rtcp_packet_types_are_rtcp() {
    for pt in [200, 201, 202, 203, 204, 205, 206, 207] {
        assert_eq!(demux(&[0x80, pt, 0, 1]), Demux::Rtcp, "{pt}");
    }
    assert_eq!(demux(&[0x81, 192]), Demux::Rtcp);
    assert_eq!(demux(&[0x81, 223]), Demux::Rtcp);
}

/// RFC 5761 §4: a payload type outside 64 to 95, with or without the
/// marker, is RTP.
#[test]
fn rfc5761_4_payload_types_outside_64_to_95_are_rtp() {
    for second in [0, 8, 63, 96, 127, 0x80, 0x80 | 63, 0x80 | 96, 0x80 | 127] {
        assert_eq!(demux(&[0x80, second]), Demux::Rtp, "{second}");
    }
    assert_eq!(demux(&[0x80, 191]), Demux::Rtp);
    assert_eq!(demux(&[0x80, 224]), Demux::Rtp);
}

/// RFC 7983 §7: STUN (first octet 0 to 3) and DTLS (20 to 63) share a
/// bundled port; neither is version 2.
#[test]
fn other_versions_and_short_datagrams_are_neither() {
    assert_eq!(demux(&[]), Demux::Neither);
    assert_eq!(demux(&[0x80]), Demux::Neither);
    assert_eq!(demux(&[0x00, 0x01, 0x00, 0x00]), Demux::Neither);
    assert_eq!(demux(&[0x16, 0xfe, 0xfd]), Demux::Neither);
    assert_eq!(demux(&[0x40, 200]), Demux::Neither);
    assert_eq!(demux(&[0xc0, 200]), Demux::Neither);
}

proptest! {
    /// Every RTP packet written with a payload type RFC 5761 §4 allows on a
    /// shared port is RTP.
    #[test]
    fn written_rtp_is_rtp(
        marker in any::<bool>(),
        pt in (0u8..=127).prop_filter("not 64 to 95", |p| !(64..=95).contains(p)),
        payload in vec(any::<u8>(), 0..8),
    ) {
        let header = RtpHeader {
            marker,
            payload_type: PayloadType::new(pt).expect("7 bits"),
            seq: Seq::new(1),
            timestamp: Timestamp::new(2),
            ssrc: Ssrc::new(3),
            csrcs: &[],
            extension: None,
            padding: 0,
        };
        let mut buf = [0; 32];
        let n = header.write(&payload, &mut buf).expect("fits");
        prop_assert_eq!(demux(&buf[..n]), Demux::Rtp);
    }

    /// Every RTCP packet written is RTCP.
    #[test]
    fn written_rtcp_is_rtcp(ssrc in any::<u32>(), cname in "[a-z]{0,20}") {
        let mut buf = [0; 64];
        let ssrc = Ssrc::new(ssrc);
        let n = write_receiver_report(ssrc, &[], &mut buf).expect("fits");
        prop_assert_eq!(demux(&buf[..n]), Demux::Rtcp);
        let n = write_cname(ssrc, &cname, &mut buf).expect("fits");
        prop_assert_eq!(demux(&buf[..n]), Demux::Rtcp);
        let n = write_bye(&[ssrc], None, &mut buf).expect("fits");
        prop_assert_eq!(demux(&buf[..n]), Demux::Rtcp);
    }
}
