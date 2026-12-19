use std::net::SocketAddr;

use super::{
    anchor_description, anchored_media_line, anchored_stream, AnchoredStream, StreamAddress,
};

/// The anchored stream's place among the media lines: the first active
/// audio line's.
#[test]
fn the_anchored_streams_media_line_is_the_first_active_audio_ones() {
    let sdp = b"v=0\r\no=- 1 1 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\n\
                m=audio 0 RTP/AVP 0\r\nm=video 5008 RTP/AVP 31\r\nm=audio 5004 RTP/AVP 0\r\n";
    assert_eq!(anchored_media_line(sdp), Some(2));
    assert_eq!(anchored_media_line(b"v=0\r\n"), None);
}
use crate::sdp_doc::SdpDirection;

const RELAY: &str = "203.0.113.1:30000";

fn relay() -> SocketAddr {
    RELAY.parse().unwrap()
}

fn anchored(sdp: &str) -> String {
    String::from_utf8(anchor_description(sdp.as_bytes(), relay())).unwrap()
}

/// A `sendrecv` stream received at `rtp`, its RTCP on the port above.
fn at(rtp: &str) -> Option<AnchoredStream> {
    let rtp: SocketAddr = rtp.parse().unwrap();
    let rtcp = Some(SocketAddr::new(rtp.ip(), rtp.port() + 1));
    stated(Some(StreamAddress::At { rtp, rtcp }), SdpDirection::SendRecv)
}

fn stated(address: Option<StreamAddress>, direction: SdpDirection) -> Option<AnchoredStream> {
    Some(AnchoredStream { address, direction, rtcp_mux: false })
}

#[test]
fn an_offer_is_received_at_the_relay_and_every_other_byte_rides() {
    let offer = "v=0\r\no=alice 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\n\
                 t=0 0\r\nm=audio 49170 RTP/AVP 0 101\r\na=rtpmap:101 telephone-event/8000\n";
    assert_eq!(
        anchored(offer),
        "v=0\r\no=alice 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 203.0.113.1\r\n\
         t=0 0\r\nm=audio 30000 RTP/AVP 0 101\r\na=rtpmap:101 telephone-event/8000\n",
        "the o= line is the session seam's, not the anchor's"
    );
    assert_eq!(anchored_stream(offer.as_bytes()), at("192.0.2.10:49170"));
}

#[test]
fn a_media_level_connection_line_overrides_the_sessions_and_both_move() {
    let sdp = "v=0\r\nc=IN IP4 192.0.2.10\r\nm=audio 49170 RTP/AVP 0\r\nc=IN IP4 192.0.2.11\r\n";
    assert_eq!(anchored_stream(sdp.as_bytes()), at("192.0.2.11:49170"));
    assert_eq!(
        anchored(sdp),
        "v=0\r\nc=IN IP4 203.0.113.1\r\nm=audio 30000 RTP/AVP 0\r\nc=IN IP4 203.0.113.1\r\n"
    );
}

#[test]
fn a_hold_keeps_its_unspecified_address_and_states_its_direction_and_no_address() {
    let hold = "v=0\r\nc=IN IP4 0.0.0.0\r\nm=audio 49170 RTP/AVP 0\r\na=sendonly\r\n";
    assert_eq!(
        anchored(hold),
        "v=0\r\nc=IN IP4 0.0.0.0\r\nm=audio 30000 RTP/AVP 0\r\na=sendonly\r\n"
    );
    assert_eq!(anchored_stream(hold.as_bytes()), stated(None, SdpDirection::SendOnly));
}

/// The stream's own direction attribute stands over the session's (RFC 3264
/// §6.1), at its address as at the unspecified one.
#[test]
fn a_streams_direction_stands_over_the_sessions() {
    let sdp =
        "v=0\r\nc=IN IP4 192.0.2.10\r\na=sendonly\r\nm=audio 49170 RTP/AVP 0\r\na=recvonly\r\n";
    let rtcp = Some("192.0.2.10:49171".parse().unwrap());
    let address = Some(StreamAddress::At { rtp: "192.0.2.10:49170".parse().unwrap(), rtcp });
    assert_eq!(anchored_stream(sdp.as_bytes()), stated(address, SdpDirection::RecvOnly));
    let session_only = "v=0\r\nc=IN IP4 192.0.2.10\r\na=inactive\r\nm=audio 49170 RTP/AVP 0\r\n";
    assert_eq!(anchored_stream(session_only.as_bytes()), stated(address, SdpDirection::Inactive));
}

/// The anchored stream's `a=rtcp` states its RTCP address (RFC 3605 §2.1):
/// its port at the stream's IP, or at the address it names. One on port 0
/// or at the unspecified address (an ICE placeholder) leaves RTCP on the
/// port above; one naming a domain, which the stack does not resolve,
/// states no RTCP address a datagram can reach.
#[test]
fn an_rtcp_attribute_states_the_rtcp_address() {
    let rtp: SocketAddr = "192.0.2.10:49170".parse().unwrap();
    let with =
        |line: &str| format!("v=0\r\nc=IN IP4 192.0.2.10\r\nm=audio 49170 RTP/AVP 0\r\n{line}\r\n");
    let rtcp_of = |sdp: String| match anchored_stream(sdp.as_bytes()).and_then(|s| s.address) {
        Some(StreamAddress::At { rtp: stated, rtcp }) if stated == rtp => rtcp,
        other => panic!("not at {rtp}: {other:?}"),
    };
    assert_eq!(rtcp_of(with("a=rtcp:53020")), Some("192.0.2.10:53020".parse().unwrap()));
    let elsewhere = with("a=rtcp:53020 IN IP4 198.51.100.7");
    assert_eq!(rtcp_of(elsewhere), Some("198.51.100.7:53020".parse().unwrap()));
    let above = Some("192.0.2.10:49171".parse().unwrap());
    assert_eq!(rtcp_of(with("a=rtcp:9 IN IP4 0.0.0.0")), above, "the unspecified address");
    assert_eq!(rtcp_of(with("a=rtcp:0")), above, "port 0");
    assert_eq!(rtcp_of(with("a=rtcp:53020 IN IP4 rtcp.example.com")), None, "a domain");
    let top = "v=0\r\nc=IN IP4 192.0.2.10\r\nm=audio 65535 RTP/AVP 0\r\n";
    let top_rtp = "192.0.2.10:65535".parse().unwrap();
    let no_port_above = Some(StreamAddress::At { rtp: top_rtp, rtcp: None });
    assert_eq!(anchored_stream(top.as_bytes()), stated(no_port_above, SdpDirection::SendRecv));
}

/// `a=rtcp-mux` is read apart from the RTCP address: a party multiplexes only
/// once both descriptions of the exchange state it (RFC 5761 §5.1.1).
#[test]
fn rtcp_mux_is_read_beside_the_rtcp_address() {
    let sdp = "v=0\r\nc=IN IP4 192.0.2.10\r\nm=audio 49170 RTP/AVP 0\r\na=rtcp-mux\r\n";
    let rtcp = Some("192.0.2.10:49171".parse().unwrap());
    let address = Some(StreamAddress::At { rtp: "192.0.2.10:49170".parse().unwrap(), rtcp });
    let muxed = AnchoredStream { address, direction: SdpDirection::SendRecv, rtcp_mux: true };
    assert_eq!(anchored_stream(sdp.as_bytes()), Some(muxed));
}

#[test]
fn an_ipv6_party_is_received_at_the_relays_family() {
    let sdp = "v=0\r\nc=IN IP6 2001:db8::10\r\nm=audio 49170 RTP/AVP 0\r\n";
    assert_eq!(anchored(sdp), "v=0\r\nc=IN IP4 203.0.113.1\r\nm=audio 30000 RTP/AVP 0\r\n");
    assert_eq!(anchored_stream(sdp.as_bytes()), at("[2001:db8::10]:49170"));
}

#[test]
fn a_second_active_stream_is_disabled_and_a_rejected_one_stays() {
    let sdp = "v=0\r\nc=IN IP4 192.0.2.10\r\nm=audio 0 RTP/AVP 0\r\n\
               m=audio 49170/2 RTP/AVP 0\r\nm=audio 51372 RTP/AVP 0\r\n";
    assert_eq!(
        anchored(sdp),
        "v=0\r\nc=IN IP4 203.0.113.1\r\nm=audio 0 RTP/AVP 0\r\n\
         m=audio 30000 RTP/AVP 0\r\nm=audio 0 RTP/AVP 0\r\n"
    );
    assert_eq!(anchored_stream(sdp.as_bytes()), at("192.0.2.10:49170"));
}

#[test]
fn the_first_audio_stream_is_anchored_and_a_video_stream_before_it_is_disabled() {
    let sdp =
        "v=0\r\nc=IN IP4 192.0.2.10\r\nm=video 51372 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\n\
               m=audio 49170 RTP/AVP 0\r\nm=video 51374 RTP/AVP 96\r\n";
    assert_eq!(
        anchored(sdp),
        "v=0\r\nc=IN IP4 203.0.113.1\r\nm=video 0 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\n\
         m=audio 30000 RTP/AVP 0\r\nm=video 0 RTP/AVP 96\r\n"
    );
    assert_eq!(anchored_stream(sdp.as_bytes()), at("192.0.2.10:49170"));
}

#[test]
fn a_description_with_no_audio_stream_states_none_and_carries_none() {
    let sdp = "v=0\r\nc=IN IP4 192.0.2.10\r\nm=video 51372 RTP/AVP 96\r\n";
    assert_eq!(anchored_stream(sdp.as_bytes()), None);
    assert_eq!(anchored(sdp), "v=0\r\nc=IN IP4 203.0.113.1\r\nm=video 0 RTP/AVP 96\r\n");
}

#[test]
fn the_anchored_streams_rtcp_port_is_left_out_and_its_other_rtcp_lines_ride() {
    let sdp = "v=0\r\nc=IN IP4 192.0.2.10\r\nm=audio 49170 RTP/AVP 0\r\na=rtcp:53020\r\n\
               a=rtcp-mux\r\na=rtcp-fb:* nack\r\nm=audio 49180 RTP/AVP 0\r\na=rtcp:53030\r\n";
    assert_eq!(
        anchored(sdp),
        "v=0\r\nc=IN IP4 203.0.113.1\r\nm=audio 30000 RTP/AVP 0\r\n\
         a=rtcp-mux\r\na=rtcp-fb:* nack\r\nm=audio 0 RTP/AVP 0\r\na=rtcp:53030\r\n"
    );
}

#[test]
fn a_description_with_no_active_stream_states_none() {
    let sdp = "v=0\r\nc=IN IP4 192.0.2.10\r\nm=audio 0 RTP/AVP 0\r\n";
    assert_eq!(anchored_stream(sdp.as_bytes()), None);
    assert_eq!(anchored(sdp), "v=0\r\nc=IN IP4 203.0.113.1\r\nm=audio 0 RTP/AVP 0\r\n");
}

#[test]
fn a_named_address_is_stated_as_named_and_moved() {
    let sdp = "v=0\r\nc=IN IP4 media.example.com\r\nm=audio 49170 RTP/AVP 0\r\n";
    assert_eq!(
        anchored_stream(sdp.as_bytes()),
        stated(Some(StreamAddress::Named), SdpDirection::SendRecv)
    );
    assert_eq!(anchored(sdp), "v=0\r\nc=IN IP4 203.0.113.1\r\nm=audio 30000 RTP/AVP 0\r\n");
}

/// The fields of an `m=` line split as the reader splits them, on runs of
/// SP and HTAB: the rewritten line states each field once, apart by one SP.
#[test]
fn an_m_line_split_by_runs_of_whitespace_is_moved_whole() {
    let sdp = "v=0\r\nc=IN IP4 192.0.2.10\r\nm=audio  49170 RTP/AVP  0\r\nm=video\t51372\tRTP/AVP\t31\r\n";
    assert_eq!(anchored_stream(sdp.as_bytes()), at("192.0.2.10:49170"));
    assert_eq!(
        anchored(sdp),
        "v=0\r\nc=IN IP4 203.0.113.1\r\nm=audio 30000 RTP/AVP 0\r\nm=video 0 RTP/AVP 31\r\n"
    );
}

#[test]
fn an_m_line_with_no_transport_is_moved_whole() {
    let sdp = "v=0\r\nc=IN IP4 192.0.2.10\r\nm=audio 49170\r\n";
    assert_eq!(anchored(sdp), "v=0\r\nc=IN IP4 203.0.113.1\r\nm=audio 30000\r\n");
}

/// RFC 4566 §5 makes `s=` an octet string: a byte that is no UTF-8 rides,
/// and the rest of the description is anchored all the same.
#[test]
fn a_description_that_is_not_utf8_is_anchored_and_keeps_its_bytes() {
    let sdp = b"v=0\r\no=- 1 1 IN IP4 192.0.2.10\r\ns=Caf\xe9\r\nc=IN IP4 192.0.2.10\r\n\
                t=0 0\r\nm=audio 49170 RTP/AVP 0\r\n";
    assert_eq!(
        anchor_description(sdp, relay()),
        b"v=0\r\no=- 1 1 IN IP4 192.0.2.10\r\ns=Caf\xe9\r\nc=IN IP4 203.0.113.1\r\n\
          t=0 0\r\nm=audio 30000 RTP/AVP 0\r\n"
    );
    assert_eq!(anchored_stream(sdp), at("192.0.2.10:49170"));
}
