use std::net::SocketAddr;

use super::{anchor_description, anchored_stream, StreamAddress};

const RELAY: &str = "203.0.113.1:30000";

fn relay() -> SocketAddr {
    RELAY.parse().unwrap()
}

fn anchored(sdp: &str) -> String {
    String::from_utf8(anchor_description(sdp.as_bytes(), relay())).unwrap()
}

fn at(addr: &str) -> Option<StreamAddress> {
    Some(StreamAddress::At(addr.parse().unwrap()))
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
fn a_hold_keeps_its_unspecified_address_and_states_no_stream() {
    let hold = "v=0\r\nc=IN IP4 0.0.0.0\r\nm=audio 49170 RTP/AVP 0\r\na=sendonly\r\n";
    assert_eq!(
        anchored(hold),
        "v=0\r\nc=IN IP4 0.0.0.0\r\nm=audio 30000 RTP/AVP 0\r\na=sendonly\r\n"
    );
    assert_eq!(anchored_stream(hold.as_bytes()), None);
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
    assert_eq!(anchored_stream(sdp.as_bytes()), Some(StreamAddress::Named));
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
