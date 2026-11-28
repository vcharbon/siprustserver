use std::net::SocketAddr;

use super::{anchor_description, anchored_stream};

const RELAY: &str = "203.0.113.1:30000";

fn relay() -> SocketAddr {
    RELAY.parse().unwrap()
}

fn anchored(sdp: &str) -> String {
    String::from_utf8(anchor_description(sdp.as_bytes(), relay()).unwrap()).unwrap()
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
    assert_eq!(anchored_stream(offer.as_bytes()), Some("192.0.2.10:49170".parse().unwrap()));
}

#[test]
fn a_media_level_connection_line_overrides_the_sessions_and_both_move() {
    let sdp = "v=0\r\nc=IN IP4 192.0.2.10\r\nm=audio 49170 RTP/AVP 0\r\nc=IN IP4 192.0.2.11\r\n";
    assert_eq!(anchored_stream(sdp.as_bytes()), Some("192.0.2.11:49170".parse().unwrap()));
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
    assert_eq!(anchored_stream(sdp.as_bytes()), Some("[2001:db8::10]:49170".parse().unwrap()));
}

#[test]
fn a_second_active_stream_is_disabled_and_a_rejected_one_stays() {
    let sdp = "v=0\r\nc=IN IP4 192.0.2.10\r\nm=video 0 RTP/AVP 96\r\n\
               m=audio 49170/2 RTP/AVP 0\r\nm=video 51372 RTP/AVP 96\r\n";
    assert_eq!(
        anchored(sdp),
        "v=0\r\nc=IN IP4 203.0.113.1\r\nm=video 0 RTP/AVP 96\r\n\
         m=audio 30000 RTP/AVP 0\r\nm=video 0 RTP/AVP 96\r\n"
    );
    assert_eq!(anchored_stream(sdp.as_bytes()), Some("192.0.2.10:49170".parse().unwrap()));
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
fn an_address_that_is_no_literal_of_its_type_is_not_read_and_is_moved() {
    let sdp = "v=0\r\nc=IN IP4 media.example.com\r\nm=audio 49170 RTP/AVP 0\r\n";
    assert_eq!(anchored_stream(sdp.as_bytes()), None);
    assert_eq!(anchored(sdp), "v=0\r\nc=IN IP4 203.0.113.1\r\nm=audio 30000 RTP/AVP 0\r\n");
}

#[test]
fn a_body_that_is_not_utf8_is_not_anchored() {
    assert_eq!(anchor_description(b"v=0\r\nc=IN IP4 \xff\r\n", relay()), None);
}
