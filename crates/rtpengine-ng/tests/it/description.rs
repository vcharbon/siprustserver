//! The description the port writes: every static audio payload type of the
//! RTP/AVP profile listed (RFC 3551 §6), so the relay counts none of them
//! among its errors; the placeholder, a party's stream with and without its
//! RTCP address, IPv6, each direction; each one read back by `sip-message`.

use std::net::SocketAddr;

use rtpengine_ng::description::{self, Direction, Stream, PLACEHOLDER_PORT};
use sip_message::sdp_anchor::{anchored_stream, StreamAddress};

fn at(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

#[test]
fn the_placeholder_is_the_unspecified_address_on_port_9_listing_every_static_audio_type() {
    assert_eq!(
        description::placeholder(),
        "v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\ns=-\r\nc=IN IP4 0.0.0.0\r\nt=0 0\r\nm=audio 9 RTP/AVP 0 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18\r\n"
    );
    assert_eq!(PLACEHOLDER_PORT, 9);
    let read = anchored_stream(description::placeholder().as_bytes()).unwrap();
    assert_eq!(read.address, None);
}

#[test]
fn a_stream_without_its_rtcp_address_states_no_rtcp_line() {
    let stream = Stream { rtp: at("192.0.2.31:18000"), rtcp: None, direction: Direction::SendRecv };
    let sdp = description::of_stream(&stream);
    assert_eq!(
        sdp,
        "v=0\r\no=- 1 1 IN IP4 192.0.2.31\r\ns=-\r\nc=IN IP4 192.0.2.31\r\nt=0 0\r\n\
         m=audio 18000 RTP/AVP 0 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18\r\na=sendrecv\r\n"
    );
    let read = anchored_stream(sdp.as_bytes()).unwrap();
    assert_eq!(
        read.address,
        Some(StreamAddress::At { rtp: at("192.0.2.31:18000"), rtcp: Some(at("192.0.2.31:18001")) })
    );
}

#[test]
fn an_rtcp_address_states_its_port_and_its_ip_when_it_differs() {
    let same = Stream {
        rtp: at("192.0.2.31:18000"),
        rtcp: Some(at("192.0.2.31:18005")),
        direction: Direction::SendOnly,
    };
    let sdp = description::of_stream(&same);
    assert!(sdp.ends_with("m=audio 18000 RTP/AVP 0 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18\r\na=rtcp:18005\r\na=sendonly\r\n"), "{sdp}");
    let other = Stream { rtcp: Some(at("198.51.100.36:19011")), ..same };
    let sdp = description::of_stream(&other);
    assert!(sdp.contains("a=rtcp:19011 IN IP4 198.51.100.36\r\n"), "{sdp}");
    let read = anchored_stream(sdp.as_bytes()).unwrap();
    assert_eq!(
        read.address,
        Some(StreamAddress::At {
            rtp: at("192.0.2.31:18000"),
            rtcp: Some(at("198.51.100.36:19011"))
        })
    );
}

#[test]
fn an_ipv6_stream_states_ip6_and_each_direction_its_attribute() {
    let stream =
        Stream { rtp: at("[2001:db8::21]:18000"), rtcp: None, direction: Direction::Inactive };
    let sdp = description::of_stream(&stream);
    assert!(sdp.contains("c=IN IP6 2001:db8::21\r\n"), "{sdp}");
    assert!(sdp.ends_with("a=inactive\r\n"), "{sdp}");
    let recvonly = description::of_stream(&Stream { direction: Direction::RecvOnly, ..stream });
    assert!(recvonly.ends_with("a=recvonly\r\n"), "{recvonly}");
}
