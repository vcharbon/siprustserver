//! The description the port writes: every static audio payload type of the
//! RTP/AVP profile listed (RFC 3551 §6), and in the opening's offer every
//! dynamic number too (RFC 3551 §3), so the relay counts none of them among
//! its errors; the placeholder, a party's stream with and without its RTCP
//! address, IPv6, each direction; each one read back by `sip-message`.

use std::collections::BTreeSet;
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
fn the_opening_offer_is_the_placeholder_listing_every_dynamic_number_too_with_no_map() {
    let offer = description::opening_offer();
    assert_eq!(
        offer,
        "v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\ns=-\r\nc=IN IP4 0.0.0.0\r\nt=0 0\r\n\
         m=audio 9 RTP/AVP 0 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 96 97 98 99 100 101 102 \
         103 104 105 106 107 108 109 110 111 112 113 114 115 116 117 118 119 120 121 122 123 \
         124 125 126 127\r\n"
    );
    let doc = sip_message::parse_sdp_body(offer.as_bytes()).unwrap();
    let [media] = doc.media.as_slice() else { panic!("one stream: {offer}") };
    let numbers: Vec<u8> = media.formats.iter().map(|format| format.parse().unwrap()).collect();
    let distinct: BTreeSet<u8> = numbers.iter().copied().collect();
    assert_eq!(distinct.len(), numbers.len(), "a number listed twice: {numbers:?}");
    assert_eq!(numbers.len(), 49);
    assert!(numbers.iter().all(|number| *number <= 127), "{numbers:?}");
    let read = anchored_stream(offer.as_bytes()).unwrap();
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
