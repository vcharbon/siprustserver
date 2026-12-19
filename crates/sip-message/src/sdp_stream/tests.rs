use std::net::SocketAddr;

use super::*;

fn at(text: &str) -> Option<SocketAddr> {
    Some(text.parse().unwrap())
}

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\n\
                     t=0 0\r\nm=audio 49170 RTP/AVP 0 8 101\r\na=rtpmap:101 telephone-event/8000\r\n\
                     a=sendonly\r\n";

#[test]
fn an_offer_states_its_address_rtcp_above_its_direction_and_formats() {
    let stream = first_audio_stream(OFFER.as_bytes()).unwrap();
    assert_eq!(stream.rtp, at("192.0.2.10:49170"));
    assert_eq!(stream.rtcp, at("192.0.2.10:49171"));
    assert_eq!(stream.direction, SdpDirection::SendOnly);
    assert_eq!(stream.payload_types, [0, 8, 101]);
    assert_eq!(stream.rtpmaps, [(101, "telephone-event".to_string(), 8000)]);
}

/// The stream's RTCP address is the anchor's reading of it: `a=rtcp` moves
/// it, a domain states none, and `a=rtcp-mux` is told apart, since
/// multiplexing holds only once both descriptions state it (RFC 5761
/// §5.1.1).
#[test]
fn an_rtcp_attribute_moves_rtcp_and_rtcp_mux_is_told_apart() {
    let with = |line: &str| OFFER.replace("a=sendonly\r\n", line);
    let elsewhere = first_audio_stream(with("a=rtcp:53020 IN IP4 198.51.100.7\r\n").as_bytes());
    assert_eq!(elsewhere.unwrap().rtcp, at("198.51.100.7:53020"));
    let port_only = first_audio_stream(with("a=rtcp:53020\r\n").as_bytes());
    assert_eq!(port_only.unwrap().rtcp, at("192.0.2.10:53020"));
    let named = first_audio_stream(with("a=rtcp:53020 IN IP4 rtcp.example.com\r\n").as_bytes());
    assert_eq!(named.unwrap().rtcp, None, "a domain states no address a datagram can reach");
    let muxed = first_audio_stream(with("a=rtcp-mux\r\n").as_bytes()).unwrap();
    assert_eq!((muxed.rtcp, muxed.rtcp_mux), (at("192.0.2.10:49171"), true));
    assert!(!first_audio_stream(OFFER.as_bytes()).unwrap().rtcp_mux);
}

#[test]
fn a_held_or_rejected_stream_states_no_address() {
    let held = OFFER.replace("c=IN IP4 192.0.2.10", "c=IN IP4 0.0.0.0");
    assert_eq!(first_audio_stream(held.as_bytes()).unwrap().rtp, None);
    let rejected = OFFER.replace("m=audio 49170", "m=audio 0");
    let stream = first_audio_stream(rejected.as_bytes()).unwrap();
    assert_eq!((stream.rtp, stream.rtcp), (None, None));
}

/// A stream on port 0 is refused (RFC 3264 §6); a held one, at the
/// unspecified address, states no address and is not.
#[test]
fn a_stream_on_port_0_states_it_is_refused() {
    let refused = OFFER.replace("m=audio 49170", "m=audio 0");
    assert!(first_audio_stream(refused.as_bytes()).unwrap().refused);
    let held = OFFER.replace("c=IN IP4 192.0.2.10", "c=IN IP4 0.0.0.0");
    assert!(!first_audio_stream(held.as_bytes()).unwrap().refused);
    assert!(!first_audio_stream(OFFER.as_bytes()).unwrap().refused);
}

#[test]
fn the_stream_states_its_place_among_the_media_lines() {
    assert_eq!(first_audio_stream(OFFER.as_bytes()).unwrap().media_line, 0);
    let video_first = OFFER.replace("m=audio", "m=video 5010 RTP/AVP 96\r\nm=audio");
    let stream = first_audio_stream(video_first.as_bytes()).unwrap();
    assert_eq!((stream.media_line, stream.rtp), (1, at("192.0.2.10:49170")));
}

/// An answer's streams are its offer's by position (RFC 3264 §6): the first
/// audio line is the one read, refused on port 0, never the next one with a
/// port, which answers another offered stream.
#[test]
fn the_first_audio_line_is_read_on_port_0_too() {
    let refused_first = OFFER.replace("m=audio", "m=audio 0 RTP/AVP 0\r\nm=audio");
    let stream = first_audio_stream(refused_first.as_bytes()).unwrap();
    assert_eq!((stream.media_line, stream.rtp, stream.payload_types), (0, None, vec![0]));
    assert!(stream.refused);
}

#[test]
fn a_body_with_no_audio_stream_states_none() {
    let video = OFFER.replace("m=audio", "m=video");
    assert_eq!(first_audio_stream(video.as_bytes()), None);
    assert_eq!(first_audio_stream(b"not a description"), None);
}
