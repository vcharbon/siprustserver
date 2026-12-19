//! The session description a voice states (RFC 4566, RFC 3264): one audio
//! stream at the address its player is bound on, PCMU and telephone events
//! (RFC 4733 §7.1.1), and the stream's direction, stated always.

use std::net::{IpAddr, SocketAddr};

use media_harness::player::StreamConfig;
use sip_message::sdp_doc::SdpDirection;

/// The description of `agent`'s stream received at `at`, at session version
/// `version`, stating `direction`; its session id is the port it receives at.
pub(super) fn write(agent: &str, at: SocketAddr, version: u64, direction: SdpDirection) -> String {
    let family = match at.ip() {
        IpAddr::V4(_) => "IP4",
        IpAddr::V6(_) => "IP6",
    };
    let (ip, port) = (at.ip(), at.port());
    let event = StreamConfig::default().event_payload_number;
    let direction = direction.token();
    format!(
        "v=0\r\no={agent} {port} {version} IN {family} {ip}\r\ns=-\r\nc=IN {family} {ip}\r\n\
         t=0 0\r\nm=audio {port} RTP/AVP 0 {event}\r\na=rtpmap:0 PCMU/8000\r\n\
         a=rtpmap:{event} telephone-event/8000\r\na=fmtp:{event} 0-15\r\na={direction}\r\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_description_states_the_bound_address_the_formats_and_the_direction() {
        let at: SocketAddr = "127.0.0.1:16384".parse().unwrap();
        let written = write("alice", at, 2, SdpDirection::SendOnly);
        let stream = sip_message::sdp_stream::first_audio_stream(written.as_bytes()).unwrap();
        assert_eq!(stream.rtp, Some(at));
        assert_eq!(stream.direction, SdpDirection::SendOnly);
        assert_eq!(stream.payload_types, [0, 101]);
        assert!(written.starts_with("v=0\r\no=alice 16384 2 IN IP4 127.0.0.1\r\n"), "{written}");
        assert!(written.contains("a=rtpmap:101 telephone-event/8000\r\n"), "{written}");
    }
}
