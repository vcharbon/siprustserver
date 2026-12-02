//! The session description a media port writes for the relay (RFC 8866): one
//! audio stream of [`PAYLOAD_TYPES`], at a party's address, or the
//! placeholder an opening states before any party is known, the unspecified
//! address on port 9.

use std::net::{IpAddr, SocketAddr};

/// The port of the placeholder's stream.
pub const PLACEHOLDER_PORT: u16 = 9;

/// The payload types every description lists: each static audio type of the
/// RTP/AVP profile (RFC 3551 §6), mapped by the profile, so no `a=rtpmap`.
/// The relay forwards a packet of a type no description lists, and counts it
/// among the receiving stream's errors (rtpengine 26.3.1.5); a dynamic type
/// (96 to 127) is such a type, its encoding unknown to the port.
pub const PAYLOAD_TYPES: &str = "0 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18";

/// Which way a party's stream flows, as the party states it (RFC 3264 §6.1).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Direction {
    #[default]
    SendRecv,
    SendOnly,
    RecvOnly,
    Inactive,
}

impl Direction {
    fn attribute(self) -> &'static str {
        match self {
            Direction::SendRecv => "sendrecv",
            Direction::SendOnly => "sendonly",
            Direction::RecvOnly => "recvonly",
            Direction::Inactive => "inactive",
        }
    }
}

/// A party's stream: where it receives RTP, where it receives RTCP (`None`:
/// the relay's choice, the RTP port plus one), and its direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stream {
    pub rtp: SocketAddr,
    pub rtcp: Option<SocketAddr>,
    pub direction: Direction,
}

/// The description of `stream`: an `a=rtcp` line when its RTCP address is
/// stated, naming the RTCP IP when it differs from the RTP one.
pub fn of_stream(stream: &Stream) -> String {
    let ip = stream.rtp.ip();
    let mut sdp = head(ip, stream.rtp.port());
    if let Some(rtcp) = stream.rtcp {
        if rtcp.ip() == ip {
            sdp.push_str(&format!("a=rtcp:{}\r\n", rtcp.port()));
        } else {
            sdp.push_str(&format!("a=rtcp:{} {}\r\n", rtcp.port(), connection(rtcp.ip())));
        }
    }
    sdp.push_str(&format!("a={}\r\n", stream.direction.attribute()));
    sdp
}

/// The placeholder description of an opening: the unspecified IPv4 address,
/// port [`PLACEHOLDER_PORT`].
pub fn placeholder() -> String {
    head(IpAddr::from([0, 0, 0, 0]), PLACEHOLDER_PORT)
}

fn head(ip: IpAddr, port: u16) -> String {
    let at = connection(ip);
    format!("v=0\r\no=- 1 1 {at}\r\ns=-\r\nc={at}\r\nt=0 0\r\nm=audio {port} RTP/AVP {PAYLOAD_TYPES}\r\n")
}

fn connection(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(ip) => format!("IN IP4 {ip}"),
        IpAddr::V6(ip) => format!("IN IP6 {ip}"),
    }
}
