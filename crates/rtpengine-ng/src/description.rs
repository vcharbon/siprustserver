//! The session description a media port writes for the relay (RFC 8866): one
//! audio stream of [`PAYLOAD_TYPES`], at a party's address, or the
//! placeholder an opening states before any party is known, the unspecified
//! address on port 9; the opening's offer lists [`DYNAMIC_PAYLOAD_TYPES`] too.

use std::net::{IpAddr, SocketAddr};
use std::ops::RangeInclusive;

/// The port of the placeholder's stream.
pub const PLACEHOLDER_PORT: u16 = 9;

/// The payload types every description lists: each static audio type of the
/// RTP/AVP profile (RFC 3551 §6), mapped by the profile, so no `a=rtpmap`.
pub const PAYLOAD_TYPES: &str = "0 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18";

/// The dynamic payload numbers of the RTP/AVP profile (RFC 3551 §3). The
/// opening's offer lists each, the number alone: the relay counts a packet
/// of a type no offer of the call listed among the sender's errors, and
/// takes no type from an `answer` (rtpengine 26.3.1.5), so the far
/// addresses, each an `answer`, need no party's map.
pub const DYNAMIC_PAYLOAD_TYPES: RangeInclusive<u8> = 96..=127;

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
    pub(crate) fn attribute(self) -> &'static str {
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
    let mut sdp = head(ip, stream.rtp.port(), PAYLOAD_TYPES);
    sdp.push_str(&rtcp_line(stream));
    sdp.push_str(&format!("a={}\r\n", stream.direction.attribute()));
    sdp
}

/// The `a=rtcp` line of `stream`, empty with no RTCP address stated.
pub(crate) fn rtcp_line(stream: &Stream) -> String {
    match stream.rtcp {
        None => String::new(),
        Some(rtcp) if rtcp.ip() == stream.rtp.ip() => format!("a=rtcp:{}\r\n", rtcp.port()),
        Some(rtcp) => format!("a=rtcp:{} {}\r\n", rtcp.port(), connection(rtcp.ip())),
    }
}

/// The placeholder description of an opening: the unspecified IPv4 address,
/// port [`PLACEHOLDER_PORT`].
pub fn placeholder() -> String {
    head(IpAddr::from([0, 0, 0, 0]), PLACEHOLDER_PORT, PAYLOAD_TYPES)
}

/// The description of an opening's offer: the [`placeholder`] listing each
/// of [`DYNAMIC_PAYLOAD_TYPES`] after [`PAYLOAD_TYPES`], with no `a=rtpmap`.
pub fn opening_offer() -> String {
    head(IpAddr::from([0, 0, 0, 0]), PLACEHOLDER_PORT, &listing_dynamic())
}

/// [`PAYLOAD_TYPES`] and each of [`DYNAMIC_PAYLOAD_TYPES`] after them.
pub(crate) fn listing_dynamic() -> String {
    let dynamic: Vec<String> = DYNAMIC_PAYLOAD_TYPES.map(|number| number.to_string()).collect();
    format!("{PAYLOAD_TYPES} {}", dynamic.join(" "))
}

fn head(ip: IpAddr, port: u16, types: &str) -> String {
    let at = connection(ip);
    format!("v=0\r\no=- 1 1 {at}\r\ns=-\r\nc={at}\r\nt=0 0\r\nm=audio {port} RTP/AVP {types}\r\n")
}

pub(crate) fn connection(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(ip) => format!("IN IP4 {ip}"),
        IpAddr::V6(ip) => format!("IN IP6 {ip}"),
    }
}
