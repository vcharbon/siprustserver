//! The audio stream of a description a check of the media it negotiates
//! reads, its first on a port other than 0 (a stream on port 0 is refused,
//! RFC 3264 §6): where its author receives RTP and RTCP, its direction, and
//! its payload types with their `rtpmap`s. Tooling only, behind the `sniff`
//! feature.

use std::net::SocketAddr;

use crate::sdp_address::{connection_ip, multiplexes, rtcp_received_at};
use crate::sdp_doc::{extract_direction, extract_rtpmaps, parse_sdp_body, MediaLine, SdpDirection};

/// What a description states of its first audio stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatedStream {
    /// Its place among the description's media lines, from 0: the place a
    /// `P-Early-Media` direction of the stream takes (RFC 5009 §8).
    pub media_line: usize,
    /// Where its author receives RTP: the stream's connection address and
    /// port. `None` for a stream on port 0 (RFC 3264 §6), at the
    /// unspecified address (a hold, RFC 3264 §8.4), or at an address that
    /// is no IP literal.
    pub rtp: Option<SocketAddr>,
    /// Where its author receives RTCP when it does not multiplex: an
    /// `a=rtcp`'s port and address (RFC 3605 §2.1), else the port above the
    /// RTP one (RFC 3550 §11); `None` with no RTP address, for an `a=rtcp`
    /// naming a domain, and above port 65535.
    pub rtcp: Option<SocketAddr>,
    /// Whether it states `a=rtcp-mux` (RFC 5761 §5.1.1): it takes RTCP on
    /// its RTP address once the other party's description states it too.
    pub rtcp_mux: bool,
    pub direction: SdpDirection,
    /// The payload types of its `m=` line that are numbers of 0 to 127.
    pub payload_types: Vec<u8>,
    /// Each `a=rtpmap` of a listed payload type: its number, its encoding
    /// name and its clock rate.
    pub rtpmaps: Vec<(u8, String, u32)>,
}

/// The first audio stream `body` describes on a port other than 0, else,
/// every one refused (RFC 3264 §6), its first audio stream; `None` where it
/// is no description or describes no audio stream.
pub fn first_audio_stream(body: &[u8]) -> Option<StatedStream> {
    let doc = parse_sdp_body(body)?;
    let audio = |(_, m): &(usize, &MediaLine)| m.r#type.eq_ignore_ascii_case("audio");
    let with_a_port =
        |line: &(usize, &MediaLine)| audio(line) && line.1.port.is_some_and(|port| port != 0);
    let mut lines = doc.media.iter().enumerate();
    let (media_line, media) = lines.clone().find(with_a_port).or_else(|| lines.find(audio))?;
    let rtp = rtp_address(media, doc.c_line.as_deref());
    let payload_types: Vec<u8> =
        media.formats.iter().filter_map(|f| f.parse::<u8>().ok()).filter(|pt| *pt <= 127).collect();
    let rtpmaps = extract_rtpmaps(media)
        .into_iter()
        .filter_map(|(pt, encoding)| {
            let pt = pt.parse::<u8>().ok().filter(|pt| payload_types.contains(pt))?;
            let mut fields = encoding.split('/');
            let name = fields.next()?.to_string();
            let rate = fields.next()?.parse::<u32>().ok()?;
            Some((pt, name, rate))
        })
        .collect();
    Some(StatedStream {
        media_line,
        rtp,
        rtcp: rtp.and_then(|at| rtcp_received_at(media, at)),
        rtcp_mux: multiplexes(media),
        direction: extract_direction(&doc, media),
        payload_types,
        rtpmaps,
    })
}

/// The address `media` is received at, by its own `c=` line or the
/// session's `session_c`.
fn rtp_address(media: &MediaLine, session_c: Option<&str>) -> Option<SocketAddr> {
    let port = u16::try_from(media.port?).ok().filter(|port| *port != 0)?;
    let ip = connection_ip(media.c_line.as_deref().or(session_c)?)?;
    (!ip.is_unspecified()).then_some(SocketAddr::new(ip, port))
}

#[cfg(test)]
#[path = "sdp_stream/tests.rs"]
mod tests;
