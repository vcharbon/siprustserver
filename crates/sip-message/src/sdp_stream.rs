//! The first audio stream of a description, as a check of the media it
//! negotiates reads it: where its author receives RTP and RTCP, its
//! direction, and its payload types with their `rtpmap`s. Tooling only,
//! behind the `sniff` feature.

use std::net::SocketAddr;

use crate::sdp_address::connection_ip;
use crate::sdp_doc::{extract_direction, extract_rtpmaps, parse_sdp_body, MediaLine, SdpDirection};

/// What a description states of its first audio stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatedStream {
    /// Where its author receives RTP: the stream's connection address and
    /// port. `None` for a stream on port 0 (RFC 3264 §6), at the
    /// unspecified address (a hold, RFC 3264 §8.4), or at an address that
    /// is no IP literal.
    pub rtp: Option<SocketAddr>,
    /// Where its author receives RTCP: an `a=rtcp`'s port and address (RFC
    /// 3605 §2.1), the RTP address under `a=rtcp-mux` (RFC 5761 §5.1.1),
    /// else the port above the RTP one (RFC 3550 §11).
    pub rtcp: Option<SocketAddr>,
    pub direction: SdpDirection,
    /// The payload types of its `m=` line that are numbers of 0 to 127.
    pub payload_types: Vec<u8>,
    /// Each `a=rtpmap` of a listed payload type: its number, its encoding
    /// name and its clock rate.
    pub rtpmaps: Vec<(u8, String, u32)>,
}

/// The first audio stream `body` describes, or `None` where it is no
/// description or describes no audio stream.
pub fn first_audio_stream(body: &[u8]) -> Option<StatedStream> {
    let doc = parse_sdp_body(body)?;
    let media = doc.media.iter().find(|m| m.r#type.eq_ignore_ascii_case("audio"))?;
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
        rtp,
        rtcp: rtp.map(|at| rtcp_address(media, at)),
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

/// Where `media`, its RTP received at `rtp`, receives RTCP.
fn rtcp_address(media: &MediaLine, rtp: SocketAddr) -> SocketAddr {
    let attribute = |name: &str| {
        media.attributes.iter().find_map(|a| {
            let (key, value) = a.split_once(':').unwrap_or((a.as_str(), ""));
            let trim = crate::whitespace::trim;
            trim(key).eq_ignore_ascii_case(name).then(|| trim(value))
        })
    };
    if let Some(value) = attribute("rtcp") {
        let mut fields = crate::whitespace::split(value);
        if let Some(port) = fields.next().and_then(|p| p.parse::<u16>().ok()) {
            let rest: Vec<&str> = fields.collect();
            let ip = connection_ip(&rest.join(" ")).unwrap_or(rtp.ip());
            return SocketAddr::new(ip, port);
        }
    }
    if attribute("rtcp-mux").is_some() {
        return rtp;
    }
    SocketAddr::new(rtp.ip(), rtp.port().saturating_add(1))
}

#[cfg(test)]
#[path = "sdp_stream/tests.rs"]
mod tests;
