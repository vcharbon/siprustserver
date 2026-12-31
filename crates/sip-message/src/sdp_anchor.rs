//! A session description anchored on a media relay: what its author states
//! of the stream the relay carries, and the description moved onto the relay.
//!
//! A relay that anchors a call's media receives each party's stream on an
//! address of its own, so the description a party receives names the relay's
//! address in place of the other party's ([`anchor_description`]), and the
//! relay is told where each author receives and in which direction its
//! stream flows ([`anchored_stream`]). One stream of a description is
//! anchored: its first audio stream on a port other than 0. The rewrite
//! works on octets (RFC 4566 §5): a line it does not rewrite rides as
//! written, whatever bytes it holds.

use std::net::{IpAddr, SocketAddr};

use crate::sdp_address::{connection_ip, multiplexes, rtcp_received_at};
use crate::sdp_connection::address_type;
use crate::sdp_doc::{extract_direction, media_line, parse_sdp_body, MediaLine, SdpDirection};

/// What an author states of its anchored stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AnchoredStream {
    /// Where it receives the stream; `None` at the unspecified address
    /// (`0.0.0.0` or `::`, a hold, RFC 3264 §8.4) or with no connection
    /// address.
    pub address: Option<StreamAddress>,
    /// The direction its attributes state, media-level over session-level,
    /// `sendrecv` where neither states one (RFC 3264 §6.1).
    pub direction: SdpDirection,
    /// Whether the stream states `a=rtcp-mux` (RFC 5761 §5.1.1): its author
    /// takes RTCP on its RTP address once the other party's description in
    /// the exchange states it too.
    pub rtcp_mux: bool,
}

/// Where an author says it receives the anchored stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamAddress {
    /// RTP at this IP literal and port, and RTCP at `rtcp` when it does not
    /// multiplex: the stream's own `a=rtcp` (RFC 3605 §2.1), else the port
    /// above RTP's (RFC 3550 §11), an `a=rtcp` on port 0 or at the
    /// unspecified address standing for none; `None` for an `a=rtcp`
    /// naming a domain, and on RTP port 65535 with no `a=rtcp` to use.
    At { rtp: SocketAddr, rtcp: Option<SocketAddr> },
    /// At an address that is no IP literal of its address type (a domain
    /// name, RFC 4566 §5.7), which the stack does not resolve.
    Named,
}

/// Whether `media` is the kind of stream a description anchors: an audio
/// stream on a port other than 0 (RFC 3264 §5.1). The first such stream of a
/// description is its anchored one.
pub(crate) fn is_anchored_stream(media: &MediaLine) -> bool {
    media.r#type.eq_ignore_ascii_case("audio") && is_active(media)
}

/// Whether `media` is on a port other than 0.
fn is_active(media: &MediaLine) -> bool {
    media.port.is_some_and(|port| port != 0)
}

/// What `sdp` states of its anchored stream: where it is received, by the
/// connection address that applies to it (its own `c=` line, else the
/// session's, RFC 4566 §5.7) and its `m=` port, and its direction. `None`
/// where it has no anchored stream.
pub fn anchored_stream(sdp: &[u8]) -> Option<AnchoredStream> {
    let doc = parse_sdp_body(sdp)?;
    let media = doc.media.iter().find(|m| is_anchored_stream(m))?;
    let port = u16::try_from(media.port?).ok()?;
    let direction = extract_direction(&doc, media);
    let c_line = media.c_line.as_deref().or(doc.c_line.as_deref());
    let address = c_line.and_then(|c_line| match connection_ip(c_line) {
        Some(ip) if ip.is_unspecified() => None,
        Some(ip) => Some(received_at(media, SocketAddr::new(ip, port))),
        None => Some(StreamAddress::Named),
    });
    Some(AnchoredStream { address, direction, rtcp_mux: multiplexes(media) })
}

/// The place of `sdp`'s anchored stream among its media lines, from 0: the
/// place a `P-Early-Media` direction of that stream takes (RFC 5009 §8).
/// `None` where it has no anchored stream.
pub fn anchored_media_line(sdp: &[u8]) -> Option<usize> {
    parse_sdp_body(sdp)?.media.iter().position(is_anchored_stream)
}

/// The stream `media` receives RTP of at `rtp`, with where it receives RTCP
/// when it does not multiplex ([`rtcp_received_at`]).
fn received_at(media: &MediaLine, rtp: SocketAddr) -> StreamAddress {
    StreamAddress::At { rtp, rtcp: rtcp_received_at(media, rtp) }
}

/// `sdp` with its anchored stream received at `at`:
///
/// - each `c=` line states `at`'s IP instead, `IN IP4` or `IN IP6` by its
///   family, but one stating the unspecified address (a hold), which stays;
/// - the anchored stream's `m=` line states `at`'s port, without a port
///   count, and its `a=rtcp` lines are left out, so its RTCP is on the port
///   above (RFC 3605 §2.1, RFC 3550 §11);
/// - every other `m=` line on a port other than 0 is on port 0, its stream
///   disabled in an offer and rejected in an answer (RFC 3264 §5.1, §6): the
///   relay carries one stream. The `m=` lines keep their count and order.
///
/// Every other line rides as written, its line ending included.
pub fn anchor_description(sdp: &[u8], at: SocketAddr) -> Vec<u8> {
    let mut out = Vec::with_capacity(sdp.len().saturating_add(16));
    let mut walk = Walk::Session;
    for line in sdp.split_inclusive(|byte| *byte == b'\n') {
        let content = line.strip_suffix(b"\n").unwrap_or(line);
        let content = content.strip_suffix(b"\r").unwrap_or(content);
        let ending = line.get(content.len()..).unwrap_or_default();
        let written = match content.strip_prefix(b"m=") {
            Some(value) => {
                let (written, next) = walk.media(value, at.port());
                walk = next;
                written
            }
            None => walk.line(content, at.ip()),
        };
        match written {
            Written::AsIs => out.extend_from_slice(line),
            Written::Left => {}
            Written::As(text) => {
                out.extend_from_slice(text.as_bytes());
                out.extend_from_slice(ending);
            }
        }
    }
    out
}

/// Where the line walk of a description stands, by its anchored stream.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Walk {
    /// Before the first `m=` line.
    Session,
    /// Inside a media block before the anchored stream's.
    Before,
    /// Inside the anchored stream's media block.
    Anchored,
    /// Inside a media block after the anchored stream's.
    After,
}

/// What [`anchor_description`] writes of one line.
enum Written {
    AsIs,
    Left,
    As(String),
}

impl Walk {
    /// Where the walk stands past the `m=` line `media`.
    pub(crate) fn past(self, media: &MediaLine) -> Self {
        let met = matches!(self, Walk::Anchored | Walk::After);
        match (met, is_anchored_stream(media)) {
            (false, true) => Walk::Anchored,
            (false, false) => Walk::Before,
            (true, _) => Walk::After,
        }
    }

    /// The `m=` line of `value` as it is written, and where the walk stands
    /// inside its block.
    fn media(self, value: &[u8], port: u16) -> (Written, Walk) {
        let media = media_line(&String::from_utf8_lossy(value));
        let next = self.past(&media);
        let written = match (next, is_active(&media)) {
            (Walk::Anchored, _) => Written::As(with_port(value, port)),
            (_, true) => Written::As(with_port(value, 0)),
            (_, false) => Written::AsIs,
        };
        (written, next)
    }

    /// A line other than `m=` as it is written.
    fn line(self, content: &[u8], ip: IpAddr) -> Written {
        if self == Walk::Anchored && content.starts_with(b"a=rtcp:") {
            return Written::Left;
        }
        let Some(value) = content.strip_prefix(b"c=") else { return Written::AsIs };
        let held = std::str::from_utf8(value)
            .ok()
            .and_then(connection_ip)
            .is_some_and(|stated| stated.is_unspecified());
        if held {
            Written::AsIs
        } else {
            Written::As(format!("c=IN {} {ip}", address_type(ip)))
        }
    }
}

/// The `m=` line of `value` with its port field `port`, any port count
/// dropped: its fields split on runs of SP and HTAB as the reader splits
/// them, each other one stated once, one SP apart.
fn with_port(value: &[u8], port: u16) -> String {
    let mut fields = value.split(|byte| crate::whitespace::is_wsp(*byte)).filter(|f| !f.is_empty());
    let kind = String::from_utf8_lossy(fields.next().unwrap_or_default());
    let head = format!("m={kind} {port}");
    let rest = fields.skip(1).map(String::from_utf8_lossy);
    std::iter::once(head.into()).chain(rest).collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
#[path = "sdp_anchor/tests.rs"]
mod tests;
