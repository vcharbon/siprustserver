//! The addresses a description states for a stream (RFC 4566 §5.7, RFC 3605
//! §2.1), for the readers of where a stream is received.

use std::net::{IpAddr, SocketAddr};

use crate::sdp_connection::address_type;
use crate::sdp_doc::MediaLine;

/// The IP a `c=` value `IN <addrtype> <address>` states, when it is an IP
/// literal of its address type.
pub(crate) fn connection_ip(value: &str) -> Option<IpAddr> {
    let mut fields = crate::whitespace::split(value);
    let (Some("IN"), Some(kind), Some(address), None) =
        (fields.next(), fields.next(), fields.next(), fields.next())
    else {
        return None;
    };
    let ip: IpAddr = address.parse().ok()?;
    (kind == address_type(ip)).then_some(ip)
}

/// The value of `media`'s first attribute named `name`, case-insensitive,
/// trimmed; an attribute with no value answers `""`.
pub(crate) fn attribute<'a>(media: &'a MediaLine, name: &str) -> Option<&'a str> {
    attributes_of(&media.attributes, name).next()
}

/// The value of each of `attributes` named `name`, in order, as [`attribute`]
/// reads one.
pub(crate) fn attributes_of<'a, 'n>(
    attributes: &'a [String],
    name: &'n str,
) -> impl Iterator<Item = &'a str> + use<'a, 'n> {
    attributes.iter().filter_map(move |a| {
        let (key, value) = a.split_once(':').unwrap_or((a.as_str(), ""));
        let trim = crate::whitespace::trim;
        trim(key).eq_ignore_ascii_case(name).then(|| trim(value))
    })
}

/// Where `media`, its RTP received at `rtp`, receives RTCP when RTP and
/// RTCP are not multiplexed, the one reading every reader of a stream's
/// RTCP takes:
///
/// - its `a=rtcp` (RFC 3605 §2.1): the attribute's port, at the address it
///   states, an IP literal of its address type, or at `rtp`'s IP where it
///   states none; one naming a domain (RFC 4566 §5.7), which the stack does
///   not resolve, gives `None`: no address a datagram can be sent to;
/// - else the port above RTP's (RFC 3550 §11), `None` above port 65535.
///
/// An `a=rtcp` with no port number, on port 0 or at the unspecified address
/// (an ICE placeholder) stands for none, and RTCP is on the port above.
/// Whether the party multiplexes RTCP on its RTP port is [`multiplexes`].
pub(crate) fn rtcp_received_at(media: &MediaLine, rtp: SocketAddr) -> Option<SocketAddr> {
    let above = || rtp.port().checked_add(1).map(|port| SocketAddr::new(rtp.ip(), port));
    match stated_rtcp(media, rtp) {
        Some(StatedRtcp::At(at)) if !at.ip().is_unspecified() && at.port() != 0 => Some(at),
        Some(StatedRtcp::Named) => None,
        Some(StatedRtcp::At(_)) | None => above(),
    }
}

/// Whether `media` states `a=rtcp-mux`: its author can take RTCP on its RTP
/// port (RFC 5761 §5.1.1). It multiplexes only once the other party's
/// description in the exchange states it too.
pub(crate) fn multiplexes(media: &MediaLine) -> bool {
    attribute(media, "rtcp-mux").is_some()
}

/// What an `a=rtcp` states of where its author receives RTCP.
enum StatedRtcp {
    At(SocketAddr),
    Named,
}

/// What `media`'s `a=rtcp` states (RFC 3605 §2.1): its port at the IP
/// literal it states, or at `rtp`'s IP where it states none, or a domain.
/// `None` where `media` has no `a=rtcp` with a port number.
fn stated_rtcp(media: &MediaLine, rtp: SocketAddr) -> Option<StatedRtcp> {
    let mut fields = crate::whitespace::split(attribute(media, "rtcp")?);
    let port = fields.next()?.parse::<u16>().ok()?;
    let rest: Vec<&str> = fields.collect();
    if rest.is_empty() {
        return Some(StatedRtcp::At(SocketAddr::new(rtp.ip(), port)));
    }
    Some(match connection_ip(&rest.join(" ")) {
        Some(ip) => StatedRtcp::At(SocketAddr::new(ip, port)),
        None => StatedRtcp::Named,
    })
}
