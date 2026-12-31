//! The addresses a description states for a stream (RFC 4566 §5.7, RFC 3605
//! §2.1), for the readers of where a stream is received, and the one a
//! rejected stream states.

use std::net::{IpAddr, SocketAddr};

use crate::header::{HostPort, UriRole};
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

/// The `c=` address type of `ip` (RFC 4566 §5.7).
pub(crate) fn address_type(ip: IpAddr) -> &'static str {
    match ip {
        IpAddr::V4(_) => "IP4",
        IpAddr::V6(_) => "IP6",
    }
}

/// The longest address of a `c=` value: a domain name (RFC 1035 §2.3.4).
const ADDRESS_MAX: usize = 253;

/// The `c=` value a rejected stream states in place of `value`, an author's:
/// its network type, address type and address (RFC 8866 §5.7), or the
/// unspecified address of its family, IPv4 where it names none, when they are
/// not the three fields of a connection address of at most 253 characters. It
/// is short whatever `value` holds, so any number of rejected streams state it.
pub(crate) fn rejected_connection(value: &str) -> String {
    let mut fields = crate::whitespace::split(value);
    let (network, kind, address) = (fields.next(), fields.next(), fields.next());
    let (kind, unspecified) = match kind {
        Some("IP4") => ("IP4", "0.0.0.0"),
        Some("IP6") => ("IP6", "::"),
        _ => return "IN IP4 0.0.0.0".to_string(),
    };
    let stated = address.filter(|a| network == Some("IN") && is_connection_address(kind, a));
    format!("IN {kind} {}", stated.unwrap_or(unspecified))
}

/// Whether `text` is a connection address of the type `kind`: an IP literal of
/// that type or a domain name, a TTL and a number of addresses after it
/// (RFC 8866 §5.7).
fn is_connection_address(kind: &str, text: &str) -> bool {
    let (host, scope) = text.split_once('/').map_or((text, None), |(h, s)| (h, Some(s)));
    let is_number = |n: &str| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit());
    let named = || !host.starts_with('[') && HostPort::read_host(host, UriRole::Identity).is_ok();
    text.len() <= ADDRESS_MAX
        && scope.is_none_or(|s| s.split('/').all(is_number))
        && host.parse::<IpAddr>().map_or_else(|_| named(), |ip| address_type(ip) == kind)
}

/// The value of `media`'s first attribute named `name`, case-insensitive,
/// trimmed; an attribute with no value answers `""`.
pub(crate) fn attribute<'a>(media: &'a MediaLine, name: &str) -> Option<&'a str> {
    media.attributes.iter().find_map(|a| {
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
