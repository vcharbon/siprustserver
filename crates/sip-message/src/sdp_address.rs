//! The addresses a description states for a stream (RFC 4566 §5.7, RFC 3605
//! §2.1), for the readers of where a stream is received.

use std::net::{IpAddr, SocketAddr};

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

/// The value of `media`'s first attribute named `name`, case-insensitive,
/// trimmed; an attribute with no value answers `""`.
pub(crate) fn attribute<'a>(media: &'a MediaLine, name: &str) -> Option<&'a str> {
    media.attributes.iter().find_map(|a| {
        let (key, value) = a.split_once(':').unwrap_or((a.as_str(), ""));
        let trim = crate::whitespace::trim;
        trim(key).eq_ignore_ascii_case(name).then(|| trim(value))
    })
}

/// Where `media`'s `a=rtcp` says its author receives RTCP (RFC 3605 §2.1):
/// the attribute's port, at the address it states, an IP literal of its
/// address type, or at `rtp`'s IP where it states none. `None` where
/// `media` has no `a=rtcp` with a port, or its address is no such literal
/// (a domain): no address the description states.
pub(crate) fn stated_rtcp(media: &MediaLine, rtp: SocketAddr) -> Option<SocketAddr> {
    let mut fields = crate::whitespace::split(attribute(media, "rtcp")?);
    let port = fields.next()?.parse::<u16>().ok()?;
    let rest: Vec<&str> = fields.collect();
    let ip = match rest.is_empty() {
        true => rtp.ip(),
        false => connection_ip(&rest.join(" "))?,
    };
    Some(SocketAddr::new(ip, port))
}
