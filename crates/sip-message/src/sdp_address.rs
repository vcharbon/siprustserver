//! The IP a description's `c=` line states (RFC 4566 §5.7), for the readers
//! of where a stream is received.

use std::net::IpAddr;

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
