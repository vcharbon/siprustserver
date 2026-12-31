//! The connection address of a `c=` line (RFC 8866 §5.7): its types, and the
//! one a rejected stream states.

use std::net::IpAddr;

use crate::header::{HostPort, UriRole};

/// The `c=` address type of `ip` (RFC 4566 §5.7).
pub(crate) fn address_type(ip: IpAddr) -> &'static str {
    match ip {
        IpAddr::V4(_) => "IP4",
        IpAddr::V6(_) => "IP6",
    }
}

/// The longest address of a `c=` value: a domain name (RFC 1035 §2.3.4).
const LONGEST: usize = 253;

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
    text.len() <= LONGEST
        && scope.is_none_or(|s| s.split('/').all(is_number))
        && host.parse::<IpAddr>().map_or_else(|_| named(), |ip| address_type(ip) == kind)
}
