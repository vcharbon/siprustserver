//! A session description anchored on a media relay: where its author receives
//! the stream the relay carries, and the description moved onto the relay.
//!
//! A relay that anchors a call's media receives each party's stream on an
//! address of its own, so the description a party receives names the relay's
//! address in place of the other party's ([`anchor_description`]), and the
//! relay is told where each author receives ([`anchored_stream`]). One stream
//! of a description is anchored: its first active one.

use std::net::{IpAddr, SocketAddr};

use crate::sdp_doc::{media_line, parse_sdp_body};

/// Where `sdp` says its first active stream is received: the connection
/// address that applies to it (its own `c=` line, else the session's, RFC
/// 4566 §5.7) and its `m=` port. `None` where no stream is on a port other
/// than 0 (RFC 3264 §5.1), or that address is unspecified (`0.0.0.0` or `::`,
/// a hold, RFC 3264 §8.4) or no IP literal of its address type.
pub fn anchored_stream(sdp: &[u8]) -> Option<SocketAddr> {
    let doc = parse_sdp_body(sdp)?;
    let media = doc.media.iter().find(|m| m.port.is_some_and(|port| port != 0))?;
    let port = u16::try_from(media.port?).ok()?;
    let c_line = media.c_line.as_deref().or(doc.c_line.as_deref())?;
    let ip = connection_ip(c_line).filter(|ip| !ip.is_unspecified())?;
    Some(SocketAddr::new(ip, port))
}

/// `sdp` with its first active stream received at `at`:
///
/// - each `c=` line states `at`'s IP instead, `IN IP4` or `IN IP6` by its
///   family, but one stating the unspecified address (a hold), which stays;
/// - the first `m=` line on a port other than 0 states `at`'s port, without a
///   port count, and its `a=rtcp` lines are left out, so its RTCP is on the
///   port above (RFC 3605 §2.1, RFC 3550 §11);
/// - every later such `m=` line is on port 0, its stream disabled in an offer
///   and rejected in an answer (RFC 3264 §5.1, §6): the relay carries one.
///
/// Every other byte rides as written, line endings included. `None` where
/// `sdp` is not UTF-8.
pub fn anchor_description(sdp: &[u8], at: SocketAddr) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(sdp).ok()?;
    let mut out = String::with_capacity(text.len().saturating_add(16));
    let mut walk = Walk::Session;
    for line in text.split_inclusive('\n') {
        let content = line.trim_end_matches(['\r', '\n']);
        let ending = line.strip_prefix(content).unwrap_or_default();
        let written = match content.strip_prefix("m=") {
            Some(value) => {
                let (written, next) = walk.media(value, at.port());
                walk = next;
                Some(written)
            }
            None => walk.line(content, at.ip()),
        };
        if let Some(written) = written {
            out.push_str(&written);
            out.push_str(ending);
        }
    }
    Some(out.into_bytes())
}

/// Where [`anchor_description`]'s line walk stands.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Walk {
    /// Before the first `m=` line.
    Session,
    /// Inside the anchored stream's media block.
    Anchored,
    /// Inside another block, before the anchored stream was met.
    Before,
    /// Inside a block after the anchored stream's.
    After,
}

impl Walk {
    /// The `m=` line of `value` as it is written, and where the walk stands
    /// inside its block.
    fn media(self, value: &str, port: u16) -> (String, Walk) {
        let active = media_line(value).port.is_some_and(|stated| stated != 0);
        let met = matches!(self, Walk::Anchored | Walk::After);
        match (active, met) {
            (true, false) => (with_port(value, port), Walk::Anchored),
            (true, true) => (with_port(value, 0), Walk::After),
            (false, false) => (format!("m={value}"), Walk::Before),
            (false, true) => (format!("m={value}"), Walk::After),
        }
    }

    /// A line other than `m=` as it is written, `None` where it is left out.
    fn line(self, content: &str, ip: IpAddr) -> Option<String> {
        if self == Walk::Anchored && content.starts_with("a=rtcp:") {
            return None;
        }
        let held = content
            .strip_prefix("c=")
            .map(|value| connection_ip(value).is_some_and(|stated| stated.is_unspecified()));
        Some(match held {
            Some(false) => format!("c=IN {} {ip}", address_type(ip)),
            Some(true) | None => content.to_string(),
        })
    }
}

/// The `m=` line of `value` with its port field `port`: the media type, the
/// transport and the format list as written, any port count dropped. A value
/// the grammar does not fit rides as written.
fn with_port(value: &str, port: u16) -> String {
    let parts = value.split_once(' ').and_then(|(kind, tail)| Some((kind, tail.split_once(' ')?)));
    match parts {
        Some((kind, (_, rest))) => format!("m={kind} {port} {rest}"),
        None => format!("m={value}"),
    }
}

/// The IP a `c=` value `IN <addrtype> <address>` states, when it is an IP
/// literal of its address type.
fn connection_ip(value: &str) -> Option<IpAddr> {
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
fn address_type(ip: IpAddr) -> &'static str {
    match ip {
        IpAddr::V4(_) => "IP4",
        IpAddr::V6(_) => "IP6",
    }
}

#[cfg(test)]
#[path = "sdp_anchor/tests.rs"]
mod tests;
