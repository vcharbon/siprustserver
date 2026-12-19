//! [`HostPort`] — the one host-and-optional-port shape.

use crate::sip_str::SipStr;

use super::super::wire::Wire;
use super::UriRole;

/// A host with an optional explicit port. An IPv6 literal is held WITHOUT its
/// brackets; [`render`](Self::render) puts them back. A value held
/// [`whole`](Self::whole) renders as written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostPort {
    host: SipStr,
    port: Option<u16>,
    whole: bool,
}

impl HostPort {
    /// The port a peer reaches when the URI names none (RFC 3261 §19.1.2).
    pub const DEFAULT_PORT: u16 = 5060;

    pub fn new(host: impl Into<SipStr>, port: Option<u16>) -> Self {
        Self { host: host.into(), port, whole: false }
    }

    /// Reads `text` whole as an RFC 3261 §25.1 `hostport`, its host a URI's
    /// target host: an IPv6 literal only bracketed, held without its
    /// brackets; a port from 1 to 65535 when written. `Err` names the
    /// refusal: an empty or malformed host, an unbracketed IPv6 address, a
    /// port out of range, a byte after the port.
    pub fn parse(text: &str) -> Result<Self, String> {
        super::read::read_whole_hostport(text)
    }

    /// Reads `text` whole as a URI's `host` (RFC 3261 §25.1) in `role`: an
    /// IPv6 literal only bracketed, held without its brackets. `Err` names
    /// the refusal: an empty or malformed host, an unbracketed IPv6 address,
    /// a port or any byte after the host.
    pub fn read_host(text: &str, role: UriRole) -> Result<SipStr, String> {
        super::read::read_whole_host(text, role)
    }

    /// Reads `text` whole as a URI's `port`, 1 to 65535. `Err` names the
    /// refusal: empty, a byte that is no digit, out of range.
    pub fn read_port(text: &str) -> Result<u16, String> {
        super::read::port_value(text)
    }

    /// Text no host reader accepts, held whole as the host, with no port: it
    /// renders as written, never bracketed.
    pub fn whole(text: impl Into<SipStr>) -> Self {
        Self { host: text.into(), port: None, whole: true }
    }

    pub fn host(&self) -> &str {
        self.host.as_str()
    }

    /// The port as written — `None` when the URI relies on the default.
    pub fn port(&self) -> Option<u16> {
        self.port
    }

    /// The port to send to.
    pub fn port_or_default(&self) -> u16 {
        self.port.unwrap_or(Self::DEFAULT_PORT)
    }

    /// Host and effective port — what a transport wants.
    pub fn pair(&self) -> (&str, u16) {
        (self.host(), self.port_or_default())
    }

    pub fn with_port(mut self, port: u16) -> Self {
        self.port = Some(port);
        self
    }

    pub fn render(&self, out: &mut Wire) {
        let ipv6 = !self.whole && self.host.contains(':');
        if ipv6 {
            out.byte(b'[');
        }
        out.str(self.host.as_str());
        if ipv6 {
            out.byte(b']');
        }
        if let Some(port) = self.port {
            out.byte(b':');
            out.num(port as u64);
        }
    }
}
