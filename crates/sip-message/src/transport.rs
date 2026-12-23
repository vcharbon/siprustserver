//! The transports a SIP element of this stack speaks, as a Via's sent-protocol
//! and a SIP URI's `transport` parameter name them (RFC 3261 §18, §19.1.1,
//! §20.42).

use std::str::FromStr;

use crate::header::Via;

/// A signalling transport. UDP is the one a sip URI means when it states none
/// (RFC 3261 §19.1.2).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum Transport {
    #[default]
    Udp,
    Tcp,
    Tls,
}

impl Transport {
    /// The transport `via` states; `None` for one this stack does not speak.
    pub fn of_via(via: &Via) -> Option<Self> {
        via.transport().parse().ok()
    }

    /// Its name in a Via's sent-protocol.
    pub fn in_via(self) -> &'static str {
        match self {
            Transport::Udp => "UDP",
            Transport::Tcp => "TCP",
            Transport::Tls => "TLS",
        }
    }

    /// The `transport` parameter a sip URI reached over it states, `None`
    /// where the URI means it unstated.
    pub fn in_uri(self) -> Option<&'static str> {
        match self {
            Transport::Udp => None,
            Transport::Tcp => Some("tcp"),
            Transport::Tls => Some("tls"),
        }
    }

    /// Whether its messages come on connections, whose peers send nothing
    /// twice hop by hop (RFC 3261 §17).
    pub fn is_reliable(self) -> bool {
        self != Transport::Udp
    }
}

impl std::fmt::Display for Transport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.in_via())
    }
}

/// A name of no transport this stack speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnknownTransport;

impl FromStr for Transport {
    type Err = UnknownTransport;

    /// Reads its name in any case (RFC 3261 §7.3.1, §19.1.4).
    fn from_str(name: &str) -> Result<Self, UnknownTransport> {
        [Transport::Udp, Transport::Tcp, Transport::Tls]
            .into_iter()
            .find(|transport| name.eq_ignore_ascii_case(transport.in_via()))
            .ok_or(UnknownTransport)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_transport_is_read_in_any_case_and_written_as_each_place_names_it() {
        for (name, transport, uri) in [
            ("udp", Transport::Udp, None),
            ("Tcp", Transport::Tcp, Some("tcp")),
            ("TLS", Transport::Tls, Some("tls")),
        ] {
            assert_eq!(name.parse(), Ok(transport));
            assert_eq!(transport.in_uri(), uri);
            let via = Via::over(transport, "192.0.2.1", 5060);
            assert_eq!(via.transport(), transport.in_via());
            assert_eq!(Transport::of_via(&via), Some(transport));
        }
        assert_eq!("SCTP".parse::<Transport>(), Err(UnknownTransport));
        assert_eq!("".parse::<Transport>(), Err(UnknownTransport));
    }
}
