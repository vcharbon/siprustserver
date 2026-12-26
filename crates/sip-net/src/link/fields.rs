//! The fields of an envelope's facts: numbers big-endian, texts and bytes behind
//! their length. A reader never takes more than it was given, and says so.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};

use sip_message::Transport;

use super::envelope::BadEnvelope;

/// Writes facts.
#[derive(Debug, Default)]
pub(super) struct Writer(pub Vec<u8>);

impl Writer {
    pub fn byte(&mut self, value: u8) {
        self.0.push(value);
    }

    pub fn flag(&mut self, value: bool) {
        self.byte(u8::from(value));
    }

    /// `value` behind its length; refused past 65,535 bytes.
    pub fn bytes(&mut self, value: &[u8]) -> Result<(), BadEnvelope> {
        self.count(value.len())?;
        self.0.extend_from_slice(value);
        Ok(())
    }

    /// How many items follow; refused past 65,535.
    pub fn count(&mut self, items: usize) -> Result<(), BadEnvelope> {
        let items = u16::try_from(items).map_err(|_| BadEnvelope::TooLong)?;
        self.0.extend_from_slice(&items.to_be_bytes());
        Ok(())
    }

    pub fn address(&mut self, at: SocketAddr) {
        match at.ip() {
            IpAddr::V4(ip) => {
                self.byte(4);
                self.0.extend_from_slice(&ip.octets());
            }
            IpAddr::V6(ip) => {
                self.byte(6);
                self.0.extend_from_slice(&ip.octets());
                let scope = if let SocketAddr::V6(at) = at { at.scope_id() } else { 0 };
                self.0.extend_from_slice(&scope.to_be_bytes());
            }
        }
        self.0.extend_from_slice(&at.port().to_be_bytes());
    }

    pub fn transport(&mut self, transport: Transport) {
        self.byte(match transport {
            Transport::Udp => 0,
            Transport::Tcp => 1,
            Transport::Tls => 2,
        });
    }
}

/// Reads facts to their last byte.
#[derive(Debug)]
pub(super) struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    pub fn new(facts: &'a [u8]) -> Self {
        Self(facts)
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], BadEnvelope> {
        let (taken, rest) = self.0.split_at_checked(len).ok_or(BadEnvelope::Facts)?;
        self.0 = rest;
        Ok(taken)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], BadEnvelope> {
        self.take(N)?.try_into().map_err(|_| BadEnvelope::Facts)
    }

    pub fn byte(&mut self) -> Result<u8, BadEnvelope> {
        self.array().map(|[byte]| byte)
    }

    pub fn flag(&mut self) -> Result<bool, BadEnvelope> {
        match self.byte()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(BadEnvelope::Facts),
        }
    }

    pub fn count(&mut self) -> Result<usize, BadEnvelope> {
        self.array().map(|count| usize::from(u16::from_be_bytes(count)))
    }

    pub fn bytes(&mut self) -> Result<&'a [u8], BadEnvelope> {
        let len = self.count()?;
        self.take(len)
    }

    pub fn text(&mut self) -> Result<&'a str, BadEnvelope> {
        std::str::from_utf8(self.bytes()?).map_err(|_| BadEnvelope::Facts)
    }

    pub fn fixed<const N: usize>(&mut self) -> Result<[u8; N], BadEnvelope> {
        self.array()
    }

    pub fn address(&mut self) -> Result<SocketAddr, BadEnvelope> {
        match self.byte()? {
            4 => {
                let ip = Ipv4Addr::from(self.array::<4>()?);
                Ok(SocketAddr::from((ip, self.port()?)))
            }
            6 => {
                let ip = Ipv6Addr::from(self.array::<16>()?);
                let scope = u32::from_be_bytes(self.array()?);
                Ok(SocketAddr::V6(SocketAddrV6::new(ip, self.port()?, 0, scope)))
            }
            _ => Err(BadEnvelope::Facts),
        }
    }

    fn port(&mut self) -> Result<u16, BadEnvelope> {
        self.array().map(u16::from_be_bytes)
    }

    pub fn transport(&mut self) -> Result<Transport, BadEnvelope> {
        match self.byte()? {
            0 => Ok(Transport::Udp),
            1 => Ok(Transport::Tcp),
            2 => Ok(Transport::Tls),
            _ => Err(BadEnvelope::Facts),
        }
    }

    /// Refused where a byte is left: both ends write the same facts.
    pub fn end(self) -> Result<(), BadEnvelope> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(BadEnvelope::Facts)
        }
    }
}
