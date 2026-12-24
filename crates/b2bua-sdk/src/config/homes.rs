//! The node's local signalling addresses, each a home (ADR-0079): where a leg
//! lives, what it states of the node and where its messages leave from
//! (ADR-0080).

use std::net::IpAddr;
use std::str::FromStr;

use sip_message::header::{HostPort, UriRole, Via};
use sip_message::Transport;

use super::{B2buaConfig, Front};

/// One local signalling address of the node and its transport, named so a call record and a
/// routing decision state it on every node serving the call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Home {
    /// The name a leg's record and a route state the home by.
    pub name: String,
    /// The address every Via and Contact of a leg on a home beyond the first
    /// states, in its one canonical text.
    pub ip: HomeAddress,
    /// The port every Via and Contact of a leg on this home states.
    pub port: u16,
    /// The transport every message of a leg on this home uses.
    pub transport: Transport,
    /// The host the Contact of a leg on this home states, on the port of the
    /// home, where it is not [`ip`](Self::ip): the name of the certificate this
    /// side shows, which some peers route by, or the public address of a node
    /// behind a NAT. The Via states `ip` all the same.
    pub contact_host: Option<ContactHost>,
}

/// The host of a Contact: a domain name, or an IP address a peer reaches one node
/// at ([`HomeAddress`]), IPv6 without its brackets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContactHost(String);

impl ContactHost {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for ContactHost {
    type Err = String;

    /// Reads `text` as a URI's host (RFC 3261 §25.1), an IPv6 address in brackets.
    fn from_str(text: &str) -> Result<Self, String> {
        let host = HostPort::read_host(text, UriRole::Target)
            .map_err(|why| format!("{text:?} is no host of a Contact: {why}"))?;
        match host.as_str().parse::<IpAddr>() {
            Ok(ip) => Ok(Self(HomeAddress::try_from(ip)?.text)),
            Err(_) => Ok(Self(host.as_str().to_string())),
        }
    }
}

/// A home's IP address, read once: an IPv4 address, or an IPv6 address bare
/// or bracketed (RFC 3261 §25.1), an IPv4-mapped IPv6 address being the IPv4
/// one. It states one text whatever the spelling it was read from, and is
/// never a wildcard, a multicast or a broadcast address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HomeAddress {
    ip: IpAddr,
    text: String,
}

impl HomeAddress {
    /// The address, canonical: an IPv4-mapped IPv6 address is the IPv4 one.
    pub fn ip(&self) -> IpAddr {
        self.ip
    }

    /// The text a leg states of the address: the canonical address,
    /// unbracketed.
    pub fn as_str(&self) -> &str {
        &self.text
    }
}

impl FromStr for HomeAddress {
    type Err = String;

    /// Reads `text`; refused, naming why: a name, unbalanced brackets, an
    /// IPv4 address in brackets, and what [`TryFrom<IpAddr>`] refuses.
    fn from_str(text: &str) -> Result<Self, String> {
        let inner = match (text.strip_prefix('['), text.strip_suffix(']')) {
            (Some(opened), Some(_)) => opened.strip_suffix(']').unwrap_or(opened),
            (None, None) => text,
            _ => return Err(format!("{text:?} has unbalanced brackets")),
        };
        let Ok(ip) = inner.parse::<IpAddr>() else {
            return Err(format!("{text:?} states no IP address"));
        };
        if ip.is_ipv4() && inner.len() != text.len() {
            return Err(format!("{text:?} brackets an IPv4 address: brackets hold an IPv6 one"));
        }
        Self::try_from(ip)
    }
}

impl TryFrom<IpAddr> for HomeAddress {
    type Error = String;

    /// The home address `ip` is, canonical; refused, naming why: a wildcard,
    /// which names no one address, a multicast or a broadcast address, which
    /// no peer reaches one node at, in any spelling.
    fn try_from(ip: IpAddr) -> Result<Self, String> {
        let ip = ip.to_canonical();
        let broadcast = matches!(ip, IpAddr::V4(v4) if v4.is_broadcast());
        if ip.is_unspecified() {
            return Err(format!("{ip} is a wildcard: a home is the one address its legs state"));
        }
        if ip.is_multicast() || broadcast {
            return Err(format!("{ip} is a group address: a home is one node's own"));
        }
        Ok(Self { ip, text: ip.to_string() })
    }
}

impl std::fmt::Display for HomeAddress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

impl B2buaConfig {
    /// How many homes the node serves: [`Self::homes`]' count, one when it
    /// names none.
    pub fn home_count(&self) -> usize {
        self.homes.len().max(1)
    }

    /// The place among the node's homes of the home `name` names: the first
    /// for `None`, `None` for a name no home bears. The first home's name
    /// names the first.
    pub fn home_index(&self, name: Option<&str>) -> Option<u8> {
        let Some(name) = name else { return Some(0) };
        let index = self.homes.iter().position(|home| home.name == name)?;
        u8::try_from(index).ok()
    }

    /// The name a record states for a leg on the home at `index`: `None` for
    /// the first, so a node of one home writes no home; `None` too for an
    /// index past the node's homes, which [`Self::home_index`] never gives.
    pub fn home_name(&self, index: u8) -> Option<&str> {
        match index {
            0 => None,
            _ => self.homes.get(usize::from(index)).map(|home| home.name.as_str()),
        }
    }

    /// The `(ip, port)` a leg on the home `name` states in its Via and, alone,
    /// in its Contact ([`Self::home_contact_host`] may state another host there):
    /// the node's own address for the first home, named or
    /// not, and for a name no home bears, which no send leaves from
    /// ([`Self::home_index`]); a further home's canonical text.
    pub fn home_address(&self, name: Option<&str>) -> (&str, u16) {
        let further = self.home_index(name).filter(|index| *index > 0);
        match further.and_then(|index| self.homes.get(usize::from(index))) {
            Some(home) => (home.ip.as_str(), home.port),
            None => (&self.sip_local_ip, self.sip_local_port),
        }
    }

    /// The host a leg on the home `name` names states in its Contact on a node
    /// alone: the one that home states for it, else its address.
    pub fn home_contact_host(&self, name: Option<&str>) -> &str {
        let home = self.home_index(name).and_then(|index| self.homes.get(usize::from(index)));
        let stated = home.and_then(|home| home.contact_host.as_ref());
        stated.map_or(self.home_address(name).0, ContactHost::as_str)
    }

    /// The transport of the home `name` names: the first's for `None`, and for
    /// a name no home bears.
    pub fn home_transport(&self, name: Option<&str>) -> Transport {
        let further = self.home_index(name).filter(|index| *index > 0);
        let home = further.and_then(|index| self.homes.get(usize::from(index)));
        home.map_or(self.sip_transport, |home| home.transport)
    }

    /// Whether a leg on the home `name` names may dial a URI that is `secure`,
    /// a sips one. RFC 3261 §26.2.2 has it reached over TLS alone; a node with
    /// no home over TLS has nothing to keep, and dials it as any other.
    pub fn may_dial(&self, secure: bool, name: Option<&str>) -> bool {
        let over_tls = |transport: Transport| transport == Transport::Tls;
        let has_tls =
            over_tls(self.sip_transport) || self.homes.iter().any(|h| over_tls(h.transport));
        !secure || !has_tls || over_tls(self.home_transport(name))
    }

    /// The home over `transport` beside the one `beside` names: that one, else
    /// the first other at the same IP address; `None` when the node serves
    /// none there.
    pub fn home_over(&self, transport: Transport, beside: Option<&str>) -> Option<u8> {
        let index = self.home_index(beside)?;
        if self.home_transport(beside) == transport {
            return Some(index);
        }
        let ip = &self.homes.get(usize::from(index))?.ip;
        let place =
            self.homes.iter().position(|home| home.transport == transport && home.ip == *ip)?;
        u8::try_from(place).ok()
    }

    /// The place among the node's homes of the one `via` states: a top Via
    /// stating one was written by this node.
    pub fn home_stated_by(&self, via: &Via) -> Option<u8> {
        let (host, port) = via.host_port();
        self.home_at(host, port, Transport::of_via(via)?)
    }

    /// The place among the node's homes of the one at `(host, port)` over
    /// `transport`: the first for the node's own address in any spelling,
    /// `None` for an address no home has. A request whose top Via states it
    /// leaves from that home (RFC 3261 §18.1.1).
    pub fn home_at(&self, host: &str, port: u16, transport: Transport) -> Option<u8> {
        let own = port == self.sip_local_port && transport == self.sip_transport;
        if own && same_address(host, &self.sip_local_ip) {
            return Some(0);
        }
        let ip = address_of(host)?;
        let place = self.homes.iter().position(|home| {
            port == home.port && transport == home.transport && ip == home.ip.ip()
        });
        place.and_then(|place| u8::try_from(place).ok())
    }

    /// Each check [`Self::homes`] fails, `out` taking one line per finding:
    /// each home is named and has a port, the first is the node's own
    /// address, the names are unique, no two share address and transport, and homes
    /// beyond the first serve a node alone, never one behind the front proxy,
    /// whose Contact names the proxy. Each address is a [`HomeAddress`],
    /// read and refused where it was written.
    pub(super) fn check_homes(&self, out: &mut Vec<String>) {
        let Some(first) = self.homes.first() else { return };
        let own = (self.sip_local_ip.as_str(), self.sip_local_port);
        if first.port != own.1 || !same_address(first.ip.as_str(), own.0) {
            out.push(format!(
                "home {:?} at {}:{} is the first home, so it is the node's own address {}:{}",
                first.name, first.ip, first.port, self.sip_local_ip, self.sip_local_port
            ));
        }
        if first.transport != self.sip_transport {
            out.push(format!(
                "home {:?} over {} is the first home, so it is over the node's own transport {}",
                first.name, first.transport, self.sip_transport
            ));
        }
        for (index, home) in self.homes.iter().enumerate() {
            if home.name.is_empty() {
                out.push(format!("the home at {}:{} has an empty name", home.ip, home.port));
            }
            if home.port == 0 {
                out.push(format!("home {:?} at {} states port 0", home.name, home.ip));
            }
            let earlier = self.homes.iter().take(index);
            if let Some(twin) = earlier.clone().find(|other| other.name == home.name) {
                out.push(format!("home name {:?} names two homes", twin.name));
            }
            let at_home = |other: &&Home| {
                (other.port, &other.ip, other.transport) == (home.port, &home.ip, home.transport)
            };
            if let Some(twin) = earlier.clone().find(at_home) {
                out.push(format!(
                    "homes {:?} and {:?} share the address {}:{} over {}: a home is one local \
                     address",
                    twin.name, home.name, home.ip, home.port, home.transport
                ));
            }
        }
        let stated = self.homes.iter().any(|home| home.contact_host.is_some());
        if stated && self.front != Front::Standalone {
            out.push(
                "a home states a host for its Contacts behind the front proxy: they name the proxy"
                    .to_string(),
            );
        }
        if self.homes.len() > 256 {
            out.push(format!("{} homes: a node serves at most 256", self.homes.len()));
        }
        if self.homes.len() > 1 && self.front != Front::Standalone {
            out.push(
                "homes beyond the first behind the front proxy: every Contact names the proxy \
                 and every request reaches the node through it, so a leg cannot live on a home \
                 of its own"
                    .to_string(),
            );
        }
    }

    /// The homes' part of [`Self::validate`] alone: `Err` lists its findings,
    /// `; `-separated.
    pub fn validate_homes(&self) -> Result<(), String> {
        let mut out = Vec::new();
        self.check_homes(&mut out);
        if out.is_empty() {
            Ok(())
        } else {
            Err(out.join("; "))
        }
    }
}

/// The IP address a host read off a message states, canonical: an IPv6
/// reference with or without its brackets (RFC 3261 §25.1), an IPv4-mapped
/// one being the IPv4 address; `None` for a name.
fn address_of(host: &str) -> Option<IpAddr> {
    let bare = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
    bare.parse::<IpAddr>().ok().map(|ip| ip.to_canonical())
}

/// Whether the hosts `a` and `b` state one address: equal IP addresses
/// however written, else the same name, case aside.
fn same_address(a: &str, b: &str) -> bool {
    match (address_of(a), address_of(b)) {
        (Some(a), Some(b)) => a == b,
        _ => a.eq_ignore_ascii_case(b),
    }
}

#[cfg(test)]
#[path = "homes_tests.rs"]
mod tests;
