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
    /// The transport the peers of a leg on this home use, which its Contact states:
    /// what carries its messages too, but behind the front proxy
    /// ([`B2buaConfig::home_carrier`]).
    pub transport: Transport,
    /// The host the Contact of a leg on this home states, on the port of the
    /// home, where it is not [`ip`](Self::ip): the name of the certificate this
    /// side shows, which some peers route by, or the public address of a node
    /// behind a NAT. The Via states `ip` all the same. Behind the front proxy, the
    /// host of the proxy's outside address whose legs live here.
    pub contact_host: Option<ContactHost>,
    /// The port the Contact of a leg on this home states, where it is not
    /// [`port`](Self::port): behind the front proxy, that of the same outside address.
    pub contact_port: Option<u16>,
    /// The realm of the homes that are one door to a peer: a request inside a dialog is
    /// taken on any home of the realm of its leg, from the leg's own peer all the same. The
    /// leg keeps its home, and what it states. `None`: the home is alone.
    pub realm: Option<String>,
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

    /// Whether the home `name` names is the one at `index`, or of its realm.
    pub fn is_of_the_realm(&self, name: Option<&str>, index: u8) -> bool {
        let Some(own) = self.home_index(name) else { return false };
        let realm = |index: u8| self.homes.get(usize::from(index))?.realm.as_ref();
        own == index || realm(own).is_some_and(|realm_of_own| Some(realm_of_own) == realm(index))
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
    /// in its Contact ([`Self::home_contact`] may state another there):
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

    /// The `(host, port)` a leg on the home `name` names states in its Contact: the
    /// one that home states for it, else, for the first home,
    /// [`contact_address`](Self::contact_address), and for a further one its address.
    pub fn home_contact(&self, name: Option<&str>) -> (&str, u16) {
        let index = self.home_index(name);
        let own = match index {
            Some(1..) => self.home_address(name),
            _ => self.contact_address(),
        };
        let Some(home) = index.and_then(|index| self.homes.get(usize::from(index))) else {
            return own;
        };
        let host = home.contact_host.as_ref().map_or(own.0, ContactHost::as_str);
        (host, home.contact_port.unwrap_or(own.1))
    }

    /// The transport the peers of the home `name` names use: the first's for `None`,
    /// and for a name no home bears.
    pub fn home_transport(&self, name: Option<&str>) -> Transport {
        let further = self.home_index(name).filter(|index| *index > 0);
        let home = further.and_then(|index| self.homes.get(usize::from(index)));
        home.map_or(self.sip_transport, |home| home.transport)
    }

    /// The transport that carries the messages of a leg on the home `name` names, which
    /// its Via states: its peers' own, but for a further home behind the front proxy
    /// TCP, the proxy's link, whatever the peers of its outside address use.
    pub fn home_carrier(&self, name: Option<&str>) -> Transport {
        self.home_index(name).map_or(self.sip_transport, |place| self.carrier_at(place))
    }

    /// [`home_carrier`](Self::home_carrier) of the home at `place`.
    pub fn carrier_at(&self, place: u8) -> Transport {
        let further = self.homes.get(usize::from(place)).filter(|_| place > 0);
        match further {
            None => self.sip_transport,
            Some(home) if self.front == Front::Standalone => home.transport,
            Some(_) => Transport::Tcp,
        }
    }

    /// Whether a leg on the home at `place` is with an authenticated peer of its own:
    /// over TLS, the first home behind the front proxy apart, whose every connection
    /// is with the proxy.
    pub fn knows_peers_at(&self, place: u8) -> bool {
        self.home_transport(self.home_name(place)) == Transport::Tls
            && (place > 0 || self.front == Front::Standalone)
    }

    /// Whether a leg dialled from the home at `place` states its peer: this node knows
    /// none by an address there, the front proxy being the one that connects.
    pub fn needs_a_named_peer_at(&self, place: u8) -> bool {
        self.front != Front::Standalone && self.knows_peers_at(place)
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

    /// Whether `via` states the address of the home `name` names.
    pub fn is_home_stated_by(&self, name: Option<&str>, via: &Via) -> bool {
        let (host, port) = via.host_port();
        let (own, own_port) = self.home_address(name);
        port == own_port
            && Transport::of_via(via) == Some(self.home_carrier(name))
            && same_address(host, own)
    }

    /// The place among the node's homes of the one `via` states, the first of those at
    /// its address: a top Via stating one was written by this node.
    pub fn home_stated_by(&self, via: &Via) -> Option<u8> {
        let (host, port) = via.host_port();
        self.home_at(host, port, Transport::of_via(via)?)
    }

    /// The place among the node's homes of the one at `(host, port)` that
    /// `transport` carries: the first for the node's own address in any spelling,
    /// `None` for an address no home has. A request whose top Via states it
    /// leaves from that home (RFC 3261 §18.1.1).
    pub fn home_at(&self, host: &str, port: u16, transport: Transport) -> Option<u8> {
        let own = port == self.sip_local_port && transport == self.sip_transport;
        if own && same_address(host, &self.sip_local_ip) {
            return Some(0);
        }
        let ip = address_of(host)?;
        let is_at = |(place, home): &(u8, &Home)| {
            port == home.port && transport == self.carrier_at(*place) && ip == home.ip.ip()
        };
        (0..=u8::MAX).zip(&self.homes).find(is_at).map(|(place, _)| place)
    }

    /// Each check [`Self::homes`] fails, `out` taking one line per finding:
    /// each home is named and has a port, the first is the node's own
    /// address, the names are unique, and no two of a node alone share address and
    /// transport. Behind the front proxy, see
    /// [`check_homes_behind_proxy`](Self::check_homes_behind_proxy). Each address is a
    /// [`HomeAddress`], read and refused where it was written.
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
            let is_of_its_realm = |other: &&Home| home.realm.is_some() && other.realm == home.realm;
            let mut of_its_realm = earlier.clone().filter(is_of_its_realm);
            if let Some(other) = of_its_realm.find(|other| other.transport != home.transport) {
                out.push(format!(
                    "homes {:?} and {:?} are of one realm over {} and {}: a leg keeps its transport",
                    other.name, home.name, other.transport, home.transport
                ));
            }
            let alone = self.front == Front::Standalone;
            if let Some(twin) = earlier.clone().find(at_home).filter(|_| alone) {
                out.push(format!(
                    "homes {:?} and {:?} share the address {}:{} over {}: a home is one local \
                     address",
                    twin.name, home.name, home.ip, home.port, home.transport
                ));
            }
        }
        if self.front != Front::Standalone {
            self.check_homes_behind_proxy(out);
        }
        if self.homes.len() > 256 {
            out.push(format!("{} homes: a node serves at most 256", self.homes.len()));
        }
    }

    /// Behind the front proxy every leg is reached at the proxy: the first home is the
    /// one its datagrams come to, and each further one stands for one outside address the
    /// proxy holds connections at, which it states for its Contacts and shares with no
    /// other. All may be at the one address the proxy's links come to.
    fn check_homes_behind_proxy(&self, out: &mut Vec<String>) {
        let states = |home: &Home| home.contact_host.is_some() || home.contact_port.is_some();
        if self.homes.first().is_some_and(states) {
            out.push(
                "the first home states an address for its Contacts behind the front proxy: they \
                 name the proxy's"
                    .to_string(),
            );
        }
        for (index, home) in self.homes.iter().enumerate().skip(1) {
            if !home.transport.is_reliable() {
                out.push(format!(
                    "home {:?} over {} is beyond the first behind the front proxy: datagrams come \
                     to the first",
                    home.name, home.transport
                ));
            }
            if home.contact_host.is_none() || home.contact_port.is_none() {
                out.push(format!(
                    "home {:?} behind the front proxy states no outside address for its Contacts: \
                     a host and a port",
                    home.name
                ));
                continue;
            }
            let outside =
                |home: &Home| (home.contact_host.clone(), home.contact_port, home.transport);
            let mut earlier = self.homes.iter().take(index).skip(1);
            if let Some(twin) = earlier.find(|other| outside(other) == outside(home)) {
                out.push(format!(
                    "homes {:?} and {:?} stand for one outside address of the front proxy",
                    twin.name, home.name
                ));
            }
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
