//! What a message on the link of a front proxy and a worker states of the connection it
//! came on or is for: one [`X-Siprust-Outside`](sip_message::outside) header, which the
//! reader takes off.
//!
//! ```text
//! X-Siprust-Outside: tls/198.51.100.1:5061;peer=carrier.example.com;from=203.0.113.9:40312;reached=198.51.100.1:5061;tls=1.3
//! X-Siprust-Outside: tls/198.51.100.1:5061;peer=carrier.example.com;at=203.0.113.9:5061;or=198.51.100.2:5061
//! X-Siprust-Outside: tcp/198.51.100.1:5060;zone=core
//! X-Siprust-Outside: tls/198.51.100.1:5061;unreached=yes
//! X-Siprust-Outside: tls/198.51.100.1:5061;leaving=yes
//! X-Siprust-Outside: tls/198.51.100.1:5061;held=40
//! X-Siprust-Outside: tls/198.51.100.1:5061;handed=203.0.113.9:5061;for=carrier.example.com
//! ```
//!
//! The first is towards the worker, the second towards the proxy. The third is towards the worker
//! for a peer over TCP whose trust zone the host gives. The fourth is on the proxy's own answer to
//! a request of the worker that reached nobody. The next two are on an OPTIONS of the link itself
//! and on its answer ([`OfTheLink`]). The last is on a message one proxy could not send, on its way
//! to another by the worker ([`Handed`]). The certificate of `peer` adds `sha256`, `serial` and
//! `issuer`, in hexadecimal digits, and an `authority` and a `name` for each of its own. A
//! parameter of another name is not read.

use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use sip_message::outside::{self, NotCarried};
use sip_message::{Bytes, Transport};

use crate::stream::{Ends, PeerCertificate, PeerIdentity, PeerName, TlsVersion, TrustZone};
use crate::types::{Handed, PeerAt};

const PEER: &str = "peer";
const FROM: &str = "from";
const REACHED: &str = "reached";
const TLS: &str = "tls";
const AT: &str = "at";
const OR: &str = "or";
const FINGERPRINT: &str = "sha256";
const SERIAL: &str = "serial";
const ISSUER: &str = "issuer";
const AUTHORITY: &str = "authority";
const NAME: &str = "name";
const UNREACHED: &str = "unreached";
const LEAVING: &str = "leaving";
const HELD: &str = "held";
const HANDED: &str = "handed";
const FOR: &str = "for";
const ZONE: &str = "zone";
const YES: &str = "yes";

/// One address peers reach the front proxy at over connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Outside {
    pub transport: Transport,
    pub address: SocketAddr,
}

/// What an OPTIONS of a link itself says, and its answer with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OfTheLink {
    /// The worker asks for no more, whichever outside address is named.
    Leaving,
    /// A connection opened at the outside address, at this proxy, so long ago.
    Held { ago: Duration },
}

impl OfTheLink {
    fn params(self) -> Params {
        match self {
            Self::Leaving => Params::default().with(LEAVING, YES),
            Self::Held { ago } => Params::default().with(HELD, ago.as_millis()),
        }
    }

    /// What `params` say of the link itself, if anything; an error where they say it badly.
    fn read(params: &Params) -> Result<Option<Self>, ()> {
        let leaving = params.says(LEAVING).ok_or(())?;
        match params.one(HELD)? {
            Some(_) if leaving => Err(()),
            Some(ago) => {
                let ago = Duration::from_millis(ago.parse().map_err(drop)?);
                Ok(Some(Self::Held { ago }))
            }
            None => Ok(leaving.then_some(Self::Leaving)),
        }
    }
}

impl Handed {
    /// Whether it says enough to be sent: over TLS to whom, over TCP where.
    fn is_whole(&self, is_over_tls: bool) -> bool {
        let has_whom = self.peer.is_some() || self.or_on.is_empty();
        has_whom && self.peer.is_some() == is_over_tls && (is_over_tls || self.to.is_some())
    }

    fn params(&self) -> Params {
        let params = match self.to {
            Some(to) => Params::default().with(HANDED, to),
            None => Params::default().with(HANDED, YES),
        };
        let params = self.peer.iter().fold(params, |params, name| params.with(FOR, name));
        params.with_each(OR, &self.or_on)
    }

    fn read(params: &Params) -> Result<Option<Self>, ()> {
        let to = match params.one(HANDED)? {
            None => return Ok(None),
            Some(YES) => None,
            Some(to) => Some(to.parse().map_err(drop)?),
        };
        let peer = params.one(FOR)?.map(PeerName::new).transpose().map_err(drop)?;
        Ok(Some(Self { to, peer, or_on: params.addresses(OR)? }))
    }
}

/// Where a message for the worker came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CameOn {
    pub outside: Outside,
    /// The peer that sent it: over TLS always, over TCP never.
    pub peer: Option<Arc<PeerIdentity>>,
    /// The trust zone of the peer that sent it: over TCP alone, where the proxy tells
    /// zones apart. The proxy's own word has none.
    pub zone: Option<TrustZone>,
    /// The proxy's own answer to a request that reached nobody, and so of no peer.
    pub unreached: bool,
    /// The proxy's word on the link itself, or its answer to the worker's, and so of no peer.
    pub of_the_link: Option<OfTheLink>,
    /// A message of the worker that this proxy could not send, for another to send: of no peer.
    pub handed: Option<Handed>,
}

impl CameOn {
    /// Of no peer: `word`, if any, on the link itself.
    pub fn of_the_link(outside: Outside, word: Option<OfTheLink>) -> Self {
        Self { outside, peer: None, zone: None, unreached: false, of_the_link: word, handed: None }
    }
}

/// Whom a message for the proxy is for; where it goes is what the message says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoesTo {
    pub outside: Outside,
    /// The authenticated peer it is for, and nobody else: over TLS always, over TCP
    /// never.
    pub peer: Option<PeerAt>,
    /// The worker's word on the link itself, or its answer to the proxy's: for no peer.
    pub of_the_link: Option<OfTheLink>,
    /// It leaves as it is, another proxy having found nobody: whom it is for is said here.
    pub handed: Option<Handed>,
}

/// What one end of a link states on each message it sends.
pub(super) trait Stated: Sized {
    fn outside(&self) -> Outside;

    fn params(&self) -> Params;

    fn read(outside: Outside, params: &Params) -> Option<Self>;

    /// Whether it names a peer over TLS, or nobody over TCP.
    fn is_sound(&self) -> bool;

    /// `message` as it leaves on a link.
    fn stamp(&self, message: &[u8]) -> Result<Bytes, NotCarried> {
        if !self.is_sound() {
            return Err(NotCarried::Unread);
        }
        let Outside { transport, address } = self.outside();
        let Params(params) = self.params();
        outside::stamp(message, &outside::Outside { transport, address, params })
    }

    /// What `message`, which came on a link, states, and the message without it.
    fn take(message: &[u8]) -> Result<(Self, Bytes), NotCarried> {
        let (outside::Outside { transport, address, params }, message) = outside::take(message)?;
        let stated = Self::read(Outside { transport, address }, &Params(params));
        let stated = stated.filter(Self::is_sound).ok_or(NotCarried::Unread)?;
        Ok((stated, message))
    }
}

/// The parameters of one value.
#[derive(Default)]
pub(super) struct Params(Vec<(String, String)>);

impl Params {
    fn with(mut self, name: &str, value: impl ToString) -> Self {
        self.0.push((name.to_string(), value.to_string()));
        self
    }

    fn with_each(self, name: &str, addresses: &[SocketAddr]) -> Self {
        addresses.iter().fold(self, |params, at| params.with(name, at))
    }

    /// Every value of `name`, each an address; an error where one is not.
    fn addresses(&self, name: &'static str) -> Result<Vec<SocketAddr>, ()> {
        self.all(name).map(|at| at.parse().map_err(drop)).collect()
    }

    fn all<'a>(&'a self, sought: &'static str) -> impl Iterator<Item = &'a str> {
        self.0.iter().filter(move |(name, _)| name == sought).map(|(_, value)| value.as_str())
    }

    /// The one value of `name`; an error where there are several.
    fn one(&self, name: &'static str) -> Result<Option<&str>, ()> {
        let mut values = self.all(name);
        match (values.next(), values.next()) {
            (value, None) => Ok(value),
            (_, Some(_)) => Err(()),
        }
    }

    fn need(&self, name: &'static str) -> Option<&str> {
        self.one(name).ok().flatten()
    }

    /// Whether `name` says yes; `None` where it says anything else.
    fn says(&self, name: &'static str) -> Option<bool> {
        match self.one(name).ok()? {
            Some(YES) => Some(true),
            Some(_) => None,
            None => Some(false),
        }
    }
}

impl Stated for CameOn {
    fn outside(&self) -> Outside {
        self.outside
    }

    fn is_sound(&self) -> bool {
        let is_over_tls = self.outside.transport == Transport::Tls;
        if let Some(handed) = &self.handed {
            let is_of_nobody = self.peer.is_none() && self.zone.is_none();
            let is_alone = !self.unreached && self.of_the_link.is_none() && is_of_nobody;
            return is_alone && handed.is_whole(is_over_tls);
        }
        let of_the_proxy = self.unreached || self.of_the_link.is_some();
        let is_zoned_right = self.zone.is_none() || !(is_over_tls || of_the_proxy);
        is_zoned_right && self.peer.is_some() == (is_over_tls && !of_the_proxy)
    }

    fn params(&self) -> Params {
        if self.unreached {
            return Params::default().with(UNREACHED, YES);
        }
        if let Some(word) = self.of_the_link {
            return word.params();
        }
        if let Some(handed) = &self.handed {
            return handed.params();
        }
        let Some(peer) = &self.peer else {
            return self
                .zone
                .iter()
                .fold(Params::default(), |params, zone| params.with(ZONE, zone));
        };
        let version = match peer.version {
            TlsVersion::V1_2 => "1.2",
            TlsVersion::V1_3 => "1.3",
        };
        let params = Params::default()
            .with(PEER, &peer.name)
            .with(FROM, peer.ends.peer)
            .with(REACHED, peer.ends.local)
            .with(TLS, version);
        let Some(shown) = &peer.certificate else { return params };
        let params = params
            .with(FINGERPRINT, hex(&shown.fingerprint))
            .with(SERIAL, hex(&shown.serial))
            .with(ISSUER, hex(&shown.issuer));
        let params =
            shown.authorities.iter().fold(params, |params, label| params.with(AUTHORITY, label));
        shown.names.iter().fold(params, |params, name| params.with(NAME, name))
    }

    fn read(outside: Outside, params: &Params) -> Option<Self> {
        let (unreached, of_the_link) = (params.says(UNREACHED)?, OfTheLink::read(params).ok()?);
        let handed = Handed::read(params).ok()?;
        let zone = params.one(ZONE).ok()?.map(TrustZone::new).transpose().ok()?;
        let Some(name) = params.one(PEER).ok()? else {
            return Some(Self { outside, peer: None, zone, unreached, of_the_link, handed });
        };
        let ends = Ends {
            local: params.need(REACHED)?.parse().ok()?,
            peer: params.need(FROM)?.parse().ok()?,
        };
        let version = match params.need(TLS)? {
            "1.2" => TlsVersion::V1_2,
            "1.3" => TlsVersion::V1_3,
            _ => return None,
        };
        let certificate = match params.one(FINGERPRINT).ok()? {
            Some(fingerprint) => Some(PeerCertificate {
                authorities: params.all(AUTHORITY).map(Arc::from).collect(),
                names: params.all(NAME).map(str::to_string).collect(),
                issuer: unhex(params.need(ISSUER)?)?,
                serial: unhex(params.need(SERIAL)?)?,
                fingerprint: unhex(fingerprint)?.try_into().ok()?,
            }),
            None => None,
        };
        let name = PeerName::new(name).ok()?;
        let peer = PeerIdentity { name, certificate, ends, version };
        Some(Self { outside, peer: Some(Arc::new(peer)), zone, unreached, of_the_link, handed })
    }
}

impl Stated for GoesTo {
    fn outside(&self) -> Outside {
        self.outside
    }

    fn is_sound(&self) -> bool {
        let is_over_tls = self.outside.transport == Transport::Tls;
        if let Some(handed) = &self.handed {
            let is_alone = self.of_the_link.is_none() && self.peer.is_none();
            return is_alone && handed.is_whole(is_over_tls);
        }
        self.peer.is_some() == (is_over_tls && self.of_the_link.is_none())
    }

    fn params(&self) -> Params {
        if let Some(word) = self.of_the_link {
            return word.params();
        }
        if let Some(handed) = &self.handed {
            return handed.params();
        }
        let Some(peer) = &self.peer else { return Params::default() };
        let params = Params::default().with(PEER, &peer.name);
        let params = peer.last_at.iter().fold(params, |params, at| params.with(AT, at));
        params.with_each(OR, &peer.or_on)
    }

    fn read(outside: Outside, params: &Params) -> Option<Self> {
        let of_the_link = OfTheLink::read(params).ok()?;
        let handed = Handed::read(params).ok()?;
        let Some(name) = params.one(PEER).ok()? else {
            return Some(Self { outside, peer: None, of_the_link, handed });
        };
        let last_at = match params.one(AT).ok()? {
            Some(at) => Some(at.parse().ok()?),
            None => None,
        };
        let or_on = params.addresses(OR).ok()?;
        let peer = PeerAt { name: PeerName::new(name).ok()?, last_at, or_on };
        Some(Self { outside, peer: Some(peer), of_the_link, handed })
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    let digit =
        |byte: &u8| char::from(*byte).to_digit(16).and_then(|digit| u8::try_from(digit).ok());
    let byte = |pair: &[u8]| match pair {
        [high, low] => Some(digit(high)? << 4 | digit(low)?),
        _ => None,
    };
    text.as_bytes().chunks(2).map(byte).collect()
}

#[cfg(test)]
#[path = "facts_tests.rs"]
mod tests;
