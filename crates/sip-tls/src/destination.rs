//! The peers this side connects to: where each is, and what it must prove.

use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::ClientConfig;
use sip_net::stream::{canonical, site_of, Insecure, PeerName};
use tokio::runtime::Handle;

use crate::authority::Authority;
use crate::dialled::ServerChain;
use crate::judging::Asked;
use crate::met::Known;
use crate::names::{Followed, NameLookup};
use crate::own::OwnCertificate;
use crate::settings::SettingsRefused;

/// Where a peer is connected to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Place {
    Address(SocketAddr),
    /// Where [`names`](crate::TlsSettings::names) finds `host`: at `port`, or
    /// without one where its SRV records say, else at 5061 (RFC 3263 §4.2).
    Name {
        host: String,
        port: Option<u16>,
    },
}

impl From<SocketAddr> for Place {
    fn from(address: SocketAddr) -> Self {
        Place::Address(address)
    }
}

impl fmt::Display for Place {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Place::Address(address) => write!(f, "{address}"),
            Place::Name { host, port: Some(port) } => write!(f, "{host}:{port}"),
            Place::Name { host, port: None } => f.write_str(host),
        }
    }
}

impl Place {
    /// The one spelling of the place.
    fn canonical(&self) -> Self {
        match self {
            Place::Address(address) => Place::Address(canonical(*address)),
            Place::Name { host, port } => {
                Place::Name { host: host.to_ascii_lowercase(), port: *port }
            }
        }
    }
}

/// A peer this side connects to, at one place. A peer of several is connected to at
/// the first that answers, in the order they are stated.
#[derive(Debug, Clone)]
pub struct Destination {
    pub place: Place,
    /// The name its certificate must be for: the configured one, never one a
    /// lookup gave (RFC 5922 §4).
    pub server_name: String,
    pub peer: PeerName,
    /// Who may vouch for it.
    pub authorities: Vec<Authority>,
    /// What this side proves itself with there; `None`: the listener's.
    pub own: Option<OwnCertificate>,
    /// Keeps a connection open to the peer, whatever there is to send.
    pub stay_connected: bool,
}

/// One destination, ready to be dialled.
pub(crate) struct Ready {
    pub place: Place,
    /// What the name of the place leads to.
    pub followed: Option<Arc<Followed>>,
    pub peer: PeerName,
    pub name: ServerName<'static>,
    pub chain: Arc<ServerChain>,
    pub config: Arc<ClientConfig>,
    pub stay_connected: bool,
}

impl Ready {
    fn is_stated_at(&self, address: SocketAddr) -> bool {
        self.place == Place::Address(address)
    }

    fn leads_to(&self, address: SocketAddr) -> bool {
        self.followed.as_ref().is_some_and(|names| names.places().contains(&address))
    }

    fn places(&self) -> Vec<SocketAddr> {
        match (&self.place, &self.followed) {
            (Place::Address(address), _) => vec![*address],
            (Place::Name { .. }, Some(names)) => names.places().to_vec(),
            (Place::Name { .. }, None) => Vec::new(),
        }
    }
}

/// `one` where it is alone among `peers`, whatever it is repeated.
fn alone<'a>(mut peers: impl Iterator<Item = &'a Ready>) -> Option<&'a PeerName> {
    let first = &peers.next()?.peer;
    peers.all(|other| other.peer == *first).then_some(first)
}

/// Every destination, in the order stated.
#[derive(Default)]
pub(crate) struct Destinations {
    all: Vec<Arc<Ready>>,
    /// Those stated by an address.
    by_address: HashMap<SocketAddr, Vec<Arc<Ready>>>,
    /// Those stated by a name.
    named: Vec<Arc<Ready>>,
    by_peer: HashMap<PeerName, Vec<Arc<Ready>>>,
}

impl Destinations {
    /// Refused where a peer has one place twice.
    pub fn new(all: Vec<Ready>) -> Result<Self, SettingsRefused> {
        let mut held = Self::default();
        for one in all.into_iter().map(Arc::new) {
            let of_it = held.by_peer.entry(one.peer.clone()).or_default();
            if of_it.iter().any(|other| other.place == one.place) {
                let (peer, place) = (one.peer.clone(), one.place.clone());
                return Err(SettingsRefused::SameDestination { peer, place });
            }
            of_it.push(one.clone());
            match &one.place {
                Place::Address(at) => held.by_address.entry(*at).or_default().push(one.clone()),
                Place::Name { .. } => held.named.push(one.clone()),
            }
            held.all.push(one);
        }
        Ok(held)
    }

    #[cfg(test)]
    pub fn first(&self) -> Option<&Ready> {
        self.all.first().map(|one| &**one)
    }

    fn stated_at(&self, address: SocketAddr) -> impl Iterator<Item = &Ready> {
        self.by_address.get(&address).into_iter().flatten().map(|to| &**to)
    }

    fn leading_to(&self, address: SocketAddr) -> impl Iterator<Item = &Ready> {
        self.named.iter().map(|to| &**to).filter(move |to| to.leads_to(address))
    }

    fn of(&self, peer: &PeerName) -> impl Iterator<Item = &Ready> + Clone {
        self.by_peer.get(peer).into_iter().flatten().map(|to| &**to)
    }

    /// The peers connected to at `address`, each once.
    pub fn at(&self, address: SocketAddr) -> Vec<PeerName> {
        let address = canonical(address);
        let mut peers: Vec<PeerName> = Vec::new();
        for to in self.stated_at(address).chain(self.leading_to(address)) {
            if !peers.contains(&to.peer) {
                peers.push(to.peer.clone());
            }
        }
        peers
    }

    /// Whether some peer is connected to at `address`, whatever the port.
    pub fn are_at(&self, address: IpAddr) -> bool {
        let is_there = |place: &SocketAddr| site_of(place.ip()) == site_of(address);
        self.all.iter().any(|to| to.places().iter().any(is_there))
    }

    /// The only peer `address` is stated for, else the only one whose name leads
    /// there: who holds the zone of one peer hides none of the others.
    pub fn named_by(&self, address: SocketAddr) -> Option<PeerName> {
        let address = canonical(address);
        if self.stated_at(address).next().is_some() {
            return alone(self.stated_at(address)).cloned();
        }
        alone(self.leading_to(address)).cloned()
    }

    /// Where `peer` is connected to, the first to try first.
    pub fn places(&self, peer: &PeerName) -> Vec<SocketAddr> {
        let mut places = Vec::new();
        for place in self.of(peer).flat_map(Ready::places) {
            if !places.contains(&place) {
                places.push(place);
            }
        }
        places
    }

    /// `peer` as it is connected to at `address`.
    pub fn to(&self, peer: &PeerName, address: SocketAddr) -> Option<&Ready> {
        let address = canonical(address);
        let mut of_it = self.of(peer);
        let stated = of_it.clone().find(|to| to.is_stated_at(address));
        stated.or_else(|| of_it.find(|to| to.leads_to(address)))
    }

    /// `peer`, connected to at `address`, that showed `chain` there. Its name may lead
    /// elsewhere by now, so one that is not stated by its address is judged as each
    /// of the names stated for it that `chain` proves: what the others make of it says
    /// nothing of its revocation. One that accepts it is enough, and a check that
    /// failed for one is told whatever the others tell.
    pub fn server(
        &self,
        (peer, address): (&PeerName, SocketAddr),
        chain: &[CertificateDer<'_>],
        now: UnixTime,
        asked: Asked,
    ) -> Result<Known, Insecure> {
        let address = canonical(address);
        if let Some(stated) = self.of(peer).find(|to| to.is_stated_at(address)) {
            return stated.server(chain, now, asked);
        }
        let mut judged = Err(Insecure::Unnamed);
        let is_it = |to: &&Ready| to.server(chain, now, Asked::Nothing).is_ok();
        for named in self.of(peer).filter(|to| to.followed.is_some()).filter(is_it) {
            judged = named.server(chain, now, asked);
            if matches!(judged, Ok(_) | Err(Insecure::Fault)) {
                break;
            }
        }
        judged
    }

    /// The peers a connection is kept open to, each once.
    pub fn kept(&self) -> Arc<[PeerName]> {
        let mut kept: Vec<PeerName> = Vec::new();
        for to in self.all.iter().filter(|to| to.stay_connected) {
            if !kept.contains(&to.peer) {
                kept.push(to.peer.clone());
            }
        }
        kept.into()
    }

    /// What `place` leads to by `lookup`, asked on the runtime `on`: as it is
    /// followed here, where it is by the same lookup, else followed from now on, with
    /// what it led to until then.
    pub fn followed(
        before: Option<&Self>,
        place: &Place,
        (lookup, on): (Option<&Arc<dyn NameLookup>>, Option<&Handle>),
    ) -> Result<Option<Arc<Followed>>, SettingsRefused> {
        let Place::Name { host, port } = place else { return Ok(None) };
        let lookup = lookup.ok_or_else(|| SettingsRefused::NoLookup(host.clone()))?;
        let on = on.ok_or(SettingsRefused::NoRuntime)?;
        let mut named = before.into_iter().flat_map(|before| &before.named);
        let held = named.find(|to| to.place == *place).and_then(|to| to.followed.clone());
        if let Some(held) = held.clone().filter(|held| held.is_by(lookup)) {
            return Ok(Some(held));
        }
        let known = held.map_or_else(|| Arc::from([]), |held| held.places());
        let named = (Arc::from(host.as_str()), *port);
        Ok(Some(Arc::new(Followed::new((lookup.clone(), on), named, known))))
    }

    /// The place of `to` in its one spelling. Refused where it is no name or no
    /// port a lookup gives an address for.
    pub fn place_of(to: &Destination) -> Result<Place, SettingsRefused> {
        let place = to.place.canonical();
        match &place {
            Place::Name { host, port } => {
                crate::settings::domain(host)?;
                if *port == Some(0) {
                    return Err(SettingsRefused::ServerName(place.to_string()));
                }
            }
            Place::Address(_) => {}
        }
        Ok(place)
    }
}
