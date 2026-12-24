//! [`TlsSettings`], and what they become once checked whole.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::{DnsName, ServerName, UnixTime};
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, ServerConfig};
use sip_net::stream::PeerName;

use crate::authority::Authority;
use crate::crypto::{provider, CertificateTime};
use crate::dialled::{client_config, ServerChain};
use crate::judging::Judging;
use crate::key_use::KeyUse;
use crate::met::canonical;
use crate::own::OwnCertificate;
use crate::policy::PeerPolicy;
use crate::revocation::RevocationCheck;
use crate::served::server_config;
use crate::turns::Turns;

/// How a listener secures its connections, both ways.
#[derive(Clone)]
pub struct TlsSettings {
    /// What this side proves itself with, to those that connect and, unless a
    /// destination states its own, to those it connects to.
    pub own: OwnCertificate,
    /// The names this listener answers to. A peer that asks for another is
    /// dropped before any costly work.
    pub server_names: Vec<String>,
    /// Drops a peer that asks for no name. One configured with an address asks
    /// for none.
    pub server_name_required: bool,
    /// Who may vouch for a peer that connects.
    pub authorities: Vec<Authority>,
    /// What the certificates of a peer may be for, both ways.
    pub key_use: KeyUse,
    /// Tells which certificates are revoked, both ways. `None`: none is asked for.
    pub revocation: Option<Arc<dyn RevocationCheck>>,
    /// Accepts a new peer of which it cannot tell. Refused otherwise; an open
    /// connection stays.
    pub unknown_revocation_accepted: bool,
    /// Also reads the domain of a `sip:` URI a certificate states as a name of
    /// its holder (RFC 5922 §7.1). An authority limited to some domains by name
    /// constraints is not limited in its URIs, so leave it off where one is
    /// trusted through a shared root.
    pub sip_uri_names: bool,
    /// Which peer a certificate is.
    pub policy: Arc<dyn PeerPolicy>,
    /// The peers that may show no certificate, by the address they come from,
    /// which alone names them, and names none of [`destinations`](Self::destinations):
    /// one that is also connected to takes two names. Empty: nobody may.
    pub without_certificate: Vec<(IpAddr, PeerName)>,
    /// The peers this side may connect to, each address once per peer. No other
    /// address is dialled.
    pub destinations: Vec<Destination>,
    /// Refuses TLS 1.2 without the extended master secret (RFC 7627), which old
    /// equipment lacks.
    pub extended_master_secret_required: bool,
    /// How often an open connection's peer is judged again, so that an ended
    /// certificate ends it: 1 s at least.
    pub judged_every: Duration,
}

impl TlsSettings {
    /// What every deployment states; all else as strict as the fields say.
    pub fn new(
        own: OwnCertificate,
        server_names: Vec<String>,
        authorities: Vec<Authority>,
        policy: Arc<dyn PeerPolicy>,
    ) -> Self {
        Self {
            own,
            server_names,
            server_name_required: false,
            authorities,
            key_use: KeyUse::default(),
            revocation: None,
            unknown_revocation_accepted: false,
            sip_uri_names: false,
            policy,
            without_certificate: Vec::new(),
            destinations: Vec::new(),
            extended_master_secret_required: false,
            judged_every: Duration::from_secs(300),
        }
    }
}

/// A peer this side connects to.
#[derive(Debug, Clone)]
pub struct Destination {
    pub address: SocketAddr,
    /// The name its certificate must be for: the configured one, never one a
    /// lookup gave (RFC 5922 §4).
    pub server_name: String,
    pub peer: PeerName,
    /// Who may vouch for it.
    pub authorities: Vec<Authority>,
    /// What this side proves itself with there; `None`: the listener's.
    pub own: Option<OwnCertificate>,
}

/// Why settings do not serve. What served before them goes on.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SettingsRefused {
    #[error("this side's certificate: {why}")]
    OwnCertificate { why: String },
    #[error("the authority {label:?} states no label or no certificate")]
    EmptyAuthority { label: String },
    #[error("the authority {label:?}: {why}")]
    BadAuthority { label: String, why: String },
    #[error("the check of revocations: {0}")]
    Revocation(String),
    #[error("two authorities are {0:?}, or share a key with it")]
    SameAuthority(String),
    #[error("no authority is stated and every peer must show a certificate: nobody could connect")]
    NoAuthority,
    #[error("{0:?} is no server name")]
    ServerName(String),
    #[error("the peers' policy: {0}")]
    Policy(String),
    #[error("the address {0} is stated twice")]
    SameAddress(String),
    #[error("the peer {peer} is stated twice at {address}")]
    SameDestination { peer: PeerName, address: SocketAddr },
    #[error("a peer is judged again every {0:?}: 1 s at least")]
    JudgedAlways(Duration),
    #[error("a server name is required and none is stated: nobody could connect")]
    NoServerName,
    #[error("the peer {peer} is also named {how}: one of them could pass for the other")]
    NamedTwoWays { peer: PeerName, how: String },
    #[error("the clock tells no time a certificate can be judged at")]
    NoTime,
    #[error("the TLS library: {0}")]
    Library(String),
}

/// One destination, ready to be dialled.
pub(crate) struct Ready {
    pub peer: PeerName,
    pub name: ServerName<'static>,
    pub chain: Arc<ServerChain>,
    pub config: Arc<ClientConfig>,
}

/// Settings that serve.
pub(crate) struct Serving {
    pub server_names: HashSet<String>,
    pub server_name_required: bool,
    pub authorities: Arc<[Authority]>,
    pub judging: Judging,
    pub sip_uri_names: bool,
    pub policy: Arc<dyn PeerPolicy>,
    pub without_certificate: HashMap<IpAddr, PeerName>,
    destinations: HashMap<SocketAddr, Vec<Ready>>,
    /// For a peer that must show a certificate.
    pub mutual: Arc<ServerConfig>,
    /// For the addresses of [`without_certificate`](Self::without_certificate).
    pub one_way: Arc<ServerConfig>,
    pub judged_every: Duration,
    /// Of the connections of each authority, by its label.
    pub turns: HashMap<Arc<str>, Turns>,
}

impl Serving {
    /// The peers connected to at `address`, each once.
    pub fn destinations_at(&self, address: SocketAddr) -> impl Iterator<Item = &Ready> {
        self.destinations.get(&canonical(address)).into_iter().flatten()
    }

    /// `peer` as it is connected to at `address`.
    pub fn destination(&self, peer: &PeerName, address: SocketAddr) -> Option<&Ready> {
        self.destinations_at(address).find(|to| to.peer == *peer)
    }
}

/// `destinations` by their address, each peer of one once.
fn by_place(
    destinations: Vec<(SocketAddr, Ready)>,
) -> Result<HashMap<SocketAddr, Vec<Ready>>, SettingsRefused> {
    let mut held = HashMap::<_, Vec<Ready>>::new();
    for (address, ready) in destinations {
        let there = held.entry(address).or_default();
        if there.iter().any(|other| other.peer == ready.peer) {
            return Err(SettingsRefused::SameDestination { peer: ready.peer, address });
        }
        there.push(ready);
    }
    Ok(held)
}

fn domain(name: &str) -> Result<ServerName<'static>, SettingsRefused> {
    let refused = || SettingsRefused::ServerName(name.to_string());
    let read = DnsName::try_from(name.to_ascii_lowercase()).map_err(|_| refused())?;
    if name.ends_with('.') {
        return Err(refused());
    }
    Ok(ServerName::DnsName(read))
}

/// No two of `authorities`, trusted together, have one label or one key.
fn check_distinct(authorities: &[Authority]) -> Result<(), SettingsRefused> {
    for (nth, authority) in authorities.iter().enumerate() {
        let shares =
            |other: &Authority| other.label() == authority.label() || authority.shares_with(other);
        if authorities.iter().take(nth).any(shares) {
            return Err(SettingsRefused::SameAuthority(authority.label().to_string()));
        }
    }
    Ok(())
}

/// `pairs` by their address, in its one canonical form, each once.
fn by_address<K, V>(pairs: impl Iterator<Item = (K, V)>) -> Result<HashMap<K, V>, SettingsRefused>
where
    K: std::hash::Hash + Eq + std::fmt::Display + Copy,
{
    let mut held = HashMap::new();
    for (address, value) in pairs {
        if held.insert(address, value).is_some() {
            return Err(SettingsRefused::SameAddress(address.to_string()));
        }
    }
    Ok(held)
}

impl TlsSettings {
    /// These settings checked whole, at the time `clock` tells.
    pub(crate) fn serving(&self, clock: &CertificateTime) -> Result<Serving, SettingsRefused> {
        let now = clock.now().ok_or(SettingsRefused::NoTime)?;
        let provider = provider();
        if self.judged_every < Duration::from_secs(1) {
            return Err(SettingsRefused::JudgedAlways(self.judged_every));
        }
        if self.server_name_required && self.server_names.is_empty() {
            return Err(SettingsRefused::NoServerName);
        }
        if self.authorities.is_empty() && self.without_certificate.is_empty() {
            return Err(SettingsRefused::NoAuthority);
        }
        check_distinct(&self.authorities)?;
        self.check_one_label()?;
        let labels: Vec<Arc<str>> = self.authorities.iter().map(|a| a.label().clone()).collect();
        self.policy.check(&labels).map_err(SettingsRefused::Policy)?;
        self.check_one_way(&labels)?;
        if let Some(check) = &self.revocation {
            let of_servers = self.destinations.iter().flat_map(|to| &to.authorities);
            let trusted = self.authorities.iter().chain(of_servers).map(|a| &**a.label());
            let trusted: Vec<_> = trusted.collect();
            let checked = catch_unwind(AssertUnwindSafe(|| check.check(&trusted)));
            let failed = |_| SettingsRefused::Revocation("the check fails".to_string());
            checked.map_err(failed)?.map_err(SettingsRefused::Revocation)?;
        }

        let names = self.server_names.iter().map(|name| domain(name));
        let names = names.collect::<Result<Vec<_>, _>>()?;
        let own = self.own.certified(&provider, now, &names)?;
        let judging = Judging {
            algorithms: provider.signature_verification_algorithms,
            key_use: self.key_use.clone(),
            is_server: false,
            revocation: self.revocation.clone(),
            unknown_accepted: self.unknown_revocation_accepted,
        };
        let authorities: Arc<[Authority]> = self.authorities.clone().into();
        let config = |mandatory: bool| {
            let config = server_config(
                (&provider, clock),
                (authorities.clone(), judging.clone(), mandatory),
                own.clone(),
                self.extended_master_secret_required,
            );
            config.map(Arc::new).map_err(|e| SettingsRefused::Library(e.to_string()))
        };
        let without = self.without_certificate.iter();
        let ready = |to: &Destination| {
            let address = canonical(to.address);
            check_distinct(&to.authorities)?;
            if to.authorities.is_empty() {
                return Err(SettingsRefused::NoAuthority);
            }
            let judging = Judging { is_server: true, ..judging.clone() };
            let chain = ServerChain { authorities: to.authorities.clone().into(), judging };
            Ok((address, self.ready(to, &own, (clock, now), Arc::new(chain))?))
        };
        let destinations = self.destinations.iter().map(ready).collect::<Result<Vec<_>, _>>()?;
        let of_servers = self.destinations.iter().flat_map(|to| &to.authorities);
        let trusted = self.authorities.iter().chain(of_servers);
        Ok(Serving {
            turns: trusted.map(|one| (one.label().clone(), Turns::new())).collect(),
            server_names: names.iter().map(|name| name.to_str().into_owned()).collect(),
            server_name_required: self.server_name_required,
            judging: judging.clone(),
            sip_uri_names: self.sip_uri_names,
            policy: self.policy.clone(),
            without_certificate: by_address(
                without.map(|(ip, peer)| (ip.to_canonical(), peer.clone())),
            )?,
            destinations: by_place(destinations)?,
            mutual: config(true)?,
            one_way: config(false)?,
            authorities,
            judged_every: self.judged_every,
        })
    }

    /// No authority has one label for the peers that connect and another for a
    /// destination, or for two: revocations are looked for under a label.
    fn check_one_label(&self) -> Result<(), SettingsRefused> {
        let of_servers = self.destinations.iter().flat_map(|to| &to.authorities);
        let all: Vec<_> = self.authorities.iter().chain(of_servers).collect();
        let is_other =
            |one: &Authority, two: &Authority| one.label() != two.label() && one.shares_with(two);
        match all.iter().find(|one| all.iter().any(|two| is_other(one, two))) {
            Some(one) => Err(SettingsRefused::SameAuthority(one.label().to_string())),
            None => Ok(()),
        }
    }

    /// The peers named by an address or a destination are not named by a
    /// certificate another authority vouches for, nor by both, nor by two
    /// destinations no authority is common to: what is meant for one goes on any
    /// connection of its name.
    fn check_one_way(&self, labels: &[Arc<str>]) -> Result<(), SettingsRefused> {
        for (address, peer) in &self.without_certificate {
            if let Some(label) = self.policy.authorities_of(peer, labels).first() {
                let how = format!("by a certificate of {label:?} and by the address {address}");
                return Err(SettingsRefused::NamedTwoWays { peer: peer.clone(), how });
            }
        }
        for (nth, to) in self.destinations.iter().enumerate() {
            let twice = |how| Err(SettingsRefused::NamedTwoWays { peer: to.peer.clone(), how });
            let mut listed = self.without_certificate.iter().filter(|(_, peer)| *peer == to.peer);
            if let Some((address, _)) = listed.next() {
                return twice(format!("by {address} alone and as the server at {}", to.address));
            }
            let related = |other: &Destination| {
                other.authorities.iter().any(|a| to.authorities.iter().any(|b| a.shares_with(b)))
            };
            let mut before = self.destinations.iter().take(nth).filter(|o| o.peer == to.peer);
            if let Some(other) = before.find(|other| !related(other)) {
                let (one, two) = (other.address, to.address);
                return twice(format!("as {one} and as {two}, with no authority in common"));
            }
            let naming = self.policy.authorities_of(&to.peer, labels);
            let shares =
                |authority: &&Authority| to.authorities.iter().any(|a| a.shares_with(authority));
            let own = self.authorities.iter().filter(|a| naming.contains(a.label()));
            if let Some(other) = own.clone().find(|authority| !shares(authority)) {
                let (label, address) = (other.label(), to.address);
                let how = format!("by a certificate of {label:?}, not trusted for {address}");
                return twice(how);
            }
        }
        Ok(())
    }

    fn ready(
        &self,
        to: &Destination,
        listeners: &Arc<CertifiedKey>,
        (clock, now): (&CertificateTime, UnixTime),
        chain: Arc<ServerChain>,
    ) -> Result<Ready, SettingsRefused> {
        let provider = provider();
        let own = match &to.own {
            Some(own) => own.certified(&provider, now, &[])?,
            None => listeners.clone(),
        };
        let config = client_config(
            (&provider, clock),
            chain.clone(),
            own,
            self.extended_master_secret_required,
        );
        Ok(Ready {
            peer: to.peer.clone(),
            name: domain(&to.server_name)?,
            chain,
            config: Arc::new(config.map_err(|e| SettingsRefused::Library(e.to_string()))?),
        })
    }
}

#[cfg(test)]
#[path = "hardening_tests.rs"]
mod hardening_tests;
